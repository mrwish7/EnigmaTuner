#!/usr/bin/env python
"""
e2tune.py - direct DVB-S/S2 tuning + PID capture on an Enigma2 (Linux DVB API v5) box.

Runs ON the receiver (Python 2.7 or 3). Opens the frontend itself with raw tuning parameters
(no lamedb/service needed) and streams the selected PIDs as 188-byte TS packets on stdout.
Diagnostics go to stderr as lines starting "[e2tune]".

  e2tune.py FREQ_MHZ POL SR_KSPS [--sys s2|s] [--mod auto|qpsk|8psk|16apsk|32apsk] [--isi N]
            [--pids 4152,...] [--seconds N] [--adapter 0] [--frontend 0] [--demux 0]
            [--lnb universal|LOF_MHZ] [--diseqc 1-4] [--take-over] [--control] [--output auto|dvr|demux]
            [--status-only]

--take-over  if enigma2 holds the frontend, stop it (init 4) and restart it when this program exits
--control    read commands on stdin, one per line:
               pids 4152,1001,...         replace the PID filter set
               tune FREQ POL SR [opts]    retune (same options as the command line)
               ping                       heartbeat; with --control we exit after 20 s without input
               quit
"""
from __future__ import print_function
import argparse, ctypes, errno, os, select, shlex, signal, struct, subprocess, sys, time

libc = ctypes.CDLL(None, use_errno=True)
libc.ioctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p]

def _IO(n): return (ord('o') << 8) | n
def _IOW(n, size): return (1 << 30) | (size << 16) | (ord('o') << 8) | n
def _IOR(n, size): return (2 << 30) | (size << 16) | (ord('o') << 8) | n

FE_SET_TONE, FE_SET_VOLTAGE = _IO(66), _IO(67)
FE_DISEQC_SEND_MASTER_CMD = _IOW(63, 7)
FE_READ_STATUS = _IOR(69, 4)
FE_READ_SIGNAL_STRENGTH, FE_READ_SNR = _IOR(71, 2), _IOR(72, 2)
FE_SET_PROPERTY, FE_GET_PROPERTY = _IOW(82, 8), _IOR(83, 8)
DMX_START, DMX_STOP, DMX_SET_BUFFER_SIZE = _IO(41), _IO(42), _IO(45)
DMX_SET_PES_FILTER = _IOW(44, 20)
DMX_SET_SOURCE = _IOW(49, 4)

DTV_TUNE, DTV_CLEAR, DTV_FREQUENCY, DTV_MODULATION = 1, 2, 3, 4
DTV_INVERSION, DTV_SYMBOL_RATE, DTV_INNER_FEC = 6, 8, 9
DTV_PILOT, DTV_ROLLOFF, DTV_DELIVERY_SYSTEM = 12, 13, 17
DTV_STREAM_ID, DTV_ENUM_DELSYS, DTV_STAT_CNR = 42, 44, 63
SYS_DVBS, SYS_DVBS2 = 5, 6
MODS = {"qpsk": 0, "8psk": 9, "16apsk": 10, "32apsk": 11}
FECS = {"auto": 9, "1/2": 1, "2/3": 2, "3/4": 3, "4/5": 4, "5/6": 5, "6/7": 6, "7/8": 7, "8/9": 8,
        "3/5": 10, "9/10": 11}
FEC_AUTO, INVERSION_AUTO, PILOT_AUTO, ROLLOFF_AUTO = 9, 2, 2, 3
SEC_VOLTAGE_13, SEC_VOLTAGE_18, SEC_TONE_ON, SEC_TONE_OFF = 0, 1, 0, 1
FE_HAS_LOCK = 0x10
NO_STREAM_ID_FILTER = 0xFFFFFFFF
DMX_OUT_TS_TAP, DMX_OUT_TSDEMUX_TAP, DMX_PES_OTHER = 2, 3, 20


class dtv_stats(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("scale", ctypes.c_uint8), ("value", ctypes.c_int64)]

class dtv_fe_stats(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("len", ctypes.c_uint8), ("stat", dtv_stats * 4)]

class dtv_buffer(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("data", ctypes.c_uint8 * 32), ("len", ctypes.c_uint32),
                ("reserved1", ctypes.c_uint32 * 3), ("reserved2", ctypes.c_void_p)]

class dtv_u(ctypes.Union):
    _pack_ = 1
    _fields_ = [("data", ctypes.c_uint32), ("st", dtv_fe_stats), ("buffer", dtv_buffer)]

class dtv_property(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("cmd", ctypes.c_uint32), ("reserved", ctypes.c_uint32 * 3),
                ("u", dtv_u), ("result", ctypes.c_int)]

assert ctypes.sizeof(dtv_property) == 68 + ctypes.sizeof(ctypes.c_void_p), ctypes.sizeof(dtv_property)

class dtv_properties(ctypes.Structure):
    _fields_ = [("num", ctypes.c_uint32), ("props", ctypes.POINTER(dtv_property))]

class diseqc_master_cmd(ctypes.Structure):
    _fields_ = [("msg", ctypes.c_uint8 * 6), ("msg_len", ctypes.c_uint8)]


def log(*a):
    sys.stderr.write("[e2tune] " + " ".join(str(x) for x in a) + "\n")
    sys.stderr.flush()

def ioctl(fd, req, arg=None, what=""):
    if arg is None or isinstance(arg, int):
        r = libc.ioctl(fd, req, ctypes.c_void_p(arg or 0))
    else:
        r = libc.ioctl(fd, req, ctypes.byref(arg))
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, "%s: %s" % (what or hex(req), os.strerror(e)))
    return r

def set_props(fd, pairs):
    arr = (dtv_property * len(pairs))()
    for i, (cmd, val) in enumerate(pairs):
        arr[i].cmd = cmd
        arr[i].u.data = val
    ioctl(fd, FE_SET_PROPERTY, dtv_properties(len(pairs), arr), "FE_SET_PROPERTY")

PLS_MODES = {"root": 0, "gold": 1, "combo": 2}

def gold_to_root(gold):
    x = 1
    for _ in range(gold):
        x = (((x ^ (x >> 7)) & 1) << 17) | (x >> 1)
    return x

def root_to_gold(root):
    x = 1
    for g in range(0x3ffff):
        if x == root:
            return g
        x = (((x ^ (x >> 7)) & 1) << 17) | (x >> 1)
    return 0

def stream_id_value(a):
    # Linux DVB before DTV_SCRAMBLING_SEQUENCE_INDEX (kernel 4.4 on these boxes, as enigma2 does it):
    # input stream id in bits 0-7, PLS code from bit 8, PLS mode (0 root, 1 gold, 2 combo) from bit 26
    if a.pls_mode == "none":
        return a.isi if a.isi >= 0 else NO_STREAM_ID_FILTER
    mode, code = a.pls_mode, a.pls_code
    if a.pls_send == "root" and mode == "gold":
        mode, code = "root", gold_to_root(code)
    elif a.pls_send == "gold" and mode == "root":
        mode, code = "gold", root_to_gold(code)
    return (max(a.isi, 0) & 0xff) | ((code & 0x3ffff) << 8) | (PLS_MODES[mode] << 26)

def get_prop(fd, cmd):
    arr = (dtv_property * 1)()
    arr[0].cmd = cmd
    ioctl(fd, FE_GET_PROPERTY, dtv_properties(1, arr), "FE_GET_PROPERTY")
    return arr[0]

def read_u(fd, req, fmt):
    buf = ctypes.create_string_buffer(struct.calcsize(fmt))
    ioctl(fd, req, buf, hex(req))
    return struct.unpack(fmt, buf.raw)[0]


# ---------------------------------------------------------------- process / enigma2 handling

def holders(paths):
    """[(pid, name, device)] of processes that have any of paths open."""
    want = set(os.path.realpath(p) for p in paths)
    out = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            fds = os.listdir("/proc/%s/fd" % pid)
        except OSError:
            continue
        for fd in fds:
            try:
                tgt = os.readlink("/proc/%s/fd/%s" % (pid, fd))
            except OSError:
                continue
            if tgt in want:
                try:
                    name = open("/proc/%s/comm" % pid).read().strip()
                except (IOError, OSError):
                    name = "?"
                out.append((int(pid), name, tgt))
    return out

def report_holders(dev):
    hs = holders([dev + n for n in os.listdir(dev)])
    seen = {}
    for pid, name, tgt in hs:
        seen.setdefault((pid, name), set()).add(os.path.basename(tgt))
    for (pid, name), devs in sorted(seen.items()):
        log("HOLDER pid=%d %s: %s" % (pid, name, ",".join(sorted(devs))))
    if not seen:
        log("HOLDER none")
    return seen

def run_quiet(cmd):
    try:
        return subprocess.call(cmd, shell=True, stdin=open(os.devnull), stdout=open(os.devnull, "w"),
                               stderr=open(os.devnull, "w"))
    except OSError:
        return -1

class Enigma2:
    """Stops enigma2 to free the tuner, and restarts it (detached) when we are done."""
    def __init__(self):
        self.restore_cmd = None

    def stop(self, fe_path):
        log("ENIGMA2_STOPPING")
        for stop, start in (("init 4", "init 3"), ("systemctl stop enigma2", "systemctl start enigma2")):
            if stop.startswith("systemctl") and run_quiet("command -v systemctl") != 0:
                continue
            run_quiet(stop)
            self.restore_cmd = start
            for _ in range(40):
                try:
                    return os.open(fe_path, os.O_RDWR | os.O_NONBLOCK)
                except OSError as e:
                    if e.errno != errno.EBUSY:
                        raise
                time.sleep(0.5)
        return None

    def restore(self):
        if not self.restore_cmd:
            return
        log("ENIGMA2_RESTARTING (%s)" % self.restore_cmd)
        # detached, so it survives the SSH session going away
        subprocess.Popen(["sh", "-c", "sleep 1; " + self.restore_cmd], stdin=open(os.devnull),
                         stdout=open(os.devnull, "w"), stderr=open(os.devnull, "w"),
                         preexec_fn=os.setsid, close_fds=True)
        self.restore_cmd = None


# ---------------------------------------------------------------- frontend

class Frontend:
    def __init__(self, dev, num, take_over, e2):
        self.path = dev + "frontend%d" % num
        try:
            self.fd = os.open(self.path, os.O_RDWR | os.O_NONBLOCK)
            return
        except OSError as e:
            if e.errno != errno.EBUSY:
                raise
        log("frontend%d is busy" % num)
        hs = report_holders(dev)
        names = set(n for (_, n) in hs)
        if take_over and any(n.startswith("enigma2") for n in names):
            fd = e2.stop(self.path)
            if fd is not None:
                log("ENIGMA2_STOPPED")
                self.fd = fd
                report_holders(dev)
                return
            log("still busy after stopping enigma2")
            report_holders(dev)
        log("FRONTEND_BUSY cannot open %s read/write" % self.path)
        raise SystemExit(2)

    def delsys(self):
        try:
            b = get_prop(self.fd, DTV_ENUM_DELSYS).u.buffer
            return list(b.data[:b.len])
        except OSError:
            return []

    def status(self):
        st = read_u(self.fd, FE_READ_STATUS, "I")
        cnr = None
        try:
            s = get_prop(self.fd, DTV_STAT_CNR).u.st
            if s.len and s.stat[0].scale == 1:          # FE_SCALE_DECIBEL, 0.001 dB
                cnr = s.stat[0].value / 1000.0
        except OSError:
            pass
        try:
            snr = read_u(self.fd, FE_READ_SNR, "H")
        except OSError:
            snr = -1
        try:
            sig = read_u(self.fd, FE_READ_SIGNAL_STRENGTH, "H")
        except OSError:
            sig = -1
        return st, cnr, snr, sig

    def status_str(self):
        st, cnr, snr, sig = self.status()
        return "status=0x%02x %scnr=%s snr=%d sig=%d" % (
            st, "LOCKED " if st & FE_HAS_LOCK else "", "%.1f" % cnr if cnr is not None else "-", snr, sig)

    def tune(self, a):
        pol_h = a.pol.upper() in "HL"
        if a.lnb == "universal":
            hiband = a.freq >= 11700
            lof = 10600 if hiband else 9750
        else:
            hiband, lof = False, float(a.lnb)
        if_khz = int(round(abs(a.freq - lof) * 1000))
        log("TUNING %.3f MHz %s SR %g %s -> IF %d kHz, %s band, %sV%s" % (
            a.freq, a.pol.upper(), a.sr, a.sys.upper(), if_khz, "high" if hiband else "low",
            "18" if pol_h else "13", ", DiSEqC port %d" % a.diseqc if a.diseqc else ""))
        if a.isi >= 0 or a.pls_mode != "none":
            log("STREAM isi %d, PLS %s %d (send %s) -> stream_id 0x%08x" % (
                a.isi, a.pls_mode, a.pls_code, a.pls_send, stream_id_value(a) & 0xffffffff))
        fd = self.fd
        ioctl(fd, FE_SET_TONE, SEC_TONE_OFF, "FE_SET_TONE")
        ioctl(fd, FE_SET_VOLTAGE, SEC_VOLTAGE_18 if pol_h else SEC_VOLTAGE_13, "FE_SET_VOLTAGE")
        time.sleep(0.05)
        if a.diseqc:
            b = 0xF0 | ((a.diseqc - 1) << 2) | (2 if pol_h else 0) | (1 if hiband else 0)
            cmd = diseqc_master_cmd((ctypes.c_uint8 * 6)(0xE0, 0x10, 0x38, b, 0, 0), 4)
            ioctl(fd, FE_DISEQC_SEND_MASTER_CMD, cmd, "FE_DISEQC_SEND_MASTER_CMD")
            time.sleep(0.1)
        ioctl(fd, FE_SET_TONE, SEC_TONE_ON if hiband else SEC_TONE_OFF, "FE_SET_TONE")
        time.sleep(0.05)
        # (delivery system, modulation) attempts
        if a.sys == "s":
            tries = [("s", "qpsk")]
        elif a.mod != "auto":
            tries = [("s2", a.mod)] + ([("s", "qpsk")] if a.sys == "auto" and a.mod == "qpsk" else [])
        elif a.sys == "s2":
            tries = [("s2", m) for m in ("8psk", "qpsk", "16apsk", "32apsk")]
        else:
            tries = [("s2", "8psk"), ("s2", "qpsk"), ("s", "qpsk"), ("s2", "16apsk"), ("s2", "32apsk")]
        for dsys, mod in tries:
            props = [(DTV_CLEAR, 0),
                     (DTV_DELIVERY_SYSTEM, SYS_DVBS2 if dsys == "s2" else SYS_DVBS),
                     (DTV_FREQUENCY, if_khz),
                     (DTV_SYMBOL_RATE, int(a.sr * 1000)),
                     (DTV_MODULATION, MODS[mod]),
                     (DTV_INNER_FEC, FECS.get(a.fec, FEC_AUTO)),
                     (DTV_INVERSION, INVERSION_AUTO)]
            if dsys == "s2":
                props += [(DTV_PILOT, PILOT_AUTO), (DTV_ROLLOFF, ROLLOFF_AUTO),
                          (DTV_STREAM_ID, stream_id_value(a))]
            props.append((DTV_TUNE, 0))
            set_props(fd, props)
            t0 = time.time()
            while time.time() - t0 < a.lock_timeout:
                st = read_u(fd, FE_READ_STATUS, "I")
                if st & FE_HAS_LOCK:
                    break
                time.sleep(0.1)
            log("try %s %s: %s (%.1fs)" % (dsys.upper(), mod, self.status_str(), time.time() - t0))
            if st & FE_HAS_LOCK:
                # many tuners (Si2166 ...) find the real system themselves: report what the driver says
                fec = a.fec
                asked = (dsys, mod)
                try:
                    time.sleep(0.1)
                    ds = get_prop(fd, DTV_DELIVERY_SYSTEM).u.data
                    md = get_prop(fd, DTV_MODULATION).u.data
                    fc = get_prop(fd, DTV_INNER_FEC).u.data
                    if ds in (SYS_DVBS, SYS_DVBS2):
                        dsys = "s2" if ds == SYS_DVBS2 else "s"
                    for k, v in MODS.items():
                        if v == md:
                            mod = k
                    for k, v in FECS.items():
                        if v == fc and k != "auto":
                            fec = k
                except Exception as e:
                    log("read back: %s" % e)
                if (dsys, mod) == asked and a.sys == "auto" and a.mod == "auto":
                    # the driver only echoes what it was given and auto-detects internally
                    dsys, mod = "auto", "auto"
                log("LOCK %.3f %s %g %s %s %s" % (a.freq, a.pol.upper(), a.sr, dsys.upper(), mod.upper(), fec))
                return True
        log("NO_LOCK")
        return False

    def close(self):
        os.close(self.fd)


# ---------------------------------------------------------------- PID taps

class Taps:
    """One demux fd per PID (the 0x2000 whole-TS PID and DMX_ADD_PID are not universally supported).
    Output either via dvrN (DMX_OUT_TS_TAP) or read from each demux fd (DMX_OUT_TSDEMUX_TAP)."""
    def __init__(self, dev, demux, frontend, mode):
        self.dmx_path = dev + "demux%d" % demux
        self.frontend = frontend
        self.fds = {}          # pid -> fd
        self.dvr = None
        self.source_logged = False
        if mode in ("auto", "dvr"):
            try:
                self.dvr = os.open(dev + "dvr%d" % demux, os.O_RDONLY | os.O_NONBLOCK)
            except OSError as e:
                if mode == "dvr":
                    raise
                log("dvr%d unavailable (%s), reading demux fds directly" % (demux, e.strerror))
        self.output = DMX_OUT_TS_TAP if self.dvr is not None else DMX_OUT_TSDEMUX_TAP
        log("OUTPUT %s" % ("dvr" if self.dvr is not None else "demux"))

    def _open(self, pid):
        fd = os.open(self.dmx_path, os.O_RDWR | os.O_NONBLOCK)
        try:
            ioctl(fd, DMX_SET_SOURCE, ctypes.c_int(self.frontend), "DMX_SET_SOURCE")
        except OSError as e:
            if not self.source_logged:
                log("(DMX_SET_SOURCE not accepted: %s - continuing)" % e)
        self.source_logged = True
        ioctl(fd, DMX_SET_BUFFER_SIZE, 256 * 1024, "DMX_SET_BUFFER_SIZE")
        flt = struct.pack("=HxxIIII", pid, 0, self.output, DMX_PES_OTHER, 0)
        ioctl(fd, DMX_SET_PES_FILTER, ctypes.create_string_buffer(flt, len(flt)), "DMX_SET_PES_FILTER")
        ioctl(fd, DMX_START, None, "DMX_START pid %d" % pid)
        return fd

    def set_pids(self, pids):
        pids = set(pids)
        for pid in list(self.fds):
            if pid not in pids:
                fd = self.fds.pop(pid)
                try:
                    ioctl(fd, DMX_STOP, None, "DMX_STOP")
                except OSError:
                    pass
                os.close(fd)
        for pid in sorted(pids):
            if pid not in self.fds:
                try:
                    self.fds[pid] = self._open(pid)
                except OSError as e:
                    log("PID_ERROR %d %s" % (pid, e))
        log("PIDS %s" % ",".join(str(p) for p in sorted(self.fds)))

    def readable(self):
        return [self.dvr] if self.dvr is not None else list(self.fds.values())

    def close(self):
        self.set_pids([])
        if self.dvr is not None:
            os.close(self.dvr)


# ---------------------------------------------------------------- main

class ArgError(Exception):
    pass

class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ArgError(message)

def make_parser():
    ap = Parser(add_help=True)
    ap.add_argument("freq", type=float, nargs="?", help="transponder frequency, MHz")
    ap.add_argument("pol", nargs="?", choices=list("HVLRhvlr"))
    ap.add_argument("sr", type=float, nargs="?", help="symbol rate, ksym/s")
    ap.add_argument("--fec", default="auto", choices=sorted(FECS))
    ap.add_argument("--sys", default="auto", choices=("auto", "s", "s2"))
    ap.add_argument("--mod", default="auto", choices=["auto"] + sorted(MODS))
    ap.add_argument("--isi", type=int, default=-1, help="DVB-S2 input stream id (multistream)")
    ap.add_argument("--pls-mode", default="none", choices=("none", "root", "gold", "combo"),
                    help="DVB-S2 physical layer scrambling (none = the default sequence)")
    ap.add_argument("--pls-code", type=int, default=0, help="PLS code (Root or Gold, per --pls-mode)")
    ap.add_argument("--pls-send", default="asis", choices=("asis", "root", "gold"),
                    help="convert the code to this form before sending (driver quirks)")
    ap.add_argument("--pids", default="4152", help="comma-separated PIDs (dec or 0x hex)")
    ap.add_argument("--seconds", type=float, default=0, help="stop after N seconds (0 = until killed)")
    ap.add_argument("--adapter", type=int, default=0)
    ap.add_argument("--frontend", type=int, default=0)
    ap.add_argument("--demux", type=int, default=0)
    ap.add_argument("--lnb", default="universal")
    ap.add_argument("--diseqc", type=int, default=0)
    ap.add_argument("--lock-timeout", type=float, default=3.0)
    ap.add_argument("--take-over", action="store_true")
    ap.add_argument("--control", action="store_true")
    ap.add_argument("--output", default="auto", choices=("auto", "dvr", "demux"))
    ap.add_argument("--status-only", action="store_true")
    return ap

def parse_pids(s):
    return [int(p, 0) for p in s.replace(" ", "").split(",") if p]

def _sig(signum, frame):
    raise SystemExit(0)

def main():
    for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(s, _sig)
    try:
        a = make_parser().parse_args()
    except ArgError as e:
        log("ARG_ERROR", e)
        return 1
    dev = "/dev/dvb/adapter%d/" % a.adapter
    e2 = Enigma2()
    fe = taps = None
    try:
        log("BOX %s python %s" % (os.uname()[1], sys.version.split()[0]))
        fe = Frontend(dev, a.frontend, a.take_over, e2)
        log("frontend%d delivery systems: %s" % (a.frontend, fe.delsys()))
        log("READY")
        locked = False
        if a.freq is not None:
            if a.pol is None or a.sr is None:
                log("ARG_ERROR need FREQ POL SR")
                return 1
            locked = fe.tune(a)
        elif not a.control:
            log("ARG_ERROR need FREQ POL SR")
            return 1
        if a.status_only or (not locked and not a.control):
            return 0 if locked else 3
        taps = Taps(dev, a.demux, a.frontend, a.output)
        if locked:
            taps.set_pids(parse_pids(a.pids))
        return stream(a, fe, taps)
    finally:
        if taps:
            taps.close()
        if fe:
            fe.close()
        e2.restore()
        log("EXIT")

def stream(a, fe, taps):
    t0 = last_stat = last_input = time.time()
    nbytes = 0
    cmdbuf = b""
    while not a.seconds or time.time() - t0 < a.seconds:
        rlist = taps.readable() + ([0] if a.control else [])
        r, _, _ = select.select(rlist, [], [], 1.0)
        for fd in r:
            if fd == 0:
                d = os.read(0, 4096)
                if not d:
                    log("stdin closed")
                    return 0
                last_input = time.time()
                cmdbuf += d
                while b"\n" in cmdbuf:
                    line, cmdbuf = cmdbuf.split(b"\n", 1)
                    if command(line.decode("utf-8", "replace").strip(), fe, taps) == "quit":
                        return 0
                continue
            try:
                data = os.read(fd, 188 * 348)
            except OSError as e:
                if e.errno == errno.EOVERFLOW:
                    log("OVERFLOW")
                    continue
                if e.errno == errno.EAGAIN:
                    continue
                raise
            if data:
                try:
                    os.write(1, data)
                except OSError as e:
                    if e.errno == errno.EPIPE:
                        return 0
                    raise
                nbytes += len(data)
        now = time.time()
        if now - last_stat >= 1:
            log("STAT %s pkts=%d" % (fe.status_str(), nbytes // 188))
            last_stat = now
        if a.control and now - last_input > 20:
            log("no heartbeat for 20 s, exiting")
            return 0
    return 0

def command(line, fe, taps):
    if not line or line == "ping":
        return
    words = line.split(None, 1)
    try:
        if words[0] == "quit":
            return "quit"
        if words[0] == "pids":
            taps.set_pids(parse_pids(words[1] if len(words) > 1 else ""))
        elif words[0] == "tune":
            na = make_parser().parse_args(shlex.split(words[1]))
            if na.freq is None or na.pol is None or na.sr is None:
                raise ArgError("tune needs FREQ POL SR")
            taps.set_pids([])
            if fe.tune(na):
                taps.set_pids(parse_pids(na.pids))
        else:
            log("CMD_ERROR unknown command: %s" % words[0])
    except (ArgError, ValueError, IndexError, OSError) as e:
        log("CMD_ERROR %s" % e)


if __name__ == "__main__":
    sys.exit(main())
