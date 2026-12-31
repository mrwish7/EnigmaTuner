// Headless test modes (stdout):
//   EnigmaTuner --test-file <capture.ts> [--write-eti <pid> <out.eti>]
//       decode a recorded transport stream: services, PID contents, ETI feeds (FIC labels), MPE streams
//   EnigmaTuner --test-box <freq> <pol> <sr> [--sys auto|s|s2] [--secs N] [--eti] [--fwd] [--host h] [--password p]
//       connect to the receiver in the config (or --host/--password), tune, decode for N seconds and report;
//       --eti starts ETI->EDI on every ETI feed found, --fwd forwards every IP stream
#include <chrono>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "app/app.h"

#ifdef _WIN32
#include <windows.h>
#endif

static void attach_console() {
#ifdef _WIN32
	// GUI-subsystem exe: use the inherited stdout (pipe/file) or the parent console
	HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
	if (h == nullptr || h == INVALID_HANDLE_VALUE || GetFileType(h) == FILE_TYPE_UNKNOWN) {
		if (AttachConsole(ATTACH_PARENT_PROCESS)) {
			freopen("CONOUT$", "w", stdout);
			freopen("CONOUT$", "w", stderr);
		}
	}
#endif
	setvbuf(stdout, nullptr, _IONBF, 0);
}

static void print_view(const MuxView& v) {
	printf("\n== PAT %s tsid=%d onid=%d, %zu services, %llu packets\n", v.have_pat ? "yes" : "NO", v.tsid, v.onid,
	       v.services.size(), (unsigned long long)v.packets);
	for (auto& s : v.services) {
		printf("  SID %5u  %-22s %-10s %-12s PMT %u%s\n", s.svc.sid, s.svc.display_name().c_str(), s.svc.provider.c_str(),
		       service_type_name(s.svc.service_type), s.svc.pmt_pid, s.svc.have_pmt ? "" : " (no PMT yet)");
		for (auto& c : s.comps)
			printf("      pid %5u type 0x%02x %-14s %s%s\n", c.es.pid, c.es.stream_type, c.es.codec.c_str(),
			       c.seen ? c.info.describe().c_str() : "-", c.seen ? (" " + std::to_string((int)c.info.rate_kbps) + " kbit/s").c_str() : "");
	}
	for (auto& [pid, n] : v.mpe.bad_crc_pids)
		printf("  MPE pid %u: %llu bad-CRC sections%s\n", pid, (unsigned long long)n, v.ignore_crc.count(pid) ? " (CRC ignored)" : "");
	for (auto& p : v.other_pids) printf("  other pid %u: %s, %llu packets\n", p.pid, p.describe().c_str(), (unsigned long long)p.packets);
	for (auto& e : v.eti) {
		printf("  ETI pid %u %s: %s, bit offset %d%s, %llu ETI-NI frames (%llu bad), %u sub-channels, %llu resyncs, CC errors %llu\n",
		       e.pid, e.offset == ETI_INPUT_V11 ? "(V.11)" : "(G.704)", e.na.synced ? "synced" : "NOT SYNCED", e.na.bit_offset, e.na.inverted ? " inverted" : "",
		       (unsigned long long)e.eti_frames, (unsigned long long)e.eti_errors, e.nst, (unsigned long long)e.na.resyncs,
		       (unsigned long long)e.cc_errors);
		printf("      ensemble \"%s\" (EId 0x%04X), FIBs %llu (%llu bad CRC), TCP %s:%d clients %d, UDP %llu %s\n",
		       e.ensemble.c_str(), e.eid & 0xffff, (unsigned long long)e.fibs, (unsigned long long)e.bad_fibs,
		       e.tcp_running ? "on" : "off", e.settings.tcp_port, e.tcp_clients, (unsigned long long)e.udp_packets,
		       e.error.c_str());
		for (auto& [sid, l] : e.services) printf("        SId 0x%04X  %s\n", sid, l.c_str());
	}
	for (auto& s : v.streams)
		printf("  IP pid %u %s:%u -> %s  %-8s %-16s %6.1f kbit/s %llu pkts%s%s\n", s.pid, s.src.c_str(), s.sport,
		       s.dest.c_str(), s.kind.c_str(), s.name.c_str(), s.rate_kbps, (unsigned long long)s.packets,
		       s.forward ? (" fwd " + std::to_string(s.fwd_packets)).c_str() : "", s.fwd_error.empty() ? "" : (" ERR " + s.fwd_error).c_str());
	for (auto& a : v.sap)
		printf("  SAP %-14s %-22s X-PID %d %s%s\n", a.name.c_str(), a.dest.c_str(), a.xpid, a.codec.c_str(), a.receiving ? " (receiving)" : "");
}

static int test_file(int argc, char** argv) {
	const char* path = argv[2];
	int eti_pid = -1;
	const char* eti_out = nullptr;
	std::set<uint16_t> ignore_crc;
	for (int i = 3; i < argc; ++i)
		if (!strcmp(argv[i], "--write-eti") && i + 2 < argc) {
			eti_pid = atoi(argv[++i]);
			eti_out = argv[++i];
		} else if (!strcmp(argv[i], "--ignore-crc") && i + 1 < argc)
			ignore_crc.insert((uint16_t)atoi(argv[++i]));
	FILE* f = fopen(path, "rb");
	if (!f) {
		printf("cannot open %s\n", path);
		return 1;
	}
	auto run = [&](Mux& mux) {
		fseek(f, 0, SEEK_SET);
		std::vector<uint8_t> buf(188 * 2000);
		size_t n;
		while ((n = fread(buf.data(), 1, buf.size(), f)) > 0) mux.feed(buf.data(), n);
		mux.tick();
	};
	// pass 1: what does each PID carry; pass 2: decode again with ETI outputs on every ETI feed
	std::map<uint16_t, int> eti;
	{
		Mux probe;
		probe.set_ignore_crc_pids(ignore_crc);
		run(probe);
		auto v = probe.view();
		for (auto& s : v.services)
			for (auto& c : s.comps)
				if (is_eti(c.info.content)) eti[c.es.pid] = c.info.eti_offset;
		for (auto& p : v.other_pids)
			if (is_eti(p.content)) eti[p.pid] = p.eti_offset;
	}
	Mux mux;
	mux.set_ignore_crc_pids(ignore_crc);
	std::string err;
	mux.set_output("127.0.0.1", 1, err);
	for (auto& [pid, off] : eti) {
		EtiOutputSettings es;
		es.tcp = false;
		mux.add_eti(pid, off, es);
		if ((int)pid == eti_pid && eti_out && !mux.record_eti(pid, eti_out, err)) printf("record: %s\n", err.c_str());
	}
	run(mux);
	fclose(f);
	if (eti_out) mux.stop_record_eti((uint16_t)eti_pid);
	print_view(mux.view());
	return 0;
}

static int test_box(int argc, char** argv) {
	App app;
	app.init();
	app.cfg.read_only = true;
	TuneRequest t = app.cfg.tune;
	t.freq_mhz = atof(argv[2]);
	t.pol = argv[3][0];
	t.sr_ks = atof(argv[4]);
	t.sys = "auto";
	t.mod = t.fec = "auto";
	double secs = 15;
	bool eti = false, fwd = false;
	for (int i = 5; i < argc; ++i) {
		std::string a = argv[i];
		if (a == "--sys" && i + 1 < argc) t.sys = argv[++i];
		else if (a == "--secs" && i + 1 < argc) secs = atof(argv[++i]);
		else if (a == "--isi" && i + 1 < argc) t.isi = atoi(argv[++i]);
		else if (a == "--pls" && i + 1 < argc) { // mode:code, e.g. gold:131070
			std::string v = argv[++i];
			auto c = v.find(':');
			t.pls_mode = v.substr(0, c);
			t.pls_code = c == std::string::npos ? 0 : atoi(v.c_str() + c + 1);
		}
		else if (a == "--eti") eti = true;
		else if (a == "--fwd") fwd = true;
		else if (a == "--host" && i + 1 < argc) app.cfg.ssh.host = argv[++i];
		else if (a == "--password" && i + 1 < argc) app.cfg.ssh.password = argv[++i];
		else if (a == "--iface" && i + 1 < argc) {
			app.cfg.out_iface = argv[++i];
			std::string err;
			if (!app.set_output(err)) printf("output: %s\n", err.c_str());
		}
		else if (a == "--probe" && i + 1 < argc) app.mux.probe((uint16_t)atoi(argv[++i]), 1e9);
	}
	auto flush_log = [&] {
		for (auto& l : app.log) printf("%s\n", l.c_str());
		app.log.clear();
	};
	app.connect();
	auto t0 = std::chrono::steady_clock::now();
	auto elapsed = [&] { return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(); };
	bool tuned = false, locked_at_set = false, eti_done = false;
	double locked_at = 0;
	std::vector<uint16_t> extra_probes, ignore_crc;
	for (int i = 5; i < argc; ++i)
		if (!strcmp(argv[i], "--ignore-crc") && i + 1 < argc) ignore_crc.push_back((uint16_t)atoi(argv[i + 1]));
	for (int i = 5; i < argc; ++i)
		if (!strcmp(argv[i], "--probe") && i + 1 < argc) extra_probes.push_back((uint16_t)atoi(argv[i + 1]));
	while (elapsed() < 120) {
		app.update();
		flush_log();
		if (!tuned && app.box.phase == BoxPhase::Ready) {
			app.tune(t);
			tuned = true;
		}
		if (app.box.phase == BoxPhase::Failed || (tuned && app.box.phase == BoxPhase::NoLock)) break;
		if (app.box.phase == BoxPhase::Locked && !locked_at_set) {
			locked_at = elapsed();
			locked_at_set = true;
			for (auto p : extra_probes) app.mux.probe(p, 1e9);
			for (auto p : ignore_crc) app.mux.set_ignore_crc(p, true);
		}
		if (locked_at_set) {
			double since = elapsed() - locked_at;
			if (eti && !eti_done && since > 6) {
				for (auto& s : app.mux.view().services)
					for (auto& c : s.comps)
						if (is_eti(c.info.content)) app.start_eti(c.es.pid, c.info.eti_offset);
				eti_done = true;
			}
			if (fwd && since > 3) { // every stream as it appears
				auto v = app.mux.view();
				for (auto& s : v.streams)
					if (!s.forward && s.kind != "SAP") app.mux.set_forward(s.dest, true);
				for (auto& s : v.sap)
					if (!s.forward) app.mux.set_forward(s.dest, true);
			}
			if (since > secs) break;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(100));
	}
	auto bs = app.box;
	printf("\n== box: %s %s, lock \"%s\", status 0x%02x snr %d sig %d, %llu bytes over SSH, filters %zu, enigma2 %s\n",
	       box_phase_name(bs.phase), bs.message.c_str(), bs.lock_desc.c_str(), bs.fe_status, bs.snr_raw, bs.sig_raw,
	       (unsigned long long)bs.bytes_in, bs.pids.size(), bs.enigma2_stopped ? "stopped" : "running");
	print_view(app.mux.view());
	if (fwd) app.mux.set_forward_rules({}); // test forwarding is not kept in the config (saved by update())
	app.disconnect();
	for (int i = 0; i < 60 && app.rx.active(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
	app.update();
	flush_log();
	return 0;
}

// Returns -1 when no CLI mode was requested (run the GUI)
int run_cli(int argc, char** argv) {
	if (argc >= 3 && !strcmp(argv[1], "--test-file")) {
		attach_console();
		return test_file(argc, argv);
	}
	if (argc >= 5 && !strcmp(argv[1], "--test-box")) {
		attach_console();
		return test_box(argc, argv);
	}
	return -1;
}
