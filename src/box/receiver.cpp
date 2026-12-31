#include "box/receiver.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>

#include "e2tune_py.h"

std::string TuneRequest::label() const {
	char b[64];
	snprintf(b, sizeof(b), "%g %c %g", freq_mhz, pol, sr_ks);
	std::string s = b;
	if (isi >= 0) s += " ISI " + std::to_string(isi);
	return s;
}

const char* box_phase_name(BoxPhase p) {
	switch (p) {
	case BoxPhase::Disconnected: return "Not connected";
	case BoxPhase::Connecting: return "Connecting";
	case BoxPhase::Ready: return "Connected";
	case BoxPhase::Tuning: return "Tuning";
	case BoxPhase::Locked: return "Locked";
	case BoxPhase::NoLock: return "No lock";
	case BoxPhase::Failed: return "Failed";
	}
	return "?";
}

Receiver::~Receiver() {
	quit_ = true;
	if (worker_.joinable()) worker_.join();
}

void Receiver::log(const std::string& s) {
	std::lock_guard lk(mtx_);
	log_.push_back(s);
	while (log_.size() > 2000) log_.pop_front();
}

std::vector<std::string> Receiver::drain_log() {
	std::lock_guard lk(mtx_);
	std::vector<std::string> v(log_.begin(), log_.end());
	log_.clear();
	return v;
}

BoxState Receiver::state() const {
	std::lock_guard lk(mtx_);
	BoxState s = st_;
	s.bytes_in = link_.bytes_in();
	return s;
}

void Receiver::set_phase(BoxPhase ph, const std::string& msg) {
	{
		std::lock_guard lk(mtx_);
		st_.phase = ph;
		if (!msg.empty() || ph == BoxPhase::Ready) st_.message = msg;
		if (ph != BoxPhase::Locked) st_.locked = false;
	}
	if (wake) wake();
}

void Receiver::connect(const SshParams& p, int frontend, int demux) {
	if (worker_running_) return;
	if (worker_.joinable()) worker_.join();
	{
		std::lock_guard lk(mtx_);
		st_ = BoxState {};
		st_.phase = BoxPhase::Connecting;
		last_pids_sent_.clear();
	}
	quit_ = false;
	worker_running_ = true;
	worker_ = std::thread(&Receiver::run, this, p, frontend, demux);
}

void Receiver::disconnect() { quit_ = true; }

void Receiver::send(const std::string& line) {
	if (link_.running()) link_.write(line + "\n");
}

static std::string pid_list(const std::set<uint16_t>& pids) {
	std::string s;
	for (auto p : pids) s += (s.empty() ? "" : ",") + std::to_string(p);
	return s;
}

void Receiver::tune(const TuneRequest& t, const std::set<uint16_t>& pids) {
	char b[256];
	snprintf(b, sizeof(b), "tune %.3f %c %.3f --sys %s --mod %s --fec %s --lnb %s", t.freq_mhz, t.pol, t.sr_ks,
	         t.sys.c_str(), t.mod.c_str(), t.fec.c_str(), t.lnb.c_str());
	std::string cmd = b;
	if (t.diseqc > 0) cmd += " --diseqc " + std::to_string(t.diseqc);
	if (t.isi >= 0) cmd += " --isi " + std::to_string(t.isi);
	if (t.pls_mode != "none") cmd += " --pls-mode " + t.pls_mode + " --pls-code " + std::to_string(t.pls_code);
	cmd += " --pids " + (pids.empty() ? std::string("0") : pid_list(pids));
	{
		std::lock_guard lk(mtx_);
		pending_tune_ = t;
		st_.phase = BoxPhase::Tuning;
		st_.locked = false;
		st_.message.clear();
		last_pids_sent_ = pids;
	}
	log("> " + cmd);
	send(cmd);
}

void Receiver::set_pids(const std::set<uint16_t>& pids) {
	{
		std::lock_guard lk(mtx_);
		if (pids == last_pids_sent_) return;
		last_pids_sent_ = pids;
	}
	send("pids " + pid_list(pids));
}

static bool starts(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }

void Receiver::on_line(const std::string& raw) {
	std::string line = starts(raw, "[e2tune] ") ? raw.substr(9) : raw;
	bool quiet = starts(line, "STAT ");
	if (!quiet) log("box: " + line);
	std::lock_guard lk(mtx_);
	if (starts(line, "BOX ")) st_.box = line.substr(4);
	else if (starts(line, "HOLDER ")) st_.holders.push_back(line.substr(7));
	else if (line.find(" is busy") != std::string::npos) st_.holders.clear();
	else if (starts(line, "ENIGMA2_STOPPING")) st_.message = "Stopping enigma2 to free the tuner...";
	else if (starts(line, "ENIGMA2_STOPPED")) st_.enigma2_stopped = true;
	else if (starts(line, "ENIGMA2_RESTARTING")) st_.enigma2_stopped = false;
	else if (starts(line, "READY")) {
		st_.phase = BoxPhase::Ready;
		st_.message.clear();
	} else if (starts(line, "TUNING")) {
		st_.phase = BoxPhase::Tuning;
		st_.message = line.substr(7);
	} else if (starts(line, "try ")) st_.message = line;
	else if (starts(line, "LOCK ")) {
		st_.phase = BoxPhase::Locked;
		st_.locked = true;
		st_.lock_desc = line.substr(5);
		st_.box_packets = 0;
		st_.tuned = pending_tune_;
		st_.tune_serial++;
	} else if (starts(line, "NO_LOCK")) {
		st_.phase = BoxPhase::NoLock;
		st_.locked = false;
		st_.message = "No lock - check the parameters (and the dish)";
	} else if (starts(line, "STAT ")) {
		const char* s = line.c_str();
		if (const char* p = strstr(s, "status=0x")) st_.fe_status = (int)strtol(p + 9, nullptr, 16);
		if (const char* p = strstr(s, "cnr=")) st_.cnr_db = p[4] == '-' && (p[5] == ' ' || !p[5]) ? NAN : atof(p + 4);
		if (const char* p = strstr(s, "snr=")) st_.snr_raw = atoi(p + 4);
		if (const char* p = strstr(s, "sig=")) st_.sig_raw = atoi(p + 4);
		if (const char* p = strstr(s, "pkts=")) st_.box_packets = strtoull(p + 5, nullptr, 10);
		bool lk2 = (st_.fe_status & 0x10) != 0;
		if (st_.phase == BoxPhase::Locked && !lk2) st_.message = "Lock lost";
		else if (st_.phase == BoxPhase::Locked && lk2 && st_.message == "Lock lost") st_.message.clear();
		st_.locked = lk2 && st_.phase == BoxPhase::Locked;
	} else if (starts(line, "PIDS")) {
		st_.pids.clear();
		std::stringstream ss(line.size() > 5 ? line.substr(5) : "");
		std::string tok;
		while (std::getline(ss, tok, ','))
			if (!tok.empty()) st_.pids.insert((uint16_t)atoi(tok.c_str()));
	} else if (starts(line, "FRONTEND_BUSY") || starts(line, "NO_PYTHON") || starts(line, "ARG_ERROR") ||
	           starts(line, "CMD_ERROR") || starts(line, "PID_ERROR"))
		st_.message = line;
}

void Receiver::run(SshParams p, int frontend, int demux) {
	std::string err;
	log("Connecting to " + p.user + "@" + p.host + ":" + std::to_string(p.port) + " ...");
	if (!link_.connect(p, err)) {
		log(err);
		set_phase(BoxPhase::Failed, err);
		worker_running_ = false;
		return;
	}
	log("SSH connected (" + link_.remote_banner() + ")");
	std::string out;
	int code = -1;
	// No SFTP needed (not every image has sftp-server): stream the script into cat
	if (!link_.exec("cat > /tmp/e2tune.py", kE2TunePy, out, code, err) || code != 0) {
		err = "could not copy the helper to /tmp/e2tune.py: " + (err.empty() ? "exit " + std::to_string(code) : err);
		log(err);
		link_.close();
		set_phase(BoxPhase::Failed, err);
		worker_running_ = false;
		return;
	}
	std::string cmd = "PY=$(command -v python3 || command -v python) || { echo '[e2tune] NO_PYTHON' >&2; exit 127; }; "
	                  "exec $PY -u /tmp/e2tune.py --take-over --control --frontend " +
	                  std::to_string(frontend) + " --demux " + std::to_string(demux);
	std::atomic<bool> exited {false};
	std::string exit_msg;
	bool ok = link_.start(
		cmd, [this](const uint8_t* d, size_t n) { if (ts_cb_) ts_cb_(d, n); },
		[this](const std::string& l) {
			on_line(l);
			if (on_lock && l.find("] LOCK ") != std::string::npos) on_lock();
			if (wake) wake();
		},
		[&](int code, const std::string& e) {
			char b[64];
			snprintf(b, sizeof(b), "helper exited (%d)", code);
			exit_msg = e.empty() ? b : e;
			exited = true;
		},
		err);
	if (!ok) {
		log(err);
		link_.close();
		set_phase(BoxPhase::Failed, err);
		worker_running_ = false;
		return;
	}
	auto last_ping = std::chrono::steady_clock::now();
	while (!exited) {
		if (quit_) {
			log("Disconnecting");
			link_.write("quit\n");
			// The helper restores enigma2 (detached) and exits
			for (int i = 0; i < 40 && !exited; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
			break;
		}
		auto now = std::chrono::steady_clock::now();
		if (now - last_ping > std::chrono::seconds(3)) {
			link_.write("ping\n");
			last_ping = now;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(100));
	}
	link_.close();
	log(exited ? exit_msg : "Disconnected");
	{
		std::lock_guard lk(mtx_);
		bool failed = st_.phase == BoxPhase::Connecting || (!quit_ && !exit_msg.empty() && exit_msg.find("(0)") == std::string::npos);
		std::string msg = st_.message;
		st_ = BoxState {};
		st_.phase = failed ? BoxPhase::Failed : BoxPhase::Disconnected;
		st_.message = failed ? (msg.empty() ? exit_msg : msg) : "";
	}
	worker_running_ = false;
	if (wake) wake();
}
