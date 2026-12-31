#include "app/app.h"

#include <chrono>
#include <ctime>

static double mono_now() {
	return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

void App::add_log(const std::string& s) {
	char ts[16];
	time_t t = time(nullptr);
	strftime(ts, sizeof(ts), "%H:%M:%S ", localtime(&t));
	log.push_back(ts + s);
	while (log.size() > 3000) log.pop_front();
	log_scroll = true;
}

void App::init() {
	cfg.load();
	mux.auto_probe = cfg.auto_probe;
	mux.set_forward_rules(cfg.forward_rules);
	std::string err;
	if (!set_output(err)) add_log("Output interface: " + err);
	rx.set_ts_callback([this](const uint8_t* d, size_t n) { mux.feed(d, n); });
	rx.on_lock = [this] { mux.reset(); };
	rx.wake = [this] {
		if (wake) wake();
	};
}

bool App::set_output(std::string& err) { return mux.set_output(cfg.out_iface, cfg.ttl, err); }

void App::connect() {
	cfg.save();
	mux.reset();
	seen_serial = 0;
	rx.connect(cfg.ssh, cfg.frontend, cfg.demux);
}

void App::disconnect() { rx.disconnect(); }

void App::tune(const TuneRequest& t) {
	cfg.tune = t;
	cfg.remember(t);
	cfg.save();
	mux.reset(); // outputs belong to the mux they were started on
	eti_settings.clear();
	apply_ignore_crc(t);
	rx.tune(t, {0x00, 0x11, SAP_PID});
}

void App::apply_ignore_crc(const TuneRequest& t) {
	std::set<uint16_t> pids;
	std::string prefix = t.label() + "/";
	for (auto& e : cfg.ignore_crc)
		if (e.rfind(prefix, 0) == 0) pids.insert((uint16_t)atoi(e.c_str() + prefix.size()));
	mux.set_ignore_crc_pids(pids);
}

void App::set_ignore_crc(uint16_t pid, bool on) {
	// the transponder actually tuned (the tune panel edits cfg.tune before Tune is pressed)
	std::string label = box.phase == BoxPhase::Locked ? box.tuned.label() : cfg.tune.label();
	std::string key = label + "/" + std::to_string(pid);
	if (on) cfg.ignore_crc.insert(key);
	else cfg.ignore_crc.erase(key);
	cfg.save();
	mux.set_ignore_crc(pid, on);
	add_log(std::string("MPE PID ") + std::to_string(pid) + (on ? ": ignoring section CRCs (" : ": checking section CRCs (") +
	        label + ")");
}

EtiOutputSettings App::eti_defaults(uint16_t pid) {
	if (auto it = eti_settings.find(pid); it != eti_settings.end()) return it->second;
	// next free port from the base
	int port = cfg.eti_tcp_base;
	for (bool clash = true; clash;) {
		clash = false;
		for (auto& [p, s] : eti_settings)
			if (s.tcp_port == port) {
				++port;
				clash = true;
			}
	}
	EtiOutputSettings s;
	s.tcp = true;
	s.tcp_port = port;
	s.udp = false;
	s.udp_dest = cfg.eti_udp_group + ":" + std::to_string(port);
	s.pft = cfg.eti_pft;
	return s;
}

void App::start_eti(uint16_t pid, int offset) {
	EtiOutputSettings s = eti_defaults(pid);
	eti_settings[pid] = s;
	mux.add_eti(pid, offset == -1 ? 12 : offset, s); // -1: not known, 12 is the usual G.704 offset
	add_log("ETI PID " + std::to_string(pid) + (offset == ETI_INPUT_V11 ? " (ETI-NI V.11)" : " (ETI-NA G.704)") +
	        " -> EDI on TCP port " + std::to_string(s.tcp_port));
}

void App::update() {
	for (auto& l : rx.drain_log()) add_log(l);
	box = rx.state();
	if (box.tune_serial != seen_serial && box.phase == BoxPhase::Locked) seen_serial = box.tune_serial;
	mux.tick();
	double t = mono_now();
	if (box.phase == BoxPhase::Locked && t - last_pid_push_ > 0.25) {
		rx.set_pids(mux.wanted_pids());
		last_pid_push_ = t;
	}
	auto rules = mux.forward_rules();
	if (rules != cfg.forward_rules) {
		cfg.forward_rules = rules;
		cfg.save();
	}
}
