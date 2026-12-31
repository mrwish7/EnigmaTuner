#pragma once
#include <deque>
#include <functional>
#include <string>

#include "app/config.h"
#include "box/receiver.h"
#include "core/mux.h"

struct App {
	Config cfg;
	Receiver rx;
	Mux mux;
	BoxState box;                 // refreshed every frame
	uint32_t seen_serial = 0;
	std::deque<std::string> log;  // UI log (receiver + app)
	bool log_scroll = false;
	std::function<void()> wake;   // wake the UI loop (any thread)

	void init();
	void update();                // once per UI frame
	void connect();
	void disconnect();
	void tune(const TuneRequest& t);
	void add_log(const std::string& s);

	// ETI -> EDI
	void start_eti(uint16_t pid, int offset);
	EtiOutputSettings eti_defaults(uint16_t pid);
	std::map<uint16_t, EtiOutputSettings> eti_settings;
	bool set_output(std::string& err);
	// MPE CRC override for a PID of the transponder last tuned (remembered per transponder)
	void set_ignore_crc(uint16_t pid, bool on);
	void apply_ignore_crc(const TuneRequest& t);

private:
	double last_pid_push_ = 0;
};
