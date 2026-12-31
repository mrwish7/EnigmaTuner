#pragma once
// The Enigma2 receiver: copies e2tune.py to it over SSH and drives it (take the tuner, tune with raw
// parameters, choose PIDs). Transport stream packets arrive through the TS callback.
#include <atomic>
#include <cmath>
#include <deque>
#include <functional>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "ssh/ssh_channel.h"

struct TuneRequest {
	double freq_mhz = 0;
	char pol = 'H';            // H V L R
	double sr_ks = 0;
	std::string sys = "auto";  // auto s s2
	std::string mod = "auto";  // auto qpsk 8psk 16apsk 32apsk
	std::string fec = "auto";  // auto 1/2 2/3 ...
	std::string lnb = "universal"; // or a single LOF in MHz
	int diseqc = 0;            // 0 = none, 1-4 committed port
	int isi = -1;              // DVB-S2 input stream id, -1 = none
	std::string pls_mode = "none"; // DVB-S2 physical layer scrambling: none root gold combo
	int pls_code = 0;
	std::string label() const; // "11425 H 27500", "12564 V 35291 ISI 11"
};

enum class BoxPhase { Disconnected, Connecting, Ready, Tuning, Locked, NoLock, Failed };
const char* box_phase_name(BoxPhase p);

struct BoxState {
	BoxPhase phase = BoxPhase::Disconnected;
	std::string message;            // last error / progress line
	std::string box;                // hostname and python version reported by the helper
	bool enigma2_stopped = false;
	bool locked = false;
	int fe_status = 0;
	int snr_raw = -1, sig_raw = -1; // legacy FE_READ_SNR / FE_READ_SIGNAL_STRENGTH (16 bit)
	double cnr_db = NAN;            // DVBv5 statistics, when the driver has them
	std::string lock_desc;          // "11425.000 H 27500 S QPSK auto"
	uint64_t box_packets = 0;       // TS packets sent by the box since tuning
	uint64_t bytes_in = 0;          // bytes received over SSH
	std::set<uint16_t> pids;        // filters active on the box
	std::vector<std::string> holders;
	uint32_t tune_serial = 0;       // +1 on every lock (consumers reset their state)
	TuneRequest tuned;              // the parameters of the current lock
};

class Receiver {
public:
	using TsFn = std::function<void(const uint8_t* p, size_t n)>;
	~Receiver();
	void set_ts_callback(TsFn f) { ts_cb_ = std::move(f); }
	std::function<void()> wake; // called (any thread) when state changes
	std::function<void()> on_lock; // on the I/O thread, before any packet of the new lock

	void connect(const SshParams& p, int frontend, int demux);
	void disconnect();          // the helper exits and restarts enigma2 if it stopped it
	bool active() const { return worker_running_; }
	void tune(const TuneRequest& t, const std::set<uint16_t>& pids);
	void set_pids(const std::set<uint16_t>& pids);
	BoxState state() const;
	std::vector<std::string> drain_log();

private:
	void run(SshParams p, int frontend, int demux);
	void on_line(const std::string& line);
	void set_phase(BoxPhase ph, const std::string& msg = {});
	void log(const std::string& s);
	void send(const std::string& line);

	SshLink link_;
	TsFn ts_cb_;
	std::thread worker_;
	std::atomic<bool> worker_running_ {false};
	std::atomic<bool> quit_ {false};
	mutable std::mutex mtx_;
	BoxState st_;
	TuneRequest pending_tune_;
	std::deque<std::string> log_;
	std::set<uint16_t> last_pids_sent_;
};
