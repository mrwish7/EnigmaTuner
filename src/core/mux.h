#pragma once
// Everything decoded from the tuned mux: services (PAT/SDT/PMT), what each PID carries, IP streams
// in MPE (with SAP/SDP and forwarding) and ETI feeds converted to EDI. Also decides which PIDs the
// receiver should filter, since an Enigma2 box cannot deliver the whole transport stream.
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "dab/eti_output.h"
#include "ip/ip_streams.h"
#include "net/udp_out.h"
#include "ts/mpe.h"
#include "ts/psi.h"
#include "ts/sniff.h"

constexpr uint16_t SAP_PID = 4152;

struct CompView {
	EsInfo es;
	PidInfo info;
	bool seen = false;
	bool pinned = false, probing = false, eti = false;
};

struct ServiceView {
	ServiceInfo svc;
	std::vector<CompView> comps;
	bool data_service = false; // not TV / radio
};

struct MuxView {
	bool have_pat = false;
	int tsid = -1, onid = -1;
	double since_reset = 0;
	std::vector<ServiceView> services;
	std::vector<PidInfo> other_pids; // fetched PIDs not in any PMT (SAP, manual probes ...)
	std::vector<IpStream> streams;
	std::vector<SapEntry> sap;
	std::vector<EtiOutputStatus> eti;
	MpeExtractor::Stats mpe;
	std::set<uint16_t> wanted, pinned;
	std::set<uint16_t> ignore_crc;     // MPE PIDs decoded despite bad section CRCs
	size_t probes_active = 0, probes_queued = 0;
	uint64_t packets = 0;
	std::string out_iface, out_error;
};

class Mux {
public:
	Mux();
	void reset();                              // new tune: forget everything but settings
	void feed(const uint8_t* d, size_t n);     // raw transport stream bytes from the receiver
	void tick();                               // ~1 Hz: rates, probe scheduling
	std::set<uint16_t> wanted_pids();
	MuxView view();

	void probe(uint16_t pid, double secs = 5);
	void pin(uint16_t pid, bool on);
	void set_forward(const std::string& dest, bool on);
	// MPE PIDs whose section CRCs are known to be wrong: decode them anyway (IPv4 header checksums
	// are still checked). A setting: kept by reset().
	void set_ignore_crc(uint16_t pid, bool on);
	void set_ignore_crc_pids(const std::set<uint16_t>& pids);
	std::set<uint16_t> ignore_crc_pids();
	std::set<std::string> forward_rules();
	void set_forward_rules(const std::set<std::string>& r);
	bool set_output(const std::string& iface, int ttl, std::string& err);

	void add_eti(uint16_t pid, int offset, const EtiOutputSettings& s);
	void remove_eti(uint16_t pid);
	void apply_eti(uint16_t pid, const EtiOutputSettings& s);
	bool record_eti(uint16_t pid, const std::string& path, std::string& err);
	void stop_record_eti(uint16_t pid);
	bool has_eti(uint16_t pid);

	bool auto_probe = true;
	int max_filters = 48;
	double probe_secs = 4;
	int max_auto_keep = 16;  // MPE PIDs kept automatically after a probe finds them

private:
	void on_packet(const uint8_t* p, double now);
	void schedule(double now);
	double now() const;

	mutable std::mutex mtx_;
	std::unique_ptr<PsiParser> psi_;
	PidSniffer sniff_;
	MpeExtractor mpe_;
	IpStreams ip_;
	UdpOut out_;
	std::string out_error_;
	std::map<uint16_t, std::unique_ptr<EtiOutput>> eti_;
	std::set<uint16_t> pinned_;
	std::set<uint16_t> unpinned_;        // Keep turned off by the user: not auto-kept again
	std::map<uint16_t, double> probes_;  // pid -> end time
	std::deque<std::pair<uint16_t, double>> probe_queue_;
	std::set<uint16_t> probed_;          // ever probed (auto-probe once)
	uint64_t psi_rev_ = 0;
	std::vector<uint8_t> rest_;
	double reset_at_ = 0, last_tick_ = 0;
	uint64_t packets_ = 0;
};
