#pragma once
// One ETI-NA feed carried in a TS PID, converted to ETI-NI and then to EDI:
// TCP server (eti2edi compatible: AF packets back to back) and/or UDP (AF or PFT fragments).
#include <cstdint>
#include <cstdio>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "dab/edi.h"
#include "dab/eti.h"
#include "dab/na2ni.h"
#include "dab/v11.h"
#include "net/tcp_server.h"
#include "net/udp_out.h"

struct EtiOutputSettings {
	bool tcp = true;
	int tcp_port = 0;
	bool udp = false;
	std::string udp_dest;  // group:port
	bool pft = true;       // fragment AF packets for UDP (keeps datagrams under the MTU)
	bool fic = true;       // include the FIC in the deti tag
};

struct EtiOutputStatus {
	uint16_t pid = 0;
	int offset = 12;              // ETI_INPUT_V11: ETI-NI V.11 input (na.synced / frames still filled)
	NaToNi::Stats na;
	uint64_t eti_frames = 0, eti_errors = 0;
	uint8_t nst = 0, mode = 0;
	std::string ensemble;
	int eid = -1;
	std::vector<std::pair<uint32_t, std::string>> services;
	uint64_t fibs = 0, bad_fibs = 0;
	uint64_t cc_errors = 0;
	int tcp_clients = 0;
	bool tcp_running = false;
	uint64_t udp_packets = 0;
	std::string error;     // last output error
	std::string recording; // file being recorded to
	uint64_t recorded = 0;
	EtiOutputSettings settings;
};

class EtiOutput {
public:
	// offset: payload offset of the G.704 ETI-NA stream, or ETI_INPUT_V11 for ETI-NI V.11
	EtiOutput(uint16_t pid, int offset) : pid_(pid), offset_(offset) {}
	~EtiOutput();
	uint16_t pid() const { return pid_; }
	void feed_ts(const uint8_t* pkt, UdpOut& udp);
	void apply(const EtiOutputSettings& s); // (re)starts the TCP server as needed
	bool record(const std::string& path, std::string& err);
	void stop_recording();
	EtiOutputStatus status() const;
	// Offline / test: frames go here as well when set
	std::function<void(const uint8_t* eti_ni)> on_frame;

private:
	void on_eti(const uint8_t* ni, UdpOut& udp);
	uint16_t pid_;
	int offset_;
	int last_cc_ = -1;
	uint64_t cc_errors_ = 0;
	NaToNi na_;
	EtiNiV11 v11_;
	FicLabels fic_;
	uint8_t fcth_ = 0, prev_fct_ = 0xff;
	uint16_t af_seq_ = 0;
	uint64_t eti_frames_ = 0, eti_errors_ = 0;
	uint8_t nst_ = 0, mode_ = 0;
	EtiOutputSettings set_;
	TcpServer tcp_;
	PftFragmenter pft_;
	sockaddr_in udp_to_ {};
	bool udp_ok_ = false;
	uint64_t udp_packets_ = 0;
	std::string error_;
	FILE* rec_ = nullptr;
	std::string rec_path_;
	uint64_t recorded_ = 0;
	std::vector<uint8_t> af_;
};
