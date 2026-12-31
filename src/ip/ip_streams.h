#pragma once
// IP streams decoded from MPE: what they are (SAP, EDI, RTP, TS, UDP), SAP/SDP announcements, and
// forwarding of UDP payloads to their original group:port from a local interface.
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "net/udp_out.h"

struct IpStream {
	std::string key;       // pid|src|dst|port
	std::string dest;      // dst:port (forwarding rule key)
	uint16_t pid = 0;
	std::string src, dst;
	uint16_t sport = 0, dport = 0;
	bool multicast = false;
	std::string kind;      // "SAP", "EDI AF", "RTP", "MPEG-TS", "UDP" ...
	std::string name;      // from SAP/SDP
	std::string codec;
	uint64_t packets = 0, bytes = 0;
	double rate_kbps = 0, age_s = 0;
	bool forward = false;
	uint64_t fwd_packets = 0;
	std::string fwd_error;
	int sap_count = 0;     // SAP stream: announcements seen on it
};

struct SapEntry {
	std::string key;
	std::string origin;
	std::string name, info;
	std::string dest;      // group:port of the first media
	int xpid = -1;         // a=X-PID
	std::string codec;
	std::string text;      // announcement as received
	uint64_t count = 0;
	double age_s = 0;
	bool receiving = false; // its destination is in the stream list
	bool forward = false;
};

class IpStreams {
public:
	// with the session lock held
	void on_datagram(uint16_t pid, const uint8_t* ip, size_t len, double now, UdpOut& out);
	void set_forward(const std::string& dest, bool on);
	bool forwarding(const std::string& dest) const { return rules_.count(dest) != 0; }
	const std::set<std::string>& rules() const { return rules_; }
	void set_rules(const std::set<std::string>& r) { rules_ = r; }
	std::vector<IpStream> streams(double now) const;
	std::vector<SapEntry> sap(double now) const;
	std::set<uint16_t> wanted_pids() const; // PIDs that must be fetched for the forwarding rules
	void tick(double dt);
	void clear();
	uint64_t datagrams() const { return datagrams_; }

private:
	void on_sap(const uint8_t* p, size_t len, const std::string& src, double now);
	struct S {
		IpStream info;
		uint64_t last_bytes = 0;
		double last_seen = 0;
	};
	std::map<std::string, S> streams_;
	struct A {
		SapEntry e;
		double last_seen = 0;
	};
	std::map<std::string, A> sap_;
	std::set<std::string> rules_;
	uint64_t datagrams_ = 0;
};

// One <name>_<group>_<port>.sdp per announcement (line endings normalised to CRLF). Returns count.
int save_sdp_files(const std::vector<SapEntry>& anns, const std::string& dir, std::string& err);
