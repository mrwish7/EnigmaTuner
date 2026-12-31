#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "ts/section.h"

// Multi-Protocol Encapsulation (EN 301 192 §7): IP datagrams in DSM-CC private
// sections (table id 0x3E). Approach follows DecSAT's MpeExtractor: any unscrambled,
// non-PES PID whose sections start with table id 0x3E is taken up automatically.

struct IpInfo {
	int version = 0;
	uint8_t proto = 0;          // 17 = UDP
	uint8_t src[16] {}, dst[16] {};
	uint16_t sport = 0, dport = 0;
	size_t total_len = 0;       // IP datagram length
	size_t payload_off = 0;     // offset of the UDP payload (or L4 payload)
	size_t payload_len = 0;
	bool is_fragment = false;   // IPv4 fragment (MF set or offset != 0)
	uint16_t frag_id = 0;
	uint16_t frag_off = 0;      // bytes
	bool more_frags = false;
	size_t ihl = 0;

	std::string src_str() const;
	std::string dst_str() const;
	bool is_multicast() const;
};

bool parse_ip(const uint8_t* p, size_t len, IpInfo& out);
const char* ip_proto_name(uint8_t proto);

class MpeExtractor {
public:
	// pid, complete IP datagram (fragments already reassembled)
	using Callback = std::function<void(uint16_t pid, const uint8_t* ip, size_t len)>;

	// When 'forced' is non-empty, those PIDs are treated as MPE without detection.
	void set_forced_pids(const std::set<uint16_t>& pids) { forced_ = pids; }
	// Decode sections whose CRC fails (some uplinks send wrong CRCs); IPv4 header
	// checksums are then verified instead.
	void set_ignore_crc(bool on) { ignore_crc_ = on; }
	// The same for some PIDs only (a per-feed override)
	void set_ignore_crc_pids(const std::set<uint16_t>& pids) { ignore_pids_ = pids; }
	const std::set<uint16_t>& ignore_crc_pids() const { return ignore_pids_; }
	bool ignore_crc() const { return ignore_crc_; }
	void feed(const uint8_t* pkt, const Callback& cb);
	void reset();

	struct Stats {
		std::map<uint16_t, uint64_t> pids; // MPE pid -> datagrams
		uint64_t sections = 0;
		uint64_t datagrams = 0;
		uint64_t bad_crc = 0;
		uint64_t skipped = 0;              // scrambled / multi-section / non-IP
		uint64_t reassembled = 0;
		uint64_t bad_crc_used = 0;         // bad-CRC sections decoded (ignore CRC mode)
		std::map<uint16_t, uint64_t> bad_crc_pids;
	};
	const Stats& stats() const { return stats_; }

private:
	void on_section(uint16_t pid, const uint8_t* s, size_t len, bool crc_ok, const Callback& cb);
	void deliver(uint16_t pid, const uint8_t* ip, size_t len, bool crc_ok, const Callback& cb);
	bool ignore_crc_ = false;
	std::set<uint16_t> ignore_pids_;

	std::map<uint16_t, SectionAssembler> asm_;
	std::set<uint16_t> not_mpe_;
	std::set<uint16_t> forced_;
	Stats stats_;

	// IPv4 reassembly
	struct Frag {
		std::vector<uint8_t> data;      // payload bytes, indexed by offset
		std::vector<bool> have;
		size_t total = 0;               // known once the last fragment arrived
		std::vector<uint8_t> header;    // header of the first fragment
		uint64_t seq = 0;
	};
	std::map<std::string, Frag> frags_;
	uint64_t seq_ = 0;
};
