#pragma once
// What a PID carries, worked out from its packets: PES, MPE / other sections, ETI-NA (G.704), ...
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

enum class PidContent { Unknown, Scrambled, Pes, Mpe, Sections, EtiNa, EtiNiV11, Raw };
// DAB ETI in either form (G.704 ETI-NA, or ETI-NI frames as payload units "V.11")
inline bool is_eti(PidContent c) { return c == PidContent::EtiNa || c == PidContent::EtiNiV11; }

struct PidInfo {
	uint16_t pid = 0;
	uint64_t packets = 0, scrambled = 0, pusi = 0, pes_starts = 0, tei = 0, cc_errors = 0;
	std::set<uint8_t> table_ids;
	int pes_stream_id = -1;
	int eti_offset = -1;       // payload offset where the G.704 stream starts (12 on most feeds);
	                           // ETI_INPUT_V11 for ETI-NI V.11 (what EtiOutput takes as its input)
	bool eti_inverted = false;
	PidContent content = PidContent::Unknown;
	double rate_kbps = 0;
	double first_seen = 0, last_seen = 0;
	std::string describe() const; // "ETI-NA (G.704), offset 12", "MPE", "PES audio" ...

	// internal
	int last_cc = -1;
	uint64_t last_bytes = 0, bytes = 0;
	std::vector<uint8_t> sample[2]; // payload bytes at offsets 12 and 0, for the ETI check
	bool eti_checked = false;
	std::vector<uint8_t> v11_buf;   // start of a payload unit, for the ETI-NI header check
	bool v11_collect = false;
	int v11_good = 0, v11_bad = 0;
};

class PidSniffer {
public:
	void feed(const uint8_t* pkt, double now);
	void tick(double now, double dt); // rates
	void clear() { pids_.clear(); }
	const std::map<uint16_t, PidInfo>& pids() const { return pids_; }
	const PidInfo* find(uint16_t pid) const {
		auto it = pids_.find(pid);
		return it == pids_.end() ? nullptr : &it->second;
	}

private:
	void classify(PidInfo& p);
	std::map<uint16_t, PidInfo> pids_;
};
