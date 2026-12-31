#pragma once
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "ts/section.h"

// Minimal PAT / PMT / SDT parser for building a service list.

enum class EsKind { Video, Audio, Subtitle, Teletext, Data, Other };
const char* es_kind_name(EsKind k);

struct EsInfo {
	uint16_t pid = 0;
	uint8_t stream_type = 0;
	EsKind kind = EsKind::Other;
	std::string codec;     // "H.264", "AC-3", ...
	std::string lang;      // ISO 639
};

struct ServiceInfo {
	uint16_t sid = 0;
	uint16_t pmt_pid = 0;
	bool in_pat = false;
	bool have_pmt = false;
	bool have_sdt = false;
	std::string name;
	std::string provider;
	uint8_t service_type = 0;
	bool free_ca_mode = false;  // SDT says scrambled
	bool ca_in_pmt = false;     // CA descriptor present
	uint16_t pcr_pid = 0x1fff;
	std::vector<EsInfo> es;

	bool is_tv() const;
	bool is_radio() const;
	std::string display_name() const;
	std::set<uint16_t> pids() const;  // PMT, PCR and all ES pids
};

const char* service_type_name(uint8_t t);
std::string dvb_text(const uint8_t* p, size_t len);

class PsiParser {
public:
	// Feed a TS packet (any PID); PAT/PMT/SDT are recognised.
	void feed(const uint8_t* pkt);

	// PIDs that must be filtered for the parser to work (PAT, SDT, known PMTs)
	std::set<uint16_t> wanted_pids() const;

	std::vector<ServiceInfo> services() const;
	bool service(uint16_t sid, ServiceInfo& out) const;
	uint64_t revision() const { return revision_; }
	int tsid() const;
	int onid() const;

private:
	void on_pat(const uint8_t* s, size_t len);
	void on_pmt(const uint8_t* s, size_t len);
	void on_sdt(const uint8_t* s, size_t len);

	mutable std::mutex mtx_;
	std::map<uint16_t, SectionAssembler> asm_;
	std::map<uint16_t, ServiceInfo> services_;
	std::map<uint16_t, uint16_t> pmt_pids_;   // pmt pid -> sid
	std::map<uint16_t, int> pmt_versions_;    // sid -> version
	int tsid_ = -1, onid_ = -1;
	int pat_version_ = -1;
	std::map<int, int> sdt_versions_;         // section number -> version
	uint64_t revision_ = 0;
};
