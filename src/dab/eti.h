#pragma once
// ETI-NI frame parsing (ETSI EN 300 799) and FIC label decoding (ETSI EN 300 401 FIG 1/0, 1/1).
#include <cstdint>
#include <map>
#include <string>

constexpr size_t ETI_NI_SIZE = 6144;
constexpr int ETI_MAX_SUBCH = 64;

struct EtiFrame {
	uint8_t err = 0;        // SYNC byte 0 (0xFF = no error)
	uint8_t fct = 0;        // frame counter 0-249
	uint8_t fp = 0;         // frame phase 0-7
	uint8_t mid = 0;        // mode id: 1=I 2=II 3=III 0=IV (mode III has a 128-byte FIC, the others 96)
	bool ficf = false;
	uint8_t nst = 0;        // number of sub-channels
	uint16_t dflc = 0;      // derived frame counter (FCTH*250 + FCT)
	uint16_t mnsc = 0;
	const uint8_t* fic = nullptr;
	uint16_t fic_len = 0;
	struct Sub {
		uint8_t scid;
		uint16_t sad;
		uint8_t tpl;
		uint16_t size;      // bytes (STL * 8)
		const uint8_t* mst;
	} sc[ETI_MAX_SUBCH];
};

// Parses one 6144-byte frame. fcth/prev_fct carry the DFLC across calls (start with 0 / 0xFF).
bool parse_eti_ni(const uint8_t* buf, EtiFrame& f, uint8_t& fcth, uint8_t& prev_fct);

uint16_t crc16_ccitt(uint16_t crc, const uint8_t* d, size_t n); // call with 0xFFFF, result ^ 0xFFFF

// Ensemble / service labels from the FIC
class FicLabels {
public:
	void feed(const uint8_t* fic, size_t len);
	std::string ensemble;                 // FIG 1/0
	int eid = -1;
	std::map<uint32_t, std::string> services; // SId -> FIG 1/1 (programme) or 1/5 (data) label
	uint64_t fibs = 0, bad_fibs = 0;
	uint64_t revision = 0;

private:
	void fig1(const uint8_t* p, size_t len);
};
