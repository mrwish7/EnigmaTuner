#pragma once
#include <cstdint>
#include <functional>
#include <vector>

uint32_t crc32_mpeg2(const uint8_t* data, size_t len);

// Reassembles PSI/SI sections carried on one PID.
class SectionAssembler {
public:
	using SectionCallback = std::function<void(const uint8_t* sec, size_t len)>;
	// Feed one 188-byte TS packet; complete, CRC-valid sections are delivered to cb.
	void feed(const uint8_t* pkt, const SectionCallback& cb);
	void reset() { buf_.clear(); synced_ = false; }
	uint64_t bad_crc = 0;
	bool deliver_bad_crc = false; // pass sections with a failed CRC to the callback anyway
	bool last_crc_ok = true;      // valid inside the callback

private:
	void drain(const SectionCallback& cb);
	std::vector<uint8_t> buf_;
	bool synced_ = false;
	int last_cc_ = -1;
};

inline uint16_t ts_pid(const uint8_t* p) { return (uint16_t)(((p[1] & 0x1f) << 8) | p[2]); }
inline bool ts_pusi(const uint8_t* p) { return p[1] & 0x40; }
inline bool ts_scrambled(const uint8_t* p) { return (p[3] & 0xc0) != 0; }
// Offset of payload start in a TS packet, or -1 if no payload
int ts_payload_offset(const uint8_t* p);
