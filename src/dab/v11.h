#pragma once
// ETI-NI carried "V.11 style" in a TS PID (e.g. the Italian DAB feeds on 9E): each 24 ms ETI-NI
// frame, without its ERR and FSYNC bytes and cut at its real length, is one payload unit; it
// starts in a packet with payload_unit_start set, after a pointer byte. Rebuilt here as full
// 6144-byte ETI-NI frames (ERR 0xFF, alternating FSYNC, 0x55 padding), as tsniv2ni does.
#include <cstddef>
#include <cstdint>
#include <functional>
#include <vector>

// EtiOutput / PidInfo offset value that selects this input format instead of G.704 ETI-NA
constexpr int ETI_INPUT_V11 = -2;

// True if p (starting at FC, n bytes available) begins with an ETI-NI header whose CRC is good.
// Needs 4 + 4*NST + 4 bytes; returns false (and *need = bytes needed) when n is too short.
bool eti_ni_header_ok(const uint8_t* p, size_t n, size_t* need = nullptr);

class EtiNiV11 {
public:
	using FrameFn = std::function<void(const uint8_t* eti_ni)>; // 6144 bytes
	struct Stats {
		uint64_t frames = 0;     // complete frames with a good header
		uint64_t bad = 0;        // short, broken by a CC error, or bad header CRC
		bool synced = false;     // the last frame was good
	};
	// One TS packet of the PID (any adaptation field). cc_error: the packet follows a discontinuity.
	void feed(const uint8_t* pkt, bool cc_error, const FrameFn& fn);
	void reset();
	const Stats& stats() const { return st_; }

private:
	void finish(const FrameFn& fn);
	std::vector<uint8_t> cur_;  // from FC onwards
	bool started_ = false, broken_ = false;
	std::vector<uint8_t> out_;
	Stats st_;
};
