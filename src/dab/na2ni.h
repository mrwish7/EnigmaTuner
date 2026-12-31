#pragma once
// ETI-NA (G.704, ETSI EN 300 799 annex) -> ETI-NI (G.703, 6144-byte frames).
// Streaming port of na2ni.c from eti-tools (https://github.com/piratfm/eti-tools, MPL-2.0).
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

// E1 frame alignment search over a buffer of at least 513 bytes (as na2ni's e1_sync_bitsearch)
bool find_e1_sync(const uint8_t* b, size_t n, int& bit_offset, bool& inverted);

class NaToNi {
public:
	using FrameFn = std::function<void(const uint8_t* eti_ni)>; // 6144 bytes
	// Raw ETI-NA bytes (the PID payload after the feed's offset)
	void feed(const uint8_t* p, size_t n, const FrameFn& out);
	void reset();

	struct Stats {
		bool synced = false;
		bool inverted = false;
		int bit_offset = -1;
		uint64_t frames = 0;   // ETI-NI frames produced
		uint64_t resyncs = 0;  // sync losses
		uint64_t bytes_in = 0;
	};
	const Stats& stats() const { return st_; }

private:
	enum class State { SearchE1, FillMultiframe, Run };
	bool search_e1();
	void extract_frames();
	bool align_multiframe();
	bool emit(const FrameFn& out);
	void lose_sync();

	State state_ = State::SearchE1;
	std::vector<uint8_t> in_;      // raw input not yet consumed
	size_t bitpos_ = 0;            // next E1 frame starts at this bit of in_
	std::vector<uint8_t> frames_;  // aligned, de-inverted E1 frames (32 bytes each)
	bool even_ = true;
	Stats st_;
};
