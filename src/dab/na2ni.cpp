// ETI-NA -> ETI-NI conversion.
//
// This file is a port of na2ni.c from eti-tools (https://github.com/piratfm/eti-tools) and is
// therefore covered by the Mozilla Public License, v. 2.0 (http://mozilla.org/MPL/2.0/).
// Changes: streaming state machine instead of blocking reads; resynchronises instead of exiting;
// frames extracted at an arbitrary bit offset directly.
#include "dab/na2ni.h"

#include <cstring>

namespace {
constexpr int E1_FRAME_LEN = 32;
constexpr int FRAMES_IN_BLOCK = 8;
constexpr int BLOCKS_IN_SUPERBLOCK = 8;
constexpr int SUPERBLOCKS_IN_MULTIFRAME = 3;
constexpr int FRAMES_IN_MULTIFRAME = FRAMES_IN_BLOCK * BLOCKS_IN_SUPERBLOCK * SUPERBLOCKS_IN_MULTIFRAME; // 192
constexpr uint32_t ETI_NI_FSYNC0 = 0xb63a07ff;
constexpr uint32_t ETI_NI_FSYNC1 = 0x49c5f8ff;
constexpr int ETI_NI_RAW_SIZE = 6144;
constexpr int SYNC_SEARCH = 8;
constexpr int E1_SEARCH_LEN = E1_FRAME_LEN * 2; // FAS in even frames only
constexpr uint8_t E1_SYNC_VAL = 0x1b;            // x0011011
constexpr uint8_t E1_SYNC_MASK = 0x7f;
constexpr int ROWS = 8, COLS = 240;
constexpr int SEARCH_BYTES = E1_FRAME_LEN * FRAMES_IN_BLOCK * 2 + 1;

inline uint8_t byte_at_bit(const uint8_t* b, size_t bit) {
	size_t i = bit >> 3;
	int s = (int)(bit & 7);
	return s ? (uint8_t)((b[i] << s) | (b[i + 1] >> (8 - s))) : b[i];
}

inline uint8_t mgmt_block(uint8_t m) { return (m >> 5) & 7; }
inline uint8_t mgmt_superblock(uint8_t m) { return (m >> 3) & 3; }

// Number of frames to skip to the start of an ETI block, or -1
int block_sync_search(const uint8_t* f) {
	for (int fi = 0; fi < FRAMES_IN_BLOCK; ++fi) {
		int last_b = 0, last_sb = 0, bi;
		for (bi = 0; bi < BLOCKS_IN_SUPERBLOCK * 2; ++bi) {
			uint8_t m = f[(bi * FRAMES_IN_BLOCK + fi) * E1_FRAME_LEN + 1];
			int b = mgmt_block(m), sb = mgmt_superblock(m);
			if (bi == 0) {
				last_b = b;
				last_sb = sb;
			} else if ((sb == last_sb && ((last_b + 1) & 7) == b) ||
			           ((sb == ((last_sb + 1) & 3) || (sb == 0 && last_sb == 2)) && b == 0)) {
				last_b = b;
				last_sb = sb;
			} else
				break;
		}
		if (bi == BLOCKS_IN_SUPERBLOCK * 2) return fi;
	}
	return -1;
}

// Number of blocks to skip to the multiframe start (superblock 0, block 0), or -1
int multiframe_sync_search(const uint8_t* f) {
	for (int bi = 0; bi < BLOCKS_IN_SUPERBLOCK; ++bi)
		for (int sbi = 0; sbi < SUPERBLOCKS_IN_MULTIFRAME; ++sbi) {
			uint8_t m = f[(sbi * BLOCKS_IN_SUPERBLOCK + bi) * FRAMES_IN_BLOCK * E1_FRAME_LEN + 1];
			if (mgmt_superblock(m) == 0 && mgmt_block(m) == 0) return sbi * BLOCKS_IN_SUPERBLOCK + bi;
		}
	return -1;
}
} // namespace

bool find_e1_sync(const uint8_t* b, size_t n, int& bit_offset, bool& inverted) {
	if (n < (size_t)SEARCH_BYTES) return false;
	for (int bit = 0; bit < 8; ++bit)
		for (int bi = 0; bi < E1_SEARCH_LEN; ++bi) {
			bool inv = false;
			int fi;
			for (fi = 0; fi < SYNC_SEARCH; ++fi) {
				uint8_t v = byte_at_bit(b, (size_t)(bi + fi * E1_SEARCH_LEN) * 8 + bit) & E1_SYNC_MASK;
				bool norm = v == E1_SYNC_VAL, flip = v == (E1_SYNC_VAL ^ E1_SYNC_MASK);
				if (!norm && !flip) break;
				if (fi == 0) inv = flip;
				else if (inv != flip) break;
			}
			if (fi == SYNC_SEARCH) {
				bit_offset = bi * 8 + bit;
				inverted = inv;
				return true;
			}
		}
	return false;
}

void NaToNi::reset() {
	state_ = State::SearchE1;
	in_.clear();
	bitpos_ = 0;
	frames_.clear();
	even_ = true;
	st_ = Stats {};
}

void NaToNi::lose_sync() {
	if (st_.synced) st_.resyncs++;
	st_.synced = false;
	state_ = State::SearchE1;
	frames_.clear();
	// continue searching from the next whole byte
	size_t drop = bitpos_ >> 3;
	in_.erase(in_.begin(), in_.begin() + (long)std::min(drop, in_.size()));
	bitpos_ = 0;
}

bool NaToNi::search_e1() {
	while (in_.size() >= (size_t)SEARCH_BYTES) {
		int bit = 0;
		bool inv = false;
		if (find_e1_sync(in_.data(), in_.size(), bit, inv)) {
			st_.inverted = inv;
			st_.bit_offset = bit;
			bitpos_ = (size_t)bit;
			return true;
		}
		// nothing in this window: slide on by a block
		in_.erase(in_.begin(), in_.begin() + E1_FRAME_LEN * FRAMES_IN_BLOCK);
	}
	return false;
}

void NaToNi::extract_frames() {
	uint8_t x = st_.inverted ? 0xff : 0x00;
	while ((bitpos_ >> 3) + E1_FRAME_LEN + 1 <= in_.size()) {
		size_t o = frames_.size();
		frames_.resize(o + E1_FRAME_LEN);
		for (int i = 0; i < E1_FRAME_LEN; ++i) frames_[o + i] = byte_at_bit(in_.data(), bitpos_ + (size_t)i * 8) ^ x;
		bitpos_ += E1_FRAME_LEN * 8;
	}
	size_t drop = bitpos_ >> 3;
	if (drop > 4096) {
		in_.erase(in_.begin(), in_.begin() + (long)drop);
		bitpos_ -= drop * 8;
	}
}

bool NaToNi::align_multiframe() {
	const uint8_t* f = frames_.data();
	int skip = block_sync_search(f);
	if (skip < 0) return false;
	int sb = multiframe_sync_search(f + skip * E1_FRAME_LEN);
	if (sb < 0) return false;
	skip += sb * FRAMES_IN_BLOCK;
	frames_.erase(frames_.begin(), frames_.begin() + skip * E1_FRAME_LEN);
	return true;
}

bool NaToNi::emit(const FrameFn& out) {
	static thread_local uint8_t deint[ROWS * COLS * SUPERBLOCKS_IN_MULTIFRAME];
	static thread_local uint8_t ni[ETI_NI_RAW_SIZE];
	const uint8_t* mf = frames_.data();
	// block 1 of superblock 0 must follow on from the alignment
	uint8_t m1 = mf[E1_FRAME_LEN * FRAMES_IN_BLOCK + 1];
	if (mgmt_superblock(m1) != 0 || mgmt_block(m1) != 1) return false;
	bool type_bit = (m1 >> 1) & 1;

	// de-interleave each superblock: 2048 bytes (one in 16 is a management byte) -> 8 rows x 240
	for (int s = 0; s < SUPERBLOCKS_IN_MULTIFRAME; ++s) {
		const uint8_t* sbp = mf + s * E1_FRAME_LEN * FRAMES_IN_BLOCK * BLOCKS_IN_SUPERBLOCK;
		uint8_t* d = deint + s * ROWS * COLS;
		int in = 0;
		for (int col = 0; col < COLS; ++col)
			for (int row = 0; row < ROWS; ++row) {
				if ((in % 16) == 0) in++;
				d[col + row * COLS] = sbp[in++];
			}
		// (Reed-Solomon RS(240,235) / RS(240,226) correction would go here; not applied)
	}

	// copy the ETI-LI payload into an ETI-NI frame
	uint32_t sync = even_ ? ETI_NI_FSYNC0 : ETI_NI_FSYNC1;
	even_ = !even_;
	ni[0] = sync & 0xff;
	ni[1] = (sync >> 8) & 0xff;
	ni[2] = (sync >> 16) & 0xff;
	ni[3] = (sync >> 24) & 0xff;
	uint8_t* p = ni + 4;
	int max_read = type_bit ? 226 : 235;
	for (int row = 0; row < ROWS * SUPERBLOCKS_IN_MULTIFRAME; ++row) {
		if (row % ROWS < 2) {
			int rp = 0;
			do {
				int n = 29;
				if (rp + n > max_read) n = max_read - rp - 1;
				rp++;
				memcpy(p, deint + row * COLS + rp, (size_t)n);
				p += n;
				rp += n;
			} while (rp < max_read);
		} else {
			memcpy(p, deint + row * COLS, (size_t)max_read);
			p += max_read;
		}
	}
	memset(p, 0x55, (size_t)(ni + ETI_NI_RAW_SIZE - p));
	st_.frames++;
	out(ni);
	return true;
}

void NaToNi::feed(const uint8_t* p, size_t n, const FrameFn& out) {
	st_.bytes_in += n;
	in_.insert(in_.end(), p, p + n);
	for (;;) {
		if (state_ == State::SearchE1) {
			if (!search_e1()) return;
			frames_.clear();
			state_ = State::FillMultiframe;
		}
		extract_frames();
		if (state_ == State::FillMultiframe) {
			if (frames_.size() < (size_t)(FRAMES_IN_MULTIFRAME + FRAMES_IN_BLOCK * 2) * E1_FRAME_LEN) return;
			if (!align_multiframe()) {
				lose_sync();
				continue;
			}
			state_ = State::Run;
			st_.synced = true;
			even_ = true;
		}
		while (frames_.size() >= (size_t)FRAMES_IN_MULTIFRAME * E1_FRAME_LEN) {
			if (!emit(out)) {
				lose_sync();
				break;
			}
			frames_.erase(frames_.begin(), frames_.begin() + FRAMES_IN_MULTIFRAME * E1_FRAME_LEN);
		}
		if (state_ == State::Run) return;
	}
}
