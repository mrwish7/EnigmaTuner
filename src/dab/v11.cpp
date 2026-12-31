#include "dab/v11.h"

#include <algorithm>
#include <cstring>

#include "dab/eti.h"
#include "ts/section.h"

static constexpr size_t kMaxBody = ETI_NI_SIZE - 4; // everything after ERR + FSYNC

bool eti_ni_header_ok(const uint8_t* p, size_t n, size_t* need) {
	if (n < 4) {
		if (need) *need = 4;
		return false;
	}
	size_t nst = p[1] & 0x7f;
	size_t hdr = 4 + 4 * nst + 2; // FC, STC, MNSC; the header CRC follows
	if (need) *need = hdr + 2;
	if (n < hdr + 2 || p[0] > 249 || nst > ETI_MAX_SUBCH) return false;
	uint16_t crc = (uint16_t)(crc16_ccitt(0xFFFF, p, hdr) ^ 0xFFFF);
	return crc == (uint16_t)((p[hdr] << 8) | p[hdr + 1]);
}

void EtiNiV11::reset() {
	cur_.clear();
	started_ = broken_ = false;
	st_ = Stats {};
}

void EtiNiV11::finish(const FrameFn& fn) {
	bool ok = !broken_ && eti_ni_header_ok(cur_.data(), cur_.size());
	size_t len = 0;
	if (ok) {
		// FC + FL words (STC, EOH, MST) + EOF + TIST
		size_t fl = ((size_t)(cur_[2] & 7) << 8) | cur_[3];
		len = 4 + fl * 4 + 8;
		ok = len <= kMaxBody && cur_.size() >= len;
	}
	if (!ok) {
		st_.bad++;
		st_.synced = false;
		return;
	}
	out_.assign(ETI_NI_SIZE, 0x55);
	out_[0] = 0xFF; // ERR: no error
	static const uint8_t fs0[3] = {0x07, 0x3a, 0xb6}, fs1[3] = {0xf8, 0xc5, 0x49};
	memcpy(&out_[1], (cur_[0] & 1) ? fs1 : fs0, 3);
	memcpy(&out_[4], cur_.data(), len);
	st_.frames++;
	st_.synced = true;
	fn(out_.data());
}

void EtiNiV11::feed(const uint8_t* p, bool cc_error, const FrameFn& fn) {
	int off = ts_payload_offset(p);
	if (off < 0 || (p[1] & 0x80)) { // no payload / transport error: this frame is lost
		broken_ = true;
		return;
	}
	if (cc_error) broken_ = true;
	const uint8_t* pl = p + off;
	size_t n = 188 - (size_t)off;
	if (ts_pusi(p)) {
		size_t ptr = pl[0];
		if (1 + ptr > n) {
			broken_ = true;
			return;
		}
		// bytes before the pointed-to start still belong to the previous frame
		if (started_) {
			size_t take = std::min(ptr, kMaxBody - std::min(kMaxBody, cur_.size()));
			cur_.insert(cur_.end(), pl + 1, pl + 1 + take);
			finish(fn);
		}
		cur_.assign(pl + 1 + ptr, pl + n);
		started_ = true;
		broken_ = false;
		return;
	}
	if (!started_) return;
	size_t room = kMaxBody - std::min(kMaxBody, cur_.size());
	cur_.insert(cur_.end(), pl, pl + std::min(n, room));
}
