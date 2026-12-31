#include "ts/section.h"

static uint32_t crc_table[256];
static bool crc_init = [] {
	for (uint32_t i = 0; i < 256; ++i) {
		uint32_t c = i << 24;
		for (int j = 0; j < 8; ++j) c = (c & 0x80000000) ? (c << 1) ^ 0x04C11DB7 : (c << 1);
		crc_table[i] = c;
	}
	return true;
}();

uint32_t crc32_mpeg2(const uint8_t* data, size_t len) {
	(void)crc_init;
	uint32_t crc = 0xffffffff;
	for (size_t i = 0; i < len; ++i) crc = (crc << 8) ^ crc_table[((crc >> 24) ^ data[i]) & 0xff];
	return crc;
}

int ts_payload_offset(const uint8_t* p) {
	int afc = (p[3] >> 4) & 3;
	if (afc == 0 || afc == 2) return -1;
	int off = 4;
	if (afc == 3) off += 1 + p[4];
	if (off >= 188) return -1;
	return off;
}

void SectionAssembler::drain(const SectionCallback& cb) {
	size_t pos = 0;
	while (buf_.size() - pos >= 3) {
		if (buf_[pos] == 0xff) { // stuffing: rest of packet is padding
			buf_.clear();
			synced_ = false;
			return;
		}
		size_t len = 3 + (((buf_[pos + 1] & 0x0f) << 8) | buf_[pos + 2]);
		if (len > 4096 + 3) {
			buf_.clear();
			synced_ = false;
			return;
		}
		if (buf_.size() - pos < len) break;
		const uint8_t* s = &buf_[pos];
		bool syntax = s[1] & 0x80;
		last_crc_ok = !syntax || crc32_mpeg2(s, len) == 0;
		if (!last_crc_ok) ++bad_crc;
		if (last_crc_ok || deliver_bad_crc) cb(s, len);
		pos += len;
	}
	if (pos) buf_.erase(buf_.begin(), buf_.begin() + pos);
}

void SectionAssembler::feed(const uint8_t* p, const SectionCallback& cb) {
	if (p[1] & 0x80) return; // transport error
	int off = ts_payload_offset(p);
	if (off < 0) return;
	int cc = p[3] & 0x0f;
	if (last_cc_ >= 0 && cc == last_cc_) return; // duplicate
	bool discontinuity = last_cc_ >= 0 && cc != ((last_cc_ + 1) & 0x0f);
	last_cc_ = cc;
	if (discontinuity) {
		buf_.clear();
		synced_ = false;
	}
	const uint8_t* payload = p + off;
	int plen = 188 - off;
	if (ts_pusi(p)) {
		int pointer = payload[0];
		if (pointer + 1 > plen) {
			buf_.clear();
			synced_ = false;
			return;
		}
		// bytes before the pointer complete the previous section
		if (synced_ && pointer > 0) {
			buf_.insert(buf_.end(), payload + 1, payload + 1 + pointer);
			drain(cb);
		}
		buf_.clear();
		synced_ = true;
		buf_.insert(buf_.end(), payload + 1 + pointer, payload + plen);
		drain(cb);
	} else if (synced_) {
		buf_.insert(buf_.end(), payload, payload + plen);
		drain(cb);
	}
}
