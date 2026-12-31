#include "dab/edi.h"

#include <cstring>

static inline void w16(std::vector<uint8_t>& v, uint16_t x) {
	v.push_back((uint8_t)(x >> 8));
	v.push_back((uint8_t)x);
}
static inline void w24(std::vector<uint8_t>& v, uint32_t x) {
	v.push_back((uint8_t)(x >> 16));
	v.push_back((uint8_t)(x >> 8));
	v.push_back((uint8_t)x);
}
static inline void w32(std::vector<uint8_t>& v, uint32_t x) {
	w16(v, (uint16_t)(x >> 16));
	w16(v, (uint16_t)x);
}

void build_edi_af(const EtiFrame& f, bool with_fic, uint16_t seq, std::vector<uint8_t>& out) {
	static thread_local std::vector<uint8_t> tags;
	tags.clear();
	// *ptr: protocol DETI, major 0 minor 0
	w32(tags, 0x2a707472u);
	w32(tags, 64);
	tags.insert(tags.end(), {'D', 'E', 'T', 'I', 0, 0, 0, 0});
	// deti
	bool fic = with_fic && f.ficf && f.fic_len;
	uint32_t vlen = 6u + (fic ? f.fic_len : 0u);
	w32(tags, 0x64657469u);
	w32(tags, vlen * 8);
	uint8_t fcth = (uint8_t)(f.dflc / 250), fct = (uint8_t)(f.dflc % 250);
	w16(tags, (uint16_t)(((fic ? 1u : 0u) << 14) | ((fcth & 0x1fu) << 8) | fct)); // atstf=0, rfudf=0
	w32(tags, ((uint32_t)f.err << 24) | ((uint32_t)(f.mid & 3) << 22) | ((uint32_t)(f.fp & 7) << 19) | f.mnsc);
	if (fic) tags.insert(tags.end(), f.fic, f.fic + f.fic_len);
	// est<n>: one per sub-channel
	for (int i = 0; i < f.nst; ++i) {
		auto& s = f.sc[i];
		w32(tags, 0x65737400u | (uint32_t)(i + 1));
		w32(tags, (3u + s.size) * 8);
		w24(tags, ((uint32_t)(s.scid & 0x3f) << 18) | ((uint32_t)(s.sad & 0x3ff) << 8) | ((uint32_t)(s.tpl & 0x3f) << 2));
		tags.insert(tags.end(), s.mst, s.mst + s.size);
	}
	// AF layer
	out.clear();
	out.push_back('A');
	out.push_back('F');
	w32(out, (uint32_t)tags.size());
	w16(out, seq);
	out.push_back(0x90); // CF=1 (CRC present), MAJ=1, MIN=0
	out.push_back('T');
	out.insert(out.end(), tags.begin(), tags.end());
	uint16_t crc = crc16_ccitt(0xffff, out.data(), out.size()) ^ 0xffff;
	w16(out, crc);
}

std::vector<std::vector<uint8_t>> PftFragmenter::fragment(const std::vector<uint8_t>& af) {
	std::vector<std::vector<uint8_t>> frags;
	size_t fcount = (af.size() + max_ - 1) / max_;
	if (fcount == 0) fcount = 1;
	size_t fsize = (af.size() + fcount - 1) / fcount;
	uint16_t pseq = pseq_++;
	for (size_t i = 0; i < fcount; ++i) {
		size_t off = i * fsize, len = std::min(fsize, af.size() - off);
		std::vector<uint8_t> p;
		p.reserve(14 + len);
		p.push_back('P');
		p.push_back('F');
		w16(p, pseq);
		w24(p, (uint32_t)i);
		w24(p, (uint32_t)fcount);
		w16(p, (uint16_t)(len & 0x3fff)); // FEC=0, Addr=0, Plen
		uint16_t hcrc = crc16_ccitt(0xffff, p.data(), p.size()) ^ 0xffff;
		w16(p, hcrc);
		p.insert(p.end(), af.begin() + (long)off, af.begin() + (long)(off + len));
		frags.push_back(std::move(p));
	}
	return frags;
}

const char* edi_kind(const uint8_t* p, size_t n) {
	if (n >= 12 && p[0] == 'A' && p[1] == 'F' && p[9] == 'T') return "EDI AF";
	if (n >= 14 && p[0] == 'P' && p[1] == 'F') return "EDI PF";
	return nullptr;
}
