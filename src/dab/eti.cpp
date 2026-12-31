#include "dab/eti.h"

#include <cstring>

uint16_t crc16_ccitt(uint16_t crc, const uint8_t* d, size_t n) {
	while (n--) {
		crc ^= (uint16_t)(*d++) << 8;
		for (int i = 0; i < 8; i++) crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021u) : (uint16_t)(crc << 1);
	}
	return crc;
}

bool parse_eti_ni(const uint8_t* buf, EtiFrame& f, uint8_t& fcth, uint8_t& prev_fct) {
	f.err = buf[0];
	uint32_t fsync = (uint32_t)buf[1] << 16 | (uint32_t)buf[2] << 8 | buf[3];
	if (fsync != 0x073ab6 && fsync != 0xf8c549) return false;
	f.fct = buf[4];
	f.ficf = (buf[5] >> 7) & 1;
	f.nst = buf[5] & 0x7f;
	if (f.nst > ETI_MAX_SUBCH || f.fct > 249) return false;
	uint16_t w = (uint16_t)((buf[6] << 8) | buf[7]);
	f.fp = (w >> 13) & 7;
	f.mid = (w >> 11) & 3;
	if (prev_fct != 0xff && f.fct < prev_fct) fcth = (uint8_t)((fcth + 1) % 20);
	prev_fct = f.fct;
	f.dflc = (uint16_t)(fcth * 250 + f.fct);
	size_t eoh = 8 + (size_t)f.nst * 4;
	for (int i = 0; i < f.nst; ++i) {
		const uint8_t* s = buf + 8 + i * 4;
		f.sc[i].scid = (s[0] >> 2) & 0x3f;
		f.sc[i].sad = (uint16_t)(((s[0] & 3) << 8) | s[1]);
		f.sc[i].tpl = (s[2] >> 2) & 0x3f;
		f.sc[i].size = (uint16_t)((((s[2] & 3) << 8) | s[3]) * 8);
	}
	f.mnsc = (uint16_t)((buf[eoh] << 8) | buf[eoh + 1]);
	size_t off = eoh + 4;
	f.fic_len = f.ficf ? (f.mid == 3 ? 128 : 96) : 0;
	f.fic = f.ficf ? buf + off : nullptr;
	off += f.fic_len;
	for (int i = 0; i < f.nst; ++i) {
		if (off + f.sc[i].size > ETI_NI_SIZE) return false;
		f.sc[i].mst = buf + off;
		off += f.sc[i].size;
	}
	return true;
}

// EBU Latin based repertoire -> UTF-8 (ETSI TS 101 756 Table 1; table as in EDIplayer).
// 0x20-0x7F are ASCII; line break / end of headline become spaces.
static const char* const kEbuLo[0x20] = {
	"",  "Ę", "Į", "Ų", "Ă", "Ė", "Ď", "Ș", "Ț", "Ċ", " ", " ", "Ġ", "Ĺ", "Ż", "Ń",
	"ą", "ę", "į", "ų", "ă", "ė", "ď", "ș", "ț", "ċ", "Ň", "Ě", "ġ", "ĺ", "ż", "",
};
static const char* const kEbuHi[0x80] = {
	"á", "à", "é", "è", "í", "ì", "ó", "ò", "ú", "ù", "Ñ", "Ç", "Ş", "ß", "¡", "Ÿ",
	"â", "ä", "ê", "ë", "î", "ï", "ô", "ö", "û", "ü", "ñ", "ç", "ş", "ğ", "ı", "ÿ",
	"Ķ", "Ņ", "©", "Ģ", "Ğ", "ě", "ň", "ő", "Ő", "€", "£", "$", "Ā", "Ē", "Ī", "Ū",
	"ķ", "ņ", "Ļ", "ģ", "ļ", "İ", "ń", "ű", "Ű", "¿", "ľ", "°", "ā", "ē", "ī", "ū",
	"Á", "À", "É", "È", "Í", "Ì", "Ó", "Ò", "Ú", "Ù", "Ř", "Č", "Š", "Ž", "Ð", "Ŀ",
	"Â", "Ä", "Ê", "Ë", "Î", "Ï", "Ô", "Ö", "Û", "Ü", "ř", "č", "š", "ž", "đ", "ŀ",
	"Ã", "Å", "Æ", "Œ", "ŷ", "Ý", "Õ", "Ø", "Þ", "Ŋ", "Ŕ", "Ć", "Ś", "Ź", "Ť", "ð",
	"ã", "å", "æ", "œ", "ŵ", "ý", "õ", "ø", "þ", "ŋ", "ŕ", "ć", "ś", "ź", "ť", "ħ",
};

static void put_utf8(std::string& s, uint32_t cp) {
	if (cp < 0x80) s += (char)cp;
	else if (cp < 0x800) {
		s += (char)(0xC0 | (cp >> 6));
		s += (char)(0x80 | (cp & 0x3F));
	} else {
		s += (char)(0xE0 | (cp >> 12));
		s += (char)(0x80 | ((cp >> 6) & 0x3F));
		s += (char)(0x80 | (cp & 0x3F));
	}
}

// A 16-byte FIG 1 label in its character set (0 EBU Latin, 6 UCS-2, 15 UTF-8) as UTF-8
static std::string dab_label(const uint8_t* p, size_t n, int charset = 0) {
	std::string s;
	if (charset == 15) s.assign((const char*)p, n);
	else if (charset == 6) {
		for (size_t i = 0; i + 1 < n; i += 2) put_utf8(s, (uint32_t)(p[i] << 8 | p[i + 1]));
	} else
		for (size_t i = 0; i < n; ++i) {
			uint8_t c = p[i];
			if (c < 0x20) s += kEbuLo[c];
			else if (c >= 0x80) s += kEbuHi[c - 0x80];
			else s += (char)c;
		}
	while (!s.empty() && (s.back() == ' ' || s.back() == '\0')) s.pop_back();
	return s;
}

void FicLabels::fig1(const uint8_t* p, size_t len) {
	if (len < 1) return;
	int charset = p[0] >> 4, ext = p[0] & 7;
	bool oe = p[0] & 8;
	if (oe) return; // other ensemble
	const uint8_t* d = p + 1;
	size_t n = len - 1;
	std::string label;
	if (ext == 0 && n >= 2 + 16) {
		int e = (d[0] << 8) | d[1];
		label = dab_label(d + 2, 16, charset);
		if (label != ensemble || e != eid) {
			ensemble = label;
			eid = e;
			++revision;
		}
	} else if (ext == 1 && n >= 2 + 16) {
		uint32_t sid = (uint32_t)((d[0] << 8) | d[1]);
		label = dab_label(d + 2, 16, charset);
		while (!label.empty() && label.back() == ' ') label.pop_back();
		auto& l = services[sid];
		if (l != label) {
			l = label;
			++revision;
		}
	} else if (ext == 5 && n >= 4 + 16) {
		uint32_t sid = (uint32_t)d[0] << 24 | (uint32_t)d[1] << 16 | (uint32_t)d[2] << 8 | d[3];
		label = dab_label(d + 4, 16, charset);
		auto& l = services[sid];
		if (l != label) {
			l = label;
			++revision;
		}
	}
}

void FicLabels::feed(const uint8_t* fic, size_t len) {
	for (size_t fib = 0; fib + 32 <= len; fib += 32) {
		const uint8_t* b = fic + fib;
		++fibs;
		uint16_t crc = crc16_ccitt(0xffff, b, 30) ^ 0xffff;
		if (crc != (uint16_t)((b[30] << 8) | b[31])) {
			++bad_fibs;
			continue;
		}
		size_t i = 0;
		while (i < 30) {
			uint8_t h = b[i];
			if (h == 0xff) break; // end marker
			int type = h >> 5, flen = h & 0x1f;
			if (i + 1 + flen > 30) break;
			if (type == 1) fig1(b + i + 1, (size_t)flen);
			i += 1 + flen;
		}
	}
}
