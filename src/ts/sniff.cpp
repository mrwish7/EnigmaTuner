#include "ts/sniff.h"

#include <cstdio>

#include "dab/na2ni.h"
#include "dab/v11.h"
#include "ts/section.h"

static const int kEtiOffsets[2] = {12, 0};
static const size_t kEtiSample = 1100; // > 513 bytes the E1 search needs, from ~7 packets

std::string PidInfo::describe() const {
	char b[96];
	switch (content) {
	case PidContent::Unknown: return packets ? "?" : "";
	case PidContent::Scrambled: return "Scrambled";
	case PidContent::Mpe: return "MPE (IP)";
	case PidContent::EtiNa:
		snprintf(b, sizeof(b), "ETI-NA (G.704), offset %d%s", eti_offset, eti_inverted ? ", inverted" : "");
		return b;
	case PidContent::EtiNiV11: return "ETI-NI (V.11)";
	case PidContent::Pes:
		if (pes_stream_id >= 0xc0 && pes_stream_id <= 0xdf) return "PES audio";
		if (pes_stream_id >= 0xe0 && pes_stream_id <= 0xef) return "PES video";
		if (pes_stream_id == 0xbd) return "PES private 1";
		if (pes_stream_id == 0xbf) return "PES private 2";
		snprintf(b, sizeof(b), "PES (stream id 0x%02x)", pes_stream_id);
		return b;
	case PidContent::Sections: {
		std::string s = "Sections";
		bool dsmcc = false;
		for (auto t : table_ids) dsmcc |= t >= 0x3a && t <= 0x3d;
		if (dsmcc) s = "DSM-CC carousel";
		s += " (table";
		int n = 0;
		for (auto t : table_ids) {
			if (n++ == 4) {
				s += " ...";
				break;
			}
			snprintf(b, sizeof(b), " 0x%02x", t);
			s += b;
		}
		return s + ")";
	}
	case PidContent::Raw: return "Data (no PES/sections)";
	}
	return "?";
}

void PidSniffer::feed(const uint8_t* p, double now) {
	uint16_t pid = ts_pid(p);
	auto& i = pids_[pid];
	if (!i.packets) {
		i.pid = pid;
		i.first_seen = now;
	}
	i.packets++;
	i.bytes += 188;
	i.last_seen = now;
	if (p[1] & 0x80) {
		i.tei++;
		return;
	}
	if (ts_scrambled(p)) i.scrambled++;
	int off = ts_payload_offset(p);
	if (off < 0) return;
	int cc = p[3] & 15;
	if (i.last_cc >= 0 && cc != ((i.last_cc + 1) & 15) && cc != i.last_cc) i.cc_errors++;
	i.last_cc = cc;
	if (ts_scrambled(p)) {
		classify(i);
		return;
	}
	const uint8_t* pl = p + off;
	int n = 188 - off;
	// ETI-NI V.11: every payload unit starts with an ETI-NI header (FC, STC, EOH) with a good CRC
	auto v11_check = [&] {
		size_t need = 0;
		bool ok = eti_ni_header_ok(i.v11_buf.data(), i.v11_buf.size(), &need);
		if (!ok && i.v11_buf.size() < need) return; // not enough yet
		(ok ? i.v11_good : i.v11_bad)++;
		i.v11_collect = false;
		i.v11_buf.clear();
	};
	if (i.content != PidContent::EtiNiV11 && i.v11_good + i.v11_bad < 12) {
		if (ts_pusi(p)) {
			if (i.v11_collect) i.v11_bad++; // the unit ended before a whole header was seen
			i.v11_buf.clear();
			i.v11_collect = n >= 2 && 1 + pl[0] < n;
			if (i.v11_collect) {
				i.v11_buf.assign(pl + 1 + pl[0], pl + n);
				v11_check();
			}
		} else if (i.v11_collect) {
			i.v11_buf.insert(i.v11_buf.end(), pl, pl + n);
			v11_check();
		}
	}
	if (ts_pusi(p)) {
		i.pusi++;
		if (n >= 4 && pl[0] == 0 && pl[1] == 0 && pl[2] == 1) {
			i.pes_starts++;
			i.pes_stream_id = pl[3];
		} else if (n >= 2 && 1 + pl[0] < n) {
			uint8_t tid = pl[1 + pl[0]];
			if (tid != 0xff) i.table_ids.insert(tid);
		}
	}
	if (!i.eti_checked && !is_eti(i.content))
		for (int k = 0; k < 2; ++k) {
			int o = kEtiOffsets[k];
			if (n > o && i.sample[k].size() < kEtiSample) i.sample[k].insert(i.sample[k].end(), pl + o, pl + n);
		}
	classify(i);
}

void PidSniffer::classify(PidInfo& i) {
	if (is_eti(i.content)) return;
	if (i.v11_good >= 3 && i.v11_good >= 3 * i.v11_bad) {
		i.content = PidContent::EtiNiV11;
		i.eti_offset = ETI_INPUT_V11;
		i.v11_buf.clear();
		i.v11_buf.shrink_to_fit();
		return;
	}
	if (!i.eti_checked && i.sample[0].size() >= kEtiSample && i.sample[1].size() >= kEtiSample) {
		i.eti_checked = true;
		for (int k = 0; k < 2; ++k) {
			int bit = 0;
			bool inv = false;
			if (find_e1_sync(i.sample[k].data(), i.sample[k].size(), bit, inv)) {
				i.content = PidContent::EtiNa;
				i.eti_offset = kEtiOffsets[k];
				i.eti_inverted = inv;
				break;
			}
		}
		i.sample[0].clear();
		i.sample[0].shrink_to_fit();
		i.sample[1].clear();
		i.sample[1].shrink_to_fit();
		if (i.content == PidContent::EtiNa) return;
	}
	if (i.scrambled * 2 > i.packets) i.content = PidContent::Scrambled;
	else if (i.pes_starts) i.content = PidContent::Pes;
	else if (i.table_ids.count(0x3e)) i.content = PidContent::Mpe;
	else if (!i.table_ids.empty()) i.content = PidContent::Sections;
	else if (i.eti_checked && i.packets > 50) i.content = PidContent::Raw;
}

void PidSniffer::tick(double now, double dt) {
	for (auto& [pid, i] : pids_) {
		i.rate_kbps = dt > 0 ? (double)(i.bytes - i.last_bytes) * 8 / dt / 1000 : 0;
		i.last_bytes = i.bytes;
	}
	(void)now;
}
