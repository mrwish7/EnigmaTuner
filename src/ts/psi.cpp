#include "ts/psi.h"

#include <cstdio>
#include <cstring>

const char* es_kind_name(EsKind k) {
	switch (k) {
	case EsKind::Video: return "Video";
	case EsKind::Audio: return "Audio";
	case EsKind::Subtitle: return "Subtitles";
	case EsKind::Teletext: return "Teletext";
	case EsKind::Data: return "Data";
	case EsKind::Other: return "Other";
	}
	return "?";
}

const char* service_type_name(uint8_t t) {
	switch (t) {
	case 0x01: return "TV";
	case 0x02: return "Radio";
	case 0x03: return "Teletext";
	case 0x0a: return "Radio (AAC)";
	case 0x0c: return "Data";
	case 0x11: return "TV (MPEG-2 HD)";
	case 0x16: return "TV (SD AVC)";
	case 0x19: return "TV (HD AVC)";
	case 0x1f: return "TV (HEVC)";
	case 0x20: return "TV (HEVC 3D)";
	default: return "Other";
	}
}

bool ServiceInfo::is_tv() const {
	switch (service_type) {
	case 0x01: case 0x11: case 0x16: case 0x19: case 0x1c: case 0x1f: case 0x20: return true;
	}
	if (!have_sdt)
		for (auto& e : es)
			if (e.kind == EsKind::Video) return true;
	return false;
}

bool ServiceInfo::is_radio() const {
	if (service_type == 0x02 || service_type == 0x0a) return true;
	if (!have_sdt && have_pmt) {
		bool v = false, a = false;
		for (auto& e : es) {
			v |= e.kind == EsKind::Video;
			a |= e.kind == EsKind::Audio;
		}
		return a && !v;
	}
	return false;
}

std::string ServiceInfo::display_name() const {
	if (!name.empty()) return name;
	char buf[32];
	snprintf(buf, sizeof(buf), "Service %d", sid);
	return buf;
}

std::set<uint16_t> ServiceInfo::pids() const {
	std::set<uint16_t> s;
	if (pmt_pid) s.insert(pmt_pid);
	if (pcr_pid < 0x1fff) s.insert(pcr_pid);
	for (auto& e : es) s.insert(e.pid);
	return s;
}

// ---- DVB text (EN 300 468 annex A) ----

static void append_utf8(std::string& out, uint32_t cp) {
	if (cp < 0x80) out += (char)cp;
	else if (cp < 0x800) {
		out += (char)(0xC0 | (cp >> 6));
		out += (char)(0x80 | (cp & 0x3F));
	} else {
		out += (char)(0xE0 | (cp >> 12));
		out += (char)(0x80 | ((cp >> 6) & 0x3F));
		out += (char)(0x80 | (cp & 0x3F));
	}
}

std::string dvb_text(const uint8_t* p, size_t len) {
	std::string out;
	if (len == 0) return out;
	bool utf8 = false;
	size_t i = 0;
	uint8_t first = p[0];
	if (first < 0x20) {
		if (first == 0x15) utf8 = true;
		if (first == 0x10) i = 3;
		else if (first == 0x1f) i = 2;
		else i = 1;
	}
	for (; i < len; ++i) {
		uint8_t c = p[i];
		if (c == 0x86 || c == 0x87) continue;        // emphasis on/off
		if (c == 0x8a) { out += ' '; continue; }    // CR/LF
		if (c < 0x20 || (c >= 0x80 && c < 0xa0)) continue;
		if (utf8 || c < 0x80) out += (char)c;
		else append_utf8(out, c);                     // approximate other tables as Latin-1
	}
	// trim
	while (!out.empty() && out.back() == ' ') out.pop_back();
	return out;
}

// ---- stream types ----

static void classify(EsInfo& e, const uint8_t* desc, size_t dlen) {
	switch (e.stream_type) {
	case 0x01: e.kind = EsKind::Video; e.codec = "MPEG-1"; break;
	case 0x02: e.kind = EsKind::Video; e.codec = "MPEG-2"; break;
	case 0x10: e.kind = EsKind::Video; e.codec = "MPEG-4"; break;
	case 0x1b: e.kind = EsKind::Video; e.codec = "H.264"; break;
	case 0x24: e.kind = EsKind::Video; e.codec = "HEVC"; break;
	case 0x33: e.kind = EsKind::Video; e.codec = "VVC"; break;
	case 0x42: e.kind = EsKind::Video; e.codec = "AVS"; break;
	case 0x03: e.kind = EsKind::Audio; e.codec = "MPEG-1 audio"; break;
	case 0x04: e.kind = EsKind::Audio; e.codec = "MPEG-2 audio"; break;
	case 0x0f: e.kind = EsKind::Audio; e.codec = "AAC"; break;
	case 0x11: e.kind = EsKind::Audio; e.codec = "AAC (LATM)"; break;
	case 0x81: e.kind = EsKind::Audio; e.codec = "AC-3"; break;
	case 0x87: e.kind = EsKind::Audio; e.codec = "E-AC-3"; break;
	case 0x05: case 0x0b: case 0x0c: case 0x0d: e.kind = EsKind::Data; e.codec = "Data"; break;
	default: e.kind = EsKind::Other; break;
	}
	// descriptors refine private PES (0x06) streams
	size_t i = 0;
	while (i + 2 <= dlen) {
		uint8_t tag = desc[i], l = desc[i + 1];
		if (i + 2 + l > dlen) break;
		const uint8_t* d = desc + i + 2;
		switch (tag) {
		case 0x0a: if (l >= 3) e.lang.assign((const char*)d, 3); break;
		case 0x6a: e.kind = EsKind::Audio; e.codec = "AC-3"; break;
		case 0x7a: e.kind = EsKind::Audio; e.codec = "E-AC-3"; break;
		case 0x7c: e.kind = EsKind::Audio; e.codec = "AAC"; break;
		case 0x7f:
			if (l >= 1 && d[0] == 0x15) { e.kind = EsKind::Audio; e.codec = "AC-4"; }
			break;
		case 0x56: e.kind = EsKind::Teletext; e.codec = "Teletext"; if (l >= 3) e.lang.assign((const char*)d, 3); break;
		case 0x59: e.kind = EsKind::Subtitle; e.codec = "DVB subtitles"; if (l >= 3) e.lang.assign((const char*)d, 3); break;
		case 0x05:
			if (l >= 4) {
				if (!memcmp(d, "AC-3", 4)) { e.kind = EsKind::Audio; e.codec = "AC-3"; }
				else if (!memcmp(d, "EAC3", 4)) { e.kind = EsKind::Audio; e.codec = "E-AC-3"; }
				else if (!memcmp(d, "HEVC", 4)) { e.kind = EsKind::Video; e.codec = "HEVC"; }
			}
			break;
		}
		i += 2 + l;
	}
	if (e.stream_type == 0x06 && e.kind == EsKind::Other) e.codec = "Private";
}

// ---- parser ----

void PsiParser::feed(const uint8_t* pkt) {
	uint16_t pid = ts_pid(pkt);
	std::lock_guard lk(mtx_);
	bool is_psi = pid == 0 || pid == 0x11 || pmt_pids_.count(pid);
	if (!is_psi) return;
	asm_[pid].feed(pkt, [&](const uint8_t* s, size_t len) {
		uint8_t tid = s[0];
		if (pid == 0 && tid == 0x00) on_pat(s, len);
		else if (pid == 0x11 && tid == 0x42) on_sdt(s, len);
		else if (tid == 0x02 && pmt_pids_.count(pid)) on_pmt(s, len);
	});
}

std::set<uint16_t> PsiParser::wanted_pids() const {
	std::lock_guard lk(mtx_);
	std::set<uint16_t> s {0x00, 0x11};
	for (auto& [pid, sid] : pmt_pids_) s.insert(pid);
	return s;
}

std::vector<ServiceInfo> PsiParser::services() const {
	std::lock_guard lk(mtx_);
	std::vector<ServiceInfo> v;
	for (auto& [sid, s] : services_) v.push_back(s);
	return v;
}

bool PsiParser::service(uint16_t sid, ServiceInfo& out) const {
	std::lock_guard lk(mtx_);
	auto it = services_.find(sid);
	if (it == services_.end()) return false;
	out = it->second;
	return true;
}

int PsiParser::tsid() const {
	std::lock_guard lk(mtx_);
	return tsid_;
}
int PsiParser::onid() const {
	std::lock_guard lk(mtx_);
	return onid_;
}

void PsiParser::on_pat(const uint8_t* s, size_t len) {
	if (len < 12) return;
	int version = (s[5] >> 1) & 0x1f;
	bool current = s[5] & 1;
	if (!current) return;
	int tsid = (s[3] << 8) | s[4];
	if (version == pat_version_ && tsid == tsid_ && s[6] == 0) return;
	pat_version_ = version;
	tsid_ = tsid;
	for (size_t i = 8; i + 4 <= len - 4; i += 4) {
		uint16_t prog = (uint16_t)((s[i] << 8) | s[i + 1]);
		uint16_t pid = (uint16_t)(((s[i + 2] & 0x1f) << 8) | s[i + 3]);
		if (prog == 0) continue; // NIT
		auto& svc = services_[prog];
		svc.sid = prog;
		svc.in_pat = true;
		if (svc.pmt_pid != pid) {
			if (svc.pmt_pid) pmt_pids_.erase(svc.pmt_pid);
			svc.pmt_pid = pid;
			pmt_pids_[pid] = prog;
			pmt_versions_.erase(prog);
		}
	}
	++revision_;
}

void PsiParser::on_pmt(const uint8_t* s, size_t len) {
	if (len < 16) return;
	uint16_t sid = (uint16_t)((s[3] << 8) | s[4]);
	int version = (s[5] >> 1) & 0x1f;
	if (!(s[5] & 1)) return;
	auto it = services_.find(sid);
	if (it == services_.end()) return; // PMT for a programme not in PAT (shared PID)
	auto vit = pmt_versions_.find(sid);
	if (vit != pmt_versions_.end() && vit->second == version) return;
	pmt_versions_[sid] = version;

	ServiceInfo& svc = it->second;
	svc.have_pmt = true;
	svc.pcr_pid = (uint16_t)(((s[8] & 0x1f) << 8) | s[9]);
	size_t pil = ((s[10] & 0x0f) << 8) | s[11];
	size_t pos = 12;
	svc.ca_in_pmt = false;
	for (size_t i = pos; i + 2 <= pos + pil && i + 2 <= len - 4;) {
		if (s[i] == 0x09) svc.ca_in_pmt = true;
		i += 2 + s[i + 1];
	}
	pos += pil;
	svc.es.clear();
	while (pos + 5 <= len - 4) {
		EsInfo e;
		e.stream_type = s[pos];
		e.pid = (uint16_t)(((s[pos + 1] & 0x1f) << 8) | s[pos + 2]);
		size_t esil = ((s[pos + 3] & 0x0f) << 8) | s[pos + 4];
		if (pos + 5 + esil > len - 4) break;
		classify(e, s + pos + 5, esil);
		for (size_t i = 0; i + 2 <= esil;) {
			if (s[pos + 5 + i] == 0x09) svc.ca_in_pmt = true;
			i += 2 + s[pos + 5 + i + 1];
		}
		svc.es.push_back(e);
		pos += 5 + esil;
	}
	++revision_;
}

void PsiParser::on_sdt(const uint8_t* s, size_t len) {
	if (len < 15) return;
	if (!(s[5] & 1)) return;
	int tsid = (s[3] << 8) | s[4];
	if (tsid_ >= 0 && tsid != tsid_) return; // SDT actual should match PAT tsid
	int version = (s[5] >> 1) & 0x1f;
	int secno = s[6];
	auto vit = sdt_versions_.find(secno);
	if (vit != sdt_versions_.end() && vit->second == version) return;
	sdt_versions_[secno] = version;
	onid_ = (s[8] << 8) | s[9];
	size_t pos = 11;
	while (pos + 5 <= len - 4) {
		uint16_t sid = (uint16_t)((s[pos] << 8) | s[pos + 1]);
		bool fca = s[pos + 3] & 0x10;
		size_t dll = ((s[pos + 3] & 0x0f) << 8) | s[pos + 4];
		size_t d = pos + 5;
		if (d + dll > len - 4) break;
		auto& svc = services_[sid];
		svc.sid = sid;
		svc.have_sdt = true;
		svc.free_ca_mode = fca;
		for (size_t i = d; i + 2 <= d + dll;) {
			uint8_t tag = s[i], l = s[i + 1];
			if (i + 2 + l > d + dll) break;
			if (tag == 0x48 && l >= 3) {
				const uint8_t* q = s + i + 2;
				svc.service_type = q[0];
				size_t pl = q[1];
				if (2 + pl < l) {
					svc.provider = dvb_text(q + 2, pl);
					size_t nl = q[2 + pl];
					if (3 + pl + nl <= l) svc.name = dvb_text(q + 3 + pl, nl);
				}
			}
			i += 2 + l;
		}
		pos = d + dll;
	}
	++revision_;
}
