#include "ip/ip_streams.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>

#include "dab/edi.h"
#include "ip/rtp.h"
#include "ts/mpe.h"

static std::string classify(const uint8_t* p, size_t n, uint16_t dport) {
	if (dport == 9875) return "SAP";
	if (const char* e = edi_kind(p, n)) return e;
	if (n >= 188 && p[0] == 0x47 && n % 188 == 0) return "MPEG-TS";
	if (n >= 12 && (p[0] >> 6) == 2) {
		if (p[1] >= 200 && p[1] <= 204) return "RTCP";
		size_t hl = 12 + (p[0] & 0x0f) * 4;
		if (n > hl && p[hl] == 0x47 && (n - hl) % 188 == 0) return "RTP / MPEG-TS";
		return "RTP";
	}
	if (size_t k = ts_header_len(p, n); k && k != SIZE_MAX) return "MPEG-TS (" + std::to_string(k) + "-byte header)";
	return "UDP";
}

static int sdp_xpid(const std::string& sdp) {
	// a=X-PID:<n> (any case, at session or media level)
	for (size_t i = 0; i < sdp.size();) {
		size_t e = sdp.find_first_of("\r\n", i);
		if (e == std::string::npos) e = sdp.size();
		std::string l = sdp.substr(i, e - i);
		std::string low = l;
		for (auto& c : low) c = (char)tolower((unsigned char)c);
		if (low.rfind("a=x-pid:", 0) == 0) return (int)strtol(l.c_str() + 8, nullptr, 0);
		i = e + 1;
	}
	return -1;
}

void IpStreams::on_sap(const uint8_t* p, size_t len, const std::string& src, double now) {
	bool del = false;
	std::string text;
	if (!parse_sap(p, len, del, text)) return;
	auto media = parse_sdp(text);
	std::string dest = media.empty() ? "" : media.front().key;
	char ob[INET6_ADDRSTRLEN] = {};
	inet_ntop((p[0] & 0x10) ? AF_INET6 : AF_INET, p + 4, ob, sizeof(ob));
	std::string origin = ob;
	if (origin == "0.0.0.0" || origin == "::") origin = src;
	std::string key = origin + "|" + dest + "|" + (media.empty() ? text.substr(0, 40) : media.front().name);
	auto& a = sap_[key];
	a.e.key = key;
	a.e.origin = origin;
	a.e.count++;
	a.last_seen = now;
	if (del) {
		sap_.erase(key);
		return;
	}
	a.e.text = text;
	a.e.dest = dest;
	a.e.xpid = sdp_xpid(text);
	if (!media.empty()) {
		auto& m = media.front();
		a.e.name = m.name;
		a.e.info = m.info;
		a.e.codec = m.encoding;
		if (m.clock) a.e.codec += "/" + std::to_string(m.clock);
		if (m.channels) a.e.codec += "/" + std::to_string(m.channels);
	}
}

void IpStreams::on_datagram(uint16_t pid, const uint8_t* ip, size_t len, double now, UdpOut& out) {
	IpInfo info;
	if (!parse_ip(ip, len, info) || info.is_fragment) return;
	++datagrams_;
	std::string src = info.src_str(), dst = info.dst_str();
	char key[160];
	snprintf(key, sizeof(key), "%u|%s|%s|%u|%u", pid, src.c_str(), dst.c_str(), info.dport, info.proto);
	auto it = streams_.find(key);
	if (it == streams_.end()) {
		S s;
		auto& i = s.info;
		i.key = key;
		i.dest = (info.version == 6 ? "[" + dst + "]" : dst) + ":" + std::to_string(info.dport);
		i.pid = pid;
		i.src = src;
		i.dst = dst;
		i.sport = info.sport;
		i.dport = info.dport;
		i.multicast = info.is_multicast();
		i.kind = info.proto == 17 ? classify(ip + info.payload_off, info.payload_len, info.dport) : ip_proto_name(info.proto);
		it = streams_.emplace(key, s).first;
	}
	S& s = it->second;
	s.info.packets++;
	s.info.bytes += info.payload_len;
	s.last_seen = now;
	if (info.proto == 17 && info.dport == 9875) on_sap(ip + info.payload_off, info.payload_len, src, now);
	if (!rules_.count(s.info.dest)) return;
	if (info.proto != 17) {
		s.info.fwd_error = "only UDP can be forwarded";
		return;
	}
	if (info.version != 4) {
		s.info.fwd_error = "IPv6 not forwarded";
		return;
	}
	sockaddr_in to {};
	to.sin_family = AF_INET;
	memcpy(&to.sin_addr, info.dst, 4);
	to.sin_port = htons(info.dport);
	std::string err;
	if (out.send(to, ip + info.payload_off, info.payload_len, err)) {
		s.info.fwd_packets++;
		s.info.fwd_error.clear();
	} else
		s.info.fwd_error = err;
}

void IpStreams::set_forward(const std::string& dest, bool on) {
	if (on) rules_.insert(dest);
	else rules_.erase(dest);
	for (auto& [k, s] : streams_)
		if (s.info.dest == dest) s.info.fwd_error.clear();
}

std::vector<IpStream> IpStreams::streams(double now) const {
	std::map<std::string, const SapEntry*> by_dest;
	for (auto& [k, a] : sap_) by_dest[a.e.dest] = &a.e;
	std::vector<IpStream> v;
	for (auto& [k, s] : streams_) {
		IpStream i = s.info;
		i.age_s = now - s.last_seen;
		i.forward = rules_.count(i.dest) != 0;
		if (auto d = by_dest.find(i.dest); d != by_dest.end()) {
			i.name = d->second->name;
			i.codec = d->second->codec;
		}
		if (i.kind == "SAP")
			i.sap_count += (int)sap_.size();
		v.push_back(i);
	}
	std::stable_sort(v.begin(), v.end(), [](auto& a, auto& b) { return a.pid != b.pid ? a.pid < b.pid : a.dest < b.dest; });
	return v;
}

std::vector<SapEntry> IpStreams::sap(double now) const {
	std::set<std::string> receiving;
	for (auto& [k, s] : streams_) receiving.insert(s.info.dest);
	std::vector<SapEntry> v;
	for (auto& [k, a] : sap_) {
		SapEntry e = a.e;
		e.age_s = now - a.last_seen;
		e.receiving = receiving.count(e.dest) != 0;
		e.forward = rules_.count(e.dest) != 0;
		v.push_back(e);
	}
	std::stable_sort(v.begin(), v.end(), [](auto& a, auto& b) { return a.name < b.name; });
	return v;
}

std::set<uint16_t> IpStreams::wanted_pids() const {
	std::set<uint16_t> s;
	for (auto& [k, a] : sap_)
		if (a.e.xpid >= 0 && a.e.xpid < 0x1fff && rules_.count(a.e.dest)) s.insert((uint16_t)a.e.xpid);
	for (auto& [k, st] : streams_)
		if (rules_.count(st.info.dest)) s.insert(st.info.pid);
	return s;
}

void IpStreams::tick(double dt) {
	for (auto& [k, s] : streams_) {
		s.info.rate_kbps = dt > 0 ? (double)(s.info.bytes - s.last_bytes) * 8 / dt / 1000 : 0;
		s.last_bytes = s.info.bytes;
	}
}

void IpStreams::clear() {
	streams_.clear();
	sap_.clear();
	datagrams_ = 0;
}

int save_sdp_files(const std::vector<SapEntry>& anns, const std::string& dir, std::string& err) {
	namespace fs = std::filesystem;
	fs::path base(std::u8string(dir.begin(), dir.end()));
	std::error_code ec;
	fs::create_directories(base, ec);
	if (ec) {
		err = "cannot create " + dir + ": " + ec.message();
		return 0;
	}
	auto clean = [](const std::string& s) {
		std::string r;
		for (unsigned char c : s) {
			if (isalnum(c) || c == '-' || c == '.' || c == '(' || c == ')') r += (char)c;
			else if (!r.empty() && r.back() != '_') r += '_';
		}
		while (!r.empty() && (r.back() == '_' || r.back() == '.')) r.pop_back();
		if (r.size() > 60) r.resize(60);
		return r;
	};
	std::set<std::string> used;
	int n = 0;
	for (auto& a : anns) {
		std::string stem = clean(a.name), where = clean(a.dest.empty() ? "from " + a.origin : a.dest);
		stem = stem.empty() ? where : stem + "_" + where;
		if (stem.empty()) stem = "sdp";
		std::string fn = stem;
		for (int i = 2; used.count(fn); ++i) fn = stem + "-" + std::to_string(i);
		used.insert(fn);
		// CRLF line endings (RFC 4566); some uplinks send bare CR, which strict parsers reject
		std::string out;
		for (size_t i = 0; i < a.text.size(); ++i) {
			char c = a.text[i];
			if (c == '\r' || c == '\n') {
				if (c == '\r' && i + 1 < a.text.size() && a.text[i + 1] == '\n') ++i;
				out += "\r\n";
			} else if (c)
				out += c;
		}
		if (out.size() < 2 || out.compare(out.size() - 2, 2, "\r\n") != 0) out += "\r\n";
		fs::path path = base / (fn + ".sdp");
#ifdef _WIN32
		FILE* f = _wfopen(path.c_str(), L"wb");
#else
		FILE* f = fopen(path.c_str(), "wb");
#endif
		bool ok = f && fwrite(out.data(), 1, out.size(), f) == out.size();
		if (f && fclose(f) != 0) ok = false;
		if (!ok) {
			if (err.empty()) err = "cannot write " + fn + ".sdp: " + strerror(errno);
			continue;
		}
		++n;
	}
	return n;
}
