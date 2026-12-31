#include "ts/mpe.h"

#include <algorithm>
#include "net/sock.h"
#include <cstdio>
#include <cstring>

std::string IpInfo::src_str() const {
	char buf[INET6_ADDRSTRLEN] = {};
	inet_ntop(version == 6 ? AF_INET6 : AF_INET, src, buf, sizeof(buf));
	return buf;
}

std::string IpInfo::dst_str() const {
	char buf[INET6_ADDRSTRLEN] = {};
	inet_ntop(version == 6 ? AF_INET6 : AF_INET, dst, buf, sizeof(buf));
	return buf;
}

bool IpInfo::is_multicast() const { return version == 4 ? (dst[0] & 0xf0) == 0xe0 : dst[0] == 0xff; }

const char* ip_proto_name(uint8_t p) {
	switch (p) {
	case 1: return "ICMP";
	case 6: return "TCP";
	case 17: return "UDP";
	case 58: return "ICMPv6";
	default: return "IP";
	}
}

bool parse_ip(const uint8_t* p, size_t len, IpInfo& o) {
	if (len < 20) return false;
	o = IpInfo {};
	o.version = p[0] >> 4;
	if (o.version == 4) {
		o.ihl = (size_t)(p[0] & 0x0f) * 4;
		o.total_len = (size_t)((p[2] << 8) | p[3]);
		if (o.ihl < 20 || o.total_len < o.ihl || o.total_len > len) return false;
		o.proto = p[9];
		memcpy(o.src, p + 12, 4);
		memcpy(o.dst, p + 16, 4);
		uint16_t ff = (uint16_t)((p[6] << 8) | p[7]);
		o.more_frags = ff & 0x2000;
		o.frag_off = (uint16_t)((ff & 0x1fff) * 8);
		o.frag_id = (uint16_t)((p[4] << 8) | p[5]);
		o.is_fragment = o.more_frags || o.frag_off != 0;
		size_t l4 = o.ihl;
		if (o.proto == 17 && !o.is_fragment && o.total_len >= l4 + 8) {
			o.sport = (uint16_t)((p[l4] << 8) | p[l4 + 1]);
			o.dport = (uint16_t)((p[l4 + 2] << 8) | p[l4 + 3]);
			o.payload_off = l4 + 8;
			o.payload_len = o.total_len - o.payload_off;
		} else {
			o.payload_off = l4;
			o.payload_len = o.total_len - l4;
		}
		return true;
	}
	if (o.version == 6) {
		if (len < 40) return false;
		size_t plen = (size_t)((p[4] << 8) | p[5]);
		o.total_len = 40 + plen;
		if (o.total_len > len) return false;
		o.proto = p[6]; // extension headers not followed
		memcpy(o.src, p + 8, 16);
		memcpy(o.dst, p + 24, 16);
		if (o.proto == 17 && plen >= 8) {
			o.sport = (uint16_t)((p[40] << 8) | p[41]);
			o.dport = (uint16_t)((p[42] << 8) | p[43]);
			o.payload_off = 48;
			o.payload_len = o.total_len - 48;
		} else {
			o.payload_off = 40;
			o.payload_len = plen;
		}
		return true;
	}
	return false;
}

void MpeExtractor::reset() {
	asm_.clear();
	not_mpe_.clear();
	stats_ = Stats {}; // ignore_crc_ and forced_ are settings: kept
	frags_.clear();
}

void MpeExtractor::feed(const uint8_t* p, const Callback& cb) {
	uint16_t pid = ts_pid(p);
	if ((p[1] & 0x80) || pid == 0x1fff) return;       // transport error / null
	bool forced = forced_.count(pid);
	if (!forced && (pid < 0x20 || not_mpe_.count(pid))) return; // SI tables / ruled out
	if (p[3] >> 6) return;                              // scrambled
	int off = ts_payload_offset(p);
	if (off < 0) return;
	const uint8_t* payload = p + off;
	int plen = 188 - off;
	bool known = forced || stats_.pids.count(pid);
	if (!known) {
		if (!ts_pusi(p)) return;
		if (plen >= 3 && payload[0] == 0 && payload[1] == 0 && payload[2] == 1) { // PES start
			not_mpe_.insert(pid);
			return;
		}
		int ptr = payload[0];
		if (1 + ptr >= plen) return;
		if (payload[1 + ptr] != 0x3e) return; // another table (may still carry MPE later)
		stats_.pids[pid] = 0;
	}
	auto& a = asm_[pid];
	a.deliver_bad_crc = ignore_crc_ || ignore_pids_.count(pid) != 0;
	uint64_t bad_before = a.bad_crc;
	a.feed(p, [&](const uint8_t* s, size_t len) { on_section(pid, s, len, a.last_crc_ok, cb); });
	if (a.bad_crc != bad_before) {
		stats_.bad_crc += a.bad_crc - bad_before;
		stats_.bad_crc_pids[pid] += a.bad_crc - bad_before;
	}
}

static bool ipv4_header_ok(const uint8_t* p, size_t len) {
	if (len < 20 || (p[0] >> 4) != 4) return false;
	size_t ihl = (size_t)(p[0] & 0x0f) * 4;
	if (ihl < 20 || ihl > len) return false;
	uint32_t sum = 0;
	for (size_t i = 0; i < ihl; i += 2) sum += (uint32_t)((p[i] << 8) | p[i + 1]);
	while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
	return sum == 0xffff;
}

void MpeExtractor::on_section(uint16_t pid, const uint8_t* s, size_t len, bool crc_ok, const Callback& cb) {
	if (len < 16 || s[0] != 0x3e) return;
	++stats_.sections;
	bool syntax = s[1] & 0x80;
	(void)syntax; // CRC already checked by the assembler when syntax == 1
	bool payload_scrambled = (s[5] >> 4) & 3;
	bool llc_snap = s[5] & 0x02;
	uint8_t secno = s[6], last = s[7];
	if (payload_scrambled || secno != 0 || last != 0) {
		++stats_.skipped;
		return;
	}
	const uint8_t* d = s + 12;
	size_t dl = len - 12 - 4;
	if (llc_snap) {
		if (dl < 8 || d[0] != 0xaa || d[1] != 0xaa || d[2] != 0x03) {
			++stats_.skipped;
			return;
		}
		uint16_t et = (uint16_t)((d[6] << 8) | d[7]);
		if (et != 0x0800 && et != 0x86dd) {
			++stats_.skipped;
			return;
		}
		d += 8;
		dl -= 8;
	}
	deliver(pid, d, dl, crc_ok, cb);
}

void MpeExtractor::deliver(uint16_t pid, const uint8_t* ip, size_t len, bool crc_ok, const Callback& cb) {
	IpInfo info;
	if (!parse_ip(ip, len, info)) {
		++stats_.skipped;
		return;
	}
	if (!crc_ok) {
		// section CRC failed: only trust IPv4 datagrams whose header checksum is intact
		if (info.version != 4 || !ipv4_header_ok(ip, len)) {
			++stats_.skipped;
			return;
		}
		++stats_.bad_crc_used;
	}
	if (!info.is_fragment) {
		++stats_.datagrams;
		++stats_.pids[pid];
		cb(pid, ip, info.total_len);
		return;
	}
	// ---- IPv4 fragment reassembly ----
	char keybuf[64];
	snprintf(keybuf, sizeof(keybuf), "%02x%02x%02x%02x-%02x%02x%02x%02x-%u-%u", info.src[0], info.src[1], info.src[2],
	         info.src[3], info.dst[0], info.dst[1], info.dst[2], info.dst[3], info.frag_id, info.proto);
	auto& f = frags_[keybuf];
	f.seq = ++seq_;
	size_t dlen = info.total_len - info.ihl;
	size_t end = info.frag_off + dlen;
	if (end > 65535) {
		frags_.erase(keybuf);
		return;
	}
	if (f.data.size() < end) {
		f.data.resize(end);
		f.have.resize(end, false);
	}
	memcpy(f.data.data() + info.frag_off, ip + info.ihl, dlen);
	std::fill(f.have.begin() + info.frag_off, f.have.begin() + end, true);
	if (info.frag_off == 0) f.header.assign(ip, ip + info.ihl);
	if (!info.more_frags) f.total = end;
	if (f.total && !f.header.empty() && f.data.size() >= f.total) {
		bool complete = true;
		for (size_t i = 0; i < f.total && complete; ++i) complete = f.have[i];
		if (complete) {
			std::vector<uint8_t> out(f.header);
			out.insert(out.end(), f.data.begin(), f.data.begin() + f.total);
			size_t tl = out.size();
			out[2] = (uint8_t)(tl >> 8);
			out[3] = (uint8_t)tl;
			out[6] = out[7] = 0; // clear MF/offset
			// header checksum
			out[10] = out[11] = 0;
			uint32_t sum = 0;
			for (size_t i = 0; i + 1 < f.header.size(); i += 2) sum += (out[i] << 8) | out[i + 1];
			while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
			out[10] = (uint8_t)(~sum >> 8);
			out[11] = (uint8_t)~sum;
			frags_.erase(keybuf);
			++stats_.reassembled;
			++stats_.datagrams;
			++stats_.pids[pid];
			cb(pid, out.data(), out.size());
		}
	}
	// drop stale partial datagrams
	if (frags_.size() > 64) {
		auto oldest = frags_.begin();
		for (auto it = frags_.begin(); it != frags_.end(); ++it)
			if (it->second.seq < oldest->second.seq) oldest = it;
		frags_.erase(oldest);
	}
}
