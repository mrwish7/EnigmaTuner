#include "ip/rtp.h"

#include <algorithm>
#include "net/sock.h"
#include <cctype>
#include <cstring>
#include <map>

bool parse_sap(const uint8_t* d, size_t n, bool& is_delete, std::string& sdp) {
	if (n < 4) return false;
	uint8_t flags = d[0];
	if ((flags >> 5) != 1) return false;          // SAP version 1
	if (flags & 0x03) return false;               // encrypted / compressed: not supported
	is_delete = flags & 0x04;
	size_t off = 4 + ((flags & 0x10) ? 16 : 4) + (size_t)d[1] * 4; // origin + authentication data
	if (off >= n) return false;
	const char* p = (const char*)d + off;
	size_t len = n - off;
	if (len < 3 || strncmp(p, "v=0", 3) != 0) {   // optional payload type, NUL terminated
		const void* z = memchr(p, 0, len);
		if (!z) return false;
		std::string ptype(p, (const char*)z);
		if (ptype != "application/sdp") return false;
		size_t skip = (size_t)((const char*)z - p) + 1;
		p += skip;
		len -= skip;
	}
	sdp.assign(p, len);
	while (!sdp.empty() && sdp.back() == '\0') sdp.pop_back();
	return true;
}

static std::string trim(std::string s) {
	while (!s.empty() && isspace((unsigned char)s.back())) s.pop_back();
	size_t i = 0;
	while (i < s.size() && isspace((unsigned char)s[i])) ++i;
	return s.substr(i);
}

static std::string upper(std::string s) {
	for (auto& c : s) c = (char)toupper((unsigned char)c);
	return s;
}

std::vector<SdpMedia> parse_sdp(const std::string& text) {
	// split on CRLF, CR or LF (some senders use bare CR)
	std::vector<std::string> lines;
	std::string cur;
	for (char c : text) {
		if (c == '\r' || c == '\n') {
			if (!cur.empty()) lines.push_back(cur);
			cur.clear();
		} else
			cur += c;
	}
	if (!cur.empty()) lines.push_back(cur);

	std::string name, info, session_c;
	std::vector<SdpMedia> out;
	struct M {
		SdpMedia m;
		int port = 0;
		std::string c;
		std::map<int, std::string> rtpmap, fmtp;
	};
	std::vector<M> media;
	auto conn_addr = [](const std::string& v) { // "IN IP4 230.0.0.3/16" -> 230.0.0.3
		size_t sp = v.rfind(' ');
		std::string a = sp == std::string::npos ? v : v.substr(sp + 1);
		return a.substr(0, a.find('/'));
	};
	for (auto& l : lines) {
		if (l.size() < 2 || l[1] != '=') continue;
		std::string v = trim(l.substr(2));
		char t = l[0];
		if (t == 's' && media.empty()) name = v;
		else if (t == 'i' && media.empty()) info = v;
		else if (t == 'c') (media.empty() ? session_c : media.back().c) = conn_addr(v);
		else if (t == 'm') {
			M m;
			char mt[32] = {}, proto[32] = {};
			int port = 0, pt = -1;
			if (sscanf(v.c_str(), "%31s %d %31s %d", mt, &port, proto, &pt) >= 3) {
				m.m.media = mt;
				m.port = port;
				m.m.pt = pt;
				media.push_back(m);
			}
		} else if (t == 'a' && !media.empty()) {
			int pt;
			char rest[256] = {};
			if (sscanf(v.c_str(), "rtpmap:%d %255[^\n]", &pt, rest) == 2) media.back().rtpmap[pt] = rest;
			else if (sscanf(v.c_str(), "fmtp:%d %255[^\n]", &pt, rest) == 2) media.back().fmtp[pt] = rest;
		}
	}
	for (auto& m : media) {
		std::string c = m.c.empty() ? session_c : m.c;
		if (c.empty() || m.port <= 0) continue;
		SdpMedia r = m.m;
		r.key = c + ":" + std::to_string(m.port);
		r.name = name;
		r.info = info;
		auto rm = m.rtpmap.find(r.pt);
		if (rm != m.rtpmap.end()) { // "MP4A-LATM/48000/2"
			std::string s = rm->second;
			size_t a = s.find('/');
			r.encoding = upper(s.substr(0, a));
			if (a != std::string::npos) {
				r.clock = atoi(s.c_str() + a + 1);
				size_t b = s.find('/', a + 1);
				if (b != std::string::npos) r.channels = atoi(s.c_str() + b + 1);
			}
		} else if (r.pt == 14) {
			r.encoding = "MPA";
			r.clock = 90000;
		} else if (r.pt == 33) {
			r.encoding = "MP2T";
			r.clock = 90000;
		}
		auto fm = m.fmtp.find(r.pt);
		if (fm != m.fmtp.end()) r.fmtp = fm->second;
		r.sdp = text;
		out.push_back(r);
	}
	return out;
}

size_t ts_header_len(const uint8_t* p, size_t n) {
	if (n < 188) return SIZE_MAX;
	size_t k = n % 188;
	if (k >= 64) return SIZE_MAX;
	for (size_t i = k; i < n; i += 188)
		if (p[i] != 0x47) return SIZE_MAX;
	return k;
}

bool rtp_payload(const uint8_t* p, size_t n, size_t& off, size_t& len) {
	if (n < 12 || (p[0] >> 6) != 2) return false;
	size_t hl = 12 + (size_t)(p[0] & 0x0f) * 4;
	if (p[0] & 0x10) { // header extension
		if (n < hl + 4) return false;
		hl += 4 + (size_t)((p[hl + 2] << 8) | p[hl + 3]) * 4;
	}
	if (p[0] & 0x20) n -= std::min<size_t>(n, p[n - 1]); // padding
	if (n <= hl) return false;
	off = hl;
	len = n - hl;
	return true;
}

// MPEG audio frame header: sync, layer != reserved, bitrate != bad, sample rate != reserved
static bool mpa_header(const uint8_t* p, size_t n) {
	return n >= 4 && p[0] == 0xff && (p[1] & 0xe0) == 0xe0 && (p[1] & 0x06) != 0 && (p[1] & 0x18) != 0x08 &&
	       (p[2] >> 4) != 15 && ((p[2] >> 2) & 3) != 3;
}

RtpAudio sniff_rtp_audio(const uint8_t* rtp, size_t n) {
	size_t off, len;
	if (!rtp_payload(rtp, n, off, len)) return RtpAudio::Unknown;
	const uint8_t* p = rtp + off;
	if (len >= 3 && p[0] == 0x56 && (p[1] & 0xe0) == 0xe0) {
		size_t fl = ((size_t)(p[1] & 0x1f) << 8) | p[2];
		if (fl > 0 && (3 + fl == len || (3 + fl < len && len >= 3 + fl + 2 && p[3 + fl] == 0x56 && (p[4 + fl] & 0xe0) == 0xe0) ||
		               3 + fl > len))
			return RtpAudio::Loas;
	}
	// ADTS: sync, layer 00, sampling index valid, frame length >= header
	if (len >= 7 && p[0] == 0xff && (p[1] & 0xf6) == 0xf0 && ((p[2] >> 2) & 0x0f) <= 12) {
		size_t fl = ((size_t)(p[3] & 3) << 11) | ((size_t)p[4] << 3) | (p[5] >> 5);
		if (fl >= 7) return RtpAudio::Adts;
	}
	if (mpa_header(p, len)) return RtpAudio::Mpa;
	if (len >= 8 && p[0] == 0 && p[1] == 0 && mpa_header(p + 4, len - 4)) return RtpAudio::Mpa2250;
	return RtpAudio::Unknown;
}

const char* rtp_audio_name(RtpAudio a) {
	switch (a) {
	case RtpAudio::Loas: return "AAC LATM (LOAS)";
	case RtpAudio::Adts: return "AAC ADTS";
	case RtpAudio::Mpa: return "MPEG audio";
	case RtpAudio::Mpa2250: return "MPEG audio (RFC 2250)";
	default: return "";
	}
}

PlayFormat play_format(const std::string& kind, int rtp_pt, const SdpMedia* sdp, RtpAudio audio, std::string& why) {
	if (kind.compare(0, 7, "MPEG-TS") == 0) return PlayFormat::Ts; // also "MPEG-TS (6-byte header)"
	if (kind == "RTP / MPEG-TS") return PlayFormat::RtpTs;
	if (kind != "RTP" || rtp_pt < 0) {
		why = "not an audio/video stream";
		return PlayFormat::None;
	}
	// What the payload looks like wins over what was announced
	switch (audio) {
	case RtpAudio::Loas: return PlayFormat::RtpLoas;
	case RtpAudio::Adts: return PlayFormat::RtpAdts;
	case RtpAudio::Mpa: return PlayFormat::RtpMpaRaw;
	case RtpAudio::Mpa2250: return PlayFormat::RtpMpa;
	default: break;
	}
	// The announcement for this address:port describes the stream even if its m= payload type
	// differs from the one in the packets (seen with static PT 14 announced, dynamic 99 sent)
	std::string enc = sdp ? sdp->encoding : "";
	if (enc.empty()) {
		if (rtp_pt == 14) enc = "MPA";
		else if (rtp_pt == 33) enc = "MP2T";
	}
	if (enc == "MP2T") return PlayFormat::RtpTs;
	if (enc == "MPA") return PlayFormat::RtpMpa;
	if (enc == "MP4A-LATM") {
		std::string f = sdp ? sdp->fmtp : "";
		std::transform(f.begin(), f.end(), f.begin(), ::tolower);
		if (f.find("cpresent=0") != std::string::npos) {
			why = "MP4A-LATM with out-of-band config is not supported";
			return PlayFormat::None;
		}
		return PlayFormat::RtpLatm;
	}
	if (enc.empty()) why = "RTP payload type " + std::to_string(rtp_pt) + " unknown (no SDP announcement seen)";
	else why = "RTP " + enc + " is not supported";
	return PlayFormat::None;
}

const char* rtp_static_pt_name(int pt) {
	switch (pt) {
	case 0: return "PCMU";
	case 8: return "PCMA";
	case 10:
	case 11: return "L16";
	case 14: return "MPA";
	case 26: return "JPEG";
	case 32: return "MPV";
	case 33: return "MP2T";
	default: return nullptr;
	}
}

bool play_format_is_ts(PlayFormat f) { return f == PlayFormat::Ts || f == PlayFormat::RtpTs; }

const char* play_format_lavf(PlayFormat f) {
	switch (f) {
	case PlayFormat::Ts:
	case PlayFormat::RtpTs: return "mpegts";
	case PlayFormat::RtpMpa:
	case PlayFormat::RtpMpaRaw: return "mp3"; // libavformat's MPEG audio (layer I/II/III) demuxer
	case PlayFormat::RtpLatm:
	case PlayFormat::RtpLoas: return "loas";
	case PlayFormat::RtpAdts: return "aac"; // ADTS
	default: return "";
	}
}

void RtpDepacketizer::feed(const uint8_t* p, size_t n, const Output& out) {
	if (fmt_ == PlayFormat::Ts) {
		size_t k = ts_header_len(p, n); // skip a proprietary header in front of the packets
		if (k != SIZE_MAX) out(p + k, n - k);
		return;
	}
	// RTP header (RFC 3550)
	size_t hl, len;
	if (!rtp_payload(p, n, hl, len)) return;
	bool marker = p[1] & 0x80;
	uint16_t seq = (uint16_t)((p[2] << 8) | p[3]);
	uint32_t ts = (uint32_t)p[4] << 24 | (uint32_t)p[5] << 16 | (uint32_t)p[6] << 8 | p[7];
	if (have_seq_ && seq != (uint16_t)(seq_ + 1)) {
		lost_ += (uint16_t)(seq - seq_ - 1);
		latm_.clear(); // a lost packet may have carried part of the element
	}
	have_seq_ = true;
	seq_ = seq;
	const uint8_t* pl = p + hl;

	switch (fmt_) {
	case PlayFormat::RtpTs:
	case PlayFormat::RtpLoas:
	case PlayFormat::RtpAdts:
	case PlayFormat::RtpMpaRaw: out(pl, len); break; // self-delimiting frames: the demuxer resyncs
	case PlayFormat::RtpMpa: // 4-byte RFC 2250 header (MBZ, fragment offset), then MPEG audio frames
		if (len > 4) out(pl + 4, len - 4);
		break;
	case PlayFormat::RtpLatm: // AudioMuxElement(1) -> LOAS AudioSyncStream (0x2B7 sync + 13-bit length)
		// An element ends at the marker bit, or where the next one starts (new timestamp)
		if (!latm_.empty() && ts != latm_ts_) flush_latm(out);
		latm_ts_ = ts;
		latm_.insert(latm_.end(), pl, pl + len);
		if (marker) flush_latm(out);
		else if (latm_.size() > 8191) latm_.clear();
		break;
	default: break;
	}
}

void RtpDepacketizer::flush_latm(const Output& out) {
	if (!latm_.empty() && latm_.size() <= 8191) {
		uint8_t h[3] = {0x56, (uint8_t)(0xe0 | (latm_.size() >> 8)), (uint8_t)latm_.size()};
		out(h, 3);
		out(latm_.data(), latm_.size());
	}
	latm_.clear();
}
