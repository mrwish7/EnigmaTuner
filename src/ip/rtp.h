#pragma once
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

// SAP (RFC 2974) / SDP parsing and RTP depacketizing for playing IP streams in the Watch tab.

// One media description announced via SAP/SDP
struct SdpMedia {
	std::string key;         // "addr:port" (same form as IpStreamInfo::rule_key)
	std::string name;        // s=
	std::string info;        // i=
	std::string media;       // audio / video / ...
	int pt = -1;             // first payload type of the m= line
	std::string encoding;    // rtpmap encoding name, e.g. "MP4A-LATM", "MPA" (static PTs filled in)
	int clock = 0, channels = 0;
	std::string fmtp;        // a=fmtp parameters for pt
	std::string sdp;         // the whole announcement (diagnostics)
};

// Parse a SAP packet. Returns false if it is not a (supported) SAP announcement.
bool parse_sap(const uint8_t* p, size_t len, bool& is_delete, std::string& sdp);
// All media descriptions of an SDP that carry a connection address
std::vector<SdpMedia> parse_sdp(const std::string& sdp);

// UDP payload of whole TS packets behind an optional short (< 64 bytes) non-RTP header, e.g. a
// 6-byte counter + 7x188 bytes: returns the header length (0 = plain TS), SIZE_MAX if not TS.
size_t ts_header_len(const uint8_t* p, size_t n);

// What an RTP audio payload actually contains, recognised from its sync patterns. Announcements
// are often loose (an SDP saying MPA for AAC, MP4A-LATM for complete LOAS frames, a payload type that
// does not match the m= line), so the content decides when it is recognisable.
enum class RtpAudio {
	Unknown,
	Loas,     // LOAS AudioSyncStream (0x2B7 sync + length): AAC in LATM, complete frames
	Adts,     // AAC ADTS frames
	Mpa,      // MPEG audio frames (layer I/II/III), no RFC 2250 header
	Mpa2250,  // RFC 2250: 4-byte header, then MPEG audio frames
};
RtpAudio sniff_rtp_audio(const uint8_t* rtp, size_t len); // whole RTP packet
const char* rtp_audio_name(RtpAudio a);                    // "AAC ADTS" ...
// Payload of an RTP packet (after CSRCs, header extension and padding); false if not RTP
bool rtp_payload(const uint8_t* p, size_t n, size_t& off, size_t& len);

// How a UDP stream can be fed to the embedded player
enum class PlayFormat {
	None,
	Ts,       // UDP payload is MPEG-TS
	RtpTs,    // RTP, MP2T payload (PT 33 or rtpmap MP2T)
	RtpMpa,   // RTP, MPEG audio (PT 14, RFC 2250)
	RtpLatm,  // RTP, MP4A-LATM with in-band config (RFC 3016, cpresent=1)
	RtpLoas,  // RTP payload already LOAS frames: passed through
	RtpAdts,  // RTP payload AAC ADTS frames: passed through
	RtpMpaRaw, // RTP payload MPEG audio frames without the RFC 2250 header: passed through
};
// kind: IpStreamInfo::kind; rtp_pt: -1 if not RTP; sdp: may be null; audio: sniffed payload.
// why: reason if None.
PlayFormat play_format(const std::string& kind, int rtp_pt, const SdpMedia* sdp, RtpAudio audio, std::string& why);
bool play_format_is_ts(PlayFormat f);
const char* rtp_static_pt_name(int pt); // "MPA" for 14 etc., nullptr if dynamic/unknown
const char* play_format_lavf(PlayFormat f); // libavformat demuxer for the depacketized bytes

class RtpDepacketizer {
public:
	using Output = std::function<void(const uint8_t* data, size_t len)>;
	explicit RtpDepacketizer(PlayFormat f) : fmt_(f) {}
	// One UDP payload in, zero or more chunks of the elementary/transport stream out
	void feed(const uint8_t* p, size_t len, const Output& out);
	uint64_t lost() const { return lost_; }

private:
	PlayFormat fmt_;
	bool have_seq_ = false;
	uint16_t seq_ = 0;
	uint64_t lost_ = 0;
	std::vector<uint8_t> latm_; // AudioMuxElement being assembled (until the marker bit)
	uint32_t latm_ts_ = 0;      // its RTP timestamp: a new one also ends it (senders without markers)
	void flush_latm(const Output& out);
};
