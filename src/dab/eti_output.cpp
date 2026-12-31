#include "dab/eti_output.h"

#include "ts/section.h"

EtiOutput::~EtiOutput() {
	stop_recording();
	tcp_.stop();
}

void EtiOutput::apply(const EtiOutputSettings& s) {
	bool restart = s.tcp != set_.tcp || s.tcp_port != set_.tcp_port || (s.tcp && !tcp_.running());
	set_ = s;
	error_.clear();
	if (restart) {
		tcp_.stop();
		if (s.tcp && s.tcp_port > 0) {
			std::string err;
			if (!tcp_.start("", s.tcp_port, err)) error_ = err;
		}
	}
	udp_ok_ = false;
	if (s.udp) {
		std::string err;
		udp_ok_ = UdpOut::parse_dest(s.udp_dest, udp_to_, err);
		if (!udp_ok_) error_ = "UDP: " + err;
	}
}

bool EtiOutput::record(const std::string& path, std::string& err) {
	stop_recording();
	rec_ = fopen(path.c_str(), "wb");
	if (!rec_) {
		err = "cannot write " + path;
		return false;
	}
	rec_path_ = path;
	recorded_ = 0;
	return true;
}

void EtiOutput::stop_recording() {
	if (rec_) fclose(rec_);
	rec_ = nullptr;
	rec_path_.clear();
}

void EtiOutput::feed_ts(const uint8_t* p, UdpOut& udp) {
	if (ts_pid(p) != pid_) return;
	if (offset_ == ETI_INPUT_V11) {
		int cc = p[3] & 15;
		bool has_payload = (p[3] & 0x10) != 0;
		if (has_payload && last_cc_ >= 0 && cc == last_cc_) return; // duplicate
		bool cc_err = has_payload && last_cc_ >= 0 && cc != ((last_cc_ + 1) & 15);
		if (cc_err) cc_errors_++;
		if (has_payload) last_cc_ = cc;
		v11_.feed(p, cc_err, [&](const uint8_t* ni) { on_eti(ni, udp); });
		return;
	}
	const uint8_t* pl;
	int cc = p[3] & 15;
	if (p[1] & 0x80) pl = p + 4; // transport error: pass the whole payload on, as ts2na does
	else {
		int off = ts_payload_offset(p);
		if (off < 0) return;
		pl = p + off;
		if (last_cc_ >= 0 && cc == last_cc_) return; // duplicate
		if (last_cc_ >= 0 && cc != ((last_cc_ + 1) & 15)) cc_errors_++;
	}
	last_cc_ = cc;
	pl += offset_;
	if (pl >= p + 188) return;
	na_.feed(pl, (size_t)(p + 188 - pl), [&](const uint8_t* ni) { on_eti(ni, udp); });
}

void EtiOutput::on_eti(const uint8_t* ni, UdpOut& udp) {
	if (on_frame) on_frame(ni);
	if (rec_) {
		if (fwrite(ni, ETI_NI_SIZE, 1, rec_) == 1) recorded_++;
	}
	EtiFrame f;
	if (!parse_eti_ni(ni, f, fcth_, prev_fct_)) {
		eti_errors_++;
		return;
	}
	eti_frames_++;
	nst_ = f.nst;
	mode_ = f.mid;
	if (f.ficf && f.fic) fic_.feed(f.fic, f.fic_len);
	if (!(set_.tcp && tcp_.running()) && !(set_.udp && udp_ok_)) return;
	build_edi_af(f, set_.fic, af_seq_++, af_);
	if (set_.tcp && tcp_.running()) tcp_.broadcast(af_.data(), af_.size());
	if (set_.udp && udp_ok_) {
		std::string err;
		bool ok = true;
		if (set_.pft) {
			for (auto& fr : pft_.fragment(af_)) ok &= udp.send(udp_to_, fr.data(), fr.size(), err);
		} else
			ok = udp.send(udp_to_, af_.data(), af_.size(), err);
		if (ok) {
			udp_packets_++;
			if (error_.rfind("UDP", 0) == 0) error_.clear();
		} else
			error_ = "UDP: " + err;
	}
}

EtiOutputStatus EtiOutput::status() const {
	EtiOutputStatus s;
	s.pid = pid_;
	s.offset = offset_;
	s.na = na_.stats();
	if (offset_ == ETI_INPUT_V11) {
		s.na = NaToNi::Stats {};
		s.na.synced = v11_.stats().synced;
		s.na.frames = v11_.stats().frames;
		s.na.resyncs = v11_.stats().bad;
	}
	s.eti_frames = eti_frames_;
	s.eti_errors = eti_errors_;
	s.nst = nst_;
	s.mode = mode_;
	s.ensemble = fic_.ensemble;
	s.eid = fic_.eid;
	for (auto& [sid, l] : fic_.services) s.services.push_back({sid, l});
	s.fibs = fic_.fibs;
	s.bad_fibs = fic_.bad_fibs;
	s.cc_errors = cc_errors_;
	s.tcp_clients = tcp_.clients();
	s.tcp_running = tcp_.running();
	s.udp_packets = udp_packets_;
	s.error = error_;
	s.recording = rec_path_;
	s.recorded = recorded_;
	s.settings = set_;
	return s;
}
