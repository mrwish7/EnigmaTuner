#include "core/mux.h"

#include <algorithm>
#include <chrono>

Mux::Mux() : psi_(std::make_unique<PsiParser>()) { reset_at_ = last_tick_ = now(); }

double Mux::now() const {
	return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

void Mux::reset() {
	std::lock_guard lk(mtx_);
	psi_ = std::make_unique<PsiParser>();
	sniff_.clear();
	mpe_.reset();
	ip_.clear();
	eti_.clear();
	pinned_.clear();
	unpinned_.clear();
	probes_.clear();
	probe_queue_.clear();
	probed_.clear();
	psi_rev_ = 0;
	rest_.clear();
	packets_ = 0;
	reset_at_ = last_tick_ = now();
}

void Mux::feed(const uint8_t* d, size_t n) {
	std::lock_guard lk(mtx_);
	double t = now();
	const uint8_t* p = d;
	size_t len = n;
	if (!rest_.empty()) {
		rest_.insert(rest_.end(), d, d + n);
		p = rest_.data();
		len = rest_.size();
	}
	size_t i = 0;
	while (i + 188 <= len) {
		if (p[i] != 0x47) {
			// resync: next 0x47 followed by another one 188 bytes on
			size_t j = i + 1;
			while (j + 188 < len && !(p[j] == 0x47 && p[j + 188] == 0x47)) ++j;
			i = j;
			if (i + 188 > len) break;
			continue;
		}
		on_packet(p + i, t);
		i += 188;
	}
	std::vector<uint8_t> left(p + i, p + len);
	rest_.swap(left);
}

void Mux::on_packet(const uint8_t* p, double t) {
	++packets_;
	psi_->feed(p);
	sniff_.feed(p, t);
	mpe_.feed(p, [&](uint16_t pid, const uint8_t* ip, size_t len) { ip_.on_datagram(pid, ip, len, t, out_); });
	if (!eti_.empty()) {
		auto it = eti_.find(ts_pid(p));
		if (it != eti_.end()) it->second->feed_ts(p, out_);
	}
}

void Mux::schedule(double t) {
	for (auto it = probes_.begin(); it != probes_.end();) {
		if (it->second >= t) {
			++it;
			continue;
		}
		// a probe that found MPE keeps being fetched (IP streams are what this app is for),
		// unless the user turned Keep off for it
		const PidInfo* p = sniff_.find(it->first);
		if (p && p->content == PidContent::Mpe && !unpinned_.count(it->first) && pinned_.size() < (size_t)max_auto_keep)
			pinned_.insert(it->first);
		it = probes_.erase(it);
	}
	// auto-probe the components of data services once their PMTs are in
	if (auto_probe && psi_->revision() != psi_rev_) {
		psi_rev_ = psi_->revision();
		for (auto& s : psi_->services()) {
			if (!s.have_pmt) continue;
			bool data_service = !s.is_tv() && !s.is_radio();
			for (auto& e : s.es) {
				// data components are probed in every service (MPE / EDI is often signalled as a radio
				// service); audio, video, subtitles and teletext are not
				if (e.kind == EsKind::Subtitle || e.kind == EsKind::Teletext) continue;
				if (e.kind == EsKind::Video || e.kind == EsKind::Audio) {
					// stream type 0x87 is E-AC-3 in ATSC, but these feeds use it for ETI: probe it in data services
					if (e.stream_type != 0x87 || !data_service) continue;
				}
				if (probed_.insert(e.pid).second) probe_queue_.push_back({e.pid, probe_secs});
			}
		}
	}
	// start queued probes while filters are free
	size_t fixed = 3 + pinned_.size() + eti_.size() + ip_.wanted_pids().size();
	for (auto& s : psi_->services())
		if (!s.have_pmt && s.pmt_pid && t - reset_at_ < 15) ++fixed;
	while (!probe_queue_.empty() && fixed + probes_.size() < (size_t)max_filters) {
		auto [pid, secs] = probe_queue_.front();
		probe_queue_.pop_front();
		probes_[pid] = t + secs;
	}
}

void Mux::tick() {
	std::lock_guard lk(mtx_);
	double t = now(), dt = t - last_tick_;
	if (dt >= 1.0) {
		sniff_.tick(t, dt);
		ip_.tick(dt);
		last_tick_ = t;
	}
	schedule(t);
}

std::set<uint16_t> Mux::wanted_pids() {
	std::lock_guard lk(mtx_);
	double t = now();
	std::set<uint16_t> w {0x00, 0x11, SAP_PID};
	for (auto& s : psi_->services())
		if (!s.have_pmt && s.pmt_pid && t - reset_at_ < 15) w.insert(s.pmt_pid);
	w.insert(pinned_.begin(), pinned_.end());
	for (auto& [pid, e] : eti_) w.insert(pid);
	for (auto p : ip_.wanted_pids()) w.insert(p);
	for (auto& [pid, end] : probes_) {
		if (w.size() >= (size_t)max_filters) break;
		w.insert(pid);
	}
	return w;
}

MuxView Mux::view() {
	std::lock_guard lk(mtx_);
	double t = now();
	MuxView v;
	v.since_reset = t - reset_at_;
	v.tsid = psi_->tsid();
	v.onid = psi_->onid();
	v.have_pat = v.tsid >= 0;
	std::set<uint16_t> in_pmt;
	for (auto& s : psi_->services()) {
		ServiceView sv;
		sv.svc = s;
		sv.data_service = !s.is_tv() && !s.is_radio();
		for (auto& e : s.es) {
			CompView c;
			c.es = e;
			if (auto* i = sniff_.find(e.pid)) {
				c.info = *i;
				c.seen = true;
			}
			c.pinned = pinned_.count(e.pid);
			c.probing = probes_.count(e.pid);
			c.eti = eti_.count(e.pid);
			in_pmt.insert(e.pid);
			sv.comps.push_back(c);
		}
		v.services.push_back(std::move(sv));
	}
	for (auto& [pid, i] : sniff_.pids())
		if (!in_pmt.count(pid) && pid > 0x1f && i.packets) {
			bool is_pmt = false;
			for (auto& s : v.services) is_pmt |= s.svc.pmt_pid == pid;
			if (!is_pmt) v.other_pids.push_back(i);
		}
	v.streams = ip_.streams(t);
	v.sap = ip_.sap(t);
	for (auto& [pid, e] : eti_) v.eti.push_back(e->status());
	v.mpe = mpe_.stats();
	v.pinned = pinned_;
	v.ignore_crc = mpe_.ignore_crc_pids();
	v.probes_active = probes_.size();
	v.probes_queued = probe_queue_.size();
	v.packets = packets_;
	v.out_iface = out_.iface();
	v.out_error = out_error_;
	return v;
}

void Mux::probe(uint16_t pid, double secs) {
	std::lock_guard lk(mtx_);
	probed_.insert(pid);
	probe_queue_.push_front({pid, secs});
	schedule(now());
}

void Mux::set_ignore_crc(uint16_t pid, bool on) {
	std::lock_guard lk(mtx_);
	auto s = mpe_.ignore_crc_pids();
	if (on) s.insert(pid);
	else s.erase(pid);
	mpe_.set_ignore_crc_pids(s);
}

void Mux::set_ignore_crc_pids(const std::set<uint16_t>& pids) {
	std::lock_guard lk(mtx_);
	mpe_.set_ignore_crc_pids(pids);
}

std::set<uint16_t> Mux::ignore_crc_pids() {
	std::lock_guard lk(mtx_);
	return mpe_.ignore_crc_pids();
}

void Mux::pin(uint16_t pid, bool on) {
	std::lock_guard lk(mtx_);
	if (on) {
		pinned_.insert(pid);
		unpinned_.erase(pid);
	} else {
		pinned_.erase(pid);
		unpinned_.insert(pid);
	}
}

void Mux::set_forward(const std::string& dest, bool on) {
	std::lock_guard lk(mtx_);
	ip_.set_forward(dest, on);
}

std::set<std::string> Mux::forward_rules() {
	std::lock_guard lk(mtx_);
	return ip_.rules();
}

void Mux::set_forward_rules(const std::set<std::string>& r) {
	std::lock_guard lk(mtx_);
	ip_.set_rules(r);
}

bool Mux::set_output(const std::string& iface, int ttl, std::string& err) {
	std::lock_guard lk(mtx_);
	bool ok = out_.open(iface, ttl, err);
	out_error_ = ok ? "" : err;
	return ok;
}

void Mux::add_eti(uint16_t pid, int offset, const EtiOutputSettings& s) {
	std::lock_guard lk(mtx_);
	auto& e = eti_[pid];
	if (!e) e = std::make_unique<EtiOutput>(pid, offset);
	e->apply(s);
}

void Mux::remove_eti(uint16_t pid) {
	std::lock_guard lk(mtx_);
	eti_.erase(pid);
}

void Mux::apply_eti(uint16_t pid, const EtiOutputSettings& s) {
	std::lock_guard lk(mtx_);
	if (auto it = eti_.find(pid); it != eti_.end()) it->second->apply(s);
}

bool Mux::record_eti(uint16_t pid, const std::string& path, std::string& err) {
	std::lock_guard lk(mtx_);
	auto it = eti_.find(pid);
	if (it == eti_.end()) {
		err = "no ETI output on that PID";
		return false;
	}
	return it->second->record(path, err);
}

void Mux::stop_record_eti(uint16_t pid) {
	std::lock_guard lk(mtx_);
	if (auto it = eti_.find(pid); it != eti_.end()) it->second->stop_recording();
}

bool Mux::has_eti(uint16_t pid) {
	std::lock_guard lk(mtx_);
	return eti_.count(pid) != 0;
}
