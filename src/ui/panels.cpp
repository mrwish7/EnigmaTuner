#include "ui/panels.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <ctime>
#include <string>
#include <set>
#include <vector>

#include "app/app.h"
#include "ui/theme.h"
#include "ui/widgets.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#endif

namespace {

double mono_now() {
	return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

ImVec4 col(ImU32 c) { return ImGui::ColorConvertU32ToFloat4(c); }

struct Iface {
	std::string addr, label;
};

std::vector<Iface> local_ipv4() {
	std::vector<Iface> v;
	v.push_back({"0.0.0.0", "System default (0.0.0.0)"});
	v.push_back({"127.0.0.1", "127.0.0.1 (loopback, this PC only)"});
#ifdef _WIN32
	ULONG len = 32 * 1024;
	std::vector<uint8_t> buf(len);
	auto* aa = (IP_ADAPTER_ADDRESSES*)buf.data();
	if (GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr,
	                         aa, &len) == NO_ERROR) {
		for (auto* a = aa; a; a = a->Next) {
			if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
			char name[256];
			WideCharToMultiByte(CP_UTF8, 0, a->FriendlyName, -1, name, sizeof(name), nullptr, nullptr);
			for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
				char ip[64];
				auto* sin = (sockaddr_in*)u->Address.lpSockaddr;
				inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
				v.push_back({ip, std::string(ip) + " (" + name + ")"});
			}
		}
	}
#else
	ifaddrs* ifs = nullptr;
	if (getifaddrs(&ifs) == 0) {
		for (auto* i = ifs; i; i = i->ifa_next) {
			if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
			char ip[64];
			inet_ntop(AF_INET, &((sockaddr_in*)i->ifa_addr)->sin_addr, ip, sizeof(ip));
			if (!strcmp(ip, "127.0.0.1")) continue;
			v.push_back({ip, std::string(ip) + " (" + i->ifa_name + ")"});
		}
		freeifaddrs(ifs);
	}
#endif
	return v;
}

// UI state that is not part of the config
struct UiState {
	bool settings_open = false;
	SshParams edit_ssh;
	char host[128] {}, user[64] {}, pass[128] {};
	char sdp_dir[512] {};
	char udp_group[64] {};
	char lnb[32] {};
	int manual_pid = 0;
	std::vector<float> sig_hist, snr_hist;
	double last_hist = 0;
	uint64_t last_bytes = 0;
	double rate_kbps = 0;
	uint32_t hist_serial = 0;
	std::vector<Iface> ifaces;
	double ifaces_at = -100;
	std::string flash;
	double flash_at = 0;
	std::map<uint16_t, EtiOutputSettings> eti_edit;
	std::map<uint16_t, std::string> eti_dest_edit;
	std::string tab_request;
	bool log_autoscroll = true;
	std::set<uint32_t> auto_opened;
	bool want_settings = false;
	std::string out_iface;
	int ttl = 1;
};
UiState S;

void flash(const std::string& s) {
	S.flash = s;
	S.flash_at = mono_now();
}

std::string iface_label(const std::string& addr) {
	for (auto& i : S.ifaces)
		if (i.addr == addr) return i.label;
	return addr;
}

void refresh_ifaces(bool force = false) {
	double t = mono_now();
	if (force || t - S.ifaces_at > 10) {
		S.ifaces = local_ipv4();
		S.ifaces_at = t;
	}
}

// What a receiver needs to get a forwarded stream: udp://group:port, plus ?iface= on loopback
// (receivers join on the default interface otherwise; EDIplayer understands ?iface=)
std::string receive_url(const App& app, const std::string& dest) {
	std::string u = "udp://" + dest;
	if (app.cfg.out_iface == "127.0.0.1") u += "?iface=127.0.0.1";
	return u;
}

void copy_text(const std::string& s) {
	ImGui::SetClipboardText(s.c_str());
	flash("Copied " + s);
}

// "Copy" button for a forwarded group:port; right-click for other spellings
void copy_button(const App& app, const std::string& dest) {
	ImGui::PushID(dest.c_str());
	std::string url = receive_url(app, dest);
	if (ImGui::SmallButton("Copy")) copy_text(url);
	if (ImGui::IsItemHovered()) ImGui::SetTooltip("Copy %s\nRight-click for other forms", url.c_str());
	if (ImGui::BeginPopupContextItem("##copyforms")) {
		std::vector<std::string> forms {"udp://" + dest};
		if (app.cfg.out_iface != "0.0.0.0") forms.push_back("udp://" + dest + "?iface=" + app.cfg.out_iface);
		forms.push_back("udp://@" + dest + "   (VLC / ffmpeg)");
		forms.push_back(dest);
		for (auto& f : forms)
			if (ImGui::Selectable(("Copy " + f).c_str())) copy_text(f.substr(0, f.find("   (")));
		ImGui::EndPopup();
	}
	ImGui::PopID();
}

double snr_db(const App& app, const BoxState& b, bool* percent) {
	*percent = false;
	if (!std::isnan(b.cnr_db)) return b.cnr_db;
	if (b.snr_raw < 0) return NAN;
	switch (app.cfg.snr_scale) {
	case 1: return b.snr_raw / 10.0;
	case 2: *percent = true; return b.snr_raw * 100.0 / 65535.0;
	default: return b.snr_raw / 100.0;
	}
}

bool connected(const BoxState& b) {
	return b.phase == BoxPhase::Ready || b.phase == BoxPhase::Tuning || b.phase == BoxPhase::Locked ||
	       b.phase == BoxPhase::NoLock;
}

ImU32 phase_color(BoxPhase p) {
	switch (p) {
	case BoxPhase::Locked: return theme::GOOD;
	case BoxPhase::Ready: return theme::ACCENT;
	case BoxPhase::Connecting:
	case BoxPhase::Tuning: return theme::WARN;
	case BoxPhase::NoLock:
	case BoxPhase::Failed: return theme::BAD;
	default: return theme::TEXT_DIM;
	}
}

std::string fmt_rate(double kbps) {
	char b[32];
	if (kbps >= 1000) snprintf(b, sizeof(b), "%.2f Mbit/s", kbps / 1000);
	else snprintf(b, sizeof(b), "%.0f kbit/s", kbps);
	return b;
}

// ---------------------------------------------------------------- settings

void open_settings(App& app) {
	S.want_settings = true;
	S.settings_open = true;
	S.out_iface = app.cfg.out_iface;
	S.ttl = app.cfg.ttl;
	refresh_ifaces(true);
	snprintf(S.host, sizeof(S.host), "%s", app.cfg.ssh.host.c_str());
	snprintf(S.user, sizeof(S.user), "%s", app.cfg.ssh.user.c_str());
	snprintf(S.pass, sizeof(S.pass), "%s", app.cfg.ssh.password.c_str());
	snprintf(S.sdp_dir, sizeof(S.sdp_dir), "%s", app.cfg.sdp_dir.c_str());
	snprintf(S.udp_group, sizeof(S.udp_group), "%s", app.cfg.eti_udp_group.c_str());
	S.edit_ssh = app.cfg.ssh;
}

void draw_settings(App& app) {
	if (S.want_settings) {
		ImGui::OpenPopup("Settings");
		S.want_settings = false;
	}
	ImGui::SetNextWindowSize(ImVec2(620, 0), ImGuiCond_Appearing);
	if (!ImGui::BeginPopupModal("Settings", &S.settings_open, ImGuiWindowFlags_NoSavedSettings)) return;
	Config& c = app.cfg;
	float lw = 220;
	auto label = [&](const char* l) {
		ImGui::AlignTextToFramePadding();
		ImGui::TextUnformatted(l);
		ImGui::SameLine(lw);
		ImGui::SetNextItemWidth(-1);
	};
	ui::card_header("Receiver (SSH)", theme::ACCENT);
	label("Host / IP");
	ImGui::InputText("##host", S.host, sizeof(S.host));
	label("SSH port");
	ImGui::InputInt("##port", &S.edit_ssh.port);
	label("User");
	ImGui::InputText("##user", S.user, sizeof(S.user));
	label("Password");
	ImGui::InputText("##pass", S.pass, sizeof(S.pass), ImGuiInputTextFlags_Password);
	label("Frontend / demux");
	ImGui::SetNextItemWidth(120);
	ImGui::InputInt("##fe", &c.frontend);
	ImGui::SameLine();
	ImGui::SetNextItemWidth(120);
	ImGui::InputInt("##dmx", &c.demux);
	c.frontend = std::clamp(c.frontend, 0, 7);
	c.demux = std::clamp(c.demux, 0, 7);
	ImGui::TextDisabled("The password is stored encrypted for this Windows user.");
	ImGui::Spacing();

	ui::card_header("Forwarding (IP streams, ETI -> EDI over UDP)", theme::ACCENT);
	label("Send from");
	if (ImGui::BeginCombo("##iface", iface_label(S.out_iface).c_str())) {
		for (auto& i : S.ifaces)
			if (ImGui::Selectable(i.label.c_str(), i.addr == S.out_iface)) S.out_iface = i.addr;
		ImGui::EndCombo();
	}
	label("Multicast TTL");
	ImGui::InputInt("##ttl", &S.ttl);
	S.ttl = std::clamp(S.ttl, 1, 64);
	if (S.out_iface == "127.0.0.1")
		ImGui::TextWrapped("Loopback: only receivers on this PC that join on 127.0.0.1 get the streams "
		                   "(EDIplayer: udp://group:port?iface=127.0.0.1). Copy buttons add this for you.");
	else
		ImGui::TextDisabled("Streams go to their original group:port; receivers on this PC and the LAN can join normally.");
	ImGui::Spacing();

	ui::card_header("Signal", theme::ACCENT);
	label("SNR value from the driver");
	const char* scales[] = {"0.01 dB units (most drivers)", "0.1 dB units", "16-bit percentage"};
	ImGui::Combo("##snr", &c.snr_scale, scales, 3);
	ImGui::Spacing();

	ui::card_header("Services", theme::ACCENT);
	if (ImGui::Checkbox("Probe data PIDs automatically after tuning", &c.auto_probe)) app.mux.auto_probe = c.auto_probe;
	ui::help_marker("Fetches each data component for a few seconds to find out what it carries (MPE, ETI, ...).\n"
	                "The box can only filter a limited number of PIDs, so they are probed in turns.");
	label("SDP folder");
	ImGui::InputTextWithHint("##sdp", "Documents\\EnigmaTuner SDP", S.sdp_dir, sizeof(S.sdp_dir));
	ImGui::Spacing();

	ui::card_header("ETI -> EDI outputs (defaults)", theme::ACCENT);
	label("First TCP port");
	ImGui::InputInt("##tcpbase", &c.eti_tcp_base);
	c.eti_tcp_base = std::clamp(c.eti_tcp_base, 1024, 65000);
	label("UDP multicast group");
	ImGui::InputText("##udpg", S.udp_group, sizeof(S.udp_group));
	ImGui::Checkbox("Fragment UDP output with PFT", &c.eti_pft);
	ImGui::Spacing();
	ImGui::Separator();
	if (ImGui::Button("Save", ImVec2(140, 0))) {
		S.edit_ssh.host = S.host;
		S.edit_ssh.user = S.user;
		S.edit_ssh.password = S.pass;
		c.ssh = S.edit_ssh;
		c.sdp_dir = S.sdp_dir;
		c.eti_udp_group = S.udp_group;
		if (S.out_iface != c.out_iface || S.ttl != c.ttl) {
			c.out_iface = S.out_iface;
			c.ttl = S.ttl;
			std::string err;
			if (!app.set_output(err)) flash("Forwarding: " + err);
		}
		c.save();
		S.settings_open = false;
		ImGui::CloseCurrentPopup();
	}
	ImGui::SameLine();
	if (ImGui::Button("Cancel", ImVec2(140, 0))) {
		c.load();
		app.mux.auto_probe = c.auto_probe;
		S.settings_open = false;
		ImGui::CloseCurrentPopup();
	}
	ImGui::EndPopup();
}

// ---------------------------------------------------------------- top bar

void draw_top(App& app, const UiFonts& f) {
	const BoxState& b = app.box;
	if (f.big) ImGui::PushFont(f.big);
	ImGui::TextColored(col(theme::ACCENT), "EnigmaTuner");
	if (f.big) ImGui::PopFont();
	ImGui::SameLine(0, 24);
	ImGui::AlignTextToFramePadding();
	ImGui::TextDisabled("%s@%s", app.cfg.ssh.user.c_str(), app.cfg.ssh.host.c_str());
	ImGui::SameLine(0, 16);
	ui::pill(box_phase_name(b.phase), phase_color(b.phase), true);
	if (b.enigma2_stopped) {
		ImGui::SameLine(0, 8);
		ui::pill("enigma2 stopped", theme::WARN, true);
		if (ImGui::IsItemHovered())
			ImGui::SetTooltip("enigma2 was stopped to free the tuner. It is restarted on Disconnect or when the app closes.");
	}
	if (!b.message.empty() && (b.phase == BoxPhase::Failed || b.phase == BoxPhase::Connecting || b.phase == BoxPhase::NoLock)) {
		ImGui::SameLine(0, 12);
		ImGui::TextColored(col(b.phase == BoxPhase::Failed || b.phase == BoxPhase::NoLock ? theme::BAD : theme::TEXT_DIM), "%s",
		                   b.message.c_str());
	}
	float bw = 150;
	ImGui::SameLine(ImGui::GetWindowContentRegionMax().x - bw * 2 - 8);
	bool active = app.rx.active();
	if (!active) {
		if (ImGui::Button("Connect", ImVec2(bw, 0))) {
			if (app.cfg.ssh.host.empty()) open_settings(app);
			else app.connect();
		}
	} else if (ImGui::Button("Disconnect", ImVec2(bw, 0)))
		app.disconnect();
	if (ImGui::IsItemHovered())
		ImGui::SetTooltip(active ? "Release the tuner; enigma2 is restarted if it was stopped"
		                         : "Copy the helper to the receiver and take the tuner (stops enigma2 if it holds it)");
	ImGui::SameLine();
	if (ImGui::Button("Settings", ImVec2(bw, 0))) open_settings(app);
	draw_settings(app);
}

// ---------------------------------------------------------------- tune card

struct Opt {
	const char* label;
	const char* value;
};
const Opt kSys[] = {{"Auto", "auto"}, {"DVB-S", "s"}, {"DVB-S2", "s2"}};
const Opt kMod[] = {{"Auto", "auto"}, {"QPSK", "qpsk"}, {"8PSK", "8psk"}, {"16APSK", "16apsk"}, {"32APSK", "32apsk"}};
const Opt kFec[] = {{"Auto", "auto"}, {"1/2", "1/2"}, {"2/3", "2/3"}, {"3/4", "3/4"}, {"3/5", "3/5"}, {"4/5", "4/5"},
                    {"5/6", "5/6"}, {"6/7", "6/7"}, {"7/8", "7/8"}, {"8/9", "8/9"}, {"9/10", "9/10"}};
const Opt kPol[] = {{"H", "H"}, {"V", "V"}, {"L", "L"}, {"R", "R"}};

template <size_t N>
bool opt_combo(const char* id, std::string& v, const Opt (&opts)[N]) {
	int idx = 0;
	for (size_t i = 0; i < N; ++i)
		if (v == opts[i].value) idx = (int)i;
	bool ch = false;
	if (ImGui::BeginCombo(id, opts[idx].label)) {
		for (size_t i = 0; i < N; ++i)
			if (ImGui::Selectable(opts[i].label, (int)i == idx)) {
				v = opts[i].value;
				ch = true;
			}
		ImGui::EndCombo();
	}
	return ch;
}

void draw_tune(App& app) {
	TuneRequest& t = app.cfg.tune;
	ui::card_header("Tune", theme::ACCENT);
	float lw = 130;
	auto label = [&](const char* l) {
		ImGui::AlignTextToFramePadding();
		ImGui::TextUnformatted(l);
		ImGui::SameLine(lw);
		ImGui::SetNextItemWidth(-1);
	};
	label("Frequency");
	ImGui::InputDouble("##freq", &t.freq_mhz, 1, 10, "%.0f MHz");
	label("Polarisation");
	{
		std::string p(1, t.pol);
		if (opt_combo("##pol", p, kPol)) t.pol = p[0];
	}
	label("Symbol rate");
	ImGui::InputDouble("##sr", &t.sr_ks, 1, 100, "%.0f kS/s");
	label("System");
	opt_combo("##sys", t.sys, kSys);
	label("Modulation");
	opt_combo("##mod", t.mod, kMod);
	label("FEC");
	opt_combo("##fec", t.fec, kFec);
	if (ImGui::TreeNode("Advanced")) {
		label("LNB");
		if (!S.lnb[0]) snprintf(S.lnb, sizeof(S.lnb), "%s", t.lnb.c_str());
		if (ImGui::InputTextWithHint("##lnb", "universal or LOF MHz", S.lnb, sizeof(S.lnb))) t.lnb = S.lnb[0] ? S.lnb : "universal";
		label("DiSEqC");
		const char* dq[] = {"None", "A (1/4)", "B (2/4)", "C (3/4)", "D (4/4)"};
		ImGui::Combo("##diseqc", &t.diseqc, dq, 5);
		label("Input stream");
		ImGui::InputInt("##isi", &t.isi);
		if (t.isi < -1) t.isi = -1;
		if (t.isi > 255) t.isi = 255;
		ImGui::TextDisabled("Input stream -1 = none (single stream)");
		label("PLS");
		{
			static const Opt kPls[] = {{"None", "none"}, {"Root", "root"}, {"Gold", "gold"}, {"Combo", "combo"}};
			float w = ImGui::GetContentRegionAvail().x;
			ImGui::SetNextItemWidth(w * 0.42f);
			opt_combo("##plsmode", t.pls_mode, kPls);
			ImGui::SameLine();
			ImGui::BeginDisabled(t.pls_mode == "none");
			ImGui::SetNextItemWidth(-1);
			ImGui::InputInt("##plscode", &t.pls_code, 0, 0);
			t.pls_code = std::clamp(t.pls_code, 0, 262143);
			ImGui::EndDisabled();
		}
		ImGui::TextDisabled("Physical layer scrambling, e.g. Gold 131070");
		ImGui::TreePop();
	}
	t.freq_mhz = std::clamp(t.freq_mhz, 0.0, 30000.0);
	t.sr_ks = std::clamp(t.sr_ks, 0.0, 70000.0);
	const BoxState& b = app.box;
	bool can = connected(b) && t.freq_mhz > 900 && t.sr_ks >= 100;
	ImGui::BeginDisabled(!can);
	ImGui::PushStyleColor(ImGuiCol_Button, col(theme::SELECTION));
	if (ImGui::Button("Tune", ImVec2(-1, 34))) app.tune(t);
	ImGui::PopStyleColor();
	ImGui::EndDisabled();
	if (!connected(b) && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) ImGui::SetTooltip("Connect to the receiver first");
}

// Recent transponders: below the signal card, filling the rest of the column
void draw_recent(App& app) {
	if (app.cfg.recent.empty()) return;
	const BoxState& b = app.box;
	ImGui::Spacing();
	ImGui::TextDisabled("Recent (double-click to tune)");
	float line = ImGui::GetTextLineHeightWithSpacing();
	float h = std::max(ImGui::GetContentRegionAvail().y, line * 3 + ImGui::GetStyle().WindowPadding.y * 2);
	ImGui::BeginChild("##recent", ImVec2(0, h), ImGuiChildFlags_Borders);
	int i = 0;
	for (auto r : std::vector<TuneRequest>(app.cfg.recent)) {
		ImGui::PushID(i++);
		std::string l = r.label();
		if (r.sys != "auto") l += "  " + std::string(r.sys == "s2" ? "S2" : "S");
		if (r.pls_mode != "none")
			l += "  PLS " + std::string(r.pls_mode == "gold" ? "Gold " : r.pls_mode == "root" ? "Root " : "Combo ") +
			     std::to_string(r.pls_code);
		if (ImGui::Selectable(l.c_str(), false, ImGuiSelectableFlags_AllowDoubleClick)) {
			app.cfg.tune = r;
			snprintf(S.lnb, sizeof(S.lnb), "%s", r.lnb.c_str());
			if (ImGui::IsMouseDoubleClicked(0) && connected(b)) app.tune(r);
		}
		ImGui::PopID();
	}
	ImGui::EndChild();
}

// ---------------------------------------------------------------- signal card

void draw_signal(App& app) {
	const BoxState& b = app.box;
	ui::card_header("Signal", theme::ACCENT);
	double t = mono_now();
	if (b.tune_serial != S.hist_serial || b.phase == BoxPhase::Tuning) {
		S.sig_hist.clear();
		S.snr_hist.clear();
		S.hist_serial = b.tune_serial;
	}
	bool pct = false;
	double snr = snr_db(app, b, &pct);
	double sig = b.sig_raw >= 0 ? b.sig_raw / 65535.0 : NAN;
	if (t - S.last_hist >= 1.0) {
		double dt = S.last_hist > 0 ? t - S.last_hist : 1;
		S.rate_kbps = b.bytes_in >= S.last_bytes ? (b.bytes_in - S.last_bytes) * 8 / 1000.0 / dt : 0;
		S.last_bytes = b.bytes_in;
		S.last_hist = t;
		if (b.phase == BoxPhase::Locked || b.phase == BoxPhase::NoLock) {
			S.sig_hist.push_back(std::isnan(sig) ? 0.f : (float)sig);
			S.snr_hist.push_back(std::isnan(snr) ? 0.f : (float)snr);
			if (S.sig_hist.size() > 120) S.sig_hist.erase(S.sig_hist.begin());
			if (S.snr_hist.size() > 120) S.snr_hist.erase(S.snr_hist.begin());
		}
	}
	bool lock = b.phase == BoxPhase::Locked;
	ui::pill(lock ? "LOCK" : b.phase == BoxPhase::Tuning ? "TUNING" : "NO LOCK", lock ? theme::GOOD : b.phase == BoxPhase::Tuning ? theme::WARN : theme::BAD,
	         connected(b) && b.phase != BoxPhase::Ready);
	if (connected(b) && b.phase != BoxPhase::Ready) {
		ImGui::SameLine();
		ImGui::AlignTextToFramePadding();
		ImGui::TextDisabled("status 0x%02X  raw SNR %s", b.fe_status, b.snr_raw >= 0 ? std::to_string(b.snr_raw).c_str() : "-");
	}
	if (lock && !b.lock_desc.empty()) ImGui::TextColored(col(theme::GOOD), "%s", b.lock_desc.c_str());
	else if (b.phase == BoxPhase::NoLock) ImGui::TextColored(col(theme::BAD), "%s", b.message.empty() ? "no lock" : b.message.c_str());
	else ImGui::TextDisabled(" ");

	char ov[64];
	if (!std::isnan(sig)) snprintf(ov, sizeof(ov), "Signal %.0f %%", sig * 100);
	else snprintf(ov, sizeof(ov), "Signal -");
	ui::meter(std::isnan(sig) ? 0.f : (float)sig, sig > 0.6 ? theme::TRACE : sig > 0.3 ? theme::WARN : theme::BAD, ov, 24);
	float snr_frac = 0;
	if (!std::isnan(snr)) {
		if (pct) {
			snprintf(ov, sizeof(ov), "Quality %.0f %%", snr);
			snr_frac = (float)snr / 100.f;
		} else {
			snprintf(ov, sizeof(ov), "SNR %.1f dB", snr);
			snr_frac = (float)snr / 20.f;
		}
	} else snprintf(ov, sizeof(ov), "SNR -");
	snr_frac = std::clamp(snr_frac, 0.f, 1.f);
	ui::meter(snr_frac, snr_frac > 0.45f ? theme::GOOD : snr_frac > 0.25f ? theme::WARN : theme::BAD, ov, 24);
	if (!S.snr_hist.empty()) {
		float w = ImGui::GetContentRegionAvail().x;
		float mx = pct ? 100.f : std::max(15.f, *std::max_element(S.snr_hist.begin(), S.snr_hist.end()) + 2.f);
		ui::sparkline("##snrh", S.snr_hist, 0, mx, theme::TRACE_LOCK, ImVec2(w, 34));
	}
	ImGui::TextDisabled("From box %s  |  %zu PID filter(s)", fmt_rate(S.rate_kbps).c_str(), b.pids.size());
}

// ---------------------------------------------------------------- services tab

void comp_actions(App& app, const CompView& c, uint16_t pid) {
	ImGui::PushID(pid);
	if (c.probing) ImGui::TextColored(col(theme::WARN), "probing");
	else if (ImGui::SmallButton("Probe")) app.mux.probe(pid, 6);
	if (ImGui::IsItemHovered()) ImGui::SetTooltip("Fetch this PID for a few seconds to see what it carries");
	ImGui::SameLine();
	bool pin = c.pinned;
	if (ImGui::Checkbox("Keep", &pin)) app.mux.pin(pid, pin);
	if (ImGui::IsItemHovered()) ImGui::SetTooltip("Keep fetching this PID (packet rate, MPE streams)");
	if (is_eti(c.info.content)) {
		ImGui::SameLine();
		if (c.eti) ImGui::TextColored(col(theme::GOOD), "EDI on");
		else if (ImGui::SmallButton("ETI -> EDI")) {
			app.start_eti(pid, c.info.eti_offset);
			S.tab_request = "DAB";
		}
	}
	ImGui::PopID();
}

void draw_services(App& app, const MuxView& v, const UiFonts& f) {
	const BoxState& b = app.box;
	if (b.phase != BoxPhase::Locked) {
		ImGui::TextDisabled(connected(b) ? "Tune to a transponder to build the service list." : "Connect to the receiver, then tune.");
		if (v.services.empty() && v.other_pids.empty()) return;
	}
	if (v.have_pat) {
		ImGui::Text("Transport stream %d, network %d", v.tsid, v.onid);
		ImGui::SameLine(0, 20);
		ImGui::TextDisabled("%zu services", v.services.size());
	} else if (b.phase == BoxPhase::Locked) {
		if (v.since_reset < 3) ImGui::TextColored(col(theme::WARN), "Waiting for the PAT...");
		else
			ImGui::TextColored(col(theme::WARN), "No PAT on this mux. PID %u (SAP) is fetched; add PIDs below to look for MPE or ETI.",
			                   SAP_PID);
	}
	if (v.probes_active || v.probes_queued) {
		ImGui::SameLine(0, 20);
		ImGui::TextColored(col(theme::WARN), "probing %zu PID(s), %zu queued", v.probes_active, v.probes_queued);
	}
	// manual PID
	ImGui::AlignTextToFramePadding();
	ImGui::TextUnformatted("PID");
	ImGui::SameLine();
	ImGui::SetNextItemWidth(130);
	ImGui::InputInt("##mpid", &S.manual_pid, 1, 100);
	S.manual_pid = std::clamp(S.manual_pid, 0, 8190);
	ImGui::SameLine();
	ImGui::BeginDisabled(b.phase != BoxPhase::Locked);
	if (ImGui::Button("Probe")) app.mux.probe((uint16_t)S.manual_pid, 6);
	ImGui::SameLine();
	if (ImGui::Button("Keep fetching")) app.mux.pin((uint16_t)S.manual_pid, true);
	ImGui::EndDisabled();
	ImGui::SameLine();
	ui::help_marker("Fetch a PID that is not listed in any PMT, e.g. unsignalled MPE or ETI feeds.\n"
	                "What it carries appears under 'Other PIDs'.");
	ImGui::Spacing();

	ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_ScrollY |
	                     ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp;
	ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(4, 1));
	ImGui::PushStyleVar(ImGuiStyleVar_CellPadding, ImVec2(6, 3));
	bool table = ImGui::BeginTable("##svc", 5, tf);
	ImGui::PopStyleVar(); // cell padding is taken at BeginTable; frame padding stays for the rows
	if (!table) {
		ImGui::PopStyleVar();
		return;
	}
	ImGui::TableSetupScrollFreeze(0, 1);
	ImGui::TableSetupColumn("Service / PID", ImGuiTableColumnFlags_WidthStretch, 2.0f);
	ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthStretch, 1.4f);
	ImGui::TableSetupColumn("Contents", ImGuiTableColumnFlags_WidthStretch, 3.0f);
	ImGui::TableSetupColumn("Rate", ImGuiTableColumnFlags_WidthStretch, 0.9f);
	ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 300.f);
	ImGui::TableHeadersRow();
	for (auto& s : v.services) {
		ImGui::TableNextRow();
		ImGui::TableNextColumn();
		ImGui::PushID(s.svc.sid);
		ImGuiTreeNodeFlags nf = ImGuiTreeNodeFlags_SpanAllColumns;
		bool has_eti = false, has_mpe = false;
		for (auto& c : s.comps) {
			has_eti |= is_eti(c.info.content);
			has_mpe |= c.info.content == PidContent::Mpe;
		}
		// open a service by itself once something interesting is found in it (once per tune)
		uint32_t key = (app.box.tune_serial << 16) | s.svc.sid;
		if ((has_eti || has_mpe) && !S.auto_opened.count(key)) {
			S.auto_opened.insert(key);
			ImGui::SetNextItemOpen(true);
		}
		ImU32 nc = s.svc.is_tv() ? theme::ACCENT : s.svc.is_radio() ? theme::TRACE : has_eti ? theme::GOOD : theme::MARKER;
		ImGui::PushStyleColor(ImGuiCol_Text, col(nc));
		bool open = ImGui::TreeNodeEx("##n", nf, "%s", s.svc.display_name().c_str());
		ImGui::PopStyleColor();
		ImGui::TableNextColumn();
		ImGui::TextDisabled("%s", service_type_name(s.svc.service_type));
		ImGui::TableNextColumn();
		ImGui::TextDisabled("SID %u  PMT %u  %s%s", s.svc.sid, s.svc.pmt_pid, s.svc.provider.c_str(),
		                    s.svc.free_ca_mode || s.svc.ca_in_pmt ? "  (scrambled)" : "");
		ImGui::TableNextColumn();
		ImGui::TableNextColumn();
		if (open) {
			if (!s.svc.have_pmt) {
				ImGui::TableNextRow();
				ImGui::TableNextColumn();
				ImGui::TextDisabled("   waiting for PMT");
			}
			for (auto& c : s.comps) {
				ImGui::TableNextRow();
				ImGui::TableNextColumn();
				ImGui::Indent();
				ImGui::Text("%u", c.es.pid);
				ImGui::Unindent();
				ImGui::TableNextColumn();
				ImGui::Text("0x%02X %s", c.es.stream_type, is_eti(c.info.content) ? "DAB ETI-NA" : c.info.content == PidContent::EtiNiV11 ? "DAB ETI-NI" : c.es.codec.c_str());
				ImGui::TableNextColumn();
				if (c.seen) {
					ImU32 cc = is_eti(c.info.content) ? theme::GOOD
					         : c.info.content == PidContent::Mpe   ? theme::ACCENT
					         : c.info.content == PidContent::Scrambled ? theme::BAD
					                                                    : theme::TEXT_DIM;
					ImGui::TextColored(col(cc), "%s", c.info.describe().c_str());
					auto bc = v.mpe.bad_crc_pids.find(c.es.pid);
					if (bc != v.mpe.bad_crc_pids.end() && bc->second) {
						ImGui::SameLine();
						ImGui::TextColored(col(theme::WARN), v.ignore_crc.count(c.es.pid) ? "(CRC ignored)" : "(bad CRC - see IP streams)");
					}
				} else
					ImGui::TextDisabled("-");
				ImGui::TableNextColumn();
				if (c.seen && c.info.rate_kbps > 0) ImGui::TextUnformatted(fmt_rate(c.info.rate_kbps).c_str());
				ImGui::TableNextColumn();
				comp_actions(app, c, c.es.pid);
			}
			ImGui::TreePop();
		}
		ImGui::PopID();
	}
	if (!v.other_pids.empty()) {
		ImGui::TableNextRow();
		ImGui::TableNextColumn();
		bool open = ImGui::TreeNodeEx("Other PIDs", ImGuiTreeNodeFlags_SpanAllColumns | ImGuiTreeNodeFlags_DefaultOpen);
		if (open) {
			for (auto& p : v.other_pids) {
				CompView c;
				c.info = p;
				c.seen = true;
				c.pinned = v.pinned.count(p.pid) != 0;
				c.eti = false;
				for (auto& e : v.eti) c.eti |= e.pid == p.pid;
				ImGui::TableNextRow();
				ImGui::TableNextColumn();
				ImGui::Indent();
				ImGui::Text("%5u%s", p.pid, p.pid == SAP_PID ? "  SAP" : "");
				ImGui::Unindent();
				ImGui::TableNextColumn();
				ImGui::TableNextColumn();
				ImGui::TextUnformatted(p.packets ? p.describe().c_str() : "no packets");
				ImGui::TableNextColumn();
				if (p.rate_kbps > 0) ImGui::TextUnformatted(fmt_rate(p.rate_kbps).c_str());
				ImGui::TableNextColumn();
				if (p.pid != SAP_PID) comp_actions(app, c, p.pid);
			}
			ImGui::TreePop();
		}
	}
	ImGui::EndTable();
	ImGui::PopStyleVar();
}

// ---------------------------------------------------------------- IP tab

void draw_ip(App& app, const MuxView& v) {
	refresh_ifaces();
	ImGui::AlignTextToFramePadding();
	ImGui::Text("Forwarding from %s, TTL %d", iface_label(app.cfg.out_iface).c_str(), app.cfg.ttl);
	ImGui::SameLine();
	if (ImGui::SmallButton("Change...")) open_settings(app);
	ImGui::SameLine();
	ui::help_marker("Tick Fwd to send a stream to its original group and port from this interface.\n"
	                "Copy puts the address a receiver should open on the clipboard.");
	if (!v.out_error.empty()) ImGui::TextColored(col(theme::BAD), "%s", v.out_error.c_str());
	ImGui::TextDisabled("MPE: %llu sections, %llu datagrams, %llu bad CRC", (unsigned long long)v.mpe.sections,
	                    (unsigned long long)v.mpe.datagrams, (unsigned long long)v.mpe.bad_crc);
	ImGui::Spacing();

	// MPE PIDs whose section CRCs fail: nothing is decoded from them unless the user overrides it
	bool any_bad = !v.ignore_crc.empty();
	for (auto& [pid, n] : v.mpe.bad_crc_pids) any_bad |= n > 0;
	if (any_bad) {
		ui::card_header("MPE PIDs with bad section CRCs", theme::WARN);
		std::set<uint16_t> pids(v.ignore_crc);
		for (auto& [pid, n] : v.mpe.bad_crc_pids)
			if (n) pids.insert(pid);
		for (auto pid : pids) {
			ImGui::PushID(pid);
			uint64_t bad = v.mpe.bad_crc_pids.count(pid) ? v.mpe.bad_crc_pids.at(pid) : 0;
			uint64_t good = v.mpe.pids.count(pid) ? v.mpe.pids.at(pid) : 0;
			bool ign = v.ignore_crc.count(pid) != 0;
			if (ImGui::Checkbox("Ignore CRC", &ign)) app.set_ignore_crc(pid, ign);
			if (ImGui::IsItemHovered())
				ImGui::SetTooltip("Decode this PID even though its MPE section CRCs fail (a known quirk on some feeds).\n"
				                  "At your own risk: corrupted sections can then get through. IPv4 header checksums are\n"
				                  "still checked. Remembered for this transponder.");
			ImGui::SameLine();
			ImGui::AlignTextToFramePadding();
			ImGui::TextColored(col(ign ? theme::WARN : theme::BAD), "PID %u: %llu section(s) with a bad CRC%s", pid,
			                   (unsigned long long)bad, ign ? "" : ", nothing decoded");
			if (ign) {
				ImGui::SameLine();
				ImGui::TextDisabled("- %llu datagrams decoded (CRC ignored)", (unsigned long long)good);
			}
			ImGui::PopID();
		}
		ImGui::Spacing();
	}

	float sap_h = v.sap.empty() ? 0 : std::min(260.f, 80.f + v.sap.size() * ImGui::GetTextLineHeightWithSpacing());
	ui::card_header("IP streams", theme::ACCENT);
	ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_ScrollY |
	                     ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp;
	ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(4, 1));
	struct PopPad {
		~PopPad() { ImGui::PopStyleVar(); }
	} pop_pad;
	if (v.streams.empty()) {
		ImGui::TextDisabled(app.box.phase == BoxPhase::Locked
		                        ? "No IP streams yet. MPE PIDs are found by probing (Services tab) or from SAP on PID 4152."
		                        : "Not tuned.");
	} else if (ImGui::BeginTable("##streams", 8, tf, ImVec2(0, -sap_h - 8))) {
		ImGui::TableSetupScrollFreeze(0, 1);
		ImGui::TableSetupColumn("Fwd", ImGuiTableColumnFlags_WidthFixed, 44);
		ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 60);
		ImGui::TableSetupColumn("Source", 0, 2.0f);
		ImGui::TableSetupColumn("Destination", 0, 3.0f);
		ImGui::TableSetupColumn("Kind", 0, 0.9f);
		ImGui::TableSetupColumn("Name", 0, 1.3f);
		ImGui::TableSetupColumn("Rate", 0, 1.0f);
		ImGui::TableSetupColumn("Forwarded", 0, 1.4f);
		ImGui::TableHeadersRow();
		for (auto& s : v.streams) {
			ImGui::TableNextRow();
			ImGui::PushID(s.key.c_str());
			ImGui::TableNextColumn();
			bool fwd = s.forward;
			if (s.kind == "SAP") ImGui::TextDisabled("-");
			else if (ImGui::Checkbox("##f", &fwd)) app.mux.set_forward(s.dest, fwd);
			ImGui::TableNextColumn();
			ImGui::Text("%u", s.pid);
			ImGui::TableNextColumn();
			ImGui::Text("%s:%u", s.src.c_str(), s.sport);
			ImGui::TableNextColumn();
			if (s.kind != "SAP") {
				copy_button(app, s.dest);
				ImGui::SameLine();
			}
			ImGui::TextColored(col(s.age_s > 5 ? theme::TEXT_DIM : theme::ACCENT), "%s", s.dest.c_str());
			ImGui::TableNextColumn();
			ImGui::TextUnformatted(s.kind.c_str());
			ImGui::TableNextColumn();
			ImGui::TextUnformatted(s.name.c_str());
			ImGui::TableNextColumn();
			ImGui::TextUnformatted(fmt_rate(s.rate_kbps).c_str());
			ImGui::TableNextColumn();
			if (!s.fwd_error.empty()) ImGui::TextColored(col(theme::BAD), "%s", s.fwd_error.c_str());
			else if (s.forward) ImGui::TextColored(col(theme::GOOD), "%llu", (unsigned long long)s.fwd_packets);
			ImGui::PopID();
		}
		ImGui::EndTable();
	}
	if (v.sap.empty()) return;
	ImGui::Spacing();
	ui::card_header("SAP announcements (PID 4152)", theme::ACCENT);
	if (ImGui::Button("Save SDP files")) {
		std::string dir = app.cfg.sdp_dir;
		if (dir.empty()) {
#ifdef _WIN32
			const char* up = getenv("USERPROFILE");
			dir = std::string(up ? up : ".") + "\\Documents\\EnigmaTuner SDP";
#else
			dir = config_dir() + "/sdp";
#endif
		}
		std::string err;
		int n = save_sdp_files(v.sap, dir, err);
		flash(n >= 0 && err.empty() ? "Saved " + std::to_string(n) + " SDP file(s) to " + dir : "SDP: " + err);
	}
	ImGui::SameLine();
	ImGui::TextDisabled("Fwd on an announcement fetches its X-PID and forwards the stream.");
	if (ImGui::BeginTable("##sap", 7, tf)) {
		ImGui::TableSetupScrollFreeze(0, 1);
		ImGui::TableSetupColumn("Fwd", ImGuiTableColumnFlags_WidthFixed, 44);
		ImGui::TableSetupColumn("Name", 0, 2.0f);
		ImGui::TableSetupColumn("Destination", 0, 1.8f);
		ImGui::TableSetupColumn("X-PID", 0, 0.7f);
		ImGui::TableSetupColumn("Codec", 0, 1.2f);
		ImGui::TableSetupColumn("State", 0, 1.0f);
		ImGui::TableSetupColumn("Seen", 0, 0.8f);
		ImGui::TableHeadersRow();
		for (auto& a : v.sap) {
			ImGui::TableNextRow();
			ImGui::PushID(a.key.c_str());
			ImGui::TableNextColumn();
			bool fwd = a.forward;
			if (ImGui::Checkbox("##f", &fwd)) app.mux.set_forward(a.dest, fwd);
			ImGui::TableNextColumn();
			ImGui::TextUnformatted(a.name.c_str());
			if (ImGui::IsItemHovered() && !a.text.empty()) ImGui::SetTooltip("%s", a.text.c_str());
			ImGui::TableNextColumn();
			if (!a.dest.empty()) {
				copy_button(app, a.dest);
				ImGui::SameLine();
			}
			ImGui::TextUnformatted(a.dest.c_str());
			ImGui::TableNextColumn();
			if (a.xpid >= 0) ImGui::Text("%d", a.xpid);
			else ImGui::TextDisabled("-");
			ImGui::TableNextColumn();
			ImGui::TextUnformatted(a.codec.c_str());
			ImGui::TableNextColumn();
			if (a.receiving) ImGui::TextColored(col(theme::GOOD), "receiving");
			else ImGui::TextDisabled(a.forward ? "fetching" : "-");
			ImGui::TableNextColumn();
			ImGui::Text("%.0fs ago", a.age_s);
			ImGui::PopID();
		}
		ImGui::EndTable();
	}
}

// ---------------------------------------------------------------- DAB tab

std::string default_record_path(uint16_t pid) {
	char ts[32];
	time_t t = time(nullptr);
	strftime(ts, sizeof(ts), "%Y%m%d-%H%M%S", localtime(&t));
	std::string dir;
#ifdef _WIN32
	const char* up = getenv("USERPROFILE");
	dir = std::string(up ? up : ".") + "\\Documents";
	return dir + "\\eti_pid" + std::to_string(pid) + "_" + ts + ".eti";
#else
	return config_dir() + "/eti_pid" + std::to_string(pid) + "_" + ts + ".eti";
#endif
}

void draw_dab(App& app, const MuxView& v, const UiFonts& f) {
	// candidates: ETI feeds that are not converted yet
	std::vector<std::pair<uint16_t, std::string>> cands;
	std::map<uint16_t, std::string> names;
	for (auto& s : v.services)
		for (auto& c : s.comps) {
			names[c.es.pid] = s.svc.display_name();
			if (is_eti(c.info.content) && !c.eti) cands.push_back({c.es.pid, s.svc.display_name()});
		}
	for (auto& p : v.other_pids) {
		bool on = false;
		for (auto& e : v.eti) on |= e.pid == p.pid;
		if (is_eti(p.content) && !on) cands.push_back({p.pid, "PID " + std::to_string(p.pid)});
	}
	if (!cands.empty()) {
		ui::card_header("ETI feeds found", theme::GOOD);
		for (auto& [pid, name] : cands) {
			ImGui::PushID(pid);
			ImGui::AlignTextToFramePadding();
			ImGui::Text("PID %u  %s", pid, name.c_str());
			ImGui::SameLine(360);
			if (ImGui::Button("Convert to EDI")) {
				int off = 12;
				for (auto& s : v.services)
					for (auto& c : s.comps)
						if (c.es.pid == pid && c.info.eti_offset != -1) off = c.info.eti_offset;
				for (auto& p : v.other_pids)
					if (p.pid == pid && p.eti_offset != -1) off = p.eti_offset;
				app.start_eti(pid, off);
			}
			ImGui::PopID();
		}
		ImGui::Spacing();
	}
	// EDI already carried in MPE
	std::vector<const IpStream*> edi;
	for (auto& s : v.streams)
		if (s.kind.rfind("EDI", 0) == 0) edi.push_back(&s);
	if (!edi.empty()) {
		ui::card_header("EDI in MPE: tick Fwd, then open the copied address in an EDI player", theme::ACCENT);
		for (auto* s : edi) {
			ImGui::PushID(s->key.c_str());
			bool fwd = s->forward;
			if (ImGui::Checkbox("Fwd", &fwd)) app.mux.set_forward(s->dest, fwd);
			ImGui::SameLine();
			copy_button(app, s->dest);
			ImGui::SameLine();
			ImGui::AlignTextToFramePadding();
			ImGui::Text("%s  %s  PID %u  %s  %s", s->dest.c_str(), s->kind.c_str(), s->pid, fmt_rate(s->rate_kbps).c_str(),
			            s->name.c_str());
			ImGui::PopID();
		}
		ImGui::Spacing();
	}
	if (v.eti.empty() && cands.empty() && edi.empty()) {
		ImGui::TextDisabled("No DAB feeds found yet.");
		ImGui::TextDisabled("ETI-NA feeds in a TS PID are detected when a data PID is probed (Services tab);");
		ImGui::TextDisabled("EDI carried in MPE appears here and in the IP streams tab.");
		return;
	}
	for (auto& e : v.eti) {
		ImGui::PushID(e.pid);
		std::string title = "ETI -> EDI  PID " + std::to_string(e.pid);
		if (names.count(e.pid)) title += "  " + names[e.pid];
		if (!e.ensemble.empty()) title += "  -  " + e.ensemble;
		bool ok = e.na.synced && e.eti_frames > 0;
		ui::card_header(title.c_str(), ok ? theme::GOOD : theme::WARN);
		ui::pill(e.na.synced ? "SYNC" : "NO SYNC", e.na.synced ? theme::GOOD : theme::BAD, true);
		ImGui::SameLine();
		char input[64];
		if (e.offset == ETI_INPUT_V11) snprintf(input, sizeof(input), "ETI-NI V.11");
		else snprintf(input, sizeof(input), "G.704 bit %d%s offset %d", e.na.bit_offset, e.na.inverted ? " inv" : "", e.offset);
		const char* mode = e.eti_frames == 0 ? "-" : e.mode == 0 ? "IV" : e.mode == 3 ? "III" : e.mode == 2 ? "II" : "I";
		ImGui::Text("%s  |  %llu frames, %llu bad  |  Mode %s, %u sub-channels  |  FIB %llu/%llu bad  |  CC err %llu  %s %llu",
		            input, (unsigned long long)e.eti_frames, (unsigned long long)e.eti_errors, mode, e.nst,
		            (unsigned long long)e.fibs, (unsigned long long)e.bad_fibs, (unsigned long long)e.cc_errors,
		            e.offset == ETI_INPUT_V11 ? "lost frames" : "resyncs", (unsigned long long)e.na.resyncs);
		if (!e.ensemble.empty()) {
			ImGui::TextColored(col(theme::ACCENT), "%s", e.ensemble.c_str());
			ImGui::SameLine();
			ImGui::TextDisabled("EId 0x%04X  %zu services", e.eid & 0xffff, e.services.size());
			if (!e.services.empty() && ImGui::TreeNode("##svcs", "Services")) {
				if (f.mono) ImGui::PushFont(f.mono);
				for (auto& [sid, l] : e.services) ImGui::Text("0x%04X  %s", sid, l.c_str());
				if (f.mono) ImGui::PopFont();
				ImGui::TreePop();
			}
		}
		// outputs
		auto& ed = S.eti_edit[e.pid];
		if (S.eti_dest_edit.find(e.pid) == S.eti_dest_edit.end()) {
			ed = e.settings;
			S.eti_dest_edit[e.pid] = e.settings.udp_dest;
		}
		bool changed = false;
		changed |= ImGui::Checkbox("TCP port", &ed.tcp);
		ImGui::SameLine();
		ImGui::SetNextItemWidth(130);
		if (ImGui::InputInt("##port", &ed.tcp_port, 0)) {
			ed.tcp_port = std::clamp(ed.tcp_port, 1, 65535);
		}
		if (ImGui::IsItemDeactivatedAfterEdit()) changed = true;
		ImGui::SameLine();
		if (e.tcp_running) {
			if (ImGui::SmallButton("Copy##tcp")) copy_text("tcp://127.0.0.1:" + std::to_string(e.settings.tcp_port));
			if (ImGui::IsItemHovered()) ImGui::SetTooltip("Copy tcp://127.0.0.1:%d (use this PC's LAN address from other machines)", e.settings.tcp_port);
			ImGui::SameLine();
			ImGui::TextColored(col(e.tcp_clients ? theme::GOOD : theme::TEXT_DIM), "%d client(s)", e.tcp_clients);
		}
		ImGui::SameLine(0, 30);
		changed |= ImGui::Checkbox("UDP", &ed.udp);
		ImGui::SameLine();
		char dest[64];
		snprintf(dest, sizeof(dest), "%s", S.eti_dest_edit[e.pid].c_str());
		ImGui::SetNextItemWidth(220);
		if (ImGui::InputText("##dest", dest, sizeof(dest))) S.eti_dest_edit[e.pid] = dest;
		if (ImGui::IsItemDeactivatedAfterEdit()) {
			ed.udp_dest = dest;
			changed = true;
		}
		ImGui::SameLine();
		changed |= ImGui::Checkbox("PFT", &ed.pft);
		ImGui::SameLine();
		changed |= ImGui::Checkbox("FIC", &ed.fic);
		if (ed.udp) {
			ImGui::SameLine();
			copy_button(app, e.settings.udp_dest);
			ImGui::SameLine();
			ImGui::TextDisabled("%llu packets", (unsigned long long)e.udp_packets);
		}
		if (changed) {
			app.mux.apply_eti(e.pid, ed);
			app.eti_settings[e.pid] = ed;
		}
		if (!e.error.empty()) ImGui::TextColored(col(theme::BAD), "%s", e.error.c_str());
		if (e.recording.empty()) {
			if (ImGui::Button("Record ETI-NI")) {
				std::string err;
				std::string p = default_record_path(e.pid);
				if (!app.mux.record_eti(e.pid, p, err)) flash("Record: " + err);
			}
		} else {
			if (ImGui::Button("Stop recording")) app.mux.stop_record_eti(e.pid);
			ImGui::SameLine();
			ImGui::TextColored(col(theme::BAD), "REC %s  %.1f MB", e.recording.c_str(), e.recorded / 1048576.0);
		}
		ImGui::SameLine(0, 30);
		if (ImGui::Button("Remove")) {
			app.mux.remove_eti(e.pid);
			app.eti_settings.erase(e.pid);
			S.eti_edit.erase(e.pid);
			S.eti_dest_edit.erase(e.pid);
		}
		ImGui::Spacing();
		ImGui::PopID();
	}
}

// ---------------------------------------------------------------- log tab

void draw_log(App& app, const UiFonts& f) {
	if (ImGui::Button("Copy")) {
		std::string all;
		for (auto& l : app.log) all += l + "\n";
		ImGui::SetClipboardText(all.c_str());
	}
	ImGui::SameLine();
	if (ImGui::Button("Clear")) app.log.clear();
	ImGui::SameLine();
	ImGui::Checkbox("Follow", &S.log_autoscroll);
	ImGui::BeginChild("##log", ImVec2(0, 0), ImGuiChildFlags_Borders, ImGuiWindowFlags_HorizontalScrollbar);
	if (f.mono) ImGui::PushFont(f.mono);
	ImGuiListClipper clip;
	clip.Begin((int)app.log.size());
	while (clip.Step())
		for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
			const std::string& l = app.log[i];
			bool err = l.find("ERROR") != std::string::npos || l.find("error") != std::string::npos ||
			           l.find("FAIL") != std::string::npos || l.find("NO_LOCK") != std::string::npos;
			if (err) ImGui::TextColored(col(theme::BAD), "%s", l.c_str());
			else ImGui::TextUnformatted(l.c_str());
		}
	if (f.mono) ImGui::PopFont();
	if (S.log_autoscroll && app.log_scroll) ImGui::SetScrollHereY(1.0f);
	app.log_scroll = false;
	ImGui::EndChild();
}

void draw_status(App& app, const MuxView& v) {
	ImDrawList* dl = ImGui::GetWindowDrawList();
	ImVec2 p = ImGui::GetCursorScreenPos();
	float w = ImGui::GetContentRegionAvail().x;
	dl->AddLine(ImVec2(p.x - 8, p.y), ImVec2(p.x + w + 8, p.y), theme::STROKE);
	ImGui::Dummy(ImVec2(0, 2));
	const BoxState& b = app.box;
	if (mono_now() - S.flash_at < 8 && !S.flash.empty()) {
		ImGui::TextColored(col(theme::WARN), "%s", S.flash.c_str());
		ImGui::SameLine(0, 30);
	}
	ImGui::TextDisabled("%s", b.box.empty() ? "receiver not connected" : b.box.c_str());
	ImGui::SameLine(0, 20);
	ImGui::TextDisabled("%llu packets", (unsigned long long)v.packets);
	ImGui::SameLine(0, 20);
	size_t fwd = 0;
	for (auto& s : v.streams) fwd += s.forward;
	if (fwd) {
		ImGui::TextColored(col(theme::GOOD), "%zu stream(s) forwarded from %s", fwd, app.cfg.out_iface.c_str());
		ImGui::SameLine(0, 20);
	}
	if (!v.eti.empty()) ImGui::TextColored(col(theme::GOOD), "%zu ETI -> EDI output(s)", v.eti.size());
}

} // namespace

void draw_ui(App& app, const UiFonts& f) {
	MuxView v = app.mux.view();
	if (S.tab_request == "Settings") {
		S.tab_request.clear();
		open_settings(app);
	}
	draw_top(app, f);
	ImGui::Spacing();
	float status_h = ImGui::GetTextLineHeightWithSpacing() + 8;
	float left_w = 400;
	ImGui::BeginChild("##left", ImVec2(left_w, -status_h), ImGuiChildFlags_None);
	draw_tune(app);
	ImGui::Spacing();
	draw_signal(app);
	draw_recent(app);
	ImGui::EndChild();
	ImGui::SameLine(0, 12);
	ImGui::BeginChild("##right", ImVec2(0, -status_h), ImGuiChildFlags_None);
	if (ImGui::BeginTabBar("##tabs")) {
		auto tab = [&](const char* name) {
			ImGuiTabItemFlags fl = 0;
			if (S.tab_request == name) {
				fl |= ImGuiTabItemFlags_SetSelected;
				S.tab_request.clear();
			}
			return ImGui::BeginTabItem(name, nullptr, fl);
		};
		if (tab("Services")) {
			ImGui::Spacing();
			draw_services(app, v, f);
			ImGui::EndTabItem();
		}
		if (tab("IP streams")) {
			ImGui::Spacing();
			draw_ip(app, v);
			ImGui::EndTabItem();
		}
		if (tab("DAB")) {
			ImGui::Spacing();
			draw_dab(app, v, f);
			ImGui::EndTabItem();
		}
		if (tab("Log")) {
			ImGui::Spacing();
			draw_log(app, f);
			ImGui::EndTabItem();
		}
		ImGui::EndTabBar();
	}
	ImGui::EndChild();
	draw_status(app, v);
}

void ui_request_tab(const char* name) { S.tab_request = name; }

void draw_closing(App& app) {
	for (auto& l : app.rx.drain_log()) app.add_log(l);
	ImVec2 c = ImGui::GetMainViewport()->GetCenter();
	ImGui::SetCursorScreenPos(ImVec2(c.x - 200, c.y - 20));
	ImGui::TextColored(col(theme::WARN), "Releasing the tuner and restoring enigma2...");
}
