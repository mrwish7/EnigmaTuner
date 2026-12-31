#include "app/config.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#endif

std::string config_dir() {
#ifdef _WIN32
	const char* a = getenv("APPDATA");
	std::string d = std::string(a && *a ? a : ".") + "\\EnigmaTuner";
#else
	const char* h = getenv("HOME");
	std::string d = std::string(h && *h ? h : ".") + "/.config/enigmatuner";
#endif
	std::error_code ec;
	std::filesystem::create_directories(d, ec);
	return d;
}

static std::string hex(const std::string& s) {
	static const char* x = "0123456789abcdef";
	std::string o;
	for (unsigned char c : s) {
		o += x[c >> 4];
		o += x[c & 15];
	}
	return o;
}

static std::string unhex(const std::string& s) {
	std::string o;
	for (size_t i = 0; i + 1 < s.size(); i += 2) o += (char)strtol(s.substr(i, 2).c_str(), nullptr, 16);
	return o;
}

static std::string protect(const std::string& plain) {
	if (plain.empty()) return "";
#ifdef _WIN32
	DATA_BLOB in {(DWORD)plain.size(), (BYTE*)plain.data()}, out {};
	if (CryptProtectData(&in, L"EnigmaTuner", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
		std::string r = "dpapi:" + hex(std::string((char*)out.pbData, out.cbData));
		LocalFree(out.pbData);
		return r;
	}
#endif
	return "plain:" + hex(plain);
}

static std::string unprotect(const std::string& s) {
	if (s.rfind("plain:", 0) == 0) return unhex(s.substr(6));
#ifdef _WIN32
	if (s.rfind("dpapi:", 0) == 0) {
		std::string blob = unhex(s.substr(6));
		DATA_BLOB in {(DWORD)blob.size(), (BYTE*)blob.data()}, out {};
		if (CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
			std::string r((char*)out.pbData, out.cbData);
			LocalFree(out.pbData);
			return r;
		}
	}
#endif
	return "";
}

static std::string tune_str(const TuneRequest& t) {
	char b[256];
	snprintf(b, sizeof(b), "%.3f %c %.3f %s %s %s %s %d %d %s %d", t.freq_mhz, t.pol, t.sr_ks, t.sys.c_str(), t.mod.c_str(),
	         t.fec.c_str(), t.lnb.c_str(), t.diseqc, t.isi, t.pls_mode.c_str(), t.pls_code);
	return b;
}

static bool parse_tune(const std::string& s, TuneRequest& t) {
	std::istringstream is(s);
	std::string pol;
	if (!(is >> t.freq_mhz >> pol >> t.sr_ks) || pol.empty()) return false;
	t.pol = pol[0];
	is >> t.sys >> t.mod >> t.fec >> t.lnb >> t.diseqc >> t.isi;
	if (!(is >> t.pls_mode >> t.pls_code)) { // older entries have no PLS
		t.pls_mode = "none";
		t.pls_code = 0;
	}
	return t.freq_mhz > 0 && t.sr_ks > 0;
}

bool Config::load() {
	if (path.empty()) path = config_dir() + "/config.ini";
	std::ifstream f(path);
	if (!f) return false;
	std::map<std::string, std::string> kv;
	std::string line, sec;
	while (std::getline(f, line)) {
		if (!line.empty() && line.back() == '\r') line.pop_back();
		if (line.empty() || line[0] == '#' || line[0] == ';') continue;
		if (line[0] == '[') {
			sec = line.substr(1, line.find(']') - 1);
			continue;
		}
		auto eq = line.find('=');
		if (eq == std::string::npos) continue;
		std::string k = sec + "." + line.substr(0, eq), v = line.substr(eq + 1);
		if (k == "recent.t") {
			TuneRequest t;
			if (parse_tune(v, t)) recent.push_back(t);
		} else if (k == "forward.dest")
			forward_rules.insert(v);
		else if (k == "mpe.ignore_crc")
			ignore_crc.insert(v);
		else
			kv[k] = v;
	}
	auto get = [&](const char* k, std::string& out) {
		if (kv.count(k)) out = kv[k];
	};
	auto geti = [&](const char* k, int& out) {
		if (kv.count(k)) out = atoi(kv[k].c_str());
	};
	auto getb = [&](const char* k, bool& out) {
		if (kv.count(k)) out = kv[k] == "1";
	};
	get("ssh.host", ssh.host);
	geti("ssh.port", ssh.port);
	get("ssh.user", ssh.user);
	if (kv.count("ssh.password")) ssh.password = unprotect(kv["ssh.password"]);
	geti("ssh.frontend", frontend);
	geti("ssh.demux", demux);
	if (kv.count("tune.last")) parse_tune(kv["tune.last"], tune);
	get("output.iface", out_iface);
	// before v2 the default was 127.0.0.1, which receivers joining on the default interface never see
	if (!kv.count("output.v") && out_iface == "127.0.0.1") out_iface = "0.0.0.0";
	geti("output.ttl", ttl);
	get("output.sdp_dir", sdp_dir);
	geti("eti.tcp_base", eti_tcp_base);
	get("eti.udp_group", eti_udp_group);
	getb("eti.pft", eti_pft);
	geti("ui.snr_scale", snr_scale);
	getb("ui.auto_probe", auto_probe);
	return true;
}

bool Config::save() const {
	if (read_only) return true;
	std::string p = path.empty() ? config_dir() + "/config.ini" : path;
	std::ofstream f(p, std::ios::trunc);
	if (!f) return false;
	f << "[ssh]\nhost=" << ssh.host << "\nport=" << ssh.port << "\nuser=" << ssh.user << "\npassword=" << protect(ssh.password)
	  << "\nfrontend=" << frontend << "\ndemux=" << demux << "\n\n";
	f << "[tune]\nlast=" << tune_str(tune) << "\n\n";
	f << "[recent]\n";
	for (auto& t : recent) f << "t=" << tune_str(t) << "\n";
	f << "\n[output]\nv=2\niface=" << out_iface << "\nttl=" << ttl << "\nsdp_dir=" << sdp_dir << "\n\n";
	f << "[eti]\ntcp_base=" << eti_tcp_base << "\nudp_group=" << eti_udp_group << "\npft=" << (eti_pft ? 1 : 0) << "\n\n";
	f << "[ui]\nsnr_scale=" << snr_scale << "\nauto_probe=" << (auto_probe ? 1 : 0) << "\n\n";
	f << "[forward]\n";
	for (auto& d : forward_rules) f << "dest=" << d << "\n";
	f << "\n[mpe]\n";
	for (auto& d : ignore_crc) f << "ignore_crc=" << d << "\n";
	return true;
}

void Config::remember(const TuneRequest& t) {
	for (auto it = recent.begin(); it != recent.end();)
		it = (it->freq_mhz == t.freq_mhz && it->pol == t.pol && it->sr_ks == t.sr_ks && it->isi == t.isi) ? recent.erase(it)
		                                                                                                    : std::next(it);
	recent.insert(recent.begin(), t);
	if (recent.size() > 16) recent.resize(16);
}
