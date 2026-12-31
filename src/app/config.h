#pragma once
// Settings, kept in %APPDATA%\EnigmaTuner\config.ini (Windows) or ~/.config/enigmatuner/config.ini.
// The SSH password is encrypted for the current Windows user (DPAPI).
#include <set>
#include <string>
#include <vector>

#include "box/receiver.h"
#include "ssh/ssh_channel.h"

struct Config {
	SshParams ssh;
	int frontend = 0, demux = 0;
	TuneRequest tune;
	std::vector<TuneRequest> recent; // most recent first
	std::string out_iface = "0.0.0.0"; // forwarding interface; 0.0.0.0 = the system's multicast default
	int ttl = 1;
	std::string sdp_dir;
	int eti_tcp_base = 9201;          // first TCP port for ETI->EDI outputs
	std::string eti_udp_group = "239.255.92.1"; // UDP group for ETI->EDI outputs (port = TCP port)
	bool eti_pft = true;
	int snr_scale = 0;                // 0: 0.01 dB  1: 0.1 dB  2: 16-bit percentage
	bool auto_probe = true;
	std::set<std::string> forward_rules;
	std::set<std::string> ignore_crc; // "<transponder label>/<pid>": MPE decoded despite bad CRCs

	std::string path;
	bool read_only = false; // test modes: never write the user's settings
	bool load();
	bool save() const;
	void remember(const TuneRequest& t);
};

std::string config_dir();
