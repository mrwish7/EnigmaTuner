#pragma once
// UDP sender bound to one local interface (multicast out of that interface, TTL, loopback on).
#include <string>

#include "net/sock.h"

class UdpOut {
public:
	~UdpOut() { close(); }
	bool open(const std::string& iface, int ttl, std::string& err);
	void close();
	bool is_open() const { return s_ != kNoSocket; }
	// dest "a.b.c.d:port"; returns false with err set on failure
	static bool parse_dest(const std::string& dest, sockaddr_in& out, std::string& err);
	bool send(const sockaddr_in& to, const uint8_t* p, size_t n, std::string& err);
	const std::string& iface() const { return iface_; }

private:
	socket_t s_ = kNoSocket;
	std::string iface_;
};

// Windows refuses multicast on the loopback adapter until someone joins the group there
std::string friendly_send_error(int err);
