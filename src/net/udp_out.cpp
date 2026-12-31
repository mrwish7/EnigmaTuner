#include "net/udp_out.h"

#include <algorithm>
#include <cstring>

bool UdpOut::open(const std::string& iface, int ttl, std::string& err) {
	close();
	net::init();
	in_addr ia {};
	if (inet_pton(AF_INET, iface.c_str(), &ia) != 1) {
		err = "invalid interface address " + iface;
		return false;
	}
	socket_t s = net::open_socket(AF_INET, SOCK_DGRAM);
	if (s == kNoSocket) {
		err = "socket: " + net::last_error_string();
		return false;
	}
	sockaddr_in local {};
	local.sin_family = AF_INET;
	local.sin_addr = ia;
	if (bind(s, (sockaddr*)&local, sizeof(local)) < 0) {
		err = "bind " + iface + ": " + net::last_error_string();
		net::close_socket(s);
		return false;
	}
	setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, (const char*)&ia, sizeof(ia));
#ifdef _WIN32
	DWORD t = (DWORD)std::clamp(ttl, 1, 255), loop = 1;
	setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, (const char*)&t, sizeof(t));
	setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, (const char*)&loop, sizeof(loop));
#else
	unsigned char t = (unsigned char)std::clamp(ttl, 1, 255), loop = 1;
	setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, &t, sizeof(t));
	setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));
#endif
	int it = std::clamp(ttl, 1, 255);
	setsockopt(s, IPPROTO_IP, IP_TTL, (const char*)&it, sizeof(it));
	int sndbuf = 1 << 20;
	setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char*)&sndbuf, sizeof(sndbuf));
	s_ = s;
	iface_ = iface;
	return true;
}

void UdpOut::close() {
	if (s_ != kNoSocket) net::close_socket(s_);
	s_ = kNoSocket;
}

bool UdpOut::parse_dest(const std::string& dest, sockaddr_in& out, std::string& err) {
	auto c = dest.rfind(':');
	if (c == std::string::npos) {
		err = "expected address:port";
		return false;
	}
	std::string host = dest.substr(0, c);
	int port = atoi(dest.c_str() + c + 1);
	out = sockaddr_in {};
	out.sin_family = AF_INET;
	if (inet_pton(AF_INET, host.c_str(), &out.sin_addr) != 1 || port <= 0 || port > 65535) {
		err = "bad address " + dest;
		return false;
	}
	out.sin_port = htons((uint16_t)port);
	return true;
}

std::string friendly_send_error(int e) {
#ifdef _WIN32
	if (e == WSAENETUNREACH) return "no listener (loopback)";
#endif
	return net::error_string(e);
}

bool UdpOut::send(const sockaddr_in& to, const uint8_t* p, size_t n, std::string& err) {
	if (s_ == kNoSocket) {
		err = "no output interface";
		return false;
	}
	auto r = sendto(s_, (const char*)p, (int)n, MSG_DONTWAIT, (const sockaddr*)&to, sizeof(to));
	if (r < 0) {
		int e = net::last_error();
		if (net::would_block(e)) return true; // send buffer full: drop silently
		err = friendly_send_error(e);
		return false;
	}
	return true;
}
