#include "net/tcp_server.h"

#include <cstring>

#ifndef _WIN32
#include <fcntl.h>
#include <netinet/tcp.h>
#endif

bool TcpServer::start(const std::string& bind_addr, int port, std::string& err) {
	stop();
	net::init();
	socket_t s = net::open_socket(AF_INET, SOCK_STREAM);
	if (s == kNoSocket) {
		err = "socket: " + net::last_error_string();
		return false;
	}
	int one = 1;
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&one, sizeof(one));
	sockaddr_in a {};
	a.sin_family = AF_INET;
	a.sin_port = htons((uint16_t)port);
	if (bind_addr.empty() || inet_pton(AF_INET, bind_addr.c_str(), &a.sin_addr) != 1) a.sin_addr.s_addr = INADDR_ANY;
	if (bind(s, (sockaddr*)&a, sizeof(a)) < 0 || listen(s, 8) < 0) {
		err = "TCP port " + std::to_string(port) + ": " + net::last_error_string();
		net::close_socket(s);
		return false;
	}
	std::lock_guard lk(mtx_);
	listen_ = s;
	port_ = port;
	return true;
}

void TcpServer::stop() {
	std::lock_guard lk(mtx_);
	for (auto& c : clients_) net::close_socket(c.s);
	clients_.clear();
	if (listen_ != kNoSocket) net::close_socket(listen_);
	listen_ = kNoSocket;
}

int TcpServer::clients() const {
	std::lock_guard lk(mtx_);
	return (int)clients_.size();
}

void TcpServer::accept_pending() {
	for (;;) {
		sockaddr_in a {};
		socklen_t al = sizeof(a);
		socket_t c = accept(listen_, (sockaddr*)&a, &al);
		if (c == kNoSocket) break;
#ifdef _WIN32
		u_long nb = 1;
		ioctlsocket(c, FIONBIO, &nb);
#else
		int fl = fcntl(c, F_GETFL, 0);
		fcntl(c, F_SETFL, fl | O_NONBLOCK);
#endif
		int one = 1;
		setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof(one));
		char ip[INET_ADDRSTRLEN] = {};
		inet_ntop(AF_INET, &a.sin_addr, ip, sizeof(ip));
		clients_.push_back({c, {}, std::string(ip) + ":" + std::to_string(ntohs(a.sin_port))});
	}
}

void TcpServer::flush(Client& c, bool& dead) {
	while (!c.pending.empty()) {
		auto n = send(c.s, (const char*)c.pending.data(), (int)c.pending.size(), MSG_NOSIGNAL);
		if (n > 0) {
			c.pending.erase(c.pending.begin(), c.pending.begin() + n);
			continue;
		}
		if (n < 0 && net::would_block(net::last_error())) return;
		dead = true;
		return;
	}
}

void TcpServer::broadcast(const uint8_t* p, size_t n) {
	std::lock_guard lk(mtx_);
	if (listen_ == kNoSocket) return;
	accept_pending();
	for (size_t i = 0; i < clients_.size();) {
		auto& c = clients_[i];
		bool dead = false;
		if (c.pending.size() > (8u << 20)) dead = true; // > 8 MB behind
		else {
			c.pending.insert(c.pending.end(), p, p + n);
			flush(c, dead);
		}
		if (dead) {
			net::close_socket(c.s);
			clients_.erase(clients_.begin() + (long)i);
		} else
			++i;
	}
}
