#pragma once
// Minimal TCP broadcast server: every connected client receives every packet. Clients that fall
// behind (more than a few seconds of data queued) are dropped rather than holding the stream up.
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "net/sock.h"

class TcpServer {
public:
	~TcpServer() { stop(); }
	bool start(const std::string& bind_addr, int port, std::string& err);
	void stop();
	bool running() const { return listen_ != kNoSocket; }
	int port() const { return port_; }
	void broadcast(const uint8_t* p, size_t n); // also accepts pending clients
	int clients() const;

private:
	struct Client {
		socket_t s;
		std::vector<uint8_t> pending;
		std::string addr;
	};
	void accept_pending();
	void flush(Client& c, bool& dead);
	mutable std::mutex mtx_;
	socket_t listen_ = kNoSocket;
	int port_ = 0;
	std::vector<Client> clients_;
};
