#include "net/sock.h"

#include <cstring>
#include <mutex>

#ifndef _WIN32
#include <fcntl.h>
#endif

namespace net {

#ifdef _WIN32

void init() {
	static std::once_flag once;
	std::call_once(once, [] {
		WSADATA wsa;
		WSAStartup(MAKEWORD(2, 2), &wsa);
	});
}

socket_t open_socket(int family, int type, int proto) {
	init();
	SOCKET s = WSASocketW(family, type, proto, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_OVERLAPPED);
	if (s == INVALID_SOCKET) return kNoSocket;
	u_long nb = 1;
	ioctlsocket(s, FIONBIO, &nb);
	return s;
}

void close_socket(socket_t s) {
	if (s != kNoSocket) closesocket(s);
}

int last_error() { return WSAGetLastError(); }

std::string error_string(int err) {
	char buf[256] = {};
	DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, (DWORD)err, 0, buf,
	                         sizeof(buf), nullptr);
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ' || buf[n - 1] == '.')) buf[--n] = 0;
	if (n == 0) return "error " + std::to_string(err);
	return buf;
}

bool would_block(int err) { return err == WSAEWOULDBLOCK; }
bool in_progress(int err) { return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS; }

int poll_one(socket_t s, short events, int timeout_ms, short* revents) {
	WSAPOLLFD p {};
	p.fd = s;
	p.events = events;
	int r = WSAPoll(&p, 1, timeout_ms);
	if (revents) *revents = p.revents;
	return r;
}

#else

void init() {}

socket_t open_socket(int family, int type, int proto) {
	return socket(family, type | SOCK_CLOEXEC | SOCK_NONBLOCK, proto);
}

void close_socket(socket_t s) {
	if (s >= 0) ::close(s);
}

int last_error() { return errno; }
std::string error_string(int err) { return strerror(err); }
bool would_block(int err) { return err == EAGAIN || err == EWOULDBLOCK; }
bool in_progress(int err) { return err == EINPROGRESS; }

int poll_one(socket_t s, short events, int timeout_ms, short* revents) {
	pollfd p {s, events, 0};
	int r = ::poll(&p, 1, timeout_ms);
	if (r < 0 && errno == EINTR) r = 0;
	if (revents) *revents = p.revents;
	return r;
}

#endif

} // namespace net
