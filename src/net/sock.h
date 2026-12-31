#pragma once
// Minimal BSD-socket portability layer (POSIX sockets / Winsock 2).
#include <cstdint>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

using socket_t = SOCKET;
constexpr socket_t kNoSocket = INVALID_SOCKET;
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#ifndef MSG_DONTWAIT
#define MSG_DONTWAIT 0 // sockets are created non-blocking instead
#endif
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

using socket_t = int;
constexpr socket_t kNoSocket = -1;
#endif

namespace net {

// Call once before any socket use (no-op on POSIX). Safe to call repeatedly.
void init();

// Non-blocking, close-on-exec socket; kNoSocket on failure (see last_error()).
socket_t open_socket(int family, int type, int proto = 0);
void close_socket(socket_t s);

int last_error();                       // errno / WSAGetLastError()
std::string error_string(int err);      // strerror / FormatMessage
inline std::string last_error_string() { return error_string(last_error()); }
bool would_block(int err);              // EAGAIN / EWOULDBLOCK / WSAEWOULDBLOCK
bool in_progress(int err);              // EINPROGRESS / WSAEWOULDBLOCK (non-blocking connect)

// poll() on one socket. events: POLLIN / POLLOUT. Returns poll()'s result; revents in *revents.
int poll_one(socket_t s, short events, int timeout_ms, short* revents);

} // namespace net
