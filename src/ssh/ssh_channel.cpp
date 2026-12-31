#include "ssh/ssh_channel.h"

#include <libssh2.h>

#include <chrono>
#include <cstring>
#include <vector>

#include "net/sock.h"

#ifndef _WIN32
#include <fcntl.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#endif

struct SshLink::Impl {
	socket_t sock = kNoSocket;
	LIBSSH2_SESSION* session = nullptr;
	LIBSSH2_CHANNEL* chan = nullptr;
	std::string password; // for keyboard-interactive
};

static std::once_flag g_ssh_init;

SshLink::SshLink() : d_(new Impl) {
	std::call_once(g_ssh_init, [] { libssh2_init(0); });
}

SshLink::~SshLink() {
	close();
	delete d_;
}

static std::string session_error(LIBSSH2_SESSION* s) {
	char* msg = nullptr;
	int len = 0;
	libssh2_session_last_error(s, &msg, &len, 0);
	return msg ? std::string(msg, len) : std::string("unknown error");
}

static void kbd_callback(const char*, int, const char*, int, int num_prompts, const LIBSSH2_USERAUTH_KBDINT_PROMPT*,
                         LIBSSH2_USERAUTH_KBDINT_RESPONSE* responses, void** abstract) {
	auto* d = (SshLink::Impl*)*abstract;
	for (int i = 0; i < num_prompts; ++i) {
		// libssh2 frees these with its own allocator (default: free)
		responses[i].text = (char*)malloc(d->password.size() + 1);
		memcpy(responses[i].text, d->password.c_str(), d->password.size() + 1);
		responses[i].length = (unsigned)d->password.size();
	}
}

// Blocking TCP connect with a timeout
static socket_t tcp_connect(const std::string& host, int port, int timeout_ms, std::string& err) {
	addrinfo hints {};
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	addrinfo* res = nullptr;
	int rc = getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res);
	if (rc != 0 || !res) {
		err = "cannot resolve " + host + ": " + gai_strerror(rc);
		return kNoSocket;
	}
	socket_t s = kNoSocket;
	for (addrinfo* ai = res; ai; ai = ai->ai_next) {
		s = net::open_socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol); // non-blocking
		if (s == kNoSocket) continue;
		if (connect(s, ai->ai_addr, (int)ai->ai_addrlen) == 0) break;
		if (net::in_progress(net::last_error())) {
			short rev = 0;
			if (net::poll_one(s, POLLOUT, timeout_ms, &rev) > 0) {
				int soerr = 0;
				socklen_t sl = sizeof(soerr);
				getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&soerr, &sl);
				if (soerr == 0) break;
				err = "connect: " + net::error_string(soerr);
			} else
				err = "connect: timed out";
		} else
			err = "connect: " + net::last_error_string();
		net::close_socket(s);
		s = kNoSocket;
	}
	freeaddrinfo(res);
	if (s == kNoSocket && err.empty()) err = "connect failed";
	if (s != kNoSocket) {
		// libssh2 does the blocking/non-blocking dance itself on a blocking socket
#ifdef _WIN32
		u_long nb = 0;
		ioctlsocket(s, FIONBIO, &nb);
#else
		int fl = fcntl(s, F_GETFL, 0);
		fcntl(s, F_SETFL, fl & ~O_NONBLOCK);
#endif
		int one = 1;
		setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof(one));
		int rcvbuf = 4 << 20;
		setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char*)&rcvbuf, sizeof(rcvbuf));
	}
	return s;
}

bool SshLink::connect(const SshParams& p, std::string& err) {
	close();
	net::init();
	d_->sock = tcp_connect(p.host, p.port, 6000, err);
	if (d_->sock == kNoSocket) return false;
	d_->session = libssh2_session_init_ex(nullptr, nullptr, nullptr, d_);
	if (!d_->session) {
		err = "libssh2_session_init failed";
		teardown();
		return false;
	}
	libssh2_session_set_blocking(d_->session, 1);
	libssh2_session_set_timeout(d_->session, 15000);
	if (libssh2_session_handshake(d_->session, (libssh2_socket_t)d_->sock) != 0) {
		err = "SSH handshake: " + session_error(d_->session);
		teardown();
		return false;
	}
	if (const char* b = libssh2_session_banner_get(d_->session)) banner_ = b;
	d_->password = p.password;
	const char* methods = libssh2_userauth_list(d_->session, p.user.c_str(), (unsigned)p.user.size());
	bool ok = false;
	if (!methods && libssh2_userauth_authenticated(d_->session)) ok = true; // "none" accepted
	std::string m = methods ? methods : "";
	if (!ok && m.find("password") != std::string::npos)
		ok = libssh2_userauth_password(d_->session, p.user.c_str(), p.password.c_str()) == 0;
	if (!ok && m.find("keyboard-interactive") != std::string::npos)
		ok = libssh2_userauth_keyboard_interactive(d_->session, p.user.c_str(), kbd_callback) == 0;
	if (!ok) {
		err = "SSH login failed for " + p.user + " (" + (m.empty() ? session_error(d_->session) : "server offers: " + m) + ")";
		teardown();
		return false;
	}
	libssh2_keepalive_config(d_->session, 1, 10);
	return true;
}

bool SshLink::exec(const std::string& cmd, const std::string& stdin_data, std::string& out, int& exit_code,
                   std::string& err) {
	if (!d_->session || running_) {
		err = "not connected";
		return false;
	}
	LIBSSH2_CHANNEL* ch = libssh2_channel_open_session(d_->session);
	if (!ch) {
		err = "open channel: " + session_error(d_->session);
		return false;
	}
	if (libssh2_channel_exec(ch, cmd.c_str()) != 0) {
		err = "exec: " + session_error(d_->session);
		libssh2_channel_free(ch);
		return false;
	}
	size_t off = 0;
	while (off < stdin_data.size()) {
		ssize_t n = libssh2_channel_write(ch, stdin_data.data() + off, stdin_data.size() - off);
		if (n < 0) {
			err = "write: " + session_error(d_->session);
			libssh2_channel_free(ch);
			return false;
		}
		off += (size_t)n;
	}
	libssh2_channel_send_eof(ch);
	char buf[4096];
	for (;;) {
		ssize_t n = libssh2_channel_read(ch, buf, sizeof(buf));
		if (n > 0) out.append(buf, (size_t)n);
		else if (n == 0) break;
		else {
			err = "read: " + session_error(d_->session);
			break;
		}
	}
	while (libssh2_channel_read_stderr(ch, buf, sizeof(buf)) > 0) {
	}
	libssh2_channel_close(ch);
	libssh2_channel_wait_closed(ch);
	exit_code = libssh2_channel_get_exit_status(ch);
	libssh2_channel_free(ch);
	return err.empty();
}

bool SshLink::start(const std::string& cmd, DataFn on_stdout, LineFn on_stderr_line, ExitFn on_exit,
                    std::string& err) {
	if (!d_->session || running_) {
		err = "not connected";
		return false;
	}
	// Large window: the box streams Mbit/s of TS
	d_->chan = libssh2_channel_open_ex(d_->session, "session", sizeof("session") - 1, 8 << 20, 32768, nullptr, 0);
	if (!d_->chan) {
		err = "open channel: " + session_error(d_->session);
		return false;
	}
	if (libssh2_channel_exec(d_->chan, cmd.c_str()) != 0) {
		err = "exec: " + session_error(d_->session);
		libssh2_channel_free(d_->chan);
		d_->chan = nullptr;
		return false;
	}
	libssh2_session_set_blocking(d_->session, 0);
	stop_ = false;
	running_ = true;
	thread_ = std::thread(&SshLink::io_loop, this, std::move(on_stdout), std::move(on_stderr_line), std::move(on_exit));
	return true;
}

void SshLink::write(const std::string& s) {
	std::lock_guard lk(out_mtx_);
	out_ += s;
}

void SshLink::io_loop(DataFn on_stdout, LineFn on_stderr_line, ExitFn on_exit) {
	std::vector<char> buf(256 * 1024);
	std::string errline;
	std::string err;
	auto last_ka = std::chrono::steady_clock::now();
	while (!stop_) {
		bool progress = false;
		ssize_t n = libssh2_channel_read(d_->chan, buf.data(), buf.size());
		if (n > 0) {
			bytes_in_ += (uint64_t)n;
			on_stdout((const uint8_t*)buf.data(), (size_t)n);
			progress = true;
		} else if (n < 0 && n != LIBSSH2_ERROR_EAGAIN) {
			err = "read: " + session_error(d_->session);
			break;
		}
		ssize_t e = libssh2_channel_read_stderr(d_->chan, buf.data(), buf.size());
		if (e > 0) {
			errline.append(buf.data(), (size_t)e);
			size_t nl;
			while ((nl = errline.find('\n')) != std::string::npos) {
				std::string line = errline.substr(0, nl);
				if (!line.empty() && line.back() == '\r') line.pop_back();
				on_stderr_line(line);
				errline.erase(0, nl + 1);
			}
			progress = true;
		}
		{
			std::lock_guard lk(out_mtx_);
			if (!out_.empty()) {
				ssize_t w = libssh2_channel_write(d_->chan, out_.data(), out_.size());
				if (w > 0) {
					out_.erase(0, (size_t)w);
					progress = true;
				} else if (w < 0 && w != LIBSSH2_ERROR_EAGAIN) {
					err = "write: " + session_error(d_->session);
					break;
				}
			}
		}
		if (libssh2_channel_eof(d_->chan) && n <= 0 && e <= 0) break;
		auto now = std::chrono::steady_clock::now();
		if (now - last_ka > std::chrono::seconds(5)) {
			int next = 0;
			libssh2_keepalive_send(d_->session, &next);
			last_ka = now;
		}
		if (!progress) {
			// wait for the socket in whichever direction libssh2 is blocked on
			int dir = libssh2_session_block_directions(d_->session);
			fd_set rfd, wfd;
			FD_ZERO(&rfd);
			FD_ZERO(&wfd);
			FD_SET(d_->sock, &rfd);
			if (dir & LIBSSH2_SESSION_BLOCK_OUTBOUND) FD_SET(d_->sock, &wfd);
			timeval tv {0, 50000};
			select((int)d_->sock + 1, &rfd, &wfd, nullptr, &tv);
		}
	}
	int code = -1;
	if (libssh2_channel_eof(d_->chan)) code = libssh2_channel_get_exit_status(d_->chan);
	if (!errline.empty()) on_stderr_line(errline);
	running_ = false;
	on_exit(code, stop_ ? std::string() : err);
}

void SshLink::close() {
	stop_ = true;
	if (thread_.joinable() && thread_.get_id() != std::this_thread::get_id()) thread_.join();
	teardown();
}

void SshLink::teardown() {
	if (d_->chan) {
		libssh2_session_set_blocking(d_->session, 1);
		libssh2_session_set_timeout(d_->session, 2000);
		libssh2_channel_close(d_->chan);
		libssh2_channel_free(d_->chan);
		d_->chan = nullptr;
	}
	if (d_->session) {
		libssh2_session_set_blocking(d_->session, 1);
		libssh2_session_set_timeout(d_->session, 2000);
		libssh2_session_disconnect(d_->session, "bye");
		libssh2_session_free(d_->session);
		d_->session = nullptr;
	}
	if (d_->sock != kNoSocket) {
		net::close_socket(d_->sock);
		d_->sock = kNoSocket;
	}
	running_ = false;
}
