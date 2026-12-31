#pragma once
// One SSH connection (libssh2) running remote commands: a blocking one-shot exec (used to copy the
// helper script) and one long-running command whose stdout/stderr/stdin are serviced by an I/O thread.
#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

struct SshParams {
	std::string host;
	int port = 22;
	std::string user = "root";
	std::string password;
};

class SshLink {
public:
	using DataFn = std::function<void(const uint8_t* p, size_t n)>;
	using LineFn = std::function<void(const std::string& line)>;
	using ExitFn = std::function<void(int exit_code, const std::string& error)>;

	SshLink();
	~SshLink();
	SshLink(const SshLink&) = delete;
	SshLink& operator=(const SshLink&) = delete;

	// Blocking. Connects and authenticates (password, then keyboard-interactive with the same password).
	bool connect(const SshParams& p, std::string& err);
	// Blocking. Runs cmd, sends stdin_data then EOF, collects stdout. Only before start().
	bool exec(const std::string& cmd, const std::string& stdin_data, std::string& out, int& exit_code,
	          std::string& err);
	// Starts cmd on the I/O thread. Callbacks run on that thread.
	bool start(const std::string& cmd, DataFn on_stdout, LineFn on_stderr_line, ExitFn on_exit, std::string& err);
	// Queue bytes for the command's stdin (thread-safe).
	void write(const std::string& s);
	// Stops the I/O thread and closes the connection. Safe to call repeatedly / from any thread but the I/O one.
	void close();
	bool running() const { return running_; }
	uint64_t bytes_in() const { return bytes_in_; }
	std::string remote_banner() const { return banner_; }

	struct Impl;

private:
	void io_loop(DataFn on_stdout, LineFn on_stderr_line, ExitFn on_exit);
	void teardown();

	Impl* d_;
	std::thread thread_;
	std::atomic<bool> running_ {false};
	std::atomic<bool> stop_ {false};
	std::atomic<uint64_t> bytes_in_ {0};
	std::mutex out_mtx_;
	std::string out_;
	std::string banner_;
};
