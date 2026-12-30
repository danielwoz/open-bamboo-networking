#pragma once

// Socket and process helpers shared by the loopback mocks of the wire and ABI
// tests, so the same mock code runs on POSIX and on Windows (Winsock2/MSVC).
// Sockets are carried as int, as in the POSIX code; Winsock handles fit.

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  include <direct.h>
#  include <io.h>
#  include <cerrno>
#  include <cstdlib>
#  include <cstring>
#  include <random>
#  include <string>

#  ifndef SHUT_RDWR
#    define SHUT_RDWR SD_BOTH
#  endif
using socklen_t = int;
using ssize_t = long long;

namespace testnet {

inline bool winsock_ready()
{
    static const bool ok = [] {
        WSADATA w;
        return ::WSAStartup(MAKEWORD(2, 2), &w) == 0;
    }();
    return ok;
}

inline int open_socket(int af, int type, int proto)
{
    winsock_ready();
    const SOCKET s = ::socket(af, type, proto);
    return s == INVALID_SOCKET ? -1 : static_cast<int>(s);
}

// Winsock ignores SO_RCVTIMEO on accept(); wait at most 200 ms (the period the
// mocks use to poll their stop flag) and report a timeout like POSIX does.
inline int accept_socket(int fd)
{
    fd_set r;
    FD_ZERO(&r);
    FD_SET(static_cast<SOCKET>(fd), &r);
    timeval tv{0, 200000};
    const int ready = ::select(0, &r, nullptr, nullptr, &tv);
    if (ready <= 0) {
        ::WSASetLastError(ready == 0 ? WSAETIMEDOUT : ::WSAGetLastError());
        return -1;
    }
    const SOCKET s = ::accept(static_cast<SOCKET>(fd), nullptr, nullptr);
    return s == INVALID_SOCKET ? -1 : static_cast<int>(s);
}

inline int close_socket(int fd) { return ::closesocket(static_cast<SOCKET>(fd)); }

inline int set_opt(int fd, int level, int name, const void* v, int len)
{
    return ::setsockopt(static_cast<SOCKET>(fd), level, name, static_cast<const char*>(v), len);
}

// SO_RCVTIMEO takes milliseconds as a DWORD on Winsock.
inline int set_rcvtimeo(int fd, const timeval& tv)
{
    const DWORD ms = static_cast<DWORD>(tv.tv_sec) * 1000u + static_cast<DWORD>(tv.tv_usec / 1000);
    return ::setsockopt(static_cast<SOCKET>(fd), SOL_SOCKET, SO_RCVTIMEO,
                        reinterpret_cast<const char*>(&ms), sizeof ms);
}

inline ssize_t recv_bytes(int fd, void* buf, std::size_t len, int flags)
{
    return ::recv(static_cast<SOCKET>(fd), static_cast<char*>(buf), static_cast<int>(len), flags);
}

inline ssize_t send_bytes(int fd, const void* buf, std::size_t len, int flags)
{
    return ::send(static_cast<SOCKET>(fd), static_cast<const char*>(buf), static_cast<int>(len), flags);
}

// A receive timed out or would block (SO_RCVTIMEO expiry included).
inline bool would_block()
{
    const int e = ::WSAGetLastError();
    return e == WSAEWOULDBLOCK || e == WSAETIMEDOUT;
}
inline bool would_block_or_intr() { return would_block() || ::WSAGetLastError() == WSAEINTR; }

inline int set_env(const char* k, const char* v) { return ::_putenv_s(k, v); }

using pollfd_t = WSAPOLLFD;
inline int poll_fds(pollfd_t* fds, unsigned long n, int timeout_ms)
{
    return ::WSAPoll(fds, n, timeout_ms);
}

inline void set_nonblocking(int fd)
{
    u_long on = 1;
    ::ioctlsocket(static_cast<SOCKET>(fd), FIONBIO, &on);
}

// A non-blocking connect() is still in progress.
inline bool connect_in_progress() { return ::WSAGetLastError() == WSAEWOULDBLOCK; }

inline int process_id() { return static_cast<int>(::GetCurrentProcessId()); }

// mkdtemp() equivalent under the user's temp directory.
inline std::string make_temp_dir(const char* prefix)
{
    char base[MAX_PATH] = {0};
    ::GetTempPathA(MAX_PATH, base);
    std::random_device rd;
    for (int i = 0; i < 100; ++i) {
        std::string p = std::string(base) + prefix + std::to_string(rd());
        if (::_mkdir(p.c_str()) == 0) return p;
    }
    return {};
}

inline std::string dir_name(const std::string& path)
{
    const auto p = path.find_last_of("/\\");
    return p == std::string::npos ? std::string(".") : path.substr(0, p);
}

inline int str_case_cmp(const char* a, const char* b) { return ::_stricmp(a, b); }

} // namespace testnet

#else // POSIX

#  include <arpa/inet.h>
#  include <fcntl.h>
#  include <libgen.h>
#  include <poll.h>
#  include <netinet/in.h>
#  include <strings.h>
#  include <sys/select.h>
#  include <sys/socket.h>
#  include <unistd.h>
#  include <cerrno>
#  include <cstdlib>
#  include <string>
#  include <vector>

namespace testnet {

inline bool winsock_ready() { return true; }
inline int open_socket(int af, int type, int proto) { return ::socket(af, type, proto); }
inline int accept_socket(int fd) { return ::accept(fd, nullptr, nullptr); }
inline int close_socket(int fd) { return ::close(fd); }
inline int set_opt(int fd, int level, int name, const void* v, int len)
{
    return ::setsockopt(fd, level, name, v, static_cast<socklen_t>(len));
}
inline int set_rcvtimeo(int fd, const timeval& tv)
{
    return ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
}
inline ssize_t recv_bytes(int fd, void* buf, std::size_t len, int flags)
{
    return ::recv(fd, buf, len, flags);
}
inline ssize_t send_bytes(int fd, const void* buf, std::size_t len, int flags)
{
    return ::send(fd, buf, len, flags);
}
inline bool would_block() { return errno == EAGAIN || errno == EWOULDBLOCK; }
inline bool would_block_or_intr() { return would_block() || errno == EINTR; }
inline int set_env(const char* k, const char* v) { return ::setenv(k, v, 1); }

using pollfd_t = ::pollfd;
inline int poll_fds(pollfd_t* fds, unsigned long n, int timeout_ms)
{
    return ::poll(fds, static_cast<nfds_t>(n), timeout_ms);
}
inline void set_nonblocking(int fd)
{
    const int flags = ::fcntl(fd, F_GETFL, 0);
    (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}
inline bool connect_in_progress() { return errno == EINPROGRESS; }
inline int process_id() { return static_cast<int>(::getpid()); }
inline std::string make_temp_dir(const char* prefix)
{
    std::string t = std::string("/tmp/") + prefix + "XXXXXX";
    std::vector<char> buf(t.begin(), t.end());
    buf.push_back('\0');
    return ::mkdtemp(buf.data()) ? std::string(buf.data()) : std::string{};
}
inline std::string dir_name(const std::string& path)
{
    std::vector<char> buf(path.begin(), path.end());
    buf.push_back('\0');
    return ::dirname(buf.data());
}
inline int str_case_cmp(const char* a, const char* b) { return ::strcasecmp(a, b); }

} // namespace testnet

#endif
