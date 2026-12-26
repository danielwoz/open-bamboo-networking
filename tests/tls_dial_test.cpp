// Hermetic TLS dial and SSL I/O tests against loopback listeners.
//
// Covers plain TCP dial errors/timeouts, verified and skipped TLS handshakes,
// certificate/hostname failures, socket timeout configuration, SSL read/write
// helpers and their timeout variants, and the last-error sink.

#include "obn/config.hpp"
#include "obn/lan_tls.hpp"
#include "obn/net_compat.hpp"
#include "obn/os_compat.hpp"
#include "obn/tls_dial.hpp"

#include "lan_mocks.hpp"

#include <openssl/ssl.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

#if !defined(_WIN32)
#  include <arpa/inet.h>
#  include <netinet/in.h>
#  include <sys/socket.h>
#  include <unistd.h>
#endif

static int fail_count = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, \
                         #cond);                                        \
            ++fail_count;                                               \
        }                                                               \
    } while (0)

struct CertFiles {
    fs::path cert;
    fs::path key;
    bool ok = false;
};

static CertFiles make_cert_files()
{
    CertFiles out;
    std::string cert_pem, key_pem;
    if (!lanmock::make_self_signed(cert_pem, key_pem)) return out;
    const auto stamp = static_cast<unsigned long long>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    fs::path dir = fs::temp_directory_path() /
                   ("obn-tls-dial-" + std::to_string(stamp));
    fs::create_directories(dir);
    out.cert = dir / "cert.pem";
    out.key  = dir / "key.pem";
    std::ofstream(out.cert, std::ios::binary) << cert_pem;
    std::ofstream(out.key, std::ios::binary) << key_pem;
    out.ok = fs::exists(out.cert) && fs::exists(out.key);
    return out;
}

struct ConfDir {
    fs::path path;
    explicit ConfDir(const char* tag, const char* extra = "")
    {
        const auto stamp = static_cast<unsigned long long>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        path = fs::temp_directory_path() /
               (std::string("obn-tls-conf-") + tag + "-" + std::to_string(stamp));
        fs::create_directories(path);
        std::ofstream out(path / "obn.conf");
        out << "log_level = error\nlog_stderr = 0\n" << extra;
        out.close();
        obn::config::load_or_create(path.string());
    }
    ~ConfDir()
    {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

// Scriptable loopback TLS server. `handler` runs after the TLS handshake on
// the server thread; `clean_close=false` tears the socket down with SO_LINGER
// 0 so a client write/read observes the dead peer.
class TlsServer {
public:
    enum class Mode { Normal, StallHandshake, RejectTls };

    TlsServer(const CertFiles& certs, Mode mode,
              std::function<void(SSL*)> handler = {},
              bool clean_close = true)
        : mode_(mode), handler_(std::move(handler)), clean_close_(clean_close)
    {
        lanmock::ensure_ssl_init();
        ctx_ = SSL_CTX_new(TLS_server_method());
        if (ctx_) {
            SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
            SSL_CTX_set_num_tickets(ctx_, 0);
            SSL_CTX_set_options(ctx_, SSL_OP_NO_TICKET);
            SSL_CTX_use_certificate_file(ctx_, certs.cert.c_str(), SSL_FILETYPE_PEM);
            SSL_CTX_use_PrivateKey_file(ctx_, certs.key.c_str(), SSL_FILETYPE_PEM);
        }
        fd_ = lanmock::make_listener(port_, 0);
        if (fd_ >= 0) {
            timeval tv{0, 100000};
            ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            th_ = std::thread([this] { loop(); });
        }
    }

    ~TlsServer()
    {
        stop_.store(true);
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
        if (th_.joinable()) th_.join();
        if (fd_ >= 0) ::close(fd_);
        if (ctx_) SSL_CTX_free(ctx_);
    }

    bool ok() const { return fd_ >= 0 && port_ > 0; }
    int port() const { return port_; }

private:
    void loop()
    {
        while (!stop_.load()) {
            const int c = ::accept(fd_, nullptr, nullptr);
            if (c < 0) continue;
            handle(c);
        }
    }

    bool ssl_accept_retry(SSL* ssl)
    {
        for (;;) {
            if (stop_.load()) return false;
            const int r = SSL_accept(ssl);
            if (r == 1) return true;
            const int e = SSL_get_error(ssl, r);
            if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) continue;
            if (e == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK ||
                                           errno == EINTR))
                continue;
            return false;
        }
    }

    void handle(int c)
    {
        if (mode_ == Mode::StallHandshake) {
            while (!stop_.load()) {
                timeval tv{100, 0};
                ::setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            ::close(c);
            return;
        }
        if (mode_ == Mode::RejectTls) {
            static const char junk[] = "HTTP/1.1 400 Bad Request\r\n\r\n";
            (void)::send(c, junk, sizeof(junk) - 1, 0);
            ::close(c);
            return;
        }
        SSL* ssl = SSL_new(ctx_);
        if (!ssl) { ::close(c); return; }
        SSL_set_fd(ssl, c);
        if (!ssl_accept_retry(ssl)) {
            SSL_free(ssl);
            ::close(c);
            return;
        }
        if (handler_) handler_(ssl);
        if (!clean_close_) {
            SSL_free(ssl);
            linger lg{1, 0};
            ::setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
            ::close(c);
            return;
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
        ::close(c);
    }

    Mode mode_;
    std::function<void(SSL*)> handler_;
    bool clean_close_;
    SSL_CTX* ctx_ = nullptr;
    int fd_ = -1;
    int port_ = 0;
    std::thread th_;
    std::atomic<bool> stop_{false};
};

static std::vector<std::string> g_errors;
static void sink_fn(const char* msg)
{
    g_errors.emplace_back(msg ? msg : "");
}

static void test_dial_and_helpers(const CertFiles& certs)
{
    (void)certs;
    ConfDir conf("dial");
    g_errors.clear();
    obn::tls::set_last_error_sink(sink_fn);

    CHECK(obn::tls::shared_ctx() != nullptr);

    int port = 0;
    const int lfd = lanmock::make_listener(port, 0);
    CHECK(lfd >= 0);
    if (lfd < 0) return;

    bool timed_out = true;
    auto fd = obn::tls::dial("127.0.0.1", port, 1000, &timed_out);
    CHECK(obn::os::socket_valid(fd));
    CHECK(!timed_out);
    obn::tls::set_socket_io_timeout(fd, 250);
    obn::tls::clear_socket_io_timeout(fd);
    obn::tls::set_socket_io_timeout(obn::os::kInvalidSocket, 250);
    obn::tls::clear_socket_io_timeout(obn::os::kInvalidSocket);
    obn::os::close_socket(fd);

    // timeout_ms == 0 takes the plain blocking connect path.
    timed_out = true;
    fd = obn::tls::dial("127.0.0.1", port, 0, &timed_out);
    CHECK(obn::os::socket_valid(fd));
    CHECK(!timed_out);
    obn::os::close_socket(fd);
    ::close(lfd);

    // Connection refused -> non-timeout error, sink receives it.
    timed_out = true;
    g_errors.clear();
    fd = obn::tls::dial("127.0.0.1", port, 300, &timed_out);
    CHECK(!obn::os::socket_valid(fd));
    CHECK(!timed_out);
    CHECK(std::string(obn::tls::last_error()) == "connect failed");
    CHECK(!g_errors.empty() && g_errors.back() == "connect failed");

    // Invalid host reaches gai_strerror.
    g_errors.clear();
    fd = obn::tls::dial("invalid.invalid", 1, 300, &timed_out);
    CHECK(!obn::os::socket_valid(fd));
    CHECK(!std::string(obn::tls::last_error()).empty());
    CHECK(!g_errors.empty());

    // A zero-timeout dial on a dead address is not reported as a timeout.
    fd = obn::tls::dial("127.0.0.1", port,   0);
    CHECK(!obn::os::socket_valid(fd));

    obn::tls::set_last_error_sink(nullptr);
}

static void test_dial_tls_unverified(const CertFiles& certs)
{
    ConfDir conf("unverified", "lan_tls_skip_verify = 1\n");
    CHECK(certs.ok);
    if (!certs.ok) return;

    // Blocking handshake with timeout_ms == 0.
    {
        TlsServer srv(certs, TlsServer::Mode::Normal);
        CHECK(srv.ok());
        if (!srv.ok()) return;
        obn::os::socket_t fd = obn::os::kInvalidSocket;
        SSL* ssl = nullptr;
        CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 0, &fd, &ssl,
                                 nullptr, nullptr) == 0);
        CHECK(obn::os::socket_valid(fd) && ssl != nullptr);
        obn::tls::close_tls(&fd, &ssl);
        CHECK(!obn::os::socket_valid(fd) && ssl == nullptr);
        obn::tls::close_tls(nullptr, nullptr);
    }

    // Non-blocking handshake loop with a timeout.
    {
        TlsServer srv(certs, TlsServer::Mode::Normal);
        CHECK(srv.ok());
        if (!srv.ok()) return;
        obn::os::socket_t fd = obn::os::kInvalidSocket;
        SSL* ssl = nullptr;
        bool timed_out = true;
        CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 3000, &fd, &ssl,
                                 nullptr, &timed_out) == 0);
        CHECK(obn::os::socket_valid(fd) && ssl != nullptr && !timed_out);
        obn::tls::close_tls(&fd, &ssl);
    }

    // Handshake rejected by a non-TLS peer (both blocking and timed paths).
    for (int timeout : {0, 3000}) {
        TlsServer srv(certs, TlsServer::Mode::RejectTls);
        CHECK(srv.ok());
        if (!srv.ok()) continue;
        obn::os::socket_t fd = obn::os::kInvalidSocket;
        SSL* ssl = nullptr;
        bool timed_out = false;
        CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), timeout, &fd, &ssl,
                                 nullptr, &timed_out) == -1);
        CHECK(!obn::os::socket_valid(fd) && ssl == nullptr);
        CHECK(std::string(obn::tls::last_error()).find("SSL_connect") !=
              std::string::npos);
    }

    // Refused TCP under a TLS dial reports dial failure.
    {
        int port = 0;
        const int lfd = lanmock::make_listener(port, 0);
        CHECK(lfd >= 0);
        if (lfd >= 0) ::close(lfd);
        obn::os::socket_t fd = obn::os::kInvalidSocket;
        SSL* ssl = nullptr;
        bool timed_out = false;
        CHECK(obn::tls::dial_tls("127.0.0.1", port, 500, &fd, &ssl,
                                 nullptr, &timed_out) == -1);
        CHECK(!obn::os::socket_valid(fd) && ssl == nullptr);
        CHECK(!timed_out);
    }
}

static void test_dial_tls_verified(const CertFiles& certs)
{
    ConfDir conf("verified", "lan_tls_skip_verify = 0\n"
                 "cloud_global_api_host = https://api.example.test\n"
                 "cloud_global_web_host = https://web.example.test/\n");
    CHECK(certs.ok);
    if (!certs.ok) return;

    const std::string cert_s = certs.cert.string();
    setenv("OBN_LAN_TLS_SERIAL_WAIT_MS", "0", 1);
    unsetenv("OBN_LAN_TLS_CA_FILE");
    unsetenv("OBN_LAN_TLS_IP_127_0_0_1");
    unsetenv("OBN_LAN_TLS_PEER_127_0_0_1");
    unsetenv("OBN_SKIP_TLS_VERIFY");

    TlsServer srv(certs, TlsServer::Mode::Normal,
                  [](SSL*) { std::this_thread::sleep_for(std::chrono::milliseconds(50)); });
    CHECK(srv.ok());
    if (!srv.ok()) return;

    obn::os::socket_t fd = obn::os::kInvalidSocket;
    SSL* ssl = nullptr;

    // Missing CA file.
    CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 1000, &fd, &ssl) == -1);
    CHECK(std::string(obn::tls::last_error()).find("OBN_LAN_TLS_CA_FILE") !=
          std::string::npos);

    // Unloadable CA file.
    setenv("OBN_LAN_TLS_CA_FILE", "/nonexistent/obn-ca.pem", 1);
    CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 1000, &fd, &ssl,
                             "127.0.0.1") == -1);
    CHECK(std::string(obn::tls::last_error()) == "load_verify_locations(ca)");

    // Missing serial for the host.
    setenv("OBN_LAN_TLS_CA_FILE", cert_s.c_str(), 1);
    CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 1000, &fd, &ssl) == -1);
    CHECK(std::string(obn::tls::last_error()).find("no serial for 127.0.0.1") !=
          std::string::npos);

    // Serial from the environment; certificate CN is 127.0.0.1.
    setenv("OBN_LAN_TLS_IP_127_0_0_1", "127.0.0.1", 1);
    CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 3000, &fd, &ssl,
                             nullptr, nullptr) == 0);
    CHECK(obn::os::socket_valid(fd) && ssl != nullptr);
    obn::tls::close_tls(&fd, &ssl);

    // Peer leaf env pointing at an unloadable file fails trust setup.
    setenv("OBN_LAN_TLS_PEER_127_0_0_1", "/nonexistent/peer.pem", 1);
    CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 1000, &fd, &ssl,
                             nullptr, nullptr) == -1);
    CHECK(std::string(obn::tls::last_error()) == "load_verify_locations(peer)");

    // Peer leaf env pointing at the same cert succeeds.
    setenv("OBN_LAN_TLS_PEER_127_0_0_1", cert_s.c_str(), 1);
    CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 3000, &fd, &ssl,
                             nullptr, nullptr) == 0);
    CHECK(obn::os::socket_valid(fd) && ssl != nullptr);
    obn::tls::close_tls(&fd, &ssl);

    // Chain is trusted by the CA file, but the manual CN check rejects a
    // different expected serial.
    CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 3000, &fd, &ssl,
                             "WRONG-SERIAL", nullptr) == -1);
    CHECK(!obn::os::socket_valid(fd) && ssl == nullptr);
    CHECK(std::string(obn::tls::last_error()) == "TLS hostname verify failed");

    unsetenv("OBN_LAN_TLS_PEER_127_0_0_1");
    unsetenv("OBN_LAN_TLS_IP_127_0_0_1");
    unsetenv("OBN_LAN_TLS_CA_FILE");
    unsetenv("OBN_LAN_TLS_SERIAL_WAIT_MS");
}

static void test_ssl_read_write_helpers(const CertFiles& certs)
{
    ConfDir conf("sslio", "lan_tls_skip_verify = 1\n");
    CHECK(certs.ok);
    if (!certs.ok) return;

    // Multi-byte read, pending-data shortcut, and EOF code.
    {
        const std::string payload = "0123456789abcdefghij";
        TlsServer srv(certs, TlsServer::Mode::Normal, [&](SSL* ssl) {
            lanmock::send_ssl_str(ssl, payload);
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        obn::os::socket_t fd = obn::os::kInvalidSocket;
        SSL* ssl = nullptr;
        CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 3000, &fd, &ssl) == 0);
        std::string got;
        for (int i = 0; i < 5; ++i) {
            char buf[4] = {};
            CHECK(obn::tls::ssl_read_full_timeout(ssl, buf, 4, 1000) == 0);
            got.append(buf, 4);
        }
        CHECK(got == payload);
        char one = 0;
        CHECK(obn::tls::ssl_read_full_timeout(ssl, &one, 1, 500) == 1);
        obn::tls::close_tls(&fd, &ssl);
    }

    // Blocking readers and line handling (CRLF stripping, overflow).
    {
        const std::string payload = "alpha\r\nbeta\r\n";
        TlsServer srv(certs, TlsServer::Mode::Normal, [&](SSL* ssl) {
            lanmock::send_ssl_str(ssl, payload);
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        obn::os::socket_t fd = obn::os::kInvalidSocket;
        SSL* ssl = nullptr;
        CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 3000, &fd, &ssl) == 0);
        std::string line;
        CHECK(obn::tls::ssl_read_line_timeout(ssl, &line, 1000) == 0);
        CHECK(line == "alpha");
        CHECK(obn::tls::ssl_read_line_timeout(ssl, &line, 1000) == 0);
        CHECK(line == "beta");
        CHECK(obn::tls::ssl_read_line_timeout(ssl, &line, 1000) == 1);
        obn::tls::close_tls(&fd, &ssl);
    }
    {
        const std::string payload = "abcdefgh\r\n";
        TlsServer srv(certs, TlsServer::Mode::Normal, [&](SSL* ssl) {
            lanmock::send_ssl_str(ssl, payload);
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        obn::os::socket_t fd = obn::os::kInvalidSocket;
        SSL* ssl = nullptr;
        CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 3000, &fd, &ssl) == 0);
        std::string line;
        CHECK(obn::tls::ssl_read_line_timeout(ssl, &line, 1000, 4) == -1);
        CHECK(std::string(obn::tls::last_error()).find("exceeded max_len") !=
              std::string::npos);
        obn::tls::close_tls(&fd, &ssl);
    }
    {
        const std::string payload = "abcdefgh\r\n";
        TlsServer srv(certs, TlsServer::Mode::Normal, [&](SSL* ssl) {
            lanmock::send_ssl_str(ssl, payload);
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        obn::os::socket_t fd = obn::os::kInvalidSocket;
        SSL* ssl = nullptr;
        CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 3000, &fd, &ssl) == 0);
        std::string line;
        CHECK(obn::tls::ssl_read_line(ssl, &line, 4) == -1);
        CHECK(std::string(obn::tls::last_error()) ==
              "ssl_read_line: line exceeded max_len");
        // timeout_ms <= 0 delegates to the blocking variant.
        CHECK(obn::tls::ssl_read_line_timeout(nullptr, &line, 100) == -1);
        CHECK(obn::tls::ssl_read_full_timeout(nullptr, &line, 1, 100) == -1);
        obn::tls::close_tls(&fd, &ssl);
    }
    {
        // Plain blocking ssl_read_full success + EOF.
        const std::string payload = "hello";
        TlsServer srv(certs, TlsServer::Mode::Normal, [&](SSL* ssl) {
            lanmock::send_ssl_str(ssl, payload);
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        obn::os::socket_t fd = obn::os::kInvalidSocket;
        SSL* ssl = nullptr;
        CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 3000, &fd, &ssl) == 0);
        char buf[5] = {};
        CHECK(obn::tls::ssl_read_full(ssl, buf, 5) == 0);
        CHECK(std::string(buf, 5) == payload);
        CHECK(obn::tls::ssl_read_full(ssl, buf, 1) == 1);
        CHECK(obn::tls::ssl_read_full_timeout(ssl, buf, 1, 0) == 1);
        obn::tls::close_tls(&fd, &ssl);
    }

    // Read timeout: partial payload then silence.
    {
        TlsServer srv(certs, TlsServer::Mode::Normal, [&](SSL* ssl) {
            lanmock::send_ssl_str(ssl, "abc");
            for (int i = 0; i < 30; ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        obn::os::socket_t fd = obn::os::kInvalidSocket;
        SSL* ssl = nullptr;
        CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 3000, &fd, &ssl) == 0);
        char buf[10] = {};
        CHECK(obn::tls::ssl_read_full_timeout(ssl, buf, 10, 200) == -1);
        CHECK(std::string(obn::tls::last_error()) == "read timed out after 200 ms");
        obn::tls::close_tls(&fd, &ssl);
    }
    // Line read timeout with no data.
    {
        TlsServer srv(certs, TlsServer::Mode::Normal, [&](SSL* ssl) {
            for (int i = 0; i < 30; ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        obn::os::socket_t fd = obn::os::kInvalidSocket;
        SSL* ssl = nullptr;
        CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 3000, &fd, &ssl) == 0);
        std::string line;
        CHECK(obn::tls::ssl_read_line_timeout(ssl, &line, 150) == -1);
        CHECK(std::string(obn::tls::last_error()) == "read timed out after 150 ms");
        obn::tls::close_tls(&fd, &ssl);
    }

    // Write success, write error on a reset peer, read error on a reset peer.
    {
        std::string got;
        std::mutex mu;
        TlsServer srv(certs, TlsServer::Mode::Normal, [&](SSL* ssl) {
            char buf[5] = {};
            int n = SSL_read(ssl, buf, 5);
            std::lock_guard<std::mutex> lk(mu);
            if (n > 0) got.assign(buf, static_cast<std::size_t>(n));
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        obn::os::socket_t fd = obn::os::kInvalidSocket;
        SSL* ssl = nullptr;
        CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 3000, &fd, &ssl) == 0);
        CHECK(obn::tls::ssl_write_all(ssl, "hello", 5) == 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        {
            std::lock_guard<std::mutex> lk(mu);
            CHECK(got == "hello");
        }
        CHECK(obn::tls::ssl_write_all(nullptr, "x", 1) == -1);
        obn::tls::close_tls(&fd, &ssl);
    }
    {
        TlsServer srv(certs, TlsServer::Mode::Normal,
                      [](SSL*) {
                          std::this_thread::sleep_for(std::chrono::milliseconds(100));
                      },
                      /*clean_close=*/false);
        CHECK(srv.ok());
        if (!srv.ok()) return;
        obn::os::socket_t fd = obn::os::kInvalidSocket;
        SSL* ssl = nullptr;
        CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 3000, &fd, &ssl) == 0);
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        CHECK(obn::tls::ssl_write_all(ssl, "abc", 3) == -1);
        char c = 0;
        CHECK(obn::tls::ssl_read_full(ssl, &c, 1) == -1);
        obn::tls::close_tls(&fd, &ssl);
    }

    // Handshake stall: deadline expiry marks timed_out and frees the context.
    {
        TlsServer srv(certs, TlsServer::Mode::StallHandshake);
        CHECK(srv.ok());
        if (!srv.ok()) return;
        obn::os::socket_t fd = obn::os::kInvalidSocket;
        SSL* ssl = nullptr;
        bool timed_out = false;
        CHECK(obn::tls::dial_tls("127.0.0.1", srv.port(), 100, &fd, &ssl,
                                 nullptr, &timed_out) == -1);
        CHECK(timed_out);
        CHECK(!obn::os::socket_valid(fd) && ssl == nullptr);
        CHECK(std::string(obn::tls::last_error()) == "TLS handshake timed out");
    }
}

int main()
{
    const CertFiles certs = make_cert_files();
    CHECK(certs.ok);
    if (certs.ok) {
        test_dial_and_helpers(certs);
        test_dial_tls_unverified(certs);
        test_dial_tls_verified(certs);
        test_ssl_read_write_helpers(certs);
        std::error_code ec;
        fs::remove(certs.cert.parent_path(), ec);
    }
    if (fail_count) {
        std::fprintf(stderr, "tls_dial_test: %d failure(s)\n", fail_count);
        return 1;
    }
    std::printf("tls_dial_test: ok\n");
    return 0;
}
