// In-process mock servers mimicking a real Bambu Lab printer's LAN endpoints,
// captured from a live H2D, plus the TLS MQTT broker used for cloud-session
// wire tests. Three servers are provided:
//
//   lanmock::FtpsMock       - implicit FTPS (vsFTPd 3.0.5), TLS on control +
//                             PASV/EPSV data channel, records STOR uploads.
//   lanmock::MqttBrokerMock - plaintext MQTT 3.1.1 broker, records PUBLISH
//                             and SUBSCRIBE traffic.
//   lanmock::TlsBrokerMock  - TLS MQTT 3.1.1 broker, records CONNECT fields,
//                             SUBSCRIBE/UNSUBSCRIBE, PUBLISH (topic/payload/QoS)
//                             and can push server-originated PUBLISH frames.
//
// Socket/threading style mirrors tests/wire_compliance_test.cpp MockServer:
// a background acceptor thread on a blocking loop, bind 127.0.0.1:0, a
// stop flag + closed listen fd for shutdown, mutex-guarded record vectors.
//
// Header-only; OpenSSL + POSIX sockets + std only.

#pragma once

#include "test_net_compat.hpp"   // POSIX sockets or Winsock2

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>


#include <atomic>
#include <cctype>
#include <cerrno>
#include <functional>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace lanmock {

// ---------------------------------------------------------------------------
// One-time OpenSSL init (safe if two mock instances exist).
// ---------------------------------------------------------------------------
inline void ensure_ssl_init() {
    static std::atomic<bool> done{false};
    static std::mutex m;
    if (done.load()) return;
    std::lock_guard<std::mutex> lk(m);
    if (done.load()) return;
    SSL_library_init();
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
    done.store(true);
}

// ---------------------------------------------------------------------------
// Generate a fresh self-signed RSA-2048 cert + key (CN=127.0.0.1, 10y validity)
// for the mock TLS endpoints. Returns false on any OpenSSL error. The same
// keypair doubles as the test slicer signing key and the seeded printer pubkey,
// so cert and key must match -- generating them here keeps that guaranteed and
// avoids an opaque baked-in PEM blob.
// ---------------------------------------------------------------------------
inline bool make_self_signed(std::string& cert_pem, std::string& key_pem,
                             const std::string& common_name = "127.0.0.1") {
    ensure_ssl_init();
    cert_pem.clear();
    key_pem.clear();

    EVP_PKEY* pkey = EVP_RSA_gen(2048);
    if (!pkey) return false;
    X509* x = X509_new();
    if (!x) { EVP_PKEY_free(pkey); return false; }

    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), 0);
    X509_gmtime_adj(X509_getm_notAfter(x), 60L * 60 * 24 * 3650);
    X509_set_pubkey(x, pkey);
    X509_NAME* nm = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(common_name.c_str()),
                               static_cast<int>(common_name.size()), -1, 0);
    X509_set_issuer_name(x, nm);   // self-signed: issuer == subject
    bool ok = X509_sign(x, pkey, EVP_sha256()) != 0;

    auto dump = [](std::string& out, const std::function<int(BIO*)>& write) {
        BIO* bio = BIO_new(BIO_s_mem());
        if (!bio) return false;
        bool w = write(bio) != 0;
        if (w) {
            char* p = nullptr;
            long n = BIO_get_mem_data(bio, &p);
            out.assign(p, static_cast<size_t>(n));
        }
        BIO_free(bio);
        return w;
    };
    ok = ok && dump(key_pem, [&](BIO* b) {
        return PEM_write_bio_PrivateKey(b, pkey, nullptr, nullptr, 0, nullptr,
                                        nullptr);
    });
    ok = ok && dump(cert_pem, [&](BIO* b) { return PEM_write_bio_X509(b, x); });

    X509_free(x);
    EVP_PKEY_free(pkey);
    return ok;
}

// ---------------------------------------------------------------------------
// Small socket helpers.
// ---------------------------------------------------------------------------
inline int make_listener(int& out_port, int wanted_port = 0) {
    int fd = testnet::open_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    testnet::set_opt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((uint16_t)wanted_port);
    if (::bind(fd, (sockaddr*)&a, sizeof a) < 0) { testnet::close_socket(fd); return -1; }
    socklen_t len = sizeof a;
    ::getsockname(fd, (sockaddr*)&a, &len);
    out_port = ntohs(a.sin_port);
    if (::listen(fd, 16) < 0) { testnet::close_socket(fd); return -1; }
    return fd;
}

// Blocking read of a single CRLF-terminated line from a plaintext socket.
// Returns false on EOF/error before any data.
inline bool recv_line_plain(int fd, std::string& line) {
    line.clear();
    char ch;
    while (true) {
        ssize_t n = testnet::recv_bytes(fd, &ch, 1, 0);
        if (n <= 0) return !line.empty();
        if (ch == '\n') {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return true;
        }
        line.push_back(ch);
    }
}

// Blocking read of a single CRLF-terminated line from a TLS socket.
inline bool recv_line_ssl(SSL* ssl, std::string& line) {
    line.clear();
    char ch;
    while (true) {
        int n = SSL_read(ssl, &ch, 1);
        if (n <= 0) return !line.empty();
        if (ch == '\n') {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return true;
        }
        line.push_back(ch);
    }
}

inline void send_ssl_str(SSL* ssl, const std::string& s) {
    size_t off = 0;
    while (off < s.size()) {
        int n = SSL_write(ssl, s.data() + off, (int)(s.size() - off));
        if (n <= 0) return;
        off += (size_t)n;
    }
}

inline void send_all_plain(int fd, const uint8_t* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = testnet::send_bytes(fd, data + off, len - off, 0);
        if (n <= 0) return;
        off += (size_t)n;
    }
}

// ---------------------------------------------------------------------------
// CLASS 1: FtpsMock - implicit FTPS control channel + TLS data channel.
// ---------------------------------------------------------------------------
class FtpsMock {
public:
    struct Stor {
        std::string path;
        size_t bytes;
        std::string md5_hex;
    };

    FtpsMock(const std::string& cert_pem_path, const std::string& key_pem_path) {
        ensure_ssl_init();
        ctx_ = SSL_CTX_new(TLS_server_method());
        if (ctx_) {
            SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
            // The FTPS data channel is write-only for STOR: the client never
            // reads it, so any post-handshake TLS 1.3 NewSessionTicket we emit
            // sits unread in the client's buffer and its close() becomes an RST
            // that truncates our read. Disable session tickets so the upload
            // always ends with a clean close_notify.
            SSL_CTX_set_num_tickets(ctx_, 0);
            SSL_CTX_set_options(ctx_, SSL_OP_NO_TICKET);
            if (SSL_CTX_use_certificate_file(ctx_, cert_pem_path.c_str(), SSL_FILETYPE_PEM) <= 0)
                std::fprintf(stderr, "FtpsMock: failed to load cert %s\n", cert_pem_path.c_str());
            if (SSL_CTX_use_PrivateKey_file(ctx_, key_pem_path.c_str(), SSL_FILETYPE_PEM) <= 0)
                std::fprintf(stderr, "FtpsMock: failed to load key %s\n", key_pem_path.c_str());
        }
        fd_ = make_listener(port_);
        if (fd_ >= 0) {
            timeval tv{0, 200000};
            testnet::set_rcvtimeo(fd_, tv);
            th_ = std::thread([this] { loop(); });
        }
    }

    ~FtpsMock() {
        stop_ = true;
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
        if (th_.joinable()) th_.join();
        {
            std::lock_guard<std::mutex> lk(workers_mu_);
            for (auto& t : workers_) if (t.joinable()) t.join();
        }
        if (fd_ >= 0) testnet::close_socket(fd_);
        if (ctx_) SSL_CTX_free(ctx_);
    }

    int port() const { return port_; }

    std::vector<Stor> stors() const {
        std::lock_guard<std::mutex> lk(mu_);
        return stors_;
    }

    // Directory-listing support (LIST/MLSD/NLST). The reply defaults to a small
    // vsFTPd-style listing; override with set_listing(). list_count() reports how
    // many LIST-family commands were served.
    int  list_count() const { return list_count_.load(); }
    void set_listing(std::string l) { std::lock_guard<std::mutex> lk(mu_); listing_ = std::move(l); }

    // Recorded CWD probes and accepted USER names, in wire order.
    std::vector<std::string> cwds() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return cwd_calls_;
    }
    std::vector<std::string> usernames() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return usernames_;
    }

    // Test controls for error/cancellation paths.
    struct ReplyOverride { int code; std::string body; };
    void set_reply_override(std::string verb, int code, std::string body = "")
    {
        std::lock_guard<std::mutex> lk(mu_);
        overrides_[upper(verb)] = ReplyOverride{code, std::move(body)};
    }
    // Like set_reply_override, but only for one command argument (e.g. a
    // specific CWD path). This has precedence over the verb-wide override.
    void set_reply_override_for(std::string verb, std::string arg,
                                int code, std::string body = "")
    {
        std::lock_guard<std::mutex> lk(mu_);
        arg_overrides_[upper(verb) + " " + arg] =
            ReplyOverride{code, std::move(body)};
    }
    void clear_reply_overrides()
    {
        std::lock_guard<std::mutex> lk(mu_);
        overrides_.clear();
        arg_overrides_.clear();
    }
    void set_retr_body(std::string body)
    {
        std::lock_guard<std::mutex> lk(mu_);
        retr_body_ = std::move(body);
    }
    void set_stor_finish(int code, std::string body = "Transfer complete.")
    {
        std::lock_guard<std::mutex> lk(mu_);
        stor_finish_code_ = code;
        stor_finish_body_ = std::move(body);
    }
    // Runs on the mock worker after the upload data is drained and before the
    // STOR finish reply, so a test can mutate the local file the client will
    // inspect next without relying on a thread race.
    void set_after_stor_hook(std::function<void()> fn)
    {
        std::lock_guard<std::mutex> lk(mu_);
        after_stor_hook_ = std::move(fn);
    }
    void set_list_finish(int code, std::string body = "Directory send OK.")
    {
        std::lock_guard<std::mutex> lk(mu_);
        list_finish_code_ = code;
        list_finish_body_ = std::move(body);
    }
    void set_retr_finish(int code, std::string body = "Transfer complete.")
    {
        std::lock_guard<std::mutex> lk(mu_);
        retr_finish_code_ = code;
        retr_finish_body_ = std::move(body);
    }

private:
    void loop() {
        while (!stop_) {
            int c = testnet::accept_socket(fd_);
            if (c < 0) continue;
            std::lock_guard<std::mutex> lk(workers_mu_);
            workers_.emplace_back([this, c] { handle_control(c); });
        }
    }

    void handle_control(int c) {
        SSL* ssl = SSL_new(ctx_);
        if (!ssl) { testnet::close_socket(c); return; }
        SSL_set_fd(ssl, c);
        if (SSL_accept(ssl) <= 0) {
            std::fprintf(stderr, "FtpsMock: control SSL_accept failed\n");
            SSL_free(ssl);
            testnet::close_socket(c);
            return;
        }

        bool prot_private = false;
        int data_listen_fd = -1;
        int data_listen_port = 0;

        send_ssl_str(ssl, "220 (vsFTPd 3.0.5)\r\n");

        std::string line;
        while (recv_line_ssl(ssl, line)) {
            std::string verb, arg;
            {
                size_t sp = line.find(' ');
                if (sp == std::string::npos) { verb = line; }
                else { verb = line.substr(0, sp); arg = line.substr(sp + 1); }
            }
            std::string uv = upper(verb);

            if (uv == "CWD") {
                std::lock_guard<std::mutex> lk(mu_);
                cwd_calls_.push_back(arg);
            } else if (uv == "USER") {
                std::lock_guard<std::mutex> lk(mu_);
                usernames_.push_back(arg);
            }

            {
                std::lock_guard<std::mutex> lk(mu_);
                auto exact = arg_overrides_.find(uv + " " + arg);
                if (exact != arg_overrides_.end()) {
                    send_ssl_str(ssl, std::to_string(exact->second.code) + " "
                                      + exact->second.body + "\r\n");
                    continue;
                }
                auto it = overrides_.find(uv);
                if (it != overrides_.end()) {
                    send_ssl_str(ssl, std::to_string(it->second.code) + " "
                                      + it->second.body + "\r\n");
                    continue;
                }
            }

            if (uv == "USER") {
                send_ssl_str(ssl, "331 Please specify the password.\r\n");
            } else if (uv == "PASS") {
                send_ssl_str(ssl, "230 Login successful.\r\n");
            } else if (uv == "PBSZ") {
                send_ssl_str(ssl, "200 PBSZ set to 0.\r\n");
            } else if (uv == "PROT") {
                prot_private = true;
                send_ssl_str(ssl, "200 PROT now Private.\r\n");
            } else if (uv == "PWD" || uv == "XPWD") {
                send_ssl_str(ssl, "257 \"/\" is the current directory\r\n");
            } else if (uv == "TYPE") {
                send_ssl_str(ssl, "200 Switching to Binary mode.\r\n");
            } else if (uv == "CWD") {
                send_ssl_str(ssl, "250 Directory successfully changed.\r\n");
            } else if (uv == "SIZE") {
                send_ssl_str(ssl, "213 0\r\n");
            } else if (uv == "PASV") {
                close_data_listener(data_listen_fd);
                data_listen_fd = make_listener(data_listen_port);
                if (data_listen_fd < 0) {
                    send_ssl_str(ssl, "425 Can't open data connection.\r\n");
                } else {
                    int p1 = (data_listen_port >> 8) & 0xff;
                    int p2 = data_listen_port & 0xff;
                    char buf[96];
                    std::snprintf(buf, sizeof buf,
                                  "227 Entering Passive Mode (127,0,0,1,%d,%d)\r\n", p1, p2);
                    send_ssl_str(ssl, buf);
                }
            } else if (uv == "EPSV") {
                close_data_listener(data_listen_fd);
                data_listen_fd = make_listener(data_listen_port);
                if (data_listen_fd < 0) {
                    send_ssl_str(ssl, "425 Can't open data connection.\r\n");
                } else {
                    char buf[96];
                    std::snprintf(buf, sizeof buf,
                                  "229 Entering Extended Passive Mode (|||%d|)\r\n",
                                  data_listen_port);
                    send_ssl_str(ssl, buf);
                }
            } else if (uv == "STOR") {
                send_ssl_str(ssl, "150 Ok to send data.\r\n");
                handle_stor(arg, data_listen_fd, prot_private);
                close_data_listener(data_listen_fd);
                std::function<void()> after;
                int fc = 226; std::string fb = "Transfer complete.";
                { std::lock_guard<std::mutex> lk(mu_);
                  after = after_stor_hook_;
                  fc = stor_finish_code_; fb = stor_finish_body_; }
                if (after) after();
                send_ssl_str(ssl, std::to_string(fc) + " " + fb + "\r\n");
            } else if (uv == "LIST" || uv == "NLST" || uv == "MLSD") {
                send_ssl_str(ssl, "150 Here comes the directory listing.\r\n");
                handle_list(data_listen_fd, prot_private);
                close_data_listener(data_listen_fd);
                int fc = 226; std::string fb = "Directory send OK.";
                { std::lock_guard<std::mutex> lk(mu_);
                  fc = list_finish_code_; fb = list_finish_body_; }
                send_ssl_str(ssl, std::to_string(fc) + " " + fb + "\r\n");
            } else if (uv == "RETR") {
                send_ssl_str(ssl, "150 Opening BINARY mode data connection.\r\n");
                handle_retr(arg, data_listen_fd, prot_private);
                close_data_listener(data_listen_fd);
                int fc = 226; std::string fb = "Transfer complete.";
                { std::lock_guard<std::mutex> lk(mu_);
                  fc = retr_finish_code_; fb = retr_finish_body_; }
                send_ssl_str(ssl, std::to_string(fc) + " " + fb + "\r\n");
            } else if (uv == "DELE") {
                send_ssl_str(ssl, "250 Delete operation successful.\r\n");
            } else if (uv == "QUIT") {
                send_ssl_str(ssl, "221 Goodbye.\r\n");
                break;
            } else {
                // MDTM / FEAT / OPTS / NOOP / anything else: be permissive.
                send_ssl_str(ssl, "200 Command okay.\r\n");
            }
        }

        close_data_listener(data_listen_fd);
        SSL_shutdown(ssl);
        SSL_free(ssl);
        testnet::close_socket(c);
    }

    void handle_stor(const std::string& name, int data_listen_fd, bool prot_private) {
        if (data_listen_fd < 0) return;
        int dc = testnet::accept_socket(data_listen_fd);
        if (dc < 0) {
            std::fprintf(stderr, "FtpsMock: data accept failed\n");
            return;
        }
        // The accepted data socket inherits the listener's SO_RCVTIMEO on Linux;
        // clear it so SSL_read blocks until the real EOF and never truncates a
        // multi-record upload mid-transfer.
        struct timeval no_to{0, 0};
        testnet::set_rcvtimeo(dc, no_to);

        EVP_MD_CTX* md = EVP_MD_CTX_new();
        EVP_DigestInit_ex(md, EVP_md5(), nullptr);
        size_t total = 0;

        SSL* dssl = nullptr;
        if (prot_private) {
            dssl = SSL_new(ctx_);
            if (dssl) {
                SSL_set_fd(dssl, dc);
                if (SSL_accept(dssl) <= 0) {
                    std::fprintf(stderr, "FtpsMock: data SSL_accept failed\n");
                    SSL_free(dssl);
                    dssl = nullptr;
                    EVP_MD_CTX_free(md);
                    testnet::close_socket(dc);
                    return;
                }
            }
        }

        char buf[16384];
        int idle = 0;
        while (true) {
            int n;
            if (dssl) n = SSL_read(dssl, buf, sizeof buf);
            else      n = (int)testnet::recv_bytes(dc, buf, sizeof buf, 0);
            if (n <= 0) {
                // A recv timeout (SO_RCVTIMEO inherited from the listener) shows up
                // as SSL_ERROR_SYSCALL/EAGAIN or a bare EAGAIN — that is "no data
                // yet", NOT end of file. Only a clean close (ZERO_RETURN / 0-length
                // recv) ends the upload. Bound the idle spins so a genuinely dead
                // peer can't hang the mock.
                int err = dssl ? SSL_get_error(dssl, n) : 0;
                bool again = (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
                          || ((err == SSL_ERROR_SYSCALL || !dssl)
                              && testnet::would_block_or_intr());
                if (again && ++idle < 500) continue;   // ~ up to seconds of stalls
                if (n < 0 && err != SSL_ERROR_ZERO_RETURN)
                    std::fprintf(stderr, "FtpsMock: data read abnormal end ssl_err=%d errno=%d(%s) after %zu bytes\n",
                                 err, errno, std::strerror(errno), total);
                break;
            }
            idle = 0;
            EVP_DigestUpdate(md, buf, (size_t)n);
            total += (size_t)n;
        }

        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int dlen = 0;
        EVP_DigestFinal_ex(md, digest, &dlen);
        EVP_MD_CTX_free(md);

        if (dssl) { SSL_shutdown(dssl); SSL_free(dssl); }
        testnet::close_socket(dc);

        std::string hex = to_hex(digest, dlen);
        std::lock_guard<std::mutex> lk(mu_);
        stors_.push_back(Stor{name, total, hex});
    }

    // Serve the canned directory listing on the PASV data channel (mirrors
    // handle_stor but writes instead of reads).
    void handle_list(int data_listen_fd, bool prot_private) {
        ++list_count_;
        if (data_listen_fd < 0) return;
        int dc = testnet::accept_socket(data_listen_fd);
        if (dc < 0) return;
        SSL* dssl = nullptr;
        if (prot_private) {
            dssl = SSL_new(ctx_);
            if (dssl) {
                SSL_set_fd(dssl, dc);
                if (SSL_accept(dssl) <= 0) { SSL_free(dssl); testnet::close_socket(dc); return; }
            }
        }
        std::string body;
        { std::lock_guard<std::mutex> lk(mu_); body = listing_; }
        if (dssl) SSL_write(dssl, body.data(), (int)body.size());
        else      testnet::send_bytes(dc, body.data(), body.size(), 0);
        if (dssl) { SSL_shutdown(dssl); SSL_free(dssl); }
        testnet::close_socket(dc);
    }

    void handle_retr(const std::string& /*name*/, int data_listen_fd, bool prot_private) {
        if (data_listen_fd < 0) return;
        int dc = testnet::accept_socket(data_listen_fd);
        if (dc < 0) return;
        SSL* dssl = nullptr;
        if (prot_private) {
            dssl = SSL_new(ctx_);
            if (dssl) {
                SSL_set_fd(dssl, dc);
                if (SSL_accept(dssl) <= 0) { SSL_free(dssl); testnet::close_socket(dc); return; }
            }
        }
        std::string body;
        { std::lock_guard<std::mutex> lk(mu_); body = retr_body_; }
        if (dssl) send_ssl_str(dssl, body);
        else      testnet::send_bytes(dc, body.data(), body.size(), 0);
        if (dssl) { SSL_shutdown(dssl); SSL_free(dssl); }
        testnet::close_socket(dc);
    }

    static void close_data_listener(int& fd) {
        if (fd >= 0) { testnet::close_socket(fd); fd = -1; }
    }

    static std::string upper(const std::string& s) {
        std::string o = s;
        for (char& c : o) c = (char)::toupper((unsigned char)c);
        return o;
    }

    static std::string to_hex(const unsigned char* p, unsigned int n) {
        static const char* hx = "0123456789abcdef";
        std::string s;
        s.reserve(n * 2);
        for (unsigned int i = 0; i < n; ++i) {
            s.push_back(hx[(p[i] >> 4) & 0xf]);
            s.push_back(hx[p[i] & 0xf]);
        }
        return s;
    }

    int fd_{-1};
    int port_{0};
    SSL_CTX* ctx_{nullptr};
    std::thread th_;
    std::atomic<bool> stop_{false};
    std::atomic<int>  list_count_{0};
    // Default directory listing (vsFTPd style) served for LIST; overridable.
    std::string listing_ =
        "-rwxr-xr-x    1 1002     1002       825312 Jul 14 09:38 3DBenchy.gcode.3mf\r\n"
        "-rwxr-xr-x    1 1002     1002       961941 Jul 12 12:51 BENCHY.gcode.3mf\r\n"
        "-rwxr-xr-x    1 1002     1002        71521 Jul 03 12:21 Hinge.gcode.3mf\r\n";
    std::string retr_body_;
    int         stor_finish_code_ = 226;
    std::string stor_finish_body_ = "Transfer complete.";
    int         list_finish_code_ = 226;
    std::string list_finish_body_ = "Directory send OK.";
    int         retr_finish_code_ = 226;
    std::string retr_finish_body_ = "Transfer complete.";
    std::map<std::string, ReplyOverride> overrides_;
    std::map<std::string, ReplyOverride> arg_overrides_;
    std::vector<std::string> cwd_calls_;
    std::vector<std::string> usernames_;
    std::function<void()> after_stor_hook_;
    mutable std::mutex mu_;
    std::vector<Stor> stors_;
    std::mutex workers_mu_;
    std::vector<std::thread> workers_;
};

// ---------------------------------------------------------------------------
// CLASS 1b: NativeTunnelMock - the printer's native :6000 TLS CTRL endpoint
// (BambuTunnelLocal / PrinterFileSystem). libBambuSource's Bambu_Open dials
// this port and Bambu_StartStreamEx(0x3001) runs the framed login/setup
// handshake before the file-browser CTRL channel is usable. We answer only
// the handshake: LOGIN -> login-ack, SETUP -> setup-reply(result:0). Once the
// session is Ready the OSS serves LIST over FTPS (force_ftps), so this mock
// just holds the TLS session open afterwards.
//
// Wire frame: 16-byte header [payload_len u32-LE][magic u32-LE][seq u32-LE]
// [4 bytes zero] followed by payload_len bytes. Magics mirror tunnel_local.
// ---------------------------------------------------------------------------
class NativeTunnelMock {
public:
    static constexpr uint32_t kMagicLoginClient = 0x0101013Fu;
    static constexpr uint32_t kMagicLoginServer = 0x0001013Fu;
    static constexpr uint32_t kMagicCtrlClient  = 0x0102013Fu;
    static constexpr uint32_t kMagicCtrlServer  = 0x0002013Fu;

    NativeTunnelMock(const std::string& cert_pem_path, const std::string& key_pem_path) {
        ensure_ssl_init();
        ctx_ = SSL_CTX_new(TLS_server_method());
        if (ctx_) {
            SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
            SSL_CTX_set_num_tickets(ctx_, 0);
            SSL_CTX_set_options(ctx_, SSL_OP_NO_TICKET);
            if (SSL_CTX_use_certificate_file(ctx_, cert_pem_path.c_str(), SSL_FILETYPE_PEM) <= 0)
                std::fprintf(stderr, "NativeTunnelMock: failed to load cert %s\n", cert_pem_path.c_str());
            if (SSL_CTX_use_PrivateKey_file(ctx_, key_pem_path.c_str(), SSL_FILETYPE_PEM) <= 0)
                std::fprintf(stderr, "NativeTunnelMock: failed to load key %s\n", key_pem_path.c_str());
        }
        fd_ = make_listener(port_);
        if (fd_ >= 0) {
            timeval tv{0, 200000};
            testnet::set_rcvtimeo(fd_, tv);
            th_ = std::thread([this] { loop(); });
        }
    }

    ~NativeTunnelMock() {
        stop_ = true;
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
        if (th_.joinable()) th_.join();
        {
            std::lock_guard<std::mutex> lk(workers_mu_);
            for (auto& t : workers_) if (t.joinable()) t.join();
        }
        if (fd_ >= 0) testnet::close_socket(fd_);
        if (ctx_) SSL_CTX_free(ctx_);
    }

    int port() const { return port_; }
    bool handshake_ok() const { return handshakes_.load() > 0; }

private:
    void loop() {
        while (!stop_) {
            int c = testnet::accept_socket(fd_);
            if (c < 0) continue;
            std::lock_guard<std::mutex> lk(workers_mu_);
            workers_.emplace_back([this, c] { handle(c); });
        }
    }

    // The accepted socket inherits the listener's 200ms SO_RCVTIMEO, so a read
    // with no data pending returns SSL_ERROR_SYSCALL/EAGAIN. Treat that (and
    // WANT_READ/WRITE) as "retry" while the mock is running, so a slow peer
    // doesn't abort the handshake and teardown can still interrupt a wait.
    bool read_retryable(SSL* ssl, int r) {
        int e = SSL_get_error(ssl, r);
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return true;
        if (e == SSL_ERROR_SYSCALL && testnet::would_block())
            return true;
        return false;
    }

    // Read exactly n bytes from the TLS socket into out; false on EOF/error.
    bool ssl_read_exact(SSL* ssl, uint8_t* out, size_t n) {
        size_t off = 0;
        while (off < n) {
            if (stop_) return false;
            int r = SSL_read(ssl, out + off, (int)(n - off));
            if (r <= 0) {
                if (read_retryable(ssl, r)) continue;
                return false;
            }
            off += (size_t)r;
        }
        return true;
    }

    // Read one framed message; returns false on EOF/error.
    bool read_frame(SSL* ssl, uint32_t& magic, std::string& payload) {
        uint8_t hdr[16];
        if (!ssl_read_exact(ssl, hdr, 16)) return false;
        uint32_t plen = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) |
                        ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
        magic = (uint32_t)hdr[4] | ((uint32_t)hdr[5] << 8) |
                ((uint32_t)hdr[6] << 16) | ((uint32_t)hdr[7] << 24);
        payload.assign(plen, '\0');
        if (plen && !ssl_read_exact(ssl, (uint8_t*)payload.data(), plen)) return false;
        return true;
    }

    void write_frame(SSL* ssl, uint32_t magic, const std::string& payload) {
        uint8_t hdr[16] = {0};
        uint32_t plen = (uint32_t)payload.size();
        hdr[0] = plen & 0xff;  hdr[1] = (plen >> 8) & 0xff;
        hdr[2] = (plen >> 16) & 0xff; hdr[3] = (plen >> 24) & 0xff;
        hdr[4] = magic & 0xff; hdr[5] = (magic >> 8) & 0xff;
        hdr[6] = (magic >> 16) & 0xff; hdr[7] = (magic >> 24) & 0xff;
        // seq (bytes 8-11) and reserved (12-15) stay zero.
        int w = SSL_write(ssl, hdr, 16);
        if (w <= 0) return;
        if (!payload.empty()) send_ssl_str(ssl, payload);
    }

    void handle(int c) {
        SSL* ssl = SSL_new(ctx_);
        if (!ssl) { testnet::close_socket(c); return; }
        SSL_set_fd(ssl, c);
        if (SSL_accept(ssl) <= 0) {
            std::fprintf(stderr, "NativeTunnelMock: SSL_accept failed\n");
            SSL_free(ssl); testnet::close_socket(c); return;
        }

        uint32_t magic = 0;
        std::string payload;
        // Phase 1: LOGIN (user/access-code, 16 bytes) -> login-ack.
        if (read_frame(ssl, magic, payload) && magic == kMagicLoginClient) {
            write_frame(ssl, kMagicLoginServer, "");
            // Phase 2: SETUP (ctrl json) -> setup reply with result:0.
            if (read_frame(ssl, magic, payload) && magic == kMagicCtrlClient) {
                write_frame(ssl, kMagicCtrlServer,
                            "{\"mtype\":12291,\"result\":0}");
                handshakes_.fetch_add(1);
            }
        }

        // Session is Ready; the OSS now serves the file browser over FTPS and
        // sends nothing further here. Hold the socket open until teardown so
        // the client's TLS session stays valid.
        uint8_t drain[512];
        while (!stop_) {
            int r = SSL_read(ssl, drain, sizeof drain);
            if (r <= 0) {
                if (read_retryable(ssl, r)) continue;
                break;  // clean close_notify or hard error
            }
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
        testnet::close_socket(c);
    }

    int fd_{-1};
    int port_{0};
    SSL_CTX* ctx_{nullptr};
    std::thread th_;
    std::atomic<bool> stop_{false};
    std::atomic<int>  handshakes_{0};
    std::mutex workers_mu_;
    std::vector<std::thread> workers_;
};

// ---------------------------------------------------------------------------
// CLASS 2: MqttBrokerMock - plaintext MQTT 3.1.1 broker.
// ---------------------------------------------------------------------------
class MqttBrokerMock {
public:
    struct Pub {
        std::string topic;
        std::string payload;
    };

    explicit MqttBrokerMock(int fixed_port = 0) {
        fd_ = make_listener(port_, fixed_port);
        if (fd_ >= 0) {
            timeval tv{0, 200000};
            testnet::set_rcvtimeo(fd_, tv);
            th_ = std::thread([this] { loop(); });
        }
    }

    ~MqttBrokerMock() {
        stop_ = true;
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
        if (th_.joinable()) th_.join();
        {
            std::lock_guard<std::mutex> lk(workers_mu_);
            for (auto& t : workers_) if (t.joinable()) t.join();
        }
        if (fd_ >= 0) testnet::close_socket(fd_);
    }

    int port() const { return port_; }

    std::vector<Pub> pubs() const {
        std::lock_guard<std::mutex> lk(mu_);
        return pubs_;
    }

    std::vector<std::string> subscriptions() const {
        std::lock_guard<std::mutex> lk(mu_);
        return subs_;
    }

    bool got_connect() const { return got_connect_.load(); }
    int  connect_count() const { return connect_count_.load(); }
    int  disconnect_count() const { return disconnect_count_.load(); }

private:
    void loop() {
        while (!stop_) {
            int c = testnet::accept_socket(fd_);
            if (c < 0) continue;
            std::lock_guard<std::mutex> lk(workers_mu_);
            workers_.emplace_back([this, c] { handle_conn(c); });
        }
    }

    void handle_conn(int c) {
        std::string buf;
        while (!stop_) {
            char tmp[4096];
            ssize_t n = testnet::recv_bytes(c, tmp, sizeof tmp, 0);
            if (n <= 0) {
                // treat as closed; but honor recv timeout by retrying while open
                if (n < 0 && testnet::would_block()) {
                    if (stop_) break;
                    continue;
                }
                break;
            }
            buf.append(tmp, (size_t)n);

            // Parse as many complete packets as are buffered.
            while (true) {
                if (buf.size() < 2) break;
                uint8_t byte0 = (uint8_t)buf[0];

                size_t rem_len = 0;
                int rem_bytes = 0;
                bool have_len = decode_remaining_length(buf, 1, rem_len, rem_bytes);
                if (!have_len) break;  // need more bytes for the length field

                size_t header_len = 1 + (size_t)rem_bytes;
                size_t total_len = header_len + rem_len;
                if (buf.size() < total_len) break;  // full packet not yet buffered

                const uint8_t* vh = (const uint8_t*)buf.data() + header_len;
                if (!handle_packet(c, byte0, vh, rem_len)) {
                    // DISCONNECT or fatal
                    testnet::close_socket(c);
                    return;
                }
                buf.erase(0, total_len);
            }
        }
        testnet::close_socket(c);
    }

    // Returns false if the connection should be closed (DISCONNECT).
    bool handle_packet(int c, uint8_t byte0, const uint8_t* vh, size_t rem_len) {
        uint8_t type = (byte0 >> 4) & 0x0f;
        uint8_t flags = byte0 & 0x0f;

        switch (type) {
            case 1: {  // CONNECT
                got_connect_.store(true);
                connect_count_.fetch_add(1);
                uint8_t connack[4] = {0x20, 0x02, 0x00, 0x00};
                send_all_plain(c, connack, sizeof connack);
                return true;
            }
            case 8: {  // SUBSCRIBE
                if (rem_len < 2) return true;
                uint16_t pid = (uint16_t)((vh[0] << 8) | vh[1]);
                size_t off = 2;
                std::vector<std::string> topics;
                while (off + 2 <= rem_len) {
                    uint16_t tlen = (uint16_t)((vh[off] << 8) | vh[off + 1]);
                    off += 2;
                    if (off + tlen > rem_len) break;
                    topics.emplace_back((const char*)vh + off, tlen);
                    off += tlen;
                    if (off >= rem_len) break;  // missing QoS byte, tolerate
                    off += 1;                   // requested QoS byte
                }
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    for (auto& t : topics) subs_.push_back(t);
                }
                // SUBACK: pid (2) + one return code per topic.
                std::vector<uint8_t> pkt;
                size_t body = 2 + topics.size();
                pkt.push_back(0x90);
                encode_remaining_length(pkt, body);
                pkt.push_back((uint8_t)(pid >> 8));
                pkt.push_back((uint8_t)(pid & 0xff));
                for (size_t i = 0; i < topics.size(); ++i) pkt.push_back(0x00);
                send_all_plain(c, pkt.data(), pkt.size());
                return true;
            }
            case 3: {  // PUBLISH
                uint8_t qos = (flags >> 1) & 0x03;
                if (rem_len < 2) return true;
                uint16_t tlen = (uint16_t)((vh[0] << 8) | vh[1]);
                size_t off = 2;
                if (off + tlen > rem_len) return true;
                std::string topic((const char*)vh + off, tlen);
                off += tlen;
                uint16_t pid = 0;
                if (qos > 0) {
                    if (off + 2 > rem_len) return true;
                    pid = (uint16_t)((vh[off] << 8) | vh[off + 1]);
                    off += 2;
                }
                std::string payload;
                if (off <= rem_len) payload.assign((const char*)vh + off, rem_len - off);
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    pubs_.push_back(Pub{topic, payload});
                }
                if (qos == 1) {
                    uint8_t puback[4] = {0x40, 0x02,
                                         (uint8_t)(pid >> 8), (uint8_t)(pid & 0xff)};
                    send_all_plain(c, puback, sizeof puback);
                }
                return true;
            }
            case 12: {  // PINGREQ
                uint8_t pingresp[2] = {0xD0, 0x00};
                send_all_plain(c, pingresp, sizeof pingresp);
                return true;
            }
            case 14:  // DISCONNECT
                disconnect_count_.fetch_add(1);
                return false;
            default:
                // Unknown/unsupported: bytes already consumed by caller.
                return true;
        }
    }

    // Decode MQTT variable-length remaining length starting at offset `start`.
    // Returns false if more bytes are required. On success sets value + count.
    static bool decode_remaining_length(const std::string& buf, size_t start,
                                        size_t& value, int& nbytes) {
        value = 0;
        int multiplier = 1;
        size_t i = start;
        nbytes = 0;
        for (int b = 0; b < 4; ++b) {
            if (i >= buf.size()) return false;
            uint8_t enc = (uint8_t)buf[i++];
            value += (size_t)(enc & 0x7f) * (size_t)multiplier;
            nbytes++;
            if ((enc & 0x80) == 0) return true;
            multiplier *= 128;
        }
        return true;  // malformed >4 bytes; treat as complete
    }

    static void encode_remaining_length(std::vector<uint8_t>& out, size_t value) {
        do {
            uint8_t enc = (uint8_t)(value & 0x7f);
            value >>= 7;
            if (value > 0) enc |= 0x80;
            out.push_back(enc);
        } while (value > 0);
    }

    int fd_{-1};
    int port_{0};
    std::thread th_;
    std::atomic<bool> stop_{false};
    std::atomic<bool> got_connect_{false};
    std::atomic<int>  connect_count_{0};
    std::atomic<int>  disconnect_count_{0};
    mutable std::mutex mu_;
    std::vector<Pub> pubs_;
    std::vector<std::string> subs_;
    std::mutex workers_mu_;
    std::vector<std::thread> workers_;
};

inline void encode_remaining(std::vector<std::uint8_t>& out, std::size_t value)
{
    do {
        std::uint8_t enc = static_cast<std::uint8_t>(value & 0x7f);
        value >>= 7;
        if (value > 0) enc |= 0x80;
        out.push_back(enc);
    } while (value > 0);
}

inline bool decode_remaining(const std::string& buf, std::size_t start,
                      std::size_t& value, int& nbytes)
{
    value = 0;
    std::size_t mult = 1;
    std::size_t i = start;
    nbytes = 0;
    for (int b = 0; b < 4; ++b) {
        if (i >= buf.size()) return false;
        std::uint8_t enc = static_cast<std::uint8_t>(buf[i++]);
        value += static_cast<std::size_t>(enc & 0x7f) * mult;
        ++nbytes;
        if ((enc & 0x80) == 0) return true;
        mult *= 128;
    }
    return true;
}

// Minimal TLS MQTT broker mock. Accepts one or more client connections,
// returns a configurable CONNACK code, records SUBSCRIBE/UNSUBSCRIBE/PUBLISH
// packets and can push a server-originated PUBLISH to the client.
class TlsBrokerMock {
public:
    struct Pub { std::string topic; std::string payload; int qos = 0; bool retain = false; };
    struct Out { std::string topic; std::string payload; int qos = 0; bool retain = false; };

    TlsBrokerMock(const std::string& cert_path, const std::string& key_path,
                  int connack_rc = 0, int listen_port = 0)
        : connack_rc_(connack_rc)
    {
        lanmock::ensure_ssl_init();
        ctx_ = SSL_CTX_new(TLS_server_method());
        if (ctx_) {
            SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
            if (SSL_CTX_use_certificate_file(ctx_, cert_path.c_str(), SSL_FILETYPE_PEM) <= 0
                || SSL_CTX_use_PrivateKey_file(ctx_, key_path.c_str(), SSL_FILETYPE_PEM) <= 0) {
                SSL_CTX_free(ctx_);
                ctx_ = nullptr;
            }
        }
        fd_ = lanmock::make_listener(port_, listen_port);
        if (fd_ >= 0) {
            timeval tv{0, 100000};
            testnet::set_rcvtimeo(fd_, tv);
            th_ = std::thread([this] { accept_loop(); });
        }
    }

    ~TlsBrokerMock()
    {
        stop_.store(true, std::memory_order_release);
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
        {
            std::lock_guard<std::mutex> lk(conn_mu_);
            for (int fd : active_fds_) ::shutdown(fd, SHUT_RDWR);
        }
        if (th_.joinable()) th_.join();
        {
            std::lock_guard<std::mutex> lk(workers_mu_);
            for (auto& t : workers_) if (t.joinable()) t.join();
        }
        if (fd_ >= 0) testnet::close_socket(fd_);
        if (ctx_) SSL_CTX_free(ctx_);
    }

    int port() const { return port_; }

    bool got_connect() const { return got_connect_.load(); }
    bool got_connack() const { return got_connack_.load(); }
    int  connect_count() const { return connect_count_.load(); }
    int  disconnect_count() const { return disconnect_count_.load(); }

    std::vector<Pub> pubs() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return pubs_;
    }
    std::vector<std::string> subscriptions() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return subs_;
    }
    std::vector<int> subscription_qos() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return sub_qos_;
    }
    std::vector<std::string> unsubscriptions() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return unsubs_;
    }
    std::string client_id() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return client_id_;
    }
    std::string username() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return username_;
    }
    int keepalive() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return keepalive_;
    }
    bool clean_session() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return clean_session_;
    }
    bool will() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return will_;
    }
    int proto_level() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return proto_level_;
    }

    void queue_publish(std::string topic, std::string payload,
                       int qos = 0, bool retain = false)
    {
        std::lock_guard<std::mutex> lk(out_mu_);
        outbox_.push_back(Out{std::move(topic), std::move(payload), qos, retain});
    }

    // Control hooks for reconnect and SUBACK edge cases; defaults keep the
    // original broker behavior.
    void set_connack_rc(int rc) { connack_rc_.store(rc); }
    void set_withhold_connack(bool v) { withhold_connack_.store(v); }
    void set_suback_grant(int code) { suback_grant_.store(code); }

    // Close the active client connection abruptly to exercise the disconnect
    // callback.
    void drop_client()
    {
        drop_.store(true, std::memory_order_release);
        std::lock_guard<std::mutex> lk(conn_mu_);
        for (int fd : active_fds_) ::shutdown(fd, SHUT_RDWR);
    }

    // Ask the active connection to end cleanly (TLS close_notify) instead of
    // an abrupt shutdown, so the client can reconnect normally.
    void close_client_cleanly()
    {
        drop_.store(true, std::memory_order_release);
    }

private:
    void accept_loop()
    {
        while (!stop_.load(std::memory_order_acquire)) {
            int c = testnet::accept_socket(fd_);
            if (c < 0) continue;
            std::lock_guard<std::mutex> lk(workers_mu_);
            workers_.emplace_back([this, c] { serve(c); });
        }
    }

    void send_packet(SSL* ssl, const std::vector<std::uint8_t>& pkt)
    {
        if (!ssl || pkt.empty()) return;
        std::string data(reinterpret_cast<const char*>(pkt.data()), pkt.size());
        lanmock::send_ssl_str(ssl, data);
    }

    void send_connack(SSL* ssl)
    {
        std::vector<std::uint8_t> p{0x20, 0x02, 0x00,
                                    static_cast<std::uint8_t>(connack_rc_.load())};
        send_packet(ssl, p);
        got_connack_.store(true);
    }

    void send_suback(SSL* ssl, std::uint16_t pid, std::size_t n)
    {
        std::vector<std::uint8_t> p{0x90};
        encode_remaining(p, 2 + n);
        p.push_back(static_cast<std::uint8_t>(pid >> 8));
        p.push_back(static_cast<std::uint8_t>(pid & 0xff));
        const std::uint8_t grant =
            static_cast<std::uint8_t>(suback_grant_.load() & 0xff);
        for (std::size_t i = 0; i < n; ++i) p.push_back(grant);
        send_packet(ssl, p);
    }

    void send_unsuback(SSL* ssl, std::uint16_t pid)
    {
        std::vector<std::uint8_t> p{0xB0, 0x02,
                                    static_cast<std::uint8_t>(pid >> 8),
                                    static_cast<std::uint8_t>(pid & 0xff)};
        send_packet(ssl, p);
    }

    void send_pub(SSL* ssl, const Out& o)
    {
        const int qos = o.qos < 0 ? 0 : (o.qos > 2 ? 2 : o.qos);
        const bool with_pid = qos > 0;
        const std::uint8_t flags = static_cast<std::uint8_t>(
            0x30 | ((qos & 0x03) << 1) | (o.retain ? 0x01 : 0));
        std::vector<std::uint8_t> p{flags};
        encode_remaining(p, 2 + o.topic.size() + (with_pid ? 2 : 0) + o.payload.size());
        p.push_back(static_cast<std::uint8_t>(o.topic.size() >> 8));
        p.push_back(static_cast<std::uint8_t>(o.topic.size() & 0xff));
        p.insert(p.end(), o.topic.begin(), o.topic.end());
        if (with_pid) {
            std::uint16_t pid = next_out_pid_();
            p.push_back(static_cast<std::uint8_t>(pid >> 8));
            p.push_back(static_cast<std::uint8_t>(pid & 0xff));
        }
        p.insert(p.end(), o.payload.begin(), o.payload.end());
        send_packet(ssl, p);
    }

    std::uint16_t next_out_pid_()
    {
        int v = out_pid_.fetch_add(1, std::memory_order_relaxed) + 1;
        std::uint16_t pid = static_cast<std::uint16_t>(v & 0xffff);
        return pid == 0 ? 1 : pid;
    }

    int parse_sub(const std::uint8_t* vh, std::size_t rem, std::uint16_t& pid,
                  std::vector<std::string>& topics, std::vector<int>& qoses)
    {
        if (rem < 3) return 0;
        pid = static_cast<std::uint16_t>((vh[0] << 8) | vh[1]);
        std::size_t off = 2;
        while (off + 2 <= rem) {
            std::uint16_t tlen = static_cast<std::uint16_t>((vh[off] << 8) | vh[off + 1]);
            off += 2;
            if (off + tlen > rem) break;
            topics.emplace_back(reinterpret_cast<const char*>(vh + off), tlen);
            off += tlen;
            int qos = 0;
            if (off < rem) {
                qos = vh[off] & 0x03;
                ++off;
            }
            qoses.push_back(qos);
        }
        return 0;
    }

    // Returns false when the connection should close.
    bool handle_packet(SSL* ssl, std::uint8_t byte0, const std::uint8_t* vh,
                       std::size_t rem)
    {
        const std::uint8_t type = (byte0 >> 4) & 0x0f;
        const std::uint8_t flags = byte0 & 0x0f;
        switch (type) {
        case 1: {  // CONNECT
            got_connect_.store(true);
            connect_count_.fetch_add(1);
            // Capture the variable-header basics for wire parity assertions.
            if (rem >= 2) {
                const std::size_t pn = static_cast<std::size_t>((vh[0] << 8) | vh[1]);
                std::size_t off = 2 + pn;
                if (off + 4 <= rem) {
                    const std::uint8_t level = vh[off];
                    const std::uint8_t cflags = vh[off + 1];
                    const int keepalive = (vh[off + 2] << 8) | vh[off + 3];
                    off += 4;
                    std::string cid;
                    if (off + 2 <= rem) {
                        const std::size_t cl = static_cast<std::size_t>((vh[off] << 8) | vh[off + 1]);
                        off += 2;
                        if (off + cl <= rem) {
                            cid.assign(reinterpret_cast<const char*>(vh + off), cl);
                            off += cl;
                        }
                    }
                    if (cflags & 0x04) {  // will topic + message
                        if (off + 2 <= rem) {
                            const std::size_t wl = static_cast<std::size_t>((vh[off] << 8) | vh[off + 1]);
                            off += 2 + wl;
                        }
                        if (off + 2 <= rem) {
                            const std::size_t wm = static_cast<std::size_t>((vh[off] << 8) | vh[off + 1]);
                            off += 2 + wm;
                        }
                    }
                    std::string user;
                    if ((cflags & 0x80) && off + 2 <= rem) {
                        const std::size_t ul = static_cast<std::size_t>((vh[off] << 8) | vh[off + 1]);
                        off += 2;
                        if (off + ul <= rem) {
                            user.assign(reinterpret_cast<const char*>(vh + off), ul);
                        }
                    }
                    std::lock_guard<std::mutex> lk(mu_);
                    client_id_ = std::move(cid);
                    username_ = std::move(user);
                    keepalive_ = keepalive;
                    clean_session_ = (cflags & 0x02) != 0;
                    will_ = (cflags & 0x04) != 0;
                    proto_level_ = level;
                }
            }
            if (!withhold_connack_.load(std::memory_order_acquire)) {
                send_connack(ssl);
            }
            return true;
        }
        case 8: {  // SUBSCRIBE
            std::uint16_t pid = 0;
            std::vector<std::string> topics;
            std::vector<int> qoses;
            parse_sub(vh, rem, pid, topics, qoses);
            {
                std::lock_guard<std::mutex> lk(mu_);
                for (const auto& t : topics) subs_.push_back(t);
                for (int q : qoses) sub_qos_.push_back(q);
            }
            send_suback(ssl, pid, topics.size());
            return true;
        }
        case 10: {  // UNSUBSCRIBE
            std::uint16_t pid = static_cast<std::uint16_t>(
                rem >= 2 ? ((vh[0] << 8) | vh[1]) : 0);
            std::size_t off = 2;
            while (off + 2 <= rem) {
                std::uint16_t tlen = static_cast<std::uint16_t>((vh[off] << 8) | vh[off + 1]);
                off += 2;
                if (off + tlen > rem) break;
                std::string topic(reinterpret_cast<const char*>(vh + off), tlen);
                off += tlen;
                std::lock_guard<std::mutex> lk(mu_);
                unsubs_.push_back(topic);
            }
            send_unsuback(ssl, pid);
            return true;
        }
        case 3: {  // PUBLISH
            const std::uint8_t qos = (flags >> 1) & 0x03;
            if (rem < 2) return true;
            std::uint16_t tlen = static_cast<std::uint16_t>((vh[0] << 8) | vh[1]);
            std::size_t off = 2;
            if (off + tlen > rem) return true;
            std::string topic(reinterpret_cast<const char*>(vh + off), tlen);
            off += tlen;
            std::uint16_t pid = 0;
            if (qos > 0) {
                if (off + 2 > rem) return true;
                pid = static_cast<std::uint16_t>((vh[off] << 8) | vh[off + 1]);
                off += 2;
            }
            std::string payload;
            if (off <= rem) payload.assign(reinterpret_cast<const char*>(vh + off), rem - off);
            const bool retain = (flags & 0x01) != 0;
            {
                std::lock_guard<std::mutex> lk(mu_);
                pubs_.push_back(Pub{topic, payload, static_cast<int>(qos), retain});
            }
            if (qos == 1) {
                std::vector<std::uint8_t> ack{0x40, 0x02,
                    static_cast<std::uint8_t>(pid >> 8),
                    static_cast<std::uint8_t>(pid & 0xff)};
                send_packet(ssl, ack);
            }
            return true;
        }
        case 12: {
            send_packet(ssl, std::vector<std::uint8_t>{0xD0, 0x00});
            return true;
        }
        case 14:
            disconnect_count_.fetch_add(1);
            return false;
        default:
            return true;
        }
    }

    void serve(int fd)
    {
        SSL* ssl = SSL_new(ctx_);
        if (!ssl) { testnet::close_socket(fd); return; }
        SSL_set_fd(ssl, fd);
        if (SSL_accept(ssl) <= 0) {
            SSL_free(ssl);
            testnet::close_socket(fd);
            return;
        }
        {
            std::lock_guard<std::mutex> lk(conn_mu_);
            active_fds_.insert(fd);
        }
        std::string buf;
        bool alive = true;
        while (alive && !stop_.load(std::memory_order_acquire)) {
            if (drop_.exchange(false, std::memory_order_acq_rel)) break;

            std::vector<Out> outgoing;
            {
                std::lock_guard<std::mutex> lk(out_mu_);
                outgoing.swap(outbox_);
            }
            for (const auto& o : outgoing) send_pub(ssl, o);

            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(fd, &rfds);
            timeval tv{0, 50000};
            const bool readable = ::select(fd + 1, &rfds, nullptr, nullptr, &tv) > 0
                                  || SSL_pending(ssl) > 0;
            if (!readable) continue;

            char tmp[4096];
            const int n = SSL_read(ssl, tmp, sizeof tmp);
            if (n <= 0) {
                const int e = SSL_get_error(ssl, n);
                if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) continue;
                // Consume a pending drop request here too: shutdown() wakes
                // the read path, bypassing the top-of-loop check below, and a
                // stale flag would close the client's next reconnect attempt.
                drop_.exchange(false, std::memory_order_acq_rel);
                break;
            }
            buf.append(tmp, static_cast<std::size_t>(n));

            while (buf.size() >= 2) {
                std::size_t rem = 0;
                int rem_bytes = 0;
                if (!decode_remaining(buf, 1, rem, rem_bytes)) break;
                const std::size_t header_len = 1 + static_cast<std::size_t>(rem_bytes);
                const std::size_t total = header_len + rem;
                if (buf.size() < total) break;
                const std::uint8_t byte0 = static_cast<std::uint8_t>(buf[0]);
                const std::uint8_t* vh = reinterpret_cast<const std::uint8_t*>(buf.data())
                                         + header_len;
                if (!handle_packet(ssl, byte0, vh, rem)) {
                    alive = false;
                    break;
                }
                buf.erase(0, total);
            }
        }
        {
            std::lock_guard<std::mutex> lk(conn_mu_);
            active_fds_.erase(fd);
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
        testnet::close_socket(fd);
    }

    SSL_CTX* ctx_{nullptr};
    int fd_{-1};
    int port_{0};
    std::atomic<int> connack_rc_{0};
    std::atomic<int> suback_grant_{0};
    std::atomic<int> out_pid_{0};
    std::atomic<bool> withhold_connack_{false};
    std::thread th_;
    std::atomic<bool> stop_{false};
    std::atomic<bool> drop_{false};
    std::atomic<bool> got_connect_{false};
    std::atomic<bool> got_connack_{false};
    std::atomic<int>  connect_count_{0};
    std::atomic<int>  disconnect_count_{0};
    mutable std::mutex mu_;
    std::vector<Pub> pubs_;
    std::vector<std::string> subs_;
    std::vector<int> sub_qos_;
    std::vector<std::string> unsubs_;
    std::string client_id_;
    std::string username_;
    int keepalive_{0};
    bool clean_session_{false};
    bool will_{false};
    int proto_level_{0};
    std::mutex out_mu_;
    std::vector<Out> outbox_;
    std::mutex conn_mu_;
    std::set<int> active_fds_;
    std::mutex workers_mu_;
    std::vector<std::thread> workers_;
};

}  // namespace lanmock
