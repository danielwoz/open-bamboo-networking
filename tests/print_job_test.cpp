// Tests for src/print_job.cpp: pure helpers (filename/url/cfg/JSON/upload
// info/MD5/storage path probing) and the LAN/hybrid print pipelines against
// loopback FTPS, :6000 TLS upload and MQTT broker mocks.
//
// Built with -DOBN_TESTING, which enables the FTPS/tunnel/LAN port overrides
// and the anonymous storage-path wrappers. No printer or external endpoint is
// contacted; every port is an ephemeral loopback listener.

#include "obn/agent.hpp"
#include "obn/bambu_networking.hpp"
#include "obn/config.hpp"
#include "obn/ftps.hpp"
#include "obn/json_lite.hpp"
#include "obn/log.hpp"
#include "obn/print_job.hpp"
#include "obn/print_params_ftp_prefs.hpp"
#include "obn/signing.hpp"
#include "obn/tunnel_local.hpp"
#include "obn/tunnel_upload.hpp"

#include "lan_mocks.hpp"

#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, \
                         #cond);                                        \
            return 1;                                                   \
        }                                                               \
    } while (0)

namespace {

std::string g_cert_pem;
std::string g_key_pem;

// ---------------------------------------------------------------------------
// Temp dir, config and override helpers
// ---------------------------------------------------------------------------

struct TempDir {
    fs::path path;

    explicit TempDir(const std::string& tag)
    {
        static std::atomic<int> seq{0};
        const auto stamp = static_cast<unsigned long long>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        path = fs::temp_directory_path() /
               ("obn-print-job-" + tag + "-" + std::to_string(stamp) + "-" +
                std::to_string(seq.fetch_add(1)));
        fs::create_directories(path);
    }

    ~TempDir()
    {
        std::error_code ec;
        fs::remove_all(path, ec);
    }

    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    std::string str() const { return path.string(); }
};

static std::string write_config(const TempDir& dir, bool stock_parity,
                                bool force_ftps, bool skip_verify = true)
{
    // The mock TLS cert/key also serves as the slicer signing key so the
    // signed-publish path can run without any external certificate material.
    {
        std::ofstream out(dir.path / "mock.crt");
        out << g_cert_pem;
    }
    {
        std::ofstream out(dir.path / "mock.key");
        out << g_key_pem;
    }
    {
        std::ofstream out(dir.path / "slicer_key.pem");
        out << g_key_pem;
    }
    {
        std::ofstream out(dir.path / "obn.conf");
        out << "log_level = error\n"
            << "log_stderr = 0\n"
            << "lan_tls_skip_verify = " << (skip_verify ? 1 : 0) << "\n"
            << "stock_parity = " << (stock_parity ? 1 : 0) << "\n"
            << "force_ftps = " << (force_ftps ? 1 : 0) << "\n"
            << "mqtt_keep_connection = 0\n"
            << "block_cloud = 1\n";
    }
    const auto cfg = obn::config::load_or_create(dir.str());
    obn::log::apply_config(cfg);
    return dir.str();
}

// Writes valid synthetic slicer app cert + CRL so the stock-parity signed
// publish gate sees usable app-cert material.
static bool write_slicer_cert_crl(const TempDir& dir)
{
    {
        std::ofstream out(dir.path / "slicer_cert.pem");
        out << g_cert_pem;
    }
    BIO* kb = BIO_new_mem_buf(g_key_pem.data(), -1);
    EVP_PKEY* pkey = kb ? PEM_read_bio_PrivateKey(kb, nullptr, nullptr, nullptr)
                        : nullptr;
    if (kb) BIO_free(kb);
    BIO* cb = BIO_new_mem_buf(g_cert_pem.data(), -1);
    X509* cert = cb ? PEM_read_bio_X509(cb, nullptr, nullptr, nullptr) : nullptr;
    if (cb) BIO_free(cb);
    if (!pkey || !cert) {
        if (pkey) EVP_PKEY_free(pkey);
        if (cert) X509_free(cert);
        return false;
    }
    X509_CRL* crl = X509_CRL_new();
    bool ok = false;
    if (crl) {
        const std::time_t now = std::time(nullptr);
        X509_CRL_set_version(crl, 2);
        X509_CRL_set_issuer_name(crl, X509_get_subject_name(cert));
        ASN1_TIME* last = ASN1_TIME_set(nullptr, now - 3600);
        ASN1_TIME* next = ASN1_TIME_set(nullptr, now + 86400);
        X509_CRL_set1_lastUpdate(crl, last);
        X509_CRL_set1_nextUpdate(crl, next);
        ASN1_TIME_free(last);
        ASN1_TIME_free(next);
        if (X509_CRL_sign(crl, pkey, EVP_sha256()) > 0) {
            FILE* of = std::fopen((dir.path / "slicer_crl.pem").string().c_str(),
                                  "wb");
            if (of) {
                ok = PEM_write_X509_CRL(of, crl) == 1;
                std::fclose(of);
            }
        }
    }
    if (crl) X509_CRL_free(crl);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return ok;
}

struct FtpPortOverride {
    explicit FtpPortOverride(int port = 0) { set(port); }
    void set(int port) { obn::print_job::test_set_ftp_port_override(port); }
    ~FtpPortOverride() { obn::print_job::test_set_ftp_port_override(0); }
};

struct TunnelPortOverride {
    explicit TunnelPortOverride(int port = 0) { set(port); }
    void set(int port) { obn::tunnel_upload::test_set_port_override(port); }
    ~TunnelPortOverride() { obn::tunnel_upload::test_set_port_override(0); }
};

struct LanPortOverride {
    explicit LanPortOverride(int port = 0) { set(port); }
    void set(int port) { obn::LanSession::test_set_port_override(port); }
    ~LanPortOverride() { obn::LanSession::test_set_port_override(0); }
};

static int closed_port()
{
    int port = 0;
    const int fd = lanmock::make_listener(port);
    if (fd >= 0) ::close(fd);
    return port;
}

static void write_file(const fs::path& path, const std::string& content)
{
    std::ofstream out(path, std::ios::binary);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
}

static std::string patterned(std::size_t n)
{
    std::string s(n, '\0');
    for (std::size_t i = 0; i < n; ++i)
        s[i] = static_cast<char>((i * 37) & 0xff);
    return s;
}

// ---------------------------------------------------------------------------
// Callback / event recording helpers
// ---------------------------------------------------------------------------

struct Updates {
    struct Ev {
        int         stage;
        int         code;
        std::string info;
    };
    std::vector<Ev> events;

    BBL::OnUpdateStatusFn fn()
    {
        return [this](int stage, int code, std::string info) {
            events.push_back(Ev{stage, code, std::move(info)});
        };
    }

    bool has(int stage, int code, const std::string& info) const
    {
        for (const auto& e : events)
            if (e.stage == stage && e.code == code && e.info == info) return true;
        return false;
    }

    int count_stage(int stage) const
    {
        int n = 0;
        for (const auto& e : events)
            if (e.stage == stage) ++n;
        return n;
    }

    std::vector<std::string> finished_infos() const
    {
        std::vector<std::string> out;
        for (const auto& e : events)
            if (e.stage == BBL::PrintingStageFinished) out.push_back(e.info);
        return out;
    }

    bool has_upload_pct100() const
    {
        for (const auto& e : events)
            if (e.stage == BBL::PrintingStageUpload && e.code == 100) return true;
        return false;
    }

    const Ev* last_error() const
    {
        const Ev* out = nullptr;
        for (const auto& e : events)
            if (e.stage == BBL::PrintingStageERROR) out = &e;
        return out;
    }
};

struct CancelState {
    bool cancel = false;

    BBL::WasCancelledFn fn()
    {
        return [this] { return cancel; };
    }
};

static void record_event(Updates& u, int stage, int code, std::string info)
{
    u.events.push_back(Updates::Ev{stage, code, std::move(info)});
}

static BBL::OnUpdateStatusFn updates_cancel_on_finished(Updates& u, CancelState& cs)
{
    return [&u, &cs](int stage, int code, std::string info) {
        record_event(u, stage, code, std::move(info));
        if (stage == BBL::PrintingStageFinished) cs.cancel = true;
    };
}

static BBL::OnUpdateStatusFn updates_cancel_on_upload_progress(Updates& u, CancelState& cs)
{
    return [&u, &cs](int stage, int code, std::string info) {
        record_event(u, stage, code, std::move(info));
        if (stage == BBL::PrintingStageUpload && code > 0) cs.cancel = true;
    };
}

static BBL::OnUpdateStatusFn updates_cancel_on_upload_done(Updates& u, CancelState& cs)
{
    return [&u, &cs](int stage, int code, std::string info) {
        record_event(u, stage, code, std::move(info));
        if (stage == BBL::PrintingStageUpload && code == 100) cs.cancel = true;
    };
}

static BBL::OnUpdateStatusFn updates_cancel_on_waiting(Updates& u, CancelState& cs)
{
    return [&u, &cs](int stage, int code, std::string info) {
        record_event(u, stage, code, std::move(info));
        if (stage == BBL::PrintingStageWaiting) cs.cancel = true;
    };
}

static BBL::OnUpdateStatusFn updates_delete_on_upload_done(Updates& u, fs::path file)
{
    return [&u, file = std::move(file)](int stage, int code, std::string info) {
        record_event(u, stage, code, std::move(info));
        if (stage == BBL::PrintingStageUpload && code == 100) {
            std::error_code ec;
            fs::remove(file, ec);
        }
    };
}

struct BaseParams {
    std::string dev_id    = "PRN0001";
    std::string dev_ip    = "127.0.0.1";
    std::string password  = "testcode";
    std::string filename;
    std::string project_name = "Job";
    int         plate_index  = 1;
    bool        use_ssl_for_ftp = true;
    bool        try_emmc_print  = false;
    std::string ftp_folder;
    std::string dst_file;
};

static BBL::PrintParams make_params(const BaseParams& b)
{
    BBL::PrintParams p{};
    p.dev_id           = b.dev_id;
    p.dev_ip           = b.dev_ip;
    p.password         = b.password;
    p.username         = "bblp";
    p.filename         = b.filename;
    p.project_name     = b.project_name;
    p.plate_index      = b.plate_index;
    p.use_ssl_for_ftp  = b.use_ssl_for_ftp;
    p.use_ssl_for_mqtt = false;
    p.try_emmc_print   = b.try_emmc_print;
    p.ftp_folder       = b.ftp_folder;
    p.dst_file         = b.dst_file;
    p.connection_type  = "lan";
    return p;
}

// ---------------------------------------------------------------------------
// Mock broker helpers
// ---------------------------------------------------------------------------

static bool wait_lan_connected(const lanmock::MqttBrokerMock& mqtt,
                               const std::string& dev_id)
{
    const std::string topic = "device/" + dev_id + "/report";
    for (int i = 0; i < 200; ++i) {
        for (const auto& s : mqtt.subscriptions())
            if (s == topic) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return false;
}

static int connect_plain_lan(obn::Agent& a, const lanmock::MqttBrokerMock& mqtt,
                             const std::string& dev_id, const std::string& code)
{
    if (a.connect_printer(dev_id, "127.0.0.1", "bblp", code, /*use_ssl=*/false) !=
        BAMBU_NETWORK_SUCCESS)
        return 1;
    return wait_lan_connected(mqtt, dev_id) ? 0 : 1;
}

static bool wait_project_file(const lanmock::MqttBrokerMock& mqtt,
                              const std::string& dev_id,
                              std::string* payload_out,
                              int timeout_ms = 1000)
{
    const std::string topic = "device/" + dev_id + "/request";
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    for (;;) {
        for (const auto& pub : mqtt.pubs()) {
            if (pub.topic != topic) continue;
            auto v = obn::json::parse(pub.payload);
            if (!v) continue;
            if (v->find("print.command").as_string() != "project_file") continue;
            if (payload_out) *payload_out = pub.payload;
            return true;
        }
        if (std::chrono::steady_clock::now() >= deadline) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

static int project_file_pub_count(const lanmock::MqttBrokerMock& mqtt,
                                  const std::string& dev_id)
{
    const std::string topic = "device/" + dev_id + "/request";
    int n = 0;
    for (const auto& pub : mqtt.pubs()) {
        if (pub.topic != topic) continue;
        auto v = obn::json::parse(pub.payload);
        if (v && v->find("print.command").as_string() == "project_file") ++n;
    }
    return n;
}

static int expect_project_file(const std::string& payload,
                               const std::string& want_param,
                               const std::string& want_file,
                               const std::string& want_url,
                               const std::string& want_cfg,
                               const std::string& want_md5,
                               const std::string& want_subtask)
{
    auto root = obn::json::parse(payload);
    CHECK(root.has_value());
    CHECK(root->find("print.command").as_string() == "project_file");
    CHECK(root->find("print.param").as_string() == want_param);
    CHECK(root->find("print.file").as_string() == want_file);
    CHECK(root->find("print.url").as_string() == want_url);
    CHECK(root->find("print.cfg").as_string() == want_cfg);
    CHECK(root->find("print.md5").as_string() == want_md5);
    CHECK(root->find("print.subtask_name").as_string() == want_subtask);
    CHECK(root->find("print.project_id").as_string() == "0");
    CHECK(root->find("print.profile_id").as_string() == "0");
    CHECK(root->find("print.task_id").as_string() == "0");
    CHECK(root->find("print.subtask_id").as_string() == "0");
    return 0;
}

// ---------------------------------------------------------------------------
// Loopback :6000 TLS tunnel mock with cmdtype=5 upload replies
// ---------------------------------------------------------------------------

class UploadTunnelMock {
public:
    UploadTunnelMock(const std::string& cert_path, const std::string& key_path,
                     int chunk_size_kb = 1)
    {
        lanmock::ensure_ssl_init();
        ctx_ = SSL_CTX_new(TLS_server_method());
        if (ctx_) {
            SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
            SSL_CTX_set_num_tickets(ctx_, 0);
            SSL_CTX_set_options(ctx_, SSL_OP_NO_TICKET);
            SSL_CTX_use_certificate_file(ctx_, cert_path.c_str(), SSL_FILETYPE_PEM);
            SSL_CTX_use_PrivateKey_file(ctx_, key_path.c_str(), SSL_FILETYPE_PEM);
        }
        chunk_size_kb_.store(chunk_size_kb);
        fd_ = lanmock::make_listener(port_, 0);
        if (fd_ >= 0) {
            timeval tv{0, 200000};
            ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            th_ = std::thread([this] { loop(); });
        }
    }

    ~UploadTunnelMock()
    {
        stop_.store(true);
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
        if (th_.joinable()) th_.join();
        {
            std::lock_guard<std::mutex> lk(workers_mu_);
            for (auto& t : workers_) if (t.joinable()) t.join();
        }
        if (fd_ >= 0) ::close(fd_);
        if (ctx_) SSL_CTX_free(ctx_);
    }

    UploadTunnelMock(const UploadTunnelMock&) = delete;
    UploadTunnelMock& operator=(const UploadTunnelMock&) = delete;

    int port() const { return port_; }
    void set_chunk_size_kb(int kb) { chunk_size_kb_.store(kb); }
    void set_chunk_result(int result) { chunk_result_.store(result); }
    int upload_inits() const { return upload_inits_.load(); }
    int chunks_seen() const { return chunks_seen_.load(); }
    std::uint64_t chunk_bytes() const { return chunk_bytes_.load(); }
    long long init_total() const { return init_total_.load(); }

    std::string init_path() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return init_path_;
    }

    std::string init_storage() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return init_storage_;
    }

private:
    void loop()
    {
        while (!stop_.load()) {
            const int c = ::accept(fd_, nullptr, nullptr);
            if (c < 0) continue;
            std::lock_guard<std::mutex> lk(workers_mu_);
            workers_.emplace_back([this, c] { handle(c); });
        }
    }

    static bool retryable_ssl_error(int err)
    {
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return true;
        return err == SSL_ERROR_SYSCALL &&
               (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR);
    }

    bool ssl_accept_retry(SSL* ssl)
    {
        for (;;) {
            if (stop_.load()) return false;
            const int r = SSL_accept(ssl);
            if (r == 1) return true;
            if (!retryable_ssl_error(SSL_get_error(ssl, r))) return false;
        }
    }

    bool ssl_read_exact(SSL* ssl, std::uint8_t* out, std::size_t n)
    {
        std::size_t off = 0;
        while (off < n) {
            if (stop_.load()) return false;
            const int r = SSL_read(ssl, out + off, static_cast<int>(n - off));
            if (r > 0) {
                off += static_cast<std::size_t>(r);
                continue;
            }
            if (!retryable_ssl_error(SSL_get_error(ssl, r))) return false;
        }
        return true;
    }

    bool read_frame(SSL* ssl, std::uint32_t& magic, std::string& payload)
    {
        std::uint8_t hdr[16];
        if (!ssl_read_exact(ssl, hdr, sizeof(hdr))) return false;
        const std::uint32_t plen = static_cast<std::uint32_t>(hdr[0]) |
                                   (static_cast<std::uint32_t>(hdr[1]) << 8) |
                                   (static_cast<std::uint32_t>(hdr[2]) << 16) |
                                   (static_cast<std::uint32_t>(hdr[3]) << 24);
        magic = static_cast<std::uint32_t>(hdr[4]) |
                (static_cast<std::uint32_t>(hdr[5]) << 8) |
                (static_cast<std::uint32_t>(hdr[6]) << 16) |
                (static_cast<std::uint32_t>(hdr[7]) << 24);
        if (plen > (1u << 20)) return false;
        payload.assign(plen, '\0');
        if (plen && !ssl_read_exact(
                        ssl, reinterpret_cast<std::uint8_t*>(payload.data()), plen))
            return false;
        return true;
    }

    bool write_frame(SSL* ssl, std::uint32_t magic, const std::string& payload)
    {
        std::uint8_t hdr[16] = {0};
        const std::uint32_t plen = static_cast<std::uint32_t>(payload.size());
        hdr[0] = plen & 0xff;
        hdr[1] = (plen >> 8) & 0xff;
        hdr[2] = (plen >> 16) & 0xff;
        hdr[3] = (plen >> 24) & 0xff;
        hdr[4] = magic & 0xff;
        hdr[5] = (magic >> 8) & 0xff;
        hdr[6] = (magic >> 16) & 0xff;
        hdr[7] = (magic >> 24) & 0xff;
        std::size_t off = 0;
        while (off < sizeof(hdr)) {
            const int w = SSL_write(ssl, hdr + off,
                                    static_cast<int>(sizeof(hdr) - off));
            if (w <= 0) return false;
            off += static_cast<std::size_t>(w);
        }
        off = 0;
        while (off < payload.size()) {
            const int w = SSL_write(ssl, payload.data() + off,
                                    static_cast<int>(payload.size() - off));
            if (w <= 0) return false;
            off += static_cast<std::size_t>(w);
        }
        return true;
    }

    static std::string upload_reply(long long seq, int result, const std::string& reply)
    {
        return "{\"cmdtype\":5,\"mtype\":12289,\"sequence\":" +
               std::to_string(seq) + ",\"result\":" + std::to_string(result) +
               ",\"reply\":" + reply + "}";
    }

    void handle(int c)
    {
        timeval tv{0, 200000};
        ::setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

        SSL* ssl = SSL_new(ctx_);
        if (!ssl) { ::close(c); return; }
        SSL_set_fd(ssl, c);
        if (!ssl_accept_retry(ssl)) {
            SSL_free(ssl);
            ::close(c);
            return;
        }

        std::uint32_t magic = 0;
        std::string payload;
        if (!read_frame(ssl, magic, payload) ||
            magic != obn::tunnel_local::kMagicLoginClient) {
            SSL_shutdown(ssl); SSL_free(ssl); ::close(c);
            return;
        }
        write_frame(ssl, obn::tunnel_local::kMagicLoginServer,
                    std::string(4, '\0'));
        if (!read_frame(ssl, magic, payload) ||
            magic != obn::tunnel_local::kMagicCtrlClient) {
            SSL_shutdown(ssl); SSL_free(ssl); ::close(c);
            return;
        }
        write_frame(ssl, obn::tunnel_local::kMagicCtrlServer,
                    R"({"mtype":12291,"sequence":0,"result":0,"reply":{}})");

        for (;;) {
            if (!read_frame(ssl, magic, payload)) break;
            if (magic != obn::tunnel_local::kMagicCtrlClient) continue;

            std::string req_json;
            std::vector<std::uint8_t> bin;
            if (!obn::tunnel_local::split_json_prefix(
                    reinterpret_cast<const std::uint8_t*>(payload.data()),
                    payload.size(), &req_json, &bin)) {
                req_json = payload;
            }
            auto root = obn::json::parse(req_json);
            if (!root) continue;
            if (root->find("cmdtype").as_int(-1) != 5) continue;
            const long long seq = root->find("sequence").as_int(0);
            if (!root->find("frag_id").is_number()) {
                upload_inits_.fetch_add(1);
                init_total_.store(root->find("req.total").as_int(0));
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    init_path_    = root->find("req.path").as_string();
                    init_storage_ = root->find("req.storage").as_string();
                }
                const std::string reply = "{\"chunk_size\":" +
                    std::to_string(chunk_size_kb_.load()) + ",\"offset\":0}";
                write_frame(ssl, obn::tunnel_local::kMagicCtrlServer,
                            upload_reply(seq, 1, reply));
            } else {
                chunks_seen_.fetch_add(1);
                chunk_bytes_.fetch_add(bin.size());
                write_frame(ssl, obn::tunnel_local::kMagicCtrlServer,
                            upload_reply(seq, chunk_result_.load(), "{}"));
            }
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
        ::close(c);
    }

    SSL_CTX*            ctx_ = nullptr;
    int                 fd_ = -1;
    int                 port_ = 0;
    std::thread         th_;
    std::atomic<bool>   stop_{false};
    std::atomic<int>    chunk_size_kb_{1};
    std::atomic<int>    chunk_result_{0};
    std::atomic<int>    upload_inits_{0};
    std::atomic<int>    chunks_seen_{0};
    std::atomic<std::uint64_t> chunk_bytes_{0};
    std::atomic<long long> init_total_{0};
    mutable std::mutex  mu_;
    std::string         init_path_;
    std::string         init_storage_;
    std::mutex          workers_mu_;
    std::vector<std::thread> workers_;
};

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

static int test_pure_helpers()
{
    CHECK(obn::print_job::format_upload_info(0, 0) == "0.0K/0.0K");
    CHECK(obn::print_job::format_upload_info(0, 1153434) == "0.0K/1.1M");
    CHECK(obn::print_job::format_upload_info(104858, 1153434) == "0.1M/1.1M");
    CHECK(obn::print_job::format_upload_info(102399, 102400) == "100.0K/0.1M");
    CHECK(obn::print_job::format_upload_info(102400, 204800) == "0.1M/0.2M");

    TempDir dir("pure");
    const fs::path abc = dir.path / "abc.txt";
    const fs::path empty = dir.path / "empty.bin";
    const fs::path missing = dir.path / "missing.bin";
    const fs::path subdir = dir.path / "subdir";
    write_file(abc, "abc");
    write_file(empty, "");
    fs::create_directories(subdir);

    CHECK(obn::print_job::md5_file_hex_upper(abc.string()) ==
          "900150983CD24FB0D6963F7D28E17F72");
    CHECK(obn::print_job::md5_file_hex_upper(empty.string()) ==
          "D41D8CD98F00B204E9800998ECF8427E");
    CHECK(obn::print_job::md5_file_hex_upper(missing.string()).empty());
    // Reading a directory fails mid-stream and reports no digest.
    CHECK(obn::print_job::md5_file_hex_upper(subdir.string()).empty());

    // path_under prefix and boundary checks.
    CHECK(obn::print_job::test_path_under("/sdcard/x", "/sdcard"));
    CHECK(obn::print_job::test_path_under("/sdcard/sub/x", "/sdcard"));
    CHECK(!obn::print_job::test_path_under("/sdcard", "/sdcard"));
    CHECK(!obn::print_job::test_path_under("/sdcard/", "/sdcard"));
    CHECK(!obn::print_job::test_path_under("/sdcardx/y", "/sdcard"));
    CHECK(obn::print_job::test_path_under("/usb/x", "/usb"));
    CHECK(!obn::print_job::test_path_under("/sdcard/x", "/usb"));
    CHECK(!obn::print_job::test_path_under("/usbx/y", "/usb"));
    CHECK(!obn::print_job::test_path_under("", "/usb"));
    CHECK(!obn::print_job::test_path_under("/", "/usb"));

    // adjust_storage_path short-circuits before touching the FTPS client
    // when the path is not under /sdcard or /usb (or only equals it).
    obn::ftps::Client cli;
    CHECK(obn::print_job::test_adjust_storage_path(cli, "/cache/a.gcode.3mf") ==
          "/cache/a.gcode.3mf");
    CHECK(obn::print_job::test_adjust_storage_path(cli, "/sdcard") == "/sdcard");
    CHECK(obn::print_job::test_adjust_storage_path(cli, "/sdcard/") == "/sdcard/");
    CHECK(obn::print_job::test_adjust_storage_path(cli, "/sdcardx/y") ==
          "/sdcardx/y");

    // Remote filename normalization: directory strip, plate_0 -> plate_1,
    // case-insensitive suffix check and .3mf -> .gcode.3mf extension.
    CHECK(obn::print_job::to_print_basename("C:\\dir\\plate_0.3mf") ==
          "plate_1.gcode.3mf");
    CHECK(obn::print_job::to_print_basename("dir/FOO.GCODE.3MF") ==
          "FOO.GCODE.3MF");
    CHECK(obn::print_job::to_print_basename("") == "print.gcode.3mf");
    CHECK(obn::print_job::to_print_basename("/path/") == "print.gcode.3mf");
    CHECK(obn::print_job::to_print_basename("plate_0") == "plate_1.gcode.3mf");
    CHECK(obn::print_job::to_print_basename("plate_0.gcode.3mf") ==
          "plate_1.gcode.3mf");

    // project_file JSON field mapping for local FTPS, brtc emmc and sdcard.

    // project_file JSON field mapping for local FTPS, brtc emmc and sdcard.
    {
        BBL::PrintParams p{};
        p.project_name = "Job";
        p.plate_index  = 0;                 // clamped to plate_1
#if ABI_VERSION >= 0x020400
        p.extruder_cali_manual_mode = -1;   // sentinel omitted
#endif
        obn::print_job::ProjectFileOpts o;
        o.file_path = "/cache/Job.gcode.3mf";
        o.url       = "ftp://cache/Job.gcode.3mf";
        o.md5       = "DEADBEEF";
        o.cfg_base  = 20;
        const std::string json = obn::print_job::build_project_file_json(p, o);
        auto v = obn::json::parse(json);
        CHECK(v.has_value());
        CHECK(v->find("print.command").as_string() == "project_file");
        CHECK(v->find("print.param").as_string() == "Metadata/plate_1.gcode");
        CHECK(v->find("print.file").as_string() == "cache/Job.gcode.3mf");
        CHECK(v->find("print.url").as_string() == "ftp://cache/Job.gcode.3mf");
        CHECK(v->find("print.md5").as_string() == "DEADBEEF");
        CHECK(v->find("print.cfg").as_string() == "20");
        CHECK(v->find("print.bed_type").as_string() == "auto");
        CHECK(v->find("print.ams_mapping").is_array());
        CHECK(v->find("print.ams_mapping2").is_array());
        CHECK(v->find("print.extrude_cali_manual_mode").is_null());
        CHECK(v->find("print.slicer_uid").is_null());
        CHECK(!v->find("print.sequence_id").as_string().empty());
    }
    {
        BBL::PrintParams p{};
        p.project_name = "Job";
        p.plate_index  = 3;
        obn::print_job::ProjectFileOpts o;
        o.file_path = "Job.gcode.3mf";
        o.url       = "brtc://emmc/Job.gcode.3mf";
        o.md5       = "CAFEBABE";
        o.cfg_base  = 10;
        const std::string json = obn::print_job::build_project_file_json(p, o);
        auto v = obn::json::parse(json);
        CHECK(v.has_value());
        CHECK(v->find("print.param").as_string() == "Metadata/plate_3.gcode");
        CHECK(v->find("print.file").as_string() == "Job.gcode.3mf");
        CHECK(v->find("print.url").as_string() == "brtc://emmc/Job.gcode.3mf");
        CHECK(v->find("print.cfg").as_string() == "10");
        CHECK(v->find("print.md5").as_string() == "CAFEBABE");
    }
    {
        BBL::PrintParams p{};
        p.project_name = "Job";
        p.plate_index  = 2;
        obn::print_job::ProjectFileOpts o;
        o.file_path = "Job.gcode.3mf";
        o.url       = "file:///sdcard/JOB.gcode.3mf";
        o.md5       = "from_sd_card";
        const std::string json = obn::print_job::build_project_file_json(p, o);
        auto v = obn::json::parse(json);
        CHECK(v.has_value());
        CHECK(v->find("print.param").as_string() == "Metadata/plate_2.gcode");
        CHECK(v->find("print.url").as_string() == "file:///sdcard/JOB.gcode.3mf");
        CHECK(v->find("print.md5").as_string() == "from_sd_card");
        CHECK(v->find("print.cfg").as_string() == "0");
    }
    // Optional fields, JSON string escaping and ams_mapping normalization.
    {
        std::string special = "q\"b\\";
        special.push_back('\b');
        special.push_back('\f');
        special.push_back('\n');
        special.push_back('\r');
        special.push_back('\t');
        special.push_back('\x01');
        special += "end";

        BBL::PrintParams p{};
        p.project_name      = special;
        p.plate_index       = 1;
        p.task_bed_type     = "Cool Plate";
        p.ams_mapping       = "\r\t 0 , -1\t , 2 \n";
        p.ams_mapping2      = "[3,4]";
        p.nozzle_mapping    = "[5,6]";
        p.auto_bed_leveling = 2;
        p.auto_offset_cali  = 3;
        p.auto_flow_cali    = 1;
#if ABI_VERSION >= 0x020400
        p.extruder_cali_manual_mode = 2;
#endif
#if ABI_VERSION >= 0x020503
        p.task_timelapse_use_internal = true;
#endif
#if ABI_VERSION >= 0x020801
        p.slicer_uid = "SLICER-UID-1";
#endif
        p.task_ext_change_assist = true;

        obn::print_job::ProjectFileOpts o;
        o.file_path = "Job.gcode.3mf";
        o.url.clear();              // omitted from the payload
        o.md5       = "MD5VAL";
        o.cfg_base  = 10;
        const std::string json = obn::print_job::build_project_file_json(p, o);
        CHECK(json.find("\\u0001") != std::string::npos);
        CHECK(json.find("\\b") != std::string::npos);
        CHECK(json.find("\\f") != std::string::npos);
        CHECK(json.find("\\n") != std::string::npos);
        CHECK(json.find("\\r") != std::string::npos);
        CHECK(json.find("\\t") != std::string::npos);
        auto v = obn::json::parse(json);
        CHECK(v.has_value());
        CHECK(v->find("print.subtask_name").as_string() == special);
        CHECK(v->find("print.bed_type").as_string() == "Cool Plate");
        CHECK(v->find("print.url").is_null());
        CHECK(v->find("print.ams_mapping").is_array());
        const auto& ams = v->find("print.ams_mapping").as_array();
        CHECK(ams.size() == 3);
        if (ams.size() == 3) {
            CHECK(ams[0].as_int(-99) == 0);
            CHECK(ams[1].as_int(-99) == -1);
            CHECK(ams[2].as_int(-99) == 2);
        }
        const auto& ams2 = v->find("print.ams_mapping2").as_array();
        CHECK(ams2.size() == 2);
        if (ams2.size() == 2) {
            CHECK(ams2[0].as_int() == 3);
            CHECK(ams2[1].as_int() == 4);
        }
        const auto& nm = v->find("print.nozzle_mapping").as_array();
        CHECK(nm.size() == 2);
        if (nm.size() == 2) {
            CHECK(nm[0].as_int() == 5);
            CHECK(nm[1].as_int() == 6);
        }
        CHECK(v->find("print.auto_bed_leveling").as_int(-1) == 2);
        CHECK(v->find("print.nozzle_offset_cali").as_int(-1) == 3);
        CHECK(v->find("print.extrude_cali_flag").as_int(-1) == 1);
#if ABI_VERSION >= 0x020400
        CHECK(v->find("print.extrude_cali_manual_mode").as_int(-1) == 2);
#endif
#if ABI_VERSION >= 0x020801
        CHECK(v->find("print.slicer_uid").as_string() == "SLICER-UID-1");
#endif
#if ABI_VERSION >= 0x020503
        // cfg_base 10 + ext_change_assist (1) + internal timelapse (4).
        CHECK(v->find("print.cfg").as_string() == "15");
#else
        CHECK(v->find("print.cfg").as_string() == "11");
#endif
    }
    // ams_mapping already an array / empty tokens / whitespace only.
    {
        BBL::PrintParams p{};
        p.project_name = "Job";
        obn::print_job::ProjectFileOpts o;
        o.file_path = "Job.gcode.3mf";
        o.md5       = "M";
        o.url       = "ftp://Job.gcode.3mf";

        p.ams_mapping = "\t[1, 2]\r\n";
        auto v1 = obn::json::parse(obn::print_job::build_project_file_json(p, o));
        CHECK(v1.has_value());
        const auto& a1 = v1->find("print.ams_mapping").as_array();
        CHECK(a1.size() == 2);
        if (a1.size() == 2) {
            CHECK(a1[0].as_int() == 1);
            CHECK(a1[1].as_int() == 2);
        }

        p.ams_mapping = " \t\r\n";
        auto v2 = obn::json::parse(obn::print_job::build_project_file_json(p, o));
        CHECK(v2.has_value());
        CHECK(v2->find("print.ams_mapping").as_array().empty());

        p.ams_mapping = "0,,1,, ,2";
        auto v3 = obn::json::parse(obn::print_job::build_project_file_json(p, o));
        CHECK(v3.has_value());
        const auto& a3 = v3->find("print.ams_mapping").as_array();
        CHECK(a3.size() == 3);
        if (a3.size() == 3) {
            CHECK(a3[0].as_int() == 0);
            CHECK(a3[1].as_int() == 1);
            CHECK(a3[2].as_int() == 2);
        }

        // Each whitespace character at the string ends and inside tokens.
        p.ams_mapping = "\n0\n";
        auto v4 = obn::json::parse(obn::print_job::build_project_file_json(p, o));
        CHECK(v4.has_value());
        CHECK(v4->find("print.ams_mapping").as_array().size() == 1);
        if (v4->find("print.ams_mapping").as_array().size() == 1)
            CHECK(v4->find("print.ams_mapping").as_array()[0].as_int() == 0);

        p.ams_mapping = "\r0\r";
        auto v5 = obn::json::parse(obn::print_job::build_project_file_json(p, o));
        CHECK(v5.has_value());
        CHECK(v5->find("print.ams_mapping").as_array().size() == 1);

        p.ams_mapping = "0,\n1,\r2";
        auto v6 = obn::json::parse(obn::print_job::build_project_file_json(p, o));
        CHECK(v6.has_value());
        const auto& a6 = v6->find("print.ams_mapping").as_array();
        CHECK(a6.size() == 3);
        if (a6.size() == 3) {
            CHECK(a6[0].as_int() == 0);
            CHECK(a6[1].as_int() == 1);
            CHECK(a6[2].as_int() == 2);
        }

        p.ams_mapping = "0\r,1\n,2\t";
        auto v7 = obn::json::parse(obn::print_job::build_project_file_json(p, o));
        CHECK(v7.has_value());
        const auto& a7 = v7->find("print.ams_mapping").as_array();
        CHECK(a7.size() == 3);
        if (a7.size() == 3) {
            CHECK(a7[0].as_int() == 0);
            CHECK(a7[1].as_int() == 1);
            CHECK(a7[2].as_int() == 2);
        }

        p.ams_mapping = "0,\t1";
        auto v8 = obn::json::parse(obn::print_job::build_project_file_json(p, o));
        CHECK(v8.has_value());
        const auto& a8 = v8->find("print.ams_mapping").as_array();
        CHECK(a8.size() == 2);
        if (a8.size() == 2) {
            CHECK(a8[0].as_int() == 0);
            CHECK(a8[1].as_int() == 1);
        }
    }
    // Empty file_path, project_name fallback to task_name, and the
    // force_timelapse_external cfg override.
    {
        BBL::PrintParams p{};
        p.task_name  = "TaskName";
        p.plate_index = 1;
        obn::print_job::ProjectFileOpts o;
        o.file_path = "";
        o.url.clear();
        o.md5       = "M";
        o.cfg_base  = 0;
        auto v = obn::json::parse(obn::print_job::build_project_file_json(p, o));
        CHECK(v.has_value());
        CHECK(v->find("print.file").as_string().empty());
        CHECK(v->find("print.subtask_name").as_string() == "TaskName");
        CHECK(v->find("print.param").as_string() == "Metadata/plate_1.gcode");
    }
    {
        std::ofstream out(dir.path / "obn.conf");
        out << "log_level = error\n"
            << "log_stderr = 0\n"
            << "lan_tls_skip_verify = 1\n"
            << "force_timelapse_external = 1\n";
        out.close();
        const auto cfg = obn::config::load_or_create(dir.str());
        obn::log::apply_config(cfg);
        CHECK(cfg.force_timelapse_external == true);

        BBL::PrintParams p{};
        p.project_name = "Job";
        p.plate_index  = 1;
#if ABI_VERSION >= 0x020503
        p.task_timelapse_use_internal = true;
#endif
        obn::print_job::ProjectFileOpts o;
        o.file_path = "Job.gcode.3mf";
        o.url       = "ftp://Job.gcode.3mf";
        o.md5       = "M";
        o.cfg_base  = 10;
        auto v = obn::json::parse(obn::print_job::build_project_file_json(p, o));
        CHECK(v.has_value());
        CHECK(v->find("print.cfg").as_string() == "10");
    }
    return 0;
}

// ---------------------------------------------------------------------------
// emit_finished_countdown
// ---------------------------------------------------------------------------

static int test_emit_finished_countdown()
{
    Updates u;
    // Null update callback returns immediately.
    obn::print_job::emit_finished_countdown(nullptr, nullptr);

    // Cancelled before the first tick: no updates.
    {
        Updates uc;
        obn::print_job::emit_finished_countdown(uc.fn(), [] { return true; });
        CHECK(uc.events.empty());
    }
    // Cancel set by the first tick stops the countdown without sleeping.
    {
        Updates uc;
        CancelState cs;
        obn::print_job::emit_finished_countdown(
            updates_cancel_on_finished(uc, cs), cs.fn());
        CHECK(uc.finished_infos() == std::vector<std::string>{"3"});
    }
    // Full countdown: Finished "3", "2", "1" roughly one second apart.
    {
        Updates full;
        std::vector<std::chrono::steady_clock::time_point> times;
        obn::print_job::emit_finished_countdown(
            [&full, &times](int stage, int code, std::string info) {
                record_event(full, stage, code, info);
                times.push_back(std::chrono::steady_clock::now());
            },
            nullptr);
        CHECK(full.finished_infos() ==
              (std::vector<std::string>{"3", "2", "1"}));
        for (const auto& e : full.events) {
            CHECK(e.stage == BBL::PrintingStageFinished);
            CHECK(e.code == 0);
        }
        CHECK(times.size() == 3);
        if (times.size() == 3) {
            const auto d1 = times[1] - times[0];
            const auto d2 = times[2] - times[1];
            CHECK(d1 >= std::chrono::milliseconds(700));
            CHECK(d2 >= std::chrono::milliseconds(700));
        }
    }
    // Cancel arriving during a sleep interval stops before the next tick.
    {
        Updates uc;
        int cancel_calls = 0;
        obn::print_job::emit_finished_countdown(
            [&uc](int stage, int code, std::string info) {
                record_event(uc, stage, code, std::move(info));
            },
            [&cancel_calls] {
                ++cancel_calls;
                return cancel_calls >= 2;   // true on the first in-sleep check
            });
        CHECK(uc.finished_infos() == std::vector<std::string>{"3"});
    }
    // Cancel returning false on the first in-sleep check keeps the countdown
    // running until the next check.
    {
        Updates uc;
        int cancel_calls = 0;
        obn::print_job::emit_finished_countdown(
            [&uc](int stage, int code, std::string info) {
                record_event(uc, stage, code, std::move(info));
            },
            [&cancel_calls] {
                ++cancel_calls;
                return cancel_calls >= 3;
            });
        CHECK(uc.finished_infos() == std::vector<std::string>{"3"});
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Direct ftp_upload tests
// ---------------------------------------------------------------------------

static int test_ftp_upload_success_and_storage_paths()
{
    TempDir dir("ftp_ok");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    const std::string body = patterned(1500);
    write_file(file, body);
    const fs::path empty_file = dir.path / "empty.gcode.3mf";
    write_file(empty_file, "");

    lanmock::FtpsMock ftp((dir.path / "mock.crt").string(),
                          (dir.path / "mock.key").string());
    CHECK(ftp.port() > 0);
    FtpPortOverride port(ftp.port());

    BaseParams b;
    b.filename = file.string();
    BBL::PrintParams p = make_params(b);
    p.username.clear();   // exercises the default "bblp" login name

    // Normal FTPS STOR: upload ticks, size info, stored bytes/MD5 and path.
    {
        Updates u;
        std::uint64_t total = 0;
        std::string selected = "sentinel";
        const int rc = obn::print_job::ftp_upload(
            p, "/Job.gcode.3mf", "", u.fn(), nullptr, 77, total, &selected);
        CHECK(rc == 0);
        CHECK(total == 1500u);
        CHECK(selected == "/Job.gcode.3mf");
        CHECK(u.count_stage(BBL::PrintingStageUpload) >= 2);
        CHECK(u.has(BBL::PrintingStageUpload, 0, ""));
        CHECK(u.has(BBL::PrintingStageUpload, 100, "1.5K/1.5K"));
        CHECK(u.last_error() == nullptr);
        auto stors = ftp.stors();
        CHECK(!stors.empty());
        if (!stors.empty()) {
            CHECK(stors.back().path == "/Job.gcode.3mf");
            CHECK(stors.back().bytes == 1500u);
            CHECK(stors.back().md5_hex ==
                  "461525e5bd1b9a15ff2a576d01ef50ba");
        }
        auto users = ftp.usernames();
        CHECK(!users.empty());
        if (!users.empty()) CHECK(users.back() == "bblp");
        CHECK(ftp.cwds().empty());
    }

    // Non-empty username, no callbacks, no selected path pointer.
    {
        BBL::PrintParams p2 = p;
        p2.username = "printeruser";
        std::uint64_t total = 0;
        const int rc = obn::print_job::ftp_upload(
            p2, "/custom/Path.gcode.3mf", "", nullptr, nullptr, 88, total,
            nullptr);
        CHECK(rc == 0);
        CHECK(total == 1500u);
        auto users = ftp.usernames();
        CHECK(!users.empty());
        if (!users.empty()) CHECK(users.back() == "printeruser");
        auto stors = ftp.stors();
        CHECK(!stors.empty());
        if (!stors.empty()) CHECK(stors.back().path == "/custom/Path.gcode.3mf");
    }

    // Empty file exercises the total==0 progress branch.
    {
        BBL::PrintParams p0 = p;
        p0.filename = empty_file.string();
        Updates u;
        std::uint64_t total = 0;
        std::string selected;
        const int rc = obn::print_job::ftp_upload(
            p0, "/Empty.gcode.3mf", "", u.fn(), nullptr, 89, total, &selected);
        CHECK(rc == 0);
        CHECK(total == 0u);
        CHECK(u.has(BBL::PrintingStageUpload, 0, "0.0K/0.0K"));
        auto stors = ftp.stors();
        CHECK(!stors.empty());
        if (!stors.empty()) {
            CHECK(stors.back().path == "/Empty.gcode.3mf");
            CHECK(stors.back().bytes == 0u);
            CHECK(stors.back().md5_hex ==
                  "d41d8cd98f00b204e9800998ecf8427e");
        }
    }

    auto cwd_slice = [&ftp](std::size_t from) {
        auto all = ftp.cwds();
        return std::vector<std::string>(all.begin() + static_cast<long>(from),
                                        all.end());
    };
    auto stor_path = [&ftp]() {
        auto s = ftp.stors();
        return s.empty() ? std::string{"<none>"} : s.back().path;
    };

    auto upload_to = [&](const std::string& remote, std::string* selected) {
        std::uint64_t total = 0;
        return obn::print_job::ftp_upload(
            p, remote, "", nullptr, nullptr, 90, total, selected);
    };

    // Caller-supplied prefix works directly (no rewrite).
    {
        const std::size_t before = ftp.cwds().size();
        std::string selected;
        CHECK(upload_to("/sdcard/Job.gcode.3mf", &selected) == 0);
        CHECK(selected == "/sdcard/Job.gcode.3mf");
        CHECK(stor_path() == "/sdcard/Job.gcode.3mf");
        CHECK(cwd_slice(before) == std::vector<std::string>{"/sdcard"});
    }
    {
        const std::size_t before = ftp.cwds().size();
        std::string selected;
        CHECK(upload_to("/usb/Job.gcode.3mf", &selected) == 0);
        CHECK(selected == "/usb/Job.gcode.3mf");
        CHECK(stor_path() == "/usb/Job.gcode.3mf");
        CHECK(cwd_slice(before) == std::vector<std::string>{"/usb"});
    }

    // /sdcard fails -> rewrite to /usb.
    {
        ftp.clear_reply_overrides();
        ftp.set_reply_override_for("CWD", "/sdcard", 550, "No such directory");
        const std::size_t before = ftp.cwds().size();
        std::string selected;
        CHECK(upload_to("/sdcard/Job.gcode.3mf", &selected) == 0);
        CHECK(selected == "/usb/Job.gcode.3mf");
        CHECK(stor_path() == "/usb/Job.gcode.3mf");
        CHECK(cwd_slice(before) ==
              (std::vector<std::string>{"/sdcard", "/usb"}));
    }

    // /usb fails -> rewrite to /sdcard.
    {
        ftp.clear_reply_overrides();
        ftp.set_reply_override_for("CWD", "/usb", 550, "No such directory");
        const std::size_t before = ftp.cwds().size();
        std::string selected;
        CHECK(upload_to("/usb/Job.gcode.3mf", &selected) == 0);
        CHECK(selected == "/sdcard/Job.gcode.3mf");
        CHECK(stor_path() == "/sdcard/Job.gcode.3mf");
        CHECK(cwd_slice(before) ==
              (std::vector<std::string>{"/usb", "/sdcard"}));
    }

    // Both mounts fail -> rewrite to the FTPS root.
    {
        ftp.clear_reply_overrides();
        ftp.set_reply_override_for("CWD", "/sdcard", 550, "No such directory");
        ftp.set_reply_override_for("CWD", "/usb", 550, "No such directory");
        const std::size_t before = ftp.cwds().size();
        std::string selected;
        CHECK(upload_to("/sdcard/Job.gcode.3mf", &selected) == 0);
        CHECK(selected == "/Job.gcode.3mf");
        CHECK(stor_path() == "/Job.gcode.3mf");
        CHECK(cwd_slice(before) ==
              (std::vector<std::string>{"/sdcard", "/usb", "/"}));
    }

    // Every CWD fails -> caller-supplied path is kept and STOR still runs.
    {
        ftp.clear_reply_overrides();
        ftp.set_reply_override("CWD", 550, "No such directory");
        const std::size_t before = ftp.cwds().size();
        std::string selected;
        CHECK(upload_to("/usb/Job.gcode.3mf", &selected) == 0);
        CHECK(selected == "/usb/Job.gcode.3mf");
        CHECK(stor_path() == "/usb/Job.gcode.3mf");
        CHECK(cwd_slice(before) ==
              (std::vector<std::string>{"/usb", "/sdcard", "/"}));
        ftp.clear_reply_overrides();
    }

    // Paths that only partially match the prefixes do not probe.
    {
        const std::size_t before = ftp.cwds().size();
        std::string selected;
        CHECK(upload_to("/sdcardx/y", &selected) == 0);
        CHECK(selected == "/sdcardx/y");
        CHECK(upload_to("/sdcard", &selected) == 0);
        CHECK(selected == "/sdcard");
        CHECK(upload_to("/sdcard/", &selected) == 0);
        CHECK(selected == "/sdcard/");
        CHECK(ftp.cwds().size() == before);
    }

    // selected_remote_path == nullptr is accepted on a probed upload.
    {
        const std::size_t before = ftp.cwds().size();
        CHECK(upload_to("/sdcard/Job.gcode.3mf", nullptr) == 0);
        CHECK(cwd_slice(before) == std::vector<std::string>{"/sdcard"});
    }
    return 0;
}

static int test_ftp_upload_errors_and_cancel()
{
    TempDir dir("ftp_err");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    const fs::path big = dir.path / "Big.gcode.3mf";
    const fs::path sparse = dir.path / "oversize.gcode.3mf";
    write_file(file, patterned(1500));
    write_file(big, patterned(150000));
    write_file(sparse, "");
    std::error_code ec;
    fs::resize_file(sparse, (1ull << 30) + 1, ec);
    CHECK(!ec);

    lanmock::FtpsMock ftp((dir.path / "mock.crt").string(),
                          (dir.path / "mock.key").string());
    FtpPortOverride port(ftp.port());

    BaseParams b;
    b.filename = file.string();
    BBL::PrintParams p = make_params(b);

    // Missing local file fails before any upload tick.
    {
        BBL::PrintParams pm = p;
        pm.filename = (dir.path / "missing.gcode.3mf").string();
        Updates u;
        std::uint64_t total = 1234;
        std::string selected = "keep";
        const int rc = obn::print_job::ftp_upload(
            pm, "/Job.gcode.3mf", "", u.fn(), nullptr, 91, total, &selected);
        CHECK(rc == BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
        CHECK(total == 1234u);
        CHECK(selected == "keep");
        CHECK(u.events.size() == 1);
        CHECK(u.has(BBL::PrintingStageERROR, BAMBU_NETWORK_ERR_FILE_NOT_EXIST,
                    "file not found"));
    }

    // Sparse file over 1 GB is rejected before connecting.
    {
        BBL::PrintParams pm = p;
        pm.filename = sparse.string();
        Updates u;
        std::uint64_t total = 0;
        std::string selected = "keep";
        const int rc = obn::print_job::ftp_upload(
            pm, "/Job.gcode.3mf", "", u.fn(), nullptr, 92, total, &selected);
        CHECK(rc == BAMBU_NETWORK_ERR_PRINT_LP_FILE_OVER_SIZE);
        CHECK(total == (1ull << 30) + 1);
        CHECK(selected == "keep");
        CHECK(u.events.size() == 1);
        CHECK(u.has(BBL::PrintingStageERROR,
                    BAMBU_NETWORK_ERR_PRINT_LP_FILE_OVER_SIZE,
                    "file over 1 GB"));
    }
    // Oversize without an update callback still returns the error code.
    {
        BBL::PrintParams pm = p;
        pm.filename = sparse.string();
        std::uint64_t total = 0;
        const int rc = obn::print_job::ftp_upload(
            pm, "/Job.gcode.3mf", "", nullptr, nullptr, 93, total, nullptr);
        CHECK(rc == BAMBU_NETWORK_ERR_PRINT_LP_FILE_OVER_SIZE);
        CHECK(total == (1ull << 30) + 1);
    }

    // FTPS connect failure on a closed loopback port.
    {
        port.set(closed_port());
        Updates u;
        std::uint64_t total = 0;
        std::string selected = "unchanged";
        const int rc = obn::print_job::ftp_upload(
            p, "/Job.gcode.3mf", "", u.fn(), nullptr, 42, total, &selected);
        CHECK(rc == 42);
        CHECK(total == 1500u);
        CHECK(selected == "unchanged");
        CHECK(u.has(BBL::PrintingStageUpload, 0, ""));
        CHECK(u.count_stage(BBL::PrintingStageERROR) == 1);
        const auto* e = u.last_error();
        CHECK(e && e->code == 42 && !e->info.empty());
        CHECK(ftp.stors().empty());
    }
    // Connect failure without callbacks still returns err_code_on_failure.
    {
        port.set(closed_port());
        std::uint64_t total = 0;
        const int rc = obn::print_job::ftp_upload(
            p, "/Job.gcode.3mf", "", nullptr, nullptr, 48, total, nullptr);
        CHECK(rc == 48);
        CHECK(total == 1500u);
    }

    // Plain FTP mode pointed at the TLS-only mock also fails at connect,
    // exercising the use_ssl_for_ftp == false port/use_tls branch.
    {
        port.set(ftp.port());
        BBL::PrintParams pm = p;
        pm.use_ssl_for_ftp = false;
        Updates u;
        std::uint64_t total = 0;
        std::string selected = "unchanged";
        const int rc = obn::print_job::ftp_upload(
            pm, "/Job.gcode.3mf", "", u.fn(), nullptr, 43, total, &selected);
        CHECK(rc == 43);
        CHECK(selected == "unchanged");
        CHECK(u.has(BBL::PrintingStageUpload, 0, ""));
        const auto* e = u.last_error();
        CHECK(e && e->code == 43 && !e->info.empty());
    }

    port.set(ftp.port());
    const std::size_t stors_before = ftp.stors().size();

    // STOR command rejected by the printer.
    {
        ftp.set_reply_override("STOR", 550, "Permission denied");
        Updates u;
        std::uint64_t total = 0;
        std::string selected;
        const int rc = obn::print_job::ftp_upload(
            p, "/Job.gcode.3mf", "", u.fn(), nullptr, 44, total, &selected);
        CHECK(rc == 44);
        CHECK(selected == "/Job.gcode.3mf");
        const auto* e = u.last_error();
        CHECK(e && e->code == 44 && e->info.find("550") != std::string::npos);
        CHECK(ftp.stors().size() == stors_before);
        ftp.clear_reply_overrides();
    }

    // STOR transfer completes but the finish reply is not 226/250.
    {
        ftp.set_stor_finish(426, "Transfer aborted");
        Updates u;
        std::uint64_t total = 0;
        const int rc = obn::print_job::ftp_upload(
            p, "/Job.gcode.3mf", "", u.fn(), nullptr, 45, total, nullptr);
        CHECK(rc == 45);
        const auto* e = u.last_error();
        CHECK(e && e->code == 45 &&
              e->info.find("STOR finish code=426") != std::string::npos);
        ftp.set_stor_finish(226, "Transfer complete.");
    }

    // Cancellation during STOR progress stops the transfer.
    {
        BBL::PrintParams pm = p;
        pm.filename = big.string();
        Updates u;
        CancelState cs;
        std::uint64_t total = 0;
        std::string selected;
        const int rc = obn::print_job::ftp_upload(
            pm, "/Big.gcode.3mf", "", updates_cancel_on_upload_progress(u, cs),
            cs.fn(), 46, total, &selected);
        CHECK(rc == BAMBU_NETWORK_ERR_CANCELED);
        CHECK(total == 150000u);
        CHECK(selected == "/Big.gcode.3mf");
        CHECK(!u.has_upload_pct100());
        const auto* e = u.last_error();
        CHECK(e && e->code == BAMBU_NETWORK_ERR_CANCELED &&
              e->info == "upload cancelled");
        auto stors = ftp.stors();
        CHECK(stors.size() > stors_before);
        if (stors.size() > stors_before) {
            CHECK(stors.back().bytes > 0u);
            CHECK(stors.back().bytes < 150000u);
        }
    }

    // Error callbacks are optional: a failing STOR with null callbacks still
    // returns err_code_on_failure.
    {
        ftp.set_reply_override("STOR", 550, "Permission denied");
        std::uint64_t total = 0;
        const int rc = obn::print_job::ftp_upload(
            p, "/Job.gcode.3mf", "", nullptr, nullptr, 47, total, nullptr);
        CHECK(rc == 47);
        ftp.clear_reply_overrides();
    }
    return 0;
}

// ---------------------------------------------------------------------------
// run_local_print_job tests
// ---------------------------------------------------------------------------

static int test_local_print_publish_failure_stock_parity()
{
    TempDir dir("lp_pubfail");
    write_config(dir, /*stock_parity=*/false, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(1500));

    lanmock::FtpsMock ftp((dir.path / "mock.crt").string(),
                          (dir.path / "mock.key").string());
    lanmock::MqttBrokerMock mqtt;
    FtpPortOverride ftp_port(ftp.port());
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());

    const std::string dev = "LPFAIL1";
    CHECK(connect_plain_lan(a, mqtt, dev, "testcode") == 0);

    // Harvest an app-cert install refusal under stock_parity=0 so the agent
    // records a pending provisioning cooldown for this device.
    a.notify_local_message(
        dev,
        R"({"security":{"command":"app_cert_install","sequence_id":"1","result":"FAIL"}})");

    // Switching to stock_parity with usable app-cert material present makes
    // send_message_to_printer refuse the signed project_file client-side (no
    // installed app cert) before publish.
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    CHECK(write_slicer_cert_crl(dir));

    BaseParams b;
    b.dev_id   = dev;
    b.filename = file.string();
    BBL::PrintParams p = make_params(b);
    Updates u;
    const int rc = a.run_local_print_job(p, u.fn(), nullptr);
    CHECK(rc == BAMBU_NETWORK_ERR_PRINT_LP_PUBLISH_MSG_FAILED);
    CHECK(u.has(BBL::PrintingStageWaiting, 0, ""));
    const auto* e = u.last_error();
    CHECK(e && e->code == BAMBU_NETWORK_ERR_PRINT_LP_PUBLISH_MSG_FAILED &&
          e->info == "MQTT publish failed");
    CHECK(u.finished_infos().empty());
    auto stors = ftp.stors();
    CHECK(!stors.empty());
    if (!stors.empty()) {
        CHECK(stors.back().path == "/Job.gcode.3mf");
        CHECK(stors.back().bytes == 1500u);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    CHECK(project_file_pub_count(mqtt, dev) == 0);

    // The same refusal with no update callback keeps the error return and
    // still emits no publish.
    {
        const int rc2 = a.run_local_print_job(p, nullptr, nullptr);
        CHECK(rc2 == BAMBU_NETWORK_ERR_PRINT_LP_PUBLISH_MSG_FAILED);
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        CHECK(project_file_pub_count(mqtt, dev) == 0);
    }
    a.disconnect_printer();
    return 0;
}

// Fresh stock-parity LAN session with usable app cert/CRL material: a signed
// project_file must be refused client-side before any publish until the printer
// acknowledges app_cert_install, unless Developer Mode is on.
static int test_local_print_fresh_stock_parity_signed_refusal()
{
    TempDir dir("lp_fresh_signed_refusal");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    CHECK(write_slicer_cert_crl(dir));
    CHECK(obn::signing::slicer_app_cert_usable());
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(1500));

    lanmock::FtpsMock ftp((dir.path / "mock.crt").string(),
                          (dir.path / "mock.key").string());
    lanmock::MqttBrokerMock mqtt;
    FtpPortOverride ftp_port(ftp.port());
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());

    const std::string dev = "LPSIGN1";
    CHECK(connect_plain_lan(a, mqtt, dev, "testcode") == 0);

    BaseParams b;
    b.dev_id   = dev;
    b.filename = file.string();
    BBL::PrintParams p = make_params(b);
    Updates u;
    const int rc = a.run_local_print_job(p, u.fn(), nullptr);
    CHECK(rc == BAMBU_NETWORK_ERR_PRINT_LP_PUBLISH_MSG_FAILED);
    CHECK(u.has(BBL::PrintingStageWaiting, 0, ""));
    const auto* e = u.last_error();
    CHECK(e && e->code == BAMBU_NETWORK_ERR_PRINT_LP_PUBLISH_MSG_FAILED &&
          e->info == "MQTT publish failed");
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    CHECK(project_file_pub_count(mqtt, dev) == 0);

    // Developer Mode (print.fun bit 29 clear) bypasses the client-side refusal.
    a.notify_local_message(
        dev, R"({"print":{"command":"push_status","fun":"00000000"}})");
    const int rc_dev = a.run_local_print_job(p, nullptr, nullptr);
    CHECK(rc_dev == 0);
    CHECK(wait_project_file(mqtt, dev, nullptr) == true);

    a.disconnect_printer();
    return 0;
}

static int test_local_print_ftp_success_payload()
{
    TempDir dir("lp_ftp_ok");
    // force_ftps=1 overrides try_emmc_print=true; stock_parity=0 routes the
    // publish through Agent::send_message().
    write_config(dir, /*stock_parity=*/false, /*force_ftps=*/true);
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(1500));

    lanmock::FtpsMock ftp((dir.path / "mock.crt").string(),
                          (dir.path / "mock.key").string());
    lanmock::MqttBrokerMock mqtt;
    FtpPortOverride ftp_port(ftp.port());
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());
    const std::string dev = "LPFTP1";
    CHECK(connect_plain_lan(a, mqtt, dev, "testcode") == 0);

    BaseParams b;
    b.dev_id        = dev;
    b.filename      = file.string();
    b.ftp_folder    = "/cache/";
    b.try_emmc_print = true;
    BBL::PrintParams p = make_params(b);
    p.task_bed_leveling     = true;
    p.task_flow_cali        = true;
    p.task_vibration_cali   = false;
    p.task_layer_inspect    = true;
    p.task_record_timelapse = false;
    p.task_use_ams          = true;
    p.task_bed_type         = "";       // defaults to "auto"
    p.auto_bed_leveling     = 1;
    p.auto_flow_cali        = 1;
    p.auto_offset_cali      = 0;
#if ABI_VERSION >= 0x020400
    p.extruder_cali_manual_mode = -1;
#endif
#if ABI_VERSION >= 0x020801
    p.slicer_uid            = "";
#endif

    Updates u;
    CancelState cs;
    const int rc = a.run_local_print_job(
        p, updates_cancel_on_finished(u, cs), cs.fn());
    CHECK(rc == 0);
    CHECK(obn::print_params_get_use_ssl_for_ftp() == true);

    CHECK(u.has(BBL::PrintingStageUpload, 0, ""));
    CHECK(u.has(BBL::PrintingStageUpload, 100, "1.5K/1.5K"));
    CHECK(u.has(BBL::PrintingStageWaiting, 0, ""));
    CHECK(u.finished_infos() == std::vector<std::string>{"3"});
    CHECK(u.last_error() == nullptr);

    auto stors = ftp.stors();
    CHECK(!stors.empty());
    if (!stors.empty()) {
        CHECK(stors.back().path == "/cache/Job.gcode.3mf");
        CHECK(stors.back().bytes == 1500u);
        CHECK(stors.back().md5_hex == "461525e5bd1b9a15ff2a576d01ef50ba");
    }
    CHECK(ftp.cwds().empty());

    std::string payload;
    CHECK(wait_project_file(mqtt, dev, &payload));
    CHECK(expect_project_file(payload, "Metadata/plate_1.gcode",
                              "cache/Job.gcode.3mf",
                              "ftp://cache/Job.gcode.3mf", "20",
                              "461525E5BD1B9A15FF2A576D01EF50BA", "Job") == 0);
    auto root = obn::json::parse(payload);
    CHECK(root.has_value());
    CHECK(root->find("print.bed_type").as_string() == "auto");
    CHECK(root->find("print.bed_leveling").as_bool() == true);
    CHECK(root->find("print.flow_cali").as_bool() == true);
    CHECK(root->find("print.vibration_cali").as_bool() == false);
    CHECK(root->find("print.layer_inspect").as_bool() == true);
    CHECK(root->find("print.timelapse").as_bool() == false);
    CHECK(root->find("print.use_ams").as_bool() == true);
    CHECK(root->find("print.ams_mapping").is_array());
    CHECK(root->find("print.ams_mapping2").is_array());
    CHECK(root->find("print.auto_bed_leveling").as_int(-1) == 1);
    CHECK(root->find("print.nozzle_offset_cali").as_int(-1) == 0);
    CHECK(root->find("print.extrude_cali_flag").as_int(-1) == 1);
    CHECK(root->find("print.extrude_cali_manual_mode").is_null());
    CHECK(project_file_pub_count(mqtt, dev) == 1);
    a.disconnect_printer();
    return 0;
}

static int test_local_print_storage_rewrite()
{
    TempDir dir("lp_rewrite");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(1500));

    lanmock::FtpsMock ftp((dir.path / "mock.crt").string(),
                          (dir.path / "mock.key").string());
    ftp.set_reply_override_for("CWD", "/sdcard", 550, "No such directory");
    lanmock::MqttBrokerMock mqtt;
    FtpPortOverride ftp_port(ftp.port());
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());
    const std::string dev = "LPREW1";
    CHECK(connect_plain_lan(a, mqtt, dev, "testcode") == 0);

    BaseParams b;
    b.dev_id     = dev;
    b.filename   = file.string();
    b.ftp_folder  = "sdcard";
    BBL::PrintParams p = make_params(b);

    Updates u;
    CancelState cs;
    const int rc = a.run_local_print_job(
        p, updates_cancel_on_finished(u, cs), cs.fn());
    CHECK(rc == 0);
    CHECK(u.has(BBL::PrintingStageWaiting, 0, ""));
    CHECK(u.finished_infos() == std::vector<std::string>{"3"});

    auto stors = ftp.stors();
    CHECK(!stors.empty());
    if (!stors.empty()) {
        CHECK(stors.back().path == "/usb/Job.gcode.3mf");
        CHECK(stors.back().bytes == 1500u);
    }
    CHECK(ftp.cwds() ==
          (std::vector<std::string>{"/sdcard", "/usb"}));

    std::string payload;
    CHECK(wait_project_file(mqtt, dev, &payload));
    // The MQTT payload follows the rewritten path: file/url are slash-stripped.
    CHECK(expect_project_file(payload, "Metadata/plate_1.gcode",
                              "usb/Job.gcode.3mf",
                              "ftp://usb/Job.gcode.3mf", "20",
                              "461525E5BD1B9A15FF2A576D01EF50BA", "Job") == 0);
    a.disconnect_printer();
    return 0;
}

static int test_local_print_success_null_callbacks()
{
    TempDir dir("lp_nullcb");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(1500));

    lanmock::FtpsMock ftp((dir.path / "mock.crt").string(),
                          (dir.path / "mock.key").string());
    lanmock::MqttBrokerMock mqtt;
    FtpPortOverride ftp_port(ftp.port());
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());
    const std::string dev = "LPNULL1";
    CHECK(connect_plain_lan(a, mqtt, dev, "testcode") == 0);

    BaseParams b;
    b.dev_id   = dev;
    b.filename = file.string();
    BBL::PrintParams p = make_params(b);
    const int rc = a.run_local_print_job(p, nullptr, nullptr);
    CHECK(rc == 0);
    std::string payload;
    CHECK(wait_project_file(mqtt, dev, &payload));
    CHECK(expect_project_file(payload, "Metadata/plate_1.gcode",
                              "Job.gcode.3mf", "ftp://Job.gcode.3mf", "20",
                              "461525E5BD1B9A15FF2A576D01EF50BA", "Job") == 0);
    a.disconnect_printer();
    return 0;
}

static int test_local_print_ftp_connect_failure()
{
    TempDir dir("lp_ftp_fail");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(1500));

    lanmock::MqttBrokerMock mqtt;
    FtpPortOverride ftp_port(closed_port());
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());
    const std::string dev = "LPFTPF1";
    CHECK(connect_plain_lan(a, mqtt, dev, "testcode") == 0);

    BaseParams b;
    b.dev_id   = dev;
    b.filename = file.string();
    BBL::PrintParams p = make_params(b);
    Updates u;
    const int rc = a.run_local_print_job(p, u.fn(), nullptr);
    CHECK(rc == BAMBU_NETWORK_ERR_PRINT_LP_UPLOAD_FTP_FAILED);
    CHECK(u.has(BBL::PrintingStageUpload, 0, ""));
    CHECK(u.count_stage(BBL::PrintingStageWaiting) == 0);
    const auto* e = u.last_error();
    CHECK(e && e->code == BAMBU_NETWORK_ERR_PRINT_LP_UPLOAD_FTP_FAILED &&
          !e->info.empty());
    CHECK(u.finished_infos().empty());
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    CHECK(project_file_pub_count(mqtt, dev) == 0);
    a.disconnect_printer();
    return 0;
}

static int test_local_print_post_upload_cancel()
{
    TempDir dir("lp_postcancel");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(1500));

    lanmock::FtpsMock ftp((dir.path / "mock.crt").string(),
                          (dir.path / "mock.key").string());
    lanmock::MqttBrokerMock mqtt;
    FtpPortOverride ftp_port(ftp.port());
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());
    const std::string dev = "LPOSTC1";
    CHECK(connect_plain_lan(a, mqtt, dev, "testcode") == 0);

    BaseParams b;
    b.dev_id   = dev;
    b.filename = file.string();
    BBL::PrintParams p = make_params(b);
    Updates u;
    CancelState cs;
    const int rc = a.run_local_print_job(
        p, updates_cancel_on_upload_done(u, cs), cs.fn());
    CHECK(rc == BAMBU_NETWORK_ERR_CANCELED);
    CHECK(u.count_stage(BBL::PrintingStageWaiting) == 0);
    CHECK(u.finished_infos().empty());
    const auto* e = u.last_error();
    CHECK(e && e->code == BAMBU_NETWORK_ERR_CANCELED &&
          e->info == "cancelled");
    auto stors = ftp.stors();
    CHECK(!stors.empty());
    if (!stors.empty()) CHECK(stors.back().bytes == 1500u);
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    CHECK(project_file_pub_count(mqtt, dev) == 0);

    // Same cancellation path without an update callback: the cancel callback
    // fires after the STOR chunk + final progress checks.
    {
        int cancel_calls = 0;
        auto cancel_cb = [&cancel_calls] {
            ++cancel_calls;
            return cancel_calls >= 4;
        };
        const std::size_t before = ftp.stors().size();
        const int rc2 = a.run_local_print_job(p, nullptr, cancel_cb);
        CHECK(rc2 == BAMBU_NETWORK_ERR_CANCELED);
        auto stors2 = ftp.stors();
        CHECK(stors2.size() > before);
        if (stors2.size() > before) CHECK(stors2.back().bytes == 1500u);
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        CHECK(project_file_pub_count(mqtt, dev) == 0);
    }
    a.disconnect_printer();
    return 0;
}

static int test_local_print_cancel_after_reconnect()
{
    TempDir dir("lp_reconnect_cancel");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(1500));

    lanmock::FtpsMock ftp((dir.path / "mock.crt").string(),
                          (dir.path / "mock.key").string());
    lanmock::MqttBrokerMock mqtt;
    FtpPortOverride ftp_port(ftp.port());
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());
    const std::string dev = "LPREWC1";
    CHECK(connect_plain_lan(a, mqtt, dev, "testcode") == 0);

    BaseParams b;
    b.dev_id   = dev;
    b.filename = file.string();
    BBL::PrintParams p = make_params(b);
    Updates u;
    CancelState cs;
    const int rc = a.run_local_print_job(
        p, updates_cancel_on_waiting(u, cs), cs.fn());
    CHECK(rc == BAMBU_NETWORK_ERR_CANCELED);
    CHECK(u.has(BBL::PrintingStageWaiting, 0, ""));
    CHECK(u.finished_infos().empty());
    const auto* e = u.last_error();
    CHECK(e && e->code == BAMBU_NETWORK_ERR_CANCELED &&
          e->info == "cancelled");
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    CHECK(project_file_pub_count(mqtt, dev) == 0);

    // Same post-reconnect cancellation without an update callback: the cancel
    // fires after the post-upload check (5th cancel query).
    {
        int cancel_calls = 0;
        auto cancel_cb = [&cancel_calls] {
            ++cancel_calls;
            return cancel_calls >= 5;
        };
        const int rc2 = a.run_local_print_job(p, nullptr, cancel_cb);
        CHECK(rc2 == BAMBU_NETWORK_ERR_CANCELED);
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        CHECK(project_file_pub_count(mqtt, dev) == 0);
    }
    a.disconnect_printer();
    return 0;
}

static int test_local_print_md5_failure_after_upload()
{
    TempDir dir("lp_md5fail");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(1500));

    lanmock::FtpsMock ftp((dir.path / "mock.crt").string(),
                          (dir.path / "mock.key").string());
    lanmock::MqttBrokerMock mqtt;
    FtpPortOverride ftp_port(ftp.port());
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());
    const std::string dev = "LPMD51";
    CHECK(connect_plain_lan(a, mqtt, dev, "testcode") == 0);

    BaseParams b;
    b.dev_id   = dev;
    b.filename = file.string();
    BBL::PrintParams p = make_params(b);
    Updates u;
    const int rc = a.run_local_print_job(p, updates_delete_on_upload_done(u, file),
                                         nullptr);
    CHECK(rc == BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
    CHECK(!fs::exists(file));
    CHECK(u.has(BBL::PrintingStageWaiting, 0, ""));
    CHECK(u.finished_infos().empty());
    const auto* e = u.last_error();
    CHECK(e && e->code == BAMBU_NETWORK_ERR_FILE_NOT_EXIST &&
          e->info == "md5 failed");
    auto stors = ftp.stors();
    CHECK(!stors.empty());
    if (!stors.empty()) CHECK(stors.back().bytes == 1500u);
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    CHECK(project_file_pub_count(mqtt, dev) == 0);

    // md5 failure without an update callback: the FTPS mock removes the local
    // file after draining STOR and before replying 226.
    {
        const fs::path file2 = dir.path / "Job2.gcode.3mf";
        write_file(file2, patterned(1500));
        ftp.set_after_stor_hook([file2] {
            std::error_code ec;
            fs::remove(file2, ec);
        });
        BBL::PrintParams p2 = make_params(b);
        p2.filename = file2.string();
        const int rc2 = a.run_local_print_job(p2, nullptr, nullptr);
        ftp.set_after_stor_hook(nullptr);
        CHECK(rc2 == BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
        CHECK(!fs::exists(file2));
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        CHECK(project_file_pub_count(mqtt, dev) == 0);
    }
    a.disconnect_printer();
    return 0;
}

static int test_local_print_ensure_lan_session_failure()
{
    TempDir dir("lp_lanfail");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(1500));

    lanmock::FtpsMock ftp((dir.path / "mock.crt").string(),
                          (dir.path / "mock.key").string());
    FtpPortOverride ftp_port(ftp.port());
    LanPortOverride lan_port(closed_port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());

    BaseParams b;
    b.dev_id   = "LPLANF1";
    b.filename = file.string();
    BBL::PrintParams p = make_params(b);
    Updates u;
    const int rc = a.run_local_print_job(p, u.fn(), nullptr);
    CHECK(rc == BAMBU_NETWORK_ERR_PRINT_LP_PUBLISH_MSG_FAILED);
    CHECK(u.has(BBL::PrintingStageWaiting, 0, ""));
    CHECK(u.finished_infos().empty());
    const auto* e = u.last_error();
    CHECK(e && e->code == BAMBU_NETWORK_ERR_PRINT_LP_PUBLISH_MSG_FAILED &&
          e->info == "MQTT reconnect failed after upload");

    // Empty dev_id makes ensure_lan_session fail immediately; null callbacks
    // skip the error update.
    {
        BaseParams b2 = b;
        b2.dev_id.clear();
        BBL::PrintParams p2 = make_params(b2);
        const int rc2 = a.run_local_print_job(p2, nullptr, nullptr);
        CHECK(rc2 == BAMBU_NETWORK_ERR_PRINT_LP_PUBLISH_MSG_FAILED);
    }
    a.disconnect_printer();
    return 0;
}

static int test_local_print_error_and_cancel_points()
{
    TempDir dir("lp_err");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(300));
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());

    BaseParams b;
    b.dev_id   = "LPERR1";
    b.filename = file.string();

    {
        BBL::PrintParams p = make_params(b);
        p.dev_ip.clear();
        Updates u;
        const int rc = a.run_local_print_job(p, u.fn(), nullptr);
        CHECK(rc == BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
        CHECK(u.events.size() == 1);
        CHECK(u.has(BBL::PrintingStageERROR,
                    BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED,
                    "no dev_ip/access_code"));
    }
    {
        BBL::PrintParams p = make_params(b);
        p.dev_ip = "127.0.0.1";
        p.password.clear();
        Updates u;
        const int rc = a.run_local_print_job(p, u.fn(), nullptr);
        CHECK(rc == BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
        CHECK(u.has(BBL::PrintingStageERROR,
                    BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED,
                    "no dev_ip/access_code"));
    }
    {
        BBL::PrintParams p = make_params(b);
        p.filename.clear();
        Updates u;
        const int rc = a.run_local_print_job(p, u.fn(), nullptr);
        CHECK(rc == BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
        CHECK(u.has(BBL::PrintingStageERROR, BAMBU_NETWORK_ERR_FILE_NOT_EXIST,
                    "empty filename"));
    }
    {
        BBL::PrintParams p = make_params(b);
        p.use_ssl_for_ftp = false;
        Updates u;
        const int rc = a.run_local_print_job(p, u.fn(), [] { return true; });
        CHECK(rc == BAMBU_NETWORK_ERR_CANCELED);
        CHECK(u.events.empty());
        CHECK(obn::print_params_get_use_ssl_for_ftp() == false);
    }
    // Missing file with no callbacks: exercises the null-callback cancel and
    // stat-error branches without contacting any FTPS server.
    {
        BBL::PrintParams p = make_params(b);
        p.filename = (dir.path / "missing.gcode.3mf").string();
        const int rc = a.run_local_print_job(p, nullptr, nullptr);
        CHECK(rc == BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
    }
    // Error updates without a callback cover the optional-callback branches.
    {
        BBL::PrintParams p = make_params(b);
        p.dev_ip.clear();
        CHECK(a.run_local_print_job(p, nullptr, nullptr) ==
              BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
    }
    {
        BBL::PrintParams p = make_params(b);
        p.filename.clear();
        CHECK(a.run_local_print_job(p, nullptr, nullptr) ==
              BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// run_local_print_job brtc (:6000) upload tests
// ---------------------------------------------------------------------------

static int test_local_print_brtc_success()
{
    TempDir dir("lp_brtc_ok");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(3000));

    UploadTunnelMock tunnel((dir.path / "mock.crt").string(),
                            (dir.path / "mock.key").string(), /*chunk_kb=*/1);
    CHECK(tunnel.port() > 0);
    lanmock::MqttBrokerMock mqtt;
    TunnelPortOverride tunnel_port(tunnel.port());
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());
    const std::string dev = "BRTC1";
    CHECK(connect_plain_lan(a, mqtt, dev, "testcode") == 0);

    BaseParams b;
    b.dev_id         = dev;
    b.filename       = file.string();
    b.try_emmc_print = true;
    BBL::PrintParams p = make_params(b);
    Updates u;
    CancelState cs;
    const int rc = a.run_local_print_job(
        p, updates_cancel_on_finished(u, cs), cs.fn());
    CHECK(rc == 0);
    CHECK(tunnel.upload_inits() == 1);
    CHECK(tunnel.init_path() == "Job.gcode.3mf");
    CHECK(tunnel.init_storage() == "emmc");
    CHECK(tunnel.init_total() == 3000);
    CHECK(tunnel.chunks_seen() == 3);
    CHECK(tunnel.chunk_bytes() == 3000u);
    CHECK(u.has(BBL::PrintingStageUpload, 0, ""));
    CHECK(u.has(BBL::PrintingStageUpload, 34, ""));
    CHECK(u.has(BBL::PrintingStageUpload, 68, ""));
    CHECK(u.has(BBL::PrintingStageUpload, 100, ""));
    CHECK(u.has(BBL::PrintingStageWaiting, 0, ""));
    CHECK(u.finished_infos() == std::vector<std::string>{"3"});
    CHECK(u.last_error() == nullptr);

    std::string payload;
    CHECK(wait_project_file(mqtt, dev, &payload));
    CHECK(expect_project_file(payload, "Metadata/plate_1.gcode",
                              "Job.gcode.3mf",
                              "brtc://emmc/Job.gcode.3mf", "10",
                              "642FCBA84A2D376224AC2489EAF4FC57", "Job") == 0);
    CHECK(project_file_pub_count(mqtt, dev) == 1);
    a.disconnect_printer();
    return 0;
}

static int test_local_print_brtc_failure_null_callbacks()
{
    TempDir dir("lp_brtc_fail");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(300));

    UploadTunnelMock tunnel((dir.path / "mock.crt").string(),
                            (dir.path / "mock.key").string(), /*chunk_kb=*/1);
    tunnel.set_chunk_result(3);   // final wire result reports failure
    lanmock::MqttBrokerMock mqtt;
    TunnelPortOverride tunnel_port(tunnel.port());
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());
    const std::string dev = "BRTCFAIL1";
    CHECK(connect_plain_lan(a, mqtt, dev, "testcode") == 0);

    BaseParams b;
    b.dev_id         = dev;
    b.filename       = file.string();
    b.try_emmc_print = true;
    BBL::PrintParams p = make_params(b);
    // Null update/cancel callbacks exercise the optional-callback branches.
    const int rc = a.run_local_print_job(p, nullptr, nullptr);
    CHECK(rc == BAMBU_NETWORK_ERR_PRINT_LP_UPLOAD_FTP_FAILED);
    CHECK(tunnel.upload_inits() == 1);
    CHECK(tunnel.chunks_seen() == 1);
    CHECK(tunnel.chunk_bytes() == 300u);
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    CHECK(project_file_pub_count(mqtt, dev) == 0);
    a.disconnect_printer();
    return 0;
}

static int test_local_print_brtc_cancel()
{
    TempDir dir("lp_brtc_cancel");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(3000));

    UploadTunnelMock tunnel((dir.path / "mock.crt").string(),
                            (dir.path / "mock.key").string(), /*chunk_kb=*/1);
    lanmock::MqttBrokerMock mqtt;
    TunnelPortOverride tunnel_port(tunnel.port());
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());
    const std::string dev = "BRTCC1";
    CHECK(connect_plain_lan(a, mqtt, dev, "testcode") == 0);

    BaseParams b;
    b.dev_id         = dev;
    b.filename       = file.string();
    b.try_emmc_print = true;
    BBL::PrintParams p = make_params(b);
    Updates u;
    CancelState cs;
    const int rc = a.run_local_print_job(
        p, updates_cancel_on_upload_progress(u, cs), cs.fn());
    CHECK(rc == BAMBU_NETWORK_ERR_CANCELED);
    CHECK(tunnel.upload_inits() == 1);
    // The cancel is raised from the first upload-progress callback. Whether any
    // chunk reaches the tunnel before the cancel tears the transfer down is
    // timing-dependent, so the cancellation is asserted only through its
    // observable outcome: a canceled result with no completion or publish.
    CHECK(!u.has(BBL::PrintingStageWaiting, 0, ""));
    CHECK(u.count_stage(BBL::PrintingStageERROR) == 0);
    CHECK(!u.has_upload_pct100());
    CHECK(u.finished_infos().empty());
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    CHECK(project_file_pub_count(mqtt, dev) == 0);
    a.disconnect_printer();
    return 0;
}

// ---------------------------------------------------------------------------
// run_sdcard_print_job tests
// ---------------------------------------------------------------------------

static int test_sdcard_print_success_payload()
{
    TempDir dir("sd_ok");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    lanmock::MqttBrokerMock mqtt;
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());
    const std::string dev = "SDDEV1";
    CHECK(connect_plain_lan(a, mqtt, dev, "testcode") == 0);

    BaseParams b;
    b.dev_id         = dev;
    b.dst_file       = "/sdcard/in/JOB.gcode.3mf";
    b.plate_index    = 2;
    b.use_ssl_for_ftp = false;
    BBL::PrintParams p = make_params(b);
    p.task_bed_leveling = true;
    p.task_use_ams      = true;
    p.task_bed_type     = "";

    Updates u;
    CancelState cs;
    const int rc = a.run_sdcard_print_job(
        p, updates_cancel_on_finished(u, cs), cs.fn());
    CHECK(rc == 0);
    CHECK(obn::print_params_get_use_ssl_for_ftp() == false);
    CHECK(u.has(BBL::PrintingStageSending, 0, ""));
    CHECK(u.finished_infos() == std::vector<std::string>{"3"});
    CHECK(u.last_error() == nullptr);

    std::string payload;
    CHECK(wait_project_file(mqtt, dev, &payload));
    CHECK(expect_project_file(payload, "Metadata/plate_2.gcode",
                              "Job.gcode.3mf",
                              "file:///sdcard/in/JOB.gcode.3mf", "0",
                              "from_sd_card", "Job") == 0);
    auto root = obn::json::parse(payload);
    CHECK(root.has_value());
    CHECK(root->find("print.bed_type").as_string() == "auto");
    CHECK(root->find("print.bed_leveling").as_bool() == true);
    CHECK(root->find("print.use_ams").as_bool() == true);
    CHECK(root->find("print.ams_mapping").is_array());
    CHECK(root->find("print.ams_mapping2").is_array());
    CHECK(project_file_pub_count(mqtt, dev) == 1);
    a.disconnect_printer();
    return 0;
}

static int test_sdcard_print_non_stock_parity()
{
    TempDir dir("sd_nonstock");
    write_config(dir, /*stock_parity=*/false, /*force_ftps=*/false);
    lanmock::MqttBrokerMock mqtt;
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());
    const std::string dev = "SDDEV2";
    CHECK(connect_plain_lan(a, mqtt, dev, "testcode") == 0);

    BaseParams b;
    b.dev_id          = dev;
    b.dst_file        = "/sdcard/JOB.gcode.3mf";
    b.project_name    = "NoStock";
    b.plate_index     = 1;
    BBL::PrintParams p = make_params(b);

    Updates u;
    CancelState cs;
    const int rc = a.run_sdcard_print_job(
        p, updates_cancel_on_finished(u, cs), cs.fn());
    CHECK(rc == 0);
    CHECK(u.has(BBL::PrintingStageSending, 0, ""));
    CHECK(u.finished_infos() == std::vector<std::string>{"3"});
    std::string payload;
    CHECK(wait_project_file(mqtt, dev, &payload));
    CHECK(expect_project_file(payload, "Metadata/plate_1.gcode",
                              "NoStock.gcode.3mf",
                              "file:///sdcard/JOB.gcode.3mf", "0",
                              "from_sd_card", "NoStock") == 0);
    CHECK(project_file_pub_count(mqtt, dev) == 1);

    // Null callbacks still publish and skip the countdown.
    CHECK(a.run_sdcard_print_job(p, nullptr, nullptr) == 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    CHECK(project_file_pub_count(mqtt, dev) == 2);
    a.disconnect_printer();
    return 0;
}

static int test_sdcard_print_publish_failure_stock_parity()
{
    TempDir dir("sd_pubfail");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    lanmock::MqttBrokerMock mqtt;
    LanPortOverride lan_port(mqtt.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());

    BaseParams b;
    b.dev_id    = "SDDEV3";
    b.dst_file  = "/sdcard/JOB.gcode.3mf";
    b.plate_index = 1;
    BBL::PrintParams p = make_params(b);

    Updates u;
    const int rc = a.run_sdcard_print_job(p, u.fn(), nullptr);
    CHECK(rc == BAMBU_NETWORK_ERR_PRINT_LP_PUBLISH_MSG_FAILED);
    CHECK(u.has(BBL::PrintingStageSending, 0, ""));
    CHECK(u.finished_infos().empty());
    const auto* e = u.last_error();
    CHECK(e && e->code == BAMBU_NETWORK_ERR_PRINT_LP_PUBLISH_MSG_FAILED &&
          e->info == "MQTT publish failed");
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    CHECK(project_file_pub_count(mqtt, "SDDEV3") == 0);

    // Same failure without callbacks.
    {
        const int rc2 = a.run_sdcard_print_job(p, nullptr, nullptr);
        CHECK(rc2 == BAMBU_NETWORK_ERR_PRINT_LP_PUBLISH_MSG_FAILED);
    }
    return 0;
}

static int test_sdcard_print_error_points()
{
    TempDir dir("sd_err");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());

    BaseParams b;
    b.dev_id          = "SDERR1";
    b.dst_file        = "/sdcard/JOB.gcode.3mf";
    b.use_ssl_for_ftp = false;
    BBL::PrintParams p = make_params(b);

    {
        BBL::PrintParams bad = p;
        bad.dev_id.clear();
        Updates u;
        const int rc = a.run_sdcard_print_job(bad, u.fn(), nullptr);
        CHECK(rc == BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
        CHECK(u.has(BBL::PrintingStageERROR,
                    BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED,
                    "no dev_id"));
        CHECK(obn::print_params_get_use_ssl_for_ftp() == false);
    }
    {
        BBL::PrintParams bad = p;
        bad.dst_file.clear();
        Updates u;
        const int rc = a.run_sdcard_print_job(bad, u.fn(), nullptr);
        CHECK(rc == BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
        CHECK(u.has(BBL::PrintingStageERROR, BAMBU_NETWORK_ERR_FILE_NOT_EXIST,
                    "no dst_file"));
    }
    {
        Updates u;
        const int rc = a.run_sdcard_print_job(p, u.fn(), [] { return true; });
        CHECK(rc == BAMBU_NETWORK_ERR_CANCELED);
        CHECK(u.events.empty());
    }
    // Null-callback error returns.
    {
        BBL::PrintParams bad = p;
        bad.dev_id.clear();
        CHECK(a.run_sdcard_print_job(bad, nullptr, nullptr) ==
              BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
    }
    {
        BBL::PrintParams bad = p;
        bad.dst_file.clear();
        CHECK(a.run_sdcard_print_job(bad, nullptr, nullptr) ==
              BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// run_send_gcode_to_sdcard tests
// ---------------------------------------------------------------------------

static int test_send_gcode_success()
{
    TempDir dir("sg_ok");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    write_file(file, patterned(1500));

    lanmock::FtpsMock ftp((dir.path / "mock.crt").string(),
                          (dir.path / "mock.key").string());
    FtpPortOverride ftp_port(ftp.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());

    BaseParams b;
    b.dev_id     = "SGDEV1";
    b.filename   = file.string();
    b.project_name = "Job";
    b.ftp_folder = "/cache";
    BBL::PrintParams p = make_params(b);
    Updates u;
    CancelState cs;
    const int rc = a.run_send_gcode_to_sdcard(
        p, updates_cancel_on_finished(u, cs), cs.fn());
    CHECK(rc == 0);
    CHECK(obn::print_params_get_use_ssl_for_ftp() == true);
    CHECK(u.has(BBL::PrintingStageUpload, 0, ""));
    CHECK(u.has(BBL::PrintingStageUpload, 100, "1.5K/1.5K"));
    CHECK(u.finished_infos() == std::vector<std::string>{"3"});
    CHECK(u.last_error() == nullptr);
    auto stors = ftp.stors();
    CHECK(!stors.empty());
    if (!stors.empty()) {
        CHECK(stors.back().path == "/cache/Job");
        CHECK(stors.back().bytes == 1500u);
        CHECK(stors.back().md5_hex == "461525e5bd1b9a15ff2a576d01ef50ba");
    }
    auto users = ftp.usernames();
    CHECK(!users.empty());
    if (!users.empty()) CHECK(users.back() == "bblp");

    // Folder without slashes takes the other normalization branches; null
    // callbacks skip all progress/countdown callbacks.
    {
        BBL::PrintParams p2 = make_params(b);
        p2.ftp_folder = "cache";
        const int rc2 = a.run_send_gcode_to_sdcard(p2, nullptr, nullptr);
        CHECK(rc2 == 0);
        auto stors2 = ftp.stors();
        CHECK(stors2.size() > stors.size());
        if (!stors2.empty()) {
            CHECK(stors2.back().path == "/cache/Job");
            CHECK(stors2.back().bytes == 1500u);
        }
    }
    // Trailing-slash folder takes the "already ends with /" branch; empty
    // folder keeps the root path.
    {
        BBL::PrintParams p3 = make_params(b);
        p3.ftp_folder = "/cache/";
        CHECK(a.run_send_gcode_to_sdcard(p3, nullptr, nullptr) == 0);
        auto stors3 = ftp.stors();
        CHECK(!stors3.empty());
        if (!stors3.empty()) CHECK(stors3.back().path == "/cache/Job");
    }
    {
        BBL::PrintParams p4 = make_params(b);
        p4.ftp_folder.clear();
        CHECK(a.run_send_gcode_to_sdcard(p4, nullptr, nullptr) == 0);
        auto stors4 = ftp.stors();
        CHECK(!stors4.empty());
        if (!stors4.empty()) CHECK(stors4.back().path == "/Job");
    }
    return 0;
}

static int test_send_gcode_errors_and_cancel()
{
    TempDir dir("sg_err");
    write_config(dir, /*stock_parity=*/true, /*force_ftps=*/false);
    const fs::path file = dir.path / "Job.gcode.3mf";
    const fs::path big = dir.path / "Big.gcode.3mf";
    write_file(file, patterned(1500));
    write_file(big, patterned(150000));

    lanmock::FtpsMock ftp((dir.path / "mock.crt").string(),
                          (dir.path / "mock.key").string());
    FtpPortOverride ftp_port(ftp.port());
    obn::Agent a(dir.str());
    a.set_config_dir(dir.str());

    BaseParams b;
    b.dev_id    = "SGERR1";
    b.filename  = file.string();
    b.project_name = "Job";
    BBL::PrintParams p = make_params(b);

    // Missing dev_ip / access code.
    {
        BBL::PrintParams bad = p;
        bad.dev_ip.clear();
        Updates u;
        const int rc = a.run_send_gcode_to_sdcard(bad, u.fn(), nullptr);
        CHECK(rc == BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
        CHECK(u.has(BBL::PrintingStageERROR,
                    BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED,
                    "no dev_ip/access_code"));
    }
    {
        BBL::PrintParams bad = p;
        bad.password.clear();
        Updates u;
        const int rc = a.run_send_gcode_to_sdcard(bad, u.fn(), nullptr);
        CHECK(rc == BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
        CHECK(u.has(BBL::PrintingStageERROR,
                    BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED,
                    "no dev_ip/access_code"));
    }
    // Empty project_name (task_name is deliberately not a fallback here).
    {
        BBL::PrintParams bad = p;
        bad.project_name.clear();
        bad.task_name = "TaskOnly";
        Updates u;
        const int rc = a.run_send_gcode_to_sdcard(bad, u.fn(), nullptr);
        CHECK(rc == BAMBU_NETWORK_ERR_PRINT_SG_UPLOAD_FTP_FAILED);
        CHECK(u.has(BBL::PrintingStageERROR,
                    BAMBU_NETWORK_ERR_PRINT_SG_UPLOAD_FTP_FAILED,
                    "empty project_name"));
    }
    // FTPS connect failure.
    {
        ftp_port.set(closed_port());
        Updates u;
        const int rc = a.run_send_gcode_to_sdcard(p, u.fn(), nullptr);
        CHECK(rc == BAMBU_NETWORK_ERR_PRINT_SG_UPLOAD_FTP_FAILED);
        CHECK(u.has(BBL::PrintingStageUpload, 0, ""));
        CHECK(u.count_stage(BBL::PrintingStageERROR) == 1);
        const auto* e = u.last_error();
        CHECK(e && e->code == BAMBU_NETWORK_ERR_PRINT_SG_UPLOAD_FTP_FAILED &&
              !e->info.empty());
        CHECK(u.finished_infos().empty());
    }
    // Null-callback error returns before any upload.
    {
        BBL::PrintParams bad = p;
        bad.dev_ip.clear();
        CHECK(a.run_send_gcode_to_sdcard(bad, nullptr, nullptr) ==
              BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
    }
    {
        BBL::PrintParams bad = p;
        bad.password.clear();
        CHECK(a.run_send_gcode_to_sdcard(bad, nullptr, nullptr) ==
              BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
    }
    {
        BBL::PrintParams bad = p;
        bad.project_name.clear();
        CHECK(a.run_send_gcode_to_sdcard(bad, nullptr, nullptr) ==
              BAMBU_NETWORK_ERR_PRINT_SG_UPLOAD_FTP_FAILED);
    }
    // Cancellation during the STOR progress stops the upload.
    {
        ftp_port.set(ftp.port());
        BBL::PrintParams pb = p;
        pb.filename = big.string();
        Updates u;
        CancelState cs;
        const int rc = a.run_send_gcode_to_sdcard(
            pb, updates_cancel_on_upload_progress(u, cs), cs.fn());
        CHECK(rc == BAMBU_NETWORK_ERR_CANCELED);
        CHECK(!u.has_upload_pct100());
        CHECK(u.finished_infos().empty());
        const auto* e = u.last_error();
        CHECK(e && e->code == BAMBU_NETWORK_ERR_CANCELED &&
              e->info == "upload cancelled");
    }
    return 0;
}

} // namespace

int main()
{
    std::signal(SIGPIPE, SIG_IGN);
    ::setenv("OBN_LOG_STDERR", "0", 1);
    ::unsetenv("OBN_LOG_FILE");
    ::unsetenv("OBN_SKIP_TLS_VERIFY");
    ::unsetenv("OBN_CONFIG_DIR");

    if (!lanmock::make_self_signed(g_cert_pem, g_key_pem)) {
        std::fprintf(stderr, "print_job_test: failed to generate mock cert/key\n");
        return 2;
    }

    struct Case {
        const char* name;
        int (*fn)();
    };
    const Case cases[] = {
        {"pure_helpers", test_pure_helpers},
        {"emit_finished_countdown", test_emit_finished_countdown},
        {"local_print_publish_failure_stock_parity",
         test_local_print_publish_failure_stock_parity},
        {"local_print_fresh_stock_parity_signed_refusal",
         test_local_print_fresh_stock_parity_signed_refusal},
        {"ftp_upload_success_and_storage_paths",
         test_ftp_upload_success_and_storage_paths},
        {"ftp_upload_errors_and_cancel", test_ftp_upload_errors_and_cancel},
        {"local_print_ftp_success_payload",
         test_local_print_ftp_success_payload},
        {"local_print_storage_rewrite", test_local_print_storage_rewrite},
        {"local_print_success_null_callbacks",
         test_local_print_success_null_callbacks},
        {"local_print_ftp_connect_failure",
         test_local_print_ftp_connect_failure},
        {"local_print_post_upload_cancel",
         test_local_print_post_upload_cancel},
        {"local_print_cancel_after_reconnect",
         test_local_print_cancel_after_reconnect},
        {"local_print_md5_failure_after_upload",
         test_local_print_md5_failure_after_upload},
        {"local_print_ensure_lan_session_failure",
         test_local_print_ensure_lan_session_failure},
        {"local_print_error_and_cancel_points",
         test_local_print_error_and_cancel_points},
        {"local_print_brtc_success", test_local_print_brtc_success},
        {"local_print_brtc_failure_null_callbacks",
         test_local_print_brtc_failure_null_callbacks},
        {"local_print_brtc_cancel", test_local_print_brtc_cancel},
        {"sdcard_print_success_payload", test_sdcard_print_success_payload},
        {"sdcard_print_non_stock_parity",
         test_sdcard_print_non_stock_parity},
        {"sdcard_print_publish_failure_stock_parity",
         test_sdcard_print_publish_failure_stock_parity},
        {"sdcard_print_error_points", test_sdcard_print_error_points},
        {"send_gcode_success", test_send_gcode_success},
        {"send_gcode_errors_and_cancel", test_send_gcode_errors_and_cancel},
    };

    int failures = 0;
    for (const auto& c : cases) {
        const int rc = c.fn();
        if (rc == 0) {
            std::fprintf(stderr, "ok %s\n", c.name);
        } else {
            std::fprintf(stderr, "FAILED %s\n", c.name);
            ++failures;
        }
    }
    if (failures) {
        std::fprintf(stderr, "print_job_test: %d case(s) failed\n", failures);
        return 1;
    }
    std::fprintf(stderr, "print_job_test: ok\n");
    return 0;
}
