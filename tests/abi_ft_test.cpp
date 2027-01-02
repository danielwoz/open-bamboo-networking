// Tests for the ft_* File Transfer ABI: URL parsing and stub behaviour,
// job create/param parsing/lifecycle, invalid-handle handling, non-LAN stubs,
// unreachable-LAN job error paths, and bounded connect/job timeout, error and
// success behaviour against a local mock :6000 TLS server.

#include "obn/config.hpp"
#include "obn/json_lite.hpp"
#include "obn/lan_tls.hpp"
#include "obn/log.hpp"
#include "obn/tunnel_local.hpp"
#include "obn/tunnel_upload.hpp"

#include "lan_mocks.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__          \
                      << " " << #cond << "\n";                          \
            return 1;                                                   \
        }                                                               \
    } while (0)

extern "C" {
struct FT_TunnelHandle;
struct FT_JobHandle;

struct ft_job_result {
    int         ec;
    int         resp_ec;
    const char* json;
    const void* bin;
    uint32_t    bin_size;
};
struct ft_job_msg {
    int         kind;
    const char* json;
};
typedef enum {
    FT_OK         =   0,
    FT_EINVAL     =  -1,
    FT_ESTATE     =  -2,
    FT_EIO        =  -3,
    FT_ETIMEOUT   =  -4,
    FT_ECANCELLED =  -5,
    FT_EXCEPTION  =  -6,
    FT_EUNKNOWN   = -128
} ft_err;

using ft_tunnel_connect_cb = void (*)(void*, int, int, const char*);
using ft_tunnel_status_cb  = void (*)(void*, int, int, int, const char*);
using ft_job_result_cb     = void (*)(void*, ft_job_result);
using ft_job_msg_cb        = void (*)(void*, ft_job_msg);

int ft_abi_version();
int ft_tunnel_create(const char* url, FT_TunnelHandle** out);
void ft_tunnel_retain(FT_TunnelHandle* h);
void ft_tunnel_release(FT_TunnelHandle* h);
ft_err ft_tunnel_set_status_cb(FT_TunnelHandle* h, ft_tunnel_status_cb cb, void* user);
ft_err ft_tunnel_start_connect(FT_TunnelHandle* h, ft_tunnel_connect_cb cb, void* user);
ft_err ft_tunnel_sync_connect(FT_TunnelHandle* h);
ft_err ft_tunnel_shutdown(FT_TunnelHandle* h);
ft_err ft_job_create(const char* params_json, FT_JobHandle** out);
void ft_job_retain(FT_JobHandle* h);
void ft_job_release(FT_JobHandle* h);
ft_err ft_job_set_result_cb(FT_JobHandle* h, ft_job_result_cb cb, void* user);
ft_err ft_job_set_msg_cb(FT_JobHandle* h, ft_job_msg_cb cb, void* user);
ft_err ft_tunnel_start_job(FT_TunnelHandle* th, FT_JobHandle* jh);
ft_err ft_job_get_result(FT_JobHandle* h, uint32_t timeout_ms, ft_job_result* out);
ft_err ft_job_cancel(FT_JobHandle* h);
ft_err ft_job_try_get_msg(FT_JobHandle* h, ft_job_msg* out);
ft_err ft_job_get_msg(FT_JobHandle* h, uint32_t timeout_ms, ft_job_msg* out);
void ft_job_result_destroy(ft_job_result* r);
void ft_job_msg_destroy(ft_job_msg* m);
void ft_free(void* p);
}

namespace {

fs::path make_dir()
{
    const auto stamp = static_cast<unsigned long long>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    fs::path dir = fs::temp_directory_path() / ("obn-abi-ft-test-" + std::to_string(stamp));
    fs::create_directories(dir);
    return dir;
}

void load_config(const fs::path& dir, bool force_ftps, bool disable_preview)
{
    std::ofstream out(dir / obn::config::kConfigFileName);
    out << "log_level = error\n"
        << "log_stderr = 0\n"
        << "lan_tls_skip_verify = 1\n"
        << "force_ftps = " << (force_ftps ? 1 : 0) << "\n"
        << "disable_camera_preview = " << (disable_preview ? 1 : 0) << "\n";
    out.close();
    const auto cfg = obn::config::load_or_create(dir.string());
    obn::log::apply_config(cfg);
}

struct ConnCbState {
    std::mutex mu;
    std::condition_variable cv;
    int ok = -1;
    int err = 0;
    int status_new = 0;
    int status_err = 0;
    int status_old = 0;
    int status_calls = 0;
    int first_status_old = 0;
    int first_status_new = 0;
    int first_status_err = 0;
    std::string status_msg;
    bool called = false;
    bool status_called = false;
};

void on_conn(void* user, int ok, int err, const char*)
{
    auto* st = static_cast<ConnCbState*>(user);
    std::lock_guard<std::mutex> lk(st->mu);
    st->ok = ok;
    st->err = err;
    st->called = true;
    st->cv.notify_all();
}

void on_status(void* user, int old_s, int new_s, int err, const char* msg)
{
    auto* st = static_cast<ConnCbState*>(user);
    std::lock_guard<std::mutex> lk(st->mu);
    ++st->status_calls;
    if (st->status_calls == 1) {
        st->first_status_old = old_s;
        st->first_status_new = new_s;
        st->first_status_err = err;
    }
    st->status_old  = old_s;
    st->status_new  = new_s;
    st->status_err  = err;
    st->status_msg  = msg ? msg : "";
    st->status_called = true;
    st->cv.notify_all();
}

struct JobCbState {
    std::mutex mu;
    std::condition_variable cv;
    bool got_result = false;
    ft_job_result last_result{};
    std::string last_json;
    std::vector<std::uint8_t> last_bin;
    int msg_count = 0;
};

void on_job_result(void* user, ft_job_result r)
{
    auto* st = static_cast<JobCbState*>(user);
    std::lock_guard<std::mutex> lk(st->mu);
    st->got_result = true;
    st->last_result = r;
    st->last_json = r.json ? r.json : "";
    st->last_bin.clear();
    if (r.bin && r.bin_size)
        st->last_bin.assign(reinterpret_cast<const std::uint8_t*>(r.bin),
                            reinterpret_cast<const std::uint8_t*>(r.bin) + r.bin_size);
    st->cv.notify_all();
}

void on_job_msg(void* user, ft_job_msg)
{
    auto* st = static_cast<JobCbState*>(user);
    std::lock_guard<std::mutex> lk(st->mu);
    ++st->msg_count;
    st->cv.notify_all();
}

bool wait_for_flag(std::mutex& mu, std::condition_variable& cv, bool& flag, int ms = 3000)
{
    std::unique_lock<std::mutex> lk(mu);
    return cv.wait_for(lk, std::chrono::milliseconds(ms), [&] { return flag; });
}

} // namespace

static int test_url_parsing_and_stub()
{
    const fs::path dir = make_dir();
    load_config(dir, false, false);

    CHECK(ft_abi_version() == 1);
    ft_free(nullptr);

    CHECK(ft_tunnel_create("https://example.invalid/", nullptr) == FT_EINVAL);

    FT_TunnelHandle* t = nullptr;
    CHECK(ft_tunnel_create("https://example.invalid/", &t) == FT_OK);
    CHECK(t != nullptr);
    CHECK(ft_tunnel_sync_connect(t) == FT_EIO);

    ConnCbState st;
    CHECK(ft_tunnel_set_status_cb(t, on_status, &st) == FT_OK);
    CHECK(ft_tunnel_start_connect(t, on_conn, &st) == FT_OK);
    CHECK(st.called);
    CHECK(st.ok == 1);
    CHECK(st.err == FT_EIO);
    CHECK(st.status_called);
    CHECK(st.status_new == -1);
    CHECK(st.status_err == FT_EIO);
    CHECK(ft_tunnel_shutdown(t) == FT_OK);
    ft_tunnel_release(t);

    // Null/invalid handle handling.
    ft_tunnel_retain(nullptr);
    ft_tunnel_release(nullptr);
    CHECK(ft_tunnel_set_status_cb(nullptr, on_status, &st) == FT_EINVAL);
    CHECK(ft_tunnel_start_connect(nullptr, on_conn, &st) == FT_EINVAL);
    CHECK(ft_tunnel_sync_connect(nullptr) == FT_EINVAL);
    CHECK(ft_tunnel_shutdown(nullptr) == FT_EINVAL);

    // Local URLs with varied query forms and percent-decoding.
    const char* urls[] = {
        "bambu:///local/",
        "bambu:///local/127.0.0.1",
        "bambu:///local/127.0.0.1?port=1&user=bblp&passwd=a%40b%zz&device=DEV"
        "&cli_id=id&cli_ver=02.09.02.65&net_ver=02.09.02.50",
        "bambu:///local/127.0.0.1.?port=notanumber&user=&device=.",
    };
    for (const char* url : urls) {
        FT_TunnelHandle* lt = nullptr;
        CHECK(ft_tunnel_create(url, &lt) == FT_OK);
        CHECK(lt != nullptr);
        ft_tunnel_release(lt);
    }

    // Local URL on a closed port exercises the LAN connect-failure branches.
    {
        FT_TunnelHandle* lt = nullptr;
        CHECK(ft_tunnel_create(
            "bambu:///local/127.0.0.1?port=1&user=bblp&passwd=pw&device=DEV"
            "&cli_id=00000000-0000-0000-0000-000000000000"
            "&cli_ver=02.09.02.65&net_ver=02.09.02.50", &lt) == FT_OK);
        CHECK(lt != nullptr);
        CHECK(ft_tunnel_sync_connect(lt) == FT_EIO);

        ConnCbState cst;
        CHECK(ft_tunnel_set_status_cb(lt, on_status, &cst) == FT_OK);
        CHECK(ft_tunnel_start_connect(lt, on_conn, &cst) == FT_OK);
        CHECK(cst.called);
        CHECK(cst.ok == 1);
        CHECK(cst.err == FT_EIO);
        CHECK(cst.status_called);
        CHECK(cst.status_calls == 2);
        CHECK(cst.first_status_new == 2 && cst.first_status_err == 0);
        CHECK(cst.status_old == 1 && cst.status_new == 1 && cst.status_err == 1);
        CHECK(ft_tunnel_shutdown(lt) == FT_OK);
        ft_tunnel_release(lt);
    }

    // force_ftps turns a local URL into the unsupported stub.
    load_config(dir, true, false);
    {
        FT_TunnelHandle* ft = nullptr;
        CHECK(ft_tunnel_create("bambu:///local/127.0.0.1?port=6000", &ft) == FT_OK);
        CHECK(ft_tunnel_sync_connect(ft) == FT_EIO);
        ConnCbState cst;
        CHECK(ft_tunnel_start_connect(ft, on_conn, &cst) == FT_OK);
        CHECK(cst.called && cst.ok == 1 && cst.err == FT_EIO);
        ft_tunnel_release(ft);
    }
    load_config(dir, false, false);
    return 0;
}

static int test_job_create_and_stub()
{
    const fs::path dir = make_dir();
    load_config(dir, false, false);

    CHECK(ft_job_create("{}", nullptr) == FT_EINVAL);
    ft_job_result_destroy(nullptr);
    ft_job_msg_destroy(nullptr);

    FT_TunnelHandle* stub = nullptr;
    CHECK(ft_tunnel_create("https://example.invalid/", &stub) == FT_OK);

    // Bad JSON and missing parameters still create a job (cmd_type 0).
    FT_JobHandle* j = nullptr;
    CHECK(ft_job_create("{not-json", &j) == FT_OK);
    CHECK(j != nullptr);
    CHECK(ft_job_set_result_cb(nullptr, on_job_result, nullptr) == FT_EINVAL);
    CHECK(ft_job_set_msg_cb(nullptr, on_job_msg, nullptr) == FT_EINVAL);
    CHECK(ft_job_cancel(nullptr) == FT_EINVAL);
    ft_job_msg msg;
    CHECK(ft_job_try_get_msg(nullptr, &msg) == FT_EINVAL);
    CHECK(ft_job_get_msg(nullptr, 0, &msg) == FT_EINVAL);

    // get_result timeout while the job has not been started.
    ft_job_result r{};
    CHECK(ft_job_get_result(j, 10, &r) == FT_OK);
    CHECK(r.ec == FT_ETIMEOUT);
    CHECK(ft_job_get_result(nullptr, 10, &r) == FT_EINVAL);
    CHECK(ft_job_get_result(j, 10, nullptr) == FT_EINVAL);

    // Stub tunnel start_job invokes result callback and marks job finished.
    JobCbState jst;
    CHECK(ft_job_set_result_cb(j, on_job_result, &jst) == FT_OK);
    CHECK(ft_job_set_msg_cb(j, on_job_msg, &jst) == FT_OK);
    CHECK(ft_tunnel_start_job(stub, j) == FT_OK);
    CHECK(jst.got_result);
    CHECK(jst.last_result.ec == FT_EIO);
    jst.last_result = ft_job_result{};
    CHECK(ft_job_get_result(j, 100, &r) == FT_OK);
    CHECK(r.ec == FT_EIO);
    ft_job_release(j);

    // A null-params job and non-started job cancel/release are safe.
    FT_JobHandle* j2 = nullptr;
    CHECK(ft_job_create(nullptr, &j2) == FT_OK);
    CHECK(ft_job_cancel(j2) == FT_OK);
    ft_job_retain(j2);
    ft_job_release(j2);
    ft_job_release(j2);

    ft_tunnel_release(stub);
    return 0;
}

static int test_lan_job_error_paths()
{
    const fs::path dir = make_dir();
    load_config(dir, false, false);

    FT_TunnelHandle* t = nullptr;
    CHECK(ft_tunnel_create(
        "bambu:///local/127.0.0.1?port=1&user=bblp&passwd=pw&device=DEV"
        "&cli_id=00000000-0000-0000-0000-000000000000"
        "&cli_ver=02.09.02.65&net_ver=02.09.02.50", &t) == FT_OK);
    CHECK(t != nullptr);

    auto run_job = [&](const char* json, JobCbState& st) -> ft_job_result {
        FT_JobHandle* j = nullptr;
        if (ft_job_create(json, &j) != FT_OK || !j) return ft_job_result{};
        if (ft_job_set_result_cb(j, on_job_result, &st) != FT_OK ||
            ft_job_set_msg_cb(j, on_job_msg, &st) != FT_OK) {
            ft_job_release(j);
            return ft_job_result{};
        }
        if (ft_tunnel_start_job(t, j) != FT_OK) {
            ft_job_release(j);
            return ft_job_result{};
        }
        wait_for_flag(st.mu, st.cv, st.got_result, 5000);
        ft_job_result out{};
        (void)ft_job_get_result(j, 100, &out);
        ft_job_release(j);
        return out;
    };

    {
        JobCbState st;
        const auto r = run_job("{\"cmd_type\":7}", st);
        CHECK(st.got_result);
        CHECK(r.ec == FT_EIO);
    }
    {
        JobCbState st;
        const auto r = run_job(
            "{\"cmd_type\":5,\"dest_storage\":\"emmc\",\"dest_name\":\"x.3mf\","
            "\"file_path\":\"/nonexistent\"}", st);
        CHECK(st.got_result);
        CHECK(r.ec == FT_EIO);
    }
    {
        JobCbState st;
        const auto r = run_job("{\"cmd_type\":99}", st);
        CHECK(st.got_result);
        CHECK(r.ec == FT_EIO);
    }
    {
        JobCbState st;
        const auto r = run_job(
            "{\"cmd_type\":4,\"path\":\"mem:/26\",\"is_mem_file\":true,"
            "\"target_path\":\"\"}", st);
        CHECK(st.got_result);
        CHECK(r.ec == FT_EIO);
    }

    // Preview blocking runs before any tunnel dial.
    load_config(dir, false, true);
    {
        JobCbState st;
        const auto r = run_job(
            "{\"cmd_type\":4,\"path\":\"mem:/26\",\"is_mem_file\":true,"
            "\"target_path\":\"\"}", st);
        CHECK(st.got_result);
        CHECK(r.ec == FT_EIO);
    }

    CHECK(ft_tunnel_shutdown(t) == FT_OK);
    ft_tunnel_release(t);
    return 0;
}

namespace {

long long ms_since(std::chrono::steady_clock::time_point t0)
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now() - t0).count();
}

std::string local_tunnel_url(int port)
{
    return "bambu:///local/127.0.0.1?port=" + std::to_string(port) +
           "&user=bblp&passwd=MOCKCODE&device=127.0.0.1"
           "&cli_id=00000000-0000-4000-8000-000000000000"
           "&cli_ver=02.09.02.65&net_ver=02.09.02.50";
}

struct MockCertFiles {
    fs::path cert;
    fs::path key;
    bool ok = false;
};

MockCertFiles write_mock_cert_files(const fs::path& dir)
{
    MockCertFiles out;
    std::string cert_pem, key_pem;
    if (!lanmock::make_self_signed(cert_pem, key_pem)) return out;
    out.cert = dir / "mock_tunnel_cert.pem";
    out.key  = dir / "mock_tunnel_key.pem";
    {
        std::ofstream f(out.cert);
        f << cert_pem;
        if (!f) return out;
    }
    {
        std::ofstream f(out.key);
        f << key_pem;
        if (!f) return out;
    }
    out.ok = true;
    return out;
}

// Local :6000 TLS mock with stall/failure/success modes. Ports are ephemeral
// loopback listeners so tests never touch a printer.
class TunnelMockServer {
public:
    enum class Mode {
        AcceptStallTls,   // accept TCP, never answer the TLS handshake
        StallHandshake,   // complete TLS, read login, never reply
        CloseAfterLogin,  // complete TLS, read login, close the socket
        RejectTls,        // accept TCP, send non-TLS bytes and close
        OkHandshake       // login ack + setup reply + answer cmdtype 7
    };

    static constexpr std::uint32_t kMagicLoginClient = 0x0101013Fu;
    static constexpr std::uint32_t kMagicLoginServer = 0x0001013Fu;
    static constexpr std::uint32_t kMagicCtrlClient  = 0x0102013Fu;
    static constexpr std::uint32_t kMagicCtrlServer  = 0x0002013Fu;

    TunnelMockServer(const fs::path& cert_path, const fs::path& key_path, Mode mode)
        : mode_(mode)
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
        fd_ = lanmock::make_listener(port_, 0);
        if (fd_ >= 0) {
            timeval tv{0, 200000};
            ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            th_ = std::thread([this] { loop(); });
        }
    }

    ~TunnelMockServer()
    {
        stop_.store(true);
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
        if (th_.joinable()) th_.join();
        {
            std::lock_guard<std::mutex> lk(workers_mu_);
            for (auto& t : workers_) {
                if (t.joinable()) t.join();
            }
        }
        if (fd_ >= 0) ::close(fd_);
        if (ctx_) SSL_CTX_free(ctx_);
    }

    TunnelMockServer(const TunnelMockServer&) = delete;
    TunnelMockServer& operator=(const TunnelMockServer&) = delete;

    int port() const { return port_; }
    int accepts() const { return accepts_.load(); }
    int tls_ready() const { return tls_ready_.load(); }
    int logins_seen() const { return logins_seen_.load(); }
    int ability_replies() const { return ability_replies_.load(); }

    using WireSendFn = std::function<void(const std::string&)>;
    using WireResponder = std::function<void(const std::string& req_json,
                                             const std::vector<std::uint8_t>& bin,
                                             SSL* ssl, const WireSendFn& send)>;
    void set_responder(WireResponder r)
    {
        std::lock_guard<std::mutex> lk(responder_mu_);
        responder_ = std::move(r);
    }

private:
    void loop()
    {
        while (!stop_.load()) {
            const int c = ::accept(fd_, nullptr, nullptr);
            if (c < 0) continue;
            accepts_.fetch_add(1);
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
        if (plen && !ssl_read_exact(ssl, reinterpret_cast<std::uint8_t*>(payload.data()), plen))
            return false;
        return true;
    }

    bool write_frame(SSL* ssl, std::uint32_t magic, const std::string& payload)
    {
        std::uint8_t hdr[16] = {0};
        const std::uint32_t plen = static_cast<std::uint32_t>(payload.size());
        hdr[0] = plen & 0xff;         hdr[1] = (plen >> 8) & 0xff;
        hdr[2] = (plen >> 16) & 0xff; hdr[3] = (plen >> 24) & 0xff;
        hdr[4] = magic & 0xff;        hdr[5] = (magic >> 8) & 0xff;
        hdr[6] = (magic >> 16) & 0xff; hdr[7] = (magic >> 24) & 0xff;
        if (SSL_write(ssl, hdr, sizeof(hdr)) != static_cast<int>(sizeof(hdr))) return false;
        std::size_t sent = 0;
        while (sent < payload.size()) {
            const int n = SSL_write(ssl, payload.data() + sent,
                                    static_cast<int>(payload.size() - sent));
            if (n <= 0) return false;
            sent += static_cast<std::size_t>(n);
        }
        return true;
    }

    void set_accept_timeouts(int c)
    {
        timeval tv{0, 200000};
        ::setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        timeval sv{1, 0};
        ::setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &sv, sizeof sv);
    }

    void handle(int c)
    {
        set_accept_timeouts(c);
        if (mode_ == Mode::RejectTls) {
            static const char kJunk[] = "HTTP/1.1 400 Bad Request\r\n\r\n";
            (void)::send(c, kJunk, sizeof(kJunk) - 1, 0);
            ::shutdown(c, SHUT_RDWR);
            ::close(c);
            return;
        }
        if (mode_ == Mode::AcceptStallTls) {
            while (!stop_.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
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
        tls_ready_.fetch_add(1);

        if (mode_ == Mode::StallHandshake) {
            std::uint32_t magic = 0;
            std::string payload;
            if (read_frame(ssl, magic, payload) && magic == kMagicLoginClient) {
                logins_seen_.fetch_add(1);
            }
            while (!stop_.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ::close(c);
            return;
        }

        if (mode_ == Mode::CloseAfterLogin) {
            std::uint32_t magic = 0;
            std::string payload;
            if (read_frame(ssl, magic, payload) && magic == kMagicLoginClient) {
                logins_seen_.fetch_add(1);
            }
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ::shutdown(c, SHUT_RDWR);
            ::close(c);
            return;
        }

        if (mode_ == Mode::OkHandshake) {
            std::uint32_t magic = 0;
            std::string payload;
            if (!read_frame(ssl, magic, payload) || magic != kMagicLoginClient) {
                SSL_free(ssl);
                ::close(c);
                return;
            }
            logins_seen_.fetch_add(1);
            write_frame(ssl, kMagicLoginServer, std::string(4, '\0'));
            if (!read_frame(ssl, magic, payload) || magic != kMagicCtrlClient) {
                SSL_shutdown(ssl);
                SSL_free(ssl);
                ::close(c);
                return;
            }
            write_frame(ssl, kMagicCtrlServer,
                        R"({"mtype":12291,"sequence":0,"result":0,"reply":{}})");
            for (;;) {
                if (!read_frame(ssl, magic, payload)) break;
                if (magic != kMagicCtrlClient) continue;
                WireResponder responder;
                {
                    std::lock_guard<std::mutex> lk(responder_mu_);
                    responder = responder_;
                }
                if (responder) {
                    std::string req_json;
                    std::vector<std::uint8_t> bin;
                    if (!obn::tunnel_local::split_json_prefix(
                            reinterpret_cast<const std::uint8_t*>(payload.data()),
                            payload.size(), &req_json, &bin)) {
                        req_json = payload;
                    }
                    WireSendFn send = [&](const std::string& body) {
                        write_frame(ssl, kMagicCtrlServer, body);
                    };
                    responder(req_json, bin, ssl, send);
                    continue;
                }
                if (payload.find("\"cmdtype\":7") != std::string::npos) {
                    write_frame(ssl, kMagicCtrlServer,
                        R"({"cmdtype":7,"mtype":12289,"sequence":1,"result":0,)"
                        R"("reply":{"storage":["emmc","udisk"]}})");
                    ability_replies_.fetch_add(1);
                }
            }
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ::close(c);
        }
    }

    Mode               mode_;
    std::mutex         responder_mu_;
    WireResponder      responder_;
    SSL_CTX*           ctx_ = nullptr;
    int                fd_ = -1;
    int                port_ = 0;
    std::thread        th_;
    std::atomic<bool>  stop_{false};
    std::atomic<int>   accepts_{0};
    std::atomic<int>   tls_ready_{0};
    std::atomic<int>   logins_seen_{0};
    std::atomic<int>   ability_replies_{0};
    std::mutex         workers_mu_;
    std::vector<std::thread> workers_;
};

} // namespace

static int test_ft_progress_and_null_json()
{
    const fs::path dir = make_dir();
    load_config(dir, false, false);
    const MockCertFiles certs = write_mock_cert_files(dir);
    CHECK(certs.ok);
    TunnelMockServer srv(certs.cert, certs.key, TunnelMockServer::Mode::OkHandshake);
    CHECK(srv.port() > 0);

    auto wire_root = [](int cmdtype, long long seq, int result,
                        obn::json::Value reply) {
        obn::json::Object root;
        root["cmdtype"]  = obn::json::Value(static_cast<double>(cmdtype));
        root["mtype"]    = obn::json::Value(12289.0);
        root["sequence"] = obn::json::Value(static_cast<double>(seq));
        root["result"]   = obn::json::Value(static_cast<double>(result));
        root["reply"]    = std::move(reply);
        return obn::json::Value(std::move(root)).dump();
    };
    srv.set_responder([wire_root](const std::string& req_json,
                         const std::vector<std::uint8_t>&,
                         SSL*, const TunnelMockServer::WireSendFn& send) {
        auto root = obn::json::parse(req_json);
        if (!root) return;
        const int cmd = static_cast<int>(root->find("cmdtype").as_int(-1));
        const long long seq = root->find("sequence").as_int(0);
        if (cmd == 5) {
            const bool chunk = root->find("frag_id").is_number();
            obn::json::Object rep;
            if (!chunk) {
                rep["chunk_size"] = obn::json::Value(64.0);
                rep["offset"] = obn::json::Value(0.0);
                send(wire_root(5, seq, 1, obn::json::Value(std::move(rep))));
            } else {
                send(wire_root(5, seq, 0, obn::json::Value(obn::json::Object{})));
            }
            return;
        }
        if (cmd == 4) {
            obn::json::Object rep;
            rep["total"] = obn::json::Value(100.0);
            rep["offset"] = obn::json::Value(0.0);
            rep["size"] = obn::json::Value(5.0);
            std::string wire = wire_root(4, seq, 0, obn::json::Value(std::move(rep)));
            wire += std::string("\n\n") + "HELLO";
            send(wire);
            return;
        }
        if (cmd == 7) {
            obn::json::Object rep;
            obn::json::Array st;
            st.emplace_back(obn::json::Value("emmc"));
            rep["storage"] = obn::json::Value(std::move(st));
            send(wire_root(7, seq, 0, obn::json::Value(std::move(rep))));
        }
    });

    FT_TunnelHandle* t = nullptr;
    CHECK(ft_tunnel_create(local_tunnel_url(srv.port()).c_str(), &t) == FT_OK);
    CHECK(t != nullptr);
    CHECK(ft_tunnel_sync_connect(t) == FT_OK);

    fs::path file = dir / "ft_upload.bin";
    {
        std::ofstream out(file, std::ios::binary);
        out << std::string(300, 'A');
    }
    const std::string upload_json =
        std::string("{\"cmd_type\":5,\"dest_storage\":\"emmc\","
                    "\"dest_name\":\"ft.gcode.3mf\",\"file_path\":") +
        obn::json::escape(file.string()) + "}";

    FT_JobHandle* j = nullptr;
    JobCbState st;
    CHECK(ft_job_create(upload_json.c_str(), &j) == FT_OK && j);
    CHECK(ft_job_set_result_cb(j, on_job_result, &st) == FT_OK);
    CHECK(ft_job_set_msg_cb(j, on_job_msg, &st) == FT_OK);
    CHECK(ft_tunnel_start_job(t, j) == FT_OK);
    CHECK(wait_for_flag(st.mu, st.cv, st.got_result, 5000));
    CHECK(st.last_result.ec == 0);
    CHECK(st.last_result.resp_ec == 0);
    CHECK(st.last_json == "null");
    CHECK(st.msg_count >= 1);
    ft_job_release(j);

    j = nullptr;
    JobCbState dl;
    CHECK(ft_job_create(
              R"({"cmd_type":4,"path":"mem:/26","is_mem_file":true,"target_path":""})",
              &j) == FT_OK && j);
    CHECK(ft_job_set_result_cb(j, on_job_result, &dl) == FT_OK);
    CHECK(ft_job_set_msg_cb(j, on_job_msg, &dl) == FT_OK);
    CHECK(ft_tunnel_start_job(t, j) == FT_OK);
    CHECK(wait_for_flag(dl.mu, dl.cv, dl.got_result, 5000));
    CHECK(dl.last_result.ec == 0);
    CHECK(dl.last_json == "null");
    CHECK(dl.msg_count == 0);
    CHECK(std::string(dl.last_bin.begin(), dl.last_bin.end()) == "HELLO");
    ft_job_release(j);

    CHECK(ft_tunnel_shutdown(t) == FT_OK);
    ft_tunnel_release(t);
    return 0;
}

static int test_connect_timeout_mapping()
{
    const fs::path dir = make_dir();
    load_config(dir, false, false);
    const MockCertFiles certs = write_mock_cert_files(dir);
    CHECK(certs.ok);

    const TunnelMockServer::Mode modes[] = {
        TunnelMockServer::Mode::AcceptStallTls,
        TunnelMockServer::Mode::StallHandshake,
    };
    for (const auto mode : modes) {
        TunnelMockServer srv(certs.cert, certs.key, mode);
        CHECK(srv.port() > 0);

        FT_TunnelHandle* t = nullptr;
        CHECK(ft_tunnel_create(local_tunnel_url(srv.port()).c_str(), &t) == FT_OK);
        CHECK(t != nullptr);
        ConnCbState st;
        CHECK(ft_tunnel_set_status_cb(t, on_status, &st) == FT_OK);

        const auto t0 = std::chrono::steady_clock::now();
        const ft_err rc = ft_tunnel_sync_connect(t);
        const long long elapsed = ms_since(t0);

        CHECK(rc == FT_ETIMEOUT);
        CHECK(elapsed >= 4500 && elapsed <= 8000);
        CHECK(st.status_calls == 2);
        CHECK(st.first_status_old == 2 && st.first_status_new == 2 &&
              st.first_status_err == 0);
        CHECK(st.status_old == 1 && st.status_new == 1 && st.status_err == 1);
        CHECK(st.status_msg == "Create Tunnel Failed: 2");
        if (mode == TunnelMockServer::Mode::StallHandshake) {
            CHECK(srv.tls_ready() >= 1);
            CHECK(srv.logins_seen() >= 1);
        }
        CHECK(ft_tunnel_shutdown(t) == FT_OK);
        ft_tunnel_release(t);
    }

    // start_connect maps the same deadline expiry to FT_ETIMEOUT in its cb.
    {
        TunnelMockServer srv(certs.cert, certs.key,
                             TunnelMockServer::Mode::AcceptStallTls);
        FT_TunnelHandle* t = nullptr;
        CHECK(ft_tunnel_create(local_tunnel_url(srv.port()).c_str(), &t) == FT_OK);
        CHECK(t != nullptr);
        ConnCbState st;
        CHECK(ft_tunnel_set_status_cb(t, on_status, &st) == FT_OK);
        const auto t0 = std::chrono::steady_clock::now();
        CHECK(ft_tunnel_start_connect(t, on_conn, &st) == FT_OK);
        const long long elapsed = ms_since(t0);
        CHECK(st.called);
        CHECK(st.ok == 1);
        CHECK(st.err == FT_ETIMEOUT);
        CHECK(elapsed >= 4500 && elapsed <= 8000);
        CHECK(st.status_calls == 2);
        CHECK(st.first_status_new == 2 && st.first_status_err == 0);
        CHECK(st.status_old == 1 && st.status_new == 1 && st.status_err == 1);
        CHECK(st.status_msg == "Create Tunnel Failed: 2");
        CHECK(ft_tunnel_shutdown(t) == FT_OK);
        ft_tunnel_release(t);
    }
    return 0;
}

static int test_connect_error_mapping()
{
    const fs::path dir = make_dir();
    load_config(dir, false, false);
    const MockCertFiles certs = write_mock_cert_files(dir);
    CHECK(certs.ok);

    const TunnelMockServer::Mode modes[] = {
        TunnelMockServer::Mode::CloseAfterLogin,
        TunnelMockServer::Mode::RejectTls,
    };
    for (const auto mode : modes) {
        TunnelMockServer srv(certs.cert, certs.key, mode);
        CHECK(srv.port() > 0);

        FT_TunnelHandle* t = nullptr;
        CHECK(ft_tunnel_create(local_tunnel_url(srv.port()).c_str(), &t) == FT_OK);
        CHECK(t != nullptr);
        ConnCbState st;
        CHECK(ft_tunnel_set_status_cb(t, on_status, &st) == FT_OK);

        const auto t0 = std::chrono::steady_clock::now();
        const ft_err rc = ft_tunnel_sync_connect(t);
        const long long elapsed = ms_since(t0);

        CHECK(rc == FT_EIO);
        CHECK(elapsed < 2500);
        CHECK(st.status_calls == 2);
        CHECK(st.first_status_old == 2 && st.first_status_new == 2 &&
              st.first_status_err == 0);
        CHECK(st.status_old == 1 && st.status_new == 1 && st.status_err == 1);
        CHECK(st.status_msg == "Create Tunnel Failed: 2");
        if (mode == TunnelMockServer::Mode::CloseAfterLogin) {
            CHECK(srv.logins_seen() >= 1);
        }
        CHECK(ft_tunnel_shutdown(t) == FT_OK);
        ft_tunnel_release(t);
    }

    // Connection refused: immediate non-timeout failure, not FT_ETIMEOUT.
    {
        FT_TunnelHandle* t = nullptr;
        CHECK(ft_tunnel_create(
            "bambu:///local/127.0.0.1?port=1&user=bblp&passwd=MOCKCODE"
            "&device=127.0.0.1", &t) == FT_OK);
        CHECK(t != nullptr);
        ConnCbState st;
        CHECK(ft_tunnel_set_status_cb(t, on_status, &st) == FT_OK);
        const auto t0 = std::chrono::steady_clock::now();
        const ft_err rc = ft_tunnel_sync_connect(t);
        CHECK(rc == FT_EIO);
        CHECK(ms_since(t0) < 1000);
        CHECK(st.status_calls == 2);
        CHECK(st.status_new == 1 && st.status_err == 1);
        CHECK(ft_tunnel_shutdown(t) == FT_OK);
        ft_tunnel_release(t);
    }
    return 0;
}

static int test_job_connect_timeout_and_error_mapping()
{
    const fs::path dir = make_dir();
    load_config(dir, false, false);
    const MockCertFiles certs = write_mock_cert_files(dir);
    CHECK(certs.ok);

    const char* job_json[3] = {
        "{\"cmd_type\":7}",
        "{\"cmd_type\":5,\"dest_storage\":\"emmc\",\"dest_name\":\"mock.gcode.3mf\","
        "\"file_path\":\"mock_payload.bin\"}",
        "{\"cmd_type\":4,\"path\":\"mem:/26\",\"is_mem_file\":true,"
        "\"target_path\":\"\"}",
    };

    auto run_batch = [&](TunnelMockServer::Mode mode, int want_ec,
                         long long min_ms, long long max_ms) -> int {
        TunnelMockServer srv(certs.cert, certs.key, mode);
        CHECK(srv.port() > 0);

        FT_TunnelHandle* tunnels[3] = {nullptr, nullptr, nullptr};
        FT_JobHandle*    jobs[3]    = {nullptr, nullptr, nullptr};
        JobCbState       states[3];
        const auto t0 = std::chrono::steady_clock::now();

        for (int i = 0; i < 3; ++i) {
            CHECK(ft_tunnel_create(local_tunnel_url(srv.port()).c_str(),
                                   &tunnels[i]) == FT_OK);
            CHECK(tunnels[i] != nullptr);
            CHECK(ft_job_create(job_json[i], &jobs[i]) == FT_OK);
            CHECK(jobs[i] != nullptr);
            CHECK(ft_job_set_result_cb(jobs[i], on_job_result, &states[i]) == FT_OK);
            CHECK(ft_job_set_msg_cb(jobs[i], on_job_msg, &states[i]) == FT_OK);
            CHECK(ft_tunnel_start_job(tunnels[i], jobs[i]) == FT_OK);
        }

        for (int i = 0; i < 3; ++i) {
            CHECK(wait_for_flag(states[i].mu, states[i].cv, states[i].got_result,
                                static_cast<int>(max_ms + 3000)));
            CHECK(states[i].last_result.ec == want_ec);
            CHECK(states[i].last_result.resp_ec == 0);
            ft_job_result r{};
            CHECK(ft_job_get_result(jobs[i], 100, &r) == FT_OK);
            CHECK(r.ec == want_ec);
            CHECK(r.resp_ec == 0);
            CHECK(r.json == nullptr);
            CHECK(r.bin == nullptr);
            CHECK(r.bin_size == 0);
        }

        const long long elapsed = ms_since(t0);
        CHECK(elapsed >= min_ms && elapsed <= max_ms);
        CHECK(srv.accepts() >= 3);
        if (mode == TunnelMockServer::Mode::AcceptStallTls) {
            CHECK(srv.tls_ready() == 0);
        } else {
            CHECK(srv.tls_ready() >= 3);
            CHECK(srv.logins_seen() >= 3);
        }

        for (int i = 0; i < 3; ++i) {
            CHECK(ft_tunnel_shutdown(tunnels[i]) == FT_OK);
            ft_tunnel_release(tunnels[i]);
            ft_job_release(jobs[i]);
        }
        return 0;
    };

    // A stall during TCP/TLS or the login handshake reaches every job type as
    // FT_ETIMEOUT under the same overall deadline.
    CHECK(run_batch(TunnelMockServer::Mode::AcceptStallTls, FT_ETIMEOUT,
                    4500, 8000) == 0);
    // A peer that accepts TLS and closes after login is a non-timeout failure.
    CHECK(run_batch(TunnelMockServer::Mode::CloseAfterLogin, FT_EIO,
                    0, 2500) == 0);
    return 0;
}

static int test_connect_success_and_ability_mock()
{
    const fs::path dir = make_dir();
    load_config(dir, false, false);
    const MockCertFiles certs = write_mock_cert_files(dir);
    CHECK(certs.ok);

    TunnelMockServer srv(certs.cert, certs.key, TunnelMockServer::Mode::OkHandshake);
    CHECK(srv.port() > 0);

    FT_TunnelHandle* t = nullptr;
    CHECK(ft_tunnel_create(local_tunnel_url(srv.port()).c_str(), &t) == FT_OK);
    CHECK(t != nullptr);
    ConnCbState st;
    CHECK(ft_tunnel_set_status_cb(t, on_status, &st) == FT_OK);

    const auto t0 = std::chrono::steady_clock::now();
    const ft_err rc = ft_tunnel_sync_connect(t);
    CHECK(rc == FT_OK);
    CHECK(ms_since(t0) < 2000);
    CHECK(st.status_calls == 2);
    CHECK(st.first_status_old == 2 && st.first_status_new == 2 &&
          st.first_status_err == 0);
    CHECK(st.status_old == 3 && st.status_new == 3 && st.status_err == 0);
    CHECK(st.status_msg.empty());

    FT_JobHandle* j = nullptr;
    CHECK(ft_job_create("{\"cmd_type\":7}", &j) == FT_OK);
    CHECK(j != nullptr);
    JobCbState jst;
    CHECK(ft_job_set_result_cb(j, on_job_result, &jst) == FT_OK);
    CHECK(ft_job_set_msg_cb(j, on_job_msg, &jst) == FT_OK);
    CHECK(ft_tunnel_start_job(t, j) == FT_OK);
    CHECK(wait_for_flag(jst.mu, jst.cv, jst.got_result, 3000));
    CHECK(jst.last_result.ec == 0);
    CHECK(jst.last_result.resp_ec == 0);
    CHECK(jst.last_json == "[\"emmc\",\"udisk\"]");
    CHECK(srv.ability_replies() >= 1);
    ft_job_release(j);

    CHECK(ft_tunnel_shutdown(t) == FT_OK);
    ft_tunnel_release(t);
    return 0;
}

static std::string wire_root_dump(int cmdtype, long long seq, int result,
                                  obn::json::Value reply)
{
    obn::json::Object root;
    root["cmdtype"]  = obn::json::Value(static_cast<double>(cmdtype));
    root["mtype"]    = obn::json::Value(12289.0);
    root["sequence"] = obn::json::Value(static_cast<double>(seq));
    root["result"]   = obn::json::Value(static_cast<double>(result));
    root["reply"]    = std::move(reply);
    return obn::json::Value(std::move(root)).dump();
}

static bool run_ft_job_wait(FT_TunnelHandle* t, const std::string& json,
                            JobCbState& st, int ms = 5000)
{
    FT_JobHandle* j = nullptr;
    if (ft_job_create(json.c_str(), &j) != FT_OK || !j) return false;
    if (ft_job_set_result_cb(j, on_job_result, &st) != FT_OK ||
        ft_job_set_msg_cb(j, on_job_msg, &st) != FT_OK) {
        ft_job_release(j);
        return false;
    }
    bool ok = false;
    if (ft_tunnel_start_job(t, j) == FT_OK)
        ok = wait_for_flag(st.mu, st.cv, st.got_result, ms);
    ft_job_release(j);
    return ok;
}

static std::string read_all(const fs::path& p)
{
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

// Connection offline guards and ConnectParams defaults; no servers needed.
int main()
{
    struct Case { const char* name; int (*fn)(); };
    const Case cases[] = {
        {"ft_progress_and_null_json", test_ft_progress_and_null_json},
        {"connect_timeout_mapping", test_connect_timeout_mapping},
        {"connect_error_mapping", test_connect_error_mapping},
        {"job_connect_timeout_and_error_mapping",
         test_job_connect_timeout_and_error_mapping},
        {"connect_success_and_ability_mock",
         test_connect_success_and_ability_mock},
    };
    int failures = 0;
    for (const auto& c : cases) {
        const int rc = c.fn();
        if (rc == 0) std::cout << "ok " << c.name << "\n";
        else { std::cout << "FAILED " << c.name << "\n"; ++failures; }
    }
    return failures == 0 ? 0 : 1;
}
