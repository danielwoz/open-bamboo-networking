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
        {"local_print_publish_failure_stock_parity",
         test_local_print_publish_failure_stock_parity},
        {"local_print_fresh_stock_parity_signed_refusal",
         test_local_print_fresh_stock_parity_signed_refusal},
        {"sdcard_print_non_stock_parity",
         test_sdcard_print_non_stock_parity},
        {"sdcard_print_publish_failure_stock_parity",
         test_sdcard_print_publish_failure_stock_parity},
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
