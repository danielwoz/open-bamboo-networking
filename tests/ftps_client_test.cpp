// FTPS client tests against the in-process FtpsMock: connect/login paths,
// rejected replies, upload/download/list/delete/size/cwd success, transfer
// cancellation and finish-code errors, plus TLS verify prerequisite errors.

#include "obn/config.hpp"
#include "obn/ftps.hpp"
#include "obn/log.hpp"
#include "lan_mocks.hpp"

#include <chrono>
#include <csignal>
#include <cstdint>
#include <poll.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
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

namespace {

struct TestEnv {
    fs::path dir;
    std::string cert_path;
    std::string key_path;

    TestEnv()
    {
        const auto stamp = static_cast<unsigned long long>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        dir = fs::temp_directory_path() / ("obn-ftps-client-test-" + std::to_string(stamp));
        fs::create_directories(dir);
        std::string cert_pem, key_pem;
        if (!lanmock::make_self_signed(cert_pem, key_pem)) {
            std::cerr << "make_self_signed failed\n";
            return;
        }
        cert_path = (dir / "server.crt").string();
        key_path  = (dir / "server.key").string();
        std::ofstream(cert_path) << cert_pem;
        std::ofstream(key_path) << key_pem;
    }

    void load_config(bool skip_verify)
    {
        std::ofstream out(dir / obn::config::kConfigFileName);
        out << "log_level = error\n"
            << "log_stderr = 0\n"
            << "lan_tls_skip_verify = " << (skip_verify ? 1 : 0) << "\n";
        out.close();
        const auto cfg = obn::config::load_or_create(dir.string());
        obn::log::apply_config(cfg);
    }
};

obn::ftps::ConnectConfig make_cfg(const lanmock::FtpsMock& mock)
{
    obn::ftps::ConnectConfig cfg;
    cfg.host     = "127.0.0.1";
    cfg.port     = mock.port();
    cfg.username = "bblp";
    cfg.password = "secret";
    cfg.use_tls  = true;
    cfg.control_timeout_s = 2;
    cfg.data_timeout_s    = 2;
    return cfg;
}

} // namespace

static int test_verify_prerequisites()
{
    TestEnv td;
    td.load_config(false);
    lanmock::FtpsMock mock(td.cert_path, td.key_path);
    CHECK(mock.port() > 0);

    {
        obn::ftps::Client cli;
        auto cfg = make_cfg(mock);
        cfg.tls_verify_hostname.clear();
        cfg.ca_file.clear();
        CHECK(!cli.connect_transport(cfg).empty());
        CHECK(!cli.connect(cfg).empty());
    }
    {
        obn::ftps::Client cli;
        auto cfg = make_cfg(mock);
        cfg.tls_verify_hostname = "127.0.0.1";
        cfg.ca_file.clear();
        CHECK(!cli.connect_transport(cfg).empty());
    }
    {
        obn::ftps::Client cli;
        auto cfg = make_cfg(mock);
        cfg.tls_verify_hostname = "127.0.0.1";
        cfg.ca_file = "/nonexistent/printer.cer";
        CHECK(!cli.connect_transport(cfg).empty());
    }
    return 0;
}

static int test_tcp_connect_failure()
{
    TestEnv td;
    td.load_config(true);
    obn::ftps::ConnectConfig cfg;
    cfg.host = "127.0.0.1";
    cfg.port = 1;  // closed port
    cfg.password = "secret";
    cfg.control_timeout_s = 1;
    obn::ftps::Client cli;
    CHECK(!cli.connect(cfg).empty());
    return 0;
}

static int test_login_rejections()
{
    TestEnv td;
    td.load_config(true);
    lanmock::FtpsMock mock(td.cert_path, td.key_path);
    CHECK(mock.port() > 0);
    bool saw_err = false;

    {
        mock.set_reply_override("USER", 530, "Login incorrect.");
        obn::ftps::Client cli;
        CHECK(!cli.connect(make_cfg(mock)).empty());
        saw_err = true;
        mock.clear_reply_overrides();
    }
    {
        mock.set_reply_override("PASS", 530, "Login incorrect.");
        obn::ftps::Client cli;
        CHECK(!cli.connect(make_cfg(mock)).empty());
    }
    {
        mock.set_reply_override("TYPE", 504, "Command not implemented.");
        obn::ftps::Client cli;
        CHECK(!cli.connect(make_cfg(mock)).empty());
    }
    {
        mock.set_reply_override("PBSZ", 503, "Bad sequence of commands.");
        obn::ftps::Client cli;
        CHECK(!cli.connect(make_cfg(mock)).empty());
    }
    {
        mock.set_reply_override("PROT", 502, "Command not implemented.");
        obn::ftps::Client cli;
        CHECK(!cli.connect(make_cfg(mock)).empty());
    }
    CHECK(saw_err);
    return 0;
}

static int test_success_paths()
{
    TestEnv td;
    td.load_config(true);
    lanmock::FtpsMock mock(td.cert_path, td.key_path);
    mock.set_retr_body("downloaded-content");
    CHECK(mock.port() > 0);

    const fs::path upload = td.dir / "upload.bin";
    {
        std::ofstream f(upload, std::ios::binary);
        f << "uploaded-content";
    }

    obn::ftps::Client cli;
    CHECK(cli.connect(make_cfg(mock)).empty());

    std::string list_err;
    const std::string listing = cli.list("", list_err);
    CHECK(list_err.empty());
    CHECK(listing.find("3DBenchy.gcode.3mf") != std::string::npos);

    std::vector<obn::ftps::Entry> entries;
    CHECK(cli.list_entries("/model", &entries).empty());
    CHECK(!entries.empty());
    CHECK(entries[0].name == "3DBenchy.gcode.3mf");
    CHECK(entries[0].size == 825312);

    CHECK(cli.cwd("/model").empty());

    std::uint64_t sz = 99;
    CHECK(cli.size("/model/x.3mf", &sz).empty());
    CHECK(sz == 0);

    CHECK(cli.dele("/model/x.3mf").empty());

    bool progress_called = false;
    CHECK(cli.stor(upload.string(), "/model/upload.bin",
                   [&](std::uint64_t sent, std::uint64_t total) {
                       progress_called = true;
                       return sent == total;
                   }).empty());
    CHECK(progress_called);
    CHECK(mock.stors().size() == 1);
    CHECK(mock.stors()[0].bytes == 16);

    std::string downloaded;
    CHECK(cli.retr("/model/upload.bin",
                   [&](const void* data, std::size_t len) {
                       downloaded.append(reinterpret_cast<const char*>(data), len);
                       return true;
                   }).empty());
    CHECK(downloaded == "downloaded-content");

    cli.quit();
    return 0;
}

static int test_upload_cancel()
{
    TestEnv td;
    td.load_config(true);
    lanmock::FtpsMock mock(td.cert_path, td.key_path);
    const fs::path upload = td.dir / "upload_cancel.bin";
    {
        std::ofstream f(upload, std::ios::binary);
        f << std::string(128 * 1024, 'x');
    }
    obn::ftps::Client cli;
    CHECK(cli.connect(make_cfg(mock)).empty());
    const std::string err = cli.stor(upload.string(), "/model/cancel.bin",
        [](std::uint64_t, std::uint64_t) { return false; });
    CHECK(err.find("cancelled") != std::string::npos);
    return 0;
}

static int test_download_cancel()
{
    TestEnv td;
    td.load_config(true);
    lanmock::FtpsMock mock(td.cert_path, td.key_path);
    mock.set_retr_body(std::string(128 * 1024, 'y'));
    obn::ftps::Client cli;
    CHECK(cli.connect(make_cfg(mock)).empty());
    const std::string err = cli.retr("/model/cancel.bin",
        [](const void*, std::size_t) { return false; });
    CHECK(err.find("cancelled") != std::string::npos);
    return 0;
}

static int test_rejections_and_finish_errors()
{
    TestEnv td;
    td.load_config(true);
    lanmock::FtpsMock mock(td.cert_path, td.key_path);
    const fs::path upload = td.dir / "upload.bin";
    { std::ofstream f(upload, std::ios::binary); f << "data"; }

    auto expect_err = [&](auto&& fn) -> bool {
        obn::ftps::Client cli;
        if (!cli.connect(make_cfg(mock)).empty()) return false;
        return !fn(cli).empty();
    };

    // Open failure (missing local file).
    {
        obn::ftps::Client cli;
        CHECK(cli.connect(make_cfg(mock)).empty());
        CHECK(!cli.stor((td.dir / "missing.bin").string(), "/model/x", nullptr).empty());
    }

    // PASV rejected and malformed.
    mock.set_reply_override("PASV", 550, "Failed to open passive connection.");
    CHECK(expect_err([](obn::ftps::Client& c) {
        std::string err; c.list("", err); return err;
    }));
    mock.set_reply_override("PASV", 227, "Entering Passive Mode garbage");
    CHECK(expect_err([](obn::ftps::Client& c) {
        std::string err; c.list("", err); return err;
    }));
    mock.set_reply_override("PASV", 227, "Entering Passive Mode (127,0,0,1,0,1)");
    CHECK(expect_err([](obn::ftps::Client& c) {
        std::string err; c.list("", err); return err;
    }));
    mock.clear_reply_overrides();

    // Command rejections.
    mock.set_reply_override("LIST", 550, "No such directory.");
    CHECK(expect_err([](obn::ftps::Client& c) {
        std::string err; c.list("", err); return err;
    }));
    CHECK(expect_err([](obn::ftps::Client& c) {
        std::vector<obn::ftps::Entry> e; return c.list_entries("/x", &e);
    }));
    mock.clear_reply_overrides();

    mock.set_reply_override("STOR", 550, "Permission denied.");
    CHECK(expect_err([&](obn::ftps::Client& c) {
        return c.stor(upload.string(), "/model/x", nullptr);
    }));
    mock.clear_reply_overrides();

    mock.set_reply_override("RETR", 550, "No such file.");
    CHECK(expect_err([](obn::ftps::Client& c) {
        return c.retr("/model/x", {});
    }));
    mock.clear_reply_overrides();

    mock.set_reply_override("DELE", 550, "No such file.");
    CHECK(expect_err([](obn::ftps::Client& c) { return c.dele("/model/x"); }));
    mock.clear_reply_overrides();

    mock.set_reply_override("SIZE", 550, "No such file.");
    CHECK(expect_err([](obn::ftps::Client& c) {
        std::uint64_t s = 0; return c.size("/model/x", &s);
    }));
    mock.clear_reply_overrides();
    mock.set_reply_override("SIZE", 213, "not-a-number");
    CHECK(expect_err([](obn::ftps::Client& c) {
        std::uint64_t s = 0; return c.size("/model/x", &s);
    }));
    mock.clear_reply_overrides();
    mock.set_reply_override("SIZE", 213, "4567");
    {
        obn::ftps::Client cli;
        CHECK(cli.connect(make_cfg(mock)).empty());
        std::uint64_t s = 0;
        CHECK(cli.size("/model/x", &s).empty());
        CHECK(s == 4567);
    }
    mock.clear_reply_overrides();

    mock.set_reply_override("CWD", 550, "Failed to change directory.");
    CHECK(expect_err([](obn::ftps::Client& c) { return c.cwd("/missing"); }));
    mock.clear_reply_overrides();

    // Finish-code errors after a data transfer completed.
    mock.set_list_finish(426, "Connection closed; transfer aborted.");
    mock.set_stor_finish(426, "Connection closed; transfer aborted.");
    mock.set_retr_finish(426, "Connection closed; transfer aborted.");

    CHECK(expect_err([](obn::ftps::Client& c) {
        std::string err; c.list("", err); return err;
    }));
    CHECK(expect_err([&](obn::ftps::Client& c) {
        return c.stor(upload.string(), "/model/x", nullptr);
    }));
    CHECK(expect_err([](obn::ftps::Client& c) {
        return c.retr("/model/x", [](const void*, std::size_t) { return true; });
    }));
    return 0;
}

static int test_verified_tls_connect()
{
    TestEnv td;
    td.load_config(false);
    lanmock::FtpsMock mock(td.cert_path, td.key_path);
    CHECK(mock.port() > 0);
    auto cfg = make_cfg(mock);
    cfg.tls_verify_hostname = "127.0.0.1";   // matches mock cert CN
    cfg.ca_file = td.cert_path;
    {
        obn::ftps::Client cli;
        CHECK(cli.connect(cfg).empty());
        cli.quit();
    }
    // Hostname mismatch is rejected after the chain verifies.
    {
        obn::ftps::Client cli;
        cfg.tls_verify_hostname = "WRONG-CN";
        const std::string err = cli.connect(cfg);
        CHECK(!err.empty());
        CHECK(err.find("TLS verify") != std::string::npos);
    }
    return 0;
}

static int test_no_verify_with_bad_ca()
{
    TestEnv td;
    td.load_config(true);
    lanmock::FtpsMock mock(td.cert_path, td.key_path);
    CHECK(mock.port() > 0);
    auto cfg = make_cfg(mock);
    cfg.tls_verify_hostname = "127.0.0.1";
    cfg.ca_file = "/nonexistent/printer.cer";
    obn::ftps::Client cli;
    CHECK(cli.connect(cfg).empty());
    cli.quit();
    return 0;
}

static int test_connect_dns_and_tls_failures()
{
    TestEnv td;
    td.load_config(true);
    {
        obn::ftps::Client cli;
        obn::ftps::ConnectConfig cfg;
        cfg.host = "invalid.invalid";
        cfg.port = 1;
        cfg.use_tls = true;
        cfg.control_timeout_s = 1;
        const std::string err = cli.connect_transport(cfg);
        CHECK(err.find("getaddrinfo") != std::string::npos);
    }
    // A plaintext peer that immediately closes fails the TLS handshake.
    {
        int port = 0;
        int fd = lanmock::make_listener(port, 0);
        CHECK(fd >= 0);
        std::thread srv([fd] {
            pollfd p{fd, POLLIN, 0};
            if (::poll(&p, 1, 2000) > 0) {
                int c = ::accept(fd, nullptr, nullptr);
                if (c >= 0) {
                    const char junk[] = "not a tls server\r\n";
                    ::send(c, junk, sizeof(junk) - 1, 0);
                    ::close(c);
                }
            }
            ::close(fd);
        });
        obn::ftps::Client cli;
        obn::ftps::ConnectConfig cfg;
        cfg.host = "127.0.0.1";
        cfg.port = port;
        cfg.use_tls = true;
        cfg.control_timeout_s = 2;
        const std::string err = cli.connect_transport(cfg);
        CHECK(err.find("TLS handshake") != std::string::npos);
        srv.join();
    }
    return 0;
}

static int test_control_limits()
{
    TestEnv td;
    td.load_config(true);
    lanmock::FtpsMock mock(td.cert_path, td.key_path);
    CHECK(mock.port() > 0);

    // A single line over kMaxControlLine is an I/O error.
    mock.set_reply_override("USER", 200, std::string(17000, 'x'));
    {
        obn::ftps::Client cli;
        CHECK(!cli.connect(make_cfg(mock)).empty());
    }
    mock.clear_reply_overrides();

    // Endless continuation lines exceed kMaxControlReply.
    std::string huge_body;
    for (int i = 0; i < 320; ++i) {
        huge_body += "000-" + std::string(900, 'y') + "\n";
    }
    huge_body += "000 done";
    mock.set_reply_override("USER", 0, huge_body);
    {
        obn::ftps::Client cli;
        CHECK(!cli.connect(make_cfg(mock)).empty());
    }
    mock.clear_reply_overrides();
    return 0;
}

int main()
{
    // Mock FTPS peers can close mid-handshake; don't let a test process die
    // from SIGPIPE on a socket write (wire_compliance_test does the same).
    std::signal(SIGPIPE, SIG_IGN);
    int failures = 0;
    struct Case { const char* name; int (*fn)(); };
    const Case cases[] = {
        {"verify_prerequisites", test_verify_prerequisites},
        {"tcp_connect_failure", test_tcp_connect_failure},
        {"login_rejections", test_login_rejections},
        {"success_paths", test_success_paths},
        {"upload_cancel", test_upload_cancel},
        {"download_cancel", test_download_cancel},
        {"rejections_and_finish_errors", test_rejections_and_finish_errors},
        {"verified_tls_connect", test_verified_tls_connect},
        {"no_verify_with_bad_ca", test_no_verify_with_bad_ca},
        {"connect_dns_and_tls_failures", test_connect_dns_and_tls_failures},
        {"control_limits", test_control_limits},
    };
    for (const auto& c : cases) {
        const int rc = c.fn();
        if (rc == 0) {
            std::cout << "ok " << c.name << "\n";
        } else {
            std::cout << "FAILED " << c.name << "\n";
            ++failures;
        }
    }
    return failures == 0 ? 0 : 1;
}
