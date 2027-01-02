// Tests the verification policy configure_lan_ssl_verify() installs.
//
// Printer leaves are CN=<serial> with no subjectAltName, so the LAN contexts
// must ask OpenSSL to consult the subject DN: since 4.1 it no longer does so
// on its own and every LAN TLS path failed the hostname check (#157).

#include "obn/lan_tls.hpp"
#include "obn/lan_tls_env.hpp"
#include "obn/config.hpp"

#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

namespace obn::config {
Settings& test_settings();
}

#define CHECK(cond) do {                                                    \
    if (!(cond)) {                                                          \
        std::cerr << "FAIL " << __FILE__ << ":" << __LINE__                 \
                  << ": " #cond "\n";                                       \
        ++fail_count;                                                       \
    }                                                                       \
} while (0)

static int fail_count = 0;

// Any parseable certificate will do: SSL_CTX_load_verify_locations() only has
// to accept the file, nothing in this test builds a chain.
static const char kCaPem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDbTCCAlWgAwIBAgIUF7xZo/pQ7C81ZTs5n+0mDnlDPa4wDQYJKoZIhvcNAQEL\n"
    "BQAwRjELMAkGA1UEBhMCQ04xITAfBgNVBAoMGEJCTCBUZWNobm9sb2dpZXMgQ28u\n"
    "IEx0ZDEUMBIGA1UEAwwLQkJMIFRlc3QgQ0EwHhcNMjYxMTIyMDExOTM4WhcNNDYx\n"
    "MTE3MDExOTM4WjBGMQswCQYDVQQGEwJDTjEhMB8GA1UECgwYQkJMIFRlY2hub2xv\n"
    "Z2llcyBDby4gTHRkMRQwEgYDVQQDDAtCQkwgVGVzdCBDQTCCASIwDQYJKoZIhvcN\n"
    "AQEBBQADggEPADCCAQoCggEBANQv+20hltnxzmMjAP4nQeUXV99Wc3BQYi3tlgqb\n"
    "RvNpEp37fC5X3ALg/icI+CNcD7YMF06kOccfGR6MKElEjl8lu0cdaf9WwbCwdxKB\n"
    "1XX4qo8d0umI22MFwdsBEQiizjAOJmG4N/uWODDT7ATAxThxG94SJ4v7omibCAaV\n"
    "+boRtwfY7RzZIUGb7Y3rt49WrUjp5dvV0xMsMDGCdsXFql7krspy0RjMMl8/AAoB\n"
    "+cCKuG7BoDpUcaNo2zI3c6FS0/y2MLW1TGizJJnrm51SwDxS4MGdKJfzqv2CPJys\n"
    "C6R/Bt8Oz3XPEkpiUIahOfXmVc2IwRkdr0Y64qX4zlFqoj0CAwEAAaNTMFEwHQYD\n"
    "VR0OBBYEFI81zQm4EFzcx/5O6N7NaAQupXvgMB8GA1UdIwQYMBaAFI81zQm4EFzc\n"
    "x/5O6N7NaAQupXvgMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEB\n"
    "AHFg7NxKUvLJyeR1OQUUjCqPlik+efH3MI1zYfovuldfbxz7Ou6ZwKcM+VqNCwMR\n"
    "gcis6GWnKH1DWDYsBzUV/4Z8z/b1As5c0slQn9reozU4hUVM3NxNLdc3Kimd+vKe\n"
    "n0aKUYuJo6NHHUnD9MCxehCOONzOQXJ2vfJ+tJkzyukN6g5d8pcWUr/sj+Y8DhK1\n"
    "0w8wP9O16+vcRyAGQnlM/0paEZ/FfMnuyLlznVFsrykcZ+C5GBAupv6zMONBTWUO\n"
    "pilSO980e7j1YC/rqamBqqcdjQ4cAriG89VgfEem28BoJ1fUWXRN+PXjusYsktzE\n"
    "OT+oL9ORNddesAnJEvpbYWQ=\n"
    "-----END CERTIFICATE-----\n";

static std::string slurp(const std::filesystem::path& p)
{
    std::ifstream in(p, std::ios::binary);
    std::ostringstream os;
    os << in.rdbuf();
    return os.str();
}

static void test_configure_errors(const std::string& ca_path)
{
    std::string err;
    CHECK(!obn::lan_tls::configure_lan_ssl_verify(nullptr, ca_path, "", &err));
    CHECK(err == "null SSL_CTX");

    SSL_CTX* ctx = ::SSL_CTX_new(::TLS_client_method());
    CHECK(ctx != nullptr);
    if (!ctx) return;
    err.clear();
    CHECK(!obn::lan_tls::configure_lan_ssl_verify(ctx, "", "", &err));
    CHECK(err == "empty ca_file");
    err.clear();
    CHECK(!obn::lan_tls::configure_lan_ssl_verify(
        ctx, ca_path, "/nonexistent/obn-peer.pem", &err));
    CHECK(err == "load_verify_locations(peer)");
    ::SSL_CTX_free(ctx);
}

static void test_registry_env_and_state_file(const std::string& ca_path)
{
    const auto stamp = static_cast<unsigned long long>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    const auto dir = std::filesystem::temp_directory_path() /
                     ("obn-lan-tls-reg-" + std::to_string(stamp));
    std::filesystem::create_directories(dir);

    unsetenv("OBN_LAN_TLS_CA_FILE");
    unsetenv("OBN_LAN_TLS_IP_1_2_3_4");
    unsetenv("OBN_LAN_TLS_PEER_1_2_3_4");
    unsetenv("OBN_CONFIG_DIR");

    obn::lan_tls::registry_set_config_dir(dir.string());
    obn::lan_tls::registry_set_config_dir(dir.string());  // idempotent
    CHECK(obn::lan_tls::resolve_lan_ca_file() == nullptr);
    CHECK(obn::lan_tls::resolve_lan_peer_cert("1.2.3.4", "SER") == nullptr);

    obn::lan_tls::registry_set_ca_file(ca_path);
    CHECK(obn::lan_tls::registry_ca_file() == ca_path);
    CHECK(obn::lan_tls::resolve_lan_ca_file() != nullptr);
    if (const char* v = obn::lan_tls::resolve_lan_ca_file())
        CHECK(std::string(v) == ca_path);
    CHECK(std::string(std::getenv("OBN_LAN_TLS_CA_FILE") ?: "") == ca_path);
    obn::lan_tls::registry_set_ca_file(ca_path);  // unchanged early return

    obn::lan_tls::registry_put_ip_serial("1.2.3.4", "SER123");
    obn::lan_tls::registry_put_ip_serial("1.2.3.4", "SER123"); // no-op
    obn::lan_tls::registry_put_ip_serial("", "SER123");
    obn::lan_tls::registry_put_ip_serial("1.2.3.4", "");
    auto serial = obn::lan_tls::registry_lookup_serial("1.2.3.4");
    CHECK(serial.has_value() && *serial == "SER123");
    CHECK(!obn::lan_tls::registry_lookup_serial("9.9.9.9").has_value());
    CHECK(std::string(std::getenv("OBN_LAN_TLS_IP_1_2_3_4") ?: "") == "SER123");

    obn::lan_tls::registry_set_peer_cert("1.2.3.4", ca_path);
    obn::lan_tls::registry_set_peer_cert("1.2.3.4", ca_path); // no-op
    if (const char* v = obn::lan_tls::resolve_lan_peer_cert("1.2.3.4", ""))
        CHECK(std::string(v) == ca_path);
    else
        CHECK(false);
    CHECK(std::string(std::getenv("OBN_LAN_TLS_PEER_1_2_3_4") ?: "") == ca_path);
    CHECK(obn::lan_tls::peer_cert_path_for_ip("") == nullptr);
    obn::lan_tls::registry_set_peer_cert("1.2.3.4", "");
    CHECK(obn::lan_tls::resolve_lan_peer_cert("1.2.3.4", "") == nullptr);
    CHECK(std::string(std::getenv("OBN_LAN_TLS_PEER_1_2_3_4") ?: "") == "");
    obn::lan_tls::registry_set_peer_cert("", ca_path);          // ignored
    obn::lan_tls::registry_set_peer_cert("1.2.3.4", ca_path);

    const auto state = dir / "obn.env";
    CHECK(std::filesystem::is_regular_file(state));
    const std::string text = slurp(state);
    CHECK(text.find("OBN_LAN_TLS_CA_FILE=" + ca_path) != std::string::npos);
    CHECK(text.find("OBN_LAN_TLS_IP_1_2_3_4=SER123") != std::string::npos);
    CHECK(text.find("OBN_LAN_TLS_PEER_1_2_3_4=" + ca_path) != std::string::npos);

    // Reading an unknown IPC key hydrates env from the state file; a known
    // process env value still wins over the file.
    unsetenv("OBN_LAN_TLS_IP_5_6_7_8");
    (void)obn::lan_tls::env_var_get("OBN_LAN_TLS_IP_5_6_7_8");
    unsetenv("OBN_LAN_TLS_UNRELATED");
    CHECK(obn::lan_tls::env_var_get("OBN_LAN_TLS_UNRELATED") == nullptr);

    // Clearing the CA file updates env and warns.
    obn::lan_tls::registry_set_ca_file("");
    CHECK(obn::lan_tls::registry_ca_file().empty());
    CHECK(std::string(std::getenv("OBN_LAN_TLS_CA_FILE") ?: "") == "");

    // Write failures: unwritable config directory and a directory occupying
    // the final obn.env path. Neither throws or leaves a temp file behind.
    obn::lan_tls::registry_set_config_dir("/dev/null");
    obn::lan_tls::registry_set_ca_file(ca_path);
    obn::lan_tls::registry_set_config_dir(dir.string());
    obn::lan_tls::registry_set_ca_file(ca_path);

    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    std::filesystem::create_directories(dir / "obn.env");
    obn::lan_tls::registry_set_ca_file(ca_path + "-renamed");
    CHECK(std::filesystem::is_directory(dir / "obn.env"));
    CHECK(!std::filesystem::exists(dir / "obn.env.tmp"));

    // Unset the env mirrors this test installed.
    unsetenv("OBN_LAN_TLS_CA_FILE");
    unsetenv("OBN_LAN_TLS_IP_1_2_3_4");
    unsetenv("OBN_LAN_TLS_PEER_1_2_3_4");
    unsetenv("OBN_CONFIG_DIR");
    obn::lan_tls::registry_set_ca_file("");
    obn::lan_tls::registry_set_peer_cert("1.2.3.4", "");
    obn::lan_tls::registry_set_config_dir("");

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

static void test_merged_trust_bundle()
{
    const auto stamp = static_cast<unsigned long long>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    const auto dir = std::filesystem::temp_directory_path() /
                     ("obn-lan-tls-bundle-" + std::to_string(stamp));
    std::filesystem::create_directories(dir);
    const auto ca = dir / "ca.pem";
    const auto peer = dir / "peer.pem";
    const auto empty = dir / "empty.pem";
    { std::ofstream f(ca);    f << "CA-PEM"; }
    { std::ofstream f(peer);  f << "PEER-PEM"; }
    { std::ofstream f(empty); f << ""; }

    CHECK(obn::lan_tls::merged_trust_bundle_path(ca.string(), "") == ca.string());
    CHECK(obn::lan_tls::merged_trust_bundle_path(
              (dir / "missing-ca").string(), peer.string()) ==
          (dir / "missing-ca").string());
    CHECK(obn::lan_tls::merged_trust_bundle_path(ca.string(), empty.string())
          == ca.string());   // peer is regular but empty

    // Non-empty peer merges into a new temp file with separators.
    { std::ofstream f(dir / "peer2.pem"); f << "PEER-PEM-NO-NL"; }
    const std::string merged = obn::lan_tls::merged_trust_bundle_path(
        ca.string(), (dir / "peer2.pem").string());
    CHECK(merged != ca.string());
    if (merged != ca.string()) {
        const std::string text = slurp(merged);
        CHECK(text == "CA-PEM\nPEER-PEM-NO-NL\n");
        std::filesystem::remove(merged);
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

static void test_verify_enabled_and_propagate()
{
    unsetenv("OBN_SKIP_TLS_VERIFY");
    obn::config::test_settings().lan_tls_skip_verify = false;
    CHECK(obn::lan_tls::verify_enabled());

    obn::config::Settings cfg;
    cfg.force_ftps            = true;
    cfg.lan_tls_skip_verify   = true;
    cfg.disable_camera_preview = true;
    cfg.bambusource_log_level = "debug";
    cfg.bambusource_log_stderr = "0";
    cfg.bambusource_log_to_file = "1";
    cfg.bambusource_log_file  = "/tmp/obn-bs.log";
    obn::lan_tls::propagate_cross_so_env(cfg);
    CHECK(!obn::lan_tls::verify_enabled());
    CHECK(std::string(std::getenv("OBN_FORCE_FTPS") ?: "") == "1");
    CHECK(std::string(std::getenv("OBN_SKIP_TLS_VERIFY") ?: "") == "1");
    CHECK(std::string(std::getenv("OBN_DISABLE_CAMERA_PREVIEW") ?: "") == "1");
    CHECK(std::string(std::getenv("OBN_BAMBUSOURCE_LOG_LEVEL") ?: "") == "debug");
    CHECK(std::string(std::getenv("OBN_BAMBUSOURCE_LOG_STDERR") ?: "") == "0");
    CHECK(std::string(std::getenv("OBN_BAMBUSOURCE_LOG_TO_FILE") ?: "") == "1");
    CHECK(std::string(std::getenv("OBN_BAMBUSOURCE_LOG_FILE") ?: "") ==
          "/tmp/obn-bs.log");

    // Env alone disables verification too.
    obn::config::test_settings().lan_tls_skip_verify = false;
    setenv("OBN_SKIP_TLS_VERIFY", "true", 1);
    CHECK(!obn::lan_tls::verify_enabled());
    unsetenv("OBN_SKIP_TLS_VERIFY");
    CHECK(obn::lan_tls::verify_enabled());

    // Empty optional fields are not written to env.
    obn::lan_tls::propagate_cross_so_env(obn::config::Settings{});
    CHECK(std::string(std::getenv("OBN_FORCE_FTPS") ?: "") == "0");
    CHECK(std::string(std::getenv("OBN_SKIP_TLS_VERIFY") ?: "") == "0");
    unsetenv("OBN_FORCE_FTPS");
    unsetenv("OBN_SKIP_TLS_VERIFY");
    unsetenv("OBN_DISABLE_CAMERA_PREVIEW");
}

int main()
{
    const auto ca_path = std::filesystem::temp_directory_path()
                       / "obn-lan-tls-verify-test-ca.pem";
    {
        std::ofstream out(ca_path, std::ios::binary);
        out << kCaPem;
    }

    SSL_CTX* ctx = ::SSL_CTX_new(::TLS_client_method());
    CHECK(ctx != nullptr);
    if (!ctx) return 1;

    // Default policy: SAN only. The flag has to be asked for.
    X509_VERIFY_PARAM* vpm = ::SSL_CTX_get0_param(ctx);
    CHECK(vpm != nullptr);
    CHECK((::X509_VERIFY_PARAM_get_hostflags(vpm)
           & X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT) == 0);

    std::string err;
    CHECK(obn::lan_tls::configure_lan_ssl_verify(ctx, ca_path.string(), "", &err));
    CHECK(err.empty());

    vpm = ::SSL_CTX_get0_param(ctx);
    CHECK(vpm != nullptr);
    CHECK((::X509_VERIFY_PARAM_get_hostflags(vpm)
           & X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT) != 0);
    CHECK((::X509_VERIFY_PARAM_get_hostflags(vpm)
           & X509_CHECK_FLAG_NEVER_CHECK_SUBJECT) == 0);
    CHECK((::X509_VERIFY_PARAM_get_flags(vpm) & X509_V_FLAG_PARTIAL_CHAIN) != 0);

    // Each connection gets the policy from the context, which is what makes
    // setting it there (and in the vendored mosquitto patch) work at all.
    SSL* ssl = ::SSL_new(ctx);
    CHECK(ssl != nullptr);
    if (ssl) {
        X509_VERIFY_PARAM* sp = ::SSL_get0_param(ssl);
        CHECK((::X509_VERIFY_PARAM_get_hostflags(sp)
               & X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT) != 0);
        // Setting the expected name must not drop it: mosquitto configures the
        // context first and calls X509_VERIFY_PARAM_set1_host() per connection.
        CHECK(::X509_VERIFY_PARAM_set1_host(sp, "00M00A000000001", 0) == 1);
        CHECK((::X509_VERIFY_PARAM_get_hostflags(sp)
               & X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT) != 0);
        ::SSL_free(ssl);
    }

    ::SSL_CTX_free(ctx);

    test_configure_errors(ca_path.string());
    test_registry_env_and_state_file(ca_path.string());
    test_merged_trust_bundle();
    test_verify_enabled_and_propagate();
    std::filesystem::remove(ca_path);

    if (fail_count) {
        std::fprintf(stderr, "%d test(s) failed\n", fail_count);
        return 1;
    }
    std::printf("lan_tls_verify_test: ok\n");
    return 0;
}
