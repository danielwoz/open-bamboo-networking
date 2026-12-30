// Stock Windows cloud identity rules (obn::stock_identity and
// http::build_headers): header order and X-BBL-Executable-Env absence on
// Bambu hosts, X-BBL-Language passthrough, X-BBL-Executable-info document
// shape and the app-cert application id selection.

#include "obn/cloud_auth.hpp"
#include "obn/config.hpp"
#include "obn/http_client.hpp"
#include "obn/json_lite.hpp"
#include "obn/stock_identity.hpp"

#include <cstdio>
#include <regex>
#include <string>
#include <utility>
#include <vector>

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); ++g_fail; } } while (0)

using Headers = std::vector<std::pair<std::string, std::string>>;

static std::string lower(std::string s)
{
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

static const std::string* find(const Headers& h, const std::string& name)
{
    for (const auto& kv : h)
        if (lower(kv.first) == lower(name)) return &kv.second;
    return nullptr;
}

// Every header of `h` that appears in `order` must appear in that order.
static bool in_order(const Headers& h, const std::vector<std::string>& order)
{
    long last = -1;
    for (const auto& kv : h) {
        const std::string lk = lower(kv.first);
        for (std::size_t i = 0; i < order.size(); ++i) {
            if (order[i] != lk) continue;
            if (static_cast<long>(i) < last) return false;
            last = static_cast<long>(i);
        }
    }
    return true;
}

static void test_header_order()
{
    const auto& win = obn::stock_identity::header_order();
    auto pos = [](const std::vector<std::string>& v, const char* k) -> long {
        for (std::size_t i = 0; i < v.size(); ++i) if (v[i] == k) return static_cast<long>(i);
        return -1;
    };
    // Stock Windows: no X-BBL-Executable-Env, X-BBL-Device-ID right after the
    // client headers, Content-Type last.
    CHECK(pos(win, "x-bbl-executable-env") < 0);
    CHECK(pos(win, "x-bbl-device-id") == pos(win, "x-bbl-client-version") + 1);
    CHECK(pos(win, "x-bbl-executable-info") == pos(win, "x-bbl-device-id") + 1);
    CHECK(win.front() == "user-agent" && win[1] == "authorization");
    CHECK(win.back() == "content-type");

    Headers h = {{"Content-Type", "application/json"}, {"accept", "application/json"},
                 {"X-BBL-Device-ID", "d"}, {"Authorization", "Bearer t"},
                 {"X-Custom", "1"}, {"User-Agent", "ua"}, {"X-BBL-Client-Name", "n"}};
    obn::stock_identity::sort_headers(h);
    CHECK(h[0].first == "User-Agent");
    CHECK(h[1].first == "Authorization");
    CHECK(h[2].first == "X-BBL-Client-Name");
    CHECK(h[3].first == "X-BBL-Device-ID");
    CHECK(h[4].first == "accept");
    CHECK(h[5].first == "Content-Type");
    CHECK(h[6].first == "X-Custom");   // unknown headers go last
}

static void test_build_headers_bambu_host()
{
    obn::http::Request req;
    req.method = obn::http::Method::POST;
    req.url = "https://api.bambulab.com/v1/iot-service/api/user/ttcode";
    req.body = "{}";
    req.headers["Authorization"] = "Bearer t";
    req.headers["X-BBL-Device-ID"] = "d";
    req.headers["user-id"] = "1";

    const Headers win = obn::http::build_headers(req, true);
    CHECK(in_order(win, obn::stock_identity::header_order()));
    CHECK(find(win, "X-BBL-Executable-Env") == nullptr);

    // A language the slicer provides is forwarded unchanged.
    req.headers["X-BBL-Language"] = "de-DE";
    const Headers de = obn::http::build_headers(req, true);
    CHECK(find(de, "X-BBL-Language") && *find(de, "X-BBL-Language") == "de-DE");

    // The cloud_auth identity map comes out in the Windows order too.
    obn::http::Request bbl;
    bbl.method = obn::http::Method::POST;
    bbl.url = "https://api.bambulab.com/v1/user-service/my/task";
    bbl.body = "{}";
    for (const auto& kv : obn::cloud::bbl_headers("t", "1")) bbl.headers[kv.first] = kv.second;
    const Headers b = obn::http::build_headers(bbl, true);
    CHECK(in_order(b, obn::stock_identity::header_order()));
    CHECK(find(b, "X-BBL-Executable-Env") == nullptr);
    CHECK(find(b, "X-BBL-Language") && *find(b, "X-BBL-Language") == "en-US");

    // Non-Bambu hosts keep the caller's order.
    obn::http::Request s3;
    s3.url = "https://example-bucket.s3.amazonaws.com/x";
    s3.headers = bbl.headers;
    CHECK(obn::http::build_headers(s3, true) == obn::http::build_headers(s3, false));
}

static void test_executable_info_shape()
{
    using obn::stock_identity::HostTrust;
    using obn::stock_identity::format_executable_info;

    HostTrust unsigned_host;
    const std::string tz = "2026-12-28 01:56:15 UTC+08:00 (Test Standard Time)";
    CHECK(format_executable_info(unsigned_host, tz) ==
          "{\"cert_end_date\":\"null\",\"cert_start_date\":\"null\",\"hash_value\":\"null\","
          "\"issue_name\":\"null\",\"serial_number\":\"null\",\"sign_date\":\"null\","
          "\"subject_name\":\"null\",\"timezone\":\"" + tz + "\",\"verify_result\":\"-2\"}");

    HostTrust exe_only;
    exe_only.exe_trusted = true;
    exe_only.exe_signer = {"2030-01-02", "2025-01-02", "00112233445566778899aabbccddeeff00112233",
                           "Example Issuer CA", "0a0b0c", "2026-01-02T03:04:05Z", "Example Signer"};
    CHECK(format_executable_info(exe_only, "unused") ==
          "{\"cert_end_date\":\"2030-01-02\",\"cert_start_date\":\"2025-01-02\",\"dll_result\":\"-2\","
          "\"hash_value\":\"00112233445566778899aabbccddeeff00112233\",\"issue_name\":\"Example Issuer CA\","
          "\"serial_number\":\"0a0b0c\",\"sign_date\":\"2026-01-02T03:04:05Z\","
          "\"subject_name\":\"Example Signer\",\"verify_result\":\"-32\"}");

    HostTrust both = exe_only;
    both.dll_trusted = true;
    const std::string s = format_executable_info(both, "unused");
    CHECK(s.find("dll_result") == std::string::npos);
    CHECK(s.find("timezone") == std::string::npos);
    CHECK(s.find("\"verify_result\":\"0\"") != std::string::npos);

    // Names needing JSON escapes stay valid JSON.
    HostTrust quoted = both;
    quoted.exe_signer.subject_name = "A \"quoted\" name";
    CHECK(obn::json::parse(format_executable_info(quoted, "")).has_value());
}

static void test_host_executable_info()
{
#if defined(_WIN32)
    // This test binary is not Authenticode-signed: the stock result for an
    // unsigned host is verify_result -2 with null certificate fields and the
    // local timezone.
    const std::string info = obn::stock_identity::host_executable_info();
    auto v = obn::json::parse(info);
    CHECK(v.has_value());
    if (v) {
        CHECK(v->find("verify_result").as_string() == "-2");
        CHECK(v->find("subject_name").as_string() == "null");
        CHECK(v->find("hash_value").as_string() == "null");
        CHECK(std::regex_search(v->find("timezone").as_string(),
                                std::regex("^\\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d UTC[+-]\\d\\d:\\d\\d")));
    }
    CHECK(obn::stock_identity::windows_parity() == obn::config::current().stock_parity);
    if (obn::config::current().stock_parity)
        CHECK(obn::cloud::executable_info() == info);
    else
        CHECK(obn::cloud::executable_info() == "{\"verify_result\":\"0\"}");
#else
    CHECK(obn::stock_identity::host_executable_info().empty());
    CHECK(!obn::stock_identity::windows_parity());
#endif
}

static void test_windows_app_cert_id()
{
#ifdef OBN_WINDOWS_APP_CERT_ID
    CHECK(obn::stock_identity::windows_app_cert_id() == OBN_WINDOWS_APP_CERT_ID);
#else
    CHECK(obn::stock_identity::windows_app_cert_id().empty());
#endif
}

int main()
{
    test_header_order();
    test_build_headers_bambu_host();
    test_executable_info_shape();
    test_host_executable_info();
    test_windows_app_cert_id();
    if (g_fail) {
        std::fprintf(stderr, "stock_identity_test: %d failure(s)\n", g_fail);
        return 1;
    }
    std::fprintf(stderr, "stock_identity_test: OK\n");
    return 0;
}
