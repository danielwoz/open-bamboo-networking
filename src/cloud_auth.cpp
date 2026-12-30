#include "obn/cloud_auth.hpp"

#include "obn/config.hpp"
#include "obn/http_client.hpp"
#include "obn/json_lite.hpp"
#include "obn/log.hpp"
#include "obn/stock_identity.hpp"

#include <cstdio>
#include <map>
#include <random>
#include <sstream>

#if defined(_WIN32)
#  include <windows.h>
#elif defined(__APPLE__)
#  include <sys/sysctl.h>
#  include <sys/utsname.h>
#else
#  include <sys/utsname.h>
#  include <unistd.h>
#endif

namespace obn::cloud {

namespace {

std::string refresh_body(const std::string& refresh)
{
    std::ostringstream os;
    os << '{'
       << "\"refreshToken\":" << obn::json::escape(refresh)
       << '}';
    return os.str();
}

// Stock logout body uses the all-lowercase key `refreshtoken` (not
// camelCase) and always sends an empty string; Bearer alone is enough
// (research/08.05-auth.md gap_probe --do-logout).
std::string logout_body()
{
    return "{\"refreshtoken\":\"\"}";
}

// Extract the common "accessToken" shape. Fields that are absent stay
// empty; callers check `ok` first.
void fill_auth_fields(const obn::json::Value& root, AuthResult& r)
{
    r.access_token  = root.find("accessToken").as_string();
    r.refresh_token = root.find("refreshToken").as_string();
    r.expires_in    = root.find("expiresIn").as_int(0);
    r.refresh_expires_in = root.find("refreshExpiresIn").as_int(0);
    r.login_type    = root.find("loginType").as_string();
    // tfaKey is sometimes called "tfa_key"; check both.
    auto tfa1 = root.find("tfaKey").as_string();
    auto tfa2 = root.find("tfa_key").as_string();
    r.tfa_key = !tfa1.empty() ? tfa1 : tfa2;
}

std::string api_error(const obn::json::Value& root, long status)
{
    auto msg = root.find("message").as_string();
    if (msg.empty()) msg = root.find("error").as_string();
    if (msg.empty()) msg = "http " + std::to_string(status);
    return msg;
}

} // namespace

std::string api_host(const std::string& region)
{
    return obn::config::cloud_api_host_for(obn::config::current(), region);
}

std::string web_host(const std::string& region)
{
    return obn::config::cloud_web_host_for(obn::config::current(), region);
}

const char* os_type()
{
#if defined(_WIN32)
    return "windows";
#elif defined(__APPLE__)
    return "macos";
#else
    return "linux";
#endif
}

std::string os_version()
{
#if defined(_WIN32)
    // GetVersionEx lies on manifested processes; RtlGetVersion from ntdll
    // reports the true build. Resolve it dynamically to avoid an ntdll link.
    OSVERSIONINFOEXW vi{};
    vi.dwOSVersionInfoSize = sizeof(vi);
    using RtlGetVersionFn = LONG(WINAPI*)(OSVERSIONINFOEXW*);
    if (HMODULE nt = ::GetModuleHandleW(L"ntdll.dll")) {
        auto fn = reinterpret_cast<RtlGetVersionFn>(
            reinterpret_cast<void*>(::GetProcAddress(nt, "RtlGetVersion")));
        if (fn && fn(&vi) == 0) {
            std::ostringstream os;
            os << vi.dwMajorVersion << '.' << vi.dwMinorVersion << '.'
               << vi.dwBuildNumber;
            return os.str();
        }
    }
    return {};
#elif defined(__APPLE__)
    // Product version ("14.5"), falling back to the Darwin kernel release.
    char buf[64] = {0};
    size_t len = sizeof(buf);
    if (::sysctlbyname("kern.osproductversion", buf, &len, nullptr, 0) == 0
        && buf[0])
        return std::string(buf);
    struct utsname u{};
    if (::uname(&u) == 0) return std::string(u.release);
    return {};
#else
    struct utsname u{};
    if (::uname(&u) == 0) return std::string(u.release);
    return {};
#endif
}

std::string executable_info()
{
#if defined(__linux__)
    // Stock Linux plugin describes the host executable it was loaded into.
    // app_path comes from /proc/self/exe; the stock Linux capture reports
    // reason "caller PC not inside main module mapping" and verify_result
    // "-232" (research/06.06-cloud-rest.md#x-bbl-executable-info).
    static const std::string info = []() -> std::string {
        char path[4096] = {0};
        const ssize_t n = ::readlink("/proc/self/exe", path, sizeof(path) - 1);
        const std::string app_path = n > 0 ? std::string(path, static_cast<std::size_t>(n))
                                           : std::string{};
        std::string out = "{\"app_path\":";
        out += obn::json::escape(app_path);
        out += ",\"reason\":\"caller PC not inside main module mapping\""
               ",\"verify_result\":\"-232\"}";
        return out;
    }();
    return info;
#else
#  if defined(_WIN32)
    // Stock Windows reports the Authenticode result of the host .exe and
    // BambuStudio.dll (research/06.06-cloud-rest.md#x-bbl-executable-info).
    if (obn::config::current().stock_parity) {
        const std::string real = obn::stock_identity::host_executable_info();
        if (!real.empty()) return real;
    }
#  endif
    // Non-Linux: the minimal accepted form without vendor code-signing data.
    return R"({"verify_result":"0"})";
#endif
}

std::string http_client_id(const std::string& user_id)
{
    if (user_id.empty()) return {};
    static const std::string suffix = []() -> std::string {
        std::random_device rd;
        const unsigned v = (static_cast<unsigned>(rd()) ^
                            (static_cast<unsigned>(rd()) << 8)) & 0xffffu;
        char buf[8];
        std::snprintf(buf, sizeof(buf), "%04x", v);
        return std::string(buf, 4);
    }();
    return "slicer:" + user_id + ":" + suffix;
}

std::map<std::string, std::string> bbl_headers(const std::string& access_token,
                                               const std::string& user_id)
{
    const auto& cfg = obn::config::current();
    // X-BBL-OS-Type must match the app leaf's platform or the cloud rejects the
    // PoP. By default we report the host OS honestly; os_override lets a user
    // force a value to match a cross-platform leaf (their responsibility).
    const std::string platform = cfg.os_override.empty() ? std::string{os_type()}
                                                         : cfg.os_override;
    const std::string version = os_version();
    std::map<std::string, std::string> h;
    h["Authorization"]        = "Bearer " + access_token;
    h["Content-Type"]         = "application/json";
    h["accept"]               = "application/json";
    h["X-BBL-Client-Name"]    = cfg.client_name.empty() ? std::string{"OpenBambooNetworking"}
                                                        : cfg.client_name;
    h["X-BBL-Client-Type"]    = "slicer";
    h["X-BBL-OS-Type"]        = platform;
    h["X-BBL-Agent-OS-Type"]  = platform;
    if (!version.empty())
        h["X-BBL-OS-Version"] = version;
    h["X-BBL-Language"]       = "en-US";
    h["X-BBL-Executable-info"]= executable_info();
    if (!user_id.empty()) {
        h["X-BBL-Client-ID"] = http_client_id(user_id);
        h["user-id"]         = user_id;
    }
    return h;
}

AppCertStatus fetch_app_cert_status(const std::string& region,
                                    const std::string& application_id,
                                    const std::map<std::string, std::string>& headers)
{
    AppCertStatus r;
    if (application_id.empty()) {
        r.error = "empty application id";
        return r;
    }
    const std::string path =
        "/v1/iot-service/api/user/applications/" + application_id + "/status";
    auto resp = obn::http::get_json(api_host(region) + path, headers);
    if (resp.status_code == 500) {
        // Stock retries the same path on the failover host once on HTTP 500
        // (research/08.04-lan.md §8.4.6).
        OBN_WARN("app cert status: HTTP 500, retrying failover host");
        resp = obn::http::get_json(std::string("https://api.lunkuocorp.com") + path,
                                   headers);
    }
    r.http_status = resp.status_code;
    if (!resp.error.empty()) {
        r.error = resp.error;
        return r;
    }
    if (resp.status_code != 200 || resp.body.empty()) {
        r.error = "http " + std::to_string(resp.status_code);
        return r;
    }
    std::string perr;
    auto root = obn::json::parse(resp.body, &perr);
    if (!root) {
        r.error = perr.empty() ? "bad JSON" : perr;
        return r;
    }
    r.cert_pem = root->find("cert").as_string();
    // "crl" is an array of PEM CRL strings in the stock /status response;
    // tolerate a plain string as well.
    const obn::json::Value crl = root->find("crl");
    std::string joined;
    if (crl.is_array()) {
        for (const auto& e : crl.as_array()) {
            const std::string pem = e.as_string();
            if (pem.empty()) continue;
            if (!joined.empty()) joined += "\n";
            joined += pem;
        }
    } else if (crl.is_string()) {
        joined = crl.as_string();
    }
    r.crl_pem = std::move(joined);
    if (r.cert_pem.empty() || r.crl_pem.empty()) {
        r.error = "response missing cert or crl";
        return r;
    }
    r.ok = true;
    return r;
}

AuthResult login_with_ticket(const std::string& region,
                             const std::string& ticket)
{
    AuthResult r;
    if (ticket.empty()) {
        r.error_message = "empty ticket";
        return r;
    }
    // Endpoint confirmed from the original plugin's traffic:
    //   POST https://api.bambulab.com/v1/user-service/user/ticket/<TICKET>
    //   body: {"ticket":"<TICKET>"}
    // Response on success (HTTP 200):
    //   {"accessToken":"...","refreshToken":"...","expiresIn":31536000,
    //    "refreshExpiresIn":...,"tfaKey":"","accessMethod":"ticket",
    //    "loginType":"","firstAppLogin":false}
    // The ticket is single-use and short-lived; any failure here means
    // Studio will re-open the login dialog.
    std::string url  = api_host(region) + "/v1/user-service/user/ticket/" + ticket;
    std::string body = std::string("{\"ticket\":") + obn::json::escape(ticket) + "}";
    auto resp = obn::http::post_json(url, body);
    r.http_status = resp.status_code;
    r.raw_body    = resp.body;
    if (!resp.error.empty()) {
        r.error_message = resp.error;
        return r;
    }
    std::string perr;
    auto root = obn::json::parse(resp.body, &perr);
    if (!root) {
        r.error_message = "bad JSON: " + perr;
        return r;
    }
    fill_auth_fields(*root, r);
    r.ok = !r.access_token.empty();
    if (!r.ok) r.error_message = api_error(*root, resp.status_code);
    return r;
}

AuthResult refresh_token(const std::string& region,
                         const std::string& access,
                         const std::string& refresh)
{
    AuthResult r;
    std::map<std::string, std::string> hdrs;
    if (!access.empty())
        hdrs["Authorization"] = "Bearer " + access;
    // Stock: POST /v1/user-service/user/refreshtoken + Bearer + refreshToken body.
    auto resp = obn::http::post_json(
        api_host(region) + "/v1/user-service/user/refreshtoken",
        refresh_body(refresh),
        hdrs);
    r.http_status = resp.status_code;
    r.raw_body    = resp.body;
    if (!resp.error.empty()) {
        r.error_message = resp.error;
        return r;
    }
    std::string perr;
    auto root = obn::json::parse(resp.body, &perr);
    if (!root) {
        r.error_message = "bad JSON: " + perr;
        return r;
    }
    fill_auth_fields(*root, r);
    r.ok = !r.access_token.empty();
    if (!r.ok) r.error_message = api_error(*root, resp.status_code);
    return r;
}

bool logout(const std::string& region,
            const std::string& access_token,
            const std::string& /*refresh*/)
{
    if (access_token.empty()) return true;
    std::map<std::string, std::string> hdrs{
        {"Authorization", "Bearer " + access_token},
    };
    // Evidence: MITM stock agent 02.08.01.53 — POST …/my/logout → 200
    // empty body. Failure must not block local session clear.
    auto resp = obn::http::post_json(
        api_host(region) + "/v1/user-service/my/logout",
        logout_body(),
        hdrs);
    if (!resp.error.empty()) {
        OBN_WARN("cloud logout: transport %s", resp.error.c_str());
        return false;
    }
    if (resp.status_code < 200 || resp.status_code >= 300) {
        OBN_WARN("cloud logout: http %ld", resp.status_code);
        return false;
    }
    return true;
}

ProfileResult get_profile(const std::string& region,
                          const std::string& access_token)
{
    ProfileResult r;
    std::map<std::string, std::string> hdrs{
        {"Authorization", "Bearer " + access_token},
    };
    auto resp = obn::http::get_json(api_host(region) + "/v1/user-service/my/profile", hdrs);
    r.http_status = resp.status_code;
    r.raw_body    = resp.body;
    if (!resp.error.empty()) {
        r.error_message = resp.error;
        return r;
    }
    if (resp.status_code != 200) {
        r.error_message = "http " + std::to_string(resp.status_code);
        return r;
    }
    std::string perr;
    auto root = obn::json::parse(resp.body, &perr);
    if (!root) { r.error_message = "bad JSON: " + perr; return r; }
    // The profile response looks like:
    //   {"uidStr":"...","name":"...","avatar":"...","account":"...","nickname":"..."}
    // (field names vary slightly across account regions; we accept a few
    // common spellings).
    r.user_id   = root->find("uidStr").as_string();
    if (r.user_id.empty()) {
        auto uid = root->find("uid").as_int(0);
        if (uid != 0) r.user_id = std::to_string(uid);
    }
    r.user_name = root->find("name").as_string();
    r.nick_name = root->find("nickname").as_string();
    if (r.nick_name.empty()) r.nick_name = root->find("nickName").as_string();
    r.avatar    = root->find("avatar").as_string();
    r.account   = root->find("account").as_string();
    // setting.isFirmwareBetaOpen controls whether the cloud firmware
    // endpoint returns beta firmware entries for this user's devices.
    r.firmware_beta_open = root->find("setting.isFirmwareBetaOpen").as_bool();
    {
        auto idv = root->find("identifier");
        if (idv.is_number()) {
            r.has_identifier = true;
            r.identifier = static_cast<int>(idv.as_int(-1));
        } else if (idv.is_string() && !idv.as_string().empty()) {
            try { r.identifier = std::stoi(idv.as_string()); r.has_identifier = true; }
            catch (...) {}
        }
    }
    r.ok = true;
    return r;
}

} // namespace obn::cloud
