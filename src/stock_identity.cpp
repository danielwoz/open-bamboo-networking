#include "obn/stock_identity.hpp"

#include "obn/config.hpp"
#include "obn/json_lite.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <mutex>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#  include <softpub.h>
#  include <wincrypt.h>
#  include <wintrust.h>
#endif

namespace obn::stock_identity {

namespace {

std::string lower(std::string s)
{
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string or_null(const std::string& v)
{
    return v.empty() ? std::string("null") : v;
}

} // namespace

bool windows_parity()
{
#if defined(_WIN32)
    return obn::config::current().stock_parity;
#else
    return false;
#endif
}

const std::vector<std::string>& header_order()
{
    // The stock plugin writes User-Agent and Authorization first, then its
    // header map in byte order (upper-case X-BBL-* before the lower-case
    // names), and Content-Type last.
    static const std::vector<std::string> order = {
        "user-agent", "authorization",
        "x-bbl-agent-os-type", "x-bbl-agent-version",
        "x-bbl-client-id", "x-bbl-client-name", "x-bbl-client-type",
        "x-bbl-client-version", "x-bbl-device-id",
        "x-bbl-executable-info",
        "x-bbl-language", "x-bbl-os-type", "x-bbl-os-version",
        "accept", "user-id", "x-bbl-app-certification-id",
        "x-bbl-device-security-sign", "content-type"};
    return order;
}

void sort_headers(std::vector<std::pair<std::string, std::string>>& headers)
{
    const auto& order = header_order();
    auto rank = [&order](const std::string& k) -> std::size_t {
        const std::string lk = lower(k);
        for (std::size_t i = 0; i < order.size(); ++i)
            if (lk == order[i]) return i;
        return order.size();
    };
    std::stable_sort(headers.begin(), headers.end(),
                     [&](const auto& a, const auto& b) { return rank(a.first) < rank(b.first); });
}

std::string format_executable_info(const HostTrust& trust, const std::string& timezone)
{
    std::string out = "{";
    auto field = [&out](const char* k, const std::string& v) {
        if (out.size() > 1) out += ",";
        out += "\"";
        out += k;
        out += "\":";
        out += obn::json::escape(v);
    };
    if (!trust.exe_trusted) {
        field("cert_end_date", "null");
        field("cert_start_date", "null");
        field("hash_value", "null");
        field("issue_name", "null");
        field("serial_number", "null");
        field("sign_date", "null");
        field("subject_name", "null");
        field("timezone", timezone);
        field("verify_result", "-2");
        out += "}";
        return out;
    }
    const SignerInfo& s = trust.exe_signer;
    field("cert_end_date", or_null(s.cert_end_date));
    field("cert_start_date", or_null(s.cert_start_date));
    if (!trust.dll_trusted) field("dll_result", "-2");
    field("hash_value", or_null(s.hash_value));
    field("issue_name", or_null(s.issue_name));
    field("serial_number", or_null(s.serial_number));
    field("sign_date", or_null(s.sign_date));
    field("subject_name", or_null(s.subject_name));
    field("verify_result", trust.dll_trusted ? "0" : "-32");
    out += "}";
    return out;
}

#if defined(_WIN32)

namespace {

std::string narrow(const wchar_t* w)
{
    if (!w || !*w) return {};
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string s(static_cast<std::size_t>(n - 1), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w, -1, &s[0], n, nullptr, nullptr);
    return s;
}

// with_time: the timestamp in local time, printed with a "Z" suffix as stock
// does; otherwise the UTC date.
std::string utc_date(const FILETIME& ft, bool with_time)
{
    SYSTEMTIME st{};
    if (with_time) {
        SYSTEMTIME utc{};
        if (!::FileTimeToSystemTime(&ft, &utc) ||
            !::SystemTimeToTzSpecificLocalTime(nullptr, &utc, &st))
            return {};
    } else if (!::FileTimeToSystemTime(&ft, &st)) {
        return {};
    }
    char buf[32];
    if (with_time)
        std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02uZ",
                      st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    else
        std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u", st.wYear, st.wMonth, st.wDay);
    return buf;
}

std::string cert_name(PCCERT_CONTEXT cert, DWORD flags)
{
    wchar_t buf[512] = {0};
    const DWORD n = ::CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, flags,
                                         nullptr, buf, 512);
    return n > 1 ? narrow(buf) : std::string{};
}

std::string hex_lower(const BYTE* p, DWORD n, bool reverse)
{
    static const char* hx = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (DWORD i = 0; i < n; ++i) {
        const BYTE b = reverse ? p[n - 1 - i] : p[i];
        out += hx[b >> 4];
        out += hx[b & 0xf];
    }
    return out;
}

// WinVerifyTrust on one file; on success fills the signer certificate facts.
bool verify_file(const std::wstring& path, SignerInfo* signer)
{
    WINTRUST_FILE_INFO file{};
    file.cbStruct = sizeof(file);
    file.pcwszFilePath = path.c_str();
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &file;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    const LONG rc = ::WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wd);
    bool ok = rc == ERROR_SUCCESS;
    if (ok && signer) {
        CRYPT_PROVIDER_DATA* prov = ::WTHelperProvDataFromStateData(wd.hWVTStateData);
        CRYPT_PROVIDER_SGNR* sgnr = prov ? ::WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0) : nullptr;
        CRYPT_PROVIDER_CERT* pc = sgnr ? ::WTHelperGetProvCertFromChain(sgnr, 0) : nullptr;
        if (pc && pc->pCert) {
            PCCERT_CONTEXT cert = pc->pCert;
            signer->cert_start_date = utc_date(cert->pCertInfo->NotBefore, false);
            signer->cert_end_date = utc_date(cert->pCertInfo->NotAfter, false);
            BYTE sha1[20];
            DWORD len = sizeof(sha1);
            if (::CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, sha1, &len))
                signer->hash_value = hex_lower(sha1, len, false);
            // CRYPT_INTEGER_BLOB serials are little-endian.
            signer->serial_number = hex_lower(cert->pCertInfo->SerialNumber.pbData,
                                              cert->pCertInfo->SerialNumber.cbData, true);
            signer->subject_name = cert_name(cert, 0);
            signer->issue_name = cert_name(cert, CERT_NAME_ISSUER_FLAG);
            // With a countersignature the provider verifies the signer as of
            // the timestamp time.
            if (sgnr->csCounterSigners > 0)
                signer->sign_date = utc_date(sgnr->sftVerifyAsOf, true);
        }
    }
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    ::WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wd);
    return ok;
}

std::wstring module_path(HMODULE m)
{
    std::wstring buf(32768, L'\0');
    const DWORD n = ::GetModuleFileNameW(m, &buf[0], static_cast<DWORD>(buf.size()));
    if (n == 0 || n >= buf.size()) return {};
    buf.resize(n);
    return buf;
}

HostTrust compute_host_trust()
{
    HostTrust t;
    const std::wstring exe = module_path(nullptr);
    if (!exe.empty()) t.exe_trusted = verify_file(exe, &t.exe_signer);
    if (t.exe_trusted) {
        // A host without BambuStudio.dll loaded is treated like one whose
        // library is not trusted.
        if (HMODULE dll = ::GetModuleHandleW(L"BambuStudio.dll")) {
            const std::wstring p = module_path(dll);
            t.dll_trusted = !p.empty() && verify_file(p, nullptr);
        }
    }
    return t;
}

} // namespace

std::string windows_timezone_string()
{
    TIME_ZONE_INFORMATION tzi{};
    const DWORD id = ::GetTimeZoneInformation(&tzi);
    long bias = tzi.Bias;
    const wchar_t* name = tzi.StandardName;
    if (id == TIME_ZONE_ID_DAYLIGHT) {
        bias += tzi.DaylightBias;
        name = tzi.DaylightName;
    } else {
        bias += tzi.StandardBias;
    }
    SYSTEMTIME lt{};
    ::GetLocalTime(&lt);
    const long offset = -bias;  // minutes east of UTC
    const long a = offset < 0 ? -offset : offset;
    char buf[96];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u UTC%c%02ld:%02ld",
                  lt.wYear, lt.wMonth, lt.wDay, lt.wHour, lt.wMinute, lt.wSecond,
                  offset < 0 ? '-' : '+', a / 60, a % 60);
    std::string out = buf;
    const std::string n = narrow(name);
    if (!n.empty()) out += " (" + n + ")";
    return out;
}

std::string host_executable_info()
{
    static std::once_flag once;
    static HostTrust trust;
    std::call_once(once, [] { trust = compute_host_trust(); });
    return format_executable_info(trust, trust.exe_trusted ? std::string{}
                                                           : windows_timezone_string());
}

#else

std::string windows_timezone_string()
{
    return {};
}

std::string host_executable_info()
{
    return {};
}

#endif

std::string windows_app_cert_id()
{
#ifdef OBN_WINDOWS_APP_CERT_ID
    return OBN_WINDOWS_APP_CERT_ID;
#else
    return {};
#endif
}

} // namespace obn::stock_identity
