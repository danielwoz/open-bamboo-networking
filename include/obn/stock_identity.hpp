#pragma once

// Cloud REST identity rules of the stock Windows plugin that stock_parity
// reproduces: the header order on Bambu hosts, the X-BBL-Executable-info
// document and the app-cert application id.
//
// The formatting and ordering helpers are pure so they can be tested on any
// host; host_executable_info() performs the real Authenticode checks and only
// does so on Windows.
//
// research/06.06-cloud-rest.md#x-bbl-executable-info

#include <string>
#include <utility>
#include <vector>

namespace obn::stock_identity {

// True when this process should present the stock Windows identity: a
// Windows build with obn.conf stock_parity on.
bool windows_parity();

// Lower-case header names in the order the stock Windows plugin puts them on
// the wire for Bambu hosts. X-BBL-Device-ID follows the client headers, and
// X-BBL-Executable-Env is never sent.
const std::vector<std::string>& header_order();

// Stable sort of `headers` into header_order(); unknown headers keep their
// relative order after the known ones.
void sort_headers(std::vector<std::pair<std::string, std::string>>& headers);

// Authenticode facts about one signed module, as the stock plugin reports
// them: dates are UTC "YYYY-MM-DD", hash_value is the lower-case SHA-1
// thumbprint of the signer certificate, serial_number its lower-case hex
// serial, sign_date the countersignature time in local time formatted
// "YYYY-MM-DDTHH:MM:SSZ" (the suffix is literal, not a UTC marker), the
// names are the issuer and subject common names.
struct SignerInfo {
    std::string cert_end_date;
    std::string cert_start_date;
    std::string hash_value;
    std::string issue_name;
    std::string serial_number;
    std::string sign_date;
    std::string subject_name;
};

// Trust state of the host process: the main module (.exe) and the slicer
// library (BambuStudio.dll).
struct HostTrust {
    bool       exe_trusted = false;
    SignerInfo exe_signer;           // meaningful when exe_trusted
    bool       dll_trusted = false;  // false also when the library is not loaded
};

// Stock verify_result codes observed on Windows:
//   "-2"  host .exe not trusted (unsigned); certificate fields "null" plus a
//         timezone field
//   "-32" .exe trusted, BambuStudio.dll not trusted; adds dll_result "-2"
//   "0"   both trusted
// Stock also reports "-7" (certificate fields "null") on a minority of
// requests from a fully signed Studio; its trigger is not known, so it is
// not produced here.
//
// The stock plugin answers print.* publishes from a host that is not "0"
// with "unsigned_studio" and refuses to sign them; this plugin does not
// enforce that.
//
// Keys are emitted in the stock (alphabetical) order.
std::string format_executable_info(const HostTrust& trust,
                                   const std::string& timezone);

// Local time and zone in the stock form, e.g.
// "2026-12-28 01:56:15 UTC+08:00 (W. Australia Standard Time)".
std::string windows_timezone_string();

// Real Authenticode result for this process (WinVerifyTrust on the main
// module and on BambuStudio.dll). Empty on non-Windows builds.
std::string host_executable_info();

// App-cert application id for the cert-status request when no slicer leaf
// certificate is configured. Each OS has its own stock application id; the
// Windows one comes from the OBN_WINDOWS_APP_CERT_ID build setting and is
// empty when that is not set.
std::string windows_app_cert_id();

} // namespace obn::stock_identity
