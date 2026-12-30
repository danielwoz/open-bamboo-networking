#include "obn/stock_identity.hpp"

#include "obn/config.hpp"

#include <algorithm>
#include <cctype>

namespace obn::stock_identity {

namespace {

std::string lower(std::string s)
{
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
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

std::string windows_app_cert_id()
{
#ifdef OBN_WINDOWS_APP_CERT_ID
    return OBN_WINDOWS_APP_CERT_ID;
#else
    return {};
#endif
}

} // namespace obn::stock_identity
