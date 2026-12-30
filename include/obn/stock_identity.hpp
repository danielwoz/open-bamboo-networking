#pragma once

// Cloud REST identity rules of the stock Windows plugin that stock_parity
// reproduces: the header order on Bambu hosts and the app-cert application
// id.
//
// The ordering helpers are pure so they can be tested on any host.
//
// research/06.06-cloud-rest.md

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

// App-cert application id for the cert-status request when no slicer leaf
// certificate is configured. Each OS has its own stock application id; the
// Windows one comes from the OBN_WINDOWS_APP_CERT_ID build setting and is
// empty when that is not set.
std::string windows_app_cert_id();

} // namespace obn::stock_identity
