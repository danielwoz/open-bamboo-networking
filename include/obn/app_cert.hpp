#pragma once

// get_app_cert — fetch the shared "application" certificate, CRL and wrapped
// private key that the Bambu cloud verifies create_task against (distinct from
// the slicer key). The request wraps a fresh symmetric key K to the cloud's RSA
// public key and GCM-encrypts the application identity into the URL; the cloud
// replies with the application certificate (plaintext PEM), its CRL, and the
// application private key (still wrapped).
//
// This is the legacy /cert?aes256= request shape. Current stock plugins fetch
// the same material from the /status endpoint instead (src/cloud_auth.cpp), so
// this path is disabled unless an application identity and a cloud wrap key are
// configured. See config::app_identity / config::server_wrap_key_pem and
// research/10.02-secrets.md.

#include <string>

namespace obn::appcert {

struct AppCert {
    bool         ok = false;
    long         http_status = 0;
    std::string  error;
    std::string  cert_pem;       // the application certificate (plaintext PEM from the reply)
    std::string  crl;            // the application CRL (plaintext PEM from the reply)
    std::string  cert_id;        // lower-hex of the leading serial bytes -> x-bbl-app-certification-id
    std::string  key_blob_b64;   // the "key" field verbatim: application private key, still wrapped
};

// Perform get_app_cert.
//   api_host      e.g. "https://api.bambulab.com"
//   access_token  cloud Bearer token
//   user_id       account uid (may be empty)
//   app_identity  application-identity string the cert API expects; selects
//                 which application certificate to issue. Empty disables the
//                 fetch (see config::app_identity).
AppCert fetch(const std::string& api_host,
              const std::string& access_token,
              const std::string& user_id,
              const std::string& app_identity);

// Parse a get_app_cert reply body into an AppCert (cert/crl/key + derived
// cert_id). Exposed so the decode path can be exercised with synthetic input.
AppCert parse_cert_reply(const std::string& body);

// lower-hex of the leading serial bytes of a certificate PEM (the
// x-bbl-app-certification-id value). Empty when the PEM does not parse.
std::string cert_id_from_pem(const std::string& pem);

}  // namespace obn::appcert
