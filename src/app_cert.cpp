// get_app_cert — fetch the shared application certificate from the Bambu cloud.
// See app_cert.hpp.

#include "obn/app_cert.hpp"

#include "obn/cloud_auth.hpp"
#include "obn/config.hpp"
#include "obn/http_client.hpp"
#include "obn/json_lite.hpp"
#include "obn/log.hpp"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <cstdint>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

namespace obn::appcert {
namespace {

// URL-safe base64 with '=' padding (the encAppKey / aes256 encoding).
std::string b64url(const uint8_t* p, size_t n) {
    static const char T[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string o; o.reserve((n + 2) / 3 * 4);
    size_t i = 0;
    for (; i + 3 <= n; i += 3) {
        uint32_t v = (uint32_t(p[i]) << 16) | (uint32_t(p[i + 1]) << 8) | p[i + 2];
        o += T[(v >> 18) & 63]; o += T[(v >> 12) & 63]; o += T[(v >> 6) & 63]; o += T[v & 63];
    }
    if (n - i == 1) { uint32_t v = uint32_t(p[i]) << 16;
        o += T[(v >> 18) & 63]; o += T[(v >> 12) & 63]; o += "=="; }
    else if (n - i == 2) { uint32_t v = (uint32_t(p[i]) << 16) | (uint32_t(p[i + 1]) << 8);
        o += T[(v >> 18) & 63]; o += T[(v >> 12) & 63]; o += T[(v >> 6) & 63]; o += "="; }
    return o;
}

struct BioDel    { void operator()(BIO* b)            const { BIO_free(b); } };
struct PkeyDel   { void operator()(EVP_PKEY* p)       const { EVP_PKEY_free(p); } };
struct PctxDel   { void operator()(EVP_PKEY_CTX* p)   const { EVP_PKEY_CTX_free(p); } };
struct CctxDel   { void operator()(EVP_CIPHER_CTX* p) const { EVP_CIPHER_CTX_free(p); } };
struct X509Del   { void operator()(X509* p)           const { X509_free(p); } };

// AES-256-GCM seal -> nonce(12) | ciphertext | tag(16).
bool gcm_seal(const uint8_t K[32], const uint8_t nonce[12], const std::string& pt, std::string& out) {
    std::unique_ptr<EVP_CIPHER_CTX, CctxDel> c(EVP_CIPHER_CTX_new());
    if (!c) return false;
    if (EVP_EncryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) return false;
    if (EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1) return false;
    if (EVP_EncryptInit_ex(c.get(), nullptr, nullptr, K, nonce) != 1) return false;
    std::vector<uint8_t> ct(pt.size() + 16);
    int len = 0, ctlen = 0;
    if (EVP_EncryptUpdate(c.get(), ct.data(), &len, (const uint8_t*)pt.data(), (int)pt.size()) != 1) return false;
    ctlen = len;
    if (EVP_EncryptFinal_ex(c.get(), ct.data() + ctlen, &len) != 1) return false;
    ctlen += len;
    uint8_t tag[16];
    if (EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) return false;
    out.assign((const char*)nonce, 12);
    out.append((const char*)ct.data(), (size_t)ctlen);
    out.append((const char*)tag, 16);
    return true;
}

// RSA PKCS#1 v1.5 public-encrypt K to the cloud wrap key -> one key-sized block.
bool rsa_wrap(const std::string& wrap_key_pem, const uint8_t K[32], std::string& out) {
    std::unique_ptr<BIO, BioDel> bio(BIO_new_mem_buf(wrap_key_pem.data(), (int)wrap_key_pem.size()));
    if (!bio) return false;
    std::unique_ptr<EVP_PKEY, PkeyDel> pub(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
    if (!pub) return false;
    std::unique_ptr<EVP_PKEY_CTX, PctxDel> ctx(EVP_PKEY_CTX_new(pub.get(), nullptr));
    if (!ctx || EVP_PKEY_encrypt_init(ctx.get()) != 1) return false;
    if (EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PADDING) != 1) return false;
    size_t outlen = 0;
    if (EVP_PKEY_encrypt(ctx.get(), nullptr, &outlen, K, 32) != 1) return false;
    out.resize(outlen);
    if (EVP_PKEY_encrypt(ctx.get(), (uint8_t*)out.data(), &outlen, K, 32) != 1) return false;
    out.resize(outlen);
    return true;
}

// The cloud wrap key: config::server_wrap_key_pem, overridable per-run with
// BBL_SERVER_WRAP_KEY_PEM (inline PEM). Empty disables the fetch.
std::string wrap_key_pem() {
    if (const char* e = std::getenv("BBL_SERVER_WRAP_KEY_PEM")) if (e[0]) return e;
    return obn::config::current().server_wrap_key_pem;
}

}  // namespace

std::string cert_id_from_pem(const std::string& pem) {
    std::unique_ptr<BIO, BioDel> bio(BIO_new_mem_buf(pem.data(), (int)pem.size()));
    if (!bio) return {};
    std::unique_ptr<X509, X509Del> x(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
    if (!x) return {};
    const ASN1_INTEGER* s = X509_get0_serialNumber(x.get());
    const int slen = s ? ASN1_STRING_length(s) : 0;
    const unsigned char* sdata = s ? ASN1_STRING_get0_data(s) : nullptr;
    if (slen <= 0 || !sdata) return {};
    int n = slen < 4 ? slen : 4;
    static const char H[] = "0123456789abcdef";
    std::string id;
    for (int i = 0; i < n; ++i) { id += H[(sdata[i] >> 4) & 0xF]; id += H[sdata[i] & 0xF]; }
    return id;
}

AppCert parse_cert_reply(const std::string& body) {
    AppCert r;
    std::string perr;
    auto root = obn::json::parse(body, &perr);
    if (!root) { r.error = "bad JSON: " + perr; return r; }
    if (root->find("code").as_int(0) != 0) {
        r.error = "cloud code=" + std::to_string(root->find("code").as_int()) + " " +
                  root->find("message").as_string();
        return r;
    }
    r.cert_pem     = root->find("cert").as_string();
    r.key_blob_b64 = root->find("key").as_string();
    auto crlv = root->find("crl");
    r.crl = (crlv.is_array() && !crlv.as_array().empty()) ? crlv.as_array()[0].as_string()
                                                          : crlv.as_string();
    if (r.cert_pem.empty()) { r.error = "reply has no cert"; return r; }
    r.cert_id = cert_id_from_pem(r.cert_pem);
    r.ok = true;
    return r;
}

AppCert fetch(const std::string& api_host, const std::string& access_token,
              const std::string& user_id, const std::string& app_identity) {
    AppCert r;
    if (access_token.empty() || app_identity.empty()) { r.error = "missing token or app_identity"; return r; }
    const std::string wrap_pem = wrap_key_pem();
    if (wrap_pem.empty()) { r.error = "no server wrap key configured"; return r; }

    uint8_t K[32], nonce[12];
    if (RAND_bytes(K, 32) != 1 || RAND_bytes(nonce, 12) != 1) { r.error = "RAND_bytes failed"; return r; }

    std::string sealed;
    if (!gcm_seal(K, nonce, app_identity, sealed)) { r.error = "AES-256-GCM failed"; return r; }
    const std::string encAppKey = b64url((const uint8_t*)sealed.data(), sealed.size());

    std::string wrapped;
    if (!rsa_wrap(wrap_pem, K, wrapped)) { r.error = "RSA wrap failed"; return r; }
    const std::string aes256 = b64url((const uint8_t*)wrapped.data(), wrapped.size());

    obn::http::Request req;
    req.method = obn::http::Method::GET;
    req.url    = api_host + "/v1/iot-service/api/user/applications/" +
                 obn::http::url_encode(encAppKey) + "/cert?aes256=" +
                 obn::http::url_encode(aes256) + "&ver=1";
    // Reuse the cloud REST identity block; the cert call carries no body and no
    // per-request client id.
    auto hdrs = obn::cloud::bbl_headers(access_token, user_id);
    hdrs.erase("Content-Type");
    hdrs.erase("X-BBL-Client-ID");
    req.headers = std::move(hdrs);

    auto resp = obn::http::perform(req);
    r.http_status = resp.status_code;
    if (!resp.error.empty())      { r.error = "transport: " + resp.error; return r; }
    if (resp.status_code != 200)  { r.error = "http " + std::to_string(resp.status_code); return r; }

    AppCert parsed = parse_cert_reply(resp.body);
    parsed.http_status = resp.status_code;
    if (parsed.ok)
        OBN_INFO("get_app_cert: ok cert_id=%s (%zu B cert, key blob %zu B)",
                 parsed.cert_id.c_str(), parsed.cert_pem.size(), parsed.key_blob_b64.size());
    return parsed;
}

#ifdef OBN_TESTING
std::string test_b64url(const std::string& in) {
    return b64url(reinterpret_cast<const uint8_t*>(in.data()), in.size());
}
#endif

}  // namespace obn::appcert
