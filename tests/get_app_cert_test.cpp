// Tests for the get_app_cert decode path (obn::appcert). Hermetic: it builds a
// synthetic certificate in memory and checks the URL-safe base64 encoder, the
// cert-id derivation and the reply parser without touching the network.
//
// When BBL_TEST_TOKEN and BBL_TEST_APPID are set it additionally performs one
// read-only authenticated fetch against the cloud (the same request the stock
// plugin's cert call makes). No secret is compiled in.
//   BBL_TEST_TOKEN  cloud Bearer token   (enables the live fetch)
//   BBL_TEST_APPID  app_identity string
//   BBL_TEST_UID    account uid          (optional)
//   BBL_TEST_API    api host             (default https://api.bambulab.com)

#include "obn/app_cert.hpp"

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace obn::appcert {
std::string test_b64url(const std::string& in);
}

static int g_failures = 0;

#define CHECK(cond, msg)                                                        \
    do {                                                                        \
        if (!(cond)) {                                                          \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__);\
            ++g_failures;                                                       \
        }                                                                       \
    } while (0)

// Build a self-signed certificate with a fixed serial and return its PEM.
static std::string make_cert_with_serial(const std::vector<uint8_t>& serial)
{
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    EVP_PKEY_keygen_init(pctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048);
    EVP_PKEY_keygen(pctx, &pkey);
    EVP_PKEY_CTX_free(pctx);

    X509* x = X509_new();
    X509_set_version(x, 2);

    BIGNUM* bn = BN_bin2bn(serial.data(), static_cast<int>(serial.size()), nullptr);
    ASN1_INTEGER* ai = ASN1_INTEGER_new();
    BN_to_ASN1_INTEGER(bn, ai);
    X509_set_serialNumber(x, ai);
    ASN1_INTEGER_free(ai);
    BN_free(bn);

    X509_gmtime_adj(X509_getm_notBefore(x), 0);
    X509_gmtime_adj(X509_getm_notAfter(x), 3600);
    X509_set_pubkey(x, pkey);

    X509_NAME* name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("app-cert-test"),
                               -1, -1, 0);
    X509_set_issuer_name(x, name);
    X509_sign(x, pkey, EVP_sha256());

    BIO* bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(bio, x);
    char* data = nullptr;
    long n = BIO_get_mem_data(bio, &data);
    std::string pem(data, static_cast<size_t>(n));

    BIO_free(bio);
    X509_free(x);
    EVP_PKEY_free(pkey);
    return pem;
}

int main()
{
    using namespace obn::appcert;

    // URL-safe base64, with padding and the two url-safe substitutions.
    CHECK(test_b64url("") == "", "b64url empty");
    CHECK(test_b64url("f") == "Zg==", "b64url one byte");
    CHECK(test_b64url("fo") == "Zm8=", "b64url two bytes");
    CHECK(test_b64url("foo") == "Zm9v", "b64url three bytes");
    CHECK(test_b64url("foob") == "Zm9vYg==", "b64url four bytes");
    CHECK(test_b64url(std::string("\xff\xff\xff", 3)) == "____", "b64url index 63");
    CHECK(test_b64url(std::string("\xfb\xef\xbe", 3)) == "----", "b64url index 62");

    // cert_id is the lower-hex of the first four serial bytes.
    {
        const std::vector<uint8_t> serial = {0x4a, 0x63, 0x19, 0x4e, 0x12, 0x34, 0x56, 0x78};
        const std::string pem = make_cert_with_serial(serial);
        CHECK(cert_id_from_pem(pem) == "4a63194e", "cert_id four-byte prefix");
    }
    {
        // Short serial: fewer than four bytes encodes all of them.
        const std::vector<uint8_t> serial = {0x01, 0x7f};
        const std::string pem = make_cert_with_serial(serial);
        CHECK(cert_id_from_pem(pem) == "017f", "cert_id short serial");
    }
    CHECK(cert_id_from_pem("not a cert").empty(), "cert_id rejects junk");

    // Reply parsing.
    {
        const std::vector<uint8_t> serial = {0xde, 0xad, 0xbe, 0xef};
        const std::string pem = make_cert_with_serial(serial);
        // JSON-escape the PEM newlines.
        std::string esc;
        for (char c : pem) { if (c == '\n') esc += "\\n"; else esc += c; }
        const std::string body =
            "{\"code\":0,\"cert\":\"" + esc + "\",\"crl\":\"CRLDATA\",\"key\":\"S0VZ\"}";
        AppCert r = parse_cert_reply(body);
        CHECK(r.ok, "parse_cert_reply ok");
        CHECK(r.cert_id == "deadbeef", "parse_cert_reply cert_id");
        CHECK(r.crl == "CRLDATA", "parse_cert_reply crl");
        CHECK(r.key_blob_b64 == "S0VZ", "parse_cert_reply key blob verbatim");
    }
    {
        AppCert r = parse_cert_reply("{\"code\":101,\"message\":\"outdated\"}");
        CHECK(!r.ok, "parse_cert_reply rejects error code");
    }
    {
        AppCert r = parse_cert_reply("{\"code\":0}");
        CHECK(!r.ok, "parse_cert_reply rejects missing cert");
    }

    // fetch() is a no-op without a configured wrap key (feature off by default).
    {
        AppCert r = fetch("https://api.bambulab.com", "tok", "", "ident");
        CHECK(!r.ok, "fetch disabled without wrap key");
    }

    // Optional live check.
    const char* tok   = std::getenv("BBL_TEST_TOKEN");
    const char* ident = std::getenv("BBL_TEST_APPID");
    if (tok && tok[0] && ident && ident[0]) {
        const char* api = std::getenv("BBL_TEST_API");
        const char* uid = std::getenv("BBL_TEST_UID");
        AppCert r = fetch(api && api[0] ? api : "https://api.bambulab.com",
                          tok, uid ? uid : "", ident);
        std::printf("live get_app_cert: ok=%d http=%ld cert_id=%s err=%s\n",
                    static_cast<int>(r.ok), r.http_status, r.cert_id.c_str(), r.error.c_str());
        CHECK(r.ok, "live get_app_cert fetch");
    } else {
        std::printf("live get_app_cert: skipped (set BBL_TEST_TOKEN and BBL_TEST_APPID)\n");
    }

    if (g_failures == 0) std::printf("get_app_cert_test: all checks passed\n");
    return g_failures == 0 ? 0 : 1;
}
