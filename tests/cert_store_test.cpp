#include "obn/cert_store.hpp"
#include "obn/config.hpp"
#include "lan_mocks.hpp"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <chrono>
#include <csignal>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

namespace fs = std::filesystem;

namespace obn::config {
    Settings& test_settings();
    std::string& test_dir();
}

#define CHECK(cond) do {                                                    \
    if (!(cond)) {                                                          \
        std::cerr << "FAIL " << __FILE__ << ":" << __LINE__                \
                  << ": " #cond "\n";                                       \
        return 1;                                                           \
    }                                                                       \
} while (0)

static EVP_PKEY* gen_key()
{
    return EVP_RSA_gen(2048);
}

static std::string make_self_signed_cert_pem(EVP_PKEY* key, const char* cn)
{
    X509* cert = X509_new();
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_NAME* name = X509_NAME_new();
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(cn),
                               -1, -1, 0);
    X509_set_subject_name(cert, name);
    X509_set_issuer_name(cert, name);
    X509_NAME_free(name);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
    X509_set_pubkey(cert, key);
    X509_sign(cert, key, EVP_sha256());

    BIO* bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(bio, cert);
    char* data = nullptr;
    long len = BIO_get_mem_data(bio, &data);
    std::string pem(data, len);
    BIO_free(bio);
    X509_free(cert);
    return pem;
}

static void write_file(const fs::path& p, const std::string& content)
{
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << content;
}

int main()
{
    std::signal(SIGPIPE, SIG_IGN);
    fs::path test_root = fs::temp_directory_path() /
        ("obn_cert_test_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    fs::create_directories(test_root / "certs");
    obn::config::test_dir() = test_root.string();

    EVP_PKEY* key_A = gen_key();
    EVP_PKEY* key_B = gen_key();
    CHECK(key_A && key_B);
    CHECK(EVP_PKEY_eq(key_A, key_B) == 0); // keys differ

    std::string pem_A = make_self_signed_cert_pem(key_A, "DeviceA");
    std::string pem_B = make_self_signed_cert_pem(key_B, "DeviceB");
    CHECK(!pem_A.empty() && !pem_B.empty());

    // -----------------------------------------------------------------------
    // Test 1: Cold-start disk fallback loads from config_dir/certs/<dev>.pem
    // -----------------------------------------------------------------------
    {
        const std::string dev1 = "DEV_COLD_START";
        fs::path p1 = obn::cert_store::device_cert_path(obn::config::dir(), dev1);
        write_file(p1, pem_A);

        EVP_PKEY* loaded = obn::cert_store::get_printer_pub_key(dev1);
        CHECK(loaded != nullptr);
        CHECK(EVP_PKEY_eq(loaded, key_A) == 1);
        EVP_PKEY_free(loaded);

        obn::cert_store::forget_printer(dev1);
    }

    // -----------------------------------------------------------------------
    // Test 2: In-memory authoritative key is NOT clobbered by cert on disk
    // -----------------------------------------------------------------------
    {
        const std::string dev2 = "DEV_AUTHORITATIVE";
        fs::path p2 = obn::cert_store::device_cert_path(obn::config::dir(), dev2);
        write_file(p2, pem_B); // Disk has B

        // In-memory gets authoritative device cert A (e.g. from app_cert_install)
        CHECK(obn::cert_store::set_printer_pub_key_from_cert_pem(dev2, pem_A));

        // Connect/reconnect calls prime_pub_key_from_cert_file with disk cert B
        CHECK(obn::cert_store::prime_pub_key_from_cert_file(dev2, p2.string()));

        // In-memory A must win; disk B must NOT clobber A
        EVP_PKEY* k = obn::cert_store::get_printer_pub_key(dev2);
        CHECK(k != nullptr);
        CHECK(EVP_PKEY_eq(k, key_A) == 1);
        CHECK(EVP_PKEY_eq(k, key_B) == 0);
        EVP_PKEY_free(k);

        obn::cert_store::forget_printer(dev2);
    }

    // -----------------------------------------------------------------------
    // Test 3: Unparseable/corrupt disk file does not destroy good in-memory
    // key (the cached key short-circuits before the file is even opened)
    // -----------------------------------------------------------------------
    {
        const std::string dev3 = "DEV_CORRUPT_DISK";
        CHECK(obn::cert_store::set_printer_pub_key_from_cert_pem(dev3, pem_A));

        fs::path p3 = obn::cert_store::device_cert_path(obn::config::dir(), dev3);
        write_file(p3, "-----BEGIN CERTIFICATE-----\ncorrupted_data_truncated\n");

        EVP_PKEY* k = obn::cert_store::get_printer_pub_key(dev3);
        CHECK(k != nullptr);
        CHECK(EVP_PKEY_eq(k, key_A) == 1);
        EVP_PKEY_free(k);

        obn::cert_store::forget_printer(dev3);
    }

    // -----------------------------------------------------------------------
    // Test 4: Negative cache suppresses repeat stat, clears on set
    // -----------------------------------------------------------------------
    {
        const std::string dev4 = "DEV_NEG_CACHE";
        fs::path p4 = obn::cert_store::device_cert_path(obn::config::dir(), dev4);

        // No cert in memory, no file on disk -> null, enters negative cache
        CHECK(obn::cert_store::get_printer_pub_key(dev4) == nullptr);

        // Writing file now should NOT immediately be picked up due to negative cache TTL
        write_file(p4, pem_A);
        CHECK(obn::cert_store::get_printer_pub_key(dev4) == nullptr);

        // set_printer_pub_key_from_cert_pem clears negative cache
        CHECK(obn::cert_store::set_printer_pub_key_from_cert_pem(dev4, pem_A));
        EVP_PKEY* k = obn::cert_store::get_printer_pub_key(dev4);
        CHECK(k != nullptr);
        CHECK(EVP_PKEY_eq(k, key_A) == 1);
        EVP_PKEY_free(k);

        obn::cert_store::forget_printer(dev4);
    }

    // -----------------------------------------------------------------------
    // Test 5: Cold start with an unparseable cert on disk yields no key, and
    // the failed parse is remembered just like a missing file
    // -----------------------------------------------------------------------
    {
        const std::string dev5 = "DEV_CORRUPT_COLD";
        fs::path p5 = obn::cert_store::device_cert_path(obn::config::dir(), dev5);
        write_file(p5, "-----BEGIN CERTIFICATE-----\nnot_base64_at_all\n");

        CHECK(obn::cert_store::get_printer_pub_key(dev5) == nullptr);

        // A cert appearing on disk inside the TTL is not picked up; the writers
        // that matter (capture_peer_cert_pem, app_cert_install) drop the
        // remembered miss themselves, and so does forget_printer.
        write_file(p5, pem_A);
        CHECK(obn::cert_store::get_printer_pub_key(dev5) == nullptr);

        obn::cert_store::forget_printer(dev5);
        EVP_PKEY* k = obn::cert_store::get_printer_pub_key(dev5);
        CHECK(k != nullptr);
        CHECK(EVP_PKEY_eq(k, key_A) == 1);
        EVP_PKEY_free(k);

        obn::cert_store::forget_printer(dev5);
    }

    // -----------------------------------------------------------------------
    // Test 6: Without a config dir there is nowhere to look, so the miss must
    // not be remembered — the next lookup once the dir is known has to succeed
    // -----------------------------------------------------------------------
    {
        const std::string dev6  = "DEV_NO_CONFIG_DIR";
        const std::string saved = obn::config::dir();
        write_file(obn::cert_store::device_cert_path(saved, dev6), pem_A);

        obn::config::test_dir().clear();
        CHECK(obn::cert_store::get_printer_pub_key(dev6) == nullptr);
        obn::config::test_dir() = saved;

        EVP_PKEY* k = obn::cert_store::get_printer_pub_key(dev6);
        CHECK(k != nullptr);
        CHECK(EVP_PKEY_eq(k, key_A) == 1);
        EVP_PKEY_free(k);

        obn::cert_store::forget_printer(dev6);
    }

    // -----------------------------------------------------------------------
    // Test 7: ensure_parent_dir, capture_peer_cert_pem, PEM parse failures
    // -----------------------------------------------------------------------
    {
        CHECK(obn::cert_store::ensure_parent_dir((test_root / "new" / "sub" / "file.pem").string()));
        CHECK(obn::cert_store::ensure_parent_dir("file.pem"));  // no parent
        fs::path blocker = test_root / "parent_is_file";
        write_file(blocker, "x");
        CHECK(!obn::cert_store::ensure_parent_dir((blocker / "child.pem").string()));

        CHECK(!obn::cert_store::set_printer_pub_key_from_cert_pem("", pem_A));
        CHECK(!obn::cert_store::set_printer_pub_key_from_cert_pem("DEV_EMPTY", ""));
        CHECK(!obn::cert_store::set_printer_pub_key_from_cert_pem("DEV_BAD_PEM", "not a pem"));

        obn::cert_store::set_printer_pub_key("DEV_NULL", nullptr);
        CHECK(obn::cert_store::get_printer_pub_key("DEV_NULL") == nullptr);

        // Duplicate set_printer_pub_key keeps the existing entry.
        CHECK(obn::cert_store::set_printer_pub_key_from_cert_pem("DEV_DUP", pem_A));
        obn::cert_store::set_printer_pub_key("DEV_DUP", key_B);
        EVP_PKEY* dup = obn::cert_store::get_printer_pub_key("DEV_DUP");
        CHECK(dup != nullptr);
        CHECK(EVP_PKEY_eq(dup, key_A) == 1);
        EVP_PKEY_free(dup);
        obn::cert_store::forget_printer("DEV_DUP");

        // prime_pub_key_from_cert_file failures.
        CHECK(!obn::cert_store::prime_pub_key_from_cert_file(
            "DEV_PRIME_MISSING", (test_root / "no-such.pem").string()));
        fs::path badp = test_root / "bad-cert.pem";
        write_file(badp, "-----BEGIN CERTIFICATE-----\ncorrupt\n");
        CHECK(!obn::cert_store::prime_pub_key_from_cert_file("DEV_PRIME_BAD", badp.string()));

        // capture_peer_cert_pem: TCP failure, handshake failure, out-dir failure,
        // and success against a TLS mock.
        CHECK(!obn::cert_store::capture_peer_cert_pem(
            "127.0.0.1", 1, 500, (test_root / "unused.pem").string()));

        std::string cert_pem, key_pem;
        CHECK(lanmock::make_self_signed(cert_pem, key_pem));
        fs::path mock_cert = test_root / "mock-server.crt";
        fs::path mock_key  = test_root / "mock-server.key";
        write_file(mock_cert, cert_pem);
        write_file(mock_key, key_pem);
        lanmock::FtpsMock mock(mock_cert.string(), mock_key.string());
        CHECK(mock.port() > 0);

        fs::path captured = test_root / "certs" / "captured.pem";
        CHECK(obn::cert_store::capture_peer_cert_pem(
            "127.0.0.1", mock.port(), 2000, captured.string(), "DEV_CAPTURE"));
        CHECK(fs::exists(captured));
        EVP_PKEY* cap_key = obn::cert_store::get_printer_pub_key("DEV_CAPTURE");
        CHECK(cap_key != nullptr);
        EVP_PKEY_free(cap_key);
        obn::cert_store::forget_printer("DEV_CAPTURE");

        fs::path captured_no_sni = test_root / "certs" / "captured-no-sni.pem";
        CHECK(obn::cert_store::capture_peer_cert_pem(
            "127.0.0.1", mock.port(), 2000, captured_no_sni.string(), ""));
        CHECK(fs::exists(captured_no_sni));

        // Parent path is a regular file -> write cannot succeed.
        CHECK(!obn::cert_store::capture_peer_cert_pem(
            "127.0.0.1", mock.port(), 2000, (blocker / "child.pem").string(), "DEV_FAIL"));
        // Plain TCP listener that closes without completing TLS -> handshake failure.
        {
            int lfd = -1, lport = 0;
            lfd = ::socket(AF_INET, SOCK_STREAM, 0);
            CHECK(lfd >= 0);
            int one = 1;
            ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            a.sin_port = 0;
            CHECK(::bind(lfd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
            socklen_t sl = sizeof a;
            CHECK(::getsockname(lfd, reinterpret_cast<sockaddr*>(&a), &sl) == 0);
            lport = ntohs(a.sin_port);
            CHECK(::listen(lfd, 4) == 0);
            std::thread closer([lfd] {
                int c = ::accept(lfd, nullptr, nullptr);
                if (c >= 0) ::close(c);
                ::close(lfd);
            });
            CHECK(!obn::cert_store::capture_peer_cert_pem(
                "127.0.0.1", lport, 1000, (test_root / "handshake-fail.pem").string()));
            closer.join();
        }
    }

    EVP_PKEY_free(key_A);
    EVP_PKEY_free(key_B);

    std::error_code ec;
    fs::remove_all(test_root, ec);

    std::cout << "cert_store_test: ALL TESTS PASSED\n";
    return 0;
}
