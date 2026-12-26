// Focused loopback test for the stock-parity LAN app-cert provisioning flow:
// the first non-security LAN report starts app_cert_list, its matching reply
// sends app_cert_install, stale replies are ignored, security replies are
// filtered from the slicer callback, and success latches the install.

#include "obn/agent.hpp"
#include "obn/config.hpp"
#include "obn/json_lite.hpp"
#include "obn/log.hpp"
#include "lan_mocks.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <chrono>
#include <csignal>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

static int fail_count = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " #cond "\n"; \
        ++fail_count; \
    } \
} while (0)

static bool wait_for(const std::function<bool()>& pred, int ms = 5000)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return pred();
}

static bool write_slicer_material(const fs::path& dir)
{
    std::string cert_pem, key_pem;
    if (!lanmock::make_self_signed(cert_pem, key_pem)) return false;
    std::ofstream(dir / "slicer_cert.pem") << cert_pem;
    std::ofstream(dir / "slicer_key.pem") << key_pem;

    BIO* kb = BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
    EVP_PKEY* pkey = kb ? PEM_read_bio_PrivateKey(kb, nullptr, nullptr, nullptr) : nullptr;
    if (kb) BIO_free(kb);
    BIO* cb = BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size()));
    X509* cert = cb ? PEM_read_bio_X509(cb, nullptr, nullptr, nullptr) : nullptr;
    if (cb) BIO_free(cb);
    if (!pkey || !cert) {
        if (pkey) EVP_PKEY_free(pkey);
        if (cert) X509_free(cert);
        return false;
    }
    X509_CRL* crl = X509_CRL_new();
    bool ok = false;
    if (crl) {
        const auto now = std::time(nullptr);
        X509_CRL_set_version(crl, 2);
        X509_CRL_set_issuer_name(crl, X509_get_subject_name(cert));
        ASN1_TIME* last = ASN1_TIME_set(nullptr, now - 3600);
        ASN1_TIME* next = ASN1_TIME_set(nullptr, now + 31536000);
        X509_CRL_set1_lastUpdate(crl, last);
        X509_CRL_set1_nextUpdate(crl, next);
        ASN1_TIME_free(last);
        ASN1_TIME_free(next);
        if (X509_CRL_sign(crl, pkey, EVP_sha256()) > 0) {
            BIO* out = BIO_new_file((dir / "slicer_crl.pem").string().c_str(), "w");
            if (out) {
                ok = PEM_write_bio_X509_CRL(out, crl) != 0;
                BIO_free(out);
            }
        }
        X509_CRL_free(crl);
    }
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return ok;
}

static bool find_pub(const lanmock::MqttBrokerMock& broker,
                     const std::string& needle,
                     lanmock::MqttBrokerMock::Pub& out)
{
    for (const auto& p : broker.pubs())
        if (p.topic == "device/PROVDEV01/request" &&
            p.payload.find(needle) != std::string::npos) {
            out = p;
            return true;
        }
    return false;
}

static std::string pub_sequence(const std::string& payload)
{
    std::string perr;
    auto root = obn::json::parse(payload, &perr);
    if (!root) return {};
    const auto& sec = root->find("security");
    if (!sec.is_object()) return {};
    return sec.find("sequence_id").as_string();
}

int main()
{
    std::signal(SIGPIPE, SIG_IGN);
    const fs::path dir = fs::temp_directory_path() /
        ("obn-lan-provisioning-" + std::to_string(
            static_cast<unsigned long long>(
                std::chrono::steady_clock::now().time_since_epoch().count())));
    fs::create_directories(dir);
    const std::string dev = "PROVDEV01";

    {
        std::ofstream cf(dir / "obn.conf");
        cf << "log_level = error\n"
           << "log_stderr = 0\n"
           << "stock_parity = 1\n"
           << "mqtt_keep_connection = 0\n"
           << "block_cloud = 1\n";
    }
    CHECK(write_slicer_material(dir));
    const auto cfg = obn::config::load_or_create(dir.string());
    obn::log::apply_config(cfg);

    lanmock::MqttBrokerMock broker;
    CHECK(broker.port() > 0);
    if (broker.port() <= 0) return 1;
    obn::LanSession::test_set_port_override(broker.port());

    obn::Agent a(dir.string());
    a.set_config_dir(dir.string());
    std::mutex cb_mu;
    std::vector<std::string> seen;
    a.set_on_local_message_fn([&](std::string, std::string json) {
        std::lock_guard<std::mutex> lk(cb_mu);
        seen.push_back(std::move(json));
    });

    const int rc = a.connect_printer(dev, "127.0.0.1", "bblp", "code",
                                     /*use_ssl=*/false);
    CHECK(rc == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_for([&] {
        for (const auto& t : broker.subscriptions())
            if (t == "device/" + dev + "/report") return true;
        return false;
    }));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    // A signed print publish is refused client-side while the install has
    // not been acknowledged, and does not reach the broker.
    {
        const std::size_t before = broker.pubs().size();
        CHECK(a.send_message_to_printer(
                  dev, R"({"print":{"command":"project_file","sequence_id":"20003"}})")
              == BAMBU_NETWORK_ERR_SEND_MSG_FAILED);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        CHECK(broker.pubs().size() == before);
    }

    // A non-security LAN report triggers app_cert_list.
    a.notify_local_message(dev,
        R"({"print":{"command":"push_status","msg":0,"sequence_id":"1"}})");
    lanmock::MqttBrokerMock::Pub list_pub{};
    CHECK(wait_for([&] {
        return find_pub(broker, "\"command\":\"app_cert_list\"", list_pub);
    }));
    CHECK(!list_pub.payload.empty());
    CHECK(list_pub.payload.find("\"security\":{\"command\":\"app_cert_list\",\"sequence_id\":")
          != std::string::npos);
    const std::string list_seq = pub_sequence(list_pub.payload);
    CHECK(!list_seq.empty());

    // Security replies are not forwarded to the slicer callback.
    {
        std::lock_guard<std::mutex> lk(cb_mu);
        CHECK(seen.size() == 1);
        CHECK(seen[0].find("push_status") != std::string::npos);
    }

    // A stale list reply with a mismatched sequence id must not install.
    a.notify_local_message(dev,
        R"({"security":{"command":"app_cert_list","cert_ids":[],"result":"SUCCESS",)"
        R"("sequence_id":"999999","type":"app"}})");
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    lanmock::MqttBrokerMock::Pub unused_install{};
    CHECK(!find_pub(broker, "\"command\":\"app_cert_install\"", unused_install));
    {
        std::lock_guard<std::mutex> lk(cb_mu);
        CHECK(seen.size() == 1);
    }

    // The matching list reply sends app_cert_install.
    a.notify_local_message(dev,
        "{\"security\":{\"command\":\"app_cert_list\",\"cert_ids\":[],\"result\":\"SUCCESS\","
        "\"sequence_id\":\"" + list_seq + "\",\"type\":\"app\"}}");
    lanmock::MqttBrokerMock::Pub install_pub{};
    CHECK(wait_for([&] {
        return find_pub(broker, "\"command\":\"app_cert_install\"", install_pub);
    }));
    CHECK(!install_pub.payload.empty());
    CHECK(install_pub.payload.find("\"security\":{\"app_cert\":") != std::string::npos);
    const std::string install_seq = pub_sequence(install_pub.payload);
    CHECK(!install_seq.empty());
    {
        std::lock_guard<std::mutex> lk(cb_mu);
        CHECK(seen.size() == 1);
    }

    // A successful install reply latches the device; a later install request
    // does not start another list/install pair.
    a.notify_local_message(dev,
        "{\"security\":{\"command\":\"app_cert_install\",\"printer_cert\":\"dummy\","
        "\"result\":\"SUCCESS\",\"sequence_id\":\"" + install_seq + "\"}}");
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    const std::size_t lists_before = [&] {
        std::size_t n = 0;
        for (const auto& p : broker.pubs())
            if (p.payload.find("\"command\":\"app_cert_list\"") != std::string::npos) ++n;
        return n;
    }();
    a.install_device_cert(dev, /*lan_only=*/true);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    std::size_t lists_after = 0;
    for (const auto& p : broker.pubs())
        if (p.payload.find("\"command\":\"app_cert_list\"") != std::string::npos) ++lists_after;
    CHECK(lists_after == lists_before);
    {
        std::lock_guard<std::mutex> lk(cb_mu);
        for (const auto& j : seen)
            CHECK(j.find("\"security\"") == std::string::npos);
    }
    // After the install acknowledgement, the signed publish is allowed.
    CHECK(a.send_message_to_printer(
              dev, R"({"print":{"command":"project_file","sequence_id":"20003"}})")
          == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_for([&] {
        for (const auto& p : broker.pubs())
            if (p.payload.find("\"print\":") != std::string::npos) return true;
        return false;
    }));

    a.disconnect_printer();
    obn::LanSession::test_set_port_override(0);
    std::error_code ec;
    fs::remove_all(dir, ec);
    if (fail_count) {
        std::cerr << fail_count << " failure(s)\n";
        return 1;
    }
    std::cout << "lan_provisioning_test: ok\n";
    return 0;
}
