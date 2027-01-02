// Unit/integration tests for obn::CloudSession against a local TLS MQTT broker
// mock. Covers connection/authentication failures, connect/disconnect callbacks,
// report subscriptions and delivery, publish success/failure, unsubscribe, and
// disconnected-publish handling without contacting a real cloud broker.

#include "obn/agent.hpp"
#include "obn/auth.hpp"
#include "obn/bambu_networking.hpp"
#include "obn/cloud_session.hpp"
#include "obn/config.hpp"
#include "obn/json_lite.hpp"
#include "obn/log.hpp"
#include "obn/signing.hpp"
#include "lan_mocks.hpp"

#include <openssl/ssl.h>

#include <atomic>
#include <csignal>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__          \
                      << " " << #cond << "\n";                          \
            return 1;                                                   \
        }                                                               \
    } while (0)

namespace {

using Clock = std::chrono::steady_clock;
using TlsBrokerMock = lanmock::TlsBrokerMock;

bool wait_until(const std::function<bool()>& pred, int ms = 5000)
{
    const auto deadline = Clock::now() + std::chrono::milliseconds(ms);
    while (Clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return pred();
}


struct TestDir {
    fs::path dir;
    std::string cert_path;
    std::string key_path;

    TestDir()
    {
        const auto stamp = static_cast<unsigned long long>(
            Clock::now().time_since_epoch().count());
        dir = fs::temp_directory_path() / ("obn-cloud-session-test-" + std::to_string(stamp));
        fs::create_directories(dir);
        std::string cert_pem, key_pem;
        if (!lanmock::make_self_signed(cert_pem, key_pem)) {
            std::cerr << "make_self_signed failed\n";
            return;
        }
        cert_path = (dir / "server.crt").string();
        key_path  = (dir / "server.key").string();
        std::ofstream(cert_path) << cert_pem;
        std::ofstream(key_path) << key_pem;
    }

    void load_config(int port, bool skip_verify, bool stock_parity = false,
                     bool cloud_pushall_on_connect = true)
    {
        std::ofstream out(dir / obn::config::kConfigFileName);
        out << "log_level = error\n"
            << "log_stderr = 0\n"
            << "cloud_global_mqtt_host = 127.0.0.1\n"
            << "cloud_mqtt_port = " << port << "\n"
            << "lan_tls_skip_verify = " << (skip_verify ? 1 : 0) << "\n"
            << "stock_parity = " << (stock_parity ? 1 : 0) << "\n"
            << "cloud_pushall_on_connect = " << (cloud_pushall_on_connect ? 1 : 0) << "\n"
            << "block_cloud = 0\n";
        out.close();
        const auto cfg = obn::config::load_or_create(dir.string());
        obn::log::apply_config(cfg);
    }

    // Seed a synthetic logged-in session so Agent::connect_cloud can start
    // without touching a real account.
    void seed_auth(const std::string& user_id, const std::string& token)
    {
        obn::auth::Store store((dir / "obn.auth.json").string());
        obn::auth::Session s;
        s.region       = "GLOBAL";
        s.access_token = token;
        s.user_id      = user_id;
        s.expires_at   = std::chrono::system_clock::now() +
                         std::chrono::hours(24 * 365 * 10);
        store.set(s);
    }

    // Write a valid synthetic slicer app certificate + CRL so stock_parity
    // app-cert provisioning can run without real credentials.
    void write_slicer_cert_crl()
    {
        std::string cert_pem, key_pem;
        if (!lanmock::make_self_signed(cert_pem, key_pem)) return;
        std::ofstream(dir / "slicer_cert.pem") << cert_pem;
        BIO* kb = BIO_new_mem_buf(key_pem.data(), -1);
        EVP_PKEY* pkey = kb ? PEM_read_bio_PrivateKey(kb, nullptr, nullptr, nullptr) : nullptr;
        if (kb) BIO_free(kb);
        BIO* cb = BIO_new_mem_buf(cert_pem.data(), -1);
        X509* cert = cb ? PEM_read_bio_X509(cb, nullptr, nullptr, nullptr) : nullptr;
        if (cb) BIO_free(cb);
        if (!pkey || !cert) {
            if (pkey) EVP_PKEY_free(pkey);
            if (cert) X509_free(cert);
            return;
        }
        X509_CRL* crl = X509_CRL_new();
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
                    PEM_write_bio_X509_CRL(out, crl);
                    BIO_free(out);
                }
            }
            X509_CRL_free(crl);
        }
        X509_free(cert);
        EVP_PKEY_free(pkey);
    }

};

struct CallbackState {
    std::mutex mu;
    std::condition_variable cv;
    int connected_status = -999;
    int connected_reason = -999;
    int connected_count = 0;
    int disconnected_status = 0;
    int disconnected_count = 0;
    std::vector<std::pair<int, int>> connect_events;
    std::vector<std::pair<std::string, std::string>> messages;
    std::vector<std::string> sub_failures;
};

} // namespace

static int test_empty_credentials()
{
    obn::CloudSession s;
    s.configure("GLOBAL", "", "");
    const int rc = s.start({}, {});
    CHECK(rc == BAMBU_NETWORK_ERR_INVALID_HANDLE);
    return 0;
}

static int test_invalid_client_id_constructor_failure()
{
    TestDir td;
    td.load_config(18883, true);
    obn::CloudSession s;
    s.configure("GLOBAL", std::string("\xFF", 1), "token");
    const int rc = s.start({}, {});
    CHECK(rc == BAMBU_NETWORK_ERR_CONNECT_FAILED);
    return 0;
}

static int test_connect_tls_setup_failure()
{
    TestDir td;
    td.load_config(18884, false);
    obn::CloudSession s;
    s.configure("GLOBAL", "uid", "token", "/nonexistent/obn-ca.pem");
    const int rc = s.start({}, {});
    CHECK(rc == BAMBU_NETWORK_ERR_CONNECT_FAILED);
    return 0;
}

static int test_connack_failure_mapping(int connack_rc, int expect_status)
{
    TestDir td;
    TlsBrokerMock broker(td.cert_path, td.key_path, connack_rc);
    CHECK(broker.port() > 0);
    td.load_config(broker.port(), true);

    CallbackState st;
    obn::CloudSession s;
    s.configure("GLOBAL", "uid", "token");
    const int rc = s.start(
        [&](int status, int reason, std::string) {
            std::lock_guard<std::mutex> lk(st.mu);
            st.connect_events.emplace_back(status, reason);
            st.cv.notify_all();
        },
        {});
    CHECK(rc == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        std::lock_guard<std::mutex> lk(st.mu);
        for (const auto& e : st.connect_events)
            if (e.first == expect_status && e.second == connack_rc) return true;
        return false;
    }, 5000));
    s.stop();
    return 0;
}

static int test_disconnect_callback()
{
    TestDir td;
    TlsBrokerMock broker(td.cert_path, td.key_path, 0);
    CHECK(broker.port() > 0);
    td.load_config(broker.port(), true);

    CallbackState st;
    obn::CloudSession s;
    s.configure("GLOBAL", "uid", "token");
    const int rc = s.start(
        [&](int status, int reason, std::string) {
            std::lock_guard<std::mutex> lk(st.mu);
            if (status == 0) {
                st.connected_status = status;
                ++st.connected_count;
            } else {
                st.disconnected_status = status;
                ++st.disconnected_count;
                (void)reason;
            }
            st.cv.notify_all();
        },
        {});
    CHECK(rc == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        std::lock_guard<std::mutex> lk(st.mu);
        return st.connected_count > 0;
    }, 5000));

    broker.drop_client();
    CHECK(wait_until([&] {
        std::lock_guard<std::mutex> lk(st.mu);
        return st.disconnected_count > 0 && st.disconnected_status == -1;
    }, 5000));
    s.stop();
    return 0;
}

static int test_connected_subscriptions_and_publish()
{
    TestDir td;
    TlsBrokerMock broker(td.cert_path, td.key_path, 0);
    CHECK(broker.port() > 0);
    td.load_config(broker.port(), true);

    CallbackState st;
    obn::CloudSession s;
    s.configure("GLOBAL", "uid", "token");
    CHECK(s.add_subscribe({"DEV1"}) == BAMBU_NETWORK_SUCCESS);

    const int rc = s.start(
        [&](int status, int, std::string) {
            std::lock_guard<std::mutex> lk(st.mu);
            st.connected_status = status;
            ++st.connected_count;
            st.cv.notify_all();
        },
        [&](std::string dev_id, std::string payload) {
            std::lock_guard<std::mutex> lk(st.mu);
            st.messages.emplace_back(std::move(dev_id), std::move(payload));
            st.cv.notify_all();
        },
        [&](std::string dev_id) {
            std::lock_guard<std::mutex> lk(st.mu);
            st.sub_failures.push_back(std::move(dev_id));
            st.cv.notify_all();
        });
    CHECK(rc == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        std::lock_guard<std::mutex> lk(st.mu);
        return st.connected_count > 0 && st.connected_status == 0;
    }, 5000));

    // Subscriptions requested before CONNACK are applied on connect.
    CHECK(wait_until([&] {
        for (const auto& t : broker.subscriptions())
            if (t == "device/DEV1/report") return true;
        return false;
    }, 5000));
    CHECK(s.is_connected());

    // Adding another device on an already-connected session subscribes it now.
    CHECK(s.add_subscribe({"DEV2"}) == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        for (const auto& t : broker.subscriptions())
            if (t == "device/DEV2/report") return true;
        return false;
    }, 5000));
    {
        const auto active = s.active_devices();
        CHECK(active.size() == 2);
    }

    // An invalid subscription topic must invoke the subscribe-failure callback.
    CHECK(s.add_subscribe({"bad+id"}) == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        std::lock_guard<std::mutex> lk(st.mu);
        for (const auto& d : st.sub_failures) if (d == "bad+id") return true;
        return false;
    }, 5000));

    // Inbound report on a valid topic is delivered with the parsed device id.
    broker.queue_publish("device/DEV1/report", "{\"print\":{\"command\":\"push_status\"}}");
    CHECK(wait_until([&] {
        std::lock_guard<std::mutex> lk(st.mu);
        for (const auto& m : st.messages)
            if (m.first == "DEV1" && m.second.find("push_status") != std::string::npos)
                return true;
        return false;
    }, 5000));

    // Inbound messages on unrelated topics are ignored.
    const std::size_t before_ignored = [&] {
        std::lock_guard<std::mutex> lk(st.mu);
        return st.messages.size();
    }();
    broker.queue_publish("not/a/report", "ignored");
    std::this_thread::sleep_for(std::chrono::milliseconds(250));
    {
        std::lock_guard<std::mutex> lk(st.mu);
        CHECK(st.messages.size() == before_ignored);
    }

    // Successful cloud publish reaches device/<id>/request.
    CHECK(s.publish("DEV1", "{\"pushing\":{\"command\":\"pushall\"}}", 0)
          == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        for (const auto& p : broker.pubs())
            if (p.topic == "device/DEV1/request"
                && p.payload == "{\"pushing\":{\"command\":\"pushall\"}}")
                return true;
        return false;
    }, 5000));

    // An invalid publish topic (wildcard character in the device id) fails.
    CHECK(s.publish("bad+id", "x", 0) == BAMBU_NETWORK_ERR_SEND_MSG_FAILED);

    // Unsubscribe removes the device and reaches the broker.
    CHECK(s.del_subscribe({"DEV1"}) == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        for (const auto& t : broker.unsubscriptions())
            if (t == "device/DEV1/report") return true;
        return false;
    }, 5000));
    {
        const auto active = s.active_devices();
        CHECK(active.size() == 1);
        CHECK(active[0] == "DEV2");
    }

    s.stop();
    CHECK(!s.is_connected());

    // Publishing after teardown fails without touching the broker.
    CHECK(s.publish("DEV2", "x", 0) == BAMBU_NETWORK_ERR_SEND_MSG_FAILED);
    // Repeated stop is safe.
    s.stop();
    return 0;
}

template <typename Broker>
static std::vector<typename Broker::Pub> pubs_with_command(
    const Broker& broker, const std::string& topic,
    const std::string& command)
{
    std::vector<typename Broker::Pub> out;
    const std::string needle = "\"command\":\"" + command + "\"";
    for (const auto& p : broker.pubs()) {
        if (p.topic == topic && p.payload.find(needle) != std::string::npos)
            out.push_back(p);
    }
    return out;
}

template <typename Broker>
static bool has_subscription(const Broker& broker, const std::string& topic)
{
    for (const auto& t : broker.subscriptions())
        if (t == topic) return true;
    return false;
}

static int test_agent_stock_parity_cert_provision_trigger()
{
    TestDir td;
    TlsBrokerMock broker(td.cert_path, td.key_path, 0);
    CHECK(broker.port() > 0);
    td.load_config(broker.port(), true, /*stock_parity=*/true,
                   /*cloud_pushall_on_connect=*/true);
    td.seed_auth("1234567890", "synthetic-token");
    td.write_slicer_cert_crl();

    obn::Agent a(td.dir.string());
    a.set_config_dir(td.dir.string());
    std::mutex cb_mu;
    int reports = 0;
    a.set_on_message_fn([&](std::string, std::string) {
        std::lock_guard<std::mutex> lk(cb_mu);
        ++reports;
    });
    CHECK(a.connect_cloud() == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] { return broker.got_connect() && broker.got_connack(); }, 5000));
    CHECK(a.cloud_add_subscribe({"DEV1"}) == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        return has_subscription(broker, "device/DEV1/report");
    }, 5000));

    // Studio calls install_device_cert immediately after add_subscribe and
    // ~1 Hz on its refresh timer. Before any report it must not provision.
    a.install_device_cert("DEV1", /*lan_only=*/false);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    CHECK(pubs_with_command(broker, "device/DEV1/request", "app_cert_list").empty());

    // Differential status (msg 1) and an empty report must not trigger the
    // stock app-cert provisioning sequence, including via install_device_cert.
    broker.queue_publish("device/DEV1/report",
                         R"({"print":{"command":"push_status","msg":1,"sequence_id":"1","bed_temper":30}})");
    CHECK(wait_until([&] {
        std::lock_guard<std::mutex> lk(cb_mu);
        return reports >= 1;
    }, 5000));
    a.install_device_cert("DEV1", /*lan_only=*/false);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    CHECK(pubs_with_command(broker, "device/DEV1/request", "app_cert_list").empty());

    broker.queue_publish("device/DEV1/report", "{}");
    CHECK(wait_until([&] {
        std::lock_guard<std::mutex> lk(cb_mu);
        return reports >= 2;
    }, 5000));
    a.install_device_cert("DEV1", /*lan_only=*/false);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    CHECK(pubs_with_command(broker, "device/DEV1/request", "app_cert_list").empty());

    // A full snapshot (msg 0) starts app_cert_list at QoS 1.
    broker.queue_publish("device/DEV1/report",
                         R"({"print":{"command":"push_status","msg":0,"sequence_id":"2"}})");
    CHECK(wait_until([&] {
        return pubs_with_command(broker, "device/DEV1/request", "app_cert_list").size() == 1;
    }, 5000));
    const auto list_pubs = pubs_with_command(broker, "device/DEV1/request", "app_cert_list");
    CHECK(list_pubs.size() == 1);
    CHECK(list_pubs[0].qos == 1);
    // A refresh-tick install_device_cert while the list is in flight must not
    // launch a second provisioning sequence.
    a.install_device_cert("DEV1", /*lan_only=*/false);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    CHECK(pubs_with_command(broker, "device/DEV1/request", "app_cert_list").size() == 1);

    std::string seq;
    if (auto j = obn::json::parse(list_pubs[0].payload)) {
        seq = j->find("security.sequence_id").as_string();
    }
    CHECK(!seq.empty());

    // The app_cert_list reply drives app_cert_install at QoS 1.
    broker.queue_publish("device/DEV1/report",
        std::string(R"({"security":{"command":"app_cert_list","cert_ids":[],"result":"SUCCESS","sequence_id":")") +
        seq + R"(","type":"app"}})");
    CHECK(wait_until([&] {
        return pubs_with_command(broker, "device/DEV1/request", "app_cert_install").size() == 1;
    }, 5000));
    const auto install_pubs = pubs_with_command(broker, "device/DEV1/request", "app_cert_install");
    CHECK(install_pubs.size() == 1);
    CHECK(install_pubs[0].qos == 1);

    a.disconnect_cloud();
    return 0;
}

static std::string slurp_file(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    std::ostringstream os;
    os << in.rdbuf();
    return os.str();
}

template <typename Broker>
static bool has_unsubscription(const Broker& broker, const std::string& topic)
{
    for (const auto& t : broker.unsubscriptions())
        if (t == topic) return true;
    return false;
}

static int test_agent_stock_parity_provision_reconnect()
{
    TestDir td;
    TlsBrokerMock broker(td.cert_path, td.key_path, 0);
    CHECK(broker.port() > 0);
    td.load_config(broker.port(), true, /*stock_parity=*/true,
                   /*cloud_pushall_on_connect=*/true);
    td.seed_auth("1234567890", "synthetic-token");
    td.write_slicer_cert_crl();

    obn::Agent a(td.dir.string());
    a.set_config_dir(td.dir.string());
    CHECK(a.connect_cloud() == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] { return broker.got_connect() && broker.got_connack(); }, 5000));
    CHECK(a.cloud_add_subscribe({"DEV1"}) == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        return has_subscription(broker, "device/DEV1/report");
    }, 5000));

    broker.queue_publish("device/DEV1/report",
        R"({"print":{"command":"push_status","msg":0,"sequence_id":"2"}})");
    CHECK(wait_until([&] {
        return pubs_with_command(broker, "device/DEV1/request", "app_cert_list").size() == 1;
    }, 5000));

    // Close the transport cleanly while the first provisioning sequence is in
    // flight, so libmosquitto reconnects.
    broker.close_client_cleanly();
    CHECK(wait_until([&] { return broker.connect_count() >= 2; }, 8000));
    CHECK(wait_until([&] {
        int n = 0;
        for (const auto& t : broker.subscriptions())
            if (t == "device/DEV1/report") ++n;
        return n >= 2;
    }, 5000));

    // Cleared latches let the post-reconnect full snapshot provision again.
    broker.queue_publish("device/DEV1/report",
        R"({"print":{"command":"push_status","msg":0,"sequence_id":"3"}})");
    CHECK(wait_until([&] {
        return pubs_with_command(broker, "device/DEV1/request", "app_cert_list").size() == 2;
    }, 5000));

    a.disconnect_cloud();
    return 0;
}

static int test_agent_cloud_del_subscribe_preserves_lan_latch()
{
    TestDir td;
    TlsBrokerMock cloud_broker(td.cert_path, td.key_path, 0);
    lanmock::MqttBrokerMock lan_broker;
    CHECK(cloud_broker.port() > 0);
    CHECK(lan_broker.port() > 0);
    td.load_config(cloud_broker.port(), true, /*stock_parity=*/true,
                   /*cloud_pushall_on_connect=*/true);
    td.seed_auth("1234567890", "synthetic-token");
    td.write_slicer_cert_crl();

    obn::LanSession::test_set_port_override(lan_broker.port());
    obn::Agent a(td.dir.string());
    a.set_config_dir(td.dir.string());
    const std::string dev = "DEV1";

    // Provision over cloud first: full snapshot -> app_cert_list -> install
    // reply success, latching app_cert_install_sent_ for DEV1.
    CHECK(a.connect_cloud() == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        return cloud_broker.got_connect() && cloud_broker.got_connack();
    }, 5000));
    CHECK(a.cloud_add_subscribe({dev}) == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        return has_subscription(cloud_broker, "device/DEV1/report");
    }, 5000));

    cloud_broker.queue_publish("device/DEV1/report",
        R"({"print":{"command":"push_status","msg":0,"sequence_id":"3"}})");
    CHECK(wait_until([&] {
        return pubs_with_command(cloud_broker, "device/DEV1/request",
                                 "app_cert_list").size() == 1;
    }, 5000));
    const auto list_pubs = pubs_with_command(
        cloud_broker, "device/DEV1/request", "app_cert_list");
    auto list_json = obn::json::parse(list_pubs[0].payload);
    CHECK(list_json.has_value());
    const std::string list_seq = list_json->find("security.sequence_id").as_string();
    CHECK(!list_seq.empty());

    cloud_broker.queue_publish("device/DEV1/report",
        std::string(R"({"security":{"command":"app_cert_list","cert_ids":[],)"
                    R"("result":"SUCCESS","sequence_id":")") +
        list_seq + R"(","type":"app"}})");
    CHECK(wait_until([&] {
        return pubs_with_command(cloud_broker, "device/DEV1/request",
                                 "app_cert_install").size() == 1;
    }, 5000));
    const auto install_pubs = pubs_with_command(
        cloud_broker, "device/DEV1/request", "app_cert_install");
    auto install_json = obn::json::parse(install_pubs[0].payload);
    CHECK(install_json.has_value());
    const std::string install_seq =
        install_json->find("security.sequence_id").as_string();
    CHECK(!install_seq.empty());

    const std::string server_cert = slurp_file(td.cert_path);
    CHECK(!server_cert.empty());
    cloud_broker.queue_publish("device/DEV1/report",
        std::string(R"({"security":{"command":"app_cert_install","sequence_id":")") +
        install_seq + R"(","result":"SUCCESS","printer_cert":)" +
        obn::json::Value(server_cert).dump() + "}}");
    CHECK(wait_until([&] {
        return fs::is_regular_file(td.dir / "certs" / "DEV1.pem");
    }, 5000));

    // An active LAN session to DEV1 now shares the same install-success latch.
    CHECK(a.connect_printer(dev, "127.0.0.1", "bblp", "testcode",
                            /*use_ssl=*/false) == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        return has_subscription(lan_broker, "device/DEV1/report");
    }, 5000));

    // Deferring the cloud subscription to LAN priority must keep the active
    // LAN device's install latches.
    CHECK(a.cloud_del_subscribe({dev}) == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        return has_unsubscription(cloud_broker, "device/DEV1/report");
    }, 5000));
    CHECK(a.cloud_add_subscribe({dev}) == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        int n = 0;
        for (const auto& t : cloud_broker.subscriptions())
            if (t == "device/DEV1/report") ++n;
        return n >= 2;
    }, 5000));

    std::mutex cb_mu;
    int reports = 0;
    a.set_on_message_fn([&](std::string, std::string) {
        std::lock_guard<std::mutex> lk(cb_mu);
        ++reports;
    });
    cloud_broker.queue_publish("device/DEV1/report",
        R"({"print":{"command":"push_status","msg":0,"sequence_id":"5"}})");
    CHECK(wait_until([&] {
        std::lock_guard<std::mutex> lk(cb_mu);
        return reports >= 1;
    }, 5000));
    std::this_thread::sleep_for(std::chrono::milliseconds(400));

    // The preserved latch stops the cloud full snapshot from starting a second
    // provisioning sequence (which would publish over the preferred LAN link).
    CHECK(pubs_with_command(cloud_broker, "device/DEV1/request",
                            "app_cert_list").size() == 1);
    CHECK(pubs_with_command(lan_broker, "device/DEV1/request",
                            "app_cert_list").empty());

    a.set_on_message_fn(nullptr);
    a.disconnect_cloud();
    a.disconnect_printer();
    obn::LanSession::test_set_port_override(0);
    return 0;
}

// Logged-out user_logout(false) polls must not discard fetched app-cert
// material; an actual logged-in logout resets the latch and drops the override.
static int test_logout_only_clears_app_cert_material_when_logged_in()
{
    TestDir td;
    td.load_config(1, true, /*stock_parity=*/true);
    td.write_slicer_cert_crl();
    const std::string cert = slurp_file((td.dir / "slicer_cert.pem").string());
    const std::string crl  = slurp_file((td.dir / "slicer_crl.pem").string());
    CHECK(!cert.empty() && !crl.empty());
    CHECK(obn::signing::apply_app_cert_status(cert, crl));
    // Remove the configured CRL so the override is distinguishable from the
    // configured fallback when the override is cleared.
    fs::remove(td.dir / "slicer_crl.pem");
    CHECK(obn::signing::slicer_crl_pem() == crl);

    {
        obn::Agent a(td.dir.string());
        a.set_config_dir(td.dir.string());
        CHECK(!a.user_logged_in());
        a.clear_session();   // logged-out user_logout(false) poll path
        CHECK(obn::signing::slicer_crl_pem() == crl);
    }

    td.seed_auth("1234567890", "synthetic-token");
    {
        obn::Agent b(td.dir.string());
        b.set_config_dir(td.dir.string());
        CHECK(b.user_logged_in());
        b.clear_session();   // actual logout
        CHECK(!b.user_logged_in());
        CHECK(obn::signing::slicer_crl_pem().empty());
    }
    return 0;
}

static int test_agent_cloud_suback_connected()
{
    TestDir td;
    TlsBrokerMock broker(td.cert_path, td.key_path, 0);
    CHECK(broker.port() > 0);
    td.load_config(broker.port(), true, /*stock_parity=*/true,
                   /*cloud_pushall_on_connect=*/false);
    td.seed_auth("1234567890", "synthetic-token");

    obn::Agent a(td.dir.string());
    a.set_config_dir(td.dir.string());
    std::mutex cb_mu;
    int calls = 0;
    std::string topic;
    a.set_on_printer_connected_fn([&](std::string t) {
        std::lock_guard<std::mutex> lk(cb_mu);
        ++calls;
        topic = std::move(t);
    });
    CHECK(a.connect_cloud() == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] { return broker.got_connack(); }, 5000));
    CHECK(a.cloud_add_subscribe({"DEV1"}) == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] { return has_subscription(broker, "device/DEV1/report"); }, 5000));
    CHECK(wait_until([&] {
        std::lock_guard<std::mutex> lk(cb_mu);
        return calls >= 1;
    }, 5000));
    {
        std::lock_guard<std::mutex> lk(cb_mu);
        CHECK(calls == 1);
        CHECK(topic == "DEV1");
    }
    broker.queue_publish("device/DEV1/report", "{}");
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    {
        std::lock_guard<std::mutex> lk(cb_mu);
        CHECK(calls == 1);
    }
    a.disconnect_cloud();
    a.set_on_printer_connected_fn(nullptr);
    return 0;
}

static int test_agent_user_channel()
{
    TestDir td;
    TlsBrokerMock broker(td.cert_path, td.key_path, 0);
    CHECK(broker.port() > 0);
    td.load_config(broker.port(), true, /*stock_parity=*/true,
                   /*cloud_pushall_on_connect=*/false);
    td.seed_auth("1234567890", "synthetic-token");

    obn::Agent a(td.dir.string());
    a.set_config_dir(td.dir.string());
    std::mutex cb_mu;
    int msgs = 0;
    std::string uid, payload;
    a.set_on_user_message_fn([&](std::string u, std::string j) {
        std::lock_guard<std::mutex> lk(cb_mu);
        ++msgs;
        uid = std::move(u);
        payload = std::move(j);
    });
    CHECK(a.connect_cloud() == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] { return broker.got_connack(); }, 5000));
    CHECK(wait_until([&] {
        return has_subscription(broker, "user/u_1234567890/request");
    }, 5000));

    broker.queue_publish("user/u_1234567890/request", R"({"type":"user_msg","msgid":"m1"})");
    CHECK(wait_until([&] {
        std::lock_guard<std::mutex> lk(cb_mu);
        return msgs >= 1;
    }, 5000));
    {
        std::lock_guard<std::mutex> lk(cb_mu);
        CHECK(msgs == 1);
        CHECK(uid == "1234567890");
        CHECK(payload.find("user_msg") != std::string::npos);
    }

    a.disconnect_cloud();
    CHECK(wait_until([&] {
        return has_unsubscription(broker, "user/u_1234567890/request");
    }, 5000));
    a.set_on_user_message_fn(nullptr);
    return 0;
}

static const char* kPushallRequest =
    R"({"pushing":{"sequence_id":"0","command":"pushall","version":1,"push_target":1}})";

static int test_agent_default_cloud_kickstart()
{
    TestDir td;
    TlsBrokerMock broker(td.cert_path, td.key_path, 0);
    CHECK(broker.port() > 0);
    td.load_config(broker.port(), true, /*stock_parity=*/false,
                   /*cloud_pushall_on_connect=*/true);
    td.seed_auth("1234567890", "synthetic-token");

    obn::Agent a(td.dir.string());
    a.set_config_dir(td.dir.string());
    CHECK(a.connect_cloud() == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] { return broker.got_connect() && broker.got_connack(); }, 5000));

    // Default mode keeps the existing client id and device-only topics. The
    // hex suffix is unpadded, so its length varies (at most 16 digits).
    const std::string default_prefix = "u_1234567890_";
    CHECK(broker.client_id().rfind(default_prefix, 0) == 0);
    const std::string default_suffix = broker.client_id().substr(default_prefix.size());
    CHECK(!default_suffix.empty());
    CHECK(default_suffix.size() <= 16);
    for (char ch : default_suffix)
        CHECK((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'));
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    CHECK(!has_subscription(broker, "user/u_1234567890/request"));

    CHECK(a.cloud_add_subscribe({"DEV1"}) == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        return has_subscription(broker, "device/DEV1/report");
    }, 5000));

    // cloud_pushall_on_connect remains effective when stock_parity is off.
    CHECK(wait_until([&] {
        return pubs_with_command(broker, "device/DEV1/request", "pushall").size() == 1;
    }, 5000));
    {
        const auto ps = pubs_with_command(broker, "device/DEV1/request", "pushall");
        CHECK(ps.size() == 1);
        CHECK(ps[0].payload == kPushallRequest);
        CHECK(ps[0].qos == 0);
    }

    // Default mode keeps QoS 0 security frames.
    CHECK(a.request_app_cert_list("DEV1"));
    CHECK(wait_until([&] {
        return pubs_with_command(broker, "device/DEV1/request", "app_cert_list").size() == 1;
    }, 5000));
    CHECK(pubs_with_command(broker, "device/DEV1/request", "app_cert_list")[0].qos == 0);
    CHECK(a.request_app_cert_install("DEV1"));
    CHECK(wait_until([&] {
        return pubs_with_command(broker, "device/DEV1/request", "app_cert_install").size() == 1;
    }, 5000));
    CHECK(pubs_with_command(broker, "device/DEV1/request", "app_cert_install")[0].qos == 0);

    // The explicit slicer request adds a second pushall.
    CHECK(a.cloud_send_message("DEV1", kPushallRequest, 0) == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        return pubs_with_command(broker, "device/DEV1/request", "pushall").size() == 2;
    }, 5000));
    CHECK(!has_subscription(broker, "user/u_1234567890/request"));
    a.disconnect_cloud();
    return 0;
}

static int test_agent_cloud_pushall_config_off()
{
    TestDir td;
    TlsBrokerMock broker(td.cert_path, td.key_path, 0);
    CHECK(broker.port() > 0);
    td.load_config(broker.port(), true, /*stock_parity=*/false,
                   /*cloud_pushall_on_connect=*/false);
    td.seed_auth("1234567890", "synthetic-token");

    obn::Agent a(td.dir.string());
    a.set_config_dir(td.dir.string());
    CHECK(a.connect_cloud() == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] { return broker.got_connect() && broker.got_connack(); }, 5000));

    CHECK(a.cloud_add_subscribe({"DEV1"}) == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        return has_subscription(broker, "device/DEV1/report");
    }, 5000));
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    CHECK(pubs_with_command(broker, "device/DEV1/request", "pushall").empty());

    CHECK(a.cloud_send_message("DEV1", kPushallRequest, 0) == BAMBU_NETWORK_SUCCESS);
    CHECK(wait_until([&] {
        return pubs_with_command(broker, "device/DEV1/request", "pushall").size() == 1;
    }, 5000));
    a.disconnect_cloud();
    return 0;
}

int main()
{
    std::signal(SIGPIPE, SIG_IGN);
    int failures = 0;
    struct Case { const char* name; int (*fn)(); };
    const Case cases[] = {
        {"empty_credentials", test_empty_credentials},
        {"invalid_client_id", test_invalid_client_id_constructor_failure},
        {"tls_setup_failure", test_connect_tls_setup_failure},
        {"connack_auth_failure", [] { return test_connack_failure_mapping(5, 5); }},
        {"connack_other_failure", [] { return test_connack_failure_mapping(1, -1); }},
        {"disconnect_callback", test_disconnect_callback},
        {"subscriptions_and_publish", test_connected_subscriptions_and_publish},
        {"agent_cloud_suback_connected", test_agent_cloud_suback_connected},
        {"agent_user_channel", test_agent_user_channel},
        {"agent_default_cloud_kickstart", test_agent_default_cloud_kickstart},
        {"agent_cloud_pushall_config_off", test_agent_cloud_pushall_config_off},
        {"agent_stock_parity_cert_provision_trigger",
         test_agent_stock_parity_cert_provision_trigger},
        {"agent_stock_parity_provision_reconnect",
         test_agent_stock_parity_provision_reconnect},
        {"agent_cloud_del_subscribe_preserves_lan_latch",
         test_agent_cloud_del_subscribe_preserves_lan_latch},
        {"logout_only_clears_app_cert_material_when_logged_in",
         test_logout_only_clears_app_cert_material_when_logged_in},
    };
    for (const auto& c : cases) {
        const int rc = c.fn();
        if (rc == 0) {
            std::cout << "ok " << c.name << "\n";
        } else {
            std::cout << "FAILED " << c.name << "\n";
            ++failures;
        }
    }
    return failures == 0 ? 0 : 1;
}
