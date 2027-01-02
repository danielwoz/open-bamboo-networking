// Unit/integration tests for obn::CloudSession against a local TLS MQTT broker
// mock. Covers connection/authentication failures, connect/disconnect callbacks,
// report subscriptions and delivery, publish success/failure, unsubscribe, and
// disconnected-publish handling without contacting a real cloud broker.

#include "obn/bambu_networking.hpp"
#include "obn/cloud_session.hpp"
#include "obn/config.hpp"
#include "obn/log.hpp"
#include "lan_mocks.hpp"

#include <atomic>
#include <csignal>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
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

    void load_config(int port, bool skip_verify)
    {
        std::ofstream out(dir / obn::config::kConfigFileName);
        out << "log_level = error\n"
            << "log_stderr = 0\n"
            << "cloud_global_mqtt_host = 127.0.0.1\n"
            << "cloud_mqtt_port = " << port << "\n"
            << "lan_tls_skip_verify = " << (skip_verify ? 1 : 0) << "\n"
            << "block_cloud = 0\n";
        out.close();
        const auto cfg = obn::config::load_or_create(dir.string());
        obn::log::apply_config(cfg);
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
