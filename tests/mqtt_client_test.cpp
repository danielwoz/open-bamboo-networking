// Unit/integration tests for obn::mqtt::Client against in-process loopback
// MQTT brokers (plaintext and TLS) and synthetic data.
//
// Covers connect/TLS setup and verification rejection, username/password
// paths, non-fatal connect_async failures, loop_start failure, server-pushed
// PUBLISH delivery, SUBACK topic mapping and grants, failing/disconnected
// CONNACK reconnects, reconnect-watch progress logging, destructor cleanup,
// and callback edge cases. No printer, cloud endpoint or credentials are used.

#include "obn/lan_tls.hpp"
#include "obn/log.hpp"
#include "obn/mqtt_client.hpp"
#include "lan_mocks.hpp"

#include <mosquitto.h>

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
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
using obn::mqtt::Client;
using obn::mqtt::ConnectConfig;
using obn::mqtt::Message;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

template <typename Pred>
bool wait_until(Pred pred, int ms = 5000)
{
    const auto deadline = Clock::now() + std::chrono::milliseconds(ms);
    while (Clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return pred();
}

struct EnvGuard {
    struct Entry { std::string key; bool had = false; std::string old; };
    std::vector<Entry> saved_;

    void save(const char* key)
    {
        const std::string k(key);
        for (const auto& e : saved_) if (e.key == k) return;
        const char* v = std::getenv(key);
        saved_.push_back(Entry{k, v != nullptr, v ? std::string(v) : std::string{}});
    }
    void set(const char* key, const std::string& value)
    {
        save(key);
        ::setenv(key, value.c_str(), 1);
    }
    void unset(const char* key)
    {
        save(key);
        ::unsetenv(key);
    }
    ~EnvGuard()
    {
        for (auto it = saved_.rbegin(); it != saved_.rend(); ++it) {
            if (it->had) ::setenv(it->key.c_str(), it->old.c_str(), 1);
            else         ::unsetenv(it->key.c_str());
        }
    }
};

// In-memory log capture so trace/debug/error expressions are evaluated
// without opening a file sink or echoing to stderr.
std::mutex              g_log_mu;
std::condition_variable g_log_cv;
std::vector<std::string> g_logs;
std::atomic<int> g_log_capture_level{static_cast<int>(obn::log::LVL_TRACE)};

void capture_emit(obn::log::Level, const char* msg)
{
    {
        std::lock_guard<std::mutex> lk(g_log_mu);
        g_logs.emplace_back(msg ? msg : "");
    }
    g_log_cv.notify_all();
}

obn::log::Level capture_threshold()
{
    return static_cast<obn::log::Level>(
        g_log_capture_level.load(std::memory_order_acquire));
}

struct CaptureLevelGuard {
    obn::log::Level prev;
    explicit CaptureLevelGuard(obn::log::Level lvl)
        : prev(static_cast<obn::log::Level>(g_log_capture_level.load()))
    {
        g_log_capture_level.store(static_cast<int>(lvl));
    }
    ~CaptureLevelGuard()
    {
        g_log_capture_level.store(static_cast<int>(prev));
    }
};

size_t log_mark()
{
    std::lock_guard<std::mutex> lk(g_log_mu);
    return g_logs.size();
}

bool has_log(size_t from, const std::string& needle)
{
    std::lock_guard<std::mutex> lk(g_log_mu);
    for (size_t i = from; i < g_logs.size(); ++i) {
        if (g_logs[i].find(needle) != std::string::npos) return true;
    }
    return false;
}

bool has_log_with(size_t from, const std::string& a, const std::string& b)
{
    std::lock_guard<std::mutex> lk(g_log_mu);
    for (size_t i = from; i < g_logs.size(); ++i) {
        if (g_logs[i].find(a) != std::string::npos &&
            g_logs[i].find(b) != std::string::npos) return true;
    }
    return false;
}

bool wait_log(size_t from, const std::string& needle, int ms = 3000)
{
    std::unique_lock<std::mutex> lk(g_log_mu);
    return g_log_cv.wait_for(lk, std::chrono::milliseconds(ms), [&] {
        for (size_t i = from; i < g_logs.size(); ++i) {
            if (g_logs[i].find(needle) != std::string::npos) return true;
        }
        return false;
    });
}

struct Events {
    mutable std::mutex      mu;
    std::condition_variable cv;
    std::vector<int>        connects;
    std::vector<int>        disconnects;
    std::vector<Message>    messages;
    std::vector<std::pair<std::string, int>> subs;

    void add_connect(int rc)
    {
        { std::lock_guard<std::mutex> lk(mu); connects.push_back(rc); }
        cv.notify_all();
    }
    void add_disconnect(int rc)
    {
        { std::lock_guard<std::mutex> lk(mu); disconnects.push_back(rc); }
        cv.notify_all();
    }
    void add_message(const Message& m)
    {
        { std::lock_guard<std::mutex> lk(mu); messages.push_back(m); }
        cv.notify_all();
    }
    void add_sub(const std::string& topic, int granted)
    {
        { std::lock_guard<std::mutex> lk(mu); subs.emplace_back(topic, granted); }
        cv.notify_all();
    }

    template <typename Pred>
    bool wait(Pred pred,
              std::chrono::milliseconds timeout = std::chrono::milliseconds(5000))
    {
        std::unique_lock<std::mutex> lk(mu);
        return cv.wait_for(lk, timeout, [&] { return pred(*this); });
    }

    bool wait_connect(int rc, int ms = 5000)
    {
        return wait([rc](const Events& e) {
            return std::find(e.connects.begin(), e.connects.end(), rc)
                   != e.connects.end();
        }, std::chrono::milliseconds(ms));
    }
    bool wait_disconnect_nonzero(int ms = 5000)
    {
        return wait([](const Events& e) {
            for (int rc : e.disconnects) if (rc != 0) return true;
            return false;
        }, std::chrono::milliseconds(ms));
    }
    bool wait_message_count(size_t n, int ms = 5000)
    {
        return wait([n](const Events& e) { return e.messages.size() >= n; },
                    std::chrono::milliseconds(ms));
    }
    bool wait_sub_count(size_t n, int ms = 5000)
    {
        return wait([n](const Events& e) { return e.subs.size() >= n; },
                    std::chrono::milliseconds(ms));
    }

    std::vector<int> connects_snapshot() const
    {
        std::lock_guard<std::mutex> lk(mu);
        return connects;
    }
    std::vector<int> disconnects_snapshot() const
    {
        std::lock_guard<std::mutex> lk(mu);
        return disconnects;
    }
    std::vector<Message> messages_snapshot() const
    {
        std::lock_guard<std::mutex> lk(mu);
        return messages;
    }
    std::vector<std::pair<std::string, int>> subs_snapshot() const
    {
        std::lock_guard<std::mutex> lk(mu);
        return subs;
    }
    size_t sub_count() const
    {
        std::lock_guard<std::mutex> lk(mu);
        return subs.size();
    }
    size_t message_count() const
    {
        std::lock_guard<std::mutex> lk(mu);
        return messages.size();
    }
};

struct TestEnv {
    fs::path    dir;
    std::string cert_pem;
    std::string key_pem;
    std::string cert_path;
    std::string key_path;
    bool        ok = false;

    explicit TestEnv(const std::string& cn = "TESTDEVICE")
    {
        const auto stamp = static_cast<unsigned long long>(
            Clock::now().time_since_epoch().count());
        dir = fs::temp_directory_path() /
              ("obn-mqtt-client-test-" + std::to_string(::getpid()) + "-" +
               std::to_string(stamp));
        std::error_code ec;
        fs::create_directories(dir, ec);
        if (ec) return;
        if (!lanmock::make_self_signed(cert_pem, key_pem, cn)) return;
        cert_path = (dir / "cert.pem").string();
        key_path  = (dir / "key.pem").string();
        std::ofstream c(cert_path, std::ios::binary);
        std::ofstream k(key_path, std::ios::binary);
        c << cert_pem;
        k << key_pem;
        ok = static_cast<bool>(c) && static_cast<bool>(k);
    }

    bool make_other_cert(const std::string& tag, const std::string& cn,
                         std::string& cert_out)
    {
        std::string c, k;
        if (!lanmock::make_self_signed(c, k, cn)) return false;
        const fs::path cp = dir / (tag + ".pem");
        const fs::path kp = dir / (tag + ".key");
        std::ofstream cf(cp, std::ios::binary);
        std::ofstream kf(kp, std::ios::binary);
        cf << c;
        kf << k;
        if (!cf || !kf) return false;
        cert_out = cp.string();
        return true;
    }

    ~TestEnv()
    {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
};

ConnectConfig make_tls_cfg(int port, const std::string& ca_file,
                           bool insecure, const std::string& verify_host)
{
    ConnectConfig cfg;
    cfg.host                = "127.0.0.1";
    cfg.port                = port;
    cfg.use_tls             = true;
    cfg.ca_file             = ca_file;
    cfg.tls_insecure        = insecure;
    cfg.tls_verify_hostname = verify_host;
    cfg.keepalive_s         = 20;
    return cfg;
}

std::string slurp(const fs::path& p)
{
    std::ifstream in(p, std::ios::binary);
    std::ostringstream os;
    os << in.rdbuf();
    return os.str();
}

size_t count_occurrences(const std::string& text, const std::string& needle)
{
    size_t n = 0;
    size_t pos = 0;
    while ((pos = text.find(needle, pos)) != std::string::npos) {
        ++n;
        pos += needle.size();
    }
    return n;
}

std::set<std::string> trust_bundle_files()
{
    std::set<std::string> out;
    const std::string prefix = "obn-trust-" + std::to_string(::getpid()) + "-";
    std::error_code ec;
    const fs::path tmp = fs::temp_directory_path(ec);
    if (ec) return out;
    fs::directory_iterator it(tmp, ec), end;
    while (!ec && it != end) {
        const std::string name = it->path().filename().string();
        if (name.rfind(prefix, 0) == 0) out.insert(it->path().string());
        it.increment(ec);
    }
    return out;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

static int test_static_mappings_and_thresholds()
{
    CHECK(std::string(Client::connack_str(0)) == "accepted");
    CHECK(std::string(Client::connack_str(1)) == "unacceptable protocol version");
    CHECK(std::string(Client::connack_str(2)) == "identifier rejected");
    CHECK(std::string(Client::connack_str(3)) == "server unavailable");
    CHECK(std::string(Client::connack_str(4)) == "bad username or password");
    CHECK(std::string(Client::connack_str(5)) == "not authorized");
    CHECK(std::string(Client::connack_str(6)) == "unknown connack code");
    CHECK(std::string(Client::connack_str(255)) == "unknown connack code");
    CHECK(std::string(Client::connack_str(-1)) == "unknown connack code");

    CHECK(std::string(Client::err_str(MOSQ_ERR_SUCCESS)) ==
          std::string(mosquitto_strerror(MOSQ_ERR_SUCCESS)));
    CHECK(std::string(Client::err_str(MOSQ_ERR_INVAL)) ==
          std::string(mosquitto_strerror(MOSQ_ERR_INVAL)));

    const std::string plain = Client::detailed_err(MOSQ_ERR_INVAL, 12345, 999);
    CHECK(plain == std::string(mosquitto_strerror(MOSQ_ERR_INVAL)));
    CHECK(plain.find("errno=") == std::string::npos);
    CHECK(plain.find("[WSA=") == std::string::npos);

    const std::string errno_base =
        std::string(mosquitto_strerror(MOSQ_ERR_ERRNO));
    const std::string with_errno = Client::detailed_err(MOSQ_ERR_ERRNO, 0, 111);
    CHECK(with_errno.rfind(errno_base, 0) == 0);
    CHECK(with_errno.find(" [errno=111]") != std::string::npos);
    CHECK(with_errno.size() == errno_base.size() +
                               std::string(" [errno=111]").size());
    CHECK(with_errno.find("[WSA=") == std::string::npos);
    CHECK(with_errno.find("unpatched libmosquitto") == std::string::npos);

    CHECK(Client::test_log_every_for(0) == 1);
    CHECK(Client::test_log_every_for(19) == 1);
    CHECK(Client::test_log_every_for(20) == 10);
    CHECK(Client::test_log_every_for(119) == 10);
    CHECK(Client::test_log_every_for(120) == 30);
    CHECK(Client::test_log_every_for(3600) == 30);
    return 0;
}

static int test_constructor_and_empty_client_id()
{
    bool threw = false;
    std::string what;
    try {
        Client bad(std::string(1, '\xFF'));
    } catch (const std::runtime_error& e) {
        threw = true;
        what = e.what();
    }
    CHECK(threw);
    CHECK(what == "mosquitto_new failed");

    TestEnv env("TESTDEVICE");
    CHECK(env.ok);
    lanmock::TlsBrokerMock broker(env.cert_path, env.key_path, 0);
    CHECK(broker.port() > 0);

    Events ev;
    Client c("");
    c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
    const ConnectConfig cfg = make_tls_cfg(broker.port(), env.cert_path,
                                           true, "");
    CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
    CHECK(ev.wait_connect(0, 5000));
    CHECK(c.is_connected());
    CHECK(broker.got_connect());
    CHECK(broker.client_id().empty());
    c.disconnect();
    return 0;
}

static int test_basic_connect_publish_message_subscribe()
{
    TestEnv env("TESTDEVICE");
    CHECK(env.ok);
    lanmock::TlsBrokerMock broker(env.cert_path, env.key_path, 0);
    CHECK(broker.port() > 0);
    broker.set_suback_grant(1);

    Events ev;
    const size_t mark = log_mark();
    Client c("mqtt-test-client");
    c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
    c.set_on_disconnect([&ev](int rc) { ev.add_disconnect(rc); });
    c.set_on_message([&ev](const Message& m) { ev.add_message(m); });
    c.set_on_subscribe([&ev](const std::string& t, int g) { ev.add_sub(t, g); });

    ConnectConfig cfg = make_tls_cfg(broker.port(), env.cert_path, true, "");
    cfg.username    = "testuser";
    cfg.password    = "testpass";
    cfg.keepalive_s = 20;
    CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
    CHECK(ev.wait_connect(0, 5000));
    CHECK(c.is_connected());
    CHECK(wait_until([&] { return broker.got_connect(); }, 3000));
    CHECK(broker.client_id() == "mqtt-test-client");
    CHECK(broker.username() == "testuser");
    CHECK(broker.keepalive() == 20);
    CHECK(broker.clean_session());
    CHECK(broker.proto_level() == 4);

    CHECK(wait_log(mark, "mqtt connect host=127.0.0.1 port=", 1000));
    CHECK(has_log(mark, "mqtt connect callback rc=0 (accepted)"));
    CHECK(has_log_with(mark, "mqtt using ca bundle", "verify_peer=0, skip_chain=0, insecure=1"));

    // Invalid QoS is rejected before anything reaches the broker.
    CHECK(c.subscribe("device/TESTDEVICE/report", 5) == MOSQ_ERR_INVAL);
    CHECK(ev.sub_count() == 0);

    CHECK(c.subscribe("device/TESTDEVICE/report", 1) == MOSQ_ERR_SUCCESS);
    CHECK(ev.wait_sub_count(1, 3000));
    const auto subs = ev.subs_snapshot();
    CHECK(subs.size() == 1);
    CHECK(subs[0].first == "device/TESTDEVICE/report");
    CHECK(subs[0].second == 1);
    CHECK(wait_until([&] {
        for (const auto& t : broker.subscriptions()) {
            if (t == "device/TESTDEVICE/report") return true;
        }
        return false;
    }, 3000));
    const auto sub_qos = broker.subscription_qos();
    CHECK(!sub_qos.empty() && sub_qos[0] == 1);
    CHECK(has_log_with(mark, "mqtt subscribe callback mid=", "qos=1"));

    // A rejected subscription (SUBACK 0x80) is mapped to its topic and
    // reported with granted QoS 128.
    broker.set_suback_grant(0x80);
    CHECK(c.subscribe("device/TESTDEVICE/rejected", 1) == MOSQ_ERR_SUCCESS);
    CHECK(ev.wait_sub_count(2, 3000));
    {
        const auto rejected = ev.subs_snapshot();
        CHECK(rejected.size() == 2);
        CHECK(rejected[1].first == "device/TESTDEVICE/rejected");
        CHECK(rejected[1].second == 128);
    }
    CHECK(has_log_with(mark, "mqtt subscribe callback mid=", "qos=128"));

    const std::string request_payload = "{\"cmd\":\"test_request\"}";
    CHECK(c.publish("device/TESTDEVICE/request", request_payload, 1, true) ==
          MOSQ_ERR_SUCCESS);
    CHECK(wait_until([&] {
        for (const auto& p : broker.pubs()) {
            if (p.topic == "device/TESTDEVICE/request" &&
                p.payload == request_payload && p.qos == 1 && p.retain) {
                return true;
            }
        }
        return false;
    }, 3000));
    CHECK(has_log_with(mark, "mqtt publish topic=device/TESTDEVICE/request",
                       "retain=1"));
    CHECK(has_log_with(mark, "mqtt publish payload=", request_payload));

    CHECK(c.unsubscribe("device/TESTDEVICE/report") == MOSQ_ERR_SUCCESS);
    CHECK(wait_until([&] {
        for (const auto& t : broker.unsubscriptions()) {
            if (t == "device/TESTDEVICE/report") return true;
        }
        return false;
    }, 3000));

    // Server-pushed PUBLISH with explicit QoS and retain flags.
    const std::string push_payload = "{\"push\":1}";
    broker.queue_publish("device/TESTDEVICE/report", push_payload, 1, true);
    CHECK(ev.wait_message_count(1, 3000));
    {
        const auto msgs = ev.messages_snapshot();
        CHECK(msgs.size() >= 1);
        CHECK(msgs[0].topic == "device/TESTDEVICE/report");
        CHECK(msgs[0].payload == push_payload);
        CHECK(msgs[0].qos == 1);
        CHECK(msgs[0].retain);
    }
    CHECK(has_log_with(mark, "mqtt msg topic=device/TESTDEVICE/report", "qos=1"));
    CHECK(has_log_with(mark, "mqtt msg payload=", push_payload));

    // Empty payload push exercises the zero-length payload branches.
    broker.queue_publish("device/TESTDEVICE/report", "", 0, false);
    CHECK(ev.wait_message_count(2, 3000));
    {
        const auto msgs = ev.messages_snapshot();
        CHECK(msgs.size() >= 2);
        CHECK(msgs[1].topic == "device/TESTDEVICE/report");
        CHECK(msgs[1].payload.empty());
        CHECK(msgs[1].qos == 0);
        CHECK(!msgs[1].retain);
    }

    // A received message with no registered callback is logged and dropped.
    c.set_on_message({});
    const size_t silent_mark = log_mark();
    broker.queue_publish("device/TESTDEVICE/silent", "ignored", 0, false);
    CHECK(wait_log(silent_mark, "mqtt msg topic=device/TESTDEVICE/silent", 3000));
    CHECK(ev.message_count() == 2);

    const size_t disconnect_mark = log_mark();
    c.disconnect();
    CHECK(wait_until([&] { return broker.disconnect_count() >= 1; }, 3000));
    CHECK(has_log_with(disconnect_mark, "mqtt disconnect: was_connected=1",
                       "loop_stop_rc=0"));
    return 0;
}

static int test_preconnect_calls_and_disconnect_without_loop()
{
    Events ev;
    Client c("mqtt-preconnect");
    c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
    c.set_on_disconnect([&ev](int rc) { ev.add_disconnect(rc); });
    c.set_on_subscribe([&ev](const std::string& t, int g) { ev.add_sub(t, g); });

    const size_t mark = log_mark();
    CHECK(c.subscribe("device/TESTDEVICE/report", 0) == MOSQ_ERR_NO_CONN);
    CHECK(c.unsubscribe("device/TESTDEVICE/report") == MOSQ_ERR_NO_CONN);
    const std::string payload = "{\"pre\":1}";
    CHECK(c.publish("device/TESTDEVICE/request", payload, 0, true) ==
          MOSQ_ERR_NO_CONN);
    CHECK(!c.is_connected());
    CHECK(ev.connects_snapshot().empty());
    CHECK(ev.subs_snapshot().empty());

    CHECK(has_log_with(mark, "mqtt publish topic=device/TESTDEVICE/request",
                       "retain=1"));
    CHECK(has_log_with(mark, "mqtt publish payload=", payload));

    c.disconnect();
    CHECK(has_log_with(mark, "mqtt disconnect: no loop thread running", "rc=4"));
    c.disconnect();  // idempotent with no loop running
    return 0;
}

static int test_username_password_paths()
{
    TestEnv env("TESTDEVICE");
    CHECK(env.ok);
    lanmock::TlsBrokerMock broker(env.cert_path, env.key_path, 0);
    CHECK(broker.port() > 0);

    // Both username and password, over TLS without verification.
    {
        Events ev;
        const size_t mark = log_mark();
        Client c1("mqtt-user-both");
        c1.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
        ConnectConfig cfg = make_tls_cfg(broker.port(), env.cert_path, true, "");
        cfg.username    = "testuser";
        cfg.password    = "testpass";
        cfg.keepalive_s = 15;
        CHECK(c1.connect(cfg) == MOSQ_ERR_SUCCESS);
        CHECK(ev.wait_connect(0, 5000));
        CHECK(broker.username() == "testuser");
        CHECK(broker.keepalive() == 15);
        CHECK(has_log_with(mark, "mqtt connect host=127.0.0.1", "user=testuser"));
        c1.disconnect();
    }

    // Username only: password pointer is null.
    {
        Events ev;
        Client c2("mqtt-user-only");
        c2.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
        ConnectConfig cfg = make_tls_cfg(broker.port(), env.cert_path, true, "");
        cfg.username    = "useronly";
        cfg.password    = "";
        cfg.keepalive_s = 12;
        CHECK(c2.connect(cfg) == MOSQ_ERR_SUCCESS);
        CHECK(ev.wait_connect(0, 5000));
        CHECK(broker.username() == "useronly");
        CHECK(broker.keepalive() == 12);
        c2.disconnect();
    }

    // Password without a username is rejected by mosquitto_username_pw_set.
    {
        Events ev;
        const size_t mark = log_mark();
        Client c3("mqtt-pass-only");
        c3.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
        ConnectConfig cfg;
        cfg.host     = "127.0.0.1";
        cfg.port     = 1;
        cfg.use_tls  = false;
        cfg.username = "";
        cfg.password = "pw-without-user";
        CHECK(c3.connect(cfg) == MOSQ_ERR_INVAL);
        CHECK(!c3.is_connected());
        CHECK(ev.connects_snapshot().empty());
        CHECK(has_log(mark, "mqtt username_pw_set rc=3"));
        c3.disconnect();
        CHECK(has_log_with(mark, "mqtt disconnect: no loop thread running", "rc=4"));
    }
    return 0;
}

static int test_connect_async_inval()
{
    Events ev;
    Client c("mqtt-inval-port");
    c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
    c.set_on_disconnect([&ev](int rc) { ev.add_disconnect(rc); });

    const size_t mark = log_mark();
    ConnectConfig cfg;
    cfg.host        = "127.0.0.1";
    cfg.port        = 70000;  // > UINT16_MAX: connect_init rejects before network
    cfg.use_tls     = false;
    cfg.keepalive_s = 20;
    CHECK(c.connect(cfg) == MOSQ_ERR_INVAL);
    CHECK(!c.is_connected());
    CHECK(ev.connects_snapshot().empty());
    CHECK(has_log(mark, "mqtt connect_async rc=3"));
    CHECK(!has_log(mark, "loop will reconnect in background"));
    c.disconnect();
    CHECK(has_log_with(mark, "mqtt disconnect: no loop thread running", "rc=4"));
    return 0;
}

static int test_connect_async_retryable_and_loop_start_failure()
{
    Events ev;
    Client c("mqtt-retry-loop");
    c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });

    const size_t mark = log_mark();
    ConnectConfig cfg;
    cfg.host        = "127.0.0.1";
    cfg.port        = 0;       // unix-socket path lookup fails -> MOSQ_ERR_ERRNO
    cfg.use_tls     = false;
    cfg.keepalive_s = 20;

    CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
    CHECK(wait_log(mark, "mqtt connect_async to 127.0.0.1:0 rc=14", 1000));
    CHECK(has_log(mark, "loop will reconnect in background"));
    CHECK(has_log_with(mark, "mqtt connect_async to 127.0.0.1:0 rc=14",
                       "[errno="));
    CHECK(ev.connects_snapshot().empty());
    CHECK(!c.is_connected());

    // A second connect on the already-threaded client fails loop_start.
    const size_t mark2 = log_mark();
    CHECK(c.connect(cfg) == MOSQ_ERR_INVAL);
    CHECK(has_log(mark2, "mqtt loop_start rc=3"));
    CHECK(has_log(mark2, "mqtt connect_async to 127.0.0.1:0 rc=14"));

    const size_t mark3 = log_mark();
    c.disconnect();
    CHECK(has_log_with(mark3, "mqtt disconnect: was_connected=0",
                       "loop_stop_rc=0"));
    return 0;
}

static int test_destructor_without_disconnect()
{
    lanmock::MqttBrokerMock broker;
    CHECK(broker.port() > 0);

    // Connected client: destructor issues DISCONNECT and a graceful loop stop.
    {
        Events ev;
        const size_t mark = log_mark();
        {
            Client c("mqtt-dtor-connected");
            c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
            ConnectConfig cfg;
            cfg.host        = "127.0.0.1";
            cfg.port        = broker.port();
            cfg.use_tls     = false;
            cfg.keepalive_s = 20;
            CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
            CHECK(ev.wait_connect(0, 3000));
            CHECK(c.is_connected());
        }
        CHECK(wait_log(mark, "mqtt destroy: sending DISCONNECT from destructor",
                       2000));
        CHECK(has_log_with(mark, "mqtt destroy: sending DISCONNECT from destructor",
                           "was_connected=1"));
        CHECK(wait_until([&] { return broker.disconnect_count() >= 1; }, 2000));
    }

    // Never-connected client: destructor force-stops the loop thread.
    {
        const size_t mark = log_mark();
        {
            Client c("mqtt-dtor-retry");
            ConnectConfig cfg;
            cfg.host        = "127.0.0.1";
            cfg.port        = 0;
            cfg.use_tls     = false;
            cfg.keepalive_s = 20;
            CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
            CHECK(!c.is_connected());
        }
        CHECK(has_log_with(mark, "mqtt destroy: sending DISCONNECT from destructor",
                           "was_connected=0"));
    }
    return 0;
}

static int test_tls_missing_ca_with_lan_verify()
{
    EnvGuard envg;
    envg.unset("OBN_SKIP_TLS_VERIFY");
    CHECK(obn::lan_tls::verify_enabled());

    Events ev;
    const size_t mark = log_mark();
    Client c("mqtt-missing-ca");
    c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
    ConnectConfig cfg = make_tls_cfg(1, "", false, "TESTDEVICE");
    CHECK(c.connect(cfg) == MOSQ_ERR_TLS);
    CHECK(!c.is_connected());
    CHECK(ev.connects_snapshot().empty());
    CHECK(has_log(mark, "mqtt LAN TLS verify enabled but ca_file is empty"));
    c.disconnect();
    CHECK(has_log_with(mark, "mqtt disconnect: no loop thread running", "rc=4"));
    return 0;
}

static int test_tls_set_failure()
{
    Events ev;
    const size_t mark = log_mark();
    Client c("mqtt-bad-ca");
    c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
    ConnectConfig cfg = make_tls_cfg(1, "/nonexistent/obn-mqtt-test-ca.pem",
                                     false, "");
    CHECK(c.connect(cfg) == MOSQ_ERR_INVAL);
    CHECK(!c.is_connected());
    CHECK(ev.connects_snapshot().empty());
    CHECK(has_log_with(mark, "mqtt tls_set rc=3",
                       "cafile=/nonexistent/obn-mqtt-test-ca.pem"));
    c.disconnect();
    CHECK(has_log_with(mark, "mqtt disconnect: no loop thread running", "rc=4"));
    return 0;
}

static int test_lan_hostname_verify_success()
{
    EnvGuard envg;
    envg.unset("OBN_SKIP_TLS_VERIFY");
    envg.unset("OBN_LAN_TLS_PEER_127_0_0_1");
    envg.unset("OBN_CONFIG_DIR");
    CHECK(obn::lan_tls::verify_enabled());

    TestEnv env("TESTDEVICE");
    CHECK(env.ok);
    lanmock::TlsBrokerMock broker(env.cert_path, env.key_path, 0);
    CHECK(broker.port() > 0);

    Events ev;
    const size_t mark = log_mark();
    Client c("mqtt-lan-verify");
    c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
    c.set_on_disconnect([&ev](int rc) { ev.add_disconnect(rc); });
    ConnectConfig cfg = make_tls_cfg(broker.port(), env.cert_path, false,
                                     "TESTDEVICE");
    CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
    CHECK(ev.wait_connect(0, 5000));
    CHECK(c.is_connected());
    CHECK(broker.got_connect());
    CHECK(has_log_with(mark, "mqtt using ca bundle",
                       "verify_peer=1, skip_chain=0, insecure=0"));
    CHECK(has_log(mark, "mqtt connect callback rc=0 (accepted)"));

    const size_t dmark = log_mark();
    c.disconnect();
    CHECK(wait_until([&] { return broker.disconnect_count() >= 1; }, 3000));
    CHECK(has_log_with(dmark, "mqtt disconnect: was_connected=1",
                       "loop_stop_rc=0"));
    return 0;
}

static int test_tls_merged_trust_bundle()
{
    EnvGuard envg;
    envg.unset("OBN_SKIP_TLS_VERIFY");
    envg.unset("OBN_CONFIG_DIR");
    TestEnv env("TESTDEVICE");
    CHECK(env.ok);
    envg.set("OBN_LAN_TLS_PEER_127_0_0_1", env.cert_path);
    CHECK(obn::lan_tls::verify_enabled());

    lanmock::TlsBrokerMock broker(env.cert_path, env.key_path, 0);
    CHECK(broker.port() > 0);

    const auto before = trust_bundle_files();
    Events ev;
    const size_t mark = log_mark();
    Client c("mqtt-merged-bundle");
    c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
    ConnectConfig cfg = make_tls_cfg(broker.port(), env.cert_path, false,
                                     "TESTDEVICE");
    CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
    CHECK(ev.wait_connect(0, 5000));
    CHECK(c.is_connected());

    std::vector<std::string> created;
    for (const auto& p : trust_bundle_files()) {
        if (!before.count(p)) created.push_back(p);
    }
    CHECK(!created.empty());
    const std::string bundle_text = slurp(created.front());
    CHECK(count_occurrences(bundle_text, "-----BEGIN CERTIFICATE-----") >= 2);
    CHECK(has_log_with(mark, "obn-trust-",
                       "verify_peer=1, skip_chain=0, insecure=0"));

    const size_t dmark = log_mark();
    c.disconnect();
    CHECK(wait_until([&] { return broker.disconnect_count() >= 1; }, 3000));
    bool still_there = false;
    for (const auto& p : trust_bundle_files()) {
        if (std::find(created.begin(), created.end(), p) != created.end())
            still_there = true;
    }
    CHECK(!still_there);
    CHECK(has_log_with(dmark, "mqtt disconnect: was_connected=1",
                       "loop_stop_rc=0"));
    return 0;
}

static int test_tls_verification_rejected()
{
    EnvGuard envg;
    envg.unset("OBN_SKIP_TLS_VERIFY");
    envg.unset("OBN_LAN_TLS_PEER_127_0_0_1");
    envg.unset("OBN_CONFIG_DIR");
    CHECK(obn::lan_tls::verify_enabled());

    TestEnv env("TESTDEVICE");
    CHECK(env.ok);
    std::string wrong_ca;
    CHECK(env.make_other_cert("wrongca", "TESTDEVICE", wrong_ca));
    lanmock::TlsBrokerMock broker(env.cert_path, env.key_path, 0);
    CHECK(broker.port() > 0);

    // Trust anchor does not match the server certificate chain.
    {
        Events ev;
        const size_t mark = log_mark();
        Client c("mqtt-wrong-ca");
        c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
        c.set_on_disconnect([&ev](int rc) { ev.add_disconnect(rc); });
        ConnectConfig cfg = make_tls_cfg(broker.port(), wrong_ca, false,
                                         "TESTDEVICE");
        CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
        CHECK(ev.wait_disconnect_nonzero(5000));
        CHECK(ev.connects_snapshot().empty());
        CHECK(!c.is_connected());
        CHECK(has_log(mark, "mqtt disconnect callback rc="));
        c.disconnect();
    }

    // Valid chain, but the configured LAN hostname does not match the cert CN.
    {
        Events ev;
        const size_t mark = log_mark();
        Client c("mqtt-wrong-host");
        c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
        c.set_on_disconnect([&ev](int rc) { ev.add_disconnect(rc); });
        ConnectConfig cfg = make_tls_cfg(broker.port(), env.cert_path, false,
                                         "WRONG-HOST-NAME");
        CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
        CHECK(ev.wait_disconnect_nonzero(5000));
        CHECK(ev.connects_snapshot().empty());
        CHECK(!c.is_connected());
        CHECK(has_log(mark, "mqtt disconnect callback rc="));
        c.disconnect();
    }
    CHECK(!broker.got_connect());
    return 0;
}

static int test_tls_insecure_no_ca_and_skip_chain()
{
    TestEnv env("TESTDEVICE");
    CHECK(env.ok);
    lanmock::TlsBrokerMock broker(env.cert_path, env.key_path, 0);
    CHECK(broker.port() > 0);

    // tls_insecure with no CA file: Linux system trust paths are probed,
    // verification is off, and the handshake succeeds against a self-signed
    // server certificate.
    {
        Events ev;
        const size_t mark = log_mark();
        Client c("mqtt-insecure-noca");
        c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
        ConnectConfig cfg = make_tls_cfg(broker.port(), "", true, "");
        CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
        CHECK(ev.wait_connect(0, 5000));
        CHECK(c.is_connected());
        CHECK(has_log_with(mark, "mqtt connect host=127.0.0.1",
                           "tls=1 insecure=1"));
        c.disconnect();
    }

    // tls_skip_chain_verify with a CA file disables chain verification without
    // setting tls_insecure.
    {
        Events ev;
        const size_t mark = log_mark();
        Client c("mqtt-skip-chain");
        c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
        ConnectConfig cfg = make_tls_cfg(broker.port(), env.cert_path, false,
                                         "");
        cfg.tls_skip_chain_verify = true;
        CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
        CHECK(ev.wait_connect(0, 5000));
        CHECK(c.is_connected());
        CHECK(has_log_with(mark, "mqtt using ca bundle",
                           "verify_peer=0, skip_chain=1, insecure=0"));
        c.disconnect();
    }

    // LAN hostname verify requested but tls_insecure overrides it and no CA
    // file is supplied: verification is skipped and the system trust paths
    // are used with SSL_VERIFY_NONE.
    {
        Events ev;
        Client c("mqtt-insecure-lan-noca");
        c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
        ConnectConfig cfg = make_tls_cfg(broker.port(), "", true,
                                         "TESTDEVICE");
        CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
        CHECK(ev.wait_connect(0, 5000));
        CHECK(c.is_connected());
        c.disconnect();
    }
    CHECK(wait_until([&] { return broker.connect_count() >= 3; }, 3000));
    return 0;
}

static int test_lan_verify_disabled_by_env()
{
    EnvGuard envg;
    envg.unset("OBN_LAN_TLS_PEER_127_0_0_1");
    envg.unset("OBN_CONFIG_DIR");
    envg.set("OBN_SKIP_TLS_VERIFY", "1");
    const size_t mark = log_mark();
    CHECK(!obn::lan_tls::verify_enabled());

    TestEnv env("TESTDEVICE");
    CHECK(env.ok);
    lanmock::TlsBrokerMock broker(env.cert_path, env.key_path, 0);
    CHECK(broker.port() > 0);

    Events ev;
    Client c("mqtt-env-skip-verify");
    c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
    ConnectConfig cfg = make_tls_cfg(broker.port(), env.cert_path, false,
                                     "TESTDEVICE");
    CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
    CHECK(ev.wait_connect(0, 5000));
    CHECK(c.is_connected());
    CHECK(has_log(mark, "lan_tls_skip_verify"));
    CHECK(has_log_with(mark, "mqtt using ca bundle",
                       "verify_peer=0, skip_chain=0, insecure=1"));
    c.disconnect();
    return 0;
}

static int test_connack_failure_and_reconnect()
{
    TestEnv env("TESTDEVICE");
    CHECK(env.ok);
    lanmock::TlsBrokerMock broker(env.cert_path, env.key_path, 5);
    CHECK(broker.port() > 0);

    Events ev;
    const size_t mark = log_mark();
    Client c("mqtt-connack-retry");
    c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
    c.set_on_disconnect([&ev](int rc) { ev.add_disconnect(rc); });
    ConnectConfig cfg = make_tls_cfg(broker.port(), env.cert_path, false,
                                     "TESTDEVICE");
    CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);

    CHECK(ev.wait_connect(5, 4000));
    CHECK(!c.is_connected());
    CHECK(has_log(mark, "mqtt connect callback rc=5 (not authorized)"));
    CHECK(wait_until([&] { return broker.connect_count() >= 1; }, 2000));
    CHECK(wait_log(mark, "mqtt disconnect callback rc=", 2000));

    // Once the broker accepts, the flat retry delay reconnects and succeeds.
    broker.set_connack_rc(0);
    CHECK(ev.wait_connect(0, 5000));
    CHECK(c.is_connected());
    CHECK(wait_until([&] { return broker.connect_count() >= 2; }, 2000));
    const auto attempts = ev.connects_snapshot();
    CHECK(attempts.size() >= 2);
    CHECK(attempts[0] == 5);
    CHECK(attempts[1] == 0);

    const size_t dmark = log_mark();
    c.disconnect();
    CHECK(wait_until([&] { return broker.disconnect_count() >= 1; }, 3000));
    CHECK(has_log_with(dmark, "mqtt disconnect: was_connected=1",
                       "loop_stop_rc=0"));
    return 0;
}

static int test_disconnect_before_connack_and_reconnect()
{
    TestEnv env("TESTDEVICE");
    CHECK(env.ok);
    lanmock::TlsBrokerMock broker(env.cert_path, env.key_path, 0);
    CHECK(broker.port() > 0);
    broker.set_withhold_connack(true);

    Events ev;
    const size_t mark = log_mark();
    Client c("mqtt-no-connack");
    c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
    c.set_on_disconnect([&ev](int rc) { ev.add_disconnect(rc); });
    ConnectConfig cfg = make_tls_cfg(broker.port(), env.cert_path, false,
                                     "TESTDEVICE");
    CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
    CHECK(wait_until([&] { return broker.got_connect(); }, 3000));
    CHECK(!broker.got_connack());

    // No CONNACK means no on_connect callback and not connected.
    CHECK(!ev.wait([](const Events& e) { return !e.connects.empty(); },
                   std::chrono::milliseconds(400)));
    CHECK(!c.is_connected());

    // Close the TCP/TLS session before CONNACK: disconnect callback fires.
    broker.close_client_cleanly();
    CHECK(ev.wait_disconnect_nonzero(3000));
    CHECK(wait_log(mark, "mqtt disconnect callback rc=", 1000));
    CHECK(ev.connects_snapshot().empty());
    CHECK(!c.is_connected());

    // Reconnecting after the broker starts answering CONNACK succeeds.
    broker.set_withhold_connack(false);
    CHECK(ev.wait_connect(0, 5000));
    CHECK(c.is_connected());
    CHECK(broker.got_connack());
    CHECK(broker.connect_count() >= 2);

    const size_t dmark = log_mark();
    c.disconnect();
    CHECK(wait_until([&] { return broker.disconnect_count() >= 1; }, 3000));
    CHECK(has_log_with(dmark, "mqtt disconnect: was_connected=1",
                       "loop_stop_rc=0"));
    return 0;
}

static int test_watch_progress_initial_outage()
{
    Events ev;
    Client c("mqtt-watch-initial");
    c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });

    const size_t mark = log_mark();
    ConnectConfig cfg;
    cfg.host        = "127.0.0.1";
    cfg.port        = 0;
    cfg.use_tls     = false;
    cfg.keepalive_s = 20;
    CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
    CHECK(wait_log(mark, "mqtt 127.0.0.1:0: not connected for ", 2500));
    CHECK(has_log_with(mark, "mqtt 127.0.0.1:0: not connected for ", "s"));
    CHECK(ev.connects_snapshot().empty());
    c.disconnect();
    return 0;
}

static int test_watch_outage_transition()
{
    auto broker = std::make_unique<lanmock::MqttBrokerMock>();
    CHECK(broker->port() > 0);
    const int port = broker->port();

    Events ev;
    Client c("mqtt-watch-transition");
    c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
    c.set_on_disconnect([&ev](int rc) { ev.add_disconnect(rc); });

    const size_t mark = log_mark();
    ConnectConfig cfg;
    cfg.host        = "127.0.0.1";
    cfg.port        = port;
    cfg.use_tls     = false;
    cfg.keepalive_s = 20;
    CHECK(c.connect(cfg) == MOSQ_ERR_SUCCESS);
    CHECK(ev.wait_connect(0, 3000));
    CHECK(c.is_connected());

    // Let the supervisor observe at least one connected tick.
    std::this_thread::sleep_for(std::chrono::milliseconds(1300));
    CHECK(!has_log(mark, "not connected for "));

    const size_t drop_mark = log_mark();
    broker.reset();  // close listener + connection; retries now fail
    CHECK(ev.wait_disconnect_nonzero(4000));
    CHECK(!c.is_connected());
    const std::string expected =
        "mqtt 127.0.0.1:" + std::to_string(port) + ": not connected for ";
    CHECK(wait_log(drop_mark, expected, 3500));
    c.disconnect();
    return 0;
}

static int test_direct_callback_edge_cases()
{
    const size_t mark = log_mark();

    // Null user data pointers are rejected before dereference.
    Client::test_on_connect(nullptr, 0);
    Client::test_on_disconnect(nullptr, 0);
    Client::test_on_message(nullptr, nullptr);
    Client::test_on_subscribe(nullptr, 1, 1, nullptr);

    // Clients without registered callbacks still update connection state.
    {
        Client c("mqtt-hook-no-cb");
        CHECK(!c.is_connected());
        Client::test_on_connect(&c, 0);
        CHECK(c.is_connected());
        CHECK(has_log_with(mark, "mqtt connect callback rc=0", "accepted"));
        Client::test_on_disconnect(&c, 0);
        CHECK(!c.is_connected());
        CHECK(has_log(mark, "mqtt disconnect callback rc=0"));
        Client::test_on_message(&c, nullptr);
        Client::test_on_subscribe(&c, 7, 1, nullptr);
    }

    // Registered callbacks receive the mapped values.
    {
        Events ev;
        Client c("mqtt-hook-cb");
        c.set_on_connect([&ev](int rc) { ev.add_connect(rc); });
        c.set_on_disconnect([&ev](int rc) { ev.add_disconnect(rc); });
        c.set_on_message([&ev](const Message& m) { ev.add_message(m); });
        c.set_on_subscribe([&ev](const std::string& t, int g) {
            ev.add_sub(t, g);
        });

        Client::test_on_connect(&c, 2);
        CHECK(!c.is_connected());
        CHECK(ev.connects_snapshot().size() == 1);
        CHECK(ev.connects_snapshot()[0] == 2);
        CHECK(has_log_with(mark, "mqtt connect callback rc=2",
                           "identifier rejected"));
        Client::test_on_connect(&c, 0);
        CHECK(c.is_connected());
        CHECK(ev.connects_snapshot().size() == 2);

        Client::test_on_disconnect(&c, 7);
        CHECK(!c.is_connected());
        CHECK(ev.disconnects_snapshot().size() == 1);
        CHECK(ev.disconnects_snapshot()[0] == 7);
        CHECK(has_log(mark, "mqtt disconnect callback rc=7"));

        char topic[] = "edge/topic1";
        char payload[] = "payload-one";
        ::mosquitto_message msg{};
        msg.mid = 1;
        msg.topic = topic;
        msg.payload = payload;
        msg.payloadlen = static_cast<int>(std::string(payload).size());
        msg.qos = 2;
        msg.retain = true;
        Client::test_on_message(&c, &msg);
        {
            const auto msgs = ev.messages_snapshot();
            CHECK(msgs.size() == 1);
            CHECK(msgs[0].topic == "edge/topic1");
            CHECK(msgs[0].payload == "payload-one");
            CHECK(msgs[0].qos == 2);
            CHECK(msgs[0].retain);
        }
        CHECK(has_log_with(mark, "mqtt msg topic=edge/topic1", "qos=2"));
        CHECK(has_log_with(mark, "mqtt msg payload=", "payload-one"));

        // Non-null payload pointer with zero length takes the empty branch.
        char empty_payload[] = "";
        ::mosquitto_message msg2{};
        msg2.mid = 2;
        msg2.topic = topic;
        msg2.payload = empty_payload;
        msg2.payloadlen = 0;
        msg2.qos = 0;
        msg2.retain = false;
        Client::test_on_message(&c, &msg2);
        {
            const auto msgs = ev.messages_snapshot();
            CHECK(msgs.size() == 2);
            CHECK(msgs[1].topic == "edge/topic1");
            CHECK(msgs[1].payload.empty());
            CHECK(msgs[1].qos == 0);
            CHECK(!msgs[1].retain);
        }

        // Defensive null-topic/null-payload message; trace formatting is muted
        // so the null C string is never passed to printf.
        {
            CaptureLevelGuard level(obn::log::LVL_ERROR);
            ::mosquitto_message msg3{};
            msg3.mid = 3;
            msg3.topic = nullptr;
            msg3.payload = nullptr;
            msg3.payloadlen = 0;
            msg3.qos = 0;
            msg3.retain = false;
            Client::test_on_message(&c, &msg3);
        }
        {
            const auto msgs = ev.messages_snapshot();
            CHECK(msgs.size() == 3);
            CHECK(msgs[2].topic.empty());
            CHECK(msgs[2].payload.empty());
        }

        // SUBACK-hook edge cases: unknown packet ids produce no callback,
        // including calls with empty or absent grant lists.
        Client::test_on_subscribe(&c, 4242, 0, nullptr);
        Client::test_on_subscribe(&c, 4243, 1, nullptr);
        int grants[2] = {2, 0};
        Client::test_on_subscribe(&c, 4244, 2, grants);
        CHECK(ev.subs_snapshot().empty());
    }

    // No on_message / on_subscribe registered: message is logged and skipped.
    {
        Events ev;
        Client c("mqtt-hook-silent");
        char topic[] = "edge/silent";
        char payload[] = "x";
        ::mosquitto_message msg{};
        msg.topic = topic;
        msg.payload = payload;
        msg.payloadlen = 1;
        msg.qos = 0;
        msg.retain = false;
        const size_t local_mark = log_mark();
        Client::test_on_message(&c, &msg);
        CHECK(has_log_with(local_mark, "mqtt msg topic=edge/silent", "bytes=1"));
        int grants[1] = {0};
        Client::test_on_subscribe(&c, 9, 1, grants);
        CHECK(!has_log(local_mark, "mqtt subscribe callback mid=9"));
        CHECK(ev.messages_snapshot().empty());
        CHECK(ev.subs_snapshot().empty());
    }
    return 0;
}

} // namespace

int main()
{
    std::signal(SIGPIPE, SIG_IGN);
    ::setenv("OBN_LOG_LEVEL", "trace", 1);
    ::setenv("OBN_LOG_STDERR", "0", 1);
    ::unsetenv("OBN_LOG_FILE");
    ::unsetenv("OBN_SKIP_TLS_VERIFY");
    ::unsetenv("OBN_CONFIG_DIR");
    ::unsetenv("OBN_LAN_TLS_PEER_127_0_0_1");
    obn::log::set_forward(capture_emit, capture_threshold);

    struct Case { const char* name; int (*fn)(); };
    const Case cases[] = {
        {"static_mappings_and_thresholds", test_static_mappings_and_thresholds},
        {"constructor_and_empty_client_id", test_constructor_and_empty_client_id},
        {"basic_connect_publish_message_subscribe",
         test_basic_connect_publish_message_subscribe},
        {"preconnect_calls_and_disconnect_without_loop",
         test_preconnect_calls_and_disconnect_without_loop},
        {"username_password_paths", test_username_password_paths},
        {"connect_async_inval", test_connect_async_inval},
        {"connect_async_retryable_and_loop_start_failure",
         test_connect_async_retryable_and_loop_start_failure},
        {"destructor_without_disconnect", test_destructor_without_disconnect},
        {"tls_missing_ca_with_lan_verify", test_tls_missing_ca_with_lan_verify},
        {"tls_set_failure", test_tls_set_failure},
        {"lan_hostname_verify_success", test_lan_hostname_verify_success},
        {"tls_merged_trust_bundle", test_tls_merged_trust_bundle},
        {"tls_verification_rejected", test_tls_verification_rejected},
        {"tls_insecure_no_ca_and_skip_chain",
         test_tls_insecure_no_ca_and_skip_chain},
        {"lan_verify_disabled_by_env", test_lan_verify_disabled_by_env},
        {"connack_failure_and_reconnect", test_connack_failure_and_reconnect},
        {"disconnect_before_connack_and_reconnect",
         test_disconnect_before_connack_and_reconnect},
        {"watch_progress_initial_outage", test_watch_progress_initial_outage},
        {"watch_outage_transition", test_watch_outage_transition},
        {"direct_callback_edge_cases", test_direct_callback_edge_cases},
    };

    int failures = 0;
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
