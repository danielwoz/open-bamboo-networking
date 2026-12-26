#include "obn/lan_bind_tcp.hpp"
#include "obn/config.hpp"
#include "obn/json_lite.hpp"
#include "obn/log.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>
#include <thread>

#if !defined(_WIN32)
#  include <arpa/inet.h>
#  include <netinet/in.h>
#  include <poll.h>
#  include <sys/socket.h>
#  include <unistd.h>
#endif

static int fail_count = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, \
                         #cond);                                        \
            ++fail_count;                                               \
        }                                                               \
    } while (0)

static void test_round_trip()
{
    const std::string json = R"({"login":{"command":"detect"}})";
    const std::string frame = obn::lan_bind_tcp::encode_frame(json);
    CHECK(frame.size() == json.size() + 6);
    CHECK(static_cast<unsigned char>(frame[0]) == 0xA5);
    CHECK(static_cast<unsigned char>(frame[1]) == 0xA5);
    CHECK(static_cast<unsigned char>(frame[frame.size() - 2]) == 0xA7);
    CHECK(static_cast<unsigned char>(frame[frame.size() - 1]) == 0xA7);

    std::string buf = "noise" + frame + frame;
    auto payloads = obn::lan_bind_tcp::drain_frames(buf);
    CHECK(payloads.size() == 2);
    CHECK(payloads[0] == json);
    CHECK(payloads[1] == json);
    CHECK(buf.empty());
}

static void test_partial_frame()
{
    const std::string json = "{\"a\":1}";
    const std::string frame = obn::lan_bind_tcp::encode_frame(json);
    std::string buf = frame.substr(0, 4);
    auto payloads = obn::lan_bind_tcp::drain_frames(buf);
    CHECK(payloads.empty());
    CHECK(buf.size() == 4);
    buf += frame.substr(4);
    payloads = obn::lan_bind_tcp::drain_frames(buf);
    CHECK(payloads.size() == 1);
    CHECK(payloads[0] == json);
}

static void test_frame_edge_cases()
{
    // Empty payload is still a valid 6-byte frame.
    const std::string empty_frame = obn::lan_bind_tcp::encode_frame("");
    CHECK(empty_frame.size() == 6);
    std::string buf = empty_frame;
    auto payloads = obn::lan_bind_tcp::drain_frames(buf);
    CHECK(payloads.size() == 1 && payloads[0].empty());

    const std::string json = R"({"login":{"command":"detect"}})";
    const std::string frame = obn::lan_bind_tcp::encode_frame(json);

    // A frame claiming a total below kMinFrame is skipped and scanning
    // continues at the next magic pair.
    {
        std::string bad("\xa5\xa5\x04\x00zz", 6);
        std::string b = bad + frame;
        auto got = obn::lan_bind_tcp::drain_frames(b);
        CHECK(got.size() == 1 && got[0] == json);
        CHECK(b.empty());
    }

    // A bad tail magic is skipped; the following valid frame still parses.
    {
        std::string broken = frame;
        broken[broken.size() - 1] = '\x00';
        std::string b = broken + frame;
        auto got = obn::lan_bind_tcp::drain_frames(b);
        CHECK(got.size() == 1 && got[0] == json);
        CHECK(b.empty());
    }

    // No magic anywhere clears the buffer.
    {
        std::string b = "no magic bytes here";
        auto got = obn::lan_bind_tcp::drain_frames(b);
        CHECK(got.empty());
        CHECK(b.empty());
    }

    // Oversize payloads cannot be represented by the 16-bit length.
    CHECK(obn::lan_bind_tcp::encode_frame(std::string(65535, 'x')).empty());
    CHECK(!obn::lan_bind_tcp::encode_frame(std::string(65529, 'x')).empty());
}

#if !defined(_WIN32)
static std::string conf_file_text(const char* extra = "")
{
    return std::string("log_level = error\n"
                       "log_stderr = 0\n"
                       "cloud_global_api_host = https://api.example.test\n"
                       "cloud_global_web_host = https://web.example.test/\n"
                       "cloud_global_mqtt_host = mqtt.example.test\n"
                       "cloud_cn_api_host = https://api.example.cn/\n"
                       "cloud_cn_web_host = http://web.example.cn///\n"
                       "cloud_cn_mqtt_host = mqtt.example.cn\n") + extra;
}

struct ConfDir {
    std::filesystem::path path;
    explicit ConfDir(const char* tag, const char* extra = "")
    {
        const auto stamp = static_cast<unsigned long long>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        path = std::filesystem::temp_directory_path() /
               (std::string("obn-lan-bind-") + tag + "-" + std::to_string(stamp));
        std::filesystem::create_directories(path);
        std::ofstream out(path / "obn.conf");
        out << conf_file_text(extra);
        out.close();
        obn::config::load_or_create(path.string());
    }
    ~ConfDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

static bool raw_recv_exact(int fd, std::string& out, std::size_t n, int timeout_ms)
{
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    while (out.size() < n) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const int left = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        pollfd p{fd, POLLIN, 0};
        const int pr = ::poll(&p, 1, left > 0 ? left : 1);
        if (pr <= 0) return false;
        char tmp[4096];
        const int room = static_cast<int>(std::min<std::size_t>(
            sizeof tmp, n - out.size()));
        const ssize_t r = ::recv(fd, tmp, static_cast<std::size_t>(room), 0);
        if (r <= 0) return false;
        out.append(tmp, static_cast<std::size_t>(r));
    }
    return true;
}

static bool raw_read_frame(int fd, std::string& payload, int timeout_ms = 3000)
{
    std::string buf;
    if (!raw_recv_exact(fd, buf, 4, timeout_ms)) return false;
    const unsigned char* p = reinterpret_cast<const unsigned char*>(buf.data());
    if (p[0] != 0xA5 || p[1] != 0xA5) return false;
    const std::size_t total = static_cast<std::size_t>(p[2]) |
                              (static_cast<std::size_t>(p[3]) << 8);
    if (total < 6) return false;
    if (!raw_recv_exact(fd, buf, total, timeout_ms)) return false;
    payload = buf.substr(4, total - 6);
    return true;
}

static bool raw_write_frame(int fd, const std::string& payload)
{
    const std::string frame = obn::lan_bind_tcp::encode_frame(payload);
    std::size_t off = 0;
    while (off < frame.size()) {
        const ssize_t n = ::send(fd, frame.data() + off, frame.size() - off, 0);
        if (n <= 0) return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

// Loopback server on the fixed bind port 3000. Each accepted connection is
// handed to `handler`; the server closes the socket when it returns.
class BindServer {
public:
    explicit BindServer(std::function<void(int)> handler)
        : handler_(std::move(handler))
    {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return;
        int one = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        timeval tv{0, 100000};
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = htons(3000);
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 ||
            ::listen(fd_, 8) != 0) {
            ::close(fd_);
            fd_ = -1;
            return;
        }
        th_ = std::thread([this] {
            while (!stop_.load()) {
                const int c = ::accept(fd_, nullptr, nullptr);
                if (c < 0) continue;
                handler_(c);
                ::shutdown(c, SHUT_RDWR);
                ::close(c);
            }
        });
    }
    ~BindServer()
    {
        stop_.store(true);
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
        if (th_.joinable()) th_.join();
        if (fd_ >= 0) ::close(fd_);
    }
    bool ok() const { return fd_ >= 0; }
    int port() const { return 3000; }

private:
    int fd_ = -1;
    std::function<void(int)> handler_;
    std::thread th_;
    std::atomic<bool> stop_{false};
};

static void test_detect_errors_no_server()
{
    ConfDir conf("detect_err");
    BBL::detectResult out{};
    CHECK(obn::lan_bind_tcp::detect("", out, 50) ==
          BAMBU_NETWORK_ERR_BIND_SOCKET_CONNECT_FAILED);
    out = BBL::detectResult{};
    CHECK(obn::lan_bind_tcp::detect("127.0.0.1", out, 200) ==
          BAMBU_NETWORK_ERR_BIND_SOCKET_CONNECT_FAILED);
    CHECK(out.result_msg == "socket connect failed");

    std::string fail_info;
    int fail_err = 123;
    CHECK(obn::lan_bind_tcp::login_bind_session(
              "", "UTC", false, "US", "", nullptr, fail_info, &fail_err, 100) ==
          BAMBU_NETWORK_ERR_BIND_SOCKET_CONNECT_FAILED);
    CHECK(fail_info.empty() && fail_err == 0);

    CHECK(obn::lan_bind_tcp::login_bind_session(
              "127.0.0.1", "UTC", false, "US", "", nullptr, fail_info,
              &fail_err, 200) == BAMBU_NETWORK_ERR_BIND_SOCKET_CONNECT_FAILED);
    CHECK(fail_info == "tcp connect failed");
}

// detect() over a loopback :3000 server: valid detect reply, malformed and
// non-detect frames skipped, and P1 login_report FAILURE with numeric/string
// error codes.
static void test_detect_loopback()
{
    {
        ConfDir conf("detect_ok", "stock_parity = 0\n");
        std::string request;
        BindServer srv([&](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            request = payload;
            raw_write_frame(c, R"({"login":{"command":"detect","id":"DEV42",)"
                               R"("model":"O1D","name":"Mock Printer",)"
                               R"("version":"01.04.00.00","bind":"free",)"
                               R"("connect":"lan"}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;

        BBL::detectResult out{};
        CHECK(obn::lan_bind_tcp::detect("127.0.0.1", out, 2000) == 0);
        CHECK(out.dev_id == "DEV42");
        CHECK(out.model_id == "O1D");
        CHECK(out.dev_name == "Mock Printer");
        CHECK(out.version == "01.04.00.00");
        CHECK(out.bind_state == "free");
        CHECK(out.connect_type == "lan");
        CHECK(request.find(R"("command":"detect")") != std::string::npos);
        CHECK(request.find(R"("sequence_id":"20000")") != std::string::npos);
    }

    {
        ConfDir conf("detect_skip", "stock_parity = 1\n");
        std::string request;
        BindServer srv([&](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            request = payload;
            raw_write_frame(c, "not json");
            raw_write_frame(c, R"({"login":[]})");
            raw_write_frame(c, R"({"login":{"command":"other"}})");
            raw_write_frame(c, R"({"login":{"command":"login_report","status":"wait_auth"}})");
            raw_write_frame(c, R"({"login":{"command":"detect","id":"DEV43",)"
                               R"("model":"C12","name":"Skip Printer"}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        BBL::detectResult out{};
        CHECK(obn::lan_bind_tcp::detect("127.0.0.1", out, 2000) == 0);
        CHECK(out.dev_id == "DEV43");
        CHECK(request.find(R"("command":"detect")") != std::string::npos);
        CHECK(request.find(R"("sequence_id":"20000")") != std::string::npos);
    }

    {
        ConfDir conf("detect_failure_num", "");
        BindServer srv([](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"FAILURE","reason":"{\"err_code\":1040}"}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        BBL::detectResult out{};
        CHECK(obn::lan_bind_tcp::detect("127.0.0.1", out, 2000) ==
              BAMBU_NETWORK_ERR_BIND_ECODE_LOGIN_REPORT_FAILED);
        CHECK(out.result_msg == "login report failed");
    }

    {
        ConfDir conf("detect_failure_str", "");
        BindServer srv([](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"FAILURE","reason":"{\"err_code\":\"1080\"}"}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        BBL::detectResult out{};
        CHECK(obn::lan_bind_tcp::detect("127.0.0.1", out, 2000) ==
              BAMBU_NETWORK_ERR_BIND_ECODE_LOGIN_REPORT_FAILED);
    }

    {
        ConfDir conf("detect_failure_plain", "");
        BindServer srv([](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"FAILURE","reason":"denied"}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        BBL::detectResult out{};
        CHECK(obn::lan_bind_tcp::detect("127.0.0.1", out, 2000) ==
              BAMBU_NETWORK_ERR_BIND_PARSE_LOGIN_REPORT_FAILED);
    }

    {
        ConfDir conf("detect_empty_id", "");
        BindServer srv([](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            raw_write_frame(c, R"({"login":{"command":"detect","id":""}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        BBL::detectResult out{};
        CHECK(obn::lan_bind_tcp::detect("127.0.0.1", out, 2000) ==
              BAMBU_NETWORK_ERR_BIND_PARSE_LOGIN_REPORT_FAILED);
        CHECK(out.result_msg == "parse login report failed");
    }

    {
        ConfDir conf("detect_timeout", "");
        BindServer srv([](int c) {
            std::string payload;
            (void)raw_read_frame(c, payload, 200);
            std::this_thread::sleep_for(std::chrono::milliseconds(400));
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        BBL::detectResult out{};
        CHECK(obn::lan_bind_tcp::detect("127.0.0.1", out, 250) ==
              BAMBU_NETWORK_ERR_BIND_RECEIVE_LOGIN_REPORT_TIMEOUT);
        CHECK(out.result_msg == "receive login report timeout");
    }
}

static void test_login_bind_session_loopback()
{
    // Non-stock mode uses the fixed 20001 sequence id and trims URLs.
    {
        ConfDir conf("login_default", "stock_parity = 0\n");
        std::string request;
        BindServer srv([&](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            request = payload;
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"wait_auth","ticket":"TICKET1"}})");
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"SUCCESS"}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        std::string fail_info;
        int fail_err = 0;
        std::string saw_ticket;
        int rc = obn::lan_bind_tcp::login_bind_session(
            "127.0.0.1", "Asia/Shanghai", true, "CN", "",
            [&](const std::string& ticket) { saw_ticket = ticket; return 0; },
            fail_info, &fail_err, 3000);
        CHECK(rc == BAMBU_NETWORK_SUCCESS);
        CHECK(saw_ticket == "TICKET1");
        CHECK(fail_info.empty() && fail_err == 0);
        auto v = obn::json::parse(request);
        CHECK(v.has_value());
        if (v) {
            const auto& login = v->find("login");
            CHECK(login.find("command").as_string() == "login");
            CHECK(login.find("sequence_id").as_string() == "20001");
            CHECK(login.find("apix").as_string() == "https://api.example.cn/");
            CHECK(login.find("base_domain").as_string() == "web.example.cn");
            CHECK(login.find("iot").as_string() == "https://api.example.cn/v1");
            CHECK(login.find("emqx").as_string() == "ssl://mqtt.example.cn:8883");
            CHECK(login.find("timezone").as_string() == "Asia/Shanghai");
            CHECK(login.find("e-improved").as_bool() == true);
            CHECK(login.find("tutk").as_string() == "CN");
            CHECK(login.find("wifi").as_string() == "CN");
        }
    }

    // Stock mode draws from the counter, trims https://, uses the caller's
    // country code and an api host without a trailing slash.
    {
        ConfDir conf("login_stock", "stock_parity = 1\n");
        std::string request;
        BindServer srv([&](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            request = payload;
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"wait_auth","ticket":"TICKET2"}})");
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"SUCCESS"}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        std::string fail_info;
        int fail_err = 0;
        int rc = obn::lan_bind_tcp::login_bind_session(
            "127.0.0.1", "UTC", false, "US", "DE",
            [](const std::string&) { return 0; }, fail_info, &fail_err, 3000);
        CHECK(rc == BAMBU_NETWORK_SUCCESS);
        auto v = obn::json::parse(request);
        CHECK(v.has_value());
        if (v) {
            const auto& login = v->find("login");
            const std::string seq = login.find("sequence_id").as_string();
            CHECK(seq.size() >= 5);
            CHECK(login.find("apix").as_string() == "https://api.example.test/");
            CHECK(login.find("base_domain").as_string() == "web.example.test");
            CHECK(login.find("e-improved").as_bool() == false);
            CHECK(login.find("tutk").as_string() == "DE");
            CHECK(login.find("wifi").as_string() == "DE");
        }
    }

    // Only wait_auth arrives; with a successful cloud call the session
    // accepts near the deadline without waiting for SUCCESS.
    {
        ConfDir conf("login_early", "");
        BindServer srv([](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"wait_auth","ticket":"TICKET3"}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        std::string fail_info;
        int fail_err = 0;
        int cloud_calls = 0;
        int rc = obn::lan_bind_tcp::login_bind_session(
            "127.0.0.1", "UTC", true, "US", "",
            [&](const std::string& ticket) {
                ++cloud_calls;
                return ticket == "TICKET3" ? 0 : -1;
            }, fail_info, &fail_err, 1500);
        CHECK(rc == BAMBU_NETWORK_SUCCESS);
        CHECK(cloud_calls == 1);
    }

    // FAILURE with string err_code is surfaced; no err_code maps to PARSE.
    {
        ConfDir conf("login_failure_code", "");
        BindServer srv([](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"FAILURE","reason":"{\"err_code\":\"1080\"}"}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        std::string fail_info;
        int fail_err = 0;
        int rc = obn::lan_bind_tcp::login_bind_session(
            "127.0.0.1", "UTC", false, "US", "", nullptr, fail_info,
            &fail_err, 2000);
        CHECK(rc == BAMBU_NETWORK_ERR_BIND_ECODE_LOGIN_REPORT_FAILED);
        CHECK(fail_err == 1080);
    }
    {
        ConfDir conf("login_failure_plain", "");
        BindServer srv([](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"FAILURE","reason":""}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        std::string fail_info;
        int fail_err = 0;
        int rc = obn::lan_bind_tcp::login_bind_session(
            "127.0.0.1", "UTC", false, "US", "", nullptr, fail_info,
            &fail_err, 2000);
        CHECK(rc == BAMBU_NETWORK_ERR_BIND_PARSE_LOGIN_REPORT_FAILED);
        CHECK(fail_info == "login_report FAILURE");
    }

    // A FAILURE reason with bad JSON / null / non-numeric err_code leaves
    // has_err_code false; such reports continue until timeout.
    {
        ConfDir conf("login_report_parse", "");
        BindServer srv([](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            raw_write_frame(c, "not json");
            raw_write_frame(c, R"({"login":[]})");
            raw_write_frame(c, R"({"login":{"command":"other","status":"SUCCESS"}})");
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"FAILURE","reason":"{\"err_code\":null}"}})");
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"FAILURE","reason":"{\"err_code\":\"abc\"}"}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        std::string fail_info;
        int fail_err = 0;
        int rc = obn::lan_bind_tcp::login_bind_session(
            "127.0.0.1", "UTC", false, "US", "", nullptr, fail_info,
            &fail_err, 2000);
        // The first FAILURE stops the session (null err_code -> PARSE).
        CHECK(rc == BAMBU_NETWORK_ERR_BIND_PARSE_LOGIN_REPORT_FAILED);
    }
    {
        ConfDir conf("login_report_bad_string", "");
        BindServer srv([](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"FAILURE","reason":"{\"err_code\":\"abc\"}"}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        std::string fail_info;
        int fail_err = 0;
        int rc = obn::lan_bind_tcp::login_bind_session(
            "127.0.0.1", "UTC", false, "US", "", nullptr, fail_info,
            &fail_err, 2000);
        CHECK(rc == BAMBU_NETWORK_ERR_BIND_PARSE_LOGIN_REPORT_FAILED);
    }

    // cloud_fn failing aborts the session with its return code.
    {
        ConfDir conf("login_cloud_fail", "");
        BindServer srv([](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"wait_auth","ticket":"TICKET4"}})");
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"SUCCESS"}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        std::string fail_info;
        int fail_err = 0;
        int rc = obn::lan_bind_tcp::login_bind_session(
            "127.0.0.1", "UTC", false, "US", "",
            [](const std::string&) { return -1040; }, fail_info, &fail_err, 2000);
        CHECK(rc == -1040);
        CHECK(fail_info == "cloud ticket validate failed");
    }

    // Timeout with no ticket and timeout waiting for cloud validation.
    {
        ConfDir conf("login_timeout_ticket", "");
        BindServer srv([](int c) {
            std::string payload;
            (void)raw_read_frame(c, payload, 200);
            std::this_thread::sleep_for(std::chrono::milliseconds(350));
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        std::string fail_info;
        int fail_err = 0;
        int rc = obn::lan_bind_tcp::login_bind_session(
            "127.0.0.1", "UTC", false, "US", "", nullptr, fail_info,
            &fail_err, 250);
        CHECK(rc == BAMBU_NETWORK_ERR_BIND_GET_PRINTER_TICKET_TIMEOUT);
        CHECK(fail_info == "timeout waiting for wait_auth ticket");
    }
    {
        ConfDir conf("login_timeout_cloud", "");
        BindServer srv([](int c) {
            std::string payload;
            if (!raw_read_frame(c, payload)) return;
            raw_write_frame(c, R"({"login":{"command":"login_report",)"
                               R"("status":"wait_auth","ticket":"TICKET5"}})");
        });
        CHECK(srv.ok());
        if (!srv.ok()) return;
        std::string fail_info;
        int fail_err = 0;
        int rc = obn::lan_bind_tcp::login_bind_session(
            "127.0.0.1", "UTC", false, "US", "", nullptr, fail_info,
            &fail_err, 600);
        CHECK(rc == BAMBU_NETWORK_ERR_BIND_GET_CLOUD_TICKET_TIMEOUT);
        CHECK(fail_info == "timeout before cloud ticket POST");
    }
}
#endif

int main()
{
    test_round_trip();
    test_partial_frame();
    test_frame_edge_cases();
#if !defined(_WIN32)
    test_detect_errors_no_server();
    test_detect_loopback();
    test_login_bind_session_loopback();
#endif
    if (fail_count) {
        std::fprintf(stderr, "%d checks failed\n", fail_count);
        return 1;
    }
    std::printf("lan_bind_tcp_test: ok\n");
    return 0;
}
