// Tests for obn::cover_server::Server: start/stop idempotence, URL building,
// request parsing/status codes, HEAD vs GET payloads and basename validation.

#include "obn/cover_server.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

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

std::string http_request(int port, const std::string& req)
{
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return {};
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(static_cast<uint16_t>(port));
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
        ::close(fd);
        return {};
    }
    ::send(fd, req.data(), req.size(), 0);
    std::string out;
    char buf[4096];
    while (true) {
        ssize_t n = ::recv(fd, buf, sizeof buf, 0);
        if (n <= 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    return out;
}

} // namespace

int main()
{
    const auto stamp = static_cast<unsigned long long>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    const fs::path dir = fs::temp_directory_path() / ("obn-cover-server-test-" + std::to_string(stamp));
    fs::create_directories(dir);
    const fs::path png = dir / "cover-debug.png";
    {
        std::ofstream f(png, std::ios::binary);
        f << "\x89PNG\r\n\x1a\nFAKE-PNG-BODY";
    }
    const std::string old_debug = std::getenv("OBN_COVER_DEBUG_FILE")
                                  ? std::getenv("OBN_COVER_DEBUG_FILE") : "";
    setenv("OBN_COVER_DEBUG_FILE", png.string().c_str(), 1);

    obn::cover_server::Server server;
    CHECK(server.start() == 0);
    CHECK(server.start() == 0);  // idempotent
    const int port = server.port();
    CHECK(port > 0);
    CHECK(server.url_for("", 1).empty());
    CHECK(!server.url_for("my-model", 1, "v").empty());

    // Valid GET serves the PNG with image/png and the exact body.
    std::string resp = http_request(port,
        "GET /cover/cover-12345678-p1.png HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    CHECK(resp.rfind("HTTP/1.1 200 OK", 0) == 0);
    CHECK(resp.find("Content-Type: image/png") != std::string::npos);
    CHECK(resp.find("FAKE-PNG-BODY") != std::string::npos);

    // HEAD returns headers but no body.
    resp = http_request(port,
        "HEAD /cover/cover-12345678-p1.png?cachebust=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    CHECK(resp.rfind("HTTP/1.1 200 OK", 0) == 0);
    CHECK(resp.find("FAKE-PNG-BODY") == std::string::npos);

    // Unsupported method.
    resp = http_request(port,
        "POST /cover/cover-12345678-p1.png HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    CHECK(resp.rfind("HTTP/1.1 405", 0) == 0);

    // Wrong path prefix.
    resp = http_request(port,
        "GET /other/cover-12345678-p1.png HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    CHECK(resp.rfind("HTTP/1.1 404", 0) == 0);

    // Invalid names (separators / traversal / wrong prefix / not .png / too long).
    const char* bad_names[] = {
        "cover-12345678-p1.png/extra",
        "cover-12345678-p1.png\\extra",
        "cover-12345678..-p1.png",
        "notcover-12345678-p1.png",
        "cover-12345678-p1.jpg",
        "cover-1234567890123456789012345678901234567890123456789012345678901234567890.png",
    };
    for (const char* bad : bad_names) {
        std::string path = std::string("/cover/") + bad;
        resp = http_request(port,
            "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        CHECK(resp.rfind("HTTP/1.1 404", 0) == 0);
    }

    // Malformed request lines.
    resp = http_request(port, "GET\r\n\r\n");
    CHECK(resp.rfind("HTTP/1.1 400", 0) == 0);
    resp = http_request(port, "GET /cover/x\r\n\r\n");
    CHECK(resp.rfind("HTTP/1.1 400", 0) == 0);

    server.stop();
    server.stop();  // idempotent

    if (old_debug.empty()) unsetenv("OBN_COVER_DEBUG_FILE");
    else setenv("OBN_COVER_DEBUG_FILE", old_debug.c_str(), 1);

    std::error_code ec;
    fs::remove_all(dir, ec);
    return 0;
}
