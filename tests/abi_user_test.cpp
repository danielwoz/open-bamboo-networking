// Focused tests for the user identity/session-envelope ABI exports.

#include "obn/agent.hpp"
#include "obn/bambu_networking.hpp"
#include "obn/config.hpp"
#include "obn/json_lite.hpp"
#include "obn/log.hpp"

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

extern "C" std::string bambu_network_get_user_name(void* agent);
extern "C" std::string bambu_network_get_user_nickanme(void* agent);
extern "C" std::string bambu_network_build_login_cmd(void* agent);
extern "C" std::string bambu_network_build_logout_cmd(void* agent);
extern "C" std::string bambu_network_build_login_info(void* agent);

static int fail_count = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        ++fail_count; \
    } \
} while (0)

namespace fs = std::filesystem;

int main()
{
    const auto stamp = static_cast<unsigned long long>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    const fs::path dir = fs::temp_directory_path() /
        ("obn-abi-user-" + std::to_string(stamp));
    fs::create_directories(dir);
    {
        std::ofstream cf(dir / "obn.conf");
        cf << "log_level = error\n"
           << "log_stderr = 0\n"
           << "block_cloud = 1\n";
    }
    obn::config::load_or_create(dir.string());
    obn::log::apply_config(obn::config::current());

    obn::Agent a(dir.string());
    a.set_config_dir(dir.string());
    CHECK(a.apply_login_info(
              R"({"data":{"token":"tok","refresh_token":"rt","expires_in":"3600",)"
              R"("user":{"uid":"42","name":"Display Name","nickname":"nick",)"
              R"("account":"user@example.com","avatar":"A1"}}})")
          == BAMBU_NETWORK_SUCCESS);

    CHECK(bambu_network_get_user_name(&a) == "user@example.com");
    CHECK(bambu_network_get_user_nickanme(&a) == "Display Name");

    const std::string login = bambu_network_build_login_cmd(&a);
    auto lv = obn::json::parse(login);
    CHECK(lv.has_value());
    if (lv) {
        CHECK(lv->find("command").as_string() == "studio_userlogin");
        CHECK(lv->find("sequence_id").as_string() == "10001");
        CHECK(lv->find("data.avatar").as_string() == "A1");
        CHECK(lv->find("data.name").as_string() == "Display Name");
        CHECK(!lv->find("data.token").is_string());
        CHECK(!lv->find("data.refresh").is_string());
        CHECK(!lv->find("data.user_id").is_string());
    }
    CHECK(login.find("tok") == std::string::npos);
    CHECK(login.find("rt") == std::string::npos);

    CHECK(bambu_network_build_login_info(&a) == login);
    const std::string logout = bambu_network_build_logout_cmd(&a);
    CHECK(logout == R"({"command":"studio_useroffline","sequence_id":"10001"})");

    CHECK(bambu_network_get_user_name(nullptr).empty());
    CHECK(bambu_network_get_user_nickanme(nullptr).empty());
    CHECK(bambu_network_build_logout_cmd(nullptr) == logout);

    std::error_code ec;
    fs::remove_all(dir, ec);
    if (fail_count) {
        std::fprintf(stderr, "%d failure(s)\n", fail_count);
        return 1;
    }
    std::printf("abi_user_test: ok\n");
    return 0;
}
