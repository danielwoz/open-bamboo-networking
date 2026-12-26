// Logging sink configuration and redaction tests. Each argv mode runs in a
// fresh process because the logger's static state is initialized once.
//
// Modes:
//   env        OBN_LOG_LEVEL/TO_FILE/STDERR drive the file sink in log_dir
//   config     obn.conf Settings drive level, stderr, file and explicit path
//   off        OBN_LOG_LEVEL=off and OBN_LOG_TO_FILE=false produce no file
//   file       OBN_LOG_FILE opens an explicit sink and disables log_dir
//   empty      empty OBN_LOG_FILE keeps stderr-only and blocks log_dir

#include "obn/config.hpp"
#include "obn/log.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

namespace fs = std::filesystem;

static int fail_count = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, \
                         #cond);                                        \
            ++fail_count;                                               \
        }                                                               \
    } while (0)

static fs::path make_dir(const char* tag)
{
    const auto stamp = static_cast<unsigned long long>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    fs::path dir = fs::temp_directory_path() /
                   (std::string("obn-log-sink-") + tag + "-" +
                    std::to_string(stamp));
    fs::create_directories(dir);
    return dir;
}

static std::string slurp(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    std::ostringstream os;
    os << in.rdbuf();
    return os.str();
}

static void run_env()
{
    fs::path dir = make_dir("env");
    unsetenv("OBN_LOG_FILE");
    setenv("OBN_LOG_LEVEL", "trace", 1);
    setenv("OBN_LOG_TO_FILE", "yes", 1);
    setenv("OBN_LOG_STDERR", "1", 1);

    // Empty log_dir leaves the logger without a file; a non-empty one opens
    // <log_dir>/obn.log. Calling it again closes and reopens the file.
    obn::log::configure_from_log_dir("");
    CHECK(obn::log::threshold() == obn::log::LVL_TRACE);
    obn::log::configure_from_log_dir(dir.string());
    obn::log::configure_from_log_dir(dir.string() + "/");

    OBN_TRACE("trace %d", 7);
    OBN_DEBUG("debug");
    const std::string big(2200, 'x');
    OBN_INFO("%s", big.c_str());
    obn::log::emit(obn::log::LVL_OFF, "unit.cpp", 1, "fn", "off-level");
    OBN_ERROR("err");

    // redact(): printable bytes pass, control bytes become '.', tail elided.
    CHECK(obn::log::redact("plain", 10) == "plain");
    CHECK(obn::log::redact(std::string("a\nb\x01" "c\x7f"), 20) == "a.b.c.");
    CHECK(obn::log::redact("12345", 3) == "123...");
    CHECK(obn::log::redact("", 4).empty());
    CHECK(obn::log::redact(std::string("\x00\x1f", 2), 2) == "..");

    const std::string text = slurp(dir / "obn.log");
    CHECK(!text.empty());
    CHECK(text.find("[TRC]") != std::string::npos);
    CHECK(text.find("[DBG]") != std::string::npos);
    CHECK(text.find("[ERR]") != std::string::npos);
    CHECK(text.find("[OFF]") != std::string::npos);
    CHECK(text.find("trace 7") != std::string::npos);
    CHECK(text.find(big) != std::string::npos);

    std::error_code ec;
    fs::remove_all(dir, ec);
}

static void run_config()
{
    fs::path dir = make_dir("config");
    unsetenv("OBN_LOG_LEVEL");
    unsetenv("OBN_LOG_STDERR");
    unsetenv("OBN_LOG_TO_FILE");
    unsetenv("OBN_LOG_FILE");

    obn::config::Settings cfg;
    cfg.log_level   = "bogus";
    cfg.log_stderr  = "no";
    cfg.log_to_file = "true";
    cfg.log_file    = (dir / "explicit.log").string();
    obn::log::apply_config(cfg);

    CHECK(obn::log::threshold() == obn::log::LVL_INFO);
    OBN_INFO("config sink line");
    // Explicit log_file wins over the log_dir default.
    obn::log::configure_from_log_dir(dir.string());
    CHECK(!fs::exists(dir / "obn.log"));

    const std::string text = slurp(dir / "explicit.log");
    CHECK(text.find("config sink line") != std::string::npos);

    std::error_code ec;
    fs::remove_all(dir, ec);
}

static void run_off()
{
    fs::path dir = make_dir("off");
    unsetenv("OBN_LOG_FILE");
    unsetenv("OBN_LOG_STDERR");
    setenv("OBN_LOG_LEVEL", "off", 1);
    setenv("OBN_LOG_TO_FILE", "false", 1);

    CHECK(obn::log::threshold() == obn::log::LVL_OFF);
    obn::log::configure_from_log_dir(dir.string());
    obn::log::configure_from_log_dir("");
    CHECK(!fs::exists(dir / "obn.log"));

    std::error_code ec;
    fs::remove_all(dir, ec);
}

static void run_file()
{
    fs::path dir = make_dir("file");
    fs::path sink = dir / "direct.log";
    unsetenv("OBN_LOG_TO_FILE");
    unsetenv("OBN_LOG_LEVEL");
    setenv("OBN_LOG_STDERR", "0", 1);
    setenv("OBN_LOG_FILE", sink.string().c_str(), 1);

    CHECK(obn::log::threshold() == obn::log::LVL_INFO);
    obn::log::configure_from_log_dir(dir.string());
    OBN_INFO("direct file line");
    CHECK(slurp(sink).find("direct file line") != std::string::npos);
    CHECK(!fs::exists(dir / "obn.log"));

    std::error_code ec;
    fs::remove_all(dir, ec);
}

static void run_empty()
{
    fs::path dir = make_dir("empty");
    unsetenv("OBN_LOG_TO_FILE");
    unsetenv("OBN_LOG_LEVEL");
    setenv("OBN_LOG_STDERR", "1", 1);
    setenv("OBN_LOG_FILE", "", 1);

    CHECK(obn::log::threshold() == obn::log::LVL_INFO);
    obn::log::configure_from_log_dir(dir.string());
    OBN_INFO("stderr only line");
    CHECK(!fs::exists(dir / "obn.log"));

    std::error_code ec;
    fs::remove_all(dir, ec);
}

int main(int argc, char** argv)
{
    const std::string mode = argc > 1 ? argv[1] : "";
    if (mode == "env")         run_env();
    else if (mode == "config") run_config();
    else if (mode == "off")    run_off();
    else if (mode == "file")   run_file();
    else if (mode == "empty")  run_empty();
    else {
        std::fprintf(stderr, "log_sink_test: unknown mode '%s'\n", mode.c_str());
        return 2;
    }
    if (fail_count) {
        std::fprintf(stderr, "log_sink_test(%s): %d failure(s)\n",
                     mode.c_str(), fail_count);
        return 1;
    }
    std::printf("log_sink_test(%s): ok\n", mode.c_str());
    return 0;
}
