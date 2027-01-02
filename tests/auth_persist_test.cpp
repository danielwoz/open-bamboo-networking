// Hermetic unit tests for obn::auth::Store persistence, covering the
// firmware_beta_open field and backwards compatibility with JSON files
// written before that field was added.
//
// No network access; all I/O goes to tmpfs.

#include "obn/auth.hpp"

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

#if !defined(_WIN32)
#  include <sys/stat.h>
#endif

namespace fs = std::filesystem;

#define EXPECT(r, cond)                                              \
    do {                                                             \
        if (cond) {                                                  \
            (r).passed++;                                            \
        } else {                                                     \
            (r).failed++;                                            \
            std::fprintf(stderr, "FAIL %s:%d: %s\n",                \
                         __FILE__, __LINE__, #cond);                 \
        }                                                            \
    } while (0)

struct Result { int failed = 0; int passed = 0; };

static std::string tmp_path(const char* tag)
{
    return (fs::temp_directory_path() /
            (std::string("obn_auth_test_") + tag + ".json")).string();
}

// firmware_beta_open should be false in a default-constructed Session.
void test_firmware_beta_default(Result& r)
{
    obn::auth::Session s;
    EXPECT(r, s.firmware_beta_open == false);
}

// Setting firmware_beta_open=true survives a save+reload cycle.
void test_firmware_beta_persist_true(Result& r)
{
    std::string path = tmp_path("beta_true");
    {
        obn::auth::Store store(path);
        obn::auth::Session s;
        s.access_token = "tok";
        s.user_id = "123";
        s.firmware_beta_open = true;
        store.set(s);
    }
    {
        obn::auth::Store store(path);
        store.load();
        auto s = store.snapshot();
        EXPECT(r, s.firmware_beta_open == true);
        EXPECT(r, s.access_token == "tok");
        EXPECT(r, s.user_id == "123");
    }
    fs::remove(path);
}

// Setting firmware_beta_open=false survives a save+reload cycle.
void test_firmware_beta_persist_false(Result& r)
{
    std::string path = tmp_path("beta_false");
    {
        obn::auth::Store store(path);
        obn::auth::Session s;
        s.access_token = "tok2";
        s.user_id = "456";
        s.firmware_beta_open = false;
        store.set(s);
    }
    {
        obn::auth::Store store(path);
        store.load();
        EXPECT(r, store.snapshot().firmware_beta_open == false);
    }
    fs::remove(path);
}

// update_firmware_beta() toggles the field and persists it without
// disturbing other session fields.
void test_update_firmware_beta(Result& r)
{
    std::string path = tmp_path("update_beta");
    obn::auth::Store store(path);
    obn::auth::Session s;
    s.access_token = "tok3";
    s.user_id = "789";
    s.firmware_beta_open = false;
    store.set(s);

    EXPECT(r, store.snapshot().firmware_beta_open == false);
    EXPECT(r, store.snapshot().access_token == "tok3");

    store.update_firmware_beta(true);
    EXPECT(r, store.snapshot().firmware_beta_open == true);
    EXPECT(r, store.snapshot().access_token == "tok3");

    store.update_firmware_beta(false);
    EXPECT(r, store.snapshot().firmware_beta_open == false);

    // Verify it round-tripped through disk as well.
    {
        obn::auth::Store store2(path);
        store2.load();
        EXPECT(r, store2.snapshot().firmware_beta_open == false);
        EXPECT(r, store2.snapshot().access_token == "tok3");
    }
    fs::remove(path);
}

// A JSON file written before firmware_beta_open existed (no such field)
// loads with firmware_beta_open defaulting to false.
void test_load_legacy_json(Result& r)
{
    std::string path = tmp_path("legacy");
    {
        std::ofstream out(path);
        out << "{\n"
            << "  \"region\": \"GLOBAL\",\n"
            << "  \"account\": \"user@example.com\",\n"
            << "  \"access_token\": \"legacytok\",\n"
            << "  \"refresh_token\": \"\",\n"
            << "  \"expires_at\": \"2099-01-01T00:00:00Z\",\n"
            << "  \"user_id\": \"999\",\n"
            << "  \"user_name\": \"Test User\",\n"
            << "  \"nick_name\": \"\",\n"
            << "  \"avatar\": \"\"\n"
            << "}\n";
    }
    {
        obn::auth::Store store(path);
        store.load();
        auto s = store.snapshot();
        EXPECT(r, s.access_token == "legacytok");
        EXPECT(r, s.user_id == "999");
        EXPECT(r, s.firmware_beta_open == false);
    }
    fs::remove(path);
}

// clear() wipes the session including firmware_beta_open.
void test_clear_resets_beta(Result& r)
{
    std::string path = tmp_path("clear_beta");
    obn::auth::Store store(path);
    obn::auth::Session s;
    s.access_token = "tok4";
    s.user_id = "111";
    s.firmware_beta_open = true;
    store.set(s);
    EXPECT(r, store.snapshot().firmware_beta_open == true);
    store.clear();
    EXPECT(r, store.snapshot().firmware_beta_open == false);
    EXPECT(r, store.snapshot().access_token.empty());
}

#if !defined(_WIN32)
// The token file must be 0600 without relying on a chmod after the tokens are
// already on disk - including when a stale, world-readable .tmp is lying
// around from an older build.
void test_persist_is_private(Result& r)
{
    std::string path = tmp_path("perms");
    std::string tmp  = path + ".tmp";
    fs::remove(path);
    { std::ofstream(tmp) << "stale"; }
    fs::permissions(tmp, fs::perms::owner_read | fs::perms::owner_write |
                         fs::perms::group_read | fs::perms::others_read);

    const mode_t old_umask = ::umask(022);
    {
        obn::auth::Store store(path);
        obn::auth::Session s;
        s.access_token = "secret";
        s.user_id      = "1";
        store.set(s);
    }
    ::umask(old_umask);

    struct stat st{};
    EXPECT(r, ::stat(path.c_str(), &st) == 0);
    EXPECT(r, (st.st_mode & 0777) == 0600);
    EXPECT(r, !fs::exists(tmp));
    fs::remove(path);
}
#endif

// Malformed JSON and non-ISO expiry strings load safely; identifier is only
// copied when has_identifier is true.
void test_load_malformed_and_identifier(Result& r)
{
    std::string path = tmp_path("malformed");
    {
        std::ofstream out(path);
        out << "{not json";
    }
    {
        obn::auth::Store store(path);
        store.load();
        auto s = store.snapshot();
        EXPECT(r, s.access_token.empty());
        EXPECT(r, s.region == "GLOBAL");
        EXPECT(r, !s.has_identifier);
        EXPECT(r, store.needs_refresh() == true);
    }
    {
        std::ofstream out(path, std::ios::trunc);
        out << "{\"region\":\"CN\",\"access_token\":\"tok\",\"user_id\":\"9\","
               "\"expires_at\":\"not-a-date\",\"has_identifier\":true,"
               "\"identifier\":77}\n";
    }
    {
        obn::auth::Store store(path);
        store.load();
        auto s = store.snapshot();
        EXPECT(r, s.access_token == "tok");
        EXPECT(r, s.region == "CN");
        EXPECT(r, s.has_identifier == true);
        EXPECT(r, s.identifier == 77);
        EXPECT(r, s.expires_at.time_since_epoch().count() == 0);
        EXPECT(r, store.needs_refresh() == false);   // unknown expiry never refreshes
    }
    fs::remove(path);
}

// update_tokens() keeps the refresh token unless a new one is supplied;
// update_profile() only overwrites non-empty fields and persists.
void test_update_tokens_and_profile(Result& r)
{
    std::string path = tmp_path("updates");
    {
        obn::auth::Store store(path);
        obn::auth::Session s;
        s.access_token = "old";
        s.refresh_token = "keep";
        s.user_id = "1";
        store.set(s);
    }
    {
        obn::auth::Store store(path);
        store.load();
        store.update_tokens("new", "", std::chrono::seconds(3600));
        auto s = store.snapshot();
        EXPECT(r, s.access_token == "new");
        EXPECT(r, s.refresh_token == "keep");
        EXPECT(r, store.needs_refresh(std::chrono::seconds(10)) == false);
        store.update_tokens("new2", "r2", std::chrono::seconds(60));
        EXPECT(r, store.snapshot().refresh_token == "r2");

        store.update_profile("2", "Name", "", "", "acct", true, 42);
        auto p = store.snapshot();
        EXPECT(r, p.user_id == "2");
        EXPECT(r, p.user_name == "Name");
        EXPECT(r, p.account == "acct");
        EXPECT(r, p.has_identifier == true);
        EXPECT(r, p.identifier == 42);
        EXPECT(r, p.nick_name.empty());
        EXPECT(r, p.access_token == "new2");
    }
    {
        obn::auth::Store store(path);
        store.load();
        auto p = store.snapshot();
        EXPECT(r, p.user_name == "Name");
        EXPECT(r, p.has_identifier == true);
        EXPECT(r, p.identifier == 42);
    }
    fs::remove(path);
}

#if !defined(_WIN32)
// A rename that fails (target path is a directory) cleans up the temp file.
void test_persist_rename_failure(Result& r)
{
    const fs::path dir = fs::temp_directory_path() / "obn_auth_test_rename_fail";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir);
    const fs::path target = dir / "target";
    fs::create_directories(target);

    obn::auth::Store store(target.string());
    obn::auth::Session s;
    s.access_token = "tok";
    store.set(s);
    EXPECT(r, !fs::exists(target.string() + ".tmp"));
    fs::remove_all(dir, ec);
}

// An unopenable temp path (parent is a regular file) fails without throwing.
void test_persist_precreate_failure(Result& r)
{
    obn::auth::Store store("/dev/null/obn_auth_test.json");
    obn::auth::Session s;
    s.access_token = "tok";
    store.set(s);
    EXPECT(r, store.snapshot().access_token == "tok");
}
#endif

int main()
{
    Result r;
#if !defined(_WIN32)
    test_persist_is_private(r);
#endif
    test_firmware_beta_default(r);
    test_firmware_beta_persist_true(r);
    test_firmware_beta_persist_false(r);
    test_update_firmware_beta(r);
    test_load_legacy_json(r);
    test_clear_resets_beta(r);
    test_load_malformed_and_identifier(r);
    test_update_tokens_and_profile(r);
#if !defined(_WIN32)
    test_persist_rename_failure(r);
    test_persist_precreate_failure(r);
#endif
    std::printf("auth_persist_test: %d passed, %d failed\n", r.passed, r.failed);
    return r.failed == 0 ? 0 : 1;
}
