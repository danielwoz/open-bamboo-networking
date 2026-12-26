#include "obn/state.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

namespace fs = std::filesystem;

#define EXPECT(r, cond)                                              \
    do {                                                             \
        if (cond) {                                                  \
            (r).passed++;                                            \
        } else {                                                     \
            (r).failed++;                                            \
            std::fprintf(stderr, "FAIL %s:%d: %s\n",                \
                         __FILE__, __LINE__, #cond);                  \
        }                                                            \
    } while (0)

struct Result { int failed = 0; int passed = 0; };

static fs::path tmp_path(const char* tag)
{
    return fs::temp_directory_path() /
           (std::string("obn_state_test_") + tag + ".json");
}

void test_selection_survives_restart(Result& r)
{
    const fs::path path = tmp_path("restart");
    fs::remove(path);
    {
        obn::state::Store store(path.string());
        store.load();
        EXPECT(r, store.remembered_machine().empty());
        store.remember_machine("31B8AP5C0101591");
    }
    {
        obn::state::Store restarted(path.string());
        restarted.load();
        EXPECT(r, restarted.remembered_machine() == "31B8AP5C0101591");
    }
    fs::remove(path);
}

void test_deselection_keeps_last_printer(Result& r)
{
    const fs::path path = tmp_path("deselect");
    fs::remove(path);
    {
        obn::state::Store store(path.string());
        store.remember_machine("printer-a");
        store.remember_machine("");
        EXPECT(r, store.remembered_machine() == "printer-a");
    }
    {
        obn::state::Store restarted(path.string());
        restarted.load();
        EXPECT(r, restarted.remembered_machine() == "printer-a");
    }
    fs::remove(path);
}

void test_malformed_state_is_safe(Result& r)
{
    const fs::path path = tmp_path("malformed");
    {
        std::ofstream out(path);
        out << "not json";
    }
    obn::state::Store store(path.string());
    store.load();
    EXPECT(r, store.remembered_machine().empty());
    fs::remove(path);
}

void test_json_escaping_round_trip(Result& r)
{
    const fs::path path = tmp_path("escaping");
    fs::remove(path);
    const std::string unusual = "printer-\"test\\id";
    {
        obn::state::Store store(path.string());
        store.remember_machine(unusual);
    }
    {
        obn::state::Store restarted(path.string());
        restarted.load();
        EXPECT(r, restarted.remembered_machine() == unusual);
    }
    fs::remove(path);
}

void test_rewrite_replaces_existing_file(Result& r)
{
    // Windows std::filesystem::rename refuses an existing destination, so the
    // second write is the one that catches a broken replace path.
    const fs::path path = tmp_path("rewrite");
    fs::remove(path);
    {
        obn::state::Store store(path.string());
        store.remember_machine("printer-a");
        store.remember_machine("printer-b");
    }
    {
        obn::state::Store restarted(path.string());
        restarted.load();
        EXPECT(r, restarted.remembered_machine() == "printer-b");
    }
    EXPECT(r, !fs::exists(path.string() + ".tmp"));
    fs::remove(path);
}

void test_failed_persist_retries(Result& r)
{
    // persist_locked writes path+".tmp" and renames it onto path. A directory
    // sitting on the temporary name fails the open on every platform, whereas
    // blocking `path` itself would not: the Windows branch removes the
    // destination before renaming, so the write would succeed there.
    const fs::path path    = tmp_path("retry");
    const fs::path blocker = path.string() + ".tmp";
    fs::remove(path);
    fs::remove_all(blocker);
    fs::create_directory(blocker);
    {
        obn::state::Store store(path.string());
        store.remember_machine("printer-a");
        EXPECT(r, store.remembered_machine() == "printer-a");
        EXPECT(r, !fs::exists(path));
        // Same id again: without the dirty flag this would be a no-op and the
        // selection would never reach the disk.
        fs::remove_all(blocker);
        store.remember_machine("printer-a");
        EXPECT(r, fs::exists(path));
    }
    {
        obn::state::Store restarted(path.string());
        restarted.load();
        EXPECT(r, restarted.remembered_machine() == "printer-a");
    }
    fs::remove(path);
}

void test_rename_failure_cleans_temp(Result& r)
{
    // A non-empty directory occupying the destination makes rename fail; the
    // temporary file must be removed and in-memory state kept.
    const fs::path dir = fs::temp_directory_path() /
                         "obn_state_test_rename_fail";
    const fs::path path = dir / "state.json";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(path);
    { std::ofstream f(path / "child"); f << "x"; }
    {
        obn::state::Store store(path.string());
        store.remember_machine("printer-x");
        EXPECT(r, store.remembered_machine() == "printer-x");
        EXPECT(r, !fs::exists(path.string() + ".tmp"));
    }
    fs::remove_all(dir, ec);
}

#if !defined(_WIN32)
void test_unopenable_state_temp_is_safe(Result& r)
{
    obn::state::Store store("/dev/null/obn_state_test.json");
    store.remember_machine("printer-y");
    EXPECT(r, store.remembered_machine() == "printer-y");
}
#endif

int main()
{
    Result r;
    test_selection_survives_restart(r);
    test_deselection_keeps_last_printer(r);
    test_malformed_state_is_safe(r);
    test_json_escaping_round_trip(r);
    test_rewrite_replaces_existing_file(r);
    test_failed_persist_retries(r);
    test_rename_failure_cleans_temp(r);
#if !defined(_WIN32)
    test_unopenable_state_temp_is_safe(r);
#endif
    std::printf("state_persist_test: %d passed, %d failed\n",
                r.passed, r.failed);
    return r.failed == 0 ? 0 : 1;
}
