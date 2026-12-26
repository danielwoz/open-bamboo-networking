// Tests for agent.cpp — covers SSDP bind-detect lookup, firmware JSON
// rendering, and synthetic subtask id minting.
// All tests run entirely in-process with no network connections.

#include "obn/agent.hpp"
#include "obn/bambu_networking.hpp"
#include "obn/cert_store.hpp"
#include "obn/config.hpp"
#include "obn/json_lite.hpp"
#include "obn/lan_tls.hpp"
#include "obn/print_params_ftp_prefs.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#if !defined(_WIN32)
#  include "lan_mocks.hpp"
#endif

static int fail_count = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            std::fprintf(stderr, "FAIL %s:%d: %s\n",                      \
                         __FILE__, __LINE__, #cond);                       \
            ++fail_count;                                                  \
        }                                                                  \
    } while (0)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// Minimal SSDP alive JSON that cache_ssdp_json_for_bind() understands.
static std::string ssdp_alive(const std::string& ip,
                               const std::string& dev_id,
                               const std::string& dev_type,
                               const std::string& dev_name = "TestPrinter")
{
    return R"({"dev_ip":")" + ip +
           R"(","dev_id":")" + dev_id +
           R"(","dev_type":")" + dev_type +
           R"(","dev_name":")" + dev_name + R"("})";
}

// Inject a JSON string through notify_local_message and return the (possibly
// patched) payload that the on_local_message_ callback received.
static std::string run_local_msg(obn::Agent& a,
                                 const std::string& dev_id,
                                 const std::string& json)
{
    std::string out;
    a.set_on_local_message_fn([&out](std::string, std::string j) {
        out = std::move(j);
    });
    a.notify_local_message(dev_id, json);
    a.set_on_local_message_fn(nullptr);
    return out;
}

// ---------------------------------------------------------------------------
// SSDP bind-detect lookup
// ---------------------------------------------------------------------------

static void test_lookup_bind_detect_success()
{
    obn::Agent a(".");
    a.cache_ssdp_json_for_bind(
        ssdp_alive("192.168.1.20", "DEV010", "3DPrinter-X1C", "My X1 Carbon"));
    BBL::detectResult out{};
    int rc = a.lookup_bind_detect("192.168.1.20", out, /*wait_ms=*/0);
    CHECK(rc == 0);
    CHECK(out.dev_id   == "DEV010");
    CHECK(out.model_id == "3DPrinter-X1C");
    CHECK(out.dev_name == "My X1 Carbon");
    CHECK(out.command  == "bind_detect");
    CHECK(out.result_msg == "ok");
}

static void test_lookup_bind_detect_version_from_dev_version()
{
    obn::Agent a(".");
    a.cache_ssdp_json_for_bind(
        R"({"bind_state":"occupied","connect_type":"cloud","dev_id":"DEV012",)"
        R"("dev_ip":"192.168.1.22","dev_name":"H2D","dev_signal":"",)"
        R"("dev_type":"O1D","dev_version":"01.04.20.00","sec_link":"secure"})");
    BBL::detectResult out{};
    CHECK(a.lookup_bind_detect("192.168.1.22", out, /*wait_ms=*/0) == 0);
    CHECK(out.version == "01.04.20.00");
}

static void test_lookup_bind_detect_timeout_when_no_cache()
{
    obn::Agent a(".");
    BBL::detectResult out{};
    int rc = a.lookup_bind_detect("10.0.0.99", out, /*wait_ms=*/0);
    CHECK(rc == -3);
}

static void test_lookup_bind_detect_trims_ip_whitespace()
{
    obn::Agent a(".");
    a.cache_ssdp_json_for_bind(ssdp_alive("192.168.1.21", "DEV011", "3DPrinter-A1"));
    BBL::detectResult out{};
    // Surrounding whitespace and a trailing newline on the query IP.
    int rc = a.lookup_bind_detect("  192.168.1.21\n", out, 0);
    CHECK(rc == 0);
    CHECK(out.dev_id == "DEV011");
}

static void test_device_display_name_from_ssdp()
{
    obn::Agent a(".");
    a.cache_ssdp_json_for_bind(
        ssdp_alive("192.168.1.22", "DEV012", "3DPrinter-P2S", "Studio P2S"));
    CHECK(a.device_display_name_for_ip("192.168.1.22") == "Studio P2S");
    // Unknown IP: empty.
    CHECK(a.device_display_name_for_ip("192.168.1.99") == "");
}

// ---------------------------------------------------------------------------
// Firmware JSON rendering via notify_local_message
// ---------------------------------------------------------------------------

static void test_render_fw_empty_device()
{
    obn::Agent a(".");
    const std::string fw = a.render_firmware_json("unknown_dev");
    // Must be valid JSON with the expected outer structure.
    CHECK(fw.find("\"devices\"") != std::string::npos);
    CHECK(fw.find("\"firmware\"") != std::string::npos);
    // No modules → firmware array is empty.
    CHECK(fw.find("\"firmware\":[]") != std::string::npos);
}

static void test_render_fw_from_get_version()
{
    obn::Agent a(".");
    const std::string msg = R"({
        "info":{
            "command":"get_version",
            "module":[
                {"name":"ota","sw_ver":"01.08.01.00","product_name":"P2S"},
                {"name":"ams/0","sw_ver":"00.00.06.49"}
            ]
        }
    })";
    run_local_msg(a, "dev_gv", msg);
    const std::string fw = a.render_firmware_json("dev_gv");
    CHECK(fw.find("01.08.01.00") != std::string::npos);
    CHECK(fw.find("00.00.06.49") != std::string::npos);
}

static void test_render_fw_new_ver_from_upgrade_state()
{
    obn::Agent a(".");
    // Seed current version via get_version.
    run_local_msg(a, "dev_up", R"({
        "info":{"command":"get_version","module":[
            {"name":"ota","sw_ver":"01.08.01.00","product_name":"X1-Carbon"}
        ]}
    })");
    // A push from upgrade_state with a newer version available.
    run_local_msg(a, "dev_up", R"({
        "print":{"upgrade_state":{"new_ver_list":[
            {"name":"ota","cur_ver":"01.08.01.00","new_ver":"01.09.01.00"}
        ]}}
    })");
    const std::string fw = a.render_firmware_json("dev_up");
    CHECK(fw.find("01.08.01.00") != std::string::npos);
    CHECK(fw.find("01.09.01.00") != std::string::npos);
}

static void test_render_fw_no_extra_entry_when_ver_equal()
{
    obn::Agent a(".");
    // sw_ver == sw_new_ver: the new-version entry must NOT be emitted.
    run_local_msg(a, "dev_eq", R"({
        "info":{"command":"get_version","module":[
            {"name":"ota","sw_ver":"01.08.01.00",
             "sw_new_ver":"01.08.01.00","product_name":"A1"}
        ]}
    })");
    const std::string fw = a.render_firmware_json("dev_eq");
    // "01.08.01.00" should appear exactly once (the cur entry), not twice.
    std::size_t count = 0;
    for (std::size_t p = 0;
         (p = fw.find("01.08.01.00", p)) != std::string::npos;
         ++p) {
        ++count;
    }
    CHECK(count == 1);
}

// ---------------------------------------------------------------------------
// Synthetic subtask minting (push_status id-rewriting)
// ---------------------------------------------------------------------------

static void test_synthetic_subtask_created_for_zero_ids()
{
    obn::Agent a(".");
    const std::string payload = R"({
        "print":{
            "subtask_name":"bunny.gcode.3mf",
            "task_id":"0",
            "subtask_id":"0",
            "project_id":"0",
            "profile_id":"0",
            "gcode_start_time":"1700000001"
        }
    })";
    const std::string out = run_local_msg(a, "dev_sp", payload);
    CHECK(!out.empty());

    // The rewritten subtask_id must have the "lan-" prefix.
    auto parsed = obn::json::parse(out);
    CHECK(parsed);
    const std::string synth_id = parsed->find("print.subtask_id").as_string();
    CHECK(synth_id.rfind("lan-", 0) == 0);

    // The agent must be able to resolve the id back to the original name.
    obn::Agent::SubtaskCoverInfo info{};
    CHECK(a.lookup_synthetic_subtask(synth_id, &info));
    CHECK(info.subtask_name == "bunny.gcode.3mf");
    CHECK(info.plate_idx == 1);
}

static void test_synthetic_subtask_not_created_without_name()
{
    obn::Agent a(".");
    // No subtask_name in the payload: rewrite must not fire.
    run_local_msg(a, "dev_nn", R"({
        "print":{"task_id":"0","subtask_id":"0"}
    })");
    obn::Agent::SubtaskCoverInfo info{};
    CHECK(!a.lookup_synthetic_subtask("lan-00000000", &info));
}

static void test_synthetic_subtask_not_created_for_sentinel_name()
{
    obn::Agent a(".");
    // subtask_name == "-1" is a sentinel meaning "no active print".
    run_local_msg(a, "dev_sn", R"({
        "print":{"subtask_name":"-1","task_id":"0","subtask_id":"0",
                 "project_id":"0","profile_id":"0"}
    })");
    obn::Agent::SubtaskCoverInfo info{};
    CHECK(!a.lookup_synthetic_subtask("lan-00000000", &info));
}

static void test_synthetic_subtask_id_is_deterministic()
{
    // Same (subtask_name, gcode_start_time) must yield the same id regardless
    // of which Agent instance produces it.
    auto get_id = [](const std::string& name, const std::string& ts) {
        obn::Agent a(".");
        const std::string payload =
            R"({"print":{"subtask_name":")" + name +
            R"(","task_id":"0","subtask_id":"0","project_id":"0",)"
            R"("profile_id":"0","gcode_start_time":")" + ts + R"("}})";
        const std::string out = run_local_msg(a, "dev", payload);
        auto parsed = obn::json::parse(out);
        return parsed ? parsed->find("print.subtask_id").as_string() : std::string{};
    };

    const std::string id1 = get_id("rocket.gcode.3mf", "1700001234");
    const std::string id2 = get_id("rocket.gcode.3mf", "1700001234");
    CHECK(!id1.empty());
    CHECK(id1 == id2);
}

static void test_synthetic_subtask_id_varies_with_timestamp()
{
    // Different gcode_start_time must produce a different id so that
    // a same-named re-print invalidates the cover cache.
    auto get_id = [](const std::string& ts) {
        obn::Agent a(".");
        const std::string payload = std::string(
            R"({"print":{"subtask_name":"boat.gcode.3mf","task_id":"0",)"
            R"("subtask_id":"0","project_id":"0","profile_id":"0",)"
            R"("gcode_start_time":")") + ts + R"("}})";
        const std::string out = run_local_msg(a, "dev", payload);
        auto parsed = obn::json::parse(out);
        return parsed ? parsed->find("print.subtask_id").as_string() : std::string{};
    };

    const std::string id1 = get_id("1700000001");
    const std::string id2 = get_id("1700000002");
    CHECK(!id1.empty());
    CHECK(!id2.empty());
    CHECK(id1 != id2);
}

static void test_cloud_subtask_id_is_not_mapped_to_local_cover()
{
    // Cloud / "print with record" already has a real task id and an S3
    // cover. We must not register it as a synthetic lan cover, or
    // get_subtask_info would intercept the cloud fetch.
    obn::Agent a(".");
    run_local_msg(a, "dev_cloud", R"({
        "print":{
            "subtask_name":"SwitchMount-Test_plate_1",
            "task_id":"1261510494",
            "subtask_id":"1261510494",
            "project_id":"1024742067",
            "profile_id":"1008100615"
        }
    })");
    obn::Agent::SubtaskCoverInfo info{};
    CHECK(!a.lookup_synthetic_subtask("1261510494", &info));
}

// print.fun bit 31 is Studio's is_support_brtc: only then may a cover be
// fetched over :6000 (on A1 / P1 that port is the camera, #156).
static void test_fun_bit31_reports_the_file_tunnel()
{
    obn::Agent a(".");
    // Unknown until a frame carries fun.
    CHECK(!a.reports_file_tunnel("dev_x2d"));
    run_local_msg(a, "dev_x2d", R"({"print":{"command":"push_status"}})");
    CHECK(!a.reports_file_tunnel("dev_x2d"));
    // X2D 01.03.00.00 (2026-12-27): bit 31 set.
    run_local_msg(a, "dev_x2d",
                  R"({"print":{"command":"push_status","fun":"40029FD1B30F9CB7"}})");
    CHECK(a.reports_file_tunnel("dev_x2d"));
    // Same value with bit 31 cleared; fun2 must not be read as fun.
    run_local_msg(a, "dev_x2d",
                  R"({"print":{"command":"push_status","fun":"40029FD1330F9CB7"}})");
    CHECK(!a.reports_file_tunnel("dev_x2d"));
    run_local_msg(a, "dev_p1", R"({"print":{"fun2":"FFFFFFFFFF"}})");
    CHECK(!a.reports_file_tunnel("dev_p1"));
    CHECK(!a.reports_file_tunnel("dev_other"));
}

static std::string mint_cover(obn::Agent& a, int n)
{
    const std::string payload =
        R"({"print":{"subtask_name":"part-)" + std::to_string(n) +
        R"(.gcode.3mf","task_id":"0","subtask_id":"0","project_id":"0",)"
        R"("profile_id":"0","gcode_start_time":")" + std::to_string(1700000000 + n) +
        R"("}})";
    const std::string out = run_local_msg(a, "dev", payload);
    auto parsed = obn::json::parse(out);
    return parsed ? parsed->find("print.subtask_id").as_string() : std::string{};
}

static void test_synthetic_subtask_history_drops_the_oldest()
{
    // The cap used to erase std::map::begin(), the smallest id. A new
    // print whose id sorted first was deleted before Studio could ask
    // for its cover. History is insertion order: the oldest goes, and
    // a repeat status of an existing print does not move it.
    obn::Agent a(".");
    const std::size_t cap = obn::Agent::kMaxSyntheticSubtasks;
    std::vector<std::string> ids;
    ids.reserve(cap + 1);
    for (std::size_t n = 0; n < cap; ++n) {
        ids.push_back(mint_cover(a, static_cast<int>(n)));
        CHECK(ids.back().rfind("lan-", 0) == 0);
    }

    // Refresh the oldest print. It must stay the oldest.
    const std::string again = mint_cover(a, 0);
    CHECK(again == ids.front());

    ids.push_back(mint_cover(a, static_cast<int>(cap)));
    CHECK(ids.back().rfind("lan-", 0) == 0);

    obn::Agent::SubtaskCoverInfo info{};
    CHECK(!a.lookup_synthetic_subtask(ids.front(), &info));
    CHECK(a.lookup_synthetic_subtask(ids[1], &info));
    CHECK(a.lookup_synthetic_subtask(ids.back(), &info));
}

// ---------------------------------------------------------------------------
// Selected-printer memory (issue #78)
// ---------------------------------------------------------------------------

// Fresh, empty config dir; each caller gets its own so the state file from one
// test can't leak into the next.
static std::filesystem::path fresh_config_dir(const char* tag)
{
    const std::filesystem::path dir =
        std::filesystem::temp_directory_path() /
        (std::string("obn_agent_test_") + tag);
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    return dir;
}

static void test_selection_survives_agent_restart()
{
    const std::filesystem::path dir = fresh_config_dir("restart");
    {
        obn::Agent a(".");
        a.set_config_dir(dir.string());
        CHECK(a.user_selected_machine() == "");
        a.set_user_selected_machine("00M00A000000001");
        CHECK(a.user_selected_machine() == "00M00A000000001");
    }
    {
        obn::Agent restarted(".");
        restarted.set_config_dir(dir.string());
        CHECK(restarted.user_selected_machine() == "00M00A000000001");
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

static void test_deselect_keeps_remembered_printer()
{
    const std::filesystem::path dir = fresh_config_dir("deselect");
    {
        obn::Agent a(".");
        a.set_config_dir(dir.string());
        a.set_user_selected_machine("00M00A000000001");
        // Orca deselects on logout, on its 5 s refresh tick when the printer
        // is momentarily missing, and while installing its printer agent at
        // startup. None of that means the user gave up the printer, and the
        // plugin's copy is the last one standing.
        a.set_user_selected_machine("");
        CHECK(a.user_selected_machine() == "00M00A000000001");
    }
    {
        obn::Agent restarted(".");
        restarted.set_config_dir(dir.string());
        CHECK(restarted.user_selected_machine() == "00M00A000000001");
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

static void test_live_selection_replaces_remembered_printer()
{
    const std::filesystem::path dir = fresh_config_dir("switch");
    {
        obn::Agent a(".");
        a.set_config_dir(dir.string());
        a.set_user_selected_machine("00M00A000000001");
    }
    {
        obn::Agent a(".");
        a.set_config_dir(dir.string());
        a.set_user_selected_machine("00M00A000000002");
        CHECK(a.user_selected_machine() == "00M00A000000002");
    }
    {
        obn::Agent restarted(".");
        restarted.set_config_dir(dir.string());
        CHECK(restarted.user_selected_machine() == "00M00A000000002");
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

static void test_selection_without_config_dir_is_session_only()
{
    // Studio can select a printer before it tells us where to keep state; that
    // must not crash, and must not resurrect an older id either.
    obn::Agent a(".");
    a.set_user_selected_machine("00M00A000000003");
    CHECK(a.user_selected_machine() == "00M00A000000003");
}

static void test_selection_before_config_dir_is_persisted()
{
    // Studio can select a printer before it hands us the config dir. That
    // live choice must survive, and must outrank whatever the previous
    // session left on disk.
    const std::filesystem::path dir = fresh_config_dir("early");
    {
        obn::Agent seed(".");
        seed.set_config_dir(dir.string());
        seed.set_user_selected_machine("00M00A000000005");
    }
    {
        obn::Agent a(".");
        a.set_user_selected_machine("00M00A000000006");
        a.set_config_dir(dir.string());
        CHECK(a.user_selected_machine() == "00M00A000000006");
    }
    {
        obn::Agent restarted(".");
        restarted.set_config_dir(dir.string());
        CHECK(restarted.user_selected_machine() == "00M00A000000006");
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

static void test_replayed_config_dir_keeps_store()
{
    // Orca calls set_config_dir twice on the same handle. The second call
    // must not drop a selection that landed between them.
    const std::filesystem::path dir = fresh_config_dir("replay");
    obn::Agent a(".");
    a.set_config_dir(dir.string());
    a.set_user_selected_machine("00M00A000000004");
    a.set_config_dir(dir.string());
    CHECK(a.user_selected_machine() == "00M00A000000004");
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

static void test_connect_printer_switch_moves_selection()
{
    // Picking a LAN printer reaches us as a bare connect_printer(); only
    // cloud-mode selection goes through set_user_selected_machine (research
    // §8.4/§8.7). The printer we connect to has to become the selected one,
    // or the watchdog and the SSDP hooks keep reconnecting the old one.
    const std::filesystem::path dir = fresh_config_dir("connect_switch");
    {
        obn::Agent a(".");
        a.set_config_dir(dir.string());
        a.set_user_selected_machine("00M00A000000001");
        // Nothing listens here; the MQTT connect fails in the background.
        a.connect_printer("00M00A000000002", "127.0.0.1", "bblp", "00000000", true);
        CHECK(a.user_selected_machine() == "00M00A000000002");
        a.disconnect_printer();
    }
    {
        obn::Agent restarted(".");
        restarted.set_config_dir(dir.string());
        CHECK(restarted.user_selected_machine() == "00M00A000000002");
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

static void test_autostart_skips_a_printer_switched_away_from()
{
    // An autostart queued for the old printer must not open (and adopt) its
    // session after the user has moved on: that is the switch bug coming back
    // through the detached thread that was already running.
    const std::filesystem::path dir = fresh_config_dir("autostart_switch");
    obn::Agent a(".");
    a.set_config_dir(dir.string());
    a.set_user_selected_machine("00M00A000000002");
    CHECK(!a.ensure_lan_session("00M00A000000001", "127.0.0.1", "00000000",
                                /*only_if_still_selected=*/true));
    CHECK(a.user_selected_machine() == "00M00A000000002");
    // The print path keeps reaching its target printer either way.
    a.ensure_lan_session("00M00A000000001", "127.0.0.1", "00000000");
    CHECK(a.user_selected_machine() == "00M00A000000001");
    a.disconnect_printer();
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// ---------------------------------------------------------------------------
// Cloud message callback registration
// ---------------------------------------------------------------------------

static void test_cloud_message_callback_registered_after_connect()
{
    obn::Agent a(".");
    // Orca can connect to the cloud while a non-Bambu printer is selected,
    // then register the Bambu message handler when that printer is selected.
    auto deliver = a.test_cloud_message_callback();
    const std::string payload = R"({"print":{"command":"push_status","nozzle_temper":25}})";
    deliver("CLOUD001", payload); // No handler yet.

    int calls = 0;
    int queued = 0;
    a.set_queue_on_main_fn([&](std::function<void()>) { ++queued; });
    a.set_on_message_fn([&](std::string dev_id, std::string json) {
        ++calls;
        CHECK(dev_id == "CLOUD001");
        CHECK(json == payload);
    });
    deliver("CLOUD001", payload);
    CHECK(calls == 1);
    // Cloud messages must still dispatch directly: the slicer handles its
    // own threading. queue_on_main is used for other notifications only.
    CHECK(queued == 0);
    a.set_on_message_fn(nullptr);
    a.set_queue_on_main_fn(nullptr);
}

static void test_cloud_message_callback_replaced_and_cleared()
{
    obn::Agent a(".");
    int original_calls = 0;
    int replacement_calls = 0;
    a.set_on_message_fn([&](std::string, std::string) { ++original_calls; });
    auto deliver = a.test_cloud_message_callback();
    deliver("CLOUD002", "{}");
    CHECK(original_calls == 1);

    a.set_on_message_fn([&](std::string, std::string) { ++replacement_calls; });
    deliver("CLOUD002", "{}");
    CHECK(original_calls == 1);
    CHECK(replacement_calls == 1);

    a.set_on_message_fn(nullptr);
    deliver("CLOUD002", "{}");
    CHECK(original_calls == 1);
    CHECK(replacement_calls == 1);

    // The callback must run outside Agent::mu_: setters take that same lock.
    a.set_on_message_fn([&](std::string, std::string) {
        ++replacement_calls;
        a.set_on_message_fn(nullptr);
    });
    deliver("CLOUD002", "{}");
    deliver("CLOUD002", "{}");
    CHECK(original_calls == 1);
    CHECK(replacement_calls == 2);
    a.set_on_message_fn(nullptr);
}

static void test_cloud_subscribe_failure_callback_follows_registration()
{
    obn::Agent a(".");
    // Same registration race as the message handler: the cloud session is
    // started once and keeps this callback for its whole life.
    auto report = a.test_cloud_subscribe_failure_callback();
    report("CLOUD003"); // No handler yet.

    int calls = 0;
    std::string seen;
    a.set_on_subscribe_failure_fn([&](std::string dev_id) {
        ++calls;
        seen = dev_id;
    });
    report("CLOUD003");
    CHECK(calls == 1);
    CHECK(seen == "CLOUD003");

    // Unlike report frames, this notification goes through queue_on_main
    // when the slicer has registered one.
    int queued = 0;
    a.set_queue_on_main_fn([&](std::function<void()> fn) { ++queued; fn(); });
    report("CLOUD003");
    CHECK(calls == 2);
    CHECK(queued == 1);

    a.set_on_subscribe_failure_fn(nullptr);
    report("CLOUD003");
    CHECK(calls == 2);
    CHECK(queued == 1); // Nothing to deliver, nothing queued.
    a.set_queue_on_main_fn(nullptr);
}

#if !defined(_WIN32)
static void test_print_params_ftp_pref_round_trip()
{
    obn::print_params_set_use_ssl_for_ftp(false);
    CHECK(obn::print_params_get_use_ssl_for_ftp() == false);
    obn::print_params_set_use_ssl_for_ftp(true);
    CHECK(obn::print_params_get_use_ssl_for_ftp() == true);
}


#if !defined(_WIN32)
static void test_lan_sdcard_print_with_mqtt_broker()
{
    lanmock::MqttBrokerMock mqtt;
    CHECK(mqtt.port() > 0);
    if (mqtt.port() <= 0) return;
    obn::LanSession::test_set_port_override(mqtt.port());
    std::filesystem::path dir = std::filesystem::temp_directory_path() /
        ("obn-agent-lan-" + std::to_string(
            static_cast<unsigned long long>(
                std::chrono::steady_clock::now().time_since_epoch().count())));
    std::filesystem::create_directories(dir);
    {
        std::ofstream cf(dir / "obn.conf");
        cf << "log_level = error\n"
           << "log_stderr = 0\n"
           << "lan_tls_skip_verify = 1\n"
           << "stock_parity = 0\n"
           << "mqtt_keep_connection = 0\n"
           << "block_cloud = 0\n";
    }
    obn::Agent a(dir.string());
    a.set_config_dir(dir.string());
    int connect_cb = 0;
    std::string connect_msg;
    a.set_on_local_connect_fn([&](int, std::string, std::string msg) {
        ++connect_cb;
        connect_msg = std::move(msg);
    });
    int rc = a.connect_printer("LANDEV", "127.0.0.1", "bblp", "access", false);
    CHECK(rc == BAMBU_NETWORK_SUCCESS);
    bool subscribed = false;
    for (int i = 0; i < 150 && !subscribed; ++i) {
        auto subs = mqtt.subscriptions();
        for (const auto& t : subs)
            if (t == "device/LANDEV/report") subscribed = true;
        if (!subscribed)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    CHECK(subscribed);
    CHECK(connect_cb >= 1);
    CHECK(mqtt.got_connect());

    BBL::PrintParams p{};
    p.dev_id = "LANDEV";
    p.dst_file = "/sdcard/JOB.gcode.3mf";
    p.project_name = "Job";
    p.plate_index = 1;
    p.use_ssl_for_ftp = false;
    p.connection_type = "lan";
    p.comments = "";

    // Cancelled before publish.
    CHECK(a.run_sdcard_print_job(p, nullptr, [] { return true; }) ==
          BAMBU_NETWORK_ERR_CANCELED);
    CHECK(mqtt.pubs().empty());

    // Successful publish reaches device/<id>/request as project_file.
    CHECK(a.run_sdcard_print_job(p, nullptr, nullptr) == 0);
    bool found = false;
    for (int i = 0; i < 100 && !found; ++i) {
        for (const auto& pub : mqtt.pubs()) {
            if (pub.topic != "device/LANDEV/request") continue;
            auto v = obn::json::parse(pub.payload);
            if (v && v->find("print.command").as_string() == "project_file")
                found = true;
        }
        if (!found)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    CHECK(found);

    // Missing dev_id/dst_file are rejected before any publish.
    {
        BBL::PrintParams bad = p;
        bad.dev_id.clear();
        CHECK(a.run_sdcard_print_job(bad, nullptr, nullptr) ==
              BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
        bad = p;
        bad.dst_file.clear();
        CHECK(a.run_sdcard_print_job(bad, nullptr, nullptr) ==
              BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
    }

    // After disconnect there is no LAN session to publish on.
    a.disconnect_printer();
    const std::size_t pubs_before = mqtt.pubs().size();
    CHECK(a.run_sdcard_print_job(p, nullptr, nullptr) ==
          BAMBU_NETWORK_ERR_PRINT_LP_PUBLISH_MSG_FAILED);
    CHECK(mqtt.pubs().size() == pubs_before);

    obn::LanSession::test_set_port_override(0);
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

#endif

// Counts accepted TCP connections on an ephemeral loopback port.
// Accepts TCP connections and holds them open until released, so a caller
// blocked in a TLS handshake can be kept in flight while another thread acts.
class TcpHoldListener {
public:
    TcpHoldListener()
    {
        fd_ = lanmock::make_listener(port_);
        if (fd_ >= 0) {
            th_ = std::thread([this] {
                while (!stop_.load(std::memory_order_acquire)) {
                    int c = ::accept(fd_, nullptr, nullptr);
                    if (c < 0) break;
                    std::lock_guard<std::mutex> lk(mu_);
                    fds_.push_back(c);
                    count_.fetch_add(1, std::memory_order_relaxed);
                }
            });
        }
    }
    ~TcpHoldListener()
    {
        release();
        stop_.store(true, std::memory_order_release);
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
        if (th_.joinable()) th_.join();
        if (fd_ >= 0) ::close(fd_);
    }
    void release()
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (int c : fds_) {
            ::shutdown(c, SHUT_RDWR);
            ::close(c);
        }
        fds_.clear();
    }
    int port() const { return port_; }
    int count() const { return count_.load(std::memory_order_relaxed); }

private:
    int port_ = 0;
    int fd_ = -1;
    std::atomic<bool> stop_{false};
    std::atomic<int> count_{0};
    std::mutex mu_;
    std::vector<int> fds_;
    std::thread th_;
};

class TcpAcceptCounter {
public:
    TcpAcceptCounter()
    {
        fd_ = lanmock::make_listener(port_);
        if (fd_ >= 0) {
            th_ = std::thread([this] {
                while (!stop_.load(std::memory_order_acquire)) {
                    int c = ::accept(fd_, nullptr, nullptr);
                    if (c < 0) break;
                    count_.fetch_add(1, std::memory_order_relaxed);
                    ::close(c);
                }
            });
        }
    }
    ~TcpAcceptCounter()
    {
        stop_.store(true, std::memory_order_release);
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
        if (th_.joinable()) th_.join();
        if (fd_ >= 0) ::close(fd_);
    }
    int port() const { return port_; }
    int count() const { return count_.load(std::memory_order_relaxed); }

private:
    int port_ = 0;
    int fd_ = -1;
    std::atomic<bool> stop_{false};
    std::atomic<int> count_{0};
    std::thread th_;
};

static void write_broker_files(const std::filesystem::path& dir,
                               const std::string& cert_pem,
                               const std::string& key_pem,
                               std::string& cert_path,
                               std::string& key_path)
{
    cert_path = (dir / "broker.crt").string();
    key_path  = (dir / "broker.key").string();
    std::ofstream(cert_path) << cert_pem;
    std::ofstream(key_path) << key_pem;
}

static void write_unrelated_printer_bundle(const std::filesystem::path& dir)
{
    const std::filesystem::path cert_dir = dir / "resources_cert";
    std::filesystem::create_directories(cert_dir);
    std::string unrelated_ca, unrelated_key;
    CHECK(lanmock::make_self_signed(unrelated_ca, unrelated_key, "unrelated-ca"));
    std::ofstream(cert_dir / "printer.cer") << unrelated_ca;
}

// With stock_parity=1 and verified LAN TLS, a fresh printer with no cached pin
// must still snapshot the leaf before LAN MQTT: its issuer is absent from
// printer.cer, so the captured peer cert is what lets chain verification pass.
static void test_stock_parity_verified_lan_captures_missing_pin()
{
    const std::filesystem::path dir = fresh_config_dir("lan_tls_pin");
    {
        std::ofstream cf(dir / "obn.conf");
        cf << "log_level = error\n"
           << "log_stderr = 0\n"
           << "lan_tls_skip_verify = 0\n"
           << "stock_parity = 1\n"
           << "mqtt_keep_connection = 0\n"
           << "block_cloud = 1\n";
    }
    write_unrelated_printer_bundle(dir);

    const std::string dev_id = "TESTDEV0101";
    std::string broker_cert, broker_key;
    CHECK(lanmock::make_self_signed(broker_cert, broker_key, dev_id));
    std::string broker_cert_path, broker_key_path;
    write_broker_files(dir, broker_cert, broker_key,
                       broker_cert_path, broker_key_path);

    lanmock::TlsBrokerMock broker(broker_cert_path, broker_key_path, /*connack_rc=*/0);
    CHECK(broker.port() > 0);
    if (broker.port() <= 0) return;

    obn::Agent::test_set_cert_snapshot_port_override(broker.port());
    obn::LanSession::test_set_port_override(broker.port());
    obn::lan_tls::registry_set_peer_cert("127.0.0.1", "");
    obn::Agent a(dir.string());
    a.set_config_dir(dir.string());
    a.set_cert_file((dir / "resources_cert").string(), "slicer_base64.cer");

    const int rc = a.connect_printer(dev_id, "127.0.0.1", "bblp", "testcode",
                                     /*use_ssl=*/true);
    CHECK(rc == BAMBU_NETWORK_SUCCESS);

    const std::string peer_path =
        obn::cert_store::device_cert_path(dir.string(), dev_id);
    CHECK(std::filesystem::is_regular_file(peer_path));

    bool subscribed = false;
    for (int i = 0; i < 150 && !subscribed; ++i) {
        for (const auto& t : broker.subscriptions()) {
            if (t == "device/" + dev_id + "/report") subscribed = true;
        }
        if (!subscribed)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    CHECK(subscribed);
    CHECK(broker.got_connect());

    a.disconnect_printer();
    obn::Agent::test_set_cert_snapshot_port_override(0);
    obn::LanSession::test_set_port_override(0);
    obn::lan_tls::registry_set_peer_cert("127.0.0.1", "");
    obn::lan_tls::registry_set_ca_file("");
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// With a cached peer pin present, connect_printer skips the extra snapshot
// handshake before opening LAN MQTT.
static void test_stock_parity_cached_pin_skips_snapshot()
{
    const std::filesystem::path dir = fresh_config_dir("lan_tls_pin_cached");
    {
        std::ofstream cf(dir / "obn.conf");
        cf << "log_level = error\n"
           << "log_stderr = 0\n"
           << "lan_tls_skip_verify = 0\n"
           << "stock_parity = 1\n"
           << "mqtt_keep_connection = 0\n"
           << "block_cloud = 1\n";
    }
    write_unrelated_printer_bundle(dir);

    const std::string dev_id = "TESTDEV0102";
    std::string broker_cert, broker_key;
    CHECK(lanmock::make_self_signed(broker_cert, broker_key, dev_id));
    std::string broker_cert_path, broker_key_path;
    write_broker_files(dir, broker_cert, broker_key,
                       broker_cert_path, broker_key_path);

    const std::string peer_path =
        obn::cert_store::device_cert_path(dir.string(), dev_id);
    std::filesystem::create_directories(
        std::filesystem::path(peer_path).parent_path());
    {
        std::ofstream out(peer_path);
        out << broker_cert;
    }

    lanmock::TlsBrokerMock broker(broker_cert_path, broker_key_path, /*connack_rc=*/0);
    CHECK(broker.port() > 0);
    if (broker.port() <= 0) return;
    TcpAcceptCounter snapshot_probe;
    CHECK(snapshot_probe.port() > 0);

    // Point the snapshot leg at the counting listener: any pre-MQTT snapshot
    // attempt is observable as an accepted connection.
    obn::Agent::test_set_cert_snapshot_port_override(snapshot_probe.port());
    obn::LanSession::test_set_port_override(broker.port());
    obn::lan_tls::registry_set_peer_cert("127.0.0.1", "");
    obn::Agent a(dir.string());
    a.set_config_dir(dir.string());
    a.set_cert_file((dir / "resources_cert").string(), "slicer_base64.cer");

    const int rc = a.connect_printer(dev_id, "127.0.0.1", "bblp", "testcode",
                                     /*use_ssl=*/true);
    CHECK(rc == BAMBU_NETWORK_SUCCESS);

    bool subscribed = false;
    for (int i = 0; i < 150 && !subscribed; ++i) {
        for (const auto& t : broker.subscriptions()) {
            if (t == "device/" + dev_id + "/report") subscribed = true;
        }
        if (!subscribed)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    CHECK(subscribed);
    CHECK(broker.got_connect());
    CHECK(snapshot_probe.count() == 0);

    a.disconnect_printer();
    obn::Agent::test_set_cert_snapshot_port_override(0);
    obn::LanSession::test_set_port_override(0);
    obn::lan_tls::registry_set_peer_cert("127.0.0.1", "");
    obn::lan_tls::registry_set_ca_file("");
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// An autostart reopen after an explicit disconnect must stay suppressed, while
// a direct connect clears the latch and opens the session again.
static void test_explicit_disconnect_latch_blocks_autostart_reopen()
{
    const std::filesystem::path dir = fresh_config_dir("explicit_latch");
    {
        std::ofstream cf(dir / "obn.conf");
        cf << "log_level = error\n"
           << "log_stderr = 0\n"
           << "lan_tls_skip_verify = 1\n"
           << "stock_parity = 1\n"
           << "mqtt_keep_connection = 0\n"
           << "block_cloud = 1\n";
    }
    lanmock::MqttBrokerMock mqtt;
    CHECK(mqtt.port() > 0);
    if (mqtt.port() <= 0) return;
    obn::LanSession::test_set_port_override(mqtt.port());

    obn::Agent a(dir.string());
    a.set_config_dir(dir.string());
    const std::string dev = "LATCHDEV1";
    a.set_user_selected_machine(dev);
    CHECK(a.connect_printer(dev, "127.0.0.1", "bblp", "code", /*use_ssl=*/false) == 0);
    for (int i = 0; i < 150; ++i) {
        bool subscribed = false;
        for (const auto& t : mqtt.subscriptions())
            if (t == "device/LATCHDEV1/report") subscribed = true;
        if (subscribed) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    CHECK(mqtt.connect_count() >= 1);
    a.disconnect_printer();
    const int connects_after_disconnect = mqtt.connect_count();

    CHECK(!a.ensure_lan_session(dev, "127.0.0.1", "code",
                                /*only_if_still_selected=*/true));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(mqtt.connect_count() == connects_after_disconnect);

    // Direct connect clears the latch and reaches the printer again.
    CHECK(a.connect_printer(dev, "127.0.0.1", "bblp", "code", /*use_ssl=*/false) == 0);
    for (int i = 0; i < 150; ++i) {
        int report_subs = 0;
        for (const auto& t : mqtt.subscriptions())
            if (t == "device/LATCHDEV1/report") ++report_subs;
        if (report_subs >= 2) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    CHECK(mqtt.connect_count() > connects_after_disconnect);
    a.disconnect_printer();
    obn::LanSession::test_set_port_override(0);
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// disconnect_printer() with no active session must still latch the device of
// an autostart handshake that is in flight, and the post-connect check must
// tear down any session that handshake later installs.
static void test_disconnect_latches_pending_autostart()
{
    const std::filesystem::path dir = fresh_config_dir("pending_autostart");
    {
        std::ofstream cf(dir / "obn.conf");
        cf << "log_level = error\n"
           << "log_stderr = 0\n"
           << "lan_tls_skip_verify = 0\n"
           << "stock_parity = 1\n"
           << "mqtt_keep_connection = 0\n"
           << "block_cloud = 1\n";
    }
    const std::string dev = "AUTOFAIL01";
    std::string broker_cert, broker_key;
    CHECK(lanmock::make_self_signed(broker_cert, broker_key, dev));
    const std::filesystem::path cert_dir = dir / "resources_cert";
    std::filesystem::create_directories(cert_dir);
    std::ofstream(cert_dir / "printer.cer") << broker_cert;
    std::string broker_cert_path, broker_key_path;
    write_broker_files(dir, broker_cert, broker_key,
                       broker_cert_path, broker_key_path);

    lanmock::TlsBrokerMock broker(broker_cert_path, broker_key_path, /*connack_rc=*/0);
    CHECK(broker.port() > 0);
    if (broker.port() <= 0) return;
    TcpHoldListener hold;
    CHECK(hold.port() > 0);
    if (hold.port() <= 0) return;

    // The autostart handshake blocks in the peer-cert snapshot against the
    // holding listener while the broker carries the LAN MQTT port.
    obn::Agent::test_set_cert_snapshot_port_override(hold.port());
    obn::LanSession::test_set_port_override(broker.port());
    obn::Agent a(dir.string());
    a.set_config_dir(dir.string());
    a.set_cert_file(cert_dir.string(), "slicer_base64.cer");
    a.set_user_selected_machine(dev);
    a.note_device_lan_ip(dev, "127.0.0.1");
    a.note_device_access_code(dev, "code");

    for (int i = 0; i < 100 && hold.count() < 1; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    CHECK(hold.count() >= 1);

    // No LAN session exists yet; the explicit disconnect latches the pending
    // automatic open.
    a.disconnect_printer();
    CHECK(!a.ensure_lan_session(dev, "127.0.0.1", "code",
                                /*only_if_still_selected=*/true));

    // Let the blocked snapshot fail so the worker reaches connect_printer's
    // post-connect check; the latched device must not keep a session.
    hold.release();
    std::this_thread::sleep_for(std::chrono::milliseconds(800));
    CHECK(!a.ensure_lan_session(dev, "127.0.0.1", "code",
                                /*only_if_still_selected=*/true));

    a.disconnect_printer();
    obn::Agent::test_set_cert_snapshot_port_override(0);
    obn::LanSession::test_set_port_override(0);
    obn::lan_tls::registry_set_peer_cert("127.0.0.1", "");
    obn::lan_tls::registry_set_ca_file("");
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}
#endif

static void test_full_push_status_report_predicate()
{
    CHECK(!obn::Agent::test_is_full_push_status_report("{}"));
    CHECK(!obn::Agent::test_is_full_push_status_report(
        R"({"print":{"command":"push_status","msg":1,"sequence_id":"1"}})"));
    CHECK(!obn::Agent::test_is_full_push_status_report(
        R"({"print":{"command":"push_status","sequence_id":"2"}})"));
    CHECK(!obn::Agent::test_is_full_push_status_report(
        R"({"security":{"command":"app_cert_list","type":"app","sequence_id":"3"}})"));
    CHECK(obn::Agent::test_is_full_push_status_report(
        R"({"print":{"command":"push_status","msg":0,"sequence_id":"4"}})"));
}

static void test_cloud_printer_connected_topic_shape()
{
    for (int parity = 0; parity <= 1; ++parity) {
        const std::filesystem::path dir = fresh_config_dir(
            parity ? "cloud_connected_stock" : "cloud_connected_default");
        {
            std::ofstream out(dir / "obn.conf");
            out << "log_level = error\n"
                << "stock_parity = " << parity << "\n";
        }
        obn::Agent a(".");
        a.set_config_dir(dir.string());
        a.set_queue_on_main_fn([](std::function<void()> fn) { if (fn) fn(); });
        std::string topic;
        int calls = 0;
        a.set_on_printer_connected_fn([&](std::string t) {
            topic = std::move(t);
            ++calls;
        });
        auto deliver_report = a.test_cloud_message_callback();
        auto deliver_suback = a.test_cloud_subscribe_ack_callback();
        if (parity) {
            // Stock parity fires at device-report SUBACK, before any report,
            // with the bare dev id, and only once per subscription.
            deliver_report("CLOUDDEV1", "{}");
            CHECK(calls == 0);
            deliver_suback("CLOUDDEV1");
            CHECK(calls == 1);
            CHECK(topic == "CLOUDDEV1");
            deliver_report("CLOUDDEV1", "{}");
            deliver_suback("CLOUDDEV1");
            CHECK(calls == 1);
        } else {
            // Default mode keeps the report-driven callback and tunnel prefix;
            // a subscription SUBACK does not trigger it.
            deliver_suback("CLOUDDEV1");
            CHECK(calls == 0);
            deliver_report("CLOUDDEV1", "{}");
            CHECK(calls == 1);
            CHECK(topic == "tunnel/CLOUDDEV1");
            deliver_suback("CLOUDDEV2");
            CHECK(calls == 1);
        }
        a.set_on_printer_connected_fn(nullptr);
        a.set_queue_on_main_fn(nullptr);
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

int main()
{
    // Broker/worker threads may write TLS close_notify after the client closes.
#if !defined(_WIN32)
    std::signal(SIGPIPE, SIG_IGN);
#endif

    // Bind-detect lookup.
    test_lookup_bind_detect_success();
    test_lookup_bind_detect_version_from_dev_version();
    test_lookup_bind_detect_timeout_when_no_cache();
    test_lookup_bind_detect_trims_ip_whitespace();
    test_device_display_name_from_ssdp();

    // Firmware JSON rendering.
    test_render_fw_empty_device();
    test_render_fw_from_get_version();
    test_render_fw_new_ver_from_upgrade_state();
    test_render_fw_no_extra_entry_when_ver_equal();

    // Synthetic subtask id minting.
    test_synthetic_subtask_created_for_zero_ids();
    test_synthetic_subtask_not_created_without_name();
    test_synthetic_subtask_not_created_for_sentinel_name();
    test_synthetic_subtask_id_is_deterministic();
    test_synthetic_subtask_id_varies_with_timestamp();
    test_cloud_subtask_id_is_not_mapped_to_local_cover();
    test_synthetic_subtask_history_drops_the_oldest();
    test_fun_bit31_reports_the_file_tunnel();

    // Selected-printer memory.
    test_selection_survives_agent_restart();
    test_deselect_keeps_remembered_printer();
    test_live_selection_replaces_remembered_printer();
    test_selection_without_config_dir_is_session_only();
    test_selection_before_config_dir_is_persisted();
    test_replayed_config_dir_keeps_store();
    test_connect_printer_switch_moves_selection();
    test_autostart_skips_a_printer_switched_away_from();

    // Cloud message handlers can change during a long-lived session.
    test_cloud_message_callback_registered_after_connect();
    test_cloud_message_callback_replaced_and_cleared();
    test_cloud_subscribe_failure_callback_follows_registration();
    test_cloud_printer_connected_topic_shape();
    test_full_push_status_report_predicate();

    test_print_params_ftp_pref_round_trip();

#if !defined(_WIN32)
    test_lan_sdcard_print_with_mqtt_broker();
    test_stock_parity_verified_lan_captures_missing_pin();
    test_stock_parity_cached_pin_skips_snapshot();
    test_explicit_disconnect_latch_blocks_autostart_reopen();
    test_disconnect_latches_pending_autostart();
#endif

    if (fail_count) {
        std::fprintf(stderr, "%d test(s) failed\n", fail_count);
        return 1;
    }
    std::fprintf(stdout, "agent_test: ok\n");
    return 0;
}
