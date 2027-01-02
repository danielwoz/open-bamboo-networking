// Tests for cloud_print.cpp — covers ams_mapping2_for_cloud() and
// build_task_body(). All tests are pure-function (no HTTP, no network).
// Built with -DOBN_TESTING which promotes those functions to
// obn::cloud_print::test_ams_mapping2 / test_build_task_body.

#include "obn/agent.hpp"
#include "obn/bambu_networking.hpp"
#include "obn/cloud_auth.hpp"
#include "obn/config.hpp"
#include "obn/json_lite.hpp"
#include "obn/log.hpp"
#include "obn/print_job.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#if !defined(_WIN32)
#  include <arpa/inet.h>
#  include <netinet/in.h>
#  include <strings.h>
#  include <sys/socket.h>
#  include <unistd.h>
#endif

namespace obn::cloud_print {
    std::string test_ams_mapping2(const BBL::PrintParams& p);
    std::string test_build_task_body(const BBL::PrintParams& p,
                                     const std::string& project_id,
                                     const std::string& model_id,
                                     const std::string& profile_id,
                                     bool use_lan_channel);
    std::string test_md5_file_hex_upper(const std::string& path);
}

extern "C" int bambu_network_update_cert(void* agent);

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

static BBL::PrintParams default_params()
{
    BBL::PrintParams p{};
    p.dev_id       = "DEV001";
    p.task_name    = "test_print";
    p.project_name = "TestProject";
    p.plate_index  = 1;
    p.ams_mapping  = "[-1]";
    return p;
}

static std::string field(const std::string& json, const std::string& key)
{
    auto v = obn::json::parse(json);
    if (!v) return {};
    return v->find(key).as_string();
}

static double field_num(const std::string& json, const std::string& key)
{
    auto v = obn::json::parse(json);
    if (!v) return -1;
    return v->find(key).as_number();
}

// ---------------------------------------------------------------------------
// ams_mapping2_for_cloud
// ---------------------------------------------------------------------------

static void test_ams_mapping2_sentinel_from_flat()
{
    BBL::PrintParams p = default_params();
    p.ams_mapping  = "[-1]";
    p.ams_mapping2 = "";
    const std::string out = obn::cloud_print::test_ams_mapping2(p);
    // External-spool sentinel is {amsId:255,slotId:0} (not slotId:255); #48.
    CHECK(out == "[{\"amsId\":255,\"slotId\":0}]");
}

static void test_ams_mapping2_index_from_flat()
{
    BBL::PrintParams p = default_params();
    p.ams_mapping  = "[0,1,4,-1]";
    p.ams_mapping2 = "";
    const std::string out = obn::cloud_print::test_ams_mapping2(p);
    auto v = obn::json::parse(out);
    CHECK(v);
    const auto& arr = v->as_array();
    CHECK(arr.size() == 4);
    CHECK(static_cast<int>(arr[0].find("amsId").as_number())  == 0);
    CHECK(static_cast<int>(arr[0].find("slotId").as_number()) == 0);
    CHECK(static_cast<int>(arr[1].find("amsId").as_number())  == 0);
    CHECK(static_cast<int>(arr[1].find("slotId").as_number()) == 1);
    CHECK(static_cast<int>(arr[2].find("amsId").as_number())  == 1);
    CHECK(static_cast<int>(arr[2].find("slotId").as_number()) == 0);
    CHECK(static_cast<int>(arr[3].find("amsId").as_number())  == 255);
    CHECK(static_cast<int>(arr[3].find("slotId").as_number()) == 0);
}

static void test_ams_mapping2_snake_case_converted_to_camel()
{
    BBL::PrintParams p = default_params();
    p.ams_mapping2 = R"([{"ams_id":0,"slot_id":2},{"ams_id":1,"slot_id":0}])";
    const std::string out = obn::cloud_print::test_ams_mapping2(p);
    CHECK(out.find("amsId")   != std::string::npos);
    CHECK(out.find("slotId")  != std::string::npos);
    CHECK(out.find("ams_id")  == std::string::npos);
    CHECK(out.find("slot_id") == std::string::npos);
    auto v = obn::json::parse(out);
    CHECK(v);
    const auto& arr = v->as_array();
    CHECK(arr.size() == 2);
    CHECK(static_cast<int>(arr[0].find("amsId").as_number())  == 0);
    CHECK(static_cast<int>(arr[0].find("slotId").as_number()) == 2);
    CHECK(static_cast<int>(arr[1].find("amsId").as_number())  == 1);
    CHECK(static_cast<int>(arr[1].find("slotId").as_number()) == 0);
}

static void test_ams_mapping2_camel_case_passthrough()
{
    BBL::PrintParams p = default_params();
    p.ams_mapping2 = R"([{"amsId":2,"slotId":3}])";
    const std::string out = obn::cloud_print::test_ams_mapping2(p);
    auto v = obn::json::parse(out);
    CHECK(v);
    const auto& arr = v->as_array();
    CHECK(arr.size() == 1);
    CHECK(static_cast<int>(arr[0].find("amsId").as_number())  == 2);
    CHECK(static_cast<int>(arr[0].find("slotId").as_number()) == 3);
}

static void test_ams_mapping2_empty_falls_back_to_flat()
{
    BBL::PrintParams p = default_params();
    p.ams_mapping  = "[0]";
    p.ams_mapping2 = "[]";
    const std::string out = obn::cloud_print::test_ams_mapping2(p);
    auto v = obn::json::parse(out);
    CHECK(v);
    const auto& arr = v->as_array();
    CHECK(arr.size() == 1);
    CHECK(static_cast<int>(arr[0].find("amsId").as_number())  == 0);
    CHECK(static_cast<int>(arr[0].find("slotId").as_number()) == 0);
}

// ---------------------------------------------------------------------------
// build_task_body
// ---------------------------------------------------------------------------

static void test_task_body_mode_lan()
{
    const std::string body = obn::cloud_print::test_build_task_body(
        default_params(), "proj1", "model1", "42", /*use_lan_channel=*/true);
    CHECK(field(body, "mode") == "lan_file");
}

static void test_task_body_mode_cloud()
{
    const std::string body = obn::cloud_print::test_build_task_body(
        default_params(), "proj1", "model1", "42", /*use_lan_channel=*/false);
    CHECK(field(body, "mode") == "cloud_file");
}

static void test_task_body_plate_index_clamps_zero_to_one()
{
    BBL::PrintParams p = default_params();
    p.plate_index = 0;
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(static_cast<int>(field_num(body, "plateIndex")) == 1);
}

static void test_task_body_plate_index_positive()
{
    BBL::PrintParams p = default_params();
    p.plate_index = 3;
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(static_cast<int>(field_num(body, "plateIndex")) == 3);
}

static void test_task_body_device_id()
{
    BBL::PrintParams p = default_params();
    p.dev_id = "ABCDEF123";
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "", "", "0", false);
    CHECK(field(body, "deviceId") == "ABCDEF123");
}

static void test_task_body_title_prefers_project_name()
{
    BBL::PrintParams p = default_params();
    p.project_name = "MyProject";
    p.task_name    = "fallback";
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "", "", "0", false);
    CHECK(field(body, "title") == "MyProject");
}

static void test_task_body_title_falls_back_to_task_name()
{
    BBL::PrintParams p = default_params();
    p.project_name = "";
    p.task_name    = "fallback_task";
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "", "", "0", false);
    CHECK(field(body, "title") == "fallback_task");
}

static void test_task_body_bed_type_defaults_to_auto()
{
    BBL::PrintParams p = default_params();
    p.task_bed_type = "";
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "", "", "0", false);
    CHECK(field(body, "bedType") == "auto");
}

static void test_task_body_bed_type_set()
{
    BBL::PrintParams p = default_params();
    p.task_bed_type = "pei";
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "", "", "0", false);
    CHECK(field(body, "bedType") == "pei");
}

static void test_task_body_model_id_and_profile_id()
{
    const std::string body = obn::cloud_print::test_build_task_body(
        default_params(), "proj1", "model_xyz", "99", false);
    CHECK(field(body, "modelId") == "model_xyz");
    CHECK(body.find("\"profileId\":99") != std::string::npos);
}

static void test_task_body_profile_id_zero_fallback()
{
    const std::string body = obn::cloud_print::test_build_task_body(
        default_params(), "proj1", "model_xyz", "", false);
    CHECK(body.find("\"profileId\":0") != std::string::npos);
}

static void test_task_body_sequence_id_is_20001()
{
    // Stock numbers each POST attempt within one create_task call starting at
    // 20001; we never retry, so 20001 is the only value we emit.
    const std::string body = obn::cloud_print::test_build_task_body(
        default_params(), "", "", "0", false);
    CHECK(field(body, "sequence_id") == "20001");
}

static void test_task_body_boolean_fields()
{
    BBL::PrintParams p = default_params();
    p.task_use_ams          = true;
    p.task_bed_leveling     = false;
    p.task_flow_cali        = true;
    p.task_layer_inspect    = false;
    p.task_record_timelapse = true;
    p.task_vibration_cali   = false;
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "", "", "0", false);
    CHECK(body.find("\"useAms\":true")         != std::string::npos);
    CHECK(body.find("\"bedLeveling\":false")   != std::string::npos);
    CHECK(body.find("\"flowCali\":true")       != std::string::npos);
    CHECK(body.find("\"layerInspect\":false")  != std::string::npos);
    CHECK(body.find("\"timelapse\":true")      != std::string::npos);
    CHECK(body.find("\"vibrationCali\":false") != std::string::npos);
}

// ---------------------------------------------------------------------------
// Optional keys in build_task_body.
//
// Stock 02.08.02.54 leaves a whole group of keys out rather than sending a
// default, and the gate is the individual PrintParams field — not task_use_ams.
// Probed one field at a time; see research/08.08-print-abi.md §8.8.8.
// ---------------------------------------------------------------------------

static void test_task_body_ams_keys_omitted_without_mapping()
{
    BBL::PrintParams p = default_params();
    p.ams_mapping  = "";
    p.ams_mapping2 = "";
    p.task_use_ams = true; // on its own this does NOT bring the keys back
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(body.find("\"amsMapping\"")  == std::string::npos);
    CHECK(body.find("\"amsMapping2\"") == std::string::npos);
    CHECK(body.find("\"useAms\":true") != std::string::npos);

    // An empty array conveys no mapping either.
    p.ams_mapping  = "[]";
    p.ams_mapping2 = "[]";
    const std::string empty_arrays = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(empty_arrays.find("\"amsMapping\"")  == std::string::npos);
    CHECK(empty_arrays.find("\"amsMapping2\"") == std::string::npos);
}

static void test_task_body_ams_keys_gated_per_field_not_by_use_ams()
{
    BBL::PrintParams p = default_params();
    p.task_use_ams = false; // stock still emits both when the strings are set
    p.ams_mapping  = "[3,-1]";
    p.ams_mapping2 = R"([{"ams_id":2,"slot_id":3},{"ams_id":255,"slot_id":0}])";
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(body.find("\"amsMapping\":[3,-1]") != std::string::npos);
    CHECK(body.find("\"amsMapping2\":[{\"amsId\":2,\"slotId\":3},"
                    "{\"amsId\":255,\"slotId\":0}]") != std::string::npos);
    CHECK(body.find("\"useAms\":false") != std::string::npos);
}

static void test_task_body_nozzle_mapping_optional()
{
    BBL::PrintParams p = default_params();
    p.nozzle_mapping = "";
    const std::string bare = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(bare.find("\"nozzleMapping\"") == std::string::npos);

    p.nozzle_mapping = "[7,9]";
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(body.find("\"nozzleMapping\":[7,9]") != std::string::npos);
    // Stock orders the body alphabetically, so nozzleMapping sits between
    // nozzleInfos and nozzleOffsetCali.
    CHECK(body.find("\"nozzleInfos\"") < body.find("\"nozzleMapping\""));
    CHECK(body.find("\"nozzleMapping\"") < body.find("\"nozzleOffsetCali\""));
}

static void test_task_body_design_id_omitted_when_zero()
{
    BBL::PrintParams p = default_params();
    p.stl_design_id = 0;
    const std::string bare = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(bare.find("\"designId\"") == std::string::npos);

    p.stl_design_id = 333444;
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(body.find("\"designId\":333444") != std::string::npos);
}

#if ABI_VERSION >= 0x020400
static void test_task_body_extrude_cali_manual_mode_omitted_when_unset()
{
    BBL::PrintParams p = default_params();
    p.extruder_cali_manual_mode = -1; // Studio's "not set"
    const std::string bare = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(bare.find("\"extrudeCaliManualMode\"") == std::string::npos);

    for (int mode : {0, 1}) {
        p.extruder_cali_manual_mode = mode;
        const std::string body = obn::cloud_print::test_build_task_body(
            p, "proj1", "model1", "42", false);
        CHECK(body.find("\"extrudeCaliManualMode\":" + std::to_string(mode))
              != std::string::npos);
    }
}
#endif

static void test_task_body_cfg_bitmask()
{
    BBL::PrintParams p = default_params();
    p.task_ext_change_assist = false;
    p.task_record_timelapse  = true; // rides in `timelapse`, not in cfg
    #if ABI_VERSION >= 0x020503
        p.task_timelapse_use_internal = false;
    #endif
    const std::string zero = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(field(zero, "cfg") == "0");

    p.task_ext_change_assist = true;
    const std::string bit0 = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(field(bit0, "cfg") == "1");

    #if ABI_VERSION >= 0x020503
        p.task_ext_change_assist      = false;
        p.task_timelapse_use_internal = true;
        const std::string bit2 = obn::cloud_print::test_build_task_body(
            p, "proj1", "model1", "42", false);
        CHECK(field(bit2, "cfg") == "4");

        p.task_ext_change_assist = true;
        const std::string both = obn::cloud_print::test_build_task_body(
            p, "proj1", "model1", "42", false);
        CHECK(field(both, "cfg") == "5");
    #endif
}

#if ABI_VERSION >= 0x020802
// Byte-for-byte pin against the stock 02.08.02.54 body captured with every
// PrintParams field this ABI exposes filled with sentinels (probe C1). The one
// liberty taken with the inputs: nested objects are written with their keys
// already sorted, because stock re-serialises them through a JSON object while
// we forward the caller's string verbatim.
static void test_task_body_matches_stock_capture()
{
    BBL::PrintParams p = default_params();
    p.dev_id                      = "22E8BJ610801473";
    p.project_name                = "obn-probe-C1";
    p.plate_index                 = 1;
    p.nozzle_mapping              = "[7,9]";
    p.ams_mapping                 = "[3,-1]";
    p.ams_mapping2                = R"([{"ams_id":2,"slot_id":3},{"ams_id":255,"slot_id":0}])";
    p.ams_mapping_info            = R"([{"ams":"OBNAMS7","filament_id":"GFL77","filament_type":"PLA"}])";
    p.nozzles_info                = R"([{"diameter":0.6,"flow_type":1,"id":0,"type":"hardened_steel"}])";
    p.origin_model_id             = "OBNORIMODELAAA";
    p.origin_profile_id           = 111222;
    p.stl_design_id               = 333444;
    p.task_bed_type               = "textured_plate";
    p.task_bed_leveling           = true;
    p.task_flow_cali              = true;
    p.task_vibration_cali         = true;
    p.task_layer_inspect          = true;
    p.task_record_timelapse       = true;
    p.task_timelapse_use_internal = true;
    p.task_use_ams                = true;
    p.task_ext_change_assist      = true;
    p.auto_bed_leveling           = 2;
    p.auto_flow_cali              = 3;
    p.auto_offset_cali            = 4;
    p.extruder_cali_manual_mode   = 1;

    const std::string expected =
        R"({"amsDetailMapping":[{"ams":"OBNAMS7","filament_id":"GFL77","filament_type":"PLA"}])"
        R"(,"amsMapping":[3,-1])"
        R"(,"amsMapping2":[{"amsId":2,"slotId":3},{"amsId":255,"slotId":0}])"
        R"(,"autoBedLeveling":2,"bedLeveling":true,"bedType":"textured_plate")"
        R"(,"cfg":"5","cover":"","designId":333444,"deviceId":"22E8BJ610801473")"
        R"(,"extrudeCaliFlag":3,"extrudeCaliManualMode":1,"filamentSettingIds":[])"
        R"(,"flowCali":true,"layerInspect":true,"mode":"lan_file")"
        R"(,"modelId":"US49f1dba5797715")"
        R"(,"nozzleInfos":[{"diameter":0.6,"flow_type":1,"id":0,"type":"hardened_steel"}])"
        R"(,"nozzleMapping":[7,9],"nozzleOffsetCali":4)"
        R"(,"oriModelId":"OBNORIMODELAAA","oriProfileId":111222,"plateIndex":1)"
        R"(,"profileId":939259728,"sequence_id":"20001","timelapse":true)"
        R"(,"title":"obn-probe-C1","useAms":true,"vibrationCali":true})";

    const std::string body = obn::cloud_print::test_build_task_body(
        p, "959541104", "US49f1dba5797715", "939259728", /*use_lan_channel=*/true);
    CHECK(body == expected);
}

// The other end of the range, and the one that actually matters in production:
// a plain no-AMS cloud print with nothing but the defaults. Pinned against the
// stock 02.08.02.54 body for probe P0.
static void test_task_body_matches_stock_capture_minimal()
{
    BBL::PrintParams p = default_params();
    p.dev_id       = "22E8BJ610801473";
    p.project_name = "obn-probe-P0";
    p.plate_index  = 1;
    p.task_bed_type = "auto";
    p.ams_mapping.clear();

    const std::string expected =
        R"({"amsDetailMapping":[],"autoBedLeveling":0,"bedLeveling":false)"
        R"(,"bedType":"auto","cfg":"0","cover":"","deviceId":"22E8BJ610801473")"
        R"(,"extrudeCaliFlag":0,"filamentSettingIds":[],"flowCali":false)"
        R"(,"layerInspect":false,"mode":"cloud_file","modelId":"USdaf6eef3b8f575")"
        R"(,"nozzleInfos":[],"nozzleOffsetCali":0,"oriModelId":"","oriProfileId":0)"
        R"(,"plateIndex":1,"profileId":938888546,"sequence_id":"20001")"
        R"(,"timelapse":false,"title":"obn-probe-P0","useAms":false)"
        R"(,"vibrationCali":false})";

    const std::string body = obn::cloud_print::test_build_task_body(
        p, "", "USdaf6eef3b8f575", "938888546", /*use_lan_channel=*/false);
    CHECK(body == expected);
}
#endif

static void test_task_body_is_valid_json()
{
    BBL::PrintParams p = default_params();
    p.ams_mapping  = "[0,-1]";
    p.ams_mapping2 = R"([{"ams_id":0,"slot_id":0},{"ams_id":255,"slot_id":255}])";
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "proj", "model", "77", true);
    auto v = obn::json::parse(body);
    CHECK(v);
    CHECK(v->find("mode").kind()        == obn::json::Value::Kind::String);
    CHECK(v->find("amsMapping").kind()  == obn::json::Value::Kind::Array);
    CHECK(v->find("amsMapping2").kind() == obn::json::Value::Kind::Array);
    CHECK(v->find("deviceId").kind()    == obn::json::Value::Kind::String);
    CHECK(v->find("plateIndex").kind()  == obn::json::Value::Kind::Number);
}

// ---------------------------------------------------------------------------
// project_file payload builder: always emits cleartext url; url_enc is added
// later by signing::maybe_sign on the cloud MQTT publish path.
// ---------------------------------------------------------------------------

static void test_lan_project_file_is_plaintext()
{
    // LAN-first print trigger: the printer fetches from its own storage over a
    // local URL, so the payload must carry a cleartext `url` and NO `url_enc`
    // (mirrors run_local_print_job).
    BBL::PrintParams p = default_params();
    obn::print_job::ProjectFileOpts opts;
    opts.file_path  = "TestProject.gcode.3mf";
    opts.url        = "ftp:///TestProject.gcode.3mf";
    opts.md5        = "abc123";
    opts.project_id = "proj1";
    opts.profile_id = "42";
    opts.task_id    = "task9";

    const std::string json = obn::print_job::build_project_file_json(p, opts);
    auto v = obn::json::parse(json);
    CHECK(v);
    CHECK(json.find("\"url_enc\"") == std::string::npos);
    CHECK(field(json, "print.url") == "ftp:///TestProject.gcode.3mf");
    CHECK(field(json, "print.command") == "project_file");
}

static void test_cloud_project_file_builder_also_plaintext()
{
    // Cloud channel also builds cleartext `url`; encryption to `url_enc`
    // happens in maybe_sign (covered by signing_test), not in the builder.
    BBL::PrintParams p = default_params();
    obn::print_job::ProjectFileOpts opts;
    opts.file_path  = "slot.3mf";
    opts.url        = "https://s3.example/obj?sig=1";
    opts.md5        = "abc123";
    opts.project_id = "proj1";
    opts.profile_id = "42";
    opts.task_id    = "task9";

    const std::string json = obn::print_job::build_project_file_json(p, opts);
    auto v = obn::json::parse(json);
    CHECK(v);
    CHECK(json.find("\"url_enc\"") == std::string::npos);
    CHECK(field(json, "print.url") == "https://s3.example/obj?sig=1");
    CHECK(field(json, "print.command") == "project_file");
}

static void test_project_file_cfg_bitmask()
{
    // Same bitmask as the /my/task body: stock 02.08.02.54 published
    // cfg="1" in project_file for task_ext_change_assist alone.
    BBL::PrintParams p = default_params();
    obn::print_job::ProjectFileOpts opts;
    opts.file_path = "slot.3mf";
    opts.url       = "ftp:///slot.3mf";

    p.task_ext_change_assist = false;
    CHECK(field(obn::print_job::build_project_file_json(p, opts),
                "print.cfg") == "0");

    p.task_ext_change_assist = true;
    CHECK(field(obn::print_job::build_project_file_json(p, opts),
                "print.cfg") == "1");

    #if ABI_VERSION >= 0x020503
        p.task_timelapse_use_internal = true;
        CHECK(field(obn::print_job::build_project_file_json(p, opts),
                    "print.cfg") == "5");
    #endif
}

static void test_project_file_local_print_cfg_base()
{
    // Stock 02.09.02.50 local_print: base 10 over the :6000/emmc tunnel,
    // base 20 over FTPS; ext_change_assist (+1) and
    // task_timelapse_use_internal (+4) add on top, so base 20 with internal
    // timelapse becomes 24 (as observed on FTPS local_print).
    BBL::PrintParams p = default_params();
    obn::print_job::ProjectFileOpts opts;
    opts.file_path = "slot.3mf";
    opts.url       = "ftp://slot.3mf";

    opts.cfg_base = 10;
    CHECK(field(obn::print_job::build_project_file_json(p, opts),
                "print.cfg") == "10");
    p.task_ext_change_assist = true;
    CHECK(field(obn::print_job::build_project_file_json(p, opts),
                "print.cfg") == "11");
    p.task_ext_change_assist = false;
#if ABI_VERSION >= 0x020503
    p.task_timelapse_use_internal = true;
    CHECK(field(obn::print_job::build_project_file_json(p, opts),
                "print.cfg") == "14");
#endif

    opts.cfg_base = 20;
#if ABI_VERSION >= 0x020503
    CHECK(field(obn::print_job::build_project_file_json(p, opts),
                "print.cfg") == "24");
    p.task_ext_change_assist = true;
    CHECK(field(obn::print_job::build_project_file_json(p, opts),
                "print.cfg") == "25");
#endif
}

static int seq_id_as_int(const std::string& json)
{
    const std::string s = field(json, "print.sequence_id");
    if (s.empty()) return -1;
    return std::stoi(s);
}

static void test_project_file_sequence_id_in_studio_range()
{
    BBL::PrintParams p = default_params();
    obn::print_job::ProjectFileOpts opts;
    opts.file_path = "slot.3mf";
    opts.url       = "ftp:///slot.3mf";
    const std::string a = obn::print_job::build_project_file_json(p, opts);
    const std::string b = obn::print_job::build_project_file_json(p, opts);
    const int sa = seq_id_as_int(a);
    const int sb = seq_id_as_int(b);
    CHECK(sa >= 20000 && sa < 30000);
    CHECK(sb >= 20000 && sb < 30000);
    CHECK(sa != sb);
}

static void test_project_file_ams_mapping_empty_is_array_even_with_use_ams()
{
    // Stock 02.08.02.54 / 02.05.03.63 both emit [] when the string is
    // empty, including with task_use_ams=true. The old [0] fallback was
    // a guess.
    BBL::PrintParams p = default_params();
    p.ams_mapping.clear();
    p.task_use_ams = true;
    obn::print_job::ProjectFileOpts opts;
    opts.file_path = "slot.3mf";
    opts.md5       = "from_sd_card";
    const std::string json = obn::print_job::build_project_file_json(p, opts);
    CHECK(json.find("\"ams_mapping\":[]") != std::string::npos);
    CHECK(json.find("\"use_ams\":true") != std::string::npos);
}

static void test_project_file_omits_url_when_empty_and_md5_is_literal()
{
    BBL::PrintParams p = default_params();
    p.project_name = "obn-probe-L2";
    p.ams_mapping.clear();
    obn::print_job::ProjectFileOpts opts;
    opts.file_path = "obn-probe-L2.gcode.3mf";
    opts.url       = "";
    opts.md5       = "from_sd_card";
    const std::string json = obn::print_job::build_project_file_json(p, opts);
    CHECK(json.find("\"url\"") == std::string::npos);
    CHECK(json.find("\"url_enc\"") == std::string::npos);
    CHECK(field(json, "print.md5") == "from_sd_card");
    CHECK(field(json, "print.file") == "obn-probe-L2.gcode.3mf");
}

#if ABI_VERSION >= 0x020400
// Field-level pin against the stock 02.08.02.54 L1 sdcard_print capture
// (max sentinel). sequence_id is excluded: we seed it randomly in the
// same 20000–29999 window rather than hardcoding 20001. `url` deviates on
// purpose: that capture came from a Developer Mode P2S and carried none,
// but secured firmware needs it (as url_enc) to locate the file.
static void test_project_file_matches_stock_l1()
{
    BBL::PrintParams p = default_params();
    p.project_name                = "obn-probe-L1";
    p.plate_index                 = 2;
    p.ams_mapping                 = "[3,-1]";
    p.ams_mapping2                = R"([{"ams_id":2,"slot_id":3},{"ams_id":255,"slot_id":0}])";
    p.task_bed_type               = "textured_plate";
    p.task_bed_leveling           = true;
    p.task_flow_cali              = true;
    p.task_vibration_cali         = true;
    p.task_layer_inspect          = true;
    p.task_record_timelapse       = true;
    p.task_use_ams                = true;
    p.task_ext_change_assist      = true;
    p.auto_bed_leveling           = 2;
    p.auto_flow_cali              = 3;
    p.auto_offset_cali            = 4;
    p.extruder_cali_manual_mode   = 1;
#if ABI_VERSION >= 0x020503
    p.task_timelapse_use_internal = true;
#endif
#if ABI_VERSION >= 0x020801
    p.slicer_uid                  = "OBNUIDAAAA1111";
#endif

    obn::print_job::ProjectFileOpts opts;
    opts.file_path = "obn-probe-L1.gcode.3mf";
    opts.url       = obn::print_job::build_file_url("media/usb0/cache/obn-probe-L1.gcode.3mf");
    opts.md5       = "from_sd_card";

    const std::string json = obn::print_job::build_project_file_json(p, opts);
    CHECK(field(json, "print.command") == "project_file");
    CHECK(field(json, "print.file") == "obn-probe-L1.gcode.3mf");
    CHECK(field(json, "print.md5") == "from_sd_card");
    CHECK(field(json, "print.param") == "Metadata/plate_2.gcode");
    CHECK(field(json, "print.bed_type") == "textured_plate");
#if ABI_VERSION >= 0x020503
    CHECK(field(json, "print.cfg") == "5");
#else
    CHECK(field(json, "print.cfg") == "1");
#endif
    CHECK(json.find("\"ams_mapping\":[3,-1]") != std::string::npos);
    CHECK(json.find("\"ams_mapping2\":[{\"ams_id\":2,\"slot_id\":3},{\"ams_id\":255,\"slot_id\":0}]")
          != std::string::npos);
    CHECK(json.find("\"bed_leveling\":true") != std::string::npos);
    CHECK(json.find("\"flow_cali\":true") != std::string::npos);
    CHECK(json.find("\"vibration_cali\":true") != std::string::npos);
    CHECK(json.find("\"layer_inspect\":true") != std::string::npos);
    CHECK(json.find("\"timelapse\":true") != std::string::npos);
    CHECK(json.find("\"use_ams\":true") != std::string::npos);
    CHECK(json.find("\"auto_bed_leveling\":2") != std::string::npos);
    CHECK(json.find("\"extrude_cali_flag\":3") != std::string::npos);
    CHECK(json.find("\"nozzle_offset_cali\":4") != std::string::npos);
    CHECK(json.find("\"extrude_cali_manual_mode\":1") != std::string::npos);
    CHECK(field(json, "print.url") == "file:///media/usb0/cache/obn-probe-L1.gcode.3mf");
    CHECK(json.find("\"url_enc\"") == std::string::npos);
#if ABI_VERSION >= 0x020801
    CHECK(field(json, "print.slicer_uid") == "OBNUIDAAAA1111");
#endif
    const int seq = seq_id_as_int(json);
    CHECK(seq >= 20000 && seq < 30000);
}
#endif

// ---------------------------------------------------------------------------
// slicer_uid / queue_plate_id / svc_context routing
//
// These three PrintParams fields each go to exactly one destination, pinned
// here against a stock 02.08.02.54 sentinel capture (research/08.08-print-abi.md
// §8.8.1): slicer_uid to the LAN project_file only, queue_plate_id and
// svc_context to POST /my/task only.
// ---------------------------------------------------------------------------

#if ABI_VERSION >= 0x020801
static void test_slicer_uid_in_project_file()
{
    BBL::PrintParams p = default_params();
    p.slicer_uid = "OBNUIDAAAA1111";
    obn::print_job::ProjectFileOpts opts;
    opts.file_path = "slot.3mf";
    opts.url       = "ftp:///slot.3mf";

    const std::string json = obn::print_job::build_project_file_json(p, opts);
    CHECK(field(json, "print.slicer_uid") == "OBNUIDAAAA1111");

    // Empty drops the key entirely rather than sending "".
    p.slicer_uid.clear();
    const std::string bare = obn::print_job::build_project_file_json(p, opts);
    CHECK(bare.find("\"slicer_uid\"") == std::string::npos);
}

static void test_slicer_uid_absent_from_task_body()
{
    BBL::PrintParams p = default_params();
    p.slicer_uid = "OBNUIDAAAA1111";
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(body.find("OBNUIDAAAA1111") == std::string::npos);
    CHECK(body.find("slicerUid") == std::string::npos);
}
#endif

#if ABI_VERSION >= 0x020701
static void test_svc_context_in_task_body()
{
    BBL::PrintParams p = default_params();
    p.svc_context = "OBNSVCCCC3333";
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(field(body, "svcContext") == "OBNSVCCCC3333");

    p.svc_context.clear();
    const std::string bare = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(bare.find("\"svcContext\"") == std::string::npos);
}

static void test_svc_context_absent_from_project_file()
{
    BBL::PrintParams p = default_params();
    p.svc_context = "OBNSVCCCC3333";
    obn::print_job::ProjectFileOpts opts;
    opts.file_path = "slot.3mf";
    opts.url       = "ftp:///slot.3mf";
    const std::string json = obn::print_job::build_project_file_json(p, opts);
    CHECK(json.find("OBNSVCCCC3333") == std::string::npos);
}
#endif

#if ABI_VERSION >= 0x020802
static void test_queue_plate_id_is_numeric_in_task_body()
{
    BBL::PrintParams p = default_params();
    // Exceeds 32 bits on purpose: stock emitted this verbatim as a number.
    p.queue_plate_id = "9988776655";
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(body.find("\"plateId\":9988776655") != std::string::npos);
}

static void test_queue_plate_id_dropped_when_unusable()
{
    BBL::PrintParams p = default_params();
    for (const char* bad : {"", "OBNQPIDBBBB2222", "0", "12abc"}) {
        p.queue_plate_id = bad;
        const std::string body = obn::cloud_print::test_build_task_body(
            p, "proj1", "model1", "42", false);
        CHECK(body.find("\"plateId\"") == std::string::npos);
    }
}

static void test_queue_plate_id_absent_from_project_file()
{
    BBL::PrintParams p = default_params();
    p.queue_plate_id = "9988776655";
    obn::print_job::ProjectFileOpts opts;
    opts.file_path = "slot.3mf";
    opts.url       = "ftp:///slot.3mf";
    const std::string json = obn::print_job::build_project_file_json(p, opts);
    CHECK(json.find("9988776655") == std::string::npos);
}
#endif

static void test_format_upload_info_matches_stock()
{
    // Values from a stock hybrid MITM (2026-07-19): main 1195684, config 241613.
    CHECK(obn::print_job::format_upload_info(0, 1195684) == "0.0K/1.1M");
    CHECK(obn::print_job::format_upload_info(1195684, 1195684) == "1.1M/1.1M");
    CHECK(obn::print_job::format_upload_info(0, 241613) == "0.0K/0.2M");
    CHECK(obn::print_job::format_upload_info(241613, 241613) == "0.2M/0.2M");
    CHECK(obn::print_job::format_upload_info(104857, 1195684) == "0.1M/1.1M");
}

static void test_md5_file_hex_upper_matches_stock_style()
{
    // Stock PATCH md5 is uppercase hex of the print-ready file.
    const auto path = std::filesystem::temp_directory_path() / "obn-md5-test.bin";
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out << "hello";
    }
    CHECK(obn::cloud_print::test_md5_file_hex_upper(path.string())
          == "5D41402ABC4B2A76B9719D911017C592");
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
    }
    CHECK(obn::cloud_print::test_md5_file_hex_upper(path.string())
          == "D41D8CD98F00B204E9800998ECF8427E");
    std::filesystem::remove(path);
    CHECK(obn::cloud_print::test_md5_file_hex_upper(path.string()).empty());
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// X-BBL-Executable-info (research/06.06-cloud-rest.md)
// ---------------------------------------------------------------------------

static void test_executable_info_passes_cloud_check()
{
    // Linux reports the stock host-executable shape (app_path + reason +
    // verify_result -232); other platforms keep the minimal accepted form.
    auto v = obn::json::parse(obn::cloud::executable_info());
    CHECK(v);
    if (!v) return;
    CHECK(v->find("verify_result").is_string());
#if defined(__linux__)
    CHECK(v->find("verify_result").as_string() == "-232");
    CHECK(v->find("reason").is_string());
    CHECK(v->find("app_path").is_string());
#else
    CHECK(v->find("verify_result").as_string() == "0");
#endif
    // No serial_number: the only serial the cloud would accept is the stock
    // one, and we deliberately hardcode nothing vendor-specific.
    CHECK(!v->find("serial_number").is_string());
}


class ScriptedHttp {
public:
    struct Resp { int status = 200; std::string body; };
    struct Rec  { std::string method, path, body; };

    ScriptedHttp()
    {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return;
        int one = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
            ::close(fd_); fd_ = -1; return;
        }
        socklen_t len = sizeof a;
        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &len) != 0 ||
            ::listen(fd_, 16) != 0) {
            ::close(fd_); fd_ = -1; return;
        }
        port_ = ntohs(a.sin_port);
        timeval tv{0, 100000};
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        th_ = std::thread([this] { loop(); });
    }

    ~ScriptedHttp()
    {
        stop_.store(true);
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
        if (th_.joinable()) th_.join();
        if (fd_ >= 0) ::close(fd_);
    }

    bool ok() const { return fd_ >= 0 && port_ > 0; }
    int  port() const { return port_; }

    void script(const std::string& method, const std::string& prefix,
                int status, std::string body)
    {
        std::lock_guard<std::mutex> lk(mu_);
        Entry e{method, prefix, {}};
        e.resps.push_back(Resp{status, std::move(body)});
        entries_.push_back(std::move(e));
    }

    void script_seq(const std::string& method, const std::string& prefix,
                    std::vector<Resp> resps)
    {
        std::lock_guard<std::mutex> lk(mu_);
        Entry e{method, prefix, {}};
        for (auto& r : resps) e.resps.push_back(std::move(r));
        entries_.push_back(std::move(e));
    }

    int count(const std::string& method, const std::string& prefix)
    {
        std::lock_guard<std::mutex> lk(mu_);
        int n = 0;
        for (const auto& r : recs_)
            if (r.method == method && r.path.rfind(prefix, 0) == 0) ++n;
        return n;
    }

private:
    struct Entry { std::string method, prefix; std::deque<Resp> resps; };

    static void send_all(int fd, const std::string& s)
    {
        std::size_t off = 0;
        while (off < s.size()) {
            const ssize_t n = ::send(fd, s.data() + off, s.size() - off, 0);
            if (n <= 0) return;
            off += static_cast<std::size_t>(n);
        }
    }

    void loop()
    {
        while (!stop_.load()) {
            const int c = ::accept(fd_, nullptr, nullptr);
            if (c < 0) continue;
            handle(c);
            ::close(c);
        }
    }

    void handle(int c)
    {
        std::string buf;
        while (buf.find("\r\n\r\n") == std::string::npos) {
            char tmp[4096];
            const ssize_t n = ::recv(c, tmp, sizeof tmp, 0);
            if (n <= 0) break;
            buf.append(tmp, static_cast<std::size_t>(n));
        }
        auto hdr_end = buf.find("\r\n\r\n");
        if (hdr_end == std::string::npos) return;
        std::string head = buf.substr(0, hdr_end);
        std::string body = buf.substr(hdr_end + 4);
        Rec rec;
        auto nl = head.find("\r\n");
        std::string reqline = head.substr(0, nl);
        auto sp1 = reqline.find(' ');
        auto sp2 = reqline.find(' ', sp1 + 1);
        if (sp1 == std::string::npos || sp2 == std::string::npos) return;
        rec.method = reqline.substr(0, sp1);
        rec.path   = reqline.substr(sp1 + 1, sp2 - sp1 - 1);
        std::size_t content_length = 0;
        std::size_t pos = (nl == std::string::npos) ? head.size() : nl + 2;
        while (pos < head.size()) {
            auto e = head.find("\r\n", pos);
            if (e == std::string::npos) e = head.size();
            const std::string line = head.substr(pos, e - pos);
            const auto colon = line.find(':');
            if (colon != std::string::npos) {
                std::string k = line.substr(0, colon);
                std::string v = line.substr(colon + 1);
                while (!v.empty() && (v.front() == ' ' || v.front() == '\t'))
                    v.erase(v.begin());
                if (k.size() == 14 && ::strncasecmp(k.c_str(), "content-length", 14) == 0) {
                    try { content_length = std::stoul(v); } catch (...) {}
                }
            }
            pos = e + 2;
        }
        while (body.size() < content_length) {
            char tmp[4096];
            const ssize_t n = ::recv(c, tmp, sizeof tmp, 0);
            if (n <= 0) break;
            body.append(tmp, static_cast<std::size_t>(n));
        }
        rec.body = body.substr(0, content_length);

        Resp resp{200, R"({"message":"success"})"};
        {
            std::lock_guard<std::mutex> lk(mu_);
            recs_.push_back(rec);
            for (auto it = entries_.begin(); it != entries_.end(); ++it) {
                if (it->method == rec.method &&
                    rec.path.rfind(it->prefix, 0) == 0 && !it->resps.empty()) {
                    resp = it->resps.front();
                    it->resps.pop_front();
                    if (it->resps.empty()) entries_.erase(it);
                    break;
                }
            }
        }
        const std::string out =
            "HTTP/1.1 " + std::to_string(resp.status) + " X\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: " + std::to_string(resp.body.size()) + "\r\n"
            "Connection: close\r\n\r\n" + resp.body;
        send_all(c, out);
    }

    int fd_ = -1;
    int port_ = 0;
    std::thread th_;
    std::atomic<bool> stop_{false};
    mutable std::mutex mu_;
    std::vector<Entry> entries_;
    std::vector<Rec> recs_;
};

struct PipelineHarness {
    std::filesystem::path dir;
    ScriptedHttp http;
    bool logged_in = true;
    bool block_cloud = false;

    explicit PipelineHarness(const char* tag)
    {
        const auto stamp = static_cast<unsigned long long>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        dir = std::filesystem::temp_directory_path() /
              (std::string("obn-cloud-print-") + tag + "-" + std::to_string(stamp));
        std::filesystem::create_directories(dir);
        if (!http.ok()) return;
        std::ofstream cf(dir / "obn.conf");
        cf << "log_level = debug\n"
           << "log_stderr = 0\n"
           << "log_to_file = 0\n"
           << "block_cloud = " << (block_cloud ? 1 : 0) << "\n"
           << "cloud_global_api_host = http://127.0.0.1:" << http.port() << "\n"
           << "cloud_global_web_host = http://127.0.0.1:" << http.port() << "\n"
           << "cloud_global_mqtt_host = 127.0.0.1\n"
           << "cloud_mqtt_port = 1\n"
           << "stock_parity = 1\n"
           << "lan_tls_skip_verify = 1\n";
        cf.close();
    }

    ~PipelineHarness()
    {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    void write_file(const char* name, const std::string& bytes) const
    {
        std::ofstream out(dir / name, std::ios::binary);
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }

    std::unique_ptr<obn::Agent> make_agent()
    {
        auto a = std::make_unique<obn::Agent>(dir.string());
        a->set_config_dir(dir.string());
        obn::log::apply_config(obn::config::current());
        if (logged_in) {
            a->apply_login_info(
                R"({"data":{"token":"testtoken","refresh_token":"testrt",)"
                R"("expires_in":"31536000","refresh_expires_in":"31536000",)"
                R"("user":{"uid":"1234567890","name":"Test User"}}})");
        }
        return a;
    }

    void script_project(const std::string& project_id = "P1")
    {
        const std::string base = "http://127.0.0.1:" + std::to_string(http.port());
        script_project_with(base + "/s3/config?AWSAccessKeyId=AK&Expires=1&Signature=SIG", "TKT1");
        (void)project_id;
    }
    void script_project_with(const std::string& upload_url, const std::string& ticket)
    {
        http.script("POST", "/v1/iot-service/api/user/project", 200,
                    R"({"project_id":"P1","model_id":"M1","profile_id":"PR1",)"
                    R"("upload_url":")" + upload_url + R"(","upload_ticket":")" + ticket + R"("})");
    }
    void script_upload_and_notify(const std::string& main_url)
    {
        http.script("PUT", "/s3/config", 200, "");
        http.script("PUT", "/v1/iot-service/api/user/notification", 200, "");
        http.script("GET", "/v1/iot-service/api/user/notification", 200,
                    R"({"message":"success"})");
        http.script("GET", "/v1/iot-service/api/user/upload", 200,
                    R"({"urls":[{"url":")" + main_url + R"("}]})");
        http.script("PUT", "/s3/main", 200, "");
        http.script("PATCH", "/v1/iot-service/api/user/project/", 200, "");
    }

    BBL::PrintParams params()
    {
        write_file("print.gcode.3mf", std::string(200, 'P'));
        write_file("config.gcode.3mf", std::string(40, 'C'));
        BBL::PrintParams p{};
        p.dev_id          = "DEV1";
        p.project_name    = "TestProject";
        p.task_name       = "test_print";
        p.plate_index     = 1;
        p.ams_mapping     = "[0,-1]";
        p.filename        = (dir / "print.gcode.3mf").string();
        p.config_filename = (dir / "config.gcode.3mf").string();
        return p;
    }
};

static std::string auth_conf_dir(const char* tag, const std::string& api_host,
                                 const std::string& extra = "")
{
    const auto stamp = static_cast<unsigned long long>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    std::filesystem::path dir = std::filesystem::temp_directory_path() /
        (std::string("obn-cloud-auth-") + tag + "-" + std::to_string(stamp));
    std::filesystem::create_directories(dir);
    std::ofstream cf(dir / "obn.conf");
    cf << "log_level = error\nlog_stderr = 0\n"
       << "cloud_global_api_host = " << api_host << "\n"
       << "cloud_global_web_host = " << api_host << "\n"
       << "cloud_cn_api_host = " << api_host << "\n"
       << "cloud_cn_web_host = " << api_host << "\n"
       << extra;
    cf.close();
    obn::config::load_or_create(dir.string());
    return dir.string();
}

static void test_cloud_auth_headers_and_client_id()
{
    CHECK(std::string(obn::cloud::os_type()) == "linux");
    {
        auto bh = obn::cloud::bbl_headers("tok", "uid1");
        CHECK(bh["Authorization"] == "Bearer tok");
        CHECK(bh["Content-Type"] == "application/json");
        CHECK(bh["accept"] == "application/json");
        CHECK(bh["X-BBL-Client-Name"] == "OpenBambooNetworking");
        CHECK(bh["X-BBL-Client-Type"] == "slicer");
        CHECK(bh["X-BBL-OS-Type"] == "linux");
        CHECK(bh["X-BBL-Agent-OS-Type"] == "linux");
        CHECK(bh["user-id"] == "uid1");
        CHECK(bh["X-BBL-Client-ID"].rfind("slicer:uid1:", 0) == 0);
        CHECK(!bh["X-BBL-Executable-info"].empty());
        CHECK(!bh["X-BBL-OS-Version"].empty());
        auto bh2 = obn::cloud::bbl_headers("tok", "");
        CHECK(bh2.find("user-id") == bh2.end());
        CHECK(bh2.find("X-BBL-Client-ID") == bh2.end());
    }
    CHECK(obn::cloud::http_client_id("").empty());
    CHECK(obn::cloud::http_client_id("u").rfind("slicer:u:", 0) == 0);

    {
        const std::string d2 = auth_conf_dir("headers_override", "http://127.0.0.1:1",
                                             "os_override = macos\nclient_name = BambuStudio\n");
        auto bh = obn::cloud::bbl_headers("tok", "u2");
        CHECK(bh["X-BBL-OS-Type"] == "macos");
        CHECK(bh["X-BBL-Agent-OS-Type"] == "macos");
        CHECK(bh["X-BBL-Client-Name"] == "BambuStudio");
        std::error_code ec;
        std::filesystem::remove_all(d2, ec);
    }
    {
        PipelineHarness h("headers_scaffold");
        CHECK(h.http.ok());
    }
}

// block_cloud promises no background cloud REST connections. refresh_app_cert_status
// and apply_login_info (which calls it) must skip the app-cert status GET.
static void test_app_cert_status_blocked_cloud()
{
    PipelineHarness h("cert_status_blocked");
    CHECK(h.http.ok());
    if (!h.http.ok()) return;
    {
        std::ofstream cf(h.dir / "obn.conf");
        cf << "log_level = debug\nlog_stderr = 0\nlog_to_file = 0\n"
           << "block_cloud = 1\n"
           << "cloud_global_api_host = http://127.0.0.1:" << h.http.port() << "\n"
           << "cloud_global_web_host = http://127.0.0.1:" << h.http.port() << "\n"
           << "cloud_global_mqtt_host = 127.0.0.1\n"
           << "cloud_mqtt_port = 1\n"
           << "stock_parity = 1\n"
           << "lan_tls_skip_verify = 1\n";
        cf.close();
    }
    auto a = h.make_agent(); // apply_login_info -> refresh_app_cert_status
    CHECK(obn::config::current().block_cloud);
    CHECK(!a->refresh_app_cert_status());
    // The update_cert ABI entry point also stays off the network.
    CHECK(bambu_network_update_cert(a.get()) == BAMBU_NETWORK_SUCCESS);
    CHECK(!a->refresh_app_cert_status());
    CHECK(h.http.count("GET", "/v1/iot-service/api/user/applications/") == 0);
    CHECK(h.http.count("GET", "/") == 0);
}

static void test_app_cert_status_fetch_paths()
{
    PipelineHarness h("cert_status_fetch");
    CHECK(h.http.ok());
    if (!h.http.ok()) return;
    obn::config::load_or_create(h.dir.string());
    auto& http = h.http;
    const std::map<std::string, std::string> hdrs;

    CHECK(obn::cloud::fetch_app_cert_status("", "", hdrs).error == "empty application id");
    http.script("GET", "/v1/iot-service/api/user/applications/APP1/status", 200,
                R"({"cert":"CERT","crl":["CRL1","","CRL2"]})");
    {
        auto r = obn::cloud::fetch_app_cert_status("", "APP1", hdrs);
        CHECK(r.ok && r.cert_pem == "CERT" && r.crl_pem == "CRL1\nCRL2");
    }
    http.script("GET", "/v1/iot-service/api/user/applications/APP2/status", 200,
                R"({"cert":"CERT2","crl":"CRLSTR"})");
    {
        auto r = obn::cloud::fetch_app_cert_status("", "APP2", hdrs);
        CHECK(r.ok && r.cert_pem == "CERT2" && r.crl_pem == "CRLSTR");
    }
    http.script("GET", "/v1/iot-service/api/user/applications/APP3/status", 404, "missing");
    CHECK(obn::cloud::fetch_app_cert_status("", "APP3", hdrs).error == "http 404");
    http.script("GET", "/v1/iot-service/api/user/applications/APP4/status", 200, "not json");
    CHECK(!obn::cloud::fetch_app_cert_status("", "APP4", hdrs).error.empty());
    http.script("GET", "/v1/iot-service/api/user/applications/APP5/status", 200,
                R"({"cert":"CERT"})");
    CHECK(obn::cloud::fetch_app_cert_status("", "APP5", hdrs).error ==
          "response missing cert or crl");
    http.script("GET", "/v1/iot-service/api/user/applications/APP6/status", 200,
                R"({"crl":"C"})");
    CHECK(obn::cloud::fetch_app_cert_status("", "APP6", hdrs).error ==
          "response missing cert or crl");
}

static void test_cloud_profile_identifier()
{
    PipelineHarness h("profile_id");
    CHECK(h.http.ok());
    if (!h.http.ok()) return;
    obn::config::load_or_create(h.dir.string());
    auto& http = h.http;

    http.script("GET", "/v1/user-service/my/profile", 200,
                R"({"name":"N1","nickName":"NickCamel","avatar":"A1",)"
                R"("account":"acc1","uid":42,"setting":{"isFirmwareBetaOpen":true},)"
                R"("identifier":"77"})");
    {
        auto p = obn::cloud::get_profile("", "tok");
        CHECK(p.ok && p.user_id == "42" && p.user_name == "N1");
        CHECK(p.nick_name == "NickCamel" && p.avatar == "A1" && p.account == "acc1");
        CHECK(p.firmware_beta_open);
        CHECK(p.has_identifier && p.identifier == 77);
    }
    http.script("GET", "/v1/user-service/my/profile", 200,
                R"({"uidStr":"U2","name":"N2","nickname":"nick2","identifier":88})");
    {
        auto p = obn::cloud::get_profile("", "tok");
        CHECK(p.ok && p.user_id == "U2" && p.nick_name == "nick2");
        CHECK(p.has_identifier && p.identifier == 88);
    }
    http.script("GET", "/v1/user-service/my/profile", 200,
                R"({"uidStr":"U3","name":"N3","nickname":"nick3","identifier":"bad"})");
    {
        auto p = obn::cloud::get_profile("", "tok");
        CHECK(p.ok && p.user_id == "U3" && !p.has_identifier);
    }
    http.script("GET", "/v1/user-service/my/profile", 200, "not json");
    CHECK(obn::cloud::get_profile("", "tok").error_message.rfind("bad JSON", 0) == 0);
    http.script("GET", "/v1/user-service/my/profile", 404, "missing");
    CHECK(obn::cloud::get_profile("", "tok").error_message == "http 404");
}

static void test_task_body_trims_and_fallbacks()
{
    BBL::PrintParams p = default_params();
    p.ams_mapping      = "  [3,-1]  ";
    p.ams_mapping_info = "  not-json  ";
    p.nozzles_info     = "bogus";
    const std::string body = obn::cloud_print::test_build_task_body(
        p, "proj1", "model1", "42", false);
    CHECK(body.find("\"amsMapping\":[3,-1]") != std::string::npos);
    CHECK(body.find("\"amsDetailMapping\":[]") != std::string::npos);
    CHECK(body.find("\"nozzleInfos\":[]") != std::string::npos);
}

static void test_print_job_pure_helpers()
{
    using namespace obn::print_job;
    CHECK(to_print_basename("") == "print.gcode.3mf");
    CHECK(to_print_basename("/a/b/plate_0.3mf") == "plate_1.gcode.3mf");
    CHECK(to_print_basename("C:\\x\\plate_0.GCODE.3MF") == "plate_1.GCODE.3MF");
    CHECK(to_print_basename("benchy.3mf") == "benchy.gcode.3mf");
    CHECK(to_print_basename("benchy.GCODE.3MF") == "benchy.GCODE.3MF");
    CHECK(to_print_basename("noext") == "noext.gcode.3mf");

    // JSON escaping for quotes, backslashes and every control char.
    BBL::PrintParams p = default_params();
    p.project_name = std::string("Q\"B\\\x08\x0c\r\n\t\x01");
    p.nozzle_mapping = "[1,2]";
    p.ams_mapping = " 1, 2 , 3 ";
    p.ams_mapping2 = "[{\"amsId\":1}]";
    p.task_bed_type = "";
#if ABI_VERSION >= 0x020801
    p.slicer_uid = "uid";
#endif
    p.task_use_ams = true;
#if ABI_VERSION >= 0x020400
    p.extruder_cali_manual_mode = -1;
#endif
    p.auto_bed_leveling = 1;
    p.auto_offset_cali = 0;
    p.auto_flow_cali = 1;
    p.task_ext_change_assist = true;
    ProjectFileOpts o;
    o.file_path = "/plate.gcode";
    o.url = "ftp://x";
    o.md5 = "ABC";
    o.cfg_base = 20;
    const std::string json = build_project_file_json(p, o);
    CHECK(json.find("Q\\\"B\\\\") != std::string::npos);
    CHECK(json.find("\\u0001") != std::string::npos);
    CHECK(json.find("\"nozzle_mapping\":[1,2]") != std::string::npos);
    CHECK(json.find("\"ams_mapping\":[1,2,3]") != std::string::npos);
#if ABI_VERSION >= 0x020801
    CHECK(json.find("\"slicer_uid\":\"uid\"") != std::string::npos);
#endif
    CHECK(json.find("extrude_cali_manual_mode") == std::string::npos);
    CHECK(json.find("\"cfg\":\"21\"") != std::string::npos);

    // Countdown ticks and immediate cancellation.
    std::vector<std::string> ticks;
    emit_finished_countdown(
        [&](int stage, int code, std::string info) {
            CHECK(stage == BBL::PrintingStageFinished);
            CHECK(code == 0);
            ticks.push_back(info);
        },
        [] { return false; });
    CHECK(ticks.size() == 3u);
    if (ticks.size() == 3u) {
        CHECK(ticks[0] == "3" && ticks[1] == "2" && ticks[2] == "1");
    }
    ticks.clear();
    int calls = 0;
    emit_finished_countdown(
        [&](int, int, std::string info) { ticks.push_back(info); },
        [&] { return ++calls > 1; });
    CHECK(ticks.size() == 1u && ticks[0] == "3");
}

struct UpdateLog {
    std::vector<std::pair<int, int>> stages;
    void fn(int stage, int code, std::string) { stages.emplace_back(stage, code); }
};

static int run_pipeline(PipelineHarness& h, BBL::PrintParams p,
                        bool lan = false, BBL::OnUpdateStatusFn upd = nullptr,
                        BBL::WasCancelledFn cancel = nullptr)
{
    auto a = h.make_agent();
    return a->run_cloud_print_job(p, upd, cancel, lan);
}

static void test_cloud_pipeline_success()
{
    PipelineHarness h("success");
    CHECK(h.http.ok());
    if (!h.http.ok()) return;
    const std::string base = "http://127.0.0.1:" + std::to_string(h.http.port());
    h.script_project();
    h.script_upload_and_notify(base + "/s3/main?AWSAccessKeyId=AK&Expires=2&Signature=SIG2");
    h.http.script("POST", "/v1/user-service/my/task", 200, R"({"id":"TASK-1"})");

    BBL::PrintParams p = h.params();
    const int rc = run_pipeline(h, p);
    CHECK(rc == 0);
    CHECK(h.http.count("POST", "/v1/iot-service/api/user/project") == 1);
    CHECK(h.http.count("PUT", "/s3/config") == 1);
    CHECK(h.http.count("PUT", "/v1/iot-service/api/user/notification") == 1);
    CHECK(h.http.count("GET", "/v1/iot-service/api/user/notification") == 1);
    CHECK(h.http.count("GET", "/v1/iot-service/api/user/upload") == 1);
    CHECK(h.http.count("PUT", "/s3/main") == 1);
    CHECK(h.http.count("PATCH", "/v1/iot-service/api/user/project/P1") == 1);
    CHECK(h.http.count("POST", "/v1/user-service/my/task") == 1);
}

static void test_cloud_pipeline_poll_running_then_success()
{
    PipelineHarness h("poll_running");
    CHECK(h.http.ok());
    if (!h.http.ok()) return;
    const std::string base = "http://127.0.0.1:" + std::to_string(h.http.port());
    h.script_project();
    h.http.script("PUT", "/s3/config", 200, "");
    h.http.script("PUT", "/v1/iot-service/api/user/notification", 200, "");
    h.http.script_seq("GET", "/v1/iot-service/api/user/notification",
                      {ScriptedHttp::Resp{200, R"({"message":"running"})"},
                       ScriptedHttp::Resp{200, R"({"message":"success"})"}});
    h.http.script("GET", "/v1/iot-service/api/user/upload", 200,
                  R"({"urls":[{"url":")" + base + "/s3/main" R"("}]})");
    h.http.script("PUT", "/s3/main", 200, "");
    h.http.script("PATCH", "/v1/iot-service/api/user/project/", 200, "");
    h.http.script("POST", "/v1/user-service/my/task", 200, R"({"id":12345})");
    BBL::PrintParams p = h.params();
    CHECK(run_pipeline(h, p) == 0);
    CHECK(h.http.count("GET", "/v1/iot-service/api/user/notification") == 2);
}

// Early exits before any cloud request.
static void test_cloud_pipeline_early_errors()
{
    UpdateLog u;
    {
        PipelineHarness h("empty_file");
        if (h.http.ok()) {
            BBL::PrintParams p = h.params();
            p.filename.clear();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) == BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
            CHECK(!u.stages.empty());
            CHECK(u.stages.back().second == BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("md5_fail");
        if (h.http.ok()) {
            BBL::PrintParams p = h.params();
            p.filename = (h.dir / "missing.3mf").string();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) == BAMBU_NETWORK_ERR_PRINT_WR_CHECK_MD5_FAILED);
            CHECK(u.stages.back().second == BAMBU_NETWORK_ERR_PRINT_WR_CHECK_MD5_FAILED);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("cancel");
        if (h.http.ok()) {
            BBL::PrintParams p = h.params();
            BBL::WasCancelledFn cancel = [] { return true; };
            CHECK(run_pipeline(h, p, false, nullptr, cancel) == BAMBU_NETWORK_ERR_CANCELED);
            CHECK(h.http.count("POST", "/v1/iot-service/api/user/project") == 0);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("lan_no_ip");
        if (h.http.ok()) {
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, true, fn) ==
                  BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
            CHECK(u.stages.back().second ==
                  BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("block_cloud");
        h.block_cloud = true;
        if (h.http.ok()) {
            // Rewrite conf with block_cloud enabled before the agent loads it.
            std::ofstream cf(h.dir / "obn.conf");
            cf << "log_level = debug\nlog_stderr = 0\nblock_cloud = 1\n"
               << "cloud_global_api_host = http://127.0.0.1:" << h.http.port() << "\n";
            cf.close();
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) == BAMBU_NETWORK_ERR_INVALID_HANDLE);
            CHECK(u.stages.back().second == BAMBU_NETWORK_ERR_INVALID_HANDLE);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("not_logged_in");
        h.logged_in = false;
        if (h.http.ok()) {
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) == BAMBU_NETWORK_ERR_INVALID_HANDLE);
            CHECK(u.stages.back().second == BAMBU_NETWORK_ERR_INVALID_HANDLE);
        }
    }
}

static void test_cloud_pipeline_project_errors()
{
    UpdateLog u;
    auto last_code = [&](int want) {
        CHECK(!u.stages.empty());
        if (!u.stages.empty()) CHECK(u.stages.back().second == want);
    };
    // HTTP 500 from create_project.
    {
        PipelineHarness h("proj_500");
        if (h.http.ok()) {
            h.http.script("POST", "/v1/iot-service/api/user/project", 500, "server error");
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_REQUEST_PROJECT_ID_FAILED);
            last_code(BAMBU_NETWORK_ERR_PRINT_WR_REQUEST_PROJECT_ID_FAILED);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("proj_bad_json");
        if (h.http.ok()) {
            h.http.script("POST", "/v1/iot-service/api/user/project", 200, "not json");
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_REQUEST_PROJECT_ID_FAILED);
            last_code(BAMBU_NETWORK_ERR_PRINT_WR_REQUEST_PROJECT_ID_FAILED);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("proj_missing");
        if (h.http.ok()) {
            h.http.script("POST", "/v1/iot-service/api/user/project", 200,
                          R"({"model_id":"M1"})");
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_REQUEST_PROJECT_ID_FAILED);
            last_code(BAMBU_NETWORK_ERR_PRINT_WR_REQUEST_PROJECT_ID_FAILED);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("config_unreadable");
        if (h.http.ok()) {
            const std::string base = "http://127.0.0.1:" + std::to_string(h.http.port());
            h.script_project();
            BBL::PrintParams p = h.params();
            p.config_filename = (h.dir / "missing-config.3mf").string();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) == BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
            last_code(BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
            CHECK(h.http.count("PUT", "/s3/config") == 0);
        }
    }
}

static void test_cloud_pipeline_upload_errors()
{
    UpdateLog u;
    auto last_code = [&](int want) {
        CHECK(!u.stages.empty());
        if (!u.stages.empty()) CHECK(u.stages.back().second == want);
    };
    const std::string base_host = "http://127.0.0.1:";
    {
        // Config S3 PUT fails.
        PipelineHarness h("cfg_put_500");
        if (h.http.ok()) {
            const std::string base = base_host + std::to_string(h.http.port());
            h.script_project();
            h.http.script("PUT", "/s3/config", 500, "denied");
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_UPLOAD_3MF_CONFIG_TO_OSS_FAILED);
            last_code(BAMBU_NETWORK_ERR_PRINT_WR_UPLOAD_3MF_CONFIG_TO_OSS_FAILED);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("notify_500");
        if (h.http.ok()) {
            h.script_project();
            h.http.script("PUT", "/s3/config", 200, "");
            h.http.script("PUT", "/v1/iot-service/api/user/notification", 500, "no");
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_PUT_NOTIFICATION_FAILED);
            last_code(BAMBU_NETWORK_ERR_PRINT_WR_PUT_NOTIFICATION_FAILED);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("poll_denied");
        if (h.http.ok()) {
            h.script_project();
            h.http.script("PUT", "/s3/config", 200, "");
            h.http.script("PUT", "/v1/iot-service/api/user/notification", 200, "");
            h.http.script("GET", "/v1/iot-service/api/user/notification", 200,
                          R"({"message":"denied"})");
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_GET_NOTIFICATION_FAILED);
            last_code(BAMBU_NETWORK_ERR_PRINT_WR_GET_NOTIFICATION_FAILED);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("poll_http_500_then_ok");
        if (h.http.ok()) {
            const std::string base = base_host + std::to_string(h.http.port());
            h.script_project();
            h.http.script("PUT", "/s3/config", 200, "");
            h.http.script("PUT", "/v1/iot-service/api/user/notification", 200, "");
            h.http.script_seq("GET", "/v1/iot-service/api/user/notification",
                              {ScriptedHttp::Resp{500, "oops"},
                               ScriptedHttp::Resp{200, R"({"message":"success"})"}});
            h.http.script("GET", "/v1/iot-service/api/user/upload", 200,
                          R"({"urls":[{"url":")" + base + "/s3/main" R"("}]})");
            h.http.script("PUT", "/s3/main", 200, "");
            h.http.script("PATCH", "/v1/iot-service/api/user/project/", 200, "");
            h.http.script("POST", "/v1/user-service/my/task", 200, R"({"id":"T2"})");
            BBL::PrintParams p = h.params();
            CHECK(run_pipeline(h, p) == 0);
            CHECK(h.http.count("GET", "/v1/iot-service/api/user/notification") == 2);
        }
    }
}

static void test_cloud_pipeline_model_and_task_errors()
{
    UpdateLog u;
    auto last_code = [&](int want) {
        CHECK(!u.stages.empty());
        if (!u.stages.empty()) CHECK(u.stages.back().second == want);
    };
    auto prep_until_poll = [](PipelineHarness& h) {
        h.script_project();
        h.http.script("PUT", "/s3/config", 200, "");
        h.http.script("PUT", "/v1/iot-service/api/user/notification", 200, "");
        h.http.script("GET", "/v1/iot-service/api/user/notification", 200,
                      R"({"message":"success"})");
    };
    // get_upload_url failures.
    {
        PipelineHarness h("upload_url_500");
        if (h.http.ok()) {
            prep_until_poll(h);
            h.http.script("GET", "/v1/iot-service/api/user/upload", 500, "err");
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_GET_USER_UPLOAD_FAILED);
            last_code(BAMBU_NETWORK_ERR_PRINT_WR_GET_USER_UPLOAD_FAILED);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("upload_url_bad_json");
        if (h.http.ok()) {
            prep_until_poll(h);
            h.http.script("GET", "/v1/iot-service/api/user/upload", 200, "bad");
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_GET_USER_UPLOAD_FAILED);
            last_code(BAMBU_NETWORK_ERR_PRINT_WR_GET_USER_UPLOAD_FAILED);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("upload_url_empty");
        if (h.http.ok()) {
            prep_until_poll(h);
            h.http.script("GET", "/v1/iot-service/api/user/upload", 200, R"({"urls":[]})");
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_GET_USER_UPLOAD_FAILED);
            last_code(BAMBU_NETWORK_ERR_PRINT_WR_GET_USER_UPLOAD_FAILED);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("upload_url_missing");
        if (h.http.ok()) {
            prep_until_poll(h);
            h.http.script("GET", "/v1/iot-service/api/user/upload", 200,
                          R"({"urls":[{"other":"x"}]})");
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_GET_USER_UPLOAD_FAILED);
            last_code(BAMBU_NETWORK_ERR_PRINT_WR_GET_USER_UPLOAD_FAILED);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("main_put_500");
        if (h.http.ok()) {
            const std::string base = "http://127.0.0.1:" + std::to_string(h.http.port());
            prep_until_poll(h);
            h.http.script("GET", "/v1/iot-service/api/user/upload", 200,
                          R"({"urls":[{"url":")" + base + "/s3/main" R"("}]})");
            h.http.script("PUT", "/s3/main", 500, "nope");
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_UPLOAD_3MF_TO_OSS_FAILED);
            last_code(BAMBU_NETWORK_ERR_PRINT_WR_UPLOAD_3MF_TO_OSS_FAILED);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("patch_500");
        if (h.http.ok()) {
            const std::string base = "http://127.0.0.1:" + std::to_string(h.http.port());
            prep_until_poll(h);
            h.http.script("GET", "/v1/iot-service/api/user/upload", 200,
                          R"({"urls":[{"url":")" + base + "/s3/main" R"("}]})");
            h.http.script("PUT", "/s3/main", 200, "");
            h.http.script("PATCH", "/v1/iot-service/api/user/project/", 500, "no");
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_PATCH_PROJECT_FAILED);
            last_code(BAMBU_NETWORK_ERR_PRINT_WR_PATCH_PROJECT_FAILED);
        }
    }
    u = UpdateLog{};
    {
        PipelineHarness h("task_500");
        if (h.http.ok()) {
            const std::string base = "http://127.0.0.1:" + std::to_string(h.http.port());
            prep_until_poll(h);
            h.http.script("GET", "/v1/iot-service/api/user/upload", 200,
                          R"({"urls":[{"url":")" + base + "/s3/main" R"("}]})");
            h.http.script("PUT", "/s3/main", 200, "");
            h.http.script("PATCH", "/v1/iot-service/api/user/project/", 200, "");
            h.http.script("POST", "/v1/user-service/my/task", 403, "forbidden");
            BBL::PrintParams p = h.params();
            BBL::OnUpdateStatusFn fn = [&](int s, int c, std::string m) { u.fn(s, c, m); };
            CHECK(run_pipeline(h, p, false, fn) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_POST_TASK_FAILED);
            last_code(BAMBU_NETWORK_ERR_PRINT_WR_POST_TASK_FAILED);
        }
    }
    // Task replies that still count as success: bad JSON, missing id, numeric id
    // covered by poll_running test; here non-JSON and empty id.
    for (const char* reply : {"not json", "{}"}) {
        PipelineHarness h("task_loose");
        if (!h.http.ok()) continue;
        const std::string base = "http://127.0.0.1:" + std::to_string(h.http.port());
        h.script_project();
        h.script_upload_and_notify(base + "/s3/main");
        h.http.script("POST", "/v1/user-service/my/task", 200, reply);
        BBL::PrintParams p = h.params();
        CHECK(run_pipeline(h, p) == 0);
    }
}

static void test_cloud_auth_error_paths()
{
    PipelineHarness h("auth_errors");
    CHECK(h.http.ok());
    if (!h.http.ok()) return;
    obn::config::load_or_create(h.dir.string());
    auto& http = h.http;

    CHECK(obn::cloud::login_with_ticket("", "").error_message == "empty ticket");
    http.script("POST", "/v1/user-service/user/ticket/T1", 200,
                R"({"accessToken":"AT","refreshToken":"RT","expiresIn":3600,)"
                R"("refreshExpiresIn":7200,"loginType":"ticket","tfa_key":"TK"})");
    {
        auto r = obn::cloud::login_with_ticket("", "T1");
        CHECK(r.ok);
        CHECK(r.access_token == "AT" && r.refresh_token == "RT");
        CHECK(r.expires_in == 3600 && r.refresh_expires_in == 7200);
        CHECK(r.login_type == "ticket" && r.tfa_key == "TK");
    }
    http.script("POST", "/v1/user-service/user/ticket/T2", 200, R"({"message":"bad msg"})");
    CHECK(obn::cloud::login_with_ticket("", "T2").error_message == "bad msg");
    http.script("POST", "/v1/user-service/user/ticket/T3", 200, R"({"error":"err msg"})");
    CHECK(obn::cloud::login_with_ticket("", "T3").error_message == "err msg");
    http.script("POST", "/v1/user-service/user/ticket/T4", 200, "{}");
    CHECK(obn::cloud::login_with_ticket("", "T4").error_message == "http 200");
    http.script("POST", "/v1/user-service/user/ticket/T5", 200, "not json");
    CHECK(obn::cloud::login_with_ticket("", "T5").error_message.rfind("bad JSON", 0) == 0);

    http.script("POST", "/v1/user-service/user/refreshtoken", 200,
                R"({"accessToken":"RAT","refreshToken":"RRT","expiresIn":60,)"
                R"("refreshExpiresIn":120,"loginType":"refresh","tfaKey":"TFA1"})");
    {
        auto r = obn::cloud::refresh_token("", "", "RT");
        CHECK(r.ok && r.access_token == "RAT" && r.refresh_token == "RRT");
        CHECK(r.tfa_key == "TFA1" && r.login_type == "refresh");
    }
    http.script("POST", "/v1/user-service/user/refreshtoken", 200,
                R"({"accessToken":"RAT2","refreshToken":"RRT2"})");
    CHECK(obn::cloud::refresh_token("", "ACCESS", "RT").ok);
    http.script("POST", "/v1/user-service/user/refreshtoken", 200, "not json");
    CHECK(obn::cloud::refresh_token("", "", "RT").error_message.rfind("bad JSON", 0) == 0);
    http.script("POST", "/v1/user-service/user/refreshtoken", 200, R"({"message":"nope"})");
    CHECK(obn::cloud::refresh_token("", "", "RT").error_message == "nope");

    CHECK(obn::cloud::logout("", "", ""));
    http.script("POST", "/v1/user-service/my/logout", 200, "");
    CHECK(obn::cloud::logout("", "tok", "rt"));
    http.script("POST", "/v1/user-service/my/logout", 500, "err");
    CHECK(!obn::cloud::logout("", "tok", "rt"));
    http.script("POST", "/v1/user-service/my/logout", 404, "");
    CHECK(!obn::cloud::logout("", "tok", "rt"));

    http.script("GET", "/v1/user-service/my/profile", 200, "not json");
    CHECK(obn::cloud::get_profile("", "tok").error_message.rfind("bad JSON", 0) == 0);
    http.script("GET", "/v1/user-service/my/profile", 404, "missing");
    CHECK(obn::cloud::get_profile("", "tok").error_message == "http 404");

    // Transport failures (connection refused on port 1) for every helper.
    const std::string d3 = auth_conf_dir("transport", "http://127.0.0.1:1");
    CHECK(!obn::cloud::login_with_ticket("", "T").error_message.empty());
    CHECK(!obn::cloud::refresh_token("", "a", "r").error_message.empty());
    CHECK(!obn::cloud::logout("", "tok", "rt"));
    CHECK(!obn::cloud::get_profile("", "tok").error_message.empty());
    const std::map<std::string, std::string> hdrs;
    CHECK(!obn::cloud::fetch_app_cert_status("", "APP", hdrs).error.empty());
    std::error_code ec;
    std::filesystem::remove_all(d3, ec);
}

int main()
{
    test_ams_mapping2_sentinel_from_flat();
    test_cloud_auth_headers_and_client_id();
    test_ams_mapping2_index_from_flat();
    test_ams_mapping2_snake_case_converted_to_camel();
    test_ams_mapping2_camel_case_passthrough();
    test_ams_mapping2_empty_falls_back_to_flat();

    test_task_body_mode_lan();
    test_task_body_mode_cloud();
    test_task_body_plate_index_clamps_zero_to_one();
    test_task_body_plate_index_positive();
    test_task_body_device_id();
    test_task_body_title_prefers_project_name();
    test_task_body_title_falls_back_to_task_name();
    test_task_body_bed_type_defaults_to_auto();
    test_task_body_bed_type_set();
    test_task_body_model_id_and_profile_id();
    test_task_body_profile_id_zero_fallback();
    test_task_body_sequence_id_is_20001();
    test_task_body_boolean_fields();
    test_task_body_ams_keys_omitted_without_mapping();
    test_task_body_ams_keys_gated_per_field_not_by_use_ams();
    test_task_body_nozzle_mapping_optional();
    test_task_body_design_id_omitted_when_zero();
#if ABI_VERSION >= 0x020400
    test_task_body_extrude_cali_manual_mode_omitted_when_unset();
#endif
    test_task_body_cfg_bitmask();
#if ABI_VERSION >= 0x020802
    test_task_body_matches_stock_capture();
    test_task_body_matches_stock_capture_minimal();
#endif
    test_task_body_is_valid_json();

    test_executable_info_passes_cloud_check();

    test_lan_project_file_is_plaintext();
    test_cloud_project_file_builder_also_plaintext();
    test_project_file_cfg_bitmask();
    test_project_file_local_print_cfg_base();
    test_project_file_sequence_id_in_studio_range();
    test_project_file_ams_mapping_empty_is_array_even_with_use_ams();
    test_project_file_omits_url_when_empty_and_md5_is_literal();
#if ABI_VERSION >= 0x020400
    test_project_file_matches_stock_l1();
#endif

#if ABI_VERSION >= 0x020801
    test_slicer_uid_in_project_file();
    test_slicer_uid_absent_from_task_body();
#endif
#if ABI_VERSION >= 0x020701
    test_svc_context_in_task_body();
    test_svc_context_absent_from_project_file();
#endif
#if ABI_VERSION >= 0x020802
    test_queue_plate_id_is_numeric_in_task_body();
    test_queue_plate_id_dropped_when_unusable();
    test_queue_plate_id_absent_from_project_file();
#endif

    test_format_upload_info_matches_stock();
    test_md5_file_hex_upper_matches_stock_style();

    test_app_cert_status_fetch_paths();
    test_app_cert_status_blocked_cloud();

    test_cloud_profile_identifier();

    test_task_body_trims_and_fallbacks();
    test_print_job_pure_helpers();
    test_cloud_pipeline_success();
    test_cloud_pipeline_poll_running_then_success();
    test_cloud_pipeline_early_errors();
    test_cloud_pipeline_project_errors();
    test_cloud_pipeline_upload_errors();
    test_cloud_pipeline_model_and_task_errors();
    test_cloud_auth_error_paths();

    if (fail_count) {
        std::fprintf(stderr, "%d test(s) failed\n", fail_count);
        return 1;
    }
    std::fprintf(stdout, "cloud_print_test: ok\n");
    return 0;
}
