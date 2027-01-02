#include "obn/tunnel_local.hpp"
#include "obn/json_lite.hpp"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static int fail_count = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, \
                         #cond);                                        \
            ++fail_count;                                               \
        }                                                               \
    } while (0)

static bool upload_init_ok(const std::string& reply_body,
                           std::uint32_t* kb = nullptr,
                           std::uint64_t* off = nullptr)
{
    const std::string wire = R"({"result":1,"reply":)" + reply_body + "}";
    std::uint32_t k = 0;
    std::uint64_t o = 0;
    int rc = -1;
    const bool ok = obn::tunnel_local::parse_upload_init_reply(wire, &k, &o, &rc);
    if (kb) *kb = k;
    if (off) *off = o;
    return ok;
}

// chunk_size drives a chunk_size * 1024 byte allocation and offset drives
// the resume-prefix hashing loop; both come straight from the printer.
static void test_upload_init_reply_bounds()
{
    std::uint32_t kb = 0;
    std::uint64_t off = 0;

    CHECK(upload_init_ok(R"({"chunk_size":255,"offset":0})", &kb));
    CHECK(kb == 255u);
    CHECK(upload_init_ok(R"({"chunk_size":65536,"offset":0})", &kb));
    CHECK(kb == 65536u);
    CHECK(!upload_init_ok(R"({"chunk_size":65537,"offset":0})"));
    CHECK(!upload_init_ok(R"({"chunk_size":0,"offset":0})"));
    CHECK(!upload_init_ok(R"({"chunk_size":-1,"offset":0})"));
    CHECK(!upload_init_ok(R"({"chunk_size":4294967296,"offset":0})"));
    CHECK(!upload_init_ok(R"({"chunk_size":1e300,"offset":0})"));
    CHECK(!upload_init_ok(R"({"offset":0})"));

    CHECK(upload_init_ok(R"({"chunk_size":64,"offset":1048576})", nullptr, &off));
    CHECK(off == 1048576u);
    CHECK(upload_init_ok(R"({"chunk_size":64})", nullptr, &off));
    CHECK(off == 0u);
    CHECK(!upload_init_ok(R"({"chunk_size":64,"offset":-1})"));
    CHECK(!upload_init_ok(R"({"chunk_size":64,"offset":-1e300})"));
}

static void test_frame_header()
{
    const auto hdr = obn::tunnel_local::build_frame_header(102, 0x0102013Fu, 42u);
    obn::tunnel_local::FrameHeader parsed{};
    CHECK(obn::tunnel_local::parse_frame_header(hdr.data(), hdr.size(), &parsed));
    CHECK(parsed.payload_len == 102u);
    CHECK(parsed.magic == 0x0102013Fu);
    CHECK(parsed.seq == 42u);
}

static void test_wrap_ctrl_abi()
{
    const std::string abi =
        R"({"cmdtype":1,"sequence":25,"req":{"type":"timelapse"}})";
    const std::string wire = obn::tunnel_local::wrap_ctrl_abi(abi);
    CHECK(wire.find("\"mtype\":12289") != std::string::npos);
    CHECK(wire.find("\"cmdtype\":1") != std::string::npos);
    CHECK(wire[0] == '{');
}

static void test_consume_frames()
{
    const std::string payload = R"({"mtype":12289,"result":0})";
    const auto hdr = obn::tunnel_local::build_frame_header(
        static_cast<std::uint32_t>(payload.size()),
        obn::tunnel_local::kMagicCtrlServer, 1u);
    std::vector<std::uint8_t> buf(hdr.begin(), hdr.end());
    buf.insert(buf.end(), payload.begin(), payload.end());

    std::vector<std::vector<std::uint8_t>> bodies;
    const std::size_t consumed =
        obn::tunnel_local::consume_frames(buf.data(), buf.size(), &bodies);
    CHECK(consumed == buf.size());
    CHECK(bodies.size() == 1u);
    CHECK(bodies[0].size() == payload.size());
    CHECK(std::memcmp(bodies[0].data(), payload.data(), payload.size()) == 0);
}

static void test_login_payload()
{
    const std::string login =
        obn::tunnel_local::build_login_payload("bblp", "ABCD1234");
    CHECK(login.size() == 16u);
    CHECK(std::memcmp(login.data(), "bblp", 4) == 0);
    CHECK(std::memcmp(login.data() + 8, "ABCD1234", 8) == 0);
}

static void test_ft_wire_helpers()
{
    const std::string abi =
        obn::tunnel_local::build_media_ability_abi(3);
    CHECK(abi.find("\"cmdtype\":7") != std::string::npos);
    CHECK(abi.find("\"peer\":\"studio\"") != std::string::npos);
    CHECK(abi.find("\"api_version\":3") != std::string::npos);
    CHECK(abi.find("\"peer_t\":3") != std::string::npos);

    const std::string upload = obn::tunnel_local::build_file_upload_abi(
        4, "sdcard", "test.gcode.3mf", 12345, "ABCD");
    CHECK(upload.find("\"cmdtype\":5") != std::string::npos);
    CHECK(upload.find("test.gcode.3mf") != std::string::npos);

    const std::string init = obn::tunnel_local::build_file_upload_init_abi(
        5, "emmc", "test.gcode.3mf", 12345);
    CHECK(init.find("\"type\":\"model\"") != std::string::npos);
    CHECK(init.find("\"storage\":\"emmc\"") != std::string::npos);
    CHECK(init.find("\"total\":12345") != std::string::npos);

    const std::string chunk = obn::tunnel_local::build_file_upload_chunk_abi(
        5, 0, 0, 4096, "");
    CHECK(chunk.find("\"frag_id\":0") != std::string::npos);
    CHECK(chunk.find("file_md5") == std::string::npos);

    const std::string last = obn::tunnel_local::build_file_upload_chunk_abi(
        5, 3, 12288, 57, "deadbeef");
    CHECK(last.find("\"file_md5\":\"deadbeef\"") != std::string::npos);
    // frag_id must sit at the frame top level (sibling of cmdtype/req),
    // while file_md5 stays inside req (issue #48).
    {
        auto v = obn::json::parse(last);
        CHECK(v);
        CHECK(v->find("frag_id").is_number());
        CHECK(static_cast<int>(v->find("frag_id").as_number()) == 3);
        const auto req = v->find("req");
        CHECK(req.is_object());
        CHECK(!req.find("frag_id").is_number());
        CHECK(req.find("file_md5").as_string() == "deadbeef");
    }

    std::uint32_t kb = 0;
    std::uint64_t off = 999;
    int rc = -1;
    CHECK(obn::tunnel_local::parse_upload_init_reply(
        R"({"result":1,"reply":{"chunk_size":64,"offset":0}})", &kb, &off, &rc));
    CHECK(kb == 64u);
    CHECK(off == 0u);
    CHECK(rc == 1);

    const std::string reply =
        R"({"cmdtype":7,"result":0,"reply":{"storage":["emmc","usb"]}})";
    const std::string ft_json =
        obn::tunnel_local::parse_ability_reply_to_ft_json(reply);
    CHECK(ft_json == "[\"emmc\",\"usb\"]");

    // upload_storage (writable subset) wins over the full storage list.
    const std::string reply_upl =
        R"({"cmdtype":7,"result":0,"reply":{"storage":["emmc","udisk"],)"
        R"("upload_storage":["emmc"]}})";
    CHECK(obn::tunnel_local::parse_ability_reply_to_ft_json(reply_upl)
          == "[\"emmc\"]");

    int result = -1;
    const double pct_f = obn::tunnel_local::parse_upload_progress_value(
        R"({"result":1,"reply":{"progress":42.5}})", &result);
    CHECK(pct_f > 42.0 && pct_f < 43.0);
    CHECK(result == 1);
    CHECK(obn::tunnel_local::parse_upload_progress(
              R"({"result":1,"reply":{"progress":42.5}})", &result) == 43);

    CHECK(obn::tunnel_local::parse_wire_cmdtype(
              R"({"cmdtype":5,"sequence":3,"result":0})") == 5);
    CHECK(obn::tunnel_local::parse_wire_sequence(
              R"({"cmdtype":3,"sequence":6,"result":0})") == 6);

    std::string json;
    std::vector<std::uint8_t> bin;
    const std::string payload = R"({"x":1})" "\n\n" "bin";
    CHECK(obn::tunnel_local::split_json_prefix(
        reinterpret_cast<const std::uint8_t*>(payload.data()),
        payload.size(), &json, &bin));
    CHECK(json == R"({"x":1})");
    CHECK(bin.size() == 3u);
}

static void test_build_file_download_abi()
{
    const std::string abi = obn::tunnel_local::build_file_download_abi(
        9, "mem:/26", 0, "");
    CHECK(abi.find("\"cmdtype\":4") != std::string::npos);
    CHECK(abi.find("\"path\":\"mem:/26\"") != std::string::npos);
    CHECK(abi.find("is_mem_file") == std::string::npos);
}

static void test_build_sub_file_abi()
{
    const std::string abi = obn::tunnel_local::build_sub_file_abi(
        4, {"/cache/foo.gcode.3mf#thumbnail"}, "udisk");
    CHECK(abi.find("\"cmdtype\":2") != std::string::npos);
    CHECK(abi.find("\"sequence\":4") != std::string::npos);
    CHECK(abi.find("#thumbnail") != std::string::npos);
    CHECK(abi.find("\"peer\":\"studio\"") != std::string::npos);
    CHECK(abi.find("\"storage\":\"udisk\"") != std::string::npos);
}

static void test_build_list_info_abi()
{
    const std::string abi =
        obn::tunnel_local::build_list_info_abi(1, "model", "internal");
    CHECK(abi.find("\"cmdtype\":1") != std::string::npos);
    CHECK(abi.find("\"type\":\"model\"") != std::string::npos);
    CHECK(abi.find("\"api_version\":2") != std::string::npos);
    CHECK(abi.find("\"notify\":\"DETAIL\"") != std::string::npos);
    CHECK(abi.find("\"storage\":\"internal\"") != std::string::npos);
}

static void test_wrap_and_binary_helpers()
{
    CHECK(obn::tunnel_local::wrap_ctrl_abi("").empty());
    const std::string whitespace = "  \n\t";
    CHECK(obn::tunnel_local::wrap_ctrl_abi(whitespace) == whitespace);
    CHECK(obn::tunnel_local::wrap_ctrl_abi("plain text") == "plain text");
    const std::string already = R"({"mtype":12289,"cmdtype":1})";
    CHECK(obn::tunnel_local::wrap_ctrl_abi(already) == already);
    const std::string wrapped =
        obn::tunnel_local::wrap_ctrl_abi("{\"cmdtype\":1}\n ");
    CHECK(wrapped == R"({"mtype":12289,"cmdtype":1})");

    const std::string with_bin =
        obn::tunnel_local::wrap_ctrl_abi_with_binary(
            R"({"cmdtype":2})", "XYZ", 3);
    CHECK(with_bin.find(R"("mtype":12289)") != std::string::npos);
    CHECK(with_bin.size() >= 5 &&
          with_bin.compare(with_bin.size() - 5, 5, "\n\nXYZ") == 0);
    const std::string no_bin =
        obn::tunnel_local::wrap_ctrl_abi_with_binary(
            R"({"cmdtype":2})", nullptr, 3);
    CHECK(no_bin.find("\n\n") == std::string::npos);
}

static void test_split_json_prefix_variants()
{
    std::string json;
    std::vector<std::uint8_t> bin;
    CHECK(!obn::tunnel_local::split_json_prefix(nullptr, 0, &json, &bin));
    CHECK(!obn::tunnel_local::split_json_prefix(
        reinterpret_cast<const std::uint8_t*>("abc"), 3, &json, &bin));
    CHECK(!obn::tunnel_local::split_json_prefix(
        reinterpret_cast<const std::uint8_t*>("{\"a\":1"), 6, &json, &bin));

    // Braces and escaped quotes inside strings stay part of the JSON.
    const std::string nested = R"({"a":{"b":"} \"x\""}})";
    CHECK(obn::tunnel_local::split_json_prefix(
        reinterpret_cast<const std::uint8_t*>(nested.data()),
        nested.size(), &json, &bin));
    CHECK(json == nested);
    CHECK(bin.empty());

    // CRLFCRLF separator.
    const std::string crlf = std::string(R"({"x":1})") + "\r\n\r\nBIN";
    CHECK(obn::tunnel_local::split_json_prefix(
        reinterpret_cast<const std::uint8_t*>(crlf.data()),
        crlf.size(), &json, &bin));
    CHECK(json == R"({"x":1})");
    CHECK(bin.size() == 3u &&
          std::memcmp(bin.data(), "BIN", 3) == 0);

    // A lone newline is binary data, not a separator.
    const std::string lone = std::string(R"({"x":1})") + "\nN";
    CHECK(obn::tunnel_local::split_json_prefix(
        reinterpret_cast<const std::uint8_t*>(lone.data()),
        lone.size(), &json, &bin));
    CHECK(json == R"({"x":1})");
    CHECK(bin.size() == 2u && bin[0] == '\n' && bin[1] == 'N');
}

static std::vector<std::uint8_t> frame_body_bytes(const std::string& payload)
{
    const auto hdr = obn::tunnel_local::build_frame_header(
        static_cast<std::uint32_t>(payload.size()),
        obn::tunnel_local::kMagicCtrlServer, 7u);
    std::vector<std::uint8_t> out(hdr.begin(), hdr.end());
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

static void test_pending_frames_and_reply_json()
{
    CHECK(obn::tunnel_local::parse_wire_reply_json("not json").empty());
    CHECK(obn::tunnel_local::parse_wire_reply_json(R"({"reply":[]})").empty());
    CHECK(obn::tunnel_local::parse_wire_reply_json(
              R"({"result":0,"reply":{"a":1,"b":"x"}})") == R"({"a":1,"b":"x"})");

    std::vector<std::uint8_t> buf;
    auto add = [&](const std::string& payload) {
        auto f = frame_body_bytes(payload);
        buf.insert(buf.end(), f.begin(), f.end());
    };
    add(R"({"cmdtype":1,"result":0})");
    add(std::string(R"({"cmdtype":2})") + "\n\nBINARY");
    add("plainbody");
    add("");
    const auto f = frame_body_bytes(R"({"partial":true})");
    buf.insert(buf.end(), f.begin(), f.begin() + 8);  // partial header

    auto msgs = obn::tunnel_local::take_pending_wire_json(&buf);
    CHECK(msgs.size() == 3u);
    if (msgs.size() == 3u) {
        CHECK(msgs[0] == R"({"cmdtype":1,"result":0})");
        CHECK(msgs[1] == R"({"cmdtype":2})");
        CHECK(msgs[2] == "plainbody");
    }
    CHECK(buf.size() == 8u);   // partial frame retained
    CHECK(obn::tunnel_local::take_pending_wire_json(nullptr).empty());
    buf.clear();
    CHECK(obn::tunnel_local::take_pending_wire_json(&buf).empty());
}

static void test_delete_and_download_variants()
{
    const std::string del = obn::tunnel_local::build_file_delete_abi(
        7, "emmc", "old.gcode.3mf");
    CHECK(del.find("\"cmdtype\":3") != std::string::npos);
    CHECK(del.find("\"sequence\":7") != std::string::npos);
    CHECK(del.find("\"storage\":\"emmc\"") != std::string::npos);
    CHECK(del.find("old.gcode.3mf") != std::string::npos);
    const std::string del_nostorage =
        obn::tunnel_local::build_file_delete_abi(7, "", "old.gcode.3mf");
    CHECK(del_nostorage.find("\"storage\"") == std::string::npos);

    const std::string dl = obn::tunnel_local::build_file_download_abi(
        9, "mem:/26", 4096, "/tmp/out.bin");
    CHECK(dl.find("\"target_path\":\"/tmp/out.bin\"") != std::string::npos);
    CHECK(dl.find("\"offset\":4096") != std::string::npos);
}

static void test_ability_nested_and_other_keys()
{
    using obn::tunnel_local::parse_ability_reply_to_ft_json;
    CHECK(parse_ability_reply_to_ft_json("not json").empty());
    CHECK(parse_ability_reply_to_ft_json(
              R"({"result":2,"reply":{"storage":["emmc"]}})").empty());
    CHECK(parse_ability_reply_to_ft_json(
              R"({"result":0,"reply":[]})").empty());
    CHECK(parse_ability_reply_to_ft_json(
              R"({"result":0,"reply":{}})").empty());
    CHECK(parse_ability_reply_to_ft_json(
              R"({"result":0,"reply":{"storage_list":["sdcard"]}})")
          == "[\"sdcard\"]");
    CHECK(parse_ability_reply_to_ft_json(
              R"({"result":0,"reply":{"storages":["usb"]}})")
          == "[\"usb\"]");
    CHECK(parse_ability_reply_to_ft_json(
              R"({"result":0,"reply":{"ability":{"upload_storage":["emmc"],)"
              R"("storage":["emmc","udisk"]}}})") == "[\"emmc\"]");
    CHECK(parse_ability_reply_to_ft_json(
              R"({"result":0,"reply":{"ability":{"storage":["emmc","udisk"]}}})")
          == "[\"emmc\",\"udisk\"]");
    CHECK(parse_ability_reply_to_ft_json(
              R"({"result":0,"reply":{"ability":{"storage":["a\"b"]}}})")
          == "[\"a\\\"b\"]");
}

static void test_session_note()
{
    obn::tunnel_local::Session s(11);
    CHECK(s.phase() == obn::tunnel_local::HandshakePhase::NotStarted);
    CHECK(s.handshake_note() == "rx=0 bytes");
}

int main()
{
    test_frame_header();
    test_wrap_ctrl_abi();
    test_consume_frames();
    test_login_payload();
    test_ft_wire_helpers();
    test_build_file_download_abi();
    test_build_sub_file_abi();
    test_build_list_info_abi();
    test_upload_init_reply_bounds();
    test_wrap_and_binary_helpers();
    test_split_json_prefix_variants();
    test_pending_frames_and_reply_json();
    test_delete_and_download_variants();
    test_ability_nested_and_other_keys();
    test_session_note();
    if (fail_count) {
        std::fprintf(stderr, "%d test(s) failed\n", fail_count);
        return 1;
    }
    std::fprintf(stderr, "tunnel_local_test: ok\n");
    return 0;
}
