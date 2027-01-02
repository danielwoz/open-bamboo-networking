#include "obn/json_lite.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>

static int fail_count = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, \
                         #cond);                                        \
            ++fail_count;                                               \
        }                                                               \
    } while (0)

namespace {

std::string nested_arrays(int depth)
{
    return std::string(depth, '[') + std::string(depth, ']');
}

std::string nested_objects(int depth)
{
    std::string s;
    for (int i = 0; i < depth; ++i) s += R"({"a":)";
    s += "1";
    s += std::string(depth, '}');
    return s;
}

bool parses(const std::string& s, std::string* err = nullptr)
{
    std::string e;
    const bool ok = obn::json::parse(s, &e).has_value();
    if (err) *err = e;
    return ok;
}

// Must match kMaxNestingDepth in src/json_lite.cpp.
constexpr int kMaxDepth = 128;

void test_nesting_limit()
{
    std::string err;
    CHECK(parses(nested_arrays(kMaxDepth)));
    CHECK(!parses(nested_arrays(kMaxDepth + 1), &err));
    CHECK(err == "max nesting depth exceeded");

    CHECK(parses(nested_objects(kMaxDepth)));
    CHECK(!parses(nested_objects(kMaxDepth + 1), &err));
    CHECK(err == "max nesting depth exceeded");

    // Mixed containers count toward the same budget.
    std::string mixed;
    for (int i = 0; i < kMaxDepth + 1; ++i) mixed += (i % 2) ? "[" : R"({"k":)";
    CHECK(!parses(mixed));

    // A hostile payload far past the limit is rejected, not a stack overflow.
    CHECK(!parses(nested_arrays(1000000)));
}

void test_depth_is_per_path()
{
    // Siblings must not accumulate depth: 1000 shallow elements side by side.
    std::string wide = "[";
    for (int i = 0; i < 1000; ++i) wide += (i ? ",[[1]]" : "[[1]]");
    wide += "]";
    CHECK(parses(wide));

    // Leaving a container gives its level back: two branches that each reach
    // the limit parse, which fails if depth only ever grows.
    const std::string branch = nested_arrays(kMaxDepth - 1);
    CHECK(parses("[" + branch + "," + branch + "]"));
    CHECK(!parses("[" + branch + "," + nested_arrays(kMaxDepth) + "]"));
}

void test_as_int_clamps()
{
    using lim = std::numeric_limits<std::int64_t>;
    auto as_int = [](const char* s) {
        auto v = obn::json::parse(s);
        return v ? v->as_int(-7) : -7;
    };
    CHECK(as_int("255") == 255);
    CHECK(as_int("-1") == -1);
    CHECK(as_int("3.9") == 3);
    CHECK(as_int("-3.9") == -3);
    CHECK(as_int("1e300") == lim::max());
    CHECK(as_int("-1e300") == lim::min());
    CHECK(as_int("9223372036854775807") == lim::max());   // rounds to 2^63
    CHECK(as_int("-9223372036854775808") == lim::min());  // exactly -2^63
    CHECK(as_int(R"("12")") == -7);                       // not a number
}

static void test_string_escapes_and_unicode()
{
    std::string err;
    {
        auto v = obn::json::parse(R"("a\"b\\c\/d\be\ff\ng\rh\ti")", &err);
        CHECK(v && v->is_string());
        CHECK(v && v->as_string() == std::string("a\"b\\c/d\be\ff\ng\rh\ti"));
    }
    // \u escapes at each UTF-8 length boundary.
    {
        auto v = obn::json::parse(R"("\u0041")");
        CHECK(v && v->as_string() == "A");
    }
    {
        auto v = obn::json::parse(R"("\u00e4")");
        CHECK(v && v->as_string() == std::string("\xc3\xa4"));
    }
    {
        auto v = obn::json::parse(R"("\u20ac")");
        CHECK(v && v->as_string() == std::string("\xe2\x82\xac"));
    }
    {
        auto v = obn::json::parse(R"("\ud83d\ude00")");
        CHECK(v && v->as_string() == std::string("\xf0\x9f\x98\x80"));
    }
    // A lone high surrogate encodes itself as a 3-byte sequence.
    {
        auto v = obn::json::parse(R"("\ud83d")");
        CHECK(v && v->as_string() == std::string("\xed\xa0\xbd"));
    }
    // Invalid escapes are rejected with the matching message.
    CHECK(!parses(R"("\u12")", &err));
    CHECK(err == "bad \\u escape");
    CHECK(!parses(R"("\u12g4")", &err));
    CHECK(err == "bad hex in \\u");
    CHECK(!parses(R"("\ud83d\udzzz")", &err));
    CHECK(err == "bad low surrogate");
    CHECK(!parses(R"("\q")", &err));
    CHECK(err == "bad escape char");
    CHECK(!parses(R"("unterminated)", &err));  // valid string, but no closing quote
    CHECK(!parses("\"abc", &err));
    CHECK(err == "unterminated string");
    // Non-string where an object key is expected.
    CHECK(!parses("{1:2}", &err));
    CHECK(err == "expected string");
}

static void test_numbers_literals_and_errors()
{
    std::string err;
    auto num = [](const char* s) {
        auto v = obn::json::parse(s);
        return v && v->is_number() ? v->as_number() : -12345.0;
    };
    CHECK(num("1.5e-3") == 0.0015);
    CHECK(num("-2E+2") == -200.0);
    CHECK(std::fabs(num("0.25") - 0.25) < 1e-12);

    CHECK(!parses("-", &err));
    CHECK(err == "number range");
    CHECK(!parses("1e999", &err));
    CHECK(err == "number range");

    CHECK(!parses("0x10", &err));
    CHECK(err == "trailing characters");
    CHECK(!parses(".5", &err));
    CHECK(err == "unexpected character");
    CHECK(!parses("tru", &err));
    CHECK(err == "bad literal");
    CHECK(!parses("fals", &err));
    CHECK(err == "bad literal");
    CHECK(!parses("nul", &err));
    CHECK(err == "bad literal");
    CHECK(!parses("truex", &err));
    CHECK(err == "trailing characters");

    CHECK(!parses(R"({"a":1,})", &err));
    CHECK(err == "expected string");
    CHECK(!parses(R"({"a":1 "b":2})", &err));
    CHECK(err == "expected ',' or '}'");
    CHECK(!parses(R"([1,])", &err));
    CHECK(err == "unexpected character");
    CHECK(!parses(R"([1 2])", &err));
    CHECK(err == "expected ',' or ']'");
    CHECK(!parses(R"({"a":)", &err));
    CHECK(err == "unexpected EOF");
    CHECK(!parses(R"([)", &err));
    CHECK(err == "unexpected EOF");
    CHECK(!parses("   ", &err));
    CHECK(err == "unexpected EOF");
}

static void test_dump_and_escape()
{
    CHECK(obn::json::Value().dump() == "null");
    CHECK(obn::json::Value(false).dump() == "false");
    CHECK(obn::json::Value(true).dump() == "true");
    CHECK(obn::json::Value("x").dump() == "\"x\"");
    CHECK(obn::json::Value(1.5).dump() == "1.5");
    CHECK(obn::json::Value(-7.25).dump() == "-7.25");
    CHECK(obn::json::Value(static_cast<double>(42)).dump() == "42");

    auto arr = obn::json::parse("[1,2,3]");
    CHECK(arr && arr->dump() == "[1,2,3]");
    auto obj = obn::json::parse(R"({"a":1,"b":"two","c":[true,null]})");
    CHECK(obj && obj->dump() == R"({"a":1,"b":"two","c":[true,null]})");

    const std::string raw("\x08\x0c\r\t\x01\"\\");
    CHECK(obn::json::escape(raw) == "\"\\b\\f\\r\\t\\u0001\\\"\\\\\"");
    CHECK(obn::json::escape("") == "\"\"");
}

static void test_find_paths()
{
    auto doc = obn::json::parse(
        R"({"a":{"b":[{"c":7}],"d":"x"},"arr":[10,20],"s":"text","n":null})");
    CHECK(doc.has_value());
    if (!doc) return;
    CHECK(doc->find("a.b[0].c").as_int() == 7);
    CHECK(doc->find("arr[1]").as_int() == 20);
    CHECK(doc->find("arr[0]").as_int() == 10);
    CHECK(doc->find("a.d").as_string() == "x");
    CHECK(doc->find("s").as_string() == "text");

    CHECK(doc->find("arr[9]").is_null());
    CHECK(doc->find("arr[-1]").is_null());
    CHECK(doc->find("arr[abc]").is_null());
    CHECK(doc->find("a.b[0").is_null());       // unclosed bracket
    CHECK(doc->find("a.b.c").is_null());       // object lookup on array
    CHECK(doc->find("arr.x").is_null());       // array lookup on object
    CHECK(doc->find("missing").is_null());
    CHECK(doc->find("n.x").is_null());         // null short-circuit
    CHECK(obn::json::Value("str").find("x").is_null());
    CHECK(obn::json::Value(std::string{}).find("").is_string());
    CHECK(obn::json::Value(std::string{}).find("").as_string().empty());
}

} // namespace

int main()
{
    test_nesting_limit();
    test_depth_is_per_path();
    test_as_int_clamps();
    test_string_escapes_and_unicode();
    test_numbers_literals_and_errors();
    test_dump_and_escape();
    test_find_paths();
    if (fail_count) {
        std::fprintf(stderr, "%d test(s) failed\n", fail_count);
        return 1;
    }
    std::printf("json_lite_test: all passed\n");
    return 0;
}
