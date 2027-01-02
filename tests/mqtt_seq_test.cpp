// Focused checks for the plugin-built MQTT sequence_id source: stock_parity
// uses one per-process counter starting at 20000; the default mode keeps the
// random seed within the Studio command window.

#include "obn/config.hpp"
#include "obn/mqtt_seq.hpp"

#include <cstdlib>
#include <iostream>
#include <string>

namespace obn::config { Settings& test_settings(); }

static int fail_count = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " #cond "\n"; \
        ++fail_count; \
    } \
} while (0)

int main()
{
    auto& cfg = obn::config::test_settings();

    cfg.stock_parity = true;
    CHECK(obn::next_mqtt_seq_id() == "20000");
    CHECK(obn::next_mqtt_seq_id() == "20001");

    cfg.stock_parity = false;
    const int first = std::stoi(obn::next_mqtt_seq_id());
    CHECK(first >= 20000 && first < 30000);

    cfg.stock_parity = true;
    CHECK(obn::next_mqtt_seq_id() == "20002");

    if (fail_count) {
        std::cerr << fail_count << " failure(s)\n";
        return 1;
    }
    std::cout << "mqtt_seq_test: ok\n";
    return 0;
}
