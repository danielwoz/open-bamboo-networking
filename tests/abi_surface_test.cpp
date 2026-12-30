// ABI surface integration test.
//
// Drives the real bambu_network_* and ft_* exports from libbambu_networking.so
// once against an in-process loopback cloud mock, with no printers and no
// external services involved:
//
//   * HTTP endpoints (global + CN api/web) point at a POSIX-socket mock on
//     127.0.0.1:<ephemeral port> that serves canned JSON and records requests.
//   * Cloud MQTT host points at 127.0.0.1 on a bound-but-not-listening port, so
//     connect_server can start its session without reaching Bambu's broker.
//   * bind/bind_detect only dial 127.0.0.1:3000 when that loopback port is
//     confirmed closed; connect_printer either fails before dialing (no
//     printer.cer) or dials a confirmed-closed 127.0.0.1:8883.
//   * Print dispatch exports are exercised only with a null agent handle,
//     where the implementations return without side effects.
//
// The test prints a one-line coverage summary and fails on missing exports,
// unexpected return codes, or assertion failures.

#include "obn/bambu_networking.hpp"

#include "test_net_compat.hpp"   // POSIX sockets or Winsock2

#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>


// Mirror of BambuStudio ProjectTask.hpp::BBLModelTask, which is not part of
// the public header but appears in bambu_network_get_subtask's signature.
// Layout must match src/abi_makerworld.cpp (non-virtual: 4 ints + 4 strings).
class BBLModelTask {
public:
    int         job_id      = 0;
    int         design_id   = 0;
    int         profile_id  = 0;
    int         instance_id = 0;
    std::string task_id;
    std::string model_id;
    std::string model_name;
    std::string profile_name;
    std::string design_title;
    std::string title;
    std::string instance_title;
    std::string create_client;
};

// File-transfer ABI types (src/abi_ft.cpp).
struct ft_job_result {
    int         ec;
    int         resp_ec;
    const char* json;
    const void* bin;
    uint32_t    bin_size;
};

struct ft_job_msg {
    int         kind;
    const char* json;
};

typedef enum {
    FT_OK         =   0,
    FT_EINVAL     =  -1,
    FT_ESTATE     =  -2,
    FT_EIO        =  -3,
    FT_ETIMEOUT   =  -4,
    FT_ECANCELLED =  -5,
    FT_EXCEPTION  =  -6,
    FT_EUNKNOWN   = -128
} ft_err;

using ft_tunnel_connect_cb = void (*)(void* user, int ok, int err, const char* msg);
using ft_tunnel_status_cb  = void (*)(void* user, int old_status, int new_status,
                                      int err, const char* msg);
using ft_job_result_cb     = void (*)(void* user, ft_job_result result);
using ft_job_msg_cb        = void (*)(void* user, ft_job_msg msg);

extern "C" {
struct FT_TunnelHandle;
struct FT_JobHandle;
}

#if defined(__clang__)
#  pragma clang diagnostic push
#  pragma clang diagnostic ignored "-Wreturn-type-c-linkage"
#endif

extern "C" {
// Lifecycle / meta ----------------------------------------------------------
void*        bambu_network_create_agent(std::string log_dir);
int          bambu_network_destroy_agent(void* agent);
int          bambu_network_init_log(void* agent);
int          bambu_network_set_config_dir(void* agent, std::string config_dir);
int          bambu_network_set_cert_file(void* agent, std::string folder,
                                         std::string filename);
int          bambu_network_set_country_code(void* agent, std::string country_code);
int          bambu_network_start(void* agent);
std::string  bambu_network_get_version();
bool         bambu_network_check_debug_consistent(bool is_debug);

// Callback setters ----------------------------------------------------------
int bambu_network_set_on_ssdp_msg_fn(void* agent, BBL::OnMsgArrivedFn fn);
int bambu_network_set_on_user_login_fn(void* agent, BBL::OnUserLoginFn fn);
int bambu_network_set_on_printer_connected_fn(void* agent,
                                              BBL::OnPrinterConnectedFn fn);
int bambu_network_set_on_server_connected_fn(void* agent,
                                             BBL::OnServerConnectedFn fn);
int bambu_network_set_on_http_error_fn(void* agent, BBL::OnHttpErrorFn fn);
int bambu_network_set_get_country_code_fn(void* agent, BBL::GetCountryCodeFn fn);
int bambu_network_set_on_subscribe_failure_fn(void* agent,
                                              BBL::GetSubscribeFailureFn fn);
int bambu_network_set_on_message_fn(void* agent, BBL::OnMessageFn fn);
int bambu_network_set_on_user_message_fn(void* agent, BBL::OnMessageFn fn);
int bambu_network_set_on_local_connect_fn(void* agent,
                                          BBL::OnLocalConnectedFn fn);
int bambu_network_set_on_local_message_fn(void* agent, BBL::OnMessageFn fn);
int bambu_network_set_queue_on_main_fn(void* agent, BBL::QueueOnMainFn fn);
int bambu_network_set_server_callback(void* agent, BBL::OnServerErrFn fn);

// Cloud session -------------------------------------------------------------
int  bambu_network_connect_server(void* agent);
bool bambu_network_is_server_connected(void* agent);
int  bambu_network_refresh_connection(void* agent);
int  bambu_network_start_subscribe(void* agent, std::string module);
int  bambu_network_stop_subscribe(void* agent, std::string module);
int  bambu_network_add_subscribe(void* agent, std::vector<std::string> dev_list);
int  bambu_network_del_subscribe(void* agent, std::vector<std::string> dev_list);
void bambu_network_enable_multi_machine(void* agent, bool enable);
int  bambu_network_send_message(void* agent, std::string dev_id,
                                std::string json_str, int qos, int flag);

// LAN printer session -------------------------------------------------------
int  bambu_network_connect_printer(void* agent, std::string dev_id,
                                   std::string dev_ip, std::string username,
                                   std::string password, bool use_ssl);
int  bambu_network_disconnect_printer(void* agent);
int  bambu_network_send_message_to_printer(void* agent, std::string dev_id,
                                           std::string json_str, int qos,
                                           int flag);
int  bambu_network_update_cert(void* agent);
void bambu_network_install_device_cert(void* agent, std::string dev_id,
                                       bool lan_only);
bool bambu_network_start_discovery(void* agent, bool start, bool sending);

// User / auth ---------------------------------------------------------------
std::string bambu_network_get_user_id(void* agent);
std::string bambu_network_get_user_name(void* agent);
std::string bambu_network_get_user_avatar(void* agent);
std::string bambu_network_get_user_nickanme(void* agent);
std::string bambu_network_build_login_cmd(void* agent);
std::string bambu_network_build_logout_cmd(void* agent);
std::string bambu_network_build_login_info(void* agent);
int         bambu_network_change_user(void* agent, std::string user_info);
bool        bambu_network_is_user_login(void* agent);
int         bambu_network_user_logout(void* agent, bool request);
int         bambu_network_get_my_profile(void* agent, std::string token,
                                         unsigned int* http_code,
                                         std::string* http_body);
int         bambu_network_get_my_token(void* agent, std::string ticket,
                                       unsigned int* http_code,
                                       std::string* http_body);
int         bambu_network_get_user_info(void* agent, int* identifier);
std::string bambu_network_get_bambulab_host(void* agent);
std::string bambu_network_get_user_selected_machine(void* agent);
int         bambu_network_set_user_selected_machine(void* agent,
                                                     std::string dev_id);
int bambu_network_get_minors_decisions(
    void* agent, const std::vector<std::string>& scene_codes,
    std::vector<BBL::MinorsDecisionResult>* decisions);
int bambu_network_get_child_registration_key(void* agent, std::string* http_body);

// Bind / account ------------------------------------------------------------
int bambu_network_ping_bind(void* agent, std::string ping_code);
int bambu_network_bind_detect(void* agent, std::string dev_ip,
                              std::string sec_link, BBL::detectResult& detect);
int bambu_network_bind(void* agent, std::string dev_ip, std::string dev_id,
                       std::string dev_model, std::string sec_link,
                       std::string timezone, bool improved,
                       BBL::OnUpdateStatusFn update_fn);
int bambu_network_unbind(void* agent, std::string dev_id);
int bambu_network_request_bind_ticket(void* agent, std::string* ticket);
int bambu_network_query_bind_status(void* agent,
                                    std::vector<std::string> query_list,
                                    unsigned int* http_code,
                                    std::string* http_body);
int bambu_network_modify_printer_name(void* agent, std::string dev_id,
                                      std::string dev_name);
int bambu_network_report_consent(void* agent, std::string expand);

// Print queue stubs ---------------------------------------------------------
int bambu_network_create_print_queue_project(
    void* agent, BBL::PrintQueueProjectCreateParams params,
    std::string* http_body);
int bambu_network_get_print_queue_projects(
    void* agent, BBL::PrintQueueProjectsQueryParams params,
    std::string* http_body);
int bambu_network_update_print_queue_project(
    void* agent, BBL::PrintQueueProjectUpdateParams params,
    std::string* http_body);
int bambu_network_sort_print_queue_project(
    void* agent, BBL::PrintQueueProjectSortParams params,
    std::string* http_body);
int bambu_network_delete_print_queue_project(
    void* agent, BBL::PrintQueueProjectDeleteParams params,
    std::string* http_body);
int bambu_network_update_print_queue_plate(
    void* agent, BBL::PrintQueuePlateUpdateParams params,
    std::string* http_body);
int bambu_network_sort_print_queue_plate(
    void* agent, BBL::PrintQueuePlateSortParams params, std::string* http_body);
int bambu_network_delete_print_queue_plate(
    void* agent, BBL::PrintQueuePlateDeleteParams params,
    std::string* http_body);
int bambu_network_extract_print_queue_plate(
    void* agent, BBL::PrintQueuePlateExtractParams params,
    std::string* http_body);
int bambu_network_delete_unavailable_print_queue_plates(
    void* agent, BBL::PrintQueueUnavailablePlatesDeleteParams params,
    std::string* http_body);
int bambu_network_get_print_queue_model_profile(
    void* agent, BBL::PrintQueueModelProfileQueryParams params,
    std::string* http_body);
int bambu_network_download_print_queue_config(
    void* agent, BBL::PrintQueueConfigDownloadParams params,
    std::string* http_body);
int bambu_network_start_print_queue_task(
    void* agent, BBL::PrintQueueTaskParams params,
    BBL::OnUpdateStatusFn update_fn, BBL::WasCancelledFn cancel_fn,
    BBL::OnWaitFn wait_fn);
int bambu_network_upload_print_queue_content(
    void* agent, BBL::PrintParams params, BBL::OnUpdateStatusFn update_fn,
    BBL::WasCancelledFn cancel_fn, std::string* response_body);

// Presets -------------------------------------------------------------------
int bambu_network_get_user_presets(
    void* agent,
    std::map<std::string, std::map<std::string, std::string>>* user_presets);
std::string bambu_network_request_setting_id(
    void* agent, std::string name,
    std::map<std::string, std::string>* values_map, unsigned int* http_code);
int bambu_network_put_setting(void* agent, std::string setting_id,
                              std::string name,
                              std::map<std::string, std::string>* values_map,
                              unsigned int* http_code);
int bambu_network_get_setting_list(void* agent, std::string bundle_version,
                                   BBL::ProgressFn pro_fn,
                                   BBL::WasCancelledFn cancel_fn);
int bambu_network_get_setting_list2(void* agent, std::string bundle_version,
                                    BBL::CheckFn chk_fn, BBL::ProgressFn pro_fn,
                                    BBL::WasCancelledFn cancel_fn);
int bambu_network_delete_setting(void* agent, std::string setting_id);

// HTTP / user data ----------------------------------------------------------
std::string bambu_network_get_studio_info_url(void* agent);
int bambu_network_set_extra_http_header(
    void* agent, std::map<std::string, std::string> extra_headers);
int bambu_network_get_my_message(void* agent, int type, int after, int limit,
                                 unsigned int* http_code, std::string* http_body);
int bambu_network_check_user_task_report(void* agent, int* task_id,
                                         bool* printable);
int bambu_network_get_user_print_info(void* agent, unsigned int* http_code,
                                      std::string* http_body);
int bambu_network_get_user_tasks(void* agent, BBL::TaskQueryParams params,
                                 std::string* http_body);
int bambu_network_get_printer_firmware(void* agent, std::string dev_id,
                                       unsigned* http_code,
                                       std::string* http_body);
int bambu_network_get_task_plate_index(void* agent, std::string task_id,
                                       int* plate_index);
int bambu_network_get_subtask_info(void* agent, std::string subtask_id,
                                   std::string* task_json,
                                   unsigned int* http_code,
                                   std::string* http_body);
int bambu_network_get_slice_info(void* agent, std::string project_id,
                                 std::string profile_id, int plate_index,
                                 std::string* slice_json);
int bambu_network_post_device_region(void* agent,
                                     BBL::DeviceRegionParams params,
                                     std::string* http_body);

// Filament manager ----------------------------------------------------------
int bambu_network_get_filament_spools(void* agent,
                                      BBL::FilamentQueryParams params,
                                      std::string* http_body);
int bambu_network_create_filament_spool(void* agent, std::string request_body,
                                        std::string* http_body);
int bambu_network_update_filament_spool(void* agent, std::string spool_id,
                                        std::string request_body,
                                        std::string* http_body);
int bambu_network_delete_filament_spools(void* agent,
                                         BBL::FilamentDeleteParams params,
                                         std::string* http_body);
int bambu_network_get_filament_config(void* agent, std::string* http_body);
int bambu_network_sync_ams_filaments(void* agent, BBL::AmsSyncParams params,
                                     std::string* http_body);
int bambu_network_sync_slot_mappings(void* agent,
                                     BBL::SlotMappingsSyncParams params,
                                     std::string* http_body);
int bambu_network_get_soft_match_pending(
    void* agent, BBL::SoftMatchPendingParams params, std::string* http_body);
int bambu_network_post_soft_match_pending(
    void* agent, BBL::SoftMatchPendingActionParams params, std::string* http_body);

// Camera --------------------------------------------------------------------
int bambu_network_get_camera_url(void* agent, std::string dev_id,
                                 std::function<void(std::string)> callback);
int bambu_network_get_camera_url_for_golive(
    void* agent, std::string dev_id, std::string sdev_id,
    std::function<void(std::string)> callback);
int bambu_network_get_hms_snapshot(
    void* agent, std::string& dev_id, std::string& file_name,
    std::function<void(std::string, int)> callback);

// MakerWorld / OSS ----------------------------------------------------------
int bambu_network_get_design_staffpick(
    void* agent, int offset, int limit, std::function<void(std::string)> cb);
int bambu_network_start_publish(void* agent, BBL::PublishParams params,
                                BBL::OnUpdateStatusFn update_fn,
                                BBL::WasCancelledFn cancel_fn, std::string* out);
int bambu_network_get_model_publish_url(void* agent, std::string* url);
int bambu_network_get_subtask(void* agent, BBLModelTask* task,
                              std::function<void(BBLModelTask*)> cb);
int bambu_network_get_model_mall_home_url(void* agent, std::string* url);
int bambu_network_get_model_mall_detail_url(void* agent, std::string* url,
                                            std::string id);
int bambu_network_put_model_mall_rating(void* agent, int rating_id, int score,
                                        std::string content,
                                        std::vector<std::string> images,
                                        unsigned int& http_code,
                                        std::string& http_error);
int bambu_network_get_oss_config(void* agent, std::string& config,
                                 std::string country_code,
                                 unsigned int& http_code,
                                 std::string& http_error);
int bambu_network_put_rating_picture_oss(void* agent, std::string& config,
                                         std::string& pic_oss_path,
                                         std::string model_id, int profile_id,
                                         unsigned int& http_code,
                                         std::string& http_error);
int bambu_network_get_model_mall_rating(void* agent, int job_id,
                                        std::string& rating_result,
                                        unsigned int& http_code,
                                        std::string& http_error);
int bambu_network_get_mw_user_preference(
    void* agent, std::function<void(std::string)> cb);
int bambu_network_get_mw_user_4ulist(void* agent, int seed, int limit,
                                     std::function<void(std::string)> cb);
int bambu_network_check_user_report(void* agent, int* id, bool* printable);
int bambu_network_del_rating_picture_oss(void* agent, std::string& config,
                                         std::string& pic_oss_path,
                                         std::string model_id, int profile_id,
                                         unsigned int& http_code,
                                         std::string& http_error);
int bambu_network_get_model_instance_id(void* agent, std::string model_id,
                                        std::string* instance_id,
                                        unsigned int& http_code,
                                        std::string& http_error);
int bambu_network_get_model_rating_id(void* agent, std::string model_id,
                                      int profile_id, int* rating_id,
                                      unsigned int& http_code,
                                      std::string& http_error);

// Tracking ------------------------------------------------------------------
int bambu_network_track_enable(void* agent, bool enable);
int bambu_network_track_remove_files(void* agent);
int bambu_network_track_event(void* agent, std::string evt_key,
                              std::string content);
int bambu_network_track_header(void* agent, std::string header);
int bambu_network_track_update_property(void* agent, std::string name,
                                        std::string value, std::string type);
int bambu_network_track_get_property(void* agent, std::string name,
                                     std::string& value, std::string type);

// Print dispatch ------------------------------------------------------------
int bambu_network_start_print(void* agent, BBL::PrintParams params,
                              BBL::OnUpdateStatusFn update_fn,
                              BBL::WasCancelledFn cancel_fn, BBL::OnWaitFn wait_fn);
int bambu_network_start_local_print_with_record(
    void* agent, BBL::PrintParams params, BBL::OnUpdateStatusFn update_fn,
    BBL::WasCancelledFn cancel_fn, BBL::OnWaitFn wait_fn);
int bambu_network_start_send_gcode_to_sdcard(
    void* agent, BBL::PrintParams params, BBL::OnUpdateStatusFn update_fn,
    BBL::WasCancelledFn cancel_fn, BBL::OnWaitFn wait_fn);
int bambu_network_start_local_print(void* agent, BBL::PrintParams params,
                                    BBL::OnUpdateStatusFn update_fn,
                                    BBL::WasCancelledFn cancel_fn);
int bambu_network_start_sdcard_print(void* agent, BBL::PrintParams params,
                                     BBL::OnUpdateStatusFn update_fn,
                                     BBL::WasCancelledFn cancel_fn);

// File transfer -------------------------------------------------------------
int    ft_abi_version();
void   ft_free(void* p);
void   ft_job_result_destroy(ft_job_result* r);
void   ft_job_msg_destroy(ft_job_msg* m);
ft_err ft_tunnel_create(const char* url, FT_TunnelHandle** out);
void   ft_tunnel_retain(FT_TunnelHandle* h);
void   ft_tunnel_release(FT_TunnelHandle* h);
ft_err ft_tunnel_start_connect(FT_TunnelHandle* h, ft_tunnel_connect_cb cb,
                               void* user);
ft_err ft_tunnel_sync_connect(FT_TunnelHandle* h);
ft_err ft_tunnel_set_status_cb(FT_TunnelHandle* h, ft_tunnel_status_cb cb,
                               void* user);
ft_err ft_tunnel_shutdown(FT_TunnelHandle* h);
ft_err ft_job_create(const char* params_json, FT_JobHandle** out);
void   ft_job_retain(FT_JobHandle* h);
void   ft_job_release(FT_JobHandle* h);
ft_err ft_job_set_result_cb(FT_JobHandle* h, ft_job_result_cb cb, void* user);
ft_err ft_job_get_result(FT_JobHandle* h, uint32_t timeout_ms,
                         ft_job_result* out);
ft_err ft_tunnel_start_job(FT_TunnelHandle* th, FT_JobHandle* jh);
ft_err ft_job_cancel(FT_JobHandle* h);
ft_err ft_job_set_msg_cb(FT_JobHandle* h, ft_job_msg_cb cb, void* user);
ft_err ft_job_try_get_msg(FT_JobHandle* h, ft_job_msg* out);
ft_err ft_job_get_msg(FT_JobHandle* h, uint32_t timeout_ms, ft_job_msg* out);

// Private helpers resolved by our BambuSource shim (not Studio's ABI).
const char* obn_get_tutk_camera_url(const char* dev_id);
const char* obn_get_lan_camera_url(const char* dev_id);
const char* obn_get_lan_serial(const char* ip);
}  // extern "C"

#if defined(__clang__)
#  pragma clang diagnostic pop
#endif

// ---------------------------------------------------------------------------
// Test bookkeeping
// ---------------------------------------------------------------------------

static int g_fail = 0;
static std::set<std::string> g_invoked;
static std::set<std::string> g_skipped;
static std::vector<std::string> g_notes;

static void mark(const char* name) { g_invoked.insert(name); }

static void note(const std::string& text) { g_notes.push_back(text); }

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__,     \
                         #cond);                                             \
            ++g_fail;                                                        \
        }                                                                    \
    } while (0)

#define EXPECT_OK(name, expr)                                                \
    do {                                                                     \
        mark(name);                                                          \
        int rc_ = static_cast<int>(expr);                                    \
        if (rc_ != BAMBU_NETWORK_SUCCESS) {                                  \
            std::fprintf(stderr, "FAIL %s:%d: %s returned %d (want 0)\n",    \
                         __FILE__, __LINE__, name, rc_);                     \
            ++g_fail;                                                        \
        }                                                                    \
    } while (0)

#define EXPECT_INT(name, expr, want)                                         \
    do {                                                                     \
        mark(name);                                                          \
        int rc_ = static_cast<int>(expr);                                    \
        if (rc_ != (want)) {                                                 \
            std::fprintf(stderr, "FAIL %s:%d: %s returned %d (want %d)\n",   \
                         __FILE__, __LINE__, name, rc_, (want));             \
            ++g_fail;                                                        \
        }                                                                    \
    } while (0)

#define CALL_RC(name, expr)                                                  \
    do {                                                                     \
        mark(name);                                                          \
        int rc_ = static_cast<int>(expr);                                    \
        if (rc_ != BAMBU_NETWORK_SUCCESS)                                    \
            note(std::string(name) + " rc=" + std::to_string(rc_) +          \
                 " (recorded)");                                             \
    } while (0)

static bool contains(const std::string& haystack, const char* needle)
{
    return haystack.find(needle) != std::string::npos;
}

// ---------------------------------------------------------------------------
// Closed loopback TCP port (bound, not listening): connect() is refused.
// ---------------------------------------------------------------------------

class ClosedLoopbackPort {
public:
    ClosedLoopbackPort()
    {
        fd_ = testnet::open_socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return;
        sockaddr_in addr{};
        addr.sin_family      = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port        = 0;
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
            testnet::close_socket(fd_);
            fd_ = -1;
            return;
        }
        socklen_t len = sizeof addr;
        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            testnet::close_socket(fd_);
            fd_ = -1;
            return;
        }
        port_ = ntohs(addr.sin_port);
    }
    ~ClosedLoopbackPort()
    {
        if (fd_ >= 0) testnet::close_socket(fd_);
    }
    ClosedLoopbackPort(const ClosedLoopbackPort&)            = delete;
    ClosedLoopbackPort& operator=(const ClosedLoopbackPort&) = delete;
    int port() const { return port_; }

private:
    int fd_{-1};
    int port_{0};
};

static bool loopback_port_open(int port, int timeout_ms)
{
    int fd = testnet::open_socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    testnet::set_nonblocking(fd);

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port        = htons(static_cast<uint16_t>(port));

    bool open = false;
    const int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
    if (rc == 0) {
        open = true;
    } else if (testnet::connect_in_progress()) {
        testnet::pollfd_t pfd{fd, POLLOUT, 0};
        const int pr = testnet::poll_fds(&pfd, 1, timeout_ms);
        if (pr > 0) {
            int err = 0;
            socklen_t elen = sizeof err;
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR,
                             reinterpret_cast<char*>(&err), &elen) == 0 &&
                err == 0) {
                open = true;
            }
        }
    }
    testnet::close_socket(fd);
    return open;
}

// ---------------------------------------------------------------------------
// Minimal loopback HTTP mock: canned JSON, records method/path/body.
// ---------------------------------------------------------------------------

class MockCloud {
public:
    struct Rec {
        std::string method;
        std::string path;
        std::string body;
    };

    MockCloud()
    {
        fd_ = testnet::open_socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return;
        int one = 1;
        testnet::set_opt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in addr{};
        addr.sin_family      = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port        = 0;
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
            testnet::close_socket(fd_);
            fd_ = -1;
            return;
        }
        socklen_t len = sizeof addr;
        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            testnet::close_socket(fd_);
            fd_ = -1;
            return;
        }
        port_ = ntohs(addr.sin_port);
        if (::listen(fd_, 32) != 0) {
            testnet::close_socket(fd_);
            fd_ = -1;
            return;
        }
        timeval tv{0, 200000};
        testnet::set_rcvtimeo(fd_, tv);
        th_ = std::thread([this] { loop(); });
    }

    ~MockCloud()
    {
        stop_.store(true, std::memory_order_release);
        if (th_.joinable()) th_.join();
        if (fd_ >= 0) testnet::close_socket(fd_);
    }

    MockCloud(const MockCloud&)            = delete;
    MockCloud& operator=(const MockCloud&) = delete;

    bool ok() const { return fd_ >= 0 && port_ > 0; }
    int  port() const { return port_; }

    size_t request_count() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return recs_.size();
    }

    bool saw(const std::string& method, const std::string& path_prefix) const
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& r : recs_) {
            if (r.method == method &&
                r.path.compare(0, path_prefix.size(), path_prefix) == 0)
                return true;
        }
        return false;
    }

    struct Resp { int status = 200; std::string body; };
    struct Override { std::string method, prefix; Resp resp; };

    // Script a canned response for requests whose method and path prefix
    // match; clears back to the default 200 JSON body with clear_overrides().
    void override_response(std::string method, std::string prefix,
                           int status, std::string body)
    {
        std::lock_guard<std::mutex> lk(mu_);
        overrides_.push_back(Override{std::move(method), std::move(prefix),
                                      Resp{status, std::move(body)}});
    }
    void clear_overrides()
    {
        std::lock_guard<std::mutex> lk(mu_);
        overrides_.clear();
    }

private:
    static bool starts_with(const std::string& s, const std::string& p)
    {
        return s.size() >= p.size() && s.compare(0, p.size(), p) == 0;
    }

    static void send_all(int fd, const std::string& data)
    {
        size_t off = 0;
        while (off < data.size()) {
            const ssize_t n =
                testnet::send_bytes(fd, data.data() + off, data.size() - off, 0);
            if (n <= 0) return;
            off += static_cast<size_t>(n);
        }
    }

    void loop()
    {
        while (!stop_.load(std::memory_order_acquire)) {
            const int c = testnet::accept_socket(fd_);
            if (c < 0) continue;
            handle(c);
            testnet::close_socket(c);
        }
    }

    void handle(int c)
    {
        std::string buf;
        while (buf.find("\r\n\r\n") == std::string::npos) {
            char tmp[4096];
            const ssize_t n = testnet::recv_bytes(c, tmp, sizeof tmp, 0);
            if (n <= 0) break;
            buf.append(tmp, static_cast<size_t>(n));
        }
        const auto hdr_end = buf.find("\r\n\r\n");
        if (hdr_end == std::string::npos) return;

        const std::string head = buf.substr(0, hdr_end);
        std::string       body = buf.substr(hdr_end + 4);

        Rec r;
        const auto nl = head.find("\r\n");
        const std::string reqline = head.substr(0, nl);
        {
            const auto sp1 = reqline.find(' ');
            const auto sp2 = reqline.find(' ', sp1 + 1);
            if (sp1 == std::string::npos || sp2 == std::string::npos) return;
            r.method = reqline.substr(0, sp1);
            r.path   = reqline.substr(sp1 + 1, sp2 - sp1 - 1);
        }

        size_t content_length = 0;
        size_t pos = (nl == std::string::npos) ? head.size() : nl + 2;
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
                bool kcl = (k.size() == 14);
                for (size_t i = 0; kcl && i < k.size(); ++i)
                    kcl = (std::tolower(static_cast<unsigned char>(k[i])) ==
                           std::string("content-length")[i]);
                if (kcl) {
                    try {
                        content_length = std::stoul(v);
                    } catch (...) {
                        content_length = 0;
                    }
                }
            }
            pos = e + 2;
        }
        while (body.size() < content_length) {
            char tmp[4096];
            const ssize_t n = testnet::recv_bytes(c, tmp, sizeof tmp, 0);
            if (n <= 0) break;
            body.append(tmp, static_cast<size_t>(n));
        }
        r.body = body.substr(0, content_length);
        Resp resp;
        {
            std::lock_guard<std::mutex> lk(mu_);
            recs_.push_back(r);
            bool matched = false;
            for (const auto& ov : overrides_) {
                if (ov.method == r.method &&
                    r.path.compare(0, ov.prefix.size(), ov.prefix) == 0) {
                    resp = ov.resp;
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                resp.status = 200;
                resp.body   = canned(r.method, r.path);
            }
        }
        const std::string out =
            "HTTP/1.1 " + std::to_string(resp.status) +
            (resp.status == 200 ? " OK" : " Error") + "\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: " + std::to_string(resp.body.size()) + "\r\n"
            "Connection: close\r\n\r\n" + resp.body;
        send_all(c, out);
    }

    std::string canned(const std::string& m, const std::string& raw_path) const
    {
        const std::string p = raw_path.substr(0, raw_path.find('?'));
        const std::string self = "http://127.0.0.1:" + std::to_string(port_);
        const std::string fb = "/v1/design-user-service/my/filament/v2";

        // Auth / account
        if (m == "GET" && p == "/v1/user-service/user/ticket")
            return R"({"ticket":"MOCKTICKET","message":"success"})";
        if (starts_with(p, "/v1/user-service/user/ticket/"))
            return R"({"accessToken":"testtoken","refreshToken":"testrt","expiresIn":31536000,"refreshExpiresIn":31536000,"tfaKey":"","loginType":"","firstAppLogin":false})";
        if (starts_with(p, "/v1/user-service/my/ticket/"))
            return R"({"message":"success","ticket":"MOCKTICKET"})";
        if (p == "/v1/user-service/my/profile")
            return R"({"uidStr":"1234567890","name":"Test User","nickname":"Tester","avatar":"https://example.com/avatar.png","account":"test@example.com","setting":{"isFirmwareBetaOpen":false}})";
        if (p == "/v1/user-service/my/logout")
            return R"({"message":"success"})";
        if (p == "/v1/user-service/my/tasks")
            return R"({"total":0,"hits":[]})";
        if (starts_with(p, "/v1/user-service/my/pincode/"))
            return R"({"message":"success"})";
        if (p == "/v1/user-service/my/ossconfig" ||
            p == "/v1/user-service/my/s3config")
            return std::string(R"({"endpoint":")") + self +
                   R"(","accessKeyId":"mockak","accessKeySecret":"mocksecret","securityToken":"mocktoken","bucketName":"mock-bucket","region":"us-east-1","cdnUrl":")" +
                   self + R"("})";
        if (p == "/v1/user-service/my/familyhub/child-registration/key")
            return R"({"childRegistrationKey":"mock-child-key"})";
        if (p == "/v1/user-service/minors/decisions")
            return R"({"decisions":[{"sceneCode":"STUDIO_LOGIN_VIA_EMAIL","familyLinkEnable":false,"familyLinkDecision":"no_config","decision":"ALLOW"}]})";
        if (p == "/v1/user-service/device/region")
            return R"({"message":"success"})";
        if (starts_with(p, "/v1/user-service/my/task/"))
            return R"({"id":900000001,"designId":123,"instanceId":456,"profileId":789,"modelId":"MW123","designTitle":"Mock Model","title":"Mock Profile"})";

        // IoT service
        if (p == "/v1/iot-service/api/user/print")
            return R"({"message":"success","devices":[{"dev_id":"MOCKDEV","dev_name":"Mock Printer","dev_online":true,"dev_model_name":"Mock Model","task_status":"IDLE","dev_access_code":"12345678"}]})";
        if (p == "/v1/iot-service/api/user/bind_list")
            return R"({"devices":[]})";
        if (p == "/v1/iot-service/api/user/bind") {
            if (m == "DELETE") return R"({"message":"success"})";
            return R"({"message":"success","devices":[{"dev_id":"MOCKDEV","dev_name":"Mock Printer","dev_online":true,"dev_access_code":"12345678"}]})";
        }
        if (p == "/v1/iot-service/api/user/device/info")
            return R"({"message":"success"})";
        if (p == "/v1/iot-service/api/user/device/version")
            return R"({"devices":[{"dev_id":"MOCKDEV","firmware":[{"name":"ota","sw_ver":"01.08.01.00","status":"release"}],"ams":[]}]})";
        if (starts_with(p, "/v1/iot-service/api/user/task/"))
            return R"({"job_id":900000001,"model_id":"MW123","profile_id":"789","message":"success","context":{"plates":[{"index":0,"thumbnail":{"url":"http://127.0.0.1/cover.png"}}]},"content":"{\"info\":{\"plate_idx\":0}}"})";
        if (p == "/v1/iot-service/api/user/ttcode")
            return R"({"code":0,"message":"success","ttcode":"MOCKUID","authkey":"mockauthkey","passwd":"mockpasswd","region":"us","type":"tutk"})";

        // Presets
        if (p == "/v1/iot-service/api/slicer/setting") {
            if (m == "GET")
                return R"({"message":"success","print":{"private":[{"setting_id":"PPUStestcreate01","name":"Mock Print","version":"2.7.0.2","base_id":"GP124","update_time":"2026-07-14 12:00:00"}],"public":[]},"printer":{"private":[],"public":[]},"filament":{"private":[],"public":[]}})";
            if (m == "POST")
                return R"({"message":"success","setting_id":"PPUSmocknew01","update_time":"2026-07-14 12:00:00"})";
        }
        if (starts_with(p, "/v1/iot-service/api/slicer/setting/")) {
            if (m == "GET")
                return R"({"name":"Mock Print","type":"print","version":"2.7.0.2","setting_id":"PPUStestcreate01","base_id":"GP124","update_time":"2026-07-14 12:00:00","setting":{"layer_height":"0.2","print_settings_id":"obn_abi_test"}})";
            return R"({"message":"success","updated_time":"2026-07-14 12:00:01"})";
        }

        // Filament manager
        if (starts_with(p, fb + "/ams/sync")) return R"({"message":"success"})";
        if (starts_with(p, fb + "/slot-mappings/sync"))
            return R"({"message":"success"})";
        if (starts_with(p, fb + "/soft-match/pending")) {
            if (m == "GET") return R"({"results":[]})";
            return R"({"message":"success"})";
        }
        if (p == fb + "/batch") return R"({"message":"success"})";
        if (p == fb) {
            if (m == "GET") return R"({"hits":[],"total":0})";
            return R"({"spool_id":"SPOOL1","message":"success"})";
        }
        if (p == "/v1/design-user-service/filament/config")
            return R"({"categories":[],"filaments":[]})";

        // MakerWorld / ratings / OSS
        if (starts_with(p, "/v1/comment-service/rating/inst/"))
            return R"({"score":5,"content":"Good","images":[]})";
        if (starts_with(p, "/v1/comment-service/rating/"))
            return R"({"message":"success"})";
        if (p == "/v1/design-user-service/my/preference")
            return R"({"recommendStatus":1,"recommendStatusList":[]})";
        if (p == "/v1/design-service/my/design/recommend")
            return R"({"hits":[],"seed":0,"surplus":0})";
        if (starts_with(p, "/rating/")) return R"({"message":"success"})";

        return R"({"message":"success"})";
    }

    int fd_{-1};
    int port_{0};
    std::thread th_;
    std::atomic<bool> stop_{false};
    mutable std::mutex mu_;
    std::vector<Rec> recs_;
    std::vector<Override> overrides_;
};

// ---------------------------------------------------------------------------
// Expected export names (the compiled library exports 133 bambu_network_*,
// 21 ft_*, plus 3 private obn_get_* helpers).
// ---------------------------------------------------------------------------

static const char* const kExpectedBambuExports[] = {
    "bambu_network_add_subscribe", "bambu_network_bind", "bambu_network_bind_detect",
    "bambu_network_build_login_cmd", "bambu_network_build_login_info", "bambu_network_build_logout_cmd",
    "bambu_network_change_user", "bambu_network_check_debug_consistent", "bambu_network_check_user_report",
    "bambu_network_check_user_task_report", "bambu_network_connect_printer", "bambu_network_connect_server",
    "bambu_network_create_agent", "bambu_network_create_filament_spool", "bambu_network_create_print_queue_project",
    "bambu_network_del_rating_picture_oss", "bambu_network_del_subscribe", "bambu_network_delete_filament_spools",
    "bambu_network_delete_print_queue_plate", "bambu_network_delete_print_queue_project", "bambu_network_delete_setting",
    "bambu_network_delete_unavailable_print_queue_plates", "bambu_network_destroy_agent", "bambu_network_disconnect_printer",
    "bambu_network_download_print_queue_config", "bambu_network_enable_multi_machine", "bambu_network_extract_print_queue_plate",
    "bambu_network_get_bambulab_host", "bambu_network_get_camera_url", "bambu_network_get_camera_url_for_golive",
    "bambu_network_get_child_registration_key", "bambu_network_get_design_staffpick", "bambu_network_get_filament_config",
    "bambu_network_get_filament_spools", "bambu_network_get_hms_snapshot", "bambu_network_get_minors_decisions",
    "bambu_network_get_model_instance_id", "bambu_network_get_model_mall_detail_url", "bambu_network_get_model_mall_home_url",
    "bambu_network_get_model_mall_rating", "bambu_network_get_model_publish_url", "bambu_network_get_model_rating_id",
    "bambu_network_get_mw_user_4ulist", "bambu_network_get_mw_user_preference", "bambu_network_get_my_message",
    "bambu_network_get_my_profile", "bambu_network_get_my_token", "bambu_network_get_oss_config",
    "bambu_network_get_print_queue_model_profile", "bambu_network_get_print_queue_projects", "bambu_network_get_printer_firmware",
    "bambu_network_get_setting_list", "bambu_network_get_setting_list2", "bambu_network_get_slice_info",
    "bambu_network_get_soft_match_pending", "bambu_network_get_studio_info_url", "bambu_network_get_subtask",
    "bambu_network_get_subtask_info", "bambu_network_get_task_plate_index", "bambu_network_get_user_avatar",
    "bambu_network_get_user_id", "bambu_network_get_user_info", "bambu_network_get_user_name",
    "bambu_network_get_user_nickanme", "bambu_network_get_user_presets", "bambu_network_get_user_print_info",
    "bambu_network_get_user_selected_machine", "bambu_network_get_user_tasks", "bambu_network_get_version",
    "bambu_network_init_log", "bambu_network_install_device_cert", "bambu_network_is_server_connected",
    "bambu_network_is_user_login", "bambu_network_modify_printer_name", "bambu_network_ping_bind",
    "bambu_network_post_device_region", "bambu_network_post_soft_match_pending", "bambu_network_put_model_mall_rating",
    "bambu_network_put_rating_picture_oss", "bambu_network_put_setting", "bambu_network_query_bind_status",
    "bambu_network_refresh_connection", "bambu_network_report_consent", "bambu_network_request_bind_ticket",
    "bambu_network_request_setting_id", "bambu_network_send_message", "bambu_network_send_message_to_printer",
    "bambu_network_set_cert_file", "bambu_network_set_config_dir", "bambu_network_set_country_code",
    "bambu_network_set_extra_http_header", "bambu_network_set_get_country_code_fn", "bambu_network_set_on_http_error_fn",
    "bambu_network_set_on_local_connect_fn", "bambu_network_set_on_local_message_fn", "bambu_network_set_on_message_fn",
    "bambu_network_set_on_printer_connected_fn", "bambu_network_set_on_server_connected_fn", "bambu_network_set_on_ssdp_msg_fn",
    "bambu_network_set_on_subscribe_failure_fn", "bambu_network_set_on_user_login_fn", "bambu_network_set_on_user_message_fn",
    "bambu_network_set_queue_on_main_fn", "bambu_network_set_server_callback", "bambu_network_set_user_selected_machine",
    "bambu_network_sort_print_queue_plate", "bambu_network_sort_print_queue_project", "bambu_network_start",
    "bambu_network_start_discovery", "bambu_network_start_local_print", "bambu_network_start_local_print_with_record",
    "bambu_network_start_print", "bambu_network_start_print_queue_task", "bambu_network_start_publish",
    "bambu_network_start_sdcard_print", "bambu_network_start_send_gcode_to_sdcard", "bambu_network_start_subscribe",
    "bambu_network_stop_subscribe", "bambu_network_sync_ams_filaments", "bambu_network_sync_slot_mappings",
    "bambu_network_track_enable", "bambu_network_track_event", "bambu_network_track_get_property",
    "bambu_network_track_header", "bambu_network_track_remove_files", "bambu_network_track_update_property",
    "bambu_network_unbind", "bambu_network_update_cert", "bambu_network_update_filament_spool",
    "bambu_network_update_print_queue_plate", "bambu_network_update_print_queue_project", "bambu_network_upload_print_queue_content",
    "bambu_network_user_logout",
};

static const char* const kExpectedFtExports[] = {
    "ft_abi_version", "ft_free", "ft_job_cancel",
    "ft_job_create", "ft_job_get_msg", "ft_job_get_result",
    "ft_job_msg_destroy", "ft_job_release", "ft_job_result_destroy",
    "ft_job_retain", "ft_job_set_msg_cb", "ft_job_set_result_cb",
    "ft_job_try_get_msg", "ft_tunnel_create", "ft_tunnel_release",
    "ft_tunnel_retain", "ft_tunnel_set_status_cb", "ft_tunnel_shutdown",
    "ft_tunnel_start_connect", "ft_tunnel_start_job", "ft_tunnel_sync_connect",
};

static const char* const kExpectedObnGetExports[] = {
    "obn_get_lan_camera_url", "obn_get_lan_serial", "obn_get_tutk_camera_url",
};

// ---------------------------------------------------------------------------
// Alternate agents and targeted error-path helpers
// ---------------------------------------------------------------------------

static const char* kLoginEnvelope =
    R"({"data":{"token":"testtoken","refresh_token":"testrt",)"
    R"("expires_in":"31536000","refresh_expires_in":"31536000",)"
    R"("user":{"uid":"1234567890","name":"Test User","nickname":"Tester",)"
    R"("account":"test@example.com","avatar":"https://example.com/avatar.png"}}})";

static void write_alt_conf(const std::string& dir, const std::string& host,
                           const std::string& web_host, int closed_mqtt_port,
                           const std::string& extra)
{
    std::ofstream cf((std::filesystem::path(dir) / "obn.conf").string());
    cf << "log_level = off\n"
       << "log_stderr = 0\n"
       << "log_to_file = 0\n"
       << "cloud_global_api_host = " << host << "\n"
       << "cloud_global_web_host = " << web_host << "\n"
       << "cloud_global_mqtt_host = 127.0.0.1\n"
       << "cloud_cn_api_host = " << host << "\n"
       << "cloud_cn_web_host = " << web_host << "\n"
       << "cloud_cn_mqtt_host = 127.0.0.1\n"
       << "cloud_mqtt_port = " << closed_mqtt_port << "\n"
       << "block_cloud = 0\n"
       << "stock_parity = 1\n"
       << "lan_tls_skip_verify = 0\n"
       << "force_ftps = 0\n"
       << extra;
    cf.close();
}

static std::string make_alt_dir(const char* tag, const std::string& host,
                                const std::string& web_host, int closed_port,
                                const std::string& extra = "")
{
    const auto stamp = static_cast<unsigned long long>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    const std::string dir =
        (std::filesystem::temp_directory_path() /
         (std::string("obn_abi_alt_") + tag + "_" + std::to_string(stamp)))
            .string();
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    write_alt_conf(dir, host, web_host, closed_port, extra);
    return dir;
}

static void* make_alt_agent(const std::string& dir, bool login = true)
{
    void* a = bambu_network_create_agent(dir);
    if (!a) return nullptr;
    bambu_network_set_config_dir(a, dir);
    bambu_network_set_on_http_error_fn(a, [](unsigned, std::string) {});
    bambu_network_set_on_user_login_fn(a, [](int, bool) {});
    bambu_network_set_queue_on_main_fn(
        a, [](std::function<void()> fn) { if (fn) fn(); });
    if (login) bambu_network_change_user(a, kLoginEnvelope);
    return a;
}

static void remove_dir(const std::string& dir)
{
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

// Minimal one-shot TCP :3000 server for the bind flow: reads one framed JSON
// request, writes the pre-encoded response frames, then closes.
class BindTcpServer {
public:
    explicit BindTcpServer(std::vector<std::string> replies)
        : replies_(std::move(replies))
    {
        fd_ = testnet::open_socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return;
        int one = 1;
        testnet::set_opt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = htons(3000);
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 ||
            ::listen(fd_, 4) != 0) {
            testnet::close_socket(fd_);
            fd_ = -1;
            return;
        }
        th_ = std::thread([this] {
            int c = -1;
            for (int i = 0; i < 50 && !stop_.load(); ++i) {
                testnet::pollfd_t p{fd_, POLLIN, 0};
                if (testnet::poll_fds(&p, 1, 60) > 0) {
                    c = testnet::accept_socket(fd_);
                    if (c >= 0) break;
                }
            }
            if (c < 0) return;
            handle(c);
            testnet::close_socket(c);
        });
    }
    ~BindTcpServer()
    {
        stop_.store(true);
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
        if (th_.joinable()) th_.join();
        if (fd_ >= 0) testnet::close_socket(fd_);
    }
    bool ok() const { return fd_ >= 0; }

private:
    static std::string frame(const std::string& json)
    {
        const std::size_t total = 4 + json.size() + 2;
        std::string out(total, '\0');
        out[0] = '\xA5'; out[1] = '\xA5';
        out[2] = static_cast<char>(total & 0xff);
        out[3] = static_cast<char>((total >> 8) & 0xff);
        for (std::size_t i = 0; i < json.size(); ++i) out[4 + i] = json[i];
        out[total - 2] = '\xA7'; out[total - 1] = '\xA7';
        return out;
    }
    static bool recv_exact(int fd, char* buf, std::size_t n, int ms)
    {
        std::size_t off = 0;
        while (off < n) {
            testnet::pollfd_t p{fd, POLLIN, 0};
            if (testnet::poll_fds(&p, 1, ms) <= 0) return false;
            const ssize_t r = testnet::recv_bytes(fd, buf + off, n - off, 0);
            if (r <= 0) return false;
            off += static_cast<std::size_t>(r);
        }
        return true;
    }
    void handle(int c)
    {
        char hdr[4];
        if (!recv_exact(c, hdr, 4, 1000)) return;
        const std::size_t total = static_cast<unsigned char>(hdr[2]) |
                                  (static_cast<std::size_t>(
                                       static_cast<unsigned char>(hdr[3])) << 8);
        if (total < 6 || total > 8192) return;
        std::string rest(total - 4, '\0');
        if (!recv_exact(c, &rest[0], total - 4, 1000)) return;
        for (const auto& r : replies_) {
            std::string f = frame(r);
            std::size_t off = 0;
            while (off < f.size()) {
                const ssize_t n = testnet::send_bytes(c, f.data() + off, f.size() - off, 0);
                if (n <= 0) return;
                off += static_cast<std::size_t>(n);
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(60));
    }
    int fd_ = -1;
    std::vector<std::string> replies_;
    std::thread th_;
    std::atomic<bool> stop_{false};
};

static void test_alt_http_error_paths(MockCloud& mock, const std::string& host,
                                      const std::string& web_host, int closed_port)
{
    const std::string dir =
        make_alt_dir("http", host, web_host, closed_port, "cloud_hide_history = 0\n");
    void* a = make_alt_agent(dir);
    CHECK(a != nullptr);
    if (!a) { remove_dir(dir); return; }

    // Alternate device fields and pass-through extras in /user/print.
    mock.override_response("GET", "/v1/iot-service/api/user/print", 200,
        R"({"devices":[{"dev_id":"D2","name":"FallbackName","online":true,)"
        R"("print_status":"RUNNING","dev_access_code":"code2",)"
        R"("dev_product_name":"X1","print_job":{"a":1},)"
        R"("nozzle_diameter":[0.4],"dev_structure":"i3"},)"
        R"({"dev_id":"D3","dev_name":"Named","dev_online":false,)"
        R"("task_status":"IDLE"}]})");
    {
        unsigned code = 0;
        std::string body = "dirty";
        CHECK(bambu_network_get_user_print_info(a, &code, &body) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(code == 200);
        CHECK(contains(body, "FallbackName"));
        CHECK(contains(body, "\"dev_online\":true"));
        CHECK(contains(body, "RUNNING"));
        CHECK(contains(body, "code2"));
        CHECK(contains(body, "X1"));
        CHECK(contains(body, "print_job"));
        CHECK(contains(body, "nozzle_diameter"));
        CHECK(contains(body, "dev_structure"));
        CHECK(contains(body, "Named"));
        CHECK(contains(body, "\"dev_online\":false"));
    }
    mock.clear_overrides();

    // /user/print failure falls back to /user/bind.
    mock.override_response("GET", "/v1/iot-service/api/user/print", 501, "boom");
    {
        unsigned code = 0;
        std::string body = "dirty";
        CHECK(bambu_network_get_user_print_info(a, &code, &body) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(contains(body, "devices"));
        CHECK(code == 200);
    }
    mock.clear_overrides();

    // Both endpoints report no devices: empty success envelope.
    mock.override_response("GET", "/v1/iot-service/api/user/print", 200,
                           R"({"devices":[]})");
    mock.override_response("GET", "/v1/iot-service/api/user/bind", 200,
                           R"({"devices":[]})");
    {
        unsigned code = 0;
        std::string body = "dirty";
        CHECK(bambu_network_get_user_print_info(a, &code, &body) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(contains(body, "\"devices\":[]"));
    }
    mock.clear_overrides();

    // Both endpoints HTTP error: error surfaces the bind body.
    mock.override_response("GET", "/v1/iot-service/api/user/print", 500, "printbad");
    mock.override_response("GET", "/v1/iot-service/api/user/bind", 500, "bindbad");
    {
        unsigned code = 0;
        std::string body = "dirty";
        CHECK(bambu_network_get_user_print_info(a, &code, &body) ==
              BAMBU_NETWORK_ERR_GET_USER_PRINTINFO_FAILED);
        CHECK(code == 500);
        CHECK(body == "bindbad");
    }
    mock.clear_overrides();

    // Malformed print JSON still falls back to bind.
    mock.override_response("GET", "/v1/iot-service/api/user/print", 200, "not json");
    {
        unsigned code = 0;
        std::string body;
        CHECK(bambu_network_get_user_print_info(a, &code, &body) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(contains(body, "devices"));
    }
    mock.clear_overrides();
    mock.override_response("GET", "/v1/iot-service/api/user/print", 200, "");
    {
        unsigned code = 0;
        std::string body;
        CHECK(bambu_network_get_user_print_info(a, &code, &body) ==
              BAMBU_NETWORK_SUCCESS);
    }
    mock.clear_overrides();

    // get_user_tasks HTTP failures (long body truncation and short body).
    BBL::TaskQueryParams q{};
    q.dev_id = "D2";
    q.status = 1;
    mock.override_response("GET", "/v1/user-service/my/tasks", 500,
                           std::string(300, 'x'));
    {
        std::string body = "dirty";
        CHECK(bambu_network_get_user_tasks(a, q, &body) ==
              BAMBU_NETWORK_ERR_INVALID_HANDLE);
    }
    mock.clear_overrides();
    mock.override_response("GET", "/v1/user-service/my/tasks", 500, "short");
    {
        std::string body = "dirty";
        CHECK(bambu_network_get_user_tasks(a, q, &body) ==
              BAMBU_NETWORK_ERR_INVALID_HANDLE);
    }
    mock.clear_overrides();

    // Firmware cloud fallback filters beta entries from firmware and AMS.
    mock.override_response("GET", "/v1/iot-service/api/user/device/version", 200,
        R"({"devices":[{"dev_id":"D1","firmware":[)"
        R"({"name":"beta-fw","status":"beta"},)"
        R"({"name":"rel-fw","status":"release"}],"ams":[)"
        R"({"ams_id":1,"firmware":[{"name":"b1","status":"beta"},)"
        R"({"name":"r1","status":"release"}]},)"
        R"({"firmware":[{"name":"r2","status":"release"}]}]}]})");
    {
        unsigned code = 0;
        std::string body;
        CHECK(bambu_network_get_printer_firmware(a, "D1", &code, &body) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(code == 200);
        CHECK(contains(body, "rel-fw"));
        CHECK(contains(body, "r1"));
        CHECK(contains(body, "r2"));
        CHECK(!contains(body, "beta-fw"));
        CHECK(!contains(body, "b1"));
    }
    mock.clear_overrides();

    // Null agent firmware envelope sanitizes the device id.
    {
        unsigned code = 0;
        std::string body;
        CHECK(bambu_network_get_printer_firmware(
                  nullptr, "D\"<x>!_", &code, &body) == BAMBU_NETWORK_SUCCESS);
        CHECK(code == 200);
        CHECK(contains(body, "\"dev_id\":\"Dx_\""));
    }

    // get_subtask_info paths without cloud calls and HTTP error bodies.
    {
        std::string tj = "dirty", body = "dirty";
        unsigned code = 9;
        CHECK(bambu_network_get_subtask_info(a, "0", &tj, &code, &body) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(tj.empty() && body.empty() && code == 0);
    }
    {
        std::string tj = "dirty", body = "dirty";
        unsigned code = 9;
        CHECK(bambu_network_get_subtask_info(a, "lan-missing", &tj, &code, &body) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(tj.empty() && body.empty());
    }
    {
        const std::string longbody(300, 'y');
        mock.override_response("GET", "/v1/iot-service/api/user/task/", 500, longbody);
        std::string tj = "dirty", body = "dirty";
        unsigned code = 9;
        CHECK(bambu_network_get_subtask_info(a, "123", &tj, &code, &body) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(code == 500 && body == longbody);
        mock.clear_overrides();
    }
    {
        mock.override_response("GET", "/v1/iot-service/api/user/task/", 500, "short");
        std::string tj = "dirty", body = "dirty";
        unsigned code = 9;
        CHECK(bambu_network_get_subtask_info(a, "123", &tj, &code, &body) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(code == 500 && body == "short");
    }
    mock.clear_overrides();

    // post_device_region HTTP error.
    {
        mock.override_response("POST", "/v1/user-service/device/region", 500, "bad");
        BBL::DeviceRegionParams p{};
        p.ClientType = "slicer";
        std::string body = "dirty";
        CHECK(bambu_network_post_device_region(a, p, &body) ==
              BAMBU_NETWORK_ERR_POST_DEVICE_REGION_FAILED);
        mock.clear_overrides();
    }

    // Camera URL with no agent/empty serial replies with an empty string.
    {
        bool called = false;
        std::string got = "dirty";
        CHECK(bambu_network_get_camera_url(
                  nullptr, "", [&](std::string u) { called = true; got = std::move(u); }) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(called && got.empty());
    }

    // Null-handle guards on lifecycle configuration exports.
    CHECK(bambu_network_set_config_dir(nullptr, dir) ==
          BAMBU_NETWORK_ERR_INVALID_HANDLE);
    CHECK(bambu_network_set_cert_file(nullptr, dir, "printer.cer") ==
          BAMBU_NETWORK_ERR_INVALID_HANDLE);
    CHECK(bambu_network_set_country_code(nullptr, "US") ==
          BAMBU_NETWORK_ERR_INVALID_HANDLE);

    bambu_network_destroy_agent(a);
    remove_dir(dir);

    // block_cloud agent: cloud session/subscriptions/tasks are no-ops.
    const std::string bdir =
        make_alt_dir("block", host, web_host, closed_port, "block_cloud = 1\n");
    void* b = make_alt_agent(bdir);
    CHECK(b != nullptr);
    if (b) {
        CHECK(bambu_network_connect_server(b) == BAMBU_NETWORK_SUCCESS);
        CHECK(bambu_network_add_subscribe(b, {"D"}) == BAMBU_NETWORK_SUCCESS);
        CHECK(bambu_network_del_subscribe(b, {"D"}) == BAMBU_NETWORK_SUCCESS);
        std::string body = "dirty";
        CHECK(bambu_network_get_user_tasks(b, q, &body) == BAMBU_NETWORK_SUCCESS);
        CHECK(contains(body, "\"hits\":[]"));
        body = "dirty";
        BBL::DeviceRegionParams p{};
        p.ClientType = "slicer";
        CHECK(bambu_network_post_device_region(b, p, &body) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(body.empty());
        CHECK(bambu_network_start(b) == BAMBU_NETWORK_SUCCESS);
        bambu_network_destroy_agent(b);
    }
    remove_dir(bdir);
}

static void test_alt_preset_paths(MockCloud& mock, const std::string& host,
                                  const std::string& web_host, int closed_port)
{
    const std::string dir = make_alt_dir("presets", host, web_host, closed_port);
    void* a = make_alt_agent(dir);
    CHECK(a != nullptr);
    if (!a) { remove_dir(dir); return; }

    // chk_fn=false stores a minimal metadata map instead of fetching details.
    {
        std::vector<int> progress;
        CHECK(bambu_network_get_setting_list2(
                  a, "2.7.0.2",
                  [](std::map<std::string, std::string>) { return false; },
                  [&](int p) { progress.push_back(p); },
                  [] { return false; }) == BAMBU_NETWORK_SUCCESS);
        CHECK(!progress.empty() && progress.back() == 100);
        std::map<std::string, std::map<std::string, std::string>> drained;
        CHECK(bambu_network_get_user_presets(a, &drained) == BAMBU_NETWORK_SUCCESS);
        CHECK(drained.find("Mock Print") != drained.end());
        if (drained.find("Mock Print") != drained.end()) {
            const auto& v = drained["Mock Print"];
            CHECK(v.find("base_id") != v.end() && v.at("base_id") == "GP124");
            CHECK(v.find("version") != v.end() && v.at("version") == "2.7.0.2");
            CHECK(v.find("user_id") != v.end() && v.at("user_id") == "1234567890");
        }
    }
    // Cancellation before any preset work.
    {
        CHECK(bambu_network_get_setting_list2(
                  a, "2.7.0.2", nullptr, nullptr, [] { return true; }) ==
              BAMBU_NETWORK_ERR_CANCELED);
    }
    // Catalogue failure and empty catalogue.
    mock.override_response("GET", "/v1/iot-service/api/slicer/setting?", 500, "err");
    {
        std::vector<int> progress;
        CHECK(bambu_network_get_setting_list(
                  a, "2.7.0.2", [&](int p) { progress.push_back(p); },
                  [] { return false; }) == BAMBU_NETWORK_ERR_GET_SETTING_LIST_FAILED);
        CHECK(!progress.empty() && progress.back() == 100);
    }
    mock.clear_overrides();
    mock.override_response("GET", "/v1/iot-service/api/slicer/setting?", 200, "{}");
    {
        std::vector<int> progress;
        CHECK(bambu_network_get_setting_list(
                  a, "2.7.0.2", [&](int p) { progress.push_back(p); },
                  [] { return false; }) == BAMBU_NETWORK_SUCCESS);
        CHECK(!progress.empty() && progress.back() == 100);
    }
    mock.clear_overrides();

    // Detail body missing metadata: sync injects type/name/id/version/
    // inherits/filament_id from the catalogue row.
    mock.override_response("GET", "/v1/iot-service/api/slicer/setting?", 200,
        R"({"message":"success","print":{"private":[{"setting_id":"P1",)"
        R"("name":"PrintInj","version":"1.0","base_id":"B","inherits":"Inh",)"
        R"("update_time":"2026-07-14 12:00:00"}]},"filament":{"private":[)"
        R"({"setting_id":"F1","name":"FilInj","version":"1.0","base_id":"B",)"
        R"("filament_id":"GFA","inherits":"InhF",)"
        R"("update_time":"2026-07-14 12:00:00"}]}})");
    mock.override_response("GET", "/v1/iot-service/api/slicer/setting/", 200,
                           R"({"setting":{"layer_height":"0.2"}})");
    {
        std::vector<int> progress;
        CHECK(bambu_network_get_setting_list2(
                  a, "2.7.0.2",
                  [](std::map<std::string, std::string>) { return true; },
                  [&](int p) { progress.push_back(p); },
                  [] { return false; }) == BAMBU_NETWORK_SUCCESS);
        std::map<std::string, std::map<std::string, std::string>> drained;
        CHECK(bambu_network_get_user_presets(a, &drained) == BAMBU_NETWORK_SUCCESS);
        CHECK(drained.find("PrintInj") != drained.end());
        CHECK(drained.find("FilInj") != drained.end());
        if (drained.find("PrintInj") != drained.end()) {
            const auto& v = drained["PrintInj"];
            CHECK(v.at("type") == "print");
            CHECK(v.at("setting_id") == "P1");
            CHECK(v.at("name") == "PrintInj");
            CHECK(v.at("version") == "1.0");
            CHECK(v.at("inherits") == "Inh");
        }
        if (drained.find("FilInj") != drained.end()) {
            const auto& v = drained["FilInj"];
            CHECK(v.at("type") == "filament");
            CHECK(v.at("filament_id") == "GFA");
            CHECK(v.at("inherits") == "InhF");
            CHECK(v.at("layer_height") == "0.2");
        }
    }
    mock.clear_overrides();

    // Create/update/delete HTTP failures.
    mock.override_response("POST", "/v1/iot-service/api/slicer/setting/", 500, "err");
    mock.override_response("POST", "/v1/iot-service/api/slicer/setting", 500, "err");
    {
        std::map<std::string, std::string> vals{{"type", "print"}};
        unsigned code = 0;
        CHECK(bambu_network_request_setting_id(a, "N", &vals, &code).empty());
        CHECK(code == 500);
    }
    mock.clear_overrides();
    mock.override_response("PATCH", "/v1/iot-service/api/slicer/setting/", 500, "err");
    mock.override_response("PATCH", "/v1/iot-service/api/slicer/setting", 500, "err");
    {
        std::map<std::string, std::string> vals{{"type", "print"}};
        unsigned code = 0;
        CHECK(bambu_network_put_setting(a, "P1", "N", &vals, &code) ==
              BAMBU_NETWORK_ERR_PUT_SETTING_FAILED);
        CHECK(code == 500);
    }
    mock.clear_overrides();
    mock.override_response("DELETE", "/v1/iot-service/api/slicer/setting/", 500, "err");
    mock.override_response("DELETE", "/v1/iot-service/api/slicer/setting", 500, "err");
    CHECK(bambu_network_delete_setting(a, "P1") == BAMBU_NETWORK_ERR_DEL_SETTING_FAILED);
    mock.clear_overrides();

    // Invalid handles.
    CHECK(bambu_network_get_setting_list(
              nullptr, "2.7.0.2", nullptr, nullptr) ==
          BAMBU_NETWORK_ERR_INVALID_HANDLE);
    {
        std::map<std::string, std::map<std::string, std::string>> drained{
            {"x", {{"y", "z"}}}};
        CHECK(bambu_network_get_user_presets(nullptr, &drained) ==
              BAMBU_NETWORK_ERR_INVALID_HANDLE);
        CHECK(drained.empty());
    }
    CHECK(bambu_network_request_setting_id(
              nullptr, "N", nullptr, nullptr).empty());
    CHECK(bambu_network_put_setting(
              nullptr, "P", "N", nullptr, nullptr) ==
          BAMBU_NETWORK_ERR_PUT_SETTING_FAILED);
    CHECK(bambu_network_delete_setting(nullptr, "P") ==
          BAMBU_NETWORK_ERR_INVALID_HANDLE);

    // get_full 400 (not found) and 500 (transport/HTTP error) branches.
    mock.override_response("GET", "/v1/iot-service/api/slicer/setting/", 400,
                           R"({"message":"missing","code":2})");
    CHECK(bambu_network_get_setting_list2(
              a, "2.7.0.2",
              [](std::map<std::string, std::string>) { return true; },
              nullptr, [] { return false; }) == BAMBU_NETWORK_SUCCESS);
    mock.clear_overrides();
    mock.override_response("GET", "/v1/iot-service/api/slicer/setting/", 500, "err");
    CHECK(bambu_network_get_setting_list2(
              a, "2.7.0.2",
              [](std::map<std::string, std::string>) { return true; },
              nullptr, [] { return false; }) == BAMBU_NETWORK_SUCCESS);
    mock.clear_overrides();

    // Typed scalar values in `setting` are flattened to strings; an invalid
    // update_time yields the sentinel unix timestamp.
    mock.override_response("GET", "/v1/iot-service/api/slicer/setting?", 200,
        R"({"message":"success","print":{"private":[{"setting_id":"S1",)"
        R"("name":"Scalar","version":"1","base_id":"B",)"
        R"("update_time":"2026-07-14 12:00:00"}]}})");
    mock.override_response("GET", "/v1/iot-service/api/slicer/setting/", 200,
        R"({"name":"Scalar","type":"print","setting_id":"S1","version":"1",)"
        R"("base_id":"B","update_time":"bad-date","setting":{)"
        R"("n":null,"b":true,"bf":false,"i":3,"f":1.5,"a":[1,2],"o":{"k":1}}})");
    {
        CHECK(bambu_network_get_setting_list2(
                  a, "2.7.0.2",
                  [](std::map<std::string, std::string>) { return true; },
                  nullptr, [] { return false; }) == BAMBU_NETWORK_SUCCESS);
        std::map<std::string, std::map<std::string, std::string>> drained;
        CHECK(bambu_network_get_user_presets(a, &drained) == BAMBU_NETWORK_SUCCESS);
        if (drained.find("Scalar") != drained.end()) {
            const auto& v = drained["Scalar"];
            CHECK(v.at("n").empty());
            CHECK(v.at("b") == "1");
            CHECK(v.at("bf") == "0");
            CHECK(v.at("i") == "3");
            CHECK(v.at("f") == "1.5");
            CHECK(v.at("a") == "[1,2]");
            CHECK(v.at("o") == R"({"k":1})");
            CHECK(v.at("updated_time") == "1");
        } else {
            CHECK(false);
        }
    }
    mock.clear_overrides();

    // create() copies server error codes into values_map and skips
    // metadata keys when building the setting body.
    {
        mock.override_response("POST", "/v1/iot-service/api/slicer/setting", 200,
                               R"({"code":5,"setting_id":"NEWID"})");
        std::map<std::string, std::string> vals{
            {"type", "print"}, {"version", "1"}, {"base_id", "B"},
            {"name", "N"}, {"setting_id", "S"}, {"user_id", "U"},
            {"public", "1"}, {"code", "0"}, {"layer_height", "0.2"}};
        unsigned code = 0;
        CHECK(bambu_network_request_setting_id(a, "N", &vals, &code) == "NEWID");
        CHECK(vals["code"] == "5");
        mock.clear_overrides();
        mock.override_response("POST", "/v1/iot-service/api/slicer/setting", 200,
                               R"({"code":"7","setting_id":"NEWID2"})");
        CHECK(bambu_network_request_setting_id(a, "N", &vals, &code) == "NEWID2");
        CHECK(vals["code"] == "7");
        mock.clear_overrides();
    }

    // Logged-out guards for list/get/create/update/delete.
    bambu_network_user_logout(a, false);
    CHECK(bambu_network_get_setting_list(a, "2.7.0.2", nullptr, nullptr) ==
          BAMBU_NETWORK_ERR_GET_SETTING_LIST_FAILED);
    {
        std::map<std::string, std::string> vals{{"type", "print"}};
        unsigned code = 0;
        CHECK(bambu_network_request_setting_id(a, "N", &vals, &code).empty());
        CHECK(bambu_network_put_setting(a, "P1", "N", &vals, &code) ==
              BAMBU_NETWORK_ERR_PUT_SETTING_FAILED);
        CHECK(bambu_network_delete_setting(a, "P1") ==
              BAMBU_NETWORK_ERR_DEL_SETTING_FAILED);
    }

    bambu_network_destroy_agent(a);
    remove_dir(dir);
}

static void test_alt_makerworld_and_bind(MockCloud& mock, const std::string& host,
                                         const std::string& web_host, int closed_port)
{
    const std::string dir = make_alt_dir("mw", host, web_host, closed_port);
    void* a = make_alt_agent(dir);
    CHECK(a != nullptr);
    if (!a) { remove_dir(dir); return; }

    // get_subtask: skip ids, HTTP/JSON failures, numeric modelId fallback.
    {
        BBLModelTask task;
        task.task_id = "";
        bool called = false;
        CHECK(bambu_network_get_subtask(a, &task, [&](BBLModelTask*) { called = true; }) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(called);
        called = false;
        task.task_id = "0";
        CHECK(bambu_network_get_subtask(a, &task, [&](BBLModelTask*) { called = true; }) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(called);
        called = false;
        task.task_id = "lan-abc";
        CHECK(bambu_network_get_subtask(a, &task, [&](BBLModelTask*) { called = true; }) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(called);
        CHECK(bambu_network_get_subtask(a, nullptr, nullptr) == BAMBU_NETWORK_SUCCESS);
    }
    auto subtask_call = [&](const char* id, bool& called) -> int {
        BBLModelTask task;
        task.task_id = id;
        called = false;
        return bambu_network_get_subtask(
            a, &task, [&](BBLModelTask*) { called = true; });
    };
    {
        bool called = true;
        mock.override_response("GET", "/v1/iot-service/api/user/task/", 500, "err");
        CHECK(subtask_call("T1", called) == BAMBU_NETWORK_SUCCESS);
        CHECK(!called);
        mock.clear_overrides();
    }
    {
        bool called = true;
        mock.override_response("GET", "/v1/iot-service/api/user/task/", 200, "not json");
        CHECK(subtask_call("T2", called) == BAMBU_NETWORK_SUCCESS);
        CHECK(!called);
        mock.clear_overrides();
    }
    {
        bool called = true;
        mock.override_response("GET", "/v1/iot-service/api/user/task/", 200, "{}");
        CHECK(subtask_call("T3", called) == BAMBU_NETWORK_SUCCESS);
        CHECK(!called);
        mock.clear_overrides();
    }
    {
        bool called = true;
        mock.override_response("GET", "/v1/user-service/my/task/", 500, "err");
        CHECK(subtask_call("T4", called) == BAMBU_NETWORK_SUCCESS);
        CHECK(!called);
        mock.clear_overrides();
    }
    {
        bool called = true;
        mock.override_response("GET", "/v1/user-service/my/task/", 200, "bad");
        CHECK(subtask_call("T5", called) == BAMBU_NETWORK_SUCCESS);
        CHECK(!called);
        mock.clear_overrides();
    }
    {
        mock.override_response("GET", "/v1/user-service/my/task/", 200,
            R"({"id":9,"designId":1,"instanceId":2,"profileId":3,"modelId":123,)"
            R"("designTitle":"T","title":"P"})");
        BBLModelTask task;
        task.task_id = "T6";
        bool called = false;
        CHECK(bambu_network_get_subtask(
                  a, &task, [&](BBLModelTask*) { called = true; }) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(called);
        CHECK(task.model_id == "123");
        mock.clear_overrides();
    }

    // MakerWorld detail URL falls back to the CN host when ticket minting
    // fails; US keeps makerworld.com.
    bambu_network_set_country_code(a, "CN");
    mock.override_response("GET", "/v1/user-service/user/ticket", 500, "err");
    {
        std::string url = "dirty";
        CHECK(bambu_network_get_model_mall_detail_url(a, &url, "MW42") ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(url == "https://makerworld.com.cn/models/MW42");
    }
    mock.clear_overrides();
    bambu_network_set_country_code(a, "US");

    // request_bind_ticket extraction variants and failures.
    // First GET user/ticket scripted, POST uses canned success.
    mock.override_response("GET", "/v1/user-service/user/ticket", 200,
                           R"({"data":{"bind_ticket":"BT"}})");
    {
        std::string ticket = "dirty";
        CHECK(bambu_network_request_bind_ticket(a, &ticket) == BAMBU_NETWORK_SUCCESS);
        CHECK(ticket == "BT");
    }
    mock.clear_overrides();
    mock.override_response("GET", "/v1/user-service/user/ticket", 200,
                           R"({"data":{"ticket":"DT"}})");
    {
        std::string ticket = "dirty";
        CHECK(bambu_network_request_bind_ticket(a, &ticket) == BAMBU_NETWORK_SUCCESS);
        CHECK(ticket == "DT");
    }
    mock.clear_overrides();
    mock.override_response("GET", "/v1/user-service/user/ticket", 200, "{}");
    {
        std::string ticket = "dirty";
        CHECK(bambu_network_request_bind_ticket(a, &ticket) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(ticket.empty());
    }
    mock.clear_overrides();
    mock.override_response("GET", "/v1/user-service/user/ticket", 200, "not json");
    {
        std::string ticket = "dirty";
        CHECK(bambu_network_request_bind_ticket(a, &ticket) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
    }
    mock.clear_overrides();
    mock.override_response("GET", "/v1/user-service/user/ticket", 500, "err");
    {
        std::string ticket = "dirty";
        CHECK(bambu_network_request_bind_ticket(a, &ticket) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
    }
    mock.clear_overrides();
    mock.override_response("GET", "/v1/user-service/user/ticket", 200,
                           R"({"ticket":"T2"})");
    mock.override_response("POST", "/v1/user-service/my/ticket/", 500, "err");
    {
        std::string ticket = "dirty";
        CHECK(bambu_network_request_bind_ticket(a, &ticket) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
    }
    mock.clear_overrides();

    // Rating and preference HTTP failure/stub paths.
    {
        unsigned code = 0;
        std::string err;
        mock.override_response("PUT", "/v1/comment-service/rating/", 500, "");
        CHECK(bambu_network_put_model_mall_rating(
                  a, 5, 5, "good", {}, code, err) == BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(err == "HTTP 500");
        mock.clear_overrides();
        mock.override_response("PUT", "/v1/comment-service/rating/", 400, "badbody");
        CHECK(bambu_network_put_model_mall_rating(
                  a, 5, 5, "good", {}, code, err) == BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(err == "badbody");
        mock.clear_overrides();
    }
    {
        unsigned code = 0;
        std::string err, res;
        mock.override_response("GET", "/v1/comment-service/rating/inst/", 404, "");
        CHECK(bambu_network_get_model_mall_rating(a, 5, res, code, err) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(err == "HTTP 404");
        mock.clear_overrides();
        mock.override_response("GET", "/v1/comment-service/rating/inst/", 404, "nf");
        CHECK(bambu_network_get_model_mall_rating(a, 5, res, code, err) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(err == "nf");
        mock.clear_overrides();
    }
    {
        bool called = false;
        std::string got = "dirty";
        CHECK(bambu_network_get_mw_user_preference(nullptr, [&](std::string s) {
                  called = true; got = std::move(s);
              }) == BAMBU_NETWORK_SUCCESS);
        CHECK(called && contains(got, "recommendStatus"));
        CHECK(bambu_network_get_mw_user_preference(nullptr, nullptr) ==
              BAMBU_NETWORK_SUCCESS);
    }
    {
        bool called = false;
        std::string got = "dirty";
        CHECK(bambu_network_get_mw_user_preference(a, [&](std::string s) {
                  called = true; got = std::move(s);
              }) == BAMBU_NETWORK_SUCCESS);
        CHECK(called && contains(got, "recommendStatus"));
    }
    mock.override_response("GET", "/v1/design-user-service/my/preference", 500, "err");
    {
        std::string got = "dirty";
        CHECK(bambu_network_get_mw_user_preference(a, [&](std::string s) {
                  got = std::move(s);
              }) == BAMBU_NETWORK_SUCCESS);
        CHECK(contains(got, "recommendStatus"));
    }
    mock.clear_overrides();
    mock.override_response("GET", "/v1/design-user-service/my/preference", 200, "{}");
    {
        std::string got = "dirty";
        CHECK(bambu_network_get_mw_user_preference(a, [&](std::string s) {
                  got = std::move(s);
              }) == BAMBU_NETWORK_SUCCESS);
        CHECK(contains(got, "recommendStatus"));
    }
    mock.clear_overrides();
    {
        std::string got = "dirty";
        CHECK(bambu_network_get_mw_user_4ulist(nullptr, 1, 5, [&](std::string s) {
                  got = std::move(s);
              }) == BAMBU_NETWORK_SUCCESS);
        CHECK(contains(got, "hits"));
        CHECK(bambu_network_get_mw_user_4ulist(nullptr, 1, 5, nullptr) ==
              BAMBU_NETWORK_SUCCESS);
    }
    mock.override_response("GET", "/v1/design-service/my/design/recommend", 500, "err");
    {
        std::string got = "dirty";
        CHECK(bambu_network_get_mw_user_4ulist(a, 1, 5, [&](std::string s) {
                  got = std::move(s);
              }) == BAMBU_NETWORK_SUCCESS);
        CHECK(contains(got, "hits"));
    }
    mock.clear_overrides();

    // OSS config fallback and failure; rating picture error branches.
    mock.override_response("GET", "/v1/user-service/my/ossconfig", 500, "err");
    std::string oss_config;
    {
        unsigned code = 0;
        std::string err;
        CHECK(bambu_network_get_oss_config(a, oss_config, "US", code, err) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(contains(oss_config, "accessKeyId"));
    }
    mock.clear_overrides();
    mock.override_response("GET", "/v1/user-service/my/ossconfig", 500, "err");
    mock.override_response("GET", "/v1/user-service/my/s3config", 500, "err");
    {
        unsigned code = 0;
        std::string err, cfg = "dirty";
        CHECK(bambu_network_get_oss_config(a, cfg, "US", code, err) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(err == "oss config unavailable");
        CHECK(cfg.empty());
    }
    mock.clear_overrides();
    {
        unsigned code = 0;
        std::string err, cfg = "bad", pic = "x";
        CHECK(bambu_network_put_rating_picture_oss(
                  a, cfg, pic, "MW", 1, code, err) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(err == "bad oss config");
    }
    {
        unsigned code = 0;
        std::string err;
        std::string pic = (std::filesystem::path(dir) / "missing-pic.jpg").string();
        CHECK(bambu_network_put_rating_picture_oss(
                  a, oss_config, pic, "MW", 1, code, err) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(contains(err, "cannot open picture"));
    }
    const std::string empty_pic =
        (std::filesystem::path(dir) / "empty-pic.jpg").string();
    {
        std::ofstream f(empty_pic);
    }
    {
        unsigned code = 0;
        std::string err;
        std::string pic = empty_pic;
        CHECK(bambu_network_put_rating_picture_oss(
                  a, oss_config, pic, "MW", 1, code, err) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(err == "empty picture");
    }
    const std::string real_pic =
        (std::filesystem::path(dir) / "mock-pic.jpg").string();
    {
        std::ofstream f(real_pic, std::ios::binary);
        f << "jpeg-bytes";
    }
    {
        unsigned code = 0;
        std::string err, cfg = R"({"endpoint":"no-scheme","accessKeyId":"AK","accessKeySecret":"SK"})";
        std::string pic = real_pic;
        CHECK(bambu_network_put_rating_picture_oss(
                  a, cfg, pic, "MW", 1, code, err) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(err == "bad oss endpoint");
    }
    {
        unsigned code = 0;
        std::string err, cfg = R"({"endpoint":"http://127.0.0.1:1","accessKeyId":"AK","accessKeySecret":"SK"})";
        std::string pic = real_pic;
        CHECK(bambu_network_put_rating_picture_oss(
                  a, cfg, pic, "MW", 1, code, err) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(!err.empty());
    }
    mock.override_response("PUT", "/rating/", 500, "nope");
    {
        unsigned code = 0;
        std::string err;
        std::string pic = real_pic;
        CHECK(bambu_network_put_rating_picture_oss(
                  a, oss_config, pic, "MW", 1, code, err) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(err == "oss PUT HTTP 500");
    }
    mock.clear_overrides();
    {
        // Endpoint containing "aliyuncs.com" selects the Aliyun signer; the
        // request still targets the loopback mock through the base URL.
        unsigned code = 0;
        std::string err;
        std::string cfg =
            R"({"endpoint":"http://127.0.0.1:)" + std::to_string(mock.port()) +
            R"(/aliyuncs.com","accessKeyId":"AK","accessKeySecret":"SK",)"
            R"("bucketName":"b","region":"cn-hangzhou"})";
        std::string pic = real_pic;
        CHECK(bambu_network_put_rating_picture_oss(
                  a, cfg, pic, "MW123", 789, code, err) == BAMBU_NETWORK_SUCCESS);
        CHECK(pic == "rating/MW123/789/mock-pic.jpg");
    }

    // Bind helpers: HTTP error paths and request_web_sso_ticket fallbacks.
    {
        unsigned code = 0;
        std::string body = "dirty";
        CHECK(bambu_network_query_bind_status(a, {"D2"}, &code, &body) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(code == 200);
    }
    mock.override_response("GET", "/v1/iot-service/api/user/bind_list", 500, "err");
    {
        unsigned code = 0;
        std::string body = "dirty";
        CHECK(bambu_network_query_bind_status(a, {"D2"}, &code, &body) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(code == 500 && body == "err");
    }
    mock.clear_overrides();

    mock.override_response("PATCH", "/v1/iot-service/api/user/device/info", 500, "err");
    CHECK(bambu_network_modify_printer_name(a, "D2", "N") ==
          BAMBU_NETWORK_ERR_MODIFY_PRINTER_NAME_FAILED);
    mock.clear_overrides();
    mock.override_response("PATCH", "/v1/iot-service/api/user/device/info", 200, "{}");
    CHECK(bambu_network_modify_printer_name(a, "D2", "N") ==
          BAMBU_NETWORK_ERR_MODIFY_PRINTER_NAME_FAILED);
    mock.clear_overrides();

    mock.override_response("DELETE", "/v1/iot-service/api/user/bind", 500, "err");
    CHECK(bambu_network_unbind(a, "D2") == BAMBU_NETWORK_ERR_UNBIND_FAILED);
    mock.clear_overrides();
    mock.override_response("DELETE", "/v1/iot-service/api/user/bind", 200, "{}");
    CHECK(bambu_network_unbind(a, "D2") == BAMBU_NETWORK_ERR_UNBIND_FAILED);
    mock.clear_overrides();

    // ping_bind response shapes covering http_json_success branches.
    struct PingCase { int status; const char* body; bool ok; };
    const PingCase pcases[] = {
        {204, "", true},
        {200, R"({"code":0})", true},
        {200, R"({"code":"0"})", true},
        {200, R"({"devices":[]})", true},
        {200, R"({"deviceId":"x"})", true},
        {200, "{}", false},
        {200, "not json", true},
        {201, "not json", false},
        {500, "err", false},
    };
    for (const auto& pc : pcases) {
        mock.clear_overrides();
        mock.override_response("POST", "/v1/user-service/my/pincode/", pc.status, pc.body);
        if (pc.ok) {
            CHECK(bambu_network_ping_bind(a, "123456") == BAMBU_NETWORK_SUCCESS);
        } else {
            CHECK(bambu_network_ping_bind(a, "123456") ==
                  BAMBU_NETWORK_ERR_BIND_FAILED);
        }
    }
    mock.clear_overrides();

    // bind over a loopback :3000 server (mock printer login handshake).
    if (loopback_port_open(3000, 200)) {
        note("bind loopback tests skipped: 127.0.0.1:3000 is open");
    } else {
        {
            BindTcpServer srv({
                R"({"login":{"command":"login_report","status":"wait_auth","ticket":"T1"}})",
                R"({"login":{"command":"login_report","status":"SUCCESS"}})",
            });
            CHECK(srv.ok());
            std::vector<std::pair<int, int>> stages;
            std::string info;
            BBL::OnUpdateStatusFn upd = [&](int s, int c, std::string m) {
                stages.emplace_back(s, c);
                info = std::move(m);
            };
            CHECK(bambu_network_bind(a, "127.0.0.1", "D2", "H2D", "secure",
                                     "UTC", false, upd) == BAMBU_NETWORK_SUCCESS);
            CHECK(!stages.empty() &&
                  stages.back().first == static_cast<int>(BBL::LoginStageFinished) &&
                  stages.back().second == 0);
        }
        {
            BindTcpServer srv({
                R"({"login":{"command":"login_report","status":"wait_auth","ticket":"T2"}})",
                R"({"login":{"command":"login_report","status":"SUCCESS"}})",
            });
            CHECK(srv.ok());
            mock.override_response("GET", "/v1/user-service/my/ticket/", 500, "err");
            std::vector<std::pair<int, int>> stages;
            BBL::OnUpdateStatusFn upd = [&](int s, int c, std::string) {
                stages.emplace_back(s, c);
            };
            CHECK(bambu_network_bind(a, "127.0.0.1", "D2", "H2D", "secure",
                                     "UTC", false, upd) ==
                  BAMBU_NETWORK_ERR_BIND_GET_CLOUD_TICKET_TIMEOUT);
            mock.clear_overrides();
        }
        {
            BindTcpServer srv({
                R"({"login":{"command":"login_report","status":"wait_auth","ticket":"T3"}})",
                R"({"login":{"command":"login_report","status":"SUCCESS"}})",
            });
            CHECK(srv.ok());
            mock.override_response("POST", "/v1/user-service/my/ticket/", 500, "err");
            CHECK(bambu_network_bind(a, "127.0.0.1", "D2", "H2D", "secure",
                                     "UTC", false, nullptr) ==
                  BAMBU_NETWORK_ERR_BIND_POST_TICKET_TO_CLOUD_FAILED);
            mock.clear_overrides();
        }
        {
            BindTcpServer srv({
                R"({"login":{"command":"login_report","status":"FAILURE",)"
                R"("reason":"{\"err_code\":1040}"}})",
            });
            CHECK(srv.ok());
            std::vector<std::pair<int, int>> stages;
            std::string info;
            BBL::OnUpdateStatusFn upd = [&](int s, int c, std::string m) {
                stages.emplace_back(s, c);
                info = std::move(m);
            };
            CHECK(bambu_network_bind(a, "127.0.0.1", "D2", "H2D", "secure",
                                     "UTC", false, upd) ==
                  BAMBU_NETWORK_ERR_BIND_ECODE_LOGIN_REPORT_FAILED);
            CHECK(!stages.empty() &&
                  stages.back().second ==
                      BAMBU_NETWORK_ERR_BIND_ECODE_LOGIN_REPORT_FAILED);
            CHECK(info == "1040");
        }
        {
            BindTcpServer srv({
                R"({"login":{"command":"login_report","status":"FAILURE","reason":"denied"}})",
            });
            CHECK(srv.ok());
            std::string info;
            BBL::OnUpdateStatusFn upd = [&](int, int, std::string m) {
                info = std::move(m);
            };
            CHECK(bambu_network_bind(a, "127.0.0.1", "D2", "H2D", "secure",
                                     "UTC", false, upd) ==
                  BAMBU_NETWORK_ERR_BIND_PARSE_LOGIN_REPORT_FAILED);
            CHECK(info == "denied");
        }
    }

    // Logged-out paths across the cloud/bind/camera helpers.
    bambu_network_user_logout(a, false);
    CHECK(!bambu_network_is_user_login(a));
    {
        unsigned code = 9;
        std::string body = "dirty";
        CHECK(bambu_network_get_user_print_info(a, &code, &body) ==
              BAMBU_NETWORK_ERR_GET_USER_PRINTINFO_FAILED);
        body = "dirty";
        CHECK(bambu_network_get_user_tasks(a, BBL::TaskQueryParams{}, &body) ==
              BAMBU_NETWORK_ERR_INVALID_HANDLE);
    }
    {
        std::string tj = "dirty", body = "dirty";
        unsigned code = 9;
        CHECK(bambu_network_get_subtask_info(a, "123", &tj, &code, &body) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(tj.empty() && body.empty());
    }
    {
        BBLModelTask task;
        task.task_id = "123";
        bool called = false;
        CHECK(bambu_network_get_subtask(
                  a, &task, [&](BBLModelTask*) { called = true; }) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(called);
    }
    {
        std::string got = "dirty";
        CHECK(bambu_network_get_mw_user_preference(a, [&](std::string s) {
                  got = std::move(s);
              }) == BAMBU_NETWORK_SUCCESS);
        CHECK(contains(got, "recommendStatus"));
        got = "dirty";
        CHECK(bambu_network_get_mw_user_4ulist(a, 1, 5, [&](std::string s) {
                  got = std::move(s);
              }) == BAMBU_NETWORK_SUCCESS);
        CHECK(contains(got, "hits"));
    }
    {
        unsigned code = 0;
        std::string err, cfg = "dirty";
        CHECK(bambu_network_get_oss_config(a, cfg, "US", code, err) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(err == "not logged in");
    }
    {
        unsigned code = 0;
        std::string err, res;
        CHECK(bambu_network_put_model_mall_rating(a, 5, 5, "c", {}, code, err) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(err == "not logged in");
        CHECK(bambu_network_get_model_mall_rating(a, 5, res, code, err) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(err == "not logged in");
    }
    CHECK(bambu_network_ping_bind(a, "1") == BAMBU_NETWORK_ERR_BIND_FAILED);
    {
        unsigned code = 0;
        std::string body;
        CHECK(bambu_network_query_bind_status(a, {"D"}, &code, &body) ==
              BAMBU_NETWORK_ERR_QUERY_BIND_INFO_FAILED);
    }
    CHECK(bambu_network_modify_printer_name(a, "D", "N") ==
          BAMBU_NETWORK_ERR_MODIFY_PRINTER_NAME_FAILED);
    CHECK(bambu_network_unbind(a, "D") == BAMBU_NETWORK_ERR_UNBIND_FAILED);
    {
        std::string ticket = "dirty";
        CHECK(bambu_network_request_bind_ticket(a, &ticket) ==
              BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(ticket.empty());
    }
    {
        std::vector<std::pair<int, int>> stages;
        BBL::OnUpdateStatusFn upd = [&](int s, int c, std::string) {
            stages.emplace_back(s, c);
        };
        CHECK(bambu_network_bind(a, "127.0.0.1", "D", "H2D", "secure",
                                 "UTC", false, upd) ==
              BAMBU_NETWORK_ERR_BIND_FAILED);
        CHECK(!stages.empty() &&
              stages.back().first == static_cast<int>(BBL::LoginStageFinished));
    }
    {
        struct Cam { std::mutex mu; std::condition_variable cv; bool called=false; std::string url; } cam;
        CHECK(bambu_network_get_camera_url(a, "D|01.00.00.00|tutk",
                  [&](std::string u) {
                      std::lock_guard<std::mutex> lk(cam.mu);
                      cam.called = true;
                      cam.url = std::move(u);
                      cam.cv.notify_all();
                  }) == BAMBU_NETWORK_SUCCESS);
        std::unique_lock<std::mutex> lk(cam.mu);
        CHECK(cam.cv.wait_for(lk, std::chrono::milliseconds(3000),
                              [&] { return cam.called; }));
        CHECK(!cam.url.empty());
    }
    CHECK(obn_get_tutk_camera_url("D") == nullptr);
    CHECK(obn_get_lan_camera_url("D") == nullptr);

    bambu_network_destroy_agent(a);
    // No active agent: private camera helpers return nullptr.
    CHECK(obn_get_tutk_camera_url("D") == nullptr);
    CHECK(obn_get_lan_camera_url("D") == nullptr);
    remove_dir(dir);
}

static void test_alt_print_paths(MockCloud& mock, const std::string& host,
                                 const std::string& web_host, int closed_port)
{
    struct UpdRec {
        std::vector<std::pair<int, int>> stages;
        std::vector<std::string> infos;
        BBL::OnUpdateStatusFn fn() {
            return [this](int s, int c, std::string info) {
                stages.emplace_back(s, c);
                infos.push_back(std::move(info));
            };
        }
    };
    auto base_params = [](const std::string& dir, const char* missing_name) {
        BBL::PrintParams p{};
        p.dev_id = "DEV1";
        p.dev_ip = "127.0.0.1";
        p.password = "access";
        p.username = "bblp";
        p.filename = (std::filesystem::path(dir) / missing_name).string();
        p.project_name = "Proj";
        p.task_name = "Task";
        p.plate_index = 1;
        p.connection_type = "lan";
        p.comments = "";
        return p;
    };

    // try_lan_first: Local fails on a missing file, falls back to Cloud, which
    // fails md5. The held first-attempt error goes through the attempt wrapper.
    {
        const std::string dir = make_alt_dir("print_try", host, web_host,
                                             closed_port, "cloud_print = try_lan_first\n");
        void* a = make_alt_agent(dir);
        CHECK(a != nullptr);
        if (a) {
            UpdRec u;
            BBL::PrintParams p = base_params(dir, "missing.3mf");
            const size_t before = mock.request_count();
            CHECK(bambu_network_start_print(a, p, u.fn(), {}, BBL::OnWaitFn{}) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_CHECK_MD5_FAILED);
            CHECK(!u.stages.empty());
            CHECK(mock.request_count() == before);   // md5 failure precedes HTTP
            bambu_network_destroy_agent(a);
        }
        remove_dir(dir);
    }
    // Cancellation stops the fallback chain after the first route.
    {
        const std::string dir = make_alt_dir("print_cancel", host, web_host,
                                             closed_port, "cloud_print = try_lan_first\n");
        void* a = make_alt_agent(dir);
        CHECK(a != nullptr);
        if (a) {
            UpdRec u;
            BBL::PrintParams p = base_params(dir, "missing.3mf");
            CHECK(bambu_network_start_print(a, p, u.fn(), [] { return true; },
                                            BBL::OnWaitFn{}) ==
                  BAMBU_NETWORK_ERR_CANCELED);
            bambu_network_destroy_agent(a);
        }
        remove_dir(dir);
    }
    // lan_only with comments that forbid LAN delivery refuses all routes and
    // reports the configured mode name.
    {
        const std::string dir = make_alt_dir("print_lan_refuse", host, web_host,
                                             closed_port, "cloud_print = lan_only\n");
        void* a = make_alt_agent(dir);
        CHECK(a != nullptr);
        if (a) {
            UpdRec u;
            BBL::PrintParams p = base_params(dir, "missing.3mf");
            p.comments = "no_ip";
            CHECK(bambu_network_start_print(a, p, u.fn(), {}, BBL::OnWaitFn{}) ==
                  BAMBU_NETWORK_ERR_INVALID_HANDLE);
            CHECK(!u.infos.empty() &&
                  contains(u.infos.back(), "cloud_print=lan_only"));
            bambu_network_destroy_agent(a);
        }
        remove_dir(dir);
    }
    // cloud_for_makerworld_only with an unreadable file uses origin_model_id:
    // present -> CloudOnly; unset -> LanOnly refused by the bad comment.
    {
        const std::string dir = make_alt_dir("print_mw_cn", host, web_host,
                                             closed_port,
                                             "cloud_print = cloud_for_makerworld_only\n");
        void* a = make_alt_agent(dir);
        CHECK(a != nullptr);
        if (a) {
            UpdRec u;
            BBL::PrintParams p = base_params(dir, "missing.3mf");
            p.origin_model_id = "MW42";
            p.comments = "no_ip";
            CHECK(bambu_network_start_print(a, p, u.fn(), {}, BBL::OnWaitFn{}) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_CHECK_MD5_FAILED);
        }
        {
            UpdRec u;
            BBL::PrintParams p = base_params(dir, "missing.3mf");
            p.comments = "no_ip";
            CHECK(bambu_network_start_print(a, p, u.fn(), {}, BBL::OnWaitFn{}) ==
                  BAMBU_NETWORK_ERR_INVALID_HANDLE);
            CHECK(!u.infos.empty() &&
                  contains(u.infos.back(), "cloud_print=cloud_for_makerworld_only"));
        }
        bambu_network_destroy_agent(a);
        remove_dir(dir);
    }
    // cloud_only: LanRecord route fails early (no LAN credentials), then the
    // Cloud fallback reaches create_project through the mock and fails on its
    // incomplete default response.
    {
        const std::string dir = make_alt_dir("print_cloud_only", host, web_host,
                                             closed_port, "cloud_print = cloud_only\n");
        void* a = make_alt_agent(dir);
        CHECK(a != nullptr);
        if (a) {
            std::ofstream pf((std::filesystem::path(dir) / "present.3mf").string(),
                             std::ios::binary);
            pf << "three-mf";
            pf.close();
            UpdRec u;
            BBL::PrintParams p = base_params(dir, "present.3mf");
            p.dev_ip.clear();
            p.password.clear();
            CHECK(bambu_network_start_print(a, p, u.fn(), {}, BBL::OnWaitFn{}) ==
                  BAMBU_NETWORK_ERR_PRINT_WR_REQUEST_PROJECT_ID_FAILED);
        }
        bambu_network_destroy_agent(a);
        remove_dir(dir);
    }
    // start_local_print_with_record entry uses a single Local route.
    {
        const std::string dir = make_alt_dir("print_with_record", host, web_host,
                                             closed_port, "cloud_print = lan_only\n");
        void* a = make_alt_agent(dir);
        CHECK(a != nullptr);
        if (a) {
            BBL::PrintParams p = base_params(dir, "missing.3mf");
            p.dev_ip.clear();
            p.password.clear();
            CHECK(bambu_network_start_local_print_with_record(
                      a, p, nullptr, nullptr, BBL::OnWaitFn{}) ==
                  BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
            bambu_network_destroy_agent(a);
        }
        remove_dir(dir);
    }
    // start_send_gcode_to_sdcard error paths.
    {
        const std::string dir = make_alt_dir("print_sg", host, web_host, closed_port);
        void* a = make_alt_agent(dir);
        CHECK(a != nullptr);
        if (a) {
            UpdRec u;
            BBL::PrintParams p = base_params(dir, "missing.3mf");
            p.dev_ip.clear();
            p.password.clear();
            CHECK(bambu_network_start_send_gcode_to_sdcard(
                      a, p, u.fn(), {}, BBL::OnWaitFn{}) ==
                  BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
            p = base_params(dir, "missing.3mf");
            p.project_name.clear();
            p.task_name.clear();
            CHECK(bambu_network_start_send_gcode_to_sdcard(
                      a, p, u.fn(), {}, BBL::OnWaitFn{}) ==
                  BAMBU_NETWORK_ERR_PRINT_SG_UPLOAD_FTP_FAILED);
            p = base_params(dir, "missing.3mf");
            p.project_name = "Job";
            CHECK(bambu_network_start_send_gcode_to_sdcard(
                      a, p, u.fn(), {}, BBL::OnWaitFn{}) ==
                  BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
            CHECK(!u.stages.empty());
            bambu_network_destroy_agent(a);
        }
        remove_dir(dir);
    }
    // start_local_print error paths and the brtc (:6000) upload branch.
    {
        const std::string dir = make_alt_dir("print_local", host, web_host, closed_port);
        void* a = make_alt_agent(dir);
        CHECK(a != nullptr);
        if (a) {
            UpdRec u;
            BBL::PrintParams p = base_params(dir, "missing.3mf");
            p.dev_ip.clear();
            p.password.clear();
            CHECK(bambu_network_start_local_print(a, p, u.fn(), {}) ==
                  BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
            p = base_params(dir, "missing.3mf");
            p.filename.clear();
            CHECK(bambu_network_start_local_print(a, p, u.fn(), {}) ==
                  BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
            p = base_params(dir, "missing.3mf");
            CHECK(bambu_network_start_local_print(a, p, u.fn(), [] { return true; }) ==
                  BAMBU_NETWORK_ERR_CANCELED);
            p = base_params(dir, "missing.3mf");
            CHECK(bambu_network_start_local_print(a, p, u.fn(), {}) ==
                  BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
            if (!loopback_port_open(6000, 200)) {
                p = base_params(dir, "missing.3mf");
                p.try_emmc_print = true;
                CHECK(bambu_network_start_local_print(a, p, u.fn(), {}) ==
                      BAMBU_NETWORK_ERR_PRINT_LP_UPLOAD_FTP_FAILED);
            } else {
                note("local_print brtc branch skipped: 127.0.0.1:6000 is open");
            }
            bambu_network_destroy_agent(a);
        }
        remove_dir(dir);
    }
    // start_sdcard_print error paths, cancellation and publish failure.
    {
        const std::string dir = make_alt_dir("print_sd", host, web_host, closed_port);
        void* a = make_alt_agent(dir);
        CHECK(a != nullptr);
        if (a) {
            UpdRec u;
            BBL::PrintParams p = base_params(dir, "missing.3mf");
            p.dev_id.clear();
            CHECK(bambu_network_start_sdcard_print(a, p, u.fn(), {}) ==
                  BAMBU_NETWORK_ERR_CONNECTION_TO_PRINTER_FAILED);
            p = base_params(dir, "missing.3mf");
            p.dst_file.clear();
            CHECK(bambu_network_start_sdcard_print(a, p, u.fn(), {}) ==
                  BAMBU_NETWORK_ERR_FILE_NOT_EXIST);
            p = base_params(dir, "missing.3mf");
            p.dst_file = "/sdcard/JOB.gcode.3mf";
            CHECK(bambu_network_start_sdcard_print(a, p, u.fn(), [] { return true; }) ==
                  BAMBU_NETWORK_ERR_CANCELED);
            p = base_params(dir, "missing.3mf");
            p.dst_file = "/sdcard/JOB.gcode.3mf";
            CHECK(bambu_network_start_sdcard_print(a, p, u.fn(), {}) ==
                  BAMBU_NETWORK_ERR_PRINT_LP_PUBLISH_MSG_FAILED);
            CHECK(!u.stages.empty());
            bambu_network_destroy_agent(a);
        }
        remove_dir(dir);
    }
}

static void test_alt_filament_paths(MockCloud& mock, const std::string& host,
                                    const std::string& web_host, int closed_port)
{
    const std::string dir = make_alt_dir("filament", host, web_host, closed_port);
    void* a = make_alt_agent(dir);
    CHECK(a != nullptr);
    if (!a) { remove_dir(dir); return; }

    // Query/body serialization with populated fields and special characters.
    {
        BBL::FilamentQueryParams q{};
        q.offset = 5;
        q.limit = 10;
        q.category = "cat";
        q.status = "in_use";
        q.spool_id = "1,2";
        q.rfid = "RF&ID";
        std::string body = "dirty";
        CHECK(bambu_network_get_filament_spools(a, q, &body) == BAMBU_NETWORK_SUCCESS);
        CHECK(!body.empty());
    }
    {
        BBL::FilamentDeleteParams d{};
        d.ids = {"1", "2"};
        d.rfids = {"A", std::string("q\"b\\n\n\rt\t") + std::string(1, '\x01')};
        std::string body = "dirty";
        CHECK(bambu_network_delete_filament_spools(a, d, &body) ==
              BAMBU_NETWORK_SUCCESS);
    }
    {
        BBL::AmsSyncParams p{};
        p.devId = "DEV1";
        BBL::AmsSyncItem item;
        item.RFID = "RFID";
        item.filamentVendor = "V";
        item.filamentType = "PLA";
        item.filamentName = "Name\"x\n";
        item.filamentId = "GFA";
        item.color = "0xFFFFFFFF";
        item.colors = {"#FFFFFF", "#000000"};
        item.amsSn = "AMS1";
        item.slotId = "0";
        item.note = "note\\";
        p.items.push_back(item);
        std::string body = "dirty";
        CHECK(bambu_network_sync_ams_filaments(a, p, &body) == BAMBU_NETWORK_SUCCESS);
    }
    {
        BBL::SlotMappingsSyncParams p{};
        p.devId = "DEV1";
        BBL::SlotMappingItem m;
        m.amsSn = "AMS1";
        m.slotId = "0";
        m.spoolId = 1;
        m.rfid = "RFID";
        m.amsId = 0;
        m.amsType = 0;
        p.mappings.push_back(m);
        std::string body = "dirty";
        CHECK(bambu_network_sync_slot_mappings(a, p, &body) == BAMBU_NETWORK_SUCCESS);
    }
    {
        BBL::SoftMatchPendingParams p{};
        p.devId = "DEV1";
        p.amsSn = "AMS&1";
        std::string body = "dirty";
        CHECK(bambu_network_get_soft_match_pending(a, p, &body) ==
              BAMBU_NETWORK_SUCCESS);
        BBL::SoftMatchPendingActionParams ap{};
        ap.action = "accept";
        ap.spoolId = 10;
        body = "dirty";
        CHECK(bambu_network_post_soft_match_pending(a, ap, &body) ==
              BAMBU_NETWORK_SUCCESS);
    }

    // HTTP failures for every filament endpoint.
    mock.override_response("GET", "/v1/design-user-service/my/filament/v2", 500, "err");
    {
        std::string body = "dirty";
        CHECK(bambu_network_get_filament_spools(a, BBL::FilamentQueryParams{}, &body) ==
              BAMBU_NETWORK_ERR_GET_FILAMENTS_FAILED);
    }
    mock.clear_overrides();
    mock.override_response("POST", "/v1/design-user-service/my/filament/v2", 500, "err");
    {
        std::string body = "dirty";
        CHECK(bambu_network_create_filament_spool(a, "{}", &body) ==
              BAMBU_NETWORK_ERR_CREATE_FILAMENT_FAILED);
    }
    mock.clear_overrides();
    mock.override_response("PUT", "/v1/design-user-service/my/filament/v2", 500, "err");
    {
        std::string body = "dirty";
        CHECK(bambu_network_update_filament_spool(a, "SP1", "{}", &body) ==
              BAMBU_NETWORK_ERR_UPDATE_FILAMENT_FAILED);
    }
    mock.clear_overrides();
    mock.override_response("DELETE", "/v1/design-user-service/my/filament/v2", 500, "err");
    {
        BBL::FilamentDeleteParams d{};
        d.rfids = {"R"};
        std::string body = "dirty";
        CHECK(bambu_network_delete_filament_spools(a, d, &body) ==
              BAMBU_NETWORK_ERR_DELETE_FILAMENT_FAILED);
    }
    mock.clear_overrides();
    {
        BBL::FilamentDeleteParams empty;
        std::string body = "dirty";
        CHECK(bambu_network_delete_filament_spools(a, empty, &body) ==
              BAMBU_NETWORK_ERR_DELETE_FILAMENT_FAILED);
    }
    mock.override_response("GET", "/v1/design-user-service/filament/config", 500, "err");
    {
        std::string body = "dirty";
        CHECK(bambu_network_get_filament_config(a, &body) ==
              BAMBU_NETWORK_ERR_GET_FILAMENT_CONFIG_FAILED);
    }
    mock.clear_overrides();
    mock.override_response("POST", "/v1/design-user-service/my/filament/v2/ams/sync", 500, "err");
    {
        BBL::AmsSyncParams p{};
        p.devId = "DEV1";
        BBL::AmsSyncItem item;
        p.items.push_back(item);
        std::string body = "dirty";
        CHECK(bambu_network_sync_ams_filaments(a, p, &body) ==
              BAMBU_NETWORK_ERR_AMS_SYNC_FAILED);
        BBL::AmsSyncParams empty;
        CHECK(bambu_network_sync_ams_filaments(a, empty, &body) ==
              BAMBU_NETWORK_ERR_AMS_SYNC_FAILED);
    }
    mock.clear_overrides();
    mock.override_response("POST", "/v1/design-user-service/my/filament/v2/slot-mappings/sync", 500, "err");
    {
        BBL::SlotMappingsSyncParams p{};
        p.devId = "DEV1";
        BBL::SlotMappingItem m;
        m.amsSn = "AMS1";
        m.slotId = "0";
        p.mappings.push_back(m);
        std::string body = "dirty";
        CHECK(bambu_network_sync_slot_mappings(a, p, &body) ==
              BAMBU_NETWORK_ERR_SLOT_MAPPINGS_SYNC_FAILED);
        BBL::SlotMappingsSyncParams bad{};
        bad.devId = "DEV1";
        BBL::SlotMappingItem bm;
        bm.slotId = "0";   // amsSn empty -> malformed
        bad.mappings.push_back(bm);
        CHECK(bambu_network_sync_slot_mappings(a, bad, &body) ==
              BAMBU_NETWORK_ERR_SLOT_MAPPINGS_SYNC_FAILED);
    }
    mock.clear_overrides();
    mock.override_response("GET", "/v1/design-user-service/my/filament/v2/soft-match/pending", 500, "err");
    {
        BBL::SoftMatchPendingParams p{};
        p.devId = "DEV1";
        std::string body = "dirty";
        CHECK(bambu_network_get_soft_match_pending(a, p, &body) ==
              BAMBU_NETWORK_ERR_GET_SOFT_MATCH_PENDING_FAILED);
    }
    mock.clear_overrides();
    mock.override_response("POST", "/v1/design-user-service/my/filament/v2/soft-match/pending", 500, "err");
    {
        BBL::SoftMatchPendingActionParams ap{};
        ap.action = "accept";
        std::string body = "dirty";
        CHECK(bambu_network_post_soft_match_pending(a, ap, &body) ==
              BAMBU_NETWORK_ERR_POST_SOFT_MATCH_PENDING_FAILED);
    }
    mock.clear_overrides();

    // Logged-out branches for every filament entry point.
    bambu_network_user_logout(a, false);
    {
        std::string body = "dirty";
        CHECK(bambu_network_get_filament_spools(a, BBL::FilamentQueryParams{}, &body) ==
              BAMBU_NETWORK_ERR_GET_FILAMENTS_FAILED);
        CHECK(bambu_network_create_filament_spool(a, "{}", &body) ==
              BAMBU_NETWORK_ERR_CREATE_FILAMENT_FAILED);
        CHECK(bambu_network_update_filament_spool(a, "SP1", "{}", &body) ==
              BAMBU_NETWORK_ERR_UPDATE_FILAMENT_FAILED);
        BBL::FilamentDeleteParams d{};
        d.rfids = {"R"};
        CHECK(bambu_network_delete_filament_spools(a, d, &body) ==
              BAMBU_NETWORK_ERR_DELETE_FILAMENT_FAILED);
        CHECK(bambu_network_get_filament_config(a, &body) ==
              BAMBU_NETWORK_ERR_GET_FILAMENT_CONFIG_FAILED);
        BBL::AmsSyncParams p{};
        p.devId = "D";
        BBL::AmsSyncItem item;
        p.items.push_back(item);
        CHECK(bambu_network_sync_ams_filaments(a, p, &body) ==
              BAMBU_NETWORK_ERR_AMS_SYNC_FAILED);
        BBL::SlotMappingsSyncParams sm{};
        sm.devId = "D";
        BBL::SlotMappingItem m;
        m.amsSn = "AMS";
        m.slotId = "0";
        sm.mappings.push_back(m);
        CHECK(bambu_network_sync_slot_mappings(a, sm, &body) ==
              BAMBU_NETWORK_ERR_SLOT_MAPPINGS_SYNC_FAILED);
        BBL::SoftMatchPendingParams sp{};
        sp.devId = "D";
        CHECK(bambu_network_get_soft_match_pending(a, sp, &body) ==
              BAMBU_NETWORK_ERR_GET_SOFT_MATCH_PENDING_FAILED);
        BBL::SoftMatchPendingActionParams ap{};
        ap.action = "accept";
        CHECK(bambu_network_post_soft_match_pending(a, ap, &body) ==
              BAMBU_NETWORK_ERR_POST_SOFT_MATCH_PENDING_FAILED);
    }

    bambu_network_destroy_agent(a);
    remove_dir(dir);
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

int main()
{
#ifdef SIGPIPE
    std::signal(SIGPIPE, SIG_IGN);
#endif
    testnet::winsock_ready();

    MockCloud mock;
    if (!mock.ok()) {
        std::fprintf(stderr, "abi_surface: mock HTTP server failed to start\n");
        return 2;
    }
    ClosedLoopbackPort closed_mqtt;
    if (closed_mqtt.port() <= 0) {
        std::fprintf(stderr, "abi_surface: failed to reserve a closed port\n");
        return 2;
    }

    const std::string host = "http://127.0.0.1:" + std::to_string(mock.port());
    const std::string web_host = host + "/";

    const std::string dir =
        (std::filesystem::temp_directory_path() /
         ("obn_abi_surface_" + std::to_string(testnet::process_id()) + "_" +
          std::to_string(std::chrono::steady_clock::now()
                             .time_since_epoch()
                             .count())))
            .string();
    {
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        if (ec) {
            std::fprintf(stderr, "abi_surface: cannot create config dir %s\n",
                         dir.c_str());
            return 2;
        }
    }

    // obn.conf is read by create_agent(log_dir) and reloaded by set_config_dir.
    // API/web hosts target the in-test mock for both regions; the cloud MQTT
    // host is loopback and cloud_mqtt_port is bound-but-not-listening so the
    // cloud session cannot reach any real broker.
    {
        std::ofstream cf((std::filesystem::path(dir) / "obn.conf").string());
        cf << "log_level = off\n"
           << "log_stderr = 0\n"
           << "log_to_file = 0\n"
           << "cloud_global_api_host = " << host << "\n"
           << "cloud_global_web_host = " << web_host << "\n"
           << "cloud_global_mqtt_host = 127.0.0.1\n"
           << "cloud_cn_api_host = " << host << "\n"
           << "cloud_cn_web_host = " << web_host << "\n"
           << "cloud_cn_mqtt_host = 127.0.0.1\n"
           << "cloud_mqtt_port = " << closed_mqtt.port() << "\n"
           << "block_cloud = 0\n"
           << "stock_parity = 1\n"
           << "lan_tls_skip_verify = 0\n"
           << "force_ftps = 0\n";
    }
    // Source picture for put_rating_picture_oss.
    {
        std::ofstream pf(
            (std::filesystem::path(dir) / "mock_pic.jpg").string(),
            std::ios::binary);
        pf << "mock-jpeg-bytes";
    }

    // -----------------------------------------------------------------------
    // Agent creation and Studio-style handshake
    // -----------------------------------------------------------------------
    mark("bambu_network_create_agent");
    void* agent = bambu_network_create_agent(dir);
    CHECK(agent != nullptr);
    if (!agent) {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        return 1;
    }

    int user_login_calls = 0;
    int last_login_online = -1;
    int ssdp_msgs = 0;

    EXPECT_OK("bambu_network_set_on_ssdp_msg_fn",
              bambu_network_set_on_ssdp_msg_fn(agent, [&](std::string) { ++ssdp_msgs; }));
    EXPECT_OK("bambu_network_set_on_user_login_fn",
              bambu_network_set_on_user_login_fn(
                  agent, [&](int online, bool) { ++user_login_calls; last_login_online = online; }));
    EXPECT_OK("bambu_network_set_on_printer_connected_fn",
              bambu_network_set_on_printer_connected_fn(
                  agent, [](std::string) {}));
    EXPECT_OK("bambu_network_set_on_server_connected_fn",
              bambu_network_set_on_server_connected_fn(
                  agent, [](int, int) {}));
    EXPECT_OK("bambu_network_set_on_http_error_fn",
              bambu_network_set_on_http_error_fn(
                  agent, [](unsigned, std::string) {}));
    EXPECT_OK("bambu_network_set_get_country_code_fn",
              bambu_network_set_get_country_code_fn(
                  agent, []() -> std::string { return "US"; }));
    EXPECT_OK("bambu_network_set_on_subscribe_failure_fn",
              bambu_network_set_on_subscribe_failure_fn(
                  agent, [](std::string) {}));
    EXPECT_OK("bambu_network_set_on_message_fn",
              bambu_network_set_on_message_fn(agent, [](std::string, std::string) {}));
    EXPECT_OK("bambu_network_set_on_user_message_fn",
              bambu_network_set_on_user_message_fn(agent, [](std::string, std::string) {}));
    EXPECT_OK("bambu_network_set_on_local_connect_fn",
              bambu_network_set_on_local_connect_fn(
                  agent, [](int, std::string, std::string) {}));
    EXPECT_OK("bambu_network_set_on_local_message_fn",
              bambu_network_set_on_local_message_fn(agent, [](std::string, std::string) {}));
    EXPECT_OK("bambu_network_set_queue_on_main_fn",
              bambu_network_set_queue_on_main_fn(
                  agent, [](std::function<void()> fn) { if (fn) fn(); }));
    EXPECT_OK("bambu_network_set_server_callback",
              bambu_network_set_server_callback(
                  agent, [](std::string, int) {}));

    EXPECT_OK("bambu_network_set_config_dir",
              bambu_network_set_config_dir(agent, dir));
    EXPECT_OK("bambu_network_init_log", bambu_network_init_log(agent));
    EXPECT_OK("bambu_network_set_cert_file",
              bambu_network_set_cert_file(agent, dir, "printer.cer"));

    std::map<std::string, std::string> extra_headers = {
        {"X-BBL-Client-Name", "BambuStudio"},
        {"X-OBN-Abi-Surface", "1"},
    };
    EXPECT_OK("bambu_network_set_extra_http_header",
              bambu_network_set_extra_http_header(agent, extra_headers));
    EXPECT_OK("bambu_network_start", bambu_network_start(agent));
    EXPECT_OK("bambu_network_set_country_code",
              bambu_network_set_country_code(agent, "US"));

    // Pure/local queries before login.
    mark("bambu_network_get_version");
    const std::string version = bambu_network_get_version();
    CHECK(version.size() >= 8);
    CHECK(version.find('.') != std::string::npos);
    CHECK(contains(version, "02.09.02"));  // first-8 SLIC3R_VERSION prefix

    mark("bambu_network_check_debug_consistent");
    CHECK(bambu_network_check_debug_consistent(false) == true);
    CHECK(bambu_network_check_debug_consistent(true) == true);

    mark("bambu_network_is_user_login");
    CHECK(bambu_network_is_user_login(agent) == false);

    mark("bambu_network_get_user_selected_machine");
    CHECK(bambu_network_get_user_selected_machine(agent).empty());
    EXPECT_OK("bambu_network_set_user_selected_machine",
              bambu_network_set_user_selected_machine(agent, "MOCKDEV"));
    CHECK(bambu_network_get_user_selected_machine(agent) == "MOCKDEV");

    // Canonical Studio login envelope (shape B from Agent::apply_login_info).
    mark("bambu_network_change_user");
    const std::string login_envelope =
        R"({"data":{"token":"testtoken","refresh_token":"testrt",)"
        R"("expires_in":"31536000","refresh_expires_in":"31536000",)"
        R"("user":{"uid":"1234567890","name":"Test User","nickname":"Tester",)"
        R"("account":"test@example.com","avatar":"https://example.com/avatar.png"}}})";
    int rc_change = bambu_network_change_user(agent, login_envelope);
    CHECK(rc_change == BAMBU_NETWORK_SUCCESS);
    mark("bambu_network_is_user_login");
    CHECK(bambu_network_is_user_login(agent) == true);
    CHECK(user_login_calls >= 1);
    CHECK(last_login_online == 0);

    // Session getters.
    mark("bambu_network_get_user_id");
    CHECK(bambu_network_get_user_id(agent) == "1234567890");
    mark("bambu_network_get_user_name");
    CHECK(bambu_network_get_user_name(agent) == "test@example.com");
    mark("bambu_network_get_user_avatar");
    CHECK(bambu_network_get_user_avatar(agent) ==
          "https://example.com/avatar.png");
    mark("bambu_network_get_user_nickanme");
    CHECK(bambu_network_get_user_nickanme(agent) == "Test User");
    mark("bambu_network_get_user_info");
    {
        int uid_num = 0;
        const int rc = bambu_network_get_user_info(agent, &uid_num);
        CHECK(rc == -1);
        CHECK(uid_num == -1);
    }

    mark("bambu_network_get_bambulab_host");
    CHECK(bambu_network_get_bambulab_host(agent) == web_host);

    mark("bambu_network_build_login_cmd");
    {
        const std::string cmd = bambu_network_build_login_cmd(agent);
        CHECK(contains(cmd, "studio_userlogin"));
        CHECK(contains(cmd, R"("name":"Test User")"));
        CHECK(contains(cmd, R"("sequence_id":"10001")"));
        CHECK(!contains(cmd, "token"));
        CHECK(!contains(cmd, "refresh"));
    }
    mark("bambu_network_build_logout_cmd");
    {
        const std::string cmd = bambu_network_build_logout_cmd(agent);
        CHECK(cmd == R"({"command":"studio_useroffline","sequence_id":"10001"})");
    }
    mark("bambu_network_build_login_info");
    {
        const std::string cmd = bambu_network_build_login_info(agent);
        CHECK(contains(cmd, "studio_userlogin"));
        CHECK(!contains(cmd, "token"));
    }

    mark("bambu_network_get_studio_info_url");
    CHECK(bambu_network_get_studio_info_url(agent).empty());

    // -----------------------------------------------------------------------
    // Cloud session (loopback closed MQTT port)
    // -----------------------------------------------------------------------
    CALL_RC("bambu_network_connect_server", bambu_network_connect_server(agent));
    mark("bambu_network_is_server_connected");
    CHECK(bambu_network_is_server_connected(agent) == false);
    CALL_RC("bambu_network_refresh_connection",
            bambu_network_refresh_connection(agent));
    EXPECT_OK("bambu_network_start_subscribe",
              bambu_network_start_subscribe(agent, "app"));
    EXPECT_OK("bambu_network_stop_subscribe",
              bambu_network_stop_subscribe(agent, "app"));
    EXPECT_OK("bambu_network_add_subscribe",
              bambu_network_add_subscribe(agent, std::vector<std::string>{"MOCKDEV"}));
    EXPECT_OK("bambu_network_del_subscribe",
              bambu_network_del_subscribe(agent, std::vector<std::string>{"MOCKDEV"}));
    mark("bambu_network_enable_multi_machine");
    bambu_network_enable_multi_machine(agent, true);
    bambu_network_enable_multi_machine(agent, false);
    EXPECT_INT("bambu_network_send_message",
               bambu_network_send_message(
                   agent, "MOCKDEV",
                   R"({"info":{"command":"get_version"}})", 0, 0),
               BAMBU_NETWORK_ERR_SEND_MSG_FAILED);

    // -----------------------------------------------------------------------
    // Cloud GETs / user data against the mock
    // -----------------------------------------------------------------------
    {
        std::string body = "dirty";
        unsigned int code = 123;
        EXPECT_OK("bambu_network_get_my_profile",
                  bambu_network_get_my_profile(agent, "", &code, &body));
        CHECK(code == 200);
        CHECK(contains(body, "uidStr"));
    }
    {
        std::string body = "dirty";
        unsigned int code = 123;
        EXPECT_OK("bambu_network_get_my_token",
                  bambu_network_get_my_token(agent, "MOCKTICKET", &code, &body));
        CHECK(code == 200);
        CHECK(contains(body, "accessToken"));
    }
    {
        unsigned int code = 0;
        std::string body = "dirty";
        EXPECT_OK("bambu_network_get_user_print_info",
                  bambu_network_get_user_print_info(agent, &code, &body));
        CHECK(code == 200);
        CHECK(contains(body, "MOCKDEV"));
        CHECK(contains(body, "dev_access_code"));
    }
    {
        BBL::TaskQueryParams q{};
        q.dev_id = "MOCKDEV";
        q.status = 1;
        q.offset = 0;
        q.limit = 5;
        std::string body = "dirty";
        EXPECT_OK("bambu_network_get_user_tasks",
                  bambu_network_get_user_tasks(agent, q, &body));
        CHECK(contains(body, "hits"));
    }
    {
        unsigned int code = 0;
        std::string body = "dirty";
        EXPECT_OK("bambu_network_get_printer_firmware",
                  bambu_network_get_printer_firmware(agent, "MOCKDEV", &code, &body));
        CHECK(code == 200);
        CHECK(contains(body, "MOCKDEV"));
        CHECK(contains(body, "01.08.01.00"));
    }
    {
        int task_id = 7;
        bool printable = true;
        EXPECT_OK("bambu_network_check_user_task_report",
                  bambu_network_check_user_task_report(agent, &task_id, &printable));
        CHECK(task_id == 0);
        CHECK(printable == false);
    }
    {
        unsigned int code = 99;
        std::string body = "dirty";
        EXPECT_OK("bambu_network_get_my_message",
                  bambu_network_get_my_message(agent, 0, 0, 20, &code, &body));
        CHECK(code == 0);
        CHECK(body.empty());
    }
    {
        int plate = 5;
        EXPECT_OK("bambu_network_get_task_plate_index",
                  bambu_network_get_task_plate_index(agent, "900000001", &plate));
        CHECK(plate == -1);
    }
    {
        std::string task_json = "dirty";
        std::string body = "dirty";
        unsigned int code = 0;
        EXPECT_OK("bambu_network_get_subtask_info",
                  bambu_network_get_subtask_info(agent, "900000001", &task_json,
                                                 &code, &body));
        CHECK(code == 200);
        CHECK(contains(task_json, "plates"));
        CHECK(contains(body, "plates"));
    }
    {
        std::string slice_json = "dirty";
        EXPECT_OK("bambu_network_get_slice_info",
                  bambu_network_get_slice_info(agent, "900000001", "789", 0,
                                               &slice_json));
        CHECK(slice_json.empty());
    }
    {
        BBL::DeviceRegionParams p{};
        p.DeviceId = "MOCKDEV";
        p.ClientType = "slicer";
        p.country = "US";
        p.XClientCountry = "US";
        std::string body = "dirty";
        EXPECT_OK("bambu_network_post_device_region",
                  bambu_network_post_device_region(agent, p, &body));
        CHECK(contains(body, "message"));
    }
    {
        std::string body = "dirty";
        EXPECT_OK("bambu_network_get_child_registration_key",
                  bambu_network_get_child_registration_key(agent, &body));
        CHECK(contains(body, "childRegistrationKey"));
    }
    {
        std::vector<std::string> scenes = {
            BBL::MINORS_SCENE_STUDIO_LOGIN_VIA_EMAIL};
        std::vector<BBL::MinorsDecisionResult> decisions;
        EXPECT_OK("bambu_network_get_minors_decisions",
                  bambu_network_get_minors_decisions(agent, scenes, &decisions));
        CHECK(decisions.size() == 1);
        if (decisions.size() == 1) {
            CHECK(decisions[0].scene_code == scenes[0]);
            CHECK(decisions[0].decision == BBL::MinorDecision::Allow);
        }
    }

    // -----------------------------------------------------------------------
    // Presets
    // -----------------------------------------------------------------------
    {
        std::vector<int> progress;
        EXPECT_OK("bambu_network_get_setting_list",
                  bambu_network_get_setting_list(
                      agent, "2.7.0.2",
                      [&](int pct) { progress.push_back(pct); },
                      []() { return false; }));
        CHECK(!progress.empty());
        if (!progress.empty()) CHECK(progress.back() == 100);

        std::map<std::string, std::map<std::string, std::string>> drained;
        mark("bambu_network_get_user_presets");
        CHECK(bambu_network_get_user_presets(agent, &drained) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(drained.find("Mock Print") != drained.end());
        if (drained.find("Mock Print") != drained.end()) {
            const auto& vals = drained["Mock Print"];
            CHECK(vals.find("type") != vals.end() && vals.at("type") == "print");
            CHECK(vals.find("user_id") != vals.end() &&
                  vals.at("user_id") == "1234567890");
        }
        std::map<std::string, std::map<std::string, std::string>> drained2;
        CHECK(bambu_network_get_user_presets(agent, &drained2) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(drained2.empty());

        std::vector<int> progress2;
        int check_calls = 0;
        EXPECT_OK("bambu_network_get_setting_list2",
                  bambu_network_get_setting_list2(
                      agent, "2.7.0.2",
                      [&](std::map<std::string, std::string> info) {
                          ++check_calls;
                          return !info.empty();
                      },
                      [&](int pct) { progress2.push_back(pct); },
                      []() { return false; }));
        CHECK(check_calls >= 1);
        CHECK(!progress2.empty());
        if (!progress2.empty()) CHECK(progress2.back() == 100);

        std::map<std::string, std::map<std::string, std::string>> drained3;
        mark("bambu_network_get_user_presets");
        CHECK(bambu_network_get_user_presets(agent, &drained3) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(drained3.find("Mock Print") != drained3.end());
    }
    std::string created_setting_id;
    {
        std::map<std::string, std::string> vals = {
            {"type", "print"},
            {"version", "2.7.0.2"},
            {"base_id", "GP124"},
            {"inherits", "Mock Print"},
            {"layer_height", "0.2"},
            {"print_settings_id", "obn_abi_test"},
        };
        unsigned int code = 0;
        mark("bambu_network_request_setting_id");
        created_setting_id =
            bambu_network_request_setting_id(agent, "obn_abi_test", &vals, &code);
        CHECK(created_setting_id == "PPUSmocknew01");
        CHECK(code == 200);
        CHECK(vals.find("updated_time") != vals.end());

        unsigned int code2 = 0;
        EXPECT_OK("bambu_network_put_setting",
                  bambu_network_put_setting(agent, created_setting_id,
                                            "obn_abi_test", &vals, &code2));
        CHECK(code2 == 200);
        CHECK(vals.find("updated_time") != vals.end());
    }
    EXPECT_OK("bambu_network_delete_setting",
              bambu_network_delete_setting(agent, created_setting_id));

    // -----------------------------------------------------------------------
    // Filament manager
    // -----------------------------------------------------------------------
    {
        std::string body = "dirty";
        EXPECT_OK("bambu_network_get_filament_config",
                  bambu_network_get_filament_config(agent, &body));
        CHECK(contains(body, "filaments"));
    }
    {
        BBL::FilamentQueryParams q{};
        q.limit = 20;
        q.offset = 0;
        std::string body = "dirty";
        EXPECT_OK("bambu_network_get_filament_spools",
                  bambu_network_get_filament_spools(agent, q, &body));
        CHECK(contains(body, "hits"));
    }
    {
        std::string body = "dirty";
        EXPECT_OK("bambu_network_create_filament_spool",
                  bambu_network_create_filament_spool(
                      agent,
                      R"({"color":"#001489","filamentName":"PETG Basic","id":1000001})",
                      &body));
        CHECK(!body.empty());
    }
    {
        std::string body = "dirty";
        EXPECT_OK("bambu_network_update_filament_spool",
                  bambu_network_update_filament_spool(
                      agent, "1000001",
                      R"({"color":"#001489","filamentName":"PETG Basic","id":1000001})",
                      &body));
        CHECK(!body.empty());
    }
    {
        BBL::FilamentDeleteParams d{};
        d.ids.push_back("1000001");
        d.rfids.push_back("RFID1");
        std::string body = "dirty";
        EXPECT_OK("bambu_network_delete_filament_spools",
                  bambu_network_delete_filament_spools(agent, d, &body));
        CHECK(!body.empty());
    }
    {
        BBL::AmsSyncParams p{};
        p.devId = "MOCKDEV";
        BBL::AmsSyncItem item{};
        item.RFID = "RFID1";
        item.filamentVendor = "Bambu Lab";
        item.filamentType = "PLA";
        item.filamentName = "PLA Basic";
        item.filamentId = "GFA00";
        item.color = "#FFFFFF";
        item.amsSn = "AMS1";
        item.slotId = "0";
        p.items.push_back(item);
        std::string body = "dirty";
        EXPECT_OK("bambu_network_sync_ams_filaments",
                  bambu_network_sync_ams_filaments(agent, p, &body));
        CHECK(contains(body, "message"));
    }
    {
        BBL::SlotMappingsSyncParams p{};
        p.devId = "MOCKDEV";
        BBL::SlotMappingItem m{};
        m.amsSn = "AMS1";
        m.slotId = "0";
        m.spoolId = 0;
        m.rfid = "";
        p.mappings.push_back(m);
        std::string body = "dirty";
        EXPECT_OK("bambu_network_sync_slot_mappings",
                  bambu_network_sync_slot_mappings(agent, p, &body));
        CHECK(contains(body, "message"));
    }
    {
        BBL::SoftMatchPendingParams p{};
        p.devId = "MOCKDEV";
        p.amsSn = "AMS1";
        std::string body = "dirty";
        EXPECT_OK("bambu_network_get_soft_match_pending",
                  bambu_network_get_soft_match_pending(agent, p, &body));
        CHECK(contains(body, "results"));
    }
    {
        BBL::SoftMatchPendingActionParams p{};
        p.action = "accept";
        p.spoolId = 1000001;
        p.targetSpoolId = 0;
        std::string body = "dirty";
        EXPECT_OK("bambu_network_post_soft_match_pending",
                  bambu_network_post_soft_match_pending(agent, p, &body));
        CHECK(contains(body, "message"));
    }

    // -----------------------------------------------------------------------
    // Bind / account
    // -----------------------------------------------------------------------
    {
        EXPECT_OK("bambu_network_ping_bind",
                  bambu_network_ping_bind(agent, "123456"));
    }
    {
        std::vector<std::string> ids = {"MOCKDEV"};
        unsigned int code = 0;
        std::string body = "dirty";
        EXPECT_OK("bambu_network_query_bind_status",
                  bambu_network_query_bind_status(agent, ids, &code, &body));
        CHECK(code == 200);
        CHECK(contains(body, "devices"));
    }
    {
        std::string ticket = "dirty";
        mark("bambu_network_request_bind_ticket");
        CHECK(bambu_network_request_bind_ticket(agent, &ticket) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(ticket == "MOCKTICKET");
    }
    EXPECT_OK("bambu_network_modify_printer_name",
              bambu_network_modify_printer_name(agent, "MOCKDEV", "Renamed Mock"));
    EXPECT_OK("bambu_network_unbind", bambu_network_unbind(agent, "MOCKDEV"));
    EXPECT_OK("bambu_network_report_consent",
              bambu_network_report_consent(agent, R"({"policy":1})"));

    const bool port3000_open = loopback_port_open(3000, 200);
    {
        BBL::detectResult det{};
        mark("bambu_network_bind_detect");
        int rc_null =
            bambu_network_bind_detect(nullptr, "127.0.0.1", "secure", det);
        CHECK(rc_null == -1);
        if (!port3000_open) {
            det = BBL::detectResult{};
            int rc = bambu_network_bind_detect(agent, "127.0.0.1", "secure", det);
            CHECK(rc == -1);  // studio_detect_rc(-1020, refused connect)
            CHECK(det.result_msg == "socket connect failed");
        } else {
            note("bind_detect valid-agent probe skipped: 127.0.0.1:3000 is open");
        }
    }
    {
        mark("bambu_network_bind");
        std::vector<std::pair<int, int>> stages;
        BBL::OnUpdateStatusFn upd = [&](int stage, int code, std::string) {
            stages.emplace_back(stage, code);
        };
        int rc_null = bambu_network_bind(nullptr, "127.0.0.1", "MOCKDEV",
                                         "H2D", "secure", "UTC", false, upd);
        CHECK(rc_null == BAMBU_NETWORK_ERR_BIND_FAILED);
        if (!port3000_open) {
            stages.clear();
            int rc = bambu_network_bind(agent, "127.0.0.1", "MOCKDEV", "H2D",
                                        "secure", "UTC", false, upd);
            CHECK(rc == BAMBU_NETWORK_ERR_BIND_SOCKET_CONNECT_FAILED);
            CHECK(!stages.empty());
            if (!stages.empty()) {
                CHECK(stages.back().first ==
                      static_cast<int>(BBL::LoginStageFinished));
                CHECK(stages.back().second == rc);
            }
        } else {
            note("bind valid-agent path skipped: 127.0.0.1:3000 is open");
        }
    }

    // -----------------------------------------------------------------------
    // Print queue stubs (14)
    // -----------------------------------------------------------------------
    {
        std::string out;

        BBL::PrintQueueProjectCreateParams pc{};
        pc.device_id = "MOCKDEV";
        pc.title = "mock queue project";
        out = "dirty";
        EXPECT_INT("bambu_network_create_print_queue_project",
                   bambu_network_create_print_queue_project(agent, pc, &out),
                   BAMBU_NETWORK_ERR_CREATE_PRINT_QUEUE_PROJECT_FAILED);
        CHECK(out.empty());

        BBL::PrintQueueProjectsQueryParams pq{};
        pq.device_id = "MOCKDEV";
        out = "dirty";
        EXPECT_INT("bambu_network_get_print_queue_projects",
                   bambu_network_get_print_queue_projects(agent, pq, &out),
                   BAMBU_NETWORK_ERR_GET_PRINT_QUEUE_PROJECTS_FAILED);
        CHECK(out.empty());

        BBL::PrintQueueProjectUpdateParams pu{};
        pu.project_id = 1;
        pu.title = "renamed";
        out = "dirty";
        EXPECT_INT("bambu_network_update_print_queue_project",
                   bambu_network_update_print_queue_project(agent, pu, &out),
                   BAMBU_NETWORK_ERR_UPDATE_PRINT_QUEUE_PROJECT_FAILED);
        CHECK(out.empty());

        BBL::PrintQueueProjectSortParams ps{};
        ps.project_id = 1;
        ps.prev_project_id = 2;
        out = "dirty";
        EXPECT_INT("bambu_network_sort_print_queue_project",
                   bambu_network_sort_print_queue_project(agent, ps, &out),
                   BAMBU_NETWORK_ERR_SORT_PRINT_QUEUE_PROJECT_FAILED);
        CHECK(out.empty());

        BBL::PrintQueueProjectDeleteParams pd{};
        pd.project_id = 1;
        out = "dirty";
        EXPECT_INT("bambu_network_delete_print_queue_project",
                   bambu_network_delete_print_queue_project(agent, pd, &out),
                   BAMBU_NETWORK_ERR_DELETE_PRINT_QUEUE_PROJECT_FAILED);
        CHECK(out.empty());

        BBL::PrintQueuePlateUpdateParams plu{};
        plu.plate_id = 10;
        plu.title = "plate";
        out = "dirty";
        EXPECT_INT("bambu_network_update_print_queue_plate",
                   bambu_network_update_print_queue_plate(agent, plu, &out),
                   BAMBU_NETWORK_ERR_UPDATE_PRINT_QUEUE_PLATE_FAILED);
        CHECK(out.empty());

        BBL::PrintQueuePlateSortParams pls{};
        pls.plate_id = 10;
        pls.project_id = 1;
        pls.prev_plate_id = 11;
        out = "dirty";
        EXPECT_INT("bambu_network_sort_print_queue_plate",
                   bambu_network_sort_print_queue_plate(agent, pls, &out),
                   BAMBU_NETWORK_ERR_SORT_PRINT_QUEUE_PLATE_FAILED);
        CHECK(out.empty());

        BBL::PrintQueuePlateDeleteParams pld{};
        pld.plate_id = 10;
        out = "dirty";
        EXPECT_INT("bambu_network_delete_print_queue_plate",
                   bambu_network_delete_print_queue_plate(agent, pld, &out),
                   BAMBU_NETWORK_ERR_DELETE_PRINT_QUEUE_PLATE_FAILED);
        CHECK(out.empty());

        BBL::PrintQueuePlateExtractParams ple{};
        ple.plate_id = 10;
        ple.title = "plate";
        ple.cover = "cover.png";
        ple.prev_project_id = 1;
        out = "dirty";
        EXPECT_INT("bambu_network_extract_print_queue_plate",
                   bambu_network_extract_print_queue_plate(agent, ple, &out),
                   BAMBU_NETWORK_ERR_EXTRACT_PRINT_QUEUE_PLATE_FAILED);
        CHECK(out.empty());

        BBL::PrintQueueUnavailablePlatesDeleteParams pud{};
        pud.device_id = "MOCKDEV";
        out = "dirty";
        EXPECT_INT("bambu_network_delete_unavailable_print_queue_plates",
                   bambu_network_delete_unavailable_print_queue_plates(agent, pud,
                                                                       &out),
                   BAMBU_NETWORK_ERR_DELETE_UNAVAILABLE_PRINT_QUEUE_PLATES_FAILED);
        CHECK(out.empty());

        BBL::PrintQueueModelProfileQueryParams pmp{};
        pmp.profile_id = 789;
        pmp.model_id = "MW123";
        out = "dirty";
        EXPECT_INT("bambu_network_get_print_queue_model_profile",
                   bambu_network_get_print_queue_model_profile(agent, pmp, &out),
                   BAMBU_NETWORK_ERR_GET_PRINT_QUEUE_MODEL_PROFILE_FAILED);
        CHECK(out.empty());

        BBL::PrintQueueConfigDownloadParams pcd{};
        pcd.url = host + "/unused-print-queue-config";
        out = "dirty";
        EXPECT_INT("bambu_network_download_print_queue_config",
                   bambu_network_download_print_queue_config(agent, pcd, &out),
                   BAMBU_NETWORK_ERR_DOWNLOAD_PRINT_QUEUE_CONFIG_FAILED);
        CHECK(out.empty());

        BBL::PrintQueueTaskParams pt{};
        pt.model_id = "MW123";
        pt.profile_id = "789";
        EXPECT_INT("bambu_network_start_print_queue_task",
                   bambu_network_start_print_queue_task(
                       agent, pt, BBL::OnUpdateStatusFn{},
                       BBL::WasCancelledFn{}, BBL::OnWaitFn{}),
                   BAMBU_NETWORK_ERR_START_PRINT_QUEUE_TASK_FAILED);

        BBL::PrintParams up{};
        std::string up_out = "dirty";
        EXPECT_INT("bambu_network_upload_print_queue_content",
                   bambu_network_upload_print_queue_content(
                       agent, up, BBL::OnUpdateStatusFn{},
                       BBL::WasCancelledFn{}, &up_out),
                   BAMBU_NETWORK_ERR_PRINT_QUEUE_UPLOAD_ARCHIVE_FAILED);
        CHECK(up_out.empty());
    }

    // -----------------------------------------------------------------------
    // Tracking (6)
    // -----------------------------------------------------------------------
    EXPECT_OK("bambu_network_track_enable",
              bambu_network_track_enable(agent, true));
    EXPECT_OK("bambu_network_track_remove_files",
              bambu_network_track_remove_files(agent));
    EXPECT_OK("bambu_network_track_event",
              bambu_network_track_event(agent, "evt", R"({"a":1})"));
    EXPECT_OK("bambu_network_track_header",
              bambu_network_track_header(agent, "X-BBL-Test: 1"));
    EXPECT_OK("bambu_network_track_update_property",
              bambu_network_track_update_property(agent, "name", "value",
                                                  "string"));
    {
        std::string value = "dirty";
        EXPECT_OK("bambu_network_track_get_property",
                  bambu_network_track_get_property(agent, "name", value,
                                                   "string"));
        CHECK(value.empty());
    }

    // -----------------------------------------------------------------------
    // LAN / printer exports (safe: no printer contacted)
    // -----------------------------------------------------------------------
    {
        mark("bambu_network_connect_printer");
        int rc_null = bambu_network_connect_printer(
            nullptr, "MOCKDEV", "127.0.0.1", "bblp", "mockpass", true);
        CHECK(rc_null == BAMBU_NETWORK_ERR_INVALID_HANDLE);
        if (!loopback_port_open(8883, 200)) {
            int rc = bambu_network_connect_printer(
                agent, "MOCKDEV", "127.0.0.1", "bblp", "mockpass", /*use_ssl=*/true);
            CHECK(rc == BAMBU_NETWORK_SUCCESS ||
                  rc == BAMBU_NETWORK_ERR_CONNECT_FAILED);
            if (rc == BAMBU_NETWORK_SUCCESS) {
                note("connect_printer opened LAN MQTT to 127.0.0.1:8883 (closed "
                     "local port); torn down immediately");
            }
        } else {
            note("valid-agent connect_printer skipped: 127.0.0.1:8883 is open");
        }
    }
    EXPECT_OK("bambu_network_disconnect_printer",
              bambu_network_disconnect_printer(agent));
    {
        mark("bambu_network_send_message_to_printer");
        int rc = bambu_network_send_message_to_printer(
            agent, "MOCKDEV", R"({"info":{"command":"get_version"}})", 0, 0);
        CHECK(rc == BAMBU_NETWORK_ERR_INVALID_HANDLE);
        int rc_null = bambu_network_send_message_to_printer(
            nullptr, "MOCKDEV", R"({"info":{"command":"get_version"}})", 0, 0);
        CHECK(rc_null == BAMBU_NETWORK_ERR_INVALID_HANDLE);
    }
    EXPECT_OK("bambu_network_update_cert", bambu_network_update_cert(agent));
    {
        mark("bambu_network_install_device_cert");
        bambu_network_install_device_cert(agent, "MOCKDEV", true);
        bambu_network_install_device_cert(agent, "MOCKDEV", false);
    }
    {
        mark("bambu_network_start_discovery");
        bool started = bambu_network_start_discovery(agent, true, false);
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        bool stopped = bambu_network_start_discovery(agent, false, false);
        CHECK(stopped == false);
        if (!started) note("start_discovery(true) could not bind UDP :2021");
    }

    // -----------------------------------------------------------------------
    // Camera / MakerWorld / OSS
    // -----------------------------------------------------------------------
    {
        struct CamState {
            std::mutex mu;
            std::condition_variable cv;
            bool called = false;
            std::string url;
        } cam;
        mark("bambu_network_get_camera_url");
        int rc = bambu_network_get_camera_url(
            agent, "MOCKDEV|01.00.00.00|tutk",
            [&cam](std::string u) {
                std::lock_guard<std::mutex> lk(cam.mu);
                cam.called = true;
                cam.url = std::move(u);
                cam.cv.notify_all();
            });
        CHECK(rc == BAMBU_NETWORK_SUCCESS);
        bool called = false;
        {
            std::unique_lock<std::mutex> lk(cam.mu);
            called = cam.cv.wait_for(lk, std::chrono::milliseconds(5000),
                                     [&] { return cam.called; });
        }
        CHECK(called);
        if (called) CHECK(!cam.url.empty());
        // Give the detached worker a moment to unwind before the agent dies.
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    {
        bool called = false;
        std::string got = "dirty";
        mark("bambu_network_get_camera_url_for_golive");
        int rc = bambu_network_get_camera_url_for_golive(
            agent, "MOCKDEV", "MOCKSDEV", [&](std::string u) {
                called = true;
                got = std::move(u);
            });
        CHECK(rc == BAMBU_NETWORK_SUCCESS);
        CHECK(called);
        CHECK(got.empty());
    }
    {
        bool called = false;
        int cb_rc = 0;
        std::string dev_id = "MOCKDEV";
        std::string file_name = "snapshot.jpg";
        mark("bambu_network_get_hms_snapshot");
        int rc = bambu_network_get_hms_snapshot(
            agent, dev_id, file_name, [&](std::string, int code) {
                called = true;
                cb_rc = code;
            });
        CHECK(rc == BAMBU_NETWORK_SUCCESS);
        CHECK(called);
        CHECK(cb_rc == -1);
    }
    {
        bool called = false;
        std::string got = "dirty";
        mark("bambu_network_get_design_staffpick");
        int rc = bambu_network_get_design_staffpick(
            agent, 0, 10, [&](std::string s) {
                called = true;
                got = std::move(s);
            });
        CHECK(rc == BAMBU_NETWORK_SUCCESS);
        CHECK(called);
        CHECK(contains(got, "list"));
    }
    // Print publication: MUST NOT run with a valid agent. The stub ignores the
    // handle, clears the caller-owned output, and returns INVALID_RESULT with
    // no side effects; exercise only that null-agent path.
    {
        mark("bambu_network_start_publish");
        BBL::PublishParams pp{};
        pp.project_name = "mock publish";
        std::string out = "dirty";
        int rc = bambu_network_start_publish(
            nullptr, pp, BBL::OnUpdateStatusFn{}, BBL::WasCancelledFn{}, &out);
        CHECK(rc == BAMBU_NETWORK_ERR_INVALID_RESULT);
        CHECK(out.empty());
        note("start_publish valid-agent dispatch intentionally skipped; "
             "null-agent stub path invoked (returns INVALID_RESULT, clears out)");
    }
    {
        std::string url = "dirty";
        mark("bambu_network_get_model_publish_url");
        CHECK(bambu_network_get_model_publish_url(agent, &url) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(contains(url, "makerworld.com"));
    }
    {
        BBLModelTask task;
        task.task_id = "900000001";
        bool called = false;
        BBLModelTask* cb_task = nullptr;
        mark("bambu_network_get_subtask");
        int rc = bambu_network_get_subtask(
            agent, &task, [&](BBLModelTask* t) {
                called = true;
                cb_task = t;
            });
        CHECK(rc == BAMBU_NETWORK_SUCCESS);
        CHECK(called);
        CHECK(cb_task == &task);
        CHECK(task.job_id == 900000001);
        CHECK(task.design_id == 123);
        CHECK(task.instance_id == 456);
        CHECK(task.profile_id == 789);
        CHECK(task.model_id == "MW123");
        CHECK(task.model_name == "Mock Model");
        CHECK(task.profile_name == "Mock Profile");
    }
    {
        std::string url = "dirty";
        mark("bambu_network_get_model_mall_home_url");
        CHECK(bambu_network_get_model_mall_home_url(agent, &url) ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(contains(url, "makerworld.com"));
    }
    {
        std::string url = "dirty";
        mark("bambu_network_get_model_mall_detail_url");
        CHECK(bambu_network_get_model_mall_detail_url(agent, &url, "MW42") ==
              BAMBU_NETWORK_SUCCESS);
        CHECK(contains(url, "MW42"));
        CHECK(contains(url, "api/sign-in/ticket") || contains(url, "/models/"));
    }
    {
        unsigned int code = 0;
        std::string error;
        EXPECT_OK("bambu_network_put_model_mall_rating",
                  bambu_network_put_model_mall_rating(
                      agent, 42, 5, "Great",
                      std::vector<std::string>{"https://example.com/img.jpg"},
                      code, error));
        CHECK(code == 200);
        CHECK(error.empty());
    }
    std::string oss_config;
    {
        std::string config;
        unsigned int code = 0;
        std::string error;
        mark("bambu_network_get_oss_config");
        int rc = bambu_network_get_oss_config(agent, config, "US", code, error);
        CHECK(rc == BAMBU_NETWORK_SUCCESS);
        CHECK(code == 200);
        CHECK(error.empty());
        CHECK(contains(config, "accessKeyId"));
        oss_config = config;
    }
    {
        std::string config = oss_config;
        std::string pic = (std::filesystem::path(dir) / "mock_pic.jpg").string();
        unsigned int code = 0;
        std::string error;
        mark("bambu_network_put_rating_picture_oss");
        int rc =
            bambu_network_put_rating_picture_oss(agent, config, pic, "MW123",
                                                 789, code, error);
        CHECK(rc == BAMBU_NETWORK_SUCCESS);
        CHECK(code == 200);
        CHECK(error.empty());
        CHECK(pic == "rating/MW123/789/mock_pic.jpg");
    }
    {
        std::string result;
        unsigned int code = 0;
        std::string error;
        EXPECT_OK("bambu_network_get_model_mall_rating",
                  bambu_network_get_model_mall_rating(agent, 12345, result, code,
                                                      error));
        CHECK(code == 200);
        CHECK(error.empty());
        CHECK(contains(result, "Good"));
    }
    {
        bool called = false;
        std::string got = "dirty";
        mark("bambu_network_get_mw_user_preference");
        int rc = bambu_network_get_mw_user_preference(
            agent, [&](std::string s) { called = true; got = std::move(s); });
        CHECK(rc == BAMBU_NETWORK_SUCCESS);
        CHECK(called);
        CHECK(contains(got, "recommendStatus"));
    }
    {
        bool called = false;
        std::string got = "dirty";
        mark("bambu_network_get_mw_user_4ulist");
        int rc = bambu_network_get_mw_user_4ulist(
            agent, 1, 5, [&](std::string s) { called = true; got = std::move(s); });
        CHECK(rc == BAMBU_NETWORK_SUCCESS);
        CHECK(called);
        CHECK(contains(got, "hits"));
    }
    {
        int id = -1;
        bool printable = true;
        EXPECT_OK("bambu_network_check_user_report",
                  bambu_network_check_user_report(agent, &id, &printable));
        CHECK(printable == false);
    }
    {
        std::string config = oss_config;
        std::string pic = "rating/MW123/789/mock_pic.jpg";
        unsigned int code = 9;
        std::string error = "dirty";
        EXPECT_OK("bambu_network_del_rating_picture_oss",
                  bambu_network_del_rating_picture_oss(agent, config, pic,
                                                       "MW123", 789, code, error));
        CHECK(pic.empty());
        CHECK(code == 0);
        CHECK(error.empty());
    }
    {
        std::string instance = "dirty";
        unsigned int code = 9;
        std::string error = "dirty";
        mark("bambu_network_get_model_instance_id");
        int rc = bambu_network_get_model_instance_id(agent, "MW123", &instance,
                                                     code, error);
        CHECK(rc == BAMBU_NETWORK_ERR_GET_INSTANCE_ID_FAILED);
        CHECK(instance.empty());
        CHECK(code == 0);
        CHECK(error.empty());
    }
    {
        int rating_id = 9;
        unsigned int code = 9;
        std::string error = "dirty";
        mark("bambu_network_get_model_rating_id");
        int rc = bambu_network_get_model_rating_id(agent, "MW123", 789,
                                                   &rating_id, code, error);
        CHECK(rc == BAMBU_NETWORK_ERR_GET_RATING_ID_FAILED);
        CHECK(rating_id == 0);
        CHECK(code == 0);
        CHECK(error.empty());
    }

    // -----------------------------------------------------------------------
    // Print dispatch: null-agent only (no printer dispatch, no side effects)
    // -----------------------------------------------------------------------
    {
        BBL::PrintParams p{};
        mark("bambu_network_start_print");
        CHECK(bambu_network_start_print(nullptr, p, BBL::OnUpdateStatusFn{},
                                        BBL::WasCancelledFn{}, BBL::OnWaitFn{}) ==
              BAMBU_NETWORK_ERR_INVALID_HANDLE);
        mark("bambu_network_start_local_print_with_record");
        CHECK(bambu_network_start_local_print_with_record(
                  nullptr, p, BBL::OnUpdateStatusFn{}, BBL::WasCancelledFn{},
                  BBL::OnWaitFn{}) == BAMBU_NETWORK_ERR_INVALID_HANDLE);
        mark("bambu_network_start_send_gcode_to_sdcard");
        CHECK(bambu_network_start_send_gcode_to_sdcard(
                  nullptr, p, BBL::OnUpdateStatusFn{}, BBL::WasCancelledFn{},
                  BBL::OnWaitFn{}) == BAMBU_NETWORK_ERR_INVALID_HANDLE);
        mark("bambu_network_start_local_print");
        CHECK(bambu_network_start_local_print(
                  nullptr, p, BBL::OnUpdateStatusFn{}, BBL::WasCancelledFn{}) ==
              BAMBU_NETWORK_ERR_INVALID_HANDLE);
        mark("bambu_network_start_sdcard_print");
        CHECK(bambu_network_start_sdcard_print(
                  nullptr, p, BBL::OnUpdateStatusFn{}, BBL::WasCancelledFn{}) ==
              BAMBU_NETWORK_ERR_INVALID_HANDLE);
        note("print dispatch null-agent guards verified; valid-agent print paths "
             "are exercised later against the loopback mocks");
    }

    // -----------------------------------------------------------------------
    // File-transfer ABI (malformed URL -> stub path, never connects)
    // -----------------------------------------------------------------------
    {
        mark("ft_abi_version");
        CHECK(ft_abi_version() == 1);

        mark("ft_free");
        ft_free(nullptr);

        mark("ft_job_result_destroy");
        ft_job_result dummy_result{};
        ft_job_result_destroy(&dummy_result);

        mark("ft_job_msg_destroy");
        ft_job_msg dummy_msg{};
        ft_job_msg_destroy(&dummy_msg);

        struct FtState {
            int connect_called = 0;
            int connect_ok = -1;
            int connect_err = 0;
            int status_called = 0;
            int status_new = 0;
            int status_err = 0;
            int result_called = 0;
            int result_ec = 0;
            int msg_called = 0;
        } fs;

        FT_TunnelHandle* tun = nullptr;
        mark("ft_tunnel_create");
        // Malformed/non-LAN URL: parse_lan_url() rejects it, so the tunnel
        // stays on the stub path and sync/connect never open a socket.
        ft_err rc_create = ft_tunnel_create("invalid://not-a-bambu-url", &tun);
        CHECK(rc_create == FT_OK);
        CHECK(tun != nullptr);
        if (!tun) {
            note("ft_tunnel_create returned no handle");
        } else {
            mark("ft_tunnel_retain");
            ft_tunnel_retain(tun);

            mark("ft_tunnel_set_status_cb");
            ft_err rc_status_cb = ft_tunnel_set_status_cb(
                tun,
                [](void* user, int, int new_status, int err, const char*) {
                    auto* s = static_cast<FtState*>(user);
                    ++s->status_called;
                    s->status_new = new_status;
                    s->status_err = err;
                },
                &fs);
            CHECK(rc_status_cb == FT_OK);

            mark("ft_tunnel_start_connect");
            ft_err rc_connect = ft_tunnel_start_connect(
                tun,
                [](void* user, int ok, int err, const char*) {
                    auto* s = static_cast<FtState*>(user);
                    ++s->connect_called;
                    s->connect_ok = ok;
                    s->connect_err = err;
                },
                &fs);
            CHECK(rc_connect == FT_OK);
            CHECK(fs.connect_called == 1);
            CHECK(fs.connect_ok == 1);
            CHECK(fs.connect_err == FT_EIO);
            CHECK(fs.status_called == 1);
            CHECK(fs.status_new == -1);
            CHECK(fs.status_err == FT_EIO);

            mark("ft_tunnel_sync_connect");
            CHECK(ft_tunnel_sync_connect(tun) == FT_EIO);

            FT_JobHandle* job = nullptr;
            mark("ft_job_create");
            ft_err rc_job = ft_job_create(
                R"({"cmd_type":4,"path":"mock/download","target_path":"mock.local"})",
                &job);
            CHECK(rc_job == FT_OK);
            CHECK(job != nullptr);
            if (job) {
                mark("ft_job_retain");
                ft_job_retain(job);

                mark("ft_job_set_result_cb");
                ft_err rc_result_cb = ft_job_set_result_cb(
                    job,
                    [](void* user, ft_job_result r) {
                        auto* s = static_cast<FtState*>(user);
                        ++s->result_called;
                        s->result_ec = r.ec;
                    },
                    &fs);
                CHECK(rc_result_cb == FT_OK);

                mark("ft_job_set_msg_cb");
                ft_err rc_msg_cb = ft_job_set_msg_cb(
                    job,
                    [](void* user, ft_job_msg) {
                        ++static_cast<FtState*>(user)->msg_called;
                    },
                    &fs);
                CHECK(rc_msg_cb == FT_OK);

                mark("ft_tunnel_start_job");
                ft_err rc_start = ft_tunnel_start_job(tun, job);
                CHECK(rc_start == FT_OK);
                CHECK(fs.result_called == 1);
                CHECK(fs.result_ec == FT_EIO);

                mark("ft_job_get_result");
                ft_job_result got{};
                ft_err rc_get = ft_job_get_result(job, 1000, &got);
                CHECK(rc_get == FT_OK);
                CHECK(got.ec == FT_EIO);

                mark("ft_job_cancel");
                CHECK(ft_job_cancel(job) == FT_OK);

                mark("ft_job_try_get_msg");
                ft_job_msg msg_try{};
                CHECK(ft_job_try_get_msg(job, &msg_try) == FT_EIO);

                mark("ft_job_get_msg");
                ft_job_msg msg_get{};
                CHECK(ft_job_get_msg(job, 100, &msg_get) == FT_EIO);

                mark("ft_job_release");
                ft_job_release(job);
                ft_job_release(job);
            }

            mark("ft_tunnel_shutdown");
            CHECK(ft_tunnel_shutdown(tun) == FT_OK);
            mark("ft_tunnel_release");
            ft_tunnel_release(tun);
            ft_tunnel_release(tun);
        }
    }

    // Private helpers resolved by BambuSource's shim.
    mark("obn_get_tutk_camera_url");
    {
        const char* u = obn_get_tutk_camera_url("MOCKDEV");
        CHECK(u == nullptr || std::string(u).rfind("bambu:///", 0) == 0);
    }
    mark("obn_get_lan_camera_url");
    {
        const char* u = obn_get_lan_camera_url("MOCKDEV");
        CHECK(u == nullptr || std::string(u).rfind("bambu:///local/", 0) == 0);
    }
    mark("obn_get_lan_serial");
    {
        const char* serial = obn_get_lan_serial("127.0.0.1");
        CHECK(serial == nullptr || std::string(serial) == "MOCKDEV");
    }

    // -----------------------------------------------------------------------
    // Logout and teardown
    // -----------------------------------------------------------------------
    EXPECT_OK("bambu_network_user_logout",
              bambu_network_user_logout(agent, /*request=*/true));
    mark("bambu_network_is_user_login");
    CHECK(bambu_network_is_user_login(agent) == false);
    CHECK(user_login_calls >= 2);
    CHECK(last_login_online == 1);
    mark("bambu_network_get_user_id");
    CHECK(bambu_network_get_user_id(agent).empty());

    mark("bambu_network_destroy_agent");
    CHECK(bambu_network_destroy_agent(agent) == BAMBU_NETWORK_SUCCESS);

    // -----------------------------------------------------------------------
    // Mock request checks (all cloud writes reached only the local mock)
    // -----------------------------------------------------------------------
    CHECK(mock.saw("GET", "/v1/user-service/my/profile"));
    CHECK(mock.saw("POST", "/v1/user-service/my/logout"));
    CHECK(mock.saw("POST", "/v1/iot-service/api/slicer/setting"));
    CHECK(mock.saw("PATCH", "/v1/iot-service/api/slicer/setting/"));
    CHECK(mock.saw("DELETE", "/v1/iot-service/api/slicer/setting/"));
    CHECK(mock.saw("POST", "/v1/design-user-service/my/filament/v2"));
    CHECK(mock.saw("PUT", "/v1/design-user-service/my/filament/v2"));
    CHECK(mock.saw("DELETE", "/v1/design-user-service/my/filament/v2/batch"));
    CHECK(mock.saw("POST", "/v1/design-user-service/my/filament/v2/ams/sync"));
    CHECK(mock.saw("POST", "/v1/design-user-service/my/filament/v2/slot-mappings/sync"));
    CHECK(mock.saw("POST", "/v1/design-user-service/my/filament/v2/soft-match/pending"));
    CHECK(mock.saw("PUT", "/v1/comment-service/rating/"));
    CHECK(mock.saw("PUT", "/rating/"));
    CHECK(mock.saw("POST", "/v1/user-service/my/pincode/"));
    CHECK(mock.saw("PATCH", "/v1/iot-service/api/user/device/info"));
    CHECK(mock.saw("DELETE", "/v1/iot-service/api/user/bind"));
    CHECK(mock.saw("POST", "/v1/user-service/my/ticket/"));
    CHECK(mock.saw("POST", "/v1/user-service/my/familyhub/child-registration/key"));
    CHECK(mock.saw("POST", "/v1/user-service/device/region"));
    CHECK(mock.saw("GET", "/v1/iot-service/api/user/print"));

    // -----------------------------------------------------------------------
    // Targeted error paths on separate agents with scripted mock responses
    // -----------------------------------------------------------------------
    test_alt_http_error_paths(mock, host, web_host, closed_mqtt.port());
    test_alt_preset_paths(mock, host, web_host, closed_mqtt.port());
    test_alt_makerworld_and_bind(mock, host, web_host, closed_mqtt.port());
    test_alt_print_paths(mock, host, web_host, closed_mqtt.port());
    test_alt_filament_paths(mock, host, web_host, closed_mqtt.port());

    // -----------------------------------------------------------------------
    // Completeness check and summary
    // -----------------------------------------------------------------------
    const auto check_covered = [](const char* label, const char* const* names,
                                  size_t n) {
        for (size_t i = 0; i < n; ++i) {
            const std::string name = names[i];
            if (!g_invoked.count(name) && !g_skipped.count(name)) {
                std::fprintf(stderr, "FAIL: %s export '%s' was neither invoked "
                                     "nor explicitly skipped\n",
                             label, name.c_str());
                ++g_fail;
            }
        }
    };
    check_covered("bambu_network", kExpectedBambuExports,
                  sizeof(kExpectedBambuExports) / sizeof(*kExpectedBambuExports));
    check_covered("ft", kExpectedFtExports,
                  sizeof(kExpectedFtExports) / sizeof(*kExpectedFtExports));
    check_covered("obn_get", kExpectedObnGetExports,
                  sizeof(kExpectedObnGetExports) / sizeof(*kExpectedObnGetExports));

    const auto covered_in = [](const std::set<std::string>& s,
                               const char* const* names, size_t n) {
        size_t c = 0;
        for (size_t i = 0; i < n; ++i)
            if (s.count(names[i])) ++c;
        return c;
    };
    const size_t b_inv = covered_in(g_invoked, kExpectedBambuExports,
                                    sizeof(kExpectedBambuExports) /
                                        sizeof(*kExpectedBambuExports));
    const size_t b_skip = covered_in(g_skipped, kExpectedBambuExports,
                                     sizeof(kExpectedBambuExports) /
                                         sizeof(*kExpectedBambuExports));
    const size_t ft_inv = covered_in(g_invoked, kExpectedFtExports,
                                     sizeof(kExpectedFtExports) /
                                         sizeof(*kExpectedFtExports));
    const size_t ft_skip = covered_in(g_skipped, kExpectedFtExports,
                                      sizeof(kExpectedFtExports) /
                                          sizeof(*kExpectedFtExports));
    const size_t og_inv = covered_in(g_invoked, kExpectedObnGetExports,
                                     sizeof(kExpectedObnGetExports) /
                                         sizeof(*kExpectedObnGetExports));

    for (const auto& n : g_notes)
        std::fprintf(stderr, "abi_surface note: %s\n", n.c_str());

    std::printf(
        "abi_surface: invoked=%zu/%zu bambu_network exports (skipped=%zu); "
        "invoked=%zu/%zu ft exports (skipped=%zu); invoked=%zu/%zu obn_get "
        "private exports; mock requests=%zu; failures=%d\n",
        b_inv, sizeof(kExpectedBambuExports) / sizeof(*kExpectedBambuExports),
        b_skip, ft_inv,
        sizeof(kExpectedFtExports) / sizeof(*kExpectedFtExports), ft_skip,
        og_inv,
        sizeof(kExpectedObnGetExports) / sizeof(*kExpectedObnGetExports),
        mock.request_count(), g_fail);

    {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    return g_fail ? 1 : 0;
}
