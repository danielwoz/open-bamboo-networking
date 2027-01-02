#pragma once

// Shared TLS :6000 connect + chunked FILE_UPLOAD (cmd_type=5) pipeline.
// Used by ft_* ABI (Send-to-Printer) and LAN print jobs (start_local_print).

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace obn::tunnel_upload {

struct ConnectParams {
    std::string dev_ip;
    std::string dev_id;   // TLS SNI / CN check (serial)
    int         port = 6000;
    std::string username{"bblp"};
    std::string password;
    std::string client_id;  // random UUID when empty
    std::string client_ver; // OBN_VERSION_STRING when empty
    // > 0: TLS dial plus login must finish within this many ms in total,
    // capped at Connection::kConnectTimeoutMs. 0 uses kConnectTimeoutMs.
    int         handshake_deadline_ms = 0;
};

struct UploadRequest {
    std::string local_path;
    std::string dest_storage;  // "emmc" / "udisk"
    std::string dest_name;
};

struct UploadCallbacks {
    std::function<bool()>     cancelled;  // true => abort
    std::function<void(double)> progress; // 0..100 double percent, optional
};

struct UploadOutcome {
    bool          ok = false;
    std::uint64_t bytes = 0;
    std::string   md5_lower;
    int           wire_result = 0;
    std::string   error;
    std::string   json_body;  // media ability reply array
};

struct DownloadRequest {
    std::string path;
    bool        is_mem_file = false;
    std::string target_path;
};

struct DownloadCallbacks {
    std::function<bool()>    cancelled;
    std::function<void(int)> progress;  // 0..100, optional
};

struct DownloadOutcome {
    bool                      ok = false;
    std::vector<std::uint8_t> data;
    int                       wire_result = 0;
    std::string               error;
    std::string               json_body;  // final wire reply JSON
};

struct ModelThumbnailOutcome {
    bool                      ok = false;
    std::vector<std::uint8_t> data;
    std::string               path;
    std::string               error;
};

class Connection {
public:
    Connection();
    ~Connection();

    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    // Overall connect budget (TCP + TLS + tunnel handshake), matching the
    // stock plugin's ~6 s ft_* connect timeout.
    static constexpr int kConnectTimeoutMs = 6000;

    // TLS dial + BambuTunnelLocal handshake. Returns kConnectOk (0) on
    // success, kConnectError (-1) on a non-timeout failure, or
    // kConnectTimeout (-2) when the overall deadline expires. Callers that
    // only compare `!= 0` (cover cache, print upload) keep their behaviour.
    static constexpr int kConnectOk      = 0;
    static constexpr int kConnectError   = -1;
    static constexpr int kConnectTimeout = -2;
    int connect(const ConnectParams& p, std::string* err_out = nullptr);
    void disconnect();
    bool is_connected() const;

    UploadOutcome upload(const UploadRequest& req, UploadCallbacks cb = {});

    // cmd_type=7 media ability; returns JSON array string on success.
    UploadOutcome query_media_ability();

    // cmd_type=4 FILE_DOWNLOAD (mem:/N printer preview). See ../../research/08.14-file-transfer.md §8.14.4.
    DownloadOutcome download(const DownloadRequest& req, DownloadCallbacks cb = {});

    // LIST_INFO + SUB_FILE tile thumbnail (Device → Storage → Model wire path).
    ModelThumbnailOutcome fetch_model_tile_thumbnail(const std::string& model_name,
                                                     int                plate_idx = 1);

    std::uint32_t next_wire_seq();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Connect, upload, disconnect. Returns 0 on success or a BAMBU_NETWORK_ERR_* code.
int upload_file(const ConnectParams& connect,
                const UploadRequest& upload,
                UploadCallbacks cb,
                UploadOutcome* out,
                int err_code_on_failure);

ConnectParams connect_params_from_print(const std::string& dev_ip,
                                        const std::string& dev_id,
                                        const std::string& password);

#ifdef OBN_TESTING
// Test-only override for the TLS tunnel port dialled by upload_file().
// 0 restores the caller-supplied :6000 port.
void test_set_port_override(int port);
#endif

} // namespace obn::tunnel_upload
