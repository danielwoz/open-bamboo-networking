// TutkSession: one TUTK camera session with a printer.
//
// A worker thread finds the printer (LAN search first, then the ThroughTek
// relay), runs the DTLS-PSK handshake and logs in to the AV server. Once
// begin_video() or begin_ctrl() selects a direction, it delivers reassembled
// video frames (or file-browser replies) through the callback until leave()
// is called or the session cannot be re-established.

#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace obn {
namespace camera {
namespace tutk {

// Values of a bambu:///tutk URL.
struct TutkSessionParams {
    std::string uid;       // 20-character device UID, uppercase
    std::string passwd;    // DTLS PSK source and AV login password
    std::string authkey;   // 8-character key for LAN search and rendezvous
    std::string region;    // relay region: "cn", "eu" or "us"
    std::string relay_id;  // relay subdomain; defaults to the UID
};

// Called on the worker thread with one frame: H.264 Annex-B or a JPEG in
// video mode, or one file-browser reply ("<json>[\n\n<binary>]") in CTRL mode.
using FrameCallback = std::function<void(const uint8_t* data, int len,
                                         int64_t pts_us, bool keyframe)>;

class TutkSession {
public:
    // Video: begin_video() sends IPCAM_START and frames are H.264 / JPEG.
    // Ctrl: no stream is started; send_ctrl() carries PrinterFileSystem
    // JSON as IOCtrl 0x3001 and every frame the printer sends back is a
    // reply. Ctrl needs the framed transport.
    //
    // Largest JSON send_ctrl() accepts (it goes out as a single packet).
    static constexpr size_t kMaxCtrlLen = 1200;

    TutkSession();
    ~TutkSession();

    TutkSession(const TutkSession&) = delete;
    TutkSession& operator=(const TutkSession&) = delete;

    // Starts the worker, which connects to the printer and logs in to the AV
    // server. Returns immediately; no video or CTRL traffic starts until
    // begin_video() or begin_ctrl() is called.
    void join(const TutkSessionParams& params, FrameCallback cb);
    // Stops the worker and waits for it to close the session.
    void leave();

    // Blocks until the worker is connected with AV login accepted, the
    // worker gives up, or the timeout expires.
    bool wait_connected(int timeout_ms);
    // Selects the video direction: sends IPCAM_START and delivers frames
    // through the callback. Requires a connected session.
    bool begin_video();
    // Selects the file-browser direction: Ctrl mode requires the framed
    // transport and a connected session.
    bool begin_ctrl();

    bool is_joined() const;
    bool is_connected() const;
    // Ctrl mode: the AV login succeeded and send_ctrl() reaches the printer.
    bool is_ready() const;
    // Ctrl mode: queues one request; false when it is too long or the
    // session is gone.
    bool send_ctrl(const std::string& json);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace tutk
} // namespace camera
} // namespace obn
