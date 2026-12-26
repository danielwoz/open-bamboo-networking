// TutkCameraSource: ICameraSource over a TUTK session.
//
// URL: bambu:///tutk?uid=<UID>&authkey=<KEY>&passwd=<PASSWD>&region=<cn|eu|us>
//                   [&channel=<RELAY_ID>]
//
// Frames arrive on the session's worker thread and are queued for
// next_frame(); the codec (H.264 or MJPEG) is taken from the first frame.
// connect() performs only discovery, DTLS and AV login like stock
// Bambu_Open; start_stream() sends IPCAM_START and waits for the first frame
// like stock Bambu_StartStream. open() runs both steps.

#pragma once

#include "ICameraSource.hpp"
#include "tutk/TutkSession.hpp"

#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <string>

namespace obn {
namespace camera {

// Fills p from a bambu:///tutk URL; false when uid/passwd is missing,
// a query value has malformed percent escapes, or a decoded value contains NUL.
bool parse_tutk_url(const std::string& url, tutk::TutkSessionParams& p);

class TutkCameraSource : public ICameraSource {
public:
    explicit TutkCameraSource(std::string url);
    ~TutkCameraSource() override;

    TutkCameraSource(const TutkCameraSource&) = delete;
    TutkCameraSource& operator=(const TutkCameraSource&) = delete;

    // ICameraSource: connect(), then start_stream() and wait for a frame.
    bool open()          override;
    void close()         override;
    bool is_open() const override;
    std::optional<VideoFrame> next_frame(int timeout_ms) override;
    StreamInfo info() const override;

    // Discovers the printer, runs DTLS and AV login, then returns once the
    // session is connected. No stream is started.
    bool connect();
    // Sends IPCAM_START and waits for the first video frame; updates codec
    // and dimensions from that frame.
    bool start_stream();
    // Switches the connected session to the file-browser direction; replies
    // are delivered to cb from the session worker thread.
    bool start_ctrl(tutk::FrameCallback cb);
    bool send_ctrl(const std::string& json);
    bool is_connected() const;
    bool is_joined() const;

private:
    void push_frame(const uint8_t* data, int len, int64_t pts_us, bool keyframe);

    static constexpr size_t kMaxQueuedFrames = 120;

    std::string              url_;
    tutk::TutkSessionParams  params_;
    tutk::TutkSession        session_;
    std::atomic<bool>        open_{false};
    std::atomic<bool>        connected_{false};
    std::atomic<bool>        ctrl_active_{false};

    mutable std::mutex       mu_;
    std::condition_variable  cv_;
    std::deque<VideoFrame>   frames_;
    tutk::FrameCallback      ctrl_cb_;
    bool                     codec_known_ = false;
    Codec                    codec_       = Codec::H264_AnnexB;
    int                      width_       = 1280;
    int                      height_      = 720;
};

} // namespace camera
} // namespace obn
