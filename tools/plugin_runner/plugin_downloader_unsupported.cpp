// Windows builds load a local bambu_networking.dll (--plugin-path); the CDN
// download path (libcurl + minizip, Linux .so packages) is not built there.
#include "plugin_downloader.hpp"

namespace obn::plugin_runner {

DownloadResult fetch_plugin(const std::string&, const std::string&, bool)
{
    DownloadResult r;
    r.error_message = "plugin download is not supported on Windows; pass --plugin-path";
    return r;
}

} // namespace obn::plugin_runner
