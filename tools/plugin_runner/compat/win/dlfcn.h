// dlopen/dlsym/dlerror on top of LoadLibraryExW/GetProcAddress.
#pragma once
#include "win_compat.hpp"
#include <string>

#define RTLD_NOW 2
#define RTLD_LOCAL 0
#define RTLD_LAZY 1

namespace win_dl {
inline std::string& last_error() { static thread_local std::string e; return e; }
inline std::string& returned_error() { static thread_local std::string e; return e; }
inline void set_error(const std::string& what)
{
    DWORD code = GetLastError();
    char buf[512] = {0};
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code,
                   0, buf, sizeof buf, nullptr);
    last_error() = what + ": error " + std::to_string(code) + " " + buf;
}
} // namespace win_dl

// The plugin's sibling DLLs (BambuSource.dll, live555.dll, ...) resolve from
// the plugin directory: load with LOAD_WITH_ALTERED_SEARCH_PATH on an
// absolute backslash path.
inline void* dlopen(const char* path, int)
{
    std::string p(path ? path : "");
    for (auto& c : p) if (c == '/') c = '\\';
    std::wstring w = win_widen(p);
    wchar_t full[MAX_PATH * 4];
    DWORD n = GetFullPathNameW(w.c_str(), (DWORD)(sizeof full / sizeof full[0]), full, nullptr);
    const wchar_t* use = (n > 0 && n < sizeof full / sizeof full[0]) ? full : w.c_str();
    HMODULE h = LoadLibraryExW(use, nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!h) win_dl::set_error("LoadLibraryExW(" + p + ")");
    return reinterpret_cast<void*>(h);
}

inline void* dlsym(void* handle, const char* name)
{
    FARPROC f = GetProcAddress(reinterpret_cast<HMODULE>(handle), name);
    if (!f) win_dl::set_error(std::string("GetProcAddress(") + name + ")");
    return reinterpret_cast<void*>(f);
}

inline const char* dlerror()
{
    if (win_dl::last_error().empty()) return nullptr;
    win_dl::returned_error() = win_dl::last_error();
    win_dl::last_error().clear();
    return win_dl::returned_error().c_str();
}

inline int dlclose(void* handle)
{
    return FreeLibrary(reinterpret_cast<HMODULE>(handle)) ? 0 : -1;
}
