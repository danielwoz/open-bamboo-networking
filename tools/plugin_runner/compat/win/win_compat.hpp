// Forced-include POSIX shims for building plugin_runner with MSVC against a
// Windows bambu_networking.dll (stock or OBN).
#pragma once
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <io.h>
#include <direct.h>
#include <process.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <random>
#include <string>

#ifndef S_ISDIR
#define S_ISDIR(m) (((m) & _S_IFMT) == _S_IFDIR)
#endif
typedef int mode_t;

inline std::tm* gmtime_r(const std::time_t* t, std::tm* out)
{
    return gmtime_s(out, t) == 0 ? out : nullptr;
}

inline mode_t umask(mode_t m) { return _umask(m); }

// Replaces the trailing XXXXXX of tmpl in place and creates the directory.
inline char* mkdtemp(char* tmpl)
{
    size_t n = std::strlen(tmpl);
    if (n < 6 || std::strcmp(tmpl + n - 6, "XXXXXX") != 0) { errno = EINVAL; return nullptr; }
    static const char cs[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    std::random_device rd;
    for (int attempt = 0; attempt < 100; ++attempt) {
        for (size_t i = n - 6; i < n; ++i) tmpl[i] = cs[rd() % 36];
        if (_mkdir(tmpl) == 0) return tmpl;
        if (errno != EEXIST) return nullptr;
    }
    return nullptr;
}

inline int setenv(const char* k, const char* v, int overwrite)
{
    if (!overwrite && std::getenv(k)) return 0;
    return _putenv_s(k, v);
}

inline std::wstring win_widen(const std::string& s)
{
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}
#endif
