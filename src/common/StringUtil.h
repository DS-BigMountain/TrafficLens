#pragma once

#include <windows.h>
#include <objbase.h>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

namespace tl {

// UTF-8 <-> UTF-16 转换工具
inline std::wstring Utf8ToWide(std::string_view utf8) {
    if (utf8.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), len);
    return out;
}

inline std::string WideToUtf8(std::wstring_view wide) {
    if (wide.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), len, nullptr, nullptr);
    return out;
}

inline std::string TrimAscii(std::string_view s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return std::string(s.substr(b, e - b));
}

inline std::string ToLowerAscii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

inline std::string ToUpperAscii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    return out;
}

inline bool EqualsIgnoreCase(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (std::tolower(ca) != std::tolower(cb)) return false;
    }
    return true;
}

inline bool ContainsIgnoreCase(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) return true;
    if (needle.size() > haystack.size()) return false;
    auto it = std::search(
        haystack.begin(), haystack.end(),
        needle.begin(), needle.end(),
        [](char a, char b) {
            auto lower = [](unsigned char c) -> unsigned char {
                return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c - 'A' + 'a') : c;
            };
            return lower(static_cast<unsigned char>(a)) == lower(static_cast<unsigned char>(b));
        });
    return it != haystack.end();
}

inline std::string FormatBytes(int64_t bytes) {
    static constexpr const char* Units[] = { "B", "KB", "MB", "GB", "TB" };
    double value = bytes > 0 ? static_cast<double>(bytes) : 0.0;
    int unit = 0;
    while (value >= 1024.0 && unit < 4) {
        value /= 1024.0;
        ++unit;
    }
    char buf[48];
    if (unit == 0) {
        std::snprintf(buf, sizeof(buf), "%lld B", static_cast<long long>(value));
    } else {
        std::snprintf(buf, sizeof(buf), "%.2f %s", value, Units[unit]);
    }
    return buf;
}

inline std::string FormatRate(int64_t bytesPerSec) {
    return FormatBytes(bytesPerSec) + "/s";
}

inline std::wstring FormatBytesW(int64_t bytes) {
    return Utf8ToWide(FormatBytes(bytes));
}

inline std::wstring FormatRateW(int64_t bytesPerSec) {
    return Utf8ToWide(FormatRate(bytesPerSec));
}

inline std::string FormatDurationSeconds(int64_t seconds) {
    if (seconds < 0) seconds = 0;
    if (seconds < 60) return std::to_string(seconds) + "s";
    int64_t m = seconds / 60;
    int64_t s = seconds % 60;
    if (m < 60) return std::to_string(m) + "m " + std::to_string(s) + "s";
    int64_t h = m / 60;
    m %= 60;
    if (h < 24) return std::to_string(h) + "h " + std::to_string(m) + "m";
    int64_t d = h / 24;
    h %= 24;
    return std::to_string(d) + "d " + std::to_string(h) + "h";
}

inline std::string GenerateShortId() {
    GUID g{};
    CoCreateGuid(&g);
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%08lx", static_cast<unsigned long>(g.Data1));
    return buf;
}

} // namespace tl
