#pragma once

#include <windows.h>
#include <objbase.h>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <iomanip>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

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
    std::string h = ToLowerAscii(haystack);
    std::string n = ToLowerAscii(needle);
    return h.find(n) != std::string::npos;
}

inline std::string FormatLocalTime(const SYSTEMTIME& st, bool hourBucketOnly = false) {
    char buf[32];
    if (hourBucketOnly) {
        std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:00",
            st.wYear, st.wMonth, st.wDay, st.wHour);
    } else {
        std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    }
    return buf;
}

inline std::string CurrentLocalTimestamp() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    return FormatLocalTime(st, false);
}

inline std::string CurrentLocalHourBucket() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    return FormatLocalTime(st, true);
}

inline std::string OffsetDaysHourBucket(int deltaDays, bool startOfDay = false) {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    int64_t ticks = static_cast<int64_t>(uli.QuadPart) + static_cast<int64_t>(deltaDays) * 86400LL * 10000000LL;
    uli.QuadPart = static_cast<ULONGLONG>(ticks > 0 ? ticks : 0);
    ft.dwLowDateTime = uli.LowPart;
    ft.dwHighDateTime = uli.HighPart;

    FILETIME localFt{};
    FileTimeToLocalFileTime(&ft, &localFt);
    SYSTEMTIME st{};
    FileTimeToSystemTime(&localFt, &st);
    if (startOfDay) {
        st.wHour = 0;
        st.wMinute = 0;
        st.wSecond = 0;
    }
    return FormatLocalTime(st, true);
}

inline SYSTEMTIME LocalDateFromOffsetDays(int deltaDays) {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    int64_t ticks = static_cast<int64_t>(uli.QuadPart) + static_cast<int64_t>(deltaDays) * 86400LL * 10000000LL;
    uli.QuadPart = static_cast<ULONGLONG>(ticks > 0 ? ticks : 0);
    ft.dwLowDateTime = uli.LowPart;
    ft.dwHighDateTime = uli.HighPart;

    FILETIME localFt{};
    FileTimeToLocalFileTime(&ft, &localFt);
    SYSTEMTIME st{};
    FileTimeToSystemTime(&localFt, &st);
    st.wHour = 0;
    st.wMinute = 0;
    st.wSecond = 0;
    st.wMilliseconds = 0;
    return st;
}

inline bool IsValidLocalDate(const SYSTEMTIME& st) {
    if (st.wYear < 2000 || st.wYear > 2100 || st.wMonth < 1 || st.wMonth > 12 || st.wDay < 1) return false;
    static constexpr int kDays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int maxD = kDays[st.wMonth - 1];
    if (st.wMonth == 2 && ((st.wYear % 4 == 0 && st.wYear % 100 != 0) || (st.wYear % 400 == 0))) maxD = 29;
    return st.wDay <= maxD;
}

inline int CompareLocalDate(const SYSTEMTIME& a, const SYSTEMTIME& b) {
    if (a.wYear != b.wYear) return a.wYear < b.wYear ? -1 : 1;
    if (a.wMonth != b.wMonth) return a.wMonth < b.wMonth ? -1 : 1;
    if (a.wDay != b.wDay) return a.wDay < b.wDay ? -1 : 1;
    return 0;
}

inline std::string FormatIsoDate(const SYSTEMTIME& st) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u", st.wYear, st.wMonth, st.wDay);
    return buf;
}

inline std::wstring FormatIsoDateW(const SYSTEMTIME& st) {
    wchar_t buf[32];
    std::swprintf(buf, 32, L"%04u-%02u-%02u", st.wYear, st.wMonth, st.wDay);
    return buf;
}

inline std::wstring FormatShortDateW(const SYSTEMTIME& st) {
    wchar_t buf[16];
    std::swprintf(buf, 16, L"%02u/%02u", st.wMonth, st.wDay);
    return buf;
}

inline bool ParseIsoDateW(const std::wstring& s, SYSTEMTIME& out) {
    int y = 0, m = 0, d = 0;
    if (swscanf_s(s.c_str(), L"%d-%d-%d", &y, &m, &d) != 3) return false;
    SYSTEMTIME cand{};
    cand.wYear = static_cast<WORD>(y);
    cand.wMonth = static_cast<WORD>(m);
    cand.wDay = static_cast<WORD>(d);
    if (!IsValidLocalDate(cand)) return false;
    out = cand;
    return true;
}

inline void MakeDefaultCustomDateRange(SYSTEMTIME& outStart, SYSTEMTIME& outEnd) {
    outEnd = LocalDateFromOffsetDays(0);
    outStart = LocalDateFromOffsetDays(-6);
}

struct TimeRangeSpec {
    int preset = 2; // 0=Today, 1=7d, 2=30d, 3=All, 4=Custom
    SYSTEMTIME customStart{};
    SYSTEMTIME customEnd{};

    void EnsureValidCustomDates() {
        if (!IsValidLocalDate(customStart) || !IsValidLocalDate(customEnd)) {
            MakeDefaultCustomDateRange(customStart, customEnd);
        }
        if (CompareLocalDate(customStart, customEnd) > 0) {
            std::swap(customStart, customEnd);
        }
    }
};

inline std::pair<std::optional<std::string>, std::optional<std::string>> ResolveTimeRangeBuckets(TimeRangeSpec spec) {
    switch (spec.preset) {
        case 0: return { OffsetDaysHourBucket(0, true), std::nullopt };
        case 1: return { OffsetDaysHourBucket(-7, false), std::nullopt };
        case 2: return { OffsetDaysHourBucket(-30, false), std::nullopt };
        case 4: {
            spec.EnsureValidCustomDates();
            return {
                FormatIsoDate(spec.customStart) + " 00:00",
                FormatIsoDate(spec.customEnd) + " 23:59"
            };
        }
        default: return { std::nullopt, std::nullopt };
    }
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

inline std::string GenerateShortId() {
    GUID g{};
    CoCreateGuid(&g);
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%08lx", static_cast<unsigned long>(g.Data1));
    return buf;
}

enum class ProbeMode : int {
    ProxyOnly = 0,
    EtwOnly = 1,
    Dual = 2
};

enum class ProxyEndpointMode : int {
    AutoNamedPipe = 0,
    ManualTcp = 1
};

struct WatchRule {
    std::string id;
    std::string name;
    std::string ipOrCidr;
    std::string portSpec;
    std::string protocol = "ALL";
    std::string processFilter;
    std::string hostFilter;
    bool enabled = true;
};

struct AppConfig {
    std::string language = "zh-CN";
    ProbeMode probeMode = ProbeMode::ProxyOnly;
    ProxyEndpointMode proxyEndpointMode = ProxyEndpointMode::AutoNamedPipe;
    std::string manualHost = "127.0.0.1";
    int manualPort = 9097;
    std::string manualSecret;
    double pollIntervalSeconds = 2.0;
    double flushIntervalSeconds = 15.0;
    bool minimizeToTrayOnClose = true;
    bool autostartEnabled = false;
    int autoPruneDays = 0;
    bool watchPresetsSeeded = false;
    std::vector<WatchRule> watchRules;

    static std::vector<WatchRule> DefaultPresetWatchRules() {
        return {
            { "default-https", "HTTPS (443)",           "", "443",                "TCP", "", "", true  },
            { "default-quic",  "QUIC / HTTP3 (443)",    "", "443",                "UDP", "", "", true  },
            { "default-http",  "HTTP (80)",             "", "80",                 "TCP", "", "", true  },
            { "default-dns",   "DNS (53)",              "", "53",                 "ALL", "", "", true  },
            { "default-ssh",   "SSH (22)",              "", "22",                 "TCP", "", "", false },
            { "default-rdp",   "RDP (3389)",            "", "3389",               "ALL", "", "", false },
            { "default-smb",   "SMB (445)",             "", "445",                "TCP", "", "", false },
            { "default-mail",  "Mail (25/465/587/993)", "", "25,465,587,993",     "TCP", "", "", false },
            { "default-db",    "DB (3306/5432/6379)",   "", "3306,5432,6379",     "TCP", "", "", false }
        };
    }

    static AppConfig CreateDefaults(const std::string& lang) {
        AppConfig cfg;
        cfg.language = lang;
        cfg.watchPresetsSeeded = true;
        cfg.watchRules = DefaultPresetWatchRules();
        return cfg;
    }
};

struct TrafficBucketKey {
    std::string hourBucket;
    std::string source;
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string protocol;
    std::string rule;
    std::string outbound;

    bool operator==(const TrafficBucketKey& o) const = default;
};

struct TrafficBucketKeyHash {
    size_t operator()(const TrafficBucketKey& k) const noexcept {
        auto h = std::hash<std::string>{};
        size_t res = h(k.hourBucket);
        auto mix = [&res](size_t v) { res ^= v + 0x9e3779b97f4a7c15ULL + (res << 6) + (res >> 2); };
        mix(h(k.source));
        mix(h(k.trafficType));
        mix(h(k.process));
        mix(h(k.host));
        mix(h(k.destIp));
        mix(std::hash<int>{}(k.destPort));
        mix(h(k.protocol));
        mix(h(k.rule));
        mix(h(k.outbound));
        return res;
    }
};

struct BytePair {
    int64_t up = 0;
    int64_t down = 0;
};

struct TrafficDelta {
    std::string hourBucket;
    std::string source;
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string protocol;
    std::string rule;
    std::string outbound;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
};

struct LiveConnectionRow {
    std::string source;
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string protocol;
    std::string rule;
    std::string outbound;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t uploadRateBps = 0;
    int64_t downloadRateBps = 0;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
    std::string EndpointDisplay() const {
        return destPort > 0 ? (destIp + ":" + std::to_string(destPort)) : destIp;
    }
    std::string TargetDisplay() const {
        return host.empty() ? EndpointDisplay() : host;
    }
};

struct ProbeSnapshot {
    std::string source;
    bool connected = false;
    std::string status;
    int64_t liveDownloadBps = 0;
    int64_t liveUploadBps = 0;
    int64_t proxyDownBps = 0;
    int64_t proxyUpBps = 0;
    int64_t directDownBps = 0;
    int64_t directUpBps = 0;
    int64_t systemDownBps = 0;
    int64_t systemUpBps = 0;
    std::vector<LiveConnectionRow> liveConnections;
    std::vector<TrafficDelta> deltas;
};

struct AggregateRow {
    std::string name;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    double sharePercent = 0.0;
    std::string outboundSummary;
    std::string outboundTooltip;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
};

struct CombinedTrafficRow {
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string outbound;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    double sharePercent = 0.0;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
    std::string HostDisplay() const { return host.empty() ? destIp : host; }
};

struct ProcessTreeNode {
    std::string process;
    std::string outboundSummary;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    double sharePercent = 0.0;
    std::vector<CombinedTrafficRow> children;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
};

struct LiveRateRankRow {
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string outbound;
    int64_t rateBps = 0;
    int64_t totalDirectionBytes = 0;
    double ratio = 0.0;

    std::string TargetDisplay() const { return host.empty() ? destIp : host; }
};

struct DetailedFlowRow {
    std::string source;
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string protocol;
    std::string rule;
    std::string outbound;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
    std::string EndpointText() const {
        return destPort > 0 ? (destIp + ":" + std::to_string(destPort)) : destIp;
    }
};

struct RawFlowExportRow {
    std::string hourBucket;
    std::string source;
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string protocol;
    std::string rule;
    std::string outbound;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
};

struct OverviewStats {
    std::string firstSeenAt;
    std::string lastSeenAt;
    int64_t proxyUploadBytes = 0;
    int64_t proxyDownloadBytes = 0;
    int64_t directBytes = 0;
    int64_t systemEtwBytes = 0;

    int64_t ProxyTotalBytes() const { return proxyUploadBytes + proxyDownloadBytes; }
};

struct WatchStatRow {
    WatchRule rule;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t liveDownloadBps = 0;
    int64_t liveUploadBps = 0;
    int activeMatchCount = 0;
    double sharePercent = 0.0;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
    std::string TargetSummary() const {
        std::vector<std::string> parts;
        if (!rule.ipOrCidr.empty()) parts.push_back("IP:" + rule.ipOrCidr);
        if (!rule.portSpec.empty()) parts.push_back("Port:" + rule.portSpec);
        if (!EqualsIgnoreCase(rule.protocol, "ALL") && !rule.protocol.empty())
            parts.push_back(ToUpperAscii(rule.protocol));
        if (!rule.processFilter.empty()) parts.push_back("Proc:" + rule.processFilter);
        if (!rule.hostFilter.empty()) parts.push_back("Host:" + rule.hostFilter);
        if (parts.empty()) return "*";
        std::string res;
        for (size_t i = 0; i < parts.size(); ++i) {
            if (i > 0) res += " | ";
            res += parts[i];
        }
        return res;
    }
};

} // namespace tl
