#pragma once

#include <windows.h>
#include <objbase.h>
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <iomanip>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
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

// =========================================================================
// UTC Unix Epoch 时间基准工具（用于 Schema v2 无时区漂移持久化与高速整型索引）
// =========================================================================
inline int64_t FileTimeToUnixSeconds(const FILETIME& ft) {
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kEpochDiff = 11644473600ULL;
    uint64_t sec = uli.QuadPart / 10000000ULL;
    return sec >= kEpochDiff ? static_cast<int64_t>(sec - kEpochDiff) : 0;
}

inline FILETIME UnixSecondsToFileTime(int64_t unixSec) {
    constexpr uint64_t kEpochDiff = 11644473600ULL;
    uint64_t totalSec = (unixSec > 0 ? static_cast<uint64_t>(unixSec) : 0ULL) + kEpochDiff;
    ULARGE_INTEGER uli{};
    uli.QuadPart = totalSec * 10000000ULL;
    FILETIME ft{};
    ft.dwLowDateTime = uli.LowPart;
    ft.dwHighDateTime = uli.HighPart;
    return ft;
}

inline int64_t CurrentUtcEpochSeconds() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return FileTimeToUnixSeconds(ft);
}

inline int64_t CurrentUtcEpochMillis() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kEpochDiffMs = 11644473600000ULL;
    uint64_t ms = uli.QuadPart / 10000ULL;
    return ms >= kEpochDiffMs ? static_cast<int64_t>(ms - kEpochDiffMs) : 0;
}

inline SYSTEMTIME UtcEpochToLocalSystemTime(int64_t unixSec) {
    FILETIME utcFt = UnixSecondsToFileTime(unixSec);
    SYSTEMTIME utcSt{};
    FileTimeToSystemTime(&utcFt, &utcSt);
    SYSTEMTIME localSt{};
    if (SystemTimeToTzSpecificLocalTime(nullptr, &utcSt, &localSt)) {
        return localSt;
    }
    FILETIME localFt{};
    FileTimeToLocalFileTime(&utcFt, &localFt);
    FileTimeToSystemTime(&localFt, &localSt);
    return localSt;
}

inline int64_t LocalSystemTimeToUtcEpoch(const SYSTEMTIME& localSt) {
    SYSTEMTIME utcSt{};
    if (TzSpecificLocalTimeToSystemTime(nullptr, &localSt, &utcSt)) {
        FILETIME utcFt{};
        if (SystemTimeToFileTime(&utcSt, &utcFt)) {
            return FileTimeToUnixSeconds(utcFt);
        }
    }
    FILETIME localFt{};
    if (!SystemTimeToFileTime(&localSt, &localFt)) return 0;
    FILETIME utcFt{};
    if (!LocalFileTimeToFileTime(&localFt, &utcFt)) return 0;
    return FileTimeToUnixSeconds(utcFt);
}

inline int64_t FloorToHourEpoch(int64_t unixSec) {
    if (unixSec <= 0) return 0;
    SYSTEMTIME localSt = UtcEpochToLocalSystemTime(unixSec);
    localSt.wMinute = 0;
    localSt.wSecond = 0;
    localSt.wMilliseconds = 0;
    int64_t floored = LocalSystemTimeToUtcEpoch(localSt);
    return floored > 0 ? floored : ((unixSec / 3600LL) * 3600LL);
}

inline int64_t CurrentUtcHourEpoch() {
    return FloorToHourEpoch(CurrentUtcEpochSeconds());
}

inline std::string LocalHourBucketFromEpoch(int64_t hourEpoch) {
    return FormatLocalTime(UtcEpochToLocalSystemTime(hourEpoch), true);
}

inline std::string LocalTimestampFromEpoch(int64_t unixSec) {
    if (unixSec <= 0) return {};
    return FormatLocalTime(UtcEpochToLocalSystemTime(unixSec), false);
}

inline int64_t LocalDayStartEpochFromUtcEpoch(int64_t unixSec) {
    SYSTEMTIME st = UtcEpochToLocalSystemTime(unixSec);
    st.wHour = 0;
    st.wMinute = 0;
    st.wSecond = 0;
    st.wMilliseconds = 0;
    return LocalSystemTimeToUtcEpoch(st);
}

inline int64_t EpochFromLocalHourBucket(const std::string& bucket) {
    int y = 0, m = 0, d = 0, h = 0, mi = 0, sc = 0;
    int parsed = sscanf_s(bucket.c_str(), "%d-%d-%d %d:%d:%d", &y, &m, &d, &h, &mi, &sc);
    if (parsed < 4) return 0;
    SYSTEMTIME st{};
    st.wYear = static_cast<WORD>(y);
    st.wMonth = static_cast<WORD>(m);
    st.wDay = static_cast<WORD>(d);
    st.wHour = static_cast<WORD>(h);
    st.wMinute = static_cast<WORD>(parsed >= 5 ? mi : 0);
    st.wSecond = static_cast<WORD>(parsed >= 6 ? sc : 0);
    return FloorToHourEpoch(LocalSystemTimeToUtcEpoch(st));
}

inline SYSTEMTIME LocalDateFromOffsetDays(int deltaDays) {
    SYSTEMTIME nowLocal{};
    GetLocalTime(&nowLocal);
    nowLocal.wHour = 12;
    nowLocal.wMinute = 0;
    nowLocal.wSecond = 0;
    nowLocal.wMilliseconds = 0;
    FILETIME ft{};
    if (SystemTimeToFileTime(&nowLocal, &ft)) {
        ULARGE_INTEGER uli{};
        uli.LowPart = ft.dwLowDateTime;
        uli.HighPart = ft.dwHighDateTime;
        int64_t ticks = static_cast<int64_t>(uli.QuadPart) + static_cast<int64_t>(deltaDays) * 86400LL * 10000000LL;
        uli.QuadPart = static_cast<ULONGLONG>(ticks > 0 ? ticks : 0);
        ft.dwLowDateTime = uli.LowPart;
        ft.dwHighDateTime = uli.HighPart;
        SYSTEMTIME st{};
        if (FileTimeToSystemTime(&ft, &st)) {
            st.wHour = 0;
            st.wMinute = 0;
            st.wSecond = 0;
            st.wMilliseconds = 0;
            return st;
        }
    }
    nowLocal.wHour = 0;
    return nowLocal;
}

inline std::string OffsetDaysHourBucket(int deltaDays, bool startOfDay = false) {
    if (startOfDay) {
        return FormatLocalTime(LocalDateFromOffsetDays(deltaDays), true);
    }
    int64_t shifted = CurrentUtcEpochSeconds() + static_cast<int64_t>(deltaDays) * 86400LL;
    return FormatLocalTime(UtcEpochToLocalSystemTime(shifted > 0 ? shifted : 0), true);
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
    // 可选小时级精准缩放（由趋势图点击某小时柱体触发）
    std::optional<int64_t> exactStartEpoch;
    std::optional<int64_t> exactEndEpoch;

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
    if (spec.exactStartEpoch.has_value() || spec.exactEndEpoch.has_value()) {
        std::optional<std::string> s, e;
        if (spec.exactStartEpoch.has_value()) s = LocalHourBucketFromEpoch(*spec.exactStartEpoch);
        if (spec.exactEndEpoch.has_value())   e = LocalHourBucketFromEpoch(*spec.exactEndEpoch);
        return { s, e };
    }
    switch (spec.preset) {
        case 0: return { OffsetDaysHourBucket(0, true), std::nullopt };
        case 1: return { OffsetDaysHourBucket(-6, true), std::nullopt };
        case 2: return { OffsetDaysHourBucket(-29, true), std::nullopt };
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

inline std::pair<std::optional<int64_t>, std::optional<int64_t>> ResolveTimeRangeEpochs(TimeRangeSpec spec) {
    if (spec.exactStartEpoch.has_value() || spec.exactEndEpoch.has_value()) {
        return { spec.exactStartEpoch, spec.exactEndEpoch };
    }
    switch (spec.preset) {
        case 0: {
            SYSTEMTIME today = LocalDateFromOffsetDays(0);
            return { FloorToHourEpoch(LocalSystemTimeToUtcEpoch(today)), std::nullopt };
        }
        case 1: {
            SYSTEMTIME d7 = LocalDateFromOffsetDays(-6);
            return { FloorToHourEpoch(LocalSystemTimeToUtcEpoch(d7)), std::nullopt };
        }
        case 2: {
            SYSTEMTIME d30 = LocalDateFromOffsetDays(-29);
            return { FloorToHourEpoch(LocalSystemTimeToUtcEpoch(d30)), std::nullopt };
        }
        case 4: {
            spec.EnsureValidCustomDates();
            SYSTEMTIME s = spec.customStart;
            s.wHour = 0; s.wMinute = 0; s.wSecond = 0; s.wMilliseconds = 0;
            SYSTEMTIME e = spec.customEnd;
            e.wHour = 23; e.wMinute = 0; e.wSecond = 0; e.wMilliseconds = 0;
            return { FloorToHourEpoch(LocalSystemTimeToUtcEpoch(s)), FloorToHourEpoch(LocalSystemTimeToUtcEpoch(e)) };
        }
        default:
            return { std::nullopt, std::nullopt };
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

enum class ProbeMode : int {
    ProxyOnly = 0,
    EtwOnly = 1,
    Dual = 2
};

enum class ProxyEndpointMode : int {
    AutoNamedPipe = 0,
    ManualTcp = 1
};

enum class ThemeMode : int {
    System = 0,
    Light = 1,
    Dark = 2
};

enum class ProbeHealthState : int {
    Disabled = 0,
    Disconnected = 1,
    Connecting = 2,
    Connected = 3,
    Degraded = 4,
    PermissionDenied = 5,
    Error = 6
};

struct ProbeHealth {
    ProbeHealthState state = ProbeHealthState::Disabled;
    std::string endpointLabel;
    std::string kernelVersion;
    std::string statusKey;      // 本地化键（如 Probe.Proxy.Connected）
    std::string statusDetail;   // 附加详情或错误码
    int activeFlows = 0;
    uint64_t droppedEvents = 0;
    bool usingWebSocket = false;
    bool logsStreamConnected = false;
    uint64_t parsedLogEvents = 0;
    uint64_t parsedLogErrors = 0;
    int64_t lastSuccessEpochMs = 0;
};

struct WatchRule {
    std::string id;
    std::string name;
    std::string ipOrCidr;
    std::string portSpec;
    std::string protocol = "ALL";
    std::string processFilter;
    std::string hostFilter;
    std::string excludeProcessFilter;
    std::string excludeHostFilter;
    std::string outboundFilter;
    int64_t dailyQuotaBytes = 0; // 单日流量告警阈值（字节，0=关闭）
    int64_t rateAlertBps = 0;    // 瞬时速率告警阈值（B/s，0=关闭）
    bool enabled = true;
};

enum class ProcessProxyMatchMode : int {
    ProcessName = 0, // 进程名匹配（如 discord.exe，支持通配符）
    FullPath = 1,    // 可执行文件完整路径匹配
    Directory = 2    // 目录前缀匹配（覆盖目录及子目录下全部进程）
};

enum class ProcessProxyRuleAction : int {
    Proxy = 0,  // 经 Clash SOCKS5 网关转发
    Direct = 1  // 显式排除（强制直连，优先于宽泛代理规则）
};

enum class ProcessProxyFailPolicy : int {
    FailClosed = 0, // 严格防泄漏：上游网关不可用时阻断白名单进程出站
    FailOpen = 1    // 熔断直连：上游网关不可用时自动回退物理网卡直连
};

struct ProcessProxyGroup {
    std::string id;
    std::string name;
    bool enabled = true;
    int socksPort = 0; // 0 = 沿用全局网关端口；1..65535 = 该策略分组专属目标 SOCKS5 端口（配合 Clash listeners / IN-NAME）
    std::string note;
};

struct ProcessProxyRule {
    std::string id;
    std::string groupId; // 所属策略分组 ID（空值自动归入默认策略）
    std::string target;
    ProcessProxyMatchMode matchMode = ProcessProxyMatchMode::ProcessName;
    ProcessProxyRuleAction action = ProcessProxyRuleAction::Proxy;
    bool proxyTcp = true;
    bool proxyUdp = true;
    bool proxyDns = true;        // 转发白名单进程直发的 DNS 53 查询
    bool includeChildren = true; // 自动继承子进程
    bool enabled = true;
    std::string note;
};

struct ProcessProxyConfig {
    static constexpr const char* kDefaultGroupId = "default";

    bool enabled = false;
    bool autoDetectGateway = true;
    std::string socksHost = "127.0.0.1";
    int socksPort = 7897;
    std::string socksUser;
    std::string socksPass;
    std::string socksPassEncPreserved;
    bool bypassLan = true;
    ProcessProxyFailPolicy failPolicy = ProcessProxyFailPolicy::FailClosed;
    bool enableLocalSniff = true;
    std::string dnsUpstream = "1.1.1.1";
    std::vector<std::string> customBypassCidrs;
    std::vector<ProcessProxyGroup> groups;
    std::vector<ProcessProxyRule> rules;

    void EnsureValidGroups() {
        std::vector<ProcessProxyGroup> clean;
        clean.reserve(groups.size() + 1);
        std::unordered_set<std::string> seen;
        for (auto& g : groups) {
            std::string gid = TrimAscii(g.id);
            if (gid.empty()) gid = GenerateShortId();
            if (!seen.insert(gid).second) continue;
            g.id = gid;
            g.name = TrimAscii(g.name);
            if (g.socksPort < 0 || g.socksPort > 65535) g.socksPort = 0;
            clean.push_back(std::move(g));
        }
        if (clean.empty()) {
            ProcessProxyGroup def;
            def.id = kDefaultGroupId;
            def.name = ""; // 空名称由界面按当前语言渲染为「默认策略」
            def.enabled = false;
            clean.push_back(std::move(def));
            seen.insert(kDefaultGroupId);
        }
        groups = std::move(clean);
        const std::string& fallbackId = groups.front().id;
        for (auto& r : rules) {
            std::string gid = TrimAscii(r.groupId);
            if (gid.empty() || seen.count(gid) == 0) {
                r.groupId = fallbackId;
            } else {
                r.groupId = gid;
            }
        }
        // 不变式约束：策略分组内若无任何已启用子项，自动取消该策略分组的启用状态
        for (auto& g : groups) {
            bool hasEnabledRule = false;
            for (const auto& r : rules) {
                if (r.groupId == g.id && r.enabled) {
                    hasEnabledRule = true;
                    break;
                }
            }
            if (!hasEnabledRule) {
                g.enabled = false;
            }
        }
    }

    size_t CountEnabledRulesInGroup(const std::string& gid) const {
        size_t n = 0;
        for (const auto& r : rules) {
            if (r.groupId == gid && r.enabled) ++n;
        }
        return n;
    }

    bool IsGroupEnabled(const std::string& gid) const {
        if (groups.empty()) return true;
        for (const auto& g : groups) {
            if (g.id == gid) return g.enabled;
        }
        return groups.front().enabled;
    }

    int ResolveGroupSocksPort(const std::string& gid) const {
        for (const auto& g : groups) {
            if (g.id == gid) return (g.socksPort >= 1 && g.socksPort <= 65535) ? g.socksPort : 0;
        }
        if (!groups.empty()) {
            int p = groups.front().socksPort;
            return (p >= 1 && p <= 65535) ? p : 0;
        }
        return 0;
    }
};

struct ProxyRuntimeInfo {
    bool valid = false;
    int mixedPort = 0;
    int socksPort = 0;
    int httpPort = 0;
    bool tunEnabled = false;
    bool snifferEnabled = false;
    std::string tunStack;

    int EffectiveSocksPort() const {
        if (mixedPort > 0) return mixedPort;
        if (socksPort > 0) return socksPort;
        return 0;
    }
};

struct ClashListenerInfo {
    std::string name;
    std::string type;
    int port = 0;
    std::string listen;
    bool udp = true;

    bool operator==(const ClashListenerInfo& o) const = default;
};

struct ClashCoreInfo {
    bool apiConnected = false;
    bool snifferKnown = false;
    bool snifferEnabled = false;
    bool snifferOverrideDestination = false;
    bool tunEnabled = false;
    std::string tunStack;
    std::string dnsListen;
    std::string bindAddress;
    int mixedPort = 0;
    int socksPort = 0;
    int httpPort = 0;
    std::vector<ClashListenerInfo> listeners;

    bool operator==(const ClashCoreInfo& o) const = default;

    int EffectiveSocksPort() const {
        if (mixedPort > 0) return mixedPort;
        if (socksPort > 0) return socksPort;
        for (const auto& l : listeners) {
            if (l.port >= 1 && l.port <= 65535 &&
                (EqualsIgnoreCase(l.type, "mixed") || EqualsIgnoreCase(l.type, "socks"))) {
                return l.port;
            }
        }
        return 0;
    }

    bool HasListenerOnPort(int port) const {
        if (port <= 0 || port > 65535) return false;
        if (mixedPort == port || socksPort == port) return true;
        for (const auto& l : listeners) {
            if (l.port == port) return true;
        }
        return false;
    }

    ProxyRuntimeInfo ToRuntimeInfo() const {
        ProxyRuntimeInfo rt;
        rt.valid = apiConnected;
        rt.mixedPort = mixedPort;
        rt.socksPort = socksPort;
        rt.httpPort = httpPort;
        rt.tunEnabled = tunEnabled;
        rt.snifferEnabled = snifferEnabled;
        rt.tunStack = tunStack;
        return rt;
    }

    static ClashCoreInfo FromRuntimeInfo(const ProxyRuntimeInfo& rt) {
        ClashCoreInfo info;
        info.apiConnected = rt.valid;
        info.mixedPort = rt.mixedPort;
        info.socksPort = rt.socksPort;
        info.httpPort = rt.httpPort;
        info.tunEnabled = rt.tunEnabled;
        info.tunStack = rt.tunStack;
        info.snifferKnown = rt.valid;
        info.snifferEnabled = rt.snifferEnabled;
        return info;
    }
};

struct ProcessProxyRuleTelemetry {
    uint64_t hitCount = 0;
    int activeFlows = 0;
    uint64_t failCount = 0;
    int64_t lastHitEpochSec = 0;
    std::string lastProcess;
    std::string lastError;
};

struct ProcessProxyTelemetrySnapshot {
    std::unordered_map<std::string, ProcessProxyRuleTelemetry> byRuleId;
    std::unordered_map<std::string, ProcessProxyRuleTelemetry> byGroupId;
};

struct ProcessProxyPortProbeResult {
    std::string host;
    int port = 0;
    bool reachable = false;
    bool udpSupported = false;
    int latencyMs = -1;
    std::string detail;
};

struct RunningProcessEntry {
    uint32_t pid = 0;
    std::string name;
    std::string fullPath;
    std::string directory;
};

struct WindowsSystemProxyInfo {
    bool enabled = false;
    std::string server;
    std::string pacUrl;
    std::string bypassList;
    bool winHttpEnabled = false;
    std::string winHttpServer;
};

struct ProcessProxyDriverStatus {
    bool installed = false;
    bool running = false;
    bool accessDenied = false;
    uint32_t versionRaw = 0;
    std::string versionText;
    std::string detail;
};

enum class ProcessProxyState : int {
    Stopped = 0,
    Running = 1,
    DriverMissing = 2,
    NeedAdmin = 3,
    GatewayUnavailable = 4,
    Error = 5,
    WaitingForAdapter = 6,
    Degraded = 7
};

struct ProcessProxyStats {
    ProcessProxyState state = ProcessProxyState::Stopped;
    std::string statusKey = "Redirect.State.Stopped";
    std::string statusDetail;
    bool driverPresent = false;
    std::string activeSocksHost = "127.0.0.1";
    int activeSocksPort = 0;
    bool gatewayAutoDetected = false;
    bool clashTunEnabled = false;
    bool clashSnifferEnabled = false;
    int activeTcpFlows = 0;
    int activeUdpSessions = 0;
    uint64_t totalRedirectedTcp = 0;
    uint64_t totalRedirectedUdp = 0;
    int64_t redirectedUpBytes = 0;
    int64_t redirectedDownBytes = 0;
    int enabledRuleCount = 0;

    // 扩展诊断与可观测性字段（均具备向后兼容安全默认值）
    bool systemProxyEnabled = false;
    std::string systemProxyServer;
    std::string systemProxyPacUrl;
    bool clashSnifferKnown = false;
    bool clashSnifferOverrideDestination = false;
    bool driverInstalled = false;
    bool driverRunning = false;
    std::string driverVersion;
    std::string driverDetail;
    bool gatewayHealthy = false;
    bool failOpenActive = false;
    uint64_t relayFailCount = 0;
    std::string lastRelayError;
    bool ipv6RelayActive = false;
    std::vector<std::string> unhealthyGroupIds;
};

using ProcessProxyStatus = ProcessProxyStats;

struct WindowPlacementConfig {
    bool valid = false;
    int x = 0;
    int y = 0;
    int width = 0;
    int height = 0;
    bool maximized = false;
};

struct AppConfig {
    int schemaVersion = 2;
    std::string language = "zh-CN";
    ThemeMode themeMode = ThemeMode::System;
    ProbeMode probeMode = ProbeMode::ProxyOnly;
    ProxyEndpointMode proxyEndpointMode = ProxyEndpointMode::AutoNamedPipe;
    std::string manualHost = "127.0.0.1";
    int manualPort = 9097;
    std::string manualSecret;
    std::string manualSecretEncPreserved;
    std::string preferredPipeName; // 用户在自动发现多个管道时可选指定
    bool useWebSocketProxy = true;
    double pollIntervalSeconds = 2.0;
    double flushIntervalSeconds = 15.0;
    bool dualDeduplicate = true;
    bool ignoreLanTrafficInEtw = false;
    std::vector<std::string> dualExcludeProcesses;
    bool minimizeToTrayOnClose = true;
    bool autostartEnabled = false;
    bool elevatedAutostart = false;
    bool rememberWindowPlacement = true;
    int preferredRuleKernel = 0; // 0=Clash,1=SingBox,2=Surge,3=V2Ray
    int autoPruneDays = 0;
    bool watchPresetsSeeded = false;
    WindowPlacementConfig windowPlacement;
    std::unordered_map<std::string, std::vector<int>> columnWidths;
    std::vector<WatchRule> watchRules;
    ProcessProxyConfig processProxy;

    static std::vector<std::string> DefaultDualExcludeProcesses() {
        return {
            "mihomo.exe",
            "verge-mihomo.exe",
            "verge-mihomo-alpha.exe",
            "clash-verge.exe",
            "clash-verge-service.exe",
            "clash-meta.exe",
            "clash.exe",
            "sing-box.exe",
            "flclashcore.exe",
            "nyanpasu-service.exe"
        };
    }

    static std::vector<WatchRule> DefaultPresetWatchRules() {
        return {
            { "default-https", "HTTPS (443)",           "", "443",            "TCP", "", "", "", "", "", 0, 0, true  },
            { "default-quic",  "QUIC / HTTP3 (443)",    "", "443",            "UDP", "", "", "", "", "", 0, 0, true  },
            { "default-http",  "HTTP (80)",             "", "80",             "TCP", "", "", "", "", "", 0, 0, true  },
            { "default-dns",   "DNS (53)",              "", "53",             "ALL", "", "", "", "", "", 0, 0, true  },
            { "default-ssh",   "SSH (22)",              "", "22",             "TCP", "", "", "", "", "", 0, 0, false },
            { "default-rdp",   "RDP (3389)",            "", "3389",           "ALL", "", "", "", "", "", 0, 0, false },
            { "default-smb",   "SMB (445)",             "", "445",            "TCP", "", "", "", "", "", 0, 0, false },
            { "default-mail",  "Mail (25/465/587/993)", "", "25,465,587,993", "TCP", "", "", "", "", "", 0, 0, false },
            { "default-db",    "DB (3306/5432/6379)",   "", "3306,5432,6379", "TCP", "", "", "", "", "", 0, 0, false }
        };
    }

    static AppConfig CreateDefaults(const std::string& lang) {
        AppConfig cfg;
        cfg.language = lang;
        cfg.watchPresetsSeeded = true;
        cfg.watchRules = DefaultPresetWatchRules();
        cfg.dualExcludeProcesses = DefaultDualExcludeProcesses();
        return cfg;
    }
};

struct TrafficBucketKey {
    int64_t hourEpoch = 0;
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
    std::string sourceIp;
    int inboundPort = 0;
    std::string inboundType;

    bool operator==(const TrafficBucketKey& o) const {
        return hourEpoch == o.hourEpoch &&
               source == o.source &&
               trafficType == o.trafficType &&
               process == o.process &&
               host == o.host &&
               destIp == o.destIp &&
               destPort == o.destPort &&
               protocol == o.protocol &&
               rule == o.rule &&
               outbound == o.outbound &&
               sourceIp == o.sourceIp &&
               inboundPort == o.inboundPort &&
               inboundType == o.inboundType;
    }
};

struct TrafficBucketKeyHash {
    size_t operator()(const TrafficBucketKey& k) const noexcept {
        auto h = std::hash<std::string>{};
        size_t res = std::hash<int64_t>{}(k.hourEpoch);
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
        mix(h(k.sourceIp));
        mix(std::hash<int>{}(k.inboundPort));
        mix(h(k.inboundType));
        return res;
    }
};

struct BytePair {
    int64_t up = 0;
    int64_t down = 0;
};

struct TrafficMetrics {
    int64_t up = 0;
    int64_t down = 0;
    int64_t connCount = 0;
    int64_t failCount = 0;
};

struct TrafficDelta {
    int64_t hourEpoch = 0;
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
    std::string sourceIp;
    int inboundPort = 0;
    std::string inboundType;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t connCount = 0;
    int64_t failCount = 0;
};

struct ConnectionEventRow {
    int64_t id = 0;
    int64_t timestampEpoch = 0;
    std::string source;      // "proxy_log" | "process_proxy" | "proxy" | "etw"
    std::string eventKind;   // "CONNECTED" | "DIAL_ERROR" | "REJECT" | "RELAY_ERROR" | "HOURLY_HIST"
    std::string trafficType; // "PROXY" | "DIRECT" | "REJECT" | "SYSTEM"
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string protocol;
    std::string rule;
    std::string outbound;
    std::string sourceIp;
    std::string errorReason;
};

struct ProxyLogEntry {
    uint64_t seq = 0;
    int64_t timestampEpoch = 0;
    int32_t timestampMs = 0;
    std::string level;       // "DEBUG" | "INFO" | "WARNING" | "ERROR"
    std::string source;      // "proxy_log" | "process_proxy" | "etw" | "proxy" | "db_event"
    std::string eventKind;   // "CONNECTED" | "DIAL_ERROR" | "REJECT" | "RELAY_ERROR" | "RAW_LOG"
    std::string trafficType; // "PROXY" | "DIRECT" | "REJECT" | "SYSTEM" | ""
    std::string protocol;    // "TCP" | "UDP" | ""
    std::string sourceIp;
    int srcPort = 0;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string rule;
    std::string outbound;
    std::string payload;     // 完整轨迹文本（含原始代理内核日志或历史事件还原轨迹）
};

struct LiveConnectionRow {
    std::string id;           // 代理连接唯一 ID（用于 DELETE /connections/{id}）
    std::string source;
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    int srcPort = 0;
    std::string sourceIp;     // 来源客户端 IP（本机/热点设备/同局域网设备）
    std::string inboundIp;    // 本机被接入的监听 IP
    int inboundPort = 0;      // 本机代理监听端口（如 7897 / 7890）
    std::string inboundType;  // 入站方式（HTTP / Socks5 / Mixed / TUN / ETW 等）
    std::string inboundName;  // Mihomo 入站监听器名称
    int clientKind = 0;       // 0=Local, 1=Hotspot, 2=Lan
    std::string protocol;
    std::string rule;
    std::string outbound;
    std::string chainSummary; // 完整代理策略链（如 Node-JP <- Auto <- PROXY）
    int64_t startedEpochSec = 0;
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
    ProbeHealth health;
    int64_t liveDownloadBps = 0;
    int64_t liveUploadBps = 0;
    int64_t proxyDownBps = 0;
    int64_t proxyUpBps = 0;
    int64_t directDownBps = 0;
    int64_t directUpBps = 0;
    int64_t rejectDownBps = 0;
    int64_t rejectUpBps = 0;
    int64_t systemDownBps = 0;
    int64_t systemUpBps = 0;
    int64_t rawEtwDownBps = 0;
    int64_t rawEtwUpBps = 0;
    int64_t excludedEtwBytes = 0;
    std::vector<LiveConnectionRow> liveConnections;
    std::vector<TrafficDelta> deltas;
    std::vector<ConnectionEventRow> events;
};

// 多维交叉下钻筛选上下文
struct DrillFilter {
    std::optional<std::string> process;
    std::optional<std::string> host;
    std::optional<std::string> destIp;
    std::optional<std::string> protocol;
    std::optional<int> destPort;
    std::optional<std::string> rule;
    std::optional<std::string> outbound;
    std::optional<std::string> sourceIp;
    std::optional<int> inboundPort;
    std::optional<std::string> inboundType;
    std::vector<std::string> keywords;

    bool AddKeyword(const std::string& raw) {
        std::string kw = TrimAscii(raw);
        if (kw.empty()) return false;
        for (const auto& existing : keywords) {
            if (EqualsIgnoreCase(existing, kw)) return false;
        }
        if (keywords.size() >= 12) return false;
        keywords.push_back(std::move(kw));
        return true;
    }

    bool RemoveKeyword(const std::string& raw) {
        std::string kw = TrimAscii(raw);
        for (auto it = keywords.begin(); it != keywords.end(); ++it) {
            if (EqualsIgnoreCase(*it, kw)) {
                keywords.erase(it);
                return true;
            }
        }
        return false;
    }

    bool IsEmpty() const {
        return !process && !host && !destIp && !protocol && !destPort && !rule && !outbound &&
               !sourceIp && !inboundPort && !inboundType && keywords.empty();
    }
    void Clear() {
        process.reset();
        host.reset();
        destIp.reset();
        protocol.reset();
        destPort.reset();
        rule.reset();
        outbound.reset();
        sourceIp.reset();
        inboundPort.reset();
        inboundType.reset();
        keywords.clear();
    }
};

struct HourlyTrendPoint {
    int64_t bucketEpoch = 0;
    std::string label;
    int64_t proxyBytes = 0;
    int64_t directBytes = 0;
    int64_t systemBytes = 0;
    int64_t rejectBytes = 0;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;

    int64_t TotalBytes() const { return proxyBytes + directBytes + systemBytes + rejectBytes; }
};

struct AggregateRow {
    std::string name;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t proxyBytes = 0;
    int64_t directBytes = 0;
    int64_t systemBytes = 0;
    int64_t rejectBytes = 0;
    int64_t connCount = 0;
    int64_t failCount = 0;
    double sharePercent = 0.0;
    std::string primaryOutbound;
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
    std::string trafficType;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t proxyBytes = 0;
    int64_t directBytes = 0;
    int64_t systemBytes = 0;
    int64_t rejectBytes = 0;
    int64_t connCount = 0;
    int64_t failCount = 0;
    double sharePercent = 0.0;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
    std::string HostDisplay() const { return host.empty() ? destIp : host; }
};

struct ProcessTreeNode {
    std::string process;
    std::string primaryOutbound;
    std::string outboundSummary;
    std::string outboundTooltip;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t proxyBytes = 0;
    int64_t directBytes = 0;
    int64_t systemBytes = 0;
    int64_t rejectBytes = 0;
    int64_t connCount = 0;
    int64_t failCount = 0;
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
    std::string sourceIp;
    int inboundPort = 0;
    std::string inboundType;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t connCount = 0;
    int64_t failCount = 0;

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
    std::string sourceIp;
    int inboundPort = 0;
    std::string inboundType;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t connCount = 0;
    int64_t failCount = 0;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
};

struct OverviewStats {
    std::string firstSeenAt;
    std::string lastSeenAt;
    int64_t proxyUploadBytes = 0;
    int64_t proxyDownloadBytes = 0;
    int64_t directUploadBytes = 0;
    int64_t directDownloadBytes = 0;
    int64_t systemUploadBytes = 0;
    int64_t systemDownloadBytes = 0;
    int64_t rejectUploadBytes = 0;
    int64_t rejectDownloadBytes = 0;
    int64_t directBytes = 0;
    int64_t systemEtwBytes = 0;
    int64_t totalConnCount = 0;
    int64_t totalFailCount = 0;
    int64_t rejectConnCount = 0;

    int64_t ProxyTotalBytes() const { return proxyUploadBytes + proxyDownloadBytes; }
    int64_t DirectTotalBytes() const {
        int64_t s = directUploadBytes + directDownloadBytes;
        return s > 0 ? s : directBytes;
    }
    int64_t SystemTotalBytes() const {
        int64_t s = systemUploadBytes + systemDownloadBytes;
        return s > 0 ? s : systemEtwBytes;
    }
    int64_t RejectTotalBytes() const { return rejectUploadBytes + rejectDownloadBytes; }
    int64_t AllTotalBytes() const {
        return ProxyTotalBytes() + DirectTotalBytes() + SystemTotalBytes() + RejectTotalBytes();
    }
};

struct DbStats {
    int64_t fileSizeBytes = 0;
    int64_t walSizeBytes = 0;
    int64_t hourlyRowCount = 0;
    int64_t dailyRowCount = 0;
    int64_t eventRowCount = 0;
    int64_t processCount = 0;
    std::string firstSeenAt;
    std::string lastSeenAt;
    int schemaVersion = 4;
    bool integrityOk = true;
    bool recoveredFromCorruption = false;
};

struct WatchStatRow {
    WatchRule rule;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t todayTotalBytes = 0;
    int64_t liveDownloadBps = 0;
    int64_t liveUploadBps = 0;
    int activeMatchCount = 0;
    double sharePercent = 0.0;
    bool quotaAlertActive = false;
    bool rateAlertActive = false;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
    std::string TargetSummary() const {
        std::vector<std::string> parts;
        if (!rule.ipOrCidr.empty()) parts.push_back("IP:" + rule.ipOrCidr);
        if (!rule.portSpec.empty()) parts.push_back("Port:" + rule.portSpec);
        if (!EqualsIgnoreCase(rule.protocol, "ALL") && !rule.protocol.empty())
            parts.push_back(ToUpperAscii(rule.protocol));
        if (!rule.processFilter.empty()) parts.push_back("Proc:" + rule.processFilter);
        if (!rule.hostFilter.empty()) parts.push_back("Host:" + rule.hostFilter);
        if (!rule.outboundFilter.empty()) parts.push_back("Out:" + rule.outboundFilter);
        if (!rule.excludeProcessFilter.empty()) parts.push_back("!Proc:" + rule.excludeProcessFilter);
        if (!rule.excludeHostFilter.empty()) parts.push_back("!Host:" + rule.excludeHostFilter);
        if (parts.empty()) return "*";
        std::string res;
        for (size_t i = 0; i < parts.size(); ++i) {
            if (i > 0) res += " | ";
            res += parts[i];
        }
        return res;
    }
};

enum class ExportMode : int {
    RawHourlyCsv = 0,
    ProcessSummaryCsv = 1,
    HostSummaryCsv = 2,
    RawHourlyJsonl = 3
};

} // namespace tl
