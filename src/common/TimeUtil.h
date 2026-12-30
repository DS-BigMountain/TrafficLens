#pragma once

#include <windows.h>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <optional>
#include <string>
#include <utility>

namespace tl {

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

inline std::string LocalHourRangeFromEpoch(int64_t hourEpoch) {
    SYSTEMTIME st = UtcEpochToLocalSystemTime(hourEpoch);
    int endHour = static_cast<int>(st.wHour) + 1;
    char buf[48];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:00-%02d:00",
        st.wYear, st.wMonth, st.wDay, st.wHour, endHour);
    return buf;
}

inline std::string ShortHourRangeFromEpoch(int64_t hourEpoch) {
    SYSTEMTIME st = UtcEpochToLocalSystemTime(hourEpoch);
    int endHour = static_cast<int>(st.wHour) + 1;
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%02u:00-%02d:00", st.wHour, endHour);
    return buf;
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

} // namespace tl
