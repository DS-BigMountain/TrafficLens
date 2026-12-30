#include "ProcessPathService.h"
#include "../common/Types.h"
#include <tlhelp32.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace tl {

namespace {

struct TlUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct TlSystemProcessIdInformation {
    PVOID ProcessId;
    TlUnicodeString ImageName;
};

using FnNtQuerySystemInformation = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
constexpr ULONG kSystemProcessIdInformation = 88;
constexpr size_t kMaxPathCacheEntries = 2048;

struct PathCacheEntry {
    std::wstring path;
    uint64_t seq = 0;
};

std::mutex g_pathCacheMutex;
std::unordered_map<std::string, PathCacheEntry> g_pathCache;
std::unordered_map<std::string, std::chrono::steady_clock::time_point> g_negPathCache;
std::unordered_map<std::string, std::string> g_dirtyPaths;
std::chrono::steady_clock::time_point g_lastSnapshotTime{};
std::atomic<bool> g_snapshotInProgress{ false };
uint64_t g_lruSeq = 0;
std::atomic<uint64_t> g_cacheVersion{ 1 };

std::once_flag g_regIndexOnce;
std::unordered_map<std::string, std::wstring> g_regPathIndex;

void EvictLruLocked() {
    if (g_pathCache.size() <= kMaxPathCacheEntries) return;
    size_t toRemove = g_pathCache.size() - (kMaxPathCacheEntries * 3 / 4);
    std::vector<std::pair<uint64_t, std::string>> order;
    order.reserve(g_pathCache.size());
    for (const auto& [k, v] : g_pathCache) {
        order.emplace_back(v.seq, k);
    }
    std::nth_element(order.begin(), order.begin() + static_cast<std::ptrdiff_t>(toRemove), order.end(),
        [](const auto& a, const auto& b) { return a.first < b.first; });
    for (size_t i = 0; i < toRemove && i < order.size(); ++i) {
        g_pathCache.erase(order[i].second);
    }
}

bool FileExistsFast(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::string NormalizeProcKey(std::string_view name) {
    std::string k = ToLowerAscii(TrimAscii(name));
    if (k.empty() || k == "system" || k.rfind("pid:", 0) == 0 || k[0] == '<') return k;
    if (k.size() > 4 && k.substr(k.size() - 4) == ".exe") {
        return k;
    }
    k += ".exe";
    return k;
}

std::string ExtractExeKeyFromPathW(const std::wstring& fullPath) {
    size_t slash = fullPath.find_last_of(L"\\/");
    std::wstring fname = (slash != std::wstring::npos) ? fullPath.substr(slash + 1) : fullPath;
    return NormalizeProcKey(WideToUtf8(fname));
}

std::wstring CleanExeCommandLine(const std::wstring& rawInput) {
    std::wstring s = rawInput;
    while (!s.empty() && (s.front() == L' ' || s.front() == L'\t')) s.erase(s.begin());
    while (!s.empty() && (s.back() == L' ' || s.back() == L'\t')) s.pop_back();
    if (s.empty()) return {};

    if (s.find(L'%') != std::wstring::npos) {
        wchar_t expBuf[MAX_PATH * 4]{};
        DWORD n = ExpandEnvironmentStringsW(s.c_str(), expBuf, MAX_PATH * 4);
        if (n > 0 && n < MAX_PATH * 4) s.assign(expBuf);
    }

    if (s.rfind(L"\\??\\", 0) == 0) s.erase(0, 4);

    if (!s.empty() && s.front() == L'"') {
        size_t closeQ = s.find(L'"', 1);
        if (closeQ != std::wstring::npos) s = s.substr(1, closeQ - 1);
    }

    std::wstring lower = s;
    for (wchar_t& ch : lower) {
        if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
    }
    size_t exePos = std::wstring::npos;
    size_t searchFrom = 0;
    while (true) {
        size_t p = lower.find(L".exe", searchFrom);
        if (p == std::wstring::npos) break;
        size_t after = p + 4;
        if (after >= lower.size() || lower[after] == L' ' || lower[after] == L'\t' ||
            lower[after] == L'"' || lower[after] == L',' || lower[after] == L'\'') {
            exePos = p;
            break;
        }
        searchFrom = after;
    }
    if (exePos == std::wstring::npos) return {};
    s.resize(exePos + 4);
    for (wchar_t& ch : s) {
        if (ch == L'/') ch = L'\\';
    }

    if (s.size() < 7 || s[1] != L':' || s[2] != L'\\') return {};
    return s;
}

using DosDeviceMap = std::vector<std::pair<std::wstring, std::wstring>>;

FnNtQuerySystemInformation GetNtQuerySystemInformation() {
    static const FnNtQuerySystemInformation fn = []() -> FnNtQuerySystemInformation {
        HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
        return hNtdll
            ? reinterpret_cast<FnNtQuerySystemInformation>(GetProcAddress(hNtdll, "NtQuerySystemInformation"))
            : nullptr;
    }();
    return fn;
}

DosDeviceMap BuildDosDeviceMap() {
    DosDeviceMap map;
    wchar_t drv[3] = { L'A', L':', L'\0' };
    wchar_t target[512]{};
    for (wchar_t c = L'A'; c <= L'Z'; ++c) {
        drv[0] = c;
        if (QueryDosDeviceW(drv, target, 512) > 0) {
            map.emplace_back(std::wstring(target), std::wstring(drv));
        }
    }
    return map;
}

std::shared_ptr<const DosDeviceMap> GetCachedDosDeviceMap() {
    static std::mutex s_dosMapMutex;
    static std::shared_ptr<const DosDeviceMap> s_dosMap;
    static std::chrono::steady_clock::time_point s_dosMapUpdated{};

    auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(s_dosMapMutex);
        if (s_dosMap && s_dosMapUpdated.time_since_epoch().count() != 0 &&
            (now - s_dosMapUpdated) < std::chrono::seconds(30)) {
            return s_dosMap;
        }
    }

    auto fresh = std::make_shared<DosDeviceMap>(BuildDosDeviceMap());
    {
        std::lock_guard<std::mutex> lock(s_dosMapMutex);
        s_dosMap = fresh;
        s_dosMapUpdated = std::chrono::steady_clock::now();
    }
    return fresh;
}

std::wstring QueryProcessPathByNt(DWORD pid, FnNtQuerySystemInformation fnNt, const DosDeviceMap& dosMap) {
    if (!fnNt || pid <= 4) return {};
    wchar_t buf[1024]{};
    TlSystemProcessIdInformation info{};
    info.ProcessId = reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(pid));
    info.ImageName.Length = 0;
    info.ImageName.MaximumLength = sizeof(buf);
    info.ImageName.Buffer = buf;
    ULONG retLen = 0;
    if (fnNt(kSystemProcessIdInformation, &info, sizeof(info), &retLen) != 0 || info.ImageName.Length == 0) {
        return {};
    }
    std::wstring ntPath(buf, info.ImageName.Length / sizeof(wchar_t));
    for (const auto& [dev, drv] : dosMap) {
        if (ntPath.size() > dev.size() &&
            _wcsnicmp(ntPath.c_str(), dev.c_str(), dev.size()) == 0 &&
            ntPath[dev.size()] == L'\\') {
            return drv + ntPath.substr(dev.size());
        }
    }
    return {};
}

void IndexRegistryValueNamesAsExe(HKEY root, const wchar_t* subKey, std::unordered_map<std::string, std::wstring>& out) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) return;
    wchar_t nameBuf[1024];
    for (DWORD idx = 0; ; ++idx) {
        DWORD nameLen = 1024;
        LONG st = RegEnumValueW(hKey, idx, nameBuf, &nameLen, nullptr, nullptr, nullptr, nullptr);
        if (st == ERROR_NO_MORE_ITEMS) break;
        if (st != ERROR_SUCCESS) continue;
        std::wstring cleaned = CleanExeCommandLine(std::wstring(nameBuf, nameLen));
        if (cleaned.empty()) continue;
        std::string key = ExtractExeKeyFromPathW(cleaned);
        if (!key.empty() && out.find(key) == out.end() && FileExistsFast(cleaned)) {
            out.emplace(std::move(key), std::move(cleaned));
        }
    }
    RegCloseKey(hKey);
}

void IndexServicesImagePaths(std::unordered_map<std::string, std::wstring>& out) {
    HKEY hRoot = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &hRoot) != ERROR_SUCCESS) return;
    wchar_t subName[256];
    for (DWORD idx = 0; ; ++idx) {
        DWORD subLen = 256;
        LONG st = RegEnumKeyExW(hRoot, idx, subName, &subLen, nullptr, nullptr, nullptr, nullptr);
        if (st == ERROR_NO_MORE_ITEMS) break;
        if (st != ERROR_SUCCESS) continue;
        HKEY hSvc = nullptr;
        if (RegOpenKeyExW(hRoot, subName, 0, KEY_READ, &hSvc) == ERROR_SUCCESS) {
            wchar_t valBuf[1024]{};
            DWORD valBytes = sizeof(valBuf) - sizeof(wchar_t);
            DWORD type = 0;
            if (RegQueryValueExW(hSvc, L"ImagePath", nullptr, &type, reinterpret_cast<BYTE*>(valBuf), &valBytes) == ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ)) {
                valBuf[std::min<size_t>(valBytes / sizeof(wchar_t), 1023)] = L'\0';
                std::wstring cleaned = CleanExeCommandLine(valBuf);
                if (!cleaned.empty()) {
                    std::string key = ExtractExeKeyFromPathW(cleaned);
                    if (!key.empty() && out.find(key) == out.end() && FileExistsFast(cleaned)) {
                        out.emplace(std::move(key), std::move(cleaned));
                    }
                }
            }
            RegCloseKey(hSvc);
        }
    }
    RegCloseKey(hRoot);
}

void IndexUninstallDisplayIcons(HKEY root, const wchar_t* subKey, std::unordered_map<std::string, std::wstring>& out) {
    HKEY hRoot = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ, &hRoot) != ERROR_SUCCESS) return;
    wchar_t subName[256];
    for (DWORD idx = 0; ; ++idx) {
        DWORD subLen = 256;
        LONG st = RegEnumKeyExW(hRoot, idx, subName, &subLen, nullptr, nullptr, nullptr, nullptr);
        if (st == ERROR_NO_MORE_ITEMS) break;
        if (st != ERROR_SUCCESS) continue;
        HKEY hApp = nullptr;
        if (RegOpenKeyExW(hRoot, subName, 0, KEY_READ, &hApp) == ERROR_SUCCESS) {
            wchar_t valBuf[1024]{};
            DWORD valBytes = sizeof(valBuf) - sizeof(wchar_t);
            DWORD type = 0;
            if (RegQueryValueExW(hApp, L"DisplayIcon", nullptr, &type, reinterpret_cast<BYTE*>(valBuf), &valBytes) == ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ)) {
                valBuf[std::min<size_t>(valBytes / sizeof(wchar_t), 1023)] = L'\0';
                std::wstring cleaned = CleanExeCommandLine(valBuf);
                if (!cleaned.empty()) {
                    std::string key = ExtractExeKeyFromPathW(cleaned);
                    if (!key.empty() && out.find(key) == out.end() && FileExistsFast(cleaned)) {
                        out.emplace(std::move(key), std::move(cleaned));
                    }
                }
            }
            RegCloseKey(hApp);
        }
    }
    RegCloseKey(hRoot);
}

void EnsureRegistryIndexLoaded() {
    std::call_once(g_regIndexOnce, []() {
        g_regPathIndex.reserve(1024);
        IndexRegistryValueNamesAsExe(HKEY_CURRENT_USER, L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", g_regPathIndex);
        IndexRegistryValueNamesAsExe(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store", g_regPathIndex);
        IndexRegistryValueNamesAsExe(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage\\AppSwitched", g_regPathIndex);
        IndexServicesImagePaths(g_regPathIndex);
        IndexUninstallDisplayIcons(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", g_regPathIndex);
        IndexUninstallDisplayIcons(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", g_regPathIndex);
        IndexUninstallDisplayIcons(HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", g_regPathIndex);
    });
}

std::wstring QueryAppPathsRegistry(HKEY rootKey, const std::wstring& exeName) {
    std::wstring subKey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\" + exeName;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(rootKey, subKey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) return {};
    wchar_t buf[MAX_PATH * 2]{};
    DWORD sz = sizeof(buf) - sizeof(wchar_t);
    DWORD type = 0;
    std::wstring result;
    if (RegQueryValueExW(hKey, nullptr, nullptr, &type, reinterpret_cast<BYTE*>(buf), &sz) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ)) {
        buf[std::min<size_t>(sz / sizeof(wchar_t), MAX_PATH * 2 - 1)] = L'\0';
        std::wstring cand = CleanExeCommandLine(buf);
        if (FileExistsFast(cand)) result = std::move(cand);
    }
    RegCloseKey(hKey);
    return result;
}

} // namespace

std::string ProcessPathService::NormalizeProcessKey(std::string_view name) {
    return NormalizeProcKey(name);
}

uint64_t ProcessPathService::CacheVersion() {
    return g_cacheVersion.load(std::memory_order_relaxed);
}

void ProcessPathService::RememberProcessPath(const std::string& processName, const std::wstring& fullPath, bool markDirty) {
    if (processName.empty() || fullPath.empty()) return;
    std::string key = NormalizeProcKey(processName);
    if (key.empty() || key[0] == '<' || key == "system" || key.rfind("pid:", 0) == 0) return;

    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(g_pathCacheMutex);
        auto it = g_pathCache.find(key);
        if (it == g_pathCache.end() || _wcsicmp(it->second.path.c_str(), fullPath.c_str()) != 0) {
            g_pathCache[key] = { fullPath, ++g_lruSeq };
            changed = true;
            if (markDirty) {
                g_dirtyPaths[key] = WideToUtf8(fullPath);
            }
            EvictLruLocked();
        } else {
            it->second.seq = ++g_lruSeq;
        }
    }
    if (changed) {
        g_cacheVersion.fetch_add(1, std::memory_order_relaxed);
    }
}

void ProcessPathService::LoadPersistedPaths(const std::unordered_map<std::string, std::string>& persistedUtf8) {
    if (persistedUtf8.empty()) return;
    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(g_pathCacheMutex);
        for (const auto& [k, v] : persistedUtf8) {
            if (k.empty() || v.empty()) continue;
            std::string normKey = NormalizeProcKey(k);
            if (normKey.empty() || normKey[0] == '<' || normKey == "system" || normKey.rfind("pid:", 0) == 0) continue;
            if (g_pathCache.find(normKey) == g_pathCache.end()) {
                g_pathCache.emplace(std::move(normKey), PathCacheEntry{ Utf8ToWide(v), ++g_lruSeq });
                changed = true;
            }
        }
        EvictLruLocked();
    }
    if (changed) g_cacheVersion.fetch_add(1, std::memory_order_relaxed);
}

void ProcessPathService::ClearCacheAndDirtyPaths() {
    {
        std::lock_guard<std::mutex> lock(g_pathCacheMutex);
        g_pathCache.clear();
        g_negPathCache.clear();
        g_dirtyPaths.clear();
        g_lastSnapshotTime = {};
    }
    g_cacheVersion.fetch_add(1, std::memory_order_relaxed);
}

std::unordered_map<std::string, std::string> ProcessPathService::DrainDirtyPaths() {
    std::unordered_map<std::string, std::string> out;
    std::lock_guard<std::mutex> lock(g_pathCacheMutex);
    out.swap(g_dirtyPaths);
    return out;
}

std::unordered_map<std::string, std::string> ProcessPathService::SnapshotCachedPathsUtf8() {
    std::unordered_map<std::string, std::string> out;
    std::lock_guard<std::mutex> lock(g_pathCacheMutex);
    out.reserve(g_pathCache.size());
    for (const auto& [k, v] : g_pathCache) {
        if (!k.empty() && !v.path.empty()) {
            out.emplace(k, WideToUtf8(v.path));
        }
    }
    return out;
}

std::wstring ProcessPathService::QueryPidImagePath(DWORD pid) {
    if (pid <= 4) return {};
    auto fnNt = GetNtQuerySystemInformation();
    if (fnNt) {
        auto dosMap = GetCachedDosDeviceMap();
        std::wstring p = QueryProcessPathByNt(pid, fnNt, *dosMap);
        if (!p.empty()) return p;
    }
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProc) {
        wchar_t pathBuf[MAX_PATH * 2]{};
        DWORD sz = MAX_PATH * 2;
        std::wstring found;
        if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &sz) && sz > 0) {
            found.assign(pathBuf, sz);
        }
        CloseHandle(hProc);
        if (!found.empty()) return found;
    }
    return {};
}

std::string ProcessPathService::QueryPidProcessName(DWORD pid) {
    if (pid == 0 || pid == 4) return "System";
    std::wstring path = QueryPidImagePath(pid);
    if (!path.empty()) {
        size_t slash = path.find_last_of(L"\\/");
        std::wstring fname = (slash != std::wstring::npos) ? path.substr(slash + 1) : path;
        std::string name = WideToUtf8(fname);
        RememberProcessPath(name, path);
        return name;
    }
    return "pid:" + std::to_string(pid);
}

void ProcessPathService::RefreshRunningProcessCache() {
    auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(g_pathCacheMutex);
        if (g_lastSnapshotTime.time_since_epoch().count() != 0 &&
            (now - g_lastSnapshotTime) < std::chrono::seconds(8)) {
            return;
        }
    }
    if (g_snapshotInProgress.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    struct SnapshotGuard {
        std::atomic<bool>& flag;
        ~SnapshotGuard() { flag.store(false, std::memory_order_release); }
    } snapshotGuard{ g_snapshotInProgress };

    auto fnNt = GetNtQuerySystemInformation();
    auto dosMap = fnNt ? GetCachedDosDeviceMap() : nullptr;

    std::unordered_map<std::string, std::wstring> discovered;
    bool snapshotOk = false;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        snapshotOk = true;
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                std::string key = NormalizeProcKey(WideToUtf8(pe.szExeFile));
                if (key.empty() || key == "system" || discovered.count(key)) continue;

                std::wstring found;
                if (fnNt && dosMap) {
                    found = QueryProcessPathByNt(pe.th32ProcessID, fnNt, *dosMap);
                }
                if (found.empty()) {
                    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                    if (hProc) {
                        wchar_t pathBuf[MAX_PATH * 2]{};
                        DWORD sz = MAX_PATH * 2;
                        if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &sz) && sz > 0) {
                            found.assign(pathBuf, sz);
                        }
                        CloseHandle(hProc);
                    }
                }
                if (!found.empty() && FileExistsFast(found)) {
                    discovered.emplace(std::move(key), std::move(found));
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }

    if (snapshotOk) {
        bool anyNew = false;
        {
            std::lock_guard<std::mutex> lock(g_pathCacheMutex);
            for (auto& [k, v] : discovered) {
                auto it = g_pathCache.find(k);
                if (it == g_pathCache.end() || _wcsicmp(it->second.path.c_str(), v.c_str()) != 0) {
                    g_dirtyPaths[k] = WideToUtf8(v);
                    g_pathCache[k] = { std::move(v), ++g_lruSeq };
                    anyNew = true;
                } else {
                    it->second.seq = ++g_lruSeq;
                }
            }
            if (!discovered.empty()) EvictLruLocked();
            g_lastSnapshotTime = std::chrono::steady_clock::now();
        }
        if (anyNew) g_cacheVersion.fetch_add(1, std::memory_order_relaxed);
    }
}

std::wstring ProcessPathService::LookupCachedPathOnly(const std::string& processName) {
    std::string trimmed = TrimAscii(processName);
    if (trimmed.empty() || trimmed[0] == '<') return {};
    std::string targetKey = NormalizeProcKey(trimmed);
    if (targetKey.empty() || targetKey == "system" || targetKey.rfind("pid:", 0) == 0) return {};
    std::lock_guard<std::mutex> lock(g_pathCacheMutex);
    auto it = g_pathCache.find(targetKey);
    if (it != g_pathCache.end()) {
        it->second.seq = ++g_lruSeq;
        return it->second.path;
    }
    return {};
}

std::wstring ProcessPathService::ResolveProcessPath(const std::string& processName) {
    std::string trimmed = TrimAscii(processName);
    if (trimmed.empty() || trimmed[0] == '<') return {};

    if (trimmed.find('\\') != std::string::npos || trimmed.find('/') != std::string::npos) {
        std::wstring direct = Utf8ToWide(trimmed);
        for (wchar_t& ch : direct) {
            if (ch == L'/') ch = L'\\';
        }
        if (FileExistsFast(direct)) return direct;
    }

    std::string targetKey = NormalizeProcKey(trimmed);
    if (targetKey.empty() || targetKey == "system" || targetKey.rfind("pid:", 0) == 0 ||
        targetKey.rfind("[hotspot] ", 0) == 0 || targetKey.rfind("[lan] ", 0) == 0) {
        return {};
    }

    auto now = std::chrono::steady_clock::now();
    std::wstring cachedPath;
    bool snapshotFresh = false;
    {
        std::lock_guard<std::mutex> lock(g_pathCacheMutex);
        auto it = g_pathCache.find(targetKey);
        if (it != g_pathCache.end()) {
            it->second.seq = ++g_lruSeq;
            cachedPath = it->second.path;
        } else {
            auto negIt = g_negPathCache.find(targetKey);
            if (negIt != g_negPathCache.end() && negIt->second > now) {
                return {};
            }
        }
        snapshotFresh = (g_lastSnapshotTime.time_since_epoch().count() != 0 &&
                         (now - g_lastSnapshotTime) < std::chrono::seconds(8));
    }

    if (!cachedPath.empty()) {
        if (FileExistsFast(cachedPath)) {
            return cachedPath;
        }
        std::lock_guard<std::mutex> lock(g_pathCacheMutex);
        auto it = g_pathCache.find(targetKey);
        if (it != g_pathCache.end() && it->second.path == cachedPath) {
            g_pathCache.erase(it);
        }
        auto negIt = g_negPathCache.find(targetKey);
        if (negIt != g_negPathCache.end() && negIt->second > now) {
            return {};
        }
    }

    if (!snapshotFresh) {
        auto fnNt = GetNtQuerySystemInformation();
        auto dosMap = fnNt ? GetCachedDosDeviceMap() : nullptr;

        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) {
                do {
                    std::string curKey = NormalizeProcKey(WideToUtf8(pe.szExeFile));
                    if (curKey == targetKey) {
                        std::wstring found = (fnNt && dosMap) ? QueryProcessPathByNt(pe.th32ProcessID, fnNt, *dosMap) : std::wstring{};
                        if (found.empty()) {
                            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                            if (hProc) {
                                wchar_t pathBuf[MAX_PATH * 2]{};
                                DWORD sz = MAX_PATH * 2;
                                if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &sz) && sz > 0) {
                                    found.assign(pathBuf, sz);
                                }
                                CloseHandle(hProc);
                            }
                        }
                        if (FileExistsFast(found)) {
                            CloseHandle(snap);
                            RememberProcessPath(trimmed, found);
                            return found;
                        }
                    }
                } while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
    }

    EnsureRegistryIndexLoaded();
    {
        auto it = g_regPathIndex.find(targetKey);
        if (it != g_regPathIndex.end() && FileExistsFast(it->second)) {
            std::wstring found = it->second;
            RememberProcessPath(trimmed, found);
            return found;
        }
    }

    std::wstring exeW = Utf8ToWide(targetKey);

    if (auto regPath = QueryAppPathsRegistry(HKEY_LOCAL_MACHINE, exeW); !regPath.empty()) {
        RememberProcessPath(trimmed, regPath);
        return regPath;
    }
    if (auto regPath = QueryAppPathsRegistry(HKEY_CURRENT_USER, exeW); !regPath.empty()) {
        RememberProcessPath(trimmed, regPath);
        return regPath;
    }

    wchar_t dirBuf[MAX_PATH]{};
    if (GetSystemDirectoryW(dirBuf, MAX_PATH) > 0) {
        std::wstring cand = std::wstring(dirBuf) + L"\\" + exeW;
        if (FileExistsFast(cand)) {
            RememberProcessPath(trimmed, cand);
            return cand;
        }
    }
    if (GetSystemWow64DirectoryW(dirBuf, MAX_PATH) > 0) {
        std::wstring cand = std::wstring(dirBuf) + L"\\" + exeW;
        if (FileExistsFast(cand)) {
            RememberProcessPath(trimmed, cand);
            return cand;
        }
    }
    if (GetWindowsDirectoryW(dirBuf, MAX_PATH) > 0) {
        std::wstring cand = std::wstring(dirBuf) + L"\\" + exeW;
        if (FileExistsFast(cand)) {
            RememberProcessPath(trimmed, cand);
            return cand;
        }
    }
    wchar_t foundBuf[MAX_PATH * 2]{};
    if (SearchPathW(nullptr, exeW.c_str(), nullptr, MAX_PATH * 2, foundBuf, nullptr) > 0) {
        std::wstring cand(foundBuf);
        if (FileExistsFast(cand)) {
            RememberProcessPath(trimmed, cand);
            return cand;
        }
    }

    {
        std::lock_guard<std::mutex> lock(g_pathCacheMutex);
        if (g_negPathCache.size() > 1024) g_negPathCache.clear();
        g_negPathCache[targetKey] = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    }
    return {};
}

} // namespace tl
