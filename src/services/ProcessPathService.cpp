#include "ProcessPathService.h"
#include "Localization.h"
#include "../common/Types.h"
#include <tlhelp32.h>
#include <shellapi.h>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace fs = std::filesystem;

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

std::mutex g_pathCacheMutex;
std::unordered_map<std::string, std::wstring> g_pathCache;
std::unordered_map<std::string, std::string> g_dirtyPaths;
std::chrono::steady_clock::time_point g_lastSnapshotTime{};
std::atomic<uint64_t> g_cacheVersion{ 1 };

std::mutex g_regIndexMutex;
bool g_regIndexLoaded = false;
std::unordered_map<std::string, std::wstring> g_regPathIndex;

bool FileExistsFast(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::string NormalizeProcKey(std::string_view name) {
    std::string k = ToLowerAscii(TrimAscii(name));
    if (k.empty() || k == "system" || k.rfind("pid:", 0) == 0) return k;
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

    // 展开环境变量
    if (s.find(L'%') != std::wstring::npos) {
        wchar_t expBuf[MAX_PATH * 4]{};
        DWORD n = ExpandEnvironmentStringsW(s.c_str(), expBuf, MAX_PATH * 4);
        if (n > 0 && n < MAX_PATH * 4) s.assign(expBuf);
    }

    // 处理 \??\ 前缀
    if (s.rfind(L"\\??\\", 0) == 0) s.erase(0, 4);

    if (!s.empty() && s.front() == L'"') {
        size_t closeQ = s.find(L'"', 1);
        if (closeQ != std::wstring::npos) s = s.substr(1, closeQ - 1);
    }

    // 截断 ",0" 等图标索引或命令行参数至 .exe 结尾
    std::wstring lower = s;
    for (wchar_t& ch : lower) {
        if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
    }
    size_t exePos = lower.find(L".exe");
    if (exePos == std::wstring::npos) return {};
    s.resize(exePos + 4);

    // 仅接受绝对路径（如 C:\...）
    if (s.size() < 7 || s[1] != L':' || (s[2] != L'\\' && s[2] != L'/')) return {};
    return s;
}

std::vector<std::pair<std::wstring, std::wstring>> BuildDosDeviceMap() {
    std::vector<std::pair<std::wstring, std::wstring>> map;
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

std::wstring QueryProcessPathByNt(DWORD pid, FnNtQuerySystemInformation fnNt, const std::vector<std::pair<std::wstring, std::wstring>>& dosMap) {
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
            DWORD valBytes = sizeof(valBuf);
            DWORD type = 0;
            if (RegQueryValueExW(hSvc, L"ImagePath", nullptr, &type, reinterpret_cast<BYTE*>(valBuf), &valBytes) == ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ)) {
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
            DWORD valBytes = sizeof(valBuf);
            DWORD type = 0;
            if (RegQueryValueExW(hApp, L"DisplayIcon", nullptr, &type, reinterpret_cast<BYTE*>(valBuf), &valBytes) == ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ)) {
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
    {
        std::lock_guard<std::mutex> lock(g_regIndexMutex);
        if (g_regIndexLoaded) return;
    }

    std::unordered_map<std::string, std::wstring> built;
    built.reserve(1024);

    // 1. Windows 近期启动与兼容助手缓存（记录本机历史运行过的绝大多数桌面程序完整路径）
    IndexRegistryValueNamesAsExe(HKEY_CURRENT_USER, L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", built);
    IndexRegistryValueNamesAsExe(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store", built);
    IndexRegistryValueNamesAsExe(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage\\AppSwitched", built);

    // 2. 系统服务镜像路径（覆盖 OfficeClickToRun、安全防护、硬件守护服务等）
    IndexServicesImagePaths(built);

    // 3. 已安装程序卸载清单中的 DisplayIcon 路径
    IndexUninstallDisplayIcons(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", built);
    IndexUninstallDisplayIcons(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", built);
    IndexUninstallDisplayIcons(HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", built);

    {
        std::lock_guard<std::mutex> lock(g_regIndexMutex);
        if (!g_regIndexLoaded) {
            g_regPathIndex = std::move(built);
            g_regIndexLoaded = true;
        }
    }
}

std::wstring QueryAppPathsRegistry(HKEY rootKey, const std::wstring& exeName) {
    std::wstring subKey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\" + exeName;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(rootKey, subKey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) return {};
    wchar_t buf[MAX_PATH * 2]{};
    DWORD sz = sizeof(buf);
    DWORD type = 0;
    std::wstring result;
    if (RegQueryValueExW(hKey, nullptr, nullptr, &type, reinterpret_cast<BYTE*>(buf), &sz) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ)) {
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
        if (g_pathCache.size() > 2048) g_pathCache.clear();
        auto it = g_pathCache.find(key);
        if (it == g_pathCache.end() || _wcsicmp(it->second.c_str(), fullPath.c_str()) != 0) {
            g_pathCache[key] = fullPath;
            changed = true;
            if (markDirty) {
                g_dirtyPaths[key] = WideToUtf8(fullPath);
            }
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
            if (g_pathCache.find(k) == g_pathCache.end()) {
                g_pathCache.emplace(k, Utf8ToWide(v));
                changed = true;
            }
        }
    }
    if (changed) g_cacheVersion.fetch_add(1, std::memory_order_relaxed);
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
        if (!k.empty() && !v.empty()) {
            out.emplace(k, WideToUtf8(v));
        }
    }
    return out;
}

void ProcessPathService::RefreshRunningProcessCache() {
    auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(g_pathCacheMutex);
        if (g_lastSnapshotTime.time_since_epoch().count() != 0 &&
            (now - g_lastSnapshotTime) < std::chrono::seconds(8)) {
            return;
        }
        g_lastSnapshotTime = now;
    }

    auto fnNt = reinterpret_cast<FnNtQuerySystemInformation>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    auto dosMap = fnNt ? BuildDosDeviceMap() : std::vector<std::pair<std::wstring, std::wstring>>{};

    std::unordered_map<std::string, std::wstring> discovered;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                std::string key = NormalizeProcKey(WideToUtf8(pe.szExeFile));
                if (key.empty() || key == "system" || discovered.count(key)) continue;

                std::wstring found;
                // 优先使用 NtQuerySystemInformation(SystemProcessIdInformation)：无需管理员权限即可解析提权/系统/反作弊进程路径
                if (fnNt) {
                    found = QueryProcessPathByNt(pe.th32ProcessID, fnNt, dosMap);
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

    if (!discovered.empty()) {
        bool anyNew = false;
        {
            std::lock_guard<std::mutex> lock(g_pathCacheMutex);
            if (g_pathCache.size() > 2048) g_pathCache.clear();
            for (auto& [k, v] : discovered) {
                auto it = g_pathCache.find(k);
                if (it == g_pathCache.end() || _wcsicmp(it->second.c_str(), v.c_str()) != 0) {
                    g_dirtyPaths[k] = WideToUtf8(v);
                    g_pathCache[k] = std::move(v);
                    anyNew = true;
                }
            }
        }
        if (anyNew) g_cacheVersion.fetch_add(1, std::memory_order_relaxed);
    }
}

std::wstring ProcessPathService::ResolveProcessPath(const std::string& processName) {
    std::string trimmed = TrimAscii(processName);
    if (trimmed.empty() || trimmed[0] == '<') return {};

    // 若本身就是完整路径，直接校验存在性
    if (trimmed.find('\\') != std::string::npos || trimmed.find('/') != std::string::npos) {
        std::wstring direct = Utf8ToWide(trimmed);
        if (FileExistsFast(direct)) return direct;
    }

    std::string targetKey = NormalizeProcKey(trimmed);
    if (targetKey.empty() || targetKey == "system" || targetKey.rfind("pid:", 0) == 0) return {};

    // 1. 优先命中内存及持久化缓存路径（由代理元数据、ETW、NT 内核进程查询或历史持久化填充）
    {
        std::lock_guard<std::mutex> lock(g_pathCacheMutex);
        auto it = g_pathCache.find(targetKey);
        if (it != g_pathCache.end() && FileExistsFast(it->second)) {
            return it->second;
        }
    }

    // 2. 扫描当前活跃进程（优先 NtQuerySystemInformation 兼容非管理员态解析提权进程）
    auto fnNt = reinterpret_cast<FnNtQuerySystemInformation>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    auto dosMap = fnNt ? BuildDosDeviceMap() : std::vector<std::pair<std::wstring, std::wstring>>{};

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                std::string curKey = NormalizeProcKey(WideToUtf8(pe.szExeFile));
                if (curKey == targetKey) {
                    std::wstring found = fnNt ? QueryProcessPathByNt(pe.th32ProcessID, fnNt, dosMap) : std::wstring{};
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

    // 3. 查询 Windows 注册表历史与服务索引（MuiCache / Compatibility Store / Services / Uninstall）
    EnsureRegistryIndexLoaded();
    {
        std::lock_guard<std::mutex> lock(g_regIndexMutex);
        auto it = g_regPathIndex.find(targetKey);
        if (it != g_regPathIndex.end() && FileExistsFast(it->second)) {
            std::wstring found = it->second;
            RememberProcessPath(trimmed, found);
            return found;
        }
    }

    std::wstring exeW = Utf8ToWide(targetKey);

    // 4. 查询 Windows App Paths 注册表
    if (auto regPath = QueryAppPathsRegistry(HKEY_LOCAL_MACHINE, exeW); !regPath.empty()) {
        RememberProcessPath(trimmed, regPath);
        return regPath;
    }
    if (auto regPath = QueryAppPathsRegistry(HKEY_CURRENT_USER, exeW); !regPath.empty()) {
        RememberProcessPath(trimmed, regPath);
        return regPath;
    }

    // 5. 系统目录及 PATH 环境变量兜底（System32 / SysWOW64 / Windows / PATH）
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

    return {};
}

void ProcessPathService::OpenProcessDirectory(HWND owner, const std::string& processName) {
    std::wstring fullPath = ResolveProcessPath(processName);
    if (fullPath.empty()) {
        MessageBoxW(
            owner,
            Localization::F1W("Ctx.ProcessDirNotFound", Utf8ToWide(processName)).c_str(),
            Localization::TW("Common.Prompt").c_str(),
            MB_OK | MB_ICONINFORMATION);
        return;
    }
    std::wstring args = L"/select,\"" + fullPath + L"\"";
    ShellExecuteW(owner, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
}

} // namespace tl
