#pragma once

#include <windows.h>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

namespace tl {

class AsyncTaskRunner;

class ProcessPathService {
public:
    static std::string NormalizeProcessKey(std::string_view name);
    static void RememberProcessPath(const std::string& processName, const std::wstring& fullPath, bool markDirty = true);
    static void LoadPersistedPaths(const std::unordered_map<std::string, std::string>& persistedUtf8);
    static void ClearCacheAndDirtyPaths();
    static std::unordered_map<std::string, std::string> DrainDirtyPaths();
    static std::unordered_map<std::string, std::string> SnapshotCachedPathsUtf8();
    static uint64_t CacheVersion();

    static void RefreshRunningProcessCache();
    static std::wstring QueryPidImagePath(DWORD pid);
    static std::string QueryPidProcessName(DWORD pid);
    static std::wstring LookupCachedPathOnly(const std::string& processName);
    static std::wstring ResolveProcessPath(const std::string& processName);
    static void OpenProcessDirectory(HWND owner, const std::string& processName);
    static void OpenProcessDirectoryAsync(AsyncTaskRunner& runner, HWND owner, const std::string& processName);
};

} // namespace tl
