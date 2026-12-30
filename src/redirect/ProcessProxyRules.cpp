#include "ProcessProxyEngine.h"
#include "PacketUtils.h"
#include "../services/ProcessPathService.h"
#include <iphlpapi.h>
#include <winternl.h>
#include <algorithm>
#include <cstring>

namespace tl {

namespace {

constexpr ULONG kSystemProcessInformationClass = 5;
constexpr ULONG kSystemProcessIdInformationClass = 88;

struct TlUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct TlSystemProcessIdInformation {
    PVOID ProcessId;
    TlUnicodeString ImageName;
};

using FnNtQueryInformationProcess = NTSTATUS(NTAPI*)(
    HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength);

using FnNtQuerySystemInformation = LONG(NTAPI*)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

FnNtQueryInformationProcess GetNtQueryInformationProcessFn() {
    static FnNtQueryInformationProcess fn = []() -> FnNtQueryInformationProcess {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        return ntdll ? reinterpret_cast<FnNtQueryInformationProcess>(GetProcAddress(ntdll, "NtQueryInformationProcess")) : nullptr;
    }();
    return fn;
}

FnNtQuerySystemInformation GetNtQuerySystemInformationFn() {
    static FnNtQuerySystemInformation fn = []() -> FnNtQuerySystemInformation {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        return ntdll ? reinterpret_cast<FnNtQuerySystemInformation>(GetProcAddress(ntdll, "NtQuerySystemInformation")) : nullptr;
    }();
    return fn;
}

bool EqualsOrdinalIgnoreCaseW(std::wstring_view a, std::wstring_view b) noexcept {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return CompareStringOrdinal(
        a.data(), static_cast<int>(a.size()),
        b.data(), static_cast<int>(b.size()),
        TRUE) == CSTR_EQUAL;
}

bool StartsWithOrdinalIgnoreCaseW(std::wstring_view text, std::wstring_view prefix) noexcept {
    if (text.size() < prefix.size()) return false;
    if (prefix.empty()) return true;
    return CompareStringOrdinal(
        text.data(), static_cast<int>(prefix.size()),
        prefix.data(), static_cast<int>(prefix.size()),
        TRUE) == CSTR_EQUAL;
}

wchar_t FoldCharOrdinalW(wchar_t c) noexcept {
    if (c >= L'A' && c <= L'Z') return static_cast<wchar_t>(c - L'A' + L'a');
    if (c < 128) return c;
    wchar_t out = c;
    LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, &c, 1, &out, 1, nullptr, nullptr, 0);
    return out;
}

bool WildcardMatchOrdinalIW(std::wstring_view pattern, std::wstring_view text) noexcept {
    size_t p = 0, t = 0, starIdx = std::wstring_view::npos, matchIdx = 0;
    while (t < text.size()) {
        if (p < pattern.size() && (pattern[p] == L'?' || FoldCharOrdinalW(pattern[p]) == FoldCharOrdinalW(text[t]))) {
            ++p;
            ++t;
        } else if (p < pattern.size() && pattern[p] == L'*') {
            starIdx = p++;
            matchIdx = t;
        } else if (starIdx != std::wstring_view::npos) {
            p = starIdx + 1;
            t = ++matchIdx;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == L'*') ++p;
    return p == pattern.size();
}

std::wstring StripExtendedPrefixW(std::wstring s) {
    if (s.size() >= 8 && StartsWithOrdinalIgnoreCaseW(s, L"\\\\?\\UNC\\")) {
        return L"\\\\" + s.substr(8);
    }
    if (s.size() >= 4 && (s.compare(0, 4, L"\\\\?\\") == 0 || s.compare(0, 4, L"\\??\\") == 0)) {
        return s.substr(4);
    }
    return s;
}

bool IsUncPathW(std::wstring_view p) noexcept {
    return p.size() >= 2 && p[0] == L'\\' && p[1] == L'\\';
}

std::wstring NormalizeRawPathW(std::wstring_view input) {
    size_t b = 0;
    while (b < input.size() && (input[b] == L' ' || input[b] == L'\t' || input[b] == L'\r' || input[b] == L'\n')) ++b;
    size_t e = input.size();
    while (e > b && (input[e - 1] == L' ' || input[e - 1] == L'\t' || input[e - 1] == L'\r' || input[e - 1] == L'\n')) --e;
    if (b >= e) return {};

    std::wstring s(input.substr(b, e - b));
    if (s.size() >= 2 && s.front() == L'"' && s.back() == L'"') {
        s = s.substr(1, s.size() - 2);
    }
    for (wchar_t& ch : s) {
        if (ch == L'/') ch = L'\\';
    }
    s = StripExtendedPrefixW(std::move(s));

    bool isUnc = IsUncPathW(s);
    std::wstring collapsed;
    collapsed.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == L'\\' && !collapsed.empty() && collapsed.back() == L'\\') {
            if (isUnc && collapsed.size() == 1) collapsed.push_back(L'\\');
            continue;
        }
        collapsed.push_back(s[i]);
    }

    if (!collapsed.empty() && !isUnc) {
        wchar_t longBuf[1024]{};
        DWORD len = GetLongPathNameW(collapsed.c_str(), longBuf, static_cast<DWORD>(std::size(longBuf)));
        if (len > 0 && len < std::size(longBuf)) {
            collapsed.assign(longBuf, len);
        }
    }
    return collapsed;
}

std::wstring ResolveFinalPathViaHandleW(const std::wstring& path) {
    if (path.empty() || IsUncPathW(path)) return {};
    HANDLE h = CreateFileW(
        path.c_str(),
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};

    wchar_t buf[1024]{};
    DWORD len = GetFinalPathNameByHandleW(h, buf, static_cast<DWORD>(std::size(buf)), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(h);
    if (len == 0 || len >= std::size(buf)) return {};
    return NormalizeRawPathW(std::wstring_view(buf, len));
}

std::wstring TrimDirTrailingW(std::wstring s) {
    while (!s.empty() && s.back() == L'*') {
        s.pop_back();
    }
    while (s.size() > 3 && s.back() == L'\\') {
        s.pop_back();
    }
    if (s.size() == 2 && s[1] == L':') {
        s.push_back(L'\\');
    } else if (s.size() > 1 && s.back() == L'\\' && !(s.size() == 3 && s[1] == L':')) {
        s.pop_back();
    }
    return s;
}

bool MatchesDirectoryPrefixW(const std::wstring& fullPath, const std::wstring& dirPrefix) noexcept {
    if (fullPath.empty() || dirPrefix.empty()) return false;
    if (fullPath.size() <= dirPrefix.size()) return false;
    if (dirPrefix.back() == L'\\') {
        return StartsWithOrdinalIgnoreCaseW(fullPath, dirPrefix);
    }
    if (fullPath[dirPrefix.size()] != L'\\') return false;
    return StartsWithOrdinalIgnoreCaseW(fullPath, dirPrefix);
}

std::wstring ExtractBaseNameW(const std::wstring& fullPath) {
    size_t slash = fullPath.find_last_of(L"\\/");
    return slash == std::wstring::npos ? fullPath : fullPath.substr(slash + 1);
}

std::vector<std::pair<std::wstring, std::wstring>> BuildDosDeviceMapSorted() {
    std::vector<std::pair<std::wstring, std::wstring>> map;
    wchar_t drv[3] = { L'A', L':', L'\0' };
    wchar_t target[512]{};
    for (wchar_t c = L'A'; c <= L'Z'; ++c) {
        drv[0] = c;
        if (QueryDosDeviceW(drv, target, static_cast<DWORD>(std::size(target))) > 0) {
            map.emplace_back(std::wstring(target), std::wstring(drv));
        }
    }
    std::sort(map.begin(), map.end(), [](const auto& a, const auto& b) {
        return a.first.size() > b.first.size();
    });
    return map;
}

} // namespace

std::vector<ProcessProxyEngine::CompiledRule> ProcessProxyEngine::BuildCompiledRules(
    const ProcessProxyConfig& cfg,
    bool& outHasAnyProxyRule,
    bool& outHasPathBasedRules) {
    outHasAnyProxyRule = false;
    outHasPathBasedRules = false;

    std::vector<CompiledRule> compiled;
    compiled.reserve(cfg.rules.size());

    for (const auto& r : cfg.rules) {
        if (!r.enabled || !cfg.IsGroupEnabled(r.groupId)) continue;
        std::string trimmed = TrimAscii(r.target);
        if (trimmed.empty()) continue;

        CompiledRule cr;
        cr.ruleId = r.id;
        cr.groupId = r.groupId;
        cr.action = r.action;
        cr.mode = r.matchMode;
        cr.proxyTcp = r.proxyTcp;
        cr.proxyUdp = r.proxyUdp;
        cr.proxyDns = r.proxyDns;
        cr.includeChildren = r.includeChildren;
        cr.targetSocksPort = static_cast<uint16_t>(cfg.ResolveGroupSocksPort(r.groupId));

        std::wstring rawW = Utf8ToWide(trimmed);
        if (r.matchMode == ProcessProxyMatchMode::ProcessName) {
            cr.targetRawW = rawW;
            cr.hasWildcard = (rawW.find(L'*') != std::wstring::npos || rawW.find(L'?') != std::wstring::npos);
            cr.stemW = rawW;
            if (cr.stemW.size() > 4 && EqualsOrdinalIgnoreCaseW(std::wstring_view(cr.stemW).substr(cr.stemW.size() - 4), L".exe")) {
                cr.stemW.resize(cr.stemW.size() - 4);
            }
        } else if (r.matchMode == ProcessProxyMatchMode::FullPath) {
            cr.targetRawW = NormalizeRawPathW(rawW);
            cr.targetFinalW = ResolveFinalPathViaHandleW(cr.targetRawW);
            if (EqualsOrdinalIgnoreCaseW(cr.targetFinalW, cr.targetRawW)) {
                cr.targetFinalW.clear();
            }
            if (cr.targetRawW.empty()) continue;
            outHasPathBasedRules = true;
        } else {
            std::wstring normDir = NormalizeRawPathW(rawW);
            cr.targetRawW = TrimDirTrailingW(normDir);
            std::wstring finalDir = ResolveFinalPathViaHandleW(cr.targetRawW);
            cr.targetFinalW = TrimDirTrailingW(finalDir);
            if (EqualsOrdinalIgnoreCaseW(cr.targetFinalW, cr.targetRawW)) {
                cr.targetFinalW.clear();
            }
            if (cr.targetRawW.empty()) continue;
            outHasPathBasedRules = true;
        }

        if (cr.action == ProcessProxyRuleAction::Proxy) {
            outHasAnyProxyRule = true;
        }
        compiled.push_back(std::move(cr));
    }
    return compiled;
}

void ProcessProxyEngine::PruneStaleTelemetryForConfig(const ProcessProxyConfig& cfg) {
    std::unordered_set<std::string> liveRuleIds;
    std::unordered_set<std::string> liveGroupIds;
    for (const auto& r : cfg.rules) liveRuleIds.insert(r.id);
    for (const auto& g : cfg.groups) liveGroupIds.insert(g.id);

    std::lock_guard<std::mutex> tlLock(telemetryMutex_);
    for (auto it = ruleTelemetry_.begin(); it != ruleTelemetry_.end();) {
        if (liveRuleIds.count(it->first) == 0) it = ruleTelemetry_.erase(it);
        else ++it;
    }
    for (auto it = groupTelemetry_.begin(); it != groupTelemetry_.end();) {
        if (liveGroupIds.count(it->first) == 0) it = groupTelemetry_.erase(it);
        else ++it;
    }
}

void ProcessProxyEngine::OnProcessCreated(uint32_t pid, uint32_t parentPid, uint64_t createTime, const std::string& imagePath) {
    if (pid <= 4) return;
    std::wstring pathW = Utf8ToWide(TrimAscii(imagePath));
    if (!pathW.empty() && StartsWithOrdinalIgnoreCaseW(pathW, L"\\Device\\")) {
        std::wstring converted = ConvertNtDevicePathToDos(pathW);
        if (!converted.empty()) pathW = std::move(converted);
    }
    std::string finalPath = pathW.empty() ? std::string{} : WideToUtf8(pathW);
    std::string baseName = pathW.empty() ? std::string{} : WideToUtf8(ExtractBaseNameW(pathW));

    {
        std::unique_lock<std::shared_mutex> lock(processTreeMutex_);
        if (processTree_.size() > 8192) {
            auto cutoff = std::chrono::steady_clock::now() - std::chrono::seconds(120);
            for (auto it = processTree_.begin(); it != processTree_.end();) {
                if (!it->second.alive && it->second.exitedAt < cutoff) it = processTree_.erase(it);
                else ++it;
            }
            if (processTree_.size() > 8192) {
                for (auto it = processTree_.begin(); it != processTree_.end() && processTree_.size() > 6144;) {
                    if (!it->second.alive) it = processTree_.erase(it);
                    else ++it;
                }
            }
            if (processTree_.size() > 8192) {
                processTree_.clear();
            }
        }
        ProcessTreeEntry entry;
        entry.pid = pid;
        entry.parentPid = parentPid;
        entry.createTime = createTime;
        entry.name = std::move(baseName);
        entry.path = std::move(finalPath);
        entry.alive = true;
        processTree_[pid] = std::move(entry);
    }
    {
        std::lock_guard<std::mutex> lock(pidCacheMutex_);
        pidCache_.erase(pid);
    }
}

void ProcessProxyEngine::OnProcessExited(uint32_t pid, uint64_t createTime) {
    if (pid <= 4) return;
    auto now = std::chrono::steady_clock::now();
    {
        std::unique_lock<std::shared_mutex> lock(processTreeMutex_);
        auto it = processTree_.find(pid);
        if (it != processTree_.end()) {
            if (createTime == 0 || it->second.createTime == 0 || it->second.createTime == createTime) {
                it->second.alive = false;
                it->second.exitedAt = now;
            }
        }
    }
    {
        std::lock_guard<std::mutex> lock(pidCacheMutex_);
        pidCache_.erase(pid);
    }
}

void ProcessProxyEngine::RefreshGatewayCorePids() {
    std::pair<std::string, int> gw{};
    std::string manualSocksHost;
    int manualSocksPort = 0;
    std::vector<uint16_t> groupPorts;
    std::vector<uint16_t> clashPorts;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bool autoDet = false;
        gw = ResolveEffectiveGatewayLocked(autoDet);
        manualSocksHost = config_.socksHost;
        manualSocksPort = config_.socksPort;
        for (const auto& g : config_.groups) {
            if (g.socksPort >= 1 && g.socksPort <= 65535) {
                groupPorts.push_back(static_cast<uint16_t>(g.socksPort));
            }
        }
        if (clashCoreInfo_.apiConnected) {
            if (clashCoreInfo_.mixedPort >= 1 && clashCoreInfo_.mixedPort <= 65535) clashPorts.push_back(static_cast<uint16_t>(clashCoreInfo_.mixedPort));
            if (clashCoreInfo_.socksPort >= 1 && clashCoreInfo_.socksPort <= 65535) clashPorts.push_back(static_cast<uint16_t>(clashCoreInfo_.socksPort));
            if (clashCoreInfo_.httpPort >= 1 && clashCoreInfo_.httpPort <= 65535) clashPorts.push_back(static_cast<uint16_t>(clashCoreInfo_.httpPort));
            for (const auto& l : clashCoreInfo_.listeners) {
                if (l.port >= 1 && l.port <= 65535) clashPorts.push_back(static_cast<uint16_t>(l.port));
            }
        }
    }

    const bool gwIsLocal = pkt::IsLocalMachineHost(gw.first);
    const bool manualIsLocal = (manualSocksHost == gw.first) ? gwIsLocal : pkt::IsLocalMachineHost(manualSocksHost);

    std::unordered_set<uint16_t> localPorts;
    if (gwIsLocal) {
        if (gw.second >= 1 && gw.second <= 65535) {
            localPorts.insert(static_cast<uint16_t>(gw.second));
        }
        for (uint16_t p : groupPorts) localPorts.insert(p);
        for (uint16_t p : clashPorts) localPorts.insert(p);
    }
    if (manualIsLocal && manualSocksPort >= 1 && manualSocksPort <= 65535) {
        localPorts.insert(static_cast<uint16_t>(manualSocksPort));
    }

    std::unordered_set<uint32_t> discovered;
    uint32_t activeProxy = deduplicator_.ActiveProxyPid();
    if (activeProxy > 4) discovered.insert(activeProxy);

    if (!localPorts.empty()) {
        for (ULONG af : { static_cast<ULONG>(AF_INET), static_cast<ULONG>(AF_INET6) }) {
            DWORD sz = 0;
            std::vector<uint8_t> buf;
            DWORD rc = ERROR_INSUFFICIENT_BUFFER;
            for (int attempt = 0; attempt < 3; ++attempt) {
                rc = GetExtendedTcpTable(buf.empty() ? nullptr : buf.data(), &sz, FALSE, af, TCP_TABLE_OWNER_PID_LISTENER, 0);
                if (rc == ERROR_INSUFFICIENT_BUFFER) {
                    if (sz == 0) break;
                    buf.resize(static_cast<size_t>(sz) + 4096);
                    sz = static_cast<DWORD>(buf.size());
                    continue;
                }
                break;
            }
            if (rc != NO_ERROR || buf.empty()) continue;

            if (af == AF_INET) {
                auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (tbl->table[i].dwOwningPid > 4 && tbl->table[i].dwOwningPid != selfPid_ && localPorts.count(port) > 0) {
                        discovered.insert(tbl->table[i].dwOwningPid);
                    }
                }
            } else {
                auto* tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (tbl->table[i].dwOwningPid > 4 && tbl->table[i].dwOwningPid != selfPid_ && localPorts.count(port) > 0) {
                        discovered.insert(tbl->table[i].dwOwningPid);
                    }
                }
            }
        }
    }

    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(corePidMutex_);
        if (discovered != gatewayCorePids_) {
            gatewayCorePids_ = std::move(discovered);
            changed = true;
        }
    }
    if (changed) {
        std::lock_guard<std::mutex> lock(pidCacheMutex_);
        pidCache_.clear();
    }
}

bool ProcessProxyEngine::IsGatewayCorePid(uint32_t pid) const {
    if (pid <= 4 || pid == selfPid_) return false;
    uint32_t activeProxyPid = deduplicator_.ActiveProxyPid();
    if (activeProxyPid > 4 && pid == activeProxyPid) return true;
    std::lock_guard<std::mutex> lock(corePidMutex_);
    return gatewayCorePids_.count(pid) > 0;
}

std::wstring ProcessProxyEngine::ConvertNtDevicePathToDos(const std::wstring& ntPath) {
    if (ntPath.empty()) return {};
    if (StartsWithOrdinalIgnoreCaseW(ntPath, L"\\Device\\Mup\\")) {
        return L"\\\\" + ntPath.substr(12);
    }

    auto tryMatch = [](const std::wstring& nt, const std::vector<std::pair<std::wstring, std::wstring>>& map) -> std::wstring {
        for (const auto& [dev, drv] : map) {
            if (nt.size() > dev.size() &&
                StartsWithOrdinalIgnoreCaseW(nt, dev) &&
                nt[dev.size()] == L'\\') {
                return drv + nt.substr(dev.size());
            }
        }
        return {};
    };

    auto now = std::chrono::steady_clock::now();
    std::vector<std::pair<std::wstring, std::wstring>> localMap;
    bool needRefresh = false;
    {
        std::lock_guard<std::mutex> lock(dosMapMutex_);
        if (dosDeviceMap_.empty() || (now - lastDosMapRefresh_) >= std::chrono::seconds(30)) {
            needRefresh = true;
        } else {
            localMap = dosDeviceMap_;
        }
    }
    if (needRefresh) {
        localMap = BuildDosDeviceMapSorted();
        std::lock_guard<std::mutex> lock(dosMapMutex_);
        dosDeviceMap_ = localMap;
        lastDosMapRefresh_ = now;
    }

    std::wstring res = tryMatch(ntPath, localMap);
    if (!res.empty()) return res;

    localMap = BuildDosDeviceMapSorted();
    {
        std::lock_guard<std::mutex> lock(dosMapMutex_);
        dosDeviceMap_ = localMap;
        lastDosMapRefresh_ = now;
    }
    return tryMatch(ntPath, localMap);
}

std::pair<std::wstring, std::wstring> ProcessProxyEngine::GetCanonicalPathVariants(const std::wstring& rawPath) {
    if (rawPath.empty()) return {};
    {
        std::lock_guard<std::mutex> lock(pathCanonMutex_);
        auto it = pathCanonCache_.find(rawPath);
        if (it != pathCanonCache_.end()) return it->second;
    }
    std::wstring rawNorm = NormalizeRawPathW(rawPath);
    std::wstring finalNorm = ResolveFinalPathViaHandleW(rawNorm);
    if (EqualsOrdinalIgnoreCaseW(finalNorm, rawNorm)) finalNorm.clear();

    std::pair<std::wstring, std::wstring> val{ std::move(rawNorm), std::move(finalNorm) };
    {
        std::lock_guard<std::mutex> lock(pathCanonMutex_);
        if (pathCanonCache_.size() > 4096) pathCanonCache_.clear();
        pathCanonCache_[rawPath] = val;
    }
    return val;
}

void ProcessProxyEngine::RefreshSysProcSnapshotLocked() {
    auto fnSys = GetNtQuerySystemInformationFn();
    if (!fnSys) return;

    ULONG bufSize = 256 * 1024;
    std::vector<uint8_t> buf(bufSize);
    ULONG retLen = 0;
    LONG status = 0;
    for (int attempt = 0; attempt < 4; ++attempt) {
        status = fnSys(kSystemProcessInformationClass, buf.data(), bufSize, &retLen);
        if (status == static_cast<LONG>(0xC0000004L)) {
            bufSize = std::max(bufSize * 2, retLen + 65536);
            if (bufSize > 16 * 1024 * 1024) return;
            buf.resize(bufSize);
            continue;
        }
        break;
    }
    if (status != 0) return;

    sysProcSnapshot_.clear();
    size_t offset = 0;
    while (offset + sizeof(SYSTEM_PROCESS_INFORMATION) <= buf.size()) {
        const auto* spi = reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(buf.data() + offset);
        uint32_t pid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(spi->UniqueProcessId));
        uint32_t ppid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(spi->Reserved2));
        uint64_t ct = 0;
        std::memcpy(&ct, spi->Reserved1 + 24, sizeof(uint64_t));
        if (pid > 4) {
            sysProcSnapshot_[pid] = { ppid, ct };
        }
        if (spi->NextEntryOffset == 0) break;
        offset += spi->NextEntryOffset;
    }
    lastSysProcRefresh_ = std::chrono::steady_clock::now();
}

bool ProcessProxyEngine::QueryProcessInfoHandleFree(
    uint32_t pid,
    std::string& outName,
    std::string& outPath,
    uint32_t& outParentPid,
    uint64_t& outCreateTime) {
    outName.clear();
    outPath.clear();
    outParentPid = 0;
    outCreateTime = 0;
    if (pid <= 4) return false;

    bool hasExitedFallback = false;
    std::string fbName, fbPath;
    uint32_t fbParentPid = 0;
    uint64_t fbCreateTime = 0;
    {
        std::shared_lock<std::shared_mutex> lock(processTreeMutex_);
        auto it = processTree_.find(pid);
        if (it != processTree_.end()) {
            if (it->second.alive) {
                outParentPid = it->second.parentPid;
                outCreateTime = it->second.createTime;
                outName = it->second.name;
                outPath = it->second.path;
            } else {
                hasExitedFallback = true;
                fbParentPid = it->second.parentPid;
                fbCreateTime = it->second.createTime;
                fbName = it->second.name;
                fbPath = it->second.path;
            }
        }
    }

    if (outPath.empty()) {
        if (auto fnSys = GetNtQuerySystemInformationFn()) {
            wchar_t ntBuf[1024]{};
            TlSystemProcessIdInformation spid{};
            spid.ProcessId = reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(pid));
            spid.ImageName.Length = 0;
            spid.ImageName.MaximumLength = sizeof(ntBuf);
            spid.ImageName.Buffer = ntBuf;
            ULONG retLen = 0;
            if (fnSys(kSystemProcessIdInformationClass, &spid, sizeof(spid), &retLen) == 0 && spid.ImageName.Length > 0) {
                std::wstring ntStr(ntBuf, spid.ImageName.Length / sizeof(wchar_t));
                std::wstring dosPath = ConvertNtDevicePathToDos(ntStr);
                if (!dosPath.empty()) {
                    outPath = WideToUtf8(dosPath);
                    outName = WideToUtf8(ExtractBaseNameW(dosPath));
                } else {
                    outName = WideToUtf8(ExtractBaseNameW(ntStr));
                }
            }
        }
    }

    if (outPath.empty() || outParentPid == 0 || outCreateTime == 0) {
        HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (hProc) {
            if (outPath.empty()) {
                wchar_t pathBuf[1024]{};
                DWORD len = static_cast<DWORD>(std::size(pathBuf));
                if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &len) && len > 0) {
                    std::wstring wp(pathBuf, len);
                    outPath = WideToUtf8(wp);
                    outName = WideToUtf8(ExtractBaseNameW(wp));
                }
            }
            if (outCreateTime == 0) {
                FILETIME ct{}, et{}, kt{}, ut{};
                if (GetProcessTimes(hProc, &ct, &et, &kt, &ut)) {
                    ULARGE_INTEGER uli{};
                    uli.LowPart = ct.dwLowDateTime;
                    uli.HighPart = ct.dwHighDateTime;
                    outCreateTime = uli.QuadPart;
                }
            }
            if (outParentPid == 0) {
                if (auto fnNt = GetNtQueryInformationProcessFn()) {
                    PROCESS_BASIC_INFORMATION pbi{};
                    ULONG retLen = 0;
                    if (fnNt(hProc, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen) == 0) {
                        outParentPid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(pbi.Reserved3));
                    }
                }
            }
            CloseHandle(hProc);
        } else if (outParentPid == 0 || outCreateTime == 0) {
            std::lock_guard<std::mutex> lock(sysProcMutex_);
            auto now = std::chrono::steady_clock::now();
            auto it = sysProcSnapshot_.find(pid);
            if (it == sysProcSnapshot_.end() || (now - lastSysProcRefresh_) >= std::chrono::milliseconds(1500)) {
                RefreshSysProcSnapshotLocked();
                it = sysProcSnapshot_.find(pid);
            }
            if (it != sysProcSnapshot_.end()) {
                if (outParentPid == 0) outParentPid = it->second.parentPid;
                if (outCreateTime == 0) outCreateTime = it->second.createTime;
            }
        }
    }

    if (outName.empty() && !outPath.empty()) {
        outName = WideToUtf8(ExtractBaseNameW(Utf8ToWide(outPath)));
    }
    if (outName.empty() && outPath.empty() && hasExitedFallback) {
        outName = std::move(fbName);
        outPath = std::move(fbPath);
        outParentPid = fbParentPid;
        outCreateTime = fbCreateTime;
    }
    return !outName.empty();
}

void ProcessProxyEngine::RefreshIpHelperCacheLocked(bool isUdp, bool isIpv6) {
    ULONG af = isIpv6 ? static_cast<ULONG>(AF_INET6) : static_cast<ULONG>(AF_INET);
    auto& lastRef = isUdp ? (isIpv6 ? lastUdp6Refresh_ : lastUdp4Refresh_)
                          : (isIpv6 ? lastTcp6Refresh_ : lastTcp4Refresh_);

    DWORD sz = static_cast<DWORD>(ipHelperScratchBuf_.size());
    if (sz < 16384) {
        ipHelperScratchBuf_.resize(32768);
        sz = static_cast<DWORD>(ipHelperScratchBuf_.size());
    }

    if (!isUdp) {
        auto& cache = isIpv6 ? tcp6PortPidCache_ : tcp4PortPidCache_;
        cache.clear();

        DWORD rc = ERROR_INSUFFICIENT_BUFFER;
        for (int attempt = 0; attempt < 3; ++attempt) {
            rc = GetExtendedTcpTable(ipHelperScratchBuf_.data(), &sz, FALSE, af, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
            if (rc == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                ipHelperScratchBuf_.resize(static_cast<size_t>(sz) + 4096);
                sz = static_cast<DWORD>(ipHelperScratchBuf_.size());
                continue;
            }
            break;
        }
        if (rc == NO_ERROR) {
            if (!isIpv6) {
                auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(ipHelperScratchBuf_.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    if (tbl->table[i].dwState == MIB_TCP_STATE_TIME_WAIT || tbl->table[i].dwState == MIB_TCP_STATE_LISTEN) continue;
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (port > 0 && tbl->table[i].dwOwningPid > 0) cache[port] = tbl->table[i].dwOwningPid;
                }
            } else {
                auto* tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(ipHelperScratchBuf_.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    if (tbl->table[i].dwState == MIB_TCP_STATE_TIME_WAIT || tbl->table[i].dwState == MIB_TCP_STATE_LISTEN) continue;
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (port > 0 && tbl->table[i].dwOwningPid > 0) cache[port] = tbl->table[i].dwOwningPid;
                }
            }
        }
    } else {
        auto& cache = isIpv6 ? udp6PortPidCache_ : udp4PortPidCache_;
        cache.clear();

        DWORD rc = ERROR_INSUFFICIENT_BUFFER;
        for (int attempt = 0; attempt < 3; ++attempt) {
            rc = GetExtendedUdpTable(ipHelperScratchBuf_.data(), &sz, FALSE, af, UDP_TABLE_OWNER_PID, 0);
            if (rc == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                ipHelperScratchBuf_.resize(static_cast<size_t>(sz) + 4096);
                sz = static_cast<DWORD>(ipHelperScratchBuf_.size());
                continue;
            }
            break;
        }
        if (rc == NO_ERROR) {
            if (!isIpv6) {
                auto* tbl = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(ipHelperScratchBuf_.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (port > 0 && tbl->table[i].dwOwningPid > 0) {
                        LocalEndpointKey k{};
                        k.isIpv6 = false;
                        pkt::CopyIp4ToArray(tbl->table[i].dwLocalAddr, k.localIp);
                        k.localPort = port;
                        cache[k] = tbl->table[i].dwOwningPid;
                    }
                }
            } else {
                auto* tbl = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID*>(ipHelperScratchBuf_.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (port > 0 && tbl->table[i].dwOwningPid > 0) {
                        LocalEndpointKey k{};
                        k.isIpv6 = true;
                        std::memcpy(k.localIp.data(), tbl->table[i].ucLocalAddr, 16);
                        k.localPort = port;
                        cache[k] = tbl->table[i].dwOwningPid;
                    }
                }
            }
        }
    }
    lastRef = std::chrono::steady_clock::now();
}

uint32_t ProcessProxyEngine::LookupSocketPid(
    bool isUdp,
    bool isIpv6,
    uint16_t localPortHostOrder,
    const std::array<uint8_t, 16>* localIp,
    bool forceRefresh) {
    if (localPortHostOrder == 0) return 0;
    std::lock_guard<std::mutex> lock(portCacheMutex_);
    auto now = std::chrono::steady_clock::now();

    if (!isUdp) {
        auto queryTcp = [&](bool v6) -> uint32_t {
            auto& cache = v6 ? tcp6PortPidCache_ : tcp4PortPidCache_;
            auto& lastRef = v6 ? lastTcp6Refresh_ : lastTcp4Refresh_;
            if (!forceRefresh && (now - lastRef) < std::chrono::milliseconds(100)) {
                auto it = cache.find(localPortHostOrder);
                if (it != cache.end()) return it->second;
            }
            RefreshIpHelperCacheLocked(false, v6);
            auto it2 = cache.find(localPortHostOrder);
            return it2 != cache.end() ? it2->second : 0;
        };

        uint32_t pid = queryTcp(isIpv6);
        if (pid == 0 && !isIpv6) {
            pid = queryTcp(true);
        }
        return pid;
    }

    auto findUdpInCache = [&](bool v6) -> uint32_t {
        const auto& cache = v6 ? udp6PortPidCache_ : udp4PortPidCache_;
        if (localIp != nullptr) {
            LocalEndpointKey exactKey{ v6, {}, localPortHostOrder };
            if (v6 && !isIpv6) {
                exactKey.localIp[10] = 0xFF;
                exactKey.localIp[11] = 0xFF;
                std::memcpy(exactKey.localIp.data() + 12, localIp->data(), 4);
            } else {
                exactKey.localIp = *localIp;
                if (!v6) std::memset(exactKey.localIp.data() + 4, 0, 12);
            }
            auto it = cache.find(exactKey);
            if (it != cache.end()) return it->second;
        }
        LocalEndpointKey wildKey{ v6, {}, localPortHostOrder };
        auto itW = cache.find(wildKey);
        if (itW != cache.end()) return itW->second;

        if (localIp == nullptr) {
            for (const auto& [k, p] : cache) {
                if (k.localPort == localPortHostOrder) return p;
            }
        }
        return 0;
    };

    auto queryUdp = [&](bool v6) -> uint32_t {
        auto& lastRef = v6 ? lastUdp6Refresh_ : lastUdp4Refresh_;
        if (!forceRefresh && (now - lastRef) < std::chrono::milliseconds(500)) {
            uint32_t pid = findUdpInCache(v6);
            if (pid != 0) return pid;
        }
        RefreshIpHelperCacheLocked(true, v6);
        return findUdpInCache(v6);
    };

    uint32_t pid = queryUdp(isIpv6);
    if (pid == 0 && !isIpv6) {
        pid = queryUdp(true);
    }
    return pid;
}

void ProcessProxyEngine::MatchRulesForProcessDual(
    const std::wstring& procNameW,
    const std::wstring& pathRawW,
    const std::wstring& pathFinalW,
    RuleMatchOutcome& outSelf,
    RuleMatchOutcome* outForChildren) const {
    outSelf = {};
    if (outForChildren) *outForChildren = {};

    std::lock_guard<std::mutex> lock(configMutex_);
    if (compiledRules_.empty()) return;

    std::wstring procStemW = procNameW;
    if (procStemW.size() > 4 && EqualsOrdinalIgnoreCaseW(std::wstring_view(procStemW).substr(procStemW.size() - 4), L".exe")) {
        procStemW.resize(procStemW.size() - 4);
    }

    auto matchesRule = [&](const CompiledRule& r, size_t& outDirMatchLen) -> bool {
        outDirMatchLen = 0;
        if (r.mode == ProcessProxyMatchMode::ProcessName) {
            if (r.hasWildcard) {
                return WildcardMatchOrdinalIW(r.targetRawW, procNameW);
            }
            return EqualsOrdinalIgnoreCaseW(procNameW, r.targetRawW) ||
                   EqualsOrdinalIgnoreCaseW(procStemW, r.stemW);
        }
        if (r.mode == ProcessProxyMatchMode::FullPath) {
            auto eqPath = [](const std::wstring& a, const std::wstring& b) {
                return !a.empty() && !b.empty() && EqualsOrdinalIgnoreCaseW(a, b);
            };
            return eqPath(pathRawW, r.targetRawW) ||
                   eqPath(pathRawW, r.targetFinalW) ||
                   eqPath(pathFinalW, r.targetRawW) ||
                   eqPath(pathFinalW, r.targetFinalW);
        }
        auto checkDir = [&](const std::wstring& p, const std::wstring& d) {
            if (MatchesDirectoryPrefixW(p, d) && d.size() > outDirMatchLen) {
                outDirMatchLen = d.size();
            }
        };
        checkDir(pathRawW, r.targetRawW);
        checkDir(pathRawW, r.targetFinalW);
        checkDir(pathFinalW, r.targetRawW);
        checkDir(pathFinalW, r.targetFinalW);
        return outDirMatchLen > 0;
    };

    int bestSelfRank = -1;
    size_t bestSelfDirLen = 0;
    const CompiledRule* bestSelfRule = nullptr;

    int bestChildRank = -1;
    size_t bestChildDirLen = 0;
    const CompiledRule* bestChildRule = nullptr;

    for (const auto& r : compiledRules_) {
        bool wantSelf = !outSelf.explicitlyDirect;
        bool wantChild = (outForChildren != nullptr && !outForChildren->explicitlyDirect && r.includeChildren);
        if (!wantSelf && !wantChild) {
            if (outForChildren == nullptr || outForChildren->explicitlyDirect) break;
            continue;
        }

        size_t dirLen = 0;
        if (!matchesRule(r, dirLen)) continue;

        if (r.action == ProcessProxyRuleAction::Direct) {
            if (wantSelf) {
                outSelf.explicitlyDirect = true;
                outSelf.matchedProxy = false;
                bestSelfRule = nullptr;
            }
            if (wantChild) {
                outForChildren->explicitlyDirect = true;
                outForChildren->matchedProxy = false;
                bestChildRule = nullptr;
            }
            if (outSelf.explicitlyDirect && (outForChildren == nullptr || outForChildren->explicitlyDirect)) {
                return;
            }
            continue;
        }

        int rank = 0;
        if (r.mode == ProcessProxyMatchMode::FullPath) rank = 40;
        else if (r.mode == ProcessProxyMatchMode::ProcessName && !r.hasWildcard) rank = 30;
        else if (r.mode == ProcessProxyMatchMode::ProcessName) rank = 20;
        else rank = 10;

        if (wantSelf && (rank > bestSelfRank || (rank == 10 && bestSelfRank == 10 && dirLen > bestSelfDirLen))) {
            bestSelfRank = rank;
            bestSelfDirLen = dirLen;
            bestSelfRule = &r;
        }
        if (wantChild && (rank > bestChildRank || (rank == 10 && bestChildRank == 10 && dirLen > bestChildDirLen))) {
            bestChildRank = rank;
            bestChildDirLen = dirLen;
            bestChildRule = &r;
        }
    }

    auto fillOutcome = [](RuleMatchOutcome& dst, const CompiledRule* r) {
        if (!r || dst.explicitlyDirect) return;
        dst.matchedProxy = true;
        dst.proxyTcp = r->proxyTcp;
        dst.proxyUdp = r->proxyUdp;
        dst.proxyDns = r->proxyDns;
        dst.targetSocksPort = r->targetSocksPort;
        dst.ruleId = r->ruleId;
        dst.groupId = r->groupId;
    };

    fillOutcome(outSelf, bestSelfRule);
    if (outForChildren) {
        fillOutcome(*outForChildren, bestChildRule);
    }
}

ProcessProxyEngine::PidQuickResult ProcessProxyEngine::EvaluatePidQuick(
    uint32_t pid,
    std::string* outProcName,
    std::string* outProcPath) {
    PidQuickResult qr{};
    if (pid <= 4 || pid == selfPid_) return qr;

    uint32_t activeProxyPid = deduplicator_.ActiveProxyPid();
    if (activeProxyPid > 4 && pid == activeProxyPid) {
        qr.isProxyCore = true;
        return qr;
    }

    auto now = std::chrono::steady_clock::now();
    uint64_t curGen = ruleGeneration_.load(std::memory_order_acquire);

    auto getTreeCreateTime = [&](uint32_t qPid) -> uint64_t {
        std::shared_lock<std::shared_mutex> tl(processTreeMutex_);
        auto tit = processTree_.find(qPid);
        if (tit != processTree_.end() && tit->second.alive) {
            return tit->second.createTime;
        }
        return 0;
    };

    uint64_t treeCreateTime = getTreeCreateTime(pid);

    {
        std::lock_guard<std::mutex> lock(pidCacheMutex_);
        auto it = pidCache_.find(pid);
        if (it != pidCache_.end() && it->second.ruleGen == curGen && it->second.expireAt > now) {
            const auto& c = it->second;
            bool createTimeOk = (treeCreateTime == 0 || c.createTime == 0 || c.createTime == treeCreateTime);
            if (createTimeOk) {
                qr.matched = c.matched;
                qr.isProxyCore = c.isProxyCore;
                qr.proxyTcp = c.proxyTcp;
                qr.proxyUdp = c.proxyUdp;
                qr.proxyDns = c.proxyDns;
                qr.targetSocksPort = c.targetSocksPort;
                qr.createTime = c.createTime;
                qr.ruleId = c.ruleId;
                qr.groupId = c.groupId;
                if (c.matched) {
                    if (outProcName) *outProcName = c.processName;
                    if (outProcPath) *outProcPath = c.processPath;
                }
                return qr;
            }
        }
    }

    if (IsGatewayCorePid(pid)) {
        PidDecision coreDec{};
        coreDec.isProxyCore = true;
        coreDec.createTime = treeCreateTime;
        coreDec.ruleGen = curGen;
        coreDec.expireAt = now + std::chrono::seconds(60);
        {
            std::lock_guard<std::mutex> cLock(pidCacheMutex_);
            if (pidCache_.size() > 4096) pidCache_.clear();
            pidCache_[pid] = std::move(coreDec);
        }
        qr.isProxyCore = true;
        return qr;
    }

    PidDecision dec{};
    std::string procName, fullPath;
    uint32_t parentPid = 0;
    uint64_t createTime = 0;
    if (!QueryProcessInfoHandleFree(pid, procName, fullPath, parentPid, createTime)) {
        dec.ruleGen = curGen;
        dec.expireAt = now + std::chrono::seconds(2);
        std::lock_guard<std::mutex> cLock(pidCacheMutex_);
        pidCache_[pid] = std::move(dec);
        return qr;
    }

    auto isExcludedName = [&](const std::string& name) -> bool {
        std::string normKey = ProcessPathService::NormalizeProcessKey(name);
        std::lock_guard<std::mutex> lock(configMutex_);
        return excludedCoreNames_.count(normKey) > 0;
    };

    if (isExcludedName(procName)) {
        dec.isProxyCore = true;
        dec.createTime = createTime;
        dec.ruleGen = curGen;
        dec.expireAt = now + std::chrono::seconds(60);
        {
            std::lock_guard<std::mutex> cLock(pidCacheMutex_);
            pidCache_[pid] = std::move(dec);
        }
        qr.isProxyCore = true;
        qr.createTime = createTime;
        return qr;
    }

    dec.processName = procName;
    dec.processPath = fullPath;
    dec.createTime = createTime;

    const bool needCanonPaths = hasPathBasedRules_.load(std::memory_order_acquire);
    std::wstring procNameW = Utf8ToWide(procName);
    std::wstring pathRawW;
    std::wstring pathFinalW;
    if (needCanonPaths && !fullPath.empty()) {
        std::tie(pathRawW, pathFinalW) = GetCanonicalPathVariants(Utf8ToWide(fullPath));
    }

    RuleMatchOutcome res{};
    RuleMatchOutcome childInheritRes{};
    MatchRulesForProcessDual(procNameW, pathRawW, pathFinalW, res, &childInheritRes);

    if (parentPid > 4) {
        uint32_t curPid = parentPid;
        uint64_t childTime = createTime;
        std::unordered_set<uint32_t> visited;
        visited.insert(pid);

        bool needRuleInherit = (!res.matchedProxy && !res.explicitlyDirect);
        bool needChildInherit = (!childInheritRes.matchedProxy && !childInheritRes.explicitlyDirect);

        for (int depth = 0; depth < 8 && curPid > 4; ++depth) {
            if (!visited.insert(curPid).second) break;
            if (activeProxyPid > 4 && curPid == activeProxyPid) {
                dec.isProxyCore = true;
                dec.matched = false;
                dec.ruleGen = curGen;
                dec.expireAt = now + std::chrono::seconds(60);
                {
                    std::lock_guard<std::mutex> cLock(pidCacheMutex_);
                    pidCache_[pid] = std::move(dec);
                }
                qr.isProxyCore = true;
                qr.createTime = createTime;
                return qr;
            }

            uint64_t ancTreeCt = getTreeCreateTime(curPid);
            bool hitAncestorCache = false;
            bool ancIsCore = false;
            bool ancHasInherit = false;
            RuleMatchOutcome cachedAncInherit{};
            {
                std::lock_guard<std::mutex> cLock(pidCacheMutex_);
                auto ait = pidCache_.find(curPid);
                if (ait != pidCache_.end() && ait->second.ruleGen == curGen && ait->second.expireAt > now) {
                    const auto& ac = ait->second;
                    bool ctOk = (ancTreeCt == 0 || ac.createTime == 0 || ac.createTime == ancTreeCt) &&
                                (childTime == 0 || ac.createTime == 0 || ac.createTime <= childTime);
                    if (ctOk) {
                        hitAncestorCache = true;
                        ancIsCore = ac.isProxyCore;
                        ancHasInherit = ac.hasInheritOutcome;
                        if (ancHasInherit) {
                            cachedAncInherit.explicitlyDirect = ac.inheritExplicitlyDirect;
                            cachedAncInherit.matchedProxy = ac.inheritMatched;
                            cachedAncInherit.proxyTcp = ac.inheritProxyTcp;
                            cachedAncInherit.proxyUdp = ac.inheritProxyUdp;
                            cachedAncInherit.proxyDns = ac.inheritProxyDns;
                            cachedAncInherit.targetSocksPort = ac.inheritSocksPort;
                            cachedAncInherit.ruleId = ac.inheritRuleId;
                            cachedAncInherit.groupId = ac.inheritGroupId;
                        }
                    }
                }
            }

            if (hitAncestorCache) {
                if (ancIsCore) {
                    dec.isProxyCore = true;
                    dec.matched = false;
                    dec.ruleGen = curGen;
                    dec.expireAt = now + std::chrono::seconds(60);
                    {
                        std::lock_guard<std::mutex> cLock(pidCacheMutex_);
                        pidCache_[pid] = std::move(dec);
                    }
                    qr.isProxyCore = true;
                    qr.createTime = createTime;
                    return qr;
                }
                if (ancHasInherit) {
                    if (needRuleInherit) {
                        res = cachedAncInherit;
                        needRuleInherit = false;
                    }
                    if (needChildInherit) {
                        childInheritRes = cachedAncInherit;
                        needChildInherit = false;
                    }
                    break;
                }
            }

            if (IsGatewayCorePid(curPid)) {
                dec.isProxyCore = true;
                dec.matched = false;
                dec.ruleGen = curGen;
                dec.expireAt = now + std::chrono::seconds(60);
                {
                    std::lock_guard<std::mutex> cLock(pidCacheMutex_);
                    pidCache_[pid] = std::move(dec);
                }
                qr.isProxyCore = true;
                qr.createTime = createTime;
                return qr;
            }

            std::string pName, pPath;
            uint32_t nextParent = 0;
            uint64_t pTime = 0;
            if (!QueryProcessInfoHandleFree(curPid, pName, pPath, nextParent, pTime)) break;
            if (childTime > 0 && pTime > 0 && pTime > childTime) break;

            if (isExcludedName(pName)) {
                dec.isProxyCore = true;
                dec.matched = false;
                dec.ruleGen = curGen;
                dec.expireAt = now + std::chrono::seconds(60);
                {
                    std::lock_guard<std::mutex> cLock(pidCacheMutex_);
                    pidCache_[pid] = std::move(dec);
                }
                qr.isProxyCore = true;
                qr.createTime = createTime;
                return qr;
            }

            if (needRuleInherit || needChildInherit) {
                std::wstring pNameW = Utf8ToWide(pName);
                std::wstring pRawW;
                std::wstring pFinalW;
                if (needCanonPaths && !pPath.empty()) {
                    std::tie(pRawW, pFinalW) = GetCanonicalPathVariants(Utf8ToWide(pPath));
                }
                RuleMatchOutcome dummySelf{};
                RuleMatchOutcome ancRes{};
                MatchRulesForProcessDual(pNameW, pRawW, pFinalW, dummySelf, &ancRes);
                if (ancRes.explicitlyDirect) {
                    if (needRuleInherit) {
                        res.explicitlyDirect = true;
                        res.matchedProxy = false;
                        needRuleInherit = false;
                    }
                    if (needChildInherit) {
                        childInheritRes.explicitlyDirect = true;
                        childInheritRes.matchedProxy = false;
                        needChildInherit = false;
                    }
                } else if (ancRes.matchedProxy) {
                    if (needRuleInherit) {
                        res = ancRes;
                        needRuleInherit = false;
                    }
                    if (needChildInherit) {
                        childInheritRes = ancRes;
                        needChildInherit = false;
                    }
                }
            }
            childTime = pTime;
            curPid = nextParent;
        }
    }

    dec.matched = res.matchedProxy;
    dec.proxyTcp = res.proxyTcp;
    dec.proxyUdp = res.proxyUdp;
    dec.proxyDns = res.proxyDns;
    dec.targetSocksPort = res.targetSocksPort;
    dec.ruleId = res.ruleId;
    dec.groupId = res.groupId;
    dec.hasInheritOutcome = true;
    dec.inheritExplicitlyDirect = childInheritRes.explicitlyDirect;
    dec.inheritMatched = childInheritRes.matchedProxy;
    dec.inheritProxyTcp = childInheritRes.proxyTcp;
    dec.inheritProxyUdp = childInheritRes.proxyUdp;
    dec.inheritProxyDns = childInheritRes.proxyDns;
    dec.inheritSocksPort = childInheritRes.targetSocksPort;
    dec.inheritRuleId = childInheritRes.ruleId;
    dec.inheritGroupId = childInheritRes.groupId;
    dec.ruleGen = curGen;
    dec.expireAt = now + std::chrono::seconds(60);

    qr.matched = dec.matched;
    qr.proxyTcp = dec.proxyTcp;
    qr.proxyUdp = dec.proxyUdp;
    qr.proxyDns = dec.proxyDns;
    qr.targetSocksPort = dec.targetSocksPort;
    qr.createTime = createTime;
    qr.ruleId = dec.ruleId;
    qr.groupId = dec.groupId;
    if (dec.matched) {
        if (outProcName) *outProcName = dec.processName;
        if (outProcPath) *outProcPath = dec.processPath;
    }

    {
        std::lock_guard<std::mutex> lock(pidCacheMutex_);
        if (pidCache_.size() > 4096) pidCache_.clear();
        pidCache_[pid] = std::move(dec);
    }
    return qr;
}

} // namespace tl
