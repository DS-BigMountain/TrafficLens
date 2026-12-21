#include "ProcessProxyEngine.h"
#include "../core/Logger.h"
#include "../probes/EtwNetworkProbe.h"
#include "../services/ProcessPathService.h"
#include <iphlpapi.h>
#include <mswsock.h>
#include <netfw.h>
#include <winternl.h>
#include <algorithm>
#include <cstring>

namespace tl {

namespace {

using FnNtQueryInformationProcess = NTSTATUS(NTAPI*)(
    HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength);

bool QueryProcessPathAndParent(uint32_t pid, std::string& outName, std::string& outPath, uint32_t& outParentPid, uint64_t& outCreateTime) {
    outName.clear();
    outPath.clear();
    outParentPid = 0;
    outCreateTime = 0;
    if (pid <= 4) return false;

    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return false;

    wchar_t pathBuf[1024]{};
    DWORD len = static_cast<DWORD>(std::size(pathBuf));
    if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &len) && len > 0) {
        std::wstring wp(pathBuf, len);
        outPath = WideToUtf8(wp);
        size_t slash = wp.find_last_of(L"\\/");
        outName = WideToUtf8(slash == std::wstring::npos ? wp : wp.substr(slash + 1));
    }

    FILETIME ct{}, et{}, kt{}, ut{};
    if (GetProcessTimes(hProc, &ct, &et, &kt, &ut)) {
        ULARGE_INTEGER uli{};
        uli.LowPart = ct.dwLowDateTime;
        uli.HighPart = ct.dwHighDateTime;
        outCreateTime = uli.QuadPart;
    }

    static FnNtQueryInformationProcess fnNtQuery = []() -> FnNtQueryInformationProcess {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        return ntdll ? reinterpret_cast<FnNtQueryInformationProcess>(GetProcAddress(ntdll, "NtQueryInformationProcess")) : nullptr;
    }();
    if (fnNtQuery) {
        PROCESS_BASIC_INFORMATION pbi{};
        ULONG retLen = 0;
        if (fnNtQuery(hProc, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen) == 0) {
            outParentPid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(pbi.Reserved3));
        }
    }

    CloseHandle(hProc);
    return !outName.empty();
}

std::string NormalizePathLower(std::string_view s) {
    std::string out = ToLowerAscii(TrimAscii(s));
    for (char& c : out) {
        if (c == '/') c = '\\';
    }
    return out;
}

std::string NormalizeDirPrefixLower(std::string_view s) {
    std::string out = NormalizePathLower(s);
    while (!out.empty()) {
        if (out.back() == '*' || out.back() == '\\') out.pop_back();
        else break;
    }
    return out;
}

bool WildcardMatchI(std::string_view pattern, std::string_view text) {
    size_t p = 0, t = 0, starIdx = std::string_view::npos, matchIdx = 0;
    while (t < text.size()) {
        if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == text[t])) {
            ++p;
            ++t;
        } else if (p < pattern.size() && pattern[p] == '*') {
            starIdx = p++;
            matchIdx = t;
        } else if (starIdx != std::string_view::npos) {
            p = starIdx + 1;
            t = ++matchIdx;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*') ++p;
    return p == pattern.size();
}

bool IsSameIp(const std::array<uint8_t, 16>& a, const std::array<uint8_t, 16>& b, bool isIpv6) {
    return std::memcmp(a.data(), b.data(), isIpv6 ? 16 : 4) == 0;
}

bool IsZeroIp(const uint8_t* bytes, bool isIpv6) {
    size_t n = isIpv6 ? 16 : 4;
    for (size_t i = 0; i < n; ++i) {
        if (bytes[i] != 0) return false;
    }
    return true;
}

bool IsLoopbackIpBytes(const std::array<uint8_t, 16>& ip, bool isIpv6) {
    if (!isIpv6) return ip[0] == 127;
    for (int i = 0; i < 15; ++i) if (ip[i] != 0) return false;
    return ip[15] == 1;
}

void CopyIp4ToArray(uint32_t addrNetOrder, std::array<uint8_t, 16>& out) {
    out.fill(0);
    std::memcpy(out.data(), &addrNetOrder, 4);
}

uint32_t ArrayToIp4(const std::array<uint8_t, 16>& in) {
    uint32_t v = 0;
    std::memcpy(&v, in.data(), 4);
    return v;
}

void SwapMac(ndisrd::EthHdr* eth) noexcept {
    uint8_t tmp[6];
    std::memcpy(tmp, eth->srcMac, 6);
    std::memcpy(eth->srcMac, eth->dstMac, 6);
    std::memcpy(eth->dstMac, tmp, 6);
}

void ClampTcpSynMss(ndisrd::TcpHdr* tcp, size_t l4Len, uint16_t maxMss = 1360) noexcept {
    if (!tcp || !tcp->syn) return;
    size_t hdrBytes = static_cast<size_t>(tcp->dataOffset) * 4;
    if (hdrBytes <= 20 || hdrBytes > l4Len) return;

    uint8_t* opt = reinterpret_cast<uint8_t*>(tcp) + 20;
    uint8_t* end = reinterpret_cast<uint8_t*>(tcp) + hdrBytes;
    while (opt < end) {
        uint8_t kind = opt[0];
        if (kind == 0) break;
        if (kind == 1) { ++opt; continue; }
        if (opt + 1 >= end) break;
        uint8_t len = opt[1];
        if (len < 2 || opt + len > end) break;
        if (kind == 2 && len == 4) {
            uint16_t curMss = static_cast<uint16_t>((static_cast<uint16_t>(opt[2]) << 8) | opt[3]);
            if (curMss > maxMss) {
                opt[2] = static_cast<uint8_t>((maxMss >> 8) & 0xFF);
                opt[3] = static_cast<uint8_t>(maxMss & 0xFF);
            }
            break;
        }
        opt += len;
    }
}

std::string ExtractGuidUpper(std::string_view devName) {
    size_t b = devName.find('{');
    size_t e = devName.find('}', b == std::string_view::npos ? 0 : b);
    if (b == std::string_view::npos || e == std::string_view::npos || e <= b) return {};
    return ToUpperAscii(devName.substr(b, e - b + 1));
}

struct OsAdapterInfo {
    bool isUp = false;
    bool isVirtualTunOrLoopback = false;
    bool hasGateway = false;
    bool hasUnicast = false;
    ULONG ifType = 0;
    std::string friendlyName;
};

std::unordered_map<std::string, OsAdapterInfo> QueryOsAdaptersByGuid() {
    std::unordered_map<std::string, OsAdapterInfo> out;
    ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG bufLen = 32768;
    std::vector<uint8_t> buf(bufLen);
    ULONG ret = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufLen);
        ret = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    }
    if (ret != NO_ERROR) return out;

    for (auto* aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); aa != nullptr; aa = aa->Next) {
        if (!aa->AdapterName) continue;
        std::string guid = ExtractGuidUpper(aa->AdapterName);
        if (guid.empty()) continue;

        std::string desc = aa->Description ? ToLowerAscii(WideToUtf8(aa->Description)) : "";
        std::string friendly = aa->FriendlyName ? WideToUtf8(aa->FriendlyName) : "";
        std::string friendlyLow = ToLowerAscii(friendly);

        bool isTunOrLoop =
            aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
            desc.find("wintun") != std::string::npos ||
            desc.find("wireguard") != std::string::npos ||
            desc.find("tap-windows") != std::string::npos ||
            desc.find("loopback") != std::string::npos ||
            friendlyLow.find("mihomo") != std::string::npos ||
            friendlyLow.find("clash") != std::string::npos ||
            friendlyLow.find("sing-tun") != std::string::npos ||
            friendlyLow.find("flclash") != std::string::npos ||
            friendlyLow.find("meta") == 0;

        OsAdapterInfo info;
        info.isUp = (aa->OperStatus == IfOperStatusUp);
        info.isVirtualTunOrLoopback = isTunOrLoop;
        info.hasGateway = (aa->FirstGatewayAddress != nullptr);
        info.hasUnicast = (aa->FirstUnicastAddress != nullptr);
        info.ifType = aa->IfType;
        info.friendlyName = friendly;
        out[guid] = std::move(info);
    }
    return out;
}

constexpr const wchar_t* kFirewallRuleName = L"TrafficLens Process Proxy Local Relay";

} // namespace

ProcessProxyEngine::ProcessProxyEngine(DualDeduplicator& deduplicator)
    : deduplicator_(deduplicator),
      selfPid_(static_cast<uint32_t>(GetCurrentProcessId())) {
    for (const auto& name : AppConfig::DefaultDualExcludeProcesses()) {
        excludedCoreNames_.insert(ProcessPathService::NormalizeProcessKey(name));
    }
}

ProcessProxyEngine::~ProcessProxyEngine() {
    Stop();
}

void ProcessProxyEngine::CompileRulesLocked() {
    compiledRules_.clear();
    compiledRules_.reserve(config_.rules.size());
    for (const auto& r : config_.rules) {
        if (!r.enabled || !config_.IsGroupEnabled(r.groupId)) continue;
        std::string trimmed = TrimAscii(r.target);
        if (trimmed.empty()) continue;
        CompiledRule cr;
        cr.mode = r.matchMode;
        cr.proxyTcp = r.proxyTcp;
        cr.proxyUdp = r.proxyUdp;
        cr.proxyDns = r.proxyDns;
        cr.includeChildren = r.includeChildren;
        cr.targetSocksPort = static_cast<uint16_t>(config_.ResolveGroupSocksPort(r.groupId));
        if (r.matchMode == ProcessProxyMatchMode::ProcessName) {
            cr.targetLower = ToLowerAscii(trimmed);
        } else if (r.matchMode == ProcessProxyMatchMode::FullPath) {
            cr.targetLower = NormalizePathLower(trimmed);
        } else {
            cr.dirPrefixLower = NormalizeDirPrefixLower(trimmed);
            if (cr.dirPrefixLower.empty()) continue;
        }
        compiledRules_.push_back(std::move(cr));
    }
    hasCompiledRules_.store(!compiledRules_.empty(), std::memory_order_release);
    ruleGeneration_.fetch_add(1, std::memory_order_release);
}

std::pair<std::string, int> ProcessProxyEngine::ResolveEffectiveGatewayLocked(bool& outAutoDetected) const {
    outAutoDetected = false;
    std::string host = TrimAscii(config_.socksHost);
    if (host.empty()) host = "127.0.0.1";
    int port = std::clamp(config_.socksPort, 1, 65535);

    if (config_.autoDetectGateway && runtimeInfo_.valid) {
        int detected = runtimeInfo_.EffectiveSocksPort();
        if (detected > 0) {
            outAutoDetected = true;
            return { "127.0.0.1", detected };
        }
    }
    return { host, port };
}

void ProcessProxyEngine::SetState(ProcessProxyState st, const std::string& key, const std::string& detail) {
    std::lock_guard<std::mutex> lock(statusMutex_);
    state_ = st;
    statusKey_ = key;
    statusDetail_ = detail;
}

void ProcessProxyEngine::ApplyConfig(const ProcessProxyConfig& cfg, const std::vector<std::string>& excludedCoreProcesses) {
    std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);

    bool wantRun = cfg.enabled;
    bool wasRunning = running_.load(std::memory_order_relaxed);
    bool bypassLanChanged = false;
    bool gatewayChanged = false;

    bool prevHasRules = hasCompiledRules_.load(std::memory_order_acquire);
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bool prevAuto = false;
        auto prevGw = ResolveEffectiveGatewayLocked(prevAuto);
        bypassLanChanged = (config_.bypassLan != cfg.bypassLan);
        config_ = cfg;
        config_.EnsureValidGroups();
        excludedCoreNames_.clear();
        for (const auto& name : excludedCoreProcesses) {
            std::string k = ProcessPathService::NormalizeProcessKey(name);
            if (!k.empty()) excludedCoreNames_.insert(std::move(k));
        }
        CompileRulesLocked();

        bool newAuto = false;
        auto newGw = ResolveEffectiveGatewayLocked(newAuto);
        gatewayChanged = (prevGw != newGw);
        {
            std::lock_guard<std::mutex> sl(statusMutex_);
            activeSocksHost_ = newGw.first;
            activeSocksPort_ = newGw.second;
            gatewayAutoDetected_ = newAuto;
        }
    }
    bool nowHasRules = hasCompiledRules_.load(std::memory_order_acquire);

    if (!wantRun) {
        if (wasRunning) StopLocked();
        SetState(ProcessProxyState::Stopped, "Redirect.State.Stopped");
        return;
    }

    // 规则空/非空切换或局域网静态过滤策略变更时，热更新内核静态表（空规则态下 100% 流量在 Ring 0 直通）
    if (wasRunning && (bypassLanChanged || prevHasRules != nowHasRules) && !gatewayChanged && ndis_.IsOpen()) {
        if (nowHasRules) {
            std::lock_guard<std::mutex> bl(proxyBypassMutex_);
            DiscoverProxyCoreBypassLocked();
        }
        PushStaticFilterTableNow();
        Logger::Info("ProcessProxy", nowHasRules
            ? "Updated NDISRD kernel STATIC_FILTER_TABLE live (active filtering)."
            : "Updated NDISRD kernel STATIC_FILTER_TABLE live (zero active rules -> full Ring-0 pass-through).");
        return;
    }

    if (!wasRunning || gatewayChanged || bypassLanChanged) {
        if (wasRunning) StopLocked();
        StartLocked();
    }
}

void ProcessProxyEngine::UpdateProxyRuntimeInfo(const ProxyRuntimeInfo& info) {
    std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);
    bool shouldUpdateGateway = false;
    bool isRunningNow = running_.load(std::memory_order_relaxed);
    bool wantRun = false;

    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bool prevAuto = false;
        auto prevGw = ResolveEffectiveGatewayLocked(prevAuto);
        runtimeInfo_ = info;
        wantRun = config_.enabled;
        bool newAuto = false;
        auto newGw = ResolveEffectiveGatewayLocked(newAuto);
        shouldUpdateGateway = (prevGw != newGw);
        {
            std::lock_guard<std::mutex> sl(statusMutex_);
            activeSocksHost_ = newGw.first;
            activeSocksPort_ = newGw.second;
            gatewayAutoDetected_ = newAuto;
        }
    }

    if (wantRun && (!isRunningNow || shouldUpdateGateway)) {
        if (isRunningNow) {
            Logger::Info("ProcessProxy", "Detected Clash SOCKS5 gateway change; restarting redirect engine.");
            StopLocked();
        }
        StartLocked();
    }
}

void ProcessProxyEngine::Stop() {
    std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);
    StopLocked();
    SetState(ProcessProxyState::Stopped, "Redirect.State.Stopped");
}

void ProcessProxyEngine::EmergencyStop() {
    stopRequested_.store(true, std::memory_order_release);
    if (ndis_.IsOpen()) {
        ndis_.ResetPacketFilterTable();
        for (const auto& adp : boundAdapters_) {
            if (adp && adp->handle) {
                ndis_.SetAdapterMode(adp->handle, 0);
                ndis_.FlushAdapterPacketQueue(adp->handle);
            }
        }
        ndis_.Close();
    }
}

ProcessProxyStats ProcessProxyEngine::GetStats() const {
    ProcessProxyStats s;
    s.driverPresent = ndisrd::NdisRdClient::IsDriverInstalled();
    {
        std::lock_guard<std::mutex> lock(statusMutex_);
        s.state = state_;
        s.statusKey = statusKey_;
        s.statusDetail = statusDetail_;
        s.activeSocksHost = activeSocksHost_;
        s.activeSocksPort = activeSocksPort_;
        s.gatewayAutoDetected = gatewayAutoDetected_;
    }
    if (s.state == ProcessProxyState::DriverMissing && s.driverPresent) {
        s.state = ProcessProxyState::Stopped;
        s.statusKey = "Redirect.State.Stopped";
        s.statusDetail.clear();
    }
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        s.clashTunEnabled = runtimeInfo_.valid && runtimeInfo_.tunEnabled;
        s.clashSnifferEnabled = runtimeInfo_.valid && runtimeInfo_.snifferEnabled;
        int en = 0;
        for (const auto& r : config_.rules) {
            if (r.enabled && config_.IsGroupEnabled(r.groupId) && !TrimAscii(r.target).empty()) ++en;
        }
        s.enabledRuleCount = en;
        if (s.activeSocksPort <= 0) {
            bool autoDet = false;
            auto gw = ResolveEffectiveGatewayLocked(autoDet);
            s.activeSocksHost = gw.first;
            s.activeSocksPort = gw.second;
            s.gatewayAutoDetected = autoDet;
        }
    }
    s.activeTcpFlows = activeTcpFlows_.load(std::memory_order_relaxed);
    s.activeUdpSessions = activeUdpSessions_.load(std::memory_order_relaxed);
    s.totalRedirectedTcp = totalRedirectedTcp_.load(std::memory_order_relaxed);
    s.totalRedirectedUdp = totalRedirectedUdp_.load(std::memory_order_relaxed);
    s.redirectedUpBytes = redirectedUpBytes_.load(std::memory_order_relaxed);
    s.redirectedDownBytes = redirectedDownBytes_.load(std::memory_order_relaxed);
    return s;
}

bool ProcessProxyEngine::ResolveRelaySourcePort(uint16_t localPortHostOrder, std::string& outProcess, std::string& outPath) const {
    if (localPortHostOrder == 0) return false;
    std::shared_lock<std::shared_mutex> lock(attributionMutex_);
    auto it = relayAttributionMap_.find(localPortHostOrder);
    if (it == relayAttributionMap_.end()) return false;
    outProcess = it->second.processName;
    outPath = it->second.processPath;
    return true;
}

bool ProcessProxyEngine::IsRedirectedLocalPort(bool isUdp, uint16_t localPortHostOrder) const {
    if (!running_.load(std::memory_order_relaxed) || localPortHostOrder == 0) return false;
    if (!isUdp) {
        return redirectedTcpPorts_[localPortHostOrder].load(std::memory_order_relaxed) != 0;
    }
    return redirectedUdpPorts_[localPortHostOrder].load(std::memory_order_relaxed) != 0;
}

bool ProcessProxyEngine::IsKnownProxyCorePid(uint32_t pid) {
    if (pid <= 4) return false;
    uint32_t activeProxyPid = deduplicator_.ActiveProxyPid();
    if (activeProxyPid > 4 && pid == activeProxyPid) return true;
    PidQuickResult q = EvaluatePidQuick(pid);
    return q.isProxyCore;
}

bool ProcessProxyEngine::DiscoverProxyCoreBypassLocked() {
    std::vector<ProxyBypassEndpoint> newEps;
    std::vector<uint16_t> newTcpPorts;
    std::vector<uint16_t> newUdpPorts;

    auto isPrivateOrLoopV4 = [](uint32_t addrNet) -> bool {
        uint32_t h = ntohl(addrNet);
        uint8_t b0 = static_cast<uint8_t>((h >> 24) & 0xFFu);
        uint8_t b1 = static_cast<uint8_t>((h >> 16) & 0xFFu);
        return b0 == 0 || b0 == 127 || b0 == 10 ||
               (b0 == 172 && b1 >= 16 && b1 <= 31) ||
               (b0 == 192 && b1 == 168) ||
               (b0 == 169 && b1 == 254) ||
               b0 >= 224;
    };

    auto isPrivateOrLoopV6 = [](const uint8_t ip[16]) -> bool {
        bool allZero = true;
        for (int i = 0; i < 15; ++i) if (ip[i] != 0) { allZero = false; break; }
        if (allZero && (ip[15] == 0 || ip[15] == 1)) return true;
        if ((ip[0] & 0xFE) == 0xFC) return true;
        if (ip[0] == 0xFE && (ip[1] & 0xC0) == 0x80) return true;
        if (ip[0] == 0xFF) return true;
        return false;
    };

    auto pushEp = [&](const ProxyBypassEndpoint& ep) {
        if (newEps.size() >= 32) return;
        for (const auto& x : newEps) if (x == ep) return;
        newEps.push_back(ep);
    };
    auto pushPort = [](std::vector<uint16_t>& vec, uint16_t p) {
        if (p == 0 || vec.size() >= 32) return;
        if (std::find(vec.begin(), vec.end(), p) == vec.end()) vec.push_back(p);
    };

    std::unordered_map<uint32_t, bool> pidCoreCache;
    auto checkCore = [&](uint32_t pid) -> bool {
        if (pid <= 4 || pid == selfPid_) return false;
        auto it = pidCoreCache.find(pid);
        if (it != pidCoreCache.end()) return it->second;
        bool yes = IsKnownProxyCorePid(pid);
        pidCoreCache[pid] = yes;
        return yes;
    };

    // 1. 扫描代理内核当前已建立的公网 TCP 上游节点（直接按目标 IP:Port 在 Ring 0 放行，保留网卡 LSOv2 硬件加速）
    for (ULONG af : { static_cast<ULONG>(AF_INET), static_cast<ULONG>(AF_INET6) }) {
        DWORD sz = 0;
        GetExtendedTcpTable(nullptr, &sz, FALSE, af, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        if (sz == 0) continue;
        std::vector<uint8_t> buf(sz);
        if (GetExtendedTcpTable(buf.data(), &sz, FALSE, af, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) != NO_ERROR) continue;
        if (af == AF_INET) {
            auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& row = tbl->table[i];
                if (!checkCore(row.dwOwningPid)) continue;
                uint16_t rPort = ntohs(static_cast<uint16_t>(row.dwRemotePort & 0xFFFFu));
                uint16_t lPort = ntohs(static_cast<uint16_t>(row.dwLocalPort & 0xFFFFu));
                if (rPort == 0 || isPrivateOrLoopV4(row.dwRemoteAddr)) continue;
                ProxyBypassEndpoint ep{};
                ep.isIpv6 = false;
                ep.protocol = IPPROTO_TCP;
                CopyIp4ToArray(row.dwRemoteAddr, ep.dstIp);
                ep.dstPort = rPort;
                pushEp(ep);
                pushPort(newTcpPorts, lPort);
            }
        } else {
            auto* tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& row = tbl->table[i];
                if (!checkCore(row.dwOwningPid)) continue;
                uint16_t rPort = ntohs(static_cast<uint16_t>(row.dwRemotePort & 0xFFFFu));
                uint16_t lPort = ntohs(static_cast<uint16_t>(row.dwLocalPort & 0xFFFFu));
                if (rPort == 0 || isPrivateOrLoopV6(row.ucRemoteAddr)) continue;
                ProxyBypassEndpoint ep{};
                ep.isIpv6 = true;
                ep.protocol = IPPROTO_TCP;
                std::memcpy(ep.dstIp.data(), row.ucRemoteAddr, 16);
                ep.dstPort = rPort;
                pushEp(ep);
                pushPort(newTcpPorts, lPort);
            }
        }
    }

    // 2. 扫描代理内核绑定的 UDP 套接字源端口（完整覆盖 Hysteria2 / TUIC / WireGuard / QUIC 节点，0 用户态拷贝）
    for (ULONG af : { static_cast<ULONG>(AF_INET), static_cast<ULONG>(AF_INET6) }) {
        DWORD sz = 0;
        GetExtendedUdpTable(nullptr, &sz, FALSE, af, UDP_TABLE_OWNER_PID, 0);
        if (sz == 0) continue;
        std::vector<uint8_t> buf(sz);
        if (GetExtendedUdpTable(buf.data(), &sz, FALSE, af, UDP_TABLE_OWNER_PID, 0) != NO_ERROR) continue;
        if (af == AF_INET) {
            auto* tbl = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& row = tbl->table[i];
                if (!checkCore(row.dwOwningPid)) continue;
                uint16_t lPort = ntohs(static_cast<uint16_t>(row.dwLocalPort & 0xFFFFu));
                if (lPort >= 1024 && lPort != 5353 && lPort != 1900) {
                    pushPort(newUdpPorts, lPort);
                }
            }
        } else {
            auto* tbl = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& row = tbl->table[i];
                if (!checkCore(row.dwOwningPid)) continue;
                uint16_t lPort = ntohs(static_cast<uint16_t>(row.dwLocalPort & 0xFFFFu));
                if (lPort >= 1024 && lPort != 5353 && lPort != 1900) {
                    pushPort(newUdpPorts, lPort);
                }
            }
        }
    }

    // 保留用户态动态捕获的最近远端节点（避免短连接或刚切节点时被覆盖清除）
    for (const auto& existing : proxyBypassEndpoints_) pushEp(existing);

    std::sort(newTcpPorts.begin(), newTcpPorts.end());
    std::sort(newUdpPorts.begin(), newUdpPorts.end());

    bool changed = (newEps != proxyBypassEndpoints_) ||
                   (newTcpPorts != proxyBypassTcpSrcPorts_) ||
                   (newUdpPorts != proxyBypassUdpSrcPorts_);
    if (changed) {
        proxyBypassEndpoints_ = std::move(newEps);
        proxyBypassTcpSrcPorts_ = std::move(newTcpPorts);
        proxyBypassUdpSrcPorts_ = std::move(newUdpPorts);
    }
    return changed;
}

void ProcessProxyEngine::RecordProxyCoreBypassEndpoint(
    bool isIpv6,
    uint8_t proto,
    const std::array<uint8_t, 16>& dstIp,
    uint16_t dstPort,
    uint16_t srcPort) {
    if (dstPort == 0) return;
    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(proxyBypassMutex_);
        ProxyBypassEndpoint ep{};
        ep.isIpv6 = isIpv6;
        ep.protocol = proto;
        ep.dstIp = dstIp;
        ep.dstPort = dstPort;
        bool exists = false;
        for (const auto& x : proxyBypassEndpoints_) {
            if (x == ep) { exists = true; break; }
        }
        if (!exists) {
            if (proxyBypassEndpoints_.size() >= 32) {
                proxyBypassEndpoints_.erase(proxyBypassEndpoints_.begin());
            }
            proxyBypassEndpoints_.push_back(ep);
            changed = true;
        }
        if (proto == IPPROTO_UDP && srcPort >= 1024) {
            if (std::find(proxyBypassUdpSrcPorts_.begin(), proxyBypassUdpSrcPorts_.end(), srcPort) == proxyBypassUdpSrcPorts_.end()) {
                if (proxyBypassUdpSrcPorts_.size() >= 32) proxyBypassUdpSrcPorts_.erase(proxyBypassUdpSrcPorts_.begin());
                proxyBypassUdpSrcPorts_.push_back(srcPort);
                changed = true;
            }
        }
    }
    if (changed) {
        filterTableDirty_.store(true, std::memory_order_release);
        gcSleepCv_.notify_one();
    }
}

void ProcessProxyEngine::PushStaticFilterTableNow() {
    if (!ndis_.IsOpen()) return;
    bool bypassLan = true;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bypassLan = config_.bypassLan;
    }
    auto filters = BuildStaticFilterTable(tcpRelayPortV4_, tcpRelayPortV6_, bypassLan);
    if (!ndis_.SetPacketFilterTable(filters)) {
        Logger::Warn("ProcessProxy", "SetPacketFilterTable failed (err=" + std::to_string(GetLastError()) + ").");
    } else {
        ndis_.SetPacketFilterCacheState(true);
        ndis_.SetPacketFragmentCacheState(true);
    }
}

std::vector<ndisrd::StaticFilter> ProcessProxyEngine::BuildStaticFilterTable(uint16_t portV4, uint16_t portV6, bool bypassLan) const {
    using namespace ndisrd;
    std::vector<StaticFilter> filters;

    // 零活跃规则时：全流量在驱动内核态直接零拷贝放行（不触碰网卡 LSOv2 与任何代理/直连流量）
    if (!hasCompiledRules_.load(std::memory_order_acquire)) {
        StaticFilter passAll{};
        passAll.directionFlags = kPacketFlagOnSend | kPacketFlagOnReceive;
        passAll.filterAction = kFilterPass;
        passAll.validFields = 0;
        filters.push_back(passAll);
        return filters;
    }

    filters.reserve(112);

    auto addRelaySrcPortRule = [&](bool isIpv6, uint16_t port) {
        if (port == 0) return;
        StaticFilter f{};
        f.directionFlags = kPacketFlagOnSend;
        f.filterAction = kFilterRedirect;
        f.validFields = kNetworkLayerValid | kTransportLayerValid;
        if (!isIpv6) {
            f.networkFilter.unionSelector = kNetSelectorIpv4;
            f.networkFilter.ipv4.validFields = kIpFilterProtocol;
            f.networkFilter.ipv4.protocol = IPPROTO_TCP;
        } else {
            f.networkFilter.unionSelector = kNetSelectorIpv6;
            f.networkFilter.ipv6.validFields = kIpFilterProtocol;
            f.networkFilter.ipv6.protocol = IPPROTO_TCP;
        }
        f.transportFilter.unionSelector = kTransSelectorTcpUdp;
        f.transportFilter.tcpUdp.validFields = kTcpUdpSrcPort;
        f.transportFilter.tcpUdp.sourcePort.startRange = port; // 主机字节序
        f.transportFilter.tcpUdp.sourcePort.endRange = port;
        filters.push_back(f);
    };

    auto addPassEndpointRule = [&](const ProxyBypassEndpoint& ep) {
        StaticFilter f{};
        f.directionFlags = kPacketFlagOnSend;
        f.filterAction = kFilterPass;
        f.validFields = kNetworkLayerValid | kTransportLayerValid;
        if (!ep.isIpv6) {
            f.networkFilter.unionSelector = kNetSelectorIpv4;
            f.networkFilter.ipv4.validFields = kIpFilterDstAddr | kIpFilterProtocol;
            f.networkFilter.ipv4.destAddress.addressType = kIpSubnetType;
            std::memcpy(&f.networkFilter.ipv4.destAddress.ipSubnet.ip, ep.dstIp.data(), 4);
            f.networkFilter.ipv4.destAddress.ipSubnet.ipMask = 0xFFFFFFFFu;
            f.networkFilter.ipv4.protocol = ep.protocol;
        } else {
            f.networkFilter.unionSelector = kNetSelectorIpv6;
            f.networkFilter.ipv6.validFields = kIpFilterDstAddr | kIpFilterProtocol;
            f.networkFilter.ipv6.destAddress.addressType = kIpSubnetType;
            std::memcpy(f.networkFilter.ipv6.destAddress.ipSubnet.ip.u.Byte, ep.dstIp.data(), 16);
            std::memset(f.networkFilter.ipv6.destAddress.ipSubnet.ipMask.u.Byte, 0xFF, 16);
            f.networkFilter.ipv6.protocol = ep.protocol;
        }
        f.transportFilter.unionSelector = kTransSelectorTcpUdp;
        f.transportFilter.tcpUdp.validFields = kTcpUdpDstPort;
        f.transportFilter.tcpUdp.destPort.startRange = ep.dstPort;
        f.transportFilter.tcpUdp.destPort.endRange = ep.dstPort;
        filters.push_back(f);
    };

    auto addPassSrcPortRule = [&](bool isIpv6, uint8_t proto, uint16_t port) {
        if (port == 0) return;
        StaticFilter f{};
        f.directionFlags = kPacketFlagOnSend;
        f.filterAction = kFilterPass;
        f.validFields = kNetworkLayerValid | kTransportLayerValid;
        if (!isIpv6) {
            f.networkFilter.unionSelector = kNetSelectorIpv4;
            f.networkFilter.ipv4.validFields = kIpFilterProtocol;
            f.networkFilter.ipv4.protocol = proto;
        } else {
            f.networkFilter.unionSelector = kNetSelectorIpv6;
            f.networkFilter.ipv6.validFields = kIpFilterProtocol;
            f.networkFilter.ipv6.protocol = proto;
        }
        f.transportFilter.unionSelector = kTransSelectorTcpUdp;
        f.transportFilter.tcpUdp.validFields = kTcpUdpSrcPort;
        f.transportFilter.tcpUdp.sourcePort.startRange = port;
        f.transportFilter.tcpUdp.sourcePort.endRange = port;
        filters.push_back(f);
    };

    auto addDnsDstPortRule = [&](bool isIpv6, uint8_t proto) {
        StaticFilter f{};
        f.directionFlags = kPacketFlagOnSend;
        f.filterAction = kFilterRedirect;
        f.validFields = kNetworkLayerValid | kTransportLayerValid;
        if (!isIpv6) {
            f.networkFilter.unionSelector = kNetSelectorIpv4;
            f.networkFilter.ipv4.validFields = kIpFilterProtocol;
            f.networkFilter.ipv4.protocol = proto;
        } else {
            f.networkFilter.unionSelector = kNetSelectorIpv6;
            f.networkFilter.ipv6.validFields = kIpFilterProtocol;
            f.networkFilter.ipv6.protocol = proto;
        }
        f.transportFilter.unionSelector = kTransSelectorTcpUdp;
        f.transportFilter.tcpUdp.validFields = kTcpUdpDstPort;
        f.transportFilter.tcpUdp.destPort.startRange = 53;
        f.transportFilter.tcpUdp.destPort.endRange = 53;
        filters.push_back(f);
    };

    auto addPassSubnetV4 = [&](uint32_t ipHostOrder, uint32_t maskHostOrder) {
        StaticFilter f{};
        f.directionFlags = kPacketFlagOnSend;
        f.filterAction = kFilterPass;
        f.validFields = kNetworkLayerValid;
        f.networkFilter.unionSelector = kNetSelectorIpv4;
        f.networkFilter.ipv4.validFields = kIpFilterDstAddr;
        f.networkFilter.ipv4.destAddress.addressType = kIpSubnetType;
        f.networkFilter.ipv4.destAddress.ipSubnet.ip = htonl(ipHostOrder);
        f.networkFilter.ipv4.destAddress.ipSubnet.ipMask = htonl(maskHostOrder);
        filters.push_back(f);
    };

    auto addPassSubnetV6 = [&](uint8_t ipB0, uint8_t ipB1, uint8_t maskB0, uint8_t maskB1) {
        StaticFilter f{};
        f.directionFlags = kPacketFlagOnSend;
        f.filterAction = kFilterPass;
        f.validFields = kNetworkLayerValid;
        f.networkFilter.unionSelector = kNetSelectorIpv6;
        f.networkFilter.ipv6.validFields = kIpFilterDstAddr;
        f.networkFilter.ipv6.destAddress.addressType = kIpSubnetType;
        f.networkFilter.ipv6.destAddress.ipSubnet.ip.u.Byte[0] = ipB0;
        f.networkFilter.ipv6.destAddress.ipSubnet.ip.u.Byte[1] = ipB1;
        f.networkFilter.ipv6.destAddress.ipSubnet.ipMask.u.Byte[0] = maskB0;
        f.networkFilter.ipv6.destAddress.ipSubnet.ipMask.u.Byte[1] = maskB1;
        filters.push_back(f);
    };

    auto addRedirectProto = [&](bool isIpv6, uint8_t proto) {
        StaticFilter f{};
        f.directionFlags = kPacketFlagOnSend;
        f.filterAction = kFilterRedirect;
        f.validFields = kNetworkLayerValid;
        if (!isIpv6) {
            f.networkFilter.unionSelector = kNetSelectorIpv4;
            f.networkFilter.ipv4.validFields = kIpFilterProtocol;
            f.networkFilter.ipv4.protocol = proto;
        } else {
            f.networkFilter.unionSelector = kNetSelectorIpv6;
            f.networkFilter.ipv6.validFields = kIpFilterProtocol;
            f.networkFilter.ipv6.protocol = proto;
        }
        filters.push_back(f);
    };

    // 1. 最高优先级：本机 TCP 中继发出的反射回包（必回用户态还原）
    addRelaySrcPortRule(false, portV4);
    if (portV6 > 0) addRelaySrcPortRule(true, portV6);

    // 2. 次高优先级：代理内核（Clash/Mihomo 等）发往远端节点的全部 TCP/UDP 流量在 Ring 0 直接零拷贝放行（保留硬件 LSOv2，0 卡顿）
    {
        std::lock_guard<std::mutex> lock(proxyBypassMutex_);
        for (const auto& ep : proxyBypassEndpoints_) {
            addPassEndpointRule(ep);
        }
        for (uint16_t up : proxyBypassUdpSrcPorts_) {
            addPassSrcPortRule(false, IPPROTO_UDP, up);
            addPassSrcPortRule(true, IPPROTO_UDP, up);
        }
        for (uint16_t tp : proxyBypassTcpSrcPorts_) {
            if (tp == portV4 || tp == portV6) continue;
            addPassSrcPortRule(false, IPPROTO_TCP, tp);
        }
    }

    // 3. 目标端口 53 的直发 DNS（允许白名单进程指向本地路由器 DNS 时仍可被代理转发）
    addDnsDstPortRule(false, IPPROTO_UDP);
    addDnsDstPortRule(false, IPPROTO_TCP);
    addDnsDstPortRule(true, IPPROTO_UDP);
    addDnsDstPortRule(true, IPPROTO_TCP);

    // 4. 局域网 / 私网 / 链路本地 / 组播广播网段在驱动内核态直接零拷贝放行
    if (bypassLan) {
        addPassSubnetV4(0x0A000000u, 0xFF000000u); // 10.0.0.0/8
        addPassSubnetV4(0xAC100000u, 0xFFF00000u); // 172.16.0.0/12
        addPassSubnetV4(0xC0A80000u, 0xFFFF0000u); // 192.168.0.0/16
        addPassSubnetV4(0xA9FE0000u, 0xFFFF0000u); // 169.254.0.0/16
        addPassSubnetV4(0x7F000000u, 0xFF000000u); // 127.0.0.0/8
        addPassSubnetV4(0xE0000000u, 0xE0000000u); // 224.0.0.0/3

        addPassSubnetV6(0xFC, 0x00, 0xFE, 0x00);   // fc00::/7 ULA
        addPassSubnetV6(0xFE, 0x80, 0xFE, 0xC0);   // fe80::/10 Link-local
        addPassSubnetV6(0xFF, 0x00, 0xFF, 0x00);   // ff00::/8 Multicast
    }

    // 5. 其余公网出站 TCP/UDP 报文交由用户态按进程白名单判定
    addRedirectProto(false, IPPROTO_TCP);
    addRedirectProto(false, IPPROTO_UDP);
    addRedirectProto(true, IPPROTO_TCP);
    addRedirectProto(true, IPPROTO_UDP);

    // 6. 兜底规则：ARP、ICMP/ICMPv6、NDP 及全部入站帧一律在内核态直接放行
    StaticFilter passRest{};
    passRest.directionFlags = kPacketFlagOnSend | kPacketFlagOnReceive;
    passRest.filterAction = kFilterPass;
    passRest.validFields = 0;
    filters.push_back(passRest);

    return filters;
}

void ProcessProxyEngine::InstallScopedFirewallRule(uint16_t portV4, uint16_t portV6) {
    std::wstring ports;
    if (portV4 > 0) ports = std::to_wstring(portV4);
    if (portV6 > 0) {
        if (!ports.empty()) ports += L",";
        ports += std::to_wstring(portV6);
    }
    if (ports.empty()) return;

    wchar_t exePath[MAX_PATH]{};
    if (!GetModuleFileNameW(nullptr, exePath, MAX_PATH)) return;

    HRESULT hrInit = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hrInit);

    INetFwPolicy2* policy = nullptr;
    if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2), reinterpret_cast<void**>(&policy))) && policy) {
        INetFwRules* rules = nullptr;
        if (SUCCEEDED(policy->get_Rules(&rules)) && rules) {
            BSTR bName = SysAllocString(kFirewallRuleName);
            rules->Remove(bName);

            INetFwRule* rule = nullptr;
            if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwRule), reinterpret_cast<void**>(&rule))) && rule) {
                BSTR bApp = SysAllocString(exePath);
                BSTR bPorts = SysAllocString(ports.c_str());
                BSTR bDesc = SysAllocString(L"Scoped local TCP relay rule for TrafficLens transparent process proxy.");
                rule->put_Name(bName);
                rule->put_Description(bDesc);
                rule->put_ApplicationName(bApp);
                rule->put_Protocol(NET_FW_IP_PROTOCOL_TCP);
                rule->put_LocalPorts(bPorts);
                rule->put_Direction(NET_FW_RULE_DIR_IN);
                rule->put_Action(NET_FW_ACTION_ALLOW);
                rule->put_Profiles(NET_FW_PROFILE2_ALL);
                rule->put_Enabled(VARIANT_TRUE);

                if (SUCCEEDED(rules->Add(rule))) {
                    firewallRuleInstalled_ = true;
                }
                SysFreeString(bApp);
                SysFreeString(bPorts);
                SysFreeString(bDesc);
                rule->Release();
            }
            SysFreeString(bName);
            rules->Release();
        }
        policy->Release();
    }

    if (needUninit) CoUninitialize();
}

void ProcessProxyEngine::RemoveScopedFirewallRule() {
    if (!firewallRuleInstalled_) return;
    firewallRuleInstalled_ = false;

    HRESULT hrInit = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hrInit);

    INetFwPolicy2* policy = nullptr;
    if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2), reinterpret_cast<void**>(&policy))) && policy) {
        INetFwRules* rules = nullptr;
        if (SUCCEEDED(policy->get_Rules(&rules)) && rules) {
            BSTR bName = SysAllocString(kFirewallRuleName);
            rules->Remove(bName);
            SysFreeString(bName);
            rules->Release();
        }
        policy->Release();
    }

    if (needUninit) CoUninitialize();
}

bool ProcessProxyEngine::StartLocked() {
    if (running_.load(std::memory_order_relaxed)) return true;

    if (!EtwNetworkProbe::IsAdministrator()) {
        SetState(ProcessProxyState::NeedAdmin, "Redirect.State.NeedAdmin");
        Logger::Warn("ProcessProxy", "Cannot start ProcessProxyEngine without Administrator privilege.");
        return false;
    }

    if (!ndisrd::NdisRdClient::IsDriverInstalled()) {
        SetState(ProcessProxyState::DriverMissing, "Redirect.State.DriverMissing", "NDISRD not installed");
        Logger::Warn("ProcessProxy", "Windows Packet Filter (ndisrd.sys) is not installed.");
        return false;
    }

    DWORD openErr = 0;
    if (!ndis_.Open(&openErr)) {
        SetState(ProcessProxyState::Error, "Redirect.State.Error", "Open \\\\.\\NDISRD failed (" + std::to_string(openErr) + ")");
        Logger::Error("ProcessProxy", "Failed to open \\\\.\\NDISRD, err=" + std::to_string(openErr));
        return false;
    }

    bool bypassLan = true;
    std::string gwHost;
    int gwPort = 0;
    bool autoDet = false;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bypassLan = config_.bypassLan;
        auto gw = ResolveEffectiveGatewayLocked(autoDet);
        gwHost = gw.first;
        gwPort = gw.second;
    }
    if (gwPort <= 0) {
        ndis_.Close();
        SetState(ProcessProxyState::GatewayUnavailable, "Redirect.State.GatewayMissing");
        return false;
    }

    // 1. 绑定本地 IPv4（必选）与 IPv6（可选）TCP 透明反射中继监听端口
    auto bindListener = [](int af, uint16_t& outPort) -> SOCKET {
        SOCKET s = socket(af, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) return INVALID_SOCKET;
        BOOL reuse = TRUE;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
        if (af == AF_INET6) {
            DWORD v6only = 1;
            setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only));
            sockaddr_in6 sin6{};
            sin6.sin6_family = AF_INET6;
            sin6.sin6_addr = in6addr_any;
            sin6.sin6_port = 0;
            if (bind(s, reinterpret_cast<sockaddr*>(&sin6), sizeof(sin6)) != 0 || listen(s, SOMAXCONN) != 0) {
                closesocket(s);
                return INVALID_SOCKET;
            }
            int slen = sizeof(sin6);
            if (getsockname(s, reinterpret_cast<sockaddr*>(&sin6), &slen) != 0) {
                closesocket(s);
                return INVALID_SOCKET;
            }
            outPort = ntohs(sin6.sin6_port);
        } else {
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = INADDR_ANY;
            sin.sin_port = 0;
            if (bind(s, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) != 0 || listen(s, SOMAXCONN) != 0) {
                closesocket(s);
                return INVALID_SOCKET;
            }
            int slen = sizeof(sin);
            if (getsockname(s, reinterpret_cast<sockaddr*>(&sin), &slen) != 0) {
                closesocket(s);
                return INVALID_SOCKET;
            }
            outPort = ntohs(sin.sin_port);
        }
        return s;
    };

    tcpRelayPortV4_ = 0;
    tcpRelayPortV6_ = 0;
    listenTcpV4_ = bindListener(AF_INET, tcpRelayPortV4_);
    if (listenTcpV4_ == INVALID_SOCKET || tcpRelayPortV4_ == 0) {
        ndis_.Close();
        SetState(ProcessProxyState::Error, "Redirect.State.Error", "Failed to bind local IPv4 TCP relay socket");
        return false;
    }
    listenTcpV6_ = bindListener(AF_INET6, tcpRelayPortV6_);

    InstallScopedFirewallRule(tcpRelayPortV4_, tcpRelayPortV6_);

    // 2. 枚举绑定物理网卡（排除虚拟 TUN 与回环接口）
    ndisrd::TcpAdapterList adpList{};
    if (!ndis_.GetTcpipBoundAdaptersInfo(adpList) || adpList.adapterCount == 0) {
        StopLocked();
        SetState(ProcessProxyState::Error, "Redirect.State.Error", "No NDISRD-bound network adapters found");
        return false;
    }

    for (auto& b : redirectedTcpPorts_) b.store(0, std::memory_order_relaxed);
    for (auto& b : redirectedUdpPorts_) b.store(0, std::memory_order_relaxed);

    auto osAdapters = QueryOsAdaptersByGuid();
    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    adapterChangeEvent_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);

    // 启动前先扫描代理内核（Clash/Mihomo）已建立的上游连接与 UDP 端口，确保从第 0 个包起就在 Ring 0 放行
    {
        std::lock_guard<std::mutex> bl(proxyBypassMutex_);
        proxyBypassEndpoints_.clear();
        proxyBypassTcpSrcPorts_.clear();
        proxyBypassUdpSrcPorts_.clear();
        DiscoverProxyCoreBypassLocked();
    }

    // 先装入内核级静态过滤表并启用内核 O(1) 过滤缓存与分片缓存
    PushStaticFilterTableNow();
    (void)bypassLan;

    // 仅绑定存在默认网关的活跃物理联网网卡（排除无外网路由的虚拟/主机仅用网卡）；若均无网关则回退至有单播地址网卡
    bool anyHasGateway = false;
    for (const auto& [_, info] : osAdapters) {
        if (info.isUp && !info.isVirtualTunOrLoopback && info.hasGateway) {
            anyHasGateway = true;
            break;
        }
    }

    std::string boundNamesSummary;
    DWORD count = std::min<DWORD>(adpList.adapterCount, ndisrd::kAdapterListSize);
    for (DWORD i = 0; i < count; ++i) {
        HANDLE hAdp = adpList.adapterHandle[i];
        if (!hAdp) continue;
        std::string devName(reinterpret_cast<const char*>(adpList.adapterNameList[i]));
        std::string guid = ExtractGuidUpper(devName);
        std::string devLow = ToLowerAscii(devName);
        if (devLow.find("ndiswanbh") != std::string::npos) continue;

        if (guid.empty()) continue;
        auto it = osAdapters.find(guid);
        if (it == osAdapters.end()) continue;
        if (!it->second.isUp || it->second.isVirtualTunOrLoopback) continue;
        if (anyHasGateway) {
            if (!it->second.hasGateway) continue;
        } else {
            if (!it->second.hasUnicast) continue;
        }
        std::string dispName = it->second.friendlyName.empty() ? devName : it->second.friendlyName;

        // 检查 MAC 非全零
        bool macNonZero = false;
        for (int b = 0; b < 6; ++b) if (adpList.currentAddress[i][b] != 0) { macNonZero = true; break; }
        if (!macNonZero) continue;

        auto bound = std::make_unique<BoundAdapter>();
        bound->handle = hAdp;
        bound->packetEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        std::memcpy(bound->localMac.data(), adpList.currentAddress[i], 6);
        bound->name = dispName;

        if (!bound->packetEvent) continue;
        if (!ndis_.SetPacketEvent(hAdp, bound->packetEvent)) {
            CloseHandle(bound->packetEvent);
            continue;
        }
        // 核心设计：仅开启出站隧道（MSTCP_FLAG_SENT_TUNNEL），100% 公网下行入站帧在驱动内核直通
        if (!ndis_.SetAdapterMode(hAdp, ndisrd::kFlagSentTunnel)) {
            ndis_.SetPacketEvent(hAdp, nullptr);
            CloseHandle(bound->packetEvent);
            continue;
        }

        if (!boundNamesSummary.empty()) boundNamesSummary += ", ";
        boundNamesSummary += dispName;
        boundAdapters_.push_back(std::move(bound));
    }

    if (boundAdapters_.empty()) {
        StopLocked();
        SetState(ProcessProxyState::Error, "Redirect.State.Error", "No active physical adapters bound");
        Logger::Warn("ProcessProxy", "No active physical network adapters could be bound via NDISRD.");
        return false;
    }

    if (adapterChangeEvent_) {
        ndis_.SetAdapterListChangeEvent(adapterChangeEvent_);
    }

    stopRequested_.store(false, std::memory_order_release);
    rebindRequested_.store(false, std::memory_order_release);
    running_.store(true, std::memory_order_release);

    for (auto& adp : boundAdapters_) {
        BoundAdapter* rawPtr = adp.get();
        adp->worker = std::thread([this, rawPtr]() { AdapterDivertLoop(rawPtr); });
    }
    acceptThreadV4_ = std::thread([this]() { AcceptLoop(false); });
    if (listenTcpV6_ != INVALID_SOCKET) {
        acceptThreadV6_ = std::thread([this]() { AcceptLoop(true); });
    }
    udpSetupThread_ = std::thread([this]() { UdpSetupLoop(); });
    udpIoThread_ = std::thread([this]() { UdpIoLoop(); });
    gcThread_ = std::thread([this]() { MaintenanceGcLoop(); });
    adapterWatchThread_ = std::thread([this]() { AdapterWatchLoop(); });

    {
        std::lock_guard<std::mutex> sl(statusMutex_);
        activeSocksHost_ = gwHost;
        activeSocksPort_ = gwPort;
        gatewayAutoDetected_ = autoDet;
    }
    SetState(ProcessProxyState::Running, "Redirect.State.Running");
    Logger::Info("ProcessProxy", "ProcessProxyEngine (NDISRD SENT_TUNNEL + FilterCache) started. Adapters=" +
        std::to_string(boundAdapters_.size()) + " [" + boundNamesSummary + "], relayV4=" + std::to_string(tcpRelayPortV4_) +
        ", relayV6=" + std::to_string(tcpRelayPortV6_) + ", gateway=" + gwHost + ":" + std::to_string(gwPort));
    return true;
}

void ProcessProxyEngine::StopLocked() {
    stopRequested_.store(true, std::memory_order_release);
    if (stopEvent_) SetEvent(stopEvent_);
    udpSetupCv_.notify_all();
    gcSleepCv_.notify_all();

    // 第一时间解除所有网卡的驱动隧道拦截与静态表，1ms 内恢复宿主原生网络直通
    if (ndis_.IsOpen()) {
        ndis_.ResetPacketFilterTable();
        ndis_.SetAdapterListChangeEvent(nullptr);
        for (const auto& adp : boundAdapters_) {
            if (adp && adp->handle) {
                ndis_.SetAdapterMode(adp->handle, 0);
                ndis_.SetPacketEvent(adp->handle, nullptr);
                ndis_.FlushAdapterPacketQueue(adp->handle);
            }
            if (adp && adp->packetEvent) {
                SetEvent(adp->packetEvent);
            }
        }
    }

    if (listenTcpV4_ != INVALID_SOCKET) {
        closesocket(listenTcpV4_);
        listenTcpV4_ = INVALID_SOCKET;
    }
    if (listenTcpV6_ != INVALID_SOCKET) {
        closesocket(listenTcpV6_);
        listenTcpV6_ = INVALID_SOCKET;
    }

    {
        std::lock_guard<std::mutex> lock(relaySocketsMutex_);
        for (SOCKET s : activeRelaySockets_) {
            shutdown(s, SD_BOTH);
            closesocket(s);
        }
        activeRelaySockets_.clear();
    }

    {
        std::vector<std::shared_ptr<UdpSession>> sessions;
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            for (auto& [_, sp] : udpSessions_) sessions.push_back(sp);
            udpSessions_.clear();
            udpSetupQueue_.clear();
        }
        for (auto& sp : sessions) CloseUdpSessionSockets(sp);
    }

    for (auto& adp : boundAdapters_) {
        if (adp && adp->worker.joinable()) adp->worker.join();
        if (adp && adp->packetEvent) {
            CloseHandle(adp->packetEvent);
            adp->packetEvent = nullptr;
        }
    }
    boundAdapters_.clear();

    if (adapterWatchThread_.joinable() && adapterWatchThread_.get_id() != std::this_thread::get_id()) {
        adapterWatchThread_.join();
    } else if (adapterWatchThread_.joinable()) {
        adapterWatchThread_.detach();
    }

    if (acceptThreadV4_.joinable()) acceptThreadV4_.join();
    if (acceptThreadV6_.joinable()) acceptThreadV6_.join();
    if (udpSetupThread_.joinable()) udpSetupThread_.join();
    if (udpIoThread_.joinable()) udpIoThread_.join();
    if (gcThread_.joinable()) gcThread_.join();

    for (int i = 0; i < 30 && liveRelayWorkers_.load(std::memory_order_acquire) > 0; ++i) {
        Sleep(50);
    }

    ndis_.Close();

    if (stopEvent_) {
        CloseHandle(stopEvent_);
        stopEvent_ = nullptr;
    }
    if (adapterChangeEvent_) {
        CloseHandle(adapterChangeEvent_);
        adapterChangeEvent_ = nullptr;
    }

    RemoveScopedFirewallRule();

    {
        std::unique_lock<std::shared_mutex> l1(tcpNatMutex_);
        tcpNatMap_.clear();
    }
    for (auto& b : redirectedTcpPorts_) b.store(0, std::memory_order_relaxed);
    for (auto& b : redirectedUdpPorts_) b.store(0, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> l2(portCacheMutex_);
        tcp4PortPidCache_.clear();
        tcp6PortPidCache_.clear();
        udp4PortPidCache_.clear();
        udp6PortPidCache_.clear();
    }
    {
        std::lock_guard<std::mutex> lb(proxyBypassMutex_);
        proxyBypassEndpoints_.clear();
        proxyBypassTcpSrcPorts_.clear();
        proxyBypassUdpSrcPorts_.clear();
    }
    {
        std::unique_lock<std::shared_mutex> l3(attributionMutex_);
        relayAttributionMap_.clear();
    }
    {
        std::lock_guard<std::mutex> l4(pidCacheMutex_);
        pidCache_.clear();
    }

    tcpRelayPortV4_ = 0;
    tcpRelayPortV6_ = 0;
    activeTcpFlows_.store(0, std::memory_order_relaxed);
    activeUdpSessions_.store(0, std::memory_order_relaxed);
    running_.store(false, std::memory_order_release);
}

void ProcessProxyEngine::AdapterWatchLoop() {
    while (!stopRequested_.load(std::memory_order_relaxed)) {
        HANDLE waits[2] = { stopEvent_, adapterChangeEvent_ };
        if (!stopEvent_ || !adapterChangeEvent_) break;
        DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (wr == WAIT_OBJECT_0 || stopRequested_.load(std::memory_order_relaxed)) break;
        if (wr == WAIT_OBJECT_0 + 1) {
            // 网卡拓扑变动后防抖 1.2s，通知主协调器/GC 线程重绑活跃物理网卡
            if (WaitForSingleObject(stopEvent_, 1200) == WAIT_OBJECT_0) break;
            rebindRequested_.store(true, std::memory_order_release);
            gcSleepCv_.notify_all();
        }
    }
}

void ProcessProxyEngine::RegisterAttribution(uint16_t localPort, const std::string& proc, const std::string& path) {
    if (localPort == 0 || proc.empty()) return;
    std::unique_lock<std::shared_mutex> lock(attributionMutex_);
    relayAttributionMap_[localPort] = { proc, path };
}

void ProcessProxyEngine::UnregisterAttribution(uint16_t localPort) {
    if (localPort == 0) return;
    std::unique_lock<std::shared_mutex> lock(attributionMutex_);
    relayAttributionMap_.erase(localPort);
}

void ProcessProxyEngine::TrackRelaySocket(SOCKET s) {
    if (s == INVALID_SOCKET) return;
    std::lock_guard<std::mutex> lock(relaySocketsMutex_);
    activeRelaySockets_.insert(s);
}

void ProcessProxyEngine::UntrackRelaySocket(SOCKET s) {
    if (s == INVALID_SOCKET) return;
    std::lock_guard<std::mutex> lock(relaySocketsMutex_);
    activeRelaySockets_.erase(s);
}

void ProcessProxyEngine::RefreshIpHelperCacheLocked(bool isUdp, bool isIpv6) {
    ULONG af = isIpv6 ? static_cast<ULONG>(AF_INET6) : static_cast<ULONG>(AF_INET);
    auto& cache = isUdp ? (isIpv6 ? udp6PortPidCache_ : udp4PortPidCache_)
                        : (isIpv6 ? tcp6PortPidCache_ : tcp4PortPidCache_);
    auto& lastRef = isUdp ? (isIpv6 ? lastUdp6Refresh_ : lastUdp4Refresh_)
                          : (isIpv6 ? lastTcp6Refresh_ : lastTcp4Refresh_);
    cache.clear();

    DWORD sz = static_cast<DWORD>(ipHelperScratchBuf_.size());
    if (sz < 16384) {
        ipHelperScratchBuf_.resize(32768);
        sz = static_cast<DWORD>(ipHelperScratchBuf_.size());
    }

    if (!isUdp) {
        DWORD rc = GetExtendedTcpTable(ipHelperScratchBuf_.data(), &sz, FALSE, af, TCP_TABLE_OWNER_PID_ALL, 0);
        if (rc == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
            ipHelperScratchBuf_.resize(sz + 4096);
            sz = static_cast<DWORD>(ipHelperScratchBuf_.size());
            rc = GetExtendedTcpTable(ipHelperScratchBuf_.data(), &sz, FALSE, af, TCP_TABLE_OWNER_PID_ALL, 0);
        }
        if (rc == NO_ERROR) {
            if (!isIpv6) {
                auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(ipHelperScratchBuf_.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (port > 0 && tbl->table[i].dwOwningPid > 4) cache[port] = tbl->table[i].dwOwningPid;
                }
            } else {
                auto* tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(ipHelperScratchBuf_.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (port > 0 && tbl->table[i].dwOwningPid > 4) cache[port] = tbl->table[i].dwOwningPid;
                }
            }
        }
    } else {
        DWORD rc = GetExtendedUdpTable(ipHelperScratchBuf_.data(), &sz, FALSE, af, UDP_TABLE_OWNER_PID, 0);
        if (rc == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
            ipHelperScratchBuf_.resize(sz + 4096);
            sz = static_cast<DWORD>(ipHelperScratchBuf_.size());
            rc = GetExtendedUdpTable(ipHelperScratchBuf_.data(), &sz, FALSE, af, UDP_TABLE_OWNER_PID, 0);
        }
        if (rc == NO_ERROR) {
            if (!isIpv6) {
                auto* tbl = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(ipHelperScratchBuf_.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (port > 0 && tbl->table[i].dwOwningPid > 4) cache[port] = tbl->table[i].dwOwningPid;
                }
            } else {
                auto* tbl = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID*>(ipHelperScratchBuf_.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (port > 0 && tbl->table[i].dwOwningPid > 4) cache[port] = tbl->table[i].dwOwningPid;
                }
            }
        }
    }
    lastRef = std::chrono::steady_clock::now();
}

uint32_t ProcessProxyEngine::LookupSocketPid(bool isUdp, bool isIpv6, uint16_t localPortHostOrder) {
    if (localPortHostOrder == 0) return 0;
    std::lock_guard<std::mutex> lock(portCacheMutex_);
    auto& cache = isUdp ? (isIpv6 ? udp6PortPidCache_ : udp4PortPidCache_)
                        : (isIpv6 ? tcp6PortPidCache_ : tcp4PortPidCache_);
    auto& lastRef = isUdp ? (isIpv6 ? lastUdp6Refresh_ : lastUdp4Refresh_)
                          : (isIpv6 ? lastTcp6Refresh_ : lastTcp4Refresh_);
    auto now = std::chrono::steady_clock::now();

    auto ttl = isUdp ? std::chrono::seconds(3) : std::chrono::milliseconds(120);
    auto it = cache.find(localPortHostOrder);
    if (it != cache.end() && (now - lastRef) < ttl) {
        return it->second;
    }

    RefreshIpHelperCacheLocked(isUdp, isIpv6);
    auto it2 = cache.find(localPortHostOrder);
    return it2 != cache.end() ? it2->second : 0;
}

bool ProcessProxyEngine::MatchRulesForProcess(
    const std::string& procNameLower,
    const std::string& fullPathLower,
    bool isAncestorCheck,
    bool& outTcp,
    bool& outUdp,
    bool& outDns,
    uint16_t& outTargetSocksPort) const {
    outTcp = false;
    outUdp = false;
    outDns = false;
    outTargetSocksPort = 0;
    bool hit = false;

    std::lock_guard<std::mutex> lock(configMutex_);
    if (compiledRules_.empty()) return false;

    std::string procStem = procNameLower;
    if (procStem.size() > 4 && procStem.compare(procStem.size() - 4, 4, ".exe") == 0) {
        procStem.resize(procStem.size() - 4);
    }

    for (const auto& r : compiledRules_) {
        if (isAncestorCheck && !r.includeChildren) continue;
        bool matched = false;
        if (r.mode == ProcessProxyMatchMode::ProcessName) {
            if (r.targetLower.find('*') != std::string::npos || r.targetLower.find('?') != std::string::npos) {
                matched = WildcardMatchI(r.targetLower, procNameLower);
            } else {
                matched = (procNameLower == r.targetLower || procStem == r.targetLower);
            }
        } else if (r.mode == ProcessProxyMatchMode::FullPath) {
            matched = (!fullPathLower.empty() && fullPathLower == r.targetLower);
        } else {
            if (!fullPathLower.empty() && fullPathLower.size() > r.dirPrefixLower.size() &&
                fullPathLower.compare(0, r.dirPrefixLower.size(), r.dirPrefixLower) == 0 &&
                fullPathLower[r.dirPrefixLower.size()] == '\\') {
                matched = true;
            }
        }
        if (matched) {
            hit = true;
            outTcp = outTcp || r.proxyTcp;
            outUdp = outUdp || r.proxyUdp;
            outDns = outDns || r.proxyDns;
            if (outTargetSocksPort == 0 && r.targetSocksPort > 0) {
                outTargetSocksPort = r.targetSocksPort;
            }
        }
    }
    return hit;
}

ProcessProxyEngine::PidQuickResult ProcessProxyEngine::EvaluatePidQuick(
    uint32_t pid,
    std::string* outProcName,
    std::string* outProcPath) {
    PidQuickResult qr{};
    if (pid <= 4 || pid == selfPid_) return qr;

    uint32_t proxyPid = deduplicator_.ActiveProxyPid();
    if (proxyPid > 4 && pid == proxyPid) {
        qr.isProxyCore = true;
        return qr;
    }

    auto now = std::chrono::steady_clock::now();
    uint64_t curGen = ruleGeneration_.load(std::memory_order_acquire);

    {
        std::lock_guard<std::mutex> lock(pidCacheMutex_);
        auto it = pidCache_.find(pid);
        if (it != pidCache_.end() && it->second.ruleGen == curGen && it->second.expireAt > now) {
            const auto& c = it->second;
            qr.matched = c.matched;
            qr.isProxyCore = c.isProxyCore;
            qr.proxyTcp = c.proxyTcp;
            qr.proxyUdp = c.proxyUdp;
            qr.proxyDns = c.proxyDns;
            qr.targetSocksPort = c.targetSocksPort;
            if (c.matched) {
                if (outProcName) *outProcName = c.processName;
                if (outProcPath) *outProcPath = c.processPath;
            }
            return qr;
        }
    }

    PidDecision dec{};
    std::string procName, fullPath;
    uint32_t parentPid = 0;
    uint64_t createTime = 0;
    if (!QueryProcessPathAndParent(pid, procName, fullPath, parentPid, createTime)) {
        dec.ruleGen = curGen;
        dec.expireAt = now + std::chrono::seconds(2);
        std::lock_guard<std::mutex> cLock(pidCacheMutex_);
        pidCache_[pid] = std::move(dec);
        return qr;
    }

    std::string normKey = ProcessPathService::NormalizeProcessKey(procName);
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        if (excludedCoreNames_.count(normKey) > 0) {
            dec.isProxyCore = true;
            dec.ruleGen = curGen;
            dec.expireAt = now + std::chrono::seconds(15);
            {
                std::lock_guard<std::mutex> cLock(pidCacheMutex_);
                pidCache_[pid] = std::move(dec);
            }
            qr.isProxyCore = true;
            return qr;
        }
    }

    dec.processName = procName;
    dec.processPath = fullPath;
    std::string procLow = ToLowerAscii(procName);
    std::string pathLow = NormalizePathLower(fullPath);

    bool mTcp = false, mUdp = false, mDns = false;
    uint16_t mTargetPort = 0;
    bool hit = MatchRulesForProcess(procLow, pathLow, false, mTcp, mUdp, mDns, mTargetPort);

    if (!hit && parentPid > 4) {
        uint32_t curPid = parentPid;
        uint64_t childTime = createTime;
        std::unordered_set<uint32_t> visited;
        visited.insert(pid);
        for (int depth = 0; depth < 6 && curPid > 4; ++depth) {
            if (!visited.insert(curPid).second) break;
            std::string pName, pPath;
            uint32_t nextParent = 0;
            uint64_t pTime = 0;
            if (!QueryProcessPathAndParent(curPid, pName, pPath, nextParent, pTime)) break;
            if (childTime > 0 && pTime > 0 && pTime > childTime) break;

            std::string pLow = ToLowerAscii(pName);
            std::string pPathLow = NormalizePathLower(pPath);
            if (MatchRulesForProcess(pLow, pPathLow, true, mTcp, mUdp, mDns, mTargetPort)) {
                hit = true;
                break;
            }
            childTime = pTime;
            curPid = nextParent;
        }
    }

    dec.matched = hit;
    dec.proxyTcp = mTcp;
    dec.proxyUdp = mUdp;
    dec.proxyDns = mDns;
    dec.targetSocksPort = mTargetPort;
    dec.ruleGen = curGen;
    dec.expireAt = now + std::chrono::seconds(8);

    qr.matched = hit;
    qr.proxyTcp = mTcp;
    qr.proxyUdp = mUdp;
    qr.proxyDns = mDns;
    qr.targetSocksPort = mTargetPort;
    if (hit) {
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

void ProcessProxyEngine::AdapterDivertLoop(BoundAdapter* adapter) {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);

    static constexpr size_t kBatchSize = 256;
    std::vector<ndisrd::IntermediateBuffer> pool(kBatchSize);
    ndisrd::EthMultiRequest<kBatchSize> readReq{};
    ndisrd::EthMultiRequest<kBatchSize> toAdapterReq{};
    ndisrd::EthMultiRequest<kBatchSize> toMstcpReq{};

    readReq.hAdapterHandle = adapter->handle;
    toAdapterReq.hAdapterHandle = adapter->handle;
    toMstcpReq.hAdapterHandle = adapter->handle;

    HANDLE waits[2] = { stopEvent_, adapter->packetEvent };

    while (!stopRequested_.load(std::memory_order_relaxed)) {
        DWORD wr = WaitForMultipleObjects(2, waits, FALSE, 250);
        if (wr == WAIT_OBJECT_0 || stopRequested_.load(std::memory_order_relaxed)) break;

        while (!stopRequested_.load(std::memory_order_relaxed)) {
            readReq.packetsNumber = static_cast<unsigned>(kBatchSize);
            readReq.packetsSuccess = 0;
            for (size_t i = 0; i < kBatchSize; ++i) {
                readReq.ethPacket[i].buffer = &pool[i];
            }

            if (!ndis_.ReadPackets(readReq) || readReq.packetsSuccess == 0) {
                break;
            }

            toAdapterReq.packetsNumber = 0;
            toMstcpReq.packetsNumber = 0;

            for (unsigned i = 0; i < readReq.packetsSuccess; ++i) {
                auto* buf = readReq.ethPacket[i].buffer;
                if (!buf) continue;

                // 仅处理出站帧（理论上因仅开启 SENT_TUNNEL 不会收到入站帧，但仍做安全兜底）
                if (buf->deviceFlags != ndisrd::kPacketFlagOnSend) {
                    toMstcpReq.ethPacket[toMstcpReq.packetsNumber++].buffer = buf;
                    continue;
                }

                FrameAction act = ProcessOutboundFrame(adapter, *buf);
                if (act == FrameAction::ToAdapter) {
                    toAdapterReq.ethPacket[toAdapterReq.packetsNumber++].buffer = buf;
                } else if (act == FrameAction::ToMstcp) {
                    toMstcpReq.ethPacket[toMstcpReq.packetsNumber++].buffer = buf;
                }
            }

            if (toAdapterReq.packetsNumber > 0) {
                ndis_.SendPacketsToAdapter(toAdapterReq);
            }
            if (toMstcpReq.packetsNumber > 0) {
                ndis_.SendPacketsToMstcp(toMstcpReq);
            }
        }
    }
}

ProcessProxyEngine::FrameAction ProcessProxyEngine::ProcessOutboundFrame(BoundAdapter* adapter, ndisrd::IntermediateBuffer& ibuf) {
    if (ibuf.length < sizeof(ndisrd::EthHdr) || ibuf.length > ndisrd::kMaxEtherFrame) {
        return FrameAction::ToAdapter;
    }

    uint8_t* raw = ibuf.buffer;
    auto* eth = reinterpret_cast<ndisrd::EthHdr*>(raw);
    uint16_t ethType = ntohs(eth->etherType);
    size_t l3Off = sizeof(ndisrd::EthHdr);

    // 兼容 802.1Q VLAN 标签帧
    if (ethType == 0x8100 && ibuf.length >= l3Off + 4) {
        uint16_t innerType = 0;
        std::memcpy(&innerType, raw + l3Off + 2, 2);
        ethType = ntohs(innerType);
        l3Off += 4;
    }

    if (ethType == 0x0800) {
        if (ibuf.length < l3Off + sizeof(ndisrd::Ipv4Hdr)) return FrameAction::ToAdapter;
        auto* ip4 = reinterpret_cast<ndisrd::Ipv4Hdr*>(raw + l3Off);
        if (ip4->version != 4) return FrameAction::ToAdapter;
        size_t ihl = static_cast<size_t>(ip4->ihl) * 4;
        uint16_t totalLen = ntohs(ip4->totalLength);
        if (ihl < 20 || totalLen < ihl || l3Off + totalLen > ibuf.length) return FrameAction::ToAdapter;
        // 分片报文直接放行，避免误处理非首片
        uint16_t fragField = ntohs(ip4->fragOff);
        if ((fragField & 0x3FFFu) != 0) return FrameAction::ToAdapter;

        uint8_t* l4 = raw + l3Off + ihl;
        size_t l4Len = static_cast<size_t>(totalLen) - ihl;
        if (ip4->protocol == IPPROTO_TCP && l4Len >= sizeof(ndisrd::TcpHdr)) {
            return ProcessOutboundTcpFrame(ibuf, eth, false, ip4, nullptr, reinterpret_cast<ndisrd::TcpHdr*>(l4), l4Len);
        }
        if (ip4->protocol == IPPROTO_UDP && l4Len >= sizeof(ndisrd::UdpHdr)) {
            auto* udp = reinterpret_cast<ndisrd::UdpHdr*>(l4);
            uint16_t udpLen = ntohs(udp->length);
            if (udpLen < sizeof(ndisrd::UdpHdr) || udpLen > l4Len) return FrameAction::ToAdapter;
            return ProcessOutboundUdpFrame(adapter, eth, false, ip4, nullptr, udp,
                l4 + sizeof(ndisrd::UdpHdr), udpLen - sizeof(ndisrd::UdpHdr));
        }
        return FrameAction::ToAdapter;
    }

    if (ethType == 0x86DD) {
        if (ibuf.length < l3Off + sizeof(ndisrd::Ipv6Hdr)) return FrameAction::ToAdapter;
        auto* ip6 = reinterpret_cast<ndisrd::Ipv6Hdr*>(raw + l3Off);
        if (ip6->version != 6) return FrameAction::ToAdapter;
        uint16_t payloadLen = ntohs(ip6->payloadLength);
        if (l3Off + sizeof(ndisrd::Ipv6Hdr) + payloadLen > ibuf.length) return FrameAction::ToAdapter;

        uint8_t* l4 = raw + l3Off + sizeof(ndisrd::Ipv6Hdr);
        size_t l4Len = payloadLen;
        if (ip6->nextHdr == IPPROTO_TCP && l4Len >= sizeof(ndisrd::TcpHdr)) {
            return ProcessOutboundTcpFrame(ibuf, eth, true, nullptr, ip6, reinterpret_cast<ndisrd::TcpHdr*>(l4), l4Len);
        }
        if (ip6->nextHdr == IPPROTO_UDP && l4Len >= sizeof(ndisrd::UdpHdr)) {
            auto* udp = reinterpret_cast<ndisrd::UdpHdr*>(l4);
            uint16_t udpLen = ntohs(udp->length);
            if (udpLen < sizeof(ndisrd::UdpHdr) || udpLen > l4Len) return FrameAction::ToAdapter;
            return ProcessOutboundUdpFrame(adapter, eth, true, nullptr, ip6, udp,
                l4 + sizeof(ndisrd::UdpHdr), udpLen - sizeof(ndisrd::UdpHdr));
        }
        return FrameAction::ToAdapter;
    }

    return FrameAction::ToAdapter;
}

ProcessProxyEngine::FrameAction ProcessProxyEngine::ProcessOutboundTcpFrame(
    ndisrd::IntermediateBuffer& ibuf,
    ndisrd::EthHdr* eth,
    bool isIpv6,
    ndisrd::Ipv4Hdr* ip4,
    ndisrd::Ipv6Hdr* ip6,
    ndisrd::TcpHdr* tcp,
    size_t l4Len) {
    uint16_t relayPort = isIpv6 ? tcpRelayPortV6_ : tcpRelayPortV4_;
    uint16_t srcPort = ntohs(tcp->srcPort);
    uint16_t dstPort = ntohs(tcp->dstPort);

    // 1. 反向路径：本机 TCP 中继发出的回包（SrcPort == relayPort），双向 MSS 钳位并互换 MAC/IP 注入 MSTCP
    if (relayPort > 0 && srcPort == relayPort) {
        uint32_t natKey = MakePortKey(isIpv6, dstPort);
        TcpNatEntry entry{};
        bool found = false;
        {
            std::shared_lock<std::shared_mutex> lock(tcpNatMutex_);
            auto it = tcpNatMap_.find(natKey);
            if (it != tcpNatMap_.end()) {
                entry = it->second;
                found = true;
            }
        }
        if (!found) {
            return FrameAction::Consumed;
        }

        if (tcp->syn) ClampTcpSynMss(tcp, l4Len, 1360);
        SwapMac(eth);
        if (isIpv6) {
            std::memcpy(ip6->srcAddr, entry.origDstIp.data(), 16);
            std::memcpy(ip6->dstAddr, entry.origSrcIp.data(), 16);
            tcp->srcPort = htons(entry.origDstPort);
            ndisrd::RecalcTcpUdpChecksumV6(ip6, reinterpret_cast<uint8_t*>(tcp), l4Len, IPPROTO_TCP, false);
        } else {
            ip4->srcAddr = ArrayToIp4(entry.origDstIp);
            ip4->dstAddr = ArrayToIp4(entry.origSrcIp);
            tcp->srcPort = htons(entry.origDstPort);
            ndisrd::RecalcIpv4Checksum(ip4);
            ndisrd::RecalcTcpUdpChecksumV4(ip4, reinterpret_cast<uint8_t*>(tcp), l4Len, false);
        }
        ibuf.flags = 0;
        ibuf.deviceFlags = ndisrd::kPacketFlagOnReceive;
        return FrameAction::ToMstcp;
    }

    const uint8_t portBit = isIpv6 ? 2u : 1u;

    // 2. 超快无锁路径：未选中存量 TCP 报文（非新建 SYN）仅执行 1 次 L1 缓存原子字节读即刻直通（~2ns，零锁）
    if (!tcp->syn || tcp->ack) {
        if ((redirectedTcpPorts_[srcPort].load(std::memory_order_relaxed) & portBit) == 0) {
            return FrameAction::ToAdapter;
        }
    }

    uint32_t natKey = MakePortKey(isIpv6, srcPort);
    std::array<uint8_t, 16> curSrcIp{}, curDstIp{};
    if (isIpv6) {
        std::memcpy(curSrcIp.data(), ip6->srcAddr, 16);
        std::memcpy(curDstIp.data(), ip6->dstAddr, 16);
    } else {
        CopyIp4ToArray(ip4->srcAddr, curSrcIp);
        CopyIp4ToArray(ip4->dstAddr, curDstIp);
    }

    bool alreadyRedirected = false;
    if (!tcp->syn || tcp->ack) {
        std::shared_lock<std::shared_mutex> lock(tcpNatMutex_);
        auto it = tcpNatMap_.find(natKey);
        if (it != tcpNatMap_.end() &&
            it->second.origDstPort == dstPort &&
            IsSameIp(it->second.origDstIp, curDstIp, isIpv6)) {
            alreadyRedirected = true;
        }
    }

    if (alreadyRedirected && relayPort > 0) {
        SwapMac(eth);
        if (isIpv6) {
            std::memcpy(ip6->srcAddr, curDstIp.data(), 16);
            std::memcpy(ip6->dstAddr, curSrcIp.data(), 16);
            tcp->dstPort = htons(relayPort);
            ndisrd::RecalcTcpUdpChecksumV6(ip6, reinterpret_cast<uint8_t*>(tcp), l4Len, IPPROTO_TCP, false);
        } else {
            ip4->srcAddr = ArrayToIp4(curDstIp);
            ip4->dstAddr = ArrayToIp4(curSrcIp);
            tcp->dstPort = htons(relayPort);
            ndisrd::RecalcIpv4Checksum(ip4);
            ndisrd::RecalcTcpUdpChecksumV4(ip4, reinterpret_cast<uint8_t*>(tcp), l4Len, false);
        }
        ibuf.flags = 0;
        ibuf.deviceFlags = ndisrd::kPacketFlagOnReceive;
        return FrameAction::ToMstcp;
    }

    // 3. 仅在新建 TCP SYN 首包判定进程白名单归属；若命中代理内核上游连接，动态写入 Ring 0 放行表
    if (tcp->syn && !tcp->ack && relayPort > 0 && dstPort != relayPort && !IsLoopbackIpBytes(curDstIp, isIpv6)) {
        uint32_t pid = LookupSocketPid(false, isIpv6, srcPort);
        std::string procName, procPath;
        PidQuickResult dec = EvaluatePidQuick(pid, &procName, &procPath);
        if (dec.isProxyCore) {
            RecordProxyCoreBypassEndpoint(isIpv6, IPPROTO_TCP, curDstIp, dstPort, srcPort);
            return FrameAction::ToAdapter;
        }
        bool allow = dec.matched && ((dstPort == 53) ? dec.proxyDns : dec.proxyTcp);
        if (allow) {
            TcpNatEntry entry;
            entry.isIpv6 = isIpv6;
            entry.origSrcIp = curSrcIp;
            entry.origDstIp = curDstIp;
            entry.clientPort = srcPort;
            entry.origDstPort = dstPort;
            entry.socksPortOverride = dec.targetSocksPort;
            entry.pid = pid;
            entry.processName = std::move(procName);
            entry.processPath = std::move(procPath);
            entry.lastActivity = std::chrono::steady_clock::now();
            {
                std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
                tcpNatMap_[natKey] = std::move(entry);
                redirectedTcpPorts_[srcPort].fetch_or(portBit, std::memory_order_release);
            }

            ClampTcpSynMss(tcp, l4Len, 1360);
            SwapMac(eth);
            if (isIpv6) {
                std::memcpy(ip6->srcAddr, curDstIp.data(), 16);
                std::memcpy(ip6->dstAddr, curSrcIp.data(), 16);
                tcp->dstPort = htons(relayPort);
                ndisrd::RecalcTcpUdpChecksumV6(ip6, reinterpret_cast<uint8_t*>(tcp), l4Len, IPPROTO_TCP, false);
            } else {
                ip4->srcAddr = ArrayToIp4(curDstIp);
                ip4->dstAddr = ArrayToIp4(curSrcIp);
                tcp->dstPort = htons(relayPort);
                ndisrd::RecalcIpv4Checksum(ip4);
                ndisrd::RecalcTcpUdpChecksumV4(ip4, reinterpret_cast<uint8_t*>(tcp), l4Len, false);
            }
            ibuf.flags = 0;
            ibuf.deviceFlags = ndisrd::kPacketFlagOnReceive;
            return FrameAction::ToMstcp;
        }
    }

    return FrameAction::ToAdapter;
}

ProcessProxyEngine::FrameAction ProcessProxyEngine::ProcessOutboundUdpFrame(
    BoundAdapter* adapter,
    ndisrd::EthHdr* eth,
    bool isIpv6,
    ndisrd::Ipv4Hdr* ip4,
    ndisrd::Ipv6Hdr* ip6,
    ndisrd::UdpHdr* udp,
    const uint8_t* payload,
    size_t payloadLen) {
    uint16_t srcPort = ntohs(udp->srcPort);
    uint16_t dstPort = ntohs(udp->dstPort);
    const uint8_t portBit = isIpv6 ? 2u : 1u;
    const uint32_t sessKey = MakePortKey(isIpv6, srcPort);

    // 1. 零锁快速直通路径：未接管 UDP 端口先查网卡线程私有负缓存（Hysteria2 / QUIC / 游戏直连 8ns 直通）
    bool hasActiveSession = (redirectedUdpPorts_[srcPort].load(std::memory_order_relaxed) & portBit) != 0;
    if (!hasActiveSession) {
        auto now = std::chrono::steady_clock::now();
        uint64_t curGen = ruleGeneration_.load(std::memory_order_acquire);
        auto bitIt = adapter->udpBypassCache.find(sessKey);
        if (bitIt != adapter->udpBypassCache.end() && bitIt->second.ruleGen == curGen && bitIt->second.expireAt > now) {
            return FrameAction::ToAdapter;
        }
    }

    std::array<uint8_t, 16> curSrcIp{}, curDstIp{};
    if (isIpv6) {
        std::memcpy(curSrcIp.data(), ip6->srcAddr, 16);
        std::memcpy(curDstIp.data(), ip6->dstAddr, 16);
    } else {
        CopyIp4ToArray(ip4->srcAddr, curSrcIp);
        CopyIp4ToArray(ip4->dstAddr, curDstIp);
    }

    if (IsLoopbackIpBytes(curDstIp, isIpv6)) {
        return FrameAction::ToAdapter;
    }

    std::shared_ptr<UdpSession> sess;
    if (hasActiveSession) {
        std::lock_guard<std::mutex> lock(udpMutex_);
        auto it = udpSessions_.find(sessKey);
        if (it != udpSessions_.end()) {
            sess = it->second;
        }
    }

    uint64_t curGenNow = ruleGeneration_.load(std::memory_order_acquire);
    if (sess && sess->ruleGen != curGenNow) {
        PidQuickResult reDec = EvaluatePidQuick(sess->pid);
        bool stillAllow = reDec.matched && ((dstPort == 53) ? reDec.proxyDns : reDec.proxyUdp);
        if (!stillAllow || reDec.targetSocksPort != sess->socksPortOverride) {
            {
                std::lock_guard<std::mutex> lock(udpMutex_);
                auto it = udpSessions_.find(sessKey);
                if (it != udpSessions_.end() && it->second == sess) {
                    udpSessions_.erase(it);
                    redirectedUdpPorts_[srcPort].fetch_and(static_cast<uint8_t>(~portBit), std::memory_order_release);
                    activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
                }
            }
            CloseUdpSessionSockets(sess);
            sess.reset();
            if (!stillAllow) {
                return FrameAction::ToAdapter;
            }
        } else {
            sess->ruleGen = curGenNow;
        }
    }

    if (!sess) {
        uint32_t pid = LookupSocketPid(true, isIpv6, srcPort);
        std::string procName, procPath;
        PidQuickResult dec = EvaluatePidQuick(pid, &procName, &procPath);
        if (dec.isProxyCore) {
            RecordProxyCoreBypassEndpoint(isIpv6, IPPROTO_UDP, curDstIp, dstPort, srcPort);
        }
        bool allow = dec.matched && ((dstPort == 53) ? dec.proxyDns : dec.proxyUdp);
        if (!allow) {
            if (adapter->udpBypassCache.size() > 2048) adapter->udpBypassCache.clear();
            adapter->udpBypassCache[sessKey] = {
                curGenNow,
                std::chrono::steady_clock::now() + std::chrono::seconds(5)
            };
            return FrameAction::ToAdapter;
        }

        sess = std::make_shared<UdpSession>();
        sess->key = sessKey;
        sess->isIpv6 = isIpv6;
        sess->adapterHandle = adapter->handle;
        std::memcpy(sess->localMac.data(), eth->srcMac, 6);
        std::memcpy(sess->gatewayMac.data(), eth->dstMac, 6);
        sess->origSrcIp = curSrcIp;
        sess->clientPort = srcPort;
        sess->socksPortOverride = dec.targetSocksPort;
        sess->ruleGen = curGenNow;
        sess->pid = pid;
        sess->processName = std::move(procName);
        sess->processPath = std::move(procPath);
        sess->lastActivity = std::chrono::steady_clock::now();

        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            auto [it, inserted] = udpSessions_.emplace(sessKey, sess);
            if (!inserted) {
                sess = it->second;
            } else {
                redirectedUdpPorts_[srcPort].fetch_or(portBit, std::memory_order_release);
                udpSetupQueue_.push_back(sess);
                activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
                totalRedirectedUdp_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        udpSetupCv_.notify_one();
    }

    std::lock_guard<std::mutex> ioLock(sess->ioMutex);
    sess->lastActivity = std::chrono::steady_clock::now();
    sess->lastDstIp = curDstIp;
    sess->lastDstPort = dstPort;
    // 动态刷新网关 MAC 与网卡句柄，兼容路由器漫游/网卡切换
    sess->adapterHandle = adapter->handle;
    std::memcpy(sess->localMac.data(), eth->srcMac, 6);
    std::memcpy(sess->gatewayMac.data(), eth->dstMac, 6);

    if (sess->failed) {
        std::lock_guard<std::mutex> lock(udpMutex_);
        auto it = udpSessions_.find(sessKey);
        if (it != udpSessions_.end() && it->second == sess) {
            udpSessions_.erase(it);
            redirectedUdpPorts_[srcPort].fetch_and(static_cast<uint8_t>(~portBit), std::memory_order_release);
            activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
        }
        return FrameAction::Consumed;
    }

    if (sess->ready) {
        SendUdpViaSocks5(sess, curDstIp, dstPort, payload, payloadLen);
    } else if (sess->pendingQueue.size() < 64 && payload && payloadLen > 0) {
        PendingUdpPacket p;
        p.origDstIp = curDstIp;
        p.origDstPort = dstPort;
        p.payload.assign(payload, payload + payloadLen);
        sess->pendingQueue.push_back(std::move(p));
    }
    return FrameAction::Consumed;
}

void ProcessProxyEngine::AcceptLoop(bool isIpv6) {
    SOCKET listenSock = isIpv6 ? listenTcpV6_ : listenTcpV4_;
    while (!stopRequested_.load(std::memory_order_relaxed)) {
        sockaddr_storage peer{};
        int peerLen = sizeof(peer);
        SOCKET clientSock = accept(listenSock, reinterpret_cast<sockaddr*>(&peer), &peerLen);
        if (clientSock == INVALID_SOCKET) {
            if (stopRequested_.load(std::memory_order_relaxed)) break;
            Sleep(10);
            continue;
        }

        uint16_t clientPort = 0;
        if (peer.ss_family == AF_INET) {
            clientPort = ntohs(reinterpret_cast<const sockaddr_in*>(&peer)->sin_port);
        } else if (peer.ss_family == AF_INET6) {
            clientPort = ntohs(reinterpret_cast<const sockaddr_in6*>(&peer)->sin6_port);
        }

        uint32_t natKey = MakePortKey(isIpv6, clientPort);
        bool valid = false;
        {
            std::shared_lock<std::shared_mutex> lock(tcpNatMutex_);
            valid = (tcpNatMap_.find(natKey) != tcpNatMap_.end());
        }
        if (!valid) {
            closesocket(clientSock);
            continue;
        }

        liveRelayWorkers_.fetch_add(1, std::memory_order_acq_rel);
        std::thread([this, clientSock, isIpv6, clientPort]() {
            HandleTcpRelayConnection(clientSock, isIpv6, clientPort);
            liveRelayWorkers_.fetch_sub(1, std::memory_order_acq_rel);
        }).detach();
    }
}

void ProcessProxyEngine::HandleTcpRelayConnection(SOCKET clientSock, bool isIpv6, uint16_t clientPort) {
    TrackRelaySocket(clientSock);

    TcpNatEntry nat{};
    uint32_t natKey = MakePortKey(isIpv6, clientPort);
    {
        std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
        auto it = tcpNatMap_.find(natKey);
        if (it == tcpNatMap_.end()) {
            UntrackRelaySocket(clientSock);
            closesocket(clientSock);
            return;
        }
        it->second.accepted = true;
        it->second.lastActivity = std::chrono::steady_clock::now();
        nat = it->second;
    }

    BOOL nodelay = TRUE;
    setsockopt(clientSock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

    std::string socksHost, socksUser, socksPass;
    int socksPort = 0;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bool autoDet = false;
        auto gw = ResolveEffectiveGatewayLocked(autoDet);
        socksHost = gw.first;
        socksPort = (nat.socksPortOverride > 0) ? static_cast<int>(nat.socksPortOverride) : gw.second;
        socksUser = config_.socksUser;
        socksPass = config_.socksPass;
    }

    SOCKET proxySock = ConnectTcpWithTimeout(socksHost, socksPort, 5000, stopRequested_);
    if (proxySock == INVALID_SOCKET) {
        UntrackRelaySocket(clientSock);
        closesocket(clientSock);
        return;
    }
    TrackRelaySocket(proxySock);
    setsockopt(proxySock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

    uint16_t relayLocalPort = 0;
    {
        sockaddr_storage localSa{};
        int localLen = sizeof(localSa);
        if (getsockname(proxySock, reinterpret_cast<sockaddr*>(&localSa), &localLen) == 0) {
            if (localSa.ss_family == AF_INET) {
                relayLocalPort = ntohs(reinterpret_cast<const sockaddr_in*>(&localSa)->sin_port);
            } else if (localSa.ss_family == AF_INET6) {
                relayLocalPort = ntohs(reinterpret_cast<const sockaddr_in6*>(&localSa)->sin6_port);
            }
        }
    }
    RegisterAttribution(relayLocalPort, nat.processName, nat.processPath);

    std::string hsErr;
    bool ok = PerformSocks5Handshake(proxySock, socksUser, socksPass, stopRequested_, hsErr);
    if (ok) {
        std::vector<uint8_t> req;
        req.reserve(24);
        req.push_back(0x05);
        req.push_back(0x01); // CONNECT
        req.push_back(0x00);
        if (nat.isIpv6) {
            req.push_back(0x04);
            req.insert(req.end(), nat.origDstIp.begin(), nat.origDstIp.end());
        } else {
            req.push_back(0x01);
            req.insert(req.end(), nat.origDstIp.begin(), nat.origDstIp.begin() + 4);
        }
        req.push_back(static_cast<uint8_t>((nat.origDstPort >> 8) & 0xFF));
        req.push_back(static_cast<uint8_t>(nat.origDstPort & 0xFF));

        ok = SendAllBlocking(proxySock, req.data(), req.size(), stopRequested_);
        if (ok) {
            uint8_t repHdr[4]{};
            ok = RecvExactBlocking(proxySock, repHdr, 4, 8000, stopRequested_) && repHdr[0] == 0x05 && repHdr[1] == 0x00;
            if (ok) {
                size_t skipLen = 0;
                if (repHdr[3] == 0x01) skipLen = 6;
                else if (repHdr[3] == 0x04) skipLen = 18;
                else if (repHdr[3] == 0x03) {
                    uint8_t dlen = 0;
                    ok = RecvExactBlocking(proxySock, &dlen, 1, 5000, stopRequested_);
                    skipLen = static_cast<size_t>(dlen) + 2;
                } else {
                    ok = false;
                }
                if (ok && skipLen > 0) {
                    std::vector<uint8_t> discard(skipLen);
                    ok = RecvExactBlocking(proxySock, discard.data(), skipLen, 5000, stopRequested_);
                }
            }
        }
    }

    if (ok) {
        activeTcpFlows_.fetch_add(1, std::memory_order_relaxed);
        totalRedirectedTcp_.fetch_add(1, std::memory_order_relaxed);

        // 扩大收发套接字缓冲区至 256 KB 并切换真全双工非阻塞泵，消除单向阻塞导致的吞吐下降与卡顿
        int sockBufSz = 262144;
        setsockopt(clientSock, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&sockBufSz), sizeof(sockBufSz));
        setsockopt(clientSock, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&sockBufSz), sizeof(sockBufSz));
        setsockopt(proxySock, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&sockBufSz), sizeof(sockBufSz));
        setsockopt(proxySock, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&sockBufSz), sizeof(sockBufSz));
        u_long nb = 1;
        ioctlsocket(clientSock, FIONBIO, &nb);
        ioctlsocket(proxySock, FIONBIO, &nb);

        static constexpr size_t kPumpBufSize = 131072;
        std::vector<uint8_t> c2pBuf(kPumpBufSize);
        std::vector<uint8_t> p2cBuf(kPumpBufSize);
        size_t c2pOff = 0, c2pLen = 0;
        size_t p2cOff = 0, p2cLen = 0;
        bool clientEof = false;
        bool proxyEof = false;
        bool proxyShutSend = false;
        bool clientShutSend = false;

        while (!stopRequested_.load(std::memory_order_relaxed)) {
            if (clientEof && c2pOff == c2pLen && !proxyShutSend) {
                shutdown(proxySock, SD_SEND);
                proxyShutSend = true;
            }
            if (proxyEof && p2cOff == p2cLen && !clientShutSend) {
                shutdown(clientSock, SD_SEND);
                clientShutSend = true;
            }
            if (proxyShutSend && clientShutSend) break;

            WSAPOLLFD fds[2]{};
            fds[0].fd = clientSock;
            fds[1].fd = proxySock;
            if (!clientEof && c2pLen < kPumpBufSize) fds[0].events |= POLLRDNORM;
            if (p2cOff < p2cLen) fds[0].events |= POLLWRNORM;
            if (!proxyEof && p2cLen < kPumpBufSize) fds[1].events |= POLLRDNORM;
            if (c2pOff < c2pLen) fds[1].events |= POLLWRNORM;

            if (fds[0].events == 0 && fds[1].events == 0) break;

            int pr = WSAPoll(fds, 2, 500);
            if (pr < 0) break;
            if (pr == 0) continue;
            if ((fds[0].revents & (POLLERR | POLLNVAL)) || (fds[1].revents & (POLLERR | POLLNVAL))) break;

            // Client -> Proxy 读
            if (!clientEof && c2pLen < kPumpBufSize && (fds[0].revents & (POLLRDNORM | POLLHUP))) {
                int r = recv(clientSock, reinterpret_cast<char*>(c2pBuf.data() + c2pLen),
                    static_cast<int>(kPumpBufSize - c2pLen), 0);
                if (r > 0) {
                    c2pLen += static_cast<size_t>(r);
                } else if (r == 0) {
                    clientEof = true;
                } else if (WSAGetLastError() != WSAEWOULDBLOCK) {
                    break;
                }
            }

            // Proxy -> Client 读
            if (!proxyEof && p2cLen < kPumpBufSize && (fds[1].revents & (POLLRDNORM | POLLHUP))) {
                int r = recv(proxySock, reinterpret_cast<char*>(p2cBuf.data() + p2cLen),
                    static_cast<int>(kPumpBufSize - p2cLen), 0);
                if (r > 0) {
                    p2cLen += static_cast<size_t>(r);
                } else if (r == 0) {
                    proxyEof = true;
                } else if (WSAGetLastError() != WSAEWOULDBLOCK) {
                    break;
                }
            }

            // Client -> Proxy 写（读取到新数据或可写时立即冲刷，减少额外一轮 WSAPoll 延迟）
            if (c2pOff < c2pLen) {
                int w = send(proxySock, reinterpret_cast<const char*>(c2pBuf.data() + c2pOff),
                    static_cast<int>(c2pLen - c2pOff), 0);
                if (w > 0) {
                    c2pOff += static_cast<size_t>(w);
                    redirectedUpBytes_.fetch_add(w, std::memory_order_relaxed);
                    if (c2pOff == c2pLen) { c2pOff = 0; c2pLen = 0; }
                } else if (w < 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
                    break;
                }
            }

            // Proxy -> Client 写
            if (p2cOff < p2cLen) {
                int w = send(clientSock, reinterpret_cast<const char*>(p2cBuf.data() + p2cOff),
                    static_cast<int>(p2cLen - p2cOff), 0);
                if (w > 0) {
                    p2cOff += static_cast<size_t>(w);
                    redirectedDownBytes_.fetch_add(w, std::memory_order_relaxed);
                    if (p2cOff == p2cLen) { p2cOff = 0; p2cLen = 0; }
                } else if (w < 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
                    break;
                }
            }
        }

        activeTcpFlows_.fetch_sub(1, std::memory_order_relaxed);
    }

    UnregisterAttribution(relayLocalPort);
    UntrackRelaySocket(proxySock);
    UntrackRelaySocket(clientSock);
    closesocket(proxySock);
    closesocket(clientSock);

    {
        std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
        auto it = tcpNatMap_.find(natKey);
        if (it != tcpNatMap_.end()) {
            it->second.closing = true;
            it->second.lastActivity = std::chrono::steady_clock::now();
        }
    }
}

bool ProcessProxyEngine::SendUdpViaSocks5(
    const std::shared_ptr<UdpSession>& sess,
    const std::array<uint8_t, 16>& dstIp,
    uint16_t dstPort,
    const uint8_t* payload,
    size_t payloadLen) {
    if (sess->udpSock == INVALID_SOCKET || !payload || payloadLen == 0) return false;

    size_t hdrLen = sess->isIpv6 ? 22 : 10;
    std::vector<uint8_t> dgram(hdrLen + payloadLen);
    dgram[0] = 0x00;
    dgram[1] = 0x00;
    dgram[2] = 0x00;
    if (sess->isIpv6) {
        dgram[3] = 0x04;
        std::memcpy(dgram.data() + 4, dstIp.data(), 16);
        dgram[20] = static_cast<uint8_t>((dstPort >> 8) & 0xFF);
        dgram[21] = static_cast<uint8_t>(dstPort & 0xFF);
    } else {
        dgram[3] = 0x01;
        std::memcpy(dgram.data() + 4, dstIp.data(), 4);
        dgram[8] = static_cast<uint8_t>((dstPort >> 8) & 0xFF);
        dgram[9] = static_cast<uint8_t>(dstPort & 0xFF);
    }
    std::memcpy(dgram.data() + hdrLen, payload, payloadLen);

    int sent = sendto(
        sess->udpSock,
        reinterpret_cast<const char*>(dgram.data()),
        static_cast<int>(dgram.size()),
        0,
        reinterpret_cast<const sockaddr*>(&sess->clashRelayAddr),
        sess->clashRelayAddrLen);
    if (sent > 0) {
        redirectedUpBytes_.fetch_add(static_cast<int64_t>(payloadLen), std::memory_order_relaxed);
        return true;
    }
    return false;
}

void ProcessProxyEngine::UdpSetupLoop() {
    while (!stopRequested_.load(std::memory_order_relaxed)) {
        std::shared_ptr<UdpSession> sess;
        {
            std::unique_lock<std::mutex> lock(udpMutex_);
            udpSetupCv_.wait(lock, [this]() {
                return stopRequested_.load(std::memory_order_relaxed) || !udpSetupQueue_.empty();
            });
            if (stopRequested_.load(std::memory_order_relaxed)) break;
            sess = std::move(udpSetupQueue_.front());
            udpSetupQueue_.pop_front();
        }
        if (!sess) continue;

        std::string socksHost, socksUser, socksPass;
        int socksPort = 0;
        {
            std::lock_guard<std::mutex> lock(configMutex_);
            bool autoDet = false;
            auto gw = ResolveEffectiveGatewayLocked(autoDet);
            socksHost = gw.first;
            socksPort = (sess->socksPortOverride > 0) ? static_cast<int>(sess->socksPortOverride) : gw.second;
            socksUser = config_.socksUser;
            socksPass = config_.socksPass;
        }

        SOCKET ctrlSock = ConnectTcpWithTimeout(socksHost, socksPort, 4000, stopRequested_);
        bool ok = (ctrlSock != INVALID_SOCKET);
        std::string err;
        sockaddr_storage relayAddr{};
        int relayAddrLen = 0;

        if (ok) {
            ok = PerformSocks5Handshake(ctrlSock, socksUser, socksPass, stopRequested_, err);
        }
        if (ok) {
            uint8_t req[10] = { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
            ok = SendAllBlocking(ctrlSock, req, sizeof(req), stopRequested_);
            if (ok) {
                uint8_t rep[4]{};
                ok = RecvExactBlocking(ctrlSock, rep, 4, 4000, stopRequested_) && rep[0] == 0x05 && rep[1] == 0x00;
                if (ok) {
                    if (rep[3] == 0x01) {
                        uint8_t ipPort[6]{};
                        ok = RecvExactBlocking(ctrlSock, ipPort, 6, 4000, stopRequested_);
                        if (ok) {
                            auto* sin = reinterpret_cast<sockaddr_in*>(&relayAddr);
                            sin->sin_family = AF_INET;
                            if (IsZeroIp(ipPort, false)) inet_pton(AF_INET, socksHost.c_str(), &sin->sin_addr);
                            else std::memcpy(&sin->sin_addr, ipPort, 4);
                            sin->sin_port = htons(static_cast<uint16_t>((static_cast<uint16_t>(ipPort[4]) << 8) | ipPort[5]));
                            relayAddrLen = sizeof(sockaddr_in);
                        }
                    } else if (rep[3] == 0x04) {
                        uint8_t ipPort[18]{};
                        ok = RecvExactBlocking(ctrlSock, ipPort, 18, 4000, stopRequested_);
                        if (ok) {
                            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&relayAddr);
                            sin6->sin6_family = AF_INET6;
                            if (IsZeroIp(ipPort, true)) inet_pton(AF_INET6, socksHost.c_str(), &sin6->sin6_addr);
                            else std::memcpy(&sin6->sin6_addr, ipPort, 16);
                            sin6->sin6_port = htons(static_cast<uint16_t>((static_cast<uint16_t>(ipPort[16]) << 8) | ipPort[17]));
                            relayAddrLen = sizeof(sockaddr_in6);
                        }
                    } else {
                        ok = false;
                    }
                }
            }
        }

        SOCKET udpSock = INVALID_SOCKET;
        uint16_t localUdpPort = 0;
        if (ok) {
            udpSock = socket(relayAddr.ss_family, SOCK_DGRAM, IPPROTO_UDP);
            if (udpSock != INVALID_SOCKET) {
                DWORD bytesRet = 0;
                BOOL newBehavior = FALSE;
                WSAIoctl(udpSock, SIO_UDP_CONNRESET, &newBehavior, sizeof(newBehavior), nullptr, 0, &bytesRet, nullptr, nullptr);

                if (relayAddr.ss_family == AF_INET) {
                    sockaddr_in local{};
                    local.sin_family = AF_INET;
                    local.sin_addr.s_addr = INADDR_ANY;
                    local.sin_port = 0;
                    if (bind(udpSock, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0) {
                        int slen = sizeof(local);
                        if (getsockname(udpSock, reinterpret_cast<sockaddr*>(&local), &slen) == 0) {
                            localUdpPort = ntohs(local.sin_port);
                        }
                    } else {
                        closesocket(udpSock);
                        udpSock = INVALID_SOCKET;
                    }
                } else {
                    sockaddr_in6 local6{};
                    local6.sin6_family = AF_INET6;
                    local6.sin6_addr = in6addr_any;
                    local6.sin6_port = 0;
                    if (bind(udpSock, reinterpret_cast<sockaddr*>(&local6), sizeof(local6)) == 0) {
                        int slen = sizeof(local6);
                        if (getsockname(udpSock, reinterpret_cast<sockaddr*>(&local6), &slen) == 0) {
                            localUdpPort = ntohs(local6.sin6_port);
                        }
                    } else {
                        closesocket(udpSock);
                        udpSock = INVALID_SOCKET;
                    }
                }
            }
            if (udpSock == INVALID_SOCKET) ok = false;
        }

        if (!ok) {
            if (ctrlSock != INVALID_SOCKET) closesocket(ctrlSock);
            if (udpSock != INVALID_SOCKET) closesocket(udpSock);
            std::lock_guard<std::mutex> ioLock(sess->ioMutex);
            sess->failed = true;
            sess->pendingQueue.clear();
            continue;
        }

        RegisterAttribution(localUdpPort, sess->processName, sess->processPath);
        {
            std::lock_guard<std::mutex> ioLock(sess->ioMutex);
            sess->ctrlSock = ctrlSock;
            sess->udpSock = udpSock;
            sess->relayLocalUdpPort = localUdpPort;
            sess->clashRelayAddr = relayAddr;
            sess->clashRelayAddrLen = relayAddrLen;
            sess->ready = true;
            while (!sess->pendingQueue.empty()) {
                const auto& p = sess->pendingQueue.front();
                SendUdpViaSocks5(sess, p.origDstIp, p.origDstPort, p.payload.data(), p.payload.size());
                sess->pendingQueue.pop_front();
            }
        }
    }
}

void ProcessProxyEngine::UdpIoLoop() {
    std::vector<uint8_t> recvBuf(65536);

    while (!stopRequested_.load(std::memory_order_relaxed)) {
        std::vector<std::shared_ptr<UdpSession>> snapshot;
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            snapshot.reserve(udpSessions_.size());
            for (const auto& [_, sp] : udpSessions_) snapshot.push_back(sp);
        }

        std::vector<WSAPOLLFD> pollFds;
        std::vector<std::pair<std::shared_ptr<UdpSession>, bool>> pollMeta;
        pollFds.reserve(snapshot.size() * 2);
        pollMeta.reserve(snapshot.size() * 2);

        for (const auto& sp : snapshot) {
            std::lock_guard<std::mutex> ioLock(sp->ioMutex);
            if (!sp->ready || sp->failed || sp->udpSock == INVALID_SOCKET) continue;
            WSAPOLLFD uf{};
            uf.fd = sp->udpSock;
            uf.events = POLLRDNORM;
            pollFds.push_back(uf);
            pollMeta.push_back({ sp, false });

            if (sp->ctrlSock != INVALID_SOCKET) {
                WSAPOLLFD cf{};
                cf.fd = sp->ctrlSock;
                cf.events = POLLRDNORM;
                pollFds.push_back(cf);
                pollMeta.push_back({ sp, true });
            }
        }

        if (pollFds.empty()) {
            Sleep(25);
            continue;
        }

        int pr = WSAPoll(pollFds.data(), static_cast<ULONG>(pollFds.size()), 80);
        if (pr <= 0) continue;

        std::vector<uint32_t> brokenKeys;
        for (size_t i = 0; i < pollFds.size(); ++i) {
            if (pollFds[i].revents == 0) continue;
            auto& sp = pollMeta[i].first;
            bool isCtrl = pollMeta[i].second;

            if (isCtrl) {
                char tmp[16];
                int r = recv(pollFds[i].fd, tmp, sizeof(tmp), 0);
                if (r <= 0 || (pollFds[i].revents & (POLLHUP | POLLERR))) {
                    brokenKeys.push_back(sp->key);
                }
            } else if (pollFds[i].revents & POLLRDNORM) {
                sockaddr_storage from{};
                int fromLen = sizeof(from);
                int r = recvfrom(pollFds[i].fd, reinterpret_cast<char*>(recvBuf.data()), static_cast<int>(recvBuf.size()), 0,
                    reinterpret_cast<sockaddr*>(&from), &fromLen);
                if (r > 4) {
                    InjectInboundUdpReply(sp, recvBuf.data(), static_cast<size_t>(r));
                }
            }
        }

        if (!brokenKeys.empty()) {
            std::vector<std::shared_ptr<UdpSession>> toClose;
            {
                std::lock_guard<std::mutex> lock(udpMutex_);
                for (uint32_t k : brokenKeys) {
                    auto it = udpSessions_.find(k);
                    if (it != udpSessions_.end()) {
                        uint8_t bit = it->second->isIpv6 ? 2u : 1u;
                        redirectedUdpPorts_[it->second->clientPort].fetch_and(static_cast<uint8_t>(~bit), std::memory_order_release);
                        toClose.push_back(it->second);
                        udpSessions_.erase(it);
                    }
                }
                activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
            }
            for (auto& sp : toClose) CloseUdpSessionSockets(sp);
        }
    }
}

void ProcessProxyEngine::InjectInboundUdpReply(const std::shared_ptr<UdpSession>& sess, const uint8_t* socksPacket, size_t len) {
    if (len < 10 || socksPacket[0] != 0 || socksPacket[1] != 0 || socksPacket[2] != 0) return;

    uint8_t atyp = socksPacket[3];
    std::array<uint8_t, 16> remoteSrcIp{};
    uint16_t remoteSrcPort = 0;
    size_t hdrLen = 0;

    if (atyp == 0x01) {
        if (len < 10 || sess->isIpv6) return;
        std::memcpy(remoteSrcIp.data(), socksPacket + 4, 4);
        remoteSrcPort = static_cast<uint16_t>((static_cast<uint16_t>(socksPacket[8]) << 8) | socksPacket[9]);
        hdrLen = 10;
    } else if (atyp == 0x04) {
        if (len < 22 || !sess->isIpv6) return;
        std::memcpy(remoteSrcIp.data(), socksPacket + 4, 16);
        remoteSrcPort = static_cast<uint16_t>((static_cast<uint16_t>(socksPacket[20]) << 8) | socksPacket[21]);
        hdrLen = 22;
    } else if (atyp == 0x03) {
        if (len < 7) return;
        size_t dlen = socksPacket[4];
        hdrLen = 5 + dlen + 2;
        if (len < hdrLen) return;
        remoteSrcPort = static_cast<uint16_t>((static_cast<uint16_t>(socksPacket[5 + dlen]) << 8) | socksPacket[6 + dlen]);
        std::lock_guard<std::mutex> ioLock(sess->ioMutex);
        remoteSrcIp = sess->lastDstIp;
    } else {
        return;
    }

    size_t payloadLen = len - hdrLen;
    if (payloadLen == 0) return;
    const uint8_t* payload = socksPacket + hdrLen;

    HANDLE adpHandle = nullptr;
    std::array<uint8_t, 6> localMac{};
    std::array<uint8_t, 6> gwMac{};
    {
        std::lock_guard<std::mutex> ioLock(sess->ioMutex);
        sess->lastActivity = std::chrono::steady_clock::now();
        adpHandle = sess->adapterHandle;
        localMac = sess->localMac;
        gwMac = sess->gatewayMac;
    }
    if (!adpHandle || !ndis_.IsOpen()) return;

    ndisrd::IntermediateBuffer ibuf{};
    ibuf.deviceFlags = ndisrd::kPacketFlagOnReceive;
    ibuf.flags = 0;

    auto* eth = reinterpret_cast<ndisrd::EthHdr*>(ibuf.buffer);
    std::memcpy(eth->dstMac, localMac.data(), 6);
    std::memcpy(eth->srcMac, gwMac.data(), 6);

    if (!sess->isIpv6) {
        size_t l3Len = sizeof(ndisrd::Ipv4Hdr) + sizeof(ndisrd::UdpHdr) + payloadLen;
        size_t totalEthLen = sizeof(ndisrd::EthHdr) + l3Len;
        if (totalEthLen > ndisrd::kMaxEtherFrame) return;

        eth->etherType = htons(0x0800);
        auto* ip4 = reinterpret_cast<ndisrd::Ipv4Hdr*>(ibuf.buffer + sizeof(ndisrd::EthHdr));
        auto* udp = reinterpret_cast<ndisrd::UdpHdr*>(ibuf.buffer + sizeof(ndisrd::EthHdr) + sizeof(ndisrd::Ipv4Hdr));

        ip4->version = 4;
        ip4->ihl = 5;
        ip4->totalLength = htons(static_cast<uint16_t>(l3Len));
        ip4->id = htons(ipv4IdSeq_.fetch_add(1, std::memory_order_relaxed));
        ip4->ttl = 64;
        ip4->protocol = IPPROTO_UDP;
        ip4->srcAddr = ArrayToIp4(remoteSrcIp);
        ip4->dstAddr = ArrayToIp4(sess->origSrcIp);

        size_t udpLen = sizeof(ndisrd::UdpHdr) + payloadLen;
        udp->srcPort = htons(remoteSrcPort);
        udp->dstPort = htons(sess->clientPort);
        udp->length = htons(static_cast<uint16_t>(udpLen));
        std::memcpy(reinterpret_cast<uint8_t*>(udp) + sizeof(ndisrd::UdpHdr), payload, payloadLen);

        ndisrd::RecalcIpv4Checksum(ip4);
        ndisrd::RecalcTcpUdpChecksumV4(ip4, reinterpret_cast<uint8_t*>(udp), udpLen, true);
        ibuf.length = static_cast<DWORD>(totalEthLen);
    } else {
        size_t udpLen = sizeof(ndisrd::UdpHdr) + payloadLen;
        size_t totalEthLen = sizeof(ndisrd::EthHdr) + sizeof(ndisrd::Ipv6Hdr) + udpLen;
        if (totalEthLen > ndisrd::kMaxEtherFrame) return;

        eth->etherType = htons(0x86DD);
        auto* ip6 = reinterpret_cast<ndisrd::Ipv6Hdr*>(ibuf.buffer + sizeof(ndisrd::EthHdr));
        auto* udp = reinterpret_cast<ndisrd::UdpHdr*>(ibuf.buffer + sizeof(ndisrd::EthHdr) + sizeof(ndisrd::Ipv6Hdr));

        ip6->version = 6;
        ip6->payloadLength = htons(static_cast<uint16_t>(udpLen));
        ip6->nextHdr = IPPROTO_UDP;
        ip6->hopLimit = 64;
        std::memcpy(ip6->srcAddr, remoteSrcIp.data(), 16);
        std::memcpy(ip6->dstAddr, sess->origSrcIp.data(), 16);

        udp->srcPort = htons(remoteSrcPort);
        udp->dstPort = htons(sess->clientPort);
        udp->length = htons(static_cast<uint16_t>(udpLen));
        std::memcpy(reinterpret_cast<uint8_t*>(udp) + sizeof(ndisrd::UdpHdr), payload, payloadLen);

        ndisrd::RecalcTcpUdpChecksumV6(ip6, reinterpret_cast<uint8_t*>(udp), udpLen, IPPROTO_UDP, true);
        ibuf.length = static_cast<DWORD>(totalEthLen);
    }

    if (ndis_.SendPacketToMstcp(adpHandle, &ibuf)) {
        redirectedDownBytes_.fetch_add(static_cast<int64_t>(payloadLen), std::memory_order_relaxed);
    }
}

void ProcessProxyEngine::CloseUdpSessionSockets(const std::shared_ptr<UdpSession>& sess) {
    if (!sess) return;
    uint16_t attrPort = 0;
    {
        std::lock_guard<std::mutex> ioLock(sess->ioMutex);
        attrPort = sess->relayLocalUdpPort;
        sess->relayLocalUdpPort = 0;
        if (sess->udpSock != INVALID_SOCKET) {
            closesocket(sess->udpSock);
            sess->udpSock = INVALID_SOCKET;
        }
        if (sess->ctrlSock != INVALID_SOCKET) {
            shutdown(sess->ctrlSock, SD_BOTH);
            closesocket(sess->ctrlSock);
            sess->ctrlSock = INVALID_SOCKET;
        }
        sess->ready = false;
        sess->pendingQueue.clear();
    }
    if (attrPort > 0) UnregisterAttribution(attrPort);
}

void ProcessProxyEngine::MaintenanceGcLoop() {
    auto lastProxyScan = std::chrono::steady_clock::now();
    while (!stopRequested_.load(std::memory_order_relaxed)) {
        {
            std::unique_lock<std::mutex> lock(gcSleepMutex_);
            gcSleepCv_.wait_for(lock, std::chrono::seconds(10), [this]() {
                return stopRequested_.load(std::memory_order_relaxed) ||
                       rebindRequested_.load(std::memory_order_acquire) ||
                       filterTableDirty_.load(std::memory_order_acquire);
            });
        }
        if (stopRequested_.load(std::memory_order_relaxed)) break;

        if (rebindRequested_.exchange(false, std::memory_order_acq_rel)) {
            Logger::Info("ProcessProxy", "Network adapter topology changed; scheduling rebind.");
            std::thread([this]() {
                std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);
                bool wantRun = false;
                {
                    std::lock_guard<std::mutex> cl(configMutex_);
                    wantRun = config_.enabled;
                }
                if (wantRun && running_.load(std::memory_order_relaxed)) {
                    StopLocked();
                    StartLocked();
                }
            }).detach();
            break;
        }

        auto now = std::chrono::steady_clock::now();

        // 动态发现代理内核新切换的上游节点并即时刷新内核 Ring-0 放行表
        bool needPushFilter = filterTableDirty_.exchange(false, std::memory_order_acq_rel);
        if (needPushFilter) {
            Sleep(40); // 聚合同一时刻多个新节点连接
            filterTableDirty_.store(false, std::memory_order_release);
        }
        if (hasCompiledRules_.load(std::memory_order_acquire) &&
            (needPushFilter || (now - lastProxyScan) >= std::chrono::seconds(10))) {
            lastProxyScan = now;
            bool discoveredNew = false;
            {
                std::lock_guard<std::mutex> bl(proxyBypassMutex_);
                discoveredNew = DiscoverProxyCoreBypassLocked();
            }
            if (needPushFilter || discoveredNew) {
                PushStaticFilterTableNow();
            }
        }

        {
            std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
            for (auto it = tcpNatMap_.begin(); it != tcpNatMap_.end(); ) {
                auto age = now - it->second.lastActivity;
                if ((it->second.closing && age > std::chrono::seconds(20)) ||
                    (!it->second.accepted && age > std::chrono::seconds(30))) {
                    uint8_t bit = it->second.isIpv6 ? 2u : 1u;
                    redirectedTcpPorts_[it->second.clientPort].fetch_and(static_cast<uint8_t>(~bit), std::memory_order_release);
                    it = tcpNatMap_.erase(it);
                } else {
                    ++it;
                }
            }
        }

        std::vector<std::shared_ptr<UdpSession>> expiredUdp;
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            for (auto it = udpSessions_.begin(); it != udpSessions_.end(); ) {
                bool stale = false;
                {
                    std::lock_guard<std::mutex> ioLock(it->second->ioMutex);
                    stale = it->second->failed || (now - it->second->lastActivity) > std::chrono::seconds(90);
                }
                if (stale) {
                    uint8_t bit = it->second->isIpv6 ? 2u : 1u;
                    redirectedUdpPorts_[it->second->clientPort].fetch_and(static_cast<uint8_t>(~bit), std::memory_order_release);
                    expiredUdp.push_back(it->second);
                    it = udpSessions_.erase(it);
                } else {
                    ++it;
                }
            }
            activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
        }
        for (auto& sp : expiredUdp) CloseUdpSessionSockets(sp);
    }
}

SOCKET ProcessProxyEngine::ConnectTcpWithTimeout(const std::string& host, int port, int timeoutMs, const std::atomic<bool>& stopFlag) {
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_family = AF_UNSPEC;

    std::string portStr = std::to_string(port);
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0 || !res) {
        return INVALID_SOCKET;
    }

    SOCKET s = INVALID_SOCKET;
    for (addrinfo* p = res; p != nullptr && !stopFlag.load(std::memory_order_relaxed); p = p->ai_next) {
        SOCKET cand = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (cand == INVALID_SOCKET) continue;

        u_long nonBlocking = 1;
        ioctlsocket(cand, FIONBIO, &nonBlocking);
        int rc = connect(cand, p->ai_addr, static_cast<int>(p->ai_addrlen));
        bool connected = (rc == 0);
        if (!connected && WSAGetLastError() == WSAEWOULDBLOCK) {
            int waited = 0;
            while (waited < timeoutMs && !stopFlag.load(std::memory_order_relaxed)) {
                WSAPOLLFD pfd{ cand, POLLWRNORM, 0 };
                int pr = WSAPoll(&pfd, 1, std::min(200, timeoutMs - waited));
                if (pr > 0) {
                    int soErr = 0;
                    int optLen = sizeof(soErr);
                    if (getsockopt(cand, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &optLen) == 0 && soErr == 0) {
                        connected = true;
                    }
                    break;
                }
                if (pr < 0) break;
                waited += 200;
            }
        }

        if (connected) {
            nonBlocking = 0;
            ioctlsocket(cand, FIONBIO, &nonBlocking);
            DWORD rcvTimeout = 5000;
            setsockopt(cand, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcvTimeout), sizeof(rcvTimeout));
            s = cand;
            break;
        }
        closesocket(cand);
    }

    freeaddrinfo(res);
    return s;
}

bool ProcessProxyEngine::SendAllBlocking(SOCKET s, const uint8_t* data, size_t len, const std::atomic<bool>& stopFlag) {
    size_t sent = 0;
    while (sent < len && !stopFlag.load(std::memory_order_relaxed)) {
        int r = send(s, reinterpret_cast<const char*>(data + sent), static_cast<int>(std::min<size_t>(len - sent, 65536)), 0);
        if (r <= 0) return false;
        sent += static_cast<size_t>(r);
    }
    return sent == len;
}

bool ProcessProxyEngine::RecvExactBlocking(SOCKET s, uint8_t* buf, size_t len, int timeoutMs, const std::atomic<bool>& stopFlag) {
    size_t got = 0;
    int waited = 0;
    while (got < len && !stopFlag.load(std::memory_order_relaxed)) {
        WSAPOLLFD pfd{ s, POLLRDNORM, 0 };
        int pr = WSAPoll(&pfd, 1, 200);
        if (pr < 0) return false;
        if (pr == 0) {
            waited += 200;
            if (waited >= timeoutMs) return false;
            continue;
        }
        int r = recv(s, reinterpret_cast<char*>(buf + got), static_cast<int>(len - got), 0);
        if (r <= 0) return false;
        got += static_cast<size_t>(r);
        waited = 0;
    }
    return got == len;
}

bool ProcessProxyEngine::PerformSocks5Handshake(
    SOCKET s,
    const std::string& user,
    const std::string& pass,
    const std::atomic<bool>& stopFlag,
    std::string& outErr) {
    bool hasAuth = !user.empty();
    uint8_t greet[4] = { 0x05, static_cast<uint8_t>(hasAuth ? 2 : 1), 0x00, 0x02 };
    if (!SendAllBlocking(s, greet, hasAuth ? 4 : 3, stopFlag)) {
        outErr = "SOCKS5 greeting send failed";
        return false;
    }
    uint8_t resp[2]{};
    if (!RecvExactBlocking(s, resp, 2, 4000, stopFlag) || resp[0] != 0x05) {
        outErr = "Invalid SOCKS5 greeting reply";
        return false;
    }
    if (resp[1] == 0x00) {
        return true;
    }
    if (resp[1] == 0x02 && hasAuth && user.size() <= 255 && pass.size() <= 255) {
        std::vector<uint8_t> auth;
        auth.reserve(3 + user.size() + pass.size());
        auth.push_back(0x01);
        auth.push_back(static_cast<uint8_t>(user.size()));
        auth.insert(auth.end(), user.begin(), user.end());
        auth.push_back(static_cast<uint8_t>(pass.size()));
        auth.insert(auth.end(), pass.begin(), pass.end());
        if (!SendAllBlocking(s, auth.data(), auth.size(), stopFlag)) {
            outErr = "SOCKS5 auth send failed";
            return false;
        }
        uint8_t aResp[2]{};
        if (!RecvExactBlocking(s, aResp, 2, 4000, stopFlag) || aResp[1] != 0x00) {
            outErr = "SOCKS5 authentication rejected";
            return false;
        }
        return true;
    }
    outErr = "SOCKS5 auth method unsupported";
    return false;
}

std::pair<bool, std::string> ProcessProxyEngine::TestSocks5Gateway(
    const std::string& host,
    int port,
    const std::string& user,
    const std::string& pass) {
    std::string h = TrimAscii(host);
    if (h.empty()) h = "127.0.0.1";
    if (port <= 0 || port > 65535) return { false, "Invalid port" };

    std::atomic<bool> dummyStop{ false };
    SOCKET s = ConnectTcpWithTimeout(h, port, 3000, dummyStop);
    if (s == INVALID_SOCKET) {
        return { false, "TCP connect failed (" + h + ":" + std::to_string(port) + ")" };
    }

    std::string err;
    if (!PerformSocks5Handshake(s, user, pass, dummyStop, err)) {
        closesocket(s);
        return { false, err };
    }

    uint8_t udpReq[10] = { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    bool udpOk = false;
    if (SendAllBlocking(s, udpReq, sizeof(udpReq), dummyStop)) {
        uint8_t rep[4]{};
        if (RecvExactBlocking(s, rep, 4, 3000, dummyStop) && rep[0] == 0x05 && rep[1] == 0x00) {
            udpOk = true;
        }
    }
    closesocket(s);
    return { true, udpOk ? "TCP+UDP" : "TCP" };
}

} // namespace tl
