#include "ProcessProxyEngine.h"
#include "PacketUtils.h"
#include "Socks5Client.h"
#include "../core/Logger.h"
#include "../core/WinPlatform.h"
#include "../services/ProcessPathService.h"
#include <mswsock.h>
#include <algorithm>
#include <cstring>

namespace tl {

namespace {

void EnableSeDebugPrivilegeOnce() {
    static std::atomic<bool> attempted{ false };
    if (attempted.exchange(true, std::memory_order_relaxed)) return;

    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return;
    }
    LUID luid{};
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    }
    CloseHandle(hToken);
}

SOCKET BindLocalTcpListener(int af, uint16_t& outPort) {
    SOCKET s = socket(af, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    BOOL exclusive = TRUE;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));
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
}

} // namespace

bool ProcessProxyEngine::LoopbackWakeup::Init() {
    Close();
    SOCKET rSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET sSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (rSock == INVALID_SOCKET || sSock == INVALID_SOCKET) {
        if (rSock != INVALID_SOCKET) closesocket(rSock);
        if (sSock != INVALID_SOCKET) closesocket(sSock);
        return false;
    }

    DWORD bytesRet = 0;
    BOOL newBehavior = FALSE;
    WSAIoctl(rSock, SIO_UDP_CONNRESET, &newBehavior, sizeof(newBehavior), nullptr, 0, &bytesRet, nullptr, nullptr);
    WSAIoctl(sSock, SIO_UDP_CONNRESET, &newBehavior, sizeof(newBehavior), nullptr, 0, &bytesRet, nullptr, nullptr);

    sockaddr_in bindAddr{};
    bindAddr.sin_family = AF_INET;
    bindAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bindAddr.sin_port = 0;
    if (bind(rSock, reinterpret_cast<sockaddr*>(&bindAddr), sizeof(bindAddr)) != 0) {
        closesocket(rSock);
        closesocket(sSock);
        return false;
    }
    sockaddr_in localAddr{};
    int localLen = sizeof(localAddr);
    if (getsockname(rSock, reinterpret_cast<sockaddr*>(&localAddr), &localLen) != 0) {
        closesocket(rSock);
        closesocket(sSock);
        return false;
    }

    u_long nb = 1;
    ioctlsocket(rSock, FIONBIO, &nb);
    ioctlsocket(sSock, FIONBIO, &nb);

    {
        std::lock_guard<std::mutex> lock(sendMutex);
        recvSock = rSock;
        sendSock = sSock;
        addr = localAddr;
    }
    pending.store(false, std::memory_order_release);
    return true;
}

void ProcessProxyEngine::LoopbackWakeup::Signal() {
    if (pending.exchange(true, std::memory_order_seq_cst)) return;
    std::lock_guard<std::mutex> lock(sendMutex);
    if (sendSock != INVALID_SOCKET) {
        const char b = 'W';
        if (sendto(sendSock, &b, 1, 0, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != SOCKET_ERROR) {
            return;
        }
    }
    pending.store(false, std::memory_order_release);
}

void ProcessProxyEngine::LoopbackWakeup::Drain() {
    if (recvSock == INVALID_SOCKET) return;
    char buf[64];
    while (recv(recvSock, buf, sizeof(buf), 0) > 0) {}
    pending.store(false, std::memory_order_seq_cst);
}

void ProcessProxyEngine::LoopbackWakeup::Close() {
    SOCKET sSend = INVALID_SOCKET;
    {
        std::lock_guard<std::mutex> lock(sendMutex);
        sSend = sendSock;
        sendSock = INVALID_SOCKET;
    }
    if (sSend != INVALID_SOCKET) closesocket(sSend);
    if (recvSock != INVALID_SOCKET) {
        closesocket(recvSock);
        recvSock = INVALID_SOCKET;
    }
    pending.store(false, std::memory_order_release);
}

ProcessProxyEngine::ProcessProxyEngine(DualDeduplicator& deduplicator)
    : deduplicator_(deduplicator),
      selfPid_(static_cast<uint32_t>(GetCurrentProcessId())) {
    for (const auto& name : AppConfig::DefaultDualExcludeProcesses()) {
        excludedCoreNames_.insert(ProcessPathService::NormalizeProcessKey(name));
    }
    supervisorThread_ = std::thread([this]() { SupervisorLoop(); });
}

ProcessProxyEngine::~ProcessProxyEngine() {
    {
        std::lock_guard<std::mutex> lock(supervisorMutex_);
        destroying_.store(true, std::memory_order_release);
    }
    supervisorCv_.notify_all();
    if (supervisorThread_.joinable()) {
        supervisorThread_.join();
    }
    Stop();
}

void ProcessProxyEngine::WakeSupervisor() {
    {
        std::lock_guard<std::mutex> lock(supervisorMutex_);
    }
    supervisorCv_.notify_all();
}

std::pair<std::string, int> ProcessProxyEngine::ResolveEffectiveGatewayLocked(bool& outAutoDetected, std::string* outError) const {
    outAutoDetected = false;
    if (outError) outError->clear();

    std::string manualHost = pkt::StripIpv6Brackets(config_.socksHost);
    if (manualHost.empty()) manualHost = "127.0.0.1";
    int manualPort = std::clamp(config_.socksPort, 1, 65535);

    if (config_.autoDetectGateway) {
        if (clashCoreInfo_.apiConnected) {
            int detected = clashCoreInfo_.EffectiveSocksPort();
            std::string host = pkt::IsWildcardBindAddress(clashCoreInfo_.bindAddress)
                ? std::string("127.0.0.1")
                : pkt::StripIpv6Brackets(clashCoreInfo_.bindAddress);
            if (detected <= 0) {
                if (outError) {
                    *outError = "Proxy core connected but no SOCKS5/mixed port is enabled";
                }
                return { host, 0 };
            }
            outAutoDetected = true;
            return { host, detected };
        }
    }
    return { manualHost, manualPort };
}

void ProcessProxyEngine::SetState(ProcessProxyState st, const std::string& key, const std::string& detail) {
    std::lock_guard<std::mutex> lock(statusMutex_);
    state_ = st;
    statusKey_ = key;
    statusDetail_ = detail;
}

void ProcessProxyEngine::ApplyConfig(const ProcessProxyConfig& cfg, const std::vector<std::string>& excludedCoreProcesses) {
    std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);

    ProcessProxyConfig normalizedCfg = cfg;
    normalizedCfg.EnsureValidGroups();
    if (TrimAscii(normalizedCfg.dnsUpstream).empty()) {
        normalizedCfg.dnsUpstream = "1.1.1.1";
    }

    bool hasAnyProxyRule = false;
    bool hasPathRules = false;
    auto newCompiledRules = BuildCompiledRules(normalizedCfg, hasAnyProxyRule, hasPathRules);

    std::unordered_set<std::string> newExcludedCoreNames;
    for (const auto& name : excludedCoreProcesses) {
        std::string k = ProcessPathService::NormalizeProcessKey(name);
        if (!k.empty()) newExcludedCoreNames.insert(std::move(k));
    }

    bool wantRun = normalizedCfg.enabled;
    bool wasRunning = running_.load(std::memory_order_relaxed);
    bool bypassLanChanged = false;
    bool customCidrsChanged = false;
    bool gatewayChanged = false;
    bool failPolicyChanged = false;

    bool prevHasRules = hasCompiledRules_.load(std::memory_order_acquire);
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bool prevAuto = false;
        auto prevGw = ResolveEffectiveGatewayLocked(prevAuto);
        bypassLanChanged = (config_.bypassLan != normalizedCfg.bypassLan);
        customCidrsChanged = (config_.customBypassCidrs != normalizedCfg.customBypassCidrs);
        failPolicyChanged = (config_.failPolicy != normalizedCfg.failPolicy);
        config_ = normalizedCfg;
        excludedCoreNames_ = std::move(newExcludedCoreNames);
        compiledRules_ = std::move(newCompiledRules);

        failPolicy_.store(config_.failPolicy, std::memory_order_release);
        hasCompiledRules_.store(hasAnyProxyRule, std::memory_order_release);
        hasPathBasedRules_.store(hasPathRules, std::memory_order_release);
        ruleGeneration_.fetch_add(1, std::memory_order_release);
        configGeneration_.fetch_add(1, std::memory_order_release);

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
    PruneStaleTelemetryForConfig(normalizedCfg);

    bool nowHasRules = hasCompiledRules_.load(std::memory_order_acquire);

    if (!wantRun) {
        stopRequested_.store(true, std::memory_order_release);
        waitingForAdapter_.store(false, std::memory_order_release);
        rebindRequested_.store(false, std::memory_order_release);
        healthProbeRequested_.store(false, std::memory_order_release);
        filterUpdateRequested_.store(false, std::memory_order_release);
        if (wasRunning) StopLocked();
        rebindRequested_.store(false, std::memory_order_release);
        healthProbeRequested_.store(false, std::memory_order_release);
        filterUpdateRequested_.store(false, std::memory_order_release);
        gatewayHealthy_.store(false, std::memory_order_release);
        failOpenActive_.store(false, std::memory_order_release);
        SetState(ProcessProxyState::Stopped, "Redirect.State.Stopped");
        return;
    }

    if (wasRunning && !gatewayChanged && ndis_.IsOpen()) {
        bool needFilterPush = (bypassLanChanged || customCidrsChanged || prevHasRules != nowHasRules);
        if (failPolicyChanged) {
            bool healthy = gatewayHealthy_.load(std::memory_order_acquire);
            bool wantFailOpen = (!healthy && normalizedCfg.failPolicy == ProcessProxyFailPolicy::FailOpen);
            bool prevFailOpen = failOpenActive_.exchange(wantFailOpen, std::memory_order_acq_rel);
            if (prevFailOpen != wantFailOpen) {
                needFilterPush = true;
            }
            if (!healthy) {
                if (wantFailOpen) {
                    SetState(ProcessProxyState::Degraded, "Redirect.State.Degraded");
                } else {
                    SetState(ProcessProxyState::GatewayUnavailable, "Redirect.State.GatewayUnavailable");
                }
            }
        }
        RefreshGatewayCorePids();
        healthProbeRequested_.store(true, std::memory_order_release);
        WakeSupervisor();
        if (needFilterPush) {
            PushStaticFilterTableNow();
            Logger::Info("ProcessProxy", nowHasRules
                ? "Updated NDISRD kernel STATIC_FILTER_TABLE live (active filtering)."
                : "Updated NDISRD kernel STATIC_FILTER_TABLE live (zero active proxy rules -> Ring-0 pass-through).");
        }
        return;
    }

    if (!wasRunning || gatewayChanged) {
        if (wasRunning) StopLocked();
        StartLocked();
    }
}

void ProcessProxyEngine::UpdateClashCoreInfo(const ClashCoreInfo& info) {
    std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);
    bool shouldRestart = false;
    bool isRunningNow = running_.load(std::memory_order_relaxed);
    bool wantRun = false;

    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bool prevAuto = false;
        auto prevGw = ResolveEffectiveGatewayLocked(prevAuto);
        clashCoreInfo_ = info;
        configGeneration_.fetch_add(1, std::memory_order_release);
        wantRun = config_.enabled;
        bool newAuto = false;
        auto newGw = ResolveEffectiveGatewayLocked(newAuto);
        shouldRestart = (prevGw != newGw);
        {
            std::lock_guard<std::mutex> sl(statusMutex_);
            activeSocksHost_ = newGw.first;
            activeSocksPort_ = newGw.second;
            gatewayAutoDetected_ = newAuto;
        }
    }

    if (!wantRun) return;

    if (!isRunningNow || shouldRestart) {
        if (isRunningNow) {
            Logger::Info("ProcessProxy", "Detected proxy SOCKS5 gateway endpoint change; restarting redirect engine.");
            StopLocked();
        }
        StartLocked();
    } else {
        RefreshGatewayCorePids();
        healthProbeRequested_.store(true, std::memory_order_release);
        WakeSupervisor();
    }
}

void ProcessProxyEngine::Stop() {
    std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);
    stopRequested_.store(true, std::memory_order_release);
    waitingForAdapter_.store(false, std::memory_order_release);
    rebindRequested_.store(false, std::memory_order_release);
    healthProbeRequested_.store(false, std::memory_order_release);
    filterUpdateRequested_.store(false, std::memory_order_release);
    StopLocked();
    rebindRequested_.store(false, std::memory_order_release);
    healthProbeRequested_.store(false, std::memory_order_release);
    filterUpdateRequested_.store(false, std::memory_order_release);
    gatewayHealthy_.store(false, std::memory_order_release);
    failOpenActive_.store(false, std::memory_order_release);
    SetState(ProcessProxyState::Stopped, "Redirect.State.Stopped");
}

void ProcessProxyEngine::EmergencyResetNdisOnly() noexcept {
    stopRequested_.store(true, std::memory_order_release);
    waitingForAdapter_.store(false, std::memory_order_release);
    rebindRequested_.store(false, std::memory_order_release);
    healthProbeRequested_.store(false, std::memory_order_release);
    filterUpdateRequested_.store(false, std::memory_order_release);
    size_t count = std::min<size_t>(
        boundAdapterHandleCount_.load(std::memory_order_acquire),
        ndisrd::kAdapterListSize);
    HANDLE handles[ndisrd::kAdapterListSize]{};
    for (size_t i = 0; i < count; ++i) {
        handles[i] = boundAdapterHandles_[i].load(std::memory_order_acquire);
    }
    ndis_.EmergencyResetNoLock(handles, count);
}

void ProcessProxyEngine::EmergencyStop() {
    destroying_.store(true, std::memory_order_release);
    EmergencyResetNdisOnly();
    {
        std::unique_lock<std::mutex> sl(supervisorMutex_, std::try_to_lock);
        supervisorCv_.notify_all();
    }
    std::unique_lock<std::mutex> lifeLock(lifecycleMutex_, std::try_to_lock);
    if (lifeLock.owns_lock()) {
        StopLocked();
    }
    try {
        RemoveScopedFirewallRule(true);
    } catch (...) {
    }
}

ProcessProxyStats ProcessProxyEngine::GetStats() const {
    ProcessProxyStats s;
    ProcessProxyDriverStatus drv{};
    {
        std::lock_guard<std::mutex> dl(driverCacheMutex_);
        if (cachedDriverStatusValid_) {
            drv = cachedDriverStatus_;
        }
    }
    s.driverInstalled = drv.installed;
    s.driverRunning = drv.running;
    s.driverPresent = drv.installed && drv.running;
    s.driverVersion = drv.versionText;
    s.driverDetail = drv.detail;

    {
        std::lock_guard<std::mutex> lock(statusMutex_);
        s.state = state_;
        s.statusKey = statusKey_;
        s.statusDetail = statusDetail_;
        s.activeSocksHost = activeSocksHost_;
        s.activeSocksPort = activeSocksPort_;
        s.gatewayAutoDetected = gatewayAutoDetected_;
        s.lastRelayError = lastRelayError_;
        s.unhealthyGroupIds = unhealthyGroupIds_;
    }
    if (s.state == ProcessProxyState::DriverMissing && s.driverPresent) {
        s.state = ProcessProxyState::Stopped;
        s.statusKey = "Redirect.State.Stopped";
        s.statusDetail.clear();
    }
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        s.clashTunEnabled = clashCoreInfo_.apiConnected && clashCoreInfo_.tunEnabled;
        s.clashSnifferKnown = clashCoreInfo_.apiConnected && clashCoreInfo_.snifferKnown;
        s.clashSnifferEnabled = s.clashSnifferKnown && clashCoreInfo_.snifferEnabled;
        s.clashSnifferOverrideDestination = s.clashSnifferKnown && clashCoreInfo_.snifferOverrideDestination;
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
    s.gatewayHealthy = (s.state == ProcessProxyState::Running || s.state == ProcessProxyState::Degraded ||
                        s.state == ProcessProxyState::GatewayUnavailable)
        ? gatewayHealthy_.load(std::memory_order_relaxed)
        : false;
    s.failOpenActive = failOpenActive_.load(std::memory_order_relaxed);
    s.ipv6RelayActive = ipv6RelayActive_.load(std::memory_order_relaxed);
    s.relayFailCount = relayFailCount_.load(std::memory_order_relaxed);
    s.activeTcpFlows = activeTcpFlows_.load(std::memory_order_relaxed);
    s.activeUdpSessions = activeUdpSessions_.load(std::memory_order_relaxed);
    s.totalRedirectedTcp = totalRedirectedTcp_.load(std::memory_order_relaxed);
    s.totalRedirectedUdp = totalRedirectedUdp_.load(std::memory_order_relaxed);
    s.redirectedUpBytes = redirectedUpBytes_.load(std::memory_order_relaxed);
    s.redirectedDownBytes = redirectedDownBytes_.load(std::memory_order_relaxed);
    return s;
}

ProcessProxyTelemetrySnapshot ProcessProxyEngine::GetRuleTelemetrySnapshot() const {
    ProcessProxyTelemetrySnapshot snap;
    std::lock_guard<std::mutex> lock(telemetryMutex_);
    snap.byRuleId = ruleTelemetry_;
    snap.byGroupId = groupTelemetry_;
    return snap;
}

std::vector<LiveConnectionRow> ProcessProxyEngine::SnapshotActiveFlows() const {
    std::vector<LiveConnectionRow> out;
    if (!running_.load(std::memory_order_relaxed)) return out;

    std::string gwHost = "127.0.0.1";
    int defaultPort = 0;
    {
        std::lock_guard<std::mutex> sl(statusMutex_);
        if (!activeSocksHost_.empty()) gwHost = activeSocksHost_;
        defaultPort = activeSocksPort_;
    }

    {
        std::shared_lock<std::shared_mutex> lock(tcpNatMutex_);
        for (const auto& [_, nat] : tcpNatMap_) {
            if (nat.closing || !nat.accepted) continue;
            LiveConnectionRow lr;
            lr.id = "pp_tcp_" + std::to_string(nat.flowId);
            lr.source = "process_proxy";
            lr.trafficType = "PROXY";
            lr.process = nat.processName.empty() ? "<system/unknown>" : nat.processName;
            lr.host = nat.host;
            lr.destIp = pkt::FormatIpAddress(nat.origDstIp, nat.isIpv6);
            lr.destPort = static_cast<int>(nat.origDstPort);
            lr.srcPort = static_cast<int>(nat.relayLocalPort);
            lr.sourceIp = "127.0.0.1";
            lr.inboundIp = gwHost;
            lr.inboundPort = nat.socksPortOverride > 0 ? static_cast<int>(nat.socksPortOverride) : defaultPort;
            lr.inboundType = "Socks5";
            lr.clientKind = 0;
            lr.protocol = "TCP";
            lr.rule = "ProcessProxy";
            lr.outbound = "SOCKS5";
            lr.chainSummary = lr.inboundPort > 0 ? ("SOCKS5:" + std::to_string(lr.inboundPort)) : "SOCKS5";
            lr.startedEpochSec = nat.startedEpochSec;
            lr.viaProcessProxy = true;
            out.push_back(std::move(lr));
        }
    }

    std::vector<std::shared_ptr<UdpSession>> udpSnap;
    {
        std::lock_guard<std::mutex> lock(udpMutex_);
        udpSnap.reserve(udpSessions_.size());
        for (const auto& [_, sess] : udpSessions_) {
            if (sess) udpSnap.push_back(sess);
        }
    }
    for (const auto& sess : udpSnap) {
        std::lock_guard<std::mutex> ioLock(sess->ioMutex);
        if (sess->closed || sess->failed || !sess->ready || sess->lastDstPort == 0) continue;
        LiveConnectionRow lr;
        lr.id = "pp_udp_" + std::to_string(sess->clientPort) + "_" + std::to_string(sess->lastDstPort);
        lr.source = "process_proxy";
        lr.trafficType = "PROXY";
        lr.process = sess->processName.empty() ? "<system/unknown>" : sess->processName;
        lr.destIp = pkt::FormatIpAddress(sess->lastDstIp, sess->isIpv6);
        lr.destPort = static_cast<int>(sess->lastDstPort);
        lr.srcPort = static_cast<int>(sess->relayLocalUdpPort);
        lr.sourceIp = "127.0.0.1";
        lr.inboundIp = gwHost;
        lr.inboundPort = sess->socksPortOverride > 0 ? static_cast<int>(sess->socksPortOverride) : defaultPort;
        lr.inboundType = "Socks5";
        lr.clientKind = 0;
        lr.protocol = "UDP";
        lr.rule = "ProcessProxy";
        lr.outbound = "SOCKS5";
        lr.chainSummary = lr.inboundPort > 0 ? ("SOCKS5:" + std::to_string(lr.inboundPort)) : "SOCKS5";
        lr.startedEpochSec = sess->startedEpochSec;
        lr.viaProcessProxy = true;
        out.push_back(std::move(lr));
    }
    return out;
}

bool ProcessProxyEngine::ResolveRelaySourcePort(bool isUdp, uint16_t localPortHostOrder, std::string& outProcess, std::string& outPath) const {
    if (localPortHostOrder == 0) return false;
    uint32_t key = MakeProtoPortKey(isUdp, localPortHostOrder);
    auto now = std::chrono::steady_clock::now();
    std::shared_lock<std::shared_mutex> lock(attributionMutex_);
    auto it = relayAttributionMap_.find(key);
    if (it == relayAttributionMap_.end()) return false;
    if (it->second.closing && now >= it->second.expireAt) return false;
    outProcess = it->second.processName;
    outPath = it->second.processPath;
    return true;
}

bool ProcessProxyEngine::IsRedirectedLocalPort(bool isUdp, bool isIpv6, uint16_t localPortHostOrder) const {
    if (!running_.load(std::memory_order_relaxed) || localPortHostOrder == 0) return false;
    const uint8_t bit = isIpv6 ? 2u : 1u;
    if (!isUdp) {
        return (redirectedTcpPorts_[localPortHostOrder].load(std::memory_order_relaxed) & bit) != 0;
    }
    return (redirectedUdpPorts_[localPortHostOrder].load(std::memory_order_relaxed) & bit) != 0;
}

void ProcessProxyEngine::RegisterAttribution(bool isUdp, uint16_t localPort, const std::string& proc, const std::string& path) {
    if (localPort == 0 || proc.empty()) return;
    uint32_t key = MakeProtoPortKey(isUdp, localPort);
    std::unique_lock<std::shared_mutex> lock(attributionMutex_);
    relayAttributionMap_[key] = { proc, path, false, {} };
}

void ProcessProxyEngine::UnregisterAttribution(bool isUdp, uint16_t localPort) {
    if (localPort == 0) return;
    uint32_t key = MakeProtoPortKey(isUdp, localPort);
    auto expire = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    std::unique_lock<std::shared_mutex> lock(attributionMutex_);
    auto it = relayAttributionMap_.find(key);
    if (it != relayAttributionMap_.end()) {
        it->second.closing = true;
        it->second.expireAt = expire;
    }
}

void ProcessProxyEngine::IncPortRefLocked(bool isUdp, bool isIpv6, uint16_t localPort) noexcept {
    const uint8_t bit = isIpv6 ? 2u : 1u;
    auto& refArr = isUdp ? (isIpv6 ? udpPortRefV6_ : udpPortRefV4_)
                         : (isIpv6 ? tcpPortRefV6_ : tcpPortRefV4_);
    if (refArr[localPort] < 0xFFFFu) {
        ++refArr[localPort];
    }
    auto& bitmap = isUdp ? redirectedUdpPorts_ : redirectedTcpPorts_;
    bitmap[localPort].fetch_or(bit, std::memory_order_release);
}

void ProcessProxyEngine::DecPortRefLocked(bool isUdp, bool isIpv6, uint16_t localPort, bool holdUdpGrace) {
    const uint8_t bit = isIpv6 ? 2u : 1u;
    auto& refArr = isUdp ? (isIpv6 ? udpPortRefV6_ : udpPortRefV4_)
                         : (isIpv6 ? tcpPortRefV6_ : tcpPortRefV4_);
    if (refArr[localPort] > 0) {
        --refArr[localPort];
    }
    if (refArr[localPort] > 0) return;

    if (!isUdp) {
        redirectedTcpPorts_[localPort].fetch_and(static_cast<uint8_t>(~bit), std::memory_order_release);
        return;
    }

    uint32_t graceKey = MakeAfPortKey(isIpv6, localPort);
    if (holdUdpGrace) {
        udpPortGrace_[graceKey] = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        return;
    }
    auto git = udpPortGrace_.find(graceKey);
    if (git != udpPortGrace_.end() && std::chrono::steady_clock::now() < git->second) {
        return;
    }
    if (git != udpPortGrace_.end()) {
        udpPortGrace_.erase(git);
    }
    redirectedUdpPorts_[localPort].fetch_and(static_cast<uint8_t>(~bit), std::memory_order_release);
}

void ProcessProxyEngine::OnSocketClosed(bool isUdp, bool isIpv6, uint16_t localPortHostOrder) {
    if (localPortHostOrder == 0) return;

    {
        std::lock_guard<std::mutex> lock(portCacheMutex_);
        if (isUdp) {
            auto& ucache = isIpv6 ? udp6PortPidCache_ : udp4PortPidCache_;
            for (auto it = ucache.begin(); it != ucache.end();) {
                if (it->first.localPort == localPortHostOrder) it = ucache.erase(it);
                else ++it;
            }
        } else {
            if (isIpv6) tcp6PortPidCache_.erase(localPortHostOrder);
            else tcp4PortPidCache_.erase(localPortHostOrder);
        }
    }

    if (isUdp) {
        udpPortEpoch_[localPortHostOrder].fetch_add(1, std::memory_order_release);

        std::vector<std::shared_ptr<UdpSession>> toClose;
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            for (auto it = udpSessions_.begin(); it != udpSessions_.end();) {
                if (it->first.isIpv6 == isIpv6 && it->first.localPort == localPortHostOrder) {
                    toClose.push_back(it->second);
                    it = udpSessions_.erase(it);
                    DecPortRefLocked(true, isIpv6, localPortHostOrder, true);
                } else {
                    ++it;
                }
            }
            if (!toClose.empty()) {
                activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
            }
        }
        for (auto& sp : toClose) {
            RequestCloseUdpSession(sp);
        }
    }
}

void ProcessProxyEngine::RecordRuleHit(const std::string& ruleId, const std::string& groupId, const std::string& procName) {
    if (ruleId.empty() && groupId.empty()) return;
    int64_t nowSec = CurrentUtcEpochSeconds();
    std::lock_guard<std::mutex> lock(telemetryMutex_);
    if (!ruleId.empty()) {
        auto& rt = ruleTelemetry_[ruleId];
        ++rt.hitCount;
        rt.lastHitEpochSec = nowSec;
        if (!procName.empty()) rt.lastProcess = procName;
    }
    if (!groupId.empty()) {
        auto& gt = groupTelemetry_[groupId];
        ++gt.hitCount;
        gt.lastHitEpochSec = nowSec;
        if (!procName.empty()) gt.lastProcess = procName;
    }
}

void ProcessProxyEngine::RecordRuleActiveDelta(const std::string& ruleId, const std::string& groupId, int delta) {
    if (delta == 0 || (ruleId.empty() && groupId.empty())) return;
    std::lock_guard<std::mutex> lock(telemetryMutex_);
    if (!ruleId.empty()) {
        auto& rt = ruleTelemetry_[ruleId];
        rt.activeFlows = std::max(0, rt.activeFlows + delta);
    }
    if (!groupId.empty()) {
        auto& gt = groupTelemetry_[groupId];
        gt.activeFlows = std::max(0, gt.activeFlows + delta);
    }
}

void ProcessProxyEngine::SetRelayFailureCallback(RelayFailureCallback cb) {
    std::lock_guard<std::mutex> lock(failureCbMutex_);
    relayFailureCb_ = std::move(cb);
}

void ProcessProxyEngine::EmitRelayFailureEvent(
    const std::string& protocol,
    const std::string& processName,
    const std::string& host,
    const std::string& destIp,
    int destPort,
    int socksPort,
    const std::string& err) {
    RelayFailureCallback cb;
    {
        std::lock_guard<std::mutex> lock(failureCbMutex_);
        cb = relayFailureCb_;
    }
    if (!cb) return;

    ConnectionEventRow ev;
    ev.timestampEpoch = CurrentUtcEpochSeconds();
    ev.source = "process_proxy";
    ev.eventKind = "RELAY_ERROR";
    ev.trafficType = "PROXY";
    ev.process = processName.empty() ? "<system/unknown>" : processName;
    ev.destIp = destIp.empty() ? host : destIp;
    ev.host = host.empty() ? ev.destIp : host;
    if (ev.host.empty()) ev.host = "<unknown>";
    if (ev.destIp.empty()) ev.destIp = ev.host;
    ev.destPort = destPort;
    ev.protocol = protocol.empty() ? "TCP" : protocol;
    ev.rule = "ProcessProxy";
    ev.outbound = (socksPort > 0) ? ("SOCKS5:" + std::to_string(socksPort)) : "SOCKS5";
    ev.sourceIp = "127.0.0.1";
    ev.errorReason = err.empty() ? "SOCKS5 relay failed" : err;
    cb(std::move(ev));
}

void ProcessProxyEngine::RecordRuleFail(const std::string& ruleId, const std::string& groupId, const std::string& err) {
    relayFailCount_.fetch_add(1, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> sl(statusMutex_);
        lastRelayError_ = err;
    }
    bool shouldLog = false;
    auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(telemetryMutex_);
        if (!ruleId.empty()) {
            auto& rt = ruleTelemetry_[ruleId];
            ++rt.failCount;
            rt.lastError = err;
        }
        if (!groupId.empty()) {
            auto& gt = groupTelemetry_[groupId];
            ++gt.failCount;
            gt.lastError = err;
        }
        if (lastWarnLogTime_.time_since_epoch().count() == 0 || (now - lastWarnLogTime_) >= std::chrono::seconds(3)) {
            lastWarnLogTime_ = now;
            shouldLog = true;
        }
    }
    if (shouldLog) {
        Logger::Warn("ProcessProxy", "SOCKS5 relay failure: " + err);
    }
}

bool ProcessProxyEngine::IsPortCircuitOpen(uint16_t port) const {
    if (port == 0) return false;
    if (!hasUnhealthyCustomPorts_.load(std::memory_order_acquire)) return false;
    std::lock_guard<std::mutex> lock(statusMutex_);
    return unhealthyPorts_.count(port) > 0;
}

void ProcessProxyEngine::OnUpstreamSuccess(uint16_t port) {
    consecutiveGlobalFailures_.store(0, std::memory_order_relaxed);
    bool needProbe = !gatewayHealthy_.load(std::memory_order_relaxed);
    if (hasUnhealthyCustomPorts_.load(std::memory_order_acquire)) {
        if (port > 0) {
            std::lock_guard<std::mutex> sl(statusMutex_);
            customPortFailCounts_.erase(port);
        }
        needProbe = true;
    }
    if (needProbe) {
        healthProbeRequested_.store(true, std::memory_order_release);
        WakeSupervisor();
    }
}

void ProcessProxyEngine::OnUpstreamFailure(uint16_t port, const std::string& ruleId, const std::string& groupId, const std::string& err) {
    if (stopRequested_.load(std::memory_order_acquire) || destroying_.load(std::memory_order_acquire)) return;
    RecordRuleFail(ruleId, groupId, err);

    int mainPort = 0;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bool autoDet = false;
        mainPort = ResolveEffectiveGatewayLocked(autoDet).second;
    }
    const ProcessProxyFailPolicy policy = failPolicy_.load(std::memory_order_acquire);

    if (port > 0 && port != static_cast<uint16_t>(mainPort)) {
        bool newlyMarked = false;
        {
            std::lock_guard<std::mutex> sl(statusMutex_);
            int fails = ++customPortFailCounts_[port];
            if (fails >= 3) {
                newlyMarked = unhealthyPorts_.insert(port).second;
                hasUnhealthyCustomPorts_.store(!unhealthyPorts_.empty(), std::memory_order_release);
                if (!groupId.empty() && std::find(unhealthyGroupIds_.begin(), unhealthyGroupIds_.end(), groupId) == unhealthyGroupIds_.end()) {
                    unhealthyGroupIds_.push_back(groupId);
                }
                if (state_ == ProcessProxyState::Running) {
                    state_ = ProcessProxyState::Degraded;
                    statusKey_ = "Redirect.State.Degraded";
                    statusDetail_ = err;
                }
            }
        }
        if (newlyMarked) {
            healthProbeRequested_.store(true, std::memory_order_release);
            WakeSupervisor();
        }
        return;
    }

    int fails = consecutiveGlobalFailures_.fetch_add(1, std::memory_order_acq_rel) + 1;
    if (fails >= 3) {
        bool wasHealthy = gatewayHealthy_.exchange(false, std::memory_order_acq_rel);
        bool wantFailOpen = (policy == ProcessProxyFailPolicy::FailOpen);
        bool prevFailOpen = failOpenActive_.exchange(wantFailOpen, std::memory_order_acq_rel);
        if (wantFailOpen) {
            SetState(ProcessProxyState::Degraded, "Redirect.State.Degraded", err);
            if (!prevFailOpen) {
                filterUpdateRequested_.store(true, std::memory_order_release);
                Logger::Warn("ProcessProxy", "SOCKS5 gateway unreachable; circuit breaker switched to Fail-Open direct pass-through.");
            }
        } else {
            SetState(ProcessProxyState::GatewayUnavailable, "Redirect.State.GatewayUnavailable", err);
            if (wasHealthy) {
                Logger::Warn("ProcessProxy", "SOCKS5 gateway unreachable; circuit breaker tripped (Fail-Closed).");
            }
        }
        healthProbeRequested_.store(true, std::memory_order_release);
        WakeSupervisor();
    }
}

void ProcessProxyEngine::RunHealthProbeAsyncSafe() {
    if (!running_.load(std::memory_order_acquire) || destroying_.load(std::memory_order_acquire)) return;

    std::string gwHost, user, pass, gwErr;
    int gwPort = 0;
    ProcessProxyFailPolicy policy = ProcessProxyFailPolicy::FailClosed;
    std::vector<std::pair<std::string, int>> groupCustomPorts;
    uint64_t startConfigGen = 0;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        if (!config_.enabled) return;
        startConfigGen = configGeneration_.load(std::memory_order_acquire);
        bool autoDet = false;
        auto gw = ResolveEffectiveGatewayLocked(autoDet, &gwErr);
        gwHost = gw.first;
        gwPort = gw.second;
        user = config_.socksUser;
        pass = config_.socksPass;
        policy = config_.failPolicy;
        for (const auto& g : config_.groups) {
            if (g.enabled && g.socksPort >= 1 && g.socksPort <= 65535 && g.socksPort != gwPort) {
                groupCustomPorts.emplace_back(g.id, g.socksPort);
            }
        }
    }

    ProcessProxyPortProbeResult mainProbe{};
    if (gwPort > 0) {
        mainProbe = socks5::ProbeGatewayPort(gwHost, gwPort, user, pass, 1500, destroying_);
    } else {
        mainProbe.host = gwHost;
        mainProbe.port = 0;
        mainProbe.reachable = false;
        mainProbe.detail = gwErr.empty() ? "No valid SOCKS5 gateway port" : gwErr;
    }

    if (destroying_.load(std::memory_order_acquire) || !running_.load(std::memory_order_acquire)) return;

    std::unordered_map<int, ProcessProxyPortProbeResult> portProbeCache;
    std::vector<std::string> badGroups;
    std::unordered_set<uint16_t> badPorts;
    for (const auto& [gid, gp] : groupCustomPorts) {
        if (destroying_.load(std::memory_order_acquire) || !running_.load(std::memory_order_acquire)) return;
        auto it = portProbeCache.find(gp);
        if (it == portProbeCache.end()) {
            it = portProbeCache.emplace(gp, socks5::ProbeGatewayPort(gwHost, gp, user, pass, 1500, destroying_)).first;
        }
        if (!it->second.reachable) {
            badGroups.push_back(gid);
            badPorts.insert(static_cast<uint16_t>(gp));
        }
    }

    std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);
    if (!running_.load(std::memory_order_relaxed) || destroying_.load(std::memory_order_acquire)) return;
    if (configGeneration_.load(std::memory_order_acquire) != startConfigGen) return;

    bool prevFailOpen = failOpenActive_.load(std::memory_order_acquire);
    bool nextFailOpen = false;
    ProcessProxyState nextState = ProcessProxyState::Running;
    std::string nextKey = "Redirect.State.Running";
    std::string nextDetail;

    if (!mainProbe.reachable) {
        gatewayHealthy_.store(false, std::memory_order_release);
        nextDetail = mainProbe.detail;
        if (policy == ProcessProxyFailPolicy::FailOpen) {
            nextFailOpen = true;
            nextState = ProcessProxyState::Degraded;
            nextKey = "Redirect.State.Degraded";
        } else {
            nextState = ProcessProxyState::GatewayUnavailable;
            nextKey = "Redirect.State.GatewayUnavailable";
        }
    } else {
        gatewayHealthy_.store(true, std::memory_order_release);
        consecutiveGlobalFailures_.store(0, std::memory_order_relaxed);
        if (!badGroups.empty()) {
            nextState = ProcessProxyState::Degraded;
            nextKey = "Redirect.State.Degraded";
            nextDetail = "Custom policy group SOCKS5 port unreachable";
        }
    }

    failOpenActive_.store(nextFailOpen, std::memory_order_release);
    {
        std::lock_guard<std::mutex> sl(statusMutex_);
        unhealthyGroupIds_ = std::move(badGroups);
        unhealthyPorts_ = std::move(badPorts);
        hasUnhealthyCustomPorts_.store(!unhealthyPorts_.empty(), std::memory_order_release);
        for (auto it = customPortFailCounts_.begin(); it != customPortFailCounts_.end();) {
            if (unhealthyPorts_.count(it->first) == 0) it = customPortFailCounts_.erase(it);
            else ++it;
        }
        if (!mainProbe.reachable) {
            lastRelayError_ = mainProbe.detail;
        }
        state_ = nextState;
        statusKey_ = nextKey;
        statusDetail_ = nextDetail;
    }

    if (prevFailOpen != nextFailOpen && ndis_.IsOpen()) {
        PushStaticFilterTableNow();
        Logger::Info("ProcessProxy", nextFailOpen
            ? "Switched kernel STATIC_FILTER_TABLE to Fail-Open direct pass-through."
            : "Restored kernel STATIC_FILTER_TABLE after SOCKS5 gateway recovery.");
    }
}

bool ProcessProxyEngine::StartLocked() {
    if (running_.load(std::memory_order_relaxed)) return true;

    EnableSeDebugPrivilegeOnce();

    if (!IsProcessElevated()) {
        waitingForAdapter_.store(false, std::memory_order_release);
        SetState(ProcessProxyState::NeedAdmin, "Redirect.State.NeedAdmin");
        Logger::Warn("ProcessProxy", "Cannot start ProcessProxyEngine without Administrator privilege.");
        return false;
    }

    auto drv = QueryDriverStatus();
    {
        std::lock_guard<std::mutex> dl(driverCacheMutex_);
        cachedDriverStatus_ = drv;
        cachedDriverStatusValid_ = true;
        lastDriverStatusRefresh_ = std::chrono::steady_clock::now();
    }
    if (!drv.installed) {
        waitingForAdapter_.store(false, std::memory_order_release);
        SetState(ProcessProxyState::DriverMissing, "Redirect.State.DriverMissing", drv.detail);
        Logger::Warn("ProcessProxy", "Windows Packet Filter (ndisrd.sys) is not installed.");
        return false;
    }
    if (!drv.running) {
        std::string startDetail;
        if (!AttemptStartDriverService(startDetail)) {
            waitingForAdapter_.store(false, std::memory_order_release);
            SetState(ProcessProxyState::DriverMissing, "Redirect.State.DriverStopped", startDetail);
            Logger::Warn("ProcessProxy", "NDISRD driver is installed but not running: " + startDetail);
            return false;
        }
        drv = QueryDriverStatus();
        {
            std::lock_guard<std::mutex> dl(driverCacheMutex_);
            cachedDriverStatus_ = drv;
            cachedDriverStatusValid_ = true;
            lastDriverStatusRefresh_ = std::chrono::steady_clock::now();
        }
    }

    RemoveScopedFirewallRule(true);

    DWORD openErr = 0;
    if (!ndis_.Open(&openErr)) {
        waitingForAdapter_.store(false, std::memory_order_release);
        SetState(ProcessProxyState::Error, "Redirect.State.Error", "Open \\\\.\\NDISRD failed (" + std::to_string(openErr) + ")");
        Logger::Error("ProcessProxy", "Failed to open \\\\.\\NDISRD, err=" + std::to_string(openErr));
        return false;
    }
    ULONG drvVer = ndis_.GetVersion();
    std::string drvVerStr = ndisrd::NdisRdClient::FormatDriverVersion(drvVer);

    std::string gwHost, gwErr;
    int gwPort = 0;
    bool autoDet = false;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        auto gw = ResolveEffectiveGatewayLocked(autoDet, &gwErr);
        gwHost = gw.first;
        gwPort = gw.second;
    }
    if (gwPort <= 0) {
        ndis_.Close();
        waitingForAdapter_.store(false, std::memory_order_release);
        gatewayHealthy_.store(false, std::memory_order_release);
        SetState(ProcessProxyState::GatewayUnavailable, "Redirect.State.GatewayMissing", gwErr);
        Logger::Warn("ProcessProxy", "Cannot start ProcessProxyEngine: " + (gwErr.empty() ? "No SOCKS5 gateway port" : gwErr));
        return false;
    }

    uint16_t portV4 = 0;
    uint16_t portV6 = 0;
    listenTcpV4_ = BindLocalTcpListener(AF_INET, portV4);
    tcpRelayPortV4_.store(portV4, std::memory_order_release);
    if (listenTcpV4_ == INVALID_SOCKET || portV4 == 0) {
        tcpRelayPortV4_.store(0, std::memory_order_release);
        ndis_.Close();
        SetState(ProcessProxyState::Error, "Redirect.State.Error", "Failed to bind local IPv4 TCP relay socket");
        return false;
    }
    listenTcpV6_ = BindLocalTcpListener(AF_INET6, portV6);
    tcpRelayPortV6_.store(portV6, std::memory_order_release);
    bool v6Ok = (listenTcpV6_ != INVALID_SOCKET && portV6 > 0);
    ipv6RelayActive_.store(v6Ok, std::memory_order_release);
    if (!v6Ok) {
        Logger::Warn("ProcessProxy", "Failed to bind local IPv6 TCP relay socket; IPv6 TCP fallback policy active.");
    }

    InstallScopedFirewallRule(portV4, portV6);

    std::string boundNamesSummary;
    if (!BindPhysicalAdaptersLocked(boundNamesSummary)) {
        return false;
    }

    for (auto& shard : tcpPumpShards_) {
        shard.wakeup.Init();
    }
    udpWakeup_.Init();
    udpPollTableDirty_.store(true, std::memory_order_release);

    waitingForAdapter_.store(false, std::memory_order_release);
    consecutiveGlobalFailures_.store(0, std::memory_order_relaxed);
    failOpenActive_.store(false, std::memory_order_release);
    filterUpdateRequested_.store(false, std::memory_order_release);
    stopRequested_.store(false, std::memory_order_release);
    rebindRequested_.store(false, std::memory_order_release);

    PushStaticFilterTableNow();

    if (adapterChangeEvent_) {
        ndis_.SetAdapterListChangeEvent(adapterChangeEvent_);
    }

    running_.store(true, std::memory_order_release);

    for (auto& adp : boundAdapters_) {
        BoundAdapter* rawPtr = adp.get();
        adp->worker = std::thread([this, rawPtr]() { AdapterDivertLoop(rawPtr); });
    }
    acceptThreadV4_ = std::thread([this]() { AcceptLoop(false); });
    if (listenTcpV6_ != INVALID_SOCKET) {
        acceptThreadV6_ = std::thread([this]() { AcceptLoop(true); });
    }
    tcpHandshakeThreads_.reserve(kTcpHandshakeWorkerCount);
    for (size_t i = 0; i < kTcpHandshakeWorkerCount; ++i) {
        tcpHandshakeThreads_.emplace_back([this]() { TcpHandshakeWorkerLoop(); });
    }
    for (size_t i = 0; i < kTcpPumpShardCount; ++i) {
        tcpPumpShards_[i].worker = std::thread([this, i]() { TcpPumpShardLoop(i); });
    }
    udpSetupThreads_.reserve(kUdpSetupWorkerCount);
    for (size_t i = 0; i < kUdpSetupWorkerCount; ++i) {
        udpSetupThreads_.emplace_back([this]() { UdpSetupWorkerLoop(); });
    }
    udpIoThread_ = std::thread([this]() { UdpIoLoop(); });
    gcThread_ = std::thread([this]() { MaintenanceGcLoop(); });
    adapterWatchThread_ = std::thread([this]() { AdapterWatchLoop(); });

    {
        std::lock_guard<std::mutex> sl(statusMutex_);
        activeSocksHost_ = gwHost;
        activeSocksPort_ = gwPort;
        gatewayAutoDetected_ = autoDet;
    }
    gatewayHealthy_.store(true, std::memory_order_release);
    SetState(ProcessProxyState::Running, "Redirect.State.Running");

    healthProbeRequested_.store(true, std::memory_order_release);
    WakeSupervisor();

    Logger::Info("ProcessProxy", "ProcessProxyEngine started (NDISRD " + (drvVerStr.empty() ? "unknown" : drvVerStr) +
        "). Adapters=" + std::to_string(boundAdapters_.size()) + " [" + boundNamesSummary +
        "], relayV4=" + std::to_string(portV4) + ", relayV6=" + std::to_string(portV6) +
        ", gateway=" + gwHost + ":" + std::to_string(gwPort));
    return true;
}

void ProcessProxyEngine::StopLocked() {
    stopRequested_.store(true, std::memory_order_seq_cst);
    filterUpdateRequested_.store(false, std::memory_order_release);
    passAllFilterPendingShrink_.store(false, std::memory_order_release);
    if (stopEvent_) SetEvent(stopEvent_);
    {
        std::lock_guard<std::mutex> lock(tcpHandshakeMutex_);
    }
    tcpHandshakeCv_.notify_all();
    for (auto& shard : tcpPumpShards_) {
        {
            std::lock_guard<std::mutex> lock(shard.mutex);
        }
        shard.cv.notify_all();
        shard.wakeup.Signal();
    }
    {
        std::lock_guard<std::mutex> lock(udpMutex_);
    }
    udpSetupCv_.notify_all();
    udpWakeup_.Signal();
    {
        std::lock_guard<std::mutex> lock(gcSleepMutex_);
    }
    gcSleepCv_.notify_all();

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

    {
        std::lock_guard<std::mutex> lock(tcpHandshakeMutex_);
        while (!tcpHandshakeQueue_.empty()) {
            if (tcpHandshakeQueue_.front().clientSock != INVALID_SOCKET) {
                closesocket(tcpHandshakeQueue_.front().clientSock);
            }
            tcpHandshakeQueue_.pop_front();
        }
    }

    {
        std::lock_guard<std::mutex> lock(relaySocketsMutex_);
        for (SOCKET s : activeRelaySockets_) {
            shutdown(s, SD_BOTH);
        }
    }

    for (auto& adp : boundAdapters_) {
        if (adp && adp->worker.joinable()) adp->worker.join();
        if (adp && adp->packetEvent) {
            CloseHandle(adp->packetEvent);
            adp->packetEvent = nullptr;
        }
    }
    boundAdapters_.clear();
    boundAdapterHandleCount_.store(0, std::memory_order_release);
    for (auto& h : boundAdapterHandles_) h.store(nullptr, std::memory_order_relaxed);

    if (adapterWatchThread_.joinable()) adapterWatchThread_.join();
    if (acceptThreadV4_.joinable()) acceptThreadV4_.join();
    if (acceptThreadV6_.joinable()) acceptThreadV6_.join();

    if (listenTcpV4_ != INVALID_SOCKET) {
        closesocket(listenTcpV4_);
        listenTcpV4_ = INVALID_SOCKET;
    }
    if (listenTcpV6_ != INVALID_SOCKET) {
        closesocket(listenTcpV6_);
        listenTcpV6_ = INVALID_SOCKET;
    }

    for (auto& t : tcpHandshakeThreads_) {
        if (t.joinable()) t.join();
    }
    tcpHandshakeThreads_.clear();

    {
        std::lock_guard<std::mutex> lock(tcpHandshakeMutex_);
        while (!tcpHandshakeQueue_.empty()) {
            if (tcpHandshakeQueue_.front().clientSock != INVALID_SOCKET) {
                closesocket(tcpHandshakeQueue_.front().clientSock);
            }
            tcpHandshakeQueue_.pop_front();
        }
    }

    for (auto& shard : tcpPumpShards_) {
        if (shard.worker.joinable()) shard.worker.join();
        shard.wakeup.Close();
        std::lock_guard<std::mutex> sl(shard.mutex);
        while (!shard.incoming.empty()) {
            auto c = std::move(shard.incoming.front());
            shard.incoming.pop_front();
            if (c) FinalizeTcpPumpConn(*c);
        }
    }

    for (auto& t : udpSetupThreads_) {
        if (t.joinable()) t.join();
    }
    udpSetupThreads_.clear();

    if (udpIoThread_.joinable()) udpIoThread_.join();
    if (gcThread_.joinable()) gcThread_.join();
    udpWakeup_.Close();

    {
        std::vector<std::shared_ptr<UdpSession>> sessions;
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            sessions.reserve(udpSessions_.size() + udpRetiredSessions_.size());
            for (auto& [_, sp] : udpSessions_) sessions.push_back(sp);
            for (auto& sp : udpRetiredSessions_) sessions.push_back(std::move(sp));
            udpSessions_.clear();
            udpSetupQueue_.clear();
            udpRetiredSessions_.clear();
            udpPortGrace_.clear();
        }
        for (auto& sp : sessions) CloseUdpSessionSockets(sp);
    }

    {
        std::lock_guard<std::mutex> lock(relaySocketsMutex_);
        activeRelaySockets_.clear();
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

    RemoveScopedFirewallRule(false);

    {
        std::unique_lock<std::shared_mutex> l1(tcpNatMutex_);
        tcpNatMap_.clear();
        tcpPortRefV4_.fill(0);
        tcpPortRefV6_.fill(0);
    }
    udpPortRefV4_.fill(0);
    udpPortRefV6_.fill(0);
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
        std::unique_lock<std::shared_mutex> l3(attributionMutex_);
        relayAttributionMap_.clear();
    }
    {
        std::lock_guard<std::mutex> l4(pidCacheMutex_);
        pidCache_.clear();
    }
    {
        std::lock_guard<std::mutex> sl(statusMutex_);
        unhealthyGroupIds_.clear();
        unhealthyPorts_.clear();
        customPortFailCounts_.clear();
        hasUnhealthyCustomPorts_.store(false, std::memory_order_release);
    }
    {
        std::lock_guard<std::mutex> tl(telemetryMutex_);
        for (auto& [_, v] : ruleTelemetry_) v.activeFlows = 0;
        for (auto& [_, v] : groupTelemetry_) v.activeFlows = 0;
    }

    tcpRelayPortV4_.store(0, std::memory_order_release);
    tcpRelayPortV6_.store(0, std::memory_order_release);
    ipv6RelayActive_.store(false, std::memory_order_relaxed);
    activeTcpFlows_.store(0, std::memory_order_relaxed);
    activeUdpSessions_.store(0, std::memory_order_relaxed);
    running_.store(false, std::memory_order_release);
}

void ProcessProxyEngine::SupervisorLoop() {
    static constexpr int kBackoffStepsSec[4] = { 1, 2, 5, 10 };
    int backoffIdx = 0;
    auto lastHealthCheck = std::chrono::steady_clock::now();
    RefreshCachedDriverStatus();
    auto lastDriverRefresh = std::chrono::steady_clock::now();

    while (!destroying_.load(std::memory_order_acquire)) {
        int waitSec = waitingForAdapter_.load(std::memory_order_acquire)
            ? kBackoffStepsSec[std::clamp(backoffIdx, 0, 3)]
            : 5;

        {
            std::unique_lock<std::mutex> lock(supervisorMutex_);
            supervisorCv_.wait_for(lock, std::chrono::seconds(waitSec), [this]() {
                return destroying_.load(std::memory_order_acquire) ||
                       rebindRequested_.load(std::memory_order_acquire) ||
                       filterUpdateRequested_.load(std::memory_order_acquire) ||
                       healthProbeRequested_.load(std::memory_order_acquire);
            });
        }
        if (destroying_.load(std::memory_order_acquire)) break;

        auto loopNow = std::chrono::steady_clock::now();
        if ((loopNow - lastDriverRefresh) >= std::chrono::seconds(5)) {
            RefreshCachedDriverStatus();
            lastDriverRefresh = loopNow;
        }

        if (filterUpdateRequested_.exchange(false, std::memory_order_acq_rel)) {
            std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);
            if (running_.load(std::memory_order_relaxed) &&
                !destroying_.load(std::memory_order_acquire) &&
                !stopRequested_.load(std::memory_order_acquire) &&
                ndis_.IsOpen()) {
                PushStaticFilterTableNow();
            }
        }

        if (rebindRequested_.exchange(false, std::memory_order_acq_rel)) {
            std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);
            bool wantRun = false;
            {
                std::lock_guard<std::mutex> cl(configMutex_);
                wantRun = config_.enabled;
            }
            if (wantRun && !destroying_.load(std::memory_order_acquire) &&
                !stopRequested_.load(std::memory_order_acquire)) {
                Logger::Info("ProcessProxy", "Network adapter topology changed; rebinding active physical adapters.");
                if (running_.load(std::memory_order_relaxed)) StopLocked();
                if (StartLocked()) backoffIdx = 0;
                else backoffIdx = std::min(backoffIdx + 1, 3);
            }
            continue;
        }

        if (waitingForAdapter_.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);
            bool wantRun = false;
            {
                std::lock_guard<std::mutex> cl(configMutex_);
                wantRun = config_.enabled;
            }
            if (!wantRun || destroying_.load(std::memory_order_acquire) ||
                !waitingForAdapter_.load(std::memory_order_acquire)) {
                waitingForAdapter_.store(false, std::memory_order_release);
                backoffIdx = 0;
                continue;
            }
            if (!running_.load(std::memory_order_relaxed)) {
                if (StartLocked()) {
                    Logger::Info("ProcessProxy", "Recovered from WaitingForAdapter; engine is now active.");
                    backoffIdx = 0;
                } else {
                    backoffIdx = std::min(backoffIdx + 1, 3);
                }
            }
            continue;
        }

        bool explicitProbe = healthProbeRequested_.exchange(false, std::memory_order_acq_rel);
        auto now = std::chrono::steady_clock::now();
        int probeIntervalSec = (gatewayHealthy_.load(std::memory_order_acquire) && !hasUnhealthyCustomPorts_.load(std::memory_order_acquire)) ? 15 : 5;
        if (running_.load(std::memory_order_acquire) &&
            (explicitProbe || (now - lastHealthCheck) >= std::chrono::seconds(probeIntervalSec))) {
            lastHealthCheck = now;
            RefreshGatewayCorePids();
            RunHealthProbeAsyncSafe();
        }
    }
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

void ProcessProxyEngine::MaintenanceGcLoop() {
    while (!stopRequested_.load(std::memory_order_relaxed)) {
        {
            std::unique_lock<std::mutex> lock(gcSleepMutex_);
            gcSleepCv_.wait_for(lock, std::chrono::seconds(2), [this]() {
                return stopRequested_.load(std::memory_order_relaxed);
            });
        }
        if (stopRequested_.load(std::memory_order_relaxed)) break;

        auto now = std::chrono::steady_clock::now();

        bool shouldShrinkPassAllFilter = false;
        {
            std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
            for (auto it = tcpNatMap_.begin(); it != tcpNatMap_.end();) {
                auto age = now - it->second.lastActivity;
                if ((it->second.closing && age > std::chrono::seconds(15)) ||
                    (!it->second.accepted && age > std::chrono::seconds(25))) {
                    bool v6 = it->first.isIpv6;
                    uint16_t cp = it->first.localPort;
                    it = tcpNatMap_.erase(it);
                    DecPortRefLocked(false, v6, cp);
                } else {
                    ++it;
                }
            }
            if (passAllFilterPendingShrink_.load(std::memory_order_acquire) && tcpNatMap_.empty()) {
                shouldShrinkPassAllFilter = true;
            }
        }
        if (shouldShrinkPassAllFilter) {
            filterUpdateRequested_.store(true, std::memory_order_release);
            WakeSupervisor();
        }

        std::vector<std::shared_ptr<UdpSession>> expiredUdp;
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            for (auto it = udpSessions_.begin(); it != udpSessions_.end();) {
                bool stale = false;
                {
                    std::lock_guard<std::mutex> ioLock(it->second->ioMutex);
                    stale = it->second->failed || (now - it->second->lastActivity) > std::chrono::seconds(60);
                }
                if (stale) {
                    bool v6 = it->first.isIpv6;
                    uint16_t cp = it->first.localPort;
                    expiredUdp.push_back(it->second);
                    it = udpSessions_.erase(it);
                    DecPortRefLocked(true, v6, cp);
                } else {
                    ++it;
                }
            }
            for (auto git = udpPortGrace_.begin(); git != udpPortGrace_.end();) {
                if (now >= git->second) {
                    bool v6 = (git->first & 0x10000u) != 0;
                    uint16_t port = static_cast<uint16_t>(git->first & 0xFFFFu);
                    git = udpPortGrace_.erase(git);
                    auto& refArr = v6 ? udpPortRefV6_ : udpPortRefV4_;
                    if (refArr[port] == 0) {
                        uint8_t bit = v6 ? 2u : 1u;
                        redirectedUdpPorts_[port].fetch_and(static_cast<uint8_t>(~bit), std::memory_order_release);
                    }
                } else {
                    ++git;
                }
            }
            activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
        }
        for (auto& sp : expiredUdp) RequestCloseUdpSession(sp);

        {
            std::unique_lock<std::shared_mutex> lock(attributionMutex_);
            for (auto it = relayAttributionMap_.begin(); it != relayAttributionMap_.end();) {
                if (it->second.closing && now >= it->second.expireAt) {
                    it = relayAttributionMap_.erase(it);
                } else {
                    ++it;
                }
            }
        }

        {
            auto procCutoff = now - std::chrono::seconds(120);
            std::unique_lock<std::shared_mutex> lock(processTreeMutex_);
            for (auto it = processTree_.begin(); it != processTree_.end();) {
                if (!it->second.alive && it->second.exitedAt < procCutoff) it = processTree_.erase(it);
                else ++it;
            }
        }
        {
            std::unique_lock<std::shared_mutex> lock(dnsCacheMutex_);
            for (auto it = dnsCache_.begin(); it != dnsCache_.end();) {
                if (it->second.expireAt <= now) it = dnsCache_.erase(it);
                else ++it;
            }
        }
    }
}

ProcessProxyPortProbeResult ProcessProxyEngine::ProbeGatewayPort(
    const std::string& host,
    int port,
    const std::string& user,
    const std::string& pass,
    int timeoutMs) {
    return socks5::ProbeGatewayPort(host, port, user, pass, timeoutMs);
}

} // namespace tl
