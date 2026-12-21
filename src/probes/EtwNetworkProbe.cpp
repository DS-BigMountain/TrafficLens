#include "EtwNetworkProbe.h"
#include "../core/Logger.h"
#include "../services/LanDeviceService.h"
#include "../services/Localization.h"
#include "../services/ProcessPathService.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <algorithm>
#include <cstring>
#include <vector>

namespace tl {

namespace {

constexpr wchar_t kPrivateSessionName[] = L"TrafficLens_NetTrace_Session";

// 私有系统追踪会话独立 GUID（绝不复用系统单例 NT Kernel Logger 控制 GUID）
static constexpr GUID kPrivateSessionGuid = {
    0x4b9e2a11, 0x7c35, 0x48e0, { 0x91, 0xe4, 0x7f, 0x12, 0xd3, 0xc0, 0x88, 0xa1 }
};

// TcpIp MOF Provider: {9a280ac0-c8e0-11d1-84e2-00c04fb998a2}
static constexpr GUID kTcpIpGuid = {
    0x9a280ac0, 0xc8e0, 0x11d1, { 0x84, 0xe2, 0x00, 0xc0, 0x4f, 0xb9, 0x98, 0xa2 }
};

// UdpIp MOF Provider: {bf3a50c5-a9c9-4988-a005-2df0b7c80f80}
static constexpr GUID kUdpIpGuid = {
    0xbf3a50c5, 0xa9c9, 0x4988, { 0xa0, 0x05, 0x2d, 0xf0, 0xb7, 0xc8, 0x0f, 0x80 }
};

#pragma pack(push, 1)
struct KernelNetV4Payload {
    uint32_t pid;
    uint32_t size;
    uint32_t daddr;
    uint32_t saddr;
    uint16_t dport;
    uint16_t sport;
};

struct KernelNetV6Payload {
    uint32_t pid;
    uint32_t size;
    uint8_t daddr[16];
    uint8_t saddr[16];
    uint16_t dport;
    uint16_t sport;
};
#pragma pack(pop)

bool IsLoopbackV4(uint32_t addrNetOrder) {
    return (addrNetOrder & 0xFFu) == 127u;
}

bool IsLoopbackV6(const uint8_t addr[16]) {
    for (int i = 0; i < 15; ++i) {
        if (addr[i] != 0) return false;
    }
    return addr[15] == 1;
}

std::string FormatBinaryIp(const std::array<uint8_t, 16>& bytes, bool isIpv6) {
    if (!isIpv6) {
        char buf[INET_ADDRSTRLEN]{};
        IN_ADDR addr{};
        std::memcpy(&addr, bytes.data(), 4);
        if (inet_ntop(AF_INET, &addr, buf, sizeof(buf))) return buf;
        return {};
    } else {
        char buf[INET6_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET6, bytes.data(), buf, sizeof(buf))) return buf;
        return {};
    }
}

} // namespace

EtwNetworkProbe::EtwNetworkProbe(DualDeduplicator& deduplicator, SnapshotCallback callback)
    : deduplicator_(deduplicator),
      callback_(std::move(callback)),
      ring_(kRingCapacity) {
    health_.state = ProbeHealthState::Disabled;
    health_.statusKey = "Status.Disabled";
    statusText_ = Localization::T("Status.Disabled");
}

EtwNetworkProbe::~EtwNetworkProbe() {
    Stop();
}

bool EtwNetworkProbe::IsAdministrator() {
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    PSID adminGroup = nullptr;
    if (!AllocateAndInitializeSid(
            &ntAuthority, 2,
            SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS,
            0, 0, 0, 0, 0, 0,
            &adminGroup)) {
        return false;
    }
    BOOL isMember = FALSE;
    CheckTokenMembership(nullptr, adminGroup, &isMember);
    FreeSid(adminGroup);
    return isMember == TRUE;
}

std::string EtwNetworkProbe::StatusText() const {
    std::lock_guard<std::mutex> lock(statusMutex_);
    return statusText_;
}

ProbeHealth EtwNetworkProbe::Health() const {
    std::lock_guard<std::mutex> lock(statusMutex_);
    return health_;
}

void EtwNetworkProbe::SetHealth(ProbeHealth h) {
    std::string formatted;
    if (h.statusKey == "Probe.Etw.Running") {
        formatted = Localization::F1(h.statusKey, std::to_string(h.activeFlows));
    } else if (h.statusKey == "Probe.Etw.StartFailed") {
        formatted = Localization::F1(h.statusKey, h.statusDetail);
    } else if (!h.statusKey.empty()) {
        formatted = Localization::T(h.statusKey);
    } else {
        formatted = h.statusDetail;
    }
    std::lock_guard<std::mutex> lock(statusMutex_);
    health_ = std::move(h);
    statusText_ = std::move(formatted);
}

void EtwNetworkProbe::PublishHealthSnapshot() {
    if (!callback_) return;
    ProbeSnapshot snap;
    snap.source = "etw";
    snap.health = Health();
    snap.connected = (snap.health.state == ProbeHealthState::Connected);
    snap.status = StatusText();
    callback_(std::move(snap));
}

void EtwNetworkProbe::Start() {
    if (running_.load()) return;

    if (!IsAdministrator()) {
        ProbeHealth h;
        h.state = ProbeHealthState::PermissionDenied;
        h.statusKey = "Probe.Etw.NeedAdmin";
        SetHealth(std::move(h));
        PublishHealthSnapshot();
        Logger::Warn("EtwNetworkProbe", "ETW start skipped: Administrator privilege required.");
        return;
    }

    stopRequested_.store(false);
    sessionActive_.store(false);
    ringWrite_.store(0, std::memory_order_relaxed);
    ringRead_.store(0, std::memory_order_relaxed);
    ringDropped_.store(0, std::memory_order_relaxed);
    kernelEventsLost_.store(0, std::memory_order_relaxed);
    recentCumulative_.clear();

    ProbeHealth h;
    h.state = ProbeHealthState::Connecting;
    h.statusKey = "Probe.Etw.Starting";
    SetHealth(std::move(h));

    running_.store(true);
    traceThread_ = std::thread([this]() { RunSessionWatchdog(); });
    emitThread_ = std::thread([this]() { EmitLoop(); });
    Logger::Info("EtwNetworkProbe", "EtwNetworkProbe started (private system logger mode).");
}

void EtwNetworkProbe::StopCurrentSessionLocked() {
    uint64_t th = traceHandle_.exchange(0);
    if (th != 0 && th != INVALID_PROCESSTRACE_HANDLE) {
        CloseTrace(static_cast<TRACEHANDLE>(th));
    }

    uint64_t sh = sessionHandle_.exchange(0);
    if (sh != 0) {
        size_t propSize = sizeof(EVENT_TRACE_PROPERTIES) + (wcslen(kPrivateSessionName) + 1) * sizeof(wchar_t);
        std::vector<uint8_t> buf(propSize, 0);
        auto* props = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data());
        props->Wnode.BufferSize = static_cast<ULONG>(propSize);
        props->Wnode.Guid = kPrivateSessionGuid;
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        ControlTraceW(static_cast<TRACEHANDLE>(sh), kPrivateSessionName, props, EVENT_TRACE_CONTROL_STOP);
    }
    sessionActive_.store(false);
}

void EtwNetworkProbe::Stop() {
    if (!running_.load() && !traceThread_.joinable() && !emitThread_.joinable()) return;
    stopRequested_.store(true);
    sleepCv_.notify_all();

    {
        std::lock_guard<std::mutex> lock(lifecycleMutex_);
        StopCurrentSessionLocked();
    }

    if (traceThread_.joinable()) traceThread_.join();
    if (emitThread_.joinable()) emitThread_.join();
    running_.store(false);

    ProbeHealth h;
    h.state = ProbeHealthState::Disabled;
    h.statusKey = "Probe.Etw.Stopped";
    SetHealth(std::move(h));
    Logger::Info("EtwNetworkProbe", "EtwNetworkProbe stopped.");
}

void EtwNetworkProbe::PushRawEvent(const RawNetEvent& ev) noexcept {
    uint64_t w = ringWrite_.load(std::memory_order_relaxed);
    uint64_t r = ringRead_.load(std::memory_order_acquire);
    if (w - r >= kRingCapacity) {
        ringDropped_.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    ring_[static_cast<size_t>(w & kRingMask)] = ev;
    ringWrite_.store(w + 1, std::memory_order_release);
}

void WINAPI EtwNetworkProbe::StaticEventCallback(void* rawRec) {
    auto* rec = static_cast<EVENT_RECORD*>(rawRec);
    if (!rec || !rec->UserContext || !rec->UserData) return;
    auto* self = static_cast<EtwNetworkProbe*>(rec->UserContext);
    if (self->stopRequested_.load(std::memory_order_relaxed)) return;

    const GUID& prov = rec->EventHeader.ProviderId;
    uint8_t isUdp = 0;
    if (IsEqualGUID(prov, kTcpIpGuid)) isUdp = 0;
    else if (IsEqualGUID(prov, kUdpIpGuid)) isUdp = 1;
    else return;

    uint8_t op = rec->EventHeader.EventDescriptor.Opcode;
    // IPv4: Send=10, Recv=11; IPv6: Send=26, Recv=27
    if (op == 10 || op == 11) {
        if (rec->UserDataLength < sizeof(KernelNetV4Payload)) return;
        const auto* p = static_cast<const KernelNetV4Payload*>(rec->UserData);
        if (p->size == 0 || p->daddr == 0 || IsLoopbackV4(p->daddr)) return;
        RawNetEvent ev{};
        ev.pid = p->pid != 0 ? p->pid : rec->EventHeader.ProcessId;
        ev.size = p->size;
        std::memcpy(ev.destIp.data(), &p->daddr, 4);
        ev.destPort = ntohs(p->dport);
        ev.localPort = ntohs(p->sport);
        ev.flags = static_cast<uint8_t>((isUdp << 1) | ((op == 10) ? 4 : 0));
        self->PushRawEvent(ev);
    } else if (op == 26 || op == 27) {
        if (rec->UserDataLength < sizeof(KernelNetV6Payload)) return;
        const auto* p = static_cast<const KernelNetV6Payload*>(rec->UserData);
        if (p->size == 0 || IsLoopbackV6(p->daddr)) return;
        RawNetEvent ev{};
        ev.pid = p->pid != 0 ? p->pid : rec->EventHeader.ProcessId;
        ev.size = p->size;
        std::memcpy(ev.destIp.data(), p->daddr, 16);
        ev.destPort = ntohs(p->dport);
        ev.localPort = ntohs(p->sport);
        ev.flags = static_cast<uint8_t>(1u | (isUdp << 1) | ((op == 26) ? 4 : 0));
        self->PushRawEvent(ev);
    }
}

std::string EtwNetworkProbe::ResolveProcessName(uint32_t pid) {
    if (pid == 0 || pid == 4) return "System";

    auto now = std::chrono::steady_clock::now();
    auto it = procCache_.find(pid);
    if (it != procCache_.end() && it->second.expireAt > now) {
        return it->second.name;
    }

    std::string resolved = ProcessPathService::QueryPidProcessName(pid);
    if (procCache_.size() > 2048) procCache_.clear();
    procCache_[pid] = { resolved, now + std::chrono::seconds(60) };
    return resolved;
}

void EtwNetworkProbe::QueryKernelLostEvents() {
    uint64_t sh = sessionHandle_.load(std::memory_order_relaxed);
    if (sh == 0) return;
    size_t propSize = sizeof(EVENT_TRACE_PROPERTIES) + (wcslen(kPrivateSessionName) + 1) * sizeof(wchar_t);
    std::vector<uint8_t> buf(propSize, 0);
    auto* props = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data());
    props->Wnode.BufferSize = static_cast<ULONG>(propSize);
    props->Wnode.Guid = kPrivateSessionGuid;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    if (ControlTraceW(static_cast<TRACEHANDLE>(sh), kPrivateSessionName, props, EVENT_TRACE_CONTROL_QUERY) == ERROR_SUCCESS) {
        kernelEventsLost_.store(props->EventsLost, std::memory_order_relaxed);
    }
}

bool EtwNetworkProbe::RunSingleSessionOnce() {
    size_t propSize = sizeof(EVENT_TRACE_PROPERTIES) + (wcslen(kPrivateSessionName) + 1) * sizeof(wchar_t);
    std::vector<uint8_t> propBuf(propSize, 0);
    auto initProps = [&]() {
        std::fill(propBuf.begin(), propBuf.end(), uint8_t{ 0 });
        auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propBuf.data());
        p->Wnode.BufferSize = static_cast<ULONG>(propSize);
        p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p->Wnode.ClientContext = 1;
        p->Wnode.Guid = kPrivateSessionGuid;
        p->BufferSize = 64;
        p->MinimumBuffers = 8;
        p->MaximumBuffers = 64;
        p->EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP;
        p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        return p;
    };

    // 仅清理可能由自身上次异常崩溃残留的私有会话，绝不影响系统 NT Kernel Logger
    {
        auto* stopProps = initProps();
        ControlTraceW(0, kPrivateSessionName, stopProps, EVENT_TRACE_CONTROL_STOP);
    }

    TRACEHANDLE hSession = 0;
    TRACEHANDLE hTrace = INVALID_PROCESSTRACE_HANDLE;
    {
        std::lock_guard<std::mutex> lock(lifecycleMutex_);
        if (stopRequested_.load()) return false;

        auto* props = initProps();
        ULONG status = StartTraceW(&hSession, kPrivateSessionName, props);
        if (status != ERROR_SUCCESS) {
            ProbeHealth h;
            h.state = ProbeHealthState::Error;
            h.statusKey = "Probe.Etw.StartFailed";
            h.statusDetail = std::to_string(status);
            SetHealth(std::move(h));
            PublishHealthSnapshot();
            Logger::Error("EtwNetworkProbe", "StartTraceW failed with error " + std::to_string(status));
            return false;
        }
        sessionHandle_.store(static_cast<uint64_t>(hSession));

        EVENT_TRACE_LOGFILEW logFile{};
        logFile.LoggerName = const_cast<LPWSTR>(kPrivateSessionName);
        logFile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logFile.EventRecordCallback = reinterpret_cast<PEVENT_RECORD_CALLBACK>(&EtwNetworkProbe::StaticEventCallback);
        logFile.Context = this;

        hTrace = OpenTraceW(&logFile);
        if (hTrace == INVALID_PROCESSTRACE_HANDLE) {
            DWORD err = GetLastError();
            StopCurrentSessionLocked();
            ProbeHealth h;
            h.state = ProbeHealthState::Error;
            h.statusKey = "Probe.Etw.StartFailed";
            h.statusDetail = std::to_string(err);
            SetHealth(std::move(h));
            PublishHealthSnapshot();
            Logger::Error("EtwNetworkProbe", "OpenTraceW failed with error " + std::to_string(err));
            return false;
        }
        traceHandle_.store(static_cast<uint64_t>(hTrace));
        sessionActive_.store(true);
    }

    ProbeHealth h;
    h.state = ProbeHealthState::Connected;
    h.endpointLabel = "Private ETW";
    h.statusKey = "Probe.Etw.Running";
    h.lastSuccessEpochMs = CurrentUtcEpochMillis();
    SetHealth(std::move(h));

    ProcessTrace(&hTrace, 1, nullptr, nullptr);

    {
        std::lock_guard<std::mutex> lock(lifecycleMutex_);
        StopCurrentSessionLocked();
    }
    return true;
}

void EtwNetworkProbe::RunSessionWatchdog() {
    int backoffSec = 1;
    while (!stopRequested_.load()) {
        auto startTime = std::chrono::steady_clock::now();
        bool started = RunSingleSessionOnce();
        if (stopRequested_.load()) break;

        auto ranFor = std::chrono::steady_clock::now() - startTime;
        if (started && ranFor > std::chrono::seconds(15)) {
            backoffSec = 1;
        } else {
            backoffSec = std::min(10, backoffSec * 2);
        }

        Logger::Warn("EtwNetworkProbe", "ETW session exited unexpectedly; reconnecting in " + std::to_string(backoffSec) + "s.");
        ProbeHealth h;
        h.state = ProbeHealthState::Degraded;
        h.statusKey = "Probe.Etw.Reconnecting";
        h.droppedEvents = DroppedEvents();
        SetHealth(std::move(h));
        PublishHealthSnapshot();

        std::unique_lock<std::mutex> lock(sleepMutex_);
        sleepCv_.wait_for(lock, std::chrono::seconds(backoffSec), [this]() { return stopRequested_.load(); });
    }
}

void EtwNetworkProbe::EmitLoop() {
    auto lastEmit = std::chrono::steady_clock::now();
    std::unordered_map<BinaryFlowKey, BytePair, BinaryFlowKeyHash> window;
    window.reserve(512);
    int tickCounter = 0;

    while (!stopRequested_.load()) {
        {
            std::unique_lock<std::mutex> lock(sleepMutex_);
            sleepCv_.wait_for(lock, std::chrono::milliseconds(250), [this]() { return stopRequested_.load(); });
        }
        if (stopRequested_.load()) break;

        // 每次 250ms 批量清空无锁环形队列，防止高吞吐写满丢包
        uint64_t r = ringRead_.load(std::memory_order_relaxed);
        uint64_t w = ringWrite_.load(std::memory_order_acquire);
        while (r < w) {
            const RawNetEvent& ev = ring_[static_cast<size_t>(r & kRingMask)];
            bool isUdpEv = ((ev.flags >> 1) & 1u) != 0;
            if (deduplicator_.ShouldExcludeRedirectedLocalPort(isUdpEv, ev.localPort)) {
                ++r;
                continue;
            }
            BinaryFlowKey k{};
            k.pid = ev.pid;
            k.destIp = ev.destIp;
            k.destPort = ev.destPort;
            // 仅当本机端口像服务/代理监听端（非临时高位端口，或明显小于对端临时端口）时保留以识别局域网入站
            bool looksInboundPort = (ev.localPort > 0 && ev.localPort < 49152 && (ev.destPort >= 49152 || ev.localPort <= 10000));
            k.localPort = looksInboundPort ? ev.localPort : 0;
            k.isIpv6 = ev.flags & 1u;
            k.isUdp = isUdpEv ? 1u : 0u;
            bool isSend = (ev.flags & 4u) != 0;
            auto& pair = window[k];
            if (isSend) pair.up += static_cast<int64_t>(ev.size);
            else pair.down += static_cast<int64_t>(ev.size);
            ++r;
        }
        ringRead_.store(r, std::memory_order_release);

        auto nowSteady = std::chrono::steady_clock::now();
        double elapsedSec = std::chrono::duration<double>(nowSteady - lastEmit).count();
        if (elapsedSec < 0.95) continue;
        lastEmit = nowSteady;

        if (!sessionActive_.load()) {
            window.clear();
            continue;
        }

        if (++tickCounter % 5 == 0) {
            QueryKernelLostEvents();
            deduplicator_.RefreshTunAdaptersIfStale();
        }

        int64_t nowEpochSec = CurrentUtcEpochSeconds();
        int64_t hourEpoch = FloorToHourEpoch(nowEpochSec);
        std::string hourBucket = LocalHourBucketFromEpoch(hourEpoch);

        ProbeSnapshot snap;
        snap.source = "etw";
        snap.connected = true;

        int64_t totalDown = 0, totalUp = 0;
        int64_t rawDown = 0, rawUp = 0;
        int64_t excludedBytes = 0;

        for (const auto& [k, val] : window) {
            if (val.up <= 0 && val.down <= 0) continue;
            rawUp += val.up;
            rawDown += val.down;

            std::string procName = ResolveProcessName(k.pid);
            if (deduplicator_.ShouldExcludeEtwFlow(k.pid, procName, k.destIp, k.isIpv6 != 0, k.destPort)) {
                excludedBytes += val.up + val.down;
                continue;
            }

            std::string ipText = LanDeviceService::NormalizeIp(FormatBinaryIp(k.destIp, k.isIpv6 != 0));
            if (ipText.empty()) continue;

            totalUp += val.up;
            totalDown += val.down;

            bool isPrivatePeer = DualDeduplicator::IsPrivateOrMulticastIp(k.destIp, k.isIpv6 != 0);
            ClientKind peerKind = isPrivatePeer ? LanDeviceService::ClassifyClient(ipText) : ClientKind::Local;
            bool isRemoteClientInbound = (peerKind == ClientKind::Hotspot) ||
                (peerKind == ClientKind::Lan && k.localPort > 0);
            std::string srcIpStr = isRemoteClientInbound ? ipText : "127.0.0.1";
            int inPort = isRemoteClientInbound ? static_cast<int>(k.localPort) : 0;
            int cKindInt = isRemoteClientInbound ? static_cast<int>(peerKind) : 0;

            const char* protoStr = k.isUdp ? "UDP" : "TCP";
            TrafficDelta td;
            td.hourEpoch = hourEpoch;
            td.hourBucket = hourBucket;
            td.source = "etw";
            td.trafficType = "SYSTEM";
            td.process = procName;
            td.host = ipText;
            td.destIp = ipText;
            td.destPort = static_cast<int>(k.destPort);
            td.protocol = protoStr;
            td.rule = "ETW-Kernel";
            td.outbound = "SYSTEM";
            td.sourceIp = srcIpStr;
            td.inboundPort = inPort;
            td.inboundType = "ETW";
            td.uploadBytes = val.up;
            td.downloadBytes = val.down;
            snap.deltas.push_back(std::move(td));

            auto& cum = recentCumulative_[k];
            if (cum.startedEpochSec == 0) cum.startedEpochSec = nowEpochSec;
            cum.up += val.up;
            cum.down += val.down;
            cum.lastSeen = nowSteady;

            LiveConnectionRow lr;
            lr.source = "etw";
            lr.trafficType = "SYSTEM";
            lr.process = std::move(procName);
            lr.host = ipText;
            lr.destIp = std::move(ipText);
            lr.destPort = static_cast<int>(k.destPort);
            lr.sourceIp = std::move(srcIpStr);
            lr.inboundPort = inPort;
            lr.inboundType = "ETW";
            lr.clientKind = cKindInt;
            lr.protocol = protoStr;
            lr.rule = "ETW-Kernel";
            lr.outbound = "SYSTEM";
            lr.chainSummary = "SYSTEM";
            lr.startedEpochSec = cum.startedEpochSec;
            lr.uploadBytes = cum.up;
            lr.downloadBytes = cum.down;
            lr.uploadRateBps = static_cast<int64_t>(static_cast<double>(val.up) / elapsedSec);
            lr.downloadRateBps = static_cast<int64_t>(static_cast<double>(val.down) / elapsedSec);
            snap.liveConnections.push_back(std::move(lr));
        }
        window.clear();

        if (recentCumulative_.size() > 600) {
            auto cutoff = nowSteady - std::chrono::seconds(30);
            for (auto it = recentCumulative_.begin(); it != recentCumulative_.end();) {
                if (it->second.lastSeen < cutoff) it = recentCumulative_.erase(it);
                else ++it;
            }
        }

        ProbeHealth h;
        h.state = ProbeHealthState::Connected;
        h.endpointLabel = "Private ETW";
        h.statusKey = "Probe.Etw.Running";
        h.activeFlows = static_cast<int>(snap.liveConnections.size());
        h.droppedEvents = DroppedEvents();
        h.lastSuccessEpochMs = CurrentUtcEpochMillis();
        SetHealth(h);

        snap.health = std::move(h);
        snap.status = StatusText();
        snap.systemDownBps = static_cast<int64_t>(static_cast<double>(totalDown) / elapsedSec);
        snap.systemUpBps = static_cast<int64_t>(static_cast<double>(totalUp) / elapsedSec);
        snap.rawEtwDownBps = static_cast<int64_t>(static_cast<double>(rawDown) / elapsedSec);
        snap.rawEtwUpBps = static_cast<int64_t>(static_cast<double>(rawUp) / elapsedSec);
        snap.excludedEtwBytes = excludedBytes;
        snap.liveDownloadBps = snap.systemDownBps;
        snap.liveUploadBps = snap.systemUpBps;
        if (callback_) callback_(std::move(snap));
    }
}

} // namespace tl
