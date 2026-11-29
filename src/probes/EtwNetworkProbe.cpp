#include "EtwNetworkProbe.h"
#include "../services/ProcessPathService.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <cstring>
#include <vector>

namespace tl {

namespace {

// NT Kernel Logger 控制 GUID: {9e814aad-3204-11d2-9a82-006008a86939}
static constexpr GUID kSystemTraceControlGuid = {
    0x9e814aad, 0x3204, 0x11d2, { 0x9a, 0x82, 0x00, 0x60, 0x08, 0xa8, 0x69, 0x39 }
};

// NT Kernel Logger 网络事件 MOF Provider GUIDs
// TcpIp: {9a280ac0-c8e0-11d1-84e2-00c04fb998a2}
static constexpr GUID kTcpIpGuid = {
    0x9a280ac0, 0xc8e0, 0x11d1, { 0x84, 0xe2, 0x00, 0xc0, 0x4f, 0xb9, 0x98, 0xa2 }
};

// UdpIp: {bf3a50c5-a9c9-4988-a005-2df0b7c80f80}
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
    uint8_t firstOctet = static_cast<uint8_t>(addrNetOrder & 0xFF);
    return firstOctet == 127;
}

bool IsLoopbackV6(const uint8_t addr[16]) {
    for (int i = 0; i < 15; ++i) {
        if (addr[i] != 0) return false;
    }
    return addr[15] == 1;
}

} // namespace

EtwNetworkProbe::EtwNetworkProbe(SnapshotCallback callback)
    : callback_(std::move(callback)) {}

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

void EtwNetworkProbe::SetStatus(std::string s) {
    std::lock_guard<std::mutex> lock(statusMutex_);
    statusText_ = std::move(s);
}

void EtwNetworkProbe::Start() {
    if (running_.load()) return;

    if (!IsAdministrator()) {
        SetStatus("需要管理员权限方可启用 Windows ETW 系统探针");
        if (callback_) {
            ProbeSnapshot snap;
            snap.source = "etw";
            snap.connected = false;
            snap.status = StatusText();
            callback_(std::move(snap));
        }
        return;
    }

    stopRequested_.store(false);
    {
        std::lock_guard<std::mutex> lock(windowMutex_);
        window_.clear();
        recentCumulative_.clear();
    }
    running_.store(true);
    SetStatus("正在启动 Windows ETW 内核网络探针...");

    traceThread_ = std::thread([this]() { RunSession(); });
    emitThread_ = std::thread([this]() { EmitLoop(); });
}

void EtwNetworkProbe::Stop() {
    if (!running_.load() && !traceThread_.joinable() && !emitThread_.joinable()) return;
    stopRequested_.store(true);
    sleepCv_.notify_all();

    {
        std::lock_guard<std::mutex> lock(lifecycleMutex_);
        uint64_t th = traceHandle_.exchange(0);
        if (th != 0 && th != INVALID_PROCESSTRACE_HANDLE) {
            CloseTrace(static_cast<TRACEHANDLE>(th));
        }

        uint64_t sh = sessionHandle_.exchange(0);
        if (sh != 0) {
            size_t propSize = sizeof(EVENT_TRACE_PROPERTIES) + (wcslen(KERNEL_LOGGER_NAMEW) + 1) * sizeof(wchar_t);
            std::vector<uint8_t> buf(propSize, 0);
            auto* props = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data());
            props->Wnode.BufferSize = static_cast<ULONG>(propSize);
            props->Wnode.Guid = kSystemTraceControlGuid;
            props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
            ControlTraceW(static_cast<TRACEHANDLE>(sh), KERNEL_LOGGER_NAMEW, props, EVENT_TRACE_CONTROL_STOP);
        }
    }

    if (traceThread_.joinable()) traceThread_.join();
    if (emitThread_.joinable()) emitThread_.join();
    running_.store(false);
    SetStatus("已停止");
}

void WINAPI EtwNetworkProbe::StaticEventCallback(void* rawRec) {
    auto* rec = static_cast<EVENT_RECORD*>(rawRec);
    if (!rec || !rec->UserContext || !rec->UserData) return;
    auto* self = static_cast<EtwNetworkProbe*>(rec->UserContext);
    if (self->stopRequested_.load()) return;

    const GUID& prov = rec->EventHeader.ProviderId;
    const char* proto = nullptr;
    if (IsEqualGUID(prov, kTcpIpGuid)) proto = "TCP";
    else if (IsEqualGUID(prov, kUdpIpGuid)) proto = "UDP";
    else return;

    uint8_t op = rec->EventHeader.EventDescriptor.Opcode;
    // IPv4: Send=10, Recv=11; IPv6: Send=26, Recv=27
    if (op == 10 || op == 11) {
        if (rec->UserDataLength < sizeof(KernelNetV4Payload)) return;
        const auto* p = static_cast<const KernelNetV4Payload*>(rec->UserData);
        if (p->size == 0 || p->daddr == 0 || IsLoopbackV4(p->daddr)) return;
        char ipBuf[INET_ADDRSTRLEN]{};
        IN_ADDR addr{};
        addr.S_un.S_addr = p->daddr;
        if (!inet_ntop(AF_INET, &addr, ipBuf, sizeof(ipBuf))) return;
        int dport = static_cast<int>(ntohs(p->dport));
        uint32_t pid = p->pid != 0 ? p->pid : rec->EventHeader.ProcessId;
        self->RecordFlow(pid, ipBuf, dport, proto, p->size, op == 10);
    } else if (op == 26 || op == 27) {
        if (rec->UserDataLength < sizeof(KernelNetV6Payload)) return;
        const auto* p = static_cast<const KernelNetV6Payload*>(rec->UserData);
        if (p->size == 0 || IsLoopbackV6(p->daddr)) return;
        char ipBuf[INET6_ADDRSTRLEN]{};
        if (!inet_ntop(AF_INET6, p->daddr, ipBuf, sizeof(ipBuf))) return;
        int dport = static_cast<int>(ntohs(p->dport));
        uint32_t pid = p->pid != 0 ? p->pid : rec->EventHeader.ProcessId;
        self->RecordFlow(pid, ipBuf, dport, proto, p->size, op == 26);
    }
}

void EtwNetworkProbe::RecordFlow(uint32_t pid, const std::string& destIp, int destPort, const char* protocol, uint32_t size, bool isSend) {
    FlowKey key;
    key.process = ResolveProcessName(pid);
    key.destIp = destIp;
    key.destPort = destPort;
    key.protocol = protocol;

    std::lock_guard<std::mutex> lock(windowMutex_);
    auto& bucket = window_[key];
    if (isSend) bucket.up += static_cast<int64_t>(size);
    else bucket.down += static_cast<int64_t>(size);
}

std::string EtwNetworkProbe::ResolveProcessName(uint32_t pid) {
    if (pid == 0 || pid == 4) return "System";

    auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(cacheMutex_);
        auto it = procCache_.find(pid);
        if (it != procCache_.end() && it->second.expireAt > now) {
            return it->second.name;
        }
    }

    std::string resolved;
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProc) {
        wchar_t pathBuf[MAX_PATH]{};
        DWORD sz = MAX_PATH;
        if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &sz) && sz > 0) {
            std::wstring full(pathBuf, sz);
            size_t slash = full.find_last_of(L"\\/");
            std::wstring fileName = slash != std::wstring::npos ? full.substr(slash + 1) : full;
            resolved = WideToUtf8(fileName);
            ProcessPathService::RememberProcessPath(resolved, full);
        }
        CloseHandle(hProc);
    }
    if (resolved.empty()) resolved = "pid:" + std::to_string(pid);

    {
        std::lock_guard<std::mutex> lock(cacheMutex_);
        if (procCache_.size() > 1024) procCache_.clear();
        procCache_[pid] = { resolved, now + std::chrono::seconds(60) };
    }
    return resolved;
}

void EtwNetworkProbe::RunSession() {
    size_t propSize = sizeof(EVENT_TRACE_PROPERTIES) + (wcslen(KERNEL_LOGGER_NAMEW) + 1) * sizeof(wchar_t);
    std::vector<uint8_t> propBuf(propSize, 0);
    auto* props = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propBuf.data());
    props->Wnode.BufferSize = static_cast<ULONG>(propSize);
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1;
    props->Wnode.Guid = kSystemTraceControlGuid;
    props->EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP;
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    // 尝试停止可能残留的旧会话
    ControlTraceW(0, KERNEL_LOGGER_NAMEW, props, EVENT_TRACE_CONTROL_STOP);

    std::fill(propBuf.begin(), propBuf.end(), uint8_t{ 0 });
    props->Wnode.BufferSize = static_cast<ULONG>(propSize);
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1;
    props->Wnode.Guid = kSystemTraceControlGuid;
    props->EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP;
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    TRACEHANDLE hSession = 0;
    TRACEHANDLE hTrace = INVALID_PROCESSTRACE_HANDLE;
    {
        std::lock_guard<std::mutex> lock(lifecycleMutex_);
        if (stopRequested_.load()) return;

        ULONG status = StartTraceW(&hSession, KERNEL_LOGGER_NAMEW, props);
        if (status != ERROR_SUCCESS) {
            SetStatus("ETW 会话启动失败 (" + std::to_string(status) + ")");
            if (callback_) {
                ProbeSnapshot snap;
                snap.source = "etw";
                snap.connected = false;
                snap.status = StatusText();
                callback_(std::move(snap));
            }
            return;
        }
        sessionHandle_.store(static_cast<uint64_t>(hSession));

        EVENT_TRACE_LOGFILEW logFile{};
        logFile.LoggerName = const_cast<LPWSTR>(KERNEL_LOGGER_NAMEW);
        logFile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logFile.EventRecordCallback = reinterpret_cast<PEVENT_RECORD_CALLBACK>(&EtwNetworkProbe::StaticEventCallback);
        logFile.Context = this;

        hTrace = OpenTraceW(&logFile);
        if (hTrace == INVALID_PROCESSTRACE_HANDLE) {
            DWORD err = GetLastError();
            ControlTraceW(hSession, KERNEL_LOGGER_NAMEW, props, EVENT_TRACE_CONTROL_STOP);
            sessionHandle_.store(0);
            SetStatus("ETW OpenTrace 失败 (" + std::to_string(err) + ")");
            if (callback_) {
                ProbeSnapshot snap;
                snap.source = "etw";
                snap.connected = false;
                snap.status = StatusText();
                callback_(std::move(snap));
            }
            return;
        }
        traceHandle_.store(static_cast<uint64_t>(hTrace));
    }

    SetStatus("ETW 内核网络探针运行中（零驱动）");
    ProcessTrace(&hTrace, 1, nullptr, nullptr);
}

void EtwNetworkProbe::EmitLoop() {
    auto lastEmit = std::chrono::steady_clock::now();
    while (!stopRequested_.load()) {
        {
            std::unique_lock<std::mutex> lock(sleepMutex_);
            sleepCv_.wait_for(lock, std::chrono::seconds(1), [this]() { return stopRequested_.load(); });
        }
        if (stopRequested_.load()) break;

        auto nowSteady = std::chrono::steady_clock::now();
        double elapsedSec = std::max(0.25, std::chrono::duration<double>(nowSteady - lastEmit).count());
        lastEmit = nowSteady;

        std::unordered_map<FlowKey, BytePair, FlowKeyHash> taken;
        {
            std::lock_guard<std::mutex> lock(windowMutex_);
            taken.swap(window_);
        }

        if (sessionHandle_.load() == 0) continue;

        std::string hourBucket = CurrentLocalHourBucket();

        ProbeSnapshot snap;
        snap.source = "etw";
        snap.connected = true;

        int64_t totalDown = 0;
        int64_t totalUp = 0;

        for (const auto& [k, val] : taken) {
            if (val.up <= 0 && val.down <= 0) continue;
            totalUp += val.up;
            totalDown += val.down;

            TrafficDelta td;
            td.hourBucket = hourBucket;
            td.source = "etw";
            td.trafficType = "SYSTEM";
            td.process = k.process;
            td.host = k.destIp;
            td.destIp = k.destIp;
            td.destPort = k.destPort;
            td.protocol = k.protocol;
            td.rule = "ETW-Kernel";
            td.outbound = "SYSTEM";
            td.uploadBytes = val.up;
            td.downloadBytes = val.down;
            snap.deltas.push_back(std::move(td));

            auto& cum = recentCumulative_[k];
            cum.up += val.up;
            cum.down += val.down;
            cum.lastSeen = nowSteady;

            LiveConnectionRow lr;
            lr.source = "etw";
            lr.trafficType = "SYSTEM";
            lr.process = k.process;
            lr.host = k.destIp;
            lr.destIp = k.destIp;
            lr.destPort = k.destPort;
            lr.protocol = k.protocol;
            lr.rule = "ETW-Kernel";
            lr.outbound = "SYSTEM";
            lr.uploadBytes = cum.up;
            lr.downloadBytes = cum.down;
            lr.uploadRateBps = static_cast<int64_t>(static_cast<double>(val.up) / elapsedSec);
            lr.downloadRateBps = static_cast<int64_t>(static_cast<double>(val.down) / elapsedSec);
            snap.liveConnections.push_back(std::move(lr));
        }

        if (recentCumulative_.size() > 500) {
            auto cutoff = nowSteady - std::chrono::seconds(30);
            for (auto it = recentCumulative_.begin(); it != recentCumulative_.end();) {
                if (it->second.lastSeen < cutoff) it = recentCumulative_.erase(it);
                else ++it;
            }
        }

        std::string status = "ETW 内核网络探针运行中 · 活跃流 " + std::to_string(snap.liveConnections.size());
        SetStatus(status);
        snap.status = std::move(status);
        snap.systemDownBps = static_cast<int64_t>(static_cast<double>(totalDown) / elapsedSec);
        snap.systemUpBps = static_cast<int64_t>(static_cast<double>(totalUp) / elapsedSec);
        snap.liveDownloadBps = snap.systemDownBps;
        snap.liveUploadBps = snap.systemUpBps;
        if (callback_) callback_(std::move(snap));
    }
}

} // namespace tl
