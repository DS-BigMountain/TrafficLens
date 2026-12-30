#include "EtwNetworkProbe.h"
#include "../core/Logger.h"
#include "../core/WinPlatform.h"
#include "../services/LanDeviceService.h"
#include "../services/Localization.h"
#include "../services/ProcessPathService.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <algorithm>
#include <cstring>
#include <vector>

namespace tl {

namespace {

constexpr wchar_t kPrivateSessionName[] = L"TrafficLens_NetTrace_Session";
constexpr wchar_t kDnsSessionName[]     = L"TrafficLens_DnsTrace_Session";

// 私有系统追踪会话独立 GUID（绝不复用系统单例 NT Kernel Logger 控制 GUID）
static constexpr GUID kPrivateSessionGuid = {
    0x4b9e2a11, 0x7c35, 0x48e0, { 0x91, 0xe4, 0x7f, 0x12, 0xd3, 0xc0, 0x88, 0xa1 }
};

// 独立用户态 DNS-Client 追踪会话 GUID
static constexpr GUID kDnsSessionGuid = {
    0x8e2c7d41, 0x3b19, 0x4f02, { 0xa5, 0x62, 0x19, 0x8d, 0x4c, 0x07, 0x5b, 0xe3 }
};

// Microsoft-Windows-DNS-Client Provider: {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}
static constexpr GUID kDnsClientProviderGuid = {
    0x1c95126e, 0x7eea, 0x49a9, { 0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d }
};

// Kernel Process MOF Provider: {3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c}
static constexpr GUID kProcessGuid = {
    0x3d6fa8d0, 0xfe05, 0x11d0, { 0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c }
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
    bool allZero15 = true;
    for (int i = 0; i < 15; ++i) {
        if (addr[i] != 0) { allZero15 = false; break; }
    }
    if (allZero15 && (addr[15] == 0 || addr[15] == 1)) return true; // :: or ::1
    static constexpr uint8_t kV4MappedPrefix[12] = { 0,0,0,0,0,0,0,0,0,0,0xFF,0xFF };
    if (std::memcmp(addr, kV4MappedPrefix, 12) == 0) {
        // ::ffff:127.0.0.0/8 or ::ffff:0.0.0.0
        return addr[12] == 127 || (addr[12] == 0 && addr[13] == 0 && addr[14] == 0 && addr[15] == 0);
    }
    return false;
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

bool IsZeroIpBytes(const std::array<uint8_t, 16>& ip, bool isIpv6) {
    size_t n = isIpv6 ? 16 : 4;
    for (size_t i = 0; i < n; ++i) {
        if (ip[i] != 0) return false;
    }
    return true;
}

bool ParseProcessMofEvent(
    const EVENT_RECORD* rec,
    uint32_t& outPid,
    uint32_t& outParentPid,
    std::string& outImageFileName) {
    outPid = 0;
    outParentPid = 0;
    outImageFileName.clear();
    if (!rec || !rec->UserData || rec->UserDataLength < 8) return false;

    const auto* data = static_cast<const uint8_t*>(rec->UserData);
    const size_t len = rec->UserDataLength;
    const uint8_t ver = rec->EventHeader.EventDescriptor.Version;
    const size_t ptrSize = (rec->EventHeader.Flags & EVENT_HEADER_FLAG_64_BIT_HEADER) ? 8u : 4u;

    size_t pidOff = 0;
    size_t sidOff = 0;
    if (ver == 0) {
        pidOff = 0;
        sidOff = 8;
    } else if (ver == 1 || ver == 2) {
        pidOff = ptrSize;
        sidOff = ptrSize + 16;
    } else if (ver == 3) {
        pidOff = ptrSize;
        sidOff = 2 * ptrSize + 16;
    } else {
        // Process_V4_TypeGroup1 (Windows 10/11): UniqueProcessKey + PID/Parent/Session/Exit + DirectoryTableBase + Flags + UserSID + ImageFileName
        pidOff = ptrSize;
        sidOff = 2 * ptrSize + 20;
    }

    if (pidOff + 8 > len) return false;
    std::memcpy(&outPid, data + pidOff, 4);
    std::memcpy(&outParentPid, data + pidOff + 4, 4);

    if (sidOff + 4 <= len) {
        uint32_t sidMarker = 0;
        std::memcpy(&sidMarker, data + sidOff, 4);
        size_t off = sidOff;
        if (sidMarker == 0) {
            off += 4;
        } else {
            size_t sidStart = off + 2 * ptrSize;
            if (sidStart + 8 <= len) {
                uint8_t subAuthCount = data[sidStart + 1];
                size_t sidLen = 8u + static_cast<size_t>(subAuthCount) * 4u;
                off = sidStart + sidLen;
            } else {
                off = len;
            }
        }
        if (off < len) {
            size_t end = off;
            while (end < len && data[end] != 0) ++end;
            if (end > off) {
                outImageFileName.assign(reinterpret_cast<const char*>(data + off), end - off);
            }
        }
    }
    return outPid > 4;
}

void QueryProcessPathAndCreateTime(uint32_t pid, const std::string& fallbackFileName, std::string& outPath, uint64_t& outCreateTime) {
    outPath.clear();
    outCreateTime = 0;
    if (pid > 4) {
        HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (hProc) {
            wchar_t pathBuf[1024]{};
            DWORD sz = static_cast<DWORD>(std::size(pathBuf));
            if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &sz) && sz > 0) {
                outPath = WideToUtf8(std::wstring_view(pathBuf, sz));
            }
            FILETIME ct{}, et{}, kt{}, ut{};
            if (GetProcessTimes(hProc, &ct, &et, &kt, &ut)) {
                ULARGE_INTEGER uli{};
                uli.LowPart = ct.dwLowDateTime;
                uli.HighPart = ct.dwHighDateTime;
                outCreateTime = uli.QuadPart;
            }
            CloseHandle(hProc);
        }
    }
    if (outPath.empty()) {
        std::wstring cached = ProcessPathService::LookupCachedPathOnly(fallbackFileName);
        if (!cached.empty()) {
            outPath = WideToUtf8(cached);
        } else {
            outPath = fallbackFileName;
        }
    }
}

struct DynamicTdhApi {
    using FnGetEventInfo = TDHSTATUS(WINAPI*)(PEVENT_RECORD, ULONG, PTDH_CONTEXT, PTRACE_EVENT_INFO, PULONG);
    using FnGetPropSize  = TDHSTATUS(WINAPI*)(PEVENT_RECORD, ULONG, PTDH_CONTEXT, ULONG, PPROPERTY_DATA_DESCRIPTOR, PULONG);
    using FnGetProp      = TDHSTATUS(WINAPI*)(PEVENT_RECORD, ULONG, PTDH_CONTEXT, ULONG, PPROPERTY_DATA_DESCRIPTOR, ULONG, PBYTE);

    HMODULE mod = nullptr;
    FnGetEventInfo getEventInfo = nullptr;
    FnGetPropSize  getPropSize = nullptr;
    FnGetProp      getProp = nullptr;

    DynamicTdhApi() {
        mod = LoadLibraryW(L"tdh.dll");
        if (mod) {
            getEventInfo = reinterpret_cast<FnGetEventInfo>(GetProcAddress(mod, "TdhGetEventInformation"));
            getPropSize  = reinterpret_cast<FnGetPropSize>(GetProcAddress(mod, "TdhGetPropertySize"));
            getProp      = reinterpret_cast<FnGetProp>(GetProcAddress(mod, "TdhGetProperty"));
            if (!Valid()) {
                FreeLibrary(mod);
                mod = nullptr;
                getEventInfo = nullptr;
                getPropSize = nullptr;
                getProp = nullptr;
            }
        }
    }

    ~DynamicTdhApi() = default;

    DynamicTdhApi(const DynamicTdhApi&) = delete;
    DynamicTdhApi& operator=(const DynamicTdhApi&) = delete;

    bool Valid() const { return getEventInfo != nullptr && getPropSize != nullptr && getProp != nullptr; }
};

const DynamicTdhApi& GetTdhApi() {
    static DynamicTdhApi api;
    return api;
}

bool ReadTdhWStringProperty(const DynamicTdhApi& tdh, PEVENT_RECORD rec, const wchar_t* propName, std::wstring& out) {
    out.clear();
    PROPERTY_DATA_DESCRIPTOR desc{};
    desc.PropertyName = reinterpret_cast<ULONGLONG>(propName);
    desc.ArrayIndex = ULONG_MAX;
    ULONG sz = 0;
    if (tdh.getPropSize(rec, 0, nullptr, 1, &desc, &sz) != ERROR_SUCCESS || sz == 0 || sz > 65536) {
        return false;
    }
    std::vector<uint8_t> buf(sz + sizeof(wchar_t), 0);
    if (tdh.getProp(rec, 0, nullptr, 1, &desc, sz, buf.data()) != ERROR_SUCCESS) {
        return false;
    }
    const auto* ws = reinterpret_cast<const wchar_t*>(buf.data());
    size_t maxChars = sz / sizeof(wchar_t);
    size_t len = wcsnlen(ws, maxChars);
    out.assign(ws, len);
    return !out.empty();
}

bool ReadTdhUInt32Property(const DynamicTdhApi& tdh, PEVENT_RECORD rec, const wchar_t* propName, uint32_t& out) {
    out = 0;
    PROPERTY_DATA_DESCRIPTOR desc{};
    desc.PropertyName = reinterpret_cast<ULONGLONG>(propName);
    desc.ArrayIndex = ULONG_MAX;
    ULONG sz = 0;
    if (tdh.getPropSize(rec, 0, nullptr, 1, &desc, &sz) != ERROR_SUCCESS || (sz != 4 && sz != 8)) {
        return false;
    }
    uint64_t val = 0;
    if (tdh.getProp(rec, 0, nullptr, 1, &desc, sz, reinterpret_cast<PBYTE>(&val)) != ERROR_SUCCESS) {
        return false;
    }
    out = static_cast<uint32_t>(val & 0xFFFFFFFFu);
    return true;
}

bool IsIpLiteralString(const std::string& s) {
    IN_ADDR v4{};
    if (inet_pton(AF_INET, s.c_str(), &v4) == 1) return true;
    IN6_ADDR v6{};
    return inet_pton(AF_INET6, s.c_str(), &v6) == 1;
}

} // namespace

EtwNetworkProbe::EtwNetworkProbe(DualDeduplicator& deduplicator, SnapshotCallback callback)
    : deduplicator_(deduplicator),
      callback_(std::move(callback)),
      selfPid_(static_cast<uint32_t>(GetCurrentProcessId())),
      ring_(kRingCapacity) {
    health_.state = ProbeHealthState::Disabled;
    health_.statusKey = "Status.Disabled";
    statusText_ = Localization::T("Status.Disabled");
}

void EtwNetworkProbe::SetProcessLifecycleCallbacks(ProcessCreateCallback onCreate, ProcessExitCallback onExit) {
    std::lock_guard<std::mutex> lock(callbackMutex_);
    processCreateCb_ = std::move(onCreate);
    processExitCb_ = std::move(onExit);
}

void EtwNetworkProbe::SetDnsResolutionCallback(DnsResolutionCallback cb) {
    std::lock_guard<std::mutex> lock(callbackMutex_);
    dnsResolutionCb_ = std::move(cb);
}

void EtwNetworkProbe::SetSocketCloseCallback(SocketCloseCallback cb) {
    std::lock_guard<std::mutex> lock(callbackMutex_);
    socketCloseCb_ = std::move(cb);
}

EtwNetworkProbe::~EtwNetworkProbe() {
    Stop();
}

bool EtwNetworkProbe::IsAdministrator() {
    return IsProcessElevated();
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
    {
        std::lock_guard<std::mutex> lk(procCacheMutex_);
        procCache_.clear();
        procCreateTimes_.clear();
    }

    ProbeHealth h;
    h.state = ProbeHealthState::Connecting;
    h.statusKey = "Probe.Etw.Starting";
    SetHealth(std::move(h));

    running_.store(true);
    traceThread_ = std::thread([this]() { RunSessionWatchdog(); });
    dnsTraceThread_ = std::thread([this]() { RunDnsSessionLoop(); });
    emitThread_ = std::thread([this]() { EmitLoop(); });
    Logger::Info("EtwNetworkProbe", "EtwNetworkProbe started (private system logger + DNS-Client trace mode).");
}

void EtwNetworkProbe::StopCurrentSessionLocked() {
    uint64_t sh = sessionHandle_.exchange(0, std::memory_order_acq_rel);
    if (sh != 0) {
        size_t propSize = sizeof(EVENT_TRACE_PROPERTIES) + (wcslen(kPrivateSessionName) + 1) * sizeof(wchar_t);
        std::vector<uint8_t> buf(propSize, 0);
        auto* props = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data());
        props->Wnode.BufferSize = static_cast<ULONG>(propSize);
        props->Wnode.Guid = kPrivateSessionGuid;
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        ControlTraceW(static_cast<TRACEHANDLE>(sh), kPrivateSessionName, props, EVENT_TRACE_CONTROL_STOP);
    }
    sessionActive_.store(false, std::memory_order_release);
}

void EtwNetworkProbe::StopCurrentDnsSessionLocked() {
    uint64_t sh = dnsSessionHandle_.exchange(0, std::memory_order_acq_rel);
    if (sh != 0) {
        EnableTraceEx2(static_cast<TRACEHANDLE>(sh), &kDnsClientProviderGuid, EVENT_CONTROL_CODE_DISABLE_PROVIDER, 0, 0, 0, 0, nullptr);
        size_t propSize = sizeof(EVENT_TRACE_PROPERTIES) + (wcslen(kDnsSessionName) + 1) * sizeof(wchar_t);
        std::vector<uint8_t> buf(propSize, 0);
        auto* props = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data());
        props->Wnode.BufferSize = static_cast<ULONG>(propSize);
        props->Wnode.Guid = kDnsSessionGuid;
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        ControlTraceW(static_cast<TRACEHANDLE>(sh), kDnsSessionName, props, EVENT_TRACE_CONTROL_STOP);
    }
}

void EtwNetworkProbe::Stop() {
    if (!running_.load() && !traceThread_.joinable() && !dnsTraceThread_.joinable() && !emitThread_.joinable()) return;
    {
        std::lock_guard<std::mutex> lk(sleepMutex_);
        stopRequested_.store(true, std::memory_order_release);
    }
    sleepCv_.notify_all();

    {
        std::lock_guard<std::mutex> lock(lifecycleMutex_);
        StopCurrentSessionLocked();
    }
    {
        std::lock_guard<std::mutex> lock(dnsLifecycleMutex_);
        StopCurrentDnsSessionLocked();
    }

    if (traceThread_.joinable()) traceThread_.join();
    if (dnsTraceThread_.joinable()) dnsTraceThread_.join();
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

ULONG WINAPI EtwNetworkProbe::StaticBufferCallback(void* rawLogFile) {
    auto* lf = static_cast<EVENT_TRACE_LOGFILEW*>(rawLogFile);
    if (!lf || !lf->Context) return TRUE;
    auto* self = static_cast<EtwNetworkProbe*>(lf->Context);
    return self->stopRequested_.load(std::memory_order_acquire) ? FALSE : TRUE;
}

void WINAPI EtwNetworkProbe::StaticEventCallback(void* rawRec) {
    auto* rec = static_cast<EVENT_RECORD*>(rawRec);
    if (!rec || !rec->UserContext || !rec->UserData) return;
    auto* self = static_cast<EtwNetworkProbe*>(rec->UserContext);
    if (self->stopRequested_.load(std::memory_order_acquire)) return;

    const GUID& prov = rec->EventHeader.ProviderId;
    uint8_t op = rec->EventHeader.EventDescriptor.Opcode;

    // 进程生命周期 MOF 事件（Start=1 / DC_Start=3 / End=2）
    if (IsEqualGUID(prov, kProcessGuid)) {
        if (op == 1 || op == 3) {
            uint32_t pid = 0, parentPid = 0;
            std::string imgFile;
            if (ParseProcessMofEvent(rec, pid, parentPid, imgFile)) {
                std::string fullPath;
                uint64_t createTime = 0;
                QueryProcessPathAndCreateTime(pid, imgFile, fullPath, createTime);
                self->OnProcStartUpdateCache(pid, imgFile, createTime);
                ProcessCreateCallback createCb;
                {
                    std::lock_guard<std::mutex> lock(self->callbackMutex_);
                    createCb = self->processCreateCb_;
                }
                if (createCb) createCb(pid, parentPid, createTime, fullPath);
            }
        } else if (op == 2) {
            uint32_t pid = 0, parentPid = 0;
            std::string imgFile;
            if (ParseProcessMofEvent(rec, pid, parentPid, imgFile)) {
                uint64_t ct = self->OnProcExitInvalidateCache(pid);
                ProcessExitCallback exitCb;
                {
                    std::lock_guard<std::mutex> lock(self->callbackMutex_);
                    exitCb = self->processExitCb_;
                }
                if (exitCb) exitCb(pid, ct);
            }
        }
        return;
    }

    uint8_t isUdp = 0;
    if (IsEqualGUID(prov, kTcpIpGuid)) isUdp = 0;
    else if (IsEqualGUID(prov, kUdpIpGuid)) isUdp = 1;
    else return;

    // IPv4: Send=10, Recv=11, Disconnect=13; IPv6: Send=26, Recv=27, Disconnect=29
    // 注意：MOF payload 的 p->pid == 0 表示内核/System 流量，不可回退到 DPC 上下文随机的 EventHeader.ProcessId
    if (op == 10 || op == 11) {
        if (rec->UserDataLength < sizeof(KernelNetV4Payload)) return;
        const auto* p = static_cast<const KernelNetV4Payload*>(rec->UserData);
        if (p->size == 0 || p->daddr == 0 || IsLoopbackV4(p->daddr)) return;
        RawNetEvent ev{};
        ev.pid = (p->pid == 0xFFFFFFFFu) ? 0u : p->pid;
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
        ev.pid = (p->pid == 0xFFFFFFFFu) ? 0u : p->pid;
        ev.size = p->size;
        std::memcpy(ev.destIp.data(), p->daddr, 16);
        ev.destPort = ntohs(p->dport);
        ev.localPort = ntohs(p->sport);
        ev.flags = static_cast<uint8_t>(1u | (isUdp << 1) | ((op == 26) ? 4 : 0));
        self->PushRawEvent(ev);
    } else if (op == 13 || op == 29) {
        bool isIpv6 = (op == 29);
        uint32_t pid = 0;
        uint16_t localPort = 0;
        if (!isIpv6) {
            if (rec->UserDataLength < sizeof(KernelNetV4Payload)) return;
            const auto* p = static_cast<const KernelNetV4Payload*>(rec->UserData);
            if (p->daddr == 0 || IsLoopbackV4(p->daddr)) return;
            pid = (p->pid == 0xFFFFFFFFu) ? 0u : p->pid;
            localPort = ntohs(p->sport);
        } else {
            if (rec->UserDataLength < sizeof(KernelNetV6Payload)) return;
            const auto* p = static_cast<const KernelNetV6Payload*>(rec->UserData);
            if (IsLoopbackV6(p->daddr)) return;
            pid = (p->pid == 0xFFFFFFFFu) ? 0u : p->pid;
            localPort = ntohs(p->sport);
        }
        if (localPort > 0 && pid != self->selfPid_) {
            SocketCloseCallback closeCb;
            {
                std::lock_guard<std::mutex> lock(self->callbackMutex_);
                closeCb = self->socketCloseCb_;
            }
            if (closeCb) closeCb(isUdp != 0, isIpv6, localPort);
        }
    }
}

void WINAPI EtwNetworkProbe::StaticDnsEventCallback(void* rawRec) {
    auto* rec = static_cast<EVENT_RECORD*>(rawRec);
    if (!rec || !rec->UserContext || !rec->UserData) return;
    auto* self = static_cast<EtwNetworkProbe*>(rec->UserContext);
    if (self->stopRequested_.load(std::memory_order_acquire)) return;
    if (!IsEqualGUID(rec->EventHeader.ProviderId, kDnsClientProviderGuid)) return;

    uint16_t evId = rec->EventHeader.EventDescriptor.Id;
    if (evId != 3008 && evId != 3020) return;

    DnsResolutionCallback cb;
    {
        std::lock_guard<std::mutex> lock(self->callbackMutex_);
        cb = self->dnsResolutionCb_;
    }
    if (!cb) return;

    const DynamicTdhApi& tdh = GetTdhApi();
    if (!tdh.Valid()) return;

    thread_local std::vector<uint8_t> infoBuf;
    ULONG infoSize = static_cast<ULONG>(infoBuf.size());
    if (infoSize < 4096) {
        infoBuf.resize(4096);
        infoSize = static_cast<ULONG>(infoBuf.size());
    }
    TDHSTATUS st = tdh.getEventInfo(rec, 0, nullptr, reinterpret_cast<PTRACE_EVENT_INFO>(infoBuf.data()), &infoSize);
    if (st == ERROR_INSUFFICIENT_BUFFER && infoSize > 0 && infoSize <= 1048576) {
        infoBuf.resize(infoSize);
        st = tdh.getEventInfo(rec, 0, nullptr, reinterpret_cast<PTRACE_EVENT_INFO>(infoBuf.data()), &infoSize);
    }
    if (st != ERROR_SUCCESS) return;

    const auto* info = reinterpret_cast<const TRACE_EVENT_INFO*>(infoBuf.data());
    const wchar_t* queryNameProp = nullptr;
    const wchar_t* queryResultsProp = nullptr;
    const wchar_t* statusProp = nullptr;
    const wchar_t* clientPidProp = nullptr;

    for (ULONG i = 0; i < info->TopLevelPropertyCount; ++i) {
        ULONG nameOff = info->EventPropertyInfoArray[i].NameOffset;
        if (nameOff == 0 || nameOff >= infoSize) continue;
        const wchar_t* pName = reinterpret_cast<const wchar_t*>(infoBuf.data() + nameOff);
        if (_wcsicmp(pName, L"QueryName") == 0) {
            queryNameProp = pName;
        } else if (_wcsicmp(pName, L"QueryResults") == 0) {
            queryResultsProp = pName;
        } else if (_wcsicmp(pName, L"QueryStatus") == 0 || _wcsicmp(pName, L"Status") == 0) {
            statusProp = pName;
        } else if (_wcsicmp(pName, L"ClientPID") == 0 || _wcsicmp(pName, L"ClientProcessId") == 0 || _wcsicmp(pName, L"ProcessId") == 0) {
            clientPidProp = pName;
        }
    }

    if (!queryNameProp || !queryResultsProp) return;

    if (statusProp) {
        uint32_t qStatus = 0;
        if (ReadTdhUInt32Property(tdh, rec, statusProp, qStatus) && qStatus != 0) {
            return;
        }
    }

    std::wstring wName, wResults;
    if (!ReadTdhWStringProperty(tdh, rec, queryNameProp, wName) ||
        !ReadTdhWStringProperty(tdh, rec, queryResultsProp, wResults)) {
        return;
    }

    std::string domain = ToLowerAscii(TrimAscii(WideToUtf8(wName)));
    while (!domain.empty() && domain.back() == '.') domain.pop_back();
    if (domain.empty() || domain.find('.') == std::string::npos || IsIpLiteralString(domain)) {
        return;
    }

    uint32_t pid = rec->EventHeader.ProcessId;
    if (clientPidProp) {
        uint32_t cpid = 0;
        if (ReadTdhUInt32Property(tdh, rec, clientPidProp, cpid) && cpid > 4) {
            pid = cpid;
        }
    }

    std::string resultsUtf8 = WideToUtf8(wResults);
    size_t pos = 0;
    while (pos < resultsUtf8.size()) {
        size_t semi = resultsUtf8.find(';', pos);
        std::string_view rawTok = (semi == std::string::npos)
            ? std::string_view(resultsUtf8).substr(pos)
            : std::string_view(resultsUtf8).substr(pos, semi - pos);
        pos = (semi == std::string::npos) ? resultsUtf8.size() : (semi + 1);

        std::string tok = TrimAscii(rawTok);
        if (tok.empty()) continue;
        if (tok.find(' ') != std::string::npos || tok.find('\t') != std::string::npos) continue;
        std::string tokLow = ToLowerAscii(tok);
        if (tokLow.rfind("type:", 0) == 0) continue;

        if (tokLow.rfind("::ffff:", 0) == 0) {
            tok = tok.substr(7);
        }

        std::array<uint8_t, 16> ipBytes{};
        IN_ADDR v4{};
        if (inet_pton(AF_INET, tok.c_str(), &v4) == 1) {
            if (v4.S_un.S_addr == 0 || IsLoopbackV4(v4.S_un.S_addr)) continue;
            std::memcpy(ipBytes.data(), &v4.S_un.S_addr, 4);
            cb(pid, domain, ipBytes, false);
            continue;
        }

        IN6_ADDR v6{};
        if (inet_pton(AF_INET6, tok.c_str(), &v6) == 1) {
            bool isV4Mapped = true;
            for (int i = 0; i < 10; ++i) {
                if (v6.u.Byte[i] != 0) { isV4Mapped = false; break; }
            }
            if (isV4Mapped && v6.u.Byte[10] == 0xFF && v6.u.Byte[11] == 0xFF) {
                uint32_t mapped4 = 0;
                std::memcpy(&mapped4, v6.u.Byte + 12, 4);
                if (mapped4 == 0 || IsLoopbackV4(mapped4)) continue;
                std::memcpy(ipBytes.data(), &mapped4, 4);
                cb(pid, domain, ipBytes, false);
            } else {
                std::memcpy(ipBytes.data(), v6.u.Byte, 16);
                if (IsZeroIpBytes(ipBytes, true) || IsLoopbackV6(ipBytes.data())) continue;
                cb(pid, domain, ipBytes, true);
            }
        }
    }
}

void EtwNetworkProbe::OnProcStartUpdateCache(uint32_t pid, const std::string& imageFileName, uint64_t createTime) {
    if (pid <= 4) return;
    std::string normKey = imageFileName.empty() ? std::string{} : ProcessPathService::NormalizeProcessKey(imageFileName);
    std::lock_guard<std::mutex> lk(procCacheMutex_);
    if (createTime > 0) {
        if (procCreateTimes_.size() > 4096) procCreateTimes_.clear();
        procCreateTimes_[pid] = createTime;
    }
    if (!imageFileName.empty()) {
        if (procCache_.size() > 2048) procCache_.clear();
        procCache_[pid] = { imageFileName, std::move(normKey), std::chrono::steady_clock::now() + std::chrono::seconds(60) };
    } else {
        procCache_.erase(pid);
    }
}

uint64_t EtwNetworkProbe::OnProcExitInvalidateCache(uint32_t pid) {
    if (pid <= 4) return 0;
    std::lock_guard<std::mutex> lk(procCacheMutex_);
    procCache_.erase(pid);
    uint64_t ct = 0;
    auto it = procCreateTimes_.find(pid);
    if (it != procCreateTimes_.end()) {
        ct = it->second;
        procCreateTimes_.erase(it);
    }
    return ct;
}

void EtwNetworkProbe::ResolveProcessName(uint32_t pid, std::string& outName, std::string& outNormalizedKey) {
    if (pid == 0 || pid == 4 || pid == 0xFFFFFFFFu) {
        outName.assign("System");
        outNormalizedKey.assign("system");
        return;
    }

    auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lk(procCacheMutex_);
        auto it = procCache_.find(pid);
        if (it != procCache_.end() && it->second.expireAt > now) {
            outName.assign(it->second.name);
            outNormalizedKey.assign(it->second.normalizedKey);
            return;
        }
    }

    std::string resolved = ProcessPathService::QueryPidProcessName(pid);
    std::string normKey = ProcessPathService::NormalizeProcessKey(resolved);
    if (resolved.rfind("pid:", 0) != 0) {
        std::lock_guard<std::mutex> lk(procCacheMutex_);
        if (procCache_.size() > 2048) procCache_.clear();
        procCache_[pid] = { resolved, normKey, now + std::chrono::seconds(60) };
    }
    outName.assign(resolved);
    outNormalizedKey.assign(normKey);
}

void EtwNetworkProbe::PruneRecentCumulative(std::chrono::steady_clock::time_point nowSteady, bool forceCap) {
    auto cutoff = nowSteady - std::chrono::seconds(30);
    for (auto it = recentCumulative_.begin(); it != recentCumulative_.end();) {
        if (it->second.lastSeen < cutoff) it = recentCumulative_.erase(it);
        else ++it;
    }
    if (forceCap && recentCumulative_.size() > kMaxRecentCumulative) {
        size_t targetSize = kMaxRecentCumulative * 3 / 4;
        size_t toRemove = recentCumulative_.size() - targetSize;
        std::vector<std::pair<std::chrono::steady_clock::time_point, BinaryFlowKey>> entries;
        entries.reserve(recentCumulative_.size());
        for (const auto& [key, entry] : recentCumulative_) {
            entries.emplace_back(entry.lastSeen, key);
        }
        std::nth_element(
            entries.begin(),
            entries.begin() + static_cast<std::ptrdiff_t>(toRemove),
            entries.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });
        for (size_t i = 0; i < toRemove && i < entries.size(); ++i) {
            recentCumulative_.erase(entries[i].second);
        }
    }
}

void EtwNetworkProbe::QueryKernelLostEvents() {
    std::unique_lock<std::mutex> lock(lifecycleMutex_, std::try_to_lock);
    if (!lock.owns_lock()) return;
    uint64_t sh = sessionHandle_.load(std::memory_order_acquire);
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
        p->EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP | EVENT_TRACE_FLAG_PROCESS;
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
        if (stopRequested_.load(std::memory_order_acquire)) return false;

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
        sessionHandle_.store(static_cast<uint64_t>(hSession), std::memory_order_release);

        EVENT_TRACE_LOGFILEW logFile{};
        logFile.LoggerName = const_cast<LPWSTR>(kPrivateSessionName);
        logFile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logFile.EventRecordCallback = reinterpret_cast<PEVENT_RECORD_CALLBACK>(&EtwNetworkProbe::StaticEventCallback);
        logFile.BufferCallback = reinterpret_cast<PEVENT_TRACE_BUFFER_CALLBACKW>(&EtwNetworkProbe::StaticBufferCallback);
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
        traceHandle_.store(static_cast<uint64_t>(hTrace), std::memory_order_release);
        sessionActive_.store(true, std::memory_order_release);
    }

    if (!stopRequested_.load(std::memory_order_acquire)) {
        ProbeHealth h;
        h.state = ProbeHealthState::Connected;
        h.endpointLabel = "Private ETW";
        h.statusKey = "Probe.Etw.Running";
        h.lastSuccessEpochMs = CurrentUtcEpochMillis();
        SetHealth(std::move(h));

        ProcessTrace(&hTrace, 1, nullptr, nullptr);
    }

    {
        std::lock_guard<std::mutex> lock(lifecycleMutex_);
        StopCurrentSessionLocked();
    }
    if (hTrace != 0 && hTrace != INVALID_PROCESSTRACE_HANDLE) {
        CloseTrace(hTrace);
        hTrace = INVALID_PROCESSTRACE_HANDLE;
    }
    traceHandle_.store(0, std::memory_order_release);
    return !stopRequested_.load(std::memory_order_acquire);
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

void EtwNetworkProbe::RunDnsSessionLoop() {
    if (!GetTdhApi().Valid()) {
        Logger::Warn("EtwNetworkProbe", "DNS-Client ETW skipped: tdh.dll unavailable (core network ETW unaffected).");
        return;
    }

    size_t propSize = sizeof(EVENT_TRACE_PROPERTIES) + (wcslen(kDnsSessionName) + 1) * sizeof(wchar_t);
    std::vector<uint8_t> propBuf(propSize, 0);
    auto initProps = [&]() {
        std::fill(propBuf.begin(), propBuf.end(), uint8_t{ 0 });
        auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(propBuf.data());
        p->Wnode.BufferSize = static_cast<ULONG>(propSize);
        p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p->Wnode.ClientContext = 1;
        p->Wnode.Guid = kDnsSessionGuid;
        p->BufferSize = 32;
        p->MinimumBuffers = 4;
        p->MaximumBuffers = 16;
        p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        return p;
    };

    int backoffSec = 2;
    while (!stopRequested_.load()) {
        auto startTime = std::chrono::steady_clock::now();

        // 清理可能由异常退出残留的同名 DNS 追踪会话
        {
            auto* stopProps = initProps();
            ControlTraceW(0, kDnsSessionName, stopProps, EVENT_TRACE_CONTROL_STOP);
        }

        TRACEHANDLE hSession = 0;
        TRACEHANDLE hTrace = INVALID_PROCESSTRACE_HANDLE;
        bool opened = false;
        {
            std::lock_guard<std::mutex> lock(dnsLifecycleMutex_);
            if (stopRequested_.load()) break;

            auto* props = initProps();
            ULONG st = StartTraceW(&hSession, kDnsSessionName, props);
            if (st != ERROR_SUCCESS) {
                Logger::Warn("EtwNetworkProbe", "DNS-Client ETW StartTraceW failed (" + std::to_string(st) + "); continuing without DNS ETW.");
            } else {
                dnsSessionHandle_.store(static_cast<uint64_t>(hSession));
                // 0x8000000000000000ULL 对应 Microsoft-Windows-DNS-Client/Operational 通道（含 Event 3008 / 3020）
                ULONG enSt = EnableTraceEx2(
                    hSession,
                    &kDnsClientProviderGuid,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION,
                    0x8000000000000000ULL,
                    0,
                    0,
                    nullptr);
                if (enSt != ERROR_SUCCESS) {
                    Logger::Warn("EtwNetworkProbe", "DNS-Client ETW EnableTraceEx2 failed (" + std::to_string(enSt) + "); stopping isolated DNS session.");
                    StopCurrentDnsSessionLocked();
                } else {
                    EVENT_TRACE_LOGFILEW logFile{};
                    logFile.LoggerName = const_cast<LPWSTR>(kDnsSessionName);
                    logFile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
                    logFile.EventRecordCallback = reinterpret_cast<PEVENT_RECORD_CALLBACK>(&EtwNetworkProbe::StaticDnsEventCallback);
                    logFile.BufferCallback = reinterpret_cast<PEVENT_TRACE_BUFFER_CALLBACKW>(&EtwNetworkProbe::StaticBufferCallback);
                    logFile.Context = this;
                    hTrace = OpenTraceW(&logFile);
                    if (hTrace == INVALID_PROCESSTRACE_HANDLE) {
                        Logger::Warn("EtwNetworkProbe", "DNS-Client ETW OpenTraceW failed (" + std::to_string(GetLastError()) + "); stopping isolated DNS session.");
                        StopCurrentDnsSessionLocked();
                    } else {
                        dnsTraceHandle_.store(static_cast<uint64_t>(hTrace), std::memory_order_release);
                        opened = true;
                    }
                }
            }
        }

        if (opened) {
            if (!stopRequested_.load(std::memory_order_acquire)) {
                Logger::Info("EtwNetworkProbe", "DNS-Client ETW session active (Event 3008/3020).");
                ProcessTrace(&hTrace, 1, nullptr, nullptr);
            }
            {
                std::lock_guard<std::mutex> lock(dnsLifecycleMutex_);
                StopCurrentDnsSessionLocked();
            }
            if (hTrace != 0 && hTrace != INVALID_PROCESSTRACE_HANDLE) {
                CloseTrace(hTrace);
                hTrace = INVALID_PROCESSTRACE_HANDLE;
            }
            dnsTraceHandle_.store(0, std::memory_order_release);
        }

        if (stopRequested_.load()) break;
        auto ranFor = std::chrono::steady_clock::now() - startTime;
        if (opened && ranFor > std::chrono::seconds(30)) {
            backoffSec = 2;
        } else {
            backoffSec = std::min(60, backoffSec * 2);
        }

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
            bool isIpv6Ev = (ev.flags & 1u) != 0;
            bool isUdpEv = ((ev.flags >> 1) & 1u) != 0;
            if (deduplicator_.ShouldExcludeRedirectedLocalPort(isUdpEv, isIpv6Ev, ev.localPort)) {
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
        std::string procName;
        std::string procNormKey;
        procName.reserve(64);
        procNormKey.reserve(64);
        bool capPrunedThisTick = false;

        for (const auto& [k, val] : window) {
            if (val.up <= 0 && val.down <= 0) continue;
            rawUp += val.up;
            rawDown += val.down;

            ResolveProcessName(k.pid, procName, procNormKey);
            if (deduplicator_.ShouldExcludeEtwFlowNormalized(k.pid, procNormKey, k.destIp, k.isIpv6 != 0, k.destPort)) {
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

            CumulativeEntry localCum{};
            CumulativeEntry* cumPtr = &localCum;
            bool isNewFlow = false;
            auto cumIt = recentCumulative_.find(k);
            if (cumIt != recentCumulative_.end()) {
                cumPtr = &cumIt->second;
            } else {
                if (recentCumulative_.size() >= kMaxRecentCumulative && !capPrunedThisTick) {
                    PruneRecentCumulative(nowSteady, true);
                    capPrunedThisTick = true;
                }
                if (recentCumulative_.size() < kMaxRecentCumulative) {
                    cumPtr = &recentCumulative_[k];
                }
                isNewFlow = true;
            }
            if (cumPtr->startedEpochSec == 0) {
                cumPtr->startedEpochSec = nowEpochSec;
                isNewFlow = true;
            }
            cumPtr->up += val.up;
            cumPtr->down += val.down;
            cumPtr->lastSeen = nowSteady;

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
            td.connCount = isNewFlow ? 1 : 0;
            td.failCount = 0;
            snap.deltas.push_back(std::move(td));

            if (isNewFlow && snap.events.size() < 48) {
                ConnectionEventRow evRow;
                evRow.timestampEpoch = nowEpochSec;
                evRow.source = "etw";
                evRow.eventKind = "CONNECTED";
                evRow.trafficType = "SYSTEM";
                evRow.process = procName;
                evRow.host = ipText;
                evRow.destIp = ipText;
                evRow.destPort = static_cast<int>(k.destPort);
                evRow.protocol = protoStr;
                evRow.rule = "ETW-Kernel";
                evRow.outbound = "SYSTEM";
                evRow.sourceIp = srcIpStr;
                evRow.errorReason = "ETW";
                snap.events.push_back(std::move(evRow));
            }

            LiveConnectionRow lr;
            lr.source = "etw";
            lr.trafficType = "SYSTEM";
            lr.process = procName;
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
            lr.startedEpochSec = cumPtr->startedEpochSec;
            lr.uploadBytes = cumPtr->up;
            lr.downloadBytes = cumPtr->down;
            lr.uploadRateBps = static_cast<int64_t>(static_cast<double>(val.up) / elapsedSec);
            lr.downloadRateBps = static_cast<int64_t>(static_cast<double>(val.down) / elapsedSec);
            snap.liveConnections.push_back(std::move(lr));
        }
        window.clear();

        if (recentCumulative_.size() > kMaxRecentCumulative ||
            (tickCounter % 10 == 0 && !recentCumulative_.empty())) {
            PruneRecentCumulative(nowSteady, recentCumulative_.size() > kMaxRecentCumulative);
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
