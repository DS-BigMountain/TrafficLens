#pragma once

#include "../common/Types.h"
#include "DualDeduplicator.h"
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace tl {

// Windows ETW 内核网络探针 2.0：
// 1. 采用独立命名私有系统追踪会话（EVENT_TRACE_SYSTEM_LOGGER_MODE），绝不抢占系统单例 NT Kernel Logger；
// 2. 回调热路径零堆分配、零互斥锁，采用无锁 SPSC 环形队列解耦内核消费与用户态聚合；
// 3. 集成 DualDeduplicator 物理去重，并具备断流/休眠唤醒自动看门狗自愈重连能力。
class EtwNetworkProbe {
public:
    using SnapshotCallback = std::function<void(ProbeSnapshot)>;
    using ProcessCreateCallback = std::function<void(
        uint32_t pid, uint32_t parentPid, uint64_t createTime, const std::string& imagePath)>;
    using ProcessExitCallback = std::function<void(uint32_t pid, uint64_t createTime)>;
    using DnsResolutionCallback = std::function<void(
        uint32_t pid, const std::string& domain, const std::array<uint8_t, 16>& ipBytes, bool isIpv6)>;
    using SocketCloseCallback = std::function<void(bool isUdp, bool isIpv6, uint16_t localPort)>;

    EtwNetworkProbe(DualDeduplicator& deduplicator, SnapshotCallback callback);
    ~EtwNetworkProbe();

    static bool IsAdministrator();

    void SetProcessLifecycleCallbacks(ProcessCreateCallback onCreate, ProcessExitCallback onExit);
    void SetDnsResolutionCallback(DnsResolutionCallback cb);
    void SetSocketCloseCallback(SocketCloseCallback cb);

    void Start();
    void Stop();

    bool IsRunning() const { return running_.load(); }
    std::string StatusText() const;
    ProbeHealth Health() const;
    uint64_t DroppedEvents() const { return ringDropped_.load(std::memory_order_relaxed) + kernelEventsLost_.load(std::memory_order_relaxed); }

private:
    struct RawNetEvent {
        uint32_t pid = 0;
        uint32_t size = 0;
        std::array<uint8_t, 16> destIp{};
        uint16_t destPort = 0;
        uint16_t localPort = 0;
        uint8_t flags = 0; // bit0=isIpv6, bit1=isUdp, bit2=isSend
    };

    struct BinaryFlowKey {
        uint32_t pid = 0;
        std::array<uint8_t, 16> destIp{};
        uint16_t destPort = 0;
        uint16_t localPort = 0;
        uint8_t isIpv6 = 0;
        uint8_t isUdp = 0;

        bool operator==(const BinaryFlowKey& o) const = default;
    };

    struct BinaryFlowKeyHash {
        size_t operator()(const BinaryFlowKey& k) const noexcept {
            size_t r = std::hash<uint32_t>{}(k.pid);
            auto mix = [&r](size_t v) { r ^= v + 0x9e3779b97f4a7c15ULL + (r << 6) + (r >> 2); };
            uint64_t lo = 0, hi = 0;
            std::memcpy(&lo, k.destIp.data(), 8);
            std::memcpy(&hi, k.destIp.data() + 8, 8);
            mix(std::hash<uint64_t>{}(lo));
            mix(std::hash<uint64_t>{}(hi));
            mix(static_cast<size_t>((k.destPort << 2) | (k.isIpv6 << 1) | k.isUdp));
            mix(static_cast<size_t>(k.localPort));
            return r;
        }
    };

    struct CumulativeEntry {
        int64_t up = 0;
        int64_t down = 0;
        int64_t startedEpochSec = 0;
        std::chrono::steady_clock::time_point lastSeen;
    };

    struct CachedProc {
        std::string name;
        std::string normalizedKey;
        std::chrono::steady_clock::time_point expireAt;
    };

    static constexpr size_t kRingCapacity = 65536;
    static constexpr size_t kRingMask = kRingCapacity - 1;
    static constexpr size_t kMaxRecentCumulative = 16384;

    DualDeduplicator& deduplicator_;
    SnapshotCallback callback_;
    const uint32_t selfPid_;

    mutable std::mutex callbackMutex_;
    ProcessCreateCallback processCreateCb_;
    ProcessExitCallback processExitCb_;
    DnsResolutionCallback dnsResolutionCb_;
    SocketCloseCallback socketCloseCb_;

    std::atomic<bool> running_{ false };
    std::atomic<bool> stopRequested_{ false };
    std::atomic<bool> sessionActive_{ false };

    std::mutex lifecycleMutex_;
    std::atomic<uint64_t> sessionHandle_{ 0 };
    std::atomic<uint64_t> traceHandle_{ 0 };
    std::thread traceThread_;
    std::thread emitThread_;

    // 独立容错隔离的 Microsoft-Windows-DNS-Client 用户态 ETW 会话
    std::mutex dnsLifecycleMutex_;
    std::atomic<uint64_t> dnsSessionHandle_{ 0 };
    std::atomic<uint64_t> dnsTraceHandle_{ 0 };
    std::thread dnsTraceThread_;

    std::mutex sleepMutex_;
    std::condition_variable sleepCv_;

    mutable std::mutex statusMutex_;
    std::string statusText_;
    ProbeHealth health_;

    // 无锁单生产者（ETW 回调线程）- 单消费者（聚合发射线程）环形缓冲区
    std::vector<RawNetEvent> ring_;
#pragma warning(push)
#pragma warning(disable: 4324)
    alignas(64) std::atomic<uint64_t> ringWrite_{ 0 };
    alignas(64) std::atomic<uint64_t> ringRead_{ 0 };
#pragma warning(pop)
    std::atomic<uint64_t> ringDropped_{ 0 };
    std::atomic<uint64_t> kernelEventsLost_{ 0 };

    std::unordered_map<BinaryFlowKey, CumulativeEntry, BinaryFlowKeyHash> recentCumulative_;
    mutable std::mutex procCacheMutex_;
    std::unordered_map<uint32_t, CachedProc> procCache_;
    std::unordered_map<uint32_t, uint64_t> procCreateTimes_;

    void SetHealth(ProbeHealth h);
    void PublishHealthSnapshot();
    void RunSessionWatchdog();
    bool RunSingleSessionOnce();
    void StopCurrentSessionLocked();
    void RunDnsSessionLoop();
    void StopCurrentDnsSessionLocked();
    void EmitLoop();
    void PushRawEvent(const RawNetEvent& ev) noexcept;
    void ResolveProcessName(uint32_t pid, std::string& outName, std::string& outNormalizedKey);
    void PruneRecentCumulative(std::chrono::steady_clock::time_point nowSteady, bool forceCap);
    void OnProcStartUpdateCache(uint32_t pid, const std::string& imageFileName, uint64_t createTime);
    uint64_t OnProcExitInvalidateCache(uint32_t pid);
    void QueryKernelLostEvents();

    static void WINAPI StaticEventCallback(void* eventRecord);
    static void WINAPI StaticDnsEventCallback(void* eventRecord);
    static ULONG WINAPI StaticBufferCallback(void* logFile);
};

} // namespace tl
