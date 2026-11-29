#pragma once

#include "../common/Types.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

namespace tl {

class EtwNetworkProbe {
public:
    using SnapshotCallback = std::function<void(ProbeSnapshot)>;

    explicit EtwNetworkProbe(SnapshotCallback callback);
    ~EtwNetworkProbe();

    static bool IsAdministrator();

    void Start();
    void Stop();

    bool IsRunning() const { return running_.load(); }
    std::string StatusText() const;

private:
    struct FlowKey {
        std::string process;
        std::string destIp;
        int destPort = 0;
        std::string protocol;
        bool operator==(const FlowKey& o) const = default;
    };

    struct FlowKeyHash {
        size_t operator()(const FlowKey& k) const noexcept {
            auto h = std::hash<std::string>{};
            size_t r = h(k.process);
            r ^= h(k.destIp) + 0x9e3779b97f4a7c15ULL + (r << 6) + (r >> 2);
            r ^= std::hash<int>{}(k.destPort) + 0x9e3779b97f4a7c15ULL + (r << 6) + (r >> 2);
            r ^= h(k.protocol) + 0x9e3779b97f4a7c15ULL + (r << 6) + (r >> 2);
            return r;
        }
    };

    struct CumulativeEntry {
        int64_t up = 0;
        int64_t down = 0;
        std::chrono::steady_clock::time_point lastSeen;
    };

    struct CachedProc {
        std::string name;
        std::chrono::steady_clock::time_point expireAt;
    };

    SnapshotCallback callback_;
    std::atomic<bool> running_{ false };
    std::atomic<bool> stopRequested_{ false };

    std::mutex lifecycleMutex_;
    std::atomic<uint64_t> sessionHandle_{ 0 };
    std::atomic<uint64_t> traceHandle_{ 0 };
    std::thread traceThread_;
    std::thread emitThread_;

    std::mutex sleepMutex_;
    std::condition_variable sleepCv_;

    mutable std::mutex statusMutex_;
    std::string statusText_ = "未启动";

    std::mutex windowMutex_;
    std::unordered_map<FlowKey, BytePair, FlowKeyHash> window_;
    std::unordered_map<FlowKey, CumulativeEntry, FlowKeyHash> recentCumulative_;

    std::mutex cacheMutex_;
    std::unordered_map<uint32_t, CachedProc> procCache_;

    void SetStatus(std::string s);
    void RunSession();
    void EmitLoop();
    void RecordFlow(uint32_t pid, const std::string& destIp, int destPort, const char* protocol, uint32_t size, bool isSend);
    std::string ResolveProcessName(uint32_t pid);

    static void WINAPI StaticEventCallback(void* eventRecord);
};

} // namespace tl
