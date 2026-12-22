#pragma once

#include "../common/Types.h"
#include "DualDeduplicator.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace tl {

class ProxyApiProbe {
public:
    using SnapshotCallback = std::function<void(ProbeSnapshot)>;
    // 进程透明代理归属还原回调：给定协议类型与 TrafficLens 本地出站端口，还原原始业务进程名与路径
    using SourcePortAttributionResolver = std::function<bool(bool isUdp, uint16_t srcPort, std::string& outProcess, std::string& outProcessPath)>;
    using RuntimeInfoCallback = std::function<void(const ProxyRuntimeInfo&)>;
    using ClashCoreInfoCallback = std::function<void(const ClashCoreInfo&)>;

    ProxyApiProbe(
        std::function<AppConfig()> configProvider,
        std::function<bool()> isUiActiveProvider,
        DualDeduplicator& deduplicator,
        SnapshotCallback callback);
    ~ProxyApiProbe();

    void SetAttributionResolver(SourcePortAttributionResolver resolver);
    void SetRuntimeInfoCallback(RuntimeInfoCallback cb);
    void SetClashCoreInfoCallback(ClashCoreInfoCallback cb);

    void Start();
    void Stop();
    void WakeUp();

    bool IsRunning() const { return running_.load(); }
    std::string StatusText() const;
    ProbeHealth Health() const;
    ProxyRuntimeInfo RuntimeInfo() const;
    ClashCoreInfo CoreInfo() const;

    static std::pair<bool, std::string> TestConnection(const AppConfig& config);
    static ProxyRuntimeInfo FetchRuntimeInfo(const AppConfig& config);
    static ClashCoreInfo FetchClashCoreInfo(const AppConfig& config);
    static std::vector<std::string> DiscoverPipeNames();
    static std::string DiscoverPipeName(const std::string& preferredPipe = {});

    // 主动代理控制 API（供规则生成器与实时连接工作台调用）
    static std::vector<std::string> FetchProxyGroups(const AppConfig& config);
    static std::pair<bool, std::string> CloseConnection(const AppConfig& config, const std::string& connId);
    static int CloseConnectionsByProcess(
        const AppConfig& config,
        const std::string& processName,
        const std::vector<LiveConnectionRow>& liveConns);

private:
    std::function<AppConfig()> configProvider_;
    std::function<bool()> isUiActiveProvider_;
    DualDeduplicator& deduplicator_;
    SnapshotCallback callback_;

    std::atomic<bool> running_{ false };
    std::atomic<bool> stopRequested_{ false };
    HANDLE stopEvent_ = nullptr;
    std::thread worker_;
    std::mutex sleepMutex_;
    std::condition_variable sleepCv_;

    mutable std::mutex statusMutex_;
    std::string statusText_;
    ProbeHealth health_;
    ProxyRuntimeInfo runtimeInfo_;
    ClashCoreInfo coreInfo_;
    bool hasPublishedCoreInfo_ = false;

    mutable std::mutex hookMutex_;
    SourcePortAttributionResolver attributionResolver_;
    RuntimeInfoCallback runtimeInfoCallback_;
    ClashCoreInfoCallback clashCoreInfoCallback_;

    std::string activePipeName_;
    std::string kernelVersion_;
    std::chrono::steady_clock::time_point lastRuntimePoll_{};
    bool bootstrapped_ = false;
    std::unordered_map<std::string, BytePair> prevState_;
    std::chrono::steady_clock::time_point lastPollTime_;

    void SetHealth(ProbeHealth h);
    void UpdateCoreInfo(const ClashCoreInfo& info, bool forceNotify = false);
    void RefreshRuntimeInfoIfStale(const AppConfig& cfg, bool force);
    void PollLoop();
    void ResetState(ProbeHealthState state, const std::string& statusKey, const std::string& detail = {});
    void PublishHealthSnapshot();
    void ProcessConnectionsPayload(
        const std::string& jsonBytes,
        const std::string& endpointLabel,
        bool buildLiveRows,
        bool usingWebSocket);
    void WaitInterruptible(int milliseconds);

    // WebSocket 主通道（命名管道 & TCP）
    bool RunNamedPipeWebSocket(const std::string& pipeName, const std::string& endpointLabel, const AppConfig& cfg);
    bool RunTcpWebSocket(const AppConfig& cfg, const std::string& endpointLabel);

    // Overlapped 异步命名管道基础原语（支持可中断超时）
    static bool PipeWriteAll(HANDLE hPipe, const void* data, size_t len, HANDLE stopEvent, DWORD timeoutMs);
    static int PipeReadSome(HANDLE hPipe, void* buf, size_t maxLen, HANDLE stopEvent, DWORD timeoutMs);
    static bool PipeReadExact(HANDLE hPipe, void* buf, size_t len, HANDLE stopEvent, DWORD timeoutMs);

    static bool QueryNamedPipe(
        const std::string& pipeName,
        const std::string& method,
        const std::string& path,
        const std::string& secret,
        std::string& outBody,
        std::string& outErr,
        HANDLE stopEvent = nullptr,
        uint32_t* outServerPid = nullptr);

    static bool QueryTcpHttp(
        const std::string& host,
        int port,
        const std::string& secret,
        const std::string& method,
        const std::string& path,
        std::string& outBody,
        std::string& outErr);

    static std::string DecodeChunked(std::string_view body);
    static std::string ShortPipeName(const std::string& pipeName);
    static int64_t ParseIsoTimestampSec(const std::string& iso);
};

} // namespace tl
