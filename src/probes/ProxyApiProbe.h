#pragma once

#include "../common/Types.h"
#include "DualDeduplicator.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace tl {

struct ParsedProxyLogEvent {
    std::string eventKind;   // "DIAL_ERROR" | "REJECT" | "INFO_ROUTE"
    std::string trafficType; // "PROXY" | "DIRECT" | "REJECT"
    std::string protocol;    // "TCP" | "UDP"
    std::string sourceIp;    // "127.0.0.1" 或局域网/热点客户端 IP
    int srcPort = 0;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string rule;
    std::string outbound;
    std::string errorReason;
    int clientKind = 0;      // 0=Local, 1=Hotspot, 2=Lan
};

class ProxyApiProbe {
public:
    using SnapshotCallback = std::function<void(ProbeSnapshot)>;
    using EventBatchCallback = std::function<void(std::vector<TrafficDelta>, std::vector<ConnectionEventRow>)>;
    using RawLogCallback = std::function<void(ProxyLogEntry)>;
    // 进程透明代理归属还原回调：给定协议类型与 TrafficLens 本地出站端口，还原原始业务进程名与路径
    using SourcePortAttributionResolver = std::function<bool(bool isUdp, uint16_t srcPort, std::string& outProcess, std::string& outProcessPath)>;
    using ClashCoreInfoCallback = std::function<void(const ClashCoreInfo&)>;

    ProxyApiProbe(
        std::function<AppConfig()> configProvider,
        std::function<bool()> isUiActiveProvider,
        DualDeduplicator& deduplicator,
        SnapshotCallback callback);
    ~ProxyApiProbe();

    void SetAttributionResolver(SourcePortAttributionResolver resolver);
    void SetClashCoreInfoCallback(ClashCoreInfoCallback cb);
    void SetEventBatchCallback(EventBatchCallback cb);
    void SetRawLogCallback(RawLogCallback cb);

    static bool ParseProxyLogPayload(std::string_view logLevel, std::string_view payload, ParsedProxyLogEvent& out);

    void Start();
    void Stop();
    void WakeUp();

    bool IsRunning() const { return running_.load(); }
    std::string StatusText() const;
    ProbeHealth Health() const;
    ClashCoreInfo CoreInfo() const;

    static std::pair<bool, std::string> TestConnection(const AppConfig& config);
    static ClashCoreInfo FetchClashCoreInfo(
        const AppConfig& config,
        HANDLE stopEvent = nullptr,
        const std::atomic<bool>* stopFlag = nullptr);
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
    bool wakeRequested_ = false;
    HANDLE stopEvent_ = nullptr;
    std::thread worker_;
    std::thread logWorker_;
    std::thread runtimeWorker_;
    std::mutex sleepMutex_;
    std::condition_variable sleepCv_;
    std::mutex logSleepMutex_;
    std::condition_variable logSleepCv_;
    std::mutex runtimeSleepMutex_;
    std::condition_variable runtimeSleepCv_;
    bool runtimeRefreshRequested_ = false;
    std::atomic<bool> runtimePollActive_{ false };
    std::atomic<uint64_t> runtimeEpoch_{ 0 };

    mutable std::mutex statusMutex_;
    std::string statusText_;
    ProbeHealth health_;
    ClashCoreInfo coreInfo_;
    bool hasPublishedCoreInfo_ = false;
    std::atomic<bool> logsStreamConnected_{ false };
    std::atomic<uint64_t> parsedLogEvents_{ 0 };
    std::atomic<uint64_t> parsedLogErrors_{ 0 };

    mutable std::mutex groupsMutex_;
    std::unordered_set<std::string> knownProxyGroups_;
    std::atomic<uint64_t> proxyGroupsVersion_{ 0 };

    mutable std::mutex hookMutex_;
    SourcePortAttributionResolver attributionResolver_;
    ClashCoreInfoCallback clashCoreInfoCallback_;
    EventBatchCallback eventBatchCallback_;
    RawLogCallback rawLogCallback_;

    struct ConnSigKey {
        std::string protocol;
        std::string sourceIp;
        int srcPort = 0;
        int destPort = 0;
        std::string hostLower;

        bool operator==(const ConnSigKey& o) const {
            return protocol == o.protocol &&
                   sourceIp == o.sourceIp &&
                   srcPort == o.srcPort &&
                   destPort == o.destPort &&
                   hostLower == o.hostLower;
        }
    };

    struct ConnSigKeyHash {
        size_t operator()(const ConnSigKey& k) const noexcept {
            size_t h = std::hash<std::string>{}(k.protocol);
            auto mix = [&h](size_t v) { h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2); };
            mix(std::hash<std::string>{}(k.sourceIp));
            mix(std::hash<int>{}(k.srcPort));
            mix(std::hash<int>{}(k.destPort));
            mix(std::hash<std::string>{}(k.hostLower));
            return h;
        }
    };

    struct PendingInfoLogConn {
        ConnSigKey sig;
        TrafficDelta delta;
        ConnectionEventRow eventRow;
        std::chrono::steady_clock::time_point expireAt;
    };

    static constexpr size_t kMaxDedupMapEntries = 16384;
    using DedupMap = std::unordered_map<ConnSigKey, std::chrono::steady_clock::time_point, ConnSigKeyHash>;
    using DedupOrder = std::deque<std::pair<ConnSigKey, std::chrono::steady_clock::time_point>>;

    std::mutex dedupLogMutex_;
    DedupMap seenFromConns_;
    DedupOrder seenFromConnsOrder_;
    DedupMap countedFromLogs_;
    DedupOrder countedFromLogsOrder_;
    std::deque<PendingInfoLogConn> pendingInfoLogs_;
    std::chrono::steady_clock::time_point lastDedupPrune_{};
    std::chrono::steady_clock::time_point lastFullDedupScan_{};

    std::string activePipeName_;
    std::string kernelVersion_;
    bool bootstrapped_ = false;
    std::unordered_map<std::string, BytePair> prevState_;
    std::chrono::steady_clock::time_point lastPollTime_;

    void SetHealth(ProbeHealth h);
    void UpdateCoreInfo(const ClashCoreInfo& info, bool forceNotify = false);
    void RequestRuntimeInfoRefresh();
    void RuntimeInfoLoop();
    void PollLoop();
    void LogStreamLoop();
    void ResetState(ProbeHealthState state, const std::string& statusKey, const std::string& detail = {});
    void PublishHealthSnapshot();
    void ProcessConnectionsPayload(
        const std::string& jsonBytes,
        const std::string& endpointLabel,
        bool buildLiveRows,
        bool usingWebSocket);
    void WaitInterruptible(int milliseconds);
    void WaitLogStopOnly(int milliseconds);

    // WebSocket 主通道（命名管道 & TCP 复用 WsClient）
    bool RunConnectionsWebSocket(const AppConfig& cfg, const std::string& pipeName, const std::string& endpointLabel);

    // 代理内核全量日志事件流（/logs?level=debug，支持 WS 与 HTTP Chunked 回退）
    bool RunLogsStream(const AppConfig& cfg, const std::string& pipeName);
    void HandleProxyLogJsonMessage(
        const std::string& jsonText,
        const std::unordered_set<std::string>* knownGroups,
        std::vector<TrafficDelta>& outDeltas,
        std::vector<ConnectionEventRow>& outEvents,
        std::chrono::steady_clock::time_point& rateWinStart,
        uint32_t& framesInWin,
        uint32_t& detailsInWin,
        uint32_t& debugInWin);
    void EmitRawLog(ProxyLogEntry entry);
    void DrainExpiredPendingInfoLogs(
        std::vector<TrafficDelta>& outDeltas,
        std::vector<ConnectionEventRow>& outEvents,
        bool flushAll = false);
    void EmitEventBatch(std::vector<TrafficDelta>& deltas, std::vector<ConnectionEventRow>& events);
    void PruneDedupMapsLocked(std::chrono::steady_clock::time_point now);
    static void RecordDedupEntryLocked(
        DedupMap& map,
        DedupOrder& order,
        const ConnSigKey& key,
        std::chrono::steady_clock::time_point now,
        std::chrono::steady_clock::time_point expireAt);
    static ConnSigKey MakeConnSigKey(const std::string& protocol, const std::string& sourceIp, int srcPort, int destPort, const std::string& host);

    static std::vector<std::string> FetchProxyGroupsInternal(
        const AppConfig& config,
        HANDLE stopEvent,
        const std::atomic<bool>* stopFlag);

    static bool QueryNamedPipe(
        const std::string& pipeName,
        const std::string& method,
        const std::string& path,
        const std::string& secret,
        std::string& outBody,
        std::string& outErr,
        HANDLE stopEvent = nullptr,
        uint32_t* outServerPid = nullptr,
        const std::atomic<bool>* stopFlag = nullptr);

    static bool QueryTcpHttp(
        const std::string& host,
        int port,
        const std::string& secret,
        const std::string& method,
        const std::string& path,
        std::string& outBody,
        std::string& outErr,
        HANDLE stopEvent = nullptr,
        const std::atomic<bool>* stopFlag = nullptr);

    static std::string ShortPipeName(const std::string& pipeName);
};

} // namespace tl
