#pragma once

#include "../common/Types.h"
#include "../probes/DualDeduplicator.h"
#include "../probes/EtwNetworkProbe.h"
#include "../probes/ProxyApiProbe.h"
#include "../redirect/ProcessProxyEngine.h"
#include "../storage/ConfigStore.h"
#include "../storage/TrafficDatabase.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace tl {

struct RateSample {
    int64_t downBps = 0;
    int64_t upBps = 0;
    int64_t proxyDownBps = 0;
    int64_t proxyUpBps = 0;
    int64_t directDownBps = 0;
    int64_t directUpBps = 0;
    int64_t systemDownBps = 0;
    int64_t systemUpBps = 0;
    int64_t rejectDownBps = 0;
    int64_t rejectUpBps = 0;
};

struct LiveSummary {
    bool proxyEnabled = false;
    bool proxyConnected = false;
    std::string proxyStatus;
    ProbeHealth proxyHealth;
    bool etwEnabled = false;
    bool etwConnected = false;
    std::string etwStatus;
    ProbeHealth etwHealth;
    int activeConnections = 0;
    int64_t liveDownloadBps = 0;
    int64_t liveUploadBps = 0;
    int64_t rawEtwDownBps = 0;
    int64_t rawEtwUpBps = 0;
    int64_t totalExcludedEtwBytes = 0;
    int64_t lastFlushDurationMs = 0;
    int flushFailureCount = 0;
};

class TelemetryCoordinator {
public:
    using AlertCallback = std::function<void(const std::string& title, const std::string& body)>;

    TelemetryCoordinator(ConfigStore& configStore, TrafficDatabase& database);
    ~TelemetryCoordinator();

    void Start();
    void Stop();

    void SetUiActive(bool active);
    bool IsUiActive() const { return uiActive_.load(); }
    void SetAlertCallback(AlertCallback cb);

    AppConfig GetConfig() const;
    void UpdateConfig(const AppConfig& updated);
    void UpdateUiGeometry(
        const std::optional<WindowPlacementConfig>& placement,
        const std::unordered_map<std::string, std::vector<int>>& columnWidths = {});
    void ReconnectProbes();

    TrafficDatabase& Database() { return database_; }
    ConfigStore& Store() { return configStore_; }
    DualDeduplicator& Deduplicator() { return deduplicator_; }

    LiveSummary GetLiveSummary(const std::string& scope = "ALL") const;
    std::vector<RateSample> GetRateHistory(const std::string& scope = "ALL") const;
    std::vector<LiveConnectionRow> GetLiveConnections() const;

    // 统一查询层（自动合并内存中未刷盘 pending_ 增量，确保零延迟一致性）
    OverviewStats QueryOverviewMerged(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch = std::nullopt) const;

    std::vector<HourlyTrendPoint> QueryTimeSeriesMerged(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const DrillFilter& drill = {},
        bool hourlyGranularity = true) const;

    std::vector<AggregateRow> QueryTopByDimensionMerged(
        const std::string& dimension,
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const std::string& searchKeyword,
        const DrillFilter& drill = {},
        int limit = 100) const;

    std::vector<ProcessTreeNode> QueryProcessTreeMerged(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const std::string& searchKeyword = {},
        const DrillFilter& drill = {},
        int limit = 50) const;

    std::vector<AggregateRow> QueryInboundBreakdownMerged(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const DrillFilter& drill = {},
        int limit = 16) const;

    std::vector<ConnectionEventRow> QueryConnectionEventsMerged(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const std::string& searchKeyword = {},
        const DrillFilter& drill = {},
        int limit = 30) const;

    uint64_t GetLatestLogSeq() const { return logSeq_.load(std::memory_order_relaxed); }

    std::vector<ProxyLogEntry> QueryUnifiedLogsMerged(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const std::string& levelFilter,
        const std::string& searchKeyword = {},
        const DrillFilter& drill = {},
        uint64_t minSeq = 0,
        int64_t minEpoch = 0,
        bool newestFirst = true,
        int limit = 1500) const;

    std::vector<WatchStatRow> ComputeWatchStatsEpoch(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope) const;

    std::vector<DetailedFlowRow> GetWatchMatchedFlowsEpoch(
        const WatchRule& rule,
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope) const;

    // 兼容旧字符串桶接口
    std::vector<WatchStatRow> ComputeWatchStats(
        const std::optional<std::string>& startBucket,
        const std::string& scope,
        const std::optional<std::string>& endBucket = std::nullopt) const;

    std::vector<DetailedFlowRow> GetWatchMatchedFlows(
        const WatchRule& rule,
        const std::optional<std::string>& startBucket,
        const std::string& scope,
        const std::optional<std::string>& endBucket = std::nullopt) const;

    // 主动代理控制与诊断汇总
    std::vector<std::string> FetchProxyGroups() const;
    std::pair<bool, std::string> CloseProxyConnection(const std::string& connId) const;
    int CloseProxyConnectionsByProcess(const std::string& processName) const;
    std::string BuildDiagnosticsSummary() const;

    // 进程级透明 SOCKS5 转发引擎控制与观测
    ProcessProxyStats GetProcessProxyStats() const;
    ProxyRuntimeInfo GetProxyRuntimeInfo() const;
    ProxyRuntimeInfo RefreshProxyRuntimeInfoNow();
    bool AddProcessToProxyWhitelist(
        const std::string& processName,
        const std::string& fullPath = {},
        const std::string& groupId = {});
    bool IsProcessInProxyWhitelist(const std::string& processName, const std::string& fullPath = {}) const;
    bool IsProcessInProxyWhitelistGroup(const std::string& processName, const std::string& groupId, const std::string& fullPath = {}) const;
    std::string CreateProcessProxyGroup(
        const std::string& name,
        const std::string& note = {},
        bool enabled = true,
        int socksPort = 0);

    // 阶段二扩展可观测性与运维接口
    ProcessProxyTelemetrySnapshot GetProcessProxyTelemetry() const;
    ClashCoreInfo GetClashCoreInfo() const;
    ClashCoreInfo RefreshClashCoreInfoNow();
    ProcessProxyPortProbeResult ProbeProcessProxyPort(
        const std::string& host, int port,
        const std::string& user = {}, const std::string& pass = {},
        int timeoutMs = 3000) const;
    std::pair<bool, std::string> AttemptStartNdisRdService();
    std::vector<RunningProcessEntry> ListRunningProcesses() const;
    static WindowsSystemProxyInfo CheckWindowsSystemProxy();
    bool IsProcessProxyActive() const;

    void FlushNow();
    void ClearAllHistory();
    bool RestoreDatabaseFrom(const std::wstring& srcPath);
    void EmergencyFlushOnShutdown();
    void EmergencyStopOnCrash();
    void OnPowerEvent(bool resuming);

private:
    ConfigStore& configStore_;
    TrafficDatabase& database_;
    DualDeduplicator deduplicator_;

    mutable std::mutex configMutex_;
    AppConfig config_;

    std::atomic<bool> uiActive_{ true };
    std::atomic<bool> stopRequested_{ false };

    ProxyApiProbe proxyProbe_;
    EtwNetworkProbe etwProbe_;
    ProcessProxyEngine processProxy_;

    mutable std::mutex probeLifecycleMutex_;
    mutable std::mutex flushMutex_;
    mutable std::mutex bufferMutex_;
    std::unordered_map<TrafficBucketKey, TrafficMetrics, TrafficBucketKeyHash> pending_;
    std::unordered_map<TrafficBucketKey, TrafficMetrics, TrafficBucketKeyHash> inFlightPending_;
    std::deque<ConnectionEventRow> pendingEvents_;
    std::vector<ConnectionEventRow> inFlightEvents_;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> recentDialErrors_;

    mutable std::mutex rawLogMutex_;
    std::deque<ProxyLogEntry> liveLogs_;
    std::atomic<uint64_t> logSeq_{ 0 };

    mutable std::mutex snapMutex_;
    std::unordered_map<std::string, ProbeSnapshot> latestSnapshots_;
    std::deque<RateSample> rateHistory_;
    int64_t totalExcludedEtwBytes_ = 0;

    mutable std::mutex alertMutex_;
    AlertCallback alertCallback_;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> alertCooldown_;

    std::atomic<int64_t> lastFlushDurationMs_{ 0 };
    std::atomic<int> flushFailureCount_{ 0 };

    std::thread flushThread_;
    std::thread synthThread_;
    std::mutex flushSleepMutex_;
    std::condition_variable flushSleepCv_;
    std::mutex synthSleepMutex_;
    std::condition_variable synthSleepCv_;
    std::atomic<bool> autoPruneRequested_{ false };
    std::atomic<bool> powerResumeRequested_{ false };
    std::chrono::steady_clock::time_point lastAutoPrune_{};

    mutable std::mutex sysProxyCacheMutex_;
    mutable WindowsSystemProxyInfo cachedSysProxy_{};
    mutable std::chrono::steady_clock::time_point lastSysProxyCheck_{};

    void BindEngineCallbacks();
    void UnbindEngineCallbacks();
    WindowsSystemProxyInfo GetCachedWindowsSystemProxy() const;
    void ApplyDeduplicatorConfig(const AppConfig& cfg);
    void ApplyProbeMode(bool restartProxy = true, bool restartEtw = true);
    bool HasActiveRateAlertRules() const;
    void OnSnapshotAvailable(ProbeSnapshot snap);
    void OnEventBatch(std::vector<TrafficDelta> deltas, std::vector<ConnectionEventRow> events);
    void OnRelayFailureEvent(ConnectionEventRow ev);
    void OnProxyRawLog(ProxyLogEntry entry);
    void SynthClockLoop();
    void EvaluateLiveAlerts();
    void FlushLoop();
    void RunAutoPruneIfNeeded(bool force);

    std::unordered_map<TrafficBucketKey, TrafficMetrics, TrafficBucketKeyHash> SnapshotPending() const;
    std::vector<ConnectionEventRow> SnapshotPendingEvents() const;
    static bool MatchesBucketFilter(
        const TrafficBucketKey& k,
        const TrafficMetrics& m,
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const std::string& keyword,
        const DrillFilter& drill);
    static bool MatchesEventFilter(
        const ConnectionEventRow& ev,
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const std::string& keyword,
        const DrillFilter& drill);
    static bool MatchesLogFilter(
        const ProxyLogEntry& entry,
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const std::string& levelFilter,
        const std::string& keyword,
        const DrillFilter& drill);
    static ProxyLogEntry ConvertEventToLogEntry(const ConnectionEventRow& ev);
    std::vector<ProxyLogEntry> SnapshotLiveLogs() const;
};

} // namespace tl
