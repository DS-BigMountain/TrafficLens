#pragma once

#include "../common/Types.h"
#include "../probes/EtwNetworkProbe.h"
#include "../probes/ProxyApiProbe.h"
#include "../storage/ConfigStore.h"
#include "../storage/TrafficDatabase.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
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
};

struct LiveSummary {
    bool proxyEnabled = false;
    bool proxyConnected = false;
    std::string proxyStatus;
    bool etwEnabled = false;
    bool etwConnected = false;
    std::string etwStatus;
    int64_t liveDownloadBps = 0;
    int64_t liveUploadBps = 0;
};

class TelemetryCoordinator {
public:
    TelemetryCoordinator(ConfigStore& configStore, TrafficDatabase& database);
    ~TelemetryCoordinator();

    void Start();
    void Stop();

    void SetUiActive(bool active);
    bool IsUiActive() const { return uiActive_.load(); }

    AppConfig GetConfig() const;
    void UpdateConfig(const AppConfig& updated);

    TrafficDatabase& Database() { return database_; }
    ConfigStore& Store() { return configStore_; }

    LiveSummary GetLiveSummary(const std::string& scope = "ALL") const;
    std::vector<RateSample> GetRateHistory(const std::string& scope = "ALL") const;
    std::vector<LiveConnectionRow> GetLiveConnections() const;

    std::vector<WatchStatRow> ComputeWatchStats(
        const std::optional<std::string>& startBucket,
        const std::string& scope,
        const std::optional<std::string>& endBucket = std::nullopt) const;

    std::vector<DetailedFlowRow> GetWatchMatchedFlows(
        const WatchRule& rule,
        const std::optional<std::string>& startBucket,
        const std::string& scope,
        const std::optional<std::string>& endBucket = std::nullopt) const;

    void FlushNow();

private:
    ConfigStore& configStore_;
    TrafficDatabase& database_;

    mutable std::mutex configMutex_;
    AppConfig config_;

    std::atomic<bool> uiActive_{ true };
    std::atomic<bool> stopRequested_{ false };

    ProxyApiProbe proxyProbe_;
    EtwNetworkProbe etwProbe_;

    mutable std::mutex bufferMutex_;
    std::unordered_map<TrafficBucketKey, BytePair, TrafficBucketKeyHash> pending_;

    mutable std::mutex snapMutex_;
    std::unordered_map<std::string, ProbeSnapshot> latestSnapshots_;
    std::deque<RateSample> rateHistory_;

    std::thread flushThread_;
    std::mutex flushSleepMutex_;
    std::condition_variable flushSleepCv_;
    std::atomic<bool> autoPruneRequested_{ false };
    std::chrono::steady_clock::time_point lastAutoPrune_{};

    void ApplyProbeMode(bool restartProxy = true, bool restartEtw = true);
    void OnSnapshotAvailable(ProbeSnapshot snap);
    void FlushLoop();
    void RunAutoPruneIfNeeded(bool force);
};

} // namespace tl
