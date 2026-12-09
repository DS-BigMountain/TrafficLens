#include "TelemetryCoordinator.h"
#include "ProcessPathService.h"
#include "../probes/WatchRuleMatcher.h"
#include <algorithm>

namespace tl {

TelemetryCoordinator::TelemetryCoordinator(ConfigStore& configStore, TrafficDatabase& database)
    : configStore_(configStore),
      database_(database),
      config_(configStore.Load()),
      proxyProbe_(
          [this]() { return GetConfig(); },
          [this]() { return IsUiActive(); },
          [this](ProbeSnapshot s) { OnSnapshotAvailable(std::move(s)); }),
      etwProbe_([this](ProbeSnapshot s) { OnSnapshotAvailable(std::move(s)); }) {}

TelemetryCoordinator::~TelemetryCoordinator() {
    Stop();
}

void TelemetryCoordinator::SetUiActive(bool active) {
    uiActive_.store(active);
}

AppConfig TelemetryCoordinator::GetConfig() const {
    std::lock_guard<std::mutex> lock(configMutex_);
    return config_;
}

void TelemetryCoordinator::Start() {
    stopRequested_.store(false);
    ApplyProbeMode();
    if (!flushThread_.joinable()) {
        flushThread_ = std::thread([this]() { FlushLoop(); });
    }
}

void TelemetryCoordinator::Stop() {
    stopRequested_.store(true);
    flushSleepCv_.notify_all();
    proxyProbe_.Stop();
    etwProbe_.Stop();
    if (flushThread_.joinable()) flushThread_.join();
    FlushNow();
}

void TelemetryCoordinator::UpdateConfig(const AppConfig& updated) {
    AppConfig prev;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        prev = config_;
        config_ = updated;
    }
    configStore_.Save(updated);

    bool modeChanged = (prev.probeMode != updated.probeMode);
    bool proxyEndpointChanged =
        (prev.proxyEndpointMode != updated.proxyEndpointMode) ||
        (prev.manualHost != updated.manualHost) ||
        (prev.manualPort != updated.manualPort) ||
        (prev.manualSecret != updated.manualSecret);

    if (modeChanged || proxyEndpointChanged) {
        bool needProxy = (updated.probeMode == ProbeMode::ProxyOnly || updated.probeMode == ProbeMode::Dual);
        bool hadProxy  = (prev.probeMode == ProbeMode::ProxyOnly || prev.probeMode == ProbeMode::Dual);
        bool needEtw   = (updated.probeMode == ProbeMode::EtwOnly || updated.probeMode == ProbeMode::Dual);
        bool hadEtw    = (prev.probeMode == ProbeMode::EtwOnly || prev.probeMode == ProbeMode::Dual);

        bool restartProxy = (needProxy != hadProxy) || (needProxy && proxyEndpointChanged);
        bool restartEtw   = (needEtw != hadEtw);
        ApplyProbeMode(restartProxy, restartEtw);
    }

    if (updated.autoPruneDays > 0 && updated.autoPruneDays != prev.autoPruneDays) {
        autoPruneRequested_.store(true);
        flushSleepCv_.notify_all();
    }
}

void TelemetryCoordinator::ApplyProbeMode(bool restartProxy, bool restartEtw) {
    ProbeMode mode = GetConfig().probeMode;
    bool enableProxy = (mode == ProbeMode::ProxyOnly || mode == ProbeMode::Dual);
    bool enableEtw   = (mode == ProbeMode::EtwOnly || mode == ProbeMode::Dual);

    if (restartProxy) {
        proxyProbe_.Stop();
        {
            std::lock_guard<std::mutex> lock(snapMutex_);
            latestSnapshots_.erase("proxy");
        }
        if (enableProxy) proxyProbe_.Start();
    }

    if (restartEtw) {
        etwProbe_.Stop();
        {
            std::lock_guard<std::mutex> lock(snapMutex_);
            latestSnapshots_.erase("etw");
        }
        if (enableEtw) etwProbe_.Start();
    }
}

void TelemetryCoordinator::OnSnapshotAvailable(ProbeSnapshot snap) {
    if (!snap.deltas.empty()) {
        std::lock_guard<std::mutex> lock(bufferMutex_);
        for (const auto& d : snap.deltas) {
            if (d.uploadBytes <= 0 && d.downloadBytes <= 0) continue;
            TrafficBucketKey key{
                d.hourBucket, d.source, d.trafficType, d.process,
                d.host, d.destIp, d.destPort, d.protocol, d.rule, d.outbound
            };
            auto& cur = pending_[key];
            cur.up += d.uploadBytes;
            cur.down += d.downloadBytes;
        }
    }

    // 释放 deltas 避免快照常驻内存
    snap.deltas.clear();
    snap.deltas.shrink_to_fit();

    std::lock_guard<std::mutex> lock(snapMutex_);
    latestSnapshots_[snap.source] = std::move(snap);

    RateSample sample{};
    for (const auto& [_, s] : latestSnapshots_) {
        sample.downBps += s.liveDownloadBps;
        sample.upBps += s.liveUploadBps;
        sample.proxyDownBps += s.proxyDownBps;
        sample.proxyUpBps += s.proxyUpBps;
        sample.directDownBps += s.directDownBps;
        sample.directUpBps += s.directUpBps;
        sample.systemDownBps += s.systemDownBps;
        sample.systemUpBps += s.systemUpBps;
    }
    rateHistory_.push_back(sample);
    if (rateHistory_.size() > 60) rateHistory_.pop_front();
}

void TelemetryCoordinator::FlushLoop() {
    // 将持久化路径加载与首次自动清理延后至后台线程执行，避免冷启动阻塞主窗口首帧显示
    ProcessPathService::LoadPersistedPaths(database_.LoadProcessPaths());

    bool startupPrunePending = (GetConfig().autoPruneDays > 0);
    while (!stopRequested_.load()) {
        int sec = startupPrunePending ? 8 : std::clamp(static_cast<int>(GetConfig().flushIntervalSeconds), 5, 120);
        {
            std::unique_lock<std::mutex> lock(flushSleepMutex_);
            flushSleepCv_.wait_for(lock, std::chrono::seconds(sec), [this]() {
                return stopRequested_.load() || autoPruneRequested_.load();
            });
        }
        if (stopRequested_.load()) break;
        FlushNow();
        bool forcePrune = autoPruneRequested_.exchange(false) || startupPrunePending;
        startupPrunePending = false;
        RunAutoPruneIfNeeded(forcePrune);
    }
}

void TelemetryCoordinator::FlushNow() {
    std::unordered_map<TrafficBucketKey, BytePair, TrafficBucketKeyHash> batch;
    {
        std::lock_guard<std::mutex> lock(bufferMutex_);
        batch.swap(pending_);
    }
    database_.FlushBatch(batch, CurrentLocalTimestamp());
    auto dirtyPaths = ProcessPathService::DrainDirtyPaths();
    if (!dirtyPaths.empty()) {
        database_.SaveProcessPaths(dirtyPaths);
    }
}

void TelemetryCoordinator::RunAutoPruneIfNeeded(bool force) {
    int days = GetConfig().autoPruneDays;
    if (days <= 0) return;

    auto now = std::chrono::steady_clock::now();
    if (!force && lastAutoPrune_.time_since_epoch().count() != 0 &&
        (now - lastAutoPrune_) < std::chrono::hours(6)) {
        return;
    }
    lastAutoPrune_ = now;
    std::string cutoff = OffsetDaysHourBucket(-days, false);
    database_.DeleteBefore(cutoff, false);
}

LiveSummary TelemetryCoordinator::GetLiveSummary(const std::string& scope) const {
    LiveSummary s;
    ProbeMode mode = GetConfig().probeMode;
    s.proxyEnabled = (mode == ProbeMode::ProxyOnly || mode == ProbeMode::Dual);
    s.etwEnabled = (mode == ProbeMode::EtwOnly || mode == ProbeMode::Dual);
    s.proxyStatus = s.proxyEnabled ? proxyProbe_.StatusText() : "未启用";
    s.etwStatus = s.etwEnabled ? etwProbe_.StatusText() : "未启用";

    std::lock_guard<std::mutex> lock(snapMutex_);
    for (const auto& [src, snap] : latestSnapshots_) {
        if (scope == "PROXY") {
            s.liveDownloadBps += snap.proxyDownBps;
            s.liveUploadBps += snap.proxyUpBps;
        } else if (scope == "DIRECT") {
            s.liveDownloadBps += snap.directDownBps;
            s.liveUploadBps += snap.directUpBps;
        } else if (scope == "SYSTEM") {
            s.liveDownloadBps += snap.systemDownBps;
            s.liveUploadBps += snap.systemUpBps;
        } else {
            s.liveDownloadBps += snap.liveDownloadBps;
            s.liveUploadBps += snap.liveUploadBps;
        }
        if (src == "proxy") s.proxyConnected = snap.connected;
        else if (src == "etw") s.etwConnected = snap.connected;
    }
    return s;
}

std::vector<RateSample> TelemetryCoordinator::GetRateHistory(const std::string& scope) const {
    std::lock_guard<std::mutex> lock(snapMutex_);
    std::vector<RateSample> out;
    out.reserve(rateHistory_.size());
    for (const auto& r : rateHistory_) {
        RateSample proj = r;
        if (scope == "PROXY") {
            proj.downBps = r.proxyDownBps;
            proj.upBps = r.proxyUpBps;
        } else if (scope == "DIRECT") {
            proj.downBps = r.directDownBps;
            proj.upBps = r.directUpBps;
        } else if (scope == "SYSTEM") {
            proj.downBps = r.systemDownBps;
            proj.upBps = r.systemUpBps;
        }
        out.push_back(proj);
    }
    return out;
}

std::vector<LiveConnectionRow> TelemetryCoordinator::GetLiveConnections() const {
    std::vector<LiveConnectionRow> result;
    {
        std::lock_guard<std::mutex> lock(snapMutex_);
        for (const auto& [_, snap] : latestSnapshots_) {
            result.insert(result.end(), snap.liveConnections.begin(), snap.liveConnections.end());
        }
    }
    std::sort(result.begin(), result.end(), [](const LiveConnectionRow& a, const LiveConnectionRow& b) {
        int64_t ra = a.downloadRateBps + a.uploadRateBps;
        int64_t rb = b.downloadRateBps + b.uploadRateBps;
        if (ra != rb) return ra > rb;
        return a.TotalBytes() > b.TotalBytes();
    });
    return result;
}

std::vector<WatchStatRow> TelemetryCoordinator::ComputeWatchStats(
    const std::optional<std::string>& startBucket,
    const std::string& scope,
    const std::optional<std::string>& endBucket) const {
    auto flows = database_.QueryDetailedFlows(startBucket, scope, endBucket);
    auto liveConnections = GetLiveConnections();
    int64_t scopeGrandTotal = 0;
    for (const auto& f : flows) scopeGrandTotal += f.TotalBytes();

    AppConfig cfg = GetConfig();
    std::vector<WatchStatRow> rows;
    rows.reserve(cfg.watchRules.size());

    for (const auto& rule : cfg.watchRules) {
        WatchStatRow stat;
        stat.rule = rule;
        if (!rule.enabled) {
            rows.push_back(std::move(stat));
            continue;
        }

        CompiledWatchRule compiled(rule);
        for (const auto& f : flows) {
            if (compiled.Matches(f.destIp, f.destPort, f.protocol, f.process, f.host)) {
                stat.uploadBytes += f.uploadBytes;
                stat.downloadBytes += f.downloadBytes;
            }
        }
        for (const auto& c : liveConnections) {
            if (scope == "PROXY" && c.trafficType != "PROXY") continue;
            if (scope == "DIRECT" && c.trafficType != "DIRECT") continue;
            if (scope == "SYSTEM" && c.trafficType != "SYSTEM") continue;
            if (compiled.Matches(c.destIp, c.destPort, c.protocol, c.process, c.host)) {
                stat.liveDownloadBps += c.downloadRateBps;
                stat.liveUploadBps += c.uploadRateBps;
                ++stat.activeMatchCount;
            }
        }
        stat.sharePercent = scopeGrandTotal > 0
            ? (static_cast<double>(stat.TotalBytes()) * 100.0 / static_cast<double>(scopeGrandTotal))
            : 0.0;
        rows.push_back(std::move(stat));
    }

    return rows;
}

std::vector<DetailedFlowRow> TelemetryCoordinator::GetWatchMatchedFlows(
    const WatchRule& rule,
    const std::optional<std::string>& startBucket,
    const std::string& scope,
    const std::optional<std::string>& endBucket) const {
    auto flows = database_.QueryDetailedFlows(startBucket, scope, endBucket);
    CompiledWatchRule compiled(rule);
    std::vector<DetailedFlowRow> matched;
    for (auto& f : flows) {
        if (compiled.Matches(f.destIp, f.destPort, f.protocol, f.process, f.host)) {
            matched.push_back(std::move(f));
        }
    }
    return matched;
}

} // namespace tl
