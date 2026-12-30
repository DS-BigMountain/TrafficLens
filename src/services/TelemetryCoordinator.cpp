#include "TelemetryCoordinator.h"
#include "LanDeviceService.h"
#include "Localization.h"
#include "ProcessPathService.h"
#include "../core/Logger.h"
#include "../probes/WatchRuleMatcher.h"
#include <tlhelp32.h>
#include <winhttp.h>
#include <algorithm>
#include <sstream>

namespace tl {

namespace {

std::string NormalizeWinPathLower(std::string_view raw) {
    std::string out = ToLowerAscii(TrimAscii(raw));
    for (char& c : out) {
        if (c == '/') c = '\\';
    }
    if (out.rfind("\\\\?\\", 0) == 0) {
        out.erase(0, 4);
    }
    return out;
}

std::string NormalizeDirPrefixLower(std::string_view raw) {
    std::string out = NormalizeWinPathLower(raw);
    while (!out.empty() && (out.back() == '*' || out.back() == '\\')) {
        out.pop_back();
    }
    return out;
}

bool WildcardMatchLower(std::string_view pattern, std::string_view text) {
    size_t p = 0, t = 0, starIdx = std::string_view::npos, matchIdx = 0;
    while (t < text.size()) {
        if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == text[t])) {
            ++p;
            ++t;
        } else if (p < pattern.size() && pattern[p] == '*') {
            starIdx = p++;
            matchIdx = t;
        } else if (starIdx != std::string_view::npos) {
            p = starIdx + 1;
            t = ++matchIdx;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*') ++p;
    return p == pattern.size();
}

std::string QueryRegStringValue(HKEY hKey, const wchar_t* valueName) {
    DWORD type = 0;
    DWORD bytes = 0;
    if (RegQueryValueExW(hKey, valueName, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS || bytes == 0) {
        return {};
    }
    if (type != REG_SZ && type != REG_EXPAND_SZ) return {};
    std::vector<wchar_t> buf((bytes / sizeof(wchar_t)) + 2, L'\0');
    DWORD outBytes = bytes;
    if (RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &outBytes) != ERROR_SUCCESS) {
        return {};
    }
    return TrimAscii(WideToUtf8(buf.data()));
}

struct NtUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct NtSystemProcessIdInformation {
    PVOID ProcessId;
    NtUnicodeString ImageName;
};

using FnNtQuerySysInfo = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
constexpr ULONG kSysProcessIdInformation = 88;

std::vector<std::pair<std::wstring, std::wstring>> SnapshotDosDeviceMap() {
    std::vector<std::pair<std::wstring, std::wstring>> map;
    wchar_t drv[3] = { L'A', L':', L'\0' };
    wchar_t target[512]{};
    for (wchar_t c = L'A'; c <= L'Z'; ++c) {
        drv[0] = c;
        if (QueryDosDeviceW(drv, target, 512) > 0) {
            map.emplace_back(std::wstring(target), std::wstring(drv));
        }
    }
    return map;
}

std::wstring QueryPidDosPathFast(
    DWORD pid,
    FnNtQuerySysInfo fnNt,
    const std::vector<std::pair<std::wstring, std::wstring>>& dosMap) {
    if (pid <= 4) return {};
    if (fnNt) {
        wchar_t buf[1024]{};
        NtSystemProcessIdInformation info{};
        info.ProcessId = reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(pid));
        info.ImageName.Length = 0;
        info.ImageName.MaximumLength = sizeof(buf);
        info.ImageName.Buffer = buf;
        ULONG retLen = 0;
        if (fnNt(kSysProcessIdInformation, &info, sizeof(info), &retLen) == 0 && info.ImageName.Length > 0) {
            std::wstring ntPath(buf, info.ImageName.Length / sizeof(wchar_t));
            for (const auto& [dev, drv] : dosMap) {
                if (ntPath.size() > dev.size() &&
                    _wcsnicmp(ntPath.c_str(), dev.c_str(), dev.size()) == 0 &&
                    ntPath[dev.size()] == L'\\') {
                    return drv + ntPath.substr(dev.size());
                }
            }
        }
    }
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProc) {
        wchar_t pathBuf[MAX_PATH * 2]{};
        DWORD sz = MAX_PATH * 2;
        std::wstring found;
        if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &sz) && sz > 0) {
            found.assign(pathBuf, sz);
        }
        CloseHandle(hProc);
        if (!found.empty()) return found;
    }
    return {};
}

bool RuleMatchesTargetProcess(
    const ProcessProxyRule& r,
    const std::string& procKey,
    const std::string& procNameLower,
    const std::string& procStemLower,
    const std::string& normFullPathLower) {
    if (r.action == ProcessProxyRuleAction::Direct) return false;
    std::string targetTrim = TrimAscii(r.target);
    if (targetTrim.empty()) return false;

    if (r.matchMode == ProcessProxyMatchMode::ProcessName) {
        std::string patLower = ToLowerAscii(targetTrim);
        if (patLower.find('*') != std::string::npos || patLower.find('?') != std::string::npos) {
            return WildcardMatchLower(patLower, procNameLower);
        }
        return ProcessPathService::NormalizeProcessKey(targetTrim) == procKey ||
               patLower == procNameLower ||
               patLower == procStemLower;
    }

    if (r.matchMode == ProcessProxyMatchMode::FullPath) {
        if (normFullPathLower.empty()) return false;
        return NormalizeWinPathLower(targetTrim) == normFullPathLower;
    }

    // Directory 前缀匹配（目录边界严格校验，避免 C:\App 误命中 C:\App2）
    if (normFullPathLower.empty()) return false;
    std::string dirPrefix = NormalizeDirPrefixLower(targetTrim);
    if (dirPrefix.empty()) return false;
    return normFullPathLower.size() > dirPrefix.size() &&
           normFullPathLower.compare(0, dirPrefix.size(), dirPrefix) == 0 &&
           normFullPathLower[dirPrefix.size()] == '\\';
}

} // namespace

TelemetryCoordinator::TelemetryCoordinator(ConfigStore& configStore, TrafficDatabase& database)
    : configStore_(configStore),
      database_(database),
      config_(configStore.Load()),
      proxyProbe_(
          [this]() { return GetConfig(); },
          [this]() { return IsUiActive() || HasActiveRateAlertRules(); },
          deduplicator_,
          [this](ProbeSnapshot s) { OnSnapshotAvailable(std::move(s)); }),
      etwProbe_(deduplicator_, [this](ProbeSnapshot s) { OnSnapshotAvailable(std::move(s)); }),
      processProxy_(deduplicator_) {
    ApplyDeduplicatorConfig(config_);
    BindEngineCallbacks();
}

bool TelemetryCoordinator::StaticIsRedirectedPort(void* ctx, bool isUdp, bool isIpv6, uint16_t localPort) noexcept {
    auto* self = static_cast<TelemetryCoordinator*>(ctx);
    if (!self || self->stopRequested_.load(std::memory_order_acquire)) return false;
    return self->processProxy_.IsRedirectedLocalPort(isUdp, isIpv6, localPort);
}

void TelemetryCoordinator::BindEngineCallbacks() {
    proxyProbe_.SetAttributionResolver([this](bool isUdp, uint16_t srcPort, std::string& outProc, std::string& outPath) {
        if (stopRequested_.load(std::memory_order_acquire)) return false;
        return processProxy_.ResolveRelaySourcePort(isUdp, srcPort, outProc, outPath);
    });
    proxyProbe_.SetClashCoreInfoCallback([this](const ClashCoreInfo& info) {
        if (stopRequested_.load(std::memory_order_acquire)) return;
        processProxy_.UpdateClashCoreInfo(info);
    });
    proxyProbe_.SetEventBatchCallback([this](std::vector<TrafficDelta> deltas, std::vector<ConnectionEventRow> events) {
        if (stopRequested_.load(std::memory_order_acquire)) return;
        OnEventBatch(std::move(deltas), std::move(events));
    });
    proxyProbe_.SetRawLogCallback([this](ProxyLogEntry entry) {
        if (stopRequested_.load(std::memory_order_acquire)) return;
        OnProxyRawLog(std::move(entry));
    });
    processProxy_.SetRelayFailureCallback([this](ConnectionEventRow ev) {
        if (stopRequested_.load(std::memory_order_acquire)) return;
        OnRelayFailureEvent(std::move(ev));
    });
    deduplicator_.SetRedirectedPortCallback(&TelemetryCoordinator::StaticIsRedirectedPort, this);
    etwProbe_.SetProcessLifecycleCallbacks(
        [this](uint32_t pid, uint32_t parentPid, uint64_t createTime, const std::string& imagePath) {
            if (stopRequested_.load(std::memory_order_acquire)) return;
            processProxy_.OnProcessCreated(pid, parentPid, createTime, imagePath);
        },
        [this](uint32_t pid, uint64_t createTime) {
            if (stopRequested_.load(std::memory_order_acquire)) return;
            processProxy_.OnProcessExited(pid, createTime);
        });
    etwProbe_.SetDnsResolutionCallback(
        [this](uint32_t pid, const std::string& domain, const std::array<uint8_t, 16>& ipBytes, bool isIpv6) {
            if (stopRequested_.load(std::memory_order_acquire)) return;
            processProxy_.RecordDnsResolution(pid, domain, ipBytes, isIpv6);
        });
    etwProbe_.SetSocketCloseCallback(
        [this](bool isUdp, bool isIpv6, uint16_t localPort) {
            if (stopRequested_.load(std::memory_order_acquire)) return;
            processProxy_.OnSocketClosed(isUdp, isIpv6, localPort);
        });
}

void TelemetryCoordinator::UnbindEngineCallbacks() {
    proxyProbe_.SetAttributionResolver({});
    proxyProbe_.SetClashCoreInfoCallback({});
    proxyProbe_.SetEventBatchCallback({});
    proxyProbe_.SetRawLogCallback({});
    processProxy_.SetRelayFailureCallback({});
    deduplicator_.SetRedirectedPortCallback(nullptr, nullptr);
    deduplicator_.SetRedirectedPortPredicate({});
    etwProbe_.SetProcessLifecycleCallbacks({}, {});
    etwProbe_.SetDnsResolutionCallback({});
    etwProbe_.SetSocketCloseCallback({});
}

TelemetryCoordinator::~TelemetryCoordinator() {
    Stop();
}

void TelemetryCoordinator::SetUiActive(bool active) {
    bool prev = uiActive_.exchange(active);
    if (active && !prev) {
        proxyProbe_.WakeUp();
    }
}

bool TelemetryCoordinator::HasActiveRateAlertRules() const {
    std::lock_guard<std::mutex> lock(configMutex_);
    for (const auto& r : config_.watchRules) {
        if (r.enabled && r.rateAlertBps > 0) return true;
    }
    return false;
}

void TelemetryCoordinator::SetAlertCallback(AlertCallback cb) {
    std::lock_guard<std::mutex> lock(alertMutex_);
    alertCallback_ = std::move(cb);
}

AppConfig TelemetryCoordinator::GetConfig() const {
    std::lock_guard<std::mutex> lock(configMutex_);
    return config_;
}

void TelemetryCoordinator::ApplyDeduplicatorConfig(const AppConfig& cfg) {
    deduplicator_.SetOptions(cfg.dualDeduplicate, cfg.ignoreLanTrafficInEtw);
    deduplicator_.UpdateExcludedProcesses(cfg.dualExcludeProcesses.empty()
        ? AppConfig::DefaultDualExcludeProcesses() : cfg.dualExcludeProcesses);
}

void TelemetryCoordinator::Start() {
    stopRequested_.store(false, std::memory_order_release);
    BindEngineCallbacks();
    LanDeviceService::Start();
    ApplyProbeMode();
    {
        AppConfig cfg = GetConfig();
        ClashCoreInfo core;
        if (cfg.processProxy.enabled && !stopRequested_.load(std::memory_order_acquire)) {
            core = ProxyApiProbe::FetchClashCoreInfo(cfg, nullptr, &stopRequested_);
        }
        std::lock_guard<std::mutex> pl(probeLifecycleMutex_);
        if (!stopRequested_.load(std::memory_order_acquire)) {
            AppConfig latest = GetConfig();
            deduplicator_.SetSelfRelayPid(latest.processProxy.enabled ? static_cast<uint32_t>(GetCurrentProcessId()) : 0);
            if (latest.processProxy.enabled) {
                if (core.apiConnected) processProxy_.UpdateClashCoreInfo(core);
                processProxy_.ApplyConfig(latest.processProxy, latest.dualExcludeProcesses.empty()
                    ? AppConfig::DefaultDualExcludeProcesses() : latest.dualExcludeProcesses);
            }
        }
    }
    if (!flushThread_.joinable()) {
        flushThread_ = std::thread([this]() { FlushLoop(); });
    }
    if (!synthThread_.joinable()) {
        synthThread_ = std::thread([this]() { SynthClockLoop(); });
    }
}

void TelemetryCoordinator::Stop() {
    {
        std::lock_guard<std::mutex> fl(flushSleepMutex_);
        std::lock_guard<std::mutex> sl(synthSleepMutex_);
        stopRequested_.store(true, std::memory_order_release);
    }
    UnbindEngineCallbacks();
    flushSleepCv_.notify_all();
    synthSleepCv_.notify_all();
    {
        std::lock_guard<std::mutex> pl(probeLifecycleMutex_);
        processProxy_.Stop();
        deduplicator_.SetSelfRelayPid(0);
        proxyProbe_.Stop();
        etwProbe_.Stop();
    }
    if (synthThread_.joinable()) synthThread_.join();
    if (flushThread_.joinable()) flushThread_.join();
    FlushNow();
    LanDeviceService::Shutdown();
}

void TelemetryCoordinator::UpdateConfig(const AppConfig& rawUpdated) {
    std::lock_guard<std::mutex> writeLock(configWriteMutex_);
    UpdateConfigLocked(rawUpdated);
}

void TelemetryCoordinator::UpdateConfigLocked(AppConfig updated) {
    updated.processProxy.EnsureValidGroups();
    AppConfig prev;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        prev = config_;
        config_ = updated;
        configVersion_.fetch_add(1, std::memory_order_release);
    }
    configStore_.Save(updated);
    ApplyDeduplicatorConfig(updated);

    bool modeChanged = (prev.probeMode != updated.probeMode);
    bool proxyEndpointChanged =
        (prev.proxyEndpointMode != updated.proxyEndpointMode) ||
        (prev.manualHost != updated.manualHost) ||
        (prev.manualPort != updated.manualPort) ||
        (prev.manualSecret != updated.manualSecret) ||
        (prev.preferredPipeName != updated.preferredPipeName) ||
        (prev.useWebSocketProxy != updated.useWebSocketProxy);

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
        {
            std::lock_guard<std::mutex> lk(flushSleepMutex_);
            autoPruneRequested_.store(true, std::memory_order_release);
        }
        flushSleepCv_.notify_all();
    }

    // 同步应用进程透明代理引擎配置（阻塞探测在锁外完成，状态切换受 probeLifecycleMutex_ 保护）
    bool fetchedCore = false;
    ClashCoreInfo core;
    if (updated.processProxy.enabled && !prev.processProxy.enabled && !stopRequested_.load(std::memory_order_acquire)) {
        core = proxyProbe_.CoreInfo();
        if (!core.apiConnected) core = ProxyApiProbe::FetchClashCoreInfo(updated, nullptr, &stopRequested_);
        fetchedCore = true;
    }
    {
        std::lock_guard<std::mutex> pl(probeLifecycleMutex_);
        if (stopRequested_.load(std::memory_order_acquire)) return;
        deduplicator_.SetSelfRelayPid(updated.processProxy.enabled ? static_cast<uint32_t>(GetCurrentProcessId()) : 0);
        if (fetchedCore) {
            processProxy_.UpdateClashCoreInfo(core);
        }
        processProxy_.ApplyConfig(updated.processProxy, updated.dualExcludeProcesses.empty()
            ? AppConfig::DefaultDualExcludeProcesses() : updated.dualExcludeProcesses);
    }
}

void TelemetryCoordinator::UpdateUiGeometry(
    const std::optional<WindowPlacementConfig>& placement,
    const std::unordered_map<std::string, std::vector<int>>& columnWidths) {
    std::lock_guard<std::mutex> writeLock(configWriteMutex_);
    AppConfig toSave;
    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        if (placement.has_value() && placement->valid && config_.rememberWindowPlacement) {
            const auto& cur = config_.windowPlacement;
            const auto& next = *placement;
            if (cur.valid != next.valid || cur.x != next.x || cur.y != next.y
                || cur.width != next.width || cur.height != next.height
                || cur.maximized != next.maximized) {
                config_.windowPlacement = next;
                changed = true;
            }
        }
        for (const auto& [tableId, widths] : columnWidths) {
            auto it = config_.columnWidths.find(tableId);
            if (it == config_.columnWidths.end() || it->second != widths) {
                config_.columnWidths[tableId] = widths;
                changed = true;
            }
        }
        if (changed) {
            configVersion_.fetch_add(1, std::memory_order_release);
            toSave = config_;
        }
    }
    if (changed) {
        configStore_.Save(toSave);
    }
}

void TelemetryCoordinator::ReconnectProbes() {
    Logger::Info("TelemetryCoordinator", "Manual probe reconnect requested.");
    ApplyProbeMode(true, true);
}

void TelemetryCoordinator::ApplyProbeMode(bool restartProxy, bool restartEtw) {
    std::lock_guard<std::mutex> pl(probeLifecycleMutex_);
    if (stopRequested_.load(std::memory_order_acquire)) return;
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
    if (!snap.deltas.empty() || !snap.events.empty()) {
        std::lock_guard<std::mutex> lock(bufferMutex_);
        for (const auto& d : snap.deltas) {
            if (d.uploadBytes <= 0 && d.downloadBytes <= 0 && d.connCount <= 0 && d.failCount <= 0) continue;
            int64_t hrEpoch = d.hourEpoch > 0 ? d.hourEpoch : EpochFromLocalHourBucket(d.hourBucket);
            if (hrEpoch <= 0) hrEpoch = CurrentUtcHourEpoch();
            TrafficBucketKey key{
                hrEpoch,
                d.hourBucket.empty() ? LocalHourBucketFromEpoch(hrEpoch) : d.hourBucket,
                d.source, d.trafficType, d.process,
                d.host, d.destIp, d.destPort, d.protocol, d.rule, d.outbound,
                d.sourceIp.empty() ? "127.0.0.1" : d.sourceIp,
                d.inboundPort,
                d.inboundType
            };
            auto& cur = pending_[key];
            cur.up += d.uploadBytes;
            cur.down += d.downloadBytes;
            cur.connCount += d.connCount;
            cur.failCount += d.failCount;
        }
        for (auto& ev : snap.events) {
            if (snap.source == "etw") {
                OnProxyRawLog(ConvertEventToLogEntry(ev));
            }
            if (pendingEvents_.size() >= 4096) pendingEvents_.pop_front();
            pendingEvents_.push_back(std::move(ev));
        }
        // 背压保护：内存中待刷盘桶数或事件数过大时提前唤醒落盘线程
        if (pending_.size() >= 4000 || pendingEvents_.size() >= 512) {
            flushSleepCv_.notify_one();
        }
    }

    snap.deltas.clear();
    snap.deltas.shrink_to_fit();
    snap.events.clear();
    snap.events.shrink_to_fit();

    std::lock_guard<std::mutex> lock(snapMutex_);
    if (snap.source == "etw" && snap.excludedEtwBytes > 0) {
        totalExcludedEtwBytes_ += snap.excludedEtwBytes;
    }
    latestSnapshots_[snap.source] = std::move(snap);
}

void TelemetryCoordinator::OnEventBatch(std::vector<TrafficDelta> deltas, std::vector<ConnectionEventRow> events) {
    if (deltas.empty() && events.empty()) return;
    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(bufferMutex_);

    if (recentDialErrors_.size() > 1024) {
        for (auto it = recentDialErrors_.begin(); it != recentDialErrors_.end();) {
            if (it->second <= now) it = recentDialErrors_.erase(it);
            else ++it;
        }
    }

    for (const auto& d : deltas) {
        if (d.uploadBytes <= 0 && d.downloadBytes <= 0 && d.connCount <= 0 && d.failCount <= 0) continue;
        int64_t hrEpoch = d.hourEpoch > 0 ? d.hourEpoch : EpochFromLocalHourBucket(d.hourBucket);
        if (hrEpoch <= 0) hrEpoch = CurrentUtcHourEpoch();
        TrafficBucketKey key{
            hrEpoch,
            d.hourBucket.empty() ? LocalHourBucketFromEpoch(hrEpoch) : d.hourBucket,
            d.source, d.trafficType, d.process,
            d.host, d.destIp, d.destPort, d.protocol, d.rule, d.outbound,
            d.sourceIp.empty() ? "127.0.0.1" : d.sourceIp,
            d.inboundPort,
            d.inboundType
        };
        auto& cur = pending_[key];
        cur.up += d.uploadBytes;
        cur.down += d.downloadBytes;
        cur.connCount += d.connCount;
        cur.failCount += d.failCount;
    }

    for (auto& ev : events) {
        if (ev.eventKind == "DIAL_ERROR") {
            std::string hostKey = ToLowerAscii(ev.host.empty() ? ev.destIp : ev.host);
            std::string dedupKey = ToLowerAscii(ev.process) + "|" + hostKey + "|" + std::to_string(ev.destPort);
            recentDialErrors_[dedupKey] = now + std::chrono::seconds(3);
            if (!ev.destIp.empty() && !EqualsIgnoreCase(ev.destIp, ev.host)) {
                std::string ipKey = ToLowerAscii(ev.process) + "|" + ToLowerAscii(ev.destIp) + "|" + std::to_string(ev.destPort);
                recentDialErrors_[ipKey] = now + std::chrono::seconds(3);
            }
        }
        if (pendingEvents_.size() >= 4096) pendingEvents_.pop_front();
        pendingEvents_.push_back(std::move(ev));
    }

    if (pending_.size() >= 4000 || pendingEvents_.size() >= 512) {
        flushSleepCv_.notify_one();
    }
}

void TelemetryCoordinator::OnRelayFailureEvent(ConnectionEventRow ev) {
    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(bufferMutex_);

    // 若代理内核已在 3 秒内针对同一进程与目标记录了 DIAL_ERROR，则抑制重复的 RELAY_ERROR 计数
    std::string hostKey = ToLowerAscii(ev.host.empty() ? ev.destIp : ev.host);
    std::string k1 = ToLowerAscii(ev.process) + "|" + hostKey + "|" + std::to_string(ev.destPort);
    auto it1 = recentDialErrors_.find(k1);
    if (it1 != recentDialErrors_.end() && it1->second > now) return;
    if (!ev.destIp.empty()) {
        std::string k2 = ToLowerAscii(ev.process) + "|" + ToLowerAscii(ev.destIp) + "|" + std::to_string(ev.destPort);
        auto it2 = recentDialErrors_.find(k2);
        if (it2 != recentDialErrors_.end() && it2->second > now) return;
    }

    int64_t ts = ev.timestampEpoch > 0 ? ev.timestampEpoch : CurrentUtcEpochSeconds();
    int64_t hrEpoch = FloorToHourEpoch(ts);
    TrafficBucketKey key{
        hrEpoch,
        LocalHourBucketFromEpoch(hrEpoch),
        "process_proxy",
        ev.trafficType.empty() ? "PROXY" : ev.trafficType,
        ev.process.empty() ? "<system/unknown>" : ev.process,
        ev.host,
        ev.destIp.empty() ? ev.host : ev.destIp,
        ev.destPort,
        ev.protocol.empty() ? "TCP" : ev.protocol,
        ev.rule.empty() ? "ProcessProxy" : ev.rule,
        ev.outbound.empty() ? "SOCKS5" : ev.outbound,
        ev.sourceIp.empty() ? "127.0.0.1" : ev.sourceIp,
        0,
        "ProcessProxy"
    };
    auto& cur = pending_[key];
    cur.connCount += 1;
    cur.failCount += 1;

    if (pendingEvents_.size() >= 4096) pendingEvents_.pop_front();
    ProxyLogEntry relayLog = ConvertEventToLogEntry(ev);
    pendingEvents_.push_back(std::move(ev));

    if (pending_.size() >= 4000 || pendingEvents_.size() >= 512) {
        flushSleepCv_.notify_one();
    }
    OnProxyRawLog(std::move(relayLog));
}

void TelemetryCoordinator::OnProxyRawLog(ProxyLogEntry entry) {
    entry.seq = logSeq_.fetch_add(1, std::memory_order_relaxed) + 1;
    std::lock_guard<std::mutex> lock(rawLogMutex_);
    if (liveLogs_.size() >= 8000) {
        liveLogs_.pop_front();
    }
    liveLogs_.push_back(std::move(entry));
}

std::vector<ProxyLogEntry> TelemetryCoordinator::SnapshotLiveLogs(uint64_t minSeq) const {
    std::lock_guard<std::mutex> lock(rawLogMutex_);
    if (liveLogs_.empty()) return {};
    if (minSeq == 0) {
        return std::vector<ProxyLogEntry>(liveLogs_.begin(), liveLogs_.end());
    }
    std::vector<ProxyLogEntry> out;
    for (auto it = liveLogs_.rbegin(); it != liveLogs_.rend(); ++it) {
        if (it->seq <= minSeq) break;
        out.push_back(*it);
    }
    std::reverse(out.begin(), out.end());
    return out;
}

ProxyLogEntry TelemetryCoordinator::ConvertEventToLogEntry(const ConnectionEventRow& ev) {
    ProxyLogEntry e;
    e.timestampEpoch = ev.timestampEpoch;
    e.timestampMs = 0;
    e.source = ev.source.empty() ? "db_event" : ev.source;
    e.eventKind = ev.eventKind;
    e.trafficType = ev.trafficType;
    e.protocol = ev.protocol.empty() ? "TCP" : ev.protocol;
    e.sourceIp = ev.sourceIp.empty() ? "127.0.0.1" : ev.sourceIp;
    e.process = ev.process.empty() ? "<system/unknown>" : ev.process;
    e.host = ev.host;
    e.destIp = ev.destIp;
    e.destPort = ev.destPort;
    e.rule = ev.rule;
    e.outbound = ev.outbound;

    if (ev.eventKind == "DIAL_ERROR") e.level = "WARNING";
    else if (ev.eventKind == "RELAY_ERROR") e.level = "ERROR";
    else e.level = "INFO";

    std::string dst = ev.host.empty() ? ev.destIp : ev.host;
    if (ev.destPort > 0) dst += ":" + std::to_string(ev.destPort);
    if (!ev.destIp.empty() && !ev.host.empty() && !EqualsIgnoreCase(ev.destIp, ev.host)) {
        dst += " (" + ev.destIp + ")";
    }
    std::string srcTok = e.sourceIp + "(" + e.process + ")";
    std::string protoTag = "[" + e.protocol + "] ";

    if (ev.eventKind == "DIAL_ERROR") {
        std::string ob = ev.outbound.empty() ? "DIRECT" : ev.outbound;
        std::string matchPart = (!ev.rule.empty() && ev.rule != "<none>") ? (" (match " + ev.rule + ")") : "";
        e.payload = protoTag + "dial " + ob + matchPart + " " + srcTok + " --> " + dst;
        if (!ev.errorReason.empty()) e.payload += " error: " + ev.errorReason;
    } else if (ev.eventKind == "RELAY_ERROR") {
        e.payload = protoTag + srcTok + " --> " + dst + " [ProcessProxy]";
        if (!ev.errorReason.empty()) e.payload += " error: " + ev.errorReason;
    } else if (ev.source == "etw") {
        e.payload = protoTag + srcTok + " --> " + dst + " [ETW] using " + (ev.outbound.empty() ? "SYSTEM" : ev.outbound);
    } else {
        std::string rulePart = (!ev.rule.empty() && ev.rule != "<none>") ? (" match " + ev.rule) : "";
        std::string obPart = ev.outbound.empty() ? "<unknown>" : ev.outbound;
        e.payload = protoTag + srcTok + " --> " + dst + rulePart + " using " + obPart;
        if (ev.eventKind == "CONNECTED" && !ev.errorReason.empty()) {
            e.payload += " (" + ev.errorReason + ")";
        }
    }
    return e;
}

void TelemetryCoordinator::SynthClockLoop() {
    int alertCounter = 0;
    while (!stopRequested_.load()) {
        {
            std::unique_lock<std::mutex> lock(synthSleepMutex_);
            synthSleepCv_.wait_for(lock, std::chrono::seconds(1), [this]() { return stopRequested_.load(); });
        }
        if (stopRequested_.load()) break;

        // 严格 1 Hz 均匀合成时间轴（彻底消除单/双探针异频写入波形抖动）
        RateSample sample{};
        {
            std::lock_guard<std::mutex> lock(snapMutex_);
            for (const auto& [_, s] : latestSnapshots_) {
                if (!s.connected) continue;
                sample.downBps += s.liveDownloadBps;
                sample.upBps += s.liveUploadBps;
                sample.proxyDownBps += s.proxyDownBps;
                sample.proxyUpBps += s.proxyUpBps;
                sample.directDownBps += s.directDownBps;
                sample.directUpBps += s.directUpBps;
                sample.systemDownBps += s.systemDownBps;
                sample.systemUpBps += s.systemUpBps;
                sample.rejectDownBps += s.rejectDownBps;
                sample.rejectUpBps += s.rejectUpBps;
            }
            rateHistory_.push_back(sample);
            while (rateHistory_.size() > 60) rateHistory_.pop_front();
        }

        if (++alertCounter % 5 == 0) {
            EvaluateLiveRateAlerts();
        }
    }
}

void TelemetryCoordinator::EvaluateLiveRateAlerts() {
    AlertCallback cb;
    {
        std::lock_guard<std::mutex> lock(alertMutex_);
        cb = alertCallback_;
    }
    if (!cb) return;

    AppConfig cfg = GetConfig();
    bool hasRateAlert = false;
    for (const auto& r : cfg.watchRules) {
        if (r.enabled && r.rateAlertBps > 0) {
            hasRateAlert = true;
            break;
        }
    }
    if (!hasRateAlert) return;

    auto liveConns = GetLiveConnections();
    std::vector<ParsedIp> parsedLiveIps;
    parsedLiveIps.reserve(liveConns.size());
    for (const auto& c : liveConns) {
        parsedLiveIps.push_back(ParsedIp::Parse(c.destIp));
    }

    auto now = std::chrono::steady_clock::now();
    for (const auto& rule : cfg.watchRules) {
        if (!rule.enabled || rule.rateAlertBps <= 0) continue;
        CompiledWatchRule compiled(rule);
        int64_t rateSum = 0;
        for (size_t i = 0; i < liveConns.size(); ++i) {
            const auto& c = liveConns[i];
            if (compiled.MatchesParsed(parsedLiveIps[i], c.destPort, c.protocol, c.process, c.host, c.outbound)) {
                rateSum += c.downloadRateBps + c.uploadRateBps;
            }
        }
        if (rateSum >= rule.rateAlertBps) {
            std::string coolKey = "rate|" + rule.id;
            bool fire = false;
            {
                std::lock_guard<std::mutex> lock(alertMutex_);
                auto it = alertCooldown_.find(coolKey);
                if (it == alertCooldown_.end() || (now - it->second) >= std::chrono::minutes(5)) {
                    alertCooldown_[coolKey] = now;
                    fire = true;
                }
            }
            if (fire) {
                std::string dispName = CompiledWatchRule::LocalizedDisplayName(rule);
                std::string msg = Localization::F2("Watch.AlertRateHit", dispName, FormatRate(rateSum));
                Logger::Warn("WatchAlert", msg);
                cb("TrafficLens", msg);
            }
        }
    }
}

void TelemetryCoordinator::EvaluateDailyQuotaAlerts() {
    AlertCallback cb;
    {
        std::lock_guard<std::mutex> lock(alertMutex_);
        cb = alertCallback_;
    }
    if (!cb) return;

    AppConfig cfg = GetConfig();
    bool needTodayDb = false;
    for (const auto& r : cfg.watchRules) {
        if (r.enabled && r.dailyQuotaBytes > 0) {
            needTodayDb = true;
            break;
        }
    }
    if (!needTodayDb) return;

    SYSTEMTIME td = LocalDateFromOffsetDays(0);
    int64_t todayStart = FloorToHourEpoch(LocalSystemTimeToUtcEpoch(td));
    std::vector<DetailedFlowRow> todayFlows;
    {
        auto snapGuard = database_.AcquireReadSnapshotGuard();
        todayFlows = database_.QueryDetailedFlowsEpoch(todayStart, std::nullopt, "ALL", {});
        auto pend = SnapshotPending();
        pend.ForEach([&](const TrafficBucketKey& k, const TrafficMetrics& v) {
            if (k.hourEpoch < todayStart) return;
            DetailedFlowRow f;
            f.source = k.source;
            f.trafficType = k.trafficType;
            f.process = k.process;
            f.host = k.host;
            f.destIp = k.destIp;
            f.destPort = k.destPort;
            f.protocol = k.protocol;
            f.rule = k.rule;
            f.outbound = k.outbound;
            f.sourceIp = k.sourceIp;
            f.inboundPort = k.inboundPort;
            f.inboundType = k.inboundType;
            f.uploadBytes = v.up;
            f.downloadBytes = v.down;
            f.connCount = v.connCount;
            f.failCount = v.failCount;
            todayFlows.push_back(std::move(f));
        });
    }

    std::vector<ParsedIp> parsedTodayIps;
    parsedTodayIps.reserve(todayFlows.size());
    for (const auto& f : todayFlows) {
        parsedTodayIps.push_back(ParsedIp::Parse(f.destIp));
    }

    auto now = std::chrono::steady_clock::now();
    for (const auto& rule : cfg.watchRules) {
        if (!rule.enabled || rule.dailyQuotaBytes <= 0) continue;
        CompiledWatchRule compiled(rule);
        int64_t todaySum = 0;
        for (size_t i = 0; i < todayFlows.size(); ++i) {
            const auto& f = todayFlows[i];
            if (compiled.MatchesParsed(parsedTodayIps[i], f.destPort, f.protocol, f.process, f.host, f.outbound)) {
                todaySum += f.TotalBytes();
            }
        }
        if (todaySum >= rule.dailyQuotaBytes) {
            std::string coolKey = "quota|" + rule.id;
            bool fire = false;
            {
                std::lock_guard<std::mutex> lock(alertMutex_);
                auto it = alertCooldown_.find(coolKey);
                if (it == alertCooldown_.end() || (now - it->second) >= std::chrono::minutes(15)) {
                    alertCooldown_[coolKey] = now;
                    fire = true;
                }
            }
            if (fire) {
                std::string dispName = CompiledWatchRule::LocalizedDisplayName(rule);
                std::string msg = Localization::F2("Watch.AlertQuotaHit", dispName, FormatBytes(todaySum));
                Logger::Warn("WatchAlert", msg);
                cb("TrafficLens", msg);
            }
        }
    }
}

void TelemetryCoordinator::FlushLoop() {
    ProcessPathService::LoadPersistedPaths(database_.LoadProcessPaths());

    bool startupPrunePending = (GetConfig().autoPruneDays > 0);
    while (!stopRequested_.load(std::memory_order_acquire)) {
        int sec = startupPrunePending ? 8 : std::clamp(static_cast<int>(GetConfig().flushIntervalSeconds), 5, 120);
        {
            std::unique_lock<std::mutex> lock(flushSleepMutex_);
            flushSleepCv_.wait_for(lock, std::chrono::seconds(sec), [this]() {
                return stopRequested_.load(std::memory_order_acquire) ||
                       autoPruneRequested_.load(std::memory_order_acquire) ||
                       powerResumeRequested_.load(std::memory_order_acquire);
            });
        }
        if (stopRequested_.load(std::memory_order_acquire)) break;
        if (powerResumeRequested_.exchange(false, std::memory_order_acq_rel)) {
            {
                std::lock_guard<std::mutex> lock(snapMutex_);
                rateHistory_.clear();
            }
            ApplyProbeMode(true, true);
            AppConfig cfg = GetConfig();
            ClashCoreInfo core;
            if (cfg.processProxy.enabled && !stopRequested_.load(std::memory_order_acquire)) {
                core = ProxyApiProbe::FetchClashCoreInfo(cfg, nullptr, &stopRequested_);
            }
            {
                std::lock_guard<std::mutex> pl(probeLifecycleMutex_);
                if (!stopRequested_.load(std::memory_order_acquire)) {
                    AppConfig latest = GetConfig();
                    deduplicator_.SetSelfRelayPid(latest.processProxy.enabled ? static_cast<uint32_t>(GetCurrentProcessId()) : 0);
                    if (latest.processProxy.enabled) {
                        if (core.apiConnected) processProxy_.UpdateClashCoreInfo(core);
                        processProxy_.Stop();
                        processProxy_.ApplyConfig(latest.processProxy, latest.dualExcludeProcesses.empty()
                            ? AppConfig::DefaultDualExcludeProcesses() : latest.dualExcludeProcesses);
                    }
                }
            }
        }
        if (stopRequested_.load(std::memory_order_acquire)) break;
        FlushNow();
        if (!stopRequested_.load(std::memory_order_acquire)) {
            EvaluateDailyQuotaAlerts();
        }
        bool forcePrune = autoPruneRequested_.exchange(false, std::memory_order_acq_rel) || startupPrunePending;
        startupPrunePending = false;
        RunAutoPruneIfNeeded(forcePrune);
    }
}

void TelemetryCoordinator::FlushNow() {
    std::lock_guard<std::mutex> flushLock(flushMutex_);
    auto batchPtr = std::make_shared<PendingMap>();
    auto evBatchPtr = std::make_shared<std::vector<ConnectionEventRow>>();
    {
        std::lock_guard<std::mutex> lock(bufferMutex_);
        batchPtr->swap(pending_);
        if (!batchPtr->empty()) {
            inFlightPending_ = batchPtr;
        }
        if (!pendingEvents_.empty()) {
            evBatchPtr->assign(std::make_move_iterator(pendingEvents_.begin()), std::make_move_iterator(pendingEvents_.end()));
            pendingEvents_.clear();
            inFlightEvents_ = evBatchPtr;
        }
    }
    if (!batchPtr->empty() || !evBatchPtr->empty()) {
        auto t0 = std::chrono::steady_clock::now();
        bool committedClearDone = false;
        bool ok = database_.FlushBatch(*batchPtr, *evBatchPtr, CurrentLocalTimestamp(), [&]() {
            std::lock_guard<std::mutex> lock(bufferMutex_);
            inFlightPending_.reset();
            inFlightEvents_.reset();
            committedClearDone = true;
        });
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        lastFlushDurationMs_.store(ms, std::memory_order_relaxed);
        if (!ok || !committedClearDone) {
            std::lock_guard<std::mutex> lock(bufferMutex_);
            inFlightPending_.reset();
            inFlightEvents_.reset();
            if (!ok) {
                flushFailureCount_.fetch_add(1, std::memory_order_relaxed);
                for (const auto& [k, v] : *batchPtr) {
                    auto& dst = pending_[k];
                    dst.up += v.up;
                    dst.down += v.down;
                    dst.connCount += v.connCount;
                    dst.failCount += v.failCount;
                }
                for (const auto& ev : *evBatchPtr) {
                    if (pendingEvents_.size() >= 4096) pendingEvents_.pop_front();
                    pendingEvents_.push_back(ev);
                }
            }
        }
        if (!ok) {
            Logger::Warn("TelemetryCoordinator", "FlushBatch failed; re-queued " + std::to_string(batchPtr->size()) + " buckets and " + std::to_string(evBatchPtr->size()) + " events.");
        }
    }
    auto dirtyPaths = ProcessPathService::DrainDirtyPaths();
    if (!dirtyPaths.empty()) {
        database_.SaveProcessPaths(dirtyPaths);
    }
}

void TelemetryCoordinator::ClearAllHistory() {
    std::lock_guard<std::mutex> flushLock(flushMutex_);
    {
        std::lock_guard<std::mutex> lock(bufferMutex_);
        pending_.clear();
        inFlightPending_.reset();
        pendingEvents_.clear();
        inFlightEvents_.reset();
        recentDialErrors_.clear();
    }
    {
        std::lock_guard<std::mutex> lock(rawLogMutex_);
        liveLogs_.clear();
    }
    {
        std::lock_guard<std::mutex> lock(snapMutex_);
        totalExcludedEtwBytes_ = 0;
    }
    ProcessPathService::DrainDirtyPaths();
    database_.ClearAllData();
}

bool TelemetryCoordinator::RestoreDatabaseFrom(const std::wstring& srcPath) {
    std::lock_guard<std::mutex> flushLock(flushMutex_);
    bool ok = database_.RestoreFrom(srcPath);
    if (ok) {
        {
            std::lock_guard<std::mutex> lock(bufferMutex_);
            pending_.clear();
            inFlightPending_.reset();
            pendingEvents_.clear();
            inFlightEvents_.reset();
            recentDialErrors_.clear();
        }
        {
            std::lock_guard<std::mutex> lock(rawLogMutex_);
            liveLogs_.clear();
        }
        {
            std::lock_guard<std::mutex> lock(snapMutex_);
            totalExcludedEtwBytes_ = 0;
        }
        ProcessPathService::ClearCacheAndDirtyPaths();
        ProcessPathService::LoadPersistedPaths(database_.LoadProcessPaths());
    }
    return ok;
}

void TelemetryCoordinator::EmergencyFlushOnShutdown() {
    stopRequested_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> pl(probeLifecycleMutex_);
        processProxy_.EmergencyStop();
        deduplicator_.SetSelfRelayPid(0);
    }
    FlushNow();
    database_.CheckpointWal(true);
}

void TelemetryCoordinator::EmergencyStopOnCrash() {
    // 崩溃处理器中仅做无锁、无 COM、无 SQLite 的驱动过滤表解除，避免宿主断网与二次死锁
    processProxy_.EmergencyResetNdisOnly();
}

void TelemetryCoordinator::OnPowerEvent(bool resuming) {
    if (!resuming) {
        FlushNow();
        database_.CheckpointWal(false);
    } else {
        {
            std::lock_guard<std::mutex> lk(flushSleepMutex_);
            powerResumeRequested_.store(true, std::memory_order_release);
        }
        flushSleepCv_.notify_all();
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
    int64_t cutoffEpoch = CurrentUtcHourEpoch() - static_cast<int64_t>(days) * 86400LL;
    int deleted = database_.DeleteBeforeEpoch(cutoffEpoch, true);
    if (deleted > 0) {
        Logger::Info("TelemetryCoordinator", "Auto-pruned " + std::to_string(deleted) + " expired hourly rows.");
    }
}

TelemetryCoordinator::PendingSnapshot TelemetryCoordinator::SnapshotPending() const {
    std::lock_guard<std::mutex> lock(bufferMutex_);
    return { pending_, inFlightPending_ };
}

std::vector<ConnectionEventRow> TelemetryCoordinator::SnapshotPendingEvents() const {
    std::lock_guard<std::mutex> lock(bufferMutex_);
    std::vector<ConnectionEventRow> out;
    size_t inFlightSz = inFlightEvents_ ? inFlightEvents_->size() : 0;
    out.reserve(inFlightSz + pendingEvents_.size());
    if (inFlightEvents_) {
        out.insert(out.end(), inFlightEvents_->begin(), inFlightEvents_->end());
    }
    out.insert(out.end(), pendingEvents_.begin(), pendingEvents_.end());
    return out;
}

bool TelemetryCoordinator::MatchesBucketFilter(
    const TrafficBucketKey& k,
    const TrafficMetrics& m,
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const std::string& keyword,
    const DrillFilter& drill) {
    if (startEpoch.has_value() && k.hourEpoch < *startEpoch) return false;
    if (endEpoch.has_value() && k.hourEpoch > *endEpoch) return false;
    if (scope == "PROXY" && k.trafficType != "PROXY") return false;
    if (scope == "DIRECT" && k.trafficType != "DIRECT" && k.trafficType != "PASS") return false;
    if (scope == "SYSTEM" && k.trafficType != "SYSTEM") return false;
    if (scope == "REJECT" && k.trafficType != "REJECT" && k.trafficType != "REJECT-DROP") return false;
    if (scope == "ERROR" && m.failCount <= 0) return false;

    if (drill.process && !drill.process->empty() && k.process != *drill.process) return false;
    std::string hostDisp = k.host.empty() ? k.destIp : k.host;
    if (drill.host && !drill.host->empty() && hostDisp != *drill.host) return false;
    if (drill.destIp && !drill.destIp->empty() && k.destIp != *drill.destIp) return false;
    if (drill.rule && !drill.rule->empty() && k.rule != *drill.rule) return false;
    if (drill.outbound && !drill.outbound->empty() && k.outbound != *drill.outbound) return false;
    if (drill.destPort && k.destPort != *drill.destPort) return false;
    if (drill.protocol && !drill.protocol->empty() && !EqualsIgnoreCase(k.protocol, *drill.protocol)) return false;
    if (drill.sourceIp && !drill.sourceIp->empty()) {
        std::string ks = k.sourceIp.empty() ? "127.0.0.1" : k.sourceIp;
        if (*drill.sourceIp == "127.0.0.1") {
            if (ks != "127.0.0.1" && ks != "::1") return false;
        } else if (ks != *drill.sourceIp) {
            return false;
        }
    }
    if (drill.inboundPort && k.inboundPort != *drill.inboundPort) return false;
    if (drill.inboundType && !drill.inboundType->empty() && !EqualsIgnoreCase(k.inboundType, *drill.inboundType)) return false;

    auto matchesOneKw = [&](const std::string& rawKw) -> bool {
        std::string kw = TrimAscii(rawKw);
        if (kw.empty()) return true;
        return ContainsIgnoreCase(k.process, kw) ||
               ContainsIgnoreCase(k.host, kw) ||
               ContainsIgnoreCase(k.destIp, kw) ||
               ContainsIgnoreCase(std::to_string(k.destPort), kw) ||
               ContainsIgnoreCase(k.rule, kw) ||
               ContainsIgnoreCase(k.outbound, kw) ||
               LanDeviceService::MatchesClientKeyword(k.sourceIp, k.inboundType, k.inboundPort, kw);
    };
    if (!matchesOneKw(keyword)) return false;
    for (const auto& dk : drill.keywords) {
        if (!matchesOneKw(dk)) return false;
    }
    return true;
}

bool TelemetryCoordinator::MatchesEventFilter(
    const ConnectionEventRow& ev,
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const std::string& keyword,
    const DrillFilter& drill) {
    if (startEpoch.has_value() && ev.timestampEpoch < *startEpoch) return false;
    if (endEpoch.has_value() && ev.timestampEpoch >= (*endEpoch + 3600LL)) return false;
    if (scope == "PROXY" && ev.trafficType != "PROXY") return false;
    if (scope == "DIRECT" && ev.trafficType != "DIRECT") return false;
    if (scope == "SYSTEM" && ev.trafficType != "SYSTEM") return false;
    if (scope == "REJECT" && ev.eventKind != "REJECT" && ev.trafficType != "REJECT") return false;
    if (scope == "ERROR" && ev.eventKind != "DIAL_ERROR" && ev.eventKind != "RELAY_ERROR") return false;

    if (drill.process && !drill.process->empty() && ev.process != *drill.process) return false;
    std::string hostDisp = ev.host.empty() ? ev.destIp : ev.host;
    if (drill.host && !drill.host->empty() && hostDisp != *drill.host) return false;
    if (drill.destIp && !drill.destIp->empty() && ev.destIp != *drill.destIp) return false;
    if (drill.rule && !drill.rule->empty() && ev.rule != *drill.rule) return false;
    if (drill.outbound && !drill.outbound->empty() && ev.outbound != *drill.outbound) return false;
    if (drill.destPort && ev.destPort != *drill.destPort) return false;
    if (drill.protocol && !drill.protocol->empty() && !EqualsIgnoreCase(ev.protocol, *drill.protocol)) return false;
    if (drill.sourceIp && !drill.sourceIp->empty()) {
        std::string ks = ev.sourceIp.empty() ? "127.0.0.1" : ev.sourceIp;
        if (*drill.sourceIp == "127.0.0.1") {
            if (ks != "127.0.0.1" && ks != "::1") return false;
        } else if (ks != *drill.sourceIp) {
            return false;
        }
    }

    auto matchesOneKw = [&](const std::string& rawKw) -> bool {
        std::string kw = TrimAscii(rawKw);
        if (kw.empty()) return true;
        return ContainsIgnoreCase(ev.process, kw) ||
               ContainsIgnoreCase(ev.host, kw) ||
               ContainsIgnoreCase(ev.destIp, kw) ||
               ContainsIgnoreCase(std::to_string(ev.destPort), kw) ||
               ContainsIgnoreCase(ev.rule, kw) ||
               ContainsIgnoreCase(ev.outbound, kw) ||
               ContainsIgnoreCase(ev.errorReason, kw) ||
               LanDeviceService::MatchesClientKeyword(ev.sourceIp, "", 0, kw);
    };
    if (!matchesOneKw(keyword)) return false;
    for (const auto& dk : drill.keywords) {
        if (!matchesOneKw(dk)) return false;
    }
    return true;
}

bool TelemetryCoordinator::MatchesLogFilter(
    const ProxyLogEntry& entry,
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const std::string& levelFilter,
    const std::string& keyword,
    const DrillFilter& drill) {
    if (startEpoch.has_value() && entry.timestampEpoch < *startEpoch) return false;
    if (endEpoch.has_value() && entry.timestampEpoch >= (*endEpoch + 3600LL)) return false;

    if (!levelFilter.empty() && !EqualsIgnoreCase(levelFilter, "ALL")) {
        if (!EqualsIgnoreCase(entry.level, levelFilter)) return false;
    }

    if (scope == "PROXY" && entry.trafficType != "PROXY") return false;
    if (scope == "DIRECT" && entry.trafficType != "DIRECT") return false;
    if (scope == "SYSTEM" && entry.trafficType != "SYSTEM") return false;
    if (scope == "REJECT" && entry.eventKind != "REJECT" && entry.trafficType != "REJECT") return false;
    if (scope == "ERROR" && entry.eventKind != "DIAL_ERROR" && entry.eventKind != "RELAY_ERROR" && !EqualsIgnoreCase(entry.level, "ERROR")) return false;

    if (drill.process && !drill.process->empty()) {
        if (!entry.process.empty()) {
            if (entry.process != *drill.process) return false;
        } else if (!ContainsIgnoreCase(entry.payload, *drill.process)) {
            return false;
        }
    }
    std::string hostDisp = entry.host.empty() ? entry.destIp : entry.host;
    if (drill.host && !drill.host->empty()) {
        if (!hostDisp.empty()) {
            if (hostDisp != *drill.host) return false;
        } else if (!ContainsIgnoreCase(entry.payload, *drill.host)) {
            return false;
        }
    }
    if (drill.destIp && !drill.destIp->empty()) {
        if (!entry.destIp.empty()) {
            if (entry.destIp != *drill.destIp) return false;
        } else if (!ContainsIgnoreCase(entry.payload, *drill.destIp)) {
            return false;
        }
    }
    if (drill.rule && !drill.rule->empty()) {
        if (!entry.rule.empty()) {
            if (entry.rule != *drill.rule) return false;
        } else if (!ContainsIgnoreCase(entry.payload, *drill.rule)) {
            return false;
        }
    }
    if (drill.outbound && !drill.outbound->empty()) {
        if (!entry.outbound.empty()) {
            if (entry.outbound != *drill.outbound) return false;
        } else if (!ContainsIgnoreCase(entry.payload, *drill.outbound)) {
            return false;
        }
    }
    if (drill.destPort && entry.destPort != *drill.destPort) return false;
    if (drill.protocol && !drill.protocol->empty() && !EqualsIgnoreCase(entry.protocol, *drill.protocol)) return false;
    if (drill.sourceIp && !drill.sourceIp->empty()) {
        std::string ks = entry.sourceIp.empty() ? "127.0.0.1" : entry.sourceIp;
        if (*drill.sourceIp == "127.0.0.1") {
            if (ks != "127.0.0.1" && ks != "::1") return false;
        } else if (ks != *drill.sourceIp) {
            return false;
        }
    }

    auto matchesOneKw = [&](const std::string& rawKw) -> bool {
        std::string kw = TrimAscii(rawKw);
        if (kw.empty()) return true;
        return ContainsIgnoreCase(entry.payload, kw) ||
               ContainsIgnoreCase(entry.level, kw) ||
               ContainsIgnoreCase(entry.process, kw) ||
               ContainsIgnoreCase(entry.host, kw) ||
               ContainsIgnoreCase(entry.destIp, kw) ||
               (entry.destPort > 0 && ContainsIgnoreCase(std::to_string(entry.destPort), kw)) ||
               ContainsIgnoreCase(entry.rule, kw) ||
               ContainsIgnoreCase(entry.outbound, kw) ||
               LanDeviceService::MatchesClientKeyword(entry.sourceIp, "", 0, kw);
    };
    if (!matchesOneKw(keyword)) return false;
    for (const auto& dk : drill.keywords) {
        if (!matchesOneKw(dk)) return false;
    }
    return true;
}

LiveSummary TelemetryCoordinator::GetLiveSummary(const std::string& scope) const {
    LiveSummary s;
    ProbeMode mode = GetConfig().probeMode;
    s.proxyEnabled = (mode == ProbeMode::ProxyOnly || mode == ProbeMode::Dual);
    s.etwEnabled = (mode == ProbeMode::EtwOnly || mode == ProbeMode::Dual);
    s.proxyStatus = s.proxyEnabled ? proxyProbe_.StatusText() : Localization::T("Status.Disabled");
    s.etwStatus = s.etwEnabled ? etwProbe_.StatusText() : Localization::T("Status.Disabled");
    s.proxyHealth = s.proxyEnabled ? proxyProbe_.Health() : ProbeHealth{};
    s.etwHealth = s.etwEnabled ? etwProbe_.Health() : ProbeHealth{};
    s.lastFlushDurationMs = lastFlushDurationMs_.load(std::memory_order_relaxed);
    s.flushFailureCount = flushFailureCount_.load(std::memory_order_relaxed);

    std::lock_guard<std::mutex> lock(snapMutex_);
    s.totalExcludedEtwBytes = totalExcludedEtwBytes_;
    for (const auto& [src, snap] : latestSnapshots_) {
        if (src == "proxy") s.proxyConnected = snap.connected;
        else if (src == "etw") {
            s.etwConnected = snap.connected;
            s.rawEtwDownBps = snap.rawEtwDownBps;
            s.rawEtwUpBps = snap.rawEtwUpBps;
        }
        if (!snap.connected) continue;
        s.activeConnections += static_cast<int>(snap.liveConnections.size());
        if (scope == "PROXY") {
            s.liveDownloadBps += snap.proxyDownBps;
            s.liveUploadBps += snap.proxyUpBps;
        } else if (scope == "DIRECT") {
            s.liveDownloadBps += snap.directDownBps;
            s.liveUploadBps += snap.directUpBps;
        } else if (scope == "SYSTEM") {
            s.liveDownloadBps += snap.systemDownBps;
            s.liveUploadBps += snap.systemUpBps;
        } else if (scope == "REJECT") {
            s.liveDownloadBps += snap.rejectDownBps;
            s.liveUploadBps += snap.rejectUpBps;
        } else {
            s.liveDownloadBps += snap.liveDownloadBps;
            s.liveUploadBps += snap.liveUploadBps;
        }
    }
    return s;
}

std::vector<RateSample> TelemetryCoordinator::GetRateHistory(const std::string& scope) const {
    std::lock_guard<std::mutex> lock(snapMutex_);
    std::vector<RateSample> out;
    out.reserve(rateHistory_.size());
    for (const auto& r : rateHistory_) {
        RateSample proj = r;
        if (scope == "PROXY") { proj.downBps = r.proxyDownBps; proj.upBps = r.proxyUpBps; }
        else if (scope == "DIRECT") { proj.downBps = r.directDownBps; proj.upBps = r.directUpBps; }
        else if (scope == "SYSTEM") { proj.downBps = r.systemDownBps; proj.upBps = r.systemUpBps; }
        else if (scope == "REJECT") { proj.downBps = r.rejectDownBps; proj.upBps = r.rejectUpBps; }
        out.push_back(proj);
    }
    return out;
}

std::vector<LiveConnectionRow> TelemetryCoordinator::GetLiveConnections() const {
    std::vector<LiveConnectionRow> result;
    {
        std::lock_guard<std::mutex> lock(snapMutex_);
        for (const auto& [_, snap] : latestSnapshots_) {
            if (!snap.connected) continue;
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

OverviewStats TelemetryCoordinator::QueryOverviewMerged(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch) const {
    OverviewStats st;
    PendingSnapshot pend;
    {
        auto snapGuard = database_.AcquireReadSnapshotGuard();
        st = database_.GetOverviewByEpoch(startEpoch, endEpoch);
        pend = SnapshotPending();
    }
    pend.ForEach([&](const TrafficBucketKey& k, const TrafficMetrics& v) {
        if (startEpoch.has_value() && k.hourEpoch < *startEpoch) return;
        if (endEpoch.has_value() && k.hourEpoch > *endEpoch) return;
        st.totalConnCount += v.connCount;
        st.totalFailCount += v.failCount;
        if (k.trafficType == "PROXY") {
            st.proxyUploadBytes += v.up;
            st.proxyDownloadBytes += v.down;
        } else if (k.trafficType == "DIRECT" || k.trafficType == "PASS") {
            st.directUploadBytes += v.up;
            st.directDownloadBytes += v.down;
            st.directBytes += v.up + v.down;
        } else if (k.trafficType == "SYSTEM") {
            st.systemUploadBytes += v.up;
            st.systemDownloadBytes += v.down;
            st.systemEtwBytes += v.up + v.down;
        } else if (k.trafficType == "REJECT" || k.trafficType == "REJECT-DROP") {
            st.rejectUploadBytes += v.up;
            st.rejectDownloadBytes += v.down;
            st.rejectConnCount += v.connCount;
        }
    });
    return st;
}

std::vector<HourlyTrendPoint> TelemetryCoordinator::QueryTimeSeriesMerged(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const DrillFilter& drill,
    bool hourlyGranularity) const {
    std::vector<HourlyTrendPoint> series;
    PendingSnapshot pend;
    {
        auto snapGuard = database_.AcquireReadSnapshotGuard();
        series = database_.QueryTimeSeries(startEpoch, endEpoch, scope, drill, hourlyGranularity);
        pend = SnapshotPending();
    }
    if (!pend.Empty()) {
        std::unordered_map<int64_t, size_t> idxMap;
        for (size_t i = 0; i < series.size(); ++i) idxMap[series[i].bucketEpoch] = i;

        pend.ForEach([&](const TrafficBucketKey& k, const TrafficMetrics& v) {
            if (!MatchesBucketFilter(k, v, startEpoch, endEpoch, scope, {}, drill)) return;
            int64_t bKey = hourlyGranularity ? k.hourEpoch : LocalDayStartEpochFromUtcEpoch(k.hourEpoch);
            auto it = idxMap.find(bKey);
            if (it == idxMap.end()) {
                HourlyTrendPoint pt;
                pt.bucketEpoch = bKey;
                SYSTEMTIME st = UtcEpochToLocalSystemTime(bKey);
                char lbuf[24];
                if (hourlyGranularity) std::snprintf(lbuf, sizeof(lbuf), "%02u:00", st.wHour);
                else std::snprintf(lbuf, sizeof(lbuf), "%02u/%02u", st.wMonth, st.wDay);
                pt.label = lbuf;
                idxMap[bKey] = series.size();
                series.push_back(std::move(pt));
                it = idxMap.find(bKey);
            }
            auto& pt = series[it->second];
            pt.uploadBytes += v.up;
            pt.downloadBytes += v.down;
            if (k.trafficType == "PROXY") pt.proxyBytes += v.up + v.down;
            else if (k.trafficType == "DIRECT" || k.trafficType == "PASS") pt.directBytes += v.up + v.down;
            else if (k.trafficType == "SYSTEM") pt.systemBytes += v.up + v.down;
            else if (k.trafficType == "REJECT" || k.trafficType == "REJECT-DROP") pt.rejectBytes += v.up + v.down;
        });

        std::sort(series.begin(), series.end(), [](const HourlyTrendPoint& a, const HourlyTrendPoint& b) {
            return a.bucketEpoch < b.bucketEpoch;
        });
    }

    // 按小时视图补齐中间空小时桶，保证每个柱体严格落在相邻两个整点刻度之间
    if (hourlyGranularity && series.size() >= 2) {
        int64_t firstEp = series.front().bucketEpoch;
        int64_t lastEp = series.back().bucketEpoch;
        if (lastEp > firstEp && (lastEp - firstEp) <= 48LL * 3600LL) {
            std::unordered_map<int64_t, HourlyTrendPoint> byEp;
            byEp.reserve(series.size());
            for (auto& pt : series) byEp.emplace(pt.bucketEpoch, std::move(pt));
            std::vector<HourlyTrendPoint> dense;
            dense.reserve(static_cast<size_t>((lastEp - firstEp) / 3600LL) + 1);
            for (int64_t ep = firstEp; ep <= lastEp; ep += 3600LL) {
                auto it = byEp.find(ep);
                if (it != byEp.end()) {
                    dense.push_back(std::move(it->second));
                } else {
                    HourlyTrendPoint emptyPt;
                    emptyPt.bucketEpoch = ep;
                    SYSTEMTIME st = UtcEpochToLocalSystemTime(ep);
                    char lbuf[24];
                    std::snprintf(lbuf, sizeof(lbuf), "%02u:00", st.wHour);
                    emptyPt.label = lbuf;
                    dense.push_back(std::move(emptyPt));
                }
            }
            series = std::move(dense);
        }
    }
    return series;
}

std::vector<AggregateRow> TelemetryCoordinator::QueryTopByDimensionMerged(
    const std::string& dimension,
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const std::string& searchKeyword,
    const DrillFilter& drill,
    int limit) const {
    std::vector<AggregateRow> rows;
    PendingSnapshot pend;
    {
        auto snapGuard = database_.AcquireReadSnapshotGuard();
        pend = SnapshotPending();
        int dbLimit = (limit > 0 && !pend.Empty()) ? (limit + 32) : limit;
        rows = database_.QueryTopByDimensionEpoch(dimension, startEpoch, endEpoch, scope, searchKeyword, drill, dbLimit);
    }
    if (pend.Empty()) return rows;

    // 保留 DB 查询时的全局分母基准（避免有搜索或 limit 截断时因内存合并导致占比抖动跳到 100%）
    double impliedDbGrandTotal = 0.0;
    for (const auto& r : rows) {
        if (r.sharePercent > 0.0001 && r.TotalBytes() > 0) {
            impliedDbGrandTotal = static_cast<double>(r.TotalBytes()) * 100.0 / r.sharePercent;
            break;
        }
    }
    int64_t pendingAllScopeDelta = 0;
    pend.ForEach([&](const TrafficBucketKey& k, const TrafficMetrics& v) {
        if (MatchesBucketFilter(k, v, startEpoch, endEpoch, scope, {}, drill)) {
            pendingAllScopeDelta += v.up + v.down;
        }
    });

    // 若内存存在增量，做轻量补充合并并重新排序
    std::unordered_map<std::string, size_t> nameMap;
    const size_t dbRowCount = rows.size();
    nameMap.reserve(dbRowCount + 32);
    for (size_t i = 0; i < dbRowCount; ++i) nameMap[rows[i].name] = i;

    std::unordered_map<size_t, std::unordered_map<std::string, int64_t>> newRowObTotals;
    bool touched = false;
    bool isErrorScope = EqualsIgnoreCase(scope, "ERROR");
    pend.ForEach([&](const TrafficBucketKey& k, const TrafficMetrics& v) {
        if (!MatchesBucketFilter(k, v, startEpoch, endEpoch, scope, searchKeyword, drill)) return;
        std::string dimVal = k.process;
        if (dimension == "host") dimVal = k.host.empty() ? k.destIp : k.host;
        else if (dimension == "dest_ip") dimVal = k.destIp;
        else if (dimension == "dest_port") dimVal = k.protocol + "/" + std::to_string(k.destPort);
        else if (dimension == "rule") dimVal = k.rule;
        else if (dimension == "outbound") dimVal = k.outbound;
        else if (dimension == "client") dimVal = k.sourceIp.empty() ? "127.0.0.1" : k.sourceIp;
        if (dimVal.empty()) dimVal = "<unknown>";

        int64_t deltaTot = v.up + v.down;
        auto addTypeBytes = [&](AggregateRow& dst) {
            if (k.trafficType == "PROXY") dst.proxyBytes += deltaTot;
            else if (k.trafficType == "DIRECT" || k.trafficType == "PASS") dst.directBytes += deltaTot;
            else if (k.trafficType == "SYSTEM") dst.systemBytes += deltaTot;
            else if (k.trafficType == "REJECT" || k.trafficType == "REJECT-DROP") dst.rejectBytes += deltaTot;
        };

        auto it = nameMap.find(dimVal);
        if (it == nameMap.end()) {
            size_t idx = rows.size();
            AggregateRow r;
            r.name = dimVal;
            r.uploadBytes = v.up;
            r.downloadBytes = v.down;
            r.connCount = v.connCount;
            r.failCount = v.failCount;
            addTypeBytes(r);
            if (dimension == "outbound") {
                r.primaryOutbound = dimVal;
                r.outboundSummary = dimVal;
            } else {
                r.primaryOutbound = k.outbound;
                if (!k.outbound.empty()) newRowObTotals[idx][k.outbound] += deltaTot;
            }
            nameMap[dimVal] = idx;
            rows.push_back(std::move(r));
        } else {
            size_t idx = it->second;
            rows[idx].uploadBytes += v.up;
            rows[idx].downloadBytes += v.down;
            rows[idx].connCount += v.connCount;
            rows[idx].failCount += v.failCount;
            addTypeBytes(rows[idx]);
            if (dimension != "outbound" && !k.outbound.empty()) {
                if (idx >= dbRowCount || rows[idx].outboundSummary.empty()) {
                    newRowObTotals[idx][k.outbound] += deltaTot;
                }
            }
            if (rows[idx].primaryOutbound.empty()) rows[idx].primaryOutbound = k.outbound;
        }
        touched = true;
    });

    if (touched) {
        for (auto& [idx, obMap] : newRowObTotals) {
            if (idx >= rows.size() || obMap.empty()) continue;
            auto& r = rows[idx];
            if (r.TotalBytes() > 0) {
                std::vector<std::pair<std::string, int64_t>> obItems(obMap.begin(), obMap.end());
                TrafficDatabase::FormatOutboundDistribution(obItems, r.TotalBytes(), r.outboundSummary, r.outboundTooltip);
                if (!obItems.empty()) r.primaryOutbound = obItems.front().first;
            } else if (r.outboundSummary.empty() && !r.primaryOutbound.empty()) {
                r.outboundSummary = r.primaryOutbound;
            }
        }
        std::sort(rows.begin(), rows.end(), [isErrorScope](const AggregateRow& a, const AggregateRow& b) {
            if (isErrorScope) {
                if (a.failCount != b.failCount) return a.failCount > b.failCount;
                if (a.TotalBytes() != b.TotalBytes()) return a.TotalBytes() > b.TotalBytes();
                return a.connCount > b.connCount;
            }
            if (a.TotalBytes() != b.TotalBytes()) return a.TotalBytes() > b.TotalBytes();
            if (a.failCount != b.failCount) return a.failCount > b.failCount;
            return a.connCount > b.connCount;
        });
        if (limit > 0 && static_cast<int>(rows.size()) > limit) {
            rows.resize(static_cast<size_t>(limit));
        }
        int64_t rowSum = 0;
        for (const auto& r : rows) rowSum += r.TotalBytes();
        double denom = (impliedDbGrandTotal > 0.0)
            ? std::max<double>(static_cast<double>(rowSum), impliedDbGrandTotal + static_cast<double>(pendingAllScopeDelta))
            : static_cast<double>(rowSum);
        if (denom > 0.0) {
            for (auto& r : rows) {
                r.sharePercent = static_cast<double>(r.TotalBytes()) * 100.0 / denom;
            }
        }
    } else if (limit > 0 && static_cast<int>(rows.size()) > limit) {
        rows.resize(static_cast<size_t>(limit));
    }
    return rows;
}

std::vector<ProcessTreeNode> TelemetryCoordinator::QueryProcessTreeMerged(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const std::string& searchKeyword,
    const DrillFilter& drill,
    int limit) const {
    std::vector<ProcessTreeNode> nodes;
    PendingSnapshot pend;
    {
        auto snapGuard = database_.AcquireReadSnapshotGuard();
        pend = SnapshotPending();
        int dbLimit = (limit > 0 && !pend.Empty()) ? (limit + 24) : limit;
        nodes = database_.QueryProcessTreeEpoch(startEpoch, endEpoch, scope, searchKeyword, drill, dbLimit);
    }
    if (pend.Empty()) return nodes;

    double impliedDbGrandTotal = 0.0;
    for (const auto& n : nodes) {
        if (n.sharePercent > 0.0001 && n.TotalBytes() > 0) {
            impliedDbGrandTotal = static_cast<double>(n.TotalBytes()) * 100.0 / n.sharePercent;
            break;
        }
    }
    int64_t pendingAllScopeDelta = 0;
    pend.ForEach([&](const TrafficBucketKey& k, const TrafficMetrics& v) {
        if (MatchesBucketFilter(k, v, startEpoch, endEpoch, scope, {}, drill)) {
            pendingAllScopeDelta += v.up + v.down;
        }
    });

    std::unordered_map<std::string, size_t> pMap;
    for (size_t i = 0; i < nodes.size(); ++i) pMap[nodes[i].process] = i;

    bool touched = false;
    bool isErrorScope = EqualsIgnoreCase(scope, "ERROR");
    pend.ForEach([&](const TrafficBucketKey& k, const TrafficMetrics& v) {
        if (!MatchesBucketFilter(k, v, startEpoch, endEpoch, scope, searchKeyword, drill)) return;
        auto pit = pMap.find(k.process);
        if (pit == pMap.end()) {
            ProcessTreeNode n;
            n.process = k.process;
            n.outboundSummary = k.outbound + " 100%";
            pMap[k.process] = nodes.size();
            nodes.push_back(std::move(n));
            pit = pMap.find(k.process);
        }
        auto& node = nodes[pit->second];
        node.uploadBytes += v.up;
        node.downloadBytes += v.down;
        node.connCount += v.connCount;
        node.failCount += v.failCount;
        int64_t deltaTot = v.up + v.down;
        if (k.trafficType == "PROXY") node.proxyBytes += deltaTot;
        else if (k.trafficType == "DIRECT" || k.trafficType == "PASS") node.directBytes += deltaTot;
        else if (k.trafficType == "SYSTEM") node.systemBytes += deltaTot;
        else if (k.trafficType == "REJECT" || k.trafficType == "REJECT-DROP") node.rejectBytes += deltaTot;
        if (node.primaryOutbound.empty()) node.primaryOutbound = k.outbound;
        std::string hDisp = k.host.empty() ? k.destIp : k.host;
        bool foundChild = false;
        for (auto& ch : node.children) {
            if (ch.HostDisplay() == hDisp && ch.destIp == k.destIp && ch.destPort == k.destPort &&
                ch.outbound == k.outbound && ch.trafficType == k.trafficType) {
                ch.uploadBytes += v.up;
                ch.downloadBytes += v.down;
                ch.connCount += v.connCount;
                ch.failCount += v.failCount;
                if (k.trafficType == "PROXY") ch.proxyBytes += deltaTot;
                else if (k.trafficType == "DIRECT" || k.trafficType == "PASS") ch.directBytes += deltaTot;
                else if (k.trafficType == "SYSTEM") ch.systemBytes += deltaTot;
                else if (k.trafficType == "REJECT" || k.trafficType == "REJECT-DROP") ch.rejectBytes += deltaTot;
                foundChild = true;
                break;
            }
        }
        if (!foundChild) {
            CombinedTrafficRow ch;
            ch.process = k.process;
            ch.host = hDisp;
            ch.destIp = k.destIp;
            ch.destPort = k.destPort;
            ch.outbound = k.outbound;
            ch.trafficType = k.trafficType;
            ch.uploadBytes = v.up;
            ch.downloadBytes = v.down;
            ch.connCount = v.connCount;
            ch.failCount = v.failCount;
            if (k.trafficType == "PROXY") ch.proxyBytes = deltaTot;
            else if (k.trafficType == "DIRECT" || k.trafficType == "PASS") ch.directBytes = deltaTot;
            else if (k.trafficType == "SYSTEM") ch.systemBytes = deltaTot;
            else if (k.trafficType == "REJECT" || k.trafficType == "REJECT-DROP") ch.rejectBytes = deltaTot;
            node.children.push_back(std::move(ch));
        }
        touched = true;
    });

    if (touched) {
        std::sort(nodes.begin(), nodes.end(), [isErrorScope](const ProcessTreeNode& a, const ProcessTreeNode& b) {
            if (isErrorScope) {
                if (a.failCount != b.failCount) return a.failCount > b.failCount;
                if (a.TotalBytes() != b.TotalBytes()) return a.TotalBytes() > b.TotalBytes();
                return a.connCount > b.connCount;
            }
            if (a.TotalBytes() != b.TotalBytes()) return a.TotalBytes() > b.TotalBytes();
            if (a.failCount != b.failCount) return a.failCount > b.failCount;
            return a.connCount > b.connCount;
        });
        if (limit > 0 && static_cast<int>(nodes.size()) > limit) {
            nodes.resize(static_cast<size_t>(limit));
        }
        int64_t nodeSum = 0;
        for (const auto& n : nodes) nodeSum += n.TotalBytes();
        double denom = (impliedDbGrandTotal > 0.0)
            ? std::max<double>(static_cast<double>(nodeSum), impliedDbGrandTotal + static_cast<double>(pendingAllScopeDelta))
            : static_cast<double>(nodeSum);
        for (auto& n : nodes) {
            n.sharePercent = denom > 0.0 ? (static_cast<double>(n.TotalBytes()) * 100.0 / denom) : 0.0;
            std::sort(n.children.begin(), n.children.end(), [isErrorScope](const CombinedTrafficRow& a, const CombinedTrafficRow& b) {
                if (isErrorScope) {
                    if (a.failCount != b.failCount) return a.failCount > b.failCount;
                    if (a.TotalBytes() != b.TotalBytes()) return a.TotalBytes() > b.TotalBytes();
                    return a.connCount > b.connCount;
                }
                if (a.TotalBytes() != b.TotalBytes()) return a.TotalBytes() > b.TotalBytes();
                if (a.failCount != b.failCount) return a.failCount > b.failCount;
                return a.connCount > b.connCount;
            });
            std::unordered_map<std::string, int64_t> obTotals;
            for (auto& ch : n.children) {
                ch.sharePercent = denom > 0.0 ? (static_cast<double>(ch.TotalBytes()) * 100.0 / denom) : 0.0;
                if (!ch.outbound.empty()) obTotals[ch.outbound] += ch.TotalBytes();
            }
            if (!obTotals.empty() && n.TotalBytes() > 0) {
                std::vector<std::pair<std::string, int64_t>> obItems(obTotals.begin(), obTotals.end());
                TrafficDatabase::FormatOutboundDistribution(obItems, n.TotalBytes(), n.outboundSummary, n.outboundTooltip);
                if (!obItems.empty()) n.primaryOutbound = obItems.front().first;
            }
        }
    } else if (limit > 0 && static_cast<int>(nodes.size()) > limit) {
        nodes.resize(static_cast<size_t>(limit));
    }
    return nodes;
}

std::vector<AggregateRow> TelemetryCoordinator::QueryInboundBreakdownMerged(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const DrillFilter& drill,
    int limit) const {
    std::vector<AggregateRow> rows;
    PendingSnapshot pend;
    {
        auto snapGuard = database_.AcquireReadSnapshotGuard();
        rows = database_.QueryInboundBreakdownEpoch(startEpoch, endEpoch, scope, drill, limit);
        pend = SnapshotPending();
    }
    if (pend.Empty()) return rows;

    std::unordered_map<std::string, size_t> idxMap;
    for (size_t i = 0; i < rows.size(); ++i) idxMap[rows[i].name] = i;

    bool touched = false;
    pend.ForEach([&](const TrafficBucketKey& k, const TrafficMetrics& v) {
        if (!MatchesBucketFilter(k, v, startEpoch, endEpoch, scope, {}, drill)) return;
        std::string label = LanDeviceService::FormatInboundDisplay(k.inboundType, k.inboundPort);
        if (label.empty()) label = "<direct/legacy>";
        auto it = idxMap.find(label);
        if (it == idxMap.end()) {
            AggregateRow r;
            r.name = label;
            r.uploadBytes = v.up;
            r.downloadBytes = v.down;
            r.connCount = v.connCount;
            r.failCount = v.failCount;
            idxMap[label] = rows.size();
            rows.push_back(std::move(r));
        } else {
            rows[it->second].uploadBytes += v.up;
            rows[it->second].downloadBytes += v.down;
            rows[it->second].connCount += v.connCount;
            rows[it->second].failCount += v.failCount;
        }
        touched = true;
    });
    if (touched) {
        std::sort(rows.begin(), rows.end(), [](const AggregateRow& a, const AggregateRow& b) {
            if (a.TotalBytes() != b.TotalBytes()) return a.TotalBytes() > b.TotalBytes();
            return a.connCount > b.connCount;
        });
        if (limit > 0 && static_cast<int>(rows.size()) > limit) rows.resize(static_cast<size_t>(limit));
        int64_t total = 0;
        for (const auto& r : rows) total += r.TotalBytes();
        if (total > 0) {
            for (auto& r : rows) r.sharePercent = static_cast<double>(r.TotalBytes()) * 100.0 / static_cast<double>(total);
        }
    }
    return rows;
}

std::vector<ConnectionEventRow> TelemetryCoordinator::QueryConnectionEventsMerged(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const std::string& searchKeyword,
    const DrillFilter& drill,
    int limit) const {
    std::vector<ConnectionEventRow> rows;
    std::vector<ConnectionEventRow> pendEvs;
    {
        auto snapGuard = database_.AcquireReadSnapshotGuard();
        rows = database_.QueryConnectionEventsEpoch(startEpoch, endEpoch, scope, searchKeyword, drill, limit);
        pendEvs = SnapshotPendingEvents();
    }
    bool added = false;
    for (auto it = pendEvs.rbegin(); it != pendEvs.rend(); ++it) {
        if (!MatchesEventFilter(*it, startEpoch, endEpoch, scope, searchKeyword, drill)) continue;
        rows.push_back(*it);
        added = true;
    }
    if (added) {
        std::sort(rows.begin(), rows.end(), [](const ConnectionEventRow& a, const ConnectionEventRow& b) {
            if (a.timestampEpoch != b.timestampEpoch) return a.timestampEpoch > b.timestampEpoch;
            return a.id > b.id;
        });
        if (limit > 0 && static_cast<int>(rows.size()) > limit) {
            rows.resize(static_cast<size_t>(limit));
        }
    }
    if (rows.empty() && TrimAscii(searchKeyword).empty()) {
        rows = database_.QueryHourlyFallbackEventsEpoch(startEpoch, endEpoch, scope, drill, std::min(limit > 0 ? limit : 15, 15));
    }
    return rows;
}

std::vector<ProxyLogEntry> TelemetryCoordinator::QueryUnifiedLogsMerged(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const std::string& levelFilter,
    const std::string& searchKeyword,
    const DrillFilter& drill,
    uint64_t minSeq,
    int64_t minEpoch,
    bool newestFirst,
    int limit) const {
    std::vector<ProxyLogEntry> result;
    result.reserve(static_cast<size_t>(std::clamp(limit, 64, 2000)));

    // 合并历史持久化事件（DEBUG 级仅来源于实时日志流；若用户主动清空了当前视图，则不重拉旧历史直至重置）
    const bool includeDbHistory = !EqualsIgnoreCase(levelFilter, "DEBUG") && (minSeq == 0) && (minEpoch == 0);

    auto liveSnap = SnapshotLiveLogs(minSeq);
    int64_t earliestLiveTs = INT64_MAX;
    std::unordered_set<std::string> liveDedupKeys;
    if (includeDbHistory) {
        liveDedupKeys.reserve(liveSnap.size());
    }

    auto makeDedupKey = [](int64_t tsSec, const std::string& proto, const std::string& proc,
                           const std::string& hostOrIp, int port, const std::string& kind) {
        return std::to_string(tsSec) + "|" + ToUpperAscii(proto) + "|" + ToLowerAscii(proc) + "|" +
               ToLowerAscii(hostOrIp) + "|" + std::to_string(port) + "|" + kind;
    };

    for (const auto& e : liveSnap) {
        if (includeDbHistory) {
            if (e.timestampEpoch > 0 && e.timestampEpoch < earliestLiveTs) {
                earliestLiveTs = e.timestampEpoch;
            }
            if (e.eventKind != "RAW_LOG") {
                std::string hKey = e.host.empty() ? e.destIp : e.host;
                liveDedupKeys.insert(makeDedupKey(e.timestampEpoch, e.protocol, e.process, hKey, e.destPort, e.eventKind));
            }
        }
        if (minSeq > 0 && e.seq <= minSeq) continue;
        if (minEpoch > 0 && e.timestampEpoch < minEpoch) continue;
        if (!MatchesLogFilter(e, startEpoch, endEpoch, scope, levelFilter, searchKeyword, drill)) continue;
        result.push_back(e);
    }

    if (includeDbHistory) {
        int dbLimit = std::max(200, limit);
        std::vector<ConnectionEventRow> dbEvents;
        std::vector<ConnectionEventRow> pendEvents;
        {
            auto snapGuard = database_.AcquireReadSnapshotGuard();
            dbEvents = database_.QueryConnectionEventsEpoch(startEpoch, endEpoch, scope, searchKeyword, drill, dbLimit, levelFilter);
            pendEvents = SnapshotPendingEvents();
        }
        for (const auto& pe : pendEvents) {
            if (MatchesEventFilter(pe, startEpoch, endEpoch, scope, searchKeyword, drill)) {
                dbEvents.push_back(pe);
            }
        }

        for (const auto& ev : dbEvents) {
            if (ev.timestampEpoch <= 0) continue;
            // 若该事件落在实时日志流覆盖的时间窗内且实时流已有对应原始记录，跳过历史副本防止重复
            if (earliestLiveTs != INT64_MAX && ev.timestampEpoch >= earliestLiveTs - 2) {
                std::string hKey = ev.host.empty() ? ev.destIp : ev.host;
                bool dup = false;
                for (int dt = -2; dt <= 2; ++dt) {
                    if (liveDedupKeys.count(makeDedupKey(ev.timestampEpoch + dt, ev.protocol, ev.process, hKey, ev.destPort, ev.eventKind))) {
                        dup = true;
                        break;
                    }
                }
                if (dup) continue;
            }
            ProxyLogEntry conv = ConvertEventToLogEntry(ev);
            conv.source = "db_event";
            if (!MatchesLogFilter(conv, startEpoch, endEpoch, scope, levelFilter, searchKeyword, drill)) continue;
            result.push_back(std::move(conv));
        }
    }

    // 先按时间倒序取最新 limit 条，再按用户选择的顺序（最新优先 / 最早优先）排列
    std::sort(result.begin(), result.end(), [](const ProxyLogEntry& a, const ProxyLogEntry& b) {
        if (a.timestampEpoch != b.timestampEpoch) return a.timestampEpoch > b.timestampEpoch;
        if (a.timestampMs != b.timestampMs) return a.timestampMs > b.timestampMs;
        return a.seq > b.seq;
    });
    if (limit > 0 && static_cast<int>(result.size()) > limit) {
        result.resize(static_cast<size_t>(limit));
    }
    if (!newestFirst) {
        std::reverse(result.begin(), result.end());
    }
    return result;
}

std::vector<WatchStatRow> TelemetryCoordinator::ComputeWatchStatsEpoch(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope) const {
    AppConfig cfg = GetConfig();
    bool needTodayQuota = false;
    for (const auto& rule : cfg.watchRules) {
        if (rule.enabled && rule.dailyQuotaBytes > 0) {
            needTodayQuota = true;
            break;
        }
    }

    std::vector<DetailedFlowRow> flows;
    std::vector<DetailedFlowRow> todayFlows;
    PendingSnapshot pend;
    int64_t todayStart = 0;
    {
        auto snapGuard = database_.AcquireReadSnapshotGuard();
        flows = database_.QueryDetailedFlowsEpoch(startEpoch, endEpoch, scope, {});
        if (needTodayQuota) {
            SYSTEMTIME td = LocalDateFromOffsetDays(0);
            todayStart = FloorToHourEpoch(LocalSystemTimeToUtcEpoch(td));
            todayFlows = database_.QueryDetailedFlowsEpoch(todayStart, std::nullopt, "ALL", {});
        }
        pend = SnapshotPending();
    }

    // 合并未刷盘内存增量
    pend.ForEach([&](const TrafficBucketKey& k, const TrafficMetrics& v) {
        if (MatchesBucketFilter(k, v, startEpoch, endEpoch, scope, {}, {})) {
            DetailedFlowRow f;
            f.source = k.source;
            f.trafficType = k.trafficType;
            f.process = k.process;
            f.host = k.host;
            f.destIp = k.destIp;
            f.destPort = k.destPort;
            f.protocol = k.protocol;
            f.rule = k.rule;
            f.outbound = k.outbound;
            f.sourceIp = k.sourceIp;
            f.inboundPort = k.inboundPort;
            f.inboundType = k.inboundType;
            f.uploadBytes = v.up;
            f.downloadBytes = v.down;
            f.connCount = v.connCount;
            f.failCount = v.failCount;
            flows.push_back(std::move(f));
        }
        if (needTodayQuota && k.hourEpoch >= todayStart) {
            DetailedFlowRow f;
            f.source = k.source;
            f.trafficType = k.trafficType;
            f.process = k.process;
            f.host = k.host;
            f.destIp = k.destIp;
            f.destPort = k.destPort;
            f.protocol = k.protocol;
            f.rule = k.rule;
            f.outbound = k.outbound;
            f.sourceIp = k.sourceIp;
            f.inboundPort = k.inboundPort;
            f.inboundType = k.inboundType;
            f.uploadBytes = v.up;
            f.downloadBytes = v.down;
            f.connCount = v.connCount;
            f.failCount = v.failCount;
            todayFlows.push_back(std::move(f));
        }
    });

    // 预解析所有流 IP 一次，避免 O(R * F) 重复 inet_pton
    std::vector<ParsedIp> parsedFlowIps;
    parsedFlowIps.reserve(flows.size());
    int64_t scopeGrandTotal = 0;
    for (const auto& f : flows) {
        parsedFlowIps.push_back(ParsedIp::Parse(f.destIp));
        scopeGrandTotal += f.TotalBytes();
    }

    auto liveConnections = GetLiveConnections();
    std::vector<ParsedIp> parsedLiveIps;
    parsedLiveIps.reserve(liveConnections.size());
    for (const auto& c : liveConnections) {
        parsedLiveIps.push_back(ParsedIp::Parse(c.destIp));
    }

    std::vector<ParsedIp> parsedTodayIps;
    if (needTodayQuota) {
        parsedTodayIps.reserve(todayFlows.size());
        for (const auto& f : todayFlows) {
            parsedTodayIps.push_back(ParsedIp::Parse(f.destIp));
        }
    }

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
        for (size_t i = 0; i < flows.size(); ++i) {
            const auto& f = flows[i];
            if (compiled.MatchesParsed(parsedFlowIps[i], f.destPort, f.protocol, f.process, f.host, f.outbound)) {
                stat.uploadBytes += f.uploadBytes;
                stat.downloadBytes += f.downloadBytes;
            }
        }
        if (rule.dailyQuotaBytes > 0) {
            for (size_t i = 0; i < todayFlows.size(); ++i) {
                const auto& f = todayFlows[i];
                if (compiled.MatchesParsed(parsedTodayIps[i], f.destPort, f.protocol, f.process, f.host, f.outbound)) {
                    stat.todayTotalBytes += f.TotalBytes();
                }
            }
        }
        for (size_t i = 0; i < liveConnections.size(); ++i) {
            const auto& c = liveConnections[i];
            if (scope == "PROXY" && c.trafficType != "PROXY") continue;
            if (scope == "DIRECT" && c.trafficType != "DIRECT" && c.trafficType != "PASS") continue;
            if (scope == "SYSTEM" && c.trafficType != "SYSTEM") continue;
            if (scope == "REJECT" && c.trafficType != "REJECT" && c.trafficType != "REJECT-DROP") continue;
            if (compiled.MatchesParsed(parsedLiveIps[i], c.destPort, c.protocol, c.process, c.host, c.outbound)) {
                stat.liveDownloadBps += c.downloadRateBps;
                stat.liveUploadBps += c.uploadRateBps;
                ++stat.activeMatchCount;
            }
        }
        stat.sharePercent = scopeGrandTotal > 0
            ? (static_cast<double>(stat.TotalBytes()) * 100.0 / static_cast<double>(scopeGrandTotal))
            : 0.0;
        if (rule.rateAlertBps > 0 && (stat.liveDownloadBps + stat.liveUploadBps) >= rule.rateAlertBps) {
            stat.rateAlertActive = true;
        }
        if (rule.dailyQuotaBytes > 0 && stat.todayTotalBytes >= rule.dailyQuotaBytes) {
            stat.quotaAlertActive = true;
        }
        rows.push_back(std::move(stat));
    }

    return rows;
}

std::vector<DetailedFlowRow> TelemetryCoordinator::GetWatchMatchedFlowsEpoch(
    const WatchRule& rule,
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope) const {
    std::vector<DetailedFlowRow> flows;
    PendingSnapshot pend;
    {
        auto snapGuard = database_.AcquireReadSnapshotGuard();
        flows = database_.QueryDetailedFlowsEpoch(startEpoch, endEpoch, scope, {});
        pend = SnapshotPending();
    }
    pend.ForEach([&](const TrafficBucketKey& k, const TrafficMetrics& v) {
        if (!MatchesBucketFilter(k, v, startEpoch, endEpoch, scope, {}, {})) return;
        DetailedFlowRow f;
        f.source = k.source;
        f.trafficType = k.trafficType;
        f.process = k.process;
        f.host = k.host;
        f.destIp = k.destIp;
        f.destPort = k.destPort;
        f.protocol = k.protocol;
        f.rule = k.rule;
        f.outbound = k.outbound;
        f.sourceIp = k.sourceIp;
        f.inboundPort = k.inboundPort;
        f.inboundType = k.inboundType;
        f.uploadBytes = v.up;
        f.downloadBytes = v.down;
        f.connCount = v.connCount;
        f.failCount = v.failCount;
        flows.push_back(std::move(f));
    });
    CompiledWatchRule compiled(rule);
    std::vector<DetailedFlowRow> matched;
    for (auto& f : flows) {
        if (compiled.Matches(f.destIp, f.destPort, f.protocol, f.process, f.host, f.outbound)) {
            matched.push_back(std::move(f));
        }
    }
    return matched;
}

std::vector<std::string> TelemetryCoordinator::FetchProxyGroups() const {
    return ProxyApiProbe::FetchProxyGroups(GetConfig());
}

std::pair<bool, std::string> TelemetryCoordinator::CloseProxyConnection(const std::string& connId) const {
    return ProxyApiProbe::CloseConnection(GetConfig(), connId);
}

int TelemetryCoordinator::CloseProxyConnectionsByProcess(const std::string& processName) const {
    auto live = GetLiveConnections();
    return ProxyApiProbe::CloseConnectionsByProcess(GetConfig(), processName, live);
}

std::string TelemetryCoordinator::BuildDiagnosticsSummary() const {
    AppConfig cfg = GetConfig();
    LiveSummary live = GetLiveSummary("ALL");
    DbStats db = database_.GetDbStats();
    ProcessProxyStats pp = GetProcessProxyStats();
    WindowsSystemProxyInfo sp = CheckWindowsSystemProxy();
    ClashCoreInfo core = GetClashCoreInfo();
    ProcessProxyTelemetrySnapshot tele = GetProcessProxyTelemetry();

    std::ostringstream ss;
    ss << "ProbeMode: " << static_cast<int>(cfg.probeMode)
       << " | Admin: " << (EtwNetworkProbe::IsAdministrator() ? "Yes" : "No")
       << " | DualDedup: " << (cfg.dualDeduplicate ? "On" : "Off") << "\r\n";
    ss << "ProxyProbe: " << live.proxyStatus
       << " | Core: " << (live.proxyHealth.kernelVersion.empty() ? "N/A" : live.proxyHealth.kernelVersion)
       << " | WebSocket: " << (live.proxyHealth.usingWebSocket ? "Active" : "Polling")
       << " | LogStream: " << (live.proxyHealth.logsStreamConnected ? "Active" : "Offline")
       << " | LogEvents: " << live.proxyHealth.parsedLogEvents
       << " | LogErrors: " << live.proxyHealth.parsedLogErrors
       << " | DetectedProxyPID: " << deduplicator_.ActiveProxyPid() << "\r\n";
    ss << "ProxyCore: ApiConnected=" << (core.apiConnected ? "Yes" : "No")
       << " | Bind=" << (core.bindAddress.empty() ? "N/A" : core.bindAddress)
       << " | EffectiveSocksPort=" << core.EffectiveSocksPort()
       << " | Listeners=" << core.listeners.size()
       << " | TUN=" << (pp.clashTunEnabled ? "On" : "Off")
       << " | Sniffer=" << (!pp.clashSnifferKnown ? "Unknown" : (pp.clashSnifferEnabled ? "On" : "Off"))
       << " | OverrideDest=" << (!pp.clashSnifferKnown ? "Unknown" : (pp.clashSnifferOverrideDestination ? "On" : "Off"))
       << " | LocalSniff=" << (cfg.processProxy.enableLocalSniff ? "On" : "Off") << "\r\n";
    ss << "EtwProbe: " << live.etwStatus
       << " | DroppedEvents: " << live.etwHealth.droppedEvents
       << " | DedupExcludedBytes: " << FormatBytes(live.totalExcludedEtwBytes) << "\r\n";
    ss << "Database: Schema v" << db.schemaVersion
       << " | Size: " << FormatBytes(db.fileSizeBytes)
       << " | WAL: " << FormatBytes(db.walSizeBytes)
       << " | HourlyRows: " << db.hourlyRowCount
       << " | DailyRows: " << db.dailyRowCount
       << " | EventRows: " << db.eventRowCount
       << " | LastFlushMs: " << live.lastFlushDurationMs
       << " | FlushFailures: " << live.flushFailureCount << "\r\n";
    ss << "WinSystemProxy: Enabled=" << (sp.enabled ? "Yes" : "No")
       << " | Server=" << (sp.server.empty() ? "None" : sp.server)
       << " | PAC=" << (sp.pacUrl.empty() ? "None" : sp.pacUrl)
       << " | WinHTTP=" << (sp.winHttpEnabled ? sp.winHttpServer : "Direct") << "\r\n";
    ss << "ProcessProxy: State=" << static_cast<int>(pp.state)
       << " | DriverInstalled=" << (pp.driverInstalled ? "Yes" : "No")
       << " | DriverRunning=" << (pp.driverRunning ? "Yes" : "No")
       << " | DriverVer=" << (pp.driverVersion.empty() ? "N/A" : pp.driverVersion)
       << (pp.driverDetail.empty() ? "" : (" (" + pp.driverDetail + ")")) << "\r\n";
    ss << "ProcessProxyGateway: " << pp.activeSocksHost << ":" << pp.activeSocksPort
       << (pp.gatewayAutoDetected ? " (Auto)" : " (Manual)")
       << " | Healthy=" << (pp.gatewayHealthy ? "Yes" : "No")
       << " | FailPolicy=" << (cfg.processProxy.failPolicy == ProcessProxyFailPolicy::FailOpen ? "FailOpen" : "FailClosed")
       << " | FailOpenActive=" << (pp.failOpenActive ? "Yes" : "No")
       << " | IPv6Relay=" << (pp.ipv6RelayActive ? "On" : "Off")
       << " | ActiveTCP=" << pp.activeTcpFlows
       << " | ActiveUDP=" << pp.activeUdpSessions
       << " | TotalTCP=" << pp.totalRedirectedTcp
       << " | TotalUDP=" << pp.totalRedirectedUdp
       << " | RelayFails=" << pp.relayFailCount;
    if (!pp.lastRelayError.empty()) {
        ss << " | LastError=" << pp.lastRelayError;
    }
    if (!pp.unhealthyGroupIds.empty()) {
        ss << " | UnhealthyGroups=" << pp.unhealthyGroupIds.size();
    }
    ss << "\r\n";

    if (!tele.byRuleId.empty()) {
        int shown = 0;
        for (const auto& r : cfg.processProxy.rules) {
            auto it = tele.byRuleId.find(r.id);
            if (it == tele.byRuleId.end()) continue;
            const auto& rt = it->second;
            if (rt.hitCount == 0 && rt.activeFlows == 0 && rt.failCount == 0) continue;
            if (shown == 0) ss << "ProcessProxyRuleHits:\r\n";
            ss << "  - [" << (r.action == ProcessProxyRuleAction::Direct ? "DIRECT" : "PROXY") << "] "
               << r.target << " | Hits=" << rt.hitCount
               << " | Active=" << rt.activeFlows
               << " | Fails=" << rt.failCount;
            if (!rt.lastProcess.empty()) ss << " | LastProc=" << rt.lastProcess;
            if (!rt.lastError.empty()) ss << " | LastErr=" << rt.lastError;
            ss << "\r\n";
            if (++shown >= 16) break;
        }
    }
    return ss.str();
}

WindowsSystemProxyInfo TelemetryCoordinator::CheckWindowsSystemProxy() {
    WindowsSystemProxyInfo info;
    bool regProxyEnable = false;

    HKEY hKey = nullptr;
    if (RegOpenKeyExW(
            HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            0,
            KEY_QUERY_VALUE,
            &hKey) == ERROR_SUCCESS) {
        DWORD dwEnable = 0;
        DWORD dwSize = sizeof(dwEnable);
        DWORD dwType = 0;
        if (RegQueryValueExW(hKey, L"ProxyEnable", nullptr, &dwType, reinterpret_cast<LPBYTE>(&dwEnable), &dwSize) == ERROR_SUCCESS &&
            dwType == REG_DWORD) {
            regProxyEnable = (dwEnable != 0);
        }
        info.server = QueryRegStringValue(hKey, L"ProxyServer");
        info.pacUrl = QueryRegStringValue(hKey, L"AutoConfigURL");
        info.bypassList = QueryRegStringValue(hKey, L"ProxyOverride");
        RegCloseKey(hKey);
    }

    WINHTTP_PROXY_INFO whInfo{};
    if (WinHttpGetDefaultProxyConfiguration(&whInfo)) {
        if (whInfo.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY &&
            whInfo.lpszProxy != nullptr && whInfo.lpszProxy[0] != L'\0') {
            info.winHttpEnabled = true;
            info.winHttpServer = TrimAscii(WideToUtf8(whInfo.lpszProxy));
        }
        if (whInfo.lpszProxy) GlobalFree(whInfo.lpszProxy);
        if (whInfo.lpszProxyBypass) GlobalFree(whInfo.lpszProxyBypass);
    }

    info.enabled = (regProxyEnable && !info.server.empty()) || !info.pacUrl.empty() || info.winHttpEnabled;
    return info;
}

WindowsSystemProxyInfo TelemetryCoordinator::GetCachedWindowsSystemProxy() const {
    auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(sysProxyCacheMutex_);
        if (lastSysProxyCheck_.time_since_epoch().count() != 0 &&
            (now - lastSysProxyCheck_) < std::chrono::seconds(2)) {
            return cachedSysProxy_;
        }
    }
    WindowsSystemProxyInfo fresh = CheckWindowsSystemProxy();
    {
        std::lock_guard<std::mutex> lock(sysProxyCacheMutex_);
        cachedSysProxy_ = fresh;
        lastSysProxyCheck_ = now;
    }
    return fresh;
}

ProcessProxyStats TelemetryCoordinator::GetProcessProxyStats() const {
    ProcessProxyStats s = processProxy_.GetStats();
    WindowsSystemProxyInfo sp = GetCachedWindowsSystemProxy();
    s.systemProxyEnabled = sp.enabled;
    s.systemProxyServer = !sp.server.empty() ? sp.server : sp.winHttpServer;
    s.systemProxyPacUrl = sp.pacUrl;
    return s;
}

ProcessProxyTelemetrySnapshot TelemetryCoordinator::GetProcessProxyTelemetry() const {
    return processProxy_.GetRuleTelemetrySnapshot();
}

std::vector<LiveConnectionRow> TelemetryCoordinator::GetProcessProxyLiveConnections() const {
    std::vector<LiveConnectionRow> out;
    std::unordered_set<uint32_t> coveredPorts;

    // 1. 优先采集代理内核上报且经由进程透明代理（Socks5 转发）的实时连接（完整含类型/命中规则/策略链/速率/总流量），
    //    严格排除走系统代理 HTTP/HTTPS 的常规连接
    auto live = GetLiveConnections();
    for (auto& c : live) {
        if (!c.viaProcessProxy) continue;
        if (c.srcPort > 0 && c.srcPort <= 65535) {
            bool isUdp = EqualsIgnoreCase(c.protocol, "udp");
            coveredPorts.insert((isUdp ? 0x10000u : 0u) | static_cast<uint32_t>(c.srcPort));
        }
        out.push_back(std::move(c));
    }

    // 2. 补充进程代理引擎已接管但尚未被代理内核 API 返回的活跃流（兼容第三方纯 SOCKS5 网关或首包瞬态）
    auto engineFlows = processProxy_.SnapshotActiveFlows();
    for (auto& ef : engineFlows) {
        if (ef.srcPort > 0 && ef.srcPort <= 65535) {
            bool isUdp = EqualsIgnoreCase(ef.protocol, "udp");
            uint32_t key = (isUdp ? 0x10000u : 0u) | static_cast<uint32_t>(ef.srcPort);
            if (coveredPorts.count(key) > 0) continue;
        }
        out.push_back(std::move(ef));
    }
    return out;
}

ClashCoreInfo TelemetryCoordinator::GetClashCoreInfo() const {
    return proxyProbe_.CoreInfo();
}

ClashCoreInfo TelemetryCoordinator::RefreshClashCoreInfoNow() {
    ClashCoreInfo info = ProxyApiProbe::FetchClashCoreInfo(GetConfig(), nullptr, &stopRequested_);
    std::lock_guard<std::mutex> pl(probeLifecycleMutex_);
    if (!stopRequested_.load(std::memory_order_acquire)) {
        processProxy_.UpdateClashCoreInfo(info);
    }
    return info;
}

ProcessProxyPortProbeResult TelemetryCoordinator::ProbeProcessProxyPort(
    const std::string& host,
    int port,
    const std::string& user,
    const std::string& pass,
    int timeoutMs) const {
    return ProcessProxyEngine::ProbeGatewayPort(host, port, user, pass, timeoutMs);
}

std::pair<bool, std::string> TelemetryCoordinator::AttemptStartNdisRdService() {
    std::string detail;
    bool ok = ProcessProxyEngine::AttemptStartDriverService(detail);
    return { ok, detail };
}

std::vector<RunningProcessEntry> TelemetryCoordinator::ListRunningProcesses() const {
    std::vector<RunningProcessEntry> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;

    const DWORD selfPid = GetCurrentProcessId();
    auto fnNt = reinterpret_cast<FnNtQuerySysInfo>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    auto dosMap = fnNt ? SnapshotDosDeviceMap() : std::vector<std::pair<std::wstring, std::wstring>>{};

    // 按 (进程名规范键, 规范完整路径) 合并重复实例，优先保留含完整路径的条目
    std::unordered_map<std::string, size_t> byExactPath;
    std::unordered_map<std::string, size_t> byProcNameFallback;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID <= 4 || pe.th32ProcessID == selfPid) continue;
            std::string name = TrimAscii(WideToUtf8(pe.szExeFile));
            if (name.empty()) continue;

            std::wstring wPath = QueryPidDosPathFast(pe.th32ProcessID, fnNt, dosMap);
            if (wPath.empty()) {
                wPath = ProcessPathService::LookupCachedPathOnly(name);
            }
            std::string fullPath = TrimAscii(WideToUtf8(wPath));
            std::string procKey = ProcessPathService::NormalizeProcessKey(name);

            if (!fullPath.empty()) {
                std::string pathKey = NormalizeWinPathLower(fullPath);
                if (byExactPath.count(pathKey) > 0) continue;

                std::string dir;
                size_t slash = fullPath.find_last_of("\\/");
                if (slash != std::string::npos) dir = fullPath.substr(0, slash);

                auto fbIt = byProcNameFallback.find(procKey);
                if (fbIt != byProcNameFallback.end() && out[fbIt->second].fullPath.empty()) {
                    out[fbIt->second].pid = pe.th32ProcessID;
                    out[fbIt->second].fullPath = fullPath;
                    out[fbIt->second].directory = dir;
                    byExactPath[pathKey] = fbIt->second;
                } else {
                    RunningProcessEntry entry;
                    entry.pid = pe.th32ProcessID;
                    entry.name = std::move(name);
                    entry.fullPath = std::move(fullPath);
                    entry.directory = std::move(dir);
                    size_t idx = out.size();
                    out.push_back(std::move(entry));
                    byExactPath[pathKey] = idx;
                    if (byProcNameFallback.find(procKey) == byProcNameFallback.end()) {
                        byProcNameFallback[procKey] = idx;
                    }
                }
            } else {
                if (byProcNameFallback.count(procKey) > 0) continue;
                RunningProcessEntry entry;
                entry.pid = pe.th32ProcessID;
                entry.name = std::move(name);
                size_t idx = out.size();
                out.push_back(std::move(entry));
                byProcNameFallback[procKey] = idx;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    std::sort(out.begin(), out.end(), [](const RunningProcessEntry& a, const RunningProcessEntry& b) {
        int c = _stricmp(a.name.c_str(), b.name.c_str());
        if (c != 0) return c < 0;
        return _stricmp(a.fullPath.c_str(), b.fullPath.c_str()) < 0;
    });
    return out;
}

bool TelemetryCoordinator::IsProcessProxyActive() const {
    AppConfig cfg = GetConfig();
    if (!cfg.processProxy.enabled) return false;
    ProcessProxyState st = processProxy_.GetStats().state;
    return processProxy_.IsRunning() ||
           st == ProcessProxyState::Running ||
           st == ProcessProxyState::Degraded ||
           st == ProcessProxyState::WaitingForAdapter;
}

bool TelemetryCoordinator::IsProcessInProxyWhitelistGroup(
    const std::string& processName,
    const std::string& groupId,
    const std::string& fullPath) const {
    std::string key = ProcessPathService::NormalizeProcessKey(processName);
    if (key.empty()) return false;

    std::string procLow = ToLowerAscii(TrimAscii(processName));
    std::string procStem = procLow;
    if (procStem.size() > 4 && procStem.compare(procStem.size() - 4, 4, ".exe") == 0) {
        procStem.resize(procStem.size() - 4);
    }

    std::string resolvedPath = TrimAscii(fullPath);
    if (resolvedPath.empty()) {
        std::wstring wp = ProcessPathService::ResolveProcessPath(processName);
        if (!wp.empty()) resolvedPath = WideToUtf8(wp);
    }
    std::string normPath = NormalizeWinPathLower(resolvedPath);

    AppConfig cfg = GetConfig();
    cfg.processProxy.EnsureValidGroups();
    std::string gid = TrimAscii(groupId);
    if (gid.empty() && !cfg.processProxy.groups.empty()) gid = cfg.processProxy.groups.front().id;

    for (const auto& r : cfg.processProxy.rules) {
        if (r.groupId != gid) continue;
        if (RuleMatchesTargetProcess(r, key, procLow, procStem, normPath)) {
            return true;
        }
    }
    return false;
}

std::string TelemetryCoordinator::CreateProcessProxyGroup(
    const std::string& name,
    const std::string& note,
    bool enabled,
    int socksPort) {
    std::string trimmedName = TrimAscii(name);
    if (trimmedName.empty()) return {};
    std::lock_guard<std::mutex> writeLock(configWriteMutex_);
    AppConfig cfg = GetConfig();
    cfg.processProxy.EnsureValidGroups();
    ProcessProxyGroup g;
    g.id = GenerateShortId();
    g.name = trimmedName;
    g.note = TrimAscii(note);
    g.enabled = enabled;
    g.socksPort = (socksPort >= 1 && socksPort <= 65535) ? socksPort : 0;
    std::string newId = g.id;
    cfg.processProxy.groups.push_back(std::move(g));
    UpdateConfigLocked(std::move(cfg));
    return newId;
}

bool TelemetryCoordinator::AddProcessToProxyWhitelist(const std::string& processName, const std::string& fullPath, const std::string& groupId) {
    std::string trimmedProc = TrimAscii(processName);
    if (trimmedProc.empty()) return false;

    std::string key = ProcessPathService::NormalizeProcessKey(trimmedProc);
    std::string procLow = ToLowerAscii(trimmedProc);
    std::string procStem = procLow;
    if (procStem.size() > 4 && procStem.compare(procStem.size() - 4, 4, ".exe") == 0) {
        procStem.resize(procStem.size() - 4);
    }
    std::string resolvedPath = TrimAscii(fullPath);
    if (resolvedPath.empty()) {
        std::wstring wp = ProcessPathService::ResolveProcessPath(trimmedProc);
        if (!wp.empty()) resolvedPath = WideToUtf8(wp);
    }
    std::string normPath = NormalizeWinPathLower(resolvedPath);

    std::lock_guard<std::mutex> writeLock(configWriteMutex_);
    AppConfig cfg = GetConfig();
    cfg.processProxy.EnsureValidGroups();
    std::string targetGroupId = TrimAscii(groupId);
    bool groupExists = false;
    for (const auto& g : cfg.processProxy.groups) {
        if (g.id == targetGroupId) { groupExists = true; break; }
    }
    if (!groupExists) {
        targetGroupId = cfg.processProxy.groups.front().id;
    }

    if (!key.empty()) {
        for (const auto& r : cfg.processProxy.rules) {
            if (r.groupId != targetGroupId) continue;
            if (RuleMatchesTargetProcess(r, key, procLow, procStem, normPath)) {
                return false;
            }
        }
    }

    bool hadEnabledInGroup = cfg.processProxy.CountEnabledRulesInGroup(targetGroupId) > 0;

    ProcessProxyRule rule;
    rule.id = GenerateShortId();
    rule.groupId = targetGroupId;
    if (!TrimAscii(fullPath).empty()) {
        rule.target = TrimAscii(fullPath);
        rule.matchMode = ProcessProxyMatchMode::FullPath;
    } else {
        rule.target = trimmedProc;
        rule.matchMode = ProcessProxyMatchMode::ProcessName;
    }
    rule.proxyTcp = true;
    rule.proxyUdp = true;
    rule.proxyDns = true;
    rule.includeChildren = true;
    rule.enabled = true;
    cfg.processProxy.rules.push_back(std::move(rule));
    // 若目标分组此前无任何已启用子项，加入首条启用规则时同步激活该策略分组
    if (!hadEnabledInGroup) {
        for (auto& g : cfg.processProxy.groups) {
            if (g.id == targetGroupId) { g.enabled = true; break; }
        }
    }
    UpdateConfigLocked(std::move(cfg));
    return true;
}

} // namespace tl
