#pragma once

#include "ConfigTypes.h"
#include "StringUtil.h"
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace tl {

enum class ProbeHealthState : int {
    Disabled = 0,
    Disconnected = 1,
    Connecting = 2,
    Connected = 3,
    Degraded = 4,
    PermissionDenied = 5,
    Error = 6
};

struct ProbeHealth {
    ProbeHealthState state = ProbeHealthState::Disabled;
    std::string endpointLabel;
    std::string kernelVersion;
    std::string statusKey;      // 本地化键（如 Probe.Proxy.Connected）
    std::string statusDetail;   // 附加详情或错误码
    int activeFlows = 0;
    uint64_t droppedEvents = 0;
    bool usingWebSocket = false;
    bool logsStreamConnected = false;
    uint64_t parsedLogEvents = 0;
    uint64_t parsedLogErrors = 0;
    int64_t lastSuccessEpochMs = 0;
};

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

struct ProxyRuntimeInfo {
    bool valid = false;
    int mixedPort = 0;
    int socksPort = 0;
    int httpPort = 0;
    bool tunEnabled = false;
    bool snifferEnabled = false;
    std::string tunStack;

    int EffectiveSocksPort() const {
        if (mixedPort > 0) return mixedPort;
        if (socksPort > 0) return socksPort;
        return 0;
    }
};

struct ClashListenerInfo {
    std::string name;
    std::string type;
    int port = 0;
    std::string listen;
    bool udp = true;

    bool operator==(const ClashListenerInfo& o) const = default;
};

struct ClashCoreInfo {
    bool apiConnected = false;
    bool snifferKnown = false;
    bool snifferEnabled = false;
    bool snifferOverrideDestination = false;
    bool tunEnabled = false;
    std::string tunStack;
    std::string dnsListen;
    std::string bindAddress;
    int mixedPort = 0;
    int socksPort = 0;
    int httpPort = 0;
    std::vector<ClashListenerInfo> listeners;

    bool operator==(const ClashCoreInfo& o) const = default;

    int EffectiveSocksPort() const {
        if (mixedPort > 0) return mixedPort;
        if (socksPort > 0) return socksPort;
        for (const auto& l : listeners) {
            if (l.port >= 1 && l.port <= 65535 &&
                (EqualsIgnoreCase(l.type, "mixed") || EqualsIgnoreCase(l.type, "socks"))) {
                return l.port;
            }
        }
        return 0;
    }

    bool HasListenerOnPort(int port) const {
        if (port <= 0 || port > 65535) return false;
        if (mixedPort == port || socksPort == port) return true;
        for (const auto& l : listeners) {
            if (l.port == port) return true;
        }
        return false;
    }

    ProxyRuntimeInfo ToRuntimeInfo() const {
        ProxyRuntimeInfo rt;
        rt.valid = apiConnected;
        rt.mixedPort = mixedPort;
        rt.socksPort = socksPort;
        rt.httpPort = httpPort;
        rt.tunEnabled = tunEnabled;
        rt.snifferEnabled = snifferEnabled;
        rt.tunStack = tunStack;
        return rt;
    }

    static ClashCoreInfo FromRuntimeInfo(const ProxyRuntimeInfo& rt) {
        ClashCoreInfo info;
        info.apiConnected = rt.valid;
        info.mixedPort = rt.mixedPort;
        info.socksPort = rt.socksPort;
        info.httpPort = rt.httpPort;
        info.tunEnabled = rt.tunEnabled;
        info.tunStack = rt.tunStack;
        info.snifferKnown = rt.valid;
        info.snifferEnabled = rt.snifferEnabled;
        return info;
    }
};

struct TrafficBucketKey {
    int64_t hourEpoch = 0;
    std::string hourBucket;
    std::string source;
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string protocol;
    std::string rule;
    std::string outbound;
    std::string sourceIp;
    int inboundPort = 0;
    std::string inboundType;

    bool operator==(const TrafficBucketKey& o) const {
        return hourEpoch == o.hourEpoch &&
               source == o.source &&
               trafficType == o.trafficType &&
               process == o.process &&
               host == o.host &&
               destIp == o.destIp &&
               destPort == o.destPort &&
               protocol == o.protocol &&
               rule == o.rule &&
               outbound == o.outbound &&
               sourceIp == o.sourceIp &&
               inboundPort == o.inboundPort &&
               inboundType == o.inboundType;
    }
};

struct TrafficBucketKeyHash {
    size_t operator()(const TrafficBucketKey& k) const noexcept {
        auto h = std::hash<std::string>{};
        size_t res = std::hash<int64_t>{}(k.hourEpoch);
        auto mix = [&res](size_t v) { res ^= v + 0x9e3779b97f4a7c15ULL + (res << 6) + (res >> 2); };
        mix(h(k.source));
        mix(h(k.trafficType));
        mix(h(k.process));
        mix(h(k.host));
        mix(h(k.destIp));
        mix(std::hash<int>{}(k.destPort));
        mix(h(k.protocol));
        mix(h(k.rule));
        mix(h(k.outbound));
        mix(h(k.sourceIp));
        mix(std::hash<int>{}(k.inboundPort));
        mix(h(k.inboundType));
        return res;
    }
};

struct BytePair {
    int64_t up = 0;
    int64_t down = 0;
};

struct TrafficMetrics {
    int64_t up = 0;
    int64_t down = 0;
    int64_t connCount = 0;
    int64_t failCount = 0;
};

struct TrafficDelta {
    int64_t hourEpoch = 0;
    std::string hourBucket;
    std::string source;
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string protocol;
    std::string rule;
    std::string outbound;
    std::string sourceIp;
    int inboundPort = 0;
    std::string inboundType;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t connCount = 0;
    int64_t failCount = 0;
};

struct ConnectionEventRow {
    int64_t id = 0;
    int64_t timestampEpoch = 0;
    std::string source;      // "proxy_log" | "process_proxy" | "proxy" | "etw"
    std::string eventKind;   // "CONNECTED" | "DIAL_ERROR" | "REJECT" | "RELAY_ERROR" | "HOURLY_HIST"
    std::string trafficType; // "PROXY" | "DIRECT" | "REJECT" | "SYSTEM"
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string protocol;
    std::string rule;
    std::string outbound;
    std::string sourceIp;
    std::string errorReason;
};

struct ProxyLogEntry {
    uint64_t seq = 0;
    int64_t timestampEpoch = 0;
    int32_t timestampMs = 0;
    std::string level;       // "DEBUG" | "INFO" | "WARNING" | "ERROR"
    std::string source;      // "proxy_log" | "process_proxy" | "etw" | "proxy" | "db_event"
    std::string eventKind;   // "CONNECTED" | "DIAL_ERROR" | "REJECT" | "RELAY_ERROR" | "RAW_LOG"
    std::string trafficType; // "PROXY" | "DIRECT" | "REJECT" | "SYSTEM" | ""
    std::string protocol;    // "TCP" | "UDP" | ""
    std::string sourceIp;
    int srcPort = 0;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string rule;
    std::string outbound;
    std::string payload;     // 完整轨迹文本（含原始代理内核日志或历史事件还原轨迹）
};

struct LiveConnectionRow {
    std::string id;           // 代理连接唯一 ID（用于 DELETE /connections/{id}）
    std::string source;
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    int srcPort = 0;
    std::string sourceIp;     // 来源客户端 IP（本机/热点设备/同局域网设备）
    std::string inboundIp;    // 本机被接入的监听 IP
    int inboundPort = 0;      // 本机代理监听端口（如 7897 / 7890）
    std::string inboundType;  // 入站方式（HTTP / Socks5 / Mixed / TUN / ETW 等）
    std::string inboundName;  // Mihomo 入站监听器名称
    int clientKind = 0;       // 0=Local, 1=Hotspot, 2=Lan
    std::string protocol;
    std::string rule;
    std::string outbound;
    std::string chainSummary; // 完整代理策略链（如 Node-JP <- Auto <- PROXY）
    int64_t startedEpochSec = 0;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t uploadRateBps = 0;
    int64_t downloadRateBps = 0;
    bool viaProcessProxy = false;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
    std::string EndpointDisplay() const {
        return destPort > 0 ? (destIp + ":" + std::to_string(destPort)) : destIp;
    }
    std::string TargetDisplay() const {
        return host.empty() ? EndpointDisplay() : host;
    }
};

struct ProbeSnapshot {
    std::string source;
    bool connected = false;
    std::string status;
    ProbeHealth health;
    int64_t liveDownloadBps = 0;
    int64_t liveUploadBps = 0;
    int64_t proxyDownBps = 0;
    int64_t proxyUpBps = 0;
    int64_t directDownBps = 0;
    int64_t directUpBps = 0;
    int64_t rejectDownBps = 0;
    int64_t rejectUpBps = 0;
    int64_t systemDownBps = 0;
    int64_t systemUpBps = 0;
    int64_t rawEtwDownBps = 0;
    int64_t rawEtwUpBps = 0;
    int64_t excludedEtwBytes = 0;
    std::vector<LiveConnectionRow> liveConnections;
    std::vector<TrafficDelta> deltas;
    std::vector<ConnectionEventRow> events;
};

// 多维交叉下钻筛选上下文
struct DrillFilter {
    std::optional<std::string> process;
    std::optional<std::string> host;
    std::optional<std::string> destIp;
    std::optional<std::string> protocol;
    std::optional<int> destPort;
    std::optional<std::string> rule;
    std::optional<std::string> outbound;
    std::optional<std::string> sourceIp;
    std::optional<int> inboundPort;
    std::optional<std::string> inboundType;
    std::vector<std::string> keywords;

    bool AddKeyword(const std::string& raw) {
        std::string kw = TrimAscii(raw);
        if (kw.empty()) return false;
        for (const auto& existing : keywords) {
            if (EqualsIgnoreCase(existing, kw)) return false;
        }
        if (keywords.size() >= 12) return false;
        keywords.push_back(std::move(kw));
        return true;
    }

    bool RemoveKeyword(const std::string& raw) {
        std::string kw = TrimAscii(raw);
        for (auto it = keywords.begin(); it != keywords.end(); ++it) {
            if (EqualsIgnoreCase(*it, kw)) {
                keywords.erase(it);
                return true;
            }
        }
        return false;
    }

    bool IsEmpty() const {
        return !process && !host && !destIp && !protocol && !destPort && !rule && !outbound &&
               !sourceIp && !inboundPort && !inboundType && keywords.empty();
    }
    void Clear() {
        process.reset();
        host.reset();
        destIp.reset();
        protocol.reset();
        destPort.reset();
        rule.reset();
        outbound.reset();
        sourceIp.reset();
        inboundPort.reset();
        inboundType.reset();
        keywords.clear();
    }
};

struct HourlyTrendPoint {
    int64_t bucketEpoch = 0;
    std::string label;
    int64_t proxyBytes = 0;
    int64_t directBytes = 0;
    int64_t systemBytes = 0;
    int64_t rejectBytes = 0;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;

    int64_t TotalBytes() const { return proxyBytes + directBytes + systemBytes + rejectBytes; }
};

struct AggregateRow {
    std::string name;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t proxyBytes = 0;
    int64_t directBytes = 0;
    int64_t systemBytes = 0;
    int64_t rejectBytes = 0;
    int64_t connCount = 0;
    int64_t failCount = 0;
    double sharePercent = 0.0;
    std::string primaryOutbound;
    std::string outboundSummary;
    std::string outboundTooltip;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
};

struct CombinedTrafficRow {
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string outbound;
    std::string trafficType;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t proxyBytes = 0;
    int64_t directBytes = 0;
    int64_t systemBytes = 0;
    int64_t rejectBytes = 0;
    int64_t connCount = 0;
    int64_t failCount = 0;
    double sharePercent = 0.0;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
    std::string HostDisplay() const { return host.empty() ? destIp : host; }
};

struct ProcessTreeNode {
    std::string process;
    std::string primaryOutbound;
    std::string outboundSummary;
    std::string outboundTooltip;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t proxyBytes = 0;
    int64_t directBytes = 0;
    int64_t systemBytes = 0;
    int64_t rejectBytes = 0;
    int64_t connCount = 0;
    int64_t failCount = 0;
    double sharePercent = 0.0;
    std::vector<CombinedTrafficRow> children;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
};

struct LiveRateRankRow {
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string outbound;
    int64_t rateBps = 0;
    int64_t totalDirectionBytes = 0;
    double ratio = 0.0;

    std::string TargetDisplay() const { return host.empty() ? destIp : host; }
};

struct DetailedFlowRow {
    std::string source;
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string protocol;
    std::string rule;
    std::string outbound;
    std::string sourceIp;
    int inboundPort = 0;
    std::string inboundType;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t connCount = 0;
    int64_t failCount = 0;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
    std::string EndpointText() const {
        return destPort > 0 ? (destIp + ":" + std::to_string(destPort)) : destIp;
    }
};

struct RawFlowExportRow {
    std::string hourBucket;
    std::string source;
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string protocol;
    std::string rule;
    std::string outbound;
    std::string sourceIp;
    int inboundPort = 0;
    std::string inboundType;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t connCount = 0;
    int64_t failCount = 0;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
};

struct OverviewStats {
    std::string firstSeenAt;
    std::string lastSeenAt;
    int64_t proxyUploadBytes = 0;
    int64_t proxyDownloadBytes = 0;
    int64_t directUploadBytes = 0;
    int64_t directDownloadBytes = 0;
    int64_t systemUploadBytes = 0;
    int64_t systemDownloadBytes = 0;
    int64_t rejectUploadBytes = 0;
    int64_t rejectDownloadBytes = 0;
    int64_t directBytes = 0;
    int64_t systemEtwBytes = 0;
    int64_t totalConnCount = 0;
    int64_t totalFailCount = 0;
    int64_t rejectConnCount = 0;

    int64_t ProxyTotalBytes() const { return proxyUploadBytes + proxyDownloadBytes; }
    int64_t DirectTotalBytes() const {
        int64_t s = directUploadBytes + directDownloadBytes;
        return s > 0 ? s : directBytes;
    }
    int64_t SystemTotalBytes() const {
        int64_t s = systemUploadBytes + systemDownloadBytes;
        return s > 0 ? s : systemEtwBytes;
    }
    int64_t RejectTotalBytes() const { return rejectUploadBytes + rejectDownloadBytes; }
    int64_t AllTotalBytes() const {
        return ProxyTotalBytes() + DirectTotalBytes() + SystemTotalBytes() + RejectTotalBytes();
    }
};

struct DbStats {
    int64_t fileSizeBytes = 0;
    int64_t walSizeBytes = 0;
    int64_t hourlyRowCount = 0;
    int64_t dailyRowCount = 0;
    int64_t eventRowCount = 0;
    int64_t processCount = 0;
    std::string firstSeenAt;
    std::string lastSeenAt;
    int schemaVersion = 4;
    bool integrityOk = true;
    bool recoveredFromCorruption = false;
};

struct WatchStatRow {
    WatchRule rule;
    int64_t uploadBytes = 0;
    int64_t downloadBytes = 0;
    int64_t todayTotalBytes = 0;
    int64_t liveDownloadBps = 0;
    int64_t liveUploadBps = 0;
    int activeMatchCount = 0;
    double sharePercent = 0.0;
    bool quotaAlertActive = false;
    bool rateAlertActive = false;

    int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
    std::string TargetSummary() const {
        std::vector<std::string> parts;
        if (!rule.ipOrCidr.empty()) parts.push_back("IP:" + rule.ipOrCidr);
        if (!rule.portSpec.empty()) parts.push_back("Port:" + rule.portSpec);
        if (!EqualsIgnoreCase(rule.protocol, "ALL") && !rule.protocol.empty())
            parts.push_back(ToUpperAscii(rule.protocol));
        if (!rule.processFilter.empty()) parts.push_back("Proc:" + rule.processFilter);
        if (!rule.hostFilter.empty()) parts.push_back("Host:" + rule.hostFilter);
        if (!rule.outboundFilter.empty()) parts.push_back("Out:" + rule.outboundFilter);
        if (!rule.excludeProcessFilter.empty()) parts.push_back("!Proc:" + rule.excludeProcessFilter);
        if (!rule.excludeHostFilter.empty()) parts.push_back("!Host:" + rule.excludeHostFilter);
        if (parts.empty()) return "*";
        std::string res;
        for (size_t i = 0; i < parts.size(); ++i) {
            if (i > 0) res += " | ";
            res += parts[i];
        }
        return res;
    }
};

enum class ExportMode : int {
    RawHourlyCsv = 0,
    ProcessSummaryCsv = 1,
    HostSummaryCsv = 2,
    RawHourlyJsonl = 3
};

} // namespace tl
