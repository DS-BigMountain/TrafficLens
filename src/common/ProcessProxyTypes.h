#pragma once

#include "StringUtil.h"
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace tl {

enum class ProcessProxyMatchMode : int {
    ProcessName = 0, // 进程名匹配（如 discord.exe，支持通配符）
    FullPath = 1,    // 可执行文件完整路径匹配
    Directory = 2    // 目录前缀匹配（覆盖目录及子目录下全部进程）
};

enum class ProcessProxyRuleAction : int {
    Proxy = 0,  // 经 Clash SOCKS5 网关转发
    Direct = 1  // 显式排除（强制直连，优先于宽泛代理规则）
};

enum class ProcessProxyFailPolicy : int {
    FailClosed = 0, // 严格防泄漏：上游网关不可用时阻断白名单进程出站
    FailOpen = 1    // 熔断直连：上游网关不可用时自动回退物理网卡直连
};

struct ProcessProxyGroup {
    std::string id;
    std::string name;
    bool enabled = true;
    int socksPort = 0; // 0 = 沿用全局网关端口；1..65535 = 该策略分组专属目标 SOCKS5 端口（配合 Clash listeners / IN-NAME）
    std::string note;
};

struct ProcessProxyRule {
    std::string id;
    std::string groupId; // 所属策略分组 ID（空值自动归入默认策略）
    std::string target;
    ProcessProxyMatchMode matchMode = ProcessProxyMatchMode::ProcessName;
    ProcessProxyRuleAction action = ProcessProxyRuleAction::Proxy;
    bool proxyTcp = true;
    bool proxyUdp = true;
    bool proxyDns = true;        // 转发白名单进程直发的 DNS 53 查询
    bool includeChildren = true; // 自动继承子进程
    bool enabled = true;
    std::string note;
};

struct ProcessProxyConfig {
    static constexpr const char* kDefaultGroupId = "default";

    bool enabled = false;
    bool autoDetectGateway = true;
    std::string socksHost = "127.0.0.1";
    int socksPort = 7897;
    std::string socksUser;
    std::string socksPass;
    std::string socksPassEncPreserved;
    bool bypassLan = true;
    ProcessProxyFailPolicy failPolicy = ProcessProxyFailPolicy::FailClosed;
    bool enableLocalSniff = true;
    std::string dnsUpstream = "1.1.1.1";
    std::vector<std::string> customBypassCidrs;
    std::vector<ProcessProxyGroup> groups;
    std::vector<ProcessProxyRule> rules;

    void EnsureValidGroups() {
        std::vector<ProcessProxyGroup> clean;
        clean.reserve(groups.size() + 1);
        std::unordered_set<std::string> seen;
        for (auto& g : groups) {
            std::string gid = TrimAscii(g.id);
            if (gid.empty()) gid = GenerateShortId();
            if (!seen.insert(gid).second) continue;
            g.id = gid;
            g.name = TrimAscii(g.name);
            if (g.socksPort < 0 || g.socksPort > 65535) g.socksPort = 0;
            clean.push_back(std::move(g));
        }
        if (clean.empty()) {
            ProcessProxyGroup def;
            def.id = kDefaultGroupId;
            def.name = ""; // 空名称由界面按当前语言渲染为「默认策略」
            def.enabled = false;
            clean.push_back(std::move(def));
            seen.insert(kDefaultGroupId);
        }
        groups = std::move(clean);
        const std::string& fallbackId = groups.front().id;
        for (auto& r : rules) {
            std::string gid = TrimAscii(r.groupId);
            if (gid.empty() || seen.count(gid) == 0) {
                r.groupId = fallbackId;
            } else {
                r.groupId = gid;
            }
        }
        // 不变式约束：策略分组内若无任何已启用子项，自动取消该策略分组的启用状态
        for (auto& g : groups) {
            bool hasEnabledRule = false;
            for (const auto& r : rules) {
                if (r.groupId == g.id && r.enabled) {
                    hasEnabledRule = true;
                    break;
                }
            }
            if (!hasEnabledRule) {
                g.enabled = false;
            }
        }
    }

    size_t CountEnabledRulesInGroup(const std::string& gid) const {
        size_t n = 0;
        for (const auto& r : rules) {
            if (r.groupId == gid && r.enabled) ++n;
        }
        return n;
    }

    bool IsGroupEnabled(const std::string& gid) const {
        if (groups.empty()) return true;
        for (const auto& g : groups) {
            if (g.id == gid) return g.enabled;
        }
        return groups.front().enabled;
    }

    int ResolveGroupSocksPort(const std::string& gid) const {
        for (const auto& g : groups) {
            if (g.id == gid) return (g.socksPort >= 1 && g.socksPort <= 65535) ? g.socksPort : 0;
        }
        if (!groups.empty()) {
            int p = groups.front().socksPort;
            return (p >= 1 && p <= 65535) ? p : 0;
        }
        return 0;
    }
};

struct ProcessProxyRuleTelemetry {
    uint64_t hitCount = 0;
    int activeFlows = 0;
    uint64_t failCount = 0;
    int64_t lastHitEpochSec = 0;
    std::string lastProcess;
    std::string lastError;
};

struct ProcessProxyTelemetrySnapshot {
    std::unordered_map<std::string, ProcessProxyRuleTelemetry> byRuleId;
    std::unordered_map<std::string, ProcessProxyRuleTelemetry> byGroupId;
};

struct ProcessProxyPortProbeResult {
    std::string host;
    int port = 0;
    bool reachable = false;
    bool udpSupported = false;
    int latencyMs = -1;
    std::string detail;
};

struct RunningProcessEntry {
    uint32_t pid = 0;
    std::string name;
    std::string fullPath;
    std::string directory;
};

struct WindowsSystemProxyInfo {
    bool enabled = false;
    std::string server;
    std::string pacUrl;
    std::string bypassList;
    bool winHttpEnabled = false;
    std::string winHttpServer;
};

struct ProcessProxyDriverStatus {
    bool installed = false;
    bool running = false;
    bool accessDenied = false;
    uint32_t versionRaw = 0;
    std::string versionText;
    std::string detail;
};

enum class ProcessProxyState : int {
    Stopped = 0,
    Running = 1,
    DriverMissing = 2,
    NeedAdmin = 3,
    GatewayUnavailable = 4,
    Error = 5,
    WaitingForAdapter = 6,
    Degraded = 7
};

struct ProcessProxyStats {
    ProcessProxyState state = ProcessProxyState::Stopped;
    std::string statusKey = "Redirect.State.Stopped";
    std::string statusDetail;
    bool driverPresent = false;
    std::string activeSocksHost = "127.0.0.1";
    int activeSocksPort = 0;
    bool gatewayAutoDetected = false;
    bool clashTunEnabled = false;
    bool clashSnifferEnabled = false;
    int activeTcpFlows = 0;
    int activeUdpSessions = 0;
    uint64_t totalRedirectedTcp = 0;
    uint64_t totalRedirectedUdp = 0;
    int64_t redirectedUpBytes = 0;
    int64_t redirectedDownBytes = 0;
    int enabledRuleCount = 0;

    // 扩展诊断与可观测性字段（均具备向后兼容安全默认值）
    bool systemProxyEnabled = false;
    std::string systemProxyServer;
    std::string systemProxyPacUrl;
    bool clashSnifferKnown = false;
    bool clashSnifferOverrideDestination = false;
    bool driverInstalled = false;
    bool driverRunning = false;
    std::string driverVersion;
    std::string driverDetail;
    bool gatewayHealthy = false;
    bool failOpenActive = false;
    uint64_t relayFailCount = 0;
    std::string lastRelayError;
    bool ipv6RelayActive = false;
    std::vector<std::string> unhealthyGroupIds;
};

} // namespace tl
