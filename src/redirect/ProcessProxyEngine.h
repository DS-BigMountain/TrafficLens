#pragma once

#include "../common/Types.h"
#include "../probes/DualDeduplicator.h"
#include "NdisRdClient.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace tl {

// 基于 Windows Packet Filter (ndisrd.sys) 原生 IOCTL 的进程级透明 SOCKS5 转发引擎：
// 1. 仅开启出站隧道（MSTCP_FLAG_SENT_TUNNEL）+ 局域网/自定义网段内核静态放行表（STATIC_FILTER_TABLE），
//    使未选中进程的全部公网下行流量与局域网非 DNS 流量在驱动内核态直接零拷贝放行；
// 2. 命中代理规则的进程/目录 TCP 经双栈反射中继（支持首包本地 SNI/Host 嗅探与 DNS 反查）走 RFC 1928 SOCKS5 CONNECT，
//    UDP 走 SOCKS5 UDP ASSOCIATE（支持 MTU 分片与 VLAN 保留）；支持显式 Direct 排除规则；
// 3. 维护协议隔离的源端口归属表（含关闭延迟宽限窗）与分规则/分组遥测，供 ProxyApiProbe 与 DualDeduplicator 精确联动。
class ProcessProxyEngine {
public:
    explicit ProcessProxyEngine(DualDeduplicator& deduplicator);
    ~ProcessProxyEngine();

    // 既有兼容接口
    void ApplyConfig(const ProcessProxyConfig& cfg, const std::vector<std::string>& excludedCoreProcesses);
    void Stop();
    void EmergencyStop();
    void EmergencyResetNdisOnly() noexcept;

    bool IsRunning() const { return running_.load(std::memory_order_relaxed); }
    ProcessProxyStats GetStats() const;

    // 阶段二冻结契约接口
    void UpdateClashCoreInfo(const ClashCoreInfo& info);

    // 供 ProxyApiProbe 在解析 Clash /connections 时按协议 + 本地 sourcePort 还原真实业务进程
    bool ResolveRelaySourcePort(bool isUdp, uint16_t localPortHostOrder, std::string& outProcess, std::string& outPath) const;

    // 供 DualDeduplicator 判定当前 ETW 流量是否已被透明转发引擎接管（精确区分协议与地址族）
    bool IsRedirectedLocalPort(bool isUdp, bool isIpv6, uint16_t localPortHostOrder) const;

    // ETW 事件驱动注入接口（DNS 映射、进程生命周期树、端口关闭即时失效）
    void RecordDnsResolution(uint32_t pid, const std::string& domain, const std::array<uint8_t, 16>& ipBytes, bool isIpv6);
    void OnProcessCreated(uint32_t pid, uint32_t parentPid, uint64_t createTime, const std::string& imagePath);
    void OnProcessExited(uint32_t pid, uint64_t createTime = 0);
    void OnSocketClosed(bool isUdp, bool isIpv6, uint16_t localPortHostOrder);

    // 按规则/分组遥测快照、单端口 SOCKS5 探活及驱动服务运维
    using RelayFailureCallback = std::function<void(ConnectionEventRow)>;
    void SetRelayFailureCallback(RelayFailureCallback cb);
    ProcessProxyTelemetrySnapshot GetRuleTelemetrySnapshot() const;
    std::vector<LiveConnectionRow> SnapshotActiveFlows() const;

    static ProcessProxyPortProbeResult ProbeGatewayPort(
        const std::string& host,
        int port,
        const std::string& user = {},
        const std::string& pass = {},
        int timeoutMs = 3000);

    static ProcessProxyDriverStatus QueryDriverStatus();
    static bool AttemptStartDriverService(std::string& outDetail);

private:
    enum class FrameAction : int {
        ToAdapter = 0, // 未选中流量：原样批量发往物理网卡
        ToMstcp = 1,   // 反射流量：改写 MAC/IP/Port 后注入系统 TCP/IP 协议栈
        Consumed = 2   // 已由用户态消费（如被接管的 UDP 报文或按 Fail-Closed 策略丢弃的包）
    };

    struct LocalEndpointKey {
        bool isIpv6 = false;
        std::array<uint8_t, 16> localIp{};
        uint16_t localPort = 0; // host order

        bool operator==(const LocalEndpointKey& o) const noexcept {
            return isIpv6 == o.isIpv6 && localPort == o.localPort &&
                   std::memcmp(localIp.data(), o.localIp.data(), isIpv6 ? 16 : 4) == 0;
        }
    };

    struct LocalEndpointKeyHash {
        size_t operator()(const LocalEndpointKey& k) const noexcept {
            uint64_t h = k.isIpv6 ? 0x9e3779b97f4a7c15ULL : 0x517cc1b727220a95ULL;
            auto mix = [&](uint64_t v) {
                h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            };
            mix(static_cast<uint64_t>(k.localPort));
            uint64_t lo = 0, hi = 0;
            std::memcpy(&lo, k.localIp.data(), 8);
            mix(lo);
            if (k.isIpv6) {
                std::memcpy(&hi, k.localIp.data() + 8, 8);
                mix(hi);
            }
            return static_cast<size_t>(h);
        }
    };

    struct IpCacheKey {
        uint32_t pid = 0; // 0 表示全局反查条目
        bool isIpv6 = false;
        std::array<uint8_t, 16> ip{};

        bool operator==(const IpCacheKey& o) const noexcept {
            return pid == o.pid && isIpv6 == o.isIpv6 &&
                   std::memcmp(ip.data(), o.ip.data(), isIpv6 ? 16 : 4) == 0;
        }
    };

    struct IpCacheKeyHash {
        size_t operator()(const IpCacheKey& k) const noexcept {
            uint64_t h = static_cast<uint64_t>(k.pid) * 11400714819323198485ULL;
            auto mix = [&](uint64_t v) {
                h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            };
            mix(k.isIpv6 ? 1ULL : 0ULL);
            uint64_t lo = 0, hi = 0;
            std::memcpy(&lo, k.ip.data(), 8);
            mix(lo);
            if (k.isIpv6) {
                std::memcpy(&hi, k.ip.data() + 8, 8);
                mix(hi);
            }
            return static_cast<size_t>(h);
        }
    };

    struct CompiledRule {
        std::string ruleId;
        std::string groupId;
        ProcessProxyRuleAction action = ProcessProxyRuleAction::Proxy;
        ProcessProxyMatchMode mode = ProcessProxyMatchMode::ProcessName;
        std::wstring targetRawW;
        std::wstring targetFinalW;
        std::wstring stemW;
        bool hasWildcard = false;
        bool proxyTcp = true;
        bool proxyUdp = true;
        bool proxyDns = true;
        bool includeChildren = true;
        uint16_t targetSocksPort = 0; // 0 = 沿用全局网关端口；>0 = 策略分组独立 SOCKS5 端口
    };

    struct PidDecision {
        bool matched = false;
        bool isProxyCore = false;
        bool proxyTcp = false;
        bool proxyUdp = false;
        bool proxyDns = false;
        uint16_t targetSocksPort = 0;
        uint64_t createTime = 0;
        std::string ruleId;
        std::string groupId;
        std::string processName;
        std::string processPath;
        bool hasInheritOutcome = false;
        bool inheritExplicitlyDirect = false;
        bool inheritMatched = false;
        bool inheritProxyTcp = false;
        bool inheritProxyUdp = false;
        bool inheritProxyDns = false;
        uint16_t inheritSocksPort = 0;
        std::string inheritRuleId;
        std::string inheritGroupId;
        uint64_t ruleGen = 0;
        std::chrono::steady_clock::time_point expireAt;
    };

    struct PidQuickResult {
        bool matched = false;
        bool isProxyCore = false;
        bool proxyTcp = false;
        bool proxyUdp = false;
        bool proxyDns = false;
        uint16_t targetSocksPort = 0;
        uint64_t createTime = 0;
        std::string ruleId;
        std::string groupId;
    };

    struct ProcessTreeEntry {
        uint32_t pid = 0;
        uint32_t parentPid = 0;
        uint64_t createTime = 0;
        std::string name;
        std::string path;
        bool alive = true;
        std::chrono::steady_clock::time_point exitedAt{};
    };

    struct DnsCacheEntry {
        std::string domain;
        std::chrono::steady_clock::time_point expireAt{};
    };

    struct UdpBypassCacheEntry {
        uint64_t ruleGen = 0;
        uint32_t portEpoch = 0;
        std::chrono::steady_clock::time_point expireAt{};
    };

    struct FragDropKeyV4 {
        uint32_t srcIp = 0;
        uint32_t dstIp = 0;
        uint16_t ipId = 0;
        uint8_t proto = 0;
        bool operator==(const FragDropKeyV4& o) const noexcept {
            return srcIp == o.srcIp && dstIp == o.dstIp && ipId == o.ipId && proto == o.proto;
        }
    };

    struct FragDropKeyV4Hash {
        size_t operator()(const FragDropKeyV4& k) const noexcept {
            uint64_t h = (static_cast<uint64_t>(k.srcIp) << 32) ^ k.dstIp;
            h ^= (static_cast<uint64_t>(k.ipId) << 8) | k.proto;
            return static_cast<size_t>(h * 11400714819323198485ULL);
        }
    };

    struct FragDropKeyV6 {
        std::array<uint8_t, 16> srcIp{};
        std::array<uint8_t, 16> dstIp{};
        uint32_t fragId = 0;
        bool operator==(const FragDropKeyV6& o) const noexcept {
            return fragId == o.fragId && srcIp == o.srcIp && dstIp == o.dstIp;
        }
    };

    struct FragDropKeyV6Hash {
        size_t operator()(const FragDropKeyV6& k) const noexcept {
            uint64_t h = k.fragId;
            for (int i = 0; i < 4; ++i) {
                uint64_t w = 0;
                std::memcpy(&w, (i < 2 ? k.srcIp.data() : k.dstIp.data()) + (i % 2) * 8, 8);
                h ^= w + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            }
            return static_cast<size_t>(h);
        }
    };

    struct BoundAdapter {
        HANDLE handle = nullptr;
        HANDLE packetEvent = nullptr;
        std::array<uint8_t, 6> localMac{};
        uint16_t mtu = 1500;
        std::string name;
        std::unordered_map<LocalEndpointKey, UdpBypassCacheEntry, LocalEndpointKeyHash> udpBypassCache; // 线程独占，零锁负缓存
        std::unordered_map<FragDropKeyV4, std::chrono::steady_clock::time_point, FragDropKeyV4Hash> droppedFragV4;
        std::unordered_map<FragDropKeyV6, std::chrono::steady_clock::time_point, FragDropKeyV6Hash> droppedFragV6;
        std::thread worker;
    };

    struct TcpNatEntry {
        uint64_t flowId = 0;
        bool isIpv6 = false;
        std::array<uint8_t, 16> origSrcIp{};
        std::array<uint8_t, 16> origDstIp{};
        uint16_t clientPort = 0;  // host order
        uint16_t origDstPort = 0; // host order
        uint16_t socksPortOverride = 0; // 0 = 全局网关端口；>0 = 策略分组专属端口
        uint32_t pid = 0;
        std::string ruleId;
        std::string groupId;
        std::string processName;
        std::string processPath;
        std::string host;
        uint16_t relayLocalPort = 0;
        int64_t startedEpochSec = 0;
        bool accepted = false;
        bool closing = false;
        std::chrono::steady_clock::time_point lastActivity;
    };

    struct TcpHandshakeTask {
        SOCKET clientSock = INVALID_SOCKET;
        uint64_t flowId = 0;
        bool isIpv6 = false;
        std::array<uint8_t, 16> localIp{};
        std::array<uint8_t, 16> peerIp{};
        uint16_t clientPort = 0;
    };

    struct TcpPumpConn {
        SOCKET clientSock = INVALID_SOCKET;
        SOCKET proxySock = INVALID_SOCKET;
        LocalEndpointKey natKey{};
        uint64_t flowId = 0;
        uint16_t relayLocalPort = 0;
        std::string ruleId;
        std::string groupId;
        std::vector<uint8_t> c2pBuf;
        std::vector<uint8_t> p2cBuf;
        size_t c2pOff = 0;
        size_t c2pLen = 0;
        size_t p2cOff = 0;
        size_t p2cLen = 0;
        bool clientEof = false;
        bool proxyEof = false;
        bool proxyShutSend = false;
        bool clientShutSend = false;
        std::chrono::steady_clock::time_point lastActivity;
    };

    struct LoopbackWakeup {
        std::mutex sendMutex;
        SOCKET recvSock = INVALID_SOCKET;
        SOCKET sendSock = INVALID_SOCKET;
        sockaddr_in addr{};
        std::atomic<bool> pending{ false };

        bool Init();
        void Signal();
        void Drain();
        void Close();
    };

    struct TcpPumpShard {
        std::mutex mutex;
        std::condition_variable cv;
        std::deque<std::unique_ptr<TcpPumpConn>> incoming;
        LoopbackWakeup wakeup;
        std::thread worker;
    };

    struct AttributionEntry {
        std::string processName;
        std::string processPath;
        bool closing = false;
        std::chrono::steady_clock::time_point expireAt{};
    };

    struct PendingUdpPacket {
        std::array<uint8_t, 16> origDstIp{};
        uint16_t origDstPort = 0; // host order
        std::vector<uint8_t> payload;
    };

    struct UdpSession {
        LocalEndpointKey key{};
        bool isIpv6 = false;
        HANDLE adapterHandle = nullptr;
        uint16_t adapterMtu = 1500;
        uint32_t oobTag8021q = 0;
        bool hasInlineVlan = false;
        uint16_t inlineVlanTci = 0;
        std::array<uint8_t, 6> localMac{};
        std::array<uint8_t, 6> gatewayMac{};
        std::array<uint8_t, 16> origSrcIp{};
        uint16_t clientPort = 0; // host order
        uint16_t socksPortOverride = 0; // 0 = 全局网关端口；>0 = 策略分组专属端口
        uint64_t ruleGen = 0;
        bool proxyUdp = true;
        bool proxyDns = true;
        uint32_t pid = 0;
        uint64_t createTime = 0;
        std::string ruleId;
        std::string groupId;
        std::string processName;
        std::string processPath;

        struct DnsRewriteRecord {
            bool rewrittenIpv6 = false;
            std::array<uint8_t, 16> rewrittenIp{};
            uint16_t rewrittenPort = 53;
            std::array<uint8_t, 16> origIp{};
            bool hasTxId = false;
            uint16_t txId = 0;
        };

        std::mutex ioMutex;
        SOCKET ctrlSock = INVALID_SOCKET;
        SOCKET udpSock = INVALID_SOCKET;
        uint16_t relayLocalUdpPort = 0;
        uint16_t relayLocalCtrlPort = 0;
        sockaddr_storage clashRelayAddr{};
        int clashRelayAddrLen = 0;
        bool ready = false;
        bool failed = false;
        bool closed = false;
        bool activeCounted = false;
        int64_t startedEpochSec = 0;
        std::array<uint8_t, 16> lastDstIp{};
        uint16_t lastDstPort = 0;
        std::vector<DnsRewriteRecord> dnsRewrites;
        std::unordered_map<std::string, std::array<uint8_t, 16>> domainToOrigIp;
        std::deque<std::string> domainToOrigIpOrder;
        std::deque<PendingUdpPacket> pendingQueue;
        std::chrono::steady_clock::time_point lastActivity;
        std::chrono::steady_clock::time_point lastPidVerify;
    };

    struct UdpReplyBatch;

    struct SysProcMiniInfo {
        uint32_t parentPid = 0;
        uint64_t createTime = 0;
    };

    static uint32_t MakeProtoPortKey(bool isUdp, uint16_t portHostOrder) noexcept {
        return (isUdp ? 0x10000u : 0u) | static_cast<uint32_t>(portHostOrder);
    }

    static uint32_t MakeAfPortKey(bool isIpv6, uint16_t portHostOrder) noexcept {
        return (isIpv6 ? 0x10000u : 0u) | static_cast<uint32_t>(portHostOrder);
    }

    static constexpr size_t kUdpSetupWorkerCount = 4;
    static constexpr size_t kTcpHandshakeWorkerCount = 16;
    static constexpr size_t kTcpPumpShardCount = 8;
    static constexpr int kMaxActiveTcpFlows = 1024;
    static constexpr size_t kMaxTcpNatEntries = 8192;
    static constexpr size_t kMaxActiveUdpSessions = 512;
    static constexpr size_t kMaxPendingHandshakes = 512;
    static constexpr size_t kMaxPendingUdpSetups = 512;

    DualDeduplicator& deduplicator_;
    const uint32_t selfPid_;

    mutable std::mutex lifecycleMutex_;
    mutable std::mutex configMutex_;
    ProcessProxyConfig config_{};
    ClashCoreInfo clashCoreInfo_{};
    std::vector<CompiledRule> compiledRules_;
    std::unordered_set<std::string> excludedCoreNames_;
    std::atomic<uint64_t> ruleGeneration_{ 1 };
    std::atomic<uint64_t> configGeneration_{ 1 };
    std::atomic<uint64_t> nextTcpFlowId_{ 1 };

    std::atomic<bool> running_{ false };
    std::atomic<bool> stopRequested_{ false };
    std::atomic<bool> destroying_{ false };
    std::atomic<bool> waitingForAdapter_{ false };
    std::atomic<bool> ipv6RelayActive_{ false };
    std::atomic<bool> gatewayHealthy_{ false };
    std::atomic<bool> failOpenActive_{ false };
    std::atomic<int> consecutiveGlobalFailures_{ 0 };

    // 状态与遥测统计
    mutable std::mutex statusMutex_;
    ProcessProxyState state_ = ProcessProxyState::Stopped;
    std::string statusKey_ = "Redirect.State.Stopped";
    std::string statusDetail_;
    std::string activeSocksHost_ = "127.0.0.1";
    int activeSocksPort_ = 0;
    bool gatewayAutoDetected_ = false;
    std::string lastRelayError_;
    std::vector<std::string> unhealthyGroupIds_;
    std::unordered_set<uint16_t> unhealthyPorts_;
    std::unordered_map<uint16_t, int> customPortFailCounts_;
    std::atomic<bool> hasUnhealthyCustomPorts_{ false };

    std::atomic<int> activeTcpFlows_{ 0 };
    std::atomic<int> activeUdpSessions_{ 0 };
    std::atomic<uint64_t> totalRedirectedTcp_{ 0 };
    std::atomic<uint64_t> totalRedirectedUdp_{ 0 };
    std::atomic<uint64_t> relayFailCount_{ 0 };
    std::atomic<int64_t> redirectedUpBytes_{ 0 };
    std::atomic<int64_t> redirectedDownBytes_{ 0 };
    std::atomic<uint16_t> ipv4IdSeq_{ 1 };
    std::atomic<uint32_t> ipv6FragIdSeq_{ 1 };

    mutable std::mutex telemetryMutex_;
    std::unordered_map<std::string, ProcessProxyRuleTelemetry> ruleTelemetry_;
    std::unordered_map<std::string, ProcessProxyRuleTelemetry> groupTelemetry_;
    std::chrono::steady_clock::time_point lastWarnLogTime_{};

    // 驱动客户端与绑定网卡
    ndisrd::NdisRdClient ndis_;
    HANDLE stopEvent_ = nullptr;
    HANDLE adapterChangeEvent_ = nullptr;
    std::vector<std::unique_ptr<BoundAdapter>> boundAdapters_;
    std::array<std::atomic<HANDLE>, ndisrd::kAdapterListSize> boundAdapterHandles_{};
    std::atomic<size_t> boundAdapterHandleCount_{ 0 };
    mutable std::mutex driverCacheMutex_;
    ProcessProxyDriverStatus cachedDriverStatus_{};
    bool cachedDriverStatusValid_ = false;
    std::chrono::steady_clock::time_point lastDriverStatusRefresh_{};
    std::atomic<bool> rebindRequested_{ false };
    std::atomic<bool> healthProbeRequested_{ false };
    std::atomic<bool> filterUpdateRequested_{ false };
    std::atomic<bool> passAllFilterPendingShrink_{ false };
    std::atomic<bool> hasCompiledRules_{ false };
    std::atomic<bool> hasPathBasedRules_{ false };
    std::atomic<ProcessProxyFailPolicy> failPolicy_{ ProcessProxyFailPolicy::FailClosed };

    std::array<std::atomic<uint8_t>, 65536> redirectedTcpPorts_{};
    std::array<std::atomic<uint8_t>, 65536> redirectedUdpPorts_{};
    std::array<std::atomic<uint32_t>, 65536> udpPortEpoch_{};
    std::array<uint16_t, 65536> tcpPortRefV4_{};
    std::array<uint16_t, 65536> tcpPortRefV6_{};
    std::array<uint16_t, 65536> udpPortRefV4_{};
    std::array<uint16_t, 65536> udpPortRefV6_{};
    std::unordered_map<uint32_t, std::chrono::steady_clock::time_point> udpPortGrace_;

    mutable std::mutex corePidMutex_;
    std::unordered_set<uint32_t> gatewayCorePids_;

    SOCKET listenTcpV4_ = INVALID_SOCKET;
    SOCKET listenTcpV6_ = INVALID_SOCKET;
    std::atomic<uint16_t> tcpRelayPortV4_{ 0 };
    std::atomic<uint16_t> tcpRelayPortV6_{ 0 };
    std::mutex firewallMutex_;
    std::atomic<bool> firewallRuleInstalled_{ false };

    std::thread acceptThreadV4_;
    std::thread acceptThreadV6_;
    std::vector<std::thread> tcpHandshakeThreads_;
    std::array<TcpPumpShard, kTcpPumpShardCount> tcpPumpShards_;
    std::atomic<size_t> nextPumpShard_{ 0 };
    std::vector<std::thread> udpSetupThreads_;
    std::thread udpIoThread_;
    std::thread gcThread_;
    std::thread adapterWatchThread_;

    // 常驻监管线程（负责网卡重绑、WaitingForAdapter 指数退避恢复与上游周期探活，彻底消除 detached 线程）
    std::mutex supervisorMutex_;
    std::condition_variable supervisorCv_;
    std::thread supervisorThread_;

    // TCP 握手任务队列
    std::mutex tcpHandshakeMutex_;
    std::condition_variable tcpHandshakeCv_;
    std::deque<TcpHandshakeTask> tcpHandshakeQueue_;

    // IP Helper 端口归属快照缓存（按协议族拆分）
    mutable std::mutex portCacheMutex_;
    std::unordered_map<uint16_t, uint32_t> tcp4PortPidCache_;
    std::unordered_map<uint16_t, uint32_t> tcp6PortPidCache_;
    std::unordered_map<LocalEndpointKey, uint32_t, LocalEndpointKeyHash> udp4PortPidCache_;
    std::unordered_map<LocalEndpointKey, uint32_t, LocalEndpointKeyHash> udp6PortPidCache_;
    std::vector<uint8_t> ipHelperScratchBuf_;
    std::chrono::steady_clock::time_point lastTcp4Refresh_{};
    std::chrono::steady_clock::time_point lastTcp6Refresh_{};
    std::chrono::steady_clock::time_point lastUdp4Refresh_{};
    std::chrono::steady_clock::time_point lastUdp6Refresh_{};

    // 免句柄进程路径与系统进程表缓存
    mutable std::mutex dosMapMutex_;
    std::vector<std::pair<std::wstring, std::wstring>> dosDeviceMap_;
    std::chrono::steady_clock::time_point lastDosMapRefresh_{};

    mutable std::mutex sysProcMutex_;
    std::unordered_map<uint32_t, SysProcMiniInfo> sysProcSnapshot_;
    std::chrono::steady_clock::time_point lastSysProcRefresh_{};

    mutable std::mutex pathCanonMutex_;
    std::unordered_map<std::wstring, std::pair<std::wstring, std::wstring>> pathCanonCache_;

    // ETW 驱动内存进程树（克服短命启动器退出断链与 PID 复用）
    mutable std::shared_mutex processTreeMutex_;
    std::unordered_map<uint32_t, ProcessTreeEntry> processTree_;

    // DNS(IP -> Domain) 反查缓存（支持进程级与全局回退）
    mutable std::shared_mutex dnsCacheMutex_;
    std::unordered_map<IpCacheKey, DnsCacheEntry, IpCacheKeyHash> dnsCache_;

    mutable std::mutex pidCacheMutex_;
    std::unordered_map<uint32_t, PidDecision> pidCache_;

    mutable std::shared_mutex tcpNatMutex_;
    std::unordered_map<LocalEndpointKey, TcpNatEntry, LocalEndpointKeyHash> tcpNatMap_;

    mutable std::shared_mutex attributionMutex_;
    std::unordered_map<uint32_t, AttributionEntry> relayAttributionMap_;

    mutable std::mutex udpMutex_;
    std::unordered_map<LocalEndpointKey, std::shared_ptr<UdpSession>, LocalEndpointKeyHash> udpSessions_;
    std::deque<std::shared_ptr<UdpSession>> udpSetupQueue_;
    std::vector<std::shared_ptr<UdpSession>> udpRetiredSessions_;
    std::condition_variable udpSetupCv_;
    LoopbackWakeup udpWakeup_;
    std::atomic<bool> udpPollTableDirty_{ true };

    std::mutex gcSleepMutex_;
    std::condition_variable gcSleepCv_;

    std::mutex relaySocketsMutex_;
    std::unordered_set<SOCKET> activeRelaySockets_;

    // 配置编译、网关解析与驱动过滤表
    void WakeSupervisor();
    void RefreshCachedDriverStatus();
    static std::vector<CompiledRule> BuildCompiledRules(
        const ProcessProxyConfig& cfg,
        bool& outHasAnyProxyRule,
        bool& outHasPathBasedRules);
    void PruneStaleTelemetryForConfig(const ProcessProxyConfig& cfg);
    std::pair<std::string, int> ResolveEffectiveGatewayLocked(bool& outAutoDetected, std::string* outError = nullptr) const;
    void SetState(ProcessProxyState st, const std::string& key, const std::string& detail = {});
    bool StartLocked();
    void StopLocked();

    std::vector<ndisrd::StaticFilter> BuildStaticFilterTable(uint16_t portV4, uint16_t portV6, bool bypassLan, bool forcePassAll) const;
    void PushStaticFilterTableNow();
    bool BindPhysicalAdaptersLocked(std::string& outBoundNamesSummary);
    bool ShouldDropFragmentFirstPacket(bool isUdp, bool isIpv6, uint16_t srcPort, uint16_t dstPort);
    void IncPortRefLocked(bool isUdp, bool isIpv6, uint16_t localPort) noexcept;
    void DecPortRefLocked(bool isUdp, bool isIpv6, uint16_t localPort, bool holdUdpGrace = false);
    void RefreshGatewayCorePids();
    void RunHealthProbeAsyncSafe();
    void OnUpstreamSuccess(uint16_t port = 0);
    void OnUpstreamFailure(uint16_t port, const std::string& ruleId, const std::string& groupId, const std::string& err);
    bool IsPortCircuitOpen(uint16_t port) const;

    void InstallScopedFirewallRule(uint16_t portV4, uint16_t portV6);
    void RemoveScopedFirewallRule(bool forceRemove = false);

    // 工作线程循环
    void SupervisorLoop();
    void AdapterDivertLoop(BoundAdapter* adapter);
    void AdapterWatchLoop();
    void AcceptLoop(bool isIpv6);
    void TcpHandshakeWorkerLoop();
    void HandleTcpRelayHandshake(const TcpHandshakeTask& task);
    void TcpPumpShardLoop(size_t shardIdx);
    void FinalizeTcpPumpConn(TcpPumpConn& conn);
    void UdpSetupWorkerLoop();
    void UdpIoLoop();
    void MaintenanceGcLoop();

    // 进程、路径规范化与规则判定
    std::wstring ConvertNtDevicePathToDos(const std::wstring& ntPath);
    std::pair<std::wstring, std::wstring> GetCanonicalPathVariants(const std::wstring& rawPath);
    bool QueryProcessInfoHandleFree(uint32_t pid, std::string& outName, std::string& outPath, uint32_t& outParentPid, uint64_t& outCreateTime);
    void RefreshSysProcSnapshotLocked();
    uint32_t LookupSocketPid(
        bool isUdp,
        bool isIpv6,
        uint16_t localPortHostOrder,
        const std::array<uint8_t, 16>* localIp = nullptr,
        bool forceRefresh = false);
    void RefreshIpHelperCacheLocked(bool isUdp, bool isIpv6);
    PidQuickResult EvaluatePidQuick(uint32_t pid, std::string* outProcName = nullptr, std::string* outProcPath = nullptr);
    bool IsGatewayCorePid(uint32_t pid) const;

    struct RuleMatchOutcome {
        bool explicitlyDirect = false;
        bool matchedProxy = false;
        bool proxyTcp = false;
        bool proxyUdp = false;
        bool proxyDns = false;
        uint16_t targetSocksPort = 0;
        std::string ruleId;
        std::string groupId;
    };

    void MatchRulesForProcessDual(
        const std::wstring& procNameW,
        const std::wstring& pathRawW,
        const std::wstring& pathFinalW,
        RuleMatchOutcome& outSelf,
        RuleMatchOutcome* outForChildren) const;

    // 域名与 DNS 辅助
    std::string LookupDnsDomain(uint32_t pid, bool isIpv6, const std::array<uint8_t, 16>& ipBytes) const;
    void ParseAndCacheDnsResponse(uint32_t pid, const uint8_t* payload, size_t len);
    bool ResolveDnsRewriteTarget(bool origIsIpv6, bool& outTargetIsIpv6, std::array<uint8_t, 16>& outIp, uint16_t& outPort) const;

    // 分规则遥测记录
    mutable std::mutex failureCbMutex_;
    RelayFailureCallback relayFailureCb_;
    void RecordRuleHit(const std::string& ruleId, const std::string& groupId, const std::string& procName);
    void RecordRuleActiveDelta(const std::string& ruleId, const std::string& groupId, int delta);
    void RecordRuleFail(const std::string& ruleId, const std::string& groupId, const std::string& err);
    void EmitRelayFailureEvent(
        const std::string& protocol,
        const std::string& processName,
        const std::string& host,
        const std::string& destIp,
        int destPort,
        int socksPort,
        const std::string& err);

    // 二层帧分类与重写
    FrameAction ProcessOutboundFrame(BoundAdapter* adapter, ndisrd::IntermediateBuffer& ibuf);
    FrameAction ProcessOutboundTcpFrame(
        ndisrd::IntermediateBuffer& ibuf,
        ndisrd::EthHdr* eth,
        bool isIpv6,
        ndisrd::Ipv4Hdr* ip4,
        ndisrd::Ipv6Hdr* ip6,
        ndisrd::TcpHdr* tcp,
        size_t l4Len);
    FrameAction ProcessOutboundUdpFrame(
        BoundAdapter* adapter,
        const ndisrd::IntermediateBuffer& ibuf,
        ndisrd::EthHdr* eth,
        bool hasInlineVlan,
        uint16_t inlineVlanTci,
        bool isIpv6,
        ndisrd::Ipv4Hdr* ip4,
        ndisrd::Ipv6Hdr* ip6,
        ndisrd::UdpHdr* udp,
        const uint8_t* payload,
        size_t payloadLen);

    static void RecordDnsRewriteLocked(
        UdpSession& sess,
        bool rewrittenIpv6,
        const std::array<uint8_t, 16>& rewrittenIp,
        uint16_t rewrittenPort,
        const std::array<uint8_t, 16>& origIp,
        bool hasTxId,
        uint16_t txId);
    bool SendUdpViaSocks5(
        const std::shared_ptr<UdpSession>& sess,
        bool targetIsIpv6,
        const std::array<uint8_t, 16>& dstIp,
        uint16_t dstPort,
        const uint8_t* payload,
        size_t payloadLen);
    void FlushUdpReplyBatch(UdpReplyBatch& batch);
    void InjectInboundUdpReply(const std::shared_ptr<UdpSession>& sess, const uint8_t* socksPacket, size_t len, UdpReplyBatch& batch);
    void RequestCloseUdpSession(const std::shared_ptr<UdpSession>& sess);
    void CloseUdpSessionSockets(const std::shared_ptr<UdpSession>& sess);

    void RegisterAttribution(bool isUdp, uint16_t localPort, const std::string& proc, const std::string& path);
    void UnregisterAttribution(bool isUdp, uint16_t localPort);
    void TrackRelaySocket(SOCKET s);
    void UntrackRelaySocket(SOCKET s);
};

} // namespace tl
