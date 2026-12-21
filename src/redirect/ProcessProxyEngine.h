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
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace tl {

// 基于 Windows Packet Filter (ndisrd.sys) 原生 IOCTL 的进程级透明 SOCKS5 转发引擎：
// 1. 仅开启出站隧道（MSTCP_FLAG_SENT_TUNNEL）+ 局域网内核静态放行表（STATIC_FILTER_TABLE），
//    使未选中进程的全部公网下行流量与局域网非 DNS 流量在驱动内核态直接零拷贝放行；
// 2. 命中白名单的进程/目录 TCP 经本地双栈反射中继走 RFC 1928 SOCKS5 CONNECT，UDP 走 SOCKS5 UDP ASSOCIATE；
// 3. 维护中继出站源端口 -> 原始业务进程归属表，供 ProxyApiProbe 精确还原 Clash 流量归属并避免 ETW 重复计费。
class ProcessProxyEngine {
public:
    explicit ProcessProxyEngine(DualDeduplicator& deduplicator);
    ~ProcessProxyEngine();

    void ApplyConfig(const ProcessProxyConfig& cfg, const std::vector<std::string>& excludedCoreProcesses);
    void UpdateProxyRuntimeInfo(const ProxyRuntimeInfo& info);
    void Stop();
    void EmergencyStop();

    bool IsRunning() const { return running_.load(std::memory_order_relaxed); }
    ProcessProxyStats GetStats() const;

    // 供 ProxyApiProbe 在解析 Clash /connections 时按本地 sourcePort 还原真实业务进程
    bool ResolveRelaySourcePort(uint16_t localPortHostOrder, std::string& outProcess, std::string& outPath) const;

    // 供 DualDeduplicator 判定当前 ETW 流量是否已被透明转发引擎接管
    bool IsRedirectedLocalPort(bool isUdp, uint16_t localPortHostOrder) const;

    // 主动探测 Clash 本地 SOCKS5 网关（验证握手及 UDP ASSOCIATE 可用性）
    static std::pair<bool, std::string> TestSocks5Gateway(
        const std::string& host,
        int port,
        const std::string& user = {},
        const std::string& pass = {});

private:
    enum class FrameAction : int {
        ToAdapter = 0, // 未选中流量：原样批量发往物理网卡
        ToMstcp = 1,   // 反射流量：改写 MAC/IP/Port 后注入系统 TCP/IP 协议栈
        Consumed = 2   // 已由用户态消费（如被接管的 UDP 报文或丢弃的孤立中继包）
    };

    struct CompiledRule {
        std::string targetLower;
        std::string dirPrefixLower;
        ProcessProxyMatchMode mode = ProcessProxyMatchMode::ProcessName;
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
        std::string processName;
        std::string processPath;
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
    };

    struct ProxyBypassEndpoint {
        bool isIpv6 = false;
        uint8_t protocol = IPPROTO_TCP;
        std::array<uint8_t, 16> dstIp{};
        uint16_t dstPort = 0; // host order

        bool operator==(const ProxyBypassEndpoint& o) const noexcept {
            return isIpv6 == o.isIpv6 && protocol == o.protocol && dstPort == o.dstPort &&
                   std::memcmp(dstIp.data(), o.dstIp.data(), isIpv6 ? 16 : 4) == 0;
        }
    };

    struct UdpBypassCacheEntry {
        uint64_t ruleGen = 0;
        std::chrono::steady_clock::time_point expireAt;
    };

    struct BoundAdapter {
        HANDLE handle = nullptr;
        HANDLE packetEvent = nullptr;
        std::array<uint8_t, 6> localMac{};
        std::string name;
        std::unordered_map<uint32_t, UdpBypassCacheEntry> udpBypassCache; // 线程独占，零锁负缓存
        std::thread worker;
    };

    struct TcpNatEntry {
        bool isIpv6 = false;
        std::array<uint8_t, 16> origSrcIp{};
        std::array<uint8_t, 16> origDstIp{};
        uint16_t clientPort = 0;  // host order
        uint16_t origDstPort = 0; // host order
        uint16_t socksPortOverride = 0; // 0 = 全局网关端口；>0 = 策略分组专属端口
        uint32_t pid = 0;
        std::string processName;
        std::string processPath;
        bool accepted = false;
        bool closing = false;
        std::chrono::steady_clock::time_point lastActivity;
    };

    struct AttributionEntry {
        std::string processName;
        std::string processPath;
    };

    struct PendingUdpPacket {
        std::array<uint8_t, 16> origDstIp{};
        uint16_t origDstPort = 0; // host order
        std::vector<uint8_t> payload;
    };

    struct UdpSession {
        uint32_t key = 0;
        bool isIpv6 = false;
        HANDLE adapterHandle = nullptr;
        std::array<uint8_t, 6> localMac{};
        std::array<uint8_t, 6> gatewayMac{};
        std::array<uint8_t, 16> origSrcIp{};
        uint16_t clientPort = 0; // host order
        uint16_t socksPortOverride = 0; // 0 = 全局网关端口；>0 = 策略分组专属端口
        uint64_t ruleGen = 0;
        uint32_t pid = 0;
        std::string processName;
        std::string processPath;

        std::mutex ioMutex;
        SOCKET ctrlSock = INVALID_SOCKET;
        SOCKET udpSock = INVALID_SOCKET;
        uint16_t relayLocalUdpPort = 0;
        sockaddr_storage clashRelayAddr{};
        int clashRelayAddrLen = 0;
        bool ready = false;
        bool failed = false;
        std::array<uint8_t, 16> lastDstIp{};
        uint16_t lastDstPort = 0;
        std::deque<PendingUdpPacket> pendingQueue;
        std::chrono::steady_clock::time_point lastActivity;
    };

    static uint32_t MakePortKey(bool isIpv6OrUdp, uint16_t portHostOrder) {
        return (isIpv6OrUdp ? 0x10000u : 0u) | static_cast<uint32_t>(portHostOrder);
    }

    DualDeduplicator& deduplicator_;
    const uint32_t selfPid_;

    mutable std::mutex lifecycleMutex_;
    mutable std::mutex configMutex_;
    ProcessProxyConfig config_{};
    ProxyRuntimeInfo runtimeInfo_{};
    std::vector<CompiledRule> compiledRules_;
    std::unordered_set<std::string> excludedCoreNames_;
    std::atomic<uint64_t> ruleGeneration_{ 1 };

    std::atomic<bool> running_{ false };
    std::atomic<bool> stopRequested_{ false };

    // 状态与遥测统计
    mutable std::mutex statusMutex_;
    ProcessProxyState state_ = ProcessProxyState::Stopped;
    std::string statusKey_ = "Redirect.State.Stopped";
    std::string statusDetail_;
    std::string activeSocksHost_ = "127.0.0.1";
    int activeSocksPort_ = 0;
    bool gatewayAutoDetected_ = false;

    std::atomic<int> activeTcpFlows_{ 0 };
    std::atomic<int> activeUdpSessions_{ 0 };
    std::atomic<uint64_t> totalRedirectedTcp_{ 0 };
    std::atomic<uint64_t> totalRedirectedUdp_{ 0 };
    std::atomic<int64_t> redirectedUpBytes_{ 0 };
    std::atomic<int64_t> redirectedDownBytes_{ 0 };
    std::atomic<uint16_t> ipv4IdSeq_{ 1 };

    // NDISRD 驱动客户端与绑定网卡
    ndisrd::NdisRdClient ndis_;
    HANDLE stopEvent_ = nullptr;
    HANDLE adapterChangeEvent_ = nullptr;
    std::vector<std::unique_ptr<BoundAdapter>> boundAdapters_;
    std::atomic<bool> rebindRequested_{ false };
    std::atomic<bool> filterTableDirty_{ false };
    std::atomic<bool> hasCompiledRules_{ false };

    // L1 缓存驻留的无锁端口位图（64KB，bit0=IPv4, bit1=IPv6），未选中存量流 2ns 零锁直通
    std::array<std::atomic<uint8_t>, 65536> redirectedTcpPorts_{};
    std::array<std::atomic<uint8_t>, 65536> redirectedUdpPorts_{};

    // 代理内核（Clash/Mihomo）已探测远端节点与出站端口，直接下发至内核 STATIC_FILTER_TABLE 零拷贝放行
    mutable std::mutex proxyBypassMutex_;
    std::vector<ProxyBypassEndpoint> proxyBypassEndpoints_;
    std::vector<uint16_t> proxyBypassUdpSrcPorts_;
    std::vector<uint16_t> proxyBypassTcpSrcPorts_;

    SOCKET listenTcpV4_ = INVALID_SOCKET;
    SOCKET listenTcpV6_ = INVALID_SOCKET;
    uint16_t tcpRelayPortV4_ = 0;
    uint16_t tcpRelayPortV6_ = 0;
    bool firewallRuleInstalled_ = false;

    std::thread acceptThreadV4_;
    std::thread acceptThreadV6_;
    std::thread udpIoThread_;
    std::thread udpSetupThread_;
    std::thread gcThread_;
    std::thread adapterWatchThread_;

    // IP Helper 端口归属快照缓存（按协议族拆分，避免 IPv4 包触发多余 IPv6 表查询）
    mutable std::mutex portCacheMutex_;
    std::unordered_map<uint16_t, uint32_t> tcp4PortPidCache_;
    std::unordered_map<uint16_t, uint32_t> tcp6PortPidCache_;
    std::unordered_map<uint16_t, uint32_t> udp4PortPidCache_;
    std::unordered_map<uint16_t, uint32_t> udp6PortPidCache_;
    std::vector<uint8_t> ipHelperScratchBuf_;
    std::chrono::steady_clock::time_point lastTcp4Refresh_{};
    std::chrono::steady_clock::time_point lastTcp6Refresh_{};
    std::chrono::steady_clock::time_point lastUdp4Refresh_{};
    std::chrono::steady_clock::time_point lastUdp6Refresh_{};

    mutable std::mutex pidCacheMutex_;
    std::unordered_map<uint32_t, PidDecision> pidCache_;

    mutable std::shared_mutex tcpNatMutex_;
    std::unordered_map<uint32_t, TcpNatEntry> tcpNatMap_;

    mutable std::shared_mutex attributionMutex_;
    std::unordered_map<uint16_t, AttributionEntry> relayAttributionMap_;

    mutable std::mutex udpMutex_;
    std::unordered_map<uint32_t, std::shared_ptr<UdpSession>> udpSessions_;
    std::deque<std::shared_ptr<UdpSession>> udpSetupQueue_;
    std::condition_variable udpSetupCv_;

    std::mutex gcSleepMutex_;
    std::condition_variable gcSleepCv_;

    std::mutex relaySocketsMutex_;
    std::unordered_set<SOCKET> activeRelaySockets_;
    std::atomic<int> liveRelayWorkers_{ 0 };

    void CompileRulesLocked();
    std::pair<std::string, int> ResolveEffectiveGatewayLocked(bool& outAutoDetected) const;
    void SetState(ProcessProxyState st, const std::string& key, const std::string& detail = {});
    bool StartLocked();
    void StopLocked();

    std::vector<ndisrd::StaticFilter> BuildStaticFilterTable(uint16_t portV4, uint16_t portV6, bool bypassLan) const;
    void PushStaticFilterTableNow();
    bool DiscoverProxyCoreBypassLocked();
    void RecordProxyCoreBypassEndpoint(bool isIpv6, uint8_t proto, const std::array<uint8_t, 16>& dstIp, uint16_t dstPort, uint16_t srcPort);
    void InstallScopedFirewallRule(uint16_t portV4, uint16_t portV6);
    void RemoveScopedFirewallRule();

    // 工作线程循环
    void AdapterDivertLoop(BoundAdapter* adapter);
    void AdapterWatchLoop();
    void AcceptLoop(bool isIpv6);
    void HandleTcpRelayConnection(SOCKET clientSock, bool isIpv6, uint16_t clientPort);
    void UdpSetupLoop();
    void UdpIoLoop();
    void MaintenanceGcLoop();

    // 进程与规则判定
    uint32_t LookupSocketPid(bool isUdp, bool isIpv6, uint16_t localPortHostOrder);
    void RefreshIpHelperCacheLocked(bool isUdp, bool isIpv6);
    PidQuickResult EvaluatePidQuick(uint32_t pid, std::string* outProcName = nullptr, std::string* outProcPath = nullptr);
    bool IsKnownProxyCorePid(uint32_t pid);
    bool MatchRulesForProcess(
        const std::string& procNameLower,
        const std::string& fullPathLower,
        bool isAncestorCheck,
        bool& outTcp,
        bool& outUdp,
        bool& outDns,
        uint16_t& outTargetSocksPort) const;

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
        ndisrd::EthHdr* eth,
        bool isIpv6,
        ndisrd::Ipv4Hdr* ip4,
        ndisrd::Ipv6Hdr* ip6,
        ndisrd::UdpHdr* udp,
        const uint8_t* payload,
        size_t payloadLen);

    bool SendUdpViaSocks5(const std::shared_ptr<UdpSession>& sess, const std::array<uint8_t, 16>& dstIp, uint16_t dstPort, const uint8_t* payload, size_t payloadLen);
    void InjectInboundUdpReply(const std::shared_ptr<UdpSession>& sess, const uint8_t* socksPacket, size_t len);
    void CloseUdpSessionSockets(const std::shared_ptr<UdpSession>& sess);

    void RegisterAttribution(uint16_t localPort, const std::string& proc, const std::string& path);
    void UnregisterAttribution(uint16_t localPort);
    void TrackRelaySocket(SOCKET s);
    void UntrackRelaySocket(SOCKET s);

    // RFC 1928 / RFC 1929 SOCKS5 客户端原语
    static SOCKET ConnectTcpWithTimeout(const std::string& host, int port, int timeoutMs, const std::atomic<bool>& stopFlag);
    static bool SendAllBlocking(SOCKET s, const uint8_t* data, size_t len, const std::atomic<bool>& stopFlag);
    static bool RecvExactBlocking(SOCKET s, uint8_t* buf, size_t len, int timeoutMs, const std::atomic<bool>& stopFlag);
    static bool PerformSocks5Handshake(
        SOCKET s,
        const std::string& user,
        const std::string& pass,
        const std::atomic<bool>& stopFlag,
        std::string& outErr);
};

} // namespace tl
