#pragma once

#include "../common/Types.h"
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

namespace tl {

// Dual 模式物理去重引擎：
// 1. 排除已自动发现的代理核心服务端 PID 及可配置代理核心进程名；
// 2. 排除 Clash/Mihomo/sing-box Fake-IP 网段（198.18.0.0/15）与本机 TUN 虚拟网卡流量；
// 3. 可选过滤局域网私网及组播/广播流量，确保全路径零字符串堆分配。
class DualDeduplicator {
public:
    using RedirectedPortPredicate = std::function<bool(bool isUdp, bool isIpv6, uint16_t localPort)>;
    using RawRedirectedPortFn = bool(*)(void* ctx, bool isUdp, bool isIpv6, uint16_t localPort) noexcept;

    DualDeduplicator();

    void UpdateExcludedProcesses(const std::vector<std::string>& names);
    void SetActiveProxyPid(uint32_t pid);
    void SetSelfRelayPid(uint32_t pid);
    void SetProxyConnected(bool connected);
    void SetOptions(bool enableDedup, bool ignoreLan);
    void SetRedirectedPortPredicate(RedirectedPortPredicate predicate);
    void SetRedirectedPortCallback(RawRedirectedPortFn fn, void* ctx);

    uint32_t ActiveProxyPid() const { return activeProxyPid_.load(std::memory_order_relaxed); }
    bool IsProxyConnected() const { return proxyConnected_.load(std::memory_order_relaxed); }

    void RefreshTunAdaptersIfStale();

    // 在 ETW 环形队列消费阶段调用：排除已被进程透明代理接管的原始套接字（区分协议与地址族），避免与代理平面重复计费
    bool ShouldExcludeRedirectedLocalPort(bool isUdp, bool isIpv6, uint16_t localPort) const;

    // 在 ETW 聚合线程调用：返回 true 表示该流量应在 SYSTEM 口径中剔除（已由代理平面记账或属需过滤私网流量）
    bool ShouldExcludeEtwFlow(
        uint32_t pid,
        const std::string& processName,
        const std::array<uint8_t, 16>& destIpBytes,
        bool isIpv6,
        int destPort) const;

    bool ShouldExcludeEtwFlowNormalized(
        uint32_t pid,
        const std::string& lowerNormalizedProcName,
        const std::array<uint8_t, 16>& destIpBytes,
        bool isIpv6,
        int destPort) const;

    static bool IsPrivateOrMulticastIp(const std::array<uint8_t, 16>& ipBytes, bool isIpv6);
    static bool IsFakeIpRange(const std::array<uint8_t, 16>& ipBytes, bool isIpv6);
    static uint32_t FindListeningTcpPid(uint16_t port);

private:
    struct TunSubnetV4 {
        uint32_t networkHostOrder = 0;
        uint32_t maskHostOrder = 0;
    };

    struct TunSubnetV6 {
        std::array<uint8_t, 16> network{};
        uint8_t prefixLen = 0;
    };

    std::atomic<uint32_t> activeProxyPid_{ 0 };
    std::atomic<uint32_t> selfRelayPid_{ 0 };
    std::atomic<bool> proxyConnected_{ false };
    std::atomic<bool> dedupEnabled_{ true };
    std::atomic<bool> ignoreLan_{ false };

    std::atomic<bool> rawPredActive_{ false };
    std::atomic<bool> hasStdPred_{ false };
    mutable std::atomic<uint32_t> predInFlight_{ 0 };
    std::atomic<RawRedirectedPortFn> rawPredFn_{ nullptr };
    std::atomic<void*> rawPredCtx_{ nullptr };

    mutable std::mutex mutex_;
    std::unordered_set<std::string> excludedProcessNames_;
    std::vector<TunSubnetV4> tunSubnetsV4_;
    std::vector<TunSubnetV6> tunSubnetsV6_;
    RedirectedPortPredicate redirectedPortPred_;
    std::chrono::steady_clock::time_point lastTunRefresh_{};

    bool MatchesExcludedProcOrTun(
        const std::string& lowerNormalizedProcName,
        const std::array<uint8_t, 16>& destIpBytes,
        bool isIpv6) const;
};

} // namespace tl
