#include "DualDeduplicator.h"
#include "../services/ProcessPathService.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <cstring>
#include <vector>

namespace tl {

DualDeduplicator::DualDeduplicator() {
    UpdateExcludedProcesses(AppConfig::DefaultDualExcludeProcesses());
}

void DualDeduplicator::UpdateExcludedProcesses(const std::vector<std::string>& names) {
    std::unordered_set<std::string> next;
    next.reserve(names.size() + 4);
    for (const auto& n : names) {
        std::string key = ProcessPathService::NormalizeProcessKey(n);
        if (!key.empty()) next.insert(std::move(key));
    }
    std::lock_guard<std::mutex> lock(mutex_);
    excludedProcessNames_ = std::move(next);
}

void DualDeduplicator::SetActiveProxyPid(uint32_t pid) {
    activeProxyPid_.store(pid, std::memory_order_relaxed);
}

void DualDeduplicator::SetSelfRelayPid(uint32_t pid) {
    selfRelayPid_.store(pid, std::memory_order_relaxed);
}

void DualDeduplicator::SetRedirectedPortPredicate(std::function<bool(bool isUdp, uint16_t localPort)> predicate) {
    std::lock_guard<std::mutex> lock(mutex_);
    redirectedPortPred_ = std::move(predicate);
}

bool DualDeduplicator::ShouldExcludeRedirectedLocalPort(bool isUdp, uint16_t localPort) const {
    if (localPort == 0) return false;
    if (!dedupEnabled_.load(std::memory_order_relaxed) || !proxyConnected_.load(std::memory_order_relaxed)) {
        return false;
    }
    std::function<bool(bool, uint16_t)> pred;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        pred = redirectedPortPred_;
    }
    return pred ? pred(isUdp, localPort) : false;
}

void DualDeduplicator::SetProxyConnected(bool connected) {
    proxyConnected_.store(connected, std::memory_order_relaxed);
}

void DualDeduplicator::SetOptions(bool enableDedup, bool ignoreLan) {
    dedupEnabled_.store(enableDedup, std::memory_order_relaxed);
    ignoreLan_.store(ignoreLan, std::memory_order_relaxed);
}

bool DualDeduplicator::IsFakeIpRange(const std::array<uint8_t, 16>& ipBytes, bool isIpv6) {
    if (!isIpv6) {
        // RFC 2544 / Clash & sing-box 常用 Fake-IP 段: 198.18.0.0/15
        return ipBytes[0] == 198 && (ipBytes[1] == 18 || ipBytes[1] == 19);
    }
    // fc00::/18 常见 IPv6 Fake-IP 段 (fc00::/7 中的 fc00:0:...)
    return ipBytes[0] == 0xFC && ipBytes[1] == 0x00 && ipBytes[2] == 0x00 && ipBytes[3] == 0x00;
}

bool DualDeduplicator::IsPrivateOrMulticastIp(const std::array<uint8_t, 16>& ipBytes, bool isIpv6) {
    if (!isIpv6) {
        uint8_t a = ipBytes[0];
        uint8_t b = ipBytes[1];
        if (a == 10) return true;                                  // 10.0.0.0/8
        if (a == 172 && b >= 16 && b <= 31) return true;           // 172.16.0.0/12
        if (a == 192 && b == 168) return true;                     // 192.168.0.0/16
        if (a == 169 && b == 254) return true;                     // 169.254.0.0/16 link-local
        if (a == 127) return true;                                 // loopback
        if (a >= 224) return true;                                 // multicast & broadcast
        return false;
    } else {
        uint8_t b0 = ipBytes[0];
        uint8_t b1 = ipBytes[1];
        if ((b0 & 0xFE) == 0xFC) return true;                      // fc00::/7 ULA
        if (b0 == 0xFE && (b1 & 0xC0) == 0x80) return true;        // fe80::/10 link-local
        if (b0 == 0xFF) return true;                               // ff00::/8 multicast
        return false;
    }
}

void DualDeduplicator::RefreshTunAdaptersIfStale() {
    auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (lastTunRefresh_.time_since_epoch().count() != 0 &&
            (now - lastTunRefresh_) < std::chrono::seconds(30)) {
            return;
        }
        lastTunRefresh_ = now;
    }

    ULONG bufLen = 16384;
    std::vector<uint8_t> buf(bufLen);
    ULONG ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
        nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufLen);
        ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    }
    if (ret != NO_ERROR) return;

    std::vector<TunSubnetV4> detected;
    for (auto* aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); aa != nullptr; aa = aa->Next) {
        if (aa->OperStatus != IfOperStatusUp) continue;
        std::string desc = aa->Description ? ToLowerAscii(WideToUtf8(aa->Description)) : "";
        std::string friendly = aa->FriendlyName ? ToLowerAscii(WideToUtf8(aa->FriendlyName)) : "";
        bool looksTun =
            desc.find("wintun") != std::string::npos ||
            desc.find("wireguard") != std::string::npos ||
            desc.find("tap-windows") != std::string::npos ||
            friendly.find("mihomo") != std::string::npos ||
            friendly.find("meta") != std::string::npos ||
            friendly.find("clash") != std::string::npos ||
            friendly.find("sing-tun") != std::string::npos ||
            friendly.find("flclash") != std::string::npos;
        if (!looksTun) continue;

        for (auto* ua = aa->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
            if (!ua->Address.lpSockaddr || ua->Address.lpSockaddr->sa_family != AF_INET) continue;
            auto* sin = reinterpret_cast<const sockaddr_in*>(ua->Address.lpSockaddr);
            uint32_t ipHost = ntohl(sin->sin_addr.S_un.S_addr);
            uint8_t prefix = ua->OnLinkPrefixLength;
            if (prefix == 0 || prefix > 32) continue;
            uint32_t mask = (prefix == 32) ? 0xFFFFFFFFu : (~0u << (32 - prefix));
            detected.push_back({ ipHost & mask, mask });
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    tunSubnetsV4_ = std::move(detected);
}

bool DualDeduplicator::ShouldExcludeEtwFlow(
    uint32_t pid,
    const std::string& processName,
    const std::array<uint8_t, 16>& destIpBytes,
    bool isIpv6,
    int /*destPort*/) const {
    if (ignoreLan_.load(std::memory_order_relaxed)) {
        if (IsPrivateOrMulticastIp(destIpBytes, isIpv6)) return true;
    }

    if (!dedupEnabled_.load(std::memory_order_relaxed) || !proxyConnected_.load(std::memory_order_relaxed)) {
        return false;
    }

    // 1. 排除已识别的活跃代理内核进程 PID 及本机进程透明代理中继自身 PID
    uint32_t proxyPid = activeProxyPid_.load(std::memory_order_relaxed);
    if (proxyPid > 4 && pid == proxyPid) {
        return true;
    }
    uint32_t selfRelay = selfRelayPid_.load(std::memory_order_relaxed);
    if (selfRelay > 4 && pid == selfRelay) {
        return true;
    }

    // 2. 排除 Fake-IP 虚拟目标段（必然已被代理内核通过 TUN 捕获并计入 Proxy 平面）
    if (IsFakeIpRange(destIpBytes, isIpv6)) {
        return true;
    }

    // 3. 排除配置的已知代理核心可执行进程名及 TUN 虚拟网关子网目标
    std::string normProc = ProcessPathService::NormalizeProcessKey(processName);
    std::lock_guard<std::mutex> lock(mutex_);
    if (!normProc.empty() && excludedProcessNames_.count(normProc) > 0) {
        return true;
    }
    if (!isIpv6 && !tunSubnetsV4_.empty()) {
        uint32_t ipHost = (static_cast<uint32_t>(destIpBytes[0]) << 24) |
                          (static_cast<uint32_t>(destIpBytes[1]) << 16) |
                          (static_cast<uint32_t>(destIpBytes[2]) << 8)  |
                          static_cast<uint32_t>(destIpBytes[3]);
        for (const auto& sub : tunSubnetsV4_) {
            if ((ipHost & sub.maskHostOrder) == sub.networkHostOrder) {
                return true;
            }
        }
    }
    return false;
}

uint32_t DualDeduplicator::FindListeningTcpPid(uint16_t port) {
    if (port == 0) return 0;
    DWORD size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
    if (size == 0) return 0;
    std::vector<uint8_t> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) != NO_ERROR) {
        return 0;
    }
    auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
    uint16_t netPort = htons(port);
    for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
        if (static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu) == netPort) {
            return tbl->table[i].dwOwningPid;
        }
    }
    return 0;
}

} // namespace tl
