#include "DualDeduplicator.h"
#include "../services/ProcessPathService.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <cctype>
#include <cstring>
#include <thread>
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

void DualDeduplicator::SetRedirectedPortPredicate(RedirectedPortPredicate predicate) {
    std::lock_guard<std::mutex> lock(mutex_);
    redirectedPortPred_ = std::move(predicate);
    hasStdPred_.store(static_cast<bool>(redirectedPortPred_), std::memory_order_release);
}

void DualDeduplicator::SetRedirectedPortCallback(RawRedirectedPortFn fn, void* ctx) {
    std::lock_guard<std::mutex> lock(mutex_);
    rawPredActive_.store(false, std::memory_order_seq_cst);
    while (predInFlight_.load(std::memory_order_seq_cst) != 0) {
        std::this_thread::yield();
    }
    rawPredFn_.store(fn, std::memory_order_release);
    rawPredCtx_.store(ctx, std::memory_order_release);
    if (fn != nullptr) {
        rawPredActive_.store(true, std::memory_order_seq_cst);
    }
}

bool DualDeduplicator::ShouldExcludeRedirectedLocalPort(bool isUdp, bool isIpv6, uint16_t localPort) const {
    if (localPort == 0) return false;
    if (!dedupEnabled_.load(std::memory_order_relaxed) || !proxyConnected_.load(std::memory_order_relaxed)) {
        return false;
    }
    if (rawPredActive_.load(std::memory_order_acquire)) {
        predInFlight_.fetch_add(1, std::memory_order_seq_cst);
        if (rawPredActive_.load(std::memory_order_seq_cst)) {
            RawRedirectedPortFn fn = rawPredFn_.load(std::memory_order_acquire);
            void* ctx = rawPredCtx_.load(std::memory_order_acquire);
            bool excluded = fn ? fn(ctx, isUdp, isIpv6, localPort) : false;
            predInFlight_.fetch_sub(1, std::memory_order_release);
            return excluded;
        }
        predInFlight_.fetch_sub(1, std::memory_order_release);
    }
    if (!hasStdPred_.load(std::memory_order_acquire)) {
        return false;
    }
    RedirectedPortPredicate pred;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        pred = redirectedPortPred_;
    }
    return pred ? pred(isUdp, isIpv6, localPort) : false;
}

void DualDeduplicator::SetProxyConnected(bool connected) {
    proxyConnected_.store(connected, std::memory_order_relaxed);
}

void DualDeduplicator::SetOptions(bool enableDedup, bool ignoreLan) {
    dedupEnabled_.store(enableDedup, std::memory_order_relaxed);
    ignoreLan_.store(ignoreLan, std::memory_order_relaxed);
}

namespace {

bool IsIpv4MappedV6(const std::array<uint8_t, 16>& ipBytes) {
    for (int i = 0; i < 10; ++i) {
        if (ipBytes[i] != 0) return false;
    }
    return ipBytes[10] == 0xFF && ipBytes[11] == 0xFF;
}

} // namespace

bool DualDeduplicator::IsFakeIpRange(const std::array<uint8_t, 16>& ipBytes, bool isIpv6) {
    if (isIpv6 && IsIpv4MappedV6(ipBytes)) {
        return ipBytes[12] == 198 && (ipBytes[13] == 18 || ipBytes[13] == 19);
    }
    if (!isIpv6) {
        // RFC 2544 / Clash & sing-box 常用 Fake-IP 段: 198.18.0.0/15
        return ipBytes[0] == 198 && (ipBytes[1] == 18 || ipBytes[1] == 19);
    }
    // fc00::/18 常见 IPv6 Fake-IP 段 (前 18 bits = 0xFC, 0x00, top 2 bits of byte[2] == 0)
    return ipBytes[0] == 0xFC && ipBytes[1] == 0x00 && (ipBytes[2] & 0xC0) == 0;
}

bool DualDeduplicator::IsPrivateOrMulticastIp(const std::array<uint8_t, 16>& ipBytes, bool isIpv6) {
    if (isIpv6 && IsIpv4MappedV6(ipBytes)) {
        std::array<uint8_t, 16> v4{};
        v4[0] = ipBytes[12];
        v4[1] = ipBytes[13];
        v4[2] = ipBytes[14];
        v4[3] = ipBytes[15];
        return IsPrivateOrMulticastIp(v4, false);
    }
    if (!isIpv6) {
        uint8_t a = ipBytes[0];
        uint8_t b = ipBytes[1];
        if (a == 0) return true;                                   // 0.0.0.0/8 unspecified
        if (a == 10) return true;                                  // 10.0.0.0/8
        if (a == 172 && b >= 16 && b <= 31) return true;           // 172.16.0.0/12
        if (a == 192 && b == 168) return true;                     // 192.168.0.0/16
        if (a == 169 && b == 254) return true;                     // 169.254.0.0/16 link-local
        if (a == 127) return true;                                 // loopback
        if (a >= 224) return true;                                 // multicast & broadcast
        return false;
    } else {
        bool allZeroPrefix = true;
        for (int i = 0; i < 15; ++i) {
            if (ipBytes[i] != 0) {
                allZeroPrefix = false;
                break;
            }
        }
        if (allZeroPrefix && (ipBytes[15] == 0 || ipBytes[15] == 1)) return true; // :: / ::1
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
    ULONG ret = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
        nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufLen);
        ret = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    }
    if (ret != NO_ERROR) return;

    std::vector<TunSubnetV4> detectedV4;
    std::vector<TunSubnetV6> detectedV6;
    for (auto* aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); aa != nullptr; aa = aa->Next) {
        if (aa->OperStatus != IfOperStatusUp) continue;
        std::string desc = aa->Description ? ToLowerAscii(WideToUtf8(aa->Description)) : "";
        std::string friendly = aa->FriendlyName ? ToLowerAscii(WideToUtf8(aa->FriendlyName)) : "";
        bool isWintunOrTap =
            desc.find("wintun") != std::string::npos ||
            desc.find("tap-windows") != std::string::npos;
        bool isMetaName =
            friendly == "meta" ||
            friendly.rfind("meta-", 0) == 0 ||
            friendly.rfind("meta_", 0) == 0 ||
            friendly.rfind("meta ", 0) == 0;
        bool isUtunName =
            friendly == "utun" ||
            (friendly.size() > 4 && friendly.rfind("utun", 0) == 0 &&
             std::isdigit(static_cast<unsigned char>(friendly[4])) != 0);
        bool isGenericTunName =
            friendly == "tun" ||
            (friendly.size() > 3 && friendly.rfind("tun", 0) == 0 &&
             std::isdigit(static_cast<unsigned char>(friendly[3])) != 0);
        bool hasExplicitProxyName =
            friendly.find("mihomo") != std::string::npos ||
            friendly.find("clash") != std::string::npos ||
            friendly.find("sing-tun") != std::string::npos ||
            friendly.find("sing-box") != std::string::npos ||
            friendly.find("flclash") != std::string::npos ||
            friendly.find("nyanpasu") != std::string::npos ||
            desc.find("mihomo") != std::string::npos ||
            desc.find("clash") != std::string::npos ||
            desc.find("sing-tun") != std::string::npos ||
            desc.find("flclash") != std::string::npos ||
            isUtunName;
        bool hasProxyLikeTunName =
            isMetaName ||
            isGenericTunName ||
            friendly == "wintun" ||
            friendly.find("cfw") != std::string::npos ||
            friendly.find("verge") != std::string::npos ||
            friendly.find("hiddify") != std::string::npos ||
            friendly.find("nekobox") != std::string::npos ||
            friendly.find("nekoray") != std::string::npos ||
            friendly.find("v2ray") != std::string::npos ||
            friendly.find("proxy") != std::string::npos;
        bool looksTun = hasExplicitProxyName || (isWintunOrTap && hasProxyLikeTunName);
        if (!looksTun) continue;

        for (auto* ua = aa->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
            if (!ua->Address.lpSockaddr) continue;
            if (ua->Address.lpSockaddr->sa_family == AF_INET) {
                auto* sin = reinterpret_cast<const sockaddr_in*>(ua->Address.lpSockaddr);
                uint32_t ipHost = ntohl(sin->sin_addr.S_un.S_addr);
                uint8_t prefix = ua->OnLinkPrefixLength;
                if (prefix == 0 || prefix > 32) continue;
                uint32_t mask = (prefix == 32) ? 0xFFFFFFFFu : (~0u << (32 - prefix));
                detectedV4.push_back({ ipHost & mask, mask });
            } else if (ua->Address.lpSockaddr->sa_family == AF_INET6) {
                auto* sin6 = reinterpret_cast<const sockaddr_in6*>(ua->Address.lpSockaddr);
                uint8_t prefix = ua->OnLinkPrefixLength;
                if (prefix == 0 || prefix > 128) continue;
                TunSubnetV6 sub{};
                sub.prefixLen = prefix;
                std::memcpy(sub.network.data(), &sin6->sin6_addr, 16);
                uint8_t fullBytes = prefix / 8;
                uint8_t remBits = prefix % 8;
                if (fullBytes < 16) {
                    if (remBits > 0) {
                        uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - remBits));
                        sub.network[fullBytes] &= mask;
                        for (size_t k = fullBytes + 1; k < 16; ++k) sub.network[k] = 0;
                    } else {
                        for (size_t k = fullBytes; k < 16; ++k) sub.network[k] = 0;
                    }
                }
                detectedV6.push_back(sub);
            }
        }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    tunSubnetsV4_ = std::move(detectedV4);
    tunSubnetsV6_ = std::move(detectedV6);
}

bool DualDeduplicator::MatchesExcludedProcOrTun(
    const std::string& lowerNormalizedProcName,
    const std::array<uint8_t, 16>& destIpBytes,
    bool isIpv6) const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!lowerNormalizedProcName.empty() && excludedProcessNames_.count(lowerNormalizedProcName) > 0) {
        return true;
    }
    bool effectiveV6 = isIpv6;
    std::array<uint8_t, 16> effectiveIp = destIpBytes;
    if (isIpv6 && IsIpv4MappedV6(destIpBytes)) {
        effectiveV6 = false;
        effectiveIp[0] = destIpBytes[12];
        effectiveIp[1] = destIpBytes[13];
        effectiveIp[2] = destIpBytes[14];
        effectiveIp[3] = destIpBytes[15];
    }
    if (!effectiveV6 && !tunSubnetsV4_.empty()) {
        uint32_t ipHost = (static_cast<uint32_t>(effectiveIp[0]) << 24) |
                          (static_cast<uint32_t>(effectiveIp[1]) << 16) |
                          (static_cast<uint32_t>(effectiveIp[2]) << 8)  |
                          static_cast<uint32_t>(effectiveIp[3]);
        for (const auto& sub : tunSubnetsV4_) {
            if ((ipHost & sub.maskHostOrder) == sub.networkHostOrder) {
                return true;
            }
        }
    } else if (effectiveV6 && !tunSubnetsV6_.empty()) {
        for (const auto& sub : tunSubnetsV6_) {
            uint8_t fullBytes = sub.prefixLen / 8;
            uint8_t remBits = sub.prefixLen % 8;
            bool match = true;
            for (uint8_t i = 0; i < fullBytes; ++i) {
                if (effectiveIp[i] != sub.network[i]) {
                    match = false;
                    break;
                }
            }
            if (match && remBits > 0) {
                uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - remBits));
                if ((effectiveIp[fullBytes] & mask) != sub.network[fullBytes]) {
                    match = false;
                }
            }
            if (match) return true;
        }
    }
    return false;
}

bool DualDeduplicator::ShouldExcludeEtwFlowNormalized(
    uint32_t pid,
    const std::string& lowerNormalizedProcName,
    const std::array<uint8_t, 16>& destIpBytes,
    bool isIpv6,
    int /*destPort*/) const {
    if (ignoreLan_.load(std::memory_order_relaxed)) {
        if (IsPrivateOrMulticastIp(destIpBytes, isIpv6)) return true;
    }

    uint32_t selfRelay = selfRelayPid_.load(std::memory_order_relaxed);
    if (selfRelay > 4 && pid == selfRelay) {
        return true;
    }

    if (!dedupEnabled_.load(std::memory_order_relaxed) || !proxyConnected_.load(std::memory_order_relaxed)) {
        return false;
    }

    uint32_t proxyPid = activeProxyPid_.load(std::memory_order_relaxed);
    if (proxyPid > 4 && pid == proxyPid) {
        return true;
    }

    if (IsFakeIpRange(destIpBytes, isIpv6)) {
        return true;
    }

    return MatchesExcludedProcOrTun(lowerNormalizedProcName, destIpBytes, isIpv6);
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

    uint32_t selfRelay = selfRelayPid_.load(std::memory_order_relaxed);
    if (selfRelay > 4 && pid == selfRelay) {
        return true;
    }

    if (!dedupEnabled_.load(std::memory_order_relaxed) || !proxyConnected_.load(std::memory_order_relaxed)) {
        return false;
    }

    uint32_t proxyPid = activeProxyPid_.load(std::memory_order_relaxed);
    if (proxyPid > 4 && pid == proxyPid) {
        return true;
    }

    if (IsFakeIpRange(destIpBytes, isIpv6)) {
        return true;
    }

    std::string normProc = ProcessPathService::NormalizeProcessKey(processName);
    return MatchesExcludedProcOrTun(normProc, destIpBytes, isIpv6);
}

uint32_t DualDeduplicator::FindListeningTcpPid(uint16_t port) {
    if (port == 0) return 0;
    uint16_t netPort = htons(port);

    auto queryFamily = [netPort](ULONG family) -> uint32_t {
        DWORD size = 0;
        std::vector<uint8_t> buf;
        for (int attempt = 0; attempt < 3; ++attempt) {
            DWORD rc = GetExtendedTcpTable(
                buf.empty() ? nullptr : buf.data(),
                &size,
                FALSE,
                family,
                TCP_TABLE_OWNER_PID_LISTENER,
                0);
            if (rc == ERROR_INSUFFICIENT_BUFFER) {
                if (size == 0) return 0;
                buf.resize(static_cast<size_t>(size) + 4096);
                size = static_cast<DWORD>(buf.size());
                continue;
            }
            if (rc != NO_ERROR) return 0;
            if (family == AF_INET) {
                auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    if (static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu) == netPort) {
                        return tbl->table[i].dwOwningPid;
                    }
                }
            } else {
                auto* tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    if (static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu) == netPort) {
                        return tbl->table[i].dwOwningPid;
                    }
                }
            }
            return 0;
        }
        return 0;
    };

    uint32_t pid = queryFamily(AF_INET);
    if (pid != 0) return pid;
    return queryFamily(AF_INET6);
}

} // namespace tl
