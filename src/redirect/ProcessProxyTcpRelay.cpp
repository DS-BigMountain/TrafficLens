#include "ProcessProxyEngine.h"
#include "PacketUtils.h"
#include "Socks5Client.h"
#include <mstcpip.h>
#include <algorithm>
#include <cstring>

namespace tl {

namespace {

void ConfigureTcpKeepAlive(SOCKET s) {
    BOOL ka = TRUE;
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&ka), sizeof(ka));
    tcp_keepalive vals{};
    vals.onoff = 1;
    vals.keepalivetime = 60000;
    vals.keepaliveinterval = 10000;
    DWORD bytesRet = 0;
    WSAIoctl(s, SIO_KEEPALIVE_VALS, &vals, sizeof(vals), nullptr, 0, &bytesRet, nullptr, nullptr);
}

bool IsServerSpeaksFirstPort(uint16_t port) noexcept {
    switch (port) {
    case 21:
    case 22:
    case 25:
    case 110:
    case 143:
    case 3306:
    case 5432:
    case 6379:
        return true;
    default:
        return false;
    }
}

void CompactRelayBuffer(std::vector<uint8_t>& buf, size_t& off, size_t& len) noexcept {
    if (off == len) {
        off = 0;
        len = 0;
    } else if (off >= buf.size() / 2) {
        size_t rem = len - off;
        std::memmove(buf.data(), buf.data() + off, rem);
        off = 0;
        len = rem;
    }
}

} // namespace

ProcessProxyEngine::FrameAction ProcessProxyEngine::ProcessOutboundTcpFrame(
    ndisrd::IntermediateBuffer& ibuf,
    ndisrd::EthHdr* eth,
    bool isIpv6,
    ndisrd::Ipv4Hdr* ip4,
    ndisrd::Ipv6Hdr* ip6,
    ndisrd::TcpHdr* tcp,
    size_t l4Len) {
    uint16_t relayPort = isIpv6
        ? tcpRelayPortV6_.load(std::memory_order_acquire)
        : tcpRelayPortV4_.load(std::memory_order_acquire);
    uint16_t srcPort = ntohs(tcp->srcPort);
    uint16_t dstPort = ntohs(tcp->dstPort);

    std::array<uint8_t, 16> curSrcIp{}, curDstIp{};
    if (isIpv6) {
        std::memcpy(curSrcIp.data(), ip6->srcAddr, 16);
        std::memcpy(curDstIp.data(), ip6->dstAddr, 16);
    } else {
        pkt::CopyIp4ToArray(ip4->srcAddr, curSrcIp);
        pkt::CopyIp4ToArray(ip4->dstAddr, curDstIp);
    }

    if (relayPort > 0 && srcPort == relayPort) {
        LocalEndpointKey natKey{ isIpv6, curSrcIp, dstPort };
        std::array<uint8_t, 16> origSrcIp{};
        std::array<uint8_t, 16> origDstIp{};
        uint16_t origDstPort = 0;
        bool found = false;
        {
            std::shared_lock<std::shared_mutex> lock(tcpNatMutex_);
            auto it = tcpNatMap_.find(natKey);
            if (it != tcpNatMap_.end() && pkt::IsSameIp(it->second.origDstIp, curDstIp, isIpv6)) {
                origSrcIp = it->second.origSrcIp;
                origDstIp = it->second.origDstIp;
                origDstPort = it->second.origDstPort;
                found = true;
            }
        }
        if (!found) {
            return FrameAction::Consumed;
        }

        pkt::RewriteTcpFrameForReflection(
            ibuf, eth, isIpv6, ip4, ip6, tcp, l4Len,
            origDstIp, origSrcIp, true, origDstPort, true);
        return FrameAction::ToMstcp;
    }

    const uint8_t portBit = isIpv6 ? 2u : 1u;

    if (!tcp->syn || tcp->ack) {
        if ((redirectedTcpPorts_[srcPort].load(std::memory_order_relaxed) & portBit) == 0) {
            return FrameAction::ToAdapter;
        }
    }

    LocalEndpointKey natKey{ isIpv6, curSrcIp, srcPort };

    bool alreadyRedirected = false;
    bool hitClosingNat = false;
    if (!tcp->syn || tcp->ack) {
        std::shared_lock<std::shared_mutex> lock(tcpNatMutex_);
        auto it = tcpNatMap_.find(natKey);
        if (it != tcpNatMap_.end() &&
            it->second.origDstPort == dstPort &&
            pkt::IsSameIp(it->second.origDstIp, curDstIp, isIpv6)) {
            if (!it->second.closing) {
                alreadyRedirected = true;
            } else {
                hitClosingNat = true;
            }
        }
    }

    if (hitClosingNat) {
        return FrameAction::Consumed;
    }

    if (alreadyRedirected && relayPort > 0) {
        pkt::RewriteTcpFrameForReflection(
            ibuf, eth, isIpv6, ip4, ip6, tcp, l4Len,
            curDstIp, curSrcIp, false, relayPort, false);
        return FrameAction::ToMstcp;
    }

    if (tcp->syn && !tcp->ack && dstPort != relayPort && !pkt::IsLoopbackIpBytes(curDstIp, isIpv6)) {
        const ProcessProxyFailPolicy policy = failPolicy_.load(std::memory_order_acquire);
        uint32_t pid = LookupSocketPid(false, isIpv6, srcPort);
        if (pid == 0) {
            pid = LookupSocketPid(false, isIpv6, srcPort, nullptr, true);
            if (pid == 0) {
                if (policy == ProcessProxyFailPolicy::FailClosed &&
                    hasCompiledRules_.load(std::memory_order_acquire) &&
                    !failOpenActive_.load(std::memory_order_acquire)) {
                    return FrameAction::Consumed;
                }
                return FrameAction::ToAdapter;
            }
        }

        std::string procName, procPath;
        PidQuickResult dec = EvaluatePidQuick(pid, &procName, &procPath);
        if (dec.isProxyCore) {
            return FrameAction::ToAdapter;
        }
        bool allow = dec.matched && ((dstPort == 53) ? dec.proxyDns : dec.proxyTcp);
        if (!allow) {
            if ((redirectedTcpPorts_[srcPort].load(std::memory_order_relaxed) & portBit) != 0) {
                std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
                auto it = tcpNatMap_.find(natKey);
                if (it != tcpNatMap_.end() && it->second.closing) {
                    tcpNatMap_.erase(it);
                    DecPortRefLocked(false, isIpv6, srcPort);
                }
            }
            return FrameAction::ToAdapter;
        }

        if (relayPort == 0) {
            if (policy == ProcessProxyFailPolicy::FailClosed) {
                const std::string blockErr = "IPv6 local TCP relay unavailable (Fail-Closed blocked)";
                RecordRuleFail(dec.ruleId, dec.groupId, blockErr);
                std::string destIpTxt = pkt::FormatIpAddress(curDstIp, isIpv6);
                std::string dnsHost = LookupDnsDomain(pid, isIpv6, curDstIp);
                EmitRelayFailureEvent("TCP", procName, dnsHost, destIpTxt, static_cast<int>(dstPort), dec.targetSocksPort, blockErr);
                return FrameAction::Consumed;
            }
            return FrameAction::ToAdapter;
        }

        if (failOpenActive_.load(std::memory_order_acquire) ||
            (policy == ProcessProxyFailPolicy::FailOpen && dec.targetSocksPort > 0 && IsPortCircuitOpen(dec.targetSocksPort))) {
            return FrameAction::ToAdapter;
        }

        bool reuseExistingSyn = false;
        {
            std::shared_lock<std::shared_mutex> lock(tcpNatMutex_);
            auto it = tcpNatMap_.find(natKey);
            if (it != tcpNatMap_.end() && !it->second.closing &&
                it->second.origDstPort == dstPort &&
                pkt::IsSameIp(it->second.origDstIp, curDstIp, isIpv6)) {
                reuseExistingSyn = true;
            }
        }

        if (!reuseExistingSyn) {
            RecordRuleHit(dec.ruleId, dec.groupId, procName);

            TcpNatEntry entry;
            entry.flowId = nextTcpFlowId_.fetch_add(1, std::memory_order_relaxed);
            entry.isIpv6 = isIpv6;
            entry.origSrcIp = curSrcIp;
            entry.origDstIp = curDstIp;
            entry.clientPort = srcPort;
            entry.origDstPort = dstPort;
            entry.socksPortOverride = dec.targetSocksPort;
            entry.pid = pid;
            entry.ruleId = dec.ruleId;
            entry.groupId = dec.groupId;
            entry.processName = std::move(procName);
            entry.processPath = std::move(procPath);
            entry.startedEpochSec = CurrentUtcEpochSeconds();
            entry.lastActivity = std::chrono::steady_clock::now();
            {
                std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
                if (tcpNatMap_.size() >= kMaxTcpNatEntries && tcpNatMap_.find(natKey) == tcpNatMap_.end()) {
                    auto evictClosing = tcpNatMap_.end();
                    auto evictUnaccepted = tcpNatMap_.end();
                    auto evictOldest = tcpNatMap_.end();
                    for (auto it = tcpNatMap_.begin(); it != tcpNatMap_.end(); ++it) {
                        if (it->second.closing) {
                            if (evictClosing == tcpNatMap_.end() || it->second.lastActivity < evictClosing->second.lastActivity) {
                                evictClosing = it;
                            }
                        } else if (!it->second.accepted) {
                            if (evictUnaccepted == tcpNatMap_.end() || it->second.lastActivity < evictUnaccepted->second.lastActivity) {
                                evictUnaccepted = it;
                            }
                        }
                        if (evictOldest == tcpNatMap_.end() || it->second.lastActivity < evictOldest->second.lastActivity) {
                            evictOldest = it;
                        }
                    }
                    auto victim = (evictClosing != tcpNatMap_.end()) ? evictClosing
                                : (evictUnaccepted != tcpNatMap_.end()) ? evictUnaccepted
                                : evictOldest;
                    if (victim != tcpNatMap_.end()) {
                        bool evV6 = victim->first.isIpv6;
                        uint16_t evPort = victim->first.localPort;
                        tcpNatMap_.erase(victim);
                        DecPortRefLocked(false, evV6, evPort);
                    }
                }
                auto [it, inserted] = tcpNatMap_.emplace(natKey, std::move(entry));
                if (inserted) {
                    IncPortRefLocked(false, isIpv6, srcPort);
                } else {
                    it->second = std::move(entry);
                }
            }
        }

        pkt::RewriteTcpFrameForReflection(
            ibuf, eth, isIpv6, ip4, ip6, tcp, l4Len,
            curDstIp, curSrcIp, false, relayPort, true);
        return FrameAction::ToMstcp;
    }

    return FrameAction::ToAdapter;
}

void ProcessProxyEngine::AcceptLoop(bool isIpv6) {
    SOCKET listenSock = isIpv6 ? listenTcpV6_ : listenTcpV4_;
    if (listenSock == INVALID_SOCKET || !stopEvent_) return;

    WSAEVENT acceptEvt = WSACreateEvent();
    if (acceptEvt == WSA_INVALID_EVENT) return;
    if (WSAEventSelect(listenSock, acceptEvt, FD_ACCEPT) != 0) {
        WSACloseEvent(acceptEvt);
        return;
    }

    WSAEVENT waits[2] = { stopEvent_, acceptEvt };
    while (!stopRequested_.load(std::memory_order_relaxed)) {
        DWORD wr = WSAWaitForMultipleEvents(2, waits, FALSE, WSA_INFINITE, FALSE);
        if (wr == WSA_WAIT_EVENT_0 || stopRequested_.load(std::memory_order_relaxed)) break;
        if (wr != WSA_WAIT_EVENT_0 + 1) {
            Sleep(10);
            continue;
        }
        WSANETWORKEVENTS netEv{};
        WSAEnumNetworkEvents(listenSock, acceptEvt, &netEv);

        while (!stopRequested_.load(std::memory_order_relaxed)) {
            sockaddr_storage peer{};
            int peerLen = sizeof(peer);
            SOCKET clientSock = accept(listenSock, reinterpret_cast<sockaddr*>(&peer), &peerLen);
            if (clientSock == INVALID_SOCKET) {
                int werr = WSAGetLastError();
                if (werr == WSAEWOULDBLOCK) break;
                if (stopRequested_.load(std::memory_order_relaxed)) break;
                Sleep(10);
                break;
            }

            WSAEventSelect(clientSock, nullptr, 0);
            u_long blk = 0;
            ioctlsocket(clientSock, FIONBIO, &blk);

            uint16_t clientPort = 0;
            std::array<uint8_t, 16> peerIp{};
            if (peer.ss_family == AF_INET) {
                auto* sin = reinterpret_cast<const sockaddr_in*>(&peer);
                clientPort = ntohs(sin->sin_port);
                pkt::CopyIp4ToArray(sin->sin_addr.S_un.S_addr, peerIp);
            } else if (peer.ss_family == AF_INET6) {
                auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&peer);
                clientPort = ntohs(sin6->sin6_port);
                std::memcpy(peerIp.data(), &sin6->sin6_addr, 16);
            } else {
                closesocket(clientSock);
                continue;
            }

            sockaddr_storage localSa{};
            int localLen = sizeof(localSa);
            std::array<uint8_t, 16> localIp{};
            if (getsockname(clientSock, reinterpret_cast<sockaddr*>(&localSa), &localLen) != 0) {
                closesocket(clientSock);
                continue;
            }
            if (localSa.ss_family == AF_INET) {
                pkt::CopyIp4ToArray(reinterpret_cast<const sockaddr_in*>(&localSa)->sin_addr.S_un.S_addr, localIp);
            } else if (localSa.ss_family == AF_INET6) {
                std::memcpy(localIp.data(), &reinterpret_cast<const sockaddr_in6*>(&localSa)->sin6_addr, 16);
            } else {
                closesocket(clientSock);
                continue;
            }

            LocalEndpointKey natKey{ isIpv6, localIp, clientPort };
            bool valid = false;
            uint64_t claimedFlowId = 0;
            {
                std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
                auto it = tcpNatMap_.find(natKey);
                if (it != tcpNatMap_.end() &&
                    !it->second.accepted &&
                    !it->second.closing &&
                    pkt::IsSameIp(peerIp, it->second.origDstIp, isIpv6)) {
                    it->second.accepted = true;
                    it->second.lastActivity = std::chrono::steady_clock::now();
                    claimedFlowId = it->second.flowId;
                    valid = true;
                }
            }
            if (!valid) {
                closesocket(clientSock);
                continue;
            }

            bool queued = false;
            {
                std::lock_guard<std::mutex> lock(tcpHandshakeMutex_);
                if (tcpHandshakeQueue_.size() < kMaxPendingHandshakes) {
                    tcpHandshakeQueue_.push_back({ clientSock, claimedFlowId, isIpv6, localIp, peerIp, clientPort });
                    queued = true;
                }
            }
            if (!queued) {
                {
                    std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
                    auto it = tcpNatMap_.find(natKey);
                    if (it != tcpNatMap_.end() && it->second.flowId == claimedFlowId) {
                        it->second.closing = true;
                        it->second.lastActivity = std::chrono::steady_clock::now();
                    }
                }
                closesocket(clientSock);
                continue;
            }
            tcpHandshakeCv_.notify_one();
        }
    }

    WSAEventSelect(listenSock, nullptr, 0);
    WSACloseEvent(acceptEvt);
}

void ProcessProxyEngine::TcpHandshakeWorkerLoop() {
    while (!stopRequested_.load(std::memory_order_relaxed)) {
        TcpHandshakeTask task{};
        {
            std::unique_lock<std::mutex> lock(tcpHandshakeMutex_);
            tcpHandshakeCv_.wait(lock, [this]() {
                return stopRequested_.load(std::memory_order_relaxed) || !tcpHandshakeQueue_.empty();
            });
            if (stopRequested_.load(std::memory_order_relaxed)) break;
            task = tcpHandshakeQueue_.front();
            tcpHandshakeQueue_.pop_front();
        }
        if (task.clientSock == INVALID_SOCKET) continue;
        HandleTcpRelayHandshake(task);
    }
}

void ProcessProxyEngine::HandleTcpRelayHandshake(const TcpHandshakeTask& task) {
    SOCKET clientSock = task.clientSock;
    TrackRelaySocket(clientSock);

    LocalEndpointKey natKey{ task.isIpv6, task.localIp, task.clientPort };
    TcpNatEntry nat{};
    {
        std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
        auto it = tcpNatMap_.find(natKey);
        if (it == tcpNatMap_.end() ||
            it->second.flowId != task.flowId ||
            it->second.closing ||
            !pkt::IsSameIp(task.peerIp, it->second.origDstIp, task.isIpv6)) {
            UntrackRelaySocket(clientSock);
            closesocket(clientSock);
            return;
        }
        it->second.lastActivity = std::chrono::steady_clock::now();
        nat = it->second;
    }

    auto markNatClosing = [&]() {
        std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
        auto it = tcpNatMap_.find(natKey);
        if (it != tcpNatMap_.end() && it->second.flowId == task.flowId) {
            it->second.closing = true;
            it->second.lastActivity = std::chrono::steady_clock::now();
        }
    };

    if (activeTcpFlows_.load(std::memory_order_relaxed) >= kMaxActiveTcpFlows) {
        const std::string limErr = "Max concurrent TCP relay flows limit reached";
        RecordRuleFail(nat.ruleId, nat.groupId, limErr);
        std::string destIpTxt = pkt::FormatIpAddress(nat.origDstIp, nat.isIpv6);
        EmitRelayFailureEvent("TCP", nat.processName, LookupDnsDomain(nat.pid, nat.isIpv6, nat.origDstIp), destIpTxt, static_cast<int>(nat.origDstPort), nat.socksPortOverride, limErr);
        UntrackRelaySocket(clientSock);
        closesocket(clientSock);
        markNatClosing();
        return;
    }

    BOOL nodelay = TRUE;
    setsockopt(clientSock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

    std::string socksHost, socksUser, socksPass;
    int socksPort = 0;
    bool enableLocalSniff = true;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bool autoDet = false;
        auto gw = ResolveEffectiveGatewayLocked(autoDet);
        socksHost = gw.first;
        socksPort = (nat.socksPortOverride > 0) ? static_cast<int>(nat.socksPortOverride) : gw.second;
        socksUser = config_.socksUser;
        socksPass = config_.socksPass;
        enableLocalSniff = config_.enableLocalSniff;
    }

    std::vector<uint8_t> prefetched;
    std::string connectDomain;
    if (enableLocalSniff && nat.origDstPort != 53 && !IsServerSpeaksFirstPort(nat.origDstPort)) {
        WSAPOLLFD pfd{ clientSock, POLLRDNORM, 0 };
        int pr = WSAPoll(&pfd, 1, 150);
        if (pr > 0 && (pfd.revents & (POLLERR | POLLNVAL))) {
            UntrackRelaySocket(clientSock);
            closesocket(clientSock);
            markNatClosing();
            return;
        }
        if (pr > 0 && (pfd.revents & (POLLRDNORM | POLLHUP))) {
            uint8_t sniffBuf[4096];
            int r = recv(clientSock, reinterpret_cast<char*>(sniffBuf), sizeof(sniffBuf), 0);
            if (r <= 0) {
                UntrackRelaySocket(clientSock);
                closesocket(clientSock);
                markNatClosing();
                return;
            }
            prefetched.assign(sniffBuf, sniffBuf + r);
            connectDomain = pkt::ExtractTlsSni(prefetched.data(), prefetched.size());
            if (connectDomain.empty() && prefetched.size() >= 5 &&
                prefetched[0] == 0x16 && prefetched[1] == 0x03 && prefetched[2] <= 0x04) {
                size_t recLen = static_cast<size_t>((static_cast<uint16_t>(prefetched[3]) << 8) | prefetched[4]);
                size_t wantLen = std::min<size_t>(5 + recLen, 4096);
                auto sniffDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(60);
                while (connectDomain.empty() && prefetched.size() < wantLen && !stopRequested_.load(std::memory_order_relaxed)) {
                    auto nowT = std::chrono::steady_clock::now();
                    if (nowT >= sniffDeadline) break;
                    int remMs = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(sniffDeadline - nowT).count());
                    WSAPOLLFD pfd2{ clientSock, POLLRDNORM, 0 };
                    int pr2 = WSAPoll(&pfd2, 1, std::min(30, std::max(1, remMs)));
                    if (pr2 <= 0) break;
                    if (pfd2.revents & (POLLERR | POLLNVAL)) {
                        UntrackRelaySocket(clientSock);
                        closesocket(clientSock);
                        markNatClosing();
                        return;
                    }
                    if (!(pfd2.revents & (POLLRDNORM | POLLHUP))) break;
                    size_t room = wantLen - prefetched.size();
                    int r2 = recv(clientSock, reinterpret_cast<char*>(sniffBuf), static_cast<int>(std::min<size_t>(room, sizeof(sniffBuf))), 0);
                    if (r2 <= 0) {
                        UntrackRelaySocket(clientSock);
                        closesocket(clientSock);
                        markNatClosing();
                        return;
                    }
                    prefetched.insert(prefetched.end(), sniffBuf, sniffBuf + r2);
                    connectDomain = pkt::ExtractTlsSni(prefetched.data(), prefetched.size());
                }
            }
            if (connectDomain.empty()) {
                connectDomain = pkt::ExtractHttpHost(prefetched.data(), prefetched.size());
            }
        }
    }

    if (connectDomain.empty() && nat.origDstPort != 53) {
        connectDomain = LookupDnsDomain(nat.pid, nat.isIpv6, nat.origDstIp);
    }

    std::string connErr;
    SOCKET proxySock = (socksPort > 0)
        ? socks5::ConnectTcpWithTimeout(socksHost, socksPort, 4000, stopRequested_, &connErr)
        : INVALID_SOCKET;
    if (proxySock == INVALID_SOCKET) {
        if (!stopRequested_.load(std::memory_order_relaxed)) {
            if (connErr.empty()) connErr = "TCP connect failed (" + socksHost + ":" + std::to_string(socksPort) + ")";
            OnUpstreamFailure(static_cast<uint16_t>(std::clamp(socksPort, 0, 65535)), nat.ruleId, nat.groupId, connErr);
            std::string destIpTxt = pkt::FormatIpAddress(nat.origDstIp, nat.isIpv6);
            EmitRelayFailureEvent("TCP", nat.processName, connectDomain, destIpTxt, static_cast<int>(nat.origDstPort), socksPort, connErr);
        }
        UntrackRelaySocket(clientSock);
        closesocket(clientSock);
        markNatClosing();
        return;
    }
    TrackRelaySocket(proxySock);
    setsockopt(proxySock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

    uint16_t relayLocalPort = 0;
    {
        sockaddr_storage localSa{};
        int localLen = sizeof(localSa);
        if (getsockname(proxySock, reinterpret_cast<sockaddr*>(&localSa), &localLen) == 0) {
            if (localSa.ss_family == AF_INET) {
                relayLocalPort = ntohs(reinterpret_cast<const sockaddr_in*>(&localSa)->sin_port);
            } else if (localSa.ss_family == AF_INET6) {
                relayLocalPort = ntohs(reinterpret_cast<const sockaddr_in6*>(&localSa)->sin6_port);
            }
        }
    }
    RegisterAttribution(false, relayLocalPort, nat.processName, nat.processPath);

    std::string hsErr;
    bool isTargetRejected = false;
    bool ok = socks5::PerformHandshake(proxySock, socksUser, socksPass, stopRequested_, hsErr);
    if (ok) {
        socks5::ConnectTarget target{};
        if (!connectDomain.empty() && connectDomain.size() <= 255) {
            target.domain = connectDomain;
            target.port = nat.origDstPort;
        } else {
            target.isIpv6 = nat.isIpv6;
            target.ip = nat.origDstIp;
            target.port = nat.origDstPort;
            if (nat.origDstPort == 53 && pkt::IsPrivateOrLanIpBytes(nat.origDstIp, nat.isIpv6)) {
                ResolveDnsRewriteTarget(nat.isIpv6, target.isIpv6, target.ip, target.port);
            }
        }
        auto connRes = socks5::SendConnectAndReadReply(proxySock, target, stopRequested_);
        ok = connRes.ok;
        isTargetRejected = connRes.targetRejected;
        if (!ok) hsErr = connRes.error;
    }

    if (!ok) {
        if (!stopRequested_.load(std::memory_order_relaxed)) {
            const std::string failReason = hsErr.empty() ? "SOCKS5 CONNECT failed" : hsErr;
            if (isTargetRejected) {
                RecordRuleFail(nat.ruleId, nat.groupId, failReason);
            } else {
                OnUpstreamFailure(static_cast<uint16_t>(std::clamp(socksPort, 0, 65535)), nat.ruleId, nat.groupId, failReason);
            }
            std::string destIpTxt = pkt::FormatIpAddress(nat.origDstIp, nat.isIpv6);
            EmitRelayFailureEvent("TCP", nat.processName, connectDomain, destIpTxt, static_cast<int>(nat.origDstPort), socksPort, failReason);
        }
        UnregisterAttribution(false, relayLocalPort);
        UntrackRelaySocket(proxySock);
        UntrackRelaySocket(clientSock);
        closesocket(proxySock);
        closesocket(clientSock);
        markNatClosing();
        return;
    }

    OnUpstreamSuccess(static_cast<uint16_t>(std::clamp(socksPort, 0, 65535)));

    int sockBufSz = 262144;
    setsockopt(clientSock, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&sockBufSz), sizeof(sockBufSz));
    setsockopt(clientSock, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&sockBufSz), sizeof(sockBufSz));
    setsockopt(proxySock, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&sockBufSz), sizeof(sockBufSz));
    setsockopt(proxySock, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&sockBufSz), sizeof(sockBufSz));
    ConfigureTcpKeepAlive(clientSock);
    ConfigureTcpKeepAlive(proxySock);

    u_long nb = 1;
    ioctlsocket(clientSock, FIONBIO, &nb);
    ioctlsocket(proxySock, FIONBIO, &nb);

    static constexpr size_t kPumpBufSize = 65536;
    auto conn = std::make_unique<TcpPumpConn>();
    conn->clientSock = clientSock;
    conn->proxySock = proxySock;
    conn->natKey = natKey;
    conn->flowId = nat.flowId;
    conn->relayLocalPort = relayLocalPort;
    conn->ruleId = nat.ruleId;
    conn->groupId = nat.groupId;
    conn->c2pBuf.resize(std::max<size_t>(kPumpBufSize, prefetched.size()));
    conn->p2cBuf.resize(kPumpBufSize);
    if (!prefetched.empty()) {
        std::memcpy(conn->c2pBuf.data(), prefetched.data(), prefetched.size());
        conn->c2pLen = prefetched.size();
    }
    conn->lastActivity = std::chrono::steady_clock::now();

    activeTcpFlows_.fetch_add(1, std::memory_order_relaxed);
    totalRedirectedTcp_.fetch_add(1, std::memory_order_relaxed);
    RecordRuleActiveDelta(conn->ruleId, conn->groupId, +1);
    {
        std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
        auto it = tcpNatMap_.find(natKey);
        if (it != tcpNatMap_.end() && it->second.flowId == nat.flowId) {
            it->second.relayLocalPort = relayLocalPort;
            it->second.host = connectDomain;
        }
    }

    size_t shardIdx = nextPumpShard_.fetch_add(1, std::memory_order_relaxed) % kTcpPumpShardCount;
    {
        std::lock_guard<std::mutex> sl(tcpPumpShards_[shardIdx].mutex);
        tcpPumpShards_[shardIdx].incoming.push_back(std::move(conn));
    }
    tcpPumpShards_[shardIdx].cv.notify_one();
    tcpPumpShards_[shardIdx].wakeup.Signal();
}

void ProcessProxyEngine::FinalizeTcpPumpConn(TcpPumpConn& conn) {
    activeTcpFlows_.fetch_sub(1, std::memory_order_relaxed);
    RecordRuleActiveDelta(conn.ruleId, conn.groupId, -1);
    UnregisterAttribution(false, conn.relayLocalPort);
    if (conn.proxySock != INVALID_SOCKET) {
        UntrackRelaySocket(conn.proxySock);
        closesocket(conn.proxySock);
        conn.proxySock = INVALID_SOCKET;
    }
    if (conn.clientSock != INVALID_SOCKET) {
        UntrackRelaySocket(conn.clientSock);
        closesocket(conn.clientSock);
        conn.clientSock = INVALID_SOCKET;
    }
    std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
    auto it = tcpNatMap_.find(conn.natKey);
    if (it != tcpNatMap_.end() && it->second.flowId == conn.flowId) {
        it->second.closing = true;
        it->second.lastActivity = std::chrono::steady_clock::now();
    }
}

void ProcessProxyEngine::TcpPumpShardLoop(size_t shardIdx) {
    auto& shard = tcpPumpShards_[shardIdx];
    std::vector<std::unique_ptr<TcpPumpConn>> conns;
    std::vector<WSAPOLLFD> pollFds;
    std::vector<std::pair<size_t, bool>> pollOwner;
    std::vector<uint8_t> dead;
    constexpr auto kIdleTimeout = std::chrono::minutes(30);

    while (!stopRequested_.load(std::memory_order_acquire)) {
        {
            std::unique_lock<std::mutex> sl(shard.mutex);
            if (conns.empty()) {
                shard.cv.wait(sl, [&]() {
                    return stopRequested_.load(std::memory_order_acquire) || !shard.incoming.empty();
                });
                sl.unlock();
                shard.wakeup.Drain();
                sl.lock();
            }
            while (!shard.incoming.empty()) {
                conns.push_back(std::move(shard.incoming.front()));
                shard.incoming.pop_front();
            }
        }
        if (stopRequested_.load(std::memory_order_acquire)) break;
        if (conns.empty()) continue;

        auto now = std::chrono::steady_clock::now();
        pollFds.clear();
        pollOwner.clear();
        const bool hasWakeup = (shard.wakeup.recvSock != INVALID_SOCKET);
        pollFds.reserve(conns.size() * 2 + (hasWakeup ? 1 : 0));
        pollOwner.reserve(conns.size() * 2);

        if (hasWakeup) {
            pollFds.push_back({ shard.wakeup.recvSock, POLLRDNORM, 0 });
        }

        dead.assign(conns.size(), 0);
        for (size_t i = 0; i < conns.size(); ++i) {
            auto& c = *conns[i];
            if ((now - c.lastActivity) > kIdleTimeout) {
                dead[i] = 1;
                continue;
            }
            if (c.clientEof && c.c2pOff == c.c2pLen && !c.proxyShutSend) {
                shutdown(c.proxySock, SD_SEND);
                c.proxyShutSend = true;
            }
            if (c.proxyEof && c.p2cOff == c.p2cLen && !c.clientShutSend) {
                shutdown(c.clientSock, SD_SEND);
                c.clientShutSend = true;
            }
            if (c.proxyShutSend && c.clientShutSend) {
                dead[i] = 1;
                continue;
            }

            SHORT cEv = 0;
            if (!c.clientEof && c.c2pLen < c.c2pBuf.size()) cEv |= POLLRDNORM;
            if (c.p2cOff < c.p2cLen) cEv |= POLLWRNORM;
            if (cEv != 0) {
                pollFds.push_back({ c.clientSock, cEv, 0 });
                pollOwner.push_back({ i, false });
            }

            SHORT pEv = 0;
            if (!c.proxyEof && c.p2cLen < c.p2cBuf.size()) pEv |= POLLRDNORM;
            if (c.c2pOff < c.c2pLen) pEv |= POLLWRNORM;
            if (pEv != 0) {
                pollFds.push_back({ c.proxySock, pEv, 0 });
                pollOwner.push_back({ i, true });
            }

            if (cEv == 0 && pEv == 0) dead[i] = 1;
        }

        if (!pollFds.empty()) {
            const int pollTimeoutMs = hasWakeup ? 5000 : 25;
            int pr = WSAPoll(pollFds.data(), static_cast<ULONG>(pollFds.size()), pollTimeoutMs);
            if (pr > 0) {
                size_t startIdx = 0;
                if (hasWakeup) {
                    if (pollFds[0].revents & POLLRDNORM) {
                        shard.wakeup.Drain();
                    }
                    startIdx = 1;
                }

                auto actNow = std::chrono::steady_clock::now();
                for (size_t k = startIdx; k < pollFds.size(); ++k) {
                    SHORT rev = pollFds[k].revents;
                    if (rev == 0) continue;
                    size_t metaIdx = k - startIdx;
                    size_t idx = pollOwner[metaIdx].first;
                    bool isProxy = pollOwner[metaIdx].second;
                    if (dead[idx]) continue;
                    auto& c = *conns[idx];

                    if (rev & POLLNVAL) {
                        dead[idx] = 1;
                        continue;
                    }

                    bool sockHasErr = (rev & POLLERR) != 0;

                    if (!isProxy) {
                        if (!c.clientEof && c.c2pLen < c.c2pBuf.size() && (rev & (POLLRDNORM | POLLHUP | POLLERR))) {
                            int r = recv(c.clientSock, reinterpret_cast<char*>(c.c2pBuf.data() + c.c2pLen),
                                static_cast<int>(c.c2pBuf.size() - c.c2pLen), 0);
                            if (r > 0) {
                                c.c2pLen += static_cast<size_t>(r);
                                c.lastActivity = actNow;
                            } else if (r == 0) {
                                c.clientEof = true;
                                c.lastActivity = actNow;
                            } else if (WSAGetLastError() != WSAEWOULDBLOCK) {
                                c.clientEof = true;
                                sockHasErr = true;
                            }
                        }
                        if (c.p2cOff < c.p2cLen && (rev & (POLLWRNORM | POLLHUP | POLLERR))) {
                            int w = send(c.clientSock, reinterpret_cast<const char*>(c.p2cBuf.data() + c.p2cOff),
                                static_cast<int>(c.p2cLen - c.p2cOff), 0);
                            if (w > 0) {
                                c.p2cOff += static_cast<size_t>(w);
                                c.lastActivity = actNow;
                                redirectedDownBytes_.fetch_add(w, std::memory_order_relaxed);
                                CompactRelayBuffer(c.p2cBuf, c.p2cOff, c.p2cLen);
                            } else if (w < 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
                                dead[idx] = 1;
                                continue;
                            }
                        }
                    } else {
                        if (!c.proxyEof && c.p2cLen < c.p2cBuf.size() && (rev & (POLLRDNORM | POLLHUP | POLLERR))) {
                            int r = recv(c.proxySock, reinterpret_cast<char*>(c.p2cBuf.data() + c.p2cLen),
                                static_cast<int>(c.p2cBuf.size() - c.p2cLen), 0);
                            if (r > 0) {
                                c.p2cLen += static_cast<size_t>(r);
                                c.lastActivity = actNow;
                            } else if (r == 0) {
                                c.proxyEof = true;
                                c.lastActivity = actNow;
                            } else if (WSAGetLastError() != WSAEWOULDBLOCK) {
                                c.proxyEof = true;
                                sockHasErr = true;
                            }
                        }
                        if (c.c2pOff < c.c2pLen && (rev & (POLLWRNORM | POLLHUP | POLLERR))) {
                            int w = send(c.proxySock, reinterpret_cast<const char*>(c.c2pBuf.data() + c.c2pOff),
                                static_cast<int>(c.c2pLen - c.c2pOff), 0);
                            if (w > 0) {
                                c.c2pOff += static_cast<size_t>(w);
                                c.lastActivity = actNow;
                                redirectedUpBytes_.fetch_add(w, std::memory_order_relaxed);
                                CompactRelayBuffer(c.c2pBuf, c.c2pOff, c.c2pLen);
                            } else if (w < 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
                                dead[idx] = 1;
                                continue;
                            }
                        }
                    }

                    if (!dead[idx] && c.c2pOff < c.c2pLen) {
                        int w = send(c.proxySock, reinterpret_cast<const char*>(c.c2pBuf.data() + c.c2pOff),
                            static_cast<int>(c.c2pLen - c.c2pOff), 0);
                        if (w > 0) {
                            c.c2pOff += static_cast<size_t>(w);
                            c.lastActivity = actNow;
                            redirectedUpBytes_.fetch_add(w, std::memory_order_relaxed);
                            CompactRelayBuffer(c.c2pBuf, c.c2pOff, c.c2pLen);
                        } else if (w < 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
                            dead[idx] = 1;
                        }
                    }
                    if (!dead[idx] && c.p2cOff < c.p2cLen) {
                        int w = send(c.clientSock, reinterpret_cast<const char*>(c.p2cBuf.data() + c.p2cOff),
                            static_cast<int>(c.p2cLen - c.p2cOff), 0);
                        if (w > 0) {
                            c.p2cOff += static_cast<size_t>(w);
                            c.lastActivity = actNow;
                            redirectedDownBytes_.fetch_add(w, std::memory_order_relaxed);
                            CompactRelayBuffer(c.p2cBuf, c.p2cOff, c.p2cLen);
                        } else if (w < 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
                            dead[idx] = 1;
                        }
                    }

                    if (sockHasErr && !dead[idx]) {
                        if ((!isProxy && c.c2pOff == c.c2pLen) || (isProxy && c.p2cOff == c.p2cLen)) {
                            dead[idx] = 1;
                        }
                    }
                }
            } else if (pr < 0 && !stopRequested_.load(std::memory_order_relaxed)) {
                for (size_t i = 0; i < conns.size(); ++i) {
                    int soErr = 0;
                    int optLen = sizeof(soErr);
                    if (getsockopt(conns[i]->clientSock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &optLen) != 0 ||
                        getsockopt(conns[i]->proxySock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &optLen) != 0) {
                        dead[i] = 1;
                    }
                }
                Sleep(10);
            }
        }

        for (size_t i = conns.size(); i > 0; --i) {
            size_t idx = i - 1;
            if (dead[idx]) {
                FinalizeTcpPumpConn(*conns[idx]);
                conns[idx] = std::move(conns.back());
                conns.pop_back();
            }
        }
    }

    for (auto& c : conns) {
        if (c) FinalizeTcpPumpConn(*c);
    }
    conns.clear();
}

} // namespace tl
