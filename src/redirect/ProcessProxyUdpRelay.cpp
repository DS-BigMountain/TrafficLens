#include "ProcessProxyEngine.h"
#include "PacketUtils.h"
#include "Socks5Client.h"
#include <mswsock.h>
#include <algorithm>
#include <cstring>

namespace tl {

struct ProcessProxyEngine::UdpReplyBatch {
    static constexpr size_t kCap = 64;
    std::vector<ndisrd::IntermediateBuffer> pool;
    std::vector<uint8_t> udpScratch;
    HANDLE currentAdapter = nullptr;
    ndisrd::EthMultiRequest<kCap> req{};
    int64_t pendingDownBytes = 0;

    UdpReplyBatch() : pool(kCap) {
        udpScratch.reserve(2048);
    }
};

void ProcessProxyEngine::RecordDnsResolution(uint32_t pid, const std::string& domain, const std::array<uint8_t, 16>& ipBytes, bool isIpv6) {
    std::string normDom = pkt::NormalizeDomainName(domain);
    if (normDom.empty() || pkt::IsZeroIp(ipBytes.data(), isIpv6)) return;

    auto expire = std::chrono::steady_clock::now() + std::chrono::minutes(10);
    std::unique_lock<std::shared_mutex> lock(dnsCacheMutex_);
    if (dnsCache_.size() > 8192) {
        auto now = std::chrono::steady_clock::now();
        for (auto it = dnsCache_.begin(); it != dnsCache_.end();) {
            if (it->second.expireAt <= now) it = dnsCache_.erase(it);
            else ++it;
        }
        if (dnsCache_.size() > 8192) dnsCache_.clear();
    }

    IpCacheKey globalKey{ 0, isIpv6, ipBytes };
    if (!isIpv6) std::memset(globalKey.ip.data() + 4, 0, 12);
    dnsCache_[globalKey] = { normDom, expire };

    if (pid > 4) {
        IpCacheKey pidKey = globalKey;
        pidKey.pid = pid;
        dnsCache_[pidKey] = { std::move(normDom), expire };
    }
}

std::string ProcessProxyEngine::LookupDnsDomain(uint32_t pid, bool isIpv6, const std::array<uint8_t, 16>& ipBytes) const {
    auto now = std::chrono::steady_clock::now();
    IpCacheKey key{ pid, isIpv6, ipBytes };
    if (!isIpv6) std::memset(key.ip.data() + 4, 0, 12);

    std::shared_lock<std::shared_mutex> lock(dnsCacheMutex_);
    if (pid > 4) {
        auto it = dnsCache_.find(key);
        if (it != dnsCache_.end() && it->second.expireAt > now) {
            return it->second.domain;
        }
    }
    key.pid = 0;
    auto it2 = dnsCache_.find(key);
    if (it2 != dnsCache_.end() && it2->second.expireAt > now) {
        return it2->second.domain;
    }
    return {};
}

void ProcessProxyEngine::ParseAndCacheDnsResponse(uint32_t pid, const uint8_t* payload, size_t len) {
    auto records = pkt::ParseDnsResponseRecords(payload, len);
    for (const auto& rec : records) {
        RecordDnsResolution(pid, rec.domain, rec.ip, rec.isIpv6);
    }
}

bool ProcessProxyEngine::ResolveDnsRewriteTarget(bool origIsIpv6, bool& outTargetIsIpv6, std::array<uint8_t, 16>& outIp, uint16_t& outPort) const {
    std::string cfgDns;
    std::string clashDns;
    bool clashConnected = false;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        cfgDns = TrimAscii(config_.dnsUpstream);
        clashConnected = clashCoreInfo_.apiConnected;
        clashDns = TrimAscii(clashCoreInfo_.dnsListen);
    }

    auto tryClash = [&]() -> bool {
        if (!clashConnected || clashDns.empty()) return false;
        return pkt::ParseHostPortEndpoint(clashDns, outTargetIsIpv6, outIp, outPort, 53);
    };

    if (EqualsIgnoreCase(cfgDns, "clash") || EqualsIgnoreCase(cfgDns, "auto")) {
        if (tryClash()) return true;
    } else if (!cfgDns.empty()) {
        if (pkt::ParseHostPortEndpoint(cfgDns, outTargetIsIpv6, outIp, outPort, 53)) {
            return true;
        }
        if (tryClash()) return true;
    } else if (tryClash()) {
        return true;
    }

    if (origIsIpv6) {
        if (pkt::ParseHostPortEndpoint("2606:4700:4700::1111", outTargetIsIpv6, outIp, outPort, 53)) return true;
    }
    return pkt::ParseHostPortEndpoint("1.1.1.1", outTargetIsIpv6, outIp, outPort, 53);
}

void ProcessProxyEngine::RecordDnsRewriteLocked(
    UdpSession& sess,
    bool rewrittenIpv6,
    const std::array<uint8_t, 16>& rewrittenIp,
    uint16_t rewrittenPort,
    const std::array<uint8_t, 16>& origIp,
    bool hasTxId,
    uint16_t txId) {
    for (auto& rec : sess.dnsRewrites) {
        if (rec.rewrittenIpv6 == rewrittenIpv6 &&
            rec.rewrittenPort == rewrittenPort &&
            rec.hasTxId == hasTxId &&
            (!hasTxId || rec.txId == txId) &&
            pkt::IsSameIp(rec.rewrittenIp, rewrittenIp, rewrittenIpv6)) {
            rec.origIp = origIp;
            return;
        }
    }
    if (sess.dnsRewrites.size() >= 64) {
        sess.dnsRewrites.erase(sess.dnsRewrites.begin());
    }
    sess.dnsRewrites.push_back({ rewrittenIpv6, rewrittenIp, rewrittenPort, origIp, hasTxId, txId });
}

ProcessProxyEngine::FrameAction ProcessProxyEngine::ProcessOutboundUdpFrame(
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
    size_t payloadLen) {
    uint16_t srcPort = ntohs(udp->srcPort);
    uint16_t dstPort = ntohs(udp->dstPort);
    const uint8_t portBit = isIpv6 ? 2u : 1u;

    std::array<uint8_t, 16> curSrcIp{}, curDstIp{};
    if (isIpv6) {
        std::memcpy(curSrcIp.data(), ip6->srcAddr, 16);
        std::memcpy(curDstIp.data(), ip6->dstAddr, 16);
    } else {
        pkt::CopyIp4ToArray(ip4->srcAddr, curSrcIp);
        pkt::CopyIp4ToArray(ip4->dstAddr, curDstIp);
    }

    if (pkt::IsLoopbackIpBytes(curDstIp, isIpv6)) {
        return FrameAction::ToAdapter;
    }

    const LocalEndpointKey sessKey{ isIpv6, curSrcIp, srcPort };
    const uint32_t curPortEpoch = udpPortEpoch_[srcPort].load(std::memory_order_acquire);
    auto now = std::chrono::steady_clock::now();
    uint64_t curGenNow = ruleGeneration_.load(std::memory_order_acquire);

    bool hasActiveSession = (redirectedUdpPorts_[srcPort].load(std::memory_order_relaxed) & portBit) != 0;
    if (!hasActiveSession) {
        auto bitIt = adapter->udpBypassCache.find(sessKey);
        if (bitIt != adapter->udpBypassCache.end() &&
            bitIt->second.ruleGen == curGenNow &&
            bitIt->second.portEpoch == curPortEpoch &&
            bitIt->second.expireAt > now) {
            return FrameAction::ToAdapter;
        }
    }

    std::shared_ptr<UdpSession> sess;
    if (hasActiveSession) {
        std::lock_guard<std::mutex> lock(udpMutex_);
        auto it = udpSessions_.find(sessKey);
        if (it != udpSessions_.end()) {
            sess = it->second;
        }
    }

    if (sess) {
        bool needVerifyPid = false;
        {
            std::lock_guard<std::mutex> ioLock(sess->ioMutex);
            needVerifyPid = (now - sess->lastPidVerify) >= std::chrono::milliseconds(500);
            if (needVerifyPid) sess->lastPidVerify = now;
        }
        bool invalidateSess = false;
        if (needVerifyPid) {
            uint32_t livePid = LookupSocketPid(true, isIpv6, srcPort, &curSrcIp);
            if (livePid > 4 && livePid != sess->pid) {
                invalidateSess = true;
            }
        }
        if (!invalidateSess && sess->ruleGen != curGenNow) {
            PidQuickResult reDec = EvaluatePidQuick(sess->pid);
            bool stillAllow = reDec.matched && (reDec.proxyUdp || reDec.proxyDns);
            if (!stillAllow || reDec.targetSocksPort != sess->socksPortOverride) {
                invalidateSess = true;
            } else {
                sess->ruleGen = curGenNow;
                sess->proxyUdp = reDec.proxyUdp;
                sess->proxyDns = reDec.proxyDns;
            }
        }
        if (invalidateSess) {
            {
                std::lock_guard<std::mutex> lock(udpMutex_);
                auto it = udpSessions_.find(sessKey);
                if (it != udpSessions_.end() && it->second == sess) {
                    udpSessions_.erase(it);
                    DecPortRefLocked(true, isIpv6, srcPort);
                    activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
                }
            }
            RequestCloseUdpSession(sess);
            sess.reset();
        } else if (!((dstPort == 53) ? sess->proxyDns : sess->proxyUdp)) {
            return FrameAction::ToAdapter;
        }
    }

    const ProcessProxyFailPolicy policy = failPolicy_.load(std::memory_order_acquire);

    if (!sess) {
        uint32_t pid = LookupSocketPid(true, isIpv6, srcPort, &curSrcIp);
        std::string procName, procPath;
        PidQuickResult dec = EvaluatePidQuick(pid, &procName, &procPath);
        bool allow = !dec.isProxyCore && dec.matched && ((dstPort == 53) ? dec.proxyDns : dec.proxyUdp);
        if (!allow) {
            if (adapter->udpBypassCache.size() > 2048) adapter->udpBypassCache.clear();
            adapter->udpBypassCache[sessKey] = {
                curGenNow,
                curPortEpoch,
                now + std::chrono::seconds(2)
            };
            return FrameAction::ToAdapter;
        }

        if (failOpenActive_.load(std::memory_order_acquire) ||
            (policy == ProcessProxyFailPolicy::FailOpen && dec.targetSocksPort > 0 && IsPortCircuitOpen(dec.targetSocksPort))) {
            return FrameAction::ToAdapter;
        }

        RecordRuleHit(dec.ruleId, dec.groupId, procName);

        sess = std::make_shared<UdpSession>();
        sess->key = sessKey;
        sess->isIpv6 = isIpv6;
        sess->adapterHandle = adapter->handle;
        sess->adapterMtu = adapter->mtu;
        sess->oobTag8021q = ibuf.tag8021q;
        sess->hasInlineVlan = hasInlineVlan;
        sess->inlineVlanTci = inlineVlanTci;
        std::memcpy(sess->localMac.data(), eth->srcMac, 6);
        std::memcpy(sess->gatewayMac.data(), eth->dstMac, 6);
        sess->origSrcIp = curSrcIp;
        sess->clientPort = srcPort;
        sess->socksPortOverride = dec.targetSocksPort;
        sess->ruleGen = curGenNow;
        sess->proxyUdp = dec.proxyUdp;
        sess->proxyDns = dec.proxyDns;
        sess->pid = pid;
        sess->createTime = dec.createTime;
        sess->ruleId = dec.ruleId;
        sess->groupId = dec.groupId;
        sess->processName = std::move(procName);
        sess->processPath = std::move(procPath);
        sess->startedEpochSec = CurrentUtcEpochSeconds();
        sess->lastActivity = now;
        sess->lastPidVerify = now;

        bool insertedNew = false;
        std::shared_ptr<UdpSession> evictedSess;
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            if (udpSessions_.size() >= kMaxActiveUdpSessions && udpSessions_.find(sessKey) == udpSessions_.end()) {
                auto oldestIt = udpSessions_.end();
                std::chrono::steady_clock::time_point oldestTime = std::chrono::steady_clock::time_point::max();
                for (auto it = udpSessions_.begin(); it != udpSessions_.end(); ++it) {
                    std::lock_guard<std::mutex> ioLock(it->second->ioMutex);
                    if (it->second->lastActivity < oldestTime) {
                        oldestTime = it->second->lastActivity;
                        oldestIt = it;
                    }
                }
                if (oldestIt != udpSessions_.end()) {
                    uint16_t evPort = oldestIt->second->clientPort;
                    bool evV6 = oldestIt->second->isIpv6;
                    evictedSess = oldestIt->second;
                    udpSessions_.erase(oldestIt);
                    DecPortRefLocked(true, evV6, evPort);
                }
            }
            auto [it, inserted] = udpSessions_.emplace(sessKey, sess);
            if (!inserted) {
                sess = it->second;
            } else {
                insertedNew = true;
                IncPortRefLocked(true, isIpv6, srcPort);
                if (udpSetupQueue_.size() < kMaxPendingUdpSetups) {
                    udpSetupQueue_.push_back(sess);
                } else {
                    sess->failed = true;
                }
                activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
                totalRedirectedUdp_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        if (evictedSess) {
            RequestCloseUdpSession(evictedSess);
        }
        if (insertedNew) {
            udpSetupCv_.notify_one();
        }
    }

    bool sendTargetIpv6 = isIpv6;
    std::array<uint8_t, 16> sendDstIp = curDstIp;
    uint16_t sendDstPort = dstPort;
    bool didDnsRewrite = false;
    if (dstPort == 53 && pkt::IsPrivateOrLanIpBytes(curDstIp, isIpv6)) {
        if (ResolveDnsRewriteTarget(isIpv6, sendTargetIpv6, sendDstIp, sendDstPort)) {
            didDnsRewrite = true;
        }
    }

    std::string knownDom;
    if (!didDnsRewrite) {
        knownDom = LookupDnsDomain(sess->pid, isIpv6, curDstIp);
    }

    bool hasTxId = (didDnsRewrite && payload && payloadLen >= 2);
    uint16_t txId = hasTxId ? static_cast<uint16_t>((static_cast<uint16_t>(payload[0]) << 8) | payload[1]) : 0;

    bool sessFailed = false;
    {
        std::lock_guard<std::mutex> ioLock(sess->ioMutex);
        sess->lastActivity = now;
        sess->lastDstIp = curDstIp;
        sess->lastDstPort = dstPort;
        sess->adapterHandle = adapter->handle;
        sess->adapterMtu = adapter->mtu;
        sess->oobTag8021q = ibuf.tag8021q;
        sess->hasInlineVlan = hasInlineVlan;
        sess->inlineVlanTci = inlineVlanTci;
        std::memcpy(sess->localMac.data(), eth->srcMac, 6);
        std::memcpy(sess->gatewayMac.data(), eth->dstMac, 6);

        if (didDnsRewrite) {
            RecordDnsRewriteLocked(*sess, sendTargetIpv6, sendDstIp, sendDstPort, curDstIp, hasTxId, txId);
        }
        if (!knownDom.empty()) {
            auto dit = sess->domainToOrigIp.find(knownDom);
            if (dit != sess->domainToOrigIp.end()) {
                dit->second = curDstIp;
            } else {
                while (sess->domainToOrigIp.size() >= 64 && !sess->domainToOrigIpOrder.empty()) {
                    sess->domainToOrigIp.erase(sess->domainToOrigIpOrder.front());
                    sess->domainToOrigIpOrder.pop_front();
                }
                sess->domainToOrigIp.emplace(knownDom, curDstIp);
                sess->domainToOrigIpOrder.push_back(std::move(knownDom));
            }
        }

        if (sess->failed) {
            sessFailed = true;
        } else {
            if (sess->ready) {
                SendUdpViaSocks5(sess, sendTargetIpv6, sendDstIp, sendDstPort, payload, payloadLen);
            } else if (sess->pendingQueue.size() < 64 && payload && payloadLen > 0) {
                PendingUdpPacket p;
                p.origDstIp = curDstIp;
                p.origDstPort = dstPort;
                p.payload.assign(payload, payload + payloadLen);
                sess->pendingQueue.push_back(std::move(p));
            }
        }
    }

    if (sessFailed) {
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            auto it = udpSessions_.find(sessKey);
            if (it != udpSessions_.end() && it->second == sess) {
                udpSessions_.erase(it);
                DecPortRefLocked(true, isIpv6, srcPort);
                activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
            }
        }
        RequestCloseUdpSession(sess);
        if (policy == ProcessProxyFailPolicy::FailOpen || failOpenActive_.load(std::memory_order_acquire)) {
            return FrameAction::ToAdapter;
        }
        return FrameAction::Consumed;
    }

    return FrameAction::Consumed;
}

bool ProcessProxyEngine::SendUdpViaSocks5(
    const std::shared_ptr<UdpSession>& sess,
    bool targetIsIpv6,
    const std::array<uint8_t, 16>& dstIp,
    uint16_t dstPort,
    const uint8_t* payload,
    size_t payloadLen) {
    if (sess->udpSock == INVALID_SOCKET || !payload || payloadLen == 0) return false;

    uint8_t hdr[22]{};
    ULONG hdrLen = 0;
    if (targetIsIpv6) {
        hdr[3] = 0x04;
        std::memcpy(hdr + 4, dstIp.data(), 16);
        hdr[20] = static_cast<uint8_t>((dstPort >> 8) & 0xFF);
        hdr[21] = static_cast<uint8_t>(dstPort & 0xFF);
        hdrLen = 22;
    } else {
        hdr[3] = 0x01;
        std::memcpy(hdr + 4, dstIp.data(), 4);
        hdr[8] = static_cast<uint8_t>((dstPort >> 8) & 0xFF);
        hdr[9] = static_cast<uint8_t>(dstPort & 0xFF);
        hdrLen = 10;
    }

    WSABUF bufs[2];
    bufs[0].buf = reinterpret_cast<CHAR*>(hdr);
    bufs[0].len = hdrLen;
    bufs[1].buf = reinterpret_cast<CHAR*>(const_cast<uint8_t*>(payload));
    bufs[1].len = static_cast<ULONG>(payloadLen);

    DWORD sentBytes = 0;
    int rc = WSASendTo(
        sess->udpSock,
        bufs,
        2,
        &sentBytes,
        0,
        reinterpret_cast<const sockaddr*>(&sess->clashRelayAddr),
        sess->clashRelayAddrLen,
        nullptr,
        nullptr);
    if (rc == 0 && sentBytes > hdrLen) {
        redirectedUpBytes_.fetch_add(static_cast<int64_t>(payloadLen), std::memory_order_relaxed);
        return true;
    }
    return false;
}

void ProcessProxyEngine::UdpSetupWorkerLoop() {
    while (!stopRequested_.load(std::memory_order_relaxed)) {
        std::shared_ptr<UdpSession> sess;
        {
            std::unique_lock<std::mutex> lock(udpMutex_);
            udpSetupCv_.wait(lock, [this]() {
                return stopRequested_.load(std::memory_order_relaxed) || !udpSetupQueue_.empty();
            });
            if (stopRequested_.load(std::memory_order_relaxed)) break;
            sess = std::move(udpSetupQueue_.front());
            udpSetupQueue_.pop_front();
        }
        if (!sess) continue;

        {
            std::lock_guard<std::mutex> ioLock(sess->ioMutex);
            if (sess->closed || sess->failed) continue;
        }

        std::string socksHost, socksUser, socksPass;
        int socksPort = 0;
        {
            std::lock_guard<std::mutex> lock(configMutex_);
            bool autoDet = false;
            auto gw = ResolveEffectiveGatewayLocked(autoDet);
            socksHost = gw.first;
            socksPort = (sess->socksPortOverride > 0) ? static_cast<int>(sess->socksPortOverride) : gw.second;
            socksUser = config_.socksUser;
            socksPass = config_.socksPass;
        }

        std::string err;
        bool isTargetRejected = false;
        SOCKET ctrlSock = (socksPort > 0)
            ? socks5::ConnectTcpWithTimeout(socksHost, socksPort, 4000, stopRequested_, &err)
            : INVALID_SOCKET;
        bool ok = (ctrlSock != INVALID_SOCKET);
        sockaddr_storage ctrlPeer{};
        int ctrlPeerLen = sizeof(ctrlPeer);
        uint16_t localCtrlPort = 0;
        if (ok) {
            TrackRelaySocket(ctrlSock);
            getpeername(ctrlSock, reinterpret_cast<sockaddr*>(&ctrlPeer), &ctrlPeerLen);
            sockaddr_storage ctrlLocal{};
            int ctrlLocalLen = sizeof(ctrlLocal);
            if (getsockname(ctrlSock, reinterpret_cast<sockaddr*>(&ctrlLocal), &ctrlLocalLen) == 0) {
                if (ctrlLocal.ss_family == AF_INET) {
                    localCtrlPort = ntohs(reinterpret_cast<const sockaddr_in*>(&ctrlLocal)->sin_port);
                } else if (ctrlLocal.ss_family == AF_INET6) {
                    localCtrlPort = ntohs(reinterpret_cast<const sockaddr_in6*>(&ctrlLocal)->sin6_port);
                }
            }
            ok = socks5::PerformHandshake(ctrlSock, socksUser, socksPass, stopRequested_, err);
        }

        sockaddr_storage relayAddr{};
        int relayAddrLen = 0;
        if (ok) {
            auto assoc = socks5::PerformUdpAssociate(ctrlSock, ctrlPeer, socksHost, 4000, stopRequested_);
            ok = assoc.ok;
            isTargetRejected = assoc.targetRejected;
            if (ok) {
                relayAddr = assoc.relayAddr;
                relayAddrLen = assoc.relayAddrLen;
            } else {
                err = assoc.error;
            }
        }

        SOCKET udpSock = INVALID_SOCKET;
        uint16_t localUdpPort = 0;
        if (ok) {
            udpSock = socket(relayAddr.ss_family, SOCK_DGRAM, IPPROTO_UDP);
            if (udpSock != INVALID_SOCKET) {
                DWORD bytesRet = 0;
                BOOL newBehavior = FALSE;
                WSAIoctl(udpSock, SIO_UDP_CONNRESET, &newBehavior, sizeof(newBehavior), nullptr, 0, &bytesRet, nullptr, nullptr);

                if (relayAddr.ss_family == AF_INET) {
                    sockaddr_in local{};
                    local.sin_family = AF_INET;
                    local.sin_addr.s_addr = INADDR_ANY;
                    local.sin_port = 0;
                    if (bind(udpSock, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0) {
                        int slen = sizeof(local);
                        if (getsockname(udpSock, reinterpret_cast<sockaddr*>(&local), &slen) == 0) {
                            localUdpPort = ntohs(local.sin_port);
                        }
                    } else {
                        closesocket(udpSock);
                        udpSock = INVALID_SOCKET;
                    }
                } else {
                    sockaddr_in6 local6{};
                    local6.sin6_family = AF_INET6;
                    local6.sin6_addr = in6addr_any;
                    local6.sin6_port = 0;
                    if (bind(udpSock, reinterpret_cast<sockaddr*>(&local6), sizeof(local6)) == 0) {
                        int slen = sizeof(local6);
                        if (getsockname(udpSock, reinterpret_cast<sockaddr*>(&local6), &slen) == 0) {
                            localUdpPort = ntohs(local6.sin6_port);
                        }
                    } else {
                        closesocket(udpSock);
                        udpSock = INVALID_SOCKET;
                    }
                }
            }
            if (udpSock == INVALID_SOCKET) {
                ok = false;
                if (err.empty()) err = "Failed to bind local SOCKS5 UDP relay socket";
            }
        }

        if (!ok) {
            if (ctrlSock != INVALID_SOCKET) {
                UntrackRelaySocket(ctrlSock);
                closesocket(ctrlSock);
            }
            if (udpSock != INVALID_SOCKET) closesocket(udpSock);
            const std::string udpErr = err.empty() ? "SOCKS5 UDP ASSOCIATE failed" : err;
            std::string udpDestIp, udpHost;
            int udpDestPort = 0;
            {
                std::lock_guard<std::mutex> ioLock(sess->ioMutex);
                if (!sess->pendingQueue.empty()) {
                    const auto& firstPkt = sess->pendingQueue.front();
                    udpDestIp = pkt::FormatIpAddress(firstPkt.origDstIp, sess->isIpv6);
                    udpDestPort = static_cast<int>(firstPkt.origDstPort);
                    udpHost = LookupDnsDomain(sess->pid, sess->isIpv6, firstPkt.origDstIp);
                }
                sess->failed = true;
                sess->pendingQueue.clear();
            }
            if (!stopRequested_.load(std::memory_order_relaxed)) {
                if (isTargetRejected) {
                    RecordRuleFail(sess->ruleId, sess->groupId, udpErr);
                } else {
                    OnUpstreamFailure(static_cast<uint16_t>(std::clamp(socksPort, 0, 65535)), sess->ruleId, sess->groupId, udpErr);
                }
                EmitRelayFailureEvent("UDP", sess->processName, udpHost, udpDestIp, udpDestPort, socksPort, udpErr);
            }
            continue;
        }

        u_long nbUdp = 1;
        ioctlsocket(udpSock, FIONBIO, &nbUdp);
        ioctlsocket(ctrlSock, FIONBIO, &nbUdp);

        OnUpstreamSuccess(static_cast<uint16_t>(std::clamp(socksPort, 0, 65535)));

        bool abortedClosed = false;
        std::deque<PendingUdpPacket> pendingToSend;
        {
            std::lock_guard<std::mutex> ioLock(sess->ioMutex);
            if (sess->closed || stopRequested_.load(std::memory_order_relaxed)) {
                abortedClosed = true;
            } else {
                sess->ctrlSock = ctrlSock;
                sess->udpSock = udpSock;
                sess->relayLocalUdpPort = localUdpPort;
                sess->relayLocalCtrlPort = localCtrlPort;
                sess->clashRelayAddr = relayAddr;
                sess->clashRelayAddrLen = relayAddrLen;
                sess->ready = true;
                sess->activeCounted = true;
                pendingToSend.swap(sess->pendingQueue);
                RegisterAttribution(true, localUdpPort, sess->processName, sess->processPath);
                RegisterAttribution(false, localCtrlPort, sess->processName, sess->processPath);
                RecordRuleActiveDelta(sess->ruleId, sess->groupId, +1);
            }
        }
        if (abortedClosed) {
            UntrackRelaySocket(ctrlSock);
            shutdown(ctrlSock, SD_BOTH);
            closesocket(ctrlSock);
            closesocket(udpSock);
            continue;
        }

        udpPollTableDirty_.store(true, std::memory_order_seq_cst);
        udpWakeup_.Signal();

        for (const auto& p : pendingToSend) {
            bool tV6 = sess->isIpv6;
            std::array<uint8_t, 16> tIp = p.origDstIp;
            uint16_t tPort = p.origDstPort;
            bool didRewrite = false;
            if (p.origDstPort == 53 && pkt::IsPrivateOrLanIpBytes(p.origDstIp, sess->isIpv6)) {
                if (ResolveDnsRewriteTarget(sess->isIpv6, tV6, tIp, tPort)) {
                    didRewrite = true;
                }
            }
            bool hasTxId = (didRewrite && p.payload.size() >= 2);
            uint16_t txId = hasTxId
                ? static_cast<uint16_t>((static_cast<uint16_t>(p.payload[0]) << 8) | p.payload[1])
                : 0;

            std::lock_guard<std::mutex> ioLock(sess->ioMutex);
            if (sess->closed || !sess->ready) break;
            if (didRewrite) {
                RecordDnsRewriteLocked(*sess, tV6, tIp, tPort, p.origDstIp, hasTxId, txId);
            }
            SendUdpViaSocks5(sess, tV6, tIp, tPort, p.payload.data(), p.payload.size());
        }
    }
}

void ProcessProxyEngine::FlushUdpReplyBatch(UdpReplyBatch& batch) {
    if (batch.req.packetsNumber == 0 || !batch.currentAdapter) return;
    batch.req.hAdapterHandle = batch.currentAdapter;
    if (ndis_.SendPacketsToMstcp(batch.req) && batch.pendingDownBytes > 0) {
        redirectedDownBytes_.fetch_add(batch.pendingDownBytes, std::memory_order_relaxed);
    }
    batch.req.packetsNumber = 0;
    batch.pendingDownBytes = 0;
    batch.currentAdapter = nullptr;
}

void ProcessProxyEngine::UdpIoLoop() {
    std::vector<uint8_t> recvBuf(65536);
    UdpReplyBatch batch;

    std::vector<std::shared_ptr<UdpSession>> retired;
    std::vector<std::shared_ptr<UdpSession>> snapshot;
    std::vector<WSAPOLLFD> pollFds;
    std::vector<std::pair<std::shared_ptr<UdpSession>, bool>> pollMeta;
    std::vector<std::pair<LocalEndpointKey, std::shared_ptr<UdpSession>>> brokenSessions;
    bool needRebuild = true;

    while (!stopRequested_.load(std::memory_order_acquire)) {
        if (udpPollTableDirty_.exchange(false, std::memory_order_seq_cst)) {
            needRebuild = true;
        }

        if (needRebuild) {
            retired.clear();
            snapshot.clear();
            {
                std::lock_guard<std::mutex> lock(udpMutex_);
                if (!udpRetiredSessions_.empty()) {
                    retired.swap(udpRetiredSessions_);
                }
                snapshot.reserve(udpSessions_.size());
                for (const auto& [_, sp] : udpSessions_) snapshot.push_back(sp);
            }
            for (auto& sp : retired) {
                CloseUdpSessionSockets(sp);
            }
            retired.clear();

            pollFds.clear();
            pollMeta.clear();
            const bool hasWakeup = (udpWakeup_.recvSock != INVALID_SOCKET);
            pollFds.reserve(snapshot.size() * 2 + (hasWakeup ? 1 : 0));
            pollMeta.reserve(snapshot.size() * 2);

            if (hasWakeup) {
                pollFds.push_back({ udpWakeup_.recvSock, POLLRDNORM, 0 });
            }

            for (const auto& sp : snapshot) {
                std::lock_guard<std::mutex> ioLock(sp->ioMutex);
                if (sp->closed || !sp->ready || sp->failed || sp->udpSock == INVALID_SOCKET) continue;
                pollFds.push_back({ sp->udpSock, POLLRDNORM, 0 });
                pollMeta.push_back({ sp, false });

                if (sp->ctrlSock != INVALID_SOCKET) {
                    pollFds.push_back({ sp->ctrlSock, POLLRDNORM, 0 });
                    pollMeta.push_back({ sp, true });
                }
            }
            needRebuild = false;
        }

        if (pollFds.empty()) {
            Sleep(25);
            needRebuild = true;
            continue;
        }

        for (auto& pfd : pollFds) pfd.revents = 0;

        const bool hasWakeup = (udpWakeup_.recvSock != INVALID_SOCKET && pollFds[0].fd == udpWakeup_.recvSock);
        int pr = WSAPoll(pollFds.data(), static_cast<ULONG>(pollFds.size()), hasWakeup ? 5000 : 80);
        if (stopRequested_.load(std::memory_order_acquire)) break;
        if (pr < 0) {
            Sleep(10);
            needRebuild = true;
            continue;
        }
        if (pr == 0) continue;

        size_t startIdx = 0;
        if (hasWakeup) {
            if (pollFds[0].revents & POLLRDNORM) {
                udpWakeup_.Drain();
                needRebuild = true;
            }
            startIdx = 1;
        }

        brokenSessions.clear();
        for (size_t i = startIdx; i < pollFds.size(); ++i) {
            SHORT rev = pollFds[i].revents;
            if (rev == 0) continue;
            size_t metaIdx = i - startIdx;
            auto& sp = pollMeta[metaIdx].first;
            bool isCtrl = pollMeta[metaIdx].second;

            if (isCtrl) {
                if (rev & (POLLHUP | POLLERR | POLLNVAL)) {
                    brokenSessions.emplace_back(sp->key, sp);
                    continue;
                }
                char tmp[16];
                int r = recv(pollFds[i].fd, tmp, sizeof(tmp), 0);
                if (r == 0 || (r < 0 && WSAGetLastError() != WSAEWOULDBLOCK)) {
                    brokenSessions.emplace_back(sp->key, sp);
                }
            } else {
                if ((rev & (POLLERR | POLLNVAL | POLLHUP)) && !(rev & POLLRDNORM)) {
                    brokenSessions.emplace_back(sp->key, sp);
                    continue;
                }
                if (rev & POLLRDNORM) {
                    sockaddr_storage expectedRelay{};
                    bool sessionAlive = false;
                    {
                        std::lock_guard<std::mutex> ioLock(sp->ioMutex);
                        sessionAlive = (!sp->closed && sp->ready && sp->udpSock == pollFds[i].fd);
                        expectedRelay = sp->clashRelayAddr;
                    }
                    if (!sessionAlive) {
                        needRebuild = true;
                        continue;
                    }

                    for (int burst = 0; burst < 16; ++burst) {
                        sockaddr_storage from{};
                        int fromLen = sizeof(from);
                        int r = recvfrom(pollFds[i].fd, reinterpret_cast<char*>(recvBuf.data()), static_cast<int>(recvBuf.size()), 0,
                            reinterpret_cast<sockaddr*>(&from), &fromLen);
                        if (r > 4) {
                            if (pkt::IsSameSockaddrEndpoint(from, expectedRelay)) {
                                InjectInboundUdpReply(sp, recvBuf.data(), static_cast<size_t>(r), batch);
                            }
                            continue;
                        }
                        if (r < 0) {
                            int werr = WSAGetLastError();
                            if (werr == WSAEWOULDBLOCK || werr == WSAEMSGSIZE || werr == WSAECONNRESET) break;
                            brokenSessions.emplace_back(sp->key, sp);
                        }
                        break;
                    }
                }
            }
        }

        FlushUdpReplyBatch(batch);

        if (!brokenSessions.empty()) {
            std::vector<std::shared_ptr<UdpSession>> toClose;
            {
                std::lock_guard<std::mutex> lock(udpMutex_);
                for (const auto& [k, sp] : brokenSessions) {
                    auto it = udpSessions_.find(k);
                    if (it != udpSessions_.end() && it->second == sp) {
                        uint16_t cp = sp->clientPort;
                        bool v6 = sp->isIpv6;
                        toClose.push_back(sp);
                        udpSessions_.erase(it);
                        DecPortRefLocked(true, v6, cp);
                    }
                }
                activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
            }
            for (auto& sp : toClose) CloseUdpSessionSockets(sp);
            needRebuild = true;
        }
    }
}

void ProcessProxyEngine::InjectInboundUdpReply(
    const std::shared_ptr<UdpSession>& sess,
    const uint8_t* socksPacket,
    size_t len,
    UdpReplyBatch& batch) {
    if (len < 7 || socksPacket[0] != 0 || socksPacket[1] != 0 || socksPacket[2] != 0) return;

    uint8_t atyp = socksPacket[3];
    std::array<uint8_t, 16> remoteSrcIp{};
    uint16_t remoteSrcPort = 0;
    size_t hdrLen = 0;
    bool replyIsIpv6 = sess->isIpv6;
    bool atypWasIpLiteral = false;
    std::string atypDomain;

    if (atyp == 0x01) {
        if (len < 10) return;
        replyIsIpv6 = false;
        std::memcpy(remoteSrcIp.data(), socksPacket + 4, 4);
        remoteSrcPort = static_cast<uint16_t>((static_cast<uint16_t>(socksPacket[8]) << 8) | socksPacket[9]);
        hdrLen = 10;
    } else if (atyp == 0x04) {
        if (len < 22) return;
        replyIsIpv6 = true;
        std::memcpy(remoteSrcIp.data(), socksPacket + 4, 16);
        remoteSrcPort = static_cast<uint16_t>((static_cast<uint16_t>(socksPacket[20]) << 8) | socksPacket[21]);
        hdrLen = 22;
        if (!sess->isIpv6 && pkt::IsIpv4MappedV6Bytes(remoteSrcIp)) {
            replyIsIpv6 = false;
            std::array<uint8_t, 16> v4{};
            std::memcpy(v4.data(), remoteSrcIp.data() + 12, 4);
            remoteSrcIp = v4;
        }
    } else if (atyp == 0x03) {
        if (len < 7) return;
        size_t dlen = socksPacket[4];
        hdrLen = 5 + dlen + 2;
        if (len < hdrLen) return;
        std::string_view rawHost(reinterpret_cast<const char*>(socksPacket + 5), dlen);
        std::string trimmedHost = pkt::StripIpv6Brackets(rawHost);
        in_addr v4{};
        in6_addr v6{};
        if (inet_pton(AF_INET, trimmedHost.c_str(), &v4) == 1) {
            replyIsIpv6 = false;
            remoteSrcIp.fill(0);
            std::memcpy(remoteSrcIp.data(), &v4, 4);
            atypWasIpLiteral = true;
        } else if (inet_pton(AF_INET6, trimmedHost.c_str(), &v6) == 1) {
            replyIsIpv6 = true;
            std::memcpy(remoteSrcIp.data(), &v6, 16);
            if (!sess->isIpv6 && pkt::IsIpv4MappedV6Bytes(remoteSrcIp)) {
                replyIsIpv6 = false;
                std::array<uint8_t, 16> v4m{};
                std::memcpy(v4m.data(), remoteSrcIp.data() + 12, 4);
                remoteSrcIp = v4m;
            }
            atypWasIpLiteral = true;
        } else {
            atypDomain = pkt::NormalizeDomainName(rawHost);
            replyIsIpv6 = sess->isIpv6;
        }
        remoteSrcPort = static_cast<uint16_t>((static_cast<uint16_t>(socksPacket[5 + dlen]) << 8) | socksPacket[6 + dlen]);
    } else {
        return;
    }

    size_t payloadLen = len - hdrLen;
    if (payloadLen == 0 || payloadLen > 65499) return;
    const uint8_t* payload = socksPacket + hdrLen;
    const bool replyHasTxId = (payloadLen >= 2);
    const uint16_t replyTxId = replyHasTxId
        ? static_cast<uint16_t>((static_cast<uint16_t>(payload[0]) << 8) | payload[1])
        : 0;

    HANDLE adpHandle = nullptr;
    uint16_t adpMtu = 1500;
    uint32_t oobVlan = 0;
    bool hasInlineVlan = false;
    uint16_t inlineVlanTci = 0;
    std::array<uint8_t, 6> localMac{};
    std::array<uint8_t, 6> gwMac{};
    {
        std::lock_guard<std::mutex> ioLock(sess->ioMutex);
        sess->lastActivity = std::chrono::steady_clock::now();
        adpHandle = sess->adapterHandle;
        adpMtu = sess->adapterMtu;
        oobVlan = sess->oobTag8021q;
        hasInlineVlan = sess->hasInlineVlan;
        inlineVlanTci = sess->inlineVlanTci;
        localMac = sess->localMac;
        gwMac = sess->gatewayMac;

        if (atyp == 0x03 && !atypWasIpLiteral) {
            auto dit = atypDomain.empty() ? sess->domainToOrigIp.end() : sess->domainToOrigIp.find(atypDomain);
            remoteSrcIp = (dit != sess->domainToOrigIp.end()) ? dit->second : sess->lastDstIp;
        }

        const UdpSession::DnsRewriteRecord* matchedRewrite = nullptr;
        for (size_t idx = sess->dnsRewrites.size(); idx > 0; --idx) {
            const auto& rec = sess->dnsRewrites[idx - 1];
            if (replyIsIpv6 == rec.rewrittenIpv6 &&
                remoteSrcPort == rec.rewrittenPort &&
                pkt::IsSameIp(remoteSrcIp, rec.rewrittenIp, replyIsIpv6)) {
                if (replyHasTxId && rec.hasTxId && rec.txId == replyTxId) {
                    matchedRewrite = &rec;
                    break;
                }
                if (!matchedRewrite) {
                    matchedRewrite = &rec;
                }
            }
        }
        if (matchedRewrite) {
            remoteSrcIp = matchedRewrite->origIp;
            remoteSrcPort = 53;
            replyIsIpv6 = sess->isIpv6;
        }
    }

    if (replyIsIpv6 != sess->isIpv6 || !adpHandle || !ndis_.IsOpen()) return;

    if (remoteSrcPort == 53) {
        ParseAndCacheDnsResponse(sess->pid, payload, payloadLen);
    }

    const size_t l2Len = sizeof(ndisrd::EthHdr) + (hasInlineVlan ? 4 : 0);
    const size_t maxFrameL3 = (ndisrd::kMaxEtherFrame > l2Len) ? (ndisrd::kMaxEtherFrame - l2Len) : 0;
    const size_t maxL3 = std::min<size_t>(std::max<uint16_t>(adpMtu, 576), maxFrameL3);
    if (maxL3 < 64) return;

    auto acquireSlot = [&]() -> ndisrd::IntermediateBuffer& {
        if (batch.req.packetsNumber > 0 &&
            (batch.currentAdapter != adpHandle || batch.req.packetsNumber >= UdpReplyBatch::kCap)) {
            FlushUdpReplyBatch(batch);
        }
        batch.currentAdapter = adpHandle;
        unsigned idx = batch.req.packetsNumber++;
        ndisrd::IntermediateBuffer& ibuf = batch.pool[idx];
        ibuf.hAdapter = nullptr;
        ibuf.filterId = 0;
        std::memset(ibuf.reserved, 0, sizeof(ibuf.reserved));
        batch.req.ethPacket[idx].buffer = &ibuf;
        return ibuf;
    };

    auto initEthHdr = [&](ndisrd::IntermediateBuffer& ibuf, uint16_t innerEthTypeHost) {
        pkt::InitEthernetHeader(ibuf, localMac, gwMac, innerEthTypeHost, oobVlan, hasInlineVlan, inlineVlanTci);
    };

    const size_t udpTotalLen = sizeof(ndisrd::UdpHdr) + payloadLen;
    batch.udpScratch.resize(udpTotalLen);
    auto* udp = reinterpret_cast<ndisrd::UdpHdr*>(batch.udpScratch.data());
    udp->srcPort = htons(remoteSrcPort);
    udp->dstPort = htons(sess->clientPort);
    udp->length = htons(static_cast<uint16_t>(udpTotalLen));
    udp->checksum = 0;
    std::memcpy(batch.udpScratch.data() + sizeof(ndisrd::UdpHdr), payload, payloadLen);

    if (!sess->isIpv6) {
        ndisrd::Ipv4Hdr pseudoIp4{};
        pseudoIp4.version = 4;
        pseudoIp4.ihl = 5;
        pseudoIp4.protocol = IPPROTO_UDP;
        pseudoIp4.srcAddr = pkt::ArrayToIp4(remoteSrcIp);
        pseudoIp4.dstAddr = pkt::ArrayToIp4(sess->origSrcIp);
        ndisrd::RecalcTcpUdpChecksumV4(&pseudoIp4, batch.udpScratch.data(), udpTotalLen, true);

        const uint16_t ipId = ipv4IdSeq_.fetch_add(1, std::memory_order_relaxed);
        if (sizeof(ndisrd::Ipv4Hdr) + udpTotalLen <= maxL3) {
            auto& ibuf = acquireSlot();
            initEthHdr(ibuf, 0x0800);
            auto* ip4 = reinterpret_cast<ndisrd::Ipv4Hdr*>(ibuf.buffer + l2Len);
            ip4->version = 4;
            ip4->ihl = 5;
            ip4->tos = 0;
            ip4->totalLength = htons(static_cast<uint16_t>(sizeof(ndisrd::Ipv4Hdr) + udpTotalLen));
            ip4->id = htons(ipId);
            ip4->fragOff = 0;
            ip4->ttl = 64;
            ip4->protocol = IPPROTO_UDP;
            ip4->srcAddr = pseudoIp4.srcAddr;
            ip4->dstAddr = pseudoIp4.dstAddr;
            ndisrd::RecalcIpv4Checksum(ip4);
            std::memcpy(ibuf.buffer + l2Len + sizeof(ndisrd::Ipv4Hdr), batch.udpScratch.data(), udpTotalLen);
            ibuf.length = static_cast<DWORD>(l2Len + sizeof(ndisrd::Ipv4Hdr) + udpTotalLen);
            batch.pendingDownBytes += static_cast<int64_t>(payloadLen);
            return;
        }

        size_t maxFragData = (maxL3 - sizeof(ndisrd::Ipv4Hdr)) & ~static_cast<size_t>(7);
        if (maxFragData < 8) return;
        size_t offset = 0;
        int fragCount = 0;
        while (offset < udpTotalLen && fragCount < 128) {
            size_t chunk = std::min(maxFragData, udpTotalLen - offset);
            bool more = (offset + chunk) < udpTotalLen;
            auto& ibuf = acquireSlot();
            initEthHdr(ibuf, 0x0800);
            auto* ip4 = reinterpret_cast<ndisrd::Ipv4Hdr*>(ibuf.buffer + l2Len);
            ip4->version = 4;
            ip4->ihl = 5;
            ip4->tos = 0;
            ip4->totalLength = htons(static_cast<uint16_t>(sizeof(ndisrd::Ipv4Hdr) + chunk));
            ip4->id = htons(ipId);
            uint16_t fragWord = static_cast<uint16_t>((offset / 8) | (more ? 0x2000u : 0u));
            ip4->fragOff = htons(fragWord);
            ip4->ttl = 64;
            ip4->protocol = IPPROTO_UDP;
            ip4->srcAddr = pseudoIp4.srcAddr;
            ip4->dstAddr = pseudoIp4.dstAddr;
            ndisrd::RecalcIpv4Checksum(ip4);
            std::memcpy(ibuf.buffer + l2Len + sizeof(ndisrd::Ipv4Hdr), batch.udpScratch.data() + offset, chunk);
            ibuf.length = static_cast<DWORD>(l2Len + sizeof(ndisrd::Ipv4Hdr) + chunk);
            offset += chunk;
            ++fragCount;
        }
        if (offset >= udpTotalLen) {
            batch.pendingDownBytes += static_cast<int64_t>(payloadLen);
        }
    } else {
        ndisrd::Ipv6Hdr pseudoIp6{};
        pseudoIp6.version = 6;
        pseudoIp6.nextHdr = IPPROTO_UDP;
        pseudoIp6.hopLimit = 64;
        std::memcpy(pseudoIp6.srcAddr, remoteSrcIp.data(), 16);
        std::memcpy(pseudoIp6.dstAddr, sess->origSrcIp.data(), 16);
        ndisrd::RecalcTcpUdpChecksumV6(&pseudoIp6, batch.udpScratch.data(), udpTotalLen, IPPROTO_UDP, true);

        if (sizeof(ndisrd::Ipv6Hdr) + udpTotalLen <= maxL3) {
            auto& ibuf = acquireSlot();
            initEthHdr(ibuf, 0x86DD);
            auto* ip6 = reinterpret_cast<ndisrd::Ipv6Hdr*>(ibuf.buffer + l2Len);
            *ip6 = pseudoIp6;
            ip6->payloadLength = htons(static_cast<uint16_t>(udpTotalLen));
            std::memcpy(ibuf.buffer + l2Len + sizeof(ndisrd::Ipv6Hdr), batch.udpScratch.data(), udpTotalLen);
            ibuf.length = static_cast<DWORD>(l2Len + sizeof(ndisrd::Ipv6Hdr) + udpTotalLen);
            batch.pendingDownBytes += static_cast<int64_t>(payloadLen);
            return;
        }

        size_t maxFragData = (maxL3 > sizeof(ndisrd::Ipv6Hdr) + sizeof(ndisrd::Ipv6FragHdr))
            ? ((maxL3 - sizeof(ndisrd::Ipv6Hdr) - sizeof(ndisrd::Ipv6FragHdr)) & ~static_cast<size_t>(7))
            : 0;
        if (maxFragData >= 8) {
            uint32_t fragId = htonl(ipv6FragIdSeq_.fetch_add(1, std::memory_order_relaxed));
            size_t offset = 0;
            int fragCount = 0;
            while (offset < udpTotalLen && fragCount < 128) {
                size_t chunk = std::min(maxFragData, udpTotalLen - offset);
                bool more = (offset + chunk) < udpTotalLen;
                auto& ibuf = acquireSlot();
                initEthHdr(ibuf, 0x86DD);
                auto* ip6 = reinterpret_cast<ndisrd::Ipv6Hdr*>(ibuf.buffer + l2Len);
                *ip6 = pseudoIp6;
                ip6->nextHdr = 44;
                ip6->payloadLength = htons(static_cast<uint16_t>(sizeof(ndisrd::Ipv6FragHdr) + chunk));
                auto* fhdr = reinterpret_cast<ndisrd::Ipv6FragHdr*>(ibuf.buffer + l2Len + sizeof(ndisrd::Ipv6Hdr));
                fhdr->nextHdr = IPPROTO_UDP;
                fhdr->reserved = 0;
                uint16_t offFlags = static_cast<uint16_t>(((offset / 8) << 3) | (more ? 1u : 0u));
                fhdr->fragOffFlags = htons(offFlags);
                fhdr->identification = fragId;
                std::memcpy(ibuf.buffer + l2Len + sizeof(ndisrd::Ipv6Hdr) + sizeof(ndisrd::Ipv6FragHdr), batch.udpScratch.data() + offset, chunk);
                ibuf.length = static_cast<DWORD>(l2Len + sizeof(ndisrd::Ipv6Hdr) + sizeof(ndisrd::Ipv6FragHdr) + chunk);
                offset += chunk;
                ++fragCount;
            }
            if (offset >= udpTotalLen) {
                batch.pendingDownBytes += static_cast<int64_t>(payloadLen);
            }
        }
    }
}

void ProcessProxyEngine::RequestCloseUdpSession(const std::shared_ptr<UdpSession>& sess) {
    if (!sess) return;
    uint16_t attrPort = 0;
    uint16_t attrCtrlPort = 0;
    bool wasCounted = false;
    bool hasSockets = false;
    {
        std::lock_guard<std::mutex> ioLock(sess->ioMutex);
        sess->closed = true;
        sess->ready = false;
        sess->pendingQueue.clear();
        attrPort = sess->relayLocalUdpPort;
        sess->relayLocalUdpPort = 0;
        attrCtrlPort = sess->relayLocalCtrlPort;
        sess->relayLocalCtrlPort = 0;
        wasCounted = sess->activeCounted;
        sess->activeCounted = false;
        if (sess->ctrlSock != INVALID_SOCKET) {
            shutdown(sess->ctrlSock, SD_BOTH);
            hasSockets = true;
        }
        if (sess->udpSock != INVALID_SOCKET) {
            hasSockets = true;
        }
    }
    if (wasCounted) RecordRuleActiveDelta(sess->ruleId, sess->groupId, -1);
    if (attrPort > 0) UnregisterAttribution(true, attrPort);
    if (attrCtrlPort > 0) UnregisterAttribution(false, attrCtrlPort);
    if (hasSockets) {
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            udpRetiredSessions_.push_back(sess);
        }
        udpPollTableDirty_.store(true, std::memory_order_seq_cst);
        udpWakeup_.Signal();
    }
}

void ProcessProxyEngine::CloseUdpSessionSockets(const std::shared_ptr<UdpSession>& sess) {
    if (!sess) return;
    uint16_t attrPort = 0;
    uint16_t attrCtrlPort = 0;
    bool wasCounted = false;
    {
        std::lock_guard<std::mutex> ioLock(sess->ioMutex);
        sess->closed = true;
        attrPort = sess->relayLocalUdpPort;
        sess->relayLocalUdpPort = 0;
        attrCtrlPort = sess->relayLocalCtrlPort;
        sess->relayLocalCtrlPort = 0;
        wasCounted = sess->activeCounted;
        sess->activeCounted = false;
        if (sess->udpSock != INVALID_SOCKET) {
            closesocket(sess->udpSock);
            sess->udpSock = INVALID_SOCKET;
        }
        if (sess->ctrlSock != INVALID_SOCKET) {
            UntrackRelaySocket(sess->ctrlSock);
            shutdown(sess->ctrlSock, SD_BOTH);
            closesocket(sess->ctrlSock);
            sess->ctrlSock = INVALID_SOCKET;
        }
        sess->ready = false;
        sess->pendingQueue.clear();
    }
    if (wasCounted) RecordRuleActiveDelta(sess->ruleId, sess->groupId, -1);
    if (attrPort > 0) UnregisterAttribution(true, attrPort);
    if (attrCtrlPort > 0) UnregisterAttribution(false, attrCtrlPort);
}

} // namespace tl
