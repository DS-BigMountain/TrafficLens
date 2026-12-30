#include "Socks5Client.h"
#include "PacketUtils.h"
#include <algorithm>
#include <chrono>
#include <cstring>

namespace tl::socks5 {

namespace {

int RemainingMs(std::chrono::steady_clock::time_point deadline) noexcept {
    auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return 0;
    return static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
}

bool ResolveUdpBindAddress(
    bool isIpv6,
    const uint8_t* addrBytes,
    const sockaddr_storage& ctrlPeer,
    const std::string& socksHost,
    uint16_t bndPort,
    sockaddr_storage& outRelayAddr,
    int& outRelayAddrLen,
    std::string& outErr) {
    const int af = isIpv6 ? AF_INET6 : AF_INET;
    const size_t addrLen = isIpv6 ? 16 : 4;
    void* dstAddr = nullptr;

    std::memset(&outRelayAddr, 0, sizeof(outRelayAddr));
    if (isIpv6) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&outRelayAddr);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(bndPort);
        dstAddr = &sin6->sin6_addr;
        outRelayAddrLen = sizeof(sockaddr_in6);
    } else {
        auto* sin = reinterpret_cast<sockaddr_in*>(&outRelayAddr);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(bndPort);
        dstAddr = &sin->sin_addr;
        outRelayAddrLen = sizeof(sockaddr_in);
    }

    if (!pkt::IsZeroIp(addrBytes, isIpv6)) {
        std::memcpy(dstAddr, addrBytes, addrLen);
        return true;
    }

    if (ctrlPeer.ss_family == af) {
        const void* peerAddr = isIpv6
            ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(&ctrlPeer)->sin6_addr)
            : static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(&ctrlPeer)->sin_addr);
        std::memcpy(dstAddr, peerAddr, addrLen);
        return true;
    }

    if (inet_pton(af, socksHost.c_str(), dstAddr) == 1) {
        return true;
    }

    if (pkt::IsLoopbackHostString(socksHost)) {
        if (isIpv6) {
            *reinterpret_cast<in6_addr*>(dstAddr) = in6addr_loopback;
        } else {
            inet_pton(AF_INET, "127.0.0.1", dstAddr);
        }
        return true;
    }

    addrinfo hints{};
    hints.ai_family = af;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(socksHost.c_str(), nullptr, &hints, &res) == 0 && res) {
        const void* resolvedAddr = isIpv6
            ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(res->ai_addr)->sin6_addr)
            : static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(res->ai_addr)->sin_addr);
        std::memcpy(dstAddr, resolvedAddr, addrLen);
        freeaddrinfo(res);
        return true;
    }

    outErr = isIpv6
        ? "Cannot resolve IPv6 relay address for zero BND.ADDR"
        : "Cannot resolve IPv4 relay address for zero BND.ADDR";
    return false;
}

} // namespace

SOCKET ConnectTcpWithTimeout(
    const std::string& host,
    int port,
    int timeoutMs,
    const std::atomic<bool>& stopFlag,
    std::string* outErr) {
    if (stopFlag.load(std::memory_order_relaxed)) {
        if (outErr) *outErr = "Cancelled";
        return INVALID_SOCKET;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, timeoutMs));

    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_family = AF_UNSPEC;

    std::string cleanHost = pkt::StripIpv6Brackets(host);
    std::string portStr = std::to_string(port);
    addrinfo* res = nullptr;
    int gai = getaddrinfo(cleanHost.c_str(), portStr.c_str(), &hints, &res);
    if (gai != 0 || !res) {
        if (outErr) *outErr = "DNS/Address resolution failed for " + cleanHost + ":" + portStr;
        return INVALID_SOCKET;
    }

    SOCKET s = INVALID_SOCKET;
    int lastWsaErr = 0;
    for (addrinfo* p = res; p != nullptr && !stopFlag.load(std::memory_order_relaxed); p = p->ai_next) {
        if (RemainingMs(deadline) <= 0) {
            if (lastWsaErr == 0) lastWsaErr = WSAETIMEDOUT;
            break;
        }

        SOCKET cand = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (cand == INVALID_SOCKET) continue;

        u_long nonBlocking = 1;
        ioctlsocket(cand, FIONBIO, &nonBlocking);
        int rc = connect(cand, p->ai_addr, static_cast<int>(p->ai_addrlen));
        bool connected = (rc == 0);
        if (!connected) {
            lastWsaErr = WSAGetLastError();
            if (lastWsaErr == WSAEWOULDBLOCK || lastWsaErr == WSAEINPROGRESS) {
                while (!stopFlag.load(std::memory_order_relaxed)) {
                    int rem = RemainingMs(deadline);
                    if (rem <= 0) {
                        lastWsaErr = WSAETIMEDOUT;
                        break;
                    }
                    int sliceMs = std::min(150, rem);
                    fd_set wfds;
                    fd_set efds;
                    FD_ZERO(&wfds);
                    FD_ZERO(&efds);
                    FD_SET(cand, &wfds);
                    FD_SET(cand, &efds);
                    timeval tv{};
                    tv.tv_sec = sliceMs / 1000;
                    tv.tv_usec = (sliceMs % 1000) * 1000;
                    int sr = select(0, nullptr, &wfds, &efds, &tv);
                    if (sr > 0) {
                        int soErr = 0;
                        int optLen = sizeof(soErr);
                        if (getsockopt(cand, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &optLen) == 0 && soErr == 0 && FD_ISSET(cand, &wfds)) {
                            connected = true;
                        } else {
                            lastWsaErr = (soErr != 0) ? soErr : WSAECONNREFUSED;
                        }
                        break;
                    }
                    if (sr < 0) {
                        lastWsaErr = WSAGetLastError();
                        break;
                    }
                }
            }
        }

        if (connected) {
            nonBlocking = 0;
            ioctlsocket(cand, FIONBIO, &nonBlocking);
            DWORD ioTimeout = static_cast<DWORD>(std::clamp(timeoutMs, 500, 5000));
            setsockopt(cand, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ioTimeout), sizeof(ioTimeout));
            setsockopt(cand, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&ioTimeout), sizeof(ioTimeout));
            s = cand;
            break;
        }
        closesocket(cand);
    }

    freeaddrinfo(res);
    if (s == INVALID_SOCKET && outErr) {
        *outErr = "TCP connect failed (" + host + ":" + portStr + ", err=" + std::to_string(lastWsaErr) + ")";
    }
    return s;
}

bool SendAllBlocking(SOCKET s, const uint8_t* data, size_t len, const std::atomic<bool>& stopFlag) {
    size_t sent = 0;
    while (sent < len && !stopFlag.load(std::memory_order_relaxed)) {
        int r = send(s, reinterpret_cast<const char*>(data + sent), static_cast<int>(std::min<size_t>(len - sent, 65536)), 0);
        if (r <= 0) return false;
        sent += static_cast<size_t>(r);
    }
    return sent == len;
}

bool RecvExactBlocking(SOCKET s, uint8_t* buf, size_t len, int timeoutMs, const std::atomic<bool>& stopFlag) {
    size_t got = 0;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, timeoutMs));
    while (got < len && !stopFlag.load(std::memory_order_relaxed)) {
        int remMs = RemainingMs(deadline);
        if (remMs <= 0) return false;
        WSAPOLLFD pfd{ s, POLLRDNORM, 0 };
        int pr = WSAPoll(&pfd, 1, std::min(150, remMs));
        if (pr < 0) return false;
        if (pr == 0) continue;
        int r = recv(s, reinterpret_cast<char*>(buf + got), static_cast<int>(len - got), 0);
        if (r <= 0) return false;
        got += static_cast<size_t>(r);
    }
    return got == len;
}

bool PerformHandshake(
    SOCKET s,
    const std::string& user,
    const std::string& pass,
    const std::atomic<bool>& stopFlag,
    std::string& outErr,
    int timeoutMs) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, timeoutMs));
    bool hasAuth = (!user.empty() || !pass.empty()) && user.size() <= 255 && pass.size() <= 255;
    uint8_t greet[4] = { 0x05, static_cast<uint8_t>(hasAuth ? 2 : 1), 0x00, 0x02 };
    if (!SendAllBlocking(s, greet, hasAuth ? 4 : 3, stopFlag)) {
        outErr = "SOCKS5 greeting send failed";
        return false;
    }
    int rem = RemainingMs(deadline);
    uint8_t resp[2]{};
    if (rem <= 0 || !RecvExactBlocking(s, resp, 2, rem, stopFlag) || resp[0] != 0x05) {
        outErr = "Invalid SOCKS5 greeting reply";
        return false;
    }
    if (resp[1] == 0x00) {
        return true;
    }
    if (resp[1] == 0x02 && hasAuth) {
        std::vector<uint8_t> auth;
        auth.reserve(3 + user.size() + pass.size());
        auth.push_back(0x01);
        auth.push_back(static_cast<uint8_t>(user.size()));
        auth.insert(auth.end(), user.begin(), user.end());
        auth.push_back(static_cast<uint8_t>(pass.size()));
        auth.insert(auth.end(), pass.begin(), pass.end());
        if (!SendAllBlocking(s, auth.data(), auth.size(), stopFlag)) {
            outErr = "SOCKS5 auth send failed";
            return false;
        }
        rem = RemainingMs(deadline);
        uint8_t aResp[2]{};
        if (rem <= 0 || !RecvExactBlocking(s, aResp, 2, rem, stopFlag) || aResp[0] != 0x01 || aResp[1] != 0x00) {
            outErr = "SOCKS5 authentication rejected";
            return false;
        }
        return true;
    }
    outErr = (resp[1] == 0x02) ? "SOCKS5 authentication required" : "SOCKS5 auth method unsupported";
    return false;
}

ConnectResult SendConnectAndReadReply(
    SOCKET s,
    const ConnectTarget& target,
    const std::atomic<bool>& stopFlag) {
    ConnectResult res{};

    std::vector<uint8_t> req;
    req.reserve(280);
    req.push_back(0x05);
    req.push_back(0x01);
    req.push_back(0x00);

    if (!target.domain.empty() && target.domain.size() <= 255) {
        req.push_back(0x03);
        req.push_back(static_cast<uint8_t>(target.domain.size()));
        req.insert(req.end(), target.domain.begin(), target.domain.end());
    } else if (target.isIpv6) {
        req.push_back(0x04);
        req.insert(req.end(), target.ip.begin(), target.ip.end());
    } else {
        req.push_back(0x01);
        req.insert(req.end(), target.ip.begin(), target.ip.begin() + 4);
    }
    req.push_back(static_cast<uint8_t>((target.port >> 8) & 0xFF));
    req.push_back(static_cast<uint8_t>(target.port & 0xFF));

    if (!SendAllBlocking(s, req.data(), req.size(), stopFlag)) {
        res.error = "SOCKS5 CONNECT request send failed";
        return res;
    }

    uint8_t repHdr[4]{};
    if (!RecvExactBlocking(s, repHdr, 4, 8000, stopFlag) || repHdr[0] != 0x05) {
        res.error = "SOCKS5 CONNECT reply timeout/invalid";
        return res;
    }
    if (repHdr[1] != 0x00) {
        res.targetRejected = true;
        res.error = "SOCKS5 CONNECT rejected (rep=" + std::to_string(repHdr[1]) + ")";
        return res;
    }

    size_t skipLen = 0;
    if (repHdr[3] == 0x01) {
        skipLen = 6;
    } else if (repHdr[3] == 0x04) {
        skipLen = 18;
    } else if (repHdr[3] == 0x03) {
        uint8_t dlen = 0;
        if (!RecvExactBlocking(s, &dlen, 1, 5000, stopFlag)) {
            res.error = "SOCKS5 CONNECT reply truncated";
            return res;
        }
        skipLen = static_cast<size_t>(dlen) + 2;
    } else {
        res.error = "SOCKS5 CONNECT reply unknown ATYP";
        return res;
    }

    if (skipLen > 0) {
        std::vector<uint8_t> discard(skipLen);
        if (!RecvExactBlocking(s, discard.data(), skipLen, 5000, stopFlag)) {
            res.error = "SOCKS5 CONNECT reply truncated";
            return res;
        }
    }

    res.ok = true;
    return res;
}

std::vector<uint8_t> BuildUdpAssociateRequest(ADDRESS_FAMILY peerFamily) {
    if (peerFamily == AF_INET6) {
        std::vector<uint8_t> req(22, 0);
        req[0] = 0x05;
        req[1] = 0x03;
        req[2] = 0x00;
        req[3] = 0x04;
        return req;
    }
    std::vector<uint8_t> req(10, 0);
    req[0] = 0x05;
    req[1] = 0x03;
    req[2] = 0x00;
    req[3] = 0x01;
    return req;
}

UdpAssociateResult PerformUdpAssociate(
    SOCKET ctrlSock,
    const sockaddr_storage& ctrlPeer,
    const std::string& socksHost,
    int timeoutMs,
    const std::atomic<bool>& stopFlag) {
    UdpAssociateResult res{};
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, timeoutMs));

    auto req = BuildUdpAssociateRequest(ctrlPeer.ss_family);
    if (!SendAllBlocking(ctrlSock, req.data(), req.size(), stopFlag)) {
        res.error = "SOCKS5 UDP ASSOCIATE send failed";
        return res;
    }

    uint8_t rep[4]{};
    int rem = RemainingMs(deadline);
    if (rem <= 0 || !RecvExactBlocking(ctrlSock, rep, 4, rem, stopFlag) || rep[0] != 0x05) {
        res.error = "SOCKS5 UDP ASSOCIATE reply timeout/invalid";
        return res;
    }
    if (rep[1] != 0x00) {
        res.targetRejected = true;
        res.error = "SOCKS5 UDP ASSOCIATE rejected (rep=" + std::to_string(rep[1]) + ")";
        return res;
    }

    if (rep[3] == 0x01 || rep[3] == 0x04) {
        const bool isV6 = (rep[3] == 0x04);
        const size_t addrLen = isV6 ? 16 : 4;
        uint8_t ipPort[18]{};
        rem = RemainingMs(deadline);
        if (rem <= 0 || !RecvExactBlocking(ctrlSock, ipPort, addrLen + 2, rem, stopFlag)) {
            res.error = "SOCKS5 UDP ASSOCIATE reply truncated";
            return res;
        }
        uint16_t bndPort = static_cast<uint16_t>((static_cast<uint16_t>(ipPort[addrLen]) << 8) | ipPort[addrLen + 1]);
        if (bndPort == 0) {
            res.error = "SOCKS5 UDP ASSOCIATE returned zero BND.PORT";
            return res;
        }
        if (!ResolveUdpBindAddress(isV6, ipPort, ctrlPeer, socksHost, bndPort, res.relayAddr, res.relayAddrLen, res.error)) {
            return res;
        }
        res.ok = true;
        return res;
    }

    if (rep[3] == 0x03) {
        uint8_t dlen = 0;
        rem = RemainingMs(deadline);
        if (rem <= 0 || !RecvExactBlocking(ctrlSock, &dlen, 1, rem, stopFlag)) {
            res.error = "SOCKS5 UDP ASSOCIATE reply truncated";
            return res;
        }
        if (dlen == 0) {
            res.error = "SOCKS5 UDP ASSOCIATE empty BND.DOMAIN";
            return res;
        }
        std::vector<uint8_t> domPort(static_cast<size_t>(dlen) + 2);
        rem = RemainingMs(deadline);
        if (rem <= 0 || !RecvExactBlocking(ctrlSock, domPort.data(), domPort.size(), rem, stopFlag)) {
            res.error = "SOCKS5 UDP ASSOCIATE reply truncated";
            return res;
        }
        uint16_t bndPort = static_cast<uint16_t>((static_cast<uint16_t>(domPort[dlen]) << 8) | domPort[dlen + 1]);
        std::string dom(reinterpret_cast<const char*>(domPort.data()), dlen);
        if (bndPort == 0 || dom.empty()) {
            res.error = "SOCKS5 UDP ASSOCIATE invalid domain/port";
            return res;
        }
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;
        addrinfo* aiRes = nullptr;
        std::string pStr = std::to_string(bndPort);
        if (getaddrinfo(dom.c_str(), pStr.c_str(), &hints, &aiRes) == 0 && aiRes) {
            std::memcpy(&res.relayAddr, aiRes->ai_addr, std::min<size_t>(sizeof(res.relayAddr), aiRes->ai_addrlen));
            res.relayAddrLen = static_cast<int>(aiRes->ai_addrlen);
            freeaddrinfo(aiRes);
            res.ok = true;
            return res;
        }
        res.error = "Cannot resolve SOCKS5 UDP BND.DOMAIN";
        return res;
    }

    res.error = "SOCKS5 UDP ASSOCIATE unsupported BND.ATYP";
    return res;
}

ProcessProxyPortProbeResult ProbeGatewayPort(
    const std::string& host,
    int port,
    const std::string& user,
    const std::string& pass,
    int timeoutMs,
    const std::atomic<bool>& stopFlag) {
    ProcessProxyPortProbeResult res;
    std::string h = pkt::StripIpv6Brackets(host);
    if (h.empty()) h = "127.0.0.1";
    res.host = h;
    res.port = port;
    if (port <= 0 || port > 65535) {
        res.detail = "Invalid port";
        return res;
    }
    if (stopFlag.load(std::memory_order_relaxed)) {
        res.detail = "Cancelled";
        return res;
    }

    auto t0 = std::chrono::steady_clock::now();
    int clampedTimeout = std::clamp(timeoutMs, 300, 10000);
    auto deadline = t0 + std::chrono::milliseconds(clampedTimeout);

    std::string connErr;
    SOCKET s = ConnectTcpWithTimeout(h, port, clampedTimeout, stopFlag, &connErr);
    if (s == INVALID_SOCKET) {
        res.detail = connErr.empty() ? ("TCP connect failed (" + h + ":" + std::to_string(port) + ")") : connErr;
        return res;
    }

    int remAfterConn = RemainingMs(deadline);
    std::string err;
    if (remAfterConn <= 0 || !PerformHandshake(s, user, pass, stopFlag, err, remAfterConn)) {
        closesocket(s);
        res.detail = err.empty() ? "SOCKS5 handshake timed out" : err;
        return res;
    }

    auto t1 = std::chrono::steady_clock::now();
    res.latencyMs = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count());

    sockaddr_storage peer{};
    int peerLen = sizeof(peer);
    getpeername(s, reinterpret_cast<sockaddr*>(&peer), &peerLen);
    auto udpReq = BuildUdpAssociateRequest(peer.ss_family);

    bool udpOk = false;
    int remForUdp = std::min(RemainingMs(deadline), 2500);
    if (remForUdp > 0 && SendAllBlocking(s, udpReq.data(), udpReq.size(), stopFlag)) {
        uint8_t rep[4]{};
        if (RecvExactBlocking(s, rep, 4, remForUdp, stopFlag) && rep[0] == 0x05 && rep[1] == 0x00) {
            udpOk = true;
        }
    }
    closesocket(s);

    res.reachable = true;
    res.udpSupported = udpOk;
    res.detail = udpOk ? "TCP+UDP" : "TCP";
    return res;
}

ProcessProxyPortProbeResult ProbeGatewayPort(
    const std::string& host,
    int port,
    const std::string& user,
    const std::string& pass,
    int timeoutMs) {
    std::atomic<bool> neverStop{ false };
    return ProbeGatewayPort(host, port, user, pass, timeoutMs, neverStop);
}

} // namespace tl::socks5
