#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include "../common/Types.h"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace tl::socks5 {

struct ConnectTarget {
    std::string domain;
    bool isIpv6 = false;
    std::array<uint8_t, 16> ip{};
    uint16_t port = 0;
};

struct ConnectResult {
    bool ok = false;
    bool targetRejected = false;
    std::string error;
};

struct UdpAssociateResult {
    bool ok = false;
    bool targetRejected = false;
    sockaddr_storage relayAddr{};
    int relayAddrLen = 0;
    std::string error;
};

SOCKET ConnectTcpWithTimeout(
    const std::string& host,
    int port,
    int timeoutMs,
    const std::atomic<bool>& stopFlag,
    std::string* outErr = nullptr);

bool SendAllBlocking(
    SOCKET s,
    const uint8_t* data,
    size_t len,
    const std::atomic<bool>& stopFlag);

bool RecvExactBlocking(
    SOCKET s,
    uint8_t* buf,
    size_t len,
    int timeoutMs,
    const std::atomic<bool>& stopFlag);

bool PerformHandshake(
    SOCKET s,
    const std::string& user,
    const std::string& pass,
    const std::atomic<bool>& stopFlag,
    std::string& outErr,
    int timeoutMs = 4000);

ConnectResult SendConnectAndReadReply(
    SOCKET s,
    const ConnectTarget& target,
    const std::atomic<bool>& stopFlag);

std::vector<uint8_t> BuildUdpAssociateRequest(ADDRESS_FAMILY peerFamily);

UdpAssociateResult PerformUdpAssociate(
    SOCKET ctrlSock,
    const sockaddr_storage& ctrlPeer,
    const std::string& socksHost,
    int timeoutMs,
    const std::atomic<bool>& stopFlag);

ProcessProxyPortProbeResult ProbeGatewayPort(
    const std::string& host,
    int port,
    const std::string& user,
    const std::string& pass,
    int timeoutMs,
    const std::atomic<bool>& stopFlag);

ProcessProxyPortProbeResult ProbeGatewayPort(
    const std::string& host,
    int port,
    const std::string& user = {},
    const std::string& pass = {},
    int timeoutMs = 3000);

} // namespace tl::socks5
