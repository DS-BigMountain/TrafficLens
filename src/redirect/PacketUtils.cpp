#include "PacketUtils.h"
#include "../common/Types.h"
#include <iphlpapi.h>
#include <algorithm>
#include <cstdlib>
#include <cstring>

namespace tl::pkt {

bool IsSameIp(const std::array<uint8_t, 16>& a, const std::array<uint8_t, 16>& b, bool isIpv6) noexcept {
    return std::memcmp(a.data(), b.data(), isIpv6 ? 16 : 4) == 0;
}

bool IsZeroIp(const uint8_t* bytes, bool isIpv6) noexcept {
    size_t n = isIpv6 ? 16 : 4;
    for (size_t i = 0; i < n; ++i) {
        if (bytes[i] != 0) return false;
    }
    return true;
}

bool IsLoopbackIpBytes(const std::array<uint8_t, 16>& ip, bool isIpv6) noexcept {
    if (!isIpv6) return ip[0] == 127;
    for (int i = 0; i < 15; ++i) {
        if (ip[i] != 0) return false;
    }
    return ip[15] == 1;
}

bool IsPrivateOrLanIpBytes(const std::array<uint8_t, 16>& ip, bool isIpv6) noexcept {
    if (!isIpv6) {
        uint8_t a = ip[0], b = ip[1];
        if (a == 0 || a == 10 || a == 127 || a >= 224) return true;
        if (a == 100 && b >= 64 && b <= 127) return true;
        if (a == 169 && b == 254) return true;
        if (a == 172 && b >= 16 && b <= 31) return true;
        if (a == 192 && b == 168) return true;
        return false;
    }
    bool zeroPrefix = true;
    for (int i = 0; i < 15; ++i) {
        if (ip[i] != 0) {
            zeroPrefix = false;
            break;
        }
    }
    if (zeroPrefix && (ip[15] == 0 || ip[15] == 1)) return true;
    if ((ip[0] & 0xFE) == 0xFC) return true;
    if (ip[0] == 0xFE && (ip[1] & 0xC0) == 0x80) return true;
    if (ip[0] == 0xFF) return true;
    return false;
}

bool IsIpv4MappedV6Bytes(const std::array<uint8_t, 16>& ip) noexcept {
    for (int i = 0; i < 10; ++i) {
        if (ip[i] != 0) return false;
    }
    return ip[10] == 0xFF && ip[11] == 0xFF;
}

void CopyIp4ToArray(uint32_t addrNetOrder, std::array<uint8_t, 16>& out) noexcept {
    out.fill(0);
    std::memcpy(out.data(), &addrNetOrder, 4);
}

uint32_t ArrayToIp4(const std::array<uint8_t, 16>& in) noexcept {
    uint32_t v = 0;
    std::memcpy(&v, in.data(), 4);
    return v;
}

std::string FormatIpAddress(const std::array<uint8_t, 16>& ip, bool isIpv6) {
    char buf[INET6_ADDRSTRLEN]{};
    if (inet_ntop(isIpv6 ? AF_INET6 : AF_INET, ip.data(), buf, sizeof(buf))) {
        return buf;
    }
    return {};
}

std::string StripIpv6Brackets(std::string_view host) {
    std::string h = TrimAscii(host);
    if (h.size() >= 2 && h.front() == '[' && h.back() == ']') {
        return h.substr(1, h.size() - 2);
    }
    return h;
}

bool IsWildcardBindAddress(std::string_view host) {
    std::string h = ToLowerAscii(TrimAscii(host));
    return h.empty() || h == "0.0.0.0" || h == "*" || h == "::" || h == "[::]";
}

bool IsLoopbackHostString(std::string_view host) {
    std::string h = ToLowerAscii(StripIpv6Brackets(host));
    return h.empty() || h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "0.0.0.0" || h == "*" || h == "::";
}

bool IsLocalMachineHost(std::string_view host) {
    if (IsLoopbackHostString(host)) return true;
    std::string h = StripIpv6Brackets(host);
    in_addr v4{};
    in6_addr v6{};
    bool isV4 = (inet_pton(AF_INET, h.c_str(), &v4) == 1);
    bool isV6 = !isV4 && (inet_pton(AF_INET6, h.c_str(), &v6) == 1);
    if (!isV4 && !isV6) return false;

    ULONG bufLen = 32768;
    std::vector<uint8_t> buf(bufLen);
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG ret = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufLen);
        ret = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    }
    if (ret != NO_ERROR) return false;
    for (auto* aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); aa != nullptr; aa = aa->Next) {
        for (auto* ua = aa->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
            if (!ua->Address.lpSockaddr) continue;
            if (isV4 && ua->Address.lpSockaddr->sa_family == AF_INET) {
                auto* sin = reinterpret_cast<const sockaddr_in*>(ua->Address.lpSockaddr);
                if (sin->sin_addr.S_un.S_addr == v4.S_un.S_addr) return true;
            } else if (isV6 && ua->Address.lpSockaddr->sa_family == AF_INET6) {
                auto* sin6 = reinterpret_cast<const sockaddr_in6*>(ua->Address.lpSockaddr);
                if (std::memcmp(&sin6->sin6_addr, &v6, 16) == 0) return true;
            }
        }
    }
    return false;
}

bool IsSameSockaddrEndpoint(const sockaddr_storage& a, const sockaddr_storage& b) noexcept {
    if (a.ss_family == AF_INET && b.ss_family == AF_INET) {
        const auto* sa = reinterpret_cast<const sockaddr_in*>(&a);
        const auto* sb = reinterpret_cast<const sockaddr_in*>(&b);
        return sa->sin_port == sb->sin_port && sa->sin_addr.S_un.S_addr == sb->sin_addr.S_un.S_addr;
    }
    if (a.ss_family == AF_INET6 && b.ss_family == AF_INET6) {
        const auto* sa = reinterpret_cast<const sockaddr_in6*>(&a);
        const auto* sb = reinterpret_cast<const sockaddr_in6*>(&b);
        return sa->sin6_port == sb->sin6_port && std::memcmp(&sa->sin6_addr, &sb->sin6_addr, 16) == 0;
    }
    return false;
}

bool IsValidDomainName(std::string_view s) {
    if (s.empty() || s.size() > 253) return false;
    bool hasDot = false;
    bool allDigitsOrDots = true;
    for (char c : s) {
        if (c == ':') return false;
        if (c == '.') {
            hasDot = true;
            continue;
        }
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_') {
            allDigitsOrDots = false;
            continue;
        }
        if (c >= '0' && c <= '9') continue;
        return false;
    }
    if (!hasDot || allDigitsOrDots) return false;
    if (s.front() == '.' || s.back() == '.') return false;
    return true;
}

std::string NormalizeDomainName(std::string_view raw) {
    std::string s = ToLowerAscii(TrimAscii(raw));
    while (!s.empty() && s.back() == '.') s.pop_back();
    if (!IsValidDomainName(s)) return {};
    return s;
}

bool ParseHostPortEndpoint(
    std::string_view raw,
    bool& outIsIpv6,
    std::array<uint8_t, 16>& outIp,
    uint16_t& outPort,
    uint16_t defaultPort) {
    std::string s = TrimAscii(raw);
    if (s.empty()) return false;
    std::string hostPart = s;
    uint16_t port = defaultPort;

    if (s.front() == '[') {
        size_t closeB = s.find(']');
        if (closeB == std::string::npos) return false;
        hostPart = s.substr(1, closeB - 1);
        if (closeB + 2 <= s.size() && s[closeB + 1] == ':') {
            int p = std::atoi(s.substr(closeB + 2).c_str());
            if (p >= 1 && p <= 65535) port = static_cast<uint16_t>(p);
        }
    } else {
        size_t firstColon = s.find(':');
        size_t lastColon = s.rfind(':');
        if (firstColon != std::string::npos && firstColon == lastColon) {
            hostPart = s.substr(0, firstColon);
            int p = std::atoi(s.substr(firstColon + 1).c_str());
            if (p >= 1 && p <= 65535) port = static_cast<uint16_t>(p);
        }
    }

    if (IsWildcardBindAddress(hostPart)) {
        hostPart = (hostPart == "::") ? "::1" : "127.0.0.1";
    }

    in_addr v4{};
    if (inet_pton(AF_INET, hostPart.c_str(), &v4) == 1) {
        outIsIpv6 = false;
        outIp.fill(0);
        std::memcpy(outIp.data(), &v4, 4);
        outPort = port;
        return true;
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, hostPart.c_str(), &v6) == 1) {
        outIsIpv6 = true;
        std::memcpy(outIp.data(), &v6, 16);
        outPort = port;
        return true;
    }
    return false;
}

bool ParseCidrString(std::string_view raw, ParsedCidrSubnet& out) {
    std::string s = TrimAscii(raw);
    if (s.empty()) return false;
    size_t slash = s.find('/');
    std::string ipPart = (slash == std::string::npos) ? s : TrimAscii(s.substr(0, slash));
    int prefix = -1;
    if (slash != std::string::npos) {
        std::string prefStr = TrimAscii(s.substr(slash + 1));
        if (prefStr.empty()) return false;
        for (char c : prefStr) {
            if (c < '0' || c > '9') return false;
        }
        prefix = std::atoi(prefStr.c_str());
    }

    in_addr v4{};
    if (inet_pton(AF_INET, ipPart.c_str(), &v4) == 1) {
        if (prefix < 0) prefix = 32;
        if (prefix > 32) return false;
        out.isIpv6 = false;
        uint32_t mask = (prefix == 0) ? 0u : (~0u << (32 - prefix));
        out.mask4HostOrder = mask;
        out.ip4HostOrder = ntohl(v4.S_un.S_addr) & mask;
        return true;
    }

    in6_addr v6{};
    if (inet_pton(AF_INET6, ipPart.c_str(), &v6) == 1) {
        if (prefix < 0) prefix = 128;
        if (prefix > 128) return false;
        out.isIpv6 = true;
        out.mask6.fill(0);
        int rem = prefix;
        for (size_t i = 0; i < 16 && rem > 0; ++i) {
            if (rem >= 8) {
                out.mask6[i] = 0xFF;
                rem -= 8;
            } else {
                out.mask6[i] = static_cast<uint8_t>(0xFFu << (8 - rem));
                rem = 0;
            }
        }
        for (size_t i = 0; i < 16; ++i) {
            out.ip6[i] = static_cast<uint8_t>(v6.u.Byte[i] & out.mask6[i]);
        }
        return true;
    }
    return false;
}

void SwapMac(ndisrd::EthHdr* eth) noexcept {
    uint8_t tmp[6];
    std::memcpy(tmp, eth->srcMac, 6);
    std::memcpy(eth->srcMac, eth->dstMac, 6);
    std::memcpy(eth->dstMac, tmp, 6);
}

void ClampTcpSynMss(ndisrd::TcpHdr* tcp, size_t l4Len, uint16_t maxMss) noexcept {
    if (!tcp || !tcp->syn) return;
    size_t hdrBytes = static_cast<size_t>(tcp->dataOffset) * 4;
    if (hdrBytes <= 20 || hdrBytes > l4Len) return;

    uint8_t* opt = reinterpret_cast<uint8_t*>(tcp) + 20;
    uint8_t* end = reinterpret_cast<uint8_t*>(tcp) + hdrBytes;
    while (opt < end) {
        uint8_t kind = opt[0];
        if (kind == 0) break;
        if (kind == 1) {
            ++opt;
            continue;
        }
        if (opt + 1 >= end) break;
        uint8_t len = opt[1];
        if (len < 2 || opt + len > end) break;
        if (kind == 2 && len == 4) {
            uint16_t curMss = static_cast<uint16_t>((static_cast<uint16_t>(opt[2]) << 8) | opt[3]);
            if (curMss > maxMss) {
                opt[2] = static_cast<uint8_t>((maxMss >> 8) & 0xFF);
                opt[3] = static_cast<uint8_t>(maxMss & 0xFF);
            }
            break;
        }
        opt += len;
    }
}

bool ParseEthernetHeader(uint8_t* raw, size_t len, ParsedEthFrame& out) noexcept {
    if (!raw || len < sizeof(ndisrd::EthHdr) || len > ndisrd::kMaxEtherFrame) return false;
    auto* eth = reinterpret_cast<ndisrd::EthHdr*>(raw);
    uint16_t ethType = ntohs(eth->etherType);
    size_t l3Off = sizeof(ndisrd::EthHdr);
    bool hasInlineVlan = false;
    uint16_t inlineVlanTci = 0;

    if (ethType == 0x8100) {
        if (len < l3Off + 4) return false;
        hasInlineVlan = true;
        uint16_t tciNet = 0;
        uint16_t innerType = 0;
        std::memcpy(&tciNet, raw + l3Off, 2);
        std::memcpy(&innerType, raw + l3Off + 2, 2);
        inlineVlanTci = ntohs(tciNet);
        ethType = ntohs(innerType);
        l3Off += 4;
    }

    out.eth = eth;
    out.etherType = ethType;
    out.l3Offset = l3Off;
    out.hasInlineVlan = hasInlineVlan;
    out.inlineVlanTci = inlineVlanTci;
    return true;
}

void InitEthernetHeader(
    ndisrd::IntermediateBuffer& ibuf,
    const std::array<uint8_t, 6>& dstMac,
    const std::array<uint8_t, 6>& srcMac,
    uint16_t innerEthTypeHost,
    uint32_t oobVlan,
    bool hasInlineVlan,
    uint16_t inlineVlanTci) noexcept {
    ibuf.deviceFlags = ndisrd::kPacketFlagOnReceive;
    ibuf.flags = 0;
    ibuf.tag8021q = oobVlan;
    auto* eth = reinterpret_cast<ndisrd::EthHdr*>(ibuf.buffer);
    std::memcpy(eth->dstMac, dstMac.data(), 6);
    std::memcpy(eth->srcMac, srcMac.data(), 6);
    if (hasInlineVlan) {
        eth->etherType = htons(0x8100);
        uint16_t tciNet = htons(inlineVlanTci);
        uint16_t innerNet = htons(innerEthTypeHost);
        std::memcpy(ibuf.buffer + sizeof(ndisrd::EthHdr), &tciNet, 2);
        std::memcpy(ibuf.buffer + sizeof(ndisrd::EthHdr) + 2, &innerNet, 2);
    } else {
        eth->etherType = htons(innerEthTypeHost);
    }
}

void RewriteTcpFrameForReflection(
    ndisrd::IntermediateBuffer& ibuf,
    ndisrd::EthHdr* eth,
    bool isIpv6,
    ndisrd::Ipv4Hdr* ip4,
    ndisrd::Ipv6Hdr* ip6,
    ndisrd::TcpHdr* tcp,
    size_t l4Len,
    const std::array<uint8_t, 16>& newSrcIp,
    const std::array<uint8_t, 16>& newDstIp,
    bool rewriteSrcPort,
    uint16_t newPortHostOrder,
    bool clampSynMss) noexcept {
    if (clampSynMss && tcp->syn) {
        ClampTcpSynMss(tcp, l4Len, 1360);
    }
    SwapMac(eth);
    if (rewriteSrcPort) {
        tcp->srcPort = htons(newPortHostOrder);
    } else {
        tcp->dstPort = htons(newPortHostOrder);
    }
    if (isIpv6) {
        std::memcpy(ip6->srcAddr, newSrcIp.data(), 16);
        std::memcpy(ip6->dstAddr, newDstIp.data(), 16);
        ndisrd::RecalcTcpUdpChecksumV6(ip6, reinterpret_cast<uint8_t*>(tcp), l4Len, IPPROTO_TCP, false);
    } else {
        ip4->srcAddr = ArrayToIp4(newSrcIp);
        ip4->dstAddr = ArrayToIp4(newDstIp);
        ndisrd::RecalcIpv4Checksum(ip4);
        ndisrd::RecalcTcpUdpChecksumV4(ip4, reinterpret_cast<uint8_t*>(tcp), l4Len, false);
    }
    ibuf.flags = 0;
    ibuf.deviceFlags = ndisrd::kPacketFlagOnReceive;
}

bool ParseIpv6Transport(
    const ndisrd::Ipv6Hdr* ip6,
    uint8_t* payloadStart,
    size_t payloadLen,
    uint8_t& outProto,
    uint8_t*& outL4,
    size_t& outL4Len,
    bool* outIsFragmented,
    uint16_t* outFragOffset,
    uint32_t* outFragId) noexcept {
    if (outIsFragmented) *outIsFragmented = false;
    if (outFragOffset) *outFragOffset = 0;
    if (outFragId) *outFragId = 0;

    uint8_t nextHdr = ip6->nextHdr;
    size_t offset = 0;

    for (int hop = 0; hop < 8; ++hop) {
        if (nextHdr == IPPROTO_TCP || nextHdr == IPPROTO_UDP) {
            outProto = nextHdr;
            outL4 = payloadStart + offset;
            outL4Len = payloadLen - offset;
            return true;
        }
        if (nextHdr == 0 || nextHdr == 43 || nextHdr == 60) {
            if (offset + 2 > payloadLen) return false;
            uint8_t nxt = payloadStart[offset];
            size_t extLen = (static_cast<size_t>(payloadStart[offset + 1]) + 1) * 8;
            if (offset + extLen > payloadLen) return false;
            offset += extLen;
            nextHdr = nxt;
        } else if (nextHdr == 51) {
            if (offset + 2 > payloadLen) return false;
            uint8_t nxt = payloadStart[offset];
            size_t extLen = (static_cast<size_t>(payloadStart[offset + 1]) + 2) * 4;
            if (offset + extLen > payloadLen) return false;
            offset += extLen;
            nextHdr = nxt;
        } else if (nextHdr == 44) {
            if (offset + 8 > payloadLen) return false;
            uint8_t nxt = payloadStart[offset];
            uint16_t fragField = static_cast<uint16_t>((static_cast<uint16_t>(payloadStart[offset + 2]) << 8) | payloadStart[offset + 3]);
            uint16_t fragOff = static_cast<uint16_t>((fragField >> 3) & 0x1FFFu);
            bool moreFrags = (fragField & 0x0001u) != 0;
            uint32_t fragId = 0;
            std::memcpy(&fragId, payloadStart + offset + 4, 4);
            if (fragOff != 0 || moreFrags) {
                if (outIsFragmented) *outIsFragmented = true;
                if (outFragOffset) *outFragOffset = fragOff;
                if (outFragId) *outFragId = fragId;
                if (fragOff != 0) return false;
            }
            offset += 8;
            nextHdr = nxt;
        } else {
            return false;
        }
    }
    return false;
}

bool DecodeDnsName(const uint8_t* msg, size_t len, size_t& ioOff, std::string& outName) {
    outName.clear();
    size_t cur = ioOff;
    bool jumped = false;
    int hops = 0;

    while (cur < len && hops < 32) {
        uint8_t lab = msg[cur];
        if (lab == 0) {
            if (!jumped) ioOff = cur + 1;
            return !outName.empty();
        }
        if ((lab & 0xC0u) == 0xC0u) {
            if (cur + 1 >= len) return false;
            size_t ptr = static_cast<size_t>(((lab & 0x3Fu) << 8) | msg[cur + 1]);
            if (ptr >= len) return false;
            if (!jumped) ioOff = cur + 2;
            jumped = true;
            cur = ptr;
            ++hops;
        } else if ((lab & 0xC0u) == 0) {
            ++cur;
            if (cur + lab > len) return false;
            if (!outName.empty()) outName.push_back('.');
            if (outName.size() + lab > 253) return false;
            outName.append(reinterpret_cast<const char*>(msg + cur), lab);
            cur += lab;
        } else {
            return false;
        }
    }
    return false;
}

std::vector<DnsAnswerRecord> ParseDnsResponseRecords(const uint8_t* payload, size_t len) {
    std::vector<DnsAnswerRecord> out;
    if (!payload || len < 12) return out;
    if ((payload[2] & 0x80u) == 0 || (payload[3] & 0x0Fu) != 0) return out;

    uint16_t qdCount = static_cast<uint16_t>((static_cast<uint16_t>(payload[4]) << 8) | payload[5]);
    uint16_t anCount = static_cast<uint16_t>((static_cast<uint16_t>(payload[6]) << 8) | payload[7]);
    if (qdCount == 0 || anCount == 0 || qdCount > 8 || anCount > 64) return out;

    size_t off = 12;
    std::string qName;
    for (uint16_t i = 0; i < qdCount; ++i) {
        std::string tmp;
        if (!DecodeDnsName(payload, len, off, tmp)) return out;
        if (i == 0) qName = NormalizeDomainName(tmp);
        if (off + 4 > len) return out;
        off += 4;
    }

    for (uint16_t i = 0; i < anCount; ++i) {
        std::string rrName;
        if (!DecodeDnsName(payload, len, off, rrName)) return out;
        if (off + 10 > len) return out;
        uint16_t rType = static_cast<uint16_t>((static_cast<uint16_t>(payload[off]) << 8) | payload[off + 1]);
        uint16_t rdLen = static_cast<uint16_t>((static_cast<uint16_t>(payload[off + 8]) << 8) | payload[off + 9]);
        off += 10;
        if (off + rdLen > len) return out;

        std::string useDom = !qName.empty() ? qName : NormalizeDomainName(rrName);
        if (!useDom.empty()) {
            if (rType == 1 && rdLen == 4) {
                DnsAnswerRecord rec;
                rec.domain = std::move(useDom);
                std::memcpy(rec.ip.data(), payload + off, 4);
                rec.isIpv6 = false;
                out.push_back(std::move(rec));
            } else if (rType == 28 && rdLen == 16) {
                DnsAnswerRecord rec;
                rec.domain = std::move(useDom);
                std::memcpy(rec.ip.data(), payload + off, 16);
                rec.isIpv6 = true;
                out.push_back(std::move(rec));
            }
        }
        off += rdLen;
    }
    return out;
}

std::string ExtractTlsSni(const uint8_t* data, size_t len) {
    if (!data || len < 43) return {};
    if (data[0] != 0x16 || data[1] != 0x03 || data[2] > 0x04) return {};
    uint16_t recLen = static_cast<uint16_t>((static_cast<uint16_t>(data[3]) << 8) | data[4]);
    size_t limit = std::min<size_t>(len, static_cast<size_t>(5) + recLen);
    if (limit < 43) return {};

    if (data[5] != 0x01) return {};
    size_t pos = 9;
    if (pos + 34 > limit) return {};
    pos += 34;

    if (pos + 1 > limit) return {};
    size_t sessLen = data[pos++];
    if (pos + sessLen > limit) return {};
    pos += sessLen;

    if (pos + 2 > limit) return {};
    size_t csLen = static_cast<size_t>((static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1]);
    pos += 2;
    if (pos + csLen > limit) return {};
    pos += csLen;

    if (pos + 1 > limit) return {};
    size_t compLen = data[pos++];
    if (pos + compLen > limit) return {};
    pos += compLen;

    if (pos + 2 > limit) return {};
    size_t extTotal = static_cast<size_t>((static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1]);
    pos += 2;
    size_t extEnd = std::min(limit, pos + extTotal);

    while (pos + 4 <= extEnd) {
        uint16_t extType = static_cast<uint16_t>((static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1]);
        uint16_t extLen = static_cast<uint16_t>((static_cast<uint16_t>(data[pos + 2]) << 8) | data[pos + 3]);
        pos += 4;
        if (pos + extLen > extEnd) break;

        if (extType == 0x0000 && extLen >= 5) {
            size_t listLen = static_cast<size_t>((static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1]);
            size_t sPos = pos + 2;
            size_t sEnd = std::min(pos + extLen, sPos + listLen);
            while (sPos + 3 <= sEnd) {
                uint8_t nameType = data[sPos];
                uint16_t nameLen = static_cast<uint16_t>((static_cast<uint16_t>(data[sPos + 1]) << 8) | data[sPos + 2]);
                sPos += 3;
                if (sPos + nameLen > sEnd) break;
                if (nameType == 0x00 && nameLen > 0) {
                    return NormalizeDomainName(std::string_view(reinterpret_cast<const char*>(data + sPos), nameLen));
                }
                sPos += nameLen;
            }
            return {};
        }
        pos += extLen;
    }
    return {};
}

std::string ExtractHttpHost(const uint8_t* data, size_t len) {
    if (!data || len < 16) return {};
    std::string_view sv(reinterpret_cast<const char*>(data), std::min<size_t>(len, 4096));

    static constexpr const char* kMethods[] = {
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "
    };
    bool looksHttp = false;
    for (const char* m : kMethods) {
        size_t ml = std::strlen(m);
        if (sv.size() >= ml && sv.compare(0, ml, m) == 0) {
            looksHttp = true;
            break;
        }
    }
    if (!looksHttp) return {};

    size_t hdrEnd = sv.find("\r\n\r\n");
    std::string_view headers = (hdrEnd == std::string_view::npos) ? sv : sv.substr(0, hdrEnd);
    size_t lineStart = headers.find("\r\n");
    while (lineStart != std::string_view::npos) {
        lineStart += 2;
        if (lineStart >= headers.size()) break;
        size_t lineEnd = headers.find("\r\n", lineStart);
        std::string_view line = (lineEnd == std::string_view::npos)
            ? headers.substr(lineStart)
            : headers.substr(lineStart, lineEnd - lineStart);
        if (line.size() >= 5 && EqualsIgnoreCase(line.substr(0, 5), "host:")) {
            std::string val = TrimAscii(line.substr(5));
            if (val.empty() || val.front() == '[') return {};
            size_t colon = val.find(':');
            if (colon != std::string::npos) val.resize(colon);
            return NormalizeDomainName(val);
        }
        lineStart = lineEnd;
    }
    return {};
}

} // namespace tl::pkt
