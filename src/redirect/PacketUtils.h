#pragma once

#include "NdisRdClient.h"
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace tl::pkt {

struct ParsedCidrSubnet {
    bool isIpv6 = false;
    uint32_t ip4HostOrder = 0;
    uint32_t mask4HostOrder = 0;
    std::array<uint8_t, 16> ip6{};
    std::array<uint8_t, 16> mask6{};
};

struct ParsedEthFrame {
    ndisrd::EthHdr* eth = nullptr;
    uint16_t etherType = 0;
    size_t l3Offset = 0;
    bool hasInlineVlan = false;
    uint16_t inlineVlanTci = 0;
};

struct DnsAnswerRecord {
    std::string domain;
    std::array<uint8_t, 16> ip{};
    bool isIpv6 = false;
};

bool IsSameIp(const std::array<uint8_t, 16>& a, const std::array<uint8_t, 16>& b, bool isIpv6) noexcept;
bool IsZeroIp(const uint8_t* bytes, bool isIpv6) noexcept;
bool IsLoopbackIpBytes(const std::array<uint8_t, 16>& ip, bool isIpv6) noexcept;
bool IsPrivateOrLanIpBytes(const std::array<uint8_t, 16>& ip, bool isIpv6) noexcept;
bool IsIpv4MappedV6Bytes(const std::array<uint8_t, 16>& ip) noexcept;

void CopyIp4ToArray(uint32_t addrNetOrder, std::array<uint8_t, 16>& out) noexcept;
uint32_t ArrayToIp4(const std::array<uint8_t, 16>& in) noexcept;
std::string FormatIpAddress(const std::array<uint8_t, 16>& ip, bool isIpv6);

std::string StripIpv6Brackets(std::string_view host);
bool IsWildcardBindAddress(std::string_view host);
bool IsLoopbackHostString(std::string_view host);
bool IsLocalMachineHost(std::string_view host);
bool IsSameSockaddrEndpoint(const sockaddr_storage& a, const sockaddr_storage& b) noexcept;

bool IsValidDomainName(std::string_view s);
std::string NormalizeDomainName(std::string_view raw);
bool ParseHostPortEndpoint(
    std::string_view raw,
    bool& outIsIpv6,
    std::array<uint8_t, 16>& outIp,
    uint16_t& outPort,
    uint16_t defaultPort);
bool ParseCidrString(std::string_view raw, ParsedCidrSubnet& out);

void SwapMac(ndisrd::EthHdr* eth) noexcept;
void ClampTcpSynMss(ndisrd::TcpHdr* tcp, size_t l4Len, uint16_t maxMss = 1360) noexcept;

bool ParseEthernetHeader(uint8_t* raw, size_t len, ParsedEthFrame& out) noexcept;
void InitEthernetHeader(
    ndisrd::IntermediateBuffer& ibuf,
    const std::array<uint8_t, 6>& dstMac,
    const std::array<uint8_t, 6>& srcMac,
    uint16_t innerEthTypeHost,
    uint32_t oobVlan,
    bool hasInlineVlan,
    uint16_t inlineVlanTci) noexcept;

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
    bool clampSynMss) noexcept;

bool ParseIpv6Transport(
    const ndisrd::Ipv6Hdr* ip6,
    uint8_t* payloadStart,
    size_t payloadLen,
    uint8_t& outProto,
    uint8_t*& outL4,
    size_t& outL4Len,
    bool* outIsFragmented = nullptr,
    uint16_t* outFragOffset = nullptr,
    uint32_t* outFragId = nullptr) noexcept;

bool DecodeDnsName(const uint8_t* msg, size_t len, size_t& ioOff, std::string& outName);
std::vector<DnsAnswerRecord> ParseDnsResponseRecords(const uint8_t* payload, size_t len);

std::string ExtractTlsSni(const uint8_t* data, size_t len);
std::string ExtractHttpHost(const uint8_t* data, size_t len);

} // namespace tl::pkt
