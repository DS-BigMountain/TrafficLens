#include "WatchRuleMatcher.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <cstdlib>
#include <cstring>

namespace tl {

bool CompiledWatchRule::IsValidIpAddress(const std::string& text, bool* outIsIpv6) {
    std::string t = TrimAscii(text);
    if (t.empty()) return false;
    IN_ADDR v4{};
    if (inet_pton(AF_INET, t.c_str(), &v4) == 1) {
        if (outIsIpv6) *outIsIpv6 = false;
        return true;
    }
    IN6_ADDR v6{};
    if (inet_pton(AF_INET6, t.c_str(), &v6) == 1) {
        if (outIsIpv6) *outIsIpv6 = true;
        return true;
    }
    return false;
}

bool CompiledWatchRule::CidrBlock::TryParse(const std::string& text, CidrBlock& out) {
    out = {};
    std::string t = TrimAscii(text);
    if (t.empty()) return false;

    size_t slash = t.find('/');
    std::string ipPart = slash == std::string::npos ? t : TrimAscii(t.substr(0, slash));
    std::string prefixPart = slash == std::string::npos ? "" : TrimAscii(t.substr(slash + 1));

    IN_ADDR v4{};
    IN6_ADDR v6{};
    int maxBits = 0;
    if (inet_pton(AF_INET, ipPart.c_str(), &v4) == 1) {
        out.isIpv6 = false;
        std::memcpy(out.bytes.data(), &v4, 4);
        maxBits = 32;
    } else if (inet_pton(AF_INET6, ipPart.c_str(), &v6) == 1) {
        out.isIpv6 = true;
        std::memcpy(out.bytes.data(), &v6, 16);
        maxBits = 128;
    } else {
        return false;
    }

    if (slash == std::string::npos) {
        out.prefixLength = maxBits;
        return true;
    }
    if (prefixPart.empty() || prefixPart.find('/') != std::string::npos) return false;
    char* end = nullptr;
    long p = std::strtol(prefixPart.c_str(), &end, 10);
    if (!end || *end != '\0' || p < 0 || p > maxBits) return false;
    out.prefixLength = static_cast<int>(p);
    return true;
}

bool CompiledWatchRule::CidrBlock::Contains(const std::string& ipText) const {
    std::array<uint8_t, 16> target{};
    if (!isIpv6) {
        IN_ADDR v4{};
        if (inet_pton(AF_INET, ipText.c_str(), &v4) != 1) return false;
        std::memcpy(target.data(), &v4, 4);
    } else {
        IN6_ADDR v6{};
        if (inet_pton(AF_INET6, ipText.c_str(), &v6) != 1) return false;
        std::memcpy(target.data(), &v6, 16);
    }

    int fullBytes = prefixLength / 8;
    int remBits = prefixLength % 8;
    for (int i = 0; i < fullBytes; ++i) {
        if (bytes[i] != target[i]) return false;
    }
    if (remBits > 0) {
        uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - remBits));
        if ((bytes[fullBytes] & mask) != (target[fullBytes] & mask)) return false;
    }
    return true;
}

std::vector<std::string> CompiledWatchRule::SplitComma(const std::string& spec) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start < spec.size()) {
        size_t comma = spec.find(',', start);
        std::string item = TrimAscii(comma == std::string::npos ? std::string_view(spec).substr(start) : std::string_view(spec).substr(start, comma - start));
        if (!item.empty()) out.push_back(std::move(item));
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return out;
}

bool CompiledWatchRule::TryParsePortRange(const std::string& token, int& start, int& end) {
    start = end = 0;
    size_t dash = token.find('-');
    if (dash == std::string::npos) {
        char* ep = nullptr;
        long p = std::strtol(token.c_str(), &ep, 10);
        if (ep && *ep == '\0' && p >= 1 && p <= 65535) {
            start = end = static_cast<int>(p);
            return true;
        }
        return false;
    }
    std::string aStr = TrimAscii(token.substr(0, dash));
    std::string bStr = TrimAscii(token.substr(dash + 1));
    if (aStr.empty() || bStr.empty() || bStr.find('-') != std::string::npos) return false;
    char *ea = nullptr, *eb = nullptr;
    long a = std::strtol(aStr.c_str(), &ea, 10);
    long b = std::strtol(bStr.c_str(), &eb, 10);
    if (ea && *ea == '\0' && eb && *eb == '\0' && a >= 1 && a <= 65535 && b >= 1 && b <= 65535 && a <= b) {
        start = static_cast<int>(a);
        end = static_cast<int>(b);
        return true;
    }
    return false;
}

CompiledWatchRule::CompiledWatchRule(const WatchRule& rule) {
    protocol_ = ToUpperAscii(TrimAscii(rule.protocol.empty() ? "ALL" : rule.protocol));
    processFilter_ = ToLowerAscii(TrimAscii(rule.processFilter));
    hostFilter_ = ToLowerAscii(TrimAscii(rule.hostFilter));

    for (const auto& tok : SplitComma(rule.ipOrCidr)) {
        CidrBlock b;
        if (CidrBlock::TryParse(tok, b)) cidrs_.push_back(b);
    }
    for (const auto& tok : SplitComma(rule.portSpec)) {
        int s = 0, e = 0;
        if (TryParsePortRange(tok, s, e)) ports_.push_back({ s, e });
    }
}

bool CompiledWatchRule::Matches(
    const std::string& destIp,
    int destPort,
    const std::string& protocol,
    const std::string& process,
    const std::string& host) const {
    if (protocol_ != "ALL" && !EqualsIgnoreCase(protocol, protocol_)) return false;
    if (!processFilter_.empty() && !ContainsIgnoreCase(process, processFilter_)) return false;
    if (!hostFilter_.empty() && !ContainsIgnoreCase(host, hostFilter_)) return false;

    if (!ports_.empty()) {
        bool matched = false;
        for (const auto& pr : ports_) {
            if (destPort >= pr.start && destPort <= pr.end) {
                matched = true;
                break;
            }
        }
        if (!matched) return false;
    }

    if (!cidrs_.empty()) {
        bool matched = false;
        for (const auto& c : cidrs_) {
            if (c.Contains(destIp)) {
                matched = true;
                break;
            }
        }
        if (!matched) return false;
    }

    return true;
}

std::pair<bool, std::string> CompiledWatchRule::Validate(const WatchRule& rule) {
    if (TrimAscii(rule.name).empty()) return { false, "规则名称不能为空。" };

    for (const auto& tok : SplitComma(rule.ipOrCidr)) {
        CidrBlock b;
        if (!CidrBlock::TryParse(tok, b)) return { false, "无效的 IP 或 CIDR 网段: " + tok };
    }
    for (const auto& tok : SplitComma(rule.portSpec)) {
        int s = 0, e = 0;
        if (!TryParsePortRange(tok, s, e)) return { false, "无效的端口或范围: " + tok + "（示例: 443 或 8000-9000）" };
    }
    return { true, {} };
}

} // namespace tl
