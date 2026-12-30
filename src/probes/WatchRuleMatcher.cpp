#include "WatchRuleMatcher.h"
#include "../services/Localization.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <cstdlib>
#include <cstring>

namespace tl {

ParsedIp ParsedIp::Parse(const std::string& rawIpText) {
    ParsedIp out;
    std::string ipText = TrimAscii(rawIpText);
    if (ipText.empty()) return out;
    if (ipText.size() >= 2 && ipText.front() == '[' && ipText.back() == ']') {
        ipText = ipText.substr(1, ipText.size() - 2);
    }
    size_t pct = ipText.find('%');
    if (pct != std::string::npos) {
        ipText.resize(pct);
    }
    IN_ADDR v4{};
    if (inet_pton(AF_INET, ipText.c_str(), &v4) == 1) {
        out.valid = true;
        out.isIpv6 = false;
        std::memcpy(out.bytes.data(), &v4, 4);
        return out;
    }
    IN6_ADDR v6{};
    if (inet_pton(AF_INET6, ipText.c_str(), &v6) == 1) {
        static constexpr uint8_t kV4MappedPrefix[12] = { 0,0,0,0,0,0,0,0,0,0,0xFF,0xFF };
        if (std::memcmp(v6.u.Byte, kV4MappedPrefix, 12) == 0) {
            out.valid = true;
            out.isIpv6 = false;
            std::memcpy(out.bytes.data(), v6.u.Byte + 12, 4);
            return out;
        }
        out.valid = true;
        out.isIpv6 = true;
        std::memcpy(out.bytes.data(), &v6, 16);
        return out;
    }
    return out;
}

bool CompiledWatchRule::IsValidIpAddress(const std::string& text, bool* outIsIpv6) {
    std::string t = TrimAscii(text);
    if (t.empty()) return false;
    ParsedIp p = ParsedIp::Parse(t);
    if (p.valid && outIsIpv6) *outIsIpv6 = p.isIpv6;
    return p.valid;
}

std::string CompiledWatchRule::LocalizedDisplayName(const WatchRule& rule) {
    if (rule.id.rfind("default-", 0) == 0) {
        std::string key = "Preset." + rule.id;
        std::string loc = Localization::T(key);
        if (loc != key) {
            // 若用户未改写默认名则采用本地化展示；若已自定义改名则尊重用户输入
            for (const auto& def : AppConfig::DefaultPresetWatchRules()) {
                if (def.id == rule.id && (rule.name.empty() || rule.name == def.name)) {
                    return loc;
                }
            }
        }
    }
    return rule.name;
}

bool CompiledWatchRule::CidrBlock::TryParse(const std::string& text, CidrBlock& out) {
    out = {};
    std::string t = TrimAscii(text);
    if (t.empty()) return false;

    size_t slash = t.find('/');
    std::string ipPart = slash == std::string::npos ? t : TrimAscii(t.substr(0, slash));
    std::string prefixPart = slash == std::string::npos ? "" : TrimAscii(t.substr(slash + 1));

    ParsedIp parsed = ParsedIp::Parse(ipPart);
    if (!parsed.valid) return false;
    out.isIpv6 = parsed.isIpv6;
    out.bytes = parsed.bytes;
    int maxBits = parsed.isIpv6 ? 128 : 32;

    if (slash == std::string::npos) {
        out.prefixLength = maxBits;
        return true;
    }
    if (prefixPart.empty() || prefixPart.find('/') != std::string::npos) return false;
    for (unsigned char ch : prefixPart) {
        if (!std::isdigit(ch)) return false;
    }
    char* end = nullptr;
    long p = std::strtol(prefixPart.c_str(), &end, 10);
    if (!end || *end != '\0' || p < 0 || p > maxBits) return false;
    out.prefixLength = static_cast<int>(p);
    return true;
}

bool CompiledWatchRule::CidrBlock::Contains(const ParsedIp& ip) const {
    if (!ip.valid || ip.isIpv6 != isIpv6) return false;
    int fullBytes = prefixLength / 8;
    int remBits = prefixLength % 8;
    for (int i = 0; i < fullBytes; ++i) {
        if (bytes[i] != ip.bytes[i]) return false;
    }
    if (remBits > 0) {
        uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - remBits));
        if ((bytes[fullBytes] & mask) != (ip.bytes[fullBytes] & mask)) return false;
    }
    return true;
}

std::vector<std::string> CompiledWatchRule::SplitComma(const std::string& spec) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start < spec.size()) {
        size_t comma = spec.find(',', start);
        std::string item = TrimAscii(comma == std::string::npos
            ? std::string_view(spec).substr(start)
            : std::string_view(spec).substr(start, comma - start));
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
    std::string protoTrim = TrimAscii(rule.protocol);
    protocol_ = protoTrim.empty() ? "ALL" : ToUpperAscii(protoTrim);
    for (const auto& t : SplitComma(rule.processFilter)) processFilters_.push_back(ToLowerAscii(t));
    for (const auto& t : SplitComma(rule.hostFilter)) hostFilters_.push_back(ToLowerAscii(t));
    for (const auto& t : SplitComma(rule.outboundFilter)) outboundFilters_.push_back(ToLowerAscii(t));
    for (const auto& t : SplitComma(rule.excludeProcessFilter)) excludeProcessFilters_.push_back(ToLowerAscii(t));
    for (const auto& t : SplitComma(rule.excludeHostFilter)) excludeHostFilters_.push_back(ToLowerAscii(t));

    auto cidrToks = SplitComma(rule.ipOrCidr);
    for (const auto& tok : cidrToks) {
        CidrBlock b;
        if (CidrBlock::TryParse(tok, b)) {
            cidrs_.push_back(b);
        } else {
            invalidFilter_ = true;
        }
    }

    auto portToks = SplitComma(rule.portSpec);
    for (const auto& tok : portToks) {
        int s = 0, e = 0;
        if (TryParsePortRange(tok, s, e)) {
            ports_.push_back({ s, e });
        } else {
            invalidFilter_ = true;
        }
    }
}

bool CompiledWatchRule::Matches(
    const std::string& destIp,
    int destPort,
    const std::string& protocol,
    const std::string& process,
    const std::string& host,
    const std::string& outbound) const {
    ParsedIp parsed;
    if (!cidrs_.empty()) {
        parsed = ParsedIp::Parse(destIp);
    }
    return MatchesParsed(parsed, destPort, protocol, process, host, outbound);
}

bool CompiledWatchRule::MatchesParsed(
    const ParsedIp& parsedIp,
    int destPort,
    const std::string& protocol,
    const std::string& process,
    const std::string& host,
    const std::string& outbound) const {
    if (invalidFilter_) return false;
    if (protocol_ != "ALL" && !EqualsIgnoreCase(protocol, protocol_)) return false;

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

    if (!processFilters_.empty()) {
        bool matched = false;
        for (const auto& pf : processFilters_) {
            if (ContainsIgnoreCase(process, pf)) { matched = true; break; }
        }
        if (!matched) return false;
    }

    if (!hostFilters_.empty()) {
        bool matched = false;
        for (const auto& hf : hostFilters_) {
            if (ContainsIgnoreCase(host, hf)) { matched = true; break; }
        }
        if (!matched) return false;
    }

    if (!outboundFilters_.empty()) {
        bool matched = false;
        for (const auto& obf : outboundFilters_) {
            if (ContainsIgnoreCase(outbound, obf)) { matched = true; break; }
        }
        if (!matched) return false;
    }

    for (const auto& exP : excludeProcessFilters_) {
        if (ContainsIgnoreCase(process, exP)) return false;
    }

    for (const auto& exH : excludeHostFilters_) {
        if (ContainsIgnoreCase(host, exH)) return false;
    }

    if (!cidrs_.empty()) {
        bool matched = false;
        for (const auto& c : cidrs_) {
            if (c.Contains(parsedIp)) {
                matched = true;
                break;
            }
        }
        if (!matched) return false;
    }

    return true;
}

std::pair<bool, std::string> CompiledWatchRule::Validate(const WatchRule& rule) {
    if (TrimAscii(rule.name).empty()) {
        return { false, Localization::T("Watch.Validate.EmptyName") };
    }
    std::string proto = ToUpperAscii(TrimAscii(rule.protocol));
    if (!proto.empty() && proto != "ALL" && proto != "TCP" && proto != "UDP") {
        bool isEn = EqualsIgnoreCase(Localization::CurrentLanguage(), "en-US");
        return { false, isEn ? ("Invalid protocol: " + proto) : ("无效协议：" + proto) };
    }
    for (const auto& tok : SplitComma(rule.ipOrCidr)) {
        CidrBlock b;
        if (!CidrBlock::TryParse(tok, b)) {
            return { false, Localization::F1("Watch.Validate.BadCidr", tok) };
        }
    }
    for (const auto& tok : SplitComma(rule.portSpec)) {
        int s = 0, e = 0;
        if (!TryParsePortRange(tok, s, e)) {
            return { false, Localization::F1("Watch.Validate.BadPort", tok) };
        }
    }
    return { true, {} };
}

} // namespace tl
