#pragma once

#include "../common/Types.h"
#include <array>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace tl {

struct ParsedIp {
    bool valid = false;
    bool isIpv6 = false;
    std::array<uint8_t, 16> bytes{};

    static ParsedIp Parse(const std::string& ipText);
};

class CompiledWatchRule {
public:
    explicit CompiledWatchRule(const WatchRule& rule);

    bool Matches(
        const std::string& destIp,
        int destPort,
        const std::string& protocol,
        const std::string& process,
        const std::string& host,
        const std::string& outbound = {}) const;

    // 预解析 IP 快速路径（避免 1 条流匹配多条规则时重复调用 inet_pton）
    bool MatchesParsed(
        const ParsedIp& parsedIp,
        int destPort,
        const std::string& protocol,
        const std::string& process,
        const std::string& host,
        const std::string& outbound = {}) const;

    static std::pair<bool, std::string> Validate(const WatchRule& rule);
    static bool IsValidIpAddress(const std::string& text, bool* outIsIpv6 = nullptr);
    static std::string LocalizedDisplayName(const WatchRule& rule);

private:
    struct CidrBlock {
        bool isIpv6 = false;
        std::array<uint8_t, 16> bytes{};
        int prefixLength = 0;

        static bool TryParse(const std::string& text, CidrBlock& out);
        bool Contains(const ParsedIp& ip) const;
    };

    struct PortRange {
        int start = 0;
        int end = 0;
    };

    std::vector<CidrBlock> cidrs_;
    std::vector<PortRange> ports_;
    std::string protocol_;
    std::vector<std::string> processFilters_;
    std::vector<std::string> hostFilters_;
    std::vector<std::string> outboundFilters_;
    std::vector<std::string> excludeProcessFilters_;
    std::vector<std::string> excludeHostFilters_;
    bool invalidFilter_ = false;

    static bool TryParsePortRange(const std::string& token, int& start, int& end);
    static std::vector<std::string> SplitComma(const std::string& spec);
};

} // namespace tl
