#pragma once

#include "../common/Types.h"
#include <array>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace tl {

class CompiledWatchRule {
public:
    explicit CompiledWatchRule(const WatchRule& rule);

    bool Matches(
        const std::string& destIp,
        int destPort,
        const std::string& protocol,
        const std::string& process,
        const std::string& host) const;

    static std::pair<bool, std::string> Validate(const WatchRule& rule);
    static bool IsValidIpAddress(const std::string& text, bool* outIsIpv6 = nullptr);

private:
    struct CidrBlock {
        bool isIpv6 = false;
        std::array<uint8_t, 16> bytes{};
        int prefixLength = 0;

        static bool TryParse(const std::string& text, CidrBlock& out);
        bool Contains(const std::string& ipText) const;
    };

    struct PortRange {
        int start = 0;
        int end = 0;
    };

    std::vector<CidrBlock> cidrs_;
    std::vector<PortRange> ports_;
    std::string protocol_;
    std::string processFilter_;
    std::string hostFilter_;

    static bool TryParsePortRange(const std::string& token, int& start, int& end);
    static std::vector<std::string> SplitComma(const std::string& spec);
};

} // namespace tl
