#include "ProxyRuleGenerator.h"
#include "../common/Types.h"
#include "../probes/WatchRuleMatcher.h"
#include <cstdlib>

namespace tl {

namespace {

std::string EscapeJsonStr(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else out.push_back(c);
    }
    return out;
}

} // namespace

std::vector<std::string> ProxyRuleGenerator::GetPresetTargets(ProxyKernelType kernel) {
    switch (kernel) {
        case ProxyKernelType::ClashMihomo: return { "DIRECT", "REJECT", "REJECT-DROP", "PASS", "PROXY" };
        case ProxyKernelType::SingBox: return { "direct", "block", "proxy" };
        case ProxyKernelType::SurgeLoon: return { "DIRECT", "REJECT", "REJECT-TINYGIF", "PROXY" };
        case ProxyKernelType::V2RayXray: return { "direct", "block", "proxy" };
        default: return { "DIRECT", "REJECT", "PROXY" };
    }
}

bool ProxyRuleGenerator::IsUsableValue(const std::string& value) {
    std::string t = TrimAscii(value);
    return !t.empty() && t[0] != '<';
}

std::string ProxyRuleGenerator::NormalizeValue(RuleMatchKind kind, const std::string& raw) {
    std::string v = TrimAscii(raw);
    if (v.empty()) return {};

    if (kind == RuleMatchKind::IpCidr) {
        if (v.find('/') != std::string::npos) return v;
        bool isV6 = false;
        if (CompiledWatchRule::IsValidIpAddress(v, &isV6)) {
            return isV6 ? (v + "/128") : (v + "/32");
        }
    } else if (kind == RuleMatchKind::DestPort) {
        size_t slash = v.find_last_of('/');
        if (slash != std::string::npos && slash + 1 < v.size()) {
            v = v.substr(slash + 1);
        }
    }
    return v;
}

std::pair<RuleMatchKind, std::string> ProxyRuleGenerator::InferDefaultRule(
    const RuleCandidateContext& ctx,
    const std::string& preferredDimension) {
    if (preferredDimension == "process" && IsUsableValue(ctx.process))
        return { RuleMatchKind::ProcessName, TrimAscii(ctx.process) };

    if (preferredDimension == "dest_ip" && IsUsableValue(ctx.destIp))
        return { RuleMatchKind::IpCidr, NormalizeValue(RuleMatchKind::IpCidr, ctx.destIp) };

    if (preferredDimension == "dest_port" && ctx.destPort > 0)
        return { RuleMatchKind::DestPort, std::to_string(ctx.destPort) };

    if (IsUsableValue(ctx.host)) {
        std::string h = TrimAscii(ctx.host);
        if (CompiledWatchRule::IsValidIpAddress(h))
            return { RuleMatchKind::IpCidr, NormalizeValue(RuleMatchKind::IpCidr, h) };
        return { RuleMatchKind::DomainSuffix, h };
    }

    if (IsUsableValue(ctx.destIp))
        return { RuleMatchKind::IpCidr, NormalizeValue(RuleMatchKind::IpCidr, ctx.destIp) };

    if (IsUsableValue(ctx.process))
        return { RuleMatchKind::ProcessName, TrimAscii(ctx.process) };

    if (ctx.destPort > 0)
        return { RuleMatchKind::DestPort, std::to_string(ctx.destPort) };

    return { RuleMatchKind::DomainSuffix, {} };
}

std::string ProxyRuleGenerator::Generate(
    ProxyKernelType kernel,
    RuleMatchKind kind,
    const std::string& rawValue,
    const std::string& target) {
    std::string value = NormalizeValue(kind, rawValue);
    if (value.empty()) return {};

    std::string outbound = TrimAscii(target);
    if (outbound.empty()) outbound = GetPresetTargets(kernel)[0];

    switch (kernel) {
        case ProxyKernelType::ClashMihomo:
            switch (kind) {
                case RuleMatchKind::DomainSuffix: return "- DOMAIN-SUFFIX," + value + "," + outbound;
                case RuleMatchKind::DomainExact: return "- DOMAIN," + value + "," + outbound;
                case RuleMatchKind::DomainKeyword: return "- DOMAIN-KEYWORD," + value + "," + outbound;
                case RuleMatchKind::ProcessName: return "- PROCESS-NAME," + value + "," + outbound;
                case RuleMatchKind::IpCidr: return std::string(value.find(':') != std::string::npos ? "- IP-CIDR6," : "- IP-CIDR,") + value + "," + outbound + ",no-resolve";
                case RuleMatchKind::DestPort: return "- DST-PORT," + value + "," + outbound;
            }
            break;

        case ProxyKernelType::SurgeLoon:
            switch (kind) {
                case RuleMatchKind::DomainSuffix: return "DOMAIN-SUFFIX," + value + "," + outbound;
                case RuleMatchKind::DomainExact: return "DOMAIN," + value + "," + outbound;
                case RuleMatchKind::DomainKeyword: return "DOMAIN-KEYWORD," + value + "," + outbound;
                case RuleMatchKind::ProcessName: return "PROCESS-NAME," + value + "," + outbound;
                case RuleMatchKind::IpCidr: return std::string(value.find(':') != std::string::npos ? "IP-CIDR6," : "IP-CIDR,") + value + "," + outbound + ",no-resolve";
                case RuleMatchKind::DestPort: return "DEST-PORT," + value + "," + outbound;
            }
            break;

        case ProxyKernelType::SingBox: {
            std::string ev = EscapeJsonStr(value);
            std::string eo = EscapeJsonStr(outbound);
            switch (kind) {
                case RuleMatchKind::DomainSuffix: return "{\"domain_suffix\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}";
                case RuleMatchKind::DomainExact: return "{\"domain\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}";
                case RuleMatchKind::DomainKeyword: return "{\"domain_keyword\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}";
                case RuleMatchKind::ProcessName: return "{\"process_name\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}";
                case RuleMatchKind::IpCidr: return "{\"ip_cidr\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}";
                case RuleMatchKind::DestPort: {
                    char* ep = nullptr;
                    long p = std::strtol(value.c_str(), &ep, 10);
                    if (ep && *ep == '\0' && p > 0)
                        return "{\"port\": [" + std::to_string(p) + "], \"outbound\": \"" + eo + "\"}";
                    return "{\"port_range\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}";
                }
            }
            break;
        }

        case ProxyKernelType::V2RayXray: {
            std::string ev = EscapeJsonStr(value);
            std::string eo = EscapeJsonStr(outbound);
            switch (kind) {
                case RuleMatchKind::DomainSuffix: return "{\"type\": \"field\", \"domain\": [\"domain:" + ev + "\"], \"outboundTag\": \"" + eo + "\"}";
                case RuleMatchKind::DomainExact: return "{\"type\": \"field\", \"domain\": [\"full:" + ev + "\"], \"outboundTag\": \"" + eo + "\"}";
                case RuleMatchKind::DomainKeyword: return "{\"type\": \"field\", \"domain\": [\"" + ev + "\"], \"outboundTag\": \"" + eo + "\"}";
                case RuleMatchKind::IpCidr: return "{\"type\": \"field\", \"ip\": [\"" + ev + "\"], \"outboundTag\": \"" + eo + "\"}";
                case RuleMatchKind::DestPort: return "{\"type\": \"field\", \"port\": \"" + ev + "\", \"outboundTag\": \"" + eo + "\"}";
                case RuleMatchKind::ProcessName: return "// V2Ray / Xray routing does not match process names (" + ev + "); use domain or IP rules.";
            }
            break;
        }
    }
    return {};
}

} // namespace tl
