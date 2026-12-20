#include "ProxyRuleGenerator.h"
#include "../common/Types.h"
#include "../probes/WatchRuleMatcher.h"
#include <cstdlib>
#include <unordered_set>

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

bool IsCommonSecondLevelTld(const std::string& tail2) {
    static const std::unordered_set<std::string> kMultiTlds = {
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
        "com.hk", "org.hk", "edu.hk",
        "com.tw", "org.tw", "edu.tw", "net.tw",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
        "com.au", "net.au", "org.au", "co.kr", "com.sg", "com.br", "co.in"
    };
    return kMultiTlds.count(tail2) > 0;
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

std::string ProxyRuleGenerator::ExtractRootDomain(const std::string& host) {
    std::string h = ToLowerAscii(TrimAscii(host));
    while (!h.empty() && h.back() == '.') h.pop_back();
    if (h.empty() || CompiledWatchRule::IsValidIpAddress(h)) return h;

    std::vector<std::string> labels;
    size_t start = 0;
    while (start < h.size()) {
        size_t dot = h.find('.', start);
        if (dot == std::string::npos) {
            labels.push_back(h.substr(start));
            break;
        }
        labels.push_back(h.substr(start, dot - start));
        start = dot + 1;
    }
    if (labels.size() <= 2) return h;

    std::string tail2 = labels[labels.size() - 2] + "." + labels[labels.size() - 1];
    if (IsCommonSecondLevelTld(tail2) && labels.size() >= 3) {
        return labels[labels.size() - 3] + "." + tail2;
    }
    return tail2;
}

std::string ProxyRuleGenerator::GeneralizeIpToSubnet(const std::string& ip) {
    std::string v = TrimAscii(ip);
    if (v.find('/') != std::string::npos) return v;
    bool isV6 = false;
    if (!CompiledWatchRule::IsValidIpAddress(v, &isV6)) return v;
    if (!isV6) {
        size_t lastDot = v.rfind('.');
        if (lastDot != std::string::npos) {
            return v.substr(0, lastDot) + ".0/24";
        }
        return v + "/32";
    }
    return v + "/128";
}

std::string ProxyRuleGenerator::NormalizeValue(RuleMatchKind kind, const std::string& raw) {
    std::string v = TrimAscii(raw);
    if (v.empty()) return {};

    if (kind == RuleMatchKind::IpCidr || kind == RuleMatchKind::SrcIpCidr) {
        if (v.find('/') != std::string::npos) return v;
        bool isV6 = false;
        if (CompiledWatchRule::IsValidIpAddress(v, &isV6)) {
            return isV6 ? (v + "/128") : (v + "/32");
        }
    } else if (kind == RuleMatchKind::DestPort || kind == RuleMatchKind::InboundPort) {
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
    // 出站节点与命中规则名属于路由结果或审计标签，不作为代理分流规则的匹配条件
    if (preferredDimension == "outbound" || preferredDimension == "rule") {
        return { RuleMatchKind::DomainSuffix, {} };
    }

    if (preferredDimension == "client") {
        if (IsUsableValue(ctx.sourceIp) && ctx.sourceIp != "127.0.0.1" && ctx.sourceIp != "::1" &&
            CompiledWatchRule::IsValidIpAddress(ctx.sourceIp)) {
            return { RuleMatchKind::SrcIpCidr, NormalizeValue(RuleMatchKind::SrcIpCidr, ctx.sourceIp) };
        }
        return { RuleMatchKind::SrcIpCidr, {} };
    }

    if (preferredDimension == "process") {
        if (!IsUsableValue(ctx.process)) return { RuleMatchKind::ProcessName, {} };
        if (ctx.process.rfind("[Hotspot] ", 0) == 0 || ctx.process.rfind("[LAN] ", 0) == 0) {
            std::string ip = ctx.process.rfind("[Hotspot] ", 0) == 0 ? ctx.process.substr(10) : ctx.process.substr(6);
            if (CompiledWatchRule::IsValidIpAddress(ip))
                return { RuleMatchKind::SrcIpCidr, NormalizeValue(RuleMatchKind::SrcIpCidr, ip) };
            return { RuleMatchKind::SrcIpCidr, {} };
        }
        return { RuleMatchKind::ProcessName, TrimAscii(ctx.process) };
    }

    if (preferredDimension == "host") {
        if (IsUsableValue(ctx.host)) {
            std::string h = TrimAscii(ctx.host);
            if (CompiledWatchRule::IsValidIpAddress(h))
                return { RuleMatchKind::IpCidr, NormalizeValue(RuleMatchKind::IpCidr, h) };
            return { RuleMatchKind::DomainSuffix, h };
        }
        if (IsUsableValue(ctx.destIp)) {
            return { RuleMatchKind::IpCidr, NormalizeValue(RuleMatchKind::IpCidr, ctx.destIp) };
        }
        return { RuleMatchKind::DomainSuffix, {} };
    }

    if (preferredDimension == "dest_ip") {
        if (IsUsableValue(ctx.destIp))
            return { RuleMatchKind::IpCidr, NormalizeValue(RuleMatchKind::IpCidr, ctx.destIp) };
        return { RuleMatchKind::IpCidr, {} };
    }

    if (preferredDimension == "dest_port") {
        if (ctx.destPort > 0)
            return { RuleMatchKind::DestPort, std::to_string(ctx.destPort) };
        return { RuleMatchKind::DestPort, {} };
    }

    if (IsUsableValue(ctx.host)) {
        std::string h = TrimAscii(ctx.host);
        if (CompiledWatchRule::IsValidIpAddress(h))
            return { RuleMatchKind::IpCidr, NormalizeValue(RuleMatchKind::IpCidr, h) };
        return { RuleMatchKind::DomainSuffix, h };
    }

    if (IsUsableValue(ctx.destIp))
        return { RuleMatchKind::IpCidr, NormalizeValue(RuleMatchKind::IpCidr, ctx.destIp) };

    if (IsUsableValue(ctx.sourceIp) && ctx.sourceIp != "127.0.0.1" && ctx.sourceIp != "::1")
        return { RuleMatchKind::SrcIpCidr, NormalizeValue(RuleMatchKind::SrcIpCidr, ctx.sourceIp) };

    if (IsUsableValue(ctx.process))
        return { RuleMatchKind::ProcessName, TrimAscii(ctx.process) };

    if (ctx.destPort > 0)
        return { RuleMatchKind::DestPort, std::to_string(ctx.destPort) };

    if (ctx.inboundPort > 0)
        return { RuleMatchKind::InboundPort, std::to_string(ctx.inboundPort) };

    return { RuleMatchKind::DomainSuffix, {} };
}

bool ProxyRuleGenerator::CanBuildRule(
    const RuleCandidateContext& ctx,
    const std::string& preferredDimension) {
    return !InferDefaultRule(ctx, preferredDimension).second.empty();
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
                case RuleMatchKind::ProcessPath: return "- PROCESS-PATH," + value + "," + outbound;
                case RuleMatchKind::IpCidr: return std::string(value.find(':') != std::string::npos ? "- IP-CIDR6," : "- IP-CIDR,") + value + "," + outbound + ",no-resolve";
                case RuleMatchKind::DestPort: return "- DST-PORT," + value + "," + outbound;
                case RuleMatchKind::SrcIpCidr: return "- SRC-IP-CIDR," + value + "," + outbound;
                case RuleMatchKind::InboundPort: return "- IN-PORT," + value + "," + outbound;
            }
            break;

        case ProxyKernelType::SurgeLoon:
            switch (kind) {
                case RuleMatchKind::DomainSuffix: return "DOMAIN-SUFFIX," + value + "," + outbound;
                case RuleMatchKind::DomainExact: return "DOMAIN," + value + "," + outbound;
                case RuleMatchKind::DomainKeyword: return "DOMAIN-KEYWORD," + value + "," + outbound;
                case RuleMatchKind::ProcessName: return "PROCESS-NAME," + value + "," + outbound;
                case RuleMatchKind::ProcessPath: return "PROCESS-NAME," + value + "," + outbound;
                case RuleMatchKind::IpCidr: return std::string(value.find(':') != std::string::npos ? "IP-CIDR6," : "IP-CIDR,") + value + "," + outbound + ",no-resolve";
                case RuleMatchKind::DestPort: return "DEST-PORT," + value + "," + outbound;
                case RuleMatchKind::SrcIpCidr: return "SRC-IP," + value + "," + outbound;
                case RuleMatchKind::InboundPort: return "IN-PORT," + value + "," + outbound;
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
                case RuleMatchKind::ProcessPath: return "{\"process_path\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}";
                case RuleMatchKind::IpCidr: return "{\"ip_cidr\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}";
                case RuleMatchKind::DestPort: {
                    char* ep = nullptr;
                    long p = std::strtol(value.c_str(), &ep, 10);
                    if (ep && *ep == '\0' && p > 0)
                        return "{\"port\": [" + std::to_string(p) + "], \"outbound\": \"" + eo + "\"}";
                    return "{\"port_range\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}";
                }
                case RuleMatchKind::SrcIpCidr: return "{\"source_ip_cidr\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}";
                case RuleMatchKind::InboundPort: return "{\"inbound\": [\"in-" + ev + "\"], \"outbound\": \"" + eo + "\"}";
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
                case RuleMatchKind::SrcIpCidr: return "{\"type\": \"field\", \"source\": [\"" + ev + "\"], \"outboundTag\": \"" + eo + "\"}";
                case RuleMatchKind::InboundPort: return "{\"type\": \"field\", \"inboundTag\": [\"in-" + ev + "\"], \"outboundTag\": \"" + eo + "\"}";
                case RuleMatchKind::ProcessName:
                case RuleMatchKind::ProcessPath:
                    return "// V2Ray / Xray routing does not match process names/paths (" + ev + "); use domain or IP rules.";
            }
            break;
        }
    }
    return {};
}

} // namespace tl
