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
    for (unsigned char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"':  out += "\\\""; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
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

    if (IsUsableValue(ctx.process)) {
        if (ctx.process.rfind("[Hotspot] ", 0) == 0 || ctx.process.rfind("[LAN] ", 0) == 0) {
            std::string ip = ctx.process.rfind("[Hotspot] ", 0) == 0 ? ctx.process.substr(10) : ctx.process.substr(6);
            if (CompiledWatchRule::IsValidIpAddress(ip))
                return { RuleMatchKind::SrcIpCidr, NormalizeValue(RuleMatchKind::SrcIpCidr, ip) };
        } else {
            return { RuleMatchKind::ProcessName, TrimAscii(ctx.process) };
        }
    }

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

std::string ProxyRuleGenerator::BuildProcessProxyCaveat(
    ProxyKernelType /*kernel*/,
    RuleMatchKind /*kind*/,
    bool /*processProxyActive*/) {
    return {};
}

std::string ProxyRuleGenerator::Generate(
    ProxyKernelType kernel,
    RuleMatchKind kind,
    const std::string& rawValue,
    const std::string& target,
    bool processProxyActive) {
    std::string value = NormalizeValue(kind, rawValue);
    if (value.empty()) return {};

    std::string outbound = TrimAscii(target);
    if (outbound.empty()) outbound = GetPresetTargets(kernel)[0];

    std::string ruleBody;
    switch (kernel) {
        case ProxyKernelType::ClashMihomo:
            switch (kind) {
                case RuleMatchKind::DomainSuffix: ruleBody = "- DOMAIN-SUFFIX," + value + "," + outbound; break;
                case RuleMatchKind::DomainExact: ruleBody = "- DOMAIN," + value + "," + outbound; break;
                case RuleMatchKind::DomainKeyword: ruleBody = "- DOMAIN-KEYWORD," + value + "," + outbound; break;
                case RuleMatchKind::ProcessName: ruleBody = "- PROCESS-NAME," + value + "," + outbound; break;
                case RuleMatchKind::ProcessPath: ruleBody = "- PROCESS-PATH," + value + "," + outbound; break;
                case RuleMatchKind::IpCidr: ruleBody = std::string(value.find(':') != std::string::npos ? "- IP-CIDR6," : "- IP-CIDR,") + value + "," + outbound + ",no-resolve"; break;
                case RuleMatchKind::DestPort: ruleBody = "- DST-PORT," + value + "," + outbound; break;
                case RuleMatchKind::SrcIpCidr: ruleBody = "- SRC-IP-CIDR," + value + "," + outbound; break;
                case RuleMatchKind::InboundPort: ruleBody = "- IN-PORT," + value + "," + outbound; break;
            }
            break;

        case ProxyKernelType::SurgeLoon:
            switch (kind) {
                case RuleMatchKind::DomainSuffix: ruleBody = "DOMAIN-SUFFIX," + value + "," + outbound; break;
                case RuleMatchKind::DomainExact: ruleBody = "DOMAIN," + value + "," + outbound; break;
                case RuleMatchKind::DomainKeyword: ruleBody = "DOMAIN-KEYWORD," + value + "," + outbound; break;
                case RuleMatchKind::ProcessName: ruleBody = "PROCESS-NAME," + value + "," + outbound; break;
                case RuleMatchKind::ProcessPath: ruleBody = "PROCESS-NAME," + value + "," + outbound; break;
                case RuleMatchKind::IpCidr: ruleBody = std::string(value.find(':') != std::string::npos ? "IP-CIDR6," : "IP-CIDR,") + value + "," + outbound + ",no-resolve"; break;
                case RuleMatchKind::DestPort: ruleBody = "DEST-PORT," + value + "," + outbound; break;
                case RuleMatchKind::SrcIpCidr: ruleBody = "SRC-IP," + value + "," + outbound; break;
                case RuleMatchKind::InboundPort: ruleBody = {}; break;
            }
            break;

        case ProxyKernelType::SingBox: {
            std::string ev = EscapeJsonStr(value);
            std::string eo = EscapeJsonStr(outbound);
            switch (kind) {
                case RuleMatchKind::DomainSuffix: ruleBody = "{\"domain_suffix\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}"; break;
                case RuleMatchKind::DomainExact: ruleBody = "{\"domain\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}"; break;
                case RuleMatchKind::DomainKeyword: ruleBody = "{\"domain_keyword\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}"; break;
                case RuleMatchKind::ProcessName: ruleBody = "{\"process_name\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}"; break;
                case RuleMatchKind::ProcessPath: ruleBody = "{\"process_path\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}"; break;
                case RuleMatchKind::IpCidr: ruleBody = "{\"ip_cidr\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}"; break;
                case RuleMatchKind::DestPort: {
                    char* ep = nullptr;
                    long p = std::strtol(value.c_str(), &ep, 10);
                    if (ep && *ep == '\0' && p >= 1 && p <= 65535) {
                        ruleBody = "{\"port\": [" + std::to_string(p) + "], \"outbound\": \"" + eo + "\"}";
                    } else {
                        std::string rng = value;
                        size_t dash = rng.find('-');
                        if (dash != std::string::npos) rng[dash] = ':';
                        ruleBody = "{\"port_range\": [\"" + EscapeJsonStr(rng) + "\"], \"outbound\": \"" + eo + "\"}";
                    }
                    break;
                }
                case RuleMatchKind::SrcIpCidr: ruleBody = "{\"source_ip_cidr\": [\"" + ev + "\"], \"outbound\": \"" + eo + "\"}"; break;
                case RuleMatchKind::InboundPort: ruleBody = "{\"inbound\": [\"in-" + ev + "\"], \"outbound\": \"" + eo + "\"}"; break;
            }
            break;
        }

        case ProxyKernelType::V2RayXray: {
            std::string ev = EscapeJsonStr(value);
            std::string eo = EscapeJsonStr(outbound);
            switch (kind) {
                case RuleMatchKind::DomainSuffix: ruleBody = "{\"type\": \"field\", \"domain\": [\"domain:" + ev + "\"], \"outboundTag\": \"" + eo + "\"}"; break;
                case RuleMatchKind::DomainExact: ruleBody = "{\"type\": \"field\", \"domain\": [\"full:" + ev + "\"], \"outboundTag\": \"" + eo + "\"}"; break;
                case RuleMatchKind::DomainKeyword: ruleBody = "{\"type\": \"field\", \"domain\": [\"" + ev + "\"], \"outboundTag\": \"" + eo + "\"}"; break;
                case RuleMatchKind::IpCidr: ruleBody = "{\"type\": \"field\", \"ip\": [\"" + ev + "\"], \"outboundTag\": \"" + eo + "\"}"; break;
                case RuleMatchKind::DestPort: ruleBody = "{\"type\": \"field\", \"port\": \"" + ev + "\", \"outboundTag\": \"" + eo + "\"}"; break;
                case RuleMatchKind::SrcIpCidr: ruleBody = "{\"type\": \"field\", \"source\": [\"" + ev + "\"], \"outboundTag\": \"" + eo + "\"}"; break;
                case RuleMatchKind::InboundPort: ruleBody = "{\"type\": \"field\", \"inboundTag\": [\"in-" + ev + "\"], \"outboundTag\": \"" + eo + "\"}"; break;
                case RuleMatchKind::ProcessName:
                case RuleMatchKind::ProcessPath:
                    ruleBody = {};
                    break;
            }
            break;
        }
    }

    if (ruleBody.empty()) return {};
    std::string caveat = BuildProcessProxyCaveat(kernel, kind, processProxyActive);
    if (!caveat.empty()) {
        if (kernel == ProxyKernelType::V2RayXray &&
            (kind == RuleMatchKind::ProcessName || kind == RuleMatchKind::ProcessPath)) {
            return caveat;
        }
        return caveat + "\n" + ruleBody;
    }
    return ruleBody;
}

} // namespace tl
