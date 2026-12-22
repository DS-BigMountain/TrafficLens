#pragma once

#include <string>
#include <utility>
#include <vector>

namespace tl {

enum class ProxyKernelType : int {
    ClashMihomo = 0,
    SingBox = 1,
    SurgeLoon = 2,
    V2RayXray = 3
};

enum class RuleMatchKind : int {
    DomainSuffix = 0,
    DomainExact = 1,
    DomainKeyword = 2,
    ProcessName = 3,
    ProcessPath = 4,
    IpCidr = 5,
    DestPort = 6,
    SrcIpCidr = 7,
    InboundPort = 8
};

struct RuleCandidateContext {
    std::string process;
    std::string processPath;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string sourceIp;
    int inboundPort = 0;
};

class ProxyRuleGenerator {
public:
    static std::vector<std::string> GetPresetTargets(ProxyKernelType kernel);
    static std::string ExtractRootDomain(const std::string& host);
    static std::string GeneralizeIpToSubnet(const std::string& ip);
    static std::string NormalizeValue(RuleMatchKind kind, const std::string& raw);
    static std::pair<RuleMatchKind, std::string> InferDefaultRule(
        const RuleCandidateContext& ctx,
        const std::string& preferredDimension = {});
    static bool CanBuildRule(
        const RuleCandidateContext& ctx,
        const std::string& preferredDimension = {});
    static std::string Generate(
        ProxyKernelType kernel,
        RuleMatchKind kind,
        const std::string& rawValue,
        const std::string& target,
        bool processProxyActive = false);
    static std::string BuildProcessProxyCaveat(
        ProxyKernelType kernel,
        RuleMatchKind kind,
        bool processProxyActive);
    static bool IsUsableValue(const std::string& value);
};

} // namespace tl
