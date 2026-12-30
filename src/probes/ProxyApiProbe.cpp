#include "ProxyApiProbe.h"
#include "WsClient.h"
#include "../common/Json.h"
#include "../core/Logger.h"
#include "../services/LanDeviceService.h"
#include "../services/Localization.h"
#include "../services/ProcessPathService.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <set>
#include <unordered_set>
#include <vector>

namespace tl {

namespace {

bool IsRejectTarget(const std::string& outbound) {
    return EqualsIgnoreCase(outbound, "REJECT") || EqualsIgnoreCase(outbound, "REJECT-DROP");
}

bool IsDirectTarget(const std::string& outbound) {
    return EqualsIgnoreCase(outbound, "DIRECT") || EqualsIgnoreCase(outbound, "PASS");
}

std::string GetJsonStr(const JsonValue& obj, std::string_view key) {
    const JsonValue* v = obj.Find(key);
    if (!v) return {};
    return TrimAscii(v->AsString());
}

struct ConnMeta {
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    int srcPort = 0;
    std::string sourceIp;
    std::string inboundIp;
    int inboundPort = 0;
    std::string inboundType;
    std::string inboundName;
    int clientKind = 0; // 0=Local, 1=Hotspot, 2=Lan
    std::string protocol;
    std::string rule;
    std::string outbound;
    std::string chainSummary;
    int64_t startedEpochSec = 0;
};

int64_t ParseIsoUtcToEpoch(const std::string& iso) {
    if (iso.size() < 19) return 0;
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0;
    if (sscanf_s(iso.c_str(), "%d-%d-%dT%d:%d:%d", &y, &mo, &d, &h, &mi, &s) != 6) return 0;
    SYSTEMTIME st{};
    st.wYear = static_cast<WORD>(y);
    st.wMonth = static_cast<WORD>(mo);
    st.wDay = static_cast<WORD>(d);
    st.wHour = static_cast<WORD>(h);
    st.wMinute = static_cast<WORD>(mi);
    st.wSecond = static_cast<WORD>(s);

    // 简单处理结尾 Z 或 ±HH:MM 时区偏移
    int tzOffsetSec = 0;
    size_t tzPos = iso.find_first_of("+-Z", 19);
    if (tzPos != std::string::npos && (iso[tzPos] == '+' || iso[tzPos] == '-')) {
        int tzh = 0, tzm = 0;
        if (sscanf_s(iso.c_str() + tzPos + 1, "%d:%d", &tzh, &tzm) == 2) {
            tzOffsetSec = (tzh * 3600 + tzm * 60) * (iso[tzPos] == '+' ? 1 : -1);
        }
    }
    FILETIME ft{};
    if (!SystemTimeToFileTime(&st, &ft)) return 0;
    return FileTimeToUnixSeconds(ft) - tzOffsetSec;
}

ConnMeta ExtractMeta(const JsonValue& item) {
    ConnMeta m;
    m.outbound = "<unknown>";
    if (const auto* chains = item.Find("chains"); chains && chains->IsArray() && !chains->AsArray().empty()) {
        const auto& arr = chains->AsArray();
        std::string c0 = TrimAscii(arr[0].AsString());
        if (!c0.empty()) m.outbound = c0;
        for (size_t i = 0; i < arr.size(); ++i) {
            std::string seg = TrimAscii(arr[i].AsString());
            if (seg.empty()) continue;
            if (!m.chainSummary.empty()) m.chainSummary += " <- ";
            m.chainSummary += seg;
        }
    }
    if (m.chainSummary.empty()) m.chainSummary = m.outbound;

    if (IsRejectTarget(m.outbound)) m.trafficType = "REJECT";
    else if (IsDirectTarget(m.outbound)) m.trafficType = "DIRECT";
    else m.trafficType = "PROXY";

    m.process = "<system/unknown>";
    m.protocol = "TCP";
    m.startedEpochSec = ParseIsoUtcToEpoch(GetJsonStr(item, "start"));

    if (const auto* meta = item.Find("metadata"); meta && meta->IsObject()) {
        std::string procStr = GetJsonStr(*meta, "process");
        if (!procStr.empty()) m.process = std::move(procStr);

        std::string procPath = GetJsonStr(*meta, "processPath");
        if (!procPath.empty() && !m.process.empty() && m.process[0] != '<') {
            ProcessPathService::RememberProcessPath(m.process, Utf8ToWide(procPath));
        }

        m.sourceIp = LanDeviceService::NormalizeIp(GetJsonStr(*meta, "sourceIP"));
        m.inboundIp = LanDeviceService::NormalizeIp(GetJsonStr(*meta, "inboundIP"));
        std::string inPortStr = GetJsonStr(*meta, "inboundPort");
        if (!inPortStr.empty()) m.inboundPort = std::atoi(inPortStr.c_str());
        m.inboundName = GetJsonStr(*meta, "inboundName");
        std::string typeStr = GetJsonStr(*meta, "type");
        if (!typeStr.empty()) m.inboundType = std::move(typeStr);
        else if (!m.inboundName.empty()) m.inboundType = m.inboundName;

        ClientKind ckind = LanDeviceService::ClassifyClient(m.sourceIp);
        m.clientKind = static_cast<int>(ckind);
        if (ckind != ClientKind::Local && (m.process.empty() || m.process == "<system/unknown>")) {
            m.process = LanDeviceService::BuildRemoteProcessTag(m.sourceIp, ckind);
        }

        std::string sniffHost = GetJsonStr(*meta, "sniffHost");
        std::string hostStr = GetJsonStr(*meta, "host");
        m.destIp = LanDeviceService::NormalizeIp(GetJsonStr(*meta, "destinationIP"));
        if (m.destIp.empty()) m.destIp = LanDeviceService::NormalizeIp(GetJsonStr(*meta, "remoteDestination"));

        if (!sniffHost.empty()) m.host = std::move(sniffHost);
        else if (!hostStr.empty()) m.host = std::move(hostStr);
        else m.host = m.destIp;

        std::string portStr = GetJsonStr(*meta, "destinationPort");
        if (!portStr.empty()) m.destPort = std::atoi(portStr.c_str());

        std::string srcPortStr = GetJsonStr(*meta, "sourcePort");
        if (!srcPortStr.empty()) m.srcPort = std::atoi(srcPortStr.c_str());

        std::string netStr = GetJsonStr(*meta, "network");
        if (!netStr.empty()) m.protocol = ToUpperAscii(netStr);
    }

    if (m.destIp.empty()) m.destIp = m.host;
    if (m.host.empty()) m.host = "<unknown>";

    std::string ruleName = GetJsonStr(item, "rule");
    std::string rulePayload = GetJsonStr(item, "rulePayload");
    if (ruleName.empty()) {
        m.rule = "<none>";
    } else if (rulePayload.empty()) {
        m.rule = std::move(ruleName);
    } else {
        m.rule = ruleName + "(" + rulePayload + ")";
    }

    return m;
}

bool MatchesKnownProxyPipe(const std::string& name) {
    static constexpr const char* kPrefixes[] = {
        "verge-mihomo-",
        "mihomo-party-",
        "clash-nyanpasu-",
        "flclash-",
        "clash-meta-",
        "mihomo-"
    };
    std::string low = ToLowerAscii(name);
    for (const char* p : kPrefixes) {
        if (low.rfind(p, 0) == 0) return true;
    }
    return false;
}

std::string ExtractCoreVersionFromJson(const std::string& body) {
    JsonValue doc;
    if (JsonValue::Parse(body, doc) && doc.IsObject()) {
        if (auto* v = doc.Find("version")) {
            std::string s = TrimAscii(v->AsString());
            if (!s.empty()) return s;
        }
    }
    return "unknown";
}

bool IsWildcardBindAddress(const std::string& addr) {
    std::string a = TrimAscii(addr);
    return a.empty() || a == "*" || a == "0.0.0.0" || a == "::" || a == "[::]";
}

bool IsLoopbackHostText(const std::string& host) {
    std::string h = ToLowerAscii(TrimAscii(host));
    if (h.size() >= 2 && h.front() == '[' && h.back() == ']') {
        h = h.substr(1, h.size() - 2);
    }
    if (h.empty() || h == "localhost" || h == "::1") return true;
    return h.rfind("127.", 0) == 0;
}

std::string StripIpBrackets(const std::string& s) {
    std::string t = TrimAscii(s);
    if (t.size() >= 2 && t.front() == '[' && t.back() == ']') {
        return t.substr(1, t.size() - 2);
    }
    return t;
}

std::string NormalizeCoreBindAddress(const std::string& rawBind, const AppConfig& cfg) {
    std::string cleaned = StripIpBrackets(rawBind);
    if (IsWildcardBindAddress(cleaned)) {
        if (cfg.proxyEndpointMode == ProxyEndpointMode::ManualTcp) {
            std::string ctrlHost = StripIpBrackets(cfg.manualHost);
            if (!ctrlHost.empty() && !IsLoopbackHostText(ctrlHost)) {
                return ctrlHost;
            }
        }
        return "127.0.0.1";
    }
    return cleaned;
}

ClashCoreInfo ParseClashCoreInfoFromConfigsJson(const std::string& body, const AppConfig& cfg) {
    ClashCoreInfo info;
    JsonValue doc;
    if (!JsonValue::Parse(body, doc) || !doc.IsObject()) return info;

    info.apiConnected = true;
    info.snifferKnown = false;

    if (auto* v = doc.Find("mixed-port")) info.mixedPort = std::clamp(static_cast<int>(v->AsInt64(0)), 0, 65535);
    if (auto* v = doc.Find("socks-port")) info.socksPort = std::clamp(static_cast<int>(v->AsInt64(0)), 0, 65535);
    if (auto* v = doc.Find("port")) info.httpPort = std::clamp(static_cast<int>(v->AsInt64(0)), 0, 65535);

    if (auto* v = doc.Find("bind-address")) {
        info.bindAddress = TrimAscii(v->AsString());
    }
    info.bindAddress = NormalizeCoreBindAddress(info.bindAddress, cfg);

    if (auto* tun = doc.Find("tun"); tun && tun->IsObject()) {
        if (auto* en = tun->Find("enable")) info.tunEnabled = en->AsBool(false);
        if (auto* st = tun->Find("stack")) info.tunStack = TrimAscii(st->AsString());
    }

    if (auto* dns = doc.Find("dns"); dns && dns->IsObject()) {
        if (auto* dl = dns->Find("listen")) info.dnsListen = TrimAscii(dl->AsString());
    }
    if (info.dnsListen.empty()) {
        if (auto* dl = doc.Find("dns-listen")) info.dnsListen = TrimAscii(dl->AsString());
    }

    if (auto* sn = doc.Find("sniffer"); sn && sn->IsObject()) {
        info.snifferKnown = true;
        if (auto* en = sn->Find("enable", true)) info.snifferEnabled = en->AsBool(false);
        if (auto* ov = sn->Find("override-destination", true)) {
            info.snifferOverrideDestination = ov->AsBool(false);
        } else if (auto* ov2 = sn->Find("overrideDestination", true)) {
            info.snifferOverrideDestination = ov2->AsBool(false);
        }
    } else if (auto* snBool = doc.Find("sniffing")) {
        info.snifferKnown = true;
        info.snifferEnabled = snBool->AsBool(false);
        info.snifferOverrideDestination = info.snifferEnabled;
    }

    if (auto* listeners = doc.Find("listeners"); listeners && listeners->IsArray()) {
        info.listeners.reserve(listeners->AsArray().size());
        for (const auto& item : listeners->AsArray()) {
            if (!item.IsObject()) continue;
            int port = 0;
            if (auto* pv = item.Find("port")) {
                port = std::clamp(static_cast<int>(pv->AsInt64(0)), 0, 65535);
            }
            if (port <= 0) continue;
            ClashListenerInfo li;
            li.name = GetJsonStr(item, "name");
            li.type = GetJsonStr(item, "type");
            li.port = port;
            li.listen = GetJsonStr(item, "listen");
            if (auto* uv = item.Find("udp")) {
                li.udp = uv->AsBool(true);
            }
            info.listeners.push_back(std::move(li));
        }
    }

    return info;
}

std::string CurrentExecutableBasenameLower() {
    static std::string cached = []() {
        wchar_t buf[MAX_PATH]{};
        DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
        if (len == 0) return std::string("trafficlens.exe");
        std::wstring full(buf, len);
        size_t pos = full.find_last_of(L"\\/");
        std::wstring base = (pos == std::wstring::npos) ? full : full.substr(pos + 1);
        return ToLowerAscii(WideToUtf8(base));
    }();
    return cached;
}

std::string CurrentExecutableStemLower() {
    static std::string cached = []() {
        std::string base = CurrentExecutableBasenameLower();
        if (base.size() > 4 && base.compare(base.size() - 4, 4, ".exe") == 0) {
            base.resize(base.size() - 4);
        }
        return base;
    }();
    return cached;
}

bool IsValidIpLiteral(const std::string& s) {
    if (s.empty()) return false;
    IN_ADDR v4{};
    if (inet_pton(AF_INET, s.c_str(), &v4) == 1) return true;
    IN6_ADDR v6{};
    return inet_pton(AF_INET6, s.c_str(), &v6) == 1;
}

void ParseEndpointHostPort(std::string_view ep, std::string& outHost, int& outPort) {
    outHost.clear();
    outPort = 0;
    std::string trimmed = TrimAscii(ep);
    if (trimmed.empty()) return;

    if (trimmed.front() == '[') {
        size_t closePos = trimmed.find(']');
        if (closePos != std::string::npos) {
            outHost = trimmed.substr(1, closePos - 1);
            if (closePos + 1 < trimmed.size() && trimmed[closePos + 1] == ':') {
                std::string pStr = trimmed.substr(closePos + 2);
                if (!pStr.empty() && pStr.size() <= 5 && std::all_of(pStr.begin(), pStr.end(), [](unsigned char c) { return std::isdigit(c) != 0; })) {
                    outPort = std::clamp(std::atoi(pStr.c_str()), 0, 65535);
                }
            }
            return;
        }
    }

    size_t colon = trimmed.rfind(':');
    if (colon != std::string::npos && colon + 1 < trimmed.size()) {
        std::string pStr = trimmed.substr(colon + 1);
        if (pStr.size() <= 5 && std::all_of(pStr.begin(), pStr.end(), [](unsigned char c) { return std::isdigit(c) != 0; })) {
            std::string candHost = trimmed.substr(0, colon);
            // 排除裸 IPv6 地址（含多个冒号且未加方括号）被误判末段为端口
            if (candHost.find(':') == std::string::npos) {
                outHost = std::move(candHost);
                outPort = std::clamp(std::atoi(pStr.c_str()), 0, 65535);
                return;
            }
        }
    }
    outHost = std::move(trimmed);
}

void ParseLogSourceToken(std::string_view rawSrc, std::string& outIp, int& outPort, std::string& outProcess, int& outClientKind) {
    outIp.clear();
    outPort = 0;
    outProcess.clear();
    outClientKind = 0;

    std::string src = TrimAscii(rawSrc);
    if (src.empty()) {
        outIp = "127.0.0.1";
        outProcess = "<system/unknown>";
        return;
    }

    std::string epPart = src;
    if (src.back() == ')') {
        int depth = 0;
        size_t openPos = std::string::npos;
        for (size_t i = src.size(); i-- > 0;) {
            if (src[i] == ')') ++depth;
            else if (src[i] == '(') {
                --depth;
                if (depth == 0) {
                    openPos = i;
                    break;
                }
            }
        }
        if (openPos != std::string::npos) {
            outProcess = TrimAscii(std::string_view(src).substr(openPos + 1, src.size() - openPos - 2));
            epPart = TrimAscii(std::string_view(src).substr(0, openPos));
        }
    }

    std::string rawIp;
    ParseEndpointHostPort(epPart, rawIp, outPort);
    outIp = LanDeviceService::NormalizeIp(rawIp);
    if (outIp.empty()) outIp = "127.0.0.1";

    ClientKind ck = LanDeviceService::ClassifyClient(outIp);
    outClientKind = static_cast<int>(ck);
    if (ck != ClientKind::Local && (outProcess.empty() || outProcess == "<system/unknown>")) {
        outProcess = LanDeviceService::BuildRemoteProcessTag(outIp, ck);
    }
    if (outProcess.empty()) {
        outProcess = "<system/unknown>";
    }
}

std::string ExtractLeafOutboundFromLog(
    std::string_view raw,
    const std::unordered_set<std::string>* knownGroups = nullptr) {
    std::string cur = TrimAscii(raw);
    if (cur.empty()) return "<unknown>";
    if (IsDirectTarget(cur) || IsRejectTarget(cur)) return cur;

    size_t arrow = cur.rfind(" --> ");
    if (arrow != std::string::npos && arrow + 5 < cur.size()) {
        cur = TrimAscii(std::string_view(cur).substr(arrow + 5));
    }

    int unwrapCount = 0;
    while (cur.size() >= 3 && cur.back() == ']') {
        int depth = 0;
        size_t matchOpen = std::string::npos;
        for (size_t i = cur.size(); i-- > 0;) {
            if (cur[i] == ']') ++depth;
            else if (cur[i] == '[') {
                --depth;
                if (depth == 0) {
                    matchOpen = i;
                    break;
                }
            }
        }
        if (matchOpen == std::string::npos || matchOpen == 0 || cur[matchOpen - 1] == ' ') break;
        std::string inner = TrimAscii(std::string_view(cur).substr(matchOpen + 1, cur.size() - matchOpen - 2));
        if (inner.empty()) break;

        if (knownGroups && !knownGroups->empty()) {
            std::string outer = TrimAscii(std::string_view(cur).substr(0, matchOpen));
            bool outerIsGroup = knownGroups->count(outer) > 0;
            if (!outerIsGroup && inner.find('[') == std::string::npos &&
                !IsDirectTarget(inner) && !IsRejectTarget(inner)) {
                break;
            }
        } else if (unwrapCount > 0 && matchOpen <= 2 && inner.find('[') == std::string::npos &&
                   !IsDirectTarget(inner) && !IsRejectTarget(inner)) {
            break;
        }
        cur = std::move(inner);
        ++unwrapCount;
    }
    return cur.empty() ? std::string("<unknown>") : cur;
}

std::string NormalizeLogRuleText(std::string_view raw) {
    std::string r = TrimAscii(raw);
    if (r.empty()) return "<none>";
    if (r.find('(') != std::string::npos) return r;
    size_t slash = r.find('/');
    if (slash != std::string::npos && slash > 0) {
        if (slash + 1 < r.size()) return r.substr(0, slash) + "(" + r.substr(slash + 1) + ")";
        return r.substr(0, slash);
    }
    return r;
}

bool IsLocalControllerHost(std::string_view host) {
    std::string h = TrimAscii(host);
    if (h.size() >= 2 && h.front() == '[' && h.back() == ']') {
        h = h.substr(1, h.size() - 2);
    }
    return h == "127.0.0.1" || h == "::1" || EqualsIgnoreCase(h, "localhost");
}

bool ParseProxyLogPayloadImpl(
    std::string_view /*logLevel*/,
    std::string_view payload,
    ParsedProxyLogEvent& out,
    const std::unordered_set<std::string>* knownGroups);

std::string ExtractDialTargetIpFromError(std::string_view errReason) {
    static constexpr std::string_view kPrefixes[] = {
        "dial tcp ", "dial udp ", "dial tcp4 ", "dial tcp6 ", "dial udp4 ", "dial udp6 "
    };
    for (std::string_view p : kPrefixes) {
        size_t pos = errReason.find(p);
        if (pos == std::string_view::npos) continue;
        size_t start = pos + p.size();
        size_t end = start;
        while (end < errReason.size() && errReason[end] != ' ' && errReason[end] != '\t' && errReason[end] != '\r' && errReason[end] != '\n') {
            ++end;
        }
        std::string_view tok = errReason.substr(start, end - start);
        while (!tok.empty() && tok.back() == ':') tok.remove_suffix(1);
        size_t arrow = tok.find("->");
        if (arrow != std::string_view::npos && arrow + 2 < tok.size()) {
            tok = tok.substr(arrow + 2);
        }
        std::string host;
        int port = 0;
        ParseEndpointHostPort(tok, host, port);
        std::string norm = LanDeviceService::NormalizeIp(host);
        if (IsValidIpLiteral(norm)) return norm;
    }
    return {};
}

bool ParseProxyLogPayloadImpl(
    std::string_view /*logLevel*/,
    std::string_view payload,
    ParsedProxyLogEvent& out,
    const std::unordered_set<std::string>* knownGroups) {
    out = {};
    std::string trimmed = TrimAscii(payload);
    if (trimmed.size() < 12) return false;

    std::string_view rest = trimmed;
    if (rest.rfind("[TCP] ", 0) == 0) {
        out.protocol = "TCP";
        rest.remove_prefix(6);
    } else if (rest.rfind("[UDP] ", 0) == 0) {
        out.protocol = "UDP";
        rest.remove_prefix(6);
    } else {
        return false;
    }

    size_t arrowPos = rest.find(" --> ");
    if (arrowPos == std::string_view::npos) return false;

    std::string_view leftPart = rest.substr(0, arrowPos);
    std::string_view rightPart = rest.substr(arrowPos + 5);
    if (leftPart.empty() || rightPart.empty()) return false;

    if (leftPart.rfind("dial ", 0) == 0) {
        std::string_view afterDial = leftPart.substr(5);
        std::string_view outboundRaw;
        std::string_view ruleRaw;
        std::string_view srcRaw;

        size_t matchPos = afterDial.find(" (match ");
        size_t ruleOffset = 8;
        size_t openParenOffset = 1;
        if (matchPos == std::string_view::npos) {
            matchPos = afterDial.find("(match ");
            ruleOffset = 7;
            openParenOffset = 0;
        }
        if (matchPos != std::string_view::npos) {
            outboundRaw = afterDial.substr(0, matchPos);
            size_t ruleStart = matchPos + ruleOffset;
            int depth = 1;
            size_t closePos = std::string_view::npos;
            for (size_t i = matchPos + openParenOffset + 1; i < afterDial.size(); ++i) {
                if (afterDial[i] == '(') ++depth;
                else if (afterDial[i] == ')') {
                    --depth;
                    if (depth == 0) {
                        closePos = i;
                        break;
                    }
                }
            }
            if (closePos == std::string_view::npos || closePos < ruleStart) return false;
            ruleRaw = afterDial.substr(ruleStart, closePos - ruleStart);
            srcRaw = (closePos + 1 < afterDial.size()) ? afterDial.substr(closePos + 1) : std::string_view{};
        } else {
            size_t scanEnd = afterDial.size();
            if (!afterDial.empty() && afterDial.back() == ')') {
                int depth = 0;
                for (size_t i = afterDial.size(); i-- > 0;) {
                    if (afterDial[i] == ')') ++depth;
                    else if (afterDial[i] == '(') {
                        --depth;
                        if (depth == 0) {
                            scanEnd = i;
                            break;
                        }
                    }
                }
            }
            size_t sp = afterDial.rfind(' ', scanEnd > 0 ? scanEnd - 1 : 0);
            if (sp == std::string_view::npos) return false;
            outboundRaw = afterDial.substr(0, sp);
            srcRaw = afterDial.substr(sp + 1);
        }

        size_t errPos = rightPart.find(" error: ");
        std::string_view destRaw;
        if (errPos != std::string_view::npos) {
            destRaw = rightPart.substr(0, errPos);
            out.errorReason = TrimAscii(rightPart.substr(errPos + 8));
        } else {
            size_t failPos = rightPart.find(" failed: ");
            if (failPos == std::string_view::npos) return false;
            destRaw = rightPart.substr(0, failPos);
            out.errorReason = TrimAscii(rightPart.substr(failPos + 9));
        }
        if (out.errorReason.empty()) out.errorReason = "dial error";

        out.eventKind = "DIAL_ERROR";
        out.outbound = ExtractLeafOutboundFromLog(outboundRaw, knownGroups);
        out.rule = NormalizeLogRuleText(ruleRaw);
        ParseLogSourceToken(srcRaw, out.sourceIp, out.srcPort, out.process, out.clientKind);
        ParseEndpointHostPort(destRaw, out.host, out.destPort);
        if (out.host.empty()) return false;

        std::string resolvedIp = ExtractDialTargetIpFromError(out.errorReason);
        out.destIp = !resolvedIp.empty() ? std::move(resolvedIp) : out.host;
        if (IsRejectTarget(out.outbound)) out.trafficType = "REJECT";
        else if (IsDirectTarget(out.outbound)) out.trafficType = "DIRECT";
        else out.trafficType = "PROXY";
        return true;
    }

    size_t usingPos = rightPart.rfind(" using ");
    if (usingPos == std::string_view::npos) return false;

    std::string_view midPart = rightPart.substr(0, usingPos);
    std::string_view outboundRaw = rightPart.substr(usingPos + 7);
    std::string_view destRaw;
    std::string_view ruleRaw;

    size_t matchPos = midPart.find(" match ");
    if (matchPos != std::string_view::npos) {
        destRaw = midPart.substr(0, matchPos);
        ruleRaw = midPart.substr(matchPos + 7);
    } else {
        size_t noMatchPos = midPart.find(" doesn't match any rule");
        if (noMatchPos != std::string_view::npos) {
            destRaw = midPart.substr(0, noMatchPos);
            ruleRaw = "Match";
        } else {
            destRaw = midPart;
            ruleRaw = "<none>";
        }
    }

    out.outbound = ExtractLeafOutboundFromLog(outboundRaw, knownGroups);
    out.rule = NormalizeLogRuleText(ruleRaw);
    ParseLogSourceToken(leftPart, out.sourceIp, out.srcPort, out.process, out.clientKind);
    ParseEndpointHostPort(destRaw, out.host, out.destPort);
    if (out.host.empty()) return false;

    out.destIp = out.host;
    if (IsRejectTarget(out.outbound)) {
        out.trafficType = "REJECT";
        out.eventKind = "REJECT";
    } else if (IsDirectTarget(out.outbound)) {
        out.trafficType = "DIRECT";
        out.eventKind = "INFO_ROUTE";
    } else {
        out.trafficType = "PROXY";
        out.eventKind = "INFO_ROUTE";
    }
    return true;
}

} // namespace

ProxyApiProbe::ProxyApiProbe(
    std::function<AppConfig()> configProvider,
    std::function<bool()> isUiActiveProvider,
    DualDeduplicator& deduplicator,
    SnapshotCallback callback)
    : configProvider_(std::move(configProvider)),
      isUiActiveProvider_(std::move(isUiActiveProvider)),
      deduplicator_(deduplicator),
      callback_(std::move(callback)),
      lastPollTime_(std::chrono::steady_clock::now()) {
    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    health_.state = ProbeHealthState::Disabled;
    health_.statusKey = "Status.Disabled";
    statusText_ = Localization::T("Status.Disabled");
}

ProxyApiProbe::~ProxyApiProbe() {
    Stop();
    if (stopEvent_) {
        CloseHandle(stopEvent_);
        stopEvent_ = nullptr;
    }
}

std::string ProxyApiProbe::StatusText() const {
    std::lock_guard<std::mutex> lock(statusMutex_);
    return statusText_;
}

ProbeHealth ProxyApiProbe::Health() const {
    std::lock_guard<std::mutex> lock(statusMutex_);
    ProbeHealth h = health_;
    h.logsStreamConnected = logsStreamConnected_.load(std::memory_order_relaxed);
    h.parsedLogEvents = parsedLogEvents_.load(std::memory_order_relaxed);
    h.parsedLogErrors = parsedLogErrors_.load(std::memory_order_relaxed);
    return h;
}

ClashCoreInfo ProxyApiProbe::CoreInfo() const {
    std::lock_guard<std::mutex> lock(statusMutex_);
    return coreInfo_;
}

void ProxyApiProbe::SetAttributionResolver(SourcePortAttributionResolver resolver) {
    std::lock_guard<std::mutex> lock(hookMutex_);
    attributionResolver_ = std::move(resolver);
}

void ProxyApiProbe::SetClashCoreInfoCallback(ClashCoreInfoCallback cb) {
    std::lock_guard<std::mutex> lock(hookMutex_);
    clashCoreInfoCallback_ = std::move(cb);
}

void ProxyApiProbe::SetEventBatchCallback(EventBatchCallback cb) {
    std::lock_guard<std::mutex> lock(hookMutex_);
    eventBatchCallback_ = std::move(cb);
}

void ProxyApiProbe::SetRawLogCallback(RawLogCallback cb) {
    std::lock_guard<std::mutex> lock(hookMutex_);
    rawLogCallback_ = std::move(cb);
}

bool ProxyApiProbe::ParseProxyLogPayload(std::string_view logLevel, std::string_view payload, ParsedProxyLogEvent& out) {
    return ParseProxyLogPayloadImpl(logLevel, payload, out, nullptr);
}

void ProxyApiProbe::UpdateCoreInfo(const ClashCoreInfo& info, bool forceNotify) {
    bool coreChanged = false;
    {
        std::lock_guard<std::mutex> lock(statusMutex_);
        coreChanged = forceNotify || !hasPublishedCoreInfo_ || (coreInfo_ != info);
        coreInfo_ = info;
        hasPublishedCoreInfo_ = true;
    }
    if (coreChanged) {
        ClashCoreInfoCallback coreCb;
        {
            std::lock_guard<std::mutex> lock(hookMutex_);
            coreCb = clashCoreInfoCallback_;
        }
        if (coreCb) coreCb(info);
    }
}

void ProxyApiProbe::RequestRuntimeInfoRefresh() {
    {
        std::lock_guard<std::mutex> lock(runtimeSleepMutex_);
        runtimeRefreshRequested_ = true;
    }
    runtimeSleepCv_.notify_one();
}

void ProxyApiProbe::RuntimeInfoLoop() {
    auto lastGroupsPoll = std::chrono::steady_clock::time_point{};
    uint64_t lastGroupsEpoch = ~0ULL;
    while (!stopRequested_.load(std::memory_order_acquire)) {
        bool doRefresh = false;
        {
            std::unique_lock<std::mutex> lock(runtimeSleepMutex_);
            if (!runtimeRefreshRequested_) {
                runtimeSleepCv_.wait_for(lock, std::chrono::seconds(10), [this]() {
                    return stopRequested_.load(std::memory_order_acquire) || runtimeRefreshRequested_;
                });
            }
            if (stopRequested_.load(std::memory_order_acquire)) break;
            doRefresh = runtimeRefreshRequested_ || runtimePollActive_.load(std::memory_order_acquire);
            runtimeRefreshRequested_ = false;
        }
        if (!doRefresh || stopRequested_.load(std::memory_order_acquire)) continue;

        uint64_t epochBefore = runtimeEpoch_.load(std::memory_order_acquire);
        AppConfig cfg = configProvider_();
        ClashCoreInfo info = FetchClashCoreInfo(cfg, stopEvent_, &stopRequested_);
        if (stopRequested_.load(std::memory_order_acquire)) break;
        if (runtimePollActive_.load(std::memory_order_acquire) &&
            runtimeEpoch_.load(std::memory_order_acquire) == epochBefore) {
            UpdateCoreInfo(info, false);
        }

        auto now = std::chrono::steady_clock::now();
        bool groupsStale = (lastGroupsEpoch != epochBefore) ||
                           (lastGroupsPoll.time_since_epoch().count() == 0) ||
                           ((now - lastGroupsPoll) >= std::chrono::seconds(60));
        if (info.apiConnected && groupsStale) {
            auto groups = FetchProxyGroupsInternal(cfg, stopEvent_, &stopRequested_);
            if (stopRequested_.load(std::memory_order_acquire)) break;
            if (!groups.empty()) {
                std::unordered_set<std::string> next(groups.begin(), groups.end());
                {
                    std::lock_guard<std::mutex> lk(groupsMutex_);
                    knownProxyGroups_ = std::move(next);
                }
                proxyGroupsVersion_.fetch_add(1, std::memory_order_release);
                lastGroupsPoll = now;
                lastGroupsEpoch = epochBefore;
            }
        }
    }
}

void ProxyApiProbe::SetHealth(ProbeHealth h) {
    std::string formatted;
    if (h.statusKey == "Probe.Proxy.Connected") {
        formatted = Localization::F2(h.statusKey, h.endpointLabel, std::to_string(h.activeFlows));
    } else if (h.statusKey == "Probe.Proxy.Disconnected") {
        formatted = Localization::F1(h.statusKey, h.statusDetail);
    } else if (!h.statusKey.empty()) {
        formatted = Localization::T(h.statusKey);
    } else {
        formatted = h.statusDetail;
    }
    std::lock_guard<std::mutex> lock(statusMutex_);
    health_ = std::move(h);
    statusText_ = std::move(formatted);
}

void ProxyApiProbe::Start() {
    if (running_.load()) return;
    stopRequested_.store(false, std::memory_order_release);
    if (stopEvent_) ResetEvent(stopEvent_);
    {
        std::lock_guard<std::mutex> lk(sleepMutex_);
        wakeRequested_ = false;
    }
    {
        std::lock_guard<std::mutex> lk(runtimeSleepMutex_);
        runtimeRefreshRequested_ = false;
    }
    runtimePollActive_.store(false, std::memory_order_release);
    runtimeEpoch_.fetch_add(1, std::memory_order_acq_rel);
    bootstrapped_ = false;
    prevState_.clear();
    activePipeName_.clear();
    kernelVersion_.clear();
    logsStreamConnected_.store(false, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lock(dedupLogMutex_);
        seenFromConns_.clear();
        seenFromConnsOrder_.clear();
        countedFromLogs_.clear();
        countedFromLogsOrder_.clear();
        pendingInfoLogs_.clear();
        lastDedupPrune_ = {};
        lastFullDedupScan_ = {};
    }
    {
        std::lock_guard<std::mutex> lk(groupsMutex_);
        knownProxyGroups_.clear();
    }
    proxyGroupsVersion_.fetch_add(1, std::memory_order_release);

    ProbeHealth h;
    h.state = ProbeHealthState::Connecting;
    h.statusKey = "Probe.Proxy.Starting";
    SetHealth(std::move(h));

    running_.store(true);
    worker_ = std::thread([this]() { PollLoop(); });
    logWorker_ = std::thread([this]() { LogStreamLoop(); });
    runtimeWorker_ = std::thread([this]() { RuntimeInfoLoop(); });
    Logger::Info("ProxyApiProbe", "ProxyApiProbe started (connections + full-event log stream).");
}

void ProxyApiProbe::Stop() {
    if (!running_.load() && !worker_.joinable() && !logWorker_.joinable() && !runtimeWorker_.joinable()) return;
    stopRequested_.store(true, std::memory_order_release);
    if (stopEvent_) SetEvent(stopEvent_);
    { std::lock_guard<std::mutex> lk(sleepMutex_); }
    sleepCv_.notify_all();
    { std::lock_guard<std::mutex> lk(logSleepMutex_); }
    logSleepCv_.notify_all();
    { std::lock_guard<std::mutex> lk(runtimeSleepMutex_); }
    runtimeSleepCv_.notify_all();
    if (worker_.joinable()) worker_.join();
    if (logWorker_.joinable()) logWorker_.join();
    if (runtimeWorker_.joinable()) runtimeWorker_.join();
    running_.store(false);
    runtimePollActive_.store(false, std::memory_order_release);
    logsStreamConnected_.store(false, std::memory_order_relaxed);
    deduplicator_.SetProxyConnected(false);
    deduplicator_.SetActiveProxyPid(0);
    UpdateCoreInfo(ClashCoreInfo{}, false);

    ProbeHealth h;
    h.state = ProbeHealthState::Disabled;
    h.statusKey = "Probe.Proxy.Stopped";
    SetHealth(std::move(h));
    Logger::Info("ProxyApiProbe", "ProxyApiProbe stopped.");
}

void ProxyApiProbe::WakeUp() {
    {
        std::lock_guard<std::mutex> lk(sleepMutex_);
        wakeRequested_ = true;
    }
    sleepCv_.notify_all();
}

void ProxyApiProbe::WaitInterruptible(int milliseconds) {
    std::unique_lock<std::mutex> lock(sleepMutex_);
    sleepCv_.wait_for(lock, std::chrono::milliseconds(milliseconds), [this]() {
        return stopRequested_.load(std::memory_order_acquire) || wakeRequested_;
    });
    wakeRequested_ = false;
}

void ProxyApiProbe::WaitLogStopOnly(int milliseconds) {
    std::unique_lock<std::mutex> lock(logSleepMutex_);
    logSleepCv_.wait_for(lock, std::chrono::milliseconds(milliseconds), [this]() {
        return stopRequested_.load(std::memory_order_acquire);
    });
}

void ProxyApiProbe::ResetState(ProbeHealthState state, const std::string& statusKey, const std::string& detail) {
    bootstrapped_ = false;
    prevState_.clear();
    runtimePollActive_.store(false, std::memory_order_release);
    runtimeEpoch_.fetch_add(1, std::memory_order_acq_rel);
    deduplicator_.SetProxyConnected(false);
    deduplicator_.SetActiveProxyPid(0);
    UpdateCoreInfo(ClashCoreInfo{}, false);

    ProbeHealth h;
    h.state = state;
    h.statusKey = statusKey;
    h.statusDetail = detail;
    SetHealth(std::move(h));
}

void ProxyApiProbe::PublishHealthSnapshot() {
    if (!callback_) return;
    ProbeSnapshot snap;
    snap.source = "proxy";
    snap.health = Health();
    snap.connected = (snap.health.state == ProbeHealthState::Connected);
    snap.status = StatusText();
    callback_(std::move(snap));
}

std::vector<std::string> ProxyApiProbe::DiscoverPipeNames() {
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
    if (hFind == INVALID_HANDLE_VALUE) return {};

    std::vector<std::string> candidates;
    do {
        std::string name = WideToUtf8(fd.cFileName);
        if (MatchesKnownProxyPipe(name)) {
            candidates.push_back(std::move(name));
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);

    std::sort(candidates.begin(), candidates.end(), [](const std::string& a, const std::string& b) {
        bool aProd = ContainsIgnoreCase(a, "production");
        bool bProd = ContainsIgnoreCase(b, "production");
        if (aProd != bProd) return aProd;
        return ToLowerAscii(a) < ToLowerAscii(b);
    });
    return candidates;
}

std::string ProxyApiProbe::DiscoverPipeName(const std::string& preferredPipe) {
    auto list = DiscoverPipeNames();
    if (list.empty()) return {};
    if (!preferredPipe.empty()) {
        for (const auto& p : list) {
            if (EqualsIgnoreCase(p, preferredPipe)) return p;
        }
    }
    return list.front();
}

std::string ProxyApiProbe::ShortPipeName(const std::string& pipeName) {
    size_t pos = 0;
    int dashes = 0;
    while (pos < pipeName.size()) {
        if (pipeName[pos] == '-') {
            ++dashes;
            if (dashes == 3) return pipeName.substr(0, pos);
        }
        ++pos;
    }
    return pipeName;
}

bool ProxyApiProbe::QueryNamedPipe(
    const std::string& pipeName,
    const std::string& method,
    const std::string& path,
    const std::string& secret,
    std::string& outBody,
    std::string& outErr,
    HANDLE stopEvent,
    uint32_t* outServerPid,
    const std::atomic<bool>* stopFlag) {
    NamedPipeSession pipe;
    DWORD openErr = 0;
    if (!pipe.Open(pipeName, 1200, outServerPid, &openErr, stopEvent, stopFlag)) {
        outErr = "Pipe open failed (" + std::to_string(openErr) + ")";
        return false;
    }

    std::string cleanMethod = SanitizeHeaderValue(method);
    if (cleanMethod.empty()) cleanMethod = "GET";
    std::string cleanPath = SanitizeHeaderValue(path);
    if (cleanPath.empty()) cleanPath = "/";
    std::string req = cleanMethod + " " + cleanPath + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n";
    std::string cleanSecret = SanitizeHeaderValue(secret);
    if (!cleanSecret.empty()) {
        req += "Authorization: Bearer " + cleanSecret + "\r\n";
    }
    req += "\r\n";

    if (!pipe.WriteAll(req.data(), req.size(), stopEvent, 3000, stopFlag)) {
        outErr = "Pipe write timeout/error";
        return false;
    }

    std::string raw;
    raw.reserve(32768);
    char buf[16384];
    constexpr size_t kMaxHttpBytes = 32 * 1024 * 1024;
    size_t headerEnd = std::string::npos;
    bool isChunked = false;
    int64_t contentLength = -1;
    int parsedStatusCode = -1;
    bool noBodyResponse = false;

    bool readErrorOrTimeout = false;
    bool chunkedDone = false;
    std::string decodedChunked;
    while (true) {
        int r = pipe.ReadSome(buf, sizeof(buf), stopEvent, 3500, stopFlag);
        if (r == 0) break;
        if (r < 0) {
            readErrorOrTimeout = true;
            break;
        }
        raw.append(buf, static_cast<size_t>(r));
        if (raw.size() > kMaxHttpBytes) {
            readErrorOrTimeout = true;
            break;
        }

        if (headerEnd == std::string::npos) {
            headerEnd = raw.find("\r\n\r\n");
            if (headerEnd != std::string::npos) {
                std::string_view hdr(raw.data(), headerEnd);
                size_t firstLineEnd = hdr.find("\r\n");
                std::string_view stLine = (firstLineEnd == std::string_view::npos) ? hdr : hdr.substr(0, firstLineEnd);
                parsedStatusCode = ParseHttpStatusCode(stLine);
                noBodyResponse = (parsedStatusCode == 204 || parsedStatusCode == 304 ||
                                  EqualsIgnoreCase(cleanMethod, "HEAD"));
                isChunked = ContainsIgnoreCase(hdr, "transfer-encoding: chunked");
                std::string hdrLower = ToLowerAscii(hdr);
                size_t clPos = hdrLower.find("content-length:");
                if (!isChunked && clPos != std::string::npos) {
                    size_t valStart = clPos + 15;
                    size_t valEnd = hdrLower.find("\r\n", valStart);
                    std::string clStr = TrimAscii(hdr.substr(valStart, valEnd == std::string_view::npos ? std::string_view::npos : valEnd - valStart));
                    char* ep = nullptr;
                    long long cl = std::strtoll(clStr.c_str(), &ep, 10);
                    if (ep && ep != clStr.c_str() && cl >= 0) contentLength = cl;
                }
            }
        }
        if (headerEnd != std::string::npos) {
            if (noBodyResponse) break;
            size_t bodyLen = raw.size() - (headerEnd + 4);
            if (contentLength >= 0 && static_cast<int64_t>(bodyLen) >= contentLength) break;
            if (isChunked && TryDecodeCompleteHttpChunked(std::string_view(raw.data() + headerEnd + 4, bodyLen), decodedChunked)) {
                chunkedDone = true;
                break;
            }
        }
    }
    pipe.Close();

    size_t sep = headerEnd != std::string::npos ? headerEnd : raw.find("\r\n\r\n");
    if (sep == std::string::npos) {
        outErr = readErrorOrTimeout ? "Pipe read timeout/error" : "Missing HTTP header boundary";
        return false;
    }

    std::string_view headerView(raw.data(), sep);
    size_t firstLineEnd = headerView.find("\r\n");
    std::string_view statusLine = firstLineEnd == std::string_view::npos ? headerView : headerView.substr(0, firstLineEnd);
    int statusCode = (parsedStatusCode >= 0) ? parsedStatusCode : ParseHttpStatusCode(statusLine);
    if (statusCode != 200 && statusCode != 204) {
        outErr = "HTTP status: " + std::string(statusLine);
        return false;
    }
    if (noBodyResponse) {
        outBody.clear();
        return true;
    }

    std::string_view bodyView(raw.data() + sep + 4, raw.size() - sep - 4);
    if (contentLength >= 0 && static_cast<int64_t>(bodyView.size()) < contentLength) {
        outErr = "Truncated HTTP response";
        return false;
    }
    if (isChunked) {
        if (chunkedDone) {
            outBody = std::move(decodedChunked);
        } else if (TryDecodeCompleteHttpChunked(bodyView, decodedChunked)) {
            outBody = std::move(decodedChunked);
        } else {
            outErr = "Incomplete chunked HTTP response";
            return false;
        }
    } else {
        if (readErrorOrTimeout && contentLength < 0) {
            outErr = "Pipe read timeout/error";
            return false;
        }
        if (contentLength >= 0 && bodyView.size() > static_cast<size_t>(contentLength)) {
            bodyView = bodyView.substr(0, static_cast<size_t>(contentLength));
        }
        outBody.assign(bodyView);
    }
    return true;
}

bool ProxyApiProbe::QueryTcpHttp(
    const std::string& host,
    int port,
    const std::string& secret,
    const std::string& method,
    const std::string& path,
    std::string& outBody,
    std::string& outErr,
    HANDLE stopEvent,
    const std::atomic<bool>* stopFlag) {
    TcpHttpRequest req;
    req.host = host;
    req.port = port;
    req.method = method;
    req.path = path;
    req.bearerSecret = secret;
    req.connectTimeoutMs = 3000;
    req.ioTimeoutMs = 4000;

    TcpHttpResponse resp;
    if (!ExecuteTcpHttpRequest(req, resp, outErr, stopFlag, stopEvent)) {
        return false;
    }
    if (resp.statusCode != 200 && resp.statusCode != 204) {
        outErr = "HTTP " + std::to_string(resp.statusCode);
        return false;
    }
    outBody = std::move(resp.body);
    return true;
}

std::pair<bool, std::string> ProxyApiProbe::TestConnection(const AppConfig& config) {
    std::string body, err;
    if (config.proxyEndpointMode == ProxyEndpointMode::AutoNamedPipe) {
        std::string pipe = DiscoverPipeName(config.preferredPipeName);
        if (pipe.empty()) {
            return { false, Localization::T("Probe.Proxy.NoPipe") };
        }
        if (!QueryNamedPipe(pipe, "GET", "/version", config.manualSecret, body, err)) {
            return { false, Localization::F1("Probe.Proxy.TestFail", err) };
        }
        std::string ver = ExtractCoreVersionFromJson(body);
        return { true, Localization::F2("Probe.Proxy.TestOkPipe", pipe, ver) };
    } else {
        if (!QueryTcpHttp(config.manualHost, config.manualPort, config.manualSecret, "GET", "/version", body, err)) {
            return { false, Localization::F1("Probe.Proxy.TestFail", err) };
        }
        std::string ver = ExtractCoreVersionFromJson(body);
        std::string ep = TrimAscii(config.manualHost) + ":" + std::to_string(config.manualPort);
        return { true, Localization::F2("Probe.Proxy.TestOkTcp", ep, ver) };
    }
}

ClashCoreInfo ProxyApiProbe::FetchClashCoreInfo(
    const AppConfig& config,
    HANDLE stopEvent,
    const std::atomic<bool>* stopFlag) {
    std::string body, err;
    bool ok = false;
    if (config.proxyEndpointMode == ProxyEndpointMode::AutoNamedPipe) {
        std::string pipe = DiscoverPipeName(config.preferredPipeName);
        if (!pipe.empty()) {
            ok = QueryNamedPipe(pipe, "GET", "/configs", config.manualSecret, body, err, stopEvent, nullptr, stopFlag);
        }
    } else {
        ok = QueryTcpHttp(config.manualHost, config.manualPort, config.manualSecret, "GET", "/configs", body, err, stopEvent, stopFlag);
    }
    if (!ok) return ClashCoreInfo{};
    return ParseClashCoreInfoFromConfigsJson(body, config);
}

std::vector<std::string> ProxyApiProbe::FetchProxyGroupsInternal(
    const AppConfig& config,
    HANDLE stopEvent,
    const std::atomic<bool>* stopFlag) {
    std::string body, err;
    bool ok = false;
    if (config.proxyEndpointMode == ProxyEndpointMode::AutoNamedPipe) {
        std::string pipe = DiscoverPipeName(config.preferredPipeName);
        if (!pipe.empty()) {
            ok = QueryNamedPipe(pipe, "GET", "/proxies", config.manualSecret, body, err, stopEvent, nullptr, stopFlag);
        }
    } else {
        ok = QueryTcpHttp(config.manualHost, config.manualPort, config.manualSecret, "GET", "/proxies", body, err, stopEvent, stopFlag);
    }
    if (!ok) return {};

    JsonValue doc;
    if (!JsonValue::Parse(body, doc) || !doc.IsObject()) return {};
    const JsonValue* proxies = doc.Find("proxies");
    if (!proxies || !proxies->IsObject()) return {};

    std::vector<std::string> groups;
    std::set<std::string> seen;
    for (const auto& [name, val] : proxies->AsObject()) {
        if (!val.IsObject()) continue;
        std::string type = ToLowerAscii(GetJsonStr(val, "type"));
        if (type == "selector" || type == "urltest" || type == "fallback" ||
            type == "loadbalance" || type == "direct" || type == "reject") {
            if (!name.empty() && name != "GLOBAL" && seen.insert(name).second) {
                groups.push_back(name);
            }
        }
    }
    std::sort(groups.begin(), groups.end());
    return groups;
}

std::vector<std::string> ProxyApiProbe::FetchProxyGroups(const AppConfig& config) {
    return FetchProxyGroupsInternal(config, nullptr, nullptr);
}

std::pair<bool, std::string> ProxyApiProbe::CloseConnection(const AppConfig& config, const std::string& connId) {
    if (connId.empty()) return { false, "Empty connection ID" };
    std::string body, err;
    std::string path = "/connections/" + UrlEncode(connId);
    bool ok = false;
    if (config.proxyEndpointMode == ProxyEndpointMode::AutoNamedPipe) {
        std::string pipe = DiscoverPipeName(config.preferredPipeName);
        if (pipe.empty()) return { false, Localization::T("Probe.Proxy.NoPipe") };
        ok = QueryNamedPipe(pipe, "DELETE", path, config.manualSecret, body, err);
    } else {
        ok = QueryTcpHttp(config.manualHost, config.manualPort, config.manualSecret, "DELETE", path, body, err);
    }
    if (ok) {
        Logger::Info("ProxyApiProbe", "Closed proxy connection id=" + connId);
        return { true, {} };
    }
    return { false, err };
}

int ProxyApiProbe::CloseConnectionsByProcess(
    const AppConfig& config,
    const std::string& processName,
    const std::vector<LiveConnectionRow>& liveConns) {
    int closed = 0;
    for (const auto& c : liveConns) {
        if (c.source == "proxy" && !c.id.empty() && EqualsIgnoreCase(c.process, processName)) {
            auto [ok, _] = CloseConnection(config, c.id);
            if (ok) ++closed;
        }
    }
    return closed;
}

bool ProxyApiProbe::RunConnectionsWebSocket(const AppConfig& cfg, const std::string& pipeName, const std::string& endpointLabel) {
    const bool usePipe = !pipeName.empty();
    WsConnectOptions connOpts;
    connOpts.transport = usePipe ? WsTransportKind::NamedPipe : WsTransportKind::Tcp;
    connOpts.pipeName = pipeName;
    connOpts.host = cfg.manualHost;
    connOpts.port = cfg.manualPort;
    connOpts.path = "/connections?interval=1000";
    connOpts.bearerSecret = cfg.manualSecret;
    connOpts.appendTokenQueryOnTcp = true;
    connOpts.allowHttp200Fallback = false;

    WsClient client(stopRequested_, stopEvent_);
    if (client.Connect(connOpts) != WsUpgradeMode::WebSocket) {
        return false;
    }

    if (usePipe) {
        if (client.ServerPid() > 4) {
            deduplicator_.SetActiveProxyPid(client.ServerPid());
        }
        Logger::Info("ProxyApiProbe", "WebSocket stream active via named pipe: " + pipeName);
    } else {
        if (IsLocalControllerHost(cfg.manualHost)) {
            uint32_t pid = DualDeduplicator::FindListeningTcpPid(static_cast<uint16_t>(cfg.manualPort));
            if (pid > 4) deduplicator_.SetActiveProxyPid(pid);
        }
        Logger::Info("ProxyApiProbe", "WebSocket stream active via TCP: " + endpointLabel);
    }

    if (!runtimePollActive_.exchange(true, std::memory_order_acq_rel)) {
        RequestRuntimeInfoRefresh();
    }

    WsLoopOptions loopOpts;
    loopOpts.readTimeoutMs = 5000;
    loopOpts.maxConsecutiveIdleTimeouts = 6;
    loopOpts.maxMessageBytes = 32ULL * 1024ULL * 1024ULL;
    loopOpts.shouldContinue = [&]() -> bool {
        AppConfig liveCfg = configProvider_();
        if (!liveCfg.useWebSocketProxy) return false;
        if (usePipe) {
            return liveCfg.proxyEndpointMode == ProxyEndpointMode::AutoNamedPipe;
        }
        return liveCfg.proxyEndpointMode == ProxyEndpointMode::ManualTcp &&
               liveCfg.manualHost == cfg.manualHost &&
               liveCfg.manualPort == cfg.manualPort &&
               liveCfg.manualSecret == cfg.manualSecret;
    };
    loopOpts.onTextMessage = [&](const std::string& msg) {
        ProcessConnectionsPayload(msg, endpointLabel, isUiActiveProvider_(), true);
    };

    client.RunLoop(loopOpts);
    return true;
}

void ProxyApiProbe::PollLoop() {
    auto wsRetryAfter = std::chrono::steady_clock::time_point{};
    while (!stopRequested_.load(std::memory_order_acquire)) {
        AppConfig cfg = configProvider_();
        bool uiActive = isUiActiveProvider_();
        int baseIntervalMs = std::clamp(static_cast<int>(cfg.pollIntervalSeconds * 1000.0), 1000, 10000);
        int intervalMs = uiActive ? baseIntervalMs : std::max(baseIntervalMs, 3000);
        auto nowLoop = std::chrono::steady_clock::now();
        bool wsAllowedNow = (wsRetryAfter.time_since_epoch().count() == 0 || nowLoop >= wsRetryAfter);

        std::string body, err, endpointLabel;
        bool ok = false;

        if (cfg.proxyEndpointMode == ProxyEndpointMode::AutoNamedPipe) {
            if (activePipeName_.empty()) activePipeName_ = DiscoverPipeName(cfg.preferredPipeName);
            if (activePipeName_.empty()) {
                ResetState(ProbeHealthState::Disconnected, "Probe.Proxy.Waiting");
                PublishHealthSnapshot();
                WaitInterruptible(std::max(intervalMs, 4000));
                continue;
            }
            endpointLabel = ShortPipeName(activePipeName_);

            if (kernelVersion_.empty()) {
                std::string verBody, verErr;
                uint32_t spid = 0;
                if (QueryNamedPipe(activePipeName_, "GET", "/version", cfg.manualSecret, verBody, verErr, stopEvent_, &spid, &stopRequested_)) {
                    kernelVersion_ = ExtractCoreVersionFromJson(verBody);
                    if (spid > 4) deduplicator_.SetActiveProxyPid(spid);
                    runtimePollActive_.store(true, std::memory_order_release);
                    RequestRuntimeInfoRefresh();
                }
            }

            if (cfg.useWebSocketProxy && wsAllowedNow) {
                bool wsRan = RunConnectionsWebSocket(cfg, activePipeName_, endpointLabel);
                if (stopRequested_.load(std::memory_order_acquire)) break;
                if (wsRan) {
                    activePipeName_.clear();
                    kernelVersion_.clear();
                    wsRetryAfter = {};
                    ResetState(ProbeHealthState::Disconnected, "Probe.Proxy.Disconnected", "WebSocket closed");
                    PublishHealthSnapshot();
                    WaitInterruptible(2000);
                    continue;
                }
                wsRetryAfter = std::chrono::steady_clock::now() + std::chrono::seconds(60);
                Logger::Warn("ProxyApiProbe", "Named pipe WebSocket handshake failed; falling back to HTTP polling (retry in 60s).");
            }

            uint32_t spid = 0;
            ok = QueryNamedPipe(activePipeName_, "GET", "/connections", cfg.manualSecret, body, err, stopEvent_, &spid, &stopRequested_);
            if (ok && spid > 4) deduplicator_.SetActiveProxyPid(spid);
        } else {
            activePipeName_.clear();
            endpointLabel = TrimAscii(cfg.manualHost) + ":" + std::to_string(cfg.manualPort);

            if (kernelVersion_.empty()) {
                std::string verBody, verErr;
                if (QueryTcpHttp(cfg.manualHost, cfg.manualPort, cfg.manualSecret, "GET", "/version", verBody, verErr, stopEvent_, &stopRequested_)) {
                    kernelVersion_ = ExtractCoreVersionFromJson(verBody);
                    runtimePollActive_.store(true, std::memory_order_release);
                    RequestRuntimeInfoRefresh();
                }
            }

            if (cfg.useWebSocketProxy && wsAllowedNow) {
                bool wsRan = RunConnectionsWebSocket(cfg, {}, endpointLabel);
                if (stopRequested_.load(std::memory_order_acquire)) break;
                if (wsRan) {
                    kernelVersion_.clear();
                    wsRetryAfter = {};
                    ResetState(ProbeHealthState::Disconnected, "Probe.Proxy.Disconnected", "WebSocket closed");
                    PublishHealthSnapshot();
                    WaitInterruptible(2000);
                    continue;
                }
                wsRetryAfter = std::chrono::steady_clock::now() + std::chrono::seconds(60);
                Logger::Warn("ProxyApiProbe", "TCP WebSocket handshake failed; falling back to HTTP polling (retry in 60s).");
            }

            ok = QueryTcpHttp(cfg.manualHost, cfg.manualPort, cfg.manualSecret, "GET", "/connections", body, err, stopEvent_, &stopRequested_);
            if (ok && IsLocalControllerHost(cfg.manualHost)) {
                uint32_t pid = DualDeduplicator::FindListeningTcpPid(static_cast<uint16_t>(cfg.manualPort));
                if (pid > 4) deduplicator_.SetActiveProxyPid(pid);
            }
        }

        if (!ok) {
            activePipeName_.clear();
            kernelVersion_.clear();
            wsRetryAfter = {};
            ResetState(ProbeHealthState::Disconnected, "Probe.Proxy.Disconnected", err);
            PublishHealthSnapshot();
            WaitInterruptible(4000);
            continue;
        }

        if (!runtimePollActive_.exchange(true, std::memory_order_acq_rel)) {
            RequestRuntimeInfoRefresh();
        }
        ProcessConnectionsPayload(body, endpointLabel, uiActive, false);
        WaitInterruptible(intervalMs);
    }
}

ProxyApiProbe::ConnSigKey ProxyApiProbe::MakeConnSigKey(
    const std::string& protocol,
    const std::string& sourceIp,
    int srcPort,
    int destPort,
    const std::string& host) {
    ConnSigKey k;
    k.protocol = ToUpperAscii(protocol);
    k.sourceIp = sourceIp.empty() ? "127.0.0.1" : sourceIp;
    k.srcPort = srcPort;
    k.destPort = destPort;
    if (srcPort <= 0 || k.protocol == "UDP") {
        std::string normHost = LanDeviceService::NormalizeIp(TrimAscii(host));
        while (!normHost.empty() && normHost.back() == '.') normHost.pop_back();
        k.hostLower = ToLowerAscii(normHost);
    }
    return k;
}

void ProxyApiProbe::RecordDedupEntryLocked(
    DedupMap& map,
    DedupOrder& order,
    const ConnSigKey& key,
    std::chrono::steady_clock::time_point now,
    std::chrono::steady_clock::time_point expireAt) {
    while (!order.empty() && order.front().second <= now) {
        auto it = map.find(order.front().first);
        if (it != map.end() && it->second <= now) {
            map.erase(it);
        }
        order.pop_front();
    }
    map[key] = expireAt;
    order.emplace_back(key, expireAt);
    while (map.size() > kMaxDedupMapEntries && !order.empty()) {
        auto it = map.find(order.front().first);
        if (it != map.end() && it->second <= order.front().second) {
            map.erase(it);
        }
        order.pop_front();
    }
    while (order.size() > kMaxDedupMapEntries * 2) {
        auto it = map.find(order.front().first);
        if (it != map.end() && it->second <= order.front().second) {
            map.erase(it);
        }
        order.pop_front();
    }
}

void ProxyApiProbe::PruneDedupMapsLocked(std::chrono::steady_clock::time_point now) {
    if (lastDedupPrune_.time_since_epoch().count() != 0 &&
        (now - lastDedupPrune_) < std::chrono::seconds(1)) {
        return;
    }
    lastDedupPrune_ = now;

    auto drainOrder = [now](DedupMap& map, DedupOrder& order) {
        while (!order.empty() && order.front().second <= now) {
            auto it = map.find(order.front().first);
            if (it != map.end() && it->second <= now) {
                map.erase(it);
            }
            order.pop_front();
        }
    };
    drainOrder(seenFromConns_, seenFromConnsOrder_);
    drainOrder(countedFromLogs_, countedFromLogsOrder_);

    if (lastFullDedupScan_.time_since_epoch().count() == 0 ||
        (now - lastFullDedupScan_) >= std::chrono::seconds(5)) {
        lastFullDedupScan_ = now;
        for (auto it = seenFromConns_.begin(); it != seenFromConns_.end();) {
            if (it->second <= now) it = seenFromConns_.erase(it);
            else ++it;
        }
        for (auto it = countedFromLogs_.begin(); it != countedFromLogs_.end();) {
            if (it->second <= now) it = countedFromLogs_.erase(it);
            else ++it;
        }
    }
}

void ProxyApiProbe::DrainExpiredPendingInfoLogs(
    std::vector<TrafficDelta>& outDeltas,
    std::vector<ConnectionEventRow>& outEvents,
    bool flushAll) {
    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(dedupLogMutex_);
    PruneDedupMapsLocked(now);
    size_t addedEvs = 0;
    while (!pendingInfoLogs_.empty()) {
        auto& front = pendingInfoLogs_.front();
        if (!flushAll && front.expireAt > now) break;
        auto seenIt = seenFromConns_.find(front.sig);
        bool alreadySeen = (seenIt != seenFromConns_.end() && seenIt->second > now);
        auto cntIt = countedFromLogs_.find(front.sig);
        bool alreadyCounted = (cntIt != countedFromLogs_.end() && cntIt->second > now);
        if (!alreadySeen && !alreadyCounted) {
            RecordDedupEntryLocked(countedFromLogs_, countedFromLogsOrder_, front.sig, now, now + std::chrono::seconds(10));
            outDeltas.push_back(std::move(front.delta));
            if (addedEvs < 64) {
                outEvents.push_back(std::move(front.eventRow));
                ++addedEvs;
            }
        }
        pendingInfoLogs_.pop_front();
    }
}

void ProxyApiProbe::EmitEventBatch(std::vector<TrafficDelta>& deltas, std::vector<ConnectionEventRow>& events) {
    if (deltas.empty() && events.empty()) return;
    EventBatchCallback cb;
    {
        std::lock_guard<std::mutex> lock(hookMutex_);
        cb = eventBatchCallback_;
    }
    if (cb) {
        cb(std::move(deltas), std::move(events));
    }
    deltas.clear();
    events.clear();
}

void ProxyApiProbe::EmitRawLog(ProxyLogEntry entry) {
    RawLogCallback cb;
    {
        std::lock_guard<std::mutex> lock(hookMutex_);
        cb = rawLogCallback_;
    }
    if (cb) {
        cb(std::move(entry));
    }
}

void ProxyApiProbe::HandleProxyLogJsonMessage(
    const std::string& jsonText,
    const std::unordered_set<std::string>* knownGroups,
    std::vector<TrafficDelta>& outDeltas,
    std::vector<ConnectionEventRow>& outEvents,
    std::chrono::steady_clock::time_point& rateWinStart,
    uint32_t& framesInWin,
    uint32_t& detailsInWin,
    uint32_t& debugInWin) {
    JsonValue doc;
    if (!JsonValue::Parse(jsonText, doc) || !doc.IsObject()) return;
    std::string level = GetJsonStr(doc, "type");
    std::string payload = GetJsonStr(doc, "payload");
    if (payload.empty()) return;

    auto now = std::chrono::steady_clock::now();
    if (rateWinStart.time_since_epoch().count() == 0 || (now - rateWinStart) >= std::chrono::seconds(1)) {
        rateWinStart = now;
        framesInWin = 0;
        detailsInWin = 0;
        debugInWin = 0;
    }

    std::string normLevel = "INFO";
    if (EqualsIgnoreCase(level, "debug")) normLevel = "DEBUG";
    else if (EqualsIgnoreCase(level, "warning") || EqualsIgnoreCase(level, "warn")) normLevel = "WARNING";
    else if (EqualsIgnoreCase(level, "error") || EqualsIgnoreCase(level, "fatal") || EqualsIgnoreCase(level, "panic")) normLevel = "ERROR";

    int64_t nowMsTotal = CurrentUtcEpochMillis();
    int64_t nowSec = nowMsTotal / 1000LL;
    int32_t nowMs = static_cast<int32_t>(nowMsTotal % 1000LL);

    if (normLevel == "DEBUG") {
        if (debugInWin < 250) {
            ++debugInWin;
            ProxyLogEntry raw;
            raw.timestampEpoch = nowSec;
            raw.timestampMs = nowMs;
            raw.level = "DEBUG";
            raw.source = "proxy_log";
            raw.eventKind = "RAW_LOG";
            raw.payload = payload;
            EmitRawLog(std::move(raw));
        }
        return;
    }

    ++framesInWin;

    ParsedProxyLogEvent ev;
    bool parsed = ParseProxyLogPayloadImpl(level, payload, ev, knownGroups);
    if (!parsed) {
        if (framesInWin <= 2000) {
            ProxyLogEntry raw;
            raw.timestampEpoch = nowSec;
            raw.timestampMs = nowMs;
            raw.level = normLevel;
            raw.source = "proxy_log";
            raw.eventKind = "RAW_LOG";
            raw.payload = payload;
            EmitRawLog(std::move(raw));
        }
        return;
    }
    parsedLogEvents_.fetch_add(1, std::memory_order_relaxed);

    if (ev.clientKind == static_cast<int>(ClientKind::Local) && ev.srcPort > 0 && ev.srcPort <= 65535) {
        std::string procLow = ToLowerAscii(ev.process);
        size_t slash = procLow.find_last_of("\\/");
        std::string procBase = (slash == std::string::npos) ? procLow : procLow.substr(slash + 1);
        bool isSelfProc = (procBase == CurrentExecutableBasenameLower() || procBase == CurrentExecutableStemLower());
        if (isSelfProc || ev.process == "<system/unknown>") {
            SourcePortAttributionResolver resolver;
            {
                std::lock_guard<std::mutex> lock(hookMutex_);
                resolver = attributionResolver_;
            }
            if (resolver) {
                bool isUdp = EqualsIgnoreCase(ev.protocol, "udp");
                std::string origProc, origPath;
                bool resolved = resolver(isUdp, static_cast<uint16_t>(ev.srcPort), origProc, origPath);
                if (!resolved && isSelfProc) {
                    resolved = resolver(!isUdp, static_cast<uint16_t>(ev.srcPort), origProc, origPath);
                }
                if (resolved && !origProc.empty()) {
                    ev.process = std::move(origProc);
                    if (!origPath.empty()) {
                        ProcessPathService::RememberProcessPath(ev.process, Utf8ToWide(origPath));
                    }
                }
            }
        }
    }

    int64_t hourEpoch = FloorToHourEpoch(nowSec);
    std::string hourBucket = LocalHourBucketFromEpoch(hourEpoch);
    std::string normSrcIp = (ev.clientKind == static_cast<int>(ClientKind::Local)) ? "127.0.0.1" : ev.sourceIp;
    ConnSigKey sig = MakeConnSigKey(ev.protocol, normSrcIp, ev.srcPort, ev.destPort, ev.host);

    if (framesInWin <= 2000) {
        ProxyLogEntry logEntry;
        logEntry.timestampEpoch = nowSec;
        logEntry.timestampMs = nowMs;
        logEntry.level = normLevel;
        logEntry.source = "proxy_log";
        logEntry.eventKind = (ev.eventKind == "INFO_ROUTE") ? "CONNECTED" : ev.eventKind;
        logEntry.trafficType = ev.trafficType;
        logEntry.protocol = ev.protocol;
        logEntry.sourceIp = normSrcIp;
        logEntry.srcPort = ev.srcPort;
        logEntry.process = ev.process;
        logEntry.host = ev.host;
        logEntry.destIp = ev.destIp;
        logEntry.destPort = ev.destPort;
        logEntry.rule = ev.rule;
        logEntry.outbound = ev.outbound;
        logEntry.payload = payload;
        EmitRawLog(std::move(logEntry));
    }

    auto buildDelta = [&](int64_t connInc, int64_t failInc) {
        TrafficDelta td;
        td.hourEpoch = hourEpoch;
        td.hourBucket = hourBucket;
        td.source = "proxy";
        td.trafficType = ev.trafficType;
        td.process = ev.process;
        td.host = ev.host;
        td.destIp = ev.destIp;
        td.destPort = ev.destPort;
        td.protocol = ev.protocol;
        td.rule = ev.rule;
        td.outbound = ev.outbound;
        td.sourceIp = normSrcIp;
        td.inboundPort = 0;
        td.inboundType = "";
        td.uploadBytes = 0;
        td.downloadBytes = 0;
        td.connCount = connInc;
        td.failCount = failInc;
        return td;
    };

    if (ev.eventKind == "DIAL_ERROR") {
        parsedLogErrors_.fetch_add(1, std::memory_order_relaxed);
        outDeltas.push_back(buildDelta(1, 1));
        {
            std::lock_guard<std::mutex> lock(dedupLogMutex_);
            PruneDedupMapsLocked(now);
            RecordDedupEntryLocked(countedFromLogs_, countedFromLogsOrder_, sig, now, now + std::chrono::seconds(10));
        }
        if (detailsInWin < 64) {
            ++detailsInWin;
            ConnectionEventRow row;
            row.timestampEpoch = nowSec;
            row.source = "proxy_log";
            row.eventKind = "DIAL_ERROR";
            row.trafficType = ev.trafficType;
            row.process = ev.process;
            row.host = ev.host;
            row.destIp = ev.destIp;
            row.destPort = ev.destPort;
            row.protocol = ev.protocol;
            row.rule = ev.rule;
            row.outbound = ev.outbound;
            row.sourceIp = normSrcIp;
            row.errorReason = ev.errorReason;
            outEvents.push_back(std::move(row));
        }
        return;
    }

    if (ev.eventKind == "REJECT") {
        bool alreadySeen = false;
        {
            std::lock_guard<std::mutex> lock(dedupLogMutex_);
            PruneDedupMapsLocked(now);
            auto sit = seenFromConns_.find(sig);
            auto cit = countedFromLogs_.find(sig);
            alreadySeen = (sit != seenFromConns_.end() && sit->second > now) ||
                          (cit != countedFromLogs_.end() && cit->second > now);
            RecordDedupEntryLocked(countedFromLogs_, countedFromLogsOrder_, sig, now, now + std::chrono::seconds(10));
        }
        if (!alreadySeen) {
            outDeltas.push_back(buildDelta(1, 0));
        }
        if (detailsInWin < 64) {
            ++detailsInWin;
            ConnectionEventRow row;
            row.timestampEpoch = nowSec;
            row.source = "proxy_log";
            row.eventKind = "REJECT";
            row.trafficType = "REJECT";
            row.process = ev.process;
            row.host = ev.host;
            row.destIp = ev.destIp;
            row.destPort = ev.destPort;
            row.protocol = ev.protocol;
            row.rule = ev.rule;
            row.outbound = ev.outbound;
            row.sourceIp = normSrcIp;
            row.errorReason = "Matched " + ev.rule + " -> " + ev.outbound;
            outEvents.push_back(std::move(row));
        }
        return;
    }

    // 正常路由事件：高并发风暴保护（> 2000 条/秒时自动跳过亚秒级短连接确认缓冲，长连接与异常仍 100% 留存）
    if (framesInWin > 2000) return;

    std::lock_guard<std::mutex> lock(dedupLogMutex_);
    PruneDedupMapsLocked(now);
    auto sit = seenFromConns_.find(sig);
    if (sit != seenFromConns_.end() && sit->second > now) return;
    auto cit = countedFromLogs_.find(sig);
    if (cit != countedFromLogs_.end() && cit->second > now) return;
    if (pendingInfoLogs_.size() >= 4096) {
        pendingInfoLogs_.pop_front();
    }
    ConnectionEventRow evRow;
    evRow.timestampEpoch = nowSec;
    evRow.source = "proxy_log";
    evRow.eventKind = "CONNECTED";
    evRow.trafficType = ev.trafficType;
    evRow.process = ev.process;
    evRow.host = ev.host;
    evRow.destIp = ev.destIp;
    evRow.destPort = ev.destPort;
    evRow.protocol = ev.protocol;
    evRow.rule = ev.rule;
    evRow.outbound = ev.outbound;
    evRow.sourceIp = normSrcIp;
    pendingInfoLogs_.push_back({ std::move(sig), buildDelta(1, 0), std::move(evRow), now + std::chrono::milliseconds(2500) });
}

bool ProxyApiProbe::RunLogsStream(const AppConfig& cfg, const std::string& pipeName) {
    const bool usePipe = !pipeName.empty();
    WsConnectOptions connOpts;
    connOpts.transport = usePipe ? WsTransportKind::NamedPipe : WsTransportKind::Tcp;
    connOpts.pipeName = pipeName;
    connOpts.host = cfg.manualHost;
    connOpts.port = cfg.manualPort;
    connOpts.path = "/logs?level=debug";
    connOpts.bearerSecret = cfg.manualSecret;
    connOpts.appendTokenQueryOnTcp = true;
    connOpts.allowHttp200Fallback = true;

    WsClient client(stopRequested_, stopEvent_);
    WsUpgradeMode mode = client.Connect(connOpts);
    if (mode == WsUpgradeMode::Failed) {
        return false;
    }

    const bool isWs = (mode == WsUpgradeMode::WebSocket);
    std::string ep = usePipe ? pipeName : (TrimAscii(cfg.manualHost) + ":" + std::to_string(cfg.manualPort));
    logsStreamConnected_.store(true, std::memory_order_relaxed);
    Logger::Info("ProxyApiProbe",
        std::string("Full-event log stream active via ") + (usePipe ? "named pipe" : "TCP") +
        " (" + (isWs ? "WS" : "HTTP") + "): " + ep);

    std::vector<TrafficDelta> batchDeltas;
    std::vector<ConnectionEventRow> batchEvents;
    auto lastEmit = std::chrono::steady_clock::now();
    std::chrono::steady_clock::time_point rateWinStart{};
    uint32_t framesInWin = 0;
    uint32_t detailsInWin = 0;
    uint32_t debugInWin = 0;

    auto maybeFlushBatch = [&](bool force) {
        auto now = std::chrono::steady_clock::now();
        DrainExpiredPendingInfoLogs(batchDeltas, batchEvents, false);
        bool hasData = !batchDeltas.empty() || !batchEvents.empty();
        if (!hasData) return;
        if (force || batchDeltas.size() >= 64 || batchEvents.size() >= 16 ||
            (now - lastEmit) >= std::chrono::milliseconds(400)) {
            EmitEventBatch(batchDeltas, batchEvents);
            lastEmit = now;
        }
    };

    std::unordered_set<std::string> cachedGroups;
    uint64_t cachedGroupsVer = ~0ULL;
    auto refreshCachedGroups = [&]() {
        uint64_t ver = proxyGroupsVersion_.load(std::memory_order_acquire);
        if (ver != cachedGroupsVer) {
            std::lock_guard<std::mutex> lk(groupsMutex_);
            cachedGroups = knownProxyGroups_;
            cachedGroupsVer = ver;
        }
    };

    WsLoopOptions loopOpts;
    loopOpts.readTimeoutMs = 1500;
    loopOpts.maxConsecutiveIdleTimeouts = 0;
    loopOpts.maxMessageBytes = 4ULL * 1024ULL * 1024ULL;
    loopOpts.shouldContinue = [&]() -> bool {
        AppConfig liveCfg = configProvider_();
        if (usePipe) {
            return liveCfg.proxyEndpointMode == ProxyEndpointMode::AutoNamedPipe;
        }
        return liveCfg.proxyEndpointMode == ProxyEndpointMode::ManualTcp &&
               liveCfg.manualHost == cfg.manualHost &&
               liveCfg.manualPort == cfg.manualPort &&
               liveCfg.manualSecret == cfg.manualSecret;
    };
    loopOpts.onTextMessage = [&](const std::string& msg) {
        if (!isWs && (msg.empty() || msg.front() != '{')) return;
        refreshCachedGroups();
        const std::unordered_set<std::string>* grpPtr = cachedGroups.empty() ? nullptr : &cachedGroups;
        HandleProxyLogJsonMessage(msg, grpPtr, batchDeltas, batchEvents, rateWinStart, framesInWin, detailsInWin, debugInWin);
        maybeFlushBatch(false);
    };
    loopOpts.onIdleTimeout = [&]() {
        maybeFlushBatch(true);
    };

    client.RunLoop(loopOpts);

    DrainExpiredPendingInfoLogs(batchDeltas, batchEvents, stopRequested_.load(std::memory_order_acquire));
    EmitEventBatch(batchDeltas, batchEvents);
    logsStreamConnected_.store(false, std::memory_order_relaxed);
    return true;
}

void ProxyApiProbe::LogStreamLoop() {
    while (!stopRequested_.load(std::memory_order_acquire)) {
        AppConfig cfg = configProvider_();
        bool ran = false;
        if (cfg.proxyEndpointMode == ProxyEndpointMode::AutoNamedPipe) {
            std::string pipe = DiscoverPipeName(cfg.preferredPipeName);
            if (!pipe.empty()) {
                ran = RunLogsStream(cfg, pipe);
            }
        } else {
            ran = RunLogsStream(cfg, {});
        }
        if (stopRequested_.load(std::memory_order_acquire)) break;
        WaitLogStopOnly(ran ? 2000 : 4000);
    }
    logsStreamConnected_.store(false, std::memory_order_relaxed);
}

void ProxyApiProbe::ProcessConnectionsPayload(
    const std::string& jsonBytes,
    const std::string& endpointLabel,
    bool buildLiveRows,
    bool usingWebSocket) {
    JsonValue doc;
    if (!JsonValue::Parse(jsonBytes, doc) || !doc.IsObject()) return;
    const JsonValue* connArr = doc.Find("connections");
    if (!connArr || !connArr->IsArray()) return;

    auto nowSteady = std::chrono::steady_clock::now();
    double elapsedSec = std::max(0.25, std::chrono::duration<double>(nowSteady - lastPollTime_).count());
    lastPollTime_ = nowSteady;

    int64_t nowEpochSec = CurrentUtcEpochSeconds();
    int64_t hourEpoch = FloorToHourEpoch(nowEpochSec);
    std::string hourBucket = LocalHourBucketFromEpoch(hourEpoch);
    const auto& items = connArr->AsArray();

    std::unordered_map<std::string, BytePair> currentState;
    currentState.reserve(items.size());

    ProbeSnapshot snap;
    snap.source = "proxy";
    snap.connected = true;
    if (buildLiveRows) snap.liveConnections.reserve(items.size());

    int64_t proxyDownDelta = 0, proxyUpDelta = 0;
    int64_t directDownDelta = 0, directUpDelta = 0;
    int64_t rejectDownDelta = 0, rejectUpDelta = 0;
    size_t emittedConnEvents = 0;

    ClashCoreInfo coreSnap = CoreInfo();
    AppConfig cfgSnap = configProvider_();
    auto matchesSelfProxyInbound = [&](const ConnMeta& meta) -> bool {
        if (ContainsIgnoreCase(meta.inboundType, "socks") ||
            ContainsIgnoreCase(meta.inboundType, "mixed")) {
            return true;
        }
        if (meta.inboundPort <= 0) return false;
        if (meta.inboundPort == coreSnap.mixedPort || meta.inboundPort == coreSnap.socksPort) {
            return true;
        }
        for (const auto& li : coreSnap.listeners) {
            if (li.port == meta.inboundPort &&
                (ContainsIgnoreCase(li.type, "socks") || ContainsIgnoreCase(li.type, "mixed"))) {
                return true;
            }
        }
        if (cfgSnap.processProxy.enabled) {
            if (cfgSnap.processProxy.socksPort == meta.inboundPort) return true;
            for (const auto& g : cfgSnap.processProxy.groups) {
                if (g.socksPort == meta.inboundPort) return true;
            }
        }
        return false;
    };

    for (const auto& item : items) {
        if (!item.IsObject()) continue;
        std::string id = GetJsonStr(item, "id");
        if (id.empty()) continue;

        int64_t up = 0, down = 0;
        if (auto* u = item.Find("upload")) up = std::max<int64_t>(0, u->AsInt64(0));
        if (auto* d = item.Find("download")) down = std::max<int64_t>(0, d->AsInt64(0));
        currentState[id] = { up, down };

        int64_t deltaUp = 0, deltaDown = 0;
        bool isNewConn = false;
        if (bootstrapped_) {
            auto it = prevState_.find(id);
            if (it == prevState_.end()) {
                isNewConn = true;
                deltaUp = up;
                deltaDown = down;
            } else {
                deltaUp = up >= it->second.up ? (up - it->second.up) : up;
                deltaDown = down >= it->second.down ? (down - it->second.down) : down;
            }
        }

        bool hasDelta = deltaUp > 0 || deltaDown > 0;
        if (!hasDelta && !isNewConn && !buildLiveRows) continue;

        ConnMeta m = ExtractMeta(item);

        bool viaProcessProxy = false;
        if (m.clientKind == static_cast<int>(ClientKind::Local) && m.srcPort > 0 && m.srcPort <= 65535) {
            std::string procLow = ToLowerAscii(m.process);
            size_t slash = procLow.find_last_of("\\/");
            std::string procBase = (slash == std::string::npos) ? procLow : procLow.substr(slash + 1);
            bool isSelfProc = (procBase == CurrentExecutableBasenameLower() || procBase == CurrentExecutableStemLower());
            if (isSelfProc || m.process == "<system/unknown>") {
                SourcePortAttributionResolver resolver;
                {
                    std::lock_guard<std::mutex> lock(hookMutex_);
                    resolver = attributionResolver_;
                }
                if (resolver) {
                    bool isUdp = EqualsIgnoreCase(m.protocol, "udp");
                    std::string origProc, origPath;
                    bool resolved = resolver(isUdp, static_cast<uint16_t>(m.srcPort), origProc, origPath);
                    if (!resolved && isSelfProc) {
                        resolved = resolver(!isUdp, static_cast<uint16_t>(m.srcPort), origProc, origPath);
                    }
                    if (resolved && !origProc.empty()) {
                        m.process = std::move(origProc);
                        viaProcessProxy = true;
                        if (!origPath.empty()) {
                            ProcessPathService::RememberProcessPath(m.process, Utf8ToWide(origPath));
                        }
                    }
                }
                if (!viaProcessProxy && isSelfProc && matchesSelfProxyInbound(m)) {
                    viaProcessProxy = true;
                }
            }
        }

        std::string normSrcIp = (m.clientKind == static_cast<int>(ClientKind::Local)) ? "127.0.0.1" : m.sourceIp;
        ConnSigKey sig = MakeConnSigKey(m.protocol, normSrcIp, m.srcPort, m.destPort, m.host);
        int64_t connInc = 0;
        if (isNewConn || hasDelta) {
            std::lock_guard<std::mutex> lock(dedupLogMutex_);
            PruneDedupMapsLocked(nowSteady);
            RecordDedupEntryLocked(seenFromConns_, seenFromConnsOrder_, sig, nowSteady, nowSteady + std::chrono::seconds(15));
            if (isNewConn) {
                auto cit = countedFromLogs_.find(sig);
                if (cit == countedFromLogs_.end() || cit->second <= nowSteady) {
                    connInc = 1;
                }
            }
        }

        if (connInc > 0 && emittedConnEvents < 64) {
            ++emittedConnEvents;
            ConnectionEventRow evRow;
            evRow.timestampEpoch = (m.startedEpochSec > 0) ? m.startedEpochSec : nowEpochSec;
            evRow.source = "proxy";
            evRow.eventKind = (m.trafficType == "REJECT") ? "REJECT" : "CONNECTED";
            evRow.trafficType = m.trafficType;
            evRow.process = m.process;
            evRow.host = m.host;
            evRow.destIp = m.destIp;
            evRow.destPort = m.destPort;
            evRow.protocol = m.protocol;
            evRow.rule = m.rule;
            evRow.outbound = m.outbound;
            evRow.sourceIp = normSrcIp;
            evRow.errorReason = LanDeviceService::FormatInboundDisplay(m.inboundType, m.inboundPort);
            snap.events.push_back(std::move(evRow));
        }

        if (hasDelta || connInc > 0) {
            TrafficDelta td;
            td.hourEpoch = hourEpoch;
            td.hourBucket = hourBucket;
            td.source = "proxy";
            td.trafficType = m.trafficType;
            td.process = m.process;
            td.host = m.host;
            td.destIp = m.destIp;
            td.destPort = m.destPort;
            td.protocol = m.protocol;
            td.rule = m.rule;
            td.outbound = m.outbound;
            td.sourceIp = normSrcIp;
            td.inboundPort = m.inboundPort;
            td.inboundType = m.inboundType;
            td.uploadBytes = deltaUp;
            td.downloadBytes = deltaDown;
            td.connCount = connInc;
            td.failCount = 0;
            snap.deltas.push_back(std::move(td));

            if (m.trafficType == "PROXY") {
                proxyUpDelta += deltaUp;
                proxyDownDelta += deltaDown;
            } else if (m.trafficType == "DIRECT") {
                directUpDelta += deltaUp;
                directDownDelta += deltaDown;
            } else if (m.trafficType == "REJECT") {
                rejectUpDelta += deltaUp;
                rejectDownDelta += deltaDown;
            }
        }

        if (buildLiveRows) {
            LiveConnectionRow lr;
            lr.id = std::move(id);
            lr.source = "proxy";
            lr.trafficType = std::move(m.trafficType);
            lr.process = std::move(m.process);
            lr.host = std::move(m.host);
            lr.destIp = std::move(m.destIp);
            lr.destPort = m.destPort;
            lr.srcPort = m.srcPort;
            lr.sourceIp = std::move(m.sourceIp);
            lr.inboundIp = std::move(m.inboundIp);
            lr.inboundPort = m.inboundPort;
            lr.inboundType = std::move(m.inboundType);
            lr.inboundName = std::move(m.inboundName);
            lr.clientKind = m.clientKind;
            lr.protocol = std::move(m.protocol);
            lr.rule = std::move(m.rule);
            lr.outbound = std::move(m.outbound);
            lr.chainSummary = std::move(m.chainSummary);
            lr.startedEpochSec = m.startedEpochSec;
            lr.uploadBytes = up;
            lr.downloadBytes = down;
            lr.uploadRateBps = static_cast<int64_t>(static_cast<double>(deltaUp) / elapsedSec);
            lr.downloadRateBps = static_cast<int64_t>(static_cast<double>(deltaDown) / elapsedSec);
            lr.viaProcessProxy = viaProcessProxy;
            snap.liveConnections.push_back(std::move(lr));
        }
    }

    prevState_ = std::move(currentState);
    bootstrapped_ = true;
    deduplicator_.SetProxyConnected(true);

    ProbeHealth h;
    h.state = ProbeHealthState::Connected;
    h.endpointLabel = endpointLabel;
    h.kernelVersion = kernelVersion_;
    h.statusKey = "Probe.Proxy.Connected";
    h.activeFlows = static_cast<int>(prevState_.size());
    h.usingWebSocket = usingWebSocket;
    h.logsStreamConnected = logsStreamConnected_.load(std::memory_order_relaxed);
    h.parsedLogEvents = parsedLogEvents_.load(std::memory_order_relaxed);
    h.parsedLogErrors = parsedLogErrors_.load(std::memory_order_relaxed);
    h.lastSuccessEpochMs = CurrentUtcEpochMillis();
    SetHealth(h);

    snap.health = std::move(h);
    snap.status = StatusText();
    snap.proxyDownBps = static_cast<int64_t>(static_cast<double>(proxyDownDelta) / elapsedSec);
    snap.proxyUpBps = static_cast<int64_t>(static_cast<double>(proxyUpDelta) / elapsedSec);
    snap.directDownBps = static_cast<int64_t>(static_cast<double>(directDownDelta) / elapsedSec);
    snap.directUpBps = static_cast<int64_t>(static_cast<double>(directUpDelta) / elapsedSec);
    snap.rejectDownBps = static_cast<int64_t>(static_cast<double>(rejectDownDelta) / elapsedSec);
    snap.rejectUpBps = static_cast<int64_t>(static_cast<double>(rejectUpDelta) / elapsedSec);
    snap.liveDownloadBps = snap.proxyDownBps + snap.directDownBps + snap.rejectDownBps;
    snap.liveUploadBps = snap.proxyUpBps + snap.directUpBps + snap.rejectUpBps;

    if (callback_) callback_(std::move(snap));
}

} // namespace tl
