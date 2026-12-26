#include "ProxyApiProbe.h"
#include "../common/Json.h"
#include "../core/Logger.h"
#include "../services/LanDeviceService.h"
#include "../services/Localization.h"
#include "../services/ProcessPathService.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <set>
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

std::string ExtractLeafOutboundFromLog(std::string_view raw) {
    std::string cur = TrimAscii(raw);
    if (cur.empty()) return "<unknown>";
    if (IsDirectTarget(cur) || IsRejectTarget(cur)) return cur;

    // 兼容 "Group --> Auto --> Node" 形式
    size_t arrow = cur.rfind(" --> ");
    if (arrow != std::string::npos && arrow + 5 < cur.size()) {
        cur = TrimAscii(std::string_view(cur).substr(arrow + 5));
    }

    // 兼容 "Proxy[Auto[Node-SG]]" 与 "[Fast] Proxy[NodeA]" 形式，用括号深度精准定位最外层尾随 [...]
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
        // 避免把 "HK[IPLC]" 这类纯标签后缀拆成 "IPLC"（仅当内层仍包含选择链或外层看起来是策略组/含内层 [] 时解包，或外层长于 2 字符）
        if (matchOpen <= 2 && inner.find('[') == std::string::npos) break;
        cur = std::move(inner);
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

std::string UrlEncodeQueryValue(std::string_view raw) {
    std::string out;
    out.reserve(raw.size() * 3);
    static constexpr char kHex[] = "0123456789ABCDEF";
    for (unsigned char c : raw) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0x0F]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
    return out;
}

bool IsLocalControllerHost(std::string_view host) {
    std::string h = TrimAscii(host);
    if (h.size() >= 2 && h.front() == '[' && h.back() == ']') {
        h = h.substr(1, h.size() - 2);
    }
    return h == "127.0.0.1" || h == "::1" || EqualsIgnoreCase(h, "localhost");
}

SOCKET ConnectTcpInterruptible(const std::string& rawHost, int port, int timeoutMs, const std::atomic<bool>& stopFlag) {
    std::string host = TrimAscii(rawHost);
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        host = host.substr(1, host.size() - 2);
    }
    if (host.empty() || port <= 0 || port > 65535) return INVALID_SOCKET;

    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    addrinfo* res = nullptr;
    std::string portStr = std::to_string(port);
    if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0 || !res) return INVALID_SOCKET;

    SOCKET sock = INVALID_SOCKET;
    for (addrinfo* p = res; p != nullptr && !stopFlag.load(std::memory_order_acquire); p = p->ai_next) {
        SOCKET s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        int rc = connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen));
        if (rc == 0) {
            sock = s;
            break;
        }
        if (WSAGetLastError() == WSAEWOULDBLOCK) {
            int elapsed = 0;
            bool connected = false;
            while (elapsed < timeoutMs && !stopFlag.load(std::memory_order_acquire)) {
                WSAPOLLFD pfd{};
                pfd.fd = s;
                pfd.events = POLLWRNORM;
                int slice = std::min(200, timeoutMs - elapsed);
                int pr = WSAPoll(&pfd, 1, slice);
                elapsed += slice;
                if (pr > 0) {
                    int soErr = 0;
                    int soLen = sizeof(soErr);
                    if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &soLen) == 0 && soErr == 0 &&
                        !(pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
                        connected = true;
                    }
                    break;
                }
                if (pr < 0) break;
            }
            if (connected) {
                sock = s;
                break;
            }
        }
        closesocket(s);
    }
    freeaddrinfo(res);
    return sock;
}

bool TcpWriteAllInterruptible(SOCKET s, const void* data, size_t len, const std::atomic<bool>& stopFlag, int timeoutMs) {
    const char* ptr = static_cast<const char*>(data);
    size_t sent = 0;
    int elapsed = 0;
    while (sent < len && !stopFlag.load(std::memory_order_acquire)) {
        int n = send(s, ptr + sent, static_cast<int>(std::min<size_t>(len - sent, 65536)), 0);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            elapsed = 0;
            continue;
        }
        if (n < 0 && WSAGetLastError() == WSAEWOULDBLOCK) {
            if (elapsed >= timeoutMs) return false;
            WSAPOLLFD pfd{};
            pfd.fd = s;
            pfd.events = POLLWRNORM;
            int slice = std::min(150, timeoutMs - elapsed);
            int pr = WSAPoll(&pfd, 1, slice);
            elapsed += slice;
            if (pr < 0 || (pr > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)))) return false;
            continue;
        }
        return false;
    }
    return sent == len;
}

// 返回 >0 字节数，0=EOF，-1=错误，-2=超时或取消
int TcpReadSomeInterruptible(SOCKET s, void* buf, size_t maxLen, const std::atomic<bool>& stopFlag, int timeoutMs) {
    int elapsed = 0;
    while (!stopFlag.load(std::memory_order_acquire)) {
        int n = recv(s, static_cast<char*>(buf), static_cast<int>(std::min<size_t>(maxLen, 65536)), 0);
        if (n > 0) return n;
        if (n == 0) return 0;
        if (WSAGetLastError() != WSAEWOULDBLOCK) return -1;
        if (elapsed >= timeoutMs) return -2;
        WSAPOLLFD pfd{};
        pfd.fd = s;
        pfd.events = POLLRDNORM;
        int slice = std::min(150, timeoutMs - elapsed);
        int pr = WSAPoll(&pfd, 1, slice);
        elapsed += slice;
        if (pr < 0) return -1;
        if (pr > 0 && (pfd.revents & (POLLERR | POLLNVAL))) return -1;
        if (pr > 0 && (pfd.revents & (POLLRDNORM | POLLHUP))) {
            int n2 = recv(s, static_cast<char*>(buf), static_cast<int>(std::min<size_t>(maxLen, 65536)), 0);
            if (n2 >= 0) return n2;
            if (WSAGetLastError() != WSAEWOULDBLOCK) return -1;
        }
    }
    return -2;
}

std::vector<uint8_t> BuildMaskedPongFrame(const std::string& payload) {
    size_t plen = std::min<size_t>(payload.size(), 125); // RFC 6455 control frame max 125 bytes
    uint8_t mask[4] = { 0x12u, 0x34u, 0x56u, 0x78u };
    std::vector<uint8_t> out;
    out.reserve(6 + plen);
    out.push_back(0x8Au);
    out.push_back(static_cast<uint8_t>(0x80u | plen));
    out.insert(out.end(), mask, mask + 4);
    for (size_t i = 0; i < plen; ++i) {
        out.push_back(static_cast<uint8_t>(static_cast<uint8_t>(payload[i]) ^ mask[i & 3]));
    }
    return out;
}

// 增量 HTTP Chunked 解码器（供 /logs HTTP 200 回退模式使用）
struct ChunkedStreamDecoder {
    enum class State { SizeLine, Data, DataCrlf, Done };
    State state = State::SizeLine;
    size_t remaining = 0;
    std::string raw;

    bool Feed(std::string_view data, std::string& outDecoded) {
        raw.append(data.data(), data.size());
        while (state != State::Done) {
            if (state == State::SizeLine) {
                size_t crlf = raw.find("\r\n");
                if (crlf == std::string::npos) {
                    if (raw.size() > 4096) return false;
                    break;
                }
                std::string line = raw.substr(0, crlf);
                raw.erase(0, crlf + 2);
                size_t semi = line.find(';');
                if (semi != std::string::npos) line.resize(semi);
                line = TrimAscii(line);
                if (line.empty()) return false;
                char* ep = nullptr;
                unsigned long long sz = std::strtoull(line.c_str(), &ep, 16);
                if (!ep || ep == line.c_str() || sz > 16ULL * 1024ULL * 1024ULL) return false;
                remaining = static_cast<size_t>(sz);
                if (remaining == 0) {
                    state = State::Done;
                    break;
                }
                state = State::Data;
            } else if (state == State::Data) {
                if (raw.empty()) break;
                size_t take = std::min(remaining, raw.size());
                outDecoded.append(raw.data(), take);
                raw.erase(0, take);
                remaining -= take;
                if (remaining == 0) state = State::DataCrlf;
            } else if (state == State::DataCrlf) {
                if (raw.size() < 2) break;
                raw.erase(0, 2);
                state = State::SizeLine;
            }
        }
        return true;
    }
};

// 解析完整 chunked 响应体，返回 true 仅当遇到完整 0\r\n 终结块
bool TryDecodeCompleteChunked(std::string_view body, std::string& out) {
    out.clear();
    size_t idx = 0;
    while (idx < body.size()) {
        size_t lineEnd = body.find("\r\n", idx);
        if (lineEnd == std::string_view::npos) return false;
        std::string sizeStr(body.substr(idx, lineEnd - idx));
        size_t semi = sizeStr.find(';');
        if (semi != std::string::npos) sizeStr.resize(semi);
        sizeStr = TrimAscii(sizeStr);
        if (sizeStr.empty()) return false;
        char* end = nullptr;
        unsigned long long chunkSize = std::strtoull(sizeStr.c_str(), &end, 16);
        if (!end || end == sizeStr.c_str()) return false;
        if (chunkSize == 0) {
            return body.find("\r\n\r\n", lineEnd) != std::string_view::npos ||
                   (lineEnd + 4 <= body.size() && body.substr(lineEnd, 4) == "\r\n\r\n");
        }
        size_t dataStart = lineEnd + 2;
        if (dataStart + chunkSize + 2 > body.size()) return false;
        out.append(body.substr(dataStart, static_cast<size_t>(chunkSize)));
        idx = dataStart + static_cast<size_t>(chunkSize) + 2;
    }
    return false;
}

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

ProxyRuntimeInfo ProxyApiProbe::RuntimeInfo() const {
    std::lock_guard<std::mutex> lock(statusMutex_);
    return runtimeInfo_;
}

ClashCoreInfo ProxyApiProbe::CoreInfo() const {
    std::lock_guard<std::mutex> lock(statusMutex_);
    return coreInfo_;
}

void ProxyApiProbe::SetAttributionResolver(SourcePortAttributionResolver resolver) {
    std::lock_guard<std::mutex> lock(hookMutex_);
    attributionResolver_ = std::move(resolver);
}

void ProxyApiProbe::SetRuntimeInfoCallback(RuntimeInfoCallback cb) {
    std::lock_guard<std::mutex> lock(hookMutex_);
    runtimeInfoCallback_ = std::move(cb);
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

bool ProxyApiProbe::ParseProxyLogPayload(std::string_view /*logLevel*/, std::string_view payload, ParsedProxyLogEvent& out) {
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
        // 拨号失败告警格式：
        // dial DIRECT (match GeoSite/cn) 127.0.0.1:2042(chrome.exe) --> dm84.tv:443 error: dial tcp 174.37.175.229:443: i/o timeout
        // dial DIRECT 127.0.0.1:2042(chrome.exe) --> dm84.tv:443 error: ...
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
            // 无 (match ...) 子句时，自右向左定位 srcToken（兼容带空格的出站节点名）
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
        out.outbound = ExtractLeafOutboundFromLog(outboundRaw);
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

    // 正常路由 / 拦截日志格式：
    // 127.0.0.1:54321(chrome.exe) --> dm84.tv:443 match GeoSite(cn) using DIRECT
    // 127.0.0.1:54321(chrome.exe) --> ads.example.com:443 match DomainSuffix(example.com) using REJECT
    // 127.0.0.1:54321 --> 1.1.1.1:443 doesn't match any rule using DIRECT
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

    out.outbound = ExtractLeafOutboundFromLog(outboundRaw);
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

void ProxyApiProbe::UpdateCoreInfo(const ClashCoreInfo& info, bool forceNotify) {
    ProxyRuntimeInfo rt = info.ToRuntimeInfo();
    bool coreChanged = false;
    bool rtChanged = false;
    {
        std::lock_guard<std::mutex> lock(statusMutex_);
        coreChanged = forceNotify || !hasPublishedCoreInfo_ || (coreInfo_ != info);
        rtChanged = forceNotify || !hasPublishedCoreInfo_ ||
                    runtimeInfo_.valid != rt.valid ||
                    runtimeInfo_.mixedPort != rt.mixedPort ||
                    runtimeInfo_.socksPort != rt.socksPort ||
                    runtimeInfo_.httpPort != rt.httpPort ||
                    runtimeInfo_.tunEnabled != rt.tunEnabled ||
                    runtimeInfo_.snifferEnabled != rt.snifferEnabled ||
                    runtimeInfo_.tunStack != rt.tunStack;
        coreInfo_ = info;
        runtimeInfo_ = rt;
        hasPublishedCoreInfo_ = true;
    }
    if (coreChanged || rtChanged) {
        ClashCoreInfoCallback coreCb;
        RuntimeInfoCallback rtCb;
        {
            std::lock_guard<std::mutex> lock(hookMutex_);
            coreCb = clashCoreInfoCallback_;
            rtCb = runtimeInfoCallback_;
        }
        if (coreChanged && coreCb) coreCb(info);
        if (rtChanged && rtCb) rtCb(rt);
    }
}

void ProxyApiProbe::RefreshRuntimeInfoIfStale(const AppConfig& cfg, bool force) {
    auto now = std::chrono::steady_clock::now();
    if (!force && lastRuntimePoll_.time_since_epoch().count() != 0 &&
        (now - lastRuntimePoll_) < std::chrono::seconds(10)) {
        return;
    }
    lastRuntimePoll_ = now;
    ClashCoreInfo info = FetchClashCoreInfo(cfg);
    // 无论成功还是拉取失败均同步推送，失败时确保 apiConnected=false, snifferKnown=false
    UpdateCoreInfo(info, false);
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
    stopRequested_.store(false);
    if (stopEvent_) ResetEvent(stopEvent_);
    bootstrapped_ = false;
    prevState_.clear();
    activePipeName_.clear();
    kernelVersion_.clear();
    logsStreamConnected_.store(false, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lock(dedupLogMutex_);
        seenFromConns_.clear();
        countedFromLogs_.clear();
        pendingInfoLogs_.clear();
        lastDedupPrune_ = {};
    }

    ProbeHealth h;
    h.state = ProbeHealthState::Connecting;
    h.statusKey = "Probe.Proxy.Starting";
    SetHealth(std::move(h));

    running_.store(true);
    worker_ = std::thread([this]() { PollLoop(); });
    logWorker_ = std::thread([this]() { LogStreamLoop(); });
    Logger::Info("ProxyApiProbe", "ProxyApiProbe started (connections + full-event log stream).");
}

void ProxyApiProbe::Stop() {
    if (!running_.load() && !worker_.joinable() && !logWorker_.joinable()) return;
    {
        std::lock_guard<std::mutex> lk(sleepMutex_);
        stopRequested_.store(true, std::memory_order_release);
    }
    if (stopEvent_) SetEvent(stopEvent_);
    sleepCv_.notify_all();
    if (worker_.joinable()) worker_.join();
    if (logWorker_.joinable()) logWorker_.join();
    running_.store(false);
    logsStreamConnected_.store(false, std::memory_order_relaxed);
    deduplicator_.SetProxyConnected(false);
    deduplicator_.SetActiveProxyPid(0);
    lastRuntimePoll_ = {};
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

void ProxyApiProbe::ResetState(ProbeHealthState state, const std::string& statusKey, const std::string& detail) {
    bootstrapped_ = false;
    prevState_.clear();
    lastRuntimePoll_ = {};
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

int64_t ProxyApiProbe::ParseIsoTimestampSec(const std::string& iso) {
    return ParseIsoUtcToEpoch(iso);
}

std::string ProxyApiProbe::DecodeChunked(std::string_view body) {
    std::string out;
    out.reserve(body.size());
    size_t idx = 0;
    while (idx < body.size()) {
        size_t lineEnd = body.find("\r\n", idx);
        if (lineEnd == std::string_view::npos) break;
        std::string sizeLine = TrimAscii(body.substr(idx, lineEnd - idx));
        size_t semi = sizeLine.find(';');
        if (semi != std::string::npos) sizeLine = sizeLine.substr(0, semi);
        char* end = nullptr;
        unsigned long chunkSize = std::strtoul(sizeLine.c_str(), &end, 16);
        if (!end || chunkSize == 0) break;
        size_t dataStart = lineEnd + 2;
        if (dataStart >= body.size()) break;
        size_t avail = std::min<size_t>(chunkSize, body.size() - dataStart);
        out.append(body.substr(dataStart, avail));
        idx = dataStart + avail + 2;
    }
    return out;
}

bool ProxyApiProbe::PipeWriteAll(HANDLE hPipe, const void* data, size_t len, HANDLE stopEvent, DWORD timeoutMs) {
    const uint8_t* ptr = static_cast<const uint8_t*>(data);
    size_t sent = 0;
    HANDLE ioEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ioEvt) return false;

    bool ok = true;
    while (sent < len) {
        ResetEvent(ioEvt);
        OVERLAPPED ov{};
        ov.hEvent = ioEvt;
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - sent, 65536));
        DWORD written = 0;
        if (!WriteFile(hPipe, ptr + sent, chunk, &written, &ov)) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) {
                ok = false;
                break;
            }
            HANDLE waits[2] = { ioEvt, stopEvent };
            DWORD count = stopEvent ? 2 : 1;
            DWORD wr = WaitForMultipleObjects(count, waits, FALSE, timeoutMs);
            if (wr != WAIT_OBJECT_0) {
                CancelIoEx(hPipe, &ov);
                // 必须同步等待内核 IRP 完成，禁止在栈上 ov 仍被内核引用时释放栈帧
                GetOverlappedResult(hPipe, &ov, &written, TRUE);
                ok = false;
                break;
            }
            if (!GetOverlappedResult(hPipe, &ov, &written, FALSE) || written == 0) {
                ok = false;
                break;
            }
        }
        sent += written;
    }
    CloseHandle(ioEvt);
    return ok;
}

int ProxyApiProbe::PipeReadSome(HANDLE hPipe, void* buf, size_t maxLen, HANDLE stopEvent, DWORD timeoutMs) {
    HANDLE ioEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ioEvt) return -1;

    OVERLAPPED ov{};
    ov.hEvent = ioEvt;
    DWORD bytesRead = 0;
    int result = -1;

    if (ReadFile(hPipe, buf, static_cast<DWORD>(maxLen), &bytesRead, &ov)) {
        result = static_cast<int>(bytesRead);
    } else {
        DWORD err = GetLastError();
        if (err == ERROR_IO_PENDING) {
            HANDLE waits[2] = { ioEvt, stopEvent };
            DWORD count = stopEvent ? 2 : 1;
            DWORD wr = WaitForMultipleObjects(count, waits, FALSE, timeoutMs);
            if (wr == WAIT_OBJECT_0) {
                if (GetOverlappedResult(hPipe, &ov, &bytesRead, FALSE)) {
                    result = static_cast<int>(bytesRead);
                } else {
                    DWORD gorErr = GetLastError();
                    if (gorErr == ERROR_MORE_DATA && bytesRead > 0) result = static_cast<int>(bytesRead);
                    else result = (gorErr == ERROR_BROKEN_PIPE) ? 0 : -1;
                }
            } else {
                CancelIoEx(hPipe, &ov);
                // 同步回收内核 IRP：若数据在超时临界瞬间实际已读出，直接返回已读字节，彻底消除栈 UAF 与 WS 帧失步
                if (GetOverlappedResult(hPipe, &ov, &bytesRead, TRUE) && bytesRead > 0) {
                    result = static_cast<int>(bytesRead);
                } else {
                    DWORD gorErr = GetLastError();
                    if (gorErr == ERROR_MORE_DATA && bytesRead > 0) result = static_cast<int>(bytesRead);
                    else if (gorErr == ERROR_BROKEN_PIPE) result = 0;
                    else result = -2;
                }
            }
        } else if (err == ERROR_MORE_DATA) {
            if (GetOverlappedResult(hPipe, &ov, &bytesRead, TRUE)) {
                result = static_cast<int>(bytesRead);
            } else {
                result = static_cast<int>(bytesRead);
            }
        } else if (err == ERROR_BROKEN_PIPE) {
            result = 0;
        }
    }
    CloseHandle(ioEvt);
    return result;
}

bool ProxyApiProbe::PipeReadExact(HANDLE hPipe, void* buf, size_t len, HANDLE stopEvent, DWORD timeoutMs) {
    uint8_t* ptr = static_cast<uint8_t*>(buf);
    size_t got = 0;
    while (got < len) {
        int r = PipeReadSome(hPipe, ptr + got, len - got, stopEvent, timeoutMs);
        if (r <= 0) return false;
        got += static_cast<size_t>(r);
    }
    return true;
}

bool ProxyApiProbe::QueryNamedPipe(
    const std::string& pipeName,
    const std::string& method,
    const std::string& path,
    const std::string& secret,
    std::string& outBody,
    std::string& outErr,
    HANDLE stopEvent,
    uint32_t* outServerPid) {
    std::wstring fullPipe = L"\\\\.\\pipe\\" + Utf8ToWide(pipeName);
    WaitNamedPipeW(fullPipe.c_str(), 1200);

    HANDLE hPipe = CreateFileW(
        fullPipe.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED,
        nullptr);

    if (hPipe == INVALID_HANDLE_VALUE) {
        outErr = "Pipe open failed (" + std::to_string(GetLastError()) + ")";
        return false;
    }

    if (outServerPid) {
        ULONG pid = 0;
        if (GetNamedPipeServerProcessId(hPipe, &pid)) {
            *outServerPid = static_cast<uint32_t>(pid);
        }
    }

    std::string req = method + " " + path + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n";
    std::string trimmedSecret = TrimAscii(secret);
    if (!trimmedSecret.empty()) {
        req += "Authorization: Bearer " + trimmedSecret + "\r\n";
    }
    req += "\r\n";

    if (!PipeWriteAll(hPipe, req.data(), req.size(), stopEvent, 3000)) {
        outErr = "Pipe write timeout/error";
        CloseHandle(hPipe);
        return false;
    }

    std::string raw;
    raw.reserve(32768);
    char buf[16384];
    constexpr size_t kMaxHttpBytes = 32 * 1024 * 1024;
    size_t headerEnd = std::string::npos;
    bool isChunked = false;
    int64_t contentLength = -1;

    bool readErrorOrTimeout = false;
    bool chunkedDone = false;
    std::string decodedChunked;
    while (true) {
        int r = PipeReadSome(hPipe, buf, sizeof(buf), stopEvent, 3500);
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
                isChunked = ContainsIgnoreCase(hdr, "transfer-encoding: chunked");
                std::string hdrLower = ToLowerAscii(hdr);
                size_t clPos = hdrLower.find("content-length:");
                if (clPos != std::string::npos) {
                    size_t valStart = clPos + 15;
                    size_t valEnd = hdrLower.find("\r\n", valStart);
                    std::string clStr = TrimAscii(hdr.substr(valStart, valEnd == std::string::npos ? std::string_view::npos : valEnd - valStart));
                    char* ep = nullptr;
                    long long cl = std::strtoll(clStr.c_str(), &ep, 10);
                    if (ep && ep != clStr.c_str() && cl >= 0) contentLength = cl;
                }
            }
        }
        if (headerEnd != std::string::npos) {
            size_t bodyLen = raw.size() - (headerEnd + 4);
            if (contentLength >= 0 && static_cast<int64_t>(bodyLen) >= contentLength) break;
            if (isChunked && TryDecodeCompleteChunked(std::string_view(raw.data() + headerEnd + 4, bodyLen), decodedChunked)) {
                chunkedDone = true;
                break;
            }
        }
    }
    CloseHandle(hPipe);

    size_t sep = headerEnd != std::string::npos ? headerEnd : raw.find("\r\n\r\n");
    if (sep == std::string::npos) {
        outErr = readErrorOrTimeout ? "Pipe read timeout/error" : "Missing HTTP header boundary";
        return false;
    }

    std::string_view headerView(raw.data(), sep);
    size_t firstLineEnd = headerView.find("\r\n");
    std::string_view statusLine = firstLineEnd == std::string_view::npos ? headerView : headerView.substr(0, firstLineEnd);
    if (statusLine.find(" 200") == std::string_view::npos && statusLine.find(" 204") == std::string_view::npos) {
        outErr = "HTTP status: " + std::string(statusLine);
        return false;
    }

    std::string_view bodyView(raw.data() + sep + 4, raw.size() - sep - 4);
    if (contentLength >= 0 && static_cast<int64_t>(bodyView.size()) < contentLength) {
        outErr = "Truncated HTTP response";
        return false;
    }
    if (isChunked) {
        if (chunkedDone) {
            outBody = std::move(decodedChunked);
        } else if (TryDecodeCompleteChunked(bodyView, decodedChunked)) {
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
    std::string& outErr) {
    HINTERNET hSession = WinHttpOpen(L"TrafficLens", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        outErr = "WinHttpOpen failed";
        return false;
    }

    WinHttpSetTimeouts(hSession, 3000, 3000, 3000, 4000);

    std::wstring wHost = Utf8ToWide(TrimAscii(host));
    HINTERNET hConnect = WinHttpConnect(hSession, wHost.c_str(), static_cast<INTERNET_PORT>(port), 0);
    if (!hConnect) {
        outErr = "Connect failed (" + host + ":" + std::to_string(port) + ")";
        WinHttpCloseHandle(hSession);
        return false;
    }

    std::wstring wMethod = Utf8ToWide(method);
    std::wstring wPath = Utf8ToWide(path);
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, wMethod.c_str(), wPath.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!hRequest) {
        outErr = "WinHttpOpenRequest failed";
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return false;
    }

    std::string trimmedSecret = TrimAscii(secret);
    if (!trimmedSecret.empty()) {
        std::wstring authHeader = L"Authorization: Bearer " + Utf8ToWide(trimmedSecret) + L"\r\n";
        WinHttpAddRequestHeaders(hRequest, authHeader.c_str(), static_cast<DWORD>(-1L), WINHTTP_ADDREQ_FLAG_ADD);
    }

    bool ok = false;
    constexpr size_t kMaxHttpBytes = 32 * 1024 * 1024;
    if (WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX);
        if (statusCode == 200 || statusCode == 204) {
            outBody.clear();
            outBody.reserve(32768);
            bool readOk = true;
            while (true) {
                DWORD avail = 0;
                if (!WinHttpQueryDataAvailable(hRequest, &avail)) {
                    outErr = "WinHttpQueryDataAvailable failed (" + std::to_string(GetLastError()) + ")";
                    readOk = false;
                    break;
                }
                if (avail == 0) break;
                if (outBody.size() + avail > kMaxHttpBytes) {
                    outErr = "HTTP body exceeded limit";
                    readOk = false;
                    break;
                }
                size_t oldSize = outBody.size();
                outBody.resize(oldSize + avail);
                DWORD read = 0;
                if (!WinHttpReadData(hRequest, outBody.data() + oldSize, avail, &read)) {
                    outBody.resize(oldSize);
                    outErr = "WinHttpReadData failed (" + std::to_string(GetLastError()) + ")";
                    readOk = false;
                    break;
                }
                outBody.resize(oldSize + read);
                if (read == 0) break;
            }
            ok = readOk;
        } else {
            outErr = "HTTP " + std::to_string(statusCode);
        }
    } else {
        outErr = "HTTP error (" + std::to_string(GetLastError()) + ")";
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return ok;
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

ClashCoreInfo ProxyApiProbe::FetchClashCoreInfo(const AppConfig& config) {
    std::string body, err;
    bool ok = false;
    if (config.proxyEndpointMode == ProxyEndpointMode::AutoNamedPipe) {
        std::string pipe = DiscoverPipeName(config.preferredPipeName);
        if (!pipe.empty()) {
            ok = QueryNamedPipe(pipe, "GET", "/configs", config.manualSecret, body, err);
        }
    } else {
        ok = QueryTcpHttp(config.manualHost, config.manualPort, config.manualSecret, "GET", "/configs", body, err);
    }
    if (!ok) return ClashCoreInfo{};
    return ParseClashCoreInfoFromConfigsJson(body, config);
}

ProxyRuntimeInfo ProxyApiProbe::FetchRuntimeInfo(const AppConfig& config) {
    return FetchClashCoreInfo(config).ToRuntimeInfo();
}

std::vector<std::string> ProxyApiProbe::FetchProxyGroups(const AppConfig& config) {
    std::string body, err;
    bool ok = false;
    if (config.proxyEndpointMode == ProxyEndpointMode::AutoNamedPipe) {
        std::string pipe = DiscoverPipeName(config.preferredPipeName);
        if (!pipe.empty()) {
            ok = QueryNamedPipe(pipe, "GET", "/proxies", config.manualSecret, body, err);
        }
    } else {
        ok = QueryTcpHttp(config.manualHost, config.manualPort, config.manualSecret, "GET", "/proxies", body, err);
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

std::pair<bool, std::string> ProxyApiProbe::CloseConnection(const AppConfig& config, const std::string& connId) {
    if (connId.empty()) return { false, "Empty connection ID" };
    std::string body, err;
    std::string path = "/connections/" + connId;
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

bool ProxyApiProbe::RunNamedPipeWebSocket(const std::string& pipeName, const std::string& endpointLabel, const AppConfig& cfg) {
    std::wstring fullPipe = L"\\\\.\\pipe\\" + Utf8ToWide(pipeName);
    WaitNamedPipeW(fullPipe.c_str(), 1200);
    HANDLE hPipe = CreateFileW(
        fullPipe.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED,
        nullptr);
    if (hPipe == INVALID_HANDLE_VALUE) return false;

    ULONG serverPid = 0;
    if (GetNamedPipeServerProcessId(hPipe, &serverPid) && serverPid > 4) {
        deduplicator_.SetActiveProxyPid(static_cast<uint32_t>(serverPid));
    }

    std::string req =
        "GET /connections?interval=1000 HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n";
    std::string trimmedSecret = TrimAscii(cfg.manualSecret);
    if (!trimmedSecret.empty()) {
        req += "Authorization: Bearer " + trimmedSecret + "\r\n";
    }
    req += "\r\n";

    if (!PipeWriteAll(hPipe, req.data(), req.size(), stopEvent_, 3000)) {
        CloseHandle(hPipe);
        return false;
    }

    // 读取 HTTP 101 Upgrade 响应头，并将溢出在缓冲区中的首帧字节保留
    std::string preBuf;
    preBuf.reserve(4096);
    char tmp[2048];
    size_t hdrEnd = std::string::npos;
    while (hdrEnd == std::string::npos && preBuf.size() < 16384) {
        int r = PipeReadSome(hPipe, tmp, sizeof(tmp), stopEvent_, 3000);
        if (r <= 0) {
            CloseHandle(hPipe);
            return false;
        }
        preBuf.append(tmp, static_cast<size_t>(r));
        hdrEnd = preBuf.find("\r\n\r\n");
    }
    if (hdrEnd == std::string::npos) {
        CloseHandle(hPipe);
        return false;
    }

    std::string_view hdr(preBuf.data(), hdrEnd);
    size_t stEnd = hdr.find("\r\n");
    std::string_view statusLine = (stEnd == std::string_view::npos) ? hdr : hdr.substr(0, stEnd);
    if (statusLine.find(" 101 ") == std::string_view::npos && statusLine.find(" 101") != statusLine.size() - 4) {
        CloseHandle(hPipe);
        return false;
    }

    std::string leftover = preBuf.substr(hdrEnd + 4);
    size_t leftoverPos = 0;

    auto readExactBuffered = [&](void* dst, size_t need, DWORD timeoutMs) -> bool {
        uint8_t* out = static_cast<uint8_t*>(dst);
        size_t got = 0;
        if (leftoverPos < leftover.size()) {
            size_t avail = std::min(need, leftover.size() - leftoverPos);
            std::memcpy(out, leftover.data() + leftoverPos, avail);
            leftoverPos += avail;
            got += avail;
            if (leftoverPos >= leftover.size()) {
                leftover.clear();
                leftoverPos = 0;
            }
        }
        if (got < need) {
            return PipeReadExact(hPipe, out + got, need - got, stopEvent_, timeoutMs);
        }
        return true;
    };

    Logger::Info("ProxyApiProbe", "WebSocket stream active via named pipe: " + pipeName);
    std::string msgBuf;
    msgBuf.reserve(65536);
    bool inTextMessage = false;
    constexpr size_t kMaxWsMessageBytes = 32ULL * 1024ULL * 1024ULL;

    while (!stopRequested_.load(std::memory_order_acquire)) {
        AppConfig liveCfg = configProvider_();
        if (liveCfg.proxyEndpointMode != ProxyEndpointMode::AutoNamedPipe || !liveCfg.useWebSocketProxy) {
            break;
        }

        uint8_t hdr2[2]{};
        if (!readExactBuffered(hdr2, 2, 6000)) break;

        bool fin = (hdr2[0] & 0x80u) != 0;
        uint8_t opcode = hdr2[0] & 0x0Fu;
        bool masked = (hdr2[1] & 0x80u) != 0;
        uint64_t payloadLen = hdr2[1] & 0x7Fu;

        if (payloadLen == 126) {
            uint8_t ext[2]{};
            if (!readExactBuffered(ext, 2, 4000)) break;
            payloadLen = (static_cast<uint64_t>(ext[0]) << 8) | ext[1];
        } else if (payloadLen == 127) {
            uint8_t ext[8]{};
            if (!readExactBuffered(ext, 8, 4000)) break;
            payloadLen = 0;
            for (int i = 0; i < 8; ++i) payloadLen = (payloadLen << 8) | ext[i];
        }
        if (payloadLen > kMaxWsMessageBytes) break;

        uint8_t maskKey[4]{};
        if (masked) {
            if (!readExactBuffered(maskKey, 4, 4000)) break;
        }

        std::string frame;
        frame.resize(static_cast<size_t>(payloadLen));
        if (payloadLen > 0 && !readExactBuffered(frame.data(), static_cast<size_t>(payloadLen), 5000)) {
            break;
        }
        if (masked) {
            for (size_t i = 0; i < frame.size(); ++i) {
                frame[i] = static_cast<char>(static_cast<uint8_t>(frame[i]) ^ maskKey[i & 3]);
            }
        }

        if (opcode == 0x8) {
            break; // Close
        } else if (opcode == 0x9) {
            auto pong = BuildMaskedPongFrame(frame);
            PipeWriteAll(hPipe, pong.data(), pong.size(), stopEvent_, 1000);
            continue;
        } else if (opcode == 0xA) {
            continue; // Pong
        } else if (opcode == 0x2) {
            inTextMessage = false;
            msgBuf.clear();
            continue;
        } else if (opcode == 0x1 || (opcode == 0x0 && inTextMessage)) {
            if (opcode == 0x1) {
                msgBuf.clear();
                inTextMessage = true;
            }
            if (msgBuf.size() + frame.size() > kMaxWsMessageBytes) break;
            msgBuf.append(frame);
            if (fin) {
                inTextMessage = false;
                if (!msgBuf.empty()) {
                    RefreshRuntimeInfoIfStale(liveCfg, false);
                    ProcessConnectionsPayload(msgBuf, endpointLabel, isUiActiveProvider_(), true);
                    msgBuf.clear();
                }
            }
        }
    }

    CloseHandle(hPipe);
    return true;
}

bool ProxyApiProbe::RunTcpWebSocket(const AppConfig& cfg, const std::string& endpointLabel) {
    // 采用非阻塞 Winsock + WSAPoll 实现可瞬时中断的 TCP WebSocket，避免 WinHttpWebSocketReceive 永久阻塞 Stop()
    SOCKET sock = ConnectTcpInterruptible(cfg.manualHost, cfg.manualPort, 3000, stopRequested_);
    if (sock == INVALID_SOCKET) return false;

    std::string trimmedHost = TrimAscii(cfg.manualHost);
    std::string trimmedSecret = TrimAscii(cfg.manualSecret);
    std::string path = "/connections?interval=1000";
    if (!trimmedSecret.empty()) {
        path += "&token=" + UrlEncodeQueryValue(trimmedSecret);
    }
    std::string req =
        "GET " + path + " HTTP/1.1\r\n"
        "Host: " + trimmedHost + ":" + std::to_string(cfg.manualPort) + "\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n";
    if (!trimmedSecret.empty()) {
        req += "Authorization: Bearer " + trimmedSecret + "\r\n";
    }
    req += "\r\n";

    if (!TcpWriteAllInterruptible(sock, req.data(), req.size(), stopRequested_, 3000)) {
        closesocket(sock);
        return false;
    }

    std::string preBuf;
    preBuf.reserve(4096);
    char tmp[2048];
    size_t hdrEnd = std::string::npos;
    while (hdrEnd == std::string::npos && preBuf.size() < 16384) {
        int r = TcpReadSomeInterruptible(sock, tmp, sizeof(tmp), stopRequested_, 3000);
        if (r <= 0) {
            closesocket(sock);
            return false;
        }
        preBuf.append(tmp, static_cast<size_t>(r));
        hdrEnd = preBuf.find("\r\n\r\n");
    }
    if (hdrEnd == std::string::npos) {
        closesocket(sock);
        return false;
    }

    std::string_view hdr(preBuf.data(), hdrEnd);
    size_t stEnd = hdr.find("\r\n");
    std::string_view statusLine = (stEnd == std::string_view::npos) ? hdr : hdr.substr(0, stEnd);
    if (statusLine.find(" 101 ") == std::string_view::npos && statusLine.find(" 101") != statusLine.size() - 4) {
        closesocket(sock);
        return false;
    }

    if (IsLocalControllerHost(cfg.manualHost)) {
        uint32_t pid = DualDeduplicator::FindListeningTcpPid(static_cast<uint16_t>(cfg.manualPort));
        if (pid > 4) deduplicator_.SetActiveProxyPid(pid);
    }

    std::string leftover = preBuf.substr(hdrEnd + 4);
    size_t leftoverPos = 0;
    auto readExactBuffered = [&](void* dst, size_t need, int timeoutMs, bool allowIdleTimeout, bool& outIdleTimeout) -> bool {
        outIdleTimeout = false;
        uint8_t* out = static_cast<uint8_t*>(dst);
        size_t got = 0;
        if (leftoverPos < leftover.size()) {
            size_t avail = std::min(need, leftover.size() - leftoverPos);
            std::memcpy(out, leftover.data() + leftoverPos, avail);
            leftoverPos += avail;
            got += avail;
            if (leftoverPos >= leftover.size()) {
                leftover.clear();
                leftoverPos = 0;
            }
        }
        while (got < need) {
            int r = TcpReadSomeInterruptible(sock, out + got, need - got, stopRequested_, timeoutMs);
            if (r > 0) {
                got += static_cast<size_t>(r);
            } else if (r == -2 && allowIdleTimeout && got == 0 && !stopRequested_.load(std::memory_order_acquire)) {
                outIdleTimeout = true;
                return false;
            } else {
                return false;
            }
        }
        return true;
    };

    Logger::Info("ProxyApiProbe", "WebSocket stream active via TCP: " + endpointLabel);
    std::string msgBuf;
    msgBuf.reserve(65536);
    bool inTextMessage = false;
    int consecutiveTimeouts = 0;
    constexpr size_t kMaxWsMessageBytes = 32ULL * 1024ULL * 1024ULL;

    while (!stopRequested_.load(std::memory_order_acquire)) {
        AppConfig liveCfg = configProvider_();
        if (liveCfg.proxyEndpointMode != ProxyEndpointMode::ManualTcp || !liveCfg.useWebSocketProxy ||
            liveCfg.manualHost != cfg.manualHost || liveCfg.manualPort != cfg.manualPort ||
            liveCfg.manualSecret != cfg.manualSecret) {
            break;
        }

        uint8_t hdr2[2]{};
        bool idleTimeout = false;
        if (!readExactBuffered(hdr2, 2, 5000, true, idleTimeout)) {
            if (idleTimeout) {
                if (++consecutiveTimeouts >= 6) break;
                continue;
            }
            break;
        }
        consecutiveTimeouts = 0;

        bool fin = (hdr2[0] & 0x80u) != 0;
        uint8_t opcode = hdr2[0] & 0x0Fu;
        bool masked = (hdr2[1] & 0x80u) != 0;
        uint64_t payloadLen = hdr2[1] & 0x7Fu;
        bool dummyIdle = false;

        if (payloadLen == 126) {
            uint8_t ext[2]{};
            if (!readExactBuffered(ext, 2, 4000, false, dummyIdle)) break;
            payloadLen = (static_cast<uint64_t>(ext[0]) << 8) | ext[1];
        } else if (payloadLen == 127) {
            uint8_t ext[8]{};
            if (!readExactBuffered(ext, 8, 4000, false, dummyIdle)) break;
            payloadLen = 0;
            for (int i = 0; i < 8; ++i) payloadLen = (payloadLen << 8) | ext[i];
        }
        if (payloadLen > kMaxWsMessageBytes) break;

        uint8_t maskKey[4]{};
        if (masked) {
            if (!readExactBuffered(maskKey, 4, 4000, false, dummyIdle)) break;
        }

        std::string frame;
        frame.resize(static_cast<size_t>(payloadLen));
        if (payloadLen > 0 && !readExactBuffered(frame.data(), static_cast<size_t>(payloadLen), 5000, false, dummyIdle)) {
            break;
        }
        if (masked) {
            for (size_t i = 0; i < frame.size(); ++i) {
                frame[i] = static_cast<char>(static_cast<uint8_t>(frame[i]) ^ maskKey[i & 3]);
            }
        }

        if (opcode == 0x8) {
            break;
        } else if (opcode == 0x9) {
            auto pong = BuildMaskedPongFrame(frame);
            TcpWriteAllInterruptible(sock, pong.data(), pong.size(), stopRequested_, 1000);
            continue;
        } else if (opcode == 0xA) {
            continue;
        } else if (opcode == 0x2) {
            inTextMessage = false;
            msgBuf.clear();
            continue;
        } else if (opcode == 0x1 || (opcode == 0x0 && inTextMessage)) {
            if (opcode == 0x1) {
                msgBuf.clear();
                inTextMessage = true;
            }
            if (msgBuf.size() + frame.size() > kMaxWsMessageBytes) break;
            msgBuf.append(frame);
            if (fin) {
                inTextMessage = false;
                if (!msgBuf.empty()) {
                    RefreshRuntimeInfoIfStale(liveCfg, false);
                    ProcessConnectionsPayload(msgBuf, endpointLabel, isUiActiveProvider_(), true);
                    msgBuf.clear();
                }
            }
        }
    }

    closesocket(sock);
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

            // 查询一次版本与运行时配置（混合端口 / TUN / Sniffer 状态）
            if (kernelVersion_.empty()) {
                std::string verBody, verErr;
                uint32_t spid = 0;
                if (QueryNamedPipe(activePipeName_, "GET", "/version", cfg.manualSecret, verBody, verErr, stopEvent_, &spid)) {
                    kernelVersion_ = ExtractCoreVersionFromJson(verBody);
                    if (spid > 4) deduplicator_.SetActiveProxyPid(spid);
                }
                RefreshRuntimeInfoIfStale(cfg, true);
            } else {
                RefreshRuntimeInfoIfStale(cfg, false);
            }

            // 优先使用 WebSocket 长连接流，捕获后台短连接；失败后 60s 冷却再重试避免永久降级
            if (cfg.useWebSocketProxy && wsAllowedNow) {
                bool wsRan = RunNamedPipeWebSocket(activePipeName_, endpointLabel, cfg);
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
            ok = QueryNamedPipe(activePipeName_, "GET", "/connections", cfg.manualSecret, body, err, stopEvent_, &spid);
            if (ok && spid > 4) deduplicator_.SetActiveProxyPid(spid);
        } else {
            activePipeName_.clear();
            endpointLabel = TrimAscii(cfg.manualHost) + ":" + std::to_string(cfg.manualPort);

            if (kernelVersion_.empty()) {
                std::string verBody, verErr;
                if (QueryTcpHttp(cfg.manualHost, cfg.manualPort, cfg.manualSecret, "GET", "/version", verBody, verErr)) {
                    kernelVersion_ = ExtractCoreVersionFromJson(verBody);
                }
                RefreshRuntimeInfoIfStale(cfg, true);
            } else {
                RefreshRuntimeInfoIfStale(cfg, false);
            }

            if (cfg.useWebSocketProxy && wsAllowedNow) {
                bool wsRan = RunTcpWebSocket(cfg, endpointLabel);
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

            ok = QueryTcpHttp(cfg.manualHost, cfg.manualPort, cfg.manualSecret, "GET", "/connections", body, err);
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
    if (srcPort <= 0) {
        k.hostLower = ToLowerAscii(host);
    }
    return k;
}

void ProxyApiProbe::PruneDedupMapsLocked(std::chrono::steady_clock::time_point now) {
    if (lastDedupPrune_.time_since_epoch().count() != 0 &&
        (now - lastDedupPrune_) < std::chrono::seconds(5) &&
        seenFromConns_.size() < 4096 &&
        countedFromLogs_.size() < 4096) {
        return;
    }
    lastDedupPrune_ = now;
    for (auto it = seenFromConns_.begin(); it != seenFromConns_.end();) {
        if (it->second <= now) it = seenFromConns_.erase(it);
        else ++it;
    }
    for (auto it = countedFromLogs_.begin(); it != countedFromLogs_.end();) {
        if (it->second <= now) it = countedFromLogs_.erase(it);
        else ++it;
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
            countedFromLogs_[front.sig] = now + std::chrono::seconds(10);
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

    // DEBUG 级日志仅进入内存环形日志视图，绝不参与流量/连接统计，并施加速率上限防风暴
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
    bool parsed = ParseProxyLogPayload(level, payload, ev);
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

    // 还原经 TrafficLens 进程透明代理转发的原始业务进程
    if (ev.clientKind == static_cast<int>(ClientKind::Local) && ev.srcPort > 0 && ev.srcPort <= 65535) {
        std::string procLow = ToLowerAscii(ev.process);
        size_t slash = procLow.find_last_of("\\/");
        std::string procBase = (slash == std::string::npos) ? procLow : procLow.substr(slash + 1);
        if (procBase == CurrentExecutableBasenameLower() ||
            procBase == CurrentExecutableStemLower() ||
            ev.process == "<system/unknown>") {
            SourcePortAttributionResolver resolver;
            {
                std::lock_guard<std::mutex> lock(hookMutex_);
                resolver = attributionResolver_;
            }
            if (resolver) {
                bool isUdp = EqualsIgnoreCase(ev.protocol, "udp");
                std::string origProc, origPath;
                if (resolver(isUdp, static_cast<uint16_t>(ev.srcPort), origProc, origPath) && !origProc.empty()) {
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
            countedFromLogs_[sig] = now + std::chrono::seconds(10);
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
            countedFromLogs_[sig] = now + std::chrono::seconds(10);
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

bool ProxyApiProbe::RunNamedPipeLogsStream(const std::string& pipeName, const AppConfig& cfg) {
    std::wstring fullPipe = L"\\\\.\\pipe\\" + Utf8ToWide(pipeName);
    WaitNamedPipeW(fullPipe.c_str(), 1200);
    HANDLE hPipe = CreateFileW(
        fullPipe.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED,
        nullptr);
    if (hPipe == INVALID_HANDLE_VALUE) return false;

    std::string req =
        "GET /logs?level=debug HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n";
    std::string trimmedSecret = TrimAscii(cfg.manualSecret);
    if (!trimmedSecret.empty()) {
        req += "Authorization: Bearer " + trimmedSecret + "\r\n";
    }
    req += "\r\n";

    if (!PipeWriteAll(hPipe, req.data(), req.size(), stopEvent_, 3000)) {
        CloseHandle(hPipe);
        return false;
    }

    std::string preBuf;
    preBuf.reserve(4096);
    char tmp[2048];
    size_t hdrEnd = std::string::npos;
    while (hdrEnd == std::string::npos && preBuf.size() < 16384) {
        int r = PipeReadSome(hPipe, tmp, sizeof(tmp), stopEvent_, 3000);
        if (r <= 0) {
            CloseHandle(hPipe);
            return false;
        }
        preBuf.append(tmp, static_cast<size_t>(r));
        hdrEnd = preBuf.find("\r\n\r\n");
    }
    if (hdrEnd == std::string::npos) {
        CloseHandle(hPipe);
        return false;
    }

    std::string_view hdr(preBuf.data(), hdrEnd);
    size_t stEnd = hdr.find("\r\n");
    std::string_view statusLine = (stEnd == std::string_view::npos) ? hdr : hdr.substr(0, stEnd);
    bool isWs = (statusLine.find(" 101 ") != std::string_view::npos || statusLine.find(" 101") == statusLine.size() - 4);
    bool isHttp200 = (!isWs && (statusLine.find(" 200 ") != std::string_view::npos || statusLine.find(" 200") == statusLine.size() - 4));
    bool isChunkedHttp = isHttp200 && ContainsIgnoreCase(hdr, "transfer-encoding: chunked");
    if (!isWs && !isHttp200) {
        CloseHandle(hPipe);
        return false;
    }

    std::string leftover = preBuf.substr(hdrEnd + 4);
    size_t leftoverPos = 0;

    auto readExactBuffered = [&](void* dst, size_t need, DWORD timeoutMs, bool allowIdleTimeout, bool& outIdleTimeout) -> bool {
        outIdleTimeout = false;
        uint8_t* out = static_cast<uint8_t*>(dst);
        size_t got = 0;
        if (leftoverPos < leftover.size()) {
            size_t avail = std::min(need, leftover.size() - leftoverPos);
            std::memcpy(out, leftover.data() + leftoverPos, avail);
            leftoverPos += avail;
            got += avail;
            if (leftoverPos >= leftover.size()) {
                leftover.clear();
                leftoverPos = 0;
            }
        }
        while (got < need) {
            int r = PipeReadSome(hPipe, out + got, need - got, stopEvent_, timeoutMs);
            if (r > 0) {
                got += static_cast<size_t>(r);
            } else if (r == -2 && allowIdleTimeout && got == 0 && !stopRequested_.load()) {
                outIdleTimeout = true;
                return false;
            } else {
                return false;
            }
        }
        return true;
    };

    logsStreamConnected_.store(true, std::memory_order_relaxed);
    Logger::Info("ProxyApiProbe", std::string("Full-event log stream active via named pipe (") + (isWs ? "WS" : "HTTP") + "): " + pipeName);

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

    if (isWs) {
        std::string msgBuf;
        msgBuf.reserve(8192);
        bool inTextMessage = false;
        constexpr size_t kMaxLogWsMessageBytes = 4ULL * 1024ULL * 1024ULL;
        while (!stopRequested_.load(std::memory_order_acquire)) {
            AppConfig liveCfg = configProvider_();
            if (liveCfg.proxyEndpointMode != ProxyEndpointMode::AutoNamedPipe) break;

            uint8_t hdr2[2]{};
            bool idleTimeout = false;
            if (!readExactBuffered(hdr2, 2, 1500, true, idleTimeout)) {
                if (idleTimeout) {
                    maybeFlushBatch(true);
                    continue;
                }
                break;
            }

            bool fin = (hdr2[0] & 0x80u) != 0;
            uint8_t opcode = hdr2[0] & 0x0Fu;
            bool masked = (hdr2[1] & 0x80u) != 0;
            uint64_t payloadLen = hdr2[1] & 0x7Fu;
            bool dummyIdle = false;

            if (payloadLen == 126) {
                uint8_t ext[2]{};
                if (!readExactBuffered(ext, 2, 3000, false, dummyIdle)) break;
                payloadLen = (static_cast<uint64_t>(ext[0]) << 8) | ext[1];
            } else if (payloadLen == 127) {
                uint8_t ext[8]{};
                if (!readExactBuffered(ext, 8, 3000, false, dummyIdle)) break;
                payloadLen = 0;
                for (int i = 0; i < 8; ++i) payloadLen = (payloadLen << 8) | ext[i];
            }
            if (payloadLen > kMaxLogWsMessageBytes) break;

            uint8_t maskKey[4]{};
            if (masked) {
                if (!readExactBuffered(maskKey, 4, 3000, false, dummyIdle)) break;
            }

            std::string frame;
            frame.resize(static_cast<size_t>(payloadLen));
            if (payloadLen > 0 && !readExactBuffered(frame.data(), static_cast<size_t>(payloadLen), 4000, false, dummyIdle)) {
                break;
            }
            if (masked) {
                for (size_t i = 0; i < frame.size(); ++i) {
                    frame[i] = static_cast<char>(static_cast<uint8_t>(frame[i]) ^ maskKey[i & 3]);
                }
            }

            if (opcode == 0x8) {
                break;
            } else if (opcode == 0x9) {
                auto pong = BuildMaskedPongFrame(frame);
                PipeWriteAll(hPipe, pong.data(), pong.size(), stopEvent_, 1000);
                continue;
            } else if (opcode == 0xA) {
                continue;
            } else if (opcode == 0x2) {
                inTextMessage = false;
                msgBuf.clear();
                continue;
            } else if (opcode == 0x1 || (opcode == 0x0 && inTextMessage)) {
                if (opcode == 0x1) {
                    msgBuf.clear();
                    inTextMessage = true;
                }
                if (msgBuf.size() + frame.size() > kMaxLogWsMessageBytes) break;
                msgBuf.append(frame);
                if (fin) {
                    inTextMessage = false;
                    if (!msgBuf.empty()) {
                        HandleProxyLogJsonMessage(msgBuf, batchDeltas, batchEvents, rateWinStart, framesInWin, detailsInWin, debugInWin);
                        msgBuf.clear();
                        maybeFlushBatch(false);
                    }
                }
            }
        }
    } else {
        std::string lineBuf;
        ChunkedStreamDecoder chunkDec;
        char readBuf[4096];
        auto processLines = [&]() {
            size_t pos = 0;
            while (true) {
                size_t nl = lineBuf.find('\n', pos);
                if (nl == std::string::npos) break;
                std::string line = TrimAscii(std::string_view(lineBuf).substr(pos, nl - pos));
                pos = nl + 1;
                if (!line.empty() && line.front() == '{') {
                    HandleProxyLogJsonMessage(line, batchDeltas, batchEvents, rateWinStart, framesInWin, detailsInWin, debugInWin);
                }
            }
            if (pos > 0) lineBuf.erase(0, pos);
            if (lineBuf.size() > 262144) lineBuf.clear();
        };
        if (isChunkedHttp) {
            chunkDec.Feed(leftover, lineBuf);
        } else {
            lineBuf = std::move(leftover);
        }
        processLines();
        maybeFlushBatch(false);

        while (!stopRequested_.load(std::memory_order_acquire) && (!isChunkedHttp || chunkDec.state != ChunkedStreamDecoder::State::Done)) {
            AppConfig liveCfg = configProvider_();
            if (liveCfg.proxyEndpointMode != ProxyEndpointMode::AutoNamedPipe) break;

            int r = PipeReadSome(hPipe, readBuf, sizeof(readBuf), stopEvent_, 1500);
            if (r > 0) {
                if (isChunkedHttp) {
                    if (!chunkDec.Feed(std::string_view(readBuf, static_cast<size_t>(r)), lineBuf)) break;
                } else {
                    lineBuf.append(readBuf, static_cast<size_t>(r));
                }
                processLines();
                maybeFlushBatch(false);
            } else if (r == -2 && !stopRequested_.load(std::memory_order_acquire)) {
                maybeFlushBatch(true);
            } else {
                break;
            }
        }
    }

    DrainExpiredPendingInfoLogs(batchDeltas, batchEvents, false);
    EmitEventBatch(batchDeltas, batchEvents);
    logsStreamConnected_.store(false, std::memory_order_relaxed);
    CloseHandle(hPipe);
    return true;
}

bool ProxyApiProbe::RunTcpLogsStream(const AppConfig& cfg) {
    // 非阻塞 Winsock + WSAPoll：支持秒级中断、空闲定时落盘、WS 与 HTTP Chunked 双模式回退
    SOCKET sock = ConnectTcpInterruptible(cfg.manualHost, cfg.manualPort, 3000, stopRequested_);
    if (sock == INVALID_SOCKET) return false;

    std::string trimmedHost = TrimAscii(cfg.manualHost);
    std::string trimmedSecret = TrimAscii(cfg.manualSecret);
    std::string path = "/logs?level=debug";
    if (!trimmedSecret.empty()) {
        path += "&token=" + UrlEncodeQueryValue(trimmedSecret);
    }
    std::string req =
        "GET " + path + " HTTP/1.1\r\n"
        "Host: " + trimmedHost + ":" + std::to_string(cfg.manualPort) + "\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n";
    if (!trimmedSecret.empty()) {
        req += "Authorization: Bearer " + trimmedSecret + "\r\n";
    }
    req += "\r\n";

    if (!TcpWriteAllInterruptible(sock, req.data(), req.size(), stopRequested_, 3000)) {
        closesocket(sock);
        return false;
    }

    std::string preBuf;
    preBuf.reserve(4096);
    char tmp[2048];
    size_t hdrEnd = std::string::npos;
    while (hdrEnd == std::string::npos && preBuf.size() < 16384) {
        int r = TcpReadSomeInterruptible(sock, tmp, sizeof(tmp), stopRequested_, 3000);
        if (r <= 0) {
            closesocket(sock);
            return false;
        }
        preBuf.append(tmp, static_cast<size_t>(r));
        hdrEnd = preBuf.find("\r\n\r\n");
    }
    if (hdrEnd == std::string::npos) {
        closesocket(sock);
        return false;
    }

    std::string_view hdr(preBuf.data(), hdrEnd);
    size_t stEnd = hdr.find("\r\n");
    std::string_view statusLine = (stEnd == std::string_view::npos) ? hdr : hdr.substr(0, stEnd);
    bool isWs = (statusLine.find(" 101 ") != std::string_view::npos || statusLine.find(" 101") == statusLine.size() - 4);
    bool isHttp200 = (!isWs && (statusLine.find(" 200 ") != std::string_view::npos || statusLine.find(" 200") == statusLine.size() - 4));
    bool isChunkedHttp = isHttp200 && ContainsIgnoreCase(hdr, "transfer-encoding: chunked");
    if (!isWs && !isHttp200) {
        closesocket(sock);
        return false;
    }

    std::string leftover = preBuf.substr(hdrEnd + 4);
    size_t leftoverPos = 0;
    auto readExactBuffered = [&](void* dst, size_t need, int timeoutMs, bool allowIdleTimeout, bool& outIdleTimeout) -> bool {
        outIdleTimeout = false;
        uint8_t* out = static_cast<uint8_t*>(dst);
        size_t got = 0;
        if (leftoverPos < leftover.size()) {
            size_t avail = std::min(need, leftover.size() - leftoverPos);
            std::memcpy(out, leftover.data() + leftoverPos, avail);
            leftoverPos += avail;
            got += avail;
            if (leftoverPos >= leftover.size()) {
                leftover.clear();
                leftoverPos = 0;
            }
        }
        while (got < need) {
            int r = TcpReadSomeInterruptible(sock, out + got, need - got, stopRequested_, timeoutMs);
            if (r > 0) {
                got += static_cast<size_t>(r);
            } else if (r == -2 && allowIdleTimeout && got == 0 && !stopRequested_.load(std::memory_order_acquire)) {
                outIdleTimeout = true;
                return false;
            } else {
                return false;
            }
        }
        return true;
    };

    logsStreamConnected_.store(true, std::memory_order_relaxed);
    Logger::Info("ProxyApiProbe", std::string("Full-event log stream active via TCP (") + (isWs ? "WS" : "HTTP") + "): " + trimmedHost + ":" + std::to_string(cfg.manualPort));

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

    if (isWs) {
        std::string msgBuf;
        msgBuf.reserve(16384);
        bool inTextMessage = false;
        constexpr size_t kMaxLogWsMessageBytes = 4ULL * 1024ULL * 1024ULL;
        while (!stopRequested_.load(std::memory_order_acquire)) {
            AppConfig liveCfg = configProvider_();
            if (liveCfg.proxyEndpointMode != ProxyEndpointMode::ManualTcp ||
                liveCfg.manualHost != cfg.manualHost || liveCfg.manualPort != cfg.manualPort ||
                liveCfg.manualSecret != cfg.manualSecret) {
                break;
            }

            uint8_t hdr2[2]{};
            bool idleTimeout = false;
            if (!readExactBuffered(hdr2, 2, 1500, true, idleTimeout)) {
                if (idleTimeout) {
                    maybeFlushBatch(true);
                    continue;
                }
                break;
            }

            bool fin = (hdr2[0] & 0x80u) != 0;
            uint8_t opcode = hdr2[0] & 0x0Fu;
            bool masked = (hdr2[1] & 0x80u) != 0;
            uint64_t payloadLen = hdr2[1] & 0x7Fu;
            bool dummyIdle = false;

            if (payloadLen == 126) {
                uint8_t ext[2]{};
                if (!readExactBuffered(ext, 2, 3000, false, dummyIdle)) break;
                payloadLen = (static_cast<uint64_t>(ext[0]) << 8) | ext[1];
            } else if (payloadLen == 127) {
                uint8_t ext[8]{};
                if (!readExactBuffered(ext, 8, 3000, false, dummyIdle)) break;
                payloadLen = 0;
                for (int i = 0; i < 8; ++i) payloadLen = (payloadLen << 8) | ext[i];
            }
            if (payloadLen > kMaxLogWsMessageBytes) break;

            uint8_t maskKey[4]{};
            if (masked) {
                if (!readExactBuffered(maskKey, 4, 3000, false, dummyIdle)) break;
            }

            std::string frame;
            frame.resize(static_cast<size_t>(payloadLen));
            if (payloadLen > 0 && !readExactBuffered(frame.data(), static_cast<size_t>(payloadLen), 4000, false, dummyIdle)) {
                break;
            }
            if (masked) {
                for (size_t i = 0; i < frame.size(); ++i) {
                    frame[i] = static_cast<char>(static_cast<uint8_t>(frame[i]) ^ maskKey[i & 3]);
                }
            }

            if (opcode == 0x8) {
                break;
            } else if (opcode == 0x9) {
                auto pong = BuildMaskedPongFrame(frame);
                TcpWriteAllInterruptible(sock, pong.data(), pong.size(), stopRequested_, 1000);
                continue;
            } else if (opcode == 0xA) {
                continue;
            } else if (opcode == 0x2) {
                inTextMessage = false;
                msgBuf.clear();
                continue;
            } else if (opcode == 0x1 || (opcode == 0x0 && inTextMessage)) {
                if (opcode == 0x1) {
                    msgBuf.clear();
                    inTextMessage = true;
                }
                if (msgBuf.size() + frame.size() > kMaxLogWsMessageBytes) break;
                msgBuf.append(frame);
                if (fin) {
                    inTextMessage = false;
                    if (!msgBuf.empty()) {
                        HandleProxyLogJsonMessage(msgBuf, batchDeltas, batchEvents, rateWinStart, framesInWin, detailsInWin, debugInWin);
                        msgBuf.clear();
                        maybeFlushBatch(false);
                    }
                }
            }
        }
    } else {
        std::string lineBuf;
        ChunkedStreamDecoder chunkDec;
        char readBuf[4096];
        auto processLines = [&]() {
            size_t pos = 0;
            while (true) {
                size_t nl = lineBuf.find('\n', pos);
                if (nl == std::string::npos) break;
                std::string line = TrimAscii(std::string_view(lineBuf).substr(pos, nl - pos));
                pos = nl + 1;
                if (!line.empty() && line.front() == '{') {
                    HandleProxyLogJsonMessage(line, batchDeltas, batchEvents, rateWinStart, framesInWin, detailsInWin, debugInWin);
                }
            }
            if (pos > 0) lineBuf.erase(0, pos);
            if (lineBuf.size() > 262144) lineBuf.clear();
        };
        if (isChunkedHttp) {
            chunkDec.Feed(leftover, lineBuf);
        } else {
            lineBuf = std::move(leftover);
        }
        processLines();
        maybeFlushBatch(false);

        while (!stopRequested_.load(std::memory_order_acquire) && (!isChunkedHttp || chunkDec.state != ChunkedStreamDecoder::State::Done)) {
            AppConfig liveCfg = configProvider_();
            if (liveCfg.proxyEndpointMode != ProxyEndpointMode::ManualTcp ||
                liveCfg.manualHost != cfg.manualHost || liveCfg.manualPort != cfg.manualPort ||
                liveCfg.manualSecret != cfg.manualSecret) {
                break;
            }
            int r = TcpReadSomeInterruptible(sock, readBuf, sizeof(readBuf), stopRequested_, 1500);
            if (r > 0) {
                if (isChunkedHttp) {
                    if (!chunkDec.Feed(std::string_view(readBuf, static_cast<size_t>(r)), lineBuf)) break;
                } else {
                    lineBuf.append(readBuf, static_cast<size_t>(r));
                }
                processLines();
                maybeFlushBatch(false);
            } else if (r == -2 && !stopRequested_.load(std::memory_order_acquire)) {
                maybeFlushBatch(true);
            } else {
                break;
            }
        }
    }

    DrainExpiredPendingInfoLogs(batchDeltas, batchEvents, false);
    EmitEventBatch(batchDeltas, batchEvents);
    logsStreamConnected_.store(false, std::memory_order_relaxed);
    closesocket(sock);
    return true;
}

void ProxyApiProbe::LogStreamLoop() {
    while (!stopRequested_.load()) {
        AppConfig cfg = configProvider_();
        bool ran = false;
        if (cfg.proxyEndpointMode == ProxyEndpointMode::AutoNamedPipe) {
            std::string pipe = DiscoverPipeName(cfg.preferredPipeName);
            if (!pipe.empty()) {
                ran = RunNamedPipeLogsStream(pipe, cfg);
            }
        } else {
            ran = RunTcpLogsStream(cfg);
        }
        if (stopRequested_.load()) break;
        WaitInterruptible(ran ? 2000 : 4000);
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

        // 若该连接来自 TrafficLens 进程透明代理转发器，按协议类型与本机出站源端口精准还原原始业务进程归属
        if (m.clientKind == static_cast<int>(ClientKind::Local) && m.srcPort > 0 && m.srcPort <= 65535) {
            std::string procLow = ToLowerAscii(m.process);
            size_t slash = procLow.find_last_of("\\/");
            std::string procBase = (slash == std::string::npos) ? procLow : procLow.substr(slash + 1);
            if (procBase == CurrentExecutableBasenameLower() ||
                procBase == CurrentExecutableStemLower() ||
                m.process == "<system/unknown>") {
                SourcePortAttributionResolver resolver;
                {
                    std::lock_guard<std::mutex> lock(hookMutex_);
                    resolver = attributionResolver_;
                }
                if (resolver) {
                    bool isUdp = EqualsIgnoreCase(m.protocol, "udp");
                    std::string origProc, origPath;
                    if (resolver(isUdp, static_cast<uint16_t>(m.srcPort), origProc, origPath) && !origProc.empty()) {
                        m.process = std::move(origProc);
                        if (!origPath.empty()) {
                            ProcessPathService::RememberProcessPath(m.process, Utf8ToWide(origPath));
                        }
                    }
                }
            }
        }

        std::string normSrcIp = (m.clientKind == static_cast<int>(ClientKind::Local)) ? "127.0.0.1" : m.sourceIp;
        ConnSigKey sig = MakeConnSigKey(m.protocol, normSrcIp, m.srcPort, m.destPort, m.host);
        int64_t connInc = 0;
        if (isNewConn || hasDelta) {
            std::lock_guard<std::mutex> lock(dedupLogMutex_);
            PruneDedupMapsLocked(nowSteady);
            seenFromConns_[sig] = nowSteady + std::chrono::seconds(15);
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
