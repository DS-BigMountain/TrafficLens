#include "ProcessProxyEngine.h"
#include "../core/Logger.h"
#include "../probes/EtwNetworkProbe.h"
#include "../services/ProcessPathService.h"
#include <iphlpapi.h>
#include <mswsock.h>
#include <mstcpip.h>
#include <netfw.h>
#include <winternl.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>

namespace tl {

namespace {

constexpr ULONG kSystemProcessInformationClass = 5;
constexpr ULONG kSystemProcessIdInformationClass = 88;
constexpr const wchar_t* kFirewallRuleName = L"TrafficLens Process Proxy Local Relay";

struct TlUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct TlSystemProcessIdInformation {
    PVOID ProcessId;
    TlUnicodeString ImageName;
};

using FnNtQueryInformationProcess = NTSTATUS(NTAPI*)(
    HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength);

using FnNtQuerySystemInformation = LONG(NTAPI*)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength);

FnNtQueryInformationProcess GetNtQueryInformationProcessFn() {
    static FnNtQueryInformationProcess fn = []() -> FnNtQueryInformationProcess {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        return ntdll ? reinterpret_cast<FnNtQueryInformationProcess>(GetProcAddress(ntdll, "NtQueryInformationProcess")) : nullptr;
    }();
    return fn;
}

FnNtQuerySystemInformation GetNtQuerySystemInformationFn() {
    static FnNtQuerySystemInformation fn = []() -> FnNtQuerySystemInformation {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        return ntdll ? reinterpret_cast<FnNtQuerySystemInformation>(GetProcAddress(ntdll, "NtQuerySystemInformation")) : nullptr;
    }();
    return fn;
}

void EnableSeDebugPrivilegeOnce() {
    static std::atomic<bool> attempted{ false };
    if (attempted.exchange(true, std::memory_order_relaxed)) return;

    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return;
    }
    LUID luid{};
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    }
    CloseHandle(hToken);
}

bool EqualsOrdinalIgnoreCaseW(std::wstring_view a, std::wstring_view b) noexcept {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return CompareStringOrdinal(
        a.data(), static_cast<int>(a.size()),
        b.data(), static_cast<int>(b.size()),
        TRUE) == CSTR_EQUAL;
}

bool StartsWithOrdinalIgnoreCaseW(std::wstring_view text, std::wstring_view prefix) noexcept {
    if (text.size() < prefix.size()) return false;
    if (prefix.empty()) return true;
    return CompareStringOrdinal(
        text.data(), static_cast<int>(prefix.size()),
        prefix.data(), static_cast<int>(prefix.size()),
        TRUE) == CSTR_EQUAL;
}

wchar_t FoldCharOrdinalW(wchar_t c) noexcept {
    if (c >= L'A' && c <= L'Z') return static_cast<wchar_t>(c - L'A' + L'a');
    if (c < 128) return c;
    wchar_t out = c;
    LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, &c, 1, &out, 1, nullptr, nullptr, 0);
    return out;
}

bool WildcardMatchOrdinalIW(std::wstring_view pattern, std::wstring_view text) noexcept {
    size_t p = 0, t = 0, starIdx = std::wstring_view::npos, matchIdx = 0;
    while (t < text.size()) {
        if (p < pattern.size() && (pattern[p] == L'?' || FoldCharOrdinalW(pattern[p]) == FoldCharOrdinalW(text[t]))) {
            ++p;
            ++t;
        } else if (p < pattern.size() && pattern[p] == L'*') {
            starIdx = p++;
            matchIdx = t;
        } else if (starIdx != std::wstring_view::npos) {
            p = starIdx + 1;
            t = ++matchIdx;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == L'*') ++p;
    return p == pattern.size();
}

std::wstring StripExtendedPrefixW(std::wstring s) {
    if (s.size() >= 8 && StartsWithOrdinalIgnoreCaseW(s, L"\\\\?\\UNC\\")) {
        return L"\\\\" + s.substr(8);
    }
    if (s.size() >= 4 && (s.compare(0, 4, L"\\\\?\\") == 0 || s.compare(0, 4, L"\\??\\") == 0)) {
        return s.substr(4);
    }
    return s;
}

bool IsUncPathW(std::wstring_view p) noexcept {
    return p.size() >= 2 && p[0] == L'\\' && p[1] == L'\\';
}

std::wstring NormalizeRawPathW(std::wstring_view input) {
    size_t b = 0;
    while (b < input.size() && (input[b] == L' ' || input[b] == L'\t' || input[b] == L'\r' || input[b] == L'\n')) ++b;
    size_t e = input.size();
    while (e > b && (input[e - 1] == L' ' || input[e - 1] == L'\t' || input[e - 1] == L'\r' || input[e - 1] == L'\n')) --e;
    if (b >= e) return {};

    std::wstring s(input.substr(b, e - b));
    if (s.size() >= 2 && s.front() == L'"' && s.back() == L'"') {
        s = s.substr(1, s.size() - 2);
    }
    for (wchar_t& ch : s) {
        if (ch == L'/') ch = L'\\';
    }
    s = StripExtendedPrefixW(std::move(s));

    // 折叠内部重复反斜杠（保留 UNC 路径前导双反斜杠）
    bool isUnc = IsUncPathW(s);
    std::wstring collapsed;
    collapsed.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == L'\\' && !collapsed.empty() && collapsed.back() == L'\\') {
            if (isUnc && collapsed.size() == 1) collapsed.push_back(L'\\');
            continue;
        }
        collapsed.push_back(s[i]);
    }

    // 展开 8.3 短路径（跳过 UNC 网络路径，防止数据包拦截线程因 SMB I/O 卡顿）
    if (!collapsed.empty() && !isUnc) {
        wchar_t longBuf[1024]{};
        DWORD len = GetLongPathNameW(collapsed.c_str(), longBuf, static_cast<DWORD>(std::size(longBuf)));
        if (len > 0 && len < std::size(longBuf)) {
            collapsed.assign(longBuf, len);
        }
    }
    return collapsed;
}

std::wstring ResolveFinalPathViaHandleW(const std::wstring& path) {
    if (path.empty() || IsUncPathW(path)) return {};
    // 0 访问掩码配合 FILE_FLAG_BACKUP_SEMANTICS 可无权限阻挡打开目录及运行中的可执行文件
    HANDLE h = CreateFileW(
        path.c_str(),
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};

    wchar_t buf[1024]{};
    DWORD len = GetFinalPathNameByHandleW(h, buf, static_cast<DWORD>(std::size(buf)), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(h);
    if (len == 0 || len >= std::size(buf)) return {};
    return NormalizeRawPathW(std::wstring_view(buf, len));
}

std::wstring TrimDirTrailingW(std::wstring s) {
    while (!s.empty() && s.back() == L'*') {
        s.pop_back();
    }
    while (s.size() > 3 && s.back() == L'\\') {
        s.pop_back();
    }
    if (s.size() == 2 && s[1] == L':') {
        s.push_back(L'\\');
    } else if (s.size() > 1 && s.back() == L'\\' && !(s.size() == 3 && s[1] == L':')) {
        s.pop_back();
    }
    return s;
}

bool MatchesDirectoryPrefixW(const std::wstring& fullPath, const std::wstring& dirPrefix) noexcept {
    if (fullPath.empty() || dirPrefix.empty()) return false;
    if (fullPath.size() <= dirPrefix.size()) return false;
    if (dirPrefix.back() == L'\\') {
        return StartsWithOrdinalIgnoreCaseW(fullPath, dirPrefix);
    }
    if (fullPath[dirPrefix.size()] != L'\\') return false;
    return StartsWithOrdinalIgnoreCaseW(fullPath, dirPrefix);
}

std::wstring ExtractBaseNameW(const std::wstring& fullPath) {
    size_t slash = fullPath.find_last_of(L"\\/");
    return slash == std::wstring::npos ? fullPath : fullPath.substr(slash + 1);
}

std::vector<std::pair<std::wstring, std::wstring>> BuildDosDeviceMapSorted() {
    std::vector<std::pair<std::wstring, std::wstring>> map;
    wchar_t drv[3] = { L'A', L':', L'\0' };
    wchar_t target[512]{};
    for (wchar_t c = L'A'; c <= L'Z'; ++c) {
        drv[0] = c;
        if (QueryDosDeviceW(drv, target, static_cast<DWORD>(std::size(target))) > 0) {
            map.emplace_back(std::wstring(target), std::wstring(drv));
        }
    }
    std::sort(map.begin(), map.end(), [](const auto& a, const auto& b) {
        return a.first.size() > b.first.size();
    });
    return map;
}

bool IsSameIp(const std::array<uint8_t, 16>& a, const std::array<uint8_t, 16>& b, bool isIpv6) noexcept {
    return std::memcmp(a.data(), b.data(), isIpv6 ? 16 : 4) == 0;
}

bool IsZeroIp(const uint8_t* bytes, bool isIpv6) noexcept {
    size_t n = isIpv6 ? 16 : 4;
    for (size_t i = 0; i < n; ++i) {
        if (bytes[i] != 0) return false;
    }
    return true;
}

bool IsLoopbackIpBytes(const std::array<uint8_t, 16>& ip, bool isIpv6) noexcept {
    if (!isIpv6) return ip[0] == 127;
    for (int i = 0; i < 15; ++i) if (ip[i] != 0) return false;
    return ip[15] == 1;
}

bool IsPrivateOrLanIpBytes(const std::array<uint8_t, 16>& ip, bool isIpv6) noexcept {
    if (!isIpv6) {
        uint8_t a = ip[0], b = ip[1];
        if (a == 0 || a == 10 || a == 127 || a >= 224) return true;
        if (a == 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10
        if (a == 169 && b == 254) return true;
        if (a == 172 && b >= 16 && b <= 31) return true;
        if (a == 192 && b == 168) return true;
        return false;
    }
    bool zeroPrefix = true;
    for (int i = 0; i < 15; ++i) if (ip[i] != 0) { zeroPrefix = false; break; }
    if (zeroPrefix && (ip[15] == 0 || ip[15] == 1)) return true;
    if ((ip[0] & 0xFE) == 0xFC) return true;
    if (ip[0] == 0xFE && (ip[1] & 0xC0) == 0x80) return true;
    if (ip[0] == 0xFF) return true;
    return false;
}

std::string StripIpv6Brackets(std::string_view host) {
    std::string h = TrimAscii(host);
    if (h.size() >= 2 && h.front() == '[' && h.back() == ']') {
        return h.substr(1, h.size() - 2);
    }
    return h;
}

bool IsLoopbackHostString(std::string_view host) {
    std::string h = ToLowerAscii(StripIpv6Brackets(host));
    return h.empty() || h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "0.0.0.0" || h == "*" || h == "::";
}

bool IsLocalMachineHost(std::string_view host) {
    if (IsLoopbackHostString(host)) return true;
    std::string h = StripIpv6Brackets(host);
    in_addr v4{};
    in6_addr v6{};
    bool isV4 = (inet_pton(AF_INET, h.c_str(), &v4) == 1);
    bool isV6 = !isV4 && (inet_pton(AF_INET6, h.c_str(), &v6) == 1);
    if (!isV4 && !isV6) return false;

    ULONG bufLen = 32768;
    std::vector<uint8_t> buf(bufLen);
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG ret = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufLen);
        ret = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    }
    if (ret != NO_ERROR) return false;
    for (auto* aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); aa != nullptr; aa = aa->Next) {
        for (auto* ua = aa->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
            if (!ua->Address.lpSockaddr) continue;
            if (isV4 && ua->Address.lpSockaddr->sa_family == AF_INET) {
                auto* sin = reinterpret_cast<const sockaddr_in*>(ua->Address.lpSockaddr);
                if (sin->sin_addr.S_un.S_addr == v4.S_un.S_addr) return true;
            } else if (isV6 && ua->Address.lpSockaddr->sa_family == AF_INET6) {
                auto* sin6 = reinterpret_cast<const sockaddr_in6*>(ua->Address.lpSockaddr);
                if (std::memcmp(&sin6->sin6_addr, &v6, 16) == 0) return true;
            }
        }
    }
    return false;
}

bool IsSameSockaddrEndpoint(const sockaddr_storage& a, const sockaddr_storage& b) noexcept {
    if (a.ss_family == AF_INET && b.ss_family == AF_INET) {
        const auto* sa = reinterpret_cast<const sockaddr_in*>(&a);
        const auto* sb = reinterpret_cast<const sockaddr_in*>(&b);
        return sa->sin_port == sb->sin_port && sa->sin_addr.S_un.S_addr == sb->sin_addr.S_un.S_addr;
    }
    if (a.ss_family == AF_INET6 && b.ss_family == AF_INET6) {
        const auto* sa = reinterpret_cast<const sockaddr_in6*>(&a);
        const auto* sb = reinterpret_cast<const sockaddr_in6*>(&b);
        return sa->sin6_port == sb->sin6_port && std::memcmp(&sa->sin6_addr, &sb->sin6_addr, 16) == 0;
    }
    return false;
}

bool IsIpv4MappedV6Bytes(const std::array<uint8_t, 16>& ip) noexcept {
    for (int i = 0; i < 10; ++i) {
        if (ip[i] != 0) return false;
    }
    return ip[10] == 0xFF && ip[11] == 0xFF;
}

bool IsWildcardBindAddress(std::string_view host) {
    std::string h = ToLowerAscii(TrimAscii(host));
    return h.empty() || h == "0.0.0.0" || h == "*" || h == "::" || h == "[::]";
}

void CopyIp4ToArray(uint32_t addrNetOrder, std::array<uint8_t, 16>& out) noexcept {
    out.fill(0);
    std::memcpy(out.data(), &addrNetOrder, 4);
}

uint32_t ArrayToIp4(const std::array<uint8_t, 16>& in) noexcept {
    uint32_t v = 0;
    std::memcpy(&v, in.data(), 4);
    return v;
}

void SwapMac(ndisrd::EthHdr* eth) noexcept {
    uint8_t tmp[6];
    std::memcpy(tmp, eth->srcMac, 6);
    std::memcpy(eth->srcMac, eth->dstMac, 6);
    std::memcpy(eth->dstMac, tmp, 6);
}

void ClampTcpSynMss(ndisrd::TcpHdr* tcp, size_t l4Len, uint16_t maxMss = 1360) noexcept {
    if (!tcp || !tcp->syn) return;
    size_t hdrBytes = static_cast<size_t>(tcp->dataOffset) * 4;
    if (hdrBytes <= 20 || hdrBytes > l4Len) return;

    uint8_t* opt = reinterpret_cast<uint8_t*>(tcp) + 20;
    uint8_t* end = reinterpret_cast<uint8_t*>(tcp) + hdrBytes;
    while (opt < end) {
        uint8_t kind = opt[0];
        if (kind == 0) break;
        if (kind == 1) { ++opt; continue; }
        if (opt + 1 >= end) break;
        uint8_t len = opt[1];
        if (len < 2 || opt + len > end) break;
        if (kind == 2 && len == 4) {
            uint16_t curMss = static_cast<uint16_t>((static_cast<uint16_t>(opt[2]) << 8) | opt[3]);
            if (curMss > maxMss) {
                opt[2] = static_cast<uint8_t>((maxMss >> 8) & 0xFF);
                opt[3] = static_cast<uint8_t>(maxMss & 0xFF);
            }
            break;
        }
        opt += len;
    }
}

bool IsValidDomainName(std::string_view s) {
    if (s.empty() || s.size() > 253) return false;
    bool hasDot = false;
    bool allDigitsOrDots = true;
    for (char c : s) {
        if (c == ':') return false; // IPv6 字面量或端口未剥离
        if (c == '.') { hasDot = true; continue; }
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_') {
            allDigitsOrDots = false;
            continue;
        }
        if (c >= '0' && c <= '9') continue;
        return false;
    }
    if (!hasDot || allDigitsOrDots) return false;
    if (s.front() == '.' || s.back() == '.') return false;
    return true;
}

std::string NormalizeDomainName(std::string_view raw) {
    std::string s = ToLowerAscii(TrimAscii(raw));
    while (!s.empty() && s.back() == '.') s.pop_back();
    if (!IsValidDomainName(s)) return {};
    return s;
}

bool ParseHostPortEndpoint(std::string_view raw, bool& outIsIpv6, std::array<uint8_t, 16>& outIp, uint16_t& outPort, uint16_t defaultPort) {
    std::string s = TrimAscii(raw);
    if (s.empty()) return false;
    std::string hostPart = s;
    uint16_t port = defaultPort;

    if (s.front() == '[') {
        size_t closeB = s.find(']');
        if (closeB == std::string::npos) return false;
        hostPart = s.substr(1, closeB - 1);
        if (closeB + 2 <= s.size() && s[closeB + 1] == ':') {
            int p = std::atoi(s.substr(closeB + 2).c_str());
            if (p >= 1 && p <= 65535) port = static_cast<uint16_t>(p);
        }
    } else {
        size_t firstColon = s.find(':');
        size_t lastColon = s.rfind(':');
        if (firstColon != std::string::npos && firstColon == lastColon) {
            hostPart = s.substr(0, firstColon);
            int p = std::atoi(s.substr(firstColon + 1).c_str());
            if (p >= 1 && p <= 65535) port = static_cast<uint16_t>(p);
        }
    }

    if (IsWildcardBindAddress(hostPart)) {
        hostPart = (hostPart == "::") ? "::1" : "127.0.0.1";
    }

    in_addr v4{};
    if (inet_pton(AF_INET, hostPart.c_str(), &v4) == 1) {
        outIsIpv6 = false;
        outIp.fill(0);
        std::memcpy(outIp.data(), &v4, 4);
        outPort = port;
        return true;
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, hostPart.c_str(), &v6) == 1) {
        outIsIpv6 = true;
        std::memcpy(outIp.data(), &v6, 16);
        outPort = port;
        return true;
    }
    return false;
}

struct ParsedCidrSubnet {
    bool isIpv6 = false;
    uint32_t ip4HostOrder = 0;
    uint32_t mask4HostOrder = 0;
    std::array<uint8_t, 16> ip6{};
    std::array<uint8_t, 16> mask6{};
};

bool ParseCidrString(std::string_view raw, ParsedCidrSubnet& out) {
    std::string s = TrimAscii(raw);
    if (s.empty()) return false;
    size_t slash = s.find('/');
    std::string ipPart = (slash == std::string::npos) ? s : TrimAscii(s.substr(0, slash));
    int prefix = -1;
    if (slash != std::string::npos) {
        std::string prefStr = TrimAscii(s.substr(slash + 1));
        if (prefStr.empty()) return false;
        for (char c : prefStr) {
            if (c < '0' || c > '9') return false;
        }
        prefix = std::atoi(prefStr.c_str());
    }

    in_addr v4{};
    if (inet_pton(AF_INET, ipPart.c_str(), &v4) == 1) {
        if (prefix < 0) prefix = 32;
        if (prefix > 32) return false;
        out.isIpv6 = false;
        uint32_t mask = (prefix == 0) ? 0u : (~0u << (32 - prefix));
        out.mask4HostOrder = mask;
        out.ip4HostOrder = ntohl(v4.S_un.S_addr) & mask;
        return true;
    }

    in6_addr v6{};
    if (inet_pton(AF_INET6, ipPart.c_str(), &v6) == 1) {
        if (prefix < 0) prefix = 128;
        if (prefix > 128) return false;
        out.isIpv6 = true;
        out.mask6.fill(0);
        int rem = prefix;
        for (size_t i = 0; i < 16 && rem > 0; ++i) {
            if (rem >= 8) {
                out.mask6[i] = 0xFF;
                rem -= 8;
            } else {
                out.mask6[i] = static_cast<uint8_t>(0xFFu << (8 - rem));
                rem = 0;
            }
        }
        for (size_t i = 0; i < 16; ++i) {
            out.ip6[i] = static_cast<uint8_t>(v6.u.Byte[i] & out.mask6[i]);
        }
        return true;
    }
    return false;
}

// 遍历 IPv6 扩展头链（0=Hop-by-Hop, 43=Routing, 44=Fragment, 51=AH, 60=Destination Options）
bool ParseIpv6Transport(
    const ndisrd::Ipv6Hdr* ip6,
    uint8_t* payloadStart,
    size_t payloadLen,
    uint8_t& outProto,
    uint8_t*& outL4,
    size_t& outL4Len,
    bool* outIsFragmented = nullptr,
    uint16_t* outFragOffset = nullptr,
    uint32_t* outFragId = nullptr) noexcept {
    if (outIsFragmented) *outIsFragmented = false;
    if (outFragOffset) *outFragOffset = 0;
    if (outFragId) *outFragId = 0;

    uint8_t nextHdr = ip6->nextHdr;
    size_t offset = 0;

    for (int hop = 0; hop < 8; ++hop) {
        if (nextHdr == IPPROTO_TCP || nextHdr == IPPROTO_UDP) {
            outProto = nextHdr;
            outL4 = payloadStart + offset;
            outL4Len = payloadLen - offset;
            return true;
        }
        if (nextHdr == 0 || nextHdr == 43 || nextHdr == 60) {
            if (offset + 2 > payloadLen) return false;
            uint8_t nxt = payloadStart[offset];
            size_t extLen = (static_cast<size_t>(payloadStart[offset + 1]) + 1) * 8;
            if (offset + extLen > payloadLen) return false;
            offset += extLen;
            nextHdr = nxt;
        } else if (nextHdr == 51) { // Authentication Header
            if (offset + 2 > payloadLen) return false;
            uint8_t nxt = payloadStart[offset];
            size_t extLen = (static_cast<size_t>(payloadStart[offset + 1]) + 2) * 4;
            if (offset + extLen > payloadLen) return false;
            offset += extLen;
            nextHdr = nxt;
        } else if (nextHdr == 44) { // Fragment Header
            if (offset + 8 > payloadLen) return false;
            uint8_t nxt = payloadStart[offset];
            uint16_t fragField = static_cast<uint16_t>((static_cast<uint16_t>(payloadStart[offset + 2]) << 8) | payloadStart[offset + 3]);
            uint16_t fragOff = static_cast<uint16_t>((fragField >> 3) & 0x1FFFu);
            bool moreFrags = (fragField & 0x0001u) != 0;
            uint32_t fragId = 0;
            std::memcpy(&fragId, payloadStart + offset + 4, 4);
            if (fragOff != 0 || moreFrags) {
                if (outIsFragmented) *outIsFragmented = true;
                if (outFragOffset) *outFragOffset = fragOff;
                if (outFragId) *outFragId = fragId;
                if (fragOff != 0) return false;
            }
            offset += 8;
            nextHdr = nxt;
        } else {
            return false;
        }
    }
    return false;
}

std::string ExtractGuidUpper(std::string_view devName) {
    size_t b = devName.find('{');
    size_t e = devName.find('}', b == std::string_view::npos ? 0 : b);
    if (b == std::string_view::npos || e == std::string_view::npos || e <= b) return {};
    return ToUpperAscii(devName.substr(b, e - b + 1));
}

struct OsAdapterInfo {
    bool isUp = false;
    bool isVirtualTunOrLoopback = false;
    bool hasGateway = false;
    bool hasUnicast = false;
    ULONG ifType = 0;
    std::string friendlyName;
};

std::unordered_map<std::string, OsAdapterInfo> QueryOsAdaptersByGuid() {
    std::unordered_map<std::string, OsAdapterInfo> out;
    ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG bufLen = 32768;
    std::vector<uint8_t> buf(bufLen);
    ULONG ret = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufLen);
        ret = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    }
    if (ret != NO_ERROR) return out;

    for (auto* aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); aa != nullptr; aa = aa->Next) {
        if (!aa->AdapterName) continue;
        std::string guid = ExtractGuidUpper(aa->AdapterName);
        if (guid.empty()) continue;

        std::string desc = aa->Description ? ToLowerAscii(WideToUtf8(aa->Description)) : "";
        std::string friendly = aa->FriendlyName ? WideToUtf8(aa->FriendlyName) : "";
        std::string friendlyLow = ToLowerAscii(friendly);

        bool isTunOrLoop =
            aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
            desc.find("wintun") != std::string::npos ||
            desc.find("wireguard") != std::string::npos ||
            desc.find("tap-windows") != std::string::npos ||
            desc.find("loopback") != std::string::npos ||
            friendlyLow.find("mihomo") != std::string::npos ||
            friendlyLow.find("clash") != std::string::npos ||
            friendlyLow.find("sing-tun") != std::string::npos ||
            friendlyLow.find("flclash") != std::string::npos ||
            friendlyLow.find("meta") == 0;

        OsAdapterInfo info;
        info.isUp = (aa->OperStatus == IfOperStatusUp);
        info.isVirtualTunOrLoopback = isTunOrLoop;
        info.hasGateway = (aa->FirstGatewayAddress != nullptr);
        info.hasUnicast = (aa->FirstUnicastAddress != nullptr);
        info.ifType = aa->IfType;
        info.friendlyName = friendly;
        out[guid] = std::move(info);
    }
    return out;
}

void ConfigureTcpKeepAlive(SOCKET s) {
    BOOL ka = TRUE;
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&ka), sizeof(ka));
    tcp_keepalive vals{};
    vals.onoff = 1;
    vals.keepalivetime = 60000;
    vals.keepaliveinterval = 10000;
    DWORD bytesRet = 0;
    WSAIoctl(s, SIO_KEEPALIVE_VALS, &vals, sizeof(vals), nullptr, 0, &bytesRet, nullptr, nullptr);
}

// 解析 DNS 响应中压缩域名（带跳转上限防恶意循环）
bool DecodeDnsName(const uint8_t* msg, size_t len, size_t& ioOff, std::string& outName) {
    outName.clear();
    size_t cur = ioOff;
    bool jumped = false;
    int hops = 0;

    while (cur < len && hops < 32) {
        uint8_t lab = msg[cur];
        if (lab == 0) {
            if (!jumped) ioOff = cur + 1;
            return !outName.empty();
        }
        if ((lab & 0xC0u) == 0xC0u) {
            if (cur + 1 >= len) return false;
            size_t ptr = static_cast<size_t>(((lab & 0x3Fu) << 8) | msg[cur + 1]);
            if (ptr >= len) return false;
            if (!jumped) ioOff = cur + 2;
            jumped = true;
            cur = ptr;
            ++hops;
        } else if ((lab & 0xC0u) == 0) {
            ++cur;
            if (cur + lab > len) return false;
            if (!outName.empty()) outName.push_back('.');
            if (outName.size() + lab > 253) return false;
            outName.append(reinterpret_cast<const char*>(msg + cur), lab);
            cur += lab;
        } else {
            return false;
        }
    }
    return false;
}

} // namespace

// =========================================================================
// 构造、析构与公共生命周期接口
// =========================================================================

ProcessProxyEngine::ProcessProxyEngine(DualDeduplicator& deduplicator)
    : deduplicator_(deduplicator),
      selfPid_(static_cast<uint32_t>(GetCurrentProcessId())) {
    for (const auto& name : AppConfig::DefaultDualExcludeProcesses()) {
        excludedCoreNames_.insert(ProcessPathService::NormalizeProcessKey(name));
    }
    supervisorThread_ = std::thread([this]() { SupervisorLoop(); });
}

ProcessProxyEngine::~ProcessProxyEngine() {
    {
        std::lock_guard<std::mutex> lock(supervisorMutex_);
        destroying_.store(true, std::memory_order_release);
    }
    supervisorCv_.notify_all();
    if (supervisorThread_.joinable()) {
        supervisorThread_.join();
    }
    Stop();
}

void ProcessProxyEngine::WakeSupervisor() {
    {
        std::lock_guard<std::mutex> lock(supervisorMutex_);
    }
    supervisorCv_.notify_all();
}

void ProcessProxyEngine::RefreshCachedDriverStatus() {
    auto drv = QueryDriverStatus();
    std::lock_guard<std::mutex> lock(driverCacheMutex_);
    cachedDriverStatus_ = std::move(drv);
    cachedDriverStatusValid_ = true;
    lastDriverStatusRefresh_ = std::chrono::steady_clock::now();
}

ProcessProxyDriverStatus ProcessProxyEngine::QueryDriverStatus() {
    auto raw = ndisrd::NdisRdClient::QueryDriverServiceStatus();
    ProcessProxyDriverStatus st;
    st.installed = raw.installed;
    st.running = raw.running;
    st.accessDenied = raw.accessDenied;
    st.versionRaw = static_cast<uint32_t>(raw.versionRaw);
    st.versionText = std::move(raw.versionText);
    st.detail = std::move(raw.detail);
    return st;
}

bool ProcessProxyEngine::AttemptStartDriverService(std::string& outDetail) {
    return ndisrd::NdisRdClient::StartDriverService(outDetail);
}

void ProcessProxyEngine::CompileRulesLocked() {
    compiledRules_.clear();
    compiledRules_.reserve(config_.rules.size());

    bool hasAnyProxyRule = false;
    std::unordered_set<std::string> liveRuleIds;
    std::unordered_set<std::string> liveGroupIds;
    for (const auto& g : config_.groups) liveGroupIds.insert(g.id);

    for (const auto& r : config_.rules) {
        liveRuleIds.insert(r.id);
        if (!r.enabled || !config_.IsGroupEnabled(r.groupId)) continue;
        std::string trimmed = TrimAscii(r.target);
        if (trimmed.empty()) continue;

        CompiledRule cr;
        cr.ruleId = r.id;
        cr.groupId = r.groupId;
        cr.action = r.action;
        cr.mode = r.matchMode;
        cr.proxyTcp = r.proxyTcp;
        cr.proxyUdp = r.proxyUdp;
        cr.proxyDns = r.proxyDns;
        cr.includeChildren = r.includeChildren;
        cr.targetSocksPort = static_cast<uint16_t>(config_.ResolveGroupSocksPort(r.groupId));

        std::wstring rawW = Utf8ToWide(trimmed);
        if (r.matchMode == ProcessProxyMatchMode::ProcessName) {
            cr.targetRawW = rawW;
            cr.hasWildcard = (rawW.find(L'*') != std::wstring::npos || rawW.find(L'?') != std::wstring::npos);
            cr.stemW = rawW;
            if (cr.stemW.size() > 4 && EqualsOrdinalIgnoreCaseW(std::wstring_view(cr.stemW).substr(cr.stemW.size() - 4), L".exe")) {
                cr.stemW.resize(cr.stemW.size() - 4);
            }
        } else if (r.matchMode == ProcessProxyMatchMode::FullPath) {
            cr.targetRawW = NormalizeRawPathW(rawW);
            cr.targetFinalW = ResolveFinalPathViaHandleW(cr.targetRawW);
            if (EqualsOrdinalIgnoreCaseW(cr.targetFinalW, cr.targetRawW)) {
                cr.targetFinalW.clear();
            }
            if (cr.targetRawW.empty()) continue;
        } else {
            std::wstring normDir = NormalizeRawPathW(rawW);
            cr.targetRawW = TrimDirTrailingW(normDir);
            std::wstring finalDir = ResolveFinalPathViaHandleW(cr.targetRawW);
            cr.targetFinalW = TrimDirTrailingW(finalDir);
            if (EqualsOrdinalIgnoreCaseW(cr.targetFinalW, cr.targetRawW)) {
                cr.targetFinalW.clear();
            }
            if (cr.targetRawW.empty()) continue;
        }

        if (cr.action == ProcessProxyRuleAction::Proxy) {
            hasAnyProxyRule = true;
        }
        compiledRules_.push_back(std::move(cr));
    }

    hasCompiledRules_.store(hasAnyProxyRule, std::memory_order_release);
    ruleGeneration_.fetch_add(1, std::memory_order_release);

    // 清理已删除规则与分组的陈旧遥测条目
    std::lock_guard<std::mutex> tlLock(telemetryMutex_);
    for (auto it = ruleTelemetry_.begin(); it != ruleTelemetry_.end();) {
        if (liveRuleIds.count(it->first) == 0) it = ruleTelemetry_.erase(it);
        else ++it;
    }
    for (auto it = groupTelemetry_.begin(); it != groupTelemetry_.end();) {
        if (liveGroupIds.count(it->first) == 0) it = groupTelemetry_.erase(it);
        else ++it;
    }
}

std::pair<std::string, int> ProcessProxyEngine::ResolveEffectiveGatewayLocked(bool& outAutoDetected, std::string* outError) const {
    outAutoDetected = false;
    if (outError) outError->clear();

    std::string manualHost = StripIpv6Brackets(config_.socksHost);
    if (manualHost.empty()) manualHost = "127.0.0.1";
    int manualPort = std::clamp(config_.socksPort, 1, 65535);

    if (config_.autoDetectGateway) {
        if (clashCoreInfo_.apiConnected) {
            int detected = clashCoreInfo_.EffectiveSocksPort();
            std::string host = IsWildcardBindAddress(clashCoreInfo_.bindAddress)
                ? std::string("127.0.0.1")
                : StripIpv6Brackets(clashCoreInfo_.bindAddress);
            if (detected <= 0) {
                if (outError) {
                    *outError = "Proxy core connected but no SOCKS5/mixed port is enabled";
                }
                return { host, 0 };
            }
            outAutoDetected = true;
            return { host, detected };
        }
        if (runtimeInfo_.valid) {
            int detected = runtimeInfo_.EffectiveSocksPort();
            if (detected <= 0) {
                if (outError) {
                    *outError = "Proxy core connected but no SOCKS5/mixed port is enabled";
                }
                return { "127.0.0.1", 0 };
            }
            outAutoDetected = true;
            return { "127.0.0.1", detected };
        }
    }
    return { manualHost, manualPort };
}

void ProcessProxyEngine::SetState(ProcessProxyState st, const std::string& key, const std::string& detail) {
    std::lock_guard<std::mutex> lock(statusMutex_);
    state_ = st;
    statusKey_ = key;
    statusDetail_ = detail;
}

void ProcessProxyEngine::ApplyConfig(const ProcessProxyConfig& cfg, const std::vector<std::string>& excludedCoreProcesses) {
    std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);

    bool wantRun = cfg.enabled;
    bool wasRunning = running_.load(std::memory_order_relaxed);
    bool bypassLanChanged = false;
    bool customCidrsChanged = false;
    bool gatewayChanged = false;
    bool failPolicyChanged = false;

    bool prevHasRules = hasCompiledRules_.load(std::memory_order_acquire);
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bool prevAuto = false;
        auto prevGw = ResolveEffectiveGatewayLocked(prevAuto);
        bypassLanChanged = (config_.bypassLan != cfg.bypassLan);
        customCidrsChanged = (config_.customBypassCidrs != cfg.customBypassCidrs);
        failPolicyChanged = (config_.failPolicy != cfg.failPolicy);
        config_ = cfg;
        config_.EnsureValidGroups();
        if (TrimAscii(config_.dnsUpstream).empty()) {
            config_.dnsUpstream = "1.1.1.1";
        }
        excludedCoreNames_.clear();
        for (const auto& name : excludedCoreProcesses) {
            std::string k = ProcessPathService::NormalizeProcessKey(name);
            if (!k.empty()) excludedCoreNames_.insert(std::move(k));
        }
        CompileRulesLocked();
        configGeneration_.fetch_add(1, std::memory_order_release);

        bool newAuto = false;
        auto newGw = ResolveEffectiveGatewayLocked(newAuto);
        gatewayChanged = (prevGw != newGw);
        {
            std::lock_guard<std::mutex> sl(statusMutex_);
            activeSocksHost_ = newGw.first;
            activeSocksPort_ = newGw.second;
            gatewayAutoDetected_ = newAuto;
        }
    }
    bool nowHasRules = hasCompiledRules_.load(std::memory_order_acquire);

    if (!wantRun) {
        stopRequested_.store(true, std::memory_order_release);
        waitingForAdapter_.store(false, std::memory_order_release);
        rebindRequested_.store(false, std::memory_order_release);
        healthProbeRequested_.store(false, std::memory_order_release);
        if (wasRunning) StopLocked();
        rebindRequested_.store(false, std::memory_order_release);
        healthProbeRequested_.store(false, std::memory_order_release);
        gatewayHealthy_.store(false, std::memory_order_release);
        failOpenActive_.store(false, std::memory_order_release);
        SetState(ProcessProxyState::Stopped, "Redirect.State.Stopped");
        return;
    }

    if (wasRunning && !gatewayChanged && ndis_.IsOpen()) {
        bool needFilterPush = (bypassLanChanged || customCidrsChanged || prevHasRules != nowHasRules);
        if (failPolicyChanged) {
            bool healthy = gatewayHealthy_.load(std::memory_order_acquire);
            bool wantFailOpen = (!healthy && cfg.failPolicy == ProcessProxyFailPolicy::FailOpen);
            bool prevFailOpen = failOpenActive_.exchange(wantFailOpen, std::memory_order_acq_rel);
            if (prevFailOpen != wantFailOpen) {
                needFilterPush = true;
            }
            if (!healthy) {
                if (wantFailOpen) {
                    SetState(ProcessProxyState::Degraded, "Redirect.State.Degraded");
                } else {
                    SetState(ProcessProxyState::GatewayUnavailable, "Redirect.State.GatewayUnavailable");
                }
            }
        }
        RefreshGatewayCorePids();
        healthProbeRequested_.store(true, std::memory_order_release);
        WakeSupervisor();
        if (needFilterPush) {
            PushStaticFilterTableNow();
            Logger::Info("ProcessProxy", nowHasRules
                ? "Updated NDISRD kernel STATIC_FILTER_TABLE live (active filtering)."
                : "Updated NDISRD kernel STATIC_FILTER_TABLE live (zero active proxy rules -> Ring-0 pass-through).");
        }
        return;
    }

    if (!wasRunning || gatewayChanged) {
        if (wasRunning) StopLocked();
        StartLocked();
    }
}

void ProcessProxyEngine::UpdateProxyRuntimeInfo(const ProxyRuntimeInfo& info) {
    ClashCoreInfo core = ClashCoreInfo::FromRuntimeInfo(info);
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        if (clashCoreInfo_.apiConnected && info.valid) {
            // 保留已通过 UpdateClashCoreInfo 写入的精细字段
            core.snifferOverrideDestination = clashCoreInfo_.snifferOverrideDestination;
            core.dnsListen = clashCoreInfo_.dnsListen;
            core.bindAddress = clashCoreInfo_.bindAddress;
            core.listeners = clashCoreInfo_.listeners;
        }
    }
    UpdateClashCoreInfo(core);
}

void ProcessProxyEngine::UpdateClashCoreInfo(const ClashCoreInfo& info) {
    std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);
    bool shouldRestart = false;
    bool isRunningNow = running_.load(std::memory_order_relaxed);
    bool wantRun = false;

    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bool prevAuto = false;
        auto prevGw = ResolveEffectiveGatewayLocked(prevAuto);
        clashCoreInfo_ = info;
        runtimeInfo_ = info.ToRuntimeInfo();
        configGeneration_.fetch_add(1, std::memory_order_release);
        wantRun = config_.enabled;
        bool newAuto = false;
        auto newGw = ResolveEffectiveGatewayLocked(newAuto);
        shouldRestart = (prevGw != newGw);
        {
            std::lock_guard<std::mutex> sl(statusMutex_);
            activeSocksHost_ = newGw.first;
            activeSocksPort_ = newGw.second;
            gatewayAutoDetected_ = newAuto;
        }
    }

    if (!wantRun) return;

    if (!isRunningNow || shouldRestart) {
        if (isRunningNow) {
            Logger::Info("ProcessProxy", "Detected proxy SOCKS5 gateway endpoint change; restarting redirect engine.");
            StopLocked();
        }
        StartLocked();
    } else {
        RefreshGatewayCorePids();
        healthProbeRequested_.store(true, std::memory_order_release);
        WakeSupervisor();
    }
}

void ProcessProxyEngine::Stop() {
    std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);
    stopRequested_.store(true, std::memory_order_release);
    waitingForAdapter_.store(false, std::memory_order_release);
    rebindRequested_.store(false, std::memory_order_release);
    healthProbeRequested_.store(false, std::memory_order_release);
    StopLocked();
    rebindRequested_.store(false, std::memory_order_release);
    healthProbeRequested_.store(false, std::memory_order_release);
    gatewayHealthy_.store(false, std::memory_order_release);
    failOpenActive_.store(false, std::memory_order_release);
    SetState(ProcessProxyState::Stopped, "Redirect.State.Stopped");
}

void ProcessProxyEngine::EmergencyResetNdisOnly() noexcept {
    stopRequested_.store(true, std::memory_order_release);
    waitingForAdapter_.store(false, std::memory_order_release);
    rebindRequested_.store(false, std::memory_order_release);
    healthProbeRequested_.store(false, std::memory_order_release);
    size_t count = std::min<size_t>(
        boundAdapterHandleCount_.load(std::memory_order_acquire),
        ndisrd::kAdapterListSize);
    HANDLE handles[ndisrd::kAdapterListSize]{};
    for (size_t i = 0; i < count; ++i) {
        handles[i] = boundAdapterHandles_[i].load(std::memory_order_acquire);
    }
    ndis_.EmergencyResetNoLock(handles, count);
}

void ProcessProxyEngine::EmergencyStop() {
    EmergencyResetNdisOnly();
    std::unique_lock<std::mutex> lifeLock(lifecycleMutex_, std::try_to_lock);
    if (lifeLock.owns_lock()) {
        StopLocked();
    }
    try {
        RemoveScopedFirewallRule(true);
    } catch (...) {
    }
}

ProcessProxyStats ProcessProxyEngine::GetStats() const {
    ProcessProxyStats s;
    ProcessProxyDriverStatus drv{};
    {
        std::lock_guard<std::mutex> dl(driverCacheMutex_);
        if (cachedDriverStatusValid_) {
            drv = cachedDriverStatus_;
        }
    }
    s.driverInstalled = drv.installed;
    s.driverRunning = drv.running;
    s.driverPresent = drv.installed && drv.running;
    s.driverVersion = drv.versionText;
    s.driverDetail = drv.detail;

    {
        std::lock_guard<std::mutex> lock(statusMutex_);
        s.state = state_;
        s.statusKey = statusKey_;
        s.statusDetail = statusDetail_;
        s.activeSocksHost = activeSocksHost_;
        s.activeSocksPort = activeSocksPort_;
        s.gatewayAutoDetected = gatewayAutoDetected_;
        s.lastRelayError = lastRelayError_;
        s.unhealthyGroupIds = unhealthyGroupIds_;
    }
    if (s.state == ProcessProxyState::DriverMissing && s.driverPresent) {
        s.state = ProcessProxyState::Stopped;
        s.statusKey = "Redirect.State.Stopped";
        s.statusDetail.clear();
    }
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        s.clashTunEnabled = clashCoreInfo_.apiConnected && clashCoreInfo_.tunEnabled;
        s.clashSnifferKnown = clashCoreInfo_.apiConnected && clashCoreInfo_.snifferKnown;
        s.clashSnifferEnabled = s.clashSnifferKnown && clashCoreInfo_.snifferEnabled;
        s.clashSnifferOverrideDestination = s.clashSnifferKnown && clashCoreInfo_.snifferOverrideDestination;
        int en = 0;
        for (const auto& r : config_.rules) {
            if (r.enabled && config_.IsGroupEnabled(r.groupId) && !TrimAscii(r.target).empty()) ++en;
        }
        s.enabledRuleCount = en;
        if (s.activeSocksPort <= 0) {
            bool autoDet = false;
            auto gw = ResolveEffectiveGatewayLocked(autoDet);
            s.activeSocksHost = gw.first;
            s.activeSocksPort = gw.second;
            s.gatewayAutoDetected = autoDet;
        }
    }
    s.gatewayHealthy = (s.state == ProcessProxyState::Running || s.state == ProcessProxyState::Degraded ||
                        s.state == ProcessProxyState::GatewayUnavailable)
        ? gatewayHealthy_.load(std::memory_order_relaxed)
        : false;
    s.failOpenActive = failOpenActive_.load(std::memory_order_relaxed);
    s.ipv6RelayActive = ipv6RelayActive_.load(std::memory_order_relaxed);
    s.relayFailCount = relayFailCount_.load(std::memory_order_relaxed);
    s.activeTcpFlows = activeTcpFlows_.load(std::memory_order_relaxed);
    s.activeUdpSessions = activeUdpSessions_.load(std::memory_order_relaxed);
    s.totalRedirectedTcp = totalRedirectedTcp_.load(std::memory_order_relaxed);
    s.totalRedirectedUdp = totalRedirectedUdp_.load(std::memory_order_relaxed);
    s.redirectedUpBytes = redirectedUpBytes_.load(std::memory_order_relaxed);
    s.redirectedDownBytes = redirectedDownBytes_.load(std::memory_order_relaxed);
    return s;
}

ProcessProxyTelemetrySnapshot ProcessProxyEngine::GetRuleTelemetrySnapshot() const {
    ProcessProxyTelemetrySnapshot snap;
    std::lock_guard<std::mutex> lock(telemetryMutex_);
    snap.byRuleId = ruleTelemetry_;
    snap.byGroupId = groupTelemetry_;
    return snap;
}

// =========================================================================
// 归属还原、ETW 去重判定与事件驱动注入接口
// =========================================================================

bool ProcessProxyEngine::ResolveRelaySourcePort(bool isUdp, uint16_t localPortHostOrder, std::string& outProcess, std::string& outPath) const {
    if (localPortHostOrder == 0) return false;
    uint32_t key = MakeProtoPortKey(isUdp, localPortHostOrder);
    auto now = std::chrono::steady_clock::now();
    std::shared_lock<std::shared_mutex> lock(attributionMutex_);
    auto it = relayAttributionMap_.find(key);
    if (it == relayAttributionMap_.end()) return false;
    if (it->second.closing && now >= it->second.expireAt) return false;
    outProcess = it->second.processName;
    outPath = it->second.processPath;
    return true;
}

bool ProcessProxyEngine::ResolveRelaySourcePort(uint16_t localPortHostOrder, std::string& outProcess, std::string& outPath) const {
    if (ResolveRelaySourcePort(false, localPortHostOrder, outProcess, outPath)) return true;
    return ResolveRelaySourcePort(true, localPortHostOrder, outProcess, outPath);
}

bool ProcessProxyEngine::IsRedirectedLocalPort(bool isUdp, bool isIpv6, uint16_t localPortHostOrder) const {
    if (!running_.load(std::memory_order_relaxed) || localPortHostOrder == 0) return false;
    const uint8_t bit = isIpv6 ? 2u : 1u;
    if (!isUdp) {
        return (redirectedTcpPorts_[localPortHostOrder].load(std::memory_order_relaxed) & bit) != 0;
    }
    return (redirectedUdpPorts_[localPortHostOrder].load(std::memory_order_relaxed) & bit) != 0;
}

bool ProcessProxyEngine::IsRedirectedLocalPort(bool isUdp, uint16_t localPortHostOrder) const {
    if (!running_.load(std::memory_order_relaxed) || localPortHostOrder == 0) return false;
    if (!isUdp) {
        return redirectedTcpPorts_[localPortHostOrder].load(std::memory_order_relaxed) != 0;
    }
    return redirectedUdpPorts_[localPortHostOrder].load(std::memory_order_relaxed) != 0;
}

void ProcessProxyEngine::RegisterAttribution(bool isUdp, uint16_t localPort, const std::string& proc, const std::string& path) {
    if (localPort == 0 || proc.empty()) return;
    uint32_t key = MakeProtoPortKey(isUdp, localPort);
    std::unique_lock<std::shared_mutex> lock(attributionMutex_);
    relayAttributionMap_[key] = { proc, path, false, {} };
}

void ProcessProxyEngine::UnregisterAttribution(bool isUdp, uint16_t localPort) {
    if (localPort == 0) return;
    uint32_t key = MakeProtoPortKey(isUdp, localPort);
    auto expire = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    std::unique_lock<std::shared_mutex> lock(attributionMutex_);
    auto it = relayAttributionMap_.find(key);
    if (it != relayAttributionMap_.end()) {
        it->second.closing = true;
        it->second.expireAt = expire;
    }
}

void ProcessProxyEngine::RecordDnsResolution(uint32_t pid, const std::string& domain, const std::array<uint8_t, 16>& ipBytes, bool isIpv6) {
    std::string normDom = NormalizeDomainName(domain);
    if (normDom.empty() || IsZeroIp(ipBytes.data(), isIpv6)) return;

    auto expire = std::chrono::steady_clock::now() + std::chrono::minutes(10);
    std::unique_lock<std::shared_mutex> lock(dnsCacheMutex_);
    if (dnsCache_.size() > 8192) {
        auto now = std::chrono::steady_clock::now();
        for (auto it = dnsCache_.begin(); it != dnsCache_.end();) {
            if (it->second.expireAt <= now) it = dnsCache_.erase(it);
            else ++it;
        }
        if (dnsCache_.size() > 8192) dnsCache_.clear();
    }

    IpCacheKey globalKey{ 0, isIpv6, ipBytes };
    if (!isIpv6) std::memset(globalKey.ip.data() + 4, 0, 12);
    dnsCache_[globalKey] = { normDom, expire };

    if (pid > 4) {
        IpCacheKey pidKey = globalKey;
        pidKey.pid = pid;
        dnsCache_[pidKey] = { std::move(normDom), expire };
    }
}

std::string ProcessProxyEngine::LookupDnsDomain(uint32_t pid, bool isIpv6, const std::array<uint8_t, 16>& ipBytes) const {
    auto now = std::chrono::steady_clock::now();
    IpCacheKey key{ pid, isIpv6, ipBytes };
    if (!isIpv6) std::memset(key.ip.data() + 4, 0, 12);

    std::shared_lock<std::shared_mutex> lock(dnsCacheMutex_);
    if (pid > 4) {
        auto it = dnsCache_.find(key);
        if (it != dnsCache_.end() && it->second.expireAt > now) {
            return it->second.domain;
        }
    }
    key.pid = 0;
    auto it2 = dnsCache_.find(key);
    if (it2 != dnsCache_.end() && it2->second.expireAt > now) {
        return it2->second.domain;
    }
    return {};
}

void ProcessProxyEngine::ParseAndCacheDnsResponse(uint32_t pid, const uint8_t* payload, size_t len) {
    if (!payload || len < 12) return;
    // QR bit == 1 且 RCODE == 0
    if ((payload[2] & 0x80u) == 0 || (payload[3] & 0x0Fu) != 0) return;

    uint16_t qdCount = static_cast<uint16_t>((static_cast<uint16_t>(payload[4]) << 8) | payload[5]);
    uint16_t anCount = static_cast<uint16_t>((static_cast<uint16_t>(payload[6]) << 8) | payload[7]);
    if (qdCount == 0 || anCount == 0 || qdCount > 8 || anCount > 64) return;

    size_t off = 12;
    std::string qName;
    for (uint16_t i = 0; i < qdCount; ++i) {
        std::string tmp;
        if (!DecodeDnsName(payload, len, off, tmp)) return;
        if (i == 0) qName = NormalizeDomainName(tmp);
        if (off + 4 > len) return;
        off += 4;
    }

    for (uint16_t i = 0; i < anCount; ++i) {
        std::string rrName;
        if (!DecodeDnsName(payload, len, off, rrName)) return;
        if (off + 10 > len) return;
        uint16_t rType = static_cast<uint16_t>((static_cast<uint16_t>(payload[off]) << 8) | payload[off + 1]);
        uint16_t rdLen = static_cast<uint16_t>((static_cast<uint16_t>(payload[off + 8]) << 8) | payload[off + 9]);
        off += 10;
        if (off + rdLen > len) return;

        std::string useDom = !qName.empty() ? qName : NormalizeDomainName(rrName);
        if (!useDom.empty()) {
            if (rType == 1 && rdLen == 4) {
                std::array<uint8_t, 16> ip{};
                std::memcpy(ip.data(), payload + off, 4);
                RecordDnsResolution(pid, useDom, ip, false);
            } else if (rType == 28 && rdLen == 16) {
                std::array<uint8_t, 16> ip{};
                std::memcpy(ip.data(), payload + off, 16);
                RecordDnsResolution(pid, useDom, ip, true);
            }
        }
        off += rdLen;
    }
}

bool ProcessProxyEngine::ResolveDnsRewriteTarget(bool origIsIpv6, bool& outTargetIsIpv6, std::array<uint8_t, 16>& outIp, uint16_t& outPort) const {
    std::string cfgDns;
    std::string clashDns;
    bool clashConnected = false;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        cfgDns = TrimAscii(config_.dnsUpstream);
        clashConnected = clashCoreInfo_.apiConnected;
        clashDns = TrimAscii(clashCoreInfo_.dnsListen);
    }

    auto tryClash = [&]() -> bool {
        if (!clashConnected || clashDns.empty()) return false;
        return ParseHostPortEndpoint(clashDns, outTargetIsIpv6, outIp, outPort, 53);
    };

    if (EqualsIgnoreCase(cfgDns, "clash") || EqualsIgnoreCase(cfgDns, "auto")) {
        if (tryClash()) return true;
    } else if (!cfgDns.empty()) {
        if (ParseHostPortEndpoint(cfgDns, outTargetIsIpv6, outIp, outPort, 53)) {
            return true;
        }
        if (tryClash()) return true;
    } else if (tryClash()) {
        return true;
    }

    // 兜底公共 DNS（IPv4: 1.1.1.1:53，IPv6: 2606:4700:4700::1111:53）
    if (origIsIpv6) {
        if (ParseHostPortEndpoint("2606:4700:4700::1111", outTargetIsIpv6, outIp, outPort, 53)) return true;
    }
    return ParseHostPortEndpoint("1.1.1.1", outTargetIsIpv6, outIp, outPort, 53);
}

void ProcessProxyEngine::OnProcessCreated(uint32_t pid, uint32_t parentPid, uint64_t createTime, const std::string& imagePath) {
    if (pid <= 4) return;
    std::wstring pathW = Utf8ToWide(TrimAscii(imagePath));
    if (!pathW.empty() && StartsWithOrdinalIgnoreCaseW(pathW, L"\\Device\\")) {
        std::wstring converted = ConvertNtDevicePathToDos(pathW);
        if (!converted.empty()) pathW = std::move(converted);
    }
    std::string finalPath = pathW.empty() ? std::string{} : WideToUtf8(pathW);
    std::string baseName = pathW.empty() ? std::string{} : WideToUtf8(ExtractBaseNameW(pathW));

    {
        std::unique_lock<std::shared_mutex> lock(processTreeMutex_);
        if (processTree_.size() > 8192) {
            auto cutoff = std::chrono::steady_clock::now() - std::chrono::seconds(120);
            for (auto it = processTree_.begin(); it != processTree_.end();) {
                if (!it->second.alive && it->second.exitedAt < cutoff) it = processTree_.erase(it);
                else ++it;
            }
            if (processTree_.size() > 8192) {
                for (auto it = processTree_.begin(); it != processTree_.end() && processTree_.size() > 6144;) {
                    if (!it->second.alive) it = processTree_.erase(it);
                    else ++it;
                }
            }
            if (processTree_.size() > 8192) {
                processTree_.clear();
            }
        }
        ProcessTreeEntry entry;
        entry.pid = pid;
        entry.parentPid = parentPid;
        entry.createTime = createTime;
        entry.name = std::move(baseName);
        entry.path = std::move(finalPath);
        entry.alive = true;
        processTree_[pid] = std::move(entry);
    }
    {
        std::lock_guard<std::mutex> lock(pidCacheMutex_);
        pidCache_.erase(pid);
    }
}

void ProcessProxyEngine::OnProcessExited(uint32_t pid, uint64_t createTime) {
    if (pid <= 4) return;
    auto now = std::chrono::steady_clock::now();
    {
        std::unique_lock<std::shared_mutex> lock(processTreeMutex_);
        auto it = processTree_.find(pid);
        if (it != processTree_.end()) {
            if (createTime == 0 || it->second.createTime == 0 || it->second.createTime == createTime) {
                it->second.alive = false;
                it->second.exitedAt = now;
            }
        }
    }
    {
        std::lock_guard<std::mutex> lock(pidCacheMutex_);
        pidCache_.erase(pid);
    }
}

void ProcessProxyEngine::OnSocketClosed(bool isUdp, bool isIpv6, uint16_t localPortHostOrder) {
    if (localPortHostOrder == 0) return;

    {
        std::lock_guard<std::mutex> lock(portCacheMutex_);
        if (isUdp) {
            if (isIpv6) udp6PortPidCache_.erase(localPortHostOrder);
            else udp4PortPidCache_.erase(localPortHostOrder);
        } else {
            if (isIpv6) tcp6PortPidCache_.erase(localPortHostOrder);
            else tcp4PortPidCache_.erase(localPortHostOrder);
        }
    }

    const uint8_t portBit = isIpv6 ? 2u : 1u;
    if (isUdp) {
        // 递增无锁端口代际号，立即使所有网卡线程私有 udpBypassCache 中对应端口负缓存失效
        udpPortEpoch_[localPortHostOrder].fetch_add(1, std::memory_order_release);

        std::vector<std::shared_ptr<UdpSession>> toClose;
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            for (auto it = udpSessions_.begin(); it != udpSessions_.end();) {
                if (it->first.isIpv6 == isIpv6 && it->first.localPort == localPortHostOrder) {
                    toClose.push_back(it->second);
                    it = udpSessions_.erase(it);
                } else {
                    ++it;
                }
            }
            if (!toClose.empty()) {
                redirectedUdpPorts_[localPortHostOrder].fetch_and(static_cast<uint8_t>(~portBit), std::memory_order_release);
                activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
            }
        }
        for (auto& sp : toClose) {
            RequestCloseUdpSession(sp);
        }
    } else {
        std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
        bool anyRemaining = false;
        for (auto it = tcpNatMap_.begin(); it != tcpNatMap_.end();) {
            if (it->first.isIpv6 == isIpv6 && it->first.localPort == localPortHostOrder) {
                if (it->second.closing) {
                    it = tcpNatMap_.erase(it);
                    continue;
                }
                anyRemaining = true;
            }
            ++it;
        }
        if (!anyRemaining) {
            redirectedTcpPorts_[localPortHostOrder].fetch_and(static_cast<uint8_t>(~portBit), std::memory_order_release);
        }
    }
}

// =========================================================================
// 分规则/分组遥测与动态防环路 PID 发现
// =========================================================================

void ProcessProxyEngine::RecordRuleHit(const std::string& ruleId, const std::string& groupId, const std::string& procName) {
    if (ruleId.empty() && groupId.empty()) return;
    int64_t nowSec = CurrentUtcEpochSeconds();
    std::lock_guard<std::mutex> lock(telemetryMutex_);
    if (!ruleId.empty()) {
        auto& rt = ruleTelemetry_[ruleId];
        ++rt.hitCount;
        rt.lastHitEpochSec = nowSec;
        if (!procName.empty()) rt.lastProcess = procName;
    }
    if (!groupId.empty()) {
        auto& gt = groupTelemetry_[groupId];
        ++gt.hitCount;
        gt.lastHitEpochSec = nowSec;
        if (!procName.empty()) gt.lastProcess = procName;
    }
}

void ProcessProxyEngine::RecordRuleActiveDelta(const std::string& ruleId, const std::string& groupId, int delta) {
    if (delta == 0 || (ruleId.empty() && groupId.empty())) return;
    std::lock_guard<std::mutex> lock(telemetryMutex_);
    if (!ruleId.empty()) {
        auto& rt = ruleTelemetry_[ruleId];
        rt.activeFlows = std::max(0, rt.activeFlows + delta);
    }
    if (!groupId.empty()) {
        auto& gt = groupTelemetry_[groupId];
        gt.activeFlows = std::max(0, gt.activeFlows + delta);
    }
}

void ProcessProxyEngine::SetRelayFailureCallback(RelayFailureCallback cb) {
    std::lock_guard<std::mutex> lock(failureCbMutex_);
    relayFailureCb_ = std::move(cb);
}

void ProcessProxyEngine::EmitRelayFailureEvent(
    const std::string& protocol,
    const std::string& processName,
    const std::string& host,
    const std::string& destIp,
    int destPort,
    int socksPort,
    const std::string& err) {
    RelayFailureCallback cb;
    {
        std::lock_guard<std::mutex> lock(failureCbMutex_);
        cb = relayFailureCb_;
    }
    if (!cb) return;

    ConnectionEventRow ev;
    ev.timestampEpoch = CurrentUtcEpochSeconds();
    ev.source = "process_proxy";
    ev.eventKind = "RELAY_ERROR";
    ev.trafficType = "PROXY";
    ev.process = processName.empty() ? "<system/unknown>" : processName;
    ev.destIp = destIp.empty() ? host : destIp;
    ev.host = host.empty() ? ev.destIp : host;
    if (ev.host.empty()) ev.host = "<unknown>";
    if (ev.destIp.empty()) ev.destIp = ev.host;
    ev.destPort = destPort;
    ev.protocol = protocol.empty() ? "TCP" : protocol;
    ev.rule = "ProcessProxy";
    ev.outbound = (socksPort > 0) ? ("SOCKS5:" + std::to_string(socksPort)) : "SOCKS5";
    ev.sourceIp = "127.0.0.1";
    ev.errorReason = err.empty() ? "SOCKS5 relay failed" : err;
    cb(std::move(ev));
}

void ProcessProxyEngine::RecordRuleFail(const std::string& ruleId, const std::string& groupId, const std::string& err) {
    relayFailCount_.fetch_add(1, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> sl(statusMutex_);
        lastRelayError_ = err;
    }
    bool shouldLog = false;
    auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(telemetryMutex_);
        if (!ruleId.empty()) {
            auto& rt = ruleTelemetry_[ruleId];
            ++rt.failCount;
            rt.lastError = err;
        }
        if (!groupId.empty()) {
            auto& gt = groupTelemetry_[groupId];
            ++gt.failCount;
            gt.lastError = err;
        }
        if (lastWarnLogTime_.time_since_epoch().count() == 0 || (now - lastWarnLogTime_) >= std::chrono::seconds(3)) {
            lastWarnLogTime_ = now;
            shouldLog = true;
        }
    }
    if (shouldLog) {
        Logger::Warn("ProcessProxy", "SOCKS5 relay failure: " + err);
    }
}

void ProcessProxyEngine::RefreshGatewayCorePids() {
    std::unordered_set<uint16_t> localPorts;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bool autoDet = false;
        auto gw = ResolveEffectiveGatewayLocked(autoDet);
        if (gw.second >= 1 && gw.second <= 65535 && IsLocalMachineHost(gw.first)) {
            localPorts.insert(static_cast<uint16_t>(gw.second));
        }
        if (config_.socksPort >= 1 && config_.socksPort <= 65535 && IsLocalMachineHost(config_.socksHost)) {
            localPorts.insert(static_cast<uint16_t>(config_.socksPort));
        }
        for (const auto& g : config_.groups) {
            if (g.socksPort >= 1 && g.socksPort <= 65535) {
                localPorts.insert(static_cast<uint16_t>(g.socksPort));
            }
        }
        if (clashCoreInfo_.apiConnected) {
            if (clashCoreInfo_.mixedPort >= 1 && clashCoreInfo_.mixedPort <= 65535) localPorts.insert(static_cast<uint16_t>(clashCoreInfo_.mixedPort));
            if (clashCoreInfo_.socksPort >= 1 && clashCoreInfo_.socksPort <= 65535) localPorts.insert(static_cast<uint16_t>(clashCoreInfo_.socksPort));
            if (clashCoreInfo_.httpPort >= 1 && clashCoreInfo_.httpPort <= 65535) localPorts.insert(static_cast<uint16_t>(clashCoreInfo_.httpPort));
            for (const auto& l : clashCoreInfo_.listeners) {
                if (l.port >= 1 && l.port <= 65535) localPorts.insert(static_cast<uint16_t>(l.port));
            }
        }
    }

    std::unordered_set<uint32_t> discovered;
    uint32_t activeProxy = deduplicator_.ActiveProxyPid();
    if (activeProxy > 4) discovered.insert(activeProxy);

    if (!localPorts.empty()) {
        for (ULONG af : { static_cast<ULONG>(AF_INET), static_cast<ULONG>(AF_INET6) }) {
            DWORD sz = 0;
            std::vector<uint8_t> buf;
            DWORD rc = ERROR_INSUFFICIENT_BUFFER;
            for (int attempt = 0; attempt < 3; ++attempt) {
                rc = GetExtendedTcpTable(buf.empty() ? nullptr : buf.data(), &sz, FALSE, af, TCP_TABLE_OWNER_PID_LISTENER, 0);
                if (rc == ERROR_INSUFFICIENT_BUFFER) {
                    if (sz == 0) break;
                    buf.resize(static_cast<size_t>(sz) + 4096);
                    sz = static_cast<DWORD>(buf.size());
                    continue;
                }
                break;
            }
            if (rc != NO_ERROR || buf.empty()) continue;

            if (af == AF_INET) {
                auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (tbl->table[i].dwOwningPid > 4 && tbl->table[i].dwOwningPid != selfPid_ && localPorts.count(port) > 0) {
                        discovered.insert(tbl->table[i].dwOwningPid);
                    }
                }
            } else {
                auto* tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (tbl->table[i].dwOwningPid > 4 && tbl->table[i].dwOwningPid != selfPid_ && localPorts.count(port) > 0) {
                        discovered.insert(tbl->table[i].dwOwningPid);
                    }
                }
            }
        }
    }

    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(corePidMutex_);
        if (discovered != gatewayCorePids_) {
            gatewayCorePids_ = std::move(discovered);
            changed = true;
        }
    }
    if (changed) {
        std::lock_guard<std::mutex> lock(pidCacheMutex_);
        pidCache_.clear();
    }
}

bool ProcessProxyEngine::IsGatewayCorePid(uint32_t pid) const {
    if (pid <= 4 || pid == selfPid_) return false;
    uint32_t activeProxyPid = deduplicator_.ActiveProxyPid();
    if (activeProxyPid > 4 && pid == activeProxyPid) return true;
    std::lock_guard<std::mutex> lock(corePidMutex_);
    return gatewayCorePids_.count(pid) > 0;
}

// =========================================================================
// Ring-0 内核静态过滤表与防火墙管理
// =========================================================================

void ProcessProxyEngine::PushStaticFilterTableNow() {
    if (!ndis_.IsOpen()) return;
    bool bypassLan = true;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bypassLan = config_.bypassLan;
    }
    bool forcePassAll = failOpenActive_.load(std::memory_order_acquire);
    auto filters = BuildStaticFilterTable(tcpRelayPortV4_, tcpRelayPortV6_, bypassLan, forcePassAll);
    if (!ndis_.SetPacketFilterTable(filters)) {
        Logger::Warn("ProcessProxy", "SetPacketFilterTable failed (err=" + std::to_string(GetLastError()) + ").");
    } else {
        ndis_.SetPacketFilterCacheState(true);
        ndis_.SetPacketFragmentCacheState(true);
    }
}

std::vector<ndisrd::StaticFilter> ProcessProxyEngine::BuildStaticFilterTable(
    uint16_t portV4,
    uint16_t portV6,
    bool bypassLan,
    bool forcePassAll) const {
    using namespace ndisrd;
    std::vector<StaticFilter> filters;

    // 零活跃代理规则或处于 Fail-Open 全局熔断直连态时：100% 流量在驱动内核态零拷贝放行
    if (forcePassAll || !hasCompiledRules_.load(std::memory_order_acquire)) {
        StaticFilter passAll{};
        passAll.directionFlags = kPacketFlagOnSend | kPacketFlagOnReceive;
        passAll.filterAction = kFilterPass;
        passAll.validFields = 0;
        filters.push_back(passAll);
        return filters;
    }

    std::vector<std::string> customCidrs;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        customCidrs = config_.customBypassCidrs;
    }

    filters.reserve(32 + std::min<size_t>(customCidrs.size(), 64));

    auto addRelaySrcPortRule = [&](bool isIpv6, uint16_t port) {
        if (port == 0) return;
        StaticFilter f{};
        f.directionFlags = kPacketFlagOnSend;
        f.filterAction = kFilterRedirect;
        f.validFields = kNetworkLayerValid | kTransportLayerValid;
        if (!isIpv6) {
            f.networkFilter.unionSelector = kNetSelectorIpv4;
            f.networkFilter.ipv4.validFields = kIpFilterProtocol;
            f.networkFilter.ipv4.protocol = IPPROTO_TCP;
        } else {
            f.networkFilter.unionSelector = kNetSelectorIpv6;
            f.networkFilter.ipv6.validFields = kIpFilterProtocol;
            f.networkFilter.ipv6.protocol = IPPROTO_TCP;
        }
        f.transportFilter.unionSelector = kTransSelectorTcpUdp;
        f.transportFilter.tcpUdp.validFields = kTcpUdpSrcPort;
        f.transportFilter.tcpUdp.sourcePort.startRange = port;
        f.transportFilter.tcpUdp.sourcePort.endRange = port;
        filters.push_back(f);
    };

    auto addDnsDstPortRule = [&](bool isIpv6, uint8_t proto) {
        StaticFilter f{};
        f.directionFlags = kPacketFlagOnSend;
        f.filterAction = kFilterRedirect;
        f.validFields = kNetworkLayerValid | kTransportLayerValid;
        if (!isIpv6) {
            f.networkFilter.unionSelector = kNetSelectorIpv4;
            f.networkFilter.ipv4.validFields = kIpFilterProtocol;
            f.networkFilter.ipv4.protocol = proto;
        } else {
            f.networkFilter.unionSelector = kNetSelectorIpv6;
            f.networkFilter.ipv6.validFields = kIpFilterProtocol;
            f.networkFilter.ipv6.protocol = proto;
        }
        f.transportFilter.unionSelector = kTransSelectorTcpUdp;
        f.transportFilter.tcpUdp.validFields = kTcpUdpDstPort;
        f.transportFilter.tcpUdp.destPort.startRange = 53;
        f.transportFilter.tcpUdp.destPort.endRange = 53;
        filters.push_back(f);
    };

    auto addPassSubnetV4 = [&](uint32_t ipHostOrder, uint32_t maskHostOrder) {
        StaticFilter f{};
        f.directionFlags = kPacketFlagOnSend;
        f.filterAction = kFilterPass;
        f.validFields = kNetworkLayerValid;
        f.networkFilter.unionSelector = kNetSelectorIpv4;
        f.networkFilter.ipv4.validFields = kIpFilterDstAddr;
        f.networkFilter.ipv4.destAddress.addressType = kIpSubnetType;
        f.networkFilter.ipv4.destAddress.ipSubnet.ip = htonl(ipHostOrder);
        f.networkFilter.ipv4.destAddress.ipSubnet.ipMask = htonl(maskHostOrder);
        filters.push_back(f);
    };

    auto addPassSubnetV6Full = [&](const std::array<uint8_t, 16>& ip, const std::array<uint8_t, 16>& mask) {
        StaticFilter f{};
        f.directionFlags = kPacketFlagOnSend;
        f.filterAction = kFilterPass;
        f.validFields = kNetworkLayerValid;
        f.networkFilter.unionSelector = kNetSelectorIpv6;
        f.networkFilter.ipv6.validFields = kIpFilterDstAddr;
        f.networkFilter.ipv6.destAddress.addressType = kIpSubnetType;
        std::memcpy(f.networkFilter.ipv6.destAddress.ipSubnet.ip.u.Byte, ip.data(), 16);
        std::memcpy(f.networkFilter.ipv6.destAddress.ipSubnet.ipMask.u.Byte, mask.data(), 16);
        filters.push_back(f);
    };

    auto addPassSubnetV6Prefix16 = [&](uint8_t ipB0, uint8_t ipB1, uint8_t maskB0, uint8_t maskB1) {
        std::array<uint8_t, 16> ip{}, mask{};
        ip[0] = ipB0; ip[1] = ipB1;
        mask[0] = maskB0; mask[1] = maskB1;
        addPassSubnetV6Full(ip, mask);
    };

    auto addRedirectProto = [&](bool isIpv6, uint8_t proto) {
        StaticFilter f{};
        f.directionFlags = kPacketFlagOnSend;
        f.filterAction = kFilterRedirect;
        f.validFields = kNetworkLayerValid;
        if (!isIpv6) {
            f.networkFilter.unionSelector = kNetSelectorIpv4;
            f.networkFilter.ipv4.validFields = kIpFilterProtocol;
            f.networkFilter.ipv4.protocol = proto;
        } else {
            f.networkFilter.unionSelector = kNetSelectorIpv6;
            f.networkFilter.ipv6.validFields = kIpFilterProtocol;
            f.networkFilter.ipv6.protocol = proto;
        }
        filters.push_back(f);
    };

    // 1. 最高优先级：本机 TCP 中继发出的反射回包（必回用户态还原）
    addRelaySrcPortRule(false, portV4);
    if (portV6 > 0) addRelaySrcPortRule(true, portV6);

    // 2. 目标端口 53 的直发 DNS（允许白名单进程指向本地路由器 DNS 时被拦截并重写至上游 DNS）
    addDnsDstPortRule(false, IPPROTO_UDP);
    addDnsDstPortRule(false, IPPROTO_TCP);
    addDnsDstPortRule(true, IPPROTO_UDP);
    addDnsDstPortRule(true, IPPROTO_TCP);

    // 3. 局域网 / 私网 / CGNAT / 链路本地 / 组播广播网段在驱动内核态直接零拷贝放行
    if (bypassLan) {
        addPassSubnetV4(0x00000000u, 0xFF000000u); // 0.0.0.0/8
        addPassSubnetV4(0x0A000000u, 0xFF000000u); // 10.0.0.0/8
        addPassSubnetV4(0x64400000u, 0xFFC00000u); // 100.64.0.0/10 (CGNAT / Tailscale)
        addPassSubnetV4(0x7F000000u, 0xFF000000u); // 127.0.0.0/8
        addPassSubnetV4(0xA9FE0000u, 0xFFFF0000u); // 169.254.0.0/16
        addPassSubnetV4(0xAC100000u, 0xFFF00000u); // 172.16.0.0/12
        addPassSubnetV4(0xC0A80000u, 0xFFFF0000u); // 192.168.0.0/16
        addPassSubnetV4(0xE0000000u, 0xE0000000u); // 224.0.0.0/3

        addPassSubnetV6Prefix16(0xFC, 0x00, 0xFE, 0x00); // fc00::/7 ULA
        addPassSubnetV6Prefix16(0xFE, 0x80, 0xFF, 0xC0); // fe80::/10 Link-local
        addPassSubnetV6Prefix16(0xFF, 0x00, 0xFF, 0x00); // ff00::/8 Multicast
        std::array<uint8_t, 16> allOnes{};
        allOnes.fill(0xFF);
        std::array<uint8_t, 16> v6Zero{}, v6Loop{};
        v6Loop[15] = 1;
        addPassSubnetV6Full(v6Zero, allOnes); // ::/128
        addPassSubnetV6Full(v6Loop, allOnes); // ::1/128
    }

    // 4. 用户自定义直连绕过 CIDR（内核态零拷贝直通）
    size_t addedCustom = 0;
    for (const auto& cidrStr : customCidrs) {
        if (addedCustom >= 64) break;
        ParsedCidrSubnet parsed{};
        if (!ParseCidrString(cidrStr, parsed)) continue;
        if (!parsed.isIpv6) {
            addPassSubnetV4(parsed.ip4HostOrder, parsed.mask4HostOrder);
        } else {
            addPassSubnetV6Full(parsed.ip6, parsed.mask6);
        }
        ++addedCustom;
    }

    // 5. 其余公网出站 TCP/UDP 报文交由用户态按进程规则精确判定（彻底取消无进程限制的公网目标 IP / 源端口 Ring-0 全局放行）
    addRedirectProto(false, IPPROTO_TCP);
    addRedirectProto(false, IPPROTO_UDP);
    addRedirectProto(true, IPPROTO_TCP);
    addRedirectProto(true, IPPROTO_UDP);

    // 6. 兜底规则：ARP、ICMP/ICMPv6、NDP 及全部入站帧一律在内核态直接放行
    StaticFilter passRest{};
    passRest.directionFlags = kPacketFlagOnSend | kPacketFlagOnReceive;
    passRest.filterAction = kFilterPass;
    passRest.validFields = 0;
    filters.push_back(passRest);

    return filters;
}

void ProcessProxyEngine::InstallScopedFirewallRule(uint16_t portV4, uint16_t portV6) {
    std::wstring ports;
    if (portV4 > 0) ports = std::to_wstring(portV4);
    if (portV6 > 0) {
        if (!ports.empty()) ports += L",";
        ports += std::to_wstring(portV6);
    }
    if (ports.empty()) return;

    std::wstring exePath;
    DWORD cap = 512;
    while (cap <= 32768) {
        std::wstring buf(cap, L'\0');
        DWORD len = GetModuleFileNameW(nullptr, buf.data(), cap);
        if (len == 0) return;
        if (len < cap - 1) {
            buf.resize(len);
            exePath = std::move(buf);
            break;
        }
        cap *= 2;
    }
    if (exePath.empty()) return;

    HRESULT hrInit = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hrInit);

    INetFwPolicy2* policy = nullptr;
    if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2), reinterpret_cast<void**>(&policy))) && policy) {
        INetFwRules* rules = nullptr;
        if (SUCCEEDED(policy->get_Rules(&rules)) && rules) {
            BSTR bName = SysAllocString(kFirewallRuleName);
            rules->Remove(bName);

            INetFwRule* rule = nullptr;
            if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwRule), reinterpret_cast<void**>(&rule))) && rule) {
                BSTR bApp = SysAllocString(exePath.c_str());
                BSTR bPorts = SysAllocString(ports.c_str());
                rule->put_Name(bName);
                rule->put_ApplicationName(bApp);
                rule->put_Protocol(NET_FW_IP_PROTOCOL_TCP);
                rule->put_LocalPorts(bPorts);
                rule->put_Direction(NET_FW_RULE_DIR_IN);
                rule->put_Action(NET_FW_ACTION_ALLOW);
                rule->put_EdgeTraversal(VARIANT_FALSE);
                rule->put_Profiles(NET_FW_PROFILE2_ALL);
                rule->put_Enabled(VARIANT_TRUE);

                if (SUCCEEDED(rules->Add(rule))) {
                    firewallRuleInstalled_ = true;
                }
                SysFreeString(bApp);
                SysFreeString(bPorts);
                rule->Release();
            }
            SysFreeString(bName);
            rules->Release();
        }
        policy->Release();
    }

    if (needUninit) CoUninitialize();
}

void ProcessProxyEngine::RemoveScopedFirewallRule(bool forceRemove) {
    if (!forceRemove && !firewallRuleInstalled_) return;
    firewallRuleInstalled_ = false;

    HRESULT hrInit = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hrInit);

    INetFwPolicy2* policy = nullptr;
    if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwPolicy2), reinterpret_cast<void**>(&policy))) && policy) {
        INetFwRules* rules = nullptr;
        if (SUCCEEDED(policy->get_Rules(&rules)) && rules) {
            BSTR bName = SysAllocString(kFirewallRuleName);
            rules->Remove(bName);
            SysFreeString(bName);
            rules->Release();
        }
        policy->Release();
    }

    if (needUninit) CoUninitialize();
}

// =========================================================================
// 上游健康探活、熔断降级与引擎启停/自愈监管
// =========================================================================

bool ProcessProxyEngine::IsPortCircuitOpen(uint16_t port) const {
    if (port == 0) return false;
    std::lock_guard<std::mutex> lock(statusMutex_);
    return unhealthyPorts_.count(port) > 0;
}

void ProcessProxyEngine::OnUpstreamSuccess() {
    consecutiveGlobalFailures_.store(0, std::memory_order_relaxed);
    if (!gatewayHealthy_.load(std::memory_order_relaxed)) {
        healthProbeRequested_.store(true, std::memory_order_release);
        WakeSupervisor();
    }
}

void ProcessProxyEngine::OnUpstreamFailure(uint16_t port, const std::string& ruleId, const std::string& groupId, const std::string& err) {
    RecordRuleFail(ruleId, groupId, err);

    int mainPort = 0;
    ProcessProxyFailPolicy policy = ProcessProxyFailPolicy::FailClosed;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bool autoDet = false;
        mainPort = ResolveEffectiveGatewayLocked(autoDet).second;
        policy = config_.failPolicy;
    }

    if (port > 0 && port != static_cast<uint16_t>(mainPort)) {
        bool newlyMarked = false;
        {
            std::lock_guard<std::mutex> sl(statusMutex_);
            newlyMarked = unhealthyPorts_.insert(port).second;
            if (!groupId.empty() && std::find(unhealthyGroupIds_.begin(), unhealthyGroupIds_.end(), groupId) == unhealthyGroupIds_.end()) {
                unhealthyGroupIds_.push_back(groupId);
            }
            if (state_ == ProcessProxyState::Running) {
                state_ = ProcessProxyState::Degraded;
                statusKey_ = "Redirect.State.Degraded";
                statusDetail_ = err;
            }
        }
        if (newlyMarked) {
            healthProbeRequested_.store(true, std::memory_order_release);
            WakeSupervisor();
        }
        return;
    }

    int fails = consecutiveGlobalFailures_.fetch_add(1, std::memory_order_acq_rel) + 1;
    if (fails >= 3) {
        bool wasHealthy = gatewayHealthy_.exchange(false, std::memory_order_acq_rel);
        bool wantFailOpen = (policy == ProcessProxyFailPolicy::FailOpen);
        bool prevFailOpen = failOpenActive_.exchange(wantFailOpen, std::memory_order_acq_rel);
        if (wantFailOpen) {
            SetState(ProcessProxyState::Degraded, "Redirect.State.Degraded", err);
            if (!prevFailOpen && ndis_.IsOpen()) {
                PushStaticFilterTableNow();
                Logger::Warn("ProcessProxy", "SOCKS5 gateway unreachable; circuit breaker switched to Fail-Open direct pass-through.");
            }
        } else {
            SetState(ProcessProxyState::GatewayUnavailable, "Redirect.State.GatewayUnavailable", err);
            if (wasHealthy) {
                Logger::Warn("ProcessProxy", "SOCKS5 gateway unreachable; circuit breaker tripped (Fail-Closed).");
            }
        }
        healthProbeRequested_.store(true, std::memory_order_release);
        WakeSupervisor();
    }
}

void ProcessProxyEngine::RunHealthProbeAsyncSafe() {
    if (!running_.load(std::memory_order_acquire) || destroying_.load(std::memory_order_acquire)) return;

    // 1. 仅短锁拷贝配置，在完全无锁状态下执行网络 SOCKS5 探活，避免阻塞 UI 线程或生命周期锁
    std::string gwHost, user, pass, gwErr;
    int gwPort = 0;
    ProcessProxyFailPolicy policy = ProcessProxyFailPolicy::FailClosed;
    std::vector<std::pair<std::string, int>> groupCustomPorts;
    uint64_t startConfigGen = 0;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        if (!config_.enabled) return;
        startConfigGen = configGeneration_.load(std::memory_order_acquire);
        bool autoDet = false;
        auto gw = ResolveEffectiveGatewayLocked(autoDet, &gwErr);
        gwHost = gw.first;
        gwPort = gw.second;
        user = config_.socksUser;
        pass = config_.socksPass;
        policy = config_.failPolicy;
        for (const auto& g : config_.groups) {
            if (g.enabled && g.socksPort >= 1 && g.socksPort <= 65535 && g.socksPort != gwPort) {
                groupCustomPorts.emplace_back(g.id, g.socksPort);
            }
        }
    }

    ProcessProxyPortProbeResult mainProbe{};
    if (gwPort > 0) {
        mainProbe = ProbeGatewayPort(gwHost, gwPort, user, pass, 1500);
    } else {
        mainProbe.host = gwHost;
        mainProbe.port = 0;
        mainProbe.reachable = false;
        mainProbe.detail = gwErr.empty() ? "No valid SOCKS5 gateway port" : gwErr;
    }

    if (destroying_.load(std::memory_order_acquire) || !running_.load(std::memory_order_acquire)) return;

    std::unordered_map<int, ProcessProxyPortProbeResult> portProbeCache;
    std::vector<std::string> badGroups;
    std::unordered_set<uint16_t> badPorts;
    for (const auto& [gid, gp] : groupCustomPorts) {
        if (destroying_.load(std::memory_order_acquire) || !running_.load(std::memory_order_acquire)) return;
        auto it = portProbeCache.find(gp);
        if (it == portProbeCache.end()) {
            it = portProbeCache.emplace(gp, ProbeGatewayPort(gwHost, gp, user, pass, 1500)).first;
        }
        if (!it->second.reachable) {
            badGroups.push_back(gid);
            badPorts.insert(static_cast<uint16_t>(gp));
        }
    }

    // 2. 获取生命周期锁回写健康态与必要时的内核静态过滤表切换（校验配置代际，防止陈旧探活覆盖新策略）
    std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);
    if (!running_.load(std::memory_order_relaxed) || destroying_.load(std::memory_order_acquire)) return;
    if (configGeneration_.load(std::memory_order_acquire) != startConfigGen) return;

    bool prevFailOpen = failOpenActive_.load(std::memory_order_acquire);
    bool nextFailOpen = false;
    ProcessProxyState nextState = ProcessProxyState::Running;
    std::string nextKey = "Redirect.State.Running";
    std::string nextDetail;

    if (!mainProbe.reachable) {
        gatewayHealthy_.store(false, std::memory_order_release);
        nextDetail = mainProbe.detail;
        if (policy == ProcessProxyFailPolicy::FailOpen) {
            nextFailOpen = true;
            nextState = ProcessProxyState::Degraded;
            nextKey = "Redirect.State.Degraded";
        } else {
            nextState = ProcessProxyState::GatewayUnavailable;
            nextKey = "Redirect.State.GatewayUnavailable";
        }
    } else {
        gatewayHealthy_.store(true, std::memory_order_release);
        consecutiveGlobalFailures_.store(0, std::memory_order_relaxed);
        if (!badGroups.empty()) {
            nextState = ProcessProxyState::Degraded;
            nextKey = "Redirect.State.Degraded";
            nextDetail = "Custom policy group SOCKS5 port unreachable";
        }
    }

    failOpenActive_.store(nextFailOpen, std::memory_order_release);
    {
        std::lock_guard<std::mutex> sl(statusMutex_);
        unhealthyGroupIds_ = std::move(badGroups);
        unhealthyPorts_ = std::move(badPorts);
        if (!mainProbe.reachable) {
            lastRelayError_ = mainProbe.detail;
        }
        state_ = nextState;
        statusKey_ = nextKey;
        statusDetail_ = nextDetail;
    }

    if (prevFailOpen != nextFailOpen && ndis_.IsOpen()) {
        PushStaticFilterTableNow();
        Logger::Info("ProcessProxy", nextFailOpen
            ? "Switched kernel STATIC_FILTER_TABLE to Fail-Open direct pass-through."
            : "Restored kernel STATIC_FILTER_TABLE after SOCKS5 gateway recovery.");
    }
}

bool ProcessProxyEngine::StartLocked() {
    if (running_.load(std::memory_order_relaxed)) return true;

    EnableSeDebugPrivilegeOnce();

    if (!EtwNetworkProbe::IsAdministrator()) {
        waitingForAdapter_.store(false, std::memory_order_release);
        SetState(ProcessProxyState::NeedAdmin, "Redirect.State.NeedAdmin");
        Logger::Warn("ProcessProxy", "Cannot start ProcessProxyEngine without Administrator privilege.");
        return false;
    }

    auto drv = QueryDriverStatus();
    {
        std::lock_guard<std::mutex> dl(driverCacheMutex_);
        cachedDriverStatus_ = drv;
        cachedDriverStatusValid_ = true;
        lastDriverStatusRefresh_ = std::chrono::steady_clock::now();
    }
    if (!drv.installed) {
        waitingForAdapter_.store(false, std::memory_order_release);
        SetState(ProcessProxyState::DriverMissing, "Redirect.State.DriverMissing", drv.detail);
        Logger::Warn("ProcessProxy", "Windows Packet Filter (ndisrd.sys) is not installed.");
        return false;
    }
    if (!drv.running) {
        std::string startDetail;
        if (!AttemptStartDriverService(startDetail)) {
            waitingForAdapter_.store(false, std::memory_order_release);
            SetState(ProcessProxyState::DriverMissing, "Redirect.State.DriverStopped", startDetail);
            Logger::Warn("ProcessProxy", "NDISRD driver is installed but not running: " + startDetail);
            return false;
        }
        drv = QueryDriverStatus();
        {
            std::lock_guard<std::mutex> dl(driverCacheMutex_);
            cachedDriverStatus_ = drv;
            cachedDriverStatusValid_ = true;
            lastDriverStatusRefresh_ = std::chrono::steady_clock::now();
        }
    }

    // 启动前先清理可能由异常崩溃/强杀残留的历史同名入站防火墙规则
    RemoveScopedFirewallRule(true);

    DWORD openErr = 0;
    if (!ndis_.Open(&openErr)) {
        waitingForAdapter_.store(false, std::memory_order_release);
        SetState(ProcessProxyState::Error, "Redirect.State.Error", "Open \\\\.\\NDISRD failed (" + std::to_string(openErr) + ")");
        Logger::Error("ProcessProxy", "Failed to open \\\\.\\NDISRD, err=" + std::to_string(openErr));
        return false;
    }
    ULONG drvVer = ndis_.GetVersion();
    std::string drvVerStr = ndisrd::NdisRdClient::FormatDriverVersion(drvVer);

    std::string gwHost, gwErr;
    int gwPort = 0;
    bool autoDet = false;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        auto gw = ResolveEffectiveGatewayLocked(autoDet, &gwErr);
        gwHost = gw.first;
        gwPort = gw.second;
    }
    if (gwPort <= 0) {
        ndis_.Close();
        waitingForAdapter_.store(false, std::memory_order_release);
        gatewayHealthy_.store(false, std::memory_order_release);
        SetState(ProcessProxyState::GatewayUnavailable, "Redirect.State.GatewayMissing", gwErr);
        Logger::Warn("ProcessProxy", "Cannot start ProcessProxyEngine: " + (gwErr.empty() ? "No SOCKS5 gateway port" : gwErr));
        return false;
    }

    // 1. 绑定本地 IPv4（必选）与 IPv6（可选）TCP 透明反射中继监听端口（SO_EXCLUSIVEADDRUSE 防本机端口劫持）
    auto bindListener = [](int af, uint16_t& outPort) -> SOCKET {
        SOCKET s = socket(af, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) return INVALID_SOCKET;
        BOOL exclusive = TRUE;
        setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));
        if (af == AF_INET6) {
            DWORD v6only = 1;
            setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only));
            sockaddr_in6 sin6{};
            sin6.sin6_family = AF_INET6;
            sin6.sin6_addr = in6addr_any;
            sin6.sin6_port = 0;
            if (bind(s, reinterpret_cast<sockaddr*>(&sin6), sizeof(sin6)) != 0 || listen(s, SOMAXCONN) != 0) {
                closesocket(s);
                return INVALID_SOCKET;
            }
            int slen = sizeof(sin6);
            if (getsockname(s, reinterpret_cast<sockaddr*>(&sin6), &slen) != 0) {
                closesocket(s);
                return INVALID_SOCKET;
            }
            outPort = ntohs(sin6.sin6_port);
        } else {
            sockaddr_in sin{};
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = INADDR_ANY;
            sin.sin_port = 0;
            if (bind(s, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) != 0 || listen(s, SOMAXCONN) != 0) {
                closesocket(s);
                return INVALID_SOCKET;
            }
            int slen = sizeof(sin);
            if (getsockname(s, reinterpret_cast<sockaddr*>(&sin), &slen) != 0) {
                closesocket(s);
                return INVALID_SOCKET;
            }
            outPort = ntohs(sin.sin_port);
        }
        return s;
    };

    tcpRelayPortV4_ = 0;
    tcpRelayPortV6_ = 0;
    listenTcpV4_ = bindListener(AF_INET, tcpRelayPortV4_);
    if (listenTcpV4_ == INVALID_SOCKET || tcpRelayPortV4_ == 0) {
        ndis_.Close();
        SetState(ProcessProxyState::Error, "Redirect.State.Error", "Failed to bind local IPv4 TCP relay socket");
        return false;
    }
    listenTcpV6_ = bindListener(AF_INET6, tcpRelayPortV6_);
    bool v6Ok = (listenTcpV6_ != INVALID_SOCKET && tcpRelayPortV6_ > 0);
    ipv6RelayActive_.store(v6Ok, std::memory_order_release);
    if (!v6Ok) {
        Logger::Warn("ProcessProxy", "Failed to bind local IPv6 TCP relay socket; IPv6 TCP fallback policy active.");
    }

    InstallScopedFirewallRule(tcpRelayPortV4_, tcpRelayPortV6_);

    // 2. 枚举绑定物理网卡（排除虚拟 TUN 与回环接口）
    ndisrd::TcpAdapterList adpList{};
    if (!ndis_.GetTcpipBoundAdaptersInfo(adpList) || adpList.adapterCount == 0) {
        StopLocked();
        waitingForAdapter_.store(true, std::memory_order_release);
        SetState(ProcessProxyState::WaitingForAdapter, "Redirect.State.WaitingForAdapter", "No NDISRD-bound adapters yet");
        Logger::Warn("ProcessProxy", "No NDISRD-bound network adapters available; entering WaitingForAdapter backoff recovery.");
        WakeSupervisor();
        return false;
    }

    for (auto& b : redirectedTcpPorts_) b.store(0, std::memory_order_relaxed);
    for (auto& b : redirectedUdpPorts_) b.store(0, std::memory_order_relaxed);

    auto osAdapters = QueryOsAdaptersByGuid();
    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    adapterChangeEvent_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);

    RefreshGatewayCorePids();

    bool anyHasGateway = false;
    for (const auto& [_, info] : osAdapters) {
        if (info.isUp && !info.isVirtualTunOrLoopback && info.hasGateway) {
            anyHasGateway = true;
            break;
        }
    }

    std::string boundNamesSummary;
    DWORD count = std::min<DWORD>(adpList.adapterCount, ndisrd::kAdapterListSize);
    for (DWORD i = 0; i < count; ++i) {
        HANDLE hAdp = adpList.adapterHandle[i];
        if (!hAdp) continue;
        const char* rawName = reinterpret_cast<const char*>(adpList.adapterNameList[i]);
        size_t nameLen = strnlen(rawName, ndisrd::kAdapterNameSize);
        std::string devName(rawName, nameLen);
        std::string guid = ExtractGuidUpper(devName);
        std::string devLow = ToLowerAscii(devName);
        if (devLow.find("ndiswanbh") != std::string::npos) continue;

        bool isPppoeWan = (devLow.find("ndiswanip") != std::string::npos);
        std::string dispName = devName;
        if (!isPppoeWan) {
            if (guid.empty()) continue;
            auto it = osAdapters.find(guid);
            if (it == osAdapters.end()) continue;
            if (!it->second.isUp || it->second.isVirtualTunOrLoopback) continue;
            if (anyHasGateway) {
                if (!it->second.hasGateway) continue;
            } else {
                if (!it->second.hasUnicast) continue;
            }
            dispName = it->second.friendlyName.empty() ? devName : it->second.friendlyName;
        }

        bool macNonZero = false;
        for (int b = 0; b < 6; ++b) if (adpList.currentAddress[i][b] != 0) { macNonZero = true; break; }
        if (!macNonZero && !isPppoeWan) continue;

        auto bound = std::make_unique<BoundAdapter>();
        bound->handle = hAdp;
        bound->packetEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        std::memcpy(bound->localMac.data(), adpList.currentAddress[i], 6);
        uint16_t rawMtu = adpList.mtu[i];
        bound->mtu = (rawMtu >= 576 && rawMtu <= 1500) ? rawMtu : 1500;
        bound->name = dispName;

        if (!bound->packetEvent) continue;
        if (!ndis_.SetPacketEvent(hAdp, bound->packetEvent)) {
            CloseHandle(bound->packetEvent);
            continue;
        }
        if (!ndis_.SetAdapterMode(hAdp, ndisrd::kFlagSentTunnel)) {
            ndis_.SetPacketEvent(hAdp, nullptr);
            CloseHandle(bound->packetEvent);
            continue;
        }

        if (!boundNamesSummary.empty()) boundNamesSummary += ", ";
        boundNamesSummary += dispName + "(MTU=" + std::to_string(bound->mtu) + ")";
        size_t slot = boundAdapters_.size();
        if (slot < ndisrd::kAdapterListSize) {
            boundAdapterHandles_[slot].store(hAdp, std::memory_order_release);
        }
        boundAdapters_.push_back(std::move(bound));
        boundAdapterHandleCount_.store(std::min<size_t>(boundAdapters_.size(), ndisrd::kAdapterListSize), std::memory_order_release);
    }

    if (boundAdapters_.empty()) {
        StopLocked();
        waitingForAdapter_.store(true, std::memory_order_release);
        SetState(ProcessProxyState::WaitingForAdapter, "Redirect.State.WaitingForAdapter", "Waiting for active physical adapter");
        Logger::Warn("ProcessProxy", "No active physical adapters bound; entering WaitingForAdapter backoff recovery.");
        WakeSupervisor();
        return false;
    }

    waitingForAdapter_.store(false, std::memory_order_release);
    consecutiveGlobalFailures_.store(0, std::memory_order_relaxed);
    failOpenActive_.store(false, std::memory_order_release);

    // 3. 装入内核静态过滤表并激活工作线程池（零 detached 线程）
    PushStaticFilterTableNow();

    if (adapterChangeEvent_) {
        ndis_.SetAdapterListChangeEvent(adapterChangeEvent_);
    }

    stopRequested_.store(false, std::memory_order_release);
    rebindRequested_.store(false, std::memory_order_release);
    running_.store(true, std::memory_order_release);

    for (auto& adp : boundAdapters_) {
        BoundAdapter* rawPtr = adp.get();
        adp->worker = std::thread([this, rawPtr]() { AdapterDivertLoop(rawPtr); });
    }
    acceptThreadV4_ = std::thread([this]() { AcceptLoop(false); });
    if (listenTcpV6_ != INVALID_SOCKET) {
        acceptThreadV6_ = std::thread([this]() { AcceptLoop(true); });
    }
    tcpHandshakeThreads_.reserve(kTcpHandshakeWorkerCount);
    for (size_t i = 0; i < kTcpHandshakeWorkerCount; ++i) {
        tcpHandshakeThreads_.emplace_back([this]() { TcpHandshakeWorkerLoop(); });
    }
    for (size_t i = 0; i < kTcpPumpShardCount; ++i) {
        tcpPumpShards_[i].worker = std::thread([this, i]() { TcpPumpShardLoop(i); });
    }
    udpSetupThreads_.reserve(kUdpSetupWorkerCount);
    for (size_t i = 0; i < kUdpSetupWorkerCount; ++i) {
        udpSetupThreads_.emplace_back([this]() { UdpSetupWorkerLoop(); });
    }
    udpIoThread_ = std::thread([this]() { UdpIoLoop(); });
    gcThread_ = std::thread([this]() { MaintenanceGcLoop(); });
    adapterWatchThread_ = std::thread([this]() { AdapterWatchLoop(); });

    {
        std::lock_guard<std::mutex> sl(statusMutex_);
        activeSocksHost_ = gwHost;
        activeSocksPort_ = gwPort;
        gatewayAutoDetected_ = autoDet;
    }
    gatewayHealthy_.store(true, std::memory_order_release);
    SetState(ProcessProxyState::Running, "Redirect.State.Running");

    // 异步通知常驻监管线程立即执行首轮全端口 SOCKS5 探活（避免阻塞 UI 启停路径）
    healthProbeRequested_.store(true, std::memory_order_release);
    WakeSupervisor();

    Logger::Info("ProcessProxy", "ProcessProxyEngine started (NDISRD " + (drvVerStr.empty() ? "unknown" : drvVerStr) +
        "). Adapters=" + std::to_string(boundAdapters_.size()) + " [" + boundNamesSummary +
        "], relayV4=" + std::to_string(tcpRelayPortV4_) + ", relayV6=" + std::to_string(tcpRelayPortV6_) +
        ", gateway=" + gwHost + ":" + std::to_string(gwPort));
    return true;
}

void ProcessProxyEngine::StopLocked() {
    stopRequested_.store(true, std::memory_order_release);
    if (stopEvent_) SetEvent(stopEvent_);
    {
        std::lock_guard<std::mutex> lock(tcpHandshakeMutex_);
    }
    tcpHandshakeCv_.notify_all();
    for (auto& shard : tcpPumpShards_) {
        {
            std::lock_guard<std::mutex> lock(shard.mutex);
        }
        shard.cv.notify_all();
    }
    {
        std::lock_guard<std::mutex> lock(udpMutex_);
    }
    udpSetupCv_.notify_all();
    {
        std::lock_guard<std::mutex> lock(gcSleepMutex_);
    }
    gcSleepCv_.notify_all();

    // 第一时间解除所有网卡的驱动隧道拦截与静态表，1ms 内恢复宿主原生网络直通
    if (ndis_.IsOpen()) {
        ndis_.ResetPacketFilterTable();
        ndis_.SetAdapterListChangeEvent(nullptr);
        for (const auto& adp : boundAdapters_) {
            if (adp && adp->handle) {
                ndis_.SetAdapterMode(adp->handle, 0);
                ndis_.SetPacketEvent(adp->handle, nullptr);
                ndis_.FlushAdapterPacketQueue(adp->handle);
            }
            if (adp && adp->packetEvent) {
                SetEvent(adp->packetEvent);
            }
        }
    }

    if (listenTcpV4_ != INVALID_SOCKET) {
        closesocket(listenTcpV4_);
        listenTcpV4_ = INVALID_SOCKET;
    }
    if (listenTcpV6_ != INVALID_SOCKET) {
        closesocket(listenTcpV6_);
        listenTcpV6_ = INVALID_SOCKET;
    }

    {
        std::lock_guard<std::mutex> lock(tcpHandshakeMutex_);
        while (!tcpHandshakeQueue_.empty()) {
            if (tcpHandshakeQueue_.front().clientSock != INVALID_SOCKET) {
                closesocket(tcpHandshakeQueue_.front().clientSock);
            }
            tcpHandshakeQueue_.pop_front();
        }
    }

    // 仅调用 shutdown(SD_BOTH) 唤醒阻塞中的收发调用；closesocket 严格交由各唯一所有者在线程退出前执行，杜绝双重 closesocket 与句柄复用竞态
    {
        std::lock_guard<std::mutex> lock(relaySocketsMutex_);
        for (SOCKET s : activeRelaySockets_) {
            shutdown(s, SD_BOTH);
        }
    }

    for (auto& adp : boundAdapters_) {
        if (adp && adp->worker.joinable()) adp->worker.join();
        if (adp && adp->packetEvent) {
            CloseHandle(adp->packetEvent);
            adp->packetEvent = nullptr;
        }
    }
    boundAdapters_.clear();
    boundAdapterHandleCount_.store(0, std::memory_order_release);
    for (auto& h : boundAdapterHandles_) h.store(nullptr, std::memory_order_relaxed);

    if (adapterWatchThread_.joinable()) adapterWatchThread_.join();
    if (acceptThreadV4_.joinable()) acceptThreadV4_.join();
    if (acceptThreadV6_.joinable()) acceptThreadV6_.join();

    for (auto& t : tcpHandshakeThreads_) {
        if (t.joinable()) t.join();
    }
    tcpHandshakeThreads_.clear();

    // 清理 AcceptLoop 退出瞬间可能残留入队的未取走客户端套接字
    {
        std::lock_guard<std::mutex> lock(tcpHandshakeMutex_);
        while (!tcpHandshakeQueue_.empty()) {
            if (tcpHandshakeQueue_.front().clientSock != INVALID_SOCKET) {
                closesocket(tcpHandshakeQueue_.front().clientSock);
            }
            tcpHandshakeQueue_.pop_front();
        }
    }

    for (auto& shard : tcpPumpShards_) {
        if (shard.worker.joinable()) shard.worker.join();
        std::lock_guard<std::mutex> sl(shard.mutex);
        while (!shard.incoming.empty()) {
            auto c = std::move(shard.incoming.front());
            shard.incoming.pop_front();
            if (c) FinalizeTcpPumpConn(*c);
        }
    }

    for (auto& t : udpSetupThreads_) {
        if (t.joinable()) t.join();
    }
    udpSetupThreads_.clear();

    if (udpIoThread_.joinable()) udpIoThread_.join();
    if (gcThread_.joinable()) gcThread_.join();

    // 所有工作线程（含 AdapterDivertLoop、UdpSetupWorkerLoop、UdpIoLoop、MaintenanceGcLoop）已汇合后，统一释放存量与退役 UDP 会话套接字
    {
        std::vector<std::shared_ptr<UdpSession>> sessions;
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            sessions.reserve(udpSessions_.size() + udpRetiredSessions_.size());
            for (auto& [_, sp] : udpSessions_) sessions.push_back(sp);
            for (auto& sp : udpRetiredSessions_) sessions.push_back(std::move(sp));
            udpSessions_.clear();
            udpSetupQueue_.clear();
            udpRetiredSessions_.clear();
        }
        for (auto& sp : sessions) CloseUdpSessionSockets(sp);
    }

    {
        std::lock_guard<std::mutex> lock(relaySocketsMutex_);
        activeRelaySockets_.clear();
    }

    ndis_.Close();

    if (stopEvent_) {
        CloseHandle(stopEvent_);
        stopEvent_ = nullptr;
    }
    if (adapterChangeEvent_) {
        CloseHandle(adapterChangeEvent_);
        adapterChangeEvent_ = nullptr;
    }

    RemoveScopedFirewallRule(false);

    {
        std::unique_lock<std::shared_mutex> l1(tcpNatMutex_);
        tcpNatMap_.clear();
    }
    for (auto& b : redirectedTcpPorts_) b.store(0, std::memory_order_relaxed);
    for (auto& b : redirectedUdpPorts_) b.store(0, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> l2(portCacheMutex_);
        tcp4PortPidCache_.clear();
        tcp6PortPidCache_.clear();
        udp4PortPidCache_.clear();
        udp6PortPidCache_.clear();
    }
    {
        std::unique_lock<std::shared_mutex> l3(attributionMutex_);
        relayAttributionMap_.clear();
    }
    {
        std::lock_guard<std::mutex> l4(pidCacheMutex_);
        pidCache_.clear();
    }
    {
        std::lock_guard<std::mutex> tl(telemetryMutex_);
        for (auto& [_, v] : ruleTelemetry_) v.activeFlows = 0;
        for (auto& [_, v] : groupTelemetry_) v.activeFlows = 0;
    }

    tcpRelayPortV4_ = 0;
    tcpRelayPortV6_ = 0;
    ipv6RelayActive_.store(false, std::memory_order_relaxed);
    activeTcpFlows_.store(0, std::memory_order_relaxed);
    activeUdpSessions_.store(0, std::memory_order_relaxed);
    running_.store(false, std::memory_order_release);
}

void ProcessProxyEngine::SupervisorLoop() {
    static constexpr int kBackoffStepsSec[4] = { 1, 2, 5, 10 };
    int backoffIdx = 0;
    auto lastHealthCheck = std::chrono::steady_clock::now();
    RefreshCachedDriverStatus();
    auto lastDriverRefresh = std::chrono::steady_clock::now();

    while (!destroying_.load(std::memory_order_acquire)) {
        int waitSec = 5;
        if (waitingForAdapter_.load(std::memory_order_acquire)) {
            waitSec = kBackoffStepsSec[std::clamp(backoffIdx, 0, 3)];
        } else if (running_.load(std::memory_order_acquire)) {
            bool unhealthy = !gatewayHealthy_.load(std::memory_order_acquire);
            waitSec = unhealthy ? 5 : 5;
        } else {
            waitSec = 5;
        }

        {
            std::unique_lock<std::mutex> lock(supervisorMutex_);
            supervisorCv_.wait_for(lock, std::chrono::seconds(waitSec), [this]() {
                return destroying_.load(std::memory_order_acquire) ||
                       rebindRequested_.load(std::memory_order_acquire) ||
                       healthProbeRequested_.load(std::memory_order_acquire);
            });
        }
        if (destroying_.load(std::memory_order_acquire)) break;

        auto loopNow = std::chrono::steady_clock::now();
        if ((loopNow - lastDriverRefresh) >= std::chrono::seconds(5)) {
            RefreshCachedDriverStatus();
            lastDriverRefresh = loopNow;
        }

        if (rebindRequested_.exchange(false, std::memory_order_acq_rel)) {
            std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);
            bool wantRun = false;
            {
                std::lock_guard<std::mutex> cl(configMutex_);
                wantRun = config_.enabled;
            }
            if (wantRun && !destroying_.load(std::memory_order_acquire) &&
                !stopRequested_.load(std::memory_order_acquire)) {
                Logger::Info("ProcessProxy", "Network adapter topology changed; rebinding active physical adapters.");
                if (running_.load(std::memory_order_relaxed)) StopLocked();
                if (StartLocked()) backoffIdx = 0;
                else backoffIdx = std::min(backoffIdx + 1, 3);
            }
            continue;
        }

        if (waitingForAdapter_.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> lifeLock(lifecycleMutex_);
            bool wantRun = false;
            {
                std::lock_guard<std::mutex> cl(configMutex_);
                wantRun = config_.enabled;
            }
            if (!wantRun || destroying_.load(std::memory_order_acquire) ||
                !waitingForAdapter_.load(std::memory_order_acquire)) {
                waitingForAdapter_.store(false, std::memory_order_release);
                backoffIdx = 0;
                continue;
            }
            if (!running_.load(std::memory_order_relaxed)) {
                if (StartLocked()) {
                    Logger::Info("ProcessProxy", "Recovered from WaitingForAdapter; engine is now active.");
                    backoffIdx = 0;
                } else {
                    backoffIdx = std::min(backoffIdx + 1, 3);
                }
            }
            continue;
        }

        bool explicitProbe = healthProbeRequested_.exchange(false, std::memory_order_acq_rel);
        auto now = std::chrono::steady_clock::now();
        int probeIntervalSec = gatewayHealthy_.load(std::memory_order_acquire) ? 15 : 5;
        if (running_.load(std::memory_order_acquire) &&
            (explicitProbe || (now - lastHealthCheck) >= std::chrono::seconds(probeIntervalSec))) {
            lastHealthCheck = now;
            RefreshGatewayCorePids();
            RunHealthProbeAsyncSafe();
        }
    }
}

void ProcessProxyEngine::AdapterWatchLoop() {
    while (!stopRequested_.load(std::memory_order_relaxed)) {
        HANDLE waits[2] = { stopEvent_, adapterChangeEvent_ };
        if (!stopEvent_ || !adapterChangeEvent_) break;
        DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (wr == WAIT_OBJECT_0 || stopRequested_.load(std::memory_order_relaxed)) break;
        if (wr == WAIT_OBJECT_0 + 1) {
            if (WaitForSingleObject(stopEvent_, 1200) == WAIT_OBJECT_0) break;
            rebindRequested_.store(true, std::memory_order_release);
            WakeSupervisor();
        }
    }
}

void ProcessProxyEngine::TrackRelaySocket(SOCKET s) {
    if (s == INVALID_SOCKET) return;
    std::lock_guard<std::mutex> lock(relaySocketsMutex_);
    activeRelaySockets_.insert(s);
}

void ProcessProxyEngine::UntrackRelaySocket(SOCKET s) {
    if (s == INVALID_SOCKET) return;
    std::lock_guard<std::mutex> lock(relaySocketsMutex_);
    activeRelaySockets_.erase(s);
}

// =========================================================================
// 免句柄进程路径解析、规范化与规则匹配引擎
// =========================================================================

std::wstring ProcessProxyEngine::ConvertNtDevicePathToDos(const std::wstring& ntPath) {
    if (ntPath.empty()) return {};
    if (StartsWithOrdinalIgnoreCaseW(ntPath, L"\\Device\\Mup\\")) {
        return L"\\\\" + ntPath.substr(12);
    }

    auto tryMatch = [](const std::wstring& nt, const std::vector<std::pair<std::wstring, std::wstring>>& map) -> std::wstring {
        for (const auto& [dev, drv] : map) {
            if (nt.size() > dev.size() &&
                StartsWithOrdinalIgnoreCaseW(nt, dev) &&
                nt[dev.size()] == L'\\') {
                return drv + nt.substr(dev.size());
            }
        }
        return {};
    };

    auto now = std::chrono::steady_clock::now();
    std::vector<std::pair<std::wstring, std::wstring>> localMap;
    bool needRefresh = false;
    {
        std::lock_guard<std::mutex> lock(dosMapMutex_);
        if (dosDeviceMap_.empty() || (now - lastDosMapRefresh_) >= std::chrono::seconds(30)) {
            needRefresh = true;
        } else {
            localMap = dosDeviceMap_;
        }
    }
    if (needRefresh) {
        localMap = BuildDosDeviceMapSorted();
        std::lock_guard<std::mutex> lock(dosMapMutex_);
        dosDeviceMap_ = localMap;
        lastDosMapRefresh_ = now;
    }

    std::wstring res = tryMatch(ntPath, localMap);
    if (!res.empty()) return res;

    // 遇到新挂载盘符时刷新一次映射
    localMap = BuildDosDeviceMapSorted();
    {
        std::lock_guard<std::mutex> lock(dosMapMutex_);
        dosDeviceMap_ = localMap;
        lastDosMapRefresh_ = now;
    }
    return tryMatch(ntPath, localMap);
}

std::pair<std::wstring, std::wstring> ProcessProxyEngine::GetCanonicalPathVariants(const std::wstring& rawPath) {
    if (rawPath.empty()) return {};
    {
        std::lock_guard<std::mutex> lock(pathCanonMutex_);
        auto it = pathCanonCache_.find(rawPath);
        if (it != pathCanonCache_.end()) return it->second;
    }
    std::wstring rawNorm = NormalizeRawPathW(rawPath);
    std::wstring finalNorm = ResolveFinalPathViaHandleW(rawNorm);
    if (EqualsOrdinalIgnoreCaseW(finalNorm, rawNorm)) finalNorm.clear();

    std::pair<std::wstring, std::wstring> val{ std::move(rawNorm), std::move(finalNorm) };
    {
        std::lock_guard<std::mutex> lock(pathCanonMutex_);
        if (pathCanonCache_.size() > 4096) pathCanonCache_.clear();
        pathCanonCache_[rawPath] = val;
    }
    return val;
}

void ProcessProxyEngine::RefreshSysProcSnapshotLocked() {
    auto fnSys = GetNtQuerySystemInformationFn();
    if (!fnSys) return;

    ULONG bufSize = 256 * 1024;
    std::vector<uint8_t> buf(bufSize);
    ULONG retLen = 0;
    LONG status = 0;
    for (int attempt = 0; attempt < 4; ++attempt) {
        status = fnSys(kSystemProcessInformationClass, buf.data(), bufSize, &retLen);
        if (status == static_cast<LONG>(0xC0000004L)) { // STATUS_INFO_LENGTH_MISMATCH
            bufSize = std::max(bufSize * 2, retLen + 65536);
            if (bufSize > 16 * 1024 * 1024) return;
            buf.resize(bufSize);
            continue;
        }
        break;
    }
    if (status != 0) return;

    sysProcSnapshot_.clear();
    size_t offset = 0;
    while (offset + sizeof(SYSTEM_PROCESS_INFORMATION) <= buf.size()) {
        const auto* spi = reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(buf.data() + offset);
        uint32_t pid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(spi->UniqueProcessId));
        uint32_t ppid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(spi->Reserved2));
        uint64_t ct = 0;
        std::memcpy(&ct, spi->Reserved1 + 24, sizeof(uint64_t));
        if (pid > 4) {
            sysProcSnapshot_[pid] = { ppid, ct };
        }
        if (spi->NextEntryOffset == 0) break;
        offset += spi->NextEntryOffset;
    }
    lastSysProcRefresh_ = std::chrono::steady_clock::now();
}

bool ProcessProxyEngine::QueryProcessInfoHandleFree(
    uint32_t pid,
    std::string& outName,
    std::string& outPath,
    uint32_t& outParentPid,
    uint64_t& outCreateTime) {
    outName.clear();
    outPath.clear();
    outParentPid = 0;
    outCreateTime = 0;
    if (pid <= 4) return false;

    // 1. 查 ETW 内存进程树：仅当标记 alive 时直接复用；若已标记退出则仅作实时 OS 查询失败后的兜底，防止 PID 复用劫持
    bool hasExitedFallback = false;
    std::string fbName, fbPath;
    uint32_t fbParentPid = 0;
    uint64_t fbCreateTime = 0;
    {
        std::shared_lock<std::shared_mutex> lock(processTreeMutex_);
        auto it = processTree_.find(pid);
        if (it != processTree_.end()) {
            if (it->second.alive) {
                outParentPid = it->second.parentPid;
                outCreateTime = it->second.createTime;
                outName = it->second.name;
                outPath = it->second.path;
            } else {
                hasExitedFallback = true;
                fbParentPid = it->second.parentPid;
                fbCreateTime = it->second.createTime;
                fbName = it->second.name;
                fbPath = it->second.path;
            }
        }
    }

    // 2. 免句柄主路径：NtQuerySystemInformation(SystemProcessIdInformation=88) 穿透 PPL/反作弊保护
    if (outPath.empty()) {
        if (auto fnSys = GetNtQuerySystemInformationFn()) {
            wchar_t ntBuf[1024]{};
            TlSystemProcessIdInformation spid{};
            spid.ProcessId = reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(pid));
            spid.ImageName.Length = 0;
            spid.ImageName.MaximumLength = sizeof(ntBuf);
            spid.ImageName.Buffer = ntBuf;
            ULONG retLen = 0;
            if (fnSys(kSystemProcessIdInformationClass, &spid, sizeof(spid), &retLen) == 0 && spid.ImageName.Length > 0) {
                std::wstring ntStr(ntBuf, spid.ImageName.Length / sizeof(wchar_t));
                std::wstring dosPath = ConvertNtDevicePathToDos(ntStr);
                if (!dosPath.empty()) {
                    outPath = WideToUtf8(dosPath);
                    outName = WideToUtf8(ExtractBaseNameW(dosPath));
                } else {
                    outName = WideToUtf8(ExtractBaseNameW(ntStr));
                }
            }
        }
    }

    // 3. 若需要补全路径、父 PID 或 CreateTime，优先尝试轻量级 OpenProcess，失败则回退免句柄 SystemProcessInformation(5)
    if (outPath.empty() || outParentPid == 0 || outCreateTime == 0) {
        HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (hProc) {
            if (outPath.empty()) {
                wchar_t pathBuf[1024]{};
                DWORD len = static_cast<DWORD>(std::size(pathBuf));
                if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &len) && len > 0) {
                    std::wstring wp(pathBuf, len);
                    outPath = WideToUtf8(wp);
                    outName = WideToUtf8(ExtractBaseNameW(wp));
                }
            }
            if (outCreateTime == 0) {
                FILETIME ct{}, et{}, kt{}, ut{};
                if (GetProcessTimes(hProc, &ct, &et, &kt, &ut)) {
                    ULARGE_INTEGER uli{};
                    uli.LowPart = ct.dwLowDateTime;
                    uli.HighPart = ct.dwHighDateTime;
                    outCreateTime = uli.QuadPart;
                }
            }
            if (outParentPid == 0) {
                if (auto fnNt = GetNtQueryInformationProcessFn()) {
                    PROCESS_BASIC_INFORMATION pbi{};
                    ULONG retLen = 0;
                    if (fnNt(hProc, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen) == 0) {
                        outParentPid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(pbi.Reserved3));
                    }
                }
            }
            CloseHandle(hProc);
        } else if (outParentPid == 0 || outCreateTime == 0) {
            // 受保护进程（PPL / 反作弊）免句柄回退：从 SystemProcessInformation 快照提取 ParentPid 与 CreateTime
            std::lock_guard<std::mutex> lock(sysProcMutex_);
            auto now = std::chrono::steady_clock::now();
            auto it = sysProcSnapshot_.find(pid);
            if (it == sysProcSnapshot_.end() || (now - lastSysProcRefresh_) >= std::chrono::milliseconds(1500)) {
                RefreshSysProcSnapshotLocked();
                it = sysProcSnapshot_.find(pid);
            }
            if (it != sysProcSnapshot_.end()) {
                if (outParentPid == 0) outParentPid = it->second.parentPid;
                if (outCreateTime == 0) outCreateTime = it->second.createTime;
            }
        }
    }

    if (outName.empty() && !outPath.empty()) {
        outName = WideToUtf8(ExtractBaseNameW(Utf8ToWide(outPath)));
    }
    if (outName.empty() && outPath.empty() && hasExitedFallback) {
        outName = std::move(fbName);
        outPath = std::move(fbPath);
        outParentPid = fbParentPid;
        outCreateTime = fbCreateTime;
    }
    return !outName.empty();
}

void ProcessProxyEngine::RefreshIpHelperCacheLocked(bool isUdp, bool isIpv6) {
    ULONG af = isIpv6 ? static_cast<ULONG>(AF_INET6) : static_cast<ULONG>(AF_INET);
    auto& cache = isUdp ? (isIpv6 ? udp6PortPidCache_ : udp4PortPidCache_)
                        : (isIpv6 ? tcp6PortPidCache_ : tcp4PortPidCache_);
    auto& lastRef = isUdp ? (isIpv6 ? lastUdp6Refresh_ : lastUdp4Refresh_)
                          : (isIpv6 ? lastTcp6Refresh_ : lastTcp4Refresh_);
    cache.clear();

    DWORD sz = static_cast<DWORD>(ipHelperScratchBuf_.size());
    if (sz < 16384) {
        ipHelperScratchBuf_.resize(32768);
        sz = static_cast<DWORD>(ipHelperScratchBuf_.size());
    }

    if (!isUdp) {
        // 使用 CONNECTIONS 优先避免 LISTEN/TIME_WAIT 行覆盖真实活跃出站端口
        DWORD rc = ERROR_INSUFFICIENT_BUFFER;
        for (int attempt = 0; attempt < 3; ++attempt) {
            rc = GetExtendedTcpTable(ipHelperScratchBuf_.data(), &sz, FALSE, af, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
            if (rc == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                ipHelperScratchBuf_.resize(static_cast<size_t>(sz) + 4096);
                sz = static_cast<DWORD>(ipHelperScratchBuf_.size());
                continue;
            }
            break;
        }
        if (rc == NO_ERROR) {
            if (!isIpv6) {
                auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(ipHelperScratchBuf_.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    if (tbl->table[i].dwState == MIB_TCP_STATE_TIME_WAIT || tbl->table[i].dwState == MIB_TCP_STATE_LISTEN) continue;
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (port > 0 && tbl->table[i].dwOwningPid > 4) cache[port] = tbl->table[i].dwOwningPid;
                }
            } else {
                auto* tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(ipHelperScratchBuf_.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    if (tbl->table[i].dwState == MIB_TCP_STATE_TIME_WAIT || tbl->table[i].dwState == MIB_TCP_STATE_LISTEN) continue;
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (port > 0 && tbl->table[i].dwOwningPid > 4) cache[port] = tbl->table[i].dwOwningPid;
                }
            }
        }
    } else {
        DWORD rc = ERROR_INSUFFICIENT_BUFFER;
        for (int attempt = 0; attempt < 3; ++attempt) {
            rc = GetExtendedUdpTable(ipHelperScratchBuf_.data(), &sz, FALSE, af, UDP_TABLE_OWNER_PID, 0);
            if (rc == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                ipHelperScratchBuf_.resize(static_cast<size_t>(sz) + 4096);
                sz = static_cast<DWORD>(ipHelperScratchBuf_.size());
                continue;
            }
            break;
        }
        if (rc == NO_ERROR) {
            if (!isIpv6) {
                auto* tbl = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(ipHelperScratchBuf_.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (port > 0 && tbl->table[i].dwOwningPid > 4) cache[port] = tbl->table[i].dwOwningPid;
                }
            } else {
                auto* tbl = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID*>(ipHelperScratchBuf_.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    uint16_t port = ntohs(static_cast<uint16_t>(tbl->table[i].dwLocalPort & 0xFFFFu));
                    if (port > 0 && tbl->table[i].dwOwningPid > 4) cache[port] = tbl->table[i].dwOwningPid;
                }
            }
        }
    }
    lastRef = std::chrono::steady_clock::now();
}

uint32_t ProcessProxyEngine::LookupSocketPid(bool isUdp, bool isIpv6, uint16_t localPortHostOrder) {
    if (localPortHostOrder == 0) return 0;
    std::lock_guard<std::mutex> lock(portCacheMutex_);
    auto now = std::chrono::steady_clock::now();
    auto ttl = isUdp ? std::chrono::milliseconds(500) : std::chrono::milliseconds(100);

    auto queryOne = [&](bool v6) -> uint32_t {
        auto& cache = isUdp ? (v6 ? udp6PortPidCache_ : udp4PortPidCache_)
                            : (v6 ? tcp6PortPidCache_ : tcp4PortPidCache_);
        auto& lastRef = isUdp ? (v6 ? lastUdp6Refresh_ : lastUdp4Refresh_)
                              : (v6 ? lastTcp6Refresh_ : lastTcp4Refresh_);
        auto it = cache.find(localPortHostOrder);
        if (it != cache.end() && (now - lastRef) < ttl) {
            return it->second;
        }
        RefreshIpHelperCacheLocked(isUdp, v6);
        auto it2 = cache.find(localPortHostOrder);
        return it2 != cache.end() ? it2->second : 0;
    };

    uint32_t pid = queryOne(isIpv6);
    if (pid == 0 && !isIpv6) {
        // 双栈 AF_INET6 套接字发出的 IPv4 数据报在 Windows 仅登记于 IPv6 表
        pid = queryOne(true);
    }
    return pid;
}

ProcessProxyEngine::RuleMatchOutcome ProcessProxyEngine::MatchRulesForProcess(
    const std::wstring& procNameW,
    const std::wstring& pathRawW,
    const std::wstring& pathFinalW,
    bool isAncestorCheck) const {
    RuleMatchOutcome out{};
    std::lock_guard<std::mutex> lock(configMutex_);
    if (compiledRules_.empty()) return out;

    std::wstring procStemW = procNameW;
    if (procStemW.size() > 4 && EqualsOrdinalIgnoreCaseW(std::wstring_view(procStemW).substr(procStemW.size() - 4), L".exe")) {
        procStemW.resize(procStemW.size() - 4);
    }

    auto matchesRule = [&](const CompiledRule& r, size_t& outDirMatchLen) -> bool {
        outDirMatchLen = 0;
        if (r.mode == ProcessProxyMatchMode::ProcessName) {
            if (r.hasWildcard) {
                return WildcardMatchOrdinalIW(r.targetRawW, procNameW);
            }
            return EqualsOrdinalIgnoreCaseW(procNameW, r.targetRawW) ||
                   EqualsOrdinalIgnoreCaseW(procStemW, r.stemW);
        }
        if (r.mode == ProcessProxyMatchMode::FullPath) {
            auto eqPath = [](const std::wstring& a, const std::wstring& b) {
                return !a.empty() && !b.empty() && EqualsOrdinalIgnoreCaseW(a, b);
            };
            return eqPath(pathRawW, r.targetRawW) ||
                   eqPath(pathRawW, r.targetFinalW) ||
                   eqPath(pathFinalW, r.targetRawW) ||
                   eqPath(pathFinalW, r.targetFinalW);
        }
        // Directory 模式：在原始/规范化路径组合中取最长命中前缀长度
        auto checkDir = [&](const std::wstring& p, const std::wstring& d) {
            if (MatchesDirectoryPrefixW(p, d) && d.size() > outDirMatchLen) {
                outDirMatchLen = d.size();
            }
        };
        checkDir(pathRawW, r.targetRawW);
        checkDir(pathRawW, r.targetFinalW);
        checkDir(pathFinalW, r.targetRawW);
        checkDir(pathFinalW, r.targetFinalW);
        return outDirMatchLen > 0;
    };

    // 确定性优先级：显式 Direct 排除 > FullPath > ProcessName(精确) > ProcessName(通配符) > Directory(最长前缀优先)
    int bestRank = -1;
    size_t bestDirLen = 0;
    const CompiledRule* bestProxyRule = nullptr;

    for (const auto& r : compiledRules_) {
        if (isAncestorCheck && !r.includeChildren) continue;
        size_t dirLen = 0;
        if (!matchesRule(r, dirLen)) continue;

        if (r.action == ProcessProxyRuleAction::Direct) {
            out.explicitlyDirect = true;
            out.matchedProxy = false;
            return out;
        }

        int rank = 0;
        if (r.mode == ProcessProxyMatchMode::FullPath) rank = 40;
        else if (r.mode == ProcessProxyMatchMode::ProcessName && !r.hasWildcard) rank = 30;
        else if (r.mode == ProcessProxyMatchMode::ProcessName) rank = 20;
        else rank = 10;

        if (rank > bestRank || (rank == 10 && bestRank == 10 && dirLen > bestDirLen)) {
            bestRank = rank;
            bestDirLen = dirLen;
            bestProxyRule = &r;
        }
    }

    if (bestProxyRule) {
        out.matchedProxy = true;
        out.proxyTcp = bestProxyRule->proxyTcp;
        out.proxyUdp = bestProxyRule->proxyUdp;
        out.proxyDns = bestProxyRule->proxyDns;
        out.targetSocksPort = bestProxyRule->targetSocksPort;
        out.ruleId = bestProxyRule->ruleId;
        out.groupId = bestProxyRule->groupId;
    }
    return out;
}

ProcessProxyEngine::PidQuickResult ProcessProxyEngine::EvaluatePidQuick(
    uint32_t pid,
    std::string* outProcName,
    std::string* outProcPath) {
    PidQuickResult qr{};
    if (pid <= 4 || pid == selfPid_) return qr;

    if (IsGatewayCorePid(pid)) {
        qr.isProxyCore = true;
        return qr;
    }

    auto now = std::chrono::steady_clock::now();
    uint64_t curGen = ruleGeneration_.load(std::memory_order_acquire);

    // 读取 ETW 进程树中该 PID 当前 CreateTime，用于校验 pidCache_ 防止 PID 复用污染
    uint64_t treeCreateTime = 0;
    {
        std::shared_lock<std::shared_mutex> tl(processTreeMutex_);
        auto tit = processTree_.find(pid);
        if (tit != processTree_.end() && tit->second.alive) {
            treeCreateTime = tit->second.createTime;
        }
    }

    {
        std::lock_guard<std::mutex> lock(pidCacheMutex_);
        auto it = pidCache_.find(pid);
        if (it != pidCache_.end() && it->second.ruleGen == curGen && it->second.expireAt > now) {
            const auto& c = it->second;
            bool createTimeOk = (treeCreateTime == 0 || c.createTime == 0 || c.createTime == treeCreateTime);
            if (createTimeOk) {
                qr.matched = c.matched;
                qr.isProxyCore = c.isProxyCore;
                qr.proxyTcp = c.proxyTcp;
                qr.proxyUdp = c.proxyUdp;
                qr.proxyDns = c.proxyDns;
                qr.targetSocksPort = c.targetSocksPort;
                qr.createTime = c.createTime;
                qr.ruleId = c.ruleId;
                qr.groupId = c.groupId;
                if (c.matched) {
                    if (outProcName) *outProcName = c.processName;
                    if (outProcPath) *outProcPath = c.processPath;
                }
                return qr;
            }
        }
    }

    PidDecision dec{};
    std::string procName, fullPath;
    uint32_t parentPid = 0;
    uint64_t createTime = 0;
    if (!QueryProcessInfoHandleFree(pid, procName, fullPath, parentPid, createTime)) {
        dec.ruleGen = curGen;
        dec.expireAt = now + std::chrono::seconds(2);
        std::lock_guard<std::mutex> cLock(pidCacheMutex_);
        pidCache_[pid] = std::move(dec);
        return qr;
    }

    auto isExcludedName = [&](const std::string& name) -> bool {
        std::string normKey = ProcessPathService::NormalizeProcessKey(name);
        std::lock_guard<std::mutex> lock(configMutex_);
        return excludedCoreNames_.count(normKey) > 0;
    };

    if (isExcludedName(procName)) {
        dec.isProxyCore = true;
        dec.createTime = createTime;
        dec.ruleGen = curGen;
        dec.expireAt = now + std::chrono::seconds(10);
        {
            std::lock_guard<std::mutex> cLock(pidCacheMutex_);
            pidCache_[pid] = std::move(dec);
        }
        qr.isProxyCore = true;
        qr.createTime = createTime;
        return qr;
    }

    dec.processName = procName;
    dec.processPath = fullPath;
    dec.createTime = createTime;

    std::wstring procNameW = Utf8ToWide(procName);
    auto [pathRawW, pathFinalW] = GetCanonicalPathVariants(Utf8ToWide(fullPath));

    RuleMatchOutcome res = MatchRulesForProcess(procNameW, pathRawW, pathFinalW, false);

    // 无论自身是否命中规则，均沿父进程链核查代理内核防环路（拦截 Clash 子插件进程）；若未命中且未被显式排除则执行子进程继承
    if (parentPid > 4) {
        uint32_t curPid = parentPid;
        uint64_t childTime = createTime;
        std::unordered_set<uint32_t> visited;
        visited.insert(pid);

        bool needRuleInherit = (!res.matchedProxy && !res.explicitlyDirect);
        for (int depth = 0; depth < 8 && curPid > 4; ++depth) {
            if (!visited.insert(curPid).second) break;
            if (IsGatewayCorePid(curPid)) {
                dec.isProxyCore = true;
                dec.matched = false;
                dec.ruleGen = curGen;
                dec.expireAt = now + std::chrono::seconds(10);
                {
                    std::lock_guard<std::mutex> cLock(pidCacheMutex_);
                    pidCache_[pid] = std::move(dec);
                }
                qr.isProxyCore = true;
                qr.createTime = createTime;
                return qr;
            }

            std::string pName, pPath;
            uint32_t nextParent = 0;
            uint64_t pTime = 0;
            if (!QueryProcessInfoHandleFree(curPid, pName, pPath, nextParent, pTime)) break;
            if (childTime > 0 && pTime > 0 && pTime > childTime) break;

            if (isExcludedName(pName)) {
                dec.isProxyCore = true;
                dec.matched = false;
                dec.ruleGen = curGen;
                dec.expireAt = now + std::chrono::seconds(10);
                {
                    std::lock_guard<std::mutex> cLock(pidCacheMutex_);
                    pidCache_[pid] = std::move(dec);
                }
                qr.isProxyCore = true;
                qr.createTime = createTime;
                return qr;
            }

            if (needRuleInherit) {
                std::wstring pNameW = Utf8ToWide(pName);
                auto [pRawW, pFinalW] = GetCanonicalPathVariants(Utf8ToWide(pPath));
                RuleMatchOutcome ancRes = MatchRulesForProcess(pNameW, pRawW, pFinalW, true);
                if (ancRes.explicitlyDirect) {
                    needRuleInherit = false;
                } else if (ancRes.matchedProxy) {
                    res = std::move(ancRes);
                    needRuleInherit = false;
                }
            }
            childTime = pTime;
            curPid = nextParent;
        }
    }

    dec.matched = res.matchedProxy;
    dec.proxyTcp = res.proxyTcp;
    dec.proxyUdp = res.proxyUdp;
    dec.proxyDns = res.proxyDns;
    dec.targetSocksPort = res.targetSocksPort;
    dec.ruleId = res.ruleId;
    dec.groupId = res.groupId;
    dec.ruleGen = curGen;
    dec.expireAt = now + std::chrono::seconds(5);

    qr.matched = dec.matched;
    qr.proxyTcp = dec.proxyTcp;
    qr.proxyUdp = dec.proxyUdp;
    qr.proxyDns = dec.proxyDns;
    qr.targetSocksPort = dec.targetSocksPort;
    qr.createTime = createTime;
    qr.ruleId = dec.ruleId;
    qr.groupId = dec.groupId;
    if (dec.matched) {
        if (outProcName) *outProcName = dec.processName;
        if (outProcPath) *outProcPath = dec.processPath;
    }

    {
        std::lock_guard<std::mutex> lock(pidCacheMutex_);
        if (pidCache_.size() > 4096) pidCache_.clear();
        pidCache_[pid] = std::move(dec);
    }
    return qr;
}

// =========================================================================
// 二层帧拦截主循环与协议分派（支持 802.1Q VLAN 与 IPv6 扩展头遍历）
// =========================================================================

void ProcessProxyEngine::AdapterDivertLoop(BoundAdapter* adapter) {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);

    static constexpr size_t kBatchSize = 256;
    std::vector<ndisrd::IntermediateBuffer> pool(kBatchSize);
    ndisrd::EthMultiRequest<kBatchSize> readReq{};
    ndisrd::EthMultiRequest<kBatchSize> toAdapterReq{};
    ndisrd::EthMultiRequest<kBatchSize> toMstcpReq{};

    readReq.hAdapterHandle = adapter->handle;
    toAdapterReq.hAdapterHandle = adapter->handle;
    toMstcpReq.hAdapterHandle = adapter->handle;

    HANDLE waits[2] = { stopEvent_, adapter->packetEvent };

    while (!stopRequested_.load(std::memory_order_relaxed)) {
        DWORD wr = WaitForMultipleObjects(2, waits, FALSE, 250);
        if (wr == WAIT_OBJECT_0 || stopRequested_.load(std::memory_order_relaxed)) break;

        while (!stopRequested_.load(std::memory_order_relaxed)) {
            readReq.packetsNumber = static_cast<unsigned>(kBatchSize);
            readReq.packetsSuccess = 0;
            for (size_t i = 0; i < kBatchSize; ++i) {
                readReq.ethPacket[i].buffer = &pool[i];
            }

            if (!ndis_.ReadPackets(readReq) || readReq.packetsSuccess == 0) {
                break;
            }

            toAdapterReq.packetsNumber = 0;
            toMstcpReq.packetsNumber = 0;

            for (unsigned i = 0; i < readReq.packetsSuccess; ++i) {
                auto* buf = readReq.ethPacket[i].buffer;
                if (!buf) continue;

                if (buf->deviceFlags != ndisrd::kPacketFlagOnSend) {
                    toMstcpReq.ethPacket[toMstcpReq.packetsNumber++].buffer = buf;
                    continue;
                }

                FrameAction act = ProcessOutboundFrame(adapter, *buf);
                if (act == FrameAction::ToAdapter) {
                    toAdapterReq.ethPacket[toAdapterReq.packetsNumber++].buffer = buf;
                } else if (act == FrameAction::ToMstcp) {
                    toMstcpReq.ethPacket[toMstcpReq.packetsNumber++].buffer = buf;
                }
            }

            if (toAdapterReq.packetsNumber > 0) {
                ndis_.SendPacketsToAdapter(toAdapterReq);
            }
            if (toMstcpReq.packetsNumber > 0) {
                ndis_.SendPacketsToMstcp(toMstcpReq);
            }
        }
    }
}

ProcessProxyEngine::FrameAction ProcessProxyEngine::ProcessOutboundFrame(BoundAdapter* adapter, ndisrd::IntermediateBuffer& ibuf) {
    if (ibuf.length < sizeof(ndisrd::EthHdr) || ibuf.length > ndisrd::kMaxEtherFrame) {
        return FrameAction::ToAdapter;
    }

    uint8_t* raw = ibuf.buffer;
    auto* eth = reinterpret_cast<ndisrd::EthHdr*>(raw);
    uint16_t ethType = ntohs(eth->etherType);
    size_t l3Off = sizeof(ndisrd::EthHdr);
    bool hasInlineVlan = false;
    uint16_t inlineVlanTci = 0;

    if (ethType == 0x8100 && ibuf.length >= l3Off + 4) {
        hasInlineVlan = true;
        uint16_t tciNet = 0;
        uint16_t innerType = 0;
        std::memcpy(&tciNet, raw + l3Off, 2);
        std::memcpy(&innerType, raw + l3Off + 2, 2);
        inlineVlanTci = ntohs(tciNet);
        ethType = ntohs(innerType);
        l3Off += 4;
    }

    if (ethType == 0x0800) {
        if (ibuf.length < l3Off + sizeof(ndisrd::Ipv4Hdr)) return FrameAction::ToAdapter;
        auto* ip4 = reinterpret_cast<ndisrd::Ipv4Hdr*>(raw + l3Off);
        if (ip4->version != 4) return FrameAction::ToAdapter;
        size_t ihl = static_cast<size_t>(ip4->ihl) * 4;
        uint16_t totalLen = ntohs(ip4->totalLength);
        if (ihl < 20 || totalLen < ihl || l3Off + totalLen > ibuf.length) return FrameAction::ToAdapter;
        uint16_t fragField = ntohs(ip4->fragOff);
        if ((fragField & 0x3FFFu) != 0) {
            auto now = std::chrono::steady_clock::now();
            FragDropKeyV4 fkey{ ip4->srcAddr, ip4->dstAddr, ip4->id, ip4->protocol };
            uint16_t fragOff = fragField & 0x1FFFu;
            if (fragOff > 0) {
                auto fit = adapter->droppedFragV4.find(fkey);
                if (fit != adapter->droppedFragV4.end() && fit->second > now) {
                    return FrameAction::Consumed;
                }
                return FrameAction::ToAdapter;
            }
            // 首片（offset == 0, MF == 1）：含 L4 端口头，校验归属进程以防分片 UDP/TCP 直连泄漏
            uint8_t* l4 = raw + l3Off + ihl;
            size_t l4Len = static_cast<size_t>(totalLen) - ihl;
            if ((ip4->protocol == IPPROTO_UDP && l4Len >= sizeof(ndisrd::UdpHdr)) ||
                (ip4->protocol == IPPROTO_TCP && l4Len >= sizeof(ndisrd::TcpHdr))) {
                bool isUdp = (ip4->protocol == IPPROTO_UDP);
                uint16_t sPort = isUdp ? ntohs(reinterpret_cast<ndisrd::UdpHdr*>(l4)->srcPort)
                                       : ntohs(reinterpret_cast<ndisrd::TcpHdr*>(l4)->srcPort);
                uint16_t dPort = isUdp ? ntohs(reinterpret_cast<ndisrd::UdpHdr*>(l4)->dstPort)
                                       : ntohs(reinterpret_cast<ndisrd::TcpHdr*>(l4)->dstPort);
                uint32_t pid = LookupSocketPid(isUdp, false, sPort);
                PidQuickResult dec = EvaluatePidQuick(pid);
                bool allow = !dec.isProxyCore && dec.matched &&
                             (isUdp ? ((dPort == 53) ? dec.proxyDns : dec.proxyUdp)
                                    : ((dPort == 53) ? dec.proxyDns : dec.proxyTcp));
                if (allow && !failOpenActive_.load(std::memory_order_acquire)) {
                    ProcessProxyFailPolicy policy = ProcessProxyFailPolicy::FailClosed;
                    {
                        std::lock_guard<std::mutex> cl(configMutex_);
                        policy = config_.failPolicy;
                    }
                    if (policy == ProcessProxyFailPolicy::FailClosed) {
                        if (adapter->droppedFragV4.size() > 128) adapter->droppedFragV4.clear();
                        adapter->droppedFragV4[fkey] = now + std::chrono::seconds(5);
                        return FrameAction::Consumed;
                    }
                }
            }
            return FrameAction::ToAdapter;
        }

        uint8_t* l4 = raw + l3Off + ihl;
        size_t l4Len = static_cast<size_t>(totalLen) - ihl;
        if (ip4->protocol == IPPROTO_TCP && l4Len >= sizeof(ndisrd::TcpHdr)) {
            return ProcessOutboundTcpFrame(ibuf, eth, false, ip4, nullptr, reinterpret_cast<ndisrd::TcpHdr*>(l4), l4Len);
        }
        if (ip4->protocol == IPPROTO_UDP && l4Len >= sizeof(ndisrd::UdpHdr)) {
            auto* udp = reinterpret_cast<ndisrd::UdpHdr*>(l4);
            uint16_t udpLen = ntohs(udp->length);
            if (udpLen < sizeof(ndisrd::UdpHdr) || udpLen > l4Len) return FrameAction::ToAdapter;
            return ProcessOutboundUdpFrame(adapter, ibuf, eth, hasInlineVlan, inlineVlanTci, false, ip4, nullptr, udp,
                l4 + sizeof(ndisrd::UdpHdr), udpLen - sizeof(ndisrd::UdpHdr));
        }
        return FrameAction::ToAdapter;
    }

    if (ethType == 0x86DD) {
        if (ibuf.length < l3Off + sizeof(ndisrd::Ipv6Hdr)) return FrameAction::ToAdapter;
        auto* ip6 = reinterpret_cast<ndisrd::Ipv6Hdr*>(raw + l3Off);
        if (ip6->version != 6) return FrameAction::ToAdapter;
        uint16_t payloadLen = ntohs(ip6->payloadLength);
        if (l3Off + sizeof(ndisrd::Ipv6Hdr) + payloadLen > ibuf.length) return FrameAction::ToAdapter;

        uint8_t proto = 0;
        uint8_t* l4 = nullptr;
        size_t l4Len = 0;
        bool isFrag = false;
        uint16_t fragOff = 0;
        uint32_t fragId = 0;
        bool parsed = ParseIpv6Transport(ip6, raw + l3Off + sizeof(ndisrd::Ipv6Hdr), payloadLen, proto, l4, l4Len, &isFrag, &fragOff, &fragId);
        if (isFrag) {
            auto now = std::chrono::steady_clock::now();
            FragDropKeyV6 fkey{};
            std::memcpy(fkey.srcIp.data(), ip6->srcAddr, 16);
            std::memcpy(fkey.dstIp.data(), ip6->dstAddr, 16);
            fkey.fragId = fragId;
            if (fragOff > 0 || !parsed) {
                auto fit = adapter->droppedFragV6.find(fkey);
                if (fit != adapter->droppedFragV6.end() && fit->second > now) {
                    return FrameAction::Consumed;
                }
                return FrameAction::ToAdapter;
            }
            if ((proto == IPPROTO_UDP && l4Len >= sizeof(ndisrd::UdpHdr)) ||
                (proto == IPPROTO_TCP && l4Len >= sizeof(ndisrd::TcpHdr))) {
                bool isUdp = (proto == IPPROTO_UDP);
                uint16_t sPort = isUdp ? ntohs(reinterpret_cast<ndisrd::UdpHdr*>(l4)->srcPort)
                                       : ntohs(reinterpret_cast<ndisrd::TcpHdr*>(l4)->srcPort);
                uint16_t dPort = isUdp ? ntohs(reinterpret_cast<ndisrd::UdpHdr*>(l4)->dstPort)
                                       : ntohs(reinterpret_cast<ndisrd::TcpHdr*>(l4)->dstPort);
                uint32_t pid = LookupSocketPid(isUdp, true, sPort);
                PidQuickResult dec = EvaluatePidQuick(pid);
                bool allow = !dec.isProxyCore && dec.matched &&
                             (isUdp ? ((dPort == 53) ? dec.proxyDns : dec.proxyUdp)
                                    : ((dPort == 53) ? dec.proxyDns : dec.proxyTcp));
                if (allow && !failOpenActive_.load(std::memory_order_acquire)) {
                    ProcessProxyFailPolicy policy = ProcessProxyFailPolicy::FailClosed;
                    {
                        std::lock_guard<std::mutex> cl(configMutex_);
                        policy = config_.failPolicy;
                    }
                    if (policy == ProcessProxyFailPolicy::FailClosed) {
                        if (adapter->droppedFragV6.size() > 128) adapter->droppedFragV6.clear();
                        adapter->droppedFragV6[fkey] = now + std::chrono::seconds(5);
                        return FrameAction::Consumed;
                    }
                }
            }
            return FrameAction::ToAdapter;
        }
        if (!parsed) {
            return FrameAction::ToAdapter;
        }
        if (proto == IPPROTO_TCP && l4Len >= sizeof(ndisrd::TcpHdr)) {
            return ProcessOutboundTcpFrame(ibuf, eth, true, nullptr, ip6, reinterpret_cast<ndisrd::TcpHdr*>(l4), l4Len);
        }
        if (proto == IPPROTO_UDP && l4Len >= sizeof(ndisrd::UdpHdr)) {
            auto* udp = reinterpret_cast<ndisrd::UdpHdr*>(l4);
            uint16_t udpLen = ntohs(udp->length);
            if (udpLen < sizeof(ndisrd::UdpHdr) || udpLen > l4Len) return FrameAction::ToAdapter;
            return ProcessOutboundUdpFrame(adapter, ibuf, eth, hasInlineVlan, inlineVlanTci, true, nullptr, ip6, udp,
                l4 + sizeof(ndisrd::UdpHdr), udpLen - sizeof(ndisrd::UdpHdr));
        }
        return FrameAction::ToAdapter;
    }

    return FrameAction::ToAdapter;
}

ProcessProxyEngine::FrameAction ProcessProxyEngine::ProcessOutboundTcpFrame(
    ndisrd::IntermediateBuffer& ibuf,
    ndisrd::EthHdr* eth,
    bool isIpv6,
    ndisrd::Ipv4Hdr* ip4,
    ndisrd::Ipv6Hdr* ip6,
    ndisrd::TcpHdr* tcp,
    size_t l4Len) {
    uint16_t relayPort = isIpv6 ? tcpRelayPortV6_ : tcpRelayPortV4_;
    uint16_t srcPort = ntohs(tcp->srcPort);
    uint16_t dstPort = ntohs(tcp->dstPort);

    std::array<uint8_t, 16> curSrcIp{}, curDstIp{};
    if (isIpv6) {
        std::memcpy(curSrcIp.data(), ip6->srcAddr, 16);
        std::memcpy(curDstIp.data(), ip6->dstAddr, 16);
    } else {
        CopyIp4ToArray(ip4->srcAddr, curSrcIp);
        CopyIp4ToArray(ip4->dstAddr, curDstIp);
    }

    // 1. 反向路径：本机 TCP 中继发出的回包（SrcPort == relayPort），按 (isIpv6, localIp, clientPort) 精确还原
    if (relayPort > 0 && srcPort == relayPort) {
        LocalEndpointKey natKey{ isIpv6, curSrcIp, dstPort };
        TcpNatEntry entry{};
        bool found = false;
        {
            std::shared_lock<std::shared_mutex> lock(tcpNatMutex_);
            auto it = tcpNatMap_.find(natKey);
            if (it != tcpNatMap_.end()) {
                entry = it->second;
                found = true;
            }
        }
        if (!found) {
            return FrameAction::Consumed;
        }

        if (tcp->syn) ClampTcpSynMss(tcp, l4Len, 1360);
        SwapMac(eth);
        if (isIpv6) {
            std::memcpy(ip6->srcAddr, entry.origDstIp.data(), 16);
            std::memcpy(ip6->dstAddr, entry.origSrcIp.data(), 16);
            tcp->srcPort = htons(entry.origDstPort);
            ndisrd::RecalcTcpUdpChecksumV6(ip6, reinterpret_cast<uint8_t*>(tcp), l4Len, IPPROTO_TCP, false);
        } else {
            ip4->srcAddr = ArrayToIp4(entry.origDstIp);
            ip4->dstAddr = ArrayToIp4(entry.origSrcIp);
            tcp->srcPort = htons(entry.origDstPort);
            ndisrd::RecalcIpv4Checksum(ip4);
            ndisrd::RecalcTcpUdpChecksumV4(ip4, reinterpret_cast<uint8_t*>(tcp), l4Len, false);
        }
        ibuf.flags = 0;
        ibuf.deviceFlags = ndisrd::kPacketFlagOnReceive;
        return FrameAction::ToMstcp;
    }

    const uint8_t portBit = isIpv6 ? 2u : 1u;

    // 2. 超快无锁路径：未选中存量 TCP 报文（非新建 SYN）直接 L1 原子位图判空直通（~2ns，零锁）
    if (!tcp->syn || tcp->ack) {
        if ((redirectedTcpPorts_[srcPort].load(std::memory_order_relaxed) & portBit) == 0) {
            return FrameAction::ToAdapter;
        }
    }

    LocalEndpointKey natKey{ isIpv6, curSrcIp, srcPort };

    bool alreadyRedirected = false;
    bool hitClosingNat = false;
    if (!tcp->syn || tcp->ack) {
        std::shared_lock<std::shared_mutex> lock(tcpNatMutex_);
        auto it = tcpNatMap_.find(natKey);
        if (it != tcpNatMap_.end() &&
            it->second.origDstPort == dstPort &&
            IsSameIp(it->second.origDstIp, curDstIp, isIpv6)) {
            if (!it->second.closing) {
                alreadyRedirected = true;
            } else {
                hitClosingNat = true;
            }
        }
    }

    if (hitClosingNat) {
        // 已关闭代理连接的尾部 ACK/FIN/RST 不得直通物理网卡泄漏真实 IP
        return FrameAction::Consumed;
    }

    if (alreadyRedirected && relayPort > 0) {
        SwapMac(eth);
        if (isIpv6) {
            std::memcpy(ip6->srcAddr, curDstIp.data(), 16);
            std::memcpy(ip6->dstAddr, curSrcIp.data(), 16);
            tcp->dstPort = htons(relayPort);
            ndisrd::RecalcTcpUdpChecksumV6(ip6, reinterpret_cast<uint8_t*>(tcp), l4Len, IPPROTO_TCP, false);
        } else {
            ip4->srcAddr = ArrayToIp4(curDstIp);
            ip4->dstAddr = ArrayToIp4(curSrcIp);
            tcp->dstPort = htons(relayPort);
            ndisrd::RecalcIpv4Checksum(ip4);
            ndisrd::RecalcTcpUdpChecksumV4(ip4, reinterpret_cast<uint8_t*>(tcp), l4Len, false);
        }
        ibuf.flags = 0;
        ibuf.deviceFlags = ndisrd::kPacketFlagOnReceive;
        return FrameAction::ToMstcp;
    }

    // 3. 新建 TCP SYN 首包判定进程规则归属
    if (tcp->syn && !tcp->ack && dstPort != relayPort && !IsLoopbackIpBytes(curDstIp, isIpv6)) {
        uint32_t pid = LookupSocketPid(false, isIpv6, srcPort);
        std::string procName, procPath;
        PidQuickResult dec = EvaluatePidQuick(pid, &procName, &procPath);
        if (dec.isProxyCore) {
            return FrameAction::ToAdapter;
        }
        bool allow = dec.matched && ((dstPort == 53) ? dec.proxyDns : dec.proxyTcp);
        if (!allow) {
            // 若该端口曾有旧 closing NAT 记录，确保不误拦截新直连连接并同步清除端口位图
            if ((redirectedTcpPorts_[srcPort].load(std::memory_order_relaxed) & portBit) != 0) {
                std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
                auto it = tcpNatMap_.find(natKey);
                if (it != tcpNatMap_.end() && it->second.closing) {
                    tcpNatMap_.erase(it);
                    bool anyLeft = false;
                    for (const auto& [k, _] : tcpNatMap_) {
                        if (k.isIpv6 == isIpv6 && k.localPort == srcPort) { anyLeft = true; break; }
                    }
                    if (!anyLeft) {
                        redirectedTcpPorts_[srcPort].fetch_and(static_cast<uint8_t>(~portBit), std::memory_order_release);
                    }
                }
            }
            return FrameAction::ToAdapter;
        }

        ProcessProxyFailPolicy policy = ProcessProxyFailPolicy::FailClosed;
        {
            std::lock_guard<std::mutex> cl(configMutex_);
            policy = config_.failPolicy;
        }

        // 若本地 IPv6 反射监听器不可用：FailClosed 丢弃 SYN 促发 Happy Eyeballs 退回已代理 IPv4，防止 IPv6 直连泄漏
        if (relayPort == 0) {
            if (policy == ProcessProxyFailPolicy::FailClosed) {
                const std::string blockErr = "IPv6 local TCP relay unavailable (Fail-Closed blocked)";
                RecordRuleFail(dec.ruleId, dec.groupId, blockErr);
                char ipStr[INET6_ADDRSTRLEN]{};
                std::string destIpTxt = inet_ntop(isIpv6 ? AF_INET6 : AF_INET, curDstIp.data(), ipStr, sizeof(ipStr)) ? ipStr : "";
                std::string dnsHost = LookupDnsDomain(pid, isIpv6, curDstIp);
                EmitRelayFailureEvent("TCP", procName, dnsHost, destIpTxt, static_cast<int>(dstPort), dec.targetSocksPort, blockErr);
                return FrameAction::Consumed;
            }
            return FrameAction::ToAdapter;
        }

        // 若处于 Fail-Open 熔断态或对应策略分组专属端口不可达且策略为 FailOpen：直接回退直连
        if (failOpenActive_.load(std::memory_order_acquire) ||
            (policy == ProcessProxyFailPolicy::FailOpen && dec.targetSocksPort > 0 && IsPortCircuitOpen(dec.targetSocksPort))) {
            return FrameAction::ToAdapter;
        }

        // 若存在相同四元组的活跃非关闭 NAT 记录（如 SYN 重传），直接复用避免覆盖 accepted 状态或重复计数
        bool reuseExistingSyn = false;
        {
            std::shared_lock<std::shared_mutex> lock(tcpNatMutex_);
            auto it = tcpNatMap_.find(natKey);
            if (it != tcpNatMap_.end() && !it->second.closing &&
                it->second.origDstPort == dstPort &&
                IsSameIp(it->second.origDstIp, curDstIp, isIpv6)) {
                reuseExistingSyn = true;
            }
        }

        if (!reuseExistingSyn) {
            RecordRuleHit(dec.ruleId, dec.groupId, procName);

            TcpNatEntry entry;
            entry.flowId = nextTcpFlowId_.fetch_add(1, std::memory_order_relaxed);
            entry.isIpv6 = isIpv6;
            entry.origSrcIp = curSrcIp;
            entry.origDstIp = curDstIp;
            entry.clientPort = srcPort;
            entry.origDstPort = dstPort;
            entry.socksPortOverride = dec.targetSocksPort;
            entry.pid = pid;
            entry.ruleId = dec.ruleId;
            entry.groupId = dec.groupId;
            entry.processName = std::move(procName);
            entry.processPath = std::move(procPath);
            entry.lastActivity = std::chrono::steady_clock::now();
            {
                std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
                tcpNatMap_[natKey] = std::move(entry);
                redirectedTcpPorts_[srcPort].fetch_or(portBit, std::memory_order_release);
            }
        }

        ClampTcpSynMss(tcp, l4Len, 1360);
        SwapMac(eth);
        if (isIpv6) {
            std::memcpy(ip6->srcAddr, curDstIp.data(), 16);
            std::memcpy(ip6->dstAddr, curSrcIp.data(), 16);
            tcp->dstPort = htons(relayPort);
            ndisrd::RecalcTcpUdpChecksumV6(ip6, reinterpret_cast<uint8_t*>(tcp), l4Len, IPPROTO_TCP, false);
        } else {
            ip4->srcAddr = ArrayToIp4(curDstIp);
            ip4->dstAddr = ArrayToIp4(curSrcIp);
            tcp->dstPort = htons(relayPort);
            ndisrd::RecalcIpv4Checksum(ip4);
            ndisrd::RecalcTcpUdpChecksumV4(ip4, reinterpret_cast<uint8_t*>(tcp), l4Len, false);
        }
        ibuf.flags = 0;
        ibuf.deviceFlags = ndisrd::kPacketFlagOnReceive;
        return FrameAction::ToMstcp;
    }

    return FrameAction::ToAdapter;
}

ProcessProxyEngine::FrameAction ProcessProxyEngine::ProcessOutboundUdpFrame(
    BoundAdapter* adapter,
    const ndisrd::IntermediateBuffer& ibuf,
    ndisrd::EthHdr* eth,
    bool hasInlineVlan,
    uint16_t inlineVlanTci,
    bool isIpv6,
    ndisrd::Ipv4Hdr* ip4,
    ndisrd::Ipv6Hdr* ip6,
    ndisrd::UdpHdr* udp,
    const uint8_t* payload,
    size_t payloadLen) {
    uint16_t srcPort = ntohs(udp->srcPort);
    uint16_t dstPort = ntohs(udp->dstPort);
    const uint8_t portBit = isIpv6 ? 2u : 1u;

    std::array<uint8_t, 16> curSrcIp{}, curDstIp{};
    if (isIpv6) {
        std::memcpy(curSrcIp.data(), ip6->srcAddr, 16);
        std::memcpy(curDstIp.data(), ip6->dstAddr, 16);
    } else {
        CopyIp4ToArray(ip4->srcAddr, curSrcIp);
        CopyIp4ToArray(ip4->dstAddr, curDstIp);
    }

    if (IsLoopbackIpBytes(curDstIp, isIpv6)) {
        return FrameAction::ToAdapter;
    }

    const LocalEndpointKey sessKey{ isIpv6, curSrcIp, srcPort };
    const uint32_t curPortEpoch = udpPortEpoch_[srcPort].load(std::memory_order_acquire);
    auto now = std::chrono::steady_clock::now();
    uint64_t curGenNow = ruleGeneration_.load(std::memory_order_acquire);

    // 1. 零锁快速直通路径：未接管 UDP 端口先查线程私有负缓存（携带 portEpoch 防端口复用泄漏）
    bool hasActiveSession = (redirectedUdpPorts_[srcPort].load(std::memory_order_relaxed) & portBit) != 0;
    if (!hasActiveSession) {
        auto bitIt = adapter->udpBypassCache.find(sessKey);
        if (bitIt != adapter->udpBypassCache.end() &&
            bitIt->second.ruleGen == curGenNow &&
            bitIt->second.portEpoch == curPortEpoch &&
            bitIt->second.expireAt > now) {
            return FrameAction::ToAdapter;
        }
    }

    std::shared_ptr<UdpSession> sess;
    if (hasActiveSession) {
        std::lock_guard<std::mutex> lock(udpMutex_);
        auto it = udpSessions_.find(sessKey);
        if (it != udpSessions_.end()) {
            sess = it->second;
        }
    }

    // 2. 活跃 UDP 会话复用校验：定期复核端口当前属主 PID（或规则变更时重评），彻底防止端口复用串流
    if (sess) {
        bool needVerifyPid = false;
        {
            std::lock_guard<std::mutex> ioLock(sess->ioMutex);
            needVerifyPid = (now - sess->lastPidVerify) >= std::chrono::milliseconds(500);
            if (needVerifyPid) sess->lastPidVerify = now;
        }
        bool invalidateSess = false;
        if (needVerifyPid) {
            uint32_t livePid = LookupSocketPid(true, isIpv6, srcPort);
            if (livePid > 4 && livePid != sess->pid) {
                invalidateSess = true;
            }
        }
        if (!invalidateSess && sess->ruleGen != curGenNow) {
            PidQuickResult reDec = EvaluatePidQuick(sess->pid);
            bool stillAllow = reDec.matched && (reDec.proxyUdp || reDec.proxyDns);
            if (!stillAllow || reDec.targetSocksPort != sess->socksPortOverride) {
                invalidateSess = true;
            } else {
                sess->ruleGen = curGenNow;
                sess->proxyUdp = reDec.proxyUdp;
                sess->proxyDns = reDec.proxyDns;
            }
        }
        if (invalidateSess) {
            {
                std::lock_guard<std::mutex> lock(udpMutex_);
                auto it = udpSessions_.find(sessKey);
                if (it != udpSessions_.end() && it->second == sess) {
                    udpSessions_.erase(it);
                    bool anyLeft = false;
                    for (const auto& [k, _] : udpSessions_) {
                        if (k.isIpv6 == isIpv6 && k.localPort == srcPort) { anyLeft = true; break; }
                    }
                    if (!anyLeft) {
                        redirectedUdpPorts_[srcPort].fetch_and(static_cast<uint8_t>(~portBit), std::memory_order_release);
                    }
                    activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
                }
            }
            RequestCloseUdpSession(sess);
            sess.reset();
        } else if (!((dstPort == 53) ? sess->proxyDns : sess->proxyUdp)) {
            return FrameAction::ToAdapter;
        }
    }

    if (!sess) {
        uint32_t pid = LookupSocketPid(true, isIpv6, srcPort);
        std::string procName, procPath;
        PidQuickResult dec = EvaluatePidQuick(pid, &procName, &procPath);
        bool allow = !dec.isProxyCore && dec.matched && ((dstPort == 53) ? dec.proxyDns : dec.proxyUdp);
        if (!allow) {
            if (adapter->udpBypassCache.size() > 2048) adapter->udpBypassCache.clear();
            adapter->udpBypassCache[sessKey] = {
                curGenNow,
                curPortEpoch,
                now + std::chrono::seconds(2)
            };
            return FrameAction::ToAdapter;
        }

        ProcessProxyFailPolicy policy = ProcessProxyFailPolicy::FailClosed;
        {
            std::lock_guard<std::mutex> cl(configMutex_);
            policy = config_.failPolicy;
        }
        if (failOpenActive_.load(std::memory_order_acquire) ||
            (policy == ProcessProxyFailPolicy::FailOpen && dec.targetSocksPort > 0 && IsPortCircuitOpen(dec.targetSocksPort))) {
            return FrameAction::ToAdapter;
        }

        RecordRuleHit(dec.ruleId, dec.groupId, procName);

        sess = std::make_shared<UdpSession>();
        sess->key = sessKey;
        sess->isIpv6 = isIpv6;
        sess->adapterHandle = adapter->handle;
        sess->adapterMtu = adapter->mtu;
        sess->oobTag8021q = ibuf.tag8021q;
        sess->hasInlineVlan = hasInlineVlan;
        sess->inlineVlanTci = inlineVlanTci;
        std::memcpy(sess->localMac.data(), eth->srcMac, 6);
        std::memcpy(sess->gatewayMac.data(), eth->dstMac, 6);
        sess->origSrcIp = curSrcIp;
        sess->clientPort = srcPort;
        sess->socksPortOverride = dec.targetSocksPort;
        sess->ruleGen = curGenNow;
        sess->proxyUdp = dec.proxyUdp;
        sess->proxyDns = dec.proxyDns;
        sess->pid = pid;
        sess->createTime = dec.createTime;
        sess->ruleId = dec.ruleId;
        sess->groupId = dec.groupId;
        sess->processName = std::move(procName);
        sess->processPath = std::move(procPath);
        sess->lastActivity = now;
        sess->lastPidVerify = now;

        bool insertedNew = false;
        std::shared_ptr<UdpSession> evictedSess;
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            if (udpSessions_.size() >= kMaxActiveUdpSessions && udpSessions_.find(sessKey) == udpSessions_.end()) {
                auto oldestIt = udpSessions_.end();
                std::chrono::steady_clock::time_point oldestTime = std::chrono::steady_clock::time_point::max();
                for (auto it = udpSessions_.begin(); it != udpSessions_.end(); ++it) {
                    std::lock_guard<std::mutex> ioLock(it->second->ioMutex);
                    if (it->second->lastActivity < oldestTime) {
                        oldestTime = it->second->lastActivity;
                        oldestIt = it;
                    }
                }
                if (oldestIt != udpSessions_.end()) {
                    uint16_t evPort = oldestIt->second->clientPort;
                    bool evV6 = oldestIt->second->isIpv6;
                    evictedSess = oldestIt->second;
                    udpSessions_.erase(oldestIt);
                    bool anyLeft = false;
                    for (const auto& [k, _] : udpSessions_) {
                        if (k.isIpv6 == evV6 && k.localPort == evPort) { anyLeft = true; break; }
                    }
                    if (!anyLeft) {
                        uint8_t evBit = evV6 ? 2u : 1u;
                        redirectedUdpPorts_[evPort].fetch_and(static_cast<uint8_t>(~evBit), std::memory_order_release);
                    }
                }
            }
            auto [it, inserted] = udpSessions_.emplace(sessKey, sess);
            if (!inserted) {
                sess = it->second;
            } else {
                insertedNew = true;
                redirectedUdpPorts_[srcPort].fetch_or(portBit, std::memory_order_release);
                if (udpSetupQueue_.size() < kMaxPendingUdpSetups) {
                    udpSetupQueue_.push_back(sess);
                } else {
                    sess->failed = true;
                }
                activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
                totalRedirectedUdp_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        if (evictedSess) {
            RequestCloseUdpSession(evictedSess);
        }
        if (insertedNew) {
            udpSetupCv_.notify_one();
        }
    }

    // 计算最终转发目标（局域网/私网 DNS 53 端口自动重写至 Clash DNS 或 cfg.dnsUpstream）
    bool sendTargetIpv6 = isIpv6;
    std::array<uint8_t, 16> sendDstIp = curDstIp;
    uint16_t sendDstPort = dstPort;
    bool didDnsRewrite = false;
    if (dstPort == 53 && IsPrivateOrLanIpBytes(curDstIp, isIpv6)) {
        if (ResolveDnsRewriteTarget(isIpv6, sendTargetIpv6, sendDstIp, sendDstPort)) {
            didDnsRewrite = true;
        }
    }

    std::string knownDom;
    if (!didDnsRewrite) {
        knownDom = LookupDnsDomain(sess->pid, isIpv6, curDstIp);
    }

    bool sessFailed = false;
    {
        std::lock_guard<std::mutex> ioLock(sess->ioMutex);
        sess->lastActivity = now;
        sess->lastDstIp = curDstIp;
        sess->lastDstPort = dstPort;
        sess->adapterHandle = adapter->handle;
        sess->adapterMtu = adapter->mtu;
        sess->oobTag8021q = ibuf.tag8021q;
        sess->hasInlineVlan = hasInlineVlan;
        sess->inlineVlanTci = inlineVlanTci;
        std::memcpy(sess->localMac.data(), eth->srcMac, 6);
        std::memcpy(sess->gatewayMac.data(), eth->dstMac, 6);

        if (didDnsRewrite) {
            bool updated = false;
            for (auto& rec : sess->dnsRewrites) {
                if (rec.rewrittenIpv6 == sendTargetIpv6 &&
                    rec.rewrittenPort == sendDstPort &&
                    IsSameIp(rec.rewrittenIp, sendDstIp, sendTargetIpv6)) {
                    rec.origIp = curDstIp;
                    updated = true;
                    break;
                }
            }
            if (!updated) {
                if (sess->dnsRewrites.size() >= 16) {
                    sess->dnsRewrites.erase(sess->dnsRewrites.begin());
                }
                sess->dnsRewrites.push_back({ sendTargetIpv6, sendDstIp, sendDstPort, curDstIp });
            }
        }
        if (!knownDom.empty() && sess->domainToOrigIp.size() < 64) {
            sess->domainToOrigIp[knownDom] = curDstIp;
        }

        if (sess->failed) {
            sessFailed = true;
        } else if (sess->ready) {
            SendUdpViaSocks5(sess, sendTargetIpv6, sendDstIp, sendDstPort, payload, payloadLen);
        } else if (sess->pendingQueue.size() < 64 && payload && payloadLen > 0) {
            PendingUdpPacket p;
            p.origDstIp = curDstIp;
            p.origDstPort = dstPort;
            p.payload.assign(payload, payload + payloadLen);
            sess->pendingQueue.push_back(std::move(p));
        }
    }

    // 严格遵守锁序：释放 ioMutex 后再获取 udpMutex_，杜绝 ABBA 死锁
    if (sessFailed) {
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            auto it = udpSessions_.find(sessKey);
            if (it != udpSessions_.end() && it->second == sess) {
                udpSessions_.erase(it);
                bool anyLeft = false;
                for (const auto& [k, _] : udpSessions_) {
                    if (k.isIpv6 == isIpv6 && k.localPort == srcPort) { anyLeft = true; break; }
                }
                if (!anyLeft) {
                    redirectedUdpPorts_[srcPort].fetch_and(static_cast<uint8_t>(~portBit), std::memory_order_release);
                }
                activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
            }
        }
        RequestCloseUdpSession(sess);
        ProcessProxyFailPolicy policy = ProcessProxyFailPolicy::FailClosed;
        {
            std::lock_guard<std::mutex> cl(configMutex_);
            policy = config_.failPolicy;
        }
        if (policy == ProcessProxyFailPolicy::FailOpen || failOpenActive_.load(std::memory_order_acquire)) {
            return FrameAction::ToAdapter;
        }
        return FrameAction::Consumed;
    }

    return FrameAction::Consumed;
}

// =========================================================================
// TCP 反射接收（严格校验源 IP）、有界握手线程池、首包 SNI/Host 嗅探与多路复用数据泵
// =========================================================================

void ProcessProxyEngine::AcceptLoop(bool isIpv6) {
    SOCKET listenSock = isIpv6 ? listenTcpV6_ : listenTcpV4_;
    while (!stopRequested_.load(std::memory_order_relaxed)) {
        sockaddr_storage peer{};
        int peerLen = sizeof(peer);
        SOCKET clientSock = accept(listenSock, reinterpret_cast<sockaddr*>(&peer), &peerLen);
        if (clientSock == INVALID_SOCKET) {
            if (stopRequested_.load(std::memory_order_relaxed)) break;
            Sleep(10);
            continue;
        }

        uint16_t clientPort = 0;
        std::array<uint8_t, 16> peerIp{};
        if (peer.ss_family == AF_INET) {
            auto* sin = reinterpret_cast<const sockaddr_in*>(&peer);
            clientPort = ntohs(sin->sin_port);
            CopyIp4ToArray(sin->sin_addr.S_un.S_addr, peerIp);
        } else if (peer.ss_family == AF_INET6) {
            auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&peer);
            clientPort = ntohs(sin6->sin6_port);
            std::memcpy(peerIp.data(), &sin6->sin6_addr, 16);
        } else {
            closesocket(clientSock);
            continue;
        }

        sockaddr_storage localSa{};
        int localLen = sizeof(localSa);
        std::array<uint8_t, 16> localIp{};
        if (getsockname(clientSock, reinterpret_cast<sockaddr*>(&localSa), &localLen) != 0) {
            closesocket(clientSock);
            continue;
        }
        if (localSa.ss_family == AF_INET) {
            CopyIp4ToArray(reinterpret_cast<const sockaddr_in*>(&localSa)->sin_addr.S_un.S_addr, localIp);
        } else if (localSa.ss_family == AF_INET6) {
            std::memcpy(localIp.data(), &reinterpret_cast<const sockaddr_in6*>(&localSa)->sin6_addr, 16);
        } else {
            closesocket(clientSock);
            continue;
        }

        // 严格校验并原子认领 NAT 条目（防端口碰撞伪造接入与重复 accept 竞态）
        LocalEndpointKey natKey{ isIpv6, localIp, clientPort };
        bool valid = false;
        uint64_t claimedFlowId = 0;
        {
            std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
            auto it = tcpNatMap_.find(natKey);
            if (it != tcpNatMap_.end() &&
                !it->second.accepted &&
                !it->second.closing &&
                IsSameIp(peerIp, it->second.origDstIp, isIpv6)) {
                it->second.accepted = true;
                it->second.lastActivity = std::chrono::steady_clock::now();
                claimedFlowId = it->second.flowId;
                valid = true;
            }
        }
        if (!valid) {
            closesocket(clientSock);
            continue;
        }

        bool queued = false;
        {
            std::lock_guard<std::mutex> lock(tcpHandshakeMutex_);
            if (tcpHandshakeQueue_.size() < kMaxPendingHandshakes) {
                tcpHandshakeQueue_.push_back({ clientSock, claimedFlowId, isIpv6, localIp, peerIp, clientPort });
                queued = true;
            }
        }
        if (!queued) {
            {
                std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
                auto it = tcpNatMap_.find(natKey);
                if (it != tcpNatMap_.end() && it->second.flowId == claimedFlowId) {
                    it->second.closing = true;
                    it->second.lastActivity = std::chrono::steady_clock::now();
                }
            }
            closesocket(clientSock);
            continue;
        }
        tcpHandshakeCv_.notify_one();
    }
}

void ProcessProxyEngine::TcpHandshakeWorkerLoop() {
    while (!stopRequested_.load(std::memory_order_relaxed)) {
        TcpHandshakeTask task{};
        {
            std::unique_lock<std::mutex> lock(tcpHandshakeMutex_);
            tcpHandshakeCv_.wait(lock, [this]() {
                return stopRequested_.load(std::memory_order_relaxed) || !tcpHandshakeQueue_.empty();
            });
            if (stopRequested_.load(std::memory_order_relaxed)) break;
            task = tcpHandshakeQueue_.front();
            tcpHandshakeQueue_.pop_front();
        }
        if (task.clientSock == INVALID_SOCKET) continue;
        HandleTcpRelayHandshake(task);
    }
}

void ProcessProxyEngine::HandleTcpRelayHandshake(const TcpHandshakeTask& task) {
    SOCKET clientSock = task.clientSock;
    TrackRelaySocket(clientSock);

    LocalEndpointKey natKey{ task.isIpv6, task.localIp, task.clientPort };
    TcpNatEntry nat{};
    {
        std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
        auto it = tcpNatMap_.find(natKey);
        if (it == tcpNatMap_.end() ||
            it->second.flowId != task.flowId ||
            it->second.closing ||
            !IsSameIp(task.peerIp, it->second.origDstIp, task.isIpv6)) {
            UntrackRelaySocket(clientSock);
            closesocket(clientSock);
            return;
        }
        it->second.lastActivity = std::chrono::steady_clock::now();
        nat = it->second;
    }

    auto markNatClosing = [&]() {
        std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
        auto it = tcpNatMap_.find(natKey);
        if (it != tcpNatMap_.end() && it->second.flowId == task.flowId) {
            it->second.closing = true;
            it->second.lastActivity = std::chrono::steady_clock::now();
        }
    };

    if (activeTcpFlows_.load(std::memory_order_relaxed) >= kMaxActiveTcpFlows) {
        const std::string limErr = "Max concurrent TCP relay flows limit reached";
        RecordRuleFail(nat.ruleId, nat.groupId, limErr);
        char ipStr[INET6_ADDRSTRLEN]{};
        std::string destIpTxt = inet_ntop(nat.isIpv6 ? AF_INET6 : AF_INET, nat.origDstIp.data(), ipStr, sizeof(ipStr)) ? ipStr : "";
        EmitRelayFailureEvent("TCP", nat.processName, LookupDnsDomain(nat.pid, nat.isIpv6, nat.origDstIp), destIpTxt, static_cast<int>(nat.origDstPort), nat.socksPortOverride, limErr);
        UntrackRelaySocket(clientSock);
        closesocket(clientSock);
        markNatClosing();
        return;
    }

    BOOL nodelay = TRUE;
    setsockopt(clientSock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

    std::string socksHost, socksUser, socksPass;
    int socksPort = 0;
    bool enableLocalSniff = true;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bool autoDet = false;
        auto gw = ResolveEffectiveGatewayLocked(autoDet);
        socksHost = gw.first;
        socksPort = (nat.socksPortOverride > 0) ? static_cast<int>(nat.socksPortOverride) : gw.second;
        socksUser = config_.socksUser;
        socksPass = config_.socksPass;
        enableLocalSniff = config_.enableLocalSniff;
    }

    // 1. 首包短超时非破坏性预读与本地 SNI / HTTP Host 嗅探（支持 TLS 1.3 跨分片 ClientHello 续读）
    std::vector<uint8_t> prefetched;
    std::string connectDomain;
    if (enableLocalSniff && nat.origDstPort != 53) {
        WSAPOLLFD pfd{ clientSock, POLLRDNORM, 0 };
        int pr = WSAPoll(&pfd, 1, 150);
        if (pr > 0 && (pfd.revents & (POLLERR | POLLNVAL))) {
            UntrackRelaySocket(clientSock);
            closesocket(clientSock);
            markNatClosing();
            return;
        }
        if (pr > 0 && (pfd.revents & (POLLRDNORM | POLLHUP))) {
            uint8_t sniffBuf[4096];
            int r = recv(clientSock, reinterpret_cast<char*>(sniffBuf), sizeof(sniffBuf), 0);
            if (r <= 0) {
                UntrackRelaySocket(clientSock);
                closesocket(clientSock);
                markNatClosing();
                return;
            }
            prefetched.assign(sniffBuf, sniffBuf + r);
            connectDomain = ExtractTlsSni(prefetched.data(), prefetched.size());
            // 若为大尺寸 TLS ClientHello（如后量子密钥共享扩展）且首包未齐，短窗续读至完整记录或 4KB
            if (connectDomain.empty() && prefetched.size() >= 5 &&
                prefetched[0] == 0x16 && prefetched[1] == 0x03 && prefetched[2] <= 0x04) {
                size_t recLen = static_cast<size_t>((static_cast<uint16_t>(prefetched[3]) << 8) | prefetched[4]);
                size_t wantLen = std::min<size_t>(5 + recLen, 4096);
                auto sniffDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(60);
                while (connectDomain.empty() && prefetched.size() < wantLen && !stopRequested_.load(std::memory_order_relaxed)) {
                    auto nowT = std::chrono::steady_clock::now();
                    if (nowT >= sniffDeadline) break;
                    int remMs = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(sniffDeadline - nowT).count());
                    WSAPOLLFD pfd2{ clientSock, POLLRDNORM, 0 };
                    int pr2 = WSAPoll(&pfd2, 1, std::min(30, std::max(1, remMs)));
                    if (pr2 <= 0) break;
                    if (pfd2.revents & (POLLERR | POLLNVAL)) {
                        UntrackRelaySocket(clientSock);
                        closesocket(clientSock);
                        markNatClosing();
                        return;
                    }
                    if (!(pfd2.revents & (POLLRDNORM | POLLHUP))) break;
                    size_t room = wantLen - prefetched.size();
                    int r2 = recv(clientSock, reinterpret_cast<char*>(sniffBuf), static_cast<int>(std::min<size_t>(room, sizeof(sniffBuf))), 0);
                    if (r2 <= 0) break;
                    prefetched.insert(prefetched.end(), sniffBuf, sniffBuf + r2);
                    connectDomain = ExtractTlsSni(prefetched.data(), prefetched.size());
                }
            }
            if (connectDomain.empty()) {
                connectDomain = ExtractHttpHost(prefetched.data(), prefetched.size());
            }
        }
    }

    // 若本地嗅探未获得域名，回查本地 DNS(IP -> Domain) 映射缓存
    if (connectDomain.empty() && nat.origDstPort != 53) {
        connectDomain = LookupDnsDomain(nat.pid, nat.isIpv6, nat.origDstIp);
    }

    // 2. 连接上游 Clash SOCKS5 网关
    std::string connErr;
    SOCKET proxySock = (socksPort > 0)
        ? ConnectTcpWithTimeout(socksHost, socksPort, 4000, stopRequested_, &connErr)
        : INVALID_SOCKET;
    if (proxySock == INVALID_SOCKET) {
        if (!stopRequested_.load(std::memory_order_relaxed)) {
            if (connErr.empty()) connErr = "TCP connect failed (" + socksHost + ":" + std::to_string(socksPort) + ")";
            OnUpstreamFailure(static_cast<uint16_t>(std::clamp(socksPort, 0, 65535)), nat.ruleId, nat.groupId, connErr);
            char ipStr[INET6_ADDRSTRLEN]{};
            std::string destIpTxt = inet_ntop(nat.isIpv6 ? AF_INET6 : AF_INET, nat.origDstIp.data(), ipStr, sizeof(ipStr)) ? ipStr : "";
            EmitRelayFailureEvent("TCP", nat.processName, connectDomain, destIpTxt, static_cast<int>(nat.origDstPort), socksPort, connErr);
        }
        UntrackRelaySocket(clientSock);
        closesocket(clientSock);
        markNatClosing();
        return;
    }
    TrackRelaySocket(proxySock);
    setsockopt(proxySock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

    uint16_t relayLocalPort = 0;
    {
        sockaddr_storage localSa{};
        int localLen = sizeof(localSa);
        if (getsockname(proxySock, reinterpret_cast<sockaddr*>(&localSa), &localLen) == 0) {
            if (localSa.ss_family == AF_INET) {
                relayLocalPort = ntohs(reinterpret_cast<const sockaddr_in*>(&localSa)->sin_port);
            } else if (localSa.ss_family == AF_INET6) {
                relayLocalPort = ntohs(reinterpret_cast<const sockaddr_in6*>(&localSa)->sin6_port);
            }
        }
    }
    RegisterAttribution(false, relayLocalPort, nat.processName, nat.processPath);

    std::string hsErr;
    bool isTargetRejected = false;
    bool ok = PerformSocks5Handshake(proxySock, socksUser, socksPass, stopRequested_, hsErr);
    if (ok) {
        std::vector<uint8_t> req;
        req.reserve(280);
        req.push_back(0x05);
        req.push_back(0x01); // CONNECT
        req.push_back(0x00);

        if (!connectDomain.empty() && connectDomain.size() <= 255) {
            req.push_back(0x03); // ATYP_DOMAINNAME
            req.push_back(static_cast<uint8_t>(connectDomain.size()));
            req.insert(req.end(), connectDomain.begin(), connectDomain.end());
            req.push_back(static_cast<uint8_t>((nat.origDstPort >> 8) & 0xFF));
            req.push_back(static_cast<uint8_t>(nat.origDstPort & 0xFF));
        } else {
            bool targetIpv6 = nat.isIpv6;
            std::array<uint8_t, 16> targetIp = nat.origDstIp;
            uint16_t targetPort = nat.origDstPort;
            if (nat.origDstPort == 53 && IsPrivateOrLanIpBytes(nat.origDstIp, nat.isIpv6)) {
                ResolveDnsRewriteTarget(nat.isIpv6, targetIpv6, targetIp, targetPort);
            }
            if (targetIpv6) {
                req.push_back(0x04);
                req.insert(req.end(), targetIp.begin(), targetIp.end());
            } else {
                req.push_back(0x01);
                req.insert(req.end(), targetIp.begin(), targetIp.begin() + 4);
            }
            req.push_back(static_cast<uint8_t>((targetPort >> 8) & 0xFF));
            req.push_back(static_cast<uint8_t>(targetPort & 0xFF));
        }

        ok = SendAllBlocking(proxySock, req.data(), req.size(), stopRequested_);
        if (!ok) {
            hsErr = "SOCKS5 CONNECT request send failed";
        } else {
            uint8_t repHdr[4]{};
            if (!RecvExactBlocking(proxySock, repHdr, 4, 8000, stopRequested_) || repHdr[0] != 0x05) {
                ok = false;
                hsErr = "SOCKS5 CONNECT reply timeout/invalid";
            } else if (repHdr[1] != 0x00) {
                // 网关本身正常返回 RFC 1928 拒绝码（如 Clash REJECT 规则或远端目标拒绝），不计入网关熔断
                ok = false;
                isTargetRejected = true;
                hsErr = "SOCKS5 CONNECT rejected (rep=" + std::to_string(repHdr[1]) + ")";
            } else {
                size_t skipLen = 0;
                if (repHdr[3] == 0x01) skipLen = 6;
                else if (repHdr[3] == 0x04) skipLen = 18;
                else if (repHdr[3] == 0x03) {
                    uint8_t dlen = 0;
                    ok = RecvExactBlocking(proxySock, &dlen, 1, 5000, stopRequested_);
                    skipLen = static_cast<size_t>(dlen) + 2;
                } else {
                    ok = false;
                    hsErr = "SOCKS5 CONNECT reply unknown ATYP";
                }
                if (ok && skipLen > 0) {
                    std::vector<uint8_t> discard(skipLen);
                    ok = RecvExactBlocking(proxySock, discard.data(), skipLen, 5000, stopRequested_);
                    if (!ok) hsErr = "SOCKS5 CONNECT reply truncated";
                }
            }
        }
    }

    if (!ok) {
        if (!stopRequested_.load(std::memory_order_relaxed)) {
            const std::string failReason = hsErr.empty() ? "SOCKS5 CONNECT failed" : hsErr;
            if (isTargetRejected) {
                RecordRuleFail(nat.ruleId, nat.groupId, failReason);
            } else {
                OnUpstreamFailure(static_cast<uint16_t>(std::clamp(socksPort, 0, 65535)), nat.ruleId, nat.groupId, failReason);
            }
            char ipStr[INET6_ADDRSTRLEN]{};
            std::string destIpTxt = inet_ntop(nat.isIpv6 ? AF_INET6 : AF_INET, nat.origDstIp.data(), ipStr, sizeof(ipStr)) ? ipStr : "";
            EmitRelayFailureEvent("TCP", nat.processName, connectDomain, destIpTxt, static_cast<int>(nat.origDstPort), socksPort, failReason);
        }
        UnregisterAttribution(false, relayLocalPort);
        UntrackRelaySocket(proxySock);
        UntrackRelaySocket(clientSock);
        closesocket(proxySock);
        closesocket(clientSock);
        markNatClosing();
        return;
    }

    OnUpstreamSuccess();

    int sockBufSz = 262144;
    setsockopt(clientSock, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&sockBufSz), sizeof(sockBufSz));
    setsockopt(clientSock, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&sockBufSz), sizeof(sockBufSz));
    setsockopt(proxySock, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&sockBufSz), sizeof(sockBufSz));
    setsockopt(proxySock, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&sockBufSz), sizeof(sockBufSz));
    ConfigureTcpKeepAlive(clientSock);
    ConfigureTcpKeepAlive(proxySock);

    u_long nb = 1;
    ioctlsocket(clientSock, FIONBIO, &nb);
    ioctlsocket(proxySock, FIONBIO, &nb);

    static constexpr size_t kPumpBufSize = 65536;
    auto conn = std::make_unique<TcpPumpConn>();
    conn->clientSock = clientSock;
    conn->proxySock = proxySock;
    conn->natKey = natKey;
    conn->flowId = nat.flowId;
    conn->relayLocalPort = relayLocalPort;
    conn->ruleId = nat.ruleId;
    conn->groupId = nat.groupId;
    conn->c2pBuf.resize(std::max<size_t>(kPumpBufSize, prefetched.size()));
    conn->p2cBuf.resize(kPumpBufSize);
    if (!prefetched.empty()) {
        std::memcpy(conn->c2pBuf.data(), prefetched.data(), prefetched.size());
        conn->c2pLen = prefetched.size();
    }
    conn->lastActivity = std::chrono::steady_clock::now();

    activeTcpFlows_.fetch_add(1, std::memory_order_relaxed);
    totalRedirectedTcp_.fetch_add(1, std::memory_order_relaxed);
    RecordRuleActiveDelta(conn->ruleId, conn->groupId, +1);

    size_t shardIdx = nextPumpShard_.fetch_add(1, std::memory_order_relaxed) % kTcpPumpShardCount;
    {
        std::lock_guard<std::mutex> sl(tcpPumpShards_[shardIdx].mutex);
        tcpPumpShards_[shardIdx].incoming.push_back(std::move(conn));
    }
    tcpPumpShards_[shardIdx].cv.notify_one();
}

void ProcessProxyEngine::FinalizeTcpPumpConn(TcpPumpConn& conn) {
    activeTcpFlows_.fetch_sub(1, std::memory_order_relaxed);
    RecordRuleActiveDelta(conn.ruleId, conn.groupId, -1);
    UnregisterAttribution(false, conn.relayLocalPort);
    if (conn.proxySock != INVALID_SOCKET) {
        UntrackRelaySocket(conn.proxySock);
        closesocket(conn.proxySock);
        conn.proxySock = INVALID_SOCKET;
    }
    if (conn.clientSock != INVALID_SOCKET) {
        UntrackRelaySocket(conn.clientSock);
        closesocket(conn.clientSock);
        conn.clientSock = INVALID_SOCKET;
    }
    std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
    auto it = tcpNatMap_.find(conn.natKey);
    if (it != tcpNatMap_.end() && it->second.flowId == conn.flowId) {
        it->second.closing = true;
        it->second.lastActivity = std::chrono::steady_clock::now();
    }
}

void ProcessProxyEngine::TcpPumpShardLoop(size_t shardIdx) {
    auto& shard = tcpPumpShards_[shardIdx];
    std::vector<std::unique_ptr<TcpPumpConn>> conns;
    std::vector<WSAPOLLFD> pollFds;
    std::vector<std::pair<size_t, bool>> pollOwner; // (connIdx, isProxy)
    constexpr auto kIdleTimeout = std::chrono::seconds(300);

    while (!stopRequested_.load(std::memory_order_relaxed)) {
        {
            std::unique_lock<std::mutex> sl(shard.mutex);
            if (conns.empty()) {
                shard.cv.wait(sl, [&]() {
                    return stopRequested_.load(std::memory_order_relaxed) || !shard.incoming.empty();
                });
            }
            while (!shard.incoming.empty()) {
                conns.push_back(std::move(shard.incoming.front()));
                shard.incoming.pop_front();
            }
        }
        if (stopRequested_.load(std::memory_order_relaxed)) break;
        if (conns.empty()) continue;

        auto now = std::chrono::steady_clock::now();
        pollFds.clear();
        pollOwner.clear();
        pollFds.reserve(conns.size() * 2);
        pollOwner.reserve(conns.size() * 2);

        std::vector<bool> dead(conns.size(), false);
        for (size_t i = 0; i < conns.size(); ++i) {
            auto& c = *conns[i];
            if ((now - c.lastActivity) > kIdleTimeout) {
                dead[i] = true;
                continue;
            }
            if (c.clientEof && c.c2pOff == c.c2pLen && !c.proxyShutSend) {
                shutdown(c.proxySock, SD_SEND);
                c.proxyShutSend = true;
            }
            if (c.proxyEof && c.p2cOff == c.p2cLen && !c.clientShutSend) {
                shutdown(c.clientSock, SD_SEND);
                c.clientShutSend = true;
            }
            if (c.proxyShutSend && c.clientShutSend) {
                dead[i] = true;
                continue;
            }

            SHORT cEv = 0;
            if (!c.clientEof && c.c2pLen < c.c2pBuf.size()) cEv |= POLLRDNORM;
            if (c.p2cOff < c.p2cLen) cEv |= POLLWRNORM;
            if (cEv != 0) {
                pollFds.push_back({ c.clientSock, cEv, 0 });
                pollOwner.push_back({ i, false });
            }

            SHORT pEv = 0;
            if (!c.proxyEof && c.p2cLen < c.p2cBuf.size()) pEv |= POLLRDNORM;
            if (c.c2pOff < c.c2pLen) pEv |= POLLWRNORM;
            if (pEv != 0) {
                pollFds.push_back({ c.proxySock, pEv, 0 });
                pollOwner.push_back({ i, true });
            }

            if (cEv == 0 && pEv == 0) dead[i] = true;
        }

        if (!pollFds.empty()) {
            int pr = WSAPoll(pollFds.data(), static_cast<ULONG>(pollFds.size()), 25);
            if (pr > 0) {
                bool anyProgress = false;
                auto actNow = std::chrono::steady_clock::now();
                for (size_t k = 0; k < pollFds.size(); ++k) {
                    SHORT rev = pollFds[k].revents;
                    if (rev == 0) continue;
                    size_t idx = pollOwner[k].first;
                    bool isProxy = pollOwner[k].second;
                    if (dead[idx]) continue;
                    auto& c = *conns[idx];

                    if (rev & POLLNVAL) {
                        dead[idx] = true;
                        anyProgress = true;
                        continue;
                    }

                    bool sockHasErr = (rev & POLLERR) != 0;

                    if (!isProxy) {
                        if (!c.clientEof && c.c2pLen < c.c2pBuf.size() && (rev & (POLLRDNORM | POLLHUP | POLLERR))) {
                            int r = recv(c.clientSock, reinterpret_cast<char*>(c.c2pBuf.data() + c.c2pLen),
                                static_cast<int>(c.c2pBuf.size() - c.c2pLen), 0);
                            if (r > 0) {
                                c.c2pLen += static_cast<size_t>(r);
                                c.lastActivity = actNow;
                                anyProgress = true;
                            } else if (r == 0) {
                                c.clientEof = true;
                                c.lastActivity = actNow;
                                anyProgress = true;
                            } else if (WSAGetLastError() != WSAEWOULDBLOCK) {
                                c.clientEof = true;
                                sockHasErr = true;
                                anyProgress = true;
                            }
                        }
                        if (c.p2cOff < c.p2cLen && (rev & (POLLWRNORM | POLLHUP | POLLERR))) {
                            int w = send(c.clientSock, reinterpret_cast<const char*>(c.p2cBuf.data() + c.p2cOff),
                                static_cast<int>(c.p2cLen - c.p2cOff), 0);
                            if (w > 0) {
                                c.p2cOff += static_cast<size_t>(w);
                                c.lastActivity = actNow;
                                anyProgress = true;
                                redirectedDownBytes_.fetch_add(w, std::memory_order_relaxed);
                                if (c.p2cOff == c.p2cLen) { c.p2cOff = 0; c.p2cLen = 0; }
                            } else if (w < 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
                                dead[idx] = true;
                                anyProgress = true;
                                continue;
                            }
                        }
                    } else {
                        if (!c.proxyEof && c.p2cLen < c.p2cBuf.size() && (rev & (POLLRDNORM | POLLHUP | POLLERR))) {
                            int r = recv(c.proxySock, reinterpret_cast<char*>(c.p2cBuf.data() + c.p2cLen),
                                static_cast<int>(c.p2cBuf.size() - c.p2cLen), 0);
                            if (r > 0) {
                                c.p2cLen += static_cast<size_t>(r);
                                c.lastActivity = actNow;
                                anyProgress = true;
                            } else if (r == 0) {
                                c.proxyEof = true;
                                c.lastActivity = actNow;
                                anyProgress = true;
                            } else if (WSAGetLastError() != WSAEWOULDBLOCK) {
                                c.proxyEof = true;
                                sockHasErr = true;
                                anyProgress = true;
                            }
                        }
                        if (c.c2pOff < c.c2pLen && (rev & (POLLWRNORM | POLLHUP | POLLERR))) {
                            int w = send(c.proxySock, reinterpret_cast<const char*>(c.c2pBuf.data() + c.c2pOff),
                                static_cast<int>(c.c2pLen - c.c2pOff), 0);
                            if (w > 0) {
                                c.c2pOff += static_cast<size_t>(w);
                                c.lastActivity = actNow;
                                anyProgress = true;
                                redirectedUpBytes_.fetch_add(w, std::memory_order_relaxed);
                                if (c.c2pOff == c.c2pLen) { c.c2pOff = 0; c.c2pLen = 0; }
                            } else if (w < 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
                                dead[idx] = true;
                                anyProgress = true;
                                continue;
                            }
                        }
                    }

                    // 读入数据后立即尝试同轮冲刷，降低一轮 WSAPoll 延迟并在 POLLERR 关闭前尽量交付尾部数据
                    if (!dead[idx] && c.c2pOff < c.c2pLen) {
                        int w = send(c.proxySock, reinterpret_cast<const char*>(c.c2pBuf.data() + c.c2pOff),
                            static_cast<int>(c.c2pLen - c.c2pOff), 0);
                        if (w > 0) {
                            c.c2pOff += static_cast<size_t>(w);
                            c.lastActivity = actNow;
                            anyProgress = true;
                            redirectedUpBytes_.fetch_add(w, std::memory_order_relaxed);
                            if (c.c2pOff == c.c2pLen) { c.c2pOff = 0; c.c2pLen = 0; }
                        } else if (w < 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
                            dead[idx] = true;
                            anyProgress = true;
                        }
                    }
                    if (!dead[idx] && c.p2cOff < c.p2cLen) {
                        int w = send(c.clientSock, reinterpret_cast<const char*>(c.p2cBuf.data() + c.p2cOff),
                            static_cast<int>(c.p2cLen - c.p2cOff), 0);
                        if (w > 0) {
                            c.p2cOff += static_cast<size_t>(w);
                            c.lastActivity = actNow;
                            anyProgress = true;
                            redirectedDownBytes_.fetch_add(w, std::memory_order_relaxed);
                            if (c.p2cOff == c.p2cLen) { c.p2cOff = 0; c.p2cLen = 0; }
                        } else if (w < 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
                            dead[idx] = true;
                            anyProgress = true;
                        }
                    }

                    if (sockHasErr && !dead[idx]) {
                        // 出错侧已尽力读/冲刷完毕，若对应方向仍有无法发出的残留则结束连接
                        if ((!isProxy && c.c2pOff == c.c2pLen) || (isProxy && c.p2cOff == c.p2cLen)) {
                            dead[idx] = true;
                            anyProgress = true;
                        }
                    }
                }
                if (!anyProgress) {
                    Sleep(1);
                }
            } else if (pr < 0 && !stopRequested_.load(std::memory_order_relaxed)) {
                // 某套接字异常无效时逐个排查关闭
                for (size_t i = 0; i < conns.size(); ++i) {
                    int soErr = 0;
                    int optLen = sizeof(soErr);
                    if (getsockopt(conns[i]->clientSock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &optLen) != 0 ||
                        getsockopt(conns[i]->proxySock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &optLen) != 0) {
                        dead[i] = true;
                    }
                }
                Sleep(10);
            }
        }

        // 逆序清理已结束连接
        for (size_t i = conns.size(); i > 0; --i) {
            size_t idx = i - 1;
            if (dead[idx]) {
                FinalizeTcpPumpConn(*conns[idx]);
                conns[idx] = std::move(conns.back());
                conns.pop_back();
            }
        }
    }

    for (auto& c : conns) {
        if (c) FinalizeTcpPumpConn(*c);
    }
    conns.clear();
}

// =========================================================================
// UDP ASSOCIATE 多线程建链、转发与 MTU 分片/VLAN 回注
// =========================================================================

bool ProcessProxyEngine::SendUdpViaSocks5(
    const std::shared_ptr<UdpSession>& sess,
    bool targetIsIpv6,
    const std::array<uint8_t, 16>& dstIp,
    uint16_t dstPort,
    const uint8_t* payload,
    size_t payloadLen) {
    if (sess->udpSock == INVALID_SOCKET || !payload || payloadLen == 0) return false;

    size_t hdrLen = targetIsIpv6 ? 22 : 10;
    std::vector<uint8_t> dgram(hdrLen + payloadLen);
    dgram[0] = 0x00;
    dgram[1] = 0x00;
    dgram[2] = 0x00;
    if (targetIsIpv6) {
        dgram[3] = 0x04;
        std::memcpy(dgram.data() + 4, dstIp.data(), 16);
        dgram[20] = static_cast<uint8_t>((dstPort >> 8) & 0xFF);
        dgram[21] = static_cast<uint8_t>(dstPort & 0xFF);
    } else {
        dgram[3] = 0x01;
        std::memcpy(dgram.data() + 4, dstIp.data(), 4);
        dgram[8] = static_cast<uint8_t>((dstPort >> 8) & 0xFF);
        dgram[9] = static_cast<uint8_t>(dstPort & 0xFF);
    }
    std::memcpy(dgram.data() + hdrLen, payload, payloadLen);

    int sent = sendto(
        sess->udpSock,
        reinterpret_cast<const char*>(dgram.data()),
        static_cast<int>(dgram.size()),
        0,
        reinterpret_cast<const sockaddr*>(&sess->clashRelayAddr),
        sess->clashRelayAddrLen);
    if (sent > 0) {
        redirectedUpBytes_.fetch_add(static_cast<int64_t>(payloadLen), std::memory_order_relaxed);
        return true;
    }
    return false;
}

void ProcessProxyEngine::UdpSetupWorkerLoop() {
    while (!stopRequested_.load(std::memory_order_relaxed)) {
        std::shared_ptr<UdpSession> sess;
        {
            std::unique_lock<std::mutex> lock(udpMutex_);
            udpSetupCv_.wait(lock, [this]() {
                return stopRequested_.load(std::memory_order_relaxed) || !udpSetupQueue_.empty();
            });
            if (stopRequested_.load(std::memory_order_relaxed)) break;
            sess = std::move(udpSetupQueue_.front());
            udpSetupQueue_.pop_front();
        }
        if (!sess) continue;

        std::string socksHost, socksUser, socksPass;
        int socksPort = 0;
        {
            std::lock_guard<std::mutex> lock(configMutex_);
            bool autoDet = false;
            auto gw = ResolveEffectiveGatewayLocked(autoDet);
            socksHost = gw.first;
            socksPort = (sess->socksPortOverride > 0) ? static_cast<int>(sess->socksPortOverride) : gw.second;
            socksUser = config_.socksUser;
            socksPass = config_.socksPass;
        }

        std::string err;
        SOCKET ctrlSock = (socksPort > 0)
            ? ConnectTcpWithTimeout(socksHost, socksPort, 4000, stopRequested_, &err)
            : INVALID_SOCKET;
        bool ok = (ctrlSock != INVALID_SOCKET);
        sockaddr_storage ctrlPeer{};
        int ctrlPeerLen = sizeof(ctrlPeer);
        if (ok) {
            TrackRelaySocket(ctrlSock);
            getpeername(ctrlSock, reinterpret_cast<sockaddr*>(&ctrlPeer), &ctrlPeerLen);
            ok = PerformSocks5Handshake(ctrlSock, socksUser, socksPass, stopRequested_, err);
        }

        sockaddr_storage relayAddr{};
        int relayAddrLen = 0;
        if (ok) {
            // 按控制连接实际地址族（IPv4/IPv6）发送标准 RFC 1928 UDP ASSOCIATE 请求
            std::vector<uint8_t> req;
            if (ctrlPeer.ss_family == AF_INET6) {
                req.assign(22, 0);
                req[0] = 0x05; req[1] = 0x03; req[2] = 0x00; req[3] = 0x04;
            } else {
                req.assign(10, 0);
                req[0] = 0x05; req[1] = 0x03; req[2] = 0x00; req[3] = 0x01;
            }
            ok = SendAllBlocking(ctrlSock, req.data(), req.size(), stopRequested_);
            if (!ok) {
                err = "SOCKS5 UDP ASSOCIATE send failed";
            } else {
                uint8_t rep[4]{};
                if (!RecvExactBlocking(ctrlSock, rep, 4, 4000, stopRequested_) || rep[0] != 0x05 || rep[1] != 0x00) {
                    ok = false;
                    err = (rep[0] == 0x05)
                        ? ("SOCKS5 UDP ASSOCIATE rejected (rep=" + std::to_string(rep[1]) + ")")
                        : "SOCKS5 UDP ASSOCIATE reply timeout/invalid";
                } else if (rep[3] == 0x01) {
                    uint8_t ipPort[6]{};
                    ok = RecvExactBlocking(ctrlSock, ipPort, 6, 4000, stopRequested_);
                    if (ok) {
                        uint16_t bndPort = static_cast<uint16_t>((static_cast<uint16_t>(ipPort[4]) << 8) | ipPort[5]);
                        if (bndPort == 0) {
                            ok = false;
                            err = "SOCKS5 UDP ASSOCIATE returned zero BND.PORT";
                        } else {
                            auto* sin = reinterpret_cast<sockaddr_in*>(&relayAddr);
                            sin->sin_family = AF_INET;
                            if (IsZeroIp(ipPort, false)) {
                                if (ctrlPeer.ss_family == AF_INET) {
                                    sin->sin_addr = reinterpret_cast<const sockaddr_in*>(&ctrlPeer)->sin_addr;
                                } else if (inet_pton(AF_INET, socksHost.c_str(), &sin->sin_addr) != 1) {
                                    if (IsLoopbackHostString(socksHost)) {
                                        inet_pton(AF_INET, "127.0.0.1", &sin->sin_addr);
                                    } else {
                                        addrinfo hints{};
                                        hints.ai_family = AF_INET;
                                        hints.ai_socktype = SOCK_DGRAM;
                                        addrinfo* res = nullptr;
                                        if (getaddrinfo(socksHost.c_str(), nullptr, &hints, &res) == 0 && res) {
                                            sin->sin_addr = reinterpret_cast<const sockaddr_in*>(res->ai_addr)->sin_addr;
                                            freeaddrinfo(res);
                                        } else {
                                            ok = false;
                                            err = "Cannot resolve IPv4 relay address for zero BND.ADDR";
                                        }
                                    }
                                }
                            } else {
                                std::memcpy(&sin->sin_addr, ipPort, 4);
                            }
                            sin->sin_port = htons(bndPort);
                            relayAddrLen = sizeof(sockaddr_in);
                        }
                    }
                } else if (rep[3] == 0x04) {
                    uint8_t ipPort[18]{};
                    ok = RecvExactBlocking(ctrlSock, ipPort, 18, 4000, stopRequested_);
                    if (ok) {
                        uint16_t bndPort = static_cast<uint16_t>((static_cast<uint16_t>(ipPort[16]) << 8) | ipPort[17]);
                        if (bndPort == 0) {
                            ok = false;
                            err = "SOCKS5 UDP ASSOCIATE returned zero BND.PORT";
                        } else {
                            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&relayAddr);
                            sin6->sin6_family = AF_INET6;
                            if (IsZeroIp(ipPort, true)) {
                                if (ctrlPeer.ss_family == AF_INET6) {
                                    sin6->sin6_addr = reinterpret_cast<const sockaddr_in6*>(&ctrlPeer)->sin6_addr;
                                } else if (inet_pton(AF_INET6, socksHost.c_str(), &sin6->sin6_addr) != 1) {
                                    if (IsLoopbackHostString(socksHost)) {
                                        sin6->sin6_addr = in6addr_loopback;
                                    } else {
                                        addrinfo hints{};
                                        hints.ai_family = AF_INET6;
                                        hints.ai_socktype = SOCK_DGRAM;
                                        addrinfo* res = nullptr;
                                        if (getaddrinfo(socksHost.c_str(), nullptr, &hints, &res) == 0 && res) {
                                            sin6->sin6_addr = reinterpret_cast<const sockaddr_in6*>(res->ai_addr)->sin6_addr;
                                            freeaddrinfo(res);
                                        } else {
                                            ok = false;
                                            err = "Cannot resolve IPv6 relay address for zero BND.ADDR";
                                        }
                                    }
                                }
                            } else {
                                std::memcpy(&sin6->sin6_addr, ipPort, 16);
                            }
                            sin6->sin6_port = htons(bndPort);
                            relayAddrLen = sizeof(sockaddr_in6);
                        }
                    }
                } else if (rep[3] == 0x03) {
                    uint8_t dlen = 0;
                    ok = RecvExactBlocking(ctrlSock, &dlen, 1, 4000, stopRequested_);
                    if (ok && dlen > 0) {
                        std::vector<uint8_t> domPort(static_cast<size_t>(dlen) + 2);
                        ok = RecvExactBlocking(ctrlSock, domPort.data(), domPort.size(), 4000, stopRequested_);
                        if (ok) {
                            uint16_t bndPort = static_cast<uint16_t>((static_cast<uint16_t>(domPort[dlen]) << 8) | domPort[dlen + 1]);
                            std::string dom(reinterpret_cast<const char*>(domPort.data()), dlen);
                            if (bndPort == 0 || dom.empty()) {
                                ok = false;
                                err = "SOCKS5 UDP ASSOCIATE invalid domain/port";
                            } else {
                                addrinfo hints{};
                                hints.ai_family = AF_UNSPEC;
                                hints.ai_socktype = SOCK_DGRAM;
                                addrinfo* res = nullptr;
                                std::string pStr = std::to_string(bndPort);
                                if (getaddrinfo(dom.c_str(), pStr.c_str(), &hints, &res) == 0 && res) {
                                    std::memcpy(&relayAddr, res->ai_addr, std::min<size_t>(sizeof(relayAddr), res->ai_addrlen));
                                    relayAddrLen = static_cast<int>(res->ai_addrlen);
                                    freeaddrinfo(res);
                                } else {
                                    ok = false;
                                    err = "Cannot resolve SOCKS5 UDP BND.DOMAIN";
                                }
                            }
                        }
                    } else if (ok) {
                        ok = false;
                        err = "SOCKS5 UDP ASSOCIATE empty BND.DOMAIN";
                    }
                } else {
                    ok = false;
                    err = "SOCKS5 UDP ASSOCIATE unsupported BND.ATYP";
                }
            }
        }

        SOCKET udpSock = INVALID_SOCKET;
        uint16_t localUdpPort = 0;
        if (ok) {
            udpSock = socket(relayAddr.ss_family, SOCK_DGRAM, IPPROTO_UDP);
            if (udpSock != INVALID_SOCKET) {
                DWORD bytesRet = 0;
                BOOL newBehavior = FALSE;
                WSAIoctl(udpSock, SIO_UDP_CONNRESET, &newBehavior, sizeof(newBehavior), nullptr, 0, &bytesRet, nullptr, nullptr);

                if (relayAddr.ss_family == AF_INET) {
                    sockaddr_in local{};
                    local.sin_family = AF_INET;
                    local.sin_addr.s_addr = INADDR_ANY;
                    local.sin_port = 0;
                    if (bind(udpSock, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0) {
                        int slen = sizeof(local);
                        if (getsockname(udpSock, reinterpret_cast<sockaddr*>(&local), &slen) == 0) {
                            localUdpPort = ntohs(local.sin_port);
                        }
                    } else {
                        closesocket(udpSock);
                        udpSock = INVALID_SOCKET;
                    }
                } else {
                    sockaddr_in6 local6{};
                    local6.sin6_family = AF_INET6;
                    local6.sin6_addr = in6addr_any;
                    local6.sin6_port = 0;
                    if (bind(udpSock, reinterpret_cast<sockaddr*>(&local6), sizeof(local6)) == 0) {
                        int slen = sizeof(local6);
                        if (getsockname(udpSock, reinterpret_cast<sockaddr*>(&local6), &slen) == 0) {
                            localUdpPort = ntohs(local6.sin6_port);
                        }
                    } else {
                        closesocket(udpSock);
                        udpSock = INVALID_SOCKET;
                    }
                }
            }
            if (udpSock == INVALID_SOCKET) {
                ok = false;
                if (err.empty()) err = "Failed to bind local SOCKS5 UDP relay socket";
            }
        }

        if (!ok) {
            if (ctrlSock != INVALID_SOCKET) {
                UntrackRelaySocket(ctrlSock);
                closesocket(ctrlSock);
            }
            if (udpSock != INVALID_SOCKET) closesocket(udpSock);
            const std::string udpErr = err.empty() ? "SOCKS5 UDP ASSOCIATE failed" : err;
            std::string udpDestIp, udpHost;
            int udpDestPort = 0;
            {
                std::lock_guard<std::mutex> ioLock(sess->ioMutex);
                if (!sess->pendingQueue.empty()) {
                    const auto& firstPkt = sess->pendingQueue.front();
                    char ipStr[INET6_ADDRSTRLEN]{};
                    if (inet_ntop(sess->isIpv6 ? AF_INET6 : AF_INET, firstPkt.origDstIp.data(), ipStr, sizeof(ipStr))) {
                        udpDestIp = ipStr;
                    }
                    udpDestPort = static_cast<int>(firstPkt.origDstPort);
                    udpHost = LookupDnsDomain(sess->pid, sess->isIpv6, firstPkt.origDstIp);
                }
                sess->failed = true;
                sess->pendingQueue.clear();
            }
            if (!stopRequested_.load(std::memory_order_relaxed)) {
                OnUpstreamFailure(static_cast<uint16_t>(std::clamp(socksPort, 0, 65535)), sess->ruleId, sess->groupId, udpErr);
                EmitRelayFailureEvent("UDP", sess->processName, udpHost, udpDestIp, udpDestPort, socksPort, udpErr);
            }
            continue;
        }

        u_long nbUdp = 1;
        ioctlsocket(udpSock, FIONBIO, &nbUdp);
        ioctlsocket(ctrlSock, FIONBIO, &nbUdp);

        OnUpstreamSuccess();

        bool abortedClosed = false;
        {
            std::lock_guard<std::mutex> ioLock(sess->ioMutex);
            if (sess->closed || stopRequested_.load(std::memory_order_relaxed)) {
                abortedClosed = true;
            } else {
                sess->ctrlSock = ctrlSock;
                sess->udpSock = udpSock;
                sess->relayLocalUdpPort = localUdpPort;
                sess->clashRelayAddr = relayAddr;
                sess->clashRelayAddrLen = relayAddrLen;
                sess->ready = true;
                sess->activeCounted = true;
                RegisterAttribution(true, localUdpPort, sess->processName, sess->processPath);
                RecordRuleActiveDelta(sess->ruleId, sess->groupId, +1);
            }
        }
        if (abortedClosed) {
            UntrackRelaySocket(ctrlSock);
            shutdown(ctrlSock, SD_BOTH);
            closesocket(ctrlSock);
            closesocket(udpSock);
            continue;
        }

        {
            std::lock_guard<std::mutex> ioLock(sess->ioMutex);
            if (!sess->closed && sess->ready) {
                while (!sess->pendingQueue.empty()) {
                    const auto& p = sess->pendingQueue.front();
                    bool tV6 = sess->isIpv6;
                    std::array<uint8_t, 16> tIp = p.origDstIp;
                    uint16_t tPort = p.origDstPort;
                    if (p.origDstPort == 53 && IsPrivateOrLanIpBytes(p.origDstIp, sess->isIpv6)) {
                        if (ResolveDnsRewriteTarget(sess->isIpv6, tV6, tIp, tPort)) {
                            bool updated = false;
                            for (auto& rec : sess->dnsRewrites) {
                                if (rec.rewrittenIpv6 == tV6 &&
                                    rec.rewrittenPort == tPort &&
                                    IsSameIp(rec.rewrittenIp, tIp, tV6)) {
                                    rec.origIp = p.origDstIp;
                                    updated = true;
                                    break;
                                }
                            }
                            if (!updated) {
                                if (sess->dnsRewrites.size() >= 16) {
                                    sess->dnsRewrites.erase(sess->dnsRewrites.begin());
                                }
                                sess->dnsRewrites.push_back({ tV6, tIp, tPort, p.origDstIp });
                            }
                        }
                    }
                    SendUdpViaSocks5(sess, tV6, tIp, tPort, p.payload.data(), p.payload.size());
                    sess->pendingQueue.pop_front();
                }
            }
        }
    }
}

void ProcessProxyEngine::UdpIoLoop() {
    std::vector<uint8_t> recvBuf(65536);

    while (!stopRequested_.load(std::memory_order_relaxed)) {
        // UdpIoLoop 作为活跃 UDP 套接字的唯一 closesocket 所有者，在 WSAPoll 间隙统一回收退役会话
        std::vector<std::shared_ptr<UdpSession>> retired;
        std::vector<std::shared_ptr<UdpSession>> snapshot;
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            if (!udpRetiredSessions_.empty()) {
                retired.swap(udpRetiredSessions_);
            }
            snapshot.reserve(udpSessions_.size());
            for (const auto& [_, sp] : udpSessions_) snapshot.push_back(sp);
        }
        for (auto& sp : retired) {
            CloseUdpSessionSockets(sp);
        }

        std::vector<WSAPOLLFD> pollFds;
        std::vector<std::pair<std::shared_ptr<UdpSession>, bool>> pollMeta;
        pollFds.reserve(snapshot.size() * 2);
        pollMeta.reserve(snapshot.size() * 2);

        for (const auto& sp : snapshot) {
            std::lock_guard<std::mutex> ioLock(sp->ioMutex);
            if (sp->closed || !sp->ready || sp->failed || sp->udpSock == INVALID_SOCKET) continue;
            WSAPOLLFD uf{};
            uf.fd = sp->udpSock;
            uf.events = POLLRDNORM;
            pollFds.push_back(uf);
            pollMeta.push_back({ sp, false });

            if (sp->ctrlSock != INVALID_SOCKET) {
                WSAPOLLFD cf{};
                cf.fd = sp->ctrlSock;
                cf.events = POLLRDNORM;
                pollFds.push_back(cf);
                pollMeta.push_back({ sp, true });
            }
        }

        if (pollFds.empty()) {
            Sleep(25);
            continue;
        }

        int pr = WSAPoll(pollFds.data(), static_cast<ULONG>(pollFds.size()), 80);
        if (stopRequested_.load(std::memory_order_relaxed)) break;
        if (pr < 0) {
            Sleep(10);
            continue;
        }
        if (pr == 0) continue;

        std::vector<LocalEndpointKey> brokenKeys;
        for (size_t i = 0; i < pollFds.size(); ++i) {
            SHORT rev = pollFds[i].revents;
            if (rev == 0) continue;
            auto& sp = pollMeta[i].first;
            bool isCtrl = pollMeta[i].second;

            if (isCtrl) {
                if (rev & (POLLHUP | POLLERR | POLLNVAL)) {
                    brokenKeys.push_back(sp->key);
                    continue;
                }
                char tmp[16];
                int r = recv(pollFds[i].fd, tmp, sizeof(tmp), 0);
                if (r == 0 || (r < 0 && WSAGetLastError() != WSAEWOULDBLOCK)) {
                    brokenKeys.push_back(sp->key);
                }
            } else {
                if ((rev & (POLLERR | POLLNVAL | POLLHUP)) && !(rev & POLLRDNORM)) {
                    brokenKeys.push_back(sp->key);
                    continue;
                }
                if (rev & POLLRDNORM) {
                    sockaddr_storage expectedRelay{};
                    bool sessionAlive = false;
                    {
                        std::lock_guard<std::mutex> ioLock(sp->ioMutex);
                        sessionAlive = (!sp->closed && sp->ready && sp->udpSock == pollFds[i].fd);
                        expectedRelay = sp->clashRelayAddr;
                    }
                    if (!sessionAlive) continue;

                    for (int burst = 0; burst < 16; ++burst) {
                        sockaddr_storage from{};
                        int fromLen = sizeof(from);
                        int r = recvfrom(pollFds[i].fd, reinterpret_cast<char*>(recvBuf.data()), static_cast<int>(recvBuf.size()), 0,
                            reinterpret_cast<sockaddr*>(&from), &fromLen);
                        if (r > 4) {
                            // 严格校验 UDP 回包来源与 SOCKS5 UDP ASSOCIATE 协商的 BND 地址端口一致，阻断本机端口伪造注入
                            if (IsSameSockaddrEndpoint(from, expectedRelay)) {
                                InjectInboundUdpReply(sp, recvBuf.data(), static_cast<size_t>(r));
                            }
                            continue;
                        }
                        if (r < 0) {
                            int werr = WSAGetLastError();
                            if (werr == WSAEWOULDBLOCK || werr == WSAEMSGSIZE || werr == WSAECONNRESET) break;
                            brokenKeys.push_back(sp->key);
                        }
                        break;
                    }
                }
            }
        }

        if (!brokenKeys.empty()) {
            std::vector<std::shared_ptr<UdpSession>> toClose;
            {
                std::lock_guard<std::mutex> lock(udpMutex_);
                for (const auto& k : brokenKeys) {
                    auto it = udpSessions_.find(k);
                    if (it != udpSessions_.end()) {
                        uint16_t cp = it->second->clientPort;
                        bool v6 = it->second->isIpv6;
                        toClose.push_back(it->second);
                        udpSessions_.erase(it);
                        bool anyLeft = false;
                        for (const auto& [ek, _] : udpSessions_) {
                            if (ek.isIpv6 == v6 && ek.localPort == cp) { anyLeft = true; break; }
                        }
                        if (!anyLeft) {
                            uint8_t bit = v6 ? 2u : 1u;
                            redirectedUdpPorts_[cp].fetch_and(static_cast<uint8_t>(~bit), std::memory_order_release);
                        }
                    }
                }
                activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
            }
            for (auto& sp : toClose) CloseUdpSessionSockets(sp);
        }
    }
}

void ProcessProxyEngine::InjectInboundUdpReply(const std::shared_ptr<UdpSession>& sess, const uint8_t* socksPacket, size_t len) {
    if (len < 7 || socksPacket[0] != 0 || socksPacket[1] != 0 || socksPacket[2] != 0) return;

    uint8_t atyp = socksPacket[3];
    std::array<uint8_t, 16> remoteSrcIp{};
    uint16_t remoteSrcPort = 0;
    size_t hdrLen = 0;
    bool replyIsIpv6 = sess->isIpv6;
    std::string atypDomain;

    if (atyp == 0x01) {
        if (len < 10) return;
        replyIsIpv6 = false;
        std::memcpy(remoteSrcIp.data(), socksPacket + 4, 4);
        remoteSrcPort = static_cast<uint16_t>((static_cast<uint16_t>(socksPacket[8]) << 8) | socksPacket[9]);
        hdrLen = 10;
    } else if (atyp == 0x04) {
        if (len < 22) return;
        replyIsIpv6 = true;
        std::memcpy(remoteSrcIp.data(), socksPacket + 4, 16);
        remoteSrcPort = static_cast<uint16_t>((static_cast<uint16_t>(socksPacket[20]) << 8) | socksPacket[21]);
        hdrLen = 22;
        if (!sess->isIpv6 && IsIpv4MappedV6Bytes(remoteSrcIp)) {
            replyIsIpv6 = false;
            std::array<uint8_t, 16> v4{};
            std::memcpy(v4.data(), remoteSrcIp.data() + 12, 4);
            remoteSrcIp = v4;
        }
    } else if (atyp == 0x03) {
        if (len < 7) return;
        size_t dlen = socksPacket[4];
        hdrLen = 5 + dlen + 2;
        if (len < hdrLen) return;
        atypDomain = NormalizeDomainName(std::string_view(reinterpret_cast<const char*>(socksPacket + 5), dlen));
        remoteSrcPort = static_cast<uint16_t>((static_cast<uint16_t>(socksPacket[5 + dlen]) << 8) | socksPacket[6 + dlen]);
        replyIsIpv6 = sess->isIpv6;
    } else {
        return;
    }

    size_t payloadLen = len - hdrLen;
    if (payloadLen == 0 || payloadLen > 65499) return;
    const uint8_t* payload = socksPacket + hdrLen;

    HANDLE adpHandle = nullptr;
    uint16_t adpMtu = 1500;
    uint32_t oobVlan = 0;
    bool hasInlineVlan = false;
    uint16_t inlineVlanTci = 0;
    std::array<uint8_t, 6> localMac{};
    std::array<uint8_t, 6> gwMac{};
    {
        std::lock_guard<std::mutex> ioLock(sess->ioMutex);
        sess->lastActivity = std::chrono::steady_clock::now();
        adpHandle = sess->adapterHandle;
        adpMtu = sess->adapterMtu;
        oobVlan = sess->oobTag8021q;
        hasInlineVlan = sess->hasInlineVlan;
        inlineVlanTci = sess->inlineVlanTci;
        localMac = sess->localMac;
        gwMac = sess->gatewayMac;

        if (atyp == 0x03) {
            auto dit = atypDomain.empty() ? sess->domainToOrigIp.end() : sess->domainToOrigIp.find(atypDomain);
            remoteSrcIp = (dit != sess->domainToOrigIp.end()) ? dit->second : sess->lastDstIp;
        }
        // 还原被重写至上游 DNS 的局域网 DNS 源地址与端口 53（支持多目标表）
        for (const auto& rec : sess->dnsRewrites) {
            if (replyIsIpv6 == rec.rewrittenIpv6 &&
                remoteSrcPort == rec.rewrittenPort &&
                IsSameIp(remoteSrcIp, rec.rewrittenIp, replyIsIpv6)) {
                remoteSrcIp = rec.origIp;
                remoteSrcPort = 53;
                replyIsIpv6 = sess->isIpv6;
                break;
            }
        }
    }

    if (replyIsIpv6 != sess->isIpv6 || !adpHandle || !ndis_.IsOpen()) return;

    // 顺路解析 DNS 响应写入本地 IP -> Domain 反查表（即使 ETW 未开启也提供域名还原能力）
    if (remoteSrcPort == 53) {
        ParseAndCacheDnsResponse(sess->pid, payload, payloadLen);
    }

    const size_t l2Len = sizeof(ndisrd::EthHdr) + (hasInlineVlan ? 4 : 0);
    const size_t maxFrameL3 = (ndisrd::kMaxEtherFrame > l2Len) ? (ndisrd::kMaxEtherFrame - l2Len) : 0;
    const size_t maxL3 = std::min<size_t>(std::max<uint16_t>(adpMtu, 576), maxFrameL3);
    if (maxL3 < 64) return;

    auto initEthHdr = [&](ndisrd::IntermediateBuffer& ibuf, uint16_t innerEthTypeHost) {
        ibuf.deviceFlags = ndisrd::kPacketFlagOnReceive;
        ibuf.flags = 0;
        ibuf.tag8021q = oobVlan;
        auto* eth = reinterpret_cast<ndisrd::EthHdr*>(ibuf.buffer);
        std::memcpy(eth->dstMac, localMac.data(), 6);
        std::memcpy(eth->srcMac, gwMac.data(), 6);
        if (hasInlineVlan) {
            eth->etherType = htons(0x8100);
            uint16_t tciNet = htons(inlineVlanTci);
            uint16_t innerNet = htons(innerEthTypeHost);
            std::memcpy(ibuf.buffer + sizeof(ndisrd::EthHdr), &tciNet, 2);
            std::memcpy(ibuf.buffer + sizeof(ndisrd::EthHdr) + 2, &innerNet, 2);
        } else {
            eth->etherType = htons(innerEthTypeHost);
        }
    };

    const size_t udpTotalLen = sizeof(ndisrd::UdpHdr) + payloadLen;

    // 构造完整 UDP 报文并计算全量校验和（单片或分片均复用同一校验和）
    std::vector<uint8_t> udpDgram(udpTotalLen);
    auto* udp = reinterpret_cast<ndisrd::UdpHdr*>(udpDgram.data());
    udp->srcPort = htons(remoteSrcPort);
    udp->dstPort = htons(sess->clientPort);
    udp->length = htons(static_cast<uint16_t>(udpTotalLen));
    udp->checksum = 0;
    std::memcpy(udpDgram.data() + sizeof(ndisrd::UdpHdr), payload, payloadLen);

    if (!sess->isIpv6) {
        ndisrd::Ipv4Hdr pseudoIp4{};
        pseudoIp4.version = 4;
        pseudoIp4.ihl = 5;
        pseudoIp4.protocol = IPPROTO_UDP;
        pseudoIp4.srcAddr = ArrayToIp4(remoteSrcIp);
        pseudoIp4.dstAddr = ArrayToIp4(sess->origSrcIp);
        ndisrd::RecalcTcpUdpChecksumV4(&pseudoIp4, udpDgram.data(), udpTotalLen, true);

        const uint16_t ipId = ipv4IdSeq_.fetch_add(1, std::memory_order_relaxed);
        if (sizeof(ndisrd::Ipv4Hdr) + udpTotalLen <= maxL3) {
            ndisrd::IntermediateBuffer ibuf{};
            initEthHdr(ibuf, 0x0800);
            auto* ip4 = reinterpret_cast<ndisrd::Ipv4Hdr*>(ibuf.buffer + l2Len);
            ip4->version = 4;
            ip4->ihl = 5;
            ip4->totalLength = htons(static_cast<uint16_t>(sizeof(ndisrd::Ipv4Hdr) + udpTotalLen));
            ip4->id = htons(ipId);
            ip4->fragOff = 0;
            ip4->ttl = 64;
            ip4->protocol = IPPROTO_UDP;
            ip4->srcAddr = pseudoIp4.srcAddr;
            ip4->dstAddr = pseudoIp4.dstAddr;
            ndisrd::RecalcIpv4Checksum(ip4);
            std::memcpy(ibuf.buffer + l2Len + sizeof(ndisrd::Ipv4Hdr), udpDgram.data(), udpTotalLen);
            ibuf.length = static_cast<DWORD>(l2Len + sizeof(ndisrd::Ipv4Hdr) + udpTotalLen);
            if (ndis_.SendPacketToMstcp(adpHandle, &ibuf)) {
                redirectedDownBytes_.fetch_add(static_cast<int64_t>(payloadLen), std::memory_order_relaxed);
            }
            return;
        }

        // RFC 791 IPv4 分片注入：消除超 MTU 大包静默丢弃
        size_t maxFragData = (maxL3 - sizeof(ndisrd::Ipv4Hdr)) & ~static_cast<size_t>(7);
        if (maxFragData < 8) return;
        size_t offset = 0;
        bool allOk = true;
        int fragCount = 0;
        while (offset < udpTotalLen && fragCount < 128) {
            size_t chunk = std::min(maxFragData, udpTotalLen - offset);
            bool more = (offset + chunk) < udpTotalLen;
            ndisrd::IntermediateBuffer ibuf{};
            initEthHdr(ibuf, 0x0800);
            auto* ip4 = reinterpret_cast<ndisrd::Ipv4Hdr*>(ibuf.buffer + l2Len);
            ip4->version = 4;
            ip4->ihl = 5;
            ip4->totalLength = htons(static_cast<uint16_t>(sizeof(ndisrd::Ipv4Hdr) + chunk));
            ip4->id = htons(ipId);
            uint16_t fragWord = static_cast<uint16_t>((offset / 8) | (more ? 0x2000u : 0u));
            ip4->fragOff = htons(fragWord);
            ip4->ttl = 64;
            ip4->protocol = IPPROTO_UDP;
            ip4->srcAddr = pseudoIp4.srcAddr;
            ip4->dstAddr = pseudoIp4.dstAddr;
            ndisrd::RecalcIpv4Checksum(ip4);
            std::memcpy(ibuf.buffer + l2Len + sizeof(ndisrd::Ipv4Hdr), udpDgram.data() + offset, chunk);
            ibuf.length = static_cast<DWORD>(l2Len + sizeof(ndisrd::Ipv4Hdr) + chunk);
            if (!ndis_.SendPacketToMstcp(adpHandle, &ibuf)) {
                allOk = false;
                break;
            }
            offset += chunk;
            ++fragCount;
        }
        if (allOk && offset >= udpTotalLen) {
            redirectedDownBytes_.fetch_add(static_cast<int64_t>(payloadLen), std::memory_order_relaxed);
        }
    } else {
        ndisrd::Ipv6Hdr pseudoIp6{};
        pseudoIp6.version = 6;
        pseudoIp6.nextHdr = IPPROTO_UDP;
        pseudoIp6.hopLimit = 64;
        std::memcpy(pseudoIp6.srcAddr, remoteSrcIp.data(), 16);
        std::memcpy(pseudoIp6.dstAddr, sess->origSrcIp.data(), 16);
        ndisrd::RecalcTcpUdpChecksumV6(&pseudoIp6, udpDgram.data(), udpTotalLen, IPPROTO_UDP, true);

        if (sizeof(ndisrd::Ipv6Hdr) + udpTotalLen <= maxL3) {
            ndisrd::IntermediateBuffer ibuf{};
            initEthHdr(ibuf, 0x86DD);
            auto* ip6 = reinterpret_cast<ndisrd::Ipv6Hdr*>(ibuf.buffer + l2Len);
            *ip6 = pseudoIp6;
            ip6->payloadLength = htons(static_cast<uint16_t>(udpTotalLen));
            std::memcpy(ibuf.buffer + l2Len + sizeof(ndisrd::Ipv6Hdr), udpDgram.data(), udpTotalLen);
            ibuf.length = static_cast<DWORD>(l2Len + sizeof(ndisrd::Ipv6Hdr) + udpTotalLen);
            if (ndis_.SendPacketToMstcp(adpHandle, &ibuf)) {
                redirectedDownBytes_.fetch_add(static_cast<int64_t>(payloadLen), std::memory_order_relaxed);
            }
            return;
        }

        // RFC 8200 IPv6 分片扩展头注入（NextHdr = 44）；若 MTU 过小无法分片则回注 ICMPv6 Packet Too Big
        size_t maxFragData = (maxL3 > sizeof(ndisrd::Ipv6Hdr) + sizeof(ndisrd::Ipv6FragHdr))
            ? ((maxL3 - sizeof(ndisrd::Ipv6Hdr) - sizeof(ndisrd::Ipv6FragHdr)) & ~static_cast<size_t>(7))
            : 0;
        if (maxFragData >= 8) {
            uint32_t fragId = htonl(ipv6FragIdSeq_.fetch_add(1, std::memory_order_relaxed));
            size_t offset = 0;
            bool allOk = true;
            int fragCount = 0;
            while (offset < udpTotalLen && fragCount < 128) {
                size_t chunk = std::min(maxFragData, udpTotalLen - offset);
                bool more = (offset + chunk) < udpTotalLen;
                ndisrd::IntermediateBuffer ibuf{};
                initEthHdr(ibuf, 0x86DD);
                auto* ip6 = reinterpret_cast<ndisrd::Ipv6Hdr*>(ibuf.buffer + l2Len);
                *ip6 = pseudoIp6;
                ip6->nextHdr = 44; // IPv6 Fragment Header
                ip6->payloadLength = htons(static_cast<uint16_t>(sizeof(ndisrd::Ipv6FragHdr) + chunk));
                auto* fhdr = reinterpret_cast<ndisrd::Ipv6FragHdr*>(ibuf.buffer + l2Len + sizeof(ndisrd::Ipv6Hdr));
                fhdr->nextHdr = IPPROTO_UDP;
                fhdr->reserved = 0;
                uint16_t offFlags = static_cast<uint16_t>(((offset / 8) << 3) | (more ? 1u : 0u));
                fhdr->fragOffFlags = htons(offFlags);
                fhdr->identification = fragId;
                std::memcpy(ibuf.buffer + l2Len + sizeof(ndisrd::Ipv6Hdr) + sizeof(ndisrd::Ipv6FragHdr), udpDgram.data() + offset, chunk);
                ibuf.length = static_cast<DWORD>(l2Len + sizeof(ndisrd::Ipv6Hdr) + sizeof(ndisrd::Ipv6FragHdr) + chunk);
                if (!ndis_.SendPacketToMstcp(adpHandle, &ibuf)) {
                    allOk = false;
                    break;
                }
                offset += chunk;
                ++fragCount;
            }
            if (allOk && offset >= udpTotalLen) {
                redirectedDownBytes_.fetch_add(static_cast<int64_t>(payloadLen), std::memory_order_relaxed);
            }
        } else {
            // 构造 ICMPv6 Packet Too Big (Type=2, Code=0) 通知协议栈降 MTU
            ndisrd::IntermediateBuffer ibuf{};
            initEthHdr(ibuf, 0x86DD);
            auto* ip6 = reinterpret_cast<ndisrd::Ipv6Hdr*>(ibuf.buffer + l2Len);
            *ip6 = pseudoIp6;
            ip6->nextHdr = IPPROTO_ICMPV6;
            size_t quotedUdp = std::min<size_t>(udpTotalLen, 64);
            size_t icmpLen = sizeof(ndisrd::Icmpv6PtbHdr) + sizeof(ndisrd::Ipv6Hdr) + quotedUdp;
            if (l2Len + sizeof(ndisrd::Ipv6Hdr) + icmpLen <= ndisrd::kMaxEtherFrame) {
                ip6->payloadLength = htons(static_cast<uint16_t>(icmpLen));
                uint8_t* icmpPtr = ibuf.buffer + l2Len + sizeof(ndisrd::Ipv6Hdr);
                auto* ptb = reinterpret_cast<ndisrd::Icmpv6PtbHdr*>(icmpPtr);
                ptb->type = 2;
                ptb->code = 0;
                ptb->checksum = 0;
                ptb->mtu = htonl(static_cast<uint32_t>(maxL3));
                auto* qIp6 = reinterpret_cast<ndisrd::Ipv6Hdr*>(icmpPtr + sizeof(ndisrd::Icmpv6PtbHdr));
                *qIp6 = pseudoIp6;
                std::memcpy(qIp6->srcAddr, sess->origSrcIp.data(), 16);
                std::memcpy(qIp6->dstAddr, remoteSrcIp.data(), 16);
                qIp6->payloadLength = htons(static_cast<uint16_t>(udpTotalLen));
                std::memcpy(icmpPtr + sizeof(ndisrd::Icmpv6PtbHdr) + sizeof(ndisrd::Ipv6Hdr), udpDgram.data(), quotedUdp);
                ndisrd::RecalcIcmpv6Checksum(ip6, icmpPtr, icmpLen);
                ibuf.length = static_cast<DWORD>(l2Len + sizeof(ndisrd::Ipv6Hdr) + icmpLen);
                ndis_.SendPacketToMstcp(adpHandle, &ibuf);
            }
        }
    }
}

void ProcessProxyEngine::RequestCloseUdpSession(const std::shared_ptr<UdpSession>& sess) {
    if (!sess) return;
    uint16_t attrPort = 0;
    bool wasCounted = false;
    bool hasSockets = false;
    {
        std::lock_guard<std::mutex> ioLock(sess->ioMutex);
        sess->closed = true;
        sess->ready = false;
        sess->pendingQueue.clear();
        attrPort = sess->relayLocalUdpPort;
        sess->relayLocalUdpPort = 0;
        wasCounted = sess->activeCounted;
        sess->activeCounted = false;
        if (sess->ctrlSock != INVALID_SOCKET) {
            shutdown(sess->ctrlSock, SD_BOTH);
            hasSockets = true;
        }
        if (sess->udpSock != INVALID_SOCKET) {
            hasSockets = true;
        }
    }
    if (wasCounted) RecordRuleActiveDelta(sess->ruleId, sess->groupId, -1);
    if (attrPort > 0) UnregisterAttribution(true, attrPort);
    if (hasSockets) {
        std::lock_guard<std::mutex> lock(udpMutex_);
        udpRetiredSessions_.push_back(sess);
    }
}

void ProcessProxyEngine::CloseUdpSessionSockets(const std::shared_ptr<UdpSession>& sess) {
    if (!sess) return;
    uint16_t attrPort = 0;
    bool wasCounted = false;
    {
        std::lock_guard<std::mutex> ioLock(sess->ioMutex);
        sess->closed = true;
        attrPort = sess->relayLocalUdpPort;
        sess->relayLocalUdpPort = 0;
        wasCounted = sess->activeCounted;
        sess->activeCounted = false;
        if (sess->udpSock != INVALID_SOCKET) {
            closesocket(sess->udpSock);
            sess->udpSock = INVALID_SOCKET;
        }
        if (sess->ctrlSock != INVALID_SOCKET) {
            UntrackRelaySocket(sess->ctrlSock);
            shutdown(sess->ctrlSock, SD_BOTH);
            closesocket(sess->ctrlSock);
            sess->ctrlSock = INVALID_SOCKET;
        }
        sess->ready = false;
        sess->pendingQueue.clear();
    }
    if (wasCounted) RecordRuleActiveDelta(sess->ruleId, sess->groupId, -1);
    if (attrPort > 0) UnregisterAttribution(true, attrPort);
}

// =========================================================================
// 周期 GC 线程（清理过期 NAT、UDP 会话、15s 归属宽限条目、进程树与 DNS 缓存）
// =========================================================================

void ProcessProxyEngine::MaintenanceGcLoop() {
    while (!stopRequested_.load(std::memory_order_relaxed)) {
        {
            std::unique_lock<std::mutex> lock(gcSleepMutex_);
            gcSleepCv_.wait_for(lock, std::chrono::seconds(5), [this]() {
                return stopRequested_.load(std::memory_order_relaxed);
            });
        }
        if (stopRequested_.load(std::memory_order_relaxed)) break;

        auto now = std::chrono::steady_clock::now();

        // 1. 清理已关闭/未接受的过期 TCP NAT 映射
        {
            std::unique_lock<std::shared_mutex> lock(tcpNatMutex_);
            std::vector<std::pair<bool, uint16_t>> touchedPorts;
            for (auto it = tcpNatMap_.begin(); it != tcpNatMap_.end();) {
                auto age = now - it->second.lastActivity;
                if ((it->second.closing && age > std::chrono::seconds(15)) ||
                    (!it->second.accepted && age > std::chrono::seconds(25))) {
                    touchedPorts.emplace_back(it->second.isIpv6, it->second.clientPort);
                    it = tcpNatMap_.erase(it);
                } else {
                    ++it;
                }
            }
            for (auto [v6, cp] : touchedPorts) {
                bool anyLeft = false;
                for (const auto& [k, _] : tcpNatMap_) {
                    if (k.isIpv6 == v6 && k.localPort == cp) { anyLeft = true; break; }
                }
                if (!anyLeft) {
                    uint8_t bit = v6 ? 2u : 1u;
                    redirectedTcpPorts_[cp].fetch_and(static_cast<uint8_t>(~bit), std::memory_order_release);
                }
            }
        }

        // 2. 清理空闲/失败的 UDP 会话（严格按先释放 udpMutex_ 再 CloseUdpSessionSockets 锁序）
        std::vector<std::shared_ptr<UdpSession>> expiredUdp;
        {
            std::lock_guard<std::mutex> lock(udpMutex_);
            std::vector<std::pair<bool, uint16_t>> touchedPorts;
            for (auto it = udpSessions_.begin(); it != udpSessions_.end();) {
                bool stale = false;
                {
                    std::lock_guard<std::mutex> ioLock(it->second->ioMutex);
                    stale = it->second->failed || (now - it->second->lastActivity) > std::chrono::seconds(60);
                }
                if (stale) {
                    touchedPorts.emplace_back(it->second->isIpv6, it->second->clientPort);
                    expiredUdp.push_back(it->second);
                    it = udpSessions_.erase(it);
                } else {
                    ++it;
                }
            }
            for (auto [v6, cp] : touchedPorts) {
                bool anyLeft = false;
                for (const auto& [k, _] : udpSessions_) {
                    if (k.isIpv6 == v6 && k.localPort == cp) { anyLeft = true; break; }
                }
                if (!anyLeft) {
                    uint8_t bit = v6 ? 2u : 1u;
                    redirectedUdpPorts_[cp].fetch_and(static_cast<uint8_t>(~bit), std::memory_order_release);
                }
            }
            activeUdpSessions_.store(static_cast<int>(udpSessions_.size()), std::memory_order_relaxed);
        }
        for (auto& sp : expiredUdp) RequestCloseUdpSession(sp);

        // 3. 回收已过 15s 关闭宽限期的归属表条目
        {
            std::unique_lock<std::shared_mutex> lock(attributionMutex_);
            for (auto it = relayAttributionMap_.begin(); it != relayAttributionMap_.end();) {
                if (it->second.closing && now >= it->second.expireAt) {
                    it = relayAttributionMap_.erase(it);
                } else {
                    ++it;
                }
            }
        }

        // 4. 回收超过 120s 的已退出进程树条目与过期 DNS 反查缓存
        {
            auto procCutoff = now - std::chrono::seconds(120);
            std::unique_lock<std::shared_mutex> lock(processTreeMutex_);
            for (auto it = processTree_.begin(); it != processTree_.end();) {
                if (!it->second.alive && it->second.exitedAt < procCutoff) it = processTree_.erase(it);
                else ++it;
            }
        }
        {
            std::unique_lock<std::shared_mutex> lock(dnsCacheMutex_);
            for (auto it = dnsCache_.begin(); it != dnsCache_.end();) {
                if (it->second.expireAt <= now) it = dnsCache_.erase(it);
                else ++it;
            }
        }
    }
}

// =========================================================================
// 本地协议嗅探（TLS ClientHello SNI & HTTP Host）与 RFC 1928/1929 SOCKS5 客户端原语
// =========================================================================

std::string ProcessProxyEngine::ExtractTlsSni(const uint8_t* data, size_t len) {
    if (!data || len < 43) return {};
    // TLS Handshake record (0x16), Major version 0x03, Minor 0x00..0x04
    if (data[0] != 0x16 || data[1] != 0x03 || data[2] > 0x04) return {};
    uint16_t recLen = static_cast<uint16_t>((static_cast<uint16_t>(data[3]) << 8) | data[4]);
    size_t limit = std::min<size_t>(len, static_cast<size_t>(5) + recLen);
    if (limit < 43) return {};

    // Handshake type == ClientHello (0x01)
    if (data[5] != 0x01) return {};
    size_t pos = 9; // record(5) + hsType(1) + hsLen(3)
    if (pos + 34 > limit) return {};
    pos += 34; // client_version(2) + random(32)

    // session_id
    if (pos + 1 > limit) return {};
    size_t sessLen = data[pos++];
    if (pos + sessLen > limit) return {};
    pos += sessLen;

    // cipher_suites
    if (pos + 2 > limit) return {};
    size_t csLen = static_cast<size_t>((static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1]);
    pos += 2;
    if (pos + csLen > limit) return {};
    pos += csLen;

    // compression_methods
    if (pos + 1 > limit) return {};
    size_t compLen = data[pos++];
    if (pos + compLen > limit) return {};
    pos += compLen;

    // extensions
    if (pos + 2 > limit) return {};
    size_t extTotal = static_cast<size_t>((static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1]);
    pos += 2;
    size_t extEnd = std::min(limit, pos + extTotal);

    while (pos + 4 <= extEnd) {
        uint16_t extType = static_cast<uint16_t>((static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1]);
        uint16_t extLen = static_cast<uint16_t>((static_cast<uint16_t>(data[pos + 2]) << 8) | data[pos + 3]);
        pos += 4;
        if (pos + extLen > extEnd) break;

        if (extType == 0x0000 && extLen >= 5) { // server_name
            size_t listLen = static_cast<size_t>((static_cast<uint16_t>(data[pos]) << 8) | data[pos + 1]);
            size_t sPos = pos + 2;
            size_t sEnd = std::min(pos + extLen, sPos + listLen);
            while (sPos + 3 <= sEnd) {
                uint8_t nameType = data[sPos];
                uint16_t nameLen = static_cast<uint16_t>((static_cast<uint16_t>(data[sPos + 1]) << 8) | data[sPos + 2]);
                sPos += 3;
                if (sPos + nameLen > sEnd) break;
                if (nameType == 0x00 && nameLen > 0) {
                    return NormalizeDomainName(std::string_view(reinterpret_cast<const char*>(data + sPos), nameLen));
                }
                sPos += nameLen;
            }
            return {};
        }
        pos += extLen;
    }
    return {};
}

std::string ProcessProxyEngine::ExtractHttpHost(const uint8_t* data, size_t len) {
    if (!data || len < 16) return {};
    std::string_view sv(reinterpret_cast<const char*>(data), std::min<size_t>(len, 4096));

    static constexpr const char* kMethods[] = {
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "
    };
    bool looksHttp = false;
    for (const char* m : kMethods) {
        size_t ml = std::strlen(m);
        if (sv.size() >= ml && sv.compare(0, ml, m) == 0) {
            looksHttp = true;
            break;
        }
    }
    if (!looksHttp) return {};

    size_t hdrEnd = sv.find("\r\n\r\n");
    std::string_view headers = (hdrEnd == std::string_view::npos) ? sv : sv.substr(0, hdrEnd);
    size_t lineStart = headers.find("\r\n");
    while (lineStart != std::string_view::npos) {
        lineStart += 2;
        if (lineStart >= headers.size()) break;
        size_t lineEnd = headers.find("\r\n", lineStart);
        std::string_view line = (lineEnd == std::string_view::npos)
            ? headers.substr(lineStart)
            : headers.substr(lineStart, lineEnd - lineStart);
        if (line.size() >= 5 && EqualsIgnoreCase(line.substr(0, 5), "host:")) {
            std::string val = TrimAscii(line.substr(5));
            if (val.empty() || val.front() == '[') return {};
            size_t colon = val.find(':');
            if (colon != std::string::npos) val.resize(colon);
            return NormalizeDomainName(val);
        }
        lineStart = lineEnd;
    }
    return {};
}

SOCKET ProcessProxyEngine::ConnectTcpWithTimeout(
    const std::string& host,
    int port,
    int timeoutMs,
    const std::atomic<bool>& stopFlag,
    std::string* outErr) {
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_family = AF_UNSPEC;

    std::string cleanHost = StripIpv6Brackets(host);
    std::string portStr = std::to_string(port);
    addrinfo* res = nullptr;
    int gai = getaddrinfo(cleanHost.c_str(), portStr.c_str(), &hints, &res);
    if (gai != 0 || !res) {
        if (outErr) *outErr = "DNS/Address resolution failed for " + cleanHost + ":" + portStr;
        return INVALID_SOCKET;
    }

    SOCKET s = INVALID_SOCKET;
    int lastWsaErr = 0;
    for (addrinfo* p = res; p != nullptr && !stopFlag.load(std::memory_order_relaxed); p = p->ai_next) {
        SOCKET cand = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (cand == INVALID_SOCKET) continue;

        u_long nonBlocking = 1;
        ioctlsocket(cand, FIONBIO, &nonBlocking);
        int rc = connect(cand, p->ai_addr, static_cast<int>(p->ai_addrlen));
        bool connected = (rc == 0);
        if (!connected) {
            lastWsaErr = WSAGetLastError();
            if (lastWsaErr == WSAEWOULDBLOCK) {
                int waited = 0;
                while (waited < timeoutMs && !stopFlag.load(std::memory_order_relaxed)) {
                    WSAPOLLFD pfd{ cand, POLLWRNORM, 0 };
                    int pr = WSAPoll(&pfd, 1, std::min(150, timeoutMs - waited));
                    if (pr > 0) {
                        int soErr = 0;
                        int optLen = sizeof(soErr);
                        if (getsockopt(cand, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &optLen) == 0 && soErr == 0) {
                            connected = true;
                        } else {
                            lastWsaErr = soErr;
                        }
                        break;
                    }
                    if (pr < 0) {
                        lastWsaErr = WSAGetLastError();
                        break;
                    }
                    waited += 150;
                }
            }
        }

        if (connected) {
            nonBlocking = 0;
            ioctlsocket(cand, FIONBIO, &nonBlocking);
            DWORD ioTimeout = 5000;
            setsockopt(cand, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ioTimeout), sizeof(ioTimeout));
            setsockopt(cand, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&ioTimeout), sizeof(ioTimeout));
            s = cand;
            break;
        }
        closesocket(cand);
    }

    freeaddrinfo(res);
    if (s == INVALID_SOCKET && outErr) {
        *outErr = "TCP connect failed (" + host + ":" + portStr + ", err=" + std::to_string(lastWsaErr) + ")";
    }
    return s;
}

bool ProcessProxyEngine::SendAllBlocking(SOCKET s, const uint8_t* data, size_t len, const std::atomic<bool>& stopFlag) {
    size_t sent = 0;
    while (sent < len && !stopFlag.load(std::memory_order_relaxed)) {
        int r = send(s, reinterpret_cast<const char*>(data + sent), static_cast<int>(std::min<size_t>(len - sent, 65536)), 0);
        if (r <= 0) return false;
        sent += static_cast<size_t>(r);
    }
    return sent == len;
}

bool ProcessProxyEngine::RecvExactBlocking(SOCKET s, uint8_t* buf, size_t len, int timeoutMs, const std::atomic<bool>& stopFlag) {
    size_t got = 0;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(1, timeoutMs));
    while (got < len && !stopFlag.load(std::memory_order_relaxed)) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        int remMs = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        WSAPOLLFD pfd{ s, POLLRDNORM, 0 };
        int pr = WSAPoll(&pfd, 1, std::min(200, std::max(1, remMs)));
        if (pr < 0) return false;
        if (pr == 0) continue;
        int r = recv(s, reinterpret_cast<char*>(buf + got), static_cast<int>(len - got), 0);
        if (r <= 0) return false;
        got += static_cast<size_t>(r);
    }
    return got == len;
}

bool ProcessProxyEngine::PerformSocks5Handshake(
    SOCKET s,
    const std::string& user,
    const std::string& pass,
    const std::atomic<bool>& stopFlag,
    std::string& outErr) {
    bool hasAuth = (!user.empty() || !pass.empty()) && user.size() <= 255 && pass.size() <= 255;
    uint8_t greet[4] = { 0x05, static_cast<uint8_t>(hasAuth ? 2 : 1), 0x00, 0x02 };
    if (!SendAllBlocking(s, greet, hasAuth ? 4 : 3, stopFlag)) {
        outErr = "SOCKS5 greeting send failed";
        return false;
    }
    uint8_t resp[2]{};
    if (!RecvExactBlocking(s, resp, 2, 4000, stopFlag) || resp[0] != 0x05) {
        outErr = "Invalid SOCKS5 greeting reply";
        return false;
    }
    if (resp[1] == 0x00) {
        return true;
    }
    if (resp[1] == 0x02 && hasAuth) {
        std::vector<uint8_t> auth;
        auth.reserve(3 + user.size() + pass.size());
        auth.push_back(0x01);
        auth.push_back(static_cast<uint8_t>(user.size()));
        auth.insert(auth.end(), user.begin(), user.end());
        auth.push_back(static_cast<uint8_t>(pass.size()));
        auth.insert(auth.end(), pass.begin(), pass.end());
        if (!SendAllBlocking(s, auth.data(), auth.size(), stopFlag)) {
            outErr = "SOCKS5 auth send failed";
            return false;
        }
        uint8_t aResp[2]{};
        if (!RecvExactBlocking(s, aResp, 2, 4000, stopFlag) || aResp[0] != 0x01 || aResp[1] != 0x00) {
            outErr = "SOCKS5 authentication rejected";
            return false;
        }
        return true;
    }
    outErr = (resp[1] == 0x02) ? "SOCKS5 authentication required" : "SOCKS5 auth method unsupported";
    return false;
}

ProcessProxyPortProbeResult ProcessProxyEngine::ProbeGatewayPort(
    const std::string& host,
    int port,
    const std::string& user,
    const std::string& pass,
    int timeoutMs) {
    ProcessProxyPortProbeResult res;
    std::string h = StripIpv6Brackets(host);
    if (h.empty()) h = "127.0.0.1";
    res.host = h;
    res.port = port;
    if (port <= 0 || port > 65535) {
        res.detail = "Invalid port";
        return res;
    }

    auto t0 = std::chrono::steady_clock::now();
    std::atomic<bool> dummyStop{ false };
    std::string connErr;
    SOCKET s = ConnectTcpWithTimeout(h, port, std::clamp(timeoutMs, 300, 10000), dummyStop, &connErr);
    if (s == INVALID_SOCKET) {
        res.detail = connErr.empty() ? ("TCP connect failed (" + h + ":" + std::to_string(port) + ")") : connErr;
        return res;
    }

    std::string err;
    if (!PerformSocks5Handshake(s, user, pass, dummyStop, err)) {
        closesocket(s);
        res.detail = err;
        return res;
    }

    auto t1 = std::chrono::steady_clock::now();
    res.latencyMs = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count());

    sockaddr_storage peer{};
    int peerLen = sizeof(peer);
    getpeername(s, reinterpret_cast<sockaddr*>(&peer), &peerLen);
    std::vector<uint8_t> udpReq;
    if (peer.ss_family == AF_INET6) {
        udpReq.assign(22, 0);
        udpReq[0] = 0x05; udpReq[1] = 0x03; udpReq[2] = 0x00; udpReq[3] = 0x04;
    } else {
        udpReq.assign(10, 0);
        udpReq[0] = 0x05; udpReq[1] = 0x03; udpReq[2] = 0x00; udpReq[3] = 0x01;
    }

    bool udpOk = false;
    if (SendAllBlocking(s, udpReq.data(), udpReq.size(), dummyStop)) {
        uint8_t rep[4]{};
        if (RecvExactBlocking(s, rep, 4, std::min(timeoutMs, 2500), dummyStop) && rep[0] == 0x05 && rep[1] == 0x00) {
            udpOk = true;
        }
    }
    closesocket(s);

    res.reachable = true;
    res.udpSupported = udpOk;
    res.detail = udpOk ? "TCP+UDP" : "TCP";
    return res;
}

std::pair<bool, std::string> ProcessProxyEngine::TestSocks5Gateway(
    const std::string& host,
    int port,
    const std::string& user,
    const std::string& pass) {
    auto r = ProbeGatewayPort(host, port, user, pass, 3000);
    return { r.reachable, r.detail };
}

} // namespace tl
