#include "LanDeviceService.h"
#include "Localization.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <windows.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace tl {

namespace {

struct SubnetV4 {
    uint32_t networkHost = 0;
    uint32_t maskHost = 0;
    std::string adapterName;
};

struct CachedHostEntry {
    std::string hostname;
    std::chrono::steady_clock::time_point expireAt;
};

struct WorkerControl {
    std::atomic<bool> stop{ false };
    std::atomic<bool> exited{ false };
};

struct ServiceState {
    std::mutex lifecycleMutex;
    std::mutex dataMutex;
    std::chrono::steady_clock::time_point lastRefresh{};
    std::unordered_set<std::string> localIps;
    std::vector<SubnetV4> hotspotSubnets;
    std::unordered_map<uint32_t, std::pair<std::string, bool>> ifIndexMap;
    std::unordered_map<std::string, LanDeviceInfo> arpDevices;
    std::unordered_map<std::string, CachedHostEntry> hostCache;

    std::mutex queueMutex;
    std::condition_variable queueCv;
    std::deque<std::string> resolveQueue;
    std::unordered_set<std::string> resolveQueued;
    std::atomic<bool> running{ false };
    std::atomic<bool> stopRequested{ false };
    std::shared_ptr<WorkerControl> currentWorker;
    std::thread worker;
};

struct StateHolder {
    std::mutex mutex;
    std::shared_ptr<ServiceState> state;
};

StateHolder& Holder() {
    static auto* holder = new StateHolder();
    return *holder;
}

std::shared_ptr<ServiceState> GetState() {
    auto& h = Holder();
    std::lock_guard<std::mutex> lock(h.mutex);
    if (!h.state) {
        h.state = std::make_shared<ServiceState>();
    }
    return h.state;
}

bool ParseIpv4HostOrder(const std::string& ip, uint32_t& outHost) {
    IN_ADDR addr{};
    if (inet_pton(AF_INET, ip.c_str(), &addr) != 1) return false;
    outHost = ntohl(addr.S_un.S_addr);
    return true;
}

bool IsLoopbackOrZeroIp(const std::string& ip) {
    if (ip.empty()) return true;
    if (ip == "::1" || ip == "::" || ip == "0.0.0.0") return true;
    if (ip.rfind("127.", 0) == 0) return true;
    return false;
}

bool IsMulticastOrBroadcastV4(uint32_t hostOrder) {
    uint8_t a = static_cast<uint8_t>((hostOrder >> 24) & 0xFFu);
    if (a >= 224) return true;
    if (hostOrder == 0 || hostOrder == 0xFFFFFFFFu) return true;
    return false;
}

bool IsHotspotDefaultSubnetV4(uint32_t hostOrder) {
    // Windows 移动热点 / ICS 默认子网：192.168.137.0/24
    return (hostOrder & 0xFFFFFF00u) == 0xC0A88900u;
}

std::string FormatMacBytes(const uint8_t* phys, ULONG len) {
    if (!phys || len < 6) return {};
    bool allZero = true;
    bool allFf = true;
    for (int i = 0; i < 6; ++i) {
        if (phys[i] != 0x00) allZero = false;
        if (phys[i] != 0xFF) allFf = false;
    }
    if (allZero || allFf) return {};
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
        phys[0], phys[1], phys[2], phys[3], phys[4], phys[5]);
    return buf;
}

std::string LookupVendorByMac(const std::string& mac) {
    if (mac.size() < 8) return {};
    std::string oui = ToUpperAscii(mac.substr(0, 8));
    struct OuiEntry {
        const char* prefix;
        const char* vendor;
    };
    static constexpr OuiEntry kOuiTable[] = {
        { "00:03:93", "Apple" }, { "00:1C:B3", "Apple" }, { "28:CF:E9", "Apple" },
        { "3C:15:C2", "Apple" }, { "40:A6:D9", "Apple" }, { "7C:D1:C3", "Apple" },
        { "8C:85:90", "Apple" }, { "A4:83:E7", "Apple" }, { "AC:BC:32", "Apple" },
        { "D0:25:98", "Apple" }, { "F0:18:98", "Apple" }, { "F4:5C:89", "Apple" },
        { "00:1B:63", "Apple" }, { "DC:A9:04", "Apple" }, { "BC:9F:EF", "Apple" },
        { "00:25:9E", "Huawei" }, { "04:FE:8D", "Huawei" }, { "20:08:ED", "Huawei" },
        { "48:46:FB", "Huawei" }, { "70:72:3C", "Huawei" }, { "88:28:B3", "Huawei" },
        { "C8:D1:5E", "Huawei" }, { "E0:24:7F", "Huawei" },
        { "00:9E:C8", "Xiaomi" }, { "14:F6:5A", "Xiaomi" }, { "28:6C:07", "Xiaomi" },
        { "34:CE:00", "Xiaomi" }, { "50:64:2B", "Xiaomi" }, { "64:09:80", "Xiaomi" },
        { "78:11:DC", "Xiaomi" }, { "9C:99:A0", "Xiaomi" }, { "F8:A4:5F", "Xiaomi" },
        { "00:12:FB", "Samsung" }, { "00:16:32", "Samsung" }, { "24:4B:81", "Samsung" },
        { "34:23:BA", "Samsung" }, { "5C:0A:5B", "Samsung" }, { "84:25:DB", "Samsung" },
        { "AC:5F:3E", "Samsung" }, { "CC:07:AB", "Samsung" },
        { "00:0C:29", "VMware" }, { "00:50:56", "VMware" }, { "00:15:5D", "Hyper-V" },
        { "08:00:27", "VirtualBox" }, { "52:54:00", "QEMU/KVM" },
        { "00:1B:21", "Intel" }, { "3C:A9:F4", "Intel" }, { "80:86:F2", "Intel" },
        { "A4:4C:C8", "Dell" }, { "F0:1F:AF", "Dell" },
        { "B8:27:EB", "Raspberry Pi" }, { "DC:A6:32", "Raspberry Pi" }, { "E4:5F:01", "Raspberry Pi" },
        { "98:B6:E9", "Nintendo" }, { "00:1F:32", "Nintendo" },
        { "00:D9:D1", "Sony" }, { "AC:89:95", "Sony" },
        { "3C:5A:B4", "Google" }, { "F4:F5:D8", "Google" },
        { "28:39:26", "OPPO" }, { "A4:3B:FA", "vivo" }, { "C0:EE:FB", "OnePlus" },
        { "00:E0:4C", "Realtek" }, { "50:EB:F6", "ASUS" }, { "04:D4:C4", "ASUS" }
    };
    for (const auto& entry : kOuiTable) {
        if (oui == entry.prefix) return entry.vendor;
    }

    // 私有随机 MAC（第二十六进制字符最低位第 2 bit 为 1，如 x2/x6/xA/xE）
    char c1 = oui[1];
    int nib = -1;
    if (c1 >= '0' && c1 <= '9') nib = c1 - '0';
    else if (c1 >= 'A' && c1 <= 'F') nib = 10 + (c1 - 'A');
    if (nib >= 0 && (nib & 0x2) != 0) {
        return "Private MAC";
    }
    return {};
}

std::string FormatSockaddrIp(const SOCKADDR* sa) {
    if (!sa) return {};
    char buf[INET6_ADDRSTRLEN]{};
    if (sa->sa_family == AF_INET) {
        auto* sin = reinterpret_cast<const sockaddr_in*>(sa);
        if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
            return LanDeviceService::NormalizeIp(buf);
        }
    } else if (sa->sa_family == AF_INET6) {
        auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) {
            return LanDeviceService::NormalizeIp(buf);
        }
    }
    return {};
}

void RefreshTopology(ServiceState& st, const WorkerControl& ctrl) {
    if (ctrl.stop.load(std::memory_order_acquire) || st.stopRequested.load(std::memory_order_acquire)) {
        return;
    }

    std::unordered_set<std::string> nextLocal;
    std::vector<SubnetV4> nextHotspot;
    std::unordered_map<uint32_t, std::pair<std::string, bool>> nextIfMap;

    // 1. 枚举本机网卡、单播地址及移动热点/ICS 虚拟适配器
    ULONG bufLen = 32768;
    std::vector<uint8_t> buf(bufLen);
    ULONG ret = GetAdaptersAddresses(
        AF_UNSPEC,
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
        nullptr,
        reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()),
        &bufLen);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufLen);
        ret = GetAdaptersAddresses(
            AF_UNSPEC,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr,
            reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()),
            &bufLen);
    }

    if (ret == NO_ERROR) {
        for (auto* aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); aa != nullptr; aa = aa->Next) {
            if (aa->OperStatus != IfOperStatusUp) continue;
            std::string desc = aa->Description ? WideToUtf8(aa->Description) : "";
            std::string friendly = aa->FriendlyName ? WideToUtf8(aa->FriendlyName) : "";
            std::string descLow = ToLowerAscii(desc);
            std::string friendlyLow = ToLowerAscii(friendly);

            bool isHotspotAdapter =
                descLow.find("wi-fi direct virtual") != std::string::npos ||
                descLow.find("hosted network") != std::string::npos ||
                friendlyLow.find("local area connection*") != std::string::npos ||
                friendly.find("\xE6\x9C\xAC\xE5\x9C\xB0\xE8\xBF\x9E\xE6\x8E\xA5*") != std::string::npos; // "本地连接*"

            std::vector<SubnetV4> adapterSubnets;
            for (auto* ua = aa->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                if (!ua->Address.lpSockaddr) continue;
                std::string ipStr = FormatSockaddrIp(ua->Address.lpSockaddr);
                if (!ipStr.empty()) nextLocal.insert(ipStr);

                if (ua->Address.lpSockaddr->sa_family == AF_INET) {
                    auto* sin = reinterpret_cast<const sockaddr_in*>(ua->Address.lpSockaddr);
                    uint32_t ipHost = ntohl(sin->sin_addr.S_un.S_addr);
                    if (IsHotspotDefaultSubnetV4(ipHost)) {
                        isHotspotAdapter = true;
                    }
                    uint8_t prefix = ua->OnLinkPrefixLength;
                    if (prefix > 0 && prefix <= 32) {
                        uint32_t mask = (prefix == 32) ? 0xFFFFFFFFu : (~0u << (32 - prefix));
                        adapterSubnets.push_back({ ipHost & mask, mask, friendly });
                    }
                }
            }

            if (aa->IfIndex != 0) {
                nextIfMap[aa->IfIndex] = { friendly.empty() ? desc : friendly, isHotspotAdapter };
            }
            if (aa->Ipv6IfIndex != 0 && aa->Ipv6IfIndex != aa->IfIndex) {
                nextIfMap[aa->Ipv6IfIndex] = { friendly.empty() ? desc : friendly, isHotspotAdapter };
            }
            if (isHotspotAdapter) {
                for (auto& sub : adapterSubnets) nextHotspot.push_back(std::move(sub));
            }
        }
    }

    // 2. 读取系统 ARP / NDP 邻居表，获取局域网与热点客户端 MAC 及在线状态
    std::unordered_map<std::string, LanDeviceInfo> nextArp;
    PMIB_IPNET_TABLE2 netTable = nullptr;
    if (GetIpNetTable2(AF_UNSPEC, &netTable) == NO_ERROR && netTable) {
        for (ULONG i = 0; i < netTable->NumEntries; ++i) {
            const auto& row = netTable->Table[i];
            if (row.State == NlnsUnreachable || row.State == NlnsIncomplete) continue;
            std::string ip = FormatSockaddrIp(reinterpret_cast<const SOCKADDR*>(&row.Address));
            if (ip.empty() || IsLoopbackOrZeroIp(ip) || nextLocal.count(ip) > 0) continue;

            uint32_t v4Host = 0;
            bool isV4 = ParseIpv4HostOrder(ip, v4Host);
            if (isV4 && IsMulticastOrBroadcastV4(v4Host)) continue;
            if (!isV4 && ToLowerAscii(ip).rfind("ff", 0) == 0) continue; // IPv6 multicast

            std::string mac = FormatMacBytes(row.PhysicalAddress, row.PhysicalAddressLength);
            if (mac.empty()) continue;

            LanDeviceInfo info;
            info.ip = ip;
            info.mac = mac;
            info.vendor = LookupVendorByMac(mac);
            info.arpOnline = (row.State == NlnsReachable || row.State == NlnsDelay || row.State == NlnsProbe || row.State == NlnsPermanent);

            bool fromHotspot = false;
            auto ifIt = nextIfMap.find(row.InterfaceIndex);
            if (ifIt != nextIfMap.end()) {
                info.adapterName = ifIt->second.first;
                fromHotspot = ifIt->second.second;
            }
            if (!fromHotspot && isV4) {
                if (IsHotspotDefaultSubnetV4(v4Host)) {
                    fromHotspot = true;
                } else {
                    for (const auto& sub : nextHotspot) {
                        if ((v4Host & sub.maskHost) == sub.networkHost) {
                            fromHotspot = true;
                            if (info.adapterName.empty()) info.adapterName = sub.adapterName;
                            break;
                        }
                    }
                }
            }
            info.kind = fromHotspot ? ClientKind::Hotspot : ClientKind::Lan;

            auto prev = nextArp.find(ip);
            if (prev == nextArp.end() || (!prev->second.arpOnline && info.arpOnline)) {
                nextArp[ip] = std::move(info);
            }
        }
        FreeMibTable(netTable);
    }

    if (ctrl.stop.load(std::memory_order_acquire) || st.stopRequested.load(std::memory_order_acquire)) {
        return;
    }

    {
        std::lock_guard<std::mutex> lock(st.dataMutex);
        st.lastRefresh = std::chrono::steady_clock::now();
        st.localIps = std::move(nextLocal);
        st.hotspotSubnets = std::move(nextHotspot);
        st.ifIndexMap = std::move(nextIfMap);
        st.arpDevices = std::move(nextArp);
    }
}

void EnqueueHostnameResolve(const std::shared_ptr<ServiceState>& st, const std::string& ip) {
    if (!st || !st->running.load(std::memory_order_relaxed) || ip.empty() || IsLoopbackOrZeroIp(ip)) return;
    std::lock_guard<std::mutex> ql(st->queueMutex);
    if (st->stopRequested.load(std::memory_order_acquire)) return;
    if (st->resolveQueued.size() > 128 || st->resolveQueued.count(ip) > 0) return;
    st->resolveQueued.insert(ip);
    st->resolveQueue.push_back(ip);
    st->queueCv.notify_one();
}

void HostnameWorkerLoop(std::shared_ptr<ServiceState> st, std::shared_ptr<WorkerControl> ctrl) {
    struct ExitGuard {
        std::shared_ptr<WorkerControl> control;
        ~ExitGuard() {
            if (control) control->exited.store(true, std::memory_order_release);
        }
    } exitGuard{ ctrl };

    std::string localNetBios;
    {
        wchar_t buf[MAX_COMPUTERNAME_LENGTH + 1]{};
        DWORD len = MAX_COMPUTERNAME_LENGTH + 1;
        if (GetComputerNameW(buf, &len)) localNetBios = TrimAscii(WideToUtf8(buf));
    }
    std::string localDnsHost;
    {
        wchar_t buf[256]{};
        DWORD len = 256;
        if (GetComputerNameExW(ComputerNameDnsHostname, buf, &len)) localDnsHost = TrimAscii(WideToUtf8(buf));
    }

    constexpr auto kTopologyInterval = std::chrono::seconds(8);
    auto nextTopologyRefresh = std::chrono::steady_clock::time_point{};

    while (!ctrl->stop.load(std::memory_order_acquire) &&
           !st->stopRequested.load(std::memory_order_acquire)) {
        auto now = std::chrono::steady_clock::now();
        if (nextTopologyRefresh.time_since_epoch().count() == 0 || now >= nextTopologyRefresh) {
            RefreshTopology(*st, *ctrl);
            if (ctrl->stop.load(std::memory_order_acquire) ||
                st->stopRequested.load(std::memory_order_acquire)) {
                break;
            }
            nextTopologyRefresh = std::chrono::steady_clock::now() + kTopologyInterval;
        }

        std::string ip;
        {
            std::unique_lock<std::mutex> lock(st->queueMutex);
            st->queueCv.wait_until(lock, nextTopologyRefresh, [&]() {
                return ctrl->stop.load(std::memory_order_acquire) ||
                       st->stopRequested.load(std::memory_order_acquire) ||
                       !st->resolveQueue.empty();
            });
            if (ctrl->stop.load(std::memory_order_acquire) ||
                st->stopRequested.load(std::memory_order_acquire)) {
                break;
            }
            if (!st->resolveQueue.empty()) {
                ip = std::move(st->resolveQueue.front());
                st->resolveQueue.pop_front();
            }
        }
        if (ip.empty()) {
            continue;
        }

        std::string resolved;
        sockaddr_storage ss{};
        int ssLen = 0;
        IN_ADDR v4{};
        IN6_ADDR v6{};
        if (inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
            auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
            sin->sin_family = AF_INET;
            sin->sin_addr = v4;
            ssLen = sizeof(sockaddr_in);
        } else if (inet_pton(AF_INET6, ip.c_str(), &v6) == 1) {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
            sin6->sin6_family = AF_INET6;
            sin6->sin6_addr = v6;
            ssLen = sizeof(sockaddr_in6);
        }

        if (ssLen > 0) {
            wchar_t hostBuf[NI_MAXHOST]{};
            if (GetNameInfoW(reinterpret_cast<const SOCKADDR*>(&ss), ssLen,
                    hostBuf, NI_MAXHOST, nullptr, 0, NI_NOFQDN) == 0) {
                std::string candidate = TrimAscii(WideToUtf8(hostBuf));
                while (!candidate.empty() && candidate.back() == '.') candidate.pop_back();
                bool isLocalSelf = (!localNetBios.empty() && EqualsIgnoreCase(candidate, localNetBios)) ||
                                   (!localDnsHost.empty() && EqualsIgnoreCase(candidate, localDnsHost));
                if (!candidate.empty() && !EqualsIgnoreCase(candidate, ip) && !isLocalSelf) {
                    resolved = std::move(candidate);
                }
            }
        }

        if (ctrl->stop.load(std::memory_order_acquire) ||
            st->stopRequested.load(std::memory_order_acquire)) {
            break;
        }

        {
            std::lock_guard<std::mutex> dl(st->dataMutex);
            if (st->hostCache.size() > 512) st->hostCache.clear();
            st->hostCache[ip] = {
                resolved,
                std::chrono::steady_clock::now() + std::chrono::minutes(resolved.empty() ? 3 : 10)
            };
        }
        {
            std::lock_guard<std::mutex> ql(st->queueMutex);
            st->resolveQueued.erase(ip);
        }
    }
}

ClientKind ClassifyLocked(const ServiceState& st, const std::string& ip) {
    if (IsLoopbackOrZeroIp(ip)) return ClientKind::Local;
    if (st.localIps.count(ip) > 0) return ClientKind::Local;

    auto arpIt = st.arpDevices.find(ip);
    if (arpIt != st.arpDevices.end()) {
        return arpIt->second.kind;
    }

    uint32_t v4Host = 0;
    if (ParseIpv4HostOrder(ip, v4Host)) {
        if (IsHotspotDefaultSubnetV4(v4Host)) return ClientKind::Hotspot;
        for (const auto& sub : st.hotspotSubnets) {
            if ((v4Host & sub.maskHost) == sub.networkHost) {
                return ClientKind::Hotspot;
            }
        }
    }
    return ClientKind::Lan;
}

} // namespace

void LanDeviceService::Start() {
    auto st = GetState();
    std::lock_guard<std::mutex> lifeLock(st->lifecycleMutex);
    if (st->running.exchange(true, std::memory_order_acq_rel)) return;

    auto ctrl = std::make_shared<WorkerControl>();
    {
        std::lock_guard<std::mutex> ql(st->queueMutex);
        st->stopRequested.store(false, std::memory_order_release);
        st->currentWorker = ctrl;
    }
    st->worker = std::thread(HostnameWorkerLoop, st, std::move(ctrl));
}

void LanDeviceService::Shutdown() {
    auto st = GetState();
    std::shared_ptr<WorkerControl> ctrl;
    std::thread workerToStop;
    {
        std::lock_guard<std::mutex> lifeLock(st->lifecycleMutex);
        if (!st->running.exchange(false, std::memory_order_acq_rel)) return;
        {
            std::lock_guard<std::mutex> ql(st->queueMutex);
            st->stopRequested.store(true, std::memory_order_release);
            ctrl = std::move(st->currentWorker);
            if (ctrl) ctrl->stop.store(true, std::memory_order_release);
            st->resolveQueue.clear();
            st->resolveQueued.clear();
        }
        workerToStop = std::move(st->worker);
    }
    st->queueCv.notify_all();
    if (workerToStop.joinable()) {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(150);
        while (ctrl && !ctrl->exited.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            Sleep(10);
        }
        if (!ctrl || ctrl->exited.load(std::memory_order_acquire)) {
            workerToStop.join();
        } else {
            workerToStop.detach();
        }
    }
}

std::string LanDeviceService::NormalizeIp(std::string_view rawIp) {
    std::string s = TrimAscii(rawIp);
    if (s.empty()) return {};
    if (s.size() >= 2 && s.front() == '[' && s.back() == ']') {
        s = s.substr(1, s.size() - 2);
    }
    size_t pct = s.find('%');
    if (pct != std::string::npos) {
        s = s.substr(0, pct);
    }
    IN_ADDR v4{};
    if (inet_pton(AF_INET, s.c_str(), &v4) == 1) {
        char buf[INET_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET, &v4, buf, sizeof(buf))) return buf;
    }
    IN6_ADDR v6{};
    if (inet_pton(AF_INET6, s.c_str(), &v6) == 1) {
        static constexpr uint8_t kV4MappedPrefix[12] = { 0,0,0,0,0,0,0,0,0,0,0xFF,0xFF };
        if (std::memcmp(v6.u.Byte, kV4MappedPrefix, 12) == 0) {
            IN_ADDR mapped{};
            std::memcpy(&mapped, v6.u.Byte + 12, 4);
            char buf[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &mapped, buf, sizeof(buf))) return buf;
        }
        char buf[INET6_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET6, &v6, buf, sizeof(buf))) return ToLowerAscii(buf);
    }
    return s;
}

ClientKind LanDeviceService::ClassifyClient(std::string_view rawIp) {
    std::string ip = NormalizeIp(rawIp);
    if (IsLoopbackOrZeroIp(ip)) return ClientKind::Local;
    auto st = GetState();
    std::lock_guard<std::mutex> lock(st->dataMutex);
    return ClassifyLocked(*st, ip);
}

LanDeviceInfo LanDeviceService::LookupDevice(std::string_view rawIp) {
    LanDeviceInfo out;
    std::string ip = NormalizeIp(rawIp);
    out.ip = ip;
    if (IsLoopbackOrZeroIp(ip)) {
        out.kind = ClientKind::Local;
        return out;
    }

    auto st = GetState();
    bool needResolve = false;
    {
        std::lock_guard<std::mutex> lock(st->dataMutex);
        out.kind = ClassifyLocked(*st, ip);
        if (out.kind == ClientKind::Local) return out;

        auto arpIt = st->arpDevices.find(ip);
        if (arpIt != st->arpDevices.end()) {
            out = arpIt->second;
        }
        auto now = std::chrono::steady_clock::now();
        auto hostIt = st->hostCache.find(ip);
        if (hostIt != st->hostCache.end() && hostIt->second.expireAt > now) {
            out.hostname = hostIt->second.hostname;
        } else {
            needResolve = true;
        }
    }
    if (needResolve) {
        EnqueueHostnameResolve(st, ip);
    }
    return out;
}

std::string LanDeviceService::FormatClientDisplay(std::string_view rawIp, bool includeMac) {
    std::string ip = NormalizeIp(rawIp);
    if (IsLoopbackOrZeroIp(ip)) {
        return Localization::T("Client.Local");
    }
    LanDeviceInfo dev = LookupDevice(ip);
    if (dev.kind == ClientKind::Local) {
        return Localization::T("Client.Local");
    }

    std::string prefix = Localization::T(dev.kind == ClientKind::Hotspot ? "Client.Hotspot" : "Client.Lan");
    std::string out = prefix + " · " + dev.ip;
    std::string extra;
    if (!dev.hostname.empty()) extra = dev.hostname;
    if (!dev.vendor.empty() && dev.vendor != "Private MAC") {
        if (!extra.empty()) extra += " / ";
        extra += dev.vendor;
    }
    if (includeMac && !dev.mac.empty()) {
        if (!extra.empty()) extra += " · ";
        extra += dev.mac;
    }
    if (!extra.empty()) {
        out += " (" + extra + ")";
    }
    return out;
}

std::string LanDeviceService::FormatInboundDisplay(const std::string& inboundType, int inboundPort) {
    if (inboundType.empty() && inboundPort <= 0) return {};
    if (inboundPort > 0 && !inboundType.empty()) {
        return inboundType + ":" + std::to_string(inboundPort);
    }
    if (inboundPort > 0) return ":" + std::to_string(inboundPort);
    return inboundType;
}

bool LanDeviceService::MatchesClientKeyword(
    std::string_view sourceIp,
    const std::string& inboundType,
    int inboundPort,
    std::string_view keyword) {
    std::string kw = TrimAscii(keyword);
    if (kw.empty()) return true;

    std::string normIp = NormalizeIp(sourceIp);
    if (!normIp.empty() && ContainsIgnoreCase(normIp, kw)) return true;
    if (!inboundType.empty() && ContainsIgnoreCase(inboundType, kw)) return true;
    if (inboundPort > 0 && ContainsIgnoreCase(std::to_string(inboundPort), kw)) return true;
    if (inboundPort > 0 && !inboundType.empty()) {
        if (ContainsIgnoreCase(inboundType + ":" + std::to_string(inboundPort), kw)) return true;
    }

    LanDeviceInfo dev = LookupDevice(normIp);
    std::string low = ToLowerAscii(kw);
    if (dev.kind == ClientKind::Hotspot) {
        if (low == "hotspot" || low == "ics" || low == "lan" || low == "remote" ||
            kw == "\xE7\x83\xAD\xE7\x82\xB9" || kw == "\xE7\xA7\xBB\xE5\x8A\xA8\xE7\x83\xAD\xE7\x82\xB9" ||
            kw == "\xE5\x85\xB1\xE4\xBA\xAB" || kw == "\xE5\xA4\x96\xE6\x8E\xA5" ||
            kw == "\xE5\xA4\x96\xE6\x8E\xA5\xE8\xAE\xBE\xE5\xA4\x87" || kw == "\xE5\xB1\x80\xE5\x9F\x9F\xE7\xBD\x91") {
            return true;
        }
    } else if (dev.kind == ClientKind::Lan) {
        if (low == "lan" || low == "remote" || low == "client" ||
            kw == "\xE5\xB1\x80\xE5\x9F\x9F\xE7\xBD\x91" || kw == "\xE5\xA4\x96\xE6\x8E\xA5" ||
            kw == "\xE5\xA4\x96\xE6\x8E\xA5\xE8\xAE\xBE\xE5\xA4\x87" || kw == "\xE4\xBB\xA3\xE7\x90\x86\xE5\xAE\xA2\xE6\x88\xB7\xE7\xAB\xAF") {
            return true;
        }
    } else {
        if (low == "local" || low == "localhost" || kw == "\xE6\x9C\xAC\xE6\x9C\xBA") {
            return true;
        }
    }

    if (!dev.hostname.empty() && ContainsIgnoreCase(dev.hostname, kw)) return true;
    if (!dev.mac.empty() && ContainsIgnoreCase(dev.mac, kw)) return true;
    if (!dev.vendor.empty() && ContainsIgnoreCase(dev.vendor, kw)) return true;
    if (!dev.adapterName.empty() && ContainsIgnoreCase(dev.adapterName, kw)) return true;
    return false;
}

LanDeviceService::KeywordClientMatch LanDeviceService::ExpandKeywordForClients(std::string_view keyword) {
    KeywordClientMatch res;
    std::string kw = TrimAscii(keyword);
    if (kw.empty()) return res;

    std::string low = ToLowerAscii(kw);
    if (low == "hotspot" || low == "ics" || kw == "\xE7\x83\xAD\xE7\x82\xB9" || kw == "\xE7\xA7\xBB\xE5\x8A\xA8\xE7\x83\xAD\xE7\x82\xB9") {
        res.matchAllHotspot = true;
    }
    if (low == "lan" || low == "remote" || kw == "\xE5\xB1\x80\xE5\x9F\x9F\xE7\xBD\x91" || kw == "\xE5\xA4\x96\xE6\x8E\xA5" || kw == "\xE5\xA4\x96\xE6\x8E\xA5\xE8\xAE\xBE\xE5\xA4\x87") {
        res.matchAllRemote = true;
    }

    auto st = GetState();
    std::lock_guard<std::mutex> lock(st->dataMutex);
    for (const auto& [ip, dev] : st->arpDevices) {
        bool hit = false;
        if (res.matchAllHotspot && dev.kind == ClientKind::Hotspot) hit = true;
        else if (res.matchAllRemote && dev.kind != ClientKind::Local) hit = true;
        else {
            if (!dev.mac.empty() && ContainsIgnoreCase(dev.mac, kw)) hit = true;
            else if (!dev.vendor.empty() && ContainsIgnoreCase(dev.vendor, kw)) hit = true;
            else if (!dev.adapterName.empty() && ContainsIgnoreCase(dev.adapterName, kw)) hit = true;
            else {
                auto hIt = st->hostCache.find(ip);
                if (hIt != st->hostCache.end() && !hIt->second.hostname.empty() &&
                    ContainsIgnoreCase(hIt->second.hostname, kw)) {
                    hit = true;
                }
            }
        }
        if (hit) res.matchedIps.push_back(ip);
    }
    return res;
}

std::string LanDeviceService::BuildRemoteProcessTag(std::string_view rawIp, ClientKind kind) {
    std::string ip = NormalizeIp(rawIp);
    if (ip.empty()) return "<system/unknown>";
    if (kind == ClientKind::Hotspot) return "[Hotspot] " + ip;
    if (kind == ClientKind::Lan) return "[LAN] " + ip;
    return "<system/unknown>";
}

bool LanDeviceService::IsRemoteProcessTag(std::string_view process) {
    return process.rfind("[Hotspot] ", 0) == 0 || process.rfind("[LAN] ", 0) == 0;
}

std::string LanDeviceService::ExtractIpFromRemoteProcessTag(std::string_view process) {
    if (process.rfind("[Hotspot] ", 0) == 0) return std::string(process.substr(10));
    if (process.rfind("[LAN] ", 0) == 0) return std::string(process.substr(6));
    return {};
}

} // namespace tl
