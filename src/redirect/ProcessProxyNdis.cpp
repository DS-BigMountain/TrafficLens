#include "ProcessProxyEngine.h"
#include "PacketUtils.h"
#include "../core/Logger.h"
#include <iphlpapi.h>
#include <netfw.h>
#include <algorithm>
#include <cstring>

namespace tl {

namespace {

constexpr const wchar_t* kFirewallRuleName = L"TrafficLens Process Proxy Local Relay";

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

template <typename Fn>
void WithFirewallRules(Fn&& fn) {
    HRESULT hrInit = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool needUninit = SUCCEEDED(hrInit);

    INetFwPolicy2* policy = nullptr;
    if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER,
            __uuidof(INetFwPolicy2), reinterpret_cast<void**>(&policy))) && policy) {
        INetFwRules* rules = nullptr;
        if (SUCCEEDED(policy->get_Rules(&rules)) && rules) {
            fn(rules);
            rules->Release();
        }
        policy->Release();
    }

    if (needUninit) CoUninitialize();
}

} // namespace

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

void ProcessProxyEngine::PushStaticFilterTableNow() {
    if (!ndis_.IsOpen() || stopRequested_.load(std::memory_order_acquire)) return;
    bool bypassLan = true;
    {
        std::lock_guard<std::mutex> lock(configMutex_);
        bypassLan = config_.bypassLan;
    }
    uint16_t portV4 = tcpRelayPortV4_.load(std::memory_order_acquire);
    uint16_t portV6 = tcpRelayPortV6_.load(std::memory_order_acquire);
    bool forcePassAll = failOpenActive_.load(std::memory_order_acquire);
    auto filters = BuildStaticFilterTable(portV4, portV6, bypassLan, forcePassAll);

    bool isPassAllMode = forcePassAll || !hasCompiledRules_.load(std::memory_order_acquire);
    size_t minimalPassAllCount = 1u + (portV4 > 0 ? 1u : 0u) + (portV6 > 0 ? 1u : 0u);
    passAllFilterPendingShrink_.store(isPassAllMode && filters.size() > minimalPassAllCount, std::memory_order_release);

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

    auto addTcpSrcPortRedirectRule = [&](bool isIpv6, uint16_t port) {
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

    if (forcePassAll || !hasCompiledRules_.load(std::memory_order_acquire)) {
        addTcpSrcPortRedirectRule(false, portV4);
        if (portV6 > 0) addTcpSrcPortRedirectRule(true, portV6);

        std::vector<std::pair<bool, uint16_t>> activeNatPorts;
        bool overflow = false;
        {
            std::shared_lock<std::shared_mutex> natLock(tcpNatMutex_);
            if (!tcpNatMap_.empty()) {
                std::unordered_set<uint32_t> seen;
                seen.reserve(std::min<size_t>(tcpNatMap_.size(), 64));
                for (const auto& [k, _] : tcpNatMap_) {
                    uint32_t packed = MakeAfPortKey(k.isIpv6, k.localPort);
                    if (seen.insert(packed).second) {
                        if (activeNatPorts.size() >= 64) {
                            overflow = true;
                            break;
                        }
                        activeNatPorts.emplace_back(k.isIpv6, k.localPort);
                    }
                }
            }
        }
        if (overflow) {
            addRedirectProto(false, IPPROTO_TCP);
            if (portV6 > 0) addRedirectProto(true, IPPROTO_TCP);
        } else {
            for (const auto& [isV6, cPort] : activeNatPorts) {
                addTcpSrcPortRedirectRule(isV6, cPort);
            }
        }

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

    addTcpSrcPortRedirectRule(false, portV4);
    if (portV6 > 0) addTcpSrcPortRedirectRule(true, portV6);

    size_t addedCustom = 0;
    for (const auto& cidrStr : customCidrs) {
        if (addedCustom >= 64) break;
        pkt::ParsedCidrSubnet parsed{};
        if (!pkt::ParseCidrString(cidrStr, parsed)) continue;
        if (!parsed.isIpv6) {
            addPassSubnetV4(parsed.ip4HostOrder, parsed.mask4HostOrder);
        } else {
            addPassSubnetV6Full(parsed.ip6, parsed.mask6);
        }
        ++addedCustom;
    }

    addDnsDstPortRule(false, IPPROTO_UDP);
    addDnsDstPortRule(false, IPPROTO_TCP);
    addDnsDstPortRule(true, IPPROTO_UDP);
    addDnsDstPortRule(true, IPPROTO_TCP);

    if (bypassLan) {
        addPassSubnetV4(0x00000000u, 0xFF000000u);
        addPassSubnetV4(0x0A000000u, 0xFF000000u);
        addPassSubnetV4(0x64400000u, 0xFFC00000u);
        addPassSubnetV4(0x7F000000u, 0xFF000000u);
        addPassSubnetV4(0xA9FE0000u, 0xFFFF0000u);
        addPassSubnetV4(0xAC100000u, 0xFFF00000u);
        addPassSubnetV4(0xC0A80000u, 0xFFFF0000u);
        addPassSubnetV4(0xE0000000u, 0xE0000000u);

        addPassSubnetV6Prefix16(0xFC, 0x00, 0xFE, 0x00);
        addPassSubnetV6Prefix16(0xFE, 0x80, 0xFF, 0xC0);
        addPassSubnetV6Prefix16(0xFF, 0x00, 0xFF, 0x00);
        std::array<uint8_t, 16> allOnes{};
        allOnes.fill(0xFF);
        std::array<uint8_t, 16> v6Zero{}, v6Loop{};
        v6Loop[15] = 1;
        addPassSubnetV6Full(v6Zero, allOnes);
        addPassSubnetV6Full(v6Loop, allOnes);
    }

    addRedirectProto(false, IPPROTO_TCP);
    addRedirectProto(false, IPPROTO_UDP);
    addRedirectProto(true, IPPROTO_TCP);
    addRedirectProto(true, IPPROTO_UDP);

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

    std::lock_guard<std::mutex> fwLock(firewallMutex_);
    WithFirewallRules([&](INetFwRules* rules) {
        BSTR bName = SysAllocString(kFirewallRuleName);
        rules->Remove(bName);

        INetFwRule* rule = nullptr;
        if (SUCCEEDED(CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER,
                __uuidof(INetFwRule), reinterpret_cast<void**>(&rule))) && rule) {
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
                firewallRuleInstalled_.store(true, std::memory_order_release);
            }
            SysFreeString(bApp);
            SysFreeString(bPorts);
            rule->Release();
        }
        SysFreeString(bName);
    });
}

void ProcessProxyEngine::RemoveScopedFirewallRule(bool forceRemove) {
    bool wasInstalled = firewallRuleInstalled_.exchange(false, std::memory_order_acq_rel);
    if (!forceRemove && !wasInstalled) return;

    std::lock_guard<std::mutex> fwLock(firewallMutex_);
    WithFirewallRules([](INetFwRules* rules) {
        BSTR bName = SysAllocString(kFirewallRuleName);
        rules->Remove(bName);
        SysFreeString(bName);
    });
}

bool ProcessProxyEngine::BindPhysicalAdaptersLocked(std::string& outBoundNamesSummary) {
    outBoundNamesSummary.clear();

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
    tcpPortRefV4_.fill(0);
    tcpPortRefV6_.fill(0);
    udpPortRefV4_.fill(0);
    udpPortRefV6_.fill(0);
    {
        std::lock_guard<std::mutex> ul(udpMutex_);
        udpPortGrace_.clear();
    }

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
        for (int b = 0; b < 6; ++b) {
            if (adpList.currentAddress[i][b] != 0) {
                macNonZero = true;
                break;
            }
        }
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

        if (!outBoundNamesSummary.empty()) outBoundNamesSummary += ", ";
        outBoundNamesSummary += dispName + "(MTU=" + std::to_string(bound->mtu) + ")";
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

    return true;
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

bool ProcessProxyEngine::ShouldDropFragmentFirstPacket(bool isUdp, bool isIpv6, uint16_t srcPort, uint16_t dstPort) {
    uint32_t pid = LookupSocketPid(isUdp, isIpv6, srcPort);
    PidQuickResult dec = EvaluatePidQuick(pid);
    bool allow = !dec.isProxyCore && dec.matched &&
                 (isUdp ? ((dstPort == 53) ? dec.proxyDns : dec.proxyUdp)
                        : ((dstPort == 53) ? dec.proxyDns : dec.proxyTcp));
    if (!allow || failOpenActive_.load(std::memory_order_acquire)) {
        return false;
    }
    return failPolicy_.load(std::memory_order_acquire) == ProcessProxyFailPolicy::FailClosed;
}

ProcessProxyEngine::FrameAction ProcessProxyEngine::ProcessOutboundFrame(BoundAdapter* adapter, ndisrd::IntermediateBuffer& ibuf) {
    uint8_t* raw = ibuf.buffer;
    pkt::ParsedEthFrame ethFrame{};
    if (!pkt::ParseEthernetHeader(raw, ibuf.length, ethFrame)) {
        return FrameAction::ToAdapter;
    }

    auto* eth = ethFrame.eth;
    uint16_t ethType = ethFrame.etherType;
    size_t l3Off = ethFrame.l3Offset;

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
            uint8_t* l4 = raw + l3Off + ihl;
            size_t l4Len = static_cast<size_t>(totalLen) - ihl;
            if ((ip4->protocol == IPPROTO_UDP && l4Len >= sizeof(ndisrd::UdpHdr)) ||
                (ip4->protocol == IPPROTO_TCP && l4Len >= sizeof(ndisrd::TcpHdr))) {
                bool isUdp = (ip4->protocol == IPPROTO_UDP);
                uint16_t sPort = isUdp ? ntohs(reinterpret_cast<ndisrd::UdpHdr*>(l4)->srcPort)
                                       : ntohs(reinterpret_cast<ndisrd::TcpHdr*>(l4)->srcPort);
                uint16_t dPort = isUdp ? ntohs(reinterpret_cast<ndisrd::UdpHdr*>(l4)->dstPort)
                                       : ntohs(reinterpret_cast<ndisrd::TcpHdr*>(l4)->dstPort);
                if (ShouldDropFragmentFirstPacket(isUdp, false, sPort, dPort)) {
                    if (adapter->droppedFragV4.size() > 128) adapter->droppedFragV4.clear();
                    adapter->droppedFragV4[fkey] = now + std::chrono::seconds(5);
                    return FrameAction::Consumed;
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
            return ProcessOutboundUdpFrame(
                adapter, ibuf, eth, ethFrame.hasInlineVlan, ethFrame.inlineVlanTci,
                false, ip4, nullptr, udp, l4 + sizeof(ndisrd::UdpHdr), udpLen - sizeof(ndisrd::UdpHdr));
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
        bool parsed = pkt::ParseIpv6Transport(
            ip6, raw + l3Off + sizeof(ndisrd::Ipv6Hdr), payloadLen,
            proto, l4, l4Len, &isFrag, &fragOff, &fragId);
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
                if (ShouldDropFragmentFirstPacket(isUdp, true, sPort, dPort)) {
                    if (adapter->droppedFragV6.size() > 128) adapter->droppedFragV6.clear();
                    adapter->droppedFragV6[fkey] = now + std::chrono::seconds(5);
                    return FrameAction::Consumed;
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
            return ProcessOutboundUdpFrame(
                adapter, ibuf, eth, ethFrame.hasInlineVlan, ethFrame.inlineVlanTci,
                true, nullptr, ip6, udp, l4 + sizeof(ndisrd::UdpHdr), udpLen - sizeof(ndisrd::UdpHdr));
        }
        return FrameAction::ToAdapter;
    }

    return FrameAction::ToAdapter;
}

} // namespace tl
