#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace tl {

// Windows Packet Filter (ndisrd.sys / NDISAPI v3.6.x) 原生 64 位 IOCTL ABI 定义（MIT 兼容）
// 通过 DeviceIoControl 直接与系统已安装的 \\.\NDISRD 驱动通信，零外部 DLL 依赖。

namespace ndisrd {

constexpr DWORD kAdapterNameSize = 256;
constexpr DWORD kAdapterListSize = 32;
constexpr DWORD kEtherAddrLen = 6;
constexpr DWORD kMaxEtherFrame = 1514;

// 适配器工作模式标志
constexpr DWORD kFlagSentTunnel = 0x00000001;
constexpr DWORD kFlagRecvTunnel = 0x00000002;
constexpr DWORD kFlagSentListen = 0x00000004;
constexpr DWORD kFlagRecvListen = 0x00000008;
constexpr DWORD kFlagLoopbackFilter = 0x00000020;

// 中间缓冲区方向标志
constexpr DWORD kPacketFlagOnSend = 0x00000001;
constexpr DWORD kPacketFlagOnReceive = 0x00000002;

// 静态过滤表常量
constexpr DWORD kFilterPass = 0x00000001;
constexpr DWORD kFilterDrop = 0x00000002;
constexpr DWORD kFilterRedirect = 0x00000003;

constexpr DWORD kDataLinkLayerValid = 0x00000001;
constexpr DWORD kNetworkLayerValid = 0x00000002;
constexpr DWORD kTransportLayerValid = 0x00000004;

constexpr DWORD kEth8023Selector = 0x00000001;
constexpr DWORD kEth8023Protocol = 0x00000004;

constexpr DWORD kNetSelectorIpv4 = 0x00000001;
constexpr DWORD kNetSelectorIpv6 = 0x00000002;

constexpr DWORD kIpSubnetType = 0x00000001;
constexpr DWORD kIpRangeType = 0x00000002;

constexpr DWORD kIpFilterSrcAddr = 0x00000001;
constexpr DWORD kIpFilterDstAddr = 0x00000002;
constexpr DWORD kIpFilterProtocol = 0x00000004;

constexpr DWORD kTransSelectorTcpUdp = 0x00000001;
constexpr DWORD kTransSelectorIcmp = 0x00000002;

constexpr DWORD kTcpUdpSrcPort = 0x00000001;
constexpr DWORD kTcpUdpDstPort = 0x00000002;
constexpr DWORD kTcpUdpTcpFlags = 0x00000004;

// IOCTL 控制码（严格对齐 Common.h）
constexpr DWORD kFileDeviceNdisrd = 0x00008300;
constexpr DWORD kIoctlBase = 0x830;

constexpr DWORD kIoctlGetVersion          = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 0,  METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlGetTcpipInterfaces  = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 1,  METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlSendPacketToAdapter = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 2,  METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlSendPacketToMstcp   = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 3,  METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlReadPacket          = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 4,  METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlSetAdapterMode      = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 5,  METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlFlushAdapterQueue   = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 6,  METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlSetEvent            = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 7,  METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlSetAdapterEvent     = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 11, METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlSetPacketFilters    = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 14, METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlResetPacketFilters  = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 15, METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlSendPacketsToAdapter = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 20, METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlSendPacketsToMstcp   = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 21, METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlReadPackets          = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 22, METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlSetFilterCacheState   = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 35, METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kIoctlSetFragmentCacheState = CTL_CODE(kFileDeviceNdisrd, kIoctlBase + 36, METHOD_BUFFERED, FILE_ANY_ACCESS);

#pragma pack(push, 1)
#pragma warning(push)
#pragma warning(disable: 4201 4214)

struct TcpAdapterList {
    DWORD          adapterCount;
    unsigned char  adapterNameList[kAdapterListSize][kAdapterNameSize];
    HANDLE         adapterHandle[kAdapterListSize];
    unsigned int   adapterMediumList[kAdapterListSize];
    unsigned char  currentAddress[kAdapterListSize][kEtherAddrLen];
    unsigned short mtu[kAdapterListSize];
};

struct IntermediateBuffer {
    union {
        HANDLE     hAdapter;
        LIST_ENTRY qLink;
    };
    DWORD          deviceFlags;
    DWORD          length;
    DWORD          flags;
    DWORD          tag8021q;
    DWORD          filterId;
    DWORD          reserved[4];
    unsigned char  buffer[kMaxEtherFrame];
};

struct EthPacketRef {
    IntermediateBuffer* buffer;
};

struct EthRequest {
    HANDLE       hAdapterHandle;
    EthPacketRef ethPacket;
};

template <size_t N>
struct EthMultiRequest {
    HANDLE       hAdapterHandle;
    unsigned     packetsNumber;
    unsigned     packetsSuccess;
    EthPacketRef ethPacket[N];
};

struct AdapterMode {
    HANDLE hAdapterHandle;
    DWORD  flags;
};

struct AdapterEvent {
    HANDLE hAdapterHandle;
    HANDLE hEvent;
};

struct Eth8023Filter {
    DWORD          validFields;
    unsigned char  srcAddress[kEtherAddrLen];
    unsigned char  destAddress[kEtherAddrLen];
    unsigned short protocol;
    unsigned short padding;
};

struct IpSubnetV4 {
    DWORD ip;     // network byte order
    DWORD ipMask; // network byte order
};

struct IpRangeV4 {
    DWORD startIp;
    DWORD endIp;
};

struct IpAddressV4 {
    DWORD addressType;
    union {
        IpSubnetV4 ipSubnet;
        IpRangeV4  ipRange;
    };
};

struct IpV4Filter {
    DWORD         validFields;
    IpAddressV4   srcAddress;
    IpAddressV4   destAddress;
    unsigned char protocol;
    unsigned char padding[3];
};

struct IpSubnetV6 {
    IN6_ADDR ip;
    IN6_ADDR ipMask;
};

struct IpRangeV6 {
    IN6_ADDR startIp;
    IN6_ADDR endIp;
};

struct IpAddressV6 {
    DWORD addressType;
    union {
        IpSubnetV6 ipSubnet;
        IpRangeV6  ipRange;
    };
};

struct IpV6Filter {
    DWORD         validFields;
    IpAddressV6   srcAddress;
    IpAddressV6   destAddress;
    unsigned char protocol;
    unsigned char padding[3];
};

struct PortRange {
    unsigned short startRange; // host byte order
    unsigned short endRange;   // host byte order
};

struct TcpUdpFilter {
    DWORD         validFields;
    PortRange     sourcePort;
    PortRange     destPort;
    unsigned char tcpFlags;
    unsigned char padding[3];
};

struct ByteRange {
    unsigned char startRange;
    unsigned char endRange;
};

struct IcmpFilter {
    DWORD     validFields;
    ByteRange typeRange;
    ByteRange codeRange;
};

struct DataLinkLayerFilter {
    DWORD unionSelector;
    union {
        Eth8023Filter eth8023Filter;
    };
};

struct NetworkLayerFilter {
    DWORD unionSelector;
    union {
        IpV4Filter ipv4;
        IpV6Filter ipv6;
    };
};

struct TransportLayerFilter {
    DWORD unionSelector;
    union {
        TcpUdpFilter tcpUdp;
        IcmpFilter   icmp;
    };
};

struct StaticFilter {
    ULARGE_INTEGER       adapter;
    DWORD                directionFlags;
    DWORD                filterAction;
    DWORD                validFields;
    DWORD                lastReset;
    ULARGE_INTEGER       packetsIn;
    ULARGE_INTEGER       bytesIn;
    ULARGE_INTEGER       packetsOut;
    ULARGE_INTEGER       bytesOut;
    DataLinkLayerFilter  dataLinkFilter;
    NetworkLayerFilter   networkFilter;
    TransportLayerFilter transportFilter;
};

struct StaticFilterTableHeader {
    DWORD tableSize;
    DWORD padding;
};

// 二层与三/四层原始报文头定义（严格对齐标准网络协议字节布局）
struct EthHdr {
    uint8_t  dstMac[6];
    uint8_t  srcMac[6];
    uint16_t etherType; // network byte order
};

struct Ipv4Hdr {
    uint8_t  ihl : 4;
    uint8_t  version : 4;
    uint8_t  tos;
    uint16_t totalLength; // network byte order
    uint16_t id;
    uint16_t fragOff;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t srcAddr; // network byte order
    uint32_t dstAddr; // network byte order
};

struct Ipv6Hdr {
    uint8_t  tc0 : 4;
    uint8_t  version : 4;
    uint8_t  fl0 : 4;
    uint8_t  tc1 : 4;
    uint16_t fl1;
    uint16_t payloadLength; // network byte order
    uint8_t  nextHdr;
    uint8_t  hopLimit;
    uint8_t  srcAddr[16];
    uint8_t  dstAddr[16];
};

struct TcpHdr {
    uint16_t srcPort; // network byte order
    uint16_t dstPort; // network byte order
    uint32_t seqNum;
    uint32_t ackNum;
    uint16_t reserved1 : 4;
    uint16_t dataOffset : 4;
    uint16_t fin : 1;
    uint16_t syn : 1;
    uint16_t rst : 1;
    uint16_t psh : 1;
    uint16_t ack : 1;
    uint16_t urg : 1;
    uint16_t reserved2 : 2;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgPtr;
};

struct UdpHdr {
    uint16_t srcPort;  // network byte order
    uint16_t dstPort;  // network byte order
    uint16_t length;   // network byte order
    uint16_t checksum; // network byte order
};

#pragma warning(pop)
#pragma pack(pop)

static_assert(sizeof(EthHdr) == 14, "Ethernet header size mismatch");
static_assert(sizeof(Ipv4Hdr) == 20, "IPv4 header size mismatch");
static_assert(sizeof(Ipv6Hdr) == 40, "IPv6 header size mismatch");
static_assert(sizeof(TcpHdr) == 20, "TCP header size mismatch");
static_assert(sizeof(UdpHdr) == 8, "UDP header size mismatch");
static_assert(offsetof(IntermediateBuffer, buffer) == 16 + 36, "INTERMEDIATE_BUFFER x64 ABI mismatch");

// =========================================================================
// RFC 1071 高速软件校验和原语（64 位字宽累加折叠，确保反射入站与 UDP 注入零开销）
// =========================================================================
inline uint32_t ChecksumAccumulate(const uint8_t* data, size_t len) noexcept {
    // 利用 1 的补码端回进位性质，直接按小端 32/64 位并行累加后一次性字节交换
    uint64_t sum = 0;
    size_t i = 0;
    while (i + 8 <= len) {
        uint64_t w = 0;
        std::memcpy(&w, data + i, 8);
        sum += (w & 0xFFFFFFFFULL);
        sum += (w >> 32);
        i += 8;
    }
    while (i + 2 <= len) {
        uint16_t w = 0;
        std::memcpy(&w, data + i, 2);
        sum += w;
        i += 2;
    }
    if (i < len) {
        sum += static_cast<uint64_t>(data[i]);
    }
    while (sum >> 32) {
        sum = (sum & 0xFFFFFFFFULL) + (sum >> 32);
    }
    uint32_t s32 = static_cast<uint32_t>(sum);
    s32 = (s32 & 0xFFFFu) + (s32 >> 16);
    s32 = (s32 & 0xFFFFu) + (s32 >> 16);
    // 将小端累加和转换为网络大端字序供统一折叠
    uint16_t lo = static_cast<uint16_t>(s32 & 0xFFFFu);
    return static_cast<uint32_t>(static_cast<uint16_t>((lo << 8) | (lo >> 8)));
}

inline uint16_t ChecksumFoldNetOrder(uint32_t sum) noexcept {
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    uint16_t csum = static_cast<uint16_t>(~sum);
    return htons(csum);
}

inline void RecalcIpv4Checksum(Ipv4Hdr* ip) noexcept {
    ip->checksum = 0;
    size_t ihlBytes = static_cast<size_t>(ip->ihl) * 4;
    uint32_t sum = ChecksumAccumulate(reinterpret_cast<const uint8_t*>(ip), ihlBytes);
    ip->checksum = ChecksumFoldNetOrder(sum);
}

inline void RecalcTcpUdpChecksumV4(const Ipv4Hdr* ip, uint8_t* l4, size_t l4Len, bool isUdp) noexcept {
    if (isUdp) {
        reinterpret_cast<UdpHdr*>(l4)->checksum = 0;
    } else {
        reinterpret_cast<TcpHdr*>(l4)->checksum = 0;
    }

    uint8_t pseudo[12]{};
    std::memcpy(pseudo, &ip->srcAddr, 4);
    std::memcpy(pseudo + 4, &ip->dstAddr, 4);
    pseudo[8] = 0;
    pseudo[9] = ip->protocol;
    pseudo[10] = static_cast<uint8_t>((l4Len >> 8) & 0xFF);
    pseudo[11] = static_cast<uint8_t>(l4Len & 0xFF);

    uint32_t sum = ChecksumAccumulate(pseudo, sizeof(pseudo)) + ChecksumAccumulate(l4, l4Len);
    uint16_t csum = ChecksumFoldNetOrder(sum);
    if (isUdp) {
        reinterpret_cast<UdpHdr*>(l4)->checksum = (csum == 0) ? 0xFFFF : csum;
    } else {
        reinterpret_cast<TcpHdr*>(l4)->checksum = csum;
    }
}

inline void RecalcTcpUdpChecksumV6(const Ipv6Hdr* ip6, uint8_t* l4, size_t l4Len, uint8_t proto, bool isUdp) noexcept {
    if (isUdp) {
        reinterpret_cast<UdpHdr*>(l4)->checksum = 0;
    } else {
        reinterpret_cast<TcpHdr*>(l4)->checksum = 0;
    }

    uint8_t pseudo[40]{};
    std::memcpy(pseudo, ip6->srcAddr, 16);
    std::memcpy(pseudo + 16, ip6->dstAddr, 16);
    uint32_t lenBe = htonl(static_cast<uint32_t>(l4Len));
    std::memcpy(pseudo + 32, &lenBe, 4);
    pseudo[39] = proto;

    uint32_t sum = ChecksumAccumulate(pseudo, sizeof(pseudo)) + ChecksumAccumulate(l4, l4Len);
    uint16_t csum = ChecksumFoldNetOrder(sum);
    if (isUdp) {
        reinterpret_cast<UdpHdr*>(l4)->checksum = (csum == 0) ? 0xFFFF : csum;
    } else {
        reinterpret_cast<TcpHdr*>(l4)->checksum = csum;
    }
}

// =========================================================================
// 线程安全原生 \\.\NDISRD 设备客户端
// =========================================================================
class NdisRdClient {
public:
    NdisRdClient() = default;
    ~NdisRdClient() { Close(); }

    NdisRdClient(const NdisRdClient&) = delete;
    NdisRdClient& operator=(const NdisRdClient&) = delete;

    // 探测系统是否已安装 Windows Packet Filter 驱动（标准用户与管理员权限下均准确判定）
    static bool IsDriverInstalled() {
        HANDLE h = CreateFileW(L"\\\\.\\NDISRD", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
            return true;
        }
        if (GetLastError() == ERROR_ACCESS_DENIED) {
            return true;
        }
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\NDISRD", 0, KEY_QUERY_VALUE, &hKey) == ERROR_SUCCESS) {
            RegCloseKey(hKey);
            return true;
        }
        return false;
    }

    bool Open(DWORD* outLastError = nullptr) {
        Close();
        hDevice_ = CreateFileW(L"\\\\.\\NDISRD", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        if (hDevice_ == INVALID_HANDLE_VALUE) {
            if (outLastError) *outLastError = GetLastError();
            return false;
        }
        return true;
    }

    void Close() {
        if (hDevice_ != INVALID_HANDLE_VALUE) {
            CloseHandle(hDevice_);
            hDevice_ = INVALID_HANDLE_VALUE;
        }
    }

    bool IsOpen() const { return hDevice_ != INVALID_HANDLE_VALUE; }

    ULONG GetVersion() const {
        ULONG ver = 0xFFFFFFFFu;
        DWORD ret = 0;
        IoControlSync(kIoctlGetVersion, &ver, sizeof(ver), &ver, sizeof(ver), ret);
        return ver;
    }

    bool GetTcpipBoundAdaptersInfo(TcpAdapterList& outList) const {
        std::memset(&outList, 0, sizeof(outList));
        DWORD ret = 0;
        return IoControlSync(kIoctlGetTcpipInterfaces, nullptr, 0, &outList, sizeof(outList), ret);
    }

    bool SetAdapterMode(HANDLE hAdapter, DWORD flags) const {
        AdapterMode m{ hAdapter, flags };
        DWORD ret = 0;
        return IoControlSync(kIoctlSetAdapterMode, &m, sizeof(m), nullptr, 0, ret);
    }

    bool SetPacketEvent(HANDLE hAdapter, HANDLE hEvent) const {
        AdapterEvent ev{ hAdapter, hEvent };
        DWORD ret = 0;
        return IoControlSync(kIoctlSetEvent, &ev, sizeof(ev), nullptr, 0, ret);
    }

    bool SetAdapterListChangeEvent(HANDLE hEvent) const {
        HANDLE ev = hEvent;
        DWORD ret = 0;
        return IoControlSync(kIoctlSetAdapterEvent, &ev, sizeof(ev), nullptr, 0, ret);
    }

    bool FlushAdapterPacketQueue(HANDLE hAdapter) const {
        HANDLE adp = hAdapter;
        DWORD ret = 0;
        return IoControlSync(kIoctlFlushAdapterQueue, &adp, sizeof(adp), nullptr, 0, ret);
    }

    bool ResetPacketFilterTable() const {
        DWORD ret = 0;
        return IoControlSync(kIoctlResetPacketFilters, nullptr, 0, nullptr, 0, ret);
    }

    bool SetPacketFilterCacheState(bool enable) const {
        DWORD st = enable ? 1u : 0u;
        DWORD ret = 0;
        return IoControlSync(kIoctlSetFilterCacheState, &st, sizeof(st), nullptr, 0, ret);
    }

    bool SetPacketFragmentCacheState(bool enable) const {
        DWORD st = enable ? 1u : 0u;
        DWORD ret = 0;
        return IoControlSync(kIoctlSetFragmentCacheState, &st, sizeof(st), nullptr, 0, ret);
    }

    bool SetPacketFilterTable(const std::vector<StaticFilter>& filters) const {
        if (filters.empty()) return ResetPacketFilterTable();
        size_t totalBytes = sizeof(StaticFilterTableHeader) + filters.size() * sizeof(StaticFilter);
        std::vector<uint8_t> raw(totalBytes, 0);
        auto* hdr = reinterpret_cast<StaticFilterTableHeader*>(raw.data());
        hdr->tableSize = static_cast<DWORD>(filters.size());
        hdr->padding = 0;
        std::memcpy(raw.data() + sizeof(StaticFilterTableHeader), filters.data(), filters.size() * sizeof(StaticFilter));
        DWORD ret = 0;
        return IoControlSync(kIoctlSetPacketFilters, raw.data(), static_cast<DWORD>(totalBytes), nullptr, 0, ret);
    }

    bool SendPacketToMstcp(HANDLE hAdapter, IntermediateBuffer* pkt) const {
        EthRequest req{ hAdapter, { pkt } };
        DWORD ret = 0;
        return IoControlSync(kIoctlSendPacketToMstcp, &req, sizeof(req), nullptr, 0, ret);
    }

    bool SendPacketToAdapter(HANDLE hAdapter, IntermediateBuffer* pkt) const {
        EthRequest req{ hAdapter, { pkt } };
        DWORD ret = 0;
        return IoControlSync(kIoctlSendPacketToAdapter, &req, sizeof(req), nullptr, 0, ret);
    }

    template <size_t N>
    bool ReadPackets(EthMultiRequest<N>& req) const {
        req.packetsSuccess = 0;
        DWORD bytes = static_cast<DWORD>(offsetof(EthMultiRequest<N>, ethPacket) + req.packetsNumber * sizeof(EthPacketRef));
        DWORD ret = 0;
        if (!IoControlSync(kIoctlReadPackets, &req, bytes, &req, bytes, ret)) {
            req.packetsSuccess = 0;
            return false;
        }
        return true;
    }

    template <size_t N>
    bool SendPacketsToAdapter(EthMultiRequest<N>& req) const {
        if (req.packetsNumber == 0) return true;
        DWORD bytes = static_cast<DWORD>(offsetof(EthMultiRequest<N>, ethPacket) + req.packetsNumber * sizeof(EthPacketRef));
        DWORD ret = 0;
        return IoControlSync(kIoctlSendPacketsToAdapter, &req, bytes, nullptr, 0, ret);
    }

    template <size_t N>
    bool SendPacketsToMstcp(EthMultiRequest<N>& req) const {
        if (req.packetsNumber == 0) return true;
        DWORD bytes = static_cast<DWORD>(offsetof(EthMultiRequest<N>, ethPacket) + req.packetsNumber * sizeof(EthPacketRef));
        DWORD ret = 0;
        return IoControlSync(kIoctlSendPacketsToMstcp, &req, bytes, nullptr, 0, ret);
    }

private:
    struct ThreadLocalEvent {
        HANDLE h = nullptr;
        ThreadLocalEvent() { h = CreateEventW(nullptr, TRUE, FALSE, nullptr); }
        ~ThreadLocalEvent() { if (h) CloseHandle(h); }
    };

    bool IoControlSync(DWORD code, void* inBuf, DWORD inSize, void* outBuf, DWORD outSize, DWORD& bytesRet) const {
        bytesRet = 0;
        if (hDevice_ == INVALID_HANDLE_VALUE) {
            SetLastError(ERROR_INVALID_HANDLE);
            return false;
        }
        thread_local ThreadLocalEvent tlsEvt;
        if (!tlsEvt.h) return false;
        ResetEvent(tlsEvt.h);
        OVERLAPPED ov{};
        ov.hEvent = tlsEvt.h;
        BOOL ok = ::DeviceIoControl(hDevice_, code, inBuf, inSize, outBuf, outSize, &bytesRet, &ov);
        if (ok) return true;
        if (GetLastError() != ERROR_IO_PENDING) return false;
        return ::GetOverlappedResult(hDevice_, &ov, &bytesRet, TRUE) != FALSE;
    }

    HANDLE hDevice_ = INVALID_HANDLE_VALUE;
};

} // namespace ndisrd

} // namespace tl
