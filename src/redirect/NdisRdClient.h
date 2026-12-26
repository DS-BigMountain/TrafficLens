#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <winsvc.h>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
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

struct Ipv6FragHdr {
    uint8_t  nextHdr;
    uint8_t  reserved;
    uint16_t fragOffFlags; // network byte order: 13-bit offset << 3 | 2-bit res | 1-bit M
    uint32_t identification;
};

struct Icmpv6PtbHdr {
    uint8_t  type;     // 2 = Packet Too Big
    uint8_t  code;     // 0
    uint16_t checksum; // network byte order
    uint32_t mtu;      // network byte order
};

#pragma warning(pop)
#pragma pack(pop)

static_assert(sizeof(EthHdr) == 14, "Ethernet header size mismatch");
static_assert(sizeof(Ipv4Hdr) == 20, "IPv4 header size mismatch");
static_assert(sizeof(Ipv6Hdr) == 40, "IPv6 header size mismatch");
static_assert(sizeof(TcpHdr) == 20, "TCP header size mismatch");
static_assert(sizeof(UdpHdr) == 8, "UDP header size mismatch");
static_assert(sizeof(Ipv6FragHdr) == 8, "IPv6 fragment header size mismatch");
static_assert(sizeof(Icmpv6PtbHdr) == 8, "ICMPv6 PTB header size mismatch");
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

inline void RecalcIcmpv6Checksum(const Ipv6Hdr* ip6, uint8_t* icmp, size_t icmpLen) noexcept {
    reinterpret_cast<Icmpv6PtbHdr*>(icmp)->checksum = 0;
    uint8_t pseudo[40]{};
    std::memcpy(pseudo, ip6->srcAddr, 16);
    std::memcpy(pseudo + 16, ip6->dstAddr, 16);
    uint32_t lenBe = htonl(static_cast<uint32_t>(icmpLen));
    std::memcpy(pseudo + 32, &lenBe, 4);
    pseudo[39] = IPPROTO_ICMPV6;
    uint32_t sum = ChecksumAccumulate(pseudo, sizeof(pseudo)) + ChecksumAccumulate(icmp, icmpLen);
    reinterpret_cast<Icmpv6PtbHdr*>(icmp)->checksum = ChecksumFoldNetOrder(sum);
}

struct DriverServiceInfo {
    bool installed = false;
    bool running = false;
    bool accessDenied = false;
    DWORD serviceState = 0;
    DWORD startType = 0;
    ULONG versionRaw = 0;
    std::string versionText;
    std::string detail;
};

// =========================================================================
// 线程安全原生 \\.\NDISRD 设备客户端
// =========================================================================
class NdisRdClient {
public:
    NdisRdClient() = default;
    ~NdisRdClient() { Close(); }

    NdisRdClient(const NdisRdClient&) = delete;
    NdisRdClient& operator=(const NdisRdClient&) = delete;

    static std::string FormatDriverVersion(ULONG rawVer) {
        if (rawVer == 0 || rawVer == 0xFFFFFFFFu) return {};
        // Windows Packet Filter (ndisrd) 常见版本编码：0x00030602 -> 3.6.2 或 0x00003600 -> 3.6.0
        uint32_t hi16 = (rawVer >> 16) & 0xFFFFu;
        uint32_t b1 = (rawVer >> 8) & 0xFFu;
        uint32_t b0 = rawVer & 0xFFu;
        char buf[48]{};
        if (hi16 >= 1 && hi16 <= 99) {
            std::snprintf(buf, sizeof(buf), "%u.%u.%u", hi16, b1, b0);
            return buf;
        }
        std::snprintf(buf, sizeof(buf), "0x%08lX", static_cast<unsigned long>(rawVer));
        return buf;
    }

    static DriverServiceInfo QueryDriverServiceStatus() {
        DriverServiceInfo info{};

        // 1. 直接尝试打开 \\.\NDISRD 设备并读取驱动版本
        HANDLE hDev = CreateFileW(L"\\\\.\\NDISRD", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        if (hDev != INVALID_HANDLE_VALUE) {
            info.installed = true;
            info.running = true;
            info.serviceState = SERVICE_RUNNING;

            ULONG ver = 0xFFFFFFFFu;
            DWORD bytesRet = 0;
            HANDLE evt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (evt) {
                OVERLAPPED ov{};
                ov.hEvent = evt;
                BOOL ok = ::DeviceIoControl(hDev, kIoctlGetVersion, &ver, sizeof(ver), &ver, sizeof(ver), &bytesRet, &ov);
                if (!ok && GetLastError() == ERROR_IO_PENDING) {
                    ok = ::GetOverlappedResult(hDev, &ov, &bytesRet, TRUE);
                }
                if (ok && ver != 0xFFFFFFFFu) {
                    info.versionRaw = ver;
                    info.versionText = FormatDriverVersion(ver);
                }
                CloseHandle(evt);
            }
            CloseHandle(hDev);
        } else {
            DWORD openErr = GetLastError();
            if (openErr == ERROR_ACCESS_DENIED) {
                info.installed = true;
                info.accessDenied = true;
            }
        }

        // 2. 通过服务控制管理器（SCM）精确查询 NDISRD 服务安装与运行态
        SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (hScm) {
            SC_HANDLE hSvc = OpenServiceW(hScm, L"NDISRD", SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
            if (!hSvc) {
                hSvc = OpenServiceW(hScm, L"NDISRD", SERVICE_QUERY_STATUS);
            }
            if (hSvc) {
                info.installed = true;
                SERVICE_STATUS_PROCESS ssp{};
                DWORD needed = 0;
                if (QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO,
                        reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
                    info.serviceState = ssp.dwCurrentState;
                    if (ssp.dwCurrentState == SERVICE_RUNNING) {
                        info.running = true;
                    } else if (ssp.dwCurrentState == SERVICE_STOPPED) {
                        info.running = false;
                        info.detail = "NDISRD service is stopped";
                    } else if (ssp.dwCurrentState == SERVICE_START_PENDING) {
                        info.detail = "NDISRD service is starting";
                    } else if (ssp.dwCurrentState == SERVICE_STOP_PENDING) {
                        info.running = false;
                        info.detail = "NDISRD service is stopping";
                    } else {
                        info.detail = "NDISRD service state=" + std::to_string(ssp.dwCurrentState);
                    }
                }

                DWORD cfgNeeded = 0;
                QueryServiceConfigW(hSvc, nullptr, 0, &cfgNeeded);
                if (cfgNeeded > 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                    std::vector<uint8_t> cfgBuf(cfgNeeded);
                    auto* qsc = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfgBuf.data());
                    if (QueryServiceConfigW(hSvc, qsc, cfgNeeded, &cfgNeeded)) {
                        info.startType = qsc->dwStartType;
                        if (!info.running && qsc->dwStartType == SERVICE_DISABLED) {
                            info.detail = "NDISRD service is disabled";
                        }
                    }
                }
                CloseServiceHandle(hSvc);
            } else {
                DWORD svcErr = GetLastError();
                if (svcErr == ERROR_ACCESS_DENIED) {
                    info.installed = true;
                    info.accessDenied = true;
                }
            }
            CloseServiceHandle(hScm);
        }

        // 3. 注册表兜底探测（识别已写入注册表但服务未注册/异常的情况）
        if (!info.installed) {
            HKEY hKey = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\NDISRD", 0, KEY_QUERY_VALUE, &hKey) == ERROR_SUCCESS) {
                RegCloseKey(hKey);
                info.installed = true;
                info.running = false;
                if (info.detail.empty()) {
                    info.detail = "NDISRD registry entry present but service is unavailable";
                }
            } else {
                info.detail = "NDISRD driver is not installed";
            }
        } else if (info.accessDenied && info.detail.empty()) {
            info.detail = "Administrator privilege required to access NDISRD";
        } else if (info.running && info.detail.empty()) {
            info.detail = info.versionText.empty() ? "Running" : ("Running (" + info.versionText + ")");
        }
        return info;
    }

    static bool StartDriverService(std::string& outDetail) {
        SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!hScm) {
            outDetail = "OpenSCManager failed (" + std::to_string(GetLastError()) + ")";
            return false;
        }

        SC_HANDLE hSvc = OpenServiceW(hScm, L"NDISRD", SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | SERVICE_START | SERVICE_CHANGE_CONFIG);
        if (!hSvc) {
            hSvc = OpenServiceW(hScm, L"NDISRD", SERVICE_QUERY_STATUS | SERVICE_START);
        }
        if (!hSvc) {
            DWORD err = GetLastError();
            CloseServiceHandle(hScm);
            outDetail = (err == ERROR_SERVICE_DOES_NOT_EXIST)
                ? "NDISRD service does not exist"
                : ("OpenService(NDISRD) failed (" + std::to_string(err) + ")");
            return false;
        }

        // 若服务处于禁用态，先切换为按需启动
        DWORD cfgNeeded = 0;
        QueryServiceConfigW(hSvc, nullptr, 0, &cfgNeeded);
        if (cfgNeeded > 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
            std::vector<uint8_t> cfgBuf(cfgNeeded);
            auto* qsc = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfgBuf.data());
            if (QueryServiceConfigW(hSvc, qsc, cfgNeeded, &cfgNeeded) && qsc->dwStartType == SERVICE_DISABLED) {
                ChangeServiceConfigW(hSvc, SERVICE_NO_CHANGE, SERVICE_DEMAND_START, SERVICE_NO_CHANGE,
                    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
            }
        }

        SERVICE_STATUS_PROCESS ssp{};
        DWORD needed = 0;
        if (QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed) &&
            ssp.dwCurrentState == SERVICE_RUNNING) {
            CloseServiceHandle(hSvc);
            CloseServiceHandle(hScm);
            outDetail = "NDISRD service is already running";
            return true;
        }

        BOOL started = StartServiceW(hSvc, 0, nullptr);
        DWORD startErr = started ? ERROR_SUCCESS : GetLastError();
        if (!started && startErr != ERROR_SERVICE_ALREADY_RUNNING) {
            CloseServiceHandle(hSvc);
            CloseServiceHandle(hScm);
            outDetail = "StartService(NDISRD) failed (" + std::to_string(startErr) + ")";
            return false;
        }

        bool isRunning = false;
        if (QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed) &&
            ssp.dwCurrentState == SERVICE_RUNNING) {
            isRunning = true;
        }
        for (int i = 0; i < 35 && !isRunning; ++i) {
            Sleep(150);
            if (!QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
                break;
            }
            if (ssp.dwCurrentState == SERVICE_RUNNING) {
                isRunning = true;
                break;
            }
            if (ssp.dwCurrentState == SERVICE_STOPPED) {
                break;
            }
        }

        CloseServiceHandle(hSvc);
        CloseServiceHandle(hScm);

        if (isRunning) {
            outDetail = "NDISRD service started";
            return true;
        }
        outDetail = "Timed out waiting for NDISRD service to reach RUNNING state";
        return false;
    }

    // 探测系统是否已安装 Windows Packet Filter 驱动（标准用户与管理员权限下均准确判定）
    static bool IsDriverInstalled() {
        return QueryDriverServiceStatus().installed;
    }

    bool Open(DWORD* outLastError = nullptr) {
        Close();
        HANDLE h = CreateFileW(L"\\\\.\\NDISRD", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            if (outLastError) *outLastError = GetLastError();
            return false;
        }
        hDevice_.store(h, std::memory_order_release);
        return true;
    }

    void Close() {
        HANDLE h = hDevice_.exchange(INVALID_HANDLE_VALUE, std::memory_order_acq_rel);
        if (h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
        }
    }

    bool IsOpen() const { return hDevice_.load(std::memory_order_acquire) != INVALID_HANDLE_VALUE; }

    // 崩溃兜底专用：不加锁、不分配堆内存、不关闭句柄，仅在句柄有效时紧急清空过滤表并恢复适配器模式
    void EmergencyResetNoLock(const HANDLE* adapterHandles, size_t count) const noexcept {
        HANDLE h = hDevice_.load(std::memory_order_acquire);
        if (h == INVALID_HANDLE_VALUE) return;
        HANDLE evt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        auto rawIoctl = [&](DWORD code, void* inBuf, DWORD inSize) {
            DWORD bytesRet = 0;
            OVERLAPPED ov{};
            if (evt) {
                ResetEvent(evt);
                ov.hEvent = evt;
            }
            BOOL ok = ::DeviceIoControl(h, code, inBuf, inSize, nullptr, 0, &bytesRet, evt ? &ov : nullptr);
            if (!ok && evt && GetLastError() == ERROR_IO_PENDING) {
                if (WaitForSingleObject(evt, 300) == WAIT_OBJECT_0) {
                    ::GetOverlappedResult(h, &ov, &bytesRet, FALSE);
                } else {
                    ::CancelIoEx(h, &ov);
                    ::GetOverlappedResult(h, &ov, &bytesRet, TRUE);
                }
            }
        };
        rawIoctl(kIoctlResetPacketFilters, nullptr, 0);
        if (adapterHandles) {
            for (size_t i = 0; i < count; ++i) {
                if (!adapterHandles[i]) continue;
                AdapterMode m{ adapterHandles[i], 0 };
                rawIoctl(kIoctlSetAdapterMode, &m, sizeof(m));
            }
        }
        if (evt) CloseHandle(evt);
    }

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
        HANDLE h = hDevice_.load(std::memory_order_acquire);
        if (h == INVALID_HANDLE_VALUE) {
            SetLastError(ERROR_INVALID_HANDLE);
            return false;
        }
        thread_local ThreadLocalEvent tlsEvt;
        if (!tlsEvt.h) return false;
        ResetEvent(tlsEvt.h);
        OVERLAPPED ov{};
        ov.hEvent = tlsEvt.h;
        BOOL ok = ::DeviceIoControl(h, code, inBuf, inSize, outBuf, outSize, &bytesRet, &ov);
        if (ok) return true;
        if (GetLastError() != ERROR_IO_PENDING) return false;
        return ::GetOverlappedResult(h, &ov, &bytesRet, TRUE) != FALSE;
    }

    std::atomic<HANDLE> hDevice_{ INVALID_HANDLE_VALUE };
};

} // namespace ndisrd

} // namespace tl
