#pragma once

#include "../common/Types.h"
#include <string>
#include <string_view>
#include <vector>

namespace tl {

enum class ClientKind : int {
    Local = 0,
    Hotspot = 1,
    Lan = 2
};

struct LanDeviceInfo {
    std::string ip;
    ClientKind kind = ClientKind::Local;
    std::string mac;
    std::string vendor;
    std::string hostname;
    std::string adapterName;
    bool arpOnline = false;
};

// 客户端网络拓扑与外接设备识别服务（纯 Win32 iphlpapi/ws2_32，零外部依赖）：
// 1. 周期刷新本机全部网卡单播地址与 Windows 移动热点 / ICS 虚拟子网，精准区分本机、热点客户端与局域网代理客户端；
// 2. 采集 ARP/NDP 邻居表，解析远端客户端 MAC 地址、常见终端厂商 OUI 与接入网卡名称；
// 3. 独立后台线程异步反查远端设备主机名（GetNameInfoW），绝不阻塞探针与界面主线程。
class LanDeviceService {
public:
    static void Start();
    static void Shutdown();

    // 归一化 IP 文本（去除方括号、zone id，并将 ::ffff:x.x.x.x 转换为标准 IPv4）
    static std::string NormalizeIp(std::string_view rawIp);

    // 判断指定来源 IP 属于本机、移动热点设备还是同局域网其他设备
    static ClientKind ClassifyClient(std::string_view rawIp);

    // 查询设备档案（若尚未解析主机名则自动加入异步解析队列）
    static LanDeviceInfo LookupDevice(std::string_view rawIp);

    // 返回当前通过系统邻居表发现的全部活跃热点与局域网设备（含未经过代理的热点在线终端）
    static std::vector<LanDeviceInfo> ListActiveRemoteDevices();

    // 返回当前已通过邻居表发现的热点在线设备数量
    static int CountActiveHotspotDevices();

    // 供 UI 展示的来源客户端摘要（例如 "热点 · 192.168.137.42 (iPhone)" 或 "本机"）
    static std::string FormatClientDisplay(std::string_view rawIp, bool includeMac = false);

    // 供 UI 展示的入站协议与端口标签（例如 "Mixed:7897" / "HTTP:7897" / "TUN"）
    static std::string FormatInboundDisplay(const std::string& inboundType, int inboundPort);

    // 判断关键字是否命中该客户端的任意元信息（IP、主机名、MAC、厂商、网卡、入站类型/端口、热点/局域网标签）
    static bool MatchesClientKeyword(
        std::string_view sourceIp,
        const std::string& inboundType,
        int inboundPort,
        std::string_view keyword);

    // 供数据库查询扩展：将语义关键字（如“热点”、“局域网”、主机名、MAC、厂商）解析为匹配的已知客户端 IP 与过滤模式
    struct KeywordClientMatch {
        bool matchAllRemote = false;   // 搜索“局域网/lan/外接/remote/client”等
        bool matchAllHotspot = false;  // 搜索“热点/hotspot/ics”等
        std::vector<std::string> matchedIps; // 命中主机名/MAC/厂商/网卡名的具体客户端 IP
    };
    static KeywordClientMatch ExpandKeywordForClients(std::string_view keyword);

    // 根据客户端分类为无本机进程名的远端代理连接生成稳定进程标识（语言无关，适合持久化与筛选）
    static std::string BuildRemoteProcessTag(std::string_view rawIp, ClientKind kind);
    static bool IsRemoteProcessTag(std::string_view process);
    static std::string ExtractIpFromRemoteProcessTag(std::string_view process);
};

} // namespace tl
