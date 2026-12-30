#pragma once

#include "ProcessProxyTypes.h"
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace tl {

enum class ProbeMode : int {
    ProxyOnly = 0,
    EtwOnly = 1,
    Dual = 2
};

enum class ProxyEndpointMode : int {
    AutoNamedPipe = 0,
    ManualTcp = 1
};

enum class ThemeMode : int {
    System = 0,
    Light = 1,
    Dark = 2
};

struct WatchRule {
    std::string id;
    std::string name;
    std::string ipOrCidr;
    std::string portSpec;
    std::string protocol = "ALL";
    std::string processFilter;
    std::string hostFilter;
    std::string excludeProcessFilter;
    std::string excludeHostFilter;
    std::string outboundFilter;
    int64_t dailyQuotaBytes = 0; // 单日流量告警阈值（字节，0=关闭）
    int64_t rateAlertBps = 0;    // 瞬时速率告警阈值（B/s，0=关闭）
    bool enabled = true;
};

struct WindowPlacementConfig {
    bool valid = false;
    int x = 0;
    int y = 0;
    int width = 0;
    int height = 0;
    bool maximized = false;
};

struct AppConfig {
    int schemaVersion = 2;
    std::string language = "zh-CN";
    ThemeMode themeMode = ThemeMode::System;
    int uiScalePercent = 100; // 90, 100, 110, 125
    ProbeMode probeMode = ProbeMode::ProxyOnly;

    static int NormalizeUiScalePercent(int pct) {
        if (pct <= 95) return 90;
        if (pct <= 105) return 100;
        if (pct <= 117) return 110;
        return 125;
    }
    ProxyEndpointMode proxyEndpointMode = ProxyEndpointMode::AutoNamedPipe;
    std::string manualHost = "127.0.0.1";
    int manualPort = 9097;
    std::string manualSecret;
    std::string manualSecretEncPreserved;
    std::string preferredPipeName; // 用户在自动发现多个管道时可选指定
    bool useWebSocketProxy = true;
    double pollIntervalSeconds = 2.0;
    double flushIntervalSeconds = 15.0;
    bool dualDeduplicate = true;
    bool ignoreLanTrafficInEtw = false;
    std::vector<std::string> dualExcludeProcesses;
    bool minimizeToTrayOnClose = true;
    bool autostartEnabled = false;
    bool elevatedAutostart = false;
    bool rememberWindowPlacement = true;
    int preferredRuleKernel = 0; // 0=Clash,1=SingBox,2=Surge,3=V2Ray
    int autoPruneDays = 0;
    bool watchPresetsSeeded = false;
    WindowPlacementConfig windowPlacement;
    std::unordered_map<std::string, std::vector<int>> columnWidths;
    std::vector<WatchRule> watchRules;
    ProcessProxyConfig processProxy;

    static std::vector<std::string> DefaultDualExcludeProcesses() {
        return {
            "mihomo.exe",
            "verge-mihomo.exe",
            "verge-mihomo-alpha.exe",
            "clash-verge.exe",
            "clash-verge-service.exe",
            "clash-meta.exe",
            "clash.exe",
            "sing-box.exe",
            "flclashcore.exe",
            "nyanpasu-service.exe"
        };
    }

    static std::vector<WatchRule> DefaultPresetWatchRules() {
        return {
            { "default-https", "HTTPS (443)",           "", "443",            "TCP", "", "", "", "", "", 0, 0, true  },
            { "default-quic",  "QUIC / HTTP3 (443)",    "", "443",            "UDP", "", "", "", "", "", 0, 0, true  },
            { "default-http",  "HTTP (80)",             "", "80",             "TCP", "", "", "", "", "", 0, 0, true  },
            { "default-dns",   "DNS (53)",              "", "53",             "ALL", "", "", "", "", "", 0, 0, true  },
            { "default-ssh",   "SSH (22)",              "", "22",             "TCP", "", "", "", "", "", 0, 0, false },
            { "default-rdp",   "RDP (3389)",            "", "3389",           "ALL", "", "", "", "", "", 0, 0, false },
            { "default-smb",   "SMB (445)",             "", "445",            "TCP", "", "", "", "", "", 0, 0, false },
            { "default-mail",  "Mail (25/465/587/993)", "", "25,465,587,993", "TCP", "", "", "", "", "", 0, 0, false },
            { "default-db",    "DB (3306/5432/6379)",   "", "3306,5432,6379", "TCP", "", "", "", "", "", 0, 0, false }
        };
    }

    static AppConfig CreateDefaults(const std::string& lang) {
        AppConfig cfg;
        cfg.language = lang;
        cfg.watchPresetsSeeded = true;
        cfg.watchRules = DefaultPresetWatchRules();
        cfg.dualExcludeProcesses = DefaultDualExcludeProcesses();
        return cfg;
    }
};

} // namespace tl
