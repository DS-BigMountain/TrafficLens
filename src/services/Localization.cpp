#include "Localization.h"
#include "../common/Types.h"
#include <windows.h>
#include <unordered_map>

namespace tl {

namespace {

std::string g_currentLang = "zh-CN";

struct LangPair {
    const char* zh;
    const char* en;
};

const std::unordered_map<std::string_view, LangPair>& GetTable() {
    static const std::unordered_map<std::string_view, LangPair> table = {
        { "Nav.Overview", { "概览", "Overview" } },
        { "Nav.Audit", { "审计", "Audit" } },
        { "Nav.Watchlist", { "定向监控", "Watchlist" } },
        { "Nav.Settings", { "设置", "Settings" } },

        { "Toolbar.Range", { "周期", "Range" } },
        { "Toolbar.Range.Today", { "今日", "Today" } },
        { "Toolbar.Range.7d", { "7 天", "7D" } },
        { "Toolbar.Range.30d", { "30 天", "30D" } },
        { "Toolbar.Range.All", { "全部", "All" } },
        { "Toolbar.Refresh", { "刷新", "Refresh" } },
        { "Toolbar.ExportCsv", { "导出 CSV", "Export CSV" } },

        { "Status.Proxy", { "代理", "Proxy" } },
        { "Status.Etw", { "ETW", "ETW" } },
        { "Status.Connected", { "已连接", "Connected" } },
        { "Status.Waiting", { "等待中", "Waiting" } },
        { "Status.Disabled", { "未启用", "Off" } },
        { "Status.Running", { "运行中", "Running" } },
        { "Status.NeedAdmin", { "需管理员", "Admin Req." } },

        { "Kpi.AllTotal", { "全部流量", "All Traffic" } },
        { "Kpi.ProxyTotal", { "代理流量", "Proxy Traffic" } },
        { "Kpi.DirectTotal", { "直连流量", "Direct Traffic" } },
        { "Kpi.SystemTotal", { "系统 ETW", "System ETW" } },
        { "Kpi.LiveRate", { "实时速率", "Live Rate" } },

        { "Overview.RankTitle", { "流量消耗排行", "Traffic Ranking" } },
        { "Overview.SearchPlaceholder", { "筛选进程、主机、IP、端口、规则或出站...", "Filter process, host, IP, port, rule, outbound..." } },
        { "Overview.ResultCount", { "共 {0} 项", "{0} items" } },
        { "Overview.FilteredCount", { "筛选命中 {0} 项", "{0} matched" } },
        { "Overview.Mode.Combined", { "融合视图", "Combined" } },
        { "Overview.Mode.Process", { "按进程", "Process" } },
        { "Overview.Mode.Host", { "按域名/IP", "Host / IP" } },
        { "Overview.Limit.All", { "全部", "All" } },
        { "Overview.LiveDownload", { "实时下载", "Live Download" } },
        { "Overview.LiveUpload", { "实时上传", "Live Upload" } },
        { "Overview.HostCount", { "{0} 个目标主机", "{0} hosts" } },
        { "Col.OutboundDist", { "出站分布", "Outbounds" } },
        { "Common.Other", { "其他", "Other" } },

        { "Audit.Dim.Process", { "进程", "Process" } },
        { "Audit.Dim.Host", { "域名", "Host" } },
        { "Audit.Dim.Ip", { "目标 IP", "Dest IP" } },
        { "Audit.Dim.Port", { "端口", "Port" } },
        { "Audit.Dim.Rule", { "规则", "Rule" } },
        { "Audit.Dim.Outbound", { "节点", "Outbound" } },
        { "Audit.Dim.Live", { "实时连接", "Live" } },
        { "Audit.Search", { "筛选", "Filter" } },
        { "Audit.LiveCount", { "活跃连接：{0} / {1}", "Active: {0} / {1}" } },

        { "Col.Process", { "进程", "Process" } },
        { "Col.Host", { "目标主机", "Host" } },
        { "Col.Port", { "端口", "Port" } },
        { "Col.Item", { "名称", "Name" } },
        { "Col.TrafficUsage", { "流量占用", "Usage" } },
        { "Col.Total", { "总流量", "Total" } },
        { "Col.Share", { "占比", "Share" } },
        { "Col.Download", { "下载", "Download" } },
        { "Col.Upload", { "上传", "Upload" } },
        { "Col.RateNow", { "当前速率", "Rate" } },
        { "Col.RateBar", { "速率", "Speed" } },
        { "Col.Source", { "探针", "Probe" } },
        { "Col.Type", { "类型", "Type" } },
        { "Col.Endpoint", { "目标 IP:端口", "Dest IP:Port" } },
        { "Col.Protocol", { "协议", "Proto" } },
        { "Col.Rule", { "命中规则", "Rule" } },
        { "Col.Outbound", { "出站", "Outbound" } },
        { "Col.Rate", { "实时速率", "Rate" } },
        { "Col.RuleName", { "规则名称", "Rule Name" } },
        { "Col.Condition", { "匹配条件", "Condition" } },
        { "Col.State", { "状态", "State" } },
        { "Col.ActiveCount", { "活跃", "Active" } },
        { "Col.PeriodTotal", { "周期累计", "Period Total" } },

        { "Watch.Add", { "新建规则", "New Rule" } },
        { "Watch.Edit", { "编辑", "Edit" } },
        { "Watch.Delete", { "删除", "Delete" } },
        { "Watch.RulesTitle", { "定向监控规则", "Watch Rules" } },
        { "Watch.DetailEmpty", { "命中明细", "Matched Flows" } },
        { "Watch.DetailSelected", { "命中明细 — {0}", "Matched Flows — {0}" } },
        { "Watch.SelectFirst", { "请先选择一条规则。", "Please select a rule first." } },
        { "Watch.DeleteConfirm", { "确认删除规则“{0}”？", "Delete watch rule \"{0}\"?" } },

        { "Settings.AppearanceSection", { "界面与常驻", "Appearance & Resident" } },
        { "Settings.LanguageLabel", { "显示语言", "Display Language" } },
        { "Settings.ProbeSection", { "采集探针", "Probes" } },
        { "Settings.ProbeMode", { "运行模式", "Probe Mode" } },
        { "Settings.Probe.ProxyOnly", { "代理探针", "Proxy Probe" } },
        { "Settings.Probe.EtwOnly", { "Windows ETW 探针", "Windows ETW Probe" } },
        { "Settings.Probe.Dual", { "双探针并行", "Dual Probes" } },
        { "Settings.Probe.ProxyShort", { "代理探针", "Proxy" } },
        { "Settings.Probe.EtwShort", { "ETW 探针", "ETW" } },
        { "Settings.Probe.DualShort", { "双探针", "Dual" } },
        { "Settings.PrivilegeLabel", { "运行权限", "Privilege" } },
        { "Settings.AdminYes", { "权限：管理员", "Privilege: Administrator" } },
        { "Settings.AdminNo", { "权限：标准用户", "Privilege: Standard User" } },
        { "Settings.AdminBadgeYes", { "管理员 · 已就绪", "Administrator · Ready" } },
        { "Settings.AdminBadgeNo", { "标准用户", "Standard User" } },
        { "Settings.ProbeHintAdmin", { "当前具备管理员权限，可运行 Windows ETW 系统级采集。", "Administrator privilege active; Windows ETW capture is available." } },
        { "Settings.ProbeHintNoAdmin", { "Windows ETW 探针需管理员权限，代理探针无需提权。", "Windows ETW requires Administrator; Proxy Probe does not." } },
        { "Settings.Elevate", { "管理员重启", "Restart as Admin" } },
        { "Settings.ProxySection", { "代理控制接口", "Proxy Controller" } },
        { "Settings.EndpointModeLabel", { "接口连接方式", "Connection Mode" } },
        { "Settings.AutoPipe", { "自动发现命名管道", "Auto-detect Named Pipe" } },
        { "Settings.ManualTcp", { "自定义 TCP 接口", "Custom TCP Endpoint" } },
        { "Settings.Host", { "主机 / IP", "Host / IP" } },
        { "Settings.Port", { "端口", "Port" } },
        { "Settings.Secret", { "Secret", "Secret" } },
        { "Settings.TestConn", { "测试连接", "Test Connection" } },
        { "Settings.Testing", { "测试中...", "Testing..." } },
        { "Settings.DataSection", { "数据管理", "Data Management" } },
        { "Settings.AutoPruneLabel", { "自动清理日志", "Auto-Prune Logs" } },
        { "Settings.AutoPrune.Never", { "不自动清理", "Disabled" } },
        { "Settings.AutoPrune.7d", { "7 天前", "Older than 7 days" } },
        { "Settings.AutoPrune.30d", { "30 天前", "Older than 30 days" } },
        { "Settings.AutoPrune.90d", { "90 天前", "Older than 90 days" } },
        { "Settings.AutoPrune.180d", { "180 天前", "Older than 180 days" } },
        { "Settings.AutoPrune.365d", { "365 天前", "Older than 365 days" } },
        { "Settings.AutoPrune.OffShort", { "关闭", "Off" } },
        { "Settings.AutoPrune.7dShort", { "7 天", "7D" } },
        { "Settings.AutoPrune.30dShort", { "30 天", "30D" } },
        { "Settings.AutoPrune.90dShort", { "90 天", "90D" } },
        { "Settings.AutoPrune.180dShort", { "180 天", "180D" } },
        { "Settings.AutoPrune.365dShort", { "365 天", "365D" } },
        { "Settings.ManualPruneLabel", { "手动删除指定日期之前", "Delete Logs Before Date" } },
        { "Settings.ManualPruneBtn", { "执行清理", "Delete Before" } },
        { "Settings.ManualPruneConfirm", { "确认删除 {0} 之前的所有流量记录？", "Delete all traffic logs before {0}?" } },
        { "Settings.ManualPruneDone", { "已清理 {0} 条历史记录。", "Deleted {0} log records." } },
        { "Settings.ManualPruneInvalid", { "请输入有效的截止日期（格式 YYYY-MM-DD）。", "Please enter a valid cutoff date (YYYY-MM-DD)." } },
        { "Settings.MaintenanceLabel", { "数据存储维护", "Storage Maintenance" } },
        { "Settings.Autostart", { "开机静默启动至托盘", "Start Minimized at Logon" } },
        { "Settings.MinToTray", { "关闭窗口时最小化至托盘", "Minimize to Tray on Close" } },
        { "Settings.Save", { "保存设置", "Save Settings" } },
        { "Settings.OpenDataDir", { "打开数据目录", "Open Data Folder" } },
        { "Settings.ClearDb", { "清空数据库", "Clear Database" } },
        { "Settings.Saved", { "设置已保存并生效。", "Settings saved and applied." } },
        { "Settings.UnsavedHint", { "存在未保存更改，请点击右侧“保存设置”生效。", "Unsaved changes. Click Save Settings to apply." } },
        { "Settings.ReadyHint", { "所有配置项已与本地配置文件同步。", "All settings are synchronized with local configuration." } },
        { "Settings.ClearConfirm", { "确认清空所有已记录的流量数据？", "Clear all recorded traffic history?" } },
        { "Settings.InvalidPort", { "端口必须为 1–65535。", "Port must be between 1 and 65535." } },

        { "Calendar.MonthTitle", { "{0} 年 {1} 月", "{0}-{1}" } },
        { "Calendar.Today", { "今日", "Today" } },
        { "Calendar.DaysAgo7", { "7 天前", "7D Ago" } },
        { "Calendar.DaysAgo30", { "30 天前", "30D Ago" } },

        { "Ctx.CopyClashDirect", { "复制 Clash 规则 (DIRECT)", "Copy Clash Rule (DIRECT)" } },
        { "Ctx.CopyClashReject", { "复制 Clash 规则 (REJECT)", "Copy Clash Rule (REJECT)" } },
        { "Ctx.OpenRuleBuilder", { "创建代理分流规则...", "Create Routing Rule..." } },
        { "Ctx.AddToWatchlist", { "添加到定向监控...", "Add to Watchlist..." } },
        { "Ctx.OpenProcessDir", { "转到进程目录", "Open Process Folder" } },
        { "Ctx.ProcessDirNotFound", { "未找到进程“{0}”的可执行文件路径（进程可能已退出或受系统保护）。", "Could not locate executable path for \"{0}\" (the process may have exited or be protected)." } },
        { "Ctx.CopyName", { "复制名称", "Copy Name" } },

        { "RuleDlg.Title", { "创建代理分流规则", "Create Routing Rule" } },
        { "RuleDlg.ChipHost", { "域名", "Host" } },
        { "RuleDlg.ChipProcess", { "进程", "Process" } },
        { "RuleDlg.ChipIp", { "IP", "IP" } },
        { "RuleDlg.ChipPort", { "端口", "Port" } },
        { "RuleDlg.Kernel", { "代理内核", "Proxy Kernel" } },
        { "RuleDlg.MatchType", { "匹配类型", "Match Type" } },
        { "RuleDlg.Value", { "匹配目标", "Match Value" } },
        { "RuleDlg.Target", { "出站策略", "Target / Outbound" } },
        { "RuleDlg.Preview", { "规则预览", "Rule Preview" } },
        { "RuleDlg.Copy", { "复制规则", "Copy Rule" } },
        { "RuleDlg.Copied", { "已复制到剪贴板", "Copied" } },
        { "RuleDlg.Close", { "关闭", "Close" } },

        { "WatchDlg.Title", { "定向监控规则", "Watch Rule" } },
        { "WatchDlg.Name", { "规则名称", "Rule Name" } },
        { "WatchDlg.Ip", { "目标 IP / CIDR", "Target IP / CIDR" } },
        { "WatchDlg.Port", { "目标端口 / 范围", "Target Port / Range" } },
        { "WatchDlg.Protocol", { "协议", "Protocol" } },
        { "WatchDlg.Process", { "进程过滤", "Process Filter" } },
        { "WatchDlg.Host", { "域名过滤", "Host Filter" } },
        { "WatchDlg.Enabled", { "启用规则", "Enabled" } },
        { "WatchDlg.Cancel", { "取消", "Cancel" } },
        { "WatchDlg.Save", { "保存", "Save" } },

        { "Tray.Open", { "打开 TrafficLens", "Open TrafficLens" } },
        { "Tray.Exit", { "退出", "Exit" } },
        { "Export.Title", { "导出 CSV", "Export CSV" } },
        { "Export.Done", { "已导出至：\n{0}", "Exported to:\n{0}" } },
        { "Export.Failed", { "导出 CSV 失败，请检查目标文件是否被占用或路径无写入权限。", "Failed to export CSV. Please check file permissions or if the file is in use." } },
        { "ExportDlg.Title", { "导出 CSV 数据", "Export CSV Data" } },
        { "ExportDlg.Subtitle", { "选择需要导出的功能模块、流量口径与时间范围", "Select the module, traffic scope, and time range to export" } },
        { "ExportDlg.ModuleLabel", { "导出模块", "Export Module" } },
        { "ExportDlg.SubLabel", { "导出维度", "Data View" } },
        { "ExportDlg.ScopeLabel", { "流量口径", "Traffic Scope" } },
        { "ExportDlg.RangeLabel", { "时间周期", "Time Range" } },
        { "ExportDlg.Mod.Flows", { "流量原始明细", "Raw Traffic Flows" } },
        { "ExportDlg.Mod.FlowsDesc", { "完整字段记录（进程/主机/IP/端口/规则/出站）", "Full records (process, host, IP, port, rule, outbound)" } },
        { "ExportDlg.Mod.Overview", { "概览流量排行", "Overview Ranking" } },
        { "ExportDlg.Mod.OverviewDesc", { "融合视图、按进程或按域名/IP 排行", "Combined tree, by process, or by host / IP" } },
        { "ExportDlg.Mod.Audit", { "审计分析报表", "Audit Analytics" } },
        { "ExportDlg.Mod.AuditDesc", { "多维聚合统计或当前实时连接快照", "Multi-dimension summary or live connections" } },
        { "ExportDlg.Mod.Watch", { "定向监控数据", "Watchlist Data" } },
        { "ExportDlg.Mod.WatchDesc", { "监控规则汇总统计或规则命中明细", "Watch rule summary or matched flow details" } },
        { "ExportDlg.FlowsFieldHint", { "导出完整明细：探针、类型、进程、主机、目标 IP、端口、协议、规则、出站与上下行流量", "Columns: Source, Type, Process, Host, DestIP, Port, Protocol, Rule, Outbound, Down/Up/Total" } },
        { "ExportDlg.Watch.Summary", { "规则汇总统计", "Rules Summary" } },
        { "ExportDlg.Watch.Details", { "规则命中明细", "Matched Flows" } },
        { "ExportDlg.RangeLiveHint", { "实时连接导出当前活跃快照，不受历史周期筛选影响", "Live connections export the current active snapshot (not filtered by history range)" } },
        { "ExportDlg.Confirm", { "选择路径并导出", "Choose Path & Export" } },
        { "ExportDlg.Cancel", { "取消", "Cancel" } },
        { "Common.Prompt", { "提示", "Notice" } },
        { "Common.Confirm", { "确认", "Confirm" } },
        { "Common.Error", { "错误", "Error" } },
        { "Common.AlreadyRunning", { "TrafficLens 已在后台运行，请在系统托盘打开。", "TrafficLens is already running in the system tray." } },
        { "State.Enabled", { "启用", "On" } },
        { "State.Disabled", { "停用", "Off" } }
    };
    return table;
}

} // namespace

std::string Localization::DetectSystemDefaultLanguage() {
    LANGID langId = GetUserDefaultUILanguage();
    if (PRIMARYLANGID(langId) == LANG_CHINESE) {
        return "zh-CN";
    }
    return "en-US";
}

void Localization::SetLanguage(const std::string& langCode) {
    g_currentLang = EqualsIgnoreCase(langCode, "en-US") ? "en-US" : "zh-CN";
}

const std::string& Localization::CurrentLanguage() {
    return g_currentLang;
}

std::string Localization::T(std::string_view key) {
    const auto& tbl = GetTable();
    auto it = tbl.find(key);
    if (it == tbl.end()) return std::string(key);
    return g_currentLang == "en-US" ? it->second.en : it->second.zh;
}

std::wstring Localization::TW(std::string_view key) {
    return Utf8ToWide(T(key));
}

std::string Localization::F1(std::string_view key, std::string_view a0) {
    std::string s = T(key);
    size_t pos = s.find("{0}");
    if (pos != std::string::npos) s.replace(pos, 3, a0);
    return s;
}

std::wstring Localization::F1W(std::string_view key, std::wstring_view a0) {
    std::wstring s = TW(key);
    size_t pos = s.find(L"{0}");
    if (pos != std::wstring::npos) s.replace(pos, 3, a0);
    return s;
}

std::wstring Localization::F2W(std::string_view key, std::wstring_view a0, std::wstring_view a1) {
    std::wstring s = TW(key);
    size_t p0 = s.find(L"{0}");
    if (p0 != std::wstring::npos) s.replace(p0, 3, a0);
    size_t p1 = s.find(L"{1}");
    if (p1 != std::wstring::npos) s.replace(p1, 3, a1);
    return s;
}

} // namespace tl
