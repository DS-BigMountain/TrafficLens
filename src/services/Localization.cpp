#include "Localization.h"
#include "../common/Types.h"
#include <windows.h>
#include <mutex>
#include <unordered_map>

namespace tl {

namespace {

std::mutex g_langMutex;
std::string g_currentLang = "zh-CN";

struct LangPair {
    const char* zh;
    const char* en;
};

const std::unordered_map<std::string_view, LangPair>& GetTable() {
    static const std::unordered_map<std::string_view, LangPair> table = {
        // 左侧导航与全局控制
        { "Nav.Overview", { "总览", "Overview" } },
        { "Nav.Audit", { "流量审计", "Traffic Audit" } },
        { "Nav.Live", { "实时流量", "Live Traffic" } },
        { "Nav.Watchlist", { "监控规则", "Watch Rules" } },
        { "Nav.Settings", { "系统设置", "Settings" } },

        { "Toolbar.Range.Today", { "今日", "Today" } },
        { "Toolbar.Range.7d", { "7 天", "7D" } },
        { "Toolbar.Range.30d", { "30 天", "30D" } },
        { "Toolbar.Range.All", { "全部", "All" } },
        { "Toolbar.Range.Custom", { "自定义", "Custom" } },
        { "Toolbar.Refresh", { "刷新 (F5)", "Refresh (F5)" } },
        { "Toolbar.ExportCsv", { "导出", "Export" } },
        { "Toolbar.Scope.All", { "全部", "All" } },
        { "Toolbar.Scope.Proxy", { "代理", "Proxy" } },
        { "Toolbar.Scope.Direct", { "直连", "Direct" } },
        { "Toolbar.Scope.System", { "系统", "System" } },
        { "Toolbar.Scope.Reject", { "拦截", "Reject" } },

        // 探针状态与健康诊断（100% 本地化，替代探针内硬编码）
        { "Status.Proxy", { "代理", "Proxy" } },
        { "Status.Etw", { "ETW", "ETW" } },
        { "Status.Connected", { "已连接", "Connected" } },
        { "Status.Connecting", { "探测中", "Connecting" } },
        { "Status.Waiting", { "等待内核", "Waiting" } },
        { "Status.Disconnected", { "未连接", "Offline" } },
        { "Status.Degraded", { "降级", "Degraded" } },
        { "Status.Disabled", { "未启用", "Off" } },
        { "Status.Running", { "运行中", "Active" } },
        { "Status.NeedAdmin", { "需管理员", "Admin Req." } },
        { "Status.Error", { "异常", "Error" } },

        { "Probe.Proxy.Starting", { "正在探测代理控制接口...", "Probing proxy controller..." } },
        { "Probe.Proxy.Waiting", { "等待本地代理内核启动...", "Waiting for local proxy core..." } },
        { "Probe.Proxy.Connected", { "已连接 {0} · 活跃 {1}", "Connected {0} · {1} active" } },
        { "Probe.Proxy.Disconnected", { "连接中断，等待重试：{0}", "Disconnected, retrying: {0}" } },
        { "Probe.Proxy.Stopped", { "代理探针已停止", "Proxy probe stopped" } },
        { "Probe.Proxy.NoPipe", { "未发现本地代理命名管道，请确认代理客户端已运行。", "No local proxy named pipe found. Verify your proxy client is running." } },
        { "Probe.Proxy.TestOkPipe", { "已连通命名管道 {0}（内核：{1}）", "Connected to named pipe {0} (Core: {1})" } },
        { "Probe.Proxy.TestOkTcp", { "已连通控制器 {0}（内核：{1}）", "Connected to controller {0} (Core: {1})" } },
        { "Probe.Proxy.TestFail", { "连接失败：{0}", "Connection failed: {0}" } },

        { "Probe.Etw.NeedAdmin", { "需要管理员权限方可启用 Windows ETW 系统探针", "Administrator privileges are required for Windows ETW capture" } },
        { "Probe.Etw.Starting", { "正在启动私有 ETW 网络追踪会话...", "Starting private ETW network session..." } },
        { "Probe.Etw.Running", { "ETW 私有会话运行中 · 活跃流 {0}", "ETW private session active · {0} flows" } },
        { "Probe.Etw.Reconnecting", { "ETW 会话已中断，正在自动恢复...", "ETW session interrupted, auto-recovering..." } },
        { "Probe.Etw.StartFailed", { "ETW 会话启动失败（错误码 {0}）", "ETW session start failed (error {0})" } },
        { "Probe.Etw.Stopped", { "ETW 探针已停止", "ETW probe stopped" } },

        // KPI 与总览视图
        { "Kpi.AllTotal", { "去重总流量", "Total Traffic" } },
        { "Kpi.ProxyTotal", { "代理流量", "Proxy Traffic" } },
        { "Kpi.DirectTotal", { "直连流量", "Direct Traffic" } },
        { "Kpi.SystemTotal", { "系统直通", "System ETW" } },
        { "Kpi.RejectTotal", { "规则拦截", "Rejected" } },
        { "Overview.TrendTitle", { "流量时序趋势", "Traffic Timeline" } },
        { "Overview.TrendHourly", { "按小时统计", "Hourly" } },
        { "Overview.TrendDaily", { "按日统计", "Daily" } },
        { "Overview.TrendHint", { "点击柱体筛选该时段", "Click any bar to filter interval" } },
        { "Overview.TrendEmpty", { "所选周期内暂无历史流量记录", "No recorded traffic in selected period" } },
        { "Overview.TopProcesses", { "应用流量排行", "Top Applications" } },
        { "Overview.RouteDist", { "去向与策略分布", "Route & Host Breakdown" } },
        { "Overview.TabOutbound", { "出站策略", "Outbounds" } },
        { "Overview.TabHosts", { "目标域名", "Top Hosts" } },
        { "Overview.LiveBandwidth", { "实时带宽", "Live Throughput" } },
        { "Overview.LiveConnections", { "实时活跃连接", "Live Active Flows" } },
        { "Overview.ViewLive", { "全部连接 →", "All Flows →" } },
        { "Overview.LiveEmpty", { "当前暂无活跃网络连接", "No active connections" } },
        { "Overview.LiveTop", { "实时速率排行", "Live Throughput" } },
        { "Overview.ViewAll", { "全部明细 →", "View All →" } },
        { "Overview.RankTitle", { "流量消耗排行", "Traffic Ranking" } },
        { "Overview.SearchPlaceholder", { "筛选进程、主机、IP、端口、规则或出站...", "Filter process, host, IP, port, rule, outbound..." } },
        { "Overview.LiveSearchPlaceholder", { "筛选进程、主机或出站...", "Filter process, host, outbound..." } },
        { "Overview.ResultCount", { "共 {0} 项", "{0} items" } },
        { "Overview.FilteredCount", { "筛选命中 {0} 项", "{0} matched" } },
        { "Overview.Mode.Combined", { "树形明细", "Tree" } },
        { "Overview.Mode.Flat", { "扁平排行", "Flat" } },
        { "Overview.Mode.Process", { "进程统计", "Process" } },
        { "Overview.Mode.Host", { "主机统计", "Host" } },
        { "Overview.Limit.All", { "全部", "All" } },
        { "Overview.LiveDownload", { "实时下载", "Live Download" } },
        { "Overview.LiveUpload", { "实时上传", "Live Upload" } },
        { "Overview.HostCount", { "{0} 个目标主机", "{0} hosts" } },
        { "Overview.ActiveBadge", { "活跃 {0}", "{0} active" } },
        { "Common.Other", { "其他", "Other" } },

        // 多维分析与面包屑下钻
        { "Audit.Dim.Process", { "进程", "Process" } },
        { "Audit.Dim.Client", { "来源设备", "Clients" } },
        { "Audit.Dim.Host", { "域名", "Host" } },
        { "Audit.Dim.Ip", { "目标 IP", "Dest IP" } },
        { "Audit.Dim.Port", { "端口", "Port" } },
        { "Audit.Dim.Rule", { "规则", "Rule" } },
        { "Audit.Dim.Outbound", { "节点", "Outbound" } },
        { "Audit.Dim.Live", { "实时连接", "Live" } },
        { "Audit.Search", { "筛选进程、来源设备/热点、域名、IP、端口、规则、节点...", "Filter process, client/hotspot, host, IP, port, rule, outbound..." } },
        { "Audit.LiveCount", { "活跃：{0} / {1}", "Active: {0} / {1}" } },
        { "Audit.BreadcrumbRoot", { "全部维度", "All" } },
        { "Audit.ClearDrill", { "清除筛选", "Reset Filters" } },
        { "Audit.DrillHint", { "双击任意行按此项筛选", "Double-click any row to filter by it" } },
        { "Inspector.Title", { "取证检视", "Inspector" } },
        { "Inspector.Empty", { "选择左侧任意条目或点击上方筛选标签查看上下行分布与关联细分对象。", "Select any row on the left or click a filter chip above to inspect details." } },
        { "Audit.SelectedPrefix", { "当前项 · {0}：", "Selected · {0}: " } },
        { "Audit.NoSelection", { "选择上方条目以执行按此筛选、生成规则或监控操作", "Select a row above to filter, build rules, or watch" } },
        { "Inspector.Ratio", { "下行 / 上行结构", "Download / Upload" } },
        { "Inspector.RelatedHosts", { "主要目标域名 / IP", "Top Targets" } },
        { "Inspector.RelatedProcs", { "主要关联进程", "Top Processes" } },
        { "Inspector.RelatedClients", { "主要来源设备", "Top Clients" } },
        { "Inspector.Outbounds", { "出站分布（点击联动筛选下方目标）", "Outbounds (click to filter targets)" } },
        { "Inspector.Inbounds", { "接入方式与端口", "Inbound Channels" } },
        { "Inspector.FilterAll", { "全部出站", "All Routes" } },
        { "Inspector.FilterByOutbound", { "仅看：{0}", "Filtered: {0}" } },
        { "Inspector.ClientProfile", { "设备档案", "Device Profile" } },
        { "Inspector.MixedRoute", { "混合", "Mixed" } },
        { "Inspector.BtnDrill", { "按此筛选", "Filter" } },
        { "Inspector.BtnRule", { "生成规则", "Rule" } },
        { "Inspector.BtnWatch", { "监控", "Watch" } },
        { "Inspector.BtnFolder", { "目录", "Folder" } },

        // 客户端与热点接入标签
        { "Client.Local", { "本机", "Local" } },
        { "Client.Hotspot", { "热点", "Hotspot" } },
        { "Client.Lan", { "局域网", "LAN" } },
        { "Client.RemoteSummary", { "外接/热点：{0} 流 · 热点在线 {1} 台", "Remote/Hotspot: {0} flows · {1} hotspot" } },

        // 实时流量工作台
        { "Live.BandwidthTitle", { "实时带宽波形（60s）", "Live Bandwidth (60s)" } },
        { "Live.Pause", { "暂停", "Pause" } },
        { "Live.Resume", { "继续", "Resume" } },
        { "Live.PausedTag", { "已暂停刷新", "Paused" } },
        { "Live.Filter.All", { "全部", "All" } },
        { "Live.Filter.Transferring", { "传输中", "Active" } },
        { "Live.Filter.Proxy", { "代理", "Proxy" } },
        { "Live.Filter.Direct", { "直连", "Direct" } },
        { "Live.Filter.System", { "系统", "System" } },
        { "Live.Filter.Remote", { "局域网/热点", "LAN / Hotspot" } },
        { "Live.Search", { "搜索来源IP/热点/入站端口、进程、域名、IP、规则、节点...", "Search client IP/hotspot/inbound port, process, host, rule..." } },
        { "Live.ConnClosed", { "已向代理内核发送断开连接指令。", "Close request sent to proxy core." } },
        { "Live.ConnCloseFail", { "断开连接失败：{0}", "Failed to close connection: {0}" } },

        // 通用列标题
        { "Col.Process", { "进程", "Process" } },
        { "Col.Client", { "来源 / 接入", "Client / Inbound" } },
        { "Col.RouteSummary", { "去向 / 分流", "Route" } },
        { "Col.Host", { "目标主机", "Host" } },
        { "Col.Port", { "端口", "Port" } },
        { "Col.Item", { "名称", "Name" } },
        { "Col.OutboundDist", { "出站分布", "Outbounds" } },
        { "Col.TrafficUsage", { "流量占用", "Usage" } },
        { "Col.Total", { "总流量", "Total" } },
        { "Col.Share", { "占比", "Share" } },
        { "Col.Download", { "下载", "Download" } },
        { "Col.Upload", { "上传", "Upload" } },
        { "Col.DownRate", { "下载速率", "Down Rate" } },
        { "Col.UpRate", { "上传速率", "Up Rate" } },
        { "Col.RateNow", { "当前速率", "Rate" } },
        { "Col.RateBar", { "速率", "Speed" } },
        { "Col.Source", { "探针", "Probe" } },
        { "Col.Type", { "类型", "Type" } },
        { "Col.Target", { "目标主机 / 端点", "Target" } },
        { "Col.Endpoint", { "目标 IP:端口", "Dest IP:Port" } },
        { "Col.Protocol", { "协议", "Proto" } },
        { "Col.Rule", { "命中规则", "Rule" } },
        { "Col.Outbound", { "出站", "Outbound" } },
        { "Col.Chain", { "策略链", "Policy Chain" } },
        { "Col.Duration", { "时长", "Age" } },
        { "Col.Rate", { "实时速率", "Rate" } },
        { "Col.RuleName", { "规则名称", "Rule Name" } },
        { "Col.Condition", { "匹配条件", "Condition" } },
        { "Col.State", { "状态", "State" } },
        { "Col.Alert", { "告警阈值", "Alert" } },
        { "Col.ActiveCount", { "活跃", "Active" } },
        { "Col.PeriodTotal", { "周期累计", "Period Total" } },
        { "Col.LogTime", { "时间", "Time" } },
        { "Col.LogLevel", { "级别", "Level" } },
        { "Col.LogModule", { "模块", "Module" } },
        { "Col.LogMessage", { "日志内容", "Message" } },

        // 定向监控
        { "Watch.Add", { "新建规则", "New Rule" } },
        { "Watch.Edit", { "编辑", "Edit" } },
        { "Watch.Delete", { "删除", "Delete" } },
        { "Watch.ResetPresets", { "恢复预设", "Reset Presets" } },
        { "Watch.ResetConfirm", { "是否补充缺失的默认端口预设规则？不会删除自定义规则。", "Restore missing default port preset rules? Custom rules are preserved." } },
        { "Watch.RulesTitle", { "定向监控规则", "Watch Rules" } },
        { "Watch.DetailEmpty", { "命中明细", "Matched Flows" } },
        { "Watch.DetailSelected", { "命中明细 — {0}", "Matched Flows — {0}" } },
        { "Watch.DetailSearch", { "筛选命中记录...", "Filter matched flows..." } },
        { "Watch.DetailHistory", { "历史明细", "History" } },
        { "Watch.DetailLive", { "实时活跃", "Live Active" } },
        { "Watch.SelectFirst", { "请先选择一条规则。", "Please select a rule first." } },
        { "Watch.DeleteConfirm", { "确认删除规则“{0}”？", "Delete watch rule \"{0}\"?" } },
        { "Watch.AlertQuotaHit", { "定向监控配额告警：{0} 今日流量已达 {1}", "Watchlist Quota Alert: {0} reached {1} today" } },
        { "Watch.AlertRateHit", { "定向监控速率告警：{0} 当前速率 {1}", "Watchlist Rate Alert: {0} current rate {1}" } },
        { "Watch.Validate.EmptyName", { "规则名称不能为空。", "Rule name cannot be empty." } },
        { "Watch.Validate.BadCidr", { "无效的 IP 或 CIDR 网段：{0}", "Invalid IP or CIDR block: {0}" } },
        { "Watch.Validate.BadPort", { "无效的端口或范围：{0}（示例：443 或 8000-9000）", "Invalid port or range: {0} (e.g. 443 or 8000-9000)" } },

        // 设置中心（分类导航）
        { "Settings.Cat.General", { "常规与外观", "General & Theme" } },
        { "Settings.Cat.Probes", { "采集与去重", "Probes & Dedup" } },
        { "Settings.Cat.Storage", { "存储与维护", "Storage & Data" } },
        { "Settings.Cat.Diagnostics", { "诊断与日志", "Diagnostics" } },

        { "Settings.AppearanceSection", { "界面与常驻", "Appearance & Resident" } },
        { "Settings.CardDisplay", { "语言与主题", "Language & Theme" } },
        { "Settings.CardBehavior", { "窗口与开机常驻", "Window & Startup" } },
        { "Settings.CardPrivilege", { "采集权限", "Capture Privileges" } },
        { "Settings.LanguageLabel", { "显示语言", "Display Language" } },
        { "Settings.ThemeLabel", { "外观主题", "Appearance Theme" } },
        { "Settings.Theme.System", { "跟随系统", "System" } },
        { "Settings.Theme.Light", { "浅色", "Light" } },
        { "Settings.Theme.Dark", { "深色", "Dark" } },
        { "Settings.RememberWin", { "记住窗口位置与尺寸", "Remember Window Geometry" } },
        { "Settings.Autostart", { "开机静默启动至托盘", "Start Minimized at Logon" } },
        { "Settings.ElevatedAutostart", { "计划任务高权限静默自启（供 ETW 使用）", "Elevated Task Scheduler Logon (for ETW)" } },
        { "Settings.MinToTray", { "关闭窗口时最小化至托盘", "Minimize to Tray on Close" } },

        { "Settings.ProbeSection", { "采集引擎与权限", "Capture Probes & Privilege" } },
        { "Settings.ProbeMode", { "运行模式", "Probe Mode" } },
        { "Settings.Probe.ProxyShort", { "代理探针", "Proxy" } },
        { "Settings.Probe.EtwShort", { "ETW 探针", "ETW" } },
        { "Settings.Probe.DualShort", { "双探针", "Dual" } },
        { "Settings.PrivilegeLabel", { "运行权限", "Privilege" } },
        { "Settings.AdminBadgeYes", { "管理员 · 已就绪", "Administrator · Ready" } },
        { "Settings.AdminBadgeNo", { "标准用户", "Standard User" } },
        { "Settings.ProbeHintAdmin", { "当前具备管理员权限，可运行独立私有 ETW 内核会话（不抢占系统资源监视器）。", "Administrator privilege active; private Windows ETW session is ready without hijacking Resource Monitor." } },
        { "Settings.ProbeHintNoAdmin", { "Windows ETW 探针需管理员权限，代理探针无需提权。", "Windows ETW requires Administrator; Proxy Probe works as Standard User." } },
        { "Settings.Elevate", { "管理员重启", "Restart as Admin" } },
        { "Settings.ProxySection", { "代理控制接口", "Proxy Controller" } },
        { "Settings.AutoPipe", { "自动发现命名管道", "Auto-detect Named Pipe" } },
        { "Settings.ManualTcp", { "自定义 TCP 接口", "Custom TCP Endpoint" } },
        { "Settings.UseWebSocket", { "启用 WebSocket 实时流（捕获短连接）", "Enable WebSocket Stream (captures short-lived flows)" } },
        { "Settings.DualDedup", { "双探针自动去重（排除代理核心与 TUN 重复流量）", "Dual-Mode Deduplication (exclude proxy core & TUN)" } },
        { "Settings.IgnoreLan", { "ETW 忽略局域网私网流量", "ETW Ignore Private LAN Traffic" } },
        { "Settings.PollInterval", { "轮询/落盘间隔", "Poll / Flush" } },
        { "Settings.Host", { "主机 / IP", "Host / IP" } },
        { "Settings.Port", { "端口", "Port" } },
        { "Settings.Secret", { "Secret", "Secret" } },
        { "Settings.TestConn", { "测试连接", "Test Connection" } },
        { "Settings.Testing", { "测试中...", "Testing..." } },
        { "Settings.Reconnect", { "重新连接探针", "Reconnect Probes" } },

        { "Settings.DataSection", { "存储与数据维护", "Storage & Maintenance" } },
        { "Settings.DbStatsSummary", { "数据库：{0}（WAL {1}）", "Database: {0} (WAL {1})" } },
        { "Settings.DbRowsSummary", { "小时记录 {0} 条 · 统计跨度 {1}", "{0} hourly rows · Span: {1}" } },
        { "Settings.AutoPruneLabel", { "自动留存清理", "Auto-Prune Retention" } },
        { "Settings.AutoPrune.OffShort", { "关闭", "Off" } },
        { "Settings.AutoPrune.7dShort", { "7 天", "7D" } },
        { "Settings.AutoPrune.30dShort", { "30 天", "30D" } },
        { "Settings.AutoPrune.90dShort", { "90 天", "90D" } },
        { "Settings.AutoPrune.180dShort", { "180 天", "180D" } },
        { "Settings.AutoPrune.365dShort", { "365 天", "365D" } },
        { "Settings.ManualPruneLabel", { "手动删除指定日期之前", "Delete Logs Before Date" } },
        { "Settings.ManualPruneBtn", { "执行清理", "Delete Before" } },
        { "Settings.ManualPruneConfirm", { "确认删除 {0} 之前的所有流量记录？", "Delete all traffic logs before {0}?" } },
        { "Settings.ManualPruneDone", { "已清理 {0} 条历史记录。", "Deleted {0} historical records." } },
        { "Settings.ManualPruneInvalid", { "请输入有效的截止日期（格式 YYYY-MM-DD）。", "Please enter a valid cutoff date (YYYY-MM-DD)." } },
        { "Settings.BackupDb", { "备份数据库", "Backup DB" } },
        { "Settings.RestoreDb", { "恢复数据库", "Restore DB" } },
        { "Settings.ExportConfig", { "导出配置", "Export Config" } },
        { "Settings.ImportConfig", { "导入配置", "Import Config" } },
        { "Settings.BackupDone", { "数据库已备份至：{0}", "Database backed up to: {0}" } },
        { "Settings.RestoreConfirm", { "恢复备份将替换当前数据库并重载数据，确认继续？", "Restoring a backup replaces the current database and reloads data. Continue?" } },
        { "Settings.RestoreDone", { "数据库已恢复并完成重载。", "Database restored and reloaded." } },
        { "Settings.ConfigExportDone", { "配置已导出至：{0}", "Config exported to: {0}" } },
        { "Settings.ConfigImportDone", { "配置已导入并生效。", "Config imported and applied." } },
        { "Settings.Save", { "保存设置", "Save Settings" } },
        { "Settings.OpenDataDir", { "打开数据目录", "Open Data Folder" } },
        { "Settings.ClearDb", { "清空数据库", "Clear Database" } },
        { "Settings.Saved", { "设置已保存并生效。", "Settings saved and applied." } },
        { "Settings.Cleared", { "已清空全部历史流量记录。", "All traffic history cleared." } },
        { "Settings.UnsavedHint", { "存在未保存的更改。", "Unsaved changes." } },
        { "Settings.ClearConfirm", { "确认清空所有已记录的流量数据？", "Clear all recorded traffic history?" } },
        { "Settings.InvalidPort", { "端口必须为 1–65535。", "Port must be between 1 and 65535." } },
        { "Settings.DiagSection", { "探针遥测与诊断日志", "Telemetry Health & Logs" } },
        { "Settings.ExportDiag", { "导出诊断报告", "Export Diagnostics" } },
        { "Settings.DiagExportDone", { "诊断报告已导出至：{0}", "Diagnostics exported to: {0}" } },

        // 日历与日期区间浮层
        { "Calendar.MonthTitle", { "{0} 年 {1} 月", "{0}-{1}" } },
        { "Calendar.Today", { "今日", "Today" } },
        { "Calendar.DaysAgo7", { "7 天前", "7D Ago" } },
        { "Calendar.DaysAgo30", { "30 天前", "30D Ago" } },
        { "Calendar.Last7Days", { "近 7 天", "Last 7D" } },
        { "Calendar.Last30Days", { "近 30 天", "Last 30D" } },
        { "Calendar.ThisMonth", { "本月", "This Month" } },
        { "RangePopup.Title", { "自定义日期范围", "Custom Date Range" } },
        { "RangePopup.Start", { "开始日期", "Start Date" } },
        { "RangePopup.End", { "结束日期", "End Date" } },
        { "RangePopup.Apply", { "应用", "Apply" } },
        { "RangePopup.Cancel", { "取消", "Cancel" } },

        // 右键上下文菜单
        { "Ctx.DrillDown", { "按此项筛选流量", "Filter Traffic by This" } },
        { "Ctx.InspectInAnalytics", { "在分析页查看历史", "Inspect History in Analytics" } },
        { "Ctx.CloseConnection", { "断开此代理连接", "Close Proxy Connection" } },
        { "Ctx.CloseProcessConns", { "断开该进程全部代理连接", "Close All Connections for Process" } },
        { "Ctx.CopyClashDirect", { "快速复制直连规则 (DIRECT)", "Quick Copy DIRECT Rule" } },
        { "Ctx.CopyClashReject", { "快速复制拦截规则 (REJECT)", "Quick Copy REJECT Rule" } },
        { "Ctx.CopyRootDirect", { "复制根域名直连 ({0})", "Copy Root Domain DIRECT ({0})" } },
        { "Ctx.OpenRuleBuilder", { "创建代理分流规则...", "Create Routing Rule..." } },
        { "Ctx.AddToWatchlist", { "添加到定向监控...", "Add to Watchlist..." } },
        { "Ctx.OpenProcessDir", { "转到进程目录", "Open Process Folder" } },
        { "Ctx.ProcessDirNotFound", { "未找到进程“{0}”的可执行文件路径（进程可能已退出或受系统保护）。", "Could not locate executable path for \"{0}\" (the process may have exited or be protected)." } },
        { "Ctx.CopySubmenu", { "复制字段", "Copy Field" } },
        { "Ctx.CopyName", { "复制名称", "Copy Name" } },
        { "Ctx.CopyHost", { "复制目标主机", "Copy Host" } },
        { "Ctx.CopyEndpoint", { "复制目标 IP:端口", "Copy Endpoint" } },
        { "Ctx.CopyClientIp", { "复制来源客户端 IP", "Copy Client IP" } },
        { "Ctx.CopyProcess", { "复制进程名", "Copy Process" } },
        { "Ctx.RuleCopied", { "已复制规则至剪贴板", "Rule copied to clipboard" } },
        { "Ctx.TextCopied", { "已复制至剪贴板", "Copied to clipboard" } },
        { "Ctx.WatchEdit", { "编辑规则...", "Edit Rule..." } },
        { "Ctx.WatchToggle", { "启用 / 停用规则", "Toggle Enable / Disable" } },
        { "Ctx.WatchClone", { "克隆规则", "Clone Rule" } },
        { "Ctx.WatchDelete", { "删除规则", "Delete Rule" } },

        // 规则生成器弹窗
        { "RuleDlg.Title", { "创建代理分流规则", "Create Routing Rule" } },
        { "RuleDlg.ChipRoot", { "根域名", "Root Domain" } },
        { "RuleDlg.ChipHost", { "完整域名", "Full Host" } },
        { "RuleDlg.ChipProcess", { "进程名", "Process" } },
        { "RuleDlg.ChipIp", { "IP / 网段", "IP / CIDR" } },
        { "RuleDlg.ChipPort", { "端口", "Port" } },
        { "RuleDlg.ChipSrcIp", { "来源 IP", "Client IP" } },
        { "RuleDlg.ChipInPort", { "入站端口", "In Port" } },
        { "RuleDlg.Kernel", { "代理内核", "Proxy Kernel" } },
        { "RuleDlg.MatchType", { "匹配类型", "Match Type" } },
        { "RuleDlg.Value", { "匹配目标", "Match Value" } },
        { "RuleDlg.Target", { "出站策略", "Target / Outbound" } },
        { "RuleDlg.Preview", { "规则预览", "Rule Preview" } },
        { "RuleDlg.Copy", { "复制规则", "Copy Rule" } },
        { "RuleDlg.Copied", { "已复制到剪贴板", "Copied" } },
        { "RuleDlg.Close", { "关闭", "Close" } },

        // 定向监控规则编辑弹窗
        { "WatchDlg.Title", { "定向监控规则", "Watch Rule" } },
        { "WatchDlg.Name", { "规则名称", "Rule Name" } },
        { "WatchDlg.Ip", { "目标 IP / CIDR", "Target IP / CIDR" } },
        { "WatchDlg.Port", { "目标端口 / 范围", "Target Port / Range" } },
        { "WatchDlg.Protocol", { "协议", "Protocol" } },
        { "WatchDlg.Process", { "进程过滤", "Process Filter" } },
        { "WatchDlg.Host", { "域名过滤", "Host Filter" } },
        { "WatchDlg.Outbound", { "出站过滤", "Outbound Filter" } },
        { "WatchDlg.ExclProc", { "排除进程", "Exclude Process" } },
        { "WatchDlg.ExclHost", { "排除域名", "Exclude Host" } },
        { "WatchDlg.QuotaMb", { "单日告警 (MB)", "Daily Alert (MB)" } },
        { "WatchDlg.RateMbps", { "速率告警 (MB/s)", "Rate Alert (MB/s)" } },
        { "WatchDlg.Enabled", { "启用规则", "Enabled" } },
        { "WatchDlg.Cancel", { "取消", "Cancel" } },
        { "WatchDlg.Save", { "保存", "Save" } },

        // 托盘与导出弹窗
        { "Tray.Open", { "打开 TrafficLens", "Open TrafficLens" } },
        { "Tray.Exit", { "退出", "Exit" } },
        { "Export.Title", { "导出流量数据", "Export Traffic Data" } },
        { "Export.Done", { "已导出至：{0}", "Exported to: {0}" } },
        { "Export.Failed", { "导出失败，请检查目标路径权限或文件是否被占用。", "Export failed. Verify path permissions or file locks." } },
        { "Export.Running", { "正在后台流式导出数据...", "Streaming export in background..." } },
        { "ExportDlg.Title", { "导出流量数据", "Export Traffic Data" } },
        { "ExportDlg.Subtitle", { "后台流式导出，支持原始小时明细与聚合报表", "Background streaming export for raw details and summaries" } },
        { "ExportDlg.ModeLabel", { "导出格式", "Export Format" } },
        { "ExportDlg.Mode.RawCsv", { "原始明细 CSV", "Raw CSV" } },
        { "ExportDlg.Mode.ProcCsv", { "进程汇总 CSV", "Process CSV" } },
        { "ExportDlg.Mode.HostCsv", { "域名汇总 CSV", "Host CSV" } },
        { "ExportDlg.Mode.RawJson", { "原始明细 JSONL", "Raw JSONL" } },
        { "ExportDlg.Anonymize", { "脱敏导出（隐藏域名与目标 IP）", "Anonymize hostnames and destination IPs" } },
        { "ExportDlg.ScopeLabel", { "流量口径", "Traffic Scope" } },
        { "ExportDlg.RangeLabel", { "日期范围", "Date Range" } },
        { "ExportDlg.DateSpanLabel", { "起止日期", "Date Span" } },
        { "ExportDlg.To", { "至", "to" } },
        { "ExportDlg.Confirm", { "选择路径并导出", "Choose Path & Export" } },
        { "ExportDlg.Cancel", { "取消", "Cancel" } },

        // 通用
        { "Common.Prompt", { "提示", "Notice" } },
        { "Common.Confirm", { "确认", "Confirm" } },
        { "Common.Error", { "错误", "Error" } },
        { "Common.AlreadyRunning", { "TrafficLens 已在后台运行，请在系统托盘打开。", "TrafficLens is already running in the system tray." } },
        { "Common.DbRecovered", { "检测到数据库文件损坏，已自动备份旧库并重建新数据库。", "Database corruption detected; backed up old DB and initialized a clean one." } },
        { "State.Enabled", { "启用", "On" } },
        { "State.Disabled", { "停用", "Off" } },

        // 预设规则本地化名称（按 ID 查找）
        { "Preset.default-https", { "HTTPS (443)", "HTTPS (443)" } },
        { "Preset.default-quic",  { "QUIC / HTTP3 (443)", "QUIC / HTTP3 (443)" } },
        { "Preset.default-http",  { "HTTP (80)", "HTTP (80)" } },
        { "Preset.default-dns",   { "DNS (53)", "DNS (53)" } },
        { "Preset.default-ssh",   { "SSH (22)", "SSH (22)" } },
        { "Preset.default-rdp",   { "远程桌面 RDP (3389)", "RDP (3389)" } },
        { "Preset.default-smb",   { "文件共享 SMB (445)", "SMB (445)" } },
        { "Preset.default-mail",  { "邮件协议 (25/465/587/993)", "Mail (25/465/587/993)" } },
        { "Preset.default-db",    { "数据库端口 (3306/5432/6379)", "DB (3306/5432/6379)" } }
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
    std::lock_guard<std::mutex> lock(g_langMutex);
    g_currentLang = EqualsIgnoreCase(langCode, "en-US") ? "en-US" : "zh-CN";
}

const std::string& Localization::CurrentLanguage() {
    std::lock_guard<std::mutex> lock(g_langMutex);
    return g_currentLang;
}

std::string Localization::T(std::string_view key) {
    const auto& tbl = GetTable();
    auto it = tbl.find(key);
    if (it == tbl.end()) return std::string(key);
    std::string lang;
    {
        std::lock_guard<std::mutex> lock(g_langMutex);
        lang = g_currentLang;
    }
    return lang == "en-US" ? it->second.en : it->second.zh;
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

std::string Localization::F2(std::string_view key, std::string_view a0, std::string_view a1) {
    std::string s = T(key);
    size_t p0 = s.find("{0}");
    if (p0 != std::string::npos) s.replace(p0, 3, a0);
    size_t p1 = s.find("{1}");
    if (p1 != std::string::npos) s.replace(p1, 3, a1);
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
