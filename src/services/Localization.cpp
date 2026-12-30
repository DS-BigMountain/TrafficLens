#include "Localization.h"
#include "../common/Types.h"
#include <windows.h>
#include <atomic>
#include <unordered_map>

namespace tl {

namespace {

std::atomic<bool> g_isEnglish{ false };

struct LangPair {
    const char* zh;
    const char* en;
    const wchar_t* zhW;
    const wchar_t* enW;
};

#define TL_LOC(key, zhLiteral, enLiteral) { key, { zhLiteral, enLiteral, L##zhLiteral, L##enLiteral } }

const std::unordered_map<std::string_view, LangPair>& GetTable() {
    static const std::unordered_map<std::string_view, LangPair> table = {
        // 左侧导航与全局控制
        TL_LOC("Nav.Overview", "总览", "Overview"),
        TL_LOC("Nav.Audit", "流量审计", "Traffic Audit"),
        TL_LOC("Nav.Live", "实时流量", "Live Traffic"),
        TL_LOC("Nav.Watchlist", "监控规则", "Watch Rules"),
        TL_LOC("Nav.ProcessProxy", "进程代理", "Process Proxy"),
        TL_LOC("Nav.Settings", "系统设置", "Settings"),

        TL_LOC("Toolbar.Range.Today", "今日", "Today"),
        TL_LOC("Toolbar.Range.7d", "7 天", "7D"),
        TL_LOC("Toolbar.Range.30d", "30 天", "30D"),
        TL_LOC("Toolbar.Range.All", "全部", "All"),
        TL_LOC("Toolbar.Range.Custom", "自定义", "Custom"),
        TL_LOC("Toolbar.Refresh", "刷新 (F5)", "Refresh (F5)"),
        TL_LOC("Toolbar.Scope.All", "全部", "All"),
        TL_LOC("Toolbar.Scope.Proxy", "代理", "Proxy"),
        TL_LOC("Toolbar.Scope.Direct", "直连", "Direct"),
        TL_LOC("Toolbar.Scope.System", "系统", "System"),
        TL_LOC("Toolbar.Scope.Reject", "拦截", "Reject"),
        TL_LOC("Toolbar.Scope.Error", "异常", "Errors"),

        // 探针状态与健康诊断（100% 本地化，替代探针内硬编码）
        TL_LOC("Status.Proxy", "代理", "Proxy"),
        TL_LOC("Status.Etw", "ETW", "ETW"),
        TL_LOC("Status.Connected", "已连接", "Connected"),
        TL_LOC("Status.Waiting", "等待内核", "Waiting"),
        TL_LOC("Status.Disconnected", "未连接", "Offline"),
        TL_LOC("Status.Disabled", "未启用", "Off"),
        TL_LOC("Status.Running", "运行中", "Active"),
        TL_LOC("Status.NeedAdmin", "需管理员", "Admin Req."),

        TL_LOC("Probe.Proxy.Starting", "正在探测代理控制接口...", "Probing proxy controller..."),
        TL_LOC("Probe.Proxy.Waiting", "等待本地代理内核启动...", "Waiting for local proxy core..."),
        TL_LOC("Probe.Proxy.Connected", "已连接 {0} · 活跃 {1}", "Connected {0} · {1} active"),
        TL_LOC("Probe.Proxy.Disconnected", "连接中断，等待重试：{0}", "Disconnected, retrying: {0}"),
        TL_LOC("Probe.Proxy.Stopped", "代理探针已停止", "Proxy probe stopped"),
        TL_LOC("Probe.Proxy.NoPipe", "未发现本地代理命名管道", "No local proxy named pipe found"),
        TL_LOC("Probe.Proxy.TestOkPipe", "已连通命名管道 {0}（内核：{1}）", "Connected to named pipe {0} (Core: {1})"),
        TL_LOC("Probe.Proxy.TestOkTcp", "已连通控制器 {0}（内核：{1}）", "Connected to controller {0} (Core: {1})"),
        TL_LOC("Probe.Proxy.TestFail", "连接失败：{0}", "Connection failed: {0}"),

        TL_LOC("Probe.Etw.NeedAdmin", "ETW 采集需要管理员权限", "ETW capture requires Administrator privileges"),
        TL_LOC("Probe.Etw.Starting", "正在启动私有 ETW 网络追踪会话...", "Starting private ETW network session..."),
        TL_LOC("Probe.Etw.Running", "ETW 私有会话运行中 · 活跃流 {0}", "ETW private session active · {0} flows"),
        TL_LOC("Probe.Etw.Reconnecting", "ETW 会话已中断，正在自动恢复...", "ETW session interrupted, auto-recovering..."),
        TL_LOC("Probe.Etw.StartFailed", "ETW 会话启动失败（错误码 {0}）", "ETW session start failed (error {0})"),
        TL_LOC("Probe.Etw.Stopped", "ETW 探针已停止", "ETW probe stopped"),

        // KPI 与总览视图
        TL_LOC("Kpi.AllTotal", "去重总流量", "Total Traffic"),
        TL_LOC("Kpi.ProxyTotal", "代理流量", "Proxy Traffic"),
        TL_LOC("Kpi.DirectTotal", "直连流量", "Direct Traffic"),
        TL_LOC("Kpi.SystemTotal", "系统直通", "System ETW"),
        TL_LOC("Overview.TrendTitle", "流量时序趋势", "Traffic Timeline"),
        TL_LOC("Overview.TrendHourly", "按小时统计", "Hourly"),
        TL_LOC("Overview.TrendDaily", "按日统计", "Daily"),
        TL_LOC("Overview.TrendEmpty", "暂无流量记录", "No traffic records"),
        TL_LOC("Overview.TopProcesses", "应用流量排行", "Top Applications"),
        TL_LOC("Overview.RouteDist", "去向与策略分布", "Route & Host Breakdown"),
        TL_LOC("Overview.TabOutbound", "出站策略", "Outbounds"),
        TL_LOC("Overview.TabHosts", "目标域名", "Top Hosts"),
        TL_LOC("Audit.RightTab.Inbounds", "接入端口", "Inbounds"),
        TL_LOC("Audit.RightTab.Timeline", "连接时间线", "Timeline"),
        TL_LOC("Audit.RightTab.Procs", "关联进程", "Processes"),
        TL_LOC("Audit.RightTab.Clients", "来源设备", "Clients"),
        TL_LOC("Audit.TimelineEmpty", "暂无连接记录", "No records"),
        TL_LOC("Overview.LiveBandwidth", "实时带宽", "Live Throughput"),
        TL_LOC("Overview.LiveConnections", "实时活跃连接", "Live Active Flows"),
        TL_LOC("Overview.ViewLive", "全部连接 →", "All Flows →"),
        TL_LOC("Overview.LiveEmpty", "暂无活跃连接", "No active connections"),
        TL_LOC("Overview.ViewAll", "全部明细 →", "View All →"),
        TL_LOC("Overview.ResultCount", "共 {0} 项", "{0} items"),
        TL_LOC("Overview.Mode.Combined", "树形明细", "Tree"),
        TL_LOC("Overview.Mode.Flat", "扁平排行", "Flat"),
        TL_LOC("Overview.Limit.All", "全部", "All"),
        TL_LOC("Overview.ActiveBadge", "活跃 {0}", "{0} active"),
        TL_LOC("Common.Other", "其他", "Other"),

        // 多维分析与面包屑下钻
        TL_LOC("Audit.Dim.Process", "进程", "Process"),
        TL_LOC("Audit.Dim.Client", "来源设备", "Clients"),
        TL_LOC("Audit.Dim.Host", "域名", "Host"),
        TL_LOC("Audit.Dim.Ip", "目标 IP", "Dest IP"),
        TL_LOC("Audit.Dim.Port", "端口", "Port"),
        TL_LOC("Audit.Dim.Rule", "规则", "Rule"),
        TL_LOC("Audit.Dim.Outbound", "节点", "Outbound"),
        TL_LOC("Audit.Dim.Logs", "日志", "Logs"),
        TL_LOC("Audit.Dim.Live", "实时连接", "Live"),
        TL_LOC("Audit.Search", "搜索进程、域名、IP、端口、规则、节点...", "Search process, host, IP, port, rule, node..."),
        TL_LOC("Audit.SearchBtn", "搜索", "Search"),
        TL_LOC("Audit.Logs.Search", "过滤日志内容、进程、域名、IP、规则、错误...", "Filter logs, process, host, IP, rule, error..."),
        TL_LOC("Audit.Logs.Level.All", "全部", "ALL"),
        TL_LOC("Audit.Logs.Level.Debug", "DEBUG", "DEBUG"),
        TL_LOC("Audit.Logs.Level.Info", "INFO", "INFO"),
        TL_LOC("Audit.Logs.Level.Warning", "WARNING", "WARNING"),
        TL_LOC("Audit.Logs.Level.Error", "ERROR", "ERROR"),
        TL_LOC("Audit.Logs.BackToLatest", "回到最新", "Back to Latest"),
        TL_LOC("Audit.Logs.Clear", "清除", "Clear"),
        TL_LOC("Audit.Logs.Restore", "显示历史", "History"),
        TL_LOC("Audit.Logs.CopyLine", "复制日志", "Copy Log"),
        TL_LOC("Audit.Logs.CopySelected", "复制选中", "Copy Selection"),
        TL_LOC("Audit.Logs.Empty", "暂无日志", "No logs"),
        TL_LOC("Audit.Logs.CountSummary", "共 {0} 条日志", "{0} log entries"),
        TL_LOC("Audit.Logs.StreamLive", "实时日志流已连接", "Live log stream active"),
        TL_LOC("Audit.Logs.StreamPaused", "实时日志已暂停", "Live log paused"),
        TL_LOC("Audit.Logs.StreamHistory", "历史记录模式", "History mode"),
        TL_LOC("Audit.Logs.ViewLocked", "视图已锁定", "View locked"),
        TL_LOC("Audit.Logs.ViewLockedNew", "有新日志", "New logs"),
        TL_LOC("Audit.LiveCount", "活跃：{0} / {1}", "Active: {0} / {1}"),
        TL_LOC("Audit.ClearDrill", "清除筛选", "Reset Filters"),
        TL_LOC("Audit.ConnCountFmt", "{0} 次连接", "{0} conns"),
        TL_LOC("Audit.FailCountFmt", "{0} 次失败", "{0} fails"),
        TL_LOC("Audit.FailBadgeShort", "异常 {0}", "{0} err"),
        TL_LOC("Inspector.ConnMetricsOnly", "连接 {0} 次", "{0} conns"),
        TL_LOC("Inspector.FailMetricsOnly", "失败 {0} 次", "{0} fails"),
        TL_LOC("Event.Kind.DialError", "建连失败", "Dial Error"),
        TL_LOC("Event.Kind.Reject", "规则拦截", "Rejected"),
        TL_LOC("Event.Kind.RelayError", "中继失败", "Relay Error"),
        TL_LOC("Event.Kind.HourlyHist", "历史时段", "Hourly"),
        TL_LOC("Audit.SelectedPrefix", "当前项 · {0}：", "Selected · {0}: "),
        TL_LOC("Inspector.Inbounds", "接入方式与端口", "Inbound Channels"),
        TL_LOC("Inspector.BtnDrill", "按此筛选", "Filter"),
        TL_LOC("Inspector.BtnRule", "生成规则", "Rule"),
        TL_LOC("Inspector.BtnWatch", "监控", "Watch"),
        TL_LOC("Inspector.BtnFolder", "目录", "Folder"),

        // 客户端与热点接入标签
        TL_LOC("Client.Local", "本机", "Local"),
        TL_LOC("Client.Hotspot", "热点", "Hotspot"),
        TL_LOC("Client.Lan", "局域网", "LAN"),

        // 实时流量工作台
        TL_LOC("Live.Pause", "暂停记录", "Pause"),
        TL_LOC("Live.Resume", "继续记录", "Resume"),
        TL_LOC("Live.PausedTag", "已暂停记录", "Paused"),
        TL_LOC("Live.Search", "搜索进程、域名、IP、来源设备、规则、节点...", "Search process, host, IP, client, rule, node..."),
        TL_LOC("Live.ConnClosed", "已向代理内核发送断开连接指令。", "Close request sent to proxy core."),
        TL_LOC("Live.ConnCloseFail", "断开连接失败：{0}", "Failed to close connection: {0}"),

        // 通用列标题
        TL_LOC("Col.Process", "进程", "Process"),
        TL_LOC("Col.Client", "来源 / 接入", "Client / Inbound"),
        TL_LOC("Col.RouteSummary", "去向 / 分流", "Route"),
        TL_LOC("Col.Host", "目标主机", "Host"),
        TL_LOC("Col.TrafficUsage", "流量占用", "Usage"),
        TL_LOC("Col.Total", "总流量", "Total"),
        TL_LOC("Col.Share", "占比", "Share"),
        TL_LOC("Col.Download", "下载", "Download"),
        TL_LOC("Col.Upload", "上传", "Upload"),
        TL_LOC("Col.DownRate", "下载速率", "Down Rate"),
        TL_LOC("Col.UpRate", "上传速率", "Up Rate"),
        TL_LOC("Col.Type", "类型", "Type"),
        TL_LOC("Col.Target", "目标主机 / 端点", "Target"),
        TL_LOC("Col.Endpoint", "目标 IP:端口", "Dest IP:Port"),
        TL_LOC("Col.Protocol", "协议", "Proto"),
        TL_LOC("Col.Rule", "命中规则", "Rule"),
        TL_LOC("Col.Outbound", "出站", "Outbound"),
        TL_LOC("Col.Chain", "策略链", "Policy Chain"),
        TL_LOC("Col.Duration", "时长", "Age"),
        TL_LOC("Col.Rate", "实时速率", "Rate"),
        TL_LOC("Col.RuleName", "规则名称", "Rule Name"),
        TL_LOC("Col.Condition", "匹配条件", "Condition"),
        TL_LOC("Col.Alert", "告警阈值", "Alert"),
        TL_LOC("Col.ActiveCount", "活跃", "Active"),
        TL_LOC("Col.PeriodTotal", "周期累计", "Period Total"),
        TL_LOC("Col.LogTime", "时间", "Time"),
        TL_LOC("Col.LogLevel", "级别", "Level"),
        TL_LOC("Col.LogModule", "模块", "Module"),
        TL_LOC("Col.LogMessage", "日志内容", "Message"),

        // 定向监控
        TL_LOC("Watch.Add", "新建规则", "New Rule"),
        TL_LOC("Watch.Edit", "编辑", "Edit"),
        TL_LOC("Watch.Delete", "删除", "Delete"),
        TL_LOC("Watch.ResetPresets", "恢复预设", "Reset Presets"),
        TL_LOC("Watch.ResetConfirm", "确认恢复默认预设规则？", "Restore default preset rules?"),
        TL_LOC("Watch.RulesTitle", "定向监控规则", "Watch Rules"),
        TL_LOC("Watch.DetailEmpty", "命中明细", "Matched Flows"),
        TL_LOC("Watch.DetailSelected", "命中明细 — {0}", "Matched Flows — {0}"),
        TL_LOC("Watch.DetailSearch", "筛选命中记录...", "Filter matched flows..."),
        TL_LOC("Watch.DetailHistory", "历史明细", "History"),
        TL_LOC("Watch.DetailLive", "实时活跃", "Live Active"),
        TL_LOC("Watch.SelectFirst", "请先选择一条规则。", "Please select a rule first."),
        TL_LOC("Watch.DeleteConfirm", "确认删除规则“{0}”？", "Delete watch rule \"{0}\"?"),
        TL_LOC("Watch.AlertQuotaHit", "定向监控配额告警：{0} 今日流量已达 {1}", "Watchlist Quota Alert: {0} reached {1} today"),
        TL_LOC("Watch.AlertRateHit", "定向监控速率告警：{0} 当前速率 {1}", "Watchlist Rate Alert: {0} current rate {1}"),
        TL_LOC("Watch.Validate.EmptyName", "规则名称不能为空。", "Rule name cannot be empty."),
        TL_LOC("Watch.Validate.BadCidr", "无效的 IP 或 CIDR 网段：{0}", "Invalid IP or CIDR block: {0}"),
        TL_LOC("Watch.Validate.BadPort", "无效端口：{0}", "Invalid port: {0}"),

        // 设置中心（分类导航）
        TL_LOC("Settings.Cat.General", "常规与外观", "General & Theme"),
        TL_LOC("Settings.Cat.Probes", "采集与去重", "Probes & Dedup"),
        TL_LOC("Settings.Cat.Storage", "存储与维护", "Storage & Data"),
        TL_LOC("Settings.Cat.Diagnostics", "诊断与日志", "Diagnostics"),

        TL_LOC("Settings.CardDisplay", "显示与外观", "Display & Appearance"),
        TL_LOC("Settings.CardBehavior", "窗口与开机常驻", "Window & Startup"),
        TL_LOC("Settings.CardPrivilege", "采集权限", "Capture Privileges"),
        TL_LOC("Settings.LanguageLabel", "显示语言", "Display Language"),
        TL_LOC("Settings.ThemeLabel", "外观主题", "Appearance Theme"),
        TL_LOC("Settings.UiScaleLabel", "界面缩放", "UI Scale"),
        TL_LOC("Settings.Theme.System", "跟随系统", "System"),
        TL_LOC("Settings.Theme.Light", "浅色", "Light"),
        TL_LOC("Settings.Theme.Dark", "深色", "Dark"),
        TL_LOC("Settings.RememberWin", "记住窗口位置与尺寸", "Remember Window Geometry"),
        TL_LOC("Settings.Autostart", "开机静默启动至托盘", "Start Minimized at Logon"),
        TL_LOC("Settings.ElevatedAutostart", "计划任务高权限静默自启", "Elevated Task Scheduler Logon"),
        TL_LOC("Settings.Tip.ElevatedAutostart",
            "通过 Windows 计划任务以最高权限在登录时静默启动，使 ETW 内核采集与进程透明代理无需每次手动确认 UAC 提权弹窗。",
            "Starts silently with highest privileges at logon via Windows Task Scheduler so ETW kernel capture and transparent process proxying run without repeated UAC prompts."),
        TL_LOC("Settings.Tip.UseWebSocket",
            "经代理 WebSocket 控制接口持续推送实时连接快照，显著降低延迟与轮询开销；关闭后将自动退回定时 HTTP 轮询模式。",
            "Streams live connection snapshots continuously over the proxy WebSocket controller API for lower latency and overhead; disable to fall back to periodic HTTP polling."),
        TL_LOC("Settings.Tip.DualDedup",
            "联合代理控制接口与 Windows ETW 内核探针，自动剔除代理内核及本地中继产生的重复流量，避免代理连接被双倍统计。",
            "Correlates the proxy control API with Windows ETW kernel events to exclude proxy-core and local-relay traffic, preventing double counting of proxied connections."),
        TL_LOC("Settings.Tip.IgnoreLan",
            "在 ETW 内核采集阶段过滤局域网内网互访流量，使流量审计结果聚焦于公网出站通信。",
            "Filters local LAN peer-to-peer traffic during ETW kernel capture so traffic audits focus on public internet traffic."),
        TL_LOC("Settings.MinToTray", "关闭窗口时最小化至托盘", "Minimize to Tray on Close"),

        TL_LOC("Settings.ProbeSection", "采集引擎与代理控制接口", "Capture Probes & Controller API"),
        TL_LOC("Settings.ProbeMode", "运行模式", "Probe Mode"),
        TL_LOC("Settings.Probe.ProxyShort", "代理探针", "Proxy"),
        TL_LOC("Settings.Probe.EtwShort", "ETW 探针", "ETW"),
        TL_LOC("Settings.Probe.DualShort", "双探针", "Dual"),
        TL_LOC("Settings.PrivilegeLabel", "运行权限", "Privilege"),
        TL_LOC("Settings.AdminBadgeYes", "管理员 · 已就绪", "Administrator · Ready"),
        TL_LOC("Settings.AdminBadgeNo", "标准用户", "Standard User"),
        TL_LOC("Settings.Elevate", "管理员重启", "Restart as Admin"),
        TL_LOC("Settings.ProxySection", "代理控制接口", "Proxy Controller"),
        TL_LOC("Settings.AutoPipe", "自动发现命名管道", "Auto-detect Named Pipe"),
        TL_LOC("Settings.ManualTcp", "自定义 TCP 接口", "Custom TCP Endpoint"),
        TL_LOC("Settings.UseWebSocket", "启用 WebSocket 实时流", "Enable WebSocket Stream"),
        TL_LOC("Settings.DualDedup", "双探针自动去重", "Dual-Mode Deduplication"),
        TL_LOC("Settings.IgnoreLan", "ETW 忽略局域网私网流量", "ETW Ignore Private LAN Traffic"),
        TL_LOC("Settings.PollInterval", "轮询/落盘间隔", "Poll / Flush"),
        TL_LOC("Settings.Host", "主机 / IP", "Host / IP"),
        TL_LOC("Settings.TestConn", "测试连接", "Test Connection"),
        TL_LOC("Settings.Testing", "测试中...", "Testing..."),
        TL_LOC("Settings.Reconnect", "重新连接探针", "Reconnect Probes"),

        TL_LOC("Settings.DataSection", "存储与数据维护", "Storage & Maintenance"),
        TL_LOC("Settings.DbStatsSummary", "数据库：{0}（WAL {1}）", "Database: {0} (WAL {1})"),
        TL_LOC("Settings.DbRowsSummary", "小时记录 {0} 条 · 统计跨度 {1}", "{0} hourly rows · Span: {1}"),
        TL_LOC("Settings.AutoPruneLabel", "自动留存清理", "Auto-Prune Retention"),
        TL_LOC("Settings.AutoPrune.OffShort", "关闭", "Off"),
        TL_LOC("Settings.AutoPrune.7dShort", "7 天", "7D"),
        TL_LOC("Settings.AutoPrune.30dShort", "30 天", "30D"),
        TL_LOC("Settings.AutoPrune.90dShort", "90 天", "90D"),
        TL_LOC("Settings.AutoPrune.180dShort", "180 天", "180D"),
        TL_LOC("Settings.AutoPrune.365dShort", "365 天", "365D"),
        TL_LOC("Settings.ManualPruneLabel", "手动删除指定日期之前", "Delete Logs Before Date"),
        TL_LOC("Settings.ManualPruneBtn", "执行清理", "Delete Before"),
        TL_LOC("Settings.ManualPruneConfirm", "确认删除 {0} 之前的所有流量记录？", "Delete all traffic logs before {0}?"),
        TL_LOC("Settings.ManualPruneDone", "已清理 {0} 条历史记录。", "Deleted {0} historical records."),
        TL_LOC("Settings.BackupDb", "备份数据库", "Backup DB"),
        TL_LOC("Settings.RestoreDb", "恢复数据库", "Restore DB"),
        TL_LOC("Settings.ExportConfig", "导出配置", "Export Config"),
        TL_LOC("Settings.ImportConfig", "导入配置", "Import Config"),
        TL_LOC("Settings.BackupDone", "数据库已备份至：{0}", "Database backed up to: {0}"),
        TL_LOC("Settings.RestoreConfirm", "恢复备份将替换当前数据库并重载数据，确认继续？", "Restoring a backup replaces the current database and reloads data. Continue?"),
        TL_LOC("Settings.RestoreDone", "数据库已恢复并完成重载。", "Database restored and reloaded."),
        TL_LOC("Settings.ConfigExportDone", "配置已导出至：{0}", "Config exported to: {0}"),
        TL_LOC("Settings.ConfigImportDone", "配置已导入并生效。", "Config imported and applied."),
        TL_LOC("Settings.Save", "保存设置", "Save Settings"),
        TL_LOC("Settings.OpenDataDir", "打开数据目录", "Open Data Folder"),
        TL_LOC("Settings.ClearDb", "清空数据库", "Clear Database"),
        TL_LOC("Settings.Saved", "设置已保存并生效。", "Settings saved and applied."),
        TL_LOC("Settings.Cleared", "已清空全部历史流量记录。", "All traffic history cleared."),
        TL_LOC("Settings.UnsavedHint", "未保存", "Unsaved"),
        TL_LOC("Settings.ClearConfirm", "确认清空所有已记录的流量数据？", "Clear all recorded traffic history?"),
        TL_LOC("Settings.InvalidPort", "端口必须为 1–65535。", "Port must be between 1 and 65535."),
        TL_LOC("Settings.DiagSection", "探针遥测与诊断日志", "Telemetry Health & Logs"),
        TL_LOC("Settings.ExportDiag", "导出诊断报告", "Export Diagnostics"),
        TL_LOC("Settings.DiagExportDone", "诊断报告已导出至：{0}", "Diagnostics exported to: {0}"),
        TL_LOC("Diag.Proxy", "代理", "Proxy"),
        TL_LOC("Diag.Core", "内核", "Core"),
        TL_LOC("Diag.Etw", "ETW", "ETW"),
        TL_LOC("Diag.Dropped", "丢弃", "Dropped"),
        TL_LOC("Diag.DedupExcluded", "去重排除", "Dedup Excluded"),
        TL_LOC("Diag.SqliteFlush", "落盘耗时", "SQLite Flush"),
        TL_LOC("Diag.FlushFailures", "落盘失败", "Flush Failures"),
        TL_LOC("Diag.LogFile", "日志文件", "Log File"),
        TL_LOC("HealthPop.WsStream", "WebSocket 实时流", "WebSocket Stream"),
        TL_LOC("HealthPop.HttpPoll", "HTTP 轮询", "HTTP Polling"),

        // 日历与日期区间浮层
        TL_LOC("Calendar.MonthTitle", "{0} 年 {1} 月", "{0}-{1}"),
        TL_LOC("Calendar.Today", "今日", "Today"),
        TL_LOC("Calendar.DaysAgo7", "7 天前", "7D Ago"),
        TL_LOC("Calendar.DaysAgo30", "30 天前", "30D Ago"),
        TL_LOC("Calendar.Last7Days", "近 7 天", "Last 7D"),
        TL_LOC("Calendar.Last30Days", "近 30 天", "Last 30D"),
        TL_LOC("Calendar.ThisMonth", "本月", "This Month"),
        TL_LOC("RangePopup.Title", "自定义日期范围", "Custom Date Range"),
        TL_LOC("RangePopup.Start", "开始日期", "Start Date"),
        TL_LOC("RangePopup.End", "结束日期", "End Date"),
        TL_LOC("RangePopup.Apply", "应用", "Apply"),
        TL_LOC("RangePopup.Cancel", "取消", "Cancel"),

        // 右键上下文菜单
        TL_LOC("Ctx.DrillDown", "按此项筛选流量", "Filter Traffic by This"),
        TL_LOC("Ctx.InspectInAnalytics", "在分析页查看历史", "Inspect History in Analytics"),
        TL_LOC("Ctx.CloseConnection", "断开此代理连接", "Close Proxy Connection"),
        TL_LOC("Ctx.CloseProcessConns", "断开该进程全部代理连接", "Close All Connections for Process"),
        TL_LOC("Ctx.CopyClashDirect", "快速复制直连规则 (DIRECT)", "Quick Copy DIRECT Rule"),
        TL_LOC("Ctx.CopyClashReject", "快速复制拦截规则 (REJECT)", "Quick Copy REJECT Rule"),
        TL_LOC("Ctx.CopyRootDirect", "复制根域名直连 ({0})", "Copy Root Domain DIRECT ({0})"),
        TL_LOC("Ctx.OpenRuleBuilder", "创建代理分流规则...", "Create Routing Rule..."),
        TL_LOC("Ctx.AddToWatchlist", "添加到定向监控...", "Add to Watchlist..."),
        TL_LOC("Ctx.AddToProcessProxy", "加入进程代理白名单", "Add to Process Proxy Whitelist"),
        TL_LOC("Ctx.OpenProcessDir", "转到进程目录", "Open Process Folder"),
        TL_LOC("Ctx.CopySubmenu", "复制字段", "Copy Field"),
        TL_LOC("Ctx.CopyName", "复制名称", "Copy Name"),
        TL_LOC("Ctx.CopyHost", "复制目标主机", "Copy Host"),
        TL_LOC("Ctx.CopyEndpoint", "复制目标 IP:端口", "Copy Endpoint"),
        TL_LOC("Ctx.CopyClientIp", "复制来源客户端 IP", "Copy Client IP"),
        TL_LOC("Ctx.CopyProcess", "复制进程名", "Copy Process"),
        TL_LOC("Ctx.RuleCopied", "已复制规则至剪贴板", "Rule copied to clipboard"),
        TL_LOC("Ctx.TextCopied", "已复制至剪贴板", "Copied to clipboard"),
        TL_LOC("Ctx.WatchEdit", "编辑规则...", "Edit Rule..."),
        TL_LOC("Ctx.WatchToggle", "启用 / 停用规则", "Toggle Enable / Disable"),
        TL_LOC("Ctx.WatchClone", "克隆规则", "Clone Rule"),
        TL_LOC("Ctx.WatchDelete", "删除规则", "Delete Rule"),

        // 规则生成器弹窗
        TL_LOC("RuleDlg.Title", "创建代理分流规则", "Create Routing Rule"),
        TL_LOC("RuleDlg.ChipRoot", "根域名", "Root Domain"),
        TL_LOC("RuleDlg.ChipHost", "完整域名", "Full Host"),
        TL_LOC("RuleDlg.ChipProcess", "进程名", "Process"),
        TL_LOC("RuleDlg.ChipIp", "IP / 网段", "IP / CIDR"),
        TL_LOC("RuleDlg.ChipPort", "端口", "Port"),
        TL_LOC("RuleDlg.ChipSrcIp", "来源 IP", "Client IP"),
        TL_LOC("RuleDlg.ChipInPort", "入站端口", "In Port"),
        TL_LOC("RuleDlg.Kernel", "代理内核", "Proxy Kernel"),
        TL_LOC("RuleDlg.MatchType", "匹配类型", "Match Type"),
        TL_LOC("RuleDlg.Value", "匹配目标", "Match Value"),
        TL_LOC("RuleDlg.Target", "出站策略", "Target / Outbound"),
        TL_LOC("RuleDlg.Preview", "规则预览", "Rule Preview"),
        TL_LOC("RuleDlg.Copy", "复制规则", "Copy Rule"),
        TL_LOC("RuleDlg.Copied", "已复制到剪贴板", "Copied"),
        TL_LOC("RuleDlg.Close", "关闭", "Close"),

        // 定向监控规则编辑弹窗
        TL_LOC("WatchDlg.Title", "定向监控规则", "Watch Rule"),
        TL_LOC("WatchDlg.Name", "规则名称", "Rule Name"),
        TL_LOC("WatchDlg.Ip", "目标 IP / CIDR", "Target IP / CIDR"),
        TL_LOC("WatchDlg.Port", "目标端口 / 范围", "Target Port / Range"),
        TL_LOC("WatchDlg.Protocol", "协议", "Protocol"),
        TL_LOC("WatchDlg.Process", "进程过滤", "Process Filter"),
        TL_LOC("WatchDlg.Host", "域名过滤", "Host Filter"),
        TL_LOC("WatchDlg.Outbound", "出站过滤", "Outbound Filter"),
        TL_LOC("WatchDlg.ExclProc", "排除进程", "Exclude Process"),
        TL_LOC("WatchDlg.ExclHost", "排除域名", "Exclude Host"),
        TL_LOC("WatchDlg.QuotaMb", "单日告警 (MB)", "Daily Alert (MB)"),
        TL_LOC("WatchDlg.RateMbps", "速率告警 (MB/s)", "Rate Alert (MB/s)"),
        TL_LOC("WatchDlg.CueName", "例如：API Gateway", "e.g. API Gateway"),
        TL_LOC("WatchDlg.CueExclProc", "可选", "Optional"),
        TL_LOC("WatchDlg.CueExclHost", "可选", "Optional"),
        TL_LOC("WatchDlg.CueOff", "0 = 关闭", "0 = Off"),
        TL_LOC("WatchDlg.Enabled", "启用规则", "Enabled"),
        TL_LOC("WatchDlg.Cancel", "取消", "Cancel"),
        TL_LOC("WatchDlg.Save", "保存", "Save"),

        // 托盘与导出弹窗
        TL_LOC("Tray.Open", "打开 TrafficLens", "Open TrafficLens"),
        TL_LOC("Tray.Exit", "退出", "Exit"),
        TL_LOC("Export.Done", "已导出至：{0}", "Exported to: {0}"),
        TL_LOC("Export.Failed", "导出失败，请检查目标路径权限或文件是否被占用。", "Export failed. Verify path permissions or file locks."),
        TL_LOC("Export.Running", "正在后台流式导出数据...", "Streaming export in background..."),
        TL_LOC("ExportDlg.Title", "导出流量数据", "Export Traffic Data"),
        TL_LOC("ExportDlg.ModeLabel", "导出格式", "Export Format"),
        TL_LOC("ExportDlg.Mode.RawCsv", "原始明细 CSV", "Raw CSV"),
        TL_LOC("ExportDlg.Mode.ProcCsv", "进程汇总 CSV", "Process CSV"),
        TL_LOC("ExportDlg.Mode.HostCsv", "域名汇总 CSV", "Host CSV"),
        TL_LOC("ExportDlg.Mode.RawJson", "原始明细 JSONL", "Raw JSONL"),
        TL_LOC("ExportDlg.Anonymize", "脱敏导出", "Anonymize Export"),
        TL_LOC("ExportDlg.ScopeLabel", "流量口径", "Traffic Scope"),
        TL_LOC("ExportDlg.RangeLabel", "日期范围", "Date Range"),
        TL_LOC("ExportDlg.DateSpanLabel", "起止日期", "Date Span"),
        TL_LOC("ExportDlg.To", "至", "to"),
        TL_LOC("ExportDlg.Confirm", "选择路径并导出", "Choose Path & Export"),
        TL_LOC("ExportDlg.Cancel", "取消", "Cancel"),

        // 通用
        TL_LOC("Common.Prompt", "提示", "Notice"),
        TL_LOC("Common.Confirm", "确认", "Confirm"),
        TL_LOC("Common.AlreadyRunning", "TrafficLens 已在运行", "TrafficLens is already running"),
        TL_LOC("Common.DbRecovered", "数据库已备份并重建", "Database backed up and rebuilt"),
        TL_LOC("Common.ProcessPathNotFound", "未找到进程路径", "Process path not found"),

        // 预设规则本地化名称（按 ID 查找）
        TL_LOC("Preset.default-https", "HTTPS (443)", "HTTPS (443)"),
        TL_LOC("Preset.default-quic", "QUIC / HTTP3 (443)", "QUIC / HTTP3 (443)"),
        TL_LOC("Preset.default-http", "HTTP (80)", "HTTP (80)"),
        TL_LOC("Preset.default-dns", "DNS (53)", "DNS (53)"),
        TL_LOC("Preset.default-ssh", "SSH (22)", "SSH (22)"),
        TL_LOC("Preset.default-rdp", "远程桌面 RDP (3389)", "RDP (3389)"),
        TL_LOC("Preset.default-smb", "文件共享 SMB (445)", "SMB (445)"),
        TL_LOC("Preset.default-mail", "邮件协议 (25/465/587/993)", "Mail (25/465/587/993)"),
        TL_LOC("Preset.default-db", "数据库端口 (3306/5432/6379)", "DB (3306/5432/6379)"),

        // 进程级透明代理（Windows Packet Filter -> 标准 SOCKS5 代理网关）
        TL_LOC("Redirect.EngineTitle", "进程透明代理", "Transparent Process Proxy"),
        TL_LOC("Redirect.State.Stopped", "已停用", "Stopped"),
        TL_LOC("Redirect.State.Running", "运行中", "Running"),
        TL_LOC("Redirect.State.DriverMissing", "未安装 NDIS 驱动", "Driver Not Installed"),
        TL_LOC("Redirect.State.DriverStopped", "驱动服务未启动", "Driver Service Stopped"),
        TL_LOC("Redirect.State.NeedAdmin", "需要管理员权限", "Admin Required"),
        TL_LOC("Redirect.State.GatewayMissing", "未检测到 SOCKS5 网关", "No SOCKS5 Gateway"),
        TL_LOC("Redirect.State.GatewayUnavailable", "上游网关不可达", "Gateway Unavailable"),
        TL_LOC("Redirect.State.WaitingForAdapter", "等待网卡就绪", "Waiting for Adapter"),
        TL_LOC("Redirect.State.Degraded", "降级运行", "Degraded"),
        TL_LOC("Redirect.State.FailOpen", "熔断直连中", "Fail-Open Active"),
        TL_LOC("Redirect.State.Error", "引擎异常", "Engine Error"),
        TL_LOC("Redirect.ModeAuto", "自动探测代理端口", "Auto-detect Proxy Port"),
        TL_LOC("Redirect.ModeManual", "手动指定地址", "Manual Endpoint"),
        TL_LOC("Redirect.BypassLan", "局域网私网内核直通", "Bypass LAN in Kernel"),
        TL_LOC("Redirect.LocalSniff", "本地 SNI / Host 嗅探", "Local SNI / Host Sniffing"),
        TL_LOC("Redirect.LocalSniffOnToast", "本地 SNI / Host 嗅探已启用", "Local SNI / Host sniffing enabled"),
        TL_LOC("Redirect.LocalSniffOffToast", "本地 SNI / Host 嗅探已停用", "Local SNI / Host sniffing disabled"),
        TL_LOC("Redirect.FailPolicy.Closed", "Fail-Closed 阻断", "Fail-Closed"),
        TL_LOC("Redirect.FailPolicy.Open", "Fail-Open 直连", "Fail-Open"),
        TL_LOC("Redirect.FailPolicyClosedToast", "已切换为 Fail-Closed", "Fail policy: Fail-Closed"),
        TL_LOC("Redirect.FailPolicyOpenToast", "已切换为 Fail-Open", "Fail policy: Fail-Open"),
        TL_LOC("Redirect.AdvancedToggle", "高级选项", "Advanced"),
        TL_LOC("Redirect.SocksUser", "SOCKS5 用户名", "SOCKS5 User"),
        TL_LOC("Redirect.SocksUserCue", "", ""),
        TL_LOC("Redirect.SocksPass", "SOCKS5 密码", "SOCKS5 Password"),
        TL_LOC("Redirect.SocksPassCue", "", ""),
        TL_LOC("Redirect.DnsUpstream", "DNS 重写上游", "DNS Upstream"),
        TL_LOC("Redirect.DnsUpstreamCue", "1.1.1.1", "1.1.1.1"),
        TL_LOC("Redirect.CustomBypassCidrs", "自定义直连绕过 CIDR", "Custom Direct Bypass CIDRs"),
        TL_LOC("Redirect.CustomBypassCidrsCue", "100.64.0.0/10, 10.10.0.0/16", "100.64.0.0/10, 10.10.0.0/16"),
        TL_LOC("Redirect.Tip.AutoGateway",
            "自动读取已连接代理控制接口的 mixed-port / socks-port 与绑定地址，无需手动填写网关主机及端口。",
            "Automatically reads the connected proxy controller's mixed-port / socks-port and bind address without manually entering gateway host or port."),
        TL_LOC("Redirect.Tip.BypassLan",
            "在驱动内核层放行局域网及保留私网网段（如 192.168.0.0/16、10.0.0.0/8、100.64.0.0/10），确保内网设备、NAS 与路由器直连且零转发开销。",
            "Bypasses LAN and reserved private subnets (e.g., 192.168.0.0/16, 10.0.0.0/8, 100.64.0.0/10) in the kernel filter, keeping local devices, NAS, and routers direct with zero relay overhead."),
        TL_LOC("Redirect.Tip.LocalSniff",
            "建连前以短超时预读首包提取 TLS SNI / HTTP Host（必要时回查本地 DNS 缓存）并以 SOCKS5 域名模式发往上游代理网关，确保域名分流规则准确生效并避免本地 DNS 污染。",
            "Peeks the initial packet with a short timeout to extract TLS SNI or HTTP Host (falling back to the local DNS cache) and forwards to the upstream proxy gateway in SOCKS5 domain mode, ensuring accurate domain routing and preventing local DNS pollution."),
        TL_LOC("Redirect.Tip.FailClosed",
            "当上游代理网关不可达或异常时，继续阻断白名单进程直连出站，严格防止流量回退暴露至本地网络。",
            "Continues blocking direct outbound connections from whitelisted processes when the upstream proxy gateway is unreachable or unhealthy, strictly preventing local-network leaks."),
        TL_LOC("Redirect.Tip.FailOpen",
            "当上游代理网关连续失败触发熔断时，临时放行白名单进程直连以维持基础连通；待后台探活恢复后自动切回代理转发。",
            "Temporarily allows whitelisted processes to bypass directly when consecutive upstream proxy gateway failures trip the circuit breaker, automatically resuming proxy forwarding once health probes recover."),
        TL_LOC("Redirect.Tip.Ipv6Relay",
            "指示本机 IPv6 反射中继是否就绪，决定白名单进程的 IPv6 TCP/UDP 流量是否由代理引擎接管；若未就绪，Fail-Closed 策略将阻断对应 IPv6 出站以防直连泄漏。",
            "Indicates whether the local IPv6 reflection relay is ready to handle whitelisted IPv6 TCP/UDP traffic. If unavailable, Fail-Closed blocks matching IPv6 outbound flows to prevent direct leaks."),
        TL_LOC("Redirect.Tip.SocksAuth",
            "仅在代理入站启用身份认证（如 authentication）时填写（密码经 Windows DPAPI 加密持久化）；未开启认证请保持留空。",
            "Fill only when proxy inbound authentication is enabled (password is persisted encrypted via Windows DPAPI). Leave empty when authentication is disabled."),
        TL_LOC("Redirect.Tip.DnsUpstream",
            "开启 DNS 代理时，将白名单进程发往私网或路由器 53 端口的请求重写至此公共上游并经代理网关转发且还原回包源地址，防止 DNS 泄漏与私网不可达超时。",
            "When DNS proxying is enabled, rewrites whitelisted queries targeting private or router port 53 to this public upstream via the proxy gateway and restores the original reply source address to prevent DNS leaks and private-DNS timeouts."),
        TL_LOC("Redirect.Tip.CustomBypassCidrs",
            "补充默认局域网段之外须始终直连的目标 IP 网段（CIDR 格式，逗号分隔），下发至驱动内核放行表；命中后即使进程在白名单内亦强制直连。",
            "Additional destination IP ranges beyond default LAN subnets that must always bypass directly (comma-separated CIDRs). Installed into the kernel bypass table so matching destinations stay direct even for whitelisted processes."),
        TL_LOC("Redirect.ApplyGateway", "应用网关", "Apply"),
        TL_LOC("Redirect.TestGateway", "检测网关", "Test SOCKS5"),
        TL_LOC("Redirect.TestingGateway", "检测中...", "Testing..."),
        TL_LOC("Redirect.TestOk", "SOCKS5 网关可用：{0}（{1}）", "SOCKS5 gateway reachable: {0} ({1})"),
        TL_LOC("Redirect.TestFail", "SOCKS5 网关不可用：{0}", "SOCKS5 gateway failed: {0}"),
        TL_LOC("Redirect.TestMultiOk", "全部 {0} 个端口可达（主网关 {1}）", "All {0} port(s) reachable (primary {1})"),
        TL_LOC("Redirect.TestMultiPartial", "端口探测部分异常（可达 {0}，异常：{1}）", "Partial port probe failure ({0} reachable; failed: {1})"),
        TL_LOC("Redirect.TestNoPort", "未检测到有效 SOCKS5 监听端口", "No valid SOCKS5 listening port detected"),
        TL_LOC("Redirect.GatewaySaved", "网关配置已生效", "Gateway settings applied"),
        TL_LOC("Redirect.WarnTunOn", "检测到代理客户端 TUN 模式已开启", "Proxy client TUN mode is active"),
        TL_LOC("Redirect.WarnNoAdmin", "需要管理员权限", "Administrator privileges required"),
        TL_LOC("Redirect.WarnNoDriver", "未检测到 NDIS 驱动（ndisrd.sys）", "NDIS driver (ndisrd.sys) not installed"),
        TL_LOC("Redirect.WarnDriverStopped", "NDIS 驱动服务未启动", "NDIS driver service stopped"),
        TL_LOC("Redirect.WarnDriverStoppedDetail", "驱动服务未启动：{0}", "Driver service stopped: {0}"),
        TL_LOC("Redirect.StartDriverService", "启动驱动服务", "Start Service"),
        TL_LOC("Redirect.StartingDriverService", "启动中...", "Starting..."),
        TL_LOC("Redirect.StartDriverOkToast", "NDIS 驱动服务已启动", "NDIS driver service started"),
        TL_LOC("Redirect.StartDriverFailToast", "驱动服务启动失败：{0}", "Failed to start driver service: {0}"),
        TL_LOC("Redirect.DriverRunningBadge", "驱动运行中", "Driver Active"),
        TL_LOC("Redirect.DriverRunningVerBadge", "驱动运行中 v{0}", "Driver v{0}"),
        TL_LOC("Redirect.DriverStoppedBadge", "驱动已安装未启动", "Driver Stopped"),
        TL_LOC("Redirect.DriverMissingBadge", "未安装驱动", "Driver Missing"),
        TL_LOC("Redirect.DriverAccessDeniedBadge", "驱动访问受限", "Driver Denied"),
        TL_LOC("Redirect.DownloadDriver", "下载驱动", "Get Driver"),
        TL_LOC("Redirect.RefreshDriver", "刷新检测", "Re-check"),
        TL_LOC("Redirect.WarnDegraded", "引擎降级：{0}", "Engine degraded: {0}"),
        TL_LOC("Redirect.RelayFailMeta", "中继失败 {0} 次 · {1}", "{0} relay failure(s) · {1}"),
        TL_LOC("Redirect.RelayFailCountOnly", "中继失败 {0} 次", "{0} relay failure(s)"),
        TL_LOC("Redirect.Ipv6ActiveTag", "IPv6 中继已启用", "IPv6 Active"),
        TL_LOC("Redirect.Ipv6InactiveTag", "IPv6 中继未启用", "IPv6 Inactive"),
        TL_LOC("Redirect.KpiGateway", "生效网关", "Active Gateway"),
        TL_LOC("Redirect.KpiActive", "当前转发会话", "Active Sessions"),
        TL_LOC("Redirect.KpiTotal", "累计接管 / 失败", "Total / Failures"),
        TL_LOC("Redirect.KpiBytes", "累计代理吞吐", "Redirected Volume"),
        TL_LOC("Redirect.TagAuto", "自动", "Auto"),
        TL_LOC("Redirect.TagManual", "手动", "Manual"),
        TL_LOC("Redirect.TagUnhealthy", "异常", "Unhealthy"),
        TL_LOC("Redirect.LiveTitle", "转发连接", "Redirected Flows"),
        TL_LOC("Redirect.LogsFilterAll", "全部", "All"),
        TL_LOC("Redirect.AddApp", "添加应用", "Add App"),
        TL_LOC("Redirect.AddDir", "添加目录", "Add Folder"),
        TL_LOC("Redirect.EditRule", "编辑", "Edit"),
        TL_LOC("Redirect.DeleteRule", "删除", "Delete"),
        TL_LOC("Redirect.ColTarget", "目标进程 / 路径", "Target Process / Path"),
        TL_LOC("Redirect.ColAction", "动作", "Action"),
        TL_LOC("Redirect.ColMode", "匹配方式", "Match Mode"),
        TL_LOC("Redirect.ColProto", "转发范围", "Scope"),
        TL_LOC("Redirect.ColTelemetry", "命中 / 活跃", "Hits / Active"),
        TL_LOC("Redirect.ColNote", "备注 / 最近状态", "Note / Last Match"),
        TL_LOC("Redirect.Action.Proxy", "代理", "Proxy"),
        TL_LOC("Redirect.Action.Direct", "直连排除", "Direct"),
        TL_LOC("Redirect.Action.ProxyLong", "经代理转发", "Proxy"),
        TL_LOC("Redirect.Action.DirectLong", "强制直连", "Direct"),
        TL_LOC("Redirect.Scope.DirectBypass", "强制直连", "Force Direct"),
        TL_LOC("Redirect.TelemetryHitsActive", "命中 {0} · 活跃 {1}", "{0} hits · {1} active"),
        TL_LOC("Redirect.TelemetryHitsOnly", "命中 {0}", "{0} hits"),
        TL_LOC("Redirect.TelemetryHits", "命中 {0}", "{0} hits"),
        TL_LOC("Redirect.TelemetryActiveTag", "活跃 {0}", "{0} active"),
        TL_LOC("Redirect.TelemetryFailTag", "失败 {0}", "{0} err"),
        TL_LOC("Redirect.TelemetryLastProc", "最近：{0}", "Last: {0}"),
        TL_LOC("Redirect.TelemetryLastErr", "错误：{0}", "Err: {0}"),
        TL_LOC("Redirect.Mode.ProcessName", "进程名", "Process Name"),
        TL_LOC("Redirect.Mode.FullPath", "完整路径", "Full Path"),
        TL_LOC("Redirect.Mode.Directory", "目录", "Directory"),
        TL_LOC("Redirect.AddedToast", "已加入进程代理白名单：{0}", "Added to Process Proxy whitelist: {0}"),
        TL_LOC("Redirect.DeleteConfirm", "确认从进程代理白名单中移除“{0}”？", "Remove \"{0}\" from Process Proxy whitelist?"),
        TL_LOC("Redirect.NeedAdminToast", "请先点击「管理员重启」后再启用进程透明代理。", "Restart as Administrator before enabling Process Proxy."),
        TL_LOC("Redirect.DriverMissingToast", "未检测到 Windows Packet Filter 驱动（ndisrd.sys），请先安装官方驱动。", "Windows Packet Filter driver (ndisrd.sys) not found. Please install the official MSI first."),
        TL_LOC("Redirect.DriverDetectedToast", "已检测到 Windows Packet Filter 驱动，可以开启进程透明代理。", "Windows Packet Filter driver detected and ready."),
        TL_LOC("Redirect.GroupsTitle", "策略分组", "Policy Groups"),
        TL_LOC("Redirect.DefaultGroup", "默认策略", "Default Policy"),
        TL_LOC("Redirect.ClashListenersTitle", "代理入站监听：{0}", "Proxy Listeners: {0}"),
        TL_LOC("Redirect.ClashListenersNone", "代理入站监听：未检测到额外入站端口", "Proxy Listeners: none detected"),
        TL_LOC("Redirect.ClashApiOffline", "代理控制接口未连接", "Proxy API offline"),
        TL_LOC("Redirect.NewGroup", "新建", "New"),
        TL_LOC("Redirect.ImportGroup", "导入", "Import"),
        TL_LOC("Redirect.ExportGroup", "导出", "Export"),
        TL_LOC("Redirect.ExportCurrentGroup", "导出当前策略分组...", "Export Current Policy Group..."),
        TL_LOC("Redirect.ExportAllGroups", "导出全部策略分组...", "Export All Policy Groups..."),
        TL_LOC("Redirect.ExportSingleGroupMenu", "导出此策略分组...", "Export This Policy Group..."),
        TL_LOC("Redirect.ExportGroupDone", "策略分组已导出至：{0}", "Policy group exported to: {0}"),
        TL_LOC("Redirect.ImportGroupDone", "已导入 {0} 个策略分组（共 {1} 条规则）。", "Imported {0} policy group(s) ({1} rule(s))."),
        TL_LOC("Redirect.ImportGroupFail", "无法解析策略分组文件，请确认 JSON 格式有效。", "Failed to parse policy group file. Please verify the JSON format."),
        TL_LOC("Redirect.OpenRootDir", "打开所在目录", "Open Location"),
        TL_LOC("Redirect.OpenDirFail", "未能定位该目标路径：{0}", "Could not locate target path: {0}"),
        TL_LOC("Redirect.EditGroup", "编辑策略", "Edit Policy"),
        TL_LOC("Redirect.ToggleGroup", "启用 / 停用该策略", "Toggle Policy"),
        TL_LOC("Redirect.DeleteGroup", "删除策略", "Delete Policy"),
        TL_LOC("Redirect.DeleteGroupConfirm", "确认删除策略分组“{0}”？该分组下的 {1} 条进程 / 目录规则将一并移除。", "Delete policy group \"{0}\"? All {1} process/directory rules inside it will also be removed."),
        TL_LOC("Redirect.GroupDisabledTag", "策略已停用", "Policy Off"),
        TL_LOC("Redirect.GroupItemCount", "{0} 项", "{0}"),
        TL_LOC("Redirect.RulesEmptyGroupHint", "暂无规则", "No rules"),
        TL_LOC("Redirect.AddedToGroupToast", "已将 {0} 加入策略「{1}」", "Added {0} to policy \"{1}\""),
        TL_LOC("Redirect.MoveToGroup", "移动至策略分组", "Move to Policy Group"),
        TL_LOC("Redirect.MovedToGroupToast", "已移动至策略「{0}」", "Moved to policy \"{0}\""),
        TL_LOC("Redirect.GroupCreatedToast", "已创建策略分组：{0}", "Policy group created: {0}"),
        TL_LOC("Redirect.CopyClashListenerYaml", "复制入站监听配置（YAML）", "Copy Listener Config (YAML)"),
        TL_LOC("Redirect.ClashYamlCopiedToast", "已复制策略「{0}」的入站监听配置（端口 {1}）", "Copied listener YAML for \"{0}\" (port {1})"),
        TL_LOC("Redirect.GroupPortBadge", "专属端口 {0}", "Port {0}"),
        TL_LOC("Redirect.MasterOnToast", "进程透明代理已开启并生效", "Process Proxy enabled and active"),
        TL_LOC("Redirect.MasterOffToast", "进程透明代理已关闭并生效", "Process Proxy disabled"),
        TL_LOC("Redirect.BypassLanOnToast", "局域网私网内核直通已开启并生效", "LAN kernel bypass enabled"),
        TL_LOC("Redirect.BypassLanOffToast", "局域网私网内核直通已关闭并生效", "LAN kernel bypass disabled"),
        TL_LOC("Redirect.GroupOnToast", "策略「{0}」已开启并生效", "Policy \"{0}\" enabled and active"),
        TL_LOC("Redirect.GroupOnPortToast", "策略「{0}」已开启并生效（专属端口 {1}）", "Policy \"{0}\" enabled and active (port {1})"),
        TL_LOC("Redirect.GroupOffToast", "策略「{0}」已停用并生效", "Policy \"{0}\" disabled"),
        TL_LOC("Redirect.GroupNoRulesToast", "策略「{0}」暂无子项，请先添加应用或目录", "Policy \"{0}\" has no items yet; add an app or folder first"),
        TL_LOC("Redirect.GroupSavedToast", "策略「{0}」配置已更新并生效", "Policy \"{0}\" updated and active"),
        TL_LOC("Redirect.RuleOnToast", "{0} 已开启并生效", "{0} enabled and active"),
        TL_LOC("Redirect.RuleOnAutoGroupToast", "{0} 已开启，策略「{1}」已同步生效", "{0} enabled; policy \"{1}\" activated"),
        TL_LOC("Redirect.RuleOnGroupPausedToast", "{0} 已开启（所属策略「{1}」当前未启用）", "{0} enabled (policy \"{1}\" is currently off)"),
        TL_LOC("Redirect.RuleOffToast", "{0} 已停用并生效", "{0} disabled"),
        TL_LOC("Redirect.RuleOffAutoGroupToast", "{0} 已停用，策略「{1}」已自动关闭", "{0} disabled; policy \"{1}\" turned off automatically"),
        TL_LOC("Ctx.InGroupTag", "已在组内", "Added"),
        TL_LOC("Ctx.NewProxyGroupAndAdd", "新建策略分组并加入...", "New Policy Group & Add..."),

        // 进程代理策略分组编辑弹窗
        TL_LOC("RedirectGroupDlg.Title", "代理策略分组", "Proxy Policy Group"),
        TL_LOC("RedirectGroupDlg.Name", "策略名称", "Policy Name"),
        TL_LOC("RedirectGroupDlg.NameCue", "例如：Antigravity / 开发工具 / 游戏加速", "e.g. Antigravity / Dev Tools / Games"),
        TL_LOC("RedirectGroupDlg.SocksPort", "专属端口", "SOCKS5 Port"),
        TL_LOC("RedirectGroupDlg.SocksPortCue", "0 = 全局网关", "0 = Global"),
        TL_LOC("RedirectGroupDlg.ClashGroup", "目标策略组", "Target Group"),
        TL_LOC("RedirectGroupDlg.ClashListeners", "已检测监听：{0}", "Detected listeners: {0}"),
        TL_LOC("RedirectGroupDlg.InvalidPort", "专属端口须为空、0，或 1 ~ 65535 之间的整数。", "Port must be empty, 0, or between 1 and 65535."),
        TL_LOC("RedirectGroupDlg.PortConflict", "端口 {0} 已被占用。", "Port {0} is already in use."),
        TL_LOC("RedirectGroupDlg.CopyYaml", "复制监听配置", "Copy YAML"),
        TL_LOC("RedirectGroupDlg.CopiedYaml", "已复制配置", "Copied YAML"),
        TL_LOC("RedirectGroupDlg.Enabled", "启用该策略分组", "Policy Group Enabled"),
        TL_LOC("RedirectGroupDlg.Note", "备注", "Note"),
        TL_LOC("RedirectGroupDlg.EmptyName", "请输入策略分组名称。", "Please enter a policy group name."),

        // 进程代理规则编辑弹窗
        TL_LOC("RedirectDlg.Title", "进程代理规则", "Process Proxy Rule"),
        TL_LOC("RedirectDlg.Group", "所属策略", "Policy Group"),
        TL_LOC("RedirectDlg.Action", "规则动作", "Rule Action"),
        TL_LOC("RedirectDlg.Mode", "匹配方式", "Match Mode"),
        TL_LOC("RedirectDlg.Target", "匹配目标", "Target"),
        TL_LOC("RedirectDlg.BrowseExe", "选程序...", "Pick .exe..."),
        TL_LOC("RedirectDlg.BrowseDir", "选目录...", "Pick Folder..."),
        TL_LOC("RedirectDlg.PickRunning", "运行中进程...", "Running Process..."),
        TL_LOC("RedirectDlg.Protocols", "转发范围", "Forward Scope"),
        TL_LOC("RedirectDlg.Tcp", "TCP", "TCP"),
        TL_LOC("RedirectDlg.Udp", "UDP", "UDP"),
        TL_LOC("RedirectDlg.Dns", "DNS (53)", "DNS (53)"),
        TL_LOC("RedirectDlg.Children", "继承子进程", "Inherit Children"),
        TL_LOC("RedirectDlg.Enabled", "启用该规则", "Rule Enabled"),
        TL_LOC("RedirectDlg.Note", "备注", "Note"),
        TL_LOC("RedirectDlg.EmptyTarget", "请填写目标进程名、路径或目录。", "Please enter a target process name, path, or folder."),

        // 运行中进程选择器子弹窗
        TL_LOC("ProcPickerDlg.Title", "选择运行中的进程", "Select Running Process"),
        TL_LOC("ProcPickerDlg.FilterCue", "按进程名、PID 或路径筛选...", "Filter by process name, PID, or path..."),
        TL_LOC("ProcPickerDlg.Refresh", "刷新", "Refresh"),
        TL_LOC("ProcPickerDlg.ColName", "进程名", "Process Name"),
        TL_LOC("ProcPickerDlg.ColPid", "PID", "PID"),
        TL_LOC("ProcPickerDlg.ColPath", "可执行文件路径", "Executable Path"),
        TL_LOC("ProcPickerDlg.UseName", "按进程名填入", "Use Process Name"),
        TL_LOC("ProcPickerDlg.UsePath", "按完整路径填入", "Use Full Path"),
        TL_LOC("ProcPickerDlg.UseDir", "按所在目录填入", "Use Directory"),
        TL_LOC("ProcPickerDlg.NoPath", "未能获取可执行文件路径", "Executable path unavailable"),
        TL_LOC("ProcPickerDlg.SelectFirst", "请先选择一个进程。", "Please select a process first.")
    };
    return table;
}

#undef TL_LOC

} // namespace

std::string Localization::DetectSystemDefaultLanguage() {
    LANGID langId = GetUserDefaultUILanguage();
    if (PRIMARYLANGID(langId) == LANG_CHINESE) {
        return "zh-CN";
    }
    return "en-US";
}

void Localization::SetLanguage(const std::string& langCode) {
    g_isEnglish.store(EqualsIgnoreCase(langCode, "en-US"), std::memory_order_relaxed);
}

std::string Localization::CurrentLanguage() {
    return g_isEnglish.load(std::memory_order_relaxed) ? "en-US" : "zh-CN";
}

std::string Localization::T(std::string_view key) {
    const auto& tbl = GetTable();
    auto it = tbl.find(key);
    if (it == tbl.end()) return std::string(key);
    return g_isEnglish.load(std::memory_order_relaxed) ? it->second.en : it->second.zh;
}

std::wstring Localization::TW(std::string_view key) {
    const auto& tbl = GetTable();
    auto it = tbl.find(key);
    if (it == tbl.end()) return Utf8ToWide(key);
    return g_isEnglish.load(std::memory_order_relaxed) ? it->second.enW : it->second.zhW;
}

std::string Localization::F1(std::string_view key, std::string_view a0) {
    std::string s = T(key);
    size_t pos = s.find("{0}");
    if (pos != std::string::npos) s.replace(pos, 3, a0);
    return s;
}

std::string Localization::F2(std::string_view key, std::string_view a0, std::string_view a1) {
    std::string tmpl = T(key);
    std::string out;
    out.reserve(tmpl.size() + a0.size() + a1.size());
    for (size_t i = 0; i < tmpl.size();) {
        if (i + 2 < tmpl.size() && tmpl[i] == '{' && tmpl[i + 2] == '}') {
            if (tmpl[i + 1] == '0') { out.append(a0); i += 3; continue; }
            if (tmpl[i + 1] == '1') { out.append(a1); i += 3; continue; }
        }
        out.push_back(tmpl[i++]);
    }
    return out;
}

std::wstring Localization::F1W(std::string_view key, std::wstring_view a0) {
    std::wstring s = TW(key);
    size_t pos = s.find(L"{0}");
    if (pos != std::wstring::npos) s.replace(pos, 3, a0);
    return s;
}

std::wstring Localization::F2W(std::string_view key, std::wstring_view a0, std::wstring_view a1) {
    std::wstring tmpl = TW(key);
    std::wstring out;
    out.reserve(tmpl.size() + a0.size() + a1.size());
    for (size_t i = 0; i < tmpl.size();) {
        if (i + 2 < tmpl.size() && tmpl[i] == L'{' && tmpl[i + 2] == L'}') {
            if (tmpl[i + 1] == L'0') { out.append(a0); i += 3; continue; }
            if (tmpl[i + 1] == L'1') { out.append(a1); i += 3; continue; }
        }
        out.push_back(tmpl[i++]);
    }
    return out;
}

} // namespace tl