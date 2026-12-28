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
        { "Nav.ProcessProxy", { "进程代理", "Process Proxy" } },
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
        { "Toolbar.Scope.Error", { "异常", "Errors" } },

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
        { "Probe.Proxy.NoPipe", { "未发现本地代理命名管道", "No local proxy named pipe found" } },
        { "Probe.Proxy.TestOkPipe", { "已连通命名管道 {0}（内核：{1}）", "Connected to named pipe {0} (Core: {1})" } },
        { "Probe.Proxy.TestOkTcp", { "已连通控制器 {0}（内核：{1}）", "Connected to controller {0} (Core: {1})" } },
        { "Probe.Proxy.TestFail", { "连接失败：{0}", "Connection failed: {0}" } },

        { "Probe.Etw.NeedAdmin", { "ETW 采集需要管理员权限", "ETW capture requires Administrator privileges" } },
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
        { "Overview.TrendHint", { "", "" } },
        { "Overview.TrendEmpty", { "暂无流量记录", "No traffic records" } },
        { "Overview.TopProcesses", { "应用流量排行", "Top Applications" } },
        { "Overview.RouteDist", { "去向与策略分布", "Route & Host Breakdown" } },
        { "Overview.TabOutbound", { "出站策略", "Outbounds" } },
        { "Overview.TabHosts", { "目标域名", "Top Hosts" } },
        { "Audit.RightTab.Inbounds", { "接入端口", "Inbounds" } },
        { "Audit.RightTab.Timeline", { "连接时间线", "Timeline" } },
        { "Audit.RightTab.Procs", { "关联进程", "Processes" } },
        { "Audit.RightTab.Clients", { "来源设备", "Clients" } },
        { "Audit.TimelineEmpty", { "暂无连接记录", "No records" } },
        { "Overview.LiveBandwidth", { "实时带宽", "Live Throughput" } },
        { "Overview.LiveConnections", { "实时活跃连接", "Live Active Flows" } },
        { "Overview.ViewLive", { "全部连接 →", "All Flows →" } },
        { "Overview.LiveEmpty", { "暂无活跃连接", "No active connections" } },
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
        { "Audit.Dim.Logs", { "日志", "Logs" } },
        { "Audit.Dim.Live", { "实时连接", "Live" } },
        { "Audit.Search", { "搜索进程、域名、IP、端口、规则、节点...", "Search process, host, IP, port, rule, node..." } },
        { "Audit.SearchBtn", { "搜索", "Search" } },
        { "Audit.ChipKeyword", { "关键词", "Keyword" } },
        { "Audit.Logs.Search", { "过滤日志内容、进程、域名、IP、规则、错误...", "Filter logs, process, host, IP, rule, error..." } },
        { "Audit.Logs.Level.All", { "全部", "ALL" } },
        { "Audit.Logs.Level.Debug", { "DEBUG", "DEBUG" } },
        { "Audit.Logs.Level.Info", { "INFO", "INFO" } },
        { "Audit.Logs.Level.Warning", { "WARNING", "WARNING" } },
        { "Audit.Logs.Level.Error", { "ERROR", "ERROR" } },
        { "Audit.Logs.OrderNewest", { "最新优先", "Newest" } },
        { "Audit.Logs.OrderOldest", { "最早优先", "Oldest" } },
        { "Audit.Logs.Clear", { "清除", "Clear" } },
        { "Audit.Logs.Restore", { "显示历史", "History" } },
        { "Audit.Logs.CopyLine", { "复制日志", "Copy Log" } },
        { "Audit.Logs.CopySelected", { "复制选中", "Copy Selection" } },
        { "Audit.Logs.Empty", { "暂无日志", "No logs" } },
        { "Audit.Logs.CountSummary", { "共 {0} 条日志", "{0} log entries" } },
        { "Audit.Logs.StreamLive", { "实时日志流已连接", "Live log stream active" } },
        { "Audit.Logs.StreamPaused", { "实时日志已暂停", "Live log paused" } },
        { "Audit.Logs.StreamHistory", { "历史记录模式", "History mode" } },
        { "Audit.Logs.ViewLocked", { "视图已锁定", "View locked" } },
        { "Audit.Logs.ViewLockedBottom", { "视图已锁定", "View locked" } },
        { "Audit.Logs.ViewLockedNew", { "有新日志", "New logs" } },
        { "Audit.Logs.ViewLockedNewBottom", { "有新日志", "New logs" } },
        { "Audit.Logs.TagHistory", { "历史", "History" } },
        { "Audit.Logs.TagProcessProxy", { "进程代理", "ProcProxy" } },
        { "Audit.LiveCount", { "活跃：{0} / {1}", "Active: {0} / {1}" } },
        { "Audit.BreadcrumbRoot", { "全部维度", "All" } },
        { "Audit.ClearDrill", { "清除筛选", "Reset Filters" } },
        { "Audit.DrillHint", { "", "" } },
        { "Audit.ConnCountFmt", { "{0} 次连接", "{0} conns" } },
        { "Audit.FailCountFmt", { "{0} 次失败", "{0} fails" } },
        { "Audit.FailBadgeShort", { "异常 {0}", "{0} err" } },
        { "Inspector.Title", { "取证检视", "Inspector" } },
        { "Inspector.Empty", { "", "" } },
        { "Inspector.ConnMetrics", { "连接 {0} 次 · 失败 {1} 次", "{0} conns · {1} fails" } },
        { "Inspector.ConnMetricsOnly", { "连接 {0} 次", "{0} conns" } },
        { "Inspector.RecentEvents", { "异常与拦截记录", "Failure & Reject Events" } },
        { "Inspector.ConnectionTimeline", { "连接时间线", "Connection Timeline" } },
        { "Event.Kind.DialError", { "建连失败", "Dial Error" } },
        { "Event.Kind.Reject", { "规则拦截", "Rejected" } },
        { "Event.Kind.RelayError", { "中继失败", "Relay Error" } },
        { "Event.Kind.HourlyHist", { "历史时段", "Hourly" } },
        { "Audit.SelectedPrefix", { "当前项 · {0}：", "Selected · {0}: " } },
        { "Audit.NoSelection", { "", "" } },
        { "Inspector.Ratio", { "下行 / 上行结构", "Download / Upload" } },
        { "Inspector.RelatedHosts", { "主要目标域名 / IP", "Top Targets" } },
        { "Inspector.RelatedProcs", { "主要关联进程", "Top Processes" } },
        { "Inspector.RelatedClients", { "主要来源设备", "Top Clients" } },
        { "Inspector.Outbounds", { "出站分布", "Outbounds" } },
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
        { "Live.Search", { "搜索进程、域名、IP、来源设备、规则、节点...", "Search process, host, IP, client, rule, node..." } },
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
        { "Watch.ResetConfirm", { "确认恢复默认预设规则？", "Restore default preset rules?" } },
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
        { "Watch.Validate.BadPort", { "无效端口：{0}", "Invalid port: {0}" } },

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
        { "Settings.ElevatedAutostart", { "计划任务高权限静默自启", "Elevated Task Scheduler Logon" } },
        { "Settings.Tip.ElevatedAutostart", {
            "通过 Windows 计划任务以最高权限在登录时静默启动，使 ETW 内核采集与进程透明代理无需每次手动确认 UAC 提权弹窗。",
            "Starts silently with highest privileges at logon via Windows Task Scheduler so ETW kernel capture and transparent process proxying run without repeated UAC prompts." } },
        { "Settings.Tip.UseWebSocket", {
            "经代理 WebSocket 控制接口持续推送实时连接快照，显著降低延迟与轮询开销；关闭后将自动退回定时 HTTP 轮询模式。",
            "Streams live connection snapshots continuously over the proxy WebSocket controller API for lower latency and overhead; disable to fall back to periodic HTTP polling." } },
        { "Settings.Tip.DualDedup", {
            "联合代理控制接口与 Windows ETW 内核探针，自动剔除代理内核及本地中继产生的重复流量，避免代理连接被双倍统计。",
            "Correlates the proxy control API with Windows ETW kernel events to exclude proxy-core and local-relay traffic, preventing double counting of proxied connections." } },
        { "Settings.Tip.IgnoreLan", {
            "在 ETW 内核采集阶段过滤局域网内网互访流量，使流量审计结果聚焦于公网出站通信。",
            "Filters local LAN peer-to-peer traffic during ETW kernel capture so traffic audits focus on public internet traffic." } },
        { "Settings.MinToTray", { "关闭窗口时最小化至托盘", "Minimize to Tray on Close" } },

        { "Settings.ProbeSection", { "采集引擎与代理控制接口", "Capture Probes & Controller API" } },
        { "Settings.ProbeMode", { "运行模式", "Probe Mode" } },
        { "Settings.Probe.ProxyShort", { "代理探针", "Proxy" } },
        { "Settings.Probe.EtwShort", { "ETW 探针", "ETW" } },
        { "Settings.Probe.DualShort", { "双探针", "Dual" } },
        { "Settings.PrivilegeLabel", { "运行权限", "Privilege" } },
        { "Settings.AdminBadgeYes", { "管理员 · 已就绪", "Administrator · Ready" } },
        { "Settings.AdminBadgeNo", { "标准用户", "Standard User" } },
        { "Settings.ProbeHintAdmin", { "", "" } },
        { "Settings.ProbeHintNoAdmin", { "", "" } },
        { "Settings.Elevate", { "管理员重启", "Restart as Admin" } },
        { "Settings.ProxySection", { "代理控制接口", "Proxy Controller" } },
        { "Settings.AutoPipe", { "自动发现命名管道", "Auto-detect Named Pipe" } },
        { "Settings.ManualTcp", { "自定义 TCP 接口", "Custom TCP Endpoint" } },
        { "Settings.UseWebSocket", { "启用 WebSocket 实时流", "Enable WebSocket Stream" } },
        { "Settings.DualDedup", { "双探针自动去重", "Dual-Mode Deduplication" } },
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
        { "Settings.UnsavedHint", { "未保存", "Unsaved" } },
        { "Settings.ClearConfirm", { "确认清空所有已记录的流量数据？", "Clear all recorded traffic history?" } },
        { "Settings.InvalidPort", { "端口必须为 1–65535。", "Port must be between 1 and 65535." } },
        { "Settings.DiagSection", { "探针遥测与诊断日志", "Telemetry Health & Logs" } },
        { "Settings.ExportDiag", { "导出诊断报告", "Export Diagnostics" } },
        { "Settings.DiagExportDone", { "诊断报告已导出至：{0}", "Diagnostics exported to: {0}" } },
        { "Diag.Proxy", { "代理", "Proxy" } },
        { "Diag.Core", { "内核", "Core" } },
        { "Diag.Etw", { "ETW", "ETW" } },
        { "Diag.Dropped", { "丢弃", "Dropped" } },
        { "Diag.DedupExcluded", { "去重排除", "Dedup Excluded" } },
        { "Diag.SqliteFlush", { "落盘耗时", "SQLite Flush" } },
        { "Diag.FlushFailures", { "落盘失败", "Flush Failures" } },
        { "Diag.LogFile", { "日志文件", "Log File" } },
        { "HealthPop.WsStream", { "WebSocket 实时流", "WebSocket Stream" } },
        { "HealthPop.HttpPoll", { "HTTP 轮询", "HTTP Polling" } },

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
        { "Ctx.AddToProcessProxy", { "加入进程代理白名单", "Add to Process Proxy Whitelist" } },
        { "Ctx.AlreadyInProcessProxy", { "查看进程代理白名单（已加入）", "View in Process Proxy (Added)" } },
        { "Ctx.OpenProcessDir", { "转到进程目录", "Open Process Folder" } },
        { "Ctx.ProcessDirNotFound", { "未找到进程“{0}”的可执行文件路径", "Executable path not found for \"{0}\"" } },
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
        { "WatchDlg.CueName", { "例如：API Gateway", "e.g. API Gateway" } },
        { "WatchDlg.CueExclProc", { "可选", "Optional" } },
        { "WatchDlg.CueExclHost", { "可选", "Optional" } },
        { "WatchDlg.CueOff", { "0 = 关闭", "0 = Off" } },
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
        { "ExportDlg.Subtitle", { "", "" } },
        { "ExportDlg.ModeLabel", { "导出格式", "Export Format" } },
        { "ExportDlg.Mode.RawCsv", { "原始明细 CSV", "Raw CSV" } },
        { "ExportDlg.Mode.ProcCsv", { "进程汇总 CSV", "Process CSV" } },
        { "ExportDlg.Mode.HostCsv", { "域名汇总 CSV", "Host CSV" } },
        { "ExportDlg.Mode.RawJson", { "原始明细 JSONL", "Raw JSONL" } },
        { "ExportDlg.Anonymize", { "脱敏导出", "Anonymize Export" } },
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
        { "Common.AlreadyRunning", { "TrafficLens 已在运行", "TrafficLens is already running" } },
        { "Common.DbRecovered", { "数据库已备份并重建", "Database backed up and rebuilt" } },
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
        { "Preset.default-db",    { "数据库端口 (3306/5432/6379)", "DB (3306/5432/6379)" } },

        // 进程级透明代理（Windows Packet Filter -> 标准 SOCKS5 代理网关）
        { "Redirect.EngineTitle", { "进程透明代理", "Transparent Process Proxy" } },
        { "Redirect.EngineDesc", { "", "" } },
        { "Redirect.State.Stopped", { "已停用", "Stopped" } },
        { "Redirect.State.Running", { "运行中", "Running" } },
        { "Redirect.State.DriverMissing", { "未安装 NDIS 驱动", "Driver Not Installed" } },
        { "Redirect.State.DriverStopped", { "驱动服务未启动", "Driver Service Stopped" } },
        { "Redirect.State.NeedAdmin", { "需要管理员权限", "Admin Required" } },
        { "Redirect.State.GatewayMissing", { "未检测到 SOCKS5 网关", "No SOCKS5 Gateway" } },
        { "Redirect.State.GatewayUnavailable", { "上游网关不可达", "Gateway Unavailable" } },
        { "Redirect.State.WaitingForAdapter", { "等待网卡就绪", "Waiting for Adapter" } },
        { "Redirect.State.Degraded", { "降级运行", "Degraded" } },
        { "Redirect.State.FailOpen", { "熔断直连中", "Fail-Open Active" } },
        { "Redirect.State.Error", { "引擎异常", "Engine Error" } },
        { "Redirect.GatewayMode", { "SOCKS5 网关来源", "SOCKS5 Gateway" } },
        { "Redirect.ModeAuto", { "自动探测代理端口", "Auto-detect Proxy Port" } },
        { "Redirect.ModeManual", { "手动指定地址", "Manual Endpoint" } },
        { "Redirect.SocksHost", { "网关地址", "Host" } },
        { "Redirect.SocksPort", { "端口", "Port" } },
        { "Redirect.BypassLan", { "局域网私网内核直通", "Bypass LAN in Kernel" } },
        { "Redirect.LocalSniff", { "本地 SNI / Host 嗅探", "Local SNI / Host Sniffing" } },
        { "Redirect.LocalSniffOnToast", { "本地 SNI / Host 嗅探已启用", "Local SNI / Host sniffing enabled" } },
        { "Redirect.LocalSniffOffToast", { "本地 SNI / Host 嗅探已停用", "Local SNI / Host sniffing disabled" } },
        { "Redirect.FailPolicyLabel", { "故障策略", "Fail Policy" } },
        { "Redirect.FailPolicy.Closed", { "Fail-Closed 阻断", "Fail-Closed" } },
        { "Redirect.FailPolicy.Open", { "Fail-Open 直连", "Fail-Open" } },
        { "Redirect.FailPolicyClosedToast", { "已切换为 Fail-Closed", "Fail policy: Fail-Closed" } },
        { "Redirect.FailPolicyOpenToast", { "已切换为 Fail-Open", "Fail policy: Fail-Open" } },
        { "Redirect.AdvancedToggle", { "高级选项", "Advanced" } },
        { "Redirect.SocksUser", { "SOCKS5 用户名", "SOCKS5 User" } },
        { "Redirect.SocksUserCue", { "", "" } },
        { "Redirect.SocksPass", { "SOCKS5 密码", "SOCKS5 Password" } },
        { "Redirect.SocksPassCue", { "", "" } },
        { "Redirect.DnsUpstream", { "DNS 重写上游", "DNS Upstream" } },
        { "Redirect.DnsUpstreamCue", { "1.1.1.1", "1.1.1.1" } },
        { "Redirect.CustomBypassCidrs", { "自定义直连绕过 CIDR", "Custom Direct Bypass CIDRs" } },
        { "Redirect.CustomBypassCidrsCue", { "100.64.0.0/10, 10.10.0.0/16", "100.64.0.0/10, 10.10.0.0/16" } },
        { "Redirect.Tip.AutoGateway", {
            "自动读取已连接代理控制接口的 mixed-port / socks-port 与绑定地址，无需手动填写网关主机及端口。",
            "Automatically reads the connected proxy controller's mixed-port / socks-port and bind address without manually entering gateway host or port." } },
        { "Redirect.Tip.BypassLan", {
            "在驱动内核层放行局域网及保留私网网段（如 192.168.0.0/16、10.0.0.0/8、100.64.0.0/10），确保内网设备、NAS 与路由器直连且零转发开销。",
            "Bypasses LAN and reserved private subnets (e.g., 192.168.0.0/16, 10.0.0.0/8, 100.64.0.0/10) in the kernel filter, keeping local devices, NAS, and routers direct with zero relay overhead." } },
        { "Redirect.Tip.LocalSniff", {
            "建连前以短超时预读首包提取 TLS SNI / HTTP Host（必要时回查本地 DNS 缓存）并以 SOCKS5 域名模式发往上游代理网关，确保域名分流规则准确生效并避免本地 DNS 污染。",
            "Peeks the initial packet with a short timeout to extract TLS SNI or HTTP Host (falling back to the local DNS cache) and forwards to the upstream proxy gateway in SOCKS5 domain mode, ensuring accurate domain routing and preventing local DNS pollution." } },
        { "Redirect.Tip.FailClosed", {
            "当上游代理网关不可达或异常时，继续阻断白名单进程直连出站，严格防止流量回退暴露至本地网络。",
            "Continues blocking direct outbound connections from whitelisted processes when the upstream proxy gateway is unreachable or unhealthy, strictly preventing local-network leaks." } },
        { "Redirect.Tip.FailOpen", {
            "当上游代理网关连续失败触发熔断时，临时放行白名单进程直连以维持基础连通；待后台探活恢复后自动切回代理转发。",
            "Temporarily allows whitelisted processes to bypass directly when consecutive upstream proxy gateway failures trip the circuit breaker, automatically resuming proxy forwarding once health probes recover." } },
        { "Redirect.Tip.Ipv6Relay", {
            "指示本机 IPv6 反射中继是否就绪，决定白名单进程的 IPv6 TCP/UDP 流量是否由代理引擎接管；若未就绪，Fail-Closed 策略将阻断对应 IPv6 出站以防直连泄漏。",
            "Indicates whether the local IPv6 reflection relay is ready to handle whitelisted IPv6 TCP/UDP traffic. If unavailable, Fail-Closed blocks matching IPv6 outbound flows to prevent direct leaks." } },
        { "Redirect.Tip.SocksAuth", {
            "仅在代理入站启用身份认证（如 authentication）时填写（密码经 Windows DPAPI 加密持久化）；未开启认证请保持留空。",
            "Fill only when proxy inbound authentication is enabled (password is persisted encrypted via Windows DPAPI). Leave empty when authentication is disabled." } },
        { "Redirect.Tip.DnsUpstream", {
            "开启 DNS 代理时，将白名单进程发往私网或路由器 53 端口的请求重写至此公共上游并经代理网关转发且还原回包源地址，防止 DNS 泄漏与私网不可达超时。",
            "When DNS proxying is enabled, rewrites whitelisted queries targeting private or router port 53 to this public upstream via the proxy gateway and restores the original reply source address to prevent DNS leaks and private-DNS timeouts." } },
        { "Redirect.Tip.CustomBypassCidrs", {
            "补充默认局域网段之外须始终直连的目标 IP 网段（CIDR 格式，逗号分隔），下发至驱动内核放行表；命中后即使进程在白名单内亦强制直连。",
            "Additional destination IP ranges beyond default LAN subnets that must always bypass directly (comma-separated CIDRs). Installed into the kernel bypass table so matching destinations stay direct even for whitelisted processes." } },
        { "Redirect.ApplyGateway", { "应用网关", "Apply" } },
        { "Redirect.TestGateway", { "检测网关", "Test SOCKS5" } },
        { "Redirect.TestingGateway", { "检测中...", "Testing..." } },
        { "Redirect.TestOk", { "SOCKS5 网关可用：{0}（{1}）", "SOCKS5 gateway reachable: {0} ({1})" } },
        { "Redirect.TestFail", { "SOCKS5 网关不可用：{0}", "SOCKS5 gateway failed: {0}" } },
        { "Redirect.TestMultiOk", { "全部 {0} 个端口可达（主网关 {1}）", "All {0} port(s) reachable (primary {1})" } },
        { "Redirect.TestMultiPartial", { "端口探测部分异常（可达 {0}，异常：{1}）", "Partial port probe failure ({0} reachable; failed: {1})" } },
        { "Redirect.TestNoPort", { "未检测到有效 SOCKS5 监听端口", "No valid SOCKS5 listening port detected" } },
        { "Redirect.GatewaySaved", { "网关配置已生效", "Gateway settings applied" } },
        { "Redirect.WarnTunOn", { "检测到代理客户端 TUN 模式已开启", "Proxy client TUN mode is active" } },
        { "Redirect.WarnNoAdmin", { "需要管理员权限", "Administrator privileges required" } },
        { "Redirect.WarnNoDriver", { "未检测到 NDIS 驱动（ndisrd.sys）", "NDIS driver (ndisrd.sys) not installed" } },
        { "Redirect.WarnDriverStopped", { "NDIS 驱动服务未启动", "NDIS driver service stopped" } },
        { "Redirect.WarnDriverStoppedDetail", { "驱动服务未启动：{0}", "Driver service stopped: {0}" } },
        { "Redirect.StartDriverService", { "启动驱动服务", "Start Service" } },
        { "Redirect.StartingDriverService", { "启动中...", "Starting..." } },
        { "Redirect.StartDriverOkToast", { "NDIS 驱动服务已启动", "NDIS driver service started" } },
        { "Redirect.StartDriverFailToast", { "驱动服务启动失败：{0}", "Failed to start driver service: {0}" } },
        { "Redirect.DriverRunningBadge", { "驱动运行中", "Driver Active" } },
        { "Redirect.DriverRunningVerBadge", { "驱动运行中 v{0}", "Driver v{0}" } },
        { "Redirect.DriverStoppedBadge", { "驱动已安装未启动", "Driver Stopped" } },
        { "Redirect.DriverMissingBadge", { "未安装驱动", "Driver Missing" } },
        { "Redirect.DriverAccessDeniedBadge", { "驱动访问受限", "Driver Denied" } },
        { "Redirect.DownloadDriver", { "下载驱动", "Get Driver" } },
        { "Redirect.RefreshDriver", { "刷新检测", "Re-check" } },
        { "Redirect.HintSnifferOff", { "", "" } },
        { "Redirect.HintSnifferOverrideOff", { "", "" } },
        { "Redirect.WarnDegraded", { "引擎降级：{0}", "Engine degraded: {0}" } },
        { "Redirect.RelayFailMeta", { "中继失败 {0} 次 · {1}", "{0} relay failure(s) · {1}" } },
        { "Redirect.RelayFailCountOnly", { "中继失败 {0} 次", "{0} relay failure(s)" } },
        { "Redirect.Ipv6ActiveTag", { "IPv6 中继已启用", "IPv6 Active" } },
        { "Redirect.Ipv6InactiveTag", { "IPv6 中继未启用", "IPv6 Inactive" } },
        { "Redirect.KpiGateway", { "生效网关", "Active Gateway" } },
        { "Redirect.KpiActive", { "当前转发会话", "Active Sessions" } },
        { "Redirect.KpiTotal", { "累计接管 / 失败", "Total / Failures" } },
        { "Redirect.KpiBytes", { "累计代理吞吐", "Redirected Volume" } },
        { "Redirect.TagAuto", { "自动", "Auto" } },
        { "Redirect.TagManual", { "手动", "Manual" } },
        { "Redirect.TagUnhealthy", { "异常", "Unhealthy" } },
        { "Redirect.TagHealthy", { "健康", "Healthy" } },
        { "Redirect.RulesTitle", { "白名单进程与目录", "Whitelisted Processes & Directories" } },
        { "Redirect.RulesEmptyHint", { "暂无规则", "No rules" } },
        { "Redirect.AddApp", { "添加应用", "Add App" } },
        { "Redirect.AddDir", { "添加目录", "Add Folder" } },
        { "Redirect.EditRule", { "编辑", "Edit" } },
        { "Redirect.DeleteRule", { "删除", "Delete" } },
        { "Redirect.ColTarget", { "目标进程 / 路径", "Target Process / Path" } },
        { "Redirect.ColAction", { "动作", "Action" } },
        { "Redirect.ColMode", { "匹配方式", "Match Mode" } },
        { "Redirect.ColProto", { "转发范围", "Scope" } },
        { "Redirect.ColChildren", { "子进程", "Children" } },
        { "Redirect.ColTelemetry", { "命中 / 活跃", "Hits / Active" } },
        { "Redirect.ColNote", { "备注 / 最近状态", "Note / Last Match" } },
        { "Redirect.Action.Proxy", { "代理", "Proxy" } },
        { "Redirect.Action.Direct", { "直连排除", "Direct" } },
        { "Redirect.Action.ProxyLong", { "经代理转发", "Proxy" } },
        { "Redirect.Action.DirectLong", { "强制直连", "Direct" } },
        { "Redirect.Scope.DirectBypass", { "强制直连", "Force Direct" } },
        { "Redirect.TelemetryHitsActive", { "命中 {0} · 活跃 {1}", "{0} hits · {1} active" } },
        { "Redirect.TelemetryHitsOnly", { "命中 {0}", "{0} hits" } },
        { "Redirect.TelemetryFailTag", { "失败 {0}", "{0} err" } },
        { "Redirect.TelemetryLastProc", { "最近：{0}", "Last: {0}" } },
        { "Redirect.TelemetryLastErr", { "错误：{0}", "Err: {0}" } },
        { "Redirect.Mode.ProcessName", { "进程名", "Process Name" } },
        { "Redirect.Mode.FullPath", { "完整路径", "Full Path" } },
        { "Redirect.Mode.Directory", { "目录", "Directory" } },
        { "Redirect.Child.Yes", { "自动继承", "Inherit" } },
        { "Redirect.Child.No", { "仅当前进程", "Self Only" } },
        { "Redirect.AddedToast", { "已加入进程代理白名单：{0}", "Added to Process Proxy whitelist: {0}" } },
        { "Redirect.DeleteConfirm", { "确认从进程代理白名单中移除“{0}”？", "Remove \"{0}\" from Process Proxy whitelist?" } },
        { "Redirect.NeedAdminToast", { "请先点击「管理员重启」后再启用进程透明代理。", "Restart as Administrator before enabling Process Proxy." } },
        { "Redirect.DriverMissingToast", { "未检测到 Windows Packet Filter 驱动（ndisrd.sys），请先安装官方驱动。", "Windows Packet Filter driver (ndisrd.sys) not found. Please install the official MSI first." } },
        { "Redirect.DriverDetectedToast", { "已检测到 Windows Packet Filter 驱动，可以开启进程透明代理。", "Windows Packet Filter driver detected and ready." } },
        { "Redirect.GroupsTitle", { "策略分组", "Policy Groups" } },
        { "Redirect.DefaultGroup", { "默认策略", "Default Policy" } },
        { "Redirect.ClashListenersTitle", { "代理入站监听：{0}", "Proxy Listeners: {0}" } },
        { "Redirect.ClashListenersNone", { "代理入站监听：未检测到额外入站端口", "Proxy Listeners: none detected" } },
        { "Redirect.ClashApiOffline", { "代理控制接口未连接", "Proxy API offline" } },
        { "Redirect.NewGroup", { "新建", "New" } },
        { "Redirect.ImportGroup", { "导入", "Import" } },
        { "Redirect.ExportGroup", { "导出", "Export" } },
        { "Redirect.ExportCurrentGroup", { "导出当前策略分组...", "Export Current Policy Group..." } },
        { "Redirect.ExportAllGroups", { "导出全部策略分组...", "Export All Policy Groups..." } },
        { "Redirect.ExportSingleGroupMenu", { "导出此策略分组...", "Export This Policy Group..." } },
        { "Redirect.ExportGroupDone", { "策略分组已导出至：{0}", "Policy group exported to: {0}" } },
        { "Redirect.ImportGroupDone", { "已导入 {0} 个策略分组（共 {1} 条规则）。", "Imported {0} policy group(s) ({1} rule(s))." } },
        { "Redirect.ImportGroupFail", { "无法解析策略分组文件，请确认 JSON 格式有效。", "Failed to parse policy group file. Please verify the JSON format." } },
        { "Redirect.OpenRootDir", { "打开所在目录", "Open Location" } },
        { "Redirect.OpenDirFail", { "未能定位该目标路径：{0}", "Could not locate target path: {0}" } },
        { "Redirect.EditGroup", { "编辑策略", "Edit Policy" } },
        { "Redirect.ToggleGroup", { "启用 / 停用该策略", "Toggle Policy" } },
        { "Redirect.DeleteGroup", { "删除策略", "Delete Policy" } },
        { "Redirect.DeleteGroupConfirm", { "确认删除策略分组“{0}”？该分组下的 {1} 条进程 / 目录规则将一并移除。", "Delete policy group \"{0}\"? All {1} process/directory rules inside it will also be removed." } },
        { "Redirect.GroupDisabledTag", { "策略已停用", "Policy Off" } },
        { "Redirect.GroupItemCount", { "{0} 项", "{0}" } },
        { "Redirect.RulesEmptyGroupHint", { "暂无规则", "No rules" } },
        { "Redirect.AddedToGroupToast", { "已将 {0} 加入策略「{1}」", "Added {0} to policy \"{1}\"" } },
        { "Redirect.MoveToGroup", { "移动至策略分组", "Move to Policy Group" } },
        { "Redirect.MovedToGroupToast", { "已移动至策略「{0}」", "Moved to policy \"{0}\"" } },
        { "Redirect.GroupCreatedToast", { "已创建策略分组：{0}", "Policy group created: {0}" } },
        { "Redirect.CopyClashListenerYaml", { "复制入站监听配置（YAML）", "Copy Listener Config (YAML)" } },
        { "Redirect.ClashYamlCopiedToast", { "已复制策略「{0}」的入站监听配置（端口 {1}）", "Copied listener YAML for \"{0}\" (port {1})" } },
        { "Redirect.ListenerYamlHeaderDefault", { "", "" } },
        { "Redirect.ListenerYamlHeaderBound", { "", "" } },
        { "Redirect.GroupPortBadge", { "专属端口 {0}", "Port {0}" } },
        { "Redirect.MasterOnToast", { "进程透明代理已开启并生效", "Process Proxy enabled and active" } },
        { "Redirect.MasterOffToast", { "进程透明代理已关闭并生效", "Process Proxy disabled" } },
        { "Redirect.BypassLanOnToast", { "局域网私网内核直通已开启并生效", "LAN kernel bypass enabled" } },
        { "Redirect.BypassLanOffToast", { "局域网私网内核直通已关闭并生效", "LAN kernel bypass disabled" } },
        { "Redirect.GroupOnToast", { "策略「{0}」已开启并生效", "Policy \"{0}\" enabled and active" } },
        { "Redirect.GroupOnPortToast", { "策略「{0}」已开启并生效（专属端口 {1}）", "Policy \"{0}\" enabled and active (port {1})" } },
        { "Redirect.GroupOffToast", { "策略「{0}」已停用并生效", "Policy \"{0}\" disabled" } },
        { "Redirect.GroupNoRulesToast", { "策略「{0}」暂无子项，请先添加应用或目录", "Policy \"{0}\" has no items yet; add an app or folder first" } },
        { "Redirect.GroupSavedToast", { "策略「{0}」配置已更新并生效", "Policy \"{0}\" updated and active" } },
        { "Redirect.RuleOnToast", { "{0} 已开启并生效", "{0} enabled and active" } },
        { "Redirect.RuleOnAutoGroupToast", { "{0} 已开启，策略「{1}」已同步生效", "{0} enabled; policy \"{1}\" activated" } },
        { "Redirect.RuleOnGroupPausedToast", { "{0} 已开启（所属策略「{1}」当前未启用）", "{0} enabled (policy \"{1}\" is currently off)" } },
        { "Redirect.RuleOffToast", { "{0} 已停用并生效", "{0} disabled" } },
        { "Redirect.RuleOffAutoGroupToast", { "{0} 已停用，策略「{1}」已自动关闭", "{0} disabled; policy \"{1}\" turned off automatically" } },
        { "Ctx.InGroupTag", { "已在组内", "Added" } },
        { "Ctx.NewProxyGroupAndAdd", { "新建策略分组并加入...", "New Policy Group & Add..." } },

        // 进程代理策略分组编辑弹窗
        { "RedirectGroupDlg.Title", { "代理策略分组", "Proxy Policy Group" } },
        { "RedirectGroupDlg.Name", { "策略名称", "Policy Name" } },
        { "RedirectGroupDlg.NameCue", { "例如：Antigravity / 开发工具 / 游戏加速", "e.g. Antigravity / Dev Tools / Games" } },
        { "RedirectGroupDlg.SocksPort", { "专属端口", "SOCKS5 Port" } },
        { "RedirectGroupDlg.SocksPortCue", { "0 = 全局网关", "0 = Global" } },
        { "RedirectGroupDlg.SocksPortHint", { "", "" } },
        { "RedirectGroupDlg.ClashGroup", { "目标策略组", "Target Group" } },
        { "RedirectGroupDlg.ClashListeners", { "已检测监听：{0}", "Detected listeners: {0}" } },
        { "RedirectGroupDlg.InvalidPort", { "专属端口须为空、0，或 1 ~ 65535 之间的整数。", "Port must be empty, 0, or between 1 and 65535." } },
        { "RedirectGroupDlg.PortConflict", { "端口 {0} 已被占用。", "Port {0} is already in use." } },
        { "RedirectGroupDlg.CopyYaml", { "复制监听配置", "Copy YAML" } },
        { "RedirectGroupDlg.CopiedYaml", { "已复制配置", "Copied YAML" } },
        { "RedirectGroupDlg.Enabled", { "启用该策略分组", "Policy Group Enabled" } },
        { "RedirectGroupDlg.Note", { "备注", "Note" } },
        { "RedirectGroupDlg.EmptyName", { "请输入策略分组名称。", "Please enter a policy group name." } },

        // 进程代理规则编辑弹窗
        { "RedirectDlg.Title", { "进程代理规则", "Process Proxy Rule" } },
        { "RedirectDlg.Group", { "所属策略", "Policy Group" } },
        { "RedirectDlg.Action", { "规则动作", "Rule Action" } },
        { "RedirectDlg.Mode", { "匹配方式", "Match Mode" } },
        { "RedirectDlg.Target", { "匹配目标", "Target" } },
        { "RedirectDlg.BrowseExe", { "选程序...", "Pick .exe..." } },
        { "RedirectDlg.BrowseDir", { "选目录...", "Pick Folder..." } },
        { "RedirectDlg.PickRunning", { "运行中进程...", "Running Process..." } },
        { "RedirectDlg.VersionedPathWarn", { "", "" } },
        { "RedirectDlg.Protocols", { "转发范围", "Forward Scope" } },
        { "RedirectDlg.Tcp", { "TCP", "TCP" } },
        { "RedirectDlg.Udp", { "UDP", "UDP" } },
        { "RedirectDlg.Dns", { "DNS (53)", "DNS (53)" } },
        { "RedirectDlg.Children", { "继承子进程", "Inherit Children" } },
        { "RedirectDlg.Enabled", { "启用该规则", "Rule Enabled" } },
        { "RedirectDlg.Note", { "备注", "Note" } },
        { "RedirectDlg.EmptyTarget", { "请填写目标进程名、路径或目录。", "Please enter a target process name, path, or folder." } },

        // 运行中进程选择器子弹窗
        { "ProcPickerDlg.Title", { "选择运行中的进程", "Select Running Process" } },
        { "ProcPickerDlg.FilterCue", { "按进程名、PID 或路径筛选...", "Filter by process name, PID, or path..." } },
        { "ProcPickerDlg.Refresh", { "刷新", "Refresh" } },
        { "ProcPickerDlg.ColName", { "进程名", "Process Name" } },
        { "ProcPickerDlg.ColPid", { "PID", "PID" } },
        { "ProcPickerDlg.ColPath", { "可执行文件路径", "Executable Path" } },
        { "ProcPickerDlg.UseName", { "按进程名填入", "Use Process Name" } },
        { "ProcPickerDlg.UsePath", { "按完整路径填入", "Use Full Path" } },
        { "ProcPickerDlg.UseDir", { "按所在目录填入", "Use Directory" } },
        { "ProcPickerDlg.NoPath", { "未能获取可执行文件路径", "Executable path unavailable" } },
        { "ProcPickerDlg.SelectFirst", { "请先选择一个进程。", "Please select a process first." } },

        { "RuleDlg.ProcessProxyWarn", { "", "" } }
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

std::string Localization::CurrentLanguage() {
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
