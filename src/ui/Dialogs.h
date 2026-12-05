#pragma once

#include "../common/Types.h"
#include "../services/ProxyRuleGenerator.h"
#include <windows.h>
#include <string>

namespace tl {

// CSV 导出模块枚举与参数配置
enum class ExportModuleKind {
    RawFlows = 0,
    OverviewRanking = 1,
    AuditReport = 2,
    Watchlist = 3
};

struct ExportCsvOptions {
    ExportModuleKind module = ExportModuleKind::RawFlows;
    int subIndex = 0;            // Overview: 0=Combined,1=Process,2=Host; Audit: 0..6; Watchlist: 0=Summary,1=Details
    std::string scope = "ALL";   // ALL, PROXY, DIRECT, SYSTEM
    int rangeIndex = 2;          // 0=Today, 1=7d, 2=30d, 3=All
};

// 模态打开 CSV 导出模块选择对话框，确认后返回 true 并填充 outOptions
bool ShowExportCsvDialog(
    HINSTANCE hInst,
    HWND owner,
    ProbeMode probeMode,
    const ExportCsvOptions& initial,
    ExportCsvOptions& outOptions);

// 轻量 Fluent 2 自绘月历日期选择浮层，选中日期后返回 true 并写入 inOutDate
bool ShowDatePickerPopup(
    HINSTANCE hInst,
    HWND owner,
    const RECT& anchorScreenRect,
    SYSTEMTIME& inOutDate);

// 模态打开多内核分流规则生成器
void ShowRuleBuilderDialog(
    HINSTANCE hInst,
    HWND owner,
    const RuleCandidateContext& ctx,
    const std::string& preferredDimension = {});

// 模态打开定向监控规则编辑/新建对话框，确认后返回 true 并填充 outRule
bool ShowWatchRuleDialog(
    HINSTANCE hInst,
    HWND owner,
    const WatchRule& initialRule,
    WatchRule& outRule);

} // namespace tl
