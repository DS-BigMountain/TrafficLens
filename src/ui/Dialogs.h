#pragma once

#include "../common/Types.h"
#include "../services/ProxyRuleGenerator.h"
#include <windows.h>
#include <string>

namespace tl {

// CSV 原始数据明细导出参数配置
struct ExportCsvOptions {
    std::string scope = "ALL"; // ALL, PROXY, DIRECT, SYSTEM
    TimeRangeSpec range{};     // preset: 0=Today, 1=7d, 2=30d, 3=All, 4=Custom
};

// 模态打开 CSV 原始明细导出对话框，确认后返回 true 并填充 outOptions
bool ShowExportCsvDialog(
    HINSTANCE hInst,
    HWND owner,
    ProbeMode probeMode,
    const ExportCsvOptions& initial,
    ExportCsvOptions& outOptions);

// 轻量 Windows 11 风格自绘单日月历浮层，选中日期后返回 true 并写入 inOutDate
bool ShowDatePickerPopup(
    HINSTANCE hInst,
    HWND owner,
    const RECT& anchorScreenRect,
    SYSTEMTIME& inOutDate);

// 轻量 Windows 11 风格自绘日期范围选择浮层，确认后返回 true 并写入起止日期
bool ShowDateRangePopup(
    HINSTANCE hInst,
    HWND owner,
    const RECT& anchorScreenRect,
    SYSTEMTIME& inOutStart,
    SYSTEMTIME& inOutEnd);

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
