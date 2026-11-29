#pragma once

#include "../common/Types.h"
#include "../services/ProxyRuleGenerator.h"
#include <windows.h>
#include <string>

namespace tl {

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
