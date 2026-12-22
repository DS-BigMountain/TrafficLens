#pragma once

#include "../../common/Types.h"
#include "../../services/ProxyRuleGenerator.h"
#include "../../services/TelemetryCoordinator.h"
#include <windows.h>
#include <string>
#include <vector>

namespace tl {

struct ExportDialogOptions {
    ExportMode mode = ExportMode::RawHourlyCsv;
    std::string scope = "ALL";
    TimeRangeSpec range{};
    bool anonymize = false;
};

enum class HealthPopupAction : int {
    None = 0,
    Reconnect = 1,
    Elevate = 2,
    OpenDiagnostics = 3
};

void SetAppDialogsCoordinator(TelemetryCoordinator* coordinator);

bool ShowExportDialog(
    HINSTANCE hInst,
    HWND owner,
    ProbeMode probeMode,
    const ExportDialogOptions& initial,
    ExportDialogOptions& outOptions);

void ShowRuleBuilderDialog(
    HINSTANCE hInst,
    HWND owner,
    const RuleCandidateContext& ctx,
    const std::string& preferredDimension,
    const std::vector<std::string>& liveProxyGroups,
    int& inOutPreferredKernel,
    bool processProxyActive = false);

bool ShowWatchRuleDialog(
    HINSTANCE hInst,
    HWND owner,
    const WatchRule& initialRule,
    WatchRule& outRule);

bool ShowProcessProxyGroupDialog(
    HINSTANCE hInst,
    HWND owner,
    const ProcessProxyGroup& initialGroup,
    ProcessProxyGroup& outGroup,
    int suggestedPort = 7895,
    const std::vector<int>& occupiedPorts = {},
    const std::vector<std::string>& clashProxyGroups = {},
    const std::string& initialClashProxyGroup = {},
    const std::vector<ClashListenerInfo>& clashListeners = {});

bool ShowProcessProxyRuleDialog(
    HINSTANCE hInst,
    HWND owner,
    const ProcessProxyRule& initialRule,
    const std::vector<ProcessProxyGroup>& groups,
    ProcessProxyRule& outRule,
    TelemetryCoordinator* coordinator = nullptr);

HealthPopupAction ShowProbeHealthPopup(
    HINSTANCE hInst,
    HWND owner,
    const RECT& anchorScreenRect,
    const LiveSummary& summary,
    bool isAdmin);

} // namespace tl
