#pragma once

#include "../../common/Types.h"
#include "../../core/AsyncTaskRunner.h"
#include "../../services/ProcessIconService.h"
#include "../../services/TelemetryCoordinator.h"
#include "../Theme.h"
#include "../widgets/VirtualListView.h"
#include <windows.h>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <unordered_set>
#include <utility>

namespace tl {

// 跨视图共享的界面会话状态（最小化至托盘销毁窗口后仍由 main 持久保留，恢复窗口时无损复原）
// 左侧导航顺序：0=总览, 1=实时流量, 2=流量审计, 3=监控规则, 4=进程代理, 5=系统设置
struct UiSessionState {
    int activeNav = 0;
    std::string scope = "ALL";
    int rangeIndex = 2; // 0=Today, 1=7d, 2=30d, 3=All, 4=Custom
    SYSTEMTIME customStart{};
    SYSTEMTIME customEnd{};
    bool customDatesInitialized = false;

    // 趋势图点击触发的小时/日精准缩放区间
    std::optional<int64_t> exactStartEpoch;
    std::optional<int64_t> exactEndEpoch;
    std::wstring exactRangeLabel;

    // Overview 状态：右下半区在“出站策略”与“目标域名”间切换
    bool overviewShowHosts = false;

    // Traffic Audit 状态
    int analyticsDim = 7; // 0=Process, 1=Host, 2=Ip, 3=Port, 4=Rule, 5=Outbound, 6=Client, 7=Logs（默认首栏）
    bool analyticsTreeMode = true;
    int analyticsLimitIdx = 1; // 0=20, 1=50, 2=100, 3=All
    std::string analyticsSearch;
    DrillFilter drill;
    std::unordered_set<std::string> expandedProcesses;
    std::string analyticsAutoExpandSearch;
    std::unordered_set<std::string> analyticsSearchHandledProcesses;
    SortState analyticsSort{ 2, false };

    // Traffic Audit 统一日志视图状态
    std::string analyticsLogLevel = "ALL"; // "ALL" | "DEBUG" | "INFO" | "WARNING" | "ERROR"
    bool analyticsLogsPaused = false;
    bool analyticsLogsNewestFirst = true;
    uint64_t analyticsLogsMinSeq = 0;
    int64_t analyticsLogsMinEpoch = 0;

    // Live Traffic 状态
    bool livePaused = false;
    int liveFilterMode = 0; // 0=All, 1=Transferring, 2=Proxy, 3=Direct, 4=System, 5=Lan/Hotspot
    std::string liveSearch;
    SortState liveSort{ 8, false };

    // Watch Rules 状态
    std::string selectedWatchRuleId;
    bool watchDetailLiveMode = false;
    std::string watchDetailSearch;
    SortState watchSort{ 7, false };
    SortState watchDetailSort{ 7, false };

    // Settings 状态
    int settingsCategory = 0; // 0=General, 1=Probes, 2=Storage, 3=Diagnostics

    void EnsureValidCustomDates() {
        if (!customDatesInitialized || !IsValidLocalDate(customStart) || !IsValidLocalDate(customEnd)) {
            MakeDefaultCustomDateRange(customStart, customEnd);
            customDatesInitialized = true;
        }
        if (CompareLocalDate(customStart, customEnd) > 0) {
            std::swap(customStart, customEnd);
        }
    }

    TimeRangeSpec BuildTimeRangeSpec() {
        EnsureValidCustomDates();
        TimeRangeSpec spec;
        spec.preset = rangeIndex;
        spec.customStart = customStart;
        spec.customEnd = customEnd;
        spec.exactStartEpoch = exactStartEpoch;
        spec.exactEndEpoch = exactEndEpoch;
        return spec;
    }

    bool PreferHourlyTrend() {
        EnsureValidCustomDates();
        if (exactStartEpoch.has_value() && exactEndEpoch.has_value()) {
            return (*exactEndEpoch - *exactStartEpoch) <= 48LL * 3600LL;
        }
        if (rangeIndex == 0) return true;
        if (rangeIndex == 4 && CompareLocalDate(customStart, customEnd) == 0) return true;
        return false;
    }
};

// 统一行上下文操作载荷（供右键菜单与检视面板快捷动作复用）
struct RowActionTarget {
    std::string connectionId;
    bool isProxyLive = false;
    bool canDrill = true;
    std::string preferredDimension;
    std::string primaryName;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string sourceIp;
    int inboundPort = 0;
    std::string inboundType;
    std::string protocol;
    std::string rule;
    std::string outbound;
};

struct ViewHost {
    HWND hwnd = nullptr;
    HINSTANCE hInst = nullptr;
    UiResources* res = nullptr;
    HIMAGELIST rowHeightImgList = nullptr;
    TelemetryCoordinator* coordinator = nullptr;
    AsyncTaskRunner* runner = nullptr;
    ProcessIconService* iconService = nullptr;
    UiSessionState* state = nullptr;
    std::shared_ptr<LifecycleGuard::Token> lifecycleToken;
    bool isAdmin = false;

    std::function<void(std::function<void()>)> postToUi;
    std::function<void(int nav)> onNavigate;
    std::function<void(const std::string& scope)> onScopeChanged;
    std::function<void(int dim, const DrillFilter& drill)> onDrillIntoAnalytics;
    std::function<void(int64_t startEpoch, int64_t endEpoch, const std::wstring& label)> onZoomTimeInterval;
    std::function<void()> onClearExactTime;
    std::function<void(const std::wstring& msg, bool isError)> onShowToast;
    std::function<void(const RowActionTarget& target, POINT screenPt)> onShowRowContextMenu;
    std::function<void(const RowActionTarget& target)> onOpenRuleBuilder;
    std::function<void(const RowActionTarget& target)> onAddToWatchlist;
    std::function<void(const std::string& processName)> onOpenProcessFolder;
    std::function<void()> onRequestDbRefresh;
    std::function<void(bool langChanged, bool themeChanged)> onAppearanceChanged;
    std::function<void()> onElevateRestart;
    std::function<void()> onConfigUpdated;
    std::function<void(const std::string& tableId, HWND lv)> onApplySavedColumnWidths;
    std::function<void(const std::string& tableId, HWND lv)> onSaveColumnWidths;
};

} // namespace tl
