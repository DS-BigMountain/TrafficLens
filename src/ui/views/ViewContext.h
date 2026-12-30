#pragma once

#include "../../common/Types.h"
#include "../../core/AsyncTaskRunner.h"
#include "../../services/ProcessIconService.h"
#include "../../services/TelemetryCoordinator.h"
#include "../Theme.h"
#include "../widgets/VirtualListView.h"
#include <windows.h>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <type_traits>
#include <unordered_set>
#include <utility>

namespace tl {

class HoverTooltip;

namespace NavIndex {
constexpr int Overview = 0;
constexpr int Live = 1;
constexpr int Audit = 2;
constexpr int Watchlist = 3;
constexpr int ProcessProxy = 4;
constexpr int Settings = 5;
} // namespace NavIndex

// 跨视图共享的界面会话状态（最小化至托盘销毁窗口后仍由 main 持久保留，恢复窗口时无损复原）
// 左侧导航顺序：0=总览, 1=实时流量, 2=流量审计, 3=监控规则, 4=进程代理, 5=系统设置
struct UiSessionState {
    int activeNav = NavIndex::Overview;
    std::string scope = "ALL";
    OverviewStats cachedOverviewStats{};
    int rangeIndex = 2; // 0=Today, 1=7d, 2=30d, 3=All, 4=Custom
    SYSTEMTIME customStart{};
    SYSTEMTIME customEnd{};
    bool customDatesInitialized = false;

    // 趋势图点击触发的小时/日精准缩放区间
    std::optional<int64_t> exactStartEpoch;
    std::optional<int64_t> exactEndEpoch;
    std::wstring exactRangeLabel;

    // Traffic Audit 右栏子模块标签：0=出站策略, 1=关联维度/域名, 2=接入端口, 3=连接时间线（界面排布 1,3,2,0，默认选中首项）
    int analyticsRightTab = 1;

    // Traffic Audit 状态
    int analyticsDim = 0; // 0=Process, 1=Host, 2=Ip, 3=Port, 4=Rule, 5=Outbound, 6=Client
    bool analyticsTreeMode = true;
    int analyticsLimitIdx = 1; // 0=20, 1=50, 2=100, 3=All
    std::string analyticsSearch;
    DrillFilter drill;
    std::unordered_set<std::string> expandedProcesses;
    std::string analyticsAutoExpandSearch;
    std::unordered_set<std::string> analyticsSearchHandledProcesses;
    SortState analyticsSort{ -1, false };

    // Live Traffic 状态（0=日志, 1=实时连接）
    int liveTab = 0;
    bool livePaused = false;
    std::string liveSearch;
    SortState liveSort{ -1, false };

    // Live Traffic 统一日志视图状态
    std::string liveLogLevel = "ALL"; // "ALL" | "DEBUG" | "INFO" | "WARNING" | "ERROR"
    bool liveLogsPaused = false;
    uint64_t liveLogsMinSeq = 0;
    int64_t liveLogsMinEpoch = 0;
    std::string liveLogSearch;
    DrillFilter liveLogDrill;

    // Watch Rules 状态
    std::string selectedWatchRuleId;
    bool watchDetailLiveMode = false;
    std::string watchDetailSearch;
    SortState watchSort{ -1, false };
    SortState watchDetailSort{ -1, false };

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
    std::optional<DrillFilter> drillOverride;
};

// 共享顶部双联遥测带（实时带宽）与流量审计右栏宽度计算，保证两栏竖向中缝像素级严格对齐
inline int ComputeSplitRightWidth(int totalW, int gap, const UiResources& res) {
    int maxRight = std::max<int>(res.S(260), totalW - gap - res.S(320));
    int minRight = std::min<int>(res.S(348), maxRight);
    int capRight = std::min<int>(res.S(520), maxRight);
    return std::clamp<int>((totalW - gap) * 33 / 100, minRight, std::max(minRight, capRight));
}

// 生命周期隔离的跨线程 UI 派发桥：由 MainWindow 持有 shared_ptr，后台任务仅捕获 shared_ptr，
// 杜绝后台线程回调时对已释放 MainWindow/View 裸指针的 UAF 访问。
struct UiDispatchBridge {
    static constexpr UINT WM_UI_DISPATCH = WM_APP + 201;

    std::shared_ptr<LifecycleGuard::Token> token;
    std::mutex mutex;
    std::deque<std::function<void()>> queue;
    HWND hwnd = nullptr;

    explicit UiDispatchBridge(std::shared_ptr<LifecycleGuard::Token> tok)
        : token(std::move(tok)) {}

    void Attach(HWND h) {
        std::lock_guard<std::mutex> lock(mutex);
        hwnd = h;
    }

    void Detach() {
        if (token) token->Invalidate();
        std::lock_guard<std::mutex> lock(mutex);
        hwnd = nullptr;
        queue.clear();
    }

    bool IsAlive() const {
        return token && token->IsAlive();
    }

    void Post(std::function<void()> fn) {
        if (!token || !fn) return;
        token->WithAlive([this, f = std::move(fn)]() mutable {
            HWND target = nullptr;
            {
                std::lock_guard<std::mutex> lock(mutex);
                queue.push_back(std::move(f));
                target = hwnd;
            }
            if (target && IsWindow(target)) {
                PostMessageW(target, WM_UI_DISPATCH, 0, 0);
            }
        });
    }

    void Drain() {
        std::deque<std::function<void()>> batch;
        {
            std::lock_guard<std::mutex> lock(mutex);
            batch.swap(queue);
        }
        for (auto& fn : batch) {
            if (!token || !token->IsAlive()) break;
            if (fn) fn();
        }
    }
};

struct ViewHost {
    HWND hwnd = nullptr;
    HINSTANCE hInst = nullptr;
    UiResources* res = nullptr;
    HoverTooltip* tooltip = nullptr;
    HIMAGELIST rowHeightImgList = nullptr;
    TelemetryCoordinator* coordinator = nullptr;
    AsyncTaskRunner* runner = nullptr;
    ProcessIconService* iconService = nullptr;
    UiSessionState* state = nullptr;
    std::shared_ptr<LifecycleGuard::Token> lifecycleToken;
    std::shared_ptr<UiDispatchBridge> uiBridge;
    bool isAdmin = false;

    // 统一受保护异步调度：bgWork 在工作线程仅接收 TelemetryCoordinator&（零裸 View/MainWindow 指针捕获），
    // uiApply 仅在窗口生命周期有效时回到 UI 线程安全执行。
    template <typename BgFn, typename UiFn>
    void RunGuarded(TaskLane lane, bool latestOnly, BgFn&& bgWork, UiFn&& uiApply) const {
        if (!runner || !coordinator || !uiBridge) return;
        auto bridge = uiBridge;
        TelemetryCoordinator* coord = coordinator;
        auto job = [bridge, coord,
                    bg = std::forward<BgFn>(bgWork),
                    ui = std::forward<UiFn>(uiApply)]() mutable {
            if (!bridge->IsAlive()) return;
            if constexpr (std::is_void_v<std::invoke_result_t<BgFn&, TelemetryCoordinator&>>) {
                bg(*coord);
                if (!bridge->IsAlive()) return;
                bridge->Post(std::move(ui));
            } else {
                auto result = bg(*coord);
                if (!bridge->IsAlive()) return;
                bridge->Post([ui = std::move(ui), res = std::move(result)]() mutable {
                    ui(std::move(res));
                });
            }
        };
        if (latestOnly) runner->PostLatest(lane, std::move(job));
        else runner->Post(lane, std::move(job));
    }

    template <typename BgFn, typename UiFn>
    void RunGuardedKeyed(TaskLane lane, std::string key, BgFn&& bgWork, UiFn&& uiApply) const {
        if (!runner || !coordinator || !uiBridge) return;
        auto bridge = uiBridge;
        TelemetryCoordinator* coord = coordinator;
        auto job = [bridge, coord,
                    bg = std::forward<BgFn>(bgWork),
                    ui = std::forward<UiFn>(uiApply)]() mutable {
            if (!bridge->IsAlive()) return;
            if constexpr (std::is_void_v<std::invoke_result_t<BgFn&, TelemetryCoordinator&>>) {
                bg(*coord);
                if (!bridge->IsAlive()) return;
                bridge->Post(std::move(ui));
            } else {
                auto result = bg(*coord);
                if (!bridge->IsAlive()) return;
                bridge->Post([ui = std::move(ui), res = std::move(result)]() mutable {
                    ui(std::move(res));
                });
            }
        };
        runner->PostKeyedLatest(lane, std::move(key), std::move(job));
    }

    std::function<void(std::function<void()>)> postToUi;
    std::function<void(int nav)> onNavigate;
    std::function<void(const std::string& scope)> onScopeChanged;
    std::function<void(const OverviewStats& stats)> onOverviewStatsUpdated;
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
