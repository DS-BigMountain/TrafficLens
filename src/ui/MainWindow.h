#pragma once

#include "../common/Types.h"
#include "../core/AsyncTaskRunner.h"
#include "../services/ProcessIconService.h"
#include "../services/TelemetryCoordinator.h"
#include "Theme.h"
#include "views/ViewContext.h"
#include "widgets/HoverTooltip.h"
#include "widgets/KpiScopeStrip.h"
#include "widgets/SparklineChart.h"
#include "widgets/ToastBanner.h"
#include <windows.h>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace tl {

class OverviewView;
class LiveConnectionsView;
class AnalyticsView;
class WatchlistView;
class ProcessProxyView;
class SettingsView;

class MainWindow {
public:
    using LiveSpeedCallback = std::function<void(int64_t downBps, int64_t upBps, bool connected)>;

    MainWindow(
        HINSTANCE hInst,
        TelemetryCoordinator& coordinator,
        AsyncTaskRunner& runner,
        ProcessIconService& iconService,
        UiSessionState& sessionState,
        std::function<bool()> isExitingProvider,
        std::function<void()> onWindowDestroyed,
        std::function<void()> onRequestAppExit,
        LiveSpeedCallback onLiveSpeed = {});
    ~MainWindow();

    bool CreateAndShow(bool backgroundSmoke = false);
    void BringToFront(int jumpNav = -1);
    void ForceClose();
    void SaveWindowGeometry(bool includeColumns = true);
    bool HandleAcceleratorMessage(const MSG& msg);
    HWND Hwnd() const { return hwnd_; }

    void ShowToast(const std::wstring& message, bool isError = false);

private:
    static constexpr UINT WM_UI_DISPATCH = UiDispatchBridge::WM_UI_DISPATCH;
    static constexpr UINT_PTR kTimerLiveId = 1001;
    static constexpr UINT_PTR kTimerDbId = 1002;
    static constexpr UINT_PTR kTimerToastId = 1003;
    static constexpr UINT_PTR kTimerSaveGeomId = 1004;

    HINSTANCE hInst_ = nullptr;
    HWND hwnd_ = nullptr;
    TelemetryCoordinator& coordinator_;
    AsyncTaskRunner& runner_;
    ProcessIconService& iconService_;
    UiSessionState& state_;
    std::function<bool()> isExitingProvider_;
    std::function<void()> onWindowDestroyed_;
    std::function<void()> onRequestAppExit_;
    LiveSpeedCallback onLiveSpeed_;

    UiResources res_;
    HIMAGELIST rowHeightImgList_ = nullptr;
    bool isAdmin_ = false;
    bool forceClose_ = false;
    bool mouseTracked_ = false;
    bool proxyGroupsLoaded_ = false;
    bool inSizeMove_ = false;
    bool windowReady_ = false;
    bool hasLastNormalRect_ = false;
    RECT lastNormalRect_{};
    bool pendingLiveTick_ = false;
    bool pendingDbRefresh_ = false;
    bool viewLayoutDirty_[6] = { true, true, true, true, true, true };
    int lastVisibleNav_ = -1;
    int lastLayoutW_ = -1;
    int lastLayoutH_ = -1;
    UINT lastLayoutDpi_ = 0;
    bool lastLayoutHero_ = false;
    ProbeMode cachedProbeMode_ = ProbeMode::ProxyOnly;
    HDC backDc_ = nullptr;
    HBITMAP backBmp_ = nullptr;
    HGDIOBJ backOldBmp_ = nullptr;
    int backW_ = 0;
    int backH_ = 0;
    std::unordered_map<std::string, std::vector<int>>* batchColSave_ = nullptr;

    LifecycleGuard lifecycle_;
    std::shared_ptr<UiDispatchBridge> uiBridge_;

    ViewHost host_{};
    std::unique_ptr<OverviewView> overviewView_;
    std::unique_ptr<LiveConnectionsView> liveView_;
    std::unique_ptr<AnalyticsView> analyticsView_;
    std::unique_ptr<WatchlistView> watchlistView_;
    std::unique_ptr<ProcessProxyView> processProxyView_;
    std::unique_ptr<SettingsView> settingsView_;
    ToastBanner toast_;
    HoverTooltip hoverTooltip_;

    LiveSummary liveSummary_{};
    std::vector<RateSample> rateHistory_;
    ProcessProxyStats processProxyStats_{};
    std::vector<std::string> cachedProxyGroups_;

    // 左侧导航轨 + 右侧上下文页头 + 共享顶部双联遥测带几何缓存
    RECT rcSidebar_{};
    RECT rcNavItems_[6]{}; // 0=总览, 1=实时流量, 2=流量审计, 3=监控规则, 4=进程代理, 5=系统设置
    RECT rcLiveFooter_{};
    RECT rcProbeFooter_{};

    RECT rcHeader_{};
    RECT rcRangeDock_{};
    RECT rcRangeBtns_[5]{};
    RECT rcBtnRefresh_{};
    RECT rcBtnExport_{};
    RECT rcHeroBand_{};
    KpiScopeStrip kpiStrip_;
    RECT rcLiveHero_{};
    RECT rcLiveSpark_{};
    RECT rcContent_{};

    // 悬浮态
    int hoveredNav_ = -1;
    bool hoveredProbe_ = false;
    int hoveredRange_ = -1;
    int hoveredTool_ = -1; // 0=Refresh, 1=Export
    int hoveredLiveSpark_ = -1;

    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    LRESULT HandleMessage(UINT msg, WPARAM wParam, LPARAM lParam);

    void InitViews();
    void RebuildRowHeightImageList();
    void PostToUi(std::function<void()> fn);
    void DrainUiQueue();

    bool ShowHeroBand() const;
    void LayoutAll();
    void LayoutActiveViewOnly();
    void SwitchNav(int nav);
    void SetGlobalScope(const std::string& scope);
    void RequestActiveViewDbRefresh(bool isPeriodicPoll = false);
    void RefreshLiveTick();
    void RefreshAppearance(bool langChanged, bool themeChanged);
    void FetchProxyGroupsAsync();

    void EnsureBackBuffer(HDC refDc, int w, int h);
    void ReleaseBackBuffer();
    void PaintAll(HDC hdc, const RECT& paintRc);
    void PaintSidebar(HDC hdc, Gdiplus::Graphics& g);
    void PaintContextHeader(HDC hdc, Gdiplus::Graphics& g);
    void PaintLiveHeroCard(HDC hdc, Gdiplus::Graphics& g);

    void OpenCustomDateRangePopup();
    void OpenProbeHealthPopup();
    void OpenExportFlow();
    void OpenRuleBuilderForTarget(const RowActionTarget& target);
    void OpenAddWatchForTarget(const RowActionTarget& target);
    void OpenProcessFolderGuarded(const std::string& processName);
    void ShowRowContextMenu(const RowActionTarget& target, POINT screenPt);
    void RestartElevated();

    void CaptureNormalRect();
    void ScheduleGeometrySave();
    void ApplySavedColumnWidths(const std::string& tableId, HWND lv);
    void SaveColumnWidths(const std::string& tableId, HWND lv);

    void OnMouseMove(POINT pt);
    void OnMouseLeave();
    void OnLButtonDown(POINT pt);
    bool OnSetCursor();
};

} // namespace tl
