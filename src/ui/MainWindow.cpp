#include "MainWindow.h"
#include "../core/Logger.h"
#include "../core/WinPlatform.h"
#include "../services/Localization.h"
#include "../services/ProcessPathService.h"
#include "../services/ProxyRuleGenerator.h"
#include "../storage/DataExporter.h"
#include "ThemeManager.h"
#include "UiHelpers.h"
#include "VectorGraphics.h"
#include "dialogs/AppDialogs.h"
#include "views/AnalyticsView.h"
#include "views/LiveConnectionsView.h"
#include "views/OverviewView.h"
#include "views/ProcessProxyView.h"
#include "views/SettingsView.h"
#include "views/WatchlistView.h"
#include "widgets/CalendarPopup.h"
#include <commdlg.h>
#include <shellapi.h>
#include <windowsx.h>
#include <algorithm>

namespace tl {

namespace {

constexpr const wchar_t* kMainWndClass = L"TrafficLensMainWindowV2";

UINT QueryMonitorDpi(HMONITOR hMon, UINT fallbackDpi) {
    if (hMon) {
        using GetDpiForMonitorFn = HRESULT (WINAPI*)(HMONITOR, int, UINT*, UINT*);
        static GetDpiForMonitorFn fn = []() -> GetDpiForMonitorFn {
            HMODULE shcore = LoadLibraryW(L"shcore.dll");
            return shcore ? reinterpret_cast<GetDpiForMonitorFn>(GetProcAddress(shcore, "GetDpiForMonitor")) : nullptr;
        }();
        if (fn) {
            UINT dx = 0, dy = 0;
            if (SUCCEEDED(fn(hMon, 0, &dx, &dy)) && dx >= 96) {
                return dx;
            }
        }
    }
    return fallbackDpi ? fallbackDpi : 96;
}

bool RectsIntersect(const RECT& a, const RECT& b) {
    RECT dummy{};
    return IntersectRect(&dummy, &a, &b) != FALSE;
}

bool CanTargetAddWatch(const RowActionTarget& target) {
    if (target.preferredDimension == "rule") return false;
    return ProxyRuleGenerator::IsUsableValue(target.process)
        || ProxyRuleGenerator::IsUsableValue(target.host)
        || ProxyRuleGenerator::IsUsableValue(target.destIp)
        || target.destPort > 0
        || ProxyRuleGenerator::IsUsableValue(target.outbound);
}

bool IsEditControlFocused() {
    HWND f = GetFocus();
    if (!f) return false;
    wchar_t cls[32]{};
    GetClassNameW(f, cls, 32);
    return _wcsicmp(cls, L"Edit") == 0;
}

const char* kNavKeys[6] = {
    "Nav.Overview",
    "Nav.Live",
    "Nav.Audit",
    "Nav.Watchlist",
    "Nav.ProcessProxy",
    "Nav.Settings"
};

std::string NormalizeScope(const std::string& scope, ProbeMode mode) {
    if (mode == ProbeMode::EtwOnly) {
        if (EqualsIgnoreCase(scope, "ALL")) return "ALL";
        return "SYSTEM";
    }
    if (EqualsIgnoreCase(scope, "PROXY")) return "PROXY";
    if (EqualsIgnoreCase(scope, "DIRECT")) return "DIRECT";
    if (EqualsIgnoreCase(scope, "SYSTEM")) {
        return (mode == ProbeMode::ProxyOnly) ? "ALL" : "SYSTEM";
    }
    return "ALL";
}

const char* kRangeKeys[5] = {
    "Toolbar.Range.Today",
    "Toolbar.Range.7d",
    "Toolbar.Range.30d",
    "Toolbar.Range.All",
    "Toolbar.Range.Custom"
};

} // namespace

MainWindow::MainWindow(
    HINSTANCE hInst,
    TelemetryCoordinator& coordinator,
    AsyncTaskRunner& runner,
    ProcessIconService& iconService,
    UiSessionState& sessionState,
    std::function<bool()> isExitingProvider,
    std::function<void()> onWindowDestroyed,
    std::function<void()> onRequestAppExit,
    LiveSpeedCallback onLiveSpeed)
    : hInst_(hInst),
      coordinator_(coordinator),
      runner_(runner),
      iconService_(iconService),
      state_(sessionState),
      isExitingProvider_(std::move(isExitingProvider)),
      onWindowDestroyed_(std::move(onWindowDestroyed)),
      onRequestAppExit_(std::move(onRequestAppExit)),
      onLiveSpeed_(std::move(onLiveSpeed)) {
    isAdmin_ = IsProcessElevated();
    uiBridge_ = std::make_shared<UiDispatchBridge>(lifecycle_.GetToken());
    state_.EnsureValidCustomDates();
    SetAppDialogsCoordinator(&coordinator_);
}

MainWindow::~MainWindow() {
    hoverTooltip_.Detach();
    SetAppDialogsCoordinator(nullptr);
    if (uiBridge_) uiBridge_->Detach();
    lifecycle_.Invalidate();
    iconService_.SetReadyCallback({});
    if (hwnd_ && IsWindow(hwnd_)) {
        DestroyWindow(hwnd_);
        hwnd_ = nullptr;
    }
    ReleaseBackBuffer();
    if (rowHeightImgList_) {
        ImageList_Destroy(rowHeightImgList_);
        rowHeightImgList_ = nullptr;
    }
}

void MainWindow::EnsureBackBuffer(HDC refDc, int w, int h) {
    if (w <= 0 || h <= 0) return;
    if (backDc_ && backBmp_ && backW_ >= w && backH_ >= h) return;
    ReleaseBackBuffer();
    int allocW = ((w + 255) / 256) * 256;
    int allocH = ((h + 255) / 256) * 256;
    backDc_ = CreateCompatibleDC(refDc);
    if (!backDc_) return;
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = allocW;
    bmi.bmiHeader.biHeight = -allocH;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    backBmp_ = CreateDIBSection(refDc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!backBmp_) {
        DeleteDC(backDc_);
        backDc_ = nullptr;
        return;
    }
    backOldBmp_ = SelectObject(backDc_, backBmp_);
    backW_ = allocW;
    backH_ = allocH;
}

void MainWindow::ReleaseBackBuffer() {
    if (backDc_) {
        if (backOldBmp_) {
            SelectObject(backDc_, backOldBmp_);
            backOldBmp_ = nullptr;
        }
        if (backBmp_) {
            DeleteObject(backBmp_);
            backBmp_ = nullptr;
        }
        DeleteDC(backDc_);
        backDc_ = nullptr;
    }
    backW_ = 0;
    backH_ = 0;
}

void MainWindow::PostToUi(std::function<void()> fn) {
    if (uiBridge_) uiBridge_->Post(std::move(fn));
}

void MainWindow::DrainUiQueue() {
    if (uiBridge_) uiBridge_->Drain();
}

void MainWindow::RebuildRowHeightImageList() {
    if (rowHeightImgList_) {
        ImageList_Destroy(rowHeightImgList_);
        rowHeightImgList_ = nullptr;
    }
    rowHeightImgList_ = ImageList_Create(1, res_.S(36), ILC_COLOR32, 1, 1);
}

bool MainWindow::CreateAndShow(bool backgroundSmoke) {
    static bool registered = false;
    if (!registered) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.style = CS_DBLCLKS | CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = WndProc;
        wc.hInstance = hInst_;
        wc.hIcon = LoadIconW(hInst_, MAKEINTRESOURCEW(101));
        wc.hIconSm = wc.hIcon;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.lpszClassName = kMainWndClass;
        RegisterClassExW(&wc);
        registered = true;
    }

    auto cfg = coordinator_.GetConfig();
    cachedProbeMode_ = cfg.probeMode;
    state_.scope = NormalizeScope(state_.scope, cachedProbeMode_);
    kpiStrip_.SetStats(state_.cachedOverviewStats, cachedProbeMode_);
    ThemeManager::SetMode(cfg.themeMode);
    UiResources::SetGlobalScalePercent(cfg.uiScalePercent);
    const auto& pal = ThemeManager::Colors();

    UINT initDpi = 96;
    HDC screenDc = GetDC(nullptr);
    if (screenDc) {
        initDpi = static_cast<UINT>(GetDeviceCaps(screenDc, LOGPIXELSX));
        ReleaseDC(nullptr, screenDc);
    }
    res_.Init(initDpi, pal.bgCanvas, pal.bgSurface, pal.bgSurfaceAlt, pal.bgMuted);
    RebuildRowHeightImageList();
    iconService_.SetIconSizePx(res_.S(16));

    POINT cursorPt{};
    GetCursorPos(&cursorPt);
    auto computeDefaultRect = [&](UINT dpiForSize) -> RECT {
        HMONITOR hMon = MonitorFromPoint(cursorPt, MONITOR_DEFAULTTOPRIMARY);
        MONITORINFO mi{};
        mi.cbSize = sizeof(mi);
        RECT wa{ 0, 0, 1920, 1040 };
        if (hMon && GetMonitorInfoW(hMon, &mi)) {
            wa = mi.rcWork;
        } else {
            SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
        }
        auto sc = [dpiForSize](int px) {
            return MulDiv(px, static_cast<int>(dpiForSize ? dpiForSize : 96), 96);
        };
        int workW = std::max<int>(1, static_cast<int>(wa.right - wa.left));
        int workH = std::max<int>(1, static_cast<int>(wa.bottom - wa.top));

        int minW = std::min(sc(880), workW);
        int minH = std::min(sc(560), workH);
        int desiredW = std::clamp(std::max(sc(1380), workW * 80 / 100), sc(1380), sc(1680));
        int desiredH = std::clamp(std::max(sc(860),  workH * 84 / 100), sc(860),  sc(1040));
        int maxW = std::min(workW, std::max(minW, workW - sc(24)));
        int maxH = std::min(workH, std::max(minH, workH - sc(24)));
        int rw = std::min(desiredW, maxW);
        int rh = std::min(desiredH, maxH);
        int rx = wa.left + std::max(0, (workW - rw) / 2);
        int ry = wa.top  + std::max(0, (workH - rh) / 2);
        return { rx, ry, rx + rw, ry + rh };
    };

    RECT defRc = computeDefaultRect(res_.rawDpi);
    int x = defRc.left;
    int y = defRc.top;
    int w = defRc.right - defRc.left;
    int h = defRc.bottom - defRc.top;
    int showCmd = SW_SHOWNORMAL;
    bool usedSavedPlacement = false;

    if (cfg.rememberWindowPlacement && cfg.windowPlacement.valid
        && cfg.windowPlacement.width > 0 && cfg.windowPlacement.height > 0) {
        RECT rawRc = {
            cfg.windowPlacement.x,
            cfg.windowPlacement.y,
            cfg.windowPlacement.x + cfg.windowPlacement.width,
            cfg.windowPlacement.y + cfg.windowPlacement.height
        };
        HMONITOR hMon = MonitorFromRect(&rawRc, MONITOR_DEFAULTTONULL);
        bool onExistingMonitor = (hMon != nullptr);
        if (!hMon) {
            hMon = MonitorFromPoint(cursorPt, MONITOR_DEFAULTTOPRIMARY);
        }

        UINT targetDpi = QueryMonitorDpi(hMon, res_.rawDpi);
        if (targetDpi != res_.rawDpi) {
            res_.Init(targetDpi, pal.bgCanvas, pal.bgSurface, pal.bgSurfaceAlt, pal.bgMuted);
            RebuildRowHeightImageList();
            iconService_.SetIconSizePx(res_.S(16));
        }

        MONITORINFO mi{};
        mi.cbSize = sizeof(mi);
        RECT wa{ 0, 0, 1920, 1040 };
        if (hMon && GetMonitorInfoW(hMon, &mi)) {
            wa = mi.rcWork;
        } else {
            SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
        }
        int workW = std::max<int>(1, static_cast<int>(wa.right - wa.left));
        int workH = std::max<int>(1, static_cast<int>(wa.bottom - wa.top));
        int minW = std::min(res_.SRaw(880), workW);
        int minH = std::min(res_.SRaw(560), workH);
        int framePad = res_.SRaw(16);

        w = (cfg.windowPlacement.width > workW + framePad) ? workW : std::max(minW, cfg.windowPlacement.width);
        h = (cfg.windowPlacement.height > workH + framePad) ? workH : std::max(minH, cfg.windowPlacement.height);

        if (onExistingMonitor) {
            x = cfg.windowPlacement.x;
            y = cfg.windowPlacement.y;
            int minVisibleX = std::min(res_.SRaw(160), w);
            if (x + minVisibleX > wa.right) x = wa.right - w;
            if (x + w - minVisibleX < wa.left) x = wa.left;
            if (y < wa.top) y = wa.top;
            if (y + res_.SRaw(48) > wa.bottom) y = std::max<int>(wa.top, wa.bottom - h);
        } else {
            x = wa.left + std::max(0, (workW - w) / 2);
            y = wa.top  + std::max(0, (workH - h) / 2);
        }
        if (cfg.windowPlacement.maximized) showCmd = SW_SHOWMAXIMIZED;
        usedSavedPlacement = true;
    }

    windowReady_ = false;
    hasLastNormalRect_ = false;

    hwnd_ = CreateWindowExW(
        backgroundSmoke ? WS_EX_TOOLWINDOW : WS_EX_APPWINDOW,
        kMainWndClass,
        L"TrafficLens",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        x, y, w, h,
        nullptr, nullptr, hInst_, this);
    if (!hwnd_) return false;
    if (uiBridge_) uiBridge_->Attach(hwnd_);

    ThemeManager::ApplyWindowFrame(hwnd_, false);

    UINT actualDpi = GetDpiForWindow(hwnd_);
    if (actualDpi && actualDpi != res_.rawDpi) {
        res_.Init(actualDpi, pal.bgCanvas, pal.bgSurface, pal.bgSurfaceAlt, pal.bgMuted);
        RebuildRowHeightImageList();
        iconService_.SetIconSizePx(res_.S(16));
        if (!usedSavedPlacement) {
            RECT adjRc = computeDefaultRect(actualDpi);
            SetWindowPos(hwnd_, nullptr, adjRc.left, adjRc.top,
                adjRc.right - adjRc.left, adjRc.bottom - adjRc.top,
                SWP_NOZORDER | SWP_NOACTIVATE);
        }
    }

    if (GetWindowRect(hwnd_, &lastNormalRect_)
        && (lastNormalRect_.right - lastNormalRect_.left) > 0
        && (lastNormalRect_.bottom - lastNormalRect_.top) > 0) {
        hasLastNormalRect_ = true;
    } else {
        lastNormalRect_ = { x, y, x + w, y + h };
        hasLastNormalRect_ = true;
    }

    SetAppDialogsCoordinator(&coordinator_);
    hoverTooltip_.Attach(hwnd_, hInst_, res_.dpi);
    hoverTooltip_.ApplyTheme(ThemeManager::IsDark(), res_.dpi);
    InitViews();
    LayoutAll();
    SwitchNav(state_.activeNav);

    iconService_.SetReadyCallback([bridge = uiBridge_, this]() {
        if (!bridge) return;
        bridge->Post([this]() {
            if (overviewView_) overviewView_->InvalidateIcons();
            if (liveView_) liveView_->InvalidateIcons();
            if (analyticsView_) analyticsView_->InvalidateIcons();
            if (watchlistView_) watchlistView_->InvalidateIcons();
            if (processProxyView_) processProxyView_->InvalidateIcons();
        });
    });

    SetTimer(hwnd_, kTimerLiveId, 1000, nullptr);
    SetTimer(hwnd_, kTimerDbId, 6000, nullptr);

    RefreshLiveTick();
    RequestActiveViewDbRefresh();
    FetchProxyGroupsAsync();

    if (backgroundSmoke) {
        HDC paintDc = GetDC(hwnd_);
        if (paintDc) {
            RECT cli{};
            GetClientRect(hwnd_, &cli);
            PaintAll(paintDc, cli);
            ReleaseDC(hwnd_, paintDc);
        }
    } else {
        ShowWindow(hwnd_, showCmd);
        UpdateWindow(hwnd_);
    }
    windowReady_ = true;
    CaptureNormalRect();
    if (!backgroundSmoke && pendingLiveTick_) {
        pendingLiveTick_ = false;
        RefreshLiveTick();
    }
    return true;
}

void MainWindow::InitViews() {
    host_.hwnd = hwnd_;
    host_.hInst = hInst_;
    host_.res = &res_;
    host_.tooltip = &hoverTooltip_;
    host_.rowHeightImgList = rowHeightImgList_;
    host_.coordinator = &coordinator_;
    host_.runner = &runner_;
    host_.iconService = &iconService_;
    host_.state = &state_;
    host_.lifecycleToken = lifecycle_.GetToken();
    host_.uiBridge = uiBridge_;
    host_.isAdmin = isAdmin_;

    host_.postToUi = [bridge = uiBridge_](std::function<void()> fn) {
        if (bridge) bridge->Post(std::move(fn));
    };
    host_.onNavigate = [this](int nav) { SwitchNav(nav); };
    host_.onScopeChanged = [this](const std::string& scope) { SetGlobalScope(scope); };
    host_.onOverviewStatsUpdated = [this](const OverviewStats& st) {
        state_.cachedOverviewStats = st;
        kpiStrip_.SetStats(state_.cachedOverviewStats, cachedProbeMode_);
        if (ShowHeroBand() && hwnd_ && IsWindow(hwnd_)) {
            InvalidateRect(hwnd_, &kpiStrip_.Bounds(), FALSE);
        }
    };
    host_.onDrillIntoAnalytics = [this](int dim, const DrillFilter& drill) {
        if (dim >= 0) {
            state_.analyticsDim = std::clamp(dim, 0, 6);
        }
        state_.drill = drill;
        state_.analyticsSearch.clear();
        if (analyticsView_ && !drill.IsEmpty()) {
            analyticsView_->InspectExternalDrill(drill);
        }
        SwitchNav(NavIndex::Audit);
    };
    host_.onZoomTimeInterval = [this](int64_t startEp, int64_t endEp, const std::wstring& label) {
        state_.exactStartEpoch = startEp;
        state_.exactEndEpoch = endEp;
        state_.exactRangeLabel = label;
        SwitchNav(NavIndex::Audit);
    };
    host_.onClearExactTime = [this]() {
        state_.exactStartEpoch.reset();
        state_.exactEndEpoch.reset();
        state_.exactRangeLabel.clear();
        InvalidateRect(hwnd_, &rcHeader_, FALSE);
    };
    host_.onShowToast = [this](const std::wstring& msg, bool isError) { ShowToast(msg, isError); };
    host_.onShowRowContextMenu = [this](const RowActionTarget& target, POINT screenPt) { ShowRowContextMenu(target, screenPt); };
    host_.onOpenRuleBuilder = [this](const RowActionTarget& target) { OpenRuleBuilderForTarget(target); };
    host_.onAddToWatchlist = [this](const RowActionTarget& target) { OpenAddWatchForTarget(target); };
    host_.onOpenProcessFolder = [this](const std::string& proc) { OpenProcessFolderGuarded(proc); };
    host_.onRequestDbRefresh = [this]() { RequestActiveViewDbRefresh(); };
    host_.onAppearanceChanged = [this](bool langChanged, bool themeChanged) { RefreshAppearance(langChanged, themeChanged); };
    host_.onElevateRestart = [this]() { RestartElevated(); };
    host_.onConfigUpdated = [this]() {
        auto cfg = coordinator_.GetConfig();
        bool modeChanged = (cachedProbeMode_ != cfg.probeMode);
        cachedProbeMode_ = cfg.probeMode;
        if (modeChanged && cfg.probeMode == ProbeMode::EtwOnly) {
            state_.scope = "SYSTEM";
        } else {
            state_.scope = NormalizeScope(state_.scope, cachedProbeMode_);
        }
        kpiStrip_.SetStats(state_.cachedOverviewStats, cachedProbeMode_);
        if (overviewView_) overviewView_->OnConfigUpdated();
        if (liveView_) liveView_->OnConfigUpdated();
        if (analyticsView_) analyticsView_->OnConfigUpdated();
        if (watchlistView_) watchlistView_->OnConfigUpdated();
        if (cfg.rememberWindowPlacement && windowReady_) SaveWindowGeometry(false);
        LayoutAll();
        InvalidateRect(hwnd_, nullptr, FALSE);
    };
    host_.onApplySavedColumnWidths = [this](const std::string& id, HWND lv) { ApplySavedColumnWidths(id, lv); };
    host_.onSaveColumnWidths = [this](const std::string& id, HWND lv) { SaveColumnWidths(id, lv); };

    overviewView_ = std::make_unique<OverviewView>(host_);
    liveView_ = std::make_unique<LiveConnectionsView>(host_);
    analyticsView_ = std::make_unique<AnalyticsView>(host_);
    watchlistView_ = std::make_unique<WatchlistView>(host_);
    processProxyView_ = std::make_unique<ProcessProxyView>(host_);
    settingsView_ = std::make_unique<SettingsView>(host_);

    overviewView_->CreateControls();
    liveView_->CreateControls();
    analyticsView_->CreateControls();
    watchlistView_->CreateControls();
    processProxyView_->CreateControls();
    settingsView_->CreateControls();
}

void MainWindow::BringToFront(int jumpNav) {
    if (jumpNav >= 0) SwitchNav(jumpNav);
    if (!hwnd_ || !IsWindow(hwnd_)) return;
    if (IsIconic(hwnd_)) ShowWindow(hwnd_, SW_RESTORE);
    ShowWindow(hwnd_, SW_SHOW);
    SetForegroundWindow(hwnd_);
    if (pendingLiveTick_) {
        pendingLiveTick_ = false;
        RefreshLiveTick();
    }
    if (pendingDbRefresh_) {
        pendingDbRefresh_ = false;
        RequestActiveViewDbRefresh(true);
    }
}

void MainWindow::ForceClose() {
    forceClose_ = true;
    SaveWindowGeometry();
    if (hwnd_ && IsWindow(hwnd_)) {
        DestroyWindow(hwnd_);
        hwnd_ = nullptr;
    }
}

void MainWindow::ShowToast(const std::wstring& message, bool isError) {
    if (hwnd_ && IsWindow(hwnd_)) {
        toast_.Show(hwnd_, hInst_, message, isError, res_);
        SetTimer(hwnd_, kTimerToastId, 25, nullptr);
    }
}

bool MainWindow::HandleAcceleratorMessage(const MSG& msg) {
    if (!hwnd_ || !IsWindow(hwnd_)) return false;
    if (msg.hwnd != hwnd_ && !IsChild(hwnd_, msg.hwnd)) return false;

    if (msg.message == WM_KEYDOWN) {
        bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
        if (ctrl && msg.wParam >= '1' && msg.wParam <= '6') {
            SwitchNav(static_cast<int>(msg.wParam - '1'));
            return true;
        }
        if (ctrl && (msg.wParam == 'F' || msg.wParam == 'f')) {
            if (state_.activeNav == NavIndex::Overview) SwitchNav(NavIndex::Audit);
            if (state_.activeNav == NavIndex::Audit && analyticsView_) { analyticsView_->FocusSearch(); return true; }
            if (state_.activeNav == NavIndex::Watchlist && watchlistView_) { watchlistView_->FocusSearch(); return true; }
            if (state_.activeNav == NavIndex::Live && liveView_) { liveView_->FocusSearch(); return true; }
            return false;
        }
        if (msg.wParam == VK_F5) {
            RefreshLiveTick();
            RequestActiveViewDbRefresh();
            ShowToast(Localization::TW("Toolbar.Refresh"), false);
            return true;
        }
        if (msg.wParam == VK_SPACE && !IsEditControlFocused() && state_.activeNav == NavIndex::Live && liveView_) {
            liveView_->TogglePause();
            return true;
        }
        if (msg.wParam == VK_RETURN) {
            if (state_.activeNav == NavIndex::Audit && analyticsView_ && analyticsView_->HandleReturnKey()) return true;
            if (state_.activeNav == NavIndex::Live && liveView_ && liveView_->HandleReturnKey()) return true;
        }
        if (ctrl && (msg.wParam == 'C' || msg.wParam == 'c') && !IsEditControlFocused() && state_.activeNav == NavIndex::Live && liveView_) {
            if (liveView_->HandleCopyKey()) return true;
        }
        if (msg.wParam == VK_ESCAPE) {
            if (state_.activeNav == NavIndex::Audit && analyticsView_ && analyticsView_->HandleEscape()) return true;
            if (state_.activeNav == NavIndex::Watchlist && watchlistView_ && watchlistView_->HandleEscape()) return true;
            if (state_.activeNav == NavIndex::Live && liveView_ && liveView_->HandleEscape()) return true;
        }
        if (msg.wParam == VK_DELETE && !IsEditControlFocused() && state_.activeNav == NavIndex::Watchlist && watchlistView_) {
            if (watchlistView_->HandleDeleteKey()) return true;
        }
        if (msg.wParam == VK_DELETE && !IsEditControlFocused() && state_.activeNav == NavIndex::ProcessProxy && processProxyView_) {
            if (processProxyView_->HandleDeleteKey()) return true;
        }
    }
    return false;
}

bool MainWindow::ShowHeroBand() const {
    return state_.activeNav == NavIndex::Overview
        || state_.activeNav == NavIndex::Live
        || state_.activeNav == NavIndex::Audit
        || state_.activeNav == NavIndex::Watchlist;
}

void MainWindow::LayoutAll() {
    if (!hwnd_) return;
    RECT cli{};
    GetClientRect(hwnd_, &cli);
    int W = cli.right - cli.left;
    int H = cli.bottom - cli.top;
    if (W <= 0 || H <= 0) return;

    bool narrowWin = (W < res_.S(980));
    bool compactSide = (H < res_.S(460));
    int sideW = res_.S(narrowWin ? 164 : 190);
    rcSidebar_ = { 0, 0, sideW, H };

    // 左侧导航项：顶部 5 项核心业务导航 + 底部固定系统设置与实时状态脚
    int navPad = res_.S(8);
    int itemH = res_.S(compactSide ? 30 : 36);
    int itemGap = res_.S(compactSide ? 2 : 3);
    int ny = navPad;
    for (int i = 0; i < 5; ++i) {
        rcNavItems_[i] = { navPad, ny, sideW - navPad, ny + itemH };
        ny += itemH + itemGap;
    }

    int probeH = res_.S(compactSide ? 44 : 52);
    int liveH = res_.S(compactSide ? 44 : 52);
    int footPad = res_.S(8);
    int footGap = res_.S(compactSide ? 4 : 6);
    int setGap = res_.S(compactSide ? 6 : 10);
    rcProbeFooter_ = { footPad, H - footPad - probeH, sideW - footPad, H - footPad };
    rcLiveFooter_  = { footPad, rcProbeFooter_.top - footGap - liveH, sideW - footPad, rcProbeFooter_.top - footGap };
    int settingsTop = std::max<int>(ny + res_.S(4), rcLiveFooter_.top - setGap - itemH);
    rcNavItems_[NavIndex::Settings] = { navPad, settingsTop, sideW - navPad, settingsTop + itemH };

    // 右侧上下文页头（只承载本页所需的上下文控制）
    int hdrH = res_.S(48);
    int padX = res_.S(14);
    rcHeader_ = { sideW, 0, W, hdrH };

    int toolSz = res_.S(32);
    int toolY = (hdrH - toolSz) / 2;
    int rx = W - padX;

    bool showExport = (state_.activeNav == NavIndex::Overview || state_.activeNav == NavIndex::Live || state_.activeNav == NavIndex::Audit || state_.activeNav == NavIndex::Watchlist);
    bool showRefresh = (state_.activeNav != NavIndex::Settings);
    bool showRange = (state_.activeNav == NavIndex::Overview || state_.activeNav == NavIndex::Live || state_.activeNav == NavIndex::Audit || state_.activeNav == NavIndex::Watchlist);

    if (showExport) {
        rcBtnExport_ = { rx - toolSz, toolY, rx, toolY + toolSz };
        rx = rcBtnExport_.left - res_.S(6);
    } else {
        rcBtnExport_ = {};
    }

    if (showRefresh) {
        rcBtnRefresh_ = { rx - toolSz, toolY, rx, toolY + toolSz };
        rx = rcBtnRefresh_.left - res_.S(8);
    } else {
        rcBtnRefresh_ = {};
    }

    HDC hdc = GetDC(hwnd_);
    HGDIOBJ oldF = hdc ? SelectObject(hdc, res_.fontSmall) : nullptr;

    // 测量标题实际宽度以确定右侧分段槽的安全左边界，杜绝窄窗下标题与分段槽重叠
    int titleNaturalW = res_.S(90);
    if (hdc) {
        SelectObject(hdc, res_.fontTitle);
        std::wstring titleTxt = Localization::TW(kNavKeys[std::clamp(state_.activeNav, NavIndex::Overview, NavIndex::Settings)]);
        SIZE tsz{};
        if (DWriteGetTextExtent(hdc, titleTxt.c_str(), static_cast<int>(titleTxt.size()), &tsz)) {
            titleNaturalW = static_cast<int>(tsz.cx);
        }
        SelectObject(hdc, res_.fontSmall);
    }
    int minDockLeft = rcHeader_.left + padX + std::min<int>(titleNaturalW + res_.S(12), res_.S(128));
    if (minDockLeft < rcHeader_.left + padX + res_.S(68)) {
        minDockLeft = rcHeader_.left + padX + res_.S(68);
    }

    int dockH = res_.S(32);
    int dockY = (hdrH - dockH) / 2;
    int dockPad = res_.S(3);
    int segGap = res_.S(2);

    int rangeTextW[5]{};
    int rangeW[5]{};
    int rangeTotalW = 0;
    if (showRange) {
        rangeTotalW = dockPad * 2;
        for (int i = 0; i < 5; ++i) {
            std::wstring lbl = Localization::TW(kRangeKeys[i]);
            if (i == 4 && state_.rangeIndex == 4) {
                lbl = FormatShortDateW(state_.customStart) + L"-" + FormatShortDateW(state_.customEnd);
            }
            SIZE sz{ res_.S(40), res_.S(16) };
            if (hdc) DWriteGetTextExtent(hdc, lbl.c_str(), static_cast<int>(lbl.size()), &sz);
            rangeTextW[i] = static_cast<int>(sz.cx);
            rangeW[i] = std::max(res_.S(44), rangeTextW[i] + res_.S(18));
            rangeTotalW += rangeW[i] + (i > 0 ? segGap : 0);
        }

        int availDocksW = std::max(res_.S(120), rx - minDockLeft);
        if (rangeTotalW > availDocksW) {
            segGap = res_.S(2);
            int compactPad = res_.S(8);
            rangeTotalW = dockPad * 2;
            for (int i = 0; i < 5; ++i) {
                rangeW[i] = std::max(res_.S(32), rangeTextW[i] + compactPad);
                rangeTotalW += rangeW[i] + (i > 0 ? segGap : 0);
            }
            if (rangeTotalW > availDocksW && rangeTotalW > 0) {
                int fixedOverhead = dockPad * 2 + 4 * segGap;
                int targetBtnSum = std::max(res_.S(100), availDocksW - fixedOverhead);
                int curBtnSum = std::max(1, rangeTotalW - fixedOverhead);
                rangeTotalW = dockPad * 2;
                for (int i = 0; i < 5; ++i) {
                    rangeW[i] = std::max(res_.S(24), MulDiv(rangeW[i], targetBtnSum, curBtnSum));
                    rangeTotalW += rangeW[i] + (i > 0 ? segGap : 0);
                }
            }
        }

        rcRangeDock_ = { rx - rangeTotalW, dockY, rx, dockY + dockH };
        int bx = rcRangeDock_.left + dockPad;
        for (int i = 0; i < 5; ++i) {
            rcRangeBtns_[i] = { bx, dockY + dockPad, bx + rangeW[i], dockY + dockH - dockPad };
            bx += rangeW[i] + segGap;
        }
    } else {
        rcRangeDock_ = {};
        for (auto& r : rcRangeBtns_) r = {};
    }

    if (hdc) {
        if (oldF) SelectObject(hdc, oldF);
        ReleaseDC(hwnd_, hdc);
    }

    // 顶部共享双联遥测带（总览 / 实时流量 / 流量审计 / 监控规则一致显示）+ 主内容区
    int contentLeft = sideW + padX;
    int contentTop = hdrH + res_.S(4);
    int contentRight = W - padX;
    int contentBottom = H - res_.S(12);
    if (ShowHeroBand()) {
        bool compactHero = (H < res_.S(660));
        int heroGap = res_.S(compactHero ? 8 : 10);
        int heroH = res_.S(compactHero ? 82 : 106);
        int bandW = std::max<int>(0, contentRight - contentLeft);
        rcHeroBand_ = { contentLeft, contentTop, contentRight, contentTop + heroH };

        int liveW = ComputeSplitRightWidth(bandW, heroGap, res_);
        RECT rcKpi = { rcHeroBand_.left, rcHeroBand_.top, rcHeroBand_.right - liveW - heroGap, rcHeroBand_.bottom };
        kpiStrip_.Layout(rcKpi);
        rcLiveHero_ = { rcKpi.right + heroGap, rcHeroBand_.top, rcHeroBand_.right, rcHeroBand_.bottom };

        int actualLiveW = rcLiveHero_.right - rcLiveHero_.left;
        int rateColW = std::clamp<int>(actualLiveW * 42 / 100, res_.S(108), res_.S(184));
        rcLiveSpark_ = {
            rcLiveHero_.left + rateColW + res_.S(10),
            rcLiveHero_.top + res_.S(compactHero ? 26 : 32),
            rcLiveHero_.right - res_.S(10),
            rcLiveHero_.bottom - res_.S(8)
        };
        rcContent_ = { contentLeft, rcHeroBand_.bottom + heroGap, contentRight, contentBottom };
    } else {
        rcHeroBand_ = {};
        rcLiveHero_ = {};
        rcLiveSpark_ = {};
        kpiStrip_.Layout({});
        rcContent_ = { contentLeft, contentTop, contentRight, contentBottom };
    }

    bool geomChanged = (W != lastLayoutW_) || (H != lastLayoutH_) || (res_.dpi != lastLayoutDpi_) || (ShowHeroBand() != lastLayoutHero_);
    if (geomChanged) {
        lastLayoutW_ = W;
        lastLayoutH_ = H;
        lastLayoutDpi_ = res_.dpi;
        lastLayoutHero_ = ShowHeroBand();
        for (bool& d : viewLayoutDirty_) d = true;
    }
    hoverTooltip_.ClearAll();
    LayoutActiveViewOnly();
}

void MainWindow::LayoutActiveViewOnly() {
    int nav = std::clamp(state_.activeNav, NavIndex::Overview, NavIndex::Settings);
    if (!viewLayoutDirty_[nav]) return;
    switch (nav) {
        case NavIndex::Overview: if (overviewView_) overviewView_->Layout(rcContent_); break;
        case NavIndex::Audit: if (analyticsView_) analyticsView_->Layout(rcContent_); break;
        case NavIndex::Watchlist: if (watchlistView_) watchlistView_->Layout(rcContent_); break;
        case NavIndex::Live: if (liveView_) liveView_->Layout(rcContent_); break;
        case NavIndex::ProcessProxy: if (processProxyView_) processProxyView_->Layout(rcContent_); break;
        case NavIndex::Settings: if (settingsView_) settingsView_->Layout(rcContent_); break;
        default: break;
    }
    viewLayoutDirty_[nav] = false;
}

void MainWindow::SwitchNav(int nav) {
    int target = std::clamp(nav, NavIndex::Overview, NavIndex::Settings);
    int prevNav = lastVisibleNav_;
    state_.activeNav = target;
    lastVisibleNav_ = target;

    hoverTooltip_.ClearAll();
    kpiStrip_.HandleMouseLeave();
    hoveredLiveSpark_ = -1;
    kpiStrip_.SetStats(state_.cachedOverviewStats, cachedProbeMode_);

    auto setViewVisible = [this](int idx, bool v) {
        switch (idx) {
            case NavIndex::Overview: if (overviewView_) overviewView_->SetVisible(v); break;
            case NavIndex::Live: if (liveView_) liveView_->SetVisible(v); break;
            case NavIndex::Audit: if (analyticsView_) analyticsView_->SetVisible(v); break;
            case NavIndex::Watchlist: if (watchlistView_) watchlistView_->SetVisible(v); break;
            case NavIndex::ProcessProxy: if (processProxyView_) processProxyView_->SetVisible(v); break;
            case NavIndex::Settings: if (settingsView_) settingsView_->SetVisible(v); break;
            default: break;
        }
    };

    // 1. 仅隐藏上一个活跃视图，避免每次切换遍历隐藏 5 个早已不可见的视图
    if (prevNav < 0) {
        for (int i = 0; i < 6; ++i) {
            if (i != target) setViewVisible(i, false);
        }
    } else if (prevNav != target) {
        setViewVisible(prevNav, false);
    }

    // 2. 先更新页头/内容区几何并布局目标视图（子控件仍在隐藏态，避免先露旧位置再跳动）
    LayoutAll();

    // 3. 显示目标视图并立即同步绘制首帧，保证点击侧边栏毫秒级视觉响应
    setViewVisible(target, true);
    if (hwnd_ && IsWindowVisible(hwnd_)) {
        InvalidateRect(hwnd_, nullptr, FALSE);
        UpdateWindow(hwnd_);
    }

    // 4. 派发异步数据刷新（ProcessProxy 已在 SetVisible 内完成内存态加载，避免重复刷新）
    if (target != NavIndex::ProcessProxy) {
        RequestActiveViewDbRefresh();
    }
    if (target == NavIndex::Overview && overviewView_) {
        overviewView_->RefreshLive();
    } else if (target == NavIndex::Live && liveView_) {
        liveView_->RefreshLive(false);
    } else if (target == NavIndex::Watchlist && watchlistView_) {
        watchlistView_->RefreshLive();
    }
}

void MainWindow::SetGlobalScope(const std::string& scope) {
    std::string normalized = NormalizeScope(scope, cachedProbeMode_);
    if (EqualsIgnoreCase(state_.scope, normalized)) return;
    state_.scope = std::move(normalized);
    LayoutAll();
    RequestActiveViewDbRefresh();
    RefreshLiveTick();
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::RequestActiveViewDbRefresh(bool isPeriodicPoll) {
    switch (state_.activeNav) {
        case NavIndex::Overview: if (overviewView_) overviewView_->RequestDbRefresh(); break;
        case NavIndex::Live: if (liveView_) liveView_->RequestDbRefresh(isPeriodicPoll); break;
        case NavIndex::Audit: if (analyticsView_) analyticsView_->RequestDbRefresh(isPeriodicPoll); break;
        case NavIndex::Watchlist: if (watchlistView_) watchlistView_->RequestDbRefresh(); break;
        case NavIndex::ProcessProxy: if (processProxyView_) processProxyView_->RefreshLive(); break;
        case NavIndex::Settings: if (settingsView_) settingsView_->RefreshStatsAndLogs(); break;
        default: break;
    }
}

void MainWindow::RefreshLiveTick() {
    iconService_.DrainRetiredIcons();
    LiveSummary nextSummary = coordinator_.GetLiveSummary("ALL");
    if (nextSummary.proxyConnected && !proxyGroupsLoaded_) {
        proxyGroupsLoaded_ = true;
        FetchProxyGroupsAsync();
    } else if (!nextSummary.proxyConnected) {
        proxyGroupsLoaded_ = false;
    }

    if (onLiveSpeed_) {
        bool anyConn = nextSummary.proxyConnected || nextSummary.etwConnected;
        onLiveSpeed_(nextSummary.liveDownloadBps, nextSummary.liveUploadBps, anyConn);
    }

    bool uiVisible = hwnd_ && IsWindow(hwnd_) && IsWindowVisible(hwnd_) && !IsIconic(hwnd_);
    if (!uiVisible) {
        liveSummary_ = std::move(nextSummary);
        pendingLiveTick_ = true;
        return;
    }

    std::vector<RateSample> nextHistory = coordinator_.GetRateHistory("ALL");
    ProcessProxyStats nextProxyStats = coordinator_.GetProcessProxyStats();

    bool sidebarDirty =
        liveSummary_.activeConnections != nextSummary.activeConnections ||
        liveSummary_.liveDownloadBps != nextSummary.liveDownloadBps ||
        liveSummary_.liveUploadBps != nextSummary.liveUploadBps ||
        liveSummary_.proxyEnabled != nextSummary.proxyEnabled ||
        liveSummary_.proxyConnected != nextSummary.proxyConnected ||
        liveSummary_.etwEnabled != nextSummary.etwEnabled ||
        liveSummary_.etwConnected != nextSummary.etwConnected ||
        liveSummary_.proxyHealth.state != nextSummary.proxyHealth.state ||
        liveSummary_.proxyHealth.usingWebSocket != nextSummary.proxyHealth.usingWebSocket ||
        processProxyStats_.state != nextProxyStats.state ||
        processProxyStats_.failOpenActive != nextProxyStats.failOpenActive ||
        processProxyStats_.activeTcpFlows != nextProxyStats.activeTcpFlows ||
        processProxyStats_.activeUdpSessions != nextProxyStats.activeUdpSessions;

    bool heroDirty =
        liveSummary_.activeConnections != nextSummary.activeConnections ||
        liveSummary_.liveDownloadBps != nextSummary.liveDownloadBps ||
        liveSummary_.liveUploadBps != nextSummary.liveUploadBps ||
        rateHistory_.size() != nextHistory.size();
    if (!heroDirty) {
        for (size_t i = 0; i < rateHistory_.size(); ++i) {
            if (rateHistory_[i].downBps != nextHistory[i].downBps ||
                rateHistory_[i].upBps != nextHistory[i].upBps) {
                heroDirty = true;
                break;
            }
        }
    }

    liveSummary_ = std::move(nextSummary);
    rateHistory_ = std::move(nextHistory);
    processProxyStats_ = std::move(nextProxyStats);

    switch (state_.activeNav) {
        case NavIndex::Overview: if (overviewView_) overviewView_->RefreshLive(); break;
        case NavIndex::Live: if (liveView_) liveView_->RefreshLive(false); break;
        case NavIndex::Watchlist: if (watchlistView_) watchlistView_->RefreshLive(); break;
        case NavIndex::ProcessProxy: if (processProxyView_) processProxyView_->RefreshLive(); break;
        case NavIndex::Settings: if (settingsView_) settingsView_->RefreshLive(); break;
        default: break;
    }
    if (sidebarDirty) InvalidateRect(hwnd_, &rcSidebar_, FALSE);
    if (heroDirty && ShowHeroBand()) InvalidateRect(hwnd_, &rcLiveHero_, FALSE);
}

void MainWindow::FetchProxyGroupsAsync() {
    host_.RunGuarded(
        TaskLane::Maintenance,
        false,
        [](TelemetryCoordinator& coord) {
            return coord.FetchProxyGroups();
        },
        [this](std::vector<std::string> groups) {
            if (!groups.empty()) {
                cachedProxyGroups_ = std::move(groups);
            }
        });
}

void MainWindow::RefreshAppearance(bool langChanged, bool themeChanged) {
    auto cfg = coordinator_.GetConfig();
    if (langChanged) Localization::SetLanguage(cfg.language);
    if (themeChanged) ThemeManager::SetMode(cfg.themeMode);
    else ThemeManager::RefreshSystemAppearance();

    UiResources::SetGlobalScalePercent(cfg.uiScalePercent);
    const auto& pal = ThemeManager::Colors();

    UINT expectedDpi = static_cast<UINT>(std::max(72, MulDiv(static_cast<int>(res_.rawDpi), UiResources::GlobalScalePercent(), 100)));
    HIMAGELIST oldImgList = nullptr;
    if (expectedDpi != res_.dpi) {
        UiResources nextRes;
        nextRes.Init(res_.rawDpi, pal.bgCanvas, pal.bgSurface, pal.bgSurfaceAlt, pal.bgMuted);
        res_.Swap(nextRes);
        oldImgList = rowHeightImgList_;
        rowHeightImgList_ = ImageList_Create(1, res_.S(36), ILC_COLOR32, 1, 1);
        host_.rowHeightImgList = rowHeightImgList_;
        iconService_.SetIconSizePx(res_.S(16));
    } else {
        res_.RefreshBrushes(pal.bgCanvas, pal.bgSurface, pal.bgSurfaceAlt, pal.bgMuted);
    }

    hoverTooltip_.ApplyTheme(ThemeManager::IsDark(), res_.dpi);
    if (hwnd_) ThemeManager::ApplyWindowFrame(hwnd_, false);

    if (overviewView_) overviewView_->ApplyThemeAndLanguage();
    if (liveView_) liveView_->ApplyThemeAndLanguage();
    if (analyticsView_) analyticsView_->ApplyThemeAndLanguage();
    if (watchlistView_) watchlistView_->ApplyThemeAndLanguage();
    if (processProxyView_) processProxyView_->ApplyThemeAndLanguage();
    if (settingsView_) settingsView_->ApplyThemeAndLanguage();
    kpiStrip_.SetStats(state_.cachedOverviewStats, cachedProbeMode_);

    if (oldImgList) {
        ImageList_Destroy(oldImgList);
    }

    lastLayoutDpi_ = 0;
    for (bool& d : viewLayoutDirty_) d = true;
    LayoutAll();
    InvalidateRect(hwnd_, nullptr, TRUE);
}

void MainWindow::PaintAll(HDC hdc, const RECT& paintRc) {
    RECT cli{};
    GetClientRect(hwnd_, &cli);
    int W = cli.right - cli.left;
    int H = cli.bottom - cli.top;
    if (W <= 0 || H <= 0) return;

    RECT dirty{};
    if (!IntersectRect(&dirty, &cli, &paintRc)) dirty = cli;
    int dw = dirty.right - dirty.left;
    int dh = dirty.bottom - dirty.top;
    if (dw <= 0 || dh <= 0) return;

    EnsureBackBuffer(hdc, W, H);
    if (!backDc_) return;

    int savedDc = SaveDC(backDc_);
    IntersectClipRect(backDc_, dirty.left, dirty.top, dirty.right, dirty.bottom);
    hoverTooltip_.BeginPaintRegion(dirty);

    FillRect(backDc_, &dirty, res_.brCanvas);

    {
        Gdiplus::Graphics g(backDc_);
        g.SetClip(Gdiplus::Rect(dirty.left, dirty.top, dw, dh));
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

        if (RectsIntersect(dirty, rcSidebar_)) PaintSidebar(backDc_, g);
        if (RectsIntersect(dirty, rcHeader_)) PaintContextHeader(backDc_, g);
        if (ShowHeroBand() && RectsIntersect(dirty, rcHeroBand_)) {
            if (RectsIntersect(dirty, kpiStrip_.Bounds())) {
                kpiStrip_.Paint(backDc_, g, res_, state_.scope, &hoverTooltip_);
            }
            if (RectsIntersect(dirty, rcLiveHero_)) {
                PaintLiveHeroCard(backDc_, g);
            }
        }

        if (RectsIntersect(dirty, rcContent_)) {
            switch (state_.activeNav) {
                case NavIndex::Overview: if (overviewView_) overviewView_->Paint(backDc_, g); break;
                case NavIndex::Audit: if (analyticsView_) analyticsView_->Paint(backDc_, g); break;
                case NavIndex::Watchlist: if (watchlistView_) watchlistView_->Paint(backDc_, g); break;
                case NavIndex::Live: if (liveView_) liveView_->Paint(backDc_, g); break;
                case NavIndex::ProcessProxy: if (processProxyView_) processProxyView_->Paint(backDc_, g); break;
                case NavIndex::Settings: if (settingsView_) settingsView_->Paint(backDc_, g); break;
                default: break;
            }
        }
    }

    BitBlt(hdc, dirty.left, dirty.top, dw, dh, backDc_, dirty.left, dirty.top, SRCCOPY);
    RestoreDC(backDc_, savedDc);
}

void MainWindow::PaintSidebar(HDC hdc, Gdiplus::Graphics& g) {
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    SetBkMode(hdc, TRANSPARENT);

    FillRect(hdc, &rcSidebar_, res_.brSurface);

    Gdiplus::Pen sepPen(ToGpColor(pal.borderSubtle), 1.0f);
    g.DrawLine(&sepPen,
        static_cast<float>(rcSidebar_.right - 1), 0.0f,
        static_cast<float>(rcSidebar_.right - 1), static_cast<float>(rcSidebar_.bottom));

    HGDIOBJ oldF = SelectObject(hdc, res_.fontRegular);

    // 6 项垂直导航（5 业务 + 底部系统设置）
    for (int i = 0; i < 6; ++i) {
        const RECT& r = rcNavItems_[i];
        bool active = (state_.activeNav == i);
        bool hov = (hoveredNav_ == i);
        if (active) {
            DrawRoundRectAA(g, r, res_.Sf(6.0f), ToGpColor(acc.soft), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            Gdiplus::SolidBrush bar(ToGpColor(acc.base));
            g.FillRectangle(&bar,
                static_cast<float>(r.left + res_.S(2)),
                static_cast<float>(r.top + res_.S(9)),
                res_.Sf(3.0f),
                static_cast<float>((r.bottom - r.top) - res_.S(18)));
        } else if (hov) {
            DrawRoundRectAA(g, r, res_.Sf(6.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        }

        COLORREF fg = active ? pal.textPrimary : pal.textSecondary;
        SelectObject(hdc, active ? res_.fontMedium : res_.fontRegular);
        SetTextColor(hdc, fg);
        std::wstring navLbl = Localization::TW(kNavKeys[i]);
        RECT tr = { r.left + res_.S(14), r.top, r.right - res_.S(38), r.bottom };
        DWriteDrawText(hdc, navLbl.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        hoverTooltip_.RegisterIfTruncated(hdc, navLbl, tr);

        // 实时流量导航项右侧显示当前活跃连接数微标
        if (i == NavIndex::Live && liveSummary_.activeConnections > 0) {
            SelectObject(hdc, res_.fontMonoSmall);
            SetTextColor(hdc, active ? acc.base : pal.textMuted);
            std::wstring cnt = std::to_wstring(liveSummary_.activeConnections);
            RECT cr = { r.right - res_.S(38), r.top, r.right - res_.S(10), r.bottom };
            DWriteDrawText(hdc, cnt.c_str(), -1, &cr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        } else if (i == NavIndex::ProcessProxy && processProxyStats_.state != ProcessProxyState::Stopped) {
            SelectObject(hdc, res_.fontMonoSmall);
            int totalAct = processProxyStats_.activeTcpFlows + processProxyStats_.activeUdpSessions;
            COLORREF badgeCol = pal.successFg;
            std::wstring badge;
            switch (processProxyStats_.state) {
                case ProcessProxyState::Running:
                    if (processProxyStats_.failOpenActive) {
                        badgeCol = pal.warnFg;
                        badge = L"OPEN";
                    } else {
                        badgeCol = pal.successFg;
                        badge = totalAct > 0 ? std::to_wstring(totalAct) : L"ON";
                    }
                    break;
                case ProcessProxyState::WaitingForAdapter:
                    badgeCol = pal.warnFg;
                    badge = L"WAIT";
                    break;
                case ProcessProxyState::Degraded:
                    badgeCol = pal.warnFg;
                    badge = totalAct > 0 ? std::to_wstring(totalAct) : L"!";
                    break;
                case ProcessProxyState::GatewayUnavailable:
                case ProcessProxyState::Error:
                    badgeCol = pal.dangerFg;
                    badge = L"!";
                    break;
                default:
                    break;
            }
            if (!badge.empty()) {
                SetTextColor(hdc, badgeCol);
                RECT cr = { r.right - res_.S(44), r.top, r.right - res_.S(10), r.bottom };
                DWriteDrawText(hdc, badge.c_str(), -1, &cr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            }
        }
    }

    // 底部细分隔线
    float div1Y = static_cast<float>(rcNavItems_[NavIndex::Settings].top - res_.S(7));
    g.DrawLine(&sepPen, static_cast<float>(res_.S(12)), div1Y, static_cast<float>(rcSidebar_.right - res_.S(12)), div1Y);
    float div2Y = static_cast<float>(rcLiveFooter_.top - res_.S(5));
    g.DrawLine(&sepPen, static_cast<float>(res_.S(12)), div2Y, static_cast<float>(rcSidebar_.right - res_.S(12)), div2Y);

    // 常驻实时速率底座
    DrawRoundRectAA(g, rcLiveFooter_, res_.Sf(6.0f), ToGpColor(pal.bgSurfaceAlt), ToGpColor(pal.borderSubtle), 1.0f);
    int midLiveY = (rcLiveFooter_.top + rcLiveFooter_.bottom) / 2;
    SelectObject(hdc, res_.fontMonoMedium);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring dn = L"↓ " + FormatRateW(liveSummary_.liveDownloadBps);
    RECT drc = { rcLiveFooter_.left + res_.S(10), rcLiveFooter_.top + res_.S(4), rcLiveFooter_.right - res_.S(10), midLiveY };
    DWriteDrawText(hdc, dn.c_str(), -1, &drc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    hoverTooltip_.RegisterIfTruncated(hdc, dn, drc);

    SelectObject(hdc, res_.fontMonoSmall);
    SetTextColor(hdc, pal.textSecondary);
    std::wstring up = L"↑ " + FormatRateW(liveSummary_.liveUploadBps);
    RECT urc = { rcLiveFooter_.left + res_.S(10), midLiveY, rcLiveFooter_.right - res_.S(10), rcLiveFooter_.bottom - res_.S(4) };
    DWriteDrawText(hdc, up.c_str(), -1, &urc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    hoverTooltip_.RegisterIfTruncated(hdc, up, urc);

    // 底部可点击探针状态底座
    DrawRoundRectAA(g, rcProbeFooter_, res_.Sf(6.0f),
        ToGpColor(hoveredProbe_ ? pal.bgHover : pal.bgSurface),
        ToGpColor(hoveredProbe_ ? pal.borderStrong : pal.borderSubtle), 1.0f);

    std::wstring line1, line2;
    bool line1Err = false, line2Err = false;
    if (liveSummary_.proxyEnabled) {
        line1 = Localization::TW("Status.Proxy") + L" · "
            + Localization::TW(liveSummary_.proxyConnected ? "Status.Connected" : "Status.Waiting");
        line1Err = (liveSummary_.proxyHealth.state == ProbeHealthState::Error);
    } else {
        line1 = Localization::TW("Status.Proxy") + L" · " + Localization::TW("Status.Disabled");
    }
    if (liveSummary_.etwEnabled) {
        line2 = Localization::TW("Status.Etw") + L" · "
            + Localization::TW(liveSummary_.etwConnected ? "Status.Running" : (isAdmin_ ? "Status.Disconnected" : "Status.NeedAdmin"));
        line2Err = !liveSummary_.etwConnected && !isAdmin_;
    } else {
        line2 = liveSummary_.proxyHealth.usingWebSocket ? L"WebSocket Stream" : L"HTTP Polling";
    }

    int midProbeY = (rcProbeFooter_.top + rcProbeFooter_.bottom) / 2;
    SelectObject(hdc, res_.fontSmall);
    SetTextColor(hdc, line1Err ? pal.dangerFg : pal.textPrimary);
    RECT p1 = { rcProbeFooter_.left + res_.S(10), rcProbeFooter_.top + res_.S(4), rcProbeFooter_.right - res_.S(20), midProbeY };
    DWriteDrawText(hdc, line1.c_str(), -1, &p1, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    hoverTooltip_.RegisterIfTruncated(hdc, line1, p1);

    SetTextColor(hdc, line2Err ? pal.dangerFg : pal.textSecondary);
    RECT p2 = { rcProbeFooter_.left + res_.S(10), midProbeY, rcProbeFooter_.right - res_.S(20), rcProbeFooter_.bottom - res_.S(4) };
    DWriteDrawText(hdc, line2.c_str(), -1, &p2, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    hoverTooltip_.RegisterIfTruncated(hdc, line2, p2);

    DrawVectorIcon(g, VectorIconId::ChevronRight,
        static_cast<float>(rcProbeFooter_.right - res_.S(16)),
        static_cast<float>(rcProbeFooter_.top + (rcProbeFooter_.bottom - rcProbeFooter_.top - res_.S(10)) / 2),
        res_.Sf(10.0f), pal.textMuted, 1.4f);

    SelectObject(hdc, oldF);
}

void MainWindow::PaintContextHeader(HDC hdc, Gdiplus::Graphics& g) {
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    SetBkMode(hdc, TRANSPARENT);

    int padX = res_.S(14);
    int titleRight = rcHeader_.right - padX;
    auto clampRight = [&](const RECT& r) {
        if (r.right > r.left) {
            titleRight = std::min<int>(titleRight, static_cast<int>(r.left) - res_.S(10));
        }
    };
    clampRight(rcBtnExport_);
    clampRight(rcBtnRefresh_);
    clampRight(rcRangeDock_);

    HGDIOBJ oldF = SelectObject(hdc, res_.fontTitle);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring title = Localization::TW(kNavKeys[std::clamp(state_.activeNav, NavIndex::Overview, NavIndex::Settings)]);
    RECT tr = { rcHeader_.left + padX, rcHeader_.top + res_.S(4), std::max<int>(rcHeader_.left + padX, titleRight), rcHeader_.bottom };
    DWriteDrawText(hdc, title.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    hoverTooltip_.RegisterIfTruncated(hdc, title, tr);

    // 时间分段槽（总览 / 审计 / 监控规则页）
    if (rcRangeDock_.right > rcRangeDock_.left) {
        DrawRoundRectAA(g, rcRangeDock_, res_.Sf(5.0f), ToGpColor(pal.bgDockTrack), ToGpColor(pal.borderSubtle), 1.0f);
        for (int i = 0; i < 5; ++i) {
            bool active = (!state_.exactStartEpoch.has_value() && state_.rangeIndex == i);
            bool hov = (hoveredRange_ == i);
            if (active) {
                DrawRoundRectAA(g, rcRangeBtns_[i], res_.Sf(4.0f), ToGpColor(pal.bgSurface), ToGpColor(pal.borderSubtle), 1.0f);
            } else if (hov) {
                DrawRoundRectAA(g, rcRangeBtns_[i], res_.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            }
            SelectObject(hdc, active ? res_.fontSmallBold : res_.fontSmall);
            SetTextColor(hdc, active ? acc.base : pal.textSecondary);
            std::wstring lbl = Localization::TW(kRangeKeys[i]);
            if (i == 4 && state_.rangeIndex == 4) {
                lbl = FormatShortDateW(state_.customStart) + L"-" + FormatShortDateW(state_.customEnd);
            }
            RECT rr = rcRangeBtns_[i];
            DWriteDrawText(hdc, lbl.c_str(), -1, &rr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            hoverTooltip_.RegisterIfTruncated(hdc, lbl, rr);
        }
    }

    auto drawToolBtn = [&](const RECT& r, VectorIconId icon, bool hov) {
        if (r.right <= r.left) return;
        DrawRoundRectAA(g, r, res_.Sf(6.0f),
            ToGpColor(hov ? pal.bgHover : pal.bgSurface),
            ToGpColor(pal.borderStrong), 1.0f);
        float isz = res_.Sf(14.5f);
        DrawVectorIcon(g, icon,
            static_cast<float>(r.left) + (r.right - r.left - isz) * 0.5f,
            static_cast<float>(r.top) + (r.bottom - r.top - isz) * 0.5f,
            isz, hov ? pal.textPrimary : pal.textSecondary, 1.55f);
    };
    drawToolBtn(rcBtnRefresh_, VectorIconId::Refresh, hoveredTool_ == 0);
    drawToolBtn(rcBtnExport_, VectorIconId::Export, hoveredTool_ == 1);

    SelectObject(hdc, oldF);
}

void MainWindow::PaintLiveHeroCard(HDC hdc, Gdiplus::Graphics& g) {
    if (rcLiveHero_.right <= rcLiveHero_.left || rcLiveHero_.bottom <= rcLiveHero_.top) return;
    const auto& pal = ThemeManager::Colors();
    SetBkMode(hdc, TRANSPARENT);

    DrawElevatedCard(g, rcLiveHero_, res_.Sf(6.0f));
    int cardH = std::max<int>(1, static_cast<int>(rcLiveHero_.bottom - rcLiveHero_.top));
    bool compact = (cardH < res_.S(94));
    int pad = res_.S(compact ? 10 : 12);
    int splitX = rcLiveSpark_.left - res_.S(8);
    int hdrTop = rcLiveHero_.top + res_.S(compact ? 6 : 7);
    int hdrBot = rcLiveHero_.top + res_.S(compact ? 25 : 30);

    HGDIOBJ oldF = SelectObject(hdc, res_.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring title = Localization::TW("Overview.LiveBandwidth");
    SIZE tsz{};
    DWriteGetTextExtent(hdc, title.c_str(), static_cast<int>(title.size()), &tsz);
    RECT tr = { rcLiveHero_.left + pad, hdrTop, std::min<int>(rcLiveHero_.right - pad, rcLiveHero_.left + pad + tsz.cx + res_.S(6)), hdrBot };
    DWriteDrawText(hdc, title.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

    SelectObject(hdc, res_.fontSmall);
    SetTextColor(hdc, pal.textMuted);
    std::wstring activeTxt = Localization::F1W("Overview.ActiveBadge", std::to_wstring(liveSummary_.activeConnections));
    RECT ar = { tr.right + res_.S(6), hdrTop + res_.S(1), rcLiveHero_.right - pad, hdrBot };
    if (ar.right > ar.left + res_.S(16)) {
        DWriteDrawText(hdc, activeTxt.c_str(), -1, &ar, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        hoverTooltip_.RegisterIfTruncated(hdc, activeTxt, ar);
    }

    SelectObject(hdc, res_.fontKpiSm);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring dnTxt = L"↓ " + FormatRateW(liveSummary_.liveDownloadBps);
    RECT drc = { rcLiveHero_.left + pad, rcLiveHero_.top + res_.S(compact ? 27 : 33), splitX - res_.S(4), rcLiveHero_.top + res_.S(compact ? 55 : 67) };
    DWriteDrawText(hdc, dnTxt.c_str(), -1, &drc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    hoverTooltip_.RegisterIfTruncated(hdc, dnTxt, drc);

    SelectObject(hdc, res_.fontMonoSmall);
    SetTextColor(hdc, pal.textSecondary);
    std::wstring upTxt = L"↑ " + FormatRateW(liveSummary_.liveUploadBps);
    RECT urc = { rcLiveHero_.left + pad, rcLiveHero_.bottom - res_.S(compact ? 24 : 30), splitX - res_.S(4), rcLiveHero_.bottom - res_.S(compact ? 5 : 8) };
    DWriteDrawText(hdc, upTxt.c_str(), -1, &urc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    hoverTooltip_.RegisterIfTruncated(hdc, upTxt, urc);

    Gdiplus::Pen divPen(ToGpColor(pal.hairline), 1.0f);
    g.DrawLine(&divPen,
        static_cast<float>(splitX), static_cast<float>(rcLiveHero_.top + res_.S(compact ? 26 : 32)),
        static_cast<float>(splitX), static_cast<float>(rcLiveHero_.bottom - res_.S(8)));

    SelectObject(hdc, oldF);
    SparklineChart::Draw(hdc, g, rcLiveSpark_, rateHistory_, res_, hoveredLiveSpark_);
}

void MainWindow::OpenCustomDateRangePopup() {
    RECT screenRc = rcRangeBtns_[4];
    MapWindowPoints(hwnd_, HWND_DESKTOP, reinterpret_cast<LPPOINT>(&screenRc), 2);
    SYSTEMTIME s = state_.customStart;
    SYSTEMTIME e = state_.customEnd;
    if (CalendarPopup::ShowDateRange(hInst_, hwnd_, screenRc, s, e)) {
        state_.customStart = s;
        state_.customEnd = e;
        state_.customDatesInitialized = true;
        state_.rangeIndex = 4;
        state_.exactStartEpoch.reset();
        state_.exactEndEpoch.reset();
        state_.exactRangeLabel.clear();
        LayoutAll();
        RequestActiveViewDbRefresh();
        InvalidateRect(hwnd_, &rcHeader_, FALSE);
    }
}

void MainWindow::OpenProbeHealthPopup() {
    RECT screenRc = rcProbeFooter_;
    MapWindowPoints(hwnd_, HWND_DESKTOP, reinterpret_cast<LPPOINT>(&screenRc), 2);
    HealthPopupAction act = ShowProbeHealthPopup(hInst_, hwnd_, screenRc, liveSummary_, isAdmin_);
    if (act == HealthPopupAction::Reconnect) {
        coordinator_.ReconnectProbes();
        ShowToast(Localization::TW("Settings.Reconnect"), false);
    } else if (act == HealthPopupAction::Elevate) {
        RestartElevated();
    } else if (act == HealthPopupAction::OpenDiagnostics) {
        if (settingsView_) settingsView_->SelectCategory(3);
        SwitchNav(NavIndex::Settings);
    }
}

void MainWindow::OpenExportFlow() {
    auto cfg = coordinator_.GetConfig();
    ExportDialogOptions initial;
    initial.mode = ExportMode::RawHourlyCsv;
    initial.scope = state_.scope;
    initial.range = state_.BuildTimeRangeSpec();
    initial.anonymize = false;

    ExportDialogOptions chosen;
    if (!ShowExportDialog(hInst_, hwnd_, cfg.probeMode, initial, chosen)) return;

    bool isJson = (chosen.mode == ExportMode::RawHourlyJsonl);
    wchar_t fileBuf[MAX_PATH]{};
    wcsncpy_s(fileBuf, isJson ? L"trafficlens_export.jsonl" : L"trafficlens_export.csv", _TRUNCATE);

    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd_;
    ofn.lpstrFilter = isJson
        ? L"JSON Lines (*.jsonl)\0*.jsonl\0All Files (*.*)\0*.*\0"
        : L"CSV File (*.csv)\0*.csv\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = isJson ? L"jsonl" : L"csv";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&ofn)) return;

    ExportRequest req;
    req.filePath = fileBuf;
    req.mode = chosen.mode;
    auto [startEp, endEp] = ResolveTimeRangeEpochs(chosen.range);
    req.startEpoch = startEp;
    req.endEpoch = endEp;
    req.scope = chosen.scope;
    req.anonymize = chosen.anonymize;
    req.watchRules = cfg.watchRules;
    req.extraProcessPaths = ProcessPathService::SnapshotCachedPathsUtf8();

    ShowToast(Localization::TW("Export.Running"), false);
    std::wstring outPath = req.filePath;
    host_.RunGuarded(
        TaskLane::Maintenance,
        false,
        [req = std::move(req)](TelemetryCoordinator& coord) {
            coord.FlushNow();
            return DataExporter::Export(coord.Database(), req);
        },
        [this, path = std::move(outPath)](bool ok) {
            if (ok) ShowToast(Localization::F1W("Export.Done", path), false);
            else ShowToast(Localization::TW("Export.Failed"), true);
        });
}

void MainWindow::OpenRuleBuilderForTarget(const RowActionTarget& target) {
    RuleCandidateContext rctx;
    rctx.process = target.process;
    rctx.host = target.host;
    rctx.destIp = target.destIp;
    rctx.destPort = target.destPort;
    rctx.sourceIp = target.sourceIp;
    rctx.inboundPort = target.inboundPort;
    if (!ProxyRuleGenerator::CanBuildRule(rctx, target.preferredDimension)) return;

    auto openDialog = [this](RuleCandidateContext ctx, std::string prefDim) {
        auto cfg = coordinator_.GetConfig();
        int kernel = cfg.preferredRuleKernel;
        ShowRuleBuilderDialog(hInst_, hwnd_, ctx, prefDim, cachedProxyGroups_, kernel, coordinator_.IsProcessProxyActive());
        if (kernel != cfg.preferredRuleKernel) {
            cfg.preferredRuleKernel = kernel;
            coordinator_.UpdateConfig(cfg);
        }
    };

    if (!target.process.empty()) {
        std::wstring cached = ProcessPathService::LookupCachedPathOnly(target.process);
        if (!cached.empty()) {
            rctx.processPath = WideToUtf8(cached);
            openDialog(std::move(rctx), target.preferredDimension);
        } else {
            std::string proc = target.process;
            std::string prefDim = target.preferredDimension;
            host_.RunGuarded(
                TaskLane::Maintenance,
                false,
                [proc](TelemetryCoordinator&) {
                    return ProcessPathService::ResolveProcessPath(proc);
                },
                [openDialog, rctx = std::move(rctx), prefDim = std::move(prefDim)](std::wstring p) mutable {
                    if (!p.empty()) rctx.processPath = WideToUtf8(p);
                    openDialog(std::move(rctx), std::move(prefDim));
                });
        }
        return;
    }
    openDialog(std::move(rctx), target.preferredDimension);
}

void MainWindow::OpenAddWatchForTarget(const RowActionTarget& target) {
    if (!CanTargetAddWatch(target)) return;
    WatchRule pre;
    pre.protocol = target.protocol.empty() ? "ALL" : target.protocol;
    pre.processFilter = target.process;
    pre.hostFilter = target.host;
    pre.ipOrCidr = target.destIp;
    if (target.destPort > 0) pre.portSpec = std::to_string(target.destPort);
    pre.outboundFilter = target.outbound;
    pre.name = !target.primaryName.empty() ? target.primaryName : target.process;
    pre.enabled = true;
    if (watchlistView_) watchlistView_->OpenNewRuleDialog(pre);
}

void MainWindow::OpenProcessFolderGuarded(const std::string& processName) {
    if (processName.empty()) return;
    host_.RunGuarded(
        TaskLane::Maintenance,
        false,
        [proc = processName](TelemetryCoordinator&) {
            return ProcessPathService::ResolveProcessPath(proc);
        },
        [this](std::wstring fullPath) {
            if (fullPath.empty()) {
                ShowToast(Localization::TW("Common.ProcessPathNotFound"), true);
                return;
            }
            std::wstring param = L"/select,\"" + fullPath + L"\"";
            ShellExecuteW(hwnd_, L"open", L"explorer.exe", param.c_str(), nullptr, SW_SHOWNORMAL);
        });
}

void MainWindow::ShowRowContextMenu(const RowActionTarget& target, POINT screenPt) {
    HMENU menu = CreatePopupMenu();
    if (!menu) return;

    enum CmdId : UINT {
        kCmdCloseConn = 1001,
        kCmdCloseProcConns,
        kCmdDrillDown,
        kCmdCopyDirect,
        kCmdCopyReject,
        kCmdCopyRootDirect,
        kCmdOpenRuleBuilder,
        kCmdAddWatch,
        kCmdOpenProcDir,
        kCmdCopyName,
        kCmdCopyHost,
        kCmdCopyEndpoint,
        kCmdCopyClientIp,
        kCmdCopyProcess,
        kCmdAddProcessProxyNewGroup = 1099,
        kCmdAddProcessProxyGroupBase = 1100
    };

    if (target.isProxyLive) {
        AppendMenuW(menu, MF_STRING, kCmdCloseConn, Localization::TW("Ctx.CloseConnection").c_str());
        if (!target.process.empty()) {
            AppendMenuW(menu, MF_STRING, kCmdCloseProcConns, Localization::TW("Ctx.CloseProcessConns").c_str());
        }
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    }

    if (target.canDrill && (!target.process.empty() || !target.host.empty() || !target.destIp.empty() || target.destPort > 0 || !target.rule.empty() || !target.outbound.empty() || !target.sourceIp.empty())) {
        AppendMenuW(menu, MF_STRING, kCmdDrillDown,
            Localization::TW(target.isProxyLive ? "Ctx.InspectInAnalytics" : "Ctx.DrillDown").c_str());
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    }

    RuleCandidateContext rctx;
    rctx.process = target.process;
    rctx.host = target.host;
    rctx.destIp = target.destIp;
    rctx.destPort = target.destPort;
    rctx.sourceIp = target.sourceIp;
    rctx.inboundPort = target.inboundPort;
    auto [inferKind, inferVal] = ProxyRuleGenerator::InferDefaultRule(rctx, target.preferredDimension);
    bool canBuildRule = !inferVal.empty();
    std::string rootDomain = (canBuildRule && !target.host.empty()) ? ProxyRuleGenerator::ExtractRootDomain(target.host) : std::string{};

    if (canBuildRule) {
        AppendMenuW(menu, MF_STRING, kCmdCopyDirect, Localization::TW("Ctx.CopyClashDirect").c_str());
        AppendMenuW(menu, MF_STRING, kCmdCopyReject, Localization::TW("Ctx.CopyClashReject").c_str());
        if (!rootDomain.empty() && !EqualsIgnoreCase(rootDomain, target.host)) {
            AppendMenuW(menu, MF_STRING, kCmdCopyRootDirect,
                Localization::F1W("Ctx.CopyRootDirect", Utf8ToWide(rootDomain)).c_str());
        }
        AppendMenuW(menu, MF_STRING, kCmdOpenRuleBuilder, Localization::TW("Ctx.OpenRuleBuilder").c_str());
    }
    if (CanTargetAddWatch(target)) {
        AppendMenuW(menu, MF_STRING, kCmdAddWatch, Localization::TW("Ctx.AddToWatchlist").c_str());
    }

    std::vector<ProcessProxyGroup> ppGroups;
    auto groupDisplayNameW = [](const ProcessProxyGroup& g) -> std::wstring {
        if (g.name.empty() && g.id == ProcessProxyConfig::kDefaultGroupId) {
            return Localization::TW("Redirect.DefaultGroup");
        }
        return Utf8ToWide(g.name);
    };

    std::string resolvedProcPathUtf8;
    if (!target.process.empty() && ProxyRuleGenerator::IsUsableValue(target.process) &&
        target.process.rfind("[Hotspot] ", 0) != 0 && target.process.rfind("[LAN] ", 0) != 0) {
        std::wstring resolvedPathW = ProcessPathService::LookupCachedPathOnly(target.process);
        if (!resolvedPathW.empty()) resolvedProcPathUtf8 = WideToUtf8(resolvedPathW);
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        HMENU ppSub = CreatePopupMenu();
        if (ppSub) {
            auto cfg = coordinator_.GetConfig();
            cfg.processProxy.EnsureValidGroups();
            ppGroups = cfg.processProxy.groups;
            for (size_t gi = 0; gi < ppGroups.size() && gi < 200; ++gi) {
                const auto& g = ppGroups[gi];
                bool inGrp = coordinator_.IsProcessInProxyWhitelistGroup(target.process, g.id, resolvedProcPathUtf8);
                std::wstring lbl = groupDisplayNameW(g);
                if (inGrp) lbl += L"  (" + Localization::TW("Ctx.InGroupTag") + L")";
                AppendMenuW(ppSub, MF_STRING | (inGrp ? MF_CHECKED : 0),
                    kCmdAddProcessProxyGroupBase + static_cast<UINT>(gi), lbl.c_str());
            }
            AppendMenuW(ppSub, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(ppSub, MF_STRING, kCmdAddProcessProxyNewGroup,
                Localization::TW("Ctx.NewProxyGroupAndAdd").c_str());
            AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(ppSub),
                Localization::TW("Ctx.AddToProcessProxy").c_str());
        }
        AppendMenuW(menu, MF_STRING, kCmdOpenProcDir, Localization::TW("Ctx.OpenProcessDir").c_str());
    }

    HMENU copySub = CreatePopupMenu();
    if (copySub) {
        if (!target.primaryName.empty()) AppendMenuW(copySub, MF_STRING, kCmdCopyName, Localization::TW("Ctx.CopyName").c_str());
        if (!target.host.empty()) AppendMenuW(copySub, MF_STRING, kCmdCopyHost, Localization::TW("Ctx.CopyHost").c_str());
        if (!target.destIp.empty()) AppendMenuW(copySub, MF_STRING, kCmdCopyEndpoint, Localization::TW("Ctx.CopyEndpoint").c_str());
        if (!target.sourceIp.empty()) AppendMenuW(copySub, MF_STRING, kCmdCopyClientIp, Localization::TW("Ctx.CopyClientIp").c_str());
        if (!target.process.empty()) AppendMenuW(copySub, MF_STRING, kCmdCopyProcess, Localization::TW("Ctx.CopyProcess").c_str());
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(copySub), Localization::TW("Ctx.CopySubmenu").c_str());
    }

    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, screenPt.x, screenPt.y, 0, hwnd_, nullptr);
    DestroyMenu(menu);

    switch (cmd) {
        case kCmdCloseConn: {
            std::string cid = target.connectionId;
            host_.RunGuarded(
                TaskLane::Maintenance,
                false,
                [cid](TelemetryCoordinator& coord) {
                    return coord.CloseProxyConnection(cid);
                },
                [this](std::pair<bool, std::string> res) {
                    if (res.first) {
                        ShowToast(Localization::TW("Live.ConnClosed"), false);
                        if (overviewView_ && state_.activeNav == NavIndex::Overview) overviewView_->RefreshLive();
                        if (liveView_) liveView_->RefreshLive(true);
                    } else {
                        ShowToast(Localization::F1W("Live.ConnCloseFail", Utf8ToWide(res.second)), true);
                    }
                });
            break;
        }
        case kCmdCloseProcConns: {
            std::string proc = target.process;
            host_.RunGuarded(
                TaskLane::Maintenance,
                false,
                [proc](TelemetryCoordinator& coord) {
                    return coord.CloseProxyConnectionsByProcess(proc);
                },
                [this](int closed) {
                    if (closed > 0) {
                        ShowToast(Localization::TW("Live.ConnClosed"), false);
                        if (overviewView_ && state_.activeNav == NavIndex::Overview) overviewView_->RefreshLive();
                        if (liveView_) liveView_->RefreshLive(true);
                    } else {
                        ShowToast(Localization::F1W("Live.ConnCloseFail", L"0"), true);
                    }
                });
            break;
        }
        case kCmdDrillDown: {
            if (state_.activeNav == NavIndex::Audit && analyticsView_) {
                // 在流量审计页内执行「按此项筛选流量」时，叠加至当前筛选条并停留在当前维度页，不强制跳转
                DrillFilter df = state_.drill;
                if (target.drillOverride.has_value()) {
                    const auto& ov = *target.drillOverride;
                    if (ov.process && !ov.process->empty()) df.process = ov.process;
                    if (ov.host && !ov.host->empty()) df.host = ov.host;
                    if (ov.destIp && !ov.destIp->empty()) df.destIp = ov.destIp;
                    if (ov.destPort) df.destPort = ov.destPort;
                    if (ov.protocol && !ov.protocol->empty()) df.protocol = ov.protocol;
                    if (ov.rule && !ov.rule->empty()) df.rule = ov.rule;
                    if (ov.outbound && !ov.outbound->empty()) df.outbound = ov.outbound;
                    if (ov.sourceIp && !ov.sourceIp->empty()) df.sourceIp = ov.sourceIp;
                    if (ov.inboundPort) df.inboundPort = ov.inboundPort;
                    if (ov.inboundType && !ov.inboundType->empty()) df.inboundType = ov.inboundType;
                    for (const auto& kw : ov.keywords) df.AddKeyword(kw);
                } else if (target.preferredDimension == "client" && !target.sourceIp.empty()) df.sourceIp = target.sourceIp;
                else if (target.preferredDimension == "process" && !target.process.empty()) df.process = target.process;
                else if (target.preferredDimension == "host" && !target.host.empty()) df.host = target.host;
                else if (target.preferredDimension == "dest_ip" && !target.destIp.empty()) df.destIp = target.destIp;
                else if (target.preferredDimension == "dest_port" && target.destPort > 0) {
                    df.destPort = target.destPort;
                    if (!target.protocol.empty()) df.protocol = target.protocol;
                } else if (target.preferredDimension == "rule" && !target.rule.empty()) df.rule = target.rule;
                else if (target.preferredDimension == "outbound" && !target.outbound.empty()) df.outbound = target.outbound;
                else if (!target.process.empty()) df.process = target.process;
                else if (!target.host.empty()) df.host = target.host;
                else if (!target.destIp.empty()) df.destIp = target.destIp;
                else if (!target.outbound.empty()) df.outbound = target.outbound;
                if (df.process && !df.process->empty() && state_.analyticsDim == 0 && state_.analyticsTreeMode) {
                    state_.expandedProcesses.insert(ToLowerAscii(*df.process));
                }
                state_.drill = df;
                LayoutAll();
                analyticsView_->RequestDbRefresh();
            } else {
                DrillFilter df;
                int nextDim = 1;
                if (target.preferredDimension == "client" && !target.sourceIp.empty()) { df.sourceIp = target.sourceIp; nextDim = 1; }
                else if (!target.sourceIp.empty() && target.sourceIp != "127.0.0.1" && target.sourceIp != "::1" && target.isProxyLive) { df.sourceIp = target.sourceIp; nextDim = 1; }
                else if (!target.process.empty()) { df.process = target.process; nextDim = 1; }
                else if (!target.host.empty()) { df.host = target.host; nextDim = 0; }
                else if (!target.destIp.empty()) { df.destIp = target.destIp; nextDim = 0; }
                else if (!target.outbound.empty()) { df.outbound = target.outbound; nextDim = 1; }
                host_.onDrillIntoAnalytics(nextDim, df);
            }
            break;
        }
        case kCmdCopyDirect: {
            auto cfg = coordinator_.GetConfig();
            auto k = static_cast<ProxyKernelType>(std::clamp(cfg.preferredRuleKernel, 0, 3));
            std::string rule = ProxyRuleGenerator::Generate(k, inferKind, inferVal, "DIRECT", coordinator_.IsProcessProxyActive());
            CopyTextToClipboard(hwnd_, Utf8ToWide(rule));
            ShowToast(Localization::TW("Ctx.RuleCopied"), false);
            break;
        }
        case kCmdCopyReject: {
            auto cfg = coordinator_.GetConfig();
            auto k = static_cast<ProxyKernelType>(std::clamp(cfg.preferredRuleKernel, 0, 3));
            std::string rule = ProxyRuleGenerator::Generate(k, inferKind, inferVal, "REJECT", coordinator_.IsProcessProxyActive());
            CopyTextToClipboard(hwnd_, Utf8ToWide(rule));
            ShowToast(Localization::TW("Ctx.RuleCopied"), false);
            break;
        }
        case kCmdCopyRootDirect: {
            auto cfg = coordinator_.GetConfig();
            auto k = static_cast<ProxyKernelType>(std::clamp(cfg.preferredRuleKernel, 0, 3));
            std::string rule = ProxyRuleGenerator::Generate(k, RuleMatchKind::DomainSuffix, rootDomain, "DIRECT");
            CopyTextToClipboard(hwnd_, Utf8ToWide(rule));
            ShowToast(Localization::TW("Ctx.RuleCopied"), false);
            break;
        }
        case kCmdOpenRuleBuilder:
            OpenRuleBuilderForTarget(target);
            break;
        case kCmdAddWatch:
            OpenAddWatchForTarget(target);
            break;
        case kCmdAddProcessProxyNewGroup: {
            ProcessProxyGroup initG;
            initG.id = GenerateShortId();
            initG.enabled = true;
            ProcessProxyGroup outG;
            std::vector<int> occPorts;
            {
                auto curCfg = coordinator_.GetConfig();
                curCfg.processProxy.EnsureValidGroups();
                if (processProxyStats_.activeSocksPort > 0) occPorts.push_back(processProxyStats_.activeSocksPort);
                if (curCfg.processProxy.socksPort > 0) occPorts.push_back(curCfg.processProxy.socksPort);
                for (const auto& g : curCfg.processProxy.groups) {
                    if (g.socksPort > 0) occPorts.push_back(g.socksPort);
                }
            }
            int sugPort = 7895;
            while (std::find(occPorts.begin(), occPorts.end(), sugPort) != occPorts.end() && sugPort < 8200) {
                ++sugPort;
            }
            ClashCoreInfo coreInfo = coordinator_.GetClashCoreInfo();
            if (ShowProcessProxyGroupDialog(hInst_, hwnd_, initG, outG, sugPort, occPorts, cachedProxyGroups_, {}, coreInfo.listeners)) {
                std::string newId = coordinator_.CreateProcessProxyGroup(outG.name, outG.note, outG.enabled, outG.socksPort);
                if (!newId.empty()) {
                    std::string proc = target.process;
                    std::string cachedPath = resolvedProcPathUtf8;
                    std::wstring grpNameW = Utf8ToWide(outG.name);
                    host_.RunGuarded(
                        TaskLane::Maintenance,
                        false,
                        [proc, cachedPath, newId](TelemetryCoordinator& coord) {
                            std::string fullPathUtf8 = !cachedPath.empty()
                                ? cachedPath
                                : WideToUtf8(ProcessPathService::ResolveProcessPath(proc));
                            return coord.AddProcessToProxyWhitelist(proc, fullPathUtf8, newId);
                        },
                        [this, proc, newId, grpNameW](bool) {
                            if (processProxyView_) {
                                processProxyView_->LoadFromConfig();
                                processProxyView_->SelectGroup(newId);
                            }
                            ShowToast(Localization::F2W("Redirect.AddedToGroupToast", Utf8ToWide(proc), grpNameW), false);
                        });
                }
            }
            break;
        }
        case kCmdOpenProcDir:
            OpenProcessFolderGuarded(target.process);
            break;
        case kCmdCopyName:
            CopyTextToClipboard(hwnd_, Utf8ToWide(target.primaryName));
            ShowToast(Localization::TW("Ctx.TextCopied"), false);
            break;
        case kCmdCopyHost:
            CopyTextToClipboard(hwnd_, Utf8ToWide(target.host));
            ShowToast(Localization::TW("Ctx.TextCopied"), false);
            break;
        case kCmdCopyEndpoint: {
            std::string ep = target.destPort > 0 ? (target.destIp + ":" + std::to_string(target.destPort)) : target.destIp;
            CopyTextToClipboard(hwnd_, Utf8ToWide(ep));
            ShowToast(Localization::TW("Ctx.TextCopied"), false);
            break;
        }
        case kCmdCopyClientIp:
            CopyTextToClipboard(hwnd_, Utf8ToWide(target.sourceIp));
            ShowToast(Localization::TW("Ctx.TextCopied"), false);
            break;
        case kCmdCopyProcess:
            CopyTextToClipboard(hwnd_, Utf8ToWide(target.process));
            ShowToast(Localization::TW("Ctx.TextCopied"), false);
            break;
        default: {
            if (cmd >= kCmdAddProcessProxyGroupBase &&
                cmd < kCmdAddProcessProxyGroupBase + static_cast<UINT>(ppGroups.size())) {
                const auto& chosen = ppGroups[cmd - kCmdAddProcessProxyGroupBase];
                if (coordinator_.IsProcessInProxyWhitelistGroup(target.process, chosen.id, resolvedProcPathUtf8)) {
                    if (processProxyView_) processProxyView_->SelectGroup(chosen.id);
                    SwitchNav(NavIndex::ProcessProxy);
                } else {
                    std::string proc = target.process;
                    std::string cachedPath = resolvedProcPathUtf8;
                    std::string chosenId = chosen.id;
                    std::wstring chosenNameW = groupDisplayNameW(chosen);
                    host_.RunGuarded(
                        TaskLane::Maintenance,
                        false,
                        [proc, cachedPath, chosenId](TelemetryCoordinator& coord) {
                            std::string fullPathUtf8 = !cachedPath.empty()
                                ? cachedPath
                                : WideToUtf8(ProcessPathService::ResolveProcessPath(proc));
                            return coord.AddProcessToProxyWhitelist(proc, fullPathUtf8, chosenId);
                        },
                        [this, proc, chosenId, chosenNameW](bool added) {
                            if (added) {
                                if (processProxyView_) {
                                    processProxyView_->LoadFromConfig();
                                    processProxyView_->SelectGroup(chosenId);
                                }
                                ShowToast(Localization::F2W("Redirect.AddedToGroupToast", Utf8ToWide(proc), chosenNameW), false);
                            }
                        });
                }
            }
            break;
        }
    }
}

void MainWindow::RestartElevated() {
    SaveWindowGeometry(true);
    std::wstring exePath;
    DWORD cap = 512;
    while (cap <= 32768) {
        std::wstring buf(cap, L'\0');
        DWORD len = GetModuleFileNameW(nullptr, buf.data(), cap);
        if (len == 0) return;
        if (len < cap - 1) {
            buf.resize(len);
            exePath = std::move(buf);
            break;
        }
        cap *= 2;
    }
    if (exePath.empty()) return;
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.lpVerb = L"runas";
    sei.lpFile = exePath.c_str();
    sei.lpParameters = L"--wait-mutex";
    sei.nShow = SW_SHOWNORMAL;
    if (ShellExecuteExW(&sei)) {
        if (onRequestAppExit_) onRequestAppExit_();
    }
}

void MainWindow::CaptureNormalRect() {
    if (!hwnd_ || !IsWindow(hwnd_)) return;
    if (!IsWindowVisible(hwnd_) || IsIconic(hwnd_) || IsZoomed(hwnd_)) return;
    RECT rc{};
    if (GetWindowRect(hwnd_, &rc) && (rc.right - rc.left) > 0 && (rc.bottom - rc.top) > 0) {
        lastNormalRect_ = rc;
        hasLastNormalRect_ = true;
    }
}

void MainWindow::ScheduleGeometrySave() {
    if (!windowReady_ || !hwnd_ || !IsWindow(hwnd_)) return;
    SetTimer(hwnd_, kTimerSaveGeomId, 350, nullptr);
}

void MainWindow::SaveWindowGeometry(bool includeColumns) {
    if (!hwnd_ || !IsWindow(hwnd_)) return;
    KillTimer(hwnd_, kTimerSaveGeomId);

    std::unordered_map<std::string, std::vector<int>> colWidths;
    if (includeColumns) {
        batchColSave_ = &colWidths;
        if (liveView_) liveView_->SaveColumnWidths();
        if (analyticsView_) analyticsView_->SaveColumnWidths();
        if (watchlistView_) watchlistView_->SaveColumnWidths();
        if (processProxyView_) processProxyView_->SaveColumnWidths();
        batchColSave_ = nullptr;
    }

    std::optional<WindowPlacementConfig> nextPlacement;
    AppConfig cfg = coordinator_.GetConfig();
    if (cfg.rememberWindowPlacement) {
        WINDOWPLACEMENT wp{};
        wp.length = sizeof(wp);
        bool hasWp = (GetWindowPlacement(hwnd_, &wp) != FALSE);
        bool iconic = (IsIconic(hwnd_) != FALSE);
        bool zoomed = (IsZoomed(hwnd_) != FALSE);

        RECT screenRc{};
        bool hasRect = false;
        if (!iconic && !zoomed) {
            if (GetWindowRect(hwnd_, &screenRc)
                && (screenRc.right - screenRc.left) > 0
                && (screenRc.bottom - screenRc.top) > 0) {
                lastNormalRect_ = screenRc;
                hasLastNormalRect_ = true;
                hasRect = true;
            }
        }
        if (!hasRect && hasLastNormalRect_
            && (lastNormalRect_.right - lastNormalRect_.left) > 0
            && (lastNormalRect_.bottom - lastNormalRect_.top) > 0) {
            screenRc = lastNormalRect_;
            hasRect = true;
        }
        if (!hasRect && hasWp) {
            screenRc = wp.rcNormalPosition;
            HMONITOR hMon = MonitorFromWindow(hwnd_, MONITOR_DEFAULTTONEAREST);
            MONITORINFO mi{};
            mi.cbSize = sizeof(mi);
            if (hMon && GetMonitorInfoW(hMon, &mi)) {
                OffsetRect(&screenRc, mi.rcWork.left - mi.rcMonitor.left, mi.rcWork.top - mi.rcMonitor.top);
            }
            hasRect = ((screenRc.right - screenRc.left) > 0 && (screenRc.bottom - screenRc.top) > 0);
        }

        if (hasRect) {
            WindowPlacementConfig next;
            next.valid = true;
            next.x = screenRc.left;
            next.y = screenRc.top;
            next.width = screenRc.right - screenRc.left;
            next.height = screenRc.bottom - screenRc.top;
            next.maximized = zoomed || (iconic && hasWp && (wp.flags & WPF_RESTORETOMAXIMIZED) != 0);
            nextPlacement = next;
        }
    }

    coordinator_.UpdateUiGeometry(nextPlacement, colWidths);
}

void MainWindow::ApplySavedColumnWidths(const std::string& tableId, HWND lv) {
    if (!lv) return;
    auto cfg = coordinator_.GetConfig();
    auto it = cfg.columnWidths.find(tableId);
    if (it == cfg.columnWidths.end()) return;
    HWND hdr = ListView_GetHeader(lv);
    int colCount = hdr ? Header_GetItemCount(hdr) : 0;
    for (int i = 0; i < colCount && i < static_cast<int>(it->second.size()); ++i) {
        int dipW = it->second[i];
        if (dipW >= 24 && dipW <= 1600) {
            ListView_SetColumnWidth(lv, i, res_.S(dipW));
        }
    }
}

void MainWindow::SaveColumnWidths(const std::string& tableId, HWND lv) {
    if (!lv || !IsWindow(lv)) return;
    HWND hdr = ListView_GetHeader(lv);
    int colCount = hdr ? Header_GetItemCount(hdr) : 0;
    if (colCount <= 0) return;
    int effDpi = std::max(72, static_cast<int>(res_.dpi));
    std::vector<int> widths;
    widths.reserve(colCount);
    for (int i = 0; i < colCount; ++i) {
        int px = ListView_GetColumnWidth(lv, i);
        widths.push_back(std::clamp(MulDiv(px, 96, effDpi), 24, 1600));
    }
    if (batchColSave_) {
        (*batchColSave_)[tableId] = std::move(widths);
        return;
    }
    std::unordered_map<std::string, std::vector<int>> single;
    single[tableId] = std::move(widths);
    coordinator_.UpdateUiGeometry(std::nullopt, single);
}

void MainWindow::OnMouseMove(POINT pt) {
    if (!mouseTracked_) {
        TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd_, 0 };
        TrackMouseEvent(&tme);
        mouseTracked_ = true;
    }

    bool sideDirty = false;
    int nn = -1;
    for (int i = 0; i < 6; ++i) if (PtIn(rcNavItems_[i], pt)) { nn = i; break; }
    if (nn != hoveredNav_) { hoveredNav_ = nn; sideDirty = true; }

    bool np = PtIn(rcProbeFooter_, pt);
    if (np != hoveredProbe_) { hoveredProbe_ = np; sideDirty = true; }
    if (sideDirty) InvalidateRect(hwnd_, &rcSidebar_, FALSE);

    bool hdrDirty = false;
    int nr = -1;
    for (int i = 0; i < 5; ++i) if (PtIn(rcRangeBtns_[i], pt)) { nr = i; break; }
    if (nr != hoveredRange_) { hoveredRange_ = nr; hdrDirty = true; }

    int nt = -1;
    if (PtIn(rcBtnRefresh_, pt)) nt = 0;
    else if (PtIn(rcBtnExport_, pt)) nt = 1;
    if (nt != hoveredTool_) { hoveredTool_ = nt; hdrDirty = true; }
    if (hdrDirty) InvalidateRect(hwnd_, &rcHeader_, FALSE);

    if (ShowHeroBand() && GetCapture() != hwnd_) {
        if (kpiStrip_.HandleMouseMove(pt)) {
            InvalidateRect(hwnd_, &kpiStrip_.Bounds(), FALSE);
        }
        int nls = SparklineChart::HitTestSlot(rcLiveSpark_, pt);
        if (nls != hoveredLiveSpark_) {
            hoveredLiveSpark_ = nls;
            InvalidateRect(hwnd_, &rcLiveHero_, FALSE);
        }
    }

    switch (state_.activeNav) {
        case NavIndex::Overview: if (overviewView_) overviewView_->HandleMouseMove(pt); break;
        case NavIndex::Audit: if (analyticsView_) analyticsView_->HandleMouseMove(pt); break;
        case NavIndex::Watchlist: if (watchlistView_) watchlistView_->HandleMouseMove(pt); break;
        case NavIndex::Live: if (liveView_) liveView_->HandleMouseMove(pt); break;
        case NavIndex::ProcessProxy: if (processProxyView_) processProxyView_->HandleMouseMove(pt); break;
        case NavIndex::Settings: if (settingsView_) settingsView_->HandleMouseMove(pt); break;
        default: break;
    }

    if (GetCapture() != hwnd_) {
        hoverTooltip_.UpdateMouse(hwnd_, pt);
    } else {
        hoverTooltip_.Hide();
    }
}

void MainWindow::OnMouseLeave() {
    mouseTracked_ = false;
    hoverTooltip_.Hide();
    bool dirty = (hoveredNav_ != -1 || hoveredProbe_ || hoveredRange_ != -1 || hoveredTool_ != -1);
    hoveredNav_ = -1;
    hoveredProbe_ = false;
    hoveredRange_ = -1;
    hoveredTool_ = -1;
    if (dirty) {
        InvalidateRect(hwnd_, &rcSidebar_, FALSE);
        InvalidateRect(hwnd_, &rcHeader_, FALSE);
    }

    bool heroDirty = kpiStrip_.HandleMouseLeave();
    if (hoveredLiveSpark_ != -1) {
        hoveredLiveSpark_ = -1;
        heroDirty = true;
    }
    if (heroDirty && ShowHeroBand()) {
        InvalidateRect(hwnd_, &rcHeroBand_, FALSE);
    }

    if (overviewView_) overviewView_->HandleMouseLeave();
    if (liveView_) liveView_->HandleMouseLeave();
    if (analyticsView_) analyticsView_->HandleMouseLeave();
    if (watchlistView_) watchlistView_->HandleMouseLeave();
    if (processProxyView_) processProxyView_->HandleMouseLeave();
    if (settingsView_) settingsView_->HandleMouseLeave();
}

void MainWindow::OnLButtonDown(POINT pt) {
    hoverTooltip_.Hide();
    for (int i = 0; i < 6; ++i) {
        if (PtIn(rcNavItems_[i], pt)) {
            if (i != state_.activeNav) SwitchNav(i);
            return;
        }
    }
    if (PtIn(rcProbeFooter_, pt)) { OpenProbeHealthPopup(); return; }
    for (int i = 0; i < 5; ++i) {
        if (PtIn(rcRangeBtns_[i], pt)) {
            if (i == 4) {
                OpenCustomDateRangePopup();
            } else {
                state_.rangeIndex = i;
                state_.exactStartEpoch.reset();
                state_.exactEndEpoch.reset();
                state_.exactRangeLabel.clear();
                LayoutAll();
                RequestActiveViewDbRefresh();
                InvalidateRect(hwnd_, &rcHeader_, FALSE);
            }
            return;
        }
    }
    if (PtIn(rcBtnRefresh_, pt)) {
        RefreshLiveTick();
        RequestActiveViewDbRefresh();
        ShowToast(Localization::TW("Toolbar.Refresh"), false);
        return;
    }
    if (PtIn(rcBtnExport_, pt)) { OpenExportFlow(); return; }

    if (ShowHeroBand()) {
        std::string hitScope;
        if (kpiStrip_.HitTestScope(pt, hitScope)) {
            SetGlobalScope(hitScope);
            return;
        }
    }

    switch (state_.activeNav) {
        case NavIndex::Overview: if (overviewView_) overviewView_->HandleLButtonDown(pt); break;
        case NavIndex::Audit: if (analyticsView_) analyticsView_->HandleLButtonDown(pt); break;
        case NavIndex::Watchlist: if (watchlistView_) watchlistView_->HandleLButtonDown(pt); break;
        case NavIndex::Live: if (liveView_) liveView_->HandleLButtonDown(pt); break;
        case NavIndex::ProcessProxy: if (processProxyView_) processProxyView_->HandleLButtonDown(pt); break;
        case NavIndex::Settings: if (settingsView_) settingsView_->HandleLButtonDown(pt); break;
        default: break;
    }
}

bool MainWindow::OnSetCursor() {
    POINT pt{};
    GetCursorPos(&pt);
    ScreenToClient(hwnd_, &pt);

    for (int i = 0; i < 6; ++i) if (PtIn(rcNavItems_[i], pt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (PtIn(rcProbeFooter_, pt) || PtIn(rcBtnRefresh_, pt) || PtIn(rcBtnExport_, pt)) {
        SetCursor(LoadCursorW(nullptr, IDC_HAND));
        return true;
    }
    for (int i = 0; i < 5; ++i) if (PtIn(rcRangeBtns_[i], pt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (ShowHeroBand() && kpiStrip_.IsPointClickable(pt)) {
        SetCursor(LoadCursorW(nullptr, IDC_HAND));
        return true;
    }

    switch (state_.activeNav) {
        case NavIndex::Overview: return overviewView_ && overviewView_->HandleSetCursor(pt);
        case NavIndex::Audit: return analyticsView_ && analyticsView_->HandleSetCursor(pt);
        case NavIndex::Watchlist: return watchlistView_ && watchlistView_->HandleSetCursor(pt);
        case NavIndex::Live: return liveView_ && liveView_->HandleSetCursor(pt);
        case NavIndex::ProcessProxy: return processProxyView_ && processProxyView_->HandleSetCursor(pt);
        case NavIndex::Settings: return settingsView_ && settingsView_->HandleSetCursor(pt);
        default: return false;
    }
}

LRESULT CALLBACK MainWindow::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    MainWindow* self = reinterpret_cast<MainWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        self = reinterpret_cast<MainWindow*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        if (self) self->hwnd_ = hwnd;
    }
    LRESULT res = self ? self->HandleMessage(msg, wParam, lParam) : DefWindowProcW(hwnd, msg, wParam, lParam);
    if (msg == WM_NCDESTROY) {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
    }
    return res;
}

LRESULT MainWindow::HandleMessage(UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_UI_DISPATCH:
            DrainUiQueue();
            return 0;

        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
            RECT wa{ 0, 0, 1920, 1040 };
            HMONITOR hMon = hwnd_ ? MonitorFromWindow(hwnd_, MONITOR_DEFAULTTONEAREST) : MonitorFromPoint(POINT{ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
            MONITORINFO mi{};
            mi.cbSize = sizeof(mi);
            if (hMon && GetMonitorInfoW(hMon, &mi)) wa = mi.rcWork;
            else SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
            int workW = std::max<int>(320, static_cast<int>(wa.right - wa.left));
            int workH = std::max<int>(240, static_cast<int>(wa.bottom - wa.top));
            mmi->ptMinTrackSize.x = std::min(res_.SRaw(880), workW);
            mmi->ptMinTrackSize.y = std::min(res_.SRaw(560), workH);
            return 0;
        }

        case WM_ENTERSIZEMOVE:
            inSizeMove_ = true;
            return 0;

        case WM_EXITSIZEMOVE:
            inSizeMove_ = false;
            CaptureNormalRect();
            SaveWindowGeometry(false);
            if (pendingLiveTick_) {
                pendingLiveTick_ = false;
                RefreshLiveTick();
            }
            if (pendingDbRefresh_) {
                pendingDbRefresh_ = false;
                RequestActiveViewDbRefresh(true);
            }
            InvalidateRect(hwnd_, nullptr, FALSE);
            return 0;

        case WM_MOVE:
            toast_.Reposition(hwnd_);
            if (windowReady_ && !inSizeMove_) {
                CaptureNormalRect();
                ScheduleGeometrySave();
            }
            return 0;

        case WM_ACTIVATE:
            if (LOWORD(wParam) == WA_INACTIVE) {
                hoverTooltip_.Hide();
            }
            break;

        case WM_SIZE:
            if (wParam == SIZE_MINIMIZED) {
                toast_.Hide();
                hoverTooltip_.Hide();
            } else {
                LayoutAll();
                toast_.Reposition(hwnd_);
                InvalidateRect(hwnd_, nullptr, FALSE);
                if (windowReady_ && !inSizeMove_) {
                    CaptureNormalRect();
                    ScheduleGeometrySave();
                    if (IsWindowVisible(hwnd_)) {
                        if (pendingLiveTick_) {
                            pendingLiveTick_ = false;
                            RefreshLiveTick();
                        }
                        if (pendingDbRefresh_) {
                            pendingDbRefresh_ = false;
                            RequestActiveViewDbRefresh(true);
                        }
                    }
                }
            }
            return 0;

        case WM_ERASEBKGND:
            return 1;

        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd_, &ps);
            PaintAll(hdc, ps.rcPaint);
            EndPaint(hwnd_, &ps);
            return 0;
        }

        case WM_TIMER: {
            if (wParam == kTimerLiveId) {
                if (inSizeMove_) { pendingLiveTick_ = true; return 0; }
                RefreshLiveTick();
                return 0;
            }
            if (wParam == kTimerDbId) {
                if (inSizeMove_ || !hwnd_ || !IsWindow(hwnd_) || !IsWindowVisible(hwnd_) || IsIconic(hwnd_)) {
                    pendingDbRefresh_ = true;
                    return 0;
                }
                RequestActiveViewDbRefresh(true);
                return 0;
            }
            if (wParam == kTimerToastId) {
                if (!toast_.Tick(hwnd_, res_)) {
                    KillTimer(hwnd_, kTimerToastId);
                }
                return 0;
            }
            if (wParam == kTimerSaveGeomId) {
                KillTimer(hwnd_, kTimerSaveGeomId);
                SaveWindowGeometry(false);
                return 0;
            }
            if (liveView_ && liveView_->HandleTimer(wParam)) return 0;
            if (analyticsView_ && analyticsView_->HandleTimer(wParam)) return 0;
            if (processProxyView_ && processProxyView_->HandleTimer(wParam)) return 0;
            return 0;
        }

        case WM_MOUSEMOVE:
            OnMouseMove({ GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) });
            return 0;

        case WM_MOUSELEAVE:
            OnMouseLeave();
            return 0;

        case WM_LBUTTONDOWN:
            OnLButtonDown({ GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) });
            return 0;

        case WM_LBUTTONUP:
            if (state_.activeNav == NavIndex::Live && liveView_ && liveView_->HandleLButtonUp()) return 0;
            if (state_.activeNav == NavIndex::Audit && analyticsView_ && analyticsView_->HandleLButtonUp()) return 0;
            if (state_.activeNav == NavIndex::Settings && settingsView_ && settingsView_->HandleLButtonUp()) return 0;
            return 0;

        case WM_CAPTURECHANGED:
            if (liveView_) liveView_->HandleCaptureLost();
            if (analyticsView_) analyticsView_->HandleCaptureLost();
            if (settingsView_) settingsView_->HandleCaptureLost();
            return 0;

        case WM_LBUTTONDBLCLK: {
            POINT pt{ GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
            if (state_.activeNav == NavIndex::Live && liveView_ && liveView_->HandleLButtonDblClk(pt)) return 0;
            if (state_.activeNav == NavIndex::Audit && analyticsView_ && analyticsView_->HandleLButtonDblClk(pt)) return 0;
            return 0;
        }

        case WM_RBUTTONDOWN: {
            hoverTooltip_.Hide();
            POINT pt{ GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
            if (state_.activeNav == NavIndex::Live && liveView_ && liveView_->HandleRButtonDown(pt)) return 0;
            return 0;
        }

        case WM_MOUSEWHEEL: {
            hoverTooltip_.Hide();
            POINT pt{ GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
            ScreenToClient(hwnd_, &pt);
            int delta = GET_WHEEL_DELTA_WPARAM(wParam);
            if (state_.activeNav == NavIndex::Live && liveView_ && liveView_->HandleMouseWheel(pt, delta)) return 0;
            if (state_.activeNav == NavIndex::Audit && analyticsView_ && analyticsView_->HandleMouseWheel(pt, delta)) return 0;
            if (state_.activeNav == NavIndex::Settings && settingsView_ && settingsView_->HandleMouseWheel(pt, delta)) return 0;
            break;
        }

        case WM_SETCURSOR:
            if (LOWORD(lParam) == HTCLIENT && OnSetCursor()) return TRUE;
            break;

        case WM_COMMAND: {
            WORD id = LOWORD(wParam);
            WORD code = HIWORD(wParam);
            HWND ctl = reinterpret_cast<HWND>(lParam);
            if (overviewView_ && overviewView_->HandleCommand(id, code, ctl)) return 0;
            if (liveView_ && liveView_->HandleCommand(id, code, ctl)) return 0;
            if (analyticsView_ && analyticsView_->HandleCommand(id, code, ctl)) return 0;
            if (watchlistView_ && watchlistView_->HandleCommand(id, code, ctl)) return 0;
            if (processProxyView_ && processProxyView_->HandleCommand(id, code, ctl)) return 0;
            if (settingsView_ && settingsView_->HandleCommand(id, code, ctl)) return 0;
            break;
        }

        case WM_DRAWITEM: {
            auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lParam);
            if (overviewView_ && overviewView_->HandleDrawItem(dis)) return TRUE;
            if (watchlistView_ && watchlistView_->HandleDrawItem(dis)) return TRUE;
            if (processProxyView_ && processProxyView_->HandleDrawItem(dis)) return TRUE;
            if (settingsView_ && settingsView_->HandleDrawItem(dis)) return TRUE;
            break;
        }

        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLOREDIT: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            HWND ctl = reinterpret_cast<HWND>(lParam);
            HBRUSH br = nullptr;
            if (liveView_ && liveView_->HandleCtlColorEdit(hdc, ctl, br)) return reinterpret_cast<LRESULT>(br);
            if (analyticsView_ && analyticsView_->HandleCtlColorEdit(hdc, ctl, br)) return reinterpret_cast<LRESULT>(br);
            if (watchlistView_ && watchlistView_->HandleCtlColorEdit(hdc, ctl, br)) return reinterpret_cast<LRESULT>(br);
            if (processProxyView_ && processProxyView_->HandleCtlColorEdit(hdc, ctl, br)) return reinterpret_cast<LRESULT>(br);
            if (settingsView_ && settingsView_->HandleCtlColorEdit(hdc, ctl, br)) return reinterpret_cast<LRESULT>(br);
            break;
        }

        case WM_NOTIFY: {
            auto* hdr = reinterpret_cast<const NMHDR*>(lParam);
            LRESULT resVal = 0;
            if (overviewView_ && overviewView_->HandleNotify(hdr, resVal)) return resVal;
            if (liveView_ && liveView_->HandleNotify(hdr, resVal)) return resVal;
            if (analyticsView_ && analyticsView_->HandleNotify(hdr, resVal)) return resVal;
            if (watchlistView_ && watchlistView_->HandleNotify(hdr, resVal)) return resVal;
            if (processProxyView_ && processProxyView_->HandleNotify(hdr, resVal)) return resVal;
            if (settingsView_ && settingsView_->HandleNotify(hdr, resVal)) return resVal;
            break;
        }

        case WM_DPICHANGED: {
            UINT newDpi = HIWORD(wParam);
            const auto& pal = ThemeManager::Colors();
            UiResources nextRes;
            nextRes.Init(newDpi, pal.bgCanvas, pal.bgSurface, pal.bgSurfaceAlt, pal.bgMuted);
            res_.Swap(nextRes);

            HIMAGELIST oldImgList = rowHeightImgList_;
            rowHeightImgList_ = ImageList_Create(1, res_.S(36), ILC_COLOR32, 1, 1);
            host_.rowHeightImgList = rowHeightImgList_;
            iconService_.SetIconSizePx(res_.S(16));

            RefreshAppearance(false, false);

            auto* suggested = reinterpret_cast<const RECT*>(lParam);
            if (suggested) {
                SetWindowPos(hwnd_, nullptr,
                    suggested->left, suggested->top,
                    suggested->right - suggested->left, suggested->bottom - suggested->top,
                    SWP_NOZORDER | SWP_NOACTIVATE);
            }
            if (oldImgList) {
                ImageList_Destroy(oldImgList);
            }
            if (windowReady_ && !inSizeMove_) {
                CaptureNormalRect();
                ScheduleGeometrySave();
            }
            return 0;
        }

        case WM_SETTINGCHANGE:
        case WM_DWMCOLORIZATIONCOLORCHANGED:
            RefreshAppearance(false, false);
            return 0;

        case WM_CLOSE: {
            SaveWindowGeometry();
            bool exiting = forceClose_ || (isExitingProvider_ && isExitingProvider_());
            auto cfg = coordinator_.GetConfig();
            if (!exiting && !cfg.minimizeToTrayOnClose) {
                if (onRequestAppExit_) onRequestAppExit_();
                return 0;
            }
            DestroyWindow(hwnd_);
            return 0;
        }

        case WM_DESTROY: {
            windowReady_ = false;
            iconService_.SetReadyCallback({});
            SetAppDialogsCoordinator(nullptr);
            KillTimer(hwnd_, kTimerLiveId);
            KillTimer(hwnd_, kTimerDbId);
            KillTimer(hwnd_, kTimerToastId);
            KillTimer(hwnd_, kTimerSaveGeomId);
            toast_.Destroy();
            hoverTooltip_.Detach();
            ReleaseBackBuffer();
            if (uiBridge_) uiBridge_->Detach();
            lifecycle_.Invalidate();
            hwnd_ = nullptr;
            if (!forceClose_ && (!isExitingProvider_ || !isExitingProvider_())) {
                if (onWindowDestroyed_) onWindowDestroyed_();
            }
            return 0;
        }

        default:
            break;
    }
    return DefWindowProcW(hwnd_, msg, wParam, lParam);
}

} // namespace tl
