#include "LiveConnectionsView.h"
#include "../../services/LanDeviceService.h"
#include "../../services/Localization.h"
#include "../../services/ProcessPathService.h"
#include "../../services/ProxyRuleGenerator.h"
#include "../ThemeManager.h"
#include "../UiHelpers.h"
#include "../VectorGraphics.h"
#include "../widgets/HoverTooltip.h"
#include "../widgets/LiveConnectionsTable.h"
#include <algorithm>
#include <cmath>
#include <cwctype>

namespace tl {

namespace {

COLORREF BlendRgbLocal(COLORREF a, COLORREF b, double t) {
    t = std::clamp(t, 0.0, 1.0);
    auto mix = [t](int x, int y) -> BYTE {
        return static_cast<BYTE>(std::clamp<int>(static_cast<int>(std::lround(x * (1.0 - t) + y * t)), 0, 255));
    };
    return RGB(mix(GetRValue(a), GetRValue(b)), mix(GetGValue(a), GetGValue(b)), mix(GetBValue(a), GetBValue(b)));
}

const char* kTabLocKeys[2] = {
    "Audit.Dim.Logs",
    "Audit.Dim.Live"
};

constexpr int kLogLevelCount = 5;
const char* kLogLevelValues[kLogLevelCount] = { "ALL", "DEBUG", "INFO", "WARNING", "ERROR" };
const char* kLogLevelLocKeys[kLogLevelCount] = {
    "Audit.Logs.Level.All",
    "Audit.Logs.Level.Debug",
    "Audit.Logs.Level.Info",
    "Audit.Logs.Level.Warning",
    "Audit.Logs.Level.Error"
};

COLORREF LogLevelSemanticColor(const std::string& level, const ThemeColors& pal, const SystemAccent& acc) {
    if (EqualsIgnoreCase(level, "DEBUG")) return pal.isDark ? RGB(167, 139, 250) : RGB(109, 40, 217);
    if (EqualsIgnoreCase(level, "WARNING")) return pal.warnFg;
    if (EqualsIgnoreCase(level, "ERROR")) return pal.dangerFg;
    return acc.base;
}

bool MatchesGlobalScope(const LiveConnectionRow& c, const std::string& scope) {
    if (EqualsIgnoreCase(scope, "PROXY")) return EqualsIgnoreCase(c.trafficType, "PROXY");
    if (EqualsIgnoreCase(scope, "DIRECT")) return EqualsIgnoreCase(c.trafficType, "DIRECT") || EqualsIgnoreCase(c.trafficType, "PASS");
    if (EqualsIgnoreCase(scope, "SYSTEM")) return EqualsIgnoreCase(c.trafficType, "SYSTEM");
    if (EqualsIgnoreCase(scope, "REJECT")) return EqualsIgnoreCase(c.trafficType, "REJECT") || EqualsIgnoreCase(c.trafficType, "REJECT-DROP");
    return true;
}

} // namespace

LiveConnectionsView::LiveConnectionsView(ViewHost& host) : host_(host) {}

LiveConnectionsView::~LiveConnectionsView() {
    if (latestRefreshGen_) {
        latestRefreshGen_->fetch_add(1, std::memory_order_relaxed);
    }
}

void LiveConnectionsView::SaveColumnWidths() const {
    if (lv_ && host_.onSaveColumnWidths && VirtualListView::HasUserCustomizedColumns(lv_)) {
        host_.onSaveColumnWidths("live_v6", lv_);
    }
}

bool LiveConnectionsView::IsLogsTab() const {
    return host_.state && host_.state->liveTab == 0;
}

std::string& LiveConnectionsView::ActiveSearchRef() const {
    return IsLogsTab() ? host_.state->liveLogSearch : host_.state->liveSearch;
}

void LiveConnectionsView::UpdateSearchCueBanner() {
    if (!editSearch_) return;
    const char* key = IsLogsTab() ? "Audit.Logs.Search" : "Live.Search";
    SendMessageW(editSearch_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW(key).c_str()));
}

void LiveConnectionsView::SyncSearchBoxFromState() {
    if (!editSearch_) return;
    std::wstring cur = Utf8ToWide(ActiveSearchRef());
    wchar_t buf[256]{};
    GetWindowTextW(editSearch_, buf, 256);
    if (cur != buf) {
        suppressSearchChange_ = true;
        SetWindowTextW(editSearch_, cur.c_str());
        suppressSearchChange_ = false;
    }
}

void LiveConnectionsView::SwitchTab(int nextTab) {
    nextTab = (nextTab == 0) ? 0 : 1;
    if (host_.state->liveTab == nextTab) return;
    KillTimer(host_.hwnd, kIdSearchTimer);
    if (draggingLogThumb_ || draggingLogText_) {
        draggingLogThumb_ = false;
        draggingLogText_ = false;
        if (GetCapture() == host_.hwnd) ReleaseCapture();
    }
    host_.state->liveTab = nextTab;
    inFlightLogSeq_ = 0;
    hoveredPause_ = false;
    hoveredSearchClear_ = false;
    hoveredSearchSubmit_ = false;
    hoveredLogLevel_ = -1;
    hoveredLogBtn_ = -1;
    hoveredChip_ = -1;
    hoveredChipClose_ = false;
    hoveredLogRow_ = -1;
    hoveredRowAction_ = -1;

    UpdateSearchCueBanner();
    SyncSearchBoxFromState();
    Layout(bounds_);
    if (IsLogsTab()) {
        if (lv_) ShowWindow(lv_, SW_HIDE);
        RequestLogsRefresh(false, false, false);
    } else {
        RefreshLive(rawSnapshot_.empty());
        if (lv_) {
            ShowWindow(lv_, visible_ ? SW_SHOW : SW_HIDE);
            if (visible_) {
                int lvW = std::max<int>(10, static_cast<int>(rcTableCard_.right - rcTableCard_.left - host_.res->S(2)));
                LiveConnectionsTable::FitColumns(lv_, *host_.res, lvW, false);
                RedrawWindow(lv_, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN | RDW_UPDATENOW);
            }
        }
    }
    if (visible_) {
        InvalidateRect(host_.hwnd, &bounds_, FALSE);
        if (editSearch_) InvalidateRect(editSearch_, nullptr, TRUE);
    }
}

void LiveConnectionsView::CreateControls() {
    auto& res = *host_.res;
    lv_ = LiveConnectionsTable::Create(host_.hwnd, host_.hInst, kIdList, res, host_.rowHeightImgList, false);
    if (host_.coordinator->GetConfig().columnWidths.count("live_v6") > 0 && host_.onApplySavedColumnWidths) {
        host_.onApplySavedColumnWidths("live_v6", lv_);
        VirtualListView::MarkUserCustomizedColumns(lv_, true);
    }
    if (host_.state->liveSort.column < -1 || host_.state->liveSort.column > 10) {
        host_.state->liveSort = { -1, false };
    }
    VirtualListView::UpdateSortArrows(lv_, host_.state->liveSort);
    LiveConnectionsTable::InstallTooltipProvider(lv_, &filteredRows_, &nowEpochSec_);

    editSearch_ = CreateWindowExW(
        0, L"EDIT", Utf8ToWide(ActiveSearchRef()).c_str(),
        WS_CHILD | ES_AUTOHSCROLL | WS_TABSTOP,
        0, 0, 180, 22, host_.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdSearchEdit)), host_.hInst, nullptr);
    SendMessageW(editSearch_, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
    UpdateSearchCueBanner();
}

void LiveConnectionsView::SetVisible(bool visible) {
    visible_ = visible;
    if (!visible) {
        KillTimer(host_.hwnd, kIdSearchTimer);
        if (draggingLogThumb_ || draggingLogText_) {
            draggingLogThumb_ = false;
            draggingLogText_ = false;
            if (GetCapture() == host_.hwnd) ReleaseCapture();
        }
    }
    bool logs = IsLogsTab();
    if (lv_) ShowWindow(lv_, (visible && !logs) ? SW_SHOW : SW_HIDE);
    if (editSearch_) ShowWindow(editSearch_, visible ? SW_SHOW : SW_HIDE);
    if (visible) {
        UpdateSearchCueBanner();
        SyncSearchBoxFromState();
        if (!logs) {
            RefreshLive(rawSnapshot_.empty());
            if (lv_) {
                int lvW = std::max<int>(10, static_cast<int>(rcTableCard_.right - rcTableCard_.left - host_.res->S(2)));
                LiveConnectionsTable::FitColumns(lv_, *host_.res, lvW, false);
                RedrawWindow(lv_, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
            }
        }
    }
}

void LiveConnectionsView::ApplyThemeAndLanguage() {
    auto& res = *host_.res;
    if (lv_) {
        LiveConnectionsTable::ApplyThemeAndLanguage(lv_, res, host_.rowHeightImgList, host_.state->liveSort);
    }
    if (editSearch_) {
        SendMessageW(editSearch_, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
        UpdateSearchCueBanner();
        InvalidateRect(editSearch_, nullptr, TRUE);
    }
    logLayoutWidth_ = 0;
    if (visible_) Layout(bounds_);
}

void LiveConnectionsView::OnConfigUpdated() {
    if (!IsLogsTab()) {
        ApplyFilterAndSort();
        SyncListView();
    }
    if (visible_) {
        Layout(bounds_);
        InvalidateRect(host_.hwnd, &bounds_, FALSE);
    }
}

void LiveConnectionsView::InvalidateIcons() {
    if (visible_ && !IsLogsTab() && lv_) InvalidateRect(lv_, nullptr, FALSE);
}

void LiveConnectionsView::Layout(const RECT& rc) {
    bounds_ = rc;
    auto& res = *host_.res;
    int W = rc.right - rc.left;
    int H = rc.bottom - rc.top;
    if (W <= 0 || H <= 0) return;

    rcTableCard_ = rc;
    int pad = res.S(12);
    int topY = rcTableCard_.top + res.S(10);
    int ctlH = res.S(32);
    int rowGap = res.S(6);
    int groupGap = res.S(8);
    int dockPad = res.S(3);
    int segGap = res.S(2);
    int leftX = rcTableCard_.left + pad;
    int rightX = rcTableCard_.right - pad;
    int availW = std::max<int>(res.S(120), rightX - leftX);

    HDC hdc = GetDC(host_.hwnd);
    HGDIOBJ oldF = hdc ? SelectObject(hdc, res.fontSmallBold ? res.fontSmallBold : res.fontSmall) : nullptr;
    auto measurePillW = [&](const std::wstring& txt, int minW, int extraPad) {
        SIZE sz{ minW, res.S(16) };
        if (hdc) DWriteGetTextExtent(hdc, txt.c_str(), static_cast<int>(txt.size()), &sz);
        return std::max<int>(minW, static_cast<int>(sz.cx) + extraPad);
    };

    // 左侧固定双模式分段槽：[ 日志 | 实时连接 ]
    int tx = leftX + dockPad;
    for (int i = 0; i < 2; ++i) {
        int tw = measurePillW(Localization::TW(kTabLocKeys[i]), res.S(52), res.S(22));
        rcTabBtns_[i] = { tx, topY + dockPad, tx + tw, topY + ctlH - dockPad };
        tx += tw + segGap;
    }
    rcTabDock_ = { leftX, topY, std::min<int>(rightX, tx + dockPad - segGap), topY + ctlH };

    bool logsMode = IsLogsTab();
    int listTop = topY + ctlH + res.S(12);

    if (logsMode) {
        rcPauseBtn_ = {};
        rcLiveCount_ = {};

        if (hdc && res.fontSmall) SelectObject(hdc, res.fontSmall);
        int submitBtnW = measurePillW(Localization::TW("Audit.SearchBtn"), res.S(44), res.S(16));
        int cueMinSearchW = res.S(250);
        if (hdc) {
            SelectObject(hdc, res.fontRegular);
            std::wstring cueTxt = Localization::TW("Audit.Logs.Search");
            SIZE csz{};
            if (DWriteGetTextExtent(hdc, cueTxt.c_str(), static_cast<int>(cueTxt.size()), &csz)) {
                cueMinSearchW = std::max<int>(res.S(240), static_cast<int>(csz.cx) + submitBtnW + res.S(54));
            }
            if (res.fontSmall) SelectObject(hdc, res.fontSmall);
        }

        if (hdc && res.fontSmallBold) SelectObject(hdc, res.fontSmallBold);
        int pauseW = std::max(
            measurePillW(Localization::TW("Live.Pause"), res.S(84), res.S(34)),
            measurePillW(Localization::TW("Live.Resume"), res.S(84), res.S(34)));
        if (hdc && res.fontSmall) SelectObject(hdc, res.fontSmall);
        int orderW = ctlH;
        bool showRestore = (host_.state->liveLogsMinSeq > 0 || host_.state->liveLogsMinEpoch > 0);
        int restoreW = showRestore ? measurePillW(Localization::TW("Audit.Logs.Restore"), res.S(72), res.S(20)) : 0;
        int clearW = measurePillW(Localization::TW("Audit.Logs.Clear"), res.S(62), res.S(22));
        int bGap = res.S(6);
        int ctrlTotalW = pauseW + bGap + orderW + (showRestore ? (bGap + restoreW) : 0) + bGap + clearW;

        int ctrlY = topY;
        if (rcTabDock_.right + groupGap + ctrlTotalW > rightX) {
            ctrlY = topY + ctlH + rowGap;
        }
        int bx = rightX;
        rcLogClearBtn_ = { bx - clearW, ctrlY, bx, ctrlY + ctlH };
        bx = rcLogClearBtn_.left - bGap;
        if (showRestore) {
            rcLogRestoreBtn_ = { bx - restoreW, ctrlY, bx, ctrlY + ctlH };
            bx = rcLogRestoreBtn_.left - bGap;
        } else {
            rcLogRestoreBtn_ = {};
        }
        rcLogOrderBtn_ = { bx - orderW, ctrlY, bx, ctrlY + ctlH };
        bx = rcLogOrderBtn_.left - bGap;
        rcLogPauseBtn_ = { bx - pauseW, ctrlY, bx, ctrlY + ctlH };

        int curY = ctrlY + ctlH + rowGap;
        if (hdc && res.fontSmallBold) SelectObject(hdc, res.fontSmallBold);
        int lx = leftX + dockPad;
        for (int i = 0; i < kLogLevelCount; ++i) {
            int lw = measurePillW(Localization::TW(kLogLevelLocKeys[i]), res.S(52), res.S(20));
            rcLogLevelBtns_[i] = { lx, curY + dockPad, lx + lw, curY + ctlH - dockPad };
            lx += lw + segGap;
        }
        rcLogLevelDock_ = { leftX, curY, std::min<int>(rightX, lx + dockPad - segGap), curY + ctlH };

        int searchLeft = rcLogLevelDock_.right + groupGap;
        int searchAvail = rightX - searchLeft;
        if (searchAvail >= std::min(cueMinSearchW, res.S(260))) {
            rcSearchBox_ = { searchLeft, curY, rightX, curY + ctlH };
        } else {
            curY += ctlH + rowGap;
            rcSearchBox_ = { leftX, curY, rightX, curY + ctlH };
        }

        int submitPad = res.S(4);
        rcSearchSubmit_ = {
            rcSearchBox_.right - submitPad - submitBtnW,
            rcSearchBox_.top + submitPad,
            rcSearchBox_.right - submitPad,
            rcSearchBox_.bottom - submitPad
        };
        int clearSz = res.S(20);
        rcSearchClear_ = {
            rcSearchSubmit_.left - res.S(4) - clearSz,
            rcSearchBox_.top + (ctlH - clearSz) / 2,
            rcSearchSubmit_.left - res.S(4),
            rcSearchBox_.top + (ctlH + clearSz) / 2
        };

        listTop = rcSearchBox_.bottom + res.S(10);
        if (HasActiveLogFilterBar()) {
            rcBreadcrumbBar_ = { rcTableCard_.left + pad, listTop, rcTableCard_.right - pad, listTop + res.S(30) };
            if (hdc) RebuildLogBreadcrumbChips(hdc);
            listTop = rcBreadcrumbBar_.bottom + res.S(8);
        } else {
            rcBreadcrumbBar_ = {};
            logChips_.clear();
        }
        rcToolbarArea_ = { rcTableCard_.left, rcTableCard_.top, rcTableCard_.right, listTop };

        int actionBarH = res.S(44);
        rcActionBar_ = {
            rcTableCard_.left + res.S(1),
            std::max<int>(listTop + res.S(40), static_cast<int>(rcTableCard_.bottom - actionBarH - res.S(1))),
            rcTableCard_.right - res.S(1),
            rcTableCard_.bottom - res.S(1)
        };
        const char* actionKeys[3] = { "Audit.Logs.CopyLine", "Inspector.BtnRule", "Inspector.BtnWatch" };
        int bH = res.S(30);
        int bY = rcActionBar_.top + (rcActionBar_.bottom - rcActionBar_.top - bH) / 2;
        int abGap = res.S(8);
        int btnWs[3]{};
        int totalBtnW = 0;
        if (hdc && res.fontSmall) SelectObject(hdc, res.fontSmall);
        for (int i = 0; i < 3; ++i) {
            std::wstring lbl = Localization::TW(actionKeys[i]);
            SIZE sz{ res.S(36), res.S(16) };
            if (hdc) DWriteGetTextExtent(hdc, lbl.c_str(), static_cast<int>(lbl.size()), &sz);
            if (i == 0 && hdc) {
                std::wstring selLbl = Localization::TW("Audit.Logs.CopySelected");
                SIZE sz2{};
                if (DWriteGetTextExtent(hdc, selLbl.c_str(), static_cast<int>(selLbl.size()), &sz2)) {
                    sz.cx = std::max(sz.cx, sz2.cx);
                }
            }
            btnWs[i] = std::max<int>(res.S(78), res.S(34) + static_cast<int>(sz.cx) + res.S(14));
            totalBtnW += btnWs[i] + (i > 0 ? abGap : 0);
        }
        int maxBtnsAvail = std::max<int>(res.S(200), static_cast<int>((rcActionBar_.right - rcActionBar_.left) - pad * 2));
        if (totalBtnW > maxBtnsAvail) {
            int shrink = (totalBtnW - maxBtnsAvail + 2) / 3;
            totalBtnW = 0;
            for (int i = 0; i < 3; ++i) {
                btnWs[i] = std::max<int>(res.S(58), btnWs[i] - shrink);
                totalBtnW += btnWs[i] + (i > 0 ? abGap : 0);
            }
        }
        int abx = rcActionBar_.right - pad - totalBtnW;
        for (int i = 0; i < 3; ++i) {
            rcRowActions_[i] = { abx, bY, abx + btnWs[i], bY + bH };
            abx += btnWs[i] + abGap;
        }

        if (editSearch_) {
            int editH = res.S(20);
            int editLeft = rcSearchBox_.left + res.S(26);
            int editRight = host_.state->liveLogSearch.empty() ? (rcSearchSubmit_.left - res.S(6)) : (rcSearchClear_.left - res.S(4));
            VirtualListView::SetChildRect(editSearch_,
                editLeft,
                rcSearchBox_.top + (ctlH - editH) / 2,
                std::max<int>(20, editRight - editLeft),
                editH);
        }

        if (lv_ && IsWindowVisible(lv_)) ShowWindow(lv_, SW_HIDE);
        rcLogsViewport_ = { rcTableCard_.left + res.S(1), listTop, rcTableCard_.right - res.S(1), rcActionBar_.top };
        int vpW = std::max<int>(10, static_cast<int>(rcLogsViewport_.right - rcLogsViewport_.left));
        if (vpW != logLayoutWidth_) {
            RebuildLogRowLayout();
        }
        ClampLogsScroll();
    } else {
        rcLogLevelDock_ = {};
        for (auto& r : rcLogLevelBtns_) r = {};
        rcLogPauseBtn_ = {};
        rcLogOrderBtn_ = {};
        rcLogRestoreBtn_ = {};
        rcLogClearBtn_ = {};
        rcBreadcrumbBar_ = {};
        logChips_.clear();
        rcLogsViewport_ = {};
        rcLogsScrollTrack_ = {};
        rcLogsScrollThumb_ = {};
        rcActionBar_ = {};
        for (auto& r : rcRowActions_) r = {};
        rcSearchSubmit_ = {};

        // 实时连接工具栏：[ 日志 | 实时连接 ]  [ ‖ 暂停记录 ]  活跃 X / Y   [ 搜索... ]
        if (hdc && res.fontSmallBold) SelectObject(hdc, res.fontSmallBold);
        int pauseW = std::max(
            measurePillW(Localization::TW("Live.Pause"), res.S(84), res.S(34)),
            measurePillW(Localization::TW("Live.Resume"), res.S(84), res.S(34)));
        int minCountW = res.S(96);
        if (hdc && res.fontSmall) {
            SelectObject(hdc, res.fontSmall);
            std::wstring sampleCnt = Localization::F2W("Audit.LiveCount", L"999", L"999");
            SIZE csz{};
            if (DWriteGetTextExtent(hdc, sampleCnt.c_str(), static_cast<int>(sampleCnt.size()), &csz)) {
                minCountW = std::max<int>(res.S(84), static_cast<int>(csz.cx) + res.S(6));
            }
        }
        int wantSearchW = res.S(280);
        if (hdc) {
            SelectObject(hdc, res.fontRegular);
            std::wstring cueTxt = Localization::TW("Live.Search");
            SIZE csz{};
            if (DWriteGetTextExtent(hdc, cueTxt.c_str(), static_cast<int>(cueTxt.size()), &csz)) {
                wantSearchW = std::clamp<int>(static_cast<int>(csz.cx) + res.S(52), res.S(240), res.S(360));
            }
        }

        int ctrlY = topY;
        int cx = rcTabDock_.right + groupGap;
        if (cx + pauseW > rightX) {
            ctrlY = topY + ctlH + rowGap;
            cx = leftX;
            pauseW = std::min(pauseW, availW);
        }

        rcPauseBtn_ = { cx, ctrlY, std::min<int>(rightX, cx + pauseW), ctrlY + ctlH };

        int afterPauseX = rcPauseBtn_.right + res.S(10);
        int remRight = rightX - afterPauseX;
        if (remRight >= minCountW + groupGap + wantSearchW) {
            int searchW = std::min<int>(res.S(380), std::max<int>(wantSearchW, remRight - minCountW - groupGap - res.S(24)));
            searchW = std::min<int>(searchW, remRight - minCountW - groupGap);
            rcSearchBox_ = { rightX - searchW, ctrlY, rightX, ctrlY + ctlH };
            rcLiveCount_ = { afterPauseX, ctrlY, rcSearchBox_.left - groupGap, ctrlY + ctlH };
            listTop = ctrlY + ctlH + res.S(12);
        } else {
            rcLiveCount_ = (afterPauseX + res.S(36) <= rightX)
                ? RECT{ afterPauseX, ctrlY, rightX, ctrlY + ctlH }
                : RECT{};
            int sY = ctrlY + ctlH + rowGap;
            rcSearchBox_ = { leftX, sY, rightX, sY + ctlH };
            listTop = sY + ctlH + res.S(12);
        }
        rcToolbarArea_ = { rcTableCard_.left, rcTableCard_.top, rcTableCard_.right, listTop };

        int clearSz = res.S(20);
        rcSearchClear_ = {
            rcSearchBox_.right - res.S(6) - clearSz,
            rcSearchBox_.top + (ctlH - clearSz) / 2,
            rcSearchBox_.right - res.S(6),
            rcSearchBox_.top + (ctlH + clearSz) / 2
        };

        if (editSearch_) {
            int editH = res.S(20);
            int editLeft = rcSearchBox_.left + res.S(26);
            int editRight = host_.state->liveSearch.empty() ? (rcSearchBox_.right - res.S(10)) : (rcSearchClear_.left - res.S(4));
            VirtualListView::SetChildRect(editSearch_,
                editLeft,
                rcSearchBox_.top + (ctlH - editH) / 2,
                std::max<int>(30, editRight - editLeft),
                editH);
        }

        if (visible_ && lv_ && !IsWindowVisible(lv_)) ShowWindow(lv_, SW_SHOW);
        if (lv_) {
            int lvW = std::max<int>(10, W - res.S(2));
            VirtualListView::SetChildRect(lv_,
                rcTableCard_.left + res.S(1),
                listTop,
                lvW,
                std::max<int>(10, static_cast<int>(rcTableCard_.bottom - listTop - res.S(2))));
            LiveConnectionsTable::FitColumns(lv_, res, lvW, false);
        }
    }

    if (hdc) {
        if (oldF) SelectObject(hdc, oldF);
        ReleaseDC(host_.hwnd, hdc);
    }
}

void LiveConnectionsView::RequestOverviewOnlyAsync() {
    auto spec = host_.state->BuildTimeRangeSpec();
    auto [startEp, endEp] = ResolveTimeRangeEpochs(spec);
    host_.RunGuardedKeyed(
        TaskLane::Query,
        "live_overview",
        [startEp, endEp](TelemetryCoordinator& coord) {
            return coord.QueryOverviewMerged(startEp, endEp);
        },
        [this](OverviewStats st) {
            if (host_.onOverviewStatsUpdated) host_.onOverviewStatsUpdated(st);
        });
}

void LiveConnectionsView::RequestDbRefresh(bool isPeriodicPoll) {
    if (IsLogsTab()) {
        if (isPeriodicPoll) {
            if (host_.state->liveLogsPaused) {
                RequestOverviewOnlyAsync();
                return;
            }
            if (IsLogsAutoUpdateHeld()) {
                uint64_t latestSeq = host_.coordinator->GetLatestLogSeq();
                if (latestSeq != lastFetchedLogSeq_ && !logsHasPendingUpdates_) {
                    logsHasPendingUpdates_ = true;
                    if (visible_) InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
                }
                RequestOverviewOnlyAsync();
                return;
            }
            RequestLogsRefresh(true, true, true);
            return;
        }
        RequestLogsRefresh(false, false, true);
        return;
    }

    if (!host_.state->livePaused || rawSnapshot_.empty()) {
        rawSnapshot_ = host_.coordinator->GetLiveConnections();
        nowEpochSec_ = CurrentUtcEpochSeconds();
    }
    ApplyFilterAndSort();
    SyncListView();
    if (visible_) {
        InvalidateRect(host_.hwnd, &rcToolbarArea_, FALSE);
        if (lv_ && IsWindowVisible(lv_)) {
            RedrawWindow(lv_, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
        }
    }
    RequestOverviewOnlyAsync();
}

void LiveConnectionsView::RefreshLive(bool forceWhenPaused) {
    if (IsLogsTab()) {
        if (!visible_) return;
        bool streamConn = host_.coordinator->GetLiveSummary("ALL").proxyHealth.logsStreamConnected;
        if (streamConn != cachedLogsStreamConnected_) {
            cachedLogsStreamConnected_ = streamConn;
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        }
        if (forceWhenPaused) {
            RequestLogsRefresh(false, false, false);
            return;
        }
        if (host_.state->liveLogsPaused) return;
        uint64_t latestSeq = host_.coordinator->GetLatestLogSeq();
        if (latestSeq == lastFetchedLogSeq_ || latestSeq == inFlightLogSeq_) return;
        if (IsLogsAutoUpdateHeld()) {
            if (!logsHasPendingUpdates_) {
                logsHasPendingUpdates_ = true;
                InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
            }
            return;
        }
        RequestLogsRefresh(true, true, false);
        return;
    }

    bool wasEmpty = rawSnapshot_.empty();
    if (!host_.state->livePaused || forceWhenPaused || wasEmpty) {
        rawSnapshot_ = host_.coordinator->GetLiveConnections();
        nowEpochSec_ = CurrentUtcEpochSeconds();
    }
    ApplyFilterAndSort();
    SyncListView();
    if (visible_) {
        InvalidateRect(host_.hwnd, &rcToolbarArea_, FALSE);
    }
}

void LiveConnectionsView::TogglePause() {
    if (IsLogsTab()) {
        host_.state->liveLogsPaused = !host_.state->liveLogsPaused;
        Layout(bounds_);
        if (!host_.state->liveLogsPaused) {
            logsLockedByClick_ = false;
            RequestLogsRefresh(false, false, false);
        }
        if (visible_) InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
        return;
    }
    host_.state->livePaused = !host_.state->livePaused;
    if (!host_.state->livePaused) RefreshLive(true);
    if (visible_) InvalidateRect(host_.hwnd, &rcToolbarArea_, FALSE);
}

void LiveConnectionsView::FocusSearch() {
    if (visible_ && editSearch_) {
        SetFocus(editSearch_);
        SendMessageW(editSearch_, EM_SETSEL, 0, -1);
    }
}

bool LiveConnectionsView::HandleEscape() {
    if (!visible_) return false;
    if (IsLogsTab()) {
        if (!host_.state->liveLogSearch.empty()) {
            ClearSearchInputOnly();
            return true;
        }
        if (HasLogTextSelection() || logsLockedByClick_ || selectedLogRow_ >= 0) {
            ClearLogTextSelection();
            selectedLogRow_ = -1;
            if (IsLogsAtNewestEdge()) {
                UnlockLogsLiveAndCatchUp();
            } else {
                logsLockedByClick_ = false;
            }
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
            return true;
        }
        if (HasActiveLogFilterBar()) {
            host_.state->liveLogDrill.Clear();
            host_.onClearExactTime();
            hoveredChip_ = -1;
            hoveredChipClose_ = false;
            Layout(bounds_);
            InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
            RequestLogsRefresh(false, false, false);
            return true;
        }
        if (host_.state->liveLogsPaused) {
            TogglePause();
            return true;
        }
        return false;
    }

    if (!host_.state->liveSearch.empty()) {
        ClearSearchInputOnly();
        return true;
    }
    if (host_.state->livePaused) {
        TogglePause();
        return true;
    }
    return false;
}

bool LiveConnectionsView::HandleReturnKey() {
    if (!visible_ || !IsLogsTab() || !editSearch_ || GetFocus() != editSearch_) return false;
    CommitLogSearchToFilterChip(true);
    return true;
}

bool LiveConnectionsView::HandleCopyKey() {
    if (!visible_ || !IsLogsTab()) return false;
    if (HasLogTextSelection()) {
        CopyLogSelectionToClipboard();
        return true;
    }
    if (selectedLogRow_ >= 0 && selectedLogRow_ < static_cast<int>(logEntries_.size())) {
        CopyLogRowToClipboard(selectedLogRow_);
        return true;
    }
    return false;
}

bool LiveConnectionsView::HandleTimer(UINT_PTR timerId) {
    if (timerId == kIdSearchTimer) {
        KillTimer(host_.hwnd, kIdSearchTimer);
        if (IsLogsTab()) RequestLogsRefresh(false, false, false);
        return true;
    }
    return false;
}

void LiveConnectionsView::ApplyFilterAndSort() {
    filteredRows_.clear();
    const std::string& scope = host_.state->scope;
    const std::string& kw = host_.state->liveSearch;

    for (const auto& c : rawSnapshot_) {
        if (!MatchesGlobalScope(c, scope)) continue;

        if (!kw.empty()) {
            bool hit = ContainsIgnoreCase(c.process, kw)
                || ContainsIgnoreCase(c.host, kw)
                || ContainsIgnoreCase(c.destIp, kw)
                || ContainsIgnoreCase(std::to_string(c.destPort), kw)
                || ContainsIgnoreCase(c.protocol, kw)
                || ContainsIgnoreCase(c.rule, kw)
                || ContainsIgnoreCase(c.outbound, kw)
                || ContainsIgnoreCase(c.chainSummary, kw)
                || ContainsIgnoreCase(c.inboundName, kw)
                || ContainsIgnoreCase(c.inboundIp, kw)
                || LanDeviceService::MatchesClientKeyword(c.sourceIp, c.inboundType, c.inboundPort, kw);
            if (!hit && !c.process.empty()) {
                std::wstring cachedPath = ProcessPathService::LookupCachedPathOnly(c.process);
                if (!cachedPath.empty()) {
                    hit = ContainsIgnoreCase(WideToUtf8(cachedPath), kw);
                }
            }
            if (!hit) continue;
        }
        filteredRows_.push_back(c);
    }

    LiveConnectionsTable::SortRows(
        filteredRows_,
        host_.state->liveSort,
        nowEpochSec_,
        LiveConnectionsTable::DefaultSortMode::DownRateFirst);
}

void LiveConnectionsView::SyncListView() {
    LiveConnectionsTable::SyncListView(lv_, filteredRows_, rowKeys_, suppressLvNotify_);
}

std::vector<std::wstring> LiveConnectionsView::ActiveLogHighlightKeywordsW() const {
    std::vector<std::wstring> out;
    auto pushUnique = [&](const std::string& raw) {
        std::string t = TrimAscii(raw);
        if (t.empty()) return;
        std::wstring w = Utf8ToWide(t);
        if (w.empty()) return;
        for (const auto& ex : out) {
            if (_wcsicmp(ex.c_str(), w.c_str()) == 0) return;
        }
        out.push_back(std::move(w));
    };
    for (const auto& dk : host_.state->liveLogDrill.keywords) pushUnique(dk);
    pushUnique(host_.state->liveLogSearch);
    return out;
}

bool LiveConnectionsView::HasActiveLogFilterBar() const {
    return !host_.state->liveLogDrill.IsEmpty() || host_.state->exactStartEpoch.has_value();
}

void LiveConnectionsView::CommitLogSearchToFilterChip(bool forceRefresh) {
    KillTimer(host_.hwnd, kIdSearchTimer);
    if (editSearch_) {
        wchar_t buf[256]{};
        GetWindowTextW(editSearch_, buf, 256);
        host_.state->liveLogSearch = TrimAscii(WideToUtf8(buf));
    }
    std::string next = TrimAscii(host_.state->liveLogSearch);
    bool added = false;
    if (!next.empty()) {
        added = host_.state->liveLogDrill.AddKeyword(next);
        if (added) {
            host_.state->liveLogSearch.clear();
            hoveredSearchClear_ = false;
            suppressSearchChange_ = true;
            if (editSearch_) SetWindowTextW(editSearch_, L"");
            suppressSearchChange_ = false;
        }
    }
    if (added || forceRefresh) {
        Layout(bounds_);
        if (visible_) {
            InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
            if (editSearch_) InvalidateRect(editSearch_, nullptr, TRUE);
        }
        RequestLogsRefresh(false, false, false);
    }
}

void LiveConnectionsView::ClearSearchInputOnly() {
    KillTimer(host_.hwnd, kIdSearchTimer);
    ActiveSearchRef().clear();
    hoveredSearchClear_ = false;
    hoveredSearchSubmit_ = false;
    suppressSearchChange_ = true;
    if (editSearch_) SetWindowTextW(editSearch_, L"");
    suppressSearchChange_ = false;
    Layout(bounds_);
    if (IsLogsTab()) {
        if (visible_) {
            InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
            if (editSearch_) InvalidateRect(editSearch_, nullptr, TRUE);
        }
        RequestLogsRefresh(false, false, false);
    } else {
        ApplyFilterAndSort();
        SyncListView();
        if (visible_) {
            InvalidateRect(host_.hwnd, &rcToolbarArea_, FALSE);
            if (editSearch_) InvalidateRect(editSearch_, nullptr, TRUE);
            if (lv_) InvalidateRect(lv_, nullptr, FALSE);
        }
    }
}

void LiveConnectionsView::RebuildLogBreadcrumbChips(HDC hdc) {
    logChips_.clear();
    auto& res = *host_.res;
    HGDIOBJ oldF = SelectObject(hdc, res.fontSmall);

    std::wstring clr = Localization::TW("Audit.ClearDrill");
    SIZE clrSz{};
    DWriteGetTextExtent(hdc, clr.c_str(), static_cast<int>(clr.size()), &clrSz);
    int clearW = static_cast<int>(clrSz.cx) + res.S(22);

    int x = rcBreadcrumbBar_.left;
    int ch = res.S(32);
    int rowGap = res.S(6);
    int y = rcBreadcrumbBar_.top + res.S(2);
    int gap = res.S(8);
    int closeSz = res.S(22);
    int closePadR = res.S(5);
    int firstRowRight = std::max<int>(rcBreadcrumbBar_.left + res.S(60), rcBreadcrumbBar_.right - clearW - res.S(10));
    int maxRight = rcBreadcrumbBar_.right;
    int rowIndex = 0;

    auto addChip = [&](const std::string& field, const std::string& rawVal, const std::wstring& txt) {
        SIZE sz{};
        DWriteGetTextExtent(hdc, txt.c_str(), static_cast<int>(txt.size()), &sz);
        int bodyW = res.S(12) + static_cast<int>(sz.cx) + res.S(10);
        int w = bodyW + closeSz + closePadR;
        int curLimit = (rowIndex == 0) ? firstRowRight : maxRight;
        if (x > rcBreadcrumbBar_.left && x + w > curLimit) {
            ++rowIndex;
            x = rcBreadcrumbBar_.left;
            y += ch + rowGap;
            curLimit = maxRight;
        }
        if (x + w > curLimit) {
            w = std::max(res.S(60), curLimit - x);
            bodyW = std::max(res.S(24), w - closeSz - closePadR);
        }
        RECT rc{ x, y, x + w, y + ch };
        RECT bodyRc{ x, y, x + bodyW, y + ch };
        int cyTop = y + (ch - closeSz) / 2;
        RECT closeRc{ x + bodyW, cyTop, x + bodyW + closeSz, cyTop + closeSz };
        logChips_.push_back({ rc, bodyRc, closeRc, field, rawVal, txt });
        x += w + gap;
    };

    if (host_.state->exactStartEpoch.has_value()) {
        std::wstring tLabel = host_.state->exactRangeLabel.empty()
            ? Utf8ToWide(LocalHourRangeFromEpoch(*host_.state->exactStartEpoch))
            : host_.state->exactRangeLabel;
        addChip("time", "", tLabel);
    }
    for (const auto& kw : host_.state->liveLogDrill.keywords) {
        if (!kw.empty()) {
            addChip("keyword", kw, Utf8ToWide(kw));
        }
    }

    if (!logChips_.empty()) {
        int clearY = rcBreadcrumbBar_.top + res.S(2);
        RECT rc{ rcBreadcrumbBar_.right - clearW, clearY, rcBreadcrumbBar_.right, clearY + ch };
        logChips_.push_back({ rc, rc, {}, "clearAll", "", clr });
        rcBreadcrumbBar_.bottom = std::max<LONG>(rcBreadcrumbBar_.top + res.S(32), y + ch + res.S(2));
    }
    SelectObject(hdc, oldF);
}

void LiveConnectionsView::RequestLogsRefresh(bool preserveScroll, bool isLiveAutoPoll, bool forceOverview) {
    if (!isLiveAutoPoll) {
        logsLockedByClick_ = false;
        logsHasPendingUpdates_ = false;
        ClearLogTextSelection();
    }
    auto spec = host_.state->BuildTimeRangeSpec();
    auto [startEp, endEp] = ResolveTimeRangeEpochs(spec);
    std::string scope = host_.state->scope;
    std::string level = host_.state->liveLogLevel;
    std::string search = host_.state->liveLogSearch;
    DrillFilter drill = host_.state->liveLogDrill;
    uint64_t minSeq = host_.state->liveLogsMinSeq;
    int64_t minEpoch = host_.state->liveLogsMinEpoch;
    bool fetchOverview = !isLiveAutoPoll || forceOverview;

    uint64_t reqGen = ++refreshGen_;
    inFlightLogSeq_ = host_.coordinator->GetLatestLogSeq();
    auto latestGen = latestRefreshGen_;
    if (latestGen) latestGen->store(reqGen, std::memory_order_relaxed);
    auto token = host_.lifecycleToken;

    struct LogsPayload {
        bool valid = false;
        bool hasOverviewStats = false;
        bool logsStreamConnected = false;
        OverviewStats overviewStats{};
        uint64_t latestSeq = 0;
        std::vector<ProxyLogEntry> entries;
    };

    host_.RunGuardedKeyed(
        TaskLane::Query,
        "live_logs",
        [reqGen, latestGen, startEp, endEp, scope, level, search, drill, minSeq, minEpoch, fetchOverview, token](TelemetryCoordinator& coord) -> LogsPayload {
            LogsPayload out;
            auto isStale = [&]() {
                return !token || !token->IsAlive() || (latestGen && latestGen->load(std::memory_order_relaxed) != reqGen);
            };
            if (isStale()) return out;

            if (fetchOverview) {
                out.overviewStats = coord.QueryOverviewMerged(startEp, endEp);
                out.hasOverviewStats = true;
                if (isStale()) return out;
            }

            out.logsStreamConnected = coord.GetLiveSummary("ALL").proxyHealth.logsStreamConnected;
            out.latestSeq = coord.GetLatestLogSeq();
            out.entries = coord.QueryUnifiedLogsMerged(
                startEp, endEp, scope, level, search, drill, minSeq, minEpoch, true, 1500);
            if (isStale()) return out;
            out.valid = true;
            return out;
        },
        [this, reqGen, preserveScroll, isLiveAutoPoll](LogsPayload payload) mutable {
            if (reqGen == refreshGen_) {
                inFlightLogSeq_ = 0;
            }
            if (!payload.valid || reqGen != refreshGen_ || !IsLogsTab()) return;

            cachedLogsStreamConnected_ = payload.logsStreamConnected;
            if (payload.hasOverviewStats && host_.onOverviewStatsUpdated) {
                host_.onOverviewStatsUpdated(payload.overviewStats);
            }

            if (isLiveAutoPoll && IsLogsAutoUpdateHeld()) {
                if (!logsHasPendingUpdates_) {
                    logsHasPendingUpdates_ = true;
                    if (visible_) InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
                }
                return;
            }

            logsHasPendingUpdates_ = false;
            ClearLogTextSelection();

            uint64_t prevSelSeq = 0;
            std::string prevSelPayload;
            if (selectedLogRow_ >= 0 && selectedLogRow_ < static_cast<int>(logEntries_.size())) {
                prevSelSeq = logEntries_[selectedLogRow_].seq;
                prevSelPayload = logEntries_[selectedLogRow_].payload;
            }

            lastFetchedLogSeq_ = payload.latestSeq;
            logEntries_ = std::move(payload.entries);

            selectedLogRow_ = -1;
            if (!isLiveAutoPoll && (prevSelSeq > 0 || !prevSelPayload.empty())) {
                for (size_t i = 0; i < logEntries_.size(); ++i) {
                    if (prevSelSeq > 0 && logEntries_[i].seq == prevSelSeq) {
                        selectedLogRow_ = static_cast<int>(i);
                        break;
                    }
                    if (prevSelSeq == 0 && logEntries_[i].payload == prevSelPayload) {
                        selectedLogRow_ = static_cast<int>(i);
                        break;
                    }
                }
            }

            RebuildLogRowLayout();
            if (!preserveScroll) {
                logsScrollY_ = 0;
            }
            ClampLogsScroll();

            if (visible_) {
                bool filterBarMismatch = HasActiveLogFilterBar() != (rcBreadcrumbBar_.bottom > rcBreadcrumbBar_.top);
                if (filterBarMismatch) {
                    Layout(bounds_);
                }
                InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
            }
        });
}

void LiveConnectionsView::RebuildLogRowLayout() {
    logRowTops_.clear();
    logRowHeights_.clear();
    logRowTextsW_.clear();
    logRowLines_.clear();
    logsContentH_ = 0;
    auto& res = *host_.res;
    int vpW = std::max(0, static_cast<int>(rcLogsViewport_.right - rcLogsViewport_.left));
    logLayoutWidth_ = vpW;
    if (logEntries_.empty() || vpW <= res.S(40)) return;

    int padX = res.S(14);
    int scrollReserve = res.S(16);
    int bodyMaxW = std::max(res.S(80), vpW - padX * 2 - scrollReserve);

    HDC hdc = GetDC(host_.hwnd);
    HFONT bodyFont = res.fontMono ? res.fontMono : res.fontRegular;
    HGDIOBJ oldF = hdc ? SelectObject(hdc, bodyFont) : nullptr;
    int dwLineH = hdc ? DirectRender::GetFontLineHeightDWrite(hdc, bodyFont) : res.S(18);
    logLineH_ = std::max(res.S(22), dwLineH + res.S(5));
    logHeaderH_ = res.S(24);
    logPadTop_ = res.S(8);
    int padBot = res.S(9);

    auto wrapText = [&](const std::wstring& text) -> std::vector<LogWrappedLine> {
        std::vector<LogWrappedLine> spans;
        if (text.empty()) {
            spans.push_back({ 0, 0 });
            return spans;
        }
        if (!hdc || bodyMaxW <= 8) {
            spans.push_back({ 0, text.size() });
            return spans;
        }
        constexpr int kMaxLogLines = 8;
        size_t pos = 0;
        const size_t n = text.size();
        while (pos < n && static_cast<int>(spans.size()) < kMaxLogLines) {
            size_t nlPos = text.find_first_of(L"\r\n", pos);
            size_t segEnd = (nlPos == std::wstring::npos) ? n : nlPos;
            size_t segRem = segEnd - pos;
            if (segRem == 0) {
                spans.push_back({ pos, pos });
                pos = segEnd + 1;
                if (pos < n && text[segEnd] == L'\r' && text[pos] == L'\n') ++pos;
                continue;
            }
            int fit = 0;
            SIZE sz{};
            DWriteGetTextExtentEx(hdc, text.c_str() + pos, static_cast<int>(segRem), bodyMaxW, &fit, &sz);
            if (fit <= 0) fit = 1;
            size_t lineEnd = pos + static_cast<size_t>(fit);
            if (lineEnd < segEnd) {
                size_t brk = lineEnd;
                while (brk > pos && text[brk - 1] != L' ' && text[brk - 1] != L'\t') --brk;
                if (brk > pos && (brk - pos) * 10 >= static_cast<size_t>(fit) * 5) {
                    lineEnd = brk;
                }
            }
            spans.push_back({ pos, lineEnd });
            pos = lineEnd;
            if (pos == segEnd && nlPos != std::wstring::npos) {
                ++pos;
                if (pos < n && text[segEnd] == L'\r' && text[pos] == L'\n') ++pos;
            }
        }
        if (spans.empty()) spans.push_back({ 0, 0 });
        return spans;
    };

    logRowTops_.reserve(logEntries_.size());
    logRowHeights_.reserve(logEntries_.size());
    logRowTextsW_.reserve(logEntries_.size());
    logRowLines_.reserve(logEntries_.size());
    int y = 0;
    for (const auto& entry : logEntries_) {
        std::wstring wt = Utf8ToWide(entry.payload);
        auto spans = wrapText(wt);
        int lines = std::max(1, static_cast<int>(spans.size()));
        int rowH = logPadTop_ + logHeaderH_ + lines * logLineH_ + padBot;
        logRowTops_.push_back(y);
        logRowHeights_.push_back(rowH);
        logRowTextsW_.push_back(std::move(wt));
        logRowLines_.push_back(std::move(spans));
        y += rowH;
    }
    logsContentH_ = y;

    if (hdc) {
        if (oldF) SelectObject(hdc, oldF);
        ReleaseDC(host_.hwnd, hdc);
    }
}

void LiveConnectionsView::ClampLogsScroll() {
    int vpH = std::max(0, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
    int maxScroll = std::max(0, logsContentH_ - vpH);
    logsScrollY_ = std::clamp(logsScrollY_, 0, maxScroll);
}

bool LiveConnectionsView::IsLogsAtNewestEdge() const {
    return !IsLogsTab() || logsScrollY_ <= 0;
}

bool LiveConnectionsView::IsLogsAutoUpdateHeld() const {
    return host_.state->liveLogsPaused || draggingLogThumb_ || draggingLogText_ || logsLockedByClick_ || !IsLogsAtNewestEdge();
}

void LiveConnectionsView::UnlockLogsLiveAndCatchUp() {
    bool wasHeld = logsLockedByClick_ || logsHasPendingUpdates_;
    logsLockedByClick_ = false;
    logsHasPendingUpdates_ = false;
    uint64_t latestSeq = host_.coordinator->GetLatestLogSeq();
    if (!host_.state->liveLogsPaused && latestSeq != lastFetchedLogSeq_) {
        RequestLogsRefresh(false, false, false);
    } else if (wasHeld && visible_) {
        InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
    }
}

void LiveConnectionsView::ClearLogTextSelection() {
    logSelAnchor_ = {};
    logSelCaret_ = {};
    draggingLogText_ = false;
}

bool LiveConnectionsView::HasLogTextSelection() const {
    return logSelAnchor_.IsValid() && logSelCaret_.IsValid() && logSelAnchor_ != logSelCaret_;
}

std::wstring LiveConnectionsView::GetSelectedLogTextW() const {
    if (!HasLogTextSelection() || logRowTextsW_.empty()) return {};
    LogTextPos a = (logSelAnchor_ < logSelCaret_) ? logSelAnchor_ : logSelCaret_;
    LogTextPos b = (logSelAnchor_ < logSelCaret_) ? logSelCaret_ : logSelAnchor_;
    int maxRow = static_cast<int>(logRowTextsW_.size()) - 1;
    a.row = std::clamp(a.row, 0, maxRow);
    b.row = std::clamp(b.row, 0, maxRow);
    if (a.row > b.row) std::swap(a, b);
    a.offset = std::min(a.offset, logRowTextsW_[a.row].size());
    b.offset = std::min(b.offset, logRowTextsW_[b.row].size());
    if (a.row == b.row) {
        if (b.offset <= a.offset) return {};
        return logRowTextsW_[a.row].substr(a.offset, b.offset - a.offset);
    }
    std::wstring out = logRowTextsW_[a.row].substr(a.offset);
    for (int r = a.row + 1; r < b.row; ++r) {
        out.append(L"\r\n");
        out.append(logRowTextsW_[r]);
    }
    out.append(L"\r\n");
    out.append(logRowTextsW_[b.row].substr(0, b.offset));
    return out;
}

LiveConnectionsView::LogTextPos LiveConnectionsView::HitTestLogTextPos(POINT pt) const {
    if (!IsLogsTab() || logRowTextsW_.empty() || logRowTops_.empty()) return {};
    int contentY = (pt.y - rcLogsViewport_.top) + logsScrollY_;
    int row = 0;
    if (contentY <= 0) {
        row = 0;
    } else if (contentY >= logsContentH_) {
        row = static_cast<int>(logRowTextsW_.size()) - 1;
        return { row, logRowTextsW_[row].size() };
    } else {
        auto it = std::upper_bound(logRowTops_.begin(), logRowTops_.end(), contentY);
        row = (it == logRowTops_.begin()) ? 0 : static_cast<int>((it - logRowTops_.begin()) - 1);
        row = std::clamp(row, 0, static_cast<int>(logRowTextsW_.size()) - 1);
    }

    const auto& fullText = logRowTextsW_[row];
    const auto& lines = logRowLines_[row];
    if (fullText.empty() || lines.empty()) return { row, 0 };

    auto& res = *host_.res;
    int innerL = rcLogsViewport_.left + res.S(14);
    int rowTop = rcLogsViewport_.top + logRowTops_[row] - logsScrollY_;
    int bodyTop = rowTop + logPadTop_ + logHeaderH_;
    int lineIdx = 0;
    if (pt.y >= bodyTop && logLineH_ > 0) {
        lineIdx = std::clamp((static_cast<int>(pt.y) - bodyTop) / logLineH_, 0, static_cast<int>(lines.size()) - 1);
    }
    const auto& span = lines[lineIdx];
    size_t lineLen = (span.end > span.start) ? (span.end - span.start) : 0;
    int dx = static_cast<int>(pt.x) - innerL;
    if (dx <= 0 || lineLen == 0) return { row, span.start };

    HDC hdc = GetDC(host_.hwnd);
    if (!hdc) return { row, span.start };
    HFONT bodyFont = res.fontMono ? res.fontMono : res.fontRegular;
    HGDIOBJ oldF = SelectObject(hdc, bodyFont);
    const wchar_t* linePtr = fullText.c_str() + span.start;
    int fit = 0;
    SIZE sz{};
    DWriteGetTextExtentEx(hdc, linePtr, static_cast<int>(lineLen), dx, &fit, &sz);
    fit = std::clamp(fit, 0, static_cast<int>(lineLen));
    if (fit < static_cast<int>(lineLen)) {
        SIZE prevSz{}, nextSz{};
        if (fit > 0) DWriteGetTextExtent(hdc, linePtr, fit, &prevSz);
        DWriteGetTextExtent(hdc, linePtr, fit + 1, &nextSz);
        int midX = (prevSz.cx + nextSz.cx) / 2;
        if (dx >= midX) ++fit;
    }
    SelectObject(hdc, oldF);
    ReleaseDC(host_.hwnd, hdc);
    return { row, span.start + static_cast<size_t>(fit) };
}

void LiveConnectionsView::SelectLogWordAt(POINT pt) {
    LogTextPos pos = HitTestLogTextPos(pt);
    if (!pos.IsValid() || pos.row >= static_cast<int>(logRowTextsW_.size())) return;
    const auto& text = logRowTextsW_[pos.row];
    if (text.empty()) return;
    size_t idx = std::min(pos.offset, text.size() - 1);
    auto isWordChar = [](wchar_t c) {
        return iswalnum(c) || c == L'.' || c == L'-' || c == L'_' || c >= 0x4E00;
    };
    size_t a = idx;
    size_t b = idx + 1;
    if (isWordChar(text[idx])) {
        while (a > 0 && isWordChar(text[a - 1])) --a;
        while (b < text.size() && isWordChar(text[b])) ++b;
    } else if (iswspace(text[idx])) {
        while (a > 0 && iswspace(text[a - 1])) --a;
        while (b < text.size() && iswspace(text[b])) ++b;
    }
    selectedLogRow_ = pos.row;
    logsLockedByClick_ = true;
    logSelAnchor_ = { pos.row, a };
    logSelCaret_ = { pos.row, b };
    if (visible_) {
        InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
        InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
    }
}

void LiveConnectionsView::CopyLogSelectionToClipboard() {
    std::wstring sel = GetSelectedLogTextW();
    if (sel.empty()) return;
    CopyTextToClipboard(host_.hwnd, sel);
    if (host_.onShowToast) host_.onShowToast(Localization::TW("Ctx.TextCopied"), false);
}

int LiveConnectionsView::HitTestLogRow(POINT pt) const {
    if (!IsLogsTab() || logEntries_.empty() || !PtIn(rcLogsViewport_, pt)) return -1;
    if (rcLogsScrollTrack_.right > rcLogsScrollTrack_.left && pt.x >= rcLogsScrollTrack_.left - host_.res->S(4)) return -1;
    int contentY = (pt.y - rcLogsViewport_.top) + logsScrollY_;
    if (contentY < 0 || contentY >= logsContentH_) return -1;
    auto it = std::upper_bound(logRowTops_.begin(), logRowTops_.end(), contentY);
    if (it == logRowTops_.begin()) return -1;
    size_t idx = static_cast<size_t>((it - logRowTops_.begin()) - 1);
    if (idx < logRowHeights_.size() && contentY < logRowTops_[idx] + logRowHeights_[idx]) {
        return static_cast<int>(idx);
    }
    return -1;
}

RECT LiveConnectionsView::LogRowViewportRect(int rowIdx) const {
    if (rowIdx < 0 || rowIdx >= static_cast<int>(logRowTops_.size()) || rowIdx >= static_cast<int>(logRowHeights_.size())) {
        return {};
    }
    int rowTop = rcLogsViewport_.top + logRowTops_[static_cast<size_t>(rowIdx)] - logsScrollY_;
    int rowBot = rowTop + logRowHeights_[static_cast<size_t>(rowIdx)];
    RECT rc{ rcLogsViewport_.left, rowTop, rcLogsViewport_.right, rowBot };
    RECT clipped{};
    if (!IntersectRect(&clipped, &rc, &rcLogsViewport_)) return {};
    return clipped;
}

RowActionTarget LiveConnectionsView::BuildLogRowTarget(int idx) const {
    RowActionTarget t;
    if (idx < 0 || idx >= static_cast<int>(logEntries_.size())) return t;
    const auto& e = logEntries_[idx];
    t.process = e.process;
    t.host = e.host;
    t.destIp = e.destIp;
    t.destPort = e.destPort;
    t.sourceIp = e.sourceIp;
    t.protocol = e.protocol;
    t.rule = e.rule;
    t.outbound = e.outbound;
    if (!e.host.empty()) {
        t.preferredDimension = "host";
        t.primaryName = e.host;
    } else if (!e.destIp.empty()) {
        t.preferredDimension = "dest_ip";
        t.primaryName = e.destIp;
    } else if (!e.process.empty() && e.process != "<system/unknown>") {
        t.preferredDimension = "process";
        t.primaryName = e.process;
    } else {
        t.canDrill = false;
    }
    return t;
}

bool LiveConnectionsView::IsLogActionEnabled(int actionIdx) const {
    if (actionIdx == 0) {
        return HasLogTextSelection() || (selectedLogRow_ >= 0 && selectedLogRow_ < static_cast<int>(logEntries_.size()));
    }
    if (selectedLogRow_ < 0 || selectedLogRow_ >= static_cast<int>(logEntries_.size())) return false;
    RowActionTarget t = BuildLogRowTarget(selectedLogRow_);
    switch (actionIdx) {
        case 1: {
            RuleCandidateContext rctx;
            rctx.process = t.process;
            rctx.host = t.host;
            rctx.destIp = t.destIp;
            rctx.destPort = t.destPort;
            rctx.sourceIp = t.sourceIp;
            return !t.preferredDimension.empty() && ProxyRuleGenerator::CanBuildRule(rctx, t.preferredDimension);
        }
        case 2:
            return ProxyRuleGenerator::IsUsableValue(t.process)
                || ProxyRuleGenerator::IsUsableValue(t.host)
                || ProxyRuleGenerator::IsUsableValue(t.destIp)
                || t.destPort > 0;
        default:
            return false;
    }
}

void LiveConnectionsView::CopyLogEntryToClipboard(const ProxyLogEntry& e) {
    std::wstring line = FormatEventTimeShortW(e.timestampEpoch) + L" " + Utf8ToWide(e.level) + L"\r\n" + Utf8ToWide(e.payload);
    CopyTextToClipboard(host_.hwnd, line);
    if (host_.onShowToast) host_.onShowToast(Localization::TW("Ctx.TextCopied"), false);
}

void LiveConnectionsView::CopyLogRowToClipboard(int idx) {
    if (idx < 0 || idx >= static_cast<int>(logEntries_.size())) return;
    CopyLogEntryToClipboard(logEntries_[idx]);
}

void LiveConnectionsView::ShowLogRowContextMenu(int idx, POINT screenPt) {
    if (idx < 0 || idx >= static_cast<int>(logEntries_.size())) return;
    ProxyLogEntry entryCopy = logEntries_[idx];
    RowActionTarget target = BuildLogRowTarget(idx);

    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    enum : UINT { kCopySel = 6100, kCopyLog = 6101, kBuildRule = 6104, kAddWatch = 6105, kOpenDir = 6106 };

    if (HasLogTextSelection()) {
        AppendMenuW(menu, MF_STRING, kCopySel, Localization::TW("Audit.Logs.CopySelected").c_str());
    }
    AppendMenuW(menu, MF_STRING, kCopyLog, Localization::TW("Audit.Logs.CopyLine").c_str());

    bool hasProc = !entryCopy.process.empty() && ProxyRuleGenerator::IsUsableValue(entryCopy.process) && !LanDeviceService::IsRemoteProcessTag(entryCopy.process);
    RuleCandidateContext rctx;
    rctx.process = target.process;
    rctx.host = target.host;
    rctx.destIp = target.destIp;
    rctx.destPort = target.destPort;
    rctx.sourceIp = target.sourceIp;
    bool canRule = !target.preferredDimension.empty() && ProxyRuleGenerator::CanBuildRule(rctx, target.preferredDimension);
    bool canWatch = ProxyRuleGenerator::IsUsableValue(target.process) || ProxyRuleGenerator::IsUsableValue(target.host) || ProxyRuleGenerator::IsUsableValue(target.destIp) || target.destPort > 0;
    if (canRule || canWatch || hasProc) {
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        if (canRule) AppendMenuW(menu, MF_STRING, kBuildRule, Localization::TW("Ctx.OpenRuleBuilder").c_str());
        if (canWatch) AppendMenuW(menu, MF_STRING, kAddWatch, Localization::TW("Ctx.AddToWatchlist").c_str());
        if (hasProc) AppendMenuW(menu, MF_STRING, kOpenDir, Localization::TW("Ctx.OpenProcessDir").c_str());
    }

    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, screenPt.x, screenPt.y, 0, host_.hwnd, nullptr);
    DestroyMenu(menu);

    switch (cmd) {
        case kCopySel: CopyLogSelectionToClipboard(); break;
        case kCopyLog: CopyLogEntryToClipboard(entryCopy); break;
        case kBuildRule:
            if (host_.onOpenRuleBuilder) host_.onOpenRuleBuilder(target);
            break;
        case kAddWatch:
            if (host_.onAddToWatchlist) host_.onAddToWatchlist(target);
            break;
        case kOpenDir:
            if (host_.onOpenProcessFolder) host_.onOpenProcessFolder(entryCopy.process);
            break;
        default: break;
    }
}

void LiveConnectionsView::Paint(HDC hdc, Gdiplus::Graphics& g) {
    if (!visible_) return;
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    SetBkMode(hdc, TRANSPARENT);

    DrawElevatedCard(g, rcTableCard_, res.Sf(6.0f));

    // 1. 顶部双模式分段槽：[ 日志 | 实时连接 ]
    DrawRoundRectAA(g, rcTabDock_, res.Sf(5.0f), ToGpColor(pal.bgDockTrack), ToGpColor(pal.borderSubtle), 1.0f);
    HGDIOBJ oldF = SelectObject(hdc, res.fontSmall);
    for (int i = 0; i < 2; ++i) {
        bool active = (host_.state->liveTab == i);
        bool hov = (hoveredTab_ == i);
        if (active) DrawRoundRectAA(g, rcTabBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgSurface), ToGpColor(pal.borderSubtle), 1.0f);
        else if (hov) DrawRoundRectAA(g, rcTabBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, active ? acc.base : pal.textSecondary);
        RECT tr = rcTabBtns_[i];
        std::wstring lbl = Localization::TW(kTabLocKeys[i]);
        DWriteDrawText(hdc, lbl.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, lbl, tr);
    }

    if (IsLogsTab()) {
        PaintLogsToolbar(hdc, g);
        PaintLogsBreadcrumbs(hdc, g);
        SelectObject(hdc, oldF);
        PaintLogsViewport(hdc, g);
        PaintLogsActionBar(hdc, g);
    } else {
        PaintConnectionsToolbar(hdc, g);
        SelectObject(hdc, oldF);
    }
}

void LiveConnectionsView::PaintConnectionsToolbar(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();

    // 暂停记录/继续记录按钮（空心强调描边，带播放/暂停矢量图标）
    if (rcPauseBtn_.right > rcPauseBtn_.left) {
        bool paused = host_.state->livePaused;
        Gdiplus::Color bg = (!paused && hoveredPause_) ? ToGpColor(pal.bgHover) : (paused ? Gdiplus::Color(0, 0, 0, 0) : ToGpColor(pal.bgSurface));
        COLORREF bd = paused ? acc.base : pal.borderStrong;
        COLORREF fg = paused ? acc.base : pal.textPrimary;
        DrawRoundRectAA(g, rcPauseBtn_, res.Sf(6.0f), bg, ToGpColor(bd), 1.0f);
        float isz = res.Sf(12.0f);
        float ix = static_cast<float>(rcPauseBtn_.left + res.S(9));
        float iy = static_cast<float>(rcPauseBtn_.top) + (static_cast<float>(rcPauseBtn_.bottom - rcPauseBtn_.top) - isz) * 0.5f;
        DrawVectorIcon(g, paused ? VectorIconId::Play : VectorIconId::Pause, ix, iy, isz, fg, 1.5f);
        SelectObject(hdc, paused ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, fg);
        RECT tr = { rcPauseBtn_.left + res.S(24), rcPauseBtn_.top, rcPauseBtn_.right - res.S(6), rcPauseBtn_.bottom };
        std::wstring pauseTxt = Localization::TW(paused ? "Live.Resume" : "Live.Pause");
        DWriteDrawText(hdc, pauseTxt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, pauseTxt, tr);
    }

    // 活跃连接计数
    if (rcLiveCount_.right > rcLiveCount_.left) {
        bool paused = host_.state->livePaused;
        std::wstring cntTxt = Localization::F2W("Audit.LiveCount",
            std::to_wstring(filteredRows_.size()), std::to_wstring(rawSnapshot_.size()));
        if (paused) cntTxt = Localization::TW("Live.PausedTag") + L" · " + cntTxt;
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, paused ? acc.base : pal.textSecondary);
        RECT cntRc = rcLiveCount_;
        DWriteDrawText(hdc, cntTxt.c_str(), -1, &cntRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, cntTxt, cntRc);
    }

    // 搜索框
    DrawModernInputBoxAA(g, rcSearchBox_, GetFocus() == editSearch_, false, res.dpi);
    DrawVectorIcon(g, VectorIconId::Search,
        static_cast<float>(rcSearchBox_.left + res.S(8)),
        static_cast<float>(rcSearchBox_.top + (rcSearchBox_.bottom - rcSearchBox_.top - res.S(14)) / 2),
        res.Sf(14.0f), pal.textMuted, 1.5f);
    if (!host_.state->liveSearch.empty()) {
        if (hoveredSearchClear_) DrawRoundRectAA(g, rcSearchClear_, res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        DrawVectorIcon(g, VectorIconId::Close,
            static_cast<float>(rcSearchClear_.left + res.S(5)),
            static_cast<float>(rcSearchClear_.top + res.S(5)),
            res.Sf(10.0f), hoveredSearchClear_ ? pal.textPrimary : pal.textMuted, 1.5f);
    }
}

void LiveConnectionsView::PaintLogsToolbar(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();

    if (rcLogLevelDock_.right > rcLogLevelDock_.left) {
        DrawRoundRectAA(g, rcLogLevelDock_, res.Sf(5.0f), ToGpColor(pal.bgDockTrack), ToGpColor(pal.borderSubtle), 1.0f);
        for (int i = 0; i < kLogLevelCount; ++i) {
            bool active = EqualsIgnoreCase(host_.state->liveLogLevel, kLogLevelValues[i]);
            bool hov = (hoveredLogLevel_ == i);
            if (active) {
                DrawRoundRectAA(g, rcLogLevelBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgSurface), ToGpColor(pal.borderSubtle), 1.0f);
            } else if (hov) {
                DrawRoundRectAA(g, rcLogLevelBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            }
            COLORREF activeCol = LogLevelSemanticColor(kLogLevelValues[i], pal, acc);
            SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
            SetTextColor(hdc, active ? activeCol : pal.textSecondary);
            RECT tr = rcLogLevelBtns_[i];
            DWriteDrawText(hdc, Localization::TW(kLogLevelLocKeys[i]).c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        }
    }

    if (rcLogPauseBtn_.right > rcLogPauseBtn_.left) {
        bool paused = host_.state->liveLogsPaused;
        bool hov = (hoveredLogBtn_ == 0);
        Gdiplus::Color bg = (!paused && hov) ? ToGpColor(pal.bgHover) : Gdiplus::Color(0, 0, 0, 0);
        COLORREF bd = paused ? acc.base : pal.borderStrong;
        COLORREF fg = paused ? acc.base : pal.textPrimary;
        DrawRoundRectAA(g, rcLogPauseBtn_, res.Sf(6.0f), bg, ToGpColor(bd), 1.0f);
        float isz = res.Sf(12.0f);
        float ix = static_cast<float>(rcLogPauseBtn_.left + res.S(9));
        float iy = static_cast<float>(rcLogPauseBtn_.top) + (static_cast<float>(rcLogPauseBtn_.bottom - rcLogPauseBtn_.top) - isz) * 0.5f;
        DrawVectorIcon(g, paused ? VectorIconId::Play : VectorIconId::Pause, ix, iy, isz, fg, 1.5f);
        SelectObject(hdc, paused ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, fg);
        RECT tr = { rcLogPauseBtn_.left + res.S(24), rcLogPauseBtn_.top, rcLogPauseBtn_.right - res.S(6), rcLogPauseBtn_.bottom };
        DWriteDrawText(hdc, Localization::TW(paused ? "Live.Resume" : "Live.Pause").c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }

    if (rcLogOrderBtn_.right > rcLogOrderBtn_.left) {
        bool hov = (hoveredLogBtn_ == 1);
        bool awayFromLatest = (!IsLogsAtNewestEdge() || logsLockedByClick_ || logsHasPendingUpdates_);
        COLORREF bd = awayFromLatest ? acc.base : pal.borderStrong;
        COLORREF fg = awayFromLatest ? acc.base : (hov ? pal.textPrimary : pal.textBody);
        DrawRoundRectAA(g, rcLogOrderBtn_, res.Sf(6.0f),
            ToGpColor(hov ? pal.bgHover : pal.bgSurface),
            ToGpColor(bd), 1.0f);
        float isz = res.Sf(15.0f);
        float ix = static_cast<float>(rcLogOrderBtn_.left) + (static_cast<float>(rcLogOrderBtn_.right - rcLogOrderBtn_.left) - isz) * 0.5f;
        float iy = static_cast<float>(rcLogOrderBtn_.top) + (static_cast<float>(rcLogOrderBtn_.bottom - rcLogOrderBtn_.top) - isz) * 0.5f;
        DrawVectorIcon(g, VectorIconId::BackToTop, ix, iy, isz, fg, 1.65f);
        if (host_.tooltip) {
            host_.tooltip->RegisterRect(rcLogOrderBtn_, Localization::TW("Audit.Logs.BackToLatest"));
        }
    }

    if (rcLogRestoreBtn_.right > rcLogRestoreBtn_.left) {
        bool hov = (hoveredLogBtn_ == 2);
        DrawRoundRectAA(g, rcLogRestoreBtn_, res.Sf(6.0f),
            ToGpColor(hov ? pal.bgHover : pal.bgSurface),
            ToGpColor(pal.borderStrong), 1.0f);
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, acc.base);
        RECT tr = rcLogRestoreBtn_;
        DWriteDrawText(hdc, Localization::TW("Audit.Logs.Restore").c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }

    if (rcLogClearBtn_.right > rcLogClearBtn_.left) {
        bool hov = (hoveredLogBtn_ == 3);
        COLORREF bg = hov ? acc.hover : acc.base;
        DrawRoundRectAA(g, rcLogClearBtn_, res.Sf(6.0f), ToGpColor(bg), ToGpColor(bg), 0.0f);
        SelectObject(hdc, res.fontSmallBold);
        SetTextColor(hdc, RGB(255, 255, 255));
        RECT tr = rcLogClearBtn_;
        DWriteDrawText(hdc, Localization::TW("Audit.Logs.Clear").c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }

    // 搜索框（含清除 × 与显式「搜索」提交按钮）
    DrawModernInputBoxAA(g, rcSearchBox_, GetFocus() == editSearch_, false, res.dpi);
    DrawVectorIcon(g, VectorIconId::Search,
        static_cast<float>(rcSearchBox_.left + res.S(7)),
        static_cast<float>(rcSearchBox_.top + (rcSearchBox_.bottom - rcSearchBox_.top - res.S(13)) / 2),
        res.Sf(13.0f), pal.textMuted, 1.5f);
    if (!host_.state->liveLogSearch.empty()) {
        if (hoveredSearchClear_) DrawRoundRectAA(g, rcSearchClear_, res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        DrawVectorIcon(g, VectorIconId::Close,
            static_cast<float>(rcSearchClear_.left + res.S(4)),
            static_cast<float>(rcSearchClear_.top + res.S(4)),
            res.Sf(10.0f), hoveredSearchClear_ ? pal.textPrimary : pal.textMuted, 1.5f);
    }
    if (rcSearchSubmit_.right > rcSearchSubmit_.left) {
        bool hasQuery = !host_.state->liveLogSearch.empty();
        COLORREF sBg = hasQuery
            ? (hoveredSearchSubmit_ ? acc.hover : acc.base)
            : (hoveredSearchSubmit_ ? pal.bgHover : pal.bgSurfaceAlt);
        COLORREF sBd = hasQuery ? sBg : pal.borderSubtle;
        COLORREF sFg = hasQuery ? RGB(255, 255, 255) : pal.textSecondary;
        DrawRoundRectAA(g, rcSearchSubmit_, res.Sf(4.0f), ToGpColor(sBg), ToGpColor(sBd), hasQuery ? 0.0f : 1.0f);
        SelectObject(hdc, hasQuery ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, sFg);
        RECT sr = rcSearchSubmit_;
        DWriteDrawText(hdc, Localization::TW("Audit.SearchBtn").c_str(), -1, &sr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }
}

void LiveConnectionsView::PaintLogsBreadcrumbs(HDC hdc, Gdiplus::Graphics& g) {
    if (!HasActiveLogFilterBar() || logChips_.empty()) return;
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();

    for (size_t i = 0; i < logChips_.size(); ++i) {
        const auto& c = logChips_[i];
        bool isClear = (c.field == "clearAll");
        bool isHov = (hoveredChip_ == static_cast<int>(i));
        if (isClear) {
            COLORREF bd = isHov ? pal.dangerBorder : pal.borderSubtle;
            COLORREF fg = isHov ? pal.dangerFg : pal.textSecondary;
            DrawRoundRectAA(g, c.rect, res.Sf(4.0f), Gdiplus::Color(0, 0, 0, 0), ToGpColor(bd), 1.0f);
            SelectObject(hdc, res.fontSmall);
            SetTextColor(hdc, fg);
            RECT tr = c.rect;
            DWriteDrawText(hdc, c.label.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            continue;
        }

        bool hovBody = isHov && !hoveredChipClose_;
        bool hovClose = isHov && hoveredChipClose_;
        COLORREF bd = hovBody ? acc.base : pal.borderStrong;
        COLORREF fg = hovBody ? acc.base : pal.textPrimary;
        DrawRoundRectAA(g, c.rect, res.Sf(4.0f), Gdiplus::Color(0, 0, 0, 0), ToGpColor(bd), 1.0f);

        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, fg);
        RECT tr = { c.bodyRect.left + res.S(12), c.bodyRect.top, c.bodyRect.right - res.S(6), c.bodyRect.bottom };
        DWriteDrawText(hdc, c.label.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, c.label, tr);

        Gdiplus::Pen divPen(ToGpColor(hovBody ? acc.disabled : pal.borderSubtle), 1.0f);
        float dx = static_cast<float>(c.closeRect.left - res.S(1));
        g.DrawLine(&divPen, dx, static_cast<float>(c.rect.top + res.S(6)), dx, static_cast<float>(c.rect.bottom - res.S(6)));

        if (hovClose) {
            DrawRoundRectAA(g, c.closeRect, res.Sf(3.0f), Gdiplus::Color(0, 0, 0, 0), ToGpColor(pal.dangerBorder), 1.0f);
        }
        float xSz = res.Sf(8.5f);
        DrawVectorIcon(g, VectorIconId::Close,
            static_cast<float>(c.closeRect.left) + (static_cast<float>(c.closeRect.right - c.closeRect.left) - xSz) * 0.5f,
            static_cast<float>(c.closeRect.top) + (static_cast<float>(c.closeRect.bottom - c.closeRect.top) - xSz) * 0.5f,
            xSz, hovClose ? pal.dangerFg : (hovBody ? acc.base : pal.textMuted), 1.5f);
    }
}

void LiveConnectionsView::PaintLogsViewport(HDC hdc, Gdiplus::Graphics& g) {
    rcLogsScrollTrack_ = {};
    rcLogsScrollThumb_ = {};
    if (rcLogsViewport_.right <= rcLogsViewport_.left || rcLogsViewport_.bottom <= rcLogsViewport_.top) return;

    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    SetBkMode(hdc, TRANSPARENT);

    Gdiplus::Pen topSep(ToGpColor(pal.borderSubtle), 1.0f);
    g.DrawLine(&topSep,
        static_cast<float>(rcLogsViewport_.left),
        static_cast<float>(rcLogsViewport_.top) + 0.5f,
        static_cast<float>(rcLogsViewport_.right),
        static_cast<float>(rcLogsViewport_.top) + 0.5f);

    int vpH = std::max(0, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
    int vpW = std::max(0, static_cast<int>(rcLogsViewport_.right - rcLogsViewport_.left));
    if (vpW != logLayoutWidth_) {
        RebuildLogRowLayout();
        ClampLogsScroll();
    }

    HGDIOBJ oldF = SelectObject(hdc, res.fontRegular);

    if (logEntries_.empty()) {
        SetTextColor(hdc, pal.textMuted);
        RECT emp = rcLogsViewport_;
        DWriteDrawText(hdc, Localization::TW("Audit.Logs.Empty").c_str(), -1, &emp, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        SelectObject(hdc, oldF);
        return;
    }

    auto hlKws = ActiveLogHighlightKeywordsW();
    std::vector<std::wstring> lowHlKws;
    lowHlKws.reserve(hlKws.size());
    for (const auto& kw : hlKws) {
        if (kw.empty()) continue;
        std::wstring low = kw;
        for (auto& ch : low) ch = static_cast<wchar_t>(towlower(ch));
        lowHlKws.push_back(std::move(low));
    }
    std::wstring lowTextBuf;
    int padX = res.S(14);
    int scrollReserve = res.S(16);
    int contentR = rcLogsViewport_.right - padX - scrollReserve;

    int savedDc = SaveDC(hdc);
    IntersectClipRect(hdc, rcLogsViewport_.left, rcLogsViewport_.top + 1, rcLogsViewport_.right, rcLogsViewport_.bottom);
    Gdiplus::GraphicsState gState = g.Save();
    g.SetClip(Gdiplus::Rect(
        rcLogsViewport_.left,
        rcLogsViewport_.top + 1,
        vpW,
        std::max(0, vpH - 1)));

    size_t firstIdx = 0;
    if (!logRowTops_.empty()) {
        auto it = std::upper_bound(logRowTops_.begin(), logRowTops_.end(), logsScrollY_);
        if (it != logRowTops_.begin()) firstIdx = static_cast<size_t>((it - logRowTops_.begin()) - 1);
    }

    bool hasTextSel = HasLogTextSelection();
    LogTextPos selStart{}, selEnd{};
    if (hasTextSel) {
        selStart = (logSelAnchor_ < logSelCaret_) ? logSelAnchor_ : logSelCaret_;
        selEnd = (logSelAnchor_ < logSelCaret_) ? logSelCaret_ : logSelAnchor_;
    }

    auto findMatchRanges = [&lowTextBuf](const std::wstring& text, const std::vector<std::wstring>& preLowerKws) {
        std::vector<std::pair<size_t, size_t>> ranges;
        if (text.empty() || preLowerKws.empty()) return ranges;
        lowTextBuf.resize(text.size());
        for (size_t k = 0; k < text.size(); ++k) {
            lowTextBuf[k] = static_cast<wchar_t>(towlower(text[k]));
        }
        for (const auto& lowKw : preLowerKws) {
            if (lowKw.empty()) continue;
            size_t pos = 0;
            while ((pos = lowTextBuf.find(lowKw, pos)) != std::wstring::npos) {
                ranges.push_back({ pos, pos + lowKw.size() });
                pos += lowKw.size();
            }
        }
        if (ranges.size() > 1) {
            std::sort(ranges.begin(), ranges.end());
            std::vector<std::pair<size_t, size_t>> merged;
            merged.reserve(ranges.size());
            for (const auto& r : ranges) {
                if (merged.empty() || r.first > merged.back().second) merged.push_back(r);
                else merged.back().second = std::max(merged.back().second, r.second);
            }
            ranges.swap(merged);
        }
        return ranges;
    };

    HFONT bodyFont = res.fontMono ? res.fontMono : res.fontRegular;
    SelectObject(hdc, bodyFont);
    int bodyH = DirectRender::GetFontLineHeightDWrite(hdc, bodyFont);
    int textOffsetY = std::max(0, (logLineH_ - bodyH) / 2);

    Gdiplus::Pen rowHair(ToGpColor(pal.hairline), 1.0f);
    for (size_t i = firstIdx; i < logEntries_.size() && i < logRowTops_.size(); ++i) {
        int rowTop = rcLogsViewport_.top + logRowTops_[i] - logsScrollY_;
        int rowH = logRowHeights_[i];
        int rowBot = rowTop + rowH;
        if (rowTop > rcLogsViewport_.bottom) break;
        if (rowBot < rcLogsViewport_.top) continue;

        const auto& e = logEntries_[i];
        bool isSel = (selectedLogRow_ == static_cast<int>(i));
        bool isHov = (hoveredLogRow_ == static_cast<int>(i));

        RECT rowRc = { rcLogsViewport_.left, rowTop, rcLogsViewport_.right - scrollReserve + res.S(2), rowBot };
        int rowX = static_cast<int>(rowRc.left);
        int rowY = static_cast<int>(rowRc.top);
        int rowW = static_cast<int>(rowRc.right - rowRc.left);
        int rowBoxH = static_cast<int>(rowRc.bottom - rowRc.top);
        COLORREF rowBg = pal.bgSurface;
        if (isSel) {
            rowBg = pal.bgRowSelected;
            Gdiplus::SolidBrush selBr(ToGpColor(rowBg));
            g.FillRectangle(&selBr, rowX, rowY, rowW, rowBoxH);
            Gdiplus::SolidBrush barBr(ToGpColor(acc.base));
            g.FillRectangle(&barBr, rowX, rowY + res.S(4), res.S(3), std::max(res.S(8), rowH - res.S(8)));
        } else if (isHov) {
            rowBg = pal.bgHover;
            Gdiplus::SolidBrush hovBr(ToGpColor(rowBg));
            g.FillRectangle(&hovBr, rowX, rowY, rowW, rowBoxH);
        } else if (i % 2 == 1) {
            rowBg = pal.bgRowAlt;
            Gdiplus::SolidBrush altBr(ToGpColor(rowBg));
            g.FillRectangle(&altBr, rowX, rowY, rowW, rowBoxH);
        }

        int innerL = rcLogsViewport_.left + padX;
        int metaTop = rowTop + logPadTop_;
        int metaBot = metaTop + logHeaderH_ - res.S(2);

        std::wstring tsTxt = FormatEventTimeShortW(e.timestampEpoch);
        SelectObject(hdc, res.fontMonoSmall ? res.fontMonoSmall : res.fontSmall);
        SIZE tsz{};
        DWriteGetTextExtent(hdc, tsTxt.c_str(), static_cast<int>(tsTxt.size()), &tsz);
        RECT tsRc = { innerL, metaTop, innerL + tsz.cx + res.S(4), metaBot };
        DrawHighlightedTextMultiW(hdc, tsTxt, hlKws, tsRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX, pal.textMuted, res.dpi, isSel);

        std::wstring lvlTxt = Utf8ToWide(e.level.empty() ? "INFO" : e.level);
        COLORREF lvlCol = LogLevelSemanticColor(e.level, pal, acc);
        SelectObject(hdc, res.fontSmallBold);
        SIZE lsz{};
        DWriteGetTextExtent(hdc, lvlTxt.c_str(), static_cast<int>(lvlTxt.size()), &lsz);
        RECT lvlRc = { tsRc.right + res.S(8), metaTop, tsRc.right + res.S(8) + lsz.cx + res.S(6), metaBot };
        DrawHighlightedTextMultiW(hdc, lvlTxt, hlKws, lvlRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX, lvlCol, res.dpi, isSel);

        SelectObject(hdc, bodyFont);
        COLORREF bodyCol = (e.eventKind == "DIAL_ERROR" || e.eventKind == "RELAY_ERROR" || EqualsIgnoreCase(e.level, "ERROR"))
            ? pal.textPrimary
            : (EqualsIgnoreCase(e.level, "DEBUG") ? pal.textSecondary : pal.textPrimary);
        const std::wstring& fullText = (i < logRowTextsW_.size()) ? logRowTextsW_[i] : Utf8ToWide(e.payload);
        auto kwRanges = findMatchRanges(fullText, lowHlKws);
        COLORREF hlBgCol = BlendRgbLocal(rowBg, acc.base, pal.isDark ? 0.34 : 0.22);

        bool rowHasSel = hasTextSel && (static_cast<int>(i) >= selStart.row && static_cast<int>(i) <= selEnd.row);
        size_t rowSelA = 0, rowSelB = 0;
        if (rowHasSel) {
            rowSelA = (static_cast<int>(i) == selStart.row) ? std::min(selStart.offset, fullText.size()) : 0;
            rowSelB = (static_cast<int>(i) == selEnd.row) ? std::min(selEnd.offset, fullText.size()) : fullText.size();
            if (rowSelB <= rowSelA) rowHasSel = false;
        }

        int bodyTop = rowTop + logPadTop_ + logHeaderH_;
        const auto& lines = (i < logRowLines_.size()) ? logRowLines_[i] : std::vector<LogWrappedLine>{ { 0, fullText.size() } };
        for (size_t li = 0; li < lines.size(); ++li) {
            const auto& span = lines[li];
            int ly = bodyTop + static_cast<int>(li) * logLineH_;
            int textY = ly + textOffsetY;
            if (ly > rcLogsViewport_.bottom) break;
            if (ly + logLineH_ < rcLogsViewport_.top) continue;

            size_t lineLen = (span.end > span.start) ? (span.end - span.start) : 0;
            const wchar_t* linePtr = fullText.c_str() + span.start;

            auto measureSubX = [&](size_t relChars) -> int {
                if (relChars == 0) return 0;
                SIZE s{};
                DWriteGetTextExtent(hdc, linePtr, static_cast<int>(relChars), &s);
                return static_cast<int>(s.cx);
            };

            if (!kwRanges.empty() && lineLen > 0) {
                for (const auto& mr : kwRanges) {
                    size_t ka = std::max(mr.first, span.start);
                    size_t kb = std::min(mr.second, span.end);
                    if (ka >= kb) continue;
                    int kx1 = innerL + measureSubX(ka - span.start);
                    int kx2 = innerL + measureSubX(kb - span.start);
                    RECT kwRc = { kx1 - 1, ly + 1, std::min<int>(contentR, kx2 + 1), ly + logLineH_ - 1 };
                    if (kwRc.right > kwRc.left) {
                        DrawRoundRectAA(g, kwRc, res.Sf(2.5f), ToGpColor(hlBgCol), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    }
                }
            }

            if (lineLen > 0) {
                RECT lineClip{ innerL, ly, contentR, ly + logLineH_ };
                SetTextColor(hdc, bodyCol);
                DWriteExtTextOut(hdc, innerL, textY, ETO_CLIPPED, &lineClip, linePtr, static_cast<UINT>(lineLen));
            }

            if (!kwRanges.empty() && lineLen > 0) {
                for (const auto& mr : kwRanges) {
                    size_t ka = std::max(mr.first, span.start);
                    size_t kb = std::min(mr.second, span.end);
                    if (ka >= kb) continue;
                    int kx1 = innerL + measureSubX(ka - span.start);
                    int kx2 = std::min<int>(contentR, innerL + measureSubX(kb - span.start));
                    if (kx2 > kx1) {
                        RECT kClip{ kx1, ly, kx2, ly + logLineH_ };
                        SetTextColor(hdc, acc.base);
                        DWriteExtTextOut(hdc, innerL, textY, ETO_CLIPPED, &kClip, linePtr, static_cast<UINT>(lineLen));
                    }
                }
            }

            if (rowHasSel && lineLen > 0) {
                size_t sa = std::max(rowSelA, span.start);
                size_t sb = std::min(rowSelB, span.end);
                if (sa < sb) {
                    int sx1 = innerL + measureSubX(sa - span.start);
                    int sx2 = innerL + measureSubX(sb - span.start);
                    if (li + 1 == lines.size() && selEnd.row > static_cast<int>(i)) {
                        sx2 = std::min<int>(contentR, sx2 + res.S(5));
                    }
                    sx2 = std::min<int>(contentR, sx2);
                    if (sx2 > sx1) {
                        Gdiplus::SolidBrush selFill(ToGpColor(acc.base));
                        g.FillRectangle(&selFill, sx1, ly, sx2 - sx1, logLineH_);
                        RECT sClip{ sx1, ly, sx2, ly + logLineH_ };
                        SetTextColor(hdc, RGB(255, 255, 255));
                        DWriteExtTextOut(hdc, innerL, textY, ETO_CLIPPED, &sClip, linePtr, static_cast<UINT>(lineLen));
                    }
                }
            }
        }

        g.DrawLine(&rowHair,
            static_cast<float>(innerL),
            static_cast<float>(rowBot) - 0.5f,
            static_cast<float>(contentR),
            static_cast<float>(rowBot) - 0.5f);
    }

    g.Restore(gState);
    RestoreDC(hdc, savedDc);

    if (logsContentH_ > vpH && vpH > res.S(24)) {
        int sbW = res.S(6);
        int sbX = rcLogsViewport_.right - res.S(9);
        int sbTop = rcLogsViewport_.top + res.S(6);
        int sbH = vpH - res.S(12);
        rcLogsScrollTrack_ = { sbX - res.S(2), sbTop, sbX + sbW + res.S(2), sbTop + sbH };
        int thumbH = std::max(res.S(28), static_cast<int>(std::round(static_cast<double>(sbH) * vpH / static_cast<double>(logsContentH_))));
        int maxScroll = std::max(1, logsContentH_ - vpH);
        int thumbY = sbTop + static_cast<int>(std::round(static_cast<double>(sbH - thumbH) * logsScrollY_ / static_cast<double>(maxScroll)));
        rcLogsScrollThumb_ = { sbX, thumbY, sbX + sbW, thumbY + thumbH };
        COLORREF thumbCol = draggingLogThumb_ ? acc.base : pal.borderStrong;
        DrawRoundRectAA(g, rcLogsScrollThumb_, res.Sf(3.0f), ToGpColor(thumbCol), Gdiplus::Color(0, 0, 0, 0), 0.0f);
    }

    SelectObject(hdc, oldF);
}

void LiveConnectionsView::PaintLogsActionBar(HDC hdc, Gdiplus::Graphics& g) {
    if (rcActionBar_.right <= rcActionBar_.left || rcActionBar_.bottom <= rcActionBar_.top) return;
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    SetBkMode(hdc, TRANSPARENT);

    {
        float x = static_cast<float>(rcActionBar_.left);
        float y = static_cast<float>(rcActionBar_.top);
        float w = static_cast<float>(rcActionBar_.right - rcActionBar_.left);
        float h = static_cast<float>(rcActionBar_.bottom - rcActionBar_.top);
        float r = std::min(res.Sf(5.0f), std::min(w, h) * 0.45f);
        Gdiplus::GraphicsPath p;
        p.AddLine(x, y, x + w, y);
        p.AddLine(x + w, y, x + w, y + h - r);
        p.AddArc(x + w - r * 2.0f, y + h - r * 2.0f, r * 2.0f, r * 2.0f, 0.0f, 90.0f);
        p.AddArc(x, y + h - r * 2.0f, r * 2.0f, r * 2.0f, 90.0f, 90.0f);
        p.CloseFigure();
        Gdiplus::SolidBrush fillBr(ToGpColor(pal.bgSurfaceAlt));
        g.FillPath(&fillBr, &p);

        Gdiplus::Pen topPen(ToGpColor(pal.borderSubtle), 1.0f);
        g.DrawLine(&topPen, x, y + 0.5f, x + w, y + 0.5f);
    }

    int pad = res.S(14);
    int leftX = rcActionBar_.left + pad;
    int maxTextR = rcRowActions_[0].left - res.S(14);
    HGDIOBJ oldF = SelectObject(hdc, res.fontSmall);

    if (maxTextR > leftX + res.S(40)) {
        std::wstring summary = Localization::F1W("Audit.Logs.CountSummary", std::to_wstring(logEntries_.size()));
        bool lockedHeld = false;
        if (host_.state->liveLogsPaused) {
            summary += L" · " + Localization::TW("Audit.Logs.StreamPaused");
        } else if (IsLogsAutoUpdateHeld()) {
            lockedHeld = true;
            const char* lockKey = logsHasPendingUpdates_
                ? "Audit.Logs.ViewLockedNew"
                : "Audit.Logs.ViewLocked";
            summary += L" · " + Localization::TW(lockKey);
        } else {
            if (cachedLogsStreamConnected_) {
                summary += L" · " + Localization::TW("Audit.Logs.StreamLive");
            } else {
                summary += L" · " + Localization::TW("Audit.Logs.StreamHistory");
            }
        }
        SetTextColor(hdc, (lockedHeld && logsHasPendingUpdates_) ? ThemeManager::Accent().base : pal.textSecondary);
        RECT trc = { leftX, rcActionBar_.top, maxTextR, rcActionBar_.bottom };
        DWriteDrawText(hdc, summary.c_str(), -1, &trc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, summary, trc);
    }

    const char* btnKeys[3] = {
        HasLogTextSelection() ? "Audit.Logs.CopySelected" : "Audit.Logs.CopyLine",
        "Inspector.BtnRule",
        "Inspector.BtnWatch"
    };
    SelectObject(hdc, res.fontSmall);
    for (int i = 0; i < 3; ++i) {
        const RECT& br = rcRowActions_[i];
        bool enabled = IsLogActionEnabled(i);
        bool hov = enabled && (hoveredRowAction_ == i);
        COLORREF bg = !enabled ? pal.bgMuted : (hov ? pal.bgHover : pal.bgSurface);
        COLORREF bd = !enabled ? pal.borderSubtle : (hov ? pal.borderStrong : pal.borderSubtle);
        COLORREF fg = !enabled ? pal.textMuted : pal.textPrimary;
        DrawRoundRectAA(g, br, res.Sf(5.0f), ToGpColor(bg), ToGpColor(bd), 1.0f);
        SetTextColor(hdc, fg);
        RECT tr = { br.left + res.S(8), br.top, br.right - res.S(8), br.bottom };
        std::wstring btnLbl = Localization::TW(btnKeys[i]);
        DWriteDrawText(hdc, btnLbl.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, btnLbl, tr);
    }
    SelectObject(hdc, oldF);
}

bool LiveConnectionsView::HandleCommand(WORD id, WORD code, HWND) {
    if (id == kIdSearchEdit && (code == EN_SETFOCUS || code == EN_KILLFOCUS)) {
        if (visible_) InvalidateRect(host_.hwnd, &rcSearchBox_, FALSE);
        return true;
    }
    if (id == kIdSearchEdit && code == EN_CHANGE && !suppressSearchChange_) {
        wchar_t buf[256]{};
        GetWindowTextW(editSearch_, buf, 256);
        std::string next = TrimAscii(WideToUtf8(buf));
        std::string& curRef = ActiveSearchRef();
        if (next != curRef) {
            bool wasEmpty = curRef.empty();
            curRef = next;
            if (IsLogsTab()) {
                ++refreshGen_;
                inFlightLogSeq_ = 0;
                if (latestRefreshGen_) latestRefreshGen_->store(refreshGen_, std::memory_order_relaxed);
                if (next.empty()) {
                    KillTimer(host_.hwnd, kIdSearchTimer);
                    hoveredSearchClear_ = false;
                    Layout(bounds_);
                    if (visible_) {
                        InvalidateRect(host_.hwnd, &rcSearchBox_, FALSE);
                        if (editSearch_) InvalidateRect(editSearch_, nullptr, TRUE);
                    }
                    RequestLogsRefresh(false, false, false);
                } else {
                    if (wasEmpty != next.empty()) {
                        Layout(bounds_);
                        if (visible_ && editSearch_) InvalidateRect(editSearch_, nullptr, TRUE);
                    }
                    if (visible_) InvalidateRect(host_.hwnd, &rcSearchBox_, FALSE);
                    SetTimer(host_.hwnd, kIdSearchTimer, 180, nullptr);
                }
            } else {
                if (wasEmpty != next.empty()) {
                    Layout(bounds_);
                    if (visible_) {
                        InvalidateRect(host_.hwnd, &rcSearchBox_, FALSE);
                        if (editSearch_) InvalidateRect(editSearch_, nullptr, TRUE);
                    }
                }
                ApplyFilterAndSort();
                SyncListView();
                if (lv_) InvalidateRect(lv_, nullptr, FALSE);
                if (visible_) InvalidateRect(host_.hwnd, &rcToolbarArea_, FALSE);
            }
        }
        return true;
    }
    return false;
}

bool LiveConnectionsView::HandleCtlColorEdit(HDC hdc, HWND ctl, HBRUSH& outBrush) {
    if (ctl != editSearch_) return false;
    const auto& pal = ThemeManager::Colors();
    SetTextColor(hdc, pal.textPrimary);
    SetBkColor(hdc, pal.bgSurface);
    outBrush = host_.res->brSurface;
    return true;
}

bool LiveConnectionsView::HandleNotify(const NMHDR* hdr, LRESULT& outResult) {
    if (!hdr || hdr->hwndFrom != lv_) return false;
    LiveConnectionsTable::NotifyContext ctx;
    ctx.lv = lv_;
    ctx.rows = &filteredRows_;
    ctx.nowEpochSec = nowEpochSec_;
    ctx.sort = &host_.state->liveSort;
    ctx.res = host_.res;
    ctx.iconService = host_.iconService;
    ctx.dispBuf = &dispBuf_;
    ctx.highlightKw = Utf8ToWide(host_.state->liveSearch);
    ctx.drillSourceIpWhenRemote = true;
    ctx.onSortChanged = [this]() {
        ApplyFilterAndSort();
        SyncListView();
    };
    ctx.onDrill = host_.onDrillIntoAnalytics;
    ctx.onContextMenu = host_.onShowRowContextMenu;
    return LiveConnectionsTable::HandleNotify(hdr, ctx, outResult);
}

bool LiveConnectionsView::HandleMouseMove(POINT pt) {
    if (!visible_) return false;

    if (draggingLogThumb_ && IsLogsTab()) {
        int vpH = std::max(1, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
        int trackTop = rcLogsScrollTrack_.top;
        int trackH = std::max(1, static_cast<int>(rcLogsScrollTrack_.bottom - rcLogsScrollTrack_.top));
        int thumbH = std::max(1, static_cast<int>(rcLogsScrollThumb_.bottom - rcLogsScrollThumb_.top));
        int avail = std::max(1, trackH - thumbH);
        int relY = std::clamp<int>(static_cast<int>(pt.y) - dragLogThumbOffsetY_ - trackTop, 0, avail);
        int maxScroll = std::max(0, logsContentH_ - vpH);
        int nextY = static_cast<int>(std::round(static_cast<double>(relY) * maxScroll / static_cast<double>(avail)));
        if (nextY != logsScrollY_) {
            logsScrollY_ = nextY;
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        }
        return true;
    }

    if (draggingLogText_ && IsLogsTab()) {
        int vpH = std::max(1, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
        int maxScroll = std::max(0, logsContentH_ - vpH);
        if (pt.y < rcLogsViewport_.top && logsScrollY_ > 0) {
            logsScrollY_ = std::max(0, logsScrollY_ - host_.res->S(28));
        } else if (pt.y > rcLogsViewport_.bottom && logsScrollY_ < maxScroll) {
            logsScrollY_ = std::min(maxScroll, logsScrollY_ + host_.res->S(28));
        }
        LogTextPos nextPos = HitTestLogTextPos(pt);
        if (nextPos.IsValid() && nextPos != logSelCaret_) {
            logSelCaret_ = nextPos;
            selectedLogRow_ = nextPos.row;
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        }
        return true;
    }

    bool dirty = false;
    int nt = -1;
    for (int i = 0; i < 2; ++i) if (PtIn(rcTabBtns_[i], pt)) { nt = i; break; }
    if (nt != hoveredTab_) { hoveredTab_ = nt; dirty = true; }

    bool nc = !ActiveSearchRef().empty() && PtIn(rcSearchClear_, pt);
    if (nc != hoveredSearchClear_) { hoveredSearchClear_ = nc; dirty = true; }

    if (IsLogsTab()) {
        bool ns = rcSearchSubmit_.right > rcSearchSubmit_.left && PtIn(rcSearchSubmit_, pt);
        if (ns != hoveredSearchSubmit_) { hoveredSearchSubmit_ = ns; dirty = true; }

        int nll = -1;
        for (int i = 0; i < kLogLevelCount; ++i) if (PtIn(rcLogLevelBtns_[i], pt)) { nll = i; break; }
        if (nll != hoveredLogLevel_) { hoveredLogLevel_ = nll; dirty = true; }

        int nlb = -1;
        if (PtIn(rcLogPauseBtn_, pt)) nlb = 0;
        else if (PtIn(rcLogOrderBtn_, pt)) nlb = 1;
        else if (rcLogRestoreBtn_.right > rcLogRestoreBtn_.left && PtIn(rcLogRestoreBtn_, pt)) nlb = 2;
        else if (PtIn(rcLogClearBtn_, pt)) nlb = 3;
        if (nlb != hoveredLogBtn_) { hoveredLogBtn_ = nlb; dirty = true; }

        int nchip = -1;
        bool nchipClose = false;
        for (size_t i = 0; i < logChips_.size(); ++i) {
            if (PtIn(logChips_[i].rect, pt)) {
                nchip = static_cast<int>(i);
                nchipClose = (logChips_[i].closeRect.right > logChips_[i].closeRect.left && PtIn(logChips_[i].closeRect, pt));
                break;
            }
        }
        if (nchip != hoveredChip_ || nchipClose != hoveredChipClose_) {
            hoveredChip_ = nchip;
            hoveredChipClose_ = nchipClose;
            dirty = true;
        }

        int oldLogRow = hoveredLogRow_;
        int nlr = HitTestLogRow(pt);
        bool rowDirty = (nlr != oldLogRow);
        if (rowDirty) hoveredLogRow_ = nlr;

        int nra = -1;
        for (int i = 0; i < 3; ++i) {
            if (IsLogActionEnabled(i) && PtIn(rcRowActions_[i], pt)) { nra = i; break; }
        }
        bool aDirty = (nra != hoveredRowAction_);
        if (aDirty) hoveredRowAction_ = nra;

        if (dirty) InvalidateRect(host_.hwnd, &rcToolbarArea_, FALSE);
        if (rowDirty) {
            RECT oldRc = LogRowViewportRect(oldLogRow);
            if (oldRc.right > oldRc.left && oldRc.bottom > oldRc.top) InvalidateRect(host_.hwnd, &oldRc, FALSE);
            RECT newRc = LogRowViewportRect(nlr);
            if (newRc.right > newRc.left && newRc.bottom > newRc.top) InvalidateRect(host_.hwnd, &newRc, FALSE);
        }
        if (aDirty) InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        return dirty || rowDirty || aDirty;
    }

    bool np = PtIn(rcPauseBtn_, pt);
    if (np != hoveredPause_) { hoveredPause_ = np; dirty = true; }

    if (dirty) InvalidateRect(host_.hwnd, &rcToolbarArea_, FALSE);
    return dirty;
}

void LiveConnectionsView::HandleMouseLeave() {
    bool dirty = (hoveredTab_ != -1 || hoveredPause_ ||
                  hoveredSearchClear_ || hoveredSearchSubmit_ || hoveredLogLevel_ != -1 ||
                  hoveredLogBtn_ != -1 || hoveredChip_ != -1 || hoveredChipClose_ ||
                  hoveredLogRow_ != -1 || hoveredRowAction_ != -1);
    hoveredTab_ = -1;
    hoveredPause_ = false;
    hoveredSearchClear_ = false;
    hoveredSearchSubmit_ = false;
    hoveredLogLevel_ = -1;
    hoveredLogBtn_ = -1;
    hoveredChip_ = -1;
    hoveredChipClose_ = false;
    hoveredLogRow_ = -1;
    hoveredRowAction_ = -1;
    if (dirty && visible_) InvalidateRect(host_.hwnd, &bounds_, FALSE);
}

bool LiveConnectionsView::HandleMouseWheel(POINT clientPt, int wheelDelta) {
    if (!visible_ || !IsLogsTab()) return false;
    if (!PtIn(rcLogsViewport_, clientPt)) return false;
    int vpH = std::max(0, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
    int step = host_.res->S(64);
    int lines = -wheelDelta / WHEEL_DELTA;
    if (lines == 0) lines = (wheelDelta > 0) ? -1 : 1;
    bool movingTowardNewest = (lines < 0);
    int maxScroll = std::max(0, logsContentH_ - vpH);
    int nextY = (maxScroll > 0) ? std::clamp(logsScrollY_ + lines * step, 0, maxScroll) : 0;
    bool reachedNewest = (nextY <= 0);

    if (nextY != logsScrollY_) {
        logsScrollY_ = nextY;
        InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
        InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
    }
    if (movingTowardNewest && reachedNewest) {
        UnlockLogsLiveAndCatchUp();
    }
    return true;
}

bool LiveConnectionsView::HandleLButtonUp() {
    if (draggingLogThumb_) {
        draggingLogThumb_ = false;
        if (GetCapture() == host_.hwnd) ReleaseCapture();
        if (IsLogsAtNewestEdge()) {
            UnlockLogsLiveAndCatchUp();
        }
        if (visible_) {
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        }
        return true;
    }
    if (draggingLogText_) {
        draggingLogText_ = false;
        if (GetCapture() == host_.hwnd) ReleaseCapture();
        if (visible_) {
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        }
        return true;
    }
    return false;
}

void LiveConnectionsView::HandleCaptureLost() {
    bool changed = draggingLogThumb_ || draggingLogText_;
    draggingLogThumb_ = false;
    draggingLogText_ = false;
    if (changed && visible_) {
        InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
        InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
    }
}

bool LiveConnectionsView::HandleLButtonDblClk(POINT pt) {
    if (!visible_ || !IsLogsTab()) return false;
    if (PtIn(rcLogsViewport_, pt) && HitTestLogRow(pt) >= 0) {
        if (GetFocus() != host_.hwnd) SetFocus(host_.hwnd);
        SelectLogWordAt(pt);
        return true;
    }
    return false;
}

bool LiveConnectionsView::HandleRButtonDown(POINT pt) {
    if (!visible_ || !IsLogsTab()) return false;
    int row = HitTestLogRow(pt);
    if (row >= 0 && row < static_cast<int>(logEntries_.size())) {
        selectedLogRow_ = row;
        logsLockedByClick_ = true;
        InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
        InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        POINT screenPt = pt;
        ClientToScreen(host_.hwnd, &screenPt);
        ShowLogRowContextMenu(row, screenPt);
        return true;
    }
    return false;
}

bool LiveConnectionsView::HandleLButtonDown(POINT pt) {
    if (!visible_) return false;

    for (int i = 0; i < 2; ++i) {
        if (PtIn(rcTabBtns_[i], pt)) {
            SwitchTab(i);
            return true;
        }
    }

    if (IsLogsTab()) {
        for (int i = 0; i < kLogLevelCount; ++i) {
            if (PtIn(rcLogLevelBtns_[i], pt)) {
                if (!EqualsIgnoreCase(host_.state->liveLogLevel, kLogLevelValues[i])) {
                    host_.state->liveLogLevel = kLogLevelValues[i];
                    InvalidateRect(host_.hwnd, &rcLogLevelDock_, FALSE);
                    RequestLogsRefresh(false, false, false);
                }
                return true;
            }
        }
        if (PtIn(rcLogPauseBtn_, pt)) {
            TogglePause();
            return true;
        }
        if (PtIn(rcLogOrderBtn_, pt)) {
            logsScrollY_ = 0;
            logsLockedByClick_ = false;
            logsHasPendingUpdates_ = false;
            UnlockLogsLiveAndCatchUp();
            InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
            return true;
        }
        if (rcLogRestoreBtn_.right > rcLogRestoreBtn_.left && PtIn(rcLogRestoreBtn_, pt)) {
            host_.state->liveLogsMinSeq = 0;
            host_.state->liveLogsMinEpoch = 0;
            Layout(bounds_);
            InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
            RequestLogsRefresh(false, false, false);
            return true;
        }
        if (PtIn(rcLogClearBtn_, pt)) {
            ++refreshGen_;
            if (latestRefreshGen_) latestRefreshGen_->store(refreshGen_, std::memory_order_relaxed);
            inFlightLogSeq_ = 0;
            uint64_t clearSeq = host_.coordinator->GetLatestLogSeq();
            host_.state->liveLogsMinSeq = clearSeq;
            host_.state->liveLogsMinEpoch = CurrentUtcEpochSeconds();
            lastFetchedLogSeq_ = clearSeq;
            logEntries_.clear();
            logRowTextsW_.clear();
            logRowLines_.clear();
            logRowTops_.clear();
            logRowHeights_.clear();
            ClearLogTextSelection();
            logsLockedByClick_ = false;
            logsHasPendingUpdates_ = false;
            logsContentH_ = 0;
            logsScrollY_ = 0;
            selectedLogRow_ = -1;
            hoveredLogRow_ = -1;
            Layout(bounds_);
            InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
            return true;
        }

        if (rcSearchSubmit_.right > rcSearchSubmit_.left && PtIn(rcSearchSubmit_, pt)) {
            CommitLogSearchToFilterChip(true);
            return true;
        }
        if (!host_.state->liveLogSearch.empty() && PtIn(rcSearchClear_, pt)) {
            ClearSearchInputOnly();
            return true;
        }
        if (PtIn(rcSearchBox_, pt)) {
            if (!host_.state->liveLogSearch.empty() && pt.x <= rcSearchBox_.left + host_.res->S(26)) {
                CommitLogSearchToFilterChip(true);
            } else if (editSearch_) {
                SetFocus(editSearch_);
            }
            return true;
        }

        for (const auto& c : logChips_) {
            if (!PtIn(c.rect, pt)) continue;
            if (c.field == "clearAll") {
                KillTimer(host_.hwnd, kIdSearchTimer);
                host_.state->liveLogDrill.Clear();
                host_.state->liveLogSearch.clear();
                suppressSearchChange_ = true;
                if (editSearch_) SetWindowTextW(editSearch_, L"");
                suppressSearchChange_ = false;
                host_.onClearExactTime();
                hoveredChip_ = -1;
                hoveredChipClose_ = false;
                Layout(bounds_);
                InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
                RequestLogsRefresh(false, false, false);
                return true;
            }
            if (c.closeRect.right > c.closeRect.left && PtIn(c.closeRect, pt)) {
                if (c.field == "keyword") {
                    host_.state->liveLogDrill.RemoveKeyword(c.rawValue);
                } else if (c.field == "time") {
                    host_.onClearExactTime();
                }
                hoveredChip_ = -1;
                hoveredChipClose_ = false;
                Layout(bounds_);
                InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
                RequestLogsRefresh(false, false, false);
                return true;
            }
            if (c.field == "keyword") {
                FocusSearch();
            }
            return true;
        }

        if (rcLogsScrollThumb_.right > rcLogsScrollThumb_.left && PtIn(rcLogsScrollThumb_, pt)) {
            draggingLogThumb_ = true;
            dragLogThumbOffsetY_ = pt.y - rcLogsScrollThumb_.top;
            SetCapture(host_.hwnd);
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            return true;
        }
        if (rcLogsScrollTrack_.right > rcLogsScrollTrack_.left && PtIn(rcLogsScrollTrack_, pt)) {
            int vpH = std::max(1, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
            if (pt.y < rcLogsScrollThumb_.top) logsScrollY_ -= vpH * 3 / 4;
            else if (pt.y > rcLogsScrollThumb_.bottom) logsScrollY_ += vpH * 3 / 4;
            ClampLogsScroll();
            if (IsLogsAtNewestEdge()) {
                UnlockLogsLiveAndCatchUp();
            }
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
            return true;
        }

        if (PtIn(rcLogsViewport_, pt)) {
            if (GetFocus() != host_.hwnd) SetFocus(host_.hwnd);
            int row = HitTestLogRow(pt);
            if (row >= 0) {
                selectedLogRow_ = row;
                logsLockedByClick_ = true;
                LogTextPos pos = HitTestLogTextPos(pt);
                bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
                if (shift && logSelAnchor_.IsValid()) {
                    logSelCaret_ = pos;
                } else {
                    logSelAnchor_ = pos;
                    logSelCaret_ = pos;
                }
                draggingLogText_ = true;
                SetCapture(host_.hwnd);
                InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
                InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
            } else {
                selectedLogRow_ = -1;
                ClearLogTextSelection();
                if (IsLogsAtNewestEdge()) {
                    UnlockLogsLiveAndCatchUp();
                } else {
                    logsLockedByClick_ = false;
                }
                InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
                InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
            }
            return true;
        }

        if (PtIn(rcRowActions_[0], pt) && IsLogActionEnabled(0)) {
            if (HasLogTextSelection()) CopyLogSelectionToClipboard();
            else CopyLogRowToClipboard(selectedLogRow_);
            return true;
        }
        if (selectedLogRow_ >= 0 && selectedLogRow_ < static_cast<int>(logEntries_.size())) {
            RowActionTarget t = BuildLogRowTarget(selectedLogRow_);
            if (PtIn(rcRowActions_[1], pt) && IsLogActionEnabled(1) && host_.onOpenRuleBuilder) {
                host_.onOpenRuleBuilder(t);
                return true;
            }
            if (PtIn(rcRowActions_[2], pt) && IsLogActionEnabled(2) && host_.onAddToWatchlist) {
                host_.onAddToWatchlist(t);
                return true;
            }
        }
        return false;
    }

    // 实时连接工具栏点击
    if (PtIn(rcPauseBtn_, pt)) {
        TogglePause();
        return true;
    }
    if (!host_.state->liveSearch.empty() && PtIn(rcSearchClear_, pt)) {
        ClearSearchInputOnly();
        return true;
    }
    if (editSearch_ && PtIn(rcSearchBox_, pt)) {
        SetFocus(editSearch_);
        return true;
    }
    return false;
}

bool LiveConnectionsView::HandleSetCursor(POINT clientPt) {
    if (!visible_) return false;
    for (int i = 0; i < 2; ++i) if (PtIn(rcTabBtns_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (!ActiveSearchRef().empty() && PtIn(rcSearchClear_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }

    if (IsLogsTab()) {
        if (rcSearchSubmit_.right > rcSearchSubmit_.left && PtIn(rcSearchSubmit_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        for (int i = 0; i < kLogLevelCount; ++i) if (PtIn(rcLogLevelBtns_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        if (PtIn(rcLogPauseBtn_, clientPt) || PtIn(rcLogOrderBtn_, clientPt) || PtIn(rcLogClearBtn_, clientPt) ||
            (rcLogRestoreBtn_.right > rcLogRestoreBtn_.left && PtIn(rcLogRestoreBtn_, clientPt))) {
            SetCursor(LoadCursorW(nullptr, IDC_HAND));
            return true;
        }
        for (const auto& c : logChips_) {
            if (PtIn(c.rect, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        }
        for (int i = 0; i < 3; ++i) {
            if (IsLogActionEnabled(i) && PtIn(rcRowActions_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        }
        if (PtIn(rcLogsViewport_, clientPt) && HitTestLogRow(clientPt) >= 0) {
            SetCursor(LoadCursorW(nullptr, IDC_IBEAM));
            return true;
        }
        return false;
    }

    if (PtIn(rcPauseBtn_, clientPt)) {
        SetCursor(LoadCursorW(nullptr, IDC_HAND));
        return true;
    }
    return false;
}

} // namespace tl
