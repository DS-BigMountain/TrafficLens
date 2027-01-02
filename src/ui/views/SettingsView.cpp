#include "SettingsView.h"
#include "../../probes/ProxyApiProbe.h"
#include "../../services/AutostartService.h"
#include "../../services/Localization.h"
#include "../ThemeManager.h"
#include "../UiHelpers.h"
#include "../VectorGraphics.h"
#include "../widgets/CalendarPopup.h"
#include "../widgets/HoverTooltip.h"
#include <commdlg.h>
#include <shellapi.h>
#include <uxtheme.h>
#include <algorithm>
#include <cmath>

namespace tl {

namespace {

const char* kCatKeys[4] = {
    "Settings.Cat.General",
    "Settings.Cat.Probes",
    "Settings.Cat.Storage",
    "Settings.Cat.Diagnostics"
};

constexpr int kUiScaleValues[4] = { 90, 100, 110, 125 };
const wchar_t* kUiScaleLabels[4] = { L"90%", L"100%", L"110%", L"125%" };

constexpr int kAutoPruneDays[6] = { 0, 7, 30, 90, 180, 365 };
const char* kAutoPruneKeys[6] = {
    "Settings.AutoPrune.OffShort",
    "Settings.AutoPrune.7dShort",
    "Settings.AutoPrune.30dShort",
    "Settings.AutoPrune.90dShort",
    "Settings.AutoPrune.180dShort",
    "Settings.AutoPrune.365dShort"
};

struct PollPreset {
    double pollSec;
    double flushSec;
    const wchar_t* label;
};

constexpr PollPreset kPollPresets[3] = {
    { 1.0, 10.0, L"1s / 10s" },
    { 2.0, 15.0, L"2s / 15s" },
    { 5.0, 30.0, L"5s / 30s" }
};

int MatchPollPreset(double pollSec) {
    if (pollSec <= 1.2) return 0;
    if (pollSec >= 4.0) return 2;
    return 1;
}

} // namespace

SettingsView::SettingsView(ViewHost& host) : host_(host) {
    pruneDate_ = LocalDateFromOffsetDays(-30);
}

SettingsView::~SettingsView() {
    if (tooltip_ && IsWindow(tooltip_)) {
        DestroyWindow(tooltip_);
    }
    tooltip_ = nullptr;
}

void SettingsView::InitTooltip() {
    if (tooltip_ || !host_.hwnd) return;
    tooltip_ = CreateWindowExW(
        WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr,
        WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
        host_.hwnd, nullptr, host_.hInst, nullptr);
    if (!tooltip_) return;
    SendMessageW(tooltip_, TTM_SETMAXTIPWIDTH, 0, host_.res->S(340));
    SendMessageW(tooltip_, TTM_SETDELAYTIME, TTDT_INITIAL, 350);
    SendMessageW(tooltip_, TTM_SETDELAYTIME, TTDT_AUTOPOP, 12000);
    SendMessageW(tooltip_, TTM_SETDELAYTIME, TTDT_RESHOW, 150);
    SetWindowTheme(tooltip_, ThemeManager::IsDark() ? L"DarkMode_Explorer" : L"", nullptr);
    SendMessageW(tooltip_, TTM_ACTIVATE, visible_ ? TRUE : FALSE, 0);
}

void SettingsView::SyncTooltips() {
    if (!tooltip_ || !IsWindow(tooltip_) || !host_.hwnd) return;
    auto& res = *host_.res;
    SendMessageW(tooltip_, TTM_SETMAXTIPWIDTH, 0, res.S(340));
    SetWindowTheme(tooltip_, ThemeManager::IsDark() ? L"DarkMode_Explorer" : L"", nullptr);
    SendMessageW(tooltip_, TTM_ACTIVATE, visible_ ? TRUE : FALSE, 0);

    int cat = visible_ ? std::clamp(host_.state->settingsCategory, 0, 3) : -1;
    int rightEdge = rcPanel_.right - res.S(20);

    auto upsertRectTool = [&](UINT_PTR id, const RECT& r, const char* locKey) {
        std::wstring text = Localization::TW(locKey);
        TTTOOLINFOW ti{};
        ti.cbSize = sizeof(ti);
        ti.uFlags = TTF_SUBCLASS;
        ti.hwnd = host_.hwnd;
        ti.uId = id;
        ti.rect = r;
        ti.lpszText = const_cast<LPWSTR>(text.c_str());
        if (tooltipToolsAdded_) {
            SendMessageW(tooltip_, TTM_NEWTOOLRECTW, 0, reinterpret_cast<LPARAM>(&ti));
            SendMessageW(tooltip_, TTM_UPDATETIPTEXTW, 0, reinterpret_cast<LPARAM>(&ti));
        } else {
            SendMessageW(tooltip_, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&ti));
        }
    };

    auto rowRect = [&](const RECT& tglRc) -> RECT {
        RECT rr{ tglRc.left, tglRc.top - res.S(4), std::max<LONG>(tglRc.right, rightEdge), tglRc.bottom + res.S(4) };
        RECT clipped{};
        if (!IntersectRect(&clipped, &rr, &rcPanel_)) return {};
        return clipped;
    };

    constexpr UINT_PTR kTipElevAuto  = 201;
    constexpr UINT_PTR kTipWs        = 202;
    constexpr UINT_PTR kTipDualDedup = 203;
    constexpr UINT_PTR kTipIgnoreLan = 204;

    upsertRectTool(kTipElevAuto,  (cat == 0) ? rowRect(rcTglElevAuto_)  : RECT{}, "Settings.Tip.ElevatedAutostart");
    upsertRectTool(kTipWs,        (cat == 1) ? rowRect(rcTglWs_)        : RECT{}, "Settings.Tip.UseWebSocket");
    upsertRectTool(kTipDualDedup, (cat == 1) ? rowRect(rcTglDedup_)     : RECT{}, "Settings.Tip.DualDedup");
    upsertRectTool(kTipIgnoreLan, (cat == 1) ? rowRect(rcTglIgnoreLan_) : RECT{}, "Settings.Tip.IgnoreLan");
    tooltipToolsAdded_ = true;
}

void SettingsView::CreateControls() {
    auto& res = *host_.res;
    auto mkBtn = [&](int id, const char* key) {
        HWND b = CreateWindowExW(
            0, L"BUTTON", Localization::TW(key).c_str(),
            WS_CHILD | BS_OWNERDRAW | WS_TABSTOP,
            0, 0, 100, 30, host_.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), host_.hInst, nullptr);
        InstallModernButtonSubclass(b);
        return b;
    };
    auto mkEdit = [&](int id, DWORD extraStyle = 0) {
        HWND e = CreateWindowExW(
            0, L"EDIT", L"",
            WS_CHILD | ES_AUTOHSCROLL | WS_TABSTOP | extraStyle,
            0, 0, 160, 20, host_.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), host_.hInst, nullptr);
        SendMessageW(e, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
        return e;
    };

    btnElevate_ = mkBtn(kIdBtnElevate, "Settings.Elevate");
    editHost_ = mkEdit(kIdEditHost);
    editPort_ = mkEdit(kIdEditPort, ES_NUMBER);
    editSecret_ = mkEdit(kIdEditSecret, ES_PASSWORD);
    SendMessageW(editSecret_, EM_SETPASSWORDCHAR, L'●', 0);

    btnTestConn_ = mkBtn(kIdBtnTestConn, "Settings.TestConn");
    btnSaveProbes_ = mkBtn(kIdBtnSaveProbes, "Settings.Save");
    btnReconnect_ = mkBtn(kIdBtnReconnect, "Settings.Reconnect");

    btnPruneNow_ = mkBtn(kIdBtnPruneNow, "Settings.ManualPruneBtn");
    btnBackupDb_ = mkBtn(kIdBtnBackupDb, "Settings.BackupDb");
    btnRestoreDb_ = mkBtn(kIdBtnRestoreDb, "Settings.RestoreDb");
    btnExportCfg_ = mkBtn(kIdBtnExportCfg, "Settings.ExportConfig");
    btnImportCfg_ = mkBtn(kIdBtnImportCfg, "Settings.ImportConfig");
    btnOpenDir_ = mkBtn(kIdBtnOpenDir, "Settings.OpenDataDir");
    btnClearDb_ = mkBtn(kIdBtnClearDb, "Settings.ClearDb");

    btnDiagReconnect_ = mkBtn(kIdBtnDiagReconnect, "Settings.Reconnect");
    btnExportDiag_ = mkBtn(kIdBtnExportDiag, "Settings.ExportDiag");

    lvLogs_ = VirtualListView::Create(host_.hwnd, host_.hInst, kIdLogList, res, host_.rowHeightImgList);
    VirtualListView::SetColumns(lvLogs_, {
        { Localization::TW("Col.LogTime"), res.S(145), LVCFMT_LEFT },
        { Localization::TW("Col.LogLevel"), res.S(64), LVCFMT_CENTER },
        { Localization::TW("Col.LogModule"), res.S(110), LVCFMT_LEFT },
        { Localization::TW("Col.LogMessage"), res.S(660), LVCFMT_LEFT }
    });
    VirtualListView::SetCellTooltipProvider(lvLogs_, [this](int row, int col) -> std::wstring {
        if (row < 0 || row >= static_cast<int>(logEntries_.size())) return {};
        const auto& e = logEntries_[static_cast<size_t>(row)];
        switch (col) {
            case 0: return Utf8ToWide(e.timestamp);
            case 1: return Utf8ToWide(Logger::LevelName(e.level));
            case 2: return Utf8ToWide(e.module);
            case 3: return Utf8ToWide(e.message);
            default: return {};
        }
    });

    InitTooltip();
    LoadFromConfig();
}

void SettingsView::LoadFromConfig() {
    draft_ = host_.coordinator->GetConfig();
    probeDirty_ = false;

    suppressEditChange_ = true;
    if (editHost_) SetWindowTextW(editHost_, Utf8ToWide(draft_.manualHost).c_str());
    if (editPort_) SetWindowTextW(editPort_, std::to_wstring(draft_.manualPort).c_str());
    if (editSecret_) SetWindowTextW(editSecret_, Utf8ToWide(draft_.manualSecret).c_str());
    suppressEditChange_ = false;
    UpdateManualEditEnableState();

    // 将 COM 任务计划查询与命名管道枚举移至后台线程，避免切换系统设置页时阻塞 UI 主线程
    uint64_t reqGen = ++autostartGen_;
    std::string prefPipe = draft_.preferredPipeName;
    struct AsyncSettingsProbe {
        bool autostartEnabled = false;
        bool elevatedAutostart = false;
        std::string discoveredPipe;
    };
    host_.RunGuarded(
        TaskLane::Maintenance,
        false,
        [prefPipe](TelemetryCoordinator&) -> AsyncSettingsProbe {
            AsyncSettingsProbe out;
            AutostartService::QueryState(out.autostartEnabled, out.elevatedAutostart);
            out.discoveredPipe = ProxyApiProbe::DiscoverPipeName(prefPipe);
            return out;
        },
        [this, reqGen](AsyncSettingsProbe p) {
            bool changed = false;
            if (reqGen == autostartGen_) {
                if (draft_.autostartEnabled != p.autostartEnabled || draft_.elevatedAutostart != p.elevatedAutostart) {
                    draft_.autostartEnabled = p.autostartEnabled;
                    draft_.elevatedAutostart = p.elevatedAutostart;
                    changed = true;
                }
            }
            if (discoveredPipe_ != p.discoveredPipe) {
                discoveredPipe_ = std::move(p.discoveredPipe);
                changed = true;
            }
            if (changed && visible_ && host_.hwnd && IsWindow(host_.hwnd)) {
                InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
            }
        });
}

void SettingsView::UpdateManualEditEnableState() {
    bool manual = (draft_.proxyEndpointMode == ProxyEndpointMode::ManualTcp);
    if (editHost_) EnableWindow(editHost_, manual ? TRUE : FALSE);
    if (editPort_) EnableWindow(editPort_, manual ? TRUE : FALSE);
    if (editSecret_) EnableWindow(editSecret_, manual ? TRUE : FALSE);
}

void SettingsView::SetVisible(bool visible) {
    visible_ = visible;
    if (!visible) {
        if (draggingThumb_) {
            draggingThumb_ = false;
            if (GetCapture() == host_.hwnd) ReleaseCapture();
        }
        hoveredScroll_ = false;
    } else {
        LoadFromConfig();
    }
    UpdateCategoryControlVisibility();
    if (visible && bounds_.right > bounds_.left && bounds_.bottom > bounds_.top) {
        Layout(bounds_);
    }
    if (tooltip_ && !visible) SendMessageW(tooltip_, TTM_POP, 0, 0);
    SyncTooltips();
}

void SettingsView::SelectCategory(int category) {
    if (tooltip_) SendMessageW(tooltip_, TTM_POP, 0, 0);
    if (draggingThumb_) {
        draggingThumb_ = false;
        if (GetCapture() == host_.hwnd) ReleaseCapture();
    }
    hoveredScroll_ = false;
    scrollY_ = 0;
    host_.state->settingsCategory = std::clamp(category, 0, 3);
    UpdateCategoryControlVisibility();
    if (visible_) {
        Layout(bounds_);
        RefreshStatsAndLogs();
        InvalidateRect(host_.hwnd, &bounds_, FALSE);
    } else {
        SyncTooltips();
    }
}

void SettingsView::ClampScroll() {
    int panelH = std::max(0, static_cast<int>(rcPanel_.bottom - rcPanel_.top));
    int maxScroll = std::max(0, contentH_ - panelH);
    scrollY_ = std::clamp(scrollY_, 0, maxScroll);
    if (maxScroll <= 0 || panelH <= host_.res->S(24)) {
        rcScrollTrack_ = {};
        rcScrollThumb_ = {};
        hoveredScroll_ = false;
        if (draggingThumb_) {
            draggingThumb_ = false;
            if (GetCapture() == host_.hwnd) ReleaseCapture();
        }
    }
}

void SettingsView::UpdateScrollChildVisibility(HWND ctl, int x, int y, int w, int h, bool catVisible) {
    if (!ctl) return;
    VirtualListView::SetChildRect(ctl, x, y, w, h);
    bool inBounds = catVisible &&
        (y >= rcPanel_.top + host_.res->S(2)) &&
        (y + h <= rcPanel_.bottom - host_.res->S(2));
    ShowWindow(ctl, inBounds ? SW_SHOW : SW_HIDE);
}

void SettingsView::PaintScrollbar(Gdiplus::Graphics& g) {
    int panelH = std::max(0, static_cast<int>(rcPanel_.bottom - rcPanel_.top));
    if (contentH_ <= panelH || panelH <= host_.res->S(24)) return;
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();

    int sbTop = rcPanel_.top + res.S(6);
    int sbH = panelH - res.S(12);
    int minThumbH = std::min(res.S(26), std::max(res.S(10), sbH / 2));
    int maxThumbH = std::max(minThumbH, sbH - res.S(2));
    int thumbH = std::clamp(
        static_cast<int>(std::round(static_cast<double>(sbH) * panelH / static_cast<double>(contentH_))),
        minThumbH, maxThumbH);
    int maxScroll = std::max(1, contentH_ - panelH);
    int thumbY = sbTop + static_cast<int>(std::round(static_cast<double>(sbH - thumbH) * scrollY_ / static_cast<double>(maxScroll)));

    int hitLeft = rcPanel_.right - res.S(14);
    int hitRight = rcPanel_.right;
    rcScrollTrack_ = { hitLeft, sbTop, hitRight, sbTop + sbH };
    rcScrollThumb_ = { hitLeft, thumbY, hitRight, thumbY + thumbH };

    bool active = hoveredScroll_ || draggingThumb_;
    int visW = active ? res.S(6) : res.S(4);
    int visRight = rcPanel_.right - res.S(3);
    int visLeft = visRight - visW;
    if (active) {
        RECT trackVis{ visLeft, sbTop, visRight, sbTop + sbH };
        DrawRoundRectAA(g, trackVis, static_cast<float>(visW) * 0.5f, ToGpColor(pal.bgDockTrack), Gdiplus::Color(0, 0, 0, 0), 0.0f);
    }
    RECT thumbVis{ visLeft, thumbY, visRight, thumbY + thumbH };
    COLORREF col = draggingThumb_ ? acc.base : (hoveredScroll_ ? pal.textMuted : pal.borderStrong);
    DrawRoundRectAA(g, thumbVis, static_cast<float>(visW) * 0.5f, ToGpColor(col), Gdiplus::Color(0, 0, 0, 0), 0.0f);
}

void SettingsView::UpdateCategoryControlVisibility() {
    int cat = visible_ ? std::clamp(host_.state->settingsCategory, 0, 3) : -1;
    auto sw = [](HWND h, bool show) { if (h) ShowWindow(h, show ? SW_SHOW : SW_HIDE); };

    sw(btnElevate_, cat == 0 && !host_.isAdmin);

    sw(editHost_, cat == 1);
    sw(editPort_, cat == 1);
    sw(editSecret_, cat == 1);
    sw(btnTestConn_, cat == 1);
    sw(btnSaveProbes_, cat == 1);
    sw(btnReconnect_, cat == 1);

    sw(btnPruneNow_, cat == 2);
    sw(btnBackupDb_, cat == 2);
    sw(btnRestoreDb_, cat == 2);
    sw(btnExportCfg_, cat == 2);
    sw(btnImportCfg_, cat == 2);
    sw(btnOpenDir_, cat == 2);
    sw(btnClearDb_, cat == 2);

    sw(btnDiagReconnect_, cat == 3);
    sw(btnExportDiag_, cat == 3);
    sw(lvLogs_, cat == 3);
}

void SettingsView::ApplyThemeAndLanguage() {
    auto& res = *host_.res;
    auto setTxt = [](HWND b, const char* key) {
        if (b) SetWindowTextW(b, Localization::TW(key).c_str());
    };
    setTxt(btnElevate_, "Settings.Elevate");
    setTxt(btnTestConn_, testingConn_ ? "Settings.Testing" : "Settings.TestConn");
    setTxt(btnSaveProbes_, "Settings.Save");
    setTxt(btnReconnect_, "Settings.Reconnect");
    setTxt(btnPruneNow_, "Settings.ManualPruneBtn");
    setTxt(btnBackupDb_, "Settings.BackupDb");
    setTxt(btnRestoreDb_, "Settings.RestoreDb");
    setTxt(btnExportCfg_, "Settings.ExportConfig");
    setTxt(btnImportCfg_, "Settings.ImportConfig");
    setTxt(btnOpenDir_, "Settings.OpenDataDir");
    setTxt(btnClearDb_, "Settings.ClearDb");
    setTxt(btnDiagReconnect_, "Settings.Reconnect");
    setTxt(btnExportDiag_, "Settings.ExportDiag");

    for (HWND e : { editHost_, editPort_, editSecret_ }) {
        if (e) {
            SendMessageW(e, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
            InvalidateRect(e, nullptr, TRUE);
        }
    }
    if (lvLogs_) {
        VirtualListView::ApplyTheme(lvLogs_, res, host_.rowHeightImgList);
        VirtualListView::UpdateColumnHeaders(lvLogs_, {
            Localization::TW("Col.LogTime"),
            Localization::TW("Col.LogLevel"),
            Localization::TW("Col.LogModule"),
            Localization::TW("Col.LogMessage")
        });
    }
    if (visible_) {
        Layout(bounds_);
        InvalidateRect(host_.hwnd, &bounds_, FALSE);
    } else {
        SyncTooltips();
    }
}

void SettingsView::RefreshLive() {
    diagSummary_ = host_.coordinator->GetLiveSummary("ALL");
    int cat = host_.state->settingsCategory;

    if (cat == 3) {
        uint64_t ver = Logger::Version();
        if (ver != lastLogVersion_ || logEntries_.empty()) {
            lastLogVersion_ = ver;
            logEntries_ = Logger::RecentEntries(500);
            std::reverse(logEntries_.begin(), logEntries_.end());
            if (lvLogs_) {
                ListView_SetItemCountEx(lvLogs_, static_cast<int>(logEntries_.size()), LVSICF_NOSCROLL | LVSICF_NOINVALIDATEALL);
                InvalidateRect(lvLogs_, nullptr, FALSE);
            }
        }
        if (visible_) InvalidateRect(host_.hwnd, &rcDiagSummaryBox_, FALSE);
    }
}

void SettingsView::RefreshStatsAndLogs() {
    RefreshLive();
    int cat = host_.state->settingsCategory;

    if (cat == 2) {
        host_.RunGuardedKeyed(
            TaskLane::Query,
            "settings_db_stats",
            [](TelemetryCoordinator& coord) {
                return coord.Database().GetDbStats();
            },
            [this](DbStats st) {
                dbStats_ = std::move(st);
                if (visible_ && host_.state->settingsCategory == 2) {
                    RECT inv{};
                    if (IntersectRect(&inv, &rcDbStatsBox_, &rcPanel_)) {
                        InvalidateRect(host_.hwnd, &inv, FALSE);
                    }
                }
            });
    }
}

void SettingsView::Layout(const RECT& rc) {
    bounds_ = rc;
    auto& res = *host_.res;
    int W = rc.right - rc.left;
    int H = rc.bottom - rc.top;
    if (W <= 0 || H <= 0) return;

    // 1. 顶部水平下划线标签条
    int tabH = res.S(36);
    rcTabBar_ = { rc.left, rc.top, rc.right, rc.top + tabH };
    int tx = rc.left;
    HDC hdc = GetDC(host_.hwnd);
    HGDIOBJ oldF = hdc ? SelectObject(hdc, res.fontMedium) : nullptr;
    auto measureMedW = [&](const std::wstring& lbl, int minW, int padTotal) {
        SIZE sz{ minW, res.S(18) };
        if (hdc) DWriteGetTextExtent(hdc, lbl.c_str(), static_cast<int>(lbl.size()), &sz);
        return std::max<int>(minW, static_cast<int>(sz.cx) + padTotal);
    };
    for (int i = 0; i < 4; ++i) {
        int tw = measureMedW(Localization::TW(kCatKeys[i]), res.S(76), res.S(24));
        rcCatBtns_[i] = { tx, rc.top, tx + tw, rc.top + tabH };
        tx += tw + res.S(6);
    }

    rcPanel_ = { rc.left, rcTabBar_.bottom + res.S(10), rc.right, rc.bottom };
    int activeCat = std::clamp(host_.state->settingsCategory, 0, 3);
    int panelH = std::max(0, static_cast<int>(rcPanel_.bottom - rcPanel_.top));

    int pad = res.S(18);
    int sbMargin = res.S(8);
    int px = rcPanel_.left + pad;
    int pr = rcPanel_.right - pad - sbMargin;
    int labelW = std::min<int>(res.S(170), std::max<int>(res.S(110), (pr - px) * 30 / 100));
    int ctlX = px + labelW;
    int gap = res.S(10);

    // 预计算当前激活分类的自然内容高度并夹紧 scrollY_
    int cat0H = res.S(178) + gap + res.S(190) + gap + res.S(88);
    int cat1H = res.S(48) + res.S(42) + res.S(42) + res.S(40) + res.S(42) + res.S(34) + res.S(34) + res.S(38) + res.S(46) + res.S(34) + res.S(16);

    // 预计算 Cat 2 自然高度（含自动换行药丸与 6 枚操作按钮）
    int cat2PillW[6]{};
    int cat2Y = res.S(48) + res.S(74) + res.S(16);
    {
        int pH = res.S(30);
        int pX = ctlX;
        int pY = cat2Y;
        for (int i = 0; i < 6; ++i) {
            cat2PillW[i] = std::max<int>(res.S(64), measureMedW(Localization::TW(kAutoPruneKeys[i]), res.S(56), res.S(20)));
            if (pX > ctlX && pX + cat2PillW[i] > pr) {
                pX = ctlX;
                pY += pH + res.S(6);
            }
            pX += cat2PillW[i] + res.S(6);
        }
        cat2Y = pY + pH + res.S(16) + res.S(50);
        int bx = px;
        int bH = res.S(32);
        int bWidths[6] = { res.S(120), res.S(120), res.S(118), res.S(118), res.S(134), res.S(120) };
        for (int bw : bWidths) {
            if (bx > px && bx + bw > pr) { bx = px; cat2Y += bH + res.S(8); }
            bx += bw + res.S(8);
        }
        cat2Y += bH + res.S(18);
    }
    int cat2H = cat2Y;

    if (activeCat == 0) contentH_ = cat0H;
    else if (activeCat == 1) contentH_ = cat1H;
    else if (activeCat == 2) contentH_ = cat2H;
    else contentH_ = 0;
    ClampScroll();

    int cat0Off = (activeCat == 0) ? -scrollY_ : 0;
    int cat1Off = (activeCat == 1) ? -scrollY_ : 0;
    int cat2Off = (activeCat == 2) ? -scrollY_ : 0;
    int cardRightCat0 = (activeCat == 0 && contentH_ > panelH) ? (rcPanel_.right - res.S(14)) : rcPanel_.right;

    // ===== Cat 0: 3 张分组规格卡片（语言 / 主题 / 界面缩放 + 行为开关 + 权限） =====
    {
        int y = rcPanel_.top + cat0Off;
        int c1H = res.S(178);
        rcCardDisplay_ = { rcPanel_.left, y, cardRightCat0, y + c1H };
        int pillH = res.S(30);
        int pillW = std::max<int>(res.S(94), std::max(measureMedW(L"简体中文", res.S(72), res.S(24)), measureMedW(L"English", res.S(72), res.S(24))));
        int ry = y + res.S(44);
        rcLangBtns_[0] = { ctlX, ry, ctlX + pillW, ry + pillH };
        rcLangBtns_[1] = { ctlX + pillW + res.S(8), ry, ctlX + pillW * 2 + res.S(8), ry + pillH };
        ry += res.S(42);
        int tW = std::max<int>(res.S(88), std::max({
            measureMedW(Localization::TW("Settings.Theme.System"), res.S(72), res.S(24)),
            measureMedW(Localization::TW("Settings.Theme.Light"), res.S(72), res.S(24)),
            measureMedW(Localization::TW("Settings.Theme.Dark"), res.S(72), res.S(24))
        }));
        for (int i = 0; i < 3; ++i) {
            rcThemeBtns_[i] = { ctlX + i * (tW + res.S(8)), ry, ctlX + i * (tW + res.S(8)) + tW, ry + pillH };
        }
        ry += res.S(42);
        int sW = res.S(74);
        for (int i = 0; i < 4; ++i) {
            sW = std::max<int>(sW, measureMedW(kUiScaleLabels[i], res.S(64), res.S(22)));
        }
        int maxRowW = std::max<int>(res.S(180), cardRightCat0 - pad - ctlX);
        if (sW * 4 + res.S(24) > maxRowW) {
            sW = std::max<int>(res.S(46), (maxRowW - res.S(24)) / 4);
        }
        for (int i = 0; i < 4; ++i) {
            rcScaleBtns_[i] = { ctlX + i * (sW + res.S(8)), ry, ctlX + i * (sW + res.S(8)) + sW, ry + pillH };
        }

        y = rcCardDisplay_.bottom + gap;
        int c2H = res.S(190);
        rcCardBehavior_ = { rcPanel_.left, y, cardRightCat0, y + c2H };
        int ty = y + res.S(44);
        int tglW = res.S(36);
        int tglH = res.S(20);
        rcTglMinTray_  = { px, ty + res.S(3), px + tglW, ty + res.S(3) + tglH }; ty += res.S(34);
        rcTglRemWin_   = { px, ty + res.S(3), px + tglW, ty + res.S(3) + tglH }; ty += res.S(34);
        rcTglAuto_     = { px, ty + res.S(3), px + tglW, ty + res.S(3) + tglH }; ty += res.S(34);
        rcTglElevAuto_ = { px, ty + res.S(3), px + tglW, ty + res.S(3) + tglH };

        y = rcCardBehavior_.bottom + gap;
        int c3H = res.S(88);
        rcCardPrivilege_ = { rcPanel_.left, y, cardRightCat0, y + c3H };
        rcBtnElevate_ = { ctlX + res.S(142), y + res.S(44), ctlX + res.S(142) + res.S(136), y + res.S(44) + res.S(30) };
        UpdateScrollChildVisibility(btnElevate_, rcBtnElevate_.left, rcBtnElevate_.top,
            rcBtnElevate_.right - rcBtnElevate_.left, rcBtnElevate_.bottom - rcBtnElevate_.top,
            visible_ && activeCat == 0 && !host_.isAdmin);
    }

    // ===== Cat 1: Probes & Dedup =====
    {
        bool cat1Vis = visible_ && (activeCat == 1);
        int y = rcPanel_.top + res.S(48) + cat1Off;
        int pillH = res.S(30);
        int pW = std::max<int>(res.S(92), std::max({
            measureMedW(Localization::TW("Settings.Probe.ProxyShort"), res.S(72), res.S(24)),
            measureMedW(Localization::TW("Settings.Probe.EtwShort"), res.S(72), res.S(24)),
            measureMedW(Localization::TW("Settings.Probe.DualShort"), res.S(72), res.S(24))
        }));
        for (int i = 0; i < 3; ++i) {
            rcProbeBtns_[i] = { ctlX + i * (pW + res.S(8)), y, ctlX + i * (pW + res.S(8)) + pW, y + pillH };
        }

        y += res.S(42);
        int eW0 = measureMedW(Localization::TW("Settings.AutoPipe"), res.S(124), res.S(24));
        int eW1 = measureMedW(Localization::TW("Settings.ManualTcp"), res.S(124), res.S(24));
        int maxPairW = std::max<int>(res.S(200), pr - ctlX - res.S(8));
        int eW = std::min<int>(maxPairW / 2, std::max<int>(res.S(144), std::max(eW0, eW1)));
        rcEndpointBtns_[0] = { ctlX, y, ctlX + eW, y + pillH };
        rcEndpointBtns_[1] = { ctlX + eW + res.S(8), y, ctlX + eW * 2 + res.S(8), y + pillH };

        y += res.S(42);
        int rowAvail = std::max<int>(res.S(220), pr - ctlX - res.S(16));
        int hostW = std::min<int>(res.S(172), rowAvail * 38 / 100);
        int portW = std::min<int>(res.S(84),  std::max<int>(res.S(58), rowAvail * 20 / 100));
        int secW  = std::min<int>(res.S(230), std::max<int>(res.S(96), rowAvail - hostW - portW));
        rcHostBox_ = { ctlX, y, ctlX + hostW, y + pillH };
        rcPortBox_ = { rcHostBox_.right + res.S(8), y, rcHostBox_.right + res.S(8) + portW, y + pillH };
        rcSecretBox_ = { rcPortBox_.right + res.S(8), y, std::min<int>(pr, rcPortBox_.right + res.S(8) + secW), y + pillH };
        rcSecretEye_ = { rcSecretBox_.right - res.S(26), y + res.S(4), rcSecretBox_.right - res.S(4), y + pillH - res.S(4) };

        int editH = res.S(20);
        int editOff = (pillH - editH) / 2;
        UpdateScrollChildVisibility(editHost_, rcHostBox_.left + res.S(8), y + editOff, std::max<int>(24, hostW - res.S(16)), editH, cat1Vis);
        UpdateScrollChildVisibility(editPort_, rcPortBox_.left + res.S(8), y + editOff, std::max<int>(24, portW - res.S(16)), editH, cat1Vis);
        UpdateScrollChildVisibility(editSecret_, rcSecretBox_.left + res.S(8), y + editOff, std::max<int>(32, static_cast<int>(rcSecretBox_.right - rcSecretBox_.left) - res.S(36)), editH, cat1Vis);

        y += res.S(40);
        rcBtnTestConn_ = { ctlX, y, ctlX + res.S(120), y + res.S(30) };
        UpdateScrollChildVisibility(btnTestConn_, rcBtnTestConn_.left, rcBtnTestConn_.top,
            rcBtnTestConn_.right - rcBtnTestConn_.left, rcBtnTestConn_.bottom - rcBtnTestConn_.top, cat1Vis);

        y += res.S(42);
        int tglW = res.S(36);
        int tglH = res.S(20);
        rcTglWs_        = { ctlX, y + res.S(3), ctlX + tglW, y + res.S(3) + tglH }; y += res.S(34);
        rcTglDedup_     = { ctlX, y + res.S(3), ctlX + tglW, y + res.S(3) + tglH }; y += res.S(34);
        rcTglIgnoreLan_ = { ctlX, y + res.S(3), ctlX + tglW, y + res.S(3) + tglH }; y += res.S(38);

        int ppW = res.S(88);
        for (int i = 0; i < 3; ++i) ppW = std::max<int>(ppW, measureMedW(kPollPresets[i].label, res.S(76), res.S(22)));
        for (int i = 0; i < 3; ++i) {
            rcPollBtns_[i] = { ctlX + i * (ppW + res.S(8)), y, ctlX + i * (ppW + res.S(8)) + ppW, y + pillH };
        }

        y += res.S(46);
        rcBtnSaveProbes_ = { ctlX, y, ctlX + res.S(120), y + res.S(32) };
        rcBtnReconnect_  = { rcBtnSaveProbes_.right + res.S(8), y, rcBtnSaveProbes_.right + res.S(8) + res.S(136), y + res.S(32) };
        UpdateScrollChildVisibility(btnSaveProbes_, rcBtnSaveProbes_.left, rcBtnSaveProbes_.top,
            rcBtnSaveProbes_.right - rcBtnSaveProbes_.left, rcBtnSaveProbes_.bottom - rcBtnSaveProbes_.top, cat1Vis);
        UpdateScrollChildVisibility(btnReconnect_, rcBtnReconnect_.left, rcBtnReconnect_.top,
            rcBtnReconnect_.right - rcBtnReconnect_.left, rcBtnReconnect_.bottom - rcBtnReconnect_.top, cat1Vis);
    }

    // ===== Cat 2: Storage & Data =====
    {
        bool cat2Vis = visible_ && (activeCat == 2);
        int y = rcPanel_.top + res.S(48) + cat2Off;
        rcDbStatsBox_ = { px, y, pr, y + res.S(74) };
        y = rcDbStatsBox_.bottom + res.S(16);

        int pH = res.S(30);
        int pX = ctlX;
        int pY = y;
        for (int i = 0; i < 6; ++i) {
            int pW = cat2PillW[i];
            if (pX > ctlX && pX + pW > pr) {
                pX = ctlX;
                pY += pH + res.S(6);
            }
            rcPrunePills_[i] = { pX, pY, std::min<int>(pr, pX + pW), pY + pH };
            pX += pW + res.S(6);
        }
        if (hdc) {
            if (oldF) SelectObject(hdc, oldF);
            ReleaseDC(host_.hwnd, hdc);
        }

        y = pY + pH + res.S(16);
        rcPruneDateBox_ = { ctlX, y, ctlX + res.S(146), y + pH };
        UpdateScrollChildVisibility(btnPruneNow_, rcPruneDateBox_.right + res.S(8), y, res.S(114), pH, cat2Vis);

        y += res.S(50);
        int bx = px;
        int bH = res.S(32);
        auto place = [&](HWND b, int w) {
            if (bx > px && bx + w > pr) { bx = px; y += bH + res.S(8); }
            UpdateScrollChildVisibility(b, bx, y, w, bH, cat2Vis);
            bx += w + res.S(8);
        };
        place(btnBackupDb_, res.S(120));
        place(btnRestoreDb_, res.S(120));
        place(btnExportCfg_, res.S(118));
        place(btnImportCfg_, res.S(118));
        place(btnOpenDir_, res.S(134));
        place(btnClearDb_, res.S(120));
    }

    // ===== Cat 3: Diagnostics & Logs =====
    {
        int y = rcPanel_.top + res.S(46);
        rcDiagSummaryBox_ = { px, y, rcPanel_.right - pad, y + res.S(118) };
        int btnY = rcDiagSummaryBox_.bottom + res.S(10);
        if (btnDiagReconnect_) VirtualListView::SetChildRect(btnDiagReconnect_, px, btnY, res.S(136), res.S(32));
        if (btnExportDiag_) VirtualListView::SetChildRect(btnExportDiag_, px + res.S(146), btnY, res.S(144), res.S(32));

        int lvTop = btnY + res.S(42);
        if (lvLogs_) {
            int lvW = std::max<int>(10, static_cast<int>(rcPanel_.right - rcPanel_.left - res.S(2)));
            VirtualListView::SetChildRect(lvLogs_,
                rcPanel_.left + res.S(1),
                lvTop,
                lvW,
                std::max<int>(10, static_cast<int>(rcPanel_.bottom - lvTop - res.S(2))));
            VirtualListView::FitColumnsToWidth(lvLogs_, {
                { 0.00, res.S(134), res.S(134) },
                { 0.00, res.S(60),  res.S(60) },
                { 0.00, res.S(100), res.S(100) },
                { 1.00, res.S(260), 0 }
            }, lvW, res.dpi);
        }
    }
    SyncTooltips();
}

void SettingsView::SaveGeneralInstant(bool langChanged, bool themeChanged, bool autostartChanged, bool scaleChanged) {
    AppConfig cur = host_.coordinator->GetConfig();
    bool prevAuto = cur.autostartEnabled;
    bool prevElev = cur.elevatedAutostart;

    cur.language = draft_.language;
    cur.themeMode = draft_.themeMode;
    cur.uiScalePercent = AppConfig::NormalizeUiScalePercent(draft_.uiScalePercent);
    cur.minimizeToTrayOnClose = draft_.minimizeToTrayOnClose;
    cur.rememberWindowPlacement = draft_.rememberWindowPlacement;

    host_.coordinator->UpdateConfig(cur);
    if (langChanged || themeChanged || scaleChanged) host_.onAppearanceChanged(langChanged, themeChanged);
    host_.onConfigUpdated();
    if (visible_) InvalidateRect(host_.hwnd, &bounds_, FALSE);

    if (autostartChanged) {
        uint64_t reqGen = ++autostartGen_;
        bool wantAuto = draft_.autostartEnabled;
        bool wantElev = draft_.elevatedAutostart;
        bool isAdmin = host_.isAdmin;
        struct AutostartApplyOut {
            bool ok = false;
            bool finalAuto = false;
            bool finalElev = false;
            bool needAdminToast = false;
        };
        host_.RunGuarded(
            TaskLane::Maintenance,
            false,
            [wantAuto, wantElev, prevAuto, prevElev, isAdmin](TelemetryCoordinator&) -> AutostartApplyOut {
                bool ok = AutostartService::SetEnabled(wantAuto, wantElev);
                if (ok) {
                    return { true, wantAuto, wantElev, false };
                }
                if (wantAuto && wantElev && !isAdmin) {
                    if (AutostartService::SetEnabled(true, false)) {
                        return { true, true, false, true };
                    }
                    return { false, prevAuto, prevElev, true };
                }
                return { false, prevAuto, prevElev, wantElev && !isAdmin };
            },
            [this, reqGen](AutostartApplyOut out) {
                if (reqGen != autostartGen_) return;
                draft_.autostartEnabled = out.finalAuto;
                draft_.elevatedAutostart = out.finalElev;
                if (out.ok) {
                    AppConfig cur2 = host_.coordinator->GetConfig();
                    cur2.autostartEnabled = out.finalAuto;
                    cur2.elevatedAutostart = out.finalElev;
                    host_.coordinator->UpdateConfig(cur2);
                    if (out.needAdminToast && host_.onShowToast) {
                        host_.onShowToast(Localization::TW("Probe.Etw.NeedAdmin"), true);
                    }
                } else if (host_.onShowToast) {
                    host_.onShowToast(Localization::TW(out.needAdminToast ? "Probe.Etw.NeedAdmin" : "Export.Failed"), true);
                }
                if (visible_ && host_.hwnd && IsWindow(host_.hwnd)) {
                    InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
                }
            });
    }
}

void SettingsView::SaveProbeSettings() {
    wchar_t hBuf[256]{}, pBuf[64]{}, sBuf[256]{};
    if (editHost_) GetWindowTextW(editHost_, hBuf, 256);
    if (editPort_) GetWindowTextW(editPort_, pBuf, 64);
    if (editSecret_) GetWindowTextW(editSecret_, sBuf, 256);

    int port = 0;
    bool portValid = false;
    try {
        std::string ps = TrimAscii(WideToUtf8(pBuf));
        if (!ps.empty()) {
            size_t pos = 0;
            int parsed = std::stoi(ps, &pos);
            if (pos == ps.size() && parsed >= 1 && parsed <= 65535) {
                port = parsed;
                portValid = true;
            }
        }
    } catch (...) {}

    if (draft_.proxyEndpointMode == ProxyEndpointMode::ManualTcp && !portValid) {
        host_.onShowToast(Localization::TW("Settings.InvalidPort"), true);
        return;
    }

    AppConfig cur = host_.coordinator->GetConfig();
    cur.probeMode = draft_.probeMode;
    cur.proxyEndpointMode = draft_.proxyEndpointMode;
    if (draft_.proxyEndpointMode == ProxyEndpointMode::ManualTcp) {
        cur.manualHost = TrimAscii(WideToUtf8(hBuf));
        if (cur.manualHost.empty()) cur.manualHost = "127.0.0.1";
        cur.manualPort = port;
        cur.manualSecret = WideToUtf8(sBuf);
        cur.manualSecretEncPreserved.clear();
    } else {
        std::string hStr = TrimAscii(WideToUtf8(hBuf));
        if (!hStr.empty()) cur.manualHost = hStr;
        if (portValid) cur.manualPort = port;
        std::string sStr = WideToUtf8(sBuf);
        if (sStr != cur.manualSecret) {
            cur.manualSecret = std::move(sStr);
            cur.manualSecretEncPreserved.clear();
        }
    }
    cur.useWebSocketProxy = draft_.useWebSocketProxy;
    cur.dualDeduplicate = draft_.dualDeduplicate;
    cur.ignoreLanTrafficInEtw = draft_.ignoreLanTrafficInEtw;
    cur.pollIntervalSeconds = draft_.pollIntervalSeconds;
    cur.flushIntervalSeconds = draft_.flushIntervalSeconds;

    draft_ = cur;
    probeDirty_ = false;
    host_.coordinator->UpdateConfig(cur);
    host_.onConfigUpdated();
    host_.onShowToast(Localization::TW("Settings.Saved"), false);
    if (visible_) InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
}

void SettingsView::RunTestConnectionAsync() {
    if (testingConn_) return;
    wchar_t hBuf[256]{}, pBuf[64]{}, sBuf[256]{};
    if (editHost_) GetWindowTextW(editHost_, hBuf, 256);
    if (editPort_) GetWindowTextW(editPort_, pBuf, 64);
    if (editSecret_) GetWindowTextW(editSecret_, sBuf, 256);

    AppConfig testCfg = draft_;
    testCfg.manualHost = TrimAscii(WideToUtf8(hBuf));
    int testPort = 9097;
    try { testPort = std::stoi(TrimAscii(WideToUtf8(pBuf))); } catch (...) { testPort = 9097; }
    testCfg.manualPort = std::clamp(testPort, 1, 65535);
    testCfg.manualSecret = WideToUtf8(sBuf);

    testingConn_ = true;
    testResultText_ = Localization::TW("Settings.Testing");
    if (btnTestConn_) SetWindowTextW(btnTestConn_, Localization::TW("Settings.Testing").c_str());
    InvalidateRect(host_.hwnd, &rcPanel_, FALSE);

    struct ConnTestOut {
        bool ok = false;
        std::string msg;
        std::string pipe;
    };
    host_.RunGuarded(
        TaskLane::Maintenance,
        false,
        [testCfg](TelemetryCoordinator&) -> ConnTestOut {
            auto [ok, msg] = ProxyApiProbe::TestConnection(testCfg);
            std::string pipe = ProxyApiProbe::DiscoverPipeName(testCfg.preferredPipeName);
            return { ok, std::move(msg), std::move(pipe) };
        },
        [this](ConnTestOut out) {
            testingConn_ = false;
            testResultOk_ = out.ok;
            testResultText_ = Utf8ToWide(out.msg);
            discoveredPipe_ = std::move(out.pipe);
            if (btnTestConn_) SetWindowTextW(btnTestConn_, Localization::TW("Settings.TestConn").c_str());
            if (visible_) InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
        });
}

void SettingsView::RunManualPruneAsync() {
    std::wstring dateStr = FormatIsoDateW(pruneDate_);
    std::wstring confirm = Localization::F1W("Settings.ManualPruneConfirm", dateStr);
    if (MessageBoxW(host_.hwnd, confirm.c_str(), Localization::TW("Common.Confirm").c_str(), MB_YESNO | MB_ICONQUESTION) != IDYES) return;
    SYSTEMTIME st = pruneDate_;
    st.wHour = 0; st.wMinute = 0; st.wSecond = 0; st.wMilliseconds = 0;
    int64_t cutoffEpoch = FloorToHourEpoch(LocalSystemTimeToUtcEpoch(st));

    host_.RunGuarded(
        TaskLane::Maintenance,
        false,
        [cutoffEpoch](TelemetryCoordinator& coord) {
            coord.FlushNow();
            return coord.Database().DeleteBeforeEpoch(cutoffEpoch, true);
        },
        [this](int deleted) {
            host_.onShowToast(Localization::F1W("Settings.ManualPruneDone", std::to_wstring(deleted)), false);
            RefreshStatsAndLogs();
            host_.onRequestDbRefresh();
        });
}

void SettingsView::RunBackupDbAsync() {
    wchar_t fileBuf[MAX_PATH] = L"trafficlens_backup.db";
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = host_.hwnd;
    ofn.lpstrFilter = L"SQLite Database (*.db)\0*.db\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = L"db";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&ofn)) return;

    std::wstring dest = fileBuf;
    host_.RunGuarded(
        TaskLane::Maintenance,
        false,
        [dest](TelemetryCoordinator& coord) {
            coord.FlushNow();
            return coord.Database().BackupTo(dest);
        },
        [this, dest](bool ok) {
            if (ok) host_.onShowToast(Localization::F1W("Settings.BackupDone", dest), false);
            else host_.onShowToast(Localization::TW("Export.Failed"), true);
        });
}

void SettingsView::RunRestoreDbAsync() {
    wchar_t fileBuf[MAX_PATH] = L"";
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = host_.hwnd;
    ofn.lpstrFilter = L"SQLite Database (*.db)\0*.db\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetOpenFileNameW(&ofn)) return;

    if (MessageBoxW(host_.hwnd, Localization::TW("Settings.RestoreConfirm").c_str(),
        Localization::TW("Common.Confirm").c_str(), MB_YESNO | MB_ICONWARNING) != IDYES) return;

    std::wstring src = fileBuf;
    host_.RunGuarded(
        TaskLane::Maintenance,
        false,
        [src](TelemetryCoordinator& coord) {
            return coord.RestoreDatabaseFrom(src);
        },
        [this](bool ok) {
            if (ok) {
                host_.onShowToast(Localization::TW("Settings.RestoreDone"), false);
                RefreshStatsAndLogs();
                host_.onRequestDbRefresh();
            } else {
                host_.onShowToast(Localization::TW("Export.Failed"), true);
            }
        });
}

void SettingsView::RunExportConfig() {
    wchar_t fileBuf[MAX_PATH] = L"trafficlens_config.json";
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = host_.hwnd;
    ofn.lpstrFilter = L"JSON Config (*.json)\0*.json\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = L"json";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&ofn)) return;

    bool ok = host_.coordinator->Store().ExportConfigToFile(host_.coordinator->GetConfig(), fileBuf, false);
    if (ok) host_.onShowToast(Localization::F1W("Settings.ConfigExportDone", fileBuf), false);
    else host_.onShowToast(Localization::TW("Export.Failed"), true);
}

void SettingsView::RunImportConfig() {
    wchar_t fileBuf[MAX_PATH] = L"";
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = host_.hwnd;
    ofn.lpstrFilter = L"JSON Config (*.json)\0*.json\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetOpenFileNameW(&ofn)) return;

    AppConfig imported;
    if (!host_.coordinator->Store().ImportConfigFromFile(fileBuf, imported)) {
        host_.onShowToast(Localization::TW("Export.Failed"), true);
        return;
    }
    AppConfig prev = host_.coordinator->GetConfig();
    if (!imported.windowPlacement.valid && prev.windowPlacement.valid) {
        imported.windowPlacement = prev.windowPlacement;
    }
    if (imported.columnWidths.empty() && !prev.columnWidths.empty()) {
        imported.columnWidths = prev.columnWidths;
    }
    bool langChanged = (prev.language != imported.language);
    bool themeChanged = (prev.themeMode != imported.themeMode);
    bool scaleChanged = (prev.uiScalePercent != imported.uiScalePercent);
    host_.coordinator->UpdateConfig(imported);
    LoadFromConfig();
    if (langChanged || themeChanged || scaleChanged) host_.onAppearanceChanged(langChanged, themeChanged);
    host_.onConfigUpdated();
    host_.onShowToast(Localization::TW("Settings.ConfigImportDone"), false);
}

void SettingsView::RunClearDbAsync() {
    if (MessageBoxW(host_.hwnd, Localization::TW("Settings.ClearConfirm").c_str(),
        Localization::TW("Common.Confirm").c_str(), MB_YESNO | MB_ICONWARNING) != IDYES) return;
    host_.RunGuarded(
        TaskLane::Maintenance,
        false,
        [](TelemetryCoordinator& coord) {
            coord.ClearAllHistory();
        },
        [this]() {
            host_.onShowToast(Localization::TW("Settings.Cleared"), false);
            RefreshStatsAndLogs();
            host_.onRequestDbRefresh();
        });
}

void SettingsView::RunExportDiagnostics() {
    wchar_t fileBuf[MAX_PATH] = L"trafficlens_diagnostics.txt";
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = host_.hwnd;
    ofn.lpstrFilter = L"Text Report (*.txt)\0*.txt\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = L"txt";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&ofn)) return;

    std::string summary = host_.coordinator->BuildDiagnosticsSummary();
    if (Logger::ExportDiagnostics(fileBuf, summary)) {
        host_.onShowToast(Localization::F1W("Settings.DiagExportDone", fileBuf), false);
    } else {
        host_.onShowToast(Localization::TW("Export.Failed"), true);
    }
}

void SettingsView::Paint(HDC hdc, Gdiplus::Graphics& g) {
    if (!visible_) return;
    PaintTabBar(hdc, g);

    int cat = std::clamp(host_.state->settingsCategory, 0, 3);
    if (cat == 0) {
        int savedDc = SaveDC(hdc);
        IntersectClipRect(hdc, rcPanel_.left, rcPanel_.top, rcPanel_.right, rcPanel_.bottom);
        Gdiplus::GraphicsState gState = g.Save();
        g.SetClip(Gdiplus::Rect(rcPanel_.left, rcPanel_.top,
            std::max(0, static_cast<int>(rcPanel_.right - rcPanel_.left)),
            std::max(0, static_cast<int>(rcPanel_.bottom - rcPanel_.top))));
        PaintGeneralPanel(hdc, g);
        g.Restore(gState);
        RestoreDC(hdc, savedDc);
        PaintScrollbar(g);
    } else if (cat == 1 || cat == 2) {
        DrawElevatedCard(g, rcPanel_, host_.res->Sf(6.0f));
        int savedDc = SaveDC(hdc);
        IntersectClipRect(hdc, rcPanel_.left + 1, rcPanel_.top + 1, rcPanel_.right - 1, rcPanel_.bottom - 1);
        Gdiplus::GraphicsState gState = g.Save();
        g.SetClip(Gdiplus::Rect(rcPanel_.left + 1, rcPanel_.top + 1,
            std::max(0, static_cast<int>(rcPanel_.right - rcPanel_.left - 2)),
            std::max(0, static_cast<int>(rcPanel_.bottom - rcPanel_.top - 2))));
        if (cat == 1) PaintProbesPanel(hdc, g);
        else PaintStoragePanel(hdc, g);
        g.Restore(gState);
        RestoreDC(hdc, savedDc);
        PaintScrollbar(g);
    } else {
        DrawElevatedCard(g, rcPanel_, host_.res->Sf(6.0f));
        PaintDiagnosticsPanel(hdc, g);
    }
}

void SettingsView::PaintTabBar(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    SetBkMode(hdc, TRANSPARENT);

    Gdiplus::Pen linePen(ToGpColor(pal.borderSubtle), 1.0f);
    g.DrawLine(&linePen,
        static_cast<float>(rcTabBar_.left), static_cast<float>(rcTabBar_.bottom - 1),
        static_cast<float>(rcTabBar_.right), static_cast<float>(rcTabBar_.bottom - 1));

    int activeCat = std::clamp(host_.state->settingsCategory, 0, 3);
    HGDIOBJ oldF = SelectObject(hdc, res.fontRegular);
    for (int i = 0; i < 4; ++i) {
        bool active = (i == activeCat);
        bool hov = (i == hoveredCat_);
        if (hov && !active) {
            RECT hrc = { rcCatBtns_[i].left, rcCatBtns_[i].top + res.S(2), rcCatBtns_[i].right, rcCatBtns_[i].bottom - res.S(4) };
            DrawRoundRectAA(g, hrc, res.Sf(5.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        }
        if (active) {
            Gdiplus::SolidBrush bar(ToGpColor(acc.base));
            g.FillRectangle(&bar,
                static_cast<float>(rcCatBtns_[i].left + res.S(8)),
                static_cast<float>(rcTabBar_.bottom - res.S(2)),
                static_cast<float>((rcCatBtns_[i].right - rcCatBtns_[i].left) - res.S(16)),
                res.Sf(2.5f));
        }
        SelectObject(hdc, active ? res.fontMedium : res.fontRegular);
        SetTextColor(hdc, active ? acc.base : pal.textSecondary);
        RECT tr = rcCatBtns_[i];
        std::wstring catTxt = Localization::TW(kCatKeys[i]);
        DWriteDrawText(hdc, catTxt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, catTxt, tr);
    }
    SelectObject(hdc, oldF);
}

void SettingsView::PaintGeneralPanel(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    int pad = res.S(18);
    int px = rcPanel_.left + pad;
    int labelW = std::max<int>(res.S(80), static_cast<int>(rcLangBtns_[0].left - px - res.S(8)));
    SetBkMode(hdc, TRANSPARENT);

    auto drawCardHeader = [&](const RECT& card, const char* key) {
        DrawElevatedCard(g, card, res.Sf(6.0f));
        HGDIOBJ f = SelectObject(hdc, res.fontSection);
        SetTextColor(hdc, pal.textPrimary);
        RECT hdr = { card.left + pad, card.top + res.S(10), card.right - pad, card.top + res.S(36) };
        DWriteDrawText(hdc, Localization::TW(key).c_str(), -1, &hdr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SelectObject(hdc, f);
    };

    auto drawLabel = [&](int y, const char* key) {
        HGDIOBJ f = SelectObject(hdc, res.fontRegular);
        SetTextColor(hdc, pal.textSecondary);
        RECT lr = { px, y, px + labelW, y + res.S(30) };
        DWriteDrawText(hdc, Localization::TW(key).c_str(), -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        SelectObject(hdc, f);
    };

    auto drawOption = [&](const RECT& r, const std::wstring& txt, bool active, int pid) {
        bool hov = (hoveredPill_ == pid);
        Gdiplus::Color bg = (!active && hov) ? ToGpColor(pal.bgHover) : Gdiplus::Color(0, 0, 0, 0);
        COLORREF bd = active ? acc.base : pal.borderStrong;
        DrawRoundRectAA(g, r, res.Sf(6.0f), bg, ToGpColor(bd), 1.0f);
        HGDIOBJ f = SelectObject(hdc, active ? res.fontMedium : res.fontRegular);
        SetTextColor(hdc, active ? acc.base : pal.textBody);
        RECT tr{ r.left + res.S(4), r.top, r.right - res.S(4), r.bottom };
        DWriteDrawText(hdc, txt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, txt, tr);
        SelectObject(hdc, f);
    };

    // 卡片 1：显示与外观
    drawCardHeader(rcCardDisplay_, "Settings.CardDisplay");
    drawLabel(rcLangBtns_[0].top, "Settings.LanguageLabel");
    drawOption(rcLangBtns_[0], L"简体中文", draft_.language != "en-US", 0);
    drawOption(rcLangBtns_[1], L"English", draft_.language == "en-US", 1);

    drawLabel(rcThemeBtns_[0].top, "Settings.ThemeLabel");
    drawOption(rcThemeBtns_[0], Localization::TW("Settings.Theme.System"), draft_.themeMode == ThemeMode::System, 2);
    drawOption(rcThemeBtns_[1], Localization::TW("Settings.Theme.Light"), draft_.themeMode == ThemeMode::Light, 3);
    drawOption(rcThemeBtns_[2], Localization::TW("Settings.Theme.Dark"), draft_.themeMode == ThemeMode::Dark, 4);

    drawLabel(rcScaleBtns_[0].top, "Settings.UiScaleLabel");
    int curScale = AppConfig::NormalizeUiScalePercent(draft_.uiScalePercent);
    for (int i = 0; i < 4; ++i) {
        drawOption(rcScaleBtns_[i], kUiScaleLabels[i], curScale == kUiScaleValues[i], 5 + i);
    }

    // 卡片 2：窗口与开机常驻
    drawCardHeader(rcCardBehavior_, "Settings.CardBehavior");
    auto drawToggleRow = [&](const RECT& trc, bool checked, int tid, const char* key) {
        DrawFluentToggleAA(g, trc, checked, hoveredToggle_ == tid, res.dpi);
        HGDIOBJ f = SelectObject(hdc, res.fontRegular);
        SetTextColor(hdc, pal.textBody);
        RECT txtRc = { trc.right + res.S(10), trc.top - res.S(4), rcPanel_.right - pad, trc.bottom + res.S(4) };
        std::wstring lbl = Localization::TW(key);
        DWriteDrawText(hdc, lbl.c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, lbl, txtRc);
        SelectObject(hdc, f);
    };
    drawToggleRow(rcTglMinTray_, draft_.minimizeToTrayOnClose, 0, "Settings.MinToTray");
    drawToggleRow(rcTglRemWin_, draft_.rememberWindowPlacement, 1, "Settings.RememberWin");
    drawToggleRow(rcTglAuto_, draft_.autostartEnabled, 2, "Settings.Autostart");
    drawToggleRow(rcTglElevAuto_, draft_.elevatedAutostart, 3, "Settings.ElevatedAutostart");

    // 卡片 3：采集权限
    drawCardHeader(rcCardPrivilege_, "Settings.CardPrivilege");
    int py = rcBtnElevate_.top;
    drawLabel(py, "Settings.PrivilegeLabel");
    int ctlX = rcLangBtns_[0].left;
    RECT badgeRc = { ctlX, py + res.S(1), ctlX + res.S(130), py + res.S(29) };
    DrawRoundRectAA(g, badgeRc, res.Sf(4.0f),
        Gdiplus::Color(0, 0, 0, 0),
        ToGpColor(host_.isAdmin ? pal.borderStrong : pal.borderSubtle), 1.0f);
    HGDIOBJ oldF = SelectObject(hdc, res.fontSmall);
    SetTextColor(hdc, host_.isAdmin ? pal.textPrimary : pal.textSecondary);
    std::wstring badgeTxt = Localization::TW(host_.isAdmin ? "Settings.AdminBadgeYes" : "Settings.AdminBadgeNo");
    DWriteDrawText(hdc, badgeTxt.c_str(), -1, &badgeRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, badgeTxt, badgeRc);
    SelectObject(hdc, oldF);
}

void SettingsView::PaintProbesPanel(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    int pad = res.S(20);
    int px = rcPanel_.left + pad;
    int labelW = res.S(185);
    SetBkMode(hdc, TRANSPARENT);

    HGDIOBJ oldF = SelectObject(hdc, res.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    RECT hdr = { px, rcProbeBtns_[0].top - res.S(40), rcPanel_.right - pad, rcProbeBtns_[0].top - res.S(12) };
    DWriteDrawText(hdc, Localization::TW("Settings.ProbeSection").c_str(), -1, &hdr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    auto drawLabel = [&](int y, const char* key) {
        SelectObject(hdc, res.fontRegular);
        SetTextColor(hdc, pal.textSecondary);
        RECT lr = { px, y, px + labelW, y + res.S(34) };
        DWriteDrawText(hdc, Localization::TW(key).c_str(), -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    };

    auto drawOption = [&](const RECT& r, const std::wstring& txt, bool active, int pid) {
        const auto& acc = ThemeManager::Accent();
        bool hov = (hoveredPill_ == pid);
        Gdiplus::Color bg = (!active && hov) ? ToGpColor(pal.bgHover) : Gdiplus::Color(0, 0, 0, 0);
        COLORREF bd = active ? acc.base : pal.borderStrong;
        DrawRoundRectAA(g, r, res.Sf(6.0f), bg, ToGpColor(bd), 1.0f);
        SelectObject(hdc, active ? res.fontMedium : res.fontRegular);
        SetTextColor(hdc, active ? acc.base : pal.textBody);
        RECT tr{ r.left + res.S(6), r.top, r.right - res.S(6), r.bottom };
        DWriteDrawText(hdc, txt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, txt, tr);
    };

    drawLabel(rcProbeBtns_[0].top, "Settings.ProbeMode");
    drawOption(rcProbeBtns_[0], Localization::TW("Settings.Probe.ProxyShort"), draft_.probeMode == ProbeMode::ProxyOnly, 10);
    drawOption(rcProbeBtns_[1], Localization::TW("Settings.Probe.EtwShort"), draft_.probeMode == ProbeMode::EtwOnly, 11);
    drawOption(rcProbeBtns_[2], Localization::TW("Settings.Probe.DualShort"), draft_.probeMode == ProbeMode::Dual, 12);

    drawLabel(rcEndpointBtns_[0].top, "Settings.ProxySection");
    drawOption(rcEndpointBtns_[0], Localization::TW("Settings.AutoPipe"), draft_.proxyEndpointMode == ProxyEndpointMode::AutoNamedPipe, 13);
    drawOption(rcEndpointBtns_[1], Localization::TW("Settings.ManualTcp"), draft_.proxyEndpointMode == ProxyEndpointMode::ManualTcp, 14);

    if (!discoveredPipe_.empty() && rcEndpointBtns_[1].right + res.S(12) < rcPanel_.right - pad) {
        SelectObject(hdc, res.fontMonoSmall);
        SetTextColor(hdc, pal.textSecondary);
        RECT prc = { rcEndpointBtns_[1].right + res.S(10), rcEndpointBtns_[0].top, rcPanel_.right - pad, rcEndpointBtns_[0].bottom };
        std::wstring pipeW = Utf8ToWide(discoveredPipe_);
        DWriteDrawText(hdc, pipeW.c_str(), -1, &prc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, pipeW, prc);
    }

    drawLabel(rcHostBox_.top, "Settings.Host");
    bool manual = (draft_.proxyEndpointMode == ProxyEndpointMode::ManualTcp);
    DrawModernInputBoxAA(g, rcHostBox_, GetFocus() == editHost_, !manual, res.dpi);
    DrawModernInputBoxAA(g, rcPortBox_, GetFocus() == editPort_, !manual, res.dpi);
    DrawModernInputBoxAA(g, rcSecretBox_, GetFocus() == editSecret_, !manual, res.dpi);

    if (manual) {
        if (hoveredSecretEye_) DrawRoundRectAA(g, rcSecretEye_, res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        DrawVectorIcon(g, VectorIconId::Eye,
            static_cast<float>(rcSecretEye_.left + res.S(4)),
            static_cast<float>(rcSecretEye_.top + res.S(4)),
            res.Sf(14.0f), secretVisible_ ? pal.textPrimary : pal.textMuted, 1.5f);
    }

    if (!testResultText_.empty() && rcBtnTestConn_.right + res.S(12) < rcPanel_.right - pad) {
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, testingConn_ ? pal.textSecondary : (testResultOk_ ? pal.textPrimary : pal.dangerFg));
        RECT tr = { rcBtnTestConn_.right + res.S(12), rcBtnTestConn_.top, rcPanel_.right - pad, rcBtnTestConn_.bottom };
        DWriteDrawText(hdc, testResultText_.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, testResultText_, tr);
    }

    auto drawToggleRow = [&](const RECT& trc, bool checked, int tid, const char* key) {
        DrawFluentToggleAA(g, trc, checked, hoveredToggle_ == tid, res.dpi);
        SelectObject(hdc, res.fontRegular);
        SetTextColor(hdc, pal.textBody);
        RECT txtRc = { trc.right + res.S(12), trc.top - res.S(4), rcPanel_.right - pad, trc.bottom + res.S(4) };
        std::wstring lbl = Localization::TW(key);
        DWriteDrawText(hdc, lbl.c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, lbl, txtRc);
    };
    drawToggleRow(rcTglWs_, draft_.useWebSocketProxy, 10, "Settings.UseWebSocket");
    drawToggleRow(rcTglDedup_, draft_.dualDeduplicate, 11, "Settings.DualDedup");
    drawToggleRow(rcTglIgnoreLan_, draft_.ignoreLanTrafficInEtw, 12, "Settings.IgnoreLan");

    drawLabel(rcPollBtns_[0].top, "Settings.PollInterval");
    int activePoll = MatchPollPreset(draft_.pollIntervalSeconds);
    for (int i = 0; i < 3; ++i) drawOption(rcPollBtns_[i], kPollPresets[i].label, activePoll == i, 20 + i);

    if (probeDirty_ && rcBtnReconnect_.right + res.S(12) < rcPanel_.right - pad) {
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textSecondary);
        RECT ur = { rcBtnReconnect_.right + res.S(12), rcBtnReconnect_.top, rcPanel_.right - pad, rcBtnReconnect_.bottom };
        std::wstring unsavedTxt = Localization::TW("Settings.UnsavedHint");
        DWriteDrawText(hdc, unsavedTxt.c_str(), -1, &ur, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, unsavedTxt, ur);
    }

    SelectObject(hdc, oldF);
}

void SettingsView::PaintStoragePanel(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    int pad = res.S(20);
    int px = rcPanel_.left + pad;
    int labelW = res.S(185);
    SetBkMode(hdc, TRANSPARENT);

    HGDIOBJ oldF = SelectObject(hdc, res.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    RECT hdr = { px, rcDbStatsBox_.top - res.S(40), rcPanel_.right - pad, rcDbStatsBox_.top - res.S(12) };
    DWriteDrawText(hdc, Localization::TW("Settings.DataSection").c_str(), -1, &hdr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    DrawRoundRectAA(g, rcDbStatsBox_, res.Sf(4.0f), ToGpColor(pal.bgSurfaceAlt), ToGpColor(pal.borderSubtle), 1.0f);
    SelectObject(hdc, res.fontMedium);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring line1 = Localization::F2W("Settings.DbStatsSummary", FormatBytesW(dbStats_.fileSizeBytes), FormatBytesW(dbStats_.walSizeBytes));
    RECT l1 = { rcDbStatsBox_.left + res.S(14), rcDbStatsBox_.top + res.S(12), rcDbStatsBox_.right - res.S(14), rcDbStatsBox_.top + res.S(40) };
    DWriteDrawText(hdc, line1.c_str(), -1, &l1, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, line1, l1);

    std::wstring span = dbStats_.firstSeenAt.empty() ? L"-" : (Utf8ToWide(dbStats_.firstSeenAt) + L" ~ " + Utf8ToWide(dbStats_.lastSeenAt));
    std::wstring line2 = Localization::F2W("Settings.DbRowsSummary", std::to_wstring(dbStats_.hourlyRowCount), span);
    SelectObject(hdc, res.fontSmall);
    SetTextColor(hdc, pal.textSecondary);
    RECT l2 = { rcDbStatsBox_.left + res.S(14), rcDbStatsBox_.top + res.S(44), rcDbStatsBox_.right - res.S(14), rcDbStatsBox_.bottom - res.S(10) };
    DWriteDrawText(hdc, line2.c_str(), -1, &l2, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, line2, l2);

    auto drawLabel = [&](int y, const char* key) {
        SelectObject(hdc, res.fontRegular);
        SetTextColor(hdc, pal.textSecondary);
        RECT lr = { px, y, px + labelW, y + res.S(34) };
        DWriteDrawText(hdc, Localization::TW(key).c_str(), -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    };

    const auto& acc = ThemeManager::Accent();
    drawLabel(rcPrunePills_[0].top, "Settings.AutoPruneLabel");
    for (int i = 0; i < 6; ++i) {
        bool active = (draft_.autoPruneDays == kAutoPruneDays[i]);
        bool hov = (hoveredPill_ == 30 + i);
        Gdiplus::Color bg = (!active && hov) ? ToGpColor(pal.bgHover) : Gdiplus::Color(0, 0, 0, 0);
        COLORREF bd = active ? acc.base : pal.borderStrong;
        DrawRoundRectAA(g, rcPrunePills_[i], res.Sf(6.0f), bg, ToGpColor(bd), 1.0f);
        SelectObject(hdc, active ? res.fontMedium : res.fontRegular);
        SetTextColor(hdc, active ? acc.base : pal.textBody);
        RECT tr{ rcPrunePills_[i].left + res.S(4), rcPrunePills_[i].top, rcPrunePills_[i].right - res.S(4), rcPrunePills_[i].bottom };
        std::wstring pillTxt = Localization::TW(kAutoPruneKeys[i]);
        DWriteDrawText(hdc, pillTxt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, pillTxt, tr);
    }

    drawLabel(rcPruneDateBox_.top, "Settings.ManualPruneLabel");
    DrawRoundRectAA(g, rcPruneDateBox_, res.Sf(6.0f),
        ToGpColor(hoveredPruneDate_ ? pal.bgHover : pal.bgSurface),
        ToGpColor(pal.borderStrong), 1.0f);
    DrawVectorIcon(g, VectorIconId::Calendar,
        static_cast<float>(rcPruneDateBox_.left + res.S(10)),
        static_cast<float>(rcPruneDateBox_.top + (rcPruneDateBox_.bottom - rcPruneDateBox_.top - res.S(14)) / 2),
        res.Sf(14.0f), pal.textSecondary, 1.5f);
    SelectObject(hdc, res.fontMono);
    SetTextColor(hdc, pal.textPrimary);
    RECT dtr = rcPruneDateBox_;
    dtr.left += res.S(32);
    DWriteDrawText(hdc, FormatIsoDateW(pruneDate_).c_str(), -1, &dtr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    SelectObject(hdc, oldF);
}

void SettingsView::PaintDiagnosticsPanel(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    int pad = res.S(20);
    int px = rcPanel_.left + pad;
    SetBkMode(hdc, TRANSPARENT);

    HGDIOBJ oldF = SelectObject(hdc, res.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    RECT hdr = { px, rcPanel_.top + res.S(14), rcPanel_.right - pad, rcPanel_.top + res.S(40) };
    DWriteDrawText(hdc, Localization::TW("Settings.DiagSection").c_str(), -1, &hdr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    DrawRoundRectAA(g, rcDiagSummaryBox_, res.Sf(4.0f), ToGpColor(pal.bgSurfaceAlt), ToGpColor(pal.borderSubtle), 1.0f);

    std::wstring lineProxy = Localization::TW("Diag.Proxy") + L": " + Utf8ToWide(diagSummary_.proxyStatus);
    if (!diagSummary_.proxyHealth.kernelVersion.empty()) {
        lineProxy += L"  |  " + Localization::TW("Diag.Core") + L": " + Utf8ToWide(diagSummary_.proxyHealth.kernelVersion);
    }
    lineProxy += diagSummary_.proxyHealth.usingWebSocket ? L"  [WebSocket]" : L"  [HTTP]";

    std::wstring lineEtw = Localization::TW("Diag.Etw") + L": " + Utf8ToWide(diagSummary_.etwStatus)
        + L"  |  " + Localization::TW("Diag.Dropped") + L": " + std::to_wstring(diagSummary_.etwHealth.droppedEvents)
        + L"  |  " + Localization::TW("Diag.DedupExcluded") + L": " + FormatBytesW(diagSummary_.totalExcludedEtwBytes);

    std::wstring lineFlush = Localization::TW("Diag.SqliteFlush") + L": " + std::to_wstring(diagSummary_.lastFlushDurationMs) + L" ms"
        + L"  |  " + Localization::TW("Diag.FlushFailures") + L": " + std::to_wstring(diagSummary_.flushFailureCount);

    std::wstring logPath = Logger::LogFilePath();
    std::wstring lineLog = Localization::TW("Diag.LogFile") + L": " + logPath;

    SelectObject(hdc, res.fontSmall);
    int ly = rcDiagSummaryBox_.top + res.S(10);
    int textLeft = rcDiagSummaryBox_.left + res.S(14);
    int textRight = rcDiagSummaryBox_.right - res.S(14);
    auto drawLine = [&](const std::wstring& s, COLORREF col) {
        SetTextColor(hdc, col);
        RECT r = { textLeft, ly, textRight, ly + res.S(22) };
        DWriteDrawText(hdc, s.c_str(), -1, &r, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, s, r);
        ly += res.S(22);
    };
    drawLine(lineProxy, pal.textPrimary);
    drawLine(lineEtw, pal.textBody);
    drawLine(lineFlush, pal.textSecondary);

    SetTextColor(hdc, pal.textSecondary);
    int logW = std::max(0, textRight - textLeft);
    bool logTrunc = false;
    auto logLines = WrapTextLines(hdc, lineLog, logW, 2, logTrunc);
    int logTop = ly;
    int logLineH = res.S(20);
    for (size_t i = 0; i < logLines.size(); ++i) {
        RECT r = { textLeft, ly, textRight, std::min<LONG>(rcDiagSummaryBox_.bottom - res.S(6), ly + logLineH) };
        UINT fmt = DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX;
        if (i + 1 == logLines.size() && logTrunc) fmt |= DT_END_ELLIPSIS;
        DWriteDrawText(hdc, logLines[i].c_str(), -1, &r, fmt);
        ly += logLineH;
    }
    if (logTrunc && host_.tooltip) {
        RECT logBlock = { textLeft, logTop, textRight, std::min<LONG>(rcDiagSummaryBox_.bottom - res.S(6), ly) };
        host_.tooltip->RegisterRect(logBlock, logPath);
    }

    SelectObject(hdc, oldF);
}

bool SettingsView::HandleCommand(WORD id, WORD code, HWND) {
    if (id == kIdEditHost || id == kIdEditPort || id == kIdEditSecret) {
        if (code == EN_SETFOCUS || code == EN_KILLFOCUS) {
            if (visible_) InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
            return true;
        }
        if (code == EN_CHANGE && !suppressEditChange_) {
            probeDirty_ = true;
            if (visible_) InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
            return true;
        }
    }
    if (code != BN_CLICKED) return false;

    switch (id) {
        case kIdBtnElevate: host_.onElevateRestart(); return true;
        case kIdBtnTestConn: RunTestConnectionAsync(); return true;
        case kIdBtnSaveProbes: SaveProbeSettings(); return true;
        case kIdBtnReconnect:
        case kIdBtnDiagReconnect:
            host_.coordinator->ReconnectProbes();
            host_.onShowToast(Localization::TW("Settings.Reconnect"), false);
            return true;
        case kIdBtnPruneNow: RunManualPruneAsync(); return true;
        case kIdBtnBackupDb: RunBackupDbAsync(); return true;
        case kIdBtnRestoreDb: RunRestoreDbAsync(); return true;
        case kIdBtnExportCfg: RunExportConfig(); return true;
        case kIdBtnImportCfg: RunImportConfig(); return true;
        case kIdBtnOpenDir:
            ShellExecuteW(host_.hwnd, L"open", host_.coordinator->Store().DataDirectory().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            return true;
        case kIdBtnClearDb: RunClearDbAsync(); return true;
        case kIdBtnExportDiag: RunExportDiagnostics(); return true;
        default: return false;
    }
}

bool SettingsView::HandleDrawItem(const DRAWITEMSTRUCT* dis) {
    if (!dis) return false;
    const auto& pal = ThemeManager::Colors();
    auto draw = [&](ModernButtonKind kind, VectorIconId icon) {
        DrawModernButtonGdiPlus(dis, kind, icon, host_.res->fontSmall, pal.bgSurface, host_.res->dpi);
        return true;
    };
    switch (dis->CtlID) {
        case kIdBtnElevate:       return draw(ModernButtonKind::Primary, VectorIconId::Shield);
        case kIdBtnTestConn:      return draw(ModernButtonKind::Secondary, VectorIconId::Plug);
        case kIdBtnSaveProbes:    return draw(ModernButtonKind::Primary, VectorIconId::Check);
        case kIdBtnReconnect:     return draw(ModernButtonKind::Secondary, VectorIconId::Refresh);
        case kIdBtnPruneNow:      return draw(ModernButtonKind::Danger, VectorIconId::Trash);
        case kIdBtnBackupDb:      return draw(ModernButtonKind::Secondary, VectorIconId::Download);
        case kIdBtnRestoreDb:     return draw(ModernButtonKind::Secondary, VectorIconId::Upload);
        case kIdBtnExportCfg:     return draw(ModernButtonKind::Secondary, VectorIconId::Export);
        case kIdBtnImportCfg:     return draw(ModernButtonKind::Secondary, VectorIconId::Upload);
        case kIdBtnOpenDir:       return draw(ModernButtonKind::Secondary, VectorIconId::Folder);
        case kIdBtnClearDb:       return draw(ModernButtonKind::Danger, VectorIconId::Trash);
        case kIdBtnDiagReconnect: return draw(ModernButtonKind::Secondary, VectorIconId::Refresh);
        case kIdBtnExportDiag:    return draw(ModernButtonKind::Primary, VectorIconId::Export);
        default: return false;
    }
}

bool SettingsView::HandleCtlColorEdit(HDC hdc, HWND ctl, HBRUSH& outBrush) {
    if (ctl != editHost_ && ctl != editPort_ && ctl != editSecret_) return false;
    const auto& pal = ThemeManager::Colors();
    bool enabled = IsWindowEnabled(ctl) != FALSE;
    SetTextColor(hdc, enabled ? pal.textPrimary : pal.textMuted);
    SetBkColor(hdc, enabled ? pal.bgSurface : pal.bgMuted);
    outBrush = enabled ? host_.res->brSurface : host_.res->brMuted;
    return true;
}

bool SettingsView::HandleNotify(const NMHDR* hdr, LRESULT& outResult) {
    if (!hdr || hdr->hwndFrom != lvLogs_) return false;
    if (hdr->code == LVN_GETDISPINFOW) {
        auto* di = reinterpret_cast<const NMLVDISPINFOW*>(hdr);
        int idx = di->item.iItem;
        if (idx >= 0 && idx < static_cast<int>(logEntries_.size()) && (di->item.mask & LVIF_TEXT)) {
            const auto& e = logEntries_[idx];
            switch (di->item.iSubItem) {
                case 0: dispBuf_ = Utf8ToWide(e.timestamp); break;
                case 1: dispBuf_ = Utf8ToWide(Logger::LevelName(e.level)); break;
                case 2: dispBuf_ = Utf8ToWide(e.module); break;
                case 3: dispBuf_ = Utf8ToWide(e.message); break;
                default: dispBuf_.clear(); break;
            }
            wcsncpy_s(di->item.pszText, di->item.cchTextMax, dispBuf_.c_str(), _TRUNCATE);
        }
        outResult = 0;
        return true;
    }
    if (hdr->code == NM_CUSTOMDRAW) {
        outResult = OnLogsCustomDraw(reinterpret_cast<NMLVCUSTOMDRAW*>(const_cast<NMHDR*>(hdr)));
        return true;
    }
    return false;
}

LRESULT SettingsView::OnLogsCustomDraw(NMLVCUSTOMDRAW* cd) {
    const auto& pal = ThemeManager::Colors();
    switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT: return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT;
        case CDDS_POSTPAINT: VirtualListView::FillEmptyAreaPostPaint(lvLogs_, cd); return CDRF_DODEFAULT;
        case CDDS_ITEMPREPAINT: return CDRF_NOTIFYSUBITEMDRAW;
        case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
            int idx = static_cast<int>(cd->nmcd.dwItemSpec);
            if (idx < 0 || idx >= static_cast<int>(logEntries_.size())) return CDRF_DODEFAULT;
            const auto& e = logEntries_[idx];
            bool selected = (ListView_GetItemState(lvLogs_, idx, LVIS_SELECTED) & LVIS_SELECTED) != 0;
            COLORREF bg = selected ? pal.bgRowSelected : ((idx % 2 == 1) ? pal.bgRowAlt : pal.bgSurface);
            COLORREF fg = pal.textBody;
            if (e.level == LogLevel::Error) fg = pal.dangerFg;
            else if (e.level == LogLevel::Warn) fg = pal.warnFg;
            else if (cd->iSubItem == 0 || cd->iSubItem == 2) fg = pal.textSecondary;
            RECT cellRc{};
            VirtualListView::GetSubItemRectFixed(lvLogs_, idx, cd->iSubItem, cellRc);
            std::wstring txt;
            HFONT useFont = host_.res->fontRegular;
            switch (cd->iSubItem) {
                case 0: txt = Utf8ToWide(e.timestamp); useFont = host_.res->fontMonoSmall; break;
                case 1: txt = Utf8ToWide(Logger::LevelName(e.level)); useFont = host_.res->fontMonoSmall; break;
                case 2: txt = Utf8ToWide(e.module); break;
                case 3: txt = Utf8ToWide(e.message); break;
                default: break;
            }
            DirectRender::DrawListSubItemDWrite(cd->nmcd.hdc, cellRc, txt, useFont, bg, fg, DT_LEFT, host_.res->dpi, true, 8, 8);
            return CDRF_SKIPDEFAULT;
        }
        default: return CDRF_DODEFAULT;
    }
}

bool SettingsView::HandleMouseMove(POINT pt) {
    if (!visible_) return false;
    int cat = std::clamp(host_.state->settingsCategory, 0, 3);

    if (draggingThumb_) {
        if (cat == 3 || rcScrollTrack_.bottom <= rcScrollTrack_.top) {
            draggingThumb_ = false;
            hoveredScroll_ = false;
            if (GetCapture() == host_.hwnd) ReleaseCapture();
        } else {
            int panelH = std::max(1, static_cast<int>(rcPanel_.bottom - rcPanel_.top));
            int trackTop = rcScrollTrack_.top;
            int trackH = std::max(1, static_cast<int>(rcScrollTrack_.bottom - rcScrollTrack_.top));
            int thumbH = std::max(1, static_cast<int>(rcScrollThumb_.bottom - rcScrollThumb_.top));
            int avail = std::max(1, trackH - thumbH);
            int relY = std::clamp<int>(static_cast<int>(pt.y) - dragThumbOffsetY_ - trackTop, 0, avail);
            int maxScroll = std::max(0, contentH_ - panelH);
            int nextY = static_cast<int>(std::round(static_cast<double>(relY) * maxScroll / static_cast<double>(avail)));
            if (nextY != scrollY_) {
                scrollY_ = nextY;
                Layout(bounds_);
                InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
            }
            return true;
        }
    }

    bool changed = false;

    int nc = -1;
    for (int i = 0; i < 4; ++i) if (PtIn(rcCatBtns_[i], pt)) { nc = i; break; }
    if (nc != hoveredCat_) { hoveredCat_ = nc; changed = true; }

    bool nScr = (cat != 3 && rcScrollTrack_.right > rcScrollTrack_.left && PtIn(rcScrollTrack_, pt));
    if (nScr != hoveredScroll_) { hoveredScroll_ = nScr; changed = true; }

    int nt = -1, np = -1;
    bool ne = false, nd = false;
    if (PtIn(rcPanel_, pt)) {
        if (cat == 0) {
            if (PtIn(rcLangBtns_[0], pt)) np = 0;
            else if (PtIn(rcLangBtns_[1], pt)) np = 1;
            for (int i = 0; i < 3; ++i) if (PtIn(rcThemeBtns_[i], pt)) np = 2 + i;
            for (int i = 0; i < 4; ++i) if (PtIn(rcScaleBtns_[i], pt)) np = 5 + i;
            if (PtIn(rcTglMinTray_, pt)) nt = 0;
            else if (PtIn(rcTglRemWin_, pt)) nt = 1;
            else if (PtIn(rcTglAuto_, pt)) nt = 2;
            else if (PtIn(rcTglElevAuto_, pt)) nt = 3;
        } else if (cat == 1) {
            for (int i = 0; i < 3; ++i) if (PtIn(rcProbeBtns_[i], pt)) np = 10 + i;
            for (int i = 0; i < 2; ++i) if (PtIn(rcEndpointBtns_[i], pt)) np = 13 + i;
            for (int i = 0; i < 3; ++i) if (PtIn(rcPollBtns_[i], pt)) np = 20 + i;
            if (PtIn(rcTglWs_, pt)) nt = 10;
            else if (PtIn(rcTglDedup_, pt)) nt = 11;
            else if (PtIn(rcTglIgnoreLan_, pt)) nt = 12;
            ne = (draft_.proxyEndpointMode == ProxyEndpointMode::ManualTcp) && PtIn(rcSecretEye_, pt);
        } else if (cat == 2) {
            for (int i = 0; i < 6; ++i) if (PtIn(rcPrunePills_[i], pt)) np = 30 + i;
            nd = PtIn(rcPruneDateBox_, pt);
        }
    }

    if (nt != hoveredToggle_ || np != hoveredPill_ || ne != hoveredSecretEye_ || nd != hoveredPruneDate_) {
        hoveredToggle_ = nt;
        hoveredPill_ = np;
        hoveredSecretEye_ = ne;
        hoveredPruneDate_ = nd;
        changed = true;
    }
    if (changed) InvalidateRect(host_.hwnd, &bounds_, FALSE);
    return changed;
}

void SettingsView::HandleMouseLeave() {
    bool scrDirty = (!draggingThumb_ && hoveredScroll_);
    if (!draggingThumb_) hoveredScroll_ = false;
    bool dirty = scrDirty || (hoveredCat_ != -1 || hoveredToggle_ != -1 || hoveredPill_ != -1 || hoveredSecretEye_ || hoveredPruneDate_);
    hoveredCat_ = -1;
    hoveredToggle_ = -1;
    hoveredPill_ = -1;
    hoveredSecretEye_ = false;
    hoveredPruneDate_ = false;
    if (dirty && visible_) InvalidateRect(host_.hwnd, &bounds_, FALSE);
}

bool SettingsView::HandleMouseWheel(POINT clientPt, int wheelDelta) {
    if (!visible_) return false;
    int cat = std::clamp(host_.state->settingsCategory, 0, 3);
    if (cat == 3 || !PtIn(rcPanel_, clientPt)) return false;
    int panelH = std::max(0, static_cast<int>(rcPanel_.bottom - rcPanel_.top));
    int maxScroll = std::max(0, contentH_ - panelH);
    if (maxScroll <= 0) return true;
    int step = host_.res->S(48);
    int lines = -wheelDelta / WHEEL_DELTA;
    if (lines == 0) lines = (wheelDelta > 0) ? -1 : 1;
    int nextY = std::clamp(scrollY_ + lines * step, 0, maxScroll);
    if (nextY != scrollY_) {
        scrollY_ = nextY;
        Layout(bounds_);
        InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
    }
    return true;
}

bool SettingsView::HandleLButtonUp() {
    if (draggingThumb_) {
        draggingThumb_ = false;
        if (GetCapture() == host_.hwnd) ReleaseCapture();
        POINT curPt{};
        if (GetCursorPos(&curPt) && ScreenToClient(host_.hwnd, &curPt)) {
            hoveredScroll_ = (rcScrollTrack_.right > rcScrollTrack_.left && PtIn(rcScrollTrack_, curPt));
        } else {
            hoveredScroll_ = false;
        }
        if (visible_) InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
        return true;
    }
    return false;
}

void SettingsView::HandleCaptureLost() {
    if (draggingThumb_) {
        draggingThumb_ = false;
        hoveredScroll_ = false;
        if (visible_) InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
    }
}

bool SettingsView::HandleLButtonDown(POINT pt) {
    if (!visible_) return false;
    if (tooltip_) SendMessageW(tooltip_, TTM_POP, 0, 0);
    for (int i = 0; i < 4; ++i) {
        if (PtIn(rcCatBtns_[i], pt)) { SelectCategory(i); return true; }
    }

    int cat = std::clamp(host_.state->settingsCategory, 0, 3);
    if (cat != 3 && rcScrollTrack_.right > rcScrollTrack_.left) {
        if (rcScrollThumb_.right > rcScrollThumb_.left && PtIn(rcScrollThumb_, pt)) {
            draggingThumb_ = true;
            hoveredScroll_ = true;
            dragThumbOffsetY_ = pt.y - rcScrollThumb_.top;
            SetCapture(host_.hwnd);
            InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
            return true;
        }
        if (PtIn(rcScrollTrack_, pt)) {
            int panelH = std::max(1, static_cast<int>(rcPanel_.bottom - rcPanel_.top));
            int trackTop = rcScrollTrack_.top;
            int trackH = std::max(1, static_cast<int>(rcScrollTrack_.bottom - rcScrollTrack_.top));
            int thumbH = std::max(1, static_cast<int>(rcScrollThumb_.bottom - rcScrollThumb_.top));
            int avail = std::max(1, trackH - thumbH);
            int targetTop = std::clamp<int>(static_cast<int>(pt.y) - thumbH / 2, trackTop, trackTop + avail);
            int maxScroll = std::max(0, contentH_ - panelH);
            scrollY_ = static_cast<int>(std::round(static_cast<double>(targetTop - trackTop) * maxScroll / static_cast<double>(avail)));
            Layout(bounds_);
            if (contentH_ > panelH && rcScrollTrack_.right > rcScrollTrack_.left) {
                int nextThumbY = trackTop + (maxScroll > 0
                    ? static_cast<int>(std::round(static_cast<double>(avail) * scrollY_ / static_cast<double>(maxScroll)))
                    : 0);
                rcScrollThumb_.top = nextThumbY;
                rcScrollThumb_.bottom = nextThumbY + thumbH;
                draggingThumb_ = true;
                hoveredScroll_ = true;
                dragThumbOffsetY_ = std::clamp<int>(static_cast<int>(pt.y) - rcScrollThumb_.top, 0, thumbH);
                SetCapture(host_.hwnd);
            }
            InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
            return true;
        }
    }

    if (!PtIn(rcPanel_, pt)) return false;

    if (cat == 0) {
        if (PtIn(rcLangBtns_[0], pt) && draft_.language != "zh-CN") { draft_.language = "zh-CN"; SaveGeneralInstant(true, false, false); return true; }
        if (PtIn(rcLangBtns_[1], pt) && draft_.language != "en-US") { draft_.language = "en-US"; SaveGeneralInstant(true, false, false); return true; }
        for (int i = 0; i < 3; ++i) {
            if (PtIn(rcThemeBtns_[i], pt)) {
                ThemeMode next = static_cast<ThemeMode>(i);
                if (draft_.themeMode != next) { draft_.themeMode = next; SaveGeneralInstant(false, true, false, false); }
                return true;
            }
        }
        for (int i = 0; i < 4; ++i) {
            if (PtIn(rcScaleBtns_[i], pt)) {
                int nextScale = kUiScaleValues[i];
                if (AppConfig::NormalizeUiScalePercent(draft_.uiScalePercent) != nextScale) {
                    draft_.uiScalePercent = nextScale;
                    SaveGeneralInstant(false, false, false, true);
                }
                return true;
            }
        }
        if (PtIn(rcTglMinTray_, pt)) { draft_.minimizeToTrayOnClose = !draft_.minimizeToTrayOnClose; SaveGeneralInstant(false, false, false); return true; }
        if (PtIn(rcTglRemWin_, pt))  { draft_.rememberWindowPlacement = !draft_.rememberWindowPlacement; SaveGeneralInstant(false, false, false); return true; }
        if (PtIn(rcTglAuto_, pt))    {
            draft_.autostartEnabled = !draft_.autostartEnabled;
            if (!draft_.autostartEnabled) {
                draft_.elevatedAutostart = false;
            } else if (host_.isAdmin) {
                // 当前为管理员权限时，开启自启默认绑定最高权限任务计划（登录静默提权，免每次 UAC 弹窗）
                draft_.elevatedAutostart = true;
            }
            SaveGeneralInstant(false, false, true);
            return true;
        }
        if (PtIn(rcTglElevAuto_, pt)) {
            draft_.elevatedAutostart = !draft_.elevatedAutostart;
            if (draft_.elevatedAutostart) draft_.autostartEnabled = true;
            SaveGeneralInstant(false, false, true);
            return true;
        }
    } else if (cat == 1) {
        for (int i = 0; i < 3; ++i) {
            if (PtIn(rcProbeBtns_[i], pt)) {
                ProbeMode nm = static_cast<ProbeMode>(i);
                if (draft_.probeMode != nm) { draft_.probeMode = nm; probeDirty_ = true; InvalidateRect(host_.hwnd, &rcPanel_, FALSE); }
                return true;
            }
        }
        for (int i = 0; i < 2; ++i) {
            if (PtIn(rcEndpointBtns_[i], pt)) {
                ProxyEndpointMode em = static_cast<ProxyEndpointMode>(i);
                if (draft_.proxyEndpointMode != em) {
                    draft_.proxyEndpointMode = em;
                    probeDirty_ = true;
                    UpdateManualEditEnableState();
                    InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
                }
                return true;
            }
        }
        if (draft_.proxyEndpointMode == ProxyEndpointMode::ManualTcp && PtIn(rcSecretEye_, pt)) {
            secretVisible_ = !secretVisible_;
            if (editSecret_) {
                SendMessageW(editSecret_, EM_SETPASSWORDCHAR, secretVisible_ ? 0 : L'●', 0);
                InvalidateRect(editSecret_, nullptr, TRUE);
            }
            InvalidateRect(host_.hwnd, &rcSecretBox_, FALSE);
            return true;
        }
        if (draft_.proxyEndpointMode == ProxyEndpointMode::ManualTcp) {
            if (editHost_ && IsWindowVisible(editHost_) && PtIn(rcHostBox_, pt)) { SetFocus(editHost_); return true; }
            if (editPort_ && IsWindowVisible(editPort_) && PtIn(rcPortBox_, pt)) { SetFocus(editPort_); return true; }
            if (editSecret_ && IsWindowVisible(editSecret_) && PtIn(rcSecretBox_, pt)) { SetFocus(editSecret_); return true; }
        }
        if (PtIn(rcTglWs_, pt))        { draft_.useWebSocketProxy = !draft_.useWebSocketProxy; probeDirty_ = true; InvalidateRect(host_.hwnd, &rcPanel_, FALSE); return true; }
        if (PtIn(rcTglDedup_, pt))     { draft_.dualDeduplicate = !draft_.dualDeduplicate; probeDirty_ = true; InvalidateRect(host_.hwnd, &rcPanel_, FALSE); return true; }
        if (PtIn(rcTglIgnoreLan_, pt)) { draft_.ignoreLanTrafficInEtw = !draft_.ignoreLanTrafficInEtw; probeDirty_ = true; InvalidateRect(host_.hwnd, &rcPanel_, FALSE); return true; }
        for (int i = 0; i < 3; ++i) {
            if (PtIn(rcPollBtns_[i], pt)) {
                draft_.pollIntervalSeconds = kPollPresets[i].pollSec;
                draft_.flushIntervalSeconds = kPollPresets[i].flushSec;
                probeDirty_ = true;
                InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
                return true;
            }
        }
    } else if (cat == 2) {
        for (int i = 0; i < 6; ++i) {
            if (PtIn(rcPrunePills_[i], pt)) {
                if (draft_.autoPruneDays != kAutoPruneDays[i]) {
                    draft_.autoPruneDays = kAutoPruneDays[i];
                    AppConfig cur = host_.coordinator->GetConfig();
                    cur.autoPruneDays = draft_.autoPruneDays;
                    host_.coordinator->UpdateConfig(cur);
                    host_.onShowToast(Localization::TW("Settings.Saved"), false);
                    InvalidateRect(host_.hwnd, &rcPanel_, FALSE);
                }
                return true;
            }
        }
        if (PtIn(rcPruneDateBox_, pt)) {
            RECT screenRc = rcPruneDateBox_;
            MapWindowPoints(host_.hwnd, HWND_DESKTOP, reinterpret_cast<LPPOINT>(&screenRc), 2);
            if (CalendarPopup::ShowSingleDate(host_.hInst, host_.hwnd, screenRc, pruneDate_)) {
                InvalidateRect(host_.hwnd, &rcPruneDateBox_, FALSE);
            }
            return true;
        }
    }
    return false;
}

bool SettingsView::HandleSetCursor(POINT clientPt) {
    if (!visible_) return false;
    if (draggingThumb_) { SetCursor(LoadCursorW(nullptr, IDC_ARROW)); return true; }
    for (int i = 0; i < 4; ++i) if (PtIn(rcCatBtns_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    int cat = std::clamp(host_.state->settingsCategory, 0, 3);
    if (cat != 3 && rcScrollTrack_.right > rcScrollTrack_.left && PtIn(rcScrollTrack_, clientPt)) {
        SetCursor(LoadCursorW(nullptr, IDC_ARROW));
        return true;
    }
    if (!PtIn(rcPanel_, clientPt)) return false;
    if (cat == 0) {
        if (PtIn(rcLangBtns_[0], clientPt) || PtIn(rcLangBtns_[1], clientPt)
            || PtIn(rcThemeBtns_[0], clientPt) || PtIn(rcThemeBtns_[1], clientPt) || PtIn(rcThemeBtns_[2], clientPt)
            || PtIn(rcScaleBtns_[0], clientPt) || PtIn(rcScaleBtns_[1], clientPt) || PtIn(rcScaleBtns_[2], clientPt) || PtIn(rcScaleBtns_[3], clientPt)
            || PtIn(rcTglMinTray_, clientPt) || PtIn(rcTglRemWin_, clientPt) || PtIn(rcTglAuto_, clientPt) || PtIn(rcTglElevAuto_, clientPt)) {
            SetCursor(LoadCursorW(nullptr, IDC_HAND));
            return true;
        }
    } else if (cat == 1) {
        for (int i = 0; i < 3; ++i) if (PtIn(rcProbeBtns_[i], clientPt) || PtIn(rcPollBtns_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        for (int i = 0; i < 2; ++i) if (PtIn(rcEndpointBtns_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        if (PtIn(rcTglWs_, clientPt) || PtIn(rcTglDedup_, clientPt) || PtIn(rcTglIgnoreLan_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        if (draft_.proxyEndpointMode == ProxyEndpointMode::ManualTcp && PtIn(rcSecretEye_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    } else if (cat == 2) {
        for (int i = 0; i < 6; ++i) if (PtIn(rcPrunePills_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        if (PtIn(rcPruneDateBox_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    }
    return false;
}

} // namespace tl
