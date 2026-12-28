#include "SettingsView.h"
#include "../../probes/ProxyApiProbe.h"
#include "../../services/AutostartService.h"
#include "../../services/Localization.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include "../widgets/CalendarPopup.h"
#include "../widgets/HoverTooltip.h"
#include <commdlg.h>
#include <shellapi.h>
#include <uxtheme.h>
#include <algorithm>

namespace tl {

namespace {

bool PtIn(const RECT& r, POINT p) {
    return PtInRect(&r, p) != FALSE;
}

std::vector<std::wstring> WrapTextLines(HDC hdc, const std::wstring& text, int maxW, int maxLines, bool& outTruncated) {
    outTruncated = false;
    std::vector<std::wstring> lines;
    if (text.empty() || maxW <= 0 || maxLines <= 0) return lines;
    SIZE fullSz{};
    if (GetTextExtentPoint32W(hdc, text.c_str(), static_cast<int>(text.size()), &fullSz) && fullSz.cx <= maxW) {
        lines.push_back(text);
        return lines;
    }
    size_t pos = 0;
    const size_t len = text.size();
    for (int lineIdx = 0; lineIdx < maxLines && pos < len; ++lineIdx) {
        while (pos < len && text[pos] == L' ') ++pos;
        if (pos >= len) break;
        if (lineIdx == maxLines - 1) {
            std::wstring rem = text.substr(pos);
            SIZE remSz{};
            if (GetTextExtentPoint32W(hdc, rem.c_str(), static_cast<int>(rem.size()), &remSz) && remSz.cx > maxW) {
                outTruncated = true;
            }
            lines.push_back(std::move(rem));
            break;
        }
        int fit = 0;
        SIZE sz{};
        int remLen = static_cast<int>(len - pos);
        if (!GetTextExtentExPointW(hdc, text.c_str() + pos, remLen, maxW, &fit, nullptr, &sz) || fit <= 0) {
            fit = 1;
        }
        if (pos + static_cast<size_t>(fit) >= len) {
            lines.push_back(text.substr(pos));
            pos = len;
            break;
        }
        size_t cut = pos + static_cast<size_t>(fit);
        size_t minNice = pos + static_cast<size_t>(fit / 2);
        for (size_t k = cut; k > minNice; --k) {
            wchar_t ch = text[k - 1];
            if (ch == L'\\' || ch == L'/' || ch == L' ' || ch == L'|' || ch == L'·') {
                cut = k;
                break;
            }
        }
        std::wstring seg = text.substr(pos, cut - pos);
        while (!seg.empty() && seg.back() == L' ') seg.pop_back();
        lines.push_back(std::move(seg));
        pos = cut;
    }
    return lines;
}

const char* kCatKeys[4] = {
    "Settings.Cat.General",
    "Settings.Cat.Probes",
    "Settings.Cat.Storage",
    "Settings.Cat.Diagnostics"
};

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
        return RECT{ tglRc.left, tglRc.top - res.S(4), std::max<LONG>(tglRc.right, rightEdge), tglRc.bottom + res.S(4) };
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
    draft_.autostartEnabled = AutostartService::IsEnabled();
    draft_.elevatedAutostart = AutostartService::IsElevatedTaskEnabled();
    probeDirty_ = false;
    discoveredPipe_ = ProxyApiProbe::DiscoverPipeName(draft_.preferredPipeName);

    suppressEditChange_ = true;
    if (editHost_) SetWindowTextW(editHost_, Utf8ToWide(draft_.manualHost).c_str());
    if (editPort_) SetWindowTextW(editPort_, std::to_wstring(draft_.manualPort).c_str());
    if (editSecret_) SetWindowTextW(editSecret_, Utf8ToWide(draft_.manualSecret).c_str());
    suppressEditChange_ = false;
    UpdateManualEditEnableState();
}

void SettingsView::UpdateManualEditEnableState() {
    bool manual = (draft_.proxyEndpointMode == ProxyEndpointMode::ManualTcp);
    if (editHost_) EnableWindow(editHost_, manual ? TRUE : FALSE);
    if (editPort_) EnableWindow(editPort_, manual ? TRUE : FALSE);
    if (editSecret_) EnableWindow(editSecret_, manual ? TRUE : FALSE);
}

void SettingsView::SetVisible(bool visible) {
    visible_ = visible;
    if (visible) {
        LoadFromConfig();
        RefreshStatsAndLogs();
    }
    UpdateCategoryControlVisibility();
    if (tooltip_ && !visible) SendMessageW(tooltip_, TTM_POP, 0, 0);
    SyncTooltips();
}

void SettingsView::SelectCategory(int category) {
    if (tooltip_) SendMessageW(tooltip_, TTM_POP, 0, 0);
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

void SettingsView::RefreshStatsAndLogs() {
    diagSummary_ = host_.coordinator->GetLiveSummary("ALL");
    int cat = host_.state->settingsCategory;

    if (cat == 2) {
        host_.RunGuarded(
            TaskLane::Query,
            true,
            [](TelemetryCoordinator& coord) {
                return coord.Database().GetDbStats();
            },
            [this](DbStats st) {
                dbStats_ = std::move(st);
                if (visible_ && host_.state->settingsCategory == 2) {
                    InvalidateRect(host_.hwnd, &rcDbStatsBox_, FALSE);
                }
            });
    }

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

void SettingsView::Layout(const RECT& rc) {
    bounds_ = rc;
    auto& res = *host_.res;
    int W = rc.right - rc.left;
    int H = rc.bottom - rc.top;
    if (W <= 0 || H <= 0) return;

    // 1. 顶部水平下划线标签条
    int tabH = res.S(40);
    rcTabBar_ = { rc.left, rc.top, rc.right, rc.top + tabH };
    int tx = rc.left;
    HDC hdc = GetDC(host_.hwnd);
    HGDIOBJ oldF = hdc ? SelectObject(hdc, res.fontMedium) : nullptr;
    auto measureMedW = [&](const std::wstring& lbl, int minW, int padTotal) {
        SIZE sz{ minW, res.S(20) };
        if (hdc) GetTextExtentPoint32W(hdc, lbl.c_str(), static_cast<int>(lbl.size()), &sz);
        return std::max<int>(minW, static_cast<int>(sz.cx) + padTotal);
    };
    for (int i = 0; i < 4; ++i) {
        int tw = measureMedW(Localization::TW(kCatKeys[i]), res.S(84), res.S(28));
        rcCatBtns_[i] = { tx, rc.top, tx + tw, rc.top + tabH };
        tx += tw + res.S(6);
    }

    rcPanel_ = { rc.left, rcTabBar_.bottom + res.S(12), rc.right, rc.bottom };

    int pad = res.S(20);
    int px = rcPanel_.left + pad;
    int pr = rcPanel_.right - pad;
    int labelW = res.S(195);
    int ctlX = px + labelW;
    int gap = res.S(12);

    // ===== Cat 0: 3 张分组规格卡片（无大片空白） =====
    {
        int y = rcPanel_.top;
        int c1H = res.S(152);
        rcCardDisplay_ = { rcPanel_.left, y, rcPanel_.right, y + c1H };
        int pillH = res.S(34);
        int pillW = std::max<int>(res.S(106), std::max(measureMedW(L"简体中文", res.S(80), res.S(28)), measureMedW(L"English", res.S(80), res.S(28))));
        int ry = y + res.S(50);
        rcLangBtns_[0] = { ctlX, ry, ctlX + pillW, ry + pillH };
        rcLangBtns_[1] = { ctlX + pillW + res.S(8), ry, ctlX + pillW * 2 + res.S(8), ry + pillH };
        ry += res.S(48);
        int tW = std::max<int>(res.S(100), std::max({
            measureMedW(Localization::TW("Settings.Theme.System"), res.S(80), res.S(28)),
            measureMedW(Localization::TW("Settings.Theme.Light"), res.S(80), res.S(28)),
            measureMedW(Localization::TW("Settings.Theme.Dark"), res.S(80), res.S(28))
        }));
        for (int i = 0; i < 3; ++i) {
            rcThemeBtns_[i] = { ctlX + i * (tW + res.S(8)), ry, ctlX + i * (tW + res.S(8)) + tW, ry + pillH };
        }

        y = rcCardDisplay_.bottom + gap;
        int c2H = res.S(220);
        rcCardBehavior_ = { rcPanel_.left, y, rcPanel_.right, y + c2H };
        int ty = y + res.S(50);
        int tglW = res.S(40);
        int tglH = res.S(22);
        rcTglMinTray_  = { px, ty + res.S(4), px + tglW, ty + res.S(4) + tglH }; ty += res.S(40);
        rcTglRemWin_   = { px, ty + res.S(4), px + tglW, ty + res.S(4) + tglH }; ty += res.S(40);
        rcTglAuto_     = { px, ty + res.S(4), px + tglW, ty + res.S(4) + tglH }; ty += res.S(40);
        rcTglElevAuto_ = { px, ty + res.S(4), px + tglW, ty + res.S(4) + tglH };

        y = rcCardBehavior_.bottom + gap;
        int c3H = res.S(98);
        rcCardPrivilege_ = { rcPanel_.left, y, rcPanel_.right, y + c3H };
        rcBtnElevate_ = { ctlX + res.S(156), y + res.S(48), ctlX + res.S(156) + res.S(152), y + res.S(48) + res.S(34) };
        if (btnElevate_) {
            VirtualListView::SetChildRect(btnElevate_, rcBtnElevate_.left, rcBtnElevate_.top,
                rcBtnElevate_.right - rcBtnElevate_.left, rcBtnElevate_.bottom - rcBtnElevate_.top);
        }
    }

    // ===== Cat 1: Probes & Dedup =====
    {
        int y = rcPanel_.top + res.S(54);
        int pillH = res.S(34);
        int pW = std::max<int>(res.S(104), std::max({
            measureMedW(Localization::TW("Settings.Probe.ProxyShort"), res.S(80), res.S(28)),
            measureMedW(Localization::TW("Settings.Probe.EtwShort"), res.S(80), res.S(28)),
            measureMedW(Localization::TW("Settings.Probe.DualShort"), res.S(80), res.S(28))
        }));
        for (int i = 0; i < 3; ++i) {
            rcProbeBtns_[i] = { ctlX + i * (pW + res.S(8)), y, ctlX + i * (pW + res.S(8)) + pW, y + pillH };
        }

        y += res.S(50);
        int eW0 = measureMedW(Localization::TW("Settings.AutoPipe"), res.S(142), res.S(28));
        int eW1 = measureMedW(Localization::TW("Settings.ManualTcp"), res.S(142), res.S(28));
        int eW = std::max<int>(res.S(168), std::max(eW0, eW1));
        rcEndpointBtns_[0] = { ctlX, y, ctlX + eW, y + pillH };
        rcEndpointBtns_[1] = { ctlX + eW + res.S(8), y, ctlX + eW * 2 + res.S(8), y + pillH };

        y += res.S(50);
        int hostW = res.S(190);
        int portW = res.S(92);
        int secW = std::clamp<int>(static_cast<int>(pr - (ctlX + hostW + portW + res.S(16))), res.S(160), res.S(250));
        rcHostBox_ = { ctlX, y, ctlX + hostW, y + pillH };
        rcPortBox_ = { rcHostBox_.right + res.S(8), y, rcHostBox_.right + res.S(8) + portW, y + pillH };
        rcSecretBox_ = { rcPortBox_.right + res.S(8), y, rcPortBox_.right + res.S(8) + secW, y + pillH };
        rcSecretEye_ = { rcSecretBox_.right - res.S(28), y + res.S(5), rcSecretBox_.right - res.S(4), y + pillH - res.S(5) };

        int editH = res.S(24);
        int editOff = (pillH - editH) / 2;
        if (editHost_) VirtualListView::SetChildRect(editHost_, rcHostBox_.left + res.S(10), y + editOff, hostW - res.S(20), editH);
        if (editPort_) VirtualListView::SetChildRect(editPort_, rcPortBox_.left + res.S(10), y + editOff, portW - res.S(20), editH);
        if (editSecret_) VirtualListView::SetChildRect(editSecret_, rcSecretBox_.left + res.S(10), y + editOff, std::max<int>(40, secW - res.S(42)), editH);

        y += res.S(46);
        rcBtnTestConn_ = { ctlX, y, ctlX + res.S(134), y + res.S(34) };
        if (btnTestConn_) {
            VirtualListView::SetChildRect(btnTestConn_, rcBtnTestConn_.left, rcBtnTestConn_.top,
                rcBtnTestConn_.right - rcBtnTestConn_.left, rcBtnTestConn_.bottom - rcBtnTestConn_.top);
        }

        y += res.S(48);
        int tglW = res.S(40);
        int tglH = res.S(22);
        rcTglWs_        = { ctlX, y + res.S(4), ctlX + tglW, y + res.S(4) + tglH }; y += res.S(38);
        rcTglDedup_     = { ctlX, y + res.S(4), ctlX + tglW, y + res.S(4) + tglH }; y += res.S(38);
        rcTglIgnoreLan_ = { ctlX, y + res.S(4), ctlX + tglW, y + res.S(4) + tglH }; y += res.S(42);

        int ppW = res.S(100);
        for (int i = 0; i < 3; ++i) ppW = std::max<int>(ppW, measureMedW(kPollPresets[i].label, res.S(84), res.S(26)));
        for (int i = 0; i < 3; ++i) {
            rcPollBtns_[i] = { ctlX + i * (ppW + res.S(8)), y, ctlX + i * (ppW + res.S(8)) + ppW, y + pillH };
        }

        y += res.S(52);
        rcBtnSaveProbes_ = { ctlX, y, ctlX + res.S(134), y + res.S(36) };
        rcBtnReconnect_  = { rcBtnSaveProbes_.right + res.S(10), y, rcBtnSaveProbes_.right + res.S(10) + res.S(150), y + res.S(36) };
        if (btnSaveProbes_) {
            VirtualListView::SetChildRect(btnSaveProbes_, rcBtnSaveProbes_.left, rcBtnSaveProbes_.top,
                rcBtnSaveProbes_.right - rcBtnSaveProbes_.left, rcBtnSaveProbes_.bottom - rcBtnSaveProbes_.top);
        }
        if (btnReconnect_) {
            VirtualListView::SetChildRect(btnReconnect_, rcBtnReconnect_.left, rcBtnReconnect_.top,
                rcBtnReconnect_.right - rcBtnReconnect_.left, rcBtnReconnect_.bottom - rcBtnReconnect_.top);
        }
    }

    // ===== Cat 2: Storage & Data =====
    {
        int y = rcPanel_.top + res.S(54);
        rcDbStatsBox_ = { px, y, pr, y + res.S(84) };
        y = rcDbStatsBox_.bottom + res.S(20);

        int pH = res.S(34);
        int pX = ctlX;
        for (int i = 0; i < 6; ++i) {
            int pW = std::max<int>(res.S(76), measureMedW(Localization::TW(kAutoPruneKeys[i]), res.S(64), res.S(24)));
            rcPrunePills_[i] = { pX, y, pX + pW, y + pH };
            pX += pW + res.S(6);
        }
        if (hdc) {
            if (oldF) SelectObject(hdc, oldF);
            ReleaseDC(host_.hwnd, hdc);
        }

        y += res.S(54);
        rcPruneDateBox_ = { ctlX, y, ctlX + res.S(162), y + pH };
        if (btnPruneNow_) VirtualListView::SetChildRect(btnPruneNow_, rcPruneDateBox_.right + res.S(10), y, res.S(126), pH);

        y += res.S(58);
        int bx = px;
        int bH = res.S(36);
        auto place = [&](HWND b, int w) {
            if (bx + w > pr) { bx = px; y += bH + res.S(10); }
            if (b) VirtualListView::SetChildRect(b, bx, y, w, bH);
            bx += w + res.S(10);
        };
        place(btnBackupDb_, res.S(136));
        place(btnRestoreDb_, res.S(136));
        place(btnExportCfg_, res.S(134));
        place(btnImportCfg_, res.S(134));
        place(btnOpenDir_, res.S(152));
        place(btnClearDb_, res.S(136));
    }

    // ===== Cat 3: Diagnostics & Logs =====
    {
        int y = rcPanel_.top + res.S(54);
        rcDiagSummaryBox_ = { px, y, pr, y + res.S(136) };
        int btnY = rcDiagSummaryBox_.bottom + res.S(12);
        if (btnDiagReconnect_) VirtualListView::SetChildRect(btnDiagReconnect_, px, btnY, res.S(150), res.S(36));
        if (btnExportDiag_) VirtualListView::SetChildRect(btnExportDiag_, px + res.S(160), btnY, res.S(158), res.S(36));

        int lvTop = btnY + res.S(46);
        if (lvLogs_) {
            int lvW = std::max<int>(10, static_cast<int>(rcPanel_.right - rcPanel_.left - res.S(2)));
            VirtualListView::SetChildRect(lvLogs_,
                rcPanel_.left + res.S(1),
                lvTop,
                lvW,
                std::max<int>(10, static_cast<int>(rcPanel_.bottom - lvTop - res.S(2))));
            VirtualListView::FitColumnsToWidth(lvLogs_, {
                { 0.00, res.S(148), res.S(156) },
                { 0.00, res.S(66),  res.S(72) },
                { 0.00, res.S(112), res.S(124) },
                { 1.00, res.S(320), 0 }
            }, lvW, res.dpi);
        }
    }
    SyncTooltips();
}

void SettingsView::SaveGeneralInstant(bool langChanged, bool themeChanged) {
    AppConfig cur = host_.coordinator->GetConfig();
    cur.language = draft_.language;
    cur.themeMode = draft_.themeMode;
    cur.minimizeToTrayOnClose = draft_.minimizeToTrayOnClose;
    cur.rememberWindowPlacement = draft_.rememberWindowPlacement;
    cur.autostartEnabled = draft_.autostartEnabled;
    cur.elevatedAutostart = draft_.elevatedAutostart;

    bool autoOk = AutostartService::SetEnabled(cur.autostartEnabled, cur.elevatedAutostart);
    if (!autoOk && cur.autostartEnabled && cur.elevatedAutostart && !host_.isAdmin) {
        cur.elevatedAutostart = false;
        draft_.elevatedAutostart = false;
        AutostartService::SetEnabled(true, false);
        host_.onShowToast(Localization::TW("Probe.Etw.NeedAdmin"), true);
    }

    host_.coordinator->UpdateConfig(cur);
    if (langChanged || themeChanged) host_.onAppearanceChanged(langChanged, themeChanged);
    host_.onConfigUpdated();
    if (visible_) InvalidateRect(host_.hwnd, &bounds_, FALSE);
}

void SettingsView::SaveProbeSettings() {
    wchar_t hBuf[256]{}, pBuf[64]{}, sBuf[256]{};
    if (editHost_) GetWindowTextW(editHost_, hBuf, 256);
    if (editPort_) GetWindowTextW(editPort_, pBuf, 64);
    if (editSecret_) GetWindowTextW(editSecret_, sBuf, 256);

    int port = 9097;
    try { port = std::stoi(WideToUtf8(pBuf)); } catch (...) { port = 0; }
    if (draft_.proxyEndpointMode == ProxyEndpointMode::ManualTcp && (port < 1 || port > 65535)) {
        host_.onShowToast(Localization::TW("Settings.InvalidPort"), true);
        return;
    }

    AppConfig cur = host_.coordinator->GetConfig();
    cur.probeMode = draft_.probeMode;
    cur.proxyEndpointMode = draft_.proxyEndpointMode;
    cur.manualHost = TrimAscii(WideToUtf8(hBuf));
    if (cur.manualHost.empty()) cur.manualHost = "127.0.0.1";
    cur.manualPort = std::clamp(port, 1, 65535);
    cur.manualSecret = WideToUtf8(sBuf);
    cur.manualSecretEncPreserved.clear();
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
    try { testCfg.manualPort = std::stoi(WideToUtf8(pBuf)); } catch (...) { testCfg.manualPort = 9097; }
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
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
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
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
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
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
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
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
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
    host_.coordinator->UpdateConfig(imported);
    LoadFromConfig();
    if (langChanged || themeChanged) host_.onAppearanceChanged(langChanged, themeChanged);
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
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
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
        PaintGeneralPanel(hdc, g);
    } else {
        DrawElevatedCard(g, rcPanel_, host_.res->Sf(6.0f));
        if (cat == 1) PaintProbesPanel(hdc, g);
        else if (cat == 2) PaintStoragePanel(hdc, g);
        else PaintDiagnosticsPanel(hdc, g);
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
        DrawTextW(hdc, catTxt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, catTxt, tr);
    }
    SelectObject(hdc, oldF);
}

void SettingsView::PaintGeneralPanel(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    int pad = res.S(20);
    int px = rcPanel_.left + pad;
    int labelW = res.S(185);
    SetBkMode(hdc, TRANSPARENT);

    auto drawCardHeader = [&](const RECT& card, const char* key) {
        DrawElevatedCard(g, card, res.Sf(6.0f));
        HGDIOBJ f = SelectObject(hdc, res.fontSection);
        SetTextColor(hdc, pal.textPrimary);
        RECT hdr = { card.left + pad, card.top + res.S(12), card.right - pad, card.top + res.S(40) };
        DrawTextW(hdc, Localization::TW(key).c_str(), -1, &hdr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SelectObject(hdc, f);
    };

    auto drawLabel = [&](int y, const char* key) {
        HGDIOBJ f = SelectObject(hdc, res.fontRegular);
        SetTextColor(hdc, pal.textSecondary);
        RECT lr = { px, y, px + labelW, y + res.S(34) };
        DrawTextW(hdc, Localization::TW(key).c_str(), -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SelectObject(hdc, f);
    };

    auto drawOption = [&](const RECT& r, const std::wstring& txt, bool active, int pid) {
        bool hov = (hoveredPill_ == pid);
        Gdiplus::Color bg = (!active && hov) ? ToGpColor(pal.bgHover) : Gdiplus::Color(0, 0, 0, 0);
        COLORREF bd = active ? acc.base : pal.borderStrong;
        DrawRoundRectAA(g, r, res.Sf(6.0f), bg, ToGpColor(bd), 1.0f);
        HGDIOBJ f = SelectObject(hdc, active ? res.fontMedium : res.fontRegular);
        SetTextColor(hdc, active ? acc.base : pal.textBody);
        RECT tr{ r.left + res.S(6), r.top, r.right - res.S(6), r.bottom };
        DrawTextW(hdc, txt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, txt, tr);
        SelectObject(hdc, f);
    };

    // 卡片 1：语言与主题
    drawCardHeader(rcCardDisplay_, "Settings.CardDisplay");
    drawLabel(rcLangBtns_[0].top, "Settings.LanguageLabel");
    drawOption(rcLangBtns_[0], L"简体中文", draft_.language != "en-US", 0);
    drawOption(rcLangBtns_[1], L"English", draft_.language == "en-US", 1);

    drawLabel(rcThemeBtns_[0].top, "Settings.ThemeLabel");
    drawOption(rcThemeBtns_[0], Localization::TW("Settings.Theme.System"), draft_.themeMode == ThemeMode::System, 2);
    drawOption(rcThemeBtns_[1], Localization::TW("Settings.Theme.Light"), draft_.themeMode == ThemeMode::Light, 3);
    drawOption(rcThemeBtns_[2], Localization::TW("Settings.Theme.Dark"), draft_.themeMode == ThemeMode::Dark, 4);

    // 卡片 2：窗口与开机常驻
    drawCardHeader(rcCardBehavior_, "Settings.CardBehavior");
    auto drawToggleRow = [&](const RECT& trc, bool checked, int tid, const char* key) {
        DrawFluentToggleAA(g, trc, checked, hoveredToggle_ == tid, res.dpi);
        HGDIOBJ f = SelectObject(hdc, res.fontRegular);
        SetTextColor(hdc, pal.textBody);
        RECT txtRc = { trc.right + res.S(12), trc.top - res.S(4), rcPanel_.right - pad, trc.bottom + res.S(4) };
        std::wstring lbl = Localization::TW(key);
        DrawTextW(hdc, lbl.c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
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
    RECT badgeRc = { ctlX, py + res.S(2), ctlX + res.S(142), py + res.S(32) };
    DrawRoundRectAA(g, badgeRc, res.Sf(4.0f),
        Gdiplus::Color(0, 0, 0, 0),
        ToGpColor(host_.isAdmin ? pal.borderStrong : pal.borderSubtle), 1.0f);
    HGDIOBJ oldF = SelectObject(hdc, res.fontSmall);
    SetTextColor(hdc, host_.isAdmin ? pal.textPrimary : pal.textSecondary);
    std::wstring badgeTxt = Localization::TW(host_.isAdmin ? "Settings.AdminBadgeYes" : "Settings.AdminBadgeNo");
    DrawTextW(hdc, badgeTxt.c_str(), -1, &badgeRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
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
    RECT hdr = { px, rcPanel_.top + res.S(14), rcPanel_.right - pad, rcPanel_.top + res.S(42) };
    DrawTextW(hdc, Localization::TW("Settings.ProbeSection").c_str(), -1, &hdr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    auto drawLabel = [&](int y, const char* key) {
        SelectObject(hdc, res.fontRegular);
        SetTextColor(hdc, pal.textSecondary);
        RECT lr = { px, y, px + labelW, y + res.S(34) };
        DrawTextW(hdc, Localization::TW(key).c_str(), -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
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
        DrawTextW(hdc, txt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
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
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textSecondary);
        RECT prc = { rcEndpointBtns_[1].right + res.S(10), rcEndpointBtns_[0].top, rcPanel_.right - pad, rcEndpointBtns_[0].bottom };
        std::wstring pipeW = Utf8ToWide(discoveredPipe_);
        DrawTextW(hdc, pipeW.c_str(), -1, &prc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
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
        DrawTextW(hdc, testResultText_.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, testResultText_, tr);
    }

    auto drawToggleRow = [&](const RECT& trc, bool checked, int tid, const char* key) {
        DrawFluentToggleAA(g, trc, checked, hoveredToggle_ == tid, res.dpi);
        SelectObject(hdc, res.fontRegular);
        SetTextColor(hdc, pal.textBody);
        RECT txtRc = { trc.right + res.S(12), trc.top - res.S(4), rcPanel_.right - pad, trc.bottom + res.S(4) };
        std::wstring lbl = Localization::TW(key);
        DrawTextW(hdc, lbl.c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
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
        DrawTextW(hdc, unsavedTxt.c_str(), -1, &ur, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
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
    RECT hdr = { px, rcPanel_.top + res.S(14), rcPanel_.right - pad, rcPanel_.top + res.S(42) };
    DrawTextW(hdc, Localization::TW("Settings.DataSection").c_str(), -1, &hdr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    DrawRoundRectAA(g, rcDbStatsBox_, res.Sf(4.0f), ToGpColor(pal.bgSurfaceAlt), ToGpColor(pal.borderSubtle), 1.0f);
    SelectObject(hdc, res.fontMedium);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring line1 = Localization::F2W("Settings.DbStatsSummary", FormatBytesW(dbStats_.fileSizeBytes), FormatBytesW(dbStats_.walSizeBytes));
    RECT l1 = { rcDbStatsBox_.left + res.S(14), rcDbStatsBox_.top + res.S(12), rcDbStatsBox_.right - res.S(14), rcDbStatsBox_.top + res.S(40) };
    DrawTextW(hdc, line1.c_str(), -1, &l1, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, line1, l1);

    std::wstring span = dbStats_.firstSeenAt.empty() ? L"-" : (Utf8ToWide(dbStats_.firstSeenAt) + L" ~ " + Utf8ToWide(dbStats_.lastSeenAt));
    std::wstring line2 = Localization::F2W("Settings.DbRowsSummary", std::to_wstring(dbStats_.hourlyRowCount), span);
    SelectObject(hdc, res.fontSmall);
    SetTextColor(hdc, pal.textSecondary);
    RECT l2 = { rcDbStatsBox_.left + res.S(14), rcDbStatsBox_.top + res.S(44), rcDbStatsBox_.right - res.S(14), rcDbStatsBox_.bottom - res.S(10) };
    DrawTextW(hdc, line2.c_str(), -1, &l2, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, line2, l2);

    auto drawLabel = [&](int y, const char* key) {
        SelectObject(hdc, res.fontRegular);
        SetTextColor(hdc, pal.textSecondary);
        RECT lr = { px, y, px + labelW, y + res.S(34) };
        DrawTextW(hdc, Localization::TW(key).c_str(), -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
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
        DrawTextW(hdc, pillTxt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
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
    SelectObject(hdc, res.fontRegular);
    SetTextColor(hdc, pal.textPrimary);
    RECT dtr = rcPruneDateBox_;
    dtr.left += res.S(32);
    DrawTextW(hdc, FormatIsoDateW(pruneDate_).c_str(), -1, &dtr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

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
    DrawTextW(hdc, Localization::TW("Settings.DiagSection").c_str(), -1, &hdr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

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
        DrawTextW(hdc, s.c_str(), -1, &r, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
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
        DrawTextW(hdc, logLines[i].c_str(), -1, &r, fmt);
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
            VirtualListView::ApplySubItemColors(cd, bg, fg);
            return CDRF_NEWFONT;
        }
        default: return CDRF_DODEFAULT;
    }
}

bool SettingsView::HandleMouseMove(POINT pt) {
    if (!visible_) return false;
    bool changed = false;

    int nc = -1;
    for (int i = 0; i < 4; ++i) if (PtIn(rcCatBtns_[i], pt)) { nc = i; break; }
    if (nc != hoveredCat_) { hoveredCat_ = nc; changed = true; }

    int nt = -1, np = -1;
    bool ne = false, nd = false;
    int cat = std::clamp(host_.state->settingsCategory, 0, 3);
    if (cat == 0) {
        if (PtIn(rcLangBtns_[0], pt)) np = 0;
        else if (PtIn(rcLangBtns_[1], pt)) np = 1;
        for (int i = 0; i < 3; ++i) if (PtIn(rcThemeBtns_[i], pt)) np = 2 + i;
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
    bool dirty = (hoveredCat_ != -1 || hoveredToggle_ != -1 || hoveredPill_ != -1 || hoveredSecretEye_ || hoveredPruneDate_);
    hoveredCat_ = -1;
    hoveredToggle_ = -1;
    hoveredPill_ = -1;
    hoveredSecretEye_ = false;
    hoveredPruneDate_ = false;
    if (dirty && visible_) InvalidateRect(host_.hwnd, &bounds_, FALSE);
}

bool SettingsView::HandleLButtonDown(POINT pt) {
    if (!visible_) return false;
    if (tooltip_) SendMessageW(tooltip_, TTM_POP, 0, 0);
    for (int i = 0; i < 4; ++i) {
        if (PtIn(rcCatBtns_[i], pt)) { SelectCategory(i); return true; }
    }

    int cat = std::clamp(host_.state->settingsCategory, 0, 3);
    if (cat == 0) {
        if (PtIn(rcLangBtns_[0], pt) && draft_.language != "zh-CN") { draft_.language = "zh-CN"; SaveGeneralInstant(true, false); return true; }
        if (PtIn(rcLangBtns_[1], pt) && draft_.language != "en-US") { draft_.language = "en-US"; SaveGeneralInstant(true, false); return true; }
        for (int i = 0; i < 3; ++i) {
            if (PtIn(rcThemeBtns_[i], pt)) {
                ThemeMode next = static_cast<ThemeMode>(i);
                if (draft_.themeMode != next) { draft_.themeMode = next; SaveGeneralInstant(false, true); }
                return true;
            }
        }
        if (PtIn(rcTglMinTray_, pt)) { draft_.minimizeToTrayOnClose = !draft_.minimizeToTrayOnClose; SaveGeneralInstant(false, false); return true; }
        if (PtIn(rcTglRemWin_, pt))  { draft_.rememberWindowPlacement = !draft_.rememberWindowPlacement; SaveGeneralInstant(false, false); return true; }
        if (PtIn(rcTglAuto_, pt))    {
            draft_.autostartEnabled = !draft_.autostartEnabled;
            if (!draft_.autostartEnabled) {
                draft_.elevatedAutostart = false;
            } else if (host_.isAdmin) {
                // 当前为管理员权限时，开启自启默认绑定最高权限任务计划（登录静默提权，免每次 UAC 弹窗）
                draft_.elevatedAutostart = true;
            }
            SaveGeneralInstant(false, false);
            return true;
        }
        if (PtIn(rcTglElevAuto_, pt)) {
            draft_.elevatedAutostart = !draft_.elevatedAutostart;
            if (draft_.elevatedAutostart) draft_.autostartEnabled = true;
            SaveGeneralInstant(false, false);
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
            if (editHost_ && PtIn(rcHostBox_, pt)) { SetFocus(editHost_); return true; }
            if (editPort_ && PtIn(rcPortBox_, pt)) { SetFocus(editPort_); return true; }
            if (editSecret_ && PtIn(rcSecretBox_, pt)) { SetFocus(editSecret_); return true; }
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
    for (int i = 0; i < 4; ++i) if (PtIn(rcCatBtns_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    int cat = std::clamp(host_.state->settingsCategory, 0, 3);
    if (cat == 0) {
        if (PtIn(rcLangBtns_[0], clientPt) || PtIn(rcLangBtns_[1], clientPt)
            || PtIn(rcThemeBtns_[0], clientPt) || PtIn(rcThemeBtns_[1], clientPt) || PtIn(rcThemeBtns_[2], clientPt)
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
