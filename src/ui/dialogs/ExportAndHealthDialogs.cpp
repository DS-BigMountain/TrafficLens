#include "AppDialogs.h"
#include "DialogCommon.h"
#include "../UiHelpers.h"
#include "../widgets/CalendarPopup.h"
#include "../widgets/HoverTooltip.h"
#include "../../services/Localization.h"
#include <windows.h>
#include <algorithm>
#include <string>
#include <vector>

namespace tl {

namespace {

// =========================================================================
// 1. ExportDialog
// =========================================================================
struct ExpHit {
    RECT rect{};
    int kind = 0; // 1=Mode, 2=Scope, 3=Range, 4=StartDate, 5=EndDate, 6=AnonymizeToggle
    int index = 0;
    std::string tag;
};

struct ExpDlgState {
    HINSTANCE hInst = nullptr;
    ProbeMode probeMode = ProbeMode::ProxyOnly;
    ExportDialogOptions opts;
    UiResources res;
    bool done = false;
    bool accepted = false;
    HWND hwnd = nullptr, btnExport = nullptr, btnCancel = nullptr;
    std::vector<ExpHit> hits;
    int hoveredIdx = -1;
    bool mouseTracking = false;
    HoverTooltip tooltip;
    HDC backDc = nullptr;
    HBITMAP backBmp = nullptr;
    HGDIOBJ backOldBmp = nullptr;
    int backW = 0;
    int backH = 0;

    RECT rcCard{}, rcModeDock{}, rcScopeDock{}, rcRangeDock{}, rcStartBox{}, rcEndBox{}, rcAnonRow{}, rcAnonToggle{};

    void ReleaseBackBuffer() {
        if (backDc) {
            if (backOldBmp) {
                SelectObject(backDc, backOldBmp);
                backOldBmp = nullptr;
            }
            DeleteDC(backDc);
            backDc = nullptr;
        }
        if (backBmp) {
            DeleteObject(backBmp);
            backBmp = nullptr;
        }
        backW = 0;
        backH = 0;
    }

    bool EnsureBackBuffer(HDC hdc, int cw, int ch) {
        if (cw <= 0 || ch <= 0) return false;
        if (backDc && backBmp && backW == cw && backH == ch) return true;
        ReleaseBackBuffer();
        HDC dc = CreateCompatibleDC(hdc);
        if (!dc) return false;
        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = cw;
        bmi.bmiHeader.biHeight = -ch;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        void* bits = nullptr;
        HBITMAP bmp = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
        if (!bmp) bmp = CreateCompatibleBitmap(hdc, cw, ch);
        if (!bmp) {
            DeleteDC(dc);
            return false;
        }
        backOldBmp = SelectObject(dc, bmp);
        backDc = dc;
        backBmp = bmp;
        backW = cw;
        backH = ch;
        return true;
    }

    ~ExpDlgState() { ReleaseBackBuffer(); }

    std::vector<std::string> AvailableScopes() const {
        bool hasProxy = (probeMode == ProbeMode::ProxyOnly || probeMode == ProbeMode::Dual);
        bool hasEtw = (probeMode == ProbeMode::EtwOnly || probeMode == ProbeMode::Dual);
        std::vector<std::string> s = { "ALL" };
        if (hasProxy) { s.push_back("PROXY"); s.push_back("DIRECT"); s.push_back("REJECT"); s.push_back("ERROR"); }
        if (hasEtw) s.push_back("SYSTEM");
        return s;
    }

    int DesiredW() const { return res.S(536); }
    int DesiredH() const { return res.S(opts.range.preset == 4 ? 314 : 272); }

    void SyncHeight() {
        if (!hwnd || !IsWindow(hwnd)) return;
        constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
        constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
        int cw = DesiredW();
        int ch = DesiredH();
        SIZE sz = dialogs::CalcClampedDialogSize(hwnd, cw, ch, style, exStyle, res.rawDpi);
        RECT wr{}; GetWindowRect(hwnd, &wr);
        RECT wa = dialogs::GetWorkAreaForWnd(hwnd);
        int x = std::clamp<int>(wr.left, wa.left, std::max<int>(wa.left, wa.right - sz.cx));
        int y = std::clamp<int>(wr.top, wa.top, std::max<int>(wa.top, wa.bottom - sz.cy));
        SetWindowPos(hwnd, nullptr, x, y, sz.cx, sz.cy, SWP_NOZORDER | SWP_NOACTIVATE);
        RECT crc{}; GetClientRect(hwnd, &crc);
        BuildLayout(crc.right - crc.left, crc.bottom - crc.top);
        InvalidateRect(hwnd, nullptr, FALSE);
    }

    void BuildLayout(int cw, int ch) {
        auto S = [&](int px) { return res.S(px); };
        hits.clear();
        int pad = S(16), cp = S(14), segPad = S(3);
        bool custom = (opts.range.preset == 4);
        rcCard = { pad, S(40), cw - pad, S(custom ? 256 : 214) };

        int lblW = S(96);
        int dockL = rcCard.left + cp + lblW;
        int dockR = rcCard.right - cp;
        int dockW = std::max(S(180), dockR - dockL);

        rcModeDock = { dockL, rcCard.top + S(14), dockR, rcCard.top + S(42) };
        int mSegW = (dockW - segPad * 2) / 4;
        for (int i = 0; i < 4; ++i) {
            int sx = dockL + segPad + i * mSegW;
            int ex = (i == 3) ? (dockR - segPad) : (sx + mSegW);
            hits.push_back({ { sx, rcModeDock.top + segPad, ex, rcModeDock.bottom - segPad }, 1, i, {} });
        }

        rcScopeDock = { dockL, rcCard.top + S(52), dockR, rcCard.top + S(80) };
        auto scopes = AvailableScopes();
        int scCnt = static_cast<int>(scopes.size());
        int scSegW = (dockW - segPad * 2) / std::max(1, scCnt);
        for (int i = 0; i < scCnt; ++i) {
            int sx = dockL + segPad + i * scSegW;
            int ex = (i == scCnt - 1) ? (dockR - segPad) : (sx + scSegW);
            hits.push_back({ { sx, rcScopeDock.top + segPad, ex, rcScopeDock.bottom - segPad }, 2, i, scopes[static_cast<size_t>(i)] });
        }

        rcRangeDock = { dockL, rcCard.top + S(90), dockR, rcCard.top + S(118) };
        int rgSegW = (dockW - segPad * 2) / 5;
        for (int i = 0; i < 5; ++i) {
            int sx = dockL + segPad + i * rgSegW;
            int ex = (i == 4) ? (dockR - segPad) : (sx + rgSegW);
            hits.push_back({ { sx, rcRangeDock.top + segPad, ex, rcRangeDock.bottom - segPad }, 3, i, {} });
        }

        int nextY = rcRangeDock.bottom + S(10);
        rcStartBox = {}; rcEndBox = {};
        if (custom) {
            int rowH = S(30), sepW = S(24);
            int boxW = (dockW - sepW) / 2;
            rcStartBox = { dockL, nextY, dockL + boxW, nextY + rowH };
            rcEndBox   = { dockR - boxW, nextY, dockR, nextY + rowH };
            hits.push_back({ rcStartBox, 4, 0, {} });
            hits.push_back({ rcEndBox,   5, 1, {} });
            nextY += rowH + S(10);
        }

        int swW = S(36), swH = S(18), rowH = S(28);
        rcAnonRow = { rcCard.left + cp - S(4), nextY, dockR + S(4), nextY + rowH };
        rcAnonToggle = { dockR - swW, nextY + (rowH - swH) / 2, dockR, nextY + (rowH + swH) / 2 };
        hits.push_back({ rcAnonRow, 6, 0, {} });

        int btnH = S(30), btnY = std::min<int>(ch - S(14) - btnH, std::max<int>(rcCard.bottom + S(12), ch - S(14) - btnH));
        int expW = S(148), canW = S(80);
        if (btnExport) MoveWindow(btnExport, cw - pad - expW, btnY, expW, btnH, TRUE);
        if (btnCancel) MoveWindow(btnCancel, cw - pad - expW - S(8) - canW, btnY, canW, btnH, TRUE);
    }

    void Paint(HDC hdc, int cw, int ch) {
        if (!EnsureBackBuffer(hdc, cw, ch)) return;
        auto S = [&](int px) { return res.S(px); };
        float sf = res.Sf(1.0f);
        const auto& th = ThemeManager::Colors();

        HDC memDc = backDc;
        RECT fullRc{ 0, 0, cw, ch };
        FillRect(memDc, &fullRc, res.brCanvas);
        SetBkMode(memDc, TRANSPARENT);
        tooltip.BeginPaintRegion(fullRc);

        {
            Gdiplus::Graphics g(memDc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
            g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);

            int pad = S(16);
            DrawVectorIcon(g, VectorIconId::Export, static_cast<float>(pad), static_cast<float>(S(12)), 16.0f * sf, th.textPrimary, 1.55f * sf);
            HGDIOBJ of = SelectObject(memDc, res.fontSection);
            SetTextColor(memDc, th.textPrimary);
            RECT tRc{ pad + S(24), S(10), cw - pad, S(32) };
            DWriteDrawText(memDc, Localization::TW("ExportDlg.Title").c_str(), -1, &tRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            DrawElevatedCard(g, rcCard, 8.0f * sf);

            auto drawSegs = [&](const RECT& dockRc, int kind, const char* lblKey, auto isActiveFn, auto textFn) {
                SelectObject(memDc, res.fontMedium);
                SetTextColor(memDc, th.textPrimary);
                std::wstring lblTxt = Localization::TW(lblKey);
                RECT lr{ rcCard.left + S(16), dockRc.top, dockRc.left - S(8), dockRc.bottom };
                DWriteDrawText(memDc, lblTxt.c_str(), -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                tooltip.RegisterIfTruncated(memDc, lblTxt, lr);

                DrawRoundRectAA(g, dockRc, 6.0f * sf, ToGpColor(th.bgDockTrack), ToGpColor(th.borderSubtle), 1.0f);
                for (size_t i = 0; i < hits.size(); ++i) {
                    const auto& h = hits[i];
                    if (h.kind != kind) continue;
                    bool active = isActiveFn(h);
                    bool hov = (static_cast<int>(i) == hoveredIdx);
                    const auto& acc = ThemeManager::Accent();
                    if (active) DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(th.bgSurface), ToGpColor(th.borderSubtle), 1.0f);
                    else if (hov) DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(th.bgHover, 180), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    SelectObject(memDc, active ? res.fontSmallBold : res.fontSmall);
                    SetTextColor(memDc, active ? acc.base : th.textSecondary);
                    std::wstring txt = textFn(h);
                    DWriteDrawText(memDc, txt.c_str(), -1, const_cast<LPRECT>(&h.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                    tooltip.RegisterIfTruncated(memDc, txt, h.rect);
                }
            };

            static constexpr const char* ModeKeys[4] = { "ExportDlg.Mode.RawCsv", "ExportDlg.Mode.ProcCsv", "ExportDlg.Mode.HostCsv", "ExportDlg.Mode.RawJson" };
            drawSegs(rcModeDock, 1, "ExportDlg.ModeLabel",
                [&](const ExpHit& h) { return static_cast<int>(opts.mode) == h.index; },
                [&](const ExpHit& h) { return Localization::TW(ModeKeys[h.index]); });

            drawSegs(rcScopeDock, 2, "ExportDlg.ScopeLabel",
                [&](const ExpHit& h) { return opts.scope == h.tag; },
                [&](const ExpHit& h) {
                    if (h.tag == "PROXY") return Localization::TW("Toolbar.Scope.Proxy");
                    if (h.tag == "DIRECT") return Localization::TW("Toolbar.Scope.Direct");
                    if (h.tag == "SYSTEM") return Localization::TW("Toolbar.Scope.System");
                    if (h.tag == "REJECT") return Localization::TW("Toolbar.Scope.Reject");
                    if (h.tag == "ERROR") return Localization::TW("Toolbar.Scope.Error");
                    return Localization::TW("Toolbar.Scope.All");
                });

            static constexpr const char* RangeKeys[5] = { "Toolbar.Range.Today", "Toolbar.Range.7d", "Toolbar.Range.30d", "Toolbar.Range.All", "Toolbar.Range.Custom" };
            drawSegs(rcRangeDock, 3, "ExportDlg.RangeLabel",
                [&](const ExpHit& h) { return opts.range.preset == h.index; },
                [&](const ExpHit& h) { return Localization::TW(RangeKeys[h.index]); });

            if (opts.range.preset == 4) {
                SelectObject(memDc, res.fontMedium);
                SetTextColor(memDc, th.textPrimary);
                std::wstring spanTxt = Localization::TW("ExportDlg.DateSpanLabel");
                RECT spLbl{ rcCard.left + S(16), rcStartBox.top, rcStartBox.left - S(8), rcStartBox.bottom };
                DWriteDrawText(memDc, spanTxt.c_str(), -1, &spLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                tooltip.RegisterIfTruncated(memDc, spanTxt, spLbl);

                auto drawDateBox = [&](const RECT& box, const SYSTEMTIME& dt, int kind) {
                    bool hov = (hoveredIdx >= 0 && hoveredIdx < static_cast<int>(hits.size()) && hits[static_cast<size_t>(hoveredIdx)].kind == kind);
                    DrawRoundRectAA(g, box, 6.0f * sf, ToGpColor(hov ? th.bgHover : th.bgSurface), ToGpColor(hov ? th.textSecondary : th.borderStrong), 1.0f);
                    RECT txtRc{ box.left + S(12), box.top, box.right - S(30), box.bottom };
                    SelectObject(memDc, res.fontMono);
                    SetTextColor(memDc, th.textPrimary);
                    DWriteDrawText(memDc, FormatIsoDateW(dt).c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                    float icSz = 13.5f * sf;
                    DrawVectorIcon(g, VectorIconId::Calendar, static_cast<float>(box.right - S(10)) - icSz,
                        static_cast<float>(box.top) + (static_cast<float>(box.bottom - box.top) - icSz) * 0.5f,
                        icSz, hov ? th.textPrimary : th.textSecondary, 1.45f * sf);
                };
                drawDateBox(rcStartBox, opts.range.customStart, 4);
                RECT toRc{ rcStartBox.right, rcStartBox.top, rcEndBox.left, rcStartBox.bottom };
                SelectObject(memDc, res.fontSmall);
                SetTextColor(memDc, th.textSecondary);
                DWriteDrawText(memDc, Localization::TW("ExportDlg.To").c_str(), -1, &toRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                drawDateBox(rcEndBox, opts.range.customEnd, 5);
            }

            bool anonHov = (hoveredIdx >= 0 && hoveredIdx < static_cast<int>(hits.size()) && hits[static_cast<size_t>(hoveredIdx)].kind == 6);
            if (anonHov) DrawRoundRectAA(g, rcAnonRow, 6.0f * sf, ToGpColor(th.bgHover), ToGpColor(th.borderSubtle, 120), 1.0f);
            RECT aTxt{ rcCard.left + S(16), rcAnonRow.top, rcAnonToggle.left - S(12), rcAnonRow.bottom };
            SelectObject(memDc, res.fontRegular);
            SetTextColor(memDc, th.textPrimary);
            std::wstring anonTxt = Localization::TW("ExportDlg.Anonymize");
            DWriteDrawText(memDc, anonTxt.c_str(), -1, &aTxt, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            tooltip.RegisterIfTruncated(memDc, anonTxt, aTxt);
            DrawFluentToggleAA(g, rcAnonToggle, opts.anonymize, anonHov, res.dpi);

            SelectObject(memDc, of);
        }

        BitBlt(hdc, 0, 0, cw, ch, memDc, 0, 0, SRCCOPY);
    }
};

constexpr int IDC_EXP_CONFIRM = 2301;
constexpr int IDC_EXP_CANCEL  = 2302;

LRESULT CALLBACK ExpDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<ExpDlgState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        st = static_cast<ExpDlgState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        st->hwnd = hwnd;
        return TRUE;
    }
    if (!st) return DefWindowProcW(hwnd, msg, wParam, lParam);
    const auto& th = ThemeManager::Colors();

    switch (msg) {
        case WM_ERASEBKGND: return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc{}; GetClientRect(hwnd, &rc);
            if (rc.right > rc.left && rc.bottom > rc.top) st->Paint(hdc, rc.right - rc.left, rc.bottom - rc.top);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_DRAWITEM: {
            auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lParam);
            bool primary = (dis->CtlID == IDC_EXP_CONFIRM);
            DrawModernButtonGdiPlus(dis, primary ? ModernButtonKind::Primary : ModernButtonKind::Secondary,
                primary ? VectorIconId::Export : VectorIconId::None, st->res.fontRegular, th.bgCanvas, st->res.dpi);
            return TRUE;
        }
        case WM_MOUSEMOVE: {
            if (!st->mouseTracking) {
                TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd, 0 };
                TrackMouseEvent(&tme);
                st->mouseTracking = true;
            }
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            int found = -1;
            for (size_t i = 0; i < st->hits.size(); ++i) {
                if (PtIn(st->hits[i].rect, pt)) { found = static_cast<int>(i); break; }
            }
            if (found != st->hoveredIdx) {
                st->hoveredIdx = found;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            st->tooltip.UpdateMouse(hwnd, pt);
            return 0;
        }
        case WM_MOUSELEAVE:
            st->mouseTracking = false;
            st->tooltip.Hide();
            if (st->hoveredIdx != -1) { st->hoveredIdx = -1; InvalidateRect(hwnd, nullptr, FALSE); }
            return 0;
        case WM_SETCURSOR:
            if (LOWORD(lParam) == HTCLIENT && st->hoveredIdx >= 0) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return TRUE; }
            break;
        case WM_LBUTTONDOWN: {
            st->tooltip.Hide();
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            for (const auto& h : st->hits) {
                if (!PtIn(h.rect, pt)) continue;
                if (h.kind == 1) { st->opts.mode = static_cast<ExportMode>(h.index); InvalidateRect(hwnd, &st->rcModeDock, FALSE); }
                else if (h.kind == 2) { st->opts.scope = h.tag; InvalidateRect(hwnd, &st->rcScopeDock, FALSE); }
                else if (h.kind == 3) {
                    bool wasCustom = (st->opts.range.preset == 4);
                    st->opts.range.preset = h.index;
                    bool isCustom = (st->opts.range.preset == 4);
                    if (isCustom) st->opts.range.EnsureValidCustomDates();
                    if (wasCustom != isCustom) { st->hoveredIdx = -1; st->SyncHeight(); }
                    else InvalidateRect(hwnd, &st->rcRangeDock, FALSE);
                } else if (h.kind == 4 || h.kind == 5) {
                    RECT box = (h.kind == 4) ? st->rcStartBox : st->rcEndBox;
                    POINT ptTopLeft{ box.left, box.top }, ptBottomRight{ box.right, box.bottom };
                    ClientToScreen(hwnd, &ptTopLeft); ClientToScreen(hwnd, &ptBottomRight);
                    SYSTEMTIME chosen = (h.kind == 4) ? st->opts.range.customStart : st->opts.range.customEnd;
                    if (CalendarPopup::ShowSingleDate(st->hInst, hwnd, { ptTopLeft.x, ptTopLeft.y, ptBottomRight.x, ptBottomRight.y }, chosen)) {
                        if (h.kind == 4) {
                            st->opts.range.customStart = chosen;
                            if (CompareLocalDate(st->opts.range.customStart, st->opts.range.customEnd) > 0) st->opts.range.customEnd = chosen;
                        } else {
                            st->opts.range.customEnd = chosen;
                            if (CompareLocalDate(st->opts.range.customEnd, st->opts.range.customStart) < 0) st->opts.range.customStart = chosen;
                        }
                        InvalidateRect(hwnd, &st->rcCard, FALSE);
                    }
                    SetForegroundWindow(hwnd);
                } else if (h.kind == 6) {
                    st->opts.anonymize = !st->opts.anonymize;
                    InvalidateRect(hwnd, &st->rcAnonRow, FALSE);
                }
                return 0;
            }
            return 0;
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == IDC_EXP_CONFIRM || id == IDOK) { st->opts.range.EnsureValidCustomDates(); st->accepted = true; st->done = true; return 0; }
            if (id == IDC_EXP_CANCEL || id == IDCANCEL) { st->done = true; return 0; }
            break;
        }
        case WM_KEYDOWN:
            if (wParam == VK_ESCAPE) { st->done = true; return 0; }
            if (wParam == VK_RETURN) {
                if (GetFocus() == st->btnCancel) { st->done = true; return 0; }
                st->opts.range.EnsureValidCustomDates();
                st->accepted = true;
                st->done = true;
                return 0;
            }
            break;
        case WM_CLOSE: st->done = true; return 0;
        case WM_DESTROY: st->done = true; return 0;
        case WM_NCDESTROY:
            st->ReleaseBackBuffer();
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            st->hwnd = nullptr;
            break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// =========================================================================
// 2. ProbeHealthPopup
// =========================================================================
struct HealthPopState {
    UiResources res;
    LiveSummary summary;
    bool isAdmin = false;
    bool done = false;
    HealthPopupAction action = HealthPopupAction::None;
    int hoveredBtn = -1;
    bool mouseTracking = false;
    HoverTooltip tooltip;
    HDC backDc = nullptr;
    HBITMAP backBmp = nullptr;
    HGDIOBJ backOldBmp = nullptr;
    int backW = 0;
    int backH = 0;
    struct Btn { RECT rc{}; HealthPopupAction act; std::wstring text; };
    std::vector<Btn> btns;

    void ReleaseBackBuffer() {
        if (backDc) {
            if (backOldBmp) {
                SelectObject(backDc, backOldBmp);
                backOldBmp = nullptr;
            }
            DeleteDC(backDc);
            backDc = nullptr;
        }
        if (backBmp) {
            DeleteObject(backBmp);
            backBmp = nullptr;
        }
        backW = 0;
        backH = 0;
    }

    bool EnsureBackBuffer(HDC hdc, int cw, int ch) {
        if (cw <= 0 || ch <= 0) return false;
        if (backDc && backBmp && backW == cw && backH == ch) return true;
        ReleaseBackBuffer();
        HDC dc = CreateCompatibleDC(hdc);
        if (!dc) return false;
        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = cw;
        bmi.bmiHeader.biHeight = -ch;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        void* bits = nullptr;
        HBITMAP bmp = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
        if (!bmp) bmp = CreateCompatibleBitmap(hdc, cw, ch);
        if (!bmp) {
            DeleteDC(dc);
            return false;
        }
        backOldBmp = SelectObject(dc, bmp);
        backDc = dc;
        backBmp = bmp;
        backW = cw;
        backH = ch;
        return true;
    }

    ~HealthPopState() { ReleaseBackBuffer(); }

    void BuildButtons(int cw, int ch) {
        auto S = [&](int px) { return res.S(px); };
        btns.clear();
        int pad = S(12);
        int btnH = S(28);
        int y = ch - pad - btnH;
        int count = isAdmin ? 2 : 3;
        int gap = S(6);
        int w = (cw - pad * 2 - gap * (count - 1)) / count;
        int x = pad;
        btns.push_back({ { x, y, x + w, y + btnH }, HealthPopupAction::Reconnect, Localization::TW("Settings.Reconnect") });
        x += w + gap;
        if (!isAdmin) {
            btns.push_back({ { x, y, x + w, y + btnH }, HealthPopupAction::Elevate, Localization::TW("Settings.Elevate") });
            x += w + gap;
        }
        btns.push_back({ { x, y, cw - pad, y + btnH }, HealthPopupAction::OpenDiagnostics, Localization::TW("Settings.Cat.Diagnostics") });
    }

    void Paint(HDC hdc, int cw, int ch) {
        if (!EnsureBackBuffer(hdc, cw, ch)) return;
        auto S = [&](int px) { return res.S(px); };
        float sf = res.Sf(1.0f);
        const auto& th = ThemeManager::Colors();

        HDC memDc = backDc;
        RECT rc{ 0, 0, cw, ch };
        FillRect(memDc, &rc, res.brSurface);
        SetBkMode(memDc, TRANSPARENT);
        tooltip.BeginPaintRegion(rc);

        {
            Gdiplus::Graphics g(memDc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
            DrawRoundRectAA(g, rc, 8.0f * sf, ToGpColor(th.bgSurface), ToGpColor(th.borderStrong), 1.0f);

            int pad = S(12);
            HGDIOBJ of = SelectObject(memDc, res.fontHeader);
            SetTextColor(memDc, th.textPrimary);
            RECT hdrRc{ pad, S(8), cw - pad, S(28) };
            DWriteDrawText(memDc, Localization::TW("Settings.DiagSection").c_str(), -1, &hdrRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            auto drawProbeRow = [&](int y, VectorIconId icon, const std::wstring& title, bool enabled, bool connected, const std::wstring& status, const std::wstring& sub) {
                RECT card{ pad, y, cw - pad, y + S(46) };
                DrawRoundRectAA(g, card, 4.0f * sf, ToGpColor(th.bgSurfaceAlt), ToGpColor(th.borderSubtle), 1.0f);
                COLORREF icCol = !enabled ? th.textMuted : (connected ? th.textPrimary : th.dangerFg);
                DrawVectorIcon(g, icon, static_cast<float>(card.left + S(9)), static_cast<float>(card.top + S(10)), 12.5f * sf, icCol, 1.5f * sf);

                RECT t1{ card.left + S(28), card.top + S(4), card.right - S(8), card.top + S(23) };
                SelectObject(memDc, res.fontMedium);
                SetTextColor(memDc, (!enabled || connected) ? th.textPrimary : th.dangerFg);
                std::wstring line1 = title + L"  ·  " + status;
                DWriteDrawText(memDc, line1.c_str(), -1, &t1, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                tooltip.RegisterIfTruncated(memDc, line1, t1);

                RECT t2{ card.left + S(28), card.top + S(23), card.right - S(8), card.bottom - S(4) };
                SelectObject(memDc, res.fontSmall);
                SetTextColor(memDc, th.textSecondary);
                DWriteDrawText(memDc, sub.c_str(), -1, &t2, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                tooltip.RegisterIfTruncated(memDc, sub, t2);
            };

            std::wstring pSub = Localization::TW(summary.proxyHealth.usingWebSocket ? "HealthPop.WsStream" : "HealthPop.HttpPoll");
            if (!summary.proxyHealth.kernelVersion.empty()) {
                pSub += L"  ·  " + Localization::TW("Diag.Core") + L" " + Utf8ToWide(summary.proxyHealth.kernelVersion);
            }
            drawProbeRow(S(34), VectorIconId::Plug, Localization::TW("Status.Proxy"), summary.proxyEnabled, summary.proxyConnected, Utf8ToWide(summary.proxyStatus), pSub);

            std::wstring eSub = Localization::TW("Diag.Dropped") + L": " + std::to_wstring(summary.etwHealth.droppedEvents) +
                                L"  ·  " + Localization::TW("Diag.DedupExcluded") + L": " + FormatBytesW(summary.totalExcludedEtwBytes);
            drawProbeRow(S(86), VectorIconId::Activity, Localization::TW("Status.Etw"), summary.etwEnabled, summary.etwConnected, Utf8ToWide(summary.etwStatus), eSub);

            for (size_t i = 0; i < btns.size(); ++i) {
                bool hov = (static_cast<int>(i) == hoveredBtn);
                DrawRoundRectAA(g, btns[i].rc, 4.0f * sf, ToGpColor(hov ? th.bgHover : th.bgSurface), ToGpColor(th.borderStrong), 1.0f);
                SelectObject(memDc, res.fontSmall);
                SetTextColor(memDc, th.textPrimary);
                DWriteDrawText(memDc, btns[i].text.c_str(), -1, const_cast<LPRECT>(&btns[i].rc), DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                tooltip.RegisterIfTruncated(memDc, btns[i].text, btns[i].rc);
            }
            SelectObject(memDc, of);
        }

        BitBlt(hdc, 0, 0, cw, ch, memDc, 0, 0, SRCCOPY);
    }
};

LRESULT CALLBACK HealthPopProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<HealthPopState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        st = static_cast<HealthPopState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        return TRUE;
    }
    if (!st) return DefWindowProcW(hwnd, msg, wParam, lParam);
    switch (msg) {
        case WM_ERASEBKGND: return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc{}; GetClientRect(hwnd, &rc);
            st->Paint(hdc, rc.right - rc.left, rc.bottom - rc.top);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_MOUSEMOVE: {
            if (!st->mouseTracking) {
                TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd, 0 };
                TrackMouseEvent(&tme);
                st->mouseTracking = true;
            }
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            int f = -1;
            for (size_t i = 0; i < st->btns.size(); ++i) {
                if (PtIn(st->btns[i].rc, pt)) { f = static_cast<int>(i); break; }
            }
            if (f != st->hoveredBtn) { st->hoveredBtn = f; InvalidateRect(hwnd, nullptr, FALSE); }
            st->tooltip.UpdateMouse(hwnd, pt);
            return 0;
        }
        case WM_MOUSELEAVE:
            st->mouseTracking = false;
            st->tooltip.Hide();
            if (st->hoveredBtn != -1) { st->hoveredBtn = -1; InvalidateRect(hwnd, nullptr, FALSE); }
            return 0;
        case WM_SETCURSOR:
            if (LOWORD(lParam) == HTCLIENT && st->hoveredBtn >= 0) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return TRUE; }
            break;
        case WM_LBUTTONDOWN: {
            st->tooltip.Hide();
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            for (const auto& b : st->btns) {
                if (PtIn(b.rc, pt)) { st->action = b.act; st->done = true; return 0; }
            }
            return 0;
        }
        case WM_KEYDOWN:
            if (wParam == VK_ESCAPE) { st->done = true; return 0; }
            break;
        case WM_ACTIVATE:
            if (LOWORD(wParam) == WA_INACTIVE) st->done = true;
            return 0;
        case WM_CLOSE: st->done = true; return 0;
        case WM_DESTROY: st->done = true; return 0;
        case WM_NCDESTROY:
            st->ReleaseBackBuffer();
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

bool ShowExportDialog(HINSTANCE hInst, HWND owner, ProbeMode probeMode, const ExportDialogOptions& initial, ExportDialogOptions& outOptions) {
    dialogs::RegisterDialogClass(hInst, L"TrafficLensExportDlgV2", &ExpDlgProc);

    ExpDlgState st;
    st.hInst = hInst;
    st.probeMode = probeMode;
    st.opts = initial;
    auto scopes = st.AvailableScopes();
    if (std::find(scopes.begin(), scopes.end(), st.opts.scope) == scopes.end()) st.opts.scope = "ALL";
    st.opts.range.preset = std::clamp(st.opts.range.preset, 0, 4);
    st.opts.range.EnsureValidCustomDates();

    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    const auto& th = ThemeManager::Colors();
    st.res.Init(dpi, th.bgCanvas, th.bgSurface, th.bgSurfaceAlt, th.bgMuted);

    constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
    int cw = st.DesiredW();
    int ch = st.DesiredH();
    SIZE wndSz = dialogs::CalcClampedDialogSize(owner, cw, ch, style, exStyle, dpi);

    HWND dlg = CreateWindowExW(exStyle, L"TrafficLensExportDlgV2",
        Localization::TW("ExportDlg.Title").c_str(), style, 0, 0, wndSz.cx, wndSz.cy, owner, nullptr, hInst, &st);
    if (!dlg) return false;
    dialogs::ApplyDialogDarkChrome(dlg);

    st.btnCancel = dialogs::CreateDlgControl(dlg, hInst, st.res, L"BUTTON", Localization::TW("ExportDlg.Cancel").c_str(),
        WS_TABSTOP | BS_OWNERDRAW, 0, 0, st.res.S(80), st.res.S(30), IDC_EXP_CANCEL);
    st.btnExport = dialogs::CreateDlgControl(dlg, hInst, st.res, L"BUTTON", Localization::TW("ExportDlg.Confirm").c_str(),
        WS_TABSTOP | BS_OWNERDRAW, 0, 0, st.res.S(148), st.res.S(30), IDC_EXP_CONFIRM);

    st.tooltip.Attach(dlg, hInst, st.res.dpi);
    RECT crc{}; GetClientRect(dlg, &crc);
    st.BuildLayout(crc.right - crc.left, crc.bottom - crc.top);
    dialogs::CenterOnOwner(dlg, owner, wndSz.cx, wndSz.cy);
    bool ran = dialogs::RunModalLoop(owner, dlg, st.done);
    st.tooltip.Detach();
    if (!ran) return false;
    if (st.accepted) { outOptions = st.opts; return true; }
    return false;
}

HealthPopupAction ShowProbeHealthPopup(HINSTANCE hInst, HWND owner, const RECT& anchorScreenRect, const LiveSummary& summary, bool isAdmin) {
    dialogs::RegisterDialogClass(hInst, L"TrafficLensProbeHealthPopup", &HealthPopProc, CS_DROPSHADOW, false);

    HealthPopState st;
    st.summary = summary;
    st.isAdmin = isAdmin;
    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    const auto& th = ThemeManager::Colors();
    st.res.Init(dpi, th.bgCanvas, th.bgSurface, th.bgSurfaceAlt, th.bgMuted);

    int popW = st.res.S(360);
    int popH = st.res.S(182);
    RECT wa = dialogs::GetWorkAreaForWnd(owner);
    popW = std::min<int>(popW, std::max<int>(240, static_cast<int>(wa.right - wa.left) - st.res.S(16)));
    popH = std::min<int>(popH, std::max<int>(160, static_cast<int>(wa.bottom - wa.top) - st.res.S(16)));
    int x = std::clamp<int>(anchorScreenRect.left, wa.left + st.res.S(8), std::max<int>(wa.left + st.res.S(8), wa.right - popW - st.res.S(8)));
    int y = anchorScreenRect.bottom + st.res.S(4);
    if (y + popH > wa.bottom) y = anchorScreenRect.top - popH - st.res.S(4);

    HWND popup = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, L"TrafficLensProbeHealthPopup", L"",
        WS_POPUP | WS_CLIPCHILDREN, x, y, popW, popH, owner, nullptr, hInst, &st);
    if (!popup) return HealthPopupAction::None;

    st.tooltip.Attach(popup, hInst, st.res.dpi);
    st.BuildButtons(popW, popH);
    ShowWindow(popup, SW_SHOW);
    SetForegroundWindow(popup);
    UpdateWindow(popup);

    MSG msg{};
    bool gotQuit = false;
    int quitCode = 0;
    while (!st.done) {
        BOOL gm = GetMessageW(&msg, nullptr, 0, 0);
        if (gm == 0) {
            gotQuit = true;
            quitCode = static_cast<int>(msg.wParam);
            break;
        }
        if (gm < 0) break;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    st.tooltip.Detach();
    if (IsWindow(popup)) DestroyWindow(popup);
    if (gotQuit) {
        PostQuitMessage(quitCode);
        return HealthPopupAction::None;
    }
    return st.action;
}

} // namespace tl
