#include "Dialogs.h"
#include "Theme.h"
#include "VectorIcons.h"
#include "../probes/WatchRuleMatcher.h"
#include "../services/Localization.h"
#include "../../res/resource.h"
#include <commctrl.h>
#include <dwmapi.h>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <vector>

namespace tl {

namespace {

std::wstring GetControlTextW(HWND hwnd) {
    int len = GetWindowTextLengthW(hwnd);
    if (len <= 0) return {};
    std::wstring buf(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(hwnd, buf.data(), len + 1);
    buf.resize(static_cast<size_t>(len));
    return buf;
}

RECT GetWorkAreaForWindow(HWND refWnd) {
    RECT wa{};
    HMONITOR hMon = refWnd && IsWindow(refWnd)
        ? MonitorFromWindow(refWnd, MONITOR_DEFAULTTONEAREST)
        : MonitorFromPoint(POINT{ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (hMon && GetMonitorInfoW(hMon, &mi)) {
        wa = mi.rcWork;
    } else {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    }
    return wa;
}

RECT GetWorkAreaForRect(const RECT& rc) {
    RECT wa{};
    HMONITOR hMon = MonitorFromRect(&rc, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (hMon && GetMonitorInfoW(hMon, &mi)) {
        wa = mi.rcWork;
    } else {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    }
    return wa;
}

SIZE CalcWindowSizeForClient(int clientW, int clientH, DWORD style, DWORD exStyle, UINT dpi) {
    RECT adj{ 0, 0, clientW, clientH };
    if (!AdjustWindowRectExForDpi(&adj, style, FALSE, exStyle, dpi ? dpi : 96)) {
        AdjustWindowRectEx(&adj, style, FALSE, exStyle);
    }
    return { adj.right - adj.left, adj.bottom - adj.top };
}

void CenterDialogOnOwner(HWND dlg, HWND owner, int w, int h) {
    RECT wa = GetWorkAreaForWindow(owner);
    RECT rcOwner = wa;
    if (owner && IsWindow(owner)) GetWindowRect(owner, &rcOwner);

    int x = rcOwner.left + ((rcOwner.right - rcOwner.left) - w) / 2;
    int y = rcOwner.top + ((rcOwner.bottom - rcOwner.top) - h) / 2;
    int maxX = std::max<int>(wa.left, wa.right - w);
    int maxY = std::max<int>(wa.top, wa.bottom - h);
    x = std::clamp<int>(x, wa.left, maxX);
    y = std::clamp<int>(y, wa.top, maxY);
    SetWindowPos(dlg, nullptr, x, y, w, h, SWP_NOZORDER);
}

void RunModalLoop(HWND owner, HWND dlg, bool& doneFlag) {
    if (owner) EnableWindow(owner, FALSE);
    ShowWindow(dlg, SW_SHOW);
    UpdateWindow(dlg);

    MSG msg{};
    while (!doneFlag && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if (owner) {
        EnableWindow(owner, TRUE);
        SetForegroundWindow(owner);
    }
    if (IsWindow(dlg)) DestroyWindow(dlg);
}

int DaysInMonth(int year, int month) {
    static constexpr int kDays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (month < 1 || month > 12) return 30;
    int d = kDays[month - 1];
    if (month == 2 && ((year % 4 == 0 && year % 100 != 0) || (year % 400 == 0))) d = 29;
    return d;
}

int FirstDayOfWeek(int year, int month) {
    SYSTEMTIME st{};
    st.wYear = static_cast<WORD>(year);
    st.wMonth = static_cast<WORD>(month);
    st.wDay = 1;
    FILETIME ft{};
    if (!SystemTimeToFileTime(&st, &ft)) return 0;
    SYSTEMTIME out{};
    if (!FileTimeToSystemTime(&ft, &out)) return 0;
    return out.wDayOfWeek; // 0=Sun..6=Sat
}

// =========================================================================
// RuleBuilderDialog
// =========================================================================
struct RuleDlgState {
    RuleCandidateContext ctx;
    std::string preferredDim;
    UiResources res;
    bool done = false;

    HWND hwnd = nullptr;
    HWND chipHost = nullptr;
    HWND chipProc = nullptr;
    HWND chipIp = nullptr;
    HWND chipPort = nullptr;
    HWND cmbKernel = nullptr;
    HWND cmbMatch = nullptr;
    HWND edtValue = nullptr;
    HWND cmbTarget = nullptr;
    HWND edtPreview = nullptr;
    HWND lblStatus = nullptr;
    HWND btnCopy = nullptr;
    HWND btnClose = nullptr;

    void PopulateTargets() {
        int kIdx = static_cast<int>(SendMessageW(cmbKernel, CB_GETCURSEL, 0, 0));
        if (kIdx < 0) kIdx = 0;
        auto presets = ProxyRuleGenerator::GetPresetTargets(static_cast<ProxyKernelType>(kIdx));
        std::wstring prev = GetControlTextW(cmbTarget);
        SendMessageW(cmbTarget, CB_RESETCONTENT, 0, 0);
        for (const auto& p : presets) {
            SendMessageW(cmbTarget, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Utf8ToWide(p).c_str()));
        }
        if (!prev.empty()) SetWindowTextW(cmbTarget, prev.c_str());
        else SendMessageW(cmbTarget, CB_SETCURSEL, 0, 0);
    }

    void UpdatePreview() {
        int kIdx = static_cast<int>(SendMessageW(cmbKernel, CB_GETCURSEL, 0, 0));
        int mIdx = static_cast<int>(SendMessageW(cmbMatch, CB_GETCURSEL, 0, 0));
        if (kIdx < 0) kIdx = 0;
        if (mIdx < 0) mIdx = 0;
        std::string val = WideToUtf8(GetControlTextW(edtValue));
        std::string target = WideToUtf8(GetControlTextW(cmbTarget));
        std::string rule = ProxyRuleGenerator::Generate(
            static_cast<ProxyKernelType>(kIdx),
            static_cast<RuleMatchKind>(mIdx),
            val,
            target);
        SetWindowTextW(edtPreview, Utf8ToWide(rule).c_str());
    }
};

constexpr int IDC_R_CHIP_HOST = 2101;
constexpr int IDC_R_CHIP_PROC = 2102;
constexpr int IDC_R_CHIP_IP   = 2103;
constexpr int IDC_R_CHIP_PORT = 2104;
constexpr int IDC_R_KERNEL    = 2105;
constexpr int IDC_R_MATCH     = 2106;
constexpr int IDC_R_VALUE     = 2107;
constexpr int IDC_R_TARGET    = 2108;
constexpr int IDC_R_PREVIEW   = 2109;
constexpr int IDC_R_COPY      = 2110;
constexpr int IDC_R_CLOSE     = 2111;

LRESULT CALLBACK RuleDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<RuleDlgState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        st = static_cast<RuleDlgState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        st->hwnd = hwnd;
        return TRUE;
    }
    if (!st) return DefWindowProcW(hwnd, msg, wParam, lParam);

    switch (msg) {
        case WM_DRAWITEM: {
            auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lParam);
            ModernButtonKind kind = (dis->CtlID == IDC_R_COPY) ? ModernButtonKind::Primary : ModernButtonKind::Secondary;
            DrawModernButtonGdiPlus(dis, kind, VectorIconId::None, st->res.fontRegular, ThemePalette::BgCanvas, st->res.dpi);
            return TRUE;
        }
        case WM_ERASEBKGND: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            FillRect(hdc, &rc, st->res.brCanvas);
            return 1;
        }
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLORDLG: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            SetBkColor(hdc, ThemePalette::BgCanvas);
            SetTextColor(hdc, ThemePalette::TextPrimary);
            return reinterpret_cast<LRESULT>(st->res.brCanvas);
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);
            if (id == IDC_R_CHIP_HOST && code == BN_CLICKED) {
                SendMessageW(st->cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(RuleMatchKind::DomainSuffix), 0);
                SetWindowTextW(st->edtValue, Utf8ToWide(st->ctx.host).c_str());
                st->UpdatePreview();
            } else if (id == IDC_R_CHIP_PROC && code == BN_CLICKED) {
                SendMessageW(st->cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(RuleMatchKind::ProcessName), 0);
                SetWindowTextW(st->edtValue, Utf8ToWide(st->ctx.process).c_str());
                st->UpdatePreview();
            } else if (id == IDC_R_CHIP_IP && code == BN_CLICKED) {
                SendMessageW(st->cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(RuleMatchKind::IpCidr), 0);
                SetWindowTextW(st->edtValue, Utf8ToWide(ProxyRuleGenerator::NormalizeValue(RuleMatchKind::IpCidr, st->ctx.destIp)).c_str());
                st->UpdatePreview();
            } else if (id == IDC_R_CHIP_PORT && code == BN_CLICKED) {
                SendMessageW(st->cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(RuleMatchKind::DestPort), 0);
                SetWindowTextW(st->edtValue, std::to_wstring(st->ctx.destPort).c_str());
                st->UpdatePreview();
            } else if (id == IDC_R_KERNEL && code == CBN_SELCHANGE) {
                SetWindowTextW(st->cmbTarget, L"");
                st->PopulateTargets();
                st->UpdatePreview();
            } else if ((id == IDC_R_MATCH && code == CBN_SELCHANGE) ||
                       (id == IDC_R_VALUE && code == EN_CHANGE) ||
                       (id == IDC_R_TARGET && (code == CBN_SELCHANGE || code == CBN_EDITCHANGE))) {
                st->UpdatePreview();
            } else if (id == IDC_R_COPY && code == BN_CLICKED) {
                std::wstring txt = GetControlTextW(st->edtPreview);
                if (!txt.empty()) {
                    CopyTextToClipboard(hwnd, txt);
                    SetWindowTextW(st->lblStatus, Localization::TW("RuleDlg.Copied").c_str());
                }
            } else if (id == IDC_R_CLOSE || id == IDCANCEL) {
                st->done = true;
            }
            return 0;
        }
        case WM_CLOSE:
            st->done = true;
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// =========================================================================
// WatchRuleDialog
// =========================================================================
struct WatchDlgState {
    WatchRule result;
    UiResources res;
    bool done = false;
    bool accepted = false;

    HWND hwnd = nullptr;
    HWND edtName = nullptr;
    HWND edtIp = nullptr;
    HWND edtPort = nullptr;
    HWND cmbProto = nullptr;
    HWND edtProc = nullptr;
    HWND edtHost = nullptr;
    HWND chkEnabled = nullptr;
};

constexpr int IDC_W_NAME    = 2201;
constexpr int IDC_W_IP      = 2202;
constexpr int IDC_W_PORT    = 2203;
constexpr int IDC_W_PROTO   = 2204;
constexpr int IDC_W_PROC    = 2205;
constexpr int IDC_W_HOST    = 2206;
constexpr int IDC_W_ENABLED = 2207;
constexpr int IDC_W_SAVE    = 2208;
constexpr int IDC_W_CANCEL  = 2209;

LRESULT CALLBACK WatchDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<WatchDlgState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        st = static_cast<WatchDlgState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        st->hwnd = hwnd;
        return TRUE;
    }
    if (!st) return DefWindowProcW(hwnd, msg, wParam, lParam);

    switch (msg) {
        case WM_DRAWITEM: {
            auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lParam);
            ModernButtonKind kind = (dis->CtlID == IDC_W_SAVE) ? ModernButtonKind::Primary : ModernButtonKind::Secondary;
            DrawModernButtonGdiPlus(dis, kind, VectorIconId::None, st->res.fontRegular, ThemePalette::BgCanvas, st->res.dpi);
            return TRUE;
        }
        case WM_ERASEBKGND: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            FillRect(hdc, &rc, st->res.brCanvas);
            return 1;
        }
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLORDLG: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            SetBkColor(hdc, ThemePalette::BgCanvas);
            SetTextColor(hdc, ThemePalette::TextPrimary);
            return reinterpret_cast<LRESULT>(st->res.brCanvas);
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == IDC_W_SAVE || id == IDOK) {
                WatchRule r = st->result;
                if (r.id.empty()) r.id = GenerateShortId();
                r.name = TrimAscii(WideToUtf8(GetControlTextW(st->edtName)));
                r.ipOrCidr = TrimAscii(WideToUtf8(GetControlTextW(st->edtIp)));
                r.portSpec = TrimAscii(WideToUtf8(GetControlTextW(st->edtPort)));
                int pIdx = static_cast<int>(SendMessageW(st->cmbProto, CB_GETCURSEL, 0, 0));
                r.protocol = pIdx == 1 ? "TCP" : (pIdx == 2 ? "UDP" : "ALL");
                r.processFilter = TrimAscii(WideToUtf8(GetControlTextW(st->edtProc)));
                r.hostFilter = TrimAscii(WideToUtf8(GetControlTextW(st->edtHost)));
                r.enabled = (SendMessageW(st->chkEnabled, BM_GETCHECK, 0, 0) == BST_CHECKED);

                auto [valid, err] = CompiledWatchRule::Validate(r);
                if (!valid) {
                    MessageBoxW(hwnd, Utf8ToWide(err).c_str(), Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONWARNING);
                    return 0;
                }
                st->result = std::move(r);
                st->accepted = true;
                st->done = true;
                return 0;
            }
            if (id == IDC_W_CANCEL || id == IDCANCEL) {
                st->done = true;
                return 0;
            }
            break;
        }
        case WM_CLOSE:
            st->done = true;
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// =========================================================================
// ExportCsvDialog（仅原始数据明细 + 流量口径 + 日/周/月/全部/自定义日期范围）
// =========================================================================
struct ExportHitRegion {
    RECT rect{};
    int kind = 0; // 1=ScopeSeg, 2=RangeSeg, 3=StartDateBox, 4=EndDateBox
    int index = 0;
    std::string tag;
};

struct ExportDlgState {
    HINSTANCE hInst = nullptr;
    ProbeMode probeMode = ProbeMode::ProxyOnly;
    ExportCsvOptions opts;
    UiResources res;
    bool done = false;
    bool accepted = false;

    HWND hwnd = nullptr;
    HWND btnExport = nullptr;
    HWND btnCancel = nullptr;

    std::vector<ExportHitRegion> regions;
    int hoveredIdx = -1;
    bool mouseTracking = false;

    RECT rcInfoCard{};
    RECT rcFilterCard{};
    RECT rcScopeDock{};
    RECT rcRangeDock{};
    RECT rcStartDateBox{};
    RECT rcEndDateBox{};

    std::vector<std::string> AvailableScopes() const {
        bool hasProxy = (probeMode == ProbeMode::ProxyOnly || probeMode == ProbeMode::Dual);
        bool hasEtw = (probeMode == ProbeMode::EtwOnly || probeMode == ProbeMode::Dual);
        std::vector<std::string> s = { "ALL" };
        if (hasProxy) { s.push_back("PROXY"); s.push_back("DIRECT"); }
        if (hasEtw) s.push_back("SYSTEM");
        return s;
    }

    int DesiredClientWidth() const { return res.S(540); }

    int DesiredClientHeight() const {
        bool custom = (opts.range.preset == 4);
        // Header(62) + InfoCard(84) + gap(12) + FilterCard(108 or 154) + gap(18) + Buttons(34) + bottom(18)
        return res.S(custom ? 382 : 336);
    }

    void SyncWindowHeightToLayout() {
        if (!hwnd || !IsWindow(hwnd)) return;
        constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
        constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
        SIZE sz = CalcWindowSizeForClient(DesiredClientWidth(), DesiredClientHeight(), style, exStyle, res.dpi);

        RECT wr{};
        GetWindowRect(hwnd, &wr);
        RECT wa = GetWorkAreaForWindow(hwnd);
        int x = std::clamp<int>(wr.left, wa.left, std::max<int>(wa.left, wa.right - sz.cx));
        int y = std::clamp<int>(wr.top, wa.top, std::max<int>(wa.top, wa.bottom - sz.cy));
        SetWindowPos(hwnd, nullptr, x, y, sz.cx, sz.cy, SWP_NOZORDER | SWP_NOACTIVATE);

        RECT crc{};
        GetClientRect(hwnd, &crc);
        BuildLayout(crc.right - crc.left, crc.bottom - crc.top);
        InvalidateRect(hwnd, nullptr, FALSE);
    }

    void BuildLayout(int cw, int ch) {
        auto S = [&](int px) { return res.S(px); };
        regions.clear();

        int pad = S(20);
        int cardW = std::max(S(320), cw - pad * 2);
        int cp = S(16);
        int segPad = S(3);

        // Card 1: 导出内容说明（原始数据明细）
        int y = S(62);
        int infoH = S(84);
        rcInfoCard = { pad, y, pad + cardW, y + infoH };

        // Card 2: 流量口径 + 日期范围 (+ 自定义起止日期)
        bool custom = (opts.range.preset == 4);
        int filterTop = rcInfoCard.bottom + S(12);
        int filterH = S(custom ? 154 : 108);
        rcFilterCard = { pad, filterTop, pad + cardW, filterTop + filterH };

        int lblW = S(76);
        int dockLeft = rcFilterCard.left + cp + lblW;
        int dockRight = rcFilterCard.right - cp;
        int dockW = std::max(S(200), dockRight - dockLeft);

        rcScopeDock = { dockLeft, rcFilterCard.top + S(16), dockRight, rcFilterCard.top + S(48) };
        auto scopes = AvailableScopes();
        int scCnt = static_cast<int>(scopes.size());
        int scSegW = (dockW - segPad * 2) / std::max(1, scCnt);
        for (int i = 0; i < scCnt; ++i) {
            int sx = rcScopeDock.left + segPad + i * scSegW;
            int ex = (i == scCnt - 1) ? (rcScopeDock.right - segPad) : (sx + scSegW);
            regions.push_back({ { sx, rcScopeDock.top + segPad, ex, rcScopeDock.bottom - segPad }, 1, i, scopes[static_cast<size_t>(i)] });
        }

        rcRangeDock = { dockLeft, rcFilterCard.top + S(60), dockRight, rcFilterCard.top + S(92) };
        int rgSegW = (dockW - segPad * 2) / 5;
        for (int i = 0; i < 5; ++i) {
            int sx = rcRangeDock.left + segPad + i * rgSegW;
            int ex = (i == 4) ? (rcRangeDock.right - segPad) : (sx + rgSegW);
            regions.push_back({ { sx, rcRangeDock.top + segPad, ex, rcRangeDock.bottom - segPad }, 2, i, {} });
        }

        rcStartDateBox = {};
        rcEndDateBox = {};
        if (custom) {
            int rowY = rcFilterCard.top + S(104);
            int rowH = S(34);
            int sepW = S(28);
            int boxW = (dockW - sepW) / 2;
            rcStartDateBox = { dockLeft, rowY, dockLeft + boxW, rowY + rowH };
            rcEndDateBox   = { dockRight - boxW, rowY, dockRight, rowY + rowH };
            regions.push_back({ rcStartDateBox, 3, 0, {} });
            regions.push_back({ rcEndDateBox,   4, 1, {} });
        }

        // 底部操作按钮（右对齐，固定清晰间距，不与上方卡片重叠）
        int btnH = S(34);
        int btnY = std::max<int>(rcFilterCard.bottom + S(16), ch - S(18) - btnH);
        int expW = S(156);
        int canW = S(88);
        if (btnExport) MoveWindow(btnExport, cw - pad - expW, btnY, expW, btnH, TRUE);
        if (btnCancel) MoveWindow(btnCancel, cw - pad - expW - S(10) - canW, btnY, canW, btnH, TRUE);
    }

    void InvalidateRegion(int idx) {
        if (!hwnd || idx < 0 || idx >= static_cast<int>(regions.size())) return;
        RECT r = regions[static_cast<size_t>(idx)].rect;
        InflateRect(&r, 3, 3);
        InvalidateRect(hwnd, &r, FALSE);
    }

    void Paint(HDC hdc, int cw, int ch) {
        auto S = [&](int px) { return res.S(px); };
        float sf = res.Sf(1.0f);

        HDC memDc = CreateCompatibleDC(hdc);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, cw, ch);
        HGDIOBJ oldBmp = SelectObject(memDc, bmp);
        RECT fullRc{ 0, 0, cw, ch };
        FillRect(memDc, &fullRc, res.brCanvas);
        SetBkMode(memDc, TRANSPARENT);

        {
            Gdiplus::Graphics g(memDc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
            g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);

            int pad = S(20);

            // 头部区域（极简单色图标 + 标题 + 说明，无彩色圆底）
            DrawVectorIcon(g, VectorIconId::Export, static_cast<float>(pad), static_cast<float>(S(16)), 18.0f * sf, ThemePalette::TextPrimary, 1.65f * sf);

            HGDIOBJ of = SelectObject(memDc, res.fontSection);
            SetTextColor(memDc, ThemePalette::TextPrimary);
            RECT tRc{ pad + S(26), S(13), cw - pad, S(35) };
            DrawTextW(memDc, Localization::TW("ExportDlg.Title").c_str(), -1, &tRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            SelectObject(memDc, res.fontSmall);
            SetTextColor(memDc, ThemePalette::TextSecondary);
            RECT subRc{ pad, S(37), cw - pad, S(54) };
            DrawTextW(memDc, Localization::TW("ExportDlg.Subtitle").c_str(), -1, &subRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            // Card 1: 导出内容说明（固定为原始数据明细）
            DrawElevatedCard(g, rcInfoCard, 8.0f * sf);
            RECT c1LblRc{ rcInfoCard.left + S(16), rcInfoCard.top + S(12), rcInfoCard.left + S(140), rcInfoCard.top + S(32) };
            SelectObject(memDc, res.fontHeader);
            SetTextColor(memDc, ThemePalette::TextSecondary);
            DrawTextW(memDc, Localization::TW("ExportDlg.ContentLabel").c_str(), -1, &c1LblRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            RECT c1TitleRc{ rcInfoCard.left + S(140), rcInfoCard.top + S(12), rcInfoCard.right - S(16), rcInfoCard.top + S(32) };
            SelectObject(memDc, res.fontMedium);
            SetTextColor(memDc, ThemePalette::TextPrimary);
            DrawTextW(memDc, Localization::TW("ExportDlg.RawTitle").c_str(), -1, &c1TitleRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

            RECT c1DescRc{ rcInfoCard.left + S(16), rcInfoCard.top + S(38), rcInfoCard.right - S(16), rcInfoCard.bottom - S(10) };
            SelectObject(memDc, res.fontSmall);
            SetTextColor(memDc, ThemePalette::TextSecondary);
            DrawTextW(memDc, Localization::TW("ExportDlg.FlowsFieldHint").c_str(), -1, &c1DescRc, DT_LEFT | DT_TOP | DT_WORDBREAK);

            // Card 2: 流量口径 + 日期范围
            DrawElevatedCard(g, rcFilterCard, 8.0f * sf);

            // Row 1: 流量口径
            SelectObject(memDc, res.fontMedium);
            SetTextColor(memDc, ThemePalette::TextPrimary);
            RECT scLbl{ rcFilterCard.left + S(16), rcScopeDock.top, rcScopeDock.left - S(8), rcScopeDock.bottom };
            DrawTextW(memDc, Localization::TW("ExportDlg.ScopeLabel").c_str(), -1, &scLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            DrawRoundRectAA(g, rcScopeDock, 6.0f * sf, ToGpColor(ThemePalette::BgDockTrack), ToGpColor(ThemePalette::BorderSubtle), 1.0f);
            for (size_t i = 0; i < regions.size(); ++i) {
                const auto& reg = regions[i];
                if (reg.kind != 1) continue;
                bool active = (opts.scope == reg.tag);
                bool hover = (static_cast<int>(i) == hoveredIdx);
                if (active) {
                    DrawRoundRectAA(g, reg.rect, 5.0f * sf, ToGpColor(ThemePalette::BgSurface), ToGpColor(ThemePalette::BorderStrong, 150), 1.0f);
                } else if (hover) {
                    DrawRoundRectAA(g, reg.rect, 5.0f * sf, Gdiplus::Color(150, 255, 255, 255), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                }
                const char* sk = "Kpi.AllTotal";
                if (reg.tag == "PROXY") sk = "Kpi.ProxyTotal";
                else if (reg.tag == "DIRECT") sk = "Kpi.DirectTotal";
                else if (reg.tag == "SYSTEM") sk = "Kpi.SystemTotal";
                SelectObject(memDc, active ? res.fontHeader : res.fontSmall);
                SetTextColor(memDc, active ? ThemePalette::TextPrimary : ThemePalette::TextSecondary);
                DrawTextW(memDc, Localization::TW(sk).c_str(), -1, const_cast<LPRECT>(&reg.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            }

            // Row 2: 日期范围（今日 / 7 天 / 30 天 / 全部 / 自定义）
            SelectObject(memDc, res.fontMedium);
            SetTextColor(memDc, ThemePalette::TextPrimary);
            RECT rgLbl{ rcFilterCard.left + S(16), rcRangeDock.top, rcRangeDock.left - S(8), rcRangeDock.bottom };
            DrawTextW(memDc, Localization::TW("ExportDlg.RangeLabel").c_str(), -1, &rgLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            DrawRoundRectAA(g, rcRangeDock, 6.0f * sf, ToGpColor(ThemePalette::BgDockTrack), ToGpColor(ThemePalette::BorderSubtle), 1.0f);
            static constexpr const char* RgKeys[5] = {
                "Toolbar.Range.Today", "Toolbar.Range.7d", "Toolbar.Range.30d", "Toolbar.Range.All", "Toolbar.Range.Custom"
            };
            for (size_t i = 0; i < regions.size(); ++i) {
                const auto& reg = regions[i];
                if (reg.kind != 2) continue;
                bool active = (opts.range.preset == reg.index);
                bool hover = (static_cast<int>(i) == hoveredIdx);
                if (active) {
                    DrawRoundRectAA(g, reg.rect, 5.0f * sf, ToGpColor(ThemePalette::BgSurface), ToGpColor(ThemePalette::BorderStrong, 150), 1.0f);
                } else if (hover) {
                    DrawRoundRectAA(g, reg.rect, 5.0f * sf, Gdiplus::Color(150, 255, 255, 255), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                }
                SelectObject(memDc, active ? res.fontHeader : res.fontSmall);
                SetTextColor(memDc, active ? ThemePalette::TextPrimary : ThemePalette::TextSecondary);
                DrawTextW(memDc, Localization::TW(RgKeys[reg.index]).c_str(), -1, const_cast<LPRECT>(&reg.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            }

            // Row 3: 自定义起止日期选择框
            if (opts.range.preset == 4) {
                SelectObject(memDc, res.fontMedium);
                SetTextColor(memDc, ThemePalette::TextPrimary);
                RECT spLbl{ rcFilterCard.left + S(16), rcStartDateBox.top, rcStartDateBox.left - S(8), rcStartDateBox.bottom };
                DrawTextW(memDc, Localization::TW("ExportDlg.DateSpanLabel").c_str(), -1, &spLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

                auto drawDateTrigger = [&](const RECT& boxRc, const SYSTEMTIME& dateVal, int regKind) {
                    bool hover = false;
                    for (size_t i = 0; i < regions.size(); ++i) {
                        if (regions[i].kind == regKind && static_cast<int>(i) == hoveredIdx) hover = true;
                    }
                    DrawRoundRectAA(g, boxRc, 6.0f * sf,
                        ToGpColor(hover ? ThemePalette::BgHover : ThemePalette::BgSurface),
                        ToGpColor(hover ? ThemePalette::TextSecondary : ThemePalette::BorderStrong), 1.0f);

                    RECT txtRc{ boxRc.left + S(12), boxRc.top, boxRc.right - S(30), boxRc.bottom };
                    SelectObject(memDc, res.fontRegular);
                    SetTextColor(memDc, ThemePalette::TextPrimary);
                    std::wstring ds = FormatIsoDateW(dateVal);
                    DrawTextW(memDc, ds.c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

                    float icSz = 13.5f * sf;
                    float ix = static_cast<float>(boxRc.right - S(10)) - icSz;
                    float iy = static_cast<float>(boxRc.top) + (static_cast<float>(boxRc.bottom - boxRc.top) - icSz) * 0.5f;
                    DrawVectorIcon(g, VectorIconId::Calendar, ix, iy, icSz, hover ? ThemePalette::TextPrimary : ThemePalette::TextSecondary, 1.45f * sf);
                };

                drawDateTrigger(rcStartDateBox, opts.range.customStart, 3);

                RECT toRc{ rcStartDateBox.right, rcStartDateBox.top, rcEndDateBox.left, rcStartDateBox.bottom };
                SelectObject(memDc, res.fontSmall);
                SetTextColor(memDc, ThemePalette::TextSecondary);
                DrawTextW(memDc, Localization::TW("ExportDlg.To").c_str(), -1, &toRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

                drawDateTrigger(rcEndDateBox, opts.range.customEnd, 4);
            }

            SelectObject(memDc, of);
        }

        BitBlt(hdc, 0, 0, cw, ch, memDc, 0, 0, SRCCOPY);
        SelectObject(memDc, oldBmp);
        DeleteObject(bmp);
        DeleteDC(memDc);
    }
};

constexpr int IDC_EXP_CONFIRM = 2301;
constexpr int IDC_EXP_CANCEL  = 2302;

LRESULT CALLBACK ExportDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<ExportDlgState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        st = static_cast<ExportDlgState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        st->hwnd = hwnd;
        return TRUE;
    }
    if (!st) return DefWindowProcW(hwnd, msg, wParam, lParam);

    switch (msg) {
        case WM_ERASEBKGND:
            return 1;
        case WM_CTLCOLORBTN:
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORDLG: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            SetBkColor(hdc, ThemePalette::BgCanvas);
            SetTextColor(hdc, ThemePalette::TextPrimary);
            return reinterpret_cast<LRESULT>(st->res.brCanvas);
        }
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            if (rc.right > rc.left && rc.bottom > rc.top) {
                st->Paint(hdc, rc.right - rc.left, rc.bottom - rc.top);
            }
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_DRAWITEM: {
            auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lParam);
            bool isPrimary = (dis->CtlID == IDC_EXP_CONFIRM);
            DrawModernButtonGdiPlus(
                dis,
                isPrimary ? ModernButtonKind::Primary : ModernButtonKind::Secondary,
                isPrimary ? VectorIconId::Export : VectorIconId::None,
                st->res.fontRegular,
                ThemePalette::BgCanvas,
                st->res.dpi);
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
            for (size_t i = 0; i < st->regions.size(); ++i) {
                if (PtInRect(&st->regions[i].rect, pt)) {
                    found = static_cast<int>(i);
                    break;
                }
            }
            if (found != st->hoveredIdx) {
                int prev = st->hoveredIdx;
                st->hoveredIdx = found;
                st->InvalidateRegion(prev);
                st->InvalidateRegion(found);
            }
            return 0;
        }
        case WM_MOUSELEAVE:
            st->mouseTracking = false;
            if (st->hoveredIdx != -1) {
                int prev = st->hoveredIdx;
                st->hoveredIdx = -1;
                st->InvalidateRegion(prev);
            }
            return 0;
        case WM_SETCURSOR:
            if (LOWORD(lParam) == HTCLIENT && st->hoveredIdx >= 0) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
            break;
        case WM_LBUTTONDOWN: {
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            for (const auto& reg : st->regions) {
                if (!PtInRect(&reg.rect, pt)) continue;
                if (reg.kind == 1 && st->opts.scope != reg.tag) {
                    st->opts.scope = reg.tag;
                    InvalidateRect(hwnd, &st->rcScopeDock, FALSE);
                } else if (reg.kind == 2 && st->opts.range.preset != reg.index) {
                    bool wasCustom = (st->opts.range.preset == 4);
                    st->opts.range.preset = reg.index;
                    bool isCustom = (st->opts.range.preset == 4);
                    if (isCustom) st->opts.range.EnsureValidCustomDates();
                    if (wasCustom != isCustom) {
                        st->hoveredIdx = -1;
                        st->SyncWindowHeightToLayout();
                    } else {
                        InvalidateRect(hwnd, &st->rcRangeDock, FALSE);
                    }
                } else if (reg.kind == 3 || reg.kind == 4) {
                    RECT box = (reg.kind == 3) ? st->rcStartDateBox : st->rcEndDateBox;
                    POINT tl{ box.left, box.top };
                    POINT br{ box.right, box.bottom };
                    ClientToScreen(hwnd, &tl);
                    ClientToScreen(hwnd, &br);
                    RECT anchor{ tl.x, tl.y, br.x, br.y };
                    SYSTEMTIME chosen = (reg.kind == 3) ? st->opts.range.customStart : st->opts.range.customEnd;
                    if (ShowDatePickerPopup(st->hInst, hwnd, anchor, chosen)) {
                        if (reg.kind == 3) {
                            st->opts.range.customStart = chosen;
                            if (CompareLocalDate(st->opts.range.customStart, st->opts.range.customEnd) > 0) {
                                st->opts.range.customEnd = chosen;
                            }
                        } else {
                            st->opts.range.customEnd = chosen;
                            if (CompareLocalDate(st->opts.range.customEnd, st->opts.range.customStart) < 0) {
                                st->opts.range.customStart = chosen;
                            }
                        }
                        InvalidateRect(hwnd, &st->rcFilterCard, FALSE);
                    }
                    SetForegroundWindow(hwnd);
                }
                return 0;
            }
            return 0;
        }
        case WM_KEYDOWN:
            if (wParam == VK_ESCAPE) { st->done = true; return 0; }
            if (wParam == VK_RETURN) { st->accepted = true; st->done = true; return 0; }
            break;
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == IDC_EXP_CONFIRM || id == IDOK) {
                st->opts.range.EnsureValidCustomDates();
                st->accepted = true;
                st->done = true;
                return 0;
            }
            if (id == IDC_EXP_CANCEL || id == IDCANCEL) {
                st->done = true;
                return 0;
            }
            break;
        }
        case WM_CLOSE:
            st->done = true;
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// =========================================================================
// DatePickerPopup（单日选择月历浮层，Windows 11 黑白灰 + 系统强调色）
// =========================================================================
struct CalendarHit {
    RECT rect{};
    int kind = 0; // 1=PrevMonth, 2=NextMonth, 3=Day(dayNum), 4=Preset(0=-7d,1=-30d,2=today)
    int val = 0;
};

struct CalendarPopupState {
    UiResources res;
    HWND hwnd = nullptr;
    SYSTEMTIME selected{};
    SYSTEMTIME today{};
    int viewYear = 2026;
    int viewMonth = 1;
    bool done = false;
    bool accepted = false;
    bool mouseTracking = false;
    int hoveredIdx = -1;
    std::vector<CalendarHit> hits;

    void BuildHits(int cw, int ch) {
        auto S = [&](int px) { return res.S(px); };
        hits.clear();
        int pad = S(12);
        int hdrH = S(30);
        int btnSz = S(26);
        hits.push_back({ { pad, pad + S(2), pad + btnSz, pad + S(2) + btnSz }, 1, 0 });
        hits.push_back({ { cw - pad - btnSz, pad + S(2), cw - pad, pad + S(2) + btnSz }, 2, 0 });

        int gridTop = pad + hdrH + S(24);
        int cellW = (cw - pad * 2) / 7;
        int cellH = S(28);
        int firstDow = FirstDayOfWeek(viewYear, viewMonth);
        int days = DaysInMonth(viewYear, viewMonth);
        for (int d = 1; d <= days; ++d) {
            int slot = firstDow + (d - 1);
            int row = slot / 7;
            int col = slot % 7;
            int x = pad + col * cellW;
            int y = gridTop + row * cellH;
            hits.push_back({ { x + S(2), y + S(1), x + cellW - S(2), y + cellH - S(1) }, 3, d });
        }

        int footY = ch - pad - S(26);
        int gap = S(6);
        int pw = (cw - pad * 2 - gap * 2) / 3;
        for (int i = 0; i < 3; ++i) {
            int px = pad + i * (pw + gap);
            hits.push_back({ { px, footY, px + pw, footY + S(26) }, 4, i });
        }
    }

    void Paint(HDC hdc, int cw, int ch) {
        auto S = [&](int px) { return res.S(px); };
        float sf = res.Sf(1.0f);
        const auto& acc = GetSystemAccent();

        HDC memDc = CreateCompatibleDC(hdc);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, cw, ch);
        HGDIOBJ oldBmp = SelectObject(memDc, bmp);
        RECT rc{ 0, 0, cw, ch };
        FillRect(memDc, &rc, res.brSurface);
        SetBkMode(memDc, TRANSPARENT);

        {
            Gdiplus::Graphics g(memDc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
            g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);
            DrawRoundRectAA(g, rc, 8.0f * sf, ToGpColor(ThemePalette::BgSurface), ToGpColor(ThemePalette::BorderStrong), 1.0f);

            int pad = S(12);
            HGDIOBJ of = SelectObject(memDc, res.fontMedium);

            wchar_t monBuf[16];
            std::swprintf(monBuf, 16, L"%02d", viewMonth);
            std::wstring title = Localization::F2W("Calendar.MonthTitle", std::to_wstring(viewYear), monBuf);
            RECT titleRc{ pad + S(30), pad, cw - pad - S(30), pad + S(30) };
            SetTextColor(memDc, ThemePalette::TextPrimary);
            DrawTextW(memDc, title.c_str(), -1, &titleRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            bool isEn = (Localization::CurrentLanguage() == "en-US");
            static constexpr const wchar_t* WkZh[7] = { L"日", L"一", L"二", L"三", L"四", L"五", L"六" };
            static constexpr const wchar_t* WkEn[7] = { L"Su", L"Mo", L"Tu", L"We", L"Th", L"Fr", L"Sa" };
            int cellW = (cw - pad * 2) / 7;
            int wkY = pad + S(32);
            SelectObject(memDc, res.fontSmall);
            SetTextColor(memDc, ThemePalette::TextMuted);
            for (int c = 0; c < 7; ++c) {
                RECT wr{ pad + c * cellW, wkY, pad + (c + 1) * cellW, wkY + S(20) };
                DrawTextW(memDc, isEn ? WkEn[c] : WkZh[c], -1, &wr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            }

            int sepY = ch - pad - S(34);
            Gdiplus::Pen sepPen(ToGpColor(ThemePalette::Hairline), 1.0f);
            g.DrawLine(&sepPen, static_cast<float>(pad), static_cast<float>(sepY), static_cast<float>(cw - pad), static_cast<float>(sepY));

            static constexpr const char* PresetKeys[3] = { "Calendar.DaysAgo7", "Calendar.DaysAgo30", "Calendar.Today" };
            for (size_t i = 0; i < hits.size(); ++i) {
                const auto& h = hits[i];
                bool hover = (static_cast<int>(i) == hoveredIdx);
                if (h.kind == 1 || h.kind == 2) {
                    if (hover) DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(ThemePalette::BgHover), ToGpColor(ThemePalette::BorderSubtle), 1.0f);
                    float icSz = 12.0f * sf;
                    float ix = static_cast<float>(h.rect.left) + (static_cast<float>(h.rect.right - h.rect.left) - icSz) * 0.5f;
                    float iy = static_cast<float>(h.rect.top) + (static_cast<float>(h.rect.bottom - h.rect.top) - icSz) * 0.5f;
                    DrawVectorIcon(g, h.kind == 1 ? VectorIconId::ChevronLeft : VectorIconId::ChevronRight,
                        ix, iy, icSz, hover ? ThemePalette::TextPrimary : ThemePalette::TextSecondary, 1.55f * sf);
                } else if (h.kind == 3) {
                    bool isSel = (viewYear == selected.wYear && viewMonth == selected.wMonth && h.val == selected.wDay);
                    bool isToday = (viewYear == today.wYear && viewMonth == today.wMonth && h.val == today.wDay);
                    if (isSel) {
                        DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(acc.base), ToGpColor(acc.base, 0), 0.0f);
                    } else if (hover) {
                        DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(ThemePalette::BgHover), ToGpColor(ThemePalette::BorderSubtle), 1.0f);
                    } else if (isToday) {
                        DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(ThemePalette::BgSurfaceAlt), ToGpColor(ThemePalette::BorderStrong), 1.0f);
                    }
                    SelectObject(memDc, (isSel || isToday) ? res.fontHeader : res.fontSmall);
                    SetTextColor(memDc, isSel ? RGB(255, 255, 255) : ThemePalette::TextPrimary);
                    std::wstring ds = std::to_wstring(h.val);
                    DrawTextW(memDc, ds.c_str(), -1, const_cast<LPRECT>(&h.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                } else if (h.kind == 4) {
                    DrawRoundRectAA(g, h.rect, 5.0f * sf,
                        ToGpColor(hover ? ThemePalette::BgHover : ThemePalette::BgSurfaceAlt),
                        ToGpColor(hover ? ThemePalette::BorderStrong : ThemePalette::BorderSubtle), 1.0f);
                    SelectObject(memDc, res.fontSmall);
                    SetTextColor(memDc, hover ? ThemePalette::TextPrimary : ThemePalette::TextBody);
                    DrawTextW(memDc, Localization::TW(PresetKeys[h.val]).c_str(), -1, const_cast<LPRECT>(&h.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                }
            }
            SelectObject(memDc, of);
        }

        BitBlt(hdc, 0, 0, cw, ch, memDc, 0, 0, SRCCOPY);
        SelectObject(memDc, oldBmp);
        DeleteObject(bmp);
        DeleteDC(memDc);
    }
};

LRESULT CALLBACK CalendarPopupProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<CalendarPopupState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        st = static_cast<CalendarPopupState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        st->hwnd = hwnd;
        return TRUE;
    }
    if (!st) return DefWindowProcW(hwnd, msg, wParam, lParam);

    switch (msg) {
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc{};
            GetClientRect(hwnd, &rc);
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
            int found = -1;
            for (size_t i = 0; i < st->hits.size(); ++i) {
                if (PtInRect(&st->hits[i].rect, pt)) { found = static_cast<int>(i); break; }
            }
            if (found != st->hoveredIdx) {
                st->hoveredIdx = found;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        case WM_MOUSELEAVE:
            st->mouseTracking = false;
            if (st->hoveredIdx != -1) {
                st->hoveredIdx = -1;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_SETCURSOR:
            if (LOWORD(lParam) == HTCLIENT && st->hoveredIdx >= 0) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
            break;
        case WM_LBUTTONDOWN: {
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            for (const auto& h : st->hits) {
                if (!PtInRect(&h.rect, pt)) continue;
                if (h.kind == 1) {
                    if (--st->viewMonth < 1) { st->viewMonth = 12; --st->viewYear; }
                    RECT rc{}; GetClientRect(hwnd, &rc);
                    st->BuildHits(rc.right - rc.left, rc.bottom - rc.top);
                    InvalidateRect(hwnd, nullptr, FALSE);
                } else if (h.kind == 2) {
                    if (++st->viewMonth > 12) { st->viewMonth = 1; ++st->viewYear; }
                    RECT rc{}; GetClientRect(hwnd, &rc);
                    st->BuildHits(rc.right - rc.left, rc.bottom - rc.top);
                    InvalidateRect(hwnd, nullptr, FALSE);
                } else if (h.kind == 3) {
                    st->selected = {};
                    st->selected.wYear = static_cast<WORD>(st->viewYear);
                    st->selected.wMonth = static_cast<WORD>(st->viewMonth);
                    st->selected.wDay = static_cast<WORD>(h.val);
                    st->accepted = true;
                    st->done = true;
                } else if (h.kind == 4) {
                    int delta = (h.val == 0) ? -7 : ((h.val == 1) ? -30 : 0);
                    st->selected = LocalDateFromOffsetDays(delta);
                    st->accepted = true;
                    st->done = true;
                }
                return 0;
            }
            return 0;
        }
        case WM_KEYDOWN:
            if (wParam == VK_ESCAPE) { st->done = true; return 0; }
            break;
        case WM_ACTIVATE:
            if (LOWORD(wParam) == WA_INACTIVE) {
                st->done = true;
            }
            return 0;
        case WM_CLOSE:
            st->done = true;
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// =========================================================================
// DateRangePopup（主工具栏自定义日期范围选择浮层）
// =========================================================================
struct RangeHit {
    RECT rect{};
    int kind = 0; // 1=StartField, 2=EndField, 3=PrevMonth, 4=NextMonth, 5=Day(val=day), 6=Preset(0..3), 7=Cancel, 8=Apply
    int val = 0;
};

struct DateRangePopupState {
    UiResources res;
    HWND hwnd = nullptr;
    SYSTEMTIME startDate{};
    SYSTEMTIME endDate{};
    SYSTEMTIME today{};
    int activeField = 0; // 0=start, 1=end
    int viewYear = 2026;
    int viewMonth = 1;
    bool done = false;
    bool accepted = false;
    bool mouseTracking = false;
    int hoveredIdx = -1;
    std::vector<RangeHit> hits;

    RECT rcStartField{};
    RECT rcEndField{};
    RECT rcCalHdr{};
    int gridTop = 0;
    int presetY = 0;
    int footY = 0;

    void BuildHits(int cw, int ch) {
        auto S = [&](int px) { return res.S(px); };
        hits.clear();
        int pad = S(14);
        int innerW = cw - pad * 2;

        // 顶部起止日期双字段框
        int fieldTop = S(34);
        int fieldH = S(42);
        int midGap = S(22);
        int fieldW = (innerW - midGap) / 2;
        rcStartField = { pad, fieldTop, pad + fieldW, fieldTop + fieldH };
        rcEndField   = { cw - pad - fieldW, fieldTop, cw - pad, fieldTop + fieldH };
        hits.push_back({ rcStartField, 1, 0 });
        hits.push_back({ rcEndField,   2, 1 });

        // 月份导航行
        int hdrTop = rcStartField.bottom + S(12);
        int hdrH = S(28);
        rcCalHdr = { pad, hdrTop, cw - pad, hdrTop + hdrH };
        int navSz = S(26);
        hits.push_back({ { pad, hdrTop + S(1), pad + navSz, hdrTop + S(1) + navSz }, 3, 0 });
        hits.push_back({ { cw - pad - navSz, hdrTop + S(1), cw - pad, hdrTop + S(1) + navSz }, 4, 0 });

        // 星期 + 6x7 日期网格
        gridTop = rcCalHdr.bottom + S(24);
        int cellW = innerW / 7;
        int cellH = S(27);
        int firstDow = FirstDayOfWeek(viewYear, viewMonth);
        int days = DaysInMonth(viewYear, viewMonth);
        for (int d = 1; d <= days; ++d) {
            int slot = firstDow + (d - 1);
            int row = slot / 7;
            int col = slot % 7;
            int x = pad + col * cellW;
            int y = gridTop + row * cellH;
            hits.push_back({ { x + S(1), y + S(1), x + cellW - S(1), y + cellH - S(1) }, 5, d });
        }

        // 快捷预设行（今日 / 近 7 天 / 近 30 天 / 本月）
        presetY = ch - pad - S(68);
        int pGap = S(6);
        int pw = (innerW - pGap * 3) / 4;
        for (int i = 0; i < 4; ++i) {
            int px = pad + i * (pw + pGap);
            int ex = (i == 3) ? (cw - pad) : (px + pw);
            hits.push_back({ { px, presetY, ex, presetY + S(26) }, 6, i });
        }

        // 底部取消 / 应用按钮
        footY = ch - pad - S(30);
        int applyW = S(76);
        int cancelW = S(68);
        hits.push_back({ { cw - pad - applyW - S(8) - cancelW, footY, cw - pad - applyW - S(8), footY + S(30) }, 7, 0 });
        hits.push_back({ { cw - pad - applyW, footY, cw - pad, footY + S(30) }, 8, 0 });
    }

    void Paint(HDC hdc, int cw, int ch) {
        auto S = [&](int px) { return res.S(px); };
        float sf = res.Sf(1.0f);
        const auto& acc = GetSystemAccent();

        HDC memDc = CreateCompatibleDC(hdc);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, cw, ch);
        HGDIOBJ oldBmp = SelectObject(memDc, bmp);
        RECT rc{ 0, 0, cw, ch };
        FillRect(memDc, &rc, res.brSurface);
        SetBkMode(memDc, TRANSPARENT);

        {
            Gdiplus::Graphics g(memDc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
            g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);

            DrawRoundRectAA(g, rc, 8.0f * sf, ToGpColor(ThemePalette::BgSurface), ToGpColor(ThemePalette::BorderStrong), 1.0f);

            int pad = S(14);
            HGDIOBJ of = SelectObject(memDc, res.fontHeader);

            // 浮层标题
            RECT tRc{ pad, S(10), cw - pad, S(28) };
            SetTextColor(memDc, ThemePalette::TextPrimary);
            DrawTextW(memDc, Localization::TW("RangePopup.Title").c_str(), -1, &tRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            // 起止字段卡片
            auto drawField = [&](const RECT& fRc, const char* lblKey, const SYSTEMTIME& dt, bool active, bool hover) {
                COLORREF border = active ? acc.base : (hover ? ThemePalette::TextSecondary : ThemePalette::BorderStrong);
                COLORREF fill = active ? ThemePalette::BgSurface : (hover ? ThemePalette::BgHover : ThemePalette::BgSurfaceAlt);
                DrawRoundRectAA(g, fRc, 6.0f * sf, ToGpColor(fill), ToGpColor(border), active ? 1.5f : 1.0f);

                RECT lRc{ fRc.left + S(10), fRc.top + S(3), fRc.right - S(8), fRc.top + S(18) };
                SelectObject(memDc, res.fontBadge);
                SetTextColor(memDc, ThemePalette::TextSecondary);
                DrawTextW(memDc, Localization::TW(lblKey).c_str(), -1, &lRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

                RECT vRc{ fRc.left + S(10), fRc.top + S(18), fRc.right - S(8), fRc.bottom - S(3) };
                SelectObject(memDc, res.fontMedium);
                SetTextColor(memDc, ThemePalette::TextPrimary);
                std::wstring ds = FormatIsoDateW(dt);
                DrawTextW(memDc, ds.c_str(), -1, &vRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            };

            bool startHover = (hoveredIdx >= 0 && hoveredIdx < static_cast<int>(hits.size()) && hits[static_cast<size_t>(hoveredIdx)].kind == 1);
            bool endHover   = (hoveredIdx >= 0 && hoveredIdx < static_cast<int>(hits.size()) && hits[static_cast<size_t>(hoveredIdx)].kind == 2);
            drawField(rcStartField, "RangePopup.Start", startDate, activeField == 0, startHover);
            drawField(rcEndField,   "RangePopup.End",   endDate,   activeField == 1, endHover);

            RECT dashRc{ rcStartField.right, rcStartField.top, rcEndField.left, rcStartField.bottom };
            SelectObject(memDc, res.fontSmall);
            SetTextColor(memDc, ThemePalette::TextMuted);
            DrawTextW(memDc, L"—", -1, &dashRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            // 月份标题
            wchar_t monBuf[16];
            std::swprintf(monBuf, 16, L"%02d", viewMonth);
            std::wstring mTitle = Localization::F2W("Calendar.MonthTitle", std::to_wstring(viewYear), monBuf);
            RECT mRc{ rcCalHdr.left + S(30), rcCalHdr.top, rcCalHdr.right - S(30), rcCalHdr.bottom };
            SelectObject(memDc, res.fontMedium);
            SetTextColor(memDc, ThemePalette::TextPrimary);
            DrawTextW(memDc, mTitle.c_str(), -1, &mRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            // 星期标题
            bool isEn = (Localization::CurrentLanguage() == "en-US");
            static constexpr const wchar_t* WkZh[7] = { L"日", L"一", L"二", L"三", L"四", L"五", L"六" };
            static constexpr const wchar_t* WkEn[7] = { L"Su", L"Mo", L"Tu", L"We", L"Th", L"Fr", L"Sa" };
            int cellW = (cw - pad * 2) / 7;
            int wkY = rcCalHdr.bottom + S(2);
            SelectObject(memDc, res.fontSmall);
            SetTextColor(memDc, ThemePalette::TextMuted);
            for (int c = 0; c < 7; ++c) {
                RECT wr{ pad + c * cellW, wkY, pad + (c + 1) * cellW, wkY + S(20) };
                DrawTextW(memDc, isEn ? WkEn[c] : WkZh[c], -1, &wr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            }

            // 分割线
            Gdiplus::Pen sepPen(ToGpColor(ThemePalette::Hairline), 1.0f);
            float sep1Y = static_cast<float>(presetY - S(8));
            g.DrawLine(&sepPen, static_cast<float>(pad), sep1Y, static_cast<float>(cw - pad), sep1Y);

            static constexpr const char* PresetKeys[4] = {
                "Calendar.Today", "Calendar.Last7Days", "Calendar.Last30Days", "Calendar.ThisMonth"
            };

            for (size_t i = 0; i < hits.size(); ++i) {
                const auto& h = hits[i];
                bool hover = (static_cast<int>(i) == hoveredIdx);
                if (h.kind == 3 || h.kind == 4) {
                    if (hover) DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(ThemePalette::BgHover), ToGpColor(ThemePalette::BorderSubtle), 1.0f);
                    float icSz = 12.0f * sf;
                    float ix = static_cast<float>(h.rect.left) + (static_cast<float>(h.rect.right - h.rect.left) - icSz) * 0.5f;
                    float iy = static_cast<float>(h.rect.top) + (static_cast<float>(h.rect.bottom - h.rect.top) - icSz) * 0.5f;
                    DrawVectorIcon(g, h.kind == 3 ? VectorIconId::ChevronLeft : VectorIconId::ChevronRight,
                        ix, iy, icSz, hover ? ThemePalette::TextPrimary : ThemePalette::TextSecondary, 1.55f * sf);
                } else if (h.kind == 5) {
                    SYSTEMTIME cur{};
                    cur.wYear = static_cast<WORD>(viewYear);
                    cur.wMonth = static_cast<WORD>(viewMonth);
                    cur.wDay = static_cast<WORD>(h.val);
                    bool isStart = (CompareLocalDate(cur, startDate) == 0);
                    bool isEnd   = (CompareLocalDate(cur, endDate) == 0);
                    bool inRange = (CompareLocalDate(cur, startDate) > 0 && CompareLocalDate(cur, endDate) < 0);
                    bool isToday = (CompareLocalDate(cur, today) == 0);

                    if (isStart || isEnd) {
                        DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(acc.base), ToGpColor(acc.base, 0), 0.0f);
                    } else if (inRange) {
                        DrawRoundRectAA(g, h.rect, 4.0f * sf, ToGpColor(hover ? ThemePalette::BgDockTrack : acc.soft), ToGpColor(acc.soft, 0), 0.0f);
                    } else if (hover) {
                        DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(ThemePalette::BgHover), ToGpColor(ThemePalette::BorderSubtle), 1.0f);
                    } else if (isToday) {
                        DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(ThemePalette::BgSurfaceAlt), ToGpColor(ThemePalette::BorderStrong), 1.0f);
                    }

                    SelectObject(memDc, (isStart || isEnd || isToday) ? res.fontHeader : res.fontSmall);
                    SetTextColor(memDc, (isStart || isEnd) ? RGB(255, 255, 255) : ThemePalette::TextPrimary);
                    std::wstring ds = std::to_wstring(h.val);
                    DrawTextW(memDc, ds.c_str(), -1, const_cast<LPRECT>(&h.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                } else if (h.kind == 6) {
                    DrawRoundRectAA(g, h.rect, 5.0f * sf,
                        ToGpColor(hover ? ThemePalette::BgHover : ThemePalette::BgSurfaceAlt),
                        ToGpColor(hover ? ThemePalette::BorderStrong : ThemePalette::BorderSubtle), 1.0f);
                    SelectObject(memDc, res.fontSmall);
                    SetTextColor(memDc, hover ? ThemePalette::TextPrimary : ThemePalette::TextBody);
                    DrawTextW(memDc, Localization::TW(PresetKeys[h.val]).c_str(), -1, const_cast<LPRECT>(&h.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                } else if (h.kind == 7) {
                    DrawRoundRectAA(g, h.rect, 6.0f * sf,
                        ToGpColor(hover ? ThemePalette::BgHover : ThemePalette::BgSurface),
                        ToGpColor(ThemePalette::BorderStrong), 1.0f);
                    SelectObject(memDc, res.fontRegular);
                    SetTextColor(memDc, ThemePalette::TextPrimary);
                    DrawTextW(memDc, Localization::TW("RangePopup.Cancel").c_str(), -1, const_cast<LPRECT>(&h.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                } else if (h.kind == 8) {
                    DrawRoundRectAA(g, h.rect, 6.0f * sf,
                        ToGpColor(hover ? acc.hover : acc.base),
                        ToGpColor(acc.base, 0), 0.0f);
                    SelectObject(memDc, res.fontRegular);
                    SetTextColor(memDc, RGB(255, 255, 255));
                    DrawTextW(memDc, Localization::TW("RangePopup.Apply").c_str(), -1, const_cast<LPRECT>(&h.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                }
            }

            SelectObject(memDc, of);
        }

        BitBlt(hdc, 0, 0, cw, ch, memDc, 0, 0, SRCCOPY);
        SelectObject(memDc, oldBmp);
        DeleteObject(bmp);
        DeleteDC(memDc);
    }
};

LRESULT CALLBACK DateRangePopupProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<DateRangePopupState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        st = static_cast<DateRangePopupState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        st->hwnd = hwnd;
        return TRUE;
    }
    if (!st) return DefWindowProcW(hwnd, msg, wParam, lParam);

    switch (msg) {
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc{};
            GetClientRect(hwnd, &rc);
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
            int found = -1;
            for (size_t i = 0; i < st->hits.size(); ++i) {
                if (PtInRect(&st->hits[i].rect, pt)) { found = static_cast<int>(i); break; }
            }
            if (found != st->hoveredIdx) {
                st->hoveredIdx = found;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        case WM_MOUSELEAVE:
            st->mouseTracking = false;
            if (st->hoveredIdx != -1) {
                st->hoveredIdx = -1;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_SETCURSOR:
            if (LOWORD(lParam) == HTCLIENT && st->hoveredIdx >= 0) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
            break;
        case WM_LBUTTONDOWN: {
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            for (const auto& h : st->hits) {
                if (!PtInRect(&h.rect, pt)) continue;
                if (h.kind == 1) {
                    st->activeField = 0;
                    st->viewYear = st->startDate.wYear;
                    st->viewMonth = st->startDate.wMonth;
                    RECT rc{}; GetClientRect(hwnd, &rc);
                    st->BuildHits(rc.right - rc.left, rc.bottom - rc.top);
                    InvalidateRect(hwnd, nullptr, FALSE);
                } else if (h.kind == 2) {
                    st->activeField = 1;
                    st->viewYear = st->endDate.wYear;
                    st->viewMonth = st->endDate.wMonth;
                    RECT rc{}; GetClientRect(hwnd, &rc);
                    st->BuildHits(rc.right - rc.left, rc.bottom - rc.top);
                    InvalidateRect(hwnd, nullptr, FALSE);
                } else if (h.kind == 3) {
                    if (--st->viewMonth < 1) { st->viewMonth = 12; --st->viewYear; }
                    RECT rc{}; GetClientRect(hwnd, &rc);
                    st->BuildHits(rc.right - rc.left, rc.bottom - rc.top);
                    InvalidateRect(hwnd, nullptr, FALSE);
                } else if (h.kind == 4) {
                    if (++st->viewMonth > 12) { st->viewMonth = 1; ++st->viewYear; }
                    RECT rc{}; GetClientRect(hwnd, &rc);
                    st->BuildHits(rc.right - rc.left, rc.bottom - rc.top);
                    InvalidateRect(hwnd, nullptr, FALSE);
                } else if (h.kind == 5) {
                    SYSTEMTIME picked{};
                    picked.wYear = static_cast<WORD>(st->viewYear);
                    picked.wMonth = static_cast<WORD>(st->viewMonth);
                    picked.wDay = static_cast<WORD>(h.val);
                    if (st->activeField == 0) {
                        st->startDate = picked;
                        if (CompareLocalDate(st->startDate, st->endDate) > 0) {
                            st->endDate = picked;
                        }
                        st->activeField = 1;
                    } else {
                        if (CompareLocalDate(picked, st->startDate) < 0) {
                            st->startDate = picked;
                        } else {
                            st->endDate = picked;
                            st->activeField = 0;
                        }
                    }
                    InvalidateRect(hwnd, nullptr, FALSE);
                } else if (h.kind == 6) {
                    SYSTEMTIME td = LocalDateFromOffsetDays(0);
                    if (h.val == 0) {
                        st->startDate = td;
                        st->endDate = td;
                    } else if (h.val == 1) {
                        st->startDate = LocalDateFromOffsetDays(-6);
                        st->endDate = td;
                    } else if (h.val == 2) {
                        st->startDate = LocalDateFromOffsetDays(-29);
                        st->endDate = td;
                    } else {
                        st->startDate = td;
                        st->startDate.wDay = 1;
                        st->endDate = td;
                    }
                    st->viewYear = st->endDate.wYear;
                    st->viewMonth = st->endDate.wMonth;
                    RECT rc{}; GetClientRect(hwnd, &rc);
                    st->BuildHits(rc.right - rc.left, rc.bottom - rc.top);
                    InvalidateRect(hwnd, nullptr, FALSE);
                } else if (h.kind == 7) {
                    st->done = true;
                } else if (h.kind == 8) {
                    if (CompareLocalDate(st->startDate, st->endDate) > 0) {
                        std::swap(st->startDate, st->endDate);
                    }
                    st->accepted = true;
                    st->done = true;
                }
                return 0;
            }
            return 0;
        }
        case WM_KEYDOWN:
            if (wParam == VK_ESCAPE) { st->done = true; return 0; }
            if (wParam == VK_RETURN) {
                if (CompareLocalDate(st->startDate, st->endDate) > 0) {
                    std::swap(st->startDate, st->endDate);
                }
                st->accepted = true;
                st->done = true;
                return 0;
            }
            break;
        case WM_ACTIVATE:
            if (LOWORD(wParam) == WA_INACTIVE) {
                st->done = true;
            }
            return 0;
        case WM_CLOSE:
            st->done = true;
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

void ShowRuleBuilderDialog(
    HINSTANCE hInst,
    HWND owner,
    const RuleCandidateContext& ctx,
    const std::string& preferredDimension) {
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = &RuleDlgProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP_ICON));
        wc.hbrBackground = nullptr;
        wc.lpszClassName = L"TrafficLensRuleBuilderDlg";
        RegisterClassExW(&wc);
        reg = true;
    }

    RuleDlgState st;
    st.ctx = ctx;
    st.preferredDim = preferredDimension;
    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    st.res.Init(dpi);
    auto S = [&](int px) { return st.res.S(px); };

    bool hasChips = (ProxyRuleGenerator::IsUsableValue(ctx.host) && !CompiledWatchRule::IsValidIpAddress(ctx.host)) ||
                    ProxyRuleGenerator::IsUsableValue(ctx.process) ||
                    ProxyRuleGenerator::IsUsableValue(ctx.destIp) ||
                    ctx.destPort > 0;

    int clientW = S(540);
    int clientH = S(hasChips ? 356 : 316);
    constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
    SIZE wndSz = CalcWindowSizeForClient(clientW, clientH, style, exStyle, dpi);

    HWND dlg = CreateWindowExW(
        exStyle,
        L"TrafficLensRuleBuilderDlg",
        Localization::TW("RuleDlg.Title").c_str(),
        style,
        0, 0, wndSz.cx, wndSz.cy,
        owner, nullptr, hInst, &st);
    if (!dlg) return;

    ApplyNativeWindowFrame(dlg, ThemePalette::BgCanvas);

    auto mkCtrl = [&](const wchar_t* cls, const wchar_t* txt, DWORD cStyle, DWORD cExStyle, int x, int y, int w, int h, int id, HFONT font = nullptr) {
        HWND c = CreateWindowExW(cExStyle, cls, txt, cStyle | WS_CHILD | WS_VISIBLE, x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(font ? font : st.res.fontRegular), TRUE);
        if ((cStyle & BS_OWNERDRAW) != 0) InstallModernButtonSubclass(c);
        return c;
    };

    int pad = S(20);
    int y = S(16);
    int chipX = pad;
    if (ProxyRuleGenerator::IsUsableValue(ctx.host) && !CompiledWatchRule::IsValidIpAddress(ctx.host)) {
        st.chipHost = mkCtrl(L"BUTTON", Localization::TW("RuleDlg.ChipHost").c_str(), BS_OWNERDRAW, 0, chipX, y, S(78), S(28), IDC_R_CHIP_HOST);
        chipX += S(86);
    }
    if (ProxyRuleGenerator::IsUsableValue(ctx.process)) {
        st.chipProc = mkCtrl(L"BUTTON", Localization::TW("RuleDlg.ChipProcess").c_str(), BS_OWNERDRAW, 0, chipX, y, S(78), S(28), IDC_R_CHIP_PROC);
        chipX += S(86);
    }
    if (ProxyRuleGenerator::IsUsableValue(ctx.destIp)) {
        st.chipIp = mkCtrl(L"BUTTON", Localization::TW("RuleDlg.ChipIp").c_str(), BS_OWNERDRAW, 0, chipX, y, S(70), S(28), IDC_R_CHIP_IP);
        chipX += S(78);
    }
    if (ctx.destPort > 0) {
        st.chipPort = mkCtrl(L"BUTTON", Localization::TW("RuleDlg.ChipPort").c_str(), BS_OWNERDRAW, 0, chipX, y, S(70), S(28), IDC_R_CHIP_PORT);
    }
    if (hasChips) y += S(40);

    int lblW = S(96);
    int ctrlX = pad + lblW + S(8);
    int ctrlW = clientW - ctrlX - pad;
    int rowH = S(34);

    mkCtrl(L"STATIC", Localization::TW("RuleDlg.Kernel").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(24), 0);
    st.cmbKernel = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, 0, ctrlX, y, ctrlW, S(160), IDC_R_KERNEL);
    SendMessageW(st.cmbKernel, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Clash / Mihomo (YAML)"));
    SendMessageW(st.cmbKernel, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"sing-box (JSON)"));
    SendMessageW(st.cmbKernel, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Surge / Loon"));
    SendMessageW(st.cmbKernel, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"V2Ray / Xray (JSON)"));
    SendMessageW(st.cmbKernel, CB_SETCURSEL, 0, 0);
    y += rowH;

    mkCtrl(L"STATIC", Localization::TW("RuleDlg.MatchType").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(24), 0);
    st.cmbMatch = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, 0, ctrlX, y, ctrlW, S(200), IDC_R_MATCH);
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"DOMAIN-SUFFIX"));
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"DOMAIN"));
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"DOMAIN-KEYWORD"));
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"PROCESS-NAME"));
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"IP-CIDR"));
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"DST-PORT"));
    y += rowH;

    mkCtrl(L"STATIC", Localization::TW("RuleDlg.Value").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(24), 0);
    st.edtValue = mkCtrl(L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE, ctrlX, y, ctrlW, S(26), IDC_R_VALUE);
    y += rowH;

    mkCtrl(L"STATIC", Localization::TW("RuleDlg.Target").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(24), 0);
    st.cmbTarget = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWN | CBS_AUTOHSCROLL | WS_TABSTOP, 0, ctrlX, y, ctrlW, S(160), IDC_R_TARGET);
    y += rowH + S(4);

    mkCtrl(L"STATIC", Localization::TW("RuleDlg.Preview").c_str(), SS_LEFT, 0, pad, y, ctrlW, S(20), 0, st.res.fontMedium);
    y += S(22);
    st.edtPreview = mkCtrl(L"EDIT", L"", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL, WS_EX_CLIENTEDGE, pad, y, clientW - pad * 2, S(68), IDC_R_PREVIEW, st.res.fontMono);
    y += S(80);

    st.lblStatus = mkCtrl(L"STATIC", L"", SS_LEFT | SS_CENTERIMAGE, 0, pad, y, S(240), S(32), 0);
    st.btnCopy = mkCtrl(L"BUTTON", Localization::TW("RuleDlg.Copy").c_str(), BS_OWNERDRAW | WS_TABSTOP, 0, clientW - pad - S(190), y, S(98), S(32), IDC_R_COPY);
    st.btnClose = mkCtrl(L"BUTTON", Localization::TW("RuleDlg.Close").c_str(), BS_OWNERDRAW | WS_TABSTOP, 0, clientW - pad - S(82), y, S(82), S(32), IDC_R_CLOSE);

    auto [defKind, defVal] = ProxyRuleGenerator::InferDefaultRule(ctx, preferredDimension);
    SendMessageW(st.cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(defKind), 0);
    SetWindowTextW(st.edtValue, Utf8ToWide(defVal).c_str());
    st.PopulateTargets();
    st.UpdatePreview();

    CenterDialogOnOwner(dlg, owner, wndSz.cx, wndSz.cy);
    RunModalLoop(owner, dlg, st.done);
}

bool ShowWatchRuleDialog(
    HINSTANCE hInst,
    HWND owner,
    const WatchRule& initialRule,
    WatchRule& outRule) {
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = &WatchDlgProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP_ICON));
        wc.hbrBackground = nullptr;
        wc.lpszClassName = L"TrafficLensWatchRuleDlg";
        RegisterClassExW(&wc);
        reg = true;
    }

    WatchDlgState st;
    st.result = initialRule;
    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    st.res.Init(dpi);
    auto S = [&](int px) { return st.res.S(px); };

    int clientW = S(464);
    int clientH = S(322);
    constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
    SIZE wndSz = CalcWindowSizeForClient(clientW, clientH, style, exStyle, dpi);

    HWND dlg = CreateWindowExW(
        exStyle,
        L"TrafficLensWatchRuleDlg",
        Localization::TW("WatchDlg.Title").c_str(),
        style,
        0, 0, wndSz.cx, wndSz.cy,
        owner, nullptr, hInst, &st);
    if (!dlg) return false;

    ApplyNativeWindowFrame(dlg, ThemePalette::BgCanvas);

    auto mkCtrl = [&](const wchar_t* cls, const wchar_t* txt, DWORD cStyle, DWORD cExStyle, int x, int y, int w, int h, int id) {
        HWND c = CreateWindowExW(cExStyle, cls, txt, cStyle | WS_CHILD | WS_VISIBLE, x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(st.res.fontRegular), TRUE);
        if ((cStyle & BS_OWNERDRAW) != 0) InstallModernButtonSubclass(c);
        return c;
    };

    int pad = S(20);
    int lblW = S(116);
    int ctrlX = pad + lblW + S(8);
    int ctrlW = clientW - ctrlX - pad;
    int y = S(18);
    int rowH = S(36);

    mkCtrl(L"STATIC", Localization::TW("WatchDlg.Name").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(24), 0);
    st.edtName = mkCtrl(L"EDIT", Utf8ToWide(initialRule.name).c_str(), ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE, ctrlX, y, ctrlW, S(26), IDC_W_NAME);
    y += rowH;

    mkCtrl(L"STATIC", Localization::TW("WatchDlg.Ip").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(24), 0);
    st.edtIp = mkCtrl(L"EDIT", Utf8ToWide(initialRule.ipOrCidr).c_str(), ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE, ctrlX, y, ctrlW, S(26), IDC_W_IP);
    y += rowH;

    mkCtrl(L"STATIC", Localization::TW("WatchDlg.Port").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(24), 0);
    st.edtPort = mkCtrl(L"EDIT", Utf8ToWide(initialRule.portSpec).c_str(), ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE, ctrlX, y, ctrlW, S(26), IDC_W_PORT);
    y += rowH;

    mkCtrl(L"STATIC", Localization::TW("WatchDlg.Protocol").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(24), 0);
    st.cmbProto = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, 0, ctrlX, y, S(130), S(120), IDC_W_PROTO);
    SendMessageW(st.cmbProto, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"ALL"));
    SendMessageW(st.cmbProto, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"TCP"));
    SendMessageW(st.cmbProto, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"UDP"));
    int pSel = EqualsIgnoreCase(initialRule.protocol, "TCP") ? 1 : (EqualsIgnoreCase(initialRule.protocol, "UDP") ? 2 : 0);
    SendMessageW(st.cmbProto, CB_SETCURSEL, pSel, 0);
    y += rowH;

    mkCtrl(L"STATIC", Localization::TW("WatchDlg.Process").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(24), 0);
    st.edtProc = mkCtrl(L"EDIT", Utf8ToWide(initialRule.processFilter).c_str(), ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE, ctrlX, y, ctrlW, S(26), IDC_W_PROC);
    y += rowH;

    mkCtrl(L"STATIC", Localization::TW("WatchDlg.Host").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(24), 0);
    st.edtHost = mkCtrl(L"EDIT", Utf8ToWide(initialRule.hostFilter).c_str(), ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE, ctrlX, y, ctrlW, S(26), IDC_W_HOST);
    y += rowH;

    st.chkEnabled = mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Enabled").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, 0, ctrlX, y, S(160), S(24), IDC_W_ENABLED);
    SendMessageW(st.chkEnabled, BM_SETCHECK, initialRule.enabled ? BST_CHECKED : BST_UNCHECKED, 0);
    y += S(38);

    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Cancel").c_str(), BS_OWNERDRAW | WS_TABSTOP, 0, clientW - pad - S(180), y, S(84), S(32), IDC_W_CANCEL);
    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Save").c_str(), BS_OWNERDRAW | WS_TABSTOP, 0, clientW - pad - S(86), y, S(86), S(32), IDC_W_SAVE);

    CenterDialogOnOwner(dlg, owner, wndSz.cx, wndSz.cy);
    RunModalLoop(owner, dlg, st.done);

    if (st.accepted) {
        outRule = std::move(st.result);
        return true;
    }
    return false;
}

bool ShowExportCsvDialog(
    HINSTANCE hInst,
    HWND owner,
    ProbeMode probeMode,
    const ExportCsvOptions& initial,
    ExportCsvOptions& outOptions) {
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = &ExportDlgProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP_ICON));
        wc.hbrBackground = nullptr;
        wc.lpszClassName = L"TrafficLensExportCsvDlg";
        RegisterClassExW(&wc);
        reg = true;
    }

    ExportDlgState st;
    st.hInst = hInst;
    st.probeMode = probeMode;
    st.opts = initial;
    auto scopes = st.AvailableScopes();
    if (std::find(scopes.begin(), scopes.end(), st.opts.scope) == scopes.end()) {
        st.opts.scope = "ALL";
    }
    st.opts.range.preset = std::clamp(st.opts.range.preset, 0, 4);
    st.opts.range.EnsureValidCustomDates();

    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    st.res.Init(dpi);
    auto S = [&](int px) { return st.res.S(px); };

    constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
    SIZE wndSz = CalcWindowSizeForClient(st.DesiredClientWidth(), st.DesiredClientHeight(), style, exStyle, dpi);

    HWND dlg = CreateWindowExW(
        exStyle,
        L"TrafficLensExportCsvDlg",
        Localization::TW("ExportDlg.Title").c_str(),
        style,
        0, 0, wndSz.cx, wndSz.cy,
        owner, nullptr, hInst, &st);
    if (!dlg) return false;

    ApplyNativeWindowFrame(dlg, ThemePalette::BgCanvas);

    st.btnCancel = CreateWindowExW(0, L"BUTTON", Localization::TW("ExportDlg.Cancel").c_str(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0, 0, S(88), S(34), dlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_EXP_CANCEL)), hInst, nullptr);
    st.btnExport = CreateWindowExW(0, L"BUTTON", Localization::TW("ExportDlg.Confirm").c_str(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0, 0, S(156), S(34), dlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_EXP_CONFIRM)), hInst, nullptr);
    SendMessageW(st.btnCancel, WM_SETFONT, reinterpret_cast<WPARAM>(st.res.fontRegular), TRUE);
    SendMessageW(st.btnExport, WM_SETFONT, reinterpret_cast<WPARAM>(st.res.fontRegular), TRUE);
    InstallModernButtonSubclass(st.btnCancel);
    InstallModernButtonSubclass(st.btnExport);

    RECT crc{};
    GetClientRect(dlg, &crc);
    st.BuildLayout(crc.right - crc.left, crc.bottom - crc.top);

    CenterDialogOnOwner(dlg, owner, wndSz.cx, wndSz.cy);
    RunModalLoop(owner, dlg, st.done);

    if (st.accepted) {
        outOptions = st.opts;
        return true;
    }
    return false;
}

bool ShowDatePickerPopup(
    HINSTANCE hInst,
    HWND owner,
    const RECT& anchorScreenRect,
    SYSTEMTIME& inOutDate) {
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = &CalendarPopupProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = nullptr;
        wc.style = CS_DROPSHADOW;
        wc.lpszClassName = L"TrafficLensDatePickerPopup";
        RegisterClassExW(&wc);
        reg = true;
    }

    CalendarPopupState st;
    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    st.res.Init(dpi);
    auto S = [&](int px) { return st.res.S(px); };

    st.today = LocalDateFromOffsetDays(0);
    st.selected = IsValidLocalDate(inOutDate) ? inOutDate : st.today;
    st.viewYear = st.selected.wYear;
    st.viewMonth = st.selected.wMonth;

    int popW = S(268);
    int popH = S(292);

    RECT wa = GetWorkAreaForRect(anchorScreenRect);
    int x = anchorScreenRect.left;
    int y = anchorScreenRect.bottom + S(4);
    if (y + popH > wa.bottom) y = anchorScreenRect.top - popH - S(4);
    if (x + popW > wa.right) x = wa.right - popW - S(8);
    if (x < wa.left) x = wa.left + S(8);
    if (y < wa.top) y = wa.top + S(8);

    HWND popup = CreateWindowExW(
        WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
        L"TrafficLensDatePickerPopup",
        L"",
        WS_POPUP | WS_CLIPCHILDREN,
        x, y, popW, popH,
        owner, nullptr, hInst, &st);
    if (!popup) return false;

    st.BuildHits(popW, popH);
    ShowWindow(popup, SW_SHOW);
    SetForegroundWindow(popup);
    UpdateWindow(popup);

    MSG msg{};
    while (!st.done && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (IsWindow(popup)) DestroyWindow(popup);

    if (st.accepted) {
        inOutDate = st.selected;
        return true;
    }
    return false;
}

bool ShowDateRangePopup(
    HINSTANCE hInst,
    HWND owner,
    const RECT& anchorScreenRect,
    SYSTEMTIME& inOutStart,
    SYSTEMTIME& inOutEnd) {
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = &DateRangePopupProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = nullptr;
        wc.style = CS_DROPSHADOW;
        wc.lpszClassName = L"TrafficLensDateRangePopup";
        RegisterClassExW(&wc);
        reg = true;
    }

    DateRangePopupState st;
    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    st.res.Init(dpi);
    auto S = [&](int px) { return st.res.S(px); };

    st.today = LocalDateFromOffsetDays(0);
    if (IsValidLocalDate(inOutStart) && IsValidLocalDate(inOutEnd)) {
        st.startDate = inOutStart;
        st.endDate = inOutEnd;
        if (CompareLocalDate(st.startDate, st.endDate) > 0) {
            std::swap(st.startDate, st.endDate);
        }
    } else {
        MakeDefaultCustomDateRange(st.startDate, st.endDate);
    }
    st.activeField = 0;
    st.viewYear = st.startDate.wYear;
    st.viewMonth = st.startDate.wMonth;

    int popW = S(296);
    int popH = S(404);

    RECT wa = GetWorkAreaForRect(anchorScreenRect);
    int x = anchorScreenRect.right - popW;
    int y = anchorScreenRect.bottom + S(4);
    if (y + popH > wa.bottom) y = anchorScreenRect.top - popH - S(4);
    if (x + popW > wa.right) x = wa.right - popW - S(8);
    if (x < wa.left) x = wa.left + S(8);
    if (y < wa.top) y = wa.top + S(8);

    HWND popup = CreateWindowExW(
        WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
        L"TrafficLensDateRangePopup",
        L"",
        WS_POPUP | WS_CLIPCHILDREN,
        x, y, popW, popH,
        owner, nullptr, hInst, &st);
    if (!popup) return false;

    st.BuildHits(popW, popH);
    ShowWindow(popup, SW_SHOW);
    SetForegroundWindow(popup);
    UpdateWindow(popup);

    MSG msg{};
    while (!st.done && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (IsWindow(popup)) DestroyWindow(popup);

    if (st.accepted) {
        inOutStart = st.startDate;
        inOutEnd = st.endDate;
        return true;
    }
    return false;
}

} // namespace tl
