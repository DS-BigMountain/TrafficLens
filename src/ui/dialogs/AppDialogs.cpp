#include "AppDialogs.h"
#include "../Theme.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include "../widgets/CalendarPopup.h"
#include "../../probes/WatchRuleMatcher.h"
#include "../../services/Localization.h"
#include "../../../res/resource.h"
#include <commctrl.h>
#include <commdlg.h>
#include <shobjidl.h>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <vector>

namespace tl {

namespace {

std::wstring GetCtrlTextW(HWND hwnd) {
    int len = GetWindowTextLengthW(hwnd);
    if (len <= 0) return {};
    std::wstring buf(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(hwnd, buf.data(), len + 1);
    buf.resize(static_cast<size_t>(len));
    return buf;
}

RECT GetWorkAreaForWnd(HWND refWnd) {
    RECT wa{};
    HMONITOR hMon = refWnd && IsWindow(refWnd)
        ? MonitorFromWindow(refWnd, MONITOR_DEFAULTTONEAREST)
        : MonitorFromPoint(POINT{ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (hMon && GetMonitorInfoW(hMon, &mi)) wa = mi.rcWork;
    else SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    return wa;
}

SIZE CalcWndSizeForClient(int clientW, int clientH, DWORD style, DWORD exStyle, UINT dpi) {
    RECT adj{ 0, 0, clientW, clientH };
    if (!AdjustWindowRectExForDpi(&adj, style, FALSE, exStyle, dpi ? dpi : 96)) {
        AdjustWindowRectEx(&adj, style, FALSE, exStyle);
    }
    return { adj.right - adj.left, adj.bottom - adj.top };
}

void CenterDlgOnOwner(HWND dlg, HWND owner, int w, int h) {
    RECT wa = GetWorkAreaForWnd(owner);
    RECT rcOwner = wa;
    if (owner && IsWindow(owner)) GetWindowRect(owner, &rcOwner);
    int x = rcOwner.left + ((rcOwner.right - rcOwner.left) - w) / 2;
    int y = rcOwner.top + ((rcOwner.bottom - rcOwner.top) - h) / 2;
    x = std::clamp<int>(x, wa.left, std::max<int>(wa.left, wa.right - w));
    y = std::clamp<int>(y, wa.top, std::max<int>(wa.top, wa.bottom - h));
    SetWindowPos(dlg, nullptr, x, y, w, h, SWP_NOZORDER);
}

void RunModal(HWND owner, HWND dlg, bool& doneFlag) {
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

// =========================================================================
// 1. RuleBuilderDialog（支持真实策略组、根域名提取、PROCESS-PATH 与深浅主题）
// =========================================================================
struct RuleDlgState {
    RuleCandidateContext ctx;
    std::string rootDomain;
    std::vector<std::string> liveGroups;
    int preferredKernel = 0;
    UiResources res;
    bool done = false;

    HWND hwnd = nullptr;
    HWND cmbKernel = nullptr, cmbMatch = nullptr, edtValue = nullptr, cmbTarget = nullptr, edtPreview = nullptr, lblStatus = nullptr;

    void PopulateTargets() {
        int kIdx = static_cast<int>(SendMessageW(cmbKernel, CB_GETCURSEL, 0, 0));
        if (kIdx < 0) kIdx = 0;
        preferredKernel = kIdx;
        auto presets = ProxyRuleGenerator::GetPresetTargets(static_cast<ProxyKernelType>(kIdx));
        std::wstring prev = GetCtrlTextW(cmbTarget);
        SendMessageW(cmbTarget, CB_RESETCONTENT, 0, 0);

        std::set<std::string> added;
        for (const auto& p : presets) {
            if (added.insert(p).second) {
                SendMessageW(cmbTarget, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Utf8ToWide(p).c_str()));
            }
        }
        if (kIdx == 0 || kIdx == 2) {
            for (const auto& g : liveGroups) {
                if (added.insert(g).second) {
                    SendMessageW(cmbTarget, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Utf8ToWide(g).c_str()));
                }
            }
        }
        if (!prev.empty()) SetWindowTextW(cmbTarget, prev.c_str());
        else SendMessageW(cmbTarget, CB_SETCURSEL, 0, 0);
    }

    void UpdatePreview() {
        int kIdx = static_cast<int>(SendMessageW(cmbKernel, CB_GETCURSEL, 0, 0));
        int mIdx = static_cast<int>(SendMessageW(cmbMatch, CB_GETCURSEL, 0, 0));
        if (kIdx < 0) kIdx = 0;
        if (mIdx < 0) mIdx = 0;
        preferredKernel = kIdx;
        std::string val = WideToUtf8(GetCtrlTextW(edtValue));
        std::string target = WideToUtf8(GetCtrlTextW(cmbTarget));
        std::string rule = ProxyRuleGenerator::Generate(
            static_cast<ProxyKernelType>(kIdx),
            static_cast<RuleMatchKind>(mIdx),
            val,
            target);
        SetWindowTextW(edtPreview, Utf8ToWide(rule).c_str());
    }
};

constexpr int IDC_R_CHIP_ROOT = 2100;
constexpr int IDC_R_CHIP_HOST = 2101;
constexpr int IDC_R_CHIP_PROC = 2102;
constexpr int IDC_R_CHIP_IP   = 2103;
constexpr int IDC_R_CHIP_PORT = 2104;
constexpr int IDC_R_CHIP_SRCIP = 2112;
constexpr int IDC_R_CHIP_INPORT = 2113;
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
    const auto& th = ThemeManager::Colors();

    switch (msg) {
        case WM_DRAWITEM: {
            auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lParam);
            ModernButtonKind kind = (dis->CtlID == IDC_R_COPY) ? ModernButtonKind::Primary : ModernButtonKind::Secondary;
            DrawModernButtonGdiPlus(dis, kind, VectorIconId::None, st->res.fontRegular, th.bgCanvas, st->res.dpi);
            return TRUE;
        }
        case WM_ERASEBKGND: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            RECT rc{}; GetClientRect(hwnd, &rc);
            FillRect(hdc, &rc, st->res.brCanvas);
            return 1;
        }
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            SetBkColor(hdc, th.bgSurface);
            SetTextColor(hdc, th.textPrimary);
            return reinterpret_cast<LRESULT>(st->res.brSurface);
        }
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLORDLG: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            HWND ctrl = reinterpret_cast<HWND>(lParam);
            if (ctrl == st->edtPreview) {
                SetBkColor(hdc, th.bgSurface);
                SetTextColor(hdc, th.textPrimary);
                return reinterpret_cast<LRESULT>(st->res.brSurface);
            }
            SetBkColor(hdc, th.bgCanvas);
            SetTextColor(hdc, th.textPrimary);
            return reinterpret_cast<LRESULT>(st->res.brCanvas);
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);
            if (id == IDC_R_CHIP_ROOT && code == BN_CLICKED) {
                SendMessageW(st->cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(RuleMatchKind::DomainSuffix), 0);
                SetWindowTextW(st->edtValue, Utf8ToWide(st->rootDomain).c_str());
                st->UpdatePreview();
            } else if (id == IDC_R_CHIP_HOST && code == BN_CLICKED) {
                SendMessageW(st->cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(RuleMatchKind::DomainExact), 0);
                SetWindowTextW(st->edtValue, Utf8ToWide(st->ctx.host).c_str());
                st->UpdatePreview();
            } else if (id == IDC_R_CHIP_PROC && code == BN_CLICKED) {
                SendMessageW(st->cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(RuleMatchKind::ProcessName), 0);
                SetWindowTextW(st->edtValue, Utf8ToWide(st->ctx.process).c_str());
                st->UpdatePreview();
            } else if (id == IDC_R_CHIP_IP && code == BN_CLICKED) {
                SendMessageW(st->cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(RuleMatchKind::IpCidr), 0);
                SetWindowTextW(st->edtValue, Utf8ToWide(ProxyRuleGenerator::GeneralizeIpToSubnet(st->ctx.destIp)).c_str());
                st->UpdatePreview();
            } else if (id == IDC_R_CHIP_PORT && code == BN_CLICKED) {
                SendMessageW(st->cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(RuleMatchKind::DestPort), 0);
                SetWindowTextW(st->edtValue, std::to_wstring(st->ctx.destPort).c_str());
                st->UpdatePreview();
            } else if (id == IDC_R_CHIP_SRCIP && code == BN_CLICKED) {
                SendMessageW(st->cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(RuleMatchKind::SrcIpCidr), 0);
                SetWindowTextW(st->edtValue, Utf8ToWide(ProxyRuleGenerator::NormalizeValue(RuleMatchKind::SrcIpCidr, st->ctx.sourceIp)).c_str());
                st->UpdatePreview();
            } else if (id == IDC_R_CHIP_INPORT && code == BN_CLICKED) {
                SendMessageW(st->cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(RuleMatchKind::InboundPort), 0);
                SetWindowTextW(st->edtValue, std::to_wstring(st->ctx.inboundPort).c_str());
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
                std::wstring txt = GetCtrlTextW(st->edtPreview);
                if (!txt.empty()) {
                    CopyTextToClipboard(hwnd, txt);
                    SetWindowTextW(st->lblStatus, Localization::TW("RuleDlg.Copied").c_str());
                }
            } else if (id == IDC_R_CLOSE || id == IDCANCEL) {
                st->done = true;
            }
            return 0;
        }
        case WM_CLOSE: st->done = true; return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// =========================================================================
// 2. WatchRuleDialog（新增排除条件、出站过滤、单日配额与瞬时速率告警阈值）
// =========================================================================
struct WatchDlgState {
    WatchRule result;
    UiResources res;
    bool done = false;
    bool accepted = false;
    HWND hwnd = nullptr;
    HWND edtName = nullptr, edtIp = nullptr, edtPort = nullptr, cmbProto = nullptr;
    HWND edtProc = nullptr, edtHost = nullptr, edtOutbound = nullptr;
    HWND edtExclProc = nullptr, edtExclHost = nullptr;
    HWND edtQuotaMb = nullptr, edtRateMbps = nullptr, chkEnabled = nullptr;
};

constexpr int IDC_W_NAME      = 2201;
constexpr int IDC_W_IP        = 2202;
constexpr int IDC_W_PORT      = 2203;
constexpr int IDC_W_PROTO     = 2204;
constexpr int IDC_W_PROC      = 2205;
constexpr int IDC_W_HOST      = 2206;
constexpr int IDC_W_OUTBOUND  = 2207;
constexpr int IDC_W_EXCL_PROC = 2208;
constexpr int IDC_W_EXCL_HOST = 2209;
constexpr int IDC_W_QUOTA     = 2210;
constexpr int IDC_W_RATE      = 2211;
constexpr int IDC_W_ENABLED   = 2212;
constexpr int IDC_W_SAVE      = 2213;
constexpr int IDC_W_CANCEL    = 2214;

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
    const auto& th = ThemeManager::Colors();

    switch (msg) {
        case WM_DRAWITEM: {
            auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lParam);
            ModernButtonKind kind = (dis->CtlID == IDC_W_SAVE) ? ModernButtonKind::Primary : ModernButtonKind::Secondary;
            DrawModernButtonGdiPlus(dis, kind, VectorIconId::None, st->res.fontRegular, th.bgCanvas, st->res.dpi);
            return TRUE;
        }
        case WM_ERASEBKGND: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            RECT rc{}; GetClientRect(hwnd, &rc);
            FillRect(hdc, &rc, st->res.brCanvas);
            return 1;
        }
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            SetBkColor(hdc, th.bgSurface);
            SetTextColor(hdc, th.textPrimary);
            return reinterpret_cast<LRESULT>(st->res.brSurface);
        }
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLORDLG: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            SetBkColor(hdc, th.bgCanvas);
            SetTextColor(hdc, th.textPrimary);
            return reinterpret_cast<LRESULT>(st->res.brCanvas);
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == IDC_W_SAVE || id == IDOK) {
                WatchRule r = st->result;
                if (r.id.empty()) r.id = GenerateShortId();
                r.name = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtName)));
                r.ipOrCidr = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtIp)));
                r.portSpec = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtPort)));
                int pIdx = static_cast<int>(SendMessageW(st->cmbProto, CB_GETCURSEL, 0, 0));
                r.protocol = pIdx == 1 ? "TCP" : (pIdx == 2 ? "UDP" : "ALL");
                r.processFilter = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtProc)));
                r.hostFilter = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtHost)));
                r.outboundFilter = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtOutbound)));
                r.excludeProcessFilter = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtExclProc)));
                r.excludeHostFilter = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtExclHost)));

                double quotaMb = std::atof(WideToUtf8(GetCtrlTextW(st->edtQuotaMb)).c_str());
                double rateMbps = std::atof(WideToUtf8(GetCtrlTextW(st->edtRateMbps)).c_str());
                r.dailyQuotaBytes = (quotaMb > 0.0) ? static_cast<int64_t>(quotaMb * 1024.0 * 1024.0) : 0;
                r.rateAlertBps = (rateMbps > 0.0) ? static_cast<int64_t>(rateMbps * 1024.0 * 1024.0) : 0;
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
        case WM_CLOSE: st->done = true; return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// =========================================================================
// 3. ExportDialog（4 种流式导出格式 + 口径 + 周期 + 脱敏开关）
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

    RECT rcCard{}, rcModeDock{}, rcScopeDock{}, rcRangeDock{}, rcStartBox{}, rcEndBox{}, rcAnonRow{}, rcAnonToggle{};

    std::vector<std::string> AvailableScopes() const {
        bool hasProxy = (probeMode == ProbeMode::ProxyOnly || probeMode == ProbeMode::Dual);
        bool hasEtw = (probeMode == ProbeMode::EtwOnly || probeMode == ProbeMode::Dual);
        std::vector<std::string> s = { "ALL" };
        if (hasProxy) { s.push_back("PROXY"); s.push_back("DIRECT"); }
        if (hasEtw) s.push_back("SYSTEM");
        return s;
    }

    int DesiredW() const { return res.S(560); }
    int DesiredH() const { return res.S(opts.range.preset == 4 ? 364 : 318); }

    void SyncHeight() {
        if (!hwnd || !IsWindow(hwnd)) return;
        constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
        constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
        SIZE sz = CalcWndSizeForClient(DesiredW(), DesiredH(), style, exStyle, res.dpi);
        RECT wr{}; GetWindowRect(hwnd, &wr);
        RECT wa = GetWorkAreaForWnd(hwnd);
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
        int pad = S(20), cp = S(16), segPad = S(3);
        bool custom = (opts.range.preset == 4);
        rcCard = { pad, S(60), cw - pad, S(custom ? 298 : 252) };

        int lblW = S(80);
        int dockL = rcCard.left + cp + lblW;
        int dockR = rcCard.right - cp;
        int dockW = std::max(S(200), dockR - dockL);

        // Row 1: Mode (4 segments)
        rcModeDock = { dockL, rcCard.top + S(16), dockR, rcCard.top + S(48) };
        int mSegW = (dockW - segPad * 2) / 4;
        for (int i = 0; i < 4; ++i) {
            int sx = dockL + segPad + i * mSegW;
            int ex = (i == 3) ? (dockR - segPad) : (sx + mSegW);
            hits.push_back({ { sx, rcModeDock.top + segPad, ex, rcModeDock.bottom - segPad }, 1, i, {} });
        }

        // Row 2: Scope
        rcScopeDock = { dockL, rcCard.top + S(60), dockR, rcCard.top + S(92) };
        auto scopes = AvailableScopes();
        int scCnt = static_cast<int>(scopes.size());
        int scSegW = (dockW - segPad * 2) / std::max(1, scCnt);
        for (int i = 0; i < scCnt; ++i) {
            int sx = dockL + segPad + i * scSegW;
            int ex = (i == scCnt - 1) ? (dockR - segPad) : (sx + scSegW);
            hits.push_back({ { sx, rcScopeDock.top + segPad, ex, rcScopeDock.bottom - segPad }, 2, i, scopes[static_cast<size_t>(i)] });
        }

        // Row 3: Range
        rcRangeDock = { dockL, rcCard.top + S(104), dockR, rcCard.top + S(136) };
        int rgSegW = (dockW - segPad * 2) / 5;
        for (int i = 0; i < 5; ++i) {
            int sx = dockL + segPad + i * rgSegW;
            int ex = (i == 4) ? (dockR - segPad) : (sx + rgSegW);
            hits.push_back({ { sx, rcRangeDock.top + segPad, ex, rcRangeDock.bottom - segPad }, 3, i, {} });
        }

        int nextY = rcRangeDock.bottom + S(12);
        rcStartBox = {}; rcEndBox = {};
        if (custom) {
            int rowH = S(34), sepW = S(28);
            int boxW = (dockW - sepW) / 2;
            rcStartBox = { dockL, nextY, dockL + boxW, nextY + rowH };
            rcEndBox   = { dockR - boxW, nextY, dockR, nextY + rowH };
            hits.push_back({ rcStartBox, 4, 0, {} });
            hits.push_back({ rcEndBox,   5, 1, {} });
            nextY += rowH + S(12);
        }

        // Row 4: Anonymize toggle
        int swW = S(40), swH = S(22), rowH = S(30);
        rcAnonRow = { rcCard.left + cp - S(4), nextY, dockR + S(4), nextY + rowH };
        rcAnonToggle = { dockR - swW, nextY + (rowH - swH) / 2, dockR, nextY + (rowH + swH) / 2 };
        hits.push_back({ rcAnonRow, 6, 0, {} });

        int btnH = S(34), btnY = std::max<int>(rcCard.bottom + S(16), ch - S(18) - btnH);
        int expW = S(164), canW = S(88);
        if (btnExport) MoveWindow(btnExport, cw - pad - expW, btnY, expW, btnH, TRUE);
        if (btnCancel) MoveWindow(btnCancel, cw - pad - expW - S(10) - canW, btnY, canW, btnH, TRUE);
    }

    void Paint(HDC hdc, int cw, int ch) {
        auto S = [&](int px) { return res.S(px); };
        float sf = res.Sf(1.0f);
        const auto& th = ThemeManager::Colors();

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
            DrawVectorIcon(g, VectorIconId::Export, static_cast<float>(pad), static_cast<float>(S(16)), 18.0f * sf, th.textPrimary, 1.65f * sf);
            HGDIOBJ of = SelectObject(memDc, res.fontSection);
            SetTextColor(memDc, th.textPrimary);
            RECT tRc{ pad + S(26), S(13), cw - pad, S(35) };
            DrawTextW(memDc, Localization::TW("ExportDlg.Title").c_str(), -1, &tRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            SelectObject(memDc, res.fontSmall);
            SetTextColor(memDc, th.textSecondary);
            RECT subRc{ pad, S(37), cw - pad, S(54) };
            DrawTextW(memDc, Localization::TW("ExportDlg.Subtitle").c_str(), -1, &subRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            DrawElevatedCard(g, rcCard, 8.0f * sf);

            auto drawSegs = [&](const RECT& dockRc, int kind, const char* lblKey, auto isActiveFn, auto textFn) {
                SelectObject(memDc, res.fontMedium);
                SetTextColor(memDc, th.textPrimary);
                RECT lr{ rcCard.left + S(16), dockRc.top, dockRc.left - S(8), dockRc.bottom };
                DrawTextW(memDc, Localization::TW(lblKey).c_str(), -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

                DrawRoundRectAA(g, dockRc, 6.0f * sf, ToGpColor(th.bgDockTrack), ToGpColor(th.borderSubtle), 1.0f);
                for (size_t i = 0; i < hits.size(); ++i) {
                    const auto& h = hits[i];
                    if (h.kind != kind) continue;
                    bool active = isActiveFn(h);
                    bool hov = (static_cast<int>(i) == hoveredIdx);
                    if (active) DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(th.bgSurface), ToGpColor(th.borderStrong, 150), 1.0f);
                    else if (hov) DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(th.bgHover, 180), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    SelectObject(memDc, active ? res.fontHeader : res.fontSmall);
                    SetTextColor(memDc, active ? th.textPrimary : th.textSecondary);
                    std::wstring txt = textFn(h);
                    DrawTextW(memDc, txt.c_str(), -1, const_cast<LPRECT>(&h.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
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
                    return Localization::TW("Toolbar.Scope.All");
                });

            static constexpr const char* RangeKeys[5] = { "Toolbar.Range.Today", "Toolbar.Range.7d", "Toolbar.Range.30d", "Toolbar.Range.All", "Toolbar.Range.Custom" };
            drawSegs(rcRangeDock, 3, "ExportDlg.RangeLabel",
                [&](const ExpHit& h) { return opts.range.preset == h.index; },
                [&](const ExpHit& h) { return Localization::TW(RangeKeys[h.index]); });

            if (opts.range.preset == 4) {
                SelectObject(memDc, res.fontMedium);
                SetTextColor(memDc, th.textPrimary);
                RECT spLbl{ rcCard.left + S(16), rcStartBox.top, rcStartBox.left - S(8), rcStartBox.bottom };
                DrawTextW(memDc, Localization::TW("ExportDlg.DateSpanLabel").c_str(), -1, &spLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

                auto drawDateBox = [&](const RECT& box, const SYSTEMTIME& dt, int kind) {
                    bool hov = (hoveredIdx >= 0 && hoveredIdx < static_cast<int>(hits.size()) && hits[static_cast<size_t>(hoveredIdx)].kind == kind);
                    DrawRoundRectAA(g, box, 6.0f * sf, ToGpColor(hov ? th.bgHover : th.bgSurface), ToGpColor(hov ? th.textSecondary : th.borderStrong), 1.0f);
                    RECT txtRc{ box.left + S(12), box.top, box.right - S(30), box.bottom };
                    SelectObject(memDc, res.fontRegular);
                    SetTextColor(memDc, th.textPrimary);
                    DrawTextW(memDc, FormatIsoDateW(dt).c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                    float icSz = 13.5f * sf;
                    DrawVectorIcon(g, VectorIconId::Calendar, static_cast<float>(box.right - S(10)) - icSz,
                        static_cast<float>(box.top) + (static_cast<float>(box.bottom - box.top) - icSz) * 0.5f,
                        icSz, hov ? th.textPrimary : th.textSecondary, 1.45f * sf);
                };
                drawDateBox(rcStartBox, opts.range.customStart, 4);
                RECT toRc{ rcStartBox.right, rcStartBox.top, rcEndBox.left, rcStartBox.bottom };
                SelectObject(memDc, res.fontSmall);
                SetTextColor(memDc, th.textSecondary);
                DrawTextW(memDc, Localization::TW("ExportDlg.To").c_str(), -1, &toRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                drawDateBox(rcEndBox, opts.range.customEnd, 5);
            }

            bool anonHov = (hoveredIdx >= 0 && hoveredIdx < static_cast<int>(hits.size()) && hits[static_cast<size_t>(hoveredIdx)].kind == 6);
            if (anonHov) DrawRoundRectAA(g, rcAnonRow, 6.0f * sf, ToGpColor(th.bgHover), ToGpColor(th.borderSubtle, 120), 1.0f);
            RECT aTxt{ rcCard.left + S(16), rcAnonRow.top, rcAnonToggle.left - S(12), rcAnonRow.bottom };
            SelectObject(memDc, res.fontRegular);
            SetTextColor(memDc, th.textPrimary);
            DrawTextW(memDc, Localization::TW("ExportDlg.Anonymize").c_str(), -1, &aTxt, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            DrawFluentToggleAA(g, rcAnonToggle, opts.anonymize, anonHov, res.dpi);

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
            if (st->hoveredIdx != -1) { st->hoveredIdx = -1; InvalidateRect(hwnd, nullptr, FALSE); }
            return 0;
        case WM_SETCURSOR:
            if (LOWORD(lParam) == HTCLIENT && st->hoveredIdx >= 0) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return TRUE; }
            break;
        case WM_LBUTTONDOWN: {
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            for (const auto& h : st->hits) {
                if (!PtInRect(&h.rect, pt)) continue;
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
                    POINT tl{ box.left, box.top }, br{ box.right, box.bottom };
                    ClientToScreen(hwnd, &tl); ClientToScreen(hwnd, &br);
                    SYSTEMTIME chosen = (h.kind == 4) ? st->opts.range.customStart : st->opts.range.customEnd;
                    if (CalendarPopup::ShowSingleDate(st->hInst, hwnd, { tl.x, tl.y, br.x, br.y }, chosen)) {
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
            if (wParam == VK_RETURN) { st->opts.range.EnsureValidCustomDates(); st->accepted = true; st->done = true; return 0; }
            break;
        case WM_CLOSE: st->done = true; return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// =========================================================================
// 4. ProbeHealthPopup（点击顶栏左侧健康胶囊弹出的轻量自诊断浮层）
// =========================================================================
struct HealthPopState {
    UiResources res;
    LiveSummary summary;
    bool isAdmin = false;
    bool done = false;
    HealthPopupAction action = HealthPopupAction::None;
    int hoveredBtn = -1;
    bool mouseTracking = false;
    struct Btn { RECT rc{}; HealthPopupAction act; std::wstring text; };
    std::vector<Btn> btns;

    void BuildButtons(int cw, int ch) {
        auto S = [&](int px) { return res.S(px); };
        btns.clear();
        int pad = S(14);
        int btnH = S(30);
        int y = ch - pad - btnH;
        int count = isAdmin ? 2 : 3;
        int gap = S(8);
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
        auto S = [&](int px) { return res.S(px); };
        float sf = res.Sf(1.0f);
        const auto& th = ThemeManager::Colors();

        HDC memDc = CreateCompatibleDC(hdc);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, cw, ch);
        HGDIOBJ oldBmp = SelectObject(memDc, bmp);
        RECT rc{ 0, 0, cw, ch };
        FillRect(memDc, &rc, res.brSurface);
        SetBkMode(memDc, TRANSPARENT);

        {
            Gdiplus::Graphics g(memDc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
            DrawRoundRectAA(g, rc, 8.0f * sf, ToGpColor(th.bgSurface), ToGpColor(th.borderStrong), 1.0f);

            int pad = S(14);
            HGDIOBJ of = SelectObject(memDc, res.fontHeader);
            SetTextColor(memDc, th.textPrimary);
            RECT hdrRc{ pad, S(10), cw - pad, S(30) };
            DrawTextW(memDc, Localization::TW("Settings.DiagSection").c_str(), -1, &hdrRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            auto drawProbeRow = [&](int y, VectorIconId icon, const std::wstring& title, bool enabled, bool connected, const std::wstring& status, const std::wstring& sub) {
                RECT card{ pad, y, cw - pad, y + S(52) };
                DrawRoundRectAA(g, card, 4.0f * sf, ToGpColor(th.bgSurfaceAlt), ToGpColor(th.borderSubtle), 1.0f);
                COLORREF icCol = !enabled ? th.textMuted : (connected ? th.textPrimary : th.dangerFg);
                DrawVectorIcon(g, icon, static_cast<float>(card.left + S(10)), static_cast<float>(card.top + S(11)), 13.0f * sf, icCol, 1.5f * sf);

                RECT t1{ card.left + S(30), card.top + S(6), card.right - S(10), card.top + S(26) };
                SelectObject(memDc, res.fontMedium);
                SetTextColor(memDc, (!enabled || connected) ? th.textPrimary : th.dangerFg);
                std::wstring line1 = title + L"  ·  " + status;
                DrawTextW(memDc, line1.c_str(), -1, &t1, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

                RECT t2{ card.left + S(30), card.top + S(26), card.right - S(10), card.bottom - S(6) };
                SelectObject(memDc, res.fontSmall);
                SetTextColor(memDc, th.textSecondary);
                DrawTextW(memDc, sub.c_str(), -1, &t2, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            };

            std::wstring pSub = summary.proxyHealth.usingWebSocket ? L"WebSocket Stream" : L"HTTP Polling";
            if (!summary.proxyHealth.kernelVersion.empty()) {
                pSub += L"  ·  Core " + Utf8ToWide(summary.proxyHealth.kernelVersion);
            }
            drawProbeRow(S(38), VectorIconId::Plug, Localization::TW("Status.Proxy"), summary.proxyEnabled, summary.proxyConnected, Utf8ToWide(summary.proxyStatus), pSub);

            std::wstring eSub = L"Dropped: " + std::to_wstring(summary.etwHealth.droppedEvents) +
                                L"  ·  Dedup Excluded: " + FormatBytesW(summary.totalExcludedEtwBytes);
            drawProbeRow(S(98), VectorIconId::Activity, Localization::TW("Status.Etw"), summary.etwEnabled, summary.etwConnected, Utf8ToWide(summary.etwStatus), eSub);

            for (size_t i = 0; i < btns.size(); ++i) {
                bool hov = (static_cast<int>(i) == hoveredBtn);
                DrawRoundRectAA(g, btns[i].rc, 4.0f * sf, ToGpColor(hov ? th.bgHover : th.bgSurface), ToGpColor(th.borderStrong), 1.0f);
                SelectObject(memDc, res.fontSmall);
                SetTextColor(memDc, th.textPrimary);
                DrawTextW(memDc, btns[i].text.c_str(), -1, const_cast<LPRECT>(&btns[i].rc), DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            }
            SelectObject(memDc, of);
        }

        BitBlt(hdc, 0, 0, cw, ch, memDc, 0, 0, SRCCOPY);
        SelectObject(memDc, oldBmp);
        DeleteObject(bmp);
        DeleteDC(memDc);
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
                if (PtInRect(&st->btns[i].rc, pt)) { f = static_cast<int>(i); break; }
            }
            if (f != st->hoveredBtn) { st->hoveredBtn = f; InvalidateRect(hwnd, nullptr, FALSE); }
            return 0;
        }
        case WM_MOUSELEAVE:
            st->mouseTracking = false;
            if (st->hoveredBtn != -1) { st->hoveredBtn = -1; InvalidateRect(hwnd, nullptr, FALSE); }
            return 0;
        case WM_SETCURSOR:
            if (LOWORD(lParam) == HTCLIENT && st->hoveredBtn >= 0) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return TRUE; }
            break;
        case WM_LBUTTONDOWN: {
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            for (const auto& b : st->btns) {
                if (PtInRect(&b.rc, pt)) { st->action = b.act; st->done = true; return 0; }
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
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

void ShowRuleBuilderDialog(
    HINSTANCE hInst,
    HWND owner,
    const RuleCandidateContext& ctx,
    const std::string& preferredDimension,
    const std::vector<std::string>& liveProxyGroups,
    int& inOutPreferredKernel) {
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = &RuleDlgProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP_ICON));
        wc.lpszClassName = L"TrafficLensRuleBuilderDlgV2";
        RegisterClassExW(&wc);
        reg = true;
    }

    RuleDlgState st;
    st.ctx = ctx;
    st.liveGroups = liveProxyGroups;
    st.preferredKernel = std::clamp(inOutPreferredKernel, 0, 3);
    if (ProxyRuleGenerator::IsUsableValue(ctx.host) && !CompiledWatchRule::IsValidIpAddress(ctx.host)) {
        st.rootDomain = ProxyRuleGenerator::ExtractRootDomain(ctx.host);
    }

    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    const auto& th = ThemeManager::Colors();
    st.res.Init(dpi, th.bgCanvas, th.bgSurface, th.bgSurfaceAlt, th.bgMuted);
    auto S = [&](int px) { return st.res.S(px); };

    bool hasSrcIpChip = ProxyRuleGenerator::IsUsableValue(ctx.sourceIp) && ctx.sourceIp != "127.0.0.1" && ctx.sourceIp != "::1";
    bool hasInPortChip = ctx.inboundPort > 0;
    bool hasRootChip = !st.rootDomain.empty();
    bool hasFullHostChip = !st.rootDomain.empty() && st.rootDomain != ToLowerAscii(TrimAscii(ctx.host));
    bool hasChips = hasRootChip || ProxyRuleGenerator::IsUsableValue(ctx.process) ||
                    ProxyRuleGenerator::IsUsableValue(ctx.destIp) || ctx.destPort > 0 ||
                    hasSrcIpChip || hasInPortChip;

    int clientW = S(600);
    int clientH = S(hasChips ? 396 : 350);
    constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
    SIZE wndSz = CalcWndSizeForClient(clientW, clientH, style, exStyle, dpi);

    HWND dlg = CreateWindowExW(exStyle, L"TrafficLensRuleBuilderDlgV2",
        Localization::TW("RuleDlg.Title").c_str(), style, 0, 0, wndSz.cx, wndSz.cy, owner, nullptr, hInst, &st);
    if (!dlg) return;
    ThemeManager::ApplyWindowFrame(dlg, false);

    auto mkCtrl = [&](const wchar_t* cls, const wchar_t* txt, DWORD cStyle, DWORD cExStyle, int x, int y, int w, int h, int id, HFONT font = nullptr) {
        HWND c = CreateWindowExW(cExStyle, cls, txt, cStyle | WS_CHILD | WS_VISIBLE, x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(font ? font : st.res.fontRegular), TRUE);
        if ((cStyle & BS_OWNERDRAW) != 0) InstallModernButtonSubclass(c);
        return c;
    };

    HDC measDc = GetDC(dlg);
    HGDIOBJ measOldF = measDc ? SelectObject(measDc, st.res.fontRegular) : nullptr;
    auto measureBtnW = [&](const std::wstring& txt, int minW) {
        SIZE sz{ minW, S(16) };
        if (measDc) GetTextExtentPoint32W(measDc, txt.c_str(), static_cast<int>(txt.size()), &sz);
        return std::max<int>(minW, static_cast<int>(sz.cx) + S(28));
    };

    int pad = S(22), y = S(18), chipX = pad, chipH = S(30), chipGap = S(8);
    auto placeChip = [&](const char* key, int id, int minW) {
        std::wstring lbl = Localization::TW(key);
        int bw = measureBtnW(lbl, minW);
        if (chipX + bw <= clientW - pad) {
            mkCtrl(L"BUTTON", lbl.c_str(), BS_OWNERDRAW, 0, chipX, y, bw, chipH, id);
            chipX += bw + chipGap;
        }
    };
    if (hasRootChip) placeChip("RuleDlg.ChipRoot", IDC_R_CHIP_ROOT, S(84));
    if (hasFullHostChip) placeChip("RuleDlg.ChipHost", IDC_R_CHIP_HOST, S(92));
    if (ProxyRuleGenerator::IsUsableValue(ctx.process)) placeChip("RuleDlg.ChipProcess", IDC_R_CHIP_PROC, S(82));
    if (ProxyRuleGenerator::IsUsableValue(ctx.destIp)) placeChip("RuleDlg.ChipIp", IDC_R_CHIP_IP, S(88));
    if (ctx.destPort > 0) placeChip("RuleDlg.ChipPort", IDC_R_CHIP_PORT, S(72));
    if (hasSrcIpChip) placeChip("RuleDlg.ChipSrcIp", IDC_R_CHIP_SRCIP, S(82));
    if (hasInPortChip) placeChip("RuleDlg.ChipInPort", IDC_R_CHIP_INPORT, S(82));
    if (measDc) {
        if (measOldF) SelectObject(measDc, measOldF);
        ReleaseDC(dlg, measDc);
    }
    if (hasChips) y += S(44);

    int lblW = S(124), ctrlX = pad + lblW + S(10), ctrlW = clientW - ctrlX - pad, rowH = S(38);
    mkCtrl(L"STATIC", Localization::TW("RuleDlg.Kernel").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(26), 0);
    st.cmbKernel = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, 0, ctrlX, y, ctrlW, S(160), IDC_R_KERNEL);
    SendMessageW(st.cmbKernel, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Clash / Mihomo (YAML)"));
    SendMessageW(st.cmbKernel, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"sing-box (JSON)"));
    SendMessageW(st.cmbKernel, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Surge / Loon"));
    SendMessageW(st.cmbKernel, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"V2Ray / Xray (JSON)"));
    SendMessageW(st.cmbKernel, CB_SETCURSEL, st.preferredKernel, 0);
    y += rowH;

    mkCtrl(L"STATIC", Localization::TW("RuleDlg.MatchType").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(26), 0);
    st.cmbMatch = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, 0, ctrlX, y, ctrlW, S(220), IDC_R_MATCH);
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"DOMAIN-SUFFIX"));
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"DOMAIN"));
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"DOMAIN-KEYWORD"));
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"PROCESS-NAME"));
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"PROCESS-PATH"));
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"IP-CIDR"));
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"DST-PORT"));
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"SRC-IP-CIDR"));
    SendMessageW(st.cmbMatch, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"IN-PORT"));
    y += rowH;

    mkCtrl(L"STATIC", Localization::TW("RuleDlg.Value").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(26), 0);
    st.edtValue = mkCtrl(L"EDIT", L"", ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, 0, ctrlX, y, ctrlW, S(28), IDC_R_VALUE);
    y += rowH;

    mkCtrl(L"STATIC", Localization::TW("RuleDlg.Target").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(26), 0);
    st.cmbTarget = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWN | CBS_AUTOHSCROLL | WS_TABSTOP, 0, ctrlX, y, ctrlW, S(180), IDC_R_TARGET);
    y += rowH + S(6);

    mkCtrl(L"STATIC", Localization::TW("RuleDlg.Preview").c_str(), SS_LEFT, 0, pad, y, ctrlW, S(22), 0, st.res.fontMedium);
    y += S(24);
    st.edtPreview = mkCtrl(L"EDIT", L"", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL | WS_BORDER, 0, pad, y, clientW - pad * 2, S(72), IDC_R_PREVIEW, st.res.fontMono);
    y += S(84);

    st.lblStatus = mkCtrl(L"STATIC", L"", SS_LEFT | SS_CENTERIMAGE, 0, pad, y, S(260), S(34), 0);
    mkCtrl(L"BUTTON", Localization::TW("RuleDlg.Copy").c_str(), BS_OWNERDRAW | WS_TABSTOP, 0, clientW - pad - S(206), y, S(108), S(34), IDC_R_COPY);
    mkCtrl(L"BUTTON", Localization::TW("RuleDlg.Close").c_str(), BS_OWNERDRAW | WS_TABSTOP, 0, clientW - pad - S(88), y, S(88), S(34), IDC_R_CLOSE);

    auto [defKind, defVal] = ProxyRuleGenerator::InferDefaultRule(ctx, preferredDimension);
    if (defKind == RuleMatchKind::DomainSuffix && !st.rootDomain.empty()) defVal = st.rootDomain;
    SendMessageW(st.cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(defKind), 0);
    SetWindowTextW(st.edtValue, Utf8ToWide(defVal).c_str());
    st.PopulateTargets();
    st.UpdatePreview();

    CenterDlgOnOwner(dlg, owner, wndSz.cx, wndSz.cy);
    RunModal(owner, dlg, st.done);
    inOutPreferredKernel = st.preferredKernel;
}

bool ShowWatchRuleDialog(HINSTANCE hInst, HWND owner, const WatchRule& initialRule, WatchRule& outRule) {
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = &WatchDlgProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP_ICON));
        wc.lpszClassName = L"TrafficLensWatchRuleDlgV2";
        RegisterClassExW(&wc);
        reg = true;
    }

    WatchDlgState st;
    st.result = initialRule;
    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    const auto& th = ThemeManager::Colors();
    st.res.Init(dpi, th.bgCanvas, th.bgSurface, th.bgSurfaceAlt, th.bgMuted);
    auto S = [&](int px) { return st.res.S(px); };

    int clientW = S(520);
    int clientH = S(492);
    constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
    SIZE wndSz = CalcWndSizeForClient(clientW, clientH, style, exStyle, dpi);

    HWND dlg = CreateWindowExW(exStyle, L"TrafficLensWatchRuleDlgV2",
        Localization::TW("WatchDlg.Title").c_str(), style, 0, 0, wndSz.cx, wndSz.cy, owner, nullptr, hInst, &st);
    if (!dlg) return false;
    ThemeManager::ApplyWindowFrame(dlg, false);

    auto mkCtrl = [&](const wchar_t* cls, const wchar_t* txt, DWORD cStyle, int x, int y, int w, int h, int id) {
        HWND c = CreateWindowExW(0, cls, txt, cStyle | WS_CHILD | WS_VISIBLE, x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(st.res.fontRegular), TRUE);
        if ((cStyle & BS_OWNERDRAW) != 0) InstallModernButtonSubclass(c);
        return c;
    };

    int pad = S(22), lblW = S(122), ctrlX = pad + lblW + S(10), ctrlW = clientW - ctrlX - pad, y = S(18), rowH = S(36);
    auto addEditRow = [&](const char* lblKey, const std::string& val, const wchar_t* cue, int id) {
        mkCtrl(L"STATIC", Localization::TW(lblKey).c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(26), 0);
        HWND e = mkCtrl(L"EDIT", Utf8ToWide(val).c_str(), ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, ctrlX, y, ctrlW, S(27), id);
        if (cue) SendMessageW(e, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(cue));
        y += rowH;
        return e;
    };

    st.edtName     = addEditRow("WatchDlg.Name",     initialRule.name,                 L"e.g. API Gateway",            IDC_W_NAME);
    st.edtIp       = addEditRow("WatchDlg.Ip",       initialRule.ipOrCidr,             L"198.51.100.0/24, 10.0.0.1",   IDC_W_IP);
    st.edtPort     = addEditRow("WatchDlg.Port",     initialRule.portSpec,             L"443, 8000-9000",              IDC_W_PORT);

    mkCtrl(L"STATIC", Localization::TW("WatchDlg.Protocol").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(24), 0);
    st.cmbProto = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, ctrlX, y, S(130), S(120), IDC_W_PROTO);
    SendMessageW(st.cmbProto, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"ALL"));
    SendMessageW(st.cmbProto, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"TCP"));
    SendMessageW(st.cmbProto, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"UDP"));
    SendMessageW(st.cmbProto, CB_SETCURSEL, EqualsIgnoreCase(initialRule.protocol, "TCP") ? 1 : (EqualsIgnoreCase(initialRule.protocol, "UDP") ? 2 : 0), 0);
    y += rowH;

    st.edtProc     = addEditRow("WatchDlg.Process",  initialRule.processFilter,        L"chrome.exe, node.exe",        IDC_W_PROC);
    st.edtHost     = addEditRow("WatchDlg.Host",     initialRule.hostFilter,           L"github.com, api.example.com", IDC_W_HOST);
    st.edtOutbound = addEditRow("WatchDlg.Outbound", initialRule.outboundFilter,       L"DIRECT, Node-JP",             IDC_W_OUTBOUND);
    st.edtExclProc = addEditRow("WatchDlg.ExclProc", initialRule.excludeProcessFilter, L"Optional exclude process",    IDC_W_EXCL_PROC);
    st.edtExclHost = addEditRow("WatchDlg.ExclHost", initialRule.excludeHostFilter,    L"Optional exclude host",       IDC_W_EXCL_HOST);

    // 告警双列（单日 MB + 瞬时 MB/s）
    char qBuf[32]{}, rBuf[32]{};
    if (initialRule.dailyQuotaBytes > 0) std::snprintf(qBuf, sizeof(qBuf), "%.0f", initialRule.dailyQuotaBytes / (1024.0 * 1024.0));
    if (initialRule.rateAlertBps > 0) std::snprintf(rBuf, sizeof(rBuf), "%.1f", initialRule.rateAlertBps / (1024.0 * 1024.0));

    int halfW = (ctrlW - S(10)) / 2;
    mkCtrl(L"STATIC", Localization::TW("WatchDlg.QuotaMb").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(24), 0);
    st.edtQuotaMb = mkCtrl(L"EDIT", Utf8ToWide(qBuf).c_str(), ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, ctrlX, y, halfW, S(25), IDC_W_QUOTA);
    SendMessageW(st.edtQuotaMb, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"0 = Off"));
    st.edtRateMbps = mkCtrl(L"EDIT", Utf8ToWide(rBuf).c_str(), ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, ctrlX + halfW + S(10), y, ctrlW - halfW - S(10), S(25), IDC_W_RATE);
    SendMessageW(st.edtRateMbps, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"MB/s (0 = Off)"));
    y += rowH;

    st.chkEnabled = mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Enabled").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, ctrlX, y, S(190), S(26), IDC_W_ENABLED);
    SendMessageW(st.chkEnabled, BM_SETCHECK, initialRule.enabled ? BST_CHECKED : BST_UNCHECKED, 0);
    y += S(38);

    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Cancel").c_str(), BS_OWNERDRAW | WS_TABSTOP, clientW - pad - S(194), y, S(92), S(34), IDC_W_CANCEL);
    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Save").c_str(), BS_OWNERDRAW | WS_TABSTOP, clientW - pad - S(92), y, S(92), S(34), IDC_W_SAVE);

    CenterDlgOnOwner(dlg, owner, wndSz.cx, wndSz.cy);
    RunModal(owner, dlg, st.done);
    if (st.accepted) { outRule = std::move(st.result); return true; }
    return false;
}

bool ShowExportDialog(HINSTANCE hInst, HWND owner, ProbeMode probeMode, const ExportDialogOptions& initial, ExportDialogOptions& outOptions) {
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = &ExpDlgProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP_ICON));
        wc.lpszClassName = L"TrafficLensExportDlgV2";
        RegisterClassExW(&wc);
        reg = true;
    }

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
    SIZE wndSz = CalcWndSizeForClient(st.DesiredW(), st.DesiredH(), style, exStyle, dpi);

    HWND dlg = CreateWindowExW(exStyle, L"TrafficLensExportDlgV2",
        Localization::TW("ExportDlg.Title").c_str(), style, 0, 0, wndSz.cx, wndSz.cy, owner, nullptr, hInst, &st);
    if (!dlg) return false;
    ThemeManager::ApplyWindowFrame(dlg, false);

    st.btnCancel = CreateWindowExW(0, L"BUTTON", Localization::TW("ExportDlg.Cancel").c_str(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, 0, 0, st.res.S(88), st.res.S(34), dlg,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_EXP_CANCEL)), hInst, nullptr);
    st.btnExport = CreateWindowExW(0, L"BUTTON", Localization::TW("ExportDlg.Confirm").c_str(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, 0, 0, st.res.S(164), st.res.S(34), dlg,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_EXP_CONFIRM)), hInst, nullptr);
    SendMessageW(st.btnCancel, WM_SETFONT, reinterpret_cast<WPARAM>(st.res.fontRegular), TRUE);
    SendMessageW(st.btnExport, WM_SETFONT, reinterpret_cast<WPARAM>(st.res.fontRegular), TRUE);
    InstallModernButtonSubclass(st.btnCancel);
    InstallModernButtonSubclass(st.btnExport);

    RECT crc{}; GetClientRect(dlg, &crc);
    st.BuildLayout(crc.right - crc.left, crc.bottom - crc.top);
    CenterDlgOnOwner(dlg, owner, wndSz.cx, wndSz.cy);
    RunModal(owner, dlg, st.done);
    if (st.accepted) { outOptions = st.opts; return true; }
    return false;
}

HealthPopupAction ShowProbeHealthPopup(HINSTANCE hInst, HWND owner, const RECT& anchorScreenRect, const LiveSummary& summary, bool isAdmin) {
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = &HealthPopProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.style = CS_DROPSHADOW;
        wc.lpszClassName = L"TrafficLensProbeHealthPopup";
        RegisterClassExW(&wc);
        reg = true;
    }

    HealthPopState st;
    st.summary = summary;
    st.isAdmin = isAdmin;
    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    const auto& th = ThemeManager::Colors();
    st.res.Init(dpi, th.bgCanvas, th.bgSurface, th.bgSurfaceAlt, th.bgMuted);

    int popW = st.res.S(392);
    int popH = st.res.S(204);
    RECT wa = GetWorkAreaForWnd(owner);
    int x = std::clamp<int>(anchorScreenRect.left, wa.left + st.res.S(8), std::max<int>(wa.left + st.res.S(8), wa.right - popW - st.res.S(8)));
    int y = anchorScreenRect.bottom + st.res.S(4);
    if (y + popH > wa.bottom) y = anchorScreenRect.top - popH - st.res.S(4);

    HWND popup = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, L"TrafficLensProbeHealthPopup", L"",
        WS_POPUP | WS_CLIPCHILDREN, x, y, popW, popH, owner, nullptr, hInst, &st);
    if (!popup) return HealthPopupAction::None;

    st.BuildButtons(popW, popH);
    ShowWindow(popup, SW_SHOW);
    SetForegroundWindow(popup);
    UpdateWindow(popup);

    MSG msg{};
    while (!st.done && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (IsWindow(popup)) DestroyWindow(popup);
    return st.action;
}

// =========================================================================
// 5. ProcessProxyGroupDialog & ProcessProxyRuleDialog（策略分组与进程白名单规则弹窗）
// =========================================================================
namespace {

constexpr int IDC_PPG_NAME      = 2491;
constexpr int IDC_PPG_PORT      = 2492;
constexpr int IDC_PPG_ENABLED   = 2493;
constexpr int IDC_PPG_NOTE      = 2494;
constexpr int IDC_PPG_COPY_YAML = 2495;
constexpr int IDC_PPG_SAVE      = 2496;
constexpr int IDC_PPG_CANCEL    = 2497;

std::string SanitizeClashListenerSlug(const std::string& rawName) {
    std::string trimmed = TrimAscii(rawName);
    if (trimmed.empty()) return "Default";
    std::string out;
    out.reserve(trimmed.size());
    for (unsigned char ch : trimmed) {
        if (ch < 0x20 || ch == ':' || ch == '#' || ch == ',' || ch == '"' || ch == '\'' ||
            ch == '[' || ch == ']' || ch == '{' || ch == '}' || ch == '\\' || ch == '/') {
            continue;
        }
        if (ch == ' ' || ch == '\t') {
            if (!out.empty() && out.back() != '-') out.push_back('-');
        } else {
            out.push_back(static_cast<char>(ch));
        }
    }
    while (!out.empty() && out.back() == '-') out.pop_back();
    return out.empty() ? "Policy" : out;
}

std::wstring BuildClashListenerYamlSnippetW(const std::string& groupName, int port) {
    std::string listenerName = "TrafficLens-" + SanitizeClashListenerSlug(groupName);
    int usePort = (port >= 1 && port <= 65535) ? port : 7895;
    std::string yaml =
        "listeners:\r\n"
        "  - name: " + listenerName + "\r\n"
        "    type: socks\r\n"
        "    port: " + std::to_string(usePort) + "\r\n"
        "    listen: 127.0.0.1\r\n"
        "    udp: true\r\n"
        "    # proxy: Proxies   # 取消注释并保持 4 空格缩进可直接绑定目标策略组，或在下述 rules 中配合 IN-NAME 精细分流\r\n"
        "\r\n"
        "# rules:\r\n"
        "#   - IN-NAME," + listenerName + ",Proxies\r\n";
    return Utf8ToWide(yaml);
}

void CopyDlgTextToClipboard(HWND owner, const std::wstring& text) {
    if (!OpenClipboard(owner)) return;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem) {
        void* p = GlobalLock(mem);
        if (p) {
            std::memcpy(p, text.c_str(), bytes);
            GlobalUnlock(mem);
            SetClipboardData(CF_UNICODETEXT, mem);
        } else {
            GlobalFree(mem);
        }
    }
    CloseClipboard();
}

struct PpGroupDlgState {
    UiResources res;
    ProcessProxyGroup result;
    int suggestedPort = 7895;
    std::vector<int> occupiedPorts;
    bool done = false;
    bool accepted = false;
    HWND edtName = nullptr;
    HWND edtPort = nullptr;
    HWND lblHint = nullptr;
    HWND chkEnabled = nullptr;
    HWND edtNote = nullptr;
    HWND btnCopyYaml = nullptr;
};

LRESULT CALLBACK PpGroupDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<PpGroupDlgState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        st = static_cast<PpGroupDlgState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        return TRUE;
    }
    if (!st) return DefWindowProcW(hwnd, msg, wParam, lParam);
    const auto& th = ThemeManager::Colors();

    switch (msg) {
        case WM_DRAWITEM: {
            auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lParam);
            ModernButtonKind kind = (dis->CtlID == IDC_PPG_SAVE) ? ModernButtonKind::Primary : ModernButtonKind::Secondary;
            DrawModernButtonGdiPlus(dis, kind, VectorIconId::None, st->res.fontRegular, th.bgCanvas, st->res.dpi);
            return TRUE;
        }
        case WM_ERASEBKGND: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            FillRect(hdc, &rc, st->res.brCanvas);
            return 1;
        }
        case WM_CTLCOLOREDIT: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            SetBkColor(hdc, th.bgSurface);
            SetTextColor(hdc, th.textPrimary);
            return reinterpret_cast<LRESULT>(st->res.brSurface);
        }
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLORDLG: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            HWND ctl = reinterpret_cast<HWND>(lParam);
            SetBkColor(hdc, th.bgCanvas);
            SetTextColor(hdc, (ctl && ctl == st->lblHint) ? th.textSecondary : th.textPrimary);
            return reinterpret_cast<LRESULT>(st->res.brCanvas);
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == IDC_PPG_COPY_YAML) {
                std::string name = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtName)));
                std::string portTxt = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtPort)));
                int port = 0;
                if (!portTxt.empty()) {
                    port = std::atoi(portTxt.c_str());
                }
                if (port < 1 || port > 65535) {
                    port = (st->suggestedPort >= 1 && st->suggestedPort <= 65535) ? st->suggestedPort : 7895;
                    SetWindowTextW(st->edtPort, std::to_wstring(port).c_str());
                }
                CopyDlgTextToClipboard(hwnd, BuildClashListenerYamlSnippetW(name, port));
                if (st->btnCopyYaml) {
                    SetWindowTextW(st->btnCopyYaml, Localization::TW("RedirectGroupDlg.CopiedYaml").c_str());
                }
                return 0;
            }
            if (id == IDC_PPG_SAVE || id == IDOK) {
                std::string name = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtName)));
                if (name.empty()) {
                    MessageBoxW(hwnd, Localization::TW("RedirectGroupDlg.EmptyName").c_str(),
                        Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONWARNING);
                    return 0;
                }
                std::string portTxt = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtPort)));
                int parsedPort = 0;
                if (!portTxt.empty()) {
                    bool allDigits = true;
                    for (char c : portTxt) {
                        if (c < '0' || c > '9') { allDigits = false; break; }
                    }
                    long long pv = allDigits ? std::atoll(portTxt.c_str()) : -1;
                    if (!allDigits || pv < 0 || pv > 65535) {
                        MessageBoxW(hwnd, Localization::TW("RedirectGroupDlg.InvalidPort").c_str(),
                            Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONWARNING);
                        return 0;
                    }
                    parsedPort = static_cast<int>(pv);
                }
                if (parsedPort > 0 &&
                    std::find(st->occupiedPorts.begin(), st->occupiedPorts.end(), parsedPort) != st->occupiedPorts.end()) {
                    MessageBoxW(hwnd,
                        Localization::F1W("RedirectGroupDlg.PortConflict", std::to_wstring(parsedPort)).c_str(),
                        Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONWARNING);
                    return 0;
                }
                if (st->result.id.empty()) st->result.id = GenerateShortId();
                st->result.name = std::move(name);
                st->result.socksPort = parsedPort;
                st->result.enabled = (SendMessageW(st->chkEnabled, BM_GETCHECK, 0, 0) == BST_CHECKED);
                st->result.note = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtNote)));
                st->accepted = true;
                st->done = true;
                return 0;
            }
            if (id == IDC_PPG_CANCEL || id == IDCANCEL) {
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

constexpr int IDC_PP_GROUP      = 2500;
constexpr int IDC_PP_MODE       = 2501;
constexpr int IDC_PP_TARGET     = 2502;
constexpr int IDC_PP_BROWSE_EXE = 2503;
constexpr int IDC_PP_BROWSE_DIR = 2504;
constexpr int IDC_PP_TCP        = 2505;
constexpr int IDC_PP_UDP        = 2506;
constexpr int IDC_PP_DNS        = 2507;
constexpr int IDC_PP_CHILDREN   = 2508;
constexpr int IDC_PP_ENABLED    = 2509;
constexpr int IDC_PP_NOTE       = 2510;
constexpr int IDC_PP_SAVE       = 2511;
constexpr int IDC_PP_CANCEL     = 2512;

struct PpRuleDlgState {
    UiResources res;
    ProcessProxyRule result;
    std::vector<ProcessProxyGroup> groups;
    bool done = false;
    bool accepted = false;
    HWND cmbGroup = nullptr;
    HWND cmbMode = nullptr;
    HWND edtTarget = nullptr;
    HWND chkTcp = nullptr;
    HWND chkUdp = nullptr;
    HWND chkDns = nullptr;
    HWND chkChildren = nullptr;
    HWND chkEnabled = nullptr;
    HWND edtNote = nullptr;
};

bool PickFolderPathModern(HWND owner, std::wstring& outPath) {
    IFileOpenDialog* pDlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&pDlg))) || !pDlg) {
        return false;
    }
    DWORD opts = 0;
    pDlg->GetOptions(&opts);
    pDlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    bool ok = false;
    if (SUCCEEDED(pDlg->Show(owner))) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(pDlg->GetResult(&item)) && item) {
            PWSTR psz = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &psz)) && psz) {
                outPath = psz;
                CoTaskMemFree(psz);
                ok = true;
            }
            item->Release();
        }
    }
    pDlg->Release();
    return ok;
}

LRESULT CALLBACK PpRuleDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<PpRuleDlgState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        st = static_cast<PpRuleDlgState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        return TRUE;
    }
    if (!st) return DefWindowProcW(hwnd, msg, wParam, lParam);
    const auto& th = ThemeManager::Colors();

    switch (msg) {
        case WM_DRAWITEM: {
            auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lParam);
            ModernButtonKind kind = (dis->CtlID == IDC_PP_SAVE) ? ModernButtonKind::Primary : ModernButtonKind::Secondary;
            DrawModernButtonGdiPlus(dis, kind, VectorIconId::None, st->res.fontRegular, th.bgCanvas, st->res.dpi);
            return TRUE;
        }
        case WM_ERASEBKGND: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            FillRect(hdc, &rc, st->res.brCanvas);
            return 1;
        }
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            SetBkColor(hdc, th.bgSurface);
            SetTextColor(hdc, th.textPrimary);
            return reinterpret_cast<LRESULT>(st->res.brSurface);
        }
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLORDLG: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            SetBkColor(hdc, th.bgCanvas);
            SetTextColor(hdc, th.textPrimary);
            return reinterpret_cast<LRESULT>(st->res.brCanvas);
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            if (id == IDC_PP_BROWSE_EXE) {
                wchar_t fileBuf[MAX_PATH]{};
                OPENFILENAMEW ofn{};
                ofn.lStructSize = sizeof(ofn);
                ofn.hwndOwner = hwnd;
                ofn.lpstrFilter = L"Executable (*.exe)\0*.exe\0All Files (*.*)\0*.*\0";
                ofn.lpstrFile = fileBuf;
                ofn.nMaxFile = MAX_PATH;
                ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
                if (GetOpenFileNameW(&ofn)) {
                    int mode = static_cast<int>(SendMessageW(st->cmbMode, CB_GETCURSEL, 0, 0));
                    if (mode == 0) {
                        std::wstring full(fileBuf);
                        size_t slash = full.find_last_of(L"\\/");
                        SetWindowTextW(st->edtTarget, (slash == std::wstring::npos ? full : full.substr(slash + 1)).c_str());
                    } else {
                        SendMessageW(st->cmbMode, CB_SETCURSEL, 1, 0);
                        SetWindowTextW(st->edtTarget, fileBuf);
                    }
                }
                return 0;
            }
            if (id == IDC_PP_BROWSE_DIR) {
                std::wstring folder;
                if (PickFolderPathModern(hwnd, folder) && !folder.empty()) {
                    SendMessageW(st->cmbMode, CB_SETCURSEL, 2, 0);
                    SetWindowTextW(st->edtTarget, folder.c_str());
                }
                return 0;
            }
            if (id == IDC_PP_SAVE || id == IDOK) {
                ProcessProxyRule r = st->result;
                if (r.id.empty()) r.id = GenerateShortId();
                if (st->cmbGroup && !st->groups.empty()) {
                    int gIdx = static_cast<int>(SendMessageW(st->cmbGroup, CB_GETCURSEL, 0, 0));
                    if (gIdx >= 0 && gIdx < static_cast<int>(st->groups.size())) {
                        r.groupId = st->groups[static_cast<size_t>(gIdx)].id;
                    }
                }
                int m = static_cast<int>(SendMessageW(st->cmbMode, CB_GETCURSEL, 0, 0));
                r.matchMode = static_cast<ProcessProxyMatchMode>(std::clamp(m, 0, 2));
                r.target = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtTarget)));
                if (r.target.empty()) {
                    MessageBoxW(hwnd, Localization::TW("RedirectDlg.EmptyTarget").c_str(),
                        Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONWARNING);
                    return 0;
                }
                r.proxyTcp = (SendMessageW(st->chkTcp, BM_GETCHECK, 0, 0) == BST_CHECKED);
                r.proxyUdp = (SendMessageW(st->chkUdp, BM_GETCHECK, 0, 0) == BST_CHECKED);
                r.proxyDns = (SendMessageW(st->chkDns, BM_GETCHECK, 0, 0) == BST_CHECKED);
                r.includeChildren = (SendMessageW(st->chkChildren, BM_GETCHECK, 0, 0) == BST_CHECKED);
                r.enabled = (SendMessageW(st->chkEnabled, BM_GETCHECK, 0, 0) == BST_CHECKED);
                r.note = TrimAscii(WideToUtf8(GetCtrlTextW(st->edtNote)));
                st->result = std::move(r);
                st->accepted = true;
                st->done = true;
                return 0;
            }
            if (id == IDC_PP_CANCEL || id == IDCANCEL) {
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

} // namespace

bool ShowProcessProxyGroupDialog(
    HINSTANCE hInst,
    HWND owner,
    const ProcessProxyGroup& initialGroup,
    ProcessProxyGroup& outGroup,
    int suggestedPort,
    const std::vector<int>& occupiedPorts) {
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = &PpGroupDlgProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP_ICON));
        wc.lpszClassName = L"TrafficLensProcessProxyGroupDlgV1";
        RegisterClassExW(&wc);
        reg = true;
    }

    PpGroupDlgState st;
    st.result = initialGroup;
    st.suggestedPort = (suggestedPort >= 1 && suggestedPort <= 65535) ? suggestedPort : 7895;
    st.occupiedPorts = occupiedPorts;
    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    const auto& th = ThemeManager::Colors();
    st.res.Init(dpi, th.bgCanvas, th.bgSurface, th.bgSurfaceAlt, th.bgMuted);
    auto S = [&](int px) { return st.res.S(px); };

    int clientW = S(496);
    int clientH = S(282);
    constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
    SIZE wndSz = CalcWndSizeForClient(clientW, clientH, style, exStyle, dpi);

    HWND dlg = CreateWindowExW(exStyle, L"TrafficLensProcessProxyGroupDlgV1",
        Localization::TW("RedirectGroupDlg.Title").c_str(), style, 0, 0, wndSz.cx, wndSz.cy, owner, nullptr, hInst, &st);
    if (!dlg) return false;
    ThemeManager::ApplyWindowFrame(dlg, false);

    auto mkCtrl = [&](const wchar_t* cls, const wchar_t* txt, DWORD cStyle, int x, int y, int w, int h, int id, HFONT font = nullptr) {
        HWND c = CreateWindowExW(0, cls, txt, cStyle | WS_CHILD | WS_VISIBLE, x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(font ? font : st.res.fontRegular), TRUE);
        if ((cStyle & BS_OWNERDRAW) != 0) InstallModernButtonSubclass(c);
        return c;
    };

    int pad = S(22), lblW = S(86), ctrlX = pad + lblW + S(10), ctrlW = clientW - ctrlX - pad, y = S(22);

    std::wstring initName = (initialGroup.name.empty() && initialGroup.id == ProcessProxyConfig::kDefaultGroupId)
        ? Localization::TW("Redirect.DefaultGroup")
        : Utf8ToWide(initialGroup.name);
    mkCtrl(L"STATIC", Localization::TW("RedirectGroupDlg.Name").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(26), 0);
    st.edtName = mkCtrl(L"EDIT", initName.c_str(), ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, ctrlX, y, ctrlW, S(28), IDC_PPG_NAME);
    SendMessageW(st.edtName, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("RedirectGroupDlg.NameCue").c_str()));
    y += S(40);

    std::wstring initPort = (initialGroup.socksPort >= 1 && initialGroup.socksPort <= 65535)
        ? std::to_wstring(initialGroup.socksPort)
        : std::wstring{};
    mkCtrl(L"STATIC", Localization::TW("RedirectGroupDlg.SocksPort").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(26), 0);
    st.edtPort = mkCtrl(L"EDIT", initPort.c_str(), ES_AUTOHSCROLL | ES_NUMBER | WS_BORDER | WS_TABSTOP, ctrlX, y, ctrlW, S(28), IDC_PPG_PORT);
    SendMessageW(st.edtPort, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("RedirectGroupDlg.SocksPortCue").c_str()));
    y += S(30);

    st.lblHint = mkCtrl(L"STATIC", Localization::TW("RedirectGroupDlg.SocksPortHint").c_str(), SS_LEFT | SS_CENTERIMAGE, ctrlX, y, ctrlW, S(20), 0, st.res.fontSmall);
    y += S(28);

    st.chkEnabled = mkCtrl(L"BUTTON", Localization::TW("RedirectGroupDlg.Enabled").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, ctrlX, y, ctrlW, S(24), IDC_PPG_ENABLED);
    SendMessageW(st.chkEnabled, BM_SETCHECK, initialGroup.enabled ? BST_CHECKED : BST_UNCHECKED, 0);
    y += S(34);

    mkCtrl(L"STATIC", Localization::TW("RedirectGroupDlg.Note").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(26), 0);
    st.edtNote = mkCtrl(L"EDIT", Utf8ToWide(initialGroup.note).c_str(), ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, ctrlX, y, ctrlW, S(28), IDC_PPG_NOTE);
    y += S(48);

    st.btnCopyYaml = mkCtrl(L"BUTTON", Localization::TW("RedirectGroupDlg.CopyYaml").c_str(), BS_OWNERDRAW | WS_TABSTOP, pad, y, S(132), S(34), IDC_PPG_COPY_YAML);
    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Cancel").c_str(), BS_OWNERDRAW | WS_TABSTOP, clientW - pad - S(194), y, S(92), S(34), IDC_PPG_CANCEL);
    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Save").c_str(), BS_OWNERDRAW | WS_TABSTOP, clientW - pad - S(92), y, S(92), S(34), IDC_PPG_SAVE);

    SetFocus(st.edtName);
    SendMessageW(st.edtName, EM_SETSEL, 0, -1);

    CenterDlgOnOwner(dlg, owner, wndSz.cx, wndSz.cy);
    RunModal(owner, dlg, st.done);
    if (st.accepted) {
        outGroup = std::move(st.result);
        return true;
    }
    return false;
}

bool ShowProcessProxyRuleDialog(
    HINSTANCE hInst,
    HWND owner,
    const ProcessProxyRule& initialRule,
    const std::vector<ProcessProxyGroup>& groups,
    ProcessProxyRule& outRule) {
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = &PpRuleDlgProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP_ICON));
        wc.lpszClassName = L"TrafficLensProcessProxyRuleDlgV1";
        RegisterClassExW(&wc);
        reg = true;
    }

    PpRuleDlgState st;
    st.result = initialRule;
    st.groups = groups;
    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    const auto& th = ThemeManager::Colors();
    st.res.Init(dpi, th.bgCanvas, th.bgSurface, th.bgSurfaceAlt, th.bgMuted);
    auto S = [&](int px) { return st.res.S(px); };

    bool showGroupRow = !st.groups.empty();
    int clientW = S(560);
    int clientH = S(showGroupRow ? 404 : 366);
    constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
    SIZE wndSz = CalcWndSizeForClient(clientW, clientH, style, exStyle, dpi);

    HWND dlg = CreateWindowExW(exStyle, L"TrafficLensProcessProxyRuleDlgV1",
        Localization::TW("RedirectDlg.Title").c_str(), style, 0, 0, wndSz.cx, wndSz.cy, owner, nullptr, hInst, &st);
    if (!dlg) return false;
    ThemeManager::ApplyWindowFrame(dlg, false);

    auto mkCtrl = [&](const wchar_t* cls, const wchar_t* txt, DWORD cStyle, int x, int y, int w, int h, int id) {
        HWND c = CreateWindowExW(0, cls, txt, cStyle | WS_CHILD | WS_VISIBLE, x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(st.res.fontRegular), TRUE);
        if ((cStyle & BS_OWNERDRAW) != 0) InstallModernButtonSubclass(c);
        return c;
    };

    int pad = S(22), lblW = S(96), ctrlX = pad + lblW + S(10), ctrlW = clientW - ctrlX - pad, y = S(20);

    if (showGroupRow) {
        mkCtrl(L"STATIC", Localization::TW("RedirectDlg.Group").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(26), 0);
        st.cmbGroup = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, ctrlX, y, S(240), S(180), IDC_PP_GROUP);
        int selGrpIdx = 0;
        for (size_t i = 0; i < st.groups.size(); ++i) {
            const auto& g = st.groups[i];
            std::wstring label = (g.name.empty() && g.id == ProcessProxyConfig::kDefaultGroupId)
                ? Localization::TW("Redirect.DefaultGroup")
                : Utf8ToWide(g.name);
            SendMessageW(st.cmbGroup, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
            if (g.id == initialRule.groupId) selGrpIdx = static_cast<int>(i);
        }
        SendMessageW(st.cmbGroup, CB_SETCURSEL, selGrpIdx, 0);
        y += S(38);
    }

    mkCtrl(L"STATIC", Localization::TW("RedirectDlg.Mode").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(26), 0);
    st.cmbMode = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, ctrlX, y, S(210), S(140), IDC_PP_MODE);
    SendMessageW(st.cmbMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Localization::TW("Redirect.Mode.ProcessName").c_str()));
    SendMessageW(st.cmbMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Localization::TW("Redirect.Mode.FullPath").c_str()));
    SendMessageW(st.cmbMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Localization::TW("Redirect.Mode.Directory").c_str()));
    SendMessageW(st.cmbMode, CB_SETCURSEL, std::clamp(static_cast<int>(initialRule.matchMode), 0, 2), 0);
    y += S(38);

    mkCtrl(L"STATIC", Localization::TW("RedirectDlg.Target").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(26), 0);
    st.edtTarget = mkCtrl(L"EDIT", Utf8ToWide(initialRule.target).c_str(), ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, ctrlX, y, ctrlW, S(28), IDC_PP_TARGET);
    SendMessageW(st.edtTarget, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"discord.exe  /  C:\\Games\\MyGame"));
    y += S(34);

    mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.BrowseExe").c_str(), BS_OWNERDRAW | WS_TABSTOP, ctrlX, y, S(108), S(28), IDC_PP_BROWSE_EXE);
    mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.BrowseDir").c_str(), BS_OWNERDRAW | WS_TABSTOP, ctrlX + S(116), y, S(116), S(28), IDC_PP_BROWSE_DIR);
    y += S(40);

    mkCtrl(L"STATIC", Localization::TW("RedirectDlg.Protocols").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(24), 0);
    st.chkTcp = mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.Tcp").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, ctrlX, y, ctrlW, S(24), IDC_PP_TCP);
    SendMessageW(st.chkTcp, BM_SETCHECK, initialRule.proxyTcp ? BST_CHECKED : BST_UNCHECKED, 0);
    y += S(28);

    st.chkUdp = mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.Udp").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, ctrlX, y, ctrlW, S(24), IDC_PP_UDP);
    SendMessageW(st.chkUdp, BM_SETCHECK, initialRule.proxyUdp ? BST_CHECKED : BST_UNCHECKED, 0);
    y += S(28);

    st.chkDns = mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.Dns").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, ctrlX, y, ctrlW, S(24), IDC_PP_DNS);
    SendMessageW(st.chkDns, BM_SETCHECK, initialRule.proxyDns ? BST_CHECKED : BST_UNCHECKED, 0);
    y += S(28);

    int halfW = (ctrlW - S(10)) / 2;
    st.chkChildren = mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.Children").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, ctrlX, y, halfW, S(24), IDC_PP_CHILDREN);
    SendMessageW(st.chkChildren, BM_SETCHECK, initialRule.includeChildren ? BST_CHECKED : BST_UNCHECKED, 0);
    st.chkEnabled = mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.Enabled").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, ctrlX + halfW + S(10), y, ctrlW - halfW - S(10), S(24), IDC_PP_ENABLED);
    SendMessageW(st.chkEnabled, BM_SETCHECK, initialRule.enabled ? BST_CHECKED : BST_UNCHECKED, 0);
    y += S(34);

    mkCtrl(L"STATIC", Localization::TW("RedirectDlg.Note").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(26), 0);
    st.edtNote = mkCtrl(L"EDIT", Utf8ToWide(initialRule.note).c_str(), ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, ctrlX, y, ctrlW, S(27), IDC_PP_NOTE);
    y += S(44);

    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Cancel").c_str(), BS_OWNERDRAW | WS_TABSTOP, clientW - pad - S(194), y, S(92), S(34), IDC_PP_CANCEL);
    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Save").c_str(), BS_OWNERDRAW | WS_TABSTOP, clientW - pad - S(92), y, S(92), S(34), IDC_PP_SAVE);

    CenterDlgOnOwner(dlg, owner, wndSz.cx, wndSz.cy);
    RunModal(owner, dlg, st.done);
    if (st.accepted) {
        outRule = std::move(st.result);
        return true;
    }
    return false;
}

} // namespace tl
