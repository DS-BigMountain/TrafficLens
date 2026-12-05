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

void CenterDialogOnOwner(HWND dlg, HWND owner, int w, int h) {
    RECT rcOwner{};
    if (owner && IsWindow(owner)) GetWindowRect(owner, &rcOwner);
    else SystemParametersInfoW(SPI_GETWORKAREA, 0, &rcOwner, 0);
    int x = rcOwner.left + ((rcOwner.right - rcOwner.left) - w) / 2;
    int y = rcOwner.top + ((rcOwner.bottom - rcOwner.top) - h) / 2;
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

    int dlgW = S(560);
    int dlgH = S(390);
    HWND dlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME,
        L"TrafficLensRuleBuilderDlg",
        Localization::TW("RuleDlg.Title").c_str(),
        WS_POPUP | WS_CAPTION | WS_SYSMENU,
        0, 0, dlgW, dlgH,
        owner, nullptr, hInst, &st);
    if (!dlg) return;

    auto mkCtrl = [&](const wchar_t* cls, const wchar_t* txt, DWORD style, DWORD exStyle, int x, int y, int w, int h, int id, HFONT font = nullptr) {
        HWND c = CreateWindowExW(exStyle, cls, txt, style | WS_CHILD | WS_VISIBLE, x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(font ? font : st.res.fontRegular), TRUE);
        return c;
    };

    int pad = S(20);
    int y = S(16);
    int chipX = pad;
    if (ProxyRuleGenerator::IsUsableValue(ctx.host) && !CompiledWatchRule::IsValidIpAddress(ctx.host)) {
        st.chipHost = mkCtrl(L"BUTTON", Localization::TW("RuleDlg.ChipHost").c_str(), BS_OWNERDRAW, 0, chipX, y, S(78), S(28), IDC_R_CHIP_HOST);
        chipX += S(88);
    }
    if (ProxyRuleGenerator::IsUsableValue(ctx.process)) {
        st.chipProc = mkCtrl(L"BUTTON", Localization::TW("RuleDlg.ChipProcess").c_str(), BS_OWNERDRAW, 0, chipX, y, S(78), S(28), IDC_R_CHIP_PROC);
        chipX += S(88);
    }
    if (ProxyRuleGenerator::IsUsableValue(ctx.destIp)) {
        st.chipIp = mkCtrl(L"BUTTON", Localization::TW("RuleDlg.ChipIp").c_str(), BS_OWNERDRAW, 0, chipX, y, S(70), S(28), IDC_R_CHIP_IP);
        chipX += S(80);
    }
    if (ctx.destPort > 0) {
        st.chipPort = mkCtrl(L"BUTTON", Localization::TW("RuleDlg.ChipPort").c_str(), BS_OWNERDRAW, 0, chipX, y, S(70), S(28), IDC_R_CHIP_PORT);
    }
    if (chipX > pad || ctx.destPort > 0) y += S(40);

    int lblW = S(100);
    int ctrlX = pad + lblW + S(8);
    int ctrlW = dlgW - ctrlX - pad - S(16);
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
    st.edtPreview = mkCtrl(L"EDIT", L"", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL, WS_EX_CLIENTEDGE, pad, y, dlgW - pad * 2 - S(16), S(66), IDC_R_PREVIEW, st.res.fontMono);
    y += S(78);

    st.lblStatus = mkCtrl(L"STATIC", L"", SS_LEFT | SS_CENTERIMAGE, 0, pad, y, S(240), S(30), 0);
    st.btnCopy = mkCtrl(L"BUTTON", Localization::TW("RuleDlg.Copy").c_str(), BS_OWNERDRAW | WS_TABSTOP, 0, dlgW - pad - S(204), y, S(96), S(32), IDC_R_COPY);
    st.btnClose = mkCtrl(L"BUTTON", Localization::TW("RuleDlg.Close").c_str(), BS_OWNERDRAW | WS_TABSTOP, 0, dlgW - pad - S(98), y, S(82), S(32), IDC_R_CLOSE);

    auto [defKind, defVal] = ProxyRuleGenerator::InferDefaultRule(ctx, preferredDimension);
    SendMessageW(st.cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(defKind), 0);
    SetWindowTextW(st.edtValue, Utf8ToWide(defVal).c_str());
    st.PopulateTargets();
    st.UpdatePreview();

    CenterDialogOnOwner(dlg, owner, dlgW, dlgH);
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

    int dlgW = S(480);
    int dlgH = S(360);
    HWND dlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME,
        L"TrafficLensWatchRuleDlg",
        Localization::TW("WatchDlg.Title").c_str(),
        WS_POPUP | WS_CAPTION | WS_SYSMENU,
        0, 0, dlgW, dlgH,
        owner, nullptr, hInst, &st);
    if (!dlg) return false;

    auto mkCtrl = [&](const wchar_t* cls, const wchar_t* txt, DWORD style, DWORD exStyle, int x, int y, int w, int h, int id) {
        HWND c = CreateWindowExW(exStyle, cls, txt, style | WS_CHILD | WS_VISIBLE, x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(st.res.fontRegular), TRUE);
        return c;
    };

    int pad = S(20);
    int lblW = S(120);
    int ctrlX = pad + lblW + S(8);
    int ctrlW = dlgW - ctrlX - pad - S(16);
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
    y += S(40);

    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Cancel").c_str(), BS_OWNERDRAW | WS_TABSTOP, 0, dlgW - pad - S(196), y, S(84), S(32), IDC_W_CANCEL);
    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Save").c_str(), BS_OWNERDRAW | WS_TABSTOP, 0, dlgW - pad - S(102), y, S(86), S(32), IDC_W_SAVE);

    CenterDialogOnOwner(dlg, owner, dlgW, dlgH);
    RunModalLoop(owner, dlg, st.done);

    if (st.accepted) {
        outRule = std::move(st.result);
        return true;
    }
    return false;
}

// =========================================================================
// ExportCsvDialog (100% Fluent 2 / Linear Light 自绘模块选择对话框)
// =========================================================================
namespace {

struct ExportHitRegion {
    RECT rect{};
    int kind = 0; // 1=ModuleCard, 2=SubSeg, 3=ScopeSeg, 4=RangeSeg
    int index = 0;
    std::string tag;
};

struct ExportDlgState {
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

    RECT rcCard1{};
    RECT rcCard2{};
    RECT rcSubDock{};
    RECT rcScopeDock{};
    RECT rcRangeDock{};

    std::vector<std::string> AvailableScopes() const {
        bool hasProxy = (probeMode == ProbeMode::ProxyOnly || probeMode == ProbeMode::Dual);
        bool hasEtw = (probeMode == ProbeMode::EtwOnly || probeMode == ProbeMode::Dual);
        std::vector<std::string> s = { "ALL" };
        if (hasProxy) { s.push_back("PROXY"); s.push_back("DIRECT"); }
        if (hasEtw) s.push_back("SYSTEM");
        return s;
    }

    bool IsLiveSelected() const {
        return opts.module == ExportModuleKind::AuditReport && opts.subIndex == 6;
    }

    void ClampSubIndex() {
        if (opts.module == ExportModuleKind::OverviewRanking) opts.subIndex = std::clamp(opts.subIndex, 0, 2);
        else if (opts.module == ExportModuleKind::AuditReport) opts.subIndex = std::clamp(opts.subIndex, 0, 6);
        else if (opts.module == ExportModuleKind::Watchlist) opts.subIndex = std::clamp(opts.subIndex, 0, 1);
        else opts.subIndex = 0;
    }

    void BuildLayout(int cw, int ch) {
        auto S = [&](int px) { return res.S(px); };
        regions.clear();

        int pad = S(20);
        int cardW = cw - pad * 2;
        int y = S(62);

        // Card 1: 模块选择 (2x2) + 上下文子维度
        int card1H = S(220);
        rcCard1 = { pad, y, pad + cardW, y + card1H };
        int cp = S(16);
        int innerW = cardW - cp * 2;
        int tileGap = S(10);
        int tileW = (innerW - tileGap) / 2;
        int tileH = S(62);
        int gridTop = rcCard1.top + S(34);
        for (int i = 0; i < 4; ++i) {
            int col = i % 2;
            int row = i / 2;
            int tx = rcCard1.left + cp + col * (tileW + tileGap);
            int ty = gridTop + row * (tileH + S(8));
            regions.push_back({ { tx, ty, tx + tileW, ty + tileH }, 1, i, {} });
        }

        int subTop = gridTop + tileH * 2 + S(18);
        rcSubDock = { rcCard1.left + cp, subTop, rcCard1.right - cp, subTop + S(32) };
        int segPad = S(3);
        int subW = rcSubDock.right - rcSubDock.left - segPad * 2;
        if (opts.module == ExportModuleKind::OverviewRanking) {
            int sw = subW / 3;
            for (int i = 0; i < 3; ++i) {
                int sx = rcSubDock.left + segPad + i * sw;
                int ex = (i == 2) ? (rcSubDock.right - segPad) : (sx + sw);
                regions.push_back({ { sx, rcSubDock.top + segPad, ex, rcSubDock.bottom - segPad }, 2, i, {} });
            }
        } else if (opts.module == ExportModuleKind::AuditReport) {
            int sw = subW / 7;
            for (int i = 0; i < 7; ++i) {
                int sx = rcSubDock.left + segPad + i * sw;
                int ex = (i == 6) ? (rcSubDock.right - segPad) : (sx + sw);
                regions.push_back({ { sx, rcSubDock.top + segPad, ex, rcSubDock.bottom - segPad }, 2, i, {} });
            }
        } else if (opts.module == ExportModuleKind::Watchlist) {
            int sw = subW / 2;
            for (int i = 0; i < 2; ++i) {
                int sx = rcSubDock.left + segPad + i * sw;
                int ex = (i == 1) ? (rcSubDock.right - segPad) : (sx + sw);
                regions.push_back({ { sx, rcSubDock.top + segPad, ex, rcSubDock.bottom - segPad }, 2, i, {} });
            }
        }

        // Card 2: 流量口径 + 时间周期
        int card2Top = rcCard1.bottom + S(12);
        int card2H = S(110);
        rcCard2 = { pad, card2Top, pad + cardW, card2Top + card2H };

        int lblW = S(78);
        int dockLeft = rcCard2.left + cp + lblW;
        int dockRight = rcCard2.right - cp;
        int dockW = std::max(S(180), dockRight - dockLeft);

        rcScopeDock = { dockLeft, rcCard2.top + S(16), dockRight, rcCard2.top + S(48) };
        auto scopes = AvailableScopes();
        int scCnt = static_cast<int>(scopes.size());
        int scSegW = (dockW - segPad * 2) / std::max(1, scCnt);
        for (int i = 0; i < scCnt; ++i) {
            int sx = rcScopeDock.left + segPad + i * scSegW;
            int ex = (i == scCnt - 1) ? (rcScopeDock.right - segPad) : (sx + scSegW);
            regions.push_back({ { sx, rcScopeDock.top + segPad, ex, rcScopeDock.bottom - segPad }, 3, i, scopes[static_cast<size_t>(i)] });
        }

        rcRangeDock = { dockLeft, rcCard2.top + S(62), dockRight, rcCard2.top + S(94) };
        if (!IsLiveSelected()) {
            int rgSegW = (dockW - segPad * 2) / 4;
            for (int i = 0; i < 4; ++i) {
                int sx = rcRangeDock.left + segPad + i * rgSegW;
                int ex = (i == 3) ? (rcRangeDock.right - segPad) : (sx + rgSegW);
                regions.push_back({ { sx, rcRangeDock.top + segPad, ex, rcRangeDock.bottom - segPad }, 4, i, {} });
            }
        }

        // 底部按钮定位
        int btnY = ch - S(50);
        int expW = S(156);
        int canW = S(88);
        int btnH = S(34);
        if (btnExport) MoveWindow(btnExport, cw - pad - expW, btnY, expW, btnH, TRUE);
        if (btnCancel) MoveWindow(btnCancel, cw - pad - expW - S(10) - canW, btnY, canW, btnH, TRUE);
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

            // 头部标题区
            int pad = S(20);
            float badgeSz = 30.0f * sf;
            Gdiplus::SolidBrush hdrBadgeBr(ToGpColor(ThemePalette::AccentPillBg));
            g.FillEllipse(&hdrBadgeBr, static_cast<float>(pad), static_cast<float>(S(15)), badgeSz, badgeSz);
            DrawVectorIcon(g, VectorIconId::Export, static_cast<float>(pad) + 7.5f * sf, static_cast<float>(S(15)) + 7.5f * sf, 15.0f * sf, ThemePalette::Accent, 1.7f * sf);

            HGDIOBJ of = SelectObject(memDc, res.fontSection);
            SetTextColor(memDc, ThemePalette::TextPrimary);
            RECT tRc{ pad + S(40), S(12), cw - pad, S(34) };
            DrawTextW(memDc, Localization::TW("ExportDlg.Title").c_str(), -1, &tRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            SelectObject(memDc, res.fontSmall);
            SetTextColor(memDc, ThemePalette::TextSecondary);
            RECT subRc{ pad + S(40), S(33), cw - pad, S(51) };
            DrawTextW(memDc, Localization::TW("ExportDlg.Subtitle").c_str(), -1, &subRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            // Card 1: 模块选择
            DrawElevatedCard(g, rcCard1, 12.0f * sf);
            SelectObject(memDc, res.fontHeader);
            SetTextColor(memDc, ThemePalette::TextSecondary);
            RECT mLblRc{ rcCard1.left + S(16), rcCard1.top + S(10), rcCard1.right - S(16), rcCard1.top + S(30) };
            DrawTextW(memDc, Localization::TW("ExportDlg.ModuleLabel").c_str(), -1, &mLblRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            static constexpr const char* ModTitles[4] = {
                "ExportDlg.Mod.Flows", "ExportDlg.Mod.Overview", "ExportDlg.Mod.Audit", "ExportDlg.Mod.Watch"
            };
            static constexpr const char* ModDescs[4] = {
                "ExportDlg.Mod.FlowsDesc", "ExportDlg.Mod.OverviewDesc", "ExportDlg.Mod.AuditDesc", "ExportDlg.Mod.WatchDesc"
            };
            static constexpr VectorIconId ModIcons[4] = {
                VectorIconId::Layers, VectorIconId::Overview, VectorIconId::Audit, VectorIconId::Watchlist
            };

            for (size_t i = 0; i < regions.size(); ++i) {
                const auto& reg = regions[i];
                if (reg.kind != 1) continue;
                bool active = (static_cast<int>(opts.module) == reg.index);
                bool hover = (static_cast<int>(i) == hoveredIdx);
                COLORREF fill = active ? ThemePalette::AccentSoft : (hover ? ThemePalette::BgHover : ThemePalette::BgSurfaceAlt);
                COLORREF border = active ? ThemePalette::Accent : (hover ? ThemePalette::BorderStrong : ThemePalette::BorderSubtle);
                DrawRoundRectAA(g, reg.rect, 9.0f * sf, ToGpColor(fill), ToGpColor(border), active ? 1.5f : 1.0f);

                float bSz = 26.0f * sf;
                float bx = static_cast<float>(reg.rect.left + S(12));
                float by = static_cast<float>(reg.rect.top) + (static_cast<float>(reg.rect.bottom - reg.rect.top) - bSz) * 0.5f;
                Gdiplus::SolidBrush bbr(ToGpColor(active ? ThemePalette::AccentPillBg : ThemePalette::BgDockTrack));
                g.FillEllipse(&bbr, bx, by, bSz, bSz);
                DrawVectorIcon(g, ModIcons[reg.index], bx + 5.5f * sf, by + 5.5f * sf, 15.0f * sf,
                    active ? ThemePalette::Accent : ThemePalette::TextSecondary, 1.6f * sf);

                RECT mtRc{ reg.rect.left + S(46), reg.rect.top + S(10), reg.rect.right - S(10), reg.rect.top + S(31) };
                SelectObject(memDc, res.fontMedium);
                SetTextColor(memDc, active ? ThemePalette::AccentDark : ThemePalette::TextPrimary);
                DrawTextW(memDc, Localization::TW(ModTitles[reg.index]).c_str(), -1, &mtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

                RECT mdRc{ reg.rect.left + S(46), reg.rect.top + S(32), reg.rect.right - S(10), reg.rect.bottom - S(8) };
                SelectObject(memDc, res.fontSmall);
                SetTextColor(memDc, ThemePalette::TextSecondary);
                DrawTextW(memDc, Localization::TW(ModDescs[reg.index]).c_str(), -1, &mdRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            }

            // 上下文子维度分段坞 / 字段说明条
            if (opts.module == ExportModuleKind::RawFlows) {
                DrawRoundRectAA(g, rcSubDock, 8.0f * sf, ToGpColor(ThemePalette::BgSurfaceAlt), ToGpColor(ThemePalette::BorderSubtle), 1.0f);
                RECT hintRc{ rcSubDock.left + S(10), rcSubDock.top, rcSubDock.right - S(10), rcSubDock.bottom };
                SelectObject(memDc, res.fontSmall);
                SetTextColor(memDc, ThemePalette::TextSecondary);
                DrawTextW(memDc, Localization::TW("ExportDlg.FlowsFieldHint").c_str(), -1, &hintRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            } else {
                DrawRoundRectAA(g, rcSubDock, 8.0f * sf, ToGpColor(ThemePalette::BgDockTrack), ToGpColor(ThemePalette::BorderSubtle, 120), 1.0f);
                static constexpr const char* OvKeys[3] = { "Overview.Mode.Combined", "Overview.Mode.Process", "Overview.Mode.Host" };
                static constexpr const char* AuKeys[7] = {
                    "Audit.Dim.Process", "Audit.Dim.Host", "Audit.Dim.Ip",
                    "Audit.Dim.Port", "Audit.Dim.Rule", "Audit.Dim.Outbound", "Audit.Dim.Live"
                };
                static constexpr const char* WaKeys[2] = { "ExportDlg.Watch.Summary", "ExportDlg.Watch.Details" };

                for (size_t i = 0; i < regions.size(); ++i) {
                    const auto& reg = regions[i];
                    if (reg.kind != 2) continue;
                    bool active = (opts.subIndex == reg.index);
                    bool hover = (static_cast<int>(i) == hoveredIdx);
                    if (active) {
                        DrawRoundRectAA(g, reg.rect, 6.0f * sf, ToGpColor(ThemePalette::BgSurface), Gdiplus::Color(150, 226, 232, 240), 1.0f);
                    } else if (hover) {
                        DrawRoundRectAA(g, reg.rect, 6.0f * sf, Gdiplus::Color(145, 255, 255, 255), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    }
                    std::wstring txt;
                    if (opts.module == ExportModuleKind::OverviewRanking) txt = Localization::TW(OvKeys[reg.index]);
                    else if (opts.module == ExportModuleKind::AuditReport) txt = Localization::TW(AuKeys[reg.index]);
                    else if (opts.module == ExportModuleKind::Watchlist) txt = Localization::TW(WaKeys[reg.index]);

                    SelectObject(memDc, active ? res.fontHeader : res.fontSmall);
                    SetTextColor(memDc, active ? ThemePalette::Accent : ThemePalette::TextSecondary);
                    DrawTextW(memDc, txt.c_str(), -1, const_cast<LPRECT>(&reg.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                }
            }

            // Card 2: 流量口径 + 时间周期
            DrawElevatedCard(g, rcCard2, 12.0f * sf);
            SelectObject(memDc, res.fontMedium);
            SetTextColor(memDc, ThemePalette::TextPrimary);
            RECT scLbl{ rcCard2.left + S(16), rcScopeDock.top, rcScopeDock.left - S(8), rcScopeDock.bottom };
            DrawTextW(memDc, Localization::TW("ExportDlg.ScopeLabel").c_str(), -1, &scLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            DrawRoundRectAA(g, rcScopeDock, 8.0f * sf, ToGpColor(ThemePalette::BgDockTrack), ToGpColor(ThemePalette::BorderSubtle, 120), 1.0f);
            for (size_t i = 0; i < regions.size(); ++i) {
                const auto& reg = regions[i];
                if (reg.kind != 3) continue;
                bool active = (opts.scope == reg.tag);
                bool hover = (static_cast<int>(i) == hoveredIdx);
                if (active) {
                    DrawRoundRectAA(g, reg.rect, 6.0f * sf, ToGpColor(ThemePalette::BgSurface), Gdiplus::Color(150, 226, 232, 240), 1.0f);
                } else if (hover) {
                    DrawRoundRectAA(g, reg.rect, 6.0f * sf, Gdiplus::Color(145, 255, 255, 255), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                }
                const char* sk = "Kpi.AllTotal";
                if (reg.tag == "PROXY") sk = "Kpi.ProxyTotal";
                else if (reg.tag == "DIRECT") sk = "Kpi.DirectTotal";
                else if (reg.tag == "SYSTEM") sk = "Kpi.SystemTotal";
                SelectObject(memDc, active ? res.fontHeader : res.fontSmall);
                SetTextColor(memDc, active ? ThemePalette::TextPrimary : ThemePalette::TextSecondary);
                DrawTextW(memDc, Localization::TW(sk).c_str(), -1, const_cast<LPRECT>(&reg.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            }

            SelectObject(memDc, res.fontMedium);
            SetTextColor(memDc, ThemePalette::TextPrimary);
            RECT rgLbl{ rcCard2.left + S(16), rcRangeDock.top, rcRangeDock.left - S(8), rcRangeDock.bottom };
            DrawTextW(memDc, Localization::TW("ExportDlg.RangeLabel").c_str(), -1, &rgLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            if (IsLiveSelected()) {
                DrawRoundRectAA(g, rcRangeDock, 8.0f * sf, ToGpColor(ThemePalette::BgSurfaceAlt), ToGpColor(ThemePalette::BorderSubtle), 1.0f);
                RECT lrRc{ rcRangeDock.left + S(10), rcRangeDock.top, rcRangeDock.right - S(10), rcRangeDock.bottom };
                SelectObject(memDc, res.fontSmall);
                SetTextColor(memDc, ThemePalette::TextSecondary);
                DrawTextW(memDc, Localization::TW("ExportDlg.RangeLiveHint").c_str(), -1, &lrRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            } else {
                DrawRoundRectAA(g, rcRangeDock, 8.0f * sf, ToGpColor(ThemePalette::BgDockTrack), ToGpColor(ThemePalette::BorderSubtle, 120), 1.0f);
                static constexpr const char* RgKeys[4] = {
                    "Toolbar.Range.Today", "Toolbar.Range.7d", "Toolbar.Range.30d", "Toolbar.Range.All"
                };
                for (size_t i = 0; i < regions.size(); ++i) {
                    const auto& reg = regions[i];
                    if (reg.kind != 4) continue;
                    bool active = (opts.rangeIndex == reg.index);
                    bool hover = (static_cast<int>(i) == hoveredIdx);
                    if (active) {
                        DrawRoundRectAA(g, reg.rect, 6.0f * sf, ToGpColor(ThemePalette::BgSurface), Gdiplus::Color(150, 226, 232, 240), 1.0f);
                    } else if (hover) {
                        DrawRoundRectAA(g, reg.rect, 6.0f * sf, Gdiplus::Color(145, 255, 255, 255), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    }
                    SelectObject(memDc, active ? res.fontHeader : res.fontSmall);
                    SetTextColor(memDc, active ? ThemePalette::TextPrimary : ThemePalette::TextSecondary);
                    DrawTextW(memDc, Localization::TW(RgKeys[reg.index]).c_str(), -1, const_cast<LPRECT>(&reg.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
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
            for (const auto& reg : st->regions) {
                if (!PtInRect(&reg.rect, pt)) continue;
                bool changed = false;
                if (reg.kind == 1) {
                    auto nextMod = static_cast<ExportModuleKind>(reg.index);
                    if (st->opts.module != nextMod) {
                        st->opts.module = nextMod;
                        st->opts.subIndex = 0;
                        changed = true;
                    }
                } else if (reg.kind == 2 && st->opts.subIndex != reg.index) {
                    st->opts.subIndex = reg.index;
                    changed = true;
                } else if (reg.kind == 3 && st->opts.scope != reg.tag) {
                    st->opts.scope = reg.tag;
                    changed = true;
                } else if (reg.kind == 4 && st->opts.rangeIndex != reg.index) {
                    st->opts.rangeIndex = reg.index;
                    changed = true;
                }
                if (changed) {
                    RECT rc{};
                    GetClientRect(hwnd, &rc);
                    st->BuildLayout(rc.right - rc.left, rc.bottom - rc.top);
                    st->hoveredIdx = -1;
                    InvalidateRect(hwnd, nullptr, FALSE);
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
// DatePickerPopup (轻量 Fluent 2 自绘月历日期选择器)
// =========================================================================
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

SYSTEMTIME OffsetLocalDate(int deltaDays) {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{ { ft.dwLowDateTime, ft.dwHighDateTime } };
    int64_t delta = static_cast<int64_t>(deltaDays) * 86400LL * 10000000LL;
    if (delta >= 0) uli.QuadPart += static_cast<ULONGLONG>(delta);
    else if (uli.QuadPart > static_cast<ULONGLONG>(-delta)) uli.QuadPart -= static_cast<ULONGLONG>(-delta);
    ft.dwLowDateTime = uli.LowPart;
    ft.dwHighDateTime = uli.HighPart;
    FILETIME lft{};
    FileTimeToLocalFileTime(&ft, &lft);
    SYSTEMTIME out{};
    FileTimeToSystemTime(&lft, &out);
    return out;
}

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
            DrawRoundRectAA(g, rc, 10.0f * sf, ToGpColor(ThemePalette::BgSurface), ToGpColor(ThemePalette::BorderStrong), 1.0f);

            int pad = S(12);
            HGDIOBJ of = SelectObject(memDc, res.fontMedium);

            // 月份标题
            wchar_t monBuf[16];
            std::swprintf(monBuf, 16, L"%02d", viewMonth);
            std::wstring title = Localization::F2W("Calendar.MonthTitle", std::to_wstring(viewYear), monBuf);
            RECT titleRc{ pad + S(30), pad, cw - pad - S(30), pad + S(30) };
            SetTextColor(memDc, ThemePalette::TextPrimary);
            DrawTextW(memDc, title.c_str(), -1, &titleRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            // 星期标题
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

            // 底部分割线
            int sepY = ch - pad - S(34);
            Gdiplus::Pen sepPen(ToGpColor(ThemePalette::Hairline), 1.0f);
            g.DrawLine(&sepPen, static_cast<float>(pad), static_cast<float>(sepY), static_cast<float>(cw - pad), static_cast<float>(sepY));

            static constexpr const char* PresetKeys[3] = { "Calendar.DaysAgo7", "Calendar.DaysAgo30", "Calendar.Today" };
            for (size_t i = 0; i < hits.size(); ++i) {
                const auto& h = hits[i];
                bool hover = (static_cast<int>(i) == hoveredIdx);
                if (h.kind == 1 || h.kind == 2) {
                    if (hover) DrawRoundRectAA(g, h.rect, 6.0f * sf, ToGpColor(ThemePalette::BgMuted), ToGpColor(ThemePalette::BorderSubtle), 1.0f);
                    float icSz = 12.0f * sf;
                    float ix = static_cast<float>(h.rect.left) + (static_cast<float>(h.rect.right - h.rect.left) - icSz) * 0.5f;
                    float iy = static_cast<float>(h.rect.top) + (static_cast<float>(h.rect.bottom - h.rect.top) - icSz) * 0.5f;
                    DrawVectorIcon(g, h.kind == 1 ? VectorIconId::ChevronLeft : VectorIconId::ChevronRight,
                        ix, iy, icSz, hover ? ThemePalette::TextPrimary : ThemePalette::TextSecondary, 1.6f * sf);
                } else if (h.kind == 3) {
                    bool isSel = (viewYear == selected.wYear && viewMonth == selected.wMonth && h.val == selected.wDay);
                    bool isToday = (viewYear == today.wYear && viewMonth == today.wMonth && h.val == today.wDay);
                    if (isSel) {
                        DrawRoundRectAA(g, h.rect, 7.0f * sf, ToGpColor(ThemePalette::Accent), ToGpColor(ThemePalette::Accent, 0), 0.0f);
                    } else if (hover) {
                        DrawRoundRectAA(g, h.rect, 7.0f * sf, ToGpColor(ThemePalette::BgMuted), ToGpColor(ThemePalette::BorderSubtle), 1.0f);
                    } else if (isToday) {
                        DrawRoundRectAA(g, h.rect, 7.0f * sf, ToGpColor(ThemePalette::AccentSoft), ToGpColor(ThemePalette::Accent, 140), 1.0f);
                    }
                    SelectObject(memDc, isSel ? res.fontHeader : res.fontSmall);
                    SetTextColor(memDc, isSel ? RGB(255, 255, 255) : (isToday ? ThemePalette::Accent : ThemePalette::TextPrimary));
                    std::wstring ds = std::to_wstring(h.val);
                    DrawTextW(memDc, ds.c_str(), -1, const_cast<LPRECT>(&h.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                } else if (h.kind == 4) {
                    DrawRoundRectAA(g, h.rect, 6.0f * sf,
                        ToGpColor(hover ? ThemePalette::AccentSoft : ThemePalette::BgSurfaceAlt),
                        ToGpColor(hover ? ThemePalette::Accent : ThemePalette::BorderSubtle), 1.0f);
                    SelectObject(memDc, res.fontSmall);
                    SetTextColor(memDc, hover ? ThemePalette::Accent : ThemePalette::TextBody);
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
                    st->selected = OffsetLocalDate(delta);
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

} // namespace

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
    st.probeMode = probeMode;
    st.opts = initial;
    st.ClampSubIndex();
    auto scopes = st.AvailableScopes();
    if (std::find(scopes.begin(), scopes.end(), st.opts.scope) == scopes.end()) {
        st.opts.scope = "ALL";
    }
    st.opts.rangeIndex = std::clamp(st.opts.rangeIndex, 0, 3);

    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    st.res.Init(dpi);
    auto S = [&](int px) { return st.res.S(px); };

    int clientW = S(560);
    int clientH = S(464);
    RECT adj{ 0, 0, clientW, clientH };
    AdjustWindowRectEx(&adj, WS_POPUP | WS_CAPTION | WS_SYSMENU, FALSE, WS_EX_DLGMODALFRAME);
    int dlgW = adj.right - adj.left;
    int dlgH = adj.bottom - adj.top;

    HWND dlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME,
        L"TrafficLensExportCsvDlg",
        Localization::TW("ExportDlg.Title").c_str(),
        WS_POPUP | WS_CAPTION | WS_SYSMENU,
        0, 0, dlgW, dlgH,
        owner, nullptr, hInst, &st);
    if (!dlg) return false;

    BOOL darkMode = FALSE;
    DwmSetWindowAttribute(dlg, 20, &darkMode, sizeof(darkMode));
    COLORREF captionColor = ThemePalette::BgCanvas;
    DwmSetWindowAttribute(dlg, 35, &captionColor, sizeof(captionColor));
    COLORREF borderColor = ThemePalette::BorderSubtle;
    DwmSetWindowAttribute(dlg, 34, &borderColor, sizeof(borderColor));

    st.btnCancel = CreateWindowExW(0, L"BUTTON", Localization::TW("ExportDlg.Cancel").c_str(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0, 0, S(88), S(34), dlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_EXP_CANCEL)), hInst, nullptr);
    st.btnExport = CreateWindowExW(0, L"BUTTON", Localization::TW("ExportDlg.Confirm").c_str(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0, 0, S(156), S(34), dlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_EXP_CONFIRM)), hInst, nullptr);
    SendMessageW(st.btnCancel, WM_SETFONT, reinterpret_cast<WPARAM>(st.res.fontRegular), TRUE);
    SendMessageW(st.btnExport, WM_SETFONT, reinterpret_cast<WPARAM>(st.res.fontRegular), TRUE);

    RECT crc{};
    GetClientRect(dlg, &crc);
    st.BuildLayout(crc.right - crc.left, crc.bottom - crc.top);

    CenterDialogOnOwner(dlg, owner, dlgW, dlgH);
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

    GetLocalTime(&st.today);
    st.selected = (inOutDate.wYear >= 2000 && inOutDate.wMonth >= 1 && inOutDate.wMonth <= 12 && inOutDate.wDay >= 1 && inOutDate.wDay <= 31)
        ? inOutDate : st.today;
    st.viewYear = st.selected.wYear;
    st.viewMonth = st.selected.wMonth;

    int popW = S(268);
    int popH = S(284);

    RECT wa{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    int x = anchorScreenRect.left;
    int y = anchorScreenRect.bottom + S(4);
    if (y + popH > wa.bottom) y = anchorScreenRect.top - popH - S(4);
    if (x + popW > wa.right) x = wa.right - popW - S(8);
    if (x < wa.left) x = wa.left + S(8);

    HWND popup = CreateWindowExW(
        WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
        L"TrafficLensDatePickerPopup",
        L"",
        WS_POPUP,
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

} // namespace tl
