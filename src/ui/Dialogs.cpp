#include "Dialogs.h"
#include "Theme.h"
#include "VectorIcons.h"
#include "../probes/WatchRuleMatcher.h"
#include "../services/Localization.h"
#include "../../res/resource.h"
#include <commctrl.h>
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

} // namespace tl
