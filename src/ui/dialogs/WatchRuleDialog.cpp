#include "AppDialogs.h"
#include "DialogCommon.h"
#include "../../probes/WatchRuleMatcher.h"
#include "../../services/Localization.h"
#include <windows.h>
#include <commctrl.h>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <string>
#include <utility>
#include <vector>

namespace tl {

namespace {

constexpr double kMaxDailyQuotaMb = 1000000000.0; // 1 PB
constexpr double kMaxRateAlertMbps = 1000000.0;   // 1 TB/s

bool ParseNonNegativeDoubleW(const std::wstring& raw, double maxVal, double& outVal) {
    size_t start = 0;
    while (start < raw.size() && std::iswspace(raw[start])) ++start;
    size_t end = raw.size();
    while (end > start && std::iswspace(raw[end - 1])) --end;
    if (start == end) {
        outVal = 0.0;
        return true;
    }
    std::wstring trimmed = raw.substr(start, end - start);
    if (trimmed[0] == L'-' || trimmed[0] == L'+') return false;
    if (trimmed.size() >= 2 && trimmed[0] == L'0' && (trimmed[1] == L'x' || trimmed[1] == L'X')) return false;

    errno = 0;
    wchar_t* parseEnd = nullptr;
    double v = std::wcstod(trimmed.c_str(), &parseEnd);
    if (parseEnd != trimmed.c_str() + trimmed.size()) return false;
    if (errno == ERANGE || !std::isfinite(v) || v < 0.0 || v > maxVal) return false;
    outVal = v;
    return true;
}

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
    std::vector<dialogs::DlgInputField> inputs;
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
            RECT rc{};
            GetClientRect(hwnd, &rc);
            FillRect(hdc, &rc, st->res.brCanvas);
            return 1;
        }
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            dialogs::PaintModernDlgInputs(hdc, st->inputs, st->res.dpi);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_LBUTTONDOWN:
            if (dialogs::HandleModernDlgClickFocus(lParam, st->inputs)) return 0;
            break;
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX:
            return dialogs::HandleEditCtlColor(reinterpret_cast<HDC>(wParam), reinterpret_cast<HWND>(lParam), st->res);
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLORDLG:
            return dialogs::HandleCanvasCtlColor(reinterpret_cast<HDC>(wParam), st->res);
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);
            if (dialogs::HandleModernDlgEditFocus(hwnd, code, reinterpret_cast<HWND>(lParam), st->inputs)) return 0;
            if (id == IDC_W_SAVE || id == IDOK) {
                WatchRule r = st->result;
                if (r.id.empty()) r.id = GenerateShortId();
                r.name = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtName)));
                r.ipOrCidr = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtIp)));
                r.portSpec = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtPort)));
                int pIdx = static_cast<int>(SendMessageW(st->cmbProto, CB_GETCURSEL, 0, 0));
                r.protocol = pIdx == 1 ? "TCP" : (pIdx == 2 ? "UDP" : "ALL");
                r.processFilter = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtProc)));
                r.hostFilter = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtHost)));
                r.outboundFilter = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtOutbound)));
                r.excludeProcessFilter = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtExclProc)));
                r.excludeHostFilter = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtExclHost)));

                double quotaMb = 0.0;
                if (!ParseNonNegativeDoubleW(dialogs::GetEditTextW(st->edtQuotaMb), kMaxDailyQuotaMb, quotaMb)) {
                    bool isEn = (Localization::CurrentLanguage() == "en-US");
                    std::wstring errMsg = Localization::TW("WatchDlg.QuotaMb") +
                        (isEn ? L": invalid number (0 - 1000000000)." : L"：无效数值（0 - 1000000000）。");
                    MessageBoxW(hwnd, errMsg.c_str(), Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONWARNING);
                    SetFocus(st->edtQuotaMb);
                    SendMessageW(st->edtQuotaMb, EM_SETSEL, 0, -1);
                    return 0;
                }
                double rateMbps = 0.0;
                if (!ParseNonNegativeDoubleW(dialogs::GetEditTextW(st->edtRateMbps), kMaxRateAlertMbps, rateMbps)) {
                    bool isEn = (Localization::CurrentLanguage() == "en-US");
                    std::wstring errMsg = Localization::TW("WatchDlg.RateMbps") +
                        (isEn ? L": invalid number (0 - 1000000)." : L"：无效数值（0 - 1000000）。");
                    MessageBoxW(hwnd, errMsg.c_str(), Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONWARNING);
                    SetFocus(st->edtRateMbps);
                    SendMessageW(st->edtRateMbps, EM_SETSEL, 0, -1);
                    return 0;
                }
                r.dailyQuotaBytes = (quotaMb > 0.0) ? static_cast<int64_t>(std::llround(quotaMb * 1024.0 * 1024.0)) : 0;
                r.rateAlertBps = (rateMbps > 0.0) ? static_cast<int64_t>(std::llround(rateMbps * 1024.0 * 1024.0)) : 0;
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

bool ShowWatchRuleDialog(HINSTANCE hInst, HWND owner, const WatchRule& initialRule, WatchRule& outRule) {
    dialogs::RegisterDialogClass(hInst, L"TrafficLensWatchRuleDlgV2", &WatchDlgProc);

    WatchDlgState st;
    st.result = initialRule;
    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    const auto& th = ThemeManager::Colors();
    st.res.Init(dpi, th.bgCanvas, th.bgSurface, th.bgSurfaceAlt, th.bgMuted);
    auto S = [&](int px) { return st.res.S(px); };

    int clientW = S(540);
    int clientH = S(374);
    constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
    SIZE wndSz = dialogs::CalcClampedDialogSize(owner, clientW, clientH, style, exStyle, dpi);

    HWND dlg = CreateWindowExW(exStyle, L"TrafficLensWatchRuleDlgV2",
        Localization::TW("WatchDlg.Title").c_str(), style, 0, 0, wndSz.cx, wndSz.cy, owner, nullptr, hInst, &st);
    if (!dlg) return false;
    dialogs::ApplyDialogDarkChrome(dlg);

    auto mkCtrl = [&](const wchar_t* cls, const wchar_t* txt, DWORD cStyle, int x, int y, int w, int h, int id) {
        return dialogs::CreateDlgControl(dlg, hInst, st.res, cls, txt, cStyle, x, y, w, h, id);
    };

    int pad = S(18), lblW = S(116), ctrlX = pad + lblW + S(8), ctrlW = clientW - ctrlX - pad, y = S(14), rowH = S(34), editH = S(28);
    auto addEditRow = [&](const char* lblKey, const std::string& val, const std::wstring& cue, int id) {
        mkCtrl(L"STATIC", Localization::TW(lblKey).c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, editH, 0);
        HWND e = dialogs::CreateModernDlgEdit(dlg, hInst, st.res, st.inputs, Utf8ToWide(val).c_str(), ES_AUTOHSCROLL | WS_TABSTOP, ctrlX, y, ctrlW, editH, id);
        if (!cue.empty()) SendMessageW(e, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(cue.c_str()));
        y += rowH;
        return e;
    };

    st.edtName = addEditRow("WatchDlg.Name", initialRule.name, Localization::TW("WatchDlg.CueName"), IDC_W_NAME);
    st.edtIp   = addEditRow("WatchDlg.Ip",   initialRule.ipOrCidr, L"198.51.100.0/24, 10.0.0.1", IDC_W_IP);

    // 端口 + 协议同行排布
    {
        int colGap = S(12);
        int protoLblW = S(58);
        int protoBoxW = S(96);
        int portW = std::max(S(110), ctrlW - colGap - protoLblW - S(6) - protoBoxW);
        mkCtrl(L"STATIC", Localization::TW("WatchDlg.Port").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, editH, 0);
        st.edtPort = dialogs::CreateModernDlgEdit(dlg, hInst, st.res, st.inputs, Utf8ToWide(initialRule.portSpec).c_str(), ES_AUTOHSCROLL | WS_TABSTOP, ctrlX, y, portW, editH, IDC_W_PORT);
        SendMessageW(st.edtPort, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"443, 8000-9000"));

        int px = ctrlX + portW + colGap;
        mkCtrl(L"STATIC", Localization::TW("WatchDlg.Protocol").c_str(), SS_RIGHT | SS_CENTERIMAGE, px, y, protoLblW, S(24), 0);
        st.cmbProto = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, px + protoLblW + S(6), y, clientW - pad - (px + protoLblW + S(6)), S(120), IDC_W_PROTO);
        SendMessageW(st.cmbProto, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"ALL"));
        SendMessageW(st.cmbProto, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"TCP"));
        SendMessageW(st.cmbProto, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"UDP"));
        SendMessageW(st.cmbProto, CB_SETCURSEL, EqualsIgnoreCase(initialRule.protocol, "TCP") ? 1 : (EqualsIgnoreCase(initialRule.protocol, "UDP") ? 2 : 0), 0);
        y += rowH;
    }

    st.edtProc     = addEditRow("WatchDlg.Process",  initialRule.processFilter,        L"chrome.exe, node.exe",                  IDC_W_PROC);
    st.edtHost     = addEditRow("WatchDlg.Host",     initialRule.hostFilter,           L"github.com, api.example.com",           IDC_W_HOST);
    st.edtOutbound = addEditRow("WatchDlg.Outbound", initialRule.outboundFilter,       L"DIRECT, Node-JP",                       IDC_W_OUTBOUND);
    st.edtExclProc = addEditRow("WatchDlg.ExclProc", initialRule.excludeProcessFilter, Localization::TW("WatchDlg.CueExclProc"), IDC_W_EXCL_PROC);
    st.edtExclHost = addEditRow("WatchDlg.ExclHost", initialRule.excludeHostFilter,    Localization::TW("WatchDlg.CueExclHost"), IDC_W_EXCL_HOST);

    // 日配额 + 速率告警同行排布
    {
        char qBuf[32]{}, rBuf[32]{};
        if (initialRule.dailyQuotaBytes > 0) std::snprintf(qBuf, sizeof(qBuf), "%.0f", initialRule.dailyQuotaBytes / (1024.0 * 1024.0));
        if (initialRule.rateAlertBps > 0) std::snprintf(rBuf, sizeof(rBuf), "%.1f", initialRule.rateAlertBps / (1024.0 * 1024.0));
        std::wstring cueOff = Localization::TW("WatchDlg.CueOff");

        int colGap = S(12);
        int rateLblW = S(104);
        int halfInpW = std::max(S(76), (ctrlW - colGap - rateLblW - S(6)) / 2);
        mkCtrl(L"STATIC", Localization::TW("WatchDlg.QuotaMb").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, editH, 0);
        st.edtQuotaMb = dialogs::CreateModernDlgEdit(dlg, hInst, st.res, st.inputs, Utf8ToWide(qBuf).c_str(), ES_AUTOHSCROLL | WS_TABSTOP, ctrlX, y, halfInpW, editH, IDC_W_QUOTA);
        SendMessageW(st.edtQuotaMb, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(cueOff.c_str()));

        int rx = ctrlX + halfInpW + colGap;
        mkCtrl(L"STATIC", Localization::TW("WatchDlg.RateMbps").c_str(), SS_RIGHT | SS_CENTERIMAGE, rx, y, rateLblW, editH, 0);
        int rateEdX = rx + rateLblW + S(6);
        st.edtRateMbps = dialogs::CreateModernDlgEdit(dlg, hInst, st.res, st.inputs, Utf8ToWide(rBuf).c_str(), ES_AUTOHSCROLL | WS_TABSTOP, rateEdX, y, std::max(S(64), clientW - pad - rateEdX), editH, IDC_W_RATE);
        SendMessageW(st.edtRateMbps, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(cueOff.c_str()));
        y += rowH + S(6);
    }

    int btnH = S(30);
    int footY = std::min(y, clientH - pad - btnH);
    st.chkEnabled = mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Enabled").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, pad, footY + (btnH - S(22)) / 2, S(180), S(22), IDC_W_ENABLED);
    SendMessageW(st.chkEnabled, BM_SETCHECK, initialRule.enabled ? BST_CHECKED : BST_UNCHECKED, 0);

    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Cancel").c_str(), BS_OWNERDRAW | WS_TABSTOP, clientW - pad - S(176), footY, S(84), btnH, IDC_W_CANCEL);
    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Save").c_str(), BS_OWNERDRAW | WS_TABSTOP, clientW - pad - S(84), footY, S(84), btnH, IDC_W_SAVE);

    dialogs::CenterOnOwner(dlg, owner, wndSz.cx, wndSz.cy);
    if (!dialogs::RunModalLoop(owner, dlg, st.done)) return false;
    if (st.accepted) {
        outRule = std::move(st.result);
        return true;
    }
    return false;
}

} // namespace tl
