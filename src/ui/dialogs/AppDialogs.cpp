#include "AppDialogs.h"
#include "DialogCommon.h"
#include "../Theme.h"
#include "../../probes/WatchRuleMatcher.h"
#include "../../services/Localization.h"
#include <windows.h>
#include <algorithm>
#include <atomic>
#include <set>
#include <string>
#include <vector>

namespace tl {

namespace {

std::atomic<TelemetryCoordinator*> g_appDialogsCoordinator{ nullptr };

// =========================================================================
// RuleBuilderDialog
// =========================================================================
struct RuleDlgState {
    RuleCandidateContext ctx;
    std::string rootDomain;
    std::vector<std::string> liveGroups;
    int preferredKernel = 0;
    bool processProxyActive = false;
    UiResources res;
    bool done = false;

    HWND hwnd = nullptr;
    HWND cmbKernel = nullptr, cmbMatch = nullptr, edtValue = nullptr, cmbTarget = nullptr, edtPreview = nullptr, lblStatus = nullptr;
    std::vector<dialogs::DlgInputField> inputs;

    void PopulateTargets() {
        int kIdx = static_cast<int>(SendMessageW(cmbKernel, CB_GETCURSEL, 0, 0));
        if (kIdx < 0) kIdx = 0;
        preferredKernel = kIdx;
        auto presets = ProxyRuleGenerator::GetPresetTargets(static_cast<ProxyKernelType>(kIdx));
        std::wstring prev = dialogs::GetEditTextW(cmbTarget);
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
        std::string val = WideToUtf8(dialogs::GetEditTextW(edtValue));
        std::string target = WideToUtf8(dialogs::GetEditTextW(cmbTarget));
        std::string rule = ProxyRuleGenerator::Generate(
            static_cast<ProxyKernelType>(kIdx),
            static_cast<RuleMatchKind>(mIdx),
            val,
            target,
            processProxyActive);
        SetWindowTextW(edtPreview, Utf8ToWide(rule).c_str());
    }
};

constexpr int IDC_R_CHIP_ROOT   = 2100;
constexpr int IDC_R_CHIP_HOST   = 2101;
constexpr int IDC_R_CHIP_PROC   = 2102;
constexpr int IDC_R_CHIP_IP     = 2103;
constexpr int IDC_R_CHIP_PORT   = 2104;
constexpr int IDC_R_CHIP_SRCIP  = 2112;
constexpr int IDC_R_CHIP_INPORT = 2113;
constexpr int IDC_R_KERNEL      = 2105;
constexpr int IDC_R_MATCH       = 2106;
constexpr int IDC_R_VALUE       = 2107;
constexpr int IDC_R_TARGET      = 2108;
constexpr int IDC_R_PREVIEW     = 2109;
constexpr int IDC_R_COPY        = 2110;
constexpr int IDC_R_CLOSE       = 2111;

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
        case WM_CTLCOLORDLG: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            HWND ctrl = reinterpret_cast<HWND>(lParam);
            if (ctrl == st->edtPreview) {
                SetBkColor(hdc, th.bgSurface);
                SetTextColor(hdc, th.textPrimary);
                return reinterpret_cast<LRESULT>(st->res.brSurface);
            }
            return dialogs::HandleCanvasCtlColor(hdc, st->res);
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);
            if (dialogs::HandleModernDlgEditFocus(hwnd, code, reinterpret_cast<HWND>(lParam), st->inputs)) return 0;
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
                std::wstring txt = dialogs::GetEditTextW(st->edtPreview);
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

} // namespace

namespace dialogs {

TelemetryCoordinator* GetAppDialogsCoordinator() {
    return g_appDialogsCoordinator.load(std::memory_order_acquire);
}

} // namespace dialogs

void SetAppDialogsCoordinator(TelemetryCoordinator* coordinator) {
    g_appDialogsCoordinator.store(coordinator, std::memory_order_release);
}

void ShowRuleBuilderDialog(
    HINSTANCE hInst,
    HWND owner,
    const RuleCandidateContext& ctx,
    const std::string& preferredDimension,
    const std::vector<std::string>& liveProxyGroups,
    int& inOutPreferredKernel,
    bool processProxyActive) {
    dialogs::RegisterDialogClass(hInst, L"TrafficLensRuleBuilderDlgV2", &RuleDlgProc);

    RuleDlgState st;
    st.ctx = ctx;
    st.liveGroups = liveProxyGroups;
    st.preferredKernel = std::clamp(inOutPreferredKernel, 0, 3);
    st.processProxyActive = processProxyActive;
    if (!st.processProxyActive) {
        if (auto* coord = dialogs::GetAppDialogsCoordinator()) {
            st.processProxyActive = coord->IsProcessProxyActive();
        }
    }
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

    int clientW = S(560);
    int pad = S(18), chipH = S(26), chipGap = S(6), chipRowGap = S(6);

    struct ChipSpec { const char* key; int id; int minW; int w = 0; int row = 0; int x = 0; };
    std::vector<ChipSpec> chipSpecs;
    if (hasRootChip) chipSpecs.push_back({ "RuleDlg.ChipRoot", IDC_R_CHIP_ROOT, S(74) });
    if (hasFullHostChip) chipSpecs.push_back({ "RuleDlg.ChipHost", IDC_R_CHIP_HOST, S(82) });
    if (ProxyRuleGenerator::IsUsableValue(ctx.process)) chipSpecs.push_back({ "RuleDlg.ChipProcess", IDC_R_CHIP_PROC, S(72) });
    if (ProxyRuleGenerator::IsUsableValue(ctx.destIp)) chipSpecs.push_back({ "RuleDlg.ChipIp", IDC_R_CHIP_IP, S(78) });
    if (ctx.destPort > 0) chipSpecs.push_back({ "RuleDlg.ChipPort", IDC_R_CHIP_PORT, S(64) });
    if (hasSrcIpChip) chipSpecs.push_back({ "RuleDlg.ChipSrcIp", IDC_R_CHIP_SRCIP, S(74) });
    if (hasInPortChip) chipSpecs.push_back({ "RuleDlg.ChipInPort", IDC_R_CHIP_INPORT, S(74) });

    int chipRows = 0;
    if (!chipSpecs.empty()) {
        HDC measDc = GetDC(owner);
        HGDIOBJ measOldF = measDc ? SelectObject(measDc, st.res.fontRegular) : nullptr;
        int cx = pad;
        int curRow = 0;
        for (auto& cs : chipSpecs) {
            std::wstring lbl = Localization::TW(cs.key);
            SIZE sz{ cs.minW, S(16) };
            if (measDc) GetTextExtentPoint32W(measDc, lbl.c_str(), static_cast<int>(lbl.size()), &sz);
            cs.w = std::max<int>(cs.minW, static_cast<int>(sz.cx) + S(24));
            if (cx > pad && cx + cs.w > clientW - pad) {
                ++curRow;
                cx = pad;
            }
            cs.row = curRow;
            cs.x = cx;
            cx += cs.w + chipGap;
        }
        if (measDc) {
            if (measOldF) SelectObject(measDc, measOldF);
            ReleaseDC(owner, measDc);
        }
        chipRows = curRow + 1;
    }

    int chipsTotalH = chipRows > 0 ? (chipRows * chipH + (chipRows - 1) * chipRowGap + S(12)) : 0;
    int clientH = S(308) + chipsTotalH;
    constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
    SIZE wndSz = dialogs::CalcClampedDialogSize(owner, clientW, clientH, style, exStyle, dpi);

    HWND dlg = CreateWindowExW(exStyle, L"TrafficLensRuleBuilderDlgV2",
        Localization::TW("RuleDlg.Title").c_str(), style, 0, 0, wndSz.cx, wndSz.cy, owner, nullptr, hInst, &st);
    if (!dlg) return;
    dialogs::ApplyDialogDarkChrome(dlg);

    auto mkCtrl = [&](const wchar_t* cls, const wchar_t* txt, DWORD cStyle, DWORD cExStyle, int x, int y, int w, int h, int id, HFONT font = nullptr) {
        return dialogs::CreateDlgControl(dlg, hInst, st.res, cls, txt, cStyle, x, y, w, h, id, font, cExStyle);
    };

    int y = S(16);
    for (const auto& cs : chipSpecs) {
        std::wstring lbl = Localization::TW(cs.key);
        mkCtrl(L"BUTTON", lbl.c_str(), BS_OWNERDRAW, 0, cs.x, y + cs.row * (chipH + chipRowGap), cs.w, chipH, cs.id);
    }
    y += chipsTotalH;

    int lblW = S(116), ctrlX = pad + lblW + S(8), ctrlW = clientW - ctrlX - pad, rowH = S(34);
    mkCtrl(L"STATIC", Localization::TW("RuleDlg.Kernel").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(24), 0);
    st.cmbKernel = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, 0, ctrlX, y, ctrlW, S(150), IDC_R_KERNEL);
    SendMessageW(st.cmbKernel, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Clash / Mihomo (YAML)"));
    SendMessageW(st.cmbKernel, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"sing-box (JSON)"));
    SendMessageW(st.cmbKernel, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Surge / Loon"));
    SendMessageW(st.cmbKernel, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"V2Ray / Xray (JSON)"));
    SendMessageW(st.cmbKernel, CB_SETCURSEL, st.preferredKernel, 0);
    y += rowH;

    mkCtrl(L"STATIC", Localization::TW("RuleDlg.MatchType").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(24), 0);
    st.cmbMatch = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, 0, ctrlX, y, ctrlW, S(200), IDC_R_MATCH);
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

    mkCtrl(L"STATIC", Localization::TW("RuleDlg.Value").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(28), 0);
    st.edtValue = dialogs::CreateModernDlgEdit(dlg, hInst, st.res, st.inputs, L"", ES_AUTOHSCROLL | WS_TABSTOP, ctrlX, y, ctrlW, S(28), IDC_R_VALUE);
    y += rowH;

    mkCtrl(L"STATIC", Localization::TW("RuleDlg.Target").c_str(), SS_LEFT | SS_CENTERIMAGE, 0, pad, y, lblW, S(24), 0);
    st.cmbTarget = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWN | CBS_AUTOHSCROLL | WS_TABSTOP, 0, ctrlX, y, ctrlW, S(160), IDC_R_TARGET);
    y += rowH + S(2);

    mkCtrl(L"STATIC", Localization::TW("RuleDlg.Preview").c_str(), SS_LEFT, 0, pad, y, ctrlW, S(20), 0, st.res.fontMedium);
    y += S(22);
    int btnH = S(30);
    int footY = clientH - pad - btnH;
    int previewH = std::max(S(46), std::min(S(64), footY - S(10) - y));
    st.edtPreview = dialogs::CreateModernDlgEdit(dlg, hInst, st.res, st.inputs, L"", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL, pad, y, clientW - pad * 2, previewH, IDC_R_PREVIEW, st.res.fontMono);

    st.lblStatus = mkCtrl(L"STATIC", L"", SS_LEFT | SS_CENTERIMAGE, 0, pad, footY, S(230), btnH, 0);
    mkCtrl(L"BUTTON", Localization::TW("RuleDlg.Copy").c_str(), BS_OWNERDRAW | WS_TABSTOP, 0, clientW - pad - S(184), footY, S(96), btnH, IDC_R_COPY);
    mkCtrl(L"BUTTON", Localization::TW("RuleDlg.Close").c_str(), BS_OWNERDRAW | WS_TABSTOP, 0, clientW - pad - S(80), footY, S(80), btnH, IDC_R_CLOSE);

    auto [defKind, defVal] = ProxyRuleGenerator::InferDefaultRule(ctx, preferredDimension);
    if (defKind == RuleMatchKind::DomainSuffix && !st.rootDomain.empty()) defVal = st.rootDomain;
    SendMessageW(st.cmbMatch, CB_SETCURSEL, static_cast<WPARAM>(defKind), 0);
    SetWindowTextW(st.edtValue, Utf8ToWide(defVal).c_str());
    st.PopulateTargets();
    st.UpdatePreview();

    dialogs::CenterOnOwner(dlg, owner, wndSz.cx, wndSz.cy);
    dialogs::RunModalLoop(owner, dlg, st.done);
    inOutPreferredKernel = st.preferredKernel;
}

} // namespace tl
