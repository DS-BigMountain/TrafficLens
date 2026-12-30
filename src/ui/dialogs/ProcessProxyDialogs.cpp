#include "AppDialogs.h"
#include "DialogCommon.h"
#include "../Theme.h"
#include "../UiHelpers.h"
#include "../widgets/VirtualListView.h"
#include "../../services/Localization.h"
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace tl {

namespace {

// =========================================================================
// 1. ProcessProxyGroupDialog
// =========================================================================
constexpr int IDC_PPG_NAME        = 2491;
constexpr int IDC_PPG_PORT        = 2492;
constexpr int IDC_PPG_ENABLED     = 2493;
constexpr int IDC_PPG_NOTE        = 2494;
constexpr int IDC_PPG_COPY_YAML   = 2495;
constexpr int IDC_PPG_SAVE        = 2496;
constexpr int IDC_PPG_CANCEL      = 2497;
constexpr int IDC_PPG_CLASH_GROUP = 2498;

struct PpGroupDlgState {
    UiResources res;
    ProcessProxyGroup result;
    int suggestedPort = 7895;
    std::vector<int> occupiedPorts;
    bool done = false;
    bool accepted = false;
    HWND edtName = nullptr;
    HWND edtPort = nullptr;
    HWND cmbClashGroup = nullptr;
    HWND lblListeners = nullptr;
    HWND chkEnabled = nullptr;
    HWND edtNote = nullptr;
    HWND btnCopyYaml = nullptr;
    std::vector<dialogs::DlgInputField> inputs;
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
            HWND ctl = reinterpret_cast<HWND>(lParam);
            return dialogs::HandleCanvasCtlColor(reinterpret_cast<HDC>(wParam), st->res, ctl && ctl == st->lblListeners);
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);
            if (dialogs::HandleModernDlgEditFocus(hwnd, code, reinterpret_cast<HWND>(lParam), st->inputs)) return 0;
            if (id == IDC_PPG_COPY_YAML) {
                std::string name = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtName)));
                std::string portTxt = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtPort)));
                int port = 0;
                if (!portTxt.empty()) {
                    port = std::atoi(portTxt.c_str());
                }
                if (port < 1 || port > 65535) {
                    port = (st->suggestedPort >= 1 && st->suggestedPort <= 65535) ? st->suggestedPort : 7895;
                    SetWindowTextW(st->edtPort, std::to_wstring(port).c_str());
                }
                std::string clashGrp = st->cmbClashGroup ? TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->cmbClashGroup))) : std::string{};
                CopyTextToClipboard(hwnd, BuildClashListenerYaml(name, port, clashGrp));
                if (st->btnCopyYaml) {
                    SetWindowTextW(st->btnCopyYaml, Localization::TW("RedirectGroupDlg.CopiedYaml").c_str());
                }
                return 0;
            }
            if (id == IDC_PPG_SAVE || id == IDOK) {
                std::string name = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtName)));
                if (name.empty()) {
                    MessageBoxW(hwnd, Localization::TW("RedirectGroupDlg.EmptyName").c_str(),
                        Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONWARNING);
                    return 0;
                }
                std::string portTxt = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtPort)));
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
                st->result.note = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtNote)));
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

// =========================================================================
// 2. RunningProcessPickerDialog
// =========================================================================
constexpr int IDC_RP_SEARCH   = 2551;
constexpr int IDC_RP_REFRESH  = 2552;
constexpr int IDC_RP_LIST     = 2553;
constexpr int IDC_RP_USE_NAME = 2554;
constexpr int IDC_RP_USE_PATH = 2555;
constexpr int IDC_RP_USE_DIR  = 2556;
constexpr int IDC_RP_CANCEL   = 2557;
constexpr UINT WM_RP_PROCS_LOADED = WM_APP + 51;

struct AsyncProcLoadContext {
    std::atomic<bool> alive{ true };
    std::mutex mu;
    uint64_t latestGen = 0;
    HWND hwnd = nullptr;
    std::vector<RunningProcessEntry> pendingEntries;
    uint64_t pendingGen = 0;
    bool hasPending = false;
};

struct RunningProcPickerState {
    UiResources res;
    TelemetryCoordinator* coordinator = nullptr;
    std::shared_ptr<AsyncProcLoadContext> asyncCtx = std::make_shared<AsyncProcLoadContext>();
    std::vector<RunningProcessEntry> allEntries;
    std::vector<size_t> filteredIndices;
    ProcessProxyMatchMode chosenMode = ProcessProxyMatchMode::ProcessName;
    std::string chosenTarget;
    bool done = false;
    bool accepted = false;
    HWND hwnd = nullptr;
    HWND edtSearch = nullptr;
    HWND btnRefresh = nullptr;
    HWND lvProcs = nullptr;
    RECT rcListFrame{};
    std::vector<dialogs::DlgInputField> inputs;

    ~RunningProcPickerState() { CancelAsyncLoads(); }

    void CancelAsyncLoads() {
        if (!asyncCtx) return;
        asyncCtx->alive.store(false, std::memory_order_release);
        std::lock_guard<std::mutex> lk(asyncCtx->mu);
        asyncCtx->hwnd = nullptr;
        asyncCtx->pendingEntries.clear();
        asyncCtx->hasPending = false;
    }

    void ReloadProcesses() {
        if (!coordinator) {
            allEntries.clear();
            ApplyFilter();
            return;
        }
        uint64_t gen = 0;
        {
            std::lock_guard<std::mutex> lk(asyncCtx->mu);
            if (!asyncCtx->alive.load(std::memory_order_acquire) || !asyncCtx->hwnd) return;
            gen = ++asyncCtx->latestGen;
        }
        if (btnRefresh) EnableWindow(btnRefresh, FALSE);
        try {
            std::thread([coord = coordinator, ctx = asyncCtx, gen]() {
                if (!ctx->alive.load(std::memory_order_acquire)) return;
                std::vector<RunningProcessEntry> entries = coord->ListRunningProcesses();
                if (!ctx->alive.load(std::memory_order_acquire)) return;
                std::sort(entries.begin(), entries.end(), [](const RunningProcessEntry& a, const RunningProcessEntry& b) {
                    int c = _stricmp(a.name.c_str(), b.name.c_str());
                    if (c != 0) return c < 0;
                    return a.pid < b.pid;
                });
                std::lock_guard<std::mutex> lk(ctx->mu);
                if (!ctx->alive.load(std::memory_order_acquire) || gen != ctx->latestGen || !ctx->hwnd) return;
                ctx->pendingEntries = std::move(entries);
                ctx->pendingGen = gen;
                ctx->hasPending = true;
                PostMessageW(ctx->hwnd, WM_RP_PROCS_LOADED, static_cast<WPARAM>(gen), 0);
            }).detach();
        } catch (...) {
            if (btnRefresh) EnableWindow(btnRefresh, TRUE);
        }
    }

    void ApplyFilter() {
        std::string kw = edtSearch ? TrimAscii(WideToUtf8(dialogs::GetEditTextW(edtSearch))) : std::string{};
        filteredIndices.clear();
        for (size_t i = 0; i < allEntries.size(); ++i) {
            const auto& e = allEntries[i];
            if (kw.empty() ||
                ContainsIgnoreCase(e.name, kw) ||
                ContainsIgnoreCase(e.fullPath, kw) ||
                ContainsIgnoreCase(std::to_string(e.pid), kw)) {
                filteredIndices.push_back(i);
            }
        }
        if (!lvProcs) return;
        SendMessageW(lvProcs, WM_SETREDRAW, FALSE, 0);
        ListView_DeleteAllItems(lvProcs);
        for (size_t i = 0; i < filteredIndices.size(); ++i) {
            const auto& e = allEntries[filteredIndices[i]];
            std::wstring wName = Utf8ToWide(e.name);
            std::wstring wPid = std::to_wstring(e.pid);
            std::wstring wPath = Utf8ToWide(e.fullPath.empty() ? "-" : e.fullPath);
            LVITEMW item{};
            item.mask = LVIF_TEXT;
            item.iItem = static_cast<int>(i);
            item.pszText = const_cast<LPWSTR>(wName.c_str());
            ListView_InsertItem(lvProcs, &item);
            ListView_SetItemText(lvProcs, static_cast<int>(i), 1, const_cast<LPWSTR>(wPid.c_str()));
            ListView_SetItemText(lvProcs, static_cast<int>(i), 2, const_cast<LPWSTR>(wPath.c_str()));
        }
        if (!filteredIndices.empty()) {
            ListView_SetItemState(lvProcs, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        }
        SendMessageW(lvProcs, WM_SETREDRAW, TRUE, 0);
        InvalidateRect(lvProcs, nullptr, TRUE);
    }

    bool AcceptSelected(ProcessProxyMatchMode mode) {
        int sel = lvProcs ? ListView_GetNextItem(lvProcs, -1, LVNI_SELECTED) : -1;
        if (sel < 0 || sel >= static_cast<int>(filteredIndices.size())) {
            MessageBoxW(hwnd, Localization::TW("ProcPickerDlg.SelectFirst").c_str(),
                Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONINFORMATION);
            return false;
        }
        const auto& e = allEntries[filteredIndices[static_cast<size_t>(sel)]];
        if (mode == ProcessProxyMatchMode::ProcessName) {
            if (e.name.empty()) return false;
            chosenMode = ProcessProxyMatchMode::ProcessName;
            chosenTarget = e.name;
        } else if (mode == ProcessProxyMatchMode::FullPath) {
            if (e.fullPath.empty()) {
                MessageBoxW(hwnd, Localization::TW("ProcPickerDlg.NoPath").c_str(),
                    Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONWARNING);
                return false;
            }
            chosenMode = ProcessProxyMatchMode::FullPath;
            chosenTarget = e.fullPath;
        } else {
            std::string dir = TrimAscii(e.directory);
            if (dir.empty() && !e.fullPath.empty()) {
                size_t slash = e.fullPath.find_last_of("\\/");
                if (slash != std::string::npos) dir = e.fullPath.substr(0, slash);
            }
            if (dir.empty()) {
                MessageBoxW(hwnd, Localization::TW("ProcPickerDlg.NoPath").c_str(),
                    Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONWARNING);
                return false;
            }
            chosenMode = ProcessProxyMatchMode::Directory;
            chosenTarget = dir;
        }
        accepted = true;
        done = true;
        return true;
    }
};

LRESULT CALLBACK RunningProcPickerDlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<RunningProcPickerState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        st = static_cast<RunningProcPickerState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        st->hwnd = hwnd;
        if (st->asyncCtx) {
            std::lock_guard<std::mutex> lk(st->asyncCtx->mu);
            st->asyncCtx->hwnd = hwnd;
        }
        return TRUE;
    }
    if (!st) return DefWindowProcW(hwnd, msg, wParam, lParam);
    const auto& th = ThemeManager::Colors();

    switch (msg) {
        case WM_DRAWITEM: {
            auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lParam);
            ModernButtonKind kind = (dis->CtlID == IDC_RP_USE_NAME) ? ModernButtonKind::Primary : ModernButtonKind::Secondary;
            DrawModernButtonGdiPlus(dis, kind, VectorIconId::None, st->res.fontSmall, th.bgCanvas, st->res.dpi);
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
            dialogs::PaintModernDlgInputs(hdc, st->inputs, st->res.dpi, &st->rcListFrame);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_LBUTTONDOWN:
            if (dialogs::HandleModernDlgClickFocus(lParam, st->inputs)) return 0;
            break;
        case WM_CTLCOLOREDIT:
            return dialogs::HandleEditCtlColor(reinterpret_cast<HDC>(wParam), reinterpret_cast<HWND>(lParam), st->res);
        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN:
        case WM_CTLCOLORDLG:
            return dialogs::HandleCanvasCtlColor(reinterpret_cast<HDC>(wParam), st->res);
        case WM_NOTIFY: {
            auto* hdr = reinterpret_cast<const NMHDR*>(lParam);
            if (hdr && hdr->hwndFrom == st->lvProcs && hdr->code == NM_DBLCLK) {
                st->AcceptSelected(ProcessProxyMatchMode::ProcessName);
                return 0;
            }
            break;
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);
            if (dialogs::HandleModernDlgEditFocus(hwnd, code, reinterpret_cast<HWND>(lParam), st->inputs)) return 0;
            if (id == IDC_RP_SEARCH && code == EN_CHANGE) {
                st->ApplyFilter();
                return 0;
            }
            if (id == IDC_RP_REFRESH && code == BN_CLICKED) {
                st->ReloadProcesses();
                return 0;
            }
            if (id == IDC_RP_USE_NAME || id == IDOK) {
                st->AcceptSelected(ProcessProxyMatchMode::ProcessName);
                return 0;
            }
            if (id == IDC_RP_USE_PATH) {
                st->AcceptSelected(ProcessProxyMatchMode::FullPath);
                return 0;
            }
            if (id == IDC_RP_USE_DIR) {
                st->AcceptSelected(ProcessProxyMatchMode::Directory);
                return 0;
            }
            if (id == IDC_RP_CANCEL || id == IDCANCEL) {
                st->done = true;
                return 0;
            }
            break;
        }
        case WM_RP_PROCS_LOADED: {
            std::vector<RunningProcessEntry> loaded;
            bool apply = false;
            if (st->asyncCtx) {
                std::lock_guard<std::mutex> lk(st->asyncCtx->mu);
                if (st->asyncCtx->alive.load(std::memory_order_acquire) &&
                    st->asyncCtx->hasPending &&
                    st->asyncCtx->pendingGen == st->asyncCtx->latestGen) {
                    loaded = std::move(st->asyncCtx->pendingEntries);
                    st->asyncCtx->hasPending = false;
                    apply = true;
                }
            }
            if (apply) {
                st->allEntries = std::move(loaded);
                st->ApplyFilter();
                if (st->btnRefresh) EnableWindow(st->btnRefresh, TRUE);
            }
            return 0;
        }
        case WM_CLOSE:
            st->done = true;
            return 0;
        case WM_DESTROY:
            st->CancelAsyncLoads();
            st->done = true;
            return 0;
        case WM_NCDESTROY:
            st->CancelAsyncLoads();
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            st->hwnd = nullptr;
            break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

bool ShowRunningProcessPickerDialog(
    HINSTANCE hInst,
    HWND owner,
    TelemetryCoordinator* coordinator,
    ProcessProxyMatchMode& outMode,
    std::string& outTarget) {
    dialogs::RegisterDialogClass(hInst, L"TrafficLensRunningProcPickerDlgV1", &RunningProcPickerDlgProc);

    RunningProcPickerState st;
    st.coordinator = coordinator;
    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    const auto& th = ThemeManager::Colors();
    st.res.Init(dpi, th.bgCanvas, th.bgSurface, th.bgSurfaceAlt, th.bgMuted);
    auto S = [&](int px) { return st.res.S(px); };

    int clientW = S(620);
    int clientH = S(408);
    constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
    SIZE wndSz = dialogs::CalcClampedDialogSize(owner, clientW, clientH, style, exStyle, dpi);

    HWND dlg = CreateWindowExW(exStyle, L"TrafficLensRunningProcPickerDlgV1",
        Localization::TW("ProcPickerDlg.Title").c_str(), style, 0, 0, wndSz.cx, wndSz.cy, owner, nullptr, hInst, &st);
    if (!dlg) return false;
    dialogs::ApplyDialogDarkChrome(dlg);

    auto mkCtrl = [&](const wchar_t* cls, const wchar_t* txt, DWORD cStyle, int x, int y, int w, int h, int id) {
        return dialogs::CreateDlgControl(dlg, hInst, st.res, cls, txt, cStyle, x, y, w, h, id);
    };

    int pad = S(16);
    int refW = S(74);
    st.edtSearch = dialogs::CreateModernDlgEdit(dlg, hInst, st.res, st.inputs, L"", ES_AUTOHSCROLL | WS_TABSTOP, pad, pad, clientW - pad * 2 - refW - S(8), S(28), IDC_RP_SEARCH);
    SendMessageW(st.edtSearch, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("ProcPickerDlg.FilterCue").c_str()));
    st.btnRefresh = mkCtrl(L"BUTTON", Localization::TW("ProcPickerDlg.Refresh").c_str(), BS_OWNERDRAW | WS_TABSTOP, clientW - pad - refW, pad, refW, S(28), IDC_RP_REFRESH);

    int listTop = pad + S(36);
    int btnH = S(30);
    int listH = std::max(S(100), clientH - listTop - btnH - S(24));
    st.rcListFrame = { pad, listTop, clientW - pad, listTop + listH };
    st.lvProcs = CreateWindowExW(0, WC_LISTVIEWW, L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
        pad + S(1), listTop + S(1), clientW - pad * 2 - S(2), listH - S(2), dlg,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_RP_LIST)), hInst, nullptr);
    ListView_SetExtendedListViewStyle(st.lvProcs, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    SendMessageW(st.lvProcs, WM_SETFONT, reinterpret_cast<WPARAM>(st.res.fontRegular), TRUE);
    ThemeManager::ApplyListViewTheme(st.lvProcs);
    InstallModernListHeader(st.lvProcs, st.res.fontHeader, st.res.dpi);
    VirtualListView::SetCellTooltipProvider(st.lvProcs, {});

    auto addCol = [&](int idx, const char* key, int width, int fmt) {
        std::wstring title = Localization::TW(key);
        LVCOLUMNW c{};
        c.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT;
        c.fmt = fmt;
        c.cx = width;
        c.pszText = const_cast<LPWSTR>(title.c_str());
        ListView_InsertColumn(st.lvProcs, idx, &c);
    };
    addCol(0, "ProcPickerDlg.ColName", S(176), LVCFMT_LEFT);
    addCol(1, "ProcPickerDlg.ColPid",  S(68),  LVCFMT_RIGHT);
    addCol(2, "ProcPickerDlg.ColPath", S(376), LVCFMT_LEFT);
    VirtualListView::FitColumnsToWidth(st.lvProcs, {
        { 0.28, S(160), S(240) },
        { 0.00, S(72),  S(72) },
        { 0.72, S(240), 0 }
    }, clientW - pad * 2 - S(2), st.res.dpi);

    int by = clientH - pad - btnH;
    std::wstring txtUseName = Localization::TW("ProcPickerDlg.UseName");
    std::wstring txtUsePath = Localization::TW("ProcPickerDlg.UsePath");
    std::wstring txtUseDir  = Localization::TW("ProcPickerDlg.UseDir");
    std::wstring txtCancel  = Localization::TW("WatchDlg.Cancel");
    HDC btnDc = GetDC(dlg);
    HGDIOBJ btnOldF = btnDc ? SelectObject(btnDc, st.res.fontSmall) : nullptr;
    auto measureSmallBtn = [&](const std::wstring& s, int minW) {
        SIZE sz{ minW, S(16) };
        if (btnDc) GetTextExtentPoint32W(btnDc, s.c_str(), static_cast<int>(s.size()), &sz);
        return std::max<int>(minW, static_cast<int>(sz.cx) + S(26));
    };
    int bw1 = measureSmallBtn(txtUseName, S(136));
    int bw2 = measureSmallBtn(txtUsePath, S(124));
    int bw3 = measureSmallBtn(txtUseDir,  S(124));
    int bcW = measureSmallBtn(txtCancel,  S(84));
    if (btnDc) {
        if (btnOldF) SelectObject(btnDc, btnOldF);
        ReleaseDC(dlg, btnDc);
    }
    mkCtrl(L"BUTTON", txtUseName.c_str(), BS_OWNERDRAW | WS_TABSTOP, pad, by, bw1, btnH, IDC_RP_USE_NAME);
    mkCtrl(L"BUTTON", txtUsePath.c_str(), BS_OWNERDRAW | WS_TABSTOP, pad + bw1 + S(8), by, bw2, btnH, IDC_RP_USE_PATH);
    mkCtrl(L"BUTTON", txtUseDir.c_str(),  BS_OWNERDRAW | WS_TABSTOP, pad + bw1 + bw2 + S(16), by, bw3, btnH, IDC_RP_USE_DIR);
    mkCtrl(L"BUTTON", txtCancel.c_str(),  BS_OWNERDRAW | WS_TABSTOP, clientW - pad - bcW, by, bcW, btnH, IDC_RP_CANCEL);

    st.ReloadProcesses();
    SetFocus(st.edtSearch);
    dialogs::CenterOnOwner(dlg, owner, wndSz.cx, wndSz.cy);
    if (!dialogs::RunModalLoop(owner, dlg, st.done)) return false;
    if (st.accepted) {
        outMode = st.chosenMode;
        outTarget = std::move(st.chosenTarget);
        return true;
    }
    return false;
}

// =========================================================================
// 3. ProcessProxyRuleDialog
// =========================================================================
constexpr int IDC_PP_GROUP        = 2500;
constexpr int IDC_PP_ACTION       = 2513;
constexpr int IDC_PP_MODE         = 2501;
constexpr int IDC_PP_TARGET       = 2502;
constexpr int IDC_PP_BROWSE_EXE   = 2503;
constexpr int IDC_PP_BROWSE_DIR   = 2504;
constexpr int IDC_PP_PICK_RUNNING = 2514;
constexpr int IDC_PP_TCP          = 2505;
constexpr int IDC_PP_UDP          = 2506;
constexpr int IDC_PP_DNS          = 2507;
constexpr int IDC_PP_CHILDREN     = 2508;
constexpr int IDC_PP_ENABLED      = 2509;
constexpr int IDC_PP_NOTE         = 2510;
constexpr int IDC_PP_SAVE         = 2511;
constexpr int IDC_PP_CANCEL       = 2512;

struct PpRuleDlgState {
    HINSTANCE hInst = nullptr;
    TelemetryCoordinator* coordinator = nullptr;
    UiResources res;
    ProcessProxyRule result;
    std::vector<ProcessProxyGroup> groups;
    bool done = false;
    bool accepted = false;
    HWND cmbGroup = nullptr;
    HWND cmbAction = nullptr;
    HWND cmbMode = nullptr;
    HWND edtTarget = nullptr;
    HWND chkTcp = nullptr;
    HWND chkUdp = nullptr;
    HWND chkDns = nullptr;
    HWND chkChildren = nullptr;
    HWND chkEnabled = nullptr;
    HWND edtNote = nullptr;
    std::vector<dialogs::DlgInputField> inputs;

    void SyncActionEnableState() {
        int aIdx = cmbAction ? static_cast<int>(SendMessageW(cmbAction, CB_GETCURSEL, 0, 0)) : 0;
        bool isProxy = (aIdx != 1);
        if (chkTcp) EnableWindow(chkTcp, isProxy ? TRUE : FALSE);
        if (chkUdp) EnableWindow(chkUdp, isProxy ? TRUE : FALSE);
        if (chkDns) EnableWindow(chkDns, isProxy ? TRUE : FALSE);
    }
};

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
            if (id == IDC_PP_ACTION && code == CBN_SELCHANGE) {
                st->SyncActionEnableState();
                return 0;
            }
            if (id == IDC_PP_BROWSE_EXE) {
                wchar_t fileBuf[MAX_PATH]{};
                OPENFILENAMEW ofn{};
                ofn.lStructSize = sizeof(ofn);
                ofn.hwndOwner = hwnd;
                ofn.lpstrFilter = L"Executable (*.exe)\0*.exe\0All Files (*.*)\0*.*\0";
                ofn.lpstrFile = fileBuf;
                ofn.nMaxFile = MAX_PATH;
                ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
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
                if (PickDirectoryModern(hwnd, folder) && !folder.empty()) {
                    SendMessageW(st->cmbMode, CB_SETCURSEL, 2, 0);
                    SetWindowTextW(st->edtTarget, folder.c_str());
                }
                return 0;
            }
            if (id == IDC_PP_PICK_RUNNING) {
                TelemetryCoordinator* coord = st->coordinator ? st->coordinator : dialogs::GetAppDialogsCoordinator();
                if (coord) {
                    ProcessProxyMatchMode pickedMode = ProcessProxyMatchMode::ProcessName;
                    std::string pickedTarget;
                    if (ShowRunningProcessPickerDialog(st->hInst, hwnd, coord, pickedMode, pickedTarget)) {
                        SendMessageW(st->cmbMode, CB_SETCURSEL, static_cast<WPARAM>(pickedMode), 0);
                        SetWindowTextW(st->edtTarget, Utf8ToWide(pickedTarget).c_str());
                    }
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
                int aIdx = st->cmbAction ? static_cast<int>(SendMessageW(st->cmbAction, CB_GETCURSEL, 0, 0)) : 0;
                r.action = (aIdx == 1) ? ProcessProxyRuleAction::Direct : ProcessProxyRuleAction::Proxy;
                int m = static_cast<int>(SendMessageW(st->cmbMode, CB_GETCURSEL, 0, 0));
                r.matchMode = static_cast<ProcessProxyMatchMode>(std::clamp(m, 0, 2));
                r.target = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtTarget)));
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
                r.note = TrimAscii(WideToUtf8(dialogs::GetEditTextW(st->edtNote)));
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
    const std::vector<int>& occupiedPorts,
    const std::vector<std::string>& clashProxyGroups,
    const std::string& initialClashProxyGroup,
    const std::vector<ClashListenerInfo>& clashListeners) {
    dialogs::RegisterDialogClass(hInst, L"TrafficLensProcessProxyGroupDlgV1", &PpGroupDlgProc);

    PpGroupDlgState st;
    st.result = initialGroup;
    st.suggestedPort = (suggestedPort >= 1 && suggestedPort <= 65535) ? suggestedPort : 7895;
    st.occupiedPorts = occupiedPorts;
    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    const auto& th = ThemeManager::Colors();
    st.res.Init(dpi, th.bgCanvas, th.bgSurface, th.bgSurfaceAlt, th.bgMuted);
    auto S = [&](int px) { return st.res.S(px); };

    bool hasListeners = !clashListeners.empty();
    std::string listTxt;
    if (hasListeners) {
        for (size_t i = 0; i < clashListeners.size(); ++i) {
            if (i > 0) listTxt += ", ";
            const auto& li = clashListeners[i];
            listTxt += (!li.name.empty() ? li.name : li.type) + ":" + std::to_string(li.port);
        }
    }
    std::wstring listenersLineW = hasListeners
        ? Localization::F1W("RedirectGroupDlg.ClashListeners", Utf8ToWide(listTxt))
        : std::wstring{};
    bool wrapListeners = hasListeners && (listenersLineW.size() > 44);
    int listenersExtraH = wrapListeners ? 16 : 0;
    int clientW = S(512);
    int clientH = S((hasListeners ? 276 : 254) + listenersExtraH);
    constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
    SIZE wndSz = dialogs::CalcClampedDialogSize(owner, clientW, clientH, style, exStyle, dpi);

    HWND dlg = CreateWindowExW(exStyle, L"TrafficLensProcessProxyGroupDlgV1",
        Localization::TW("RedirectGroupDlg.Title").c_str(), style, 0, 0, wndSz.cx, wndSz.cy, owner, nullptr, hInst, &st);
    if (!dlg) return false;
    dialogs::ApplyDialogDarkChrome(dlg);

    auto mkCtrl = [&](const wchar_t* cls, const wchar_t* txt, DWORD cStyle, int x, int y, int w, int h, int id, HFONT font = nullptr) {
        return dialogs::CreateDlgControl(dlg, hInst, st.res, cls, txt, cStyle, x, y, w, h, id, font);
    };

    int pad = S(18), lblW = S(112), ctrlX = pad + lblW + S(8), ctrlW = clientW - ctrlX - pad, y = S(16);

    std::wstring initName = (initialGroup.name.empty() && initialGroup.id == ProcessProxyConfig::kDefaultGroupId)
        ? Localization::TW("Redirect.DefaultGroup")
        : Utf8ToWide(initialGroup.name);
    mkCtrl(L"STATIC", Localization::TW("RedirectGroupDlg.Name").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(28), 0);
    st.edtName = dialogs::CreateModernDlgEdit(dlg, hInst, st.res, st.inputs, initName.c_str(), ES_AUTOHSCROLL | WS_TABSTOP, ctrlX, y, ctrlW, S(28), IDC_PPG_NAME);
    SendMessageW(st.edtName, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("RedirectGroupDlg.NameCue").c_str()));
    y += S(36);

    std::wstring initPort = (initialGroup.socksPort >= 1 && initialGroup.socksPort <= 65535)
        ? std::to_wstring(initialGroup.socksPort)
        : std::wstring{};
    mkCtrl(L"STATIC", Localization::TW("RedirectGroupDlg.SocksPort").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(28), 0);
    st.edtPort = dialogs::CreateModernDlgEdit(dlg, hInst, st.res, st.inputs, initPort.c_str(), ES_AUTOHSCROLL | ES_NUMBER | WS_TABSTOP, ctrlX, y, ctrlW, S(28), IDC_PPG_PORT);
    SendMessageW(st.edtPort, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("RedirectGroupDlg.SocksPortCue").c_str()));
    y += S(36);

    mkCtrl(L"STATIC", Localization::TW("RedirectGroupDlg.ClashGroup").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(24), 0);
    st.cmbClashGroup = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWN | CBS_AUTOHSCROLL | WS_TABSTOP, ctrlX, y, ctrlW, S(150), IDC_PPG_CLASH_GROUP);
    std::set<std::string> addedGrps;
    for (const auto& cg : clashProxyGroups) {
        if (!cg.empty() && addedGrps.insert(cg).second) {
            SendMessageW(st.cmbClashGroup, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Utf8ToWide(cg).c_str()));
        }
    }
    if (addedGrps.empty()) {
        SendMessageW(st.cmbClashGroup, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Proxies"));
    }
    SendMessageW(st.cmbClashGroup, CB_SETCUEBANNER, 0, reinterpret_cast<LPARAM>(L"Proxies"));
    if (!initialClashProxyGroup.empty()) {
        SetWindowTextW(st.cmbClashGroup, Utf8ToWide(initialClashProxyGroup).c_str());
    }
    y += S(32);

    if (hasListeners) {
        int lh = S(wrapListeners ? 32 : 18);
        st.lblListeners = mkCtrl(L"STATIC",
            listenersLineW.c_str(),
            SS_LEFT | SS_NOPREFIX | (wrapListeners ? 0 : SS_CENTERIMAGE), ctrlX, y, ctrlW, lh, 0, st.res.fontSmall);
        y += lh + S(4);
    }

    st.chkEnabled = mkCtrl(L"BUTTON", Localization::TW("RedirectGroupDlg.Enabled").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, ctrlX, y, ctrlW, S(22), IDC_PPG_ENABLED);
    SendMessageW(st.chkEnabled, BM_SETCHECK, initialGroup.enabled ? BST_CHECKED : BST_UNCHECKED, 0);
    y += S(28);

    mkCtrl(L"STATIC", Localization::TW("RedirectGroupDlg.Note").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(28), 0);
    st.edtNote = dialogs::CreateModernDlgEdit(dlg, hInst, st.res, st.inputs, Utf8ToWide(initialGroup.note).c_str(), ES_AUTOHSCROLL | WS_TABSTOP, ctrlX, y, ctrlW, S(28), IDC_PPG_NOTE);
    y += S(38);

    int btnH = S(30);
    int footY = std::min(y, clientH - pad - btnH);
    st.btnCopyYaml = mkCtrl(L"BUTTON", Localization::TW("RedirectGroupDlg.CopyYaml").c_str(), BS_OWNERDRAW | WS_TABSTOP, pad, footY, S(120), btnH, IDC_PPG_COPY_YAML);
    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Cancel").c_str(), BS_OWNERDRAW | WS_TABSTOP, clientW - pad - S(176), footY, S(84), btnH, IDC_PPG_CANCEL);
    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Save").c_str(), BS_OWNERDRAW | WS_TABSTOP, clientW - pad - S(84), footY, S(84), btnH, IDC_PPG_SAVE);

    SetFocus(st.edtName);
    SendMessageW(st.edtName, EM_SETSEL, 0, -1);

    dialogs::CenterOnOwner(dlg, owner, wndSz.cx, wndSz.cy);
    if (!dialogs::RunModalLoop(owner, dlg, st.done)) return false;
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
    ProcessProxyRule& outRule,
    TelemetryCoordinator* coordinator) {
    dialogs::RegisterDialogClass(hInst, L"TrafficLensProcessProxyRuleDlgV1", &PpRuleDlgProc);

    PpRuleDlgState st;
    st.hInst = hInst;
    st.coordinator = coordinator ? coordinator : dialogs::GetAppDialogsCoordinator();
    st.result = initialRule;
    st.groups = groups;
    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    const auto& th = ThemeManager::Colors();
    st.res.Init(dpi, th.bgCanvas, th.bgSurface, th.bgSurfaceAlt, th.bgMuted);
    auto S = [&](int px) { return st.res.S(px); };

    bool showGroupRow = !st.groups.empty();
    int clientW = S(564);
    int clientH = S(showGroupRow ? 344 : 310);
    constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    constexpr DWORD exStyle = WS_EX_DLGMODALFRAME;
    SIZE wndSz = dialogs::CalcClampedDialogSize(owner, clientW, clientH, style, exStyle, dpi);

    HWND dlg = CreateWindowExW(exStyle, L"TrafficLensProcessProxyRuleDlgV1",
        Localization::TW("RedirectDlg.Title").c_str(), style, 0, 0, wndSz.cx, wndSz.cy, owner, nullptr, hInst, &st);
    if (!dlg) return false;
    dialogs::ApplyDialogDarkChrome(dlg);

    auto mkCtrl = [&](const wchar_t* cls, const wchar_t* txt, DWORD cStyle, int x, int y, int w, int h, int id, HFONT font = nullptr) {
        return dialogs::CreateDlgControl(dlg, hInst, st.res, cls, txt, cStyle, x, y, w, h, id, font);
    };

    int pad = S(18), lblW = S(112), ctrlX = pad + lblW + S(8), ctrlW = clientW - ctrlX - pad, y = S(16);

    if (showGroupRow) {
        mkCtrl(L"STATIC", Localization::TW("RedirectDlg.Group").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(24), 0);
        st.cmbGroup = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, ctrlX, y, S(230), S(160), IDC_PP_GROUP);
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
        y += S(34);
    }

    mkCtrl(L"STATIC", Localization::TW("RedirectDlg.Action").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(24), 0);
    st.cmbAction = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, ctrlX, y, S(230), S(120), IDC_PP_ACTION);
    SendMessageW(st.cmbAction, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Localization::TW("Redirect.Action.ProxyLong").c_str()));
    SendMessageW(st.cmbAction, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Localization::TW("Redirect.Action.DirectLong").c_str()));
    SendMessageW(st.cmbAction, CB_SETCURSEL, initialRule.action == ProcessProxyRuleAction::Direct ? 1 : 0, 0);
    y += S(34);

    mkCtrl(L"STATIC", Localization::TW("RedirectDlg.Mode").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(24), 0);
    st.cmbMode = mkCtrl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_TABSTOP, ctrlX, y, S(230), S(140), IDC_PP_MODE);
    SendMessageW(st.cmbMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Localization::TW("Redirect.Mode.ProcessName").c_str()));
    SendMessageW(st.cmbMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Localization::TW("Redirect.Mode.FullPath").c_str()));
    SendMessageW(st.cmbMode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Localization::TW("Redirect.Mode.Directory").c_str()));
    SendMessageW(st.cmbMode, CB_SETCURSEL, std::clamp(static_cast<int>(initialRule.matchMode), 0, 2), 0);
    y += S(34);

    mkCtrl(L"STATIC", Localization::TW("RedirectDlg.Target").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(28), 0);
    st.edtTarget = dialogs::CreateModernDlgEdit(dlg, hInst, st.res, st.inputs, Utf8ToWide(initialRule.target).c_str(), ES_AUTOHSCROLL | WS_TABSTOP, ctrlX, y, ctrlW, S(28), IDC_PP_TARGET);
    SendMessageW(st.edtTarget, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"discord.exe  /  C:\\Games\\MyGame"));
    y += S(33);

    int bx = ctrlX;
    int bExeW = S(96), bDirW = S(102), bRunW = S(136), bGap = S(6);
    mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.BrowseExe").c_str(), BS_OWNERDRAW | WS_TABSTOP, bx, y, bExeW, S(26), IDC_PP_BROWSE_EXE);
    bx += bExeW + bGap;
    mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.BrowseDir").c_str(), BS_OWNERDRAW | WS_TABSTOP, bx, y, bDirW, S(26), IDC_PP_BROWSE_DIR);
    bx += bDirW + bGap;
    if (st.coordinator) {
        mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.PickRunning").c_str(), BS_OWNERDRAW | WS_TABSTOP, bx, y, std::min(bRunW, std::max(S(84), clientW - pad - bx)), S(26), IDC_PP_PICK_RUNNING);
    }
    y += S(34);

    // TCP / UDP / DNS 同行水平排布
    mkCtrl(L"STATIC", Localization::TW("RedirectDlg.Protocols").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(22), 0);
    int thirdW = (ctrlW - S(16)) / 3;
    st.chkTcp = mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.Tcp").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, ctrlX, y, thirdW, S(22), IDC_PP_TCP);
    SendMessageW(st.chkTcp, BM_SETCHECK, initialRule.proxyTcp ? BST_CHECKED : BST_UNCHECKED, 0);
    st.chkUdp = mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.Udp").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, ctrlX + thirdW + S(8), y, thirdW, S(22), IDC_PP_UDP);
    SendMessageW(st.chkUdp, BM_SETCHECK, initialRule.proxyUdp ? BST_CHECKED : BST_UNCHECKED, 0);
    st.chkDns = mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.Dns").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, ctrlX + (thirdW + S(8)) * 2, y, ctrlW - (thirdW + S(8)) * 2, S(22), IDC_PP_DNS);
    SendMessageW(st.chkDns, BM_SETCHECK, initialRule.proxyDns ? BST_CHECKED : BST_UNCHECKED, 0);
    y += S(28);

    int halfW = (ctrlW - S(10)) / 2;
    st.chkChildren = mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.Children").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, ctrlX, y, halfW, S(22), IDC_PP_CHILDREN);
    SendMessageW(st.chkChildren, BM_SETCHECK, initialRule.includeChildren ? BST_CHECKED : BST_UNCHECKED, 0);
    st.chkEnabled = mkCtrl(L"BUTTON", Localization::TW("RedirectDlg.Enabled").c_str(), BS_AUTOCHECKBOX | WS_TABSTOP, ctrlX + halfW + S(10), y, ctrlW - halfW - S(10), S(22), IDC_PP_ENABLED);
    SendMessageW(st.chkEnabled, BM_SETCHECK, initialRule.enabled ? BST_CHECKED : BST_UNCHECKED, 0);
    y += S(30);

    mkCtrl(L"STATIC", Localization::TW("RedirectDlg.Note").c_str(), SS_LEFT | SS_CENTERIMAGE, pad, y, lblW, S(28), 0);
    st.edtNote = dialogs::CreateModernDlgEdit(dlg, hInst, st.res, st.inputs, Utf8ToWide(initialRule.note).c_str(), ES_AUTOHSCROLL | WS_TABSTOP, ctrlX, y, ctrlW, S(28), IDC_PP_NOTE);
    y += S(38);

    int btnH = S(30);
    int footY = std::min(y, clientH - pad - btnH);
    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Cancel").c_str(), BS_OWNERDRAW | WS_TABSTOP, clientW - pad - S(176), footY, S(84), btnH, IDC_PP_CANCEL);
    mkCtrl(L"BUTTON", Localization::TW("WatchDlg.Save").c_str(), BS_OWNERDRAW | WS_TABSTOP, clientW - pad - S(84), footY, S(84), btnH, IDC_PP_SAVE);

    st.SyncActionEnableState();

    dialogs::CenterOnOwner(dlg, owner, wndSz.cx, wndSz.cy);
    if (!dialogs::RunModalLoop(owner, dlg, st.done)) return false;
    if (st.accepted) {
        outRule = std::move(st.result);
        return true;
    }
    return false;
}

} // namespace tl
