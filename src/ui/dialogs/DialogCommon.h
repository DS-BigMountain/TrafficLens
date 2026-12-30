#pragma once

#include "AppDialogs.h"
#include "../Theme.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include "../../../res/resource.h"
#include <windows.h>
#include <commctrl.h>
#include <algorithm>
#include <cwchar>
#include <string>
#include <vector>

namespace tl::dialogs {

TelemetryCoordinator* GetAppDialogsCoordinator();

inline std::wstring GetEditTextW(HWND hwnd) {
    int len = GetWindowTextLengthW(hwnd);
    if (len <= 0) return {};
    std::wstring buf(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(hwnd, buf.data(), len + 1);
    buf.resize(static_cast<size_t>(len));
    return buf;
}

inline bool RegisterDialogClass(
    HINSTANCE hInst,
    const wchar_t* className,
    WNDPROC wndProc,
    UINT classStyle = 0,
    bool withAppIcon = true) {
    WNDCLASSEXW existing{};
    existing.cbSize = sizeof(existing);
    if (GetClassInfoExW(hInst, className, &existing)) {
        return true;
    }
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = classStyle;
    wc.lpfnWndProc = wndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    if (withAppIcon) {
        wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_APP_ICON));
    }
    wc.lpszClassName = className;
    return RegisterClassExW(&wc) != 0 || GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
}

inline RECT GetWorkAreaForWnd(HWND refWnd) {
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

inline SIZE CalcWndSizeForClient(int clientW, int clientH, DWORD style, DWORD exStyle, UINT dpi) {
    RECT adj{ 0, 0, clientW, clientH };
    if (!AdjustWindowRectExForDpi(&adj, style, FALSE, exStyle, dpi ? dpi : 96)) {
        AdjustWindowRectEx(&adj, style, FALSE, exStyle);
    }
    return { adj.right - adj.left, adj.bottom - adj.top };
}

inline SIZE CalcClampedDialogSize(HWND owner, int& clientW, int& clientH, DWORD style, DWORD exStyle, UINT rawDpi) {
    SIZE wndSz = CalcWndSizeForClient(clientW, clientH, style, exStyle, rawDpi);
    RECT wa = GetWorkAreaForWnd(owner);
    int pad = MulDiv(16, static_cast<int>(rawDpi ? rawDpi : 96), 96);
    int maxW = std::max<int>(320, static_cast<int>(wa.right - wa.left) - pad);
    int maxH = std::max<int>(240, static_cast<int>(wa.bottom - wa.top) - pad);
    int frameW = std::max<int>(0, static_cast<int>(wndSz.cx) - clientW);
    int frameH = std::max<int>(0, static_cast<int>(wndSz.cy) - clientH);
    if (wndSz.cx > maxW) {
        wndSz.cx = maxW;
        clientW = std::max<int>(240, maxW - frameW);
    }
    if (wndSz.cy > maxH) {
        wndSz.cy = maxH;
        clientH = std::max<int>(180, maxH - frameH);
    }
    return wndSz;
}

inline void CenterOnOwner(HWND dlg, HWND owner, int w, int h) {
    RECT wa = GetWorkAreaForWnd(owner);
    int waW = std::max<int>(240, static_cast<int>(wa.right - wa.left));
    int waH = std::max<int>(180, static_cast<int>(wa.bottom - wa.top));
    w = std::min(w, waW);
    h = std::min(h, waH);
    RECT rcOwner = wa;
    if (owner && IsWindow(owner)) GetWindowRect(owner, &rcOwner);
    int x = rcOwner.left + ((rcOwner.right - rcOwner.left) - w) / 2;
    int y = rcOwner.top + ((rcOwner.bottom - rcOwner.top) - h) / 2;
    x = std::clamp<int>(x, wa.left, std::max<int>(wa.left, wa.right - w));
    y = std::clamp<int>(y, wa.top, std::max<int>(wa.top, wa.bottom - h));
    SetWindowPos(dlg, nullptr, x, y, w, h, SWP_NOZORDER);
}

inline void ApplyDialogDarkChrome(HWND dlg) {
    ThemeManager::ApplyWindowFrame(dlg, false);
}

inline bool RunModalLoop(HWND owner, HWND dlg, bool& doneFlag) {
    if (owner) EnableWindow(owner, FALSE);
    ShowWindow(dlg, SW_SHOW);
    UpdateWindow(dlg);
    MSG msg{};
    bool gotQuit = false;
    int quitCode = 0;
    while (!doneFlag) {
        BOOL gm = GetMessageW(&msg, nullptr, 0, 0);
        if (gm == 0) {
            gotQuit = true;
            quitCode = static_cast<int>(msg.wParam);
            break;
        }
        if (gm < 0) break;
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN) {
            HWND foc = GetFocus();
            if (foc && IsChild(dlg, foc)) {
                wchar_t cls[32]{};
                if (GetClassNameW(foc, cls, 32) > 0 && _wcsicmp(cls, L"Button") == 0) {
                    LONG_PTR bs = GetWindowLongPtrW(foc, GWL_STYLE);
                    if ((bs & BS_TYPEMASK) == BS_OWNERDRAW) {
                        int cid = GetDlgCtrlID(foc);
                        if (cid != 0) {
                            SendMessageW(dlg, WM_COMMAND, MAKEWPARAM(cid, BN_CLICKED), reinterpret_cast<LPARAM>(foc));
                            continue;
                        }
                    }
                }
            }
        }
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if (owner) {
        EnableWindow(owner, TRUE);
        if (!gotQuit) SetForegroundWindow(owner);
    }
    if (IsWindow(dlg)) DestroyWindow(dlg);
    if (gotQuit) {
        PostQuitMessage(quitCode);
        return false;
    }
    return true;
}

struct DlgInputField {
    HWND edit = nullptr;
    RECT box{};
    bool multiline = false;
};

inline HWND CreateDlgControl(
    HWND dlg,
    HINSTANCE hInst,
    const UiResources& res,
    const wchar_t* cls,
    const wchar_t* text,
    DWORD style,
    int x,
    int y,
    int w,
    int h,
    int id,
    HFONT font = nullptr,
    DWORD exStyle = 0) {
    HWND c = CreateWindowExW(
        exStyle, cls, text, style | WS_CHILD | WS_VISIBLE,
        x, y, w, h, dlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
    SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(font ? font : res.fontRegular), TRUE);
    if (cls && _wcsicmp(cls, L"BUTTON") == 0 &&
        (style & static_cast<DWORD>(BS_TYPEMASK)) == static_cast<DWORD>(BS_OWNERDRAW)) {
        InstallModernButtonSubclass(c);
    }
    return c;
}

inline HWND CreateModernDlgEdit(
    HWND dlg,
    HINSTANCE hInst,
    const UiResources& res,
    std::vector<DlgInputField>& fields,
    const wchar_t* text,
    DWORD extraStyle,
    int x,
    int y,
    int w,
    int h,
    int id,
    HFONT font = nullptr) {
    bool multiline = (extraStyle & ES_MULTILINE) != 0;
    if (!multiline) extraStyle |= ES_AUTOHSCROLL;
    int padX = res.S(multiline ? 8 : 10);
    int innerX = x + padX;
    int innerW = std::max(20, w - padX * 2);
    int innerY = y + res.S(5);
    int innerH = std::max(14, h - res.S(10));
    if (!multiline) {
        int eH = std::min(res.S(20), std::max(14, h - res.S(6)));
        innerY = y + (h - eH) / 2;
        innerH = eH;
    }
    HWND e = CreateWindowExW(
        0, L"EDIT", text,
        (extraStyle & ~static_cast<DWORD>(WS_BORDER)) | WS_CHILD | WS_VISIBLE,
        innerX, innerY, innerW, innerH,
        dlg, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
    SendMessageW(e, WM_SETFONT, reinterpret_cast<WPARAM>(font ? font : res.fontRegular), TRUE);
    fields.push_back({ e, RECT{ x, y, x + w, y + h }, multiline });
    return e;
}

inline void PaintModernDlgInputs(
    HDC hdc,
    const std::vector<DlgInputField>& fields,
    UINT dpi,
    const RECT* extraFrame = nullptr) {
    Gdiplus::Graphics g(hdc);
    g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
    g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);
    for (const auto& f : fields) {
        if (!f.edit || !IsWindowVisible(f.edit)) continue;
        bool focused = (GetFocus() == f.edit);
        bool disabled = (IsWindowEnabled(f.edit) == FALSE);
        DrawModernInputBoxAA(g, f.box, focused, disabled, dpi);
    }
    if (extraFrame && extraFrame->right > extraFrame->left && extraFrame->bottom > extraFrame->top) {
        const auto& th = ThemeManager::Colors();
        float sf = static_cast<float>(dpi) / 96.0f;
        DrawRoundRectAA(g, *extraFrame, 6.0f * sf, ToGpColor(th.bgSurface), ToGpColor(th.borderStrong), 1.0f);
    }
}

inline bool HandleModernDlgEditFocus(HWND hwnd, int code, HWND ctl, const std::vector<DlgInputField>& fields) {
    if (code != EN_SETFOCUS && code != EN_KILLFOCUS) return false;
    for (const auto& f : fields) {
        if (f.edit == ctl) {
            InvalidateRect(hwnd, &f.box, TRUE);
            return true;
        }
    }
    return false;
}

inline bool HandleModernDlgClickFocus(LPARAM lParam, const std::vector<DlgInputField>& fields) {
    POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
    for (const auto& f : fields) {
        if (f.edit && IsWindowVisible(f.edit) && IsWindowEnabled(f.edit) && PtInRect(&f.box, pt)) {
            SetFocus(f.edit);
            return true;
        }
    }
    return false;
}

inline LRESULT HandleEditCtlColor(HDC hdc, HWND ctl, const UiResources& res) {
    const auto& th = ThemeManager::Colors();
    bool dis = (ctl && IsWindowEnabled(ctl) == FALSE);
    SetBkColor(hdc, dis ? th.bgMuted : th.bgSurface);
    SetTextColor(hdc, dis ? th.textMuted : th.textPrimary);
    return reinterpret_cast<LRESULT>(dis ? res.brMuted : res.brSurface);
}

inline LRESULT HandleCanvasCtlColor(HDC hdc, const UiResources& res, bool secondaryText = false) {
    const auto& th = ThemeManager::Colors();
    SetBkColor(hdc, th.bgCanvas);
    SetTextColor(hdc, secondaryText ? th.textSecondary : th.textPrimary);
    return reinterpret_cast<LRESULT>(res.brCanvas);
}

} // namespace tl::dialogs
