#include "ToastBanner.h"
#include "../DirectRender.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include <algorithm>
#include <cmath>
#include <cstring>

namespace tl {

namespace {

constexpr const wchar_t* kToastPopupClass = L"TrafficLensToastPopupV1";
constexpr int kFadeInMs  = 110;
constexpr int kFadeOutMs = 200;

LRESULT CALLBACK ToastPopupProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_MOUSEACTIVATE) return MA_NOACTIVATE;
    if (msg == WM_NCHITTEST) return HTTRANSPARENT;
    if (msg == WM_ERASEBKGND) return 1;
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

ToastBanner::~ToastBanner() {
    Destroy();
}

bool ToastBanner::EnsureWindow(HWND owner, HINSTANCE hInst) {
    if (!owner || !IsWindow(owner)) return false;
    if (popupHwnd_ && IsWindow(popupHwnd_) && ownerHwnd_ == owner) return true;

    Destroy();

    static bool registered = false;
    if (!registered) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = ToastPopupProc;
        wc.hInstance = hInst;
        wc.lpszClassName = kToastPopupClass;
        RegisterClassExW(&wc);
        registered = true;
    }

    popupHwnd_ = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT,
        kToastPopupClass,
        L"",
        WS_POPUP,
        0, 0, 1, 1,
        owner,
        nullptr,
        hInst,
        nullptr);
    ownerHwnd_ = popupHwnd_ ? owner : nullptr;
    return popupHwnd_ != nullptr;
}

POINT ToastBanner::ComputeAnchorPos(HWND owner, int w, int h) const {
    POINT pt{ 0, 0 };
    if (!owner || !IsWindow(owner)) return pt;

    RECT cli{};
    GetClientRect(owner, &cli);
    int cw = std::max<int>(1, cli.right - cli.left);
    int ch = std::max<int>(1, cli.bottom - cli.top);

    UINT dpi = dpi_ ? dpi_ : GetDpiForWindow(owner);
    if (!dpi) dpi = 96;
    int marginX = MulDiv(20, static_cast<int>(dpi), 96);
    int marginY = MulDiv(18, static_cast<int>(dpi), 96);
    int waPad   = MulDiv(8,  static_cast<int>(dpi), 96);

    POINT local{ cw - marginX - w, ch - marginY - h };
    if (local.x < marginX) local.x = marginX;
    if (local.y < marginY) local.y = marginY;
    ClientToScreen(owner, &local);

    // 约束在所在显示器工作区内，避免窗口贴边时小弹窗被裁出屏幕
    HMONITOR mon = MonitorFromWindow(owner, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (mon && GetMonitorInfoW(mon, &mi)) {
        const RECT& wa = mi.rcWork;
        if (local.x + w > wa.right - waPad) local.x = wa.right - waPad - w;
        if (local.y + h > wa.bottom - waPad) local.y = wa.bottom - waPad - h;
        if (local.x < wa.left + waPad) local.x = wa.left + waPad;
        if (local.y < wa.top + waPad) local.y = wa.top + waPad;
    }
    return local;
}

void ToastBanner::ReleaseSurface() {
    if (surfaceDc_) {
        if (surfaceOldBmp_) {
            SelectObject(surfaceDc_, surfaceOldBmp_);
            surfaceOldBmp_ = nullptr;
        }
        DeleteDC(surfaceDc_);
        surfaceDc_ = nullptr;
    }
    if (surfaceBmp_) {
        DeleteObject(surfaceBmp_);
        surfaceBmp_ = nullptr;
    }
    popupW_ = 0;
    popupH_ = 0;
    anchorPos_ = { 0, 0 };
}

bool ToastBanner::RenderSurface(HWND owner, const UiResources& res, BYTE alpha) {
    ReleaseSurface();
    if (!popupHwnd_ || !IsWindow(popupHwnd_) || text_.empty()) return false;
    if (!owner || !IsWindow(owner) || IsIconic(owner) || !IsWindowVisible(owner)) {
        ShowWindow(popupHwnd_, SW_HIDE);
        return false;
    }

    dpi_ = res.dpi ? res.dpi : 96;
    const auto& th = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    float sf = res.Sf(1.0f);

    RECT cli{};
    GetClientRect(owner, &cli);
    int maxCardW = std::clamp(static_cast<int>(cli.right - cli.left) - res.S(48), res.S(220), res.S(520));

    HDC screenDc = GetDC(nullptr);
    if (!screenDc) return false;

    float measuredW = 140.0f * sf;
    {
        HGDIOBJ oldF = SelectObject(screenDc, res.fontRegular);
        SIZE sz{};
        if (DWriteGetTextExtent(screenDc, text_.c_str(), static_cast<int>(text_.size()), &sz)) {
            measuredW = static_cast<float>(sz.cx) + 6.0f * sf;
        }
        if (oldF) SelectObject(screenDc, oldF);
    }

    int padL = res.S(14);
    int padR = res.S(16);
    int iconW = res.S(16);
    int iconGap = res.S(8);
    int cardW = std::clamp(static_cast<int>(std::ceil(measuredW)) + padL + iconW + iconGap + padR, res.S(160), maxCardW);
    int cardH = res.S(38);
    int shadowPad = res.S(10);
    int totalW = cardW + shadowPad * 2;
    int totalH = cardH + shadowPad * 2;

    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = totalW;
    bmi.bmiHeader.biHeight = -totalH;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    HDC memDc = CreateCompatibleDC(screenDc);
    HBITMAP bmp = CreateDIBSection(screenDc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!memDc || !bmp || !bits) {
        if (bmp) DeleteObject(bmp);
        if (memDc) DeleteDC(memDc);
        ReleaseDC(nullptr, screenDc);
        return false;
    }
    std::memset(bits, 0, static_cast<size_t>(totalW) * static_cast<size_t>(totalH) * 4);
    HGDIOBJ oldBmp = SelectObject(memDc, bmp);

    float rad = 7.0f * sf;
    RECT cardRc{ shadowPad, shadowPad, shadowPad + cardW, shadowPad + cardH };
    RECT fullRc{ 0, 0, totalW, totalH };
    COLORREF cardBg = th.isDark ? RGB(34, 40, 52) : RGB(255, 255, 255);
    COLORREF cardBd = isError_ ? th.dangerBorder : (th.isDark ? th.borderStrong : RGB(212, 220, 232));
    COLORREF accentCol = isError_ ? th.dangerFg : acc.base;
    COLORREF fgCol = th.textPrimary;

    {
        DirectRender::DcScope scope(memDc, fullRc, true);
        if (scope.Valid()) {
            ID2D1DCRenderTarget* rt = scope.Target();
            const float shadowAlpha[3] = { th.isDark ? 0.14f : 0.055f, th.isDark ? 0.19f : 0.08f, th.isDark ? 0.25f : 0.11f };
            const int shadowGrow[3]  = { res.S(4), res.S(2), res.S(1) };
            const int shadowOffY[3]  = { res.S(3), res.S(2), res.S(1) };
            for (int i = 0; i < 3; ++i) {
                RECT sRc{
                    cardRc.left - shadowGrow[i],
                    cardRc.top - shadowGrow[i] + shadowOffY[i],
                    cardRc.right + shadowGrow[i],
                    cardRc.bottom + shadowGrow[i] + shadowOffY[i]
                };
                float sr = rad + static_cast<float>(shadowGrow[i]);
                rt->FillRoundedRectangle(D2D1::RoundedRect(scope.ToD2DRect(sRc), sr, sr), scope.Brush(RGB(0, 0, 0), shadowAlpha[i]));
            }

            D2D1_RECT_F cF = scope.ToD2DRect(cardRc);
            D2D1_RECT_F innerC = D2D1::RectF(cF.left + 0.5f, cF.top + 0.5f, cF.right - 0.5f, cF.bottom - 0.5f);
            float innerR = std::max(0.0f, rad - 0.5f);
            rt->FillRoundedRectangle(D2D1::RoundedRect(innerC, innerR, innerR), scope.Brush(cardBg, 0.98f));
            rt->DrawRoundedRectangle(D2D1::RoundedRect(innerC, innerR, innerR), scope.Brush(cardBd, 1.0f), 1.0f);

            D2D1_RECT_F barF = D2D1::RectF(
                cF.left + static_cast<float>(res.S(4)),
                cF.top + static_cast<float>(res.S(9)),
                cF.left + static_cast<float>(res.S(4)) + 3.0f * sf,
                cF.bottom - static_cast<float>(res.S(9)));
            rt->FillRoundedRectangle(D2D1::RoundedRect(barF, 1.5f * sf, 1.5f * sf), scope.Brush(accentCol, 1.0f));
        }
    }

    {
        Gdiplus::Graphics g(memDc);
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);
        float icSz = 14.0f * sf;
        DrawVectorIcon(g, isError_ ? VectorIconId::Alert : VectorIconId::Check,
            static_cast<float>(cardRc.left + padL),
            static_cast<float>(cardRc.top) + (static_cast<float>(cardH) - icSz) * 0.5f,
            icSz, isError_ ? th.dangerFg : th.successFg, 1.85f * sf);
    }

    RECT txtRc{ cardRc.left + padL + iconW + iconGap, cardRc.top, cardRc.right - padR, cardRc.bottom };
    DirectRender::DrawTextDirect(
        memDc, text_, txtRc,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
        fgCol, res.fontRegular, true);

    surfaceDc_ = memDc;
    surfaceBmp_ = bmp;
    surfaceOldBmp_ = oldBmp;
    popupW_ = totalW;
    popupH_ = totalH;
    anchorPos_ = ComputeAnchorPos(owner, totalW, totalH);
    lastAlpha_ = alpha;

    POINT ptSrc{ 0, 0 };
    SIZE wndSz{ popupW_, popupH_ };
    BLENDFUNCTION bf{};
    bf.BlendOp = AC_SRC_OVER;
    bf.BlendFlags = 0;
    bf.SourceConstantAlpha = alpha;
    bf.AlphaFormat = AC_SRC_ALPHA;

    UpdateLayeredWindow(popupHwnd_, screenDc, &anchorPos_, &wndSz, surfaceDc_, &ptSrc, 0, &bf, ULW_ALPHA);
    if (!IsWindowVisible(popupHwnd_)) {
        ShowWindow(popupHwnd_, SW_SHOWNOACTIVATE);
    }

    ReleaseDC(nullptr, screenDc);
    return true;
}

void ToastBanner::UpdateAlpha(BYTE alpha) {
    if (!popupHwnd_ || !IsWindow(popupHwnd_)) return;
    BLENDFUNCTION bf{};
    bf.BlendOp = AC_SRC_OVER;
    bf.BlendFlags = 0;
    bf.SourceConstantAlpha = alpha;
    bf.AlphaFormat = AC_SRC_ALPHA;
    if (!UpdateLayeredWindow(popupHwnd_, nullptr, nullptr, nullptr, nullptr, nullptr, 0, &bf, ULW_ALPHA) && surfaceDc_) {
        HDC screenDc = GetDC(nullptr);
        if (screenDc) {
            POINT ptSrc{ 0, 0 };
            SIZE wndSz{ popupW_, popupH_ };
            UpdateLayeredWindow(popupHwnd_, screenDc, &anchorPos_, &wndSz, surfaceDc_, &ptSrc, 0, &bf, ULW_ALPHA);
            ReleaseDC(nullptr, screenDc);
        }
    }
    lastAlpha_ = alpha;
}

void ToastBanner::Show(HWND owner, HINSTANCE hInst, const std::wstring& message, bool isError, const UiResources& res, int durationMs) {
    if (message.empty() || !owner || !IsWindow(owner) || IsIconic(owner) || !IsWindowVisible(owner)) {
        Hide();
        return;
    }
    text_ = message;
    isError_ = isError;
    durationMs_ = std::max(1000, durationMs);
    dpi_ = res.dpi ? res.dpi : 96;
    shownAt_ = std::chrono::steady_clock::now();
    active_ = true;

    if (!EnsureWindow(owner, hInst) || !RenderSurface(owner, res, 48)) {
        Hide();
        return;
    }
}

bool ToastBanner::Tick(HWND owner, const UiResources& /*res*/) {
    if (!active_) return false;
    if (!owner || !IsWindow(owner) || IsIconic(owner) || !IsWindowVisible(owner)) {
        Hide();
        return false;
    }

    auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - shownAt_).count();

    int totalMs = kFadeInMs + durationMs_ + kFadeOutMs;
    if (elapsedMs >= totalMs) {
        Hide();
        return false;
    }

    BYTE targetAlpha = 255;
    if (elapsedMs < kFadeInMs) {
        double t = static_cast<double>(elapsedMs) / static_cast<double>(kFadeInMs);
        targetAlpha = static_cast<BYTE>(std::clamp(static_cast<int>(std::round(48.0 + 207.0 * t)), 48, 255));
    } else if (elapsedMs > kFadeInMs + durationMs_) {
        double t = static_cast<double>(elapsedMs - kFadeInMs - durationMs_) / static_cast<double>(kFadeOutMs);
        targetAlpha = static_cast<BYTE>(std::clamp(static_cast<int>(std::round(255.0 * (1.0 - t))), 0, 255));
    }

    if (targetAlpha != lastAlpha_) {
        UpdateAlpha(targetAlpha);
    }
    return true;
}

void ToastBanner::Reposition(HWND owner) {
    if (!active_ || !popupHwnd_ || !IsWindow(popupHwnd_) || popupW_ <= 0 || popupH_ <= 0) return;
    if (!owner || !IsWindow(owner) || IsIconic(owner) || !IsWindowVisible(owner)) {
        ShowWindow(popupHwnd_, SW_HIDE);
        return;
    }
    anchorPos_ = ComputeAnchorPos(owner, popupW_, popupH_);
    SetWindowPos(popupHwnd_, nullptr, anchorPos_.x, anchorPos_.y, 0, 0,
        SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW);
}

void ToastBanner::Hide() {
    active_ = false;
    text_.clear();
    lastAlpha_ = 0;
    ReleaseSurface();
    if (popupHwnd_ && IsWindow(popupHwnd_)) {
        ShowWindow(popupHwnd_, SW_HIDE);
    }
}

void ToastBanner::Destroy() {
    active_ = false;
    text_.clear();
    lastAlpha_ = 0;
    ReleaseSurface();
    if (popupHwnd_) {
        if (IsWindow(popupHwnd_)) DestroyWindow(popupHwnd_);
        popupHwnd_ = nullptr;
    }
    ownerHwnd_ = nullptr;
}

} // namespace tl
