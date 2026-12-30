#include "ToastBanner.h"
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

    // 1. 测量文本尺寸（使用与主界面一致的 Microsoft YaHei UI 字号）
    Gdiplus::FontFamily family(L"Microsoft YaHei UI");
    Gdiplus::FontFamily fallback(L"Segoe UI");
    const Gdiplus::FontFamily& useFam = family.IsAvailable() ? family : fallback;
    float fontPx = 13.5f * sf;
    Gdiplus::Font font(&useFam, fontPx, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);

    Gdiplus::StringFormat fmt(Gdiplus::StringFormat::GenericTypographic());
    fmt.SetFormatFlags(Gdiplus::StringFormatFlagsNoWrap);
    fmt.SetTrimming(Gdiplus::StringTrimmingEllipsisCharacter);
    fmt.SetAlignment(Gdiplus::StringAlignmentNear);
    fmt.SetLineAlignment(Gdiplus::StringAlignmentCenter);

    float measuredW = 140.0f * sf;
    {
        Gdiplus::Graphics mg(screenDc);
        mg.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);
        Gdiplus::RectF layout(0.0f, 0.0f, static_cast<float>(maxCardW), 40.0f * sf);
        Gdiplus::RectF bound;
        if (mg.MeasureString(text_.c_str(), static_cast<INT>(text_.size()), &font, layout, &fmt, &bound) == Gdiplus::Ok) {
            measuredW = std::ceil(bound.Width) + 4.0f * sf;
        }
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
    bmi.bmiHeader.biHeight = -totalH; // top-down DIB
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

    {
        Gdiplus::Graphics g(memDc);
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);
        g.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);

        float rad = 7.0f * sf;
        RECT cardRc{ shadowPad, shadowPad, shadowPad + cardW, shadowPad + cardH };

        // 多层柔和投影（清晰区分于下方列表内容，呈现轻量浮窗质感）
        const int shadowAlpha[3] = { th.isDark ? 36 : 14, th.isDark ? 48 : 20, th.isDark ? 64 : 28 };
        const int shadowGrow[3]  = { res.S(4), res.S(2), res.S(1) };
        const int shadowOffY[3]  = { res.S(3), res.S(2), res.S(1) };
        for (int i = 0; i < 3; ++i) {
            RECT sRc{
                cardRc.left - shadowGrow[i],
                cardRc.top - shadowGrow[i] + shadowOffY[i],
                cardRc.right + shadowGrow[i],
                cardRc.bottom + shadowGrow[i] + shadowOffY[i]
            };
            Gdiplus::GraphicsPath sp;
            AddRoundRectPath(sp,
                static_cast<float>(sRc.left), static_cast<float>(sRc.top),
                static_cast<float>(sRc.right - sRc.left), static_cast<float>(sRc.bottom - sRc.top),
                rad + static_cast<float>(shadowGrow[i]));
            Gdiplus::SolidBrush sb(Gdiplus::Color(static_cast<BYTE>(shadowAlpha[i]), 0, 0, 0));
            g.FillPath(&sb, &sp);
        }

        // 浮窗主体卡片（Windows 11 Fluent 卡片质感 + 左侧语义细条）
        COLORREF cardBg = th.isDark ? RGB(34, 40, 52) : RGB(255, 255, 255);
        COLORREF cardBd = isError_ ? th.dangerBorder : (th.isDark ? th.borderStrong : RGB(212, 220, 232));
        COLORREF accentCol = isError_ ? th.dangerFg : acc.base;
        COLORREF fgCol = th.textPrimary;

        DrawRoundRectAA(g, cardRc, rad, ToGpColor(cardBg, 250), ToGpColor(cardBd, 255), 1.0f);

        Gdiplus::GraphicsPath barPath;
        AddRoundRectPath(barPath,
            static_cast<float>(cardRc.left + res.S(4)),
            static_cast<float>(cardRc.top + res.S(9)),
            3.0f * sf,
            static_cast<float>(cardH - res.S(18)),
            1.5f * sf);
        Gdiplus::SolidBrush barBr(ToGpColor(accentCol, 255));
        g.FillPath(&barBr, &barPath);

        float icSz = 14.0f * sf;
        DrawVectorIcon(g, isError_ ? VectorIconId::Alert : VectorIconId::Check,
            static_cast<float>(cardRc.left + padL),
            static_cast<float>(cardRc.top) + (static_cast<float>(cardH) - icSz) * 0.5f,
            icSz, isError_ ? th.dangerFg : th.successFg, 1.85f * sf);

        float txtX = static_cast<float>(cardRc.left + padL + iconW + iconGap);
        float txtW = std::max(10.0f, static_cast<float>(cardRc.right - padR) - txtX);
        Gdiplus::RectF txtRect(txtX, static_cast<float>(cardRc.top), txtW, static_cast<float>(cardH));
        Gdiplus::SolidBrush txtBr(ToGpColor(fgCol, 255));
        g.DrawString(text_.c_str(), static_cast<INT>(text_.size()), &font, txtRect, &fmt, &txtBr);
    }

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
