#pragma once

#include "DirectRender.h"
#include <windows.h>
#include <dwmapi.h>
#include <objidl.h>
#include <algorithm>
#include <atomic>
#include <cmath>
#include <string>
#include <utility>

#pragma warning(push)
#pragma warning(disable: 4458)
namespace Gdiplus {
using std::min;
using std::max;
}
#include <gdiplus.h>
#pragma warning(pop)

namespace tl {

struct SystemAccent {
    COLORREF base     = RGB(0, 103, 192);
    COLORREF hover    = RGB(0, 92, 173);
    COLORREF pressed  = RGB(0, 78, 148);
    COLORREF soft     = RGB(235, 243, 250);
    COLORREF disabled = RGB(166, 197, 224);
};

inline COLORREF BlendRgb(COLORREF a, COLORREF b, double tB) {
    double t = std::clamp(tB, 0.0, 1.0);
    auto mix = [t](BYTE ca, BYTE cb) -> BYTE {
        return static_cast<BYTE>(std::clamp(static_cast<int>(std::lround(ca * (1.0 - t) + cb * t)), 0, 255));
    };
    return RGB(
        mix(GetRValue(a), GetRValue(b)),
        mix(GetGValue(a), GetGValue(b)),
        mix(GetBValue(a), GetBValue(b)));
}

inline Gdiplus::Color ToGpColor(COLORREF c, BYTE alpha = 255) {
    return Gdiplus::Color(alpha, GetRValue(c), GetGValue(c), GetBValue(c));
}

enum class ModernButtonKind {
    Secondary = 0,
    Primary = 1,
    Danger = 2,
    Ghost = 3
};

struct UiResources {
    static std::atomic<int>& GlobalScalePercentStorage() {
        static std::atomic<int> scalePct{ 100 };
        return scalePct;
    }

    static int GlobalScalePercent() {
        return GlobalScalePercentStorage().load(std::memory_order_relaxed);
    }

    static void SetGlobalScalePercent(int pct) {
        int norm = 100;
        if (pct <= 95) norm = 90;
        else if (pct <= 105) norm = 100;
        else if (pct <= 117) norm = 110;
        else norm = 125;
        GlobalScalePercentStorage().store(norm, std::memory_order_relaxed);
    }

    UINT rawDpi = 96;
    UINT dpi = 96;
    HFONT fontRegular = nullptr;
    HFONT fontMedium = nullptr;
    HFONT fontSection = nullptr;
    HFONT fontTitle = nullptr;
    HFONT fontKpiSm = nullptr;
    HFONT fontSmall = nullptr;
    HFONT fontSmallBold = nullptr;
    HFONT fontHeader = nullptr;
    HFONT fontBadge = nullptr;
    HFONT fontMono = nullptr;
    HFONT fontMonoMedium = nullptr;
    HFONT fontMonoSmall = nullptr;

    HBRUSH brCanvas = nullptr;
    HBRUSH brSurface = nullptr;
    HBRUSH brSurfaceAlt = nullptr;
    HBRUSH brMuted = nullptr;

    UiResources() = default;
    UiResources(const UiResources&) = delete;
    UiResources& operator=(const UiResources&) = delete;

    void Swap(UiResources& other) noexcept {
        std::swap(rawDpi, other.rawDpi);
        std::swap(dpi, other.dpi);
        std::swap(fontRegular, other.fontRegular);
        std::swap(fontMedium, other.fontMedium);
        std::swap(fontSection, other.fontSection);
        std::swap(fontTitle, other.fontTitle);
        std::swap(fontKpiSm, other.fontKpiSm);
        std::swap(fontSmall, other.fontSmall);
        std::swap(fontSmallBold, other.fontSmallBold);
        std::swap(fontHeader, other.fontHeader);
        std::swap(fontBadge, other.fontBadge);
        std::swap(fontMono, other.fontMono);
        std::swap(fontMonoMedium, other.fontMonoMedium);
        std::swap(fontMonoSmall, other.fontMonoSmall);
        std::swap(brCanvas, other.brCanvas);
        std::swap(brSurface, other.brSurface);
        std::swap(brSurfaceAlt, other.brSurfaceAlt);
        std::swap(brMuted, other.brMuted);
    }

    int S(int px) const { return MulDiv(px, static_cast<int>(dpi), 96); }
    int SRaw(int px) const { return MulDiv(px, static_cast<int>(rawDpi), 96); }
    float Sf(float px) const { return px * static_cast<float>(dpi) / 96.0f; }

    void RefreshBrushes(COLORREF canvas, COLORREF surface, COLORREF surfaceAlt, COLORREF muted) {
        auto resetBr = [](HBRUSH& br, COLORREF col) {
            if (br) DeleteObject(br);
            br = CreateSolidBrush(col);
        };
        resetBr(brCanvas, canvas);
        resetBr(brSurface, surface);
        resetBr(brSurfaceAlt, surfaceAlt);
        resetBr(brMuted, muted);
    }

    void Init(UINT targetDpi, COLORREF canvas = RGB(243, 243, 243), COLORREF surface = RGB(255, 255, 255), COLORREF surfaceAlt = RGB(249, 249, 249), COLORREF muted = RGB(240, 240, 240)) {
        Destroy();
        rawDpi = targetDpi ? targetDpi : 96;
        int scalePct = GlobalScalePercent();
        dpi = static_cast<UINT>(std::max(72, MulDiv(static_cast<int>(rawDpi), scalePct, 100)));

        std::wstring sysFace = L"Segoe UI";
        NONCLIENTMETRICSW ncm{};
        ncm.cbSize = sizeof(ncm);
        if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0) &&
            ncm.lfMessageFont.lfFaceName[0] != L'\0') {
            sysFace = ncm.lfMessageFont.lfFaceName;
        }
        const wchar_t* face = sysFace.c_str();

        auto mkFont = [this, face](
            float sizeDip,
            int gdiWeight,
            DWRITE_FONT_WEIGHT dwWeight) -> HFONT {
            float sizePx = sizeDip * static_cast<float>(dpi) / 96.0f;
            int gdiHeight = -std::max(8, static_cast<int>(std::lround(sizePx)));
            HFONT hf = CreateFontW(
                gdiHeight,
                0, 0, 0, gdiWeight, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, face);
            if (hf) {
                DWriteFontSpec spec;
                spec.family = face;
                spec.sizePx = sizePx;
                spec.weight = dwWeight;
                spec.tabularNums = true;
                spec.isMono = false;
                spec.letterSpacingPx = 0.0f;
                DirectRender::RegisterFont(hf, spec);
            }
            return hf;
        };

        fontRegular    = mkFont(13.0f, FW_NORMAL,   DWRITE_FONT_WEIGHT_NORMAL);
        fontMedium     = mkFont(13.0f, FW_NORMAL,   DWRITE_FONT_WEIGHT_MEDIUM);
        fontSection    = mkFont(16.0f, FW_SEMIBOLD, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        fontTitle      = mkFont(21.0f, FW_SEMIBOLD, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        fontKpiSm      = mkFont(20.0f, FW_SEMIBOLD, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        fontSmall      = mkFont(12.0f, FW_NORMAL,   DWRITE_FONT_WEIGHT_NORMAL);
        fontSmallBold  = mkFont(12.0f, FW_NORMAL,   DWRITE_FONT_WEIGHT_MEDIUM);
        fontHeader     = mkFont(12.0f, FW_NORMAL,   DWRITE_FONT_WEIGHT_MEDIUM);
        fontBadge      = mkFont(11.5f, FW_NORMAL,   DWRITE_FONT_WEIGHT_MEDIUM);
        fontMono       = mkFont(12.5f, FW_NORMAL,   DWRITE_FONT_WEIGHT_NORMAL);
        fontMonoMedium = mkFont(12.5f, FW_NORMAL,   DWRITE_FONT_WEIGHT_MEDIUM);
        fontMonoSmall  = mkFont(11.5f, FW_NORMAL,   DWRITE_FONT_WEIGHT_NORMAL);

        RefreshBrushes(canvas, surface, surfaceAlt, muted);
    }

    void Destroy() {
        auto delFont = [](HFONT& h) {
            if (h) {
                DirectRender::UnregisterFont(h);
                DeleteObject(h);
                h = nullptr;
            }
        };
        auto delObj = [](auto& h) {
            if (h) {
                DeleteObject(h);
                h = nullptr;
            }
        };
        delFont(fontRegular);
        delFont(fontMedium);
        delFont(fontSection);
        delFont(fontTitle);
        delFont(fontKpiSm);
        delFont(fontSmall);
        delFont(fontSmallBold);
        delFont(fontHeader);
        delFont(fontBadge);
        delFont(fontMono);
        delFont(fontMonoMedium);
        delFont(fontMonoSmall);
        delObj(brCanvas);
        delObj(brSurface);
        delObj(brSurfaceAlt);
        delObj(brMuted);
    }

    ~UiResources() { Destroy(); }
};

inline void CopyTextToClipboard(HWND owner, const std::wstring& text) {
    if (!OpenClipboard(owner)) return;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hMem) {
        void* ptr = GlobalLock(hMem);
        if (ptr) {
            memcpy(ptr, text.c_str(), bytes);
            GlobalUnlock(hMem);
            SetClipboardData(CF_UNICODETEXT, hMem);
        } else {
            GlobalFree(hMem);
        }
    }
    CloseClipboard();
}

} // namespace tl
