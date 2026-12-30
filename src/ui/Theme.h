#pragma once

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

        auto hasFontFamily = [](const wchar_t* face) -> bool {
            bool found = false;
            HDC dc = GetDC(nullptr);
            if (!dc) return false;
            LOGFONTW lf{};
            lf.lfCharSet = DEFAULT_CHARSET;
            wcsncpy_s(lf.lfFaceName, face, _TRUNCATE);
            EnumFontFamiliesExW(dc, &lf, [](const LOGFONTW*, const TEXTMETRICW*, DWORD, LPARAM lp) -> int {
                *reinterpret_cast<bool*>(lp) = true;
                return 0;
            }, reinterpret_cast<LPARAM>(&found), 0);
            ReleaseDC(nullptr, dc);
            return found;
        };

        const wchar_t* uiTextFace = hasFontFamily(L"Segoe UI Variable Text") ? L"Segoe UI Variable Text" : L"Segoe UI";
        const wchar_t* uiDispFace = hasFontFamily(L"Segoe UI Variable Display") ? L"Segoe UI Variable Display" : uiTextFace;
        const wchar_t* monoFace   = hasFontFamily(L"Cascadia Mono") ? L"Cascadia Mono" : L"Consolas";

        auto mkFontHalfPt = [this](int halfPt, int weight, const wchar_t* face) -> HFONT {
            return CreateFontW(
                -MulDiv(halfPt, static_cast<int>(dpi), 144),
                0, 0, 0, weight, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_NATURAL_QUALITY, DEFAULT_PITCH | FF_SWISS, face);
        };

        fontRegular   = mkFontHalfPt(20, FW_NORMAL,   uiTextFace); // 10.0pt
        fontMedium    = mkFontHalfPt(20, FW_SEMIBOLD, uiTextFace); // 10.0pt
        fontSection   = mkFontHalfPt(22, FW_SEMIBOLD, uiTextFace); // 11.0pt
        fontTitle     = mkFontHalfPt(32, FW_SEMIBOLD, uiDispFace); // 16.0pt
        fontKpiSm     = mkFontHalfPt(29, FW_SEMIBOLD, uiDispFace); // 14.5pt
        fontSmall     = mkFontHalfPt(18, FW_NORMAL,   uiTextFace); // 9.0pt
        fontSmallBold = mkFontHalfPt(18, FW_SEMIBOLD, uiTextFace); // 9.0pt
        fontHeader    = mkFontHalfPt(18, FW_NORMAL,   uiTextFace); // 9.0pt
        fontBadge     = mkFontHalfPt(17, FW_SEMIBOLD, uiTextFace); // 8.5pt
        fontMono      = mkFontHalfPt(19, FW_NORMAL,   monoFace);   // 9.5pt

        RefreshBrushes(canvas, surface, surfaceAlt, muted);
    }

    void Destroy() {
        auto delObj = [](auto& h) {
            if (h) {
                DeleteObject(h);
                h = nullptr;
            }
        };
        delObj(fontRegular);
        delObj(fontMedium);
        delObj(fontSection);
        delObj(fontTitle);
        delObj(fontKpiSm);
        delObj(fontSmall);
        delObj(fontSmallBold);
        delObj(fontHeader);
        delObj(fontBadge);
        delObj(fontMono);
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
