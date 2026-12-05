#pragma once

#include <windows.h>
#include <objidl.h>
#include <algorithm>
#include <string>

#pragma warning(push)
#pragma warning(disable: 4458)
namespace Gdiplus {
using std::min;
using std::max;
}
#include <gdiplus.h>
#pragma warning(pop)

namespace tl {

// RAII GDI+ 运行时守护（纯 CPU 抗锯齿矢量渲染，不加载 Direct3D/显卡驱动）
class GdiplusGuard {
public:
    GdiplusGuard() {
        Gdiplus::GdiplusStartupInput input;
        if (Gdiplus::GdiplusStartup(&token_, &input, nullptr) == Gdiplus::Ok) {
            started_ = true;
        }
    }
    ~GdiplusGuard() {
        if (started_) {
            Gdiplus::GdiplusShutdown(token_);
            started_ = false;
        }
    }
    GdiplusGuard(const GdiplusGuard&) = delete;
    GdiplusGuard& operator=(const GdiplusGuard&) = delete;

private:
    ULONG_PTR token_ = 0;
    bool started_ = false;
};

struct ThemePalette {
    // 精密浅色阶梯表面（Linear Light / Fluent 2 风格）
    static constexpr COLORREF BgCanvas      = RGB(244, 246, 250); // #F4F6FA
    static constexpr COLORREF BgSurface     = RGB(255, 255, 255); // #FFFFFF
    static constexpr COLORREF BgSurfaceAlt  = RGB(248, 250, 252); // #F8FAFC
    static constexpr COLORREF BgDockTrack   = RGB(238, 242, 247); // #EEF2F7
    static constexpr COLORREF BgMuted       = RGB(241, 245, 249); // #F1F5F9
    static constexpr COLORREF BgHover       = RGB(248, 250, 252); // #F8FAFC
    static constexpr COLORREF BgRowAlt      = RGB(251, 252, 254); // #FBFCFE
    static constexpr COLORREF BgChildRow    = RGB(247, 249, 252); // #F7F9FC
    static constexpr COLORREF BgRowSelected = RGB(239, 246, 255); // #EFF6FF

    static constexpr COLORREF BorderSubtle  = RGB(226, 232, 240); // #E2E8F0
    static constexpr COLORREF BorderStrong  = RGB(203, 213, 225); // #CBD5E1
    static constexpr COLORREF Hairline      = RGB(241, 245, 249); // #F1F5F9

    static constexpr COLORREF TextPrimary   = RGB(15, 23, 42);    // #0F172A
    static constexpr COLORREF TextBody      = RGB(51, 65, 85);    // #334155
    static constexpr COLORREF TextSecondary = RGB(100, 116, 139); // #64748B
    static constexpr COLORREF TextMuted     = RGB(148, 163, 184); // #94A3B8

    static constexpr COLORREF Accent        = RGB(37, 99, 235);   // #2563EB
    static constexpr COLORREF AccentLight   = RGB(59, 130, 246);  // #3B82F6
    static constexpr COLORREF AccentDark    = RGB(29, 78, 216);   // #1D4ED8
    static constexpr COLORREF AccentSoft    = RGB(239, 246, 255); // #EFF6FF
    static constexpr COLORREF AccentPillBg  = RGB(219, 234, 254); // #DBEAFE
    static constexpr COLORREF AccentPillFg  = RGB(29, 78, 216);   // #1D4ED8

    static constexpr COLORREF Emerald       = RGB(16, 185, 129);  // #10B981
    static constexpr COLORREF Green         = RGB(5, 150, 105);   // #059669
    static constexpr COLORREF GreenSoft     = RGB(236, 253, 245); // #ECFDF5
    static constexpr COLORREF GreenPillBg   = RGB(209, 250, 229); // #D1FAE5
    static constexpr COLORREF GreenPillFg   = RGB(4, 120, 87);    // #047857

    static constexpr COLORREF Indigo        = RGB(99, 102, 241);  // #6366F1
    static constexpr COLORREF Purple        = RGB(124, 58, 237);  // #7C3AED
    static constexpr COLORREF PurpleSoft    = RGB(245, 243, 255); // #F5F3FF
    static constexpr COLORREF PurplePillBg  = RGB(237, 233, 254); // #EDE9FE
    static constexpr COLORREF PurplePillFg  = RGB(109, 40, 217);  // #6D28D9

    static constexpr COLORREF Red           = RGB(220, 38, 38);   // #DC2626
    static constexpr COLORREF RedSoft       = RGB(254, 242, 242); // #FEF2F2
    static constexpr COLORREF RedBorder     = RGB(252, 165, 165); // #FCA5A5
    static constexpr COLORREF RedPillBg     = RGB(254, 226, 226); // #FEE2E2
    static constexpr COLORREF RedPillFg     = RGB(185, 28, 28);   // #B91C1C

    static constexpr COLORREF Amber         = RGB(217, 119, 6);   // #D97706
    static constexpr COLORREF AmberSoft     = RGB(254, 243, 199); // #FEF3C7
    static constexpr COLORREF AmberFg       = RGB(180, 83, 9);    // #B45309
};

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
    UINT dpi = 96;
    HFONT fontRegular = nullptr;
    HFONT fontMedium = nullptr;
    HFONT fontSection = nullptr;
    HFONT fontBrand = nullptr;
    HFONT fontTitle = nullptr;
    HFONT fontKpi = nullptr;
    HFONT fontKpiSm = nullptr;
    HFONT fontKpiPct = nullptr;
    HFONT fontSmall = nullptr;
    HFONT fontHeader = nullptr;
    HFONT fontBadge = nullptr;
    HFONT fontMono = nullptr;

    HBRUSH brCanvas = nullptr;
    HBRUSH brSurface = nullptr;
    HBRUSH brSurfaceAlt = nullptr;
    HBRUSH brMuted = nullptr;

    int S(int px) const { return MulDiv(px, static_cast<int>(dpi), 96); }
    float Sf(float px) const { return px * static_cast<float>(dpi) / 96.0f; }

    void Init(UINT targetDpi) {
        Destroy();
        dpi = targetDpi ? targetDpi : 96;
        auto mkFontHalfPt = [this](int halfPt, int weight, const wchar_t* face) -> HFONT {
            return CreateFontW(
                -MulDiv(halfPt, static_cast<int>(dpi), 144),
                0, 0, 0, weight, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, face);
        };
        fontRegular  = mkFontHalfPt(19, FW_NORMAL,   L"Microsoft YaHei UI"); // 9.5pt
        fontMedium   = mkFontHalfPt(19, FW_SEMIBOLD, L"Microsoft YaHei UI"); // 9.5pt Semibold
        fontSection  = mkFontHalfPt(21, FW_SEMIBOLD, L"Microsoft YaHei UI"); // 10.5pt Semibold
        fontBrand    = mkFontHalfPt(23, FW_BOLD,     L"Segoe UI");           // 11.5pt Bold
        fontTitle    = mkFontHalfPt(32, FW_SEMIBOLD, L"Microsoft YaHei UI"); // 16pt Semibold
        fontKpi      = mkFontHalfPt(36, FW_BOLD,     L"Segoe UI");           // 18pt Bold tabular
        fontKpiSm    = mkFontHalfPt(22, FW_SEMIBOLD, L"Segoe UI");           // 11pt Semibold
        fontKpiPct   = mkFontHalfPt(22, FW_BOLD,     L"Segoe UI");           // 11pt Bold percentage
        fontSmall    = mkFontHalfPt(17, FW_NORMAL,   L"Microsoft YaHei UI"); // 8.5pt
        fontHeader   = mkFontHalfPt(17, FW_SEMIBOLD, L"Microsoft YaHei UI"); // 8.5pt Semibold
        fontBadge    = mkFontHalfPt(15, FW_BOLD,     L"Segoe UI");           // 7.5pt Bold
        fontMono     = mkFontHalfPt(19, FW_NORMAL,   L"Consolas");           // 9.5pt Mono

        brCanvas     = CreateSolidBrush(ThemePalette::BgCanvas);
        brSurface    = CreateSolidBrush(ThemePalette::BgSurface);
        brSurfaceAlt = CreateSolidBrush(ThemePalette::BgSurfaceAlt);
        brMuted      = CreateSolidBrush(ThemePalette::BgMuted);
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
        delObj(fontBrand);
        delObj(fontTitle);
        delObj(fontKpi);
        delObj(fontKpiSm);
        delObj(fontKpiPct);
        delObj(fontSmall);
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
