#pragma once

#include <windows.h>
#include <dwmapi.h>
#include <objidl.h>
#include <algorithm>
#include <cmath>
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
    // Windows 11 Fluent 中性黑白灰表面体系（零冷蓝偏色）
    static constexpr COLORREF BgCanvas      = RGB(243, 243, 243); // #F3F3F3
    static constexpr COLORREF BgSurface     = RGB(255, 255, 255); // #FFFFFF
    static constexpr COLORREF BgSurfaceAlt  = RGB(249, 249, 249); // #F9F9F9
    static constexpr COLORREF BgDockTrack   = RGB(235, 235, 235); // #EBEBEB
    static constexpr COLORREF BgMuted       = RGB(240, 240, 240); // #F0F0F0
    static constexpr COLORREF BgHover       = RGB(245, 245, 245); // #F5F5F5
    static constexpr COLORREF BgPressed     = RGB(232, 232, 232); // #E8E8E8
    static constexpr COLORREF BgRowAlt      = RGB(252, 252, 252); // #FCFCFC
    static constexpr COLORREF BgChildRow    = RGB(248, 248, 248); // #F8F8F8
    static constexpr COLORREF BgRowSelected = RGB(238, 238, 238); // #EEEEEE

    // 中性边框与分割线
    static constexpr COLORREF BorderSubtle  = RGB(229, 229, 229); // #E5E5E5
    static constexpr COLORREF BorderStrong  = RGB(204, 204, 204); // #CCCCCC
    static constexpr COLORREF Hairline      = RGB(240, 240, 240); // #F0F0F0

    // 中性字色阶梯
    static constexpr COLORREF TextPrimary   = RGB(26, 26, 26);    // #1A1A1A
    static constexpr COLORREF TextBody      = RGB(64, 64, 64);    // #404040
    static constexpr COLORREF TextSecondary = RGB(96, 96, 96);    // #606060
    static constexpr COLORREF TextMuted     = RGB(138, 138, 138); // #8A8A8A

    // 黑白灰图表、进度条与标签色阶
    static constexpr COLORREF InkStrong     = RGB(38, 38, 38);    // #262626
    static constexpr COLORREF InkMedium     = RGB(115, 115, 115); // #737373
    static constexpr COLORREF PillBg        = RGB(242, 242, 242); // #F2F2F2
    static constexpr COLORREF PillStrongBg  = RGB(234, 234, 234); // #EAEAEA
    static constexpr COLORREF PillBorder    = RGB(218, 218, 218); // #DADADA
    static constexpr COLORREF PillFg        = RGB(51, 51, 51);    // #333333

    // Windows 11 原生克制语义色（仅用于危险操作与连接测试结果）
    static constexpr COLORREF DangerFg      = RGB(196, 43, 28);   // #C42B1C
    static constexpr COLORREF DangerSoft    = RGB(253, 244, 244); // #FDF4F4
    static constexpr COLORREF DangerHover   = RGB(250, 232, 232); // #FAE8E8
    static constexpr COLORREF DangerBorder  = RGB(230, 185, 180); // #E6B9B4

    static constexpr COLORREF SuccessFg     = RGB(15, 123, 15);   // #0F7B0F
    static constexpr COLORREF SuccessSoft   = RGB(243, 249, 243); // #F3F9F3
    static constexpr COLORREF SuccessBorder = RGB(198, 224, 198); // #C6E0C6

    // Windows 11 默认系统强调色兜底值
    static constexpr COLORREF WinDefaultAccent = RGB(0, 103, 192); // #0067C0
};

struct SystemAccent {
    COLORREF base     = ThemePalette::WinDefaultAccent;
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

inline SystemAccent QueryWindowsSystemAccent() {
    COLORREF raw = ThemePalette::WinDefaultAccent;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\DWM", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        DWORD val = 0;
        DWORD sz = sizeof(val);
        DWORD type = 0;
        if (RegQueryValueExW(hKey, L"AccentColor", nullptr, &type, reinterpret_cast<BYTE*>(&val), &sz) == ERROR_SUCCESS && type == REG_DWORD) {
            // AccentColor 存储格式为 0xAABBGGRR，与 Win32 COLORREF (0x00BBGGRR) 一致
            raw = static_cast<COLORREF>(val & 0x00FFFFFFu);
        } else {
            sz = sizeof(val);
            if (RegQueryValueExW(hKey, L"ColorizationColor", nullptr, &type, reinterpret_cast<BYTE*>(&val), &sz) == ERROR_SUCCESS && type == REG_DWORD) {
                // ColorizationColor 存储格式为 0xAARRGGBB
                raw = RGB((val >> 16) & 0xFFu, (val >> 8) & 0xFFu, val & 0xFFu);
            }
        }
        RegCloseKey(hKey);
    }

    // 保障主按钮白字对比度：若系统强调色过浅，则适度压深至可读亮度区间
    double lum = (0.299 * GetRValue(raw) + 0.587 * GetGValue(raw) + 0.114 * GetBValue(raw)) / 255.0;
    COLORREF base = raw;
    if (lum > 0.50) {
        double darken = std::clamp((lum - 0.42) / std::max(0.01, lum), 0.12, 0.55);
        base = BlendRgb(raw, RGB(0, 0, 0), darken);
    }

    SystemAccent out;
    out.base     = base;
    out.hover    = BlendRgb(base, RGB(0, 0, 0), 0.10);
    out.pressed  = BlendRgb(base, RGB(0, 0, 0), 0.22);
    out.soft     = BlendRgb(base, RGB(255, 255, 255), 0.88);
    out.disabled = BlendRgb(base, RGB(220, 220, 220), 0.58);
    return out;
}

inline const SystemAccent& GetSystemAccent(bool refresh = false) {
    static bool initialized = false;
    static SystemAccent cached{};
    if (!initialized || refresh) {
        cached = QueryWindowsSystemAccent();
        initialized = true;
    }
    return cached;
}

inline void ApplyNativeWindowFrame(HWND hwnd, COLORREF captionBg) {
    if (!hwnd) return;
    BOOL darkMode = FALSE;
    DwmSetWindowAttribute(hwnd, 20, &darkMode, sizeof(darkMode));
    DWORD cornerPref = 2; // DWMWCP_ROUND
    DwmSetWindowAttribute(hwnd, 33, &cornerPref, sizeof(cornerPref));
    COLORREF borderColor = ThemePalette::BorderSubtle;
    DwmSetWindowAttribute(hwnd, 34, &borderColor, sizeof(borderColor));
    DwmSetWindowAttribute(hwnd, 35, &captionBg, sizeof(captionBg));
    COLORREF textColor = ThemePalette::TextPrimary;
    DwmSetWindowAttribute(hwnd, 36, &textColor, sizeof(textColor));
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
        fontKpiPct   = mkFontHalfPt(21, FW_SEMIBOLD, L"Segoe UI");           // 10.5pt Semibold
        fontSmall    = mkFontHalfPt(17, FW_NORMAL,   L"Microsoft YaHei UI"); // 8.5pt
        fontHeader   = mkFontHalfPt(17, FW_SEMIBOLD, L"Microsoft YaHei UI"); // 8.5pt Semibold
        fontBadge    = mkFontHalfPt(15, FW_SEMIBOLD, L"Segoe UI");           // 7.5pt Semibold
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
