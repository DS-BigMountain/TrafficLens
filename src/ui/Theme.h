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
    static constexpr COLORREF BgCanvas      = RGB(243, 243, 243);
    static constexpr COLORREF BgSurface     = RGB(255, 255, 255);
    static constexpr COLORREF BgSurfaceAlt  = RGB(249, 249, 249);
    static constexpr COLORREF BgDockTrack   = RGB(235, 235, 235);
    static constexpr COLORREF BgMuted       = RGB(240, 240, 240);
    static constexpr COLORREF BgHover       = RGB(245, 245, 245);
    static constexpr COLORREF BgPressed     = RGB(232, 232, 232);
    static constexpr COLORREF BgRowAlt      = RGB(252, 252, 252);
    static constexpr COLORREF BgChildRow    = RGB(248, 248, 248);
    static constexpr COLORREF BgRowSelected = RGB(238, 238, 238);

    static constexpr COLORREF BorderSubtle  = RGB(229, 229, 229);
    static constexpr COLORREF BorderStrong  = RGB(204, 204, 204);
    static constexpr COLORREF Hairline      = RGB(240, 240, 240);

    static constexpr COLORREF TextPrimary   = RGB(26, 26, 26);
    static constexpr COLORREF TextBody      = RGB(64, 64, 64);
    static constexpr COLORREF TextSecondary = RGB(96, 96, 96);
    static constexpr COLORREF TextMuted     = RGB(138, 138, 138);

    static constexpr COLORREF InkStrong     = RGB(38, 38, 38);
    static constexpr COLORREF InkMedium     = RGB(115, 115, 115);
    static constexpr COLORREF PillBg        = RGB(242, 242, 242);
    static constexpr COLORREF PillStrongBg  = RGB(234, 234, 234);
    static constexpr COLORREF PillBorder    = RGB(218, 218, 218);
    static constexpr COLORREF PillFg        = RGB(51, 51, 51);

    static constexpr COLORREF DangerFg      = RGB(196, 43, 28);
    static constexpr COLORREF DangerSoft    = RGB(253, 244, 244);
    static constexpr COLORREF DangerHover   = RGB(250, 232, 232);
    static constexpr COLORREF DangerBorder  = RGB(230, 185, 180);

    static constexpr COLORREF SuccessFg     = RGB(15, 123, 15);
    static constexpr COLORREF SuccessSoft   = RGB(243, 249, 243);
    static constexpr COLORREF SuccessBorder = RGB(198, 224, 198);

    static constexpr COLORREF WinDefaultAccent = RGB(0, 103, 192);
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
            raw = static_cast<COLORREF>(val & 0x00FFFFFFu);
        } else {
            sz = sizeof(val);
            if (RegQueryValueExW(hKey, L"ColorizationColor", nullptr, &type, reinterpret_cast<BYTE*>(&val), &sz) == ERROR_SUCCESS && type == REG_DWORD) {
                raw = RGB((val >> 16) & 0xFFu, (val >> 8) & 0xFFu, val & 0xFFu);
            }
        }
        RegCloseKey(hKey);
    }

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
    HFONT fontSmallBold = nullptr;
    HFONT fontHeader = nullptr;
    HFONT fontBadge = nullptr;
    HFONT fontMono = nullptr;

    HBRUSH brCanvas = nullptr;
    HBRUSH brSurface = nullptr;
    HBRUSH brSurfaceAlt = nullptr;
    HBRUSH brMuted = nullptr;

    int S(int px) const { return MulDiv(px, static_cast<int>(dpi), 96); }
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

    void Init(UINT targetDpi, COLORREF canvas = ThemePalette::BgCanvas, COLORREF surface = ThemePalette::BgSurface, COLORREF surfaceAlt = ThemePalette::BgSurfaceAlt, COLORREF muted = ThemePalette::BgMuted) {
        Destroy();
        dpi = targetDpi ? targetDpi : 96;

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

        // Windows 11 现代字阶体系：Segoe UI Variable 主字体（自动链接至 Microsoft YaHei UI），自然亚像素渲染，克制字重层级
        fontRegular  = mkFontHalfPt(20, FW_NORMAL,   uiTextFace); // 10.0pt 正文与表格数据
        fontMedium   = mkFontHalfPt(20, FW_SEMIBOLD, uiTextFace); // 10.0pt 选中项与主实体的半粗强调
        fontSection  = mkFontHalfPt(21, FW_SEMIBOLD, uiTextFace); // 10.5pt 卡片区块标题
        fontBrand    = mkFontHalfPt(24, FW_SEMIBOLD, uiDispFace); // 12.0pt 品牌标识
        fontTitle    = mkFontHalfPt(31, FW_SEMIBOLD, uiDispFace); // 15.5pt 页面主标题
        fontKpi      = mkFontHalfPt(36, FW_SEMIBOLD, uiDispFace); // 18.0pt 主指标数值
        fontKpiSm    = mkFontHalfPt(28, FW_SEMIBOLD, uiDispFace); // 14.0pt KPI 卡片主读数
        fontKpiPct   = mkFontHalfPt(19, FW_SEMIBOLD, uiTextFace); // 9.5pt  占比读数
        fontSmall     = mkFontHalfPt(18, FW_NORMAL,   uiTextFace); // 9.0pt  次级标签与坐标轴
        fontSmallBold = mkFontHalfPt(18, FW_SEMIBOLD, uiTextFace); // 9.0pt  分段控件选中态（与常规态等字号不跳动）
        fontHeader    = mkFontHalfPt(18, FW_NORMAL,   uiTextFace); // 9.0pt  表头（采用清爽常规字重，避免粗黑块感）
        fontBadge    = mkFontHalfPt(16, FW_SEMIBOLD, uiTextFace); // 8.0pt  紧凑类型徽标
        fontMono     = mkFontHalfPt(19, FW_NORMAL,   monoFace);   // 9.5pt  等宽代码与规则预览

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
        delObj(fontBrand);
        delObj(fontTitle);
        delObj(fontKpi);
        delObj(fontKpiSm);
        delObj(fontKpiPct);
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
