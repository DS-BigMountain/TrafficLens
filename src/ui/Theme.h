#pragma once

#include <windows.h>
#include <dwmapi.h>
#include <objidl.h>
#include <algorithm>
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
    static constexpr int kGlobalUiScaleNum = 5;
    static constexpr int kGlobalUiScaleDen = 4;

    UINT rawDpi = 96;
    UINT dpi = 120;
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
        dpi = static_cast<UINT>(MulDiv(static_cast<int>(rawDpi), kGlobalUiScaleNum, kGlobalUiScaleDen));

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

        // Windows 11 现代字阶体系：适度放大全局字阶并保持清晰层级（自动链接至 Microsoft YaHei UI）
        fontRegular  = mkFontHalfPt(23, FW_NORMAL,   uiTextFace); // 11.5pt 正文与表格数据
        fontMedium   = mkFontHalfPt(23, FW_SEMIBOLD, uiTextFace); // 11.5pt 选中项与主实体的半粗强调
        fontSection  = mkFontHalfPt(25, FW_SEMIBOLD, uiTextFace); // 12.5pt 卡片区块标题
        fontTitle    = mkFontHalfPt(35, FW_SEMIBOLD, uiDispFace); // 17.5pt 页面主标题
        fontKpiSm    = mkFontHalfPt(32, FW_SEMIBOLD, uiDispFace); // 16.0pt KPI 卡片主读数
        fontSmall     = mkFontHalfPt(21, FW_NORMAL,   uiTextFace); // 10.5pt 次级标签与坐标轴
        fontSmallBold = mkFontHalfPt(21, FW_SEMIBOLD, uiTextFace); // 10.5pt 分段控件选中态（与常规态等字号不跳动）
        fontHeader    = mkFontHalfPt(21, FW_NORMAL,   uiTextFace); // 10.5pt 表头（清爽常规字重）
        fontBadge    = mkFontHalfPt(19, FW_SEMIBOLD, uiTextFace); // 9.5pt  紧凑类型徽标
        fontMono     = mkFontHalfPt(21, FW_NORMAL,   monoFace);   // 10.5pt 等宽代码与时间戳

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
