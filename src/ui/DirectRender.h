#pragma once

#include <windows.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
#include <dwrite_1.h>
#include <cstdint>
#include <string>
#include <vector>

namespace tl {

struct DWriteFontSpec {
    std::wstring family;
    float sizePx = 13.0f;
    DWRITE_FONT_WEIGHT weight = DWRITE_FONT_WEIGHT_NORMAL;
    bool italic = false;
    bool tabularNums = true;
    bool isMono = false;
    float letterSpacingPx = 0.0f;
};

class DirectRender {
public:
    static bool EnsureInitialized();
    static void Shutdown();

    static ID2D1Factory* D2DFactory();
    static IDWriteFactory* DWriteFactory();

    static void RegisterFont(HFONT hFont, const DWriteFontSpec& spec);
    static void UnregisterFont(HFONT hFont);
    static bool LookupFontSpec(HFONT hFont, DWriteFontSpec& outSpec);

    static IDWriteTextFormat* GetTextFormat(HFONT hFont, DWriteFontSpec* outSpec = nullptr);
    static IDWriteTextFormat* GetTextFormat(const DWriteFontSpec& spec);
    static IDWriteTypography* TabularTypography();
    static IDWriteRenderingParams* RenderingParams(bool darkMode);

    // Direct2D DC render target scope (handles non-zero viewport origin, clip box, and bitmap bounds)
    class DcScope {
    public:
        DcScope(HDC hdc, const RECT& logicalBounds, bool premultipliedAlpha = false);
        ~DcScope();

        DcScope(const DcScope&) = delete;
        DcScope& operator=(const DcScope&) = delete;

        bool Valid() const { return active_; }
        ID2D1DCRenderTarget* Target() const { return rt_; }
        ID2D1SolidColorBrush* Brush(COLORREF col, float alpha = 1.0f) const;
        D2D1_RECT_F ToD2DRect(const RECT& logicalRc) const;
        D2D1_POINT_2F ToD2DPoint(float lx, float ly) const;
        float OffsetX() const { return offsetX_; }
        float OffsetY() const { return offsetY_; }

    private:
        HDC hdc_ = nullptr;
        int savedDc_ = 0;
        ID2D1DCRenderTarget* rt_ = nullptr;
        ID2D1SolidColorBrush* brush_ = nullptr;
        bool premul_ = false;
        bool active_ = false;
        float offsetX_ = 0.0f;
        float offsetY_ = 0.0f;
    };

    // DirectWrite text rendering & measurement (drop-in replacements for GDI DrawTextW / ExtTextOutW / GetTextExtent)
    static int DrawTextDWrite(HDC hdc, const wchar_t* text, int len, LPRECT lprc, UINT format);
    static bool DrawTextDirect(
        HDC hdc,
        const std::wstring& text,
        const RECT& rc,
        UINT format,
        COLORREF color,
        HFONT font,
        bool premultipliedAlpha = false);
    static bool ExtTextOutDWrite(
        HDC hdc,
        int x,
        int y,
        UINT options,
        const RECT* clipRc,
        const wchar_t* text,
        UINT count);
    static bool MeasureTextDWrite(HDC hdc, const wchar_t* text, int len, SIZE* outSize);
    static bool MeasureFitDWrite(HDC hdc, const wchar_t* text, int len, int maxExtent, int* outFit, SIZE* outSize);
    static int GetFontLineHeightDWrite(HDC hdc, HFONT hFont = nullptr);

    // Highlighted single-line text in a single Direct2D + DirectWrite pass (subpixel-exact hit ranges)
    static void DrawHighlightedTextDWrite(
        HDC hdc,
        const std::wstring& text,
        const std::vector<std::pair<size_t, size_t>>& matches,
        const RECT& rc,
        UINT drawFlags,
        COLORREF normalColor,
        COLORREF hlBg,
        COLORREF hlFg,
        UINT dpi);

    // Single-pass Direct2D + DirectWrite ListView text cell
    static void DrawListSubItemDWrite(
        HDC hdc,
        const RECT& cellRc,
        const std::wstring& text,
        HFONT font,
        COLORREF bg,
        COLORREF fg,
        UINT alignFlags,
        UINT dpi,
        bool drawBottomHairline = true,
        int padLeftDip = 8,
        int padRightDip = 8);

    // Direct2D vector helpers
    static D2D1_COLOR_F ToD2DColor(COLORREF c, float alpha = 1.0f);
    static ID2D1StrokeStyle* RoundStrokeStyle();
    static ID2D1StrokeStyle* DashedStrokeStyle();

    static void DrawRoundRectD2D(
        HDC hdc,
        const RECT& rc,
        float radius,
        COLORREF fill,
        float fillAlpha,
        COLORREF border,
        float borderAlpha,
        float borderWidth = 1.0f,
        bool premultipliedAlpha = false);
};

// Concise namespace-level helpers for UI views & widgets
inline int DWriteDrawText(HDC hdc, const wchar_t* text, int len, LPRECT lprc, UINT format) {
    return DirectRender::DrawTextDWrite(hdc, text, len, lprc, format);
}

inline bool DWriteExtTextOut(HDC hdc, int x, int y, UINT options, const RECT* clipRc, const wchar_t* text, UINT count) {
    return DirectRender::ExtTextOutDWrite(hdc, x, y, options, clipRc, text, count);
}

inline bool DWriteGetTextExtent(HDC hdc, const wchar_t* text, int len, SIZE* outSize) {
    return DirectRender::MeasureTextDWrite(hdc, text, len, outSize);
}

inline bool DWriteGetTextExtentEx(HDC hdc, const wchar_t* text, int len, int maxExtent, int* outFit, SIZE* outSize) {
    return DirectRender::MeasureFitDWrite(hdc, text, len, maxExtent, outFit, outSize);
}

} // namespace tl
