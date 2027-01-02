#include "DirectRender.h"
#include "ThemeManager.h"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <cwchar>
#include <unordered_map>

namespace tl {

namespace {

template <typename T>
void SafeRelease(T*& ptr) {
    if (ptr) {
        ptr->Release();
        ptr = nullptr;
    }
}

struct FormatKey {
    std::wstring family;
    int sizeTenths = 130;
    int weight = 400;
    bool italic = false;

    bool operator==(const FormatKey& o) const {
        return sizeTenths == o.sizeTenths && weight == o.weight && italic == o.italic && family == o.family;
    }
};

struct FormatKeyHash {
    size_t operator()(const FormatKey& k) const noexcept {
        size_t h = std::hash<std::wstring>{}(k.family);
        h ^= static_cast<size_t>(k.sizeTenths) + 0x9e3779b9u + (h << 6) + (h >> 2);
        h ^= static_cast<size_t>(k.weight) + 0x9e3779b9u + (h << 6) + (h >> 2);
        h ^= static_cast<size_t>(k.italic ? 1 : 0) + 0x9e3779b9u + (h << 6) + (h >> 2);
        return h;
    }
};

struct CachedFormat {
    IDWriteTextFormat* format = nullptr;
    IDWriteInlineObject* ellipsis = nullptr;
};

struct DirectRenderState {
    bool initialized = false;
    bool initAttempted = false;
    ID2D1Factory* d2dFactory = nullptr;
    IDWriteFactory* dwriteFactory = nullptr;
    ID2D1DCRenderTarget* rtOpaque = nullptr;
    ID2D1SolidColorBrush* brushOpaque = nullptr;
    ID2D1DCRenderTarget* rtPremul = nullptr;
    ID2D1SolidColorBrush* brushPremul = nullptr;
    IDWriteRenderingParams* paramsLight = nullptr;
    IDWriteRenderingParams* paramsDark = nullptr;
    IDWriteTypography* tabularTypo = nullptr;
    ID2D1StrokeStyle* roundStroke = nullptr;
    ID2D1StrokeStyle* dashedStroke = nullptr;

    std::unordered_map<HFONT, DWriteFontSpec> registeredFonts;
    std::unordered_map<FormatKey, CachedFormat, FormatKeyHash> formatCache;
};

DirectRenderState g_dr;

void ReleaseTargetsOnly() {
    SafeRelease(g_dr.brushOpaque);
    SafeRelease(g_dr.rtOpaque);
    SafeRelease(g_dr.brushPremul);
    SafeRelease(g_dr.rtPremul);
}

bool EnsureTargets(bool premul) {
    if (!DirectRender::EnsureInitialized() || !g_dr.d2dFactory) return false;
    ID2D1DCRenderTarget*& rt = premul ? g_dr.rtPremul : g_dr.rtOpaque;
    ID2D1SolidColorBrush*& br = premul ? g_dr.brushPremul : g_dr.brushOpaque;
    if (rt && br) return true;

    SafeRelease(br);
    SafeRelease(rt);

    D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties(
        D2D1_RENDER_TARGET_TYPE_SOFTWARE,
        D2D1::PixelFormat(
            DXGI_FORMAT_B8G8R8A8_UNORM,
            premul ? D2D1_ALPHA_MODE_PREMULTIPLIED : D2D1_ALPHA_MODE_IGNORE),
        96.0f,
        96.0f,
        D2D1_RENDER_TARGET_USAGE_NONE,
        D2D1_FEATURE_LEVEL_DEFAULT);

    HRESULT hr = g_dr.d2dFactory->CreateDCRenderTarget(&props, &rt);
    if (FAILED(hr) || !rt) {
        rt = nullptr;
        return false;
    }
    rt->SetDpi(96.0f, 96.0f);
    rt->SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    hr = rt->CreateSolidColorBrush(D2D1::ColorF(0.0f, 0.0f, 0.0f, 1.0f), &br);
    if (FAILED(hr) || !br) {
        SafeRelease(rt);
        br = nullptr;
        return false;
    }
    return true;
}

DWRITE_FONT_WEIGHT MapGdiWeightToDWrite(int gdiWeight) {
    if (gdiWeight <= 0) return DWRITE_FONT_WEIGHT_NORMAL;
    if (gdiWeight <= 150) return DWRITE_FONT_WEIGHT_THIN;
    if (gdiWeight <= 250) return DWRITE_FONT_WEIGHT_EXTRA_LIGHT;
    if (gdiWeight <= 340) return DWRITE_FONT_WEIGHT_LIGHT;
    if (gdiWeight <= 375) return DWRITE_FONT_WEIGHT_SEMI_LIGHT;
    if (gdiWeight <= 450) return DWRITE_FONT_WEIGHT_NORMAL;
    if (gdiWeight <= 550) return DWRITE_FONT_WEIGHT_MEDIUM;
    if (gdiWeight <= 650) return DWRITE_FONT_WEIGHT_SEMI_BOLD;
    if (gdiWeight <= 750) return DWRITE_FONT_WEIGHT_BOLD;
    if (gdiWeight <= 850) return DWRITE_FONT_WEIGHT_EXTRA_BOLD;
    return DWRITE_FONT_WEIGHT_BLACK;
}

const std::wstring& SystemDefaultUiFontFamily() {
    static std::wstring face = []() {
        NONCLIENTMETRICSW ncm{};
        ncm.cbSize = sizeof(ncm);
        if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0) &&
            ncm.lfMessageFont.lfFaceName[0] != L'\0') {
            return std::wstring(ncm.lfMessageFont.lfFaceName);
        }
        return std::wstring(L"Segoe UI");
    }();
    return face;
}

const std::wstring& SystemDefaultLocaleName() {
    static std::wstring loc = []() {
        wchar_t buf[LOCALE_NAME_MAX_LENGTH]{};
        if (GetUserDefaultLocaleName(buf, LOCALE_NAME_MAX_LENGTH) > 0 && buf[0] != L'\0') {
            return std::wstring(buf);
        }
        return std::wstring();
    }();
    return loc;
}

DWriteFontSpec ResolveFontSpecFromHFont(HFONT hFont) {
    DWriteFontSpec spec;
    if (hFont) {
        auto it = g_dr.registeredFonts.find(hFont);
        if (it != g_dr.registeredFonts.end()) {
            return it->second;
        }
        LOGFONTW lf{};
        if (GetObjectW(hFont, sizeof(LOGFONTW), &lf) > 0) {
            spec.family = lf.lfFaceName[0] ? std::wstring(lf.lfFaceName) : SystemDefaultUiFontFamily();
            spec.sizePx = std::max(8.0f, static_cast<float>(std::abs(lf.lfHeight)));
            spec.weight = MapGdiWeightToDWrite(lf.lfWeight);
            spec.italic = (lf.lfItalic != 0);
            spec.tabularNums = true;
            spec.isMono = false;
            return spec;
        }
    }
    spec.family = SystemDefaultUiFontFamily();
    spec.sizePx = 13.0f;
    spec.weight = DWRITE_FONT_WEIGHT_NORMAL;
    spec.tabularNums = true;
    return spec;
}

CachedFormat GetOrCreateFormat(const DWriteFontSpec& spec) {
    CachedFormat empty{};
    if (!DirectRender::EnsureInitialized() || !g_dr.dwriteFactory) return empty;

    FormatKey key;
    key.family = spec.family.empty() ? SystemDefaultUiFontFamily() : spec.family;
    key.sizeTenths = std::max(60, static_cast<int>(std::lround(spec.sizePx * 10.0f)));
    key.weight = static_cast<int>(spec.weight);
    key.italic = spec.italic;

    auto it = g_dr.formatCache.find(key);
    if (it != g_dr.formatCache.end()) return it->second;

    if (g_dr.formatCache.size() > 256) {
        for (auto& kv : g_dr.formatCache) {
            SafeRelease(kv.second.ellipsis);
            SafeRelease(kv.second.format);
        }
        g_dr.formatCache.clear();
    }

    IDWriteTextFormat* fmt = nullptr;
    HRESULT hr = g_dr.dwriteFactory->CreateTextFormat(
        key.family.c_str(),
        nullptr,
        static_cast<DWRITE_FONT_WEIGHT>(key.weight),
        key.italic ? DWRITE_FONT_STYLE_ITALIC : DWRITE_FONT_STYLE_NORMAL,
        DWRITE_FONT_STRETCH_NORMAL,
        static_cast<float>(key.sizeTenths) / 10.0f,
        SystemDefaultLocaleName().c_str(),
        &fmt);
    if (FAILED(hr) || !fmt) return empty;

    IDWriteInlineObject* ell = nullptr;
    g_dr.dwriteFactory->CreateEllipsisTrimmingSign(fmt, &ell);

    CachedFormat cf{ fmt, ell };
    g_dr.formatCache.emplace(std::move(key), cf);
    return cf;
}

std::wstring StripMnemonicPrefix(const wchar_t* text, int len) {
    std::wstring out;
    out.reserve(static_cast<size_t>(len));
    for (int i = 0; i < len; ++i) {
        if (text[i] == L'&') {
            if (i + 1 < len && text[i + 1] == L'&') {
                out.push_back(L'&');
                ++i;
            }
            continue;
        }
        out.push_back(text[i]);
    }
    return out;
}

IDWriteTextLayout* CreateConfiguredLayout(
    const wchar_t* text,
    UINT32 len,
    const DWriteFontSpec& spec,
    const CachedFormat& cf,
    float maxWidth,
    float maxHeight,
    UINT format) {
    if (!g_dr.dwriteFactory || !cf.format) return nullptr;

    IDWriteTextLayout* layout = nullptr;
    HRESULT hr = g_dr.dwriteFactory->CreateTextLayout(
        text, len, cf.format,
        std::max(0.0f, maxWidth),
        std::max(0.0f, maxHeight),
        &layout);
    if (FAILED(hr) || !layout) return nullptr;

    const bool singleLine = (format & DT_SINGLELINE) != 0;
    const bool wordBreak = !singleLine && ((format & DT_WORDBREAK) != 0);
    layout->SetWordWrapping(wordBreak ? DWRITE_WORD_WRAPPING_WRAP : DWRITE_WORD_WRAPPING_NO_WRAP);

    DWRITE_TEXT_ALIGNMENT hAlign = DWRITE_TEXT_ALIGNMENT_LEADING;
    if (format & DT_CENTER) hAlign = DWRITE_TEXT_ALIGNMENT_CENTER;
    else if (format & DT_RIGHT) hAlign = DWRITE_TEXT_ALIGNMENT_TRAILING;
    layout->SetTextAlignment(hAlign);

    DWRITE_PARAGRAPH_ALIGNMENT vAlign = DWRITE_PARAGRAPH_ALIGNMENT_NEAR;
    if (format & DT_VCENTER) vAlign = DWRITE_PARAGRAPH_ALIGNMENT_CENTER;
    else if (format & DT_BOTTOM) vAlign = DWRITE_PARAGRAPH_ALIGNMENT_FAR;
    layout->SetParagraphAlignment(vAlign);

    if (singleLine && (format & (DT_END_ELLIPSIS | DT_PATH_ELLIPSIS)) != 0 && cf.ellipsis) {
        DWRITE_TRIMMING trim{};
        trim.granularity = DWRITE_TRIMMING_GRANULARITY_CHARACTER;
        layout->SetTrimming(&trim, cf.ellipsis);
    } else if (wordBreak && (format & DT_END_ELLIPSIS) != 0 && cf.ellipsis) {
        DWRITE_TRIMMING trim{};
        trim.granularity = DWRITE_TRIMMING_GRANULARITY_CHARACTER;
        layout->SetTrimming(&trim, cf.ellipsis);
    }

    if (spec.tabularNums && !spec.isMono && len > 0) {
        if (IDWriteTypography* typo = DirectRender::TabularTypography()) {
            DWRITE_TEXT_RANGE range{ 0, len };
            layout->SetTypography(typo, range);
        }
    }

    if (spec.letterSpacingPx != 0.0f && len > 0) {
        IDWriteTextLayout1* layout1 = nullptr;
        if (SUCCEEDED(layout->QueryInterface(__uuidof(IDWriteTextLayout1), reinterpret_cast<void**>(&layout1))) && layout1) {
            DWRITE_TEXT_RANGE range{ 0, len };
            layout1->SetCharacterSpacing(0.0f, spec.letterSpacingPx, 0.0f, range);
            layout1->Release();
        }
    }

    return layout;
}

} // namespace

bool DirectRender::EnsureInitialized() {
    if (g_dr.initialized) return true;
    if (g_dr.initAttempted) return false;
    g_dr.initAttempted = true;

    D2D1_FACTORY_OPTIONS opts{};
    HRESULT hr = D2D1CreateFactory(
        D2D1_FACTORY_TYPE_SINGLE_THREADED,
        __uuidof(ID2D1Factory),
        &opts,
        reinterpret_cast<void**>(&g_dr.d2dFactory));
    if (FAILED(hr) || !g_dr.d2dFactory) {
        g_dr.d2dFactory = nullptr;
        return false;
    }

    hr = DWriteCreateFactory(
        DWRITE_FACTORY_TYPE_SHARED,
        __uuidof(IDWriteFactory),
        reinterpret_cast<IUnknown**>(&g_dr.dwriteFactory));
    if (FAILED(hr) || !g_dr.dwriteFactory) {
        SafeRelease(g_dr.d2dFactory);
        g_dr.dwriteFactory = nullptr;
        return false;
    }

    // Derive Light & Dark ClearType rendering params from system defaults (respects monitor RGB/BGR, gamma, and ClearType hinting)
    float baseGamma = 1.8f;
    float baseContrast = 0.5f;
    float baseClearType = 1.0f;
    DWRITE_PIXEL_GEOMETRY baseGeom = DWRITE_PIXEL_GEOMETRY_RGB;
    IDWriteRenderingParams* defaultParams = nullptr;
    if (SUCCEEDED(g_dr.dwriteFactory->CreateRenderingParams(&defaultParams)) && defaultParams) {
        baseGamma = defaultParams->GetGamma();
        baseContrast = defaultParams->GetEnhancedContrast();
        baseClearType = defaultParams->GetClearTypeLevel();
        baseGeom = defaultParams->GetPixelGeometry();
        g_dr.paramsLight = defaultParams;
    } else {
        g_dr.dwriteFactory->CreateCustomRenderingParams(
            baseGamma,
            baseContrast,
            baseClearType,
            baseGeom,
            DWRITE_RENDERING_MODE_DEFAULT,
            &g_dr.paramsLight);
    }
    g_dr.dwriteFactory->CreateCustomRenderingParams(
        baseGamma,
        std::clamp(std::min(baseContrast, 0.35f), 0.15f, 0.50f),
        std::clamp(baseClearType * 0.90f, 0.5f, 1.0f),
        baseGeom,
        DWRITE_RENDERING_MODE_DEFAULT,
        &g_dr.paramsDark);

    if (SUCCEEDED(g_dr.dwriteFactory->CreateTypography(&g_dr.tabularTypo)) && g_dr.tabularTypo) {
        DWRITE_FONT_FEATURE feat{};
        feat.nameTag = DWRITE_FONT_FEATURE_TAG_TABULAR_FIGURES;
        feat.parameter = 1;
        g_dr.tabularTypo->AddFontFeature(feat);
    }

    D2D1_STROKE_STYLE_PROPERTIES roundProps = D2D1::StrokeStyleProperties(
        D2D1_CAP_STYLE_ROUND,
        D2D1_CAP_STYLE_ROUND,
        D2D1_CAP_STYLE_ROUND,
        D2D1_LINE_JOIN_ROUND);
    g_dr.d2dFactory->CreateStrokeStyle(roundProps, nullptr, 0, &g_dr.roundStroke);

    const float dashes[2] = { 1.5f, 2.5f };
    D2D1_STROKE_STYLE_PROPERTIES dashProps = D2D1::StrokeStyleProperties(
        D2D1_CAP_STYLE_FLAT,
        D2D1_CAP_STYLE_FLAT,
        D2D1_CAP_STYLE_FLAT,
        D2D1_LINE_JOIN_MITER,
        10.0f,
        D2D1_DASH_STYLE_CUSTOM,
        0.0f);
    g_dr.d2dFactory->CreateStrokeStyle(dashProps, dashes, 2, &g_dr.dashedStroke);

    g_dr.initialized = true;
    return true;
}

void DirectRender::Shutdown() {
    for (auto& kv : g_dr.formatCache) {
        SafeRelease(kv.second.ellipsis);
        SafeRelease(kv.second.format);
    }
    g_dr.formatCache.clear();
    g_dr.registeredFonts.clear();
    ReleaseTargetsOnly();
    SafeRelease(g_dr.roundStroke);
    SafeRelease(g_dr.dashedStroke);
    SafeRelease(g_dr.tabularTypo);
    SafeRelease(g_dr.paramsLight);
    SafeRelease(g_dr.paramsDark);
    SafeRelease(g_dr.dwriteFactory);
    SafeRelease(g_dr.d2dFactory);
    g_dr.initialized = false;
    g_dr.initAttempted = false;
}

ID2D1Factory* DirectRender::D2DFactory() {
    EnsureInitialized();
    return g_dr.d2dFactory;
}

IDWriteFactory* DirectRender::DWriteFactory() {
    EnsureInitialized();
    return g_dr.dwriteFactory;
}

void DirectRender::RegisterFont(HFONT hFont, const DWriteFontSpec& spec) {
    if (!hFont) return;
    g_dr.registeredFonts[hFont] = spec;
}

void DirectRender::UnregisterFont(HFONT hFont) {
    if (!hFont) return;
    g_dr.registeredFonts.erase(hFont);
}

bool DirectRender::LookupFontSpec(HFONT hFont, DWriteFontSpec& outSpec) {
    if (!hFont) return false;
    auto it = g_dr.registeredFonts.find(hFont);
    if (it == g_dr.registeredFonts.end()) return false;
    outSpec = it->second;
    return true;
}

IDWriteTextFormat* DirectRender::GetTextFormat(HFONT hFont, DWriteFontSpec* outSpec) {
    DWriteFontSpec spec = ResolveFontSpecFromHFont(hFont);
    if (outSpec) *outSpec = spec;
    return GetOrCreateFormat(spec).format;
}

IDWriteTextFormat* DirectRender::GetTextFormat(const DWriteFontSpec& spec) {
    return GetOrCreateFormat(spec).format;
}

IDWriteTypography* DirectRender::TabularTypography() {
    EnsureInitialized();
    return g_dr.tabularTypo;
}

IDWriteRenderingParams* DirectRender::RenderingParams(bool darkMode) {
    EnsureInitialized();
    return darkMode ? g_dr.paramsDark : g_dr.paramsLight;
}

D2D1_COLOR_F DirectRender::ToD2DColor(COLORREF c, float alpha) {
    return D2D1::ColorF(
        static_cast<float>(GetRValue(c)) / 255.0f,
        static_cast<float>(GetGValue(c)) / 255.0f,
        static_cast<float>(GetBValue(c)) / 255.0f,
        std::clamp(alpha, 0.0f, 1.0f));
}

ID2D1StrokeStyle* DirectRender::RoundStrokeStyle() {
    EnsureInitialized();
    return g_dr.roundStroke;
}

ID2D1StrokeStyle* DirectRender::DashedStrokeStyle() {
    EnsureInitialized();
    return g_dr.dashedStroke;
}

DirectRender::DcScope::DcScope(HDC hdc, const RECT& logicalBounds, bool premultipliedAlpha)
    : hdc_(hdc), premul_(premultipliedAlpha) {
    if (!hdc || logicalBounds.right <= logicalBounds.left || logicalBounds.bottom <= logicalBounds.top) return;
    if (!EnsureTargets(premul_)) return;

    RECT visLogical = logicalBounds;
    RECT clipLogical{};
    int clipType = GetClipBox(hdc, &clipLogical);
    if (clipType == NULLREGION) return;
    if (clipType != ERROR) {
        if (!IntersectRect(&visLogical, &logicalBounds, &clipLogical)) return;
    }

    RECT devBind = visLogical;
    LPtoDP(hdc, reinterpret_cast<LPPOINT>(&devBind), 2);
    if (devBind.left > devBind.right) std::swap(devBind.left, devBind.right);
    if (devBind.top > devBind.bottom) std::swap(devBind.top, devBind.bottom);

    if (devBind.left < 0) devBind.left = 0;
    if (devBind.top < 0) devBind.top = 0;

    if (GetObjectType(hdc) == OBJ_MEMDC) {
        HGDIOBJ curBmp = GetCurrentObject(hdc, OBJ_BITMAP);
        if (curBmp) {
            BITMAP bm{};
            if (GetObjectW(curBmp, sizeof(bm), &bm) > 0 && bm.bmWidth > 1 && bm.bmHeight > 1) {
                if (devBind.right > bm.bmWidth) devBind.right = bm.bmWidth;
                if (devBind.bottom > bm.bmHeight) devBind.bottom = bm.bmHeight;
            }
        }
    }
    if (devBind.right <= devBind.left || devBind.bottom <= devBind.top) return;

    POINT originPt{ 0, 0 };
    LPtoDP(hdc, &originPt, 1);
    offsetX_ = static_cast<float>(originPt.x - devBind.left);
    offsetY_ = static_cast<float>(originPt.y - devBind.top);

    savedDc_ = SaveDC(hdc);
    SetMapMode(hdc, MM_TEXT);
    SetWindowOrgEx(hdc, 0, 0, nullptr);
    SetViewportOrgEx(hdc, 0, 0, nullptr);

    ID2D1DCRenderTarget* rt = premul_ ? g_dr.rtPremul : g_dr.rtOpaque;
    ID2D1SolidColorBrush* br = premul_ ? g_dr.brushPremul : g_dr.brushOpaque;
    HRESULT hr = rt->BindDC(hdc, &devBind);
    if (FAILED(hr)) {
        RestoreDC(hdc, savedDc_);
        savedDc_ = 0;
        return;
    }

    rt_ = rt;
    brush_ = br;
    rt_->BeginDraw();
    rt_->SetTransform(D2D1::Matrix3x2F::Identity());
    rt_->SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    rt_->SetTextAntialiasMode(premul_ ? D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE : D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
    if (!premul_) {
        if (IDWriteRenderingParams* rp = DirectRender::RenderingParams(ThemeManager::IsDark())) {
            rt_->SetTextRenderingParams(rp);
        }
    } else {
        rt_->SetTextRenderingParams(nullptr);
    }
    active_ = true;
}

DirectRender::DcScope::~DcScope() {
    if (active_ && rt_) {
        HRESULT hr = rt_->EndDraw();
        if (hr == D2DERR_RECREATE_TARGET) {
            ReleaseTargetsOnly();
        }
    }
    if (hdc_ && savedDc_ != 0) {
        RestoreDC(hdc_, savedDc_);
    }
}

ID2D1SolidColorBrush* DirectRender::DcScope::Brush(COLORREF col, float alpha) const {
    if (!brush_) return nullptr;
    brush_->SetColor(DirectRender::ToD2DColor(col, alpha));
    return brush_;
}

D2D1_RECT_F DirectRender::DcScope::ToD2DRect(const RECT& logicalRc) const {
    return D2D1::RectF(
        static_cast<float>(logicalRc.left) + offsetX_,
        static_cast<float>(logicalRc.top) + offsetY_,
        static_cast<float>(logicalRc.right) + offsetX_,
        static_cast<float>(logicalRc.bottom) + offsetY_);
}

D2D1_POINT_2F DirectRender::DcScope::ToD2DPoint(float lx, float ly) const {
    return D2D1::Point2F(lx + offsetX_, ly + offsetY_);
}

int DirectRender::DrawTextDWrite(HDC hdc, const wchar_t* text, int len, LPRECT lprc, UINT format) {
    if (!hdc || !text || !lprc) return 0;
    if (len < 0) len = static_cast<int>(std::wcslen(text));
    if (len <= 0) {
        if (format & DT_CALCRECT) {
            lprc->right = lprc->left;
            lprc->bottom = lprc->top;
        }
        return 0;
    }

    std::wstring stripped;
    const wchar_t* drawPtr = text;
    UINT32 drawLen = static_cast<UINT32>(len);
    if ((format & DT_NOPREFIX) == 0 && std::wmemchr(text, L'&', static_cast<size_t>(len)) != nullptr) {
        stripped = StripMnemonicPrefix(text, len);
        drawPtr = stripped.c_str();
        drawLen = static_cast<UINT32>(stripped.size());
        if (drawLen == 0) {
            if (format & DT_CALCRECT) {
                lprc->right = lprc->left;
                lprc->bottom = lprc->top;
            }
            return 0;
        }
    }

    HFONT hFont = reinterpret_cast<HFONT>(GetCurrentObject(hdc, OBJ_FONT));
    DWriteFontSpec spec = ResolveFontSpecFromHFont(hFont);
    CachedFormat cf = GetOrCreateFormat(spec);
    if (!cf.format) {
        return ::DrawTextW(hdc, text, len, lprc, format);
    }

    const bool calcOnly = (format & DT_CALCRECT) != 0;
    const bool singleLine = (format & DT_SINGLELINE) != 0;
    float maxW = 1000000.0f;
    float maxH = 1000000.0f;
    if (!calcOnly) {
        if (lprc->right <= lprc->left || lprc->bottom <= lprc->top) return 0;
        maxW = static_cast<float>(lprc->right - lprc->left);
        maxH = static_cast<float>(lprc->bottom - lprc->top);
    } else if (!singleLine && (format & DT_WORDBREAK) != 0 && lprc->right > lprc->left) {
        maxW = static_cast<float>(lprc->right - lprc->left);
    }

    IDWriteTextLayout* layout = CreateConfiguredLayout(drawPtr, drawLen, spec, cf, maxW, maxH, format);
    if (!layout) {
        return ::DrawTextW(hdc, text, len, lprc, format);
    }

    DWRITE_TEXT_METRICS tm{};
    layout->GetMetrics(&tm);
    int measuredH = std::max(1, static_cast<int>(std::ceil(tm.height)));

    if (calcOnly) {
        int measuredW = static_cast<int>(std::ceil(tm.widthIncludingTrailingWhitespace));
        lprc->right = lprc->left + measuredW;
        lprc->bottom = lprc->top + measuredH;
        layout->Release();
        return measuredH;
    }

    COLORREF textColor = GetTextColor(hdc);
    if (textColor == CLR_INVALID) textColor = ThemeManager::Colors().textPrimary;

    DcScope scope(hdc, *lprc, false);
    if (!scope.Valid()) {
        layout->Release();
        return ::DrawTextW(hdc, text, len, lprc, format);
    }

    D2D1_RECT_F d2dRc = scope.ToD2DRect(*lprc);
    D2D1_POINT_2F origin = D2D1::Point2F(d2dRc.left, d2dRc.top);
    scope.Target()->PushAxisAlignedClip(d2dRc, D2D1_ANTIALIAS_MODE_ALIASED);
    scope.Target()->DrawTextLayout(
        origin,
        layout,
        scope.Brush(textColor),
        D2D1_DRAW_TEXT_OPTIONS_CLIP);
    scope.Target()->PopAxisAlignedClip();

    layout->Release();
    return measuredH;
}

bool DirectRender::DrawTextDirect(
    HDC hdc,
    const std::wstring& text,
    const RECT& rc,
    UINT format,
    COLORREF color,
    HFONT font,
    bool premultipliedAlpha) {
    if (!hdc || text.empty() || rc.right <= rc.left || rc.bottom <= rc.top) return false;
    DWriteFontSpec spec = ResolveFontSpecFromHFont(font);
    CachedFormat cf = GetOrCreateFormat(spec);
    if (!cf.format) return false;

    float maxW = static_cast<float>(rc.right - rc.left);
    float maxH = static_cast<float>(rc.bottom - rc.top);
    IDWriteTextLayout* layout = CreateConfiguredLayout(
        text.c_str(), static_cast<UINT32>(text.size()), spec, cf, maxW, maxH, format);
    if (!layout) return false;

    DcScope scope(hdc, rc, premultipliedAlpha);
    if (!scope.Valid()) {
        layout->Release();
        return false;
    }

    D2D1_RECT_F d2dRc = scope.ToD2DRect(rc);
    scope.Target()->PushAxisAlignedClip(d2dRc, D2D1_ANTIALIAS_MODE_ALIASED);
    scope.Target()->DrawTextLayout(
        D2D1::Point2F(d2dRc.left, d2dRc.top),
        layout,
        scope.Brush(color),
        D2D1_DRAW_TEXT_OPTIONS_CLIP);
    scope.Target()->PopAxisAlignedClip();
    layout->Release();
    return true;
}

bool DirectRender::ExtTextOutDWrite(
    HDC hdc,
    int x,
    int y,
    UINT options,
    const RECT* clipRc,
    const wchar_t* text,
    UINT count) {
    if (!hdc) return false;
    if ((options & ETO_OPAQUE) && clipRc) {
        ::ExtTextOutW(hdc, 0, 0, ETO_OPAQUE, clipRc, nullptr, 0, nullptr);
    }
    if (!text || count == 0) return true;

    HFONT hFont = reinterpret_cast<HFONT>(GetCurrentObject(hdc, OBJ_FONT));
    DWriteFontSpec spec = ResolveFontSpecFromHFont(hFont);
    CachedFormat cf = GetOrCreateFormat(spec);
    if (!cf.format) {
        return ::ExtTextOutW(hdc, x, y, options & ~ETO_OPAQUE, clipRc, text, count, nullptr) != FALSE;
    }

    IDWriteTextLayout* layout = CreateConfiguredLayout(
        text, count, spec, cf, 1000000.0f, 1000000.0f, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX);
    if (!layout) {
        return ::ExtTextOutW(hdc, x, y, options & ~ETO_OPAQUE, clipRc, text, count, nullptr) != FALSE;
    }

    DWRITE_TEXT_METRICS tm{};
    layout->GetMetrics(&tm);
    RECT drawBounds{
        x,
        y,
        x + std::max(1, static_cast<int>(std::ceil(tm.widthIncludingTrailingWhitespace)) + 2),
        y + std::max(1, static_cast<int>(std::ceil(tm.height)) + 2)
    };
    RECT bindRc = drawBounds;
    if ((options & ETO_CLIPPED) && clipRc) {
        if (!IntersectRect(&bindRc, &drawBounds, clipRc)) {
            layout->Release();
            return true;
        }
    }

    COLORREF textColor = GetTextColor(hdc);
    if (textColor == CLR_INVALID) textColor = ThemeManager::Colors().textPrimary;

    DcScope scope(hdc, bindRc, false);
    if (!scope.Valid()) {
        layout->Release();
        return ::ExtTextOutW(hdc, x, y, options & ~ETO_OPAQUE, clipRc, text, count, nullptr) != FALSE;
    }

    D2D1_RECT_F clipF = scope.ToD2DRect(bindRc);
    scope.Target()->PushAxisAlignedClip(clipF, D2D1_ANTIALIAS_MODE_ALIASED);
    scope.Target()->DrawTextLayout(
        scope.ToD2DPoint(static_cast<float>(x), static_cast<float>(y)),
        layout,
        scope.Brush(textColor),
        D2D1_DRAW_TEXT_OPTIONS_CLIP);
    scope.Target()->PopAxisAlignedClip();
    layout->Release();
    return true;
}

bool DirectRender::MeasureTextDWrite(HDC hdc, const wchar_t* text, int len, SIZE* outSize) {
    if (!outSize) return false;
    outSize->cx = 0;
    outSize->cy = 0;
    if (!hdc || !text) return false;
    if (len < 0) len = static_cast<int>(std::wcslen(text));
    if (len == 0) {
        outSize->cy = GetFontLineHeightDWrite(hdc);
        return true;
    }

    HFONT hFont = reinterpret_cast<HFONT>(GetCurrentObject(hdc, OBJ_FONT));
    DWriteFontSpec spec = ResolveFontSpecFromHFont(hFont);
    CachedFormat cf = GetOrCreateFormat(spec);
    if (!cf.format) {
        return ::GetTextExtentPoint32W(hdc, text, len, outSize) != FALSE;
    }

    IDWriteTextLayout* layout = CreateConfiguredLayout(
        text, static_cast<UINT32>(len), spec, cf, 1000000.0f, 1000000.0f, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX);
    if (!layout) {
        return ::GetTextExtentPoint32W(hdc, text, len, outSize) != FALSE;
    }

    DWRITE_TEXT_METRICS tm{};
    layout->GetMetrics(&tm);
    outSize->cx = static_cast<LONG>(std::ceil(tm.widthIncludingTrailingWhitespace));
    outSize->cy = static_cast<LONG>(std::ceil(tm.height));
    layout->Release();
    return true;
}

bool DirectRender::MeasureFitDWrite(HDC hdc, const wchar_t* text, int len, int maxExtent, int* outFit, SIZE* outSize) {
    if (outFit) *outFit = 0;
    if (outSize) { outSize->cx = 0; outSize->cy = 0; }
    if (!hdc || !text) return false;
    if (len < 0) len = static_cast<int>(std::wcslen(text));
    if (len <= 0) return true;

    HFONT hFont = reinterpret_cast<HFONT>(GetCurrentObject(hdc, OBJ_FONT));
    DWriteFontSpec spec = ResolveFontSpecFromHFont(hFont);
    CachedFormat cf = GetOrCreateFormat(spec);
    if (!cf.format) {
        return ::GetTextExtentExPointW(hdc, text, len, maxExtent, outFit, nullptr, outSize) != FALSE;
    }

    IDWriteTextLayout* layout = CreateConfiguredLayout(
        text, static_cast<UINT32>(len), spec, cf, 1000000.0f, 1000000.0f, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX);
    if (!layout) {
        return ::GetTextExtentExPointW(hdc, text, len, maxExtent, outFit, nullptr, outSize) != FALSE;
    }

    DWRITE_TEXT_METRICS tm{};
    layout->GetMetrics(&tm);
    if (outSize) {
        outSize->cx = static_cast<LONG>(std::ceil(tm.widthIncludingTrailingWhitespace));
        outSize->cy = static_cast<LONG>(std::ceil(tm.height));
    }

    if (outFit) {
        if (maxExtent <= 0) {
            *outFit = 0;
        } else if (tm.widthIncludingTrailingWhitespace <= static_cast<float>(maxExtent)) {
            *outFit = len;
        } else {
            BOOL isTrailing = FALSE;
            BOOL isInside = FALSE;
            DWRITE_HIT_TEST_METRICS htm{};
            if (SUCCEEDED(layout->HitTestPoint(static_cast<float>(maxExtent), tm.height * 0.5f, &isTrailing, &isInside, &htm))) {
                UINT32 fit = htm.textPosition;
                if (isTrailing && (htm.left + htm.width) <= static_cast<float>(maxExtent) + 0.25f) {
                    fit = htm.textPosition + htm.length;
                }
                while (fit > 0) {
                    float px = 0.0f, py = 0.0f;
                    DWRITE_HIT_TEST_METRICS check{};
                    if (SUCCEEDED(layout->HitTestTextPosition(fit - 1, TRUE, &px, &py, &check)) &&
                        px <= static_cast<float>(maxExtent) + 0.25f) {
                        break;
                    }
                    --fit;
                }
                *outFit = std::clamp(static_cast<int>(fit), 0, len);
            } else {
                *outFit = len;
            }
        }
    }

    layout->Release();
    return true;
}

int DirectRender::GetFontLineHeightDWrite(HDC hdc, HFONT hFont) {
    if (!hFont && hdc) hFont = reinterpret_cast<HFONT>(GetCurrentObject(hdc, OBJ_FONT));
    DWriteFontSpec spec = ResolveFontSpecFromHFont(hFont);
    CachedFormat cf = GetOrCreateFormat(spec);
    if (!cf.format) {
        TEXTMETRICW tm{};
        if (hdc && GetTextMetricsW(hdc, &tm) && tm.tmHeight > 0) return tm.tmHeight;
        return static_cast<int>(std::ceil(spec.sizePx * 1.35f));
    }
    IDWriteTextLayout* layout = CreateConfiguredLayout(
        L"Ag\x4E2D", 3, spec, cf, 10000.0f, 10000.0f, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX);
    if (!layout) return static_cast<int>(std::ceil(spec.sizePx * 1.35f));
    DWRITE_TEXT_METRICS tm{};
    layout->GetMetrics(&tm);
    layout->Release();
    return std::max(1, static_cast<int>(std::ceil(tm.height)));
}

void DirectRender::DrawHighlightedTextDWrite(
    HDC hdc,
    const std::wstring& text,
    const std::vector<std::pair<size_t, size_t>>& matches,
    const RECT& rc,
    UINT drawFlags,
    COLORREF normalColor,
    COLORREF hlBg,
    COLORREF hlFg,
    UINT dpi) {
    if (!hdc || text.empty() || rc.right <= rc.left || rc.bottom <= rc.top) return;

    HFONT hFont = reinterpret_cast<HFONT>(GetCurrentObject(hdc, OBJ_FONT));
    DWriteFontSpec spec = ResolveFontSpecFromHFont(hFont);
    CachedFormat cf = GetOrCreateFormat(spec);
    if (!cf.format) {
        RECT tr = rc;
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, normalColor);
        ::DrawTextW(hdc, text.c_str(), -1, &tr, drawFlags);
        return;
    }

    float maxW = static_cast<float>(rc.right - rc.left);
    float maxH = static_cast<float>(rc.bottom - rc.top);
    IDWriteTextLayout* layout = CreateConfiguredLayout(
        text.c_str(), static_cast<UINT32>(text.size()), spec, cf, maxW, maxH, drawFlags);
    if (!layout) return;

    DcScope scope(hdc, rc, false);
    if (!scope.Valid()) {
        layout->Release();
        return;
    }

    ID2D1DCRenderTarget* rt = scope.Target();
    D2D1_RECT_F d2dRc = scope.ToD2DRect(rc);
    rt->PushAxisAlignedClip(d2dRc, D2D1_ANTIALIAS_MODE_ALIASED);

    float sf = static_cast<float>(dpi ? dpi : 96) / 96.0f;
    float padX = std::max(1.5f, 2.0f * sf);
    float padY = std::max(0.5f, 1.0f * sf);
    float rad = 3.0f * sf;

    // Create dedicated highlight text brush so DrawTextLayout renders matched runs with hlFg atomically
    ID2D1SolidColorBrush* hlTextBrush = nullptr;
    rt->CreateSolidColorBrush(ToD2DColor(hlFg), &hlTextBrush);

    ID2D1SolidColorBrush* bgBrush = scope.Brush(hlBg);
    for (const auto& [mStart, mEnd] : matches) {
        if (mStart >= text.size() || mEnd <= mStart) continue;
        UINT32 pos = static_cast<UINT32>(mStart);
        UINT32 len = static_cast<UINT32>(std::min(mEnd, text.size()) - mStart);
        if (len == 0) continue;

        UINT32 actualCount = 0;
        layout->HitTestTextRange(pos, len, d2dRc.left, d2dRc.top, nullptr, 0, &actualCount);
        if (actualCount > 0) {
            std::vector<DWRITE_HIT_TEST_METRICS> hms(actualCount);
            if (SUCCEEDED(layout->HitTestTextRange(pos, len, d2dRc.left, d2dRc.top, hms.data(), actualCount, &actualCount))) {
                for (UINT32 i = 0; i < actualCount; ++i) {
                    const auto& m = hms[i];
                    if (m.width <= 0.1f || m.height <= 0.1f) continue;
                    D2D1_ROUNDED_RECT rr{};
                    rr.rect = D2D1::RectF(
                        std::max(d2dRc.left, m.left - padX),
                        std::max(d2dRc.top, m.top - padY),
                        std::min(d2dRc.right, m.left + m.width + padX),
                        std::min(d2dRc.bottom, m.top + m.height + padY));
                    rr.radiusX = rad;
                    rr.radiusY = rad;
                    if (rr.rect.right > rr.rect.left && rr.rect.bottom > rr.rect.top) {
                        rt->FillRoundedRectangle(rr, bgBrush);
                    }
                }
            }
        }
        if (hlTextBrush) {
            DWRITE_TEXT_RANGE tr{ pos, len };
            layout->SetDrawingEffect(hlTextBrush, tr);
        }
    }

    rt->DrawTextLayout(
        D2D1::Point2F(d2dRc.left, d2dRc.top),
        layout,
        scope.Brush(normalColor),
        D2D1_DRAW_TEXT_OPTIONS_CLIP);

    rt->PopAxisAlignedClip();
    SafeRelease(hlTextBrush);
    layout->Release();
}

void DirectRender::DrawListSubItemDWrite(
    HDC hdc,
    const RECT& cellRc,
    const std::wstring& text,
    HFONT font,
    COLORREF bg,
    COLORREF fg,
    UINT alignFlags,
    UINT dpi,
    bool drawBottomHairline,
    int padLeftDip,
    int padRightDip) {
    if (!hdc || cellRc.right <= cellRc.left || cellRc.bottom <= cellRc.top) return;

    const auto& th = ThemeManager::Colors();
    DcScope scope(hdc, cellRc, false);
    if (!scope.Valid()) {
        COLORREF oldBk = SetBkColor(hdc, bg);
        ::ExtTextOutW(hdc, 0, 0, ETO_OPAQUE, &cellRc, nullptr, 0, nullptr);
        SetBkColor(hdc, oldBk);
        if (!text.empty()) {
            int pL = MulDiv(padLeftDip, static_cast<int>(dpi), 96);
            int pR = MulDiv(padRightDip, static_cast<int>(dpi), 96);
            RECT tr{ cellRc.left + pL, cellRc.top, cellRc.right - pR, cellRc.bottom };
            if (tr.right > tr.left) {
                HGDIOBJ of = font ? SelectObject(hdc, font) : nullptr;
                SetBkMode(hdc, TRANSPARENT);
                SetTextColor(hdc, fg);
                ::DrawTextW(hdc, text.c_str(), -1, &tr, alignFlags | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                if (of) SelectObject(hdc, of);
            }
        }
        return;
    }

    ID2D1DCRenderTarget* rt = scope.Target();
    D2D1_RECT_F fullF = scope.ToD2DRect(cellRc);
    rt->FillRectangle(fullF, scope.Brush(bg));

    if (!text.empty()) {
        int pL = MulDiv(padLeftDip, static_cast<int>(dpi), 96);
        int pR = MulDiv(padRightDip, static_cast<int>(dpi), 96);
        RECT txtRc{ cellRc.left + pL, cellRc.top, cellRc.right - pR, cellRc.bottom };
        if (txtRc.right > txtRc.left) {
            DWriteFontSpec spec = ResolveFontSpecFromHFont(font);
            CachedFormat cf = GetOrCreateFormat(spec);
            if (cf.format) {
                D2D1_RECT_F txtF = scope.ToD2DRect(txtRc);
                IDWriteTextLayout* layout = CreateConfiguredLayout(
                    text.c_str(),
                    static_cast<UINT32>(text.size()),
                    spec,
                    cf,
                    txtF.right - txtF.left,
                    txtF.bottom - txtF.top,
                    alignFlags | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                if (layout) {
                    rt->PushAxisAlignedClip(txtF, D2D1_ANTIALIAS_MODE_ALIASED);
                    rt->DrawTextLayout(
                        D2D1::Point2F(txtF.left, txtF.top),
                        layout,
                        scope.Brush(fg),
                        D2D1_DRAW_TEXT_OPTIONS_CLIP);
                    rt->PopAxisAlignedClip();
                    layout->Release();
                }
            }
        }
    }

    if (drawBottomHairline) {
        float y = fullF.bottom - 0.5f;
        rt->DrawLine(D2D1::Point2F(fullF.left, y), D2D1::Point2F(fullF.right, y), scope.Brush(th.hairline), 1.0f);
    }
}

void DirectRender::DrawRoundRectD2D(
    HDC hdc,
    const RECT& rc,
    float radius,
    COLORREF fill,
    float fillAlpha,
    COLORREF border,
    float borderAlpha,
    float borderWidth,
    bool premultipliedAlpha) {
    if (!hdc || rc.right <= rc.left || rc.bottom <= rc.top) return;
    DcScope scope(hdc, rc, premultipliedAlpha);
    if (!scope.Valid()) return;

    ID2D1DCRenderTarget* rt = scope.Target();
    D2D1_RECT_F rf = scope.ToD2DRect(rc);
    float rw = rf.right - rf.left;
    float rh = rf.bottom - rf.top;
    if (rw <= 0.5f || rh <= 0.5f) return;

    const bool hasBorder = (borderWidth > 0.0f && borderAlpha > 0.001f);
    if (!hasBorder) {
        if (fillAlpha > 0.001f) {
            float r = std::min(radius, std::min(rw, rh) * 0.5f);
            D2D1_ROUNDED_RECT rr{ rf, r, r };
            rt->FillRoundedRectangle(rr, scope.Brush(fill, fillAlpha));
        }
        return;
    }

    float half = borderWidth * 0.5f;
    D2D1_RECT_F inner = D2D1::RectF(rf.left + half, rf.top + half, rf.right - half, rf.bottom - half);
    if (inner.right <= inner.left || inner.bottom <= inner.top) return;
    float r = std::max(0.0f, std::min(radius - half, std::min(inner.right - inner.left, inner.bottom - inner.top) * 0.5f));
    D2D1_ROUNDED_RECT rr{ inner, r, r };
    if (fillAlpha > 0.001f) {
        rt->FillRoundedRectangle(rr, scope.Brush(fill, fillAlpha));
    }
    rt->DrawRoundedRectangle(rr, scope.Brush(border, borderAlpha), borderWidth);
}

} // namespace tl
