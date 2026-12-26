#include "SparklineChart.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include "../../common/Types.h"
#include <algorithm>
#include <cmath>

namespace tl {

namespace {
constexpr size_t kSlots = 60;
}

int SparklineChart::HitTestSlot(const RECT& rc, POINT pt) {
    if (!PtInRect(&rc, pt) || rc.right <= rc.left + 8) return -1;
    double ratio = static_cast<double>(pt.x - rc.left) / static_cast<double>(rc.right - rc.left);
    int idx = static_cast<int>(std::lround(ratio * static_cast<double>(kSlots - 1)));
    return std::clamp(idx, 0, static_cast<int>(kSlots - 1));
}

void SparklineChart::Draw(
    HDC hdc,
    Gdiplus::Graphics& g,
    const RECT& rc,
    const std::vector<RateSample>& history,
    const UiResources& res,
    int hoverSlot) {
    const auto& th = ThemeManager::Colors();

    float x = static_cast<float>(rc.left);
    float y = static_cast<float>(rc.top);
    float w = static_cast<float>(rc.right - rc.left);
    float h = static_cast<float>(rc.bottom - rc.top);
    if (w < 20.0f || h < 16.0f) return;

    float sf = res.Sf(1.0f);

    // 柔和水平参考网格线
    Gdiplus::Pen gridPen(ToGpColor(th.hairline), 1.0f);
    gridPen.SetDashStyle(Gdiplus::DashStyleDot);
    float midY = y + h * 0.50f;
    float botY = y + h - 2.0f;
    g.DrawLine(&gridPen, x, y + 3.0f, x + w, y + 3.0f);
    g.DrawLine(&gridPen, x, midY, x + w, midY);

    Gdiplus::Pen basePen(ToGpColor(th.borderSubtle), 1.0f);
    g.DrawLine(&basePen, x, botY, x + w, botY);

    std::vector<double> downVals(kSlots, 0.0);
    std::vector<double> upVals(kSlots, 0.0);
    if (!history.empty()) {
        size_t copyCount = std::min(kSlots, history.size());
        for (size_t i = 0; i < copyCount; ++i) {
            const auto& s = history[history.size() - copyCount + i];
            downVals[kSlots - copyCount + i] = static_cast<double>(std::max<int64_t>(0, s.downBps));
            upVals[kSlots - copyCount + i]   = static_cast<double>(std::max<int64_t>(0, s.upBps));
        }
    }

    double peak = 1024.0;
    for (size_t i = 0; i < kSlots; ++i) {
        peak = std::max(peak, std::max(downVals[i], upVals[i]));
    }
    double scaleMax = peak * 1.15;

    float topPad = 4.0f;
    float usableH = std::max(4.0f, botY - (y + topPad));

    auto drawSeries = [&](const std::vector<double>& vals, COLORREF col, BYTE fillTopAlpha, float strokeW, bool dashed) {
        std::vector<Gdiplus::PointF> pts(kSlots);
        for (size_t i = 0; i < kSlots; ++i) {
            float px = x + (w * static_cast<float>(i)) / static_cast<float>(kSlots - 1);
            float norm = static_cast<float>(std::clamp(vals[i] / scaleMax, 0.0, 1.0));
            float py = botY - norm * usableH;
            pts[i] = Gdiplus::PointF(px, py);
        }

        if (fillTopAlpha > 0) {
            Gdiplus::GraphicsPath area;
            area.AddLine(x, botY, pts.front().X, pts.front().Y);
            area.AddCurve(pts.data(), static_cast<INT>(pts.size()), 0.25f);
            area.AddLine(pts.back().X, pts.back().Y, x + w, botY);
            area.CloseFigure();

            Gdiplus::LinearGradientBrush grad(
                Gdiplus::PointF(x, y),
                Gdiplus::PointF(x, botY),
                ToGpColor(col, fillTopAlpha),
                ToGpColor(col, 0));
            g.FillPath(&grad, &area);
        }

        Gdiplus::Pen linePen(ToGpColor(col), strokeW);
        if (dashed) linePen.SetDashStyle(Gdiplus::DashStyleDash);
        linePen.SetLineJoin(Gdiplus::LineJoinRound);
        linePen.SetStartCap(Gdiplus::LineCapRound);
        linePen.SetEndCap(Gdiplus::LineCapRound);
        g.DrawCurve(&linePen, pts.data(), static_cast<INT>(pts.size()), 0.25f);
    };

    Gdiplus::GraphicsState savedState = g.Save();
    g.SetClip(Gdiplus::RectF(x, y, w, std::max(1.0f, botY - y + 1.0f)), Gdiplus::CombineModeIntersect);
    drawSeries(upVals,   th.textSecondary, th.isDark ? 14 : 10, 1.25f * sf, false);
    drawSeries(downVals, th.textPrimary,   th.isDark ? 36 : 22, 1.90f * sf, false);
    g.Restore(savedState);

    // 右上角峰值标尺文本
    std::wstring peakTxt = FormatRateW(static_cast<int64_t>(peak));
    HGDIOBJ of = SelectObject(hdc, res.fontSmall);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, th.textMuted);
    RECT pkRc{ rc.right - res.S(104), rc.top, rc.right - res.S(2), rc.top + res.S(18) };
    DrawTextW(hdc, peakTxt.c_str(), -1, &pkRc, DT_RIGHT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX);

    // 悬浮十字准星、数据锚点与按精确字宽计算的读数浮窗
    if (hoverSlot >= 0 && hoverSlot < static_cast<int>(kSlots)) {
        float hx = x + (w * static_cast<float>(hoverSlot)) / static_cast<float>(kSlots - 1);
        Gdiplus::Pen hp(ToGpColor(th.borderStrong), 1.0f);
        g.DrawLine(&hp, hx, y + 2.0f, hx, botY);

        double dnVal = downVals[static_cast<size_t>(hoverSlot)];
        double upVal = upVals[static_cast<size_t>(hoverSlot)];
        float dnY = botY - static_cast<float>(std::clamp(dnVal / scaleMax, 0.0, 1.0)) * usableH;
        float upY = botY - static_cast<float>(std::clamp(upVal / scaleMax, 0.0, 1.0)) * usableH;
        float dotR = 3.0f * sf;
        Gdiplus::SolidBrush dnDot(ToGpColor(th.textPrimary));
        Gdiplus::SolidBrush upDot(ToGpColor(th.textSecondary));
        g.FillEllipse(&upDot, hx - dotR, upY - dotR, dotR * 2.0f, dotR * 2.0f);
        g.FillEllipse(&dnDot, hx - dotR, dnY - dotR, dotR * 2.0f, dotR * 2.0f);

        int64_t dn = static_cast<int64_t>(dnVal);
        int64_t up = static_cast<int64_t>(upVal);
        int secAgo = static_cast<int>(kSlots - 1) - hoverSlot;
        std::wstring tip = L"-" + std::to_wstring(secAgo) + L"s  ↓ " + FormatRateW(dn) + L"  ↑ " + FormatRateW(up);

        SIZE sz{};
        GetTextExtentPoint32W(hdc, tip.c_str(), static_cast<int>(tip.size()), &sz);
        int padX = res.S(10);
        int tipW = sz.cx + padX * 2 + res.S(4);
        int tipH = sz.cy + res.S(8);
        int tipX = static_cast<int>(hx) - tipW / 2;
        tipX = std::clamp<int>(tipX, rc.left + 2, std::max<int>(rc.left + 2, rc.right - tipW - 2));
        RECT tipRc{ tipX, rc.top + res.S(2), tipX + tipW, rc.top + res.S(2) + tipH };
        DrawRoundRectAA(g, tipRc, 5.0f * sf, ToGpColor(th.bgSurface, 248), ToGpColor(th.borderStrong), 1.0f);
        SetTextColor(hdc, th.textPrimary);
        DrawTextW(hdc, tip.c_str(), -1, &tipRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }

    SelectObject(hdc, of);
}

} // namespace tl
