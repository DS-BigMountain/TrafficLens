#include "TrendBarChart.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include "../../services/Localization.h"
#include <algorithm>
#include <cmath>

namespace tl {

int TrendBarChart::HitTest(const std::vector<BarHit>& hits, POINT pt) {
    for (const auto& h : hits) {
        if (PtInRect(&h.rect, pt)) return static_cast<int>(h.index);
    }
    return -1;
}

void TrendBarChart::Draw(
    HDC hdc,
    Gdiplus::Graphics& g,
    const RECT& rc,
    const std::vector<HourlyTrendPoint>& points,
    const UiResources& res,
    int hoveredIndex,
    std::vector<BarHit>& outHits,
    bool hourlyGranularity) {
    outHits.clear();
    const auto& th = ThemeManager::Colors();
    float sf = res.Sf(1.0f);

    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w < 40 || h < 40) return;

    if (points.empty()) {
        HGDIOBJ of = SelectObject(hdc, res.fontSmall);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, th.textMuted);
        RECT emptyRc = rc;
        DWriteDrawText(hdc, Localization::TW("Overview.TrendEmpty").c_str(), -1, &emptyRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        SelectObject(hdc, of);
        return;
    }

    int leftPad = res.S(82);
    int rightPad = hourlyGranularity ? res.S(26) : res.S(12);
    int topPad = res.S(10);
    int botPad = res.S(28);

    RECT plot{ rc.left + leftPad, rc.top + topPad, rc.right - rightPad, rc.bottom - botPad };
    int plotW = plot.right - plot.left;
    int plotH = plot.bottom - plot.top;
    if (plotW < 24 || plotH < 20) return;

    int64_t peak = 1024;
    for (const auto& pt : points) {
        peak = std::max(peak, pt.TotalBytes());
    }
    double maxVal = static_cast<double>(peak) * 1.14;

    // 水平参考线与 Y 轴刻度（3 档：峰值 / 半峰 / 0）
    Gdiplus::Pen gridPen(ToGpColor(th.hairline), 1.0f);
    gridPen.SetDashStyle(Gdiplus::DashStyleDot);
    HGDIOBJ of = SelectObject(hdc, res.fontMonoSmall);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, th.textMuted);

    for (int i = 0; i <= 2; ++i) {
        float y = static_cast<float>(plot.bottom) - (static_cast<float>(plotH) * i) / 2.0f;
        if (i == 0) {
            Gdiplus::Pen bp(ToGpColor(th.borderSubtle), 1.0f);
            g.DrawLine(&bp, static_cast<float>(plot.left), y, static_cast<float>(plot.right), y);
        } else {
            g.DrawLine(&gridPen, static_cast<float>(plot.left), y, static_cast<float>(plot.right), y);
        }
        int64_t val = static_cast<int64_t>((maxVal * i) / 2.0);
        std::wstring lbl = (i == 0) ? L"0" : FormatBytesW(val);
        RECT yRc{ rc.left, static_cast<LONG>(y) - res.S(11), plot.left - res.S(10), static_cast<LONG>(y) + res.S(11) };
        DWriteDrawText(hdc, lbl.c_str(), -1, &yRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }

    size_t n = points.size();
    double slotW = static_cast<double>(plotW) / static_cast<double>(n);
    int barW = std::clamp(static_cast<int>(slotW * 0.56), res.S(5), res.S(28));
    int labelStep = std::max(1, static_cast<int>(std::ceil(static_cast<double>(res.S(56)) / std::max(1.0, slotW))));
    int halfLblW = res.S(24);
    int minLblGap = res.S(52);
    int lastSlotL = plot.left + static_cast<int>(std::floor((n - 1) * slotW));
    int lastSlotR = plot.left + static_cast<int>(std::floor(n * slotW));
    int lastCenterX = lastSlotL + std::max(0, (lastSlotR - lastSlotL - barW) / 2) + barW / 2;

    outHits.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const auto& pt = points[i];
        int slotL = plot.left + static_cast<int>(std::floor(i * slotW));
        int slotR = plot.left + static_cast<int>(std::floor((i + 1) * slotW));
        int bx = slotL + std::max(0, (slotR - slotL - barW) / 2);
        RECT hitRc{ slotL, plot.top, std::max(slotL + 2, slotR), plot.bottom };
        outHits.push_back({ hitRc, i });

        bool hov = (static_cast<int>(i) == hoveredIndex);
        if (hov) {
            DrawRoundRectAA(g, hitRc, 4.0f * sf, ToGpColor(th.bgHover, 185), ToGpColor(th.borderSubtle, 160), 1.0f);
        }

        // 自底向上堆叠绘制：Proxy -> Direct -> System -> Reject，顶部段采用微圆角
        double curY = static_cast<double>(plot.bottom);
        struct Seg { int64_t bytes; COLORREF color; };
        Seg segs[4] = {
            { pt.proxyBytes,  th.seriesProxy },
            { pt.directBytes, th.seriesDirect },
            { pt.systemBytes, th.seriesSystem },
            { pt.rejectBytes, th.seriesReject }
        };

        int lastNonZero = -1;
        for (int k = 0; k < 4; ++k) {
            if (segs[k].bytes > 0) lastNonZero = k;
        }

        for (int k = 0; k < 4; ++k) {
            const auto& seg = segs[k];
            if (seg.bytes <= 0) continue;
            double segH = (static_cast<double>(seg.bytes) / maxVal) * static_cast<double>(plotH);
            if (segH < 2.0) segH = 2.0;
            int yTop = std::max<int>(plot.top, static_cast<int>(std::round(curY - segH)));
            int yBot = static_cast<int>(std::round(curY));
            if (yBot > yTop) {
                COLORREF col = hov ? BlendRgb(seg.color, RGB(255, 255, 255), th.isDark ? 0.16 : 0.12) : seg.color;
                Gdiplus::SolidBrush sb(ToGpColor(col));
                int sh = yBot - yTop;
                if (k == lastNonZero && sh >= res.S(4) && barW >= res.S(6)) {
                    float r = std::min(3.5f * sf, std::min(barW * 0.45f, sh * 0.48f));
                    Gdiplus::GraphicsPath p;
                    float fx = static_cast<float>(bx);
                    float fy = static_cast<float>(yTop);
                    float fw = static_cast<float>(barW);
                    float fb = static_cast<float>(yBot);
                    p.AddArc(fx, fy, r * 2.0f, r * 2.0f, 180.0f, 90.0f);
                    p.AddArc(fx + fw - r * 2.0f, fy, r * 2.0f, r * 2.0f, 270.0f, 90.0f);
                    p.AddLine(fx + fw, fb, fx, fb);
                    p.CloseFigure();
                    g.FillPath(&sb, &p);
                } else {
                    g.FillRectangle(&sb, bx, yTop, barW, sh);
                }
            }
            curY -= segH;
        }

        // 按日视图：日期标签居中对齐在对应柱体正下方
        if (!hourlyGranularity) {
            bool isLast = (i == n - 1);
            bool drawLbl = isLast || (i % static_cast<size_t>(labelStep) == 0);
            if (drawLbl && !isLast && (lastCenterX - (bx + barW / 2)) < minLblGap) {
                drawLbl = false;
            }
            if (drawLbl) {
                int lblL = bx - halfLblW;
                int lblR = bx + barW + halfLblW;
                int maxR = static_cast<int>(rc.right) - res.S(2);
                if (lblR > maxR) {
                    int shift = lblR - maxR;
                    lblL -= shift;
                    lblR -= shift;
                }
                if (lblL < static_cast<int>(rc.left) + res.S(2)) {
                    lblL = static_cast<int>(rc.left) + res.S(2);
                }
                RECT xRc{ lblL, plot.bottom + res.S(4), lblR, rc.bottom };
                std::wstring xl = Utf8ToWide(pt.label);
                SetTextColor(hdc, hov ? th.textPrimary : th.textMuted);
                DWriteDrawText(hdc, xl.c_str(), -1, &xRc, DT_CENTER | DT_TOP | DT_SINGLELINE | DT_NOPREFIX);
            }
        }
    }

    // 按小时视图：整点刻度画在相邻柱体的分界线上，使每根柱子直观落在「H:00」与「H+1:00」之间
    if (hourlyGranularity) {
        Gdiplus::Pen tickPen(ToGpColor(th.borderStrong), 1.0f);
        int tickH = res.S(4);
        int endTickX = plot.left + static_cast<int>(std::round(static_cast<double>(n) * slotW));
        for (size_t k = 0; k <= n; ++k) {
            int tx = plot.left + static_cast<int>(std::round(static_cast<double>(k) * slotW));
            g.DrawLine(&tickPen, static_cast<float>(tx), static_cast<float>(plot.bottom), static_cast<float>(tx), static_cast<float>(plot.bottom + tickH));

            bool isLast = (k == n);
            bool drawLbl = (k == 0) || isLast || (k % static_cast<size_t>(labelStep) == 0);
            if (drawLbl && !isLast && (endTickX - tx) < minLblGap) {
                drawLbl = false;
            }
            if (!drawLbl) continue;

            std::wstring xl;
            if (k < n) {
                xl = Utf8ToWide(points[k].label);
            } else {
                SYSTEMTIME st = UtcEpochToLocalSystemTime(points[n - 1].bucketEpoch);
                wchar_t buf[16];
                std::swprintf(buf, 16, L"%02d:00", static_cast<int>(st.wHour) + 1);
                xl = buf;
            }

            int lblL = tx - halfLblW;
            int lblR = tx + halfLblW;
            int maxR = static_cast<int>(rc.right) - res.S(2);
            if (lblR > maxR) {
                int shift = lblR - maxR;
                lblL -= shift;
                lblR -= shift;
            }
            if (lblL < static_cast<int>(rc.left) + res.S(2)) {
                int shift = (static_cast<int>(rc.left) + res.S(2)) - lblL;
                lblL += shift;
                lblR += shift;
            }
            bool boundHov = (hoveredIndex >= 0 && (static_cast<int>(k) == hoveredIndex || static_cast<int>(k) == hoveredIndex + 1));
            RECT xRc{ lblL, plot.bottom + tickH + res.S(2), lblR, rc.bottom };
            SetTextColor(hdc, boundHov ? th.textPrimary : th.textMuted);
            DWriteDrawText(hdc, xl.c_str(), -1, &xRc, DT_CENTER | DT_TOP | DT_SINGLELINE | DT_NOPREFIX);
        }
    }

    // 悬浮详情浮窗（按实际绘制字体逐行精确度量，彻底杜绝文本溢出气泡）
    if (hoveredIndex >= 0 && hoveredIndex < static_cast<int>(n)) {
        const auto& pt = points[static_cast<size_t>(hoveredIndex)];
        std::wstring timeLbl = hourlyGranularity ? Utf8ToWide(ShortHourRangeFromEpoch(pt.bucketEpoch)) : Utf8ToWide(pt.label);
        std::wstring line1 = timeLbl + L"  ·  " + FormatBytesW(pt.TotalBytes());
        std::wstring line2 = L"↓ " + FormatBytesW(pt.downloadBytes) + L"   ↑ " + FormatBytesW(pt.uploadBytes);

        SIZE s1{}, s2{};
        SelectObject(hdc, res.fontMonoMedium);
        DWriteGetTextExtent(hdc, line1.c_str(), static_cast<int>(line1.size()), &s1);
        SelectObject(hdc, res.fontMonoSmall);
        DWriteGetTextExtent(hdc, line2.c_str(), static_cast<int>(line2.size()), &s2);

        int padX = res.S(14);
        int padY = res.S(7);
        int lineGap = res.S(3);
        int tipW = std::max<int>(s1.cx, s2.cx) + padX * 2 + res.S(6);
        int tipH = s1.cy + s2.cy + padY * 2 + lineGap;
        const RECT& hrc = outHits[static_cast<size_t>(hoveredIndex)].rect;
        int tipX = (hrc.left + hrc.right) / 2 - tipW / 2;
        tipX = std::clamp<int>(tipX, plot.left + 2, std::max<int>(plot.left + 2, plot.right - tipW - 2));
        int tipY = plot.top + res.S(2);
        RECT tipRc{ tipX, tipY, tipX + tipW, tipY + tipH };

        RECT shadowRc{ tipRc.left, tipRc.top + res.S(2), tipRc.right, tipRc.bottom + res.S(2) };
        DrawRoundRectAA(g, shadowRc, 6.0f * sf, Gdiplus::Color(th.isDark ? 90 : 22, 15, 23, 42), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        DrawRoundRectAA(g, tipRc, 6.0f * sf, ToGpColor(th.bgSurface, 250), ToGpColor(th.borderStrong), 1.0f);

        RECT r1{ tipRc.left + padX, tipRc.top + padY, tipRc.right - padX, tipRc.top + padY + s1.cy + res.S(2) };
        RECT r2{ tipRc.left + padX, r1.bottom + lineGap - res.S(1), tipRc.right - padX, tipRc.bottom - padY + res.S(1) };
        SelectObject(hdc, res.fontMonoMedium);
        SetTextColor(hdc, th.textPrimary);
        DWriteDrawText(hdc, line1.c_str(), -1, &r1, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        SelectObject(hdc, res.fontMonoSmall);
        SetTextColor(hdc, th.textSecondary);
        DWriteDrawText(hdc, line2.c_str(), -1, &r2, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }

    SelectObject(hdc, of);
}

} // namespace tl
