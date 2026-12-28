#include "VectorGraphics.h"
#include "../common/Types.h"
#include <uxtheme.h>
#include <windowsx.h>
#include <algorithm>
#include <cmath>
#include <cstdio>

namespace tl {

void AddRoundRectPath(Gdiplus::GraphicsPath& path, float x, float y, float w, float h, float r) {
    float maxR = std::min(w, h) * 0.5f;
    if (r > maxR) r = maxR;
    if (r <= 0.5f) {
        path.AddRectangle(Gdiplus::RectF(x, y, w, h));
        return;
    }
    float d = r * 2.0f;
    path.AddArc(x, y, d, d, 180.0f, 90.0f);
    path.AddArc(x + w - d, y, d, d, 270.0f, 90.0f);
    path.AddArc(x + w - d, y + h - d, d, d, 0.0f, 90.0f);
    path.AddArc(x, y + h - d, d, d, 90.0f, 90.0f);
    path.CloseFigure();
}

void DrawRoundRectAA(
    Gdiplus::Graphics& g,
    const RECT& rc,
    float radius,
    Gdiplus::Color fill,
    Gdiplus::Color border,
    float borderWidth) {
    float rw = static_cast<float>(rc.right - rc.left);
    float rh = static_cast<float>(rc.bottom - rc.top);
    if (rw <= 1.0f || rh <= 1.0f) return;

    const Gdiplus::SmoothingMode prevSmooth = g.GetSmoothingMode();
    const Gdiplus::PixelOffsetMode prevPixel = g.GetPixelOffsetMode();
    g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
    g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);

    const bool hasBorder = (borderWidth > 0.0f && border.GetAlpha() > 0);
    if (!hasBorder) {
        if (fill.GetAlpha() > 0) {
            Gdiplus::GraphicsPath path;
            AddRoundRectPath(path, static_cast<float>(rc.left), static_cast<float>(rc.top), rw, rh, radius);
            Gdiplus::SolidBrush br(fill);
            g.FillPath(&br, &path);
        }
    } else {
        // PixelOffsetModeHighQuality 下像素中心位于 (i + 0.5, j + 0.5)，半线宽内缩确保 1px 直线边精确落于单像素中心不发虚
        float halfPen = borderWidth * 0.5f;
        float x = static_cast<float>(rc.left) + halfPen;
        float y = static_cast<float>(rc.top) + halfPen;
        float w = rw - borderWidth;
        float h = rh - borderWidth;
        if (w > 0.5f && h > 0.5f) {
            float innerR = std::max(0.0f, radius - halfPen);
            Gdiplus::GraphicsPath path;
            AddRoundRectPath(path, x, y, w, h, innerR);
            if (fill.GetAlpha() > 0) {
                Gdiplus::SolidBrush br(fill);
                g.FillPath(&br, &path);
            }
            Gdiplus::Pen pen(border, borderWidth);
            g.DrawPath(&pen, &path);
        }
    }

    g.SetSmoothingMode(prevSmooth);
    g.SetPixelOffsetMode(prevPixel);
}

void DrawElevatedCard(Gdiplus::Graphics& g, const RECT& rc, float radius) {
    const auto& th = ThemeManager::Colors();
    DrawRoundRectAA(g, rc, std::clamp(radius, 4.0f, 8.0f), ToGpColor(th.bgSurface), ToGpColor(th.borderSubtle), 1.0f);
}

void DrawVectorIcon(
    Gdiplus::Graphics& g,
    VectorIconId icon,
    float x,
    float y,
    float size,
    COLORREF color,
    float strokeWidth) {
    if (icon == VectorIconId::None) return;

    Gdiplus::Pen pen(ToGpColor(color), strokeWidth);
    pen.SetStartCap(Gdiplus::LineCapRound);
    pen.SetEndCap(Gdiplus::LineCapRound);
    pen.SetLineJoin(Gdiplus::LineJoinRound);
    Gdiplus::SolidBrush br(ToGpColor(color));

    float cx = x + size * 0.5f;
    float cy = y + size * 0.5f;

    switch (icon) {
        case VectorIconId::Logo: {
            const auto& acc = ThemeManager::Accent();
            COLORREF fgCol = RGB(255, 255, 255);
            Gdiplus::GraphicsPath bg;
            AddRoundRectPath(bg, x, y, size, size, size * 0.24f);
            Gdiplus::SolidBrush bgBr(ToGpColor(acc.base));
            g.FillPath(&bgBr, &bg);
            Gdiplus::Pen wp(ToGpColor(fgCol), size * 0.11f);
            g.DrawEllipse(&wp, x + size * 0.24f, y + size * 0.24f, size * 0.52f, size * 0.52f);
            Gdiplus::SolidBrush wb(ToGpColor(fgCol));
            g.FillEllipse(&wb, cx - size * 0.10f, cy - size * 0.10f, size * 0.20f, size * 0.20f);
            break;
        }
        case VectorIconId::Overview: {
            float cell = size * 0.36f;
            float gap = size * 0.14f;
            float ox = x + (size - (cell * 2 + gap)) * 0.5f;
            float oy = y + (size - (cell * 2 + gap)) * 0.5f;
            for (int r = 0; r < 2; ++r) {
                for (int c = 0; c < 2; ++c) {
                    Gdiplus::GraphicsPath p;
                    AddRoundRectPath(p, ox + c * (cell + gap), oy + r * (cell + gap), cell, cell, size * 0.10f);
                    g.DrawPath(&pen, &p);
                }
            }
            break;
        }
        case VectorIconId::Audit: {
            float b = y + size * 0.85f;
            g.DrawLine(&pen, x + size * 0.22f, b, x + size * 0.22f, y + size * 0.50f);
            g.DrawLine(&pen, cx,               b, cx,               y + size * 0.20f);
            g.DrawLine(&pen, x + size * 0.78f, b, x + size * 0.78f, y + size * 0.36f);
            break;
        }
        case VectorIconId::Live:
        case VectorIconId::Activity: {
            Gdiplus::PointF pts[6] = {
                { x + size * 0.08f, cy },
                { x + size * 0.28f, cy },
                { x + size * 0.40f, y + size * 0.20f },
                { x + size * 0.58f, y + size * 0.80f },
                { x + size * 0.72f, cy },
                { x + size * 0.92f, cy }
            };
            g.DrawLines(&pen, pts, 6);
            break;
        }
        case VectorIconId::Watchlist: {
            g.DrawEllipse(&pen, x + size * 0.20f, y + size * 0.20f, size * 0.60f, size * 0.60f);
            g.DrawLine(&pen, cx, y + size * 0.06f, cx, y + size * 0.24f);
            g.DrawLine(&pen, cx, y + size * 0.76f, cx, y + size * 0.94f);
            g.DrawLine(&pen, x + size * 0.06f, cy, x + size * 0.24f, cy);
            g.DrawLine(&pen, x + size * 0.76f, cy, x + size * 0.94f, cy);
            g.FillEllipse(&br, cx - size * 0.09f, cy - size * 0.09f, size * 0.18f, size * 0.18f);
            break;
        }
        case VectorIconId::Redirect: {
            // 分流转发图标：主干分叉指向两条出站箭头
            g.DrawLine(&pen, x + size * 0.12f, cy, x + size * 0.44f, cy);
            g.DrawLine(&pen, x + size * 0.44f, cy, x + size * 0.84f, y + size * 0.24f);
            g.DrawLine(&pen, x + size * 0.44f, cy, x + size * 0.84f, y + size * 0.76f);
            g.DrawLine(&pen, x + size * 0.64f, y + size * 0.22f, x + size * 0.86f, y + size * 0.23f);
            g.DrawLine(&pen, x + size * 0.86f, y + size * 0.23f, x + size * 0.80f, y + size * 0.43f);
            g.DrawLine(&pen, x + size * 0.64f, y + size * 0.78f, x + size * 0.86f, y + size * 0.77f);
            g.DrawLine(&pen, x + size * 0.86f, y + size * 0.77f, x + size * 0.80f, y + size * 0.57f);
            break;
        }
        case VectorIconId::Settings: {
            g.DrawEllipse(&pen, x + size * 0.31f, y + size * 0.31f, size * 0.38f, size * 0.38f);
            for (int i = 0; i < 6; ++i) {
                float ang = static_cast<float>(i) * 1.0471975f;
                float r1 = size * 0.33f;
                float r2 = size * 0.46f;
                g.DrawLine(&pen, cx + std::cos(ang) * r1, cy + std::sin(ang) * r1,
                                 cx + std::cos(ang) * r2, cy + std::sin(ang) * r2);
            }
            break;
        }
        case VectorIconId::Refresh:
        case VectorIconId::Reset: {
            Gdiplus::RectF r(x + size * 0.14f, y + size * 0.14f, size * 0.72f, size * 0.72f);
            g.DrawArc(&pen, r, -55.0f, 290.0f);
            float ax = x + size * 0.76f;
            float ay = y + size * 0.22f;
            Gdiplus::PointF ah[3] = {
                { ax - size * 0.16f, ay + size * 0.02f },
                { ax + size * 0.04f, ay + size * 0.05f },
                { ax + size * 0.01f, ay - size * 0.14f }
            };
            g.DrawLines(&pen, ah, 3);
            break;
        }
        case VectorIconId::Export:
        case VectorIconId::Download: {
            g.DrawLine(&pen, cx, y + size * 0.16f, cx, y + size * 0.68f);
            Gdiplus::PointF ah[3] = {
                { cx - size * 0.22f, y + size * 0.48f },
                { cx,                y + size * 0.70f },
                { cx + size * 0.22f, y + size * 0.48f }
            };
            g.DrawLines(&pen, ah, 3);
            Gdiplus::PointF tray[4] = {
                { x + size * 0.16f, y + size * 0.68f },
                { x + size * 0.16f, y + size * 0.86f },
                { x + size * 0.84f, y + size * 0.86f },
                { x + size * 0.84f, y + size * 0.68f }
            };
            g.DrawLines(&pen, tray, 4);
            break;
        }
        case VectorIconId::Upload: {
            g.DrawLine(&pen, cx, y + size * 0.70f, cx, y + size * 0.18f);
            Gdiplus::PointF ah[3] = {
                { cx - size * 0.22f, y + size * 0.38f },
                { cx,                y + size * 0.16f },
                { cx + size * 0.22f, y + size * 0.38f }
            };
            g.DrawLines(&pen, ah, 3);
            Gdiplus::PointF tray[4] = {
                { x + size * 0.16f, y + size * 0.68f },
                { x + size * 0.16f, y + size * 0.86f },
                { x + size * 0.84f, y + size * 0.86f },
                { x + size * 0.84f, y + size * 0.68f }
            };
            g.DrawLines(&pen, tray, 4);
            break;
        }
        case VectorIconId::DownArrow: {
            g.DrawLine(&pen, cx, y + size * 0.16f, cx, y + size * 0.82f);
            Gdiplus::PointF ah[3] = {
                { cx - size * 0.25f, y + size * 0.56f },
                { cx,                y + size * 0.84f },
                { cx + size * 0.25f, y + size * 0.56f }
            };
            g.DrawLines(&pen, ah, 3);
            break;
        }
        case VectorIconId::UpArrow: {
            g.DrawLine(&pen, cx, y + size * 0.84f, cx, y + size * 0.18f);
            Gdiplus::PointF ah[3] = {
                { cx - size * 0.25f, y + size * 0.44f },
                { cx,                y + size * 0.16f },
                { cx + size * 0.25f, y + size * 0.44f }
            };
            g.DrawLines(&pen, ah, 3);
            break;
        }
        case VectorIconId::Globe: {
            g.DrawEllipse(&pen, x + size * 0.12f, y + size * 0.12f, size * 0.76f, size * 0.76f);
            g.DrawEllipse(&pen, x + size * 0.32f, y + size * 0.12f, size * 0.36f, size * 0.76f);
            g.DrawLine(&pen, x + size * 0.14f, cy, x + size * 0.86f, cy);
            break;
        }
        case VectorIconId::Direct: {
            g.DrawLine(&pen, x + size * 0.16f, cy, x + size * 0.82f, cy);
            Gdiplus::PointF ah[3] = {
                { x + size * 0.56f, cy - size * 0.24f },
                { x + size * 0.84f, cy },
                { x + size * 0.56f, cy + size * 0.24f }
            };
            g.DrawLines(&pen, ah, 3);
            break;
        }
        case VectorIconId::Layers: {
            Gdiplus::PointF top[5] = {
                { cx, y + size * 0.14f },
                { x + size * 0.88f, y + size * 0.36f },
                { cx, y + size * 0.58f },
                { x + size * 0.12f, y + size * 0.36f },
                { cx, y + size * 0.14f }
            };
            g.DrawLines(&pen, top, 5);
            Gdiplus::PointF mid[3] = {
                { x + size * 0.14f, y + size * 0.58f },
                { cx, y + size * 0.78f },
                { x + size * 0.86f, y + size * 0.58f }
            };
            g.DrawLines(&pen, mid, 3);
            break;
        }
        case VectorIconId::Search: {
            g.DrawEllipse(&pen, x + size * 0.14f, y + size * 0.14f, size * 0.54f, size * 0.54f);
            g.DrawLine(&pen, x + size * 0.62f, y + size * 0.62f, x + size * 0.88f, y + size * 0.88f);
            break;
        }
        case VectorIconId::ChevronLeft: {
            Gdiplus::PointF pts[3] = {
                { x + size * 0.66f, y + size * 0.20f },
                { x + size * 0.32f, cy },
                { x + size * 0.66f, y + size * 0.80f }
            };
            g.DrawLines(&pen, pts, 3);
            break;
        }
        case VectorIconId::ChevronRight: {
            Gdiplus::PointF pts[3] = {
                { x + size * 0.34f, y + size * 0.20f },
                { x + size * 0.68f, cy },
                { x + size * 0.34f, y + size * 0.80f }
            };
            g.DrawLines(&pen, pts, 3);
            break;
        }
        case VectorIconId::ChevronDown: {
            Gdiplus::PointF pts[3] = {
                { x + size * 0.20f, y + size * 0.36f },
                { cx,               y + size * 0.68f },
                { x + size * 0.80f, y + size * 0.36f }
            };
            g.DrawLines(&pen, pts, 3);
            break;
        }
        case VectorIconId::Plus: {
            g.DrawLine(&pen, cx, y + size * 0.18f, cx, y + size * 0.82f);
            g.DrawLine(&pen, x + size * 0.18f, cy, x + size * 0.82f, cy);
            break;
        }
        case VectorIconId::Edit: {
            Gdiplus::PointF pts[4] = {
                { x + size * 0.20f, y + size * 0.80f },
                { x + size * 0.24f, y + size * 0.58f },
                { x + size * 0.68f, y + size * 0.14f },
                { x + size * 0.86f, y + size * 0.32f }
            };
            g.DrawLines(&pen, pts, 4);
            g.DrawLine(&pen, x + size * 0.86f, y + size * 0.32f, x + size * 0.42f, y + size * 0.76f);
            g.DrawLine(&pen, x + size * 0.42f, y + size * 0.76f, x + size * 0.20f, y + size * 0.80f);
            break;
        }
        case VectorIconId::Trash: {
            g.DrawLine(&pen, x + size * 0.18f, y + size * 0.26f, x + size * 0.82f, y + size * 0.26f);
            g.DrawLine(&pen, x + size * 0.36f, y + size * 0.16f, x + size * 0.64f, y + size * 0.16f);
            Gdiplus::PointF box[4] = {
                { x + size * 0.26f, y + size * 0.26f },
                { x + size * 0.30f, y + size * 0.86f },
                { x + size * 0.70f, y + size * 0.86f },
                { x + size * 0.74f, y + size * 0.26f }
            };
            g.DrawLines(&pen, box, 4);
            break;
        }
        case VectorIconId::Plug: {
            g.DrawLine(&pen, x + size * 0.36f, y + size * 0.14f, x + size * 0.36f, y + size * 0.36f);
            g.DrawLine(&pen, x + size * 0.64f, y + size * 0.14f, x + size * 0.64f, y + size * 0.36f);
            Gdiplus::GraphicsPath p;
            AddRoundRectPath(p, x + size * 0.24f, y + size * 0.36f, size * 0.52f, size * 0.30f, size * 0.12f);
            g.DrawPath(&pen, &p);
            g.DrawLine(&pen, cx, y + size * 0.66f, cx, y + size * 0.88f);
            break;
        }
        case VectorIconId::Database: {
            g.DrawEllipse(&pen, x + size * 0.18f, y + size * 0.14f, size * 0.64f, size * 0.24f);
            g.DrawLine(&pen, x + size * 0.18f, y + size * 0.26f, x + size * 0.18f, y + size * 0.74f);
            g.DrawLine(&pen, x + size * 0.82f, y + size * 0.26f, x + size * 0.82f, y + size * 0.74f);
            g.DrawArc(&pen, x + size * 0.18f, y + size * 0.62f, size * 0.64f, size * 0.24f, 0.0f, 180.0f);
            break;
        }
        case VectorIconId::Appearance: {
            g.DrawEllipse(&pen, x + size * 0.14f, y + size * 0.14f, size * 0.72f, size * 0.72f);
            g.FillPie(&br, x + size * 0.22f, y + size * 0.22f, size * 0.56f, size * 0.56f, -90.0f, 180.0f);
            break;
        }
        case VectorIconId::Shield: {
            Gdiplus::PointF pts[6] = {
                { cx, y + size * 0.12f },
                { x + size * 0.82f, y + size * 0.24f },
                { x + size * 0.78f, y + size * 0.58f },
                { cx, y + size * 0.88f },
                { x + size * 0.22f, y + size * 0.58f },
                { x + size * 0.18f, y + size * 0.24f }
            };
            g.DrawPolygon(&pen, pts, 6);
            break;
        }
        case VectorIconId::Close: {
            g.DrawLine(&pen, x + size * 0.22f, y + size * 0.22f, x + size * 0.78f, y + size * 0.78f);
            g.DrawLine(&pen, x + size * 0.78f, y + size * 0.22f, x + size * 0.22f, y + size * 0.78f);
            break;
        }
        case VectorIconId::AppDefault: {
            Gdiplus::GraphicsPath p;
            AddRoundRectPath(p, x + size * 0.14f, y + size * 0.16f, size * 0.72f, size * 0.68f, size * 0.14f);
            g.DrawPath(&pen, &p);
            g.DrawLine(&pen, x + size * 0.16f, y + size * 0.38f, x + size * 0.84f, y + size * 0.38f);
            break;
        }
        case VectorIconId::Calendar: {
            Gdiplus::GraphicsPath p;
            AddRoundRectPath(p, x + size * 0.14f, y + size * 0.22f, size * 0.72f, size * 0.64f, size * 0.12f);
            g.DrawPath(&pen, &p);
            g.DrawLine(&pen, x + size * 0.32f, y + size * 0.12f, x + size * 0.32f, y + size * 0.28f);
            g.DrawLine(&pen, x + size * 0.68f, y + size * 0.12f, x + size * 0.68f, y + size * 0.28f);
            g.DrawLine(&pen, x + size * 0.16f, y + size * 0.44f, x + size * 0.84f, y + size * 0.44f);
            break;
        }
        case VectorIconId::Folder: {
            Gdiplus::PointF pts[6] = {
                { x + size * 0.14f, y + size * 0.24f },
                { x + size * 0.42f, y + size * 0.24f },
                { x + size * 0.50f, y + size * 0.34f },
                { x + size * 0.86f, y + size * 0.34f },
                { x + size * 0.86f, y + size * 0.82f },
                { x + size * 0.14f, y + size * 0.82f }
            };
            g.DrawPolygon(&pen, pts, 6);
            break;
        }
        case VectorIconId::Check: {
            Gdiplus::PointF pts[3] = {
                { x + size * 0.18f, y + size * 0.54f },
                { x + size * 0.42f, y + size * 0.78f },
                { x + size * 0.84f, y + size * 0.24f }
            };
            g.DrawLines(&pen, pts, 3);
            break;
        }
        case VectorIconId::Pause: {
            g.DrawLine(&pen, x + size * 0.34f, y + size * 0.20f, x + size * 0.34f, y + size * 0.80f);
            g.DrawLine(&pen, x + size * 0.66f, y + size * 0.20f, x + size * 0.66f, y + size * 0.80f);
            break;
        }
        case VectorIconId::Play: {
            Gdiplus::PointF pts[3] = {
                { x + size * 0.28f, y + size * 0.20f },
                { x + size * 0.80f, cy },
                { x + size * 0.28f, y + size * 0.80f }
            };
            g.FillPolygon(&br, pts, 3);
            break;
        }
        case VectorIconId::Alert: {
            Gdiplus::PointF pts[3] = {
                { cx, y + size * 0.14f },
                { x + size * 0.88f, y + size * 0.84f },
                { x + size * 0.12f, y + size * 0.84f }
            };
            g.DrawPolygon(&pen, pts, 3);
            g.DrawLine(&pen, cx, y + size * 0.40f, cx, y + size * 0.62f);
            g.FillEllipse(&br, cx - size * 0.06f, y + size * 0.70f, size * 0.12f, size * 0.12f);
            break;
        }
        case VectorIconId::Filter: {
            Gdiplus::PointF pts[6] = {
                { x + size * 0.14f, y + size * 0.20f },
                { x + size * 0.86f, y + size * 0.20f },
                { x + size * 0.58f, y + size * 0.54f },
                { x + size * 0.58f, y + size * 0.84f },
                { x + size * 0.42f, y + size * 0.76f },
                { x + size * 0.42f, y + size * 0.54f }
            };
            g.DrawPolygon(&pen, pts, 6);
            break;
        }
        case VectorIconId::Eye: {
            g.DrawArc(&pen, x + size * 0.10f, y + size * 0.26f, size * 0.80f, size * 0.48f, 180.0f, 180.0f);
            g.DrawArc(&pen, x + size * 0.10f, y + size * 0.26f, size * 0.80f, size * 0.48f, 0.0f, 180.0f);
            g.FillEllipse(&br, cx - size * 0.12f, cy - size * 0.12f, size * 0.24f, size * 0.24f);
            break;
        }
        case VectorIconId::Terminal: {
            Gdiplus::GraphicsPath p;
            AddRoundRectPath(p, x + size * 0.12f, y + size * 0.16f, size * 0.76f, size * 0.68f, size * 0.12f);
            g.DrawPath(&pen, &p);
            Gdiplus::PointF chev[3] = {
                { x + size * 0.28f, y + size * 0.36f },
                { x + size * 0.44f, cy },
                { x + size * 0.28f, y + size * 0.64f }
            };
            g.DrawLines(&pen, chev, 3);
            g.DrawLine(&pen, x + size * 0.52f, y + size * 0.62f, x + size * 0.72f, y + size * 0.62f);
            break;
        }
        default:
            break;
    }
}

void DrawFluentToggleProgressAA(Gdiplus::Graphics& g, const RECT& rc, float progress01, bool hovered, bool disabled, UINT dpi) {
    const auto& th = ThemeManager::Colors();
    float p = std::clamp(progress01, 0.0f, 1.0f);
    float w = static_cast<float>(rc.right - rc.left);
    float h = static_cast<float>(rc.bottom - rc.top);
    if (w <= 2.0f || h <= 2.0f) return;
    float sf = static_cast<float>(dpi) / 96.0f;
    float r = h * 0.5f;

    // 现代无描边实心胶囊轨道：关闭态为中性柔和灰，开启态为清透亮蓝，滑块全程保持纯净白色
    COLORREF offFill = th.isDark
        ? (disabled ? RGB(45, 54, 70) : (hovered ? RGB(85, 98, 118) : RGB(71, 82, 100)))
        : (disabled ? RGB(215, 219, 224) : (hovered ? RGB(172, 178, 186) : RGB(188, 193, 200)));
    COLORREF onFill = th.isDark
        ? (disabled ? RGB(45, 74, 118) : (hovered ? RGB(82, 148, 252) : RGB(59, 130, 246)))
        : (disabled ? RGB(163, 194, 251) : (hovered ? RGB(38, 106, 232) : RGB(56, 123, 246)));
    COLORREF trackFill = BlendRgb(offFill, onFill, static_cast<double>(p));

    const Gdiplus::SmoothingMode prevSmooth = g.GetSmoothingMode();
    const Gdiplus::PixelOffsetMode prevPixel = g.GetPixelOffsetMode();
    g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
    g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);

    {
        Gdiplus::GraphicsPath trackPath;
        AddRoundRectPath(trackPath, static_cast<float>(rc.left), static_cast<float>(rc.top), w, h, r);
        Gdiplus::SolidBrush tb(ToGpColor(trackFill));
        g.FillPath(&tb, &trackPath);
    }

    float pad = std::clamp(h * 0.115f, 1.8f * sf, 2.5f * sf);
    float knobD = std::max(6.0f, h - pad * 2.0f);
    float leftX  = static_cast<float>(rc.left) + pad;
    float rightX = std::max(leftX, static_cast<float>(rc.right) - pad - knobD);
    float kx = leftX + (rightX - leftX) * p;
    float ky = static_cast<float>(rc.top) + (h - knobD) * 0.5f;

    // 极轻柔底部微阴影，提升纯白滑块在浅灰/亮蓝轨道上的立体层次
    Gdiplus::SolidBrush shadowBr(Gdiplus::Color(disabled ? 14 : 28, 15, 23, 42));
    g.FillEllipse(&shadowBr, kx, ky + 0.6f * sf, knobD, knobD);

    COLORREF knobCol = disabled ? (th.isDark ? RGB(203, 213, 225) : RGB(248, 250, 252)) : RGB(255, 255, 255);
    Gdiplus::SolidBrush kb(ToGpColor(knobCol));
    g.FillEllipse(&kb, kx, ky, knobD, knobD);

    g.SetSmoothingMode(prevSmooth);
    g.SetPixelOffsetMode(prevPixel);
}

void DrawFluentToggleAA(Gdiplus::Graphics& g, const RECT& rc, bool checked, bool hovered, UINT dpi) {
    DrawFluentToggleProgressAA(g, rc, checked ? 1.0f : 0.0f, hovered, false, dpi);
}

void DrawFluentCheckboxAA(Gdiplus::Graphics& g, float x, float y, float size, bool checked) {
    const auto& th = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    RECT rc{ static_cast<LONG>(x), static_cast<LONG>(y), static_cast<LONG>(x + size), static_cast<LONG>(y + size) };
    if (checked) {
        DrawRoundRectAA(g, rc, size * 0.22f, ToGpColor(acc.base), ToGpColor(acc.base), 0.0f);
        COLORREF ckCol = RGB(255, 255, 255);
        Gdiplus::Pen ck(ToGpColor(ckCol), std::max(1.5f, size * 0.12f));
        ck.SetStartCap(Gdiplus::LineCapRound);
        ck.SetEndCap(Gdiplus::LineCapRound);
        ck.SetLineJoin(Gdiplus::LineJoinRound);
        Gdiplus::PointF pts[3] = {
            { x + size * 0.24f, y + size * 0.52f },
            { x + size * 0.44f, y + size * 0.72f },
            { x + size * 0.78f, y + size * 0.30f }
        };
        g.DrawLines(&ck, pts, 3);
    } else {
        DrawRoundRectAA(g, rc, size * 0.20f, ToGpColor(th.bgSurface), ToGpColor(th.borderStrong), 1.15f);
    }
}

void DrawModernInputBoxAA(Gdiplus::Graphics& g, const RECT& rc, bool focused, bool disabled, UINT dpi) {
    const auto& th = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    float sf = static_cast<float>(dpi) / 96.0f;
    COLORREF fill = disabled ? th.bgMuted : th.bgSurface;
    COLORREF normalBorder = th.isDark ? th.borderStrong : RGB(196, 201, 208);
    COLORREF border = disabled ? th.borderSubtle : (focused ? acc.base : normalBorder);
    DrawRoundRectAA(g, rc, 6.0f * sf, ToGpColor(fill), ToGpColor(border), focused ? std::max(1.5f, 1.5f * sf) : 1.0f);
}

void DrawTrafficPillAA(HDC hdc, const RECT& cellRc, const std::string& type, HFONT badgeFont, UINT dpi) {
    if (cellRc.right <= cellRc.left || cellRc.bottom <= cellRc.top) return;
    const auto& th = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();

    // 极简空心描边胶囊：内部统统留空，仅保留语义细描边与文字
    COLORREF border = BlendRgb(acc.base, th.bgSurface, th.isDark ? 0.35 : 0.45);
    COLORREF fg = acc.base;
    if (type == "DIRECT") {
        border = th.successBorder;
        fg = th.successFg;
    } else if (type == "SYSTEM") {
        border = th.borderStrong;
        fg = th.textSecondary;
    } else if (type == "REJECT" || type == "REJECT-DROP") {
        border = th.dangerBorder;
        fg = th.dangerFg;
    }

    std::wstring label = Utf8ToWide(type);
    HGDIOBJ oldFont = SelectObject(hdc, badgeFont);
    SIZE sz{};
    GetTextExtentPoint32W(hdc, label.c_str(), static_cast<int>(label.size()), &sz);
    SelectObject(hdc, oldFont);

    float sf = static_cast<float>(dpi) / 96.0f;
    int padX = MulDiv(10, static_cast<int>(dpi), 96);
    int pillW = sz.cx + padX * 2;
    int pillH = MulDiv(25, static_cast<int>(dpi), 96);
    int left = cellRc.left + MulDiv(6, static_cast<int>(dpi), 96);
    int top = cellRc.top + ((cellRc.bottom - cellRc.top) - pillH) / 2;
    RECT pillRc{ left, top, std::min<LONG>(left + pillW, cellRc.right - MulDiv(4, static_cast<int>(dpi), 96)), top + pillH };
    if (pillRc.right <= pillRc.left) return;

    {
        Gdiplus::Graphics g(hdc);
        g.SetClip(Gdiplus::Rect(cellRc.left, cellRc.top, cellRc.right - cellRc.left, cellRc.bottom - cellRc.top));
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        DrawRoundRectAA(g, pillRc, 4.0f * sf, Gdiplus::Color(0, 0, 0, 0), ToGpColor(border), 1.0f);
    }

    oldFont = SelectObject(hdc, badgeFont);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, fg);
    DrawTextW(hdc, label.c_str(), -1, &pillRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    SelectObject(hdc, oldFont);
}

void DrawUsageBarCellAA(HDC hdc, const RECT& cellRc, double ratio01, const std::wstring& bytesText, COLORREF cStart, COLORREF cEnd, HFONT textFont, UINT dpi) {
    if (cellRc.right <= cellRc.left || cellRc.bottom <= cellRc.top) return;
    const auto& th = ThemeManager::Colors();
    float sf = static_cast<float>(dpi) / 96.0f;
    int padX = MulDiv(8, static_cast<int>(dpi), 96);
    int gap = MulDiv(8, static_cast<int>(dpi), 96);
    int barH = MulDiv(6, static_cast<int>(dpi), 96);
    int availW = cellRc.right - cellRc.left - padX * 2;
    if (availW <= 4) return;

    // 优先保证右侧数值区宽度充足（使用 DrawTextW DT_CALCRECT 精确度量含中文字体回退后的真实宽度）
    int textReserve = 0;
    int minBarW = MulDiv(20, static_cast<int>(dpi), 96);
    if (!bytesText.empty()) {
        HGDIOBJ of = SelectObject(hdc, textFont);
        RECT calcRc{ 0, 0, 0, 0 };
        DrawTextW(hdc, bytesText.c_str(), -1, &calcRc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
        SelectObject(hdc, of);
        int desiredTextW = static_cast<int>(calcRc.right - calcRc.left) + MulDiv(6, static_cast<int>(dpi), 96);
        int baselineW = std::max<int>(MulDiv(76, static_cast<int>(dpi), 96), desiredTextW);
        if (baselineW + gap + minBarW <= availW) textReserve = baselineW;
        else if (desiredTextW + gap + minBarW <= availW) textReserve = desiredTextW;
        else textReserve = availW;
    }

    int barW = bytesText.empty() ? availW : (availW - textReserve - gap);
    if (barW >= minBarW) {
        barW = std::min<int>(barW, MulDiv(180, static_cast<int>(dpi), 96));
        int barY = cellRc.top + ((cellRc.bottom - cellRc.top) - barH) / 2;
        RECT trackRc{ cellRc.left + padX, barY, cellRc.left + padX + barW, barY + barH };

        Gdiplus::Graphics g(hdc);
        g.SetClip(Gdiplus::Rect(cellRc.left, cellRc.top, cellRc.right - cellRc.left, cellRc.bottom - cellRc.top));
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        DrawRoundRectAA(g, trackRc, 3.0f * sf, ToGpColor(th.bgDockTrack), ToGpColor(th.bgDockTrack, 0), 0.0f);

        double clamped = std::clamp(ratio01, 0.0, 1.0);
        int fillW = static_cast<int>(std::round(barW * clamped));
        if (clamped > 0.0 && fillW < MulDiv(5, static_cast<int>(dpi), 96)) fillW = MulDiv(5, static_cast<int>(dpi), 96);
        if (fillW > 0) {
            Gdiplus::GraphicsPath fp;
            AddRoundRectPath(fp,
                static_cast<float>(trackRc.left), static_cast<float>(trackRc.top),
                static_cast<float>(std::min<int>(fillW, barW)), static_cast<float>(barH),
                3.0f * sf);
            Gdiplus::LinearGradientBrush grad(
                Gdiplus::PointF(static_cast<float>(trackRc.left), static_cast<float>(trackRc.top)),
                Gdiplus::PointF(static_cast<float>(trackRc.right), static_cast<float>(trackRc.top)),
                ToGpColor(cStart), ToGpColor(cEnd));
            g.FillPath(&grad, &fp);
        }
    } else {
        barW = 0;
    }

    if (!bytesText.empty()) {
        int txtLeft = (barW > 0) ? (cellRc.left + padX + barW + gap) : (cellRc.left + padX);
        RECT txtRc{ txtLeft, cellRc.top, cellRc.right - padX, cellRc.bottom };
        if (txtRc.right > txtRc.left) {
            HGDIOBJ oldFont = SelectObject(hdc, textFont);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, th.textPrimary);
            DrawTextW(hdc, bytesText.c_str(), -1, &txtRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            SelectObject(hdc, oldFont);
        }
    }
}

void DrawStackedUsageBarCellAA(
    HDC hdc,
    const RECT& cellRc,
    double totalRatio01,
    int64_t proxyBytes,
    int64_t directBytes,
    int64_t systemBytes,
    int64_t rejectBytes,
    const std::wstring& valueText,
    HFONT textFont,
    UINT dpi) {
    if (cellRc.right <= cellRc.left || cellRc.bottom <= cellRc.top) return;
    const auto& th = ThemeManager::Colors();
    int padX = MulDiv(8, static_cast<int>(dpi), 96);
    int gap = MulDiv(8, static_cast<int>(dpi), 96);
    int barH = MulDiv(7, static_cast<int>(dpi), 96);
    int availW = static_cast<int>(cellRc.right - cellRc.left) - padX * 2;
    if (availW <= 4) return;

    int textReserve = 0;
    int minBarW = MulDiv(24, static_cast<int>(dpi), 96);
    if (!valueText.empty()) {
        HGDIOBJ of = SelectObject(hdc, textFont);
        RECT calcRc{ 0, 0, 0, 0 };
        DrawTextW(hdc, valueText.c_str(), -1, &calcRc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
        SelectObject(hdc, of);
        int desiredTextW = static_cast<int>(calcRc.right - calcRc.left) + MulDiv(6, static_cast<int>(dpi), 96);
        int baselineW = std::max<int>(MulDiv(84, static_cast<int>(dpi), 96), desiredTextW);
        if (baselineW + gap + minBarW <= availW) {
            textReserve = baselineW;
        } else if (desiredTextW + gap + minBarW <= availW) {
            textReserve = desiredTextW;
        } else {
            textReserve = availW;
        }
    }

    int trackW = valueText.empty() ? availW : (availW - textReserve - gap);
    int trackLeft = static_cast<int>(cellRc.left) + padX;
    if (trackW >= minBarW) {
        int trackRight = trackLeft + trackW;
        int trackY = static_cast<int>(cellRc.top) + (static_cast<int>(cellRc.bottom - cellRc.top) - barH) / 2;
        float rad = static_cast<float>(barH) * 0.5f;

        Gdiplus::Graphics g(hdc);
        g.SetClip(Gdiplus::Rect(cellRc.left, cellRc.top, cellRc.right - cellRc.left, cellRc.bottom - cellRc.top));
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        RECT trackRc{ trackLeft, trackY, trackRight, trackY + barH };
        DrawRoundRectAA(g, trackRc, rad, ToGpColor(th.bgDockTrack), Gdiplus::Color(0, 0, 0, 0), 0.0f);

        double clamped = std::clamp(totalRatio01, 0.0, 1.0);
        int fillW = static_cast<int>(std::round(trackW * clamped));
        if (clamped > 0.0 && fillW < MulDiv(5, static_cast<int>(dpi), 96)) fillW = MulDiv(5, static_cast<int>(dpi), 96);
        fillW = std::min<int>(fillW, trackW);

        if (fillW > 0) {
            int64_t tot = std::max<int64_t>(0, proxyBytes) + std::max<int64_t>(0, directBytes)
                + std::max<int64_t>(0, systemBytes) + std::max<int64_t>(0, rejectBytes);
            if (tot <= 0) {
                RECT seg{ trackLeft, trackY, trackLeft + fillW, trackY + barH };
                DrawRoundRectAA(g, seg, rad, ToGpColor(th.seriesProxy), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            } else {
                // 使用圆角胶囊裁剪路径绘制多段比例色块，确保两端平滑圆角且内部比例切分精确
                Gdiplus::GraphicsPath pillClip;
                AddRoundRectPath(pillClip,
                    static_cast<float>(trackLeft), static_cast<float>(trackY),
                    static_cast<float>(fillW), static_cast<float>(barH), rad);
                Gdiplus::GraphicsState st = g.Save();
                g.SetClip(&pillClip, Gdiplus::CombineModeIntersect);

                struct Seg { int64_t b; COLORREF col; };
                Seg segs[4] = {
                    { std::max<int64_t>(0, proxyBytes),  th.seriesProxy  },
                    { std::max<int64_t>(0, directBytes), th.seriesDirect },
                    { std::max<int64_t>(0, systemBytes), th.seriesSystem },
                    { std::max<int64_t>(0, rejectBytes), th.seriesReject }
                };
                int nonZeroCount = 0;
                for (const auto& s : segs) if (s.b > 0) ++nonZeroCount;

                int cx = trackLeft;
                int endX = trackLeft + fillW;
                int drawn = 0;
                for (const auto& s : segs) {
                    if (s.b <= 0) continue;
                    ++drawn;
                    int remain = endX - cx;
                    if (remain <= 0) break;
                    int sw = remain;
                    if (drawn < nonZeroCount) {
                        double frac = static_cast<double>(s.b) / static_cast<double>(tot);
                        sw = static_cast<int>(std::round(static_cast<double>(fillW) * frac));
                        int minSeg = (fillW >= MulDiv(6, static_cast<int>(dpi), 96) && frac >= 0.01) ? 2 : 1;
                        sw = std::clamp<int>(sw, minSeg, std::max<int>(1, remain - (nonZeroCount - drawn)));
                    }
                    Gdiplus::SolidBrush br(ToGpColor(s.col));
                    g.FillRectangle(&br, cx, trackY, sw, barH);
                    cx += sw;
                }
                g.Restore(st);
            }
        }
    } else {
        trackW = 0;
    }

    if (!valueText.empty()) {
        int txtLeft = (trackW > 0) ? (trackLeft + trackW + gap) : trackLeft;
        RECT txtRc{ txtLeft, cellRc.top, cellRc.right - padX, cellRc.bottom };
        if (txtRc.right > txtRc.left) {
            HGDIOBJ oldFont = SelectObject(hdc, textFont);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, th.textPrimary);
            DrawTextW(hdc, valueText.c_str(), -1, &txtRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            SelectObject(hdc, oldFont);
        }
    }
}

void DrawSpeedBarCellAA(HDC hdc, const RECT& cellRc, double ratio01, COLORREF cStart, COLORREF cEnd, UINT dpi) {
    if (cellRc.right <= cellRc.left || cellRc.bottom <= cellRc.top) return;
    const auto& th = ThemeManager::Colors();
    float sf = static_cast<float>(dpi) / 96.0f;
    int padX = MulDiv(6, static_cast<int>(dpi), 96);
    int barH = MulDiv(6, static_cast<int>(dpi), 96);
    int barW = (cellRc.right - cellRc.left) - padX * 2;
    if (barW <= 4) return;
    int barY = cellRc.top + ((cellRc.bottom - cellRc.top) - barH) / 2;
    RECT trackRc{ cellRc.left + padX, barY, cellRc.left + padX + barW, barY + barH };

    Gdiplus::Graphics g(hdc);
    g.SetClip(Gdiplus::Rect(cellRc.left, cellRc.top, cellRc.right - cellRc.left, cellRc.bottom - cellRc.top));
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    DrawRoundRectAA(g, trackRc, 3.0f * sf, ToGpColor(th.bgDockTrack), ToGpColor(th.bgDockTrack, 0), 0.0f);

    double clamped = std::clamp(ratio01, 0.0, 1.0);
    int fillW = static_cast<int>(std::round(barW * clamped));
    if (clamped > 0.0 && fillW < MulDiv(5, static_cast<int>(dpi), 96)) fillW = MulDiv(5, static_cast<int>(dpi), 96);
    if (fillW > 0) {
        Gdiplus::GraphicsPath fp;
        AddRoundRectPath(fp,
            static_cast<float>(trackRc.left), static_cast<float>(trackRc.top),
            static_cast<float>(std::min<int>(fillW, barW)), static_cast<float>(barH),
            3.0f * sf);
        Gdiplus::LinearGradientBrush grad(
            Gdiplus::PointF(static_cast<float>(trackRc.left), static_cast<float>(trackRc.top)),
            Gdiplus::PointF(static_cast<float>(trackRc.right), static_cast<float>(trackRc.top)),
            ToGpColor(cStart), ToGpColor(cEnd));
        g.FillPath(&grad, &fp);
    }
}

namespace {

std::wstring ToLowerFixedLengthW(const std::wstring& s) {
    std::wstring out = s;
    for (wchar_t& ch : out) {
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch - L'A' + L'a');
        } else if (ch >= 0x80) {
            wchar_t tmp[2] = { ch, L'\0' };
            CharLowerBuffW(tmp, 1);
            ch = tmp[0];
        }
    }
    return out;
}

void GetKeywordHighlightColors(bool isSelectedRow, COLORREF& outBg, COLORREF& outFg) {
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    if (!pal.isDark) {
        outBg = isSelectedRow
            ? BlendRgb(acc.base, RGB(255, 255, 255), 0.62)
            : BlendRgb(acc.base, RGB(255, 255, 255), 0.76);
        outFg = isSelectedRow ? RGB(18, 63, 168) : acc.pressed;
    } else {
        outBg = isSelectedRow
            ? BlendRgb(acc.base, pal.bgRowSelected, 0.32)
            : BlendRgb(acc.base, pal.bgSurface, 0.48);
        outFg = isSelectedRow ? RGB(255, 255, 255) : RGB(224, 242, 254);
    }
}

void FindAllMatchRangesMultiW(
    const std::wstring& text,
    const std::vector<std::wstring>& keywords,
    std::vector<std::pair<size_t, size_t>>& outRanges) {
    outRanges.clear();
    if (text.empty() || keywords.empty()) return;
    std::wstring lowText = ToLowerFixedLengthW(text);
    for (const auto& kw : keywords) {
        if (kw.empty()) continue;
        std::wstring lowKw = ToLowerFixedLengthW(kw);
        if (lowKw.empty() || lowKw.size() > lowText.size()) continue;
        size_t pos = 0;
        while ((pos = lowText.find(lowKw, pos)) != std::wstring::npos) {
            outRanges.emplace_back(pos, pos + lowKw.size());
            pos += lowKw.size();
        }
    }
    if (outRanges.size() <= 1) return;
    std::sort(outRanges.begin(), outRanges.end(), [](const auto& a, const auto& b) {
        if (a.first != b.first) return a.first < b.first;
        return a.second < b.second;
    });
    std::vector<std::pair<size_t, size_t>> merged;
    merged.reserve(outRanges.size());
    for (const auto& rng : outRanges) {
        if (merged.empty() || rng.first > merged.back().second) {
            merged.push_back(rng);
        } else if (rng.second > merged.back().second) {
            merged.back().second = rng.second;
        }
    }
    outRanges = std::move(merged);
}

int MeasurePrefixWidthW(HDC hdc, const std::wstring& text, size_t count) {
    if (count == 0) return 0;
    SIZE sz{};
    GetTextExtentPoint32W(hdc, text.c_str(), static_cast<int>(std::min(count, text.size())), &sz);
    return sz.cx;
}

void DrawSingleLineHighlightedSpanW(
    HDC hdc,
    const std::wstring& dispText,
    size_t searchableLen,
    const std::vector<std::pair<size_t, size_t>>& matches,
    int startX,
    int textTop,
    int textH,
    const RECT& clipRc,
    COLORREF normalColor,
    UINT dpi,
    bool isSelectedRow) {
    COLORREF hlBg = 0, hlFg = 0;
    GetKeywordHighlightColors(isSelectedRow, hlBg, hlFg);
    float sf = static_cast<float>(dpi) / 96.0f;
    int padX = std::max(1, MulDiv(2, static_cast<int>(dpi), 96));
    int padY = std::max(0, MulDiv(1, static_cast<int>(dpi), 96));

    // 先绘制所有命中的蓝色高亮底框，确保相邻片段边缘不互相遮挡字形
    {
        Gdiplus::Graphics g(hdc);
        g.SetClip(Gdiplus::Rect(clipRc.left, clipRc.top, clipRc.right - clipRc.left, clipRc.bottom - clipRc.top));
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        for (const auto& [mStart, mEndRaw] : matches) {
            if (mStart >= searchableLen) break;
            size_t mEnd = std::min(mEndRaw, searchableLen);
            if (mEnd <= mStart) continue;
            int x0 = startX + MeasurePrefixWidthW(hdc, dispText, mStart);
            int x1 = startX + MeasurePrefixWidthW(hdc, dispText, mEnd);
            if (x1 <= x0) continue;
            RECT hlRc{
                std::max<LONG>(clipRc.left, x0 - padX),
                std::max<LONG>(clipRc.top, textTop - padY),
                std::min<LONG>(clipRc.right, x1 + padX),
                std::min<LONG>(clipRc.bottom, textTop + textH + padY)
            };
            if (hlRc.right > hlRc.left && hlRc.bottom > hlRc.top) {
                DrawRoundRectAA(g, hlRc, 2.5f * sf, ToGpColor(hlBg), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            }
        }
    }

    int saved = SaveDC(hdc);
    IntersectClipRect(hdc, clipRc.left, clipRc.top, clipRc.right, clipRc.bottom);
    SetBkMode(hdc, TRANSPARENT);
    size_t cursor = 0;
    for (const auto& [mStart, mEndRaw] : matches) {
        if (mStart >= searchableLen) break;
        size_t mEnd = std::min(mEndRaw, searchableLen);
        if (mEnd <= mStart) continue;
        if (mStart > cursor) {
            int x0 = startX + MeasurePrefixWidthW(hdc, dispText, cursor);
            SetTextColor(hdc, normalColor);
            ExtTextOutW(hdc, x0, textTop, ETO_CLIPPED, &clipRc, dispText.c_str() + cursor, static_cast<UINT>(mStart - cursor), nullptr);
        }
        int mx0 = startX + MeasurePrefixWidthW(hdc, dispText, mStart);
        SetTextColor(hdc, hlFg);
        ExtTextOutW(hdc, mx0, textTop, ETO_CLIPPED, &clipRc, dispText.c_str() + mStart, static_cast<UINT>(mEnd - mStart), nullptr);
        cursor = mEnd;
    }
    if (cursor < dispText.size()) {
        int x0 = startX + MeasurePrefixWidthW(hdc, dispText, cursor);
        SetTextColor(hdc, normalColor);
        ExtTextOutW(hdc, x0, textTop, ETO_CLIPPED, &clipRc, dispText.c_str() + cursor, static_cast<UINT>(dispText.size() - cursor), nullptr);
    }
    RestoreDC(hdc, saved);
}

struct WrappedLineSlice {
    size_t start = 0;
    size_t len = 0;
    bool ellipsized = false;
};

std::vector<WrappedLineSlice> LayoutWrappedLinesW(HDC hdc, const std::wstring& text, int maxWidthPx, int maxLines) {
    std::vector<WrappedLineSlice> lines;
    if (text.empty() || maxWidthPx <= 8 || maxLines <= 0) return lines;

    int ellW = 0;
    {
        SIZE esz{};
        GetTextExtentPoint32W(hdc, L"...", 3, &esz);
        ellW = esz.cx;
    }

    size_t pos = 0;
    const size_t n = text.size();
    while (pos < n && static_cast<int>(lines.size()) < maxLines) {
        bool isLastLine = (static_cast<int>(lines.size()) + 1 == maxLines);
        int fitCount = 0;
        SIZE sz{};
        GetTextExtentExPointW(hdc, text.c_str() + pos, static_cast<int>(n - pos), maxWidthPx, &fitCount, nullptr, &sz);
        if (fitCount <= 0) fitCount = 1;

        if (pos + static_cast<size_t>(fitCount) >= n) {
            lines.push_back({ pos, n - pos, false });
            break;
        }

        if (isLastLine) {
            int availEll = std::max(4, maxWidthPx - ellW);
            int ellFit = 0;
            GetTextExtentExPointW(hdc, text.c_str() + pos, static_cast<int>(n - pos), availEll, &ellFit, nullptr, &sz);
            if (ellFit < 0) ellFit = 0;
            lines.push_back({ pos, static_cast<size_t>(ellFit), true });
            break;
        }

        // 优先在空格边界换行（至少保留行宽 40% 以上，避免长 URL 导致首行过短）
        size_t breakLen = static_cast<size_t>(fitCount);
        size_t minNice = std::max<size_t>(1, breakLen * 2 / 5);
        for (size_t k = breakLen; k > minNice; --k) {
            if (text[pos + k - 1] == L' ') {
                breakLen = k;
                break;
            }
        }
        lines.push_back({ pos, breakLen, false });
        pos += breakLen;
        while (pos < n && text[pos] == L' ') ++pos;
    }
    return lines;
}

} // namespace

void DrawHighlightedTextMultiW(
    HDC hdc,
    const std::wstring& text,
    const std::vector<std::wstring>& keywords,
    const RECT& rc,
    UINT drawFlags,
    COLORREF normalColor,
    UINT dpi,
    bool isSelectedRow) {
    if (rc.right <= rc.left || rc.bottom <= rc.top || text.empty()) return;

    std::vector<std::pair<size_t, size_t>> matches;
    FindAllMatchRangesMultiW(text, keywords, matches);
    if (matches.empty()) {
        RECT tr = rc;
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, normalColor);
        DrawTextW(hdc, text.c_str(), -1, &tr, drawFlags);
        return;
    }

    int availW = rc.right - rc.left;
    SIZE fullSz{};
    GetTextExtentPoint32W(hdc, text.c_str(), static_cast<int>(text.size()), &fullSz);

    std::wstring dispText = text;
    size_t searchableLen = text.size();
    int dispW = fullSz.cx;

    if (fullSz.cx > availW && (drawFlags & DT_END_ELLIPSIS)) {
        SIZE ellSz{};
        GetTextExtentPoint32W(hdc, L"...", 3, &ellSz);
        int targetW = std::max<int>(0, availW - static_cast<int>(ellSz.cx));
        int fitCount = 0;
        SIZE fitSz{};
        GetTextExtentExPointW(hdc, text.c_str(), static_cast<int>(text.size()), targetW, &fitCount, nullptr, &fitSz);
        if (fitCount < 0) fitCount = 0;
        searchableLen = static_cast<size_t>(fitCount);
        dispText = text.substr(0, searchableLen) + L"...";
        SIZE dsz{};
        GetTextExtentPoint32W(hdc, dispText.c_str(), static_cast<int>(dispText.size()), &dsz);
        dispW = dsz.cx;
    }

    TEXTMETRICW tm{};
    GetTextMetricsW(hdc, &tm);
    int textH = tm.tmHeight > 0 ? tm.tmHeight : fullSz.cy;
    int textTop = (drawFlags & DT_VCENTER)
        ? (rc.top + ((rc.bottom - rc.top) - textH) / 2)
        : rc.top;

    int startX = rc.left;
    if (drawFlags & DT_RIGHT) {
        startX = std::max<int>(rc.left, rc.right - dispW);
    } else if (drawFlags & DT_CENTER) {
        startX = rc.left + std::max<int>(0, (availW - dispW) / 2);
    }

    DrawSingleLineHighlightedSpanW(hdc, dispText, searchableLen, matches, startX, textTop, textH, rc, normalColor, dpi, isSelectedRow);
}

void DrawHighlightedTextW(
    HDC hdc,
    const std::wstring& text,
    const std::wstring& keyword,
    const RECT& rc,
    UINT drawFlags,
    COLORREF normalColor,
    UINT dpi,
    bool isSelectedRow) {
    if (keyword.empty()) {
        if (rc.right <= rc.left || rc.bottom <= rc.top || text.empty()) return;
        RECT tr = rc;
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, normalColor);
        DrawTextW(hdc, text.c_str(), -1, &tr, drawFlags);
        return;
    }
    std::vector<std::wstring> one{ keyword };
    DrawHighlightedTextMultiW(hdc, text, one, rc, drawFlags, normalColor, dpi, isSelectedRow);
}

int MeasureHighlightedWrappedLinesW(
    HDC hdc,
    const std::wstring& text,
    int maxWidthPx,
    int maxLines) {
    auto slices = LayoutWrappedLinesW(hdc, text, maxWidthPx, maxLines);
    return std::max(1, static_cast<int>(slices.size()));
}

void DrawHighlightedWrappedTextMultiW(
    HDC hdc,
    const std::wstring& text,
    const std::vector<std::wstring>& keywords,
    const RECT& rc,
    COLORREF normalColor,
    UINT dpi,
    bool isSelectedRow,
    int maxLines) {
    if (rc.right <= rc.left || rc.bottom <= rc.top || text.empty()) return;
    int availW = rc.right - rc.left;
    auto slices = LayoutWrappedLinesW(hdc, text, availW, maxLines);
    if (slices.empty()) return;

    std::vector<std::pair<size_t, size_t>> allMatches;
    FindAllMatchRangesMultiW(text, keywords, allMatches);

    TEXTMETRICW tm{};
    GetTextMetricsW(hdc, &tm);
    int lineH = std::max(MulDiv(16, static_cast<int>(dpi), 96), static_cast<int>(tm.tmHeight + MulDiv(2, static_cast<int>(dpi), 96)));
    int textH = tm.tmHeight > 0 ? tm.tmHeight : lineH;

    int cy = rc.top;
    for (const auto& sl : slices) {
        if (cy >= rc.bottom) break;
        std::wstring lineStr = text.substr(sl.start, sl.len);
        size_t searchableLen = lineStr.size();
        if (sl.ellipsized) lineStr += L"...";

        RECT lineRc{ rc.left, cy, rc.right, std::min<LONG>(rc.bottom, cy + lineH) };
        if (allMatches.empty()) {
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, normalColor);
            DrawTextW(hdc, lineStr.c_str(), -1, &lineRc, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX);
        } else {
            std::vector<std::pair<size_t, size_t>> localMatches;
            size_t slEnd = sl.start + sl.len;
            for (const auto& [mS, mE] : allMatches) {
                if (mE <= sl.start) continue;
                if (mS >= slEnd) break;
                size_t ls = (mS > sl.start) ? (mS - sl.start) : 0;
                size_t le = std::min(mE, slEnd) - sl.start;
                if (le > ls) localMatches.emplace_back(ls, le);
            }
            if (localMatches.empty()) {
                SetBkMode(hdc, TRANSPARENT);
                SetTextColor(hdc, normalColor);
                DrawTextW(hdc, lineStr.c_str(), -1, &lineRc, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX);
            } else {
                DrawSingleLineHighlightedSpanW(hdc, lineStr, searchableLen, localMatches, rc.left, cy, textH, lineRc, normalColor, dpi, isSelectedRow);
            }
        }
        cy += lineH;
    }
}

void DrawHighlightedWrappedTextW(
    HDC hdc,
    const std::wstring& text,
    const std::wstring& keyword,
    const RECT& rc,
    COLORREF normalColor,
    UINT dpi,
    bool isSelectedRow,
    int maxLines) {
    std::vector<std::wstring> one;
    if (!keyword.empty()) one.push_back(keyword);
    DrawHighlightedWrappedTextMultiW(hdc, text, one, rc, normalColor, dpi, isSelectedRow, maxLines);
}

void DrawProcessCellWithIconAA(
    HDC hdc,
    const RECT& cellRc,
    HICON hIcon,
    const std::wstring& text,
    HFONT font,
    UINT dpi,
    bool isTreeParent,
    bool expanded,
    bool hasChildren,
    const std::vector<std::wstring>& highlightKeywords,
    bool isSelectedRow) {
    if (cellRc.right <= cellRc.left || cellRc.bottom <= cellRc.top) return;
    const auto& th = ThemeManager::Colors();
    float sf = static_cast<float>(dpi) / 96.0f;
    int iconSz = MulDiv(16, static_cast<int>(dpi), 96);
    int iconX = cellRc.left + MulDiv(isTreeParent ? 22 : 7, static_cast<int>(dpi), 96);
    int iconY = cellRc.top + ((cellRc.bottom - cellRc.top) - iconSz) / 2;

    if ((isTreeParent && hasChildren) || !hIcon) {
        Gdiplus::Graphics g(hdc);
        g.SetClip(Gdiplus::Rect(cellRc.left, cellRc.top, cellRc.right - cellRc.left, cellRc.bottom - cellRc.top));
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        if (isTreeParent && hasChildren) {
            float chevSz = 12.0f * sf;
            float cx = static_cast<float>(cellRc.left) + 6.0f * sf;
            float cy = static_cast<float>(cellRc.top) + (static_cast<float>(cellRc.bottom - cellRc.top) - chevSz) * 0.5f;
            DrawVectorIcon(
                g,
                expanded ? VectorIconId::ChevronDown : VectorIconId::ChevronRight,
                cx, cy, chevSz,
                expanded ? th.textPrimary : th.textSecondary,
                1.65f * sf);
        }
        if (!hIcon) {
            DrawVectorIcon(
                g,
                VectorIconId::AppDefault,
                static_cast<float>(iconX),
                static_cast<float>(iconY),
                static_cast<float>(iconSz),
                th.textSecondary,
                1.35f * sf);
        }
    }

    if (hIcon && iconX < cellRc.right) {
        int saved = SaveDC(hdc);
        IntersectClipRect(hdc, cellRc.left, cellRc.top, cellRc.right, cellRc.bottom);
        DrawIconEx(hdc, iconX, iconY, hIcon, iconSz, iconSz, 0, nullptr, DI_NORMAL);
        RestoreDC(hdc, saved);
    }

    int textLeft = iconX + iconSz + MulDiv(6, static_cast<int>(dpi), 96);
    RECT txtRc{ textLeft, cellRc.top, cellRc.right - MulDiv(8, static_cast<int>(dpi), 96), cellRc.bottom };
    if (txtRc.right > txtRc.left) {
        HGDIOBJ of = SelectObject(hdc, font);
        DrawHighlightedTextMultiW(hdc, text, highlightKeywords, txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, th.textPrimary, dpi, isSelectedRow);
        SelectObject(hdc, of);
    }
}

void DrawProcessCellWithIconAA(
    HDC hdc,
    const RECT& cellRc,
    HICON hIcon,
    const std::wstring& text,
    HFONT font,
    UINT dpi,
    bool isTreeParent,
    bool expanded,
    bool hasChildren,
    const std::wstring& highlightKeyword,
    bool isSelectedRow) {
    std::vector<std::wstring> one;
    if (!highlightKeyword.empty()) one.push_back(highlightKeyword);
    DrawProcessCellWithIconAA(hdc, cellRc, hIcon, text, font, dpi, isTreeParent, expanded, hasChildren, one, isSelectedRow);
}

void DrawTreeChildGuideAA(HDC hdc, const RECT& cellRc, bool isLastChild, UINT dpi) {
    if (cellRc.right <= cellRc.left || cellRc.bottom <= cellRc.top) return;
    const auto& th = ThemeManager::Colors();
    float sf = static_cast<float>(dpi) / 96.0f;
    Gdiplus::Graphics g(hdc);
    g.SetClip(Gdiplus::Rect(cellRc.left, cellRc.top, cellRc.right - cellRc.left, cellRc.bottom - cellRc.top));
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    float x = static_cast<float>(cellRc.left) + 14.0f * sf;
    float midY = (static_cast<float>(cellRc.top) + static_cast<float>(cellRc.bottom)) * 0.5f;
    float endX = x + 11.0f * sf;
    float rad = 4.0f * sf;

    Gdiplus::Pen pen(ToGpColor(th.borderStrong), 1.2f * sf);
    pen.SetStartCap(Gdiplus::LineCapRound);
    pen.SetEndCap(Gdiplus::LineCapRound);

    if (isLastChild) {
        Gdiplus::GraphicsPath p;
        p.AddLine(x, static_cast<float>(cellRc.top), x, midY - rad);
        p.AddArc(x, midY - rad * 2.0f, rad * 2.0f, rad * 2.0f, 180.0f, -90.0f);
        p.AddLine(x + rad, midY, endX, midY);
        g.DrawPath(&pen, &p);
    } else {
        g.DrawLine(&pen, x, static_cast<float>(cellRc.top), x, static_cast<float>(cellRc.bottom));
        g.DrawLine(&pen, x, midY, endX, midY);
    }
}

namespace {

struct ModernButtonState {
    bool hovered = false;
    bool tracking = false;
};

constexpr UINT_PTR kModernButtonSubclassId = 2;

LRESULT CALLBACK ModernButtonSubclassProc(
    HWND hwnd,
    UINT msg,
    WPARAM wParam,
    LPARAM lParam,
    UINT_PTR uIdSubclass,
    DWORD_PTR dwRefData) {
    auto* st = reinterpret_cast<ModernButtonState*>(dwRefData);
    switch (msg) {
        case WM_ERASEBKGND:
            return 1;
        case WM_MOUSEMOVE:
            if (st && !st->tracking) {
                TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd, 0 };
                TrackMouseEvent(&tme);
                st->tracking = true;
            }
            if (st && !st->hovered) {
                st->hovered = true;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            break;
        case WM_MOUSELEAVE:
            if (st) {
                st->tracking = false;
                if (st->hovered) {
                    st->hovered = false;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            }
            break;
        case WM_SETCURSOR:
            if (LOWORD(lParam) == HTCLIENT && IsWindowEnabled(hwnd)) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
            break;
        case WM_ENABLE:
            if (st && !wParam) {
                st->hovered = false;
                st->tracking = false;
            }
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case WM_NCDESTROY:
            delete st;
            RemoveWindowSubclass(hwnd, ModernButtonSubclassProc, uIdSubclass);
            break;
    }
    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

constexpr UINT_PTR kHeaderTooltipTimerId = 4301;

struct ModernHeaderContext {
    HFONT font = nullptr;
    UINT dpi = 96;
    HWND tipHwnd = nullptr;
    bool mouseTracking = false;
    bool trackingActive = false;
    bool pendingShow = false;
    int activeItem = -1;
    POINT pendingPt{};
    std::wstring activeText;
};

TTTOOLINFOW MakeHdrToolInfo(HWND hdr, const wchar_t* text) {
    TTTOOLINFOW ti{};
    ti.cbSize = TTTOOLINFOW_V2_SIZE;
    ti.uFlags = TTF_IDISHWND | TTF_TRACK | TTF_ABSOLUTE;
    ti.hwnd = hdr;
    ti.uId = reinterpret_cast<UINT_PTR>(hdr);
    ti.lpszText = const_cast<LPWSTR>(text ? text : L"");
    return ti;
}

void ApplyHeaderTooltipTheme(ModernHeaderContext* ctx) {
    if (!ctx || !ctx->tipHwnd || !IsWindow(ctx->tipHwnd)) return;
    bool isDark = ThemeManager::IsDark();
    SetWindowTheme(ctx->tipHwnd, isDark ? L"DarkMode_Explorer" : L"Explorer", nullptr);
    const auto& th = ThemeManager::Colors();
    SendMessageW(ctx->tipHwnd, TTM_SETTIPBKCOLOR, static_cast<WPARAM>(th.bgSurface), 0);
    SendMessageW(ctx->tipHwnd, TTM_SETTIPTEXTCOLOR, static_cast<WPARAM>(th.textPrimary), 0);
    SendMessageW(ctx->tipHwnd, TTM_SETMAXTIPWIDTH, 0, MulDiv(360, static_cast<int>(ctx->dpi ? ctx->dpi : 96), 96));
}

void HideHeaderTooltip(HWND hdr, ModernHeaderContext* ctx) {
    if (!ctx) return;
    if (hdr && IsWindow(hdr)) KillTimer(hdr, kHeaderTooltipTimerId);
    if (ctx->trackingActive && ctx->tipHwnd && IsWindow(ctx->tipHwnd) && hdr) {
        TTTOOLINFOW ti = MakeHdrToolInfo(hdr, L"");
        SendMessageW(ctx->tipHwnd, TTM_TRACKACTIVATE, FALSE, reinterpret_cast<LPARAM>(&ti));
    }
    ctx->trackingActive = false;
    ctx->pendingShow = false;
    ctx->activeItem = -1;
    ctx->activeText.clear();
}

void ShowHeaderTooltipTracked(HWND hdr, ModernHeaderContext* ctx, POINT clientPt) {
    if (!ctx || !hdr || !ctx->tipHwnd || !IsWindow(hdr) || !IsWindow(ctx->tipHwnd) ||
        !IsWindowVisible(hdr) || ctx->activeText.empty()) {
        HideHeaderTooltip(hdr, ctx);
        return;
    }
    HWND root = GetAncestor(hdr, GA_ROOT);
    if (root && (!IsWindowVisible(root) || IsIconic(root))) {
        HideHeaderTooltip(hdr, ctx);
        return;
    }
    POINT scrPt = clientPt;
    ClientToScreen(hdr, &scrPt);
    int dpi = static_cast<int>(ctx->dpi ? ctx->dpi : 96);
    int x = scrPt.x + MulDiv(10, dpi, 96);
    int y = scrPt.y + MulDiv(20, dpi, 96);

    HMONITOR hMon = MonitorFromWindow(root ? root : hdr, MONITOR_DEFAULTTONULL);
    if (hMon) {
        MONITORINFO mi{};
        mi.cbSize = sizeof(mi);
        if (GetMonitorInfoW(hMon, &mi)) {
            int maxX = std::max<int>(mi.rcWork.left, mi.rcWork.right - MulDiv(100, dpi, 96));
            int maxY = std::max<int>(mi.rcWork.top, mi.rcWork.bottom - MulDiv(36, dpi, 96));
            x = std::clamp<int>(x, mi.rcWork.left + MulDiv(4, dpi, 96), maxX);
            y = std::clamp<int>(y, mi.rcWork.top + MulDiv(4, dpi, 96), maxY);
        }
    }
    SendMessageW(ctx->tipHwnd, TTM_TRACKPOSITION, 0, MAKELPARAM(x, y));
    TTTOOLINFOW ti = MakeHdrToolInfo(hdr, ctx->activeText.c_str());
    SendMessageW(ctx->tipHwnd, TTM_TRACKACTIVATE, TRUE, reinterpret_cast<LPARAM>(&ti));
    ctx->trackingActive = true;
}

void EnsureHeaderTooltip(HWND hdr, ModernHeaderContext* ctx) {
    if (!hdr || !ctx || (ctx->tipHwnd && IsWindow(ctx->tipHwnd))) return;
    HINSTANCE hInst = reinterpret_cast<HINSTANCE>(GetWindowLongPtrW(hdr, GWLP_HINSTANCE));
    ctx->tipHwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        TOOLTIPS_CLASSW,
        nullptr,
        WS_POPUP | TTS_NOPREFIX | TTS_ALWAYSTIP,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
        hdr, nullptr, hInst, nullptr);
    if (ctx->tipHwnd) {
        TTTOOLINFOW ti = MakeHdrToolInfo(hdr, L"");
        SendMessageW(ctx->tipHwnd, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&ti));
        ApplyHeaderTooltipTheme(ctx);
    }
}

LRESULT CALLBACK ModernHeaderSubclassProc(
    HWND hwnd,
    UINT msg,
    WPARAM wParam,
    LPARAM lParam,
    UINT_PTR /*uIdSubclass*/,
    DWORD_PTR dwRefData) {
    auto* ctx = reinterpret_cast<ModernHeaderContext*>(dwRefData);

    if (msg == WM_MOUSEMOVE && ctx) {
        if (!ctx->mouseTracking) {
            TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd, 0 };
            TrackMouseEvent(&tme);
            ctx->mouseTracking = true;
        }
        POINT pt{ GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
        HDHITTESTINFO hti{};
        hti.pt = pt;
        int idx = static_cast<int>(SendMessageW(hwnd, HDM_HITTEST, 0, reinterpret_cast<LPARAM>(&hti)));
        if (idx < 0 || !(hti.flags & (HHT_ONHEADER | HHT_ONDIVIDER | HHT_ONDIVOPEN))) {
            HideHeaderTooltip(hwnd, ctx);
        } else if (idx == ctx->activeItem && (ctx->trackingActive || ctx->pendingShow)) {
            if (ctx->pendingShow) ctx->pendingPt = pt;
        } else {
            RECT irc{};
            wchar_t textBuf[128]{};
            HDITEMW hi{};
            hi.mask = HDI_TEXT | HDI_FORMAT;
            hi.pszText = textBuf;
            hi.cchTextMax = 128;
            bool truncated = false;
            if (Header_GetItemRect(hwnd, idx, &irc) && Header_GetItem(hwnd, idx, &hi) && textBuf[0] != L'\0') {
                int itemW = irc.right - irc.left;
                int padX = std::min(MulDiv(10, static_cast<int>(ctx->dpi), 96), std::max(2, itemW / 8));
                bool hasSort = ((hi.fmt & (HDF_SORTUP | HDF_SORTDOWN)) != 0);
                int availW = itemW - padX * 2 - (hasSort ? MulDiv(13, static_cast<int>(ctx->dpi), 96) : 0);
                HDC dc = GetDC(hwnd);
                if (dc) {
                    HGDIOBJ of = ctx->font ? SelectObject(dc, ctx->font) : nullptr;
                    RECT calcRc{ 0, 0, 0, 0 };
                    DrawTextW(dc, textBuf, -1, &calcRc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
                    if (of) SelectObject(dc, of);
                    ReleaseDC(hwnd, dc);
                    truncated = (static_cast<int>(calcRc.right - calcRc.left) > availW);
                }
            }
            if (truncated) {
                EnsureHeaderTooltip(hwnd, ctx);
                ctx->activeItem = idx;
                ctx->activeText = textBuf;
                ctx->pendingPt = pt;
                if (ctx->tipHwnd && IsWindow(ctx->tipHwnd)) {
                    TTTOOLINFOW ti = MakeHdrToolInfo(hwnd, ctx->activeText.c_str());
                    SendMessageW(ctx->tipHwnd, TTM_UPDATETIPTEXTW, 0, reinterpret_cast<LPARAM>(&ti));
                }
                if (ctx->trackingActive) {
                    KillTimer(hwnd, kHeaderTooltipTimerId);
                    ctx->pendingShow = false;
                    ShowHeaderTooltipTracked(hwnd, ctx, pt);
                } else {
                    ctx->pendingShow = true;
                    SetTimer(hwnd, kHeaderTooltipTimerId, 200, nullptr);
                }
            } else {
                HideHeaderTooltip(hwnd, ctx);
            }
        }
    }
    if (msg == WM_TIMER && wParam == kHeaderTooltipTimerId && ctx) {
        KillTimer(hwnd, kHeaderTooltipTimerId);
        if (ctx->pendingShow && !ctx->activeText.empty()) {
            ctx->pendingShow = false;
            ShowHeaderTooltipTracked(hwnd, ctx, ctx->pendingPt);
        }
        return 0;
    }
    if (msg == WM_MOUSELEAVE && ctx) {
        ctx->mouseTracking = false;
        HideHeaderTooltip(hwnd, ctx);
    }
    if ((msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN) && ctx) {
        HideHeaderTooltip(hwnd, ctx);
    }

    if (msg == HDM_LAYOUT && ctx) {
        LRESULT r = DefSubclassProc(hwnd, msg, wParam, lParam);
        auto* hdl = reinterpret_cast<HDLAYOUT*>(lParam);
        if (hdl && hdl->pwpos && hdl->prc) {
            int hdrH = MulDiv(40, static_cast<int>(ctx->dpi), 96);
            hdl->pwpos->cy = hdrH;
            hdl->prc->top = hdrH;
        }
        return r;
    }
    if (msg == WM_ERASEBKGND) return 1;

    if (msg == WM_PAINT && ctx) {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc{};
        GetClientRect(hwnd, &rc);
        int w = rc.right - rc.left;
        int h = rc.bottom - rc.top;
        if (w > 0 && h > 0) {
            const auto& th = ThemeManager::Colors();
            HDC memDc = CreateCompatibleDC(hdc);
            HBITMAP bmp = CreateCompatibleBitmap(hdc, w, h);
            HGDIOBJ oldBmp = SelectObject(memDc, bmp);

            HBRUSH bgBr = CreateSolidBrush(th.bgSurfaceAlt);
            FillRect(memDc, &rc, bgBr);
            DeleteObject(bgBr);

            HPEN botPen = CreatePen(PS_SOLID, 1, th.borderSubtle);
            HGDIOBJ oldPen = SelectObject(memDc, botPen);
            MoveToEx(memDc, 0, h - 1, nullptr);
            LineTo(memDc, w, h - 1);
            SelectObject(memDc, oldPen);
            DeleteObject(botPen);

            int count = Header_GetItemCount(hwnd);
            HGDIOBJ oldFont = SelectObject(memDc, ctx->font);
            SetBkMode(memDc, TRANSPARENT);
            SetTextColor(memDc, th.textSecondary);
            float sf = static_cast<float>(ctx->dpi) / 96.0f;

            for (int i = 0; i < count; ++i) {
                RECT irc{};
                if (!Header_GetItemRect(hwnd, i, &irc) || irc.right <= irc.left) continue;

                wchar_t textBuf[128]{};
                HDITEMW hi{};
                hi.mask = HDI_TEXT | HDI_FORMAT;
                hi.pszText = textBuf;
                hi.cchTextMax = 128;
                Header_GetItem(hwnd, i, &hi);

                bool rightAlign = (hi.fmt & HDF_JUSTIFYMASK) == HDF_RIGHT;
                bool centerAlign = (hi.fmt & HDF_JUSTIFYMASK) == HDF_CENTER;
                bool sortUp = (hi.fmt & HDF_SORTUP) != 0;
                bool sortDown = (hi.fmt & HDF_SORTDOWN) != 0;

                int itemW = irc.right - irc.left;
                int padX = std::min(MulDiv(10, static_cast<int>(ctx->dpi), 96), std::max(2, itemW / 8));
                RECT tr{ irc.left + padX, irc.top, irc.right - padX, irc.bottom - 1 };
                if (sortUp || sortDown) {
                    {
                        Gdiplus::Graphics g(memDc);
                        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
                        float sz = 8.5f * sf;
                        float ix = static_cast<float>(tr.right) - sz;
                        float iy = static_cast<float>(tr.top) + (static_cast<float>(tr.bottom - tr.top) - sz) * 0.5f;
                        const auto& acc = ThemeManager::Accent();
                        Gdiplus::Pen sp(ToGpColor(acc.base), 1.5f * sf);
                        sp.SetStartCap(Gdiplus::LineCapRound);
                        sp.SetEndCap(Gdiplus::LineCapRound);
                        if (sortUp) {
                            Gdiplus::PointF pts[3] = { { ix, iy + sz * 0.65f }, { ix + sz * 0.5f, iy + sz * 0.25f }, { ix + sz, iy + sz * 0.65f } };
                            g.DrawLines(&sp, pts, 3);
                        } else {
                            Gdiplus::PointF pts[3] = { { ix, iy + sz * 0.30f }, { ix + sz * 0.5f, iy + sz * 0.72f }, { ix + sz, iy + sz * 0.30f } };
                            g.DrawLines(&sp, pts, 3);
                        }
                    }
                    tr.right -= MulDiv(13, static_cast<int>(ctx->dpi), 96);
                }

                if (tr.right > tr.left) {
                    UINT align = rightAlign ? DT_RIGHT : (centerAlign ? DT_CENTER : DT_LEFT);
                    UINT fmt = align | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX;
                    DrawTextW(memDc, textBuf, -1, &tr, fmt);
                }
            }

            SelectObject(memDc, oldFont);
            BitBlt(hdc, 0, 0, w, h, memDc, 0, 0, SRCCOPY);
            SelectObject(memDc, oldBmp);
            DeleteObject(bmp);
            DeleteDC(memDc);
        }
        EndPaint(hwnd, &ps);
        return 0;
    }

    if (msg == WM_NCDESTROY) {
        if (ctx) {
            HideHeaderTooltip(hwnd, ctx);
            if (ctx->tipHwnd && IsWindow(ctx->tipHwnd)) {
                DestroyWindow(ctx->tipHwnd);
            }
            delete ctx;
        }
        RemoveWindowSubclass(hwnd, ModernHeaderSubclassProc, 1);
    }

    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

} // namespace

void InstallModernButtonSubclass(HWND btn) {
    if (!btn) return;
    DWORD_PTR existing = 0;
    if (GetWindowSubclass(btn, ModernButtonSubclassProc, kModernButtonSubclassId, &existing)) return;
    auto* st = new ModernButtonState{};
    SetWindowSubclass(btn, ModernButtonSubclassProc, kModernButtonSubclassId, reinterpret_cast<DWORD_PTR>(st));
}

bool IsModernButtonHovered(HWND btn) {
    if (!btn || !IsWindowEnabled(btn)) return false;
    DWORD_PTR refData = 0;
    if (GetWindowSubclass(btn, ModernButtonSubclassProc, kModernButtonSubclassId, &refData) && refData) {
        return reinterpret_cast<ModernButtonState*>(refData)->hovered;
    }
    return false;
}

void DrawModernButtonGdiPlus(
    const DRAWITEMSTRUCT* dis,
    ModernButtonKind kind,
    VectorIconId icon,
    HFONT font,
    COLORREF parentBg,
    UINT dpi) {
    if (!dis) return;
    RECT rc = dis->rcItem;
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) return;

    const auto& th = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();

    HDC targetDc = dis->hDC;
    HDC hdc = CreateCompatibleDC(targetDc);
    HBITMAP bmp = CreateCompatibleBitmap(targetDc, w, h);
    HGDIOBJ oldBmp = SelectObject(hdc, bmp);
    RECT localRc{ 0, 0, w, h };

    HBRUSH bgBr = CreateSolidBrush(parentBg);
    FillRect(hdc, &localRc, bgBr);
    DeleteObject(bgBr);

    bool pressed  = (dis->itemState & ODS_SELECTED) != 0;
    bool disabled = (dis->itemState & ODS_DISABLED) != 0;
    bool hovered  = !disabled && IsModernButtonHovered(dis->hwndItem);

    COLORREF fill = th.bgSurface;
    COLORREF border = th.borderStrong;
    COLORREF fg = th.textPrimary;

    if (kind == ModernButtonKind::Primary) {
        fill   = disabled ? acc.disabled : (pressed ? acc.pressed : (hovered ? acc.hover : acc.base));
        border = fill;
        fg     = RGB(255, 255, 255);
    } else if (kind == ModernButtonKind::Danger) {
        fill   = disabled ? th.bgMuted : (pressed ? th.bgPressed : (hovered ? th.bgHover : th.bgSurface));
        border = disabled ? th.borderSubtle : th.dangerBorder;
        fg     = disabled ? th.textMuted : th.dangerFg;
    } else if (kind == ModernButtonKind::Ghost) {
        fill   = pressed ? th.bgPressed : (hovered ? th.bgHover : parentBg);
        border = (pressed || hovered) ? th.borderSubtle : parentBg;
        fg     = disabled ? th.textMuted : th.textSecondary;
    } else {
        COLORREF secBorder = th.isDark ? th.borderStrong : RGB(198, 204, 212);
        COLORREF secHoverBorder = th.isDark ? RGB(88, 104, 128) : RGB(172, 180, 192);
        COLORREF secHoverFill = th.isDark ? th.bgHover : RGB(246, 248, 251);
        fill   = disabled ? th.bgMuted : (pressed ? th.bgPressed : (hovered ? secHoverFill : th.bgSurface));
        border = disabled ? th.borderSubtle : (hovered || pressed ? secHoverBorder : secBorder);
        fg     = disabled ? th.textMuted : th.textPrimary;
    }

    float sf = static_cast<float>(dpi) / 96.0f;
    wchar_t buf[128]{};
    int len = GetWindowTextW(dis->hwndItem, buf, 128);

    // 含文字的胶囊按钮统一采用纯文字居中排版，不绘制文字前置图标；仅纯图标按钮绘制居中矢量图标
    bool drawIconOnly = (len == 0 && icon != VectorIconId::None);
    float iconSz = 14.5f * sf;
    float iconX  = (static_cast<float>(w) - iconSz) * 0.5f;
    float iconY  = (static_cast<float>(h) - iconSz) * 0.5f;

    {
        Gdiplus::Graphics g(hdc);
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);

        RECT btnRc{ 0, 0, w, h };
        DrawRoundRectAA(g, btnRc, 6.0f * sf, ToGpColor(fill), ToGpColor(border), kind == ModernButtonKind::Primary ? 0.0f : 1.0f);

        if (drawIconOnly) {
            DrawVectorIcon(g, icon, iconX, iconY, iconSz, fg, 1.65f * sf);
        }
    }

    if (len > 0) {
        HGDIOBJ oldFont = SelectObject(hdc, font);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, fg);
        int textPadX = MulDiv(8, static_cast<int>(dpi), 96);
        RECT txtRc{ textPadX, 0, std::max<LONG>(textPadX, w - textPadX), h };
        DrawTextW(hdc, buf, len, &txtRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        SelectObject(hdc, oldFont);
    }

    BitBlt(targetDc, rc.left, rc.top, w, h, hdc, 0, 0, SRCCOPY);
    SelectObject(hdc, oldBmp);
    DeleteObject(bmp);
    DeleteDC(hdc);
}

void InstallModernListHeader(HWND lv, HFONT headerFont, UINT dpi) {
    HWND hdr = ListView_GetHeader(lv);
    if (!hdr) return;
    DWORD_PTR existing = 0;
    if (GetWindowSubclass(hdr, ModernHeaderSubclassProc, 1, &existing) && existing) {
        auto* ctx = reinterpret_cast<ModernHeaderContext*>(existing);
        ctx->font = headerFont;
        ctx->dpi = dpi;
        ApplyHeaderTooltipTheme(ctx);
        InvalidateRect(hdr, nullptr, FALSE);
        return;
    }
    auto* ctx = new ModernHeaderContext{};
    ctx->font = headerFont;
    ctx->dpi = dpi;
    SetWindowSubclass(hdr, ModernHeaderSubclassProc, 1, reinterpret_cast<DWORD_PTR>(ctx));
}

void UpdateModernListHeader(HWND lv, HFONT headerFont, UINT dpi) {
    HWND hdr = ListView_GetHeader(lv);
    if (!hdr) return;
    DWORD_PTR refData = 0;
    if (GetWindowSubclass(hdr, ModernHeaderSubclassProc, 1, &refData) && refData) {
        auto* ctx = reinterpret_cast<ModernHeaderContext*>(refData);
        ctx->font = headerFont;
        ctx->dpi = dpi;
        ApplyHeaderTooltipTheme(ctx);
        InvalidateRect(hdr, nullptr, FALSE);
    }
}

std::wstring FormatSharePercentW(double pct) {
    wchar_t buf[32];
    std::swprintf(buf, 32, L"%.1f%%", pct);
    return buf;
}

} // namespace tl
