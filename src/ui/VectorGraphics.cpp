#include "VectorGraphics.h"
#include "../common/Types.h"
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

    // 现代克制微染标签：低饱和底纹 + 细描边，无圆点堆砌
    COLORREF bg = acc.soft;
    COLORREF border = BlendRgb(acc.base, th.bgSurface, th.isDark ? 0.56 : 0.72);
    COLORREF fg = acc.base;
    if (type == "DIRECT") {
        bg = th.successSoft;
        border = th.successBorder;
        fg = th.successFg;
    } else if (type == "SYSTEM") {
        bg = th.bgSurfaceAlt;
        border = th.borderSubtle;
        fg = th.textSecondary;
    } else if (type == "REJECT" || type == "REJECT-DROP") {
        bg = th.dangerSoft;
        border = th.dangerBorder;
        fg = th.dangerFg;
    }

    std::wstring label = Utf8ToWide(type);
    HGDIOBJ oldFont = SelectObject(hdc, badgeFont);
    SIZE sz{};
    GetTextExtentPoint32W(hdc, label.c_str(), static_cast<int>(label.size()), &sz);
    SelectObject(hdc, oldFont);

    float sf = static_cast<float>(dpi) / 96.0f;
    int padX = MulDiv(7, static_cast<int>(dpi), 96);
    int pillW = sz.cx + padX * 2;
    int pillH = MulDiv(20, static_cast<int>(dpi), 96);
    int left = cellRc.left + MulDiv(6, static_cast<int>(dpi), 96);
    int top = cellRc.top + ((cellRc.bottom - cellRc.top) - pillH) / 2;
    RECT pillRc{ left, top, std::min<LONG>(left + pillW, cellRc.right - MulDiv(4, static_cast<int>(dpi), 96)), top + pillH };
    if (pillRc.right <= pillRc.left) return;

    {
        Gdiplus::Graphics g(hdc);
        g.SetClip(Gdiplus::Rect(cellRc.left, cellRc.top, cellRc.right - cellRc.left, cellRc.bottom - cellRc.top));
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        DrawRoundRectAA(g, pillRc, 4.0f * sf, ToGpColor(bg), ToGpColor(border), 1.0f);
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
    int padX = MulDiv(10, static_cast<int>(dpi), 96);
    int gap = MulDiv(10, static_cast<int>(dpi), 96);
    int barH = MulDiv(6, static_cast<int>(dpi), 96);
    int availW = cellRc.right - cellRc.left - padX * 2;
    if (availW <= 4) return;

    // 优先保证右侧数值区宽度充足（右对齐表格数字，永不因窄栏出现 "..." 截断）
    int textReserve = 0;
    if (!bytesText.empty()) {
        HGDIOBJ of = SelectObject(hdc, textFont);
        SIZE tsz{};
        GetTextExtentPoint32W(hdc, bytesText.c_str(), static_cast<int>(bytesText.size()), &tsz);
        SelectObject(hdc, of);
        textReserve = std::max<int>(MulDiv(76, static_cast<int>(dpi), 96), static_cast<int>(tsz.cx) + MulDiv(4, static_cast<int>(dpi), 96));
    }

    int barW = bytesText.empty() ? availW : (availW - textReserve - gap);
    if (barW > MulDiv(18, static_cast<int>(dpi), 96)) {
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

void DrawProcessCellWithIconAA(
    HDC hdc,
    const RECT& cellRc,
    HICON hIcon,
    const std::wstring& text,
    HFONT font,
    UINT dpi,
    bool isTreeParent,
    bool expanded,
    bool hasChildren) {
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
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, th.textPrimary);
        DrawTextW(hdc, text.c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        SelectObject(hdc, of);
    }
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

struct ModernHeaderContext {
    HFONT font = nullptr;
    UINT dpi = 96;
};

LRESULT CALLBACK ModernHeaderSubclassProc(
    HWND hwnd,
    UINT msg,
    WPARAM wParam,
    LPARAM lParam,
    UINT_PTR /*uIdSubclass*/,
    DWORD_PTR dwRefData) {
    auto* ctx = reinterpret_cast<ModernHeaderContext*>(dwRefData);

    if (msg == HDM_LAYOUT && ctx) {
        LRESULT r = DefSubclassProc(hwnd, msg, wParam, lParam);
        auto* hdl = reinterpret_cast<HDLAYOUT*>(lParam);
        if (hdl && hdl->pwpos && hdl->prc) {
            int hdrH = MulDiv(36, static_cast<int>(ctx->dpi), 96);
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
        delete ctx;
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
        fill   = disabled ? th.bgMuted : (pressed ? th.dangerHover : (hovered ? th.dangerSoft : th.bgSurface));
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
        DrawTextW(hdc, buf, len, &txtRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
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
    auto* ctx = new ModernHeaderContext{ headerFont, dpi };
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
        InvalidateRect(hdr, nullptr, FALSE);
    }
}

std::wstring FormatSharePercentW(double pct) {
    wchar_t buf[32];
    std::swprintf(buf, 32, L"%.1f%%", pct);
    return buf;
}

} // namespace tl
