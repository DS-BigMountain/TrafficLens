#pragma once

#include "Theme.h"
#include "../services/TelemetryCoordinator.h"
#include <commctrl.h>
#include <algorithm>
#include <cmath>
#include <vector>

namespace tl {

enum class VectorIconId {
    None = 0,
    Logo,
    Overview,
    Audit,
    Watchlist,
    Settings,
    Refresh,
    Export,
    DownArrow,
    UpArrow,
    Globe,
    Direct,
    Layers,
    Activity,
    Search,
    ChevronLeft,
    ChevronRight,
    ChevronDown,
    Plus,
    Edit,
    Trash,
    Plug,
    Database,
    Appearance,
    Shield,
    Close,
    AppDefault,
    Calendar,
    Folder,
    Check
};

inline void AddRoundRectPath(Gdiplus::GraphicsPath& path, float x, float y, float w, float h, float r) {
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

inline void DrawRoundRectAA(
    Gdiplus::Graphics& g,
    const RECT& rc,
    float radius,
    Gdiplus::Color fill,
    Gdiplus::Color border,
    float borderWidth = 1.0f) {
    float x = static_cast<float>(rc.left) + 0.5f;
    float y = static_cast<float>(rc.top) + 0.5f;
    float w = static_cast<float>(rc.right - rc.left) - 1.0f;
    float h = static_cast<float>(rc.bottom - rc.top) - 1.0f;
    if (w <= 1.0f || h <= 1.0f) return;

    Gdiplus::GraphicsPath path;
    AddRoundRectPath(path, x, y, w, h, radius);
    if (fill.GetAlpha() > 0) {
        Gdiplus::SolidBrush br(fill);
        g.FillPath(&br, &path);
    }
    if (borderWidth > 0.0f && border.GetAlpha() > 0) {
        Gdiplus::Pen pen(border, borderWidth);
        pen.SetAlignment(Gdiplus::PenAlignmentInset);
        g.DrawPath(&pen, &path);
    }
}

inline void DrawElevatedCard(
    Gdiplus::Graphics& g,
    const RECT& rc,
    float radius,
    COLORREF fillColor = ThemePalette::BgSurface,
    COLORREF borderColor = ThemePalette::BorderSubtle,
    float borderWidth = 1.0f) {
    // 极克制中性微阴影，贴合 Windows 11 Fluent 原生卡片层次
    RECT sh1{ rc.left, rc.top + 1, rc.right, rc.bottom + 2 };
    DrawRoundRectAA(g, sh1, radius + 0.5f, Gdiplus::Color(9, 0, 0, 0), Gdiplus::Color(0, 0, 0, 0), 0.0f);
    DrawRoundRectAA(g, rc, radius, ToGpColor(fillColor), ToGpColor(borderColor), borderWidth);
}

inline void DrawVectorIcon(
    Gdiplus::Graphics& g,
    VectorIconId icon,
    float x,
    float y,
    float size,
    COLORREF color,
    float strokeWidth = 1.6f) {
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
            // TrafficLens 现代极简单色光学透镜徽标（深炭黑圆角底 + 纯白镜头轮廓）
            Gdiplus::GraphicsPath bgPath;
            AddRoundRectPath(bgPath, x, y, size, size, size * 0.24f);
            Gdiplus::SolidBrush bgBr(ToGpColor(ThemePalette::InkStrong));
            g.FillPath(&bgBr, &bgPath);

            Gdiplus::Pen wp(Gdiplus::Color(255, 255, 255, 255), std::max(1.6f, size * 0.085f));
            wp.SetStartCap(Gdiplus::LineCapRound);
            wp.SetEndCap(Gdiplus::LineCapRound);
            float lcx = x + size * 0.46f;
            float lcy = y + size * 0.46f;
            float r1 = size * 0.23f;
            g.DrawEllipse(&wp, lcx - r1, lcy - r1, r1 * 2.0f, r1 * 2.0f);
            g.DrawLine(&wp, lcx + r1 * 0.72f, lcy + r1 * 0.72f, x + size * 0.78f, y + size * 0.78f);
            break;
        }
        case VectorIconId::Overview: {
            float gap = size * 0.12f;
            float cell = (size - gap * 3.0f) * 0.5f;
            float r = cell * 0.28f;
            Gdiplus::GraphicsPath p1, p2, p3, p4;
            AddRoundRectPath(p1, x + gap, y + gap, cell, cell, r);
            AddRoundRectPath(p2, x + gap * 2.0f + cell, y + gap, cell, cell, r);
            AddRoundRectPath(p3, x + gap, y + gap * 2.0f + cell, cell, cell, r);
            AddRoundRectPath(p4, x + gap * 2.0f + cell, y + gap * 2.0f + cell, cell, cell, r);
            g.DrawPath(&pen, &p1);
            g.DrawPath(&pen, &p2);
            g.DrawPath(&pen, &p3);
            g.DrawPath(&pen, &p4);
            break;
        }
        case VectorIconId::Audit: {
            g.DrawLine(&pen, x + size * 0.22f, y + size * 0.82f, x + size * 0.22f, y + size * 0.46f);
            g.DrawLine(&pen, x + size * 0.50f, y + size * 0.82f, x + size * 0.50f, y + size * 0.18f);
            g.DrawLine(&pen, x + size * 0.78f, y + size * 0.82f, x + size * 0.78f, y + size * 0.34f);
            break;
        }
        case VectorIconId::Watchlist: {
            float r = size * 0.36f;
            g.DrawEllipse(&pen, cx - r, cy - r, r * 2.0f, r * 2.0f);
            float r2 = size * 0.14f;
            g.FillEllipse(&br, cx - r2, cy - r2, r2 * 2.0f, r2 * 2.0f);
            g.DrawLine(&pen, cx, y + size * 0.06f, cx, y + size * 0.22f);
            g.DrawLine(&pen, cx, y + size * 0.78f, cx, y + size * 0.94f);
            g.DrawLine(&pen, x + size * 0.06f, cy, x + size * 0.22f, cy);
            g.DrawLine(&pen, x + size * 0.78f, cy, x + size * 0.94f, cy);
            break;
        }
        case VectorIconId::Settings: {
            // 三段式滑块调节图标（现代极简设置意象）
            float y1 = y + size * 0.24f;
            float y2 = y + size * 0.50f;
            float y3 = y + size * 0.76f;
            g.DrawLine(&pen, x + size * 0.12f, y1, x + size * 0.88f, y1);
            g.DrawLine(&pen, x + size * 0.12f, y2, x + size * 0.88f, y2);
            g.DrawLine(&pen, x + size * 0.12f, y3, x + size * 0.88f, y3);
            float kr = size * 0.11f;
            Gdiplus::SolidBrush wbr(Gdiplus::Color(255, 255, 255, 255));
            auto drawKnob = [&](float kx, float ky) {
                g.FillEllipse(&wbr, kx - kr, ky - kr, kr * 2.0f, kr * 2.0f);
                g.DrawEllipse(&pen, kx - kr, ky - kr, kr * 2.0f, kr * 2.0f);
            };
            drawKnob(x + size * 0.34f, y1);
            drawKnob(x + size * 0.68f, y2);
            drawKnob(x + size * 0.42f, y3);
            break;
        }
        case VectorIconId::Refresh: {
            float m = size * 0.16f;
            g.DrawArc(&pen, x + m, y + m, size - m * 2.0f, size - m * 2.0f, -50.0f, 295.0f);
            float ax = x + size * 0.78f;
            float ay = y + size * 0.24f;
            g.DrawLine(&pen, ax, ay, ax - size * 0.18f, ay + size * 0.02f);
            g.DrawLine(&pen, ax, ay, ax - size * 0.02f, ay + size * 0.18f);
            break;
        }
        case VectorIconId::Export: {
            g.DrawLine(&pen, cx, y + size * 0.16f, cx, y + size * 0.64f);
            g.DrawLine(&pen, cx - size * 0.20f, y + size * 0.44f, cx, y + size * 0.64f);
            g.DrawLine(&pen, cx + size * 0.20f, y + size * 0.44f, cx, y + size * 0.64f);
            Gdiplus::PointF tray[4] = {
                { x + size * 0.16f, y + size * 0.66f },
                { x + size * 0.16f, y + size * 0.84f },
                { x + size * 0.84f, y + size * 0.84f },
                { x + size * 0.84f, y + size * 0.66f }
            };
            g.DrawLines(&pen, tray, 4);
            break;
        }
        case VectorIconId::DownArrow: {
            g.DrawLine(&pen, cx, y + size * 0.16f, cx, y + size * 0.80f);
            g.DrawLine(&pen, cx - size * 0.26f, y + size * 0.54f, cx, y + size * 0.80f);
            g.DrawLine(&pen, cx + size * 0.26f, y + size * 0.54f, cx, y + size * 0.80f);
            break;
        }
        case VectorIconId::UpArrow: {
            g.DrawLine(&pen, cx, y + size * 0.84f, cx, y + size * 0.20f);
            g.DrawLine(&pen, cx - size * 0.26f, y + size * 0.46f, cx, y + size * 0.20f);
            g.DrawLine(&pen, cx + size * 0.26f, y + size * 0.46f, cx, y + size * 0.20f);
            break;
        }
        case VectorIconId::Globe: {
            float r = size * 0.38f;
            g.DrawEllipse(&pen, cx - r, cy - r, r * 2.0f, r * 2.0f);
            g.DrawEllipse(&pen, cx - r * 0.45f, cy - r, r * 0.90f, r * 2.0f);
            g.DrawLine(&pen, cx - r, cy, cx + r, cy);
            break;
        }
        case VectorIconId::Direct: {
            g.DrawLine(&pen, x + size * 0.16f, cy, x + size * 0.82f, cy);
            g.DrawLine(&pen, x + size * 0.54f, cy - size * 0.26f, x + size * 0.82f, cy);
            g.DrawLine(&pen, x + size * 0.54f, cy + size * 0.26f, x + size * 0.82f, cy);
            break;
        }
        case VectorIconId::Layers: {
            Gdiplus::PointF top[5] = {
                { cx, y + size * 0.14f }, { x + size * 0.86f, y + size * 0.36f },
                { cx, y + size * 0.56f }, { x + size * 0.14f, y + size * 0.36f },
                { cx, y + size * 0.14f }
            };
            g.DrawLines(&pen, top, 5);
            Gdiplus::PointF mid[3] = {
                { x + size * 0.16f, y + size * 0.58f }, { cx, y + size * 0.74f }, { x + size * 0.84f, y + size * 0.58f }
            };
            g.DrawLines(&pen, mid, 3);
            Gdiplus::PointF bot[3] = {
                { x + size * 0.16f, y + size * 0.74f }, { cx, y + size * 0.90f }, { x + size * 0.84f, y + size * 0.74f }
            };
            g.DrawLines(&pen, bot, 3);
            break;
        }
        case VectorIconId::Activity: {
            Gdiplus::PointF pts[6] = {
                { x + size * 0.08f, cy },
                { x + size * 0.28f, cy },
                { x + size * 0.42f, y + size * 0.18f },
                { x + size * 0.58f, y + size * 0.82f },
                { x + size * 0.72f, cy },
                { x + size * 0.92f, cy }
            };
            g.DrawLines(&pen, pts, 6);
            break;
        }
        case VectorIconId::Search: {
            float r = size * 0.29f;
            float scx = x + size * 0.43f;
            float scy = y + size * 0.43f;
            g.DrawEllipse(&pen, scx - r, scy - r, r * 2.0f, r * 2.0f);
            g.DrawLine(&pen, scx + r * 0.72f, scy + r * 0.72f, x + size * 0.86f, y + size * 0.86f);
            break;
        }
        case VectorIconId::ChevronLeft: {
            Gdiplus::PointF pts[3] = {
                { x + size * 0.64f, y + size * 0.22f },
                { x + size * 0.34f, cy },
                { x + size * 0.64f, y + size * 0.78f }
            };
            g.DrawLines(&pen, pts, 3);
            break;
        }
        case VectorIconId::ChevronRight: {
            Gdiplus::PointF pts[3] = {
                { x + size * 0.36f, y + size * 0.22f },
                { x + size * 0.66f, cy },
                { x + size * 0.36f, y + size * 0.78f }
            };
            g.DrawLines(&pen, pts, 3);
            break;
        }
        case VectorIconId::ChevronDown: {
            Gdiplus::PointF pts[3] = {
                { x + size * 0.22f, y + size * 0.36f },
                { cx, y + size * 0.66f },
                { x + size * 0.78f, y + size * 0.36f }
            };
            g.DrawLines(&pen, pts, 3);
            break;
        }
        case VectorIconId::Plus: {
            g.DrawLine(&pen, cx, y + size * 0.20f, cx, y + size * 0.80f);
            g.DrawLine(&pen, x + size * 0.20f, cy, x + size * 0.80f, cy);
            break;
        }
        case VectorIconId::Edit: {
            Gdiplus::PointF p[3] = {
                { x + size * 0.22f, y + size * 0.78f },
                { x + size * 0.72f, y + size * 0.28f },
                { x + size * 0.82f, y + size * 0.38f }
            };
            g.DrawLine(&pen, p[0], p[1]);
            g.DrawLine(&pen, x + size * 0.16f, y + size * 0.84f, x + size * 0.42f, y + size * 0.84f);
            break;
        }
        case VectorIconId::Trash: {
            g.DrawLine(&pen, x + size * 0.18f, y + size * 0.26f, x + size * 0.82f, y + size * 0.26f);
            g.DrawLine(&pen, x + size * 0.38f, y + size * 0.14f, x + size * 0.62f, y + size * 0.14f);
            Gdiplus::GraphicsPath body;
            AddRoundRectPath(body, x + size * 0.26f, y + size * 0.26f, size * 0.48f, size * 0.58f, size * 0.08f);
            g.DrawPath(&pen, &body);
            break;
        }
        case VectorIconId::Plug: {
            g.DrawLine(&pen, x + size * 0.34f, y + size * 0.14f, x + size * 0.34f, y + size * 0.36f);
            g.DrawLine(&pen, x + size * 0.66f, y + size * 0.14f, x + size * 0.66f, y + size * 0.36f);
            Gdiplus::GraphicsPath body;
            AddRoundRectPath(body, x + size * 0.22f, y + size * 0.36f, size * 0.56f, size * 0.32f, size * 0.12f);
            g.DrawPath(&pen, &body);
            g.DrawLine(&pen, cx, y + size * 0.68f, cx, y + size * 0.88f);
            break;
        }
        case VectorIconId::Database: {
            g.DrawEllipse(&pen, x + size * 0.18f, y + size * 0.14f, size * 0.64f, size * 0.22f);
            g.DrawLine(&pen, x + size * 0.18f, y + size * 0.25f, x + size * 0.18f, y + size * 0.75f);
            g.DrawLine(&pen, x + size * 0.82f, y + size * 0.25f, x + size * 0.82f, y + size * 0.75f);
            g.DrawArc(&pen, x + size * 0.18f, y + size * 0.42f, size * 0.64f, size * 0.22f, 0.0f, 180.0f);
            g.DrawArc(&pen, x + size * 0.18f, y + size * 0.64f, size * 0.64f, size * 0.22f, 0.0f, 180.0f);
            break;
        }
        case VectorIconId::Appearance: {
            Gdiplus::GraphicsPath p;
            AddRoundRectPath(p, x + size * 0.14f, y + size * 0.18f, size * 0.72f, size * 0.64f, size * 0.12f);
            g.DrawPath(&pen, &p);
            g.DrawLine(&pen, x + size * 0.14f, y + size * 0.38f, x + size * 0.86f, y + size * 0.38f);
            break;
        }
        case VectorIconId::Shield: {
            Gdiplus::PointF pts[5] = {
                { cx, y + size * 0.12f },
                { x + size * 0.82f, y + size * 0.26f },
                { x + size * 0.74f, y + size * 0.68f },
                { cx, y + size * 0.88f },
                { x + size * 0.26f, y + size * 0.68f }
            };
            Gdiplus::GraphicsPath sp;
            sp.AddLines(pts, 5);
            sp.AddLine(pts[4], Gdiplus::PointF(x + size * 0.18f, y + size * 0.26f));
            sp.CloseFigure();
            g.DrawPath(&pen, &sp);
            break;
        }
        case VectorIconId::Close: {
            g.DrawLine(&pen, x + size * 0.24f, y + size * 0.24f, x + size * 0.76f, y + size * 0.76f);
            g.DrawLine(&pen, x + size * 0.76f, y + size * 0.24f, x + size * 0.24f, y + size * 0.76f);
            break;
        }
        case VectorIconId::AppDefault: {
            // 默认无图标进程矢量徽标（柔和圆角底 + 极简应用窗口轮廓）
            Gdiplus::GraphicsPath bg;
            AddRoundRectPath(bg, x, y, size, size, size * 0.24f);
            Gdiplus::SolidBrush fillBr(ToGpColor(ThemePalette::BgDockTrack));
            g.FillPath(&fillBr, &bg);
            Gdiplus::Pen borderPen(ToGpColor(ThemePalette::BorderStrong), std::max(1.0f, strokeWidth * 0.72f));
            g.DrawPath(&borderPen, &bg);
            float pad = size * 0.23f;
            g.DrawLine(&pen, x + pad, y + size * 0.37f, x + size - pad, y + size * 0.37f);
            g.DrawLine(&pen, x + pad, y + size * 0.62f, x + size * 0.64f, y + size * 0.62f);
            break;
        }
        case VectorIconId::Calendar: {
            Gdiplus::GraphicsPath body;
            AddRoundRectPath(body, x + size * 0.14f, y + size * 0.22f, size * 0.72f, size * 0.64f, size * 0.12f);
            g.DrawPath(&pen, &body);
            g.DrawLine(&pen, x + size * 0.14f, y + size * 0.42f, x + size * 0.86f, y + size * 0.42f);
            g.DrawLine(&pen, x + size * 0.34f, y + size * 0.12f, x + size * 0.34f, y + size * 0.28f);
            g.DrawLine(&pen, x + size * 0.66f, y + size * 0.12f, x + size * 0.66f, y + size * 0.28f);
            break;
        }
        case VectorIconId::Folder: {
            Gdiplus::GraphicsPath fp;
            Gdiplus::PointF pts[6] = {
                { x + size * 0.14f, y + size * 0.22f },
                { x + size * 0.42f, y + size * 0.22f },
                { x + size * 0.52f, y + size * 0.34f },
                { x + size * 0.86f, y + size * 0.34f },
                { x + size * 0.86f, y + size * 0.80f },
                { x + size * 0.14f, y + size * 0.80f }
            };
            fp.AddLines(pts, 6);
            fp.CloseFigure();
            g.DrawPath(&pen, &fp);
            break;
        }
        case VectorIconId::Check: {
            Gdiplus::PointF pts[3] = {
                { x + size * 0.20f, y + size * 0.52f },
                { x + size * 0.42f, y + size * 0.74f },
                { x + size * 0.80f, y + size * 0.28f }
            };
            g.DrawLines(&pen, pts, 3);
            break;
        }
        default: break;
    }
}

inline void DrawFluentCheckboxAA(Gdiplus::Graphics& g, float x, float y, float size, bool checked) {
    Gdiplus::GraphicsPath box;
    AddRoundRectPath(box, x, y, size, size, size * 0.22f);
    if (checked) {
        Gdiplus::SolidBrush fill(ToGpColor(GetSystemAccent().base));
        g.FillPath(&fill, &box);
        Gdiplus::Pen checkPen(Gdiplus::Color(255, 255, 255, 255), std::max(1.6f, size * 0.115f));
        checkPen.SetStartCap(Gdiplus::LineCapRound);
        checkPen.SetEndCap(Gdiplus::LineCapRound);
        checkPen.SetLineJoin(Gdiplus::LineJoinRound);
        Gdiplus::PointF pts[3] = {
            { x + size * 0.24f, y + size * 0.52f },
            { x + size * 0.43f, y + size * 0.71f },
            { x + size * 0.76f, y + size * 0.32f }
        };
        g.DrawLines(&checkPen, pts, 3);
    } else {
        Gdiplus::SolidBrush fill(ToGpColor(ThemePalette::BgSurface));
        g.FillPath(&fill, &box);
        Gdiplus::Pen border(ToGpColor(ThemePalette::BorderStrong), 1.2f);
        g.DrawPath(&border, &box);
    }
}

inline void DrawFluentToggleAA(Gdiplus::Graphics& g, const RECT& rc, bool checked, bool hovered, UINT dpi) {
    float sf = static_cast<float>(dpi) / 96.0f;
    float w = static_cast<float>(rc.right - rc.left);
    float h = static_cast<float>(rc.bottom - rc.top);
    if (w < 16.0f || h < 10.0f) return;

    const auto& acc = GetSystemAccent();
    float radius = h * 0.5f;
    COLORREF trackFill = checked
        ? (hovered ? acc.hover : acc.base)
        : (hovered ? ThemePalette::BgPressed : ThemePalette::BgDockTrack);
    COLORREF trackBorder = checked ? trackFill : ThemePalette::BorderStrong;
    DrawRoundRectAA(g, rc, radius, ToGpColor(trackFill), ToGpColor(trackBorder), checked ? 0.0f : 1.0f);

    float pad = 3.0f * sf;
    float knobSz = std::max(6.0f, h - pad * 2.0f);
    float kx = checked ? (static_cast<float>(rc.right) - pad - knobSz) : (static_cast<float>(rc.left) + pad);
    float ky = static_cast<float>(rc.top) + (h - knobSz) * 0.5f;

    Gdiplus::SolidBrush shBr(Gdiplus::Color(24, 0, 0, 0));
    g.FillEllipse(&shBr, kx, ky + 1.0f * sf, knobSz, knobSz);
    Gdiplus::SolidBrush knobBr(Gdiplus::Color(255, 255, 255, 255));
    g.FillEllipse(&knobBr, kx, ky, knobSz, knobSz);
}

inline void DrawModernInputBoxAA(Gdiplus::Graphics& g, const RECT& rc, bool focused, bool disabled, UINT dpi) {
    float sf = static_cast<float>(dpi) / 96.0f;
    COLORREF fill = disabled ? ThemePalette::BgMuted : ThemePalette::BgSurface;
    COLORREF border = disabled
        ? ThemePalette::BorderSubtle
        : (focused ? GetSystemAccent().base : ThemePalette::BorderStrong);
    float bw = (focused && !disabled) ? 1.5f : 1.0f;
    DrawRoundRectAA(g, rc, 6.0f * sf, ToGpColor(fill), ToGpColor(border), bw);
}

inline void DrawSparklineChart(
    Gdiplus::Graphics& g,
    const RECT& rc,
    const std::vector<RateSample>& history,
    UINT dpi) {
    float x = static_cast<float>(rc.left);
    float y = static_cast<float>(rc.top);
    float w = static_cast<float>(rc.right - rc.left);
    float h = static_cast<float>(rc.bottom - rc.top);
    if (w < 20.0f || h < 16.0f) return;

    // 极简中性水平参考虚线
    Gdiplus::Pen gridPen(Gdiplus::Color(55, 160, 160, 160), 1.0f);
    gridPen.SetDashStyle(Gdiplus::DashStyleDash);
    g.DrawLine(&gridPen, x, y + h * 0.35f, x + w, y + h * 0.35f);
    g.DrawLine(&gridPen, x, y + h * 0.70f, x + w, y + h * 0.70f);

    Gdiplus::Pen basePen(Gdiplus::Color(90, 204, 204, 204), 1.0f);
    g.DrawLine(&basePen, x, y + h - 1.0f, x + w, y + h - 1.0f);

    constexpr size_t kSlots = 36;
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
    peak *= 1.15;

    auto drawSeries = [&](const std::vector<double>& vals, COLORREF col, BYTE fillTopAlpha, float strokeW) {
        std::vector<Gdiplus::PointF> pts(kSlots);
        float topPad = 4.0f;
        float botY = y + h - 2.0f;
        float usableH = std::max(4.0f, botY - (y + topPad));
        for (size_t i = 0; i < kSlots; ++i) {
            float px = x + (w * static_cast<float>(i)) / static_cast<float>(kSlots - 1);
            float norm = static_cast<float>(std::clamp(vals[i] / peak, 0.0, 1.0));
            float py = botY - norm * usableH;
            pts[i] = Gdiplus::PointF(px, py);
        }

        Gdiplus::GraphicsPath area;
        area.AddLine(x, botY, pts.front().X, pts.front().Y);
        area.AddCurve(pts.data(), static_cast<INT>(pts.size()), 0.30f);
        area.AddLine(pts.back().X, pts.back().Y, x + w, botY);
        area.CloseFigure();

        Gdiplus::LinearGradientBrush grad(
            Gdiplus::PointF(x, y),
            Gdiplus::PointF(x, botY),
            ToGpColor(col, fillTopAlpha),
            ToGpColor(col, 0));
        g.FillPath(&grad, &area);

        Gdiplus::Pen linePen(ToGpColor(col), strokeW);
        linePen.SetLineJoin(Gdiplus::LineJoinRound);
        linePen.SetStartCap(Gdiplus::LineCapRound);
        linePen.SetEndCap(Gdiplus::LineCapRound);
        g.DrawCurve(&linePen, pts.data(), static_cast<INT>(pts.size()), 0.30f);
    };

    float sf = static_cast<float>(dpi) / 96.0f;
    drawSeries(upVals,   ThemePalette::InkMedium, 18, 1.4f * sf);
    drawSeries(downVals, ThemePalette::InkStrong, 32, 1.7f * sf);
}

// 无闪烁自绘现代按钮子类化器（拦截 WM_ERASEBKGND，平滑追踪悬停态）
struct ModernButtonState {
    bool hovered = false;
    bool tracking = false;
};

constexpr UINT_PTR kModernButtonSubclassId = 2;

inline LRESULT CALLBACK ModernButtonSubclassProc(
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

inline void InstallModernButtonSubclass(HWND btn) {
    if (!btn) return;
    DWORD_PTR existing = 0;
    if (GetWindowSubclass(btn, ModernButtonSubclassProc, kModernButtonSubclassId, &existing)) return;
    auto* st = new ModernButtonState{};
    SetWindowSubclass(btn, ModernButtonSubclassProc, kModernButtonSubclassId, reinterpret_cast<DWORD_PTR>(st));
}

inline bool IsModernButtonHovered(HWND btn) {
    if (!btn || !IsWindowEnabled(btn)) return false;
    DWORD_PTR refData = 0;
    if (GetWindowSubclass(btn, ModernButtonSubclassProc, kModernButtonSubclassId, &refData) && refData) {
        return reinterpret_cast<ModernButtonState*>(refData)->hovered;
    }
    return false;
}

inline void DrawModernButtonGdiPlus(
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

    const auto& acc = GetSystemAccent();
    COLORREF fill = ThemePalette::BgSurface;
    COLORREF border = ThemePalette::BorderStrong;
    COLORREF fg = ThemePalette::TextPrimary;

    if (kind == ModernButtonKind::Primary) {
        fill   = disabled ? acc.disabled : (pressed ? acc.pressed : (hovered ? acc.hover : acc.base));
        border = fill;
        fg     = RGB(255, 255, 255);
    } else if (kind == ModernButtonKind::Danger) {
        fill   = disabled ? ThemePalette::BgMuted : (pressed ? ThemePalette::DangerHover : (hovered ? ThemePalette::DangerSoft : ThemePalette::BgSurface));
        border = disabled ? ThemePalette::BorderSubtle : ThemePalette::DangerBorder;
        fg     = disabled ? ThemePalette::TextMuted : ThemePalette::DangerFg;
    } else if (kind == ModernButtonKind::Ghost) {
        fill   = pressed ? ThemePalette::BgPressed : (hovered ? ThemePalette::BgHover : parentBg);
        border = (pressed || hovered) ? ThemePalette::BorderSubtle : parentBg;
        fg     = disabled ? ThemePalette::TextMuted : ThemePalette::TextSecondary;
    } else {
        fill   = disabled ? ThemePalette::BgMuted : (pressed ? ThemePalette::BgPressed : (hovered ? ThemePalette::BgHover : ThemePalette::BgSurface));
        border = disabled ? ThemePalette::BorderSubtle : ThemePalette::BorderStrong;
        fg     = disabled ? ThemePalette::TextMuted : ThemePalette::TextPrimary;
    }

    float sf = static_cast<float>(dpi) / 96.0f;
    wchar_t buf[128]{};
    int len = GetWindowTextW(dis->hwndItem, buf, 128);

    HGDIOBJ oldFont = SelectObject(hdc, font);
    SIZE txtSz{};
    if (len > 0) GetTextExtentPoint32W(hdc, buf, len, &txtSz);
    SelectObject(hdc, oldFont);

    float iconSz = (len > 0 ? 13.0f : 14.5f) * sf;
    float gap = 6.0f * sf;
    float totalW = (icon != VectorIconId::None ? iconSz : 0.0f) + ((icon != VectorIconId::None && len > 0) ? gap : 0.0f) + static_cast<float>(txtSz.cx);
    float startX = (static_cast<float>(w) - totalW) * 0.5f;
    float iconY  = (static_cast<float>(h) - iconSz) * 0.5f;

    // 独立作用域完成全部 GDI+ 矢量绘制，析构后再执行 GDI ClearType 文本绘制
    {
        Gdiplus::Graphics g(hdc);
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);

        RECT btnRc{ 0, 0, w, h - (kind == ModernButtonKind::Primary ? 1 : 0) };
        if (kind == ModernButtonKind::Primary && !disabled && !pressed) {
            RECT sh{ 0, 1, w, h };
            DrawRoundRectAA(g, sh, 6.0f * sf, Gdiplus::Color(16, 0, 0, 0), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        }
        DrawRoundRectAA(g, btnRc, 6.0f * sf, ToGpColor(fill), ToGpColor(border), kind == ModernButtonKind::Primary ? 0.0f : 1.0f);

        if (icon != VectorIconId::None) {
            DrawVectorIcon(g, icon, startX, iconY, iconSz, fg, (len > 0 ? 1.55f : 1.65f) * sf);
        }
    }

    if (len > 0) {
        oldFont = SelectObject(hdc, font);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, fg);
        if (icon != VectorIconId::None) {
            RECT txtRc{ static_cast<LONG>(std::round(startX + iconSz + gap)), 0, w - 4, h };
            DrawTextW(hdc, buf, len, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        } else {
            DrawTextW(hdc, buf, len, &localRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
        SelectObject(hdc, oldFont);
    }

    BitBlt(targetDc, rc.left, rc.top, w, h, hdc, 0, 0, SRCCOPY);
    SelectObject(hdc, oldBmp);
    DeleteObject(bmp);
    DeleteDC(hdc);
}

// 现代无竖线平铺 ListView 表头子类化器
struct ModernHeaderContext {
    HFONT font = nullptr;
    UINT dpi = 96;
};

inline LRESULT CALLBACK ModernHeaderSubclassProc(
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
            int hdrH = MulDiv(32, static_cast<int>(ctx->dpi), 96);
            hdl->pwpos->cy = hdrH;
            hdl->prc->top = hdrH;
        }
        return r;
    }

    if (msg == WM_ERASEBKGND) {
        return 1;
    }

    if (msg == WM_PAINT && ctx) {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc{};
        GetClientRect(hwnd, &rc);
        int w = rc.right - rc.left;
        int h = rc.bottom - rc.top;
        if (w > 0 && h > 0) {
            HDC memDc = CreateCompatibleDC(hdc);
            HBITMAP bmp = CreateCompatibleBitmap(hdc, w, h);
            HGDIOBJ oldBmp = SelectObject(memDc, bmp);

            HBRUSH bgBr = CreateSolidBrush(ThemePalette::BgSurfaceAlt);
            FillRect(memDc, &rc, bgBr);
            DeleteObject(bgBr);

            HPEN botPen = CreatePen(PS_SOLID, 1, ThemePalette::BorderSubtle);
            HGDIOBJ oldPen = SelectObject(memDc, botPen);
            MoveToEx(memDc, 0, h - 1, nullptr);
            LineTo(memDc, w, h - 1);
            SelectObject(memDc, oldPen);
            DeleteObject(botPen);

            int count = Header_GetItemCount(hwnd);
            HGDIOBJ oldFont = SelectObject(memDc, ctx->font);
            SetBkMode(memDc, TRANSPARENT);
            SetTextColor(memDc, ThemePalette::TextSecondary);
            float sf = static_cast<float>(ctx->dpi) / 96.0f;

            for (int i = 0; i < count; ++i) {
                RECT irc{};
                if (!Header_GetItemRect(hwnd, i, &irc)) continue;
                if (irc.right <= irc.left) continue;

                wchar_t textBuf[128]{};
                HDITEMW hi{};
                hi.mask = HDI_TEXT | HDI_FORMAT;
                hi.pszText = textBuf;
                hi.cchTextMax = 128;
                Header_GetItem(hwnd, i, &hi);

                bool rightAlign = (hi.fmt & HDF_JUSTIFYMASK) == HDF_RIGHT;
                bool sortUp = (hi.fmt & HDF_SORTUP) != 0;
                bool sortDown = (hi.fmt & HDF_SORTDOWN) != 0;

                int padX = MulDiv(10, static_cast<int>(ctx->dpi), 96);
                RECT tr{ irc.left + padX, irc.top, irc.right - padX, irc.bottom - 1 };
                if (sortUp || sortDown) {
                    {
                        Gdiplus::Graphics g(memDc);
                        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
                        float sz = 9.0f * sf;
                        float ix = static_cast<float>(tr.right) - sz;
                        float iy = static_cast<float>(tr.top) + (static_cast<float>(tr.bottom - tr.top) - sz) * 0.5f;
                        Gdiplus::Pen sp(ToGpColor(ThemePalette::TextPrimary), 1.5f * sf);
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
                    tr.right -= MulDiv(14, static_cast<int>(ctx->dpi), 96);
                }

                UINT fmt = (rightAlign ? DT_RIGHT : DT_LEFT) | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS;
                DrawTextW(memDc, textBuf, -1, &tr, fmt);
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

inline void InstallModernListHeader(HWND lv, HFONT headerFont, UINT dpi) {
    HWND hdr = ListView_GetHeader(lv);
    if (!hdr) return;
    auto* ctx = new ModernHeaderContext{ headerFont, dpi };
    SetWindowSubclass(hdr, ModernHeaderSubclassProc, 1, reinterpret_cast<DWORD_PTR>(ctx));
}

inline void UpdateModernListHeader(HWND lv, HFONT headerFont, UINT dpi) {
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

} // namespace tl
