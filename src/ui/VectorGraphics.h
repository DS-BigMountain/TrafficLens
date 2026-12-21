#pragma once

#include "ThemeManager.h"
#include <commctrl.h>
#include <string>

namespace tl {

enum class VectorIconId {
    None = 0,
    Logo,
    Overview,
    Audit,
    Live,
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
    Check,
    Pause,
    Play,
    Alert,
    Filter,
    Eye,
    Reset,
    Download,
    Upload,
    Terminal,
    Redirect
};

void AddRoundRectPath(Gdiplus::GraphicsPath& path, float x, float y, float w, float h, float r);

void DrawRoundRectAA(
    Gdiplus::Graphics& g,
    const RECT& rc,
    float radius,
    Gdiplus::Color fill,
    Gdiplus::Color border,
    float borderWidth = 1.0f);

void DrawElevatedCard(
    Gdiplus::Graphics& g,
    const RECT& rc,
    float radius);

void DrawVectorIcon(
    Gdiplus::Graphics& g,
    VectorIconId icon,
    float x,
    float y,
    float size,
    COLORREF color,
    float strokeWidth = 1.6f);

void DrawFluentToggleProgressAA(Gdiplus::Graphics& g, const RECT& rc, float progress01, bool hovered, bool disabled, UINT dpi);
void DrawFluentToggleAA(Gdiplus::Graphics& g, const RECT& rc, bool checked, bool hovered, UINT dpi);
void DrawFluentCheckboxAA(Gdiplus::Graphics& g, float x, float y, float size, bool checked);
void DrawModernInputBoxAA(Gdiplus::Graphics& g, const RECT& rc, bool focused, bool disabled, UINT dpi);

void DrawTrafficPillAA(HDC hdc, const RECT& cellRc, const std::string& type, HFONT badgeFont, UINT dpi);
void DrawUsageBarCellAA(HDC hdc, const RECT& cellRc, double ratio01, const std::wstring& bytesText, COLORREF cStart, COLORREF cEnd, HFONT textFont, UINT dpi);
void DrawSpeedBarCellAA(HDC hdc, const RECT& cellRc, double ratio01, COLORREF cStart, COLORREF cEnd, UINT dpi);
void DrawProcessCellWithIconAA(
    HDC hdc,
    const RECT& cellRc,
    HICON hIcon,
    const std::wstring& text,
    HFONT font,
    UINT dpi,
    bool isTreeParent,
    bool expanded,
    bool hasChildren);
void DrawTreeChildGuideAA(HDC hdc, const RECT& cellRc, bool isLastChild, UINT dpi);

void InstallModernButtonSubclass(HWND btn);
bool IsModernButtonHovered(HWND btn);
void DrawModernButtonGdiPlus(
    const DRAWITEMSTRUCT* dis,
    ModernButtonKind kind,
    VectorIconId icon,
    HFONT font,
    COLORREF parentBg,
    UINT dpi);

void InstallModernListHeader(HWND lv, HFONT headerFont, UINT dpi);
void UpdateModernListHeader(HWND lv, HFONT headerFont, UINT dpi);

std::wstring FormatSharePercentW(double pct);

} // namespace tl
