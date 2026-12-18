#pragma once

#include "../common/Types.h"
#include "Theme.h"
#include <windows.h>

namespace tl {

struct ThemeColors {
    bool isDark = false;

    COLORREF bgCanvas      = RGB(243, 243, 243);
    COLORREF bgSurface     = RGB(255, 255, 255);
    COLORREF bgSurfaceAlt  = RGB(249, 249, 249);
    COLORREF bgDockTrack   = RGB(235, 235, 235);
    COLORREF bgMuted       = RGB(240, 240, 240);
    COLORREF bgHover       = RGB(245, 245, 245);
    COLORREF bgPressed     = RGB(232, 232, 232);
    COLORREF bgRowAlt      = RGB(252, 252, 252);
    COLORREF bgChildRow    = RGB(248, 248, 248);
    COLORREF bgRowSelected = RGB(234, 241, 249);

    COLORREF borderSubtle  = RGB(229, 229, 229);
    COLORREF borderStrong  = RGB(204, 204, 204);
    COLORREF hairline      = RGB(240, 240, 240);

    COLORREF textPrimary   = RGB(26, 26, 26);
    COLORREF textBody      = RGB(64, 64, 64);
    COLORREF textSecondary = RGB(96, 96, 96);
    COLORREF textMuted     = RGB(138, 138, 138);

    COLORREF inkStrong     = RGB(38, 38, 38);
    COLORREF inkMedium     = RGB(115, 115, 115);
    COLORREF pillBg        = RGB(242, 242, 242);
    COLORREF pillStrongBg  = RGB(234, 234, 234);
    COLORREF pillBorder    = RGB(218, 218, 218);
    COLORREF pillFg        = RGB(51, 51, 51);

    COLORREF dangerFg      = RGB(196, 43, 28);
    COLORREF dangerSoft    = RGB(253, 244, 244);
    COLORREF dangerHover   = RGB(250, 232, 232);
    COLORREF dangerBorder  = RGB(230, 185, 180);

    COLORREF successFg     = RGB(15, 123, 15);
    COLORREF successSoft   = RGB(243, 249, 243);
    COLORREF successBorder = RGB(198, 224, 198);

    COLORREF warnFg        = RGB(157, 93, 0);
    COLORREF warnSoft      = RGB(255, 248, 235);
    COLORREF warnBorder    = RGB(240, 208, 148);

    // 流量分类语义色（时序堆叠图、徽标与进度条）
    COLORREF seriesProxy   = RGB(0, 103, 192);
    COLORREF seriesDirect  = RGB(16, 137, 102);
    COLORREF seriesSystem  = RGB(108, 117, 125);
    COLORREF seriesReject  = RGB(196, 43, 28);
};

class ThemeManager {
public:
    static void SetMode(ThemeMode mode);
    static ThemeMode Mode();
    static void RefreshSystemAppearance();

    static bool IsDark();
    static const ThemeColors& Colors();
    static const SystemAccent& Accent();

    static bool QueryWindowsAppsUseDarkTheme();
    static void ApplyWindowFrame(HWND hwnd, bool useSurfaceCaption = true);
    static void ApplyListViewTheme(HWND lv);
};

} // namespace tl
