#include "ThemeManager.h"
#include <commctrl.h>
#include <dwmapi.h>
#include <uxtheme.h>
#include <algorithm>

namespace tl {

namespace {

ThemeMode g_themeMode = ThemeMode::System;
bool g_isDark = false;
ThemeColors g_colors{};
SystemAccent g_accent{};
bool g_initialized = false;

// Windows 原生 Fluent 蓝强调体系：沉稳中性岩灰画布 + Windows 系统标准蓝（#0067C0 / #0078D4）+ 辅助青绿数据色
SystemAccent ComputeRestrainedAccent(bool dark) {
    SystemAccent out;
    if (!dark) {
        out.base     = ThemePalette::WinDefaultAccent; // #0067C0 Windows 11 系统标准强调蓝
        out.hover    = RGB(0, 92, 173);                // #005CAD
        out.pressed  = RGB(0, 78, 148);                // #004E94
        out.soft     = RGB(235, 243, 250);             // #EBF3FA 低饱和系统蓝选中底纹
        out.disabled = RGB(166, 197, 224);             // #A6C5E0
    } else {
        out.base     = RGB(0, 120, 212);               // #0078D4 Windows 经典深色主按钮蓝（高对比白字）
        out.hover    = RGB(26, 136, 220);              // #1A88DC
        out.pressed  = RGB(0, 103, 192);               // #0067C0
        out.soft     = RGB(20, 41, 61);                // #14293D 深色系统蓝选中底纹
        out.disabled = RGB(42, 74, 104);               // #2A4A68
    }
    return out;
}

ThemeColors BuildPalette(bool dark) {
    ThemeColors c;
    c.isDark = dark;
    if (!dark) {
        c.bgCanvas      = RGB(243, 245, 248); // #F3F5F8 冷岩灰画布
        c.bgSurface     = RGB(255, 255, 255); // #FFFFFF 卡片表面
        c.bgSurfaceAlt  = RGB(248, 250, 252); // #F8FAFC 表头与内嵌底色
        c.bgDockTrack   = RGB(235, 240, 245); // #EBF0F5 分段槽与进度轨道
        c.bgMuted       = RGB(241, 245, 249); // #F1F5F9
        c.bgHover       = RGB(241, 245, 249); // #F1F5F9
        c.bgPressed     = RGB(226, 232, 240); // #E2E8F0
        c.bgRowAlt      = RGB(250, 251, 253); // #FAFBFD
        c.bgChildRow    = RGB(247, 249, 252); // #F7F9FC
        c.bgRowSelected = RGB(235, 243, 250); // #EBF3FA Windows 系统蓝行选区

        c.borderSubtle  = RGB(226, 232, 240); // #E2E8F0
        c.borderStrong  = RGB(203, 213, 225); // #CBD5E1
        c.hairline      = RGB(238, 242, 246); // #EEF2F6

        c.textPrimary   = RGB(15, 23, 42);    // #0F172A Slate-900
        c.textBody      = RGB(51, 65, 85);    // #334155 Slate-700
        c.textSecondary = RGB(100, 116, 139); // #64748B Slate-500
        c.textMuted     = RGB(148, 163, 184); // #94A3B8 Slate-400

        c.inkStrong     = RGB(0, 103, 192);   // #0067C0 主强调色（进度条/指示条/关键读数）
        c.inkMedium     = RGB(13, 148, 136);  // 辅助青绿色（出站/直连/上行）
        c.pillBg        = RGB(241, 245, 249);
        c.pillStrongBg  = RGB(235, 243, 250);
        c.pillBorder    = RGB(213, 223, 236);
        c.pillFg        = RGB(51, 65, 85);

        // 克制语义状态色
        c.dangerFg      = RGB(220, 38, 38);   // #DC2626
        c.dangerSoft    = RGB(254, 242, 242); // #FEF2F2
        c.dangerHover   = RGB(254, 226, 226); // #FEE2E2
        c.dangerBorder  = RGB(248, 198, 198);

        c.successFg     = RGB(13, 148, 136);  // #0D9488
        c.successSoft   = RGB(236, 253, 248); // #ECFDF8
        c.successBorder = RGB(180, 234, 224);

        c.warnFg        = RGB(180, 83, 9);
        c.warnSoft      = RGB(255, 251, 235);
        c.warnBorder    = RGB(245, 214, 154);

        // 现代双色+中性灰数据可视化阶调（代理系统蓝 / 直连青绿 / 系统冷灰 / 拦截玫瑰红）
        c.seriesProxy   = RGB(0, 120, 212);   // #0078D4 Windows 系统蓝
        c.seriesDirect  = RGB(13, 148, 136);  // #0D9488
        c.seriesSystem  = RGB(148, 163, 184); // #94A3B8
        c.seriesReject  = RGB(225, 29, 72);   // #E11D48
    } else {
        c.bgCanvas      = RGB(12, 16, 23);    // #0C1017 深曜石岩灰
        c.bgSurface     = RGB(20, 25, 35);    // #141923 卡片表面
        c.bgSurfaceAlt  = RGB(26, 33, 48);    // #1A2130 表头与内嵌底色
        c.bgDockTrack   = RGB(16, 21, 31);    // #10151F 分段槽与进度轨道
        c.bgMuted       = RGB(29, 37, 53);    // #1D2535
        c.bgHover       = RGB(30, 39, 56);    // #1E2738
        c.bgPressed     = RGB(40, 51, 71);    // #283347
        c.bgRowAlt      = RGB(23, 29, 41);    // #171D29
        c.bgChildRow    = RGB(17, 22, 32);    // #111620
        c.bgRowSelected = RGB(22, 45, 68);    // #162D44 深色系统蓝行选区

        c.borderSubtle  = RGB(35, 44, 61);    // #232C3D
        c.borderStrong  = RGB(52, 65, 86);    // #344156
        c.hairline      = RGB(28, 36, 51);    // #1C2433

        c.textPrimary   = RGB(241, 245, 249); // #F1F5F9
        c.textBody      = RGB(203, 213, 225); // #CBD5E1
        c.textSecondary = RGB(139, 155, 178); // #8B9BB2
        c.textMuted     = RGB(94, 110, 133);  // #5E6E85

        c.inkStrong     = RGB(76, 166, 232);  // #4CA6E8
        c.inkMedium     = RGB(45, 212, 191);  // #2DD4BF
        c.pillBg        = RGB(28, 36, 51);
        c.pillStrongBg  = RGB(20, 41, 61);
        c.pillBorder    = RGB(48, 62, 86);
        c.pillFg        = RGB(214, 224, 238);

        c.dangerFg      = RGB(248, 113, 113); // #F87171
        c.dangerSoft    = RGB(48, 22, 28);
        c.dangerHover   = RGB(64, 28, 36);
        c.dangerBorder  = RGB(104, 46, 56);

        c.successFg     = RGB(45, 212, 191);  // #2DD4BF
        c.successSoft   = RGB(18, 45, 44);
        c.successBorder = RGB(36, 86, 82);

        c.warnFg        = RGB(245, 185, 88);
        c.warnSoft      = RGB(48, 38, 22);
        c.warnBorder    = RGB(92, 72, 38);

        c.seriesProxy   = RGB(58, 150, 221);  // #3A96DD Windows 深色蓝
        c.seriesDirect  = RGB(45, 212, 191);  // #2DD4BF
        c.seriesSystem  = RGB(88, 103, 126);  // #58677E
        c.seriesReject  = RGB(251, 113, 133); // #FB7185
    }
    return c;
}

void EnsureInit() {
    if (!g_initialized) {
        ThemeManager::RefreshSystemAppearance();
    }
}

} // namespace

bool ThemeManager::QueryWindowsAppsUseDarkTheme() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD val = 1;
    DWORD sz = sizeof(val);
    DWORD type = 0;
    bool dark = false;
    if (RegQueryValueExW(hKey, L"AppsUseLightTheme", nullptr, &type, reinterpret_cast<BYTE*>(&val), &sz) == ERROR_SUCCESS && type == REG_DWORD) {
        dark = (val == 0);
    }
    RegCloseKey(hKey);
    return dark;
}

void ThemeManager::SetMode(ThemeMode mode) {
    g_themeMode = mode;
    RefreshSystemAppearance();
}

ThemeMode ThemeManager::Mode() {
    return g_themeMode;
}

void ThemeManager::RefreshSystemAppearance() {
    if (g_themeMode == ThemeMode::Light) g_isDark = false;
    else if (g_themeMode == ThemeMode::Dark) g_isDark = true;
    else g_isDark = QueryWindowsAppsUseDarkTheme();

    g_accent = ComputeRestrainedAccent(g_isDark);
    g_colors = BuildPalette(g_isDark);
    g_initialized = true;
}

bool ThemeManager::IsDark() {
    EnsureInit();
    return g_isDark;
}

const ThemeColors& ThemeManager::Colors() {
    EnsureInit();
    return g_colors;
}

const SystemAccent& ThemeManager::Accent() {
    EnsureInit();
    return g_accent;
}

void ThemeManager::ApplyWindowFrame(HWND hwnd, bool useSurfaceCaption) {
    if (!hwnd) return;
    EnsureInit();
    BOOL darkMode = g_isDark ? TRUE : FALSE;
    DwmSetWindowAttribute(hwnd, 20, &darkMode, sizeof(darkMode));
    DWORD cornerPref = 2; // DWMWCP_ROUND
    DwmSetWindowAttribute(hwnd, 33, &cornerPref, sizeof(cornerPref));
    COLORREF borderColor = g_colors.borderSubtle;
    DwmSetWindowAttribute(hwnd, 34, &borderColor, sizeof(borderColor));
    COLORREF captionBg = useSurfaceCaption ? g_colors.bgSurface : g_colors.bgCanvas;
    DwmSetWindowAttribute(hwnd, 35, &captionBg, sizeof(captionBg));
    COLORREF textColor = g_colors.textPrimary;
    DwmSetWindowAttribute(hwnd, 36, &textColor, sizeof(textColor));
}

void ThemeManager::ApplyListViewTheme(HWND lv) {
    if (!lv) return;
    EnsureInit();
    ListView_SetBkColor(lv, g_colors.bgSurface);
    ListView_SetTextBkColor(lv, g_colors.bgSurface);
    ListView_SetTextColor(lv, g_colors.textPrimary);
    // 深色模式启用 DarkMode_Explorer 获得深色原生滚动条（空白区残影由 VirtualListView::FillEmptyAreaPostPaint 擦除）
    SetWindowTheme(lv, g_isDark ? L"DarkMode_Explorer" : L"", nullptr);
}

} // namespace tl
