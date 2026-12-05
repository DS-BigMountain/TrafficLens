#include "MainWindow.h"
#include "Dialogs.h"
#include "VectorIcons.h"
#include "../probes/EtwNetworkProbe.h"
#include "../probes/ProxyApiProbe.h"
#include "../probes/WatchRuleMatcher.h"
#include "../services/AutostartService.h"
#include "../services/Localization.h"
#include "../services/ProcessPathService.h"
#include "../../res/resource.h"
#include <commctrl.h>
#include <commdlg.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <uxtheme.h>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>

namespace tl {

namespace {

std::wstring GetEditTextW(HWND h) {
    int len = GetWindowTextLengthW(h);
    if (len <= 0) return {};
    std::wstring s(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(h, s.data(), len + 1);
    s.resize(static_cast<size_t>(len));
    return s;
}

void SetListColumns(HWND lv, const std::vector<std::tuple<std::wstring, int, int>>& cols) {
    HWND hdr = ListView_GetHeader(lv);
    int oldCount = hdr ? Header_GetItemCount(hdr) : 0;
    for (int i = oldCount - 1; i >= 0; --i) ListView_DeleteColumn(lv, i);

    for (size_t i = 0; i < cols.size(); ++i) {
        LVCOLUMNW c{};
        c.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT;
        c.fmt = std::get<2>(cols[i]);
        c.cx = std::get<1>(cols[i]);
        c.pszText = const_cast<LPWSTR>(std::get<0>(cols[i]).c_str());
        ListView_InsertColumn(lv, static_cast<int>(i), &c);
    }
}

void UpdateListColumnHeaders(HWND lv, const std::vector<std::wstring>& titles) {
    for (size_t i = 0; i < titles.size(); ++i) {
        LVCOLUMNW c{};
        c.mask = LVCF_TEXT;
        c.pszText = const_cast<LPWSTR>(titles[i].c_str());
        ListView_SetColumn(lv, static_cast<int>(i), &c);
    }
    if (HWND hdr = ListView_GetHeader(lv)) InvalidateRect(hdr, nullptr, FALSE);
}

void SetLvRow(HWND lv, int row, const std::vector<std::wstring>& cells) {
    if (cells.empty()) return;
    LVITEMW item{};
    item.mask = LVIF_TEXT;
    item.iItem = row;
    item.iSubItem = 0;
    item.pszText = const_cast<LPWSTR>(cells[0].c_str());
    ListView_InsertItem(lv, &item);
    for (size_t c = 1; c < cells.size(); ++c) {
        ListView_SetItemText(lv, row, static_cast<int>(c), const_cast<LPWSTR>(cells[c].c_str()));
    }
}

void DrawRowBottomHairline(HDC hdc, const RECT& rc) {
    HPEN pen = CreatePen(PS_SOLID, 1, ThemePalette::Hairline);
    HGDIOBJ old = SelectObject(hdc, pen);
    MoveToEx(hdc, rc.left, rc.bottom - 1, nullptr);
    LineTo(hdc, rc.right, rc.bottom - 1);
    SelectObject(hdc, old);
    DeleteObject(pen);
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
    float sf = static_cast<float>(dpi) / 96.0f;
    int iconSz = MulDiv(16, static_cast<int>(dpi), 96);
    int iconX = cellRc.left + MulDiv(isTreeParent ? 22 : 7, static_cast<int>(dpi), 96);
    int iconY = cellRc.top + ((cellRc.bottom - cellRc.top) - iconSz) / 2;

    if ((isTreeParent && hasChildren) || !hIcon) {
        Gdiplus::Graphics g(hdc);
        g.SetClip(Gdiplus::Rect(cellRc.left, cellRc.top, cellRc.right - cellRc.left, cellRc.bottom - cellRc.top));
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        if (isTreeParent && hasChildren) {
            float chevSz = 12.0f * sf;
            float cx = static_cast<float>(cellRc.left) + 6.0f * sf;
            float cy = static_cast<float>(cellRc.top) + (static_cast<float>(cellRc.bottom - cellRc.top) - chevSz) * 0.5f;
            DrawVectorIcon(
                g,
                expanded ? VectorIconId::ChevronDown : VectorIconId::ChevronRight,
                cx, cy, chevSz,
                expanded ? ThemePalette::Accent : ThemePalette::TextSecondary,
                1.7f * sf);
        }
        if (!hIcon) {
            DrawVectorIcon(
                g,
                VectorIconId::AppDefault,
                static_cast<float>(iconX),
                static_cast<float>(iconY),
                static_cast<float>(iconSz),
                ThemePalette::TextSecondary,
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
        SetTextColor(hdc, ThemePalette::TextPrimary);
        DrawTextW(hdc, text.c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        SelectObject(hdc, of);
    }
}

void DrawTreeChildGuideAA(HDC hdc, const RECT& cellRc, bool isLastChild, UINT dpi) {
    if (cellRc.right <= cellRc.left || cellRc.bottom <= cellRc.top) return;
    float sf = static_cast<float>(dpi) / 96.0f;
    Gdiplus::Graphics g(hdc);
    g.SetClip(Gdiplus::Rect(cellRc.left, cellRc.top, cellRc.right - cellRc.left, cellRc.bottom - cellRc.top));
    g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
    float x = static_cast<float>(cellRc.left) + 14.0f * sf;
    float midY = (static_cast<float>(cellRc.top) + static_cast<float>(cellRc.bottom)) * 0.5f;
    float endX = x + 11.0f * sf;
    float rad = 4.0f * sf;

    Gdiplus::Pen pen(ToGpColor(ThemePalette::BorderStrong), 1.2f * sf);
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

void DrawTrafficPillAA(HDC hdc, const RECT& cellRc, const std::string& type, HFONT badgeFont, UINT dpi) {
    if (cellRc.right <= cellRc.left || cellRc.bottom <= cellRc.top) return;
    COLORREF bg = ThemePalette::AccentPillBg;
    COLORREF fg = ThemePalette::AccentPillFg;
    if (type == "DIRECT") { bg = ThemePalette::GreenPillBg; fg = ThemePalette::GreenPillFg; }
    else if (type == "SYSTEM") { bg = ThemePalette::PurplePillBg; fg = ThemePalette::PurplePillFg; }
    else if (type == "REJECT" || type == "REJECT-DROP") { bg = ThemePalette::RedPillBg; fg = ThemePalette::RedPillFg; }

    std::wstring label = Utf8ToWide(type);
    HGDIOBJ oldFont = SelectObject(hdc, badgeFont);
    SIZE sz{};
    GetTextExtentPoint32W(hdc, label.c_str(), static_cast<int>(label.size()), &sz);
    SelectObject(hdc, oldFont);

    float sf = static_cast<float>(dpi) / 96.0f;
    int padX = MulDiv(7, static_cast<int>(dpi), 96);
    int pillW = sz.cx + padX * 2;
    int pillH = MulDiv(19, static_cast<int>(dpi), 96);
    int left = cellRc.left + MulDiv(6, static_cast<int>(dpi), 96);
    int top = cellRc.top + ((cellRc.bottom - cellRc.top) - pillH) / 2;
    RECT pillRc{ left, top, std::min<LONG>(left + pillW, cellRc.right - 2), top + pillH };
    if (pillRc.right <= pillRc.left) return;

    {
        Gdiplus::Graphics g(hdc);
        g.SetClip(Gdiplus::Rect(cellRc.left, cellRc.top, cellRc.right - cellRc.left, cellRc.bottom - cellRc.top));
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        DrawRoundRectAA(g, pillRc, 6.0f * sf, ToGpColor(bg), ToGpColor(bg, 0), 0.0f);
    }

    oldFont = SelectObject(hdc, badgeFont);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, fg);
    DrawTextW(hdc, label.c_str(), -1, &pillRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    SelectObject(hdc, oldFont);
}

void DrawUsageBarCellAA(HDC hdc, const RECT& cellRc, double ratio01, const std::wstring& bytesText, COLORREF cStart, COLORREF cEnd, HFONT textFont, UINT dpi) {
    if (cellRc.right <= cellRc.left || cellRc.bottom <= cellRc.top) return;
    float sf = static_cast<float>(dpi) / 96.0f;
    int padX = MulDiv(8, static_cast<int>(dpi), 96);
    int barW = MulDiv(80, static_cast<int>(dpi), 96);
    int barH = MulDiv(7, static_cast<int>(dpi), 96);
    int availW = cellRc.right - cellRc.left - padX * 2;
    if (availW <= 4) return;
    if (availW < MulDiv(100, static_cast<int>(dpi), 96)) barW = std::max(MulDiv(32, static_cast<int>(dpi), 96), availW / 3);
    barW = std::min(barW, availW);

    int barY = cellRc.top + ((cellRc.bottom - cellRc.top) - barH) / 2;
    RECT trackRc{ cellRc.left + padX, barY, cellRc.left + padX + barW, barY + barH };

    {
        Gdiplus::Graphics g(hdc);
        g.SetClip(Gdiplus::Rect(cellRc.left, cellRc.top, cellRc.right - cellRc.left, cellRc.bottom - cellRc.top));
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        DrawRoundRectAA(g, trackRc, 3.5f * sf, ToGpColor(ThemePalette::BgDockTrack), ToGpColor(ThemePalette::BgDockTrack, 0), 0.0f);

        double clamped = std::clamp(ratio01, 0.0, 1.0);
        int fillW = static_cast<int>(std::round(barW * clamped));
        if (clamped > 0.0 && fillW < MulDiv(5, static_cast<int>(dpi), 96)) fillW = MulDiv(5, static_cast<int>(dpi), 96);
        if (fillW > 0) {
            Gdiplus::GraphicsPath fp;
            AddRoundRectPath(fp,
                static_cast<float>(trackRc.left), static_cast<float>(trackRc.top),
                static_cast<float>(std::min<int>(fillW, barW)), static_cast<float>(barH),
                3.5f * sf);
            Gdiplus::LinearGradientBrush grad(
                Gdiplus::PointF(static_cast<float>(trackRc.left), static_cast<float>(trackRc.top)),
                Gdiplus::PointF(static_cast<float>(trackRc.right), static_cast<float>(trackRc.top)),
                ToGpColor(cStart), ToGpColor(cEnd));
            g.FillPath(&grad, &fp);
        }
    }

    if (!bytesText.empty()) {
        RECT txtRc{ trackRc.right + MulDiv(10, static_cast<int>(dpi), 96), cellRc.top, cellRc.right - padX, cellRc.bottom };
        if (txtRc.right > txtRc.left) {
            HGDIOBJ oldFont = SelectObject(hdc, textFont);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, ThemePalette::TextPrimary);
            DrawTextW(hdc, bytesText.c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            SelectObject(hdc, oldFont);
        }
    }
}

void DrawSpeedBarCellAA(HDC hdc, const RECT& cellRc, double ratio01, COLORREF cStart, COLORREF cEnd, UINT dpi) {
    if (cellRc.right <= cellRc.left || cellRc.bottom <= cellRc.top) return;
    float sf = static_cast<float>(dpi) / 96.0f;
    int padX = MulDiv(6, static_cast<int>(dpi), 96);
    int barH = MulDiv(6, static_cast<int>(dpi), 96);
    int barW = (cellRc.right - cellRc.left) - padX * 2;
    if (barW <= 4) return;
    int barY = cellRc.top + ((cellRc.bottom - cellRc.top) - barH) / 2;
    RECT trackRc{ cellRc.left + padX, barY, cellRc.left + padX + barW, barY + barH };

    Gdiplus::Graphics g(hdc);
    g.SetClip(Gdiplus::Rect(cellRc.left, cellRc.top, cellRc.right - cellRc.left, cellRc.bottom - cellRc.top));
    g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
    DrawRoundRectAA(g, trackRc, 3.0f * sf, ToGpColor(ThemePalette::BgDockTrack), ToGpColor(ThemePalette::BgDockTrack, 0), 0.0f);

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

std::wstring FmtShareW(double pct) {
    wchar_t buf[32];
    std::swprintf(buf, 32, L"%.1f%%", pct);
    return buf;
}

std::string CsvEscapeLocal(const std::string& s) {
    if (s.find(',') != std::string::npos || s.find('"') != std::string::npos ||
        s.find('\n') != std::string::npos || s.find('\r') != std::string::npos) {
        std::string out = "\"";
        for (char c : s) {
            if (c == '"') out += "\"\"";
            else out.push_back(c);
        }
        out.push_back('"');
        return out;
    }
    return s;
}

std::string FmtShareCsv(double pct) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.2f", pct);
    return buf;
}

} // namespace

MainWindow::MainWindow(
    HINSTANCE hInst,
    TelemetryCoordinator& coordinator,
    UiSessionState& sessionState,
    std::function<bool()> isExplicitExit,
    std::function<void()> onHiddenToTray,
    std::function<void()> onQuitRequested)
    : hInst_(hInst),
      coordinator_(coordinator),
      state_(sessionState),
      isExplicitExit_(std::move(isExplicitExit)),
      onHiddenToTray_(std::move(onHiddenToTray)),
      onQuitRequested_(std::move(onQuitRequested)),
      aliveToken_(std::make_shared<std::atomic<bool>>(true)) {}

MainWindow::~MainWindow() {
    if (aliveToken_) aliveToken_->store(false);
    if (hwnd_ && IsWindow(hwnd_)) {
        DestroyWindow(hwnd_);
        hwnd_ = nullptr;
    }
    if (rowHeightImgList_) {
        ImageList_Destroy(rowHeightImgList_);
        rowHeightImgList_ = nullptr;
    }
    ClearProcessIconCache();
}

bool MainWindow::CreateAndShow() {
    static bool clsRegistered = false;
    if (!clsRegistered) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = &MainWindow::WndProc;
        wc.hInstance = hInst_;
        wc.hIcon = LoadIconW(hInst_, MAKEINTRESOURCEW(IDI_APP_ICON));
        wc.hIconSm = static_cast<HICON>(LoadImageW(hInst_, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = nullptr;
        wc.lpszClassName = L"TrafficLensMainWindow";
        RegisterClassExW(&wc);
        clsRegistered = true;
    }

    HDC screenDc = GetDC(nullptr);
    UINT dpi = screenDc ? static_cast<UINT>(GetDeviceCaps(screenDc, LOGPIXELSX)) : 96;
    if (screenDc) ReleaseDC(nullptr, screenDc);
    res_.Init(dpi);

    // 默认窗口尺寸按主显示器物理长宽的 2/3 自适应计算，并居中置于工作区
    POINT curPt{};
    GetCursorPos(&curPt);
    HMONITOR hMon = MonitorFromPoint(curPt, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    RECT monRc{ 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
    RECT wa{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    if (hMon && GetMonitorInfoW(hMon, &mi)) {
        monRc = mi.rcMonitor;
        wa = mi.rcWork;
    }
    int scrW = std::max<int>(960, static_cast<int>(monRc.right - monRc.left));
    int scrH = std::max<int>(600, static_cast<int>(monRc.bottom - monRc.top));
    int workW = std::max<int>(960, static_cast<int>(wa.right - wa.left));
    int workH = std::max<int>(600, static_cast<int>(wa.bottom - wa.top));

    int minW = std::min<int>(res_.S(960), workW);
    int minH = std::min<int>(res_.S(600), workH);
    int initW = std::clamp((scrW * 2) / 3, minW, workW);
    int initH = std::clamp((scrH * 2) / 3, minH, workH);
    int x = wa.left + (workW - initW) / 2;
    int y = wa.top + (workH - initH) / 2;

    hwnd_ = CreateWindowExW(
        0,
        L"TrafficLensMainWindow",
        L"TrafficLens",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        x, y, initW, initH,
        nullptr, nullptr, hInst_, this);
    if (!hwnd_) return false;

    // 与顶部导航栏融为一体的纯白 Windows 11 标题栏着色（DWMWA_CAPTION_COLOR = 35）
    BOOL darkMode = FALSE;
    DwmSetWindowAttribute(hwnd_, 20, &darkMode, sizeof(darkMode));
    COLORREF captionColor = ThemePalette::BgSurface;
    DwmSetWindowAttribute(hwnd_, 35, &captionColor, sizeof(captionColor));
    COLORREF borderColor = ThemePalette::BorderSubtle;
    DwmSetWindowAttribute(hwnd_, 34, &borderColor, sizeof(borderColor));

    ShowWindow(hwnd_, SW_SHOW);
    UpdateWindow(hwnd_);
    SyncUiActivityState();
    RefreshCurrentView(true);
    return true;
}

void MainWindow::BringToFront() {
    if (!hwnd_ || !IsWindow(hwnd_)) return;
    if (IsIconic(hwnd_)) ShowWindow(hwnd_, SW_RESTORE);
    else ShowWindow(hwnd_, SW_SHOW);
    SetForegroundWindow(hwnd_);
    SyncUiActivityState();
}

void MainWindow::ForceClose() {
    if (aliveToken_) aliveToken_->store(false);
    if (hwnd_ && IsWindow(hwnd_)) {
        KillTimer(hwnd_, TIMER_UI_REFRESH);
        DestroyWindow(hwnd_);
        hwnd_ = nullptr;
    }
}

HWND MainWindow::CreateListView(int id) {
    HWND lv = CreateWindowExW(
        0, WC_LISTVIEWW, L"",
        WS_CHILD | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
        0, 0, 100, 100,
        hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst_, nullptr);
    ListView_SetExtendedListViewStyle(lv, LVS_EX_DOUBLEBUFFER | LVS_EX_FULLROWSELECT);
    SendMessageW(lv, WM_SETFONT, reinterpret_cast<WPARAM>(res_.fontRegular), TRUE);
    ListView_SetBkColor(lv, ThemePalette::BgSurface);
    ListView_SetTextBkColor(lv, ThemePalette::BgSurface);
    ListView_SetTextColor(lv, ThemePalette::TextPrimary);
    if (rowHeightImgList_) ListView_SetImageList(lv, rowHeightImgList_, LVSIL_SMALL);
    SetWindowTheme(lv, L"Explorer", nullptr);
    SendMessageW(lv, WM_UPDATEUISTATE, MAKEWPARAM(UIS_SET, UISF_HIDEFOCUS), 0);
    InstallModernListHeader(lv, res_.fontHeader, res_.dpi);
    return lv;
}

void MainWindow::CreateChildControls() {
    initializing_ = true;
    auto S = [&](int px) { return res_.S(px); };

    // 1x34 透明 ImageList 提供舒展呼吸感的现代表格行高
    rowHeightImgList_ = ImageList_Create(1, S(34), ILC_COLOR32, 1, 1);

    auto mk = [&](const wchar_t* cls, const wchar_t* txt, DWORD style, DWORD exStyle, int id, HFONT font = nullptr) {
        HWND c = CreateWindowExW(exStyle, cls, txt, style | WS_CHILD, 0, 0, 10, 10, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst_, nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(font ? font : res_.fontRegular), TRUE);
        return c;
    };

    // 顶部工具按钮
    btnRefresh_ = mk(L"BUTTON", L"", BS_OWNERDRAW, 0, IDC_REFRESH_BTN);
    btnExport_  = mk(L"BUTTON", L"", BS_OWNERDRAW, 0, IDC_EXPORT_BTN);

    // 概览页控件（含排行搜索筛选框与四张实时/排行表格）
    edtOvSearch_  = mk(L"EDIT", state_.overviewSearch.c_str(), ES_AUTOHSCROLL, 0, IDC_OV_SEARCH);
    lvOvCombined_ = CreateListView(IDC_LV_OV_COMBINED);
    lvOvSingle_   = CreateListView(IDC_LV_OV_SINGLE);
    lvLiveDown_   = CreateListView(IDC_LV_LIVE_DOWN);
    lvLiveUp_     = CreateListView(IDC_LV_LIVE_UP);

    // 审计页控件（搜索框采用无 3D 凹陷边框，由父画布绘制现代圆角胶囊框 + 矢量放大镜图标）
    edtSearch_    = mk(L"EDIT", state_.auditSearch.c_str(), ES_AUTOHSCROLL, 0, IDC_AUDIT_SEARCH);
    lblLiveCount_ = mk(L"STATIC", L"", SS_RIGHT | SS_CENTERIMAGE, 0, IDC_AUDIT_LIVE_COUNT, res_.fontSmall);
    lvAudit_      = CreateListView(IDC_LV_AUDIT);
    lvLiveConn_   = CreateListView(IDC_LV_LIVE_CONN);

    // 定向监控页控件
    btnWatchAdd_   = mk(L"BUTTON", L"", BS_OWNERDRAW, 0, IDC_WATCH_ADD_BTN);
    btnWatchEdit_  = mk(L"BUTTON", L"", BS_OWNERDRAW, 0, IDC_WATCH_EDIT_BTN);
    btnWatchDel_   = mk(L"BUTTON", L"", BS_OWNERDRAW, 0, IDC_WATCH_DEL_BTN);
    lvWatchRules_  = CreateListView(IDC_LV_WATCH_RULES);
    lvWatchDetail_ = CreateListView(IDC_LV_WATCH_DETAIL);

    // 设置页控件（完全统一为 Fluent 2 现代风格：无 3D 凹陷边框、无老旧 ComboBox/Radio/Check/DateTimePick）
    btnElevate_       = mk(L"BUTTON", L"", BS_OWNERDRAW, 0, IDC_SET_ELEVATE_BTN);
    edtSetHost_       = mk(L"EDIT", L"", ES_AUTOHSCROLL, 0, IDC_SET_HOST_EDIT);
    edtSetPort_       = mk(L"EDIT", L"", ES_AUTOHSCROLL | ES_NUMBER, 0, IDC_SET_PORT_EDIT);
    edtSetSecret_     = mk(L"EDIT", L"", ES_AUTOHSCROLL, 0, IDC_SET_SECRET_EDIT);
    btnTestConn_      = mk(L"BUTTON", L"", BS_OWNERDRAW, 0, IDC_SET_TEST_BTN);
    edtSetManualDate_ = mk(L"EDIT", L"", ES_AUTOHSCROLL, 0, IDC_SET_MANUAL_DATE);
    btnManualPrune_   = mk(L"BUTTON", L"", BS_OWNERDRAW, 0, IDC_SET_MANUAL_PRUNE_BTN);
    btnSaveSet_       = mk(L"BUTTON", L"", BS_OWNERDRAW, 0, IDC_SET_SAVE_BTN);
    btnOpenDir_       = mk(L"BUTTON", L"", BS_OWNERDRAW, 0, IDC_SET_OPEN_DIR_BTN);
    btnClearDb_       = mk(L"BUTTON", L"", BS_OWNERDRAW, 0, IDC_SET_CLEAR_DB_BTN);

    // 手动清理默认截止日期 30 天前
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{ { ft.dwLowDateTime, ft.dwHighDateTime } };
    uli.QuadPart -= 30ULL * 86400ULL * 10000000ULL;
    ft.dwLowDateTime = uli.LowPart;
    ft.dwHighDateTime = uli.HighPart;
    FILETIME lft{};
    FileTimeToLocalFileTime(&ft, &lft);
    FileTimeToSystemTime(&lft, &setManualDate_);
    SetWindowTextW(edtSetManualDate_, FormatIsoDateW(setManualDate_).c_str());

    SetupAllListViewColumns();
    SyncScopeWithProbeMode();
    ApplyLocalization();
    LoadSettingsIntoUi();
    UpdatePageVisibility();
    initializing_ = false;
}

void MainWindow::SetupAllListViewColumns() {
    auto S = [&](int px) { return res_.S(px); };
    SetListColumns(lvOvCombined_, {
        { L"", S(160), LVCFMT_LEFT },
        { L"", S(190), LVCFMT_LEFT },
        { L"", S(52),  LVCFMT_RIGHT },
        { L"", S(130), LVCFMT_LEFT },
        { L"", S(82),  LVCFMT_RIGHT },
        { L"", S(58),  LVCFMT_RIGHT },
        { L"", S(78),  LVCFMT_RIGHT },
        { L"", S(78),  LVCFMT_RIGHT }
    });
    SetListColumns(lvOvSingle_, {
        { L"", S(210), LVCFMT_LEFT },
        { L"", S(190), LVCFMT_LEFT },
        { L"", S(180), LVCFMT_LEFT },
        { L"", S(62),  LVCFMT_RIGHT },
        { L"", S(84),  LVCFMT_RIGHT },
        { L"", S(84),  LVCFMT_RIGHT }
    });
    int badgeW = (state_.scope == "ALL") ? S(62) : 0;
    SetListColumns(lvLiveDown_, {
        { L"", S(100), LVCFMT_LEFT },
        { L"", S(110), LVCFMT_LEFT },
        { L"", badgeW, LVCFMT_LEFT },
        { L"", S(44),  LVCFMT_LEFT },
        { L"", S(70),  LVCFMT_RIGHT },
        { L"", S(72),  LVCFMT_RIGHT }
    });
    SetListColumns(lvLiveUp_, {
        { L"", S(100), LVCFMT_LEFT },
        { L"", S(110), LVCFMT_LEFT },
        { L"", badgeW, LVCFMT_LEFT },
        { L"", S(44),  LVCFMT_LEFT },
        { L"", S(70),  LVCFMT_RIGHT },
        { L"", S(72),  LVCFMT_RIGHT }
    });
    SetListColumns(lvAudit_, {
        { L"", S(280), LVCFMT_LEFT },
        { L"", S(240), LVCFMT_LEFT },
        { L"", S(200), LVCFMT_LEFT },
        { L"", S(74),  LVCFMT_RIGHT },
        { L"", S(104), LVCFMT_RIGHT },
        { L"", S(104), LVCFMT_RIGHT }
    });
    SetListColumns(lvLiveConn_, {
        { L"", S(60),  LVCFMT_LEFT },
        { L"", S(72),  LVCFMT_LEFT },
        { L"", S(140), LVCFMT_LEFT },
        { L"", S(200), LVCFMT_LEFT },
        { L"", S(140), LVCFMT_LEFT },
        { L"", S(56),  LVCFMT_LEFT },
        { L"", S(140), LVCFMT_LEFT },
        { L"", S(120), LVCFMT_LEFT },
        { L"", S(130), LVCFMT_RIGHT },
        { L"", S(88),  LVCFMT_RIGHT }
    });
    SetListColumns(lvWatchRules_, {
        { L"", S(210), LVCFMT_LEFT },
        { L"", S(230), LVCFMT_LEFT },
        { L"", S(66),  LVCFMT_LEFT },
        { L"", S(56),  LVCFMT_RIGHT },
        { L"", S(146), LVCFMT_RIGHT },
        { L"", S(96),  LVCFMT_RIGHT },
        { L"", S(68),  LVCFMT_RIGHT },
        { L"", S(92),  LVCFMT_RIGHT },
        { L"", S(92),  LVCFMT_RIGHT }
    });
    SetListColumns(lvWatchDetail_, {
        { L"", S(60),  LVCFMT_LEFT },
        { L"", S(72),  LVCFMT_LEFT },
        { L"", S(145), LVCFMT_LEFT },
        { L"", S(210), LVCFMT_LEFT },
        { L"", S(145), LVCFMT_LEFT },
        { L"", S(56),  LVCFMT_LEFT },
        { L"", S(125), LVCFMT_LEFT },
        { L"", S(92),  LVCFMT_RIGHT },
        { L"", S(88),  LVCFMT_RIGHT },
        { L"", S(88),  LVCFMT_RIGHT }
    });
}

void MainWindow::ApplyLocalization() {
    auto T = [](std::string_view k) { return Localization::TW(k); };
    SetWindowTextW(hwnd_, L"TrafficLens");

    // 刷新按钮采用极简纯图标按钮，导出按钮带矢量导出图标 + 文案
    SetWindowTextW(btnRefresh_, L"");
    SetWindowTextW(btnExport_, T("Toolbar.ExportCsv").c_str());

    // 概览与审计搜索框使用原生 Cue Banner 占位提示
    SendMessageW(edtOvSearch_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(T("Overview.SearchPlaceholder").c_str()));
    SendMessageW(edtSearch_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(T("Audit.Search").c_str()));

    UpdateListColumnHeaders(lvOvCombined_, {
        T("Col.Process"), T("Col.Host"), T("Col.Port"), T("Col.Outbound"),
        T("Col.Total"), T("Col.Share"), T("Col.Download"), T("Col.Upload")
    });
    UpdateListColumnHeaders(lvOvSingle_, {
        T("Col.Item"), T("Col.OutboundDist"), T("Col.TrafficUsage"),
        T("Col.Share"), T("Col.Download"), T("Col.Upload")
    });
    UpdateListColumnHeaders(lvLiveDown_, {
        T("Col.Process"), T("Col.Host"), T("Col.Type"),
        T("Col.RateBar"), T("Col.RateNow"), T("Col.Download")
    });
    UpdateListColumnHeaders(lvLiveUp_, {
        T("Col.Process"), T("Col.Host"), T("Col.Type"),
        T("Col.RateBar"), T("Col.RateNow"), T("Col.Upload")
    });
    UpdateListColumnHeaders(lvAudit_, {
        T("Col.Item"), T("Col.OutboundDist"), T("Col.TrafficUsage"),
        T("Col.Share"), T("Col.Download"), T("Col.Upload")
    });
    UpdateListColumnHeaders(lvLiveConn_, {
        T("Col.Source"), T("Col.Type"), T("Col.Process"), T("Col.Host"),
        T("Col.Endpoint"), T("Col.Protocol"), T("Col.Rule"), T("Col.Outbound"),
        T("Col.Rate"), T("Col.Total")
    });
    UpdateListColumnHeaders(lvWatchRules_, {
        T("Col.RuleName"), T("Col.Condition"), T("Col.State"), T("Col.ActiveCount"),
        T("Col.Rate"), T("Col.PeriodTotal"), T("Col.Share"), T("Col.Download"), T("Col.Upload")
    });
    UpdateListColumnHeaders(lvWatchDetail_, {
        T("Col.Source"), T("Col.Type"), T("Col.Process"), T("Col.Host"),
        T("Col.Endpoint"), T("Col.Protocol"), T("Col.Outbound"),
        T("Col.Total"), T("Col.Download"), T("Col.Upload")
    });

    SetWindowTextW(btnWatchAdd_, T("Watch.Add").c_str());
    SetWindowTextW(btnWatchEdit_, T("Watch.Edit").c_str());
    SetWindowTextW(btnWatchDel_, T("Watch.Delete").c_str());

    SetWindowTextW(btnElevate_, T("Settings.Elevate").c_str());
    SetWindowTextW(btnTestConn_, T("Settings.TestConn").c_str());
    SetWindowTextW(btnManualPrune_, T("Settings.ManualPruneBtn").c_str());
    SetWindowTextW(btnSaveSet_, T("Settings.Save").c_str());
    SetWindowTextW(btnOpenDir_, T("Settings.OpenDataDir").c_str());
    SetWindowTextW(btnClearDb_, T("Settings.ClearDb").c_str());

    SendMessageW(edtSetHost_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"127.0.0.1"));
    SendMessageW(edtSetPort_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"9090"));
    SendMessageW(edtSetSecret_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"Optional"));
    SendMessageW(edtSetManualDate_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"YYYY-MM-DD"));

    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::SyncScopeWithProbeMode() {
    ProbeMode mode = coordinator_.GetConfig().probeMode;
    bool hasProxy = (mode == ProbeMode::ProxyOnly || mode == ProbeMode::Dual);
    bool hasEtw = (mode == ProbeMode::EtwOnly || mode == ProbeMode::Dual);
    if (!hasEtw && state_.scope == "SYSTEM") state_.scope = "PROXY";
    else if (!hasProxy && (state_.scope == "PROXY" || state_.scope == "DIRECT")) state_.scope = "SYSTEM";

    if (hwnd_ && IsWindow(hwnd_)) {
        RECT rc{};
        GetClientRect(hwnd_, &rc);
        if (rc.right > rc.left && rc.bottom > rc.top) {
            LayoutControls(rc.right - rc.left, rc.bottom - rc.top);
        }
    }
}

void MainWindow::LoadSettingsIntoUi() {
    bool prevInit = initializing_;
    initializing_ = true;

    AppConfig cfg = coordinator_.GetConfig();
    setLangIdx_ = EqualsIgnoreCase(cfg.language, "en-US") ? 1 : 0;
    setAutostart_ = AutostartService::IsEnabled();
    setMinTray_ = cfg.minimizeToTrayOnClose;
    setProbeIdx_ = std::clamp(static_cast<int>(cfg.probeMode), 0, 2);
    setProxyTcp_ = (cfg.proxyEndpointMode == ProxyEndpointMode::ManualTcp);

    SetWindowTextW(edtSetHost_, Utf8ToWide(cfg.manualHost).c_str());
    SetWindowTextW(edtSetPort_, std::to_wstring(cfg.manualPort).c_str());
    SetWindowTextW(edtSetSecret_, Utf8ToWide(cfg.manualSecret).c_str());
    UpdateTcpControlsEnabled();

    int apIdx = 0;
    if (cfg.autoPruneDays == 7) apIdx = 1;
    else if (cfg.autoPruneDays == 30) apIdx = 2;
    else if (cfg.autoPruneDays == 90) apIdx = 3;
    else if (cfg.autoPruneDays == 180) apIdx = 4;
    else if (cfg.autoPruneDays == 365) apIdx = 5;
    setAutoPruneIdx_ = apIdx;

    setDirty_ = false;
    setStatusText_.clear();
    setStatusOk_ = false;

    bool isAdmin = EtwNetworkProbe::IsAdministrator();
    ShowWindow(btnElevate_, (state_.activeNav == 3 && !isAdmin) ? SW_SHOW : SW_HIDE);

    initializing_ = prevInit;
    if (hwnd_ && IsWindow(hwnd_)) InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::UpdateTcpControlsEnabled() {
    BOOL tcp = setProxyTcp_ ? TRUE : FALSE;
    EnableWindow(edtSetHost_, tcp);
    EnableWindow(edtSetPort_, tcp);
    EnableWindow(edtSetSecret_, tcp);
    if (!tcp && (focusedEdit_ == edtSetHost_ || focusedEdit_ == edtSetPort_ || focusedEdit_ == edtSetSecret_)) {
        focusedEdit_ = nullptr;
    }
    if (hwnd_ && IsWindow(hwnd_)) {
        InvalidateRect(hwnd_, &rcSetCard3_, FALSE);
    }
}

void MainWindow::MarkSettingsDirty() {
    setDirty_ = true;
    setStatusText_.clear();
    setStatusOk_ = false;
    if (hwnd_ && IsWindow(hwnd_)) InvalidateRect(hwnd_, &rcSetActionBar_, FALSE);
}

void MainWindow::UpdatePageVisibility() {
    bool isOv = state_.activeNav == 0;
    bool isAu = state_.activeNav == 1;
    bool isWa = state_.activeNav == 2;
    bool isSe = state_.activeNav == 3;

    int topShow = isSe ? SW_HIDE : SW_SHOW;
    ShowWindow(btnRefresh_, topShow);
    ShowWindow(btnExport_, topShow);

    ShowWindow(edtOvSearch_,  isOv ? SW_SHOW : SW_HIDE);
    ShowWindow(lvOvCombined_, (isOv && state_.overviewMode == 0) ? SW_SHOW : SW_HIDE);
    ShowWindow(lvOvSingle_,   (isOv && state_.overviewMode != 0) ? SW_SHOW : SW_HIDE);
    ShowWindow(lvLiveDown_,   isOv ? SW_SHOW : SW_HIDE);
    ShowWindow(lvLiveUp_,     isOv ? SW_SHOW : SW_HIDE);

    bool auditLive = (state_.auditDim == 6);
    ShowWindow(edtSearch_,    isAu ? SW_SHOW : SW_HIDE);
    ShowWindow(lblLiveCount_, (isAu && auditLive) ? SW_SHOW : SW_HIDE);
    ShowWindow(lvAudit_,      (isAu && !auditLive) ? SW_SHOW : SW_HIDE);
    ShowWindow(lvLiveConn_,   (isAu && auditLive) ? SW_SHOW : SW_HIDE);

    ShowWindow(btnWatchAdd_,   isWa ? SW_SHOW : SW_HIDE);
    ShowWindow(btnWatchEdit_,  isWa ? SW_SHOW : SW_HIDE);
    ShowWindow(btnWatchDel_,   isWa ? SW_SHOW : SW_HIDE);
    ShowWindow(lvWatchRules_,  isWa ? SW_SHOW : SW_HIDE);
    ShowWindow(lvWatchDetail_, isWa ? SW_SHOW : SW_HIDE);

    int setShow = isSe ? SW_SHOW : SW_HIDE;
    ShowWindow(btnElevate_, (isSe && !EtwNetworkProbe::IsAdministrator()) ? SW_SHOW : SW_HIDE);
    ShowWindow(edtSetHost_, setShow);
    ShowWindow(edtSetPort_, setShow);
    ShowWindow(edtSetSecret_, setShow);
    ShowWindow(btnTestConn_, setShow);
    ShowWindow(edtSetManualDate_, setShow);
    ShowWindow(btnManualPrune_, setShow);
    ShowWindow(btnSaveSet_, setShow);
    ShowWindow(btnOpenDir_, setShow);
    ShowWindow(btnClearDb_, setShow);

    RECT rc{};
    GetClientRect(hwnd_, &rc);
    LayoutControls(rc.right - rc.left, rc.bottom - rc.top);
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::ApplyDpiChange(UINT newDpi, const RECT* suggestedRect) {
    if (!newDpi || newDpi == res_.dpi) return;
    res_.Init(newDpi);
    ClearProcessIconCache();

    HIMAGELIST oldImg = rowHeightImgList_;
    rowHeightImgList_ = ImageList_Create(1, res_.S(34), ILC_COLOR32, 1, 1);

    HWND listViews[] = {
        lvOvCombined_, lvOvSingle_, lvLiveDown_, lvLiveUp_,
        lvAudit_, lvLiveConn_, lvWatchRules_, lvWatchDetail_
    };
    for (HWND lv : listViews) {
        if (!lv) continue;
        SendMessageW(lv, WM_SETFONT, reinterpret_cast<WPARAM>(res_.fontRegular), TRUE);
        if (rowHeightImgList_) ListView_SetImageList(lv, rowHeightImgList_, LVSIL_SMALL);
        UpdateModernListHeader(lv, res_.fontHeader, res_.dpi);
    }
    if (oldImg) ImageList_Destroy(oldImg);

    HWND regularCtrls[] = {
        btnRefresh_, btnExport_, edtOvSearch_, edtSearch_,
        btnWatchAdd_, btnWatchEdit_, btnWatchDel_,
        btnElevate_, edtSetHost_, edtSetPort_, edtSetSecret_, btnTestConn_,
        edtSetManualDate_, btnManualPrune_,
        btnSaveSet_, btnOpenDir_, btnClearDb_
    };
    for (HWND c : regularCtrls) {
        if (c) SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(res_.fontRegular), TRUE);
    }
    if (lblLiveCount_) SendMessageW(lblLiveCount_, WM_SETFONT, reinterpret_cast<WPARAM>(res_.fontSmall), TRUE);

    if (suggestedRect) {
        SetWindowPos(hwnd_, nullptr,
            suggestedRect->left, suggestedRect->top,
            suggestedRect->right - suggestedRect->left,
            suggestedRect->bottom - suggestedRect->top,
            SWP_NOZORDER | SWP_NOACTIVATE);
    } else {
        RECT rc{};
        GetClientRect(hwnd_, &rc);
        LayoutControls(rc.right - rc.left, rc.bottom - rc.top);
    }
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::LayoutControls(int clientW, int clientH) {
    if (clientW <= 0 || clientH <= 0) return;
    auto S = [&](int px) { return res_.S(px); };

    bool compact = (clientW < S(1140));
    int topBarH = S(56);
    int pad = S(compact ? 16 : 20);
    int gap = S(12);

    rcTopBar_  = { 0, 0, clientW, topBarH };
    rcContent_ = { pad, topBarH + S(14), clientW - pad, clientH - pad };
    clickRegions_.clear();

    // 1. 顶部探针状态胶囊（品牌字右侧，点击直达设置）
    int pillLeft = S(150);
    int pillW = S(compact ? 102 : 114);
    int pillH = S(28);
    int pillY = (topBarH - pillH) / 2;
    rcProbePill_ = { pillLeft, pillY, pillLeft + pillW, pillY + pillH };
    clickRegions_.push_back({ rcProbePill_, 7, 0, {} });

    // 2. 顶部右侧操作集群（先定位右侧，确保居中导航坞绝不与之重叠）
    int btnH = S(32);
    int btnY = (topBarH - btnH) / 2;
    int rx = clientW - pad;
    int exportW = S(compact ? 94 : 104);
    int refreshW = S(32);
    MoveWindow(btnExport_,  rx - exportW, btnY, exportW, btnH, TRUE);
    rx -= exportW + S(8);
    MoveWindow(btnRefresh_, rx - refreshW, btnY, refreshW, btnH, TRUE);
    rx -= refreshW + S(8);

    int rangeSegW = S(compact ? 42 : 48);
    int rangeDockPad = S(3);
    int rangeDockW = rangeSegW * 4 + rangeDockPad * 2;
    rcRangeDock_ = { rx - rangeDockW, btnY, rx, btnY + btnH };
    if (state_.activeNav != 3) {
        for (int i = 0; i < 4; ++i) {
            int sx = rcRangeDock_.left + rangeDockPad + i * rangeSegW;
            clickRegions_.push_back({ { sx, btnY + rangeDockPad, sx + rangeSegW, btnY + btnH - rangeDockPad }, 5, i, {} });
        }
    }

    // 3. 顶部居中 Fluent 2 导航分段坞（自适应安全留白）
    int leftBound = rcProbePill_.right + S(10);
    int rightBound = (state_.activeNav != 3) ? (rcRangeDock_.left - S(10)) : (clientW - pad);
    int maxNavW = std::max<int>(S(260), rightBound - leftBound);
    int navDockPad = S(4);
    int navTabW = std::min<int>(S(compact ? 86 : 96), (maxNavW - navDockPad * 2) / 4);
    int navDockW = navTabW * 4 + navDockPad * 2;
    int navDockH = S(36);
    int idealX = (clientW - navDockW) / 2;
    int navDockX = std::clamp(idealX, leftBound, std::max<int>(leftBound, rightBound - navDockW));
    int navDockY = (topBarH - navDockH) / 2;
    rcNavDock_ = { navDockX, navDockY, navDockX + navDockW, navDockY + navDockH };
    for (int i = 0; i < 4; ++i) {
        int tx = navDockX + navDockPad + i * navTabW;
        clickRegions_.push_back({ { tx, navDockY + navDockPad, tx + navTabW, navDockY + navDockH - navDockPad }, 1, i, {} });
    }

    int cw = rcContent_.right - rcContent_.left;
    int ch = rcContent_.bottom - rcContent_.top;

    if (state_.activeNav == 0) {
        // ============================================================
        // 概览页 Bento 布局：
        // 顶部行：左 63% 统一口径 KPI 矩阵卡 | 右 37% 实时波形遥测卡
        // 主体行：左 63% 全高进程树排行卡（含搜索筛选） | 右 37% 上下堆叠实时下载/上传
        // ============================================================
        int heroH = S(106);
        int leftHeroW = (cw - gap) * 63 / 100;
        rcScopeMatrixCard_ = { rcContent_.left, rcContent_.top, rcContent_.left + leftHeroW, rcContent_.top + heroH };
        rcSparklineCard_   = { rcScopeMatrixCard_.right + gap, rcContent_.top, rcContent_.right, rcContent_.top + heroH };

        ProbeMode mode = coordinator_.GetConfig().probeMode;
        bool hasProxy = (mode == ProbeMode::ProxyOnly || mode == ProbeMode::Dual);
        bool hasEtw = (mode == ProbeMode::EtwOnly || mode == ProbeMode::Dual);
        std::vector<std::string> scopes = { "ALL" };
        if (hasProxy) { scopes.push_back("PROXY"); scopes.push_back("DIRECT"); }
        if (hasEtw) scopes.push_back("SYSTEM");

        int scCount = static_cast<int>(scopes.size());
        int innerPad = S(8);
        int tileGap = S(8);
        int tileW = (leftHeroW - innerPad * 2 - tileGap * (scCount - 1)) / scCount;
        for (int i = 0; i < scCount; ++i) {
            int tx = rcScopeMatrixCard_.left + innerPad + i * (tileW + tileGap);
            RECT tr{ tx, rcScopeMatrixCard_.top + innerPad, tx + tileW, rcScopeMatrixCard_.bottom - innerPad };
            clickRegions_.push_back({ tr, 2, i, scopes[i] });
        }

        int bodyTop = rcContent_.top + heroH + gap;
        int bodyH = std::max<int>(S(260), static_cast<int>(rcContent_.bottom - bodyTop));
        int leftBodyW = (cw - gap) * 63 / 100;
        int rightBodyW = cw - gap - leftBodyW;

        rcOvRankCard_ = { rcContent_.left, bodyTop, rcContent_.left + leftBodyW, rcContent_.bottom };
        int halfLiveH = (bodyH - gap) / 2;
        rcLiveDownCard_ = { rcOvRankCard_.right + gap, bodyTop, rcContent_.right, bodyTop + halfLiveH };
        rcLiveUpCard_   = { rcOvRankCard_.right + gap, bodyTop + halfLiveH + gap, rcContent_.right, rcContent_.bottom };

        // 排行卡第 1 行头部：左侧标题 + 右侧模式分段坞 + 限额下拉胶囊
        int hdrCtrlY = rcOvRankCard_.top + S(10);
        int limW = S(78);
        rcOvLimitPill_ = { rcOvRankCard_.right - S(14) - limW, hdrCtrlY, rcOvRankCard_.right - S(14), hdrCtrlY + S(28) };
        clickRegions_.push_back({ rcOvLimitPill_, 6, 0, {} });

        int modeSegW = S(compact ? 70 : 76);
        int modePad = S(3);
        int modeDockW = modeSegW * 3 + modePad * 2;
        int modeRight = rcOvLimitPill_.left - S(8);
        rcOvModeDock_ = { modeRight - modeDockW, hdrCtrlY, modeRight, hdrCtrlY + S(28) };
        for (int i = 0; i < 3; ++i) {
            int mx = rcOvModeDock_.left + modePad + i * modeSegW;
            clickRegions_.push_back({ { mx, hdrCtrlY + modePad, mx + modeSegW, hdrCtrlY + S(28) - modePad }, 3, i, {} });
        }

        // 排行卡第 2 行筛选条：现代圆角搜索筛选框（可查进程/主机/IP/端口/规则/出站）+ 命中计数
        int srchY = rcOvRankCard_.top + S(44);
        int srchH = S(28);
        int cntW = S(96);
        rcOvCountLbl_ = { rcOvRankCard_.right - S(14) - cntW, srchY, rcOvRankCard_.right - S(14), srchY + srchH };
        rcOvSearchBox_ = { rcOvRankCard_.left + S(12), srchY, rcOvCountLbl_.left - S(10), srchY + srchH };
        rcOvClearBtn_ = { rcOvSearchBox_.right - S(26), srchY + S(3), rcOvSearchBox_.right - S(4), srchY + srchH - S(3) };
        if (!state_.overviewSearch.empty()) {
            clickRegions_.push_back({ rcOvClearBtn_, 8, 0, {} });
        }
        int ovEdtRight = state_.overviewSearch.empty() ? (rcOvSearchBox_.right - S(10)) : (rcOvClearBtn_.left - S(2));
        MoveWindow(edtOvSearch_, rcOvSearchBox_.left + S(30), srchY + S(5), std::max<int>(S(60), ovEdtRight - (rcOvSearchBox_.left + S(30))), S(19), TRUE);

        int tblTop = rcOvRankCard_.top + S(80);
        int ovTblW = leftBodyW - S(24);
        int ovTblH = std::max<int>(S(140), static_cast<int>(rcOvRankCard_.bottom - tblTop - S(12)));
        MoveWindow(lvOvCombined_, rcOvRankCard_.left + S(12), tblTop, ovTblW, ovTblH, TRUE);
        MoveWindow(lvOvSingle_,   rcOvRankCard_.left + S(12), tblTop, ovTblW, ovTblH, TRUE);

        int ovAvail = std::max<int>(S(420), ovTblW - S(20));
        int cPort = S(48), cTotal = S(82), cShare = S(54), cDown = S(82), cUp = S(80);
        int cRem = std::max<int>(S(220), ovAvail - (cPort + cTotal + cShare + cDown + cUp));
        int cProc = (cRem * 41) / 100;
        int cOut  = (cRem * 24) / 100;
        int cHost = cRem - cProc - cOut;
        ListView_SetColumnWidth(lvOvCombined_, 0, cProc);
        ListView_SetColumnWidth(lvOvCombined_, 1, cHost);
        ListView_SetColumnWidth(lvOvCombined_, 2, cPort);
        ListView_SetColumnWidth(lvOvCombined_, 3, cOut);
        ListView_SetColumnWidth(lvOvCombined_, 4, cTotal);
        ListView_SetColumnWidth(lvOvCombined_, 5, cShare);
        ListView_SetColumnWidth(lvOvCombined_, 6, cDown);
        ListView_SetColumnWidth(lvOvCombined_, 7, cUp);

        int sUsage = S(176), sShare = S(58), sDown = S(82), sUp = S(82);
        int sRem = std::max<int>(S(200), ovAvail - (sUsage + sShare + sDown + sUp));
        ListView_SetColumnWidth(lvOvSingle_, 0, (sRem * 56) / 100);
        ListView_SetColumnWidth(lvOvSingle_, 1, sRem - (sRem * 56) / 100);
        ListView_SetColumnWidth(lvOvSingle_, 2, sUsage);
        ListView_SetColumnWidth(lvOvSingle_, 3, sShare);
        ListView_SetColumnWidth(lvOvSingle_, 4, sDown);
        ListView_SetColumnWidth(lvOvSingle_, 5, sUp);

        // 右侧双实时列表
        int liveLvW = rightBodyW - S(24);
        int dTblTop = rcLiveDownCard_.top + S(42);
        int uTblTop = rcLiveUpCard_.top + S(42);
        MoveWindow(lvLiveDown_, rcLiveDownCard_.left + S(12), dTblTop, liveLvW, std::max<int>(S(70), static_cast<int>(rcLiveDownCard_.bottom - dTblTop - S(10))), TRUE);
        MoveWindow(lvLiveUp_,   rcLiveUpCard_.left + S(12),   uTblTop, liveLvW, std::max<int>(S(70), static_cast<int>(rcLiveUpCard_.bottom - uTblTop - S(10))), TRUE);

        auto fitLiveCols = [&](HWND lv, int lvW) {
            int avail = std::max<int>(S(250), lvW - S(20));
            int badgeW = (state_.scope == "ALL") ? S(58) : 0;
            int barW = S(48);
            int rateW = S(72);
            int totW = S(80);
            int rem = std::max<int>(S(110), avail - badgeW - barW - rateW - totW);
            int procW = (rem * 48) / 100;
            int hostW = rem - procW;
            ListView_SetColumnWidth(lv, 0, procW);
            ListView_SetColumnWidth(lv, 1, hostW);
            ListView_SetColumnWidth(lv, 2, badgeW);
            ListView_SetColumnWidth(lv, 3, barW);
            ListView_SetColumnWidth(lv, 4, rateW);
            ListView_SetColumnWidth(lv, 5, totW);
        };
        fitLiveCols(lvLiveDown_, liveLvW);
        fitLiveCols(lvLiveUp_, liveLvW);
    } else if (state_.activeNav == 1) {
        // 审计页：全宽单卡沉浸分析
        rcAuditCard_ = rcContent_;
        int padX = S(16);
        int sy = rcAuditCard_.top + S(14);
        int dimPad = S(3);
        int segW = S(compact ? 70 : 80);
        int liveSegW = S(compact ? 82 : 90);
        int totalDimW = segW * 6 + liveSegW + dimPad * 2;
        rcAuditDimDock_ = { rcAuditCard_.left + padX, sy, rcAuditCard_.left + padX + totalDimW, sy + S(32) };

        int sx = rcAuditDimDock_.left + dimPad;
        for (int i = 0; i < 7; ++i) {
            int w = (i == 6) ? liveSegW : segW;
            clickRegions_.push_back({ { sx, sy + dimPad, sx + w, sy + S(32) - dimPad }, 4, i, {} });
            sx += w;
        }

        int searchBoxW = S(compact ? 190 : 230);
        rcAuditSearchBox_ = { rcAuditCard_.right - padX - searchBoxW, sy, rcAuditCard_.right - padX, sy + S(32) };
        rcAuditClearBtn_ = { rcAuditSearchBox_.right - S(26), sy + S(4), rcAuditSearchBox_.right - S(4), sy + S(28) };
        if (!state_.auditSearch.empty()) {
            clickRegions_.push_back({ rcAuditClearBtn_, 9, 0, {} });
        }
        int auEdtRight = state_.auditSearch.empty() ? (rcAuditSearchBox_.right - S(10)) : (rcAuditClearBtn_.left - S(2));
        MoveWindow(edtSearch_, rcAuditSearchBox_.left + S(32), rcAuditSearchBox_.top + S(7), std::max<int>(S(50), auEdtRight - (rcAuditSearchBox_.left + S(32))), S(20), TRUE);
        MoveWindow(lblLiveCount_, rcAuditSearchBox_.left - S(156), sy + S(3), S(146), S(26), TRUE);

        int tblTop = rcAuditCard_.top + S(58);
        int auTblW = cw - S(24);
        int auTblH = std::max<int>(S(200), static_cast<int>(rcAuditCard_.bottom - tblTop - S(12)));
        MoveWindow(lvAudit_,    rcAuditCard_.left + S(12), tblTop, auTblW, auTblH, TRUE);
        MoveWindow(lvLiveConn_, rcAuditCard_.left + S(12), tblTop, auTblW, auTblH, TRUE);

        int auAvail = std::max<int>(S(500), auTblW - S(20));
        int aUsage = S(205), aShare = S(72), aDown = S(100), aUp = S(100);
        int aRem = std::max<int>(S(240), auAvail - (aUsage + aShare + aDown + aUp));
        if (state_.auditDim == 5) {
            ListView_SetColumnWidth(lvAudit_, 0, aRem);
            ListView_SetColumnWidth(lvAudit_, 1, 0);
        } else {
            ListView_SetColumnWidth(lvAudit_, 0, (aRem * 52) / 100);
            ListView_SetColumnWidth(lvAudit_, 1, aRem - (aRem * 52) / 100);
        }
        ListView_SetColumnWidth(lvAudit_, 2, aUsage);
        ListView_SetColumnWidth(lvAudit_, 3, aShare);
        ListView_SetColumnWidth(lvAudit_, 4, aDown);
        ListView_SetColumnWidth(lvAudit_, 5, aUp);

        int lcSrc = S(60), lcType = S(72), lcProto = S(56), lcRate = S(132), lcTot = S(88);
        int lcRem = std::max<int>(S(340), auAvail - (lcSrc + lcType + lcProto + lcRate + lcTot));
        int lcProc = (lcRem * 21) / 100;
        int lcHost = (lcRem * 27) / 100;
        int lcEp   = (lcRem * 19) / 100;
        int lcRule = (lcRem * 18) / 100;
        int lcOut  = lcRem - lcProc - lcHost - lcEp - lcRule;
        ListView_SetColumnWidth(lvLiveConn_, 0, lcSrc);
        ListView_SetColumnWidth(lvLiveConn_, 1, lcType);
        ListView_SetColumnWidth(lvLiveConn_, 2, lcProc);
        ListView_SetColumnWidth(lvLiveConn_, 3, lcHost);
        ListView_SetColumnWidth(lvLiveConn_, 4, lcEp);
        ListView_SetColumnWidth(lvLiveConn_, 5, lcProto);
        ListView_SetColumnWidth(lvLiveConn_, 6, lcRule);
        ListView_SetColumnWidth(lvLiveConn_, 7, lcOut);
        ListView_SetColumnWidth(lvLiveConn_, 8, lcRate);
        ListView_SetColumnWidth(lvLiveConn_, 9, lcTot);
    } else if (state_.activeNav == 2) {
        // 定向监控页：全宽上下 52% / 48% 双卡片
        int topH = std::max<int>(S(240), (ch * 52) / 100);
        rcWatchTopCard_ = { rcContent_.left, rcContent_.top, rcContent_.right, rcContent_.top + topH };
        rcWatchBotCard_ = { rcContent_.left, rcContent_.top + topH + gap, rcContent_.right, rcContent_.bottom };

        int by = rcWatchTopCard_.top + S(12);
        int bx = rcWatchTopCard_.right - S(16);
        MoveWindow(btnWatchDel_,  bx - S(82), by, S(82), btnH, TRUE); bx -= S(92);
        MoveWindow(btnWatchEdit_, bx - S(82), by, S(82), btnH, TRUE); bx -= S(92);
        MoveWindow(btnWatchAdd_,  bx - S(104), by, S(104), btnH, TRUE);

        int t1 = rcWatchTopCard_.top + S(54);
        int wTblW = cw - S(24);
        MoveWindow(lvWatchRules_,  rcWatchTopCard_.left + S(12), t1, wTblW, std::max<int>(S(120), static_cast<int>(rcWatchTopCard_.bottom - t1 - S(12))), TRUE);
        int t2 = rcWatchBotCard_.top + S(48);
        MoveWindow(lvWatchDetail_, rcWatchBotCard_.left + S(12), t2, wTblW, std::max<int>(S(100), static_cast<int>(rcWatchBotCard_.bottom - t2 - S(12))), TRUE);

        int wAvail = std::max<int>(S(540), wTblW - S(20));
        int wcState = S(66), wcAct = S(54), wcRate = S(146), wcTot = S(96), wcShare = S(68), wcDown = S(92), wcUp = S(92);
        int wcRem = std::max<int>(S(260), wAvail - (wcState + wcAct + wcRate + wcTot + wcShare + wcDown + wcUp));
        ListView_SetColumnWidth(lvWatchRules_, 0, (wcRem * 48) / 100);
        ListView_SetColumnWidth(lvWatchRules_, 1, wcRem - (wcRem * 48) / 100);
        ListView_SetColumnWidth(lvWatchRules_, 2, wcState);
        ListView_SetColumnWidth(lvWatchRules_, 3, wcAct);
        ListView_SetColumnWidth(lvWatchRules_, 4, wcRate);
        ListView_SetColumnWidth(lvWatchRules_, 5, wcTot);
        ListView_SetColumnWidth(lvWatchRules_, 6, wcShare);
        ListView_SetColumnWidth(lvWatchRules_, 7, wcDown);
        ListView_SetColumnWidth(lvWatchRules_, 8, wcUp);

        int wdSrc = S(60), wdType = S(72), wdProto = S(56), wdTot = S(90), wdDown = S(88), wdUp = S(88);
        int wdRem = std::max<int>(S(320), wAvail - (wdSrc + wdType + wdProto + wdTot + wdDown + wdUp));
        int wdProc = (wdRem * 24) / 100;
        int wdHost = (wdRem * 33) / 100;
        int wdEp   = (wdRem * 23) / 100;
        int wdOut  = wdRem - wdProc - wdHost - wdEp;
        ListView_SetColumnWidth(lvWatchDetail_, 0, wdSrc);
        ListView_SetColumnWidth(lvWatchDetail_, 1, wdType);
        ListView_SetColumnWidth(lvWatchDetail_, 2, wdProc);
        ListView_SetColumnWidth(lvWatchDetail_, 3, wdHost);
        ListView_SetColumnWidth(lvWatchDetail_, 4, wdEp);
        ListView_SetColumnWidth(lvWatchDetail_, 5, wdProto);
        ListView_SetColumnWidth(lvWatchDetail_, 6, wdOut);
        ListView_SetColumnWidth(lvWatchDetail_, 7, wdTot);
        ListView_SetColumnWidth(lvWatchDetail_, 8, wdDown);
        ListView_SetColumnWidth(lvWatchDetail_, 9, wdUp);
    } else if (state_.activeNav == 3) {
        // 设置页：居中最大宽 1080px 响应式 2x2 Bento 网格 + 统一底部保存栏
        int gridW = std::min<int>(cw, S(1080));
        int gx = rcContent_.left + (cw - gridW) / 2;
        int gy = rcContent_.top + S(2);
        int colGap = S(compact ? 14 : 16);
        int rowGap = S(14);
        int barH = S(52);
        int barGap = S(12);

        int availCardsH = std::max<int>(S(380), ch - S(2) - barH - barGap);
        int row1H = std::clamp((availCardsH - rowGap) * 40 / 100, S(162), S(196));
        int row2H = std::clamp(availCardsH - rowGap - row1H, S(230), S(300));
        int colW = (gridW - colGap) / 2;

        rcSetCard1_     = { gx, gy, gx + colW, gy + row1H };
        rcSetCard2_     = { gx + colW + colGap, gy, gx + gridW, gy + row1H };
        rcSetCard3_     = { gx, gy + row1H + rowGap, gx + colW, gy + row1H + rowGap + row2H };
        rcSetCard4_     = { gx + colW + colGap, gy + row1H + rowGap, gx + gridW, gy + row1H + rowGap + row2H };
        rcSetActionBar_ = { gx, rcSetCard3_.bottom + barGap, gx + gridW, rcSetCard3_.bottom + barGap + barH };

        int p = S(20);
        int segPad = S(3);

        // Card 1: 界面与常驻（语言分段坞 + 两个 Fluent 开关行）
        int c1InnerW = (rcSetCard1_.right - rcSetCard1_.left) - p * 2;
        int langDockW = std::min<int>(S(200), c1InnerW - S(96));
        int langY = rcSetCard1_.top + S(58);
        rcSetLangDock_ = { rcSetCard1_.right - p - langDockW, langY, rcSetCard1_.right - p, langY + S(30) };
        int langSegW = (langDockW - segPad * 2) / 2;
        for (int i = 0; i < 2; ++i) {
            int sx = rcSetLangDock_.left + segPad + i * langSegW;
            int ex = (i == 1) ? (rcSetLangDock_.right - segPad) : (sx + langSegW);
            clickRegions_.push_back({ { sx, rcSetLangDock_.top + segPad, ex, rcSetLangDock_.bottom - segPad }, 10, i, {} });
        }

        int swW = S(40), swH = S(22);
        int autoRowY = rcSetCard1_.top + S(98);
        int rowH = S(30);
        rcSetAutoRow_ = { rcSetCard1_.left + p - S(6), autoRowY, rcSetCard1_.right - p + S(6), autoRowY + rowH };
        rcSetAutoToggle_ = { rcSetCard1_.right - p - swW, autoRowY + (rowH - swH) / 2, rcSetCard1_.right - p, autoRowY + (rowH + swH) / 2 };
        clickRegions_.push_back({ rcSetAutoRow_, 11, 0, {} });

        int trayRowY = autoRowY + rowH + S(4);
        rcSetTrayRow_ = { rcSetCard1_.left + p - S(6), trayRowY, rcSetCard1_.right - p + S(6), trayRowY + rowH };
        rcSetTrayToggle_ = { rcSetCard1_.right - p - swW, trayRowY + (rowH - swH) / 2, rcSetCard1_.right - p, trayRowY + (rowH + swH) / 2 };
        clickRegions_.push_back({ rcSetTrayRow_, 12, 0, {} });

        // Card 2: 采集探针（3段运行模式 + 权限胶囊徽章 + 提权按钮 + 提示）
        int c2InnerW = (rcSetCard2_.right - rcSetCard2_.left) - p * 2;
        int probeLblW = S(78);
        int probeDockLeft = rcSetCard2_.left + p + probeLblW;
        int probeDockW = std::max<int>(S(200), c2InnerW - probeLblW);
        int probeY = rcSetCard2_.top + S(58);
        rcSetProbeDock_ = { probeDockLeft, probeY, rcSetCard2_.right - p, probeY + S(30) };
        int probeSegW = (probeDockW - segPad * 2) / 3;
        for (int i = 0; i < 3; ++i) {
            int sx = rcSetProbeDock_.left + segPad + i * probeSegW;
            int ex = (i == 2) ? (rcSetProbeDock_.right - segPad) : (sx + probeSegW);
            clickRegions_.push_back({ { sx, rcSetProbeDock_.top + segPad, ex, rcSetProbeDock_.bottom - segPad }, 13, i, {} });
        }

        int privY = rcSetCard2_.top + S(100);
        bool isAdmin = EtwNetworkProbe::IsAdministrator();
        int elevW = S(132);
        int pillRight = isAdmin ? (rcSetCard2_.right - p) : (rcSetCard2_.right - p - elevW - S(10));
        rcSetAdminPill_ = { probeDockLeft, privY, pillRight, privY + S(30) };
        MoveWindow(btnElevate_, rcSetCard2_.right - p - elevW, privY - S(1), elevW, S(32), TRUE);
        rcSetProbeHint_ = { rcSetCard2_.left + p, privY + S(36), rcSetCard2_.right - p, rcSetCard2_.bottom - S(10) };

        // Card 3: 代理控制接口（2段模式切换 + 现代圆角无边框输入框 + 测试连接 + 结果横幅）
        int c3Left = rcSetCard3_.left + p;
        int c3Right = rcSetCard3_.right - p;
        int epY = rcSetCard3_.top + S(56);
        rcSetEndpointDock_ = { c3Left, epY, c3Right, epY + S(32) };
        int epSegW = ((c3Right - c3Left) - segPad * 2) / 2;
        for (int i = 0; i < 2; ++i) {
            int sx = rcSetEndpointDock_.left + segPad + i * epSegW;
            int ex = (i == 1) ? (rcSetEndpointDock_.right - segPad) : (sx + epSegW);
            clickRegions_.push_back({ { sx, rcSetEndpointDock_.top + segPad, ex, rcSetEndpointDock_.bottom - segPad }, 14, i, {} });
        }

        int lblW = S(68);
        int portLblW = S(42);
        int fieldH = S(30);
        int hostY = epY + S(44);
        int fieldsAvail = std::max<int>(S(180), (c3Right - c3Left) - lblW - portLblW - S(16));
        int hostBoxW = (fieldsAvail * 66) / 100;
        int portBoxW = fieldsAvail - hostBoxW;

        rcSetHostBox_ = { c3Left + lblW, hostY, c3Left + lblW + hostBoxW, hostY + fieldH };
        rcSetPortBox_ = { c3Right - portBoxW, hostY, c3Right, hostY + fieldH };
        MoveWindow(edtSetHost_, rcSetHostBox_.left + S(10), rcSetHostBox_.top + S(6), std::max<int>(S(40), hostBoxW - S(20)), S(19), TRUE);
        MoveWindow(edtSetPort_, rcSetPortBox_.left + S(10), rcSetPortBox_.top + S(6), std::max<int>(S(30), portBoxW - S(20)), S(19), TRUE);

        int secY = hostY + fieldH + S(12);
        rcSetSecretBox_ = { c3Left + lblW, secY, c3Right, secY + fieldH };
        MoveWindow(edtSetSecret_, rcSetSecretBox_.left + S(10), rcSetSecretBox_.top + S(6), std::max<int>(S(60), (rcSetSecretBox_.right - rcSetSecretBox_.left) - S(20)), S(19), TRUE);

        int testY = secY + fieldH + S(14);
        int testBtnW = S(116);
        MoveWindow(btnTestConn_, c3Left, testY, testBtnW, S(32), TRUE);
        rcSetTestBox_ = { c3Left + testBtnW + S(10), testY, c3Right, std::max<LONG>(testY + S(32), rcSetCard3_.bottom - S(14)) };

        // Card 4: 数据管理（6段自动清理 + 现代日期输入/日历弹层 + 数据维护操作）
        int c4Left = rcSetCard4_.left + p;
        int c4Right = rcSetCard4_.right - p;
        int apDockY = rcSetCard4_.top + S(74);
        rcSetAutoPruneDock_ = { c4Left, apDockY, c4Right, apDockY + S(30) };
        int apSegW = ((c4Right - c4Left) - segPad * 2) / 6;
        for (int i = 0; i < 6; ++i) {
            int sx = rcSetAutoPruneDock_.left + segPad + i * apSegW;
            int ex = (i == 5) ? (rcSetAutoPruneDock_.right - segPad) : (sx + apSegW);
            clickRegions_.push_back({ { sx, rcSetAutoPruneDock_.top + segPad, ex, rcSetAutoPruneDock_.bottom - segPad }, 15, i, {} });
        }

        int mpY = apDockY + S(58);
        int pruneBtnW = S(112);
        int dateBoxW = std::min<int>(S(192), (c4Right - c4Left) - pruneBtnW - S(12));
        rcSetDateBox_ = { c4Left, mpY, c4Left + dateBoxW, mpY + S(32) };
        rcSetDateCalBtn_ = { rcSetDateBox_.right - S(30), rcSetDateBox_.top + S(3), rcSetDateBox_.right - S(4), rcSetDateBox_.bottom - S(3) };
        clickRegions_.push_back({ rcSetDateCalBtn_, 16, 0, {} });
        MoveWindow(edtSetManualDate_, rcSetDateBox_.left + S(10), rcSetDateBox_.top + S(7), std::max<int>(S(80), (rcSetDateCalBtn_.left - rcSetDateBox_.left) - S(14)), S(19), TRUE);
        MoveWindow(btnManualPrune_, rcSetDateBox_.right + S(12), mpY, pruneBtnW, S(32), TRUE);

        int maintY = std::max<int>(mpY + S(54), rcSetCard4_.bottom - S(46));
        int openW = S(138);
        int clrW = S(122);
        MoveWindow(btnOpenDir_, c4Left, maintY, openW, S(32), TRUE);
        MoveWindow(btnClearDb_, c4Left + openW + S(12), maintY, clrW, S(32), TRUE);

        // 底部统一操作栏：右侧主保存按钮
        int saveW = S(124);
        int saveH = S(34);
        MoveWindow(btnSaveSet_, rcSetActionBar_.right - S(18) - saveW, rcSetActionBar_.top + (barH - saveH) / 2, saveW, saveH, TRUE);
    }
}

void MainWindow::OnPaint() {
    PAINTSTRUCT ps{};
    HDC hdc = BeginPaint(hwnd_, &ps);
    RECT rc{};
    GetClientRect(hwnd_, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) {
        EndPaint(hwnd_, &ps);
        return;
    }

    HDC memDc = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, w, h);
    HGDIOBJ oldBmp = SelectObject(memDc, bmp);

    FillRect(memDc, &rc, res_.brCanvas);
    SetBkMode(memDc, TRANSPARENT);

    {
        Gdiplus::Graphics g(memDc);
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);

        PaintTopCommandBar(memDc, g);

        if (state_.activeNav == 0) PaintOverviewCanvas(memDc, g);
        else if (state_.activeNav == 1) PaintAuditCanvas(memDc, g);
        else if (state_.activeNav == 2) PaintWatchlistCanvas(memDc, g);
        else if (state_.activeNav == 3) PaintSettingsCanvas(memDc, g);
    }

    BitBlt(hdc, 0, 0, w, h, memDc, 0, 0, SRCCOPY);
    SelectObject(memDc, oldBmp);
    DeleteObject(bmp);
    DeleteDC(memDc);
    EndPaint(hwnd_, &ps);
}

void MainWindow::PaintTopCommandBar(HDC hdc, Gdiplus::Graphics& g) {
    auto S = [&](int px) { return res_.S(px); };
    float sf = res_.Sf(1.0f);

    FillRect(hdc, &rcTopBar_, res_.brSurface);
    HPEN sep = CreatePen(PS_SOLID, 1, ThemePalette::BorderSubtle);
    HGDIOBJ oldPen = SelectObject(hdc, sep);
    MoveToEx(hdc, 0, rcTopBar_.bottom - 1, nullptr);
    LineTo(hdc, rcTopBar_.right, rcTopBar_.bottom - 1);
    SelectObject(hdc, oldPen);
    DeleteObject(sep);

    // 1. 左侧品牌徽标与名称
    float logoSz = 26.0f * sf;
    float logoX = 20.0f * sf;
    float logoY = (static_cast<float>(rcTopBar_.bottom) - logoSz) * 0.5f;
    DrawVectorIcon(g, VectorIconId::Logo, logoX, logoY, logoSz, ThemePalette::Accent, 1.8f * sf);

    RECT brandRc{ S(54), 0, S(154), rcTopBar_.bottom };
    HGDIOBJ oldFont = SelectObject(hdc, res_.fontBrand);
    SetTextColor(hdc, ThemePalette::TextPrimary);
    DrawTextW(hdc, L"TrafficLens", -1, &brandRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // 2. 紧凑探针状态胶囊
    bool pillHovered = false;
    for (size_t i = 0; i < clickRegions_.size(); ++i) {
        if (clickRegions_[i].kind == 7 && static_cast<int>(i) == hoveredRegionIdx_) pillHovered = true;
    }
    bool anyConnected = (liveSummary_.proxyEnabled && liveSummary_.proxyConnected) ||
                        (liveSummary_.etwEnabled && liveSummary_.etwConnected);
    COLORREF dotCol = anyConnected ? ThemePalette::Emerald : ThemePalette::Amber;
    DrawRoundRectAA(g, rcProbePill_, 14.0f * sf,
        ToGpColor(pillHovered ? ThemePalette::BgMuted : ThemePalette::BgSurfaceAlt),
        ToGpColor(ThemePalette::BorderSubtle), 1.0f);

    float dotR = 3.5f * sf;
    float dotCx = static_cast<float>(rcProbePill_.left) + 12.0f * sf;
    float dotCy = (static_cast<float>(rcProbePill_.top) + static_cast<float>(rcProbePill_.bottom)) * 0.5f;
    Gdiplus::SolidBrush halo(ToGpColor(dotCol, 60));
    g.FillEllipse(&halo, dotCx - dotR * 1.9f, dotCy - dotR * 1.9f, dotR * 3.8f, dotR * 3.8f);
    Gdiplus::SolidBrush dotBr(ToGpColor(dotCol));
    g.FillEllipse(&dotBr, dotCx - dotR, dotCy - dotR, dotR * 2.0f, dotR * 2.0f);

    std::wstring probeLbl;
    if (liveSummary_.proxyEnabled && liveSummary_.etwEnabled) {
        probeLbl = Localization::TW("Status.Proxy") + L" + ETW";
    } else if (liveSummary_.etwEnabled) {
        probeLbl = L"ETW · " + Localization::TW(liveSummary_.etwConnected ? "Status.Running" : (EtwNetworkProbe::IsAdministrator() ? "Status.Waiting" : "Status.NeedAdmin"));
    } else {
        probeLbl = Localization::TW("Status.Proxy") + L" · " + Localization::TW(liveSummary_.proxyConnected ? "Status.Connected" : "Status.Waiting");
    }
    RECT pTxtRc{ rcProbePill_.left + S(22), rcProbePill_.top, rcProbePill_.right - S(8), rcProbePill_.bottom };
    SelectObject(hdc, res_.fontSmall);
    SetTextColor(hdc, ThemePalette::TextBody);
    DrawTextW(hdc, probeLbl.c_str(), -1, &pTxtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    // 3. 居中 Fluent 2 导航分段坞
    DrawRoundRectAA(g, rcNavDock_, 10.0f * sf, ToGpColor(ThemePalette::BgDockTrack), ToGpColor(ThemePalette::BorderSubtle, 120), 1.0f);

    static constexpr const char* NavKeys[4] = { "Nav.Overview", "Nav.Audit", "Nav.Watchlist", "Nav.Settings" };
    static constexpr VectorIconId NavIcons[4] = {
        VectorIconId::Overview, VectorIconId::Audit, VectorIconId::Watchlist, VectorIconId::Settings
    };

    for (size_t i = 0; i < clickRegions_.size(); ++i) {
        const auto& r = clickRegions_[i];
        if (r.kind != 1) continue;
        bool active = (state_.activeNav == r.index);
        bool hovered = (static_cast<int>(i) == hoveredRegionIdx_);

        if (active) {
            RECT sh{ r.rect.left, r.rect.top + 1, r.rect.right, r.rect.bottom + 1 };
            DrawRoundRectAA(g, sh, 8.0f * sf, Gdiplus::Color(18, 15, 23, 42), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            DrawRoundRectAA(g, r.rect, 8.0f * sf, ToGpColor(ThemePalette::BgSurface), Gdiplus::Color(140, 226, 232, 240), 1.0f);
        } else if (hovered) {
            DrawRoundRectAA(g, r.rect, 8.0f * sf, Gdiplus::Color(150, 255, 255, 255), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        }

        std::wstring lbl = Localization::TW(NavKeys[r.index]);
        SelectObject(hdc, active ? res_.fontMedium : res_.fontRegular);
        SIZE txtSz{};
        GetTextExtentPoint32W(hdc, lbl.c_str(), static_cast<int>(lbl.size()), &txtSz);

        float iconSz = 14.0f * sf;
        float iconGap = 6.0f * sf;
        float totalW = iconSz + iconGap + static_cast<float>(txtSz.cx);
        float sx = static_cast<float>(r.rect.left) + (static_cast<float>(r.rect.right - r.rect.left) - totalW) * 0.5f;
        float iy = static_cast<float>(r.rect.top) + (static_cast<float>(r.rect.bottom - r.rect.top) - iconSz) * 0.5f;

        DrawVectorIcon(g, NavIcons[r.index], sx, iy, iconSz,
            active ? ThemePalette::Accent : ThemePalette::TextSecondary, 1.6f * sf);

        RECT tr{ static_cast<LONG>(std::round(sx + iconSz + iconGap)), r.rect.top, r.rect.right - 2, r.rect.bottom };
        SetTextColor(hdc, active ? ThemePalette::TextPrimary : ThemePalette::TextSecondary);
        DrawTextW(hdc, lbl.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }

    // 4. 右侧 4 段式时间周期快速切换（非设置页显示）
    if (state_.activeNav != 3) {
        DrawRoundRectAA(g, rcRangeDock_, 8.0f * sf, ToGpColor(ThemePalette::BgDockTrack), ToGpColor(ThemePalette::BorderSubtle, 120), 1.0f);
        static constexpr const char* RangeKeys[4] = {
            "Toolbar.Range.Today", "Toolbar.Range.7d", "Toolbar.Range.30d", "Toolbar.Range.All"
        };
        for (size_t i = 0; i < clickRegions_.size(); ++i) {
            const auto& r = clickRegions_[i];
            if (r.kind != 5) continue;
            bool active = (state_.rangeIndex == r.index);
            bool hovered = (static_cast<int>(i) == hoveredRegionIdx_);
            if (active) {
                DrawRoundRectAA(g, r.rect, 6.0f * sf, ToGpColor(ThemePalette::BgSurface), Gdiplus::Color(150, 226, 232, 240), 1.0f);
            } else if (hovered) {
                DrawRoundRectAA(g, r.rect, 6.0f * sf, Gdiplus::Color(140, 255, 255, 255), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            }
            SelectObject(hdc, active ? res_.fontHeader : res_.fontSmall);
            SetTextColor(hdc, active ? ThemePalette::TextPrimary : ThemePalette::TextSecondary);
            std::wstring lbl = Localization::TW(RangeKeys[r.index]);
            DrawTextW(hdc, lbl.c_str(), -1, const_cast<LPRECT>(&r.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
    }

    SelectObject(hdc, oldFont);
}

void MainWindow::PaintOverviewCanvas(HDC hdc, Gdiplus::Graphics& g) {
    auto S = [&](int px) { return res_.S(px); };
    float sf = res_.Sf(1.0f);
    HGDIOBJ oldFont = SelectObject(hdc, res_.fontRegular);

    // 1. 左侧：统一口径 KPI 矩阵卡片
    DrawElevatedCard(g, rcScopeMatrixCard_, 14.0f * sf);

    int64_t proxyTotal = overviewStats_.ProxyTotalBytes();
    int64_t allTotal = proxyTotal + overviewStats_.directBytes + overviewStats_.systemEtwBytes;

    for (size_t i = 0; i < clickRegions_.size(); ++i) {
        const auto& reg = clickRegions_[i];
        if (reg.kind != 2) continue;

        bool selected = (state_.scope == reg.tag);
        bool hovered = (static_cast<int>(i) == hoveredRegionIdx_);

        COLORREF accentCol = ThemePalette::TextPrimary;
        COLORREF softFill  = ThemePalette::BgMuted;
        COLORREF badgeBg   = ThemePalette::BgDockTrack;
        VectorIconId icon  = VectorIconId::Layers;
        std::wstring label;
        int64_t valBytes = 0;

        if (reg.tag == "ALL") {
            label = Localization::TW("Kpi.AllTotal");
            valBytes = allTotal;
            accentCol = ThemePalette::TextPrimary;
            softFill  = ThemePalette::BgSurfaceAlt;
            badgeBg   = ThemePalette::BgDockTrack;
            icon      = VectorIconId::Layers;
        } else if (reg.tag == "PROXY") {
            label = Localization::TW("Kpi.ProxyTotal");
            valBytes = proxyTotal;
            accentCol = ThemePalette::Accent;
            softFill  = ThemePalette::AccentSoft;
            badgeBg   = ThemePalette::AccentPillBg;
            icon      = VectorIconId::Globe;
        } else if (reg.tag == "DIRECT") {
            label = Localization::TW("Kpi.DirectTotal");
            valBytes = overviewStats_.directBytes;
            accentCol = ThemePalette::Green;
            softFill  = ThemePalette::GreenSoft;
            badgeBg   = ThemePalette::GreenPillBg;
            icon      = VectorIconId::Direct;
        } else if (reg.tag == "SYSTEM") {
            label = Localization::TW("Kpi.SystemTotal");
            valBytes = overviewStats_.systemEtwBytes;
            accentCol = ThemePalette::Purple;
            softFill  = ThemePalette::PurpleSoft;
            badgeBg   = ThemePalette::PurplePillBg;
            icon      = VectorIconId::Shield;
        }

        if (selected) {
            DrawRoundRectAA(g, reg.rect, 10.0f * sf, ToGpColor(softFill), ToGpColor(accentCol, 150), 1.5f);
        } else if (hovered) {
            DrawRoundRectAA(g, reg.rect, 10.0f * sf, ToGpColor(ThemePalette::BgHover), ToGpColor(ThemePalette::BorderSubtle), 1.0f);
        }

        // 图标徽章 + 口径名称 + 占比标签
        int padX = S(14);
        float badgeSz = 22.0f * sf;
        float bx = static_cast<float>(reg.rect.left + padX);
        float by = static_cast<float>(reg.rect.top + S(12));
        Gdiplus::SolidBrush bbr(ToGpColor(badgeBg));
        g.FillEllipse(&bbr, bx, by, badgeSz, badgeSz);
        DrawVectorIcon(g, icon, bx + 4.5f * sf, by + 4.5f * sf, 13.0f * sf, accentCol, 1.5f * sf);

        int pctReserveW = S(12);
        if (reg.tag != "ALL" && allTotal > 0) {
            double pct = static_cast<double>(valBytes) * 100.0 / static_cast<double>(allTotal);
            std::wstring pctStr = FmtShareW(pct);
            SelectObject(hdc, res_.fontKpiPct);
            SIZE pctSz{};
            GetTextExtentPoint32W(hdc, pctStr.c_str(), static_cast<int>(pctStr.size()), &pctSz);
            int pctW = pctSz.cx + S(4);
            pctReserveW = pctW + S(16);
            RECT pctRc{ reg.rect.right - S(12) - pctW, reg.rect.top + S(10), reg.rect.right - S(12), reg.rect.top + S(36) };
            SetTextColor(hdc, accentCol);
            DrawTextW(hdc, pctStr.c_str(), -1, &pctRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        }

        RECT lblRc{
            reg.rect.left + padX + S(28),
            reg.rect.top + S(12),
            std::max<LONG>(reg.rect.left + padX + S(36), reg.rect.right - pctReserveW),
            reg.rect.top + S(34)
        };
        SelectObject(hdc, res_.fontSmall);
        SetTextColor(hdc, ThemePalette::TextSecondary);
        DrawTextW(hdc, label.c_str(), -1, &lblRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        RECT valRc{ reg.rect.left + padX, reg.rect.top + S(42), reg.rect.right - S(10), reg.rect.bottom - S(10) };
        SelectObject(hdc, res_.fontKpi);
        SetTextColor(hdc, selected || reg.tag == "ALL" ? accentCol : ThemePalette::TextPrimary);
        DrawTextW(hdc, FormatBytesW(valBytes).c_str(), -1, &valRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    // 2. 右侧：实时吞吐波形遥测卡
    DrawElevatedCard(g, rcSparklineCard_, 14.0f * sf);
    int spPad = S(16);
    int topRowY = rcSparklineCard_.top + S(12);
    int midX = (rcSparklineCard_.left + rcSparklineCard_.right) / 2;

    // 左半：下载速率
    DrawVectorIcon(g, VectorIconId::DownArrow, static_cast<float>(rcSparklineCard_.left + spPad), static_cast<float>(topRowY + S(4)), 13.0f * sf, ThemePalette::Emerald, 1.8f * sf);
    RECT dnValRc{ rcSparklineCard_.left + spPad + S(18), topRowY, midX - S(6), topRowY + S(22) };
    SelectObject(hdc, res_.fontKpiSm);
    SetTextColor(hdc, ThemePalette::TextPrimary);
    DrawTextW(hdc, FormatRateW(liveSummary_.liveDownloadBps).c_str(), -1, &dnValRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    // 右半：上传速率
    DrawVectorIcon(g, VectorIconId::UpArrow, static_cast<float>(midX + S(6)), static_cast<float>(topRowY + S(4)), 13.0f * sf, ThemePalette::Indigo, 1.8f * sf);
    RECT upValRc{ midX + S(24), topRowY, rcSparklineCard_.right - spPad, topRowY + S(22) };
    SetTextColor(hdc, ThemePalette::TextBody);
    DrawTextW(hdc, FormatRateW(liveSummary_.liveUploadBps).c_str(), -1, &upValRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    RECT sparkRc{ rcSparklineCard_.left + spPad, rcSparklineCard_.top + S(40), rcSparklineCard_.right - spPad, rcSparklineCard_.bottom - S(10) };
    DrawSparklineChart(g, sparkRc, rateHistory_, res_.dpi);

    // 3. 左下主体：全高流量消耗排行卡片
    DrawElevatedCard(g, rcOvRankCard_, 14.0f * sf);
    DrawVectorIcon(g, VectorIconId::Audit, static_cast<float>(rcOvRankCard_.left + S(16)), static_cast<float>(rcOvRankCard_.top + S(16)), 15.0f * sf, ThemePalette::Accent, 1.8f * sf);
    RECT rankTitleRc{ rcOvRankCard_.left + S(38), rcOvRankCard_.top + S(10), rcOvModeDock_.left - S(10), rcOvRankCard_.top + S(38) };
    SelectObject(hdc, res_.fontSection);
    SetTextColor(hdc, ThemePalette::TextPrimary);
    DrawTextW(hdc, Localization::TW("Overview.RankTitle").c_str(), -1, &rankTitleRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // 分段模式坞
    DrawRoundRectAA(g, rcOvModeDock_, 8.0f * sf, ToGpColor(ThemePalette::BgDockTrack), ToGpColor(ThemePalette::BorderSubtle, 120), 1.0f);
    static constexpr const char* ModeKeys[3] = { "Overview.Mode.Combined", "Overview.Mode.Process", "Overview.Mode.Host" };
    for (size_t i = 0; i < clickRegions_.size(); ++i) {
        const auto& reg = clickRegions_[i];
        if (reg.kind != 3) continue;
        bool active = (state_.overviewMode == reg.index);
        bool hovered = (static_cast<int>(i) == hoveredRegionIdx_);
        if (active) {
            DrawRoundRectAA(g, reg.rect, 6.0f * sf, ToGpColor(ThemePalette::BgSurface), Gdiplus::Color(150, 226, 232, 240), 1.0f);
        } else if (hovered) {
            DrawRoundRectAA(g, reg.rect, 6.0f * sf, Gdiplus::Color(140, 255, 255, 255), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        }
        SelectObject(hdc, active ? res_.fontHeader : res_.fontSmall);
        SetTextColor(hdc, active ? ThemePalette::TextPrimary : ThemePalette::TextSecondary);
        DrawTextW(hdc, Localization::TW(ModeKeys[reg.index]).c_str(), -1, const_cast<LPRECT>(&reg.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // 自定义限额下拉胶囊（Top 20 ⌄）
    bool limHover = false;
    for (size_t i = 0; i < clickRegions_.size(); ++i) {
        if (clickRegions_[i].kind == 6 && static_cast<int>(i) == hoveredRegionIdx_) limHover = true;
    }
    DrawRoundRectAA(g, rcOvLimitPill_, 8.0f * sf,
        ToGpColor(limHover ? ThemePalette::BgMuted : ThemePalette::BgSurface),
        ToGpColor(ThemePalette::BorderStrong), 1.0f);
    RECT limTxtRc{ rcOvLimitPill_.left + S(10), rcOvLimitPill_.top, rcOvLimitPill_.right - S(20), rcOvLimitPill_.bottom };
    SelectObject(hdc, res_.fontSmall);
    SetTextColor(hdc, ThemePalette::TextPrimary);
    DrawTextW(hdc, GetSelectedLimitLabelW().c_str(), -1, &limTxtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    DrawVectorIcon(g, VectorIconId::ChevronDown,
        static_cast<float>(rcOvLimitPill_.right - S(18)),
        static_cast<float>(rcOvLimitPill_.top) + (static_cast<float>(rcOvLimitPill_.bottom - rcOvLimitPill_.top) - 10.0f * sf) * 0.5f,
        10.0f * sf, ThemePalette::TextSecondary, 1.5f * sf);

    // 第 2 行：概览排行圆角搜索筛选框 + 矢量放大镜 + 清除按钮 + 命中计数
    DrawRoundRectAA(g, rcOvSearchBox_, 8.0f * sf, ToGpColor(ThemePalette::BgSurfaceAlt), ToGpColor(ThemePalette::BorderStrong), 1.0f);
    float ovSrchIcon = 12.5f * sf;
    DrawVectorIcon(g, VectorIconId::Search,
        static_cast<float>(rcOvSearchBox_.left) + 10.0f * sf,
        static_cast<float>(rcOvSearchBox_.top) + (static_cast<float>(rcOvSearchBox_.bottom - rcOvSearchBox_.top) - ovSrchIcon) * 0.5f,
        ovSrchIcon, ThemePalette::TextMuted, 1.5f * sf);
    if (!state_.overviewSearch.empty()) {
        bool clrHover = false;
        for (size_t i = 0; i < clickRegions_.size(); ++i) {
            if (clickRegions_[i].kind == 8 && static_cast<int>(i) == hoveredRegionIdx_) clrHover = true;
        }
        if (clrHover) {
            DrawRoundRectAA(g, rcOvClearBtn_, 5.0f * sf, ToGpColor(ThemePalette::BgDockTrack), ToGpColor(ThemePalette::BgDockTrack, 0), 0.0f);
        }
        float cxSz = 10.0f * sf;
        DrawVectorIcon(g, VectorIconId::Close,
            static_cast<float>(rcOvClearBtn_.left) + (static_cast<float>(rcOvClearBtn_.right - rcOvClearBtn_.left) - cxSz) * 0.5f,
            static_cast<float>(rcOvClearBtn_.top) + (static_cast<float>(rcOvClearBtn_.bottom - rcOvClearBtn_.top) - cxSz) * 0.5f,
            cxSz, clrHover ? ThemePalette::TextPrimary : ThemePalette::TextMuted, 1.5f * sf);
    }
    size_t ovCount = (state_.overviewMode == 0) ? ovTreeData_.size() : ovSingleData_.size();
    std::wstring ovCntText = state_.overviewSearch.empty()
        ? Localization::F1W("Overview.ResultCount", std::to_wstring(ovCount))
        : Localization::F1W("Overview.FilteredCount", std::to_wstring(ovCount));
    SelectObject(hdc, res_.fontSmall);
    SetTextColor(hdc, state_.overviewSearch.empty() ? ThemePalette::TextMuted : ThemePalette::Accent);
    DrawTextW(hdc, ovCntText.c_str(), -1, &rcOvCountLbl_, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    // 4. 右侧双堆叠实时卡片（实时下载 / 实时上传）
    auto drawLiveHeader = [&](const RECT& cardRc, VectorIconId ic, COLORREF accent, COLORREF badgeBg, std::string_view key) {
        DrawElevatedCard(g, cardRc, 14.0f * sf);
        float bSz = 22.0f * sf;
        float bx = static_cast<float>(cardRc.left + S(14));
        float by = static_cast<float>(cardRc.top + S(11));
        Gdiplus::SolidBrush bbr(ToGpColor(badgeBg));
        g.FillEllipse(&bbr, bx, by, bSz, bSz);
        DrawVectorIcon(g, ic, bx + 4.5f * sf, by + 4.5f * sf, 13.0f * sf, accent, 1.7f * sf);

        RECT tr{ cardRc.left + S(44), cardRc.top + S(10), cardRc.right - S(16), cardRc.top + S(36) };
        SelectObject(hdc, res_.fontSection);
        SetTextColor(hdc, ThemePalette::TextPrimary);
        DrawTextW(hdc, Localization::TW(key).c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    };

    drawLiveHeader(rcLiveDownCard_, VectorIconId::DownArrow, ThemePalette::Green,  ThemePalette::GreenPillBg,  "Overview.LiveDownload");
    drawLiveHeader(rcLiveUpCard_,   VectorIconId::UpArrow,   ThemePalette::Indigo, ThemePalette::PurplePillBg, "Overview.LiveUpload");

    SelectObject(hdc, oldFont);
}

void MainWindow::PaintAuditCanvas(HDC hdc, Gdiplus::Graphics& g) {
    float sf = res_.Sf(1.0f);
    DrawElevatedCard(g, rcAuditCard_, 14.0f * sf);

    // 7 维度 Fluent 分段坞
    DrawRoundRectAA(g, rcAuditDimDock_, 9.0f * sf, ToGpColor(ThemePalette::BgDockTrack), ToGpColor(ThemePalette::BorderSubtle, 120), 1.0f);
    static constexpr const char* DimKeys[7] = {
        "Audit.Dim.Process", "Audit.Dim.Host", "Audit.Dim.Ip",
        "Audit.Dim.Port", "Audit.Dim.Rule", "Audit.Dim.Outbound", "Audit.Dim.Live"
    };
    HGDIOBJ of = SelectObject(hdc, res_.fontSmall);
    for (size_t i = 0; i < clickRegions_.size(); ++i) {
        const auto& reg = clickRegions_[i];
        if (reg.kind != 4) continue;
        bool active = (state_.auditDim == reg.index);
        bool hovered = (static_cast<int>(i) == hoveredRegionIdx_);
        if (active) {
            DrawRoundRectAA(g, reg.rect, 7.0f * sf, ToGpColor(ThemePalette::BgSurface), Gdiplus::Color(150, 226, 232, 240), 1.0f);
        } else if (hovered) {
            DrawRoundRectAA(g, reg.rect, 7.0f * sf, Gdiplus::Color(140, 255, 255, 255), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        }
        SelectObject(hdc, active ? res_.fontHeader : res_.fontSmall);
        SetTextColor(hdc, active ? ThemePalette::Accent : ThemePalette::TextSecondary);
        DrawTextW(hdc, Localization::TW(DimKeys[reg.index]).c_str(), -1, const_cast<LPRECT>(&reg.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    SelectObject(hdc, of);

    // 现代无凹陷圆角搜索框 + 矢量放大镜图标 + 清除按钮
    DrawRoundRectAA(g, rcAuditSearchBox_, 9.0f * sf, ToGpColor(ThemePalette::BgSurfaceAlt), ToGpColor(ThemePalette::BorderStrong), 1.0f);
    float iconSz = 13.5f * sf;
    DrawVectorIcon(g, VectorIconId::Search,
        static_cast<float>(rcAuditSearchBox_.left) + 11.0f * sf,
        static_cast<float>(rcAuditSearchBox_.top) + (static_cast<float>(rcAuditSearchBox_.bottom - rcAuditSearchBox_.top) - iconSz) * 0.5f,
        iconSz, ThemePalette::TextMuted, 1.6f * sf);
    if (!state_.auditSearch.empty()) {
        bool clrHover = false;
        for (size_t i = 0; i < clickRegions_.size(); ++i) {
            if (clickRegions_[i].kind == 9 && static_cast<int>(i) == hoveredRegionIdx_) clrHover = true;
        }
        if (clrHover) {
            DrawRoundRectAA(g, rcAuditClearBtn_, 5.0f * sf, ToGpColor(ThemePalette::BgDockTrack), ToGpColor(ThemePalette::BgDockTrack, 0), 0.0f);
        }
        float cxSz = 10.0f * sf;
        DrawVectorIcon(g, VectorIconId::Close,
            static_cast<float>(rcAuditClearBtn_.left) + (static_cast<float>(rcAuditClearBtn_.right - rcAuditClearBtn_.left) - cxSz) * 0.5f,
            static_cast<float>(rcAuditClearBtn_.top) + (static_cast<float>(rcAuditClearBtn_.bottom - rcAuditClearBtn_.top) - cxSz) * 0.5f,
            cxSz, clrHover ? ThemePalette::TextPrimary : ThemePalette::TextMuted, 1.5f * sf);
    }
}

void MainWindow::PaintWatchlistCanvas(HDC hdc, Gdiplus::Graphics& g) {
    auto S = [&](int px) { return res_.S(px); };
    float sf = res_.Sf(1.0f);
    DrawElevatedCard(g, rcWatchTopCard_, 14.0f * sf);
    DrawElevatedCard(g, rcWatchBotCard_, 14.0f * sf);

    float bSz = 24.0f * sf;
    float bx = static_cast<float>(rcWatchTopCard_.left + S(16));
    float by = static_cast<float>(rcWatchTopCard_.top + S(15));
    Gdiplus::SolidBrush bbr(ToGpColor(ThemePalette::AccentPillBg));
    g.FillEllipse(&bbr, bx, by, bSz, bSz);
    DrawVectorIcon(g, VectorIconId::Watchlist, bx + 5.0f * sf, by + 5.0f * sf, 14.0f * sf, ThemePalette::Accent, 1.6f * sf);

    HGDIOBJ of = SelectObject(hdc, res_.fontSection);
    SetTextColor(hdc, ThemePalette::TextPrimary);
    RECT r1{ rcWatchTopCard_.left + S(48), rcWatchTopCard_.top + S(13), rcWatchTopCard_.left + S(320), rcWatchTopCard_.top + S(43) };
    DrawTextW(hdc, Localization::TW("Watch.RulesTitle").c_str(), -1, &r1, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    std::wstring detailTitle = Localization::TW("Watch.DetailEmpty");
    int selIdx = FindSelectedWatchIndex();
    if (selIdx >= 0 && selIdx < static_cast<int>(watchRulesData_.size())) {
        detailTitle = Localization::F1W("Watch.DetailSelected", Utf8ToWide(watchRulesData_[selIdx].rule.name));
    }
    RECT r2{ rcWatchBotCard_.left + S(18), rcWatchBotCard_.top + S(12), rcWatchBotCard_.right - S(18), rcWatchBotCard_.top + S(40) };
    DrawTextW(hdc, detailTitle.c_str(), -1, &r2, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    SelectObject(hdc, of);
}

void MainWindow::PaintSettingsCanvas(HDC hdc, Gdiplus::Graphics& g) {
    auto S = [&](int px) { return res_.S(px); };
    float sf = res_.Sf(1.0f);
    int p = S(20);
    HGDIOBJ oldFont = SelectObject(hdc, res_.fontRegular);

    auto drawCardHeader = [&](const RECT& rc, VectorIconId ic, COLORREF accent, COLORREF bgPill, std::string_view titleKey) {
        DrawElevatedCard(g, rc, 14.0f * sf);
        float bSz = 26.0f * sf;
        float bx = static_cast<float>(rc.left + p);
        float by = static_cast<float>(rc.top + S(14));
        Gdiplus::SolidBrush bbr(ToGpColor(bgPill));
        g.FillEllipse(&bbr, bx, by, bSz, bSz);
        DrawVectorIcon(g, ic, bx + 5.5f * sf, by + 5.5f * sf, 15.0f * sf, accent, 1.6f * sf);

        RECT tr{ rc.left + p + S(34), rc.top + S(13), rc.right - p, rc.top + S(41) };
        SelectObject(hdc, res_.fontSection);
        SetTextColor(hdc, ThemePalette::TextPrimary);
        DrawTextW(hdc, Localization::TW(titleKey).c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        Gdiplus::Pen divPen(ToGpColor(ThemePalette::Hairline), 1.0f);
        float divY = static_cast<float>(rc.top + S(46));
        g.DrawLine(&divPen, static_cast<float>(rc.left + p), divY, static_cast<float>(rc.right - p), divY);
    };

    auto drawSegDock = [&](const RECT& dockRc, int kind, int activeIdx, const std::vector<std::wstring>& labels, bool useAccentText = false) {
        DrawRoundRectAA(g, dockRc, 8.0f * sf, ToGpColor(ThemePalette::BgDockTrack), ToGpColor(ThemePalette::BorderSubtle, 120), 1.0f);
        for (size_t i = 0; i < clickRegions_.size(); ++i) {
            const auto& reg = clickRegions_[i];
            if (reg.kind != kind) continue;
            bool active = (reg.index == activeIdx);
            bool hovered = (static_cast<int>(i) == hoveredRegionIdx_);
            if (active) {
                RECT sh{ reg.rect.left, reg.rect.top + 1, reg.rect.right, reg.rect.bottom + 1 };
                DrawRoundRectAA(g, sh, 6.0f * sf, Gdiplus::Color(16, 15, 23, 42), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                DrawRoundRectAA(g, reg.rect, 6.0f * sf, ToGpColor(ThemePalette::BgSurface), Gdiplus::Color(150, 226, 232, 240), 1.0f);
            } else if (hovered) {
                DrawRoundRectAA(g, reg.rect, 6.0f * sf, Gdiplus::Color(150, 255, 255, 255), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            }
            SelectObject(hdc, active ? res_.fontHeader : res_.fontSmall);
            SetTextColor(hdc, active ? (useAccentText ? ThemePalette::Accent : ThemePalette::TextPrimary) : ThemePalette::TextSecondary);
            if (reg.index >= 0 && reg.index < static_cast<int>(labels.size())) {
                DrawTextW(hdc, labels[static_cast<size_t>(reg.index)].c_str(), -1, const_cast<LPRECT>(&reg.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            }
        }
    };

    auto isRegionHovered = [&](int kind) {
        return hoveredRegionIdx_ >= 0 && hoveredRegionIdx_ < static_cast<int>(clickRegions_.size()) &&
               clickRegions_[static_cast<size_t>(hoveredRegionIdx_)].kind == kind;
    };

    // ---------------- Card 1: 界面与常驻 ----------------
    drawCardHeader(rcSetCard1_, VectorIconId::Appearance, ThemePalette::Accent, ThemePalette::AccentPillBg, "Settings.AppearanceSection");
    {
        RECT lblRc{ rcSetCard1_.left + p, rcSetLangDock_.top, rcSetLangDock_.left - S(10), rcSetLangDock_.bottom };
        SelectObject(hdc, res_.fontRegular);
        SetTextColor(hdc, ThemePalette::TextBody);
        DrawTextW(hdc, Localization::TW("Settings.LanguageLabel").c_str(), -1, &lblRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        drawSegDock(rcSetLangDock_, 10, setLangIdx_, { L"简体中文", L"English" }, true);

        auto drawToggleRow = [&](const RECT& rowRc, const RECT& swRc, int kind, std::string_view key, bool checked) {
            bool hov = isRegionHovered(kind);
            if (hov) {
                DrawRoundRectAA(g, rowRc, 8.0f * sf, ToGpColor(ThemePalette::BgHover), ToGpColor(ThemePalette::BorderSubtle, 120), 1.0f);
            }
            RECT txtRc{ rcSetCard1_.left + p, rowRc.top, swRc.left - S(12), rowRc.bottom };
            SelectObject(hdc, res_.fontRegular);
            SetTextColor(hdc, ThemePalette::TextPrimary);
            DrawTextW(hdc, Localization::TW(key).c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            DrawFluentToggleAA(g, swRc, checked, hov, res_.dpi);
        };
        drawToggleRow(rcSetAutoRow_, rcSetAutoToggle_, 11, "Settings.Autostart", setAutostart_);
        drawToggleRow(rcSetTrayRow_, rcSetTrayToggle_, 12, "Settings.MinToTray", setMinTray_);
    }

    // ---------------- Card 2: 采集探针 ----------------
    drawCardHeader(rcSetCard2_, VectorIconId::Shield, ThemePalette::Purple, ThemePalette::PurplePillBg, "Settings.ProbeSection");
    {
        RECT pLblRc{ rcSetCard2_.left + p, rcSetProbeDock_.top, rcSetProbeDock_.left - S(8), rcSetProbeDock_.bottom };
        SelectObject(hdc, res_.fontRegular);
        SetTextColor(hdc, ThemePalette::TextBody);
        DrawTextW(hdc, Localization::TW("Settings.ProbeMode").c_str(), -1, &pLblRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        drawSegDock(rcSetProbeDock_, 13, setProbeIdx_, {
            Localization::TW("Settings.Probe.ProxyShort"),
            Localization::TW("Settings.Probe.EtwShort"),
            Localization::TW("Settings.Probe.DualShort")
        }, true);

        RECT privLblRc{ rcSetCard2_.left + p, rcSetAdminPill_.top, rcSetProbeDock_.left - S(8), rcSetAdminPill_.bottom };
        SelectObject(hdc, res_.fontRegular);
        SetTextColor(hdc, ThemePalette::TextBody);
        DrawTextW(hdc, Localization::TW("Settings.PrivilegeLabel").c_str(), -1, &privLblRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        bool isAdmin = EtwNetworkProbe::IsAdministrator();
        std::wstring privText = Localization::TW(isAdmin ? "Settings.AdminBadgeYes" : "Settings.AdminBadgeNo");
        SelectObject(hdc, res_.fontRegular);
        SIZE privSz{};
        GetTextExtentPoint32W(hdc, privText.c_str(), static_cast<int>(privText.size()), &privSz);
        LONG maxPrivW = std::max<LONG>(S(48), rcSetAdminPill_.right - rcSetAdminPill_.left);
        LONG fitPrivW = std::min<LONG>(maxPrivW, privSz.cx + S(24));
        RECT privBoxRc{ rcSetAdminPill_.left, rcSetAdminPill_.top, rcSetAdminPill_.left + fitPrivW, rcSetAdminPill_.bottom };

        DrawRoundRectAA(g, privBoxRc, 8.0f * sf, ToGpColor(ThemePalette::BgSurfaceAlt), ToGpColor(ThemePalette::BorderSubtle), 1.0f);
        SetTextColor(hdc, ThemePalette::TextPrimary);
        DrawTextW(hdc, privText.c_str(), -1, &privBoxRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        SelectObject(hdc, res_.fontSmall);
        SetTextColor(hdc, ThemePalette::TextSecondary);
        DrawTextW(hdc, Localization::TW(isAdmin ? "Settings.ProbeHintAdmin" : "Settings.ProbeHintNoAdmin").c_str(),
            -1, &rcSetProbeHint_, DT_LEFT | DT_TOP | DT_WORDBREAK);
    }

    // ---------------- Card 3: 代理控制接口 ----------------
    drawCardHeader(rcSetCard3_, VectorIconId::Plug, ThemePalette::Green, ThemePalette::GreenPillBg, "Settings.ProxySection");
    {
        drawSegDock(rcSetEndpointDock_, 14, setProxyTcp_ ? 1 : 0, {
            Localization::TW("Settings.AutoPipe"),
            Localization::TW("Settings.ManualTcp")
        }, true);

        bool tcpDisabled = !setProxyTcp_;
        SelectObject(hdc, res_.fontRegular);
        SetTextColor(hdc, tcpDisabled ? ThemePalette::TextMuted : ThemePalette::TextBody);

        RECT hostLbl{ rcSetCard3_.left + p, rcSetHostBox_.top, rcSetHostBox_.left - S(6), rcSetHostBox_.bottom };
        DrawTextW(hdc, Localization::TW("Settings.Host").c_str(), -1, &hostLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        DrawModernInputBoxAA(g, rcSetHostBox_, focusedEdit_ == edtSetHost_, tcpDisabled, res_.dpi);

        RECT portLbl{ rcSetHostBox_.right + S(10), rcSetPortBox_.top, rcSetPortBox_.left - S(6), rcSetPortBox_.bottom };
        DrawTextW(hdc, Localization::TW("Settings.Port").c_str(), -1, &portLbl, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        DrawModernInputBoxAA(g, rcSetPortBox_, focusedEdit_ == edtSetPort_, tcpDisabled, res_.dpi);

        RECT secLbl{ rcSetCard3_.left + p, rcSetSecretBox_.top, rcSetSecretBox_.left - S(6), rcSetSecretBox_.bottom };
        DrawTextW(hdc, Localization::TW("Settings.Secret").c_str(), -1, &secLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        DrawModernInputBoxAA(g, rcSetSecretBox_, focusedEdit_ == edtSetSecret_, tcpDisabled, res_.dpi);

        if (!setTestResultText_.empty()) {
            COLORREF boxBg = ThemePalette::BgSurfaceAlt;
            COLORREF boxBorder = ThemePalette::BorderSubtle;
            COLORREF boxFg = ThemePalette::TextSecondary;
            if (setTestResultState_ == 2) {
                boxBg = ThemePalette::GreenSoft;
                boxBorder = ThemePalette::GreenPillBg;
                boxFg = ThemePalette::GreenPillFg;
            } else if (setTestResultState_ == 3) {
                boxBg = ThemePalette::RedSoft;
                boxBorder = ThemePalette::RedBorder;
                boxFg = ThemePalette::RedPillFg;
            }
            DrawRoundRectAA(g, rcSetTestBox_, 8.0f * sf, ToGpColor(boxBg), ToGpColor(boxBorder), 1.0f);
            RECT tr{ rcSetTestBox_.left + S(10), rcSetTestBox_.top + S(6), rcSetTestBox_.right - S(10), rcSetTestBox_.bottom - S(6) };
            SelectObject(hdc, res_.fontSmall);
            SetTextColor(hdc, boxFg);
            DrawTextW(hdc, setTestResultText_.c_str(), -1, &tr, DT_LEFT | DT_TOP | DT_WORDBREAK | DT_END_ELLIPSIS);
        }
    }

    // ---------------- Card 4: 数据管理 ----------------
    drawCardHeader(rcSetCard4_, VectorIconId::Database, ThemePalette::Indigo, ThemePalette::AccentPillBg, "Settings.DataSection");
    {
        RECT apLbl{ rcSetCard4_.left + p, rcSetCard4_.top + S(52), rcSetCard4_.right - p, rcSetCard4_.top + S(70) };
        SelectObject(hdc, res_.fontSmall);
        SetTextColor(hdc, ThemePalette::TextSecondary);
        DrawTextW(hdc, Localization::TW("Settings.AutoPruneLabel").c_str(), -1, &apLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        drawSegDock(rcSetAutoPruneDock_, 15, setAutoPruneIdx_, {
            Localization::TW("Settings.AutoPrune.OffShort"),
            Localization::TW("Settings.AutoPrune.7dShort"),
            Localization::TW("Settings.AutoPrune.30dShort"),
            Localization::TW("Settings.AutoPrune.90dShort"),
            Localization::TW("Settings.AutoPrune.180dShort"),
            Localization::TW("Settings.AutoPrune.365dShort")
        }, true);

        RECT mpLbl{ rcSetCard4_.left + p, rcSetDateBox_.top - S(22), rcSetCard4_.right - p, rcSetDateBox_.top - S(4) };
        SelectObject(hdc, res_.fontSmall);
        SetTextColor(hdc, ThemePalette::TextSecondary);
        DrawTextW(hdc, Localization::TW("Settings.ManualPruneLabel").c_str(), -1, &mpLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        DrawModernInputBoxAA(g, rcSetDateBox_, focusedEdit_ == edtSetManualDate_, false, res_.dpi);
        bool calHover = isRegionHovered(16);
        if (calHover) {
            DrawRoundRectAA(g, rcSetDateCalBtn_, 6.0f * sf, ToGpColor(ThemePalette::BgMuted), ToGpColor(ThemePalette::BorderSubtle), 1.0f);
        }
        float calSz = 14.0f * sf;
        float calX = static_cast<float>(rcSetDateCalBtn_.left) + (static_cast<float>(rcSetDateCalBtn_.right - rcSetDateCalBtn_.left) - calSz) * 0.5f;
        float calY = static_cast<float>(rcSetDateCalBtn_.top) + (static_cast<float>(rcSetDateCalBtn_.bottom - rcSetDateCalBtn_.top) - calSz) * 0.5f;
        DrawVectorIcon(g, VectorIconId::Calendar, calX, calY, calSz,
            calHover ? ThemePalette::Accent : ThemePalette::TextSecondary, 1.5f * sf);

        Gdiplus::Pen divPen(ToGpColor(ThemePalette::Hairline), 1.0f);
        float sepY = static_cast<float>(rcSetDateBox_.bottom + S(12));
        g.DrawLine(&divPen, static_cast<float>(rcSetCard4_.left + p), sepY, static_cast<float>(rcSetCard4_.right - p), sepY);
    }

    // ---------------- Bottom Unified Action Bar ----------------
    DrawElevatedCard(g, rcSetActionBar_, 12.0f * sf);
    {
        float dotR = 4.0f * sf;
        float dotCx = static_cast<float>(rcSetActionBar_.left + S(20));
        float dotCy = (static_cast<float>(rcSetActionBar_.top) + static_cast<float>(rcSetActionBar_.bottom)) * 0.5f;
        COLORREF dotCol = ThemePalette::TextMuted;
        COLORREF txtCol = ThemePalette::TextSecondary;
        std::wstring msgText;

        if (!setStatusText_.empty()) {
            msgText = setStatusText_;
            dotCol = setStatusOk_ ? ThemePalette::Emerald : ThemePalette::Amber;
            txtCol = setStatusOk_ ? ThemePalette::GreenPillFg : ThemePalette::AmberFg;
        } else if (setDirty_) {
            msgText = Localization::TW("Settings.UnsavedHint");
            dotCol = ThemePalette::Amber;
            txtCol = ThemePalette::AmberFg;
        } else {
            msgText = Localization::TW("Settings.ReadyHint");
            dotCol = ThemePalette::Emerald;
            txtCol = ThemePalette::TextSecondary;
        }

        Gdiplus::SolidBrush haloBr(ToGpColor(dotCol, 55));
        g.FillEllipse(&haloBr, dotCx - dotR * 1.8f, dotCy - dotR * 1.8f, dotR * 3.6f, dotR * 3.6f);
        Gdiplus::SolidBrush dotBr(ToGpColor(dotCol));
        g.FillEllipse(&dotBr, dotCx - dotR, dotCy - dotR, dotR * 2.0f, dotR * 2.0f);

        RECT stRc{ rcSetActionBar_.left + S(34), rcSetActionBar_.top, rcSetActionBar_.right - S(156), rcSetActionBar_.bottom };
        SelectObject(hdc, res_.fontRegular);
        SetTextColor(hdc, txtCol);
        DrawTextW(hdc, msgText.c_str(), -1, &stRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    SelectObject(hdc, oldFont);
}

LRESULT MainWindow::HandleListViewCustomDraw(NMLVCUSTOMDRAW* cd) {
    if (!cd) return CDRF_DODEFAULT;
    int lvId = static_cast<int>(cd->nmcd.hdr.idFrom);

    switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT:
            return CDRF_NOTIFYITEMDRAW;

        case CDDS_ITEMPREPAINT: {
            int row = static_cast<int>(cd->nmcd.dwItemSpec);
            cd->clrText = ThemePalette::TextPrimary;
            if (lvId == IDC_LV_OV_COMBINED && row >= 0 && row < static_cast<int>(ovTreeVisible_.size())) {
                cd->clrTextBk = ovTreeVisible_[row].isParent ? ThemePalette::BgSurface : ThemePalette::BgChildRow;
            } else {
                cd->clrTextBk = (row % 2 == 1) ? ThemePalette::BgRowAlt : ThemePalette::BgSurface;
            }
            return CDRF_NOTIFYSUBITEMDRAW | CDRF_NOTIFYPOSTPAINT;
        }

        case CDDS_ITEMPOSTPAINT: {
            int row = static_cast<int>(cd->nmcd.dwItemSpec);
            RECT rowRc{};
            if (ListView_GetItemRect(cd->nmcd.hdr.hwndFrom, row, &rowRc, LVIR_BOUNDS)) {
                DrawRowBottomHairline(cd->nmcd.hdc, rowRc);
            }
            return CDRF_DODEFAULT;
        }

        case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
            int row = static_cast<int>(cd->nmcd.dwItemSpec);
            int col = cd->iSubItem;
            RECT subRc{};
            ListView_GetSubItemRect(cd->nmcd.hdr.hwndFrom, row, col, LVIR_BOUNDS, &subRc);
            // Win32 ListView 特性：iSubItem == 0 时 LVIR_BOUNDS 返回整行宽度，必须裁剪为第 0 列实际列宽
            if (col == 0) {
                subRc.right = subRc.left + ListView_GetColumnWidth(cd->nmcd.hdr.hwndFrom, 0);
            }

            bool selected = (ListView_GetItemState(cd->nmcd.hdr.hwndFrom, row, LVIS_SELECTED) & LVIS_SELECTED) != 0;
            COLORREF bg = selected ? ThemePalette::BgRowSelected : ((row % 2 == 1) ? ThemePalette::BgRowAlt : ThemePalette::BgSurface);

            // 1. 概览融合视图：抗锯齿进程树分支 + 进程本地/默认图标（单目标主机不折叠）
            if (lvId == IDC_LV_OV_COMBINED && row >= 0 && row < static_cast<int>(ovTreeVisible_.size())) {
                const auto& item = ovTreeVisible_[row];
                const auto& parent = ovTreeData_[item.parentIdx];
                bg = selected ? ThemePalette::BgRowSelected : (item.isParent ? ThemePalette::BgSurface : ThemePalette::BgChildRow);

                if (col == 0) {
                    HBRUSH br = CreateSolidBrush(bg);
                    FillRect(cd->nmcd.hdc, &subRc, br);
                    DeleteObject(br);
                    if (item.isParent) {
                        bool expandable = parent.children.size() > 1;
                        bool expanded = expandable && state_.expandedProcesses.count(parent.process) > 0;
                        HICON hIc = LookupOrQueueProcessIcon(parent.process);
                        DrawProcessCellWithIconAA(cd->nmcd.hdc, subRc, hIc, Utf8ToWide(parent.process), res_.fontMedium, res_.dpi, true, expanded, expandable);
                    } else {
                        bool isLast = (item.childIdx + 1 == parent.children.size());
                        DrawTreeChildGuideAA(cd->nmcd.hdc, subRc, isLast, res_.dpi);
                    }
                    return CDRF_SKIPDEFAULT;
                }
                if (col == 1 && item.isParent) {
                    cd->clrText = parent.children.size() > 1 ? ThemePalette::TextSecondary : ThemePalette::TextPrimary;
                    return CDRF_NEWFONT;
                }
                if (col == 1 && !item.isParent) {
                    HBRUSH br = CreateSolidBrush(bg);
                    FillRect(cd->nmcd.hdc, &subRc, br);
                    DeleteObject(br);
                    RECT txtRc{ subRc.left + res_.S(10), subRc.top, subRc.right - res_.S(6), subRc.bottom };
                    if (txtRc.right > txtRc.left) {
                        HGDIOBJ of = SelectObject(cd->nmcd.hdc, res_.fontRegular);
                        SetBkMode(cd->nmcd.hdc, TRANSPARENT);
                        SetTextColor(cd->nmcd.hdc, ThemePalette::TextPrimary);
                        const auto& ch = parent.children[item.childIdx];
                        std::string hostLabel = ch.HostDisplay();
                        if (!ch.destIp.empty() && ch.destIp != hostLabel) {
                            int sameHostCnt = 0;
                            for (const auto& sib : parent.children) {
                                if (sib.HostDisplay() == hostLabel && ++sameHostCnt > 1) break;
                            }
                            if (sameHostCnt > 1) hostLabel += " (" + ch.destIp + ")";
                        }
                        std::wstring hostTxt = Utf8ToWide(hostLabel);
                        DrawTextW(cd->nmcd.hdc, hostTxt.c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                        SelectObject(cd->nmcd.hdc, of);
                    }
                    return CDRF_SKIPDEFAULT;
                }
            }

            // 1b. 其他进程列绘制本地/默认应用图标（按进程排行、实时下载/上传、实时连接、命中明细）
            if ((lvId == IDC_LV_OV_SINGLE && state_.overviewMode == 1 && col == 0) ||
                (lvId == IDC_LV_AUDIT && state_.auditDim == 0 && col == 0)) {
                const auto& vec = (lvId == IDC_LV_OV_SINGLE) ? ovSingleData_ : auditData_;
                if (row >= 0 && row < static_cast<int>(vec.size())) {
                    HBRUSH br = CreateSolidBrush(bg);
                    FillRect(cd->nmcd.hdc, &subRc, br);
                    DeleteObject(br);
                    HICON hIc = LookupOrQueueProcessIcon(vec[row].name);
                    DrawProcessCellWithIconAA(cd->nmcd.hdc, subRc, hIc, Utf8ToWide(vec[row].name), res_.fontMedium, res_.dpi, false, false, false);
                    return CDRF_SKIPDEFAULT;
                }
            }
            if ((lvId == IDC_LV_LIVE_DOWN || lvId == IDC_LV_LIVE_UP) && col == 0) {
                const auto& vec = (lvId == IDC_LV_LIVE_DOWN) ? liveDownData_ : liveUpData_;
                if (row >= 0 && row < static_cast<int>(vec.size())) {
                    HBRUSH br = CreateSolidBrush(bg);
                    FillRect(cd->nmcd.hdc, &subRc, br);
                    DeleteObject(br);
                    HICON hIc = LookupOrQueueProcessIcon(vec[row].process);
                    DrawProcessCellWithIconAA(cd->nmcd.hdc, subRc, hIc, Utf8ToWide(vec[row].process), res_.fontRegular, res_.dpi, false, false, false);
                    return CDRF_SKIPDEFAULT;
                }
            }
            if ((lvId == IDC_LV_LIVE_CONN || lvId == IDC_LV_WATCH_DETAIL) && col == 2) {
                std::string proc;
                if (lvId == IDC_LV_LIVE_CONN && row >= 0 && row < static_cast<int>(liveConnData_.size()))
                    proc = liveConnData_[row].process;
                else if (lvId == IDC_LV_WATCH_DETAIL && row >= 0 && row < static_cast<int>(watchDetailData_.size()))
                    proc = watchDetailData_[row].process;
                if (!proc.empty()) {
                    HBRUSH br = CreateSolidBrush(bg);
                    FillRect(cd->nmcd.hdc, &subRc, br);
                    DeleteObject(br);
                    HICON hIc = LookupOrQueueProcessIcon(proc);
                    DrawProcessCellWithIconAA(cd->nmcd.hdc, subRc, hIc, Utf8ToWide(proc), res_.fontRegular, res_.dpi, false, false, false);
                    return CDRF_SKIPDEFAULT;
                }
            }

            // 2. 合并式渐变流量占用条
            if ((lvId == IDC_LV_OV_SINGLE || lvId == IDC_LV_AUDIT) && col == 2) {
                const auto& vec = (lvId == IDC_LV_OV_SINGLE) ? ovSingleData_ : auditData_;
                if (row >= 0 && row < static_cast<int>(vec.size())) {
                    HBRUSH br = CreateSolidBrush(bg);
                    FillRect(cd->nmcd.hdc, &subRc, br);
                    DeleteObject(br);
                    COLORREF cStart = ThemePalette::AccentLight, cEnd = ThemePalette::Accent;
                    if (state_.scope == "DIRECT") { cStart = ThemePalette::Emerald; cEnd = ThemePalette::Green; }
                    else if (state_.scope == "SYSTEM") { cStart = ThemePalette::Indigo; cEnd = ThemePalette::Purple; }
                    DrawUsageBarCellAA(cd->nmcd.hdc, subRc, vec[row].sharePercent / 100.0, FormatBytesW(vec[row].TotalBytes()), cStart, cEnd, res_.fontRegular, res_.dpi);
                    return CDRF_SKIPDEFAULT;
                }
            }

            // 3. 实时下载 / 上传彩色类型标签列 (col=2) 与渐变速率条 (col=3)
            if (lvId == IDC_LV_LIVE_DOWN || lvId == IDC_LV_LIVE_UP) {
                const auto& vec = (lvId == IDC_LV_LIVE_DOWN) ? liveDownData_ : liveUpData_;
                if (row >= 0 && row < static_cast<int>(vec.size())) {
                    if (col == 2 && state_.scope == "ALL") {
                        HBRUSH br = CreateSolidBrush(bg);
                        FillRect(cd->nmcd.hdc, &subRc, br);
                        DeleteObject(br);
                        DrawTrafficPillAA(cd->nmcd.hdc, subRc, vec[row].trafficType, res_.fontBadge, res_.dpi);
                        return CDRF_SKIPDEFAULT;
                    }
                    if (col == 3) {
                        HBRUSH br = CreateSolidBrush(bg);
                        FillRect(cd->nmcd.hdc, &subRc, br);
                        DeleteObject(br);
                        COLORREF c1 = (lvId == IDC_LV_LIVE_DOWN) ? ThemePalette::Emerald : ThemePalette::Indigo;
                        COLORREF c2 = (lvId == IDC_LV_LIVE_DOWN) ? ThemePalette::Green   : ThemePalette::Purple;
                        DrawSpeedBarCellAA(cd->nmcd.hdc, subRc, vec[row].ratio, c1, c2, res_.dpi);
                        return CDRF_SKIPDEFAULT;
                    }
                }
            }

            // 4. 实时连接 & 定向监控明细类型标签列 (col=1)
            if ((lvId == IDC_LV_LIVE_CONN || lvId == IDC_LV_WATCH_DETAIL) && col == 1) {
                std::string t;
                if (lvId == IDC_LV_LIVE_CONN && row >= 0 && row < static_cast<int>(liveConnData_.size()))
                    t = liveConnData_[row].trafficType;
                else if (lvId == IDC_LV_WATCH_DETAIL && row >= 0 && row < static_cast<int>(watchDetailData_.size()))
                    t = watchDetailData_[row].trafficType;
                if (!t.empty()) {
                    HBRUSH br = CreateSolidBrush(bg);
                    FillRect(cd->nmcd.hdc, &subRc, br);
                    DeleteObject(br);
                    DrawTrafficPillAA(cd->nmcd.hdc, subRc, t, res_.fontBadge, res_.dpi);
                    return CDRF_SKIPDEFAULT;
                }
            }

            // 5. 定向监控规则表：Col 0 绘制抗锯齿 Fluent 2 圆角选择框 + 规则名称
            if (lvId == IDC_LV_WATCH_RULES && row >= 0 && row < static_cast<int>(watchRulesData_.size())) {
                const auto& wRow = watchRulesData_[row];
                if (col == 0) {
                    HBRUSH br = CreateSolidBrush(bg);
                    FillRect(cd->nmcd.hdc, &subRc, br);
                    DeleteObject(br);

                    if (subRc.right > subRc.left && subRc.bottom > subRc.top) {
                        float sf = res_.Sf(1.0f);
                        float boxSz = 16.0f * sf;
                        float bx = static_cast<float>(subRc.left) + 10.0f * sf;
                        float by = static_cast<float>(subRc.top) + (static_cast<float>(subRc.bottom - subRc.top) - boxSz) * 0.5f;
                        {
                            Gdiplus::Graphics g(cd->nmcd.hdc);
                            g.SetClip(Gdiplus::Rect(subRc.left, subRc.top, subRc.right - subRc.left, subRc.bottom - subRc.top));
                            g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
                            DrawFluentCheckboxAA(g, bx, by, boxSz, wRow.rule.enabled);
                        }

                        RECT txtRc{ subRc.left + res_.S(34), subRc.top, subRc.right - res_.S(8), subRc.bottom };
                        if (txtRc.right > txtRc.left) {
                            HGDIOBJ of = SelectObject(cd->nmcd.hdc, wRow.rule.enabled ? res_.fontMedium : res_.fontRegular);
                            SetBkMode(cd->nmcd.hdc, TRANSPARENT);
                            SetTextColor(cd->nmcd.hdc, wRow.rule.enabled ? ThemePalette::TextPrimary : ThemePalette::TextMuted);
                            std::wstring nameW = Utf8ToWide(wRow.rule.name);
                            DrawTextW(cd->nmcd.hdc, nameW.c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                            SelectObject(cd->nmcd.hdc, of);
                        }
                    }
                    return CDRF_SKIPDEFAULT;
                }
                if (!wRow.rule.enabled) {
                    cd->clrText = ThemePalette::TextMuted;
                    return CDRF_NEWFONT;
                }
            }

            return CDRF_DODEFAULT;
        }
    }
    return CDRF_DODEFAULT;
}

bool MainWindow::IsFullscreenGameOrBusy() {
    QUERY_USER_NOTIFICATION_STATE qstate{};
    if (SUCCEEDED(SHQueryUserNotificationState(&qstate))) {
        return qstate == QUNS_BUSY || qstate == QUNS_RUNNING_D3D_FULL_SCREEN || qstate == QUNS_PRESENTATION_MODE;
    }
    return false;
}

void MainWindow::SyncUiActivityState() {
    if (!hwnd_ || !IsWindow(hwnd_)) return;
    bool shown = IsWindowVisible(hwnd_) && !IsIconic(hwnd_);
    if (!shown) {
        KillTimer(hwnd_, TIMER_UI_REFRESH);
        coordinator_.SetUiActive(false);
        return;
    }
    bool foreground = (GetForegroundWindow() == hwnd_);
    if (!foreground && IsFullscreenGameOrBusy()) {
        KillTimer(hwnd_, TIMER_UI_REFRESH);
        coordinator_.SetUiActive(false);
        return;
    }
    coordinator_.SetUiActive(true);
    SetTimer(hwnd_, TIMER_UI_REFRESH, 2000, nullptr);
}

void MainWindow::OnUiTimerTick() {
    if (!hwnd_ || !IsWindowVisible(hwnd_) || IsIconic(hwnd_)) {
        KillTimer(hwnd_, TIMER_UI_REFRESH);
        coordinator_.SetUiActive(false);
        return;
    }
    if (GetForegroundWindow() != hwnd_ && IsFullscreenGameOrBusy()) {
        coordinator_.SetUiActive(false);
        return;
    }
    coordinator_.SetUiActive(true);
    RefreshCurrentView(false);
}

std::optional<std::string> MainWindow::GetStartBucketForRange(int rangeIndex) {
    switch (rangeIndex) {
        case 0: return OffsetDaysHourBucket(0, true);
        case 1: return OffsetDaysHourBucket(-7, false);
        case 2: return OffsetDaysHourBucket(-30, false);
        default: return std::nullopt;
    }
}

std::optional<std::string> MainWindow::GetSelectedStartBucket() const {
    return GetStartBucketForRange(state_.rangeIndex);
}

std::wstring MainWindow::FormatIsoDateW(const SYSTEMTIME& st) {
    wchar_t buf[32];
    std::swprintf(buf, 32, L"%04u-%02u-%02u", st.wYear, st.wMonth, st.wDay);
    return buf;
}

bool MainWindow::ParseIsoDateW(const std::wstring& s, SYSTEMTIME& out) {
    int y = 0, m = 0, d = 0;
    if (swscanf_s(s.c_str(), L"%d-%d-%d", &y, &m, &d) != 3) return false;
    if (y < 2000 || y > 2100 || m < 1 || m > 12 || d < 1 || d > 31) return false;
    static constexpr int kDays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int maxD = kDays[m - 1];
    if (m == 2 && ((y % 4 == 0 && y % 100 != 0) || (y % 400 == 0))) maxD = 29;
    if (d > maxD) return false;
    out = {};
    out.wYear = static_cast<WORD>(y);
    out.wMonth = static_cast<WORD>(m);
    out.wDay = static_cast<WORD>(d);
    return true;
}

int MainWindow::GetSelectedOverviewLimit() const {
    static constexpr int Limits[5] = { 10, 20, 50, 100, 0 };
    return Limits[std::clamp(state_.overviewLimitIndex, 0, 4)];
}

std::wstring MainWindow::GetSelectedLimitLabelW() const {
    switch (state_.overviewLimitIndex) {
        case 0: return L"Top 10";
        case 1: return L"Top 20";
        case 2: return L"Top 50";
        case 3: return L"Top 100";
        default: return Localization::TW("Overview.Limit.All");
    }
}

std::string MainWindow::GetActiveAuditDimension() const {
    static constexpr const char* Dims[7] = { "process", "host", "dest_ip", "dest_port", "rule", "outbound", "live" };
    return Dims[std::clamp(state_.auditDim, 0, 6)];
}

namespace {

HICON ExtractPeSmallIcon(const std::wstring& exePath, int iconPx) {
    if (exePath.empty()) return nullptr;
    HICON hIcon = nullptr;
    UINT iconId = 0;
    UINT extracted = PrivateExtractIconsW(exePath.c_str(), 0, iconPx, iconPx, &hIcon, &iconId, 1, LR_DEFAULTCOLOR);
    if (extracted > 0 && extracted != static_cast<UINT>(-1) && hIcon) {
        return hIcon;
    }
    HICON smallIc = nullptr;
    if (ExtractIconExW(exePath.c_str(), 0, nullptr, &smallIc, 1) > 0 && smallIc) {
        return smallIc;
    }
    return nullptr;
}

HICON LoadPngAsIcon(const std::wstring& pngPath, int iconPx) {
    Gdiplus::Bitmap src(pngPath.c_str());
    if (src.GetLastStatus() != Gdiplus::Ok || src.GetWidth() == 0 || src.GetHeight() == 0) return nullptr;
    Gdiplus::Bitmap scaled(iconPx, iconPx, PixelFormat32bppARGB);
    if (scaled.GetLastStatus() != Gdiplus::Ok) return nullptr;
    {
        Gdiplus::Graphics g(&scaled);
        g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);
        g.Clear(Gdiplus::Color(0, 0, 0, 0));
        g.DrawImage(&src, 0, 0, iconPx, iconPx);
    }
    HICON hIcon = nullptr;
    if (scaled.GetHICON(&hIcon) == Gdiplus::Ok && hIcon) {
        return hIcon;
    }
    return nullptr;
}

std::wstring ResolveMsixAssetPng(const std::wstring& pkgRoot, const std::string& relAssetUtf8) {
    if (relAssetUtf8.empty()) return {};
    std::wstring rel = Utf8ToWide(relAssetUtf8);
    for (wchar_t& c : rel) {
        if (c == L'/') c = L'\\';
    }
    std::wstring exact = pkgRoot + L"\\" + rel;
    DWORD attr = GetFileAttributesW(exact.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return exact;
    }
    size_t dot = exact.find_last_of(L'.');
    if (dot == std::wstring::npos) return {};
    std::wstring stem = exact.substr(0, dot);
    std::wstring ext = exact.substr(dot);

    // 优先匹配高清晰标准缩放与目标尺寸资产
    static constexpr const wchar_t* Suffixes[] = {
        L".targetsize-24_altform-unplated",
        L".targetsize-32_altform-unplated",
        L".targetsize-24",
        L".targetsize-32",
        L".scale-125",
        L".scale-150",
        L".scale-100",
        L".scale-200"
    };
    for (const wchar_t* suf : Suffixes) {
        std::wstring cand = stem + suf + ext;
        DWORD a = GetFileAttributesW(cand.c_str());
        if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            return cand;
        }
    }

    // 兜底通配查找同目录同名资产（跳过高对比度主题文件）
    WIN32_FIND_DATAW fd{};
    std::wstring pattern = stem + L".*" + ext;
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        size_t slash = exact.find_last_of(L'\\');
        std::wstring dir = (slash != std::wstring::npos) ? exact.substr(0, slash + 1) : L"";
        std::wstring chosen;
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            std::wstring fn(fd.cFileName);
            std::string fnLow = ToLowerAscii(WideToUtf8(fn));
            if (fnLow.find("contrast-") != std::string::npos) continue;
            chosen = dir + fn;
            break;
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
        if (!chosen.empty()) return chosen;
    }
    return {};
}

HICON ExtractMsixManifestIcon(const std::wstring& exePath, int iconPx) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path dir = fs::path(exePath).parent_path();
    fs::path manifestPath;
    for (int depth = 0; depth < 4 && !dir.empty(); ++depth) {
        fs::path cand = dir / L"AppxManifest.xml";
        DWORD a = GetFileAttributesW(cand.c_str());
        if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            manifestPath = cand;
            break;
        }
        fs::path parent = dir.parent_path();
        if (parent == dir) break;
        dir = parent;
    }
    if (manifestPath.empty()) return nullptr;

    std::ifstream ifs(manifestPath, std::ios::binary);
    if (!ifs) return nullptr;
    std::ostringstream ss;
    ss << ifs.rdbuf();
    std::string xml = ss.str();
    if (xml.size() > 512 * 1024) xml.resize(512 * 1024);

    std::vector<std::string> relCandidates;
    auto extractAttr = [&](std::string_view attrName) {
        std::string needle = std::string(attrName) + "=\"";
        size_t pos = xml.find(needle);
        if (pos != std::string::npos) {
            size_t start = pos + needle.size();
            size_t end = xml.find('"', start);
            if (end != std::string::npos && end > start) {
                relCandidates.push_back(xml.substr(start, end - start));
            }
        }
    };
    extractAttr("Square44x44Logo");
    extractAttr("Square150x150Logo");

    size_t lStart = xml.find("<Logo>");
    if (lStart != std::string::npos) {
        lStart += 6;
        size_t lEnd = xml.find("</Logo>", lStart);
        if (lEnd != std::string::npos && lEnd > lStart) {
            relCandidates.push_back(TrimAscii(xml.substr(lStart, lEnd - lStart)));
        }
    }

    std::wstring pkgRoot = manifestPath.parent_path().wstring();
    for (const auto& rel : relCandidates) {
        std::wstring png = ResolveMsixAssetPng(pkgRoot, rel);
        if (!png.empty()) {
            if (HICON ic = LoadPngAsIcon(png, iconPx)) return ic;
        }
    }
    return nullptr;
}

HICON ExtractSiblingAppIcon(const std::wstring& exePath, int iconPx) {
    // 跳过系统目录，避免给无图标控制台工具误配系统目录内其他可执行文件图标
    std::string lowerPath = ToLowerAscii(WideToUtf8(exePath));
    if (lowerPath.find("\\windows\\") != std::string::npos ||
        lowerPath.find("\\system32\\") != std::string::npos ||
        lowerPath.find("\\syswow64\\") != std::string::npos) {
        return nullptr;
    }

    size_t slash = exePath.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return nullptr;
    std::wstring dir = exePath.substr(0, slash);
    std::wstring pattern = dir + L"\\*.exe";

    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) return nullptr;

    HICON found = nullptr;
    int checked = 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::string fnLow = ToLowerAscii(WideToUtf8(fd.cFileName));
        if (fnLow.find("unins") != std::string::npos || fnLow.find("crash") != std::string::npos) continue;
        std::wstring sibPath = dir + L"\\" + fd.cFileName;
        if (_wcsicmp(sibPath.c_str(), exePath.c_str()) == 0) continue;
        if ((found = ExtractPeSmallIcon(sibPath, iconPx)) != nullptr) break;
        if (++checked >= 8) break;
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
    return found;
}

} // namespace

HICON MainWindow::LookupOrQueueProcessIcon(const std::string& processName) {
    std::string key = ToLowerAscii(TrimAscii(processName));
    if (key.empty() || key[0] == '<' || key == "system" || key.rfind("pid:", 0) == 0) {
        return nullptr;
    }

    uint64_t curVer = ProcessPathService::CacheVersion();
    auto now = std::chrono::steady_clock::now();
    bool shouldKick = false;
    {
        std::lock_guard<std::mutex> lock(iconMutex_);
        auto it = procIconCache_.find(key);
        if (it != procIconCache_.end()) {
            if (it->second.icon != nullptr) {
                return it->second.icon;
            }
            // 未命中缓存项：若底层路径缓存已更新或冷却时间到期，则自动重新尝试解析
            if (it->second.pathVersion == curVer && now < it->second.retryAfter) {
                return nullptr;
            }
        }
        if (procIconCache_.size() < 512 && procIconPending_.insert(key).second) {
            shouldKick = true;
        }
    }
    if (shouldKick) KickProcessIconWorker();
    return nullptr;
}

void MainWindow::KickProcessIconWorker() {
    if (iconWorkerRunning_.exchange(true)) return;
    HWND targetHwnd = hwnd_;
    auto token = aliveToken_;
    int iconPx = std::max(16, res_.S(16));

    std::thread([this, targetHwnd, token, iconPx]() {
        GdiplusGuard workerGp; // 确保后台线程加载 MSIX PNG 资产时 GDI+ 始终有效
        while (token->load()) {
            std::vector<std::string> batch;
            {
                std::lock_guard<std::mutex> lock(iconMutex_);
                if (procIconPending_.empty()) {
                    iconWorkerRunning_.store(false);
                    return;
                }
                batch.assign(procIconPending_.begin(), procIconPending_.end());
                procIconPending_.clear();
            }

            ProcessPathService::RefreshRunningProcessCache();
            uint64_t verAfterSnap = ProcessPathService::CacheVersion();
            auto retryAt = std::chrono::steady_clock::now() + std::chrono::seconds(30);
            bool anyLoaded = false;

            for (const auto& procKey : batch) {
                if (!token->load()) break;
                HICON hIcon = nullptr;
                std::wstring fullPath = ProcessPathService::ResolveProcessPath(procKey);
                if (!fullPath.empty()) {
                    hIcon = ExtractPeSmallIcon(fullPath, iconPx);
                    if (!hIcon) hIcon = ExtractMsixManifestIcon(fullPath, iconPx);
                    if (!hIcon) hIcon = ExtractSiblingAppIcon(fullPath, iconPx);
                }

                if (!token->load()) {
                    if (hIcon) DestroyIcon(hIcon);
                    break;
                }

                {
                    std::lock_guard<std::mutex> lock(iconMutex_);
                    auto& slot = procIconCache_[procKey];
                    if (hIcon) {
                        if (slot.icon) DestroyIcon(slot.icon);
                        slot.icon = hIcon;
                        slot.pathVersion = verAfterSnap;
                        anyLoaded = true;
                    } else if (!slot.icon) {
                        slot.pathVersion = verAfterSnap;
                        slot.retryAfter = retryAt;
                    }
                }
            }

            if (anyLoaded && token->load() && targetHwnd) {
                PostMessageW(targetHwnd, WM_APP_ICONS_READY, 0, 0);
            }
        }
        iconWorkerRunning_.store(false);
    }).detach();
}

void MainWindow::ClearProcessIconCache() {
    std::lock_guard<std::mutex> lock(iconMutex_);
    for (auto& [_, entry] : procIconCache_) {
        if (entry.icon) DestroyIcon(entry.icon);
    }
    procIconCache_.clear();
    procIconPending_.clear();
}

void MainWindow::SyncListViewRows(
    HWND lv,
    const std::vector<std::vector<std::wstring>>& rows,
    const std::vector<std::string>& rowKeys,
    const std::string& explicitAnchorKey,
    int explicitAnchorSlot,
    const std::string& explicitSelectKey) {
    if (!lv || !IsWindow(lv)) return;

    int oldCount = ListView_GetItemCount(lv);
    int oldTop = (oldCount > 0) ? ListView_GetTopIndex(lv) : 0;
    int perPage = std::max(1, ListView_GetCountPerPage(lv));
    int oldSelIdx = ListView_GetNextItem(lv, -1, LVNI_SELECTED);
    const auto& oldKeys = lvRowKeys_[lv];

    std::string selectKey = explicitSelectKey;
    if (selectKey.empty() && oldSelIdx >= 0 && oldSelIdx < static_cast<int>(oldKeys.size())) {
        selectKey = oldKeys[static_cast<size_t>(oldSelIdx)];
    }

    std::string anchorKey = explicitAnchorKey;
    int anchorSlot = explicitAnchorSlot;
    if (anchorKey.empty() && !selectKey.empty() && oldSelIdx >= oldTop && oldSelIdx < oldTop + perPage) {
        anchorKey = selectKey;
        anchorSlot = oldSelIdx - oldTop;
    }

    int newCount = static_cast<int>(rows.size());
    int newSelIdx = -1;
    if (!selectKey.empty()) {
        for (int i = 0; i < newCount; ++i) {
            if (rowKeys[static_cast<size_t>(i)] == selectKey) {
                newSelIdx = i;
                break;
            }
        }
    }

    int maxTop = std::max(0, newCount - perPage);
    int targetTop = std::clamp(oldTop, 0, maxTop);
    if (!anchorKey.empty() && anchorSlot >= 0) {
        for (int i = 0; i < newCount; ++i) {
            if (rowKeys[static_cast<size_t>(i)] == anchorKey) {
                targetTop = std::clamp(i - anchorSlot, 0, maxTop);
                break;
            }
        }
    }

    bool prevSuppress = suppressSelectionNotify_;
    suppressSelectionNotify_ = true;
    SendMessageW(lv, WM_SETREDRAW, FALSE, 0);

    // 1. 仅删减尾部多余行，避免调用 DeleteAllItems 导致滚动条归零
    for (int i = oldCount - 1; i >= newCount; --i) {
        ListView_DeleteItem(lv, i);
    }

    // 2. 原地更新已有行（仅变更文本的单元格写回，零闪烁零跳动）
    int overlap = std::min(oldCount, newCount);
    wchar_t curBuf[512];
    for (int i = 0; i < overlap; ++i) {
        const auto& cells = rows[static_cast<size_t>(i)];
        for (size_t c = 0; c < cells.size(); ++c) {
            curBuf[0] = L'\0';
            LVITEMW lvi{};
            lvi.iSubItem = static_cast<int>(c);
            lvi.pszText = curBuf;
            lvi.cchTextMax = 512;
            SendMessageW(lv, LVM_GETITEMTEXTW, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(&lvi));
            if (cells[c] != curBuf) {
                ListView_SetItemText(lv, i, static_cast<int>(c), const_cast<LPWSTR>(cells[c].c_str()));
            }
        }
    }

    // 3. 追加新增行
    for (int i = oldCount; i < newCount; ++i) {
        SetLvRow(lv, i, rows[static_cast<size_t>(i)]);
    }

    // 4. 恢复精准选中项
    int curSel = -1;
    while ((curSel = ListView_GetNextItem(lv, curSel, LVNI_SELECTED)) != -1) {
        if (curSel != newSelIdx) {
            ListView_SetItemState(lv, curSel, 0, LVIS_SELECTED | LVIS_FOCUSED);
        }
    }
    if (newSelIdx >= 0) {
        ListView_SetItemState(lv, newSelIdx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    }

    lvRowKeys_[lv] = rowKeys;

    // 5. 像素级恢复视口顶部行位置（绝不使用 EnsureVisible 造成整页上跳）
    if (newCount > 0) {
        RECT itemRc{};
        int rowH = res_.S(34);
        if (ListView_GetItemRect(lv, 0, &itemRc, LVIR_BOUNDS) && itemRc.bottom > itemRc.top) {
            rowH = itemRc.bottom - itemRc.top;
        }
        int curTop = ListView_GetTopIndex(lv);
        if (curTop != targetTop) {
            ListView_Scroll(lv, 0, (targetTop - curTop) * rowH);
        }
    }

    SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
    if (newCount > 0) {
        RECT itemRc{};
        int rowH = res_.S(34);
        if (ListView_GetItemRect(lv, 0, &itemRc, LVIR_BOUNDS) && itemRc.bottom > itemRc.top) {
            rowH = itemRc.bottom - itemRc.top;
        }
        int curTop = ListView_GetTopIndex(lv);
        if (curTop != targetTop) {
            ListView_Scroll(lv, 0, (targetTop - curTop) * rowH);
        }
    }
    suppressSelectionNotify_ = prevSuppress;
    RedrawWindow(lv, nullptr, nullptr, RDW_INVALIDATE | RDW_NOERASE | RDW_UPDATENOW);
}

int MainWindow::FindSelectedWatchIndex() const {
    if (state_.selectedWatchRuleId.empty()) return -1;
    for (size_t i = 0; i < watchRulesData_.size(); ++i) {
        if (watchRulesData_[i].rule.id == state_.selectedWatchRuleId) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

void MainWindow::RefreshCurrentView(bool includeDb) {
    liveSummary_ = coordinator_.GetLiveSummary(state_.scope);
    rateHistory_ = coordinator_.GetRateHistory(state_.scope);
    RefreshLivePanels();

    auto now = std::chrono::steady_clock::now();
    bool needDb = includeDb ||
        lastDbRefresh_.time_since_epoch().count() == 0 ||
        (now - lastDbRefresh_) >= std::chrono::seconds(8);

    if (needDb && state_.activeNav != 3) {
        lastDbRefresh_ = now;
        TriggerAsyncDbRefresh();
    } else {
        InvalidateRect(hwnd_, &rcTopBar_, FALSE);
        if (state_.activeNav == 0) {
            InvalidateRect(hwnd_, &rcSparklineCard_, FALSE);
        }
    }
}

void MainWindow::TriggerAsyncDbRefresh() {
    uint64_t gen = ++dbQueryGen_;
    if (dbQueryRunning_.exchange(true)) {
        // 已有查询执行中：记录待合并刷新标记，待当前查询完成后立即拉取最新条件
        dbQueryPending_.store(true);
        return;
    }

    int nav = state_.activeNav;
    auto startBucket = GetSelectedStartBucket();
    std::string scope = state_.scope;
    int ovMode = state_.overviewMode;
    int ovLimit = GetSelectedOverviewLimit();
    std::string ovSearchKw = WideToUtf8(state_.overviewSearch);
    int auditDimIdx = state_.auditDim;
    std::string auditDim = GetActiveAuditDimension();
    std::string auditSearchKw = WideToUtf8(state_.auditSearch);
    std::string selWatchRuleId = state_.selectedWatchRuleId;
    HWND targetHwnd = hwnd_;
    auto token = aliveToken_;

    std::thread([this, gen, nav, startBucket, scope, ovMode, ovLimit, ovSearchKw, auditDimIdx, auditDim, auditSearchKw, selWatchRuleId, targetHwnd, token]() {
        auto payload = std::make_unique<AsyncDbPayload>();
        payload->generation = gen;
        payload->nav = nav;
        payload->ovMode = ovMode;
        payload->auditDim = auditDimIdx;

        if (nav == 0) {
            payload->overview = coordinator_.Database().GetOverview(startBucket);
            if (ovMode == 0) {
                payload->ovTree = coordinator_.Database().QueryProcessTree(startBucket, scope, ovSearchKw, ovLimit);
            } else {
                std::string dim = (ovMode == 1) ? "process" : "host";
                payload->ovSingle = coordinator_.Database().QueryTopByDimension(dim, startBucket, scope, ovSearchKw, ovLimit);
            }
        } else if (nav == 1 && auditDim != "live") {
            payload->auditRows = coordinator_.Database().QueryTopByDimension(auditDim, startBucket, scope, auditSearchKw, 100);
        } else if (nav == 2) {
            payload->watchRows = coordinator_.ComputeWatchStats(startBucket, scope);
            if (!selWatchRuleId.empty()) {
                for (const auto& wr : payload->watchRows) {
                    if (wr.rule.id == selWatchRuleId) {
                        payload->watchDetails = coordinator_.GetWatchMatchedFlows(wr.rule, startBucket, scope);
                        break;
                    }
                }
            }
        }

        if (token->load()) {
            {
                std::lock_guard<std::mutex> lock(pendingDbMutex_);
                pendingDb_ = std::move(payload);
            }
            PostMessageW(targetHwnd, WM_APP_DB_RESULT, 0, 0);
        }
        dbQueryRunning_.store(false);
    }).detach();
}

void MainWindow::ApplyAsyncDbResult() {
    std::unique_ptr<AsyncDbPayload> payload;
    {
        std::lock_guard<std::mutex> lock(pendingDbMutex_);
        payload = std::move(pendingDb_);
    }

    bool needFollowUp = dbQueryPending_.exchange(false);

    if (payload && payload->generation == dbQueryGen_.load()) {
        if (payload->nav == 0 && state_.activeNav == 0) {
            overviewStats_ = payload->overview;
            if (payload->ovMode == 0 && state_.overviewMode == 0) {
                ovTreeData_ = std::move(payload->ovTree);
                RebuildOvTreeVisible();
                PopulateOvCombinedList();
            } else if (payload->ovMode == state_.overviewMode && state_.overviewMode != 0) {
                ovSingleData_ = std::move(payload->ovSingle);
                ApplySortToData(IDC_LV_OV_SINGLE);
                PopulateOvSingleList();
            }
            InvalidateRect(hwnd_, &rcScopeMatrixCard_, FALSE);
            InvalidateRect(hwnd_, &rcOvCountLbl_, FALSE);
            InvalidateRect(hwnd_, &rcTopBar_, FALSE);
            InvalidateRect(hwnd_, &rcSparklineCard_, FALSE);
        } else if (payload->nav == 1 && state_.activeNav == 1 && payload->auditDim == state_.auditDim && state_.auditDim != 6) {
            auditData_ = std::move(payload->auditRows);
            ApplySortToData(IDC_LV_AUDIT);
            PopulateAuditList();
            InvalidateRect(hwnd_, &rcTopBar_, FALSE);
        } else if (payload->nav == 2 && state_.activeNav == 2) {
            watchRulesData_ = std::move(payload->watchRows);
            watchDetailData_ = std::move(payload->watchDetails);
            ApplySortToData(IDC_LV_WATCH_RULES);
            ApplySortToData(IDC_LV_WATCH_DETAIL);
            PopulateWatchRulesList();
            PopulateWatchDetailList();
            InvalidateRect(hwnd_, &rcWatchBotCard_, FALSE);
            InvalidateRect(hwnd_, &rcTopBar_, FALSE);
        }
    }

    if (needFollowUp && state_.activeNav != 3) {
        TriggerAsyncDbRefresh();
    }
}

void MainWindow::RebuildOvTreeVisible() {
    ovTreeVisible_.clear();
    for (size_t i = 0; i < ovTreeData_.size(); ++i) {
        ovTreeVisible_.push_back({ true, i, 0 });
        if (ovTreeData_[i].children.size() > 1 && state_.expandedProcesses.count(ovTreeData_[i].process) > 0) {
            for (size_t c = 0; c < ovTreeData_[i].children.size(); ++c) {
                ovTreeVisible_.push_back({ false, i, c });
            }
        }
    }
}

void MainWindow::ToggleProcessBranch(int visibleRowIndex) {
    if (visibleRowIndex < 0 || visibleRowIndex >= static_cast<int>(ovTreeVisible_.size())) return;
    const auto& item = ovTreeVisible_[static_cast<size_t>(visibleRowIndex)];
    if (!item.isParent) return;
    // 仅有一个目标主机的进程不参与折叠/展开
    if (ovTreeData_[item.parentIdx].children.size() <= 1) return;

    std::string proc = ovTreeData_[item.parentIdx].process;
    int oldTop = ListView_GetTopIndex(lvOvCombined_);
    int slot = std::max(0, visibleRowIndex - oldTop);
    std::string procKey = "P|" + proc;

    if (state_.expandedProcesses.count(proc) > 0) state_.expandedProcesses.erase(proc);
    else state_.expandedProcesses.insert(proc);

    RebuildOvTreeVisible();
    PopulateOvCombinedList(procKey, slot, procKey);
}

void MainWindow::RefreshLivePanels() {
    auto allLive = coordinator_.GetLiveConnections();
    std::vector<LiveConnectionRow> scoped;
    scoped.reserve(allLive.size());
    for (const auto& c : allLive) {
        if (state_.scope == "PROXY" && c.trafficType != "PROXY") continue;
        if (state_.scope == "DIRECT" && c.trafficType != "DIRECT") continue;
        if (state_.scope == "SYSTEM" && c.trafficType != "SYSTEM") continue;
        scoped.push_back(c);
    }

    if (state_.activeNav == 0) {
        std::unordered_map<std::string, LiveRateRankRow> downMap, upMap;
        for (const auto& c : scoped) {
            std::string k = c.trafficType + "|" + c.process + "|" + c.TargetDisplay();
            auto& d = downMap[k];
            if (d.process.empty()) {
                d.trafficType = c.trafficType;
                d.process = c.process;
                d.host = c.host;
                d.destIp = c.destIp;
                d.destPort = c.destPort;
                d.outbound = c.outbound;
            }
            d.rateBps += c.downloadRateBps;
            d.totalDirectionBytes += c.downloadBytes;

            auto& u = upMap[k];
            if (u.process.empty()) {
                u.trafficType = c.trafficType;
                u.process = c.process;
                u.host = c.host;
                u.destIp = c.destIp;
                u.destPort = c.destPort;
                u.outbound = c.outbound;
            }
            u.rateBps += c.uploadRateBps;
            u.totalDirectionBytes += c.uploadBytes;
        }

        auto buildRank = [](std::unordered_map<std::string, LiveRateRankRow>& m) {
            std::vector<LiveRateRankRow> out;
            out.reserve(m.size());
            int64_t maxRate = 1;
            for (auto& [_, r] : m) {
                if (r.rateBps > maxRate) maxRate = r.rateBps;
                out.push_back(std::move(r));
            }
            std::sort(out.begin(), out.end(), [](const LiveRateRankRow& a, const LiveRateRankRow& b) {
                if (a.rateBps != b.rateBps) return a.rateBps > b.rateBps;
                return a.totalDirectionBytes > b.totalDirectionBytes;
            });
            if (out.size() > 30) out.resize(30);
            for (auto& r : out) r.ratio = maxRate > 0 ? (static_cast<double>(r.rateBps) / static_cast<double>(maxRate)) : 0.0;
            return out;
        };

        liveDownData_ = buildRank(downMap);
        liveUpData_ = buildRank(upMap);
        ApplySortToData(IDC_LV_LIVE_DOWN);
        ApplySortToData(IDC_LV_LIVE_UP);
        PopulateLiveRateList(lvLiveDown_, liveDownData_);
        PopulateLiveRateList(lvLiveUp_, liveUpData_);
    } else if (state_.activeNav == 1 && state_.auditDim == 6) {
        std::string kw = TrimAscii(WideToUtf8(state_.auditSearch));
        liveConnData_.clear();
        for (const auto& c : scoped) {
            if (!kw.empty() &&
                !ContainsIgnoreCase(c.process, kw) &&
                !ContainsIgnoreCase(c.host, kw) &&
                !ContainsIgnoreCase(c.destIp, kw) &&
                !ContainsIgnoreCase(std::to_string(c.destPort), kw) &&
                !ContainsIgnoreCase(c.protocol, kw) &&
                !ContainsIgnoreCase(c.outbound, kw) &&
                !ContainsIgnoreCase(c.rule, kw)) {
                continue;
            }
            liveConnData_.push_back(c);
        }
        SetWindowTextW(lblLiveCount_,
            Localization::F2W("Audit.LiveCount", std::to_wstring(liveConnData_.size()), std::to_wstring(allLive.size())).c_str());
        ApplySortToData(IDC_LV_LIVE_CONN);
        PopulateLiveConnList();
    }
}

void MainWindow::PopulateOvCombinedList(const std::string& anchorKey, int anchorSlot, const std::string& selectKey) {
    std::vector<std::vector<std::wstring>> rows;
    std::vector<std::string> keys;
    rows.reserve(ovTreeVisible_.size());
    keys.reserve(ovTreeVisible_.size());

    for (size_t i = 0; i < ovTreeVisible_.size(); ++i) {
        const auto& item = ovTreeVisible_[i];
        const auto& parent = ovTreeData_[item.parentIdx];
        if (item.isParent) {
            std::wstring hostSummary;
            std::wstring portSummary;
            if (parent.children.size() == 1) {
                hostSummary = Utf8ToWide(parent.children[0].HostDisplay());
                if (parent.children[0].destPort > 0) {
                    portSummary = std::to_wstring(parent.children[0].destPort);
                }
            } else {
                hostSummary = Localization::F1W("Overview.HostCount", std::to_wstring(parent.children.size()));
            }
            rows.push_back({
                Utf8ToWide(parent.process),
                std::move(hostSummary),
                std::move(portSummary),
                Utf8ToWide(parent.outboundSummary),
                FormatBytesW(parent.TotalBytes()),
                FmtShareW(parent.sharePercent),
                FormatBytesW(parent.downloadBytes),
                FormatBytesW(parent.uploadBytes)
            });
            keys.push_back("P|" + parent.process);
        } else {
            const auto& ch = parent.children[item.childIdx];
            rows.push_back({
                L"",
                Utf8ToWide(ch.HostDisplay()),
                ch.destPort > 0 ? std::to_wstring(ch.destPort) : L"",
                Utf8ToWide(ch.outbound),
                FormatBytesW(ch.TotalBytes()),
                FmtShareW(ch.sharePercent),
                FormatBytesW(ch.downloadBytes),
                FormatBytesW(ch.uploadBytes)
            });
            keys.push_back("C|" + parent.process + "|" + ch.HostDisplay() + "|" + ch.destIp + "|" + std::to_string(ch.destPort) + "|" + ch.outbound);
        }
    }
    SyncListViewRows(lvOvCombined_, rows, keys, anchorKey, anchorSlot, selectKey);
}

void MainWindow::PopulateOvSingleList() {
    std::vector<std::vector<std::wstring>> rows;
    std::vector<std::string> keys;
    rows.reserve(ovSingleData_.size());
    keys.reserve(ovSingleData_.size());
    for (const auto& r : ovSingleData_) {
        rows.push_back({
            Utf8ToWide(r.name),
            Utf8ToWide(r.outboundSummary),
            FormatBytesW(r.TotalBytes()),
            FmtShareW(r.sharePercent),
            FormatBytesW(r.downloadBytes),
            FormatBytesW(r.uploadBytes)
        });
        keys.push_back(r.name);
    }
    SyncListViewRows(lvOvSingle_, rows, keys);
}

void MainWindow::PopulateLiveRateList(HWND lv, const std::vector<LiveRateRankRow>& src) {
    std::vector<std::vector<std::wstring>> rows;
    std::vector<std::string> keys;
    rows.reserve(src.size());
    keys.reserve(src.size());
    for (const auto& r : src) {
        rows.push_back({
            Utf8ToWide(r.process),
            Utf8ToWide(r.TargetDisplay()),
            Utf8ToWide(r.trafficType),
            L"",
            FormatRateW(r.rateBps),
            FormatBytesW(r.totalDirectionBytes)
        });
        keys.push_back(r.trafficType + "|" + r.process + "|" + r.TargetDisplay());
    }
    SyncListViewRows(lv, rows, keys);
}

void MainWindow::PopulateAuditList() {
    std::vector<std::vector<std::wstring>> rows;
    std::vector<std::string> keys;
    rows.reserve(auditData_.size());
    keys.reserve(auditData_.size());
    for (const auto& r : auditData_) {
        rows.push_back({
            Utf8ToWide(r.name),
            Utf8ToWide(r.outboundSummary),
            FormatBytesW(r.TotalBytes()),
            FmtShareW(r.sharePercent),
            FormatBytesW(r.downloadBytes),
            FormatBytesW(r.uploadBytes)
        });
        keys.push_back(r.name);
    }
    SyncListViewRows(lvAudit_, rows, keys);
}

void MainWindow::PopulateLiveConnList() {
    std::vector<std::vector<std::wstring>> rows;
    std::vector<std::string> keys;
    rows.reserve(liveConnData_.size());
    keys.reserve(liveConnData_.size());
    for (const auto& c : liveConnData_) {
        std::wstring rateStr = FormatRateW(c.downloadRateBps) + L" / " + FormatRateW(c.uploadRateBps);
        rows.push_back({
            Utf8ToWide(c.source),
            Utf8ToWide(c.trafficType),
            Utf8ToWide(c.process),
            Utf8ToWide(c.host),
            Utf8ToWide(c.EndpointDisplay()),
            Utf8ToWide(c.protocol),
            Utf8ToWide(c.rule),
            Utf8ToWide(c.outbound),
            std::move(rateStr),
            FormatBytesW(c.TotalBytes())
        });
        keys.push_back(c.source + "|" + c.process + "|" + c.host + "|" + c.EndpointDisplay() + "|" + c.outbound);
    }
    SyncListViewRows(lvLiveConn_, rows, keys);
}

void MainWindow::PopulateWatchRulesList() {
    std::vector<std::vector<std::wstring>> rows;
    std::vector<std::string> keys;
    rows.reserve(watchRulesData_.size());
    keys.reserve(watchRulesData_.size());
    for (const auto& r : watchRulesData_) {
        std::wstring rateStr = FormatRateW(r.liveDownloadBps) + L" / " + FormatRateW(r.liveUploadBps);
        rows.push_back({
            Utf8ToWide(r.rule.name),
            Utf8ToWide(r.TargetSummary()),
            Localization::TW(r.rule.enabled ? "State.Enabled" : "State.Disabled"),
            std::to_wstring(r.activeMatchCount),
            std::move(rateStr),
            FormatBytesW(r.TotalBytes()),
            FmtShareW(r.sharePercent),
            FormatBytesW(r.downloadBytes),
            FormatBytesW(r.uploadBytes)
        });
        keys.push_back(r.rule.id);
    }
    SyncListViewRows(lvWatchRules_, rows, keys, {}, -1, state_.selectedWatchRuleId);
}

void MainWindow::PopulateWatchDetailList() {
    std::vector<std::vector<std::wstring>> rows;
    std::vector<std::string> keys;
    rows.reserve(watchDetailData_.size());
    keys.reserve(watchDetailData_.size());
    for (const auto& f : watchDetailData_) {
        rows.push_back({
            Utf8ToWide(f.source),
            Utf8ToWide(f.trafficType),
            Utf8ToWide(f.process),
            Utf8ToWide(f.host),
            Utf8ToWide(f.EndpointText()),
            Utf8ToWide(f.protocol),
            Utf8ToWide(f.outbound),
            FormatBytesW(f.TotalBytes()),
            FormatBytesW(f.downloadBytes),
            FormatBytesW(f.uploadBytes)
        });
        keys.push_back(f.source + "|" + f.process + "|" + f.host + "|" + f.EndpointText() + "|" + f.outbound);
    }
    SyncListViewRows(lvWatchDetail_, rows, keys);
}

void MainWindow::OnColumnClick(HWND lv, int col) {
    int lvId = GetDlgCtrlID(lv);
    if (lvId == IDC_LV_OV_COMBINED) return;

    auto& st = state_.sortStates[lvId];
    if (st.column == col) {
        st.ascending = !st.ascending;
    } else {
        st.column = col;
        bool numeric = false;
        if (lvId == IDC_LV_OV_SINGLE || lvId == IDC_LV_AUDIT) numeric = (col >= 2);
        else if (lvId == IDC_LV_LIVE_DOWN || lvId == IDC_LV_LIVE_UP) numeric = (col >= 3);
        else if (lvId == IDC_LV_LIVE_CONN) numeric = (col >= 8);
        else if (lvId == IDC_LV_WATCH_RULES) numeric = (col >= 3);
        else if (lvId == IDC_LV_WATCH_DETAIL) numeric = (col >= 7);
        st.ascending = !numeric;
    }

    ApplySortToData(lvId);
    UpdateHeaderSortArrows(lv, lvId);

    if (lvId == IDC_LV_OV_SINGLE) PopulateOvSingleList();
    else if (lvId == IDC_LV_LIVE_DOWN) PopulateLiveRateList(lvLiveDown_, liveDownData_);
    else if (lvId == IDC_LV_LIVE_UP) PopulateLiveRateList(lvLiveUp_, liveUpData_);
    else if (lvId == IDC_LV_AUDIT) PopulateAuditList();
    else if (lvId == IDC_LV_LIVE_CONN) PopulateLiveConnList();
    else if (lvId == IDC_LV_WATCH_RULES) PopulateWatchRulesList();
    else if (lvId == IDC_LV_WATCH_DETAIL) PopulateWatchDetailList();
}

void MainWindow::UpdateHeaderSortArrows(HWND lv, int lvId) {
    HWND hdr = ListView_GetHeader(lv);
    if (!hdr) return;
    int count = Header_GetItemCount(hdr);
    auto it = state_.sortStates.find(lvId);
    int activeCol = (it != state_.sortStates.end()) ? it->second.column : -1;
    bool asc = (it != state_.sortStates.end()) ? it->second.ascending : false;

    for (int i = 0; i < count; ++i) {
        HDITEMW hi{};
        hi.mask = HDI_FORMAT;
        Header_GetItem(hdr, i, &hi);
        hi.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
        if (i == activeCol) hi.fmt |= (asc ? HDF_SORTUP : HDF_SORTDOWN);
        Header_SetItem(hdr, i, &hi);
    }
    InvalidateRect(hdr, nullptr, FALSE);
}

void MainWindow::ApplySortToData(int lvId) {
    auto it = state_.sortStates.find(lvId);
    if (it == state_.sortStates.end() || it->second.column < 0) return;
    int col = it->second.column;
    bool asc = it->second.ascending;
    auto cmpStr = [asc](const std::string& a, const std::string& b) {
        return asc ? (ToLowerAscii(a) < ToLowerAscii(b)) : (ToLowerAscii(a) > ToLowerAscii(b));
    };
    auto cmpNum = [asc](int64_t a, int64_t b) { return asc ? (a < b) : (a > b); };

    if (lvId == IDC_LV_OV_SINGLE || lvId == IDC_LV_AUDIT) {
        auto& vec = (lvId == IDC_LV_OV_SINGLE) ? ovSingleData_ : auditData_;
        std::sort(vec.begin(), vec.end(), [&](const auto& a, const auto& b) {
            switch (col) {
                case 0: return cmpStr(a.name, b.name);
                case 1: return cmpStr(a.outboundSummary, b.outboundSummary);
                case 2: return cmpNum(a.TotalBytes(), b.TotalBytes());
                case 3: return asc ? (a.sharePercent < b.sharePercent) : (a.sharePercent > b.sharePercent);
                case 4: return cmpNum(a.downloadBytes, b.downloadBytes);
                case 5: return cmpNum(a.uploadBytes, b.uploadBytes);
                default: return false;
            }
        });
    } else if (lvId == IDC_LV_LIVE_DOWN || lvId == IDC_LV_LIVE_UP) {
        auto& vec = (lvId == IDC_LV_LIVE_DOWN) ? liveDownData_ : liveUpData_;
        std::sort(vec.begin(), vec.end(), [&](const auto& a, const auto& b) {
            switch (col) {
                case 0: return cmpStr(a.process, b.process);
                case 1: return cmpStr(a.TargetDisplay(), b.TargetDisplay());
                case 2: return cmpStr(a.trafficType, b.trafficType);
                case 3:
                case 4: return cmpNum(a.rateBps, b.rateBps);
                case 5: return cmpNum(a.totalDirectionBytes, b.totalDirectionBytes);
                default: return false;
            }
        });
    } else if (lvId == IDC_LV_LIVE_CONN) {
        std::sort(liveConnData_.begin(), liveConnData_.end(), [&](const auto& a, const auto& b) {
            switch (col) {
                case 0: return cmpStr(a.source, b.source);
                case 1: return cmpStr(a.trafficType, b.trafficType);
                case 2: return cmpStr(a.process, b.process);
                case 3: return cmpStr(a.host, b.host);
                case 4: return cmpStr(a.EndpointDisplay(), b.EndpointDisplay());
                case 5: return cmpStr(a.protocol, b.protocol);
                case 6: return cmpStr(a.rule, b.rule);
                case 7: return cmpStr(a.outbound, b.outbound);
                case 8: return cmpNum(a.downloadRateBps + a.uploadRateBps, b.downloadRateBps + b.uploadRateBps);
                case 9: return cmpNum(a.TotalBytes(), b.TotalBytes());
                default: return false;
            }
        });
    } else if (lvId == IDC_LV_WATCH_RULES) {
        std::sort(watchRulesData_.begin(), watchRulesData_.end(), [&](const auto& a, const auto& b) {
            switch (col) {
                case 0: return cmpStr(a.rule.name, b.rule.name);
                case 1: return cmpStr(a.TargetSummary(), b.TargetSummary());
                case 2: return cmpNum(a.rule.enabled ? 1 : 0, b.rule.enabled ? 1 : 0);
                case 3: return cmpNum(a.activeMatchCount, b.activeMatchCount);
                case 4: return cmpNum(a.liveDownloadBps + a.liveUploadBps, b.liveDownloadBps + b.liveUploadBps);
                case 5: return cmpNum(a.TotalBytes(), b.TotalBytes());
                case 6: return asc ? (a.sharePercent < b.sharePercent) : (a.sharePercent > b.sharePercent);
                case 7: return cmpNum(a.downloadBytes, b.downloadBytes);
                case 8: return cmpNum(a.uploadBytes, b.uploadBytes);
                default: return false;
            }
        });
    } else if (lvId == IDC_LV_WATCH_DETAIL) {
        std::sort(watchDetailData_.begin(), watchDetailData_.end(), [&](const auto& a, const auto& b) {
            switch (col) {
                case 0: return cmpStr(a.source, b.source);
                case 1: return cmpStr(a.trafficType, b.trafficType);
                case 2: return cmpStr(a.process, b.process);
                case 3: return cmpStr(a.host, b.host);
                case 4: return cmpStr(a.EndpointText(), b.EndpointText());
                case 5: return cmpStr(a.protocol, b.protocol);
                case 6: return cmpStr(a.outbound, b.outbound);
                case 7: return cmpNum(a.TotalBytes(), b.TotalBytes());
                case 8: return cmpNum(a.downloadBytes, b.downloadBytes);
                case 9: return cmpNum(a.uploadBytes, b.uploadBytes);
                default: return false;
            }
        });
    }
}

void MainWindow::ShowOvLimitPopupMenu() {
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    std::wstring labels[5] = { L"Top 10", L"Top 20", L"Top 50", L"Top 100", Localization::TW("Overview.Limit.All") };
    for (int i = 0; i < 5; ++i) {
        UINT fl = MF_STRING | (state_.overviewLimitIndex == i ? MF_CHECKED : 0);
        AppendMenuW(menu, fl, IDM_LIMIT_BASE + i, labels[i].c_str());
    }
    POINT pt{ rcOvLimitPill_.left, rcOvLimitPill_.bottom + 2 };
    ClientToScreen(hwnd_, &pt);
    TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_TOPALIGN, pt.x, pt.y, 0, hwnd_, nullptr);
    DestroyMenu(menu);
}

void MainWindow::HandleRegionClick(const ClickRegion& reg) {
    if (reg.kind == 1) {
        if (state_.activeNav != reg.index) {
            state_.activeNav = reg.index;
            if (state_.activeNav == 3) LoadSettingsIntoUi();
            UpdatePageVisibility();
            RefreshCurrentView(true);
        }
    } else if (reg.kind == 2) {
        if (state_.scope != reg.tag) {
            state_.scope = reg.tag;
            SyncScopeWithProbeMode();
            RefreshCurrentView(true);
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
    } else if (reg.kind == 3) {
        if (state_.overviewMode != reg.index) {
            state_.overviewMode = reg.index;
            UpdatePageVisibility();
            RefreshCurrentView(true);
        }
    } else if (reg.kind == 4) {
        if (state_.auditDim != reg.index) {
            state_.auditDim = reg.index;
            UpdatePageVisibility();
            RefreshCurrentView(true);
        }
    } else if (reg.kind == 5) {
        if (state_.rangeIndex != reg.index) {
            state_.rangeIndex = reg.index;
            RefreshCurrentView(true);
            InvalidateRect(hwnd_, &rcTopBar_, FALSE);
        }
    } else if (reg.kind == 6) {
        ShowOvLimitPopupMenu();
    } else if (reg.kind == 7) {
        state_.activeNav = 3;
        LoadSettingsIntoUi();
        UpdatePageVisibility();
    } else if (reg.kind == 8) {
        SetWindowTextW(edtOvSearch_, L"");
        SetFocus(edtOvSearch_);
    } else if (reg.kind == 9) {
        SetWindowTextW(edtSearch_, L"");
        SetFocus(edtSearch_);
    } else if (reg.kind == 10) {
        if (setLangIdx_ != reg.index) {
            setLangIdx_ = reg.index;
            MarkSettingsDirty();
            InvalidateRect(hwnd_, &rcSetCard1_, FALSE);
        }
    } else if (reg.kind == 11) {
        setAutostart_ = !setAutostart_;
        MarkSettingsDirty();
        InvalidateRect(hwnd_, &rcSetCard1_, FALSE);
    } else if (reg.kind == 12) {
        setMinTray_ = !setMinTray_;
        MarkSettingsDirty();
        InvalidateRect(hwnd_, &rcSetCard1_, FALSE);
    } else if (reg.kind == 13) {
        if (setProbeIdx_ != reg.index) {
            setProbeIdx_ = reg.index;
            MarkSettingsDirty();
            InvalidateRect(hwnd_, &rcSetCard2_, FALSE);
        }
    } else if (reg.kind == 14) {
        bool nextTcp = (reg.index == 1);
        if (setProxyTcp_ != nextTcp) {
            setProxyTcp_ = nextTcp;
            UpdateTcpControlsEnabled();
            MarkSettingsDirty();
        }
    } else if (reg.kind == 15) {
        if (setAutoPruneIdx_ != reg.index) {
            setAutoPruneIdx_ = reg.index;
            MarkSettingsDirty();
            InvalidateRect(hwnd_, &rcSetCard4_, FALSE);
        }
    } else if (reg.kind == 16) {
        OnPickManualPruneDate();
    }
}

bool MainWindow::ExtractRowContext(HWND lv, int row, RuleCandidateContext& outCtx, std::string& outDim, std::string& outCopy) {
    outCtx = {};
    outDim.clear();
    outCopy.clear();
    if (row < 0) return false;

    int lvId = GetDlgCtrlID(lv);
    if (lvId == IDC_LV_OV_COMBINED && row < static_cast<int>(ovTreeVisible_.size())) {
        const auto& item = ovTreeVisible_[row];
        const auto& parent = ovTreeData_[item.parentIdx];
        if (item.isParent) {
            if (parent.children.size() == 1) {
                const auto& ch = parent.children[0];
                outCtx = { parent.process, ch.HostDisplay(), ch.destIp, ch.destPort };
            } else {
                outCtx.process = parent.process;
            }
            outDim = "process";
            outCopy = parent.process;
        } else {
            const auto& ch = parent.children[item.childIdx];
            outCtx = { ch.process, ch.HostDisplay(), ch.destIp, ch.destPort };
            outCopy = ProxyRuleGenerator::IsUsableValue(ch.HostDisplay()) ? ch.HostDisplay() : ch.process;
        }
        return true;
    }
    if (lvId == IDC_LV_OV_SINGLE && row < static_cast<int>(ovSingleData_.size())) {
        const auto& r = ovSingleData_[row];
        if (state_.overviewMode == 1) {
            outCtx.process = r.name;
            outDim = "process";
        } else if (CompiledWatchRule::IsValidIpAddress(r.name)) {
            outCtx.destIp = r.name;
            outDim = "dest_ip";
        } else {
            outCtx.host = r.name;
            outDim = "host";
        }
        outCopy = r.name;
        return true;
    }
    if (lvId == IDC_LV_LIVE_DOWN || lvId == IDC_LV_LIVE_UP) {
        const auto& vec = (lvId == IDC_LV_LIVE_DOWN) ? liveDownData_ : liveUpData_;
        if (row < static_cast<int>(vec.size())) {
            const auto& r = vec[row];
            outCtx = { r.process, r.TargetDisplay(), r.destIp, r.destPort };
            outCopy = r.TargetDisplay();
            return true;
        }
    }
    if (lvId == IDC_LV_AUDIT && row < static_cast<int>(auditData_.size())) {
        const auto& r = auditData_[row];
        std::string dim = GetActiveAuditDimension();
        outDim = dim;
        outCopy = r.name;
        if (dim == "process") outCtx.process = r.name;
        else if (dim == "host") {
            if (CompiledWatchRule::IsValidIpAddress(r.name)) outCtx.destIp = r.name;
            else outCtx.host = r.name;
        } else if (dim == "dest_ip") outCtx.destIp = r.name;
        else if (dim == "dest_port") {
            size_t slash = r.name.find_last_of('/');
            std::string pStr = (slash != std::string::npos) ? r.name.substr(slash + 1) : r.name;
            outCtx.destPort = std::atoi(pStr.c_str());
        }
        return true;
    }
    if (lvId == IDC_LV_LIVE_CONN && row < static_cast<int>(liveConnData_.size())) {
        const auto& c = liveConnData_[row];
        outCtx = { c.process, c.host, c.destIp, c.destPort };
        outCopy = c.TargetDisplay();
        return true;
    }
    if (lvId == IDC_LV_WATCH_DETAIL && row < static_cast<int>(watchDetailData_.size())) {
        const auto& f = watchDetailData_[row];
        outCtx = { f.process, f.host, f.destIp, f.destPort };
        outCopy = ProxyRuleGenerator::IsUsableValue(f.host) ? f.host : f.EndpointText();
        return true;
    }
    return false;
}

void MainWindow::HandleListRightClick(HWND lv, int rowIndex) {
    if (GetDlgCtrlID(lv) == IDC_LV_WATCH_RULES) return;
    if (!ExtractRowContext(lv, rowIndex, ctxRuleCandidate_, ctxPreferredDim_, ctxCopyText_)) return;

    auto [kind, val] = ProxyRuleGenerator::InferDefaultRule(ctxRuleCandidate_, ctxPreferredDim_);
    bool canRule = ProxyRuleGenerator::IsUsableValue(val);
    bool hasProcess = ProxyRuleGenerator::IsUsableValue(ctxRuleCandidate_.process);

    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    UINT ruleFlags = MF_STRING | (canRule ? MF_ENABLED : MF_GRAYED);
    AppendMenuW(menu, ruleFlags, IDM_CTX_CLASH_DIRECT, Localization::TW("Ctx.CopyClashDirect").c_str());
    AppendMenuW(menu, ruleFlags, IDM_CTX_CLASH_REJECT, Localization::TW("Ctx.CopyClashReject").c_str());
    AppendMenuW(menu, ruleFlags, IDM_CTX_RULE_BUILDER, Localization::TW("Ctx.OpenRuleBuilder").c_str());
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, ruleFlags, IDM_CTX_ADD_WATCH, Localization::TW("Ctx.AddToWatchlist").c_str());
    if (hasProcess) {
        AppendMenuW(menu, MF_STRING | MF_ENABLED, IDM_CTX_OPEN_PROC_DIR, Localization::TW("Ctx.OpenProcessDir").c_str());
    }
    AppendMenuW(menu, MF_STRING | (!ctxCopyText_.empty() ? MF_ENABLED : MF_GRAYED), IDM_CTX_COPY_NAME, Localization::TW("Ctx.CopyName").c_str());

    POINT pt{};
    GetCursorPos(&pt);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd_, nullptr);
    DestroyMenu(menu);
}

void MainWindow::ExecuteContextCommand(int cmdId) {
    if (cmdId == IDM_CTX_CLASH_DIRECT || cmdId == IDM_CTX_CLASH_REJECT) {
        auto [kind, val] = ProxyRuleGenerator::InferDefaultRule(ctxRuleCandidate_, ctxPreferredDim_);
        std::string rule = ProxyRuleGenerator::Generate(ProxyKernelType::ClashMihomo, kind, val,
            cmdId == IDM_CTX_CLASH_DIRECT ? "DIRECT" : "REJECT");
        if (!rule.empty()) CopyTextToClipboard(hwnd_, Utf8ToWide(rule));
    } else if (cmdId == IDM_CTX_RULE_BUILDER) {
        ShowRuleBuilderDialog(hInst_, hwnd_, ctxRuleCandidate_, ctxPreferredDim_);
    } else if (cmdId == IDM_CTX_ADD_WATCH) {
        WatchRule preset;
        preset.id = GenerateShortId();
        preset.name = ctxCopyText_.empty() ? "New Rule" : ctxCopyText_;
        if (ctxPreferredDim_ == "dest_ip" || (ProxyRuleGenerator::IsUsableValue(ctxRuleCandidate_.destIp) && !ProxyRuleGenerator::IsUsableValue(ctxRuleCandidate_.host)))
            preset.ipOrCidr = ctxRuleCandidate_.destIp;
        if (ctxRuleCandidate_.destPort > 0 && (ctxPreferredDim_ == "dest_port" || !ProxyRuleGenerator::IsUsableValue(ctxRuleCandidate_.host)))
            preset.portSpec = std::to_string(ctxRuleCandidate_.destPort);
        if (ctxPreferredDim_ == "process" || (!ProxyRuleGenerator::IsUsableValue(ctxRuleCandidate_.host) && ProxyRuleGenerator::IsUsableValue(ctxRuleCandidate_.process)))
            preset.processFilter = ctxRuleCandidate_.process;
        if (ctxPreferredDim_ == "host" || (ProxyRuleGenerator::IsUsableValue(ctxRuleCandidate_.host) && !CompiledWatchRule::IsValidIpAddress(ctxRuleCandidate_.host)))
            preset.hostFilter = ctxRuleCandidate_.host;
        preset.protocol = "ALL";
        preset.enabled = true;

        WatchRule created;
        if (ShowWatchRuleDialog(hInst_, hwnd_, preset, created)) {
            AppConfig cfg = coordinator_.GetConfig();
            cfg.watchRules.push_back(std::move(created));
            coordinator_.UpdateConfig(cfg);
            if (state_.activeNav == 2) RefreshCurrentView(true);
        }
    } else if (cmdId == IDM_CTX_OPEN_PROC_DIR) {
        if (ProxyRuleGenerator::IsUsableValue(ctxRuleCandidate_.process)) {
            ProcessPathService::OpenProcessDirectory(hwnd_, ctxRuleCandidate_.process);
        }
    } else if (cmdId == IDM_CTX_COPY_NAME) {
        if (!ctxCopyText_.empty()) CopyTextToClipboard(hwnd_, Utf8ToWide(ctxCopyText_));
    }
}

void MainWindow::OnExportCsv() {
    ExportCsvOptions initOpt;
    if (state_.activeNav == 0) {
        initOpt.module = ExportModuleKind::OverviewRanking;
        initOpt.subIndex = state_.overviewMode;
    } else if (state_.activeNav == 1) {
        initOpt.module = ExportModuleKind::AuditReport;
        initOpt.subIndex = state_.auditDim;
    } else if (state_.activeNav == 2) {
        initOpt.module = ExportModuleKind::Watchlist;
        initOpt.subIndex = 0;
    } else {
        initOpt.module = ExportModuleKind::RawFlows;
        initOpt.subIndex = 0;
    }
    initOpt.scope = state_.scope;
    initOpt.rangeIndex = state_.rangeIndex;

    ExportCsvOptions chosen;
    if (!ShowExportCsvDialog(hInst_, hwnd_, coordinator_.GetConfig().probeMode, initOpt, chosen)) {
        return;
    }

    coordinator_.FlushNow();

    static constexpr const wchar_t* OvTag[3] = { L"Combined", L"Process", L"Host" };
    static constexpr const wchar_t* AuTag[7] = { L"Process", L"Host", L"DestIP", L"Port", L"Rule", L"Outbound", L"Live" };
    static constexpr const char* AuDims[6]   = { "process", "host", "dest_ip", "dest_port", "rule", "outbound" };

    std::wstring modTag = L"Flows";
    if (chosen.module == ExportModuleKind::OverviewRanking) {
        modTag = std::wstring(L"Overview_") + OvTag[std::clamp(chosen.subIndex, 0, 2)];
    } else if (chosen.module == ExportModuleKind::AuditReport) {
        modTag = std::wstring(L"Audit_") + AuTag[std::clamp(chosen.subIndex, 0, 6)];
    } else if (chosen.module == ExportModuleKind::Watchlist) {
        modTag = (chosen.subIndex == 1) ? L"Watchlist_MatchedFlows" : L"Watchlist_Rules";
    }

    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t fileBuf[MAX_PATH]{};
    std::swprintf(fileBuf, MAX_PATH, L"TrafficLens_%s_%s_%04u%02u%02u_%02u%02u.csv",
        modTag.c_str(), Utf8ToWide(chosen.scope).c_str(),
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);

    std::wstring title = Localization::TW("Export.Title");
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd_;
    ofn.lpstrFilter = L"CSV (*.csv)\0*.csv\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrTitle = title.c_str();
    ofn.lpstrDefExt = L"csv";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;

    if (!GetSaveFileNameW(&ofn)) return;

    auto startBucket = GetStartBucketForRange(chosen.rangeIndex);
    bool ok = false;

    if (chosen.module == ExportModuleKind::RawFlows) {
        ok = coordinator_.Database().ExportCsv(fileBuf, startBucket, chosen.scope);
    } else {
        std::ofstream ofs(fileBuf, std::ios::binary | std::ios::trunc);
        if (ofs) {
            const unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
            ofs.write(reinterpret_cast<const char*>(bom), 3);

            if (chosen.module == ExportModuleKind::OverviewRanking) {
                if (chosen.subIndex == 0) {
                    ofs << "Process,Host,DestIP,DestPort,Outbound,DownloadBytes,UploadBytes,TotalBytes,SharePercent\r\n";
                    auto tree = coordinator_.Database().QueryProcessTree(startBucket, chosen.scope, {}, 0);
                    for (const auto& node : tree) {
                        for (const auto& ch : node.children) {
                            ofs << CsvEscapeLocal(ch.process) << ','
                                << CsvEscapeLocal(ch.HostDisplay()) << ','
                                << CsvEscapeLocal(ch.destIp) << ','
                                << ch.destPort << ','
                                << CsvEscapeLocal(ch.outbound) << ','
                                << ch.downloadBytes << ','
                                << ch.uploadBytes << ','
                                << ch.TotalBytes() << ','
                                << FmtShareCsv(ch.sharePercent) << "\r\n";
                        }
                    }
                } else {
                    std::string dim = (chosen.subIndex == 1) ? "process" : "host";
                    ofs << "Item,OutboundDistribution,DownloadBytes,UploadBytes,TotalBytes,SharePercent\r\n";
                    auto rows = coordinator_.Database().QueryTopByDimension(dim, startBucket, chosen.scope, {}, 0);
                    for (const auto& r : rows) {
                        ofs << CsvEscapeLocal(r.name) << ','
                            << CsvEscapeLocal(r.outboundSummary) << ','
                            << r.downloadBytes << ','
                            << r.uploadBytes << ','
                            << r.TotalBytes() << ','
                            << FmtShareCsv(r.sharePercent) << "\r\n";
                    }
                }
            } else if (chosen.module == ExportModuleKind::AuditReport) {
                if (chosen.subIndex == 6) {
                    ofs << "Source,TrafficType,Process,Host,DestIP,DestPort,Protocol,Rule,Outbound,DownloadRateBps,UploadRateBps,DownloadBytes,UploadBytes,TotalBytes\r\n";
                    auto conns = coordinator_.GetLiveConnections();
                    for (const auto& c : conns) {
                        if (chosen.scope == "PROXY" && c.trafficType != "PROXY") continue;
                        if (chosen.scope == "DIRECT" && c.trafficType != "DIRECT") continue;
                        if (chosen.scope == "SYSTEM" && c.trafficType != "SYSTEM") continue;
                        ofs << CsvEscapeLocal(c.source) << ','
                            << CsvEscapeLocal(c.trafficType) << ','
                            << CsvEscapeLocal(c.process) << ','
                            << CsvEscapeLocal(c.host) << ','
                            << CsvEscapeLocal(c.destIp) << ','
                            << c.destPort << ','
                            << CsvEscapeLocal(c.protocol) << ','
                            << CsvEscapeLocal(c.rule) << ','
                            << CsvEscapeLocal(c.outbound) << ','
                            << c.downloadRateBps << ','
                            << c.uploadRateBps << ','
                            << c.downloadBytes << ','
                            << c.uploadBytes << ','
                            << c.TotalBytes() << "\r\n";
                    }
                } else {
                    std::string dim = AuDims[std::clamp(chosen.subIndex, 0, 5)];
                    ofs << "Dimension,Item,OutboundDistribution,DownloadBytes,UploadBytes,TotalBytes,SharePercent\r\n";
                    auto rows = coordinator_.Database().QueryTopByDimension(dim, startBucket, chosen.scope, {}, 0);
                    for (const auto& r : rows) {
                        ofs << CsvEscapeLocal(dim) << ','
                            << CsvEscapeLocal(r.name) << ','
                            << CsvEscapeLocal(r.outboundSummary) << ','
                            << r.downloadBytes << ','
                            << r.uploadBytes << ','
                            << r.TotalBytes() << ','
                            << FmtShareCsv(r.sharePercent) << "\r\n";
                    }
                }
            } else if (chosen.module == ExportModuleKind::Watchlist) {
                auto watchRows = coordinator_.ComputeWatchStats(startBucket, chosen.scope);
                if (chosen.subIndex == 0) {
                    ofs << "RuleName,Condition,Enabled,ActiveConnections,LiveDownloadBps,LiveUploadBps,DownloadBytes,UploadBytes,TotalBytes,SharePercent\r\n";
                    for (const auto& r : watchRows) {
                        ofs << CsvEscapeLocal(r.rule.name) << ','
                            << CsvEscapeLocal(r.TargetSummary()) << ','
                            << (r.rule.enabled ? "true" : "false") << ','
                            << r.activeMatchCount << ','
                            << r.liveDownloadBps << ','
                            << r.liveUploadBps << ','
                            << r.downloadBytes << ','
                            << r.uploadBytes << ','
                            << r.TotalBytes() << ','
                            << FmtShareCsv(r.sharePercent) << "\r\n";
                    }
                } else {
                    ofs << "RuleName,Source,TrafficType,Process,Host,DestIP,DestPort,Protocol,Outbound,DownloadBytes,UploadBytes,TotalBytes\r\n";
                    for (const auto& wr : watchRows) {
                        auto flows = coordinator_.GetWatchMatchedFlows(wr.rule, startBucket, chosen.scope);
                        for (const auto& f : flows) {
                            ofs << CsvEscapeLocal(wr.rule.name) << ','
                                << CsvEscapeLocal(f.source) << ','
                                << CsvEscapeLocal(f.trafficType) << ','
                                << CsvEscapeLocal(f.process) << ','
                                << CsvEscapeLocal(f.host) << ','
                                << CsvEscapeLocal(f.destIp) << ','
                                << f.destPort << ','
                                << CsvEscapeLocal(f.protocol) << ','
                                << CsvEscapeLocal(f.outbound) << ','
                                << f.downloadBytes << ','
                                << f.uploadBytes << ','
                                << f.TotalBytes() << "\r\n";
                        }
                    }
                }
            }
            ok = ofs.good();
        }
    }

    if (ok) {
        MessageBoxW(hwnd_, Localization::F1W("Export.Done", fileBuf).c_str(), L"TrafficLens", MB_OK | MB_ICONINFORMATION);
    } else {
        MessageBoxW(hwnd_, Localization::TW("Export.Failed").c_str(), Localization::TW("Common.Error").c_str(), MB_OK | MB_ICONERROR);
    }
}

void MainWindow::OnWatchAdd() {
    WatchRule emptyRule;
    emptyRule.id = GenerateShortId();
    emptyRule.protocol = "ALL";
    emptyRule.enabled = true;
    WatchRule created;
    if (ShowWatchRuleDialog(hInst_, hwnd_, emptyRule, created)) {
        AppConfig cfg = coordinator_.GetConfig();
        cfg.watchRules.push_back(std::move(created));
        coordinator_.UpdateConfig(cfg);
        RefreshCurrentView(true);
    }
}

void MainWindow::OnWatchEdit() {
    int idx = ListView_GetNextItem(lvWatchRules_, -1, LVNI_SELECTED);
    if (idx < 0 || idx >= static_cast<int>(watchRulesData_.size())) {
        MessageBoxW(hwnd_, Localization::TW("Watch.SelectFirst").c_str(), Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONINFORMATION);
        return;
    }
    WatchRule edited;
    if (ShowWatchRuleDialog(hInst_, hwnd_, watchRulesData_[idx].rule, edited)) {
        AppConfig cfg = coordinator_.GetConfig();
        for (auto& r : cfg.watchRules) {
            if (r.id == edited.id) { r = edited; break; }
        }
        coordinator_.UpdateConfig(cfg);
        RefreshCurrentView(true);
    }
}

void MainWindow::OnWatchDelete() {
    int idx = ListView_GetNextItem(lvWatchRules_, -1, LVNI_SELECTED);
    if (idx < 0 || idx >= static_cast<int>(watchRulesData_.size())) {
        MessageBoxW(hwnd_, Localization::TW("Watch.SelectFirst").c_str(), Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONINFORMATION);
        return;
    }
    const auto& rule = watchRulesData_[idx].rule;
    if (MessageBoxW(hwnd_, Localization::F1W("Watch.DeleteConfirm", Utf8ToWide(rule.name)).c_str(),
            Localization::TW("Common.Confirm").c_str(), MB_YESNO | MB_ICONQUESTION) == IDYES) {
        AppConfig cfg = coordinator_.GetConfig();
        cfg.watchRules.erase(std::remove_if(cfg.watchRules.begin(), cfg.watchRules.end(),
            [&](const WatchRule& r) { return r.id == rule.id; }), cfg.watchRules.end());
        coordinator_.UpdateConfig(cfg);
        state_.selectedWatchRuleId.clear();
        RefreshCurrentView(true);
    }
}

void MainWindow::OnWatchSelectionChanged() {
    if (suppressSelectionNotify_) return;
    int idx = ListView_GetNextItem(lvWatchRules_, -1, LVNI_SELECTED);
    std::string nextId = (idx >= 0 && idx < static_cast<int>(watchRulesData_.size()))
        ? watchRulesData_[static_cast<size_t>(idx)].rule.id : std::string();
    if (nextId == state_.selectedWatchRuleId) return;
    state_.selectedWatchRuleId = nextId;
    if (idx >= 0 && idx < static_cast<int>(watchRulesData_.size())) {
        watchDetailData_ = coordinator_.GetWatchMatchedFlows(watchRulesData_[static_cast<size_t>(idx)].rule, GetSelectedStartBucket(), state_.scope);
        ApplySortToData(IDC_LV_WATCH_DETAIL);
        PopulateWatchDetailList();
    } else {
        watchDetailData_.clear();
        PopulateWatchDetailList();
    }
    InvalidateRect(hwnd_, &rcWatchBotCard_, FALSE);
}

void MainWindow::OnWatchCheckToggled(int rowIndex) {
    if (rowIndex < 0 || rowIndex >= static_cast<int>(watchRulesData_.size())) return;
    std::string targetId = watchRulesData_[rowIndex].rule.id;
    bool nextEnabled = !watchRulesData_[rowIndex].rule.enabled;
    AppConfig cfg = coordinator_.GetConfig();
    for (auto& r : cfg.watchRules) {
        if (r.id == targetId) {
            r.enabled = nextEnabled;
            break;
        }
    }
    coordinator_.UpdateConfig(cfg);
    RefreshCurrentView(true);
}

void MainWindow::OnSaveSettings() {
    AppConfig cfg = coordinator_.GetConfig();
    cfg.language = (setLangIdx_ == 1) ? "en-US" : "zh-CN";
    cfg.probeMode = static_cast<ProbeMode>(std::clamp(setProbeIdx_, 0, 2));
    cfg.proxyEndpointMode = setProxyTcp_ ? ProxyEndpointMode::ManualTcp : ProxyEndpointMode::AutoNamedPipe;
    cfg.manualHost = TrimAscii(WideToUtf8(GetEditTextW(edtSetHost_)));
    int port = std::atoi(WideToUtf8(GetEditTextW(edtSetPort_)).c_str());
    if (port < 1 || port > 65535) {
        MessageBoxW(hwnd_, Localization::TW("Settings.InvalidPort").c_str(), Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONWARNING);
        return;
    }
    cfg.manualPort = port;
    cfg.manualSecret = TrimAscii(WideToUtf8(GetEditTextW(edtSetSecret_)));

    static constexpr int PruneDays[6] = { 0, 7, 30, 90, 180, 365 };
    cfg.autoPruneDays = PruneDays[std::clamp(setAutoPruneIdx_, 0, 5)];

    cfg.minimizeToTrayOnClose = setMinTray_;
    cfg.autostartEnabled = setAutostart_;
    AutostartService::SetEnabled(cfg.autostartEnabled);

    Localization::SetLanguage(cfg.language);
    coordinator_.UpdateConfig(cfg);
    SyncScopeWithProbeMode();
    ApplyLocalization();

    setDirty_ = false;
    setStatusText_ = Localization::TW("Settings.Saved");
    setStatusOk_ = true;
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::OnTestConnection() {
    AppConfig cfg = coordinator_.GetConfig();
    cfg.proxyEndpointMode = setProxyTcp_ ? ProxyEndpointMode::ManualTcp : ProxyEndpointMode::AutoNamedPipe;
    cfg.manualHost = TrimAscii(WideToUtf8(GetEditTextW(edtSetHost_)));
    cfg.manualPort = std::atoi(WideToUtf8(GetEditTextW(edtSetPort_)).c_str());
    cfg.manualSecret = TrimAscii(WideToUtf8(GetEditTextW(edtSetSecret_)));

    EnableWindow(btnTestConn_, FALSE);
    setTestResultState_ = 1;
    setTestResultText_ = Localization::TW("Settings.Testing");
    InvalidateRect(hwnd_, &rcSetTestBox_, FALSE);

    HWND targetHwnd = hwnd_;
    auto token = aliveToken_;
    std::thread([this, cfg, targetHwnd, token]() {
        auto res = ProxyApiProbe::TestConnection(cfg);
        if (token->load()) {
            {
                std::lock_guard<std::mutex> lock(testConnMutex_);
                testConnResult_ = std::move(res);
            }
            PostMessageW(targetHwnd, WM_APP_TEST_CONN_RESULT, 0, 0);
        }
    }).detach();
}

void MainWindow::OnPickManualPruneDate() {
    SYSTEMTIME cur = setManualDate_;
    ParseIsoDateW(GetEditTextW(edtSetManualDate_), cur);
    POINT tl{ rcSetDateBox_.left, rcSetDateBox_.top };
    POINT br{ rcSetDateBox_.right, rcSetDateBox_.bottom };
    ClientToScreen(hwnd_, &tl);
    ClientToScreen(hwnd_, &br);
    RECT anchorScreen{ tl.x, tl.y, br.x, br.y };
    if (ShowDatePickerPopup(hInst_, hwnd_, anchorScreen, cur)) {
        setManualDate_ = cur;
        SetWindowTextW(edtSetManualDate_, FormatIsoDateW(cur).c_str());
        InvalidateRect(hwnd_, &rcSetDateBox_, FALSE);
    }
}

void MainWindow::OnManualPrune() {
    SYSTEMTIME st{};
    if (!ParseIsoDateW(GetEditTextW(edtSetManualDate_), st)) {
        MessageBoxW(hwnd_, Localization::TW("Settings.ManualPruneInvalid").c_str(), Localization::TW("Common.Prompt").c_str(), MB_OK | MB_ICONWARNING);
        return;
    }
    setManualDate_ = st;
    std::wstring dateStr = FormatIsoDateW(st);
    SetWindowTextW(edtSetManualDate_, dateStr.c_str());
    if (MessageBoxW(hwnd_, Localization::F1W("Settings.ManualPruneConfirm", dateStr).c_str(),
            Localization::TW("Common.Confirm").c_str(), MB_YESNO | MB_ICONWARNING) == IDYES) {
        coordinator_.FlushNow();
        char bucket[32];
        std::snprintf(bucket, sizeof(bucket), "%04u-%02u-%02u 00:00", st.wYear, st.wMonth, st.wDay);
        int deleted = coordinator_.Database().DeleteBefore(bucket, true);
        setStatusText_ = Localization::F1W("Settings.ManualPruneDone", std::to_wstring(deleted));
        setStatusOk_ = true;
        InvalidateRect(hwnd_, &rcSetActionBar_, FALSE);
    }
}

void MainWindow::OnClearDatabase() {
    if (MessageBoxW(hwnd_, Localization::TW("Settings.ClearConfirm").c_str(),
            Localization::TW("Common.Confirm").c_str(), MB_YESNO | MB_ICONWARNING) == IDYES) {
        coordinator_.FlushNow();
        coordinator_.Database().ClearAllData();
        overviewStats_ = {};
        ovTreeData_.clear();
        ovTreeVisible_.clear();
        ovSingleData_.clear();
        auditData_.clear();
        watchDetailData_.clear();
        lastDbRefresh_ = {};
        PopulateOvCombinedList();
        PopulateOvSingleList();
        PopulateAuditList();
        PopulateWatchDetailList();
        setStatusText_ = Localization::TW("Settings.Saved");
        setStatusOk_ = true;
        InvalidateRect(hwnd_, &rcSetActionBar_, FALSE);
    }
}

void MainWindow::OnElevateRestart() {
    wchar_t exe[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exe, MAX_PATH) > 0) {
        HINSTANCE r = ShellExecuteW(hwnd_, L"runas", exe, L"--wait-mutex", nullptr, SW_SHOWNORMAL);
        if (reinterpret_cast<INT_PTR>(r) > 32 && onQuitRequested_) {
            onQuitRequested_();
        }
    }
}

LRESULT CALLBACK MainWindow::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    MainWindow* self = nullptr;
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        self = static_cast<MainWindow*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        self->hwnd_ = hwnd;
        return TRUE;
    }
    self = reinterpret_cast<MainWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (self) return self->HandleMessage(msg, wParam, lParam);
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

LRESULT MainWindow::HandleMessage(UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE:
            CreateChildControls();
            return 0;

        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
            mmi->ptMinTrackSize.x = res_.S(960);
            mmi->ptMinTrackSize.y = res_.S(600);
            return 0;
        }

        case WM_DPICHANGED: {
            UINT newDpi = HIWORD(wParam);
            const auto* suggested = reinterpret_cast<const RECT*>(lParam);
            ApplyDpiChange(newDpi, suggested);
            return 0;
        }

        case WM_SIZE:
            LayoutControls(LOWORD(lParam), HIWORD(lParam));
            SyncUiActivityState();
            return 0;

        case WM_ACTIVATE:
            SyncUiActivityState();
            return 0;

        case WM_TIMER:
            if (wParam == TIMER_UI_REFRESH) OnUiTimerTick();
            else if (wParam == TIMER_SEARCH_DEBOUNCE) {
                KillTimer(hwnd_, TIMER_SEARCH_DEBOUNCE);
                RefreshCurrentView(true);
            }
            return 0;

        case WM_APP_DB_RESULT:
            ApplyAsyncDbResult();
            return 0;

        case WM_APP_ICONS_READY: {
            HWND listViews[] = {
                lvOvCombined_, lvOvSingle_, lvLiveDown_, lvLiveUp_,
                lvAudit_, lvLiveConn_, lvWatchDetail_
            };
            for (HWND lv : listViews) {
                if (lv && IsWindowVisible(lv)) InvalidateRect(lv, nullptr, FALSE);
            }
            return 0;
        }

        case WM_APP_TEST_CONN_RESULT: {
            std::pair<bool, std::string> res;
            {
                std::lock_guard<std::mutex> lock(testConnMutex_);
                res = testConnResult_;
            }
            EnableWindow(btnTestConn_, TRUE);
            setTestResultState_ = res.first ? 2 : 3;
            setTestResultText_ = Utf8ToWide(res.second);
            InvalidateRect(hwnd_, &rcSetTestBox_, FALSE);
            return 0;
        }

        case WM_DRAWITEM: {
            auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lParam);
            if (!dis) break;
            ModernButtonKind kind = ModernButtonKind::Secondary;
            VectorIconId ic = VectorIconId::None;
            if (dis->CtlID == IDC_EXPORT_BTN)        { kind = ModernButtonKind::Primary;   ic = VectorIconId::Export; }
            else if (dis->CtlID == IDC_REFRESH_BTN)  { kind = ModernButtonKind::Secondary; ic = VectorIconId::Refresh; }
            else if (dis->CtlID == IDC_WATCH_ADD_BTN){ kind = ModernButtonKind::Primary;   ic = VectorIconId::Plus; }
            else if (dis->CtlID == IDC_WATCH_EDIT_BTN){ kind = ModernButtonKind::Secondary; ic = VectorIconId::Edit; }
            else if (dis->CtlID == IDC_WATCH_DEL_BTN){ kind = ModernButtonKind::Danger;    ic = VectorIconId::Trash; }
            else if (dis->CtlID == IDC_SET_ELEVATE_BTN) { kind = ModernButtonKind::Secondary; ic = VectorIconId::Shield; }
            else if (dis->CtlID == IDC_SET_TEST_BTN) { kind = ModernButtonKind::Secondary; ic = VectorIconId::Plug; }
            else if (dis->CtlID == IDC_SET_MANUAL_PRUNE_BTN) { kind = ModernButtonKind::Secondary; ic = VectorIconId::Trash; }
            else if (dis->CtlID == IDC_SET_OPEN_DIR_BTN) { kind = ModernButtonKind::Secondary; ic = VectorIconId::Folder; }
            else if (dis->CtlID == IDC_SET_SAVE_BTN) { kind = ModernButtonKind::Primary;   ic = VectorIconId::Check; }
            else if (dis->CtlID == IDC_SET_CLEAR_DB_BTN) { kind = ModernButtonKind::Danger; ic = VectorIconId::Trash; }

            DrawModernButtonGdiPlus(dis, kind, ic, res_.fontRegular, ThemePalette::BgSurface, res_.dpi);
            return TRUE;
        }

        case WM_ERASEBKGND:
            return 1;

        case WM_PAINT:
            OnPaint();
            return 0;

        case WM_CTLCOLOREDIT: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            HWND ctrl = reinterpret_cast<HWND>(lParam);
            int id = GetDlgCtrlID(ctrl);
            if (id == IDC_AUDIT_SEARCH || id == IDC_OV_SEARCH) {
                SetBkColor(hdc, ThemePalette::BgSurfaceAlt);
                SetTextColor(hdc, ThemePalette::TextPrimary);
                return reinterpret_cast<LRESULT>(res_.brSurfaceAlt);
            }
            if (id == IDC_SET_HOST_EDIT || id == IDC_SET_PORT_EDIT || id == IDC_SET_SECRET_EDIT || id == IDC_SET_MANUAL_DATE) {
                SetBkColor(hdc, ThemePalette::BgSurface);
                SetTextColor(hdc, ThemePalette::TextPrimary);
                return reinterpret_cast<LRESULT>(res_.brSurface);
            }
            break;
        }

        case WM_CTLCOLORSTATIC:
        case WM_CTLCOLORBTN: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            HWND ctrl = reinterpret_cast<HWND>(lParam);
            int id = GetDlgCtrlID(ctrl);
            if ((id == IDC_SET_HOST_EDIT || id == IDC_SET_PORT_EDIT || id == IDC_SET_SECRET_EDIT) && !IsWindowEnabled(ctrl)) {
                SetBkColor(hdc, ThemePalette::BgMuted);
                SetTextColor(hdc, ThemePalette::TextMuted);
                return reinterpret_cast<LRESULT>(res_.brMuted);
            }
            SetBkColor(hdc, ThemePalette::BgSurface);
            SetTextColor(hdc, (id == IDC_AUDIT_LIVE_COUNT) ? ThemePalette::TextSecondary : ThemePalette::TextPrimary);
            return reinterpret_cast<LRESULT>(res_.brSurface);
        }

        case WM_MOUSEMOVE: {
            if (!mouseTracking_) {
                TRACKMOUSEEVENT tme{};
                tme.cbSize = sizeof(tme);
                tme.dwFlags = TME_LEAVE;
                tme.hwndTrack = hwnd_;
                TrackMouseEvent(&tme);
                mouseTracking_ = true;
            }
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            int found = -1;
            for (size_t i = 0; i < clickRegions_.size(); ++i) {
                if (PtInRect(&clickRegions_[i].rect, pt)) {
                    found = static_cast<int>(i);
                    break;
                }
            }
            if (found != hoveredRegionIdx_) {
                hoveredRegionIdx_ = found;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return 0;
        }

        case WM_MOUSELEAVE: {
            mouseTracking_ = false;
            if (hoveredRegionIdx_ != -1) {
                hoveredRegionIdx_ = -1;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return 0;
        }

        case WM_SETCURSOR: {
            if (LOWORD(lParam) == HTCLIENT && hoveredRegionIdx_ >= 0) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
            break;
        }

        case WM_LBUTTONDOWN: {
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            for (const auto& reg : clickRegions_) {
                if (PtInRect(&reg.rect, pt)) {
                    HandleRegionClick(reg);
                    return 0;
                }
            }
            if (state_.activeNav == 3) {
                if (setProxyTcp_ && PtInRect(&rcSetHostBox_, pt)) { SetFocus(edtSetHost_); return 0; }
                if (setProxyTcp_ && PtInRect(&rcSetPortBox_, pt)) { SetFocus(edtSetPort_); return 0; }
                if (setProxyTcp_ && PtInRect(&rcSetSecretBox_, pt)) { SetFocus(edtSetSecret_); return 0; }
                if (PtInRect(&rcSetDateBox_, pt)) { SetFocus(edtSetManualDate_); return 0; }
            } else if (state_.activeNav == 0 && PtInRect(&rcOvSearchBox_, pt)) {
                SetFocus(edtOvSearch_);
                return 0;
            } else if (state_.activeNav == 1 && PtInRect(&rcAuditSearchBox_, pt)) {
                SetFocus(edtSearch_);
                return 0;
            }
            return 0;
        }

        case WM_COMMAND: {
            if (initializing_) return 0;
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);

            if (id >= IDM_CTX_CLASH_DIRECT && id <= IDM_CTX_COPY_NAME) {
                ExecuteContextCommand(id);
                return 0;
            }
            if (id >= IDM_LIMIT_BASE && id < IDM_LIMIT_BASE + 5) {
                state_.overviewLimitIndex = id - IDM_LIMIT_BASE;
                RefreshCurrentView(true);
                InvalidateRect(hwnd_, &rcOvLimitPill_, FALSE);
                return 0;
            }
            if (id == IDC_REFRESH_BTN && code == BN_CLICKED) {
                coordinator_.FlushNow();
                RefreshCurrentView(true);
            } else if (id == IDC_EXPORT_BTN && code == BN_CLICKED) {
                OnExportCsv();
            } else if (id == IDC_OV_SEARCH && code == EN_CHANGE) {
                bool wasEmpty = state_.overviewSearch.empty();
                state_.overviewSearch = GetEditTextW(edtOvSearch_);
                bool isEmpty = state_.overviewSearch.empty();
                if (wasEmpty != isEmpty) {
                    RECT rc{};
                    GetClientRect(hwnd_, &rc);
                    LayoutControls(rc.right - rc.left, rc.bottom - rc.top);
                    InvalidateRect(hwnd_, &rcOvSearchBox_, FALSE);
                }
                SetTimer(hwnd_, TIMER_SEARCH_DEBOUNCE, 180, nullptr);
            } else if (id == IDC_AUDIT_SEARCH && code == EN_CHANGE) {
                bool wasEmpty = state_.auditSearch.empty();
                state_.auditSearch = GetEditTextW(edtSearch_);
                bool isEmpty = state_.auditSearch.empty();
                if (wasEmpty != isEmpty) {
                    RECT rc{};
                    GetClientRect(hwnd_, &rc);
                    LayoutControls(rc.right - rc.left, rc.bottom - rc.top);
                    InvalidateRect(hwnd_, &rcAuditSearchBox_, FALSE);
                }
                if (state_.auditDim == 6) {
                    RefreshLivePanels();
                } else {
                    SetTimer(hwnd_, TIMER_SEARCH_DEBOUNCE, 180, nullptr);
                }
            } else if (id == IDC_WATCH_ADD_BTN && code == BN_CLICKED) {
                OnWatchAdd();
            } else if (id == IDC_WATCH_EDIT_BTN && code == BN_CLICKED) {
                OnWatchEdit();
            } else if (id == IDC_WATCH_DEL_BTN && code == BN_CLICKED) {
                OnWatchDelete();
            } else if ((id == IDC_SET_HOST_EDIT || id == IDC_SET_PORT_EDIT || id == IDC_SET_SECRET_EDIT || id == IDC_SET_MANUAL_DATE) &&
                       (code == EN_SETFOCUS || code == EN_KILLFOCUS)) {
                focusedEdit_ = (code == EN_SETFOCUS) ? reinterpret_cast<HWND>(lParam) : nullptr;
                InvalidateRect(hwnd_, (id == IDC_SET_MANUAL_DATE) ? &rcSetCard4_ : &rcSetCard3_, FALSE);
            } else if ((id == IDC_SET_HOST_EDIT || id == IDC_SET_PORT_EDIT || id == IDC_SET_SECRET_EDIT) && code == EN_CHANGE) {
                MarkSettingsDirty();
            } else if (id == IDC_SET_TEST_BTN && code == BN_CLICKED) {
                OnTestConnection();
            } else if (id == IDC_SET_MANUAL_PRUNE_BTN && code == BN_CLICKED) {
                OnManualPrune();
            } else if (id == IDC_SET_SAVE_BTN && code == BN_CLICKED) {
                OnSaveSettings();
            } else if (id == IDC_SET_OPEN_DIR_BTN && code == BN_CLICKED) {
                ShellExecuteW(hwnd_, L"open", coordinator_.Store().DataDirectory().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            } else if (id == IDC_SET_CLEAR_DB_BTN && code == BN_CLICKED) {
                OnClearDatabase();
            } else if (id == IDC_SET_ELEVATE_BTN && code == BN_CLICKED) {
                OnElevateRestart();
            }
            return 0;
        }

        case WM_NOTIFY: {
            auto* hdr = reinterpret_cast<NMHDR*>(lParam);
            if (!hdr) break;
            if (hdr->code == NM_CUSTOMDRAW) {
                return HandleListViewCustomDraw(reinterpret_cast<NMLVCUSTOMDRAW*>(lParam));
            }
            if (hdr->code == LVN_COLUMNCLICK) {
                auto* lv = reinterpret_cast<NMLISTVIEW*>(lParam);
                OnColumnClick(hdr->hwndFrom, lv->iSubItem);
                return 0;
            }
            if (hdr->code == NM_CLICK && hdr->idFrom == IDC_LV_OV_COMBINED) {
                auto* ia = reinterpret_cast<NMITEMACTIVATE*>(lParam);
                if (ia->iItem >= 0 && ia->iSubItem == 0) {
                    RECT itemRc{};
                    if (ListView_GetSubItemRect(lvOvCombined_, ia->iItem, 0, LVIR_BOUNDS, &itemRc)) {
                        int relX = ia->ptAction.x - itemRc.left;
                        if (relX >= 0 && relX <= res_.S(24)) {
                            ToggleProcessBranch(ia->iItem);
                        }
                    }
                }
                return 0;
            }
            if (hdr->code == NM_DBLCLK && hdr->idFrom == IDC_LV_OV_COMBINED) {
                auto* ia = reinterpret_cast<NMITEMACTIVATE*>(lParam);
                if (ia->iItem >= 0) ToggleProcessBranch(ia->iItem);
                return 0;
            }
            if (hdr->code == NM_CLICK && hdr->idFrom == IDC_LV_WATCH_RULES) {
                auto* ia = reinterpret_cast<NMITEMACTIVATE*>(lParam);
                // 点击规则名称列最左侧的 Fluent 选择框区域即刻切换启停（兼容水平滚动偏移）
                if (ia->iItem >= 0 && ia->iSubItem == 0) {
                    RECT itemRc{};
                    if (ListView_GetSubItemRect(lvWatchRules_, ia->iItem, 0, LVIR_BOUNDS, &itemRc)) {
                        int relX = ia->ptAction.x - itemRc.left;
                        if (relX >= 0 && relX <= res_.S(34)) {
                            OnWatchCheckToggled(ia->iItem);
                        }
                    }
                }
                return 0;
            }
            if (hdr->code == NM_RCLICK) {
                auto* ia = reinterpret_cast<NMITEMACTIVATE*>(lParam);
                if (ia->iItem >= 0) HandleListRightClick(hdr->hwndFrom, ia->iItem);
                return 0;
            }
            if (hdr->code == LVN_ITEMCHANGED && hdr->idFrom == IDC_LV_WATCH_RULES) {
                if (!suppressSelectionNotify_) {
                    auto* lv = reinterpret_cast<NMLISTVIEW*>(lParam);
                    if ((lv->uNewState & LVIS_SELECTED) != 0) {
                        OnWatchSelectionChanged();
                    }
                }
                return 0;
            }
            break;
        }

        case WM_CLOSE: {
            if (!isExplicitExit_() && coordinator_.GetConfig().minimizeToTrayOnClose) {
                closingToTray_ = true;
                KillTimer(hwnd_, TIMER_UI_REFRESH);
                KillTimer(hwnd_, TIMER_SEARCH_DEBOUNCE);
                coordinator_.SetUiActive(false);
                if (aliveToken_) aliveToken_->store(false);
                DestroyWindow(hwnd_);
                return 0;
            }
            if (onQuitRequested_) onQuitRequested_();
            DestroyWindow(hwnd_);
            return 0;
        }

        case WM_DESTROY: {
            KillTimer(hwnd_, TIMER_UI_REFRESH);
            KillTimer(hwnd_, TIMER_SEARCH_DEBOUNCE);
            if (aliveToken_) aliveToken_->store(false);
            SetWindowLongPtrW(hwnd_, GWLP_USERDATA, 0);
            hwnd_ = nullptr;
            if (closingToTray_ && onHiddenToTray_) {
                auto cb = std::move(onHiddenToTray_);
                cb();
            }
            return 0;
        }
    }
    return DefWindowProcW(hwnd_, msg, wParam, lParam);
}

} // namespace tl
