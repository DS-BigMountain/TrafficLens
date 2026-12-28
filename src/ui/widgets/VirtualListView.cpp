#include "VirtualListView.h"
#include <uxtheme.h>
#include <windowsx.h>
#include <algorithm>
#include <cmath>

namespace tl {

namespace {

constexpr UINT_PTR kLvTooltipSubclassId = 101;
constexpr UINT_PTR kLvTooltipTimerId = 4201;

struct LvTooltipState {
    HWND lv = nullptr;
    HWND tipHwnd = nullptr;
    UINT dpi = 96;
    bool mouseTracking = false;
    bool trackingActive = false;
    bool pendingShow = false;
    int activeRow = -1;
    int activeCol = -1;
    POINT pendingPt{};
    std::wstring activeText;
    VirtualListView::CellTooltipProvider provider;
};

TTTOOLINFOW MakeLvToolInfo(HWND lv, const wchar_t* text) {
    TTTOOLINFOW ti{};
    ti.cbSize = TTTOOLINFOW_V2_SIZE;
    ti.uFlags = TTF_IDISHWND | TTF_TRACK | TTF_ABSOLUTE;
    ti.hwnd = lv;
    ti.uId = reinterpret_cast<UINT_PTR>(lv);
    ti.lpszText = const_cast<LPWSTR>(text ? text : L"");
    return ti;
}

void ApplyLvTooltipTheme(LvTooltipState* st, bool isDark, UINT dpi) {
    if (!st) return;
    st->dpi = dpi ? dpi : 96;
    if (!st->tipHwnd || !IsWindow(st->tipHwnd)) return;
    SetWindowTheme(st->tipHwnd, isDark ? L"DarkMode_Explorer" : L"Explorer", nullptr);
    const auto& pal = ThemeManager::Colors();
    SendMessageW(st->tipHwnd, TTM_SETTIPBKCOLOR, static_cast<WPARAM>(pal.bgSurface), 0);
    SendMessageW(st->tipHwnd, TTM_SETTIPTEXTCOLOR, static_cast<WPARAM>(pal.textPrimary), 0);
    SendMessageW(st->tipHwnd, TTM_SETMAXTIPWIDTH, 0, MulDiv(480, static_cast<int>(st->dpi), 96));
}

void HideLvTooltip(LvTooltipState* st) {
    if (!st) return;
    if (st->lv && IsWindow(st->lv)) {
        KillTimer(st->lv, kLvTooltipTimerId);
    }
    if (st->trackingActive && st->tipHwnd && IsWindow(st->tipHwnd) && st->lv) {
        TTTOOLINFOW ti = MakeLvToolInfo(st->lv, L"");
        SendMessageW(st->tipHwnd, TTM_TRACKACTIVATE, FALSE, reinterpret_cast<LPARAM>(&ti));
    }
    st->trackingActive = false;
    st->pendingShow = false;
    st->activeRow = -1;
    st->activeCol = -1;
    st->activeText.clear();
}

void ShowLvTooltipTracked(LvTooltipState* st, POINT clientPt) {
    if (!st || !st->lv || !st->tipHwnd || !IsWindow(st->lv) || !IsWindow(st->tipHwnd) ||
        !IsWindowVisible(st->lv) || st->activeText.empty()) {
        HideLvTooltip(st);
        return;
    }

    HWND root = GetAncestor(st->lv, GA_ROOT);
    if (root && (!IsWindowVisible(root) || IsIconic(root))) {
        HideLvTooltip(st);
        return;
    }

    POINT scrPt = clientPt;
    ClientToScreen(st->lv, &scrPt);
    int x = scrPt.x + MulDiv(12, static_cast<int>(st->dpi), 96);
    int y = scrPt.y + MulDiv(20, static_cast<int>(st->dpi), 96);

    HMONITOR hMon = MonitorFromWindow(root ? root : st->lv, MONITOR_DEFAULTTONULL);
    if (hMon) {
        MONITORINFO mi{};
        mi.cbSize = sizeof(mi);
        if (GetMonitorInfoW(hMon, &mi)) {
            int maxX = std::max<int>(mi.rcWork.left, mi.rcWork.right - MulDiv(120, static_cast<int>(st->dpi), 96));
            int maxY = std::max<int>(mi.rcWork.top, mi.rcWork.bottom - MulDiv(40, static_cast<int>(st->dpi), 96));
            x = std::clamp<int>(x, mi.rcWork.left + MulDiv(4, static_cast<int>(st->dpi), 96), maxX);
            y = std::clamp<int>(y, mi.rcWork.top + MulDiv(4, static_cast<int>(st->dpi), 96), maxY);
        }
    }

    SendMessageW(st->tipHwnd, TTM_TRACKPOSITION, 0, MAKELPARAM(x, y));
    TTTOOLINFOW ti = MakeLvToolInfo(st->lv, st->activeText.c_str());
    SendMessageW(st->tipHwnd, TTM_TRACKACTIVATE, TRUE, reinterpret_cast<LPARAM>(&ti));
    st->trackingActive = true;
}

LRESULT CALLBACK LvTooltipSubclassProc(
    HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam,
    UINT_PTR uIdSubclass, DWORD_PTR dwRefData) {
    auto* st = reinterpret_cast<LvTooltipState*>(dwRefData);
    switch (msg) {
        case WM_MOUSEMOVE: {
            if (!st) break;
            if (!st->mouseTracking) {
                TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd, 0 };
                TrackMouseEvent(&tme);
                st->mouseTracking = true;
            }
            POINT pt{ GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
            LVHITTESTINFO hti{};
            hti.pt = pt;
            ListView_SubItemHitTest(hwnd, &hti);
            int row = hti.iItem;
            int col = hti.iSubItem;
            if (row < 0 || col < 0) {
                HideLvTooltip(st);
                break;
            }
            if (row == st->activeRow && col == st->activeCol && (st->trackingActive || st->pendingShow)) {
                if (st->pendingShow) st->pendingPt = pt;
                break;
            }

            wchar_t dispBuf[1024]{};
            ListView_GetItemText(hwnd, row, col, dispBuf, 1024);
            std::wstring dispText = dispBuf;
            std::wstring provText = st->provider ? st->provider(row, col) : std::wstring{};
            std::wstring fullText = !provText.empty() ? provText : dispText;
            if (fullText.empty()) {
                HideLvTooltip(st);
                break;
            }

            bool richer = (!provText.empty() && (provText.find(L'\n') != std::wstring::npos ||
                (!dispText.empty() && provText != dispText)));
            bool overflows = false;
            if (!richer) {
                RECT cellRc{};
                if (VirtualListView::GetSubItemRectFixed(hwnd, row, col, cellRc)) {
                    int pad = MulDiv(16, static_cast<int>(st->dpi), 96);
                    if (col == 0) pad += MulDiv(24, static_cast<int>(st->dpi), 96);
                    int availW = std::max<int>(4, static_cast<int>(cellRc.right - cellRc.left) - pad);
                    HDC hdc = GetDC(hwnd);
                    if (hdc) {
                        HFONT font = reinterpret_cast<HFONT>(SendMessageW(hwnd, WM_GETFONT, 0, 0));
                        HGDIOBJ oldF = font ? SelectObject(hdc, font) : nullptr;
                        const std::wstring& measureStr = !dispText.empty() ? dispText : fullText;
                        RECT calcRc{ 0, 0, 0, 0 };
                        DrawTextW(hdc, measureStr.c_str(), -1, &calcRc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
                        if (oldF) SelectObject(hdc, oldF);
                        ReleaseDC(hwnd, hdc);
                        overflows = (static_cast<int>(calcRc.right - calcRc.left) > availW);
                    }
                }
            }

            if (!richer && !overflows) {
                HideLvTooltip(st);
                break;
            }

            st->activeRow = row;
            st->activeCol = col;
            st->activeText = std::move(fullText);
            st->pendingPt = pt;

            if (st->tipHwnd && IsWindow(st->tipHwnd)) {
                TTTOOLINFOW ti = MakeLvToolInfo(hwnd, st->activeText.c_str());
                SendMessageW(st->tipHwnd, TTM_UPDATETIPTEXTW, 0, reinterpret_cast<LPARAM>(&ti));
            }
            if (st->trackingActive) {
                KillTimer(hwnd, kLvTooltipTimerId);
                st->pendingShow = false;
                ShowLvTooltipTracked(st, pt);
            } else {
                st->pendingShow = true;
                SetTimer(hwnd, kLvTooltipTimerId, 200, nullptr);
            }
            break;
        }
        case WM_TIMER:
            if (wParam == kLvTooltipTimerId && st) {
                KillTimer(hwnd, kLvTooltipTimerId);
                if (st->pendingShow && !st->activeText.empty()) {
                    st->pendingShow = false;
                    ShowLvTooltipTracked(st, st->pendingPt);
                }
                return 0;
            }
            break;
        case WM_MOUSELEAVE:
            if (st) {
                st->mouseTracking = false;
                HideLvTooltip(st);
            }
            break;
        case WM_LBUTTONDOWN:
        case WM_RBUTTONDOWN:
        case WM_VSCROLL:
        case WM_HSCROLL:
        case WM_MOUSEWHEEL:
        case WM_KILLFOCUS:
            HideLvTooltip(st);
            break;
        case WM_SHOWWINDOW:
            if (!wParam) HideLvTooltip(st);
            break;
        case WM_NCDESTROY:
            if (st) {
                HideLvTooltip(st);
                if (st->tipHwnd && IsWindow(st->tipHwnd)) {
                    DestroyWindow(st->tipHwnd);
                }
                delete st;
            }
            RemoveWindowSubclass(hwnd, LvTooltipSubclassProc, uIdSubclass);
            break;
    }
    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

LvTooltipState* EnsureLvTooltipSubclass(HWND lv, HINSTANCE hInst, UINT dpi) {
    if (!lv || !IsWindow(lv)) return nullptr;
    DWORD_PTR existing = 0;
    if (GetWindowSubclass(lv, LvTooltipSubclassProc, kLvTooltipSubclassId, &existing) && existing) {
        return reinterpret_cast<LvTooltipState*>(existing);
    }
    auto* st = new LvTooltipState{};
    st->lv = lv;
    st->dpi = dpi ? dpi : GetDpiForWindow(lv);
    if (st->dpi == 0) st->dpi = 96;
    if (!hInst) hInst = reinterpret_cast<HINSTANCE>(GetWindowLongPtrW(lv, GWLP_HINSTANCE));
    st->tipHwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        TOOLTIPS_CLASSW,
        nullptr,
        WS_POPUP | TTS_NOPREFIX | TTS_ALWAYSTIP,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
        lv, nullptr, hInst, nullptr);
    if (st->tipHwnd) {
        TTTOOLINFOW ti = MakeLvToolInfo(lv, L"");
        SendMessageW(st->tipHwnd, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&ti));
        ApplyLvTooltipTheme(st, ThemeManager::IsDark(), st->dpi);
    }
    SetWindowSubclass(lv, LvTooltipSubclassProc, kLvTooltipSubclassId, reinterpret_cast<DWORD_PTR>(st));
    return st;
}

} // namespace

HWND VirtualListView::Create(HWND parent, HINSTANCE hInst, int id, const UiResources& res, HIMAGELIST rowHeightImgList) {
    HWND lv = CreateWindowExW(
        0, WC_LISTVIEWW, L"",
        WS_CHILD | LVS_REPORT | LVS_OWNERDATA | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
        0, 0, 100, 100,
        parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
    ListView_SetExtendedListViewStyle(lv, LVS_EX_DOUBLEBUFFER | LVS_EX_FULLROWSELECT);
    SendMessageW(lv, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
    if (rowHeightImgList) ListView_SetImageList(lv, rowHeightImgList, LVSIL_SMALL);
    ThemeManager::ApplyListViewTheme(lv);
    SendMessageW(lv, WM_UPDATEUISTATE, MAKEWPARAM(UIS_SET, UISF_HIDEFOCUS), 0);
    InstallModernListHeader(lv, res.fontHeader, res.dpi);
    EnsureLvTooltipSubclass(lv, hInst, res.dpi);
    return lv;
}

void VirtualListView::SetCellTooltipProvider(HWND lv, CellTooltipProvider provider) {
    if (!lv || !IsWindow(lv)) return;
    auto* st = EnsureLvTooltipSubclass(lv, nullptr, GetDpiForWindow(lv));
    if (st) {
        st->provider = std::move(provider);
    }
}

void VirtualListView::SetColumns(HWND lv, const std::vector<std::tuple<std::wstring, int, int>>& cols) {
    if (!lv) return;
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

void VirtualListView::UpdateColumnHeaders(HWND lv, const std::vector<std::wstring>& titles) {
    if (!lv) return;
    for (size_t i = 0; i < titles.size(); ++i) {
        LVCOLUMNW c{};
        c.mask = LVCF_TEXT;
        c.pszText = const_cast<LPWSTR>(titles[i].c_str());
        ListView_SetColumn(lv, static_cast<int>(i), &c);
    }
    if (HWND hdr = ListView_GetHeader(lv)) InvalidateRect(hdr, nullptr, FALSE);
}

void VirtualListView::FitColumnsToWidth(HWND lv, const std::vector<FlexColumn>& specs, int availWidth, UINT dpi) {
    if (!lv || specs.empty() || availWidth <= 0) return;
    HWND hdr = ListView_GetHeader(lv);
    int colCount = hdr ? Header_GetItemCount(hdr) : static_cast<int>(specs.size());
    if (colCount <= 0) return;

    int vscroll = GetSystemMetricsForDpi(SM_CXVSCROLL, dpi ? dpi : 96);
    if (vscroll <= 0) vscroll = GetSystemMetrics(SM_CXVSCROLL);
    int targetW = std::max(64, availWidth - vscroll - 2);

    size_t n = std::min<size_t>(specs.size(), static_cast<size_t>(colCount));
    std::vector<int> widths(n, 0);
    std::vector<bool> locked(n, false);

    int minSum = 0;
    for (size_t i = 0; i < n; ++i) {
        widths[i] = std::max(24, specs[i].minWidth);
        minSum += widths[i];
        if (specs[i].weight <= 0.0) locked[i] = true;
    }

    if (targetW > minSum) {
        int extra = targetW - minSum;
        for (int pass = 0; pass < 4 && extra > 0; ++pass) {
            double totalWeight = 0.0;
            for (size_t i = 0; i < n; ++i) {
                if (!locked[i] && specs[i].weight > 0.0) totalWeight += specs[i].weight;
            }
            if (totalWeight <= 0.0) break;

            int distributed = 0;
            bool hitCap = false;
            for (size_t i = 0; i < n; ++i) {
                if (locked[i] || specs[i].weight <= 0.0) continue;
                int add = static_cast<int>(std::floor(extra * (specs[i].weight / totalWeight)));
                if (specs[i].maxWidth > 0 && widths[i] + add >= specs[i].maxWidth) {
                    int allowed = std::max(0, specs[i].maxWidth - widths[i]);
                    widths[i] += allowed;
                    distributed += allowed;
                    locked[i] = true;
                    hitCap = true;
                } else {
                    widths[i] += add;
                    distributed += add;
                }
            }
            extra -= distributed;
            if (!hitCap) break;
        }
        if (extra > 0) {
            size_t best = n;
            double bestW = -1.0;
            for (size_t i = 0; i < n; ++i) {
                if (!locked[i] && specs[i].weight > bestW) {
                    bestW = specs[i].weight;
                    best = i;
                }
            }
            if (best < n) {
                widths[best] += extra;
            }
        }
    }

    bool anyChanged = false;
    for (size_t i = 0; i < n; ++i) {
        if (ListView_GetColumnWidth(lv, static_cast<int>(i)) != widths[i]) {
            anyChanged = true;
            break;
        }
    }
    if (!anyChanged) return;

    SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
    for (size_t i = 0; i < n; ++i) {
        if (ListView_GetColumnWidth(lv, static_cast<int>(i)) != widths[i]) {
            ListView_SetColumnWidth(lv, static_cast<int>(i), widths[i]);
        }
    }
    SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
    RedrawWindow(lv, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
}

void VirtualListView::ApplyTheme(HWND lv, const UiResources& res, HIMAGELIST rowHeightImgList) {
    if (!lv) return;
    SendMessageW(lv, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
    if (rowHeightImgList) {
        ListView_SetImageList(lv, rowHeightImgList, LVSIL_SMALL);
    }
    ThemeManager::ApplyListViewTheme(lv);
    UpdateModernListHeader(lv, res.fontHeader, res.dpi);
    DWORD_PTR refData = 0;
    if (GetWindowSubclass(lv, LvTooltipSubclassProc, kLvTooltipSubclassId, &refData) && refData) {
        ApplyLvTooltipTheme(reinterpret_cast<LvTooltipState*>(refData), ThemeManager::IsDark(), res.dpi);
    }
    InvalidateRect(lv, nullptr, TRUE);
}

void VirtualListView::UpdateSortArrows(HWND lv, const SortState& sort) {
    if (!lv) return;
    HWND hdr = ListView_GetHeader(lv);
    if (!hdr) return;
    int count = Header_GetItemCount(hdr);
    for (int i = 0; i < count; ++i) {
        HDITEMW hi{};
        hi.mask = HDI_FORMAT;
        Header_GetItem(hdr, i, &hi);
        hi.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
        if (i == sort.column) hi.fmt |= (sort.ascending ? HDF_SORTUP : HDF_SORTDOWN);
        Header_SetItem(hdr, i, &hi);
    }
    InvalidateRect(hdr, nullptr, FALSE);
}

void VirtualListView::SyncCountAndSelection(
    HWND lv,
    int newCount,
    const std::vector<std::string>& oldKeys,
    const std::vector<std::string>& newKeys,
    bool& suppressNotify,
    const std::string& explicitSelectKey) {
    if (!lv || !IsWindow(lv)) return;

    int oldSelIdx = ListView_GetNextItem(lv, -1, LVNI_SELECTED);
    std::string selectKey = explicitSelectKey;
    if (selectKey.empty() && oldSelIdx >= 0 && oldSelIdx < static_cast<int>(oldKeys.size())) {
        selectKey = oldKeys[static_cast<size_t>(oldSelIdx)];
    }

    int newSelIdx = -1;
    if (!selectKey.empty()) {
        for (int i = 0; i < newCount && i < static_cast<int>(newKeys.size()); ++i) {
            if (newKeys[static_cast<size_t>(i)] == selectKey) {
                newSelIdx = i;
                break;
            }
        }
    }

    bool prevSuppress = suppressNotify;
    suppressNotify = true;
    ListView_SetItemCountEx(lv, newCount, LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL);

    if (oldSelIdx >= 0 && oldSelIdx != newSelIdx && oldSelIdx < newCount) {
        ListView_SetItemState(lv, oldSelIdx, 0, LVIS_SELECTED | LVIS_FOCUSED);
    }
    if (newSelIdx >= 0) {
        ListView_SetItemState(lv, newSelIdx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    }
    suppressNotify = prevSuppress;
    InvalidateRect(lv, nullptr, FALSE);
}

void VirtualListView::DrawRowBottomHairline(HDC hdc, const RECT& rc) {
    const auto& th = ThemeManager::Colors();
    HGDIOBJ oldPen = SelectObject(hdc, GetStockObject(DC_PEN));
    COLORREF oldCol = SetDCPenColor(hdc, th.hairline);
    MoveToEx(hdc, rc.left, rc.bottom - 1, nullptr);
    LineTo(hdc, rc.right, rc.bottom - 1);
    SetDCPenColor(hdc, oldCol);
    SelectObject(hdc, oldPen);
}

void VirtualListView::FillSubItemBackground(HDC hdc, const RECT& rc, COLORREF bg) {
    COLORREF oldBk = SetBkColor(hdc, bg);
    ExtTextOutW(hdc, 0, 0, ETO_OPAQUE, &rc, nullptr, 0, nullptr);
    SetBkColor(hdc, oldBk);
}

bool VirtualListView::GetSubItemRectFixed(HWND lv, int row, int col, RECT& outRc) {
    if (!lv) return false;
    if (!ListView_GetSubItemRect(lv, row, col, LVIR_BOUNDS, &outRc)) return false;
    // Win32 ListView 对 col == 0 的 LVIR_BOUNDS 返回整行宽度，必须截断为首列实际宽度
    if (col == 0) {
        int w0 = ListView_GetColumnWidth(lv, 0);
        if (w0 > 0) outRc.right = outRc.left + w0;
    }
    return true;
}

void VirtualListView::ApplySubItemColors(NMLVCUSTOMDRAW* cd, COLORREF bg, COLORREF fg) {
    if (!cd) return;
    cd->clrTextBk = bg;
    cd->clrText = fg;
    // 抑制系统经典高对比选区底色覆盖自定义单色选中态
    cd->nmcd.uItemState &= ~(CDIS_SELECTED | CDIS_FOCUS);
}

void VirtualListView::FillEmptyAreaPostPaint(HWND lv, NMLVCUSTOMDRAW* cd) {
    if (!lv || !cd) return;
    const auto& th = ThemeManager::Colors();
    RECT cli{};
    GetClientRect(lv, &cli);
    int topY = 0;
    if (HWND hdr = ListView_GetHeader(lv)) {
        RECT hrc{};
        GetWindowRect(hdr, &hrc);
        topY = hrc.bottom - hrc.top;
    }
    int count = ListView_GetItemCount(lv);
    int emptyTop = topY;
    if (count > 0) {
        RECT lastRc{};
        if (ListView_GetItemRect(lv, count - 1, &lastRc, LVIR_BOUNDS)) {
            emptyTop = std::max<int>(topY, lastRc.bottom);
        }
    }
    if (emptyTop < cli.bottom) {
        RECT emptyRc{ cli.left, emptyTop, cli.right, cli.bottom };
        FillSubItemBackground(cd->nmcd.hdc, emptyRc, th.bgSurface);
    }
    // 若总列宽小于控件宽度，同步擦除最右列外的空白区残影线
    int totalColW = 0;
    if (HWND hdr = ListView_GetHeader(lv)) {
        int cols = Header_GetItemCount(hdr);
        for (int i = 0; i < cols; ++i) totalColW += ListView_GetColumnWidth(lv, i);
    }
    if (totalColW > 0 && totalColW < cli.right) {
        RECT rightEmpty{ totalColW, topY, cli.right, cli.bottom };
        FillSubItemBackground(cd->nmcd.hdc, rightEmpty, th.bgSurface);
    }
}

void VirtualListView::SetChildRect(HWND child, int x, int y, int w, int h) {
    if (!child || !IsWindow(child)) return;
    w = std::max(0, w);
    h = std::max(0, h);
    if (HWND parent = GetParent(child)) {
        RECT wr{};
        GetWindowRect(child, &wr);
        MapWindowPoints(HWND_DESKTOP, parent, reinterpret_cast<LPPOINT>(&wr), 2);
        if (wr.left == x && wr.top == y && (wr.right - wr.left) == w && (wr.bottom - wr.top) == h) {
            return;
        }
    }
    SetWindowPos(child, nullptr, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOCOPYBITS);
}

} // namespace tl
