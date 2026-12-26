#include "VirtualListView.h"
#include <algorithm>

namespace tl {

HWND VirtualListView::Create(HWND parent, HINSTANCE hInst, int id, const UiResources& res, HIMAGELIST rowHeightImgList) {
    HWND lv = CreateWindowExW(
        0, WC_LISTVIEWW, L"",
        WS_CHILD | LVS_REPORT | LVS_OWNERDATA | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
        0, 0, 100, 100,
        parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
    ListView_SetExtendedListViewStyle(lv, LVS_EX_DOUBLEBUFFER | LVS_EX_FULLROWSELECT | LVS_EX_INFOTIP | LVS_EX_LABELTIP);
    SendMessageW(lv, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
    if (rowHeightImgList) ListView_SetImageList(lv, rowHeightImgList, LVSIL_SMALL);
    ThemeManager::ApplyListViewTheme(lv);
    SendMessageW(lv, WM_UPDATEUISTATE, MAKEWPARAM(UIS_SET, UISF_HIDEFOCUS), 0);
    InstallModernListHeader(lv, res.fontHeader, res.dpi);
    return lv;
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
