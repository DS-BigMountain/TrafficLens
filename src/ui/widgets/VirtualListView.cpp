#include "VirtualListView.h"
#include "HoverTooltip.h"
#include <windowsx.h>
#include <algorithm>
#include <cmath>

namespace tl {

namespace {

constexpr UINT_PTR kLvTooltipSubclassId = 101;
constexpr UINT_PTR kLvHeaderGuardSubclassId = 102;

struct LvTooltipState {
    HWND lv = nullptr;
    HWND hdr = nullptr;
    TrackedTooltip tooltip;
    UINT dpi = 96;
    bool mouseTracking = false;
    int activeRow = -1;
    int activeCol = -1;
    int lastCheckedRow = -1;
    int lastCheckedCol = -1;
    VirtualListView::CellTooltipProvider provider;
    std::vector<FlexColumn> lastFitSpecs;
    UINT lastFitDpi = 96;
    int lastFittedClientW = -1;
    bool userCustomizedCols = false;
    bool inFitColumns = false;
};

bool IsFixedColumn(const LvTooltipState* st, int col) {
    if (!st || col < 0 || col >= static_cast<int>(st->lastFitSpecs.size())) return false;
    return st->lastFitSpecs[static_cast<size_t>(col)].weight <= 0.0;
}

int ColumnMinWidth(const LvTooltipState* st, int col) {
    if (!st || col < 0 || col >= static_cast<int>(st->lastFitSpecs.size())) return 24;
    return std::max(24, st->lastFitSpecs[static_cast<size_t>(col)].minWidth);
}

void FillRightEdgeAfterDrag(HWND lv, LvTooltipState* st, int trackedCol, bool allowLeftOfTracked) {
    if (!lv || !st || st->inFitColumns || st->lastFitSpecs.empty()) return;
    RECT cli{};
    GetClientRect(lv, &cli);
    int cliW = static_cast<int>(cli.right - cli.left);
    if (cliW <= 0) return;

    HWND hdr = ListView_GetHeader(lv);
    int colCount = hdr ? Header_GetItemCount(hdr) : 0;
    size_t n = std::min<size_t>(st->lastFitSpecs.size(), static_cast<size_t>(std::max(0, colCount)));
    if (n == 0) return;

    int sum = 0;
    for (size_t i = 0; i < n; ++i) sum += ListView_GetColumnWidth(lv, static_cast<int>(i));
    if (sum >= cliW) {
        st->lastFittedClientW = cliW;
        return;
    }

    int extra = cliW - sum;
    size_t targetIdx = n;
    auto pickTarget = [&](bool uncappedOnly, bool rightOnly) -> size_t {
        for (size_t i = n; i > 0; --i) {
            size_t idx = i - 1;
            if (static_cast<int>(idx) == trackedCol) continue;
            if (rightOnly && static_cast<int>(idx) <= trackedCol) continue;
            if (st->lastFitSpecs[idx].weight <= 0.0) continue;
            if (uncappedOnly && st->lastFitSpecs[idx].maxWidth != 0) continue;
            return idx;
        }
        return n;
    };

    targetIdx = pickTarget(true, true);
    if (targetIdx == n) targetIdx = pickTarget(false, true);
    if (targetIdx == n && allowLeftOfTracked) targetIdx = pickTarget(true, false);
    if (targetIdx == n && allowLeftOfTracked) targetIdx = pickTarget(false, false);
    if (targetIdx == n && allowLeftOfTracked) {
        for (size_t i = n; i > 0; --i) {
            size_t idx = i - 1;
            if (st->lastFitSpecs[idx].weight > 0.0) {
                targetIdx = idx;
                break;
            }
        }
    }
    if (targetIdx == n) return;

    st->inFitColumns = true;
    ListView_SetColumnWidth(lv, static_cast<int>(targetIdx),
        ListView_GetColumnWidth(lv, static_cast<int>(targetIdx)) + extra);
    st->lastFittedClientW = cliW;
    st->inFitColumns = false;
}

LRESULT CALLBACK LvHeaderGuardSubclassProc(
    HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam,
    UINT_PTR uIdSubclass, DWORD_PTR dwRefData) {
    auto* st = reinterpret_cast<LvTooltipState*>(dwRefData);
    switch (msg) {
        case WM_SETCURSOR: {
            if (st && LOWORD(lParam) == HTCLIENT) {
                POINT pt{};
                GetCursorPos(&pt);
                ScreenToClient(hwnd, &pt);
                HDHITTESTINFO hti{};
                hti.pt = pt;
                SendMessageW(hwnd, HDM_HITTEST, 0, reinterpret_cast<LPARAM>(&hti));
                if ((hti.flags & (HHT_ONDIVIDER | HHT_ONDIVOPEN)) != 0 && IsFixedColumn(st, hti.iItem)) {
                    SetCursor(LoadCursorW(nullptr, IDC_ARROW));
                    return TRUE;
                }
            }
            break;
        }
        case WM_LBUTTONDOWN:
        case WM_LBUTTONDBLCLK: {
            if (st) {
                POINT pt{ GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
                HDHITTESTINFO hti{};
                hti.pt = pt;
                SendMessageW(hwnd, HDM_HITTEST, 0, reinterpret_cast<LPARAM>(&hti));
                if ((hti.flags & (HHT_ONDIVIDER | HHT_ONDIVOPEN)) != 0 && IsFixedColumn(st, hti.iItem)) {
                    return 0;
                }
            }
            break;
        }
        case WM_NCDESTROY:
            if (st && st->hdr == hwnd) st->hdr = nullptr;
            RemoveWindowSubclass(hwnd, LvHeaderGuardSubclassProc, uIdSubclass);
            break;
    }
    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

void HideLvTooltip(LvTooltipState* st, bool resetChecked = false) {
    if (!st) return;
    st->tooltip.Hide();
    st->activeRow = -1;
    st->activeCol = -1;
    if (resetChecked) {
        st->lastCheckedRow = -1;
        st->lastCheckedCol = -1;
    }
}

void RefreshFitIfClientChanged(HWND lv, LvTooltipState* st) {
    if (!lv || !st || !IsWindow(lv) || !IsWindowVisible(lv)) return;
    if (st->inFitColumns || st->lastFitSpecs.empty()) return;
    RECT cli{};
    GetClientRect(lv, &cli);
    int cliW = static_cast<int>(cli.right - cli.left);
    if (cliW > 0 && cliW != st->lastFittedClientW) {
        auto specsCopy = st->lastFitSpecs;
        UINT dpiCopy = st->lastFitDpi;
        VirtualListView::FitColumnsToWidth(lv, specsCopy, cliW, dpiCopy);
    }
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
                HideLvTooltip(st, true);
                break;
            }
            if (row == st->activeRow && col == st->activeCol && st->tooltip.IsActiveOrPending()) {
                st->tooltip.UpdatePendingPos(pt);
                break;
            }
            if (row == st->lastCheckedRow && col == st->lastCheckedCol &&
                st->activeRow < 0 && !st->tooltip.IsActiveOrPending()) {
                break;
            }
            st->lastCheckedRow = row;
            st->lastCheckedCol = col;

            wchar_t dispBuf[1024]{};
            ListView_GetItemText(hwnd, row, col, dispBuf, 1024);
            std::wstring dispText = dispBuf;
            std::wstring provText = st->provider ? st->provider(row, col) : std::wstring{};
            std::wstring fullText = !provText.empty() ? provText : dispText;
            if (fullText.empty()) {
                HideLvTooltip(st, false);
                break;
            }

            bool richer = (!provText.empty() && (provText.find(L'\n') != std::wstring::npos ||
                (!dispText.empty() && provText != dispText)));
            bool overflows = false;
            if (!richer) {
                RECT cellRc{};
                if (VirtualListView::GetSubItemRectFixed(hwnd, row, col, cellRc)) {
                    int pad = MulDiv(16, static_cast<int>(st->dpi), 96);
                    if (col == 0) pad += MulDiv(36, static_cast<int>(st->dpi), 96);
                    int availW = std::max<int>(4, static_cast<int>(cellRc.right - cellRc.left) - pad);
                    HDC hdc = GetDC(hwnd);
                    if (hdc) {
                        HFONT font = reinterpret_cast<HFONT>(SendMessageW(hwnd, WM_GETFONT, 0, 0));
                        HGDIOBJ oldF = font ? SelectObject(hdc, font) : nullptr;
                        const std::wstring& measureStr = !dispText.empty() ? dispText : fullText;
                        RECT calcRc{ 0, 0, 0, 0 };
                        DWriteDrawText(hdc, measureStr.c_str(), -1, &calcRc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
                        if (oldF) SelectObject(hdc, oldF);
                        ReleaseDC(hwnd, hdc);
                        overflows = (static_cast<int>(calcRc.right - calcRc.left) > availW);
                    }
                }
            }

            if (!richer && !overflows) {
                HideLvTooltip(st, false);
                break;
            }

            st->activeRow = row;
            st->activeCol = col;
            st->tooltip.ShowDelayedOrUpdate(fullText, pt);
            break;
        }
        case WM_MOUSELEAVE:
            if (st) {
                st->mouseTracking = false;
                HideLvTooltip(st, true);
            }
            break;
        case WM_LBUTTONDOWN:
        case WM_RBUTTONDOWN:
        case WM_VSCROLL:
        case WM_HSCROLL:
        case WM_MOUSEWHEEL:
        case WM_KILLFOCUS:
            HideLvTooltip(st, true);
            break;
        case WM_SHOWWINDOW: {
            if (!wParam) {
                HideLvTooltip(st, true);
                break;
            }
            LRESULT res = DefSubclassProc(hwnd, msg, wParam, lParam);
            if (st) {
                st->lastCheckedRow = -1;
                st->lastCheckedCol = -1;
                st->lastFittedClientW = -1;
            }
            return res;
        }
        case WM_SIZE: {
            LRESULT res = DefSubclassProc(hwnd, msg, wParam, lParam);
            if (st) {
                st->lastCheckedRow = -1;
                st->lastCheckedCol = -1;
                if (!st->inFitColumns && !st->lastFitSpecs.empty()) {
                    RefreshFitIfClientChanged(hwnd, st);
                }
            }
            return res;
        }
        case LVM_SETITEMCOUNT: {
            LRESULT res = DefSubclassProc(hwnd, msg, wParam, lParam);
            if (st) {
                st->lastCheckedRow = -1;
                st->lastCheckedCol = -1;
                if (!st->inFitColumns && !st->lastFitSpecs.empty()) {
                    RefreshFitIfClientChanged(hwnd, st);
                }
            }
            return res;
        }
        case WM_NOTIFY: {
            auto* nh = reinterpret_cast<const NMHDR*>(lParam);
            if (nh && st && !st->inFitColumns && !st->lastFitSpecs.empty()) {
                UINT code = nh->code;
                if (code == HDN_BEGINTRACKW || code == HDN_BEGINTRACKA) {
                    auto* nmh = reinterpret_cast<const NMHEADERW*>(lParam);
                    if (nmh && IsFixedColumn(st, nmh->iItem)) {
                        return TRUE;
                    }
                }
                if (code == HDN_DIVIDERDBLCLICKW || code == HDN_DIVIDERDBLCLICKA) {
                    auto* nmh = reinterpret_cast<const NMHEADERW*>(lParam);
                    if (nmh && IsFixedColumn(st, nmh->iItem)) {
                        return TRUE;
                    }
                    int col = nmh ? nmh->iItem : -1;
                    LRESULT res = DefSubclassProc(hwnd, msg, wParam, lParam);
                    if (col >= 0 && col < static_cast<int>(st->lastFitSpecs.size())) {
                        int minW = ColumnMinWidth(st, col);
                        if (ListView_GetColumnWidth(hwnd, col) < minW) {
                            st->inFitColumns = true;
                            ListView_SetColumnWidth(hwnd, col, minW);
                            st->inFitColumns = false;
                        }
                        st->userCustomizedCols = true;
                        st->lastCheckedRow = -1;
                        st->lastCheckedCol = -1;
                        FillRightEdgeAfterDrag(hwnd, st, col, true);
                    }
                    return res;
                }
                if (code == HDN_ITEMCHANGINGW || code == HDN_ITEMCHANGINGA ||
                    code == HDN_TRACKW || code == HDN_TRACKA) {
                    auto* nmh = reinterpret_cast<NMHEADERW*>(lParam);
                    if (nmh && nmh->pitem && (nmh->pitem->mask & HDI_WIDTH)) {
                        int col = nmh->iItem;
                        if (col >= 0 && col < static_cast<int>(st->lastFitSpecs.size())) {
                            int minW = ColumnMinWidth(st, col);
                            if (IsFixedColumn(st, col)) {
                                if (nmh->pitem->cxy != minW) {
                                    if (ListView_GetColumnWidth(hwnd, col) != minW) {
                                        st->inFitColumns = true;
                                        ListView_SetColumnWidth(hwnd, col, minW);
                                        st->inFitColumns = false;
                                    }
                                    return TRUE;
                                }
                            } else if (nmh->pitem->cxy < minW) {
                                if (ListView_GetColumnWidth(hwnd, col) != minW) {
                                    st->inFitColumns = true;
                                    ListView_SetColumnWidth(hwnd, col, minW);
                                    st->inFitColumns = false;
                                    FillRightEdgeAfterDrag(hwnd, st, col, false);
                                }
                                return TRUE;
                            }
                        }
                    }
                }
                if (code == HDN_ITEMCHANGEDW || code == HDN_ITEMCHANGEDA) {
                    auto* nmh = reinterpret_cast<const NMHEADERW*>(lParam);
                    int col = (nmh && nmh->pitem && (nmh->pitem->mask & HDI_WIDTH)) ? nmh->iItem : -1;
                    LRESULT res = DefSubclassProc(hwnd, msg, wParam, lParam);
                    if (col >= 0 && col < static_cast<int>(st->lastFitSpecs.size())) {
                        int minW = ColumnMinWidth(st, col);
                        int curW = ListView_GetColumnWidth(hwnd, col);
                        if (IsFixedColumn(st, col) ? (curW != minW) : (curW < minW)) {
                            st->inFitColumns = true;
                            ListView_SetColumnWidth(hwnd, col, minW);
                            st->inFitColumns = false;
                        }
                        HWND hdr = ListView_GetHeader(hwnd);
                        if (hdr && GetCapture() == hdr) {
                            FillRightEdgeAfterDrag(hwnd, st, col, false);
                        }
                        st->lastCheckedRow = -1;
                        st->lastCheckedCol = -1;
                    }
                    return res;
                }
                if (code == HDN_ENDTRACKW || code == HDN_ENDTRACKA) {
                    auto* nmh = reinterpret_cast<const NMHEADERW*>(lParam);
                    int trackedCol = nmh ? nmh->iItem : -1;
                    LRESULT res = DefSubclassProc(hwnd, msg, wParam, lParam);
                    if (trackedCol >= 0 && trackedCol < static_cast<int>(st->lastFitSpecs.size())) {
                        int minW = ColumnMinWidth(st, trackedCol);
                        int curW = ListView_GetColumnWidth(hwnd, trackedCol);
                        if (IsFixedColumn(st, trackedCol) ? (curW != minW) : (curW < minW)) {
                            st->inFitColumns = true;
                            ListView_SetColumnWidth(hwnd, trackedCol, minW);
                            st->inFitColumns = false;
                        }
                    }
                    st->userCustomizedCols = true;
                    st->lastCheckedRow = -1;
                    st->lastCheckedCol = -1;
                    FillRightEdgeAfterDrag(hwnd, st, trackedCol, true);
                    return res;
                }
            }
            return DefSubclassProc(hwnd, msg, wParam, lParam);
        }
        case WM_NCDESTROY:
            if (st) {
                if (st->hdr && IsWindow(st->hdr)) {
                    RemoveWindowSubclass(st->hdr, LvHeaderGuardSubclassProc, kLvHeaderGuardSubclassId);
                    st->hdr = nullptr;
                }
                st->tooltip.Detach();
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
    st->tooltip.Attach(lv, hInst, st->dpi, 480);
    SetWindowSubclass(lv, LvTooltipSubclassProc, kLvTooltipSubclassId, reinterpret_cast<DWORD_PTR>(st));
    if (HWND hdr = ListView_GetHeader(lv)) {
        LONG_PTR hStyle = GetWindowLongPtrW(hdr, GWL_STYLE);
        if ((hStyle & HDS_FULLDRAG) == 0) {
            SetWindowLongPtrW(hdr, GWL_STYLE, hStyle | HDS_FULLDRAG);
        }
        st->hdr = hdr;
        SetWindowSubclass(hdr, LvHeaderGuardSubclassProc, kLvHeaderGuardSubclassId, reinterpret_cast<DWORD_PTR>(st));
    }
    return st;
}

} // namespace

HWND VirtualListView::Create(HWND parent, HINSTANCE hInst, int id, const UiResources& res, HIMAGELIST rowHeightImgList) {
    HWND lv = CreateWindowExW(
        0, WC_LISTVIEWW, L"",
        WS_CHILD | LVS_REPORT | LVS_OWNERDATA | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_SHAREIMAGELISTS,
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
        st->lastCheckedRow = -1;
        st->lastCheckedCol = -1;
    }
}

void VirtualListView::SetColumns(HWND lv, const std::vector<std::tuple<std::wstring, int, int>>& cols) {
    if (!lv) return;
    LvTooltipState* st = nullptr;
    DWORD_PTR refData = 0;
    if (GetWindowSubclass(lv, LvTooltipSubclassProc, kLvTooltipSubclassId, &refData) && refData) {
        st = reinterpret_cast<LvTooltipState*>(refData);
    }
    struct FitGuard {
        LvTooltipState* s;
        bool prev = false;
        explicit FitGuard(LvTooltipState* p) : s(p), prev(p ? p->inFitColumns : false) {
            if (s) s->inFitColumns = true;
        }
        ~FitGuard() {
            if (s) s->inFitColumns = prev;
        }
    } guard(st);
    if (st) {
        st->lastFitSpecs.clear();
        st->lastFittedClientW = -1;
        HideLvTooltip(st, true);
    }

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

    LvTooltipState* st = EnsureLvTooltipSubclass(lv, nullptr, dpi ? dpi : GetDpiForWindow(lv));
    if (st && st->inFitColumns) return;

    struct FitGuard {
        LvTooltipState* s;
        explicit FitGuard(LvTooltipState* p) : s(p) { if (s) s->inFitColumns = true; }
        ~FitGuard() { if (s) s->inFitColumns = false; }
    } guard(st);

    if (st) {
        st->lastFitSpecs = specs;
        st->lastFitDpi = dpi;
        st->lastCheckedRow = -1;
        st->lastCheckedCol = -1;
    }

    size_t n = std::min<size_t>(specs.size(), static_cast<size_t>(colCount));
    std::vector<int> minWidths(n, 24);
    int minSum = 0;
    for (size_t i = 0; i < n; ++i) {
        minWidths[i] = std::max(24, specs[i].minWidth);
        minSum += minWidths[i];
    }

    auto distributeRemainderToFlexible = [&](std::vector<int>& widths, int extra, bool respectMaxFirst) {
        if (extra <= 0) return;
        std::vector<bool> locked(n, false);
        for (size_t i = 0; i < n; ++i) {
            if (specs[i].weight <= 0.0) locked[i] = true;
            else if (respectMaxFirst && specs[i].maxWidth > 0 && widths[i] >= specs[i].maxWidth) locked[i] = true;
        }
        if (respectMaxFirst) {
            for (size_t pass = 0; pass < n + 2 && extra > 0; ++pass) {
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
                    if (specs[best].maxWidth > 0) {
                        int allow = std::max(0, specs[best].maxWidth - widths[best]);
                        int give = std::min(extra, allow);
                        widths[best] += give;
                        extra -= give;
                    } else {
                        widths[best] += extra;
                        extra = 0;
                    }
                }
            }
        }
        // 所有带权重列均触及 maxWidth 仍有剩余宽度时，突破 maxWidth 按权重继续分配，确保始终顶满右边缘
        if (extra > 0) {
            double totalWeight = 0.0;
            size_t bestIdx = n;
            double bestW = -1.0;
            for (size_t i = 0; i < n; ++i) {
                if (specs[i].weight > 0.0) {
                    totalWeight += specs[i].weight;
                    if (specs[i].weight > bestW) {
                        bestW = specs[i].weight;
                        bestIdx = i;
                    }
                }
            }
            if (totalWeight > 0.0) {
                int distributed = 0;
                for (size_t i = 0; i < n; ++i) {
                    if (specs[i].weight <= 0.0) continue;
                    int add = static_cast<int>(std::floor(extra * (specs[i].weight / totalWeight)));
                    widths[i] += add;
                    distributed += add;
                }
                extra -= distributed;
                if (extra > 0 && bestIdx < n) {
                    widths[bestIdx] += extra;
                    extra = 0;
                }
            } else if (n > 0) {
                widths[n - 1] += extra;
                extra = 0;
            }
        }
    };

    for (int attempt = 0; attempt < 2; ++attempt) {
        RECT cli{};
        GetClientRect(lv, &cli);
        int cliW = static_cast<int>(cli.right - cli.left);
        int targetW = (cliW > 0) ? std::max(64, cliW) : std::max(64, availWidth - 2);

        std::vector<int> widths(n, 0);
        bool preserveUser = (st && st->userCustomizedCols);
        if (preserveUser) {
            int curSum = 0;
            for (size_t i = 0; i < n; ++i) {
                if (specs[i].weight <= 0.0) {
                    widths[i] = minWidths[i];
                } else {
                    int cur = ListView_GetColumnWidth(lv, static_cast<int>(i));
                    widths[i] = std::max(minWidths[i], cur);
                }
                curSum += widths[i];
            }
            if (curSum < targetW) {
                distributeRemainderToFlexible(widths, targetW - curSum, true);
            } else if (curSum > targetW && targetW >= minSum) {
                int excess = curSum - targetW;
                int shrinkableSum = 0;
                for (size_t i = 0; i < n; ++i) shrinkableSum += std::max(0, widths[i] - minWidths[i]);
                if (shrinkableSum > 0) {
                    int reduced = 0;
                    for (size_t i = 0; i < n && excess > reduced; ++i) {
                        int avail = std::max(0, widths[i] - minWidths[i]);
                        if (avail <= 0) continue;
                        int cut = std::min(avail, static_cast<int>(std::floor(static_cast<double>(excess) * avail / shrinkableSum)));
                        widths[i] -= cut;
                        reduced += cut;
                    }
                    int rem = excess - reduced;
                    for (size_t i = n; i > 0 && rem > 0; --i) {
                        size_t idx = i - 1;
                        int avail = std::max(0, widths[idx] - minWidths[idx]);
                        int cut = std::min(avail, rem);
                        widths[idx] -= cut;
                        rem -= cut;
                    }
                }
            }
        } else {
            widths = minWidths;
            if (targetW > minSum) {
                distributeRemainderToFlexible(widths, targetW - minSum, true);
            }
        }

        if (st) st->lastFittedClientW = targetW;

        bool anyChanged = false;
        for (size_t i = 0; i < n; ++i) {
            if (ListView_GetColumnWidth(lv, static_cast<int>(i)) != widths[i]) {
                anyChanged = true;
                break;
            }
        }
        if (anyChanged) {
            bool visible = (IsWindowVisible(lv) != FALSE);
            if (visible) SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
            for (size_t i = 0; i < n; ++i) {
                if (ListView_GetColumnWidth(lv, static_cast<int>(i)) != widths[i]) {
                    ListView_SetColumnWidth(lv, static_cast<int>(i), widths[i]);
                }
            }
            if (visible) {
                SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
                RedrawWindow(lv, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
            }
        }

        RECT cliAfter{};
        GetClientRect(lv, &cliAfter);
        int cliAfterW = static_cast<int>(cliAfter.right - cliAfter.left);
        if (cliAfterW <= 0 || cliAfterW == targetW) break;
    }
}

bool VirtualListView::HasUserCustomizedColumns(HWND lv) {
    if (!lv || !IsWindow(lv)) return false;
    DWORD_PTR refData = 0;
    if (!GetWindowSubclass(lv, LvTooltipSubclassProc, kLvTooltipSubclassId, &refData) || !refData) return false;
    return reinterpret_cast<LvTooltipState*>(refData)->userCustomizedCols;
}

void VirtualListView::MarkUserCustomizedColumns(HWND lv, bool customized) {
    if (!lv || !IsWindow(lv)) return;
    auto* st = EnsureLvTooltipSubclass(lv, nullptr, GetDpiForWindow(lv));
    if (st) st->userCustomizedCols = customized;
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
        auto* st = reinterpret_cast<LvTooltipState*>(refData);
        st->dpi = res.dpi ? res.dpi : 96;
        st->tooltip.ApplyTheme(ThemeManager::IsDark(), st->dpi);
        st->lastCheckedRow = -1;
        st->lastCheckedCol = -1;
    }
    InvalidateRect(lv, nullptr, TRUE);
}

void VirtualListView::CycleSort(SortState& state, int clickedCol, bool firstAsc) {
    if (state.column != clickedCol) {
        state.column = clickedCol;
        state.ascending = firstAsc;
    } else if (state.ascending == firstAsc) {
        state.ascending = !firstAsc;
    } else {
        state.column = -1;
        state.ascending = false;
    }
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
    const std::string& explicitSelectKey,
    bool forceResetScroll) {
    if (!lv || !IsWindow(lv)) return;

    int oldCount = ListView_GetItemCount(lv);
    int oldSelIdx = forceResetScroll ? -1 : ListView_GetNextItem(lv, -1, LVNI_SELECTED);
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
    int prevSelected = ListView_GetNextItem(lv, -1, LVNI_SELECTED);
    int topIdx = ListView_GetTopIndex(lv);
    int perPage = std::max(1, ListView_GetCountPerPage(lv));
    bool keepScroll = !forceResetScroll && (oldCount > 0) && (newCount > 0) && (topIdx < newCount);
    DWORD countFlags = keepScroll ? (LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL) : 0;
    ListView_SetItemCountEx(lv, newCount, countFlags);
    if (newCount > 0) {
        if (forceResetScroll || oldCount == 0) {
            ListView_EnsureVisible(lv, 0, FALSE);
        } else {
            int afterTop = ListView_GetTopIndex(lv);
            if (topIdx >= newCount || afterTop >= newCount || newCount <= perPage) {
                if (afterTop > 0) {
                    ListView_EnsureVisible(lv, 0, FALSE);
                }
            } else if (topIdx > 0 && (topIdx + perPage) > newCount) {
                ListView_EnsureVisible(lv, newCount - 1, FALSE);
                if (ListView_GetTopIndex(lv) + perPage > newCount) {
                    ListView_EnsureVisible(lv, std::max(0, newCount - perPage), FALSE);
                }
            }
        }
    }

    if (prevSelected >= 0 && prevSelected != newSelIdx && prevSelected < newCount) {
        ListView_SetItemState(lv, prevSelected, 0, LVIS_SELECTED | LVIS_FOCUSED);
    }
    if (newSelIdx >= 0) {
        ListView_SetItemState(lv, newSelIdx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    }
    suppressNotify = prevSuppress;
    if (IsWindowVisible(lv)) {
        if (newCount > 0 && (oldCount == 0 || forceResetScroll)) {
            int lastRedraw = std::min(newCount - 1, std::max(perPage + 2, 32));
            ListView_RedrawItems(lv, 0, lastRedraw);
        }
        InvalidateRect(lv, nullptr, (oldCount == 0 && newCount > 0) || forceResetScroll ? TRUE : FALSE);
    }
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
        if (ListView_GetItemRect(lv, count - 1, &lastRc, LVIR_BOUNDS) && lastRc.bottom > lastRc.top) {
            emptyTop = (lastRc.bottom <= topY) ? cli.bottom : lastRc.bottom;
        } else {
            emptyTop = cli.bottom;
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
