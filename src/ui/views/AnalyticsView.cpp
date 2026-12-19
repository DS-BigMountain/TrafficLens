#include "AnalyticsView.h"
#include "../../services/LanDeviceService.h"
#include "../../services/Localization.h"
#include "../../services/ProcessPathService.h"
#include "../../services/ProxyRuleGenerator.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include <algorithm>
#include <cmath>
#include <commctrl.h>

namespace tl {

namespace {

bool PtIn(const RECT& r, POINT p) {
    return PtInRect(&r, p) != FALSE;
}

// 内部维度编号：0=process, 1=host, 2=dest_ip, 3=dest_port, 4=rule, 5=outbound, 6=client
// 界面按钮排布顺序：将「来源设备」紧接「进程」之后，便于一键查看本机、热点与局域网代理设备
constexpr int kDimBtnCount = 7;
constexpr int kDimBtnOrder[kDimBtnCount] = { 0, 6, 1, 2, 3, 4, 5 };

const char* kDimLocKeys[kDimBtnCount] = {
    "Audit.Dim.Process",
    "Audit.Dim.Host",
    "Audit.Dim.Ip",
    "Audit.Dim.Port",
    "Audit.Dim.Rule",
    "Audit.Dim.Outbound",
    "Audit.Dim.Client"
};

const char* kDimApiKeys[kDimBtnCount] = {
    "process",
    "host",
    "dest_ip",
    "dest_port",
    "rule",
    "outbound",
    "client"
};

int ClassifyOutboundKind(const std::string& ob) {
    if (EqualsIgnoreCase(ob, "DIRECT") || EqualsIgnoreCase(ob, "PASS")) return 1;      // Direct
    if (EqualsIgnoreCase(ob, "REJECT") || EqualsIgnoreCase(ob, "REJECT-DROP")) return 3; // Reject
    if (EqualsIgnoreCase(ob, "SYSTEM")) return 2;                                      // System
    return 0;                                                                          // Proxy
}

COLORREF OutboundSemanticColor(const std::string& ob, const ThemeColors& pal) {
    switch (ClassifyOutboundKind(ob)) {
        case 1: return pal.seriesDirect;
        case 2: return pal.seriesSystem;
        case 3: return pal.seriesReject;
        default: return pal.seriesProxy;
    }
}

struct RouteBadgeInfo {
    std::wstring text;
    COLORREF dotColor = 0;
    COLORREF textColor = 0;
    bool mixed = false;
};

RouteBadgeInfo BuildRouteBadge(
    int64_t proxyB,
    int64_t directB,
    int64_t systemB,
    int64_t rejectB,
    const std::string& primaryOutbound,
    const std::string& outboundSummary,
    const ThemeColors& pal) {
    RouteBadgeInfo info;
    int64_t tot = proxyB + directB + systemB + rejectB;
    bool hasProxy = proxyB > 0;
    bool hasDirect = directB > 0;
    bool hasReject = rejectB > 0;
    bool hasSystem = systemB > 0;

    if (tot <= 0) {
        if (!primaryOutbound.empty()) {
            info.dotColor = OutboundSemanticColor(primaryOutbound, pal);
            info.textColor = pal.textBody;
            info.text = Utf8ToWide(!outboundSummary.empty() ? outboundSummary : primaryOutbound);
        } else {
            info.dotColor = pal.textMuted;
            info.textColor = pal.textMuted;
            info.text = L"-";
        }
        return info;
    }

    if (hasProxy && hasDirect) {
        int pPct = static_cast<int>(std::llround(proxyB * 100.0 / static_cast<double>(tot)));
        int dPct = std::max(0, 100 - pPct);
        info.mixed = true;
        info.dotColor = (proxyB >= directB) ? pal.seriesProxy : pal.seriesDirect;
        info.textColor = pal.textBody;
        if (!primaryOutbound.empty() && !EqualsIgnoreCase(primaryOutbound, "DIRECT")) {
            info.text = Localization::TW("Toolbar.Scope.Proxy") + L" " + std::to_wstring(pPct) + L"% (" +
                        Utf8ToWide(primaryOutbound) + L") · " +
                        Localization::TW("Toolbar.Scope.Direct") + L" " + std::to_wstring(dPct) + L"%";
        } else {
            info.text = Localization::TW("Toolbar.Scope.Direct") + L" " + std::to_wstring(dPct) + L"% · " +
                        Localization::TW("Toolbar.Scope.Proxy") + L" " + std::to_wstring(pPct) + L"%";
        }
        return info;
    }

    if (hasProxy) {
        info.dotColor = pal.seriesProxy;
        info.textColor = pal.seriesProxy;
        std::string ob = !primaryOutbound.empty() ? primaryOutbound : outboundSummary;
        info.text = Localization::TW("Toolbar.Scope.Proxy") + (ob.empty() ? L"" : (L" · " + Utf8ToWide(ob)));
        return info;
    }
    if (hasDirect) {
        info.dotColor = pal.seriesDirect;
        info.textColor = pal.seriesDirect;
        info.text = Localization::TW("Toolbar.Scope.Direct") + L" · DIRECT";
        return info;
    }
    if (hasReject) {
        info.dotColor = pal.seriesReject;
        info.textColor = pal.seriesReject;
        info.text = Localization::TW("Toolbar.Scope.Reject");
        return info;
    }
    if (hasSystem) {
        info.dotColor = pal.seriesSystem;
        info.textColor = pal.textSecondary;
        info.text = Localization::TW("Toolbar.Scope.System") + L" · ETW";
        return info;
    }
    info.dotColor = pal.textMuted;
    info.textColor = pal.textSecondary;
    info.text = Utf8ToWide(outboundSummary);
    return info;
}

void DrawStackedUsageBarCell(
    HDC hdc,
    const RECT& rc,
    double totalRatio,
    int64_t proxyB,
    int64_t directB,
    int64_t systemB,
    int64_t rejectB,
    const std::wstring& valueText,
    HFONT font,
    UINT dpi) {
    const auto& pal = ThemeManager::Colors();
    int padX = MulDiv(8, static_cast<int>(dpi), 96);
    int valW = MulDiv(72, static_cast<int>(dpi), 96);
    int barH = MulDiv(6, static_cast<int>(dpi), 96);
    int trackLeft = rc.left + padX;
    int trackRight = std::max<int>(trackLeft + MulDiv(24, static_cast<int>(dpi), 96), static_cast<int>(rc.right) - padX - valW - MulDiv(8, static_cast<int>(dpi), 96));
    int trackW = trackRight - trackLeft;
    int trackY = rc.top + (rc.bottom - rc.top - barH) / 2;

    {
        Gdiplus::Graphics g(hdc);
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        RECT trackRc = { trackLeft, trackY, trackRight, trackY + barH };
        DrawRoundRectAA(g, trackRc, static_cast<float>(barH) * 0.5f, ToGpColor(pal.bgDockTrack), Gdiplus::Color(0, 0, 0, 0), 0.0f);

        int fillW = static_cast<int>(std::round(trackW * std::clamp(totalRatio, 0.0, 1.0)));
        if (fillW > 0) {
            fillW = std::max(MulDiv(4, static_cast<int>(dpi), 96), std::min(trackW, fillW));
            int64_t tot = proxyB + directB + systemB + rejectB;
            if (tot <= 0) {
                RECT seg = { trackLeft, trackY, trackLeft + fillW, trackY + barH };
                DrawRoundRectAA(g, seg, static_cast<float>(barH) * 0.5f, ToGpColor(pal.seriesProxy), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            } else {
                struct Seg { int64_t b; COLORREF col; };
                Seg segs[4] = {
                    { proxyB,  pal.seriesProxy  },
                    { directB, pal.seriesDirect },
                    { systemB, pal.seriesSystem },
                    { rejectB, pal.seriesReject }
                };
                int cx = trackLeft;
                int endX = trackLeft + fillW;
                int nonZeroCount = 0;
                for (const auto& s : segs) if (s.b > 0) ++nonZeroCount;
                int drawn = 0;
                for (const auto& s : segs) {
                    if (s.b <= 0) continue;
                    ++drawn;
                    int sw = (drawn == nonZeroCount)
                        ? (endX - cx)
                        : std::max(2, static_cast<int>(std::round(fillW * (static_cast<double>(s.b) / static_cast<double>(tot)))));
                    if (cx + sw > endX) sw = endX - cx;
                    if (sw <= 0) continue;
                    if (nonZeroCount == 1) {
                        RECT segRc = { cx, trackY, cx + sw, trackY + barH };
                        DrawRoundRectAA(g, segRc, static_cast<float>(barH) * 0.5f, ToGpColor(s.col), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    } else {
                        Gdiplus::SolidBrush br(ToGpColor(s.col));
                        g.FillRectangle(&br, cx, trackY, sw, barH);
                    }
                    cx += sw;
                }
            }
        }
    }

    HGDIOBJ oldF = SelectObject(hdc, font);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, pal.textPrimary);
    RECT valRc = { trackRight + MulDiv(6, static_cast<int>(dpi), 96), rc.top, rc.right - padX, rc.bottom };
    DrawTextW(hdc, valueText.c_str(), -1, &valRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    SelectObject(hdc, oldF);
}

void DrawRouteBadgeCell(HDC hdc, const RECT& rc, const RouteBadgeInfo& rb, HFONT font, UINT dpi) {
    int padX = MulDiv(8, static_cast<int>(dpi), 96);
    int dotSz = MulDiv(7, static_cast<int>(dpi), 96);
    int dotY = rc.top + (rc.bottom - rc.top - dotSz) / 2;
    {
        Gdiplus::Graphics g(hdc);
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        Gdiplus::SolidBrush br(ToGpColor(rb.dotColor));
        g.FillEllipse(&br, rc.left + padX, dotY, dotSz, dotSz);
    }
    HGDIOBJ oldF = SelectObject(hdc, font);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, rb.textColor);
    RECT tr = { rc.left + padX + dotSz + MulDiv(6, static_cast<int>(dpi), 96), rc.top, rc.right - padX, rc.bottom };
    DrawTextW(hdc, rb.text.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    SelectObject(hdc, oldF);
}

} // namespace

AnalyticsView::AnalyticsView(ViewHost& host) : host_(host) {}

AnalyticsView::~AnalyticsView() {
    SaveColumnWidths();
}

void AnalyticsView::SaveColumnWidths() const {
    if (lv_ && host_.onSaveColumnWidths) host_.onSaveColumnWidths("analytics_v3", lv_);
}

bool AnalyticsView::IsTreeActive() const {
    return host_.state->analyticsDim == 0 && host_.state->analyticsTreeMode;
}

int AnalyticsView::CurrentLimitValue() const {
    static constexpr int kLimits[4] = { 20, 50, 100, 10000 };
    int idx = std::clamp(host_.state->analyticsLimitIdx, 0, 3);
    return kLimits[idx];
}

std::string AnalyticsView::CurrentDimensionKey() const {
    int dim = std::clamp(host_.state->analyticsDim, 0, kDimBtnCount - 1);
    return kDimApiKeys[dim];
}

bool AnalyticsView::HasActiveFilterBar() const {
    return !host_.state->drill.IsEmpty() || host_.state->exactStartEpoch.has_value();
}

const std::vector<AggregateRow>& AnalyticsView::ActiveRouteRows() const {
    return host_.state->overviewShowHosts ? topHosts_ : topOutbounds_;
}

void AnalyticsView::CreateControls() {
    auto& res = *host_.res;
    lv_ = VirtualListView::Create(host_.hwnd, host_.hInst, kIdList, res, host_.rowHeightImgList);
    ListView_SetExtendedListViewStyleEx(lv_, LVS_EX_INFOTIP | LVS_EX_LABELTIP, LVS_EX_INFOTIP | LVS_EX_LABELTIP);

    // 6 列布局：实体 | 去向/分流 | 流量占用（直连/代理融合堆叠条）| 占比 | 下载 | 上传
    VirtualListView::SetColumns(lv_, {
        { Localization::TW("Col.Process"), res.S(196), LVCFMT_LEFT },
        { Localization::TW("Col.RouteSummary"), res.S(142), LVCFMT_LEFT },
        { Localization::TW("Col.TrafficUsage"), res.S(168), LVCFMT_LEFT },
        { Localization::TW("Col.Share"), res.S(58), LVCFMT_RIGHT },
        { Localization::TW("Col.Download"), res.S(86), LVCFMT_RIGHT },
        { Localization::TW("Col.Upload"), res.S(84), LVCFMT_RIGHT }
    });
    if (host_.onApplySavedColumnWidths) host_.onApplySavedColumnWidths("analytics_v3", lv_);
    if (host_.state->analyticsSort.column > 5 || host_.state->analyticsSort.column < 0) {
        host_.state->analyticsSort = { 2, false };
    }
    VirtualListView::UpdateSortArrows(lv_, host_.state->analyticsSort);

    editSearch_ = CreateWindowExW(
        0, L"EDIT", Utf8ToWide(host_.state->analyticsSearch).c_str(),
        WS_CHILD | ES_AUTOHSCROLL | WS_TABSTOP,
        0, 0, 180, 22, host_.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdSearchEdit)), host_.hInst, nullptr);
    SendMessageW(editSearch_, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
    SendMessageW(editSearch_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("Audit.Search").c_str()));

    lvRoute_ = VirtualListView::Create(host_.hwnd, host_.hInst, kIdRouteList, res, host_.rowHeightImgList);
    VirtualListView::SetColumns(lvRoute_, {
        { Localization::TW(host_.state->overviewShowHosts ? "Col.Host" : "Col.Outbound"), res.S(140), LVCFMT_LEFT },
        { Localization::TW("Col.TrafficUsage"), res.S(144), LVCFMT_LEFT },
        { Localization::TW("Col.Share"), res.S(54), LVCFMT_RIGHT }
    });
}

void AnalyticsView::SetVisible(bool visible) {
    visible_ = visible;
    int sw = visible ? SW_SHOW : SW_HIDE;
    if (lv_) ShowWindow(lv_, sw);
    if (lvRoute_) ShowWindow(lvRoute_, sw);
    if (editSearch_) ShowWindow(editSearch_, sw);
    if (visible && editSearch_) {
        std::wstring cur = Utf8ToWide(host_.state->analyticsSearch);
        wchar_t buf[256]{};
        GetWindowTextW(editSearch_, buf, 256);
        if (cur != buf) {
            suppressSearchChange_ = true;
            SetWindowTextW(editSearch_, cur.c_str());
            suppressSearchChange_ = false;
        }
    }
}

void AnalyticsView::ApplyThemeAndLanguage() {
    auto& res = *host_.res;
    if (lv_) {
        VirtualListView::ApplyTheme(lv_, res, host_.rowHeightImgList);
        UpdateColumnHeadersForCurrentDim();
        VirtualListView::UpdateSortArrows(lv_, host_.state->analyticsSort);
    }
    if (lvRoute_) {
        VirtualListView::ApplyTheme(lvRoute_, res, host_.rowHeightImgList);
        VirtualListView::UpdateColumnHeaders(lvRoute_, {
            Localization::TW(host_.state->overviewShowHosts ? "Col.Host" : "Col.Outbound"),
            Localization::TW("Col.TrafficUsage"),
            Localization::TW("Col.Share")
        });
    }
    if (editSearch_) {
        SendMessageW(editSearch_, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
        SendMessageW(editSearch_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("Audit.Search").c_str()));
        InvalidateRect(editSearch_, nullptr, TRUE);
    }
    if (visible_) Layout(bounds_);
}

void AnalyticsView::InvalidateIcons() {
    if (visible_) {
        if (lv_) InvalidateRect(lv_, nullptr, FALSE);
        InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
    }
}

void AnalyticsView::UpdateColumnHeadersForCurrentDim() {
    if (!lv_) return;
    int dim = std::clamp(host_.state->analyticsDim, 0, kDimBtnCount - 1);
    std::wstring col0 = Localization::TW(kDimLocKeys[dim]);
    if (IsTreeActive()) {
        col0 = Localization::TW("Col.Process") + L" / " + Localization::TW("Col.Host");
    }
    std::wstring col1 = (dim == 5) ? Localization::TW("Col.Type") : Localization::TW("Col.RouteSummary");
    VirtualListView::UpdateColumnHeaders(lv_, {
        col0,
        col1,
        Localization::TW("Col.TrafficUsage"),
        Localization::TW("Col.Share"),
        Localization::TW("Col.Download"),
        Localization::TW("Col.Upload")
    });
}

void AnalyticsView::Layout(const RECT& rc) {
    bounds_ = rc;
    auto& res = *host_.res;
    int W = rc.right - rc.left;
    int H = rc.bottom - rc.top;
    if (W <= 0 || H <= 0) return;

    int gap = res.S(10);
    int inspW = std::clamp<int>(W * 33 / 100, res.S(332), res.S(460));
    rcMasterCard_ = { rc.left, rc.top, rc.right - inspW - gap, rc.bottom };

    // 右侧双卡布局：上卡紧凑「全局去向概览」(~26%) | 下卡宽裕「可滚动取证检视」(~74%)
    int routeH = std::clamp<int>((H - gap) * 26 / 100, res.S(165), res.S(230));
    rcRouteCard_     = { rcMasterCard_.right + gap, rc.top, rc.right, rc.top + routeH };
    rcInspectorCard_ = { rcMasterCard_.right + gap, rcRouteCard_.bottom + gap, rc.right, rc.bottom };

    int routeHdrH = res.S(36);
    int tabW = res.S(74);
    int tabH = res.S(24);
    int tabTop = rcRouteCard_.top + (routeHdrH - tabH) / 2;
    int tabRight = rcRouteCard_.right - res.S(12);
    rcTabHost_     = { tabRight - tabW, tabTop, tabRight, tabTop + tabH };
    rcTabOutbound_ = { rcTabHost_.left - tabW - res.S(2), tabTop, rcTabHost_.left - res.S(2), tabTop + tabH };

    if (lvRoute_) {
        int rlvW = std::max<int>(10, static_cast<int>(rcRouteCard_.right - rcRouteCard_.left - res.S(2)));
        MoveWindow(lvRoute_,
            rcRouteCard_.left + res.S(1),
            rcRouteCard_.top + routeHdrH,
            rlvW,
            std::max<int>(10, static_cast<int>(rcRouteCard_.bottom - rcRouteCard_.top - routeHdrH - res.S(2))),
            TRUE);
        VirtualListView::FitColumnsToWidth(lvRoute_, {
            { 0.42, res.S(102), 0 },
            { 0.44, res.S(136), 0 },
            { 0.14, res.S(52),  res.S(72) }
        }, rlvW, res.dpi);
    }

    int pad = res.S(12);
    int topY = rcMasterCard_.top + res.S(12);
    int ctlH = res.S(30);

    // Master 工具行：7 维度分段槽 + TopN + Tree/Flat + 搜索框（宽不足时自动优雅折行）
    int dockPad = res.S(3);
    int x = rcMasterCard_.left + pad + dockPad;
    int dockLeft = rcMasterCard_.left + pad;
    HDC hdc = GetDC(host_.hwnd);
    HGDIOBJ oldF = hdc ? SelectObject(hdc, res.fontSmall) : nullptr;
    for (int i = 0; i < kDimBtnCount; ++i) {
        int dimId = kDimBtnOrder[i];
        std::wstring lbl = Localization::TW(kDimLocKeys[dimId]);
        SIZE sz{ res.S(42), res.S(16) };
        if (hdc) GetTextExtentPoint32W(hdc, lbl.c_str(), static_cast<int>(lbl.size()), &sz);
        int bw = std::max<int>(res.S(40), static_cast<int>(sz.cx) + res.S(12));
        rcDimBtns_[i] = { x, topY + dockPad, x + bw, topY + ctlH - dockPad };
        x += bw + res.S(2);
    }
    rcDimDock_ = { dockLeft, topY, x + dockPad - res.S(2), topY + ctlH };

    int nextX = rcDimDock_.right + res.S(8);
    int row2Y = topY + ctlH + res.S(8);
    bool wrappedMode = false;
    if (host_.state->analyticsDim == 0) {
        int mw = res.S(60);
        if (nextX + mw * 2 + res.S(78) > rcMasterCard_.right - pad) {
            wrappedMode = true;
            rcTreeBtn_ = { rcMasterCard_.left + pad, row2Y, rcMasterCard_.left + pad + mw, row2Y + ctlH };
            rcFlatBtn_ = { rcTreeBtn_.right + res.S(2), row2Y, rcTreeBtn_.right + res.S(2) + mw, row2Y + ctlH };
            nextX = rcFlatBtn_.right + res.S(8);
        } else {
            rcTreeBtn_ = { nextX, topY, nextX + mw, topY + ctlH };
            rcFlatBtn_ = { rcTreeBtn_.right + res.S(2), topY, rcTreeBtn_.right + res.S(2) + mw, topY + ctlH };
            nextX = rcFlatBtn_.right + res.S(8);
        }
    } else {
        rcTreeBtn_ = {};
        rcFlatBtn_ = {};
    }

    int limitW = res.S(68);
    int curRowY = wrappedMode ? row2Y : topY;
    if (!wrappedMode && nextX + limitW > rcMasterCard_.right - pad) {
        wrappedMode = true;
        curRowY = row2Y;
        nextX = rcMasterCard_.left + pad;
    }
    rcLimitBtn_ = { nextX, curRowY, nextX + limitW, curRowY + ctlH };

    int searchAvail = rcMasterCard_.right - pad - (rcLimitBtn_.right + res.S(8));
    int listTop = curRowY + ctlH + res.S(10);
    if (searchAvail >= res.S(165)) {
        rcSearchBox_ = { rcLimitBtn_.right + res.S(8), curRowY, rcMasterCard_.right - pad, curRowY + ctlH };
    } else {
        int sY = curRowY + ctlH + res.S(8);
        rcSearchBox_ = { rcMasterCard_.left + pad, sY, rcMasterCard_.right - pad, sY + ctlH };
        listTop = sY + ctlH + res.S(10);
    }
    int clearSz = res.S(18);
    rcSearchClear_ = { rcSearchBox_.right - res.S(6) - clearSz, rcSearchBox_.top + (ctlH - clearSz) / 2, rcSearchBox_.right - res.S(6), rcSearchBox_.top + (ctlH + clearSz) / 2 };

    if (editSearch_) {
        int editH = res.S(18);
        int editRight = host_.state->analyticsSearch.empty() ? (rcSearchBox_.right - res.S(8)) : (rcSearchClear_.left - res.S(4));
        MoveWindow(editSearch_,
            rcSearchBox_.left + res.S(26),
            rcSearchBox_.top + (ctlH - editH) / 2 + res.S(1),
            std::max<int>(30, static_cast<int>(editRight - (rcSearchBox_.left + res.S(26)))),
            editH, TRUE);
    }

    if (HasActiveFilterBar()) {
        rcBreadcrumbBar_ = { rcMasterCard_.left + pad, listTop, rcMasterCard_.right - pad, listTop + res.S(28) };
        if (hdc) RebuildBreadcrumbChips(hdc);
        listTop = rcBreadcrumbBar_.bottom + res.S(8);
    } else {
        rcBreadcrumbBar_ = {};
        chips_.clear();
    }

    if (hdc) {
        if (oldF) SelectObject(hdc, oldF);
        ReleaseDC(host_.hwnd, hdc);
    }

    if (lv_) {
        int lvW = std::max<int>(10, static_cast<int>(rcMasterCard_.right - rcMasterCard_.left - res.S(2)));
        MoveWindow(lv_,
            rcMasterCard_.left + res.S(1),
            listTop,
            lvW,
            std::max<int>(10, static_cast<int>(rcMasterCard_.bottom - listTop - res.S(2))),
            TRUE);
        VirtualListView::FitColumnsToWidth(lv_, {
            { 0.27, res.S(152), 0 },          // Entity name
            { 0.20, res.S(118), res.S(210) }, // Route / Direct vs Proxy
            { 0.24, res.S(152), 0 },          // Stacked usage bar + total
            { 0.07, res.S(54),  res.S(76) },  // Share
            { 0.11, res.S(78),  res.S(118) }, // Download
            { 0.11, res.S(76),  res.S(114) }  // Upload
        }, lvW, res.dpi);
    }

    // 右侧取证检视面板底部 2×2 快捷操作按钮布局
    int iPad = res.S(14);
    int bGap = res.S(8);
    int bH = res.S(28);
    int bW = ((rcInspectorCard_.right - rcInspectorCard_.left) - iPad * 2 - bGap) / 2;
    int row2BtnY = rcInspectorCard_.bottom - iPad - bH;
    int row1BtnY = row2BtnY - bGap - bH;
    int bx0 = rcInspectorCard_.left + iPad;
    int bx1 = bx0 + bW + bGap;
    rcInspActions_[0] = { bx0, row1BtnY, bx0 + bW, row1BtnY + bH };
    rcInspActions_[1] = { bx1, row1BtnY, rcInspectorCard_.right - iPad, row1BtnY + bH };
    rcInspActions_[2] = { bx0, row2BtnY, bx0 + bW, row2BtnY + bH };
    rcInspActions_[3] = { bx1, row2BtnY, rcInspectorCard_.right - iPad, row2BtnY + bH };

    ClampInspectorScroll();
}

void AnalyticsView::RebuildBreadcrumbChips(HDC hdc) {
    chips_.clear();
    auto& res = *host_.res;
    HGDIOBJ oldF = SelectObject(hdc, res.fontSmall);

    int x = rcBreadcrumbBar_.left;
    int y = rcBreadcrumbBar_.top + res.S(2);
    int ch = res.S(24);
    int gap = res.S(6);

    auto addChip = [&](const std::string& field, const std::wstring& txt) {
        SIZE sz{};
        GetTextExtentPoint32W(hdc, txt.c_str(), static_cast<int>(txt.size()), &sz);
        int w = static_cast<int>(sz.cx) + res.S(18);
        if (x + w > rcBreadcrumbBar_.right - res.S(82)) return;
        chips_.push_back({ { x, y, x + w, y + ch }, field, txt });
        x += w + gap;
    };

    if (host_.state->exactStartEpoch.has_value()) {
        std::wstring tLabel = host_.state->exactRangeLabel.empty()
            ? Utf8ToWide(LocalHourBucketFromEpoch(*host_.state->exactStartEpoch))
            : host_.state->exactRangeLabel;
        addChip("time", tLabel + L"  ×");
    }
    const auto& d = host_.state->drill;
    if (d.sourceIp) addChip("sourceIp", Localization::TW("Audit.Dim.Client")   + L": " + Utf8ToWide(LanDeviceService::FormatClientDisplay(*d.sourceIp, false)) + L"  ×");
    if (d.process)  addChip("process",  Localization::TW("Audit.Dim.Process")  + L": " + Utf8ToWide(*d.process)  + L"  ×");
    if (d.host)     addChip("host",     Localization::TW("Audit.Dim.Host")     + L": " + Utf8ToWide(*d.host)     + L"  ×");
    if (d.destIp)   addChip("destIp",   Localization::TW("Audit.Dim.Ip")       + L": " + Utf8ToWide(*d.destIp)   + L"  ×");
    if (d.destPort) addChip("port",     Localization::TW("Audit.Dim.Port")     + L": " + std::to_wstring(*d.destPort) + L"  ×");
    if (d.rule)     addChip("rule",     Localization::TW("Audit.Dim.Rule")     + L": " + Utf8ToWide(*d.rule)     + L"  ×");
    if (d.outbound) addChip("outbound", Localization::TW("Audit.Dim.Outbound") + L": " + Utf8ToWide(*d.outbound) + L"  ×");
    if (d.inboundPort) addChip("inboundPort", Localization::TW("RuleDlg.ChipInPort") + L": " + std::to_wstring(*d.inboundPort) + L"  ×");

    if (!chips_.empty()) {
        std::wstring clr = Localization::TW("Audit.ClearDrill");
        SIZE sz{};
        GetTextExtentPoint32W(hdc, clr.c_str(), static_cast<int>(clr.size()), &sz);
        int w = static_cast<int>(sz.cx) + res.S(14);
        chips_.push_back({ { rcBreadcrumbBar_.right - w, y, rcBreadcrumbBar_.right, y + ch }, "clearAll", clr });
    }
    SelectObject(hdc, oldF);
}

void AnalyticsView::RequestDbRefresh() {
    auto spec = host_.state->BuildTimeRangeSpec();
    auto [startEp, endEp] = ResolveTimeRangeEpochs(spec);
    std::string scope = host_.state->scope;
    std::string search = host_.state->analyticsSearch;
    DrillFilter drill = host_.state->drill;
    bool treeMode = IsTreeActive();
    std::string dimKey = CurrentDimensionKey();
    int limit = CurrentLimitValue();
    auto token = host_.lifecycleToken;

    host_.runner->PostLatest(TaskLane::Query, [this, startEp, endEp, scope, search, drill, treeMode, dimKey, limit, token]() {
        if (!token || !token->IsAlive()) return;
        auto outbounds = host_.coordinator->QueryTopByDimensionMerged("outbound", startEp, endEp, scope, search, drill, 50);
        auto hosts = host_.coordinator->QueryTopByDimensionMerged("host", startEp, endEp, scope, search, drill, 50);
        if (treeMode) {
            auto nodes = host_.coordinator->QueryProcessTreeMerged(startEp, endEp, scope, search, drill, limit);
            host_.postToUi([this, nodes = std::move(nodes), outbounds = std::move(outbounds), hosts = std::move(hosts), search]() mutable {
                treeNodes_ = std::move(nodes);
                topOutbounds_ = std::move(outbounds);
                topHosts_ = std::move(hosts);
                flatRows_.clear();
                if (!search.empty()) {
                    for (const auto& n : treeNodes_) {
                        if (!n.children.empty() && !ContainsIgnoreCase(n.process, search)) {
                            host_.state->expandedProcesses.insert(ToLowerAscii(n.process));
                        }
                    }
                }
                SortCurrentData();
                RebuildVisibleTreeItems();
                UpdateColumnHeadersForCurrentDim();
                SyncListView();
                SyncRouteList();
                int sel = lv_ ? ListView_GetNextItem(lv_, -1, LVNI_SELECTED) : -1;
                if (sel < 0 && !visibleTreeItems_.empty() && lv_) {
                    suppressLvNotify_ = true;
                    ListView_SetItemState(lv_, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                    suppressLvNotify_ = false;
                    sel = 0;
                }
                RefreshInspectorForRow(sel);
                if (visible_) {
                    Layout(bounds_);
                    InvalidateRect(host_.hwnd, &bounds_, FALSE);
                }
            });
        } else {
            auto rows = host_.coordinator->QueryTopByDimensionMerged(dimKey, startEp, endEp, scope, search, drill, limit);
            host_.postToUi([this, rows = std::move(rows), outbounds = std::move(outbounds), hosts = std::move(hosts)]() mutable {
                flatRows_ = std::move(rows);
                topOutbounds_ = std::move(outbounds);
                topHosts_ = std::move(hosts);
                treeNodes_.clear();
                visibleTreeItems_.clear();
                SortCurrentData();
                UpdateColumnHeadersForCurrentDim();
                SyncListView();
                SyncRouteList();
                int sel = lv_ ? ListView_GetNextItem(lv_, -1, LVNI_SELECTED) : -1;
                if (sel < 0 && !flatRows_.empty() && lv_) {
                    suppressLvNotify_ = true;
                    ListView_SetItemState(lv_, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                    suppressLvNotify_ = false;
                    sel = 0;
                }
                RefreshInspectorForRow(sel);
                if (visible_) {
                    Layout(bounds_);
                    InvalidateRect(host_.hwnd, &bounds_, FALSE);
                }
            });
        }
    });
}

void AnalyticsView::RefreshInspectorForRow(int rowIdx) {
    selectedRowIdx_ = rowIdx;
    int count = IsTreeActive() ? static_cast<int>(visibleTreeItems_.size()) : static_cast<int>(flatRows_.size());
    if (rowIdx < 0 || rowIdx >= count) {
        inspector_ = {};
        inspScrollY_ = 0;
        inspContentH_ = 0;
        inspOutboundHits_.clear();
        inspRelatedHits_.clear();
        if (visible_) InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
        return;
    }

    InspectorData data;
    data.valid = true;
    data.target = BuildRowTarget(rowIdx);
    data.entityDrill = host_.state->drill;
    data.relatedDim = "host";

    auto fillDeviceProfile = [&](const std::string& ip) {
        if (ip.empty()) return;
        LanDeviceInfo dev = LanDeviceService::LookupDevice(ip);
        if (dev.kind == ClientKind::Local) return;
        std::string line = Localization::T(dev.kind == ClientKind::Hotspot ? "Client.Hotspot" : "Client.Lan") + " · " + dev.ip;
        if (!dev.hostname.empty()) line += " · " + dev.hostname;
        if (!dev.mac.empty()) line += " · " + dev.mac;
        if (!dev.vendor.empty()) line += " (" + dev.vendor + ")";
        if (!dev.adapterName.empty()) line += " [" + dev.adapterName + "]";
        data.deviceProfileLine = Utf8ToWide(line);
    };

    if (IsTreeActive()) {
        const auto& it = visibleTreeItems_[rowIdx];
        data.totalBytes = it.TotalBytes();
        data.downloadBytes = it.downloadBytes;
        data.uploadBytes = it.uploadBytes;
        data.proxyBytes = it.proxyBytes;
        data.directBytes = it.directBytes;
        data.systemBytes = it.systemBytes;
        data.rejectBytes = it.rejectBytes;
        data.sharePercent = it.sharePercent;
        data.iconProcess = it.process;
        if (it.isParent) {
            data.key = "P|" + ToLowerAscii(it.process);
            data.title = Utf8ToWide(it.process);
            if (LanDeviceService::IsRemoteProcessTag(it.process)) {
                std::string rip = LanDeviceService::ExtractIpFromRemoteProcessTag(it.process);
                fillDeviceProfile(rip);
                data.subtitle = Utf8ToWide(LanDeviceService::FormatClientDisplay(rip, true));
            } else {
                std::wstring exePath = ProcessPathService::ResolveProcessPath(it.process);
                data.subtitle = !exePath.empty() ? exePath : Localization::F1W("Overview.HostCount", std::to_wstring(it.childCount));
            }
            data.entityDrill.process = it.process;
            data.relatedDim = "host";
            data.relatedTitle = Localization::TW("Inspector.RelatedHosts");
        } else {
            std::string h = it.host.empty() ? it.destIp : it.host;
            data.key = "C|" + ToLowerAscii(it.process) + "|" + h;
            data.title = Utf8ToWide(h);
            data.subtitle = Utf8ToWide(it.process);
            data.entityDrill.process = it.process;
            if (!it.host.empty()) data.entityDrill.host = it.host;
            else data.entityDrill.destIp = it.destIp;
            data.relatedDim = "client";
            data.relatedTitle = Localization::TW("Inspector.RelatedClients");
        }
    } else {
        const auto& r = flatRows_[rowIdx];
        int dim = std::clamp(host_.state->analyticsDim, 0, kDimBtnCount - 1);
        data.key = "F|" + std::to_string(dim) + "|" + ToLowerAscii(r.name);
        data.title = Utf8ToWide(dim == 6 ? LanDeviceService::FormatClientDisplay(r.name, false) : r.name);
        data.totalBytes = r.TotalBytes();
        data.downloadBytes = r.downloadBytes;
        data.uploadBytes = r.uploadBytes;
        data.proxyBytes = r.proxyBytes;
        data.directBytes = r.directBytes;
        data.systemBytes = r.systemBytes;
        data.rejectBytes = r.rejectBytes;
        data.sharePercent = r.sharePercent;

        if (dim == 0) {
            data.iconProcess = r.name;
            if (LanDeviceService::IsRemoteProcessTag(r.name)) {
                std::string rip = LanDeviceService::ExtractIpFromRemoteProcessTag(r.name);
                fillDeviceProfile(rip);
                data.subtitle = Utf8ToWide(LanDeviceService::FormatClientDisplay(rip, true));
            } else {
                std::wstring exePath = ProcessPathService::ResolveProcessPath(r.name);
                data.subtitle = exePath.empty() ? Localization::TW("Audit.Dim.Process") : exePath;
            }
            data.entityDrill.process = r.name;
            data.relatedDim = "host";
            data.relatedTitle = Localization::TW("Inspector.RelatedHosts");
        } else if (dim == 1) {
            std::string root = ProxyRuleGenerator::ExtractRootDomain(r.name);
            data.subtitle = (!root.empty() && root != r.name) ? (Localization::TW("RuleDlg.ChipRoot") + L": " + Utf8ToWide(root)) : Localization::TW("Audit.Dim.Host");
            data.entityDrill.host = r.name;
            data.relatedDim = "process";
            data.relatedTitle = Localization::TW("Inspector.RelatedProcs");
        } else if (dim == 2) {
            data.subtitle = Localization::TW("Audit.Dim.Ip");
            data.entityDrill.destIp = r.name;
            data.relatedDim = "process";
            data.relatedTitle = Localization::TW("Inspector.RelatedProcs");
        } else if (dim == 3) {
            data.subtitle = Localization::TW("Audit.Dim.Port");
            auto pos = r.name.find('/');
            if (pos == std::string::npos) pos = r.name.find(':');
            if (pos != std::string::npos) {
                data.entityDrill.protocol = r.name.substr(0, pos);
                try { data.entityDrill.destPort = std::stoi(r.name.substr(pos + 1)); } catch (...) {}
            } else {
                try { data.entityDrill.destPort = std::stoi(r.name); } catch (...) {}
            }
            data.relatedDim = "process";
            data.relatedTitle = Localization::TW("Inspector.RelatedProcs");
        } else if (dim == 4) {
            data.subtitle = Localization::TW("Audit.Dim.Rule");
            data.entityDrill.rule = r.name;
            data.relatedDim = "host";
            data.relatedTitle = Localization::TW("Inspector.RelatedHosts");
        } else if (dim == 5) {
            data.subtitle = Localization::TW("Audit.Dim.Outbound");
            data.entityDrill.outbound = r.name;
            data.relatedDim = "host";
            data.relatedTitle = Localization::TW("Inspector.RelatedHosts");
        } else { // 6 = client
            fillDeviceProfile(r.name);
            data.subtitle = Utf8ToWide(r.name);
            data.entityDrill.sourceIp = r.name;
            data.relatedDim = "host";
            data.relatedTitle = Localization::TW("Inspector.RelatedHosts");
        }
    }

    bool sameEntity = (inspector_.key == data.key);
    if (sameEntity) {
        data.selectedOutboundFilter = inspector_.selectedOutboundFilter;
        data.inboundRows = inspector_.inboundRows;
        data.outboundRows = inspector_.outboundRows;
        data.relatedRows = inspector_.relatedRows;
    } else {
        inspScrollY_ = 0;
        hoveredInspOutbound_ = -1;
        hoveredInspRelated_ = -1;
        hoveredInspClearOb_ = false;
    }
    inspector_ = std::move(data);
    if (visible_) InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);

    auto spec = host_.state->BuildTimeRangeSpec();
    auto [startEp, endEp] = ResolveTimeRangeEpochs(spec);
    std::string scope = host_.state->scope;
    std::string expectKey = inspector_.key;
    DrillFilter entityDrill = inspector_.entityDrill;
    std::string relDim = inspector_.relatedDim;
    std::string selOb = inspector_.selectedOutboundFilter;
    bool skipOutboundList = (std::clamp(host_.state->analyticsDim, 0, kDimBtnCount - 1) == 5 && !IsTreeActive());
    auto token = host_.lifecycleToken;

    host_.runner->Post(TaskLane::Query, [this, startEp, endEp, scope, expectKey, entityDrill, relDim, selOb, skipOutboundList, token]() {
        if (!token || !token->IsAlive()) return;
        std::vector<AggregateRow> obRows;
        if (!skipOutboundList) {
            obRows = host_.coordinator->QueryTopByDimensionMerged("outbound", startEp, endEp, scope, {}, entityDrill, 100);
        }
        auto inRows = host_.coordinator->QueryInboundBreakdownMerged(startEp, endEp, scope, entityDrill, 12);

        DrillFilter relDrill = entityDrill;
        if (!selOb.empty()) relDrill.outbound = selOb;
        auto relRows = host_.coordinator->QueryTopByDimensionMerged(relDim, startEp, endEp, scope, {}, relDrill, 20);

        host_.postToUi([this, expectKey, obRows = std::move(obRows), inRows = std::move(inRows), relRows = std::move(relRows)]() mutable {
            if (inspector_.key != expectKey) return;
            inspector_.outboundRows = std::move(obRows);
            inspector_.inboundRows = std::move(inRows);
            inspector_.relatedRows = std::move(relRows);
            ClampInspectorScroll();
            if (visible_) InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
        });
    });
}

void AnalyticsView::FetchInspectorRelatedAsync() {
    if (!inspector_.valid) return;
    auto spec = host_.state->BuildTimeRangeSpec();
    auto [startEp, endEp] = ResolveTimeRangeEpochs(spec);
    std::string scope = host_.state->scope;
    std::string expectKey = inspector_.key;
    DrillFilter relDrill = inspector_.entityDrill;
    if (!inspector_.selectedOutboundFilter.empty()) {
        relDrill.outbound = inspector_.selectedOutboundFilter;
    }
    std::string relDim = inspector_.relatedDim;
    auto token = host_.lifecycleToken;

    host_.runner->Post(TaskLane::Query, [this, startEp, endEp, scope, expectKey, relDrill, relDim, token]() {
        if (!token || !token->IsAlive()) return;
        auto relRows = host_.coordinator->QueryTopByDimensionMerged(relDim, startEp, endEp, scope, {}, relDrill, 20);
        host_.postToUi([this, expectKey, relRows = std::move(relRows)]() mutable {
            if (inspector_.key != expectKey) return;
            inspector_.relatedRows = std::move(relRows);
            ClampInspectorScroll();
            if (visible_) InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
        });
    });
}

void AnalyticsView::ClampInspectorScroll() {
    int vpH = std::max(0, static_cast<int>(rcInspScrollArea_.bottom - rcInspScrollArea_.top));
    int maxScroll = std::max(0, inspContentH_ - vpH);
    inspScrollY_ = std::clamp(inspScrollY_, 0, maxScroll);
}

void AnalyticsView::SortCurrentData() {
    const auto& s = host_.state->analyticsSort;
    int col = (s.column < 0 || s.column > 5) ? 2 : s.column;
    bool asc = s.ascending;

    if (IsTreeActive()) {
        std::sort(treeNodes_.begin(), treeNodes_.end(), [col, asc](const ProcessTreeNode& a, const ProcessTreeNode& b) {
            int cmp = 0;
            switch (col) {
                case 0: cmp = _stricmp(a.process.c_str(), b.process.c_str()); break;
                case 1: cmp = _stricmp(a.outboundSummary.c_str(), b.outboundSummary.c_str()); break;
                case 2: cmp = (a.TotalBytes() < b.TotalBytes()) ? -1 : (a.TotalBytes() > b.TotalBytes() ? 1 : 0); break;
                case 3: cmp = (a.sharePercent < b.sharePercent) ? -1 : (a.sharePercent > b.sharePercent ? 1 : 0); break;
                case 4: cmp = (a.downloadBytes < b.downloadBytes) ? -1 : (a.downloadBytes > b.downloadBytes ? 1 : 0); break;
                case 5: cmp = (a.uploadBytes < b.uploadBytes) ? -1 : (a.uploadBytes > b.uploadBytes ? 1 : 0); break;
                default: break;
            }
            if (cmp == 0) cmp = _stricmp(a.process.c_str(), b.process.c_str());
            return asc ? (cmp < 0) : (cmp > 0);
        });
    } else {
        std::sort(flatRows_.begin(), flatRows_.end(), [col, asc](const AggregateRow& a, const AggregateRow& b) {
            int cmp = 0;
            switch (col) {
                case 0: cmp = _stricmp(a.name.c_str(), b.name.c_str()); break;
                case 1: cmp = _stricmp(a.outboundSummary.c_str(), b.outboundSummary.c_str()); break;
                case 2: cmp = (a.TotalBytes() < b.TotalBytes()) ? -1 : (a.TotalBytes() > b.TotalBytes() ? 1 : 0); break;
                case 3: cmp = (a.sharePercent < b.sharePercent) ? -1 : (a.sharePercent > b.sharePercent ? 1 : 0); break;
                case 4: cmp = (a.downloadBytes < b.downloadBytes) ? -1 : (a.downloadBytes > b.downloadBytes ? 1 : 0); break;
                case 5: cmp = (a.uploadBytes < b.uploadBytes) ? -1 : (a.uploadBytes > b.uploadBytes ? 1 : 0); break;
                default: break;
            }
            if (cmp == 0) cmp = _stricmp(a.name.c_str(), b.name.c_str());
            return asc ? (cmp < 0) : (cmp > 0);
        });
    }
}

void AnalyticsView::RebuildVisibleTreeItems() {
    visibleTreeItems_.clear();
    for (const auto& node : treeNodes_) {
        FlatTreeItem parent;
        parent.isParent = true;
        parent.process = node.process;
        parent.outbound = node.outboundSummary;
        parent.outboundTooltip = node.outboundTooltip;
        parent.primaryOutbound = node.primaryOutbound;
        parent.uploadBytes = node.uploadBytes;
        parent.downloadBytes = node.downloadBytes;
        parent.proxyBytes = node.proxyBytes;
        parent.directBytes = node.directBytes;
        parent.systemBytes = node.systemBytes;
        parent.rejectBytes = node.rejectBytes;
        parent.sharePercent = node.sharePercent;
        parent.childCount = static_cast<int>(node.children.size());
        visibleTreeItems_.push_back(std::move(parent));

        if (!node.children.empty() && host_.state->expandedProcesses.count(ToLowerAscii(node.process))) {
            for (size_t i = 0; i < node.children.size(); ++i) {
                const auto& c = node.children[i];
                FlatTreeItem child;
                child.isParent = false;
                child.isLastChild = (i + 1 == node.children.size());
                child.process = node.process;
                child.host = c.host;
                child.destIp = c.destIp;
                child.destPort = c.destPort;
                child.outbound = c.outbound;
                child.primaryOutbound = c.outbound;
                child.uploadBytes = c.uploadBytes;
                child.downloadBytes = c.downloadBytes;
                child.proxyBytes = c.proxyBytes;
                child.directBytes = c.directBytes;
                child.systemBytes = c.systemBytes;
                child.rejectBytes = c.rejectBytes;
                child.sharePercent = c.sharePercent;
                visibleTreeItems_.push_back(std::move(child));
            }
        }
    }
}

void AnalyticsView::SyncListView() {
    if (!lv_) return;
    std::vector<std::string> newKeys;
    if (IsTreeActive()) {
        newKeys.reserve(visibleTreeItems_.size());
        for (const auto& it : visibleTreeItems_) {
            if (it.isParent) newKeys.push_back("P|" + ToLowerAscii(it.process));
            else newKeys.push_back("C|" + ToLowerAscii(it.process) + "|" + ToLowerAscii(it.host) + "|" + it.destIp + ":" + std::to_string(it.destPort) + "|" + it.outbound);
        }
    } else {
        newKeys.reserve(flatRows_.size());
        for (const auto& r : flatRows_) newKeys.push_back("F|" + ToLowerAscii(r.name));
    }
    VirtualListView::SyncCountAndSelection(lv_, static_cast<int>(newKeys.size()), rowKeys_, newKeys, suppressLvNotify_);
    rowKeys_ = std::move(newKeys);
}

void AnalyticsView::SyncRouteList() {
    if (!lvRoute_) return;
    const auto& rows = ActiveRouteRows();
    std::vector<std::string> newKeys;
    newKeys.reserve(rows.size());
    for (const auto& r : rows) newKeys.push_back(ToLowerAscii(r.name));
    VirtualListView::SyncCountAndSelection(lvRoute_, static_cast<int>(rows.size()), routeKeys_, newKeys, suppressLvNotify_);
    routeKeys_ = std::move(newKeys);
}

void AnalyticsView::FocusSearch() {
    if (visible_ && editSearch_) {
        SetFocus(editSearch_);
        SendMessageW(editSearch_, EM_SETSEL, 0, -1);
    }
}

bool AnalyticsView::HandleEscape() {
    if (!visible_) return false;
    if (!host_.state->analyticsSearch.empty()) {
        host_.state->analyticsSearch.clear();
        suppressSearchChange_ = true;
        if (editSearch_) SetWindowTextW(editSearch_, L"");
        suppressSearchChange_ = false;
        Layout(bounds_);
        RequestDbRefresh();
        return true;
    }
    if (!inspector_.selectedOutboundFilter.empty()) {
        inspector_.selectedOutboundFilter.clear();
        FetchInspectorRelatedAsync();
        InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
        return true;
    }
    if (HasActiveFilterBar()) {
        host_.state->drill.Clear();
        host_.onClearExactTime();
        Layout(bounds_);
        RequestDbRefresh();
        return true;
    }
    return false;
}

bool AnalyticsView::HandleTimer(UINT_PTR timerId) {
    if (timerId == kIdSearchTimer) {
        KillTimer(host_.hwnd, kIdSearchTimer);
        RequestDbRefresh();
        return true;
    }
    return false;
}

void AnalyticsView::Paint(HDC hdc, Gdiplus::Graphics& g) {
    if (!visible_) return;
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    SetBkMode(hdc, TRANSPARENT);

    DrawElevatedCard(g, rcMasterCard_, res.Sf(6.0f));

    // 1. 7 维度分段槽
    DrawRoundRectAA(g, rcDimDock_, res.Sf(5.0f), ToGpColor(pal.bgDockTrack), ToGpColor(pal.borderSubtle), 1.0f);
    HGDIOBJ oldF = SelectObject(hdc, res.fontSmall);
    for (int i = 0; i < kDimBtnCount; ++i) {
        int dimId = kDimBtnOrder[i];
        bool active = (host_.state->analyticsDim == dimId);
        bool hov = (hoveredDim_ == i);
        if (active) DrawRoundRectAA(g, rcDimBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgSurface), ToGpColor(pal.borderSubtle), 1.0f);
        else if (hov) DrawRoundRectAA(g, rcDimBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, active ? acc.base : pal.textSecondary);
        RECT tr = rcDimBtns_[i];
        DrawTextW(hdc, Localization::TW(kDimLocKeys[dimId]).c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // 2. Tree / Flat
    if (host_.state->analyticsDim == 0 && rcTreeBtn_.right > rcTreeBtn_.left) {
        auto drawMode = [&](const RECT& r, const std::wstring& txt, bool active, bool hov) {
            COLORREF bg = active ? acc.soft : (hov ? pal.bgHover : pal.bgSurfaceAlt);
            COLORREF bd = active ? acc.base : pal.borderSubtle;
            DrawRoundRectAA(g, r, res.Sf(5.0f), ToGpColor(bg), ToGpColor(bd), 1.0f);
            SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
            SetTextColor(hdc, active ? acc.base : pal.textSecondary);
            RECT tr = r;
            DrawTextW(hdc, txt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        };
        drawMode(rcTreeBtn_, Localization::TW("Overview.Mode.Combined"), host_.state->analyticsTreeMode, hoveredMode_ == 0);
        drawMode(rcFlatBtn_, Localization::TW("Overview.Mode.Flat"), !host_.state->analyticsTreeMode, hoveredMode_ == 1);
    }

    // 3. Top N
    {
        static const wchar_t* kLimitLabels[4] = { L"Top 20 ▾", L"Top 50 ▾", L"Top 100 ▾", nullptr };
        int idx = std::clamp(host_.state->analyticsLimitIdx, 0, 3);
        std::wstring limTxt = idx < 3 ? kLimitLabels[idx] : (Localization::TW("Overview.Limit.All") + L" ▾");
        DrawRoundRectAA(g, rcLimitBtn_, res.Sf(4.0f),
            ToGpColor(hoveredLimit_ ? pal.bgHover : pal.bgSurface),
            ToGpColor(hoveredLimit_ ? pal.borderStrong : pal.borderSubtle), 1.0f);
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textBody);
        RECT tr = rcLimitBtn_;
        DrawTextW(hdc, limTxt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // 4. 搜索框
    DrawModernInputBoxAA(g, rcSearchBox_, GetFocus() == editSearch_, false, res.dpi);
    DrawVectorIcon(g, VectorIconId::Search,
        static_cast<float>(rcSearchBox_.left + res.S(7)),
        static_cast<float>(rcSearchBox_.top + (rcSearchBox_.bottom - rcSearchBox_.top - res.S(13)) / 2),
        res.Sf(13.0f), pal.textMuted, 1.5f);
    if (!host_.state->analyticsSearch.empty()) {
        if (hoveredSearchClear_) DrawRoundRectAA(g, rcSearchClear_, res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        DrawVectorIcon(g, VectorIconId::Close,
            static_cast<float>(rcSearchClear_.left + res.S(4)),
            static_cast<float>(rcSearchClear_.top + res.S(4)),
            res.Sf(10.0f), hoveredSearchClear_ ? pal.textPrimary : pal.textMuted, 1.5f);
    }

    // 5. 面包屑筛选条
    if (HasActiveFilterBar() && !chips_.empty()) {
        SelectObject(hdc, res.fontSmall);
        for (size_t i = 0; i < chips_.size(); ++i) {
            const auto& c = chips_[i];
            bool isClear = (c.field == "clearAll");
            bool hov = (hoveredChip_ == static_cast<int>(i));
            COLORREF bg = isClear ? (hov ? pal.bgHover : pal.bgSurface) : (hov ? pal.bgHover : pal.bgSurfaceAlt);
            COLORREF bd = isClear ? (hov ? pal.dangerBorder : pal.borderSubtle) : pal.borderStrong;
            COLORREF fg = isClear ? (hov ? pal.dangerFg : pal.textSecondary) : pal.textPrimary;
            DrawRoundRectAA(g, c.rect, res.Sf(4.0f), ToGpColor(bg), ToGpColor(bd), 1.0f);
            SetTextColor(hdc, fg);
            RECT tr = c.rect;
            DrawTextW(hdc, c.label.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
    }

    SelectObject(hdc, oldF);
    PaintRouteCard(hdc, g);
    PaintInspector(hdc, g);
}

void AnalyticsView::PaintRouteCard(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    DrawElevatedCard(g, rcRouteCard_, res.Sf(6.0f));
    SetBkMode(hdc, TRANSPARENT);

    int pad = res.S(12);
    int hdrH = res.S(36);
    HGDIOBJ oldF = SelectObject(hdc, res.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    RECT rr = { rcRouteCard_.left + pad, rcRouteCard_.top, rcTabOutbound_.left - res.S(8), rcRouteCard_.top + hdrH };
    DrawTextW(hdc, Localization::TW("Overview.RouteDist").c_str(), -1, &rr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

    RECT trackRc = { rcTabOutbound_.left - res.S(2), rcTabOutbound_.top - res.S(2), rcTabHost_.right + res.S(2), rcTabHost_.bottom + res.S(2) };
    DrawRoundRectAA(g, trackRc, res.Sf(5.0f), ToGpColor(pal.bgDockTrack), ToGpColor(pal.borderSubtle), 1.0f);
    auto drawTab = [&](const RECT& r, const std::wstring& txt, bool active, bool hov) {
        if (active) DrawRoundRectAA(g, r, res.Sf(4.0f), ToGpColor(pal.bgSurface), ToGpColor(pal.borderSubtle), 1.0f);
        else if (hov) DrawRoundRectAA(g, r, res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, active ? acc.base : pal.textSecondary);
        RECT tr = r;
        DrawTextW(hdc, txt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    };
    drawTab(rcTabOutbound_, Localization::TW("Overview.TabOutbound"), !host_.state->overviewShowHosts, hoveredRouteTab_ == 0);
    drawTab(rcTabHost_, Localization::TW("Overview.TabHosts"), host_.state->overviewShowHosts, hoveredRouteTab_ == 1);
    SelectObject(hdc, oldF);
}

void AnalyticsView::PaintInspector(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    DrawElevatedCard(g, rcInspectorCard_, res.Sf(6.0f));
    SetBkMode(hdc, TRANSPARENT);

    inspOutboundHits_.clear();
    inspRelatedHits_.clear();
    rcInspClearOutbound_ = {};

    int pad = res.S(14);
    int x = rcInspectorCard_.left + pad;
    int r = rcInspectorCard_.right - pad;
    int y = rcInspectorCard_.top + res.S(10);

    HGDIOBJ oldF = SelectObject(hdc, res.fontBadge);
    SetTextColor(hdc, pal.textMuted);
    RECT tagRc = { x, y, r, y + res.S(16) };
    DrawTextW(hdc, Localization::TW("Inspector.Title").c_str(), -1, &tagRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    y += res.S(20);

    if (!inspector_.valid) {
        rcInspScrollArea_ = {};
        inspContentH_ = 0;
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textSecondary);
        RECT emp = { x, y + res.S(16), r, rcInspectorCard_.bottom - pad };
        DrawTextW(hdc, Localization::TW("Inspector.Empty").c_str(), -1, &emp, DT_LEFT | DT_WORDBREAK);
        SelectObject(hdc, oldF);
        return;
    }

    // =========================================================================
    // 顶部固定摘要区：标题、副标题/设备档案、总流量与代理/直连/上下行结构
    // =========================================================================
    int titleX = x;
    if (!inspector_.iconProcess.empty()) {
        HICON ico = host_.iconService->LookupOrQueue(inspector_.iconProcess);
        int isz = res.S(18);
        if (ico) {
            DrawIconEx(hdc, x, y + res.S(2), ico, isz, isz, 0, nullptr, DI_NORMAL);
        } else {
            DrawVectorIcon(g, VectorIconId::AppDefault, static_cast<float>(x), static_cast<float>(y + res.S(2)), static_cast<float>(isz), pal.textSecondary, 1.4f);
        }
        titleX += isz + res.S(8);
    }
    SelectObject(hdc, res.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    RECT titleRc = { titleX, y, r, y + res.S(22) };
    DrawTextW(hdc, inspector_.title.c_str(), -1, &titleRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    y += res.S(22);

    if (!inspector_.subtitle.empty()) {
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textMuted);
        RECT subRc = { x, y, r, y + res.S(16) };
        DrawTextW(hdc, inspector_.subtitle.c_str(), -1, &subRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS | DT_NOPREFIX);
        y += res.S(17);
    }
    if (!inspector_.deviceProfileLine.empty()) {
        SelectObject(hdc, res.fontBadge);
        SetTextColor(hdc, pal.warnFg);
        RECT devRc = { x, y, r, y + res.S(16) };
        DrawTextW(hdc, inspector_.deviceProfileLine.c_str(), -1, &devRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        y += res.S(17);
    }
    y += res.S(5);

    Gdiplus::Pen sepPen(ToGpColor(pal.hairline), 1.0f);
    g.DrawLine(&sepPen, static_cast<float>(x), static_cast<float>(y), static_cast<float>(r), static_cast<float>(y));
    y += res.S(8);

    // 总流量与占比
    SelectObject(hdc, res.fontKpiSm);
    SetTextColor(hdc, pal.textPrimary);
    RECT totRc = { x, y, r - res.S(58), y + res.S(24) };
    DrawTextW(hdc, FormatBytesW(inspector_.totalBytes).c_str(), -1, &totRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    SelectObject(hdc, res.fontMedium);
    SetTextColor(hdc, pal.textSecondary);
    RECT shRc = { r - res.S(58), y, r, y + res.S(24) };
    DrawTextW(hdc, FormatSharePercentW(inspector_.sharePercent).c_str(), -1, &shRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    y += res.S(26);

    // 直连 / 代理 / 系统 / 拦截 融合比例条
    int barW = r - x;
    int barH = res.S(6);
    {
        RECT trackRc = { x, y, r, y + barH };
        DrawRoundRectAA(g, trackRc, res.Sf(3.0f), ToGpColor(pal.bgDockTrack), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        int64_t typeTot = inspector_.proxyBytes + inspector_.directBytes + inspector_.systemBytes + inspector_.rejectBytes;
        if (typeTot > 0) {
            struct Seg { int64_t b; COLORREF col; };
            Seg segs[4] = {
                { inspector_.proxyBytes,  pal.seriesProxy  },
                { inspector_.directBytes, pal.seriesDirect },
                { inspector_.systemBytes, pal.seriesSystem },
                { inspector_.rejectBytes, pal.seriesReject }
            };
            int cx = x;
            int nonZero = 0;
            for (const auto& s : segs) if (s.b > 0) ++nonZero;
            int idx = 0;
            for (const auto& s : segs) {
                if (s.b <= 0) continue;
                ++idx;
                int sw = (idx == nonZero) ? (r - cx) : std::max(2, static_cast<int>(std::round(barW * (static_cast<double>(s.b) / static_cast<double>(typeTot)))));
                if (cx + sw > r) sw = r - cx;
                if (sw <= 0) continue;
                if (nonZero == 1) {
                    RECT sr = { cx, y, cx + sw, y + barH };
                    DrawRoundRectAA(g, sr, res.Sf(3.0f), ToGpColor(s.col), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                } else {
                    Gdiplus::SolidBrush br(ToGpColor(s.col));
                    g.FillRectangle(&br, cx, y, sw, barH);
                }
                cx += sw;
            }
        }
    }
    y += barH + res.S(6);

    SelectObject(hdc, res.fontSmall);
    SetTextColor(hdc, pal.seriesProxy);
    RECT dr = { x, y, x + barW / 2, y + res.S(16) };
    DrawTextW(hdc, (L"↓ " + FormatBytesW(inspector_.downloadBytes)).c_str(), -1, &dr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    SetTextColor(hdc, pal.seriesDirect);
    RECT ur = { x + barW / 2, y, r, y + res.S(16) };
    DrawTextW(hdc, (L"↑ " + FormatBytesW(inspector_.uploadBytes)).c_str(), -1, &ur, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    y += res.S(20);

    // 底部 2×2 按钮上方全部区域作为可平滑滚轮滑动的取证内容视口
    int actionTop = rcInspActions_[0].top - res.S(10);
    g.DrawLine(&sepPen, static_cast<float>(x), static_cast<float>(y), static_cast<float>(r), static_cast<float>(y));
    y += res.S(4);

    rcInspScrollArea_ = { rcInspectorCard_.left + res.S(2), y, rcInspectorCard_.right - res.S(2), std::max(y, actionTop) };
    int vpH = std::max(0, static_cast<int>(rcInspScrollArea_.bottom - rcInspScrollArea_.top));

    // =========================================================================
    // 中间可滚动主体区：接入端口 + 完整出站分布（点击联动）+ 融合去向的主要目标
    // =========================================================================
    if (vpH > res.S(24)) {
        int contentR = r - res.S(6); // 为右侧 4px 细滚动条预留间距
        int contentW = std::max(res.S(80), contentR - x);

        // 先计算总内容高度以准确约束 inspScrollY_
        int calcH = res.S(4);
        bool showInbounds = false;
        for (const auto& ir : inspector_.inboundRows) {
            if (ir.name != "<direct/legacy>") { showInbounds = true; break; }
        }
        if (showInbounds) {
            calcH += res.S(18) + static_cast<int>(inspector_.inboundRows.size()) * res.S(20) + res.S(10);
        }
        if (!inspector_.outboundRows.empty()) {
            calcH += res.S(22) + static_cast<int>(inspector_.outboundRows.size()) * res.S(26) + res.S(12);
        }
        if (!inspector_.relatedRows.empty()) {
            calcH += res.S(22) + static_cast<int>(inspector_.relatedRows.size()) * res.S(42) + res.S(8);
        }
        inspContentH_ = calcH;
        ClampInspectorScroll();

        int savedDc = SaveDC(hdc);
        IntersectClipRect(hdc, rcInspScrollArea_.left, rcInspScrollArea_.top, rcInspScrollArea_.right, rcInspScrollArea_.bottom);
        Gdiplus::GraphicsState gState = g.Save();
        g.SetClip(Gdiplus::Rect(
            rcInspScrollArea_.left,
            rcInspScrollArea_.top,
            rcInspScrollArea_.right - rcInspScrollArea_.left,
            rcInspScrollArea_.bottom - rcInspScrollArea_.top));

        int cy = rcInspScrollArea_.top + res.S(4) - inspScrollY_;

        // --- 模块 1：接入方式与端口（仅在存在明确入站通道如 Mixed:7897 / HTTP:7897 / TUN 时展示） ---
        if (showInbounds) {
            SelectObject(hdc, res.fontBadge);
            SetTextColor(hdc, pal.textMuted);
            RECT ih = { x, cy, contentR, cy + res.S(16) };
            DrawTextW(hdc, Localization::TW("Inspector.Inbounds").c_str(), -1, &ih, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            cy += res.S(18);
            for (const auto& ir : inspector_.inboundRows) {
                if (cy + res.S(20) >= rcInspScrollArea_.top && cy <= rcInspScrollArea_.bottom) {
                    SelectObject(hdc, res.fontSmall);
                    SetTextColor(hdc, pal.textBody);
                    RECT nl = { x, cy, contentR - res.S(96), cy + res.S(18) };
                    DrawTextW(hdc, Utf8ToWide(ir.name).c_str(), -1, &nl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                    SetTextColor(hdc, pal.textSecondary);
                    RECT vl = { contentR - res.S(96), cy, contentR, cy + res.S(18) };
                    std::wstring vt = FormatSharePercentW(ir.sharePercent) + L" · " + FormatBytesW(ir.TotalBytes());
                    DrawTextW(hdc, vt.c_str(), -1, &vl, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
                }
                cy += res.S(20);
            }
            cy += res.S(4);
            g.DrawLine(&sepPen, static_cast<float>(x), static_cast<float>(cy), static_cast<float>(contentR), static_cast<float>(cy));
            cy += res.S(6);
        }

        // --- 模块 2：完整出站分布（全量展示、可滚轮滑动、点击联动筛选下方目标！） ---
        if (!inspector_.outboundRows.empty()) {
            SelectObject(hdc, res.fontBadge);
            SetTextColor(hdc, pal.textMuted);
            std::wstring obHdr = Localization::TW("Inspector.Outbounds") + L" (" + std::to_wstring(inspector_.outboundRows.size()) + L")";
            int clrW = inspector_.selectedOutboundFilter.empty() ? 0 : res.S(62);
            RECT oh = { x, cy, contentR - clrW, cy + res.S(18) };
            DrawTextW(hdc, obHdr.c_str(), -1, &oh, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            if (!inspector_.selectedOutboundFilter.empty()) {
                RECT cr = { contentR - res.S(58), cy, contentR, cy + res.S(18) };
                if (cr.bottom >= rcInspScrollArea_.top && cr.top <= rcInspScrollArea_.bottom) {
                    rcInspClearOutbound_ = cr;
                    DrawRoundRectAA(g, cr, res.Sf(3.0f),
                        ToGpColor(hoveredInspClearOb_ ? pal.bgHover : acc.soft),
                        ToGpColor(acc.base), 1.0f);
                    SelectObject(hdc, res.fontBadge);
                    SetTextColor(hdc, acc.base);
                    DrawTextW(hdc, Localization::TW("Inspector.FilterAll").c_str(), -1, &cr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                }
            }
            cy += res.S(22);

            int64_t maxOb = std::max<int64_t>(1, inspector_.outboundRows[0].TotalBytes());
            for (size_t i = 0; i < inspector_.outboundRows.size(); ++i) {
                const auto& ob = inspector_.outboundRows[i];
                RECT rowRc = { x - res.S(4), cy, contentR + res.S(2), cy + res.S(24) };
                if (rowRc.bottom >= rcInspScrollArea_.top && rowRc.top <= rcInspScrollArea_.bottom) {
                    RECT hitRc = rowRc;
                    hitRc.top = std::max(hitRc.top, rcInspScrollArea_.top);
                    hitRc.bottom = std::min(hitRc.bottom, rcInspScrollArea_.bottom);
                    inspOutboundHits_.push_back({ hitRc, static_cast<int>(i) });

                    bool isSel = !inspector_.selectedOutboundFilter.empty() && EqualsIgnoreCase(inspector_.selectedOutboundFilter, ob.name);
                    bool isHov = (hoveredInspOutbound_ == static_cast<int>(i));
                    COLORREF semCol = OutboundSemanticColor(ob.name, pal);
                    if (isSel) {
                        DrawRoundRectAA(g, rowRc, res.Sf(4.0f), ToGpColor(acc.soft), ToGpColor(acc.base), 1.0f);
                    } else if (isHov) {
                        DrawRoundRectAA(g, rowRc, res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    }

                    // 语义圆点
                    int dSz = res.S(7);
                    Gdiplus::SolidBrush dBr(ToGpColor(semCol));
                    g.FillEllipse(&dBr, x, cy + res.S(5), dSz, dSz);

                    SelectObject(hdc, isSel ? res.fontSmallBold : res.fontSmall);
                    SetTextColor(hdc, isSel ? acc.base : pal.textPrimary);
                    RECT nr = { x + dSz + res.S(6), cy, contentR - res.S(122), cy + res.S(16) };
                    DrawTextW(hdc, Utf8ToWide(ob.name).c_str(), -1, &nr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

                    SelectObject(hdc, res.fontBadge);
                    SetTextColor(hdc, pal.textSecondary);
                    std::wstring vt = FormatSharePercentW(ob.sharePercent) + L" · " + FormatBytesW(ob.TotalBytes());
                    RECT vr = { contentR - res.S(122), cy, contentR - res.S(2), cy + res.S(16) };
                    DrawTextW(hdc, vt.c_str(), -1, &vr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

                    int obW = static_cast<int>(std::round(contentW * (static_cast<double>(ob.TotalBytes()) / static_cast<double>(maxOb))));
                    RECT oTrack = { x, cy + res.S(19), contentR - res.S(2), cy + res.S(22) };
                    DrawRoundRectAA(g, oTrack, res.Sf(1.5f), ToGpColor(pal.bgDockTrack), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    if (obW > 0) {
                        RECT oFill = { x, cy + res.S(19), std::min<int>(contentR - res.S(2), x + std::max<int>(res.S(4), obW)), cy + res.S(22) };
                        DrawRoundRectAA(g, oFill, res.Sf(1.5f), ToGpColor(semCol), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    }
                }
                cy += res.S(26);
            }
            cy += res.S(4);
            g.DrawLine(&sepPen, static_cast<float>(x), static_cast<float>(cy), static_cast<float>(contentR), static_cast<float>(cy));
            cy += res.S(8);
        }

        // --- 模块 3：融合直连/分流去向的主要目标域名 / IP / 关联实体（Top 20，支持滚轮与点击下钻） ---
        if (!inspector_.relatedRows.empty()) {
            SelectObject(hdc, res.fontBadge);
            SetTextColor(hdc, pal.textMuted);
            std::wstring relHdr = inspector_.relatedTitle;
            if (!inspector_.selectedOutboundFilter.empty()) {
                relHdr += L" · " + Localization::F1W("Inspector.FilterByOutbound", Utf8ToWide(inspector_.selectedOutboundFilter));
            }
            RECT rl = { x, cy, contentR, cy + res.S(18) };
            DrawTextW(hdc, relHdr.c_str(), -1, &rl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            cy += res.S(22);

            int64_t maxRel = std::max<int64_t>(1, inspector_.relatedRows[0].TotalBytes());
            for (size_t i = 0; i < inspector_.relatedRows.size(); ++i) {
                const auto& row = inspector_.relatedRows[i];
                RECT rowRc = { x - res.S(4), cy, contentR + res.S(2), cy + res.S(39) };
                if (rowRc.bottom >= rcInspScrollArea_.top && rowRc.top <= rcInspScrollArea_.bottom) {
                    RECT hitRc = rowRc;
                    hitRc.top = std::max(hitRc.top, rcInspScrollArea_.top);
                    hitRc.bottom = std::min(hitRc.bottom, rcInspScrollArea_.bottom);
                    inspRelatedHits_.push_back({ hitRc, static_cast<int>(i) });

                    if (hoveredInspRelated_ == static_cast<int>(i)) {
                        DrawRoundRectAA(g, rowRc, res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    }

                    // 第 1 行：目标名称 + 总流量
                    std::wstring dispName = (inspector_.relatedDim == "client")
                        ? Utf8ToWide(LanDeviceService::FormatClientDisplay(row.name, false))
                        : Utf8ToWide(row.name);
                    SelectObject(hdc, res.fontSmall);
                    SetTextColor(hdc, pal.textPrimary);
                    RECT nr = { x, cy + res.S(1), contentR - res.S(68), cy + res.S(17) };
                    DrawTextW(hdc, dispName.c_str(), -1, &nr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

                    SetTextColor(hdc, pal.textSecondary);
                    RECT vr = { contentR - res.S(68), cy + res.S(1), contentR - res.S(2), cy + res.S(17) };
                    DrawTextW(hdc, FormatBytesW(row.TotalBytes()).c_str(), -1, &vr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

                    // 第 2 行：直连 / 代理分流节点徽标（融合两块核心信息！）
                    RouteBadgeInfo rb = BuildRouteBadge(
                        row.proxyBytes, row.directBytes, row.systemBytes, row.rejectBytes,
                        row.primaryOutbound, row.outboundSummary, pal);
                    int dSz = res.S(6);
                    Gdiplus::SolidBrush dBr(ToGpColor(rb.dotColor));
                    g.FillEllipse(&dBr, x, cy + res.S(21), dSz, dSz);
                    SelectObject(hdc, res.fontBadge);
                    SetTextColor(hdc, rb.textColor);
                    RECT brRc = { x + dSz + res.S(5), cy + res.S(17), contentR - res.S(2), cy + res.S(31) };
                    DrawTextW(hdc, rb.text.c_str(), -1, &brRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

                    // 底部直连/代理融合分段进度条
                    int rw = static_cast<int>(std::round(contentW * (static_cast<double>(row.TotalBytes()) / static_cast<double>(maxRel))));
                    RECT rTrack = { x, cy + res.S(33), contentR - res.S(2), cy + res.S(36) };
                    DrawRoundRectAA(g, rTrack, res.Sf(1.5f), ToGpColor(pal.bgDockTrack), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    if (rw > 0) {
                        int fillW = std::max<int>(res.S(4), std::min<int>(contentW, rw));
                        int64_t rTot = row.proxyBytes + row.directBytes + row.systemBytes + row.rejectBytes;
                        if (rTot > 0 && row.proxyBytes > 0 && row.directBytes > 0) {
                            int pw = std::max(2, static_cast<int>(std::round(fillW * (static_cast<double>(row.proxyBytes) / static_cast<double>(rTot)))));
                            if (pw > fillW - 2) pw = fillW - 2;
                            Gdiplus::SolidBrush bp(ToGpColor(pal.seriesProxy));
                            Gdiplus::SolidBrush bd(ToGpColor(pal.seriesDirect));
                            g.FillRectangle(&bp, x, cy + res.S(33), pw, res.S(3));
                            g.FillRectangle(&bd, x + pw, cy + res.S(33), fillW - pw, res.S(3));
                        } else {
                            COLORREF fillCol = rb.dotColor;
                            RECT rFill = { x, cy + res.S(33), x + fillW, cy + res.S(36) };
                            DrawRoundRectAA(g, rFill, res.Sf(1.5f), ToGpColor(fillCol), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                        }
                    }
                }
                cy += res.S(42);
            }
        }

        g.Restore(gState);
        RestoreDC(hdc, savedDc);

        // 若内容超出视口高度，在右侧绘制现代细长滚动条滑块
        if (inspContentH_ > vpH && vpH > res.S(20)) {
            int sbW = res.S(4);
            int sbX = rcInspectorCard_.right - res.S(7);
            int sbTop = rcInspScrollArea_.top + res.S(4);
            int sbH = vpH - res.S(8);
            int thumbH = std::max(res.S(24), static_cast<int>(std::round(static_cast<double>(sbH) * vpH / static_cast<double>(inspContentH_))));
            int maxScroll = std::max(1, inspContentH_ - vpH);
            int thumbY = sbTop + static_cast<int>(std::round(static_cast<double>(sbH - thumbH) * inspScrollY_ / static_cast<double>(maxScroll)));
            RECT thumbRc = { sbX, thumbY, sbX + sbW, thumbY + thumbH };
            DrawRoundRectAA(g, thumbRc, res.Sf(2.0f), ToGpColor(pal.borderStrong), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        }
    }

    // =========================================================================
    // 底部固定 2×2 快捷取证动作按钮
    // =========================================================================
    const char* btnKeys[4] = { "Inspector.BtnDrill", "Inspector.BtnRule", "Inspector.BtnWatch", "Inspector.BtnFolder" };
    const VectorIconId btnIcons[4] = { VectorIconId::Filter, VectorIconId::Edit, VectorIconId::Watchlist, VectorIconId::Folder };
    bool canFolder = !inspector_.target.process.empty() && ProxyRuleGenerator::IsUsableValue(inspector_.target.process) &&
                     !LanDeviceService::IsRemoteProcessTag(inspector_.target.process);
    for (int i = 0; i < 4; ++i) {
        bool enabled = (i != 3) || canFolder;
        bool hov = enabled && (hoveredInspBtn_ == i);
        COLORREF bg = !enabled ? pal.bgMuted : (hov ? pal.bgHover : pal.bgSurface);
        COLORREF bd = !enabled ? pal.borderSubtle : (hov ? pal.borderStrong : pal.borderSubtle);
        COLORREF fg = !enabled ? pal.textMuted : pal.textPrimary;
        DrawRoundRectAA(g, rcInspActions_[i], res.Sf(4.0f), ToGpColor(bg), ToGpColor(bd), 1.0f);

        float icSz = res.Sf(12.5f);
        DrawVectorIcon(g, btnIcons[i],
            static_cast<float>(rcInspActions_[i].left + res.S(10)),
            static_cast<float>(rcInspActions_[i].top) + (rcInspActions_[i].bottom - rcInspActions_[i].top - icSz) * 0.5f,
            icSz, fg, 1.45f);
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, fg);
        RECT tr = rcInspActions_[i];
        tr.left += res.S(26);
        DrawTextW(hdc, Localization::TW(btnKeys[i]).c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }

    SelectObject(hdc, oldF);
}

bool AnalyticsView::HandleCommand(WORD id, WORD code, HWND) {
    if (id == kIdSearchEdit && code == EN_CHANGE && !suppressSearchChange_) {
        wchar_t buf[256]{};
        GetWindowTextW(editSearch_, buf, 256);
        std::string next = TrimAscii(WideToUtf8(buf));
        if (next != host_.state->analyticsSearch) {
            bool wasEmpty = host_.state->analyticsSearch.empty();
            host_.state->analyticsSearch = next;
            if (wasEmpty != next.empty()) {
                Layout(bounds_);
                InvalidateRect(host_.hwnd, &rcSearchBox_, FALSE);
            }
            SetTimer(host_.hwnd, kIdSearchTimer, 180, nullptr);
        }
        return true;
    }
    return false;
}

bool AnalyticsView::HandleCtlColorEdit(HDC hdc, HWND ctl, HBRUSH& outBrush) {
    if (ctl != editSearch_) return false;
    const auto& pal = ThemeManager::Colors();
    SetTextColor(hdc, pal.textPrimary);
    SetBkColor(hdc, pal.bgSurface);
    outBrush = host_.res->brSurface;
    return true;
}

void AnalyticsView::DrillDownRow(int rowIdx) {
    if (IsTreeActive()) {
        if (rowIdx < 0 || rowIdx >= static_cast<int>(visibleTreeItems_.size())) return;
        const auto& it = visibleTreeItems_[rowIdx];
        if (it.isParent) {
            std::string key = ToLowerAscii(it.process);
            if (host_.state->expandedProcesses.count(key)) host_.state->expandedProcesses.erase(key);
            else host_.state->expandedProcesses.insert(key);
            RebuildVisibleTreeItems();
            SyncListView();
        } else {
            DrillFilter df = host_.state->drill;
            df.process = it.process;
            if (!it.host.empty()) df.host = it.host;
            else if (!it.destIp.empty()) df.destIp = it.destIp;
            host_.state->drill = df;
            host_.state->analyticsDim = 5;
            Layout(bounds_);
            RequestDbRefresh();
        }
        return;
    }

    if (rowIdx < 0 || rowIdx >= static_cast<int>(flatRows_.size())) return;
    const auto& r = flatRows_[rowIdx];
    int dim = std::clamp(host_.state->analyticsDim, 0, kDimBtnCount - 1);
    DrillFilter df = host_.state->drill;
    int nextDim = 1;
    switch (dim) {
        case 0: df.process = r.name; nextDim = 1; break;
        case 1: df.host = r.name; nextDim = 0; break;
        case 2: df.destIp = r.name; nextDim = 0; break;
        case 3: {
            auto pos = r.name.find('/');
            if (pos == std::string::npos) pos = r.name.find(':');
            if (pos != std::string::npos) {
                df.protocol = r.name.substr(0, pos);
                try { df.destPort = std::stoi(r.name.substr(pos + 1)); } catch (...) {}
            } else {
                try { df.destPort = std::stoi(r.name); } catch (...) {}
            }
            nextDim = 0;
            break;
        }
        case 4: df.rule = r.name; nextDim = 1; break;
        case 5: df.outbound = r.name; nextDim = 1; break;
        case 6: df.sourceIp = r.name; nextDim = 1; break;
        default: break;
    }
    host_.state->drill = df;
    host_.state->analyticsDim = nextDim;
    Layout(bounds_);
    RequestDbRefresh();
}

void AnalyticsView::DrillDownRelatedItem(int relIdx) {
    if (!inspector_.valid || relIdx < 0 || relIdx >= static_cast<int>(inspector_.relatedRows.size())) return;
    const auto& row = inspector_.relatedRows[relIdx];
    DrillFilter df = inspector_.entityDrill;
    if (!inspector_.selectedOutboundFilter.empty()) {
        df.outbound = inspector_.selectedOutboundFilter;
    }
    int nextDim = 5;
    if (inspector_.relatedDim == "host") {
        df.host = row.name;
        nextDim = 5;
    } else if (inspector_.relatedDim == "process") {
        df.process = row.name;
        nextDim = 1;
    } else if (inspector_.relatedDim == "client") {
        df.sourceIp = row.name;
        nextDim = 1;
    }
    host_.state->drill = df;
    host_.state->analyticsDim = nextDim;
    if (nextDim != 0) host_.state->analyticsTreeMode = false;
    Layout(bounds_);
    RequestDbRefresh();
}

RowActionTarget AnalyticsView::BuildRelatedRowTarget(int relIdx) const {
    RowActionTarget t;
    if (!inspector_.valid || relIdx < 0 || relIdx >= static_cast<int>(inspector_.relatedRows.size())) return t;
    const auto& row = inspector_.relatedRows[relIdx];
    t.preferredDimension = inspector_.relatedDim;
    t.primaryName = row.name;
    if (inspector_.entityDrill.process) t.process = *inspector_.entityDrill.process;
    if (inspector_.entityDrill.host) t.host = *inspector_.entityDrill.host;
    if (inspector_.entityDrill.destIp) t.destIp = *inspector_.entityDrill.destIp;
    if (inspector_.entityDrill.sourceIp) t.sourceIp = *inspector_.entityDrill.sourceIp;
    if (!inspector_.selectedOutboundFilter.empty()) t.outbound = inspector_.selectedOutboundFilter;
    else if (!row.primaryOutbound.empty()) t.outbound = row.primaryOutbound;

    if (inspector_.relatedDim == "host") t.host = row.name;
    else if (inspector_.relatedDim == "process") t.process = row.name;
    else if (inspector_.relatedDim == "client") t.sourceIp = row.name;
    return t;
}

RowActionTarget AnalyticsView::BuildRowTarget(int rowIdx) const {
    RowActionTarget t;
    if (IsTreeActive()) {
        if (rowIdx < 0 || rowIdx >= static_cast<int>(visibleTreeItems_.size())) return t;
        const auto& it = visibleTreeItems_[rowIdx];
        t.process = it.process;
        if (LanDeviceService::IsRemoteProcessTag(it.process)) {
            t.sourceIp = LanDeviceService::ExtractIpFromRemoteProcessTag(it.process);
        }
        if (it.isParent) {
            t.preferredDimension = !t.sourceIp.empty() ? "client" : "process";
            t.primaryName = it.process;
            t.outbound = it.primaryOutbound.empty() ? it.outbound : it.primaryOutbound;
        } else {
            t.preferredDimension = it.host.empty() ? "dest_ip" : "host";
            t.primaryName = it.host.empty() ? it.destIp : it.host;
            t.host = it.host;
            t.destIp = it.destIp;
            t.destPort = it.destPort;
            t.outbound = it.outbound;
        }
        return t;
    }
    if (rowIdx < 0 || rowIdx >= static_cast<int>(flatRows_.size())) return t;
    const auto& r = flatRows_[rowIdx];
    int dim = std::clamp(host_.state->analyticsDim, 0, kDimBtnCount - 1);
    t.preferredDimension = kDimApiKeys[dim];
    t.primaryName = r.name;
    if (host_.state->drill.process) t.process = *host_.state->drill.process;
    if (host_.state->drill.host) t.host = *host_.state->drill.host;
    if (host_.state->drill.destIp) t.destIp = *host_.state->drill.destIp;
    if (host_.state->drill.destPort) t.destPort = *host_.state->drill.destPort;
    if (host_.state->drill.rule) t.rule = *host_.state->drill.rule;
    if (host_.state->drill.outbound) t.outbound = *host_.state->drill.outbound;
    if (host_.state->drill.sourceIp) t.sourceIp = *host_.state->drill.sourceIp;
    if (host_.state->drill.inboundPort) t.inboundPort = *host_.state->drill.inboundPort;

    switch (dim) {
        case 0:
            t.process = r.name;
            if (LanDeviceService::IsRemoteProcessTag(r.name)) {
                t.sourceIp = LanDeviceService::ExtractIpFromRemoteProcessTag(r.name);
            }
            break;
        case 1: t.host = r.name; break;
        case 2: t.destIp = r.name; break;
        case 3: {
            auto pos = r.name.find('/');
            if (pos == std::string::npos) pos = r.name.find(':');
            if (pos != std::string::npos) {
                t.protocol = r.name.substr(0, pos);
                try { t.destPort = std::stoi(r.name.substr(pos + 1)); } catch (...) {}
            } else {
                try { t.destPort = std::stoi(r.name); } catch (...) {}
            }
            break;
        }
        case 4: t.rule = r.name; break;
        case 5: t.outbound = r.name; break;
        case 6: t.sourceIp = r.name; break;
        default: break;
    }
    return t;
}

bool AnalyticsView::HandleNotify(const NMHDR* hdr, LRESULT& outResult) {
    if (!hdr) return false;
    if (hdr->hwndFrom == lvRoute_) {
        const auto& rows = ActiveRouteRows();
        if (hdr->code == LVN_GETDISPINFOW) {
            auto* di = reinterpret_cast<const NMLVDISPINFOW*>(hdr);
            int idx = di->item.iItem;
            if (idx >= 0 && idx < static_cast<int>(rows.size()) && (di->item.mask & LVIF_TEXT)) {
                const auto& r = rows[idx];
                switch (di->item.iSubItem) {
                    case 0: dispBuf_ = Utf8ToWide(r.name); break;
                    case 1: dispBuf_ = FormatBytesW(r.TotalBytes()); break;
                    case 2: dispBuf_ = FormatSharePercentW(r.sharePercent); break;
                    default: dispBuf_.clear(); break;
                }
                wcsncpy_s(di->item.pszText, di->item.cchTextMax, dispBuf_.c_str(), _TRUNCATE);
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == NM_CUSTOMDRAW) {
            outResult = OnRouteCustomDraw(reinterpret_cast<NMLVCUSTOMDRAW*>(const_cast<NMHDR*>(hdr)));
            return true;
        }
        if (hdr->code == NM_DBLCLK) {
            int sel = ListView_GetNextItem(lvRoute_, -1, LVNI_SELECTED);
            if (sel >= 0 && sel < static_cast<int>(rows.size())) {
                if (host_.state->overviewShowHosts) {
                    host_.state->drill.host = rows[sel].name;
                } else {
                    host_.state->drill.outbound = rows[sel].name;
                }
                host_.state->analyticsDim = 0;
                Layout(bounds_);
                RequestDbRefresh();
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == NM_RCLICK) {
            int sel = ListView_GetNextItem(lvRoute_, -1, LVNI_SELECTED);
            if (sel >= 0 && sel < static_cast<int>(rows.size())) {
                POINT pt{};
                GetCursorPos(&pt);
                RowActionTarget t;
                t.primaryName = rows[sel].name;
                if (host_.state->overviewShowHosts) {
                    t.preferredDimension = "host";
                    t.host = rows[sel].name;
                } else {
                    t.preferredDimension = "outbound";
                    t.outbound = rows[sel].name;
                }
                host_.onShowRowContextMenu(t, pt);
            }
            outResult = 0;
            return true;
        }
        return false;
    }
    if (hdr->hwndFrom != lv_) return false;

    if (hdr->code == LVN_GETDISPINFOW) {
        auto* di = reinterpret_cast<const NMLVDISPINFOW*>(hdr);
        int idx = di->item.iItem;
        if (di->item.mask & LVIF_TEXT) {
            if (IsTreeActive()) {
                if (idx >= 0 && idx < static_cast<int>(visibleTreeItems_.size())) {
                    const auto& it = visibleTreeItems_[idx];
                    switch (di->item.iSubItem) {
                        case 0: {
                            if (it.isParent) dispBuf_ = Utf8ToWide(it.process);
                            else {
                                std::string h = it.host.empty() ? it.destIp : it.host;
                                if (it.destPort > 0) h += ":" + std::to_string(it.destPort);
                                dispBuf_ = Utf8ToWide(h);
                            }
                            break;
                        }
                        case 1: dispBuf_ = Utf8ToWide(it.outbound); break;
                        case 2: dispBuf_ = FormatBytesW(it.TotalBytes()); break;
                        case 3: dispBuf_ = FormatSharePercentW(it.sharePercent); break;
                        case 4: dispBuf_ = FormatBytesW(it.downloadBytes); break;
                        case 5: dispBuf_ = FormatBytesW(it.uploadBytes); break;
                        default: dispBuf_.clear(); break;
                    }
                    wcsncpy_s(di->item.pszText, di->item.cchTextMax, dispBuf_.c_str(), _TRUNCATE);
                }
            } else if (idx >= 0 && idx < static_cast<int>(flatRows_.size())) {
                const auto& r = flatRows_[idx];
                int dim = std::clamp(host_.state->analyticsDim, 0, kDimBtnCount - 1);
                switch (di->item.iSubItem) {
                    case 0: dispBuf_ = Utf8ToWide(dim == 6 ? LanDeviceService::FormatClientDisplay(r.name, false) : r.name); break;
                    case 1: dispBuf_ = Utf8ToWide(r.outboundSummary); break;
                    case 2: dispBuf_ = FormatBytesW(r.TotalBytes()); break;
                    case 3: dispBuf_ = FormatSharePercentW(r.sharePercent); break;
                    case 4: dispBuf_ = FormatBytesW(r.downloadBytes); break;
                    case 5: dispBuf_ = FormatBytesW(r.uploadBytes); break;
                    default: dispBuf_.clear(); break;
                }
                wcsncpy_s(di->item.pszText, di->item.cchTextMax, dispBuf_.c_str(), _TRUNCATE);
            }
        }
        outResult = 0;
        return true;
    }

    if (hdr->code == LVN_ITEMCHANGED && !suppressLvNotify_) {
        auto* nm = reinterpret_cast<const NMLISTVIEW*>(hdr);
        if ((nm->uNewState & LVIS_SELECTED) && nm->iItem >= 0) {
            RefreshInspectorForRow(nm->iItem);
        }
        outResult = 0;
        return true;
    }

    if (hdr->code == LVN_GETINFOTIPW) {
        auto* tip = reinterpret_cast<NMLVGETINFOTIPW*>(const_cast<NMHDR*>(hdr));
        int idx = tip->iItem;
        std::string tipText;
        if (IsTreeActive()) {
            if (idx >= 0 && idx < static_cast<int>(visibleTreeItems_.size())) tipText = visibleTreeItems_[idx].outboundTooltip;
        } else if (idx >= 0 && idx < static_cast<int>(flatRows_.size())) {
            tipText = flatRows_[idx].outboundTooltip;
        }
        if (!tipText.empty() && tip->pszText && tip->cchTextMax > 0) {
            std::wstring w = Utf8ToWide(tipText);
            wcsncpy_s(tip->pszText, tip->cchTextMax, w.c_str(), _TRUNCATE);
        }
        outResult = 0;
        return true;
    }

    if (hdr->code == LVN_COLUMNCLICK) {
        auto* lv = reinterpret_cast<const NMLISTVIEW*>(hdr);
        auto& s = host_.state->analyticsSort;
        if (s.column == lv->iSubItem) s.ascending = !s.ascending;
        else {
            s.column = lv->iSubItem;
            s.ascending = (lv->iSubItem <= 1);
        }
        VirtualListView::UpdateSortArrows(lv_, s);
        SortCurrentData();
        if (IsTreeActive()) RebuildVisibleTreeItems();
        SyncListView();
        outResult = 0;
        return true;
    }

    if (hdr->code == NM_CLICK && IsTreeActive()) {
        auto* nm = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
        int idx = nm->iItem;
        if (nm->iSubItem == 0 && idx >= 0 && idx < static_cast<int>(visibleTreeItems_.size())) {
            const auto& it = visibleTreeItems_[idx];
            if (it.isParent && it.childCount > 0 && nm->ptAction.x <= host_.res->S(32)) {
                std::string key = ToLowerAscii(it.process);
                if (host_.state->expandedProcesses.count(key)) host_.state->expandedProcesses.erase(key);
                else host_.state->expandedProcesses.insert(key);
                RebuildVisibleTreeItems();
                SyncListView();
            }
        }
        outResult = 0;
        return true;
    }

    if (hdr->code == NM_DBLCLK) {
        int sel = ListView_GetNextItem(lv_, -1, LVNI_SELECTED);
        if (sel >= 0) DrillDownRow(sel);
        outResult = 0;
        return true;
    }

    if (hdr->code == NM_RCLICK) {
        int sel = ListView_GetNextItem(lv_, -1, LVNI_SELECTED);
        if (sel >= 0) {
            POINT pt{};
            GetCursorPos(&pt);
            host_.onShowRowContextMenu(BuildRowTarget(sel), pt);
        }
        outResult = 0;
        return true;
    }

    if (hdr->code == NM_CUSTOMDRAW) {
        outResult = OnCustomDraw(reinterpret_cast<NMLVCUSTOMDRAW*>(const_cast<NMHDR*>(hdr)));
        return true;
    }
    return false;
}

LRESULT AnalyticsView::OnCustomDraw(NMLVCUSTOMDRAW* cd) {
    const auto& pal = ThemeManager::Colors();
    switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT: return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT;
        case CDDS_POSTPAINT: VirtualListView::FillEmptyAreaPostPaint(lv_, cd); return CDRF_DODEFAULT;
        case CDDS_ITEMPREPAINT: return CDRF_NOTIFYSUBITEMDRAW;
        case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
            int idx = static_cast<int>(cd->nmcd.dwItemSpec);
            bool selected = (ListView_GetItemState(lv_, idx, LVIS_SELECTED) & LVIS_SELECTED) != 0;
            RECT cellRc{};
            VirtualListView::GetSubItemRectFixed(lv_, idx, cd->iSubItem, cellRc);

            if (IsTreeActive()) {
                if (idx < 0 || idx >= static_cast<int>(visibleTreeItems_.size())) return CDRF_DODEFAULT;
                const auto& it = visibleTreeItems_[idx];
                COLORREF bg = selected ? pal.bgRowSelected : (it.isParent ? ((idx % 2 == 1) ? pal.bgRowAlt : pal.bgSurface) : pal.bgChildRow);

                if (cd->iSubItem == 0) {
                    VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                    if (it.isParent) {
                        HICON ico = host_.iconService->LookupOrQueue(it.process);
                        bool expanded = host_.state->expandedProcesses.count(ToLowerAscii(it.process)) > 0;
                        std::wstring label = Utf8ToWide(it.process);
                        if (LanDeviceService::IsRemoteProcessTag(it.process)) {
                            std::string rip = LanDeviceService::ExtractIpFromRemoteProcessTag(it.process);
                            label = Utf8ToWide(LanDeviceService::FormatClientDisplay(rip, false));
                        }
                        if (it.childCount > 0) label += L"  (" + std::to_wstring(it.childCount) + L")";
                        DrawProcessCellWithIconAA(cd->nmcd.hdc, cellRc, ico, label, host_.res->fontMedium, host_.res->dpi, true, expanded, it.childCount > 0);
                    } else {
                        DrawTreeChildGuideAA(cd->nmcd.hdc, cellRc, it.isLastChild, host_.res->dpi);
                        std::string h = it.host.empty() ? it.destIp : it.host;
                        if (it.destPort > 0) h += ":" + std::to_string(it.destPort);
                        HGDIOBJ oldF = SelectObject(cd->nmcd.hdc, host_.res->fontRegular);
                        SetBkMode(cd->nmcd.hdc, TRANSPARENT);
                        SetTextColor(cd->nmcd.hdc, pal.textBody);
                        RECT tr = cellRc;
                        tr.left += host_.res->S(38);
                        tr.right -= host_.res->S(8);
                        DrawTextW(cd->nmcd.hdc, Utf8ToWide(h).c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                        SelectObject(cd->nmcd.hdc, oldF);
                    }
                    VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                    return CDRF_SKIPDEFAULT;
                }
                if (cd->iSubItem == 1) {
                    VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                    RouteBadgeInfo rb = BuildRouteBadge(
                        it.proxyBytes, it.directBytes, it.systemBytes, it.rejectBytes,
                        it.primaryOutbound, it.outbound, pal);
                    DrawRouteBadgeCell(cd->nmcd.hdc, cellRc, rb, host_.res->fontSmall, host_.res->dpi);
                    VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                    return CDRF_SKIPDEFAULT;
                }
                if (cd->iSubItem == 2) {
                    VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                    int64_t maxVal = treeNodes_.empty() ? 1 : std::max<int64_t>(1, treeNodes_[0].TotalBytes());
                    double ratio = static_cast<double>(it.TotalBytes()) / static_cast<double>(maxVal);
                    DrawStackedUsageBarCell(cd->nmcd.hdc, cellRc, ratio,
                        it.proxyBytes, it.directBytes, it.systemBytes, it.rejectBytes,
                        FormatBytesW(it.TotalBytes()), host_.res->fontRegular, host_.res->dpi);
                    VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                    return CDRF_SKIPDEFAULT;
                }
                VirtualListView::ApplySubItemColors(cd, bg, (cd->iSubItem == 3) ? pal.textSecondary : pal.textBody);
                return CDRF_NEWFONT;
            }

            if (idx < 0 || idx >= static_cast<int>(flatRows_.size())) return CDRF_DODEFAULT;
            const auto& r = flatRows_[idx];
            int dim = std::clamp(host_.state->analyticsDim, 0, kDimBtnCount - 1);
            COLORREF bg = selected ? pal.bgRowSelected : ((idx % 2 == 1) ? pal.bgRowAlt : pal.bgSurface);

            if (cd->iSubItem == 0 && (dim == 0 || dim == 6)) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                if (dim == 0) {
                    HICON ico = host_.iconService->LookupOrQueue(r.name);
                    std::wstring label = Utf8ToWide(r.name);
                    if (LanDeviceService::IsRemoteProcessTag(r.name)) {
                        std::string rip = LanDeviceService::ExtractIpFromRemoteProcessTag(r.name);
                        label = Utf8ToWide(LanDeviceService::FormatClientDisplay(rip, false));
                    }
                    DrawProcessCellWithIconAA(cd->nmcd.hdc, cellRc, ico, label, host_.res->fontMedium, host_.res->dpi, false, false, false);
                } else {
                    ClientKind ck = LanDeviceService::ClassifyClient(r.name);
                    COLORREF fg = (ck == ClientKind::Hotspot) ? pal.warnFg : (ck == ClientKind::Lan ? ThemeManager::Accent().base : pal.textPrimary);
                    HGDIOBJ oldF = SelectObject(cd->nmcd.hdc, ck != ClientKind::Local ? host_.res->fontMedium : host_.res->fontRegular);
                    SetBkMode(cd->nmcd.hdc, TRANSPARENT);
                    SetTextColor(cd->nmcd.hdc, fg);
                    RECT tr = cellRc;
                    tr.left += host_.res->S(10);
                    tr.right -= host_.res->S(8);
                    DrawTextW(cd->nmcd.hdc, Utf8ToWide(LanDeviceService::FormatClientDisplay(r.name, false)).c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                    SelectObject(cd->nmcd.hdc, oldF);
                }
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 1) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                RouteBadgeInfo rb = BuildRouteBadge(
                    r.proxyBytes, r.directBytes, r.systemBytes, r.rejectBytes,
                    r.primaryOutbound, r.outboundSummary, pal);
                DrawRouteBadgeCell(cd->nmcd.hdc, cellRc, rb, host_.res->fontSmall, host_.res->dpi);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 2) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                int64_t maxVal = 1;
                for (const auto& row : flatRows_) maxVal = std::max(maxVal, row.TotalBytes());
                double ratio = static_cast<double>(r.TotalBytes()) / static_cast<double>(maxVal);
                DrawStackedUsageBarCell(cd->nmcd.hdc, cellRc, ratio,
                    r.proxyBytes, r.directBytes, r.systemBytes, r.rejectBytes,
                    FormatBytesW(r.TotalBytes()), host_.res->fontRegular, host_.res->dpi);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            VirtualListView::ApplySubItemColors(cd, bg, (cd->iSubItem == 0) ? pal.textPrimary : ((cd->iSubItem == 3) ? pal.textSecondary : pal.textBody));
            return CDRF_NEWFONT;
        }
        default: return CDRF_DODEFAULT;
    }
}

LRESULT AnalyticsView::OnRouteCustomDraw(NMLVCUSTOMDRAW* cd) {
    const auto& pal = ThemeManager::Colors();
    const auto& rows = ActiveRouteRows();
    switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT: return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT;
        case CDDS_POSTPAINT: VirtualListView::FillEmptyAreaPostPaint(lvRoute_, cd); return CDRF_DODEFAULT;
        case CDDS_ITEMPREPAINT: return CDRF_NOTIFYSUBITEMDRAW;
        case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
            int idx = static_cast<int>(cd->nmcd.dwItemSpec);
            if (idx < 0 || idx >= static_cast<int>(rows.size())) return CDRF_DODEFAULT;
            const auto& r = rows[idx];
            bool selected = (ListView_GetItemState(lvRoute_, idx, LVIS_SELECTED) & LVIS_SELECTED) != 0;
            COLORREF bg = selected ? pal.bgRowSelected : ((idx % 2 == 1) ? pal.bgRowAlt : pal.bgSurface);
            RECT cellRc{};
            VirtualListView::GetSubItemRectFixed(lvRoute_, idx, cd->iSubItem, cellRc);

            if (cd->iSubItem == 1) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                int64_t maxVal = rows.empty() ? 1 : std::max<int64_t>(1, rows[0].TotalBytes());
                double ratio = static_cast<double>(r.TotalBytes()) / static_cast<double>(maxVal);
                DrawStackedUsageBarCell(cd->nmcd.hdc, cellRc, ratio,
                    r.proxyBytes, r.directBytes, r.systemBytes, r.rejectBytes,
                    FormatBytesW(r.TotalBytes()), host_.res->fontRegular, host_.res->dpi);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            VirtualListView::ApplySubItemColors(cd, bg, (cd->iSubItem == 0) ? pal.textPrimary : pal.textSecondary);
            return CDRF_NEWFONT;
        }
        default: return CDRF_DODEFAULT;
    }
}

void AnalyticsView::ShowLimitPopupMenu() {
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    const wchar_t* labels[4] = { L"Top 20", L"Top 50", L"Top 100", nullptr };
    std::wstring allLbl = Localization::TW("Overview.Limit.All");
    for (int i = 0; i < 4; ++i) {
        UINT flags = MF_STRING | (host_.state->analyticsLimitIdx == i ? MF_CHECKED : 0);
        AppendMenuW(menu, flags, 500 + i, i < 3 ? labels[i] : allLbl.c_str());
    }
    POINT pt = { rcLimitBtn_.left, rcLimitBtn_.bottom + host_.res->S(4) };
    ClientToScreen(host_.hwnd, &pt);
    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, pt.x, pt.y, 0, host_.hwnd, nullptr);
    DestroyMenu(menu);
    if (cmd >= 500 && cmd <= 503) {
        int nextIdx = static_cast<int>(cmd - 500);
        if (nextIdx != host_.state->analyticsLimitIdx) {
            host_.state->analyticsLimitIdx = nextIdx;
            InvalidateRect(host_.hwnd, &rcLimitBtn_, FALSE);
            RequestDbRefresh();
        }
    }
}

bool AnalyticsView::HandleMouseMove(POINT pt) {
    if (!visible_) return false;
    bool mDirty = false;
    bool iDirty = false;

    int nd = -1;
    for (int i = 0; i < kDimBtnCount; ++i) if (PtIn(rcDimBtns_[i], pt)) { nd = i; break; }
    if (nd != hoveredDim_) { hoveredDim_ = nd; mDirty = true; }

    int nm = -1;
    if (host_.state->analyticsDim == 0) {
        if (PtIn(rcTreeBtn_, pt)) nm = 0;
        else if (PtIn(rcFlatBtn_, pt)) nm = 1;
    }
    if (nm != hoveredMode_) { hoveredMode_ = nm; mDirty = true; }

    bool nl = PtIn(rcLimitBtn_, pt);
    if (nl != hoveredLimit_) { hoveredLimit_ = nl; mDirty = true; }

    bool nc = !host_.state->analyticsSearch.empty() && PtIn(rcSearchClear_, pt);
    if (nc != hoveredSearchClear_) { hoveredSearchClear_ = nc; mDirty = true; }

    int nchip = -1;
    for (size_t i = 0; i < chips_.size(); ++i) if (PtIn(chips_[i].rect, pt)) { nchip = static_cast<int>(i); break; }
    if (nchip != hoveredChip_) { hoveredChip_ = nchip; mDirty = true; }

    int nrt = -1;
    if (PtIn(rcTabOutbound_, pt)) nrt = 0;
    else if (PtIn(rcTabHost_, pt)) nrt = 1;
    bool rDirty = (nrt != hoveredRouteTab_);
    if (rDirty) hoveredRouteTab_ = nrt;

    int nib = -1;
    int niOb = -1;
    int niRel = -1;
    bool niClr = false;
    if (inspector_.valid) {
        for (int i = 0; i < 4; ++i) if (PtIn(rcInspActions_[i], pt)) { nib = i; break; }
        if (PtIn(rcInspScrollArea_, pt)) {
            if (rcInspClearOutbound_.right > rcInspClearOutbound_.left && PtIn(rcInspClearOutbound_, pt)) {
                niClr = true;
            }
            for (const auto& h : inspOutboundHits_) {
                if (PtIn(h.rect, pt)) { niOb = h.index; break; }
            }
            for (const auto& h : inspRelatedHits_) {
                if (PtIn(h.rect, pt)) { niRel = h.index; break; }
            }
        }
    }
    if (nib != hoveredInspBtn_ || niOb != hoveredInspOutbound_ || niRel != hoveredInspRelated_ || niClr != hoveredInspClearOb_) {
        hoveredInspBtn_ = nib;
        hoveredInspOutbound_ = niOb;
        hoveredInspRelated_ = niRel;
        hoveredInspClearOb_ = niClr;
        iDirty = true;
    }

    if (mDirty) InvalidateRect(host_.hwnd, &rcMasterCard_, FALSE);
    if (rDirty) InvalidateRect(host_.hwnd, &rcRouteCard_, FALSE);
    if (iDirty) InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
    return mDirty || rDirty || iDirty;
}

void AnalyticsView::HandleMouseLeave() {
    bool dirty = (hoveredDim_ != -1 || hoveredMode_ != -1 || hoveredLimit_ || hoveredSearchClear_ ||
                  hoveredChip_ != -1 || hoveredRouteTab_ != -1 || hoveredInspBtn_ != -1 ||
                  hoveredInspOutbound_ != -1 || hoveredInspRelated_ != -1 || hoveredInspClearOb_);
    hoveredDim_ = -1;
    hoveredMode_ = -1;
    hoveredLimit_ = false;
    hoveredSearchClear_ = false;
    hoveredChip_ = -1;
    hoveredRouteTab_ = -1;
    hoveredInspBtn_ = -1;
    hoveredInspOutbound_ = -1;
    hoveredInspRelated_ = -1;
    hoveredInspClearOb_ = false;
    if (dirty && visible_) InvalidateRect(host_.hwnd, &bounds_, FALSE);
}

bool AnalyticsView::HandleMouseWheel(POINT clientPt, int wheelDelta) {
    if (!visible_ || !inspector_.valid) return false;
    if (!PtIn(rcInspectorCard_, clientPt)) return false;

    int vpH = std::max(0, static_cast<int>(rcInspScrollArea_.bottom - rcInspScrollArea_.top));
    if (inspContentH_ <= vpH) return true;

    int step = host_.res->S(46);
    int lines = -wheelDelta / WHEEL_DELTA;
    if (lines == 0) lines = (wheelDelta > 0) ? -1 : 1;
    int nextY = std::clamp(inspScrollY_ + lines * step, 0, std::max(0, inspContentH_ - vpH));
    if (nextY != inspScrollY_) {
        inspScrollY_ = nextY;
        InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
    }
    return true;
}

bool AnalyticsView::HandleLButtonDown(POINT pt) {
    if (!visible_) return false;

    for (int i = 0; i < kDimBtnCount; ++i) {
        if (PtIn(rcDimBtns_[i], pt)) {
            int dimId = kDimBtnOrder[i];
            if (host_.state->analyticsDim != dimId) {
                host_.state->analyticsDim = dimId;
                Layout(bounds_);
                RequestDbRefresh();
            }
            return true;
        }
    }

    if (host_.state->analyticsDim == 0) {
        if (PtIn(rcTreeBtn_, pt) && !host_.state->analyticsTreeMode) {
            host_.state->analyticsTreeMode = true;
            RequestDbRefresh();
            InvalidateRect(host_.hwnd, &rcMasterCard_, FALSE);
            return true;
        }
        if (PtIn(rcFlatBtn_, pt) && host_.state->analyticsTreeMode) {
            host_.state->analyticsTreeMode = false;
            RequestDbRefresh();
            InvalidateRect(host_.hwnd, &rcMasterCard_, FALSE);
            return true;
        }
    }

    if (PtIn(rcLimitBtn_, pt)) { ShowLimitPopupMenu(); return true; }

    if (!host_.state->analyticsSearch.empty() && PtIn(rcSearchClear_, pt)) {
        host_.state->analyticsSearch.clear();
        suppressSearchChange_ = true;
        if (editSearch_) SetWindowTextW(editSearch_, L"");
        suppressSearchChange_ = false;
        Layout(bounds_);
        RequestDbRefresh();
        return true;
    }

    for (const auto& c : chips_) {
        if (PtIn(c.rect, pt)) {
            if (c.field == "clearAll") { host_.state->drill.Clear(); host_.onClearExactTime(); }
            else if (c.field == "time") host_.onClearExactTime();
            else if (c.field == "process") host_.state->drill.process.reset();
            else if (c.field == "host") host_.state->drill.host.reset();
            else if (c.field == "destIp") host_.state->drill.destIp.reset();
            else if (c.field == "port") { host_.state->drill.destPort.reset(); host_.state->drill.protocol.reset(); }
            else if (c.field == "rule") host_.state->drill.rule.reset();
            else if (c.field == "outbound") host_.state->drill.outbound.reset();
            else if (c.field == "sourceIp") host_.state->drill.sourceIp.reset();
            else if (c.field == "inboundPort") host_.state->drill.inboundPort.reset();
            Layout(bounds_);
            RequestDbRefresh();
            return true;
        }
    }

    if (PtIn(rcTabOutbound_, pt)) {
        if (host_.state->overviewShowHosts) {
            host_.state->overviewShowHosts = false;
            ApplyThemeAndLanguage();
            SyncRouteList();
            InvalidateRect(host_.hwnd, &rcRouteCard_, FALSE);
        }
        return true;
    }
    if (PtIn(rcTabHost_, pt)) {
        if (!host_.state->overviewShowHosts) {
            host_.state->overviewShowHosts = true;
            ApplyThemeAndLanguage();
            SyncRouteList();
            InvalidateRect(host_.hwnd, &rcRouteCard_, FALSE);
        }
        return true;
    }

    if (inspector_.valid) {
        if (PtIn(rcInspScrollArea_, pt)) {
            if (rcInspClearOutbound_.right > rcInspClearOutbound_.left && PtIn(rcInspClearOutbound_, pt)) {
                inspector_.selectedOutboundFilter.clear();
                FetchInspectorRelatedAsync();
                InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
                return true;
            }
            for (const auto& h : inspOutboundHits_) {
                if (PtIn(h.rect, pt) && h.index >= 0 && h.index < static_cast<int>(inspector_.outboundRows.size())) {
                    const std::string& obName = inspector_.outboundRows[h.index].name;
                    if (EqualsIgnoreCase(inspector_.selectedOutboundFilter, obName)) {
                        inspector_.selectedOutboundFilter.clear();
                    } else {
                        inspector_.selectedOutboundFilter = obName;
                    }
                    FetchInspectorRelatedAsync();
                    InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
                    return true;
                }
            }
        }

        if (PtIn(rcInspActions_[0], pt) && selectedRowIdx_ >= 0) {
            if (IsTreeActive() && selectedRowIdx_ < static_cast<int>(visibleTreeItems_.size()) && visibleTreeItems_[selectedRowIdx_].isParent) {
                DrillFilter df = host_.state->drill;
                df.process = visibleTreeItems_[selectedRowIdx_].process;
                host_.onDrillIntoAnalytics(1, df);
            } else {
                DrillDownRow(selectedRowIdx_);
            }
            return true;
        }
        if (PtIn(rcInspActions_[1], pt) && host_.onOpenRuleBuilder) {
            host_.onOpenRuleBuilder(inspector_.target);
            return true;
        }
        if (PtIn(rcInspActions_[2], pt) && host_.onAddToWatchlist) {
            host_.onAddToWatchlist(inspector_.target);
            return true;
        }
        if (PtIn(rcInspActions_[3], pt) && !inspector_.target.process.empty() &&
            ProxyRuleGenerator::IsUsableValue(inspector_.target.process) &&
            !LanDeviceService::IsRemoteProcessTag(inspector_.target.process) &&
            host_.onOpenProcessFolder) {
            host_.onOpenProcessFolder(inspector_.target.process);
            return true;
        }
    }

    return false;
}

bool AnalyticsView::HandleLButtonDblClk(POINT pt) {
    if (!visible_ || !inspector_.valid) return false;
    if (!PtIn(rcInspScrollArea_, pt)) return false;
    for (const auto& h : inspRelatedHits_) {
        if (PtIn(h.rect, pt)) {
            DrillDownRelatedItem(h.index);
            return true;
        }
    }
    return false;
}

bool AnalyticsView::HandleRButtonDown(POINT pt) {
    if (!visible_ || !inspector_.valid) return false;
    if (!PtIn(rcInspScrollArea_, pt)) return false;
    for (const auto& h : inspRelatedHits_) {
        if (PtIn(h.rect, pt)) {
            POINT screenPt = pt;
            ClientToScreen(host_.hwnd, &screenPt);
            host_.onShowRowContextMenu(BuildRelatedRowTarget(h.index), screenPt);
            return true;
        }
    }
    return false;
}

bool AnalyticsView::HandleSetCursor(POINT clientPt) {
    if (!visible_) return false;
    for (int i = 0; i < kDimBtnCount; ++i) if (PtIn(rcDimBtns_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (host_.state->analyticsDim == 0 && (PtIn(rcTreeBtn_, clientPt) || PtIn(rcFlatBtn_, clientPt))) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (PtIn(rcLimitBtn_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (!host_.state->analyticsSearch.empty() && PtIn(rcSearchClear_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    for (const auto& c : chips_) if (PtIn(c.rect, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (PtIn(rcTabOutbound_, clientPt) || PtIn(rcTabHost_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (inspector_.valid) {
        if (PtIn(rcInspScrollArea_, clientPt)) {
            if (rcInspClearOutbound_.right > rcInspClearOutbound_.left && PtIn(rcInspClearOutbound_, clientPt)) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return true;
            }
            for (const auto& h : inspOutboundHits_) {
                if (PtIn(h.rect, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
            }
            for (const auto& h : inspRelatedHits_) {
                if (PtIn(h.rect, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
            }
        }
        bool canFolder = !inspector_.target.process.empty() && ProxyRuleGenerator::IsUsableValue(inspector_.target.process) &&
                         !LanDeviceService::IsRemoteProcessTag(inspector_.target.process);
        for (int i = 0; i < 4; ++i) {
            if ((i != 3 || canFolder) && PtIn(rcInspActions_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        }
    }
    return false;
}

} // namespace tl
