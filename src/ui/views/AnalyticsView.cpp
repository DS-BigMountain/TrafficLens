#include "AnalyticsView.h"
#include "../../services/Localization.h"
#include "../../services/ProcessPathService.h"
#include "../../services/ProxyRuleGenerator.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include <algorithm>
#include <commctrl.h>

namespace tl {

namespace {

bool PtIn(const RECT& r, POINT p) {
    return PtInRect(&r, p) != FALSE;
}

const char* kDimLocKeys[6] = {
    "Audit.Dim.Process",
    "Audit.Dim.Host",
    "Audit.Dim.Ip",
    "Audit.Dim.Port",
    "Audit.Dim.Rule",
    "Audit.Dim.Outbound"
};

const char* kDimApiKeys[6] = {
    "process",
    "host",
    "dest_ip",
    "dest_port",
    "rule",
    "outbound"
};

} // namespace

AnalyticsView::AnalyticsView(ViewHost& host) : host_(host) {}

AnalyticsView::~AnalyticsView() {
    SaveColumnWidths();
}

void AnalyticsView::SaveColumnWidths() const {
    if (lv_ && host_.onSaveColumnWidths) host_.onSaveColumnWidths("analytics_v2", lv_);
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
    int dim = std::clamp(host_.state->analyticsDim, 0, 5);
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

    // 精简 5 列比例铺满 Master 卡片（完整出站分布改由右侧取证检视面板无截断展示）
    VirtualListView::SetColumns(lv_, {
        { Localization::TW("Col.Process"), res.S(228), LVCFMT_LEFT },
        { Localization::TW("Col.TrafficUsage"), res.S(190), LVCFMT_LEFT },
        { Localization::TW("Col.Share"), res.S(64), LVCFMT_RIGHT },
        { Localization::TW("Col.Download"), res.S(96), LVCFMT_RIGHT },
        { Localization::TW("Col.Upload"), res.S(96), LVCFMT_RIGHT }
    });
    if (host_.onApplySavedColumnWidths) host_.onApplySavedColumnWidths("analytics_v2", lv_);
    if (host_.state->analyticsSort.column > 4 || host_.state->analyticsSort.column < 0) {
        host_.state->analyticsSort = { 1, false };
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
    int dim = std::clamp(host_.state->analyticsDim, 0, 5);
    std::wstring col0 = Localization::TW(kDimLocKeys[dim]);
    if (IsTreeActive()) {
        col0 = Localization::TW("Col.Process") + L" / " + Localization::TW("Col.Host");
    }
    VirtualListView::UpdateColumnHeaders(lv_, {
        col0,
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
    int inspW = std::clamp<int>(W * 31 / 100, res.S(308), res.S(430));
    rcMasterCard_ = { rc.left, rc.top, rc.right - inspW - gap, rc.bottom };

    // 右侧双卡布局：上卡「去向与策略分布」（出站策略 / 目标域名）| 下卡「取证检视」
    int routeH = std::clamp<int>((H - gap) * 37 / 100, res.S(200), res.S(320));
    rcRouteCard_     = { rcMasterCard_.right + gap, rc.top, rc.right, rc.top + routeH };
    rcInspectorCard_ = { rcMasterCard_.right + gap, rcRouteCard_.bottom + gap, rc.right, rc.bottom };

    int routeHdrH = res.S(38);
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

    // Master 工具行第一排：6 维度分段槽 + TopN + Tree/Flat
    int dockPad = res.S(3);
    int x = rcMasterCard_.left + pad + dockPad;
    int dockLeft = rcMasterCard_.left + pad;
    HDC hdc = GetDC(host_.hwnd);
    HGDIOBJ oldF = hdc ? SelectObject(hdc, res.fontSmall) : nullptr;
    for (int i = 0; i < 6; ++i) {
        std::wstring lbl = Localization::TW(kDimLocKeys[i]);
        SIZE sz{ res.S(46), res.S(16) };
        if (hdc) GetTextExtentPoint32W(hdc, lbl.c_str(), static_cast<int>(lbl.size()), &sz);
        int bw = std::max<int>(res.S(44), static_cast<int>(sz.cx) + res.S(14));
        rcDimBtns_[i] = { x, topY + dockPad, x + bw, topY + ctlH - dockPad };
        x += bw + res.S(2);
    }
    rcDimDock_ = { dockLeft, topY, x + dockPad - res.S(2), topY + ctlH };

    int nextX = rcDimDock_.right + res.S(8);
    if (host_.state->analyticsDim == 0) {
        int mw = res.S(64);
        rcTreeBtn_ = { nextX, topY, nextX + mw, topY + ctlH };
        rcFlatBtn_ = { rcTreeBtn_.right + res.S(2), topY, rcTreeBtn_.right + res.S(2) + mw, topY + ctlH };
        nextX = rcFlatBtn_.right + res.S(8);
    } else {
        rcTreeBtn_ = {};
        rcFlatBtn_ = {};
    }

    int limitW = res.S(70);
    rcLimitBtn_ = { nextX, topY, nextX + limitW, topY + ctlH };

    // 若剩余宽度足够则与第一排同行，否则折行保证永不挤压搜索框
    int searchAvail = rcMasterCard_.right - pad - (rcLimitBtn_.right + res.S(8));
    int listTop = topY + ctlH + res.S(10);
    if (searchAvail >= res.S(155)) {
        rcSearchBox_ = { rcLimitBtn_.right + res.S(8), topY, rcMasterCard_.right - pad, topY + ctlH };
    } else {
        int sY = topY + ctlH + res.S(8);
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
            { 0.34, res.S(180), 0 },
            { 0.30, res.S(172), 0 },
            { 0.09, res.S(58),  res.S(82) },
            { 0.14, res.S(84),  res.S(128) },
            { 0.13, res.S(80),  res.S(124) }
        }, lvW, res.dpi);
    }

    // 右侧取证检视面板底部 2×2 快捷操作按钮布局
    int iPad = res.S(14);
    int bGap = res.S(8);
    int bH = res.S(30);
    int bW = ((rcInspectorCard_.right - rcInspectorCard_.left) - iPad * 2 - bGap) / 2;
    int row2Y = rcInspectorCard_.bottom - iPad - bH;
    int row1Y = row2Y - bGap - bH;
    int bx0 = rcInspectorCard_.left + iPad;
    int bx1 = bx0 + bW + bGap;
    rcInspActions_[0] = { bx0, row1Y, bx0 + bW, row1Y + bH };
    rcInspActions_[1] = { bx1, row1Y, rcInspectorCard_.right - iPad, row1Y + bH };
    rcInspActions_[2] = { bx0, row2Y, bx0 + bW, row2Y + bH };
    rcInspActions_[3] = { bx1, row2Y, rcInspectorCard_.right - iPad, row2Y + bH };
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
    if (d.process)  addChip("process",  Localization::TW("Audit.Dim.Process")  + L": " + Utf8ToWide(*d.process)  + L"  ×");
    if (d.host)     addChip("host",     Localization::TW("Audit.Dim.Host")     + L": " + Utf8ToWide(*d.host)     + L"  ×");
    if (d.destIp)   addChip("destIp",   Localization::TW("Audit.Dim.Ip")       + L": " + Utf8ToWide(*d.destIp)   + L"  ×");
    if (d.destPort) addChip("port",     Localization::TW("Audit.Dim.Port")     + L": " + std::to_wstring(*d.destPort) + L"  ×");
    if (d.rule)     addChip("rule",     Localization::TW("Audit.Dim.Rule")     + L": " + Utf8ToWide(*d.rule)     + L"  ×");
    if (d.outbound) addChip("outbound", Localization::TW("Audit.Dim.Outbound") + L": " + Utf8ToWide(*d.outbound) + L"  ×");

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
        if (visible_) InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
        return;
    }

    InspectorData data;
    data.valid = true;
    data.target = BuildRowTarget(rowIdx);

    DrillFilter relDrill = host_.state->drill;
    std::string relDim = "host";

    if (IsTreeActive()) {
        const auto& it = visibleTreeItems_[rowIdx];
        data.totalBytes = it.TotalBytes();
        data.downloadBytes = it.downloadBytes;
        data.uploadBytes = it.uploadBytes;
        data.sharePercent = it.sharePercent;
        data.outboundText = Utf8ToWide(!it.outboundTooltip.empty() ? it.outboundTooltip : it.outbound);
        data.iconProcess = it.process;
        if (it.isParent) {
            data.key = "P|" + ToLowerAscii(it.process);
            data.title = Utf8ToWide(it.process);
            std::wstring exePath = ProcessPathService::ResolveProcessPath(it.process);
            data.subtitle = !exePath.empty() ? exePath : Localization::F1W("Overview.HostCount", std::to_wstring(it.childCount));
            relDrill.process = it.process;
            relDim = "host";
            data.relatedTitle = Localization::TW("Inspector.RelatedHosts");
        } else {
            std::string h = it.host.empty() ? it.destIp : it.host;
            data.key = "C|" + ToLowerAscii(it.process) + "|" + h;
            data.title = Utf8ToWide(h);
            data.subtitle = Utf8ToWide(it.process);
            relDrill.process = it.process;
            if (!it.host.empty()) relDrill.host = it.host;
            else relDrill.destIp = it.destIp;
            relDim = "outbound";
            data.relatedTitle = Localization::TW("Inspector.Outbounds");
        }
    } else {
        const auto& r = flatRows_[rowIdx];
        int dim = std::clamp(host_.state->analyticsDim, 0, 5);
        data.key = "F|" + std::to_string(dim) + "|" + ToLowerAscii(r.name);
        data.title = Utf8ToWide(r.name);
        data.totalBytes = r.TotalBytes();
        data.downloadBytes = r.downloadBytes;
        data.uploadBytes = r.uploadBytes;
        data.sharePercent = r.sharePercent;
        data.outboundText = Utf8ToWide(!r.outboundTooltip.empty() ? r.outboundTooltip : r.outboundSummary);

        if (dim == 0) {
            data.iconProcess = r.name;
            std::wstring exePath = ProcessPathService::ResolveProcessPath(r.name);
            data.subtitle = exePath.empty() ? Localization::TW("Audit.Dim.Process") : exePath;
            relDrill.process = r.name;
            relDim = "host";
            data.relatedTitle = Localization::TW("Inspector.RelatedHosts");
        } else if (dim == 1) {
            std::string root = ProxyRuleGenerator::ExtractRootDomain(r.name);
            data.subtitle = (!root.empty() && root != r.name) ? (Localization::TW("RuleDlg.ChipRoot") + L": " + Utf8ToWide(root)) : Localization::TW("Audit.Dim.Host");
            relDrill.host = r.name;
            relDim = "process";
            data.relatedTitle = Localization::TW("Inspector.RelatedProcs");
        } else if (dim == 2) {
            data.subtitle = Localization::TW("Audit.Dim.Ip");
            relDrill.destIp = r.name;
            relDim = "process";
            data.relatedTitle = Localization::TW("Inspector.RelatedProcs");
        } else if (dim == 3) {
            data.subtitle = Localization::TW("Audit.Dim.Port");
            auto pos = r.name.find(':');
            if (pos != std::string::npos) {
                relDrill.protocol = r.name.substr(0, pos);
                try { relDrill.destPort = std::stoi(r.name.substr(pos + 1)); } catch (...) {}
            } else {
                try { relDrill.destPort = std::stoi(r.name); } catch (...) {}
            }
            relDim = "process";
            data.relatedTitle = Localization::TW("Inspector.RelatedProcs");
        } else if (dim == 4) {
            data.subtitle = Localization::TW("Audit.Dim.Rule");
            relDrill.rule = r.name;
            relDim = "host";
            data.relatedTitle = Localization::TW("Inspector.RelatedHosts");
        } else {
            data.subtitle = Localization::TW("Audit.Dim.Outbound");
            relDrill.outbound = r.name;
            relDim = "process";
            data.relatedTitle = Localization::TW("Inspector.RelatedProcs");
        }
    }

    // 先保留旧关联数据避免闪烁，同时异步拉取 Top 5 关联实体
    if (inspector_.key == data.key) {
        data.relatedRows = inspector_.relatedRows;
    }
    inspector_ = data;
    if (visible_) InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);

    auto spec = host_.state->BuildTimeRangeSpec();
    auto [startEp, endEp] = ResolveTimeRangeEpochs(spec);
    std::string scope = host_.state->scope;
    std::string expectKey = data.key;
    auto token = host_.lifecycleToken;

    host_.runner->Post(TaskLane::Query, [this, relDim, startEp, endEp, scope, relDrill, expectKey, token]() {
        if (!token || !token->IsAlive()) return;
        auto rows = host_.coordinator->QueryTopByDimensionMerged(relDim, startEp, endEp, scope, {}, relDrill, 5);
        host_.postToUi([this, expectKey, rows = std::move(rows)]() mutable {
            if (inspector_.key != expectKey) return;
            inspector_.relatedRows = std::move(rows);
            if (visible_) InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
        });
    });
}

void AnalyticsView::SortCurrentData() {
    const auto& s = host_.state->analyticsSort;
    int col = (s.column < 0 || s.column > 4) ? 1 : s.column;
    bool asc = s.ascending;

    if (IsTreeActive()) {
        std::sort(treeNodes_.begin(), treeNodes_.end(), [col, asc](const ProcessTreeNode& a, const ProcessTreeNode& b) {
            int cmp = 0;
            switch (col) {
                case 0: cmp = _stricmp(a.process.c_str(), b.process.c_str()); break;
                case 1: cmp = (a.TotalBytes() < b.TotalBytes()) ? -1 : (a.TotalBytes() > b.TotalBytes() ? 1 : 0); break;
                case 2: cmp = (a.sharePercent < b.sharePercent) ? -1 : (a.sharePercent > b.sharePercent ? 1 : 0); break;
                case 3: cmp = (a.downloadBytes < b.downloadBytes) ? -1 : (a.downloadBytes > b.downloadBytes ? 1 : 0); break;
                case 4: cmp = (a.uploadBytes < b.uploadBytes) ? -1 : (a.uploadBytes > b.uploadBytes ? 1 : 0); break;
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
                case 1: cmp = (a.TotalBytes() < b.TotalBytes()) ? -1 : (a.TotalBytes() > b.TotalBytes() ? 1 : 0); break;
                case 2: cmp = (a.sharePercent < b.sharePercent) ? -1 : (a.sharePercent > b.sharePercent ? 1 : 0); break;
                case 3: cmp = (a.downloadBytes < b.downloadBytes) ? -1 : (a.downloadBytes > b.downloadBytes ? 1 : 0); break;
                case 4: cmp = (a.uploadBytes < b.uploadBytes) ? -1 : (a.uploadBytes > b.uploadBytes ? 1 : 0); break;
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
        parent.uploadBytes = node.uploadBytes;
        parent.downloadBytes = node.downloadBytes;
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
                child.uploadBytes = c.uploadBytes;
                child.downloadBytes = c.downloadBytes;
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
            else newKeys.push_back("C|" + ToLowerAscii(it.process) + "|" + ToLowerAscii(it.host) + "|" + it.destIp + ":" + std::to_string(it.destPort));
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

    // 1. 6 维度分段槽
    DrawRoundRectAA(g, rcDimDock_, res.Sf(5.0f), ToGpColor(pal.bgDockTrack), ToGpColor(pal.borderSubtle), 1.0f);
    HGDIOBJ oldF = SelectObject(hdc, res.fontSmall);
    for (int i = 0; i < 6; ++i) {
        bool active = (host_.state->analyticsDim == i);
        bool hov = (hoveredDim_ == i);
        if (active) DrawRoundRectAA(g, rcDimBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgSurface), ToGpColor(pal.borderSubtle), 1.0f);
        else if (hov) DrawRoundRectAA(g, rcDimBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, active ? acc.base : pal.textSecondary);
        RECT tr = rcDimBtns_[i];
        DrawTextW(hdc, Localization::TW(kDimLocKeys[i]).c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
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
    int hdrH = res.S(38);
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
    DrawElevatedCard(g, rcInspectorCard_, res.Sf(6.0f));
    SetBkMode(hdc, TRANSPARENT);

    int pad = res.S(14);
    int x = rcInspectorCard_.left + pad;
    int r = rcInspectorCard_.right - pad;
    int y = rcInspectorCard_.top + res.S(12);

    HGDIOBJ oldF = SelectObject(hdc, res.fontBadge);
    SetTextColor(hdc, pal.textMuted);
    RECT tagRc = { x, y, r, y + res.S(16) };
    DrawTextW(hdc, Localization::TW("Inspector.Title").c_str(), -1, &tagRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    y += res.S(22);

    if (!inspector_.valid) {
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textSecondary);
        RECT emp = { x, y + res.S(20), r, rcInspectorCard_.bottom - pad };
        DrawTextW(hdc, Localization::TW("Inspector.Empty").c_str(), -1, &emp, DT_LEFT | DT_WORDBREAK);
        SelectObject(hdc, oldF);
        return;
    }

    // 1. 实体标题 + 图标 + 副标题（路径/根域名）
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
    RECT titleRc = { titleX, y, r, y + res.S(24) };
    DrawTextW(hdc, inspector_.title.c_str(), -1, &titleRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    y += res.S(24);

    if (!inspector_.subtitle.empty()) {
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textMuted);
        RECT subRc = { x, y, r, y + res.S(18) };
        DrawTextW(hdc, inspector_.subtitle.c_str(), -1, &subRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS | DT_NOPREFIX);
        y += res.S(22);
    } else {
        y += res.S(8);
    }

    Gdiplus::Pen sepPen(ToGpColor(pal.hairline), 1.0f);
    g.DrawLine(&sepPen, static_cast<float>(x), static_cast<float>(y), static_cast<float>(r), static_cast<float>(y));
    y += res.S(12);

    // 2. 总流量与上下行结构比例条
    SelectObject(hdc, res.fontKpiSm);
    SetTextColor(hdc, pal.textPrimary);
    RECT totRc = { x, y, r - res.S(58), y + res.S(28) };
    DrawTextW(hdc, FormatBytesW(inspector_.totalBytes).c_str(), -1, &totRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    SelectObject(hdc, res.fontMedium);
    SetTextColor(hdc, pal.textSecondary);
    RECT shRc = { r - res.S(58), y, r, y + res.S(28) };
    DrawTextW(hdc, FormatSharePercentW(inspector_.sharePercent).c_str(), -1, &shRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    y += res.S(32);

    int barW = r - x;
    int barH = res.S(6);
    double dnRatio = inspector_.totalBytes > 0 ? static_cast<double>(inspector_.downloadBytes) / static_cast<double>(inspector_.totalBytes) : 0.0;
    int dnW = static_cast<int>(std::round(barW * std::clamp(dnRatio, 0.0, 1.0)));
    RECT trackRc = { x, y, r, y + barH };
    DrawRoundRectAA(g, trackRc, res.Sf(3.0f), ToGpColor(pal.seriesDirect), Gdiplus::Color(0, 0, 0, 0), 0.0f);
    if (dnW > 0) {
        RECT dnRc = { x, y, std::min<int>(r, x + dnW), y + barH };
        DrawRoundRectAA(g, dnRc, res.Sf(3.0f), ToGpColor(pal.seriesProxy), Gdiplus::Color(0, 0, 0, 0), 0.0f);
    }
    y += barH + res.S(8);

    SelectObject(hdc, res.fontSmall);
    SetTextColor(hdc, pal.seriesProxy);
    RECT dr = { x, y, x + barW / 2, y + res.S(18) };
    DrawTextW(hdc, (L"↓ " + FormatBytesW(inspector_.downloadBytes)).c_str(), -1, &dr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    SetTextColor(hdc, pal.seriesDirect);
    RECT ur = { x + barW / 2, y, r, y + res.S(18) };
    DrawTextW(hdc, (L"↑ " + FormatBytesW(inspector_.uploadBytes)).c_str(), -1, &ur, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    y += res.S(26);

    // 3. 完整出站策略分布
    if (!inspector_.outboundText.empty()) {
        g.DrawLine(&sepPen, static_cast<float>(x), static_cast<float>(y), static_cast<float>(r), static_cast<float>(y));
        y += res.S(10);
        SelectObject(hdc, res.fontBadge);
        SetTextColor(hdc, pal.textMuted);
        RECT ol = { x, y, r, y + res.S(16) };
        DrawTextW(hdc, Localization::TW("Inspector.Outbounds").c_str(), -1, &ol, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        y += res.S(18);
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textBody);
        RECT ot = { x, y, r, y + res.S(56) };
        DrawTextW(hdc, inspector_.outboundText.c_str(), -1, &ot, DT_LEFT | DT_WORDBREAK | DT_END_ELLIPSIS | DT_NOPREFIX);
        y += res.S(60);
    }

    // 4. Top 5 关联实体明细
    int actionTop = rcInspActions_[0].top - res.S(12);
    if (!inspector_.relatedRows.empty() && y + res.S(50) < actionTop) {
        g.DrawLine(&sepPen, static_cast<float>(x), static_cast<float>(y), static_cast<float>(r), static_cast<float>(y));
        y += res.S(10);
        SelectObject(hdc, res.fontBadge);
        SetTextColor(hdc, pal.textMuted);
        RECT rl = { x, y, r, y + res.S(16) };
        DrawTextW(hdc, inspector_.relatedTitle.c_str(), -1, &rl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        y += res.S(22);

        int64_t maxRel = std::max<int64_t>(1, inspector_.relatedRows[0].TotalBytes());
        for (const auto& row : inspector_.relatedRows) {
            if (y + res.S(34) > actionTop) break;
            SelectObject(hdc, res.fontSmall);
            SetTextColor(hdc, pal.textPrimary);
            RECT nr = { x, y, r - res.S(68), y + res.S(18) };
            DrawTextW(hdc, Utf8ToWide(row.name).c_str(), -1, &nr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            SetTextColor(hdc, pal.textSecondary);
            RECT vr = { r - res.S(68), y, r, y + res.S(18) };
            DrawTextW(hdc, FormatBytesW(row.TotalBytes()).c_str(), -1, &vr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

            int rw = static_cast<int>(std::round(barW * (static_cast<double>(row.TotalBytes()) / static_cast<double>(maxRel))));
            RECT rTrack = { x, y + res.S(21), r, y + res.S(25) };
            DrawRoundRectAA(g, rTrack, res.Sf(1.5f), ToGpColor(pal.bgDockTrack), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            if (rw > 0) {
                RECT rFill = { x, y + res.S(21), std::min<int>(r, x + std::max<int>(res.S(4), rw)), y + res.S(25) };
                DrawRoundRectAA(g, rFill, res.Sf(1.5f), ToGpColor(pal.inkMedium), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            }
            y += res.S(32);
        }
    }

    // 5. 底部 2×2 快捷取证动作按钮
    const char* btnKeys[4] = { "Inspector.BtnDrill", "Inspector.BtnRule", "Inspector.BtnWatch", "Inspector.BtnFolder" };
    const VectorIconId btnIcons[4] = { VectorIconId::Filter, VectorIconId::Edit, VectorIconId::Watchlist, VectorIconId::Folder };
    bool canFolder = !inspector_.target.process.empty() && ProxyRuleGenerator::IsUsableValue(inspector_.target.process);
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
    int dim = std::clamp(host_.state->analyticsDim, 0, 5);
    DrillFilter df = host_.state->drill;
    int nextDim = 1;
    switch (dim) {
        case 0: df.process = r.name; nextDim = 1; break;
        case 1: df.host = r.name; nextDim = 0; break;
        case 2: df.destIp = r.name; nextDim = 0; break;
        case 3: {
            auto pos = r.name.find(':');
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
        default: break;
    }
    host_.state->drill = df;
    host_.state->analyticsDim = nextDim;
    Layout(bounds_);
    RequestDbRefresh();
}

RowActionTarget AnalyticsView::BuildRowTarget(int rowIdx) const {
    RowActionTarget t;
    if (IsTreeActive()) {
        if (rowIdx < 0 || rowIdx >= static_cast<int>(visibleTreeItems_.size())) return t;
        const auto& it = visibleTreeItems_[rowIdx];
        t.process = it.process;
        if (it.isParent) {
            t.preferredDimension = "process";
            t.primaryName = it.process;
            t.outbound = it.outbound;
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
    int dim = std::clamp(host_.state->analyticsDim, 0, 5);
    t.preferredDimension = kDimApiKeys[dim];
    t.primaryName = r.name;
    if (host_.state->drill.process) t.process = *host_.state->drill.process;
    if (host_.state->drill.host) t.host = *host_.state->drill.host;
    if (host_.state->drill.destIp) t.destIp = *host_.state->drill.destIp;
    if (host_.state->drill.destPort) t.destPort = *host_.state->drill.destPort;
    if (host_.state->drill.rule) t.rule = *host_.state->drill.rule;
    if (host_.state->drill.outbound) t.outbound = *host_.state->drill.outbound;

    switch (dim) {
        case 0: t.process = r.name; break;
        case 1: t.host = r.name; break;
        case 2: t.destIp = r.name; break;
        case 3: {
            auto pos = r.name.find(':');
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
                        case 1: dispBuf_ = FormatBytesW(it.TotalBytes()); break;
                        case 2: dispBuf_ = FormatSharePercentW(it.sharePercent); break;
                        case 3: dispBuf_ = FormatBytesW(it.downloadBytes); break;
                        case 4: dispBuf_ = FormatBytesW(it.uploadBytes); break;
                        default: dispBuf_.clear(); break;
                    }
                    wcsncpy_s(di->item.pszText, di->item.cchTextMax, dispBuf_.c_str(), _TRUNCATE);
                }
            } else if (idx >= 0 && idx < static_cast<int>(flatRows_.size())) {
                const auto& r = flatRows_[idx];
                switch (di->item.iSubItem) {
                    case 0: dispBuf_ = Utf8ToWide(r.name); break;
                    case 1: dispBuf_ = FormatBytesW(r.TotalBytes()); break;
                    case 2: dispBuf_ = FormatSharePercentW(r.sharePercent); break;
                    case 3: dispBuf_ = FormatBytesW(r.downloadBytes); break;
                    case 4: dispBuf_ = FormatBytesW(r.uploadBytes); break;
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
            s.ascending = (lv->iSubItem == 0);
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
                    int64_t maxVal = treeNodes_.empty() ? 1 : std::max<int64_t>(1, treeNodes_[0].TotalBytes());
                    double ratio = static_cast<double>(it.TotalBytes()) / static_cast<double>(maxVal);
                    COLORREF barCol = it.isParent ? pal.seriesProxy : pal.seriesDirect;
                    DrawUsageBarCellAA(cd->nmcd.hdc, cellRc, ratio, FormatBytesW(it.TotalBytes()), barCol, BlendRgb(barCol, pal.bgSurface, 0.14), host_.res->fontRegular, host_.res->dpi);
                    VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                    return CDRF_SKIPDEFAULT;
                }
                VirtualListView::ApplySubItemColors(cd, bg, (cd->iSubItem == 2) ? pal.textSecondary : pal.textBody);
                return CDRF_NEWFONT;
            }

            if (idx < 0 || idx >= static_cast<int>(flatRows_.size())) return CDRF_DODEFAULT;
            const auto& r = flatRows_[idx];
            COLORREF bg = selected ? pal.bgRowSelected : ((idx % 2 == 1) ? pal.bgRowAlt : pal.bgSurface);

            if (cd->iSubItem == 0 && host_.state->analyticsDim == 0) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                HICON ico = host_.iconService->LookupOrQueue(r.name);
                DrawProcessCellWithIconAA(cd->nmcd.hdc, cellRc, ico, Utf8ToWide(r.name), host_.res->fontMedium, host_.res->dpi, false, false, false);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 1) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                int64_t maxVal = 1;
                for (const auto& row : flatRows_) maxVal = std::max(maxVal, row.TotalBytes());
                double ratio = static_cast<double>(r.TotalBytes()) / static_cast<double>(maxVal);
                DrawUsageBarCellAA(cd->nmcd.hdc, cellRc, ratio, FormatBytesW(r.TotalBytes()), pal.seriesProxy, BlendRgb(pal.seriesProxy, pal.seriesDirect, 0.25), host_.res->fontRegular, host_.res->dpi);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            VirtualListView::ApplySubItemColors(cd, bg, (cd->iSubItem == 0) ? pal.textPrimary : ((cd->iSubItem == 2) ? pal.textSecondary : pal.textBody));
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
                COLORREF cStart = host_.state->overviewShowHosts ? pal.seriesProxy : pal.seriesDirect;
                COLORREF cEnd = BlendRgb(cStart, pal.bgSurface, 0.14);
                DrawUsageBarCellAA(cd->nmcd.hdc, cellRc, ratio, FormatBytesW(r.TotalBytes()), cStart, cEnd, host_.res->fontRegular, host_.res->dpi);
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
    for (int i = 0; i < 6; ++i) if (PtIn(rcDimBtns_[i], pt)) { nd = i; break; }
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
    if (inspector_.valid) {
        for (int i = 0; i < 4; ++i) if (PtIn(rcInspActions_[i], pt)) { nib = i; break; }
    }
    if (nib != hoveredInspBtn_) { hoveredInspBtn_ = nib; iDirty = true; }

    if (mDirty) InvalidateRect(host_.hwnd, &rcMasterCard_, FALSE);
    if (rDirty) InvalidateRect(host_.hwnd, &rcRouteCard_, FALSE);
    if (iDirty) InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
    return mDirty || rDirty || iDirty;
}

void AnalyticsView::HandleMouseLeave() {
    bool dirty = (hoveredDim_ != -1 || hoveredMode_ != -1 || hoveredLimit_ || hoveredSearchClear_ || hoveredChip_ != -1 || hoveredRouteTab_ != -1 || hoveredInspBtn_ != -1);
    hoveredDim_ = -1;
    hoveredMode_ = -1;
    hoveredLimit_ = false;
    hoveredSearchClear_ = false;
    hoveredChip_ = -1;
    hoveredRouteTab_ = -1;
    hoveredInspBtn_ = -1;
    if (dirty && visible_) InvalidateRect(host_.hwnd, &bounds_, FALSE);
}

bool AnalyticsView::HandleLButtonDown(POINT pt) {
    if (!visible_) return false;

    for (int i = 0; i < 6; ++i) {
        if (PtIn(rcDimBtns_[i], pt)) {
            if (host_.state->analyticsDim != i) {
                host_.state->analyticsDim = i;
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
        if (PtIn(rcInspActions_[3], pt) && !inspector_.target.process.empty() && ProxyRuleGenerator::IsUsableValue(inspector_.target.process) && host_.onOpenProcessFolder) {
            host_.onOpenProcessFolder(inspector_.target.process);
            return true;
        }
    }

    return false;
}

bool AnalyticsView::HandleSetCursor(POINT clientPt) {
    if (!visible_) return false;
    for (int i = 0; i < 6; ++i) if (PtIn(rcDimBtns_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (host_.state->analyticsDim == 0 && (PtIn(rcTreeBtn_, clientPt) || PtIn(rcFlatBtn_, clientPt))) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (PtIn(rcLimitBtn_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (!host_.state->analyticsSearch.empty() && PtIn(rcSearchClear_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    for (const auto& c : chips_) if (PtIn(c.rect, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (PtIn(rcTabOutbound_, clientPt) || PtIn(rcTabHost_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (inspector_.valid) {
        bool canFolder = !inspector_.target.process.empty() && ProxyRuleGenerator::IsUsableValue(inspector_.target.process);
        for (int i = 0; i < 4; ++i) {
            if ((i != 3 || canFolder) && PtIn(rcInspActions_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        }
    }
    return false;
}

} // namespace tl
