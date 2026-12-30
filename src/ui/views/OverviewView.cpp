#include "OverviewView.h"
#include "../../services/Localization.h"
#include "../../services/ProcessPathService.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include "../widgets/HoverTooltip.h"
#include <algorithm>

namespace tl {

namespace {

std::string FormatLiveEndpoint(const LiveConnectionRow& c) {
    if (!c.host.empty()) {
        return c.destPort > 0 ? (c.host + ":" + std::to_string(c.destPort)) : c.host;
    }
    return c.EndpointDisplay();
}

} // namespace

OverviewView::OverviewView(ViewHost& host) : host_(host) {}

OverviewView::~OverviewView() {
    if (latestRefreshGen_) {
        latestRefreshGen_->fetch_add(1, std::memory_order_relaxed);
    }
}

void OverviewView::CreateControls() {
    auto& res = *host_.res;

    lvTopProc_ = VirtualListView::Create(host_.hwnd, host_.hInst, kIdTopProcList, res, host_.rowHeightImgList);
    VirtualListView::SetColumns(lvTopProc_, {
        { Localization::TW("Col.Process"), res.S(150), LVCFMT_LEFT },
        { Localization::TW("Col.TrafficUsage"), res.S(172), LVCFMT_LEFT },
        { Localization::TW("Col.Share"), res.S(58), LVCFMT_RIGHT },
        { Localization::TW("Col.Download"), res.S(86), LVCFMT_RIGHT },
        { Localization::TW("Col.Upload"), res.S(82), LVCFMT_RIGHT }
    });
    VirtualListView::SetCellTooltipProvider(lvTopProc_, [this](int row, int col) -> std::wstring {
        if (row < 0 || row >= static_cast<int>(topProcs_.size())) return {};
        const auto& r = topProcs_[static_cast<size_t>(row)];
        switch (col) {
            case 0: {
                std::wstring name = Utf8ToWide(r.name);
                std::wstring path = ProcessPathService::LookupCachedPathOnly(r.name);
                return path.empty() ? name : (name + L"\n" + path);
            }
            case 1: return FormatBytesW(r.TotalBytes());
            case 2: return FormatSharePercentW(r.sharePercent);
            case 3: return FormatBytesW(r.downloadBytes);
            case 4: return FormatBytesW(r.uploadBytes);
            default: return {};
        }
    });

    lvLive_ = VirtualListView::Create(host_.hwnd, host_.hInst, kIdLiveList, res, host_.rowHeightImgList);
    VirtualListView::SetColumns(lvLive_, {
        { Localization::TW("Col.Process"), res.S(116), LVCFMT_LEFT },
        { Localization::TW("Col.Host"), res.S(156), LVCFMT_LEFT },
        { Localization::TW("Col.Rate"), res.S(96), LVCFMT_RIGHT },
        { Localization::TW("Col.Outbound"), res.S(112), LVCFMT_LEFT }
    });
    VirtualListView::SetCellTooltipProvider(lvLive_, [this](int row, int col) -> std::wstring {
        if (row < 0 || row >= static_cast<int>(liveConns_.size())) return {};
        const auto& c = liveConns_[static_cast<size_t>(row)];
        switch (col) {
            case 0: {
                std::wstring name = Utf8ToWide(c.process);
                std::wstring path = ProcessPathService::LookupCachedPathOnly(c.process);
                return path.empty() ? name : (name + L"\n" + path);
            }
            case 1: return Utf8ToWide(FormatLiveEndpoint(c));
            case 2:
                if (c.downloadRateBps > 0 && c.uploadRateBps > 0) {
                    return L"↓ " + FormatRateW(c.downloadRateBps) + L"  ↑ " + FormatRateW(c.uploadRateBps);
                }
                if (c.downloadRateBps > 0) return L"↓ " + FormatRateW(c.downloadRateBps);
                if (c.uploadRateBps > 0) return L"↑ " + FormatRateW(c.uploadRateBps);
                return c.TotalBytes() > 0 ? FormatBytesW(c.TotalBytes()) : std::wstring{};
            case 3: return Utf8ToWide(!c.outbound.empty() ? c.outbound : c.trafficType);
            default: return {};
        }
    });

    auto mkGhost = [&](int id, const char* key) {
        HWND b = CreateWindowExW(
            0, L"BUTTON", Localization::TW(key).c_str(),
            WS_CHILD | BS_OWNERDRAW | WS_TABSTOP,
            0, 0, 84, 24, host_.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), host_.hInst, nullptr);
        InstallModernButtonSubclass(b);
        return b;
    };
    btnViewAllProc_ = mkGhost(kIdBtnViewAllProc, "Overview.ViewAll");
    btnViewAllLive_ = mkGhost(kIdBtnViewAllLive, "Overview.ViewLive");
}

void OverviewView::SetVisible(bool visible) {
    visible_ = visible;
    int sw = visible ? SW_SHOW : SW_HIDE;
    if (lvTopProc_) ShowWindow(lvTopProc_, sw);
    if (lvLive_) ShowWindow(lvLive_, sw);
    if (btnViewAllProc_) ShowWindow(btnViewAllProc_, sw);
    if (btnViewAllLive_) ShowWindow(btnViewAllLive_, sw);
}

void OverviewView::ApplyThemeAndLanguage() {
    auto& res = *host_.res;
    if (lvTopProc_) {
        VirtualListView::ApplyTheme(lvTopProc_, res, host_.rowHeightImgList);
        VirtualListView::UpdateColumnHeaders(lvTopProc_, {
            Localization::TW("Col.Process"),
            Localization::TW("Col.TrafficUsage"),
            Localization::TW("Col.Share"),
            Localization::TW("Col.Download"),
            Localization::TW("Col.Upload")
        });
    }
    if (lvLive_) {
        VirtualListView::ApplyTheme(lvLive_, res, host_.rowHeightImgList);
        VirtualListView::UpdateColumnHeaders(lvLive_, {
            Localization::TW("Col.Process"),
            Localization::TW("Col.Host"),
            Localization::TW("Col.Rate"),
            Localization::TW("Col.Outbound")
        });
    }
    if (btnViewAllProc_) SetWindowTextW(btnViewAllProc_, Localization::TW("Overview.ViewAll").c_str());
    if (btnViewAllLive_) SetWindowTextW(btnViewAllLive_, Localization::TW("Overview.ViewLive").c_str());
    FitAllTableColumns();
}

void OverviewView::OnConfigUpdated() {
    if (visible_) {
        Layout(bounds_);
        InvalidateRect(host_.hwnd, &bounds_, FALSE);
    }
}

void OverviewView::InvalidateIcons() {
    if (!visible_) return;
    if (lvTopProc_) InvalidateRect(lvTopProc_, nullptr, FALSE);
    if (lvLive_) InvalidateRect(lvLive_, nullptr, FALSE);
}

void OverviewView::FitAllTableColumns() {
    auto& res = *host_.res;
    if (lvTopProc_) {
        RECT r{};
        GetClientRect(lvTopProc_, &r);
        VirtualListView::FitColumnsToWidth(lvTopProc_, {
            { 0.30, res.S(116), 0 },
            { 0.38, res.S(140), 0 },
            { 0.00, res.S(56),  res.S(56) },
            { 0.16, res.S(78),  res.S(118) },
            { 0.16, res.S(76),  res.S(114) }
        }, r.right - r.left, res.dpi);
    }
    if (lvLive_) {
        RECT r{};
        GetClientRect(lvLive_, &r);
        VirtualListView::FitColumnsToWidth(lvLive_, {
            { 0.23, res.S(94),  res.S(168) },
            { 0.33, res.S(112), 0 },
            { 0.22, res.S(98),  res.S(136) },
            { 0.22, res.S(86),  res.S(168) }
        }, r.right - r.left, res.dpi);
    }
}

void OverviewView::Layout(const RECT& rc) {
    bounds_ = rc;
    auto& res = *host_.res;
    int W = rc.right - rc.left;
    int H = rc.bottom - rc.top;
    if (W <= 0 || H <= 0) return;

    int gap = res.S(10);

    // 1. 上半区：历史流量时序趋势柱状图（紧接 MainWindow 共享顶部双联遥测带下方）
    int minTrendH = (H < res.S(420)) ? res.S(104) : res.S(128);
    int trendH = std::clamp<int>((H - gap) * 26 / 100, minTrendH, res.S(188));
    rcTrendCard_ = { rc.left, rc.top, rc.right, rc.top + trendH };
    rcTrendPlot_ = {
        rcTrendCard_.left + res.S(12),
        rcTrendCard_.top + res.S(36),
        rcTrendCard_.right - res.S(12),
        rcTrendCard_.bottom - res.S(8)
    };

    // 2. 下半区全高双栏：左 55% 应用流量排行（Top 100） | 右 45% 实时活跃连接（全高铺满，严格不超出 rc.bottom）
    int botY = rcTrendCard_.bottom + gap;
    int botH = std::max<int>(res.S(100), static_cast<int>(rc.bottom - botY));
    int leftW = std::clamp<int>((W - gap) * 55 / 100, res.S(300), std::max<int>(res.S(300), W - gap - res.S(260)));
    rcProcCard_     = { rc.left, botY, rc.left + leftW, botY + botH };
    rcLiveListCard_ = { rcProcCard_.right + gap, botY, rc.right, botY + botH };

    int hdrH = res.S(42);
    int pad = res.S(12);
    int btnW = res.S(98);
    int btnH = res.S(28);

    rcBtnViewAllProc_ = { rcProcCard_.right - pad - btnW, rcProcCard_.top + (hdrH - btnH) / 2, rcProcCard_.right - pad, rcProcCard_.top + (hdrH - btnH) / 2 + btnH };
    if (btnViewAllProc_) {
        VirtualListView::SetChildRect(btnViewAllProc_, rcBtnViewAllProc_.left, rcBtnViewAllProc_.top, btnW, btnH);
    }
    if (lvTopProc_) {
        VirtualListView::SetChildRect(lvTopProc_,
            rcProcCard_.left + res.S(1),
            rcProcCard_.top + hdrH,
            std::max<int>(10, static_cast<int>(rcProcCard_.right - rcProcCard_.left - res.S(2))),
            std::max<int>(10, static_cast<int>(rcProcCard_.bottom - rcProcCard_.top - hdrH - res.S(2))));
    }

    rcBtnViewAllLive_ = { rcLiveListCard_.right - pad - btnW, rcLiveListCard_.top + (hdrH - btnH) / 2, rcLiveListCard_.right - pad, rcLiveListCard_.top + (hdrH - btnH) / 2 + btnH };
    if (btnViewAllLive_) {
        VirtualListView::SetChildRect(btnViewAllLive_, rcBtnViewAllLive_.left, rcBtnViewAllLive_.top, btnW, btnH);
    }
    if (lvLive_) {
        VirtualListView::SetChildRect(lvLive_,
            rcLiveListCard_.left + res.S(1),
            rcLiveListCard_.top + hdrH,
            std::max<int>(10, static_cast<int>(rcLiveListCard_.right - rcLiveListCard_.left - res.S(2))),
            std::max<int>(10, static_cast<int>(rcLiveListCard_.bottom - rcLiveListCard_.top - hdrH - res.S(2))));
    }

    FitAllTableColumns();
}

void OverviewView::RequestDbRefresh() {
    auto spec = host_.state->BuildTimeRangeSpec();
    auto [startEp, endEp] = ResolveTimeRangeEpochs(spec);
    std::string scope = host_.state->scope;
    bool hourly = host_.state->PreferHourlyTrend();

    uint64_t reqGen = ++refreshGen_;
    auto latestGen = latestRefreshGen_;
    if (latestGen) latestGen->store(reqGen, std::memory_order_relaxed);
    auto token = host_.lifecycleToken;

    struct OverviewPayload {
        bool valid = false;
        OverviewStats st;
        std::vector<HourlyTrendPoint> trend;
        std::vector<AggregateRow> procs;
        bool hourly = false;
    };

    host_.RunGuardedKeyed(
        TaskLane::Query,
        "overview_refresh",
        [reqGen, latestGen, token, startEp, endEp, scope, hourly](TelemetryCoordinator& coord) -> OverviewPayload {
            OverviewPayload p;
            auto isStale = [&]() {
                return !token || !token->IsAlive() || (latestGen && latestGen->load(std::memory_order_relaxed) != reqGen);
            };
            if (isStale()) return p;
            p.st = coord.QueryOverviewMerged(startEp, endEp);
            if (isStale()) return p;
            p.trend = coord.QueryTimeSeriesMerged(startEp, endEp, scope, {}, hourly);
            if (isStale()) return p;
            p.procs = coord.QueryTopByDimensionMerged("process", startEp, endEp, scope, {}, {}, 100);
            if (isStale()) return p;
            p.hourly = hourly;
            p.valid = true;
            return p;
        },
        [this, reqGen, startEp, endEp, scope](OverviewPayload p) {
            if (!p.valid || reqGen != refreshGen_) return;
            auto curSpec = host_.state->BuildTimeRangeSpec();
            auto [curStart, curEnd] = ResolveTimeRangeEpochs(curSpec);
            if (curStart != startEp || curEnd != endEp || host_.state->scope != scope) return;

            if (host_.onOverviewStatsUpdated) host_.onOverviewStatsUpdated(p.st);
            trendPoints_ = std::move(p.trend);
            trendHourly_ = p.hourly;
            topProcs_ = std::move(p.procs);
            hoveredTrendIdx_ = -1;
            SyncTopProcList();
            if (visible_) InvalidateRect(host_.hwnd, &bounds_, FALSE);
        });
}

void OverviewView::RefreshLive() {
    liveSummary_ = host_.coordinator->GetLiveSummary("ALL");
    liveConns_ = host_.coordinator->GetLiveConnections();

    std::sort(liveConns_.begin(), liveConns_.end(), [](const LiveConnectionRow& a, const LiveConnectionRow& b) {
        int64_t ra = a.downloadRateBps + a.uploadRateBps;
        int64_t rb = b.downloadRateBps + b.uploadRateBps;
        if (ra != rb) return ra > rb;
        int64_t ta = a.TotalBytes();
        int64_t tb = b.TotalBytes();
        if (ta != tb) return ta > tb;
        return _stricmp(a.process.c_str(), b.process.c_str()) < 0;
    });
    if (liveConns_.size() > 100) liveConns_.resize(100);

    SyncLiveList();
    if (visible_) {
        RECT liveHdr{ rcLiveListCard_.left, rcLiveListCard_.top, rcLiveListCard_.right, rcLiveListCard_.top + host_.res->S(42) };
        InvalidateRect(host_.hwnd, &liveHdr, FALSE);
    }
}

void OverviewView::SyncTopProcList() {
    if (!lvTopProc_) return;
    std::vector<std::string> keys;
    keys.reserve(topProcs_.size());
    for (const auto& r : topProcs_) keys.push_back(ToLowerAscii(r.name));
    VirtualListView::SyncCountAndSelection(lvTopProc_, static_cast<int>(topProcs_.size()), topProcKeys_, keys, suppressLvNotify_);
    topProcKeys_ = std::move(keys);
}

void OverviewView::SyncLiveList() {
    if (!lvLive_) return;
    std::vector<std::string> keys;
    keys.reserve(liveConns_.size());
    for (const auto& c : liveConns_) {
        if (!c.id.empty()) keys.push_back(c.source + "|" + c.id);
        else keys.push_back(c.source + "|" + ToLowerAscii(c.process) + "|" + c.destIp + ":" + std::to_string(c.destPort));
    }
    VirtualListView::SyncCountAndSelection(lvLive_, static_cast<int>(liveConns_.size()), liveKeys_, keys, suppressLvNotify_);
    liveKeys_ = std::move(keys);
}

void OverviewView::Paint(HDC hdc, Gdiplus::Graphics& g) {
    if (!visible_) return;
    PaintTrendCard(hdc, g);
    PaintBottomHeaders(hdc, g);
}

void OverviewView::PaintTrendCard(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    DrawElevatedCard(g, rcTrendCard_, res.Sf(6.0f));
    SetBkMode(hdc, TRANSPARENT);

    int pad = res.S(12);
    HGDIOBJ oldF = SelectObject(hdc, res.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring title = Localization::TW("Overview.TrendTitle");
    SIZE tsz{};
    GetTextExtentPoint32W(hdc, title.c_str(), static_cast<int>(title.size()), &tsz);
    RECT tr = { rcTrendCard_.left + pad, rcTrendCard_.top + res.S(8), rcTrendCard_.left + pad + tsz.cx + res.S(8), rcTrendCard_.top + res.S(30) };
    DrawTextW(hdc, title.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

    SelectObject(hdc, res.fontSmall);
    std::wstring meta = Localization::TW(trendHourly_ ? "Overview.TrendHourly" : "Overview.TrendDaily");
    SetTextColor(hdc, pal.textMuted);
    RECT hr = { tr.right + res.S(4), rcTrendCard_.top + res.S(9), rcTrendCard_.right - res.S(210), rcTrendCard_.top + res.S(29) };
    if (hr.right > hr.left + res.S(36)) {
        DrawTextW(hdc, meta.c_str(), -1, &hr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, meta, hr);
    }

    struct LegendItem { std::wstring label; COLORREF color; };
    std::vector<LegendItem> legends = {
        { Localization::TW("Toolbar.Scope.Proxy"), pal.seriesProxy },
        { Localization::TW("Toolbar.Scope.Direct"), pal.seriesDirect },
        { Localization::TW("Toolbar.Scope.System"), pal.seriesSystem }
    };
    int lx = rcTrendCard_.right - pad;
    for (int i = static_cast<int>(legends.size()) - 1; i >= 0; --i) {
        SIZE lsz{};
        GetTextExtentPoint32W(hdc, legends[i].label.c_str(), static_cast<int>(legends[i].label.size()), &lsz);
        int textL = lx - lsz.cx;
        RECT lr = { textL, rcTrendCard_.top + res.S(9), lx, rcTrendCard_.top + res.S(29) };
        SetTextColor(hdc, pal.textSecondary);
        DrawTextW(hdc, legends[i].label.c_str(), -1, &lr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        Gdiplus::SolidBrush swBr(ToGpColor(legends[i].color));
        Gdiplus::GraphicsPath sp;
        AddRoundRectPath(sp, static_cast<float>(textL - res.S(14)), static_cast<float>(rcTrendCard_.top + res.S(17)), res.Sf(10.0f), res.Sf(4.0f), res.Sf(2.0f));
        g.FillPath(&swBr, &sp);
        lx = textL - res.S(22);
    }
    SelectObject(hdc, oldF);

    TrendBarChart::Draw(hdc, g, rcTrendPlot_, trendPoints_, res, hoveredTrendIdx_, trendHits_, trendHourly_);
}

void OverviewView::PaintBottomHeaders(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    int pad = res.S(12);
    int hdrH = res.S(42);
    SetBkMode(hdc, TRANSPARENT);

    // 1. 左侧应用流量排行卡片头（严格锚定 Layout 产出的 rcBtnViewAllProc_.left）
    DrawElevatedCard(g, rcProcCard_, res.Sf(6.0f));
    int procMaxR = (rcBtnViewAllProc_.left > rcProcCard_.left + pad + res.S(24))
        ? (rcBtnViewAllProc_.left - res.S(8))
        : (rcProcCard_.right - pad);
    HGDIOBJ oldF = SelectObject(hdc, res.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring procTitle = Localization::TW("Overview.TopProcesses");
    SIZE ptsz{};
    GetTextExtentPoint32W(hdc, procTitle.c_str(), static_cast<int>(procTitle.size()), &ptsz);
    RECT pr = { rcProcCard_.left + pad, rcProcCard_.top, std::min<int>(procMaxR, rcProcCard_.left + pad + ptsz.cx + res.S(6)), rcProcCard_.top + hdrH };
    DrawTextW(hdc, procTitle.c_str(), -1, &pr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, procTitle, pr);

    if (!topProcs_.empty() && procMaxR > pr.right + res.S(36)) {
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textMuted);
        std::wstring cnt = Localization::F1W("Overview.ResultCount", std::to_wstring(topProcs_.size()));
        RECT pcr = { pr.right + res.S(6), rcProcCard_.top, procMaxR, rcProcCard_.top + hdrH };
        DrawTextW(hdc, cnt.c_str(), -1, &pcr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, cnt, pcr);
    }

    // 2. 右侧实时活跃连接卡片头（严格锚定 Layout 产出的 rcBtnViewAllLive_.left）
    DrawElevatedCard(g, rcLiveListCard_, res.Sf(6.0f));
    int liveMaxR = (rcBtnViewAllLive_.left > rcLiveListCard_.left + pad + res.S(24))
        ? (rcBtnViewAllLive_.left - res.S(8))
        : (rcLiveListCard_.right - pad);
    SelectObject(hdc, res.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring liveTitle = Localization::TW("Overview.LiveConnections");
    SIZE ltsz{};
    GetTextExtentPoint32W(hdc, liveTitle.c_str(), static_cast<int>(liveTitle.size()), &ltsz);
    RECT lr = { rcLiveListCard_.left + pad, rcLiveListCard_.top, std::min<int>(liveMaxR, rcLiveListCard_.left + pad + ltsz.cx + res.S(6)), rcLiveListCard_.top + hdrH };
    DrawTextW(hdc, liveTitle.c_str(), -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, liveTitle, lr);

    if (liveMaxR > lr.right + res.S(24)) {
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, liveConns_.empty() ? pal.textMuted : acc.base);
        std::wstring liveCnt = std::to_wstring(liveSummary_.activeConnections);
        RECT lcr = { lr.right + res.S(6), rcLiveListCard_.top, liveMaxR, rcLiveListCard_.top + hdrH };
        DrawTextW(hdc, liveCnt.c_str(), -1, &lcr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, liveCnt, lcr);
    }

    SelectObject(hdc, oldF);
}

bool OverviewView::HandleCommand(WORD id, WORD code, HWND) {
    if (code != BN_CLICKED) return false;
    if (id == kIdBtnViewAllProc) {
        DrillFilter empty;
        host_.onDrillIntoAnalytics(0, empty);
        return true;
    }
    if (id == kIdBtnViewAllLive) {
        host_.state->liveTab = 1;
        host_.onNavigate(NavIndex::Live);
        return true;
    }
    return false;
}

bool OverviewView::HandleDrawItem(const DRAWITEMSTRUCT* dis) {
    if (!dis) return false;
    const auto& pal = ThemeManager::Colors();
    if (dis->CtlID == kIdBtnViewAllProc || dis->CtlID == kIdBtnViewAllLive) {
        DrawModernButtonGdiPlus(dis, ModernButtonKind::Ghost, VectorIconId::None, host_.res->fontSmall, pal.bgSurface, host_.res->dpi);
        return true;
    }
    return false;
}

bool OverviewView::HandleNotify(const NMHDR* hdr, LRESULT& outResult) {
    if (!hdr) return false;
    if (hdr->hwndFrom == lvTopProc_) {
        if (hdr->code == LVN_GETDISPINFOW) {
            auto* di = reinterpret_cast<const NMLVDISPINFOW*>(hdr);
            int idx = di->item.iItem;
            if (idx >= 0 && idx < static_cast<int>(topProcs_.size()) && (di->item.mask & LVIF_TEXT)) {
                const auto& r = topProcs_[idx];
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
            outResult = 0;
            return true;
        }
        if (hdr->code == NM_CUSTOMDRAW) {
            outResult = OnTopProcCustomDraw(reinterpret_cast<NMLVCUSTOMDRAW*>(const_cast<NMHDR*>(hdr)));
            return true;
        }
        if (hdr->code == NM_DBLCLK) {
            int sel = ListView_GetNextItem(lvTopProc_, -1, LVNI_SELECTED);
            if (sel >= 0 && sel < static_cast<int>(topProcs_.size())) {
                DrillFilter df;
                df.process = topProcs_[sel].name;
                host_.onDrillIntoAnalytics(1, df);
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == NM_RCLICK) {
            const auto* act = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
            int sel = act ? act->iItem : -1;
            if (sel >= 0 && sel < static_cast<int>(topProcs_.size())) {
                POINT pt{};
                GetCursorPos(&pt);
                RowActionTarget t;
                t.preferredDimension = "process";
                t.primaryName = topProcs_[sel].name;
                t.process = topProcs_[sel].name;
                host_.onShowRowContextMenu(t, pt);
            }
            outResult = 0;
            return true;
        }
    }

    if (hdr->hwndFrom == lvLive_) {
        if (hdr->code == LVN_GETDISPINFOW) {
            auto* di = reinterpret_cast<const NMLVDISPINFOW*>(hdr);
            int idx = di->item.iItem;
            if (idx >= 0 && idx < static_cast<int>(liveConns_.size()) && (di->item.mask & LVIF_TEXT)) {
                const auto& c = liveConns_[idx];
                switch (di->item.iSubItem) {
                    case 0: dispBuf_ = Utf8ToWide(c.process); break;
                    case 1: dispBuf_ = Utf8ToWide(FormatLiveEndpoint(c)); break;
                    case 2:
                        if (c.downloadRateBps > 0 && c.downloadRateBps >= c.uploadRateBps) {
                            dispBuf_ = L"↓ " + FormatRateW(c.downloadRateBps);
                        } else if (c.uploadRateBps > 0) {
                            dispBuf_ = L"↑ " + FormatRateW(c.uploadRateBps);
                        } else {
                            dispBuf_ = L"-";
                        }
                        break;
                    case 3:
                        dispBuf_ = Utf8ToWide(!c.outbound.empty() ? c.outbound : c.trafficType);
                        break;
                    default: dispBuf_.clear(); break;
                }
                wcsncpy_s(di->item.pszText, di->item.cchTextMax, dispBuf_.c_str(), _TRUNCATE);
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == NM_CUSTOMDRAW) {
            outResult = OnLiveCustomDraw(reinterpret_cast<NMLVCUSTOMDRAW*>(const_cast<NMHDR*>(hdr)));
            return true;
        }
        if (hdr->code == NM_DBLCLK) {
            int sel = ListView_GetNextItem(lvLive_, -1, LVNI_SELECTED);
            if (sel >= 0 && sel < static_cast<int>(liveConns_.size())) {
                const auto& c = liveConns_[sel];
                DrillFilter df;
                if (!c.process.empty()) df.process = c.process;
                if (!c.host.empty()) df.host = c.host;
                host_.onDrillIntoAnalytics(1, df);
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == NM_RCLICK) {
            const auto* act = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
            int sel = act ? act->iItem : -1;
            if (sel >= 0 && sel < static_cast<int>(liveConns_.size())) {
                const auto& c = liveConns_[sel];
                POINT pt{};
                GetCursorPos(&pt);
                RowActionTarget t;
                t.connectionId = c.id;
                t.isProxyLive = EqualsIgnoreCase(c.source, "proxy") && !c.id.empty();
                t.preferredDimension = c.host.empty() ? "dest_ip" : "host";
                t.primaryName = c.TargetDisplay();
                t.process = c.process;
                t.host = c.host;
                t.destIp = c.destIp;
                t.destPort = c.destPort;
                t.sourceIp = c.sourceIp;
                t.inboundPort = c.inboundPort;
                t.inboundType = c.inboundType;
                t.protocol = c.protocol;
                t.rule = c.rule;
                t.outbound = c.outbound;
                host_.onShowRowContextMenu(t, pt);
            }
            outResult = 0;
            return true;
        }
    }
    return false;
}

LRESULT OverviewView::OnTopProcCustomDraw(NMLVCUSTOMDRAW* cd) {
    const auto& pal = ThemeManager::Colors();
    switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT: return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT;
        case CDDS_POSTPAINT: VirtualListView::FillEmptyAreaPostPaint(lvTopProc_, cd); return CDRF_DODEFAULT;
        case CDDS_ITEMPREPAINT: return CDRF_NOTIFYSUBITEMDRAW;
        case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
            int idx = static_cast<int>(cd->nmcd.dwItemSpec);
            if (idx < 0 || idx >= static_cast<int>(topProcs_.size())) return CDRF_DODEFAULT;
            const auto& r = topProcs_[idx];
            bool selected = (ListView_GetItemState(lvTopProc_, idx, LVIS_SELECTED) & LVIS_SELECTED) != 0;
            COLORREF bg = selected ? pal.bgRowSelected : ((idx % 2 == 1) ? pal.bgRowAlt : pal.bgSurface);
            RECT cellRc{};
            VirtualListView::GetSubItemRectFixed(lvTopProc_, idx, cd->iSubItem, cellRc);

            if (cd->iSubItem == 0) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                HICON ico = host_.iconService->LookupOrQueue(r.name);
                DrawProcessCellWithIconAA(cd->nmcd.hdc, cellRc, ico, Utf8ToWide(r.name), host_.res->fontMedium, host_.res->dpi, false, false, false);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 1) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                int64_t maxVal = topProcs_.empty() ? 1 : std::max<int64_t>(1, topProcs_[0].TotalBytes());
                double ratio = static_cast<double>(r.TotalBytes()) / static_cast<double>(maxVal);
                DrawStackedUsageBarCellAA(cd->nmcd.hdc, cellRc, ratio,
                    r.proxyBytes, r.directBytes, r.systemBytes, r.rejectBytes,
                    FormatBytesW(r.TotalBytes()), host_.res->fontRegular, host_.res->dpi);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 3 || cd->iSubItem == 4) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                bool isDown = (cd->iSubItem == 3);
                std::wstring txt = FormatBytesW(isDown ? r.downloadBytes : r.uploadBytes);
                HGDIOBJ oldF = SelectObject(cd->nmcd.hdc, isDown ? host_.res->fontMedium : host_.res->fontRegular);
                SetBkMode(cd->nmcd.hdc, TRANSPARENT);
                SetTextColor(cd->nmcd.hdc, isDown ? pal.textPrimary : pal.textSecondary);
                RECT tr = cellRc;
                tr.left += host_.res->S(4);
                tr.right -= host_.res->S(8);
                DrawTextW(cd->nmcd.hdc, txt.c_str(), -1, &tr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                SelectObject(cd->nmcd.hdc, oldF);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            VirtualListView::ApplySubItemColors(cd, bg, (cd->iSubItem == 2) ? pal.textSecondary : pal.textBody);
            return CDRF_NEWFONT;
        }
        default: return CDRF_DODEFAULT;
    }
}

LRESULT OverviewView::OnLiveCustomDraw(NMLVCUSTOMDRAW* cd) {
    const auto& pal = ThemeManager::Colors();
    switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT: return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT;
        case CDDS_POSTPAINT: {
            VirtualListView::FillEmptyAreaPostPaint(lvLive_, cd);
            if (liveConns_.empty()) {
                RECT cli{};
                GetClientRect(lvLive_, &cli);
                int hdrH = host_.res->S(34);
                RECT emp{ cli.left, cli.top + hdrH, cli.right, cli.bottom };
                HGDIOBJ of = SelectObject(cd->nmcd.hdc, host_.res->fontSmall);
                SetBkMode(cd->nmcd.hdc, TRANSPARENT);
                SetTextColor(cd->nmcd.hdc, pal.textMuted);
                DrawTextW(cd->nmcd.hdc, Localization::TW("Overview.LiveEmpty").c_str(), -1, &emp, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                SelectObject(cd->nmcd.hdc, of);
            }
            return CDRF_DODEFAULT;
        }
        case CDDS_ITEMPREPAINT: return CDRF_NOTIFYSUBITEMDRAW;
        case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
            int idx = static_cast<int>(cd->nmcd.dwItemSpec);
            if (idx < 0 || idx >= static_cast<int>(liveConns_.size())) return CDRF_DODEFAULT;
            const auto& c = liveConns_[idx];
            bool selected = (ListView_GetItemState(lvLive_, idx, LVIS_SELECTED) & LVIS_SELECTED) != 0;
            COLORREF bg = selected ? pal.bgRowSelected : ((idx % 2 == 1) ? pal.bgRowAlt : pal.bgSurface);
            RECT cellRc{};
            VirtualListView::GetSubItemRectFixed(lvLive_, idx, cd->iSubItem, cellRc);

            if (cd->iSubItem == 0) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                HICON ico = host_.iconService->LookupOrQueue(c.process);
                DrawProcessCellWithIconAA(cd->nmcd.hdc, cellRc, ico, Utf8ToWide(c.process), host_.res->fontMedium, host_.res->dpi, false, false, false);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 2) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                bool downDom = (c.downloadRateBps > 0 && c.downloadRateBps >= c.uploadRateBps);
                bool upOnly = (!downDom && c.uploadRateBps > 0);
                std::wstring txt = downDom
                    ? (L"↓ " + FormatRateW(c.downloadRateBps))
                    : (upOnly ? (L"↑ " + FormatRateW(c.uploadRateBps)) : L"-");
                HFONT useFont = downDom ? host_.res->fontMedium : host_.res->fontRegular;
                COLORREF fg = downDom ? pal.textPrimary : (upOnly ? pal.textSecondary : pal.textMuted);
                HGDIOBJ oldF = SelectObject(cd->nmcd.hdc, useFont);
                SetBkMode(cd->nmcd.hdc, TRANSPARENT);
                SetTextColor(cd->nmcd.hdc, fg);
                RECT tr = cellRc;
                tr.left += host_.res->S(6);
                tr.right -= host_.res->S(6);
                DrawTextW(cd->nmcd.hdc, txt.c_str(), -1, &tr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                SelectObject(cd->nmcd.hdc, oldF);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            COLORREF fg = (cd->iSubItem == 3) ? pal.textSecondary : pal.textBody;
            VirtualListView::ApplySubItemColors(cd, bg, fg);
            return CDRF_NEWFONT;
        }
        default: return CDRF_DODEFAULT;
    }
}

bool OverviewView::HandleMouseMove(POINT pt) {
    if (!visible_) return false;

    int nt = TrendBarChart::HitTest(trendHits_, pt);
    if (nt != hoveredTrendIdx_) {
        hoveredTrendIdx_ = nt;
        InvalidateRect(host_.hwnd, &rcTrendCard_, FALSE);
        return true;
    }
    return false;
}

void OverviewView::HandleMouseLeave() {
    if (hoveredTrendIdx_ != -1) {
        hoveredTrendIdx_ = -1;
        if (visible_) InvalidateRect(host_.hwnd, &rcTrendCard_, FALSE);
    }
}

bool OverviewView::HandleLButtonDown(POINT pt) {
    if (!visible_) return false;

    int hitBar = TrendBarChart::HitTest(trendHits_, pt);
    if (hitBar >= 0 && hitBar < static_cast<int>(trendPoints_.size())) {
        const auto& p = trendPoints_[hitBar];
        int64_t startEp = p.bucketEpoch;
        int64_t endEp = p.bucketEpoch;
        if (!trendHourly_) {
            SYSTEMTIME daySt = UtcEpochToLocalSystemTime(p.bucketEpoch);
            daySt.wHour = 23;
            daySt.wMinute = 0;
            daySt.wSecond = 0;
            daySt.wMilliseconds = 0;
            endEp = std::max<int64_t>(startEp, FloorToHourEpoch(LocalSystemTimeToUtcEpoch(daySt)));
        }
        std::wstring label = Utf8ToWide(trendHourly_ ? LocalHourRangeFromEpoch(p.bucketEpoch) : p.label);
        host_.onZoomTimeInterval(startEp, endEp, label);
        return true;
    }
    return false;
}

bool OverviewView::HandleSetCursor(POINT clientPt) {
    if (!visible_) return false;
    if (TrendBarChart::HitTest(trendHits_, clientPt) >= 0) {
        SetCursor(LoadCursorW(nullptr, IDC_HAND));
        return true;
    }
    return false;
}

} // namespace tl
