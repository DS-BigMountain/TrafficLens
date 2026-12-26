#include "OverviewView.h"
#include "../../services/Localization.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include <algorithm>

namespace tl {

namespace {

bool PtIn(const RECT& r, POINT p) {
    return PtInRect(&r, p) != FALSE;
}

std::string FormatLiveEndpoint(const LiveConnectionRow& c) {
    if (!c.host.empty()) {
        return c.destPort > 0 ? (c.host + ":" + std::to_string(c.destPort)) : c.host;
    }
    return c.EndpointDisplay();
}

COLORREF ScopeAccentColor(const std::string& scopeKey, const ThemeColors& pal, const SystemAccent& acc) {
    if (EqualsIgnoreCase(scopeKey, "DIRECT")) return pal.seriesDirect;
    if (EqualsIgnoreCase(scopeKey, "SYSTEM")) return pal.seriesSystem;
    if (EqualsIgnoreCase(scopeKey, "REJECT")) return pal.seriesReject;
    return acc.base;
}

} // namespace

OverviewView::OverviewView(ViewHost& host) : host_(host) {}

OverviewView::~OverviewView() {
    SaveColumnWidths();
}

void OverviewView::SaveColumnWidths() const {
    // 总览表格采用比例自适应铺满布局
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

    lvLive_ = VirtualListView::Create(host_.hwnd, host_.hInst, kIdLiveList, res, host_.rowHeightImgList);
    VirtualListView::SetColumns(lvLive_, {
        { Localization::TW("Col.Process"), res.S(116), LVCFMT_LEFT },
        { Localization::TW("Col.Host"), res.S(156), LVCFMT_LEFT },
        { Localization::TW("Col.Rate"), res.S(96), LVCFMT_RIGHT },
        { Localization::TW("Col.Outbound"), res.S(86), LVCFMT_LEFT }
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
    RebuildKpiSlots();
    FitAllTableColumns();
}

void OverviewView::OnConfigUpdated() {
    RebuildKpiSlots();
    if (visible_) Layout(bounds_);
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
            { 0.28, res.S(134), 0 },
            { 0.34, res.S(172), 0 },
            { 0.10, res.S(64),  res.S(86) },
            { 0.14, res.S(92),  res.S(130) },
            { 0.14, res.S(88),  res.S(126) }
        }, r.right - r.left, res.dpi);
    }
    if (lvLive_) {
        RECT r{};
        GetClientRect(lvLive_, &r);
        VirtualListView::FitColumnsToWidth(lvLive_, {
            { 0.26, res.S(112), res.S(196) },
            { 0.35, res.S(136), 0 },
            { 0.21, res.S(102), res.S(138) },
            { 0.18, res.S(82),  res.S(156) }
        }, r.right - r.left, res.dpi);
    }
}

void OverviewView::Layout(const RECT& rc) {
    bounds_ = rc;
    auto& res = *host_.res;
    int W = rc.right - rc.left;
    int H = rc.bottom - rc.top;
    if (W <= 0 || H <= 0) return;

    int gap = res.S(12);

    // 1. 顶部双联遥测主带：左 63% 历史统计 KPI | 右 37% 集成实时带宽波形
    int heroH = res.S(130);
    int minLiveW = std::min<int>(res.S(310), std::max<int>(res.S(220), (W - gap) * 37 / 100));
    int kpiW = (W - gap) * 63 / 100;
    if (W - gap - kpiW < minLiveW) kpiW = std::max<int>(res.S(320), W - gap - minLiveW);

    rcKpiStrip_ = { rc.left, rc.top, rc.left + kpiW, rc.top + heroH };
    rcLiveHero_ = { rcKpiStrip_.right + gap, rc.top, rc.right, rc.top + heroH };

    if (kpiSlots_.empty()) RebuildKpiSlots();
    int slotCount = std::max<int>(1, static_cast<int>(kpiSlots_.size()));
    int slotW = (rcKpiStrip_.right - rcKpiStrip_.left) / slotCount;
    for (size_t i = 0; i < kpiSlots_.size(); ++i) {
        int sx = rcKpiStrip_.left + static_cast<int>(i) * slotW;
        int ex = (static_cast<int>(i) == slotCount - 1) ? rcKpiStrip_.right : (sx + slotW);
        kpiSlots_[i].rect = { sx, rcKpiStrip_.top, ex, rcKpiStrip_.bottom };
    }

    int liveW = rcLiveHero_.right - rcLiveHero_.left;
    int rateColW = std::clamp<int>(liveW * 42 / 100, res.S(116), res.S(204));
    rcLiveSpark_ = {
        rcLiveHero_.left + rateColW + res.S(12),
        rcLiveHero_.top + res.S(38),
        rcLiveHero_.right - res.S(12),
        rcLiveHero_.bottom - res.S(10)
    };

    // 2. 中部：历史流量时序趋势柱状图
    int trendY = rcKpiStrip_.bottom + gap;
    int trendH = std::clamp<int>((H - heroH - gap * 2) * 28 / 100, res.S(152), res.S(216));
    rcTrendCard_ = { rc.left, trendY, rc.right, trendY + trendH };
    rcTrendPlot_ = {
        rcTrendCard_.left + res.S(14),
        rcTrendCard_.top + res.S(44),
        rcTrendCard_.right - res.S(14),
        rcTrendCard_.bottom - res.S(10)
    };

    // 3. 下半区全高双栏：左 55% 应用流量排行（Top 100） | 右 45% 实时活跃连接（全高铺满，严格不超出 rc.bottom）
    int botY = rcTrendCard_.bottom + gap;
    int botH = std::max<int>(res.S(120), static_cast<int>(rc.bottom - botY));
    int leftW = std::clamp<int>((W - gap) * 55 / 100, res.S(360), std::max<int>(res.S(360), W - gap - res.S(300)));
    rcProcCard_     = { rc.left, botY, rc.left + leftW, botY + botH };
    rcLiveListCard_ = { rcProcCard_.right + gap, botY, rc.right, botY + botH };

    int hdrH = res.S(48);
    int pad = res.S(14);
    int btnW = res.S(112);
    int btnH = res.S(32);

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

    struct OverviewPayload {
        OverviewStats st;
        std::vector<HourlyTrendPoint> trend;
        std::vector<AggregateRow> procs;
        bool hourly = false;
    };

    host_.RunGuarded(
        TaskLane::Query,
        true,
        [startEp, endEp, scope, hourly](TelemetryCoordinator& coord) -> OverviewPayload {
            OverviewPayload p;
            p.st = coord.QueryOverviewMerged(startEp, endEp);
            p.trend = coord.QueryTimeSeriesMerged(startEp, endEp, scope, {}, hourly);
            p.procs = coord.QueryTopByDimensionMerged("process", startEp, endEp, scope, {}, {}, 100);
            p.hourly = hourly;
            return p;
        },
        [this](OverviewPayload p) {
            stats_ = std::move(p.st);
            trendPoints_ = std::move(p.trend);
            trendHourly_ = p.hourly;
            topProcs_ = std::move(p.procs);
            hoveredTrendIdx_ = -1;
            RebuildKpiSlots();
            SyncTopProcList();
            if (visible_) InvalidateRect(host_.hwnd, &bounds_, FALSE);
        });
}

void OverviewView::RefreshLive() {
    liveSummary_ = host_.coordinator->GetLiveSummary("ALL");
    rateHistory_ = host_.coordinator->GetRateHistory("ALL");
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
        InvalidateRect(host_.hwnd, &rcLiveHero_, FALSE);
        RECT liveHdr{ rcLiveListCard_.left, rcLiveListCard_.top, rcLiveListCard_.right, rcLiveListCard_.top + host_.res->S(48) };
        InvalidateRect(host_.hwnd, &liveHdr, FALSE);
    }
}

void OverviewView::RebuildKpiSlots() {
    auto cfg = host_.coordinator->GetConfig();
    int64_t allTotal = std::max<int64_t>(0, stats_.AllTotalBytes());
    int64_t allDown = stats_.proxyDownloadBytes + stats_.directDownloadBytes + stats_.systemDownloadBytes + stats_.rejectDownloadBytes;
    int64_t allUp = stats_.proxyUploadBytes + stats_.directUploadBytes + stats_.systemUploadBytes + stats_.rejectUploadBytes;
    if (allDown + allUp == 0 && allTotal > 0) allDown = allTotal;

    auto pct = [allTotal](int64_t v) -> double {
        return allTotal > 0 ? (static_cast<double>(v) * 100.0 / static_cast<double>(allTotal)) : 0.0;
    };

    std::vector<KpiSlot> slots;
    slots.reserve(4);
    if (cfg.probeMode == ProbeMode::EtwOnly) {
        int64_t sysTotal = stats_.SystemTotalBytes();
        slots.push_back({ {}, "SYSTEM", Localization::TW("Kpi.SystemTotal"), sysTotal, stats_.systemDownloadBytes, stats_.systemUploadBytes, 100.0, true });
        slots.push_back({ {}, "ALL", Localization::TW("Col.Download"), stats_.systemDownloadBytes, stats_.systemDownloadBytes, 0, sysTotal > 0 ? stats_.systemDownloadBytes * 100.0 / sysTotal : 0.0, false });
        slots.push_back({ {}, "ALL", Localization::TW("Col.Upload"), stats_.systemUploadBytes, 0, stats_.systemUploadBytes, sysTotal > 0 ? stats_.systemUploadBytes * 100.0 / sysTotal : 0.0, false });
        slots.push_back({ {}, "ALL", Localization::TW("Kpi.AllTotal"), allTotal, allDown, allUp, 100.0, true });
    } else if (cfg.probeMode == ProbeMode::ProxyOnly) {
        // 移除「规则拦截」无效零流量卡片，保留核心 3 槽均分展示空间
        slots.push_back({ {}, "ALL", Localization::TW("Kpi.AllTotal"), allTotal, allDown, allUp, 100.0, true });
        slots.push_back({ {}, "PROXY", Localization::TW("Kpi.ProxyTotal"), stats_.ProxyTotalBytes(), stats_.proxyDownloadBytes, stats_.proxyUploadBytes, pct(stats_.ProxyTotalBytes()), true });
        slots.push_back({ {}, "DIRECT", Localization::TW("Kpi.DirectTotal"), stats_.DirectTotalBytes(), stats_.directDownloadBytes, stats_.directUploadBytes, pct(stats_.DirectTotalBytes()), true });
    } else {
        slots.push_back({ {}, "ALL", Localization::TW("Kpi.AllTotal"), allTotal, allDown, allUp, 100.0, true });
        slots.push_back({ {}, "PROXY", Localization::TW("Kpi.ProxyTotal"), stats_.ProxyTotalBytes(), stats_.proxyDownloadBytes, stats_.proxyUploadBytes, pct(stats_.ProxyTotalBytes()), true });
        slots.push_back({ {}, "DIRECT", Localization::TW("Kpi.DirectTotal"), stats_.DirectTotalBytes(), stats_.directDownloadBytes, stats_.directUploadBytes, pct(stats_.DirectTotalBytes()), true });
        slots.push_back({ {}, "SYSTEM", Localization::TW("Kpi.SystemTotal"), stats_.SystemTotalBytes(), stats_.systemDownloadBytes, stats_.systemUploadBytes, pct(stats_.SystemTotalBytes()), true });
    }

    if (rcKpiStrip_.right > rcKpiStrip_.left && !slots.empty()) {
        int slotCount = static_cast<int>(slots.size());
        int slotW = (rcKpiStrip_.right - rcKpiStrip_.left) / slotCount;
        for (int i = 0; i < slotCount; ++i) {
            int sx = rcKpiStrip_.left + i * slotW;
            int ex = (i == slotCount - 1) ? rcKpiStrip_.right : (sx + slotW);
            slots[static_cast<size_t>(i)].rect = { sx, rcKpiStrip_.top, ex, rcKpiStrip_.bottom };
        }
    }
    kpiSlots_ = std::move(slots);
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
    PaintKpiStrip(hdc, g);
    PaintLiveHeroCard(hdc, g);
    PaintTrendCard(hdc, g);
    PaintBottomHeaders(hdc, g);
}

void OverviewView::PaintKpiStrip(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    SetBkMode(hdc, TRANSPARENT);

    DrawElevatedCard(g, rcKpiStrip_, res.Sf(6.0f));
    Gdiplus::Pen divPen(ToGpColor(pal.hairline), 1.0f);

    for (size_t i = 0; i < kpiSlots_.size(); ++i) {
        const auto& s = kpiSlots_[i];
        if (s.rect.right <= s.rect.left) continue;

        bool active = s.clickable && EqualsIgnoreCase(host_.state->scope, s.scopeKey);
        bool hov = (static_cast<int>(i) == hoveredKpi_) && s.clickable;
        COLORREF accentCol = ScopeAccentColor(s.scopeKey, pal, acc);

        if (hov && !active) {
            RECT hrc = { s.rect.left + 1, s.rect.top + 1, s.rect.right - 1, s.rect.bottom - 1 };
            DrawRoundRectAA(g, hrc, res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        } else if (active) {
            RECT arc = { s.rect.left + 1, s.rect.top + 1, s.rect.right - 1, s.rect.bottom - 1 };
            DrawRoundRectAA(g, arc, res.Sf(4.0f), ToGpColor(pal.bgSurfaceAlt), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            Gdiplus::SolidBrush topBar(ToGpColor(accentCol));
            g.FillRectangle(&topBar,
                static_cast<float>(s.rect.left + res.S(14)),
                static_cast<float>(s.rect.top + 1),
                static_cast<float>((s.rect.right - s.rect.left) - res.S(28)),
                res.Sf(2.5f));
        }

        if (i > 0) {
            g.DrawLine(&divPen,
                static_cast<float>(s.rect.left), static_cast<float>(s.rect.top + res.S(16)),
                static_cast<float>(s.rect.left), static_cast<float>(s.rect.bottom - res.S(16)));
        }

        int pad = res.S(14);
        HGDIOBJ oldF = SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, active ? accentCol : pal.textSecondary);
        RECT tr = { s.rect.left + pad, s.rect.top + res.S(14), s.rect.right - res.S(64), s.rect.top + res.S(38) };
        DrawTextW(hdc, s.title.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

        SelectObject(hdc, res.fontBadge);
        SetTextColor(hdc, active ? pal.textPrimary : pal.textMuted);
        std::wstring pctTxt = FormatSharePercentW(s.sharePct);
        RECT pr = { s.rect.right - res.S(64), s.rect.top + res.S(14), s.rect.right - pad, s.rect.top + res.S(38) };
        DrawTextW(hdc, pctTxt.c_str(), -1, &pr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

        SelectObject(hdc, res.fontKpiSm);
        SetTextColor(hdc, pal.textPrimary);
        std::wstring valTxt = FormatBytesW(s.totalBytes);
        RECT vr = { s.rect.left + pad, s.rect.top + res.S(42), s.rect.right - pad, s.rect.top + res.S(84) };
        DrawTextW(hdc, valTxt.c_str(), -1, &vr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

        int subY1 = s.rect.bottom - res.S(34);
        int subY2 = s.rect.bottom - res.S(12);
        std::wstring dnStr = L"↓ " + FormatBytesW(s.downBytes);
        std::wstring upStr = L"↑ " + FormatBytesW(s.upBytes);
        SelectObject(hdc, res.fontSmallBold);
        SIZE dsz{};
        GetTextExtentPoint32W(hdc, dnStr.c_str(), static_cast<int>(dnStr.size()), &dsz);
        int dnEnd = std::min<int>(s.rect.left + pad + dsz.cx + res.S(2), s.rect.right - pad);
        RECT dr = { s.rect.left + pad, subY1, dnEnd, subY2 };
        SetTextColor(hdc, pal.textPrimary);
        DrawTextW(hdc, dnStr.c_str(), -1, &dr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

        if (dnEnd + res.S(8) < s.rect.right - pad) {
            SelectObject(hdc, res.fontSmall);
            RECT ur = { dnEnd + res.S(8), subY1, s.rect.right - pad, subY2 };
            SetTextColor(hdc, pal.textSecondary);
            DrawTextW(hdc, upStr.c_str(), -1, &ur, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        }
        SelectObject(hdc, oldF);
    }
}

void OverviewView::PaintLiveHeroCard(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    SetBkMode(hdc, TRANSPARENT);

    DrawElevatedCard(g, rcLiveHero_, res.Sf(6.0f));
    int pad = res.S(14);
    int splitX = rcLiveSpark_.left - res.S(10);

    HGDIOBJ oldF = SelectObject(hdc, res.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring title = Localization::TW("Overview.LiveBandwidth");
    SIZE tsz{};
    GetTextExtentPoint32W(hdc, title.c_str(), static_cast<int>(title.size()), &tsz);
    RECT tr = { rcLiveHero_.left + pad, rcLiveHero_.top + res.S(10), rcLiveHero_.left + pad + tsz.cx + res.S(6), rcLiveHero_.top + res.S(34) };
    DrawTextW(hdc, title.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

    SelectObject(hdc, res.fontSmall);
    SetTextColor(hdc, pal.textMuted);
    std::wstring activeTxt = Localization::F1W("Overview.ActiveBadge", std::to_wstring(liveSummary_.activeConnections));
    RECT ar = { tr.right + res.S(6), rcLiveHero_.top + res.S(11), rcLiveHero_.right - pad, rcLiveHero_.top + res.S(34) };
    DrawTextW(hdc, activeTxt.c_str(), -1, &ar, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

    SelectObject(hdc, res.fontKpiSm);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring dnTxt = L"↓ " + FormatRateW(liveSummary_.liveDownloadBps);
    RECT drc = { rcLiveHero_.left + pad, rcLiveHero_.top + res.S(42), splitX - res.S(4), rcLiveHero_.top + res.S(78) };
    DrawTextW(hdc, dnTxt.c_str(), -1, &drc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

    SelectObject(hdc, res.fontRegular);
    SetTextColor(hdc, pal.textSecondary);
    std::wstring upTxt = L"↑ " + FormatRateW(liveSummary_.liveUploadBps);
    RECT urc = { rcLiveHero_.left + pad, rcLiveHero_.top + res.S(82), splitX - res.S(4), rcLiveHero_.bottom - res.S(12) };
    DrawTextW(hdc, upTxt.c_str(), -1, &urc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

    Gdiplus::Pen divPen(ToGpColor(pal.hairline), 1.0f);
    g.DrawLine(&divPen,
        static_cast<float>(splitX), static_cast<float>(rcLiveHero_.top + res.S(40)),
        static_cast<float>(splitX), static_cast<float>(rcLiveHero_.bottom - res.S(12)));

    SelectObject(hdc, oldF);
    SparklineChart::Draw(hdc, g, rcLiveSpark_, rateHistory_, res, hoveredLiveSpark_);
}

void OverviewView::PaintTrendCard(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    DrawElevatedCard(g, rcTrendCard_, res.Sf(6.0f));
    SetBkMode(hdc, TRANSPARENT);

    int pad = res.S(14);
    HGDIOBJ oldF = SelectObject(hdc, res.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring title = Localization::TW("Overview.TrendTitle");
    SIZE tsz{};
    GetTextExtentPoint32W(hdc, title.c_str(), static_cast<int>(title.size()), &tsz);
    RECT tr = { rcTrendCard_.left + pad, rcTrendCard_.top + res.S(10), rcTrendCard_.left + pad + tsz.cx + res.S(8), rcTrendCard_.top + res.S(36) };
    DrawTextW(hdc, title.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

    SelectObject(hdc, res.fontSmall);
    std::wstring meta = Localization::TW(trendHourly_ ? "Overview.TrendHourly" : "Overview.TrendDaily");
    SetTextColor(hdc, pal.textMuted);
    RECT hr = { tr.right + res.S(4), rcTrendCard_.top + res.S(11), rcTrendCard_.right - res.S(250), rcTrendCard_.top + res.S(35) };
    if (hr.right > hr.left + res.S(40)) {
        DrawTextW(hdc, meta.c_str(), -1, &hr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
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
        RECT lr = { textL, rcTrendCard_.top + res.S(11), lx, rcTrendCard_.top + res.S(35) };
        SetTextColor(hdc, pal.textSecondary);
        DrawTextW(hdc, legends[i].label.c_str(), -1, &lr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        Gdiplus::SolidBrush swBr(ToGpColor(legends[i].color));
        Gdiplus::GraphicsPath sp;
        AddRoundRectPath(sp, static_cast<float>(textL - res.S(16)), static_cast<float>(rcTrendCard_.top + res.S(21)), res.Sf(11.0f), res.Sf(4.5f), res.Sf(2.2f));
        g.FillPath(&swBr, &sp);
        lx = textL - res.S(26);
    }
    SelectObject(hdc, oldF);

    TrendBarChart::Draw(hdc, g, rcTrendPlot_, trendPoints_, res, hoveredTrendIdx_, trendHits_);
}

void OverviewView::PaintBottomHeaders(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    int pad = res.S(14);
    int hdrH = res.S(48);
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

    if (!topProcs_.empty() && procMaxR > pr.right + res.S(36)) {
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textMuted);
        std::wstring cnt = Localization::F1W("Overview.ResultCount", std::to_wstring(topProcs_.size()));
        RECT pcr = { pr.right + res.S(6), rcProcCard_.top, procMaxR, rcProcCard_.top + hdrH };
        DrawTextW(hdc, cnt.c_str(), -1, &pcr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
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

    if (liveMaxR > lr.right + res.S(24)) {
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, liveConns_.empty() ? pal.textMuted : acc.base);
        std::wstring liveCnt = std::to_wstring(liveSummary_.activeConnections);
        RECT lcr = { lr.right + res.S(6), rcLiveListCard_.top, liveMaxR, rcLiveListCard_.top + hdrH };
        DrawTextW(hdc, liveCnt.c_str(), -1, &lcr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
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
        host_.onNavigate(1);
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
            int sel = ListView_GetNextItem(lvTopProc_, -1, LVNI_SELECTED);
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
                            dispBuf_ = FormatBytesW(c.TotalBytes());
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
            int sel = ListView_GetNextItem(lvLive_, -1, LVNI_SELECTED);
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
    bool changed = false;

    int nk = -1;
    for (size_t i = 0; i < kpiSlots_.size(); ++i) {
        if (kpiSlots_[i].clickable && PtIn(kpiSlots_[i].rect, pt)) { nk = static_cast<int>(i); break; }
    }
    if (nk != hoveredKpi_) { hoveredKpi_ = nk; changed = true; }

    int nls = SparklineChart::HitTestSlot(rcLiveSpark_, pt);
    if (nls != hoveredLiveSpark_) {
        hoveredLiveSpark_ = nls;
        InvalidateRect(host_.hwnd, &rcLiveHero_, FALSE);
    }

    int nt = TrendBarChart::HitTest(trendHits_, pt);
    if (nt != hoveredTrendIdx_) {
        hoveredTrendIdx_ = nt;
        InvalidateRect(host_.hwnd, &rcTrendCard_, FALSE);
    }

    if (changed) InvalidateRect(host_.hwnd, &rcKpiStrip_, FALSE);
    return changed;
}

void OverviewView::HandleMouseLeave() {
    bool dirty = (hoveredKpi_ != -1 || hoveredLiveSpark_ != -1 || hoveredTrendIdx_ != -1);
    hoveredKpi_ = -1;
    hoveredLiveSpark_ = -1;
    hoveredTrendIdx_ = -1;
    if (dirty && visible_) InvalidateRect(host_.hwnd, &bounds_, FALSE);
}

bool OverviewView::HandleLButtonDown(POINT pt) {
    if (!visible_) return false;

    for (const auto& s : kpiSlots_) {
        if (s.clickable && PtIn(s.rect, pt)) {
            host_.onScopeChanged(s.scopeKey);
            return true;
        }
    }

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
        std::wstring label = Utf8ToWide(trendHourly_ ? LocalHourBucketFromEpoch(p.bucketEpoch) : p.label);
        host_.onZoomTimeInterval(startEp, endEp, label);
        return true;
    }
    return false;
}

bool OverviewView::HandleSetCursor(POINT clientPt) {
    if (!visible_) return false;
    for (const auto& s : kpiSlots_) {
        if (s.clickable && PtIn(s.rect, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    }
    if (TrendBarChart::HitTest(trendHits_, clientPt) >= 0) {
        SetCursor(LoadCursorW(nullptr, IDC_HAND));
        return true;
    }
    return false;
}

} // namespace tl
