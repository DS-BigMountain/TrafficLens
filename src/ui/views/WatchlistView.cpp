#include "WatchlistView.h"
#include "../../probes/WatchRuleMatcher.h"
#include "../../services/Localization.h"
#include "../../services/ProcessPathService.h"
#include "../ThemeManager.h"
#include "../UiHelpers.h"
#include "../VectorGraphics.h"
#include "../dialogs/AppDialogs.h"
#include "../widgets/HoverTooltip.h"
#include <algorithm>
#include <cstdio>

namespace tl {

namespace {

std::wstring FormatAlertSpec(const WatchRule& r) {
    std::wstring out;
    if (r.dailyQuotaBytes > 0) {
        out = FormatBytesW(r.dailyQuotaBytes);
    }
    if (r.rateAlertBps > 0) {
        if (!out.empty()) out += L" · ";
        out += FormatRateW(r.rateAlertBps);
    }
    return out.empty() ? L"-" : out;
}

} // namespace

WatchlistView::WatchlistView(ViewHost& host) : host_(host) {}

WatchlistView::~WatchlistView() {
    if (latestRulesGen_) latestRulesGen_->fetch_add(1, std::memory_order_relaxed);
    if (latestDetailGen_) latestDetailGen_->fetch_add(1, std::memory_order_relaxed);
}

void WatchlistView::SaveColumnWidths() const {
    if (lvRules_ && host_.onSaveColumnWidths && VirtualListView::HasUserCustomizedColumns(lvRules_)) {
        host_.onSaveColumnWidths("watch_rules_v5", lvRules_);
    }
    if (lvDetail_ && host_.onSaveColumnWidths && VirtualListView::HasUserCustomizedColumns(lvDetail_)) {
        host_.onSaveColumnWidths("watch_detail_v5", lvDetail_);
    }
}

void WatchlistView::CreateControls() {
    auto& res = *host_.res;
    lvRules_ = VirtualListView::Create(host_.hwnd, host_.hInst, kIdRulesList, res, host_.rowHeightImgList);
    VirtualListView::SetColumns(lvRules_, {
        { L"", res.S(32), LVCFMT_CENTER },
        { Localization::TW("Col.RuleName"), res.S(140), LVCFMT_LEFT },
        { Localization::TW("Col.Condition"), res.S(160), LVCFMT_LEFT },
        { Localization::TW("Col.Alert"), res.S(82), LVCFMT_LEFT },
        { Localization::TW("Col.ActiveCount"), res.S(52), LVCFMT_RIGHT },
        { Localization::TW("Col.DownRate"), res.S(96), LVCFMT_RIGHT },
        { Localization::TW("Col.UpRate"), res.S(96), LVCFMT_RIGHT },
        { Localization::TW("Col.PeriodTotal"), res.S(92), LVCFMT_RIGHT },
        { Localization::TW("Col.Share"), res.S(60), LVCFMT_RIGHT },
        { Localization::TW("Col.Download"), res.S(90), LVCFMT_RIGHT },
        { Localization::TW("Col.Upload"), res.S(90), LVCFMT_RIGHT }
    });
    auto savedCfg = host_.coordinator->GetConfig();
    if (savedCfg.columnWidths.count("watch_rules_v5") > 0 && host_.onApplySavedColumnWidths) {
        host_.onApplySavedColumnWidths("watch_rules_v5", lvRules_);
        VirtualListView::MarkUserCustomizedColumns(lvRules_, true);
    }
    VirtualListView::UpdateSortArrows(lvRules_, host_.state->watchSort);
    VirtualListView::SetCellTooltipProvider(lvRules_, [this](int row, int col) -> std::wstring {
        if (row < 0 || row >= static_cast<int>(rules_.size())) return {};
        const auto& r = rules_[static_cast<size_t>(row)];
        switch (col) {
            case 1: return Utf8ToWide(CompiledWatchRule::LocalizedDisplayName(r.rule));
            case 2: return Utf8ToWide(r.TargetSummary());
            case 3: {
                std::wstring a = FormatAlertSpec(r.rule);
                return (a == L"-") ? std::wstring{} : a;
            }
            case 4: return std::to_wstring(r.activeMatchCount);
            case 5: return r.liveDownloadBps > 0 ? FormatRateW(r.liveDownloadBps) : std::wstring{};
            case 6: return r.liveUploadBps > 0 ? FormatRateW(r.liveUploadBps) : std::wstring{};
            case 7: return FormatBytesW(r.TotalBytes());
            case 8: return FormatSharePercentW(r.sharePercent);
            case 9: return FormatBytesW(r.downloadBytes);
            case 10: return FormatBytesW(r.uploadBytes);
            default: return {};
        }
    });

    lvDetail_ = VirtualListView::Create(host_.hwnd, host_.hInst, kIdDetailList, res, host_.rowHeightImgList);
    VirtualListView::SetColumns(lvDetail_, {
        { Localization::TW("Col.Type"), res.S(80), LVCFMT_LEFT },
        { Localization::TW("Col.Process"), res.S(124), LVCFMT_LEFT },
        { Localization::TW("Col.Host"), res.S(168), LVCFMT_LEFT },
        { Localization::TW("Col.Endpoint"), res.S(126), LVCFMT_LEFT },
        { Localization::TW("Col.Protocol"), res.S(54), LVCFMT_CENTER },
        { Localization::TW("Col.Rule"), res.S(120), LVCFMT_LEFT },
        { Localization::TW("Col.Outbound"), res.S(98), LVCFMT_LEFT },
        { Localization::TW("Col.Total"), res.S(96), LVCFMT_RIGHT },
        { Localization::TW("Col.Download"), res.S(96), LVCFMT_RIGHT },
        { Localization::TW("Col.Upload"), res.S(90), LVCFMT_RIGHT }
    });
    if (savedCfg.columnWidths.count("watch_detail_v5") > 0 && host_.onApplySavedColumnWidths) {
        host_.onApplySavedColumnWidths("watch_detail_v5", lvDetail_);
        VirtualListView::MarkUserCustomizedColumns(lvDetail_, true);
    }
    VirtualListView::UpdateSortArrows(lvDetail_, host_.state->watchDetailSort);
    VirtualListView::SetCellTooltipProvider(lvDetail_, [this](int row, int col) -> std::wstring {
        auto formatProcWithPath = [](const std::string& proc) -> std::wstring {
            std::wstring p = Utf8ToWide(proc);
            std::wstring fullPath = ProcessPathService::LookupCachedPathOnly(proc);
            if (!fullPath.empty() && _wcsicmp(fullPath.c_str(), p.c_str()) != 0) {
                p += L"\n" + fullPath;
            }
            return p;
        };
        if (host_.state->watchDetailLiveMode) {
            if (row < 0 || row >= static_cast<int>(filteredLiveFlows_.size())) return {};
            const auto& c = filteredLiveFlows_[static_cast<size_t>(row)];
            switch (col) {
                case 0: return Utf8ToWide(c.trafficType);
                case 1: return formatProcWithPath(c.process);
                case 2: return c.host.empty() ? std::wstring{} : Utf8ToWide(c.host);
                case 3: return Utf8ToWide(c.EndpointDisplay());
                case 4: return Utf8ToWide(c.protocol);
                case 5: return c.rule.empty() ? std::wstring{} : Utf8ToWide(c.rule);
                case 6: return Utf8ToWide(c.chainSummary.empty() ? c.outbound : c.chainSummary);
                case 7: return c.downloadRateBps > 0 ? FormatRateW(c.downloadRateBps) : std::wstring{};
                case 8: return c.uploadRateBps > 0 ? FormatRateW(c.uploadRateBps) : std::wstring{};
                case 9: return FormatBytesW(c.TotalBytes());
                default: return {};
            }
        }
        if (row < 0 || row >= static_cast<int>(filteredHistoryFlows_.size())) return {};
        const auto& f = filteredHistoryFlows_[static_cast<size_t>(row)];
        switch (col) {
            case 0: return Utf8ToWide(f.trafficType);
            case 1: return formatProcWithPath(f.process);
            case 2: return f.host.empty() ? std::wstring{} : Utf8ToWide(f.host);
            case 3: return Utf8ToWide(f.EndpointText());
            case 4: return Utf8ToWide(f.protocol);
            case 5: return f.rule.empty() ? std::wstring{} : Utf8ToWide(f.rule);
            case 6: return Utf8ToWide(f.outbound);
            case 7: return FormatBytesW(f.TotalBytes());
            case 8: return FormatBytesW(f.downloadBytes);
            case 9: return FormatBytesW(f.uploadBytes);
            default: return {};
        }
    });

    auto mkBtn = [&](int id, const char* key) {
        HWND b = CreateWindowExW(
            0, L"BUTTON", Localization::TW(key).c_str(),
            WS_CHILD | BS_OWNERDRAW | WS_TABSTOP,
            0, 0, 80, 28, host_.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), host_.hInst, nullptr);
        InstallModernButtonSubclass(b);
        return b;
    };
    btnAdd_ = mkBtn(kIdBtnAdd, "Watch.Add");
    btnEdit_ = mkBtn(kIdBtnEdit, "Watch.Edit");
    btnDelete_ = mkBtn(kIdBtnDelete, "Watch.Delete");
    btnReset_ = mkBtn(kIdBtnResetPresets, "Watch.ResetPresets");

    editDetailSearch_ = CreateWindowExW(
        0, L"EDIT", Utf8ToWide(host_.state->watchDetailSearch).c_str(),
        WS_CHILD | ES_AUTOHSCROLL | WS_TABSTOP,
        0, 0, 180, 22, host_.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdDetailSearch)), host_.hInst, nullptr);
    SendMessageW(editDetailSearch_, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
    SendMessageW(editDetailSearch_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("Watch.DetailSearch").c_str()));
}

void WatchlistView::SetVisible(bool visible) {
    visible_ = visible;
    int sw = visible ? SW_SHOW : SW_HIDE;
    if (lvRules_) ShowWindow(lvRules_, sw);
    if (lvDetail_) ShowWindow(lvDetail_, sw);
    if (btnAdd_) ShowWindow(btnAdd_, sw);
    if (btnEdit_) ShowWindow(btnEdit_, sw);
    if (btnDelete_) ShowWindow(btnDelete_, sw);
    if (btnReset_) ShowWindow(btnReset_, sw);
    if (editDetailSearch_) ShowWindow(editDetailSearch_, sw);
}

void WatchlistView::ApplyThemeAndLanguage() {
    auto& res = *host_.res;
    if (lvRules_) {
        VirtualListView::ApplyTheme(lvRules_, res, host_.rowHeightImgList);
        VirtualListView::UpdateColumnHeaders(lvRules_, {
            L"",
            Localization::TW("Col.RuleName"),
            Localization::TW("Col.Condition"),
            Localization::TW("Col.Alert"),
            Localization::TW("Col.ActiveCount"),
            Localization::TW("Col.DownRate"),
            Localization::TW("Col.UpRate"),
            Localization::TW("Col.PeriodTotal"),
            Localization::TW("Col.Share"),
            Localization::TW("Col.Download"),
            Localization::TW("Col.Upload")
        });
        VirtualListView::UpdateSortArrows(lvRules_, host_.state->watchSort);
    }
    if (lvDetail_) {
        VirtualListView::ApplyTheme(lvDetail_, res, host_.rowHeightImgList);
        UpdateDetailHeaders();
        VirtualListView::UpdateSortArrows(lvDetail_, host_.state->watchDetailSort);
    }
    if (btnAdd_) SetWindowTextW(btnAdd_, Localization::TW("Watch.Add").c_str());
    if (btnEdit_) SetWindowTextW(btnEdit_, Localization::TW("Watch.Edit").c_str());
    if (btnDelete_) SetWindowTextW(btnDelete_, Localization::TW("Watch.Delete").c_str());
    if (btnReset_) SetWindowTextW(btnReset_, Localization::TW("Watch.ResetPresets").c_str());
    if (editDetailSearch_) {
        SendMessageW(editDetailSearch_, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
        SendMessageW(editDetailSearch_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("Watch.DetailSearch").c_str()));
    }
    if (visible_) {
        Layout(bounds_);
        InvalidateRect(host_.hwnd, &bounds_, FALSE);
    }
}

void WatchlistView::OnConfigUpdated() {
    if (visible_) {
        Layout(bounds_);
        InvalidateRect(host_.hwnd, &bounds_, FALSE);
    }
}

void WatchlistView::UpdateDetailHeaders() {
    if (!lvDetail_) return;
    if (host_.state->watchDetailLiveMode) {
        VirtualListView::UpdateColumnHeaders(lvDetail_, {
            Localization::TW("Col.Type"),
            Localization::TW("Col.Process"),
            Localization::TW("Col.Host"),
            Localization::TW("Col.Endpoint"),
            Localization::TW("Col.Protocol"),
            Localization::TW("Col.Rule"),
            Localization::TW("Col.Outbound"),
            Localization::TW("Col.DownRate"),
            Localization::TW("Col.UpRate"),
            Localization::TW("Col.Total")
        });
    } else {
        VirtualListView::UpdateColumnHeaders(lvDetail_, {
            Localization::TW("Col.Type"),
            Localization::TW("Col.Process"),
            Localization::TW("Col.Host"),
            Localization::TW("Col.Endpoint"),
            Localization::TW("Col.Protocol"),
            Localization::TW("Col.Rule"),
            Localization::TW("Col.Outbound"),
            Localization::TW("Col.Total"),
            Localization::TW("Col.Download"),
            Localization::TW("Col.Upload")
        });
    }
}

void WatchlistView::InvalidateIcons() {
    if (visible_ && lvDetail_) InvalidateRect(lvDetail_, nullptr, FALSE);
}

void WatchlistView::Layout(const RECT& rc) {
    bounds_ = rc;
    auto& res = *host_.res;
    int W = rc.right - rc.left;
    int H = rc.bottom - rc.top;
    if (W <= 0 || H <= 0) return;

    int gap = res.S(10);
    int pad = res.S(12);
    int hdrH = res.S(44);

    int availH = std::max<int>(0, H - gap);
    int minCardH = res.S(110);
    int topH = 0;
    if (availH >= minCardH * 2) {
        topH = std::clamp<int>(availH * 46 / 100, minCardH, availH - minCardH);
    } else {
        topH = availH / 2;
    }
    LONG rulesBottom = std::min<LONG>(rc.bottom, rc.top + topH);
    LONG detailTop = std::min<LONG>(rc.bottom, rulesBottom + gap);
    rcRulesCard_ = { rc.left, rc.top, rc.right, rulesBottom };
    rcDetailCard_ = { rc.left, detailTop, rc.right, rc.bottom };

    // 顶部规则卡右侧按钮排布
    int btnH = res.S(30);
    int btnY = rcRulesCard_.top + (hdrH - btnH) / 2;
    int rx = rcRulesCard_.right - pad;
    auto placeBtnRight = [&](HWND b, int w) -> RECT {
        rx -= w;
        RECT r{ rx, btnY, rx + w, btnY + btnH };
        if (b) VirtualListView::SetChildRect(b, r.left, r.top, w, btnH);
        rx -= res.S(6);
        return r;
    };
    placeBtnRight(btnReset_, res.S(98));
    placeBtnRight(btnDelete_, res.S(74));
    placeBtnRight(btnEdit_, res.S(74));
    rcBtnAdd_ = placeBtnRight(btnAdd_, res.S(98));

    if (lvRules_) {
        int lvW = std::max(10, W - res.S(2));
        VirtualListView::SetChildRect(lvRules_,
            rcRulesCard_.left + res.S(1),
            rcRulesCard_.top + hdrH,
            lvW,
            std::max(0, static_cast<int>(rcRulesCard_.bottom - rcRulesCard_.top - hdrH - res.S(2))));
        VirtualListView::FitColumnsToWidth(lvRules_, {
            { 0.00, res.S(34),  res.S(34) },  // Checkbox (fixed)
            { 0.22, res.S(102), 0 },          // Rule Name
            { 0.24, res.S(112), 0 },          // Condition
            { 0.08, res.S(72),  res.S(130) }, // Alert
            { 0.00, res.S(56),  res.S(56) },  // Active count (fixed)
            { 0.09, res.S(80),  res.S(120) }, // Down Rate
            { 0.09, res.S(80),  res.S(118) }, // Up Rate
            { 0.10, res.S(82),  res.S(124) }, // Period Total
            { 0.00, res.S(56),  res.S(56) },  // Share % (fixed)
            { 0.09, res.S(78),  res.S(118) }, // Download
            { 0.09, res.S(78),  res.S(114) }  // Upload
        }, lvW, res.dpi);
    }

    // 底部命中明细卡头部：[历史明细 | 实时活跃] + 搜索框
    int searchW = std::clamp(W / 4, res.S(168), res.S(250));
    int ctlH = res.S(30);
    int dy = rcDetailCard_.top + (hdrH - ctlH) / 2;
    rcDetailSearchBox_ = { rcDetailCard_.right - pad - searchW, dy, rcDetailCard_.right - pad, dy + ctlH };
    int clrSz = res.S(18);
    rcDetailSearchClear_ = { rcDetailSearchBox_.right - res.S(6) - clrSz, dy + (ctlH - clrSz) / 2, rcDetailSearchBox_.right - res.S(6), dy + (ctlH + clrSz) / 2 };

    int modeW = res.S(84);
    {
        HDC hdc = GetDC(host_.hwnd);
        HGDIOBJ oldF = hdc ? SelectObject(hdc, res.fontSmallBold ? res.fontSmallBold : res.fontSmall) : nullptr;
        auto measureModeW = [&](const char* key) {
            std::wstring txt = Localization::TW(key);
            SIZE sz{ res.S(64), res.S(14) };
            if (hdc) DWriteGetTextExtent(hdc, txt.c_str(), static_cast<int>(txt.size()), &sz);
            return static_cast<int>(sz.cx) + res.S(20);
        };
        modeW = std::max<int>(res.S(74), std::max(measureModeW("Watch.DetailHistory"), measureModeW("Watch.DetailLive")));
        if (hdc) {
            if (oldF) SelectObject(hdc, oldF);
            ReleaseDC(host_.hwnd, hdc);
        }
    }
    rcModeLive_ = { rcDetailSearchBox_.left - res.S(8) - modeW, dy, rcDetailSearchBox_.left - res.S(8), dy + ctlH };
    rcModeHist_ = { rcModeLive_.left - res.S(3) - modeW, dy, rcModeLive_.left - res.S(3), dy + ctlH };

    UpdateDetailSearchEditRect();

    if (lvDetail_) {
        int lvW = std::max(10, W - res.S(2));
        VirtualListView::SetChildRect(lvDetail_,
            rcDetailCard_.left + res.S(1),
            rcDetailCard_.top + hdrH,
            lvW,
            std::max(0, static_cast<int>(rcDetailCard_.bottom - rcDetailCard_.top - hdrH - res.S(2))));
        VirtualListView::FitColumnsToWidth(lvDetail_, {
            { 0.00, res.S(64),  res.S(64) },  // Type (fixed)
            { 0.14, res.S(96),  res.S(196) }, // Process
            { 0.22, res.S(116), 0 },          // Host
            { 0.16, res.S(98),  0 },          // Endpoint
            { 0.00, res.S(44),  res.S(44) },  // Proto (fixed)
            { 0.13, res.S(82),  0 },          // Rule
            { 0.11, res.S(78),  res.S(176) }, // Outbound
            { 0.08, res.S(80),  res.S(120) }, // Total / DownRate
            { 0.08, res.S(80),  res.S(118) }, // Download / UpRate
            { 0.08, res.S(78),  res.S(114) }  // Upload / Total
        }, lvW, res.dpi);
    }
}

void WatchlistView::UpdateDetailSearchEditRect() {
    if (!editDetailSearch_ || rcDetailSearchBox_.right <= rcDetailSearchBox_.left) return;
    auto& res = *host_.res;
    int ctlH = rcDetailSearchBox_.bottom - rcDetailSearchBox_.top;
    int editH = res.S(20);
    int editLeft = rcDetailSearchBox_.left + res.S(24);
    int editRight = host_.state->watchDetailSearch.empty()
        ? (rcDetailSearchBox_.right - res.S(10))
        : (rcDetailSearchClear_.left - res.S(4));
    VirtualListView::SetChildRect(editDetailSearch_,
        editLeft,
        rcDetailSearchBox_.top + (ctlH - editH) / 2,
        std::max(30, editRight - editLeft),
        editH);
}

void WatchlistView::RebuildCompiledMatchers() {
    compiledRules_.clear();
    compiledRules_.reserve(rules_.size());
    for (const auto& r : rules_) {
        compiledRules_.emplace_back(r.rule);
    }
}

void WatchlistView::RequestDbRefresh() {
    auto spec = host_.state->BuildTimeRangeSpec();
    auto [startEp, endEp] = ResolveTimeRangeEpochs(spec);
    std::string scope = host_.state->scope;

    uint64_t reqGen = ++rulesGen_;
    auto latestGen = latestRulesGen_;
    if (latestGen) latestGen->store(reqGen, std::memory_order_relaxed);
    auto token = host_.lifecycleToken;

    struct WatchRefreshPayload {
        bool valid = false;
        std::vector<WatchStatRow> stats;
        OverviewStats ov;
    };

    host_.RunGuardedKeyed(
        TaskLane::Query,
        "watch_rules",
        [reqGen, latestGen, token, startEp, endEp, scope](TelemetryCoordinator& coord) -> WatchRefreshPayload {
            WatchRefreshPayload p;
            auto isStale = [&]() {
                return !token || !token->IsAlive() || (latestGen && latestGen->load(std::memory_order_relaxed) != reqGen);
            };
            if (isStale()) return p;
            p.stats = coord.ComputeWatchStatsEpoch(startEp, endEp, scope);
            if (isStale()) return p;
            p.ov = coord.QueryOverviewMerged(startEp, endEp);
            if (isStale()) return p;
            p.valid = true;
            return p;
        },
        [this, reqGen, startEp, endEp, scope](WatchRefreshPayload p) {
            if (!p.valid || reqGen != rulesGen_) return;
            auto curSpec = host_.state->BuildTimeRangeSpec();
            auto [curStart, curEnd] = ResolveTimeRangeEpochs(curSpec);
            if (curStart != startEp || curEnd != endEp || host_.state->scope != scope) return;

            if (host_.onOverviewStatsUpdated) host_.onOverviewStatsUpdated(p.ov);
            rules_ = std::move(p.stats);
            SortRules();
            if (!rules_.empty() && FindSelectedRule() == nullptr) {
                host_.state->selectedWatchRuleId = rules_[0].rule.id;
            }
            SyncRulesList(host_.state->selectedWatchRuleId);
            RequestDetailRefresh();
            if (visible_) InvalidateRect(host_.hwnd, &bounds_, FALSE);
        });
}

void WatchlistView::RefreshLive() {
    // 实时刷新各规则活跃连接数、速率与告警状态（复用已预编译匹配器，零重复构造）
    if (compiledRules_.size() != rules_.size()) {
        RebuildCompiledMatchers();
    }
    auto conns = host_.coordinator->GetLiveConnections();
    std::string scope = host_.state->scope;
    for (size_t i = 0; i < rules_.size(); ++i) {
        auto& r = rules_[i];
        r.activeMatchCount = 0;
        r.liveDownloadBps = 0;
        r.liveUploadBps = 0;
        if (!r.rule.enabled) continue;
        const auto& matcher = compiledRules_[i];
        for (const auto& c : conns) {
            if (scope != "ALL" && !EqualsIgnoreCase(c.trafficType, scope)) continue;
            if (matcher.Matches(c.destIp, c.destPort, c.protocol, c.process, c.host, c.outbound)) {
                r.activeMatchCount++;
                r.liveDownloadBps += c.downloadRateBps;
                r.liveUploadBps += c.uploadRateBps;
            }
        }
        r.rateAlertActive = (r.rule.rateAlertBps > 0) && ((r.liveDownloadBps + r.liveUploadBps) >= r.rule.rateAlertBps);
    }
    if (visible_ && lvRules_) InvalidateRect(lvRules_, nullptr, FALSE);

    if (host_.state->watchDetailLiveMode) {
        int selIdx = FindSelectedRuleIndex();
        filteredLiveFlows_.clear();
        if (selIdx >= 0 && selIdx < static_cast<int>(compiledRules_.size())) {
            const auto& matcher = compiledRules_[static_cast<size_t>(selIdx)];
            for (const auto& c : conns) {
                if (scope != "ALL" && !EqualsIgnoreCase(c.trafficType, scope)) continue;
                if (matcher.Matches(c.destIp, c.destPort, c.protocol, c.process, c.host, c.outbound)) {
                    filteredLiveFlows_.push_back(c);
                }
            }
        }
        FilterAndSortDetail();
        SyncDetailList();
    }
}

int WatchlistView::FindSelectedRuleIndex() const {
    for (size_t i = 0; i < rules_.size(); ++i) {
        if (rules_[i].rule.id == host_.state->selectedWatchRuleId) return static_cast<int>(i);
    }
    return -1;
}

const WatchStatRow* WatchlistView::FindSelectedRule() const {
    int idx = FindSelectedRuleIndex();
    return (idx >= 0) ? &rules_[static_cast<size_t>(idx)] : nullptr;
}

void WatchlistView::RequestDetailRefresh() {
    uint64_t reqGen = ++detailGen_;
    auto latestGen = latestDetailGen_;
    if (latestGen) latestGen->store(reqGen, std::memory_order_relaxed);

    if (host_.state->watchDetailLiveMode) {
        UpdateDetailHeaders();
        RefreshLive();
        if (visible_) InvalidateRect(host_.hwnd, &rcDetailCard_, FALSE);
        return;
    }

    UpdateDetailHeaders();
    const auto* sel = FindSelectedRule();
    if (!sel) {
        rawHistoryFlows_.clear();
        filteredHistoryFlows_.clear();
        SyncDetailList();
        if (visible_) InvalidateRect(host_.hwnd, &rcDetailCard_, FALSE);
        return;
    }

    WatchRule ruleCopy = sel->rule;
    std::string ruleId = ruleCopy.id;
    auto spec = host_.state->BuildTimeRangeSpec();
    auto [startEp, endEp] = ResolveTimeRangeEpochs(spec);
    std::string scope = host_.state->scope;
    auto token = host_.lifecycleToken;

    struct DetailPayload {
        bool valid = false;
        std::vector<DetailedFlowRow> flows;
    };

    host_.RunGuardedKeyed(
        TaskLane::Query,
        "watch_detail",
        [reqGen, latestGen, token, ruleCopy = std::move(ruleCopy), startEp, endEp, scope](TelemetryCoordinator& coord) -> DetailPayload {
            DetailPayload out;
            auto isStale = [&]() {
                return !token || !token->IsAlive() || (latestGen && latestGen->load(std::memory_order_relaxed) != reqGen);
            };
            if (isStale()) return out;
            out.flows = coord.GetWatchMatchedFlowsEpoch(ruleCopy, startEp, endEp, scope);
            if (isStale()) return out;
            out.valid = true;
            return out;
        },
        [this, reqGen, ruleId = std::move(ruleId), startEp, endEp, scope](DetailPayload out) {
            if (!out.valid || reqGen != detailGen_) return;
            if (host_.state->selectedWatchRuleId != ruleId || host_.state->watchDetailLiveMode) return;
            auto curSpec = host_.state->BuildTimeRangeSpec();
            auto [curStart, curEnd] = ResolveTimeRangeEpochs(curSpec);
            if (curStart != startEp || curEnd != endEp || host_.state->scope != scope) return;
            rawHistoryFlows_ = std::move(out.flows);
            FilterAndSortDetail();
            SyncDetailList();
            if (visible_) InvalidateRect(host_.hwnd, &rcDetailCard_, FALSE);
        });
}

void WatchlistView::SortRules() {
    const auto& s = host_.state->watchSort;
    bool isDefault = (s.column < 0 || s.column > 10);
    int col = isDefault ? 7 : s.column;
    bool asc = isDefault ? false : s.ascending;
    std::sort(rules_.begin(), rules_.end(), [col, asc, isDefault](const WatchStatRow& a, const WatchStatRow& b) {
        int cmp = 0;
        switch (col) {
            case 0: cmp = (a.rule.enabled == b.rule.enabled) ? 0 : (a.rule.enabled ? 1 : -1); break;
            case 1: cmp = _stricmp(CompiledWatchRule::LocalizedDisplayName(a.rule).c_str(), CompiledWatchRule::LocalizedDisplayName(b.rule).c_str()); break;
            case 2: cmp = _stricmp(a.TargetSummary().c_str(), b.TargetSummary().c_str()); break;
            case 3: {
                int alertA = (a.quotaAlertActive || a.rateAlertActive) ? 2 : ((a.rule.dailyQuotaBytes > 0 || a.rule.rateAlertBps > 0) ? 1 : 0);
                int alertB = (b.quotaAlertActive || b.rateAlertActive) ? 2 : ((b.rule.dailyQuotaBytes > 0 || b.rule.rateAlertBps > 0) ? 1 : 0);
                if (alertA != alertB) cmp = (alertA < alertB) ? -1 : 1;
                else if (a.rule.dailyQuotaBytes != b.rule.dailyQuotaBytes) cmp = (a.rule.dailyQuotaBytes < b.rule.dailyQuotaBytes) ? -1 : 1;
                else if (a.rule.rateAlertBps != b.rule.rateAlertBps) cmp = (a.rule.rateAlertBps < b.rule.rateAlertBps) ? -1 : 1;
                break;
            }
            case 4: cmp = (a.activeMatchCount < b.activeMatchCount) ? -1 : (a.activeMatchCount > b.activeMatchCount ? 1 : 0); break;
            case 5: cmp = (a.liveDownloadBps < b.liveDownloadBps) ? -1 : (a.liveDownloadBps > b.liveDownloadBps ? 1 : 0); break;
            case 6: cmp = (a.liveUploadBps < b.liveUploadBps) ? -1 : (a.liveUploadBps > b.liveUploadBps ? 1 : 0); break;
            case 7: cmp = (a.TotalBytes() < b.TotalBytes()) ? -1 : (a.TotalBytes() > b.TotalBytes() ? 1 : 0); break;
            case 8: cmp = (a.sharePercent < b.sharePercent) ? -1 : (a.sharePercent > b.sharePercent ? 1 : 0); break;
            case 9: cmp = (a.downloadBytes < b.downloadBytes) ? -1 : (a.downloadBytes > b.downloadBytes ? 1 : 0); break;
            case 10: cmp = (a.uploadBytes < b.uploadBytes) ? -1 : (a.uploadBytes > b.uploadBytes ? 1 : 0); break;
            default: break;
        }
        if (cmp == 0 && isDefault && a.rule.enabled != b.rule.enabled) {
            cmp = a.rule.enabled ? 1 : -1;
        }
        if (cmp == 0) cmp = _stricmp(a.rule.name.c_str(), b.rule.name.c_str());
        return asc ? (cmp < 0) : (cmp > 0);
    });
    RebuildCompiledMatchers();
}

void WatchlistView::SyncRulesList(const std::string& explicitSelectId) {
    if (!lvRules_) return;
    std::vector<std::string> newKeys;
    newKeys.reserve(rules_.size());
    for (const auto& r : rules_) newKeys.push_back(r.rule.id);
    VirtualListView::SyncCountAndSelection(lvRules_, static_cast<int>(rules_.size()), ruleKeys_, newKeys, suppressLvNotify_, explicitSelectId);
    ruleKeys_ = std::move(newKeys);
}

void WatchlistView::FilterAndSortDetail() {
    std::string kw = host_.state->watchDetailSearch;
    const auto& s = host_.state->watchDetailSort;
    bool isDefault = (s.column < 0 || s.column > 9);
    int col = isDefault ? 7 : s.column;
    bool asc = isDefault ? false : s.ascending;

    if (host_.state->watchDetailLiveMode) {
        if (!kw.empty()) {
            filteredLiveFlows_.erase(std::remove_if(filteredLiveFlows_.begin(), filteredLiveFlows_.end(), [&kw](const LiveConnectionRow& c) {
                return !(ContainsIgnoreCase(c.process, kw) || ContainsIgnoreCase(c.host, kw) || ContainsIgnoreCase(c.destIp, kw)
                    || ContainsIgnoreCase(std::to_string(c.destPort), kw) || ContainsIgnoreCase(c.rule, kw) || ContainsIgnoreCase(c.outbound, kw));
            }), filteredLiveFlows_.end());
        }
        std::sort(filteredLiveFlows_.begin(), filteredLiveFlows_.end(), [col, asc, isDefault](const LiveConnectionRow& a, const LiveConnectionRow& b) {
            int cmp = 0;
            switch (col) {
                case 0: cmp = _stricmp(a.trafficType.c_str(), b.trafficType.c_str()); break;
                case 1: cmp = _stricmp(a.process.c_str(), b.process.c_str()); break;
                case 2: cmp = _stricmp(a.host.c_str(), b.host.c_str()); break;
                case 3: cmp = _stricmp(a.EndpointDisplay().c_str(), b.EndpointDisplay().c_str()); break;
                case 4: cmp = _stricmp(a.protocol.c_str(), b.protocol.c_str()); break;
                case 5: cmp = _stricmp(a.rule.c_str(), b.rule.c_str()); break;
                case 6: cmp = _stricmp(a.outbound.c_str(), b.outbound.c_str()); break;
                case 7: cmp = (a.downloadRateBps < b.downloadRateBps) ? -1 : (a.downloadRateBps > b.downloadRateBps ? 1 : 0); break;
                case 8: cmp = (a.uploadRateBps < b.uploadRateBps) ? -1 : (a.uploadRateBps > b.uploadRateBps ? 1 : 0); break;
                case 9: cmp = (a.TotalBytes() < b.TotalBytes()) ? -1 : (a.TotalBytes() > b.TotalBytes() ? 1 : 0); break;
                default: break;
            }
            if (cmp == 0 && isDefault) cmp = (a.uploadRateBps < b.uploadRateBps) ? -1 : (a.uploadRateBps > b.uploadRateBps ? 1 : 0);
            if (cmp == 0) cmp = (a.TotalBytes() < b.TotalBytes()) ? -1 : (a.TotalBytes() > b.TotalBytes() ? 1 : 0);
            return asc ? (cmp < 0) : (cmp > 0);
        });
    } else {
        filteredHistoryFlows_.clear();
        for (const auto& f : rawHistoryFlows_) {
            if (!kw.empty()) {
                bool hit = ContainsIgnoreCase(f.process, kw) || ContainsIgnoreCase(f.host, kw) || ContainsIgnoreCase(f.destIp, kw)
                    || ContainsIgnoreCase(std::to_string(f.destPort), kw) || ContainsIgnoreCase(f.rule, kw) || ContainsIgnoreCase(f.outbound, kw);
                if (!hit) continue;
            }
            filteredHistoryFlows_.push_back(f);
        }
        std::sort(filteredHistoryFlows_.begin(), filteredHistoryFlows_.end(), [col, asc](const DetailedFlowRow& a, const DetailedFlowRow& b) {
            int cmp = 0;
            switch (col) {
                case 0: cmp = _stricmp(a.trafficType.c_str(), b.trafficType.c_str()); break;
                case 1: cmp = _stricmp(a.process.c_str(), b.process.c_str()); break;
                case 2: cmp = _stricmp(a.host.c_str(), b.host.c_str()); break;
                case 3: cmp = _stricmp(a.EndpointText().c_str(), b.EndpointText().c_str()); break;
                case 4: cmp = _stricmp(a.protocol.c_str(), b.protocol.c_str()); break;
                case 5: cmp = _stricmp(a.rule.c_str(), b.rule.c_str()); break;
                case 6: cmp = _stricmp(a.outbound.c_str(), b.outbound.c_str()); break;
                case 7: cmp = (a.TotalBytes() < b.TotalBytes()) ? -1 : (a.TotalBytes() > b.TotalBytes() ? 1 : 0); break;
                case 8: cmp = (a.downloadBytes < b.downloadBytes) ? -1 : (a.downloadBytes > b.downloadBytes ? 1 : 0); break;
                case 9: cmp = (a.uploadBytes < b.uploadBytes) ? -1 : (a.uploadBytes > b.uploadBytes ? 1 : 0); break;
                default: break;
            }
            if (cmp == 0) cmp = _stricmp(a.process.c_str(), b.process.c_str());
            return asc ? (cmp < 0) : (cmp > 0);
        });
    }
}

void WatchlistView::SyncDetailList() {
    if (!lvDetail_) return;
    std::vector<std::string> newKeys;
    if (host_.state->watchDetailLiveMode) {
        newKeys.reserve(filteredLiveFlows_.size());
        for (const auto& c : filteredLiveFlows_) newKeys.push_back(c.source + "|" + c.id + "|" + c.EndpointDisplay());
    } else {
        newKeys.reserve(filteredHistoryFlows_.size());
        for (const auto& f : filteredHistoryFlows_) {
            newKeys.push_back(f.trafficType + "|" + ToLowerAscii(f.process) + "|" + f.host + "|" + f.EndpointText() + "|" + f.outbound);
        }
    }
    VirtualListView::SyncCountAndSelection(lvDetail_, static_cast<int>(newKeys.size()), detailKeys_, newKeys, suppressLvNotify_);
    detailKeys_ = std::move(newKeys);
}

void WatchlistView::OpenNewRuleDialog(const WatchRule& prefill) {
    WatchRule created;
    if (!ShowWatchRuleDialog(host_.hInst, host_.hwnd, prefill, created)) return;
    if (created.id.empty()) created.id = GenerateShortId();
    auto cfg = host_.coordinator->GetConfig();
    cfg.watchRules.push_back(created);
    host_.coordinator->UpdateConfig(cfg);
    host_.state->selectedWatchRuleId = created.id;
    host_.onConfigUpdated();
    RequestDbRefresh();
}

void WatchlistView::EditSelectedRule() {
    const auto* sel = FindSelectedRule();
    if (!sel) {
        host_.onShowToast(Localization::TW("Watch.SelectFirst"), true);
        return;
    }
    WatchRule updated;
    if (!ShowWatchRuleDialog(host_.hInst, host_.hwnd, sel->rule, updated)) return;
    auto cfg = host_.coordinator->GetConfig();
    for (auto& r : cfg.watchRules) {
        if (r.id == updated.id) {
            r = updated;
            break;
        }
    }
    host_.coordinator->UpdateConfig(cfg);
    host_.onConfigUpdated();
    RequestDbRefresh();
}

void WatchlistView::ToggleRuleEnabled(const std::string& ruleId) {
    auto cfg = host_.coordinator->GetConfig();
    for (auto& r : cfg.watchRules) {
        if (r.id == ruleId) {
            r.enabled = !r.enabled;
            break;
        }
    }
    host_.coordinator->UpdateConfig(cfg);
    host_.onConfigUpdated();
    RequestDbRefresh();
}

void WatchlistView::CloneRule(const std::string& ruleId) {
    auto cfg = host_.coordinator->GetConfig();
    for (const auto& r : cfg.watchRules) {
        if (r.id == ruleId) {
            WatchRule copy = r;
            copy.id = GenerateShortId();
            copy.name = CompiledWatchRule::LocalizedDisplayName(r) + " (Copy)";
            cfg.watchRules.push_back(copy);
            host_.coordinator->UpdateConfig(cfg);
            host_.state->selectedWatchRuleId = copy.id;
            host_.onConfigUpdated();
            RequestDbRefresh();
            break;
        }
    }
}

void WatchlistView::DeleteSelectedRule() {
    const auto* sel = FindSelectedRule();
    if (!sel) {
        host_.onShowToast(Localization::TW("Watch.SelectFirst"), true);
        return;
    }
    std::string delId = sel->rule.id;
    std::wstring nameW = Utf8ToWide(CompiledWatchRule::LocalizedDisplayName(sel->rule));
    std::wstring prompt = Localization::F1W("Watch.DeleteConfirm", nameW);
    if (MessageBoxW(host_.hwnd, prompt.c_str(), Localization::TW("Common.Confirm").c_str(), MB_YESNO | MB_ICONQUESTION) != IDYES) {
        return;
    }
    auto cfg = host_.coordinator->GetConfig();
    cfg.watchRules.erase(std::remove_if(cfg.watchRules.begin(), cfg.watchRules.end(), [&delId](const WatchRule& r) {
        return r.id == delId;
    }), cfg.watchRules.end());
    host_.coordinator->UpdateConfig(cfg);
    host_.state->selectedWatchRuleId.clear();
    host_.onConfigUpdated();
    RequestDbRefresh();
}

void WatchlistView::ResetDefaultPresets() {
    if (MessageBoxW(host_.hwnd, Localization::TW("Watch.ResetConfirm").c_str(), Localization::TW("Common.Confirm").c_str(), MB_YESNO | MB_ICONQUESTION) != IDYES) {
        return;
    }
    auto cfg = host_.coordinator->GetConfig();
    auto presets = AppConfig::DefaultPresetWatchRules();
    int added = 0;
    for (const auto& p : presets) {
        bool exists = false;
        for (const auto& r : cfg.watchRules) {
            if (r.id == p.id) { exists = true; break; }
        }
        if (!exists) {
            cfg.watchRules.push_back(p);
            ++added;
        }
    }
    if (added > 0) {
        host_.coordinator->UpdateConfig(cfg);
        host_.onConfigUpdated();
        RequestDbRefresh();
    }
}

void WatchlistView::FocusSearch() {
    if (visible_ && editDetailSearch_) {
        SetFocus(editDetailSearch_);
        SendMessageW(editDetailSearch_, EM_SETSEL, 0, -1);
    }
}

bool WatchlistView::HandleEscape() {
    if (!visible_ || host_.state->watchDetailSearch.empty()) return false;
    host_.state->watchDetailSearch.clear();
    hoveredSearchClear_ = false;
    suppressSearchChange_ = true;
    if (editDetailSearch_) SetWindowTextW(editDetailSearch_, L"");
    suppressSearchChange_ = false;
    UpdateDetailSearchEditRect();
    if (host_.state->watchDetailLiveMode) {
        RefreshLive();
    } else {
        FilterAndSortDetail();
        SyncDetailList();
    }
    InvalidateRect(host_.hwnd, &rcDetailCard_, FALSE);
    return true;
}

bool WatchlistView::HandleDeleteKey() {
    if (!visible_ || GetFocus() != lvRules_) return false;
    DeleteSelectedRule();
    return true;
}

void WatchlistView::Paint(HDC hdc, Gdiplus::Graphics& g) {
    if (!visible_) return;
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    SetBkMode(hdc, TRANSPARENT);
    int pad = res.S(12);
    int hdrH = res.S(44);

    // 规则卡片头部（严格锚定 Layout 产出的 rcBtnAdd_.left）
    DrawElevatedCard(g, rcRulesCard_, res.Sf(6.0f));
    HGDIOBJ oldF = SelectObject(hdc, res.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    int rTitleMaxR = (rcBtnAdd_.left > rcRulesCard_.left + pad + res.S(40))
        ? (rcBtnAdd_.left - res.S(10))
        : (rcRulesCard_.right - pad);
    RECT rTitle = { rcRulesCard_.left + pad, rcRulesCard_.top, rTitleMaxR, rcRulesCard_.top + hdrH };
    std::wstring rulesTitle = Localization::TW("Watch.RulesTitle");
    DWriteDrawText(hdc, rulesTitle.c_str(), -1, &rTitle, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, rulesTitle, rTitle);

    // 明细卡片头部
    DrawElevatedCard(g, rcDetailCard_, res.Sf(6.0f));
    const auto* sel = FindSelectedRule();
    std::wstring dTitle = sel
        ? Localization::F1W("Watch.DetailSelected", Utf8ToWide(CompiledWatchRule::LocalizedDisplayName(sel->rule)))
        : Localization::TW("Watch.DetailEmpty");
    RECT dRect = { rcDetailCard_.left + pad, rcDetailCard_.top, rcModeHist_.left - res.S(10), rcDetailCard_.top + hdrH };
    DWriteDrawText(hdc, dTitle.c_str(), -1, &dRect, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, dTitle, dRect);

    // 历史明细 / 实时活跃 分段槽
    RECT mTrack = { rcModeHist_.left - res.S(2), rcModeHist_.top - res.S(2), rcModeLive_.right + res.S(2), rcModeLive_.bottom + res.S(2) };
    DrawRoundRectAA(g, mTrack, res.Sf(5.0f), ToGpColor(pal.bgDockTrack), ToGpColor(pal.borderSubtle), 1.0f);
    auto drawMode = [&](const RECT& r, const std::wstring& txt, bool active, bool hov) {
        if (active) {
            DrawRoundRectAA(g, r, res.Sf(4.0f), ToGpColor(pal.bgSurface), ToGpColor(pal.borderSubtle), 1.0f);
        } else if (hov) {
            DrawRoundRectAA(g, r, res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        }
        SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, active ? acc.base : pal.textSecondary);
        RECT tr = r;
        DWriteDrawText(hdc, txt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    };
    drawMode(rcModeHist_, Localization::TW("Watch.DetailHistory"), !host_.state->watchDetailLiveMode, hoveredDetailMode_ == 0);
    drawMode(rcModeLive_, Localization::TW("Watch.DetailLive"), host_.state->watchDetailLiveMode, hoveredDetailMode_ == 1);

    // 明细搜索框
    DrawModernInputBoxAA(g, rcDetailSearchBox_, GetFocus() == editDetailSearch_, false, res.dpi);
    DrawVectorIcon(g, VectorIconId::Search,
        static_cast<float>(rcDetailSearchBox_.left + res.S(7)),
        static_cast<float>(rcDetailSearchBox_.top + (rcDetailSearchBox_.bottom - rcDetailSearchBox_.top - res.S(13)) / 2),
        res.Sf(13.0f), pal.textMuted, 1.5f);
    if (!host_.state->watchDetailSearch.empty()) {
        if (hoveredSearchClear_) {
            DrawRoundRectAA(g, rcDetailSearchClear_, res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        }
        DrawVectorIcon(g, VectorIconId::Close,
            static_cast<float>(rcDetailSearchClear_.left + res.S(4)),
            static_cast<float>(rcDetailSearchClear_.top + res.S(4)),
            res.Sf(10.0f), hoveredSearchClear_ ? pal.textPrimary : pal.textMuted, 1.5f);
    }

    SelectObject(hdc, oldF);
}

bool WatchlistView::HandleCommand(WORD id, WORD code, HWND) {
    if (id == kIdDetailSearch && (code == EN_SETFOCUS || code == EN_KILLFOCUS)) {
        if (visible_) InvalidateRect(host_.hwnd, &rcDetailSearchBox_, FALSE);
        return true;
    }
    if (id == kIdDetailSearch && code == EN_CHANGE && !suppressSearchChange_) {
        wchar_t buf[256]{};
        GetWindowTextW(editDetailSearch_, buf, 256);
        std::string next = TrimAscii(WideToUtf8(buf));
        if (next != host_.state->watchDetailSearch) {
            bool wasEmpty = host_.state->watchDetailSearch.empty();
            host_.state->watchDetailSearch = next;
            if (wasEmpty != next.empty()) {
                UpdateDetailSearchEditRect();
                InvalidateRect(host_.hwnd, &rcDetailSearchBox_, FALSE);
            }
            if (host_.state->watchDetailLiveMode) RefreshLive();
            else {
                FilterAndSortDetail();
                SyncDetailList();
            }
        }
        return true;
    }
    if (code == BN_CLICKED) {
        if (id == kIdBtnAdd) {
            WatchRule empty;
            empty.protocol = "ALL";
            empty.enabled = true;
            OpenNewRuleDialog(empty);
            return true;
        }
        if (id == kIdBtnEdit) { EditSelectedRule(); return true; }
        if (id == kIdBtnDelete) { DeleteSelectedRule(); return true; }
        if (id == kIdBtnResetPresets) { ResetDefaultPresets(); return true; }
    }
    return false;
}

bool WatchlistView::HandleDrawItem(const DRAWITEMSTRUCT* dis) {
    if (!dis) return false;
    const auto& pal = ThemeManager::Colors();
    if (dis->CtlID == kIdBtnAdd) {
        DrawModernButtonGdiPlus(dis, ModernButtonKind::Primary, VectorIconId::Plus, host_.res->fontSmall, pal.bgSurface, host_.res->dpi);
        return true;
    }
    if (dis->CtlID == kIdBtnEdit) {
        DrawModernButtonGdiPlus(dis, ModernButtonKind::Secondary, VectorIconId::Edit, host_.res->fontSmall, pal.bgSurface, host_.res->dpi);
        return true;
    }
    if (dis->CtlID == kIdBtnDelete) {
        DrawModernButtonGdiPlus(dis, ModernButtonKind::Danger, VectorIconId::Trash, host_.res->fontSmall, pal.bgSurface, host_.res->dpi);
        return true;
    }
    if (dis->CtlID == kIdBtnResetPresets) {
        DrawModernButtonGdiPlus(dis, ModernButtonKind::Ghost, VectorIconId::Reset, host_.res->fontSmall, pal.bgSurface, host_.res->dpi);
        return true;
    }
    return false;
}

bool WatchlistView::HandleCtlColorEdit(HDC hdc, HWND ctl, HBRUSH& outBrush) {
    if (ctl != editDetailSearch_) return false;
    const auto& pal = ThemeManager::Colors();
    SetTextColor(hdc, pal.textPrimary);
    SetBkColor(hdc, pal.bgSurface);
    outBrush = host_.res->brSurface;
    return true;
}

void WatchlistView::ShowRuleContextMenu(int rowIdx, POINT screenPt) {
    if (rowIdx < 0 || rowIdx >= static_cast<int>(rules_.size())) return;
    std::string ruleId = rules_[rowIdx].rule.id;
    host_.state->selectedWatchRuleId = ruleId;

    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, 1, Localization::TW("Ctx.WatchEdit").c_str());
    AppendMenuW(menu, MF_STRING, 2, Localization::TW("Ctx.WatchToggle").c_str());
    AppendMenuW(menu, MF_STRING, 3, Localization::TW("Ctx.WatchClone").c_str());
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, 4, Localization::TW("Ctx.WatchDelete").c_str());

    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, screenPt.x, screenPt.y, 0, host_.hwnd, nullptr);
    DestroyMenu(menu);
    if (cmd == 1) EditSelectedRule();
    else if (cmd == 2) ToggleRuleEnabled(ruleId);
    else if (cmd == 3) CloneRule(ruleId);
    else if (cmd == 4) DeleteSelectedRule();
}

RowActionTarget WatchlistView::BuildDetailRowTarget(int rowIdx) const {
    RowActionTarget t;
    if (host_.state->watchDetailLiveMode) {
        if (rowIdx < 0 || rowIdx >= static_cast<int>(filteredLiveFlows_.size())) return t;
        const auto& c = filteredLiveFlows_[rowIdx];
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
    } else {
        if (rowIdx < 0 || rowIdx >= static_cast<int>(filteredHistoryFlows_.size())) return t;
        const auto& f = filteredHistoryFlows_[rowIdx];
        t.preferredDimension = f.host.empty() ? "dest_ip" : "host";
        t.primaryName = f.host.empty() ? f.EndpointText() : f.host;
        t.process = f.process;
        t.host = f.host;
        t.destIp = f.destIp;
        t.destPort = f.destPort;
        t.protocol = f.protocol;
        t.rule = f.rule;
        t.outbound = f.outbound;
    }
    return t;
}

bool WatchlistView::HandleNotify(const NMHDR* hdr, LRESULT& outResult) {
    if (!hdr) return false;

    if (hdr->hwndFrom == lvRules_) {
        if (hdr->code == LVN_GETDISPINFOW) {
            auto* di = reinterpret_cast<const NMLVDISPINFOW*>(hdr);
            int idx = di->item.iItem;
            if (idx >= 0 && idx < static_cast<int>(rules_.size()) && (di->item.mask & LVIF_TEXT)) {
                const auto& r = rules_[idx];
                switch (di->item.iSubItem) {
                    case 0: dispBuf_.clear(); break;
                    case 1: dispBuf_ = Utf8ToWide(CompiledWatchRule::LocalizedDisplayName(r.rule)); break;
                    case 2: dispBuf_ = Utf8ToWide(r.TargetSummary()); break;
                    case 3: dispBuf_ = FormatAlertSpec(r.rule); break;
                    case 4: dispBuf_ = std::to_wstring(r.activeMatchCount); break;
                    case 5: dispBuf_ = r.liveDownloadBps > 0 ? FormatRateW(r.liveDownloadBps) : L"-"; break;
                    case 6: dispBuf_ = r.liveUploadBps > 0 ? FormatRateW(r.liveUploadBps) : L"-"; break;
                    case 7: dispBuf_ = FormatBytesW(r.TotalBytes()); break;
                    case 8: dispBuf_ = FormatSharePercentW(r.sharePercent); break;
                    case 9: dispBuf_ = FormatBytesW(r.downloadBytes); break;
                    case 10: dispBuf_ = FormatBytesW(r.uploadBytes); break;
                    default: dispBuf_.clear(); break;
                }
                wcsncpy_s(di->item.pszText, di->item.cchTextMax, dispBuf_.c_str(), _TRUNCATE);
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == LVN_ITEMCHANGED && !suppressLvNotify_) {
            auto* nm = reinterpret_cast<const NMLISTVIEW*>(hdr);
            if ((nm->uNewState & LVIS_SELECTED) && nm->iItem >= 0 && nm->iItem < static_cast<int>(rules_.size())) {
                if (host_.state->selectedWatchRuleId != rules_[nm->iItem].rule.id) {
                    host_.state->selectedWatchRuleId = rules_[nm->iItem].rule.id;
                    RequestDetailRefresh();
                }
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == LVN_COLUMNCLICK) {
            auto* lv = reinterpret_cast<const NMLISTVIEW*>(hdr);
            auto& s = host_.state->watchSort;
            VirtualListView::CycleSort(s, lv->iSubItem, lv->iSubItem == 1 || lv->iSubItem == 2);
            VirtualListView::UpdateSortArrows(lvRules_, s);
            SortRules();
            SyncRulesList(host_.state->selectedWatchRuleId);
            outResult = 0;
            return true;
        }
        if (hdr->code == NM_CLICK) {
            auto* nm = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
            if (nm->iSubItem == 0 && nm->iItem >= 0 && nm->iItem < static_cast<int>(rules_.size())) {
                ToggleRuleEnabled(rules_[nm->iItem].rule.id);
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == NM_DBLCLK) {
            int sel = ListView_GetNextItem(lvRules_, -1, LVNI_SELECTED);
            if (sel >= 0 && sel < static_cast<int>(rules_.size())) {
                host_.state->selectedWatchRuleId = rules_[sel].rule.id;
                EditSelectedRule();
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == NM_RCLICK) {
            const auto* act = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
            int sel = act ? act->iItem : -1;
            if (sel >= 0 && sel < static_cast<int>(rules_.size())) {
                POINT pt{};
                GetCursorPos(&pt);
                ShowRuleContextMenu(sel, pt);
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == NM_CUSTOMDRAW) {
            outResult = OnRulesCustomDraw(reinterpret_cast<NMLVCUSTOMDRAW*>(const_cast<NMHDR*>(hdr)));
            return true;
        }
    }

    if (hdr->hwndFrom == lvDetail_) {
        if (hdr->code == LVN_GETDISPINFOW) {
            auto* di = reinterpret_cast<const NMLVDISPINFOW*>(hdr);
            int idx = di->item.iItem;
            if (di->item.mask & LVIF_TEXT) {
                if (host_.state->watchDetailLiveMode) {
                    if (idx >= 0 && idx < static_cast<int>(filteredLiveFlows_.size())) {
                        const auto& c = filteredLiveFlows_[idx];
                        switch (di->item.iSubItem) {
                            case 0: dispBuf_ = Utf8ToWide(c.trafficType); break;
                            case 1: dispBuf_ = Utf8ToWide(c.process); break;
                            case 2: dispBuf_ = Utf8ToWide(c.host.empty() ? "-" : c.host); break;
                            case 3: dispBuf_ = Utf8ToWide(c.EndpointDisplay()); break;
                            case 4: dispBuf_ = Utf8ToWide(c.protocol); break;
                            case 5: dispBuf_ = Utf8ToWide(c.rule.empty() ? "-" : c.rule); break;
                            case 6: dispBuf_ = Utf8ToWide(c.outbound); break;
                            case 7: dispBuf_ = c.downloadRateBps > 0 ? FormatRateW(c.downloadRateBps) : L"-"; break;
                            case 8: dispBuf_ = c.uploadRateBps > 0 ? FormatRateW(c.uploadRateBps) : L"-"; break;
                            case 9: dispBuf_ = FormatBytesW(c.TotalBytes()); break;
                            default: dispBuf_.clear(); break;
                        }
                        wcsncpy_s(di->item.pszText, di->item.cchTextMax, dispBuf_.c_str(), _TRUNCATE);
                    }
                } else if (idx >= 0 && idx < static_cast<int>(filteredHistoryFlows_.size())) {
                    const auto& f = filteredHistoryFlows_[idx];
                    switch (di->item.iSubItem) {
                        case 0: dispBuf_ = Utf8ToWide(f.trafficType); break;
                        case 1: dispBuf_ = Utf8ToWide(f.process); break;
                        case 2: dispBuf_ = Utf8ToWide(f.host.empty() ? "-" : f.host); break;
                        case 3: dispBuf_ = Utf8ToWide(f.EndpointText()); break;
                        case 4: dispBuf_ = Utf8ToWide(f.protocol); break;
                        case 5: dispBuf_ = Utf8ToWide(f.rule.empty() ? "-" : f.rule); break;
                        case 6: dispBuf_ = Utf8ToWide(f.outbound); break;
                        case 7: dispBuf_ = FormatBytesW(f.TotalBytes()); break;
                        case 8: dispBuf_ = FormatBytesW(f.downloadBytes); break;
                        case 9: dispBuf_ = FormatBytesW(f.uploadBytes); break;
                        default: dispBuf_.clear(); break;
                    }
                    wcsncpy_s(di->item.pszText, di->item.cchTextMax, dispBuf_.c_str(), _TRUNCATE);
                }
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == LVN_COLUMNCLICK) {
            auto* lv = reinterpret_cast<const NMLISTVIEW*>(hdr);
            auto& s = host_.state->watchDetailSort;
            VirtualListView::CycleSort(s, lv->iSubItem, lv->iSubItem <= 6);
            VirtualListView::UpdateSortArrows(lvDetail_, s);
            FilterAndSortDetail();
            SyncDetailList();
            outResult = 0;
            return true;
        }
        if (hdr->code == NM_RCLICK) {
            const auto* act = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
            int sel = act ? act->iItem : -1;
            int maxCnt = host_.state->watchDetailLiveMode
                ? static_cast<int>(filteredLiveFlows_.size())
                : static_cast<int>(filteredHistoryFlows_.size());
            if (sel >= 0 && sel < maxCnt) {
                POINT pt{};
                GetCursorPos(&pt);
                host_.onShowRowContextMenu(BuildDetailRowTarget(sel), pt);
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == NM_CUSTOMDRAW) {
            outResult = OnDetailCustomDraw(reinterpret_cast<NMLVCUSTOMDRAW*>(const_cast<NMHDR*>(hdr)));
            return true;
        }
    }

    return false;
}

LRESULT WatchlistView::OnRulesCustomDraw(NMLVCUSTOMDRAW* cd) {
    const auto& pal = ThemeManager::Colors();
    switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT:
            return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT;
        case CDDS_POSTPAINT:
            VirtualListView::FillEmptyAreaPostPaint(lvRules_, cd);
            return CDRF_DODEFAULT;
        case CDDS_ITEMPREPAINT:
            return CDRF_NOTIFYSUBITEMDRAW;
        case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
            int idx = static_cast<int>(cd->nmcd.dwItemSpec);
            if (idx < 0 || idx >= static_cast<int>(rules_.size())) return CDRF_DODEFAULT;
            const auto& r = rules_[idx];
            bool selected = (ListView_GetItemState(lvRules_, idx, LVIS_SELECTED) & LVIS_SELECTED) != 0;
            bool alerting = r.quotaAlertActive || r.rateAlertActive;
            COLORREF bg = selected ? pal.bgRowSelected : ((idx % 2 == 1) ? pal.bgRowAlt : pal.bgSurface);
            RECT cellRc{};
            VirtualListView::GetSubItemRectFixed(lvRules_, idx, cd->iSubItem, cellRc);

            if (cd->iSubItem == 0) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                Gdiplus::Graphics g(cd->nmcd.hdc);
                g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
                float sz = host_.res->Sf(15.0f);
                float cx = cellRc.left + (cellRc.right - cellRc.left - sz) * 0.5f;
                float cy = cellRc.top + (cellRc.bottom - cellRc.top - sz) * 0.5f;
                DrawFluentCheckboxAA(g, cx, cy, sz, r.rule.enabled);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (r.rule.enabled && (cd->iSubItem == 5 || cd->iSubItem == 6)) {
                bool isDown = (cd->iSubItem == 5);
                int64_t rate = isDown ? r.liveDownloadBps : r.liveUploadBps;
                std::wstring txt = rate > 0 ? FormatRateW(rate) : L"-";
                HFONT useFont = (isDown && rate > 0) ? host_.res->fontMonoMedium : host_.res->fontMono;
                COLORREF fg = (rate <= 0) ? pal.textMuted : (isDown ? pal.textPrimary : pal.textSecondary);
                DirectRender::DrawListSubItemDWrite(cd->nmcd.hdc, cellRc, txt, useFont, bg, fg, DT_RIGHT, host_.res->dpi, true, 6, 8);
                return CDRF_SKIPDEFAULT;
            }
            {
                std::wstring txt;
                UINT align = DT_LEFT;
                HFONT useFont = host_.res->fontRegular;
                switch (cd->iSubItem) {
                    case 1: txt = Utf8ToWide(CompiledWatchRule::LocalizedDisplayName(r.rule)); useFont = host_.res->fontMedium; break;
                    case 2: txt = Utf8ToWide(r.TargetSummary()); break;
                    case 3: txt = FormatAlertSpec(r.rule); break;
                    case 4: txt = std::to_wstring(r.activeMatchCount); align = DT_RIGHT; useFont = host_.res->fontMonoSmall; break;
                    case 5: txt = r.liveDownloadBps > 0 ? FormatRateW(r.liveDownloadBps) : L"-"; align = DT_RIGHT; useFont = host_.res->fontMono; break;
                    case 6: txt = r.liveUploadBps > 0 ? FormatRateW(r.liveUploadBps) : L"-"; align = DT_RIGHT; useFont = host_.res->fontMono; break;
                    case 7: txt = FormatBytesW(r.TotalBytes()); align = DT_RIGHT; useFont = host_.res->fontMono; break;
                    case 8: txt = FormatSharePercentW(r.sharePercent); align = DT_RIGHT; useFont = host_.res->fontMonoSmall; break;
                    case 9: txt = FormatBytesW(r.downloadBytes); align = DT_RIGHT; useFont = host_.res->fontMono; break;
                    case 10: txt = FormatBytesW(r.uploadBytes); align = DT_RIGHT; useFont = host_.res->fontMono; break;
                    default: break;
                }
                COLORREF fg = pal.textBody;
                if (!r.rule.enabled) fg = pal.textMuted;
                else if (alerting && cd->iSubItem == 3) fg = pal.dangerFg;
                else if (cd->iSubItem == 1) fg = pal.textPrimary;
                else if (cd->iSubItem == 8 || cd->iSubItem == 10) fg = pal.textSecondary;
                DirectRender::DrawListSubItemDWrite(cd->nmcd.hdc, cellRc, txt, useFont, bg, fg, align, host_.res->dpi, true, 8, 8);
                return CDRF_SKIPDEFAULT;
            }
        }
        default:
            return CDRF_DODEFAULT;
    }
}

LRESULT WatchlistView::OnDetailCustomDraw(NMLVCUSTOMDRAW* cd) {
    const auto& pal = ThemeManager::Colors();
    switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT:
            return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT;
        case CDDS_POSTPAINT:
            VirtualListView::FillEmptyAreaPostPaint(lvDetail_, cd);
            return CDRF_DODEFAULT;
        case CDDS_ITEMPREPAINT:
            return CDRF_NOTIFYSUBITEMDRAW;
        case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
            int idx = static_cast<int>(cd->nmcd.dwItemSpec);
            bool selected = (ListView_GetItemState(lvDetail_, idx, LVIS_SELECTED) & LVIS_SELECTED) != 0;
            COLORREF bg = selected ? pal.bgRowSelected : ((idx % 2 == 1) ? pal.bgRowAlt : pal.bgSurface);
            RECT cellRc{};
            VirtualListView::GetSubItemRectFixed(lvDetail_, idx, cd->iSubItem, cellRc);

            std::string type;
            std::string proc;
            int64_t downR = 0, upR = 0;
            if (host_.state->watchDetailLiveMode) {
                if (idx < 0 || idx >= static_cast<int>(filteredLiveFlows_.size())) return CDRF_DODEFAULT;
                type = filteredLiveFlows_[idx].trafficType;
                proc = filteredLiveFlows_[idx].process;
                downR = filteredLiveFlows_[idx].downloadRateBps;
                upR = filteredLiveFlows_[idx].uploadRateBps;
            } else {
                if (idx < 0 || idx >= static_cast<int>(filteredHistoryFlows_.size())) return CDRF_DODEFAULT;
                type = filteredHistoryFlows_[idx].trafficType;
                proc = filteredHistoryFlows_[idx].process;
            }

            if (cd->iSubItem == 0) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                DrawTrafficPillAA(cd->nmcd.hdc, cellRc, type, host_.res->fontBadge, host_.res->dpi);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 1) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                HICON ico = host_.iconService->LookupOrQueue(proc);
                DrawProcessCellWithIconAA(cd->nmcd.hdc, cellRc, ico, Utf8ToWide(proc), host_.res->fontMedium, host_.res->dpi, false, false, false);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (host_.state->watchDetailLiveMode && (cd->iSubItem == 7 || cd->iSubItem == 8)) {
                bool isDown = (cd->iSubItem == 7);
                int64_t rate = isDown ? downR : upR;
                std::wstring txt = rate > 0 ? FormatRateW(rate) : L"-";
                HFONT useFont = (isDown && rate > 0) ? host_.res->fontMonoMedium : host_.res->fontMono;
                COLORREF fg = (rate <= 0) ? pal.textMuted : (isDown ? pal.textPrimary : pal.textSecondary);
                DirectRender::DrawListSubItemDWrite(cd->nmcd.hdc, cellRc, txt, useFont, bg, fg, DT_RIGHT, host_.res->dpi, true, 6, 8);
                return CDRF_SKIPDEFAULT;
            }
            {
                std::wstring txt;
                UINT align = DT_LEFT;
                HFONT useFont = host_.res->fontRegular;
                COLORREF fg = pal.textBody;
                if (host_.state->watchDetailLiveMode) {
                    const auto& c = filteredLiveFlows_[idx];
                    switch (cd->iSubItem) {
                        case 2: txt = Utf8ToWide(c.host.empty() ? "-" : c.host); break;
                        case 3: txt = Utf8ToWide(c.EndpointDisplay()); useFont = host_.res->fontMonoSmall; break;
                        case 4: txt = Utf8ToWide(c.protocol); align = DT_CENTER; useFont = host_.res->fontMonoSmall; fg = pal.textSecondary; break;
                        case 5: txt = Utf8ToWide(c.rule.empty() ? "-" : c.rule); break;
                        case 6: txt = Utf8ToWide(c.outbound); break;
                        case 9: txt = FormatBytesW(c.TotalBytes()); align = DT_RIGHT; useFont = host_.res->fontMono; break;
                        default: break;
                    }
                } else {
                    const auto& f = filteredHistoryFlows_[idx];
                    switch (cd->iSubItem) {
                        case 2: txt = Utf8ToWide(f.host.empty() ? "-" : f.host); break;
                        case 3: txt = Utf8ToWide(f.EndpointText()); useFont = host_.res->fontMonoSmall; break;
                        case 4: txt = Utf8ToWide(f.protocol); align = DT_CENTER; useFont = host_.res->fontMonoSmall; fg = pal.textSecondary; break;
                        case 5: txt = Utf8ToWide(f.rule.empty() ? "-" : f.rule); break;
                        case 6: txt = Utf8ToWide(f.outbound); break;
                        case 7: txt = FormatBytesW(f.TotalBytes()); align = DT_RIGHT; useFont = host_.res->fontMono; break;
                        case 8: txt = FormatBytesW(f.downloadBytes); align = DT_RIGHT; useFont = host_.res->fontMonoMedium; fg = pal.textPrimary; break;
                        case 9: txt = FormatBytesW(f.uploadBytes); align = DT_RIGHT; useFont = host_.res->fontMono; fg = pal.textSecondary; break;
                        default: break;
                    }
                }
                DirectRender::DrawListSubItemDWrite(cd->nmcd.hdc, cellRc, txt, useFont, bg, fg, align, host_.res->dpi, true, 8, 8);
                return CDRF_SKIPDEFAULT;
            }
        }
        default:
            return CDRF_DODEFAULT;
    }
}

bool WatchlistView::HandleMouseMove(POINT pt) {
    if (!visible_) return false;
    bool changed = false;
    int nm = -1;
    if (PtIn(rcModeHist_, pt)) nm = 0;
    else if (PtIn(rcModeLive_, pt)) nm = 1;
    if (nm != hoveredDetailMode_) { hoveredDetailMode_ = nm; changed = true; }

    bool nc = !host_.state->watchDetailSearch.empty() && PtIn(rcDetailSearchClear_, pt);
    if (nc != hoveredSearchClear_) { hoveredSearchClear_ = nc; changed = true; }

    if (changed) InvalidateRect(host_.hwnd, &rcDetailCard_, FALSE);
    return changed;
}

void WatchlistView::HandleMouseLeave() {
    bool dirty = (hoveredDetailMode_ != -1 || hoveredSearchClear_);
    hoveredDetailMode_ = -1;
    hoveredSearchClear_ = false;
    if (dirty && visible_) InvalidateRect(host_.hwnd, &rcDetailCard_, FALSE);
}

bool WatchlistView::HandleLButtonDown(POINT pt) {
    if (!visible_) return false;
    if (PtIn(rcModeHist_, pt)) {
        if (host_.state->watchDetailLiveMode) {
            host_.state->watchDetailLiveMode = false;
            RequestDetailRefresh();
        }
        return true;
    }
    if (PtIn(rcModeLive_, pt)) {
        if (!host_.state->watchDetailLiveMode) {
            host_.state->watchDetailLiveMode = true;
            RequestDetailRefresh();
        }
        return true;
    }
    if (!host_.state->watchDetailSearch.empty() && PtIn(rcDetailSearchClear_, pt)) {
        host_.state->watchDetailSearch.clear();
        suppressSearchChange_ = true;
        if (editDetailSearch_) SetWindowTextW(editDetailSearch_, L"");
        suppressSearchChange_ = false;
        UpdateDetailSearchEditRect();
        if (host_.state->watchDetailLiveMode) RefreshLive();
        else {
            FilterAndSortDetail();
            SyncDetailList();
        }
        InvalidateRect(host_.hwnd, &rcDetailCard_, FALSE);
        return true;
    }
    if (editDetailSearch_ && PtIn(rcDetailSearchBox_, pt)) {
        SetFocus(editDetailSearch_);
        return true;
    }
    return false;
}

bool WatchlistView::HandleSetCursor(POINT clientPt) {
    if (!visible_) return false;
    if (PtIn(rcModeHist_, clientPt) || PtIn(rcModeLive_, clientPt)) {
        SetCursor(LoadCursorW(nullptr, IDC_HAND));
        return true;
    }
    if (!host_.state->watchDetailSearch.empty() && PtIn(rcDetailSearchClear_, clientPt)) {
        SetCursor(LoadCursorW(nullptr, IDC_HAND));
        return true;
    }
    return false;
}

} // namespace tl
