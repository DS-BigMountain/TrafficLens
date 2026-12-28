#include "LiveConnectionsView.h"
#include "../../services/LanDeviceService.h"
#include "../../services/Localization.h"
#include "../../services/ProcessPathService.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include "../widgets/HoverTooltip.h"
#include <algorithm>

namespace tl {

namespace {

bool PtIn(const RECT& r, POINT p) {
    return PtInRect(&r, p) != FALSE;
}

const char* kFilterLocKeys[6] = {
    "Live.Filter.All",
    "Live.Filter.Transferring",
    "Live.Filter.Proxy",
    "Live.Filter.Direct",
    "Live.Filter.System",
    "Live.Filter.Remote"
};

} // namespace

LiveConnectionsView::LiveConnectionsView(ViewHost& host) : host_(host) {}

LiveConnectionsView::~LiveConnectionsView() {
    SaveColumnWidths();
}

void LiveConnectionsView::SaveColumnWidths() const {
    if (lv_ && host_.onSaveColumnWidths) host_.onSaveColumnWidths("live_v4", lv_);
}

std::string LiveConnectionsView::FormatTargetEndpoint(const LiveConnectionRow& c) {
    if (!c.host.empty()) {
        return c.destPort > 0 ? (c.host + ":" + std::to_string(c.destPort)) : c.host;
    }
    return c.EndpointDisplay();
}

std::string LiveConnectionsView::FormatClientCell(const LiveConnectionRow& c) {
    std::string base = LanDeviceService::FormatClientDisplay(c.sourceIp, false);
    std::string inb = LanDeviceService::FormatInboundDisplay(c.inboundType, c.inboundPort);
    if (!inb.empty()) {
        return base + " · " + inb;
    }
    return base;
}

void LiveConnectionsView::CreateControls() {
    auto& res = *host_.res;
    lv_ = VirtualListView::Create(host_.hwnd, host_.hInst, kIdList, res, host_.rowHeightImgList);

    VirtualListView::SetColumns(lv_, {
        { Localization::TW("Col.Type"), res.S(60), LVCFMT_LEFT },
        { Localization::TW("Col.Process"), res.S(118), LVCFMT_LEFT },
        { Localization::TW("Col.Client"), res.S(146), LVCFMT_LEFT },
        { Localization::TW("Col.Target"), res.S(180), LVCFMT_LEFT },
        { Localization::TW("Col.Protocol"), res.S(48), LVCFMT_CENTER },
        { Localization::TW("Col.Rule"), res.S(112), LVCFMT_LEFT },
        { Localization::TW("Col.Chain"), res.S(118), LVCFMT_LEFT },
        { Localization::TW("Col.Duration"), res.S(78), LVCFMT_RIGHT },
        { Localization::TW("Col.DownRate"), res.S(96), LVCFMT_RIGHT },
        { Localization::TW("Col.UpRate"), res.S(96), LVCFMT_RIGHT },
        { Localization::TW("Col.Total"), res.S(90), LVCFMT_RIGHT }
    });
    hasSavedColWidths_ = (host_.coordinator->GetConfig().columnWidths.count("live_v4") > 0);
    if (host_.onApplySavedColumnWidths) host_.onApplySavedColumnWidths("live_v4", lv_);
    if (host_.state->liveSort.column < 0 || host_.state->liveSort.column > 10) {
        host_.state->liveSort = { 8, false };
    }
    VirtualListView::UpdateSortArrows(lv_, host_.state->liveSort);
    VirtualListView::SetCellTooltipProvider(lv_, [this](int row, int col) -> std::wstring {
        if (row < 0 || row >= static_cast<int>(filteredRows_.size())) return {};
        const auto& c = filteredRows_[static_cast<size_t>(row)];
        switch (col) {
            case 0: return Utf8ToWide(c.trafficType);
            case 1: {
                std::wstring p = Utf8ToWide(c.process);
                std::wstring fullPath = ProcessPathService::LookupCachedPathOnly(c.process);
                if (!fullPath.empty() && _wcsicmp(fullPath.c_str(), p.c_str()) != 0) {
                    p += L"\n" + fullPath;
                }
                return p;
            }
            case 2: {
                std::string fullClient = LanDeviceService::FormatClientDisplay(c.sourceIp, true);
                std::string inb = LanDeviceService::FormatInboundDisplay(c.inboundType, c.inboundPort);
                if (!inb.empty()) {
                    fullClient += " · " + inb;
                }
                if (!c.inboundName.empty() && !ContainsIgnoreCase(fullClient, c.inboundName)) {
                    fullClient += " (" + c.inboundName + ")";
                }
                return Utf8ToWide(fullClient);
            }
            case 3: {
                std::wstring tgt = Utf8ToWide(FormatTargetEndpoint(c));
                if (!c.host.empty() && !c.destIp.empty()) {
                    std::wstring ep = Utf8ToWide(c.EndpointDisplay());
                    if (!ep.empty() && _wcsicmp(ep.c_str(), tgt.c_str()) != 0) {
                        tgt += L"\n" + ep;
                    }
                }
                return tgt;
            }
            case 4: return Utf8ToWide(c.protocol);
            case 5: return c.rule.empty() ? std::wstring{} : Utf8ToWide(c.rule);
            case 6: return Utf8ToWide(c.chainSummary.empty() ? c.outbound : c.chainSummary);
            case 7: {
                if (c.startedEpochSec > 0) {
                    int64_t age = std::max<int64_t>(0, nowEpochSec_ - c.startedEpochSec);
                    return Utf8ToWide(FormatDurationSeconds(age));
                }
                return {};
            }
            case 8: return c.downloadRateBps > 0 ? FormatRateW(c.downloadRateBps) : std::wstring{};
            case 9: return c.uploadRateBps > 0 ? FormatRateW(c.uploadRateBps) : std::wstring{};
            case 10: return FormatBytesW(c.TotalBytes());
            default: return {};
        }
    });

    editSearch_ = CreateWindowExW(
        0, L"EDIT", Utf8ToWide(host_.state->liveSearch).c_str(),
        WS_CHILD | ES_AUTOHSCROLL | WS_TABSTOP,
        0, 0, 180, 22, host_.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdSearchEdit)), host_.hInst, nullptr);
    SendMessageW(editSearch_, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
    SendMessageW(editSearch_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("Live.Search").c_str()));
}

void LiveConnectionsView::SetVisible(bool visible) {
    visible_ = visible;
    int sw = visible ? SW_SHOW : SW_HIDE;
    if (lv_) ShowWindow(lv_, sw);
    if (editSearch_) ShowWindow(editSearch_, sw);
    if (visible && editSearch_) {
        std::wstring cur = Utf8ToWide(host_.state->liveSearch);
        wchar_t buf[256]{};
        GetWindowTextW(editSearch_, buf, 256);
        if (cur != buf) {
            suppressSearchChange_ = true;
            SetWindowTextW(editSearch_, cur.c_str());
            suppressSearchChange_ = false;
        }
        RefreshLive(rawSnapshot_.empty());
    }
}

void LiveConnectionsView::ApplyThemeAndLanguage() {
    auto& res = *host_.res;
    if (lv_) {
        VirtualListView::ApplyTheme(lv_, res, host_.rowHeightImgList);
        VirtualListView::UpdateColumnHeaders(lv_, {
            Localization::TW("Col.Type"),
            Localization::TW("Col.Process"),
            Localization::TW("Col.Client"),
            Localization::TW("Col.Target"),
            Localization::TW("Col.Protocol"),
            Localization::TW("Col.Rule"),
            Localization::TW("Col.Chain"),
            Localization::TW("Col.Duration"),
            Localization::TW("Col.DownRate"),
            Localization::TW("Col.UpRate"),
            Localization::TW("Col.Total")
        });
        VirtualListView::UpdateSortArrows(lv_, host_.state->liveSort);
    }
    if (editSearch_) {
        SendMessageW(editSearch_, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
        SendMessageW(editSearch_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("Live.Search").c_str()));
        InvalidateRect(editSearch_, nullptr, TRUE);
    }
    if (visible_) Layout(bounds_);
}

void LiveConnectionsView::InvalidateIcons() {
    if (visible_ && lv_) InvalidateRect(lv_, nullptr, FALSE);
}

void LiveConnectionsView::Layout(const RECT& rc) {
    bounds_ = rc;
    auto& res = *host_.res;
    int W = rc.right - rc.left;
    int H = rc.bottom - rc.top;
    if (W <= 0 || H <= 0) return;

    int gap = res.S(12);
    int pad = res.S(14);

    // 1. 顶部实时带宽监控带（左侧实时 ↓/↑ 读数、外接/热点提示与暂停按钮，右侧 60s 实时波形图）
    int heroH = res.S(138);
    rcHeroCard_ = { rc.left, rc.top, rc.right, rc.top + heroH };
    int leftPaneW = std::clamp<int>(W * 36 / 100, res.S(320), res.S(420));
    rcPauseBtn_ = { rcHeroCard_.left + pad, rcHeroCard_.bottom - res.S(12) - res.S(34), rcHeroCard_.left + pad + res.S(102), rcHeroCard_.bottom - res.S(12) };
    rcRemoteHint_ = { rcHeroCard_.left + pad, rcHeroCard_.top + res.S(68), rcHeroCard_.left + leftPaneW - res.S(10), rcHeroCard_.top + res.S(88) };
    rcSparkPlot_ = {
        rcHeroCard_.left + leftPaneW + res.S(14),
        rcHeroCard_.top + res.S(34),
        rcHeroCard_.right - pad,
        rcHeroCard_.bottom - res.S(10)
    };

    // 2. 下半区连接表卡片
    rcTableCard_ = { rc.left, rcHeroCard_.bottom + gap, rc.right, rc.bottom };
    int topY = rcTableCard_.top + res.S(12);
    int ctlH = res.S(38);

    int dockLeft = rcTableCard_.left + pad;
    int dockPad = res.S(3);
    int segGap = res.S(3);
    int x = dockLeft + dockPad;
    HDC hdc = GetDC(host_.hwnd);
    HGDIOBJ oldF = hdc ? SelectObject(hdc, res.fontSmallBold ? res.fontSmallBold : res.fontSmall) : nullptr;
    for (int i = 0; i < 6; ++i) {
        std::wstring lbl = Localization::TW(kFilterLocKeys[i]);
        SIZE sz{ res.S(50), res.S(16) };
        if (hdc) GetTextExtentPoint32W(hdc, lbl.c_str(), static_cast<int>(lbl.size()), &sz);
        int bw = std::max<int>(res.S(54), static_cast<int>(sz.cx) + res.S(24));
        rcFilterBtns_[i] = { x, topY + dockPad, x + bw, topY + ctlH - dockPad };
        x += bw + segGap;
    }
    rcFilterDock_ = { dockLeft, topY, x + dockPad - segGap, topY + ctlH };
    int wantSearchW = res.S(320);
    if (hdc) {
        SelectObject(hdc, res.fontRegular);
        std::wstring cueTxt = Localization::TW("Live.Search");
        SIZE csz{};
        if (GetTextExtentPoint32W(hdc, cueTxt.c_str(), static_cast<int>(cueTxt.size()), &csz)) {
            wantSearchW = std::max<int>(res.S(300), static_cast<int>(csz.cx) + res.S(58));
        }
        if (oldF) SelectObject(hdc, oldF);
        ReleaseDC(host_.hwnd, hdc);
    }

    int searchAvail = static_cast<int>(rcTableCard_.right - pad - (rcFilterDock_.right + res.S(12)));
    int listTop = topY + ctlH + res.S(12);
    if (searchAvail >= wantSearchW) {
        int searchW = std::min<int>(searchAvail, std::max<int>(wantSearchW, res.S(380)));
        rcSearchBox_ = { rcTableCard_.right - pad - searchW, topY, rcTableCard_.right - pad, topY + ctlH };
    } else {
        int sY = topY + ctlH + res.S(10);
        rcSearchBox_ = { rcTableCard_.left + pad, sY, rcTableCard_.right - pad, sY + ctlH };
        listTop = sY + ctlH + res.S(12);
    }
    int clearSz = res.S(20);
    rcSearchClear_ = { rcSearchBox_.right - res.S(6) - clearSz, rcSearchBox_.top + (ctlH - clearSz) / 2, rcSearchBox_.right - res.S(6), rcSearchBox_.top + (ctlH + clearSz) / 2 };

    if (editSearch_) {
        int editH = res.S(24);
        int editRight = host_.state->liveSearch.empty() ? (rcSearchBox_.right - res.S(10)) : (rcSearchClear_.left - res.S(4));
        VirtualListView::SetChildRect(editSearch_,
            rcSearchBox_.left + res.S(28),
            rcSearchBox_.top + (ctlH - editH) / 2,
            std::max<int>(30, static_cast<int>(editRight - (rcSearchBox_.left + res.S(28)))),
            editH);
    }

    if (lv_) {
        int lvW = std::max<int>(10, W - res.S(2));
        VirtualListView::SetChildRect(lv_,
            rcTableCard_.left + res.S(1),
            listTop,
            lvW,
            std::max<int>(10, static_cast<int>(rcTableCard_.bottom - listTop - res.S(2))));
        if (!hasSavedColWidths_) {
            VirtualListView::FitColumnsToWidth(lv_, {
                { 0.00, res.S(72),  res.S(78) },  // Type pill
                { 0.11, res.S(102), res.S(186) }, // Process
                { 0.12, res.S(106), res.S(210) }, // Source Client / Inbound
                { 0.20, res.S(134), 0 },          // Target host:port
                { 0.00, res.S(46),  res.S(54) },  // Protocol
                { 0.13, res.S(86),  0 },          // Rule
                { 0.13, res.S(94),  0 },          // Policy Chain
                { 0.05, res.S(64),  res.S(96) },  // Duration
                { 0.09, res.S(96),  res.S(128) }, // Down Rate
                { 0.08, res.S(96),  res.S(124) }, // Up Rate
                { 0.08, res.S(90),  res.S(118) }  // Total
            }, lvW, res.dpi);
        }
    }
}

void LiveConnectionsView::RefreshLive(bool forceWhenPaused) {
    rateHistory_ = host_.coordinator->GetRateHistory("ALL");
    activeHotspotDeviceCount_ = LanDeviceService::CountActiveHotspotDevices();
    bool wasEmpty = rawSnapshot_.empty();
    if (!host_.state->livePaused || forceWhenPaused || wasEmpty) {
        rawSnapshot_ = host_.coordinator->GetLiveConnections();
        nowEpochSec_ = CurrentUtcEpochSeconds();
    }
    ApplyFilterAndSort();
    SyncListView();
    if (visible_) {
        InvalidateRect(host_.hwnd, &rcHeroCard_, FALSE);
        if (wasEmpty && !rawSnapshot_.empty()) {
            InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
        }
    }
}

void LiveConnectionsView::TogglePause() {
    host_.state->livePaused = !host_.state->livePaused;
    if (!host_.state->livePaused) RefreshLive(true);
    if (visible_) InvalidateRect(host_.hwnd, &rcHeroCard_, FALSE);
}

void LiveConnectionsView::FocusSearch() {
    if (visible_ && editSearch_) {
        SetFocus(editSearch_);
        SendMessageW(editSearch_, EM_SETSEL, 0, -1);
    }
}

bool LiveConnectionsView::HandleEscape() {
    if (!visible_) return false;
    if (!host_.state->liveSearch.empty()) {
        host_.state->liveSearch.clear();
        hoveredSearchClear_ = false;
        suppressSearchChange_ = true;
        if (editSearch_) SetWindowTextW(editSearch_, L"");
        suppressSearchChange_ = false;
        Layout(bounds_);
        ApplyFilterAndSort();
        SyncListView();
        InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
        InvalidateRect(host_.hwnd, &rcHeroCard_, FALSE);
        return true;
    }
    if (host_.state->livePaused) {
        TogglePause();
        return true;
    }
    return false;
}

void LiveConnectionsView::ApplyFilterAndSort() {
    filteredRows_.clear();
    totalDownBps_ = 0;
    totalUpBps_ = 0;
    remoteFlowCount_ = 0;
    int fm = host_.state->liveFilterMode;
    std::string kw = host_.state->liveSearch;

    for (const auto& c : rawSnapshot_) {
        if (c.clientKind != 0) ++remoteFlowCount_;
        if (fm == 1 && c.downloadRateBps <= 0 && c.uploadRateBps <= 0) continue;
        if (fm == 2 && !EqualsIgnoreCase(c.trafficType, "PROXY")) continue;
        if (fm == 3 && !EqualsIgnoreCase(c.trafficType, "DIRECT")) continue;
        if (fm == 4 && !EqualsIgnoreCase(c.trafficType, "SYSTEM")) continue;
        if (fm == 5 && c.clientKind == 0) continue;

        if (!kw.empty()) {
            bool hit = ContainsIgnoreCase(c.process, kw)
                || ContainsIgnoreCase(c.host, kw)
                || ContainsIgnoreCase(c.destIp, kw)
                || ContainsIgnoreCase(std::to_string(c.destPort), kw)
                || ContainsIgnoreCase(c.protocol, kw)
                || ContainsIgnoreCase(c.rule, kw)
                || ContainsIgnoreCase(c.outbound, kw)
                || ContainsIgnoreCase(c.chainSummary, kw)
                || ContainsIgnoreCase(c.inboundName, kw)
                || ContainsIgnoreCase(c.inboundIp, kw)
                || LanDeviceService::MatchesClientKeyword(c.sourceIp, c.inboundType, c.inboundPort, kw);
            if (!hit) continue;
        }
        totalDownBps_ += c.downloadRateBps;
        totalUpBps_ += c.uploadRateBps;
        filteredRows_.push_back(c);
    }

    const auto& s = host_.state->liveSort;
    int col = (s.column < 0 || s.column > 10) ? 8 : s.column;
    bool asc = s.ascending;
    int64_t nowSec = nowEpochSec_;

    std::sort(filteredRows_.begin(), filteredRows_.end(), [col, asc, nowSec](const LiveConnectionRow& a, const LiveConnectionRow& b) {
        int cmp = 0;
        switch (col) {
            case 0: cmp = _stricmp(a.trafficType.c_str(), b.trafficType.c_str()); break;
            case 1: cmp = _stricmp(a.process.c_str(), b.process.c_str()); break;
            case 2: {
                if (a.clientKind != b.clientKind) cmp = (a.clientKind > b.clientKind) ? -1 : 1;
                else cmp = _stricmp(a.sourceIp.c_str(), b.sourceIp.c_str());
                break;
            }
            case 3: cmp = _stricmp(FormatTargetEndpoint(a).c_str(), FormatTargetEndpoint(b).c_str()); break;
            case 4: cmp = _stricmp(a.protocol.c_str(), b.protocol.c_str()); break;
            case 5: cmp = _stricmp(a.rule.c_str(), b.rule.c_str()); break;
            case 6: {
                const std::string& ca = a.chainSummary.empty() ? a.outbound : a.chainSummary;
                const std::string& cb = b.chainSummary.empty() ? b.outbound : b.chainSummary;
                cmp = _stricmp(ca.c_str(), cb.c_str());
                break;
            }
            case 7: {
                int64_t da = a.startedEpochSec > 0 ? std::max<int64_t>(0, nowSec - a.startedEpochSec) : 0;
                int64_t db = b.startedEpochSec > 0 ? std::max<int64_t>(0, nowSec - b.startedEpochSec) : 0;
                cmp = (da < db) ? -1 : (da > db ? 1 : 0);
                break;
            }
            case 8: cmp = (a.downloadRateBps < b.downloadRateBps) ? -1 : (a.downloadRateBps > b.downloadRateBps ? 1 : 0); break;
            case 9: cmp = (a.uploadRateBps < b.uploadRateBps) ? -1 : (a.uploadRateBps > b.uploadRateBps ? 1 : 0); break;
            case 10: cmp = (a.TotalBytes() < b.TotalBytes()) ? -1 : (a.TotalBytes() > b.TotalBytes() ? 1 : 0); break;
            default: break;
        }
        if (cmp == 0) cmp = (a.TotalBytes() < b.TotalBytes()) ? -1 : (a.TotalBytes() > b.TotalBytes() ? 1 : 0);
        if (cmp == 0) cmp = _stricmp(a.id.c_str(), b.id.c_str());
        return asc ? (cmp < 0) : (cmp > 0);
    });
}

void LiveConnectionsView::SyncListView() {
    if (!lv_) return;
    std::vector<std::string> newKeys;
    newKeys.reserve(filteredRows_.size());
    for (const auto& c : filteredRows_) {
        if (!c.id.empty()) newKeys.push_back(c.source + "|" + c.id);
        else newKeys.push_back(c.source + "|" + ToLowerAscii(c.process) + "|" + c.destIp + ":" + std::to_string(c.destPort) + "|" + std::to_string(c.srcPort));
    }
    VirtualListView::SyncCountAndSelection(lv_, static_cast<int>(filteredRows_.size()), rowKeys_, newKeys, suppressLvNotify_);
    rowKeys_ = std::move(newKeys);
}

RowActionTarget LiveConnectionsView::BuildRowTarget(int rowIdx) const {
    RowActionTarget t;
    if (rowIdx < 0 || rowIdx >= static_cast<int>(filteredRows_.size())) return t;
    const auto& c = filteredRows_[rowIdx];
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
    return t;
}

void LiveConnectionsView::Paint(HDC hdc, Gdiplus::Graphics& g) {
    if (!visible_) return;
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    SetBkMode(hdc, TRANSPARENT);
    int pad = res.S(14);

    // 1. 顶部实时带宽监控带
    const auto& acc = ThemeManager::Accent();
    DrawElevatedCard(g, rcHeroCard_, res.Sf(6.0f));
    int splitX = rcSparkPlot_.left - res.S(14);
    Gdiplus::Pen divPen(ToGpColor(pal.borderSubtle), 1.0f);
    g.DrawLine(&divPen, static_cast<float>(splitX), static_cast<float>(rcHeroCard_.top + res.S(14)),
        static_cast<float>(splitX), static_cast<float>(rcHeroCard_.bottom - res.S(14)));

    HGDIOBJ oldF = SelectObject(hdc, res.fontKpiSm);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring dnTxt = L"↓ " + FormatRateW(totalDownBps_);
    RECT drc = { rcHeroCard_.left + pad, rcHeroCard_.top + res.S(10), splitX - res.S(8), rcHeroCard_.top + res.S(44) };
    DrawTextW(hdc, dnTxt.c_str(), -1, &drc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, dnTxt, drc);

    SelectObject(hdc, res.fontRegular);
    SetTextColor(hdc, pal.textSecondary);
    std::wstring upTxt = L"↑ " + FormatRateW(totalUpBps_);
    RECT urc = { rcHeroCard_.left + pad, rcHeroCard_.top + res.S(44), splitX - res.S(8), rcHeroCard_.top + res.S(66) };
    DrawTextW(hdc, upTxt.c_str(), -1, &urc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, upTxt, urc);

    // 外接局域网 / 热点设备活跃摘要（可点击一键筛选）
    SelectObject(hdc, res.fontSmall);
    bool hasRemote = (remoteFlowCount_ > 0 || activeHotspotDeviceCount_ > 0);
    SetTextColor(hdc, (hasRemote || hoveredRemoteHint_) ? acc.base : pal.textMuted);
    std::wstring remTxt = Localization::F2W("Client.RemoteSummary",
        std::to_wstring(remoteFlowCount_), std::to_wstring(activeHotspotDeviceCount_));
    RECT rrc = rcRemoteHint_;
    DrawTextW(hdc, remTxt.c_str(), -1, &rrc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, remTxt, rrc);

    // 暂停/继续按钮 + 活跃数（纯文字居中胶囊按钮）
    bool paused = host_.state->livePaused;
    COLORREF pBg = paused ? acc.base : (hoveredPause_ ? pal.bgHover : pal.bgSurface);
    COLORREF pBd = paused ? acc.base : pal.borderStrong;
    COLORREF pFg = paused ? RGB(255, 255, 255) : pal.textPrimary;
    DrawRoundRectAA(g, rcPauseBtn_, res.Sf(6.0f), ToGpColor(pBg), ToGpColor(pBd), paused ? 0.0f : 1.0f);
    SelectObject(hdc, res.fontSmall);
    SetTextColor(hdc, pFg);
    RECT pTr = rcPauseBtn_;
    std::wstring pauseTxt = Localization::TW(paused ? "Live.Resume" : "Live.Pause");
    DrawTextW(hdc, pauseTxt.c_str(), -1, &pTr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, pauseTxt, pTr);

    std::wstring cntTxt = Localization::F2W("Audit.LiveCount", std::to_wstring(filteredRows_.size()), std::to_wstring(rawSnapshot_.size()));
    if (paused) cntTxt = Localization::TW("Live.PausedTag") + L" · " + cntTxt;
    SetTextColor(hdc, paused ? pal.textPrimary : pal.textSecondary);
    RECT cntRc = { rcPauseBtn_.right + res.S(10), rcPauseBtn_.top, splitX - res.S(8), rcPauseBtn_.bottom };
    DrawTextW(hdc, cntTxt.c_str(), -1, &cntRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, cntTxt, cntRc);

    // 右侧波形图小标题与 60s 曲线
    SelectObject(hdc, res.fontSmall);
    SetTextColor(hdc, pal.textSecondary);
    RECT wHdr = { rcSparkPlot_.left, rcHeroCard_.top + res.S(7), rcSparkPlot_.right - res.S(90), rcHeroCard_.top + res.S(24) };
    std::wstring bwTitle = Localization::TW("Live.BandwidthTitle");
    DrawTextW(hdc, bwTitle.c_str(), -1, &wHdr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, bwTitle, wHdr);
    SparklineChart::Draw(hdc, g, rcSparkPlot_, rateHistory_, res, hoveredSparkSlot_);

    // 2. 下半区连接表卡片
    DrawElevatedCard(g, rcTableCard_, res.Sf(6.0f));
    DrawRoundRectAA(g, rcFilterDock_, res.Sf(5.0f), ToGpColor(pal.bgDockTrack), ToGpColor(pal.borderSubtle), 1.0f);
    for (int i = 0; i < 6; ++i) {
        bool active = (host_.state->liveFilterMode == i);
        bool hov = (hoveredFilter_ == i);
        if (active) DrawRoundRectAA(g, rcFilterBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgSurface), ToGpColor(pal.borderSubtle), 1.0f);
        else if (hov) DrawRoundRectAA(g, rcFilterBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, active ? acc.base : pal.textSecondary);
        RECT tr = rcFilterBtns_[i];
        std::wstring flbl = Localization::TW(kFilterLocKeys[i]);
        DrawTextW(hdc, flbl.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, flbl, tr);
    }

    DrawModernInputBoxAA(g, rcSearchBox_, GetFocus() == editSearch_, false, res.dpi);
    DrawVectorIcon(g, VectorIconId::Search,
        static_cast<float>(rcSearchBox_.left + res.S(8)),
        static_cast<float>(rcSearchBox_.top + (rcSearchBox_.bottom - rcSearchBox_.top - res.S(14)) / 2),
        res.Sf(14.0f), pal.textMuted, 1.5f);
    if (!host_.state->liveSearch.empty()) {
        if (hoveredSearchClear_) DrawRoundRectAA(g, rcSearchClear_, res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        DrawVectorIcon(g, VectorIconId::Close,
            static_cast<float>(rcSearchClear_.left + res.S(5)),
            static_cast<float>(rcSearchClear_.top + res.S(5)),
            res.Sf(10.0f), hoveredSearchClear_ ? pal.textPrimary : pal.textMuted, 1.5f);
    }

    SelectObject(hdc, oldF);
}

bool LiveConnectionsView::HandleCommand(WORD id, WORD code, HWND) {
    if (id == kIdSearchEdit && (code == EN_SETFOCUS || code == EN_KILLFOCUS)) {
        if (visible_) InvalidateRect(host_.hwnd, &rcSearchBox_, FALSE);
        return true;
    }
    if (id == kIdSearchEdit && code == EN_CHANGE && !suppressSearchChange_) {
        wchar_t buf[256]{};
        GetWindowTextW(editSearch_, buf, 256);
        std::string next = TrimAscii(WideToUtf8(buf));
        if (next != host_.state->liveSearch) {
            bool wasEmpty = host_.state->liveSearch.empty();
            host_.state->liveSearch = next;
            if (wasEmpty != next.empty()) {
                Layout(bounds_);
                InvalidateRect(host_.hwnd, &rcSearchBox_, FALSE);
            }
            ApplyFilterAndSort();
            SyncListView();
            if (lv_) InvalidateRect(lv_, nullptr, FALSE);
            InvalidateRect(host_.hwnd, &rcHeroCard_, FALSE);
        }
        return true;
    }
    return false;
}

bool LiveConnectionsView::HandleCtlColorEdit(HDC hdc, HWND ctl, HBRUSH& outBrush) {
    if (ctl != editSearch_) return false;
    const auto& pal = ThemeManager::Colors();
    SetTextColor(hdc, pal.textPrimary);
    SetBkColor(hdc, pal.bgSurface);
    outBrush = host_.res->brSurface;
    return true;
}

bool LiveConnectionsView::HandleNotify(const NMHDR* hdr, LRESULT& outResult) {
    if (!hdr || hdr->hwndFrom != lv_) return false;

    if (hdr->code == LVN_GETDISPINFOW) {
        auto* di = reinterpret_cast<const NMLVDISPINFOW*>(hdr);
        int idx = di->item.iItem;
        if (idx >= 0 && idx < static_cast<int>(filteredRows_.size()) && (di->item.mask & LVIF_TEXT)) {
            const auto& c = filteredRows_[idx];
            switch (di->item.iSubItem) {
                case 0: dispBuf_ = Utf8ToWide(c.trafficType); break;
                case 1: dispBuf_ = Utf8ToWide(c.process); break;
                case 2: dispBuf_ = Utf8ToWide(FormatClientCell(c)); break;
                case 3: dispBuf_ = Utf8ToWide(FormatTargetEndpoint(c)); break;
                case 4: dispBuf_ = Utf8ToWide(c.protocol); break;
                case 5: dispBuf_ = Utf8ToWide(c.rule.empty() ? "-" : c.rule); break;
                case 6: dispBuf_ = Utf8ToWide(c.chainSummary.empty() ? c.outbound : c.chainSummary); break;
                case 7: {
                    if (c.startedEpochSec > 0) {
                        int64_t age = std::max<int64_t>(0, nowEpochSec_ - c.startedEpochSec);
                        dispBuf_ = Utf8ToWide(FormatDurationSeconds(age));
                    } else {
                        dispBuf_ = L"-";
                    }
                    break;
                }
                case 8: dispBuf_ = c.downloadRateBps > 0 ? FormatRateW(c.downloadRateBps) : L"-"; break;
                case 9: dispBuf_ = c.uploadRateBps > 0 ? FormatRateW(c.uploadRateBps) : L"-"; break;
                case 10: dispBuf_ = FormatBytesW(c.TotalBytes()); break;
                default: dispBuf_.clear(); break;
            }
            wcsncpy_s(di->item.pszText, di->item.cchTextMax, dispBuf_.c_str(), _TRUNCATE);
        }
        outResult = 0;
        return true;
    }

    if (hdr->code == LVN_COLUMNCLICK) {
        auto* lv = reinterpret_cast<const NMLISTVIEW*>(hdr);
        auto& s = host_.state->liveSort;
        if (s.column == lv->iSubItem) s.ascending = !s.ascending;
        else {
            s.column = lv->iSubItem;
            s.ascending = (lv->iSubItem <= 6);
        }
        VirtualListView::UpdateSortArrows(lv_, s);
        ApplyFilterAndSort();
        SyncListView();
        outResult = 0;
        return true;
    }

    if (hdr->code == NM_DBLCLK) {
        int sel = ListView_GetNextItem(lv_, -1, LVNI_SELECTED);
        if (sel >= 0 && sel < static_cast<int>(filteredRows_.size())) {
            const auto& c = filteredRows_[sel];
            DrillFilter df;
            if (c.clientKind != 0 && !c.sourceIp.empty()) {
                df.sourceIp = c.sourceIp;
                host_.onDrillIntoAnalytics(1, df);
            } else {
                if (!c.process.empty()) df.process = c.process;
                if (!c.host.empty()) df.host = c.host;
                host_.onDrillIntoAnalytics(1, df);
            }
        }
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

LRESULT LiveConnectionsView::OnCustomDraw(NMLVCUSTOMDRAW* cd) {
    const auto& pal = ThemeManager::Colors();
    switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT: return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT;
        case CDDS_POSTPAINT: VirtualListView::FillEmptyAreaPostPaint(lv_, cd); return CDRF_DODEFAULT;
        case CDDS_ITEMPREPAINT: return CDRF_NOTIFYSUBITEMDRAW;
        case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
            int idx = static_cast<int>(cd->nmcd.dwItemSpec);
            if (idx < 0 || idx >= static_cast<int>(filteredRows_.size())) return CDRF_DODEFAULT;
            const auto& c = filteredRows_[idx];
            bool selected = (ListView_GetItemState(lv_, idx, LVIS_SELECTED) & LVIS_SELECTED) != 0;
            COLORREF bg = selected ? pal.bgRowSelected : ((idx % 2 == 1) ? pal.bgRowAlt : pal.bgSurface);
            RECT cellRc{};
            VirtualListView::GetSubItemRectFixed(lv_, idx, cd->iSubItem, cellRc);

            std::wstring hlKw = Utf8ToWide(host_.state->liveSearch);

            if (cd->iSubItem == 0) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                DrawTrafficPillAA(cd->nmcd.hdc, cellRc, c.trafficType, host_.res->fontBadge, host_.res->dpi);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 1) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                HICON ico = host_.iconService->LookupOrQueue(c.process);
                DrawProcessCellWithIconAA(cd->nmcd.hdc, cellRc, ico, Utf8ToWide(c.process), host_.res->fontMedium, host_.res->dpi, false, false, false, hlKw, selected);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            // 显式单行自绘来源/接入列、协议列与时长列，彻底杜绝窄列换行挤压；搜索激活时同步高亮目标/规则/策略链列
            if (cd->iSubItem == 2 || cd->iSubItem == 4 || cd->iSubItem == 7 ||
                (!hlKw.empty() && (cd->iSubItem == 3 || cd->iSubItem == 5 || cd->iSubItem == 6))) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                std::wstring txt;
                COLORREF fg = pal.textBody;
                UINT align = DT_LEFT;
                HFONT useFont = host_.res->fontRegular;
                if (cd->iSubItem == 2) {
                    txt = Utf8ToWide(FormatClientCell(c));
                    if (c.clientKind == 1) {
                        fg = pal.warnFg;
                        useFont = host_.res->fontMedium;
                    } else if (c.clientKind == 2) {
                        fg = ThemeManager::Accent().base;
                        useFont = host_.res->fontMedium;
                    } else {
                        fg = pal.textSecondary;
                    }
                    align = DT_LEFT;
                } else if (cd->iSubItem == 3) {
                    txt = Utf8ToWide(FormatTargetEndpoint(c));
                } else if (cd->iSubItem == 4) {
                    txt = Utf8ToWide(c.protocol);
                    fg = pal.textSecondary;
                    align = DT_CENTER;
                } else if (cd->iSubItem == 5) {
                    txt = Utf8ToWide(c.rule.empty() ? "-" : c.rule);
                } else if (cd->iSubItem == 6) {
                    txt = Utf8ToWide(c.chainSummary.empty() ? c.outbound : c.chainSummary);
                } else {
                    if (c.startedEpochSec > 0) {
                        int64_t age = std::max<int64_t>(0, nowEpochSec_ - c.startedEpochSec);
                        txt = Utf8ToWide(FormatDurationSeconds(age));
                    } else {
                        txt = L"-";
                    }
                    fg = pal.textSecondary;
                    align = DT_RIGHT;
                }
                HGDIOBJ oldF = SelectObject(cd->nmcd.hdc, useFont);
                RECT tr = cellRc;
                tr.left += host_.res->S(6);
                tr.right -= host_.res->S(6);
                const std::wstring& useKw = (cd->iSubItem == 7) ? std::wstring{} : hlKw;
                DrawHighlightedTextW(cd->nmcd.hdc, txt, useKw, tr, align | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, fg, host_.res->dpi, selected);
                SelectObject(cd->nmcd.hdc, oldF);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 8 || cd->iSubItem == 9) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                bool isDown = (cd->iSubItem == 8);
                int64_t rate = isDown ? c.downloadRateBps : c.uploadRateBps;
                std::wstring txt = rate > 0 ? FormatRateW(rate) : L"-";
                HFONT useFont = (isDown && rate > 0) ? host_.res->fontMedium : host_.res->fontRegular;
                COLORREF fg = (rate <= 0) ? pal.textMuted : (isDown ? pal.textPrimary : pal.textSecondary);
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
            COLORREF fg = pal.textBody;
            VirtualListView::ApplySubItemColors(cd, bg, fg);
            return CDRF_NEWFONT;
        }
        default: return CDRF_DODEFAULT;
    }
}

bool LiveConnectionsView::HandleMouseMove(POINT pt) {
    if (!visible_) return false;
    bool changed = false;

    bool np = PtIn(rcPauseBtn_, pt);
    if (np != hoveredPause_) { hoveredPause_ = np; InvalidateRect(host_.hwnd, &rcHeroCard_, FALSE); changed = true; }

    bool nrh = PtIn(rcRemoteHint_, pt);
    if (nrh != hoveredRemoteHint_) { hoveredRemoteHint_ = nrh; InvalidateRect(host_.hwnd, &rcHeroCard_, FALSE); changed = true; }

    int nsp = SparklineChart::HitTestSlot(rcSparkPlot_, pt);
    if (nsp != hoveredSparkSlot_) { hoveredSparkSlot_ = nsp; InvalidateRect(host_.hwnd, &rcHeroCard_, FALSE); }

    int nf = -1;
    for (int i = 0; i < 6; ++i) if (PtIn(rcFilterBtns_[i], pt)) { nf = i; break; }
    if (nf != hoveredFilter_) { hoveredFilter_ = nf; InvalidateRect(host_.hwnd, &rcTableCard_, FALSE); changed = true; }

    bool nc = !host_.state->liveSearch.empty() && PtIn(rcSearchClear_, pt);
    if (nc != hoveredSearchClear_) { hoveredSearchClear_ = nc; InvalidateRect(host_.hwnd, &rcTableCard_, FALSE); changed = true; }

    return changed;
}

void LiveConnectionsView::HandleMouseLeave() {
    bool dirty = (hoveredPause_ || hoveredRemoteHint_ || hoveredFilter_ != -1 || hoveredSearchClear_ || hoveredSparkSlot_ != -1);
    hoveredPause_ = false;
    hoveredRemoteHint_ = false;
    hoveredFilter_ = -1;
    hoveredSearchClear_ = false;
    hoveredSparkSlot_ = -1;
    if (dirty && visible_) InvalidateRect(host_.hwnd, &bounds_, FALSE);
}

bool LiveConnectionsView::HandleLButtonDown(POINT pt) {
    if (!visible_) return false;
    if (PtIn(rcPauseBtn_, pt)) { TogglePause(); return true; }
    if (PtIn(rcRemoteHint_, pt)) {
        host_.state->liveFilterMode = (host_.state->liveFilterMode == 5) ? 0 : 5;
        ApplyFilterAndSort();
        SyncListView();
        InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
        InvalidateRect(host_.hwnd, &rcHeroCard_, FALSE);
        return true;
    }
    for (int i = 0; i < 6; ++i) {
        if (PtIn(rcFilterBtns_[i], pt)) {
            if (host_.state->liveFilterMode != i) {
                host_.state->liveFilterMode = i;
                ApplyFilterAndSort();
                SyncListView();
                InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
                InvalidateRect(host_.hwnd, &rcHeroCard_, FALSE);
            }
            return true;
        }
    }
    if (!host_.state->liveSearch.empty() && PtIn(rcSearchClear_, pt)) {
        host_.state->liveSearch.clear();
        hoveredSearchClear_ = false;
        suppressSearchChange_ = true;
        if (editSearch_) SetWindowTextW(editSearch_, L"");
        suppressSearchChange_ = false;
        Layout(bounds_);
        ApplyFilterAndSort();
        SyncListView();
        InvalidateRect(host_.hwnd, &rcTableCard_, FALSE);
        InvalidateRect(host_.hwnd, &rcHeroCard_, FALSE);
        return true;
    }
    if (editSearch_ && PtIn(rcSearchBox_, pt)) {
        SetFocus(editSearch_);
        return true;
    }
    return false;
}

bool LiveConnectionsView::HandleSetCursor(POINT clientPt) {
    if (!visible_) return false;
    if (PtIn(rcPauseBtn_, clientPt) || PtIn(rcRemoteHint_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    for (int i = 0; i < 6; ++i) if (PtIn(rcFilterBtns_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (!host_.state->liveSearch.empty() && PtIn(rcSearchClear_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    return false;
}

} // namespace tl
