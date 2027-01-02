#include "LiveConnectionsTable.h"
#include "../../services/LanDeviceService.h"
#include "../../services/Localization.h"
#include "../../services/ProcessPathService.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include <algorithm>

namespace tl {

namespace {

std::vector<std::wstring> LocalizedColumnHeaders() {
    return {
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
    };
}

} // namespace

std::string LiveConnectionsTable::FormatTargetEndpoint(const LiveConnectionRow& c) {
    if (!c.host.empty()) {
        return c.destPort > 0 ? (c.host + ":" + std::to_string(c.destPort)) : c.host;
    }
    return c.EndpointDisplay();
}

std::string LiveConnectionsTable::FormatClientCell(const LiveConnectionRow& c) {
    std::string base = LanDeviceService::FormatClientDisplay(c.sourceIp, false);
    std::string inb = LanDeviceService::FormatInboundDisplay(c.inboundType, c.inboundPort);
    if (!inb.empty()) {
        return base + " · " + inb;
    }
    return base;
}

std::wstring LiveConnectionsTable::FormatCellText(const LiveConnectionRow& c, int col, int64_t nowEpochSec) {
    switch (col) {
        case 0: return Utf8ToWide(c.trafficType);
        case 1: return Utf8ToWide(c.process);
        case 2: return Utf8ToWide(FormatClientCell(c));
        case 3: return Utf8ToWide(FormatTargetEndpoint(c));
        case 4: return Utf8ToWide(c.protocol);
        case 5: return Utf8ToWide(c.rule.empty() ? "-" : c.rule);
        case 6: return Utf8ToWide(c.chainSummary.empty() ? c.outbound : c.chainSummary);
        case 7:
            if (c.startedEpochSec > 0) {
                int64_t age = std::max<int64_t>(0, nowEpochSec - c.startedEpochSec);
                return Utf8ToWide(FormatDurationSeconds(age));
            }
            return L"-";
        case 8: return c.downloadRateBps > 0 ? FormatRateW(c.downloadRateBps) : L"-";
        case 9: return c.uploadRateBps > 0 ? FormatRateW(c.uploadRateBps) : L"-";
        case 10: return FormatBytesW(c.TotalBytes());
        default: return {};
    }
}

std::wstring LiveConnectionsTable::FormatCellTooltip(const LiveConnectionRow& c, int col, int64_t nowEpochSec) {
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
        case 7:
            if (c.startedEpochSec > 0) {
                int64_t age = std::max<int64_t>(0, nowEpochSec - c.startedEpochSec);
                return Utf8ToWide(FormatDurationSeconds(age));
            }
            return {};
        case 8: return c.downloadRateBps > 0 ? FormatRateW(c.downloadRateBps) : std::wstring{};
        case 9: return c.uploadRateBps > 0 ? FormatRateW(c.uploadRateBps) : std::wstring{};
        case 10: return FormatBytesW(c.TotalBytes());
        default: return {};
    }
}

RowActionTarget LiveConnectionsTable::BuildRowTarget(const LiveConnectionRow& c) {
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
    return t;
}

HWND LiveConnectionsTable::Create(
    HWND parent,
    HINSTANCE hInst,
    int id,
    const UiResources& res,
    HIMAGELIST rowHeightImgList,
    bool compact) {
    HWND lv = VirtualListView::Create(parent, hInst, id, res, rowHeightImgList);
    if (!lv) return nullptr;
    if (compact) {
        VirtualListView::SetColumns(lv, {
            { Localization::TW("Col.Type"), res.S(80), LVCFMT_LEFT },
            { Localization::TW("Col.Process"), res.S(116), LVCFMT_LEFT },
            { Localization::TW("Col.Client"), res.S(142), LVCFMT_LEFT },
            { Localization::TW("Col.Target"), res.S(172), LVCFMT_LEFT },
            { Localization::TW("Col.Protocol"), res.S(54), LVCFMT_CENTER },
            { Localization::TW("Col.Rule"), res.S(108), LVCFMT_LEFT },
            { Localization::TW("Col.Chain"), res.S(112), LVCFMT_LEFT },
            { Localization::TW("Col.Duration"), res.S(74), LVCFMT_RIGHT },
            { Localization::TW("Col.DownRate"), res.S(92), LVCFMT_RIGHT },
            { Localization::TW("Col.UpRate"), res.S(92), LVCFMT_RIGHT },
            { Localization::TW("Col.Total"), res.S(88), LVCFMT_RIGHT }
        });
    } else {
        VirtualListView::SetColumns(lv, {
            { Localization::TW("Col.Type"), res.S(80), LVCFMT_LEFT },
            { Localization::TW("Col.Process"), res.S(118), LVCFMT_LEFT },
            { Localization::TW("Col.Client"), res.S(146), LVCFMT_LEFT },
            { Localization::TW("Col.Target"), res.S(180), LVCFMT_LEFT },
            { Localization::TW("Col.Protocol"), res.S(54), LVCFMT_CENTER },
            { Localization::TW("Col.Rule"), res.S(112), LVCFMT_LEFT },
            { Localization::TW("Col.Chain"), res.S(118), LVCFMT_LEFT },
            { Localization::TW("Col.Duration"), res.S(78), LVCFMT_RIGHT },
            { Localization::TW("Col.DownRate"), res.S(96), LVCFMT_RIGHT },
            { Localization::TW("Col.UpRate"), res.S(96), LVCFMT_RIGHT },
            { Localization::TW("Col.Total"), res.S(90), LVCFMT_RIGHT }
        });
    }
    return lv;
}

void LiveConnectionsTable::InstallTooltipProvider(
    HWND lv,
    const std::vector<LiveConnectionRow>* rows,
    const int64_t* nowEpochSec) {
    if (!lv || !rows || !nowEpochSec) return;
    VirtualListView::SetCellTooltipProvider(lv, [rows, nowEpochSec](int row, int col) -> std::wstring {
        if (row < 0 || row >= static_cast<int>(rows->size())) return {};
        return FormatCellTooltip((*rows)[static_cast<size_t>(row)], col, *nowEpochSec);
    });
}

void LiveConnectionsTable::ApplyThemeAndLanguage(
    HWND lv,
    const UiResources& res,
    HIMAGELIST rowHeightImgList,
    const SortState& sort) {
    if (!lv) return;
    VirtualListView::ApplyTheme(lv, res, rowHeightImgList);
    VirtualListView::UpdateColumnHeaders(lv, LocalizedColumnHeaders());
    VirtualListView::UpdateSortArrows(lv, sort);
}

void LiveConnectionsTable::FitColumns(
    HWND lv,
    const UiResources& res,
    int availWidth,
    bool compact) {
    if (!lv) return;
    if (compact) {
        VirtualListView::FitColumnsToWidth(lv, {
            { 0.00, res.S(66),  res.S(66) },
            { 0.12, res.S(86),  res.S(168) },
            { 0.13, res.S(90),  res.S(186) },
            { 0.22, res.S(110), 0 },
            { 0.00, res.S(48),  res.S(48) },
            { 0.13, res.S(74),  res.S(160) },
            { 0.14, res.S(78),  res.S(172) },
            { 0.00, res.S(72),  res.S(72) },
            { 0.09, res.S(80),  res.S(114) },
            { 0.09, res.S(80),  res.S(114) },
            { 0.08, res.S(74),  res.S(108) }
        }, availWidth, res.dpi);
    } else {
        VirtualListView::FitColumnsToWidth(lv, {
            { 0.00, res.S(66),  res.S(66) },
            { 0.12, res.S(88),  res.S(176) },
            { 0.13, res.S(92),  res.S(196) },
            { 0.22, res.S(112), 0 },
            { 0.00, res.S(48),  res.S(48) },
            { 0.14, res.S(76),  0 },
            { 0.14, res.S(80),  0 },
            { 0.00, res.S(74),  res.S(74) },
            { 0.09, res.S(82),  res.S(120) },
            { 0.08, res.S(82),  res.S(118) },
            { 0.08, res.S(76),  res.S(114) }
        }, availWidth, res.dpi);
    }
}

void LiveConnectionsTable::SortRows(
    std::vector<LiveConnectionRow>& rows,
    const SortState& sort,
    int64_t nowEpochSec,
    DefaultSortMode defaultMode) {
    bool isDefault = (sort.column < 0 || sort.column > 10);
    int col = isDefault ? ((defaultMode == DefaultSortMode::CombinedRateFirst) ? -1 : 8) : sort.column;
    bool asc = isDefault ? false : sort.ascending;

    std::sort(rows.begin(), rows.end(), [col, asc, isDefault, nowEpochSec, defaultMode](const LiveConnectionRow& a, const LiveConnectionRow& b) {
        if (col < 0) {
            int64_t ra = a.downloadRateBps + a.uploadRateBps;
            int64_t rb = b.downloadRateBps + b.uploadRateBps;
            if (ra != rb) return ra > rb;
            if (a.TotalBytes() != b.TotalBytes()) return a.TotalBytes() > b.TotalBytes();
            return a.startedEpochSec > b.startedEpochSec;
        }
        int cmp = 0;
        switch (col) {
            case 0: cmp = _stricmp(a.trafficType.c_str(), b.trafficType.c_str()); break;
            case 1: cmp = _stricmp(a.process.c_str(), b.process.c_str()); break;
            case 2:
                if (defaultMode == DefaultSortMode::DownRateFirst) {
                    if (a.clientKind != b.clientKind) cmp = (a.clientKind > b.clientKind) ? -1 : 1;
                    else cmp = _stricmp(a.sourceIp.c_str(), b.sourceIp.c_str());
                } else {
                    cmp = _stricmp(FormatClientCell(a).c_str(), FormatClientCell(b).c_str());
                }
                break;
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
                int64_t da = a.startedEpochSec > 0 ? std::max<int64_t>(0, nowEpochSec - a.startedEpochSec) : 0;
                int64_t db = b.startedEpochSec > 0 ? std::max<int64_t>(0, nowEpochSec - b.startedEpochSec) : 0;
                cmp = (da < db) ? -1 : (da > db ? 1 : 0);
                break;
            }
            case 8: cmp = (a.downloadRateBps < b.downloadRateBps) ? -1 : (a.downloadRateBps > b.downloadRateBps ? 1 : 0); break;
            case 9: cmp = (a.uploadRateBps < b.uploadRateBps) ? -1 : (a.uploadRateBps > b.uploadRateBps ? 1 : 0); break;
            case 10: cmp = (a.TotalBytes() < b.TotalBytes()) ? -1 : (a.TotalBytes() > b.TotalBytes() ? 1 : 0); break;
            default: break;
        }
        if (cmp == 0 && isDefault) cmp = (a.uploadRateBps < b.uploadRateBps) ? -1 : (a.uploadRateBps > b.uploadRateBps ? 1 : 0);
        if (cmp == 0) cmp = (a.TotalBytes() < b.TotalBytes()) ? -1 : (a.TotalBytes() > b.TotalBytes() ? 1 : 0);
        if (cmp == 0) cmp = _stricmp(a.id.c_str(), b.id.c_str());
        return asc ? (cmp < 0) : (cmp > 0);
    });
}

void LiveConnectionsTable::SyncListView(
    HWND lv,
    const std::vector<LiveConnectionRow>& rows,
    std::vector<std::string>& rowKeys,
    bool& suppressNotify) {
    if (!lv) return;
    std::vector<std::string> newKeys;
    newKeys.reserve(rows.size());
    for (const auto& c : rows) {
        if (!c.id.empty()) {
            newKeys.push_back(c.source + "|" + c.id);
        } else {
            newKeys.push_back(c.source + "|" + c.protocol + "|" + ToLowerAscii(c.process) + "|"
                + c.EndpointDisplay() + "|" + std::to_string(c.srcPort));
        }
    }
    VirtualListView::SyncCountAndSelection(lv, static_cast<int>(rows.size()), rowKeys, newKeys, suppressNotify);
    rowKeys = std::move(newKeys);
}

bool LiveConnectionsTable::HandleNotify(const NMHDR* hdr, const NotifyContext& ctx, LRESULT& outResult) {
    if (!hdr || !ctx.lv || hdr->hwndFrom != ctx.lv || !ctx.rows) return false;

    if (hdr->code == LVN_GETDISPINFOW) {
        auto* di = reinterpret_cast<const NMLVDISPINFOW*>(hdr);
        int idx = di->item.iItem;
        if (idx >= 0 && idx < static_cast<int>(ctx.rows->size()) && (di->item.mask & LVIF_TEXT) && ctx.dispBuf) {
            *ctx.dispBuf = FormatCellText((*ctx.rows)[static_cast<size_t>(idx)], di->item.iSubItem, ctx.nowEpochSec);
            wcsncpy_s(di->item.pszText, di->item.cchTextMax, ctx.dispBuf->c_str(), _TRUNCATE);
        }
        outResult = 0;
        return true;
    }

    if (hdr->code == LVN_COLUMNCLICK) {
        auto* lv = reinterpret_cast<const NMLISTVIEW*>(hdr);
        if (ctx.sort) {
            VirtualListView::CycleSort(*ctx.sort, lv->iSubItem, lv->iSubItem <= 6);
            VirtualListView::UpdateSortArrows(ctx.lv, *ctx.sort);
            if (ctx.onSortChanged) ctx.onSortChanged();
        }
        outResult = 0;
        return true;
    }

    if (hdr->code == NM_DBLCLK) {
        int sel = ListView_GetNextItem(ctx.lv, -1, LVNI_SELECTED);
        if (sel >= 0 && sel < static_cast<int>(ctx.rows->size()) && ctx.onDrill) {
            const auto& c = (*ctx.rows)[static_cast<size_t>(sel)];
            DrillFilter df;
            if (ctx.drillSourceIpWhenRemote && c.clientKind != 0 && !c.sourceIp.empty()) {
                df.sourceIp = c.sourceIp;
            } else {
                if (!c.process.empty()) df.process = c.process;
                if (!c.host.empty()) df.host = c.host;
                else if (!ctx.drillSourceIpWhenRemote && !c.destIp.empty()) df.destIp = c.destIp;
            }
            ctx.onDrill(1, df);
        }
        outResult = 0;
        return true;
    }

    if (hdr->code == NM_RCLICK) {
        const auto* act = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
        int sel = act ? act->iItem : -1;
        if (sel >= 0 && sel < static_cast<int>(ctx.rows->size()) && ctx.onContextMenu) {
            POINT pt{};
            GetCursorPos(&pt);
            ctx.onContextMenu(BuildRowTarget((*ctx.rows)[static_cast<size_t>(sel)]), pt);
        }
        outResult = 0;
        return true;
    }

    if (hdr->code == NM_CUSTOMDRAW) {
        outResult = OnCustomDraw(reinterpret_cast<NMLVCUSTOMDRAW*>(const_cast<NMHDR*>(hdr)), ctx);
        return true;
    }

    return false;
}

LRESULT LiveConnectionsTable::OnCustomDraw(NMLVCUSTOMDRAW* cd, const NotifyContext& ctx) {
    if (!cd || !ctx.lv || !ctx.rows || !ctx.res) return CDRF_DODEFAULT;
    const auto& pal = ThemeManager::Colors();
    const auto& res = *ctx.res;

    switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT:
            return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT;
        case CDDS_POSTPAINT:
            VirtualListView::FillEmptyAreaPostPaint(ctx.lv, cd);
            return CDRF_DODEFAULT;
        case CDDS_ITEMPREPAINT:
            return CDRF_NOTIFYSUBITEMDRAW;
        case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
            int idx = static_cast<int>(cd->nmcd.dwItemSpec);
            if (idx < 0 || idx >= static_cast<int>(ctx.rows->size())) return CDRF_DODEFAULT;
            const auto& c = (*ctx.rows)[static_cast<size_t>(idx)];
            bool selected = (ListView_GetItemState(ctx.lv, idx, LVIS_SELECTED) & LVIS_SELECTED) != 0;
            COLORREF bg = selected ? pal.bgRowSelected : ((idx % 2 == 1) ? pal.bgRowAlt : pal.bgSurface);
            RECT cellRc{};
            VirtualListView::GetSubItemRectFixed(ctx.lv, idx, cd->iSubItem, cellRc);

            if (cd->iSubItem == 0) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                DrawTrafficPillAA(cd->nmcd.hdc, cellRc, c.trafficType, res.fontBadge, res.dpi);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 1) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                HICON ico = ctx.iconService ? ctx.iconService->LookupOrQueue(c.process) : nullptr;
                DrawProcessCellWithIconAA(
                    cd->nmcd.hdc, cellRc, ico, Utf8ToWide(c.process),
                    res.fontMedium, res.dpi, false, false, false, ctx.highlightKw, selected);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 2 || cd->iSubItem == 4 || cd->iSubItem == 7 ||
                (!ctx.highlightKw.empty() && (cd->iSubItem == 3 || cd->iSubItem == 5 || cd->iSubItem == 6))) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                std::wstring txt = FormatCellText(c, cd->iSubItem, ctx.nowEpochSec);
                COLORREF fg = pal.textBody;
                UINT align = DT_LEFT;
                HFONT useFont = res.fontRegular;
                if (cd->iSubItem == 2) {
                    if (c.clientKind == 1) {
                        fg = pal.warnFg;
                        useFont = res.fontMedium;
                    } else if (c.clientKind == 2) {
                        fg = ThemeManager::Accent().base;
                        useFont = res.fontMedium;
                    } else {
                        fg = pal.textSecondary;
                    }
                } else if (cd->iSubItem == 4) {
                    fg = pal.textSecondary;
                    align = DT_CENTER;
                    useFont = res.fontMonoSmall;
                } else if (cd->iSubItem == 7) {
                    fg = pal.textSecondary;
                    align = DT_RIGHT;
                    useFont = res.fontMonoSmall;
                }
                HGDIOBJ oldF = SelectObject(cd->nmcd.hdc, useFont);
                RECT tr = cellRc;
                tr.left += res.S(8);
                tr.right -= res.S(8);
                static const std::wstring kEmpty;
                const std::wstring& useKw = (cd->iSubItem == 7) ? kEmpty : ctx.highlightKw;
                DrawHighlightedTextW(
                    cd->nmcd.hdc, txt, useKw, tr,
                    align | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
                    fg, res.dpi, selected);
                SelectObject(cd->nmcd.hdc, oldF);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 8 || cd->iSubItem == 9) {
                bool isDown = (cd->iSubItem == 8);
                int64_t rate = isDown ? c.downloadRateBps : c.uploadRateBps;
                std::wstring txt = rate > 0 ? FormatRateW(rate) : L"-";
                HFONT useFont = (isDown && rate > 0) ? res.fontMonoMedium : res.fontMono;
                COLORREF fg = (rate <= 0) ? pal.textMuted : (isDown ? pal.textPrimary : pal.textSecondary);
                DirectRender::DrawListSubItemDWrite(cd->nmcd.hdc, cellRc, txt, useFont, bg, fg, DT_RIGHT, res.dpi, true, 8, 8);
                return CDRF_SKIPDEFAULT;
            }
            {
                std::wstring txt = FormatCellText(c, cd->iSubItem, ctx.nowEpochSec);
                bool isTotalCol = (cd->iSubItem == 10);
                HFONT useFont = isTotalCol ? res.fontMono : res.fontRegular;
                UINT align = isTotalCol ? DT_RIGHT : DT_LEFT;
                COLORREF fg = isTotalCol ? pal.textPrimary : pal.textBody;
                DirectRender::DrawListSubItemDWrite(cd->nmcd.hdc, cellRc, txt, useFont, bg, fg, align, res.dpi, true, 8, 8);
                return CDRF_SKIPDEFAULT;
            }
        }
        default:
            return CDRF_DODEFAULT;
    }
}

} // namespace tl
