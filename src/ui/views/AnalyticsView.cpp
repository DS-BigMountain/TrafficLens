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
#include <cwctype>

namespace tl {

namespace {

bool PtIn(const RECT& r, POINT p) {
    return PtInRect(&r, p) != FALSE;
}

COLORREF BlendRgbLocal(COLORREF a, COLORREF b, double t) {
    t = std::clamp(t, 0.0, 1.0);
    auto mix = [t](int x, int y) -> BYTE {
        return static_cast<BYTE>(std::clamp<int>(static_cast<int>(std::lround(x * (1.0 - t) + y * t)), 0, 255));
    };
    return RGB(mix(GetRValue(a), GetRValue(b)), mix(GetGValue(a), GetGValue(b)), mix(GetBValue(a), GetBValue(b)));
}

// 内部维度编号：0=process, 1=host, 2=dest_ip, 3=dest_port, 4=rule, 5=outbound, 6=client, 7=logs
// 界面按钮排布顺序：「日志」置于流量审计第一位，其后依次为进程、来源设备、域名、目标IP、端口、规则、节点
constexpr int kDimBtnCount = 8;
constexpr int kDimBtnOrder[kDimBtnCount] = { 7, 0, 6, 1, 2, 3, 4, 5 };

const char* kDimLocKeys[kDimBtnCount] = {
    "Audit.Dim.Process",
    "Audit.Dim.Host",
    "Audit.Dim.Ip",
    "Audit.Dim.Port",
    "Audit.Dim.Rule",
    "Audit.Dim.Outbound",
    "Audit.Dim.Client",
    "Audit.Dim.Logs"
};

const char* kDimApiKeys[kDimBtnCount] = {
    "process",
    "host",
    "dest_ip",
    "dest_port",
    "rule",
    "outbound",
    "client",
    "logs"
};

constexpr int kLogLevelCount = 5;
const char* kLogLevelValues[kLogLevelCount] = { "ALL", "DEBUG", "INFO", "WARNING", "ERROR" };
const char* kLogLevelLocKeys[kLogLevelCount] = {
    "Audit.Logs.Level.All",
    "Audit.Logs.Level.Debug",
    "Audit.Logs.Level.Info",
    "Audit.Logs.Level.Warning",
    "Audit.Logs.Level.Error"
};

COLORREF LogLevelSemanticColor(const std::string& level, const ThemeColors& pal, const SystemAccent& acc) {
    if (EqualsIgnoreCase(level, "DEBUG")) return pal.isDark ? RGB(167, 139, 250) : RGB(109, 40, 217);
    if (EqualsIgnoreCase(level, "WARNING")) return pal.warnFg;
    if (EqualsIgnoreCase(level, "ERROR")) return pal.dangerFg;
    return acc.base; // INFO & ALL
}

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
    const ThemeColors& pal,
    int64_t connCount = 0,
    int64_t failCount = 0) {
    RouteBadgeInfo info;
    int64_t tot = proxyB + directB + systemB + rejectB;
    bool hasProxy = proxyB > 0;
    bool hasDirect = directB > 0;
    bool hasReject = rejectB > 0;
    bool hasSystem = systemB > 0;

    auto appendFailSuffix = [&]() {
        if (failCount > 0) {
            info.text += L" · " + Localization::F1W("Audit.FailBadgeShort", std::to_wstring(failCount));
        }
    };

    if (tot <= 0) {
        std::string ob = !primaryOutbound.empty() ? primaryOutbound : outboundSummary;
        if (failCount > 0) {
            info.dotColor = pal.dangerFg;
            info.textColor = pal.dangerFg;
            info.text = Localization::TW("Toolbar.Scope.Error") + (ob.empty() ? L"" : (L" · " + Utf8ToWide(ob)));
            return info;
        }
        if (connCount > 0 && !ob.empty()) {
            int kind = ClassifyOutboundKind(ob);
            info.dotColor = OutboundSemanticColor(ob, pal);
            if (kind == 3) {
                info.textColor = pal.seriesReject;
                info.text = Localization::TW("Toolbar.Scope.Reject");
            } else if (kind == 1) {
                info.textColor = pal.seriesDirect;
                info.text = Localization::TW("Toolbar.Scope.Direct") + L" · DIRECT";
            } else if (kind == 2) {
                info.textColor = pal.textSecondary;
                info.text = Localization::TW("Toolbar.Scope.System") + L" · ETW";
            } else {
                info.textColor = pal.seriesProxy;
                info.text = Localization::TW("Toolbar.Scope.Proxy") + L" · " + Utf8ToWide(ob);
            }
            return info;
        }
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
        appendFailSuffix();
        return info;
    }

    if (hasProxy) {
        info.dotColor = pal.seriesProxy;
        info.textColor = pal.seriesProxy;
        std::string ob = !primaryOutbound.empty() ? primaryOutbound : outboundSummary;
        info.text = Localization::TW("Toolbar.Scope.Proxy") + (ob.empty() ? L"" : (L" · " + Utf8ToWide(ob)));
        appendFailSuffix();
        return info;
    }
    if (hasDirect) {
        info.dotColor = pal.seriesDirect;
        info.textColor = pal.seriesDirect;
        info.text = Localization::TW("Toolbar.Scope.Direct") + L" · DIRECT";
        appendFailSuffix();
        return info;
    }
    if (hasReject) {
        info.dotColor = pal.seriesReject;
        info.textColor = pal.seriesReject;
        info.text = Localization::TW("Toolbar.Scope.Reject");
        appendFailSuffix();
        return info;
    }
    if (hasSystem) {
        info.dotColor = pal.seriesSystem;
        info.textColor = pal.textSecondary;
        info.text = Localization::TW("Toolbar.Scope.System") + L" · ETW";
        appendFailSuffix();
        return info;
    }
    info.dotColor = pal.textMuted;
    info.textColor = pal.textSecondary;
    info.text = Utf8ToWide(outboundSummary);
    appendFailSuffix();
    return info;
}

std::wstring FormatUsageOrEventLabelW(int64_t totalBytes, int64_t connCount, int64_t failCount) {
    if (totalBytes > 0) return FormatBytesW(totalBytes);
    if (failCount > 0) return Localization::F1W("Audit.FailCountFmt", std::to_wstring(failCount));
    if (connCount > 0) return Localization::F1W("Audit.ConnCountFmt", std::to_wstring(connCount));
    return FormatBytesW(0);
}

std::wstring FormatEventTimeShortW(int64_t epochSec, bool hourlyOnly = false) {
    if (epochSec <= 0) return L"-";
    SYSTEMTIME st = UtcEpochToLocalSystemTime(epochSec);
    wchar_t buf[32];
    if (hourlyOnly) {
        std::swprintf(buf, 32, L"%02u-%02u %02u:00", st.wMonth, st.wDay, st.wHour);
    } else {
        std::swprintf(buf, 32, L"%02u-%02u %02u:%02u:%02u", st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    }
    return buf;
}

void DrawEventCountBarCell(
    HDC hdc,
    const RECT& rc,
    double ratio,
    COLORREF barColor,
    COLORREF textColor,
    const std::wstring& valueText,
    HFONT font,
    UINT dpi) {
    const auto& pal = ThemeManager::Colors();
    int padX = MulDiv(8, static_cast<int>(dpi), 96);
    int valW = MulDiv(78, static_cast<int>(dpi), 96);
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

        int fillW = static_cast<int>(std::round(trackW * std::clamp(ratio, 0.0, 1.0)));
        if (fillW > 0) {
            fillW = std::max(MulDiv(4, static_cast<int>(dpi), 96), std::min(trackW, fillW));
            RECT seg = { trackLeft, trackY, trackLeft + fillW, trackY + barH };
            DrawRoundRectAA(g, seg, static_cast<float>(barH) * 0.5f, ToGpColor(barColor), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        }
    }

    HGDIOBJ oldF = SelectObject(hdc, font);
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, textColor);
    RECT valRc = { trackRight + MulDiv(6, static_cast<int>(dpi), 96), rc.top, rc.right - padX, rc.bottom };
    DrawTextW(hdc, valueText.c_str(), -1, &valRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    SelectObject(hdc, oldF);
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
    DrawStackedUsageBarCellAA(hdc, rc, totalRatio, proxyB, directB, systemB, rejectB, valueText, font, dpi);
}

void DrawRouteBadgeCell(
    HDC hdc,
    const RECT& rc,
    const RouteBadgeInfo& rb,
    HFONT font,
    UINT dpi,
    const std::vector<std::wstring>& highlightKeywords = {},
    bool isSelectedRow = false) {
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
    RECT tr = { rc.left + padX + dotSz + MulDiv(6, static_cast<int>(dpi), 96), rc.top, rc.right - padX, rc.bottom };
    DrawHighlightedTextMultiW(hdc, rb.text, highlightKeywords, tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, rb.textColor, dpi, isSelectedRow);
    SelectObject(hdc, oldF);
}

struct ChildRectMove {
    HWND hwnd = nullptr;
    int x = 0;
    int y = 0;
    int w = 0;
    int h = 0;
};

bool RectEquals(const RECT& a, const RECT& b) {
    return a.left == b.left && a.top == b.top && a.right == b.right && a.bottom == b.bottom;
}

bool NeedsChildMove(HWND child, int x, int y, int w, int h) {
    if (!child || !IsWindow(child)) return false;
    w = std::max(0, w);
    h = std::max(0, h);
    if (HWND parent = GetParent(child)) {
        RECT wr{};
        GetWindowRect(child, &wr);
        MapWindowPoints(HWND_DESKTOP, parent, reinterpret_cast<LPPOINT>(&wr), 2);
        if (wr.left == x && wr.top == y && (wr.right - wr.left) == w && (wr.bottom - wr.top) == h) {
            return false;
        }
    }
    return true;
}

void ApplyChildRectMoves(const std::vector<ChildRectMove>& moves, bool noRedraw) {
    if (moves.empty()) return;
    UINT flags = SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOCOPYBITS | (noRedraw ? SWP_NOREDRAW : 0);
    HDWP hdwp = BeginDeferWindowPos(static_cast<int>(moves.size()));
    if (hdwp) {
        for (const auto& m : moves) {
            hdwp = DeferWindowPos(hdwp, m.hwnd, nullptr, m.x, m.y, std::max(0, m.w), std::max(0, m.h), flags);
            if (!hdwp) break;
        }
        if (hdwp && EndDeferWindowPos(hdwp)) return;
    }
    for (const auto& m : moves) {
        SetWindowPos(m.hwnd, nullptr, m.x, m.y, std::max(0, m.w), std::max(0, m.h), flags);
    }
}

} // namespace

AnalyticsView::AnalyticsView(ViewHost& host)
    : host_(host),
      dataIsTree_(host.state ? (host.state->analyticsDim == 0 && host.state->analyticsTreeMode) : true),
      dataDim_(host.state ? std::clamp(host.state->analyticsDim, 0, kDimBtnCount - 1) : 0) {}

AnalyticsView::~AnalyticsView() {
    if (latestRefreshGen_) {
        latestRefreshGen_->fetch_add(1, std::memory_order_relaxed);
    }
    SaveColumnWidths();
}

void AnalyticsView::SaveColumnWidths() const {
    if (lv_ && host_.onSaveColumnWidths) host_.onSaveColumnWidths("analytics_v3", lv_);
}

bool AnalyticsView::IsTreeActive() const {
    return host_.state->analyticsDim == 0 && host_.state->analyticsTreeMode;
}

bool AnalyticsView::IsLogsMode() const {
    return host_.state->analyticsDim == 7;
}

std::vector<std::wstring> AnalyticsView::ActiveHighlightKeywordsW() const {
    std::vector<std::wstring> out;
    auto pushUnique = [&](const std::string& raw) {
        std::string t = TrimAscii(raw);
        if (t.empty()) return;
        std::wstring w = Utf8ToWide(t);
        if (w.empty()) return;
        for (const auto& ex : out) {
            if (_wcsicmp(ex.c_str(), w.c_str()) == 0) return;
        }
        out.push_back(std::move(w));
    };
    for (const auto& dk : host_.state->drill.keywords) pushUnique(dk);
    pushUnique(host_.state->analyticsSearch);
    return out;
}

void AnalyticsView::UpdateSearchCueBanner() {
    if (!editSearch_) return;
    const char* key = IsLogsMode() ? "Audit.Logs.Search" : "Audit.Search";
    SendMessageW(editSearch_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW(key).c_str()));
}

void AnalyticsView::SyncSearchBoxFromDrill() {
    if (!editSearch_) return;
    std::wstring cur = Utf8ToWide(host_.state->analyticsSearch);
    wchar_t buf[256]{};
    GetWindowTextW(editSearch_, buf, 256);
    if (cur != buf) {
        suppressSearchChange_ = true;
        SetWindowTextW(editSearch_, cur.c_str());
        suppressSearchChange_ = false;
    }
}

void AnalyticsView::CommitSearchToFilterChip(bool forceRefresh) {
    KillTimer(host_.hwnd, kIdSearchTimer);
    if (editSearch_) {
        wchar_t buf[256]{};
        GetWindowTextW(editSearch_, buf, 256);
        host_.state->analyticsSearch = TrimAscii(WideToUtf8(buf));
    }
    std::string next = TrimAscii(host_.state->analyticsSearch);
    bool added = false;
    if (!next.empty()) {
        added = host_.state->drill.AddKeyword(next);
        // 固化至可叠加筛选标签后清空输入框，便于继续叠加下一个搜索关键词
        host_.state->analyticsSearch.clear();
        hoveredSearchClear_ = false;
        suppressSearchChange_ = true;
        if (editSearch_) SetWindowTextW(editSearch_, L"");
        suppressSearchChange_ = false;
    }
    ResetSearchAutoExpandForQuery(next);
    if (added || forceRefresh) {
        RelayoutAndRepaintMaster(true, false);
        RequestDbRefresh();
    }
}

void AnalyticsView::ClearSearchInputOnly() {
    KillTimer(host_.hwnd, kIdSearchTimer);
    host_.state->analyticsSearch.clear();
    ResetSearchAutoExpandForQuery("");
    hoveredSearchClear_ = false;
    hoveredSearchSubmit_ = false;
    suppressSearchChange_ = true;
    if (editSearch_) SetWindowTextW(editSearch_, L"");
    suppressSearchChange_ = false;
    RelayoutAndRepaintMaster(true, false);
    RequestDbRefresh();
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
    bool logs = IsLogsMode();
    if (lv_) ShowWindow(lv_, (visible && !logs) ? SW_SHOW : SW_HIDE);
    if (lvRoute_) ShowWindow(lvRoute_, (visible && !logs) ? SW_SHOW : SW_HIDE);
    if (editSearch_) ShowWindow(editSearch_, visible ? SW_SHOW : SW_HIDE);
    if (visible) {
        UpdateSearchCueBanner();
        SyncSearchBoxFromDrill();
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
        UpdateSearchCueBanner();
        InvalidateRect(editSearch_, nullptr, TRUE);
    }
    logLayoutWidth_ = 0;
    if (visible_) Layout(bounds_);
}

void AnalyticsView::InvalidateIcons() {
    if (visible_) {
        if (lv_) InvalidateRect(lv_, nullptr, FALSE);
        InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
        InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
    }
}

void AnalyticsView::UpdateColumnHeadersForCurrentDim() {
    if (!lv_ || IsLogsMode()) return;
    int dim = std::clamp(host_.state->analyticsDim, 0, kDimBtnCount - 2);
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
    RECT prevBounds = bounds_;
    RECT prevDimDock = rcDimDock_;
    RECT prevTree = rcTreeBtn_;
    RECT prevFlat = rcFlatBtn_;
    RECT prevLimit = rcLimitBtn_;
    RECT prevSearch = rcSearchBox_;
    RECT prevBread = rcBreadcrumbBar_;
    size_t prevChipCount = chips_.size();
    std::wstring prevChipSig;
    for (const auto& c : chips_) {
        prevChipSig.append(c.label);
        prevChipSig.push_back(L'|');
    }

    bool editMoved = false;
    bool lvMoved = false;
    bool routeMoved = false;
    bool deferChild = visible_ && host_.hwnd && IsWindowVisible(host_.hwnd) && RectEquals(prevBounds, rc);
    LayoutInternal(rc, deferChild, editMoved, lvMoved, routeMoved);

    if (deferChild && rcMasterCard_.right > rcMasterCard_.left && rcMasterCard_.bottom > rcMasterCard_.top) {
        bool toolbarOrBreadChanged =
            !RectEquals(prevDimDock, rcDimDock_) ||
            !RectEquals(prevTree, rcTreeBtn_) ||
            !RectEquals(prevFlat, rcFlatBtn_) ||
            !RectEquals(prevLimit, rcLimitBtn_) ||
            !RectEquals(prevSearch, rcSearchBox_) ||
            !RectEquals(prevBread, rcBreadcrumbBar_) ||
            chips_.size() != prevChipCount;
        if (!toolbarOrBreadChanged && !chips_.empty()) {
            std::wstring nextChipSig;
            for (const auto& c : chips_) {
                nextChipSig.append(c.label);
                nextChipSig.push_back(L'|');
            }
            toolbarOrBreadChanged = (nextChipSig != prevChipSig);
        }
        if (editMoved || lvMoved || toolbarOrBreadChanged) {
            RedrawWindow(host_.hwnd, &rcMasterCard_, nullptr, RDW_INVALIDATE | RDW_NOCHILDREN | RDW_UPDATENOW);
            if (editMoved && editSearch_ && IsWindowVisible(editSearch_)) {
                RedrawWindow(editSearch_, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_UPDATENOW);
            }
            if (lvMoved && lv_ && IsWindowVisible(lv_)) {
                RedrawWindow(lv_, nullptr, nullptr, RDW_INVALIDATE | RDW_FRAME | RDW_ALLCHILDREN | RDW_UPDATENOW);
            }
        }
        if (routeMoved) {
            RedrawWindow(host_.hwnd, &rcRouteCard_, nullptr, RDW_INVALIDATE | RDW_NOCHILDREN | RDW_UPDATENOW);
            if (lvRoute_ && IsWindowVisible(lvRoute_)) {
                RedrawWindow(lvRoute_, nullptr, nullptr, RDW_INVALIDATE | RDW_FRAME | RDW_ALLCHILDREN | RDW_UPDATENOW);
            }
        }
    }
}

void AnalyticsView::RelayoutAndRepaintMaster(bool forceEditRedraw, bool forceHeaderRedraw) {
    bool canSyncPaint = visible_ && host_.hwnd && IsWindowVisible(host_.hwnd);
    bool editMoved = false;
    bool lvMoved = false;
    bool routeMoved = false;
    LayoutInternal(bounds_, canSyncPaint, editMoved, lvMoved, routeMoved);
    if (!canSyncPaint || rcMasterCard_.right <= rcMasterCard_.left || rcMasterCard_.bottom <= rcMasterCard_.top) return;

    RedrawWindow(host_.hwnd, &rcMasterCard_, nullptr, RDW_INVALIDATE | RDW_NOCHILDREN | RDW_UPDATENOW);
    if ((editMoved || forceEditRedraw) && editSearch_ && IsWindowVisible(editSearch_)) {
        RedrawWindow(editSearch_, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_UPDATENOW);
    }
    if (lvMoved && lv_ && IsWindowVisible(lv_)) {
        RedrawWindow(lv_, nullptr, nullptr, RDW_INVALIDATE | RDW_FRAME | RDW_ALLCHILDREN | RDW_UPDATENOW);
    } else if (forceHeaderRedraw && lv_ && IsWindowVisible(lv_)) {
        if (HWND hdr = ListView_GetHeader(lv_)) {
            RedrawWindow(hdr, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW);
        }
    }
    if (routeMoved) {
        RedrawWindow(host_.hwnd, &rcRouteCard_, nullptr, RDW_INVALIDATE | RDW_NOCHILDREN | RDW_UPDATENOW);
        if (lvRoute_ && IsWindowVisible(lvRoute_)) {
            RedrawWindow(lvRoute_, nullptr, nullptr, RDW_INVALIDATE | RDW_FRAME | RDW_ALLCHILDREN | RDW_UPDATENOW);
        }
    }
}

void AnalyticsView::LayoutInternal(const RECT& rc, bool deferChildRedraw, bool& outEditMoved, bool& outLvMoved, bool& outRouteMoved) {
    outEditMoved = false;
    outLvMoved = false;
    outRouteMoved = false;
    bounds_ = rc;
    auto& res = *host_.res;
    int W = rc.right - rc.left;
    int H = rc.bottom - rc.top;
    if (W <= 0 || H <= 0) return;

    bool logsMode = IsLogsMode();
    int gap = res.S(12);
    if (logsMode) {
        rcMasterCard_ = rc;
        rcRouteCard_ = {};
        rcInspectorCard_ = {};
        rcTabOutbound_ = {};
        rcTabHost_ = {};
    } else {
        int inspW = std::clamp<int>(W * 33 / 100, res.S(348), res.S(480));
        rcMasterCard_ = { rc.left, rc.top, rc.right - inspW - gap, rc.bottom };

        // 右侧双卡布局：上卡紧凑「全局去向概览」(~26%) | 下卡宽裕「可滚动取证检视」(~74%)
        int routeH = std::clamp<int>((H - gap) * 26 / 100, res.S(172), res.S(236));
        rcRouteCard_     = { rcMasterCard_.right + gap, rc.top, rc.right, rc.top + routeH };
        rcInspectorCard_ = { rcMasterCard_.right + gap, rcRouteCard_.bottom + gap, rc.right, rc.bottom };
    }

    HDC hdc = GetDC(host_.hwnd);
    HGDIOBJ oldF = hdc ? SelectObject(hdc, res.fontSmallBold ? res.fontSmallBold : res.fontSmall) : nullptr;
    auto measurePillW = [&](const std::wstring& txt, int minW, int extraPad) {
        SIZE sz{ minW, res.S(16) };
        if (hdc) GetTextExtentPoint32W(hdc, txt.c_str(), static_cast<int>(txt.size()), &sz);
        return std::max<int>(minW, static_cast<int>(sz.cx) + extraPad);
    };

    std::vector<ChildRectMove> childMoves;
    childMoves.reserve(3);

    int rlvW = 0;
    if (!logsMode) {
        int routeHdrH = res.S(48);
        int tabH = res.S(30);
        int tabTop = rcRouteCard_.top + (routeHdrH - tabH) / 2;
        int tabRight = rcRouteCard_.right - res.S(12);
        int tabHostW = measurePillW(Localization::TW("Overview.TabHosts"), res.S(86), res.S(24));
        int tabOutW  = measurePillW(Localization::TW("Overview.TabOutbound"), res.S(86), res.S(24));
        rcTabHost_     = { tabRight - tabHostW, tabTop, tabRight, tabTop + tabH };
        rcTabOutbound_ = { rcTabHost_.left - tabOutW - res.S(3), tabTop, rcTabHost_.left - res.S(3), tabTop + tabH };

        rlvW = std::max<int>(10, static_cast<int>(rcRouteCard_.right - rcRouteCard_.left - res.S(2)));
        int rlvH = std::max<int>(10, static_cast<int>(rcRouteCard_.bottom - rcRouteCard_.top - routeHdrH - res.S(2)));
        if (lvRoute_ && NeedsChildMove(lvRoute_, rcRouteCard_.left + res.S(1), rcRouteCard_.top + routeHdrH, rlvW, rlvH)) {
            childMoves.push_back({ lvRoute_, rcRouteCard_.left + res.S(1), rcRouteCard_.top + routeHdrH, rlvW, rlvH });
            outRouteMoved = true;
        }
    }

    int pad = res.S(14);
    int topY = rcMasterCard_.top + res.S(12);
    int ctlH = res.S(36);
    int rowGap = res.S(8);
    int groupGap = res.S(10);
    int leftX = rcMasterCard_.left + pad;
    int rightX = rcMasterCard_.right - pad;
    int availW = std::max<int>(res.S(120), rightX - leftX);

    // Master 工具行：8 维度分段槽（进程/来源设备/域名/目标IP/端口/规则/节点/日志）
    int dockPad = res.S(3);
    int segGap = res.S(3);
    int dimWs[kDimBtnCount]{};
    int dimSum = 0;
    for (int i = 0; i < kDimBtnCount; ++i) {
        int dimId = kDimBtnOrder[i];
        dimWs[i] = measurePillW(Localization::TW(kDimLocKeys[dimId]), res.S(46), res.S(20));
        dimSum += dimWs[i];
    }
    int dockOverhead = dockPad * 2 + segGap * (kDimBtnCount - 1);
    if (dimSum + dockOverhead > availW) {
        int targetSum = std::max<int>(kDimBtnCount * res.S(24), availW - dockOverhead);
        int curSum = 0;
        for (int i = 0; i < kDimBtnCount; ++i) {
            dimWs[i] = std::max<int>(
                res.S(24),
                static_cast<int>(std::llround(static_cast<double>(dimWs[i]) * targetSum / std::max(1, dimSum))));
            curSum += dimWs[i];
        }
        while (curSum + dockOverhead > availW) {
            int maxIdx = 0;
            for (int i = 1; i < kDimBtnCount; ++i) {
                if (dimWs[i] > dimWs[maxIdx]) maxIdx = i;
            }
            if (dimWs[maxIdx] <= res.S(20)) break;
            --dimWs[maxIdx];
            --curSum;
        }
    }
    int x = leftX + dockPad;
    for (int i = 0; i < kDimBtnCount; ++i) {
        rcDimBtns_[i] = { x, topY + dockPad, x + dimWs[i], topY + ctlH - dockPad };
        x += dimWs[i] + segGap;
    }
    rcDimDock_ = { leftX, topY, std::min<int>(rightX, x + dockPad - segGap), topY + ctlH };

    if (hdc && res.fontSmall) SelectObject(hdc, res.fontSmall);
    int submitBtnW = measurePillW(Localization::TW("Audit.SearchBtn"), res.S(44), res.S(16));
    int cueMinSearchW = res.S(250);
    if (hdc) {
        SelectObject(hdc, res.fontRegular);
        std::wstring cueTxt = Localization::TW(logsMode ? "Audit.Logs.Search" : "Audit.Search");
        SIZE csz{};
        if (GetTextExtentPoint32W(hdc, cueTxt.c_str(), static_cast<int>(cueTxt.size()), &csz)) {
            cueMinSearchW = std::max<int>(res.S(240), static_cast<int>(csz.cx) + submitBtnW + res.S(54));
        }
        if (res.fontSmall) SelectObject(hdc, res.fontSmall);
    }

    int curY = topY;
    if (logsMode) {
        rcTreeBtn_ = {};
        rcFlatBtn_ = {};
        rcLimitBtn_ = {};

        // 日志操作按钮组（暂停/继续、最新/最早、显示历史[清空后出现]、清除），尽量贴靠首行右侧
        int pauseW = measurePillW(Localization::TW(host_.state->analyticsLogsPaused ? "Live.Resume" : "Live.Pause"), res.S(68), res.S(28));
        int orderW = measurePillW(Localization::TW(host_.state->analyticsLogsNewestFirst ? "Audit.Logs.OrderNewest" : "Audit.Logs.OrderOldest"), res.S(82), res.S(22));
        bool showRestore = (host_.state->analyticsLogsMinSeq > 0 || host_.state->analyticsLogsMinEpoch > 0);
        int restoreW = showRestore ? measurePillW(Localization::TW("Audit.Logs.Restore"), res.S(72), res.S(20)) : 0;
        int clearW = measurePillW(Localization::TW("Audit.Logs.Clear"), res.S(62), res.S(22));
        int bGap = res.S(6);
        int ctrlTotalW = pauseW + bGap + orderW + (showRestore ? (bGap + restoreW) : 0) + bGap + clearW;

        int ctrlY = topY;
        if (rcDimDock_.right + groupGap + ctrlTotalW > rightX) {
            ctrlY = topY + ctlH + rowGap;
        }
        int bx = rightX;
        rcLogClearBtn_ = { bx - clearW, ctrlY, bx, ctrlY + ctlH };
        bx = rcLogClearBtn_.left - bGap;
        if (showRestore) {
            rcLogRestoreBtn_ = { bx - restoreW, ctrlY, bx, ctrlY + ctlH };
            bx = rcLogRestoreBtn_.left - bGap;
        } else {
            rcLogRestoreBtn_ = {};
        }
        rcLogOrderBtn_ = { bx - orderW, ctrlY, bx, ctrlY + ctlH };
        bx = rcLogOrderBtn_.left - bGap;
        rcLogPauseBtn_ = { bx - pauseW, ctrlY, bx, ctrlY + ctlH };

        // 第二行：左侧日志等级分段槽（全部 | DEBUG | INFO | WARNING | ERROR）+ 右侧搜索框
        curY = ctrlY + ctlH + rowGap;
        if (hdc && res.fontSmallBold) SelectObject(hdc, res.fontSmallBold);
        int lx = leftX + dockPad;
        for (int i = 0; i < kLogLevelCount; ++i) {
            int lw = measurePillW(Localization::TW(kLogLevelLocKeys[i]), res.S(52), res.S(20));
            rcLogLevelBtns_[i] = { lx, curY + dockPad, lx + lw, curY + ctlH - dockPad };
            lx += lw + segGap;
        }
        rcLogLevelDock_ = { leftX, curY, std::min<int>(rightX, lx + dockPad - segGap), curY + ctlH };

        int searchLeft = rcLogLevelDock_.right + groupGap;
        int searchAvail = rightX - searchLeft;
        if (searchAvail >= std::min(cueMinSearchW, res.S(260))) {
            rcSearchBox_ = { searchLeft, curY, rightX, curY + ctlH };
        } else {
            curY += ctlH + rowGap;
            rcSearchBox_ = { leftX, curY, rightX, curY + ctlH };
        }
    } else {
        rcLogLevelDock_ = {};
        for (auto& r : rcLogLevelBtns_) r = {};
        rcLogPauseBtn_ = {};
        rcLogOrderBtn_ = {};
        rcLogRestoreBtn_ = {};
        rcLogClearBtn_ = {};
        rcLogsViewport_ = {};
        rcLogsScrollTrack_ = {};
        rcLogsScrollThumb_ = {};

        int limitW = std::max<int>(
            res.S(84),
            std::max(
                measurePillW(L"Top 100 \x25BE", res.S(84), res.S(20)),
                measurePillW(Localization::TW("Overview.Limit.All") + L" \x25BE", res.S(84), res.S(20))));
        limitW = std::min(limitW, availW);

        int curX = rcDimDock_.right + groupGap;
        if (host_.state->analyticsDim == 0) {
            if (hdc && res.fontSmallBold) SelectObject(hdc, res.fontSmallBold);
            int modeGap = res.S(4);
            int mw = std::max(
                measurePillW(Localization::TW("Overview.Mode.Combined"), res.S(78), res.S(22)),
                measurePillW(Localization::TW("Overview.Mode.Flat"), res.S(78), res.S(22)));
            int modeGroupW = mw * 2 + modeGap;
            if (curX + modeGroupW + groupGap + limitW > rightX) {
                curY = topY + ctlH + rowGap;
                curX = leftX;
                if (modeGroupW + groupGap + limitW > availW) {
                    mw = std::max<int>(res.S(48), (availW - modeGap - groupGap - limitW) / 2);
                    modeGroupW = mw * 2 + modeGap;
                    if (modeGroupW > availW) {
                        mw = std::max<int>(res.S(28), (availW - modeGap) / 2);
                    }
                }
            }
            rcTreeBtn_ = { curX, curY, std::min<int>(rightX, curX + mw), curY + ctlH };
            rcFlatBtn_ = { rcTreeBtn_.right + modeGap, curY, std::min<int>(rightX, rcTreeBtn_.right + modeGap + mw), curY + ctlH };
            curX = rcFlatBtn_.right + groupGap;
        } else {
            rcTreeBtn_ = {};
            rcFlatBtn_ = {};
        }

        if (curX > leftX && curX + limitW > rightX) {
            curY += ctlH + rowGap;
            curX = leftX;
        }
        rcLimitBtn_ = { curX, curY, std::min<int>(rightX, curX + limitW), curY + ctlH };
        curX = rcLimitBtn_.right + groupGap;

        int searchAvail = rightX - curX;
        if (searchAvail >= cueMinSearchW) {
            rcSearchBox_ = { curX, curY, rightX, curY + ctlH };
        } else {
            curY += ctlH + rowGap;
            rcSearchBox_ = { leftX, curY, rightX, curY + ctlH };
        }
    }

    int listTop = rcSearchBox_.bottom + res.S(12);

    // 搜索框内部排布：[放大镜图标] [输入框] [×清除按钮(有输入时)] [搜索按钮]
    int submitPad = res.S(4);
    rcSearchSubmit_ = {
        rcSearchBox_.right - submitPad - submitBtnW,
        rcSearchBox_.top + submitPad,
        rcSearchBox_.right - submitPad,
        rcSearchBox_.bottom - submitPad
    };
    int clearSz = res.S(20);
    rcSearchClear_ = {
        rcSearchSubmit_.left - res.S(4) - clearSz,
        rcSearchBox_.top + (ctlH - clearSz) / 2,
        rcSearchSubmit_.left - res.S(4),
        rcSearchBox_.top + (ctlH + clearSz) / 2
    };

    if (editSearch_) {
        int editH = res.S(24);
        int editLeft = rcSearchBox_.left + res.S(28);
        int editRight = host_.state->analyticsSearch.empty() ? (rcSearchSubmit_.left - res.S(6)) : (rcSearchClear_.left - res.S(4));
        int editY = rcSearchBox_.top + (ctlH - editH) / 2;
        int editW = std::max<int>(1, editRight - editLeft);
        if (NeedsChildMove(editSearch_, editLeft, editY, editW, editH)) {
            childMoves.push_back({ editSearch_, editLeft, editY, editW, editH });
            outEditMoved = true;
        }
    }

    if (HasActiveFilterBar()) {
        rcBreadcrumbBar_ = { rcMasterCard_.left + pad, listTop, rcMasterCard_.right - pad, listTop + res.S(36) };
        if (hdc) RebuildBreadcrumbChips(hdc);
        listTop = rcBreadcrumbBar_.bottom + res.S(10);
    } else {
        rcBreadcrumbBar_ = {};
        chips_.clear();
    }

    // 底部选中项快捷操作栏（日志模式仅保留 复制日志/复制选中、生成规则、监控，不提供「按此筛选」）
    int actionBarH = res.S(54);
    rcActionBar_ = {
        rcMasterCard_.left + res.S(1),
        std::max<int>(listTop + res.S(40), static_cast<int>(rcMasterCard_.bottom - actionBarH - res.S(1))),
        rcMasterCard_.right - res.S(1),
        rcMasterCard_.bottom - res.S(1)
    };
    const int actionCount = logsMode ? 3 : 4;
    const char* actionKeys[4] = {
        logsMode ? "Audit.Logs.CopyLine" : "Inspector.BtnDrill",
        logsMode ? "Inspector.BtnRule"   : "Inspector.BtnRule",
        logsMode ? "Inspector.BtnWatch"  : "Inspector.BtnWatch",
        "Inspector.BtnFolder"
    };
    int bH = res.S(36);
    int bY = rcActionBar_.top + (rcActionBar_.bottom - rcActionBar_.top - bH) / 2;
    int bGap = res.S(8);
    int btnWs[4]{};
    int totalBtnW = 0;
    if (hdc && res.fontSmall) SelectObject(hdc, res.fontSmall);
    for (int i = 0; i < actionCount; ++i) {
        std::wstring lbl = Localization::TW(actionKeys[i]);
        SIZE sz{ res.S(36), res.S(16) };
        if (hdc) GetTextExtentPoint32W(hdc, lbl.c_str(), static_cast<int>(lbl.size()), &sz);
        if (logsMode && i == 0 && hdc) {
            std::wstring selLbl = Localization::TW("Audit.Logs.CopySelected");
            SIZE sz2{};
            if (GetTextExtentPoint32W(hdc, selLbl.c_str(), static_cast<int>(selLbl.size()), &sz2)) {
                sz.cx = std::max(sz.cx, sz2.cx);
            }
        }
        btnWs[i] = std::max<int>(res.S(78), res.S(34) + static_cast<int>(sz.cx) + res.S(14));
        totalBtnW += btnWs[i] + (i > 0 ? bGap : 0);
    }
    int maxBtnsAvail = std::max<int>(res.S(200), static_cast<int>((rcActionBar_.right - rcActionBar_.left) - pad * 2));
    if (totalBtnW > maxBtnsAvail) {
        int shrink = (totalBtnW - maxBtnsAvail + actionCount - 1) / actionCount;
        totalBtnW = 0;
        for (int i = 0; i < actionCount; ++i) {
            btnWs[i] = std::max<int>(res.S(58), btnWs[i] - shrink);
            totalBtnW += btnWs[i] + (i > 0 ? bGap : 0);
        }
    }
    int bx = rcActionBar_.right - pad - totalBtnW;
    for (int i = 0; i < 4; ++i) {
        if (i < actionCount) {
            rcRowActions_[i] = { bx, bY, bx + btnWs[i], bY + bH };
            bx += btnWs[i] + bGap;
        } else {
            rcRowActions_[i] = {};
        }
    }

    if (hdc) {
        if (oldF) SelectObject(hdc, oldF);
        ReleaseDC(host_.hwnd, hdc);
    }

    int lvW = std::max<int>(10, static_cast<int>(rcMasterCard_.right - rcMasterCard_.left - res.S(2)));
    int lvH = std::max<int>(10, static_cast<int>(rcActionBar_.top - listTop));
    if (logsMode) {
        rcLogsViewport_ = { rcMasterCard_.left + res.S(1), listTop, rcMasterCard_.right - res.S(1), rcActionBar_.top };
        if (lv_ && IsWindowVisible(lv_)) ShowWindow(lv_, SW_HIDE);
        if (lvRoute_ && IsWindowVisible(lvRoute_)) ShowWindow(lvRoute_, SW_HIDE);
        ApplyChildRectMoves(childMoves, deferChildRedraw);
        if (lvW != logLayoutWidth_) {
            RebuildLogRowLayout();
        }
        ClampLogsScroll();
    } else {
        if (visible_) {
            if (lv_ && !IsWindowVisible(lv_)) ShowWindow(lv_, SW_SHOW);
            if (lvRoute_ && !IsWindowVisible(lvRoute_)) ShowWindow(lvRoute_, SW_SHOW);
        }
        if (lv_ && NeedsChildMove(lv_, rcMasterCard_.left + res.S(1), listTop, lvW, lvH)) {
            childMoves.push_back({ lv_, rcMasterCard_.left + res.S(1), listTop, lvW, lvH });
            outLvMoved = true;
        }
        ApplyChildRectMoves(childMoves, deferChildRedraw);

        if (lvRoute_ && rlvW > 0) {
            VirtualListView::FitColumnsToWidth(lvRoute_, {
                { 0.40, res.S(106), 0 },
                { 0.44, res.S(150), 0 },
                { 0.16, res.S(62),  res.S(84) }
            }, rlvW, res.dpi);
        }
        if (lv_) {
            VirtualListView::FitColumnsToWidth(lv_, {
                { 0.24, res.S(132), 0 },          // Entity name
                { 0.18, res.S(106), res.S(210) }, // Route / Direct vs Proxy
                { 0.24, res.S(146), 0 },          // Stacked usage bar + total
                { 0.08, res.S(54),  res.S(80) },  // Share
                { 0.13, res.S(92),  res.S(130) }, // Download
                { 0.13, res.S(86),  res.S(124) }  // Upload
            }, lvW, res.dpi);
        }
        ClampInspectorScroll();
    }
}

void AnalyticsView::RebuildBreadcrumbChips(HDC hdc) {
    chips_.clear();
    auto& res = *host_.res;
    HGDIOBJ oldF = SelectObject(hdc, res.fontSmall);

    std::wstring clr = Localization::TW("Audit.ClearDrill");
    SIZE clrSz{};
    GetTextExtentPoint32W(hdc, clr.c_str(), static_cast<int>(clr.size()), &clrSz);
    int clearW = static_cast<int>(clrSz.cx) + res.S(22);

    int x = rcBreadcrumbBar_.left;
    int ch = res.S(32);
    int rowGap = res.S(6);
    int y = rcBreadcrumbBar_.top + res.S(2);
    int gap = res.S(8);
    int closeSz = res.S(22);
    int closePadR = res.S(5);
    int firstRowRight = rcBreadcrumbBar_.right - clearW - res.S(10);
    int maxRight = rcBreadcrumbBar_.right;
    int rowIndex = 0;

    auto addChip = [&](const std::string& field, const std::string& rawVal, const std::wstring& txt, bool clickableBody) {
        SIZE sz{};
        GetTextExtentPoint32W(hdc, txt.c_str(), static_cast<int>(txt.size()), &sz);
        int bodyW = res.S(12) + static_cast<int>(sz.cx) + res.S(10);
        int w = bodyW + closeSz + closePadR;
        int curLimit = (rowIndex == 0) ? firstRowRight : maxRight;
        if (x > rcBreadcrumbBar_.left && x + w > curLimit) {
            ++rowIndex;
            x = rcBreadcrumbBar_.left;
            y += ch + rowGap;
            curLimit = maxRight;
        }
        if (x + w > curLimit && rowIndex > 0) {
            w = std::max(res.S(60), curLimit - x);
            bodyW = std::max(res.S(24), w - closeSz - closePadR);
        }
        RECT rc{ x, y, x + w, y + ch };
        RECT bodyRc{ x, y, x + bodyW, y + ch };
        int cyTop = y + (ch - closeSz) / 2;
        RECT closeRc{ x + bodyW, cyTop, x + bodyW + closeSz, cyTop + closeSz };
        chips_.push_back({ rc, bodyRc, closeRc, field, rawVal, txt, clickableBody });
        x += w + gap;
    };

    if (host_.state->exactStartEpoch.has_value()) {
        std::wstring tLabel = host_.state->exactRangeLabel.empty()
            ? Utf8ToWide(LocalHourBucketFromEpoch(*host_.state->exactStartEpoch))
            : host_.state->exactRangeLabel;
        addChip("time", "", tLabel, false);
    }
    const auto& d = host_.state->drill;
    if (d.sourceIp) addChip("sourceIp", *d.sourceIp, Localization::TW("Audit.Dim.Client")   + L": " + Utf8ToWide(LanDeviceService::FormatClientDisplay(*d.sourceIp, false)), true);
    if (d.process)  addChip("process",  *d.process,  Localization::TW("Audit.Dim.Process")  + L": " + Utf8ToWide(*d.process), true);
    if (d.host)     addChip("host",     *d.host,     Localization::TW("Audit.Dim.Host")     + L": " + Utf8ToWide(*d.host), true);
    if (d.destIp)   addChip("destIp",   *d.destIp,   Localization::TW("Audit.Dim.Ip")       + L": " + Utf8ToWide(*d.destIp), true);
    if (d.destPort) {
        std::string portRaw = (d.protocol && !d.protocol->empty())
            ? (*d.protocol + "/" + std::to_string(*d.destPort))
            : std::to_string(*d.destPort);
        addChip("port", portRaw, Localization::TW("Audit.Dim.Port") + L": " + Utf8ToWide(portRaw), true);
    }
    if (d.rule)     addChip("rule",     *d.rule,     Localization::TW("Audit.Dim.Rule")     + L": " + Utf8ToWide(*d.rule), true);
    if (d.outbound) addChip("outbound", *d.outbound, Localization::TW("Audit.Dim.Outbound") + L": " + Utf8ToWide(*d.outbound), true);
    if (d.inboundPort) addChip("inboundPort", std::to_string(*d.inboundPort), Localization::TW("RuleDlg.ChipInPort") + L": " + std::to_wstring(*d.inboundPort), true);
    // 搜索叠加标签：不带「关键词:」前缀，直接呈现关键词内容
    for (const auto& kw : d.keywords) {
        if (!kw.empty()) {
            addChip("keyword", kw, Utf8ToWide(kw), true);
        }
    }

    if (!chips_.empty()) {
        int clearY = rcBreadcrumbBar_.top + res.S(2);
        RECT rc{ rcBreadcrumbBar_.right - clearW, clearY, rcBreadcrumbBar_.right, clearY + ch };
        chips_.push_back({ rc, rc, {}, "clearAll", "", clr, true });
        rcBreadcrumbBar_.bottom = std::max<LONG>(rcBreadcrumbBar_.top + res.S(32), y + ch + res.S(2));
    }
    SelectObject(hdc, oldF);
}

void AnalyticsView::ClearLeftSelection() {
    leftSel_ = {};
    rowKeys_.clear();
    if (lv_) {
        suppressLvNotify_ = true;
        ListView_SetItemState(lv_, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        suppressLvNotify_ = false;
    }
    if (visible_) InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
}

void AnalyticsView::SyncLeftSelectionFromList() {
    int sel = lv_ ? ListView_GetNextItem(lv_, -1, LVNI_SELECTED) : -1;
    int count = dataIsTree_ ? static_cast<int>(visibleTreeItems_.size()) : static_cast<int>(flatRows_.size());
    if (sel < 0 || sel >= count) {
        leftSel_ = {};
        if (visible_) InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        return;
    }

    LeftRowSelection next;
    next.valid = true;
    next.rowIdx = sel;
    next.target = BuildRowTarget(sel);
    if (dataIsTree_) {
        const auto& it = visibleTreeItems_[sel];
        next.iconProcess = it.process;
        if (it.isParent) {
            next.title = Utf8ToWide(LanDeviceService::IsRemoteProcessTag(it.process)
                ? LanDeviceService::FormatClientDisplay(LanDeviceService::ExtractIpFromRemoteProcessTag(it.process), false)
                : it.process);
            next.dimLabel = Localization::TW(LanDeviceService::IsRemoteProcessTag(it.process) ? "Audit.Dim.Client" : "Audit.Dim.Process");
        } else {
            next.title = Utf8ToWide(it.host.empty() ? it.destIp : it.host);
            next.dimLabel = Localization::TW(it.host.empty() ? "Audit.Dim.Ip" : "Audit.Dim.Host");
        }
    } else {
        const auto& r = flatRows_[sel];
        int dim = std::clamp(dataDim_, 0, kDimBtnCount - 1);
        next.dimLabel = Localization::TW(kDimLocKeys[dim]);
        if (dim == 0) {
            next.iconProcess = r.name;
            next.title = Utf8ToWide(LanDeviceService::IsRemoteProcessTag(r.name)
                ? LanDeviceService::FormatClientDisplay(LanDeviceService::ExtractIpFromRemoteProcessTag(r.name), false)
                : r.name);
        } else if (dim == 6) {
            next.title = Utf8ToWide(LanDeviceService::FormatClientDisplay(r.name, false));
        } else {
            next.title = Utf8ToWide(r.name);
        }
    }
    leftSel_ = std::move(next);
    if (visible_) InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
}

void AnalyticsView::InspectExternalDrill(const DrillFilter& drill) {
    ClearLeftSelection();
    if (drill.process) {
        DrillFilter df; df.process = *drill.process;
        InspectEntity("process", *drill.process, df, true);
    } else if (drill.host) {
        DrillFilter df; df.host = *drill.host;
        InspectEntity("host", *drill.host, df, true);
    } else if (drill.destIp) {
        DrillFilter df; df.destIp = *drill.destIp;
        InspectEntity("dest_ip", *drill.destIp, df, true);
    } else if (drill.sourceIp) {
        DrillFilter df; df.sourceIp = *drill.sourceIp;
        InspectEntity("client", *drill.sourceIp, df, true);
    } else if (drill.outbound) {
        DrillFilter df; df.outbound = *drill.outbound;
        InspectEntity("outbound", *drill.outbound, df, true);
    } else if (drill.destPort) {
        DrillFilter df; df.destPort = *drill.destPort; df.protocol = drill.protocol;
        std::string pRaw = (drill.protocol && !drill.protocol->empty())
            ? (*drill.protocol + "/" + std::to_string(*drill.destPort))
            : std::to_string(*drill.destPort);
        InspectEntity("dest_port", pRaw, df, true);
    } else if (drill.rule) {
        DrillFilter df; df.rule = *drill.rule;
        InspectEntity("rule", *drill.rule, df, true);
    }
}

void AnalyticsView::ResetSearchAutoExpandForQuery(const std::string& rawSearch) {
    std::string normSearch = ToLowerAscii(TrimAscii(rawSearch));
    if (normSearch.empty()) {
        host_.state->analyticsAutoExpandSearch.clear();
        host_.state->analyticsSearchHandledProcesses.clear();
    } else if (host_.state->analyticsAutoExpandSearch != normSearch) {
        host_.state->analyticsAutoExpandSearch = normSearch;
        host_.state->analyticsSearchHandledProcesses.clear();
    }
}

void AnalyticsView::ToggleTreeNodeExpanded(const std::string& processName) {
    std::string key = ToLowerAscii(processName);
    if (host_.state->expandedProcesses.count(key)) {
        host_.state->expandedProcesses.erase(key);
    } else {
        host_.state->expandedProcesses.insert(key);
    }
    std::string normSearch = ToLowerAscii(TrimAscii(host_.state->analyticsSearch));
    if (!normSearch.empty()) {
        if (host_.state->analyticsAutoExpandSearch != normSearch) {
            host_.state->analyticsAutoExpandSearch = normSearch;
            host_.state->analyticsSearchHandledProcesses.clear();
        }
        host_.state->analyticsSearchHandledProcesses.insert(key);
    }
    RebuildVisibleTreeItems();
    SyncListView();
    SyncLeftSelectionFromList();
}

void AnalyticsView::RequestDbRefresh(bool isPeriodicPoll) {
    if (IsLogsMode()) {
        if (isPeriodicPoll) {
            // 周期 6s 刷库定时器在日志页严格遵守暂停与视图锁定状态，避免覆盖用户滚动位置或已选文本
            if (host_.state->analyticsLogsPaused) return;
            if (IsLogsAutoUpdateHeld()) {
                uint64_t latestSeq = host_.coordinator->GetLatestLogSeq();
                if (latestSeq != lastFetchedLogSeq_ && !logsHasPendingUpdates_) {
                    logsHasPendingUpdates_ = true;
                    if (visible_) InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
                }
                return;
            }
            RequestLogsRefresh(true, true);
            return;
        }
        RequestLogsRefresh(false, false);
        return;
    }
    pendingSidePanelRefresh_ = true;
    RequestDbRefreshInternal(true);
}

void AnalyticsView::RefreshLive() {
    if (!visible_ || !IsLogsMode() || host_.state->analyticsLogsPaused) return;
    uint64_t latestSeq = host_.coordinator->GetLatestLogSeq();
    if (latestSeq == lastFetchedLogSeq_) return;
    // 用户下滑浏览历史日志、点击具体日志项或正在框选文本时，严格保持主体页面不动，直至滚动回最新处
    if (IsLogsAutoUpdateHeld()) {
        if (!logsHasPendingUpdates_) {
            logsHasPendingUpdates_ = true;
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        }
        return;
    }
    RequestLogsRefresh(true, true);
}

void AnalyticsView::RequestLogsRefresh(bool preserveScroll, bool isLiveAutoPoll) {
    if (!isLiveAutoPoll) {
        logsLockedByClick_ = false;
        logsHasPendingUpdates_ = false;
        ClearLogTextSelection();
    }
    auto spec = host_.state->BuildTimeRangeSpec();
    auto [startEp, endEp] = ResolveTimeRangeEpochs(spec);
    std::string scope = host_.state->scope;
    std::string level = host_.state->analyticsLogLevel;
    std::string search = host_.state->analyticsSearch;
    DrillFilter drill = host_.state->drill;
    uint64_t minSeq = host_.state->analyticsLogsMinSeq;
    int64_t minEpoch = host_.state->analyticsLogsMinEpoch;
    bool newestFirst = host_.state->analyticsLogsNewestFirst;

    uint64_t reqGen = ++refreshGen_;
    auto latestGen = latestRefreshGen_;
    if (latestGen) latestGen->store(reqGen, std::memory_order_relaxed);
    auto token = host_.lifecycleToken;

    host_.runner->PostLatest(TaskLane::Query, [this, reqGen, latestGen, preserveScroll, isLiveAutoPoll,
        startEp, endEp, scope, level, search, drill, minSeq, minEpoch, newestFirst, token]() {
        auto isStale = [&]() {
            return !token || !token->IsAlive() || (latestGen && latestGen->load(std::memory_order_relaxed) != reqGen);
        };
        if (isStale()) return;

        uint64_t latestSeq = host_.coordinator->GetLatestLogSeq();
        auto entries = host_.coordinator->QueryUnifiedLogsMerged(
            startEp, endEp, scope, level, search, drill, minSeq, minEpoch, newestFirst, 1500);
        if (isStale()) return;

        host_.postToUi([this, reqGen, preserveScroll, isLiveAutoPoll, latestSeq, newestFirst, entries = std::move(entries)]() mutable {
            if (reqGen != refreshGen_ || !IsLogsMode()) return;

            // 若后台轮询回包时用户已下滑或点选日志项，则丢弃本次自动刷新，保持当前画面纹丝不动
            if (isLiveAutoPoll && IsLogsAutoUpdateHeld()) {
                if (!logsHasPendingUpdates_) {
                    logsHasPendingUpdates_ = true;
                    if (visible_) InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
                }
                return;
            }

            logsHasPendingUpdates_ = false;
            ClearLogTextSelection();

            int oldVpH = std::max(0, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
            bool wasAtBottom = (!newestFirst && logsContentH_ > 0 && (logsScrollY_ + oldVpH >= logsContentH_ - host_.res->S(28)));

            // 尝试保留已选中日志项
            uint64_t prevSelSeq = 0;
            std::string prevSelPayload;
            if (selectedLogRow_ >= 0 && selectedLogRow_ < static_cast<int>(logEntries_.size())) {
                prevSelSeq = logEntries_[selectedLogRow_].seq;
                prevSelPayload = logEntries_[selectedLogRow_].payload;
            }

            lastFetchedLogSeq_ = latestSeq;
            logEntries_ = std::move(entries);

            selectedLogRow_ = -1;
            if (!isLiveAutoPoll && (prevSelSeq > 0 || !prevSelPayload.empty())) {
                for (size_t i = 0; i < logEntries_.size(); ++i) {
                    if (prevSelSeq > 0 && logEntries_[i].seq == prevSelSeq) {
                        selectedLogRow_ = static_cast<int>(i);
                        break;
                    }
                    if (prevSelSeq == 0 && logEntries_[i].payload == prevSelPayload) {
                        selectedLogRow_ = static_cast<int>(i);
                        break;
                    }
                }
            }

            RebuildLogRowLayout();
            int vpH = std::max(0, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
            if (!preserveScroll) {
                logsScrollY_ = newestFirst ? 0 : std::max(0, logsContentH_ - vpH);
            } else if (!newestFirst && wasAtBottom) {
                logsScrollY_ = std::max(0, logsContentH_ - vpH);
            }
            ClampLogsScroll();

            if (visible_) {
                bool filterBarMismatch = HasActiveFilterBar() != (rcBreadcrumbBar_.bottom > rcBreadcrumbBar_.top);
                if (filterBarMismatch) {
                    RelayoutAndRepaintMaster(false, false);
                } else {
                    InvalidateRect(host_.hwnd, &rcMasterCard_, FALSE);
                }
            }
        });
    });
}

void AnalyticsView::RebuildLogRowLayout() {
    logRowTops_.clear();
    logRowHeights_.clear();
    logRowTextsW_.clear();
    logRowLines_.clear();
    logsContentH_ = 0;
    auto& res = *host_.res;
    int vpW = std::max(0, static_cast<int>(rcLogsViewport_.right - rcLogsViewport_.left));
    logLayoutWidth_ = vpW;
    if (logEntries_.empty() || vpW <= res.S(40)) return;

    int padX = res.S(14);
    int scrollReserve = res.S(16);
    int bodyMaxW = std::max(res.S(80), vpW - padX * 2 - scrollReserve);

    HDC hdc = GetDC(host_.hwnd);
    HGDIOBJ oldF = hdc ? SelectObject(hdc, res.fontRegular) : nullptr;
    TEXTMETRICW tm{};
    if (hdc) GetTextMetricsW(hdc, &tm);
    logLineH_ = std::max(res.S(22), static_cast<int>(tm.tmHeight + res.S(4)));
    logHeaderH_ = res.S(24);
    logPadTop_ = res.S(8);
    int padBot = res.S(9);

    auto wrapText = [&](const std::wstring& text) -> std::vector<LogWrappedLine> {
        std::vector<LogWrappedLine> spans;
        if (text.empty()) {
            spans.push_back({ 0, 0 });
            return spans;
        }
        if (!hdc || bodyMaxW <= 8) {
            spans.push_back({ 0, text.size() });
            return spans;
        }
        constexpr int kMaxLogLines = 8;
        size_t pos = 0;
        const size_t n = text.size();
        while (pos < n && static_cast<int>(spans.size()) < kMaxLogLines) {
            size_t nlPos = text.find_first_of(L"\r\n", pos);
            size_t segEnd = (nlPos == std::wstring::npos) ? n : nlPos;
            size_t segRem = segEnd - pos;
            if (segRem == 0) {
                spans.push_back({ pos, pos });
                pos = segEnd + 1;
                if (pos < n && text[segEnd] == L'\r' && text[pos] == L'\n') ++pos;
                continue;
            }
            int fit = 0;
            SIZE sz{};
            GetTextExtentExPointW(hdc, text.c_str() + pos, static_cast<int>(segRem), bodyMaxW, &fit, nullptr, &sz);
            if (fit <= 0) fit = 1;
            size_t lineEnd = pos + static_cast<size_t>(fit);
            if (lineEnd < segEnd) {
                size_t brk = lineEnd;
                while (brk > pos && text[brk - 1] != L' ' && text[brk - 1] != L'\t') --brk;
                if (brk > pos && (brk - pos) * 10 >= static_cast<size_t>(fit) * 5) {
                    lineEnd = brk;
                }
            }
            spans.push_back({ pos, lineEnd });
            pos = lineEnd;
            if (pos == segEnd && nlPos != std::wstring::npos) {
                ++pos;
                if (pos < n && text[segEnd] == L'\r' && text[pos] == L'\n') ++pos;
            }
        }
        if (spans.empty()) spans.push_back({ 0, 0 });
        return spans;
    };

    logRowTops_.reserve(logEntries_.size());
    logRowHeights_.reserve(logEntries_.size());
    logRowTextsW_.reserve(logEntries_.size());
    logRowLines_.reserve(logEntries_.size());
    int y = 0;
    for (const auto& entry : logEntries_) {
        std::wstring wt = Utf8ToWide(entry.payload);
        auto spans = wrapText(wt);
        int lines = std::max(1, static_cast<int>(spans.size()));
        int rowH = logPadTop_ + logHeaderH_ + lines * logLineH_ + padBot;
        logRowTops_.push_back(y);
        logRowHeights_.push_back(rowH);
        logRowTextsW_.push_back(std::move(wt));
        logRowLines_.push_back(std::move(spans));
        y += rowH;
    }
    logsContentH_ = y;

    if (hdc) {
        if (oldF) SelectObject(hdc, oldF);
        ReleaseDC(host_.hwnd, hdc);
    }
}

void AnalyticsView::ClampLogsScroll() {
    int vpH = std::max(0, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
    int maxScroll = std::max(0, logsContentH_ - vpH);
    logsScrollY_ = std::clamp(logsScrollY_, 0, maxScroll);
}

bool AnalyticsView::IsLogsAtNewestEdge() const {
    if (!IsLogsMode()) return true;
    if (host_.state->analyticsLogsNewestFirst) {
        return logsScrollY_ <= 0;
    }
    int vpH = std::max(0, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
    int maxScroll = std::max(0, logsContentH_ - vpH);
    return logsScrollY_ >= maxScroll;
}

bool AnalyticsView::IsLogsAutoUpdateHeld() const {
    return host_.state->analyticsLogsPaused || draggingLogThumb_ || draggingLogText_ || logsLockedByClick_ || !IsLogsAtNewestEdge();
}

void AnalyticsView::UnlockLogsLiveAndCatchUp() {
    bool wasHeld = logsLockedByClick_ || logsHasPendingUpdates_;
    logsLockedByClick_ = false;
    logsHasPendingUpdates_ = false;
    uint64_t latestSeq = host_.coordinator->GetLatestLogSeq();
    if (!host_.state->analyticsLogsPaused && latestSeq != lastFetchedLogSeq_) {
        RequestLogsRefresh(false, false);
    } else if (wasHeld && visible_) {
        InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
    }
}

void AnalyticsView::ClearLogTextSelection() {
    logSelAnchor_ = {};
    logSelCaret_ = {};
    draggingLogText_ = false;
}

bool AnalyticsView::HasLogTextSelection() const {
    return logSelAnchor_.IsValid() && logSelCaret_.IsValid() && logSelAnchor_ != logSelCaret_;
}

std::wstring AnalyticsView::GetSelectedLogTextW() const {
    if (!HasLogTextSelection() || logRowTextsW_.empty()) return {};
    LogTextPos a = (logSelAnchor_ < logSelCaret_) ? logSelAnchor_ : logSelCaret_;
    LogTextPos b = (logSelAnchor_ < logSelCaret_) ? logSelCaret_ : logSelAnchor_;
    int maxRow = static_cast<int>(logRowTextsW_.size()) - 1;
    a.row = std::clamp(a.row, 0, maxRow);
    b.row = std::clamp(b.row, 0, maxRow);
    if (a.row > b.row) std::swap(a, b);
    a.offset = std::min(a.offset, logRowTextsW_[a.row].size());
    b.offset = std::min(b.offset, logRowTextsW_[b.row].size());
    if (a.row == b.row) {
        if (b.offset <= a.offset) return {};
        return logRowTextsW_[a.row].substr(a.offset, b.offset - a.offset);
    }
    std::wstring out = logRowTextsW_[a.row].substr(a.offset);
    for (int r = a.row + 1; r < b.row; ++r) {
        out.append(L"\r\n");
        out.append(logRowTextsW_[r]);
    }
    out.append(L"\r\n");
    out.append(logRowTextsW_[b.row].substr(0, b.offset));
    return out;
}

AnalyticsView::LogTextPos AnalyticsView::HitTestLogTextPos(POINT pt) const {
    if (!IsLogsMode() || logRowTextsW_.empty() || logRowTops_.empty()) return {};
    int contentY = (pt.y - rcLogsViewport_.top) + logsScrollY_;
    int row = 0;
    if (contentY <= 0) {
        row = 0;
    } else if (contentY >= logsContentH_) {
        row = static_cast<int>(logRowTextsW_.size()) - 1;
        return { row, logRowTextsW_[row].size() };
    } else {
        auto it = std::upper_bound(logRowTops_.begin(), logRowTops_.end(), contentY);
        row = (it == logRowTops_.begin()) ? 0 : static_cast<int>((it - logRowTops_.begin()) - 1);
        row = std::clamp(row, 0, static_cast<int>(logRowTextsW_.size()) - 1);
    }

    const auto& fullText = logRowTextsW_[row];
    const auto& lines = logRowLines_[row];
    if (fullText.empty() || lines.empty()) return { row, 0 };

    auto& res = *host_.res;
    int innerL = rcLogsViewport_.left + res.S(14);
    int rowTop = rcLogsViewport_.top + logRowTops_[row] - logsScrollY_;
    int bodyTop = rowTop + logPadTop_ + logHeaderH_;
    int lineIdx = 0;
    if (pt.y >= bodyTop && logLineH_ > 0) {
        lineIdx = std::clamp((static_cast<int>(pt.y) - bodyTop) / logLineH_, 0, static_cast<int>(lines.size()) - 1);
    }
    const auto& span = lines[lineIdx];
    size_t lineLen = (span.end > span.start) ? (span.end - span.start) : 0;
    int dx = static_cast<int>(pt.x) - innerL;
    if (dx <= 0 || lineLen == 0) return { row, span.start };

    HDC hdc = GetDC(host_.hwnd);
    if (!hdc) return { row, span.start };
    HGDIOBJ oldF = SelectObject(hdc, res.fontRegular);
    const wchar_t* linePtr = fullText.c_str() + span.start;
    int fit = 0;
    SIZE sz{};
    GetTextExtentExPointW(hdc, linePtr, static_cast<int>(lineLen), dx, &fit, nullptr, &sz);
    fit = std::clamp(fit, 0, static_cast<int>(lineLen));
    if (fit < static_cast<int>(lineLen)) {
        SIZE prevSz{}, nextSz{};
        if (fit > 0) GetTextExtentPoint32W(hdc, linePtr, fit, &prevSz);
        GetTextExtentPoint32W(hdc, linePtr, fit + 1, &nextSz);
        int midX = (prevSz.cx + nextSz.cx) / 2;
        if (dx >= midX) ++fit;
    }
    SelectObject(hdc, oldF);
    ReleaseDC(host_.hwnd, hdc);
    return { row, span.start + static_cast<size_t>(fit) };
}

void AnalyticsView::SelectLogWordAt(POINT pt) {
    LogTextPos pos = HitTestLogTextPos(pt);
    if (!pos.IsValid() || pos.row >= static_cast<int>(logRowTextsW_.size())) return;
    const auto& text = logRowTextsW_[pos.row];
    if (text.empty()) return;
    size_t idx = std::min(pos.offset, text.size() - 1);
    auto isWordChar = [](wchar_t c) {
        return iswalnum(c) || c == L'.' || c == L'-' || c == L'_' || c >= 0x4E00;
    };
    size_t a = idx;
    size_t b = idx + 1;
    if (isWordChar(text[idx])) {
        while (a > 0 && isWordChar(text[a - 1])) --a;
        while (b < text.size() && isWordChar(text[b])) ++b;
    } else if (iswspace(text[idx])) {
        while (a > 0 && iswspace(text[a - 1])) --a;
        while (b < text.size() && iswspace(text[b])) ++b;
    }
    selectedLogRow_ = pos.row;
    logsLockedByClick_ = true;
    logSelAnchor_ = { pos.row, a };
    logSelCaret_ = { pos.row, b };
    if (visible_) {
        InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
        InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
    }
}

void AnalyticsView::CopyLogSelectionToClipboard() {
    std::wstring sel = GetSelectedLogTextW();
    if (sel.empty()) return;
    CopyTextToClipboard(host_.hwnd, sel);
    if (host_.onShowToast) host_.onShowToast(Localization::TW("Ctx.TextCopied"), false);
}

int AnalyticsView::HitTestLogRow(POINT pt) const {
    if (!IsLogsMode() || logEntries_.empty() || !PtIn(rcLogsViewport_, pt)) return -1;
    if (rcLogsScrollTrack_.right > rcLogsScrollTrack_.left && pt.x >= rcLogsScrollTrack_.left - host_.res->S(4)) return -1;
    int contentY = (pt.y - rcLogsViewport_.top) + logsScrollY_;
    if (contentY < 0 || contentY >= logsContentH_) return -1;
    auto it = std::upper_bound(logRowTops_.begin(), logRowTops_.end(), contentY);
    if (it == logRowTops_.begin()) return -1;
    size_t idx = static_cast<size_t>((it - logRowTops_.begin()) - 1);
    if (idx < logRowHeights_.size() && contentY < logRowTops_[idx] + logRowHeights_[idx]) {
        return static_cast<int>(idx);
    }
    return -1;
}

RowActionTarget AnalyticsView::BuildLogRowTarget(int idx) const {
    RowActionTarget t;
    if (idx < 0 || idx >= static_cast<int>(logEntries_.size())) return t;
    const auto& e = logEntries_[idx];
    t.process = e.process;
    t.host = e.host;
    t.destIp = e.destIp;
    t.destPort = e.destPort;
    t.sourceIp = e.sourceIp;
    t.protocol = e.protocol;
    t.rule = e.rule;
    t.outbound = e.outbound;
    if (!e.host.empty()) {
        t.preferredDimension = "host";
        t.primaryName = e.host;
    } else if (!e.destIp.empty()) {
        t.preferredDimension = "dest_ip";
        t.primaryName = e.destIp;
    } else if (!e.process.empty() && e.process != "<system/unknown>") {
        t.preferredDimension = "process";
        t.primaryName = e.process;
    } else {
        t.canDrill = false;
    }
    return t;
}

void AnalyticsView::CopyLogRowToClipboard(int idx) {
    if (idx < 0 || idx >= static_cast<int>(logEntries_.size())) return;
    const auto& e = logEntries_[idx];
    std::wstring line = FormatEventTimeShortW(e.timestampEpoch, false) + L" " + Utf8ToWide(e.level) + L"\r\n" + Utf8ToWide(e.payload);
    CopyTextToClipboard(host_.hwnd, line);
    if (host_.onShowToast) host_.onShowToast(Localization::TW("Ctx.TextCopied"), false);
}

void AnalyticsView::ShowLogRowContextMenu(int idx, POINT screenPt) {
    if (idx < 0 || idx >= static_cast<int>(logEntries_.size())) return;
    const auto& e = logEntries_[idx];
    RowActionTarget target = BuildLogRowTarget(idx);

    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    enum : UINT { kCopySel = 6100, kCopyLog = 6101, kBuildRule = 6104, kAddWatch = 6105, kOpenDir = 6106 };

    if (HasLogTextSelection()) {
        AppendMenuW(menu, MF_STRING, kCopySel, Localization::TW("Audit.Logs.CopySelected").c_str());
    }
    AppendMenuW(menu, MF_STRING, kCopyLog, Localization::TW("Audit.Logs.CopyLine").c_str());

    bool hasProc = !e.process.empty() && ProxyRuleGenerator::IsUsableValue(e.process) && !LanDeviceService::IsRemoteProcessTag(e.process);
    RuleCandidateContext rctx;
    rctx.process = target.process;
    rctx.host = target.host;
    rctx.destIp = target.destIp;
    rctx.destPort = target.destPort;
    rctx.sourceIp = target.sourceIp;
    bool canRule = !target.preferredDimension.empty() && ProxyRuleGenerator::CanBuildRule(rctx, target.preferredDimension);
    bool canWatch = ProxyRuleGenerator::IsUsableValue(target.process) || ProxyRuleGenerator::IsUsableValue(target.host) || ProxyRuleGenerator::IsUsableValue(target.destIp) || target.destPort > 0;
    if (canRule || canWatch || hasProc) {
        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        if (canRule) AppendMenuW(menu, MF_STRING, kBuildRule, Localization::TW("Ctx.OpenRuleBuilder").c_str());
        if (canWatch) AppendMenuW(menu, MF_STRING, kAddWatch, Localization::TW("Ctx.AddToWatchlist").c_str());
        if (hasProc) AppendMenuW(menu, MF_STRING, kOpenDir, Localization::TW("Ctx.OpenProcessDir").c_str());
    }

    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, screenPt.x, screenPt.y, 0, host_.hwnd, nullptr);
    DestroyMenu(menu);

    switch (cmd) {
        case kCopySel: CopyLogSelectionToClipboard(); break;
        case kCopyLog: CopyLogRowToClipboard(idx); break;
        case kBuildRule:
            if (host_.onOpenRuleBuilder) host_.onOpenRuleBuilder(target);
            break;
        case kAddWatch:
            if (host_.onAddToWatchlist) host_.onAddToWatchlist(target);
            break;
        case kOpenDir:
            if (host_.onOpenProcessFolder) host_.onOpenProcessFolder(e.process);
            break;
        default: break;
    }
}

void AnalyticsView::RequestMasterTableRefresh() {
    if (IsLogsMode()) {
        RequestLogsRefresh(false);
        return;
    }
    bool needSide = pendingSidePanelRefresh_ || pendingInspectorFetch_ || (topOutbounds_.empty() && topHosts_.empty());
    RequestDbRefreshInternal(needSide);
}

void AnalyticsView::RequestDbRefreshInternal(bool includeSidePanels) {
    if (IsLogsMode()) {
        RequestLogsRefresh(false);
        return;
    }
    auto spec = host_.state->BuildTimeRangeSpec();
    auto [startEp, endEp] = ResolveTimeRangeEpochs(spec);
    std::string scope = host_.state->scope;
    std::string search = host_.state->analyticsSearch;
    DrillFilter drill = host_.state->drill;
    int dim = std::clamp(host_.state->analyticsDim, 0, kDimBtnCount - 1);
    bool treeMode = IsTreeActive();
    std::string dimKey = kDimApiKeys[dim];
    int limit = CurrentLimitValue();

    uint64_t reqGen = ++refreshGen_;
    auto latestGen = latestRefreshGen_;
    if (latestGen) latestGen->store(reqGen, std::memory_order_relaxed);

    // 若右侧取证检视已锁定某实体，则去向与策略分布同步跟随该实体；否则展示当前全局筛选分布
    bool hasInsp = includeSidePanels && inspector_.valid;
    std::string inspKey = inspector_.key;
    std::string inspDim = inspector_.dimKey;
    std::string inspRelDim = inspector_.relatedDim;
    std::string inspSelOb = inspector_.selectedOutboundFilter;
    bool inspFromChip = inspector_.fromChip;
    DrillFilter inspDrill = inspector_.entityDrill;
    if (hasInsp && !inspFromChip) {
        // 保持同一检视实体，但随当前面包屑条件同步更新上下文
        DrillFilter rebuilt = drill;
        if (inspDim == "process") rebuilt.process = inspector_.entityName;
        else if (inspDim == "host") rebuilt.host = inspector_.entityName;
        else if (inspDim == "dest_ip") rebuilt.destIp = inspector_.entityName;
        else if (inspDim == "rule") rebuilt.rule = inspector_.entityName;
        else if (inspDim == "outbound") rebuilt.outbound = inspector_.entityName;
        else if (inspDim == "client") rebuilt.sourceIp = inspector_.entityName;
        else if (inspDim == "dest_port") {
            auto pos = inspector_.entityName.find('/');
            if (pos == std::string::npos) pos = inspector_.entityName.find(':');
            if (pos != std::string::npos) {
                rebuilt.protocol = inspector_.entityName.substr(0, pos);
                try { rebuilt.destPort = std::stoi(inspector_.entityName.substr(pos + 1)); } catch (...) {}
            } else {
                try { rebuilt.destPort = std::stoi(inspector_.entityName); } catch (...) {}
            }
        } else if (inspDim == "tree_child") {
            rebuilt.process = inspector_.childProcess;
            if (!inspector_.childHost.empty()) rebuilt.host = inspector_.childHost;
            else if (!inspector_.childDestIp.empty()) rebuilt.destIp = inspector_.childDestIp;
        }
        inspDrill = rebuilt;
        inspector_.entityDrill = rebuilt;
    }
    bool inspSkipOb = (inspDim == "outbound");
    std::string inspChildHost = inspector_.childHost;
    auto token = host_.lifecycleToken;

    host_.runner->PostLatest(TaskLane::Query, [this, reqGen, latestGen, includeSidePanels, startEp, endEp, scope, search, drill, dim, treeMode, dimKey, limit,
        hasInsp, inspKey, inspDim, inspRelDim, inspSelOb, inspFromChip, inspDrill, inspSkipOb, inspChildHost, token]() {
        auto isStale = [&]() {
            return !token || !token->IsAlive() || (latestGen && latestGen->load(std::memory_order_relaxed) != reqGen);
        };
        if (isStale()) return;

        std::vector<AggregateRow> outbounds, hosts;
        std::optional<AggregateRow> inspSummary;
        double inspShare = 0.0;
        std::vector<AggregateRow> inspIn, inspOb, inspRel;
        std::vector<ConnectionEventRow> inspEvents;

        if (includeSidePanels) {
            // 去向与策略分布：有被检视/选中实体时同步展示该实体的出站策略与目标域名分布
            DrillFilter routeDrill = hasInsp ? inspDrill : drill;
            std::string routeSearch = hasInsp ? std::string{} : search;
            outbounds = host_.coordinator->QueryTopByDimensionMerged("outbound", startEp, endEp, scope, routeSearch, routeDrill, 50);
            if (isStale()) return;
            hosts = host_.coordinator->QueryTopByDimensionMerged("host", startEp, endEp, scope, routeSearch, routeDrill, 50);
            if (isStale()) return;

            // 同步刷新当前已锁定取证检视实体的实时读数与关联明细（不改变检视目标！）
            if (hasInsp) {
                std::string sumDim = (inspDim == "tree_child")
                    ? (inspChildHost.empty() ? "dest_ip" : "host")
                    : (inspDim == "inbound_port" ? "outbound" : inspDim);
                auto sumRows = host_.coordinator->QueryTopByDimensionMerged(sumDim, startEp, endEp, scope, {}, inspDrill, 200);
                if (isStale()) return;
                if (!sumRows.empty()) {
                    AggregateRow agg{};
                    for (const auto& sr : sumRows) {
                        agg.uploadBytes += sr.uploadBytes;
                        agg.downloadBytes += sr.downloadBytes;
                        agg.proxyBytes += sr.proxyBytes;
                        agg.directBytes += sr.directBytes;
                        agg.systemBytes += sr.systemBytes;
                        agg.rejectBytes += sr.rejectBytes;
                        agg.connCount += sr.connCount;
                        agg.failCount += sr.failCount;
                    }
                    int64_t denom = 0;
                    if (inspFromChip || drill.IsEmpty()) {
                        OverviewStats ov = host_.coordinator->QueryOverviewMerged(startEp, endEp);
                        if (EqualsIgnoreCase(scope, "PROXY")) denom = ov.ProxyTotalBytes();
                        else if (EqualsIgnoreCase(scope, "DIRECT")) denom = ov.DirectTotalBytes();
                        else if (EqualsIgnoreCase(scope, "SYSTEM")) denom = ov.SystemTotalBytes();
                        else if (EqualsIgnoreCase(scope, "REJECT")) denom = ov.RejectTotalBytes();
                        else denom = ov.AllTotalBytes();
                    } else {
                        auto baseObs = host_.coordinator->QueryTopByDimensionMerged("outbound", startEp, endEp, scope, {}, drill, 200);
                        for (const auto& bo : baseObs) denom += bo.TotalBytes();
                    }
                    inspShare = denom > 0 ? (static_cast<double>(agg.TotalBytes()) * 100.0 / static_cast<double>(denom)) : 0.0;
                    inspSummary = agg;
                }
                if (isStale()) return;
                if (!inspSkipOb) {
                    inspOb = outbounds;
                }
                inspIn = host_.coordinator->QueryInboundBreakdownMerged(startEp, endEp, scope, inspDrill, 12);
                if (isStale()) return;
                DrillFilter relDrill = inspDrill;
                if (!inspSelOb.empty()) relDrill.outbound = inspSelOb;
                inspRel = host_.coordinator->QueryTopByDimensionMerged(inspRelDim, startEp, endEp, scope, {}, relDrill, 20);
                if (isStale()) return;
                inspEvents = host_.coordinator->QueryConnectionEventsMerged(startEp, endEp, scope, {}, relDrill, 30);
                if (isStale()) return;
            }
        }

        if (treeMode) {
            auto nodes = host_.coordinator->QueryProcessTreeMerged(startEp, endEp, scope, search, drill, limit);
            if (isStale()) return;
            host_.postToUi([this, reqGen, includeSidePanels, dim, treeMode, nodes = std::move(nodes),
                outbounds = std::move(outbounds), hosts = std::move(hosts),
                search, drillKeywords = drill.keywords, hasInsp, inspKey, inspSummary, inspShare,
                inspIn = std::move(inspIn), inspOb = std::move(inspOb), inspRel = std::move(inspRel), inspEvents = std::move(inspEvents)]() mutable {
                if (reqGen != refreshGen_) return;
                if (treeMode != IsTreeActive() || dim != std::clamp(host_.state->analyticsDim, 0, kDimBtnCount - 1)) return;
                if (ToLowerAscii(TrimAscii(search)) != ToLowerAscii(TrimAscii(host_.state->analyticsSearch))) return;

                dataIsTree_ = true;
                dataDim_ = dim;
                treeNodes_ = std::move(nodes);
                flatRows_.clear();

                // 仅在搜索词或关键词标签发生变更、或节点首次命中时执行默认展开，保留周期刷新期间用户的显式收起/展开选择
                std::vector<std::string> activeKws = drillKeywords;
                if (!TrimAscii(search).empty()) activeKws.push_back(TrimAscii(search));
                std::string normSearch;
                for (const auto& kw : activeKws) {
                    if (!normSearch.empty()) normSearch += "\x1F";
                    normSearch += ToLowerAscii(TrimAscii(kw));
                }
                if (normSearch.empty()) {
                    host_.state->analyticsAutoExpandSearch.clear();
                    host_.state->analyticsSearchHandledProcesses.clear();
                } else {
                    if (host_.state->analyticsAutoExpandSearch != normSearch) {
                        host_.state->analyticsAutoExpandSearch = normSearch;
                        host_.state->analyticsSearchHandledProcesses.clear();
                    }
                    for (const auto& n : treeNodes_) {
                        if (n.children.empty()) continue;
                        bool anyMissProc = false;
                        for (const auto& kw : activeKws) {
                            if (!ContainsIgnoreCase(n.process, kw)) {
                                anyMissProc = true;
                                break;
                            }
                        }
                        if (anyMissProc) {
                            std::string key = ToLowerAscii(n.process);
                            if (host_.state->analyticsSearchHandledProcesses.insert(key).second) {
                                host_.state->expandedProcesses.insert(key);
                            }
                        }
                    }
                }

                SortCurrentData();
                RebuildVisibleTreeItems();
                UpdateColumnHeadersForCurrentDim();
                SyncListView();
                if (lv_) InvalidateRect(lv_, nullptr, FALSE);
                // 仅同步左表已有选中态至底部操作栏，绝不自动强制选中首行或篡改取证检视
                SyncLeftSelectionFromList();

                if (includeSidePanels) {
                    pendingSidePanelRefresh_ = false;
                    topOutbounds_ = std::move(outbounds);
                    topHosts_ = std::move(hosts);
                    SyncRouteList();
                    if (lvRoute_) InvalidateRect(lvRoute_, nullptr, FALSE);
                    if (hasInsp && inspector_.valid && inspector_.key == inspKey) {
                        pendingInspectorFetch_ = false;
                        if (inspSummary.has_value()) {
                            inspector_.totalBytes = inspSummary->TotalBytes();
                            inspector_.downloadBytes = inspSummary->downloadBytes;
                            inspector_.uploadBytes = inspSummary->uploadBytes;
                            inspector_.proxyBytes = inspSummary->proxyBytes;
                            inspector_.directBytes = inspSummary->directBytes;
                            inspector_.systemBytes = inspSummary->systemBytes;
                            inspector_.rejectBytes = inspSummary->rejectBytes;
                            inspector_.connCount = inspSummary->connCount;
                            inspector_.failCount = inspSummary->failCount;
                            inspector_.sharePercent = inspShare;
                        } else {
                            inspector_.totalBytes = inspector_.downloadBytes = inspector_.uploadBytes = 0;
                            inspector_.proxyBytes = inspector_.directBytes = inspector_.systemBytes = inspector_.rejectBytes = 0;
                            inspector_.connCount = inspector_.failCount = 0;
                            inspector_.sharePercent = 0.0;
                        }
                        inspector_.inboundRows = std::move(inspIn);
                        inspector_.outboundRows = std::move(inspOb);
                        inspector_.relatedRows = std::move(inspRel);
                        inspector_.recentEvents = std::move(inspEvents);
                        if (selectedInspRelated_ >= static_cast<int>(inspector_.relatedRows.size())) selectedInspRelated_ = -1;
                        ClampInspectorScroll();
                    }
                }
                if (visible_) {
                    bool filterBarMismatch = HasActiveFilterBar() != (rcBreadcrumbBar_.bottom > rcBreadcrumbBar_.top);
                    if (filterBarMismatch) {
                        RelayoutAndRepaintMaster(false, false);
                    }
                    if (includeSidePanels) {
                        InvalidateRect(host_.hwnd, &rcRouteCard_, FALSE);
                        InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
                    }
                }
            });
        } else {
            auto rows = host_.coordinator->QueryTopByDimensionMerged(dimKey, startEp, endEp, scope, search, drill, limit);
            if (isStale()) return;
            host_.postToUi([this, reqGen, includeSidePanels, dim, treeMode, search, rows = std::move(rows),
                outbounds = std::move(outbounds), hosts = std::move(hosts),
                hasInsp, inspKey, inspSummary, inspShare,
                inspIn = std::move(inspIn), inspOb = std::move(inspOb), inspRel = std::move(inspRel), inspEvents = std::move(inspEvents)]() mutable {
                if (reqGen != refreshGen_) return;
                if (treeMode != IsTreeActive() || dim != std::clamp(host_.state->analyticsDim, 0, kDimBtnCount - 1)) return;
                if (ToLowerAscii(TrimAscii(search)) != ToLowerAscii(TrimAscii(host_.state->analyticsSearch))) return;

                dataIsTree_ = false;
                dataDim_ = dim;
                flatRows_ = std::move(rows);
                flatMaxTotalBytes_ = 1;
                flatMaxEventCount_ = 1;
                for (const auto& r : flatRows_) {
                    flatMaxTotalBytes_ = std::max(flatMaxTotalBytes_, r.TotalBytes());
                    flatMaxEventCount_ = std::max(flatMaxEventCount_, std::max(r.failCount, r.connCount));
                }
                treeNodes_.clear();
                visibleTreeItems_.clear();

                SortCurrentData();
                UpdateColumnHeadersForCurrentDim();
                SyncListView();
                if (lv_) InvalidateRect(lv_, nullptr, FALSE);
                // 仅同步左表已有选中态至底部操作栏，绝不自动强制选中首行或篡改取证检视
                SyncLeftSelectionFromList();

                if (includeSidePanels) {
                    pendingSidePanelRefresh_ = false;
                    topOutbounds_ = std::move(outbounds);
                    topHosts_ = std::move(hosts);
                    SyncRouteList();
                    if (lvRoute_) InvalidateRect(lvRoute_, nullptr, FALSE);
                    if (hasInsp && inspector_.valid && inspector_.key == inspKey) {
                        pendingInspectorFetch_ = false;
                        if (inspSummary.has_value()) {
                            inspector_.totalBytes = inspSummary->TotalBytes();
                            inspector_.downloadBytes = inspSummary->downloadBytes;
                            inspector_.uploadBytes = inspSummary->uploadBytes;
                            inspector_.proxyBytes = inspSummary->proxyBytes;
                            inspector_.directBytes = inspSummary->directBytes;
                            inspector_.systemBytes = inspSummary->systemBytes;
                            inspector_.rejectBytes = inspSummary->rejectBytes;
                            inspector_.connCount = inspSummary->connCount;
                            inspector_.failCount = inspSummary->failCount;
                            inspector_.sharePercent = inspShare;
                        } else {
                            inspector_.totalBytes = inspector_.downloadBytes = inspector_.uploadBytes = 0;
                            inspector_.proxyBytes = inspector_.directBytes = inspector_.systemBytes = inspector_.rejectBytes = 0;
                            inspector_.connCount = inspector_.failCount = 0;
                            inspector_.sharePercent = 0.0;
                        }
                        inspector_.inboundRows = std::move(inspIn);
                        inspector_.outboundRows = std::move(inspOb);
                        inspector_.relatedRows = std::move(inspRel);
                        inspector_.recentEvents = std::move(inspEvents);
                        if (selectedInspRelated_ >= static_cast<int>(inspector_.relatedRows.size())) selectedInspRelated_ = -1;
                        ClampInspectorScroll();
                    }
                }
                if (visible_) {
                    bool filterBarMismatch = HasActiveFilterBar() != (rcBreadcrumbBar_.bottom > rcBreadcrumbBar_.top);
                    if (filterBarMismatch) {
                        RelayoutAndRepaintMaster(false, false);
                    }
                    if (includeSidePanels) {
                        InvalidateRect(host_.hwnd, &rcRouteCard_, FALSE);
                        InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
                    }
                }
            });
        }
    });
}

bool AnalyticsView::IsChipInspected(const FilterChip& chip) const {
    if (!inspector_.valid || !chip.clickableBody || chip.field == "clearAll") return false;
    std::string targetDim;
    if (chip.field == "process") targetDim = "process";
    else if (chip.field == "host") targetDim = "host";
    else if (chip.field == "destIp") targetDim = "dest_ip";
    else if (chip.field == "port") targetDim = "dest_port";
    else if (chip.field == "rule") targetDim = "rule";
    else if (chip.field == "outbound") targetDim = "outbound";
    else if (chip.field == "sourceIp") targetDim = "client";
    else if (chip.field == "inboundPort") targetDim = "inbound_port";
    else return false;
    return inspector_.dimKey == targetDim && EqualsIgnoreCase(inspector_.entityName, chip.rawValue);
}

void AnalyticsView::InspectLeftRow(int rowIdx) {
    // 若搜索框有活跃关键词尚未转为叠加标签，点选左侧条目时自动固化为关键词标签并清空输入框，确保取证检视不会跳变至无关流量
    std::string activeSearch = TrimAscii(host_.state->analyticsSearch);
    if (!activeSearch.empty()) {
        KillTimer(host_.hwnd, kIdSearchTimer);
        host_.state->drill.AddKeyword(activeSearch);
        host_.state->analyticsSearch.clear();
        hoveredSearchClear_ = false;
        suppressSearchChange_ = true;
        if (editSearch_) SetWindowTextW(editSearch_, L"");
        suppressSearchChange_ = false;
        RelayoutAndRepaintMaster(true, false);
    }

    SyncLeftSelectionFromList();
    int count = dataIsTree_ ? static_cast<int>(visibleTreeItems_.size()) : static_cast<int>(flatRows_.size());
    if (rowIdx < 0 || rowIdx >= count) return;

    if (dataIsTree_) {
        const auto& it = visibleTreeItems_[rowIdx];
        AggregateRow row{};
        row.uploadBytes = it.uploadBytes;
        row.downloadBytes = it.downloadBytes;
        row.proxyBytes = it.proxyBytes;
        row.directBytes = it.directBytes;
        row.systemBytes = it.systemBytes;
        row.rejectBytes = it.rejectBytes;
        row.connCount = it.connCount;
        row.failCount = it.failCount;
        row.sharePercent = it.sharePercent;
        DrillFilter df = host_.state->drill;
        if (it.isParent) {
            df.process = it.process;
            InspectEntity("process", it.process, df, false, row);
        } else {
            df.process = it.process;
            if (!it.host.empty()) df.host = it.host;
            else df.destIp = it.destIp;
            std::string h = it.host.empty() ? it.destIp : it.host;
            InspectEntity("tree_child", h, df, false, row, it.process, it.host, it.destIp, it.destPort);
        }
    } else {
        const auto& r = flatRows_[rowIdx];
        int dim = std::clamp(dataDim_, 0, kDimBtnCount - 1);
        DrillFilter df = host_.state->drill;
        switch (dim) {
            case 0: df.process = r.name; break;
            case 1: df.host = r.name; break;
            case 2: df.destIp = r.name; break;
            case 3: {
                auto pos = r.name.find('/');
                if (pos == std::string::npos) pos = r.name.find(':');
                if (pos != std::string::npos) {
                    df.protocol = r.name.substr(0, pos);
                    try { df.destPort = std::stoi(r.name.substr(pos + 1)); } catch (...) {}
                } else {
                    try { df.destPort = std::stoi(r.name); } catch (...) {}
                }
                break;
            }
            case 4: df.rule = r.name; break;
            case 5: df.outbound = r.name; break;
            case 6: df.sourceIp = r.name; break;
            default: break;
        }
        InspectEntity(kDimApiKeys[dim], r.name, df, false, r);
    }
}

void AnalyticsView::InspectChipEntity(const FilterChip& chip) {
    if (!chip.clickableBody || chip.field == "clearAll") return;
    if (chip.field == "keyword") {
        FocusSearch();
        return;
    }
    DrillFilter df;
    df.keywords = host_.state->drill.keywords;
    std::string dimKey;
    if (chip.field == "process") { dimKey = "process"; df.process = chip.rawValue; }
    else if (chip.field == "host") { dimKey = "host"; df.host = chip.rawValue; }
    else if (chip.field == "destIp") { dimKey = "dest_ip"; df.destIp = chip.rawValue; }
    else if (chip.field == "port") {
        dimKey = "dest_port";
        auto pos = chip.rawValue.find('/');
        if (pos == std::string::npos) pos = chip.rawValue.find(':');
        if (pos != std::string::npos) {
            df.protocol = chip.rawValue.substr(0, pos);
            try { df.destPort = std::stoi(chip.rawValue.substr(pos + 1)); } catch (...) {}
        } else {
            try { df.destPort = std::stoi(chip.rawValue); } catch (...) {}
        }
    } else if (chip.field == "rule") { dimKey = "rule"; df.rule = chip.rawValue; }
    else if (chip.field == "outbound") { dimKey = "outbound"; df.outbound = chip.rawValue; }
    else if (chip.field == "sourceIp") { dimKey = "client"; df.sourceIp = chip.rawValue; }
    else if (chip.field == "inboundPort") {
        dimKey = "inbound_port";
        try { df.inboundPort = std::stoi(chip.rawValue); } catch (...) {}
    } else {
        return;
    }
    InspectEntity(dimKey, chip.rawValue, df, true);
}

void AnalyticsView::InspectEntity(
    const std::string& dimKey,
    const std::string& entityName,
    const DrillFilter& entityDrill,
    bool fromChip,
    const std::optional<AggregateRow>& knownRow,
    const std::string& childProc,
    const std::string& childHost,
    const std::string& childDestIp,
    int childDestPort) {
    InspectorData data;
    data.valid = true;
    data.fromChip = fromChip;
    data.dimKey = dimKey;
    data.entityName = entityName;
    data.childProcess = childProc;
    data.childHost = childHost;
    data.childDestIp = childDestIp;
    data.childDestPort = childDestPort;
    data.entityDrill = entityDrill;
    data.relatedDim = "host";

    if (dimKey == "tree_child") {
        data.key = "C|" + ToLowerAscii(childProc) + "|" + ToLowerAscii(entityName);
    } else {
        data.key = (fromChip ? "K|" : "E|") + dimKey + "|" + ToLowerAscii(entityName);
    }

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

    if (dimKey == "tree_child") {
        data.iconProcess = childProc;
        data.title = Utf8ToWide(entityName);
        data.dimLabel = Localization::TW(childHost.empty() ? "Audit.Dim.Ip" : "Audit.Dim.Host");
        data.subtitle = Utf8ToWide(childProc);
        data.relatedDim = "client";
        data.relatedTitle = Localization::TW("Inspector.RelatedClients");
    } else if (dimKey == "process") {
        data.iconProcess = entityName;
        data.title = Utf8ToWide(LanDeviceService::IsRemoteProcessTag(entityName)
            ? LanDeviceService::FormatClientDisplay(LanDeviceService::ExtractIpFromRemoteProcessTag(entityName), false)
            : entityName);
        data.dimLabel = Localization::TW(LanDeviceService::IsRemoteProcessTag(entityName) ? "Audit.Dim.Client" : "Audit.Dim.Process");
        if (LanDeviceService::IsRemoteProcessTag(entityName)) {
            std::string rip = LanDeviceService::ExtractIpFromRemoteProcessTag(entityName);
            fillDeviceProfile(rip);
            data.subtitle = Utf8ToWide(LanDeviceService::FormatClientDisplay(rip, true));
        } else {
            std::wstring exePath = ProcessPathService::ResolveProcessPath(entityName);
            data.subtitle = exePath.empty() ? Localization::TW("Audit.Dim.Process") : exePath;
        }
        data.relatedDim = "host";
        data.relatedTitle = Localization::TW("Inspector.RelatedHosts");
    } else if (dimKey == "host") {
        data.title = Utf8ToWide(entityName);
        data.dimLabel = Localization::TW("Audit.Dim.Host");
        std::string root = ProxyRuleGenerator::ExtractRootDomain(entityName);
        data.subtitle = (!root.empty() && root != entityName) ? (Localization::TW("RuleDlg.ChipRoot") + L": " + Utf8ToWide(root)) : Localization::TW("Audit.Dim.Host");
        data.relatedDim = "process";
        data.relatedTitle = Localization::TW("Inspector.RelatedProcs");
    } else if (dimKey == "dest_ip") {
        data.title = Utf8ToWide(entityName);
        data.dimLabel = Localization::TW("Audit.Dim.Ip");
        data.subtitle = Localization::TW("Audit.Dim.Ip");
        data.relatedDim = "process";
        data.relatedTitle = Localization::TW("Inspector.RelatedProcs");
    } else if (dimKey == "dest_port") {
        data.title = Utf8ToWide(entityName);
        data.dimLabel = Localization::TW("Audit.Dim.Port");
        data.subtitle = Localization::TW("Audit.Dim.Port");
        data.relatedDim = "process";
        data.relatedTitle = Localization::TW("Inspector.RelatedProcs");
    } else if (dimKey == "rule") {
        data.title = Utf8ToWide(entityName);
        data.dimLabel = Localization::TW("Audit.Dim.Rule");
        data.subtitle = Localization::TW("Audit.Dim.Rule");
        data.relatedDim = "host";
        data.relatedTitle = Localization::TW("Inspector.RelatedHosts");
    } else if (dimKey == "outbound") {
        data.title = Utf8ToWide(entityName);
        data.dimLabel = Localization::TW("Audit.Dim.Outbound");
        data.subtitle = Localization::TW("Audit.Dim.Outbound");
        data.relatedDim = "host";
        data.relatedTitle = Localization::TW("Inspector.RelatedHosts");
    } else if (dimKey == "client") {
        fillDeviceProfile(entityName);
        data.title = Utf8ToWide(LanDeviceService::FormatClientDisplay(entityName, false));
        data.dimLabel = Localization::TW("Audit.Dim.Client");
        data.subtitle = Utf8ToWide(entityName);
        data.relatedDim = "host";
        data.relatedTitle = Localization::TW("Inspector.RelatedHosts");
    } else {
        data.title = Utf8ToWide(entityName);
        data.dimLabel = Localization::TW("RuleDlg.ChipInPort");
        data.subtitle = Localization::TW("Inspector.Inbounds");
        data.relatedDim = "host";
        data.relatedTitle = Localization::TW("Inspector.RelatedHosts");
    }

    bool sameEntity = (inspector_.valid && inspector_.key == data.key);
    if (knownRow.has_value()) {
        data.totalBytes = knownRow->TotalBytes();
        data.downloadBytes = knownRow->downloadBytes;
        data.uploadBytes = knownRow->uploadBytes;
        data.proxyBytes = knownRow->proxyBytes;
        data.directBytes = knownRow->directBytes;
        data.systemBytes = knownRow->systemBytes;
        data.rejectBytes = knownRow->rejectBytes;
        data.connCount = knownRow->connCount;
        data.failCount = knownRow->failCount;
        data.sharePercent = knownRow->sharePercent;
    } else if (sameEntity) {
        data.totalBytes = inspector_.totalBytes;
        data.downloadBytes = inspector_.downloadBytes;
        data.uploadBytes = inspector_.uploadBytes;
        data.proxyBytes = inspector_.proxyBytes;
        data.directBytes = inspector_.directBytes;
        data.systemBytes = inspector_.systemBytes;
        data.rejectBytes = inspector_.rejectBytes;
        data.connCount = inspector_.connCount;
        data.failCount = inspector_.failCount;
        data.sharePercent = inspector_.sharePercent;
    }

    if (sameEntity) {
        data.selectedOutboundFilter = inspector_.selectedOutboundFilter;
        data.inboundRows = inspector_.inboundRows;
        data.outboundRows = inspector_.outboundRows;
        data.relatedRows = inspector_.relatedRows;
        data.recentEvents = inspector_.recentEvents;
    } else {
        inspScrollY_ = 0;
        selectedInspRelated_ = -1;
        hoveredInspOutbound_ = -1;
        hoveredInspOutboundBtn_ = false;
        hoveredInspRelated_ = -1;
        hoveredInspRelatedBtn_ = false;
        hoveredInspClearOb_ = false;
    }

    inspector_ = std::move(data);
    if (visible_) {
        InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
        InvalidateRect(host_.hwnd, &rcRouteCard_, FALSE);
        if (HasActiveFilterBar()) InvalidateRect(host_.hwnd, &rcBreadcrumbBar_, FALSE);
    }

    FetchInspectorAndRouteAsync(!knownRow.has_value());
}

void AnalyticsView::FetchInspectorAndRouteAsync(bool needSummary) {
    if (!inspector_.valid) return;
    auto spec = host_.state->BuildTimeRangeSpec();
    auto [startEp, endEp] = ResolveTimeRangeEpochs(spec);
    std::string scope = host_.state->scope;
    std::string expectKey = inspector_.key;
    std::string dimKey = inspector_.dimKey;
    DrillFilter entityDrill = inspector_.entityDrill;
    DrillFilter globalDrill = host_.state->drill;
    bool fromChip = inspector_.fromChip;
    std::string relDim = inspector_.relatedDim;
    std::string selOb = inspector_.selectedOutboundFilter;
    bool skipOutboundList = (dimKey == "outbound");
    std::string childHost = inspector_.childHost;
    auto token = host_.lifecycleToken;
    pendingInspectorFetch_ = true;

    host_.runner->Post(TaskLane::Query, [this, startEp, endEp, scope, expectKey, dimKey, entityDrill, globalDrill,
        fromChip, relDim, selOb, skipOutboundList, childHost, needSummary, token]() {
        if (!token || !token->IsAlive()) return;

        auto routeOutbounds = host_.coordinator->QueryTopByDimensionMerged("outbound", startEp, endEp, scope, {}, entityDrill, 50);
        auto routeHosts = host_.coordinator->QueryTopByDimensionMerged("host", startEp, endEp, scope, {}, entityDrill, 50);

        std::optional<AggregateRow> summaryRow;
        double sharePct = 0.0;
        if (needSummary) {
            std::string sumDim = (dimKey == "tree_child")
                ? (childHost.empty() ? "dest_ip" : "host")
                : (dimKey == "inbound_port" ? "outbound" : dimKey);
            auto sumRows = host_.coordinator->QueryTopByDimensionMerged(sumDim, startEp, endEp, scope, {}, entityDrill, 200);
            if (!sumRows.empty()) {
                AggregateRow agg{};
                for (const auto& sr : sumRows) {
                    agg.uploadBytes += sr.uploadBytes;
                    agg.downloadBytes += sr.downloadBytes;
                    agg.proxyBytes += sr.proxyBytes;
                    agg.directBytes += sr.directBytes;
                    agg.systemBytes += sr.systemBytes;
                    agg.rejectBytes += sr.rejectBytes;
                    agg.connCount += sr.connCount;
                    agg.failCount += sr.failCount;
                }
                int64_t denom = 0;
                if (fromChip || globalDrill.IsEmpty()) {
                    OverviewStats ov = host_.coordinator->QueryOverviewMerged(startEp, endEp);
                    if (EqualsIgnoreCase(scope, "PROXY")) denom = ov.ProxyTotalBytes();
                    else if (EqualsIgnoreCase(scope, "DIRECT")) denom = ov.DirectTotalBytes();
                    else if (EqualsIgnoreCase(scope, "SYSTEM")) denom = ov.SystemTotalBytes();
                    else if (EqualsIgnoreCase(scope, "REJECT")) denom = ov.RejectTotalBytes();
                    else denom = ov.AllTotalBytes();
                } else {
                    auto baseObs = host_.coordinator->QueryTopByDimensionMerged("outbound", startEp, endEp, scope, {}, globalDrill, 200);
                    for (const auto& bo : baseObs) denom += bo.TotalBytes();
                }
                sharePct = denom > 0 ? (static_cast<double>(agg.TotalBytes()) * 100.0 / static_cast<double>(denom)) : 0.0;
                summaryRow = agg;
            }
        }

        std::vector<AggregateRow> obRows;
        if (!skipOutboundList) obRows = routeOutbounds;
        auto inRows = host_.coordinator->QueryInboundBreakdownMerged(startEp, endEp, scope, entityDrill, 12);

        DrillFilter relDrill = entityDrill;
        if (!selOb.empty()) relDrill.outbound = selOb;
        auto relRows = host_.coordinator->QueryTopByDimensionMerged(relDim, startEp, endEp, scope, {}, relDrill, 20);
        auto evRows = host_.coordinator->QueryConnectionEventsMerged(startEp, endEp, scope, {}, relDrill, 30);

        host_.postToUi([this, expectKey, needSummary, summaryRow, sharePct,
            routeOutbounds = std::move(routeOutbounds), routeHosts = std::move(routeHosts),
            obRows = std::move(obRows), inRows = std::move(inRows), relRows = std::move(relRows), evRows = std::move(evRows)]() mutable {
            if (!inspector_.valid || inspector_.key != expectKey) return;
            pendingInspectorFetch_ = false;
            if (needSummary) {
                if (summaryRow.has_value()) {
                    inspector_.totalBytes = summaryRow->TotalBytes();
                    inspector_.downloadBytes = summaryRow->downloadBytes;
                    inspector_.uploadBytes = summaryRow->uploadBytes;
                    inspector_.proxyBytes = summaryRow->proxyBytes;
                    inspector_.directBytes = summaryRow->directBytes;
                    inspector_.systemBytes = summaryRow->systemBytes;
                    inspector_.rejectBytes = summaryRow->rejectBytes;
                    inspector_.connCount = summaryRow->connCount;
                    inspector_.failCount = summaryRow->failCount;
                    inspector_.sharePercent = sharePct;
                } else {
                    inspector_.totalBytes = inspector_.downloadBytes = inspector_.uploadBytes = 0;
                    inspector_.proxyBytes = inspector_.directBytes = inspector_.systemBytes = inspector_.rejectBytes = 0;
                    inspector_.connCount = inspector_.failCount = 0;
                    inspector_.sharePercent = 0.0;
                }
            }
            inspector_.outboundRows = std::move(obRows);
            inspector_.inboundRows = std::move(inRows);
            inspector_.relatedRows = std::move(relRows);
            inspector_.recentEvents = std::move(evRows);
            if (selectedInspRelated_ >= static_cast<int>(inspector_.relatedRows.size())) selectedInspRelated_ = -1;
            ClampInspectorScroll();

            // 同步更新右上「去向与策略分布」卡片
            topOutbounds_ = std::move(routeOutbounds);
            topHosts_ = std::move(routeHosts);
            SyncRouteList();
            if (visible_) {
                InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
                InvalidateRect(host_.hwnd, &rcRouteCard_, FALSE);
            }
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
    pendingInspectorFetch_ = true;

    host_.runner->Post(TaskLane::Query, [this, startEp, endEp, scope, expectKey, relDrill, relDim, token]() {
        if (!token || !token->IsAlive()) return;
        auto relRows = host_.coordinator->QueryTopByDimensionMerged(relDim, startEp, endEp, scope, {}, relDrill, 20);
        auto evRows = host_.coordinator->QueryConnectionEventsMerged(startEp, endEp, scope, {}, relDrill, 30);
        host_.postToUi([this, expectKey, relRows = std::move(relRows), evRows = std::move(evRows)]() mutable {
            if (!inspector_.valid || inspector_.key != expectKey) return;
            pendingInspectorFetch_ = false;
            inspector_.relatedRows = std::move(relRows);
            inspector_.recentEvents = std::move(evRows);
            selectedInspRelated_ = -1;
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
    bool isErrorScope = EqualsIgnoreCase(host_.state->scope, "ERROR");

    auto cmpMetric = [isErrorScope](int64_t bytesA, int64_t bytesB, int64_t connA, int64_t connB, int64_t failA, int64_t failB) -> int {
        if (isErrorScope) {
            if (failA != failB) return failA < failB ? -1 : 1;
            if (bytesA != bytesB) return bytesA < bytesB ? -1 : 1;
            if (connA != connB) return connA < connB ? -1 : 1;
            return 0;
        }
        if (bytesA != bytesB) return bytesA < bytesB ? -1 : 1;
        if (failA != failB) return failA < failB ? -1 : 1;
        if (connA != connB) return connA < connB ? -1 : 1;
        return 0;
    };

    if (dataIsTree_) {
        std::sort(treeNodes_.begin(), treeNodes_.end(), [col, asc, cmpMetric](const ProcessTreeNode& a, const ProcessTreeNode& b) {
            int cmp = 0;
            switch (col) {
                case 0: cmp = _stricmp(a.process.c_str(), b.process.c_str()); break;
                case 1: cmp = _stricmp(a.outboundSummary.c_str(), b.outboundSummary.c_str()); break;
                case 2: cmp = cmpMetric(a.TotalBytes(), b.TotalBytes(), a.connCount, b.connCount, a.failCount, b.failCount); break;
                case 3: cmp = (a.sharePercent < b.sharePercent) ? -1 : (a.sharePercent > b.sharePercent ? 1 : 0); break;
                case 4: cmp = (a.downloadBytes < b.downloadBytes) ? -1 : (a.downloadBytes > b.downloadBytes ? 1 : 0); break;
                case 5: cmp = (a.uploadBytes < b.uploadBytes) ? -1 : (a.uploadBytes > b.uploadBytes ? 1 : 0); break;
                default: break;
            }
            if (cmp == 0) cmp = _stricmp(a.process.c_str(), b.process.c_str());
            return asc ? (cmp < 0) : (cmp > 0);
        });
    } else {
        std::sort(flatRows_.begin(), flatRows_.end(), [col, asc, cmpMetric](const AggregateRow& a, const AggregateRow& b) {
            int cmp = 0;
            switch (col) {
                case 0: cmp = _stricmp(a.name.c_str(), b.name.c_str()); break;
                case 1: cmp = _stricmp(a.outboundSummary.c_str(), b.outboundSummary.c_str()); break;
                case 2: cmp = cmpMetric(a.TotalBytes(), b.TotalBytes(), a.connCount, b.connCount, a.failCount, b.failCount); break;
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
        parent.connCount = node.connCount;
        parent.failCount = node.failCount;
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
                child.connCount = c.connCount;
                child.failCount = c.failCount;
                child.sharePercent = c.sharePercent;
                visibleTreeItems_.push_back(std::move(child));
            }
        }
    }
}

void AnalyticsView::SyncListView() {
    if (!lv_) return;
    std::vector<std::string> newKeys;
    if (dataIsTree_) {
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
        ClearSearchInputOnly();
        return true;
    }
    if (IsLogsMode() && (HasLogTextSelection() || logsLockedByClick_ || selectedLogRow_ >= 0)) {
        ClearLogTextSelection();
        selectedLogRow_ = -1;
        if (IsLogsAtNewestEdge()) {
            UnlockLogsLiveAndCatchUp();
        } else {
            logsLockedByClick_ = false;
        }
        InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
        InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        return true;
    }
    if (!IsLogsMode() && !inspector_.selectedOutboundFilter.empty()) {
        inspector_.selectedOutboundFilter.clear();
        FetchInspectorRelatedAsync();
        InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
        return true;
    }
    if (HasActiveFilterBar()) {
        host_.state->drill.Clear();
        host_.onClearExactTime();
        hoveredChip_ = -1;
        hoveredChipClose_ = false;
        RelayoutAndRepaintMaster(false, false);
        RequestDbRefresh();
        return true;
    }
    return false;
}

bool AnalyticsView::HandleReturnKey() {
    if (!visible_ || !editSearch_ || GetFocus() != editSearch_) return false;
    CommitSearchToFilterChip(true);
    return true;
}

bool AnalyticsView::HandleCopyKey() {
    if (!visible_ || !IsLogsMode()) return false;
    if (HasLogTextSelection()) {
        CopyLogSelectionToClipboard();
        return true;
    }
    if (selectedLogRow_ >= 0 && selectedLogRow_ < static_cast<int>(logEntries_.size())) {
        CopyLogRowToClipboard(selectedLogRow_);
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
        RECT tr = { rcDimBtns_[i].left + res.S(2), rcDimBtns_[i].top, rcDimBtns_[i].right - res.S(2), rcDimBtns_[i].bottom };
        DrawTextW(hdc, Localization::TW(kDimLocKeys[dimId]).c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    }

    bool logsMode = IsLogsMode();

    // 2. Tree / Flat 或 统一日志控制栏
    if (logsMode) {
        PaintLogsToolbar(hdc, g);
    } else {
        if (host_.state->analyticsDim == 0 && rcTreeBtn_.right > rcTreeBtn_.left) {
            auto drawMode = [&](const RECT& r, const std::wstring& txt, bool active, bool hov) {
                Gdiplus::Color bg = (!active && hov) ? ToGpColor(pal.bgHover) : Gdiplus::Color(0, 0, 0, 0);
                COLORREF bd = active ? acc.base : pal.borderStrong;
                DrawRoundRectAA(g, r, res.Sf(6.0f), bg, ToGpColor(bd), 1.0f);
                SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
                SetTextColor(hdc, active ? acc.base : pal.textBody);
                RECT tr = { r.left + res.S(2), r.top, r.right - res.S(2), r.bottom };
                DrawTextW(hdc, txt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            };
            drawMode(rcTreeBtn_, Localization::TW("Overview.Mode.Combined"), host_.state->analyticsTreeMode, hoveredMode_ == 0);
            drawMode(rcFlatBtn_, Localization::TW("Overview.Mode.Flat"), !host_.state->analyticsTreeMode, hoveredMode_ == 1);
        }

        // 3. Top N
        {
            static const wchar_t* kLimitLabels[4] = { L"Top 20 ▾", L"Top 50 ▾", L"Top 100 ▾", nullptr };
            int idx = std::clamp(host_.state->analyticsLimitIdx, 0, 3);
            std::wstring limTxt = idx < 3 ? kLimitLabels[idx] : (Localization::TW("Overview.Limit.All") + L" ▾");
            DrawRoundRectAA(g, rcLimitBtn_, res.Sf(6.0f),
                ToGpColor(hoveredLimit_ ? pal.bgHover : pal.bgSurface),
                ToGpColor(pal.borderStrong), 1.0f);
            SelectObject(hdc, res.fontSmall);
            SetTextColor(hdc, pal.textBody);
            RECT tr = { rcLimitBtn_.left + res.S(2), rcLimitBtn_.top, rcLimitBtn_.right - res.S(2), rcLimitBtn_.bottom };
            DrawTextW(hdc, limTxt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        }
    }

    // 4. 搜索框（含清除 × 与显式「搜索」按钮，点击后自动转化为「按此筛选」关键词标签）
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
    if (rcSearchSubmit_.right > rcSearchSubmit_.left) {
        bool hasQuery = !host_.state->analyticsSearch.empty();
        COLORREF sBg = hasQuery
            ? (hoveredSearchSubmit_ ? acc.hover : acc.base)
            : (hoveredSearchSubmit_ ? pal.bgHover : pal.bgSurfaceAlt);
        COLORREF sBd = hasQuery ? sBg : pal.borderSubtle;
        COLORREF sFg = hasQuery ? RGB(255, 255, 255) : pal.textSecondary;
        DrawRoundRectAA(g, rcSearchSubmit_, res.Sf(4.0f), ToGpColor(sBg), ToGpColor(sBd), hasQuery ? 0.0f : 1.0f);
        SelectObject(hdc, hasQuery ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, sFg);
        RECT sr = rcSearchSubmit_;
        DrawTextW(hdc, Localization::TW("Audit.SearchBtn").c_str(), -1, &sr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }

    // 5. 面包屑筛选条（统一空心描边胶囊，内部不填充近似底色；本体点击切换检视，右侧 × 移除对应条件）
    if (HasActiveFilterBar() && !chips_.empty()) {
        for (size_t i = 0; i < chips_.size(); ++i) {
            const auto& c = chips_[i];
            bool isClear = (c.field == "clearAll");
            bool isHov = (hoveredChip_ == static_cast<int>(i));
            if (isClear) {
                COLORREF bd = isHov ? pal.dangerBorder : pal.borderSubtle;
                COLORREF fg = isHov ? pal.dangerFg : pal.textSecondary;
                DrawRoundRectAA(g, c.rect, res.Sf(4.0f), Gdiplus::Color(0, 0, 0, 0), ToGpColor(bd), 1.0f);
                SelectObject(hdc, res.fontSmall);
                SetTextColor(hdc, fg);
                RECT tr = c.rect;
                DrawTextW(hdc, c.label.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                continue;
            }

            bool isInspected = IsChipInspected(c);
            bool hovBody = isHov && !hoveredChipClose_ && c.clickableBody;
            bool hovClose = isHov && hoveredChipClose_;

            COLORREF bd = (isInspected || hovBody) ? acc.base : pal.borderStrong;
            COLORREF fg = (isInspected || hovBody) ? acc.base : pal.textPrimary;
            DrawRoundRectAA(g, c.rect, res.Sf(4.0f), Gdiplus::Color(0, 0, 0, 0), ToGpColor(bd), 1.0f);

            SelectObject(hdc, isInspected ? res.fontSmallBold : res.fontSmall);
            SetTextColor(hdc, fg);
            RECT tr = { c.bodyRect.left + res.S(12), c.bodyRect.top, c.bodyRect.right - res.S(6), c.bodyRect.bottom };
            DrawTextW(hdc, c.label.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

            Gdiplus::Pen divPen(ToGpColor((isInspected || hovBody) ? acc.disabled : pal.borderSubtle), 1.0f);
            float dx = static_cast<float>(c.closeRect.left - res.S(1));
            g.DrawLine(&divPen, dx, static_cast<float>(c.rect.top + res.S(6)), dx, static_cast<float>(c.rect.bottom - res.S(6)));

            if (hovClose) {
                DrawRoundRectAA(g, c.closeRect, res.Sf(3.0f), Gdiplus::Color(0, 0, 0, 0), ToGpColor(pal.dangerBorder), 1.0f);
            }
            float xSz = res.Sf(8.5f);
            DrawVectorIcon(g, VectorIconId::Close,
                static_cast<float>(c.closeRect.left) + (static_cast<float>(c.closeRect.right - c.closeRect.left) - xSz) * 0.5f,
                static_cast<float>(c.closeRect.top) + (static_cast<float>(c.closeRect.bottom - c.closeRect.top) - xSz) * 0.5f,
                xSz, hovClose ? pal.dangerFg : ((isInspected || hovBody) ? acc.base : pal.textMuted), 1.5f);
        }
    }

    SelectObject(hdc, oldF);
    if (logsMode) {
        PaintLogsViewport(hdc, g);
        PaintLogsActionBar(hdc, g);
    } else {
        PaintActionBar(hdc, g);
        PaintRouteCard(hdc, g);
        PaintInspector(hdc, g);
    }
}

void AnalyticsView::PaintLogsToolbar(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();

    // 日志等级分段槽（全部 | DEBUG | INFO | WARNING | ERROR）
    if (rcLogLevelDock_.right > rcLogLevelDock_.left) {
        DrawRoundRectAA(g, rcLogLevelDock_, res.Sf(5.0f), ToGpColor(pal.bgDockTrack), ToGpColor(pal.borderSubtle), 1.0f);
        for (int i = 0; i < kLogLevelCount; ++i) {
            bool active = EqualsIgnoreCase(host_.state->analyticsLogLevel, kLogLevelValues[i]);
            bool hov = (hoveredLogLevel_ == i);
            if (active) {
                DrawRoundRectAA(g, rcLogLevelBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgSurface), ToGpColor(pal.borderSubtle), 1.0f);
            } else if (hov) {
                DrawRoundRectAA(g, rcLogLevelBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            }
            COLORREF activeCol = LogLevelSemanticColor(kLogLevelValues[i], pal, acc);
            SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
            SetTextColor(hdc, active ? activeCol : pal.textSecondary);
            RECT tr = rcLogLevelBtns_[i];
            DrawTextW(hdc, Localization::TW(kLogLevelLocKeys[i]).c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        }
    }

    // 暂停/继续按钮（暂停态采用空心强调描边，内部留空）
    if (rcLogPauseBtn_.right > rcLogPauseBtn_.left) {
        bool paused = host_.state->analyticsLogsPaused;
        bool hov = (hoveredLogBtn_ == 0);
        Gdiplus::Color bg = (!paused && hov) ? ToGpColor(pal.bgHover) : Gdiplus::Color(0, 0, 0, 0);
        COLORREF bd = paused ? acc.base : pal.borderStrong;
        COLORREF fg = paused ? acc.base : pal.textPrimary;
        DrawRoundRectAA(g, rcLogPauseBtn_, res.Sf(6.0f), bg, ToGpColor(bd), 1.0f);
        float isz = res.Sf(12.0f);
        float ix = static_cast<float>(rcLogPauseBtn_.left + res.S(9));
        float iy = static_cast<float>(rcLogPauseBtn_.top) + (static_cast<float>(rcLogPauseBtn_.bottom - rcLogPauseBtn_.top) - isz) * 0.5f;
        DrawVectorIcon(g, paused ? VectorIconId::Play : VectorIconId::Pause, ix, iy, isz, fg, 1.5f);
        SelectObject(hdc, paused ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, fg);
        RECT tr = { rcLogPauseBtn_.left + res.S(24), rcLogPauseBtn_.top, rcLogPauseBtn_.right - res.S(6), rcLogPauseBtn_.bottom };
        DrawTextW(hdc, Localization::TW(paused ? "Live.Resume" : "Live.Pause").c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }

    // 排序方向切换按钮（最新优先 / 最早优先）
    if (rcLogOrderBtn_.right > rcLogOrderBtn_.left) {
        bool hov = (hoveredLogBtn_ == 1);
        DrawRoundRectAA(g, rcLogOrderBtn_, res.Sf(6.0f),
            ToGpColor(hov ? pal.bgHover : pal.bgSurface),
            ToGpColor(pal.borderStrong), 1.0f);
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textBody);
        std::wstring lbl = (host_.state->analyticsLogsNewestFirst ? L"↓ " : L"↑ ")
            + Localization::TW(host_.state->analyticsLogsNewestFirst ? "Audit.Logs.OrderNewest" : "Audit.Logs.OrderOldest");
        RECT tr = { rcLogOrderBtn_.left + res.S(4), rcLogOrderBtn_.top, rcLogOrderBtn_.right - res.S(4), rcLogOrderBtn_.bottom };
        DrawTextW(hdc, lbl.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }

    // 清空后的「显示历史」恢复按钮
    if (rcLogRestoreBtn_.right > rcLogRestoreBtn_.left) {
        bool hov = (hoveredLogBtn_ == 2);
        DrawRoundRectAA(g, rcLogRestoreBtn_, res.Sf(6.0f),
            ToGpColor(hov ? pal.bgHover : pal.bgSurface),
            ToGpColor(pal.borderStrong), 1.0f);
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, acc.base);
        RECT tr = rcLogRestoreBtn_;
        DrawTextW(hdc, Localization::TW("Audit.Logs.Restore").c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }

    // 清除按钮（采用强调蓝主按钮样式）
    if (rcLogClearBtn_.right > rcLogClearBtn_.left) {
        bool hov = (hoveredLogBtn_ == 3);
        COLORREF bg = hov ? acc.hover : acc.base;
        DrawRoundRectAA(g, rcLogClearBtn_, res.Sf(6.0f), ToGpColor(bg), ToGpColor(bg), 0.0f);
        SelectObject(hdc, res.fontSmallBold);
        SetTextColor(hdc, RGB(255, 255, 255));
        RECT tr = rcLogClearBtn_;
        DrawTextW(hdc, Localization::TW("Audit.Logs.Clear").c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }
}

void AnalyticsView::PaintLogsViewport(HDC hdc, Gdiplus::Graphics& g) {
    rcLogsScrollTrack_ = {};
    rcLogsScrollThumb_ = {};
    if (rcLogsViewport_.right <= rcLogsViewport_.left || rcLogsViewport_.bottom <= rcLogsViewport_.top) return;

    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    SetBkMode(hdc, TRANSPARENT);

    // 视口顶部分隔线
    Gdiplus::Pen topSep(ToGpColor(pal.borderSubtle), 1.0f);
    g.DrawLine(&topSep,
        static_cast<float>(rcLogsViewport_.left),
        static_cast<float>(rcLogsViewport_.top) + 0.5f,
        static_cast<float>(rcLogsViewport_.right),
        static_cast<float>(rcLogsViewport_.top) + 0.5f);

    int vpH = std::max(0, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
    int vpW = std::max(0, static_cast<int>(rcLogsViewport_.right - rcLogsViewport_.left));
    if (vpW != logLayoutWidth_) {
        RebuildLogRowLayout();
        ClampLogsScroll();
    }

    HGDIOBJ oldF = SelectObject(hdc, res.fontRegular);

    if (logEntries_.empty()) {
        SelectObject(hdc, res.fontRegular);
        SetTextColor(hdc, pal.textMuted);
        RECT emp = rcLogsViewport_;
        DrawTextW(hdc, Localization::TW("Audit.Logs.Empty").c_str(), -1, &emp, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        SelectObject(hdc, oldF);
        return;
    }

    auto hlKws = ActiveHighlightKeywordsW();
    int padX = res.S(14);
    int scrollReserve = res.S(16);
    int contentR = rcLogsViewport_.right - padX - scrollReserve;

    int savedDc = SaveDC(hdc);
    IntersectClipRect(hdc, rcLogsViewport_.left, rcLogsViewport_.top + 1, rcLogsViewport_.right, rcLogsViewport_.bottom);
    Gdiplus::GraphicsState gState = g.Save();
    g.SetClip(Gdiplus::Rect(
        rcLogsViewport_.left,
        rcLogsViewport_.top + 1,
        vpW,
        std::max(0, vpH - 1)));

    // 利用前缀和二分定位首个可见行，确保上千条日志 O(visible) 恒定耗时绘制
    size_t firstIdx = 0;
    if (!logRowTops_.empty()) {
        auto it = std::upper_bound(logRowTops_.begin(), logRowTops_.end(), logsScrollY_);
        if (it != logRowTops_.begin()) firstIdx = static_cast<size_t>((it - logRowTops_.begin()) - 1);
    }

    // 预先规范化文本选区区间（支持跨行拖拽与双击选词）
    bool hasTextSel = HasLogTextSelection();
    LogTextPos selStart{}, selEnd{};
    if (hasTextSel) {
        selStart = (logSelAnchor_ < logSelCaret_) ? logSelAnchor_ : logSelCaret_;
        selEnd = (logSelAnchor_ < logSelCaret_) ? logSelCaret_ : logSelAnchor_;
    }

    auto findMatchRanges = [](const std::wstring& text, const std::vector<std::wstring>& kws) {
        std::vector<std::pair<size_t, size_t>> ranges;
        if (text.empty() || kws.empty()) return ranges;
        std::wstring lowText = text;
        for (auto& ch : lowText) ch = static_cast<wchar_t>(towlower(ch));
        for (const auto& kw : kws) {
            if (kw.empty()) continue;
            std::wstring lowKw = kw;
            for (auto& ch : lowKw) ch = static_cast<wchar_t>(towlower(ch));
            size_t pos = 0;
            while ((pos = lowText.find(lowKw, pos)) != std::wstring::npos) {
                ranges.push_back({ pos, pos + lowKw.size() });
                pos += lowKw.size();
            }
        }
        if (ranges.size() > 1) {
            std::sort(ranges.begin(), ranges.end());
            std::vector<std::pair<size_t, size_t>> merged;
            merged.reserve(ranges.size());
            for (const auto& r : ranges) {
                if (merged.empty() || r.first > merged.back().second) merged.push_back(r);
                else merged.back().second = std::max(merged.back().second, r.second);
            }
            ranges.swap(merged);
        }
        return ranges;
    };

    SelectObject(hdc, res.fontRegular);
    TEXTMETRICW bodyTm{};
    GetTextMetricsW(hdc, &bodyTm);
    int textOffsetY = std::max(0, (logLineH_ - static_cast<int>(bodyTm.tmHeight)) / 2);

    Gdiplus::Pen rowHair(ToGpColor(pal.hairline), 1.0f);
    for (size_t i = firstIdx; i < logEntries_.size() && i < logRowTops_.size(); ++i) {
        int rowTop = rcLogsViewport_.top + logRowTops_[i] - logsScrollY_;
        int rowH = logRowHeights_[i];
        int rowBot = rowTop + rowH;
        if (rowTop > rcLogsViewport_.bottom) break;
        if (rowBot < rcLogsViewport_.top) continue;

        const auto& e = logEntries_[i];
        bool isSel = (selectedLogRow_ == static_cast<int>(i));
        bool isHov = (hoveredLogRow_ == static_cast<int>(i));

        RECT rowRc = { rcLogsViewport_.left, rowTop, rcLogsViewport_.right - scrollReserve + res.S(2), rowBot };
        int rowX = static_cast<int>(rowRc.left);
        int rowY = static_cast<int>(rowRc.top);
        int rowW = static_cast<int>(rowRc.right - rowRc.left);
        int rowBoxH = static_cast<int>(rowRc.bottom - rowRc.top);
        COLORREF rowBg = pal.bgSurface;
        if (isSel) {
            rowBg = pal.bgRowSelected;
            Gdiplus::SolidBrush selBr(ToGpColor(rowBg));
            g.FillRectangle(&selBr, rowX, rowY, rowW, rowBoxH);
            Gdiplus::SolidBrush barBr(ToGpColor(acc.base));
            g.FillRectangle(&barBr, rowX, rowY + res.S(4), res.S(3), std::max(res.S(8), rowH - res.S(8)));
        } else if (isHov) {
            rowBg = pal.bgHover;
            Gdiplus::SolidBrush hovBr(ToGpColor(rowBg));
            g.FillRectangle(&hovBr, rowX, rowY, rowW, rowBoxH);
        } else if (i % 2 == 1) {
            rowBg = pal.bgRowAlt;
            Gdiplus::SolidBrush altBr(ToGpColor(rowBg));
            g.FillRectangle(&altBr, rowX, rowY, rowW, rowBoxH);
        }

        int innerL = rcLogsViewport_.left + padX;
        int metaTop = rowTop + logPadTop_;
        int metaBot = metaTop + logHeaderH_ - res.S(2);

        // 第 1 行：时间戳 + 彩色日志等级（不绘制右侧冗余分类胶囊，语义由正文直接呈现）
        std::wstring tsTxt = FormatEventTimeShortW(e.timestampEpoch, false);
        SelectObject(hdc, res.fontMono ? res.fontMono : res.fontSmall);
        SIZE tsz{};
        GetTextExtentPoint32W(hdc, tsTxt.c_str(), static_cast<int>(tsTxt.size()), &tsz);
        RECT tsRc = { innerL, metaTop, innerL + tsz.cx + res.S(4), metaBot };
        DrawHighlightedTextMultiW(hdc, tsTxt, hlKws, tsRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX, pal.textMuted, res.dpi, isSel);

        std::wstring lvlTxt = Utf8ToWide(e.level.empty() ? "INFO" : e.level);
        COLORREF lvlCol = LogLevelSemanticColor(e.level, pal, acc);
        SelectObject(hdc, res.fontSmallBold);
        SIZE lsz{};
        GetTextExtentPoint32W(hdc, lvlTxt.c_str(), static_cast<int>(lvlTxt.size()), &lsz);
        RECT lvlRc = { tsRc.right + res.S(8), metaTop, tsRc.right + res.S(8) + lsz.cx + res.S(6), metaBot };
        DrawHighlightedTextMultiW(hdc, lvlTxt, hlKws, lvlRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX, lvlCol, res.dpi, isSel);

        // 第 2+ 行：完整流量轨迹文本（支持自动折行、多关键词默认蓝色高亮与精确字符级文本选择）
        SelectObject(hdc, res.fontRegular);
        COLORREF bodyCol = (e.eventKind == "DIAL_ERROR" || e.eventKind == "RELAY_ERROR" || EqualsIgnoreCase(e.level, "ERROR"))
            ? pal.textPrimary
            : (EqualsIgnoreCase(e.level, "DEBUG") ? pal.textSecondary : pal.textPrimary);
        const std::wstring& fullText = (i < logRowTextsW_.size()) ? logRowTextsW_[i] : Utf8ToWide(e.payload);
        auto kwRanges = findMatchRanges(fullText, hlKws);
        COLORREF hlBgCol = BlendRgbLocal(rowBg, acc.base, pal.isDark ? 0.34 : 0.22);

        bool rowHasSel = hasTextSel && (static_cast<int>(i) >= selStart.row && static_cast<int>(i) <= selEnd.row);
        size_t rowSelA = 0, rowSelB = 0;
        if (rowHasSel) {
            rowSelA = (static_cast<int>(i) == selStart.row) ? std::min(selStart.offset, fullText.size()) : 0;
            rowSelB = (static_cast<int>(i) == selEnd.row) ? std::min(selEnd.offset, fullText.size()) : fullText.size();
            if (rowSelB <= rowSelA) rowHasSel = false;
        }

        int bodyTop = rowTop + logPadTop_ + logHeaderH_;
        const auto& lines = (i < logRowLines_.size()) ? logRowLines_[i] : std::vector<LogWrappedLine>{ { 0, fullText.size() } };
        for (size_t li = 0; li < lines.size(); ++li) {
            const auto& span = lines[li];
            int ly = bodyTop + static_cast<int>(li) * logLineH_;
            int textY = ly + textOffsetY;
            if (ly > rcLogsViewport_.bottom) break;
            if (ly + logLineH_ < rcLogsViewport_.top) continue;

            size_t lineLen = (span.end > span.start) ? (span.end - span.start) : 0;
            const wchar_t* linePtr = fullText.c_str() + span.start;

            auto measureSubX = [&](size_t relChars) -> int {
                if (relChars == 0) return 0;
                SIZE s{};
                GetTextExtentPoint32W(hdc, linePtr, static_cast<int>(relChars), &s);
                return static_cast<int>(s.cx);
            };

            // 1. 搜索关键词浅蓝底纹
            if (!kwRanges.empty() && lineLen > 0) {
                for (const auto& mr : kwRanges) {
                    size_t ka = std::max(mr.first, span.start);
                    size_t kb = std::min(mr.second, span.end);
                    if (ka >= kb) continue;
                    int kx1 = innerL + measureSubX(ka - span.start);
                    int kx2 = innerL + measureSubX(kb - span.start);
                    RECT kwRc = { kx1 - 1, ly + 1, std::min<int>(contentR, kx2 + 1), ly + logLineH_ - 1 };
                    if (kwRc.right > kwRc.left) {
                        DrawRoundRectAA(g, kwRc, res.Sf(2.5f), ToGpColor(hlBgCol), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    }
                }
            }

            // 2. 常规正文绘制
            if (lineLen > 0) {
                SetTextColor(hdc, bodyCol);
                ExtTextOutW(hdc, innerL, textY, 0, nullptr, linePtr, static_cast<UINT>(lineLen), nullptr);
            }

            // 3. 搜索关键词蓝色文字叠加（同起点裁剪，零字距偏移）
            if (!kwRanges.empty() && lineLen > 0) {
                for (const auto& mr : kwRanges) {
                    size_t ka = std::max(mr.first, span.start);
                    size_t kb = std::min(mr.second, span.end);
                    if (ka >= kb) continue;
                    int kx1 = innerL + measureSubX(ka - span.start);
                    int kx2 = innerL + measureSubX(kb - span.start);
                    if (kx2 > kx1) {
                        int kDc = SaveDC(hdc);
                        IntersectClipRect(hdc, kx1, ly, std::min<int>(contentR, kx2), ly + logLineH_);
                        SetTextColor(hdc, acc.base);
                        ExtTextOutW(hdc, innerL, textY, 0, nullptr, linePtr, static_cast<UINT>(lineLen), nullptr);
                        RestoreDC(hdc, kDc);
                    }
                }
            }

            // 4. 用户文本选区（实心强调蓝底 + 白色前景，清晰区分于关键词匹配高亮）
            if (rowHasSel && lineLen > 0) {
                size_t sa = std::max(rowSelA, span.start);
                size_t sb = std::min(rowSelB, span.end);
                if (sa < sb) {
                    int sx1 = innerL + measureSubX(sa - span.start);
                    int sx2 = innerL + measureSubX(sb - span.start);
                    if (li + 1 == lines.size() && selEnd.row > static_cast<int>(i)) {
                        sx2 = std::min<int>(contentR, sx2 + res.S(5));
                    }
                    sx2 = std::min<int>(contentR, sx2);
                    if (sx2 > sx1) {
                        Gdiplus::SolidBrush selFill(ToGpColor(acc.base));
                        g.FillRectangle(&selFill, sx1, ly, sx2 - sx1, logLineH_);
                        int sDc = SaveDC(hdc);
                        IntersectClipRect(hdc, sx1, ly, sx2, ly + logLineH_);
                        SetTextColor(hdc, RGB(255, 255, 255));
                        ExtTextOutW(hdc, innerL, textY, 0, nullptr, linePtr, static_cast<UINT>(lineLen), nullptr);
                        RestoreDC(hdc, sDc);
                    }
                }
            }
        }

        // 底部分隔细线
        g.DrawLine(&rowHair,
            static_cast<float>(innerL),
            static_cast<float>(rowBot) - 0.5f,
            static_cast<float>(contentR),
            static_cast<float>(rowBot) - 0.5f);
    }

    g.Restore(gState);
    RestoreDC(hdc, savedDc);

    // 现代细长滚动条（支持点击轨道翻页与鼠标拖拽）
    if (logsContentH_ > vpH && vpH > res.S(24)) {
        int sbW = res.S(6);
        int sbX = rcLogsViewport_.right - res.S(9);
        int sbTop = rcLogsViewport_.top + res.S(6);
        int sbH = vpH - res.S(12);
        rcLogsScrollTrack_ = { sbX - res.S(2), sbTop, sbX + sbW + res.S(2), sbTop + sbH };
        int thumbH = std::max(res.S(28), static_cast<int>(std::round(static_cast<double>(sbH) * vpH / static_cast<double>(logsContentH_))));
        int maxScroll = std::max(1, logsContentH_ - vpH);
        int thumbY = sbTop + static_cast<int>(std::round(static_cast<double>(sbH - thumbH) * logsScrollY_ / static_cast<double>(maxScroll)));
        rcLogsScrollThumb_ = { sbX, thumbY, sbX + sbW, thumbY + thumbH };
        COLORREF thumbCol = draggingLogThumb_ ? acc.base : pal.borderStrong;
        DrawRoundRectAA(g, rcLogsScrollThumb_, res.Sf(3.0f), ToGpColor(thumbCol), Gdiplus::Color(0, 0, 0, 0), 0.0f);
    }

    SelectObject(hdc, oldF);
}

void AnalyticsView::PaintLogsActionBar(HDC hdc, Gdiplus::Graphics& g) {
    if (rcActionBar_.right <= rcActionBar_.left || rcActionBar_.bottom <= rcActionBar_.top) return;
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    SetBkMode(hdc, TRANSPARENT);

    {
        float x = static_cast<float>(rcActionBar_.left);
        float y = static_cast<float>(rcActionBar_.top);
        float w = static_cast<float>(rcActionBar_.right - rcActionBar_.left);
        float h = static_cast<float>(rcActionBar_.bottom - rcActionBar_.top);
        float r = std::min(res.Sf(5.0f), std::min(w, h) * 0.45f);
        Gdiplus::GraphicsPath p;
        p.AddLine(x, y, x + w, y);
        p.AddLine(x + w, y, x + w, y + h - r);
        p.AddArc(x + w - r * 2.0f, y + h - r * 2.0f, r * 2.0f, r * 2.0f, 0.0f, 90.0f);
        p.AddArc(x, y + h - r * 2.0f, r * 2.0f, r * 2.0f, 90.0f, 90.0f);
        p.CloseFigure();
        Gdiplus::SolidBrush fillBr(ToGpColor(pal.bgSurfaceAlt));
        g.FillPath(&fillBr, &p);

        Gdiplus::Pen topPen(ToGpColor(pal.borderSubtle), 1.0f);
        g.DrawLine(&topPen, x, y + 0.5f, x + w, y + 0.5f);
    }

    int pad = res.S(14);
    int leftX = rcActionBar_.left + pad;
    int maxTextR = rcRowActions_[0].left - res.S(14);
    HGDIOBJ oldF = SelectObject(hdc, res.fontSmall);

    if (maxTextR > leftX + res.S(40)) {
        std::wstring summary = Localization::F1W("Audit.Logs.CountSummary", std::to_wstring(logEntries_.size()));
        bool lockedHeld = false;
        if (host_.state->analyticsLogsPaused) {
            summary += L" · " + Localization::TW("Audit.Logs.StreamPaused");
        } else if (IsLogsAutoUpdateHeld()) {
            lockedHeld = true;
            bool newestFirst = host_.state->analyticsLogsNewestFirst;
            const char* lockKey = logsHasPendingUpdates_
                ? (newestFirst ? "Audit.Logs.ViewLockedNew" : "Audit.Logs.ViewLockedNewBottom")
                : (newestFirst ? "Audit.Logs.ViewLocked" : "Audit.Logs.ViewLockedBottom");
            summary += L" · " + Localization::TW(lockKey);
        } else {
            LiveSummary ls = host_.coordinator->GetLiveSummary("ALL");
            if (ls.proxyHealth.logsStreamConnected) {
                summary += L" · " + Localization::TW("Audit.Logs.StreamLive");
            } else {
                summary += L" · " + Localization::TW("Audit.Logs.StreamHistory");
            }
        }
        SetTextColor(hdc, (lockedHeld && logsHasPendingUpdates_) ? ThemeManager::Accent().base : pal.textSecondary);
        RECT trc = { leftX, rcActionBar_.top, maxTextR, rcActionBar_.bottom };
        DrawTextW(hdc, summary.c_str(), -1, &trc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    }

    const char* btnKeys[3] = {
        HasLogTextSelection() ? "Audit.Logs.CopySelected" : "Audit.Logs.CopyLine",
        "Inspector.BtnRule",
        "Inspector.BtnWatch"
    };
    SelectObject(hdc, res.fontSmall);
    for (int i = 0; i < 3; ++i) {
        const RECT& br = rcRowActions_[i];
        bool enabled = IsRowActionEnabled(i);
        bool hov = enabled && (hoveredRowAction_ == i);
        COLORREF bg = !enabled ? pal.bgMuted : (hov ? pal.bgHover : pal.bgSurface);
        COLORREF bd = !enabled ? pal.borderSubtle : (hov ? pal.borderStrong : pal.borderSubtle);
        COLORREF fg = !enabled ? pal.textMuted : pal.textPrimary;
        DrawRoundRectAA(g, br, res.Sf(5.0f), ToGpColor(bg), ToGpColor(bd), 1.0f);
        SetTextColor(hdc, fg);
        RECT tr = { br.left + res.S(8), br.top, br.right - res.S(8), br.bottom };
        DrawTextW(hdc, Localization::TW(btnKeys[i]).c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    }
    SelectObject(hdc, oldF);
}

bool AnalyticsView::IsRowActionEnabled(int actionIdx) const {
    if (IsLogsMode()) {
        if (actionIdx == 0) {
            return HasLogTextSelection() || (selectedLogRow_ >= 0 && selectedLogRow_ < static_cast<int>(logEntries_.size()));
        }
        if (selectedLogRow_ < 0 || selectedLogRow_ >= static_cast<int>(logEntries_.size())) return false;
        RowActionTarget t = BuildLogRowTarget(selectedLogRow_);
        switch (actionIdx) {
            case 1: {
                RuleCandidateContext rctx;
                rctx.process = t.process;
                rctx.host = t.host;
                rctx.destIp = t.destIp;
                rctx.destPort = t.destPort;
                rctx.sourceIp = t.sourceIp;
                return !t.preferredDimension.empty() && ProxyRuleGenerator::CanBuildRule(rctx, t.preferredDimension);
            }
            case 2:
                return ProxyRuleGenerator::IsUsableValue(t.process)
                    || ProxyRuleGenerator::IsUsableValue(t.host)
                    || ProxyRuleGenerator::IsUsableValue(t.destIp)
                    || t.destPort > 0;
            default:
                return false;
        }
    }
    if (!leftSel_.valid || leftSel_.rowIdx < 0) return false;
    switch (actionIdx) {
        case 0: // 按此筛选
            return true;
        case 1: { // 生成规则：严格按当前左侧选中实体的维度与可用值校验，节点与规则名不可生成分流规则
            RuleCandidateContext rctx;
            rctx.process = leftSel_.target.process;
            rctx.host = leftSel_.target.host;
            rctx.destIp = leftSel_.target.destIp;
            rctx.destPort = leftSel_.target.destPort;
            rctx.sourceIp = leftSel_.target.sourceIp;
            rctx.inboundPort = leftSel_.target.inboundPort;
            return ProxyRuleGenerator::CanBuildRule(rctx, leftSel_.target.preferredDimension);
        }
        case 2: // 监控
            if (leftSel_.target.preferredDimension == "rule") return false;
            return ProxyRuleGenerator::IsUsableValue(leftSel_.target.process)
                || ProxyRuleGenerator::IsUsableValue(leftSel_.target.host)
                || ProxyRuleGenerator::IsUsableValue(leftSel_.target.destIp)
                || leftSel_.target.destPort > 0
                || ProxyRuleGenerator::IsUsableValue(leftSel_.target.outbound);
        case 3: // 目录：仅本地真实可执行进程及进程树子项可用
            return !leftSel_.target.process.empty()
                && ProxyRuleGenerator::IsUsableValue(leftSel_.target.process)
                && !LanDeviceService::IsRemoteProcessTag(leftSel_.target.process);
        default:
            return false;
    }
}

void AnalyticsView::PaintActionBar(HDC hdc, Gdiplus::Graphics& g) {
    if (rcActionBar_.right <= rcActionBar_.left || rcActionBar_.bottom <= rcActionBar_.top) return;
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    SetBkMode(hdc, TRANSPARENT);

    // 底部圆角过渡底纹与顶部分隔线，将动作栏视觉归属牢牢绑定在左半区卡片内
    {
        float x = static_cast<float>(rcActionBar_.left);
        float y = static_cast<float>(rcActionBar_.top);
        float w = static_cast<float>(rcActionBar_.right - rcActionBar_.left);
        float h = static_cast<float>(rcActionBar_.bottom - rcActionBar_.top);
        float r = std::min(res.Sf(5.0f), std::min(w, h) * 0.45f);
        Gdiplus::GraphicsPath p;
        p.AddLine(x, y, x + w, y);
        p.AddLine(x + w, y, x + w, y + h - r);
        p.AddArc(x + w - r * 2.0f, y + h - r * 2.0f, r * 2.0f, r * 2.0f, 0.0f, 90.0f);
        p.AddArc(x, y + h - r * 2.0f, r * 2.0f, r * 2.0f, 90.0f, 90.0f);
        p.CloseFigure();
        Gdiplus::SolidBrush fillBr(ToGpColor(pal.bgSurfaceAlt));
        g.FillPath(&fillBr, &p);

        Gdiplus::Pen topPen(ToGpColor(pal.borderSubtle), 1.0f);
        g.DrawLine(&topPen, x, y + 0.5f, x + w, y + 0.5f);
    }

    int pad = res.S(14);
    int leftX = rcActionBar_.left + pad;
    int maxTextR = rcRowActions_[0].left - res.S(14);
    HGDIOBJ oldF = SelectObject(hdc, res.fontSmall);

    if (maxTextR > leftX + res.S(40)) {
        if (leftSel_.valid && leftSel_.rowIdx >= 0) {
            if (!leftSel_.iconProcess.empty()) {
                HICON ico = host_.iconService->LookupOrQueue(leftSel_.iconProcess);
                int isz = res.S(16);
                int iy = rcActionBar_.top + (rcActionBar_.bottom - rcActionBar_.top - isz) / 2;
                if (ico) {
                    DrawIconEx(hdc, leftX, iy, ico, isz, isz, 0, nullptr, DI_NORMAL);
                } else {
                    DrawVectorIcon(g, VectorIconId::AppDefault, static_cast<float>(leftX), static_cast<float>(iy), static_cast<float>(isz), pal.textSecondary, 1.4f);
                }
                leftX += isz + res.S(8);
            }

            std::wstring prefix = Localization::F1W("Audit.SelectedPrefix", leftSel_.dimLabel);
            SIZE psz{};
            GetTextExtentPoint32W(hdc, prefix.c_str(), static_cast<int>(prefix.size()), &psz);
            if (leftX + psz.cx + res.S(36) < maxTextR) {
                SetTextColor(hdc, pal.textSecondary);
                RECT prc = { leftX, rcActionBar_.top, leftX + psz.cx + res.S(2), rcActionBar_.bottom };
                DrawTextW(hdc, prefix.c_str(), -1, &prc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                leftX += psz.cx + res.S(2);
            }

            SelectObject(hdc, res.fontMedium);
            SetTextColor(hdc, pal.textPrimary);
            RECT trc = { leftX, rcActionBar_.top, maxTextR, rcActionBar_.bottom };
            DrawTextW(hdc, leftSel_.title.c_str(), -1, &trc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        } else {
            SetTextColor(hdc, pal.textMuted);
            RECT erc = { leftX, rcActionBar_.top, maxTextR, rcActionBar_.bottom };
            DrawTextW(hdc, Localization::TW("Audit.NoSelection").c_str(), -1, &erc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        }
    }

    // 4 个主操作按钮：按此筛选 / 生成规则 / 监控 / 目录
    const char* btnKeys[4] = { "Inspector.BtnDrill", "Inspector.BtnRule", "Inspector.BtnWatch", "Inspector.BtnFolder" };
    SelectObject(hdc, res.fontSmall);
    for (int i = 0; i < 4; ++i) {
        const RECT& br = rcRowActions_[i];
        bool enabled = IsRowActionEnabled(i);
        bool hov = enabled && (hoveredRowAction_ == i);
        COLORREF bg = !enabled ? pal.bgMuted : (hov ? pal.bgHover : pal.bgSurface);
        COLORREF bd = !enabled ? pal.borderSubtle : (hov ? pal.borderStrong : pal.borderSubtle);
        COLORREF fg = !enabled ? pal.textMuted : pal.textPrimary;
        DrawRoundRectAA(g, br, res.Sf(5.0f), ToGpColor(bg), ToGpColor(bd), 1.0f);

        std::wstring lbl = Localization::TW(btnKeys[i]);
        SetTextColor(hdc, fg);
        RECT tr = { br.left + res.S(8), br.top, br.right - res.S(8), br.bottom };
        DrawTextW(hdc, lbl.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    }

    SelectObject(hdc, oldF);
}

void AnalyticsView::PaintRouteCard(HDC hdc, Gdiplus::Graphics& g) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    DrawElevatedCard(g, rcRouteCard_, res.Sf(6.0f));
    SetBkMode(hdc, TRANSPARENT);

    int pad = res.S(14);
    int hdrH = res.S(48);
    int maxHdrR = rcTabOutbound_.left - res.S(10);
    HGDIOBJ oldF = SelectObject(hdc, res.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring baseTitle = Localization::TW("Overview.RouteDist");
    SIZE bsz{};
    GetTextExtentPoint32W(hdc, baseTitle.c_str(), static_cast<int>(baseTitle.size()), &bsz);
    int titleEnd = std::min<int>(maxHdrR, rcRouteCard_.left + pad + bsz.cx + res.S(4));
    RECT rr = { rcRouteCard_.left + pad, rcRouteCard_.top, titleEnd, rcRouteCard_.top + hdrH };
    DrawTextW(hdc, baseTitle.c_str(), -1, &rr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);

    if (inspector_.valid && titleEnd + res.S(32) < maxHdrR) {
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textMuted);
        std::wstring scopeTag = L"· " + inspector_.title;
        RECT sr = { titleEnd + res.S(4), rcRouteCard_.top, maxHdrR, rcRouteCard_.top + hdrH };
        DrawTextW(hdc, scopeTag.c_str(), -1, &sr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    }

    RECT trackRc = { rcTabOutbound_.left - res.S(3), rcTabOutbound_.top - res.S(3), rcTabHost_.right + res.S(3), rcTabHost_.bottom + res.S(3) };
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

    int pad = res.S(16);
    int x = rcInspectorCard_.left + pad;
    int r = rcInspectorCard_.right - pad;
    int y = rcInspectorCard_.top + res.S(12);

    HGDIOBJ oldF = SelectObject(hdc, res.fontSmall);
    SetTextColor(hdc, pal.textMuted);
    RECT tagRc = { x, y, r, y + res.S(22) };
    DrawTextW(hdc, Localization::TW("Inspector.Title").c_str(), -1, &tagRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    y += res.S(26);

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

    auto hlKws = ActiveHighlightKeywordsW();

    // =========================================================================
    // 顶部固定摘要区：标题、副标题/设备档案、总流量与代理/直连/上下行结构
    // =========================================================================
    int titleX = x;
    int titleH = res.S(28);
    if (!inspector_.iconProcess.empty()) {
        HICON ico = host_.iconService->LookupOrQueue(inspector_.iconProcess);
        int isz = res.S(20);
        int iy = y + (titleH - isz) / 2;
        if (ico) {
            DrawIconEx(hdc, x, iy, ico, isz, isz, 0, nullptr, DI_NORMAL);
        } else {
            DrawVectorIcon(g, VectorIconId::AppDefault, static_cast<float>(x), static_cast<float>(iy), static_cast<float>(isz), pal.textSecondary, 1.4f);
        }
        titleX += isz + res.S(8);
    }
    SelectObject(hdc, res.fontSection);
    RECT titleRc = { titleX, y, r, y + titleH };
    DrawHighlightedTextMultiW(hdc, inspector_.title, hlKws, titleRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, pal.textPrimary, res.dpi, false);
    y += titleH + res.S(4);

    if (!inspector_.subtitle.empty()) {
        SelectObject(hdc, res.fontSmall);
        RECT subRc = { x, y, r, y + res.S(21) };
        DrawHighlightedTextMultiW(hdc, inspector_.subtitle, hlKws, subRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS | DT_NOPREFIX, pal.textMuted, res.dpi, false);
        y += res.S(24);
    }
    if (!inspector_.deviceProfileLine.empty()) {
        SelectObject(hdc, res.fontSmall);
        RECT devRc = { x, y, r, y + res.S(21) };
        DrawHighlightedTextMultiW(hdc, inspector_.deviceProfileLine, hlKws, devRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, pal.warnFg, res.dpi, false);
        y += res.S(24);
    }
    y += res.S(6);

    Gdiplus::Pen sepPen(ToGpColor(pal.hairline), 1.0f);
    g.DrawLine(&sepPen, static_cast<float>(x), static_cast<float>(y), static_cast<float>(r), static_cast<float>(y));
    y += res.S(10);

    // 总流量与占比
    SelectObject(hdc, res.fontKpiSm);
    SetTextColor(hdc, pal.textPrimary);
    RECT totRc = { x, y, r - res.S(76), y + res.S(32) };
    DrawTextW(hdc, FormatBytesW(inspector_.totalBytes).c_str(), -1, &totRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    SelectObject(hdc, res.fontMedium);
    SetTextColor(hdc, pal.textSecondary);
    RECT shRc = { r - res.S(76), y, r, y + res.S(32) };
    DrawTextW(hdc, FormatSharePercentW(inspector_.sharePercent).c_str(), -1, &shRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    y += res.S(36);

    // 直连 / 代理 / 系统 / 拦截 融合比例条
    int barW = r - x;
    int barH = res.S(7);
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
    y += barH + res.S(8);

    SelectObject(hdc, res.fontSmallBold);
    SetTextColor(hdc, pal.textPrimary);
    RECT dr = { x, y, x + barW / 2, y + res.S(21) };
    DrawTextW(hdc, (L"↓ " + FormatBytesW(inspector_.downloadBytes)).c_str(), -1, &dr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    SelectObject(hdc, res.fontSmall);
    SetTextColor(hdc, pal.textSecondary);
    RECT ur = { x + barW / 2, y, r, y + res.S(21) };
    DrawTextW(hdc, (L"↑ " + FormatBytesW(inspector_.uploadBytes)).c_str(), -1, &ur, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
    y += res.S(25);

    if (inspector_.connCount > 0 || inspector_.failCount > 0) {
        SelectObject(hdc, inspector_.failCount > 0 ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, inspector_.failCount > 0 ? pal.dangerFg : pal.textSecondary);
        std::wstring cmText = inspector_.failCount > 0
            ? Localization::F2W("Inspector.ConnMetrics", std::to_wstring(std::max(inspector_.connCount, inspector_.failCount)), std::to_wstring(inspector_.failCount))
            : Localization::F1W("Inspector.ConnMetricsOnly", std::to_wstring(inspector_.connCount));
        RECT cmRc = { x, y, r, y + res.S(21) };
        DrawTextW(hdc, cmText.c_str(), -1, &cmRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        y += res.S(25);
    } else {
        y += res.S(2);
    }

    // 摘要下方全部空间归属可滚动取证细分视口（操作按钮已迁移至左半区底部）
    g.DrawLine(&sepPen, static_cast<float>(x), static_cast<float>(y), static_cast<float>(r), static_cast<float>(y));
    y += res.S(6);

    int scrollBottom = rcInspectorCard_.bottom - res.S(10);
    rcInspScrollArea_ = { rcInspectorCard_.left + res.S(2), y, rcInspectorCard_.right - res.S(2), std::max(y, scrollBottom) };
    int vpH = std::max(0, static_cast<int>(rcInspScrollArea_.bottom - rcInspScrollArea_.top));

    // =========================================================================
    // 中间可滚动主体区：异常与拦截记录 + 接入端口 + 完整出站分布 + 主要目标
    // =========================================================================
    if (vpH > res.S(24)) {
        int contentR = r - res.S(6); // 为右侧 4px 细滚动条预留间距
        int cardPadX = res.S(10);

        auto eventCardHeight = [&](const ConnectionEventRow& ev) {
            bool isErr = (ev.eventKind == "DIAL_ERROR" || ev.eventKind == "RELAY_ERROR");
            return isErr ? res.S(98) : res.S(78);
        };

        // 先计算总内容高度以准确约束 inspScrollY_
        int calcH = res.S(6);
        if (!inspector_.recentEvents.empty()) {
            calcH += res.S(28) + res.S(16);
            for (const auto& ev : inspector_.recentEvents) {
                calcH += eventCardHeight(ev) + res.S(6);
            }
        }
        bool showInbounds = false;
        for (const auto& ir : inspector_.inboundRows) {
            if (ir.name != "<direct/legacy>") { showInbounds = true; break; }
        }
        if (showInbounds) {
            calcH += res.S(26) + static_cast<int>(inspector_.inboundRows.size()) * res.S(26) + res.S(16);
        }
        if (!inspector_.outboundRows.empty()) {
            calcH += res.S(30) + static_cast<int>(inspector_.outboundRows.size()) * res.S(64) + res.S(16);
        }
        if (!inspector_.relatedRows.empty()) {
            calcH += res.S(28) + static_cast<int>(inspector_.relatedRows.size()) * res.S(76) + res.S(8);
        }
        inspContentH_ = calcH;
        ClampInspectorScroll();

        // 预计算右侧细分条目内联「按此筛选」胶囊宽度（纯文字居中）
        std::wstring filterLbl = Localization::TW("Inspector.BtnDrill");
        SelectObject(hdc, res.fontBadge);
        SIZE flSz{};
        GetTextExtentPoint32W(hdc, filterLbl.c_str(), static_cast<int>(filterLbl.size()), &flSz);
        int inlineBtnW = std::max<int>(res.S(68), static_cast<int>(flSz.cx) + res.S(18));
        int inlineBtnH = res.S(24);

        auto drawInlineFilterBtn = [&](const RECT& brc, bool btnHov) {
            Gdiplus::Color bg = btnHov ? ToGpColor(acc.base) : Gdiplus::Color(0, 0, 0, 0);
            COLORREF bd = acc.base;
            COLORREF fg = btnHov ? RGB(255, 255, 255) : acc.base;
            DrawRoundRectAA(g, brc, res.Sf(4.0f), bg, ToGpColor(bd), 1.0f);
            SelectObject(hdc, res.fontBadge);
            SetTextColor(hdc, fg);
            RECT tr = { brc.left + res.S(4), brc.top, brc.right - res.S(4), brc.bottom };
            DrawTextW(hdc, filterLbl.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        };

        int savedDc = SaveDC(hdc);
        IntersectClipRect(hdc, rcInspScrollArea_.left, rcInspScrollArea_.top, rcInspScrollArea_.right, rcInspScrollArea_.bottom);
        Gdiplus::GraphicsState gState = g.Save();
        g.SetClip(Gdiplus::Rect(
            rcInspScrollArea_.left,
            rcInspScrollArea_.top,
            rcInspScrollArea_.right - rcInspScrollArea_.left,
            rcInspScrollArea_.bottom - rcInspScrollArea_.top));

        int cy = rcInspScrollArea_.top + res.S(6) - inspScrollY_;

        // --- 模块 0：连接时间线（精确到秒的正常连接、亚秒短连、拦截与失败记录；旧数据自动回退小时时段） ---
        if (!inspector_.recentEvents.empty()) {
            SelectObject(hdc, res.fontSmallBold);
            SetTextColor(hdc, EqualsIgnoreCase(host_.state->scope, "ERROR") ? pal.dangerFg : pal.textSecondary);
            std::wstring evHdr = Localization::TW("Inspector.ConnectionTimeline") + L" (" + std::to_wstring(inspector_.recentEvents.size()) + L")";
            RECT eh = { x, cy, contentR, cy + res.S(20) };
            DrawTextW(hdc, evHdr.c_str(), -1, &eh, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            cy += res.S(26);

            for (const auto& ev : inspector_.recentEvents) {
                bool isErr = (ev.eventKind == "DIAL_ERROR" || ev.eventKind == "RELAY_ERROR");
                bool isRej = (ev.eventKind == "REJECT");
                bool isHist = (ev.eventKind == "HOURLY_HIST");
                int cardH = eventCardHeight(ev);
                RECT cardRc = { x, cy, contentR, cy + cardH };
                if (cardRc.bottom >= rcInspScrollArea_.top && cardRc.top <= rcInspScrollArea_.bottom) {
                    COLORREF cardBg = pal.bgSurfaceAlt;
                    COLORREF cardBd = isErr ? pal.dangerBorder : pal.hairline;
                    DrawRoundRectAA(g, cardRc, res.Sf(5.0f), ToGpColor(cardBg), ToGpColor(cardBd), 1.0f);

                    int innerL = cardRc.left + cardPadX;
                    int innerR = cardRc.right - cardPadX;

                    // 第 1 行：精确时间戳（左）+ 空心状态徽标（中）+ 协议标签（右）
                    std::wstring tsTxt = FormatEventTimeShortW(ev.timestampEpoch, isHist);
                    SelectObject(hdc, res.fontMono ? res.fontMono : res.fontSmall);
                    SIZE tsz{};
                    GetTextExtentPoint32W(hdc, tsTxt.c_str(), static_cast<int>(tsTxt.size()), &tsz);
                    int tsW = static_cast<int>(tsz.cx) + res.S(4);
                    SetTextColor(hdc, pal.textPrimary);
                    RECT tsRc = { innerL, cy + res.S(6), innerL + tsW, cy + res.S(26) };
                    DrawTextW(hdc, tsTxt.c_str(), -1, &tsRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

                    std::wstring kindTxt;
                    COLORREF badgeBd = pal.seriesProxy;
                    COLORREF badgeFg = pal.seriesProxy;
                    if (ev.eventKind == "DIAL_ERROR") {
                        kindTxt = Localization::TW("Event.Kind.DialError");
                        badgeBd = pal.dangerBorder;
                        badgeFg = pal.dangerFg;
                    } else if (ev.eventKind == "RELAY_ERROR") {
                        kindTxt = Localization::TW("Event.Kind.RelayError");
                        badgeBd = pal.dangerBorder;
                        badgeFg = pal.dangerFg;
                    } else if (isRej) {
                        kindTxt = Localization::TW("Event.Kind.Reject");
                        badgeBd = pal.dangerBorder;
                        badgeFg = pal.seriesReject;
                    } else if (isHist) {
                        kindTxt = Localization::TW("Event.Kind.HourlyHist");
                        badgeBd = pal.borderStrong;
                        badgeFg = pal.textSecondary;
                    } else {
                        if (EqualsIgnoreCase(ev.trafficType, "DIRECT")) {
                            kindTxt = Localization::TW("Toolbar.Scope.Direct");
                            badgeBd = pal.seriesDirect;
                            badgeFg = pal.seriesDirect;
                        } else if (EqualsIgnoreCase(ev.trafficType, "SYSTEM")) {
                            kindTxt = Localization::TW("Toolbar.Scope.System");
                            badgeBd = pal.seriesSystem;
                            badgeFg = pal.seriesSystem;
                        } else if (EqualsIgnoreCase(ev.trafficType, "REJECT")) {
                            kindTxt = Localization::TW("Toolbar.Scope.Reject");
                            badgeBd = pal.dangerBorder;
                            badgeFg = pal.seriesReject;
                        } else {
                            kindTxt = Localization::TW("Toolbar.Scope.Proxy");
                            badgeBd = pal.seriesProxy;
                            badgeFg = pal.seriesProxy;
                        }
                    }

                    SelectObject(hdc, res.fontBadge);
                    SIZE ksz{};
                    GetTextExtentPoint32W(hdc, kindTxt.c_str(), static_cast<int>(kindTxt.size()), &ksz);
                    int badgeW = static_cast<int>(ksz.cx) + res.S(16);
                    int badgeL = tsRc.right + res.S(6);
                    RECT bRc = { badgeL, cy + res.S(6), std::min<int>(innerR - res.S(34), badgeL + badgeW), cy + res.S(26) };
                    if (bRc.right > bRc.left + res.S(16)) {
                        DrawRoundRectAA(g, bRc, res.Sf(4.0f), Gdiplus::Color(0, 0, 0, 0), ToGpColor(badgeBd), 1.0f);
                        SetTextColor(hdc, badgeFg);
                        DrawTextW(hdc, kindTxt.c_str(), -1, &bRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                    }

                    std::wstring protoTxt = L"[" + Utf8ToWide(ev.protocol.empty() ? "TCP" : ev.protocol) + L"]";
                    SelectObject(hdc, res.fontSmall);
                    SetTextColor(hdc, pal.textMuted);
                    RECT pRc = { innerR - res.S(46), cy + res.S(6), innerR, cy + res.S(26) };
                    DrawTextW(hdc, protoTxt.c_str(), -1, &pRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

                    // 第 2 行：来源进程/设备 → 目标域名:端口 (解析 IP)
                    std::string srcLabel = ev.process;
                    if (srcLabel.empty() || srcLabel == "<system/unknown>") {
                        ClientKind ck = LanDeviceService::ClassifyClient(ev.sourceIp);
                        if (ck != ClientKind::Local) srcLabel = LanDeviceService::FormatClientDisplay(ev.sourceIp, false);
                        else srcLabel = "<system/unknown>";
                    } else if (LanDeviceService::IsRemoteProcessTag(srcLabel)) {
                        srcLabel = LanDeviceService::FormatClientDisplay(LanDeviceService::ExtractIpFromRemoteProcessTag(srcLabel), false);
                    }
                    std::string dstLabel = ev.host.empty() ? ev.destIp : ev.host;
                    if (ev.destPort > 0) dstLabel += ":" + std::to_string(ev.destPort);
                    if (!ev.destIp.empty() && !ev.host.empty() && !EqualsIgnoreCase(ev.destIp, ev.host)) {
                        dstLabel += " (" + ev.destIp + ")";
                    }
                    std::string flowLine = srcLabel + " → " + dstLabel;
                    SelectObject(hdc, res.fontSmall);
                    RECT fRc = { innerL, cy + res.S(31), innerR, cy + res.S(50) };
                    DrawHighlightedTextMultiW(hdc, Utf8ToWide(flowLine), hlKws, fRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, pal.textPrimary, res.dpi, false);

                    // 第 3 行：命中规则 → 出站策略（附接入方式或历史时段字节摘要）
                    std::string routeLine = ev.rule + " → " + ev.outbound;
                    if (!isErr && !isRej && !ev.errorReason.empty()) {
                        routeLine += " · " + ev.errorReason;
                    }
                    SelectObject(hdc, res.fontSmall);
                    RECT mRc = { innerL, cy + res.S(52), innerR, cy + res.S(71) };
                    DrawHighlightedTextMultiW(hdc, Utf8ToWide(routeLine), hlKws, mRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, isRej ? pal.seriesReject : pal.textSecondary, res.dpi, false);

                    // 第 4 行（仅异常记录）：原始错误原因
                    if (isErr && !ev.errorReason.empty()) {
                        SelectObject(hdc, res.fontSmall);
                        RECT eRc = { innerL, cy + res.S(73), innerR, cy + res.S(92) };
                        DrawHighlightedTextMultiW(hdc, Utf8ToWide(ev.errorReason), hlKws, eRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, pal.dangerFg, res.dpi, false);
                    }
                }
                cy += cardH + res.S(6);
            }
            cy += res.S(6);
            g.DrawLine(&sepPen, static_cast<float>(x), static_cast<float>(cy), static_cast<float>(contentR), static_cast<float>(cy));
            cy += res.S(10);
        }

        // --- 模块 1：接入方式与端口 ---
        if (showInbounds) {
            SelectObject(hdc, res.fontSmallBold);
            SetTextColor(hdc, pal.textSecondary);
            RECT ih = { x, cy, contentR, cy + res.S(20) };
            DrawTextW(hdc, Localization::TW("Inspector.Inbounds").c_str(), -1, &ih, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            cy += res.S(24);
            for (const auto& ir : inspector_.inboundRows) {
                if (cy + res.S(26) >= rcInspScrollArea_.top && cy <= rcInspScrollArea_.bottom) {
                    SelectObject(hdc, res.fontSmall);
                    RECT nl = { x, cy, contentR - res.S(126), cy + res.S(24) };
                    DrawHighlightedTextMultiW(hdc, Utf8ToWide(ir.name), hlKws, nl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, pal.textBody, res.dpi, false);
                    SetTextColor(hdc, pal.textSecondary);
                    RECT vl = { contentR - res.S(126), cy, contentR, cy + res.S(24) };
                    std::wstring vt = FormatSharePercentW(ir.sharePercent) + L" · " + FormatBytesW(ir.TotalBytes());
                    DrawTextW(hdc, vt.c_str(), -1, &vl, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
                }
                cy += res.S(26);
            }
            cy += res.S(6);
            g.DrawLine(&sepPen, static_cast<float>(x), static_cast<float>(cy), static_cast<float>(contentR), static_cast<float>(cy));
            cy += res.S(10);
        }

        // --- 模块 2：完整出站分布（全量展示、可滚轮滑动、点击联动筛选下方目标） ---
        if (!inspector_.outboundRows.empty()) {
            int clrW = 0;
            std::wstring clrTxt;
            if (!inspector_.selectedOutboundFilter.empty()) {
                clrTxt = Localization::TW("Inspector.FilterAll");
                SelectObject(hdc, res.fontSmall);
                SIZE csz{};
                GetTextExtentPoint32W(hdc, clrTxt.c_str(), static_cast<int>(clrTxt.size()), &csz);
                clrW = static_cast<int>(csz.cx) + res.S(18);
            }
            SelectObject(hdc, res.fontSmallBold);
            SetTextColor(hdc, pal.textSecondary);
            std::wstring obHdr = Localization::TW("Inspector.Outbounds") + L" (" + std::to_wstring(inspector_.outboundRows.size()) + L")";
            RECT oh = { x, cy, contentR - (clrW > 0 ? (clrW + res.S(8)) : 0), cy + res.S(22) };
            DrawTextW(hdc, obHdr.c_str(), -1, &oh, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            if (clrW > 0) {
                RECT cr = { contentR - clrW, cy, contentR, cy + res.S(22) };
                if (cr.bottom >= rcInspScrollArea_.top && cr.top <= rcInspScrollArea_.bottom) {
                    rcInspClearOutbound_ = cr;
                    DrawRoundRectAA(g, cr, res.Sf(4.0f),
                        hoveredInspClearOb_ ? ToGpColor(pal.bgHover) : Gdiplus::Color(0, 0, 0, 0),
                        ToGpColor(acc.base), 1.0f);
                    SelectObject(hdc, res.fontSmall);
                    SetTextColor(hdc, acc.base);
                    DrawTextW(hdc, clrTxt.c_str(), -1, &cr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                }
            }
            cy += res.S(28);

            int64_t maxOb = 1;
            int64_t maxObCnt = 1;
            for (const auto& r0 : inspector_.outboundRows) {
                maxOb = std::max(maxOb, r0.TotalBytes());
                maxObCnt = std::max(maxObCnt, std::max(r0.failCount, r0.connCount));
            }
            for (size_t i = 0; i < inspector_.outboundRows.size(); ++i) {
                const auto& ob = inspector_.outboundRows[i];
                RECT rowRc = { x, cy, contentR, cy + res.S(58) };
                if (rowRc.bottom >= rcInspScrollArea_.top && rowRc.top <= rcInspScrollArea_.bottom) {
                    bool isSel = !inspector_.selectedOutboundFilter.empty() && EqualsIgnoreCase(inspector_.selectedOutboundFilter, ob.name);
                    bool isHov = (hoveredInspOutbound_ == static_cast<int>(i));
                    bool showBtn = (isSel || isHov);

                    int innerL = rowRc.left + cardPadX;
                    int innerR = rowRc.right - cardPadX;

                    RECT btnRc{};
                    if (showBtn) {
                        btnRc = { innerR - inlineBtnW, cy + res.S(29), innerR, cy + res.S(29) + inlineBtnH };
                    }
                    RECT hitRow = rowRc;
                    hitRow.top = std::max(hitRow.top, rcInspScrollArea_.top);
                    hitRow.bottom = std::min(hitRow.bottom, rcInspScrollArea_.bottom);
                    RECT hitBtn = btnRc;
                    if (showBtn) {
                        hitBtn.top = std::max(hitBtn.top, rcInspScrollArea_.top);
                        hitBtn.bottom = std::min(hitBtn.bottom, rcInspScrollArea_.bottom);
                        if (hitBtn.bottom <= hitBtn.top) hitBtn = {};
                    }
                    inspOutboundHits_.push_back({ hitRow, hitBtn, static_cast<int>(i) });

                    COLORREF semCol = OutboundSemanticColor(ob.name, pal);
                    if (isSel) {
                        DrawRoundRectAA(g, rowRc, res.Sf(5.0f), ToGpColor(pal.bgSurface), ToGpColor(acc.base), 1.15f);
                    } else if (isHov) {
                        DrawRoundRectAA(g, rowRc, res.Sf(5.0f), ToGpColor(pal.bgHover), ToGpColor(pal.borderStrong), 1.0f);
                    } else {
                        DrawRoundRectAA(g, rowRc, res.Sf(5.0f), ToGpColor(pal.bgSurfaceAlt), ToGpColor(pal.hairline), 1.0f);
                    }

                    // 第 1 行：完整节点名称 + 占比/流量（不与按钮竞争宽度）
                    int valW = res.S(130);
                    int dSz = res.S(7);
                    Gdiplus::SolidBrush dBr(ToGpColor(semCol));
                    g.FillEllipse(&dBr, innerL, cy + res.S(6) + (res.S(20) - dSz) / 2, dSz, dSz);

                    SelectObject(hdc, isSel ? res.fontSmallBold : res.fontSmall);
                    RECT nr = { innerL + dSz + res.S(7), cy + res.S(6), std::max<int>(innerL + dSz + res.S(24), innerR - valW), cy + res.S(26) };
                    DrawHighlightedTextMultiW(hdc, Utf8ToWide(ob.name), hlKws, nr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, isSel ? acc.base : pal.textPrimary, res.dpi, isSel);

                    SelectObject(hdc, res.fontSmall);
                    SetTextColor(hdc, (ob.TotalBytes() <= 0 && ob.failCount > 0) ? pal.dangerFg : pal.textSecondary);
                    std::wstring vt = (ob.TotalBytes() > 0)
                        ? (FormatSharePercentW(ob.sharePercent) + L" · " + FormatBytesW(ob.TotalBytes()))
                        : FormatUsageOrEventLabelW(0, ob.connCount, ob.failCount);
                    RECT vr = { nr.right + res.S(4), cy + res.S(6), innerR, cy + res.S(26) };
                    if (vr.right > vr.left + res.S(20)) {
                        DrawTextW(hdc, vt.c_str(), -1, &vr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                    }

                    // 第 2 行：进度条（左侧）+ 内联「按此筛选」胶囊按钮（悬浮/选中时右侧呈现）
                    int barRight = showBtn ? std::max<int>(innerL + res.S(24), btnRc.left - res.S(10)) : innerR;
                    int barSpan = std::max<int>(1, barRight - innerL);
                    double obRatio = (ob.TotalBytes() > 0)
                        ? (static_cast<double>(ob.TotalBytes()) / static_cast<double>(maxOb))
                        : (static_cast<double>(ob.failCount > 0 ? ob.failCount : ob.connCount) / static_cast<double>(maxObCnt));
                    int obW = static_cast<int>(std::round(barSpan * std::clamp(obRatio, 0.0, 1.0)));
                    RECT oTrack = { innerL, cy + res.S(39), barRight, cy + res.S(44) };
                    DrawRoundRectAA(g, oTrack, res.Sf(2.5f), ToGpColor(pal.bgDockTrack), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    if (obW > 0) {
                        COLORREF obBarCol = (ob.TotalBytes() <= 0 && ob.failCount > 0) ? pal.dangerFg : semCol;
                        RECT oFill = { innerL, cy + res.S(39), std::min<int>(barRight, innerL + std::max<int>(res.S(4), obW)), cy + res.S(44) };
                        DrawRoundRectAA(g, oFill, res.Sf(2.5f), ToGpColor(obBarCol), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    }

                    if (showBtn) {
                        drawInlineFilterBtn(btnRc, isHov && hoveredInspOutboundBtn_);
                    }
                }
                cy += res.S(64);
            }
            cy += res.S(6);
            g.DrawLine(&sepPen, static_cast<float>(x), static_cast<float>(cy), static_cast<float>(contentR), static_cast<float>(cy));
            cy += res.S(10);
        }

        // --- 模块 3：融合直连/分流去向的主要目标域名 / IP / 关联实体（Top 20，支持单击选中、按此筛选按钮、双击与右键） ---
        if (!inspector_.relatedRows.empty()) {
            SelectObject(hdc, res.fontSmallBold);
            SetTextColor(hdc, pal.textSecondary);
            std::wstring relHdr = inspector_.relatedTitle;
            if (!inspector_.selectedOutboundFilter.empty()) {
                relHdr += L" · " + Localization::F1W("Inspector.FilterByOutbound", Utf8ToWide(inspector_.selectedOutboundFilter));
            }
            RECT rl = { x, cy, contentR, cy + res.S(20) };
            DrawTextW(hdc, relHdr.c_str(), -1, &rl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            cy += res.S(26);

            int64_t maxRel = 1;
            int64_t maxRelCnt = 1;
            for (const auto& r0 : inspector_.relatedRows) {
                maxRel = std::max(maxRel, r0.TotalBytes());
                maxRelCnt = std::max(maxRelCnt, std::max(r0.failCount, r0.connCount));
            }
            for (size_t i = 0; i < inspector_.relatedRows.size(); ++i) {
                const auto& row = inspector_.relatedRows[i];
                RECT rowRc = { x, cy, contentR, cy + res.S(70) };
                if (rowRc.bottom >= rcInspScrollArea_.top && rowRc.top <= rcInspScrollArea_.bottom) {
                    bool isSel = (selectedInspRelated_ == static_cast<int>(i));
                    bool isHov = (hoveredInspRelated_ == static_cast<int>(i));
                    bool showBtn = (isSel || isHov);

                    int innerL = rowRc.left + cardPadX;
                    int innerR = rowRc.right - cardPadX;
                    int innerW = std::max<int>(res.S(40), innerR - innerL);

                    RECT btnRc{};
                    if (showBtn) {
                        btnRc = { innerR - inlineBtnW, cy + res.S(31), innerR, cy + res.S(31) + inlineBtnH };
                    }
                    RECT hitRow = rowRc;
                    hitRow.top = std::max(hitRow.top, rcInspScrollArea_.top);
                    hitRow.bottom = std::min(hitRow.bottom, rcInspScrollArea_.bottom);
                    RECT hitBtn = btnRc;
                    if (showBtn) {
                        hitBtn.top = std::max(hitBtn.top, rcInspScrollArea_.top);
                        hitBtn.bottom = std::min(hitBtn.bottom, rcInspScrollArea_.bottom);
                        if (hitBtn.bottom <= hitBtn.top) hitBtn = {};
                    }
                    inspRelatedHits_.push_back({ hitRow, hitBtn, static_cast<int>(i) });

                    if (isSel) {
                        DrawRoundRectAA(g, rowRc, res.Sf(5.0f), ToGpColor(pal.bgSurface), ToGpColor(acc.base), 1.2f);
                    } else if (isHov) {
                        DrawRoundRectAA(g, rowRc, res.Sf(5.0f), ToGpColor(pal.bgHover), ToGpColor(pal.borderStrong), 1.0f);
                    } else {
                        DrawRoundRectAA(g, rowRc, res.Sf(5.0f), ToGpColor(pal.bgSurfaceAlt), ToGpColor(pal.hairline), 1.0f);
                    }

                    // 第 1 行：目标名称 + 总流量
                    std::wstring dispName = (inspector_.relatedDim == "client")
                        ? Utf8ToWide(LanDeviceService::FormatClientDisplay(row.name, false))
                        : Utf8ToWide(row.name);
                    SelectObject(hdc, isSel ? res.fontMedium : res.fontRegular);
                    RECT nr = { innerL, cy + res.S(7), innerR - res.S(94), cy + res.S(29) };
                    DrawHighlightedTextMultiW(hdc, dispName, hlKws, nr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, isSel ? acc.base : pal.textPrimary, res.dpi, isSel);

                    SelectObject(hdc, res.fontSmall);
                    SetTextColor(hdc, pal.textSecondary);
                    RECT vr = { innerR - res.S(94), cy + res.S(7), innerR, cy + res.S(29) };
                    DrawTextW(hdc, FormatUsageOrEventLabelW(row.TotalBytes(), row.connCount, row.failCount).c_str(), -1, &vr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

                    // 第 2 行：直连 / 代理分流节点徽标 + 右侧内联「按此筛选」按钮
                    RouteBadgeInfo rb = BuildRouteBadge(
                        row.proxyBytes, row.directBytes, row.systemBytes, row.rejectBytes,
                        row.primaryOutbound, row.outboundSummary, pal, row.connCount, row.failCount);
                    int dSz = res.S(7);
                    Gdiplus::SolidBrush dBr(ToGpColor(rb.dotColor));
                    g.FillEllipse(&dBr, innerL, cy + res.S(33) + (res.S(20) - dSz) / 2, dSz, dSz);
                    SelectObject(hdc, res.fontSmall);
                    int badgeRight = showBtn ? (btnRc.left - res.S(8)) : innerR;
                    RECT brRc = { innerL + dSz + res.S(6), cy + res.S(33), std::max<int>(innerL + dSz + res.S(24), badgeRight), cy + res.S(53) };
                    DrawHighlightedTextMultiW(hdc, rb.text, hlKws, brRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, rb.textColor, res.dpi, isSel);

                    if (showBtn) {
                        drawInlineFilterBtn(btnRc, isHov && hoveredInspRelatedBtn_);
                    }

                    // 底部直连/代理融合分段进度条
                    double relRatio = (row.TotalBytes() > 0)
                        ? (static_cast<double>(row.TotalBytes()) / static_cast<double>(maxRel))
                        : (static_cast<double>(row.failCount > 0 ? row.failCount : row.connCount) / static_cast<double>(maxRelCnt));
                    int rw = static_cast<int>(std::round(innerW * std::clamp(relRatio, 0.0, 1.0)));
                    RECT rTrack = { innerL, cy + res.S(60), innerR, cy + res.S(64) };
                    DrawRoundRectAA(g, rTrack, res.Sf(2.0f), ToGpColor(pal.bgDockTrack), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                    if (rw > 0) {
                        int fillW = std::max<int>(res.S(4), std::min<int>(innerW, rw));
                        int64_t rTot = row.proxyBytes + row.directBytes + row.systemBytes + row.rejectBytes;
                        if (rTot > 0 && row.proxyBytes > 0 && row.directBytes > 0) {
                            int pw = std::max(2, static_cast<int>(std::round(fillW * (static_cast<double>(row.proxyBytes) / static_cast<double>(rTot)))));
                            if (pw > fillW - 2) pw = fillW - 2;
                            Gdiplus::SolidBrush bp(ToGpColor(pal.seriesProxy));
                            Gdiplus::SolidBrush bd(ToGpColor(pal.seriesDirect));
                            g.FillRectangle(&bp, innerL, cy + res.S(60), pw, res.S(4));
                            g.FillRectangle(&bd, innerL + pw, cy + res.S(60), fillW - pw, res.S(4));
                        } else {
                            COLORREF fillCol = rb.dotColor;
                            RECT rFill = { innerL, cy + res.S(60), innerL + fillW, cy + res.S(64) };
                            DrawRoundRectAA(g, rFill, res.Sf(2.0f), ToGpColor(fillCol), Gdiplus::Color(0, 0, 0, 0), 0.0f);
                        }
                    }
                }
                cy += res.S(76);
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

    SelectObject(hdc, oldF);
}

bool AnalyticsView::HandleCommand(WORD id, WORD code, HWND) {
    if (id == kIdSearchEdit && (code == EN_SETFOCUS || code == EN_KILLFOCUS)) {
        if (visible_) InvalidateRect(host_.hwnd, &rcSearchBox_, FALSE);
        return true;
    }
    if (id == kIdSearchEdit && code == EN_CHANGE && !suppressSearchChange_) {
        wchar_t buf[256]{};
        GetWindowTextW(editSearch_, buf, 256);
        std::string next = TrimAscii(WideToUtf8(buf));
        if (next != host_.state->analyticsSearch) {
            bool wasEmpty = host_.state->analyticsSearch.empty();
            host_.state->analyticsSearch = next;
            ResetSearchAutoExpandForQuery(next);
            ++refreshGen_;
            if (latestRefreshGen_) latestRefreshGen_->store(refreshGen_, std::memory_order_relaxed);
            if (next.empty()) {
                KillTimer(host_.hwnd, kIdSearchTimer);
                hoveredSearchClear_ = false;
                RelayoutAndRepaintMaster(true, false);
                RequestDbRefresh();
            } else {
                if (wasEmpty != next.empty()) {
                    RelayoutAndRepaintMaster(true, false);
                } else if (visible_) {
                    InvalidateRect(host_.hwnd, &rcSearchBox_, FALSE);
                }
                SetTimer(host_.hwnd, kIdSearchTimer, 180, nullptr);
            }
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

void AnalyticsView::ApplyFilterForRow(int rowIdx) {
    if (dataIsTree_) {
        if (rowIdx < 0 || rowIdx >= static_cast<int>(visibleTreeItems_.size())) return;
        const auto& it = visibleTreeItems_[rowIdx];
        DrillFilter df = host_.state->drill;
        df.process = it.process;
        if (!it.isParent) {
            if (!it.host.empty()) df.host = it.host;
            else if (!it.destIp.empty()) df.destIp = it.destIp;
        }
        host_.state->drill = df;
        RelayoutAndRepaintMaster(false, false);
        RequestDbRefresh();
        return;
    }

    if (rowIdx < 0 || rowIdx >= static_cast<int>(flatRows_.size())) return;
    const auto& r = flatRows_[rowIdx];
    int dim = std::clamp(dataDim_, 0, kDimBtnCount - 1);
    DrillFilter df = host_.state->drill;
    switch (dim) {
        case 0: df.process = r.name; break;
        case 1: df.host = r.name; break;
        case 2: df.destIp = r.name; break;
        case 3: {
            auto pos = r.name.find('/');
            if (pos == std::string::npos) pos = r.name.find(':');
            if (pos != std::string::npos) {
                df.protocol = r.name.substr(0, pos);
                try { df.destPort = std::stoi(r.name.substr(pos + 1)); } catch (...) {}
            } else {
                try { df.destPort = std::stoi(r.name); } catch (...) {}
            }
            break;
        }
        case 4: df.rule = r.name; break;
        case 5: df.outbound = r.name; break;
        case 6: df.sourceIp = r.name; break;
        default: break;
    }
    // 仅叠加筛选条件并保留用户当前所处维度页，不自动跳转至其他维度页
    host_.state->drill = df;
    RelayoutAndRepaintMaster(false, false);
    RequestDbRefresh();
}

void AnalyticsView::FilterByRelatedItem(int relIdx) {
    if (!inspector_.valid || relIdx < 0 || relIdx >= static_cast<int>(inspector_.relatedRows.size())) return;
    const auto& row = inspector_.relatedRows[relIdx];
    DrillFilter df = host_.state->drill;
    if (inspector_.relatedDim == "host") {
        df.host = row.name;
    } else if (inspector_.relatedDim == "process") {
        df.process = row.name;
    } else if (inspector_.relatedDim == "client") {
        df.sourceIp = row.name;
    }
    host_.state->drill = df;
    RelayoutAndRepaintMaster(false, false);
    RequestDbRefresh();
}

void AnalyticsView::FilterByOutboundItem(int obIdx) {
    if (!inspector_.valid || obIdx < 0 || obIdx >= static_cast<int>(inspector_.outboundRows.size())) return;
    host_.state->drill.outbound = inspector_.outboundRows[obIdx].name;
    RelayoutAndRepaintMaster(false, false);
    RequestDbRefresh();
}

RowActionTarget AnalyticsView::BuildOutboundRowTarget(int obIdx) const {
    RowActionTarget t;
    if (!inspector_.valid || obIdx < 0 || obIdx >= static_cast<int>(inspector_.outboundRows.size())) return t;
    t.preferredDimension = "outbound";
    t.primaryName = inspector_.outboundRows[obIdx].name;
    t.outbound = inspector_.outboundRows[obIdx].name;
    return t;
}

RowActionTarget AnalyticsView::BuildRelatedRowTarget(int relIdx) const {
    RowActionTarget t;
    if (!inspector_.valid || relIdx < 0 || relIdx >= static_cast<int>(inspector_.relatedRows.size())) return t;
    const auto& row = inspector_.relatedRows[relIdx];
    t.preferredDimension = inspector_.relatedDim;
    t.primaryName = row.name;
    if (!inspector_.selectedOutboundFilter.empty()) t.outbound = inspector_.selectedOutboundFilter;
    else if (!row.primaryOutbound.empty()) t.outbound = row.primaryOutbound;

    if (inspector_.relatedDim == "host") {
        t.host = row.name;
    } else if (inspector_.relatedDim == "process") {
        t.process = row.name;
        if (LanDeviceService::IsRemoteProcessTag(row.name)) {
            t.sourceIp = LanDeviceService::ExtractIpFromRemoteProcessTag(row.name);
            t.preferredDimension = "client";
        }
    } else if (inspector_.relatedDim == "client") {
        t.sourceIp = row.name;
    }
    return t;
}

RowActionTarget AnalyticsView::BuildRowTarget(int rowIdx) const {
    RowActionTarget t;
    if (dataIsTree_) {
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
    int dim = std::clamp(dataDim_, 0, kDimBtnCount - 1);
    t.preferredDimension = kDimApiKeys[dim];
    t.primaryName = r.name;

    // 严格仅绑定当前选中行自身所属维度字段，禁止继承上游面包屑筛选字段导致节点/规则行误用无关域名或进程
    switch (dim) {
        case 0:
            t.process = r.name;
            if (LanDeviceService::IsRemoteProcessTag(r.name)) {
                t.sourceIp = LanDeviceService::ExtractIpFromRemoteProcessTag(r.name);
                t.preferredDimension = "client";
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
                    case 1: dispBuf_ = FormatUsageOrEventLabelW(r.TotalBytes(), r.connCount, r.failCount); break;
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
            if (dataIsTree_) {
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
                        case 2: dispBuf_ = FormatUsageOrEventLabelW(it.TotalBytes(), it.connCount, it.failCount); break;
                        case 3: dispBuf_ = FormatSharePercentW(it.sharePercent); break;
                        case 4: dispBuf_ = FormatBytesW(it.downloadBytes); break;
                        case 5: dispBuf_ = FormatBytesW(it.uploadBytes); break;
                        default: dispBuf_.clear(); break;
                    }
                    wcsncpy_s(di->item.pszText, di->item.cchTextMax, dispBuf_.c_str(), _TRUNCATE);
                }
            } else if (idx >= 0 && idx < static_cast<int>(flatRows_.size())) {
                const auto& r = flatRows_[idx];
                int dim = std::clamp(dataDim_, 0, kDimBtnCount - 1);
                switch (di->item.iSubItem) {
                    case 0: dispBuf_ = Utf8ToWide(dim == 6 ? LanDeviceService::FormatClientDisplay(r.name, false) : r.name); break;
                    case 1: dispBuf_ = Utf8ToWide(r.outboundSummary); break;
                    case 2: dispBuf_ = FormatUsageOrEventLabelW(r.TotalBytes(), r.connCount, r.failCount); break;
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
            lastItemChangedRow_ = nm->iItem;
            lastItemChangedTick_ = GetTickCount64();
            InspectLeftRow(nm->iItem);
        } else if ((nm->uOldState & LVIS_SELECTED) && !(nm->uNewState & LVIS_SELECTED)) {
            SyncLeftSelectionFromList();
        }
        outResult = 0;
        return true;
    }

    if (hdr->code == LVN_GETINFOTIPW) {
        auto* tip = reinterpret_cast<NMLVGETINFOTIPW*>(const_cast<NMHDR*>(hdr));
        int idx = tip->iItem;
        std::string tipText;
        if (dataIsTree_) {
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
        if (dataIsTree_) RebuildVisibleTreeItems();
        SyncListView();
        outResult = 0;
        return true;
    }

    if (hdr->code == NM_CLICK) {
        auto* nm = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
        int idx = nm->iItem;
        if (dataIsTree_ && nm->iSubItem == 0 && idx >= 0 && idx < static_cast<int>(visibleTreeItems_.size())) {
            const auto& it = visibleTreeItems_[idx];
            if (it.isParent && it.childCount > 0 && nm->ptAction.x <= host_.res->S(32)) {
                ToggleTreeNodeExpanded(it.process);
                outResult = 0;
                return true;
            }
        }
        // 即便该行已处于选中态（例如用户先点击了上方标签切换取证检视，再回点左侧该行），仍显式切换取证检视与去向分布
        if (idx >= 0) {
            bool justHandled = (idx == lastItemChangedRow_ && (GetTickCount64() - lastItemChangedTick_) < 400 &&
                                inspector_.valid && !inspector_.fromChip);
            if (!justHandled) {
                InspectLeftRow(idx);
            }
        } else {
            SyncLeftSelectionFromList();
        }
        outResult = 0;
        return true;
    }

    if (hdr->code == NM_DBLCLK) {
        int sel = ListView_GetNextItem(lv_, -1, LVNI_SELECTED);
        if (sel >= 0) {
            if (dataIsTree_ && sel < static_cast<int>(visibleTreeItems_.size()) && visibleTreeItems_[sel].isParent) {
                if (visibleTreeItems_[sel].childCount > 0) {
                    ToggleTreeNodeExpanded(visibleTreeItems_[sel].process);
                }
            } else {
                ApplyFilterForRow(sel);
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
            auto hlKws = ActiveHighlightKeywordsW();

            if (dataIsTree_) {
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
                        DrawProcessCellWithIconAA(cd->nmcd.hdc, cellRc, ico, label, host_.res->fontMedium, host_.res->dpi, true, expanded, it.childCount > 0, hlKws, selected);
                    } else {
                        DrawTreeChildGuideAA(cd->nmcd.hdc, cellRc, it.isLastChild, host_.res->dpi);
                        std::string h = it.host.empty() ? it.destIp : it.host;
                        if (it.destPort > 0) h += ":" + std::to_string(it.destPort);
                        HGDIOBJ oldF = SelectObject(cd->nmcd.hdc, host_.res->fontRegular);
                        RECT tr = cellRc;
                        tr.left += host_.res->S(38);
                        tr.right -= host_.res->S(8);
                        DrawHighlightedTextMultiW(cd->nmcd.hdc, Utf8ToWide(h), hlKws, tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, pal.textBody, host_.res->dpi, selected);
                        SelectObject(cd->nmcd.hdc, oldF);
                    }
                    VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                    return CDRF_SKIPDEFAULT;
                }
                if (cd->iSubItem == 1) {
                    VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                    RouteBadgeInfo rb = BuildRouteBadge(
                        it.proxyBytes, it.directBytes, it.systemBytes, it.rejectBytes,
                        it.primaryOutbound, it.outbound, pal, it.connCount, it.failCount);
                    DrawRouteBadgeCell(cd->nmcd.hdc, cellRc, rb, host_.res->fontSmall, host_.res->dpi, hlKws, selected);
                    VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                    return CDRF_SKIPDEFAULT;
                }
                if (cd->iSubItem == 2) {
                    VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                    if (it.TotalBytes() > 0) {
                        int64_t maxVal = 1;
                        for (const auto& tn : treeNodes_) maxVal = std::max(maxVal, tn.TotalBytes());
                        double ratio = static_cast<double>(it.TotalBytes()) / static_cast<double>(maxVal);
                        DrawStackedUsageBarCell(cd->nmcd.hdc, cellRc, ratio,
                            it.proxyBytes, it.directBytes, it.systemBytes, it.rejectBytes,
                            FormatBytesW(it.TotalBytes()), host_.res->fontRegular, host_.res->dpi);
                    } else {
                        int64_t maxEvt = 1;
                        for (const auto& tn : treeNodes_) maxEvt = std::max(maxEvt, std::max(tn.failCount, tn.connCount));
                        int64_t curEvt = it.failCount > 0 ? it.failCount : it.connCount;
                        double ratio = static_cast<double>(curEvt) / static_cast<double>(maxEvt);
                        COLORREF barCol = (it.failCount > 0) ? pal.dangerFg : OutboundSemanticColor(it.primaryOutbound.empty() ? it.outbound : it.primaryOutbound, pal);
                        COLORREF txtCol = (it.failCount > 0) ? pal.dangerFg : pal.textPrimary;
                        DrawEventCountBarCell(cd->nmcd.hdc, cellRc, ratio, barCol, txtCol,
                            FormatUsageOrEventLabelW(0, it.connCount, it.failCount), host_.res->fontRegular, host_.res->dpi);
                    }
                    VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                    return CDRF_SKIPDEFAULT;
                }
                if (cd->iSubItem == 4 || cd->iSubItem == 5) {
                    VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                    bool isDown = (cd->iSubItem == 4);
                    std::wstring txt = FormatBytesW(isDown ? it.downloadBytes : it.uploadBytes);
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
                VirtualListView::ApplySubItemColors(cd, bg, (cd->iSubItem == 3) ? pal.textSecondary : pal.textBody);
                return CDRF_NEWFONT;
            }

            if (idx < 0 || idx >= static_cast<int>(flatRows_.size())) return CDRF_DODEFAULT;
            const auto& r = flatRows_[idx];
            int dim = std::clamp(dataDim_, 0, kDimBtnCount - 1);
            COLORREF bg = selected ? pal.bgRowSelected : ((idx % 2 == 1) ? pal.bgRowAlt : pal.bgSurface);

            if (cd->iSubItem == 0 && (dim == 0 || dim == 6 || !hlKws.empty())) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                if (dim == 0) {
                    HICON ico = host_.iconService->LookupOrQueue(r.name);
                    std::wstring label = Utf8ToWide(r.name);
                    if (LanDeviceService::IsRemoteProcessTag(r.name)) {
                        std::string rip = LanDeviceService::ExtractIpFromRemoteProcessTag(r.name);
                        label = Utf8ToWide(LanDeviceService::FormatClientDisplay(rip, false));
                    }
                    DrawProcessCellWithIconAA(cd->nmcd.hdc, cellRc, ico, label, host_.res->fontMedium, host_.res->dpi, false, false, false, hlKws, selected);
                } else if (dim == 6) {
                    ClientKind ck = LanDeviceService::ClassifyClient(r.name);
                    COLORREF fg = (ck == ClientKind::Hotspot) ? pal.warnFg : (ck == ClientKind::Lan ? ThemeManager::Accent().base : pal.textPrimary);
                    HGDIOBJ oldF = SelectObject(cd->nmcd.hdc, ck != ClientKind::Local ? host_.res->fontMedium : host_.res->fontRegular);
                    RECT tr = cellRc;
                    tr.left += host_.res->S(10);
                    tr.right -= host_.res->S(8);
                    DrawHighlightedTextMultiW(cd->nmcd.hdc, Utf8ToWide(LanDeviceService::FormatClientDisplay(r.name, false)), hlKws, tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, fg, host_.res->dpi, selected);
                    SelectObject(cd->nmcd.hdc, oldF);
                } else {
                    HGDIOBJ oldF = SelectObject(cd->nmcd.hdc, host_.res->fontRegular);
                    RECT tr = cellRc;
                    tr.left += host_.res->S(6);
                    tr.right -= host_.res->S(6);
                    DrawHighlightedTextMultiW(cd->nmcd.hdc, Utf8ToWide(r.name), hlKws, tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, pal.textPrimary, host_.res->dpi, selected);
                    SelectObject(cd->nmcd.hdc, oldF);
                }
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 1) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                RouteBadgeInfo rb = BuildRouteBadge(
                    r.proxyBytes, r.directBytes, r.systemBytes, r.rejectBytes,
                    r.primaryOutbound, r.outboundSummary, pal, r.connCount, r.failCount);
                DrawRouteBadgeCell(cd->nmcd.hdc, cellRc, rb, host_.res->fontSmall, host_.res->dpi, hlKws, selected);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 2) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                if (r.TotalBytes() > 0) {
                    int64_t maxVal = std::max<int64_t>(1, flatMaxTotalBytes_);
                    double ratio = static_cast<double>(r.TotalBytes()) / static_cast<double>(maxVal);
                    DrawStackedUsageBarCell(cd->nmcd.hdc, cellRc, ratio,
                        r.proxyBytes, r.directBytes, r.systemBytes, r.rejectBytes,
                        FormatBytesW(r.TotalBytes()), host_.res->fontRegular, host_.res->dpi);
                } else {
                    int64_t maxEvt = std::max<int64_t>(1, flatMaxEventCount_);
                    int64_t curEvt = r.failCount > 0 ? r.failCount : r.connCount;
                    double ratio = static_cast<double>(curEvt) / static_cast<double>(maxEvt);
                    COLORREF barCol = (r.failCount > 0) ? pal.dangerFg : OutboundSemanticColor(r.primaryOutbound.empty() ? r.outboundSummary : r.primaryOutbound, pal);
                    COLORREF txtCol = (r.failCount > 0) ? pal.dangerFg : pal.textPrimary;
                    DrawEventCountBarCell(cd->nmcd.hdc, cellRc, ratio, barCol, txtCol,
                        FormatUsageOrEventLabelW(0, r.connCount, r.failCount), host_.res->fontRegular, host_.res->dpi);
                }
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }
            if (cd->iSubItem == 4 || cd->iSubItem == 5) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                bool isDown = (cd->iSubItem == 4);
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

            auto hlKws = ActiveHighlightKeywordsW();
            if (cd->iSubItem == 0 && !hlKws.empty()) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                HGDIOBJ oldF = SelectObject(cd->nmcd.hdc, host_.res->fontRegular);
                RECT tr = cellRc;
                tr.left += host_.res->S(6);
                tr.right -= host_.res->S(6);
                DrawHighlightedTextMultiW(cd->nmcd.hdc, Utf8ToWide(r.name), hlKws, tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX, pal.textPrimary, host_.res->dpi, selected);
                SelectObject(cd->nmcd.hdc, oldF);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cellRc);
                return CDRF_SKIPDEFAULT;
            }

            if (cd->iSubItem == 1) {
                VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cellRc, bg);
                if (r.TotalBytes() > 0) {
                    int64_t maxVal = 1;
                    for (const auto& rr : rows) maxVal = std::max(maxVal, rr.TotalBytes());
                    double ratio = static_cast<double>(r.TotalBytes()) / static_cast<double>(maxVal);
                    DrawStackedUsageBarCell(cd->nmcd.hdc, cellRc, ratio,
                        r.proxyBytes, r.directBytes, r.systemBytes, r.rejectBytes,
                        FormatBytesW(r.TotalBytes()), host_.res->fontRegular, host_.res->dpi);
                } else {
                    int64_t maxEvt = 1;
                    for (const auto& rr : rows) maxEvt = std::max(maxEvt, std::max(rr.failCount, rr.connCount));
                    int64_t curEvt = r.failCount > 0 ? r.failCount : r.connCount;
                    double ratio = static_cast<double>(curEvt) / static_cast<double>(maxEvt);
                    COLORREF barCol = (r.failCount > 0) ? pal.dangerFg : OutboundSemanticColor(r.primaryOutbound.empty() ? r.name : r.primaryOutbound, pal);
                    COLORREF txtCol = (r.failCount > 0) ? pal.dangerFg : pal.textPrimary;
                    DrawEventCountBarCell(cd->nmcd.hdc, cellRc, ratio, barCol, txtCol,
                        FormatUsageOrEventLabelW(0, r.connCount, r.failCount), host_.res->fontRegular, host_.res->dpi);
                }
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
            if (visible_ && host_.hwnd && IsWindowVisible(host_.hwnd)) {
                RedrawWindow(host_.hwnd, &rcLimitBtn_, nullptr, RDW_INVALIDATE | RDW_NOCHILDREN | RDW_UPDATENOW);
            }
            RequestMasterTableRefresh();
        }
    }
}

bool AnalyticsView::HandleMouseMove(POINT pt) {
    if (!visible_) return false;
    bool mDirty = false;
    bool iDirty = false;

    // 统一日志模式滚动条滑块拖拽处理
    if (draggingLogThumb_ && IsLogsMode()) {
        int vpH = std::max(1, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
        int trackTop = rcLogsScrollTrack_.top;
        int trackH = std::max(1, static_cast<int>(rcLogsScrollTrack_.bottom - rcLogsScrollTrack_.top));
        int thumbH = std::max(1, static_cast<int>(rcLogsScrollThumb_.bottom - rcLogsScrollThumb_.top));
        int avail = std::max(1, trackH - thumbH);
        int relY = std::clamp<int>(static_cast<int>(pt.y) - dragLogThumbOffsetY_ - trackTop, 0, avail);
        int maxScroll = std::max(0, logsContentH_ - vpH);
        int nextY = static_cast<int>(std::round(static_cast<double>(relY) * maxScroll / static_cast<double>(avail)));
        if (nextY != logsScrollY_) {
            logsScrollY_ = nextY;
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        }
        return true;
    }

    // 统一日志模式鼠标拖拽框选文本
    if (draggingLogText_ && IsLogsMode()) {
        int vpH = std::max(1, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
        int maxScroll = std::max(0, logsContentH_ - vpH);
        if (pt.y < rcLogsViewport_.top && logsScrollY_ > 0) {
            logsScrollY_ = std::max(0, logsScrollY_ - host_.res->S(28));
        } else if (pt.y > rcLogsViewport_.bottom && logsScrollY_ < maxScroll) {
            logsScrollY_ = std::min(maxScroll, logsScrollY_ + host_.res->S(28));
        }
        LogTextPos nextPos = HitTestLogTextPos(pt);
        if (nextPos.IsValid() && nextPos != logSelCaret_) {
            logSelCaret_ = nextPos;
            selectedLogRow_ = nextPos.row;
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        }
        return true;
    }

    int nd = -1;
    for (int i = 0; i < kDimBtnCount; ++i) if (PtIn(rcDimBtns_[i], pt)) { nd = i; break; }
    if (nd != hoveredDim_) { hoveredDim_ = nd; mDirty = true; }

    bool logsMode = IsLogsMode();
    if (logsMode) {
        int nll = -1;
        for (int i = 0; i < kLogLevelCount; ++i) if (PtIn(rcLogLevelBtns_[i], pt)) { nll = i; break; }
        if (nll != hoveredLogLevel_) { hoveredLogLevel_ = nll; mDirty = true; }

        int nlb = -1;
        if (PtIn(rcLogPauseBtn_, pt)) nlb = 0;
        else if (PtIn(rcLogOrderBtn_, pt)) nlb = 1;
        else if (rcLogRestoreBtn_.right > rcLogRestoreBtn_.left && PtIn(rcLogRestoreBtn_, pt)) nlb = 2;
        else if (PtIn(rcLogClearBtn_, pt)) nlb = 3;
        if (nlb != hoveredLogBtn_) { hoveredLogBtn_ = nlb; mDirty = true; }

        int nlr = HitTestLogRow(pt);
        if (nlr != hoveredLogRow_) { hoveredLogRow_ = nlr; mDirty = true; }
    } else {
        int nm = -1;
        if (host_.state->analyticsDim == 0) {
            if (PtIn(rcTreeBtn_, pt)) nm = 0;
            else if (PtIn(rcFlatBtn_, pt)) nm = 1;
        }
        if (nm != hoveredMode_) { hoveredMode_ = nm; mDirty = true; }

        bool nl = PtIn(rcLimitBtn_, pt);
        if (nl != hoveredLimit_) { hoveredLimit_ = nl; mDirty = true; }
    }

    bool nc = !host_.state->analyticsSearch.empty() && PtIn(rcSearchClear_, pt);
    if (nc != hoveredSearchClear_) { hoveredSearchClear_ = nc; mDirty = true; }

    bool ns = rcSearchSubmit_.right > rcSearchSubmit_.left && PtIn(rcSearchSubmit_, pt);
    if (ns != hoveredSearchSubmit_) { hoveredSearchSubmit_ = ns; mDirty = true; }

    int nchip = -1;
    bool nchipClose = false;
    for (size_t i = 0; i < chips_.size(); ++i) {
        if (PtIn(chips_[i].rect, pt)) {
            nchip = static_cast<int>(i);
            nchipClose = (chips_[i].closeRect.right > chips_[i].closeRect.left && PtIn(chips_[i].closeRect, pt));
            break;
        }
    }
    if (nchip != hoveredChip_ || nchipClose != hoveredChipClose_) {
        hoveredChip_ = nchip;
        hoveredChipClose_ = nchipClose;
        mDirty = true;
    }

    int nrt = -1;
    if (!logsMode) {
        if (PtIn(rcTabOutbound_, pt)) nrt = 0;
        else if (PtIn(rcTabHost_, pt)) nrt = 1;
    }
    bool rDirty = (nrt != hoveredRouteTab_);
    if (rDirty) hoveredRouteTab_ = nrt;

    int nra = -1;
    for (int i = 0; i < 4; ++i) {
        if (IsRowActionEnabled(i) && PtIn(rcRowActions_[i], pt)) { nra = i; break; }
    }
    bool aDirty = (nra != hoveredRowAction_);
    if (aDirty) hoveredRowAction_ = nra;

    int niOb = -1;
    bool niObBtn = false;
    int niRel = -1;
    bool niRelBtn = false;
    bool niClr = false;
    if (!logsMode && inspector_.valid && PtIn(rcInspScrollArea_, pt)) {
        if (rcInspClearOutbound_.right > rcInspClearOutbound_.left && PtIn(rcInspClearOutbound_, pt)) {
            niClr = true;
        }
        for (const auto& h : inspOutboundHits_) {
            if (PtIn(h.rowRect, pt)) {
                niOb = h.index;
                niObBtn = (h.filterBtnRect.right > h.filterBtnRect.left && PtIn(h.filterBtnRect, pt));
                break;
            }
        }
        for (const auto& h : inspRelatedHits_) {
            if (PtIn(h.rowRect, pt)) {
                niRel = h.index;
                niRelBtn = (h.filterBtnRect.right > h.filterBtnRect.left && PtIn(h.filterBtnRect, pt));
                break;
            }
        }
    }
    if (niOb != hoveredInspOutbound_ || niObBtn != hoveredInspOutboundBtn_ ||
        niRel != hoveredInspRelated_ || niRelBtn != hoveredInspRelatedBtn_ ||
        niClr != hoveredInspClearOb_) {
        hoveredInspOutbound_ = niOb;
        hoveredInspOutboundBtn_ = niObBtn;
        hoveredInspRelated_ = niRel;
        hoveredInspRelatedBtn_ = niRelBtn;
        hoveredInspClearOb_ = niClr;
        iDirty = true;
    }

    if (mDirty) InvalidateRect(host_.hwnd, &rcMasterCard_, FALSE);
    else if (aDirty) InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
    if (rDirty && !logsMode) InvalidateRect(host_.hwnd, &rcRouteCard_, FALSE);
    if (iDirty && !logsMode) InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
    return mDirty || aDirty || rDirty || iDirty;
}

void AnalyticsView::HandleMouseLeave() {
    bool dirty = (hoveredDim_ != -1 || hoveredMode_ != -1 || hoveredLimit_ || hoveredSearchClear_ || hoveredSearchSubmit_ ||
                  hoveredChip_ != -1 || hoveredChipClose_ || hoveredRouteTab_ != -1 || hoveredRowAction_ != -1 ||
                  hoveredInspOutbound_ != -1 || hoveredInspOutboundBtn_ ||
                  hoveredInspRelated_ != -1 || hoveredInspRelatedBtn_ || hoveredInspClearOb_ ||
                  hoveredLogLevel_ != -1 || hoveredLogBtn_ != -1 || hoveredLogRow_ != -1);
    hoveredDim_ = -1;
    hoveredMode_ = -1;
    hoveredLimit_ = false;
    hoveredSearchClear_ = false;
    hoveredSearchSubmit_ = false;
    hoveredChip_ = -1;
    hoveredChipClose_ = false;
    hoveredRouteTab_ = -1;
    hoveredRowAction_ = -1;
    hoveredInspOutbound_ = -1;
    hoveredInspOutboundBtn_ = false;
    hoveredInspRelated_ = -1;
    hoveredInspRelatedBtn_ = false;
    hoveredInspClearOb_ = false;
    hoveredLogLevel_ = -1;
    hoveredLogBtn_ = -1;
    hoveredLogRow_ = -1;
    if (dirty && visible_) InvalidateRect(host_.hwnd, &bounds_, FALSE);
}

bool AnalyticsView::HandleMouseWheel(POINT clientPt, int wheelDelta) {
    if (!visible_) return false;
    if (IsLogsMode()) {
        if (!PtIn(rcLogsViewport_, clientPt)) return false;
        int vpH = std::max(0, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
        int step = host_.res->S(64);
        int lines = -wheelDelta / WHEEL_DELTA;
        if (lines == 0) lines = (wheelDelta > 0) ? -1 : 1;
        bool newestFirst = host_.state->analyticsLogsNewestFirst;
        bool movingTowardNewest = newestFirst ? (lines < 0) : (lines > 0);
        int maxScroll = std::max(0, logsContentH_ - vpH);
        int nextY = (maxScroll > 0) ? std::clamp(logsScrollY_ + lines * step, 0, maxScroll) : 0;
        bool reachedNewest = newestFirst ? (nextY <= 0) : (nextY >= maxScroll);

        if (nextY != logsScrollY_) {
            logsScrollY_ = nextY;
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        }
        // 拉回最上层/最新处时自动解除视图锁定并同步新日志；下滑或离开最新处则自动保持静止
        if (movingTowardNewest && reachedNewest) {
            UnlockLogsLiveAndCatchUp();
        }
        return true;
    }

    if (!inspector_.valid) return false;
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

bool AnalyticsView::HandleLButtonUp() {
    if (draggingLogThumb_) {
        draggingLogThumb_ = false;
        ReleaseCapture();
        if (IsLogsAtNewestEdge()) {
            UnlockLogsLiveAndCatchUp();
        }
        if (visible_) {
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        }
        return true;
    }
    if (draggingLogText_) {
        draggingLogText_ = false;
        ReleaseCapture();
        if (visible_) {
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
        }
        return true;
    }
    return false;
}

void AnalyticsView::HandleCaptureLost() {
    bool changed = draggingLogThumb_ || draggingLogText_;
    draggingLogThumb_ = false;
    draggingLogText_ = false;
    if (changed && visible_) {
        InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
        InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
    }
}

bool AnalyticsView::HandleLButtonDown(POINT pt) {
    if (!visible_) return false;

    for (int i = 0; i < kDimBtnCount; ++i) {
        if (PtIn(rcDimBtns_[i], pt)) {
            int dimId = kDimBtnOrder[i];
            if (host_.state->analyticsDim != dimId) {
                bool wasLogs = IsLogsMode();
                host_.state->analyticsDim = dimId;
                bool nowLogs = IsLogsMode();
                hoveredMode_ = -1;
                hoveredLimit_ = false;
                hoveredSearchClear_ = false;
                hoveredSearchSubmit_ = false;
                hoveredLogLevel_ = -1;
                hoveredLogBtn_ = -1;
                hoveredLogRow_ = -1;
                if (wasLogs != nowLogs) {
                    UpdateSearchCueBanner();
                }
                if (nowLogs) {
                    ClearLeftSelection();
                    RelayoutAndRepaintMaster(true, false);
                    RequestLogsRefresh(false);
                } else {
                    // 切换维度页时清空左表选中态，但保持右侧取证检视与去向分布不变，等待用户手动点选
                    ClearLeftSelection();
                    UpdateColumnHeadersForCurrentDim();
                    RelayoutAndRepaintMaster(true, true);
                    if (wasLogs) {
                        RequestDbRefresh();
                        InvalidateRect(host_.hwnd, &bounds_, FALSE);
                    } else {
                        RequestMasterTableRefresh();
                    }
                }
            }
            return true;
        }
    }

    bool logsMode = IsLogsMode();
    if (logsMode) {
        for (int i = 0; i < kLogLevelCount; ++i) {
            if (PtIn(rcLogLevelBtns_[i], pt)) {
                if (!EqualsIgnoreCase(host_.state->analyticsLogLevel, kLogLevelValues[i])) {
                    host_.state->analyticsLogLevel = kLogLevelValues[i];
                    InvalidateRect(host_.hwnd, &rcLogLevelDock_, FALSE);
                    RequestLogsRefresh(false);
                }
                return true;
            }
        }
        if (PtIn(rcLogPauseBtn_, pt)) {
            host_.state->analyticsLogsPaused = !host_.state->analyticsLogsPaused;
            RelayoutAndRepaintMaster(false, false);
            if (!host_.state->analyticsLogsPaused) {
                logsLockedByClick_ = false;
                RequestLogsRefresh(false, false);
            }
            return true;
        }
        if (PtIn(rcLogOrderBtn_, pt)) {
            host_.state->analyticsLogsNewestFirst = !host_.state->analyticsLogsNewestFirst;
            RelayoutAndRepaintMaster(false, false);
            RequestLogsRefresh(false, false);
            return true;
        }
        if (rcLogRestoreBtn_.right > rcLogRestoreBtn_.left && PtIn(rcLogRestoreBtn_, pt)) {
            host_.state->analyticsLogsMinSeq = 0;
            host_.state->analyticsLogsMinEpoch = 0;
            RelayoutAndRepaintMaster(false, false);
            RequestLogsRefresh(false, false);
            return true;
        }
        if (PtIn(rcLogClearBtn_, pt)) {
            host_.state->analyticsLogsMinSeq = host_.coordinator->GetLatestLogSeq();
            host_.state->analyticsLogsMinEpoch = CurrentUtcEpochSeconds();
            logEntries_.clear();
            logRowTextsW_.clear();
            logRowLines_.clear();
            logRowTops_.clear();
            logRowHeights_.clear();
            ClearLogTextSelection();
            logsLockedByClick_ = false;
            logsHasPendingUpdates_ = false;
            logsContentH_ = 0;
            logsScrollY_ = 0;
            selectedLogRow_ = -1;
            hoveredLogRow_ = -1;
            RelayoutAndRepaintMaster(false, false);
            return true;
        }
    } else {
        if (host_.state->analyticsDim == 0) {
            if (PtIn(rcTreeBtn_, pt) && !host_.state->analyticsTreeMode) {
                host_.state->analyticsTreeMode = true;
                ClearLeftSelection();
                UpdateColumnHeadersForCurrentDim();
                RelayoutAndRepaintMaster(false, true);
                RequestMasterTableRefresh();
                return true;
            }
            if (PtIn(rcFlatBtn_, pt) && host_.state->analyticsTreeMode) {
                host_.state->analyticsTreeMode = false;
                ClearLeftSelection();
                UpdateColumnHeadersForCurrentDim();
                RelayoutAndRepaintMaster(false, true);
                RequestMasterTableRefresh();
                return true;
            }
        }
        if (PtIn(rcLimitBtn_, pt)) { ShowLimitPopupMenu(); return true; }
    }

    if (rcSearchSubmit_.right > rcSearchSubmit_.left && PtIn(rcSearchSubmit_, pt)) {
        CommitSearchToFilterChip(true);
        return true;
    }

    if (!host_.state->analyticsSearch.empty() && PtIn(rcSearchClear_, pt)) {
        ClearSearchInputOnly();
        return true;
    }

    if (PtIn(rcSearchBox_, pt)) {
        // 点击左侧放大镜图标且有输入时直接提交搜索标签，否则聚焦输入框
        if (!host_.state->analyticsSearch.empty() && pt.x <= rcSearchBox_.left + host_.res->S(26)) {
            CommitSearchToFilterChip(true);
        } else if (editSearch_) {
            SetFocus(editSearch_);
        }
        return true;
    }

    for (const auto& c : chips_) {
        if (!PtIn(c.rect, pt)) continue;
        if (c.field == "clearAll") {
            KillTimer(host_.hwnd, kIdSearchTimer);
            host_.state->drill.Clear();
            host_.state->analyticsSearch.clear();
            ResetSearchAutoExpandForQuery("");
            suppressSearchChange_ = true;
            if (editSearch_) SetWindowTextW(editSearch_, L"");
            suppressSearchChange_ = false;
            host_.onClearExactTime();
            hoveredChip_ = -1;
            hoveredChipClose_ = false;
            RelayoutAndRepaintMaster(true, false);
            RequestDbRefresh();
            return true;
        }
        // 仅点击标签右侧 × 热区时关闭/移除筛选条件
        if (c.closeRect.right > c.closeRect.left && PtIn(c.closeRect, pt)) {
            if (c.field == "keyword") {
                host_.state->drill.RemoveKeyword(c.rawValue);
                hoveredChip_ = -1;
                hoveredChipClose_ = false;
                RelayoutAndRepaintMaster(false, false);
                RequestDbRefresh();
                return true;
            }
            if (c.field == "time") host_.onClearExactTime();
            else if (c.field == "process") host_.state->drill.process.reset();
            else if (c.field == "host") host_.state->drill.host.reset();
            else if (c.field == "destIp") host_.state->drill.destIp.reset();
            else if (c.field == "port") { host_.state->drill.destPort.reset(); host_.state->drill.protocol.reset(); }
            else if (c.field == "rule") host_.state->drill.rule.reset();
            else if (c.field == "outbound") host_.state->drill.outbound.reset();
            else if (c.field == "sourceIp") host_.state->drill.sourceIp.reset();
            else if (c.field == "inboundPort") host_.state->drill.inboundPort.reset();
            hoveredChip_ = -1;
            hoveredChipClose_ = false;
            RelayoutAndRepaintMaster(false, false);
            RequestDbRefresh();
            return true;
        }
        // 点击标签本体时，不移除筛选，而是将取证检视与去向分布跳转至该标签对应实体（关键词标签则聚焦搜索框）
        if (c.clickableBody && PtIn(c.bodyRect, pt)) {
            InspectChipEntity(c);
            return true;
        }
        return true;
    }

    if (logsMode) {
        // 日志视口滚动条滑块拖拽或轨道翻页
        if (rcLogsScrollThumb_.right > rcLogsScrollThumb_.left && PtIn(rcLogsScrollThumb_, pt)) {
            draggingLogThumb_ = true;
            dragLogThumbOffsetY_ = pt.y - rcLogsScrollThumb_.top;
            SetCapture(host_.hwnd);
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            return true;
        }
        if (rcLogsScrollTrack_.right > rcLogsScrollTrack_.left && PtIn(rcLogsScrollTrack_, pt)) {
            int vpH = std::max(1, static_cast<int>(rcLogsViewport_.bottom - rcLogsViewport_.top));
            if (pt.y < rcLogsScrollThumb_.top) logsScrollY_ -= vpH * 3 / 4;
            else if (pt.y > rcLogsScrollThumb_.bottom) logsScrollY_ += vpH * 3 / 4;
            ClampLogsScroll();
            if (IsLogsAtNewestEdge()) {
                UnlockLogsLiveAndCatchUp();
            }
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
            return true;
        }

        if (PtIn(rcLogsViewport_, pt)) {
            // 将键盘焦点切回主窗口，确保框选后 Ctrl+C 直接复制日志而非搜索框内容
            if (GetFocus() != host_.hwnd) SetFocus(host_.hwnd);
            int row = HitTestLogRow(pt);
            if (row >= 0) {
                selectedLogRow_ = row;
                logsLockedByClick_ = true;
                LogTextPos pos = HitTestLogTextPos(pt);
                bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
                if (shift && logSelAnchor_.IsValid()) {
                    logSelCaret_ = pos;
                } else {
                    logSelAnchor_ = pos;
                    logSelCaret_ = pos;
                }
                draggingLogText_ = true;
                SetCapture(host_.hwnd);
                InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
                InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
            } else {
                selectedLogRow_ = -1;
                ClearLogTextSelection();
                if (IsLogsAtNewestEdge()) {
                    UnlockLogsLiveAndCatchUp();
                } else {
                    logsLockedByClick_ = false;
                }
                InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
                InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
            }
            return true;
        }

        if (PtIn(rcRowActions_[0], pt) && IsRowActionEnabled(0)) {
            if (HasLogTextSelection()) {
                CopyLogSelectionToClipboard();
            } else {
                CopyLogRowToClipboard(selectedLogRow_);
            }
            return true;
        }
        if (selectedLogRow_ >= 0 && selectedLogRow_ < static_cast<int>(logEntries_.size())) {
            RowActionTarget t = BuildLogRowTarget(selectedLogRow_);
            if (PtIn(rcRowActions_[1], pt) && IsRowActionEnabled(1) && host_.onOpenRuleBuilder) {
                host_.onOpenRuleBuilder(t);
                return true;
            }
            if (PtIn(rcRowActions_[2], pt) && IsRowActionEnabled(2) && host_.onAddToWatchlist) {
                host_.onAddToWatchlist(t);
                return true;
            }
        }
        return false;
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

    // 左侧底部快捷操作栏（严格作用于左侧列表选中项 leftSel_）
    if (leftSel_.valid && leftSel_.rowIdx >= 0) {
        if (PtIn(rcRowActions_[0], pt) && IsRowActionEnabled(0)) {
            ApplyFilterForRow(leftSel_.rowIdx);
            return true;
        }
        if (PtIn(rcRowActions_[1], pt) && IsRowActionEnabled(1) && host_.onOpenRuleBuilder) {
            host_.onOpenRuleBuilder(leftSel_.target);
            return true;
        }
        if (PtIn(rcRowActions_[2], pt) && IsRowActionEnabled(2) && host_.onAddToWatchlist) {
            host_.onAddToWatchlist(leftSel_.target);
            return true;
        }
        if (PtIn(rcRowActions_[3], pt) && IsRowActionEnabled(3) && host_.onOpenProcessFolder) {
            host_.onOpenProcessFolder(leftSel_.target.process);
            return true;
        }
    }

    if (inspector_.valid && PtIn(rcInspScrollArea_, pt)) {
        if (rcInspClearOutbound_.right > rcInspClearOutbound_.left && PtIn(rcInspClearOutbound_, pt)) {
            inspector_.selectedOutboundFilter.clear();
            FetchInspectorRelatedAsync();
            InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
            return true;
        }
        for (const auto& h : inspOutboundHits_) {
            if (h.filterBtnRect.right > h.filterBtnRect.left && PtIn(h.filterBtnRect, pt)) {
                FilterByOutboundItem(h.index);
                return true;
            }
            if (PtIn(h.rowRect, pt) && h.index >= 0 && h.index < static_cast<int>(inspector_.outboundRows.size())) {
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
        for (const auto& h : inspRelatedHits_) {
            if (h.filterBtnRect.right > h.filterBtnRect.left && PtIn(h.filterBtnRect, pt)) {
                FilterByRelatedItem(h.index);
                return true;
            }
            if (PtIn(h.rowRect, pt)) {
                if (selectedInspRelated_ != h.index) {
                    selectedInspRelated_ = h.index;
                    InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
                }
                return true;
            }
        }
    }

    return false;
}

bool AnalyticsView::HandleLButtonDblClk(POINT pt) {
    if (!visible_) return false;
    if (IsLogsMode()) {
        if (PtIn(rcLogsViewport_, pt) && HitTestLogRow(pt) >= 0) {
            if (GetFocus() != host_.hwnd) SetFocus(host_.hwnd);
            SelectLogWordAt(pt);
            return true;
        }
        return false;
    }
    if (!inspector_.valid) return false;
    if (!PtIn(rcInspScrollArea_, pt)) return false;
    for (const auto& h : inspRelatedHits_) {
        if (PtIn(h.rowRect, pt)) {
            FilterByRelatedItem(h.index);
            return true;
        }
    }
    return false;
}

bool AnalyticsView::HandleRButtonDown(POINT pt) {
    if (!visible_) return false;
    if (IsLogsMode()) {
        int row = HitTestLogRow(pt);
        if (row >= 0 && row < static_cast<int>(logEntries_.size())) {
            selectedLogRow_ = row;
            logsLockedByClick_ = true;
            InvalidateRect(host_.hwnd, &rcLogsViewport_, FALSE);
            InvalidateRect(host_.hwnd, &rcActionBar_, FALSE);
            POINT screenPt = pt;
            ClientToScreen(host_.hwnd, &screenPt);
            ShowLogRowContextMenu(row, screenPt);
            return true;
        }
        return false;
    }
    if (!inspector_.valid) return false;
    if (!PtIn(rcInspScrollArea_, pt)) return false;
    for (const auto& h : inspOutboundHits_) {
        if (PtIn(h.rowRect, pt)) {
            POINT screenPt = pt;
            ClientToScreen(host_.hwnd, &screenPt);
            host_.onShowRowContextMenu(BuildOutboundRowTarget(h.index), screenPt);
            return true;
        }
    }
    for (const auto& h : inspRelatedHits_) {
        if (PtIn(h.rowRect, pt)) {
            selectedInspRelated_ = h.index;
            InvalidateRect(host_.hwnd, &rcInspectorCard_, FALSE);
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
    if (rcSearchSubmit_.right > rcSearchSubmit_.left && PtIn(rcSearchSubmit_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (!host_.state->analyticsSearch.empty() && PtIn(rcSearchClear_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    for (const auto& c : chips_) {
        if (PtIn(c.rect, clientPt)) {
            if (c.field == "clearAll" || c.clickableBody || (c.closeRect.right > c.closeRect.left && PtIn(c.closeRect, clientPt))) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return true;
            }
        }
    }
    if (IsLogsMode()) {
        for (int i = 0; i < kLogLevelCount; ++i) if (PtIn(rcLogLevelBtns_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        if (PtIn(rcLogPauseBtn_, clientPt) || PtIn(rcLogOrderBtn_, clientPt) || PtIn(rcLogClearBtn_, clientPt) ||
            (rcLogRestoreBtn_.right > rcLogRestoreBtn_.left && PtIn(rcLogRestoreBtn_, clientPt))) {
            SetCursor(LoadCursorW(nullptr, IDC_HAND));
            return true;
        }
        for (int i = 0; i < 3; ++i) {
            if (IsRowActionEnabled(i) && PtIn(rcRowActions_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        }
        if (PtIn(rcLogsViewport_, clientPt) && HitTestLogRow(clientPt) >= 0) {
            SetCursor(LoadCursorW(nullptr, IDC_IBEAM));
            return true;
        }
        return false;
    }
    if (host_.state->analyticsDim == 0 && (PtIn(rcTreeBtn_, clientPt) || PtIn(rcFlatBtn_, clientPt))) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (PtIn(rcLimitBtn_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    if (PtIn(rcTabOutbound_, clientPt) || PtIn(rcTabHost_, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    for (int i = 0; i < 4; ++i) {
        if (IsRowActionEnabled(i) && PtIn(rcRowActions_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
    }
    if (inspector_.valid && PtIn(rcInspScrollArea_, clientPt)) {
        if (rcInspClearOutbound_.right > rcInspClearOutbound_.left && PtIn(rcInspClearOutbound_, clientPt)) {
            SetCursor(LoadCursorW(nullptr, IDC_HAND));
            return true;
        }
        for (const auto& h : inspOutboundHits_) {
            if (PtIn(h.rowRect, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        }
        for (const auto& h : inspRelatedHits_) {
            if (PtIn(h.rowRect, clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        }
    }
    return false;
}

} // namespace tl
