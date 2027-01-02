#include "KpiScopeStrip.h"
#include "HoverTooltip.h"
#include "../../services/Localization.h"
#include "../ThemeManager.h"
#include "../UiHelpers.h"
#include "../VectorGraphics.h"
#include <algorithm>

namespace tl {

namespace {

COLORREF ScopeAccentColor(const std::string& scopeKey, const ThemeColors& pal, const SystemAccent& acc) {
    if (EqualsIgnoreCase(scopeKey, "DIRECT")) return pal.seriesDirect;
    if (EqualsIgnoreCase(scopeKey, "SYSTEM")) return pal.seriesSystem;
    if (EqualsIgnoreCase(scopeKey, "REJECT")) return pal.seriesReject;
    return acc.base;
}

} // namespace

void KpiScopeStrip::Layout(const RECT& rc) {
    bounds_ = rc;
    if (slots_.empty()) {
        RebuildSlots();
    } else {
        RelayoutSlots();
    }
}

void KpiScopeStrip::SetStats(const OverviewStats& stats, ProbeMode probeMode) {
    stats_ = stats;
    probeMode_ = probeMode;
    RebuildSlots();
}

void KpiScopeStrip::RebuildSlots() {
    int64_t allTotal = std::max<int64_t>(0, stats_.AllTotalBytes());
    int64_t allDown = stats_.proxyDownloadBytes + stats_.directDownloadBytes + stats_.systemDownloadBytes + stats_.rejectDownloadBytes;
    int64_t allUp = stats_.proxyUploadBytes + stats_.directUploadBytes + stats_.systemUploadBytes + stats_.rejectUploadBytes;
    if (allDown + allUp == 0 && allTotal > 0) allDown = allTotal;

    auto pct = [allTotal](int64_t v) -> double {
        return allTotal > 0 ? (static_cast<double>(v) * 100.0 / static_cast<double>(allTotal)) : 0.0;
    };

    auto clampNonNeg = [](int64_t v) -> int64_t { return std::max<int64_t>(0, v); };
    std::vector<Slot> slots;
    slots.reserve(4);
    if (probeMode_ == ProbeMode::EtwOnly) {
        int64_t sysTotal = clampNonNeg(stats_.SystemTotalBytes());
        int64_t sysDown = clampNonNeg(stats_.systemDownloadBytes);
        int64_t sysUp = clampNonNeg(stats_.systemUploadBytes);
        slots.push_back({ {}, "SYSTEM", Localization::TW("Kpi.SystemTotal"), sysTotal, sysDown, sysUp, pct(sysTotal), true });
        slots.push_back({ {}, "ALL", Localization::TW("Col.Download"), sysDown, sysDown, -1, sysTotal > 0 ? static_cast<double>(sysDown) * 100.0 / static_cast<double>(sysTotal) : 0.0, false });
        slots.push_back({ {}, "ALL", Localization::TW("Col.Upload"), sysUp, -1, sysUp, sysTotal > 0 ? static_cast<double>(sysUp) * 100.0 / static_cast<double>(sysTotal) : 0.0, false });
        slots.push_back({ {}, "ALL", Localization::TW("Kpi.AllTotal"), allTotal, clampNonNeg(allDown), clampNonNeg(allUp), 100.0, true });
    } else if (probeMode_ == ProbeMode::ProxyOnly) {
        slots.push_back({ {}, "ALL", Localization::TW("Kpi.AllTotal"), allTotal, clampNonNeg(allDown), clampNonNeg(allUp), 100.0, true });
        slots.push_back({ {}, "PROXY", Localization::TW("Kpi.ProxyTotal"), stats_.ProxyTotalBytes(), clampNonNeg(stats_.proxyDownloadBytes), clampNonNeg(stats_.proxyUploadBytes), pct(stats_.ProxyTotalBytes()), true });
        slots.push_back({ {}, "DIRECT", Localization::TW("Kpi.DirectTotal"), stats_.DirectTotalBytes(), clampNonNeg(stats_.directDownloadBytes), clampNonNeg(stats_.directUploadBytes), pct(stats_.DirectTotalBytes()), true });
    } else {
        slots.push_back({ {}, "ALL", Localization::TW("Kpi.AllTotal"), allTotal, clampNonNeg(allDown), clampNonNeg(allUp), 100.0, true });
        slots.push_back({ {}, "PROXY", Localization::TW("Kpi.ProxyTotal"), stats_.ProxyTotalBytes(), clampNonNeg(stats_.proxyDownloadBytes), clampNonNeg(stats_.proxyUploadBytes), pct(stats_.ProxyTotalBytes()), true });
        slots.push_back({ {}, "DIRECT", Localization::TW("Kpi.DirectTotal"), stats_.DirectTotalBytes(), clampNonNeg(stats_.directDownloadBytes), clampNonNeg(stats_.directUploadBytes), pct(stats_.DirectTotalBytes()), true });
        slots.push_back({ {}, "SYSTEM", Localization::TW("Kpi.SystemTotal"), stats_.SystemTotalBytes(), clampNonNeg(stats_.systemDownloadBytes), clampNonNeg(stats_.systemUploadBytes), pct(stats_.SystemTotalBytes()), true });
    }

    slots_ = std::move(slots);
    RelayoutSlots();
    if (hoveredIdx_ >= static_cast<int>(slots_.size()) || (hoveredIdx_ >= 0 && !slots_[static_cast<size_t>(hoveredIdx_)].clickable)) {
        hoveredIdx_ = -1;
    }
}

void KpiScopeStrip::RelayoutSlots() {
    if (bounds_.right <= bounds_.left || bounds_.bottom <= bounds_.top || slots_.empty()) {
        for (auto& s : slots_) s.rect = {};
        return;
    }
    int slotCount = static_cast<int>(slots_.size());
    int slotW = (bounds_.right - bounds_.left) / slotCount;
    for (int i = 0; i < slotCount; ++i) {
        int sx = bounds_.left + i * slotW;
        int ex = (i == slotCount - 1) ? bounds_.right : (sx + slotW);
        slots_[static_cast<size_t>(i)].rect = { sx, bounds_.top, ex, bounds_.bottom };
    }
}

void KpiScopeStrip::Paint(HDC hdc, Gdiplus::Graphics& g, const UiResources& res, const std::string& activeScope, HoverTooltip* tooltip) const {
    if (bounds_.right <= bounds_.left || bounds_.bottom <= bounds_.top) return;

    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    SetBkMode(hdc, TRANSPARENT);

    DrawElevatedCard(g, bounds_, res.Sf(6.0f));
    Gdiplus::Pen divPen(ToGpColor(pal.hairline), 1.0f);

    for (size_t i = 0; i < slots_.size(); ++i) {
        const auto& s = slots_[i];
        if (s.rect.right <= s.rect.left) continue;

        bool active = s.clickable && EqualsIgnoreCase(activeScope, s.scopeKey);
        bool hov = (static_cast<int>(i) == hoveredIdx_) && s.clickable;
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

        int slotH = std::max<int>(1, static_cast<int>(s.rect.bottom - s.rect.top));
        bool compactSlot = (slotH < res.S(94));
        int pad = res.S(compactSlot ? 10 : 12);
        int innerW = std::max<int>(0, static_cast<int>(s.rect.right - s.rect.left) - pad * 2);

        bool showDown = (s.downBytes >= 0);
        bool showUp = (s.upBytes >= 0);
        std::wstring dnStr = showDown ? (L"↓ " + FormatBytesW(s.downBytes)) : std::wstring{};
        std::wstring upStr = showUp ? (L"↑ " + FormatBytesW(s.upBytes)) : std::wstring{};
        HGDIOBJ oldF = SelectObject(hdc, res.fontMonoSmall);
        int dnW = 0;
        if (showDown) {
            RECT dnCalc{ 0, 0, 0, 0 };
            DWriteDrawText(hdc, dnStr.c_str(), -1, &dnCalc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
            dnW = static_cast<int>(dnCalc.right - dnCalc.left);
        }

        int upW = 0;
        if (showUp) {
            SelectObject(hdc, res.fontMonoSmall);
            RECT upCalc{ 0, 0, 0, 0 };
            DWriteDrawText(hdc, upStr.c_str(), -1, &upCalc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
            upW = static_cast<int>(upCalc.right - upCalc.left);
        }

        bool singleLineSub = compactSlot || !(showDown && showUp) || (dnW + res.S(8) + upW <= innerW);

        SelectObject(hdc, res.fontMonoSmall);
        std::wstring pctTxt = FormatSharePercentW(s.sharePct);
        RECT pctCalc{ 0, 0, 0, 0 };
        DWriteDrawText(hdc, pctTxt.c_str(), -1, &pctCalc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
        int pctReserve = std::min<int>(res.S(60), std::max<int>(res.S(40), static_cast<int>(pctCalc.right - pctCalc.left) + res.S(6)));

        int hdrTop = s.rect.top + res.S(compactSlot ? 7 : (singleLineSub ? 10 : 7));
        int hdrBot = s.rect.top + res.S(compactSlot ? 24 : (singleLineSub ? 28 : 24));

        SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, active ? accentCol : pal.textSecondary);
        RECT tr = { s.rect.left + pad, hdrTop, std::max<LONG>(s.rect.left + pad, s.rect.right - pad - pctReserve), hdrBot };
        DWriteDrawText(hdc, s.title.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (tooltip) tooltip->RegisterIfTruncated(hdc, s.title, tr);

        SelectObject(hdc, res.fontMonoSmall);
        SetTextColor(hdc, active ? pal.textPrimary : pal.textMuted);
        RECT pr = { s.rect.right - pad - pctReserve, hdrTop, s.rect.right - pad, hdrBot };
        DWriteDrawText(hdc, pctTxt.c_str(), -1, &pr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

        SelectObject(hdc, res.fontKpiSm);
        SetTextColor(hdc, pal.textPrimary);
        std::wstring valTxt = FormatBytesW(s.totalBytes);
        int valTop = s.rect.top + res.S(compactSlot ? 26 : (singleLineSub ? 32 : 25));
        int valBot = s.rect.top + res.S(compactSlot ? 56 : (singleLineSub ? 66 : 56));
        RECT vr = { s.rect.left + pad, valTop, s.rect.right - pad, valBot };
        DWriteDrawText(hdc, valTxt.c_str(), -1, &vr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (tooltip) tooltip->RegisterIfTruncated(hdc, valTxt, vr);

        if (singleLineSub) {
            int subY1 = s.rect.bottom - res.S(compactSlot ? 23 : 28);
            int subY2 = s.rect.bottom - res.S(compactSlot ? 5 : 8);
            if (showDown && showUp) {
                SelectObject(hdc, res.fontMonoSmall);
                int dnEnd = std::min<int>(s.rect.left + pad + dnW + res.S(2), s.rect.right - pad);
                RECT dr = { s.rect.left + pad, subY1, dnEnd, subY2 };
                SetTextColor(hdc, pal.textPrimary);
                DWriteDrawText(hdc, dnStr.c_str(), -1, &dr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                if (tooltip) tooltip->RegisterIfTruncated(hdc, dnStr, dr);

                if (dnEnd + res.S(8) < s.rect.right - pad) {
                    SelectObject(hdc, res.fontMonoSmall);
                    RECT ur = { dnEnd + res.S(8), subY1, s.rect.right - pad, subY2 };
                    SetTextColor(hdc, pal.textSecondary);
                    DWriteDrawText(hdc, upStr.c_str(), -1, &ur, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                    if (tooltip) tooltip->RegisterIfTruncated(hdc, upStr, ur);
                }
            } else if (showDown) {
                SelectObject(hdc, res.fontMonoSmall);
                RECT dr = { s.rect.left + pad, subY1, s.rect.right - pad, subY2 };
                SetTextColor(hdc, pal.textPrimary);
                DWriteDrawText(hdc, dnStr.c_str(), -1, &dr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                if (tooltip) tooltip->RegisterIfTruncated(hdc, dnStr, dr);
            } else if (showUp) {
                SelectObject(hdc, res.fontMonoSmall);
                RECT ur = { s.rect.left + pad, subY1, s.rect.right - pad, subY2 };
                SetTextColor(hdc, pal.textSecondary);
                DWriteDrawText(hdc, upStr.c_str(), -1, &ur, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                if (tooltip) tooltip->RegisterIfTruncated(hdc, upStr, ur);
            }
        } else {
            int dnTop = s.rect.top + res.S(60);
            int dnBot = s.rect.top + res.S(78);
            int upTop = s.rect.top + res.S(78);
            int upBot = s.rect.bottom - res.S(6);

            SelectObject(hdc, res.fontMonoSmall);
            RECT dr = { s.rect.left + pad, dnTop, s.rect.right - pad, dnBot };
            SetTextColor(hdc, pal.textPrimary);
            DWriteDrawText(hdc, dnStr.c_str(), -1, &dr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            if (tooltip) tooltip->RegisterIfTruncated(hdc, dnStr, dr);

            SelectObject(hdc, res.fontMonoSmall);
            RECT ur = { s.rect.left + pad, upTop, s.rect.right - pad, upBot };
            SetTextColor(hdc, pal.textSecondary);
            DWriteDrawText(hdc, upStr.c_str(), -1, &ur, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            if (tooltip) tooltip->RegisterIfTruncated(hdc, upStr, ur);
        }
        SelectObject(hdc, oldF);
    }
}

bool KpiScopeStrip::HandleMouseMove(POINT pt) {
    int nk = -1;
    for (size_t i = 0; i < slots_.size(); ++i) {
        if (slots_[i].clickable && PtIn(slots_[i].rect, pt)) {
            nk = static_cast<int>(i);
            break;
        }
    }
    if (nk != hoveredIdx_) {
        hoveredIdx_ = nk;
        return true;
    }
    return false;
}

bool KpiScopeStrip::HandleMouseLeave() {
    if (hoveredIdx_ != -1) {
        hoveredIdx_ = -1;
        return true;
    }
    return false;
}

bool KpiScopeStrip::HitTestScope(POINT pt, std::string& outScope) const {
    for (const auto& s : slots_) {
        if (s.clickable && PtIn(s.rect, pt)) {
            outScope = s.scopeKey;
            return true;
        }
    }
    return false;
}

bool KpiScopeStrip::IsPointClickable(POINT pt) const {
    for (const auto& s : slots_) {
        if (s.clickable && PtIn(s.rect, pt)) {
            return true;
        }
    }
    return false;
}

} // namespace tl
