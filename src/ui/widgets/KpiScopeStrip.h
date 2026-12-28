#pragma once

#include "../../common/Types.h"
#include "../Theme.h"
#include <windows.h>
#include <string>
#include <vector>

namespace tl {

class HoverTooltip;

class KpiScopeStrip {
public:
    void Layout(const RECT& rc);
    void SetStats(const OverviewStats& stats, ProbeMode probeMode);
    const RECT& Bounds() const { return bounds_; }

    void Paint(HDC hdc, Gdiplus::Graphics& g, const UiResources& res, const std::string& activeScope, HoverTooltip* tooltip = nullptr) const;
    bool HandleMouseMove(POINT pt);
    bool HandleMouseLeave();
    bool HitTestScope(POINT pt, std::string& outScope) const;
    bool IsPointClickable(POINT pt) const;

private:
    struct Slot {
        RECT rect{};
        std::string scopeKey;
        std::wstring title;
        int64_t totalBytes = 0;
        int64_t downBytes = 0;
        int64_t upBytes = 0;
        double sharePct = 0.0;
        bool clickable = true;
    };

    RECT bounds_{};
    OverviewStats stats_{};
    ProbeMode probeMode_ = ProbeMode::Dual;
    std::vector<Slot> slots_;
    int hoveredIdx_ = -1;

    void RebuildSlots();
    void RelayoutSlots();
};

} // namespace tl
