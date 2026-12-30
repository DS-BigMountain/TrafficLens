#pragma once

#include "../../common/Types.h"
#include "../Theme.h"
#include <windows.h>
#include <vector>

namespace tl {

// 历史流量时序堆叠柱状图组件（支持按小时/按日粒度、代理/直连/系统/拦截分类堆叠、悬浮读数与点击柱体下钻）
class TrendBarChart {
public:
    struct BarHit {
        RECT rect{};
        size_t index = 0;
    };

    static void Draw(
        HDC hdc,
        Gdiplus::Graphics& g,
        const RECT& rc,
        const std::vector<HourlyTrendPoint>& points,
        const UiResources& res,
        int hoveredIndex,
        std::vector<BarHit>& outHits,
        bool hourlyGranularity = false);

    static int HitTest(const std::vector<BarHit>& hits, POINT pt);
};

} // namespace tl
