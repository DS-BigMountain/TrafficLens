#pragma once

#include "../../services/TelemetryCoordinator.h"
#include "../Theme.h"
#include <windows.h>
#include <vector>

namespace tl {

// 1 Hz 实时吞吐双曲线波形图：支持 Y 轴峰值标尺、柔和网格与鼠标悬浮十字准星读数
class SparklineChart {
public:
    static void Draw(
        HDC hdc,
        Gdiplus::Graphics& g,
        const RECT& rc,
        const std::vector<RateSample>& history,
        const UiResources& res,
        int hoverSlot = -1);

    // 根据鼠标客户端坐标返回悬浮的槽位索引（0..59），未命中返回 -1
    static int HitTestSlot(const RECT& rc, POINT pt);
};

} // namespace tl
