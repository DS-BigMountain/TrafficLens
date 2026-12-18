#pragma once

#include "../../common/Types.h"
#include <windows.h>

namespace tl {

// 统一深浅主题自适应日历浮层组件（同时承载单日选择与日期范围选择，消除旧版双套重复代码）
class CalendarPopup {
public:
    static bool ShowSingleDate(
        HINSTANCE hInst,
        HWND owner,
        const RECT& anchorScreenRect,
        SYSTEMTIME& inOutDate);

    static bool ShowDateRange(
        HINSTANCE hInst,
        HWND owner,
        const RECT& anchorScreenRect,
        SYSTEMTIME& inOutStart,
        SYSTEMTIME& inOutEnd);
};

} // namespace tl
