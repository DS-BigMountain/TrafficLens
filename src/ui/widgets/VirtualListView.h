#pragma once

#include "../Theme.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include <windows.h>
#include <commctrl.h>
#include <functional>
#include <string>
#include <tuple>
#include <vector>

namespace tl {

struct SortState {
    int column = -1;
    bool ascending = false;
};

// 响应宽度自适应列规格（消除宽屏右侧大面积空白与窄栏文本截断）
struct FlexColumn {
    double weight = 1.0; // 0 = 固定宽度
    int minWidth = 60;   // 已按 DPI 缩放的最小列宽
    int maxWidth = 0;    // 0 = 不设上限
};

// 高性能虚拟列表助手（基于 LVS_OWNERDATA，刷新复杂度 O(1)，支持深浅主题切换、排序箭头与逻辑选中锚定）
class VirtualListView {
public:
    using CellTooltipProvider = std::function<std::wstring(int row, int col)>;

    static HWND Create(HWND parent, HINSTANCE hInst, int id, const UiResources& res, HIMAGELIST rowHeightImgList);
    static void SetCellTooltipProvider(HWND lv, CellTooltipProvider provider);
    static void SetColumns(HWND lv, const std::vector<std::tuple<std::wstring, int, int>>& cols);
    static void UpdateColumnHeaders(HWND lv, const std::vector<std::wstring>& titles);
    static void FitColumnsToWidth(HWND lv, const std::vector<FlexColumn>& specs, int availWidth, UINT dpi);
    static bool HasUserCustomizedColumns(HWND lv);
    static void MarkUserCustomizedColumns(HWND lv, bool customized);
    static void ApplyTheme(HWND lv, const UiResources& res, HIMAGELIST rowHeightImgList = nullptr);
    static void CycleSort(SortState& state, int clickedCol, bool firstAsc);
    static void UpdateSortArrows(HWND lv, const SortState& sort);

    // O(1) 刷新虚拟列表行数，并按逻辑键保持选中项与平滑视口不跳动
    static void SyncCountAndSelection(
        HWND lv,
        int newCount,
        const std::vector<std::string>& oldKeys,
        const std::vector<std::string>& newKeys,
        bool& suppressNotify,
        const std::string& explicitSelectKey = {},
        bool forceResetScroll = false);

    static void DrawRowBottomHairline(HDC hdc, const RECT& rc);
    static void FillSubItemBackground(HDC hdc, const RECT& rc, COLORREF bg);
    static bool GetSubItemRectFixed(HWND lv, int row, int col, RECT& outRc);
    static void ApplySubItemColors(NMLVCUSTOMDRAW* cd, COLORREF bg, COLORREF fg);
    static void FillEmptyAreaPostPaint(HWND lv, NMLVCUSTOMDRAW* cd);
    static void SetChildRect(HWND child, int x, int y, int w, int h);
};

} // namespace tl
