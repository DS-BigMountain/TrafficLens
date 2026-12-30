#pragma once

#include "../views/ViewContext.h"
#include <windows.h>
#include <commctrl.h>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace tl {

class LiveConnectionsTable {
public:
    enum class DefaultSortMode {
        DownRateFirst = 0,
        CombinedRateFirst = 1
    };

    struct NotifyContext {
        HWND lv = nullptr;
        const std::vector<LiveConnectionRow>* rows = nullptr;
        int64_t nowEpochSec = 0;
        SortState* sort = nullptr;
        const UiResources* res = nullptr;
        ProcessIconService* iconService = nullptr;
        std::wstring* dispBuf = nullptr;
        std::wstring highlightKw;
        bool drillSourceIpWhenRemote = false;
        std::function<void()> onSortChanged;
        std::function<void(int dim, const DrillFilter& drill)> onDrill;
        std::function<void(const RowActionTarget& target, POINT screenPt)> onContextMenu;
    };

    static HWND Create(
        HWND parent,
        HINSTANCE hInst,
        int id,
        const UiResources& res,
        HIMAGELIST rowHeightImgList,
        bool compact = false);

    static void InstallTooltipProvider(
        HWND lv,
        const std::vector<LiveConnectionRow>* rows,
        const int64_t* nowEpochSec);

    static void ApplyThemeAndLanguage(
        HWND lv,
        const UiResources& res,
        HIMAGELIST rowHeightImgList,
        const SortState& sort);

    static void FitColumns(
        HWND lv,
        const UiResources& res,
        int availWidth,
        bool compact = false);

    static std::string FormatTargetEndpoint(const LiveConnectionRow& c);
    static std::string FormatClientCell(const LiveConnectionRow& c);
    static std::wstring FormatCellText(const LiveConnectionRow& c, int col, int64_t nowEpochSec);
    static std::wstring FormatCellTooltip(const LiveConnectionRow& c, int col, int64_t nowEpochSec);
    static RowActionTarget BuildRowTarget(const LiveConnectionRow& c);

    static void SortRows(
        std::vector<LiveConnectionRow>& rows,
        const SortState& sort,
        int64_t nowEpochSec,
        DefaultSortMode defaultMode = DefaultSortMode::DownRateFirst);

    static void SyncListView(
        HWND lv,
        const std::vector<LiveConnectionRow>& rows,
        std::vector<std::string>& rowKeys,
        bool& suppressNotify);

    static bool HandleNotify(const NMHDR* hdr, const NotifyContext& ctx, LRESULT& outResult);
    static LRESULT OnCustomDraw(NMLVCUSTOMDRAW* cd, const NotifyContext& ctx);
};

} // namespace tl
