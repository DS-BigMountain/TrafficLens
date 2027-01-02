#pragma once

#include "ViewContext.h"
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace tl {

class AnalyticsView {
public:
    static constexpr int kIdList = 2101;
    static constexpr int kIdSearchEdit = 2102;
    static constexpr int kIdRouteList = 2103;
    static constexpr int kIdSearchTimer = 2190;

    explicit AnalyticsView(ViewHost& host);
    ~AnalyticsView();

    void CreateControls();
    void SetVisible(bool visible);
    void Layout(const RECT& rc);
    void ApplyThemeAndLanguage();
    void OnConfigUpdated();
    void InvalidateIcons();
    void SaveColumnWidths() const;

    void RequestDbRefresh(bool isPeriodicPoll = false);
    void InspectExternalDrill(const DrillFilter& drill);
    void FocusSearch();
    bool HandleEscape();
    bool HandleReturnKey();
    bool HandleTimer(UINT_PTR timerId);

    void Paint(HDC hdc, Gdiplus::Graphics& g);
    bool HandleCommand(WORD id, WORD code, HWND ctl);
    bool HandleCtlColorEdit(HDC hdc, HWND ctl, HBRUSH& outBrush);
    bool HandleNotify(const NMHDR* hdr, LRESULT& outResult);
    bool HandleMouseMove(POINT pt);
    void HandleMouseLeave();
    bool HandleLButtonDown(POINT pt);
    bool HandleLButtonUp();
    void HandleCaptureLost();
    bool HandleLButtonDblClk(POINT pt);
    bool HandleMouseWheel(POINT clientPt, int wheelDelta);
    bool HandleSetCursor(POINT clientPt);

private:
    struct FlatTreeItem {
        bool isParent = true;
        bool isLastChild = false;
        std::string process;
        std::string host;
        std::string destIp;
        int destPort = 0;
        std::string outbound;
        std::string outboundTooltip;
        std::string primaryOutbound;
        int64_t uploadBytes = 0;
        int64_t downloadBytes = 0;
        int64_t proxyBytes = 0;
        int64_t directBytes = 0;
        int64_t systemBytes = 0;
        int64_t rejectBytes = 0;
        int64_t connCount = 0;
        int64_t failCount = 0;
        double sharePercent = 0.0;
        int childCount = 0;

        int64_t TotalBytes() const { return uploadBytes + downloadBytes; }
    };

    struct FilterChip {
        RECT rect{};
        RECT bodyRect{};
        RECT closeRect{};
        std::string field;
        std::string rawValue;
        std::wstring label;
        bool clickableBody = false;
    };

    struct LeftRowSelection {
        bool valid = false;
        int rowIdx = -1;
        std::wstring title;
        std::wstring dimLabel;
        std::string iconProcess;
        RowActionTarget target;
    };

    struct InspectorData {
        bool valid = false;
        bool fromChip = false;
        std::string key;
        std::string dimKey;
        std::string entityName;
        std::string childProcess;
        std::string childHost;
        std::string childDestIp;
        int childDestPort = 0;

        std::wstring title;
        std::wstring dimLabel;
        std::wstring subtitle;
        std::wstring deviceProfileLine;
        std::string iconProcess;
        int64_t totalBytes = 0;
        int64_t downloadBytes = 0;
        int64_t uploadBytes = 0;
        int64_t proxyBytes = 0;
        int64_t directBytes = 0;
        int64_t systemBytes = 0;
        int64_t rejectBytes = 0;
        int64_t connCount = 0;
        int64_t failCount = 0;
        double sharePercent = 0.0;

        // 实体基础筛选条件与关联维度（同步驱动取证检视与去向策略分布）
        DrillFilter entityDrill;
        std::string relatedDim = "host";

        std::vector<AggregateRow> inboundRows;
        std::vector<AggregateRow> relatedRows;
        std::vector<ConnectionEventRow> recentEvents;
    };

    struct TimelineCardLayout {
        bool isErr = false;
        bool isRej = false;
        bool isHist = false;
        std::wstring flowFull;
        std::vector<std::wstring> flowLines;
        bool flowTrunc = false;
        std::wstring routeFull;
        std::vector<std::wstring> routeLines;
        bool routeTrunc = false;
        std::wstring errFull;
        std::vector<std::wstring> errLines;
        bool errTrunc = false;
        int cardH = 0;
    };

    ViewHost& host_;
    bool visible_ = false;
    RECT bounds_{};

    HWND lv_ = nullptr;
    HWND lvRoute_ = nullptr;
    HWND editSearch_ = nullptr;
    bool suppressSearchChange_ = false;
    bool suppressLvNotify_ = false;

    // 几何缓存
    RECT rcMasterCard_{};
    RECT rcRouteCard_{};
    RECT rcRightTabDock_{};
    RECT rcRightTabs_[4]{};
    RECT rcTimelineViewport_{};
    RECT rcTimelineScrollTrack_{};
    RECT rcTimelineScrollThumb_{};
    RECT rcInspectorCard_{};
    RECT rcDimDock_{};
    RECT rcDimBtns_[7]{};
    RECT rcTreeBtn_{};
    RECT rcFlatBtn_{};
    RECT rcLimitBtn_{};
    RECT rcSearchBox_{};
    RECT rcSearchClear_{};
    RECT rcSearchSubmit_{};
    RECT rcBreadcrumbBar_{};
    std::vector<FilterChip> chips_;
    RECT rcActionBar_{};
    RECT rcRowActions_[4]{}; // 0=Drill, 1=Rule, 2=Watch, 3=Folder（位于左半区底部，明确作用于左侧选中项）

    // 右上子模块时间线滚动与命中状态
    int timelineScrollY_ = 0;
    int timelineContentH_ = 0;
    bool hoveredTimelineScroll_ = false;
    bool draggingTimelineThumb_ = false;
    int dragTimelineThumbOffsetY_ = 0;
    int lastItemChangedRow_ = -1;
    ULONGLONG lastItemChangedTick_ = 0;

    // 悬浮态
    int hoveredDim_ = -1;
    int hoveredMode_ = -1;
    bool hoveredLimit_ = false;
    bool hoveredSearchClear_ = false;
    bool hoveredSearchSubmit_ = false;
    int hoveredChip_ = -1;
    bool hoveredChipClose_ = false;
    int hoveredRouteTab_ = -1;
    int hoveredRowAction_ = -1;

    // 数据缓存
    bool dataIsTree_ = true;
    int dataDim_ = 0;
    uint64_t refreshGen_ = 0;
    std::shared_ptr<std::atomic<uint64_t>> latestRefreshGen_ = std::make_shared<std::atomic<uint64_t>>(0);
    uint64_t inspectorGen_ = 0;
    std::shared_ptr<std::atomic<uint64_t>> latestInspectorGen_ = std::make_shared<std::atomic<uint64_t>>(0);
    bool pendingSidePanelRefresh_ = true;
    bool pendingInspectorFetch_ = false;
    std::vector<AggregateRow> flatRows_;
    int64_t flatMaxTotalBytes_ = 1;
    int64_t flatMaxEventCount_ = 1;
    std::vector<ProcessTreeNode> treeNodes_;
    int64_t treeMaxTotalBytes_ = 1;
    int64_t treeMaxEventCount_ = 1;
    std::vector<FlatTreeItem> visibleTreeItems_;
    std::vector<std::string> rowKeys_;
    std::vector<AggregateRow> topOutbounds_;
    int64_t routeMaxTotalBytes_ = 1;
    int64_t routeMaxEventCount_ = 1;
    std::vector<std::string> routeKeys_;
    uint64_t timelineEventsVersion_ = 0;
    uint64_t cachedTimelineVersion_ = 0;
    int cachedTimelineInnerW_ = 0;
    UINT cachedTimelineDpi_ = 0;
    std::vector<TimelineCardLayout> cachedTimelineLayouts_;
    LeftRowSelection leftSel_{};
    InspectorData inspector_{};
    std::wstring dispBuf_;

    bool IsTreeActive() const;
    int CurrentLimitValue() const;
    std::string CurrentDimensionKey() const;
    std::vector<std::wstring> ActiveHighlightKeywordsW() const;
    bool HasActiveFilterBar() const;
    void UpdateSearchCueBanner();
    void SyncSearchBoxFromDrill();
    void CommitSearchToFilterChip(bool forceRefresh);
    void ClearSearchInputOnly();
    void LayoutInternal(const RECT& rc, bool deferChildRedraw, bool& outEditMoved, bool& outLvMoved, bool& outRouteMoved);
    void RelayoutAndRepaintMaster(bool forceEditRedraw = false, bool forceHeaderRedraw = false);
    void RequestDbRefreshInternal(bool includeSidePanels);
    void RequestMasterTableRefresh();
    void ResetSearchAutoExpandForQuery(const std::string& rawSearch);
    void ToggleTreeNodeExpanded(const std::string& processName);

    int CurrentRightTab() const;
    std::wstring RightTabLabel(int tabIdx) const;
    int ComputeInspectorCardHeight(HDC hdc, int cardW, int availH) const;
    const std::vector<AggregateRow>& ActiveRouteRows() const;
    const std::vector<ConnectionEventRow>& ActiveTimelineEvents() const;
    void UpdateColumnHeadersForCurrentDim();
    void UpdateRouteColumnHeaders();
    void RebuildVisibleTreeItems();
    void SortCurrentData();
    void SyncListView();
    void RecomputeRouteMaxMetrics();
    void SyncRouteList(bool resetScroll = false);
    void ClearInspectorState();
    void RebuildBreadcrumbChips(HDC hdc);
    void ShowLimitPopupMenu();
    void ClearLeftSelection();
    void SyncLeftSelectionFromList();
    void ApplyFilterForRow(int rowIdx);
    RowActionTarget BuildRowTarget(int rowIdx) const;
    bool IsRowActionEnabled(int actionIdx) const;
    bool IsChipInspected(const FilterChip& chip) const;
    void InspectLeftRow(int rowIdx);
    void InspectChipEntity(const FilterChip& chip);
    void InspectEntity(
        const std::string& dimKey,
        const std::string& entityName,
        const DrillFilter& entityDrill,
        bool fromChip,
        const std::optional<AggregateRow>& knownRow = std::nullopt,
        const std::string& childProc = {},
        const std::string& childHost = {},
        const std::string& childDestIp = {},
        int childDestPort = 0);
    void FetchInspectorAndRouteAsync(bool needSummary);
    void ClampTimelineScroll();
    void PaintActionBar(HDC hdc, Gdiplus::Graphics& g);
    void PaintRouteCard(HDC hdc, Gdiplus::Graphics& g);
    void PaintTimelineViewport(HDC hdc, Gdiplus::Graphics& g);
    void PaintInspector(HDC hdc, Gdiplus::Graphics& g);

    LRESULT OnCustomDraw(NMLVCUSTOMDRAW* cd);
    LRESULT OnRouteCustomDraw(NMLVCUSTOMDRAW* cd);
};

} // namespace tl
