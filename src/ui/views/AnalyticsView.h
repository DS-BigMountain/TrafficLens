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
    void InvalidateIcons();
    void SaveColumnWidths() const;

    void RequestDbRefresh();
    void InspectExternalDrill(const DrillFilter& drill);
    void FocusSearch();
    bool HandleEscape();
    bool HandleTimer(UINT_PTR timerId);

    void Paint(HDC hdc, Gdiplus::Graphics& g);
    bool HandleCommand(WORD id, WORD code, HWND ctl);
    bool HandleCtlColorEdit(HDC hdc, HWND ctl, HBRUSH& outBrush);
    bool HandleNotify(const NMHDR* hdr, LRESULT& outResult);
    bool HandleMouseMove(POINT pt);
    void HandleMouseLeave();
    bool HandleLButtonDown(POINT pt);
    bool HandleLButtonDblClk(POINT pt);
    bool HandleRButtonDown(POINT pt);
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

    struct InspSubHit {
        RECT rowRect{};
        RECT filterBtnRect{};
        int index = -1;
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
        std::string selectedOutboundFilter;
        std::wstring relatedTitle;

        std::vector<AggregateRow> inboundRows;
        std::vector<AggregateRow> outboundRows;
        std::vector<AggregateRow> relatedRows;
        std::vector<ConnectionEventRow> recentEvents;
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
    RECT rcTabOutbound_{};
    RECT rcTabHost_{};
    RECT rcInspectorCard_{};
    RECT rcInspScrollArea_{};
    RECT rcInspClearOutbound_{};
    RECT rcDimDock_{};
    RECT rcDimBtns_[7]{};
    RECT rcTreeBtn_{};
    RECT rcFlatBtn_{};
    RECT rcLimitBtn_{};
    RECT rcSearchBox_{};
    RECT rcSearchClear_{};
    RECT rcBreadcrumbBar_{};
    std::vector<FilterChip> chips_;
    RECT rcActionBar_{};
    RECT rcRowActions_[4]{}; // 0=Drill, 1=Rule, 2=Watch, 3=Folder（位于左半区底部，明确作用于左侧选中项）

    // 取证检视滚动与命中热区（视口坐标系）
    int inspScrollY_ = 0;
    int inspContentH_ = 0;
    int selectedInspRelated_ = -1;
    int lastItemChangedRow_ = -1;
    ULONGLONG lastItemChangedTick_ = 0;
    std::vector<InspSubHit> inspOutboundHits_;
    std::vector<InspSubHit> inspRelatedHits_;

    // 悬浮态
    int hoveredDim_ = -1;
    int hoveredMode_ = -1;
    bool hoveredLimit_ = false;
    bool hoveredSearchClear_ = false;
    int hoveredChip_ = -1;
    bool hoveredChipClose_ = false;
    int hoveredRouteTab_ = -1;
    int hoveredRowAction_ = -1;
    int hoveredInspOutbound_ = -1;
    bool hoveredInspOutboundBtn_ = false;
    int hoveredInspRelated_ = -1;
    bool hoveredInspRelatedBtn_ = false;
    bool hoveredInspClearOb_ = false;

    // 数据缓存
    bool dataIsTree_ = true;
    int dataDim_ = 0;
    uint64_t refreshGen_ = 0;
    std::shared_ptr<std::atomic<uint64_t>> latestRefreshGen_ = std::make_shared<std::atomic<uint64_t>>(0);
    bool pendingSidePanelRefresh_ = true;
    bool pendingInspectorFetch_ = false;
    std::vector<AggregateRow> flatRows_;
    int64_t flatMaxTotalBytes_ = 1;
    int64_t flatMaxEventCount_ = 1;
    std::vector<ProcessTreeNode> treeNodes_;
    std::vector<FlatTreeItem> visibleTreeItems_;
    std::vector<std::string> rowKeys_;
    std::vector<AggregateRow> topOutbounds_;
    std::vector<AggregateRow> topHosts_;
    std::vector<std::string> routeKeys_;
    LeftRowSelection leftSel_{};
    InspectorData inspector_{};
    std::wstring dispBuf_;

    bool IsTreeActive() const;
    int CurrentLimitValue() const;
    std::string CurrentDimensionKey() const;
    bool HasActiveFilterBar() const;
    void LayoutInternal(const RECT& rc, bool deferChildRedraw, bool& outEditMoved, bool& outLvMoved, bool& outRouteMoved);
    void RelayoutAndRepaintMaster(bool forceEditRedraw = false, bool forceHeaderRedraw = false);
    void RequestDbRefreshInternal(bool includeSidePanels);
    void RequestMasterTableRefresh();
    void ResetSearchAutoExpandForQuery(const std::string& rawSearch);
    void ToggleTreeNodeExpanded(const std::string& processName);

    const std::vector<AggregateRow>& ActiveRouteRows() const;
    void UpdateColumnHeadersForCurrentDim();
    void RebuildVisibleTreeItems();
    void SortCurrentData();
    void SyncListView();
    void SyncRouteList();
    void RebuildBreadcrumbChips(HDC hdc);
    void ShowLimitPopupMenu();
    void ClearLeftSelection();
    void SyncLeftSelectionFromList();
    void ApplyFilterForRow(int rowIdx);
    void FilterByRelatedItem(int relIdx);
    void FilterByOutboundItem(int obIdx);
    RowActionTarget BuildRowTarget(int rowIdx) const;
    RowActionTarget BuildRelatedRowTarget(int relIdx) const;
    RowActionTarget BuildOutboundRowTarget(int obIdx) const;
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
    void FetchInspectorRelatedAsync();
    void ClampInspectorScroll();
    void PaintActionBar(HDC hdc, Gdiplus::Graphics& g);
    void PaintRouteCard(HDC hdc, Gdiplus::Graphics& g);
    void PaintInspector(HDC hdc, Gdiplus::Graphics& g);

    LRESULT OnCustomDraw(NMLVCUSTOMDRAW* cd);
    LRESULT OnRouteCustomDraw(NMLVCUSTOMDRAW* cd);
};

} // namespace tl
