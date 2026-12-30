#pragma once

#include "ViewContext.h"
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace tl {

class LiveConnectionsView {
public:
    static constexpr int kIdList = 2201;
    static constexpr int kIdSearchEdit = 2202;
    static constexpr int kIdSearchTimer = 2290;

    explicit LiveConnectionsView(ViewHost& host);
    ~LiveConnectionsView();

    void CreateControls();
    void SetVisible(bool visible);
    void Layout(const RECT& rc);
    void ApplyThemeAndLanguage();
    void OnConfigUpdated();
    void InvalidateIcons();
    void SaveColumnWidths() const;

    void RequestDbRefresh(bool isPeriodicPoll = false);
    void RefreshLive(bool forceWhenPaused = false);
    void TogglePause();
    void FocusSearch();
    bool HandleEscape();
    bool HandleReturnKey();
    bool HandleCopyKey();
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
    bool HandleRButtonDown(POINT pt);
    bool HandleMouseWheel(POINT clientPt, int wheelDelta);
    bool HandleSetCursor(POINT clientPt);

private:
    struct LogWrappedLine {
        size_t start = 0;
        size_t end = 0;
    };

    struct LogTextPos {
        int row = -1;
        size_t offset = 0;
        bool IsValid() const { return row >= 0; }
        bool operator==(const LogTextPos& o) const { return row == o.row && offset == o.offset; }
        bool operator!=(const LogTextPos& o) const { return !(*this == o); }
        bool operator<(const LogTextPos& o) const { return (row != o.row) ? (row < o.row) : (offset < o.offset); }
    };

    struct LogFilterChip {
        RECT rect{};
        RECT bodyRect{};
        RECT closeRect{};
        std::string field;
        std::string rawValue;
        std::wstring label;
    };

    ViewHost& host_;
    bool visible_ = false;
    RECT bounds_{};

    HWND lv_ = nullptr;
    HWND editSearch_ = nullptr;
    bool suppressSearchChange_ = false;
    bool suppressLvNotify_ = false;

    // 共享顶部切换与卡片几何缓存
    RECT rcTableCard_{};
    RECT rcTabDock_{};
    RECT rcTabBtns_[2]{}; // 0=日志, 1=实时连接
    RECT rcToolbarArea_{};
    RECT rcSearchBox_{};
    RECT rcSearchClear_{};
    RECT rcSearchSubmit_{};

    // 实时连接工具栏几何缓存
    RECT rcPauseBtn_{};
    RECT rcLiveCount_{};

    // 统一日志工具栏、筛选条、视口与底部操作栏几何缓存
    RECT rcLogLevelDock_{};
    RECT rcLogLevelBtns_[5]{}; // ALL, DEBUG, INFO, WARNING, ERROR
    RECT rcLogPauseBtn_{};
    RECT rcLogOrderBtn_{};
    RECT rcLogRestoreBtn_{};
    RECT rcLogClearBtn_{};
    RECT rcBreadcrumbBar_{};
    std::vector<LogFilterChip> logChips_;
    RECT rcLogsViewport_{};
    RECT rcLogsScrollTrack_{};
    RECT rcLogsScrollThumb_{};
    RECT rcActionBar_{};
    RECT rcRowActions_[3]{}; // 0=Copy, 1=Rule, 2=Watch

    // 悬浮态
    int hoveredTab_ = -1;
    bool hoveredPause_ = false;
    bool hoveredSearchClear_ = false;
    bool hoveredSearchSubmit_ = false;
    int hoveredLogLevel_ = -1;
    int hoveredLogBtn_ = -1; // 0=pause, 1=order, 2=restore, 3=clear
    int hoveredChip_ = -1;
    bool hoveredChipClose_ = false;
    int hoveredLogRow_ = -1;
    int hoveredRowAction_ = -1;

    // 实时连接数据缓存
    std::vector<LiveConnectionRow> rawSnapshot_;
    std::vector<LiveConnectionRow> filteredRows_;
    std::vector<std::string> rowKeys_;
    int64_t nowEpochSec_ = 0;
    std::wstring dispBuf_;

    // 统一日志数据与滚动/选区状态
    uint64_t refreshGen_ = 0;
    std::shared_ptr<std::atomic<uint64_t>> latestRefreshGen_ = std::make_shared<std::atomic<uint64_t>>(0);
    int logsScrollY_ = 0;
    int logsContentH_ = 0;
    int logLayoutWidth_ = 0;
    int logLineH_ = 18;
    int logHeaderH_ = 21;
    int logPadTop_ = 7;
    int selectedLogRow_ = -1;
    bool draggingLogThumb_ = false;
    int dragLogThumbOffsetY_ = 0;
    bool draggingLogText_ = false;
    bool logsLockedByClick_ = false;
    bool logsHasPendingUpdates_ = false;
    LogTextPos logSelAnchor_{};
    LogTextPos logSelCaret_{};
    uint64_t lastFetchedLogSeq_ = 0;
    uint64_t inFlightLogSeq_ = 0;
    bool cachedLogsStreamConnected_ = false;
    std::vector<ProxyLogEntry> logEntries_;
    std::vector<std::wstring> logRowTextsW_;
    std::vector<std::vector<LogWrappedLine>> logRowLines_;
    std::vector<int> logRowTops_;
    std::vector<int> logRowHeights_;

    bool IsLogsTab() const;
    std::string& ActiveSearchRef() const;
    void UpdateSearchCueBanner();
    void SyncSearchBoxFromState();
    void SwitchTab(int nextTab);

    void ApplyFilterAndSort();
    void SyncListView();

    // 统一日志视图内部方法
    std::vector<std::wstring> ActiveLogHighlightKeywordsW() const;
    bool HasActiveLogFilterBar() const;
    void CommitLogSearchToFilterChip(bool forceRefresh);
    void ClearSearchInputOnly();
    void RebuildLogBreadcrumbChips(HDC hdc);
    void RequestLogsRefresh(bool preserveScroll = true, bool isLiveAutoPoll = false, bool forceOverview = false);
    void RequestOverviewOnlyAsync();
    void RebuildLogRowLayout();
    void ClampLogsScroll();
    bool IsLogsAtNewestEdge() const;
    bool IsLogsAutoUpdateHeld() const;
    void UnlockLogsLiveAndCatchUp();
    void ClearLogTextSelection();
    bool HasLogTextSelection() const;
    std::wstring GetSelectedLogTextW() const;
    LogTextPos HitTestLogTextPos(POINT pt) const;
    void SelectLogWordAt(POINT pt);
    void CopyLogSelectionToClipboard();
    int HitTestLogRow(POINT pt) const;
    RECT LogRowViewportRect(int rowIdx) const;
    RowActionTarget BuildLogRowTarget(int idx) const;
    bool IsLogActionEnabled(int actionIdx) const;
    void ShowLogRowContextMenu(int idx, POINT screenPt);
    void CopyLogEntryToClipboard(const ProxyLogEntry& e);
    void CopyLogRowToClipboard(int idx);
    void PaintLogsToolbar(HDC hdc, Gdiplus::Graphics& g);
    void PaintLogsBreadcrumbs(HDC hdc, Gdiplus::Graphics& g);
    void PaintLogsViewport(HDC hdc, Gdiplus::Graphics& g);
    void PaintLogsActionBar(HDC hdc, Gdiplus::Graphics& g);
    void PaintConnectionsToolbar(HDC hdc, Gdiplus::Graphics& g);
};

} // namespace tl
