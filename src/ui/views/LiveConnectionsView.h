#pragma once

#include "ViewContext.h"
#include "../widgets/SparklineChart.h"
#include <windows.h>
#include <string>
#include <vector>

namespace tl {

class LiveConnectionsView {
public:
    static constexpr int kIdList = 2201;
    static constexpr int kIdSearchEdit = 2202;

    explicit LiveConnectionsView(ViewHost& host);
    ~LiveConnectionsView();

    void CreateControls();
    void SetVisible(bool visible);
    void Layout(const RECT& rc);
    void ApplyThemeAndLanguage();
    void InvalidateIcons();
    void SaveColumnWidths() const;

    void RefreshLive(bool forceWhenPaused = false);
    void TogglePause();
    void FocusSearch();
    bool HandleEscape();

    void Paint(HDC hdc, Gdiplus::Graphics& g);
    bool HandleCommand(WORD id, WORD code, HWND ctl);
    bool HandleCtlColorEdit(HDC hdc, HWND ctl, HBRUSH& outBrush);
    bool HandleNotify(const NMHDR* hdr, LRESULT& outResult);
    bool HandleMouseMove(POINT pt);
    void HandleMouseLeave();
    bool HandleLButtonDown(POINT pt);
    bool HandleSetCursor(POINT clientPt);

private:
    ViewHost& host_;
    bool visible_ = false;
    RECT bounds_{};

    HWND lv_ = nullptr;
    HWND editSearch_ = nullptr;
    bool suppressSearchChange_ = false;
    bool suppressLvNotify_ = false;
    bool hasSavedColWidths_ = false;

    // 区域缓存
    RECT rcHeroCard_{};
    RECT rcSparkPlot_{};
    RECT rcPauseBtn_{};
    RECT rcTableCard_{};
    RECT rcFilterDock_{};
    RECT rcFilterBtns_[6]{};
    RECT rcRemoteHint_{};
    RECT rcSearchBox_{};
    RECT rcSearchClear_{};

    // 悬浮态
    bool hoveredPause_ = false;
    bool hoveredRemoteHint_ = false;
    int hoveredFilter_ = -1;
    bool hoveredSearchClear_ = false;
    int hoveredSparkSlot_ = -1;

    // 数据缓存
    std::vector<RateSample> rateHistory_;
    std::vector<LiveConnectionRow> rawSnapshot_;
    std::vector<LiveConnectionRow> filteredRows_;
    std::vector<std::string> rowKeys_;
    int64_t nowEpochSec_ = 0;
    int64_t totalDownBps_ = 0;
    int64_t totalUpBps_ = 0;
    int remoteFlowCount_ = 0;
    int activeHotspotDeviceCount_ = 0;
    std::wstring dispBuf_;

    static std::string FormatTargetEndpoint(const LiveConnectionRow& c);
    static std::string FormatClientCell(const LiveConnectionRow& c);
    void ApplyFilterAndSort();
    void SyncListView();
    RowActionTarget BuildRowTarget(int rowIdx) const;
    LRESULT OnCustomDraw(NMLVCUSTOMDRAW* cd);
};

} // namespace tl
