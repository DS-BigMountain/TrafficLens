#pragma once

#include "ViewContext.h"
#include "../widgets/TrendBarChart.h"
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace tl {

class OverviewView {
public:
    static constexpr int kIdTopProcList = 2001;
    static constexpr int kIdLiveList = 2003;
    static constexpr int kIdBtnViewAllProc = 2010;
    static constexpr int kIdBtnViewAllLive = 2012;

    explicit OverviewView(ViewHost& host);
    ~OverviewView();

    void CreateControls();
    void SetVisible(bool visible);
    void Layout(const RECT& rc);
    void ApplyThemeAndLanguage();
    void OnConfigUpdated();
    void InvalidateIcons();

    void RequestDbRefresh();
    void RefreshLive();

    void Paint(HDC hdc, Gdiplus::Graphics& g);
    bool HandleCommand(WORD id, WORD code, HWND ctl);
    bool HandleDrawItem(const DRAWITEMSTRUCT* dis);
    bool HandleNotify(const NMHDR* hdr, LRESULT& outResult);
    bool HandleMouseMove(POINT pt);
    void HandleMouseLeave();
    bool HandleLButtonDown(POINT pt);
    bool HandleSetCursor(POINT clientPt);

private:
    ViewHost& host_;
    bool visible_ = false;
    RECT bounds_{};

    HWND lvTopProc_ = nullptr;
    HWND lvLive_ = nullptr;
    HWND btnViewAllProc_ = nullptr;
    HWND btnViewAllLive_ = nullptr;

    // 几何缓存
    RECT rcTrendCard_{};
    RECT rcTrendPlot_{};
    RECT rcProcCard_{};
    RECT rcBtnViewAllProc_{};
    RECT rcLiveListCard_{};
    RECT rcBtnViewAllLive_{};

    // 数据缓存
    uint64_t refreshGen_ = 0;
    std::shared_ptr<std::atomic<uint64_t>> latestRefreshGen_ = std::make_shared<std::atomic<uint64_t>>(0);
    LiveSummary liveSummary_{};
    std::vector<LiveConnectionRow> liveConns_;
    std::vector<std::string> liveKeys_;

    std::vector<HourlyTrendPoint> trendPoints_;
    bool trendHourly_ = false;
    std::vector<TrendBarChart::BarHit> trendHits_;

    std::vector<AggregateRow> topProcs_;
    std::vector<std::string> topProcKeys_;
    bool suppressLvNotify_ = false;

    // 悬浮态
    int hoveredTrendIdx_ = -1;
    std::wstring dispBuf_;

    void SyncTopProcList();
    void SyncLiveList();
    void FitAllTableColumns();
    void PaintTrendCard(HDC hdc, Gdiplus::Graphics& g);
    void PaintBottomHeaders(HDC hdc, Gdiplus::Graphics& g);

    LRESULT OnTopProcCustomDraw(NMLVCUSTOMDRAW* cd);
    LRESULT OnLiveCustomDraw(NMLVCUSTOMDRAW* cd);
};

} // namespace tl
