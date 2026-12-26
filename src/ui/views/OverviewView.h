#pragma once

#include "ViewContext.h"
#include "../widgets/SparklineChart.h"
#include "../widgets/TrendBarChart.h"
#include <windows.h>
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
    void SaveColumnWidths() const;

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
    struct KpiSlot {
        RECT rect{};
        std::string scopeKey;
        std::wstring title;
        int64_t totalBytes = 0;
        int64_t downBytes = 0;
        int64_t upBytes = 0;
        double sharePct = 0.0;
        bool clickable = true;
    };

    ViewHost& host_;
    bool visible_ = false;
    RECT bounds_{};

    HWND lvTopProc_ = nullptr;
    HWND lvLive_ = nullptr;
    HWND btnViewAllProc_ = nullptr;
    HWND btnViewAllLive_ = nullptr;

    // 几何缓存
    RECT rcKpiStrip_{};
    std::vector<KpiSlot> kpiSlots_;
    RECT rcLiveHero_{};
    RECT rcLiveSpark_{};
    RECT rcTrendCard_{};
    RECT rcTrendPlot_{};
    RECT rcProcCard_{};
    RECT rcBtnViewAllProc_{};
    RECT rcLiveListCard_{};
    RECT rcBtnViewAllLive_{};

    // 数据缓存
    OverviewStats stats_{};
    LiveSummary liveSummary_{};
    std::vector<RateSample> rateHistory_;
    std::vector<LiveConnectionRow> liveConns_;
    std::vector<std::string> liveKeys_;

    std::vector<HourlyTrendPoint> trendPoints_;
    bool trendHourly_ = false;
    std::vector<TrendBarChart::BarHit> trendHits_;

    std::vector<AggregateRow> topProcs_;
    std::vector<std::string> topProcKeys_;
    bool suppressLvNotify_ = false;

    // 悬浮态
    int hoveredKpi_ = -1;
    int hoveredLiveSpark_ = -1;
    int hoveredTrendIdx_ = -1;
    std::wstring dispBuf_;

    void RebuildKpiSlots();
    void SyncTopProcList();
    void SyncLiveList();
    void FitAllTableColumns();
    void PaintKpiStrip(HDC hdc, Gdiplus::Graphics& g);
    void PaintLiveHeroCard(HDC hdc, Gdiplus::Graphics& g);
    void PaintTrendCard(HDC hdc, Gdiplus::Graphics& g);
    void PaintBottomHeaders(HDC hdc, Gdiplus::Graphics& g);

    LRESULT OnTopProcCustomDraw(NMLVCUSTOMDRAW* cd);
    LRESULT OnLiveCustomDraw(NMLVCUSTOMDRAW* cd);
};

} // namespace tl
