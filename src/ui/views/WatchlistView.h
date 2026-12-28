#pragma once

#include "ViewContext.h"
#include <windows.h>
#include <string>
#include <vector>

namespace tl {

class WatchlistView {
public:
    static constexpr int kIdRulesList = 2301;
    static constexpr int kIdDetailList = 2302;
    static constexpr int kIdBtnAdd = 2310;
    static constexpr int kIdBtnEdit = 2311;
    static constexpr int kIdBtnDelete = 2312;
    static constexpr int kIdBtnResetPresets = 2313;
    static constexpr int kIdDetailSearch = 2314;

    explicit WatchlistView(ViewHost& host);
    ~WatchlistView();

    void CreateControls();
    void SetVisible(bool visible);
    void Layout(const RECT& rc);
    void ApplyThemeAndLanguage();
    void OnConfigUpdated();
    void InvalidateIcons();
    void SaveColumnWidths() const;

    void RequestDbRefresh();
    void RefreshLive();
    void FocusSearch();
    bool HandleEscape();
    bool HandleDeleteKey();

    void OpenNewRuleDialog(const WatchRule& prefill);

    void Paint(HDC hdc, Gdiplus::Graphics& g);
    bool HandleCommand(WORD id, WORD code, HWND ctl);
    bool HandleDrawItem(const DRAWITEMSTRUCT* dis);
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

    HWND lvRules_ = nullptr;
    HWND lvDetail_ = nullptr;
    HWND btnAdd_ = nullptr;
    HWND btnEdit_ = nullptr;
    HWND btnDelete_ = nullptr;
    HWND btnReset_ = nullptr;
    HWND editDetailSearch_ = nullptr;
    bool suppressSearchChange_ = false;
    bool suppressLvNotify_ = false;
    bool hasSavedRulesCols_ = false;
    bool hasSavedDetailCols_ = false;

    // 几何缓存（Layout 单一真相源，Paint 直接复用）
    RECT rcRulesCard_{};
    RECT rcBtnAdd_{};
    RECT rcDetailCard_{};
    RECT rcModeHist_{};
    RECT rcModeLive_{};
    RECT rcDetailSearchBox_{};
    RECT rcDetailSearchClear_{};

    // 悬浮状态
    int hoveredDetailMode_ = -1; // 0=History, 1=Live
    bool hoveredSearchClear_ = false;

    // 数据缓存
    std::vector<WatchStatRow> rules_;
    std::vector<std::string> ruleKeys_;
    std::vector<DetailedFlowRow> rawHistoryFlows_;
    std::vector<DetailedFlowRow> filteredHistoryFlows_;
    std::vector<LiveConnectionRow> filteredLiveFlows_;
    std::vector<std::string> detailKeys_;
    std::wstring dispBuf_;

    const WatchStatRow* FindSelectedRule() const;
    void SortRules();
    void SyncRulesList(const std::string& explicitSelectId = {});
    void RequestDetailRefresh();
    void FilterAndSortDetail();
    void SyncDetailList();
    void UpdateDetailHeaders();

    void EditSelectedRule();
    void ToggleRuleEnabled(const std::string& ruleId);
    void CloneRule(const std::string& ruleId);
    void DeleteSelectedRule();
    void ResetDefaultPresets();
    void ShowRuleContextMenu(int rowIdx, POINT screenPt);
    RowActionTarget BuildDetailRowTarget(int rowIdx) const;

    LRESULT OnRulesCustomDraw(NMLVCUSTOMDRAW* cd);
    LRESULT OnDetailCustomDraw(NMLVCUSTOMDRAW* cd);
};

} // namespace tl
