#pragma once

#include "ViewContext.h"
#include <windows.h>
#include <chrono>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace tl {

class ProcessProxyView {
public:
    static constexpr int kIdRulesList       = 2601;
    static constexpr int kIdEditSocksHost   = 2602;
    static constexpr int kIdEditSocksPort   = 2603;
    static constexpr int kIdBtnApplyGw      = 2604;
    static constexpr int kIdBtnTestGw       = 2605;
    static constexpr int kIdBtnElevate      = 2606;
    static constexpr int kIdBtnAddApp       = 2607;
    static constexpr int kIdBtnAddDir       = 2608;
    static constexpr int kIdBtnEdit         = 2609;
    static constexpr int kIdBtnDelete       = 2610;
    static constexpr int kIdBtnDownloadDrv  = 2611;
    static constexpr int kIdBtnRefreshDrv   = 2612;
    static constexpr int kIdGroupsList      = 2613;
    static constexpr int kIdBtnNewGroup     = 2614;
    static constexpr int kIdBtnImportGroup  = 2615;
    static constexpr int kIdBtnExportGroup  = 2616;
    static constexpr int kIdBtnStartDrv     = 2617;
    static constexpr int kIdEditSocksUser   = 2619;
    static constexpr int kIdEditSocksPass   = 2620;
    static constexpr int kIdEditDnsUpstream = 2621;
    static constexpr int kIdEditCustomCidrs = 2622;
    static constexpr int kIdLiveList        = 2623;
    static constexpr UINT_PTR kTimerAnimId  = 2690;

    explicit ProcessProxyView(ViewHost& host);
    ~ProcessProxyView();

    void CreateControls();
    void SetVisible(bool visible);
    void Layout(const RECT& rc);
    void ApplyThemeAndLanguage();
    void InvalidateIcons();
    void SaveColumnWidths() const;

    void LoadFromConfig();
    void SelectGroup(const std::string& groupId);
    void RefreshLive();
    bool HandleDeleteKey();

    void Paint(HDC hdc, Gdiplus::Graphics& g);
    bool HandleCommand(WORD id, WORD code, HWND ctl);
    bool HandleDrawItem(const DRAWITEMSTRUCT* dis);
    bool HandleCtlColorEdit(HDC hdc, HWND ctl, HBRUSH& outBrush);
    bool HandleNotify(const NMHDR* hdr, LRESULT& outResult);
    bool HandleMouseMove(POINT pt);
    void HandleMouseLeave();
    bool HandleLButtonDown(POINT pt);
    bool HandleSetCursor(POINT clientPt);
    bool HandleTimer(UINT_PTR timerId);

private:
    enum class BannerKind : int {
        None = 0,
        NoAdmin,
        DriverMissing,
        DriverStopped,
        TunConflict,
        DegradedOrFailOpen
    };

    ViewHost& host_;
    bool visible_ = false;
    RECT bounds_{};

    HWND lvGroups_ = nullptr;
    HWND lvRules_ = nullptr;
    HWND lvProxyLive_ = nullptr;
    HWND editHost_ = nullptr;
    HWND editPort_ = nullptr;
    HWND editSocksUser_ = nullptr;
    HWND editSocksPass_ = nullptr;
    HWND editDnsUpstream_ = nullptr;
    HWND editCustomCidrs_ = nullptr;
    HWND btnApplyGw_ = nullptr;
    HWND btnTestGw_ = nullptr;
    HWND btnElevate_ = nullptr;
    HWND btnDownloadDrv_ = nullptr;
    HWND btnStartDrv_ = nullptr;
    HWND btnRefreshDrv_ = nullptr;
    HWND btnNewGroup_ = nullptr;
    HWND btnImportGroup_ = nullptr;
    HWND btnExportGroup_ = nullptr;
    HWND btnAddApp_ = nullptr;
    HWND btnAddDir_ = nullptr;
    HWND btnEdit_ = nullptr;
    HWND btnDelete_ = nullptr;
    HWND tooltip_ = nullptr;
    bool tooltipToolsAdded_ = false;

    // 几何布局缓存（Layout 单一真相源，Paint 直接复用）
    RECT rcEngineCard_{};
    RECT rcStatusCard_{};
    RECT rcKpiCard_{};
    RECT rcConfigCard_{};
    int configDivY_ = 0;
    RECT rcGroupsCard_{};
    RECT rcRulesCard_{};
    RECT rcMasterToggle_{};
    RECT rcBanner_{};
    RECT rcBtnElevate_{};
    RECT rcBtnDownloadDrv_{};
    RECT rcBtnStartDrv_{};
    RECT rcBtnRefreshDrv_{};
    RECT rcBtnNewGroup_{};
    RECT rcBtnAddApp_{};
    RECT rcGwModeDock_{};
    RECT rcGwModeBtns_[2]{};     // 0=自动探测 Clash, 1=手动指定
    RECT rcHostBox_{};
    RECT rcPortBox_{};
    RECT rcTestResult_{};
    RECT rcAdvancedBtn_{};
    RECT rcTglBypassLan_{};
    RECT rcLanHit_{};
    int lanLblRight_ = 0;
    RECT rcTglLocalSniff_{};
    RECT rcSniffHit_{};
    int sniffLblRight_ = 0;
    int policyDivX_ = 0;
    RECT rcFailPolicyDock_{};
    RECT rcFailPolicyBtns_[2]{}; // 0=Fail-Closed, 1=Fail-Open
    RECT rcRow2Meta_{};
    RECT rcAdvancedPanel_{};
    RECT rcSocksUserBox_{};
    RECT rcSocksPassBox_{};
    RECT rcSocksPassEye_{};
    RECT rcDnsUpstreamBox_{};
    RECT rcCustomCidrsBox_{};
    RECT rcSocksUserTip_{};
    RECT rcSocksPassTip_{};
    RECT rcDnsUpstreamTip_{};
    RECT rcCustomCidrsTip_{};
    RECT rcKpiStrip_{};
    RECT rcKpiCards_[4]{};
    RECT rcListenersBar_{};
    RECT rcLiveFilterDock_{};
    RECT rcLiveFilterBtns_[3]{}; // 0=All, 1=TCP, 2=UDP
    RECT rcLivePauseBtn_{};

    // 状态、遥测与草稿
    ProcessProxyConfig draft_{};
    ProcessProxyStats stats_{};
    ProcessProxyTelemetrySnapshot telemetry_{};
    ClashCoreInfo clashCoreInfo_{};
    std::vector<std::string> clashProxyGroups_;
    std::string selectedGroupId_;
    std::vector<size_t> visibleRuleIndices_;
    bool suppressEditChange_ = false;
    bool suppressGroupNotify_ = false;
    bool testingGateway_ = false;
    bool startingDriver_ = false;
    bool togglingMaster_ = false;
    bool fetchingClashGroups_ = false;
    bool advancedExpanded_ = false;
    bool socksPassVisible_ = false;
    uint64_t lastConfigVersion_ = 0;
    uint64_t lastTelemetryHash_ = 0;
    std::wstring testResultText_;
    bool testResultOk_ = false;
    std::wstring dispBuf_;

    int hoveredToggle_ = -1;     // 0=Master, 1=BypassLan, 2=LocalSniff
    int hoveredGwMode_ = -1;     // 0=Auto, 1=Manual
    int hoveredFailPolicy_ = -1; // 0=FailClosed, 1=FailOpen
    bool hoveredAdvanced_ = false;
    bool hoveredPassEye_ = false;
    bool hoveredKpiCard_ = false;

    // A 区双态：策略分组规则列表 <-> 被代理进程透明转发实时连接表
    bool showingLive_ = false;
    int liveFilter_ = 0; // 0=All, 1=TCP, 2=UDP
    bool livePaused_ = false;
    int hoveredLiveFilter_ = -1;
    bool hoveredLivePause_ = false;
    int64_t liveNowEpochSec_ = 0;
    SortState liveSort_{ -1, false };
    bool suppressLiveNotify_ = false;
    std::vector<LiveConnectionRow> liveSnapshot_;
    std::vector<LiveConnectionRow> filteredLiveRows_;
    std::vector<std::string> liveRowKeys_;

    struct ToggleAnim {
        float from = 0.0f;
        float to = 1.0f;
        std::chrono::steady_clock::time_point start;
    };
    std::unordered_map<std::string, ToggleAnim> toggleAnims_;
    bool animTimerActive_ = false;

    void InitTooltip();
    void SyncTooltips();
    BannerKind DetermineBannerKind() const;
    uint64_t ComputeTelemetryHash() const;
    void StartToggleAnim(const std::string& key, bool prevOn, bool nextOn);
    float GetToggleProgress(const std::string& key, bool currentOn) const;
    void StopAnimTimer();
    void CopyGroupClashYamlAt(int groupIdx);
    int SuggestPortForGroupIndex(int groupIdx) const;
    std::vector<int> CollectOccupiedPortsExcept(const std::string& excludeGroupId) const;
    void FetchClashGroupsAsync(bool forceRefresh);

    const ProcessProxyGroup* FindSelectedGroup() const;
    size_t CountRulesInGroup(const std::string& groupId) const;
    void EnsureValidSelectedGroup();
    void UpdateEditEnableState();
    void SyncGroupsList(const std::string& selectGroupId = {});
    void SyncRulesList(const std::string& selectRuleId = {});
    void ShowLiveConnectionsView();
    void ShowGroupRulesView(const std::string& groupId);
    void RefreshProxyLiveConnections(bool force = false);
    void ApplyLiveFilterAndSort();
    void SyncLiveListView();
    void PaintLiveAreaHeader(HDC hdc, Gdiplus::Graphics& g, int rHdrH);
    void ToggleMasterEnabled();
    void SaveGatewaySettings();
    void RunTestGatewayAsync();
    void OpenDriverDownloadPage();
    void StartDriverServiceAsync();
    void RefreshDriverDetection();

    void OpenNewGroupDialog();
    int FindGroupIndexById(const std::string& groupId) const;
    int FindVisibleRuleIndexById(const std::string& ruleId) const;
    void EditGroupAt(int groupIdx);
    void ToggleGroupAt(int groupIdx);
    void DeleteGroupAt(int groupIdx);
    void ShowGroupContextMenu(int groupIdx, POINT screenPt);
    void ShowExportGroupMenu();
    void ExportGroupsToFile(const std::vector<std::string>& groupIds, const std::wstring& defaultFileName);
    void ImportGroupsFromFile();

    void OpenAddAppDialog();
    void OpenAddDirPicker();
    void EditRuleAt(int visibleRowIdx);
    void EditSelectedRule();
    void ToggleRuleAt(int visibleRowIdx);
    void OpenRuleRootDirectory(int visibleRowIdx);
    void MoveRuleToGroup(int visibleRowIdx, const std::string& targetGroupId);
    void DeleteRuleAt(int visibleRowIdx);
    void DeleteSelectedRule();
    void ShowRuleContextMenu(int visibleRowIdx, POINT screenPt);

    LRESULT OnGroupsCustomDraw(NMLVCUSTOMDRAW* cd);
    LRESULT OnRulesCustomDraw(NMLVCUSTOMDRAW* cd);
};

} // namespace tl
