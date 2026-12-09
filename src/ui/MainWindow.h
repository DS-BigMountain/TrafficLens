#pragma once

#include "../common/Types.h"
#include "../services/ProxyRuleGenerator.h"
#include "../services/TelemetryCoordinator.h"
#include "Theme.h"
#include <windows.h>
#include <commctrl.h>
#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace tl {

struct SortState {
    int column = -1;
    bool ascending = false;
};

// 主窗口销毁收起至托盘后保留的轻量视图状态
struct UiSessionState {
    int activeNav = 0;           // 0=Overview, 1=Audit, 2=Watchlist, 3=Settings
    std::string scope = "PROXY"; // ALL, PROXY, DIRECT, SYSTEM
    int rangeIndex = 2;          // 0=Today, 1=7d, 2=30d, 3=All, 4=Custom
    SYSTEMTIME customStart{};
    SYSTEMTIME customEnd{};
    int overviewMode = 0;        // 0=Combined, 1=Process, 2=Host
    int overviewLimitIndex = 1;  // 0=10, 1=20, 2=50, 3=100, 4=All
    std::wstring overviewSearch;
    std::wstring liveDownSearch;
    std::wstring liveUpSearch;
    int auditDim = 0;            // 0=process,1=host,2=dest_ip,3=dest_port,4=rule,5=outbound,6=live
    std::wstring auditSearch;
    std::string selectedWatchRuleId;
    std::unordered_set<std::string> expandedProcesses;
    std::unordered_map<int, SortState> sortStates;
};

class MainWindow {
public:
    MainWindow(
        HINSTANCE hInst,
        TelemetryCoordinator& coordinator,
        UiSessionState& sessionState,
        std::function<bool()> isExplicitExit,
        std::function<void()> onHiddenToTray,
        std::function<void()> onQuitRequested);
    ~MainWindow();

    bool CreateAndShow();
    void BringToFront();
    void ForceClose();
    HWND Handle() const { return hwnd_; }

private:
    static constexpr UINT_PTR TIMER_UI_REFRESH = 1;
    static constexpr UINT_PTR TIMER_SEARCH_DEBOUNCE = 2;
    static constexpr UINT WM_APP_DB_RESULT = WM_APP + 201;
    static constexpr UINT WM_APP_TEST_CONN_RESULT = WM_APP + 202;
    static constexpr UINT WM_APP_ICONS_READY = WM_APP + 203;

    enum ControlId : int {
        IDC_REFRESH_BTN = 1002,
        IDC_EXPORT_BTN  = 1003,
        IDC_OV_SEARCH   = 1004,
        IDC_LIVE_DOWN_SEARCH = 1005,
        IDC_LIVE_UP_SEARCH   = 1006,

        IDC_LV_OV_COMBINED  = 1101,
        IDC_LV_OV_SINGLE    = 1102,
        IDC_LV_LIVE_DOWN    = 1103,
        IDC_LV_LIVE_UP      = 1104,
        IDC_LV_AUDIT        = 1105,
        IDC_LV_LIVE_CONN    = 1106,
        IDC_LV_WATCH_RULES  = 1107,
        IDC_LV_WATCH_DETAIL = 1108,

        IDC_AUDIT_SEARCH     = 1201,
        IDC_AUDIT_LIVE_COUNT = 1202,

        IDC_WATCH_ADD_BTN  = 1301,
        IDC_WATCH_EDIT_BTN = 1302,
        IDC_WATCH_DEL_BTN  = 1303,

        IDC_SET_ELEVATE_BTN      = 1405,
        IDC_SET_HOST_EDIT        = 1408,
        IDC_SET_PORT_EDIT        = 1409,
        IDC_SET_SECRET_EDIT      = 1410,
        IDC_SET_TEST_BTN         = 1411,
        IDC_SET_MANUAL_DATE      = 1414,
        IDC_SET_MANUAL_PRUNE_BTN = 1415,
        IDC_SET_SAVE_BTN         = 1416,
        IDC_SET_OPEN_DIR_BTN     = 1417,
        IDC_SET_CLEAR_DB_BTN     = 1418,

        // 右键菜单 & 限额菜单命令
        IDM_CTX_CLASH_DIRECT  = 3001,
        IDM_CTX_CLASH_REJECT  = 3002,
        IDM_CTX_RULE_BUILDER  = 3003,
        IDM_CTX_ADD_WATCH     = 3004,
        IDM_CTX_OPEN_PROC_DIR = 3005,
        IDM_CTX_COPY_NAME     = 3006,

        IDM_LIMIT_BASE = 3100 // 3100..3104
    };

    struct FlatTreeItem {
        bool isParent = true;
        size_t parentIdx = 0;
        size_t childIdx = 0;
    };

    // 自绘交互热区
    struct ClickRegion {
        RECT rect{};
        int kind = 0; // 1=NavTab, 2=ScopeTile, 3=OvMode, 4=AuditDim, 5=RangeSeg, 6=OvLimitPill, 8=ClearOvSearch, 9=ClearAuditSearch, 10=SetLang, 11=SetAutostart, 12=SetMinTray, 13=SetProbe, 14=SetEndpoint, 15=SetAutoPrune, 16=SetDateCal, 17=ClearLiveDownSearch, 18=ClearLiveUpSearch
        int index = 0;
        std::string tag;
    };

    struct AsyncDbPayload {
        uint64_t generation = 0;
        int nav = 0;
        int ovMode = 0;
        int auditDim = 0;
        OverviewStats overview;
        std::vector<ProcessTreeNode> ovTree;
        std::vector<AggregateRow> ovSingle;
        std::vector<AggregateRow> auditRows;
        std::vector<WatchStatRow> watchRows;
        std::vector<DetailedFlowRow> watchDetails;
    };

    GdiplusGuard gdiplusGuard_;
    HINSTANCE hInst_ = nullptr;
    TelemetryCoordinator& coordinator_;
    UiSessionState& state_;
    std::function<bool()> isExplicitExit_;
    std::function<void()> onHiddenToTray_;
    std::function<void()> onQuitRequested_;

    HWND hwnd_ = nullptr;
    HIMAGELIST rowHeightImgList_ = nullptr;
    UiResources res_;

    // 子控件句柄
    HWND btnRefresh_ = nullptr, btnExport_ = nullptr;
    // 概览页控件
    HWND edtOvSearch_ = nullptr, edtLiveDownSearch_ = nullptr, edtLiveUpSearch_ = nullptr;
    HWND lvOvCombined_ = nullptr, lvOvSingle_ = nullptr, lvLiveDown_ = nullptr, lvLiveUp_ = nullptr;

    HWND edtSearch_ = nullptr, lblLiveCount_ = nullptr;
    HWND lvAudit_ = nullptr, lvLiveConn_ = nullptr;

    HWND btnWatchAdd_ = nullptr, btnWatchEdit_ = nullptr, btnWatchDel_ = nullptr;
    HWND lvWatchRules_ = nullptr, lvWatchDetail_ = nullptr;

    HWND btnElevate_ = nullptr;
    HWND edtSetHost_ = nullptr, edtSetPort_ = nullptr, edtSetSecret_ = nullptr, btnTestConn_ = nullptr;
    HWND edtSetManualDate_ = nullptr, btnManualPrune_ = nullptr;
    HWND btnSaveSet_ = nullptr, btnOpenDir_ = nullptr, btnClearDb_ = nullptr;

    // 设置页统一自绘控件状态
    int setLangIdx_ = 0;         // 0=zh-CN, 1=en-US
    bool setAutostart_ = false;
    bool setMinTray_ = true;
    int setProbeIdx_ = 0;        // 0=ProxyOnly, 1=EtwOnly, 2=Dual
    bool setProxyTcp_ = false;   // false=AutoNamedPipe, true=ManualTcp
    int setAutoPruneIdx_ = 0;    // 0..5 -> 0,7,30,90,180,365
    SYSTEMTIME setManualDate_{};
    std::wstring setTestResultText_;
    int setTestResultState_ = 0; // 0=idle, 1=testing, 2=ok, 3=fail
    std::wstring setStatusText_;
    bool setStatusOk_ = false;
    bool setDirty_ = false;
    HWND focusedEdit_ = nullptr;

    // 布局几何缓存
    std::vector<ClickRegion> clickRegions_;
    int hoveredRegionIdx_ = -1;
    bool mouseTracking_ = false;
    RECT rcTopBar_{}, rcNavDock_{}, rcRangeDock_{}, rcContent_{};
    RECT rcScopeMatrixCard_{}, rcSparklineCard_{};
    RECT rcOvRankCard_{}, rcOvModeDock_{}, rcOvLimitPill_{}, rcOvSearchBox_{}, rcOvClearBtn_{}, rcOvCountLbl_{};
    RECT rcLiveDownCard_{}, rcLiveUpCard_{};
    RECT rcLiveDownSearchBox_{}, rcLiveDownClearBtn_{}, rcLiveUpSearchBox_{}, rcLiveUpClearBtn_{};
    RECT rcAuditCard_{}, rcAuditDimDock_{}, rcAuditSearchBox_{}, rcAuditClearBtn_{};
    RECT rcWatchTopCard_{}, rcWatchBotCard_{};
    RECT rcSetCard1_{}, rcSetCard2_{}, rcSetCard3_{}, rcSetCard4_{}, rcSetActionBar_{};
    RECT rcSetLangDock_{}, rcSetAutoRow_{}, rcSetTrayRow_{}, rcSetAutoToggle_{}, rcSetTrayToggle_{};
    RECT rcSetProbeDock_{}, rcSetAdminPill_{}, rcSetProbeHint_{};
    RECT rcSetEndpointDock_{}, rcSetHostBox_{}, rcSetPortBox_{}, rcSetSecretBox_{}, rcSetTestBox_{};
    RECT rcSetAutoPruneDock_{}, rcSetDateBox_{}, rcSetDateCalBtn_{};

    // 数据模型缓存
    OverviewStats overviewStats_{};
    LiveSummary liveSummary_{};
    std::vector<RateSample> rateHistory_;
    std::vector<ProcessTreeNode> ovTreeData_;
    std::vector<FlatTreeItem> ovTreeVisible_;
    std::vector<AggregateRow> ovSingleData_;
    std::vector<LiveRateRankRow> liveDownData_;
    std::vector<LiveRateRankRow> liveUpData_;
    std::vector<AggregateRow> auditData_;
    std::vector<LiveConnectionRow> liveConnData_;
    std::vector<WatchStatRow> watchRulesData_;
    std::vector<DetailedFlowRow> watchDetailData_;

    // ListView 行逻辑键缓存（用于原地无跳动刷新与选中锚定）
    std::unordered_map<HWND, std::vector<std::string>> lvRowKeys_;
    bool suppressSelectionNotify_ = false;

    // 进程可执行文件图标缓存（后台异步提取，支持路径更新自动重试，主窗口销毁时释放全部 HICON）
    struct ProcIconEntry {
        HICON icon = nullptr;
        uint64_t pathVersion = 0;
        std::chrono::steady_clock::time_point retryAfter{};
    };
    mutable std::mutex iconMutex_;
    std::unordered_map<std::string, ProcIconEntry> procIconCache_;
    std::unordered_set<std::string> procIconPending_;
    std::atomic<bool> iconWorkerRunning_{ false };

    bool initializing_ = true;
    bool closingToTray_ = false;
    std::shared_ptr<std::atomic<bool>> aliveToken_;

    std::atomic<bool> dbQueryRunning_{ false };
    std::atomic<bool> dbQueryPending_{ false };
    std::atomic<uint64_t> dbQueryGen_{ 0 };
    std::mutex pendingDbMutex_;
    std::unique_ptr<AsyncDbPayload> pendingDb_;
    std::chrono::steady_clock::time_point lastDbRefresh_{};

    std::mutex testConnMutex_;
    std::pair<bool, std::string> testConnResult_;

    // 右键菜单上下文
    RuleCandidateContext ctxRuleCandidate_;
    std::string ctxPreferredDim_;
    std::string ctxCopyText_;

    void CreateChildControls();
    HWND CreateListView(int id);
    void SetupAllListViewColumns();
    void LayoutControls(int clientW, int clientH);
    void UpdatePageVisibility();
    void ApplyLocalization();
    void ApplyDpiChange(UINT newDpi, const RECT* suggestedRect);
    void LoadSettingsIntoUi();
    void UpdateTcpControlsEnabled();
    void SyncScopeWithProbeMode();

    void OnPaint();
    void PaintTopCommandBar(HDC hdc, Gdiplus::Graphics& g);
    void PaintOverviewCanvas(HDC hdc, Gdiplus::Graphics& g);
    void PaintAuditCanvas(HDC hdc, Gdiplus::Graphics& g);
    void PaintWatchlistCanvas(HDC hdc, Gdiplus::Graphics& g);
    void PaintSettingsCanvas(HDC hdc, Gdiplus::Graphics& g);
    LRESULT HandleListViewCustomDraw(NMLVCUSTOMDRAW* cd);

    // 进程图标缓存与异步提取
    HICON LookupOrQueueProcessIcon(const std::string& processName);
    void KickProcessIconWorker();
    void ClearProcessIconCache();

    // 原地无跳动 ListView 同步工具
    void SyncListViewRows(
        HWND lv,
        const std::vector<std::vector<std::wstring>>& rows,
        const std::vector<std::string>& rowKeys,
        const std::string& explicitAnchorKey = {},
        int explicitAnchorSlot = -1,
        const std::string& explicitSelectKey = {});

    void SyncUiActivityState();
    void OnUiTimerTick();
    void RefreshCurrentView(bool includeDb);
    void TriggerAsyncDbRefresh();
    void ApplyAsyncDbResult();
    void RefreshLivePanels();
    void RebuildOvTreeVisible();
    void ToggleProcessBranch(int visibleRowIndex);
    void PopulateOvCombinedList(const std::string& anchorKey = {}, int anchorSlot = -1, const std::string& selectKey = {});
    void PopulateOvSingleList();
    void PopulateLiveRateList(HWND lv, const std::vector<LiveRateRankRow>& rows);
    void PopulateAuditList();
    void PopulateLiveConnList();
    void PopulateWatchRulesList();
    void PopulateWatchDetailList();

    int FindSelectedWatchIndex() const;

    void OnColumnClick(HWND lv, int col);
    void ApplySortToData(int lvId);
    void UpdateHeaderSortArrows(HWND lv, int lvId);

    void HandleRegionClick(const ClickRegion& reg);
    void OnPickCustomDateRange();
    void ShowOvLimitPopupMenu();
    void HandleListRightClick(HWND lv, int rowIndex);
    bool ExtractRowContext(HWND lv, int rowIndex, RuleCandidateContext& outCtx, std::string& outDim, std::string& outCopyText);
    void ExecuteContextCommand(int cmdId);
    void OnExportCsv();
    void OnWatchAdd();
    void OnWatchEdit();
    void OnWatchDelete();
    void OnWatchSelectionChanged();
    void OnWatchCheckToggled(int rowIndex);
    void OnSaveSettings();
    void OnTestConnection();
    void OnPickManualPruneDate();
    void OnManualPrune();
    void OnClearDatabase();
    void OnElevateRestart();
    void MarkSettingsDirty();

    TimeRangeSpec GetSelectedTimeRange() const;
    std::pair<std::optional<std::string>, std::optional<std::string>> GetSelectedTimeBuckets() const;
    std::wstring GetCustomRangeSegmentLabelW() const;
    int GetSelectedOverviewLimit() const;
    std::wstring GetSelectedLimitLabelW() const;
    std::string GetActiveAuditDimension() const;
    static bool IsFullscreenGameOrBusy();

    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    LRESULT HandleMessage(UINT msg, WPARAM wParam, LPARAM lParam);
};

} // namespace tl
