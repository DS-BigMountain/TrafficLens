#pragma once

#include "ViewContext.h"
#include "../../core/Logger.h"
#include <windows.h>
#include <string>
#include <vector>

namespace tl {

class SettingsView {
public:
    static constexpr int kIdBtnElevate = 2401;
    static constexpr int kIdEditHost = 2402;
    static constexpr int kIdEditPort = 2403;
    static constexpr int kIdEditSecret = 2404;
    static constexpr int kIdBtnTestConn = 2405;
    static constexpr int kIdBtnSaveProbes = 2406;
    static constexpr int kIdBtnReconnect = 2407;
    static constexpr int kIdBtnPruneNow = 2408;
    static constexpr int kIdBtnBackupDb = 2409;
    static constexpr int kIdBtnRestoreDb = 2410;
    static constexpr int kIdBtnExportCfg = 2411;
    static constexpr int kIdBtnImportCfg = 2412;
    static constexpr int kIdBtnOpenDir = 2413;
    static constexpr int kIdBtnClearDb = 2414;
    static constexpr int kIdBtnDiagReconnect = 2415;
    static constexpr int kIdBtnExportDiag = 2416;
    static constexpr int kIdLogList = 2417;

    explicit SettingsView(ViewHost& host);
    ~SettingsView();

    void CreateControls();
    void SetVisible(bool visible);
    void Layout(const RECT& rc);
    void ApplyThemeAndLanguage();
    void LoadFromConfig();
    void RefreshLive();
    void RefreshStatsAndLogs();
    void SelectCategory(int category);

    void Paint(HDC hdc, Gdiplus::Graphics& g);
    bool HandleCommand(WORD id, WORD code, HWND ctl);
    bool HandleDrawItem(const DRAWITEMSTRUCT* dis);
    bool HandleCtlColorEdit(HDC hdc, HWND ctl, HBRUSH& outBrush);
    bool HandleNotify(const NMHDR* hdr, LRESULT& outResult);
    bool HandleMouseMove(POINT pt);
    void HandleMouseLeave();
    bool HandleLButtonDown(POINT pt);
    bool HandleLButtonUp();
    void HandleCaptureLost();
    bool HandleMouseWheel(POINT clientPt, int wheelDelta);
    bool HandleSetCursor(POINT clientPt);

private:
    ViewHost& host_;
    bool visible_ = false;
    RECT bounds_{};

    HWND btnElevate_ = nullptr;
    HWND editHost_ = nullptr;
    HWND editPort_ = nullptr;
    HWND editSecret_ = nullptr;
    HWND btnTestConn_ = nullptr;
    HWND btnSaveProbes_ = nullptr;
    HWND btnReconnect_ = nullptr;

    HWND btnPruneNow_ = nullptr;
    HWND btnBackupDb_ = nullptr;
    HWND btnRestoreDb_ = nullptr;
    HWND btnExportCfg_ = nullptr;
    HWND btnImportCfg_ = nullptr;
    HWND btnOpenDir_ = nullptr;
    HWND btnClearDb_ = nullptr;

    HWND btnDiagReconnect_ = nullptr;
    HWND btnExportDiag_ = nullptr;
    HWND lvLogs_ = nullptr;
    HWND tooltip_ = nullptr;
    bool tooltipToolsAdded_ = false;

    // 顶部水平下划线标签页 + 主内容区（消除嵌套双侧边栏）
    RECT rcTabBar_{};
    RECT rcCatBtns_[4]{};
    RECT rcPanel_{};

    // Cat 0 分组卡片与控件矩形
    RECT rcCardDisplay_{};
    RECT rcCardBehavior_{};
    RECT rcCardPrivilege_{};
    RECT rcBtnElevate_{};
    RECT rcLangBtns_[2]{};
    RECT rcThemeBtns_[3]{};
    RECT rcScaleBtns_[4]{};
    RECT rcTglMinTray_{};
    RECT rcTglRemWin_{};
    RECT rcTglAuto_{};
    RECT rcTglElevAuto_{};

    // Cat 1 交互矩形（由 Layout 单一真相源计算，Paint 直接复用）
    RECT rcProbeBtns_[3]{};
    RECT rcEndpointBtns_[2]{};
    RECT rcHostBox_{};
    RECT rcPortBox_{};
    RECT rcSecretBox_{};
    RECT rcSecretEye_{};
    RECT rcBtnTestConn_{};
    RECT rcTglWs_{};
    RECT rcTglDedup_{};
    RECT rcTglIgnoreLan_{};
    RECT rcPollBtns_[3]{};
    RECT rcBtnSaveProbes_{};
    RECT rcBtnReconnect_{};

    // Cat 2 交互矩形
    RECT rcDbStatsBox_{};
    RECT rcPrunePills_[6]{};
    RECT rcPruneDateBox_{};

    // Cat 3 交互矩形
    RECT rcDiagSummaryBox_{};

    // 草稿与运行状态
    AppConfig draft_{};
    uint64_t autostartGen_ = 0;
    bool probeDirty_ = false;
    bool secretVisible_ = false;
    bool suppressEditChange_ = false;
    bool testingConn_ = false;
    std::wstring testResultText_;
    bool testResultOk_ = false;
    std::string discoveredPipe_;

    // 垂直滚动状态（小窗口 980x640 / 高 DPI 下保护 Cat 0/1/2 不裁切）
    int scrollY_ = 0;
    int contentH_ = 0;
    RECT rcScrollTrack_{};
    RECT rcScrollThumb_{};
    bool hoveredScroll_ = false;
    bool draggingThumb_ = false;
    int dragThumbOffsetY_ = 0;

    SYSTEMTIME pruneDate_{};
    DbStats dbStats_{};
    LiveSummary diagSummary_{};
    uint64_t lastLogVersion_ = 0;
    std::vector<LogEntry> logEntries_;
    std::wstring dispBuf_;

    int hoveredCat_ = -1;
    int hoveredToggle_ = -1;
    int hoveredPill_ = -1;
    bool hoveredSecretEye_ = false;
    bool hoveredPruneDate_ = false;

    void ClampScroll();
    void UpdateScrollChildVisibility(HWND ctl, int x, int y, int w, int h, bool catVisible);
    void PaintScrollbar(Gdiplus::Graphics& g);
    void UpdateCategoryControlVisibility();
    void InitTooltip();
    void SyncTooltips();
    void UpdateManualEditEnableState();
    void SaveGeneralInstant(bool langChanged, bool themeChanged, bool autostartChanged = false, bool scaleChanged = false);
    void SaveProbeSettings();
    void RunTestConnectionAsync();
    void RunManualPruneAsync();
    void RunBackupDbAsync();
    void RunRestoreDbAsync();
    void RunExportConfig();
    void RunImportConfig();
    void RunClearDbAsync();
    void RunExportDiagnostics();

    void PaintTabBar(HDC hdc, Gdiplus::Graphics& g);
    void PaintGeneralPanel(HDC hdc, Gdiplus::Graphics& g);
    void PaintProbesPanel(HDC hdc, Gdiplus::Graphics& g);
    void PaintStoragePanel(HDC hdc, Gdiplus::Graphics& g);
    void PaintDiagnosticsPanel(HDC hdc, Gdiplus::Graphics& g);

    LRESULT OnLogsCustomDraw(NMLVCUSTOMDRAW* cd);
};

} // namespace tl
