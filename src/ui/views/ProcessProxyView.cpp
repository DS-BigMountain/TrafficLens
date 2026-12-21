#include "ProcessProxyView.h"
#include "../../common/Json.h"
#include "../../redirect/ProcessProxyEngine.h"
#include "../../services/AutostartService.h"
#include "../../services/Localization.h"
#include "../../services/ProcessPathService.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include "../dialogs/AppDialogs.h"
#include <commdlg.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>

namespace tl {

namespace {

bool PtIn(const RECT& r, POINT p) {
    return PtInRect(&r, p) != FALSE;
}

std::wstring GetEditTextW(HWND hwnd) {
    if (!hwnd) return {};
    int len = GetWindowTextLengthW(hwnd);
    if (len <= 0) return {};
    std::wstring buf(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(hwnd, buf.data(), len + 1);
    buf.resize(static_cast<size_t>(len));
    return buf;
}

std::wstring FormatGroupNameW(const ProcessProxyGroup& g) {
    if (g.name.empty() && g.id == ProcessProxyConfig::kDefaultGroupId) {
        return Localization::TW("Redirect.DefaultGroup");
    }
    return g.name.empty() ? Localization::TW("Redirect.DefaultGroup") : Utf8ToWide(g.name);
}

std::wstring FormatRuleModeW(ProcessProxyMatchMode mode) {
    switch (mode) {
        case ProcessProxyMatchMode::FullPath:  return Localization::TW("Redirect.Mode.FullPath");
        case ProcessProxyMatchMode::Directory: return Localization::TW("Redirect.Mode.Directory");
        default:                               return Localization::TW("Redirect.Mode.ProcessName");
    }
}

std::wstring FormatRuleProtocolsW(const ProcessProxyRule& r) {
    std::wstring out;
    auto add = [&](const wchar_t* tag) {
        if (!out.empty()) out += L" · ";
        out += tag;
    };
    if (r.proxyTcp) add(L"TCP");
    if (r.proxyUdp) add(L"UDP");
    if (r.proxyDns) add(L"DNS");
    return out.empty() ? L"-" : out;
}

std::string ExtractIconLookupKey(const ProcessProxyRule& r) {
    if (r.matchMode == ProcessProxyMatchMode::Directory) return {};
    size_t slash = r.target.find_last_of("\\/");
    return slash == std::string::npos ? r.target : r.target.substr(slash + 1);
}

std::wstring FormatRuleTargetDisplayW(const ProcessProxyRule& r) {
    if (r.matchMode == ProcessProxyMatchMode::Directory) {
        return Utf8ToWide(r.target);
    }
    return Utf8ToWide(ExtractIconLookupKey(r));
}

std::wstring SanitizeFileNameW(const std::wstring& raw) {
    std::wstring out;
    out.reserve(raw.size());
    for (wchar_t ch : raw) {
        if (ch == L'\\' || ch == L'/' || ch == L':' || ch == L'*' || ch == L'?' || ch == L'"' || ch == L'<' || ch == L'>' || ch == L'|') {
            out.push_back(L'_');
        } else {
            out.push_back(ch);
        }
    }
    return out.empty() ? L"policy" : out;
}

bool PickDirectoryModern(HWND owner, std::wstring& outPath) {
    IFileOpenDialog* pDlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&pDlg))) || !pDlg) {
        return false;
    }
    DWORD opts = 0;
    pDlg->GetOptions(&opts);
    pDlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    bool ok = false;
    if (SUCCEEDED(pDlg->Show(owner))) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(pDlg->GetResult(&item)) && item) {
            PWSTR psz = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &psz)) && psz) {
                outPath = psz;
                CoTaskMemFree(psz);
                ok = true;
            }
            item->Release();
        }
    }
    pDlg->Release();
    return ok;
}

std::string SanitizeClashListenerSlugLocal(const std::string& rawName) {
    std::string trimmed = TrimAscii(rawName);
    if (trimmed.empty()) return "Default";
    std::string out;
    out.reserve(trimmed.size());
    for (unsigned char ch : trimmed) {
        if (ch < 0x20 || ch == ':' || ch == '#' || ch == ',' || ch == '"' || ch == '\'' ||
            ch == '[' || ch == ']' || ch == '{' || ch == '}' || ch == '\\' || ch == '/') {
            continue;
        }
        if (ch == ' ' || ch == '\t') {
            if (!out.empty() && out.back() != '-') out.push_back('-');
        } else {
            out.push_back(static_cast<char>(ch));
        }
    }
    while (!out.empty() && out.back() == '-') out.pop_back();
    return out.empty() ? "Policy" : out;
}

std::wstring BuildGroupClashListenerYamlW(const std::string& groupName, int port) {
    std::string listenerName = "TrafficLens-" + SanitizeClashListenerSlugLocal(groupName);
    int usePort = (port >= 1 && port <= 65535) ? port : 7895;
    std::string yaml =
        "listeners:\r\n"
        "  - name: " + listenerName + "\r\n"
        "    type: socks\r\n"
        "    port: " + std::to_string(usePort) + "\r\n"
        "    listen: 127.0.0.1\r\n"
        "    udp: true\r\n"
        "    # proxy: Proxies   # 取消注释并保持 4 空格缩进可直接绑定目标策略组，或在下述 rules 中配合 IN-NAME 精细分流\r\n"
        "\r\n"
        "# rules:\r\n"
        "#   - IN-NAME," + listenerName + ",Proxies\r\n";
    return Utf8ToWide(yaml);
}

void CopyViewTextToClipboard(HWND owner, const std::wstring& text) {
    if (!OpenClipboard(owner)) return;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem) {
        void* p = GlobalLock(mem);
        if (p) {
            std::memcpy(p, text.c_str(), bytes);
            GlobalUnlock(mem);
            SetClipboardData(CF_UNICODETEXT, mem);
        } else {
            GlobalFree(mem);
        }
    }
    CloseClipboard();
}

bool GroupsOrRulesChanged(const ProcessProxyConfig& a, const ProcessProxyConfig& b) {
    if (a.enabled != b.enabled) return true;
    if (a.groups.size() != b.groups.size() || a.rules.size() != b.rules.size()) return true;
    for (size_t i = 0; i < a.groups.size(); ++i) {
        if (a.groups[i].id != b.groups[i].id ||
            a.groups[i].name != b.groups[i].name ||
            a.groups[i].enabled != b.groups[i].enabled ||
            a.groups[i].socksPort != b.groups[i].socksPort) {
            return true;
        }
    }
    for (size_t i = 0; i < a.rules.size(); ++i) {
        if (a.rules[i].id != b.rules[i].id ||
            a.rules[i].groupId != b.rules[i].groupId ||
            a.rules[i].enabled != b.rules[i].enabled ||
            a.rules[i].target != b.rules[i].target) {
            return true;
        }
    }
    return false;
}

constexpr double kToggleAnimMs = 145.0;

} // namespace

ProcessProxyView::ProcessProxyView(ViewHost& host) : host_(host) {}

ProcessProxyView::~ProcessProxyView() {
    StopAnimTimer();
    SaveColumnWidths();
}

void ProcessProxyView::StopAnimTimer() {
    if (animTimerActive_ && host_.hwnd && IsWindow(host_.hwnd)) {
        KillTimer(host_.hwnd, kTimerAnimId);
    }
    animTimerActive_ = false;
    toggleAnims_.clear();
}

void ProcessProxyView::StartToggleAnim(const std::string& key, bool prevOn, bool nextOn) {
    if (prevOn == nextOn) return;
    float cur = GetToggleProgress(key, prevOn);
    ToggleAnim anim;
    anim.from = cur;
    anim.to = nextOn ? 1.0f : 0.0f;
    anim.start = std::chrono::steady_clock::now();
    toggleAnims_[key] = anim;
    if (!animTimerActive_ && host_.hwnd && IsWindow(host_.hwnd)) {
        SetTimer(host_.hwnd, kTimerAnimId, 16, nullptr);
        animTimerActive_ = true;
    }
}

float ProcessProxyView::GetToggleProgress(const std::string& key, bool currentOn) const {
    auto it = toggleAnims_.find(key);
    if (it == toggleAnims_.end()) {
        return currentOn ? 1.0f : 0.0f;
    }
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - it->second.start).count();
    double t = std::clamp(static_cast<double>(elapsed) / kToggleAnimMs, 0.0, 1.0);
    // Cubic ease-out 缓动曲线，呈现顺滑左右滑动质感
    double inv = 1.0 - t;
    double eased = 1.0 - inv * inv * inv;
    return static_cast<float>(it->second.from + (it->second.to - it->second.from) * eased);
}

bool ProcessProxyView::HandleTimer(UINT_PTR timerId) {
    if (timerId != kTimerAnimId) return false;
    auto now = std::chrono::steady_clock::now();
    bool needEngine = false;
    bool needGroups = false;
    bool needRules = false;

    for (auto it = toggleAnims_.begin(); it != toggleAnims_.end();) {
        if (it->first == "master" || it->first == "lan") needEngine = true;
        else if (it->first.rfind("g:", 0) == 0) needGroups = true;
        else if (it->first.rfind("r:", 0) == 0) needRules = true;

        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - it->second.start).count();
        if (static_cast<double>(elapsed) >= kToggleAnimMs) {
            it = toggleAnims_.erase(it);
        } else {
            ++it;
        }
    }

    if (visible_) {
        if (needEngine && host_.hwnd && IsWindow(host_.hwnd)) InvalidateRect(host_.hwnd, &rcEngineCard_, FALSE);
        if (needGroups && lvGroups_ && IsWindow(lvGroups_)) InvalidateRect(lvGroups_, nullptr, FALSE);
        if (needRules && lvRules_ && IsWindow(lvRules_)) InvalidateRect(lvRules_, nullptr, FALSE);
    }

    if (toggleAnims_.empty()) {
        if (animTimerActive_ && host_.hwnd && IsWindow(host_.hwnd)) {
            KillTimer(host_.hwnd, kTimerAnimId);
        }
        animTimerActive_ = false;
    }
    return true;
}

std::vector<int> ProcessProxyView::CollectOccupiedPortsExcept(const std::string& excludeGroupId) const {
    std::vector<int> used;
    if (stats_.activeSocksPort >= 1 && stats_.activeSocksPort <= 65535) used.push_back(stats_.activeSocksPort);
    if (draft_.socksPort >= 1 && draft_.socksPort <= 65535) used.push_back(draft_.socksPort);
    for (const auto& g : draft_.groups) {
        if (!excludeGroupId.empty() && g.id == excludeGroupId) continue;
        if (g.socksPort >= 1 && g.socksPort <= 65535) used.push_back(g.socksPort);
    }
    return used;
}

int ProcessProxyView::SuggestPortForGroupIndex(int groupIdx) const {
    std::string excludeId;
    if (groupIdx >= 0 && groupIdx < static_cast<int>(draft_.groups.size())) {
        excludeId = draft_.groups[static_cast<size_t>(groupIdx)].id;
    }
    std::vector<int> used = CollectOccupiedPortsExcept(excludeId);

    // 针对尚未显式保存专属端口的各分组，按列表顺序确定性递推互不冲突的建议端口（如 7895, 7896, ...）
    auto pickNext = [&]() -> int {
        for (int p = 7895; p < 8200; ++p) {
            if (std::find(used.begin(), used.end(), p) == used.end()) {
                used.push_back(p);
                return p;
            }
        }
        return 7895;
    };

    int limit = (groupIdx >= 0 && groupIdx < static_cast<int>(draft_.groups.size()))
        ? groupIdx
        : static_cast<int>(draft_.groups.size());
    for (int i = 0; i < limit; ++i) {
        if (draft_.groups[static_cast<size_t>(i)].socksPort <= 0) {
            (void)pickNext();
        }
    }
    return pickNext();
}

void ProcessProxyView::CopyGroupClashYamlAt(int groupIdx) {
    if (groupIdx < 0 || groupIdx >= static_cast<int>(draft_.groups.size())) return;
    const auto& g = draft_.groups[static_cast<size_t>(groupIdx)];
    std::string nameUtf8 = g.name.empty() ? WideToUtf8(FormatGroupNameW(g)) : g.name;
    int port = (g.socksPort >= 1 && g.socksPort <= 65535) ? g.socksPort : SuggestPortForGroupIndex(groupIdx);
    CopyViewTextToClipboard(host_.hwnd, BuildGroupClashListenerYamlW(nameUtf8, port));
    if (host_.onShowToast) {
        host_.onShowToast(Localization::F2W("Redirect.ClashYamlCopiedToast",
            FormatGroupNameW(g), std::to_wstring(port)), false);
    }
}

void ProcessProxyView::SaveColumnWidths() const {
    if (lvRules_ && host_.onSaveColumnWidths) {
        host_.onSaveColumnWidths("process_proxy_rules_v1", lvRules_);
    }
}

void ProcessProxyView::CreateControls() {
    auto& res = *host_.res;
    auto mkBtn = [&](int id, const char* key) {
        HWND b = CreateWindowExW(
            0, L"BUTTON", Localization::TW(key).c_str(),
            WS_CHILD | BS_OWNERDRAW | WS_TABSTOP,
            0, 0, 96, 30, host_.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), host_.hInst, nullptr);
        InstallModernButtonSubclass(b);
        return b;
    };
    auto mkEdit = [&](int id, DWORD extra = 0) {
        HWND e = CreateWindowExW(
            0, L"EDIT", L"",
            WS_CHILD | ES_AUTOHSCROLL | WS_TABSTOP | extra,
            0, 0, 120, 20, host_.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), host_.hInst, nullptr);
        SendMessageW(e, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
        return e;
    };

    editHost_ = mkEdit(kIdEditSocksHost);
    editPort_ = mkEdit(kIdEditSocksPort, ES_NUMBER);
    btnApplyGw_ = mkBtn(kIdBtnApplyGw, "Redirect.ApplyGateway");
    btnTestGw_ = mkBtn(kIdBtnTestGw, "Redirect.TestGateway");
    btnElevate_ = mkBtn(kIdBtnElevate, "Settings.Elevate");
    btnDownloadDrv_ = mkBtn(kIdBtnDownloadDrv, "Redirect.DownloadDriver");
    btnRefreshDrv_ = mkBtn(kIdBtnRefreshDrv, "Redirect.RefreshDriver");

    btnNewGroup_ = mkBtn(kIdBtnNewGroup, "Redirect.NewGroup");
    btnImportGroup_ = mkBtn(kIdBtnImportGroup, "Redirect.ImportGroup");
    btnExportGroup_ = mkBtn(kIdBtnExportGroup, "Redirect.ExportGroup");
    btnAddApp_ = mkBtn(kIdBtnAddApp, "Redirect.AddApp");
    btnAddDir_ = mkBtn(kIdBtnAddDir, "Redirect.AddDir");
    btnEdit_ = mkBtn(kIdBtnEdit, "Redirect.EditRule");
    btnDelete_ = mkBtn(kIdBtnDelete, "Redirect.DeleteRule");

    // 左侧策略分组列表（无冗余表头，极简 Fluent 列表风格，首列放置左右滑动开关）
    lvGroups_ = VirtualListView::Create(host_.hwnd, host_.hInst, kIdGroupsList, res, host_.rowHeightImgList);
    if (lvGroups_) {
        LONG_PTR st = GetWindowLongPtrW(lvGroups_, GWL_STYLE);
        SetWindowLongPtrW(lvGroups_, GWL_STYLE, st | LVS_NOCOLUMNHEADER);
        VirtualListView::SetColumns(lvGroups_, {
            { L"", res.S(48), LVCFMT_CENTER },
            { L"", res.S(210), LVCFMT_LEFT }
        });
    }

    // 右侧当前策略下的进程与目录列表（首列放置左右滑动开关）
    lvRules_ = VirtualListView::Create(host_.hwnd, host_.hInst, kIdRulesList, res, host_.rowHeightImgList);
    VirtualListView::SetColumns(lvRules_, {
        { L"", res.S(48), LVCFMT_CENTER },
        { Localization::TW("Redirect.ColTarget"), res.S(290), LVCFMT_LEFT },
        { Localization::TW("Redirect.ColMode"), res.S(112), LVCFMT_LEFT },
        { Localization::TW("Redirect.ColProto"), res.S(126), LVCFMT_LEFT },
        { Localization::TW("Redirect.ColChildren"), res.S(88), LVCFMT_CENTER },
        { Localization::TW("Redirect.ColNote"), res.S(140), LVCFMT_LEFT }
    });
    if (host_.onApplySavedColumnWidths) host_.onApplySavedColumnWidths("process_proxy_rules_v1", lvRules_);
    if (lvRules_ && ListView_GetColumnWidth(lvRules_, 0) < res.S(48)) {
        ListView_SetColumnWidth(lvRules_, 0, res.S(48));
    }

    LoadFromConfig();
}

void ProcessProxyView::SetVisible(bool visible) {
    visible_ = visible;
    if (!visible) StopAnimTimer();
    if (visible) {
        LoadFromConfig();
        RefreshLive();
    }
    int sw = visible ? SW_SHOW : SW_HIDE;
    for (HWND h : { lvGroups_, lvRules_, editHost_, editPort_, btnApplyGw_, btnTestGw_, btnNewGroup_, btnImportGroup_, btnExportGroup_, btnAddApp_, btnAddDir_, btnEdit_, btnDelete_ }) {
        if (h) ShowWindow(h, sw);
    }
    if (btnElevate_) {
        ShowWindow(btnElevate_, (visible && !host_.isAdmin) ? SW_SHOW : SW_HIDE);
    }
    bool showDrvBtns = visible && host_.isAdmin && !stats_.driverPresent;
    if (btnDownloadDrv_) ShowWindow(btnDownloadDrv_, showDrvBtns ? SW_SHOW : SW_HIDE);
    if (btnRefreshDrv_)  ShowWindow(btnRefreshDrv_, showDrvBtns ? SW_SHOW : SW_HIDE);
}

void ProcessProxyView::ApplyThemeAndLanguage() {
    auto& res = *host_.res;
    auto setTxt = [](HWND b, const char* key) {
        if (b) SetWindowTextW(b, Localization::TW(key).c_str());
    };
    setTxt(btnApplyGw_, "Redirect.ApplyGateway");
    setTxt(btnTestGw_, testingGateway_ ? "Redirect.TestingGateway" : "Redirect.TestGateway");
    setTxt(btnElevate_, "Settings.Elevate");
    setTxt(btnDownloadDrv_, "Redirect.DownloadDriver");
    setTxt(btnRefreshDrv_, "Redirect.RefreshDriver");
    setTxt(btnNewGroup_, "Redirect.NewGroup");
    setTxt(btnImportGroup_, "Redirect.ImportGroup");
    setTxt(btnExportGroup_, "Redirect.ExportGroup");
    setTxt(btnAddApp_, "Redirect.AddApp");
    setTxt(btnAddDir_, "Redirect.AddDir");
    setTxt(btnEdit_, "Redirect.EditRule");
    setTxt(btnDelete_, "Redirect.DeleteRule");

    for (HWND e : { editHost_, editPort_ }) {
        if (e) {
            SendMessageW(e, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
            InvalidateRect(e, nullptr, TRUE);
        }
    }
    if (lvGroups_) {
        VirtualListView::ApplyTheme(lvGroups_, res, host_.rowHeightImgList);
        InvalidateRect(lvGroups_, nullptr, FALSE);
    }
    if (lvRules_) {
        VirtualListView::ApplyTheme(lvRules_, res, host_.rowHeightImgList);
        VirtualListView::UpdateColumnHeaders(lvRules_, {
            L"",
            Localization::TW("Redirect.ColTarget"),
            Localization::TW("Redirect.ColMode"),
            Localization::TW("Redirect.ColProto"),
            Localization::TW("Redirect.ColChildren"),
            Localization::TW("Redirect.ColNote")
        });
    }
    if (visible_) {
        Layout(bounds_);
        InvalidateRect(host_.hwnd, &bounds_, FALSE);
    }
}

void ProcessProxyView::InvalidateIcons() {
    if (visible_ && lvRules_) InvalidateRect(lvRules_, nullptr, FALSE);
}

const ProcessProxyGroup* ProcessProxyView::FindSelectedGroup() const {
    for (const auto& g : draft_.groups) {
        if (g.id == selectedGroupId_) return &g;
    }
    return draft_.groups.empty() ? nullptr : &draft_.groups.front();
}

size_t ProcessProxyView::CountRulesInGroup(const std::string& groupId) const {
    size_t n = 0;
    for (const auto& r : draft_.rules) {
        if (r.groupId == groupId) ++n;
    }
    return n;
}

void ProcessProxyView::EnsureValidSelectedGroup() {
    draft_.EnsureValidGroups();
    for (const auto& g : draft_.groups) {
        if (g.id == selectedGroupId_) return;
    }
    selectedGroupId_ = draft_.groups.front().id;
}

void ProcessProxyView::UpdateEditEnableState() {
    bool manual = !draft_.autoDetectGateway;
    if (editHost_) EnableWindow(editHost_, manual ? TRUE : FALSE);
    if (editPort_) EnableWindow(editPort_, manual ? TRUE : FALSE);
}

void ProcessProxyView::LoadFromConfig() {
    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();
    draft_ = cfg.processProxy;
    stats_ = host_.coordinator->GetProcessProxyStats();
    EnsureValidSelectedGroup();

    suppressEditChange_ = true;
    if (editHost_) SetWindowTextW(editHost_, Utf8ToWide(draft_.socksHost.empty() ? "127.0.0.1" : draft_.socksHost).c_str());
    if (editPort_) SetWindowTextW(editPort_, std::to_wstring(draft_.socksPort > 0 ? draft_.socksPort : 7897).c_str());
    suppressEditChange_ = false;

    UpdateEditEnableState();
    SyncGroupsList(selectedGroupId_);
    SyncRulesList();
}

void ProcessProxyView::SelectGroup(const std::string& groupId) {
    if (groupId.empty()) return;
    draft_.EnsureValidGroups();
    for (const auto& g : draft_.groups) {
        if (g.id == groupId) {
            selectedGroupId_ = groupId;
            SyncGroupsList(selectedGroupId_);
            SyncRulesList();
            if (visible_ && host_.hwnd && IsWindow(host_.hwnd)) {
                InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
                InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
            }
            return;
        }
    }
}

void ProcessProxyView::RefreshLive() {
    bool prevBanner = (!host_.isAdmin) || (!stats_.driverPresent) || stats_.clashTunEnabled || (stats_.state == ProcessProxyState::Running && !stats_.clashSnifferEnabled);
    bool prevDriver = stats_.driverPresent;
    stats_ = host_.coordinator->GetProcessProxyStats();
    bool nextBanner = (!host_.isAdmin) || (!stats_.driverPresent) || stats_.clashTunEnabled || (stats_.state == ProcessProxyState::Running && !stats_.clashSnifferEnabled);

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();
    bool listChanged = GroupsOrRulesChanged(draft_, cfg.processProxy);
    if (listChanged) {
        draft_.enabled = cfg.processProxy.enabled;
        draft_.groups = cfg.processProxy.groups;
        draft_.rules = cfg.processProxy.rules;
        EnsureValidSelectedGroup();
        SyncGroupsList(selectedGroupId_);
        SyncRulesList();
    }
    if (visible_ && host_.hwnd && IsWindow(host_.hwnd)) {
        if (prevBanner != nextBanner || prevDriver != stats_.driverPresent) {
            Layout(bounds_);
            InvalidateRect(host_.hwnd, &bounds_, FALSE);
        } else if (listChanged) {
            InvalidateRect(host_.hwnd, &bounds_, FALSE);
        } else {
            InvalidateRect(host_.hwnd, &rcEngineCard_, FALSE);
        }
    }
}

void ProcessProxyView::SyncGroupsList(const std::string& selectGroupId) {
    EnsureValidSelectedGroup();
    if (!selectGroupId.empty()) {
        for (const auto& g : draft_.groups) {
            if (g.id == selectGroupId) {
                selectedGroupId_ = selectGroupId;
                break;
            }
        }
    }
    if (!lvGroups_) return;

    suppressGroupNotify_ = true;
    ListView_SetItemCountEx(lvGroups_, static_cast<int>(draft_.groups.size()), LVSICF_NOSCROLL | LVSICF_NOINVALIDATEALL);
    int targetIdx = 0;
    for (size_t i = 0; i < draft_.groups.size(); ++i) {
        if (draft_.groups[i].id == selectedGroupId_) {
            targetIdx = static_cast<int>(i);
            break;
        }
    }
    ListView_SetItemState(lvGroups_, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    if (targetIdx >= 0 && targetIdx < static_cast<int>(draft_.groups.size())) {
        ListView_SetItemState(lvGroups_, targetIdx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    }
    suppressGroupNotify_ = false;
    InvalidateRect(lvGroups_, nullptr, FALSE);
}

void ProcessProxyView::SyncRulesList(const std::string& selectRuleId) {
    EnsureValidSelectedGroup();
    std::string prevRuleId;
    if (selectRuleId.empty() && lvRules_) {
        int prevSel = ListView_GetNextItem(lvRules_, -1, LVNI_SELECTED);
        if (prevSel >= 0 && prevSel < static_cast<int>(visibleRuleIndices_.size())) {
            size_t realIdx = visibleRuleIndices_[static_cast<size_t>(prevSel)];
            if (realIdx < draft_.rules.size()) prevRuleId = draft_.rules[realIdx].id;
        }
    } else {
        prevRuleId = selectRuleId;
    }

    visibleRuleIndices_.clear();
    for (size_t i = 0; i < draft_.rules.size(); ++i) {
        if (draft_.rules[i].groupId == selectedGroupId_) {
            visibleRuleIndices_.push_back(i);
        }
    }

    if (!lvRules_) return;
    ListView_SetItemCountEx(lvRules_, static_cast<int>(visibleRuleIndices_.size()), LVSICF_NOSCROLL | LVSICF_NOINVALIDATEALL);
    ListView_SetItemState(lvRules_, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
    int targetIdx = -1;
    if (!prevRuleId.empty()) {
        for (size_t i = 0; i < visibleRuleIndices_.size(); ++i) {
            if (draft_.rules[visibleRuleIndices_[i]].id == prevRuleId) {
                targetIdx = static_cast<int>(i);
                break;
            }
        }
    }
    if (targetIdx >= 0) {
        ListView_SetItemState(lvRules_, targetIdx, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    }
    InvalidateRect(lvRules_, nullptr, FALSE);
}

void ProcessProxyView::Layout(const RECT& rc) {
    bounds_ = rc;
    auto& res = *host_.res;
    int W = rc.right - rc.left;
    int H = rc.bottom - rc.top;
    if (W <= 0 || H <= 0) return;

    int gap = res.S(12);
    int pad = res.S(16);

    bool hasBanner = (!host_.isAdmin) || (!stats_.driverPresent) || stats_.clashTunEnabled || (stats_.state == ProcessProxyState::Running && !stats_.clashSnifferEnabled);
    int engineH = res.S(hasBanner ? 248 : 204);
    rcEngineCard_ = { rc.left, rc.top, rc.right, rc.top + engineH };

    // 底部主从双栏卡片：左栏「策略分组」 + 右栏「当前策略下的进程与目录」
    int bottomTop = rcEngineCard_.bottom + gap;
    int leftW = std::clamp(W * 28 / 100, res.S(278), res.S(340));
    rcGroupsCard_ = { rc.left, bottomTop, rc.left + leftW, rc.bottom };
    rcRulesCard_  = { rcGroupsCard_.right + gap, bottomTop, rc.right, rc.bottom };

    // 引擎总开关（右上角）
    int tglW = res.S(42), tglH = res.S(22);
    rcMasterToggle_ = { rcEngineCard_.right - pad - tglW, rcEngineCard_.top + res.S(18), rcEngineCard_.right - pad, rcEngineCard_.top + res.S(18) + tglH };

    int cy = rcEngineCard_.top + res.S(58);
    if (hasBanner) {
        rcBanner_ = { rcEngineCard_.left + pad, cy, rcEngineCard_.right - pad, cy + res.S(36) };
        int bh = res.S(26);
        int by = rcBanner_.top + (res.S(36) - bh) / 2;
        if (btnElevate_) {
            int bw = res.S(104);
            VirtualListView::SetChildRect(btnElevate_, rcBanner_.right - res.S(8) - bw, by, bw, bh);
            ShowWindow(btnElevate_, (visible_ && !host_.isAdmin) ? SW_SHOW : SW_HIDE);
        }
        bool showDrvBtns = visible_ && host_.isAdmin && !stats_.driverPresent;
        int refW = res.S(88);
        int dlW = res.S(92);
        if (btnRefreshDrv_) {
            VirtualListView::SetChildRect(btnRefreshDrv_, rcBanner_.right - res.S(8) - refW, by, refW, bh);
            ShowWindow(btnRefreshDrv_, showDrvBtns ? SW_SHOW : SW_HIDE);
        }
        if (btnDownloadDrv_) {
            VirtualListView::SetChildRect(btnDownloadDrv_, rcBanner_.right - res.S(8) - refW - res.S(6) - dlW, by, dlW, bh);
            ShowWindow(btnDownloadDrv_, showDrvBtns ? SW_SHOW : SW_HIDE);
        }
        cy = rcBanner_.bottom + res.S(10);
    } else {
        rcBanner_ = {};
        if (btnElevate_) ShowWindow(btnElevate_, SW_HIDE);
        if (btnDownloadDrv_) ShowWindow(btnDownloadDrv_, SW_HIDE);
        if (btnRefreshDrv_) ShowWindow(btnRefreshDrv_, SW_HIDE);
    }

    // 网关配置行：[自动探测 Clash | 手动指定] [Host] [Port] [局域网直通开关] [检测网关] [应用网关]
    int rowH = res.S(30);
    int x = rcEngineCard_.left + pad;
    int modeW0 = res.S(164), modeW1 = res.S(118);
    rcGwModeBtns_[0] = { x, cy, x + modeW0, cy + rowH };
    x += modeW0 + res.S(4);
    rcGwModeBtns_[1] = { x, cy, x + modeW1, cy + rowH };
    x += modeW1 + res.S(12);

    int hostW = res.S(126);
    int portW = res.S(70);
    rcHostBox_ = { x, cy, x + hostW, cy + rowH };
    x += hostW + res.S(8);
    rcPortBox_ = { x, cy, x + portW, cy + rowH };
    x += portW + res.S(14);

    if (editHost_) {
        VirtualListView::SetChildRect(editHost_, rcHostBox_.left + res.S(8), rcHostBox_.top + res.S(5), hostW - res.S(16), res.S(20));
    }
    if (editPort_) {
        VirtualListView::SetChildRect(editPort_, rcPortBox_.left + res.S(8), rcPortBox_.top + res.S(5), portW - res.S(16), res.S(20));
    }

    // 右侧网关按钮（充足宽度，确保「应用网关」「检测网关」零截断）
    int rx = rcEngineCard_.right - pad;
    int applyW = res.S(96);
    int testW = res.S(96);
    rx -= applyW;
    if (btnApplyGw_) VirtualListView::SetChildRect(btnApplyGw_, rx, cy, applyW, rowH);
    rx -= res.S(8) + testW;
    if (btnTestGw_) VirtualListView::SetChildRect(btnTestGw_, rx, cy, testW, rowH);
    lanLblRight_ = rx - res.S(10);

    // 局域网直通开关放在 Port 与测试按钮之间的可用空间
    int lanTglW = res.S(38), lanTglH = res.S(20);
    rcTglBypassLan_ = { x, cy + (rowH - lanTglH) / 2, x + lanTglW, cy + (rowH + lanTglH) / 2 };

    // 4 张精简状态 KPI 小卡
    int kpiY = cy + rowH + res.S(14);
    int kpiH = std::max(res.S(48), static_cast<int>(rcEngineCard_.bottom - pad - kpiY));
    int kpiGap = res.S(10);
    int kpiW = (W - pad * 2 - kpiGap * 3) / 4;
    for (int i = 0; i < 4; ++i) {
        int kx = rcEngineCard_.left + pad + i * (kpiW + kpiGap);
        rcKpiCards_[i] = { kx, kpiY, (i == 3) ? (rcEngineCard_.right - pad) : (kx + kpiW), kpiY + kpiH };
    }

    // 左侧策略分组卡片排布（新建 / 导入 / 导出）
    int rHdrH = res.S(48);
    int btnH = res.S(30);
    int btnY = rcGroupsCard_.top + (rHdrH - btnH) / 2;
    int gx = rcGroupsCard_.right - res.S(12);
    auto placeGrpBtn = [&](HWND b, int w) {
        gx -= w;
        if (b) VirtualListView::SetChildRect(b, gx, btnY, w, btnH);
        gx -= res.S(6);
    };
    placeGrpBtn(btnExportGroup_, res.S(52));
    placeGrpBtn(btnImportGroup_, res.S(52));
    placeGrpBtn(btnNewGroup_, res.S(52));
    if (lvGroups_) {
        int glvW = std::max(10, static_cast<int>(rcGroupsCard_.right - rcGroupsCard_.left - res.S(2)));
        int glvH = std::max(10, static_cast<int>(rcGroupsCard_.bottom - rcGroupsCard_.top - rHdrH - res.S(2)));
        VirtualListView::SetChildRect(lvGroups_, rcGroupsCard_.left + res.S(1), rcGroupsCard_.top + rHdrH, glvW, glvH);
        VirtualListView::FitColumnsToWidth(lvGroups_, {
            { 0.00, res.S(48), res.S(50) },
            { 1.00, res.S(120), 0 }
        }, glvW, res.dpi);
    }

    // 右侧进程/目录规则卡片排布
    int rrx = rcRulesCard_.right - res.S(14);
    auto placeRuleBtn = [&](HWND b, int w) {
        rrx -= w;
        if (b) VirtualListView::SetChildRect(b, rrx, btnY, w, btnH);
        rrx -= res.S(8);
    };
    placeRuleBtn(btnDelete_, res.S(68));
    placeRuleBtn(btnEdit_, res.S(68));
    placeRuleBtn(btnAddDir_, res.S(90));
    placeRuleBtn(btnAddApp_, res.S(90));

    if (lvRules_) {
        int rlvW = std::max(10, static_cast<int>(rcRulesCard_.right - rcRulesCard_.left - res.S(2)));
        int rlvH = std::max(10, static_cast<int>(rcRulesCard_.bottom - rcRulesCard_.top - rHdrH - res.S(2)));
        VirtualListView::SetChildRect(lvRules_, rcRulesCard_.left + res.S(1), rcRulesCard_.top + rHdrH, rlvW, rlvH);
        VirtualListView::FitColumnsToWidth(lvRules_, {
            { 0.00, res.S(48),  res.S(50) },  // Enabled toggle switch
            { 0.42, res.S(200), 0 },          // Target
            { 0.14, res.S(96),  res.S(146) }, // Mode
            { 0.16, res.S(112), res.S(160) }, // Protocols
            { 0.10, res.S(82),  res.S(116) }, // Children
            { 0.18, res.S(96),  0 }           // Note
        }, rlvW, res.dpi);
    }
}

void ProcessProxyView::Paint(HDC hdc, Gdiplus::Graphics& g) {
    if (!visible_) return;
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    SetBkMode(hdc, TRANSPARENT);

    DrawElevatedCard(g, rcEngineCard_, res.Sf(8.0f));
    DrawElevatedCard(g, rcGroupsCard_, res.Sf(8.0f));
    DrawElevatedCard(g, rcRulesCard_, res.Sf(8.0f));

    int pad = res.S(16);

    // 1. 引擎卡片标题、扁平语义状态文案与网关测试结果提示（不使用椭圆彩色胶囊）
    HGDIOBJ oldF = SelectObject(hdc, res.fontHeader);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring title = Localization::TW("Redirect.EngineTitle");
    SIZE titleSz{};
    GetTextExtentPoint32W(hdc, title.c_str(), static_cast<int>(title.size()), &titleSz);
    RECT titleRc{ rcEngineCard_.left + pad, rcEngineCard_.top + res.S(12), rcEngineCard_.left + pad + titleSz.cx + res.S(6), rcEngineCard_.top + res.S(34) };
    DrawTextW(hdc, title.c_str(), -1, &titleRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    std::wstring stateText = L"·  " + Localization::TW(stats_.statusKey.empty() ? "Redirect.State.Stopped" : stats_.statusKey);
    if (!stats_.statusDetail.empty() && stats_.state == ProcessProxyState::Error) {
        stateText += L" (" + Utf8ToWide(stats_.statusDetail) + L")";
    }
    SelectObject(hdc, res.fontSmallBold);
    SIZE stSz{};
    GetTextExtentPoint32W(hdc, stateText.c_str(), static_cast<int>(stateText.size()), &stSz);
    COLORREF stFg = pal.textSecondary;
    if (stats_.state == ProcessProxyState::Running) {
        stFg = pal.successFg;
    } else if (stats_.state == ProcessProxyState::NeedAdmin || stats_.state == ProcessProxyState::DriverMissing || stats_.state == ProcessProxyState::Error) {
        stFg = pal.dangerFg;
    }
    RECT stRc{ titleRc.right + res.S(4), rcEngineCard_.top + res.S(12),
               std::min<int>(rcMasterToggle_.left - res.S(12), titleRc.right + res.S(8) + stSz.cx),
               rcEngineCard_.top + res.S(34) };
    SetTextColor(hdc, stFg);
    DrawTextW(hdc, stateText.c_str(), -1, &stRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    // 网关测试结果置于引擎标题行右侧空闲区域（总开关左侧）
    if (!testResultText_.empty() && rcMasterToggle_.left - stRc.right > res.S(100)) {
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, testResultOk_ ? pal.successFg : pal.dangerFg);
        RECT tr{ stRc.right + res.S(14), rcEngineCard_.top + res.S(12), rcMasterToggle_.left - res.S(14), rcEngineCard_.top + res.S(34) };
        DrawTextW(hdc, testResultText_.c_str(), -1, &tr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    // 副标题说明
    SelectObject(hdc, res.fontSmall);
    SetTextColor(hdc, pal.textSecondary);
    RECT descRc{ rcEngineCard_.left + pad, rcEngineCard_.top + res.S(35), rcMasterToggle_.left - res.S(12), rcEngineCard_.top + res.S(53) };
    DrawTextW(hdc, Localization::TW("Redirect.EngineDesc").c_str(), -1, &descRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    // 总开关（左右滑动动效）
    DrawFluentToggleProgressAA(g, rcMasterToggle_, GetToggleProgress("master", draft_.enabled), hoveredToggle_ == 0, false, res.dpi);

    // 2. 条件提示横幅（提权 / 缺驱动 / TUN 冲突 / Sniffer 建议）
    if (rcBanner_.bottom > rcBanner_.top) {
        bool isError = (!host_.isAdmin) || (!stats_.driverPresent);
        bool isWarn = stats_.clashTunEnabled;
        COLORREF bBg = isError ? pal.dangerSoft : (isWarn ? pal.warnSoft : pal.bgSurfaceAlt);
        COLORREF bBd = isError ? pal.dangerBorder : (isWarn ? pal.warnBorder : pal.borderSubtle);
        COLORREF bFg = isError ? pal.dangerFg : (isWarn ? pal.warnFg : pal.textSecondary);
        DrawRoundRectAA(g, rcBanner_, res.Sf(6.0f), ToGpColor(bBg), ToGpColor(bBd), 1.0f);

        std::wstring msg;
        if (!host_.isAdmin) msg = Localization::TW("Redirect.WarnNoAdmin");
        else if (!stats_.driverPresent) msg = Localization::TW("Redirect.WarnNoDriver");
        else if (stats_.clashTunEnabled) msg = Localization::TW("Redirect.WarnTunOn");
        else msg = Localization::TW("Redirect.HintSnifferOff");

        float icSz = res.Sf(14.0f);
        DrawVectorIcon(g, VectorIconId::Alert,
            static_cast<float>(rcBanner_.left + res.S(10)),
            static_cast<float>(rcBanner_.top) + (rcBanner_.bottom - rcBanner_.top - icSz) * 0.5f,
            icSz, bFg, 1.5f);

        int textRight = rcBanner_.right - res.S(10);
        if (!host_.isAdmin) textRight = rcBanner_.right - res.S(122);
        else if (!stats_.driverPresent) textRight = rcBanner_.right - res.S(202);
        RECT msgRc{ rcBanner_.left + res.S(30), rcBanner_.top, textRight, rcBanner_.bottom };
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, bFg);
        DrawTextW(hdc, msg.c_str(), -1, &msgRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    // 3. 网关模式分段按钮 + 输入框外框 + 局域网直通开关
    for (int i = 0; i < 2; ++i) {
        bool active = (i == 0 ? draft_.autoDetectGateway : !draft_.autoDetectGateway);
        bool hov = (hoveredGwMode_ == i);
        DrawRoundRectAA(g, rcGwModeBtns_[i], res.Sf(5.0f),
            ToGpColor(active ? acc.soft : (hov ? pal.bgHover : pal.bgSurfaceAlt)),
            ToGpColor(active ? acc.base : pal.borderSubtle), 1.0f);
        SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, active ? acc.base : pal.textSecondary);
        RECT tr = rcGwModeBtns_[i];
        DrawTextW(hdc, Localization::TW(i == 0 ? "Redirect.ModeAuto" : "Redirect.ModeManual").c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    bool manualMode = !draft_.autoDetectGateway;
    DrawModernInputBoxAA(g, rcHostBox_, GetFocus() == editHost_, !manualMode, res.dpi);
    DrawModernInputBoxAA(g, rcPortBox_, GetFocus() == editPort_, !manualMode, res.dpi);

    DrawFluentToggleProgressAA(g, rcTglBypassLan_, GetToggleProgress("lan", draft_.bypassLan), hoveredToggle_ == 1, false, res.dpi);
    if (lanLblRight_ > rcTglBypassLan_.right + res.S(12)) {
        RECT lanLbl{ rcTglBypassLan_.right + res.S(8), rcGwModeBtns_[0].top, lanLblRight_, rcGwModeBtns_[0].bottom };
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textPrimary);
        DrawTextW(hdc, Localization::TW("Redirect.BypassLan").c_str(), -1, &lanLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    // 4. 四个实时遥测 KPI 小卡
    std::wstring gwVal = Utf8ToWide(stats_.activeSocksHost) + L":" + std::to_wstring(stats_.activeSocksPort);
    gwVal += L" · " + Localization::TW(stats_.gatewayAutoDetected ? "Redirect.TagAuto" : "Redirect.TagManual");
    std::wstring activeVal = L"TCP " + std::to_wstring(stats_.activeTcpFlows) + L"  ·  UDP " + std::to_wstring(stats_.activeUdpSessions);
    std::wstring totalVal  = L"TCP " + std::to_wstring(stats_.totalRedirectedTcp) + L"  ·  UDP " + std::to_wstring(stats_.totalRedirectedUdp);
    std::wstring bytesVal  = L"↓ " + FormatBytesW(stats_.redirectedDownBytes) + L"  ·  ↑ " + FormatBytesW(stats_.redirectedUpBytes);

    const char* kpiKeys[4] = { "Redirect.KpiGateway", "Redirect.KpiActive", "Redirect.KpiTotal", "Redirect.KpiBytes" };
    std::wstring kpiVals[4] = { gwVal, activeVal, totalVal, bytesVal };
    for (int i = 0; i < 4; ++i) {
        const RECT& kr = rcKpiCards_[i];
        DrawRoundRectAA(g, kr, res.Sf(6.0f), ToGpColor(pal.bgSurfaceAlt), ToGpColor(pal.borderSubtle), 1.0f);
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textSecondary);
        RECT kl{ kr.left + res.S(10), kr.top + res.S(6), kr.right - res.S(10), kr.top + res.S(22) };
        DrawTextW(hdc, Localization::TW(kpiKeys[i]).c_str(), -1, &kl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        SelectObject(hdc, res.fontMedium);
        SetTextColor(hdc, (i == 1 && (stats_.activeTcpFlows > 0 || stats_.activeUdpSessions > 0)) ? acc.base : pal.textPrimary);
        RECT kv{ kr.left + res.S(10), kr.top + res.S(24), kr.right - res.S(10), kr.bottom - res.S(6) };
        DrawTextW(hdc, kpiVals[i].c_str(), -1, &kv, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    int rHdrH = res.S(48);
    Gdiplus::Pen divPen(ToGpColor(pal.borderSubtle), 1.0f);

    // 5. 左侧「策略分组」卡片头部
    SelectObject(hdc, res.fontHeader);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring grpTitle = Localization::TW("Redirect.GroupsTitle") + L" (" + std::to_wstring(draft_.groups.size()) + L")";
    RECT gtRc{ rcGroupsCard_.left + res.S(12), rcGroupsCard_.top, rcGroupsCard_.right - res.S(184), rcGroupsCard_.top + rHdrH };
    DrawTextW(hdc, grpTitle.c_str(), -1, &gtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    g.DrawLine(&divPen,
        static_cast<float>(rcGroupsCard_.left + res.S(1)), static_cast<float>(rcGroupsCard_.top + rHdrH - 1),
        static_cast<float>(rcGroupsCard_.right - res.S(1)), static_cast<float>(rcGroupsCard_.top + rHdrH - 1));

    // 6. 右侧「当前策略下的进程与目录」卡片头部（纯文字扁平状态标注，无椭圆彩色胶囊）
    const ProcessProxyGroup* curGrp = FindSelectedGroup();
    std::wstring curGrpName = curGrp ? FormatGroupNameW(*curGrp) : Localization::TW("Redirect.DefaultGroup");
    std::wstring rulesTitle = curGrpName + L" (" + std::to_wstring(visibleRuleIndices_.size()) + L")";
    int rightBtnsReserve = res.S(360);
    int rulesTitleMaxR = std::max<int>(rcRulesCard_.left + res.S(80), rcRulesCard_.right - rightBtnsReserve);

    SelectObject(hdc, res.fontHeader);
    SIZE rTitleSz{};
    GetTextExtentPoint32W(hdc, rulesTitle.c_str(), static_cast<int>(rulesTitle.size()), &rTitleSz);
    int titleRight = std::min<int>(rulesTitleMaxR, rcRulesCard_.left + res.S(14) + rTitleSz.cx + res.S(6));
    SetTextColor(hdc, pal.textPrimary);
    RECT rtRc{ rcRulesCard_.left + res.S(14), rcRulesCard_.top, titleRight, rcRulesCard_.top + rHdrH };
    DrawTextW(hdc, rulesTitle.c_str(), -1, &rtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    if (curGrp && rulesTitleMaxR - titleRight > res.S(56)) {
        std::wstring metaText;
        COLORREF metaColor = pal.textSecondary;
        if (curGrp->socksPort >= 1 && curGrp->socksPort <= 65535) {
            metaText = L"·  " + Localization::F1W("Redirect.GroupPortBadge", std::to_wstring(curGrp->socksPort));
            metaColor = curGrp->enabled ? acc.base : pal.textMuted;
        }
        if (!curGrp->enabled) {
            if (!metaText.empty()) metaText += L"  ";
            metaText += L"·  " + Localization::TW("Redirect.GroupDisabledTag");
            if (curGrp->socksPort <= 0) metaColor = pal.textMuted;
        }
        if (!metaText.empty()) {
            SelectObject(hdc, res.fontSmall);
            SetTextColor(hdc, metaColor);
            RECT dp{ titleRight + res.S(4), rcRulesCard_.top, rulesTitleMaxR, rcRulesCard_.top + rHdrH };
            DrawTextW(hdc, metaText.c_str(), -1, &dp, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
    }

    g.DrawLine(&divPen,
        static_cast<float>(rcRulesCard_.left + res.S(1)), static_cast<float>(rcRulesCard_.top + rHdrH - 1),
        static_cast<float>(rcRulesCard_.right - res.S(1)), static_cast<float>(rcRulesCard_.top + rHdrH - 1));

    SelectObject(hdc, oldF);
}

void ProcessProxyView::ToggleMasterEnabled() {
    bool next = !draft_.enabled;
    if (next) {
        if (!host_.isAdmin) {
            if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.NeedAdminToast"), true);
            return;
        }
        if (!ndisrd::NdisRdClient::IsDriverInstalled()) {
            stats_ = host_.coordinator->GetProcessProxyStats();
            Layout(bounds_);
            InvalidateRect(host_.hwnd, &bounds_, FALSE);
            if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.DriverMissingToast"), true);
            return;
        }
    }

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.enabled = next;
    // 若用户已启用开机自启且当前处于管理员态，启用进程代理时自动升级为静默提权计划任务，避免下次开机缺少权限
    if (next && cfg.autostartEnabled && !cfg.elevatedAutostart && host_.isAdmin) {
        if (AutostartService::SetEnabled(true, true)) {
            cfg.elevatedAutostart = true;
        }
    }
    bool prev = draft_.enabled;
    draft_.enabled = next;
    StartToggleAnim("master", prev, next);
    host_.coordinator->UpdateConfig(cfg);
    stats_ = host_.coordinator->GetProcessProxyStats();
    Layout(bounds_);
    InvalidateRect(host_.hwnd, &bounds_, FALSE);
    if (host_.onConfigUpdated) host_.onConfigUpdated();
    if (host_.onShowToast) {
        if (next && stats_.state == ProcessProxyState::Error) {
            host_.onShowToast(Localization::TW(stats_.statusKey.empty() ? "Redirect.State.Error" : stats_.statusKey), true);
        } else {
            host_.onShowToast(Localization::TW(next ? "Redirect.MasterOnToast" : "Redirect.MasterOffToast"), false);
        }
    }
}

void ProcessProxyView::SaveGatewaySettings() {
    std::string hostStr = TrimAscii(WideToUtf8(GetEditTextW(editHost_)));
    if (hostStr.empty()) hostStr = "127.0.0.1";
    int port = std::atoi(WideToUtf8(GetEditTextW(editPort_)).c_str());
    if (port < 1 || port > 65535) {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Settings.InvalidPort"), true);
        return;
    }

    draft_.socksHost = hostStr;
    draft_.socksPort = port;

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.autoDetectGateway = draft_.autoDetectGateway;
    cfg.processProxy.socksHost = draft_.socksHost;
    cfg.processProxy.socksPort = draft_.socksPort;
    cfg.processProxy.bypassLan = draft_.bypassLan;
    host_.coordinator->UpdateConfig(cfg);
    stats_ = host_.coordinator->GetProcessProxyStats();
    if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.GatewaySaved"), false);
    InvalidateRect(host_.hwnd, &rcEngineCard_, FALSE);
}

void ProcessProxyView::RunTestGatewayAsync() {
    if (testingGateway_) return;
    testingGateway_ = true;
    if (btnTestGw_) SetWindowTextW(btnTestGw_, Localization::TW("Redirect.TestingGateway").c_str());

    std::string hostStr = TrimAscii(WideToUtf8(GetEditTextW(editHost_)));
    if (hostStr.empty()) hostStr = "127.0.0.1";
    int port = std::atoi(WideToUtf8(GetEditTextW(editPort_)).c_str());
    bool autoDet = draft_.autoDetectGateway;
    std::string user = draft_.socksUser;
    std::string pass = draft_.socksPass;
    auto token = host_.lifecycleToken;

    host_.runner->Post(TaskLane::Maintenance, [this, hostStr, port, autoDet, user, pass, token]() {
        if (!token || !token->IsAlive()) return;
        std::string targetHost = hostStr;
        int targetPort = port;
        if (autoDet) {
            ProxyRuntimeInfo rt = host_.coordinator->RefreshProxyRuntimeInfoNow();
            if (rt.valid && rt.EffectiveSocksPort() > 0) {
                targetHost = "127.0.0.1";
                targetPort = rt.EffectiveSocksPort();
            }
        }
        auto [ok, detail] = ProcessProxyEngine::TestSocks5Gateway(targetHost, targetPort, user, pass);
        std::string ep = targetHost + ":" + std::to_string(targetPort);
        host_.postToUi([this, ok, detail, ep]() {
            testingGateway_ = false;
            if (btnTestGw_) SetWindowTextW(btnTestGw_, Localization::TW("Redirect.TestGateway").c_str());
            testResultOk_ = ok;
            testResultText_ = ok
                ? Localization::F2W("Redirect.TestOk", Utf8ToWide(ep), Utf8ToWide(detail))
                : Localization::F1W("Redirect.TestFail", Utf8ToWide(detail));
            stats_ = host_.coordinator->GetProcessProxyStats();
            if (host_.onShowToast) host_.onShowToast(testResultText_, !ok);
            if (visible_) {
                Layout(bounds_);
                InvalidateRect(host_.hwnd, &bounds_, FALSE);
            }
        });
    });
}

void ProcessProxyView::OpenDriverDownloadPage() {
    ShellExecuteW(host_.hwnd, L"open", L"https://github.com/wiresock/ndisapi/releases/latest", nullptr, nullptr, SW_SHOWNORMAL);
}

void ProcessProxyView::RefreshDriverDetection() {
    stats_ = host_.coordinator->GetProcessProxyStats();
    if (stats_.driverPresent) {
        if (draft_.enabled && stats_.state != ProcessProxyState::Running) {
            AppConfig cfg = host_.coordinator->GetConfig();
            host_.coordinator->UpdateConfig(cfg);
            stats_ = host_.coordinator->GetProcessProxyStats();
        }
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.DriverDetectedToast"), false);
    } else {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.DriverMissingToast"), true);
    }
    if (visible_) {
        Layout(bounds_);
        InvalidateRect(host_.hwnd, &bounds_, FALSE);
    }
}

void ProcessProxyView::OpenNewGroupDialog() {
    ProcessProxyGroup init;
    init.id = GenerateShortId();
    init.enabled = false; // 新建分组初始无子项，添加首条规则时将自动开启

    ProcessProxyGroup out;
    int sugPort = SuggestPortForGroupIndex(-1);
    auto occPorts = CollectOccupiedPortsExcept({});
    if (!ShowProcessProxyGroupDialog(host_.hInst, host_.hwnd, init, out, sugPort, occPorts)) return;

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();
    cfg.processProxy.groups.push_back(out);
    cfg.processProxy.EnsureValidGroups();
    draft_.groups = cfg.processProxy.groups;
    draft_.rules = cfg.processProxy.rules;
    selectedGroupId_ = out.id;
    host_.coordinator->UpdateConfig(cfg);
    SyncGroupsList(selectedGroupId_);
    SyncRulesList();
    if (host_.onShowToast) host_.onShowToast(Localization::F1W("Redirect.GroupCreatedToast", Utf8ToWide(out.name)), false);
    InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
    InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
}

void ProcessProxyView::EditGroupAt(int groupIdx) {
    if (groupIdx < 0 || groupIdx >= static_cast<int>(draft_.groups.size())) return;
    bool prevEnabled = draft_.groups[static_cast<size_t>(groupIdx)].enabled;
    ProcessProxyGroup out;
    const auto& curGrp = draft_.groups[static_cast<size_t>(groupIdx)];
    int sugPort = (curGrp.socksPort >= 1 && curGrp.socksPort <= 65535) ? curGrp.socksPort : SuggestPortForGroupIndex(groupIdx);
    auto occPorts = CollectOccupiedPortsExcept(curGrp.id);
    if (!ShowProcessProxyGroupDialog(host_.hInst, host_.hwnd, curGrp, out, sugPort, occPorts)) return;

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();
    size_t totalChildren = 0;
    size_t enabledChildren = 0;
    for (const auto& r : cfg.processProxy.rules) {
        if (r.groupId == out.id) {
            ++totalChildren;
            if (r.enabled) ++enabledChildren;
        }
    }
    // 若用户在弹窗中勾选启用该策略，而子项全为关闭状态，则同步开启其子项以保持不变式一致
    if (out.enabled && totalChildren > 0 && enabledChildren == 0) {
        for (auto& r : cfg.processProxy.rules) {
            if (r.groupId == out.id) {
                if (!r.enabled) StartToggleAnim("r:" + r.id, false, true);
                r.enabled = true;
            }
        }
    }
    for (auto& g : cfg.processProxy.groups) {
        if (g.id == out.id) { g = out; break; }
    }
    cfg.processProxy.EnsureValidGroups();
    bool finalEnabled = false;
    for (const auto& g : cfg.processProxy.groups) {
        if (g.id == out.id) { finalEnabled = g.enabled; break; }
    }
    StartToggleAnim("g:" + out.id, prevEnabled, finalEnabled);
    draft_.groups = cfg.processProxy.groups;
    draft_.rules = cfg.processProxy.rules;
    host_.coordinator->UpdateConfig(cfg);
    SyncGroupsList(out.id);
    SyncRulesList();
    if (host_.onShowToast) {
        host_.onShowToast(Localization::F1W("Redirect.GroupSavedToast", FormatGroupNameW(out)), false);
    }
    InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
    InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
}

void ProcessProxyView::ToggleGroupAt(int groupIdx) {
    if (groupIdx < 0 || groupIdx >= static_cast<int>(draft_.groups.size())) return;
    std::string gid = draft_.groups[static_cast<size_t>(groupIdx)].id;
    std::wstring gName = FormatGroupNameW(draft_.groups[static_cast<size_t>(groupIdx)]);
    bool prevEnabled = draft_.groups[static_cast<size_t>(groupIdx)].enabled;
    int gPort = draft_.groups[static_cast<size_t>(groupIdx)].socksPort;

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();

    bool wantOn = !prevEnabled;
    if (wantOn) {
        size_t totalInGroup = 0;
        size_t enabledInGroup = 0;
        for (const auto& r : cfg.processProxy.rules) {
            if (r.groupId == gid) {
                ++totalInGroup;
                if (r.enabled) ++enabledInGroup;
            }
        }
        if (totalInGroup == 0) {
            if (host_.onShowToast) {
                host_.onShowToast(Localization::F1W("Redirect.GroupNoRulesToast", gName), true);
            }
            return;
        }
        // 分组存在规则但全部未启用时，滑动开启策略分组同步开启组内子项，使策略立即生效
        if (enabledInGroup == 0) {
            for (auto& r : cfg.processProxy.rules) {
                if (r.groupId == gid) {
                    if (!r.enabled) StartToggleAnim("r:" + r.id, false, true);
                    r.enabled = true;
                }
            }
        }
    }

    for (auto& g : cfg.processProxy.groups) {
        if (g.id == gid) { g.enabled = wantOn; gPort = g.socksPort; break; }
    }
    cfg.processProxy.EnsureValidGroups();
    bool finalEnabled = false;
    for (const auto& g : cfg.processProxy.groups) {
        if (g.id == gid) { finalEnabled = g.enabled; break; }
    }

    StartToggleAnim("g:" + gid, prevEnabled, finalEnabled);
    draft_.groups = cfg.processProxy.groups;
    draft_.rules = cfg.processProxy.rules;
    host_.coordinator->UpdateConfig(cfg);
    SyncGroupsList(selectedGroupId_);
    SyncRulesList();
    InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
    InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);

    if (host_.onShowToast) {
        if (finalEnabled) {
            if (gPort >= 1 && gPort <= 65535) {
                host_.onShowToast(Localization::F2W("Redirect.GroupOnPortToast", gName, std::to_wstring(gPort)), false);
            } else {
                host_.onShowToast(Localization::F1W("Redirect.GroupOnToast", gName), false);
            }
        } else {
            host_.onShowToast(Localization::F1W("Redirect.GroupOffToast", gName), false);
        }
    }
}

void ProcessProxyView::DeleteGroupAt(int groupIdx) {
    if (groupIdx < 0 || groupIdx >= static_cast<int>(draft_.groups.size())) return;
    const auto& cur = draft_.groups[static_cast<size_t>(groupIdx)];
    std::string delGid = cur.id;
    size_t childCnt = CountRulesInGroup(delGid);
    std::wstring prompt = Localization::F2W("Redirect.DeleteGroupConfirm", FormatGroupNameW(cur), std::to_wstring(childCnt));
    if (MessageBoxW(host_.hwnd, prompt.c_str(), Localization::TW("Common.Confirm").c_str(), MB_YESNO | MB_ICONQUESTION) != IDYES) {
        return;
    }

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();
    auto& rules = cfg.processProxy.rules;
    rules.erase(std::remove_if(rules.begin(), rules.end(), [&](const ProcessProxyRule& r) { return r.groupId == delGid; }), rules.end());
    auto& groups = cfg.processProxy.groups;
    groups.erase(std::remove_if(groups.begin(), groups.end(), [&](const ProcessProxyGroup& g) { return g.id == delGid; }), groups.end());
    cfg.processProxy.EnsureValidGroups();

    draft_.groups = cfg.processProxy.groups;
    draft_.rules = cfg.processProxy.rules;
    EnsureValidSelectedGroup();
    host_.coordinator->UpdateConfig(cfg);
    SyncGroupsList(selectedGroupId_);
    SyncRulesList();
    InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
    InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
}

void ProcessProxyView::ShowGroupContextMenu(int groupIdx, POINT screenPt) {
    if (groupIdx < 0 || groupIdx >= static_cast<int>(draft_.groups.size())) return;
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, 1, Localization::TW("Redirect.EditGroup").c_str());
    AppendMenuW(menu, MF_STRING, 2, Localization::TW("Redirect.ToggleGroup").c_str());
    AppendMenuW(menu, MF_STRING, 5, Localization::TW("Redirect.CopyClashListenerYaml").c_str());
    AppendMenuW(menu, MF_STRING, 4, Localization::TW("Redirect.ExportSingleGroupMenu").c_str());
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, 3, Localization::TW("Redirect.DeleteGroup").c_str());
    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, screenPt.x, screenPt.y, 0, host_.hwnd, nullptr);
    DestroyMenu(menu);
    if (cmd == 1) EditGroupAt(groupIdx);
    else if (cmd == 2) ToggleGroupAt(groupIdx);
    else if (cmd == 3) DeleteGroupAt(groupIdx);
    else if (cmd == 5) CopyGroupClashYamlAt(groupIdx);
    else if (cmd == 4) {
        const auto& g = draft_.groups[static_cast<size_t>(groupIdx)];
        std::wstring defFile = SanitizeFileNameW(FormatGroupNameW(g)) + L"_policy.json";
        ExportGroupsToFile({ g.id }, defFile);
    }
}

void ProcessProxyView::ShowExportGroupMenu() {
    EnsureValidSelectedGroup();
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, 1, Localization::TW("Redirect.ExportCurrentGroup").c_str());
    AppendMenuW(menu, MF_STRING, 2, Localization::TW("Redirect.ExportAllGroups").c_str());

    RECT brc{};
    if (btnExportGroup_) GetWindowRect(btnExportGroup_, &brc);
    POINT pt{ brc.left, brc.bottom + 2 };
    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, pt.x, pt.y, 0, host_.hwnd, nullptr);
    DestroyMenu(menu);

    if (cmd == 1) {
        const ProcessProxyGroup* cur = FindSelectedGroup();
        if (cur) {
            std::wstring defFile = SanitizeFileNameW(FormatGroupNameW(*cur)) + L"_policy.json";
            ExportGroupsToFile({ cur->id }, defFile);
        }
    } else if (cmd == 2) {
        std::vector<std::string> allIds;
        allIds.reserve(draft_.groups.size());
        for (const auto& g : draft_.groups) allIds.push_back(g.id);
        ExportGroupsToFile(allIds, L"trafficlens_proxy_policies.json");
    }
}

void ProcessProxyView::ExportGroupsToFile(const std::vector<std::string>& groupIds, const std::wstring& defaultFileName) {
    if (groupIds.empty()) return;
    wchar_t fileBuf[MAX_PATH]{};
    wcsncpy_s(fileBuf, defaultFileName.c_str(), _TRUNCATE);

    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = host_.hwnd;
    ofn.lpstrFilter = L"TrafficLens Policy JSON (*.json)\0*.json\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = L"json";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn)) return;

    JsonValue root = JsonValue::MakeObject();
    root.Set("Format", "TrafficLensProcessProxyPolicy");
    root.Set("Version", 1);

    JsonValue groupsArr = JsonValue::MakeArray();
    for (const auto& gid : groupIds) {
        for (const auto& g : draft_.groups) {
            if (g.id != gid) continue;
            JsonValue gObj = JsonValue::MakeObject();
            std::string exportName = g.name.empty() ? WideToUtf8(FormatGroupNameW(g)) : g.name;
            gObj.Set("Name", exportName);
            gObj.Set("Enabled", g.enabled);
            if (g.socksPort >= 1 && g.socksPort <= 65535) {
                gObj.Set("SocksPort", g.socksPort);
            }
            gObj.Set("Note", g.note);

            JsonValue rulesArr = JsonValue::MakeArray();
            for (const auto& r : draft_.rules) {
                if (r.groupId != g.id || TrimAscii(r.target).empty()) continue;
                JsonValue rObj = JsonValue::MakeObject();
                rObj.Set("Target", r.target);
                rObj.Set("MatchMode", static_cast<int>(r.matchMode));
                rObj.Set("ProxyTcp", r.proxyTcp);
                rObj.Set("ProxyUdp", r.proxyUdp);
                rObj.Set("ProxyDns", r.proxyDns);
                rObj.Set("IncludeChildren", r.includeChildren);
                rObj.Set("Enabled", r.enabled);
                rObj.Set("Note", r.note);
                rulesArr.PushBack(std::move(rObj));
            }
            gObj.Set("Rules", std::move(rulesArr));
            groupsArr.PushBack(std::move(gObj));
            break;
        }
    }
    root.Set("Groups", std::move(groupsArr));

    std::string payload = root.Dump(2);
    std::ofstream ofs(fileBuf, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Export.Failed"), true);
        return;
    }
    ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    ofs.flush();
    if (ofs.good()) {
        if (host_.onShowToast) host_.onShowToast(Localization::F1W("Redirect.ExportGroupDone", fileBuf), false);
    } else {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Export.Failed"), true);
    }
}

void ProcessProxyView::ImportGroupsFromFile() {
    wchar_t fileBuf[MAX_PATH]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = host_.hwnd;
    ofn.lpstrFilter = L"TrafficLens Policy JSON (*.json)\0*.json\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (!GetOpenFileNameW(&ofn)) return;

    std::ifstream ifs(fileBuf, std::ios::binary);
    if (!ifs) {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.ImportGroupFail"), true);
        return;
    }
    std::ostringstream ss;
    ss << ifs.rdbuf();

    JsonValue root;
    if (!JsonValue::Parse(ss.str(), root) || !root.IsObject()) {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.ImportGroupFail"), true);
        return;
    }

    struct ImportedGroup {
        std::string name;
        bool enabled = true;
        int socksPort = 0;
        std::string note;
        std::vector<ProcessProxyRule> rules;
    };
    std::vector<ImportedGroup> parsedGroups;

    auto parseRuleObj = [](const JsonValue& item, ProcessProxyRule& outR) -> bool {
        if (!item.IsObject()) return false;
        outR = ProcessProxyRule{};
        outR.id = GenerateShortId();
        if (auto* f = item.Find("Target", true)) outR.target = TrimAscii(f->AsString());
        if (outR.target.empty()) return false;
        if (auto* f = item.Find("MatchMode", true)) {
            int m = static_cast<int>(f->AsInt64(0));
            if (m >= 0 && m <= 2) outR.matchMode = static_cast<ProcessProxyMatchMode>(m);
        }
        if (auto* f = item.Find("ProxyTcp", true)) outR.proxyTcp = f->AsBool(true);
        if (auto* f = item.Find("ProxyUdp", true)) outR.proxyUdp = f->AsBool(true);
        if (auto* f = item.Find("ProxyDns", true)) outR.proxyDns = f->AsBool(true);
        if (auto* f = item.Find("IncludeChildren", true)) outR.includeChildren = f->AsBool(true);
        if (auto* f = item.Find("Enabled", true)) outR.enabled = f->AsBool(true);
        if (auto* f = item.Find("Note", true)) outR.note = f->AsString();
        return true;
    };

    // 格式 1：独立导出的策略分组 JSON（Root.Groups[*].Rules）
    if (auto* gArr = root.Find("Groups", true); gArr && gArr->IsArray()) {
        for (const auto& gItem : gArr->AsArray()) {
            if (!gItem.IsObject()) continue;
            ImportedGroup ig;
            if (auto* f = gItem.Find("Name", true)) ig.name = TrimAscii(f->AsString());
            if (ig.name.empty()) continue;
            if (auto* f = gItem.Find("Enabled", true)) ig.enabled = f->AsBool(true);
            if (auto* f = gItem.Find("SocksPort", true)) {
                int sp = static_cast<int>(f->AsInt64(0));
                ig.socksPort = (sp >= 1 && sp <= 65535) ? sp : 0;
            }
            if (auto* f = gItem.Find("Note", true)) ig.note = TrimAscii(f->AsString());
            if (auto* rArr = gItem.Find("Rules", true); rArr && rArr->IsArray()) {
                for (const auto& rItem : rArr->AsArray()) {
                    ProcessProxyRule r;
                    if (parseRuleObj(rItem, r)) ig.rules.push_back(std::move(r));
                }
            }
            parsedGroups.push_back(std::move(ig));
        }
    } else if (auto* pp = root.Find("ProcessProxy", true); pp && pp->IsObject()) {
        // 格式 2：兼容从完整配置备份文件直接导入 ProcessProxy 分组
        std::unordered_map<std::string, size_t> idToIdx;
        if (auto* gArr2 = pp->Find("Groups", true); gArr2 && gArr2->IsArray()) {
            for (const auto& gItem : gArr2->AsArray()) {
                if (!gItem.IsObject()) continue;
                ImportedGroup ig;
                std::string oldId;
                if (auto* f = gItem.Find("Id", true)) oldId = TrimAscii(f->AsString());
                if (auto* f = gItem.Find("Name", true)) ig.name = TrimAscii(f->AsString());
                if (ig.name.empty()) ig.name = WideToUtf8(Localization::TW("Redirect.DefaultGroup"));
                if (auto* f = gItem.Find("Enabled", true)) ig.enabled = f->AsBool(true);
                if (auto* f = gItem.Find("SocksPort", true)) {
                    int sp = static_cast<int>(f->AsInt64(0));
                    ig.socksPort = (sp >= 1 && sp <= 65535) ? sp : 0;
                }
                if (auto* f = gItem.Find("Note", true)) ig.note = TrimAscii(f->AsString());
                idToIdx[oldId] = parsedGroups.size();
                parsedGroups.push_back(std::move(ig));
            }
        }
        if (parsedGroups.empty()) {
            ImportedGroup ig;
            ig.name = WideToUtf8(Localization::TW("Redirect.DefaultGroup"));
            parsedGroups.push_back(std::move(ig));
        }
        if (auto* rArr2 = pp->Find("Rules", true); rArr2 && rArr2->IsArray()) {
            for (const auto& rItem : rArr2->AsArray()) {
                ProcessProxyRule r;
                if (!parseRuleObj(rItem, r)) continue;
                std::string oldGid;
                if (auto* f = rItem.Find("GroupId", true)) oldGid = TrimAscii(f->AsString());
                auto it = idToIdx.find(oldGid);
                size_t gi = (it != idToIdx.end()) ? it->second : 0;
                parsedGroups[gi].rules.push_back(std::move(r));
            }
        }
    }

    if (parsedGroups.empty()) {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.ImportGroupFail"), true);
        return;
    }

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();

    size_t importedGroupCount = 0;
    size_t importedRuleCount = 0;
    std::string lastGroupId = selectedGroupId_;

    for (auto& ig : parsedGroups) {
        std::string targetGid;
        for (const auto& existing : cfg.processProxy.groups) {
            std::string existDisp = existing.name.empty() ? WideToUtf8(FormatGroupNameW(existing)) : existing.name;
            if (EqualsIgnoreCase(existDisp, ig.name)) {
                targetGid = existing.id;
                break;
            }
        }
        if (targetGid.empty()) {
            ProcessProxyGroup ng;
            ng.id = GenerateShortId();
            ng.name = ig.name;
            ng.enabled = ig.enabled;
            ng.socksPort = ig.socksPort;
            ng.note = ig.note;
            targetGid = ng.id;
            cfg.processProxy.groups.push_back(std::move(ng));
        }
        ++importedGroupCount;
        lastGroupId = targetGid;

        for (auto& r : ig.rules) {
            bool dup = false;
            for (const auto& er : cfg.processProxy.rules) {
                if (er.groupId == targetGid && er.matchMode == r.matchMode && EqualsIgnoreCase(er.target, r.target)) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                r.groupId = targetGid;
                cfg.processProxy.rules.push_back(std::move(r));
                ++importedRuleCount;
            }
        }
    }

    cfg.processProxy.EnsureValidGroups();
    draft_.groups = cfg.processProxy.groups;
    draft_.rules = cfg.processProxy.rules;
    selectedGroupId_ = lastGroupId;
    host_.coordinator->UpdateConfig(cfg);
    SyncGroupsList(selectedGroupId_);
    SyncRulesList();
    if (host_.onShowToast) {
        host_.onShowToast(Localization::F2W("Redirect.ImportGroupDone",
            std::to_wstring(importedGroupCount), std::to_wstring(importedRuleCount)), false);
    }
    InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
    InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
}

void ProcessProxyView::OpenAddAppDialog() {
    EnsureValidSelectedGroup();
    ProcessProxyRule init;
    init.id = GenerateShortId();
    init.groupId = selectedGroupId_;
    init.matchMode = ProcessProxyMatchMode::ProcessName;
    init.proxyTcp = true;
    init.proxyUdp = true;
    init.proxyDns = true;
    init.includeChildren = true;
    init.enabled = true;

    ProcessProxyRule out;
    if (!ShowProcessProxyRuleDialog(host_.hInst, host_.hwnd, init, draft_.groups, out)) return;

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();
    if (out.groupId.empty()) out.groupId = selectedGroupId_;
    bool hadEnabled = cfg.processProxy.CountEnabledRulesInGroup(out.groupId) > 0;
    bool prevGrpOn = cfg.processProxy.IsGroupEnabled(out.groupId);
    cfg.processProxy.rules.push_back(out);
    if (out.enabled && !hadEnabled) {
        for (auto& g : cfg.processProxy.groups) {
            if (g.id == out.groupId) { g.enabled = true; break; }
        }
    }
    cfg.processProxy.EnsureValidGroups();
    StartToggleAnim("g:" + out.groupId, prevGrpOn, cfg.processProxy.IsGroupEnabled(out.groupId));
    draft_.groups = cfg.processProxy.groups;
    draft_.rules = cfg.processProxy.rules;
    selectedGroupId_ = out.groupId;
    host_.coordinator->UpdateConfig(cfg);
    SyncGroupsList(selectedGroupId_);
    SyncRulesList(out.id);
    if (host_.onShowToast) host_.onShowToast(Localization::F1W("Redirect.AddedToast", FormatRuleTargetDisplayW(out)), false);
    InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
    InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
}

void ProcessProxyView::OpenAddDirPicker() {
    EnsureValidSelectedGroup();
    std::wstring folder;
    if (!PickDirectoryModern(host_.hwnd, folder) || folder.empty()) return;

    ProcessProxyRule init;
    init.id = GenerateShortId();
    init.groupId = selectedGroupId_;
    init.target = WideToUtf8(folder);
    init.matchMode = ProcessProxyMatchMode::Directory;
    init.proxyTcp = true;
    init.proxyUdp = true;
    init.proxyDns = true;
    init.includeChildren = true;
    init.enabled = true;

    ProcessProxyRule out;
    if (!ShowProcessProxyRuleDialog(host_.hInst, host_.hwnd, init, draft_.groups, out)) return;

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();
    if (out.groupId.empty()) out.groupId = selectedGroupId_;
    bool hadEnabled = cfg.processProxy.CountEnabledRulesInGroup(out.groupId) > 0;
    bool prevGrpOn = cfg.processProxy.IsGroupEnabled(out.groupId);
    cfg.processProxy.rules.push_back(out);
    if (out.enabled && !hadEnabled) {
        for (auto& g : cfg.processProxy.groups) {
            if (g.id == out.groupId) { g.enabled = true; break; }
        }
    }
    cfg.processProxy.EnsureValidGroups();
    StartToggleAnim("g:" + out.groupId, prevGrpOn, cfg.processProxy.IsGroupEnabled(out.groupId));
    draft_.groups = cfg.processProxy.groups;
    draft_.rules = cfg.processProxy.rules;
    selectedGroupId_ = out.groupId;
    host_.coordinator->UpdateConfig(cfg);
    SyncGroupsList(selectedGroupId_);
    SyncRulesList(out.id);
    if (host_.onShowToast) host_.onShowToast(Localization::F1W("Redirect.AddedToast", FormatRuleTargetDisplayW(out)), false);
    InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
    InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
}

void ProcessProxyView::EditSelectedRule() {
    int idx = lvRules_ ? ListView_GetNextItem(lvRules_, -1, LVNI_SELECTED) : -1;
    if (idx < 0 || idx >= static_cast<int>(visibleRuleIndices_.size())) {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Watch.SelectFirst"), true);
        return;
    }
    size_t realIdx = visibleRuleIndices_[static_cast<size_t>(idx)];
    if (realIdx >= draft_.rules.size()) return;

    ProcessProxyRule prevRule = draft_.rules[realIdx];
    ProcessProxyRule out;
    if (!ShowProcessProxyRuleDialog(host_.hInst, host_.hwnd, prevRule, draft_.groups, out)) return;

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();
    bool prevOldGrpOn = cfg.processProxy.IsGroupEnabled(prevRule.groupId);
    bool prevNewGrpOn = cfg.processProxy.IsGroupEnabled(out.groupId);
    bool newGrpHadEnabled = cfg.processProxy.CountEnabledRulesInGroup(out.groupId) > 0;
    for (auto& r : cfg.processProxy.rules) {
        if (r.id == out.id) { r = out; break; }
    }
    if (out.enabled && !newGrpHadEnabled) {
        for (auto& g : cfg.processProxy.groups) {
            if (g.id == out.groupId) { g.enabled = true; break; }
        }
    }
    cfg.processProxy.EnsureValidGroups();
    StartToggleAnim("r:" + out.id, prevRule.enabled, out.enabled);
    StartToggleAnim("g:" + prevRule.groupId, prevOldGrpOn, cfg.processProxy.IsGroupEnabled(prevRule.groupId));
    if (out.groupId != prevRule.groupId) {
        StartToggleAnim("g:" + out.groupId, prevNewGrpOn, cfg.processProxy.IsGroupEnabled(out.groupId));
    }
    draft_.groups = cfg.processProxy.groups;
    draft_.rules = cfg.processProxy.rules;
    selectedGroupId_ = out.groupId;
    host_.coordinator->UpdateConfig(cfg);
    SyncGroupsList(selectedGroupId_);
    SyncRulesList(out.id);
    InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
    InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
}

void ProcessProxyView::ToggleRuleAt(int visibleRowIdx) {
    if (visibleRowIdx < 0 || visibleRowIdx >= static_cast<int>(visibleRuleIndices_.size())) return;
    size_t realIdx = visibleRuleIndices_[static_cast<size_t>(visibleRowIdx)];
    if (realIdx >= draft_.rules.size()) return;
    const ProcessProxyRule origRule = draft_.rules[realIdx];
    std::string targetId = origRule.id;
    std::wstring ruleDisp = FormatRuleTargetDisplayW(origRule);

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();
    std::string gid = origRule.groupId;
    size_t prevEnabledInGroup = cfg.processProxy.CountEnabledRulesInGroup(gid);
    bool prevGroupEnabled = cfg.processProxy.IsGroupEnabled(gid);
    std::wstring groupDisp;
    for (const auto& g : cfg.processProxy.groups) {
        if (g.id == gid) { groupDisp = FormatGroupNameW(g); break; }
    }

    bool nextRuleOn = !origRule.enabled;
    for (auto& r : cfg.processProxy.rules) {
        if (r.id == targetId) {
            r.enabled = nextRuleOn;
            break;
        }
    }

    bool groupAutoActivated = false;
    bool groupAutoDeactivated = false;
    if (nextRuleOn) {
        // 原分组因无已启用子项处于自动关闭态时，开启任一子项同步激活所属策略分组
        if (!prevGroupEnabled && prevEnabledInGroup == 0) {
            for (auto& g : cfg.processProxy.groups) {
                if (g.id == gid) { g.enabled = true; groupAutoActivated = true; break; }
            }
        }
    }
    cfg.processProxy.EnsureValidGroups();
    bool afterGroupEnabled = cfg.processProxy.IsGroupEnabled(gid);
    if (!nextRuleOn && prevGroupEnabled && !afterGroupEnabled) {
        groupAutoDeactivated = true;
    }

    StartToggleAnim("r:" + targetId, origRule.enabled, nextRuleOn);
    if (prevGroupEnabled != afterGroupEnabled) {
        StartToggleAnim("g:" + gid, prevGroupEnabled, afterGroupEnabled);
    }

    draft_.groups = cfg.processProxy.groups;
    draft_.rules = cfg.processProxy.rules;
    host_.coordinator->UpdateConfig(cfg);
    SyncGroupsList(selectedGroupId_);
    SyncRulesList(targetId);
    InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
    InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);

    if (host_.onShowToast) {
        if (nextRuleOn) {
            if (groupAutoActivated) {
                host_.onShowToast(Localization::F2W("Redirect.RuleOnAutoGroupToast", ruleDisp, groupDisp), false);
            } else if (afterGroupEnabled) {
                host_.onShowToast(Localization::F1W("Redirect.RuleOnToast", ruleDisp), false);
            } else {
                host_.onShowToast(Localization::F2W("Redirect.RuleOnGroupPausedToast", ruleDisp, groupDisp), false);
            }
        } else {
            if (groupAutoDeactivated) {
                host_.onShowToast(Localization::F2W("Redirect.RuleOffAutoGroupToast", ruleDisp, groupDisp), false);
            } else {
                host_.onShowToast(Localization::F1W("Redirect.RuleOffToast", ruleDisp), false);
            }
        }
    }
}

void ProcessProxyView::OpenRuleRootDirectory(int visibleRowIdx) {
    if (visibleRowIdx < 0 || visibleRowIdx >= static_cast<int>(visibleRuleIndices_.size())) return;
    size_t realIdx = visibleRuleIndices_[static_cast<size_t>(visibleRowIdx)];
    if (realIdx >= draft_.rules.size()) return;
    const auto& r = draft_.rules[realIdx];

    if (r.matchMode == ProcessProxyMatchMode::Directory) {
        std::wstring dir = Utf8ToWide(r.target);
        if (GetFileAttributesW(dir.c_str()) != INVALID_FILE_ATTRIBUTES) {
            ShellExecuteW(host_.hwnd, L"open", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        } else if (host_.onShowToast) {
            host_.onShowToast(Localization::F1W("Redirect.OpenDirFail", dir), true);
        }
        return;
    }

    if (r.matchMode == ProcessProxyMatchMode::FullPath) {
        std::wstring full = Utf8ToWide(r.target);
        if (GetFileAttributesW(full.c_str()) != INVALID_FILE_ATTRIBUTES) {
            std::wstring param = L"/select,\"" + full + L"\"";
            ShellExecuteW(host_.hwnd, L"open", L"explorer.exe", param.c_str(), nullptr, SW_SHOWNORMAL);
            return;
        }
        size_t slash = full.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            std::wstring parent = full.substr(0, slash);
            if (GetFileAttributesW(parent.c_str()) != INVALID_FILE_ATTRIBUTES) {
                ShellExecuteW(host_.hwnd, L"open", parent.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                return;
            }
        }
        if (host_.onOpenProcessFolder) {
            host_.onOpenProcessFolder(ExtractIconLookupKey(r));
        } else if (host_.onShowToast) {
            host_.onShowToast(Localization::F1W("Redirect.OpenDirFail", full), true);
        }
        return;
    }

    if (host_.onOpenProcessFolder) {
        host_.onOpenProcessFolder(r.target);
    }
}

void ProcessProxyView::MoveRuleToGroup(int visibleRowIdx, const std::string& targetGroupId) {
    if (visibleRowIdx < 0 || visibleRowIdx >= static_cast<int>(visibleRuleIndices_.size())) return;
    size_t realIdx = visibleRuleIndices_[static_cast<size_t>(visibleRowIdx)];
    if (realIdx >= draft_.rules.size()) return;
    std::string ruleId = draft_.rules[realIdx].id;

    std::string srcGid = draft_.rules[realIdx].groupId;
    bool ruleWasEnabled = draft_.rules[realIdx].enabled;

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();
    bool prevSrcOn = cfg.processProxy.IsGroupEnabled(srcGid);
    bool prevDstOn = cfg.processProxy.IsGroupEnabled(targetGroupId);
    bool dstHadEnabled = cfg.processProxy.CountEnabledRulesInGroup(targetGroupId) > 0;
    std::wstring dstName;
    for (const auto& g : cfg.processProxy.groups) {
        if (g.id == targetGroupId) { dstName = FormatGroupNameW(g); break; }
    }
    if (dstName.empty()) return;

    for (auto& r : cfg.processProxy.rules) {
        if (r.id == ruleId) { r.groupId = targetGroupId; break; }
    }
    if (ruleWasEnabled && !dstHadEnabled) {
        for (auto& g : cfg.processProxy.groups) {
            if (g.id == targetGroupId) { g.enabled = true; break; }
        }
    }
    cfg.processProxy.EnsureValidGroups();
    StartToggleAnim("g:" + srcGid, prevSrcOn, cfg.processProxy.IsGroupEnabled(srcGid));
    StartToggleAnim("g:" + targetGroupId, prevDstOn, cfg.processProxy.IsGroupEnabled(targetGroupId));
    draft_.groups = cfg.processProxy.groups;
    draft_.rules = cfg.processProxy.rules;
    host_.coordinator->UpdateConfig(cfg);
    SyncGroupsList(selectedGroupId_);
    SyncRulesList();
    if (host_.onShowToast) host_.onShowToast(Localization::F1W("Redirect.MovedToGroupToast", dstName), false);
    InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
    InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
}

void ProcessProxyView::DeleteSelectedRule() {
    int idx = lvRules_ ? ListView_GetNextItem(lvRules_, -1, LVNI_SELECTED) : -1;
    if (idx < 0 || idx >= static_cast<int>(visibleRuleIndices_.size())) {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Watch.SelectFirst"), true);
        return;
    }
    size_t realIdx = visibleRuleIndices_[static_cast<size_t>(idx)];
    if (realIdx >= draft_.rules.size()) return;

    const auto& cur = draft_.rules[realIdx];
    std::wstring prompt = Localization::F1W("Redirect.DeleteConfirm", FormatRuleTargetDisplayW(cur));
    if (MessageBoxW(host_.hwnd, prompt.c_str(), Localization::TW("Common.Confirm").c_str(), MB_YESNO | MB_ICONQUESTION) != IDYES) {
        return;
    }
    std::string delId = cur.id;
    std::string delGid = cur.groupId;
    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();
    bool prevGrpOn = cfg.processProxy.IsGroupEnabled(delGid);
    auto& vec = cfg.processProxy.rules;
    vec.erase(std::remove_if(vec.begin(), vec.end(), [&](const ProcessProxyRule& r) { return r.id == delId; }), vec.end());
    cfg.processProxy.EnsureValidGroups();
    StartToggleAnim("g:" + delGid, prevGrpOn, cfg.processProxy.IsGroupEnabled(delGid));
    draft_.groups = cfg.processProxy.groups;
    draft_.rules = cfg.processProxy.rules;
    host_.coordinator->UpdateConfig(cfg);
    SyncGroupsList(selectedGroupId_);
    SyncRulesList();
    InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
    InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
}

bool ProcessProxyView::HandleDeleteKey() {
    if (!visible_) return false;
    HWND focusWnd = GetFocus();
    if (focusWnd == lvGroups_ && lvGroups_) {
        int gIdx = ListView_GetNextItem(lvGroups_, -1, LVNI_SELECTED);
        if (gIdx >= 0) {
            DeleteGroupAt(gIdx);
            return true;
        }
    }
    if (lvRules_) {
        int idx = ListView_GetNextItem(lvRules_, -1, LVNI_SELECTED);
        if (idx >= 0) {
            DeleteSelectedRule();
            return true;
        }
    }
    return false;
}

void ProcessProxyView::ShowRuleContextMenu(int visibleRowIdx, POINT screenPt) {
    if (visibleRowIdx < 0 || visibleRowIdx >= static_cast<int>(visibleRuleIndices_.size())) return;
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, 1, Localization::TW("Ctx.WatchEdit").c_str());
    AppendMenuW(menu, MF_STRING, 2, Localization::TW("Ctx.WatchToggle").c_str());
    AppendMenuW(menu, MF_STRING, 4, Localization::TW("Redirect.OpenRootDir").c_str());

    if (draft_.groups.size() > 1) {
        HMENU moveSub = CreatePopupMenu();
        if (moveSub) {
            int added = 0;
            for (size_t gi = 0; gi < draft_.groups.size() && gi < 100; ++gi) {
                if (draft_.groups[gi].id == selectedGroupId_) continue;
                AppendMenuW(moveSub, MF_STRING, 100 + static_cast<UINT>(gi), FormatGroupNameW(draft_.groups[gi]).c_str());
                ++added;
            }
            if (added > 0) {
                AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(moveSub), Localization::TW("Redirect.MoveToGroup").c_str());
            } else {
                DestroyMenu(moveSub);
            }
        }
    }

    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, 3, Localization::TW("Ctx.WatchDelete").c_str());
    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, screenPt.x, screenPt.y, 0, host_.hwnd, nullptr);
    DestroyMenu(menu);
    if (cmd == 1) EditSelectedRule();
    else if (cmd == 2) ToggleRuleAt(visibleRowIdx);
    else if (cmd == 3) DeleteSelectedRule();
    else if (cmd == 4) OpenRuleRootDirectory(visibleRowIdx);
    else if (cmd >= 100 && cmd < 100 + static_cast<UINT>(draft_.groups.size())) {
        MoveRuleToGroup(visibleRowIdx, draft_.groups[cmd - 100].id);
    }
}

bool ProcessProxyView::HandleCommand(WORD id, WORD code, HWND /*ctl*/) {
    if (!visible_) return false;
    if ((id == kIdEditSocksHost || id == kIdEditSocksPort) && code == EN_CHANGE && !suppressEditChange_) {
        return true;
    }
    if (code != BN_CLICKED) return false;

    switch (id) {
        case kIdBtnApplyGw:     SaveGatewaySettings(); return true;
        case kIdBtnTestGw:      RunTestGatewayAsync(); return true;
        case kIdBtnElevate:     if (host_.onElevateRestart) host_.onElevateRestart(); return true;
        case kIdBtnDownloadDrv: OpenDriverDownloadPage(); return true;
        case kIdBtnRefreshDrv:  RefreshDriverDetection(); return true;
        case kIdBtnNewGroup:    OpenNewGroupDialog(); return true;
        case kIdBtnImportGroup: ImportGroupsFromFile(); return true;
        case kIdBtnExportGroup: ShowExportGroupMenu(); return true;
        case kIdBtnAddApp:      OpenAddAppDialog(); return true;
        case kIdBtnAddDir:      OpenAddDirPicker(); return true;
        case kIdBtnEdit:        EditSelectedRule(); return true;
        case kIdBtnDelete:      DeleteSelectedRule(); return true;
        default: break;
    }
    return false;
}

bool ProcessProxyView::HandleDrawItem(const DRAWITEMSTRUCT* dis) {
    if (!visible_ || !dis) return false;
    const auto& pal = ThemeManager::Colors();
    auto& res = *host_.res;
    switch (dis->CtlID) {
        case kIdBtnNewGroup:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Primary, VectorIconId::None, res.fontSmall, pal.bgSurface, res.dpi);
            return true;
        case kIdBtnImportGroup:
        case kIdBtnExportGroup:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Secondary, VectorIconId::None, res.fontSmall, pal.bgSurface, res.dpi);
            return true;
        case kIdBtnAddApp:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Primary, VectorIconId::None, res.fontSmall, pal.bgSurface, res.dpi);
            return true;
        case kIdBtnAddDir:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Secondary, VectorIconId::None, res.fontSmall, pal.bgSurface, res.dpi);
            return true;
        case kIdBtnEdit:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Secondary, VectorIconId::None, res.fontSmall, pal.bgSurface, res.dpi);
            return true;
        case kIdBtnDelete:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Danger, VectorIconId::None, res.fontSmall, pal.bgSurface, res.dpi);
            return true;
        case kIdBtnApplyGw:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Primary, VectorIconId::None, res.fontSmall, pal.bgSurface, res.dpi);
            return true;
        case kIdBtnTestGw:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Secondary, VectorIconId::None, res.fontSmall, pal.bgSurface, res.dpi);
            return true;
        case kIdBtnElevate:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Primary, VectorIconId::None, res.fontSmall, pal.dangerSoft, res.dpi);
            return true;
        case kIdBtnDownloadDrv:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Primary, VectorIconId::None, res.fontSmall, pal.dangerSoft, res.dpi);
            return true;
        case kIdBtnRefreshDrv:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Secondary, VectorIconId::None, res.fontSmall, pal.dangerSoft, res.dpi);
            return true;
        default:
            break;
    }
    return false;
}

bool ProcessProxyView::HandleCtlColorEdit(HDC hdc, HWND ctl, HBRUSH& outBrush) {
    if (!visible_) return false;
    if (ctl != editHost_ && ctl != editPort_) return false;
    const auto& pal = ThemeManager::Colors();
    bool dis = !IsWindowEnabled(ctl);
    SetBkColor(hdc, dis ? pal.bgMuted : pal.bgSurface);
    SetTextColor(hdc, dis ? pal.textMuted : pal.textPrimary);
    outBrush = dis ? host_.res->brMuted : host_.res->brSurface;
    return true;
}

bool ProcessProxyView::HandleNotify(const NMHDR* hdr, LRESULT& outResult) {
    if (!visible_ || !hdr) return false;

    // 左侧策略分组列表消息
    if (hdr->hwndFrom == lvGroups_) {
        if (hdr->code == LVN_GETDISPINFOW) {
            auto* di = reinterpret_cast<NMLVDISPINFOW*>(const_cast<NMHDR*>(hdr));
            int row = di->item.iItem;
            if (row < 0 || row >= static_cast<int>(draft_.groups.size())) return true;
            if (di->item.mask & LVIF_TEXT) {
                dispBuf_ = (di->item.iSubItem == 1) ? FormatGroupNameW(draft_.groups[static_cast<size_t>(row)]) : std::wstring{};
                wcsncpy_s(di->item.pszText, di->item.cchTextMax, dispBuf_.c_str(), _TRUNCATE);
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == LVN_ITEMCHANGED && !suppressGroupNotify_) {
            auto* nm = reinterpret_cast<const NMLISTVIEW*>(hdr);
            if ((nm->uChanged & LVIF_STATE) && (nm->uNewState & LVIS_SELECTED) &&
                nm->iItem >= 0 && nm->iItem < static_cast<int>(draft_.groups.size())) {
                const std::string& nextId = draft_.groups[static_cast<size_t>(nm->iItem)].id;
                if (nextId != selectedGroupId_) {
                    selectedGroupId_ = nextId;
                    SyncRulesList();
                    InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
                }
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == NM_CLICK) {
            auto* act = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
            if (act->iItem >= 0 && act->iSubItem == 0) {
                ToggleGroupAt(act->iItem);
                outResult = 0;
                return true;
            }
        }
        if (hdr->code == NM_DBLCLK) {
            auto* act = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
            if (act->iItem >= 0) {
                if (act->iSubItem == 0) ToggleGroupAt(act->iItem);
                else EditGroupAt(act->iItem);
                outResult = 0;
                return true;
            }
        }
        if (hdr->code == NM_RCLICK) {
            auto* act = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
            if (act->iItem >= 0) {
                POINT pt{};
                GetCursorPos(&pt);
                ShowGroupContextMenu(act->iItem, pt);
                outResult = 0;
                return true;
            }
        }
        if (hdr->code == NM_CUSTOMDRAW) {
            outResult = OnGroupsCustomDraw(reinterpret_cast<NMLVCUSTOMDRAW*>(const_cast<NMHDR*>(hdr)));
            return true;
        }
        return false;
    }

    // 右侧规则列表消息
    if (hdr->hwndFrom != lvRules_) return false;

    if (hdr->code == LVN_GETDISPINFOW) {
        auto* di = reinterpret_cast<NMLVDISPINFOW*>(const_cast<NMHDR*>(hdr));
        int row = di->item.iItem;
        if (row < 0 || row >= static_cast<int>(visibleRuleIndices_.size())) return true;
        const auto& r = draft_.rules[visibleRuleIndices_[static_cast<size_t>(row)]];
        if (di->item.mask & LVIF_TEXT) {
            switch (di->item.iSubItem) {
                case 0: dispBuf_.clear(); break;
                case 1: dispBuf_ = FormatRuleTargetDisplayW(r); break;
                case 2: dispBuf_ = FormatRuleModeW(r.matchMode); break;
                case 3: dispBuf_ = FormatRuleProtocolsW(r); break;
                case 4: dispBuf_ = Localization::TW(r.includeChildren ? "Redirect.Child.Yes" : "Redirect.Child.No"); break;
                case 5: dispBuf_ = Utf8ToWide(r.note.empty() ? "-" : r.note); break;
                default: dispBuf_.clear(); break;
            }
            wcsncpy_s(di->item.pszText, di->item.cchTextMax, dispBuf_.c_str(), _TRUNCATE);
        }
        outResult = 0;
        return true;
    }

    if (hdr->code == NM_CLICK) {
        auto* act = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
        if (act->iItem >= 0 && act->iSubItem == 0) {
            ToggleRuleAt(act->iItem);
            outResult = 0;
            return true;
        }
    }

    if (hdr->code == NM_DBLCLK) {
        auto* act = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
        if (act->iItem >= 0) {
            if (act->iSubItem == 0) ToggleRuleAt(act->iItem);
            else EditSelectedRule();
            outResult = 0;
            return true;
        }
    }

    if (hdr->code == NM_RCLICK) {
        auto* act = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
        if (act->iItem >= 0) {
            POINT pt{};
            GetCursorPos(&pt);
            ShowRuleContextMenu(act->iItem, pt);
            outResult = 0;
            return true;
        }
    }

    if (hdr->code == NM_CUSTOMDRAW) {
        outResult = OnRulesCustomDraw(reinterpret_cast<NMLVCUSTOMDRAW*>(const_cast<NMHDR*>(hdr)));
        return true;
    }

    return false;
}

LRESULT ProcessProxyView::OnGroupsCustomDraw(NMLVCUSTOMDRAW* cd) {
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    auto& res = *host_.res;

    switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT:
            return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT;
        case CDDS_POSTPAINT:
            VirtualListView::FillEmptyAreaPostPaint(lvGroups_, cd);
            return CDRF_DODEFAULT;
        case CDDS_ITEMPREPAINT:
            return CDRF_NOTIFYSUBITEMDRAW;
        case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
            int row = static_cast<int>(cd->nmcd.dwItemSpec);
            int sub = cd->iSubItem;
            if (row < 0 || row >= static_cast<int>(draft_.groups.size())) return CDRF_DODEFAULT;
            const auto& g = draft_.groups[static_cast<size_t>(row)];
            bool selected = (g.id == selectedGroupId_);
            COLORREF rowBg = selected ? pal.bgRowSelected : pal.bgSurface;

            RECT cell{};
            VirtualListView::GetSubItemRectFixed(lvGroups_, row, sub, cell);
            VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cell, rowBg);

            if (sub == 0) {
                {
                    Gdiplus::Graphics gr(cd->nmcd.hdc);
                    gr.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
                    if (selected) {
                        Gdiplus::SolidBrush bar(ToGpColor(acc.base));
                        gr.FillRectangle(&bar,
                            static_cast<float>(cell.left + res.S(2)),
                            static_cast<float>(cell.top + res.S(7)),
                            res.Sf(3.0f),
                            static_cast<float>((cell.bottom - cell.top) - res.S(14)));
                    }
                    int swW = res.S(30);
                    int swH = res.S(16);
                    int areaL = cell.left + res.S(7);
                    int swX = areaL + std::max(0, (static_cast<int>(cell.right - areaL) - swW) / 2);
                    int swY = cell.top + ((cell.bottom - cell.top) - swH) / 2;
                    RECT swRc{ swX, swY, swX + swW, swY + swH };
                    float prog = GetToggleProgress("g:" + g.id, g.enabled);
                    bool emptyGroup = (CountRulesInGroup(g.id) == 0);
                    DrawFluentToggleProgressAA(gr, swRc, prog, false, emptyGroup, res.dpi);
                }
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cell);
                return CDRF_SKIPDEFAULT;
            }

            if (sub == 1) {
                SetBkMode(cd->nmcd.hdc, TRANSPARENT);
                size_t cnt = CountRulesInGroup(g.id);
                std::wstring cntTxt = Localization::F1W("Redirect.GroupItemCount", std::to_wstring(cnt));
                if (g.socksPort >= 1 && g.socksPort <= 65535) {
                    cntTxt = L":" + std::to_wstring(g.socksPort) + L" · " + cntTxt;
                }

                HGDIOBJ of = SelectObject(cd->nmcd.hdc, res.fontBadge);
                SIZE csz{};
                GetTextExtentPoint32W(cd->nmcd.hdc, cntTxt.c_str(), static_cast<int>(cntTxt.size()), &csz);
                int cntW = std::max<int>(res.S(28), csz.cx + res.S(8));

                RECT cntRc{ std::max<LONG>(cell.left, cell.right - res.S(10) - cntW), cell.top, cell.right - res.S(10), cell.bottom };
                SetTextColor(cd->nmcd.hdc, (selected || g.socksPort > 0) ? (g.enabled ? acc.base : pal.textMuted) : pal.textMuted);
                DrawTextW(cd->nmcd.hdc, cntTxt.c_str(), -1, &cntRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

                SelectObject(cd->nmcd.hdc, selected ? res.fontMedium : res.fontRegular);
                SetTextColor(cd->nmcd.hdc, g.enabled ? (selected ? pal.textPrimary : pal.textBody) : pal.textMuted);
                RECT nameRc{ cell.left + res.S(4), cell.top, cntRc.left - res.S(6), cell.bottom };
                if (nameRc.right > nameRc.left) {
                    DrawTextW(cd->nmcd.hdc, FormatGroupNameW(g).c_str(), -1, &nameRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                }
                SelectObject(cd->nmcd.hdc, of);
                VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cell);
                return CDRF_SKIPDEFAULT;
            }
            return CDRF_DODEFAULT;
        }
        default:
            return CDRF_DODEFAULT;
    }
}

LRESULT ProcessProxyView::OnRulesCustomDraw(NMLVCUSTOMDRAW* cd) {
    const auto& pal = ThemeManager::Colors();
    auto& res = *host_.res;

    if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) {
        if (visibleRuleIndices_.empty()) {
            RECT rc{};
            GetClientRect(lvRules_, &rc);
            HWND hdr = ListView_GetHeader(lvRules_);
            if (hdr) {
                RECT hrc{};
                GetWindowRect(hdr, &hrc);
                rc.top += (hrc.bottom - hrc.top);
            }
            FillRect(cd->nmcd.hdc, &rc, res.brSurface);
            SetBkMode(cd->nmcd.hdc, TRANSPARENT);
            HGDIOBJ of = SelectObject(cd->nmcd.hdc, res.fontRegular);
            SetTextColor(cd->nmcd.hdc, pal.textMuted);
            RECT tr = rc;
            InflateRect(&tr, -res.S(24), -res.S(16));
            DrawTextW(cd->nmcd.hdc, Localization::TW("Redirect.RulesEmptyGroupHint").c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_WORDBREAK);
            SelectObject(cd->nmcd.hdc, of);
            return CDRF_SKIPDEFAULT;
        }
        return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT;
    }

    if (cd->nmcd.dwDrawStage == CDDS_POSTPAINT) {
        VirtualListView::FillEmptyAreaPostPaint(lvRules_, cd);
        return CDRF_DODEFAULT;
    }

    if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
        return CDRF_NOTIFYSUBITEMDRAW;
    }

    if (cd->nmcd.dwDrawStage == (CDDS_ITEMPREPAINT | CDDS_SUBITEM)) {
        int row = static_cast<int>(cd->nmcd.dwItemSpec);
        int sub = cd->iSubItem;
        if (row < 0 || row >= static_cast<int>(visibleRuleIndices_.size())) return CDRF_DODEFAULT;

        const ProcessProxyGroup* curGrp = FindSelectedGroup();
        bool grpEnabled = curGrp ? curGrp->enabled : true;
        const auto& r = draft_.rules[visibleRuleIndices_[static_cast<size_t>(row)]];
        bool effectiveOn = grpEnabled && r.enabled;
        bool selected = (ListView_GetItemState(lvRules_, row, LVIS_SELECTED) & LVIS_SELECTED) != 0;
        COLORREF rowBg = selected ? pal.bgRowSelected : (row % 2 == 1 ? pal.bgRowAlt : pal.bgSurface);

        RECT cell{};
        VirtualListView::GetSubItemRectFixed(lvRules_, row, sub, cell);

        if (sub == 0) {
            VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cell, rowBg);
            {
                Gdiplus::Graphics g(cd->nmcd.hdc);
                g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
                int swW = res.S(30);
                int swH = res.S(16);
                int swX = cell.left + ((cell.right - cell.left) - swW) / 2;
                int swY = cell.top + ((cell.bottom - cell.top) - swH) / 2;
                RECT swRc{ swX, swY, swX + swW, swY + swH };
                float prog = GetToggleProgress("r:" + r.id, r.enabled);
                DrawFluentToggleProgressAA(g, swRc, prog, false, !grpEnabled, res.dpi);
            }
            VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cell);
            return CDRF_SKIPDEFAULT;
        }

        if (sub == 1) {
            VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cell, rowBg);
            if (r.matchMode == ProcessProxyMatchMode::Directory) {
                {
                    Gdiplus::Graphics g(cd->nmcd.hdc);
                    g.SetClip(Gdiplus::Rect(cell.left, cell.top, cell.right - cell.left, cell.bottom - cell.top));
                    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
                    float icSz = res.Sf(14.5f);
                    DrawVectorIcon(g, VectorIconId::Folder,
                        static_cast<float>(cell.left + res.S(8)),
                        static_cast<float>(cell.top) + (static_cast<float>(cell.bottom - cell.top) - icSz) * 0.5f,
                        icSz, effectiveOn ? pal.seriesProxy : pal.textMuted, 1.5f);
                }
                SetBkMode(cd->nmcd.hdc, TRANSPARENT);
                HGDIOBJ of = SelectObject(cd->nmcd.hdc, res.fontRegular);
                SetTextColor(cd->nmcd.hdc, effectiveOn ? pal.textPrimary : pal.textMuted);
                RECT tr{ cell.left + res.S(29), cell.top, cell.right - res.S(8), cell.bottom };
                if (tr.right > tr.left) {
                    DrawTextW(cd->nmcd.hdc, Utf8ToWide(r.target).c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS | DT_NOPREFIX);
                }
                SelectObject(cd->nmcd.hdc, of);
            } else {
                std::string iconKey = ExtractIconLookupKey(r);
                HICON hIcon = host_.iconService ? host_.iconService->LookupOrQueue(iconKey) : nullptr;
                DrawProcessCellWithIconAA(cd->nmcd.hdc, cell, hIcon, FormatRuleTargetDisplayW(r), res.fontRegular, res.dpi, false, false, false);
            }
            VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cell);
            return CDRF_SKIPDEFAULT;
        }

        COLORREF fg = effectiveOn ? pal.textBody : pal.textMuted;
        VirtualListView::ApplySubItemColors(cd, rowBg, fg);
        return CDRF_NEWFONT;
    }
    return CDRF_DODEFAULT;
}

bool ProcessProxyView::HandleMouseMove(POINT pt) {
    if (!visible_) return false;
    int nt = -1;
    if (PtIn(rcMasterToggle_, pt)) nt = 0;
    else if (PtIn(rcTglBypassLan_, pt)) nt = 1;

    int ng = -1;
    for (int i = 0; i < 2; ++i) {
        if (PtIn(rcGwModeBtns_[i], pt)) { ng = i; break; }
    }

    if (nt != hoveredToggle_ || ng != hoveredGwMode_) {
        hoveredToggle_ = nt;
        hoveredGwMode_ = ng;
        InvalidateRect(host_.hwnd, &rcEngineCard_, FALSE);
    }
    return nt != -1 || ng != -1;
}

void ProcessProxyView::HandleMouseLeave() {
    if (hoveredToggle_ != -1 || hoveredGwMode_ != -1) {
        hoveredToggle_ = -1;
        hoveredGwMode_ = -1;
        if (visible_) InvalidateRect(host_.hwnd, &rcEngineCard_, FALSE);
    }
}

bool ProcessProxyView::HandleLButtonDown(POINT pt) {
    if (!visible_) return false;
    if (PtIn(rcMasterToggle_, pt)) {
        ToggleMasterEnabled();
        return true;
    }
    if (PtIn(rcTglBypassLan_, pt)) {
        bool prev = draft_.bypassLan;
        draft_.bypassLan = !draft_.bypassLan;
        StartToggleAnim("lan", prev, draft_.bypassLan);
        AppConfig cfg = host_.coordinator->GetConfig();
        cfg.processProxy.bypassLan = draft_.bypassLan;
        host_.coordinator->UpdateConfig(cfg);
        stats_ = host_.coordinator->GetProcessProxyStats();
        InvalidateRect(host_.hwnd, &rcEngineCard_, FALSE);
        if (host_.onShowToast) {
            host_.onShowToast(Localization::TW(draft_.bypassLan ? "Redirect.BypassLanOnToast" : "Redirect.BypassLanOffToast"), false);
        }
        return true;
    }
    for (int i = 0; i < 2; ++i) {
        if (PtIn(rcGwModeBtns_[i], pt)) {
            bool wantAuto = (i == 0);
            if (draft_.autoDetectGateway != wantAuto) {
                draft_.autoDetectGateway = wantAuto;
                UpdateEditEnableState();
                AppConfig cfg = host_.coordinator->GetConfig();
                cfg.processProxy.autoDetectGateway = wantAuto;
                host_.coordinator->UpdateConfig(cfg);
                stats_ = host_.coordinator->GetProcessProxyStats();
                InvalidateRect(host_.hwnd, &rcEngineCard_, FALSE);
            }
            return true;
        }
    }
    return false;
}

bool ProcessProxyView::HandleSetCursor(POINT clientPt) {
    if (!visible_) return false;
    if (PtIn(rcMasterToggle_, clientPt) || PtIn(rcTglBypassLan_, clientPt) ||
        PtIn(rcGwModeBtns_[0], clientPt) || PtIn(rcGwModeBtns_[1], clientPt)) {
        SetCursor(LoadCursorW(nullptr, IDC_HAND));
        return true;
    }
    return false;
}

} // namespace tl
