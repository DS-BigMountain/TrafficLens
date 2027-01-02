#include "ProcessProxyView.h"
#include "../../services/AutostartService.h"
#include "../../services/Localization.h"
#include "../../services/ProcessPathService.h"
#include "../../storage/ConfigStore.h"
#include "../ThemeManager.h"
#include "../UiHelpers.h"
#include "../VectorGraphics.h"
#include "../dialogs/AppDialogs.h"
#include "../widgets/HoverTooltip.h"
#include "../widgets/LiveConnectionsTable.h"
#include <commdlg.h>
#include <shellapi.h>
#include <uxtheme.h>
#include <algorithm>
#include <cstdio>
#include <fstream>
#include <set>
#include <sstream>

namespace tl {

namespace {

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

std::wstring FormatRuleScopeW(const ProcessProxyRule& r) {
    if (r.action == ProcessProxyRuleAction::Direct) {
        return Localization::TW("Redirect.Scope.DirectBypass");
    }
    std::wstring out;
    auto add = [&](const wchar_t* tag) {
        if (!out.empty()) out += L" · ";
        out += tag;
    };
    if (r.proxyTcp) add(L"TCP");
    if (r.proxyUdp) add(L"UDP");
    if (r.proxyDns) add(L"DNS");
    if (out.empty()) out = L"-";
    if (r.includeChildren) {
        out += L" +";
    }
    return out;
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

std::vector<std::string> ParseCidrListText(const std::string& raw) {
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    std::string cur;
    auto flush = [&]() {
        std::string tok = TrimAscii(cur);
        cur.clear();
        if (tok.empty()) return;
        std::string low = ToLowerAscii(tok);
        if (seen.insert(low).second) {
            out.push_back(std::move(tok));
        }
    };
    for (char ch : raw) {
        if (ch == ',' || ch == ';' || ch == '\r' || ch == '\n' || ch == '\t' || ch == ' ') {
            flush();
        } else {
            cur.push_back(ch);
        }
    }
    flush();
    return out;
}

std::string JoinCidrListText(const std::vector<std::string>& cidrs) {
    std::string out;
    for (size_t i = 0; i < cidrs.size(); ++i) {
        if (i > 0) out += ", ";
        out += cidrs[i];
    }
    return out;
}

bool GroupsOrRulesChanged(const ProcessProxyConfig& a, const ProcessProxyConfig& b) {
    if (a.enabled != b.enabled) return true;
    if (a.groups.size() != b.groups.size() || a.rules.size() != b.rules.size()) return true;
    for (size_t i = 0; i < a.groups.size(); ++i) {
        if (a.groups[i].id != b.groups[i].id ||
            a.groups[i].name != b.groups[i].name ||
            a.groups[i].enabled != b.groups[i].enabled ||
            a.groups[i].socksPort != b.groups[i].socksPort ||
            a.groups[i].note != b.groups[i].note) {
            return true;
        }
    }
    for (size_t i = 0; i < a.rules.size(); ++i) {
        if (a.rules[i].id != b.rules[i].id ||
            a.rules[i].groupId != b.rules[i].groupId ||
            a.rules[i].enabled != b.rules[i].enabled ||
            a.rules[i].target != b.rules[i].target ||
            a.rules[i].matchMode != b.rules[i].matchMode ||
            a.rules[i].action != b.rules[i].action ||
            a.rules[i].proxyTcp != b.rules[i].proxyTcp ||
            a.rules[i].proxyUdp != b.rules[i].proxyUdp ||
            a.rules[i].proxyDns != b.rules[i].proxyDns ||
            a.rules[i].includeChildren != b.rules[i].includeChildren ||
            a.rules[i].note != b.rules[i].note) {
            return true;
        }
    }
    return false;
}

std::wstring FormatRuleTelemetryCellW(const ProcessProxyRuleTelemetry* t) {
    if (!t || (t->hitCount == 0 && t->activeFlows == 0 && t->failCount == 0)) {
        return L"-";
    }
    std::wstring out;
    if (t->activeFlows > 0) {
        out = Localization::F2W("Redirect.TelemetryHitsActive",
            std::to_wstring(t->hitCount), std::to_wstring(t->activeFlows));
    } else if (t->hitCount > 0) {
        out = Localization::F1W("Redirect.TelemetryHitsOnly", std::to_wstring(t->hitCount));
    }
    if (t->failCount > 0) {
        if (!out.empty()) out += L" · ";
        out += Localization::F1W("Redirect.TelemetryFailTag", std::to_wstring(t->failCount));
    }
    return out.empty() ? L"-" : out;
}

std::wstring FormatRuleNoteOrDiagW(const ProcessProxyRule& r, const ProcessProxyRuleTelemetry* t) {
    if (t && !t->lastError.empty()) {
        return Localization::F1W("Redirect.TelemetryLastErr", Utf8ToWide(t->lastError));
    }
    if (!r.note.empty()) {
        std::wstring s = Utf8ToWide(r.note);
        if (t && !t->lastProcess.empty()) {
            s += L" · " + Localization::F1W("Redirect.TelemetryLastProc", Utf8ToWide(t->lastProcess));
        }
        return s;
    }
    if (t && !t->lastProcess.empty()) {
        return Localization::F1W("Redirect.TelemetryLastProc", Utf8ToWide(t->lastProcess));
    }
    return L"-";
}

constexpr double kToggleAnimMs = 145.0;

} // namespace

ProcessProxyView::ProcessProxyView(ViewHost& host) : host_(host) {}

ProcessProxyView::~ProcessProxyView() {
    StopAnimTimer();
    if (tooltip_ && IsWindow(tooltip_)) {
        DestroyWindow(tooltip_);
    }
    tooltip_ = nullptr;
}

void ProcessProxyView::InitTooltip() {
    if (tooltip_ || !host_.hwnd) return;
    tooltip_ = CreateWindowExW(
        WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr,
        WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
        host_.hwnd, nullptr, host_.hInst, nullptr);
    if (!tooltip_) return;
    SendMessageW(tooltip_, TTM_SETMAXTIPWIDTH, 0, host_.res->S(340));
    SendMessageW(tooltip_, TTM_SETDELAYTIME, TTDT_INITIAL, 350);
    SendMessageW(tooltip_, TTM_SETDELAYTIME, TTDT_AUTOPOP, 12000);
    SendMessageW(tooltip_, TTM_SETDELAYTIME, TTDT_RESHOW, 150);
    SetWindowTheme(tooltip_, ThemeManager::IsDark() ? L"DarkMode_Explorer" : L"", nullptr);
    SendMessageW(tooltip_, TTM_ACTIVATE, visible_ ? TRUE : FALSE, 0);
}

void ProcessProxyView::SyncTooltips() {
    if (!tooltip_ || !IsWindow(tooltip_) || !host_.hwnd) return;
    SendMessageW(tooltip_, TTM_SETMAXTIPWIDTH, 0, host_.res->S(340));
    SetWindowTheme(tooltip_, ThemeManager::IsDark() ? L"DarkMode_Explorer" : L"", nullptr);
    SendMessageW(tooltip_, TTM_ACTIVATE, visible_ ? TRUE : FALSE, 0);

    auto upsertRectTool = [&](UINT_PTR id, const RECT& r, const char* locKey) {
        std::wstring text = Localization::TW(locKey);
        RECT effRc = visible_ ? r : RECT{};
        TTTOOLINFOW ti{};
        ti.cbSize = sizeof(ti);
        ti.uFlags = TTF_SUBCLASS;
        ti.hwnd = host_.hwnd;
        ti.uId = id;
        ti.rect = effRc;
        ti.lpszText = const_cast<LPWSTR>(text.c_str());
        if (tooltipToolsAdded_) {
            SendMessageW(tooltip_, TTM_NEWTOOLRECTW, 0, reinterpret_cast<LPARAM>(&ti));
            SendMessageW(tooltip_, TTM_UPDATETIPTEXTW, 0, reinterpret_cast<LPARAM>(&ti));
        } else {
            SendMessageW(tooltip_, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&ti));
        }
    };

    auto upsertHwndTool = [&](HWND ctl, const char* locKey) {
        if (!ctl || !IsWindow(ctl)) return;
        std::wstring text = Localization::TW(locKey);
        TTTOOLINFOW ti{};
        ti.cbSize = sizeof(ti);
        ti.uFlags = TTF_SUBCLASS | TTF_IDISHWND;
        ti.hwnd = host_.hwnd;
        ti.uId = reinterpret_cast<UINT_PTR>(ctl);
        ti.lpszText = const_cast<LPWSTR>(text.c_str());
        if (tooltipToolsAdded_) {
            SendMessageW(tooltip_, TTM_UPDATETIPTEXTW, 0, reinterpret_cast<LPARAM>(&ti));
        } else {
            SendMessageW(tooltip_, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&ti));
        }
    };

    constexpr UINT_PTR kTipAutoGw    = 101;
    constexpr UINT_PTR kTipBypassLan = 102;
    constexpr UINT_PTR kTipLocalSnif = 103;
    constexpr UINT_PTR kTipFailClose = 104;
    constexpr UINT_PTR kTipFailOpen  = 105;
    constexpr UINT_PTR kTipIpv6Meta  = 106;
    constexpr UINT_PTR kTipSocksUser = 107;
    constexpr UINT_PTR kTipSocksPass = 108;
    constexpr UINT_PTR kTipDnsUp     = 109;
    constexpr UINT_PTR kTipCidrs     = 110;

    upsertRectTool(kTipAutoGw,    rcGwModeBtns_[0],     "Redirect.Tip.AutoGateway");
    upsertRectTool(kTipBypassLan, rcLanHit_,            "Redirect.Tip.BypassLan");
    upsertRectTool(kTipLocalSnif, rcSniffHit_,          "Redirect.Tip.LocalSniff");
    upsertRectTool(kTipFailClose, rcFailPolicyBtns_[0], "Redirect.Tip.FailClosed");
    upsertRectTool(kTipFailOpen,  rcFailPolicyBtns_[1], "Redirect.Tip.FailOpen");
    upsertRectTool(kTipIpv6Meta,  (stats_.relayFailCount == 0 && rcRow2Meta_.right - rcRow2Meta_.left > host_.res->S(64)) ? rcRow2Meta_ : RECT{}, "Redirect.Tip.Ipv6Relay");

    upsertRectTool(kTipSocksUser, advancedExpanded_ ? rcSocksUserTip_   : RECT{}, "Redirect.Tip.SocksAuth");
    upsertRectTool(kTipSocksPass, advancedExpanded_ ? rcSocksPassTip_   : RECT{}, "Redirect.Tip.SocksAuth");
    upsertRectTool(kTipDnsUp,     advancedExpanded_ ? rcDnsUpstreamTip_ : RECT{}, "Redirect.Tip.DnsUpstream");
    upsertRectTool(kTipCidrs,     advancedExpanded_ ? rcCustomCidrsTip_ : RECT{}, "Redirect.Tip.CustomBypassCidrs");

    upsertHwndTool(editSocksUser_,   "Redirect.Tip.SocksAuth");
    upsertHwndTool(editSocksPass_,   "Redirect.Tip.SocksAuth");
    upsertHwndTool(editDnsUpstream_, "Redirect.Tip.DnsUpstream");
    upsertHwndTool(editCustomCidrs_, "Redirect.Tip.CustomBypassCidrs");
    tooltipToolsAdded_ = true;
}

ProcessProxyView::BannerKind ProcessProxyView::DetermineBannerKind() const {
    if (!host_.isAdmin) return BannerKind::NoAdmin;
    bool drvInstalled = stats_.driverInstalled || stats_.driverPresent;
    bool drvRunning = stats_.driverRunning || stats_.driverPresent;
    if (!drvInstalled) return BannerKind::DriverMissing;
    if (!drvRunning) return BannerKind::DriverStopped;
    if (stats_.clashTunEnabled) return BannerKind::TunConflict;
    if (draft_.enabled &&
        (stats_.state == ProcessProxyState::GatewayUnavailable ||
         stats_.state == ProcessProxyState::WaitingForAdapter ||
         stats_.state == ProcessProxyState::Degraded ||
         stats_.state == ProcessProxyState::Error ||
         stats_.failOpenActive)) {
        return BannerKind::DegradedOrFailOpen;
    }
    return BannerKind::None;
}

uint64_t ProcessProxyView::ComputeTelemetryHash() const {
    uint64_t h = 1469598103934665603ULL;
    auto mix = [&](uint64_t v) {
        h ^= v;
        h *= 1099511628211ULL;
    };
    mix(static_cast<uint64_t>(telemetry_.byRuleId.size()));
    for (const auto& [k, v] : telemetry_.byRuleId) {
        mix(std::hash<std::string>{}(k));
        mix(v.hitCount);
        mix(static_cast<uint64_t>(v.activeFlows));
        mix(v.failCount);
        mix(std::hash<std::string>{}(v.lastProcess));
        mix(std::hash<std::string>{}(v.lastError));
    }
    mix(static_cast<uint64_t>(telemetry_.byGroupId.size()));
    for (const auto& [k, v] : telemetry_.byGroupId) {
        mix(std::hash<std::string>{}(k));
        mix(v.hitCount);
        mix(static_cast<uint64_t>(v.activeFlows));
        mix(v.failCount);
    }
    mix(static_cast<uint64_t>(stats_.unhealthyGroupIds.size()));
    return h;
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
    bool needMaster = false;
    bool needLan = false;
    bool needSniff = false;
    bool needGroups = false;
    bool needRules = false;

    for (auto it = toggleAnims_.begin(); it != toggleAnims_.end();) {
        if (it->first == "master") needMaster = true;
        else if (it->first == "lan") needLan = true;
        else if (it->first == "sniff") needSniff = true;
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
        if (host_.hwnd && IsWindow(host_.hwnd)) {
            int pad = host_.res ? host_.res->S(4) : 4;
            auto invToggle = [&](const RECT& rc) {
                if (rc.right <= rc.left || rc.bottom <= rc.top) return;
                RECT exp = rc;
                InflateRect(&exp, pad, pad);
                InvalidateRect(host_.hwnd, &exp, FALSE);
            };
            if (needMaster) invToggle(rcMasterToggle_);
            if (needLan) invToggle(rcTglBypassLan_);
            if (needSniff) invToggle(rcTglLocalSniff_);
        }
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

void ProcessProxyView::FetchClashGroupsAsync(bool forceRefresh) {
    if (fetchingClashGroups_) return;
    if (!forceRefresh && !clashProxyGroups_.empty()) return;
    fetchingClashGroups_ = true;
    struct FetchOut {
        std::vector<std::string> groups;
        ClashCoreInfo core;
    };
    host_.RunGuarded(
        TaskLane::Maintenance,
        false,
        [](TelemetryCoordinator& coord) -> FetchOut {
            return { coord.FetchProxyGroups(), coord.GetClashCoreInfo() };
        },
        [this](FetchOut out) {
            fetchingClashGroups_ = false;
            clashCoreInfo_ = std::move(out.core);
            if (!out.groups.empty()) {
                clashProxyGroups_ = std::move(out.groups);
            }
            if (visible_ && host_.hwnd && IsWindow(host_.hwnd)) {
                InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
            }
        });
}

void ProcessProxyView::CopyGroupClashYamlAt(int groupIdx) {
    if (groupIdx < 0 || groupIdx >= static_cast<int>(draft_.groups.size())) return;
    const auto& g = draft_.groups[static_cast<size_t>(groupIdx)];
    std::string nameUtf8 = g.name.empty() ? WideToUtf8(FormatGroupNameW(g)) : g.name;
    int port = (g.socksPort >= 1 && g.socksPort <= 65535) ? g.socksPort : SuggestPortForGroupIndex(groupIdx);
    CopyTextToClipboard(host_.hwnd, BuildClashListenerYaml(nameUtf8, port, {}));
    if (host_.onShowToast) {
        host_.onShowToast(Localization::F2W("Redirect.ClashYamlCopiedToast",
            FormatGroupNameW(g), std::to_wstring(port)), false);
    }
}

void ProcessProxyView::SaveColumnWidths() const {
    if (lvRules_ && host_.onSaveColumnWidths && VirtualListView::HasUserCustomizedColumns(lvRules_)) {
        host_.onSaveColumnWidths("process_proxy_rules_v4", lvRules_);
    }
    if (lvProxyLive_ && host_.onSaveColumnWidths && VirtualListView::HasUserCustomizedColumns(lvProxyLive_)) {
        host_.onSaveColumnWidths("process_proxy_live_v2", lvProxyLive_);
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
    editSocksUser_ = mkEdit(kIdEditSocksUser);
    editSocksPass_ = mkEdit(kIdEditSocksPass, ES_PASSWORD);
    SendMessageW(editSocksPass_, EM_SETPASSWORDCHAR, L'●', 0);
    editDnsUpstream_ = mkEdit(kIdEditDnsUpstream);
    editCustomCidrs_ = mkEdit(kIdEditCustomCidrs);

    SendMessageW(editSocksUser_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("Redirect.SocksUserCue").c_str()));
    SendMessageW(editSocksPass_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("Redirect.SocksPassCue").c_str()));
    SendMessageW(editDnsUpstream_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("Redirect.DnsUpstreamCue").c_str()));
    SendMessageW(editCustomCidrs_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("Redirect.CustomBypassCidrsCue").c_str()));

    btnApplyGw_ = mkBtn(kIdBtnApplyGw, "Redirect.ApplyGateway");
    btnTestGw_ = mkBtn(kIdBtnTestGw, "Redirect.TestGateway");
    btnElevate_ = mkBtn(kIdBtnElevate, "Settings.Elevate");
    btnDownloadDrv_ = mkBtn(kIdBtnDownloadDrv, "Redirect.DownloadDriver");
    btnStartDrv_ = mkBtn(kIdBtnStartDrv, "Redirect.StartDriverService");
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
        VirtualListView::SetCellTooltipProvider(lvGroups_, [this](int row, int col) -> std::wstring {
            if (col != 1 || row < 0 || row >= static_cast<int>(draft_.groups.size())) return {};
            const auto& g = draft_.groups[static_cast<size_t>(row)];
            std::wstring tip = FormatGroupNameW(g);
            if (g.socksPort >= 1 && g.socksPort <= 65535) {
                tip += L"  ·  :" + std::to_wstring(g.socksPort);
            }
            size_t cnt = CountRulesInGroup(g.id);
            tip += L"  ·  " + Localization::F1W("Redirect.GroupItemCount", std::to_wstring(cnt));
            auto git = telemetry_.byGroupId.find(g.id);
            if (git != telemetry_.byGroupId.end()) {
                std::wstring tStr = FormatRuleTelemetryCellW(&git->second);
                if (tStr != L"-") tip += L"  ·  " + tStr;
            }
            if (!g.note.empty()) {
                tip += L"\n" + Utf8ToWide(g.note);
            }
            return tip;
        });
    }

    // 右侧当前策略下的进程与目录列表（7 列：开关 | 目标 | 动作 | 匹配方式 | 转发范围 | 命中/活跃 | 备注/最近状态）
    lvRules_ = VirtualListView::Create(host_.hwnd, host_.hInst, kIdRulesList, res, host_.rowHeightImgList);
    VirtualListView::SetColumns(lvRules_, {
        { L"", res.S(48), LVCFMT_CENTER },
        { Localization::TW("Redirect.ColTarget"), res.S(210), LVCFMT_LEFT },
        { Localization::TW("Redirect.ColAction"), res.S(84), LVCFMT_CENTER },
        { Localization::TW("Redirect.ColMode"), res.S(96), LVCFMT_LEFT },
        { Localization::TW("Redirect.ColProto"), res.S(112), LVCFMT_LEFT },
        { Localization::TW("Redirect.ColTelemetry"), res.S(136), LVCFMT_LEFT },
        { Localization::TW("Redirect.ColNote"), res.S(140), LVCFMT_LEFT }
    });
    if (host_.coordinator->GetConfig().columnWidths.count("process_proxy_rules_v4") > 0 && host_.onApplySavedColumnWidths) {
        host_.onApplySavedColumnWidths("process_proxy_rules_v4", lvRules_);
        VirtualListView::MarkUserCustomizedColumns(lvRules_, true);
    }
    if (lvRules_ && ListView_GetColumnWidth(lvRules_, 0) < res.S(48)) {
        ListView_SetColumnWidth(lvRules_, 0, res.S(48));
    }
    VirtualListView::SetCellTooltipProvider(lvRules_, [this](int row, int col) -> std::wstring {
        if (row < 0 || row >= static_cast<int>(visibleRuleIndices_.size())) return {};
        const auto& r = draft_.rules[visibleRuleIndices_[static_cast<size_t>(row)]];
        auto tit = telemetry_.byRuleId.find(r.id);
        const ProcessProxyRuleTelemetry* tel = (tit != telemetry_.byRuleId.end()) ? &tit->second : nullptr;
        switch (col) {
            case 1: {
                std::wstring tgt = Utf8ToWide(r.target);
                if (r.matchMode == ProcessProxyMatchMode::ProcessName) {
                    std::wstring fullPath = ProcessPathService::LookupCachedPathOnly(r.target);
                    if (!fullPath.empty() && _wcsicmp(fullPath.c_str(), tgt.c_str()) != 0) {
                        tgt += L"\n" + fullPath;
                    }
                }
                return tgt;
            }
            case 2: return Localization::TW(r.action == ProcessProxyRuleAction::Direct ? "Redirect.Action.Direct" : "Redirect.Action.Proxy");
            case 3: return FormatRuleModeW(r.matchMode);
            case 4: return FormatRuleScopeW(r);
            case 5: {
                std::wstring t = FormatRuleTelemetryCellW(tel);
                return (t == L"-") ? std::wstring{} : t;
            }
            case 6: {
                std::wstring out;
                if (!r.note.empty()) out = Utf8ToWide(r.note);
                if (tel && !tel->lastProcess.empty()) {
                    if (!out.empty()) out += L"\n";
                    out += Localization::F1W("Redirect.TelemetryLastProc", Utf8ToWide(tel->lastProcess));
                }
                if (tel && !tel->lastError.empty()) {
                    if (!out.empty()) out += L"\n";
                    out += Localization::F1W("Redirect.TelemetryLastErr", Utf8ToWide(tel->lastError));
                }
                return out;
            }
            default: return {};
        }
    });

    // 右侧 A 区：进程透明转发实时连接表（11 列，与「实时流量 -> 实时连接」样式对齐）
    lvProxyLive_ = LiveConnectionsTable::Create(host_.hwnd, host_.hInst, kIdLiveList, res, host_.rowHeightImgList, true);
    if (host_.coordinator->GetConfig().columnWidths.count("process_proxy_live_v2") > 0 && host_.onApplySavedColumnWidths) {
        host_.onApplySavedColumnWidths("process_proxy_live_v2", lvProxyLive_);
        VirtualListView::MarkUserCustomizedColumns(lvProxyLive_, true);
    }
    VirtualListView::UpdateSortArrows(lvProxyLive_, liveSort_);
    LiveConnectionsTable::InstallTooltipProvider(lvProxyLive_, &filteredLiveRows_, &liveNowEpochSec_);

    InitTooltip();
    LoadFromConfig();
}

void ProcessProxyView::SetVisible(bool visible) {
    visible_ = visible;
    if (!visible) StopAnimTimer();
    if (visible) {
        BannerKind prevBanner = DetermineBannerKind();
        LoadFromConfig();
        FetchClashGroupsAsync(false);
        if (showingLive_) {
            RefreshProxyLiveConnections(true);
        }
        if (DetermineBannerKind() != prevBanner && bounds_.right > bounds_.left && bounds_.bottom > bounds_.top) {
            Layout(bounds_);
        }
    }
    int sw = visible ? SW_SHOW : SW_HIDE;
    for (HWND h : { lvGroups_, editHost_, editPort_, btnApplyGw_, btnTestGw_, btnNewGroup_, btnImportGroup_, btnExportGroup_ }) {
        if (h) ShowWindow(h, sw);
    }
    int ruleSw = (visible && !showingLive_) ? SW_SHOW : SW_HIDE;
    for (HWND h : { lvRules_, btnAddApp_, btnAddDir_, btnEdit_, btnDelete_ }) {
        if (h) ShowWindow(h, ruleSw);
    }
    if (lvProxyLive_) ShowWindow(lvProxyLive_, (visible && showingLive_) ? SW_SHOW : SW_HIDE);
    int advSw = (visible && advancedExpanded_) ? SW_SHOW : SW_HIDE;
    for (HWND h : { editSocksUser_, editSocksPass_, editDnsUpstream_, editCustomCidrs_ }) {
        if (h) ShowWindow(h, advSw);
    }
    BannerKind bk = DetermineBannerKind();
    if (btnElevate_)      ShowWindow(btnElevate_, (visible && bk == BannerKind::NoAdmin) ? SW_SHOW : SW_HIDE);
    if (btnDownloadDrv_)  ShowWindow(btnDownloadDrv_, (visible && bk == BannerKind::DriverMissing) ? SW_SHOW : SW_HIDE);
    if (btnStartDrv_)     ShowWindow(btnStartDrv_, (visible && bk == BannerKind::DriverStopped) ? SW_SHOW : SW_HIDE);
    if (btnRefreshDrv_)   ShowWindow(btnRefreshDrv_, (visible && (bk == BannerKind::DriverMissing || bk == BannerKind::DriverStopped)) ? SW_SHOW : SW_HIDE);
    if (tooltip_ && !visible) SendMessageW(tooltip_, TTM_POP, 0, 0);
    SyncTooltips();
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
    setTxt(btnStartDrv_, startingDriver_ ? "Redirect.StartingDriverService" : "Redirect.StartDriverService");
    setTxt(btnRefreshDrv_, "Redirect.RefreshDriver");
    setTxt(btnNewGroup_, "Redirect.NewGroup");
    setTxt(btnImportGroup_, "Redirect.ImportGroup");
    setTxt(btnExportGroup_, "Redirect.ExportGroup");
    setTxt(btnAddApp_, "Redirect.AddApp");
    setTxt(btnAddDir_, "Redirect.AddDir");
    setTxt(btnEdit_, "Redirect.EditRule");
    setTxt(btnDelete_, "Redirect.DeleteRule");

    for (HWND e : { editHost_, editPort_, editSocksUser_, editSocksPass_, editDnsUpstream_, editCustomCidrs_ }) {
        if (e) {
            SendMessageW(e, WM_SETFONT, reinterpret_cast<WPARAM>(res.fontRegular), TRUE);
            InvalidateRect(e, nullptr, TRUE);
        }
    }
    if (editSocksUser_)   SendMessageW(editSocksUser_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("Redirect.SocksUserCue").c_str()));
    if (editSocksPass_)   SendMessageW(editSocksPass_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("Redirect.SocksPassCue").c_str()));
    if (editDnsUpstream_) SendMessageW(editDnsUpstream_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("Redirect.DnsUpstreamCue").c_str()));
    if (editCustomCidrs_) SendMessageW(editCustomCidrs_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(Localization::TW("Redirect.CustomBypassCidrsCue").c_str()));

    if (lvGroups_) {
        VirtualListView::ApplyTheme(lvGroups_, res, host_.rowHeightImgList);
        InvalidateRect(lvGroups_, nullptr, FALSE);
    }
    if (lvRules_) {
        VirtualListView::ApplyTheme(lvRules_, res, host_.rowHeightImgList);
        VirtualListView::UpdateColumnHeaders(lvRules_, {
            L"",
            Localization::TW("Redirect.ColTarget"),
            Localization::TW("Redirect.ColAction"),
            Localization::TW("Redirect.ColMode"),
            Localization::TW("Redirect.ColProto"),
            Localization::TW("Redirect.ColTelemetry"),
            Localization::TW("Redirect.ColNote")
        });
    }
    if (lvProxyLive_) {
        LiveConnectionsTable::ApplyThemeAndLanguage(lvProxyLive_, res, host_.rowHeightImgList, liveSort_);
    }
    if (visible_) {
        Layout(bounds_);
        InvalidateRect(host_.hwnd, &bounds_, FALSE);
    } else {
        SyncTooltips();
    }
}

void ProcessProxyView::InvalidateIcons() {
    if (!visible_) return;
    if (showingLive_) {
        if (lvProxyLive_) InvalidateRect(lvProxyLive_, nullptr, FALSE);
    } else if (lvRules_) {
        InvalidateRect(lvRules_, nullptr, FALSE);
    }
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
    lastConfigVersion_ = host_.coordinator->GetConfigVersion();
    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();
    draft_ = cfg.processProxy;
    stats_ = host_.coordinator->GetProcessProxyStats();
    telemetry_ = host_.coordinator->GetProcessProxyTelemetry();
    clashCoreInfo_ = host_.coordinator->GetClashCoreInfo();
    lastTelemetryHash_ = ComputeTelemetryHash();
    EnsureValidSelectedGroup();

    suppressEditChange_ = true;
    if (editHost_) SetWindowTextW(editHost_, Utf8ToWide(draft_.socksHost.empty() ? "127.0.0.1" : draft_.socksHost).c_str());
    if (editPort_) SetWindowTextW(editPort_, std::to_wstring(draft_.socksPort > 0 ? draft_.socksPort : 7897).c_str());
    if (editSocksUser_) SetWindowTextW(editSocksUser_, Utf8ToWide(draft_.socksUser).c_str());
    if (editSocksPass_) SetWindowTextW(editSocksPass_, Utf8ToWide(draft_.socksPass).c_str());
    if (editDnsUpstream_) SetWindowTextW(editDnsUpstream_, Utf8ToWide(draft_.dnsUpstream.empty() ? "1.1.1.1" : draft_.dnsUpstream).c_str());
    if (editCustomCidrs_) SetWindowTextW(editCustomCidrs_, Utf8ToWide(JoinCidrListText(draft_.customBypassCidrs)).c_str());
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
            ShowGroupRulesView(groupId);
            return;
        }
    }
}

void ProcessProxyView::ShowLiveConnectionsView() {
    showingLive_ = true;
    if (lvGroups_) {
        suppressGroupNotify_ = true;
        ListView_SetItemState(lvGroups_, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        suppressGroupNotify_ = false;
        InvalidateRect(lvGroups_, nullptr, FALSE);
    }
    for (HWND h : { lvRules_, btnAddApp_, btnAddDir_, btnEdit_, btnDelete_ }) {
        if (h) ShowWindow(h, SW_HIDE);
    }
    if (lvProxyLive_ && visible_) ShowWindow(lvProxyLive_, SW_SHOW);
    RefreshProxyLiveConnections(true);
    Layout(bounds_);
    if (visible_ && host_.hwnd && IsWindow(host_.hwnd)) {
        InvalidateRect(host_.hwnd, &rcKpiCard_, FALSE);
        InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
        InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
    }
}

void ProcessProxyView::ShowGroupRulesView(const std::string& groupId) {
    hoveredLiveFilter_ = -1;
    hoveredLivePause_ = false;
    showingLive_ = false;
    if (!groupId.empty()) {
        selectedGroupId_ = groupId;
    }
    SyncGroupsList(selectedGroupId_);
    SyncRulesList();
    if (lvProxyLive_) ShowWindow(lvProxyLive_, SW_HIDE);
    int ruleSw = visible_ ? SW_SHOW : SW_HIDE;
    for (HWND h : { lvRules_, btnAddApp_, btnAddDir_, btnEdit_, btnDelete_ }) {
        if (h) ShowWindow(h, ruleSw);
    }
    Layout(bounds_);
    if (visible_ && host_.hwnd && IsWindow(host_.hwnd)) {
        InvalidateRect(host_.hwnd, &rcKpiCard_, FALSE);
        InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
        InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
    }
}

void ProcessProxyView::RefreshProxyLiveConnections(bool force) {
    if (!host_.coordinator) return;
    if (livePaused_ && !force) return;
    liveNowEpochSec_ = CurrentUtcEpochSeconds();
    liveSnapshot_ = host_.coordinator->GetProcessProxyLiveConnections();
    ApplyLiveFilterAndSort();
    SyncLiveListView();
}

void ProcessProxyView::ApplyLiveFilterAndSort() {
    filteredLiveRows_.clear();
    filteredLiveRows_.reserve(liveSnapshot_.size());
    for (const auto& c : liveSnapshot_) {
        if (liveFilter_ == 1 && !EqualsIgnoreCase(c.protocol, "TCP")) continue;
        if (liveFilter_ == 2 && !EqualsIgnoreCase(c.protocol, "UDP")) continue;
        filteredLiveRows_.push_back(c);
    }

    LiveConnectionsTable::SortRows(
        filteredLiveRows_,
        liveSort_,
        liveNowEpochSec_,
        LiveConnectionsTable::DefaultSortMode::CombinedRateFirst);
}

void ProcessProxyView::SyncLiveListView() {
    LiveConnectionsTable::SyncListView(lvProxyLive_, filteredLiveRows_, liveRowKeys_, suppressLiveNotify_);
}

void ProcessProxyView::RefreshLive() {
    BannerKind prevBanner = DetermineBannerKind();
    ProcessProxyStats prevStats = stats_;
    bool prevCoreConn = clashCoreInfo_.apiConnected;
    size_t prevListenerCnt = clashCoreInfo_.listeners.size();

    stats_ = host_.coordinator->GetProcessProxyStats();
    telemetry_ = host_.coordinator->GetProcessProxyTelemetry();
    clashCoreInfo_ = host_.coordinator->GetClashCoreInfo();
    BannerKind nextBanner = DetermineBannerKind();

    uint64_t nextTelHash = ComputeTelemetryHash();
    bool telChanged = (nextTelHash != lastTelemetryHash_);
    lastTelemetryHash_ = nextTelHash;

    if (!prevCoreConn && clashCoreInfo_.apiConnected && clashProxyGroups_.empty()) {
        FetchClashGroupsAsync(false);
    }

    bool listChanged = false;
    uint64_t cfgVer = host_.coordinator->GetConfigVersion();
    if (cfgVer != lastConfigVersion_) {
        lastConfigVersion_ = cfgVer;
        AppConfig cfg = host_.coordinator->GetConfig();
        cfg.processProxy.EnsureValidGroups();
        listChanged = GroupsOrRulesChanged(draft_, cfg.processProxy);
        if (listChanged) {
            draft_.enabled = cfg.processProxy.enabled;
            draft_.groups = cfg.processProxy.groups;
            draft_.rules = cfg.processProxy.rules;
            EnsureValidSelectedGroup();
            SyncGroupsList(selectedGroupId_);
            SyncRulesList();
        }
    }
    if (!listChanged && telChanged && visible_) {
        if (lvGroups_) InvalidateRect(lvGroups_, nullptr, FALSE);
        if (lvRules_) InvalidateRect(lvRules_, nullptr, FALSE);
    }

    bool liveUpdated = false;
    if (showingLive_ && !livePaused_) {
        RefreshProxyLiveConnections(false);
        liveUpdated = true;
    }

    if (visible_ && host_.hwnd && IsWindow(host_.hwnd)) {
        bool listenersChanged = (prevCoreConn != clashCoreInfo_.apiConnected || prevListenerCnt != clashCoreInfo_.listeners.size());
        bool statusCardDirty =
            prevStats.state != stats_.state ||
            prevStats.statusKey != stats_.statusKey ||
            prevStats.statusDetail != stats_.statusDetail ||
            prevStats.failOpenActive != stats_.failOpenActive ||
            prevStats.driverInstalled != stats_.driverInstalled ||
            prevStats.driverRunning != stats_.driverRunning ||
            prevStats.driverPresent != stats_.driverPresent ||
            prevStats.driverVersion != stats_.driverVersion ||
            prevStats.relayFailCount != stats_.relayFailCount ||
            prevStats.lastRelayError != stats_.lastRelayError ||
            prevStats.ipv6RelayActive != stats_.ipv6RelayActive;
        bool kpiCardDirty =
            prevStats.state != stats_.state ||
            prevStats.activeSocksHost != stats_.activeSocksHost ||
            prevStats.activeSocksPort != stats_.activeSocksPort ||
            prevStats.gatewayAutoDetected != stats_.gatewayAutoDetected ||
            prevStats.failOpenActive != stats_.failOpenActive ||
            prevStats.gatewayHealthy != stats_.gatewayHealthy ||
            prevStats.activeTcpFlows != stats_.activeTcpFlows ||
            prevStats.activeUdpSessions != stats_.activeUdpSessions ||
            prevStats.totalRedirectedTcp != stats_.totalRedirectedTcp ||
            prevStats.totalRedirectedUdp != stats_.totalRedirectedUdp ||
            prevStats.redirectedDownBytes != stats_.redirectedDownBytes ||
            prevStats.redirectedUpBytes != stats_.redirectedUpBytes ||
            prevStats.relayFailCount != stats_.relayFailCount;

        if (prevBanner != nextBanner || prevStats.driverPresent != stats_.driverPresent) {
            Layout(bounds_);
            InvalidateRect(host_.hwnd, &bounds_, FALSE);
        } else if (listChanged || telChanged) {
            if (statusCardDirty) InvalidateRect(host_.hwnd, &rcStatusCard_, FALSE);
            if (kpiCardDirty) InvalidateRect(host_.hwnd, &rcKpiCard_, FALSE);
            InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
            InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
        } else {
            if (statusCardDirty) InvalidateRect(host_.hwnd, &rcStatusCard_, FALSE);
            if (kpiCardDirty) InvalidateRect(host_.hwnd, &rcKpiCard_, FALSE);
            if (listenersChanged) InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
            if (liveUpdated) {
                RECT hdrRc{ rcRulesCard_.left, rcRulesCard_.top, rcRulesCard_.right, rcRulesCard_.top + host_.res->S(48) };
                InvalidateRect(host_.hwnd, &hdrRc, FALSE);
            }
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
    if (!showingLive_ && targetIdx >= 0 && targetIdx < static_cast<int>(draft_.groups.size())) {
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

    int gap = res.S(10);
    int pad = res.S(14);

    // 统一纵轴网格：中部「状态卡 | 遥测卡」与底部「策略分组 | A区（规则/实时转发日志）」严格共享同一条中缝
    int leftW = std::clamp(W * 28 / 100, res.S(300), res.S(384));
    int maxLeftW = std::max(res.S(230), W - gap - res.S(420));
    leftW = std::min(leftW, maxLeftW);

    HDC hdc = GetDC(host_.hwnd);
    HGDIOBJ oldF = hdc ? SelectObject(hdc, res.fontSmall) : nullptr;
    auto measureWith = [&](HFONT f, const std::wstring& txt, int minW) {
        SIZE sz{ minW, res.S(16) };
        if (hdc) {
            SelectObject(hdc, f ? f : res.fontSmall);
            DWriteGetTextExtent(hdc, txt.c_str(), static_cast<int>(txt.size()), &sz);
        }
        return std::max<int>(minW, static_cast<int>(sz.cx));
    };
    auto measureW = [&](const std::wstring& txt, int minW) {
        return measureWith(res.fontSmall, txt, minW);
    };
    auto measureBoldW = [&](const std::wstring& txt, int minW) {
        return measureWith(res.fontSmallBold ? res.fontSmallBold : res.fontSmall, txt, minW);
    };

    // 1. 顶部统一配置卡片（Row 1: 网关模式+地址+动作 | 分隔线 | Row 2: 转发策略开关 + 右对齐故障切换 | 可折叠高级选项）
    int curTop = rc.top;
    BannerKind bk = DetermineBannerKind();
    bool hasBanner = (bk != BannerKind::None);
    int bannerReserve = hasBanner ? (res.S(38) + res.S(8)) : 0;

    int rowH = res.S(32);
    int rowPadY = res.S(9);
    int advPanelH = res.S(82);
    int baseCfgH = rowPadY + rowH + rowPadY + rowPadY + rowH + rowPadY;
    int expandedCfgH = baseCfgH + res.S(8) + advPanelH;
    int heroH = (H < res.S(520) || (advancedExpanded_ && H < res.S(600))) ? res.S(80) : res.S(96);
    int minBottomH = res.S(110);
    int maxCfgH = std::max<int>(baseCfgH, static_cast<int>(rc.bottom) - curTop - bannerReserve - heroH - gap * 2 - minBottomH);
    bool showAdvPanel = advancedExpanded_ && (maxCfgH >= expandedCfgH);
    int cfgH = showAdvPanel ? expandedCfgH : baseCfgH;
    rcConfigCard_ = { rc.left, curTop, rc.right, curTop + cfgH };

    int cfgLeft = rcConfigCard_.left + pad;
    int cfgRight = rcConfigCard_.right - pad;
    int availW = std::max(res.S(320), cfgRight - cfgLeft);
    bool compact = (availW < res.S(840));

    int r1y = rcConfigCard_.top + rowPadY;
    int dockPad = res.S(3);
    int segGap = res.S(3);
    int modeW0 = measureBoldW(Localization::TW("Redirect.ModeAuto"), res.S(92)) + res.S(compact ? 14 : 22);
    int modeW1 = measureBoldW(Localization::TW("Redirect.ModeManual"), res.S(68)) + res.S(compact ? 14 : 22);
    int applyW = std::max<int>(res.S(compact ? 76 : 90), measureW(Localization::TW("Redirect.ApplyGateway"), res.S(56)) + res.S(compact ? 14 : 22));
    int testW  = std::max<int>(res.S(compact ? 78 : 90), measureW(Localization::TW("Redirect.TestGateway"), res.S(56)) + res.S(compact ? 14 : 22));
    int advW   = std::max<int>(res.S(compact ? 78 : 92), measureBoldW(Localization::TW("Redirect.AdvancedToggle") + L" \x25BE", res.S(58)) + res.S(compact ? 14 : 22));

    int gwDockOverhead = dockPad * 2 + segGap;
    int minInputsTotal = res.S(146);
    int fixedRow1W = modeW0 + modeW1 + gwDockOverhead + res.S(10) + advW + res.S(6) + testW + res.S(6) + applyW + res.S(10);
    if (fixedRow1W + minInputsTotal > availW) {
        int excess = fixedRow1W + minInputsTotal - availW;
        int sumBtns = std::max(1, modeW0 + modeW1 + advW + testW + applyW);
        auto shrink = [&](int& w, int floorW) {
            int cut = std::min(std::max(0, w - floorW), MulDiv(excess, w, sumBtns));
            w -= cut;
        };
        shrink(modeW0, res.S(80));
        shrink(modeW1, res.S(62));
        shrink(advW, res.S(68));
        shrink(testW, res.S(68));
        shrink(applyW, res.S(68));
    }

    int gwDockW = dockPad * 2 + modeW0 + segGap + modeW1;
    rcGwModeDock_ = { cfgLeft, r1y, cfgLeft + gwDockW, r1y + rowH };
    rcGwModeBtns_[0] = { rcGwModeDock_.left + dockPad, r1y + dockPad, rcGwModeDock_.left + dockPad + modeW0, r1y + rowH - dockPad };
    rcGwModeBtns_[1] = { rcGwModeBtns_[0].right + segGap, r1y + dockPad, rcGwModeDock_.right - dockPad, r1y + rowH - dockPad };

    int rx = cfgRight;
    rx -= applyW;
    if (btnApplyGw_) VirtualListView::SetChildRect(btnApplyGw_, rx, r1y, applyW, rowH);
    rx -= res.S(6) + testW;
    if (btnTestGw_) VirtualListView::SetChildRect(btnTestGw_, rx, r1y, testW, rowH);
    rx -= res.S(6) + advW;
    rcAdvancedBtn_ = { rx, r1y, rx + advW, r1y + rowH };

    int inpLeft = rcGwModeDock_.right + res.S(10);
    int rawAvail = std::max(res.S(80), static_cast<int>(rcAdvancedBtn_.left) - res.S(10) - inpLeft);
    int colonW = res.S(12);
    int maxInputs = std::max(res.S(48), rawAvail - colonW);
    int portW = std::min<int>(res.S(76), std::max<int>(res.S(46), maxInputs * 34 / 100));
    int hostW = std::min<int>(res.S(152), std::max<int>(res.S(52), maxInputs - portW));
    if (hostW + colonW + portW > rawAvail) {
        portW = std::max<int>(res.S(38), rawAvail - colonW - hostW);
        if (hostW + colonW + portW > rawAvail) {
            hostW = std::max<int>(res.S(38), rawAvail - colonW - portW);
        }
    }
    rcHostBox_ = { inpLeft, r1y, inpLeft + hostW, r1y + rowH };
    rcPortBox_ = { rcHostBox_.right + colonW, r1y, rcHostBox_.right + colonW + portW, r1y + rowH };
    rcTestResult_ = { rcPortBox_.right + res.S(10), r1y, rcAdvancedBtn_.left - res.S(10), r1y + rowH };

    int topEditH = res.S(20);
    int topEditOff = (rowH - topEditH) / 2;
    if (editHost_) {
        VirtualListView::SetChildRect(editHost_, rcHostBox_.left + res.S(8), rcHostBox_.top + topEditOff, std::max(16, hostW - res.S(16)), topEditH);
    }
    if (editPort_) {
        VirtualListView::SetChildRect(editPort_, rcPortBox_.left + res.S(8), rcPortBox_.top + topEditOff, std::max(16, portW - res.S(16)), topEditH);
    }

    configDivY_ = r1y + rowH + rowPadY;

    int r2y = configDivY_ + rowPadY;
    int fpDockPad = res.S(3);
    int fpSegGap = res.S(3);
    int fpW0 = measureBoldW(Localization::TW("Redirect.FailPolicy.Closed"), res.S(108)) + res.S(22);
    int fpW1 = measureBoldW(Localization::TW("Redirect.FailPolicy.Open"), res.S(98)) + res.S(22);
    int fpDockW = fpDockPad * 2 + fpW0 + fpSegGap + fpW1;

    int smTglW = res.S(38), smTglH = res.S(20);
    int lanTxtW = measureW(Localization::TW("Redirect.BypassLan"), res.S(96));
    int sniffTxtW = measureW(Localization::TW("Redirect.LocalSniff"), res.S(112));
    int leftTogglesNeed = (smTglW + res.S(8) + lanTxtW) + res.S(28) + (smTglW + res.S(8) + sniffTxtW);
    int minGapMid = res.S(16);

    if (leftTogglesNeed + minGapMid + fpDockW > availW) {
        int fpAvail = std::max(res.S(168), availW - leftTogglesNeed - minGapMid);
        fpAvail = std::min(fpDockW, fpAvail);
        int innerFp = std::max(res.S(120), fpAvail - fpDockPad * 2 - fpSegGap);
        int sum = std::max(1, fpW0 + fpW1);
        fpW0 = innerFp * fpW0 / sum;
        fpW1 = innerFp - fpW0;
        fpDockW = fpDockPad * 2 + fpW0 + fpSegGap + fpW1;
    }

    rcFailPolicyDock_ = { cfgRight - fpDockW, r2y, cfgRight, r2y + rowH };
    rcFailPolicyBtns_[0] = { rcFailPolicyDock_.left + fpDockPad, r2y + fpDockPad, rcFailPolicyDock_.left + fpDockPad + fpW0, r2y + rowH - fpDockPad };
    rcFailPolicyBtns_[1] = { rcFailPolicyBtns_[0].right + fpSegGap, r2y + fpDockPad, rcFailPolicyDock_.right - fpDockPad, r2y + rowH - fpDockPad };

    int leftLim = std::max(cfgLeft + res.S(120), static_cast<int>(rcFailPolicyDock_.left) - minGapMid);
    int r2x = cfgLeft;
    rcTglBypassLan_ = { r2x, r2y + (rowH - smTglH) / 2, r2x + smTglW, r2y + (rowH + smTglH) / 2 };
    int lanRightIdeal = rcTglBypassLan_.right + res.S(8) + lanTxtW;
    int maxLanRight = std::max<int>(rcTglBypassLan_.right + res.S(48), leftLim - res.S(28) - smTglW - res.S(8) - std::min(sniffTxtW, res.S(120)));
    lanLblRight_ = std::min(lanRightIdeal, maxLanRight);
    rcLanHit_ = { rcTglBypassLan_.left, r2y, lanLblRight_, r2y + rowH };

    policyDivX_ = lanLblRight_ + res.S(14);
    r2x = policyDivX_ + res.S(14);
    rcTglLocalSniff_ = { r2x, r2y + (rowH - smTglH) / 2, r2x + smTglW, r2y + (rowH + smTglH) / 2 };
    sniffLblRight_ = std::min<int>(static_cast<int>(rcTglLocalSniff_.right) + res.S(8) + sniffTxtW, leftLim);
    rcSniffHit_ = { rcTglLocalSniff_.left, r2y, sniffLblRight_, r2y + rowH };

    if (showAdvPanel) {
        int advTop = r2y + rowH + res.S(8);
        rcAdvancedPanel_ = { cfgLeft, advTop, cfgRight, rcConfigCard_.bottom - rowPadY };
        int apPadX = res.S(10);
        int aRowH = res.S(30);
        int ay1 = rcAdvancedPanel_.top + res.S(8);
        int ay2 = ay1 + aRowH + res.S(6);
        int ax = rcAdvancedPanel_.left + apPadX;
        int ar = rcAdvancedPanel_.right - apPadX;
        int apW = std::max(res.S(260), ar - ax);

        int lblUserW = measureW(Localization::TW("Redirect.SocksUser"), res.S(62)) + res.S(8);
        int lblPassW = measureW(Localization::TW("Redirect.SocksPass"), res.S(60)) + res.S(8);
        int lblDnsW  = measureW(Localization::TW("Redirect.DnsUpstream"), res.S(66)) + res.S(8);
        int lblCidrW = measureW(Localization::TW("Redirect.CustomBypassCidrs"), res.S(108)) + res.S(8);

        int editsAvail = std::max(res.S(160), apW - lblUserW - lblPassW - lblDnsW - res.S(24));
        int userW = editsAvail * 34 / 100;
        int passW = editsAvail * 36 / 100;
        int dnsW  = std::max(res.S(60), editsAvail - userW - passW);

        int ux = ax + lblUserW;
        rcSocksUserBox_ = { ux, ay1, ux + userW, ay1 + aRowH };
        int px = rcSocksUserBox_.right + res.S(12) + lblPassW;
        rcSocksPassBox_ = { px, ay1, px + passW, ay1 + aRowH };
        rcSocksPassEye_ = { rcSocksPassBox_.right - res.S(24), ay1 + res.S(3), rcSocksPassBox_.right - res.S(3), ay1 + aRowH - res.S(3) };
        int dx = rcSocksPassBox_.right + res.S(12) + lblDnsW;
        rcDnsUpstreamBox_ = { dx, ay1, std::min(ar, dx + dnsW), ay1 + aRowH };

        int cx = ax + lblCidrW;
        rcCustomCidrsBox_ = { cx, ay2, ar, ay2 + aRowH };

        rcSocksUserTip_   = { ax, ay1, rcSocksUserBox_.right, ay1 + aRowH };
        rcSocksPassTip_   = { rcSocksUserBox_.right + res.S(10), ay1, rcSocksPassBox_.right, ay1 + aRowH };
        rcDnsUpstreamTip_ = { rcSocksPassBox_.right + res.S(10), ay1, rcDnsUpstreamBox_.right, ay1 + aRowH };
        rcCustomCidrsTip_ = { ax, ay2, ar, ay2 + aRowH };

        int eH = res.S(20);
        int eOff = (aRowH - eH) / 2;
        if (editSocksUser_) {
            VirtualListView::SetChildRect(editSocksUser_, rcSocksUserBox_.left + res.S(8), ay1 + eOff, std::max(24, static_cast<int>(rcSocksUserBox_.right - rcSocksUserBox_.left) - res.S(16)), eH);
            ShowWindow(editSocksUser_, visible_ ? SW_SHOW : SW_HIDE);
        }
        if (editSocksPass_) {
            VirtualListView::SetChildRect(editSocksPass_, rcSocksPassBox_.left + res.S(8), ay1 + eOff, std::max(24, static_cast<int>(rcSocksPassEye_.left - rcSocksPassBox_.left) - res.S(12)), eH);
            ShowWindow(editSocksPass_, visible_ ? SW_SHOW : SW_HIDE);
        }
        if (editDnsUpstream_) {
            VirtualListView::SetChildRect(editDnsUpstream_, rcDnsUpstreamBox_.left + res.S(8), ay1 + eOff, std::max(24, static_cast<int>(rcDnsUpstreamBox_.right - rcDnsUpstreamBox_.left) - res.S(16)), eH);
            ShowWindow(editDnsUpstream_, visible_ ? SW_SHOW : SW_HIDE);
        }
        if (editCustomCidrs_) {
            VirtualListView::SetChildRect(editCustomCidrs_, rcCustomCidrsBox_.left + res.S(8), ay2 + eOff, std::max(40, static_cast<int>(rcCustomCidrsBox_.right - rcCustomCidrsBox_.left) - res.S(16)), eH);
            ShowWindow(editCustomCidrs_, visible_ ? SW_SHOW : SW_HIDE);
        }
    } else {
        rcAdvancedPanel_ = {};
        rcSocksUserBox_ = {};
        rcSocksPassBox_ = {};
        rcSocksPassEye_ = {};
        rcDnsUpstreamBox_ = {};
        rcCustomCidrsBox_ = {};
        rcSocksUserTip_ = {};
        rcSocksPassTip_ = {};
        rcDnsUpstreamTip_ = {};
        rcCustomCidrsTip_ = {};
        for (HWND h : { editSocksUser_, editSocksPass_, editDnsUpstream_, editCustomCidrs_ }) {
            if (h) ShowWindow(h, SW_HIDE);
        }
    }

    curTop = rcConfigCard_.bottom;

    // 2. 条件诊断横幅（仅在权限不足/驱动异常/TUN 冲突/降级时出现）
    rcBtnElevate_ = {};
    rcBtnDownloadDrv_ = {};
    rcBtnStartDrv_ = {};
    rcBtnRefreshDrv_ = {};

    if (hasBanner) {
        curTop += res.S(8);
        int banH = res.S(38);
        rcBanner_ = { rc.left, curTop, rc.right, curTop + banH };
        int bh = res.S(26);
        int by = rcBanner_.top + (banH - bh) / 2;
        if (btnElevate_) {
            int bw = res.S(126);
            int bx = rcBanner_.right - res.S(10) - bw;
            if (bk == BannerKind::NoAdmin) rcBtnElevate_ = { bx, by, bx + bw, by + bh };
            VirtualListView::SetChildRect(btnElevate_, bx, by, bw, bh);
            ShowWindow(btnElevate_, (visible_ && bk == BannerKind::NoAdmin) ? SW_SHOW : SW_HIDE);
        }
        int refW = res.S(86);
        int dlW = res.S(102);
        int startW = res.S(110);
        int refX = rcBanner_.right - res.S(10) - refW;
        if (btnRefreshDrv_) {
            if (bk == BannerKind::DriverMissing || bk == BannerKind::DriverStopped) {
                rcBtnRefreshDrv_ = { refX, by, refX + refW, by + bh };
            }
            VirtualListView::SetChildRect(btnRefreshDrv_, refX, by, refW, bh);
            ShowWindow(btnRefreshDrv_, (visible_ && (bk == BannerKind::DriverMissing || bk == BannerKind::DriverStopped)) ? SW_SHOW : SW_HIDE);
        }
        if (btnDownloadDrv_) {
            int dlX = refX - res.S(6) - dlW;
            if (bk == BannerKind::DriverMissing) rcBtnDownloadDrv_ = { dlX, by, dlX + dlW, by + bh };
            VirtualListView::SetChildRect(btnDownloadDrv_, dlX, by, dlW, bh);
            ShowWindow(btnDownloadDrv_, (visible_ && bk == BannerKind::DriverMissing) ? SW_SHOW : SW_HIDE);
        }
        if (btnStartDrv_) {
            int stX = refX - res.S(6) - startW;
            if (bk == BannerKind::DriverStopped) rcBtnStartDrv_ = { stX, by, stX + startW, by + bh };
            VirtualListView::SetChildRect(btnStartDrv_, stX, by, startW, bh);
            ShowWindow(btnStartDrv_, (visible_ && bk == BannerKind::DriverStopped) ? SW_SHOW : SW_HIDE);
        }
        curTop = rcBanner_.bottom;
    } else {
        rcBanner_ = {};
        if (btnElevate_) ShowWindow(btnElevate_, SW_HIDE);
        if (btnDownloadDrv_) ShowWindow(btnDownloadDrv_, SW_HIDE);
        if (btnStartDrv_) ShowWindow(btnStartDrv_, SW_HIDE);
        if (btnRefreshDrv_) ShowWindow(btnRefreshDrv_, SW_HIDE);
    }

    // 3. 中部双联区（直连下方主从双栏）：左「引擎状态卡」(leftW) | 右「4 栏实时遥测卡」(rightW，点击切换 A 区实时转发日志)
    curTop += gap;
    rcStatusCard_ = { rc.left, curTop, rc.left + leftW, curTop + heroH };
    rcKpiCard_    = { rcStatusCard_.right + gap, curTop, rc.right, curTop + heroH };
    rcEngineCard_ = { rc.left, rc.top, rc.right, rcStatusCard_.bottom };

    int tglW = res.S(38), tglH = res.S(20);
    int tglTop = rcStatusCard_.top + res.S(heroH < res.S(90) ? 9 : 12);
    rcMasterToggle_ = {
        rcStatusCard_.right - pad - tglW,
        tglTop,
        rcStatusCard_.right - pad,
        tglTop + tglH
    };
    rcRow2Meta_ = {
        rcStatusCard_.left + pad,
        rcStatusCard_.bottom - res.S(heroH < res.S(90) ? 24 : 28),
        rcStatusCard_.right - pad,
        rcStatusCard_.bottom - res.S(6)
    };

    rcKpiStrip_ = rcKpiCard_;
    int kpiStripW = rcKpiStrip_.right - rcKpiStrip_.left;
    int colW = kpiStripW / 4;
    for (int i = 0; i < 4; ++i) {
        int kx = rcKpiStrip_.left + i * colW;
        int ke = (i == 3) ? rcKpiStrip_.right : (kx + colW);
        rcKpiCards_[i] = { kx, rcKpiStrip_.top, ke, rcKpiStrip_.bottom };
    }

    // 4. 底部主从双栏卡片（左栏「策略分组」与中部状态卡同宽，右栏 A 区与中部遥测卡同宽）
    int bottomTop = rcStatusCard_.bottom + gap;
    rcGroupsCard_ = { rc.left, bottomTop, rc.left + leftW, rc.bottom };
    rcRulesCard_  = { rcGroupsCard_.right + gap, bottomTop, rc.right, rc.bottom };

    int rHdrH = res.S(42);
    int btnH = res.S(28);
    int btnY = rcGroupsCard_.top + (rHdrH - btnH) / 2;

    int newGrpW = std::max<int>(res.S(44), measureWith(res.fontRegular, Localization::TW("Redirect.NewGroup"), res.S(28)) + res.S(22));
    int impGrpW = std::max<int>(res.S(46), measureWith(res.fontRegular, Localization::TW("Redirect.ImportGroup"), res.S(28)) + res.S(22));
    int expGrpW = std::max<int>(res.S(46), measureWith(res.fontRegular, Localization::TW("Redirect.ExportGroup"), res.S(28)) + res.S(22));

    int addAppW = std::max<int>(res.S(68), measureWith(res.fontRegular, Localization::TW("Redirect.AddApp"), res.S(46)) + res.S(22));
    int addDirW = std::max<int>(res.S(68), measureWith(res.fontRegular, Localization::TW("Redirect.AddDir"), res.S(46)) + res.S(22));
    int editW   = std::max<int>(res.S(48), measureWith(res.fontRegular, Localization::TW("Redirect.EditRule"), res.S(28)) + res.S(22));
    int delW    = std::max<int>(res.S(48), measureWith(res.fontRegular, Localization::TW("Redirect.DeleteRule"), res.S(28)) + res.S(22));

    // A 区实时连接模式头部控件测宽
    int livePauseW = std::max(
        measureBoldW(Localization::TW("Live.Pause"), res.S(64)) + res.S(32),
        measureBoldW(Localization::TW("Live.Resume"), res.S(64)) + res.S(32));
    int liveTitleW = measureWith(res.fontSection, Localization::TW("Redirect.LiveTitle") + L" (999)", res.S(84));
    std::wstring fLbls[3] = {
        Localization::TW("Redirect.LogsFilterAll"),
        L"TCP",
        L"UDP"
    };
    int fWs[3]{};
    int fSum = 0;
    for (int i = 0; i < 3; ++i) {
        fWs[i] = measureBoldW(fLbls[i], res.S(36)) + res.S(16);
        fSum += fWs[i];
    }

    if (hdc) {
        if (oldF) SelectObject(hdc, oldF);
        ReleaseDC(host_.hwnd, hdc);
    }

    int gx = rcGroupsCard_.right - res.S(10);
    auto placeGrpBtn = [&](HWND b, int w) -> RECT {
        gx -= w;
        RECT r{ gx, btnY, gx + w, btnY + btnH };
        if (b) VirtualListView::SetChildRect(b, r.left, r.top, w, btnH);
        gx -= res.S(4);
        return r;
    };
    placeGrpBtn(btnExportGroup_, expGrpW);
    placeGrpBtn(btnImportGroup_, impGrpW);
    rcBtnNewGroup_ = placeGrpBtn(btnNewGroup_, newGrpW);

    int listenersBarH = res.S(28);
    rcListenersBar_ = {
        rcGroupsCard_.left + res.S(1),
        std::max<int>(rcGroupsCard_.top + rHdrH + res.S(24), static_cast<int>(rcGroupsCard_.bottom - listenersBarH - res.S(1))),
        rcGroupsCard_.right - res.S(1),
        rcGroupsCard_.bottom - res.S(1)
    };

    if (lvGroups_) {
        int glvTop = rcGroupsCard_.top + rHdrH;
        int glvW = std::max(10, static_cast<int>(rcGroupsCard_.right - rcGroupsCard_.left - res.S(2)));
        int glvH = std::max(10, static_cast<int>(rcListenersBar_.top - glvTop));
        VirtualListView::SetChildRect(lvGroups_, rcGroupsCard_.left + res.S(1), glvTop, glvW, glvH);
        VirtualListView::FitColumnsToWidth(lvGroups_, {
            { 0.00, res.S(42), res.S(44) },
            { 1.00, res.S(110), 0 }
        }, glvW, res.dpi);
    }

    // A 区内部排布（策略规则模式 vs 透明转发日志模式）
    int rrx = rcRulesCard_.right - res.S(12);
    auto placeRuleBtn = [&](HWND b, int w) -> RECT {
        rrx -= w;
        RECT r{ rrx, btnY, rrx + w, btnY + btnH };
        if (b) VirtualListView::SetChildRect(b, r.left, r.top, w, btnH);
        rrx -= res.S(5);
        return r;
    };
    placeRuleBtn(btnDelete_, delW);
    placeRuleBtn(btnEdit_, editW);
    placeRuleBtn(btnAddDir_, addDirW);
    rcBtnAddApp_ = placeRuleBtn(btnAddApp_, addAppW);

    int rlvW = std::max(10, static_cast<int>(rcRulesCard_.right - rcRulesCard_.left - res.S(2)));
    int rlvH = std::max(10, static_cast<int>(rcRulesCard_.bottom - rcRulesCard_.top - rHdrH - res.S(2)));
    if (lvRules_) {
        VirtualListView::SetChildRect(lvRules_, rcRulesCard_.left + res.S(1), rcRulesCard_.top + rHdrH, rlvW, rlvH);
        VirtualListView::FitColumnsToWidth(lvRules_, {
            { 0.00, res.S(42),  res.S(42) },
            { 0.34, res.S(130), 0 },
            { 0.00, res.S(68),  res.S(68) },
            { 0.00, res.S(114), res.S(120) },
            { 0.18, res.S(82),  res.S(140) },
            { 0.22, res.S(92),  res.S(164) },
            { 0.26, res.S(86),  0 }
        }, rlvW, res.dpi);
    }

    if (lvProxyLive_) {
        VirtualListView::SetChildRect(lvProxyLive_, rcRulesCard_.left + res.S(1), rcRulesCard_.top + rHdrH, rlvW, rlvH);
        LiveConnectionsTable::FitColumns(lvProxyLive_, res, rlvW, true);
    }

    if (showingLive_) {
        int lx = rcRulesCard_.right - res.S(14);
        rcLivePauseBtn_ = { lx - livePauseW, btnY, lx, btnY + btnH };

        int fDockPad = res.S(3);
        int fSegGap = res.S(2);
        int fDockW = fDockPad * 2 + fSum + fSegGap * 2;
        int fDockL = rcRulesCard_.left + res.S(14) + liveTitleW + res.S(12);
        if (fDockL + fDockW <= rcLivePauseBtn_.left - res.S(10)) {
            rcLiveFilterDock_ = { fDockL, btnY, fDockL + fDockW, btnY + btnH };
            int fx = rcLiveFilterDock_.left + fDockPad;
            for (int i = 0; i < 3; ++i) {
                rcLiveFilterBtns_[i] = { fx, btnY + fDockPad, fx + fWs[i], btnY + btnH - fDockPad };
                fx += fWs[i] + fSegGap;
            }
        } else {
            rcLiveFilterDock_ = {};
            for (auto& r : rcLiveFilterBtns_) r = {};
        }
    } else {
        rcLiveFilterDock_ = {};
        for (auto& r : rcLiveFilterBtns_) r = {};
        rcLivePauseBtn_ = {};
    }

    int ruleSw = (visible_ && !showingLive_) ? SW_SHOW : SW_HIDE;
    for (HWND h : { lvRules_, btnAddApp_, btnAddDir_, btnEdit_, btnDelete_ }) {
        if (h) ShowWindow(h, ruleSw);
    }
    if (lvProxyLive_) ShowWindow(lvProxyLive_, (visible_ && showingLive_) ? SW_SHOW : SW_HIDE);

    SyncTooltips();
}

void ProcessProxyView::Paint(HDC hdc, Gdiplus::Graphics& g) {
    if (!visible_) return;
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    SetBkMode(hdc, TRANSPARENT);

    float cardR = res.Sf(6.0f);
    DrawElevatedCard(g, rcStatusCard_, cardR);
    DrawElevatedCard(g, rcKpiCard_, cardR);
    DrawElevatedCard(g, rcConfigCard_, cardR);
    DrawElevatedCard(g, rcGroupsCard_, cardR);
    DrawElevatedCard(g, rcRulesCard_, cardR);

    int pad = res.S(14);
    int heroCardH = std::max<int>(1, static_cast<int>(rcStatusCard_.bottom - rcStatusCard_.top));
    bool compactHero = (heroCardH < res.S(90));
    HGDIOBJ oldF = SelectObject(hdc, res.fontSection);

    // 1. 左上「引擎状态卡」：标题 + 总开关 / 状态圆点+运行态+驱动版本 / 底部 IPv6 与中继健康态
    {
        SetTextColor(hdc, pal.textPrimary);
        std::wstring title = Localization::TW("Redirect.EngineTitle");
        RECT titleRc{ rcStatusCard_.left + pad, rcStatusCard_.top + res.S(compactHero ? 7 : 10), rcMasterToggle_.left - res.S(8), rcStatusCard_.top + res.S(compactHero ? 29 : 34) };
        DWriteDrawText(hdc, title.c_str(), -1, &titleRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, title, titleRc);

        DrawFluentToggleProgressAA(g, rcMasterToggle_, GetToggleProgress("master", draft_.enabled), hoveredToggle_ == 0, false, res.dpi);

        std::string stateKey = stats_.statusKey;
        if (stateKey.empty()) {
            switch (stats_.state) {
                case ProcessProxyState::Running:            stateKey = stats_.failOpenActive ? "Redirect.State.FailOpen" : "Redirect.State.Running"; break;
                case ProcessProxyState::DriverMissing:      stateKey = "Redirect.State.DriverMissing"; break;
                case ProcessProxyState::NeedAdmin:          stateKey = "Redirect.State.NeedAdmin"; break;
                case ProcessProxyState::GatewayUnavailable: stateKey = "Redirect.State.GatewayUnavailable"; break;
                case ProcessProxyState::WaitingForAdapter:  stateKey = "Redirect.State.WaitingForAdapter"; break;
                case ProcessProxyState::Degraded:           stateKey = "Redirect.State.Degraded"; break;
                case ProcessProxyState::Error:              stateKey = "Redirect.State.Error"; break;
                default:                                    stateKey = "Redirect.State.Stopped"; break;
            }
        }
        std::wstring stateText = Localization::TW(stateKey);
        if (stats_.failOpenActive && stats_.state == ProcessProxyState::Running) {
            stateText += L" (" + Localization::TW("Redirect.State.FailOpen") + L")";
        } else if (!stats_.statusDetail.empty() &&
                   (stats_.state == ProcessProxyState::Error ||
                    stats_.state == ProcessProxyState::GatewayUnavailable ||
                    stats_.state == ProcessProxyState::Degraded)) {
            stateText += L" (" + Utf8ToWide(stats_.statusDetail) + L")";
        }

        COLORREF stFg = pal.textSecondary;
        if (stats_.state == ProcessProxyState::Running) {
            stFg = stats_.failOpenActive ? pal.warnFg : pal.successFg;
        } else if (stats_.state == ProcessProxyState::WaitingForAdapter || stats_.state == ProcessProxyState::Degraded) {
            stFg = pal.warnFg;
        } else if (stats_.state == ProcessProxyState::NeedAdmin ||
                   stats_.state == ProcessProxyState::DriverMissing ||
                   stats_.state == ProcessProxyState::GatewayUnavailable ||
                   stats_.state == ProcessProxyState::Error) {
            stFg = pal.dangerFg;
        }

        int stRowTop = rcStatusCard_.top + res.S(compactHero ? 31 : 38);
        int stRowBot = rcStatusCard_.top + res.S(compactHero ? 49 : 58);
        float dotSz = res.Sf(7.0f);
        float dotX = static_cast<float>(rcStatusCard_.left + pad);
        float dotY = static_cast<float>(stRowTop) + (static_cast<float>(stRowBot - stRowTop) - dotSz) * 0.5f;
        Gdiplus::SolidBrush dotBr(ToGpColor(stFg));
        g.FillEllipse(&dotBr, dotX, dotY, dotSz, dotSz);

        int stTextL = rcStatusCard_.left + pad + res.S(13);
        int stMaxR = rcStatusCard_.right - pad;
        SelectObject(hdc, res.fontSmallBold);
        SIZE stSz{};
        DWriteGetTextExtent(hdc, stateText.c_str(), static_cast<int>(stateText.size()), &stSz);
        RECT stRc{ stTextL, stRowTop, std::min<int>(stMaxR, stTextL + stSz.cx + res.S(4)), stRowBot };
        SetTextColor(hdc, stFg);
        DWriteDrawText(hdc, stateText.c_str(), -1, &stRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, stateText, stRc);

        int afterStateX = stRc.right + res.S(6);
        if (stMaxR - afterStateX > res.S(48)) {
            std::wstring drvTag;
            COLORREF drvFg = pal.textMuted;
            bool drvInstalled = stats_.driverInstalled || stats_.driverPresent;
            bool drvRunning = stats_.driverRunning || stats_.driverPresent;
            if (!host_.isAdmin) {
                drvTag = Localization::TW("Redirect.DriverAccessDeniedBadge");
                drvFg = pal.warnFg;
            } else if (drvRunning) {
                drvTag = !stats_.driverVersion.empty()
                    ? Localization::F1W("Redirect.DriverRunningVerBadge", Utf8ToWide(stats_.driverVersion))
                    : Localization::TW("Redirect.DriverRunningBadge");
                drvFg = pal.textSecondary;
            } else if (drvInstalled) {
                drvTag = Localization::TW("Redirect.DriverStoppedBadge");
                drvFg = pal.warnFg;
            } else {
                drvTag = Localization::TW("Redirect.DriverMissingBadge");
                drvFg = pal.dangerFg;
            }
            drvTag = L"·  " + drvTag;
            SelectObject(hdc, res.fontSmall);
            SetTextColor(hdc, drvFg);
            RECT dRc{ afterStateX, stRowTop, stMaxR, stRowBot };
            DWriteDrawText(hdc, drvTag.c_str(), -1, &dRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, drvTag, dRc);
        }

        // 状态卡底部分隔细线 + IPv6/中继健康摘要
        Gdiplus::Pen stDivPen(ToGpColor(pal.hairline), 1.0f);
        float stDivY = static_cast<float>(rcRow2Meta_.top - res.S(4)) + 0.5f;
        g.DrawLine(&stDivPen,
            static_cast<float>(rcStatusCard_.left + pad), stDivY,
            static_cast<float>(rcStatusCard_.right - pad), stDivY);

        std::wstring metaTxt;
        COLORREF metaFg = pal.textSecondary;
        if (stats_.relayFailCount > 0) {
            metaTxt = !stats_.lastRelayError.empty()
                ? Localization::F2W("Redirect.RelayFailMeta", std::to_wstring(stats_.relayFailCount), Utf8ToWide(stats_.lastRelayError))
                : Localization::F1W("Redirect.RelayFailCountOnly", std::to_wstring(stats_.relayFailCount));
            metaFg = pal.dangerFg;
        } else if (stats_.state == ProcessProxyState::Running) {
            metaTxt = Localization::TW(stats_.ipv6RelayActive ? "Redirect.Ipv6ActiveTag" : "Redirect.Ipv6InactiveTag");
        }
        if (!metaTxt.empty()) {
            SelectObject(hdc, res.fontSmall);
            SetTextColor(hdc, metaFg);
            DWriteDrawText(hdc, metaTxt.c_str(), -1, &rcRow2Meta_, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, metaTxt, rcRow2Meta_);
        }
    }

    // 2. 中右「4 栏实时遥测卡」（无顶部蓝线，点击切换 A 区展示透明转发实时连接表）
    if (rcKpiStrip_.bottom > rcKpiStrip_.top && rcKpiStrip_.right > rcKpiStrip_.left) {
        if (showingLive_) {
            DrawRoundRectAA(g, rcKpiCard_, cardR, Gdiplus::Color(0, 0, 0, 0), ToGpColor(acc.base), 1.5f);
        } else if (hoveredKpiCard_) {
            DrawRoundRectAA(g, rcKpiCard_, cardR, Gdiplus::Color(0, 0, 0, 0), ToGpColor(pal.borderStrong), 1.0f);
        }

        Gdiplus::Pen kpiDivPen(ToGpColor(pal.hairline), 1.0f);

        std::wstring gwPrimary = Utf8ToWide(stats_.activeSocksHost) + L":" + std::to_wstring(stats_.activeSocksPort);
        std::wstring gwSub = Localization::TW(stats_.gatewayAutoDetected ? "Redirect.TagAuto" : "Redirect.TagManual");
        COLORREF gwSubCol = pal.textSecondary;
        if (stats_.state != ProcessProxyState::Stopped) {
            if (stats_.failOpenActive) {
                gwSub += L" · " + Localization::TW("Redirect.State.FailOpen");
                gwSubCol = pal.warnFg;
            } else if (!stats_.gatewayHealthy) {
                gwSub += L" · " + Localization::TW("Redirect.TagUnhealthy");
                gwSubCol = pal.dangerFg;
            }
        }

        uint64_t activeTotal = stats_.activeTcpFlows + stats_.activeUdpSessions;
        uint64_t histTotal   = stats_.totalRedirectedTcp + stats_.totalRedirectedUdp;
        uint64_t bytesTotal  = stats_.redirectedDownBytes + stats_.redirectedUpBytes;

        std::wstring activePrimary = std::to_wstring(activeTotal);
        std::wstring activeSub     = L"TCP " + std::to_wstring(stats_.activeTcpFlows) + L"  ·  UDP " + std::to_wstring(stats_.activeUdpSessions);

        std::wstring totalPrimary  = std::to_wstring(histTotal);
        std::wstring totalSubBase  = L"TCP " + std::to_wstring(stats_.totalRedirectedTcp) + L"  ·  UDP " + std::to_wstring(stats_.totalRedirectedUdp);

        std::wstring bytesPrimary  = FormatBytesW(bytesTotal);
        std::wstring bytesSub      = L"↓ " + FormatBytesW(stats_.redirectedDownBytes) + L"  ↑ " + FormatBytesW(stats_.redirectedUpBytes);

        const char* kpiKeys[4] = { "Redirect.KpiGateway", "Redirect.KpiActive", "Redirect.KpiTotal", "Redirect.KpiBytes" };
        std::wstring kpiPrimary[4] = { gwPrimary, activePrimary, totalPrimary, bytesPrimary };

        for (int i = 0; i < 4; ++i) {
            const RECT& kr = rcKpiCards_[i];
            if (kr.bottom <= kr.top || kr.right <= kr.left) continue;
            if (i > 0) {
                g.DrawLine(&kpiDivPen,
                    static_cast<float>(kr.left), static_cast<float>(kr.top + res.S(16)),
                    static_cast<float>(kr.left), static_cast<float>(kr.bottom - res.S(16)));
            }

            int padL = res.S(14);
            int padR = res.S(12);
            RECT lblRc{ kr.left + padL, kr.top + res.S(compactHero ? 7 : 10), kr.right - padR, kr.top + res.S(compactHero ? 24 : 28) };
            RECT valRc{ kr.left + padL, kr.top + res.S(compactHero ? 26 : 32), kr.right - padR, kr.top + res.S(compactHero ? 52 : 60) };
            RECT subRc{ kr.left + padL, kr.bottom - res.S(compactHero ? 22 : 26), kr.right - padR, kr.bottom - res.S(compactHero ? 6 : 8) };

            SelectObject(hdc, res.fontSmall);
            SetTextColor(hdc, pal.textSecondary);
            std::wstring kpiLbl = Localization::TW(kpiKeys[i]);
            DWriteDrawText(hdc, kpiLbl.c_str(), -1, &lblRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, kpiLbl, lblRc);

            COLORREF valCol = pal.textPrimary;
            if (i == 0 && stats_.state != ProcessProxyState::Stopped && (!stats_.gatewayHealthy || stats_.failOpenActive)) {
                valCol = stats_.failOpenActive ? pal.warnFg : pal.dangerFg;
            } else if (i == 1 && activeTotal > 0) {
                valCol = acc.base;
            }
            SelectObject(hdc, (i == 0) ? res.fontMonoMedium : res.fontKpiSm);
            SetTextColor(hdc, valCol);
            DWriteDrawText(hdc, kpiPrimary[i].c_str(), -1, &valRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, kpiPrimary[i], valRc);

            SelectObject(hdc, (i == 0) ? res.fontSmall : res.fontMonoSmall);
            if (i == 0) {
                SetTextColor(hdc, gwSubCol);
                DWriteDrawText(hdc, gwSub.c_str(), -1, &subRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, gwSub, subRc);
            } else if (i == 1) {
                SetTextColor(hdc, pal.textSecondary);
                DWriteDrawText(hdc, activeSub.c_str(), -1, &subRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, activeSub, subRc);
            } else if (i == 2) {
                if (stats_.relayFailCount > 0) {
                    std::wstring baseTxt = totalSubBase + L"  ·  ";
                    std::wstring failTxt = Localization::F1W("Redirect.TelemetryFailTag", std::to_wstring(stats_.relayFailCount));
                    RECT baseCalc{ 0, 0, 0, 0 };
                    DWriteDrawText(hdc, baseTxt.c_str(), -1, &baseCalc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
                    int baseW = static_cast<int>(baseCalc.right - baseCalc.left);
                    RECT failCalc{ 0, 0, 0, 0 };
                    SelectObject(hdc, res.fontSmallBold);
                    DWriteDrawText(hdc, failTxt.c_str(), -1, &failCalc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
                    int failW = static_cast<int>(failCalc.right - failCalc.left);
                    SelectObject(hdc, res.fontMonoSmall);
                    int availSubW = std::max(0, static_cast<int>(subRc.right - subRc.left));
                    SetTextColor(hdc, pal.textSecondary);
                    if (baseW >= availSubW) {
                        DWriteDrawText(hdc, baseTxt.c_str(), -1, &subRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                    } else {
                        RECT bRc{ subRc.left, subRc.top, subRc.left + baseW, subRc.bottom };
                        DWriteDrawText(hdc, baseTxt.c_str(), -1, &bRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                        SelectObject(hdc, res.fontSmallBold);
                        SetTextColor(hdc, pal.dangerFg);
                        RECT fRc{ subRc.left + baseW, subRc.top, subRc.right, subRc.bottom };
                        DWriteDrawText(hdc, failTxt.c_str(), -1, &fRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                    }
                    if (host_.tooltip && (baseW + failW > availSubW)) {
                        host_.tooltip->RegisterRect(subRc, baseTxt + failTxt);
                    }
                } else {
                    SetTextColor(hdc, pal.textSecondary);
                    DWriteDrawText(hdc, totalSubBase.c_str(), -1, &subRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, totalSubBase, subRc);
                }
            } else {
                SetTextColor(hdc, pal.textSecondary);
                DWriteDrawText(hdc, bytesSub.c_str(), -1, &subRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, bytesSub, subRc);
            }
        }
    }

    // 3. 条件诊断与冲突提示横幅（独立卡片横幅，不挤压顶部状态/遥测区）
    BannerKind bk = DetermineBannerKind();
    if (rcBanner_.bottom > rcBanner_.top && bk != BannerKind::None) {
        bool isError = (bk == BannerKind::NoAdmin || bk == BannerKind::DriverMissing);
        bool isWarn = (bk == BannerKind::DriverStopped ||
                       bk == BannerKind::TunConflict ||
                       bk == BannerKind::DegradedOrFailOpen);
        COLORREF bBg = pal.bgSurface;
        COLORREF bBd = isError ? pal.dangerBorder : (isWarn ? pal.warnBorder : pal.borderSubtle);
        COLORREF bFg = isError ? pal.dangerFg : (isWarn ? pal.warnFg : pal.textSecondary);
        DrawRoundRectAA(g, rcBanner_, cardR, ToGpColor(bBg), ToGpColor(bBd), 1.0f);

        std::wstring msg;
        int msgRight = rcBanner_.right - res.S(12);
        auto clampBannerBtn = [&](const RECT& br) {
            if (br.right > br.left) {
                msgRight = std::min<int>(msgRight, static_cast<int>(br.left) - res.S(10));
            }
        };
        switch (bk) {
            case BannerKind::NoAdmin:
                msg = Localization::TW("Redirect.WarnNoAdmin");
                clampBannerBtn(rcBtnElevate_);
                break;
            case BannerKind::DriverMissing:
                msg = Localization::TW("Redirect.WarnNoDriver");
                clampBannerBtn(rcBtnDownloadDrv_);
                clampBannerBtn(rcBtnRefreshDrv_);
                break;
            case BannerKind::DriverStopped:
                msg = !stats_.driverDetail.empty()
                    ? Localization::F1W("Redirect.WarnDriverStoppedDetail", Utf8ToWide(stats_.driverDetail))
                    : Localization::TW("Redirect.WarnDriverStopped");
                clampBannerBtn(rcBtnStartDrv_);
                clampBannerBtn(rcBtnRefreshDrv_);
                break;
            case BannerKind::TunConflict:
                msg = Localization::TW("Redirect.WarnTunOn");
                break;
            case BannerKind::DegradedOrFailOpen: {
                std::wstring detail;
                if (!stats_.statusDetail.empty()) detail = Utf8ToWide(stats_.statusDetail);
                else if (!stats_.lastRelayError.empty()) detail = Utf8ToWide(stats_.lastRelayError);
                else if (stats_.failOpenActive) detail = Localization::TW("Redirect.State.FailOpen");
                else detail = Localization::TW(stats_.statusKey.empty() ? "Redirect.State.Degraded" : stats_.statusKey);
                msg = Localization::F1W("Redirect.WarnDegraded", detail);
                break;
            }
            default:
                break;
        }

        float icSz = res.Sf(14.0f);
        DrawVectorIcon(g, VectorIconId::Alert,
            static_cast<float>(rcBanner_.left + res.S(12)),
            static_cast<float>(rcBanner_.top) + (rcBanner_.bottom - rcBanner_.top - icSz) * 0.5f,
            icSz, bFg, 1.5f);

        RECT msgRc{ rcBanner_.left + res.S(34), rcBanner_.top, std::max<int>(rcBanner_.left + res.S(34), msgRight), rcBanner_.bottom };
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, bFg);
        int msgW = msgRc.right - msgRc.left;
        bool msgTrunc = false;
        auto msgLines = WrapTextLines(hdc, msg, msgW, 2, msgTrunc);
        if (msgLines.size() <= 1) {
            DWriteDrawText(hdc, msg.c_str(), -1, &msgRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, msg, msgRc);
        } else {
            int lineH = res.S(16);
            int totalH = static_cast<int>(msgLines.size()) * lineH;
            int ly = msgRc.top + std::max(0, (static_cast<int>(msgRc.bottom - msgRc.top) - totalH) / 2);
            for (size_t li = 0; li < msgLines.size(); ++li) {
                RECT lr{ msgRc.left, ly, msgRc.right, ly + lineH };
                UINT fmt = DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX;
                if (li + 1 == msgLines.size() && msgTrunc) fmt |= DT_END_ELLIPSIS;
                DWriteDrawText(hdc, msgLines[li].c_str(), -1, &lr, fmt);
                ly += lineH;
            }
            if (msgTrunc && host_.tooltip) host_.tooltip->RegisterRect(msgRc, msg);
        }
    }

    // 4. 中部统一配置卡：Row 1 网关模式分段槽 + Host : Port + 测试结果 + 高级选项按钮
    if (rcGwModeDock_.right > rcGwModeDock_.left) {
        DrawRoundRectAA(g, rcGwModeDock_, res.Sf(6.0f), ToGpColor(pal.bgDockTrack), ToGpColor(pal.borderSubtle), 1.0f);
        for (int i = 0; i < 2; ++i) {
            bool active = (i == 0 ? draft_.autoDetectGateway : !draft_.autoDetectGateway);
            bool hov = (hoveredGwMode_ == i);
            if (active) {
                DrawRoundRectAA(g, rcGwModeBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgSurface), ToGpColor(pal.borderSubtle), 1.0f);
            } else if (hov) {
                DrawRoundRectAA(g, rcGwModeBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            }
            SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
            SetTextColor(hdc, active ? acc.base : pal.textSecondary);
            RECT tr{ rcGwModeBtns_[i].left + res.S(6), rcGwModeBtns_[i].top, rcGwModeBtns_[i].right - res.S(6), rcGwModeBtns_[i].bottom };
            std::wstring modeTxt = Localization::TW(i == 0 ? "Redirect.ModeAuto" : "Redirect.ModeManual");
            DWriteDrawText(hdc, modeTxt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, modeTxt, tr);
        }
    }

    bool manualMode = !draft_.autoDetectGateway;
    DrawModernInputBoxAA(g, rcHostBox_, GetFocus() == editHost_, !manualMode, res.dpi);
    {
        RECT colRc{ rcHostBox_.right, rcHostBox_.top, rcPortBox_.left, rcHostBox_.bottom };
        SelectObject(hdc, res.fontSmallBold);
        SetTextColor(hdc, manualMode ? pal.textSecondary : pal.textMuted);
        DWriteDrawText(hdc, L":", -1, &colRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }
    DrawModernInputBoxAA(g, rcPortBox_, GetFocus() == editPort_, !manualMode, res.dpi);

    if (!testResultText_.empty() && rcTestResult_.right - rcTestResult_.left > res.S(60)) {
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, testResultOk_ ? pal.successFg : pal.dangerFg);
        DWriteDrawText(hdc, testResultText_.c_str(), -1, &rcTestResult_, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, testResultText_, rcTestResult_);
    }

    {
        bool advAct = advancedExpanded_;
        Gdiplus::Color advBg = (!advAct && hoveredAdvanced_) ? ToGpColor(pal.bgHover) : Gdiplus::Color(0, 0, 0, 0);
        DrawRoundRectAA(g, rcAdvancedBtn_, res.Sf(6.0f),
            advBg,
            ToGpColor(advAct ? acc.base : pal.borderStrong), 1.0f);
        SelectObject(hdc, advAct ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, advAct ? acc.base : pal.textBody);
        std::wstring advTxt = Localization::TW("Redirect.AdvancedToggle") + (advAct ? L" \x25B4" : L" \x25BE");
        RECT atr{ rcAdvancedBtn_.left + res.S(6), rcAdvancedBtn_.top, rcAdvancedBtn_.right - res.S(6), rcAdvancedBtn_.bottom };
        DWriteDrawText(hdc, advTxt.c_str(), -1, &atr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, advTxt, atr);
    }

    // Row 1 / Row 2 卡内细分隔线
    {
        Gdiplus::Pen cfgDivPen(ToGpColor(pal.hairline), 1.0f);
        g.DrawLine(&cfgDivPen,
            static_cast<float>(rcConfigCard_.left + pad), static_cast<float>(configDivY_) + 0.5f,
            static_cast<float>(rcConfigCard_.right - pad), static_cast<float>(configDivY_) + 0.5f);
    }

    // Row 2: 左侧两个策略开关（以竖细线分隔） + 右侧对齐 Fail-Closed / Fail-Open 分段槽
    DrawFluentToggleProgressAA(g, rcTglBypassLan_, GetToggleProgress("lan", draft_.bypassLan), hoveredToggle_ == 1, false, res.dpi);
    {
        RECT lanLbl{ rcTglBypassLan_.right + res.S(8), rcLanHit_.top, lanLblRight_, rcLanHit_.bottom };
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textPrimary);
        std::wstring lanTxt = Localization::TW("Redirect.BypassLan");
        DWriteDrawText(hdc, lanTxt.c_str(), -1, &lanLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, lanTxt, lanLbl);
    }

    {
        Gdiplus::Pen pDivPen(ToGpColor(pal.hairline), 1.0f);
        int midY = (rcLanHit_.top + rcLanHit_.bottom) / 2;
        int halfH = res.S(8);
        g.DrawLine(&pDivPen,
            static_cast<float>(policyDivX_) + 0.5f, static_cast<float>(midY - halfH),
            static_cast<float>(policyDivX_) + 0.5f, static_cast<float>(midY + halfH));
    }

    DrawFluentToggleProgressAA(g, rcTglLocalSniff_, GetToggleProgress("sniff", draft_.enableLocalSniff), hoveredToggle_ == 2, false, res.dpi);
    {
        RECT snLbl{ rcTglLocalSniff_.right + res.S(8), rcSniffHit_.top, sniffLblRight_, rcSniffHit_.bottom };
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textPrimary);
        std::wstring snTxt = Localization::TW("Redirect.LocalSniff");
        DWriteDrawText(hdc, snTxt.c_str(), -1, &snLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, snTxt, snLbl);
    }

    if (rcFailPolicyDock_.right > rcFailPolicyDock_.left) {
        DrawRoundRectAA(g, rcFailPolicyDock_, res.Sf(6.0f), ToGpColor(pal.bgDockTrack), ToGpColor(pal.borderSubtle), 1.0f);
        for (int i = 0; i < 2; ++i) {
            bool active = (i == 0 ? draft_.failPolicy == ProcessProxyFailPolicy::FailClosed : draft_.failPolicy == ProcessProxyFailPolicy::FailOpen);
            bool hov = (hoveredFailPolicy_ == i);
            if (active) {
                DrawRoundRectAA(g, rcFailPolicyBtns_[i], res.Sf(4.0f),
                    ToGpColor(pal.bgSurface),
                    ToGpColor(pal.borderSubtle), 1.0f);
            } else if (hov) {
                DrawRoundRectAA(g, rcFailPolicyBtns_[i], res.Sf(4.0f),
                    ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            }
            COLORREF fg = active ? pal.textPrimary : pal.textSecondary;
            SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
            SetTextColor(hdc, fg);
            RECT fpr{ rcFailPolicyBtns_[i].left + res.S(6), rcFailPolicyBtns_[i].top, rcFailPolicyBtns_[i].right - res.S(6), rcFailPolicyBtns_[i].bottom };
            std::wstring fpTxt = Localization::TW(i == 0 ? "Redirect.FailPolicy.Closed" : "Redirect.FailPolicy.Open");
            DWriteDrawText(hdc, fpTxt.c_str(), -1, &fpr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, fpTxt, fpr);
        }
    }

    // 5. 可折叠高级网络设置面板（SOCKS5 认证、DNS 上游、自定义 CIDR）
    if (advancedExpanded_ && rcAdvancedPanel_.bottom > rcAdvancedPanel_.top) {
        DrawRoundRectAA(g, rcAdvancedPanel_, res.Sf(6.0f), ToGpColor(pal.bgSurfaceAlt), ToGpColor(pal.borderSubtle), 1.0f);
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textSecondary);

        int apLeft = rcAdvancedPanel_.left + res.S(12);
        auto drawAdvLbl = [&](int left, int right, int top, int bottom, const char* key) {
            if (right <= left) return;
            RECT lr{ left, top, right, bottom };
            std::wstring lbl = Localization::TW(key);
            DWriteDrawText(hdc, lbl.c_str(), -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, lbl, lr);
        };
        drawAdvLbl(apLeft, rcSocksUserBox_.left - res.S(4), rcSocksUserBox_.top, rcSocksUserBox_.bottom, "Redirect.SocksUser");
        drawAdvLbl(rcSocksUserBox_.right + res.S(12), rcSocksPassBox_.left - res.S(4), rcSocksPassBox_.top, rcSocksPassBox_.bottom, "Redirect.SocksPass");
        drawAdvLbl(rcSocksPassBox_.right + res.S(12), rcDnsUpstreamBox_.left - res.S(4), rcDnsUpstreamBox_.top, rcDnsUpstreamBox_.bottom, "Redirect.DnsUpstream");
        drawAdvLbl(apLeft, rcCustomCidrsBox_.left - res.S(4), rcCustomCidrsBox_.top, rcCustomCidrsBox_.bottom, "Redirect.CustomBypassCidrs");

        DrawModernInputBoxAA(g, rcSocksUserBox_, GetFocus() == editSocksUser_, false, res.dpi);
        DrawModernInputBoxAA(g, rcSocksPassBox_, GetFocus() == editSocksPass_, false, res.dpi);
        if (hoveredPassEye_) {
            DrawRoundRectAA(g, rcSocksPassEye_, res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
        }
        DrawVectorIcon(g, VectorIconId::Eye,
            static_cast<float>(rcSocksPassEye_.left + res.S(4)),
            static_cast<float>(rcSocksPassEye_.top + (rcSocksPassEye_.bottom - rcSocksPassEye_.top - res.S(14)) / 2),
            res.Sf(14.0f), socksPassVisible_ ? acc.base : pal.textMuted, 1.45f);

        DrawModernInputBoxAA(g, rcDnsUpstreamBox_, GetFocus() == editDnsUpstream_, false, res.dpi);
        DrawModernInputBoxAA(g, rcCustomCidrsBox_, GetFocus() == editCustomCidrs_, false, res.dpi);
    }

    int rHdrH = res.S(42);
    Gdiplus::Pen divPen(ToGpColor(pal.borderSubtle), 1.0f);

    // 6. 左侧「策略分组」卡片头部与底部 listeners 提示栏（圆角底部平滑贴合）
    SelectObject(hdc, res.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring grpTitle = Localization::TW("Redirect.GroupsTitle") + L" (" + std::to_wstring(draft_.groups.size()) + L")";
    int grpTitleMaxR = (rcBtnNewGroup_.left > rcGroupsCard_.left + res.S(24))
        ? (rcBtnNewGroup_.left - res.S(8))
        : (rcGroupsCard_.right - res.S(12));
    RECT gtRc{ rcGroupsCard_.left + res.S(14), rcGroupsCard_.top, grpTitleMaxR, rcGroupsCard_.top + rHdrH };
    DWriteDrawText(hdc, grpTitle.c_str(), -1, &gtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, grpTitle, gtRc);
    g.DrawLine(&divPen,
        static_cast<float>(rcGroupsCard_.left + res.S(1)), static_cast<float>(rcGroupsCard_.top + rHdrH - 1),
        static_cast<float>(rcGroupsCard_.right - res.S(1)), static_cast<float>(rcGroupsCard_.top + rHdrH - 1));

    if (rcListenersBar_.right > rcListenersBar_.left && rcListenersBar_.bottom > rcListenersBar_.top) {
        float lx = static_cast<float>(rcListenersBar_.left);
        float ly = static_cast<float>(rcListenersBar_.top);
        float lw = static_cast<float>(rcListenersBar_.right - rcListenersBar_.left);
        float lh = static_cast<float>(rcListenersBar_.bottom - rcListenersBar_.top);
        float lr = std::min(res.Sf(5.0f), std::min(lw, lh) * 0.45f);
        Gdiplus::GraphicsPath p;
        p.AddLine(lx, ly, lx + lw, ly);
        p.AddLine(lx + lw, ly, lx + lw, ly + lh - lr);
        p.AddArc(lx + lw - lr * 2.0f, ly + lh - lr * 2.0f, lr * 2.0f, lr * 2.0f, 0.0f, 90.0f);
        p.AddArc(lx, ly + lh - lr * 2.0f, lr * 2.0f, lr * 2.0f, 90.0f, 90.0f);
        p.CloseFigure();
        Gdiplus::SolidBrush lbg(ToGpColor(pal.bgSurfaceAlt));
        g.FillPath(&lbg, &p);
        g.DrawLine(&divPen, lx, ly + 0.5f, lx + lw, ly + 0.5f);

        std::wstring listMsg;
        if (!clashCoreInfo_.apiConnected) {
            listMsg = Localization::TW("Redirect.ClashApiOffline");
        } else if (clashCoreInfo_.listeners.empty()) {
            listMsg = Localization::TW("Redirect.ClashListenersNone");
        } else {
            std::string ports;
            for (size_t i = 0; i < clashCoreInfo_.listeners.size(); ++i) {
                if (i > 0) ports += " · ";
                const auto& li = clashCoreInfo_.listeners[i];
                ports += (!li.name.empty() ? li.name : li.type) + ":" + std::to_string(li.port);
            }
            listMsg = Localization::F1W("Redirect.ClashListenersTitle", Utf8ToWide(ports));
        }
        SelectObject(hdc, res.fontBadge);
        SetTextColor(hdc, clashCoreInfo_.listeners.empty() ? pal.textMuted : pal.textSecondary);
        RECT lrc{ rcListenersBar_.left + res.S(12), rcListenersBar_.top, rcListenersBar_.right - res.S(12), rcListenersBar_.bottom };
        DWriteDrawText(hdc, listMsg.c_str(), -1, &lrc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, listMsg, lrc);
    }

    // 7. 右侧 A 区：实时转发连接模式 vs 策略分组规则模式
    if (showingLive_) {
        PaintLiveAreaHeader(hdc, g, rHdrH);
        SelectObject(hdc, oldF);
        return;
    }

    const ProcessProxyGroup* curGrp = FindSelectedGroup();
    std::wstring curGrpName = curGrp ? FormatGroupNameW(*curGrp) : Localization::TW("Redirect.DefaultGroup");
    std::wstring rulesTitle = curGrpName + L" (" + std::to_wstring(visibleRuleIndices_.size()) + L")";
    int rulesTitleMaxR = (rcBtnAddApp_.left > rcRulesCard_.left + res.S(80))
        ? (rcBtnAddApp_.left - res.S(10))
        : (rcRulesCard_.right - res.S(14));

    SelectObject(hdc, res.fontSection);
    SIZE rTitleSz{};
    DWriteGetTextExtent(hdc, rulesTitle.c_str(), static_cast<int>(rulesTitle.size()), &rTitleSz);
    int titleRight = std::min<int>(rulesTitleMaxR, rcRulesCard_.left + res.S(14) + rTitleSz.cx + res.S(6));
    SetTextColor(hdc, pal.textPrimary);
    RECT rtRc{ rcRulesCard_.left + res.S(14), rcRulesCard_.top, titleRight, rcRulesCard_.top + rHdrH };
    DWriteDrawText(hdc, rulesTitle.c_str(), -1, &rtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, rulesTitle, rtRc);

    if (curGrp && rulesTitleMaxR - titleRight > res.S(56)) {
        std::wstring metaBase;
        std::wstring metaFail;
        COLORREF metaColor = pal.textSecondary;
        bool grpUnhealthy = std::find(stats_.unhealthyGroupIds.begin(), stats_.unhealthyGroupIds.end(), curGrp->id) != stats_.unhealthyGroupIds.end();
        if (curGrp->socksPort >= 1 && curGrp->socksPort <= 65535) {
            metaBase = L"·  " + Localization::F1W("Redirect.GroupPortBadge", std::to_wstring(curGrp->socksPort));
            metaColor = grpUnhealthy ? pal.dangerFg : (curGrp->enabled ? acc.base : pal.textMuted);
        }
        if (!curGrp->enabled) {
            if (!metaBase.empty()) metaBase += L"  ";
            metaBase += L"·  " + Localization::TW("Redirect.GroupDisabledTag");
            if (curGrp->socksPort <= 0) metaColor = pal.textMuted;
        }
        auto git = telemetry_.byGroupId.find(curGrp->id);
        if (git != telemetry_.byGroupId.end() && (git->second.hitCount > 0 || git->second.activeFlows > 0 || git->second.failCount > 0)) {
            const auto& gt = git->second;
            std::wstring telBase;
            if (gt.hitCount > 0) telBase = Localization::F1W("Redirect.TelemetryHits", std::to_wstring(gt.hitCount));
            if (gt.activeFlows > 0) {
                if (!telBase.empty()) telBase += L" · ";
                telBase += Localization::F1W("Redirect.TelemetryActiveTag", std::to_wstring(gt.activeFlows));
            }
            if (!telBase.empty()) {
                if (!metaBase.empty()) metaBase += L"  ";
                metaBase += L"·  " + telBase;
            }
            if (gt.failCount > 0) {
                if (!metaBase.empty()) metaBase += L" · ";
                metaFail = Localization::F1W("Redirect.TelemetryFailTag", std::to_wstring(gt.failCount));
            }
        }
        if (!metaBase.empty() || !metaFail.empty()) {
            SelectObject(hdc, res.fontSmall);
            RECT dp{ titleRight + res.S(4), rcRulesCard_.top, rulesTitleMaxR, rcRulesCard_.top + rHdrH };
            std::wstring fullMeta = metaBase + metaFail;
            if (metaFail.empty()) {
                SetTextColor(hdc, metaColor);
                DWriteDrawText(hdc, metaBase.c_str(), -1, &dp, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, metaBase, dp);
            } else {
                RECT baseCalc{ 0, 0, 0, 0 };
                if (!metaBase.empty()) {
                    DWriteDrawText(hdc, metaBase.c_str(), -1, &baseCalc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
                }
                int baseW = static_cast<int>(baseCalc.right - baseCalc.left);
                RECT failCalc{ 0, 0, 0, 0 };
                DWriteDrawText(hdc, metaFail.c_str(), -1, &failCalc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
                int failW = static_cast<int>(failCalc.right - failCalc.left);
                int availW = std::max(0, static_cast<int>(dp.right - dp.left));
                if (!metaBase.empty() && baseW >= availW) {
                    SetTextColor(hdc, metaColor);
                    DWriteDrawText(hdc, metaBase.c_str(), -1, &dp, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                } else {
                    if (!metaBase.empty()) {
                        SetTextColor(hdc, metaColor);
                        RECT bRc{ dp.left, dp.top, dp.left + baseW, dp.bottom };
                        DWriteDrawText(hdc, metaBase.c_str(), -1, &bRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                    }
                    SetTextColor(hdc, pal.dangerFg);
                    RECT fRc{ dp.left + baseW, dp.top, dp.right, dp.bottom };
                    DWriteDrawText(hdc, metaFail.c_str(), -1, &fRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                }
                if (host_.tooltip && (baseW + failW > availW)) {
                    host_.tooltip->RegisterRect(dp, fullMeta);
                }
            }
        }
    }

    g.DrawLine(&divPen,
        static_cast<float>(rcRulesCard_.left + res.S(1)), static_cast<float>(rcRulesCard_.top + rHdrH - 1),
        static_cast<float>(rcRulesCard_.right - res.S(1)), static_cast<float>(rcRulesCard_.top + rHdrH - 1));

    SelectObject(hdc, oldF);
}

void ProcessProxyView::PaintLiveAreaHeader(HDC hdc, Gdiplus::Graphics& g, int rHdrH) {
    auto& res = *host_.res;
    const auto& pal = ThemeManager::Colors();
    const auto& acc = ThemeManager::Accent();
    Gdiplus::Pen divPen(ToGpColor(pal.borderSubtle), 1.0f);

    std::wstring liveTitle = Localization::TW("Redirect.LiveTitle") + L" (" + std::to_wstring(filteredLiveRows_.size()) + L")";
    int titleMaxR = (rcLiveFilterDock_.right > rcLiveFilterDock_.left)
        ? (rcLiveFilterDock_.left - res.S(8))
        : (rcLivePauseBtn_.left - res.S(8));
    SelectObject(hdc, res.fontSection);
    SetTextColor(hdc, pal.textPrimary);
    RECT ltRc{ rcRulesCard_.left + res.S(14), rcRulesCard_.top, std::max<int>(rcRulesCard_.left + res.S(60), titleMaxR), rcRulesCard_.top + rHdrH };
    DWriteDrawText(hdc, liveTitle.c_str(), -1, &ltRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, liveTitle, ltRc);

    if (rcLiveFilterDock_.right > rcLiveFilterDock_.left) {
        DrawRoundRectAA(g, rcLiveFilterDock_, res.Sf(5.0f), ToGpColor(pal.bgDockTrack), ToGpColor(pal.borderSubtle), 1.0f);
        std::wstring fLbls[3] = {
            Localization::TW("Redirect.LogsFilterAll"),
            L"TCP",
            L"UDP"
        };
        for (int i = 0; i < 3; ++i) {
            bool active = (liveFilter_ == i);
            bool hov = (hoveredLiveFilter_ == i);
            if (active) DrawRoundRectAA(g, rcLiveFilterBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgSurface), ToGpColor(pal.borderSubtle), 1.0f);
            else if (hov) DrawRoundRectAA(g, rcLiveFilterBtns_[i], res.Sf(4.0f), ToGpColor(pal.bgHover), Gdiplus::Color(0, 0, 0, 0), 0.0f);
            SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
            SetTextColor(hdc, active ? acc.base : pal.textSecondary);
            RECT fr{ rcLiveFilterBtns_[i].left + res.S(2), rcLiveFilterBtns_[i].top, rcLiveFilterBtns_[i].right - res.S(2), rcLiveFilterBtns_[i].bottom };
            DWriteDrawText(hdc, fLbls[i].c_str(), -1, &fr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        }
    }

    if (rcLivePauseBtn_.right > rcLivePauseBtn_.left) {
        bool hov = hoveredLivePause_;
        Gdiplus::Color bg = (!livePaused_ && hov) ? ToGpColor(pal.bgHover) : Gdiplus::Color(0, 0, 0, 0);
        COLORREF bd = livePaused_ ? acc.base : pal.borderStrong;
        COLORREF fg = livePaused_ ? acc.base : pal.textPrimary;
        DrawRoundRectAA(g, rcLivePauseBtn_, res.Sf(6.0f), bg, ToGpColor(bd), 1.0f);
        float isz = res.Sf(12.0f);
        float ix = static_cast<float>(rcLivePauseBtn_.left + res.S(9));
        float iy = static_cast<float>(rcLivePauseBtn_.top) + (static_cast<float>(rcLivePauseBtn_.bottom - rcLivePauseBtn_.top) - isz) * 0.5f;
        DrawVectorIcon(g, livePaused_ ? VectorIconId::Play : VectorIconId::Pause, ix, iy, isz, fg, 1.5f);
        SelectObject(hdc, livePaused_ ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, fg);
        RECT tr{ rcLivePauseBtn_.left + res.S(24), rcLivePauseBtn_.top, rcLivePauseBtn_.right - res.S(6), rcLivePauseBtn_.bottom };
        DWriteDrawText(hdc, Localization::TW(livePaused_ ? "Live.Resume" : "Live.Pause").c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }

    g.DrawLine(&divPen,
        static_cast<float>(rcRulesCard_.left + res.S(1)), static_cast<float>(rcRulesCard_.top + rHdrH - 1),
        static_cast<float>(rcRulesCard_.right - res.S(1)), static_cast<float>(rcRulesCard_.top + rHdrH - 1));
}

void ProcessProxyView::ToggleMasterEnabled() {
    if (togglingMaster_) return;
    bool next = !draft_.enabled;
    if (next) {
        if (!host_.isAdmin) {
            if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.NeedAdminToast"), true);
            return;
        }
        stats_ = host_.coordinator->GetProcessProxyStats();
        bool drvInstalled = stats_.driverInstalled || stats_.driverPresent;
        bool drvRunning = stats_.driverRunning || stats_.driverPresent;
        if (!drvInstalled) {
            Layout(bounds_);
            InvalidateRect(host_.hwnd, &bounds_, FALSE);
            if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.DriverMissingToast"), true);
            return;
        }

        AppConfig cfg = host_.coordinator->GetConfig();
        bool needAutostartUpgrade = (cfg.autostartEnabled && !cfg.elevatedAutostart && host_.isAdmin);
        if (!drvRunning || needAutostartUpgrade) {
            togglingMaster_ = true;
            bool needStartDrv = !drvRunning;
            bool isAdmin = host_.isAdmin;
            struct MasterToggleOut {
                bool ok = false;
                std::string errorDetail;
                ProcessProxyStats stats;
                uint64_t cfgVersion = 0;
            };
            host_.RunGuarded(
                TaskLane::Maintenance,
                false,
                [needStartDrv, isAdmin](TelemetryCoordinator& coord) -> MasterToggleOut {
                    MasterToggleOut out;
                    if (needStartDrv) {
                        auto [started, detail] = coord.AttemptStartNdisRdService();
                        if (!started) {
                            out.ok = false;
                            out.errorDetail = std::move(detail);
                            out.stats = coord.GetProcessProxyStats();
                            out.cfgVersion = coord.GetConfigVersion();
                            return out;
                        }
                    }
                    AppConfig curCfg = coord.GetConfig();
                    curCfg.processProxy.enabled = true;
                    if (curCfg.autostartEnabled && !curCfg.elevatedAutostart && isAdmin) {
                        if (AutostartService::SetEnabled(true, true)) {
                            curCfg.elevatedAutostart = true;
                        }
                    }
                    coord.UpdateConfig(curCfg);
                    out.ok = true;
                    out.stats = coord.GetProcessProxyStats();
                    out.cfgVersion = coord.GetConfigVersion();
                    return out;
                },
                [this](MasterToggleOut out) {
                    togglingMaster_ = false;
                    stats_ = std::move(out.stats);
                    lastConfigVersion_ = out.cfgVersion;
                    if (!out.ok) {
                        if (visible_) {
                            Layout(bounds_);
                            InvalidateRect(host_.hwnd, &bounds_, FALSE);
                        }
                        if (host_.onShowToast) {
                            host_.onShowToast(Localization::F1W("Redirect.StartDriverFailToast", Utf8ToWide(out.errorDetail)), true);
                        }
                        return;
                    }
                    bool prev = draft_.enabled;
                    draft_.enabled = true;
                    StartToggleAnim("master", prev, true);
                    if (visible_) {
                        Layout(bounds_);
                        InvalidateRect(host_.hwnd, &bounds_, FALSE);
                    }
                    if (host_.onConfigUpdated) host_.onConfigUpdated();
                    if (host_.onShowToast) {
                        if (stats_.state == ProcessProxyState::Error || stats_.state == ProcessProxyState::GatewayUnavailable) {
                            host_.onShowToast(Localization::TW(stats_.statusKey.empty() ? "Redirect.State.Error" : stats_.statusKey), true);
                        } else {
                            host_.onShowToast(Localization::TW("Redirect.MasterOnToast"), false);
                        }
                    }
                });
            return;
        }
    }

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.enabled = next;
    bool prev = draft_.enabled;
    draft_.enabled = next;
    StartToggleAnim("master", prev, next);
    host_.coordinator->UpdateConfig(cfg);
    lastConfigVersion_ = host_.coordinator->GetConfigVersion();
    stats_ = host_.coordinator->GetProcessProxyStats();
    Layout(bounds_);
    InvalidateRect(host_.hwnd, &bounds_, FALSE);
    if (host_.onConfigUpdated) host_.onConfigUpdated();
    if (host_.onShowToast) {
        if (next && (stats_.state == ProcessProxyState::Error || stats_.state == ProcessProxyState::GatewayUnavailable)) {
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
    if (!draft_.autoDetectGateway && (port < 1 || port > 65535)) {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Settings.InvalidPort"), true);
        return;
    }
    if (port < 1 || port > 65535) port = 7897;

    std::string userStr = TrimAscii(WideToUtf8(GetEditTextW(editSocksUser_)));
    std::string passStr = WideToUtf8(GetEditTextW(editSocksPass_));
    std::string dnsStr  = TrimAscii(WideToUtf8(GetEditTextW(editDnsUpstream_)));
    if (dnsStr.empty()) dnsStr = "1.1.1.1";
    std::vector<std::string> customCidrs = ParseCidrListText(WideToUtf8(GetEditTextW(editCustomCidrs_)));

    draft_.socksHost = hostStr;
    draft_.socksPort = port;
    draft_.socksUser = userStr;
    draft_.socksPass = passStr;
    draft_.dnsUpstream = dnsStr;
    draft_.customBypassCidrs = customCidrs;

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.autoDetectGateway = draft_.autoDetectGateway;
    cfg.processProxy.socksHost = draft_.socksHost;
    cfg.processProxy.socksPort = draft_.socksPort;
    cfg.processProxy.socksUser = draft_.socksUser;
    cfg.processProxy.socksPass = draft_.socksPass;
    cfg.processProxy.socksPassEncPreserved.clear();
    cfg.processProxy.bypassLan = draft_.bypassLan;
    cfg.processProxy.enableLocalSniff = draft_.enableLocalSniff;
    cfg.processProxy.failPolicy = draft_.failPolicy;
    cfg.processProxy.dnsUpstream = draft_.dnsUpstream;
    cfg.processProxy.customBypassCidrs = draft_.customBypassCidrs;

    host_.coordinator->UpdateConfig(cfg);
    lastConfigVersion_ = host_.coordinator->GetConfigVersion();
    stats_ = host_.coordinator->GetProcessProxyStats();
    if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.GatewaySaved"), false);
    if (visible_) {
        Layout(bounds_);
        InvalidateRect(host_.hwnd, &bounds_, FALSE);
    } else {
        SyncTooltips();
    }
}

void ProcessProxyView::RunTestGatewayAsync() {
    if (testingGateway_) return;
    testingGateway_ = true;
    if (btnTestGw_) SetWindowTextW(btnTestGw_, Localization::TW("Redirect.TestingGateway").c_str());

    std::string hostStr = TrimAscii(WideToUtf8(GetEditTextW(editHost_)));
    if (hostStr.empty()) hostStr = "127.0.0.1";
    int port = std::atoi(WideToUtf8(GetEditTextW(editPort_)).c_str());
    bool autoDet = draft_.autoDetectGateway;
    std::string user = TrimAscii(WideToUtf8(GetEditTextW(editSocksUser_)));
    std::string pass = WideToUtf8(GetEditTextW(editSocksPass_));

    struct GroupPortTarget {
        std::string groupName;
        int port = 0;
    };
    std::vector<GroupPortTarget> groupPorts;
    std::set<int> seenGroupPorts;
    for (const auto& g : draft_.groups) {
        if (g.enabled && g.socksPort >= 1 && g.socksPort <= 65535 && seenGroupPorts.insert(g.socksPort).second) {
            groupPorts.push_back({ WideToUtf8(FormatGroupNameW(g)), g.socksPort });
        }
    }

    struct GwTestOut {
        bool allOk = false;
        std::wstring summaryW;
        ClashCoreInfo core;
    };

    host_.RunGuarded(
        TaskLane::Maintenance,
        false,
        [hostStr, port, autoDet, user, pass, groupPorts = std::move(groupPorts)](TelemetryCoordinator& coord) -> GwTestOut {
            std::string targetHost = hostStr;
            int targetPort = port;
            ClashCoreInfo core = coord.RefreshClashCoreInfoNow();
            if (autoDet) {
                if (core.apiConnected) {
                    if (!core.bindAddress.empty() && core.bindAddress != "0.0.0.0" && core.bindAddress != "*" && core.bindAddress != "::") {
                        targetHost = core.bindAddress;
                    } else {
                        targetHost = "127.0.0.1";
                    }
                    targetPort = core.EffectiveSocksPort();
                } else {
                    targetPort = 0;
                }
            }

            struct ProbeItem {
                std::string label;
                ProcessProxyPortProbeResult res;
            };
            std::vector<ProbeItem> results;
            if (targetPort >= 1 && targetPort <= 65535) {
                results.push_back({ targetHost + ":" + std::to_string(targetPort),
                    coord.ProbeProcessProxyPort(targetHost, targetPort, user, pass, 3000) });
            } else {
                ProcessProxyPortProbeResult r;
                r.host = targetHost;
                r.port = 0;
                r.reachable = false;
                r.detail = Localization::T("Redirect.TestNoPort");
                results.push_back({ targetHost + ":0", std::move(r) });
            }

            for (const auto& gp : groupPorts) {
                if (gp.port == targetPort) continue;
                results.push_back({ gp.groupName + ":" + std::to_string(gp.port),
                    coord.ProbeProcessProxyPort(targetHost, gp.port, user, pass, 3000) });
            }

            int okCount = 0;
            std::string failedList;
            for (const auto& item : results) {
                if (item.res.reachable) {
                    ++okCount;
                } else {
                    if (!failedList.empty()) failedList += ", ";
                    failedList += item.label;
                    if (!item.res.detail.empty()) failedList += "(" + item.res.detail + ")";
                }
            }

            bool allOk = (okCount == static_cast<int>(results.size()) && !results.empty());
            std::wstring summaryW;
            if (results.size() == 1) {
                const auto& r0 = results[0].res;
                if (r0.reachable) {
                    std::string meta = (r0.latencyMs >= 0 ? (std::to_string(r0.latencyMs) + " ms") : std::string("OK"));
                    meta += r0.udpSupported ? ", TCP+UDP" : ", TCP";
                    summaryW = Localization::F2W("Redirect.TestOk", Utf8ToWide(results[0].label), Utf8ToWide(meta));
                } else {
                    summaryW = Localization::F1W("Redirect.TestFail", Utf8ToWide(r0.detail.empty() ? results[0].label : r0.detail));
                }
            } else {
                if (allOk) {
                    std::string primaryInfo = results[0].label;
                    if (results[0].res.latencyMs >= 0) {
                        primaryInfo += " " + std::to_string(results[0].res.latencyMs) + "ms";
                    }
                    summaryW = Localization::F2W("Redirect.TestMultiOk",
                        std::to_wstring(results.size()), Utf8ToWide(primaryInfo));
                } else {
                    std::string ratio = std::to_string(okCount) + "/" + std::to_string(results.size());
                    summaryW = Localization::F2W("Redirect.TestMultiPartial",
                        Utf8ToWide(ratio), Utf8ToWide(failedList));
                }
            }
            return { allOk, std::move(summaryW), std::move(core) };
        },
        [this](GwTestOut out) {
            testingGateway_ = false;
            if (btnTestGw_) SetWindowTextW(btnTestGw_, Localization::TW("Redirect.TestGateway").c_str());
            testResultOk_ = out.allOk;
            testResultText_ = std::move(out.summaryW);
            clashCoreInfo_ = std::move(out.core);
            stats_ = host_.coordinator->GetProcessProxyStats();
            if (host_.onShowToast) host_.onShowToast(testResultText_, !out.allOk);
            if (visible_) {
                Layout(bounds_);
                InvalidateRect(host_.hwnd, &bounds_, FALSE);
            } else {
                SyncTooltips();
            }
        });
}

void ProcessProxyView::OpenDriverDownloadPage() {
    ShellExecuteW(host_.hwnd, L"open", L"https://github.com/wiresock/ndisapi/releases/latest", nullptr, nullptr, SW_SHOWNORMAL);
}

void ProcessProxyView::StartDriverServiceAsync() {
    if (startingDriver_) return;
    startingDriver_ = true;
    if (btnStartDrv_) SetWindowTextW(btnStartDrv_, Localization::TW("Redirect.StartingDriverService").c_str());
    host_.RunGuarded(
        TaskLane::Maintenance,
        false,
        [](TelemetryCoordinator& coord) {
            return coord.AttemptStartNdisRdService();
        },
        [this](std::pair<bool, std::string> res) {
            startingDriver_ = false;
            if (btnStartDrv_) SetWindowTextW(btnStartDrv_, Localization::TW("Redirect.StartDriverService").c_str());
            if (res.first && draft_.enabled) {
                AppConfig cfg = host_.coordinator->GetConfig();
                host_.coordinator->UpdateConfig(cfg);
            }
            stats_ = host_.coordinator->GetProcessProxyStats();
            if (host_.onShowToast) {
                host_.onShowToast(res.first
                    ? Localization::TW("Redirect.StartDriverOkToast")
                    : Localization::F1W("Redirect.StartDriverFailToast", Utf8ToWide(res.second)), !res.first);
            }
            if (visible_) {
                Layout(bounds_);
                InvalidateRect(host_.hwnd, &bounds_, FALSE);
            }
        });
}

void ProcessProxyView::RefreshDriverDetection() {
    stats_ = host_.coordinator->GetProcessProxyStats();
    bool drvRunning = stats_.driverRunning || stats_.driverPresent;
    if (drvRunning) {
        if (draft_.enabled && stats_.state != ProcessProxyState::Running) {
            AppConfig cfg = host_.coordinator->GetConfig();
            host_.coordinator->UpdateConfig(cfg);
            stats_ = host_.coordinator->GetProcessProxyStats();
        }
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.DriverDetectedToast"), false);
    } else if (stats_.driverInstalled) {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.WarnDriverStopped"), true);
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
    if (!ShowProcessProxyGroupDialog(host_.hInst, host_.hwnd, init, out, sugPort, occPorts,
            clashProxyGroups_, {}, clashCoreInfo_.listeners)) {
        return;
    }

    AppConfig cfg = host_.coordinator->GetConfig();
    cfg.processProxy.EnsureValidGroups();
    cfg.processProxy.groups.push_back(out);
    cfg.processProxy.EnsureValidGroups();
    draft_.groups = cfg.processProxy.groups;
    draft_.rules = cfg.processProxy.rules;
    selectedGroupId_ = out.id;
    host_.coordinator->UpdateConfig(cfg);
    if (showingLive_) {
        ShowGroupRulesView(out.id);
    } else {
        SyncGroupsList(selectedGroupId_);
        SyncRulesList();
        InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
        InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
    }
    if (host_.onShowToast) host_.onShowToast(Localization::F1W("Redirect.GroupCreatedToast", Utf8ToWide(out.name)), false);
}

void ProcessProxyView::EditGroupAt(int groupIdx) {
    if (groupIdx < 0 || groupIdx >= static_cast<int>(draft_.groups.size())) return;
    bool prevEnabled = draft_.groups[static_cast<size_t>(groupIdx)].enabled;
    ProcessProxyGroup out;
    const auto& curGrp = draft_.groups[static_cast<size_t>(groupIdx)];
    int sugPort = (curGrp.socksPort >= 1 && curGrp.socksPort <= 65535) ? curGrp.socksPort : SuggestPortForGroupIndex(groupIdx);
    auto occPorts = CollectOccupiedPortsExcept(curGrp.id);
    if (!ShowProcessProxyGroupDialog(host_.hInst, host_.hwnd, curGrp, out, sugPort, occPorts,
            clashProxyGroups_, {}, clashCoreInfo_.listeners)) {
        return;
    }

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

int ProcessProxyView::FindGroupIndexById(const std::string& groupId) const {
    for (size_t i = 0; i < draft_.groups.size(); ++i) {
        if (draft_.groups[i].id == groupId) return static_cast<int>(i);
    }
    return -1;
}

int ProcessProxyView::FindVisibleRuleIndexById(const std::string& ruleId) const {
    for (size_t i = 0; i < visibleRuleIndices_.size(); ++i) {
        size_t realIdx = visibleRuleIndices_[i];
        if (realIdx < draft_.rules.size() && draft_.rules[realIdx].id == ruleId) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

void ProcessProxyView::ShowGroupContextMenu(int groupIdx, POINT screenPt) {
    if (groupIdx < 0 || groupIdx >= static_cast<int>(draft_.groups.size())) return;
    std::string targetGroupId = draft_.groups[static_cast<size_t>(groupIdx)].id;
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
    int resolvedIdx = FindGroupIndexById(targetGroupId);
    if (resolvedIdx < 0) return;
    if (cmd == 1) EditGroupAt(resolvedIdx);
    else if (cmd == 2) ToggleGroupAt(resolvedIdx);
    else if (cmd == 3) DeleteGroupAt(resolvedIdx);
    else if (cmd == 5) CopyGroupClashYamlAt(resolvedIdx);
    else if (cmd == 4) {
        const auto& g = draft_.groups[static_cast<size_t>(resolvedIdx)];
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
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&ofn)) return;

    std::string payload;
    std::string defaultGrpName = WideToUtf8(Localization::TW("Redirect.DefaultGroup"));
    if (!ConfigStore::ExportProcessProxyGroupsJson(draft_, groupIds, defaultGrpName, payload)) {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Export.Failed"), true);
        return;
    }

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
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetOpenFileNameW(&ofn)) return;

    std::ifstream ifs(fileBuf, std::ios::binary);
    if (!ifs) {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.ImportGroupFail"), true);
        return;
    }
    std::ostringstream ss;
    ss << ifs.rdbuf();

    AppConfig cfg = host_.coordinator->GetConfig();
    ConfigStore::ProcessProxyImportResult res{};
    std::string defaultGrpName = WideToUtf8(Localization::TW("Redirect.DefaultGroup"));
    if (!ConfigStore::ImportProcessProxyGroupsJson(ss.str(), defaultGrpName, stats_.activeSocksPort, cfg.processProxy, res)) {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.ImportGroupFail"), true);
        return;
    }

    draft_.groups = cfg.processProxy.groups;
    draft_.rules = cfg.processProxy.rules;
    if (!res.lastGroupId.empty()) {
        selectedGroupId_ = res.lastGroupId;
    }
    host_.coordinator->UpdateConfig(cfg);
    SyncGroupsList(selectedGroupId_);
    SyncRulesList();
    if (host_.onShowToast) {
        host_.onShowToast(Localization::F2W("Redirect.ImportGroupDone",
            std::to_wstring(res.groupCount), std::to_wstring(res.ruleCount)), false);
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
    init.action = ProcessProxyRuleAction::Proxy;
    init.proxyTcp = true;
    init.proxyUdp = true;
    init.proxyDns = true;
    init.includeChildren = true;
    init.enabled = true;

    ProcessProxyRule out;
    if (!ShowProcessProxyRuleDialog(host_.hInst, host_.hwnd, init, draft_.groups, out, host_.coordinator)) return;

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
    init.action = ProcessProxyRuleAction::Proxy;
    init.proxyTcp = true;
    init.proxyUdp = true;
    init.proxyDns = true;
    init.includeChildren = true;
    init.enabled = true;

    ProcessProxyRule out;
    if (!ShowProcessProxyRuleDialog(host_.hInst, host_.hwnd, init, draft_.groups, out, host_.coordinator)) return;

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

void ProcessProxyView::EditRuleAt(int visibleRowIdx) {
    if (visibleRowIdx < 0 || visibleRowIdx >= static_cast<int>(visibleRuleIndices_.size())) {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Watch.SelectFirst"), true);
        return;
    }
    size_t realIdx = visibleRuleIndices_[static_cast<size_t>(visibleRowIdx)];
    if (realIdx >= draft_.rules.size()) return;

    ProcessProxyRule prevRule = draft_.rules[realIdx];
    ProcessProxyRule out;
    if (!ShowProcessProxyRuleDialog(host_.hInst, host_.hwnd, prevRule, draft_.groups, out, host_.coordinator)) return;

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
    lastConfigVersion_ = host_.coordinator->GetConfigVersion();
    SyncGroupsList(selectedGroupId_);
    SyncRulesList(out.id);
    InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
    InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
}

void ProcessProxyView::EditSelectedRule() {
    int idx = lvRules_ ? ListView_GetNextItem(lvRules_, -1, LVNI_SELECTED) : -1;
    EditRuleAt(idx);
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

void ProcessProxyView::DeleteRuleAt(int visibleRowIdx) {
    if (visibleRowIdx < 0 || visibleRowIdx >= static_cast<int>(visibleRuleIndices_.size())) {
        if (host_.onShowToast) host_.onShowToast(Localization::TW("Watch.SelectFirst"), true);
        return;
    }
    size_t realIdx = visibleRuleIndices_[static_cast<size_t>(visibleRowIdx)];
    if (realIdx >= draft_.rules.size()) return;

    const auto& cur = draft_.rules[realIdx];
    std::string delId = cur.id;
    std::string delGid = cur.groupId;
    std::wstring prompt = Localization::F1W("Redirect.DeleteConfirm", FormatRuleTargetDisplayW(cur));
    if (MessageBoxW(host_.hwnd, prompt.c_str(), Localization::TW("Common.Confirm").c_str(), MB_YESNO | MB_ICONQUESTION) != IDYES) {
        return;
    }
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
    lastConfigVersion_ = host_.coordinator->GetConfigVersion();
    SyncGroupsList(selectedGroupId_);
    SyncRulesList();
    InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
    InvalidateRect(host_.hwnd, &rcRulesCard_, FALSE);
}

void ProcessProxyView::DeleteSelectedRule() {
    int idx = lvRules_ ? ListView_GetNextItem(lvRules_, -1, LVNI_SELECTED) : -1;
    DeleteRuleAt(idx);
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
    if (!showingLive_ && lvRules_) {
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
    size_t realIdx = visibleRuleIndices_[static_cast<size_t>(visibleRowIdx)];
    if (realIdx >= draft_.rules.size()) return;
    std::string targetRuleId = draft_.rules[realIdx].id;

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
    std::vector<std::string> groupIdsSnapshot;
    groupIdsSnapshot.reserve(draft_.groups.size());
    for (const auto& g : draft_.groups) groupIdsSnapshot.push_back(g.id);

    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, screenPt.x, screenPt.y, 0, host_.hwnd, nullptr);
    DestroyMenu(menu);
    int resolvedIdx = FindVisibleRuleIndexById(targetRuleId);
    if (resolvedIdx < 0) return;
    if (cmd == 1) EditRuleAt(resolvedIdx);
    else if (cmd == 2) ToggleRuleAt(resolvedIdx);
    else if (cmd == 3) DeleteRuleAt(resolvedIdx);
    else if (cmd == 4) OpenRuleRootDirectory(resolvedIdx);
    else if (cmd >= 100 && cmd < 100 + static_cast<UINT>(groupIdsSnapshot.size())) {
        MoveRuleToGroup(resolvedIdx, groupIdsSnapshot[cmd - 100]);
    }
}

bool ProcessProxyView::HandleCommand(WORD id, WORD code, HWND /*ctl*/) {
    if (!visible_) return false;
    bool isOwnedEdit = (id == kIdEditSocksHost || id == kIdEditSocksPort ||
                        id == kIdEditSocksUser || id == kIdEditSocksPass ||
                        id == kIdEditDnsUpstream || id == kIdEditCustomCidrs);
    if (isOwnedEdit) {
        if (code == EN_SETFOCUS || code == EN_KILLFOCUS) {
            InvalidateRect(host_.hwnd, &rcConfigCard_, FALSE);
            return true;
        }
        if (code == EN_CHANGE && !suppressEditChange_) {
            return true;
        }
    }
    if (code != BN_CLICKED) return false;

    switch (id) {
        case kIdBtnApplyGw:      SaveGatewaySettings(); return true;
        case kIdBtnTestGw:       RunTestGatewayAsync(); return true;
        case kIdBtnElevate:      if (host_.onElevateRestart) host_.onElevateRestart(); return true;
        case kIdBtnDownloadDrv:  OpenDriverDownloadPage(); return true;
        case kIdBtnStartDrv:     StartDriverServiceAsync(); return true;
        case kIdBtnRefreshDrv:   RefreshDriverDetection(); return true;
        case kIdBtnNewGroup:     OpenNewGroupDialog(); return true;
        case kIdBtnImportGroup:  ImportGroupsFromFile(); return true;
        case kIdBtnExportGroup:  ShowExportGroupMenu(); return true;
        case kIdBtnAddApp:       OpenAddAppDialog(); return true;
        case kIdBtnAddDir:       OpenAddDirPicker(); return true;
        case kIdBtnEdit:         EditSelectedRule(); return true;
        case kIdBtnDelete:       DeleteSelectedRule(); return true;
        default: break;
    }
    return false;
}

bool ProcessProxyView::HandleDrawItem(const DRAWITEMSTRUCT* dis) {
    if (!visible_ || !dis) return false;
    const auto& pal = ThemeManager::Colors();
    auto& res = *host_.res;
    BannerKind bk = DetermineBannerKind();
    (void)bk;
    COLORREF bannerBg = pal.bgSurface;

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
        case kIdBtnEdit:
        case kIdBtnTestGw:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Secondary, VectorIconId::None, res.fontSmall, pal.bgSurface, res.dpi);
            return true;
        case kIdBtnDelete:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Danger, VectorIconId::None, res.fontSmall, pal.bgSurface, res.dpi);
            return true;
        case kIdBtnApplyGw:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Primary, VectorIconId::None, res.fontSmall, pal.bgSurface, res.dpi);
            return true;
        case kIdBtnElevate:
        case kIdBtnDownloadDrv:
        case kIdBtnStartDrv:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Primary, VectorIconId::None, res.fontSmall, bannerBg, res.dpi);
            return true;
        case kIdBtnRefreshDrv:
            DrawModernButtonGdiPlus(dis, ModernButtonKind::Secondary, VectorIconId::None, res.fontSmall, bannerBg, res.dpi);
            return true;
        default:
            break;
    }
    return false;
}

bool ProcessProxyView::HandleCtlColorEdit(HDC hdc, HWND ctl, HBRUSH& outBrush) {
    if (!visible_) return false;
    if (ctl != editHost_ && ctl != editPort_ &&
        ctl != editSocksUser_ && ctl != editSocksPass_ &&
        ctl != editDnsUpstream_ && ctl != editCustomCidrs_) {
        return false;
    }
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
                if (showingLive_ || nextId != selectedGroupId_) {
                    ShowGroupRulesView(nextId);
                }
            }
            outResult = 0;
            return true;
        }
        if (hdr->code == NM_CLICK) {
            auto* act = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
            if (act->iItem >= 0 && act->iItem < static_cast<int>(draft_.groups.size())) {
                if (act->iSubItem == 0) {
                    ToggleGroupAt(act->iItem);
                } else if (showingLive_) {
                    ShowGroupRulesView(draft_.groups[static_cast<size_t>(act->iItem)].id);
                }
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
            if (act && act->iItem >= 0 && act->iItem < static_cast<int>(draft_.groups.size())) {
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

    // 右侧 A 区：透明转发实时连接表消息
    if (hdr->hwndFrom == lvProxyLive_) {
        LiveConnectionsTable::NotifyContext ctx;
        ctx.lv = lvProxyLive_;
        ctx.rows = &filteredLiveRows_;
        ctx.nowEpochSec = liveNowEpochSec_;
        ctx.sort = &liveSort_;
        ctx.res = host_.res;
        ctx.iconService = host_.iconService;
        ctx.dispBuf = &dispBuf_;
        ctx.drillSourceIpWhenRemote = false;
        ctx.onSortChanged = [this]() {
            ApplyLiveFilterAndSort();
            SyncLiveListView();
        };
        ctx.onDrill = host_.onDrillIntoAnalytics;
        ctx.onContextMenu = host_.onShowRowContextMenu;
        return LiveConnectionsTable::HandleNotify(hdr, ctx, outResult);
    }

    // 右侧规则列表消息
    if (hdr->hwndFrom != lvRules_) return false;

    if (hdr->code == LVN_GETDISPINFOW) {
        auto* di = reinterpret_cast<NMLVDISPINFOW*>(const_cast<NMHDR*>(hdr));
        int row = di->item.iItem;
        if (row < 0 || row >= static_cast<int>(visibleRuleIndices_.size())) return true;
        const auto& r = draft_.rules[visibleRuleIndices_[static_cast<size_t>(row)]];
        auto tit = telemetry_.byRuleId.find(r.id);
        const ProcessProxyRuleTelemetry* tel = (tit != telemetry_.byRuleId.end()) ? &tit->second : nullptr;
        if (di->item.mask & LVIF_TEXT) {
            switch (di->item.iSubItem) {
                case 0: dispBuf_.clear(); break;
                case 1: dispBuf_ = FormatRuleTargetDisplayW(r); break;
                case 2: dispBuf_ = Localization::TW(r.action == ProcessProxyRuleAction::Direct ? "Redirect.Action.Direct" : "Redirect.Action.Proxy"); break;
                case 3: dispBuf_ = FormatRuleModeW(r.matchMode); break;
                case 4: dispBuf_ = FormatRuleScopeW(r); break;
                case 5: dispBuf_ = FormatRuleTelemetryCellW(tel); break;
                case 6: dispBuf_ = FormatRuleNoteOrDiagW(r, tel); break;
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
        if (act && act->iItem >= 0 && act->iItem < static_cast<int>(visibleRuleIndices_.size())) {
            if (act->iSubItem == 0) ToggleRuleAt(act->iItem);
            else EditRuleAt(act->iItem);
            outResult = 0;
            return true;
        }
    }

    if (hdr->code == NM_RCLICK) {
        auto* act = reinterpret_cast<const NMITEMACTIVATE*>(hdr);
        if (act && act->iItem >= 0 && act->iItem < static_cast<int>(visibleRuleIndices_.size())) {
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
            bool selected = !showingLive_ && (g.id == selectedGroupId_);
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
                    int swW = res.S(34);
                    int swH = res.S(18);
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
                auto git = telemetry_.byGroupId.find(g.id);
                bool hasAct = (git != telemetry_.byGroupId.end() && git->second.activeFlows > 0);
                bool hasErr = (git != telemetry_.byGroupId.end() && git->second.failCount > 0);
                bool grpUnhealthy = std::find(stats_.unhealthyGroupIds.begin(), stats_.unhealthyGroupIds.end(), g.id) != stats_.unhealthyGroupIds.end();
                if (hasAct) {
                    cntTxt = std::to_wstring(git->second.activeFlows) + L"↑ · " + cntTxt;
                }
                if (g.socksPort >= 1 && g.socksPort <= 65535) {
                    cntTxt = L":" + std::to_wstring(g.socksPort) + L" · " + cntTxt;
                }

                HGDIOBJ of = SelectObject(cd->nmcd.hdc, res.fontMonoSmall);
                SIZE csz{};
                DWriteGetTextExtent(cd->nmcd.hdc, cntTxt.c_str(), static_cast<int>(cntTxt.size()), &csz);
                int cntW = std::max<int>(res.S(28), csz.cx + res.S(8));

                RECT cntRc{ std::max<LONG>(cell.left, cell.right - res.S(10) - cntW), cell.top, cell.right - res.S(10), cell.bottom };
                COLORREF metaCol = (selected || g.socksPort > 0 || hasAct) ? (g.enabled ? acc.base : pal.textMuted) : pal.textMuted;
                if (grpUnhealthy || hasErr) metaCol = pal.dangerFg;
                SetTextColor(cd->nmcd.hdc, metaCol);
                DWriteDrawText(cd->nmcd.hdc, cntTxt.c_str(), -1, &cntRc, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

                SelectObject(cd->nmcd.hdc, selected ? res.fontMedium : res.fontRegular);
                SetTextColor(cd->nmcd.hdc, g.enabled ? (selected ? pal.textPrimary : pal.textBody) : pal.textMuted);
                RECT nameRc{ cell.left + res.S(4), cell.top, cntRc.left - res.S(6), cell.bottom };
                if (nameRc.right > nameRc.left) {
                    DWriteDrawText(cd->nmcd.hdc, FormatGroupNameW(g).c_str(), -1, &nameRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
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
    const auto& acc = ThemeManager::Accent();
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
            std::wstring emptyTxt = Localization::TW("Redirect.RulesEmptyGroupHint");
            RECT calcRc = tr;
            int textH = DWriteDrawText(cd->nmcd.hdc, emptyTxt.c_str(), -1, &calcRc, DT_CENTER | DT_WORDBREAK | DT_CALCRECT);
            int availH = tr.bottom - tr.top;
            if (textH > 0 && availH > textH) {
                tr.top += (availH - textH) / 2;
                tr.bottom = tr.top + textH;
            }
            DWriteDrawText(cd->nmcd.hdc, emptyTxt.c_str(), -1, &tr, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX);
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

        auto tit = telemetry_.byRuleId.find(r.id);
        const ProcessProxyRuleTelemetry* tel = (tit != telemetry_.byRuleId.end()) ? &tit->second : nullptr;

        RECT cell{};
        VirtualListView::GetSubItemRectFixed(lvRules_, row, sub, cell);

        if (sub == 0) {
            VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cell, rowBg);
            {
                Gdiplus::Graphics g(cd->nmcd.hdc);
                g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
                int swW = res.S(34);
                int swH = res.S(18);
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
                    COLORREF folderCol = effectiveOn
                        ? (r.action == ProcessProxyRuleAction::Direct ? pal.successFg : pal.seriesProxy)
                        : pal.textMuted;
                    DrawVectorIcon(g, VectorIconId::Folder,
                        static_cast<float>(cell.left + res.S(8)),
                        static_cast<float>(cell.top) + (static_cast<float>(cell.bottom - cell.top) - icSz) * 0.5f,
                        icSz, folderCol, 1.5f);
                }
                SetBkMode(cd->nmcd.hdc, TRANSPARENT);
                HGDIOBJ of = SelectObject(cd->nmcd.hdc, res.fontRegular);
                SetTextColor(cd->nmcd.hdc, effectiveOn ? pal.textPrimary : pal.textMuted);
                RECT tr{ cell.left + res.S(29), cell.top, cell.right - res.S(8), cell.bottom };
                if (tr.right > tr.left) {
                    DWriteDrawText(cd->nmcd.hdc, Utf8ToWide(r.target).c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS | DT_NOPREFIX);
                }
                SelectObject(cd->nmcd.hdc, of);
            } else {
                std::string iconKey = ExtractIconLookupKey(r);
                HICON hIcon = host_.iconService ? host_.iconService->LookupOrQueue(iconKey) : nullptr;
                if (effectiveOn) {
                    DrawProcessCellWithIconAA(cd->nmcd.hdc, cell, hIcon, FormatRuleTargetDisplayW(r), res.fontRegular, res.dpi, false, false, false);
                } else {
                    int icPx = res.S(16);
                    int icX = cell.left + res.S(8);
                    int icY = cell.top + ((cell.bottom - cell.top) - icPx) / 2;
                    if (hIcon) {
                        DrawIconEx(cd->nmcd.hdc, icX, icY, hIcon, icPx, icPx, 0, nullptr, DI_NORMAL);
                    } else {
                        Gdiplus::Graphics g(cd->nmcd.hdc);
                        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
                        DrawVectorIcon(g, VectorIconId::AppDefault, static_cast<float>(icX), static_cast<float>(icY), static_cast<float>(icPx), pal.textMuted, 1.4f);
                    }
                    SetBkMode(cd->nmcd.hdc, TRANSPARENT);
                    HGDIOBJ of = SelectObject(cd->nmcd.hdc, res.fontRegular);
                    SetTextColor(cd->nmcd.hdc, pal.textMuted);
                    RECT tr{ icX + icPx + res.S(6), cell.top, cell.right - res.S(8), cell.bottom };
                    if (tr.right > tr.left) {
                        DWriteDrawText(cd->nmcd.hdc, FormatRuleTargetDisplayW(r).c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                    }
                    SelectObject(cd->nmcd.hdc, of);
                }
            }
            VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cell);
            return CDRF_SKIPDEFAULT;
        }

        // 动作语义纯文字列（代理 / 直连排除）
        if (sub == 2) {
            VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cell, rowBg);
            bool isDirect = (r.action == ProcessProxyRuleAction::Direct);
            std::wstring lbl = Localization::TW(isDirect ? "Redirect.Action.Direct" : "Redirect.Action.Proxy");
            COLORREF txtFg = !effectiveOn ? pal.textMuted : (isDirect ? pal.successFg : acc.base);
            RECT trc{ cell.left + res.S(6), cell.top, cell.right - res.S(6), cell.bottom };
            SetBkMode(cd->nmcd.hdc, TRANSPARENT);
            HGDIOBJ of = SelectObject(cd->nmcd.hdc, res.fontBadge);
            SetTextColor(cd->nmcd.hdc, txtFg);
            DWriteDrawText(cd->nmcd.hdc, lbl.c_str(), -1, &trc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            SelectObject(cd->nmcd.hdc, of);
            VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cell);
            return CDRF_SKIPDEFAULT;
        }

        if (sub == 5 && tel && tel->failCount > 0) {
            VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cell, rowBg);
            std::wstring prefixTxt;
            if (tel->activeFlows > 0) {
                prefixTxt = Localization::F2W("Redirect.TelemetryHitsActive",
                    std::to_wstring(tel->hitCount), std::to_wstring(tel->activeFlows)) + L" · ";
            } else if (tel->hitCount > 0) {
                prefixTxt = Localization::F1W("Redirect.TelemetryHitsOnly", std::to_wstring(tel->hitCount)) + L" · ";
            }
            std::wstring failTxt = Localization::F1W("Redirect.TelemetryFailTag", std::to_wstring(tel->failCount));

            RECT trc{ cell.left + res.S(6), cell.top, cell.right - res.S(6), cell.bottom };
            SetBkMode(cd->nmcd.hdc, TRANSPARENT);
            HGDIOBJ of = SelectObject(cd->nmcd.hdc, res.fontRegular);
            int prefW = 0;
            if (!prefixTxt.empty()) {
                RECT pCalc{ 0, 0, 0, 0 };
                DWriteDrawText(cd->nmcd.hdc, prefixTxt.c_str(), -1, &pCalc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
                prefW = static_cast<int>(pCalc.right - pCalc.left);
                COLORREF prefFg = !effectiveOn ? pal.textMuted : (tel->activeFlows > 0 ? acc.base : pal.textBody);
                SetTextColor(cd->nmcd.hdc, prefFg);
                if (trc.left + prefW >= trc.right) {
                    DWriteDrawText(cd->nmcd.hdc, prefixTxt.c_str(), -1, &trc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                    SelectObject(cd->nmcd.hdc, of);
                    VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cell);
                    return CDRF_SKIPDEFAULT;
                }
                RECT pRc{ trc.left, trc.top, trc.left + prefW, trc.bottom };
                DWriteDrawText(cd->nmcd.hdc, prefixTxt.c_str(), -1, &pRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            }
            SetTextColor(cd->nmcd.hdc, pal.dangerFg);
            RECT fRc{ trc.left + prefW, trc.top, trc.right, trc.bottom };
            DWriteDrawText(cd->nmcd.hdc, failTxt.c_str(), -1, &fRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            SelectObject(cd->nmcd.hdc, of);
            VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cell);
            return CDRF_SKIPDEFAULT;
        }

        std::wstring txt;
        switch (sub) {
            case 1: txt = FormatRuleTargetDisplayW(r); break;
            case 2: txt = Localization::TW(r.action == ProcessProxyRuleAction::Direct ? "Redirect.Action.Direct" : "Redirect.Action.Proxy"); break;
            case 3: txt = FormatRuleModeW(r.matchMode); break;
            case 4: txt = FormatRuleScopeW(r); break;
            case 5: txt = FormatRuleTelemetryCellW(tel); break;
            case 6: txt = FormatRuleNoteOrDiagW(r, tel); break;
            default: break;
        }
        COLORREF fg = effectiveOn ? pal.textBody : pal.textMuted;
        if (sub == 5 && tel) {
            if (tel->activeFlows > 0 && effectiveOn) fg = acc.base;
            else if (tel->hitCount == 0) fg = pal.textMuted;
        } else if (sub == 6 && tel && !tel->lastError.empty()) {
            fg = pal.dangerFg;
        }
        DirectRender::DrawListSubItemDWrite(cd->nmcd.hdc, cell, txt,
            (sub == 5) ? res.fontMonoSmall : res.fontRegular,
            rowBg, fg, DT_LEFT, res.dpi, true, 8, 8);
        return CDRF_SKIPDEFAULT;
    }
    return CDRF_DODEFAULT;
}

bool ProcessProxyView::HandleMouseMove(POINT pt) {
    if (!visible_) return false;
    int nt = -1;
    if (PtIn(rcMasterToggle_, pt)) nt = 0;
    else if (PtIn(rcLanHit_, pt)) nt = 1;
    else if (PtIn(rcSniffHit_, pt)) nt = 2;

    int ng = -1;
    for (int i = 0; i < 2; ++i) {
        if (PtIn(rcGwModeBtns_[i], pt)) { ng = i; break; }
    }

    int nf = -1;
    for (int i = 0; i < 2; ++i) {
        if (PtIn(rcFailPolicyBtns_[i], pt)) { nf = i; break; }
    }

    bool na = PtIn(rcAdvancedBtn_, pt);
    bool ne = advancedExpanded_ && PtIn(rcSocksPassEye_, pt);
    bool nk = PtIn(rcKpiCard_, pt);

    bool statusDirty = (nt != hoveredToggle_);
    bool configDirty = (nt != hoveredToggle_ || ng != hoveredGwMode_ || nf != hoveredFailPolicy_ || na != hoveredAdvanced_ || ne != hoveredPassEye_);
    bool kpiDirty = (nk != hoveredKpiCard_);

    hoveredToggle_ = nt;
    hoveredGwMode_ = ng;
    hoveredFailPolicy_ = nf;
    hoveredAdvanced_ = na;
    hoveredPassEye_ = ne;
    hoveredKpiCard_ = nk;

    bool liveHdrDirty = false;
    if (showingLive_) {
        int nlf = -1;
        for (int i = 0; i < 3; ++i) {
            if (PtIn(rcLiveFilterBtns_[i], pt)) { nlf = i; break; }
        }
        bool nlp = PtIn(rcLivePauseBtn_, pt);
        if (nlf != hoveredLiveFilter_ || nlp != hoveredLivePause_) {
            hoveredLiveFilter_ = nlf;
            hoveredLivePause_ = nlp;
            liveHdrDirty = true;
        }
    }

    if (statusDirty) InvalidateRect(host_.hwnd, &rcStatusCard_, FALSE);
    if (configDirty) InvalidateRect(host_.hwnd, &rcConfigCard_, FALSE);
    if (kpiDirty) InvalidateRect(host_.hwnd, &rcKpiCard_, FALSE);
    if (liveHdrDirty) {
        RECT hdrRc{ rcRulesCard_.left, rcRulesCard_.top, rcRulesCard_.right, rcRulesCard_.top + host_.res->S(48) };
        InvalidateRect(host_.hwnd, &hdrRc, FALSE);
    }
    return nt != -1 || ng != -1 || nf != -1 || na || ne || nk || liveHdrDirty;
}

void ProcessProxyView::HandleMouseLeave() {
    bool statusDirty = (hoveredToggle_ != -1);
    bool configDirty = (hoveredToggle_ != -1 || hoveredGwMode_ != -1 || hoveredFailPolicy_ != -1 || hoveredAdvanced_ || hoveredPassEye_);
    bool kpiDirty = hoveredKpiCard_;
    bool liveHdrDirty = (hoveredLiveFilter_ != -1 || hoveredLivePause_);
    hoveredToggle_ = -1;
    hoveredGwMode_ = -1;
    hoveredFailPolicy_ = -1;
    hoveredAdvanced_ = false;
    hoveredPassEye_ = false;
    hoveredKpiCard_ = false;
    hoveredLiveFilter_ = -1;
    hoveredLivePause_ = false;
    if (visible_) {
        if (statusDirty) InvalidateRect(host_.hwnd, &rcStatusCard_, FALSE);
        if (configDirty) InvalidateRect(host_.hwnd, &rcConfigCard_, FALSE);
        if (kpiDirty) InvalidateRect(host_.hwnd, &rcKpiCard_, FALSE);
        if (liveHdrDirty) {
            RECT hdrRc{ rcRulesCard_.left, rcRulesCard_.top, rcRulesCard_.right, rcRulesCard_.top + host_.res->S(48) };
            InvalidateRect(host_.hwnd, &hdrRc, FALSE);
        }
    }
}

bool ProcessProxyView::HandleLButtonDown(POINT pt) {
    if (!visible_) return false;
    if (tooltip_) SendMessageW(tooltip_, TTM_POP, 0, 0);
    if (PtIn(rcMasterToggle_, pt)) {
        ToggleMasterEnabled();
        return true;
    }
    if (PtIn(rcKpiCard_, pt)) {
        ShowLiveConnectionsView();
        return true;
    }
    if (showingLive_) {
        for (int i = 0; i < 3; ++i) {
            if (PtIn(rcLiveFilterBtns_[i], pt)) {
                if (liveFilter_ != i) {
                    liveFilter_ = i;
                    ApplyLiveFilterAndSort();
                    SyncLiveListView();
                    RECT hdrRc{ rcRulesCard_.left, rcRulesCard_.top, rcRulesCard_.right, rcRulesCard_.top + host_.res->S(48) };
                    InvalidateRect(host_.hwnd, &hdrRc, FALSE);
                }
                return true;
            }
        }
        if (PtIn(rcLivePauseBtn_, pt)) {
            livePaused_ = !livePaused_;
            if (!livePaused_) RefreshProxyLiveConnections(true);
            RECT hdrRc{ rcRulesCard_.left, rcRulesCard_.top, rcRulesCard_.right, rcRulesCard_.top + host_.res->S(48) };
            InvalidateRect(host_.hwnd, &hdrRc, FALSE);
            return true;
        }
    }
    if (PtIn(rcLanHit_, pt)) {
        bool prev = draft_.bypassLan;
        draft_.bypassLan = !draft_.bypassLan;
        StartToggleAnim("lan", prev, draft_.bypassLan);
        AppConfig cfg = host_.coordinator->GetConfig();
        cfg.processProxy.bypassLan = draft_.bypassLan;
        host_.coordinator->UpdateConfig(cfg);
        stats_ = host_.coordinator->GetProcessProxyStats();
        InvalidateRect(host_.hwnd, &rcConfigCard_, FALSE);
        if (host_.onShowToast) {
            host_.onShowToast(Localization::TW(draft_.bypassLan ? "Redirect.BypassLanOnToast" : "Redirect.BypassLanOffToast"), false);
        }
        return true;
    }
    if (PtIn(rcSniffHit_, pt)) {
        bool prev = draft_.enableLocalSniff;
        draft_.enableLocalSniff = !draft_.enableLocalSniff;
        StartToggleAnim("sniff", prev, draft_.enableLocalSniff);
        AppConfig cfg = host_.coordinator->GetConfig();
        cfg.processProxy.enableLocalSniff = draft_.enableLocalSniff;
        host_.coordinator->UpdateConfig(cfg);
        stats_ = host_.coordinator->GetProcessProxyStats();
        Layout(bounds_);
        InvalidateRect(host_.hwnd, &bounds_, FALSE);
        if (host_.onShowToast) {
            host_.onShowToast(Localization::TW(draft_.enableLocalSniff ? "Redirect.LocalSniffOnToast" : "Redirect.LocalSniffOffToast"), false);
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
                InvalidateRect(host_.hwnd, &rcConfigCard_, FALSE);
                InvalidateRect(host_.hwnd, &rcKpiCard_, FALSE);
            }
            return true;
        }
    }
    for (int i = 0; i < 2; ++i) {
        if (PtIn(rcFailPolicyBtns_[i], pt)) {
            ProcessProxyFailPolicy nextPol = (i == 0) ? ProcessProxyFailPolicy::FailClosed : ProcessProxyFailPolicy::FailOpen;
            if (draft_.failPolicy != nextPol) {
                draft_.failPolicy = nextPol;
                AppConfig cfg = host_.coordinator->GetConfig();
                cfg.processProxy.failPolicy = nextPol;
                host_.coordinator->UpdateConfig(cfg);
                stats_ = host_.coordinator->GetProcessProxyStats();
                Layout(bounds_);
                InvalidateRect(host_.hwnd, &bounds_, FALSE);
                if (host_.onShowToast) {
                    host_.onShowToast(Localization::TW(
                        nextPol == ProcessProxyFailPolicy::FailClosed ? "Redirect.FailPolicyClosedToast" : "Redirect.FailPolicyOpenToast"), false);
                }
            }
            return true;
        }
    }
    if (PtIn(rcAdvancedBtn_, pt)) {
        advancedExpanded_ = !advancedExpanded_;
        Layout(bounds_);
        InvalidateRect(host_.hwnd, &bounds_, FALSE);
        return true;
    }
    if (advancedExpanded_ && PtIn(rcSocksPassEye_, pt)) {
        socksPassVisible_ = !socksPassVisible_;
        if (editSocksPass_) {
            SendMessageW(editSocksPass_, EM_SETPASSWORDCHAR, socksPassVisible_ ? 0 : L'●', 0);
            InvalidateRect(editSocksPass_, nullptr, TRUE);
        }
        InvalidateRect(host_.hwnd, &rcSocksPassBox_, FALSE);
        return true;
    }
    auto focusIfInside = [&](const RECT& box, HWND edit) -> bool {
        if (edit && IsWindowVisible(edit) && IsWindowEnabled(edit) && PtIn(box, pt)) {
            SetFocus(edit);
            return true;
        }
        return false;
    };
    if (focusIfInside(rcHostBox_, editHost_) || focusIfInside(rcPortBox_, editPort_)) return true;
    if (advancedExpanded_ && (
            focusIfInside(rcSocksUserBox_, editSocksUser_) ||
            focusIfInside(rcSocksPassBox_, editSocksPass_) ||
            focusIfInside(rcDnsUpstreamBox_, editDnsUpstream_) ||
            focusIfInside(rcCustomCidrsBox_, editCustomCidrs_))) {
        return true;
    }
    return false;
}

bool ProcessProxyView::HandleSetCursor(POINT clientPt) {
    if (!visible_) return false;
    if (PtIn(rcMasterToggle_, clientPt) || PtIn(rcKpiCard_, clientPt) || PtIn(rcLanHit_, clientPt) || PtIn(rcSniffHit_, clientPt) ||
        PtIn(rcGwModeBtns_[0], clientPt) || PtIn(rcGwModeBtns_[1], clientPt) ||
        PtIn(rcFailPolicyBtns_[0], clientPt) || PtIn(rcFailPolicyBtns_[1], clientPt) ||
        PtIn(rcAdvancedBtn_, clientPt) || (advancedExpanded_ && PtIn(rcSocksPassEye_, clientPt))) {
        SetCursor(LoadCursorW(nullptr, IDC_HAND));
        return true;
    }
    if (showingLive_) {
        for (int i = 0; i < 3; ++i) {
            if (PtIn(rcLiveFilterBtns_[i], clientPt)) { SetCursor(LoadCursorW(nullptr, IDC_HAND)); return true; }
        }
        if (PtIn(rcLivePauseBtn_, clientPt)) {
            SetCursor(LoadCursorW(nullptr, IDC_HAND));
            return true;
        }
    }
    return false;
}

} // namespace tl
