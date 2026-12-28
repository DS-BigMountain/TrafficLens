#include "ProcessProxyView.h"
#include "../../common/Json.h"
#include "../../services/AutostartService.h"
#include "../../services/Localization.h"
#include "../../services/ProcessPathService.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include "../dialogs/AppDialogs.h"
#include "../widgets/HoverTooltip.h"
#include <commdlg.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <uxtheme.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <set>
#include <sstream>

namespace tl {

namespace {

bool PtIn(const RECT& r, POINT p) {
    return PtInRect(&r, p) != FALSE;
}

std::vector<std::wstring> WrapTextLines(HDC hdc, const std::wstring& text, int maxW, int maxLines, bool& outTruncated) {
    outTruncated = false;
    std::vector<std::wstring> lines;
    if (text.empty() || maxW <= 0 || maxLines <= 0) return lines;
    SIZE fullSz{};
    if (GetTextExtentPoint32W(hdc, text.c_str(), static_cast<int>(text.size()), &fullSz) && fullSz.cx <= maxW) {
        lines.push_back(text);
        return lines;
    }
    size_t pos = 0;
    const size_t len = text.size();
    for (int lineIdx = 0; lineIdx < maxLines && pos < len; ++lineIdx) {
        while (pos < len && text[pos] == L' ') ++pos;
        if (pos >= len) break;
        if (lineIdx == maxLines - 1) {
            std::wstring rem = text.substr(pos);
            SIZE remSz{};
            if (GetTextExtentPoint32W(hdc, rem.c_str(), static_cast<int>(rem.size()), &remSz) && remSz.cx > maxW) {
                outTruncated = true;
            }
            lines.push_back(std::move(rem));
            break;
        }
        int fit = 0;
        SIZE sz{};
        int remLen = static_cast<int>(len - pos);
        if (!GetTextExtentExPointW(hdc, text.c_str() + pos, remLen, maxW, &fit, nullptr, &sz) || fit <= 0) {
            fit = 1;
        }
        if (pos + static_cast<size_t>(fit) >= len) {
            lines.push_back(text.substr(pos));
            pos = len;
            break;
        }
        size_t cut = pos + static_cast<size_t>(fit);
        size_t minNice = pos + static_cast<size_t>(fit / 2);
        for (size_t k = cut; k > minNice; --k) {
            wchar_t ch = text[k - 1];
            if (ch == L'\\' || ch == L'/' || ch == L' ' || ch == L'|' || ch == L'·' || ch == L',' || ch == L';') {
                cut = k;
                break;
            }
        }
        std::wstring seg = text.substr(pos, cut - pos);
        while (!seg.empty() && seg.back() == L' ') seg.pop_back();
        lines.push_back(std::move(seg));
        pos = cut;
    }
    return lines;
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

std::wstring BuildGroupClashListenerYamlW(const std::string& groupName, int port, const std::string& clashProxyGroup) {
    std::string listenerName = "TrafficLens-" + SanitizeClashListenerSlugLocal(groupName);
    int usePort = (port >= 1 && port <= 65535) ? port : 7895;
    std::string targetGrp = TrimAscii(clashProxyGroup);
    std::string yaml =
        "listeners:\r\n"
        "  - name: " + listenerName + "\r\n"
        "    type: socks\r\n"
        "    port: " + std::to_string(usePort) + "\r\n"
        "    listen: 127.0.0.1\r\n"
        "    udp: true\r\n";
    if (!targetGrp.empty()) {
        yaml += "    proxy: " + targetGrp + "\r\n";
    }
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

ProcessProxyView::ProcessProxyView(ViewHost& host) : host_(host) {
    SetAppDialogsCoordinator(host_.coordinator);
}

ProcessProxyView::~ProcessProxyView() {
    SetAppDialogsCoordinator(nullptr);
    StopAnimTimer();
    SaveColumnWidths();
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

    RECT rcLanFull{ rcTglBypassLan_.left, rcFailPolicyBtns_[0].top, lanLblRight_, rcFailPolicyBtns_[0].bottom };
    RECT rcSniffFull{ rcTglLocalSniff_.left, rcFailPolicyBtns_[0].top, sniffLblRight_, rcFailPolicyBtns_[0].bottom };

    upsertRectTool(kTipAutoGw,    rcGwModeBtns_[0],     "Redirect.Tip.AutoGateway");
    upsertRectTool(kTipBypassLan, rcLanFull,            "Redirect.Tip.BypassLan");
    upsertRectTool(kTipLocalSnif, rcSniffFull,          "Redirect.Tip.LocalSniff");
    upsertRectTool(kTipFailClose, rcFailPolicyBtns_[0], "Redirect.Tip.FailClosed");
    upsertRectTool(kTipFailOpen,  rcFailPolicyBtns_[1], "Redirect.Tip.FailOpen");
    upsertRectTool(kTipIpv6Meta,  (stats_.relayFailCount == 0 && rcRow2Meta_.right - rcRow2Meta_.left > host_.res->S(84)) ? rcRow2Meta_ : RECT{}, "Redirect.Tip.Ipv6Relay");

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
    bool needEngine = false;
    bool needGroups = false;
    bool needRules = false;

    for (auto it = toggleAnims_.begin(); it != toggleAnims_.end();) {
        if (it->first == "master" || it->first == "lan" || it->first == "sniff") needEngine = true;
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
    CopyViewTextToClipboard(host_.hwnd, BuildGroupClashListenerYamlW(nameUtf8, port, {}));
    if (host_.onShowToast) {
        host_.onShowToast(Localization::F2W("Redirect.ClashYamlCopiedToast",
            FormatGroupNameW(g), std::to_wstring(port)), false);
    }
}

void ProcessProxyView::SaveColumnWidths() const {
    if (lvRules_ && host_.onSaveColumnWidths) {
        host_.onSaveColumnWidths("process_proxy_rules_v2", lvRules_);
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
    hasSavedRuleColWidths_ = (host_.coordinator->GetConfig().columnWidths.count("process_proxy_rules_v2") > 0);
    if (host_.onApplySavedColumnWidths) host_.onApplySavedColumnWidths("process_proxy_rules_v2", lvRules_);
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

    InitTooltip();
    LoadFromConfig();
}

void ProcessProxyView::SetVisible(bool visible) {
    visible_ = visible;
    if (!visible) StopAnimTimer();
    if (visible) {
        LoadFromConfig();
        RefreshLive();
        FetchClashGroupsAsync(false);
    }
    int sw = visible ? SW_SHOW : SW_HIDE;
    for (HWND h : { lvGroups_, lvRules_, editHost_, editPort_, btnApplyGw_, btnTestGw_, btnNewGroup_, btnImportGroup_, btnExportGroup_, btnAddApp_, btnAddDir_, btnEdit_, btnDelete_ }) {
        if (h) ShowWindow(h, sw);
    }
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
    if (visible_) {
        Layout(bounds_);
        InvalidateRect(host_.hwnd, &bounds_, FALSE);
    } else {
        SyncTooltips();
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
    BannerKind prevBanner = DetermineBannerKind();
    bool prevDriver = stats_.driverPresent;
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
    } else if (telChanged && visible_) {
        if (lvGroups_) InvalidateRect(lvGroups_, nullptr, FALSE);
        if (lvRules_) InvalidateRect(lvRules_, nullptr, FALSE);
    }

    if (visible_ && host_.hwnd && IsWindow(host_.hwnd)) {
        bool listenersChanged = (prevCoreConn != clashCoreInfo_.apiConnected || prevListenerCnt != clashCoreInfo_.listeners.size());
        if (prevBanner != nextBanner || prevDriver != stats_.driverPresent) {
            Layout(bounds_);
            InvalidateRect(host_.hwnd, &bounds_, FALSE);
        } else if (listChanged || telChanged) {
            InvalidateRect(host_.hwnd, &bounds_, FALSE);
        } else {
            InvalidateRect(host_.hwnd, &rcEngineCard_, FALSE);
            if (listenersChanged) InvalidateRect(host_.hwnd, &rcGroupsCard_, FALSE);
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
    int availW = std::max(res.S(320), W - pad * 2);

    BannerKind bk = DetermineBannerKind();
    bool hasBanner = (bk != BannerKind::None);
    int bannerH = hasBanner ? (res.S(40) + res.S(8)) : 0;
    int advH = advancedExpanded_ ? (res.S(96) + res.S(8)) : 0;
    int engineH = res.S(236) + bannerH + advH;
    int maxEngineH = std::max(res.S(210), H - res.S(156));
    engineH = std::min(engineH, maxEngineH);
    rcEngineCard_ = { rc.left, rc.top, rc.right, rc.top + engineH };

    // 底部主从双栏卡片：左栏「策略分组」 + 右栏「当前策略下的进程与目录」
    int bottomTop = rcEngineCard_.bottom + gap;
    int leftW = std::clamp(W * 28 / 100, res.S(292), res.S(366));
    rcGroupsCard_ = { rc.left, bottomTop, rc.left + leftW, rc.bottom };
    rcRulesCard_  = { rcGroupsCard_.right + gap, bottomTop, rc.right, rc.bottom };

    // 引擎总开关（右上角）
    int tglW = res.S(44), tglH = res.S(24);
    rcMasterToggle_ = { rcEngineCard_.right - pad - tglW, rcEngineCard_.top + res.S(14), rcEngineCard_.right - pad, rcEngineCard_.top + res.S(14) + tglH };

    rcBtnElevate_ = {};
    rcBtnDownloadDrv_ = {};
    rcBtnStartDrv_ = {};
    rcBtnRefreshDrv_ = {};

    int cy = rcEngineCard_.top + res.S(46);
    if (hasBanner) {
        rcBanner_ = { rcEngineCard_.left + pad, cy, rcEngineCard_.right - pad, cy + res.S(40) };
        int bh = res.S(30);
        int by = rcBanner_.top + (res.S(40) - bh) / 2;
        if (btnElevate_) {
            int bw = res.S(142);
            int bx = rcBanner_.right - res.S(8) - bw;
            if (bk == BannerKind::NoAdmin) rcBtnElevate_ = { bx, by, bx + bw, by + bh };
            VirtualListView::SetChildRect(btnElevate_, bx, by, bw, bh);
            ShowWindow(btnElevate_, (visible_ && bk == BannerKind::NoAdmin) ? SW_SHOW : SW_HIDE);
        }
        int refW = res.S(96);
        int dlW = res.S(116);
        int startW = res.S(124);
        int refX = rcBanner_.right - res.S(8) - refW;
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
        cy = rcBanner_.bottom + res.S(8);
    } else {
        rcBanner_ = {};
        if (btnElevate_) ShowWindow(btnElevate_, SW_HIDE);
        if (btnDownloadDrv_) ShowWindow(btnDownloadDrv_, SW_HIDE);
        if (btnStartDrv_) ShowWindow(btnStartDrv_, SW_HIDE);
        if (btnRefreshDrv_) ShowWindow(btnRefreshDrv_, SW_HIDE);
    }

    // 网关主配置行：[自动探测 Clash | 手动指定] [Host] [Port] ...... [高级选项 ▾] [检测网关] [应用网关]
    HDC hdc = GetDC(host_.hwnd);
    HGDIOBJ oldF = hdc ? SelectObject(hdc, res.fontSmall) : nullptr;
    auto measureWith = [&](HFONT f, const std::wstring& txt, int minW) {
        SIZE sz{ minW, res.S(16) };
        if (hdc) {
            SelectObject(hdc, f ? f : res.fontSmall);
            GetTextExtentPoint32W(hdc, txt.c_str(), static_cast<int>(txt.size()), &sz);
        }
        return std::max<int>(minW, static_cast<int>(sz.cx));
    };
    auto measureW = [&](const std::wstring& txt, int minW) {
        return measureWith(res.fontSmall, txt, minW);
    };
    auto measureBoldW = [&](const std::wstring& txt, int minW) {
        return measureWith(res.fontSmallBold ? res.fontSmallBold : res.fontSmall, txt, minW);
    };

    bool compact = (availW < res.S(840));
    int rowH = res.S(36);
    int modeW0 = measureBoldW(Localization::TW("Redirect.ModeAuto"), res.S(92)) + res.S(compact ? 14 : 24);
    int modeW1 = measureBoldW(Localization::TW("Redirect.ModeManual"), res.S(68)) + res.S(compact ? 14 : 24);
    int applyW = std::max<int>(res.S(compact ? 76 : 90), measureW(Localization::TW("Redirect.ApplyGateway"), res.S(56)) + res.S(compact ? 14 : 22));
    int testW  = std::max<int>(res.S(compact ? 78 : 90), measureW(Localization::TW("Redirect.TestGateway"), res.S(56)) + res.S(compact ? 14 : 22));
    int advW   = std::max<int>(res.S(compact ? 78 : 92), measureBoldW(Localization::TW("Redirect.AdvancedToggle") + L" \x25BE", res.S(58)) + res.S(compact ? 14 : 24));

    int minInputsTotal = res.S(136);
    int fixedRow1W = modeW0 + res.S(6) + modeW1 + res.S(8) + advW + res.S(6) + testW + res.S(6) + applyW + res.S(8);
    if (fixedRow1W + minInputsTotal > availW) {
        int excess = fixedRow1W + minInputsTotal - availW;
        int sumBtns = std::max(1, modeW0 + modeW1 + advW + testW + applyW);
        auto shrink = [&](int& w, int floorW) {
            int cut = std::min(std::max(0, w - floorW), MulDiv(excess, w, sumBtns));
            w -= cut;
        };
        shrink(modeW0, res.S(82));
        shrink(modeW1, res.S(64));
        shrink(advW, res.S(68));
        shrink(testW, res.S(68));
        shrink(applyW, res.S(68));
    }

    int x = rcEngineCard_.left + pad;
    rcGwModeBtns_[0] = { x, cy, x + modeW0, cy + rowH };
    x += modeW0 + res.S(6);
    rcGwModeBtns_[1] = { x, cy, x + modeW1, cy + rowH };
    x += modeW1 + res.S(8);

    int rx = rcEngineCard_.right - pad;
    rx -= applyW;
    if (btnApplyGw_) VirtualListView::SetChildRect(btnApplyGw_, rx, cy, applyW, rowH);
    rx -= res.S(6) + testW;
    if (btnTestGw_) VirtualListView::SetChildRect(btnTestGw_, rx, cy, testW, rowH);
    rx -= res.S(6) + advW;
    rcAdvancedBtn_ = { rx, cy, rx + advW, cy + rowH };

    int rawAvail = std::max(res.S(80), static_cast<int>(rcAdvancedBtn_.left) - res.S(8) - x);
    int boxGap = res.S(6);
    int maxInputs = std::max(res.S(48), rawAvail - boxGap);
    int portW = std::min<int>(res.S(72), std::max<int>(res.S(44), maxInputs * 35 / 100));
    int hostW = std::min<int>(res.S(154), std::max<int>(res.S(44), maxInputs - portW));
    if (hostW + boxGap + portW > rawAvail) {
        portW = std::max<int>(res.S(36), rawAvail - boxGap - hostW);
        if (hostW + boxGap + portW > rawAvail) {
            hostW = std::max<int>(res.S(36), rawAvail - boxGap - portW);
        }
    }
    rcHostBox_ = { x, cy, x + hostW, cy + rowH };
    rcPortBox_ = { rcHostBox_.right + boxGap, cy, rcHostBox_.right + boxGap + portW, cy + rowH };

    int topEditH = res.S(24);
    int topEditOff = (rowH - topEditH) / 2;
    if (editHost_) {
        VirtualListView::SetChildRect(editHost_, rcHostBox_.left + res.S(8), rcHostBox_.top + topEditOff, std::max(16, hostW - res.S(16)), topEditH);
    }
    if (editPort_) {
        VirtualListView::SetChildRect(editPort_, rcPortBox_.left + res.S(8), rcPortBox_.top + topEditOff, std::max(16, portW - res.S(16)), topEditH);
    }
    cy += rowH + res.S(8);

    // 保护与策略行：[局域网直通 toggle] [本地 SNI / Host 嗅探 toggle] [Fail-Closed | Fail-Open] [诊断摘要]
    int row2H = res.S(34);
    int smTglW = res.S(38), smTglH = res.S(20);
    int r2x = rcEngineCard_.left + pad;

    rcTglBypassLan_ = { r2x, cy + (row2H - smTglH) / 2, r2x + smTglW, cy + (row2H + smTglH) / 2 };
    int lanTxtW = measureW(Localization::TW("Redirect.BypassLan"), res.S(96));
    lanLblRight_ = rcTglBypassLan_.right + res.S(8) + lanTxtW;
    r2x = lanLblRight_ + res.S(16);

    rcTglLocalSniff_ = { r2x, cy + (row2H - smTglH) / 2, r2x + smTglW, cy + (row2H + smTglH) / 2 };
    int sniffTxtW = measureW(Localization::TW("Redirect.LocalSniff"), res.S(112));
    sniffLblRight_ = rcTglLocalSniff_.right + res.S(8) + sniffTxtW;
    r2x = sniffLblRight_ + res.S(16);

    // 按实际绘制所用的粗体字形精确度量按钮文本宽度并预留充足左右内边距，彻底消除省略号截断
    int fpW0 = measureBoldW(Localization::TW("Redirect.FailPolicy.Closed"), res.S(120)) + res.S(28);
    int fpW1 = measureBoldW(Localization::TW("Redirect.FailPolicy.Open"), res.S(110)) + res.S(28);
    int fpGap = res.S(6);
    int fpMaxRight = rcEngineCard_.right - pad;
    if (r2x + fpW0 + fpGap + fpW1 > fpMaxRight) {
        int fpAvail = std::max(res.S(160), fpMaxRight - r2x - fpGap);
        int sum = std::max(1, fpW0 + fpW1);
        fpW0 = fpAvail * fpW0 / sum;
        fpW1 = fpAvail - fpW0;
    }
    rcFailPolicyBtns_[0] = { r2x, cy, r2x + fpW0, cy + row2H };
    rcFailPolicyBtns_[1] = { rcFailPolicyBtns_[0].right + fpGap, cy, rcFailPolicyBtns_[0].right + fpGap + fpW1, cy + row2H };
    rcRow2Meta_ = { rcFailPolicyBtns_[1].right + res.S(12), cy, fpMaxRight, cy + row2H };
    cy += row2H + res.S(8);

    // 可折叠高级网关与网络选项区（SOCKS5 认证、DNS 重写上游、自定义直连绕过 CIDR）
    if (advancedExpanded_) {
        int advPanelH = res.S(96);
        rcAdvancedPanel_ = { rcEngineCard_.left + pad, cy, rcEngineCard_.right - pad, cy + advPanelH };
        int apPadX = res.S(12);
        int aRowH = res.S(36);
        int ay1 = rcAdvancedPanel_.top + res.S(10);
        int ay2 = ay1 + aRowH + res.S(6);
        int ax = rcAdvancedPanel_.left + apPadX;
        int ar = rcAdvancedPanel_.right - apPadX;
        int apW = std::max(res.S(280), ar - ax);

        int lblUserW = measureW(Localization::TW("Redirect.SocksUser"), res.S(70)) + res.S(8);
        int lblPassW = measureW(Localization::TW("Redirect.SocksPass"), res.S(68)) + res.S(8);
        int lblDnsW  = measureW(Localization::TW("Redirect.DnsUpstream"), res.S(74)) + res.S(8);
        int lblCidrW = measureW(Localization::TW("Redirect.CustomBypassCidrs"), res.S(120)) + res.S(10);

        int editsAvail = std::max(res.S(180), apW - lblUserW - lblPassW - lblDnsW - res.S(28));
        int userW = editsAvail * 34 / 100;
        int passW = editsAvail * 36 / 100;
        int dnsW  = std::max(res.S(64), editsAvail - userW - passW);

        int ux = ax + lblUserW;
        rcSocksUserBox_ = { ux, ay1, ux + userW, ay1 + aRowH };
        int px = rcSocksUserBox_.right + res.S(14) + lblPassW;
        rcSocksPassBox_ = { px, ay1, px + passW, ay1 + aRowH };
        rcSocksPassEye_ = { rcSocksPassBox_.right - res.S(26), ay1 + res.S(4), rcSocksPassBox_.right - res.S(4), ay1 + aRowH - res.S(4) };
        int dx = rcSocksPassBox_.right + res.S(14) + lblDnsW;
        rcDnsUpstreamBox_ = { dx, ay1, std::min(ar, dx + dnsW), ay1 + aRowH };

        int cx = ax + lblCidrW;
        rcCustomCidrsBox_ = { cx, ay2, ar, ay2 + aRowH };

        rcSocksUserTip_   = { ax, ay1, rcSocksUserBox_.right, ay1 + aRowH };
        rcSocksPassTip_   = { rcSocksUserBox_.right + res.S(12), ay1, rcSocksPassBox_.right, ay1 + aRowH };
        rcDnsUpstreamTip_ = { rcSocksPassBox_.right + res.S(12), ay1, rcDnsUpstreamBox_.right, ay1 + aRowH };
        rcCustomCidrsTip_ = { ax, ay2, ar, ay2 + aRowH };

        int eH = res.S(24);
        int eOff = (aRowH - eH) / 2;
        if (editSocksUser_) {
            VirtualListView::SetChildRect(editSocksUser_, rcSocksUserBox_.left + res.S(10), ay1 + eOff, std::max(24, static_cast<int>(rcSocksUserBox_.right - rcSocksUserBox_.left) - res.S(20)), eH);
            ShowWindow(editSocksUser_, visible_ ? SW_SHOW : SW_HIDE);
        }
        if (editSocksPass_) {
            VirtualListView::SetChildRect(editSocksPass_, rcSocksPassBox_.left + res.S(10), ay1 + eOff, std::max(24, static_cast<int>(rcSocksPassEye_.left - rcSocksPassBox_.left) - res.S(14)), eH);
            ShowWindow(editSocksPass_, visible_ ? SW_SHOW : SW_HIDE);
        }
        if (editDnsUpstream_) {
            VirtualListView::SetChildRect(editDnsUpstream_, rcDnsUpstreamBox_.left + res.S(10), ay1 + eOff, std::max(24, static_cast<int>(rcDnsUpstreamBox_.right - rcDnsUpstreamBox_.left) - res.S(20)), eH);
            ShowWindow(editDnsUpstream_, visible_ ? SW_SHOW : SW_HIDE);
        }
        if (editCustomCidrs_) {
            VirtualListView::SetChildRect(editCustomCidrs_, rcCustomCidrsBox_.left + res.S(10), ay2 + eOff, std::max(40, static_cast<int>(rcCustomCidrsBox_.right - rcCustomCidrsBox_.left) - res.S(20)), eH);
            ShowWindow(editCustomCidrs_, visible_ ? SW_SHOW : SW_HIDE);
        }
        cy = rcAdvancedPanel_.bottom + res.S(8);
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

    if (hdc) {
        if (oldF) SelectObject(hdc, oldF);
        ReleaseDC(host_.hwnd, hdc);
    }

    // 4 张精简状态 KPI 小卡（严格约束在 rcEngineCard_.bottom 内，防止展开高级选项+横幅时溢出）
    int kpiY = cy + res.S(2);
    int kpiBot = rcEngineCard_.bottom - res.S(10);
    int kpiH = std::max(0, std::min<int>(res.S(52), kpiBot - kpiY));
    int kpiGap = res.S(10);
    int kpiW = (W - pad * 2 - kpiGap * 3) / 4;
    for (int i = 0; i < 4; ++i) {
        if (kpiH >= res.S(28)) {
            int kx = rcEngineCard_.left + pad + i * (kpiW + kpiGap);
            rcKpiCards_[i] = { kx, kpiY, (i == 3) ? (rcEngineCard_.right - pad) : (kx + kpiW), kpiY + kpiH };
        } else {
            rcKpiCards_[i] = {};
        }
    }

    // 左侧策略分组卡片排布（头部 + 分组列表 + 底部 Clash listeners 提示栏）
    int rHdrH = res.S(46);
    int btnH = res.S(30);
    int btnY = rcGroupsCard_.top + (rHdrH - btnH) / 2;
    int gx = rcGroupsCard_.right - res.S(10);
    auto placeGrpBtn = [&](HWND b, int w) -> RECT {
        gx -= w;
        RECT r{ gx, btnY, gx + w, btnY + btnH };
        if (b) VirtualListView::SetChildRect(b, r.left, r.top, w, btnH);
        gx -= res.S(5);
        return r;
    };
    placeGrpBtn(btnExportGroup_, res.S(64));
    placeGrpBtn(btnImportGroup_, res.S(64));
    rcBtnNewGroup_ = placeGrpBtn(btnNewGroup_, res.S(54));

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
            { 0.00, res.S(48), res.S(50) },
            { 1.00, res.S(120), 0 }
        }, glvW, res.dpi);
    }

    // 右侧进程/目录规则卡片排布
    int rrx = rcRulesCard_.right - res.S(14);
    auto placeRuleBtn = [&](HWND b, int w) -> RECT {
        rrx -= w;
        RECT r{ rrx, btnY, rrx + w, btnY + btnH };
        if (b) VirtualListView::SetChildRect(b, r.left, r.top, w, btnH);
        rrx -= res.S(8);
        return r;
    };
    placeRuleBtn(btnDelete_, res.S(64));
    placeRuleBtn(btnEdit_, res.S(64));
    placeRuleBtn(btnAddDir_, res.S(86));
    rcBtnAddApp_ = placeRuleBtn(btnAddApp_, res.S(86));

    if (lvRules_) {
        int rlvW = std::max(10, static_cast<int>(rcRulesCard_.right - rcRulesCard_.left - res.S(2)));
        int rlvH = std::max(10, static_cast<int>(rcRulesCard_.bottom - rcRulesCard_.top - rHdrH - res.S(2)));
        VirtualListView::SetChildRect(lvRules_, rcRulesCard_.left + res.S(1), rcRulesCard_.top + rHdrH, rlvW, rlvH);
        if (!hasSavedRuleColWidths_) {
            VirtualListView::FitColumnsToWidth(lvRules_, {
                { 0.00, res.S(48),  res.S(50) },  // Enabled toggle switch
                { 0.28, res.S(156), 0 },          // Target
                { 0.10, res.S(76),  res.S(102) }, // Action badge
                { 0.11, res.S(82),  res.S(130) }, // Mode
                { 0.13, res.S(92),  res.S(146) }, // Protocols / Direct Bypass
                { 0.17, res.S(116), res.S(184) }, // Hits / Active / Fail
                { 0.21, res.S(104), 0 }           // Note / Last Match / Error
            }, rlvW, res.dpi);
        }
    }
    SyncTooltips();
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

    // 1. 引擎卡片标题、语义状态文案、驱动版本状态与网关测试结果
    HGDIOBJ oldF = SelectObject(hdc, res.fontHeader);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring title = Localization::TW("Redirect.EngineTitle");
    SIZE titleSz{};
    GetTextExtentPoint32W(hdc, title.c_str(), static_cast<int>(title.size()), &titleSz);
    RECT titleRc{ rcEngineCard_.left + pad, rcEngineCard_.top + res.S(11), rcEngineCard_.left + pad + titleSz.cx + res.S(6), rcEngineCard_.top + res.S(33) };
    DrawTextW(hdc, title.c_str(), -1, &titleRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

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
    std::wstring stateText = L"·  " + Localization::TW(stateKey);
    if (stats_.failOpenActive && stats_.state == ProcessProxyState::Running) {
        stateText += L" (" + Localization::TW("Redirect.State.FailOpen") + L")";
    } else if (!stats_.statusDetail.empty() &&
               (stats_.state == ProcessProxyState::Error ||
                stats_.state == ProcessProxyState::GatewayUnavailable ||
                stats_.state == ProcessProxyState::Degraded)) {
        stateText += L" (" + Utf8ToWide(stats_.statusDetail) + L")";
    }

    SelectObject(hdc, res.fontSmallBold);
    SIZE stSz{};
    GetTextExtentPoint32W(hdc, stateText.c_str(), static_cast<int>(stateText.size()), &stSz);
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
    RECT stRc{ titleRc.right + res.S(4), rcEngineCard_.top + res.S(11),
               std::min<int>(rcMasterToggle_.left - res.S(12), titleRc.right + res.S(8) + stSz.cx),
               rcEngineCard_.top + res.S(33) };
    SetTextColor(hdc, stFg);
    DrawTextW(hdc, stateText.c_str(), -1, &stRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, stateText, stRc);

    // 驱动版本/服务状态紧凑标签（紧接引擎状态后）
    int afterStateX = stRc.right + res.S(8);
    if (rcMasterToggle_.left - afterStateX > res.S(110)) {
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
        SIZE dSz{};
        GetTextExtentPoint32W(hdc, drvTag.c_str(), static_cast<int>(drvTag.size()), &dSz);
        RECT dRc{ afterStateX, rcEngineCard_.top + res.S(11),
                  std::min<int>(rcMasterToggle_.left - res.S(12), afterStateX + dSz.cx + res.S(4)),
                  rcEngineCard_.top + res.S(33) };
        SetTextColor(hdc, drvFg);
        DrawTextW(hdc, drvTag.c_str(), -1, &dRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, drvTag, dRc);
        afterStateX = dRc.right + res.S(10);
    }

    // 网关测试结果置于引擎标题行右侧空闲区域（总开关左侧）
    if (!testResultText_.empty() && rcMasterToggle_.left - afterStateX > res.S(90)) {
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, testResultOk_ ? pal.successFg : pal.dangerFg);
        RECT tr{ afterStateX, rcEngineCard_.top + res.S(11), rcMasterToggle_.left - res.S(14), rcEngineCard_.top + res.S(33) };
        DrawTextW(hdc, testResultText_.c_str(), -1, &tr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, testResultText_, tr);
    }

    // 总开关（左右滑动动效）
    DrawFluentToggleProgressAA(g, rcMasterToggle_, GetToggleProgress("master", draft_.enabled), hoveredToggle_ == 0, false, res.dpi);

    // 2. 条件诊断与冲突提示横幅（文字右界由 Layout 计算的实际按钮位置决定，杜绝遮挡）
    BannerKind bk = DetermineBannerKind();
    if (rcBanner_.bottom > rcBanner_.top && bk != BannerKind::None) {
        bool isError = (bk == BannerKind::NoAdmin || bk == BannerKind::DriverMissing);
        bool isWarn = (bk == BannerKind::DriverStopped ||
                       bk == BannerKind::TunConflict ||
                       bk == BannerKind::DegradedOrFailOpen);
        COLORREF bBg = pal.bgSurface;
        COLORREF bBd = isError ? pal.dangerBorder : (isWarn ? pal.warnBorder : pal.borderSubtle);
        COLORREF bFg = isError ? pal.dangerFg : (isWarn ? pal.warnFg : pal.textSecondary);
        DrawRoundRectAA(g, rcBanner_, res.Sf(6.0f), ToGpColor(bBg), ToGpColor(bBd), 1.0f);

        std::wstring msg;
        int msgRight = rcBanner_.right - res.S(10);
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
                else detail = Localization::TW(stateKey);
                msg = Localization::F1W("Redirect.WarnDegraded", detail);
                break;
            }
            default:
                break;
        }

        float icSz = res.Sf(14.0f);
        DrawVectorIcon(g, VectorIconId::Alert,
            static_cast<float>(rcBanner_.left + res.S(10)),
            static_cast<float>(rcBanner_.top) + (rcBanner_.bottom - rcBanner_.top - icSz) * 0.5f,
            icSz, bFg, 1.5f);

        RECT msgRc{ rcBanner_.left + res.S(30), rcBanner_.top, std::max<int>(rcBanner_.left + res.S(30), msgRight), rcBanner_.bottom };
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, bFg);
        int msgW = msgRc.right - msgRc.left;
        bool msgTrunc = false;
        auto msgLines = WrapTextLines(hdc, msg, msgW, 2, msgTrunc);
        if (msgLines.size() <= 1) {
            DrawTextW(hdc, msg.c_str(), -1, &msgRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, msg, msgRc);
        } else {
            int lineH = res.S(16);
            int totalH = static_cast<int>(msgLines.size()) * lineH;
            int ly = msgRc.top + std::max(0, (static_cast<int>(msgRc.bottom - msgRc.top) - totalH) / 2);
            for (size_t li = 0; li < msgLines.size(); ++li) {
                RECT lr{ msgRc.left, ly, msgRc.right, ly + lineH };
                UINT fmt = DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX;
                if (li + 1 == msgLines.size() && msgTrunc) fmt |= DT_END_ELLIPSIS;
                DrawTextW(hdc, msgLines[li].c_str(), -1, &lr, fmt);
                ly += lineH;
            }
            if (msgTrunc && host_.tooltip) host_.tooltip->RegisterRect(msgRc, msg);
        }
    }

    // 3. 网关模式分段按钮 + 输入框外框 + 高级选项展开按钮（空心描边，内部留空）
    for (int i = 0; i < 2; ++i) {
        bool active = (i == 0 ? draft_.autoDetectGateway : !draft_.autoDetectGateway);
        bool hov = (hoveredGwMode_ == i);
        Gdiplus::Color bg = (!active && hov) ? ToGpColor(pal.bgHover) : Gdiplus::Color(0, 0, 0, 0);
        COLORREF bd = active ? acc.base : pal.borderStrong;
        DrawRoundRectAA(g, rcGwModeBtns_[i], res.Sf(6.0f), bg, ToGpColor(bd), 1.0f);
        SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, active ? acc.base : pal.textBody);
        RECT tr{ rcGwModeBtns_[i].left + res.S(6), rcGwModeBtns_[i].top, rcGwModeBtns_[i].right - res.S(6), rcGwModeBtns_[i].bottom };
        std::wstring modeTxt = Localization::TW(i == 0 ? "Redirect.ModeAuto" : "Redirect.ModeManual");
        DrawTextW(hdc, modeTxt.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, modeTxt, tr);
    }

    bool manualMode = !draft_.autoDetectGateway;
    DrawModernInputBoxAA(g, rcHostBox_, GetFocus() == editHost_, !manualMode, res.dpi);
    DrawModernInputBoxAA(g, rcPortBox_, GetFocus() == editPort_, !manualMode, res.dpi);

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
        DrawTextW(hdc, advTxt.c_str(), -1, &atr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, advTxt, atr);
    }

    // 4. 保护与策略行：局域网直通 + 本地 SNI/Host 嗅探 + 故障策略分段 + 右侧诊断状态
    DrawFluentToggleProgressAA(g, rcTglBypassLan_, GetToggleProgress("lan", draft_.bypassLan), hoveredToggle_ == 1, false, res.dpi);
    {
        RECT lanLbl{ rcTglBypassLan_.right + res.S(8), rcFailPolicyBtns_[0].top, lanLblRight_, rcFailPolicyBtns_[0].bottom };
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textPrimary);
        std::wstring lanTxt = Localization::TW("Redirect.BypassLan");
        DrawTextW(hdc, lanTxt.c_str(), -1, &lanLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, lanTxt, lanLbl);
    }

    DrawFluentToggleProgressAA(g, rcTglLocalSniff_, GetToggleProgress("sniff", draft_.enableLocalSniff), hoveredToggle_ == 2, false, res.dpi);
    {
        RECT snLbl{ rcTglLocalSniff_.right + res.S(8), rcFailPolicyBtns_[0].top, sniffLblRight_, rcFailPolicyBtns_[0].bottom };
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textPrimary);
        std::wstring snTxt = Localization::TW("Redirect.LocalSniff");
        DrawTextW(hdc, snTxt.c_str(), -1, &snLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, snTxt, snLbl);
    }

    for (int i = 0; i < 2; ++i) {
        bool active = (i == 0 ? draft_.failPolicy == ProcessProxyFailPolicy::FailClosed : draft_.failPolicy == ProcessProxyFailPolicy::FailOpen);
        bool hov = (hoveredFailPolicy_ == i);
        Gdiplus::Color bg = (!active && hov) ? ToGpColor(pal.bgHover) : Gdiplus::Color(0, 0, 0, 0);
        COLORREF bd = active ? (i == 1 ? pal.warnBorder : acc.base) : pal.borderStrong;
        COLORREF fg = active ? (i == 1 ? pal.warnFg : acc.base) : pal.textBody;
        DrawRoundRectAA(g, rcFailPolicyBtns_[i], res.Sf(6.0f), bg, ToGpColor(bd), 1.0f);
        SelectObject(hdc, active ? res.fontSmallBold : res.fontSmall);
        SetTextColor(hdc, fg);
        RECT fpr{ rcFailPolicyBtns_[i].left + res.S(8), rcFailPolicyBtns_[i].top, rcFailPolicyBtns_[i].right - res.S(8), rcFailPolicyBtns_[i].bottom };
        std::wstring fpTxt = Localization::TW(i == 0 ? "Redirect.FailPolicy.Closed" : "Redirect.FailPolicy.Open");
        DrawTextW(hdc, fpTxt.c_str(), -1, &fpr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, fpTxt, fpr);
    }

    if (rcRow2Meta_.right - rcRow2Meta_.left > res.S(84)) {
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
            DrawTextW(hdc, metaTxt.c_str(), -1, &rcRow2Meta_, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, metaTxt, rcRow2Meta_);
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
            DrawTextW(hdc, lbl.c_str(), -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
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

    // 6. 四个实时遥测 KPI 小卡
    std::wstring gwVal = Utf8ToWide(stats_.activeSocksHost) + L":" + std::to_wstring(stats_.activeSocksPort);
    gwVal += L" · " + Localization::TW(stats_.gatewayAutoDetected ? "Redirect.TagAuto" : "Redirect.TagManual");
    if (stats_.state != ProcessProxyState::Stopped) {
        if (stats_.failOpenActive) gwVal += L" · " + Localization::TW("Redirect.State.FailOpen");
        else if (!stats_.gatewayHealthy) gwVal += L" · " + Localization::TW("Redirect.TagUnhealthy");
    }

    std::wstring activeVal = L"TCP " + std::to_wstring(stats_.activeTcpFlows) + L"  ·  UDP " + std::to_wstring(stats_.activeUdpSessions);
    std::wstring totalVal  = L"TCP " + std::to_wstring(stats_.totalRedirectedTcp) + L"  ·  UDP " + std::to_wstring(stats_.totalRedirectedUdp);
    if (stats_.relayFailCount > 0) {
        totalVal += L"  ·  " + Localization::F1W("Redirect.TelemetryFailTag", std::to_wstring(stats_.relayFailCount));
    }
    std::wstring bytesVal  = L"↓ " + FormatBytesW(stats_.redirectedDownBytes) + L"  ·  ↑ " + FormatBytesW(stats_.redirectedUpBytes);

    const char* kpiKeys[4] = { "Redirect.KpiGateway", "Redirect.KpiActive", "Redirect.KpiTotal", "Redirect.KpiBytes" };
    std::wstring kpiVals[4] = { gwVal, activeVal, totalVal, bytesVal };
    for (int i = 0; i < 4; ++i) {
        const RECT& kr = rcKpiCards_[i];
        if (kr.bottom <= kr.top || kr.right <= kr.left) continue;
        DrawRoundRectAA(g, kr, res.Sf(6.0f), ToGpColor(pal.bgSurfaceAlt), ToGpColor(pal.borderSubtle), 1.0f);
        SelectObject(hdc, res.fontSmall);
        SetTextColor(hdc, pal.textSecondary);
        int kh = kr.bottom - kr.top;
        int midY = kr.top + std::min<int>(res.S(20), kh * 44 / 100);
        RECT kl{ kr.left + res.S(10), kr.top + res.S(4), kr.right - res.S(10), midY };
        std::wstring kpiLbl = Localization::TW(kpiKeys[i]);
        DrawTextW(hdc, kpiLbl.c_str(), -1, &kl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, kpiLbl, kl);

        COLORREF valCol = pal.textPrimary;
        if (i == 0 && stats_.state != ProcessProxyState::Stopped && (!stats_.gatewayHealthy || stats_.failOpenActive)) {
            valCol = stats_.failOpenActive ? pal.warnFg : pal.dangerFg;
        } else if (i == 1 && (stats_.activeTcpFlows > 0 || stats_.activeUdpSessions > 0)) {
            valCol = acc.base;
        } else if (i == 2 && stats_.relayFailCount > 0) {
            valCol = pal.dangerFg;
        }
        SelectObject(hdc, res.fontMedium);
        SetTextColor(hdc, valCol);
        RECT kv{ kr.left + res.S(10), midY, kr.right - res.S(10), kr.bottom - res.S(4) };
        DrawTextW(hdc, kpiVals[i].c_str(), -1, &kv, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, kpiVals[i], kv);
    }

    int rHdrH = res.S(46);
    Gdiplus::Pen divPen(ToGpColor(pal.borderSubtle), 1.0f);

    // 7. 左侧「策略分组」卡片头部与底部 listeners 提示栏（严格锚定 rcBtnNewGroup_.left）
    SelectObject(hdc, res.fontHeader);
    SetTextColor(hdc, pal.textPrimary);
    std::wstring grpTitle = Localization::TW("Redirect.GroupsTitle") + L" (" + std::to_wstring(draft_.groups.size()) + L")";
    int grpTitleMaxR = (rcBtnNewGroup_.left > rcGroupsCard_.left + res.S(24))
        ? (rcBtnNewGroup_.left - res.S(8))
        : (rcGroupsCard_.right - res.S(12));
    RECT gtRc{ rcGroupsCard_.left + res.S(12), rcGroupsCard_.top, grpTitleMaxR, rcGroupsCard_.top + rHdrH };
    DrawTextW(hdc, grpTitle.c_str(), -1, &gtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, grpTitle, gtRc);
    g.DrawLine(&divPen,
        static_cast<float>(rcGroupsCard_.left + res.S(1)), static_cast<float>(rcGroupsCard_.top + rHdrH - 1),
        static_cast<float>(rcGroupsCard_.right - res.S(1)), static_cast<float>(rcGroupsCard_.top + rHdrH - 1));

    // 底部 Clash listeners 端口提示条
    if (rcListenersBar_.right > rcListenersBar_.left && rcListenersBar_.bottom > rcListenersBar_.top) {
        Gdiplus::SolidBrush lbg(ToGpColor(pal.bgSurfaceAlt));
        g.FillRectangle(&lbg,
            static_cast<int>(rcListenersBar_.left),
            static_cast<int>(rcListenersBar_.top),
            static_cast<int>(rcListenersBar_.right - rcListenersBar_.left),
            static_cast<int>(rcListenersBar_.bottom - rcListenersBar_.top));
        g.DrawLine(&divPen,
            static_cast<float>(rcListenersBar_.left), static_cast<float>(rcListenersBar_.top),
            static_cast<float>(rcListenersBar_.right), static_cast<float>(rcListenersBar_.top));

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
        RECT lrc{ rcListenersBar_.left + res.S(10), rcListenersBar_.top, rcListenersBar_.right - res.S(10), rcListenersBar_.bottom };
        DrawTextW(hdc, listMsg.c_str(), -1, &lrc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, listMsg, lrc);
    }

    // 8. 右侧「当前策略下的进程与目录」卡片头部（严格锚定 rcBtnAddApp_.left）
    const ProcessProxyGroup* curGrp = FindSelectedGroup();
    std::wstring curGrpName = curGrp ? FormatGroupNameW(*curGrp) : Localization::TW("Redirect.DefaultGroup");
    std::wstring rulesTitle = curGrpName + L" (" + std::to_wstring(visibleRuleIndices_.size()) + L")";
    int rulesTitleMaxR = (rcBtnAddApp_.left > rcRulesCard_.left + res.S(80))
        ? (rcBtnAddApp_.left - res.S(10))
        : (rcRulesCard_.right - res.S(14));

    SelectObject(hdc, res.fontHeader);
    SIZE rTitleSz{};
    GetTextExtentPoint32W(hdc, rulesTitle.c_str(), static_cast<int>(rulesTitle.size()), &rTitleSz);
    int titleRight = std::min<int>(rulesTitleMaxR, rcRulesCard_.left + res.S(14) + rTitleSz.cx + res.S(6));
    SetTextColor(hdc, pal.textPrimary);
    RECT rtRc{ rcRulesCard_.left + res.S(14), rcRulesCard_.top, titleRight, rcRulesCard_.top + rHdrH };
    DrawTextW(hdc, rulesTitle.c_str(), -1, &rtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, rulesTitle, rtRc);

    if (curGrp && rulesTitleMaxR - titleRight > res.S(56)) {
        std::wstring metaText;
        COLORREF metaColor = pal.textSecondary;
        bool grpUnhealthy = std::find(stats_.unhealthyGroupIds.begin(), stats_.unhealthyGroupIds.end(), curGrp->id) != stats_.unhealthyGroupIds.end();
        if (curGrp->socksPort >= 1 && curGrp->socksPort <= 65535) {
            metaText = L"·  " + Localization::F1W("Redirect.GroupPortBadge", std::to_wstring(curGrp->socksPort));
            metaColor = grpUnhealthy ? pal.dangerFg : (curGrp->enabled ? acc.base : pal.textMuted);
        }
        if (!curGrp->enabled) {
            if (!metaText.empty()) metaText += L"  ";
            metaText += L"·  " + Localization::TW("Redirect.GroupDisabledTag");
            if (curGrp->socksPort <= 0) metaColor = pal.textMuted;
        }
        auto git = telemetry_.byGroupId.find(curGrp->id);
        if (git != telemetry_.byGroupId.end() && (git->second.hitCount > 0 || git->second.activeFlows > 0 || git->second.failCount > 0)) {
            if (!metaText.empty()) metaText += L"  ";
            metaText += L"·  " + FormatRuleTelemetryCellW(&git->second);
            if (git->second.failCount > 0 && !grpUnhealthy) metaColor = pal.dangerFg;
        }
        if (!metaText.empty()) {
            SelectObject(hdc, res.fontSmall);
            SetTextColor(hdc, metaColor);
            RECT dp{ titleRight + res.S(4), rcRulesCard_.top, rulesTitleMaxR, rcRulesCard_.top + rHdrH };
            DrawTextW(hdc, metaText.c_str(), -1, &dp, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            if (host_.tooltip) host_.tooltip->RegisterIfTruncated(hdc, metaText, dp);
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
        stats_ = host_.coordinator->GetProcessProxyStats();
        bool drvInstalled = stats_.driverInstalled || stats_.driverPresent;
        bool drvRunning = stats_.driverRunning || stats_.driverPresent;
        if (!drvInstalled) {
            Layout(bounds_);
            InvalidateRect(host_.hwnd, &bounds_, FALSE);
            if (host_.onShowToast) host_.onShowToast(Localization::TW("Redirect.DriverMissingToast"), true);
            return;
        }
        if (!drvRunning) {
            auto [started, detail] = host_.coordinator->AttemptStartNdisRdService();
            stats_ = host_.coordinator->GetProcessProxyStats();
            if (!started) {
                Layout(bounds_);
                InvalidateRect(host_.hwnd, &bounds_, FALSE);
                if (host_.onShowToast) {
                    host_.onShowToast(Localization::F1W("Redirect.StartDriverFailToast", Utf8ToWide(detail)), true);
                }
                return;
            }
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
    if (groupIdx < 0 || groupIdx >= static_cast<int>(draft_.groups.size())) return;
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
                rObj.Set("Action", static_cast<int>(r.action));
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
        if (auto* f = item.Find("Action", true)) {
            if (f->IsString()) {
                outR.action = EqualsIgnoreCase(TrimAscii(f->AsString()), "Direct")
                    ? ProcessProxyRuleAction::Direct
                    : ProcessProxyRuleAction::Proxy;
            } else {
                outR.action = (f->AsInt64(0) == 1)
                    ? ProcessProxyRuleAction::Direct
                    : ProcessProxyRuleAction::Proxy;
            }
        }
        if (auto* f = item.Find("ProxyTcp", true)) outR.proxyTcp = f->AsBool(true);
        if (auto* f = item.Find("ProxyUdp", true)) outR.proxyUdp = f->AsBool(true);
        if (auto* f = item.Find("ProxyDns", true)) outR.proxyDns = f->AsBool(true);
        if (auto* f = item.Find("IncludeChildren", true)) outR.includeChildren = f->AsBool(true);
        if (auto* f = item.Find("Enabled", true)) outR.enabled = f->AsBool(true);
        if (auto* f = item.Find("Note", true)) outR.note = f->AsString();
        return true;
    };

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

    std::unordered_set<int> usedPorts;
    if (stats_.activeSocksPort >= 1 && stats_.activeSocksPort <= 65535) usedPorts.insert(stats_.activeSocksPort);
    if (cfg.processProxy.socksPort >= 1 && cfg.processProxy.socksPort <= 65535) usedPorts.insert(cfg.processProxy.socksPort);
    for (const auto& existing : cfg.processProxy.groups) {
        if (existing.socksPort >= 1 && existing.socksPort <= 65535) usedPorts.insert(existing.socksPort);
    }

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
            if (ig.socksPort >= 1 && ig.socksPort <= 65535 && usedPorts.insert(ig.socksPort).second) {
                ng.socksPort = ig.socksPort;
            } else {
                ng.socksPort = 0;
            }
            ng.note = ig.note;
            targetGid = ng.id;
            cfg.processProxy.groups.push_back(std::move(ng));
        }
        ++importedGroupCount;
        lastGroupId = targetGid;

        for (auto& r : ig.rules) {
            bool dup = false;
            for (const auto& er : cfg.processProxy.rules) {
                if (er.groupId == targetGid && er.matchMode == r.matchMode && er.action == r.action && EqualsIgnoreCase(er.target, r.target)) {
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
    std::vector<std::string> groupIdsSnapshot;
    groupIdsSnapshot.reserve(draft_.groups.size());
    for (const auto& g : draft_.groups) groupIdsSnapshot.push_back(g.id);

    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, screenPt.x, screenPt.y, 0, host_.hwnd, nullptr);
    DestroyMenu(menu);
    if (visibleRowIdx < 0 || visibleRowIdx >= static_cast<int>(visibleRuleIndices_.size())) return;
    if (cmd == 1) EditSelectedRule();
    else if (cmd == 2) ToggleRuleAt(visibleRowIdx);
    else if (cmd == 3) DeleteSelectedRule();
    else if (cmd == 4) OpenRuleRootDirectory(visibleRowIdx);
    else if (cmd >= 100 && cmd < 100 + static_cast<UINT>(groupIdsSnapshot.size())) {
        MoveRuleToGroup(visibleRowIdx, groupIdsSnapshot[cmd - 100]);
    }
}

bool ProcessProxyView::HandleCommand(WORD id, WORD code, HWND /*ctl*/) {
    if (!visible_) return false;
    bool isOwnedEdit = (id == kIdEditSocksHost || id == kIdEditSocksPort ||
                        id == kIdEditSocksUser || id == kIdEditSocksPass ||
                        id == kIdEditDnsUpstream || id == kIdEditCustomCidrs);
    if (isOwnedEdit) {
        if (code == EN_SETFOCUS || code == EN_KILLFOCUS) {
            InvalidateRect(host_.hwnd, &rcEngineCard_, FALSE);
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

    if (hdr->code == LVN_GETINFOTIPW) {
        auto* tip = reinterpret_cast<NMLVGETINFOTIPW*>(const_cast<NMHDR*>(hdr));
        int row = tip->iItem;
        if (row >= 0 && row < static_cast<int>(visibleRuleIndices_.size()) && tip->pszText && tip->cchTextMax > 0) {
            const auto& r = draft_.rules[visibleRuleIndices_[static_cast<size_t>(row)]];
            auto tit = telemetry_.byRuleId.find(r.id);
            const ProcessProxyRuleTelemetry* tel = (tit != telemetry_.byRuleId.end()) ? &tit->second : nullptr;
            std::wstring s = Utf8ToWide(r.target) + L"  [" +
                Localization::TW(r.action == ProcessProxyRuleAction::Direct ? "Redirect.Action.Direct" : "Redirect.Action.Proxy") + L"]";
            if (tel) {
                std::wstring telTxt = FormatRuleTelemetryCellW(tel);
                if (telTxt != L"-") s += L"\n" + telTxt;
                if (!tel->lastProcess.empty()) s += L"\n" + Localization::F1W("Redirect.TelemetryLastProc", Utf8ToWide(tel->lastProcess));
                if (!tel->lastError.empty()) s += L"\n" + Localization::F1W("Redirect.TelemetryLastErr", Utf8ToWide(tel->lastError));
            }
            wcsncpy_s(tip->pszText, tip->cchTextMax, s.c_str(), _TRUNCATE);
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

                HGDIOBJ of = SelectObject(cd->nmcd.hdc, res.fontBadge);
                SIZE csz{};
                GetTextExtentPoint32W(cd->nmcd.hdc, cntTxt.c_str(), static_cast<int>(cntTxt.size()), &csz);
                int cntW = std::max<int>(res.S(28), csz.cx + res.S(8));

                RECT cntRc{ std::max<LONG>(cell.left, cell.right - res.S(10) - cntW), cell.top, cell.right - res.S(10), cell.bottom };
                COLORREF metaCol = (selected || g.socksPort > 0 || hasAct) ? (g.enabled ? acc.base : pal.textMuted) : pal.textMuted;
                if (grpUnhealthy || hasErr) metaCol = pal.dangerFg;
                SetTextColor(cd->nmcd.hdc, metaCol);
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
            int textH = DrawTextW(cd->nmcd.hdc, emptyTxt.c_str(), -1, &calcRc, DT_CENTER | DT_WORDBREAK | DT_CALCRECT);
            int availH = tr.bottom - tr.top;
            if (textH > 0 && availH > textH) {
                tr.top += (availH - textH) / 2;
                tr.bottom = tr.top + textH;
            }
            DrawTextW(cd->nmcd.hdc, emptyTxt.c_str(), -1, &tr, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX);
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
                    DrawTextW(cd->nmcd.hdc, Utf8ToWide(r.target).c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS | DT_NOPREFIX);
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
                        DrawTextW(cd->nmcd.hdc, FormatRuleTargetDisplayW(r).c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                    }
                    SelectObject(cd->nmcd.hdc, of);
                }
            }
            VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cell);
            return CDRF_SKIPDEFAULT;
        }

        // 动作语义徽章列（代理 / 直连排除：空心描边胶囊，充裕内边距）
        if (sub == 2) {
            VirtualListView::FillSubItemBackground(cd->nmcd.hdc, cell, rowBg);
            bool isDirect = (r.action == ProcessProxyRuleAction::Direct);
            std::wstring lbl = Localization::TW(isDirect ? "Redirect.Action.Direct" : "Redirect.Action.Proxy");
            COLORREF pillBd = !effectiveOn ? pal.borderSubtle : (isDirect ? pal.successBorder : acc.base);
            COLORREF pillFg = !effectiveOn ? pal.textMuted : (isDirect ? pal.successFg : acc.base);

            int ph = res.S(25);
            int pw = std::min<int>(std::max<int>(res.S(58), static_cast<int>(cell.right - cell.left) - res.S(10)), res.S(92));
            int px = cell.left + ((cell.right - cell.left) - pw) / 2;
            int py = cell.top + ((cell.bottom - cell.top) - ph) / 2;
            RECT prc{ px, py, px + pw, py + ph };
            {
                Gdiplus::Graphics g(cd->nmcd.hdc);
                g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
                DrawRoundRectAA(g, prc, res.Sf(4.0f), Gdiplus::Color(0, 0, 0, 0), ToGpColor(pillBd), 1.0f);
            }
            SetBkMode(cd->nmcd.hdc, TRANSPARENT);
            HGDIOBJ of = SelectObject(cd->nmcd.hdc, res.fontBadge);
            SetTextColor(cd->nmcd.hdc, pillFg);
            DrawTextW(cd->nmcd.hdc, lbl.c_str(), -1, &prc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
            SelectObject(cd->nmcd.hdc, of);
            VirtualListView::DrawRowBottomHairline(cd->nmcd.hdc, cell);
            return CDRF_SKIPDEFAULT;
        }

        COLORREF fg = effectiveOn ? pal.textBody : pal.textMuted;
        if (sub == 5 && tel) {
            if (tel->failCount > 0) fg = pal.dangerFg;
            else if (tel->activeFlows > 0 && effectiveOn) fg = acc.base;
            else if (tel->hitCount == 0) fg = pal.textMuted;
        } else if (sub == 6 && tel && !tel->lastError.empty()) {
            fg = pal.dangerFg;
        }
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
    else if (PtIn(rcTglLocalSniff_, pt)) nt = 2;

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

    bool engDirty = (nt != hoveredToggle_ || ng != hoveredGwMode_ || nf != hoveredFailPolicy_ || na != hoveredAdvanced_ || ne != hoveredPassEye_);

    if (engDirty) {
        hoveredToggle_ = nt;
        hoveredGwMode_ = ng;
        hoveredFailPolicy_ = nf;
        hoveredAdvanced_ = na;
        hoveredPassEye_ = ne;
        InvalidateRect(host_.hwnd, &rcEngineCard_, FALSE);
    }
    return nt != -1 || ng != -1 || nf != -1 || na || ne;
}

void ProcessProxyView::HandleMouseLeave() {
    bool engDirty = (hoveredToggle_ != -1 || hoveredGwMode_ != -1 || hoveredFailPolicy_ != -1 || hoveredAdvanced_ || hoveredPassEye_);
    hoveredToggle_ = -1;
    hoveredGwMode_ = -1;
    hoveredFailPolicy_ = -1;
    hoveredAdvanced_ = false;
    hoveredPassEye_ = false;
    if (visible_ && engDirty) {
        InvalidateRect(host_.hwnd, &rcEngineCard_, FALSE);
    }
}

bool ProcessProxyView::HandleLButtonDown(POINT pt) {
    if (!visible_) return false;
    if (tooltip_) SendMessageW(tooltip_, TTM_POP, 0, 0);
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
    if (PtIn(rcTglLocalSniff_, pt)) {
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
                InvalidateRect(host_.hwnd, &rcEngineCard_, FALSE);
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
    if (PtIn(rcMasterToggle_, clientPt) || PtIn(rcTglBypassLan_, clientPt) || PtIn(rcTglLocalSniff_, clientPt) ||
        PtIn(rcGwModeBtns_[0], clientPt) || PtIn(rcGwModeBtns_[1], clientPt) ||
        PtIn(rcFailPolicyBtns_[0], clientPt) || PtIn(rcFailPolicyBtns_[1], clientPt) ||
        PtIn(rcAdvancedBtn_, clientPt) || (advancedExpanded_ && PtIn(rcSocksPassEye_, clientPt))) {
        SetCursor(LoadCursorW(nullptr, IDC_HAND));
        return true;
    }
    return false;
}

} // namespace tl
