#include "HoverTooltip.h"
#include "../DirectRender.h"
#include "../ThemeManager.h"
#include <commctrl.h>
#include <uxtheme.h>
#include <algorithm>

namespace tl {

namespace {

TTTOOLINFOW MakeTrackedToolInfo(HWND owner, const wchar_t* text) {
    TTTOOLINFOW ti{};
    ti.cbSize = TTTOOLINFOW_V2_SIZE;
    ti.uFlags = TTF_IDISHWND | TTF_TRACK | TTF_ABSOLUTE;
    ti.hwnd = owner;
    ti.uId = reinterpret_cast<UINT_PTR>(owner);
    ti.lpszText = const_cast<LPWSTR>(text ? text : L"");
    return ti;
}

} // namespace

TrackedTooltip::~TrackedTooltip() {
    Detach();
}

LRESULT CALLBACK TrackedTooltip::TipSubclassProc(
    HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam,
    UINT_PTR uIdSubclass, DWORD_PTR dwRefData) {
    auto* self = reinterpret_cast<TrackedTooltip*>(dwRefData);
    if (msg == WM_TIMER && wParam == kHoverTimerId && self) {
        KillTimer(hwnd, kHoverTimerId);
        if (self->pendingShow_ && !self->activeText_.empty()) {
            self->pendingShow_ = false;
            self->ShowNow(self->pendingClientPt_);
        }
        return 0;
    }
    if (msg == WM_NCDESTROY) {
        KillTimer(hwnd, kHoverTimerId);
        if (self && self->tipHwnd_ == hwnd) {
            self->tipHwnd_ = nullptr;
            self->trackingActive_ = false;
            self->pendingShow_ = false;
        }
        RemoveWindowSubclass(hwnd, TipSubclassProc, uIdSubclass);
    }
    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

void TrackedTooltip::Attach(HWND owner, HINSTANCE hInst, UINT dpi, int maxWidthDip) {
    Detach();
    if (!owner || !IsWindow(owner)) return;
    owner_ = owner;
    dpi_ = dpi ? dpi : GetDpiForWindow(owner_);
    if (dpi_ == 0) dpi_ = 96;
    maxWidthDip_ = maxWidthDip > 0 ? maxWidthDip : 460;
    if (!hInst) {
        hInst = reinterpret_cast<HINSTANCE>(GetWindowLongPtrW(owner_, GWLP_HINSTANCE));
    }

    tipHwnd_ = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        TOOLTIPS_CLASSW,
        nullptr,
        WS_POPUP | TTS_NOPREFIX | TTS_ALWAYSTIP,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
        owner_, nullptr, hInst, nullptr);
    if (!tipHwnd_) {
        owner_ = nullptr;
        return;
    }

    SetWindowSubclass(tipHwnd_, TipSubclassProc, kSubclassId, reinterpret_cast<DWORD_PTR>(this));
    TTTOOLINFOW ti = MakeTrackedToolInfo(owner_, L"");
    SendMessageW(tipHwnd_, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&ti));
    ApplyTheme(ThemeManager::IsDark(), dpi_);
}

void TrackedTooltip::Detach() {
    Hide();
    HWND tip = tipHwnd_;
    tipHwnd_ = nullptr;
    owner_ = nullptr;
    if (tip && IsWindow(tip)) {
        RemoveWindowSubclass(tip, TipSubclassProc, kSubclassId);
        DestroyWindow(tip);
    }
}

void TrackedTooltip::ApplyTheme(bool isDark, UINT dpi) {
    isDark_ = isDark;
    if (dpi) dpi_ = dpi;
    if (!tipHwnd_ || !IsWindow(tipHwnd_)) return;

    SetWindowTheme(tipHwnd_, isDark_ ? L"DarkMode_Explorer" : L"Explorer", nullptr);
    const auto& pal = ThemeManager::Colors();
    SendMessageW(tipHwnd_, TTM_SETTIPBKCOLOR, static_cast<WPARAM>(pal.bgSurface), 0);
    SendMessageW(tipHwnd_, TTM_SETTIPTEXTCOLOR, static_cast<WPARAM>(pal.textPrimary), 0);
    SendMessageW(tipHwnd_, TTM_SETMAXTIPWIDTH, 0, MulDiv(maxWidthDip_, static_cast<int>(dpi_), 96));
}

void TrackedTooltip::UpdateTipText(const std::wstring& text) {
    if (!tipHwnd_ || !owner_ || !IsWindow(tipHwnd_)) return;
    TTTOOLINFOW ti = MakeTrackedToolInfo(owner_, text.c_str());
    SendMessageW(tipHwnd_, TTM_UPDATETIPTEXTW, 0, reinterpret_cast<LPARAM>(&ti));
}

void TrackedTooltip::ShowNow(POINT clientPt) {
    if (!tipHwnd_ || !owner_ || !IsWindow(tipHwnd_) || !IsWindow(owner_) ||
        !IsWindowVisible(owner_) || IsIconic(owner_) || activeText_.empty()) {
        Hide();
        return;
    }

    HWND root = GetAncestor(owner_, GA_ROOT);
    if (root && root != owner_ && (!IsWindowVisible(root) || IsIconic(root))) {
        Hide();
        return;
    }

    POINT scrPt = clientPt;
    ClientToScreen(owner_, &scrPt);
    int dpi = static_cast<int>(dpi_ ? dpi_ : 96);
    int x = scrPt.x + MulDiv(12, dpi, 96);
    int y = scrPt.y + MulDiv(20, dpi, 96);

    HMONITOR hMon = MonitorFromPoint(scrPt, MONITOR_DEFAULTTONULL);
    if (!hMon) {
        hMon = MonitorFromWindow(root ? root : owner_, MONITOR_DEFAULTTONULL);
    }
    if (hMon) {
        MONITORINFO mi{};
        mi.cbSize = sizeof(mi);
        if (GetMonitorInfoW(hMon, &mi)) {
            int maxX = std::max<int>(mi.rcWork.left, mi.rcWork.right - MulDiv(120, dpi, 96));
            int maxY = std::max<int>(mi.rcWork.top, mi.rcWork.bottom - MulDiv(40, dpi, 96));
            x = std::clamp<int>(x, mi.rcWork.left + MulDiv(4, dpi, 96), maxX);
            y = std::clamp<int>(y, mi.rcWork.top + MulDiv(4, dpi, 96), maxY);
        }
    }

    SendMessageW(tipHwnd_, TTM_TRACKPOSITION, 0, MAKELPARAM(x, y));
    TTTOOLINFOW ti = MakeTrackedToolInfo(owner_, activeText_.c_str());
    SendMessageW(tipHwnd_, TTM_TRACKACTIVATE, TRUE, reinterpret_cast<LPARAM>(&ti));
    trackingActive_ = true;
}

void TrackedTooltip::ShowDelayedOrUpdate(const std::wstring& text, POINT clientPt) {
    if (!tipHwnd_ || !owner_ || !IsWindow(tipHwnd_) || text.empty()) {
        Hide();
        return;
    }
    activeText_ = text;
    pendingClientPt_ = clientPt;
    UpdateTipText(activeText_);

    if (trackingActive_) {
        KillTimer(tipHwnd_, kHoverTimerId);
        pendingShow_ = false;
        ShowNow(clientPt);
    } else {
        pendingShow_ = true;
        SetTimer(tipHwnd_, kHoverTimerId, kHoverDelayMs, nullptr);
    }
}

void TrackedTooltip::UpdatePendingPos(POINT clientPt) {
    if (pendingShow_) {
        pendingClientPt_ = clientPt;
    }
}

void TrackedTooltip::Hide() {
    if (tipHwnd_ && IsWindow(tipHwnd_)) {
        KillTimer(tipHwnd_, kHoverTimerId);
        if (trackingActive_ && owner_) {
            TTTOOLINFOW ti = MakeTrackedToolInfo(owner_, L"");
            SendMessageW(tipHwnd_, TTM_TRACKACTIVATE, FALSE, reinterpret_cast<LPARAM>(&ti));
        }
    }
    trackingActive_ = false;
    pendingShow_ = false;
    activeText_.clear();
}

HoverTooltip::~HoverTooltip() {
    Detach();
}

void HoverTooltip::Attach(HWND owner, HINSTANCE hInst, UINT dpi) {
    Detach();
    if (!owner || !IsWindow(owner)) return;
    owner_ = owner;
    tip_.Attach(owner_, hInst, dpi, 460);
    if (!tip_.IsAttached()) {
        owner_ = nullptr;
    }
}

void HoverTooltip::Detach() {
    tip_.Detach();
    owner_ = nullptr;
    activeRect_ = {};
    entries_.clear();
}

void HoverTooltip::ApplyTheme(bool isDark, UINT dpi) {
    tip_.ApplyTheme(isDark, dpi);
}

void HoverTooltip::ClearAll() {
    entries_.clear();
    Hide();
}

void HoverTooltip::BeginPaintRegion(const RECT& dirtyRc) {
    entries_.erase(
        std::remove_if(entries_.begin(), entries_.end(), [&](const Entry& e) {
            RECT dummy{};
            return IntersectRect(&dummy, &e.rect, &dirtyRc) != FALSE;
        }),
        entries_.end());
}

void HoverTooltip::RegisterRect(const RECT& rc, const std::wstring& fullText) {
    if (fullText.empty() || rc.right <= rc.left || rc.bottom <= rc.top) return;
    entries_.push_back({ rc, fullText });
}

void HoverTooltip::RegisterIfTruncated(HDC hdc, const std::wstring& text, const RECT& rc, const std::wstring& fullOverride) {
    if (!hdc || text.empty() || rc.right <= rc.left || rc.bottom <= rc.top) return;
    RECT calcRc{ 0, 0, 0, 0 };
    DWriteDrawText(hdc, text.c_str(), -1, &calcRc, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
    int measuredW = static_cast<int>(calcRc.right - calcRc.left);
    int availW = static_cast<int>(rc.right - rc.left);
    bool truncated = (measuredW > availW);
    bool hasDistinctOverride = (!fullOverride.empty() && fullOverride != text);
    if (truncated || hasDistinctOverride) {
        entries_.push_back({ rc, fullOverride.empty() ? text : fullOverride });
    }
}

void HoverTooltip::UpdateMouse(HWND owner, POINT clientPt) {
    if (!tip_.IsAttached() || !owner_ || owner != owner_) return;

    int found = -1;
    for (int i = static_cast<int>(entries_.size()) - 1; i >= 0; --i) {
        if (PtInRect(&entries_[static_cast<size_t>(i)].rect, clientPt)) {
            found = i;
            break;
        }
    }
    if (found < 0) {
        Hide();
        return;
    }

    const auto& entry = entries_[static_cast<size_t>(found)];
    if (EqualRect(&entry.rect, &activeRect_) && entry.text == tip_.ActiveText() && tip_.IsActiveOrPending()) {
        tip_.UpdatePendingPos(clientPt);
        return;
    }

    activeRect_ = entry.rect;
    tip_.ShowDelayedOrUpdate(entry.text, clientPt);
}

void HoverTooltip::Hide() {
    tip_.Hide();
    activeRect_ = {};
}

} // namespace tl
