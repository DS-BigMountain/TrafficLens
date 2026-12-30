#pragma once

#include <windows.h>
#include <string>
#include <vector>

namespace tl {

class TrackedTooltip {
public:
    TrackedTooltip() = default;
    ~TrackedTooltip();

    TrackedTooltip(const TrackedTooltip&) = delete;
    TrackedTooltip& operator=(const TrackedTooltip&) = delete;

    void Attach(HWND owner, HINSTANCE hInst, UINT dpi, int maxWidthDip = 460);
    void Detach();
    void ApplyTheme(bool isDark, UINT dpi);

    void ShowDelayedOrUpdate(const std::wstring& text, POINT clientPt);
    void UpdatePendingPos(POINT clientPt);
    void Hide();

    bool IsAttached() const { return tipHwnd_ != nullptr && owner_ != nullptr; }
    bool IsActiveOrPending() const { return trackingActive_ || pendingShow_; }
    const std::wstring& ActiveText() const { return activeText_; }

private:
    static constexpr UINT_PTR kSubclassId = 41;
    static constexpr UINT_PTR kHoverTimerId = 4101;
    static constexpr UINT kHoverDelayMs = 200;

    HWND owner_ = nullptr;
    HWND tipHwnd_ = nullptr;
    UINT dpi_ = 96;
    int maxWidthDip_ = 460;
    bool isDark_ = false;
    bool trackingActive_ = false;
    bool pendingShow_ = false;
    POINT pendingClientPt_{};
    std::wstring activeText_;

    static LRESULT CALLBACK TipSubclassProc(
        HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam,
        UINT_PTR uIdSubclass, DWORD_PTR dwRefData);

    void UpdateTipText(const std::wstring& text);
    void ShowNow(POINT clientPt);
};

class HoverTooltip {
public:
    HoverTooltip() = default;
    ~HoverTooltip();

    HoverTooltip(const HoverTooltip&) = delete;
    HoverTooltip& operator=(const HoverTooltip&) = delete;

    void Attach(HWND owner, HINSTANCE hInst, UINT dpi);
    void Detach();
    void ApplyTheme(bool isDark, UINT dpi);

    void ClearAll();
    void BeginPaintRegion(const RECT& dirtyRc);
    void RegisterRect(const RECT& rc, const std::wstring& fullText);
    void RegisterIfTruncated(HDC hdc, const std::wstring& text, const RECT& rc, const std::wstring& fullOverride = {});

    void UpdateMouse(HWND owner, POINT clientPt);
    void Hide();

private:
    struct Entry {
        RECT rect{};
        std::wstring text;
    };

    TrackedTooltip tip_;
    HWND owner_ = nullptr;
    RECT activeRect_{};
    std::vector<Entry> entries_;
};

} // namespace tl
