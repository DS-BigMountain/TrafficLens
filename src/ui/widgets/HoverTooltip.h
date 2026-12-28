#pragma once

#include <windows.h>
#include <string>
#include <vector>

namespace tl {

class HoverTooltip {
public:
    HoverTooltip() = default;
    ~HoverTooltip();

    void Attach(HWND owner, HINSTANCE hInst, UINT dpi);
    void Detach();
    void ApplyTheme(bool isDark, UINT dpi);

    void ClearAll();
    void BeginPaintRegion(const RECT& dirtyRc);
    void RegisterRect(const RECT& rc, const std::wstring& fullText);
    void RegisterIfTruncated(HDC hdc, const std::wstring& text, const RECT& rc, const std::wstring& fullOverride = {});

    void UpdateMouse(HWND owner, POINT clientPt);
    void Hide();
    const std::wstring& ActiveText() const;

private:
    struct Entry {
        RECT rect{};
        std::wstring text;
    };

    static constexpr UINT_PTR kSubclassId = 41;
    static constexpr UINT_PTR kHoverTimerId = 4101;

    HWND owner_ = nullptr;
    HWND tipHwnd_ = nullptr;
    UINT dpi_ = 96;
    bool isDark_ = false;
    bool trackingActive_ = false;
    bool pendingShow_ = false;
    RECT activeRect_{};
    POINT pendingClientPt_{};
    std::wstring activeText_;
    std::vector<Entry> entries_;

    static LRESULT CALLBACK TipSubclassProc(
        HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam,
        UINT_PTR uIdSubclass, DWORD_PTR dwRefData);

    void UpdateTipText(const std::wstring& text);
    void ShowTracked(POINT clientPt);
};

} // namespace tl
