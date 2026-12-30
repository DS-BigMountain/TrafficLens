#pragma once

#include "../Theme.h"
#include <windows.h>
#include <chrono>
#include <string>

namespace tl {

// 独立分层置顶浮动小弹窗（WS_EX_LAYERED | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT），
// 悬浮于所有子控件（ListView / Edit / Button）之上，彻底规避 WS_CLIPCHILDREN 裁切问题。
class ToastBanner {
public:
    ToastBanner() = default;
    ~ToastBanner();

    ToastBanner(const ToastBanner&) = delete;
    ToastBanner& operator=(const ToastBanner&) = delete;

    void Show(HWND owner, HINSTANCE hInst, const std::wstring& message, bool isError, const UiResources& res, int durationMs = 2400);
    // 返回 true 表示仍处于显示/淡入淡出生命周期（需保持定时器），false 表示已结束隐藏
    bool Tick(HWND owner, const UiResources& res);
    void Reposition(HWND owner);
    void Hide();
    void Destroy();
    bool IsVisible() const { return active_; }

private:
    HWND popupHwnd_ = nullptr;
    HWND ownerHwnd_ = nullptr;
    HDC surfaceDc_ = nullptr;
    HBITMAP surfaceBmp_ = nullptr;
    HGDIOBJ surfaceOldBmp_ = nullptr;
    std::wstring text_;
    bool isError_ = false;
    bool active_ = false;
    int durationMs_ = 2400;
    int popupW_ = 0;
    int popupH_ = 0;
    POINT anchorPos_{ 0, 0 };
    UINT dpi_ = 96;
    BYTE lastAlpha_ = 0;
    std::chrono::steady_clock::time_point shownAt_{};

    bool EnsureWindow(HWND owner, HINSTANCE hInst);
    bool RenderSurface(HWND owner, const UiResources& res, BYTE alpha);
    void UpdateAlpha(BYTE alpha);
    void ReleaseSurface();
    POINT ComputeAnchorPos(HWND owner, int w, int h) const;
};

} // namespace tl
