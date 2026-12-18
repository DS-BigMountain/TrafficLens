#pragma once

#include "../Theme.h"
#include <windows.h>
#include <chrono>
#include <string>

namespace tl {

// 轻量非侵入式浮动提示胶囊（渲染于主窗口右下角，用于复制成功、断开连接、保存生效等反馈）
class ToastBanner {
public:
    void Show(const std::wstring& message, bool isError = false, int durationMs = 2600);
    bool TickAndNeedsRepaint();
    bool IsVisible() const;
    void Paint(HDC hdc, Gdiplus::Graphics& g, int clientW, int clientH, const UiResources& res) const;

private:
    std::wstring text_;
    bool isError_ = false;
    bool visible_ = false;
    std::chrono::steady_clock::time_point expireAt_{};
};

} // namespace tl
