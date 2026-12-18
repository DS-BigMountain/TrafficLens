#include "ToastBanner.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include <algorithm>

namespace tl {

void ToastBanner::Show(const std::wstring& message, bool isError, int durationMs) {
    text_ = message;
    isError_ = isError;
    visible_ = !message.empty();
    expireAt_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(durationMs);
}

bool ToastBanner::IsVisible() const {
    return visible_ && std::chrono::steady_clock::now() < expireAt_;
}

bool ToastBanner::TickAndNeedsRepaint() {
    if (!visible_) return false;
    if (std::chrono::steady_clock::now() >= expireAt_) {
        visible_ = false;
        text_.clear();
        return true;
    }
    return false;
}

void ToastBanner::Paint(HDC hdc, Gdiplus::Graphics& g, int clientW, int clientH, const UiResources& res) const {
    if (!IsVisible() || text_.empty()) return;
    const auto& th = ThemeManager::Colors();
    float sf = res.Sf(1.0f);

    HGDIOBJ of = SelectObject(hdc, res.fontRegular);
    SIZE sz{};
    GetTextExtentPoint32W(hdc, text_.c_str(), static_cast<int>(text_.size()), &sz);

    int padX = res.S(16);
    int iconW = res.S(18);
    int w = std::min<int>(clientW - res.S(40), sz.cx + padX * 2 + iconW + res.S(6));
    int h = res.S(36);
    RECT rc{ clientW - res.S(24) - w, clientH - res.S(24) - h, clientW - res.S(24), clientH - res.S(24) };

    COLORREF bg = th.isDark ? th.bgSurfaceAlt : RGB(15, 23, 42);
    COLORREF bd = isError_ ? th.dangerBorder : (th.isDark ? th.borderStrong : RGB(30, 41, 59));
    COLORREF fg = th.isDark ? th.textPrimary : RGB(248, 250, 252);

    DrawRoundRectAA(g, rc, 6.0f * sf, ToGpColor(bg), ToGpColor(bd), 1.0f);
    if (isError_) {
        Gdiplus::SolidBrush errBar(ToGpColor(th.dangerFg));
        g.FillRectangle(&errBar, static_cast<float>(rc.left + 1), static_cast<float>(rc.top + 4), 2.5f * sf, static_cast<float>(h - 8));
    }

    float icSz = 13.5f * sf;
    DrawVectorIcon(g, isError_ ? VectorIconId::Alert : VectorIconId::Check,
        static_cast<float>(rc.left + padX),
        static_cast<float>(rc.top) + (static_cast<float>(h) - icSz) * 0.5f,
        icSz, isError_ ? th.dangerFg : fg, 1.65f * sf);

    RECT txtRc{ rc.left + padX + iconW + res.S(4), rc.top, rc.right - padX, rc.bottom };
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, fg);
    DrawTextW(hdc, text_.c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    SelectObject(hdc, of);
}

} // namespace tl
