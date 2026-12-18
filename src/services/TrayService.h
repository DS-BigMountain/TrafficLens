#pragma once

#include <windows.h>
#include <functional>
#include <string>

namespace tl {

class TrayService {
public:
    TrayService(
        HINSTANCE hInst,
        std::function<void()> onOpen,
        std::function<void()> onExit,
        std::function<void()> onOpenSettings = {},
        std::function<void()> onSystemShutdown = {},
        std::function<void(bool resuming)> onPowerEvent = {},
        std::function<void()> onDeferredMainWindowCleanup = {});
    ~TrayService();

    bool Init();
    void Shutdown();
    HWND MessageHwnd() const { return msgHwnd_; }

    void UpdateTooltip(const std::wstring& tip);
    void ShowNotification(const std::wstring& title, const std::wstring& body, bool isWarning = false);
    void PostDeferredMainWindowCleanup();

    static UINT ShowExistingWindowMessage();

private:
    static constexpr UINT WM_TRAYICON = WM_APP + 101;
    static constexpr UINT WM_DEFERRED_CLEANUP = WM_APP + 102;
    static constexpr UINT IDM_TRAY_OPEN = 40001;
    static constexpr UINT IDM_TRAY_SETTINGS = 40002;
    static constexpr UINT IDM_TRAY_EXIT = 40003;

    HINSTANCE hInst_ = nullptr;
    HWND msgHwnd_ = nullptr;
    HICON hIcon_ = nullptr;
    UINT taskbarCreatedMsg_ = 0;
    UINT showExistingMsg_ = 0;
    bool iconAdded_ = false;
    std::wstring currentTip_ = L"TrafficLens";

    std::function<void()> onOpen_;
    std::function<void()> onExit_;
    std::function<void()> onOpenSettings_;
    std::function<void()> onSystemShutdown_;
    std::function<void(bool)> onPowerEvent_;
    std::function<void()> onDeferredMainWindowCleanup_;

    void AddTrayIcon();
    void ShowContextMenu();
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
};

} // namespace tl
