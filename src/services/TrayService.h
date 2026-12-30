#pragma once

#include <windows.h>
#include <chrono>
#include <functional>
#include <mutex>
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
    static constexpr UINT WM_SHOW_NOTIFY = WM_APP + 103;
    static constexpr UINT IDM_TRAY_OPEN = 40001;
    static constexpr UINT IDM_TRAY_SETTINGS = 40002;
    static constexpr UINT IDM_TRAY_EXIT = 40003;

    struct NotifyPayload {
        std::wstring title;
        std::wstring body;
        bool isWarning = false;
    };

    HINSTANCE hInst_ = nullptr;
    HWND msgHwnd_ = nullptr;
    std::mutex notifyMutex_;
    HWND notifyHwnd_ = nullptr;
    bool shuttingDown_ = false;
    HICON hIcon_ = nullptr;
    bool ownsIcon_ = false;
    UINT taskbarCreatedMsg_ = 0;
    UINT showExistingMsg_ = 0;
    bool iconAdded_ = false;
    std::wstring currentTip_ = L"TrafficLens";
    std::chrono::steady_clock::time_point lastResumeTime_{};

    std::function<void()> onOpen_;
    std::function<void()> onExit_;
    std::function<void()> onOpenSettings_;
    std::function<void()> onSystemShutdown_;
    std::function<void(bool)> onPowerEvent_;
    std::function<void()> onDeferredMainWindowCleanup_;

    void AddTrayIcon();
    void ShowNotificationOnUiThread(const std::wstring& title, const std::wstring& body, bool isWarning);
    void ShowContextMenu();
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
};

} // namespace tl
