#pragma once

#include <windows.h>
#include <functional>

namespace tl {

class TrayService {
public:
    TrayService(HINSTANCE hInst, std::function<void()> onOpen, std::function<void()> onExit);
    ~TrayService();

    bool Init();
    void Shutdown();
    HWND MessageHwnd() const { return msgHwnd_; }
    static UINT ShowExistingWindowMessage();

private:
    static constexpr UINT WM_TRAYICON = WM_APP + 101;
    static constexpr UINT IDM_TRAY_OPEN = 40001;
    static constexpr UINT IDM_TRAY_EXIT = 40002;

    HINSTANCE hInst_ = nullptr;
    HWND msgHwnd_ = nullptr;
    HICON hIcon_ = nullptr;
    UINT taskbarCreatedMsg_ = 0;
    UINT showExistingMsg_ = 0;
    bool iconAdded_ = false;
    std::function<void()> onOpen_;
    std::function<void()> onExit_;

    void AddTrayIcon();
    void ShowContextMenu();
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
};

} // namespace tl
