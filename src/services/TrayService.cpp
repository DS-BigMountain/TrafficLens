#include "TrayService.h"
#include "Localization.h"
#include "../core/Logger.h"
#include "../../res/resource.h"
#include <shellapi.h>
#include <algorithm>
#include <cstring>

namespace tl {

TrayService::TrayService(
    HINSTANCE hInst,
    std::function<void()> onOpen,
    std::function<void()> onExit,
    std::function<void()> onOpenSettings,
    std::function<void()> onSystemShutdown,
    std::function<void(bool)> onPowerEvent,
    std::function<void()> onDeferredMainWindowCleanup)
    : hInst_(hInst),
      onOpen_(std::move(onOpen)),
      onExit_(std::move(onExit)),
      onOpenSettings_(std::move(onOpenSettings)),
      onSystemShutdown_(std::move(onSystemShutdown)),
      onPowerEvent_(std::move(onPowerEvent)),
      onDeferredMainWindowCleanup_(std::move(onDeferredMainWindowCleanup)) {}

TrayService::~TrayService() {
    Shutdown();
}

UINT TrayService::ShowExistingWindowMessage() {
    static UINT msg = RegisterWindowMessageW(L"TrafficLens_ShowWindow_Msg");
    return msg;
}

bool TrayService::Init() {
    if (msgHwnd_ && IsWindow(msgHwnd_)) return true;

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = &TrayService::WndProc;
    wc.hInstance = hInst_;
    wc.lpszClassName = L"TrafficLensTrayHost";
    RegisterClassExW(&wc);

    taskbarCreatedMsg_ = RegisterWindowMessageW(L"TaskbarCreated");
    showExistingMsg_ = ShowExistingWindowMessage();

    // 独立顶层隐藏窗口以接收 TaskbarCreated、关机/休眠广播及单实例唤醒消息
    msgHwnd_ = CreateWindowExW(
        0, wc.lpszClassName, L"TrafficLensTray", 0,
        0, 0, 0, 0, nullptr, nullptr, hInst_, this);
    if (!msgHwnd_) return false;
    {
        std::lock_guard<std::mutex> lock(notifyMutex_);
        shuttingDown_ = false;
        notifyHwnd_ = msgHwnd_;
    }

    // 显式放行 UIPI 过滤，确保高权限常驻态可接收普通权限双击图标发送的唤醒消息
    ChangeWindowMessageFilterEx(msgHwnd_, showExistingMsg_, MSGFLT_ALLOW, nullptr);
    ChangeWindowMessageFilterEx(msgHwnd_, taskbarCreatedMsg_, MSGFLT_ALLOW, nullptr);

    hIcon_ = static_cast<HICON>(LoadImageW(
        hInst_, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
    ownsIcon_ = (hIcon_ != nullptr);
    if (!hIcon_) hIcon_ = LoadIconW(nullptr, IDI_APPLICATION);

    AddTrayIcon();
    return true;
}

void TrayService::AddTrayIcon() {
    if (!msgHwnd_) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = msgHwnd_;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAYICON;
    nid.hIcon = hIcon_;
    wcsncpy_s(nid.szTip, currentTip_.c_str(), _TRUNCATE);
    iconAdded_ = (Shell_NotifyIconW(NIM_ADD, &nid) != FALSE);
}

void TrayService::UpdateTooltip(const std::wstring& tip) {
    if (tip == currentTip_) return;
    currentTip_ = tip;
    if (!iconAdded_ || !msgHwnd_) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = msgHwnd_;
    nid.uID = 1;
    nid.uFlags = NIF_TIP;
    wcsncpy_s(nid.szTip, currentTip_.c_str(), _TRUNCATE);
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

void TrayService::ShowNotificationOnUiThread(const std::wstring& title, const std::wstring& body, bool isWarning) {
    if (!iconAdded_ || !msgHwnd_) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = msgHwnd_;
    nid.uID = 1;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = (isWarning ? NIIF_WARNING : NIIF_INFO) | NIIF_RESPECT_QUIET_TIME;
    wcsncpy_s(nid.szInfoTitle, title.c_str(), _TRUNCATE);
    wcsncpy_s(nid.szInfo, body.c_str(), _TRUNCATE);
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

void TrayService::ShowNotification(const std::wstring& title, const std::wstring& body, bool isWarning) {
    bool runOnUiThread = false;
    {
        std::lock_guard<std::mutex> lock(notifyMutex_);
        if (shuttingDown_ || !notifyHwnd_ || !IsWindow(notifyHwnd_)) return;
        if (GetWindowThreadProcessId(notifyHwnd_, nullptr) == GetCurrentThreadId()) {
            runOnUiThread = true;
        } else {
            auto* payload = new NotifyPayload{ title, body, isWarning };
            if (!PostMessageW(notifyHwnd_, WM_SHOW_NOTIFY, 0, reinterpret_cast<LPARAM>(payload))) {
                delete payload;
            }
            return;
        }
    }
    if (runOnUiThread) {
        ShowNotificationOnUiThread(title, body, isWarning);
    }
}

void TrayService::PostDeferredMainWindowCleanup() {
    if (msgHwnd_ && IsWindow(msgHwnd_)) {
        PostMessageW(msgHwnd_, WM_DEFERRED_CLEANUP, 0, 0);
    } else if (onDeferredMainWindowCleanup_) {
        onDeferredMainWindowCleanup_();
    }
}

void TrayService::Shutdown() {
    {
        std::lock_guard<std::mutex> lock(notifyMutex_);
        shuttingDown_ = true;
        notifyHwnd_ = nullptr;
    }
    if (msgHwnd_) {
        MSG m{};
        while (PeekMessageW(&m, msgHwnd_, WM_SHOW_NOTIFY, WM_SHOW_NOTIFY, PM_REMOVE)) {
            delete reinterpret_cast<NotifyPayload*>(m.lParam);
        }
    }
    if (iconAdded_ && msgHwnd_) {
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = msgHwnd_;
        nid.uID = 1;
        Shell_NotifyIconW(NIM_DELETE, &nid);
        iconAdded_ = false;
    }
    if (msgHwnd_) {
        MSG m{};
        while (PeekMessageW(&m, msgHwnd_, WM_SHOW_NOTIFY, WM_SHOW_NOTIFY, PM_REMOVE)) {
            delete reinterpret_cast<NotifyPayload*>(m.lParam);
        }
        DestroyWindow(msgHwnd_);
        msgHwnd_ = nullptr;
    }
    if (hIcon_) {
        if (ownsIcon_) DestroyIcon(hIcon_);
        hIcon_ = nullptr;
        ownsIcon_ = false;
    }
}

void TrayService::ShowContextMenu() {
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, IDM_TRAY_OPEN, Localization::TW("Tray.Open").c_str());
    if (onOpenSettings_) {
        AppendMenuW(menu, MF_STRING, IDM_TRAY_SETTINGS, Localization::TW("Nav.Settings").c_str());
    }
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, IDM_TRAY_EXIT, Localization::TW("Tray.Exit").c_str());

    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(msgHwnd_);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, msgHwnd_, nullptr);
    PostMessageW(msgHwnd_, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

LRESULT CALLBACK TrayService::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    TrayService* self = nullptr;
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        self = static_cast<TrayService*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    } else {
        self = reinterpret_cast<TrayService*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }

    if (msg == WM_NCDESTROY) {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    if (self) {
        if (msg == self->taskbarCreatedMsg_ && self->taskbarCreatedMsg_ != 0) {
            self->AddTrayIcon();
            return 0;
        }
        if (msg == self->showExistingMsg_ && self->showExistingMsg_ != 0) {
            if (self->onOpen_) self->onOpen_();
            return 0;
        }
        if (msg == WM_DEFERRED_CLEANUP) {
            if (self->onDeferredMainWindowCleanup_) self->onDeferredMainWindowCleanup_();
            return 0;
        }
        if (msg == WM_SHOW_NOTIFY) {
            auto* p = reinterpret_cast<NotifyPayload*>(lParam);
            if (p) {
                self->ShowNotificationOnUiThread(p->title, p->body, p->isWarning);
                delete p;
            }
            return 0;
        }
        if (msg == WM_QUERYENDSESSION) {
            return TRUE;
        }
        if (msg == WM_ENDSESSION) {
            if (wParam != FALSE) {
                Logger::Info("TrayService", "Received WM_ENDSESSION; executing final flush.");
                if (self->onSystemShutdown_) self->onSystemShutdown_();
            }
            return 0;
        }
        if (msg == WM_POWERBROADCAST) {
            if (wParam == PBT_APMSUSPEND) {
                Logger::Info("TrayService", "System entering suspend state.");
                if (self->onPowerEvent_) self->onPowerEvent_(false);
            } else if (wParam == PBT_APMRESUMEAUTOMATIC || wParam == PBT_APMRESUMESUSPEND) {
                auto now = std::chrono::steady_clock::now();
                if (self->lastResumeTime_.time_since_epoch().count() == 0 ||
                    (now - self->lastResumeTime_) >= std::chrono::seconds(3)) {
                    self->lastResumeTime_ = now;
                    Logger::Info("TrayService", "System resumed from sleep/hibernate.");
                    if (self->onPowerEvent_) self->onPowerEvent_(true);
                }
            }
            return TRUE;
        }
        if (msg == WM_TRAYICON) {
            if (lParam == WM_LBUTTONUP || lParam == WM_LBUTTONDBLCLK) {
                if (self->onOpen_) self->onOpen_();
            } else if (lParam == WM_RBUTTONUP || lParam == WM_CONTEXTMENU) {
                self->ShowContextMenu();
            }
            return 0;
        }
        if (msg == WM_COMMAND) {
            UINT id = LOWORD(wParam);
            if (id == IDM_TRAY_OPEN && self->onOpen_) self->onOpen_();
            else if (id == IDM_TRAY_SETTINGS && self->onOpenSettings_) self->onOpenSettings_();
            else if (id == IDM_TRAY_EXIT && self->onExit_) self->onExit_();
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace tl
