#include "TrayService.h"
#include "Localization.h"
#include "../../res/resource.h"
#include <shellapi.h>

namespace tl {

TrayService::TrayService(HINSTANCE hInst, std::function<void()> onOpen, std::function<void()> onExit)
    : hInst_(hInst), onOpen_(std::move(onOpen)), onExit_(std::move(onExit)) {}

TrayService::~TrayService() {
    Shutdown();
}

UINT TrayService::ShowExistingWindowMessage() {
    static UINT msg = RegisterWindowMessageW(L"TrafficLens_ShowWindow_Msg");
    return msg;
}

bool TrayService::Init() {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = &TrayService::WndProc;
    wc.hInstance = hInst_;
    wc.lpszClassName = L"TrafficLensTrayHost";
    RegisterClassExW(&wc);

    taskbarCreatedMsg_ = RegisterWindowMessageW(L"TaskbarCreated");
    showExistingMsg_ = ShowExistingWindowMessage();

    // 独立顶层隐藏窗口以接收 TaskbarCreated 广播及托盘消息，主窗口销毁后依然常驻
    msgHwnd_ = CreateWindowExW(
        0, wc.lpszClassName, L"TrafficLensTray", 0,
        0, 0, 0, 0, nullptr, nullptr, hInst_, this);
    if (!msgHwnd_) return false;

    hIcon_ = static_cast<HICON>(LoadImageW(
        hInst_, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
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
    wcscpy_s(nid.szTip, L"TrafficLens");
    if (Shell_NotifyIconW(NIM_ADD, &nid)) {
        iconAdded_ = true;
    }
}

void TrayService::Shutdown() {
    if (iconAdded_ && msgHwnd_) {
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = msgHwnd_;
        nid.uID = 1;
        Shell_NotifyIconW(NIM_DELETE, &nid);
        iconAdded_ = false;
    }
    if (msgHwnd_) {
        DestroyWindow(msgHwnd_);
        msgHwnd_ = nullptr;
    }
    if (hIcon_) {
        DestroyIcon(hIcon_);
        hIcon_ = nullptr;
    }
}

void TrayService::ShowContextMenu() {
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, IDM_TRAY_OPEN, Localization::TW("Tray.Open").c_str());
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

    if (self) {
        if (msg == self->taskbarCreatedMsg_ && self->taskbarCreatedMsg_ != 0) {
            self->AddTrayIcon();
            return 0;
        }
        if (msg == self->showExistingMsg_ && self->showExistingMsg_ != 0) {
            if (self->onOpen_) self->onOpen_();
            return 0;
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
            else if (id == IDM_TRAY_EXIT && self->onExit_) self->onExit_();
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace tl
