#include "common/Types.h"
#include "services/AutostartService.h"
#include "services/Localization.h"
#include "services/TelemetryCoordinator.h"
#include "services/TrayService.h"
#include "storage/ConfigStore.h"
#include "storage/TrafficDatabase.h"
#include "ui/MainWindow.h"
#include <winsock2.h>
#include <windows.h>
#include <commctrl.h>
#include <psapi.h>
#include <shellapi.h>
#include <memory>
#include <string>

using namespace tl;

namespace {

void TrimProcessMemory() {
    SetProcessWorkingSetSize(GetCurrentProcess(), static_cast<SIZE_T>(-1), static_cast<SIZE_T>(-1));
    EmptyWorkingSet(GetCurrentProcess());
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int) {
    // 降低后台采集进程 CPU 优先级，确保不干扰前台交互与全屏游戏
    SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);

    // 初始化 COM、Winsock 与 ComCtl32 v6
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    WSADATA wsaData{};
    WSAStartup(MAKEWORD(2, 2), &wsaData);

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES | ICC_DATE_CLASSES | ICC_BAR_CLASSES;
    InitCommonControlsEx(&icc);

    bool startMinimized = false;
    bool waitMutex = false;
    std::wstring dataDirOverride;

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv) {
        for (int i = 1; i < argc; ++i) {
            if (_wcsicmp(argv[i], L"--minimized") == 0) {
                startMinimized = true;
            } else if (_wcsicmp(argv[i], L"--wait-mutex") == 0) {
                waitMutex = true;
            } else if (_wcsicmp(argv[i], L"--data-dir") == 0 && i + 1 < argc) {
                dataDirOverride = argv[++i];
            }
        }
        LocalFree(argv);
    }

    // 仅默认运行态启用单实例互斥；指定独立 --data-dir 时允许隔离验证实例
    HANDLE hMutex = nullptr;
    if (dataDirOverride.empty()) {
        for (int attempt = 0; attempt < (waitMutex ? 40 : 1); ++attempt) {
            hMutex = CreateMutexW(nullptr, TRUE, L"TrafficLens_SingleInstance_Mutex");
            if (hMutex && GetLastError() != ERROR_ALREADY_EXISTS) {
                break;
            }
            if (hMutex) {
                CloseHandle(hMutex);
                hMutex = nullptr;
            }
            if (waitMutex) {
                Sleep(100);
            }
        }
        if (!hMutex) {
            // 优先唤醒已有运行实例的主窗口，仅在未找到托盘宿主窗口时弹提示
            HWND existingHost = FindWindowW(L"TrafficLensTrayHost", nullptr);
            if (existingHost) {
                PostMessageW(existingHost, TrayService::ShowExistingWindowMessage(), 0, 0);
            } else {
                ConfigStore preStore;
                AppConfig preCfg = preStore.Load();
                Localization::SetLanguage(preCfg.language);
                MessageBoxW(nullptr, Localization::TW("Common.AlreadyRunning").c_str(), L"TrafficLens", MB_OK | MB_ICONINFORMATION);
            }
            WSACleanup();
            CoUninitialize();
            return 0;
        }
        AutostartService::SyncExecutablePathIfEnabled();
    }

    ConfigStore configStore(dataDirOverride);
    AppConfig initialConfig = configStore.Load();
    Localization::SetLanguage(initialConfig.language);

    TrafficDatabase database(configStore.DatabasePath());
    TelemetryCoordinator coordinator(configStore, database);

    UiSessionState uiState;
    if (initialConfig.probeMode == ProbeMode::EtwOnly) uiState.scope = "SYSTEM";
    else uiState.scope = "PROXY";

    std::unique_ptr<MainWindow> mainWin;
    bool explicitExit = false;

    auto ensureAndShowMainWindow = [&]() {
        if (!mainWin) {
            mainWin = std::make_unique<MainWindow>(
                hInst,
                coordinator,
                uiState,
                [&]() { return explicitExit; },
                [&]() {
                    // 窗口销毁收起至托盘后，释放对象并主动修剪工作集以保持极低后台内存
                    coordinator.SetUiActive(false);
                    mainWin.reset();
                    TrimProcessMemory();
                },
                [&]() {
                    explicitExit = true;
                    PostQuitMessage(0);
                });
            mainWin->CreateAndShow();
        } else {
            mainWin->BringToFront();
        }
    };

    TrayService tray(
        hInst,
        [&]() { ensureAndShowMainWindow(); },
        [&]() {
            explicitExit = true;
            if (mainWin) {
                mainWin->ForceClose();
                mainWin.reset();
            }
            PostQuitMessage(0);
        });
    tray.Init();

    coordinator.SetUiActive(!startMinimized);
    coordinator.Start();

    if (!startMinimized) {
        ensureAndShowMainWindow();
    } else {
        TrimProcessMemory();
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (mainWin) {
        mainWin->ForceClose();
        mainWin.reset();
    }
    tray.Shutdown();
    coordinator.Stop();

    if (hMutex) {
        ReleaseMutex(hMutex);
        CloseHandle(hMutex);
    }
    WSACleanup();
    CoUninitialize();
    return 0;
}
