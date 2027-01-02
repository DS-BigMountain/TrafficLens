#include "common/Types.h"
#include "core/AsyncTaskRunner.h"
#include "core/GdiplusGuard.h"
#include "core/Logger.h"
#include "core/WinPlatform.h"
#include "services/AutostartService.h"
#include "services/Localization.h"
#include "services/ProcessIconService.h"
#include "services/TelemetryCoordinator.h"
#include "services/TrayService.h"
#include "storage/ConfigStore.h"
#include "storage/TrafficDatabase.h"
#include "ui/DirectRender.h"
#include "ui/MainWindow.h"
#include "ui/ThemeManager.h"
#include <winsock2.h>
#include <windows.h>
#include <commctrl.h>
#include <psapi.h>
#include <shellapi.h>
#include <algorithm>
#include <memory>
#include <string>

using namespace tl;

namespace {

void TrimProcessMemory() {
    SetProcessWorkingSetSize(GetCurrentProcess(), static_cast<SIZE_T>(-1), static_cast<SIZE_T>(-1));
    EmptyWorkingSet(GetCurrentProcess());
}

std::wstring QuoteCommandLineArg(const std::wstring& raw) {
    std::wstring arg = raw;
    while (arg.size() > 3 && (arg.back() == L'\\' || arg.back() == L'/')) {
        arg.pop_back();
    }
    std::wstring out;
    out.reserve(arg.size() + 4);
    out.push_back(L'"');
    size_t backslashes = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            if (backslashes > 0) {
                out.append(backslashes, L'\\');
                backslashes = 0;
            }
            out.push_back(ch);
        }
    }
    if (backslashes > 0) {
        out.append(backslashes * 2, L'\\');
    }
    out.push_back(L'"');
    return out;
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int) {
    // 强制启用 PerMonitorV2 物理像素渲染，避免高分屏及远程桌面下触发 DWM 位图缩放模糊
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    WSADATA wsaData{};
    WSAStartup(MAKEWORD(2, 2), &wsaData);

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES | ICC_DATE_CLASSES | ICC_BAR_CLASSES;
    InitCommonControlsEx(&icc);

    bool startMinimized = false;
    bool waitMutex = false;
    bool noAutoElevate = false;
    bool selfTestSmoke = false;
    int smokeNav = NavIndex::Overview;
    std::wstring dataDirOverride;

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv) {
        for (int i = 1; i < argc; ++i) {
            if (_wcsicmp(argv[i], L"--minimized") == 0) {
                startMinimized = true;
            } else if (_wcsicmp(argv[i], L"--wait-mutex") == 0) {
                waitMutex = true;
            } else if (_wcsicmp(argv[i], L"--no-auto-elevate") == 0) {
                noAutoElevate = true;
            } else if (_wcsicmp(argv[i], L"--smoke-exit") == 0) {
                selfTestSmoke = true;
            } else if (_wcsicmp(argv[i], L"--smoke-nav") == 0 && i + 1 < argc) {
                smokeNav = std::clamp(_wtoi(argv[++i]), NavIndex::Overview, NavIndex::Settings);
            } else if (_wcsicmp(argv[i], L"--data-dir") == 0 && i + 1 < argc) {
                dataDirOverride = argv[++i];
            }
        }
        LocalFree(argv);
    }

    HANDLE hMutex = nullptr;
    if (dataDirOverride.empty()) {
        int maxAttempts = waitMutex ? 40 : 15;
        for (int attempt = 0; attempt < maxAttempts; ++attempt) {
            hMutex = CreateMutexW(nullptr, TRUE, L"TrafficLens_SingleInstance_Mutex");
            if (hMutex && GetLastError() != ERROR_ALREADY_EXISTS) {
                break;
            }
            if (hMutex) {
                CloseHandle(hMutex);
                hMutex = nullptr;
            }
            if (!waitMutex && FindWindowW(L"TrafficLensTrayHost", nullptr) != nullptr) {
                break;
            }
            Sleep(100);
        }
        if (!hMutex) {
            HWND existingHost = FindWindowW(L"TrafficLensTrayHost", nullptr);
            if (existingHost) {
                DWORD existingPid = 0;
                GetWindowThreadProcessId(existingHost, &existingPid);
                AllowSetForegroundWindow(existingPid != 0 ? existingPid : ASFW_ANY);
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
        if (!selfTestSmoke) {
            AutostartService::SyncExecutablePathIfEnabled();
        }
    }

    ConfigStore configStore(dataDirOverride);
    Logger::Init(configStore.DataDirectory());
    Logger::Info("App", "TrafficLens starting up.");

    AppConfig initialConfig = configStore.Load();

    // 若已启用进程透明代理但手动以标准用户启动，自动请求管理员提权重启（登录自启则由最高权限计划任务静默完成，无 UAC 弹窗）
    if (!selfTestSmoke && !noAutoElevate && initialConfig.processProxy.enabled && !IsProcessElevated()) {
        std::wstring exePath;
        DWORD cap = 512;
        while (cap <= 32768) {
            std::wstring buf(cap, L'\0');
            DWORD len = GetModuleFileNameW(nullptr, buf.data(), cap);
            if (len == 0) break;
            if (len < cap - 1) {
                buf.resize(len);
                exePath = std::move(buf);
                break;
            }
            cap *= 2;
        }
        if (!exePath.empty()) {
            std::wstring params = L"--wait-mutex --no-auto-elevate";
            if (startMinimized) params += L" --minimized";
            if (!dataDirOverride.empty()) params += L" --data-dir " + QuoteCommandLineArg(dataDirOverride);
            SHELLEXECUTEINFOW sei{};
            sei.cbSize = sizeof(sei);
            sei.lpVerb = L"runas";
            sei.lpFile = exePath.c_str();
            sei.lpParameters = params.c_str();
            sei.nShow = SW_SHOWNORMAL;
            if (ShellExecuteExW(&sei)) {
                Logger::Shutdown();
                if (hMutex) {
                    ReleaseMutex(hMutex);
                    CloseHandle(hMutex);
                }
                WSACleanup();
                CoUninitialize();
                return 0;
            }
        }
    }

    if (!selfTestSmoke && dataDirOverride.empty() && IsProcessElevated() &&
        initialConfig.autostartEnabled && initialConfig.elevatedAutostart &&
        !AutostartService::IsElevatedTaskEnabled()) {
        AutostartService::SetEnabled(true, true);
    }

    Localization::SetLanguage(initialConfig.language);
    ThemeManager::SetMode(initialConfig.themeMode);
    UiResources::SetGlobalScalePercent(initialConfig.uiScalePercent);

    {
        GdiplusGuard gdiplusGuard;

        TrafficDatabase database(configStore.DatabasePath());
        TelemetryCoordinator coordinator(configStore, database);
        AsyncTaskRunner taskRunner;
        taskRunner.Start();
        ProcessIconService iconService(taskRunner);

        Logger::InstallCrashHandler([&]() {
            coordinator.EmergencyStopOnCrash();
        });

        UiSessionState uiState;
        uiState.activeNav = selfTestSmoke ? smokeNav : NavIndex::Overview;
        if (initialConfig.probeMode == ProbeMode::EtwOnly) uiState.scope = "SYSTEM";
        else uiState.scope = "ALL";

        std::unique_ptr<MainWindow> mainWin;
        bool explicitExit = false;
        bool pendingMainWinRelease = false;
        std::unique_ptr<TrayService> tray;

        auto ensureAndShowMainWindow = [&](int jumpNav = -1) {
            pendingMainWinRelease = false;
            SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS);
            coordinator.SetUiActive(true);
            if (jumpNav >= 0) uiState.activeNav = jumpNav;
            if (!mainWin || !mainWin->Hwnd() || !IsWindow(mainWin->Hwnd())) {
                mainWin.reset();
                mainWin = std::make_unique<MainWindow>(
                    hInst,
                    coordinator,
                    taskRunner,
                    iconService,
                    uiState,
                    [&]() { return explicitExit; },
                    [&]() {
                        // 延迟至消息队列下一次派发再释放 MainWindow，彻底规避 WM_DESTROY 栈帧内对象自毁
                        coordinator.SetUiActive(false);
                        pendingMainWinRelease = true;
                        if (tray) tray->PostDeferredMainWindowCleanup();
                    },
                    [&]() {
                        explicitExit = true;
                        PostQuitMessage(0);
                    },
                    [&](int64_t downBps, int64_t upBps, bool connected) {
                        if (!tray) return;
                        if (connected) {
                            std::wstring tip = L"TrafficLens | ↓ " + FormatRateW(downBps) + L"  ↑ " + FormatRateW(upBps);
                            tray->UpdateTooltip(tip);
                        } else {
                            tray->UpdateTooltip(L"TrafficLens | " + Localization::TW("Status.Disconnected"));
                        }
                    });
                mainWin->CreateAndShow(selfTestSmoke);
                if (database.RecoveredFromCorruption()) {
                    mainWin->ShowToast(Localization::TW("Common.DbRecovered"), true);
                }
            } else {
                mainWin->BringToFront(jumpNav);
            }
        };

        tray = std::make_unique<TrayService>(
            hInst,
            [&]() { ensureAndShowMainWindow(); },
            [&]() {
                explicitExit = true;
                PostQuitMessage(0);
            },
            [&]() { ensureAndShowMainWindow(NavIndex::Settings); },
            [&]() {
                if (mainWin) mainWin->SaveWindowGeometry(true);
                coordinator.EmergencyFlushOnShutdown();
            },
            [&](bool resuming) { coordinator.OnPowerEvent(resuming); },
            [&]() {
                if (pendingMainWinRelease) {
                    pendingMainWinRelease = false;
                    iconService.SetReadyCallback({});
                    mainWin.reset();
                    iconService.ClearCache();
                    TrimProcessMemory();
                }
            });
        tray->Init();

        coordinator.SetAlertCallback([&](const std::string& title, const std::string& body) {
            if (tray) tray->ShowNotification(Utf8ToWide(title), Utf8ToWide(body), true);
        });

        coordinator.SetUiActive(!startMinimized);
        if (!startMinimized) {
            ensureAndShowMainWindow();
        } else {
            TrimProcessMemory();
            if (database.RecoveredFromCorruption()) {
                tray->ShowNotification(L"TrafficLens", Localization::TW("Common.DbRecovered"), true);
            }
        }
        coordinator.Start();

        if (selfTestSmoke) {
            SetTimer(tray->MessageHwnd(), 9001, 650, [](HWND, UINT, UINT_PTR, DWORD) {
                PostQuitMessage(0);
            });
        }

        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            if (mainWin && mainWin->HandleAcceleratorMessage(msg)) {
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        Logger::Info("App", "TrafficLens shutting down.");
        iconService.SetReadyCallback({});
        if (mainWin) {
            mainWin->ForceClose();
            mainWin.reset();
        }
        iconService.ClearCache();
        taskRunner.Stop();
        coordinator.SetAlertCallback({});
        coordinator.Stop();
        tray->Shutdown();
        tray.reset();
        database.CheckpointWal(true);
        DirectRender::Shutdown();
    }
    Logger::Shutdown();

    if (hMutex) {
        ReleaseMutex(hMutex);
        CloseHandle(hMutex);
    }
    WSACleanup();
    CoUninitialize();
    return 0;
}
