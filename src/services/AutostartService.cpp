#include "AutostartService.h"
#include "../core/Logger.h"
#include <windows.h>
#include <oleauto.h>
#include <taskschd.h>
#include <string>

namespace tl {

namespace {

constexpr wchar_t kRunKeyPath[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kValueName[] = L"TrafficLens";
constexpr wchar_t kTaskName[] = L"TrafficLens_ElevatedAutostart";

struct BstrGuard {
    BSTR b = nullptr;
    explicit BstrGuard(const wchar_t* s) : b(s ? SysAllocString(s) : nullptr) {}
    ~BstrGuard() { if (b) SysFreeString(b); }
    operator BSTR() const { return b; }
};

template <typename T>
struct ComPtr {
    T* p = nullptr;
    ~ComPtr() { if (p) p->Release(); }
    T** operator&() { return &p; }
    T* operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};

std::wstring GetCurrentExePath() {
    wchar_t buf[MAX_PATH]{};
    DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    return len > 0 ? std::wstring(buf, len) : std::wstring();
}

bool IsRunKeyEnabled() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKeyPath, 0, KEY_READ, &hKey) != ERROR_SUCCESS)
        return false;
    DWORD type = 0, size = 0;
    bool ok = (RegQueryValueExW(hKey, kValueName, nullptr, &type, nullptr, &size) == ERROR_SUCCESS && size > sizeof(wchar_t));
    RegCloseKey(hKey);
    return ok;
}

void SetRunKey(bool enabled) {
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kRunKeyPath, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hKey, nullptr) != ERROR_SUCCESS)
        return;
    if (enabled) {
        std::wstring exe = GetCurrentExePath();
        if (!exe.empty()) {
            std::wstring val = L"\"" + exe + L"\" --minimized";
            RegSetValueExW(hKey, kValueName, 0, REG_SZ,
                reinterpret_cast<const BYTE*>(val.c_str()),
                static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t)));
        }
    } else {
        RegDeleteValueW(hKey, kValueName);
    }
    RegCloseKey(hKey);
}

bool ConfigureScheduledTask(bool create, const std::wstring& exePath) {
    ComPtr<ITaskService> svc;
    if (FAILED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_ITaskService, reinterpret_cast<void**>(&svc)))) {
        return false;
    }
    VARIANT vEmpty{};
    VariantInit(&vEmpty);
    if (FAILED(svc->Connect(vEmpty, vEmpty, vEmpty, vEmpty))) {
        return false;
    }

    ComPtr<ITaskFolder> rootFolder;
    BstrGuard rootPath(L"\\");
    if (FAILED(svc->GetFolder(rootPath, &rootFolder))) {
        return false;
    }

    BstrGuard taskName(kTaskName);
    if (!create) {
        HRESULT hr = rootFolder->DeleteTask(taskName, 0);
        return SUCCEEDED(hr) || hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
    }

    ComPtr<ITaskDefinition> task;
    if (FAILED(svc->NewTask(0, &task))) return false;

    ComPtr<IRegistrationInfo> regInfo;
    if (SUCCEEDED(task->get_RegistrationInfo(&regInfo))) {
        BstrGuard author(L"TrafficLens");
        regInfo->put_Author(author);
    }

    ComPtr<IPrincipal> principal;
    if (SUCCEEDED(task->get_Principal(&principal))) {
        principal->put_LogonType(TASK_LOGON_INTERACTIVE_TOKEN);
        principal->put_RunLevel(TASK_RUNLEVEL_HIGHEST);
    }

    ComPtr<ITaskSettings> settings;
    if (SUCCEEDED(task->get_Settings(&settings))) {
        settings->put_StartWhenAvailable(VARIANT_TRUE);
        settings->put_DisallowStartIfOnBatteries(VARIANT_FALSE);
        settings->put_StopIfGoingOnBatteries(VARIANT_FALSE);
        BstrGuard noLimit(L"PT0S");
        settings->put_ExecutionTimeLimit(noLimit);
        settings->put_MultipleInstances(TASK_INSTANCES_IGNORE_NEW);
    }

    ComPtr<ITriggerCollection> triggers;
    if (SUCCEEDED(task->get_Triggers(&triggers))) {
        ComPtr<ITrigger> trigger;
        if (SUCCEEDED(triggers->Create(TASK_TRIGGER_LOGON, &trigger))) {
            ComPtr<ILogonTrigger> logonTrig;
            if (SUCCEEDED(trigger->QueryInterface(IID_ILogonTrigger, reinterpret_cast<void**>(&logonTrig)))) {
                BstrGuard delay(L"PT5S");
                logonTrig->put_Delay(delay);
            }
        }
    }

    ComPtr<IActionCollection> actions;
    if (SUCCEEDED(task->get_Actions(&actions))) {
        ComPtr<IAction> action;
        if (SUCCEEDED(actions->Create(TASK_ACTION_EXEC, &action))) {
            ComPtr<IExecAction> exec;
            if (SUCCEEDED(action->QueryInterface(IID_IExecAction, reinterpret_cast<void**>(&exec)))) {
                BstrGuard pathB(exePath.c_str());
                BstrGuard argsB(L"--minimized");
                exec->put_Path(pathB);
                exec->put_Arguments(argsB);
            }
        }
    }

    ComPtr<IRegisteredTask> registered;
    HRESULT hr = rootFolder->RegisterTaskDefinition(
        taskName,
        task.p,
        TASK_CREATE_OR_UPDATE,
        vEmpty,
        vEmpty,
        TASK_LOGON_INTERACTIVE_TOKEN,
        vEmpty,
        &registered);
    if (FAILED(hr)) {
        Logger::Warn("AutostartService", "RegisterTaskDefinition failed (requires Administrator privilege).");
        return false;
    }
    Logger::Info("AutostartService", "Elevated logon scheduled task registered.");
    return true;
}

} // namespace

bool AutostartService::IsElevatedTaskEnabled() {
    ComPtr<ITaskService> svc;
    if (FAILED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_ITaskService, reinterpret_cast<void**>(&svc)))) {
        return false;
    }
    VARIANT vEmpty{};
    VariantInit(&vEmpty);
    if (FAILED(svc->Connect(vEmpty, vEmpty, vEmpty, vEmpty))) return false;
    ComPtr<ITaskFolder> rootFolder;
    BstrGuard rootPath(L"\\");
    if (FAILED(svc->GetFolder(rootPath, &rootFolder))) return false;
    ComPtr<IRegisteredTask> regTask;
    BstrGuard taskName(kTaskName);
    return SUCCEEDED(rootFolder->GetTask(taskName, &regTask)) && static_cast<bool>(regTask);
}

bool AutostartService::IsEnabled() {
    return IsElevatedTaskEnabled() || IsRunKeyEnabled();
}

bool AutostartService::SetEnabled(bool enabled, bool elevatedTask) {
    if (!enabled) {
        SetRunKey(false);
        ConfigureScheduledTask(false, {});
        return true;
    }

    std::wstring exe = GetCurrentExePath();
    if (exe.empty()) return false;

    if (elevatedTask) {
        if (ConfigureScheduledTask(true, exe)) {
            SetRunKey(false); // 避免双重启动
            return true;
        }
        // 非管理员态注册计划任务失败时，安全降级为标准 Run 键并告知调用方
        SetRunKey(true);
        return false;
    } else {
        ConfigureScheduledTask(false, {});
        SetRunKey(true);
        return true;
    }
}

void AutostartService::SyncExecutablePathIfEnabled() {
    std::wstring exe = GetCurrentExePath();
    if (exe.empty()) return;

    if (IsElevatedTaskEnabled()) {
        ConfigureScheduledTask(true, exe);
    }

    if (!IsRunKeyEnabled()) return;
    std::wstring expected = L"\"" + exe + L"\" --minimized";
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKeyPath, 0, KEY_READ | KEY_SET_VALUE, &hKey) != ERROR_SUCCESS)
        return;

    wchar_t curBuf[MAX_PATH * 2]{};
    DWORD curSize = sizeof(curBuf);
    DWORD type = 0;
    if (RegQueryValueExW(hKey, kValueName, nullptr, &type, reinterpret_cast<BYTE*>(curBuf), &curSize) == ERROR_SUCCESS && type == REG_SZ) {
        if (_wcsicmp(curBuf, expected.c_str()) != 0) {
            RegSetValueExW(hKey, kValueName, 0, REG_SZ,
                reinterpret_cast<const BYTE*>(expected.c_str()),
                static_cast<DWORD>((expected.size() + 1) * sizeof(wchar_t)));
        }
    }
    RegCloseKey(hKey);
}

} // namespace tl
