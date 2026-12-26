#include "AutostartService.h"
#include "../core/Logger.h"
#include <windows.h>
#include <oleauto.h>
#include <taskschd.h>
#include <string>
#include <vector>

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
    DWORD cap = MAX_PATH;
    while (cap <= 32768) {
        std::vector<wchar_t> buf(cap, L'\0');
        DWORD len = GetModuleFileNameW(nullptr, buf.data(), cap);
        if (len == 0) return {};
        if (len < cap - 1 && GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            return std::wstring(buf.data(), len);
        }
        cap *= 2;
    }
    return {};
}

std::wstring GetCurrentUserQualifiedName() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    std::wstring result;
    if (needed > 0) {
        std::vector<uint8_t> buf(needed);
        if (GetTokenInformation(token, TokenUser, buf.data(), needed, &needed)) {
            auto* tu = reinterpret_cast<const TOKEN_USER*>(buf.data());
            wchar_t name[256]{};
            wchar_t dom[256]{};
            DWORD nLen = 256, dLen = 256;
            SID_NAME_USE use = SidTypeUnknown;
            if (LookupAccountSidW(nullptr, tu->User.Sid, name, &nLen, dom, &dLen, &use)) {
                if (dLen > 0) result = std::wstring(dom, dLen) + L"\\" + std::wstring(name, nLen);
                else result = std::wstring(name, nLen);
            }
        }
    }
    CloseHandle(token);
    return result;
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

bool SetRunKey(bool enabled) {
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kRunKeyPath, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hKey, nullptr) != ERROR_SUCCESS)
        return false;
    bool ok = false;
    if (enabled) {
        std::wstring exe = GetCurrentExePath();
        if (!exe.empty()) {
            std::wstring val = L"\"" + exe + L"\" --minimized";
            ok = (RegSetValueExW(hKey, kValueName, 0, REG_SZ,
                reinterpret_cast<const BYTE*>(val.c_str()),
                static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS);
        }
    } else {
        LSTATUS st = RegDeleteValueW(hKey, kValueName);
        ok = (st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND);
    }
    RegCloseKey(hKey);
    return ok;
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

    std::wstring currentUser = GetCurrentUserQualifiedName();
    ComPtr<IPrincipal> principal;
    if (SUCCEEDED(task->get_Principal(&principal))) {
        if (!currentUser.empty()) {
            BstrGuard userB(currentUser.c_str());
            principal->put_UserId(userB);
        }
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
                if (!currentUser.empty()) {
                    BstrGuard userB(currentUser.c_str());
                    logonTrig->put_UserId(userB);
                }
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

bool QueryElevatedTaskInfo(bool& outEnabled, std::wstring& outExePath) {
    outEnabled = false;
    outExePath.clear();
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
    if (FAILED(rootFolder->GetTask(taskName, &regTask)) || !regTask) return false;

    VARIANT_BOOL enabled = VARIANT_FALSE;
    if (SUCCEEDED(regTask->get_Enabled(&enabled))) {
        outEnabled = (enabled == VARIANT_TRUE);
    }
    ComPtr<ITaskDefinition> def;
    if (SUCCEEDED(regTask->get_Definition(&def)) && def) {
        ComPtr<IActionCollection> actions;
        if (SUCCEEDED(def->get_Actions(&actions)) && actions) {
            ComPtr<IAction> act;
            if (SUCCEEDED(actions->get_Item(1, &act)) && act) {
                ComPtr<IExecAction> exec;
                if (SUCCEEDED(act->QueryInterface(IID_IExecAction, reinterpret_cast<void**>(&exec))) && exec) {
                    BSTR p = nullptr;
                    if (SUCCEEDED(exec->get_Path(&p)) && p) {
                        outExePath.assign(p, SysStringLen(p));
                        SysFreeString(p);
                    }
                }
            }
        }
    }
    return true;
}

} // namespace

bool AutostartService::IsElevatedTaskEnabled() {
    bool enabled = false;
    std::wstring path;
    return QueryElevatedTaskInfo(enabled, path) && enabled;
}

bool AutostartService::IsEnabled() {
    return IsElevatedTaskEnabled() || IsRunKeyEnabled();
}

bool AutostartService::SetEnabled(bool enabled, bool elevatedTask) {
    if (!enabled) {
        bool runOk = SetRunKey(false);
        bool taskOk = ConfigureScheduledTask(false, {});
        return runOk && taskOk;
    }

    std::wstring exe = GetCurrentExePath();
    if (exe.empty()) return false;

    if (elevatedTask) {
        if (ConfigureScheduledTask(true, exe)) {
            SetRunKey(false);
            return true;
        }
        return false;
    } else {
        if (!ConfigureScheduledTask(false, {})) {
            return false;
        }
        return SetRunKey(true);
    }
}

void AutostartService::SyncExecutablePathIfEnabled() {
    std::wstring exe = GetCurrentExePath();
    if (exe.empty()) return;

    bool taskEnabled = false;
    std::wstring taskExePath;
    if (QueryElevatedTaskInfo(taskEnabled, taskExePath) && taskEnabled) {
        if (_wcsicmp(taskExePath.c_str(), exe.c_str()) != 0) {
            ConfigureScheduledTask(true, exe);
        }
    }

    if (!IsRunKeyEnabled()) return;
    std::wstring expected = L"\"" + exe + L"\" --minimized";
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKeyPath, 0, KEY_READ | KEY_SET_VALUE, &hKey) != ERROR_SUCCESS)
        return;

    DWORD curSize = 0;
    DWORD type = 0;
    if (RegQueryValueExW(hKey, kValueName, nullptr, &type, nullptr, &curSize) == ERROR_SUCCESS &&
        type == REG_SZ && curSize > 0 && curSize <= 65536) {
        std::vector<wchar_t> curBuf((curSize / sizeof(wchar_t)) + 2, L'\0');
        DWORD readBytes = curSize;
        if (RegQueryValueExW(hKey, kValueName, nullptr, &type, reinterpret_cast<BYTE*>(curBuf.data()), &readBytes) == ERROR_SUCCESS) {
            curBuf[readBytes / sizeof(wchar_t)] = L'\0';
            if (_wcsicmp(curBuf.data(), expected.c_str()) != 0) {
                RegSetValueExW(hKey, kValueName, 0, REG_SZ,
                    reinterpret_cast<const BYTE*>(expected.c_str()),
                    static_cast<DWORD>((expected.size() + 1) * sizeof(wchar_t)));
            }
        }
    }
    RegCloseKey(hKey);
}

} // namespace tl
