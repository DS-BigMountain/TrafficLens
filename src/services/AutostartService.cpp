#include "AutostartService.h"
#include <windows.h>
#include <string>

namespace tl {

namespace {

constexpr wchar_t kRunKeyPath[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kValueName[] = L"TrafficLens";

std::wstring GetCurrentExePath() {
    wchar_t buf[MAX_PATH]{};
    DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    return len > 0 ? std::wstring(buf, len) : std::wstring();
}

} // namespace

bool AutostartService::IsEnabled() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKeyPath, 0, KEY_READ, &hKey) != ERROR_SUCCESS)
        return false;
    DWORD type = 0;
    DWORD size = 0;
    bool ok = (RegQueryValueExW(hKey, kValueName, nullptr, &type, nullptr, &size) == ERROR_SUCCESS && size > sizeof(wchar_t));
    RegCloseKey(hKey);
    return ok;
}

void AutostartService::SetEnabled(bool enabled) {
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

void AutostartService::SyncExecutablePathIfEnabled() {
    if (!IsEnabled()) return;
    std::wstring exe = GetCurrentExePath();
    if (exe.empty()) return;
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
