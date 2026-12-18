#pragma once

namespace tl {

class AutostartService {
public:
    static bool IsEnabled();
    static bool IsElevatedTaskEnabled();

    // elevatedTask = true 时通过 Windows 任务计划程序创建最高权限静默登录任务（需当前为管理员）；
    // elevatedTask = false 时使用 HKCU\...\Run 标准用户自启。
    static bool SetEnabled(bool enabled, bool elevatedTask = false);
    static void SyncExecutablePathIfEnabled();
};

} // namespace tl
