#pragma once

namespace tl {

class AutostartService {
public:
    static bool IsEnabled();
    static void SetEnabled(bool enabled);
    static void SyncExecutablePathIfEnabled();
};

} // namespace tl
