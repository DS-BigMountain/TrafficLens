#pragma once

#include "../core/AsyncTaskRunner.h"
#include <windows.h>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace tl {

// 独立进程图标后台提取与 LRU 缓存服务（支持 PE、MSIX 清单资产与同目录回退），
// 彻底从 UI 层剥离，完全通过 AsyncTaskRunner 受控线程调度，杜绝分离线程 UAF。
class ProcessIconService {
public:
    explicit ProcessIconService(AsyncTaskRunner& runner);
    ~ProcessIconService();

    ProcessIconService(const ProcessIconService&) = delete;
    ProcessIconService& operator=(const ProcessIconService&) = delete;

    void SetIconSizePx(int iconPx);
    void SetReadyCallback(std::function<void()> onIconsReady);

    // 查表返回已缓存 HICON；若未命中则入队异步提取并返回 nullptr
    HICON LookupOrQueue(const std::string& processName);

    void DrainRetiredIcons();
    void ClearCache();

private:
    struct Entry {
        HICON icon = nullptr;
        uint64_t pathVersion = 0;
        std::chrono::steady_clock::time_point retryAfter{};
        uint64_t lastUsedSeq = 0;
    };

    AsyncTaskRunner& runner_;
    LifecycleGuard lifecycle_;

    mutable std::mutex mutex_;
    int iconPx_ = 16;
    uint64_t lruSeq_ = 0;
    uint64_t generation_ = 0;
    bool workerScheduled_ = false;
    std::function<void()> onReady_;
    std::unordered_map<std::string, Entry> cache_;
    std::unordered_set<std::string> pending_;
    std::vector<HICON> retiredIcons_;

    void ScheduleBatchLocked();
    void RunBatch(std::shared_ptr<LifecycleGuard::Token> token);
    void EvictIfNeededLocked();
};

} // namespace tl
