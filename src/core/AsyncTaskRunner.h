#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace tl {

// 生命周期安全护卫：避免后台任务与目标对象析构产生 TOCTOU 释放后使用（UAF）竞态。
// 目标对象在析构前调用 Invalidate()，该函数在持有内部互斥锁的情况下将存活标志置否，
// 确保所有正在 WithAlive(...) 回调中的后台线程全部安全退出后方才返回。
class LifecycleGuard {
public:
    class Token {
    public:
        template <typename Fn>
        bool WithAlive(Fn&& fn) const {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!alive_) return false;
            fn();
            return true;
        }

        bool IsAlive() const {
            std::lock_guard<std::mutex> lock(mutex_);
            return alive_;
        }

        void Invalidate() {
            std::lock_guard<std::mutex> lock(mutex_);
            alive_ = false;
        }

    private:
        mutable std::mutex mutex_;
        bool alive_ = true;
    };

    LifecycleGuard() : token_(std::make_shared<Token>()) {}
    ~LifecycleGuard() { Invalidate(); }

    LifecycleGuard(const LifecycleGuard&) = delete;
    LifecycleGuard& operator=(const LifecycleGuard&) = delete;

    std::shared_ptr<Token> GetToken() const { return token_; }

    void Invalidate() {
        if (token_) token_->Invalidate();
    }

private:
    std::shared_ptr<Token> token_;
};

// 受控异步任务通道：彻底替代裸 std::thread::detach()，提供分车道有序调度与退出同步排空。
enum class TaskLane : int {
    Query = 0,       // SQLite 只读视图查询（最新覆盖语义）
    Maintenance = 1, // 导出 CSV / 备份 / 清理 / 路径解析 / 连接测试
    Icons = 2        // PE / MSIX 进程图标后台提取
};

class AsyncTaskRunner {
public:
    AsyncTaskRunner();
    ~AsyncTaskRunner();

    AsyncTaskRunner(const AsyncTaskRunner&) = delete;
    AsyncTaskRunner& operator=(const AsyncTaskRunner&) = delete;

    void Start();
    void Stop();

    // 投递普通 FIFO 任务至指定车道
    void Post(TaskLane lane, std::function<void()> task);

    // 投递按键去重的“仅保留最新”任务（仅替换同车道中具有相同 key 的排队任务，不影响无键或其他键任务）
    void PostKeyedLatest(TaskLane lane, std::string key, std::function<void()> fn);

    // 投递默认键“仅保留最新”任务（委托至 PostKeyedLatest(lane, "__default__", ...)）
    void PostLatest(TaskLane lane, std::function<void()> task);

    bool IsRunning() const { return running_.load(std::memory_order_acquire); }

private:
    struct QueuedTask {
        std::string key;
        std::function<void()> fn;
    };

    struct LaneState {
        std::mutex mutex;
        std::condition_variable cv;
        std::deque<QueuedTask> queue;
        std::thread worker;
    };

    static constexpr size_t kLaneCount = 3;
    LaneState lanes_[kLaneCount];
    std::atomic<bool> running_{ false };
    std::atomic<bool> stopRequested_{ false };

    void WorkerLoop(size_t laneIndex);
};

} // namespace tl
