#include "AsyncTaskRunner.h"
#include "Logger.h"
#include <windows.h>
#include <objbase.h>

namespace tl {

AsyncTaskRunner::AsyncTaskRunner() = default;

AsyncTaskRunner::~AsyncTaskRunner() {
    Stop();
}

void AsyncTaskRunner::Start() {
    if (running_.exchange(true, std::memory_order_acq_rel)) return;
    stopRequested_.store(false, std::memory_order_release);
    for (size_t i = 0; i < kLaneCount; ++i) {
        lanes_[i].worker = std::thread([this, i]() { WorkerLoop(i); });
    }
}

void AsyncTaskRunner::Stop() {
    stopRequested_.store(true, std::memory_order_release);
    if (!running_.exchange(false, std::memory_order_acq_rel)) return;
    for (size_t i = 0; i < kLaneCount; ++i) {
        {
            std::lock_guard<std::mutex> lock(lanes_[i].mutex);
            lanes_[i].queue.clear();
        }
        lanes_[i].cv.notify_all();
    }
    for (size_t i = 0; i < kLaneCount; ++i) {
        if (lanes_[i].worker.joinable()) {
            lanes_[i].worker.join();
        }
    }
}

void AsyncTaskRunner::Post(TaskLane lane, std::function<void()> task) {
    if (!task || !running_.load(std::memory_order_acquire) || stopRequested_.load(std::memory_order_acquire)) return;
    size_t idx = static_cast<size_t>(lane);
    if (idx >= kLaneCount) idx = 0;
    {
        std::lock_guard<std::mutex> lock(lanes_[idx].mutex);
        if (stopRequested_.load(std::memory_order_acquire)) return;
        lanes_[idx].queue.push_back({ {}, std::move(task) });
    }
    lanes_[idx].cv.notify_one();
}

void AsyncTaskRunner::PostKeyedLatest(TaskLane lane, std::string key, std::function<void()> fn) {
    if (!fn || !running_.load(std::memory_order_acquire) || stopRequested_.load(std::memory_order_acquire)) return;
    size_t idx = static_cast<size_t>(lane);
    if (idx >= kLaneCount) idx = 0;
    {
        std::lock_guard<std::mutex> lock(lanes_[idx].mutex);
        if (stopRequested_.load(std::memory_order_acquire)) return;
        if (!key.empty()) {
            auto& q = lanes_[idx].queue;
            for (auto it = q.begin(); it != q.end();) {
                if (it->key == key) it = q.erase(it);
                else ++it;
            }
        }
        lanes_[idx].queue.push_back({ std::move(key), std::move(fn) });
    }
    lanes_[idx].cv.notify_one();
}

void AsyncTaskRunner::PostLatest(TaskLane lane, std::function<void()> task) {
    PostKeyedLatest(lane, "__default__", std::move(task));
}

void AsyncTaskRunner::WorkerLoop(size_t laneIndex) {
    // Icons 车道初始化 STA 以兼容 Shell 图标提取；其余车道使用 MTA
    DWORD coInit = (laneIndex == static_cast<size_t>(TaskLane::Icons))
        ? COINIT_APARTMENTTHREADED
        : COINIT_MULTITHREADED;
    HRESULT comHr = CoInitializeEx(nullptr, coInit);
    auto& lane = lanes_[laneIndex];
    while (true) {
        std::function<void()> job;
        {
            std::unique_lock<std::mutex> lock(lane.mutex);
            lane.cv.wait(lock, [&]() {
                return stopRequested_.load(std::memory_order_acquire) || !lane.queue.empty();
            });
            if (stopRequested_.load(std::memory_order_acquire)) break;
            job = std::move(lane.queue.front().fn);
            lane.queue.pop_front();
        }
        if (job) {
            try {
                job();
            } catch (const std::exception& ex) {
                Logger::Error("AsyncTaskRunner", std::string("Unhandled exception in worker lane: ") + ex.what());
            } catch (...) {
                Logger::Error("AsyncTaskRunner", "Unknown unhandled exception in worker lane.");
            }
        }
    }
    if (SUCCEEDED(comHr)) {
        CoUninitialize();
    }
}

} // namespace tl
