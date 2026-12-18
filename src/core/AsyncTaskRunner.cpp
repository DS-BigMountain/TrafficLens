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
    if (running_.exchange(true)) return;
    stopRequested_.store(false);
    for (size_t i = 0; i < kLaneCount; ++i) {
        lanes_[i].worker = std::thread([this, i]() { WorkerLoop(i); });
    }
}

void AsyncTaskRunner::Stop() {
    if (!running_.exchange(false)) return;
    stopRequested_.store(true);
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
    if (!task || !running_.load() || stopRequested_.load()) return;
    size_t idx = static_cast<size_t>(lane);
    if (idx >= kLaneCount) idx = 0;
    {
        std::lock_guard<std::mutex> lock(lanes_[idx].mutex);
        if (stopRequested_.load()) return;
        lanes_[idx].queue.push_back(std::move(task));
    }
    lanes_[idx].cv.notify_one();
}

void AsyncTaskRunner::PostLatest(TaskLane lane, std::function<void()> task) {
    if (!task || !running_.load() || stopRequested_.load()) return;
    size_t idx = static_cast<size_t>(lane);
    if (idx >= kLaneCount) idx = 0;
    {
        std::lock_guard<std::mutex> lock(lanes_[idx].mutex);
        if (stopRequested_.load()) return;
        lanes_[idx].queue.clear();
        lanes_[idx].queue.push_back(std::move(task));
    }
    lanes_[idx].cv.notify_one();
}

void AsyncTaskRunner::WorkerLoop(size_t laneIndex) {
    // 为工作线程初始化多线程 COM 单元，供 Shell/MSIX/WMI/TaskScheduler 安全调用
    HRESULT comHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    auto& lane = lanes_[laneIndex];
    while (true) {
        std::function<void()> job;
        {
            std::unique_lock<std::mutex> lock(lane.mutex);
            lane.cv.wait(lock, [&]() {
                return stopRequested_.load() || !lane.queue.empty();
            });
            if (stopRequested_.load()) break;
            job = std::move(lane.queue.front());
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
