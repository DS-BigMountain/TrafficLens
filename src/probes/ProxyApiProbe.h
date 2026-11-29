#pragma once

#include "../common/Types.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>

namespace tl {

class ProxyApiProbe {
public:
    using SnapshotCallback = std::function<void(ProbeSnapshot)>;

    ProxyApiProbe(
        std::function<AppConfig()> configProvider,
        std::function<bool()> isUiActiveProvider,
        SnapshotCallback callback);
    ~ProxyApiProbe();

    void Start();
    void Stop();

    bool IsRunning() const { return running_.load(); }
    std::string StatusText() const;

    static std::pair<bool, std::string> TestConnection(const AppConfig& config);
    static std::string DiscoverPipeName();

private:
    std::function<AppConfig()> configProvider_;
    std::function<bool()> isUiActiveProvider_;
    SnapshotCallback callback_;

    std::atomic<bool> running_{ false };
    std::atomic<bool> stopRequested_{ false };
    std::thread worker_;
    std::mutex sleepMutex_;
    std::condition_variable sleepCv_;

    mutable std::mutex statusMutex_;
    std::string statusText_ = "未启动";

    std::string activePipeName_;
    bool bootstrapped_ = false;
    std::unordered_map<std::string, BytePair> prevState_;
    std::chrono::steady_clock::time_point lastPollTime_;

    void SetStatus(std::string s);
    void PollLoop();
    void ResetState(const std::string& status);
    void PublishDisconnected();
    void ProcessConnectionsPayload(const std::string& jsonBytes, const std::string& endpointLabel, bool buildLiveRows);
    void WaitInterruptible(int milliseconds);

    static bool QueryNamedPipe(const std::string& pipeName, const std::string& path, std::string& outBody, std::string& outErr);
    static bool QueryTcpHttp(const std::string& host, int port, const std::string& secret, const std::string& path, std::string& outBody, std::string& outErr);
    static std::string DecodeChunked(std::string_view body);
    static std::string ShortPipeName(const std::string& pipeName);
};

} // namespace tl
