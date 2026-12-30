#pragma once

#include <windows.h>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace tl {

// 严格解析 HTTP 响应状态行（校验 "HTTP/" 前缀及完整 3 位数字状态码），失败返回 -1
int ParseHttpStatusCode(std::string_view statusLine) noexcept;

// 清理 HTTP 请求头值（去除首尾空白并剥离所有 CR/LF/NUL 防止请求头注入）
std::string SanitizeHeaderValue(std::string_view raw);

// RFC 3986 URL 百分号编码（适用于 query 参数与路径段）
std::string UrlEncode(std::string_view raw);

bool TryDecodeCompleteHttpChunked(std::string_view body, std::string& out);

struct TcpHttpRequest {
    std::string host;
    int port = 0;
    std::string method = "GET";
    std::string path = "/";
    std::string bearerSecret;
    int connectTimeoutMs = 3000;
    int ioTimeoutMs = 4000;
    size_t maxResponseBytes = 32ULL * 1024ULL * 1024ULL;
};

struct TcpHttpResponse {
    int statusCode = -1;
    std::string statusLine;
    std::string body;
};

bool ExecuteTcpHttpRequest(
    const TcpHttpRequest& req,
    TcpHttpResponse& outResp,
    std::string& outErr,
    const std::atomic<bool>* stopFlag = nullptr,
    HANDLE stopEvent = nullptr);

// 复用单事件对象的 OVERLAPPED 异步命名管道会话，避免每次读写重复 CreateEventW/CloseHandle
class NamedPipeSession {
public:
    NamedPipeSession() = default;
    ~NamedPipeSession();

    NamedPipeSession(const NamedPipeSession&) = delete;
    NamedPipeSession& operator=(const NamedPipeSession&) = delete;

    bool Open(
        const std::string& pipeName,
        DWORD waitTimeoutMs = 1200,
        uint32_t* outServerPid = nullptr,
        DWORD* outLastError = nullptr,
        HANDLE stopEvent = nullptr,
        const std::atomic<bool>* stopFlag = nullptr);
    void Close();

    bool IsOpen() const noexcept { return hPipe_ != INVALID_HANDLE_VALUE; }
    uint32_t ServerPid() const noexcept { return serverPid_; }

    bool WriteAll(
        const void* data,
        size_t len,
        HANDLE stopEvent,
        DWORD timeoutMs,
        const std::atomic<bool>* stopFlag = nullptr);
    // 返回 >0 字节数，0=EOF/管道关闭，-1=错误，-2=超时或取消
    int ReadSome(
        void* buf,
        size_t maxLen,
        HANDLE stopEvent,
        DWORD timeoutMs,
        const std::atomic<bool>* stopFlag = nullptr);

private:
    HANDLE hPipe_ = INVALID_HANDLE_VALUE;
    HANDLE ioEvt_ = nullptr;
    uint32_t serverPid_ = 0;
};

enum class WsTransportKind : int {
    NamedPipe = 0,
    Tcp = 1
};

enum class WsUpgradeMode : int {
    Failed = 0,
    WebSocket = 1,
    HttpStream = 2,
    HttpChunked = 3
};

struct WsConnectOptions {
    WsTransportKind transport = WsTransportKind::NamedPipe;
    std::string pipeName;
    std::string host;
    int port = 0;
    std::string path;
    std::string bearerSecret;
    bool appendTokenQueryOnTcp = true;
    bool allowHttp200Fallback = false;
    int connectTimeoutMs = 3000;
    int handshakeTimeoutMs = 3000;
};

struct WsLoopOptions {
    int readTimeoutMs = 5000;
    int maxConsecutiveIdleTimeouts = 6; // 0 = 无限空闲容忍（适用于静默日志流）
    size_t maxMessageBytes = 32ULL * 1024ULL * 1024ULL;
    std::function<bool()> shouldContinue;
    std::function<void(const std::string&)> onTextMessage;
    std::function<void()> onIdleTimeout;
};

// 统一 RFC 6455 WebSocket（及可选 HTTP 200 流式回退）客户端：支持命名管道 OVERLAPPED 与非阻塞 TCP WSAPoll
class WsClient {
public:
    WsClient(const std::atomic<bool>& stopFlag, HANDLE stopEvent = nullptr);
    ~WsClient();

    WsClient(const WsClient&) = delete;
    WsClient& operator=(const WsClient&) = delete;

    WsUpgradeMode Connect(const WsConnectOptions& opts);
    void RunLoop(const WsLoopOptions& opts);
    void Close();

    WsUpgradeMode Mode() const noexcept { return mode_; }
    uint32_t ServerPid() const noexcept { return pipe_.ServerPid(); }

private:
    const std::atomic<bool>& stopFlag_;
    HANDLE stopEvent_ = nullptr;

    WsTransportKind transport_ = WsTransportKind::NamedPipe;
    WsUpgradeMode mode_ = WsUpgradeMode::Failed;
    NamedPipeSession pipe_;
    uintptr_t sock_ = static_cast<uintptr_t>(~0ULL);

    std::string leftover_;
    size_t leftoverPos_ = 0;

    bool WriteAll(const void* data, size_t len, int timeoutMs);
    int ReadSome(void* buf, size_t maxLen, int timeoutMs);
    bool ReadExactBuffered(void* dst, size_t need, int timeoutMs, bool allowIdleTimeout, bool& outIdleTimeout);

    void RunWsFrameLoop(const WsLoopOptions& opts);
    void RunHttpLineLoop(const WsLoopOptions& opts);
};

} // namespace tl
