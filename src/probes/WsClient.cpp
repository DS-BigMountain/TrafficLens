#include "WsClient.h"
#include "../common/StringUtil.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace tl {

static_assert(sizeof(SOCKET) == sizeof(uintptr_t), "SOCKET width mismatch");

namespace {

SOCKET ToSocket(uintptr_t raw) noexcept {
    return static_cast<SOCKET>(raw);
}

uintptr_t FromSocket(SOCKET s) noexcept {
    return static_cast<uintptr_t>(s);
}

constexpr uintptr_t kInvalidSockVal = static_cast<uintptr_t>(INVALID_SOCKET);

bool IsStopSignaled(const std::atomic<bool>* stopFlag, HANDLE stopEvent) noexcept {
    if (stopFlag && stopFlag->load(std::memory_order_acquire)) return true;
    if (stopEvent && WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0) return true;
    return false;
}

int RemainingMs(std::chrono::steady_clock::time_point deadline) noexcept {
    auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return 0;
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    return ms > 0 ? static_cast<int>(std::min<int64_t>(ms, 600000)) : 0;
}

SOCKET ConnectTcpInterruptible(
    const std::string& rawHost,
    int port,
    int timeoutMs,
    const std::atomic<bool>* stopFlag,
    HANDLE stopEvent = nullptr) {
    if (IsStopSignaled(stopFlag, stopEvent)) return INVALID_SOCKET;
    std::string host = SanitizeHeaderValue(rawHost);
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        host = host.substr(1, host.size() - 2);
    }
    if (host.empty() || port <= 0 || port > 65535) return INVALID_SOCKET;

    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    addrinfo* res = nullptr;
    std::string portStr = std::to_string(port);
    if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0 || !res) return INVALID_SOCKET;

    SOCKET sock = INVALID_SOCKET;
    for (addrinfo* p = res; p != nullptr && !IsStopSignaled(stopFlag, stopEvent); p = p->ai_next) {
        SOCKET s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        int rc = connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen));
        if (rc == 0) {
            sock = s;
            break;
        }
        if (WSAGetLastError() == WSAEWOULDBLOCK) {
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(100, timeoutMs));
            bool connected = false;
            while (!IsStopSignaled(stopFlag, stopEvent)) {
                int rem = RemainingMs(deadline);
                if (rem <= 0) break;
                WSAPOLLFD pfd{};
                pfd.fd = s;
                pfd.events = POLLWRNORM;
                int slice = std::min(150, rem);
                int pr = WSAPoll(&pfd, 1, slice);
                if (pr > 0) {
                    int soErr = 0;
                    int soLen = sizeof(soErr);
                    if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &soLen) == 0 && soErr == 0 &&
                        !(pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
                        connected = true;
                    }
                    break;
                }
                if (pr < 0) break;
            }
            if (connected) {
                sock = s;
                break;
            }
        }
        closesocket(s);
    }
    freeaddrinfo(res);
    return sock;
}

bool TcpWriteAllInterruptible(
    SOCKET s,
    const void* data,
    size_t len,
    const std::atomic<bool>* stopFlag,
    int timeoutMs,
    HANDLE stopEvent = nullptr) {
    const char* ptr = static_cast<const char*>(data);
    size_t sent = 0;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(100, timeoutMs));
    while (sent < len && !IsStopSignaled(stopFlag, stopEvent)) {
        int n = send(s, ptr + sent, static_cast<int>(std::min<size_t>(len - sent, 65536)), 0);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(100, timeoutMs));
            continue;
        }
        if (n < 0 && WSAGetLastError() == WSAEWOULDBLOCK) {
            int rem = RemainingMs(deadline);
            if (rem <= 0) return false;
            WSAPOLLFD pfd{};
            pfd.fd = s;
            pfd.events = POLLWRNORM;
            int slice = std::min(150, rem);
            int pr = WSAPoll(&pfd, 1, slice);
            if (pr < 0 || (pr > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)))) return false;
            continue;
        }
        return false;
    }
    return sent == len;
}

// 返回 >0 字节数，0=EOF，-1=错误，-2=超时或取消
int TcpReadSomeInterruptible(
    SOCKET s,
    void* buf,
    size_t maxLen,
    const std::atomic<bool>* stopFlag,
    int timeoutMs,
    HANDLE stopEvent = nullptr) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(100, timeoutMs));
    while (!IsStopSignaled(stopFlag, stopEvent)) {
        int n = recv(s, static_cast<char*>(buf), static_cast<int>(std::min<size_t>(maxLen, 65536)), 0);
        if (n > 0) return n;
        if (n == 0) return 0;
        if (WSAGetLastError() != WSAEWOULDBLOCK) return -1;
        int rem = RemainingMs(deadline);
        if (rem <= 0) return -2;
        WSAPOLLFD pfd{};
        pfd.fd = s;
        pfd.events = POLLRDNORM;
        int slice = std::min(150, rem);
        int pr = WSAPoll(&pfd, 1, slice);
        if (pr < 0) return -1;
        if (pr > 0 && (pfd.revents & POLLNVAL)) return -1;
        if (pr > 0 && (pfd.revents & (POLLRDNORM | POLLHUP))) {
            int n2 = recv(s, static_cast<char*>(buf), static_cast<int>(std::min<size_t>(maxLen, 65536)), 0);
            if (n2 >= 0) return n2;
            if (WSAGetLastError() != WSAEWOULDBLOCK) return -1;
        } else if (pr > 0 && (pfd.revents & POLLERR)) {
            return -1;
        }
    }
    return -2;
}

std::vector<uint8_t> BuildMaskedPongFrame(const std::string& payload) {
    size_t plen = std::min<size_t>(payload.size(), 125); // RFC 6455 control frame max 125 bytes
    uint8_t mask[4] = { 0x12u, 0x34u, 0x56u, 0x78u };
    std::vector<uint8_t> out;
    out.reserve(6 + plen);
    out.push_back(0x8Au);
    out.push_back(static_cast<uint8_t>(0x80u | plen));
    out.insert(out.end(), mask, mask + 4);
    for (size_t i = 0; i < plen; ++i) {
        out.push_back(static_cast<uint8_t>(static_cast<uint8_t>(payload[i]) ^ mask[i & 3]));
    }
    return out;
}

struct ChunkedStreamDecoder {
    enum class State { SizeLine, Data, DataCrlf, Done };
    State state = State::SizeLine;
    size_t remaining = 0;
    size_t maxChunkBytes = 32ULL * 1024ULL * 1024ULL;
    size_t maxOutputBytes = 32ULL * 1024ULL * 1024ULL;
    std::string raw;

    bool Feed(std::string_view data, std::string& outDecoded) {
        raw.append(data.data(), data.size());
        while (state != State::Done) {
            if (state == State::SizeLine) {
                size_t crlf = raw.find("\r\n");
                if (crlf == std::string::npos) {
                    if (raw.size() > 4096) return false;
                    break;
                }
                std::string line = raw.substr(0, crlf);
                raw.erase(0, crlf + 2);
                size_t semi = line.find(';');
                if (semi != std::string::npos) line.resize(semi);
                line = TrimAscii(line);
                if (line.empty() || !std::isxdigit(static_cast<unsigned char>(line.front()))) return false;
                errno = 0;
                char* ep = nullptr;
                unsigned long long sz = std::strtoull(line.c_str(), &ep, 16);
                if (errno == ERANGE || !ep || ep == line.c_str() || *ep != '\0' || sz > maxChunkBytes) return false;
                remaining = static_cast<size_t>(sz);
                if (remaining == 0) {
                    state = State::Done;
                    break;
                }
                state = State::Data;
            } else if (state == State::Data) {
                if (raw.empty()) break;
                size_t take = std::min(remaining, raw.size());
                if (outDecoded.size() + take > maxOutputBytes) return false;
                outDecoded.append(raw.data(), take);
                raw.erase(0, take);
                remaining -= take;
                if (remaining == 0) state = State::DataCrlf;
            } else if (state == State::DataCrlf) {
                if (raw.size() < 2) break;
                if (raw[0] != '\r' || raw[1] != '\n') return false;
                raw.erase(0, 2);
                state = State::SizeLine;
            }
        }
        return true;
    }
};

void ParseHttpResponseHeaders(
    std::string_view headerBlock,
    bool& outIsChunked,
    int64_t& outContentLength) {
    outIsChunked = false;
    outContentLength = -1;
    size_t pos = headerBlock.find("\r\n");
    if (pos == std::string_view::npos) return;
    pos += 2;
    while (pos < headerBlock.size()) {
        size_t next = headerBlock.find("\r\n", pos);
        std::string_view line = (next == std::string_view::npos)
            ? headerBlock.substr(pos)
            : headerBlock.substr(pos, next - pos);
        pos = (next == std::string_view::npos) ? headerBlock.size() : (next + 2);
        size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        std::string name = TrimAscii(line.substr(0, colon));
        std::string val = TrimAscii(line.substr(colon + 1));
        if (EqualsIgnoreCase(name, "transfer-encoding")) {
            if (ContainsIgnoreCase(val, "chunked")) {
                outIsChunked = true;
            }
        } else if (EqualsIgnoreCase(name, "content-length")) {
            if (!val.empty() && std::isdigit(static_cast<unsigned char>(val.front()))) {
                errno = 0;
                char* ep = nullptr;
                long long cl = std::strtoll(val.c_str(), &ep, 10);
                if (errno != ERANGE && ep && ep != val.c_str() && *ep == '\0' && cl >= 0) {
                    outContentLength = cl;
                }
            }
        }
    }
    if (outIsChunked) {
        outContentLength = -1;
    }
}

} // namespace

int ParseHttpStatusCode(std::string_view statusLine) noexcept {
    if (statusLine.size() < 9 || statusLine.substr(0, 5) != "HTTP/") return -1;
    size_t sp = statusLine.find(' ', 5);
    if (sp == std::string_view::npos) return -1;
    while (sp < statusLine.size() && statusLine[sp] == ' ') ++sp;
    if (sp + 3 > statusLine.size()) return -1;
    char d0 = statusLine[sp];
    char d1 = statusLine[sp + 1];
    char d2 = statusLine[sp + 2];
    if (d0 < '0' || d0 > '9' || d1 < '0' || d1 > '9' || d2 < '0' || d2 > '9') return -1;
    if (sp + 3 < statusLine.size()) {
        char next = statusLine[sp + 3];
        if (next != ' ' && next != '\t' && next != '\r') return -1;
    }
    return (d0 - '0') * 100 + (d1 - '0') * 10 + (d2 - '0');
}

std::string SanitizeHeaderValue(std::string_view raw) {
    std::string trimmed = TrimAscii(raw);
    std::string out;
    out.reserve(trimmed.size());
    for (char c : trimmed) {
        if (c == '\r' || c == '\n' || c == '\0') continue;
        out.push_back(c);
    }
    return out;
}

std::string UrlEncode(std::string_view raw) {
    std::string out;
    out.reserve(raw.size() * 3);
    static constexpr char kHex[] = "0123456789ABCDEF";
    for (unsigned char c : raw) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0x0F]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
    return out;
}

bool TryDecodeCompleteHttpChunked(std::string_view body, std::string& out) {
    out.clear();
    ChunkedStreamDecoder dec;
    if (!dec.Feed(body, out)) {
        out.clear();
        return false;
    }
    return dec.state == ChunkedStreamDecoder::State::Done;
}

bool ExecuteTcpHttpRequest(
    const TcpHttpRequest& req,
    TcpHttpResponse& outResp,
    std::string& outErr,
    const std::atomic<bool>* stopFlag,
    HANDLE stopEvent) {
    outResp = {};
    outErr.clear();

    if (IsStopSignaled(stopFlag, stopEvent)) {
        outErr = "Cancelled";
        return false;
    }

    std::string cleanHost = SanitizeHeaderValue(req.host);
    if (cleanHost.size() >= 2 && cleanHost.front() == '[' && cleanHost.back() == ']') {
        cleanHost = cleanHost.substr(1, cleanHost.size() - 2);
    }
    if (cleanHost.empty() || req.port <= 0 || req.port > 65535) {
        outErr = "Invalid HTTP endpoint";
        return false;
    }

    SOCKET s = ConnectTcpInterruptible(cleanHost, req.port, req.connectTimeoutMs, stopFlag, stopEvent);
    if (s == INVALID_SOCKET) {
        outErr = IsStopSignaled(stopFlag, stopEvent)
            ? "Cancelled"
            : ("Connect failed (" + cleanHost + ":" + std::to_string(req.port) + ")");
        return false;
    }
    struct SocketGuard {
        SOCKET sock = INVALID_SOCKET;
        ~SocketGuard() {
            if (sock != INVALID_SOCKET) closesocket(sock);
        }
    } guard{ s };

    std::string hostHeader = (cleanHost.find(':') != std::string::npos)
        ? ("[" + cleanHost + "]:" + std::to_string(req.port))
        : (cleanHost + ":" + std::to_string(req.port));
    std::string cleanMethod = SanitizeHeaderValue(req.method);
    if (cleanMethod.empty()) cleanMethod = "GET";
    std::string cleanPath = SanitizeHeaderValue(req.path);
    if (cleanPath.empty()) cleanPath = "/";
    std::string cleanSecret = SanitizeHeaderValue(req.bearerSecret);

    std::string wire =
        cleanMethod + " " + cleanPath + " HTTP/1.1\r\n"
        "Host: " + hostHeader + "\r\n"
        "User-Agent: TrafficLens\r\n"
        "Connection: close\r\n";
    if (!cleanSecret.empty()) {
        wire += "Authorization: Bearer " + cleanSecret + "\r\n";
    }
    wire += "\r\n";

    if (!TcpWriteAllInterruptible(s, wire.data(), wire.size(), stopFlag, req.ioTimeoutMs, stopEvent)) {
        outErr = IsStopSignaled(stopFlag, stopEvent) ? "Cancelled" : "HTTP write timeout/error";
        return false;
    }

    const size_t maxBytes = std::max<size_t>(req.maxResponseBytes, 4096);
    std::string raw;
    raw.reserve(32768);
    char buf[16384];
    size_t headerEnd = std::string::npos;
    bool isChunked = false;
    int64_t contentLength = -1;
    bool noBodyResponse = false;
    bool readErrorOrTimeout = false;
    ChunkedStreamDecoder chunkDec;
    chunkDec.maxChunkBytes = maxBytes;
    chunkDec.maxOutputBytes = maxBytes;
    std::string decodedChunked;

    while (!IsStopSignaled(stopFlag, stopEvent)) {
        int r = TcpReadSomeInterruptible(s, buf, sizeof(buf), stopFlag, req.ioTimeoutMs, stopEvent);
        if (r == 0) break;
        if (r < 0) {
            readErrorOrTimeout = true;
            break;
        }

        if (headerEnd == std::string::npos) {
            raw.append(buf, static_cast<size_t>(r));
            headerEnd = raw.find("\r\n\r\n");
            if (headerEnd == std::string::npos) {
                if (raw.size() > 65536) {
                    outErr = "HTTP header exceeded limit";
                    return false;
                }
                continue;
            }
            std::string_view hdr(raw.data(), headerEnd);
            size_t stEnd = hdr.find("\r\n");
            std::string_view statusLine = (stEnd == std::string_view::npos) ? hdr : hdr.substr(0, stEnd);
            outResp.statusLine.assign(statusLine.data(), statusLine.size());
            outResp.statusCode = ParseHttpStatusCode(statusLine);
            if (outResp.statusCode < 0) {
                outErr = "Invalid HTTP status line";
                return false;
            }
            ParseHttpResponseHeaders(hdr, isChunked, contentLength);
            noBodyResponse = (outResp.statusCode == 204 || outResp.statusCode == 304 ||
                              (outResp.statusCode >= 100 && outResp.statusCode < 200) ||
                              EqualsIgnoreCase(cleanMethod, "HEAD"));
            if (noBodyResponse) break;

            std::string_view initBody(raw.data() + headerEnd + 4, raw.size() - (headerEnd + 4));
            if (isChunked) {
                if (!initBody.empty() && !chunkDec.Feed(initBody, decodedChunked)) {
                    outErr = "Invalid chunked HTTP response";
                    return false;
                }
                raw.resize(headerEnd + 4);
                if (chunkDec.state == ChunkedStreamDecoder::State::Done) break;
            } else {
                if (initBody.size() > maxBytes) {
                    outErr = "HTTP body exceeded limit";
                    return false;
                }
                if (contentLength >= 0 && static_cast<int64_t>(initBody.size()) >= contentLength) {
                    break;
                }
            }
        } else if (isChunked) {
            if (!chunkDec.Feed(std::string_view(buf, static_cast<size_t>(r)), decodedChunked)) {
                outErr = "Invalid chunked HTTP response";
                return false;
            }
            if (chunkDec.state == ChunkedStreamDecoder::State::Done) break;
        } else {
            size_t currentBody = raw.size() - (headerEnd + 4);
            if (currentBody + static_cast<size_t>(r) > maxBytes) {
                outErr = "HTTP body exceeded limit";
                return false;
            }
            raw.append(buf, static_cast<size_t>(r));
            currentBody = raw.size() - (headerEnd + 4);
            if (contentLength >= 0 && static_cast<int64_t>(currentBody) >= contentLength) {
                break;
            }
        }
    }

    if (IsStopSignaled(stopFlag, stopEvent)) {
        outErr = "Cancelled";
        return false;
    }
    if (headerEnd == std::string::npos) {
        outErr = readErrorOrTimeout ? "HTTP read timeout/error" : "Missing HTTP header boundary";
        return false;
    }
    if (noBodyResponse) {
        outResp.body.clear();
        return true;
    }
    if (isChunked) {
        if (chunkDec.state != ChunkedStreamDecoder::State::Done) {
            outErr = readErrorOrTimeout ? "HTTP read timeout/error" : "Incomplete chunked HTTP response";
            return false;
        }
        outResp.body = std::move(decodedChunked);
        return true;
    }

    std::string_view bodyView(raw.data() + headerEnd + 4, raw.size() - (headerEnd + 4));
    if (contentLength >= 0) {
        if (static_cast<int64_t>(bodyView.size()) < contentLength) {
            outErr = readErrorOrTimeout ? "HTTP read timeout/error" : "Truncated HTTP response";
            return false;
        }
        outResp.body.assign(bodyView.data(), static_cast<size_t>(contentLength));
        return true;
    }
    if (readErrorOrTimeout) {
        outErr = "HTTP read timeout/error";
        return false;
    }
    outResp.body.assign(bodyView.data(), bodyView.size());
    return true;
}

// =========================================================================
// NamedPipeSession
// =========================================================================

NamedPipeSession::~NamedPipeSession() {
    Close();
}

bool NamedPipeSession::Open(
    const std::string& pipeName,
    DWORD waitTimeoutMs,
    uint32_t* outServerPid,
    DWORD* outLastError,
    HANDLE stopEvent,
    const std::atomic<bool>* stopFlag) {
    Close();

    std::wstring fullPipe = L"\\\\.\\pipe\\" + Utf8ToWide(pipeName);
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(waitTimeoutMs);
    HANDLE hPipe = INVALID_HANDLE_VALUE;
    DWORD lastErr = 0;

    while (true) {
        if (IsStopSignaled(stopFlag, stopEvent)) {
            if (outLastError) *outLastError = ERROR_OPERATION_ABORTED;
            return false;
        }

        hPipe = CreateFileW(
            fullPipe.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            nullptr);
        if (hPipe != INVALID_HANDLE_VALUE) {
            break;
        }

        lastErr = GetLastError();
        if (lastErr != ERROR_PIPE_BUSY) {
            if (outLastError) *outLastError = lastErr;
            return false;
        }

        int rem = RemainingMs(deadline);
        if (rem <= 0) {
            if (outLastError) *outLastError = ERROR_PIPE_BUSY;
            return false;
        }

        DWORD slice = static_cast<DWORD>(std::min(200, rem));
        if (!WaitNamedPipeW(fullPipe.c_str(), slice)) {
            DWORD werr = GetLastError();
            if (werr != ERROR_SEM_TIMEOUT) {
                if (outLastError) *outLastError = werr;
                return false;
            }
        }
    }

    HANDLE evt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!evt) {
        if (outLastError) *outLastError = GetLastError();
        CloseHandle(hPipe);
        return false;
    }

    hPipe_ = hPipe;
    ioEvt_ = evt;
    serverPid_ = 0;

    ULONG pid = 0;
    if (GetNamedPipeServerProcessId(hPipe_, &pid)) {
        serverPid_ = static_cast<uint32_t>(pid);
        if (outServerPid) *outServerPid = serverPid_;
    }
    return true;
}

void NamedPipeSession::Close() {
    if (hPipe_ != INVALID_HANDLE_VALUE) {
        CloseHandle(hPipe_);
        hPipe_ = INVALID_HANDLE_VALUE;
    }
    if (ioEvt_) {
        CloseHandle(ioEvt_);
        ioEvt_ = nullptr;
    }
    serverPid_ = 0;
}

bool NamedPipeSession::WriteAll(
    const void* data,
    size_t len,
    HANDLE stopEvent,
    DWORD timeoutMs,
    const std::atomic<bool>* stopFlag) {
    if (hPipe_ == INVALID_HANDLE_VALUE || !ioEvt_) return false;
    const uint8_t* ptr = static_cast<const uint8_t*>(data);
    size_t sent = 0;

    while (sent < len) {
        if (IsStopSignaled(stopFlag, stopEvent)) return false;
        ResetEvent(ioEvt_);
        OVERLAPPED ov{};
        ov.hEvent = ioEvt_;
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - sent, 65536));
        DWORD written = 0;
        if (!WriteFile(hPipe_, ptr + sent, chunk, &written, &ov)) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) return false;
            DWORD wr = WAIT_TIMEOUT;
            if (stopEvent) {
                HANDLE waits[2] = { ioEvt_, stopEvent };
                wr = WaitForMultipleObjects(2, waits, FALSE, timeoutMs);
            } else if (stopFlag) {
                auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
                while (true) {
                    if (stopFlag->load(std::memory_order_acquire)) {
                        wr = WAIT_OBJECT_0 + 1;
                        break;
                    }
                    int rem = RemainingMs(deadline);
                    if (rem <= 0) {
                        wr = WAIT_TIMEOUT;
                        break;
                    }
                    wr = WaitForSingleObject(ioEvt_, static_cast<DWORD>(std::min(200, rem)));
                    if (wr != WAIT_TIMEOUT) break;
                }
            } else {
                wr = WaitForSingleObject(ioEvt_, timeoutMs);
            }
            if (wr != WAIT_OBJECT_0) {
                CancelIoEx(hPipe_, &ov);
                GetOverlappedResult(hPipe_, &ov, &written, TRUE);
                return false;
            }
            if (!GetOverlappedResult(hPipe_, &ov, &written, FALSE) || written == 0) {
                return false;
            }
        }
        sent += written;
    }
    return true;
}

int NamedPipeSession::ReadSome(
    void* buf,
    size_t maxLen,
    HANDLE stopEvent,
    DWORD timeoutMs,
    const std::atomic<bool>* stopFlag) {
    if (hPipe_ == INVALID_HANDLE_VALUE || !ioEvt_) return -1;
    if (IsStopSignaled(stopFlag, stopEvent)) return -2;
    ResetEvent(ioEvt_);
    OVERLAPPED ov{};
    ov.hEvent = ioEvt_;
    DWORD bytesRead = 0;

    if (ReadFile(hPipe_, buf, static_cast<DWORD>(maxLen), &bytesRead, &ov)) {
        return static_cast<int>(bytesRead);
    }

    DWORD err = GetLastError();
    if (err == ERROR_IO_PENDING) {
        DWORD wr = WAIT_TIMEOUT;
        if (stopEvent) {
            HANDLE waits[2] = { ioEvt_, stopEvent };
            wr = WaitForMultipleObjects(2, waits, FALSE, timeoutMs);
        } else if (stopFlag) {
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
            while (true) {
                if (stopFlag->load(std::memory_order_acquire)) {
                    wr = WAIT_OBJECT_0 + 1;
                    break;
                }
                int rem = RemainingMs(deadline);
                if (rem <= 0) {
                    wr = WAIT_TIMEOUT;
                    break;
                }
                wr = WaitForSingleObject(ioEvt_, static_cast<DWORD>(std::min(200, rem)));
                if (wr != WAIT_TIMEOUT) break;
            }
        } else {
            wr = WaitForSingleObject(ioEvt_, timeoutMs);
        }
        if (wr == WAIT_OBJECT_0) {
            if (GetOverlappedResult(hPipe_, &ov, &bytesRead, FALSE)) {
                return static_cast<int>(bytesRead);
            }
            DWORD gorErr = GetLastError();
            if (gorErr == ERROR_MORE_DATA && bytesRead > 0) return static_cast<int>(bytesRead);
            return (gorErr == ERROR_BROKEN_PIPE) ? 0 : -1;
        }
        CancelIoEx(hPipe_, &ov);
        if (GetOverlappedResult(hPipe_, &ov, &bytesRead, TRUE) && bytesRead > 0) {
            return static_cast<int>(bytesRead);
        }
        DWORD gorErr = GetLastError();
        if (gorErr == ERROR_MORE_DATA && bytesRead > 0) return static_cast<int>(bytesRead);
        if (gorErr == ERROR_BROKEN_PIPE) return 0;
        return -2;
    }
    if (err == ERROR_MORE_DATA) {
        GetOverlappedResult(hPipe_, &ov, &bytesRead, TRUE);
        return static_cast<int>(bytesRead);
    }
    if (err == ERROR_BROKEN_PIPE) return 0;
    return -1;
}

// =========================================================================
// WsClient
// =========================================================================

WsClient::WsClient(const std::atomic<bool>& stopFlag, HANDLE stopEvent)
    : stopFlag_(stopFlag), stopEvent_(stopEvent), sock_(kInvalidSockVal) {}

WsClient::~WsClient() {
    Close();
}

void WsClient::Close() {
    pipe_.Close();
    if (sock_ != kInvalidSockVal) {
        closesocket(ToSocket(sock_));
        sock_ = kInvalidSockVal;
    }
    mode_ = WsUpgradeMode::Failed;
    leftover_.clear();
    leftoverPos_ = 0;
}

bool WsClient::WriteAll(const void* data, size_t len, int timeoutMs) {
    DWORD ms = static_cast<DWORD>(std::max(100, timeoutMs));
    if (transport_ == WsTransportKind::NamedPipe) {
        return pipe_.WriteAll(data, len, stopEvent_, ms, &stopFlag_);
    }
    if (sock_ == kInvalidSockVal) return false;
    return TcpWriteAllInterruptible(ToSocket(sock_), data, len, &stopFlag_, static_cast<int>(ms), stopEvent_);
}

int WsClient::ReadSome(void* buf, size_t maxLen, int timeoutMs) {
    DWORD ms = static_cast<DWORD>(std::max(100, timeoutMs));
    if (transport_ == WsTransportKind::NamedPipe) {
        return pipe_.ReadSome(buf, maxLen, stopEvent_, ms, &stopFlag_);
    }
    if (sock_ == kInvalidSockVal) return -1;
    return TcpReadSomeInterruptible(ToSocket(sock_), buf, maxLen, &stopFlag_, static_cast<int>(ms), stopEvent_);
}

bool WsClient::ReadExactBuffered(void* dst, size_t need, int timeoutMs, bool allowIdleTimeout, bool& outIdleTimeout) {
    outIdleTimeout = false;
    uint8_t* out = static_cast<uint8_t*>(dst);
    size_t got = 0;
    if (leftoverPos_ < leftover_.size()) {
        size_t avail = std::min(need, leftover_.size() - leftoverPos_);
        std::memcpy(out, leftover_.data() + leftoverPos_, avail);
        leftoverPos_ += avail;
        got += avail;
        if (leftoverPos_ >= leftover_.size()) {
            leftover_.clear();
            leftoverPos_ = 0;
        }
    }
    while (got < need) {
        int r = ReadSome(out + got, need - got, timeoutMs);
        if (r > 0) {
            got += static_cast<size_t>(r);
        } else if (r == -2 && allowIdleTimeout && got == 0 && !stopFlag_.load(std::memory_order_acquire)) {
            outIdleTimeout = true;
            return false;
        } else {
            return false;
        }
    }
    return true;
}

WsUpgradeMode WsClient::Connect(const WsConnectOptions& opts) {
    Close();
    transport_ = opts.transport;

    std::string hostHeader = "localhost";
    if (transport_ == WsTransportKind::NamedPipe) {
        if (!pipe_.Open(opts.pipeName, 1200, nullptr, nullptr, stopEvent_, &stopFlag_)) {
            return WsUpgradeMode::Failed;
        }
    } else {
        SOCKET s = ConnectTcpInterruptible(opts.host, opts.port, opts.connectTimeoutMs, &stopFlag_, stopEvent_);
        if (s == INVALID_SOCKET) return WsUpgradeMode::Failed;
        sock_ = FromSocket(s);

        std::string cleanHost = SanitizeHeaderValue(opts.host);
        if (cleanHost.size() >= 2 && cleanHost.front() == '[' && cleanHost.back() == ']') {
            cleanHost = cleanHost.substr(1, cleanHost.size() - 2);
        }
        if (cleanHost.find(':') != std::string::npos) {
            hostHeader = "[" + cleanHost + "]:" + std::to_string(opts.port);
        } else {
            hostHeader = cleanHost + ":" + std::to_string(opts.port);
        }
    }

    std::string cleanSecret = SanitizeHeaderValue(opts.bearerSecret);
    std::string reqPath = SanitizeHeaderValue(opts.path);
    if (transport_ == WsTransportKind::Tcp && opts.appendTokenQueryOnTcp && !cleanSecret.empty()) {
        reqPath += (reqPath.find('?') == std::string::npos) ? "?token=" : "&token=";
        reqPath += UrlEncode(cleanSecret);
    }

    std::string req =
        "GET " + reqPath + " HTTP/1.1\r\n"
        "Host: " + hostHeader + "\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n";
    if (!cleanSecret.empty()) {
        req += "Authorization: Bearer " + cleanSecret + "\r\n";
    }
    req += "\r\n";

    if (!WriteAll(req.data(), req.size(), opts.handshakeTimeoutMs)) {
        Close();
        return WsUpgradeMode::Failed;
    }

    std::string preBuf;
    preBuf.reserve(4096);
    char tmp[2048];
    size_t hdrEnd = std::string::npos;
    while (hdrEnd == std::string::npos && preBuf.size() < 16384) {
        int r = ReadSome(tmp, sizeof(tmp), opts.handshakeTimeoutMs);
        if (r <= 0) {
            Close();
            return WsUpgradeMode::Failed;
        }
        preBuf.append(tmp, static_cast<size_t>(r));
        hdrEnd = preBuf.find("\r\n\r\n");
    }
    if (hdrEnd == std::string::npos) {
        Close();
        return WsUpgradeMode::Failed;
    }

    std::string_view hdr(preBuf.data(), hdrEnd);
    size_t stEnd = hdr.find("\r\n");
    std::string_view statusLine = (stEnd == std::string_view::npos) ? hdr : hdr.substr(0, stEnd);
    int statusCode = ParseHttpStatusCode(statusLine);
    if (statusCode == 101) {
        mode_ = WsUpgradeMode::WebSocket;
    } else if (statusCode == 200 && opts.allowHttp200Fallback) {
        mode_ = ContainsIgnoreCase(hdr, "transfer-encoding: chunked")
            ? WsUpgradeMode::HttpChunked
            : WsUpgradeMode::HttpStream;
    } else {
        Close();
        return WsUpgradeMode::Failed;
    }

    leftover_ = preBuf.substr(hdrEnd + 4);
    leftoverPos_ = 0;
    return mode_;
}

void WsClient::RunLoop(const WsLoopOptions& opts) {
    if (mode_ == WsUpgradeMode::WebSocket) {
        RunWsFrameLoop(opts);
    } else if (mode_ == WsUpgradeMode::HttpStream || mode_ == WsUpgradeMode::HttpChunked) {
        RunHttpLineLoop(opts);
    }
}

void WsClient::RunWsFrameLoop(const WsLoopOptions& opts) {
    std::string msgBuf;
    msgBuf.reserve(16384);
    bool inTextMessage = false;
    int consecutiveTimeouts = 0;
    const int bodyTimeoutMs = std::max(opts.readTimeoutMs, 4000);

    while (!stopFlag_.load(std::memory_order_acquire)) {
        if (opts.shouldContinue && !opts.shouldContinue()) break;

        uint8_t hdr2[2]{};
        bool idleTimeout = false;
        if (!ReadExactBuffered(hdr2, 2, opts.readTimeoutMs, true, idleTimeout)) {
            if (idleTimeout) {
                if (opts.onIdleTimeout) opts.onIdleTimeout();
                if (opts.maxConsecutiveIdleTimeouts > 0 && ++consecutiveTimeouts >= opts.maxConsecutiveIdleTimeouts) {
                    break;
                }
                continue;
            }
            break;
        }
        consecutiveTimeouts = 0;

        bool fin = (hdr2[0] & 0x80u) != 0;
        uint8_t opcode = hdr2[0] & 0x0Fu;
        bool masked = (hdr2[1] & 0x80u) != 0;
        uint64_t payloadLen = hdr2[1] & 0x7Fu;
        bool dummyIdle = false;

        if (payloadLen == 126) {
            uint8_t ext[2]{};
            if (!ReadExactBuffered(ext, 2, bodyTimeoutMs, false, dummyIdle)) break;
            payloadLen = (static_cast<uint64_t>(ext[0]) << 8) | ext[1];
        } else if (payloadLen == 127) {
            uint8_t ext[8]{};
            if (!ReadExactBuffered(ext, 8, bodyTimeoutMs, false, dummyIdle)) break;
            payloadLen = 0;
            for (int i = 0; i < 8; ++i) payloadLen = (payloadLen << 8) | ext[i];
        }
        if (payloadLen > opts.maxMessageBytes) break;

        uint8_t maskKey[4]{};
        if (masked) {
            if (!ReadExactBuffered(maskKey, 4, bodyTimeoutMs, false, dummyIdle)) break;
        }

        std::string frame;
        frame.resize(static_cast<size_t>(payloadLen));
        if (payloadLen > 0 && !ReadExactBuffered(frame.data(), static_cast<size_t>(payloadLen), bodyTimeoutMs, false, dummyIdle)) {
            break;
        }
        if (masked) {
            for (size_t i = 0; i < frame.size(); ++i) {
                frame[i] = static_cast<char>(static_cast<uint8_t>(frame[i]) ^ maskKey[i & 3]);
            }
        }

        if (opcode == 0x8) {
            break; // Close
        } else if (opcode == 0x9) {
            auto pong = BuildMaskedPongFrame(frame);
            WriteAll(pong.data(), pong.size(), 1000);
            continue;
        } else if (opcode == 0xA) {
            continue; // Pong
        } else if (opcode == 0x2) {
            inTextMessage = false;
            msgBuf.clear();
            continue;
        } else if (opcode == 0x1 || (opcode == 0x0 && inTextMessage)) {
            if (opcode == 0x1) {
                msgBuf.clear();
                inTextMessage = true;
            }
            if (msgBuf.size() + frame.size() > opts.maxMessageBytes) break;
            msgBuf.append(frame);
            if (fin) {
                inTextMessage = false;
                if (!msgBuf.empty()) {
                    if (opts.onTextMessage) opts.onTextMessage(msgBuf);
                    msgBuf.clear();
                }
            }
        }
    }
}

void WsClient::RunHttpLineLoop(const WsLoopOptions& opts) {
    const bool isChunked = (mode_ == WsUpgradeMode::HttpChunked);
    std::string lineBuf;
    ChunkedStreamDecoder chunkDec;
    char readBuf[4096];
    int consecutiveTimeouts = 0;

    auto processLines = [&]() {
        size_t pos = 0;
        while (true) {
            size_t nl = lineBuf.find('\n', pos);
            if (nl == std::string::npos) break;
            std::string line = TrimAscii(std::string_view(lineBuf).substr(pos, nl - pos));
            pos = nl + 1;
            if (!line.empty() && opts.onTextMessage) {
                opts.onTextMessage(line);
            }
        }
        if (pos > 0) lineBuf.erase(0, pos);
        if (lineBuf.size() > 262144) lineBuf.clear();
    };

    if (leftoverPos_ < leftover_.size()) {
        std::string_view initView(leftover_.data() + leftoverPos_, leftover_.size() - leftoverPos_);
        if (isChunked) {
            if (!chunkDec.Feed(initView, lineBuf)) {
                leftover_.clear();
                leftoverPos_ = 0;
                return;
            }
        } else {
            lineBuf.assign(initView.data(), initView.size());
        }
        leftover_.clear();
        leftoverPos_ = 0;
        processLines();
    }

    while (!stopFlag_.load(std::memory_order_acquire) && (!isChunked || chunkDec.state != ChunkedStreamDecoder::State::Done)) {
        if (opts.shouldContinue && !opts.shouldContinue()) break;

        int r = ReadSome(readBuf, sizeof(readBuf), opts.readTimeoutMs);
        if (r > 0) {
            consecutiveTimeouts = 0;
            if (isChunked) {
                if (!chunkDec.Feed(std::string_view(readBuf, static_cast<size_t>(r)), lineBuf)) break;
            } else {
                lineBuf.append(readBuf, static_cast<size_t>(r));
            }
            processLines();
        } else if (r == -2 && !stopFlag_.load(std::memory_order_acquire)) {
            if (opts.onIdleTimeout) opts.onIdleTimeout();
            if (opts.maxConsecutiveIdleTimeouts > 0 && ++consecutiveTimeouts >= opts.maxConsecutiveIdleTimeouts) {
                break;
            }
        } else {
            break;
        }
    }
}

} // namespace tl
