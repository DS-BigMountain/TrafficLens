#include "ProxyApiProbe.h"
#include "../common/Json.h"
#include "../services/ProcessPathService.h"
#include <windows.h>
#include <winhttp.h>
#include <algorithm>
#include <cstring>
#include <vector>

namespace tl {

namespace {

bool IsBuiltinTarget(const std::string& outbound) {
    return EqualsIgnoreCase(outbound, "DIRECT") ||
           EqualsIgnoreCase(outbound, "REJECT") ||
           EqualsIgnoreCase(outbound, "REJECT-DROP") ||
           EqualsIgnoreCase(outbound, "PASS");
}

std::string GetJsonStr(const JsonValue& obj, std::string_view key) {
    const JsonValue* v = obj.Find(key);
    if (!v) return {};
    return TrimAscii(v->AsString());
}

struct ConnMeta {
    std::string trafficType;
    std::string process;
    std::string host;
    std::string destIp;
    int destPort = 0;
    std::string protocol;
    std::string rule;
    std::string outbound;
};

ConnMeta ExtractMeta(const JsonValue& item) {
    ConnMeta m;
    m.outbound = "<unknown>";
    if (const auto* chains = item.Find("chains"); chains && chains->IsArray() && !chains->AsArray().empty()) {
        std::string c0 = chains->AsArray()[0].AsString();
        if (!c0.empty()) m.outbound = std::move(c0);
    }

    m.trafficType = IsBuiltinTarget(m.outbound) ? ToUpperAscii(m.outbound) : "PROXY";
    m.process = "<system/unknown>";
    m.protocol = "TCP";

    if (const auto* meta = item.Find("metadata"); meta && meta->IsObject()) {
        std::string procStr = GetJsonStr(*meta, "process");
        if (!procStr.empty()) m.process = std::move(procStr);

        std::string procPath = GetJsonStr(*meta, "processPath");
        if (!procPath.empty() && !m.process.empty() && m.process[0] != '<') {
            ProcessPathService::RememberProcessPath(m.process, Utf8ToWide(procPath));
        }

        std::string sniffHost = GetJsonStr(*meta, "sniffHost");
        std::string hostStr = GetJsonStr(*meta, "host");
        m.destIp = GetJsonStr(*meta, "destinationIP");
        if (m.destIp.empty()) m.destIp = GetJsonStr(*meta, "remoteDestination");

        if (!sniffHost.empty()) m.host = std::move(sniffHost);
        else if (!hostStr.empty()) m.host = std::move(hostStr);
        else m.host = m.destIp;

        std::string portStr = GetJsonStr(*meta, "destinationPort");
        if (!portStr.empty()) m.destPort = std::atoi(portStr.c_str());

        std::string netStr = GetJsonStr(*meta, "network");
        if (!netStr.empty()) m.protocol = ToUpperAscii(netStr);
    }

    if (m.destIp.empty()) m.destIp = m.host;
    if (m.host.empty()) m.host = "<unknown>";

    std::string ruleName = GetJsonStr(item, "rule");
    std::string rulePayload = GetJsonStr(item, "rulePayload");
    if (ruleName.empty()) {
        m.rule = "<none>";
    } else if (rulePayload.empty()) {
        m.rule = std::move(ruleName);
    } else {
        m.rule = ruleName + "(" + rulePayload + ")";
    }

    return m;
}

} // namespace

ProxyApiProbe::ProxyApiProbe(
    std::function<AppConfig()> configProvider,
    std::function<bool()> isUiActiveProvider,
    SnapshotCallback callback)
    : configProvider_(std::move(configProvider)),
      isUiActiveProvider_(std::move(isUiActiveProvider)),
      callback_(std::move(callback)),
      lastPollTime_(std::chrono::steady_clock::now()) {}

ProxyApiProbe::~ProxyApiProbe() {
    Stop();
}

std::string ProxyApiProbe::StatusText() const {
    std::lock_guard<std::mutex> lock(statusMutex_);
    return statusText_;
}

void ProxyApiProbe::SetStatus(std::string s) {
    std::lock_guard<std::mutex> lock(statusMutex_);
    statusText_ = std::move(s);
}

void ProxyApiProbe::Start() {
    if (running_.load()) return;
    stopRequested_.store(false);
    bootstrapped_ = false;
    prevState_.clear();
    activePipeName_.clear();
    SetStatus("正在探测代理控制接口...");
    running_.store(true);
    worker_ = std::thread([this]() { PollLoop(); });
}

void ProxyApiProbe::Stop() {
    if (!running_.load() && !worker_.joinable()) return;
    stopRequested_.store(true);
    sleepCv_.notify_all();
    if (worker_.joinable()) worker_.join();
    running_.store(false);
    SetStatus("已停止");
}

void ProxyApiProbe::WaitInterruptible(int milliseconds) {
    std::unique_lock<std::mutex> lock(sleepMutex_);
    sleepCv_.wait_for(lock, std::chrono::milliseconds(milliseconds), [this]() {
        return stopRequested_.load();
    });
}

void ProxyApiProbe::ResetState(const std::string& status) {
    bootstrapped_ = false;
    prevState_.clear();
    SetStatus(status);
}

void ProxyApiProbe::PublishDisconnected() {
    if (!callback_) return;
    ProbeSnapshot snap;
    snap.source = "proxy";
    snap.connected = false;
    snap.status = StatusText();
    callback_(std::move(snap));
}

std::string ProxyApiProbe::DiscoverPipeName() {
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
    if (hFind == INVALID_HANDLE_VALUE) return {};

    std::vector<std::string> candidates;
    do {
        std::string name = WideToUtf8(fd.cFileName);
        if (name.size() >= 13 && EqualsIgnoreCase(std::string_view(name).substr(0, 13), "verge-mihomo-")) {
            candidates.push_back(std::move(name));
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);

    if (candidates.empty()) return {};
    std::sort(candidates.begin(), candidates.end(), [](const std::string& a, const std::string& b) {
        bool aProd = ContainsIgnoreCase(a, "production");
        bool bProd = ContainsIgnoreCase(b, "production");
        if (aProd != bProd) return aProd;
        return ToLowerAscii(a) < ToLowerAscii(b);
    });
    return candidates.front();
}

std::string ProxyApiProbe::ShortPipeName(const std::string& pipeName) {
    size_t pos = 0;
    int dashes = 0;
    while (pos < pipeName.size()) {
        if (pipeName[pos] == '-') {
            ++dashes;
            if (dashes == 3) return pipeName.substr(0, pos);
        }
        ++pos;
    }
    return pipeName;
}

std::string ProxyApiProbe::DecodeChunked(std::string_view body) {
    std::string out;
    out.reserve(body.size());
    size_t idx = 0;
    while (idx < body.size()) {
        size_t lineEnd = body.find("\r\n", idx);
        if (lineEnd == std::string_view::npos) break;
        std::string sizeLine = TrimAscii(body.substr(idx, lineEnd - idx));
        size_t semi = sizeLine.find(';');
        if (semi != std::string::npos) sizeLine = sizeLine.substr(0, semi);
        char* end = nullptr;
        unsigned long chunkSize = std::strtoul(sizeLine.c_str(), &end, 16);
        if (!end || chunkSize == 0) break;
        size_t dataStart = lineEnd + 2;
        if (dataStart >= body.size()) break;
        size_t avail = std::min<size_t>(chunkSize, body.size() - dataStart);
        out.append(body.substr(dataStart, avail));
        idx = dataStart + avail + 2;
    }
    return out;
}

bool ProxyApiProbe::QueryNamedPipe(const std::string& pipeName, const std::string& path, std::string& outBody, std::string& outErr) {
    std::wstring fullPipe = L"\\\\.\\pipe\\" + Utf8ToWide(pipeName);
    if (!WaitNamedPipeW(fullPipe.c_str(), 1500)) {
        DWORD err = GetLastError();
        if (err != ERROR_SEM_TIMEOUT && err != ERROR_FILE_NOT_FOUND) {
            // 某些命名管道不等待直接 CreateFileW 仍可打开，继续尝试
        }
    }

    HANDLE hPipe = CreateFileW(
        fullPipe.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);

    if (hPipe == INVALID_HANDLE_VALUE) {
        outErr = "无法连接命名管道 (" + std::to_string(GetLastError()) + ")";
        return false;
    }

    std::string req = "GET " + path + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    DWORD written = 0;
    if (!WriteFile(hPipe, req.data(), static_cast<DWORD>(req.size()), &written, nullptr)) {
        outErr = "命名管道写入失败";
        CloseHandle(hPipe);
        return false;
    }
    FlushFileBuffers(hPipe);

    std::string raw;
    raw.reserve(32768);
    char buf[16384];
    DWORD bytesRead = 0;
    constexpr size_t kMaxHttpBytes = 32 * 1024 * 1024;
    size_t headerEnd = std::string::npos;
    bool isChunked = false;
    int64_t contentLength = -1;

    while (ReadFile(hPipe, buf, sizeof(buf), &bytesRead, nullptr) && bytesRead > 0) {
        raw.append(buf, bytesRead);
        if (raw.size() > kMaxHttpBytes) break;

        if (headerEnd == std::string::npos) {
            headerEnd = raw.find("\r\n\r\n");
            if (headerEnd != std::string::npos) {
                std::string_view hdr(raw.data(), headerEnd);
                isChunked = ContainsIgnoreCase(hdr, "transfer-encoding: chunked");
                std::string hdrLower = ToLowerAscii(hdr);
                size_t clPos = hdrLower.find("content-length:");
                if (clPos != std::string::npos) {
                    size_t valStart = clPos + 15;
                    size_t valEnd = hdrLower.find("\r\n", valStart);
                    std::string clStr = TrimAscii(hdr.substr(valStart, valEnd == std::string::npos ? std::string_view::npos : valEnd - valStart));
                    char* ep = nullptr;
                    long long cl = std::strtoll(clStr.c_str(), &ep, 10);
                    if (ep && ep != clStr.c_str() && cl >= 0) contentLength = cl;
                }
            }
        }
        if (headerEnd != std::string::npos) {
            size_t bodyLen = raw.size() - (headerEnd + 4);
            if (contentLength >= 0 && static_cast<int64_t>(bodyLen) >= contentLength) {
                break;
            }
            if (isChunked && raw.size() >= headerEnd + 9 &&
                (raw.find("\r\n0\r\n\r\n", headerEnd) != std::string::npos ||
                 (bodyLen >= 5 && std::string_view(raw.data() + headerEnd + 4, 5) == "0\r\n\r\n"))) {
                break;
            }
        }
    }
    CloseHandle(hPipe);

    size_t sep = headerEnd != std::string::npos ? headerEnd : raw.find("\r\n\r\n");
    if (sep == std::string::npos) {
        outErr = "HTTP 响应缺少头部边界";
        return false;
    }

    std::string_view headerView(raw.data(), sep);
    size_t firstLineEnd = headerView.find("\r\n");
    std::string_view statusLine = firstLineEnd == std::string_view::npos ? headerView : headerView.substr(0, firstLineEnd);
    if (statusLine.find(" 200") == std::string_view::npos) {
        outErr = "非 200 HTTP 状态: " + std::string(statusLine);
        return false;
    }

    std::string_view bodyView(raw.data() + sep + 4, raw.size() - sep - 4);
    if (ContainsIgnoreCase(headerView, "transfer-encoding: chunked")) {
        outBody = DecodeChunked(bodyView);
    } else {
        outBody.assign(bodyView);
    }
    return true;
}

bool ProxyApiProbe::QueryTcpHttp(
    const std::string& host,
    int port,
    const std::string& secret,
    const std::string& path,
    std::string& outBody,
    std::string& outErr) {
    HINTERNET hSession = WinHttpOpen(L"TrafficLens/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        outErr = "WinHttpOpen 失败";
        return false;
    }

    WinHttpSetTimeouts(hSession, 3000, 3000, 3000, 4000);

    std::wstring wHost = Utf8ToWide(TrimAscii(host));
    HINTERNET hConnect = WinHttpConnect(hSession, wHost.c_str(), static_cast<INTERNET_PORT>(port), 0);
    if (!hConnect) {
        outErr = "无法连接控制器 " + host + ":" + std::to_string(port);
        WinHttpCloseHandle(hSession);
        return false;
    }

    std::wstring wPath = Utf8ToWide(path);
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", wPath.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!hRequest) {
        outErr = "WinHttpOpenRequest 失败";
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return false;
    }

    std::string trimmedSecret = TrimAscii(secret);
    if (!trimmedSecret.empty()) {
        std::wstring authHeader = L"Authorization: Bearer " + Utf8ToWide(trimmedSecret) + L"\r\n";
        WinHttpAddRequestHeaders(hRequest, authHeader.c_str(), static_cast<DWORD>(-1L), WINHTTP_ADDREQ_FLAG_ADD);
    }

    bool ok = false;
    if (WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX);
        if (statusCode == 200) {
            outBody.clear();
            outBody.reserve(32768);
            DWORD avail = 0;
            while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
                size_t oldSize = outBody.size();
                outBody.resize(oldSize + avail);
                DWORD read = 0;
                if (!WinHttpReadData(hRequest, outBody.data() + oldSize, avail, &read) || read == 0) {
                    outBody.resize(oldSize);
                    break;
                }
                outBody.resize(oldSize + read);
            }
            ok = true;
        } else {
            outErr = "HTTP 状态码 " + std::to_string(statusCode);
        }
    } else {
        outErr = "HTTP 请求失败 (" + std::to_string(GetLastError()) + ")";
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return ok;
}

std::pair<bool, std::string> ProxyApiProbe::TestConnection(const AppConfig& config) {
    std::string body, err;
    if (config.proxyEndpointMode == ProxyEndpointMode::AutoNamedPipe) {
        std::string pipe = DiscoverPipeName();
        if (pipe.empty()) {
            return { false, "未发现活跃的本地代理命名管道（verge-mihomo-*），请确认客户端已启动。" };
        }
        if (!QueryNamedPipe(pipe, "/version", body, err)) {
            return { false, "连接失败: " + err };
        }
        JsonValue doc;
        std::string ver = "unknown";
        if (JsonValue::Parse(body, doc)) {
            if (auto* v = doc.Find("version")) ver = v->AsString("unknown");
        }
        return { true, "已连通命名管道 " + pipe + "（内核版本: " + ver + "）" };
    } else {
        if (!QueryTcpHttp(config.manualHost, config.manualPort, config.manualSecret, "/version", body, err)) {
            return { false, "连接失败: " + err };
        }
        JsonValue doc;
        std::string ver = "unknown";
        if (JsonValue::Parse(body, doc)) {
            if (auto* v = doc.Find("version")) ver = v->AsString("unknown");
        }
        return { true, "已连通控制器 " + config.manualHost + ":" + std::to_string(config.manualPort) + "（内核版本: " + ver + "）" };
    }
}

void ProxyApiProbe::PollLoop() {
    while (!stopRequested_.load()) {
        AppConfig cfg = configProvider_();
        bool uiActive = isUiActiveProvider_();
        int baseIntervalMs = std::clamp(static_cast<int>(cfg.pollIntervalSeconds * 1000.0), 1000, 10000);
        int intervalMs = uiActive ? baseIntervalMs : std::max(baseIntervalMs, 5000);

        std::string body, err, endpointLabel;
        bool ok = false;

        if (cfg.proxyEndpointMode == ProxyEndpointMode::AutoNamedPipe) {
            if (activePipeName_.empty()) activePipeName_ = DiscoverPipeName();
            if (activePipeName_.empty()) {
                ResetState("等待本地代理内核启动...");
                PublishDisconnected();
                WaitInterruptible(std::max(intervalMs, 5000));
                continue;
            }
            ok = QueryNamedPipe(activePipeName_, "/connections", body, err);
            endpointLabel = "命名管道 (" + ShortPipeName(activePipeName_) + ")";
        } else {
            activePipeName_.clear();
            ok = QueryTcpHttp(cfg.manualHost, cfg.manualPort, cfg.manualSecret, "/connections", body, err);
            endpointLabel = "TCP (" + TrimAscii(cfg.manualHost) + ":" + std::to_string(cfg.manualPort) + ")";
        }

        if (!ok) {
            activePipeName_.clear();
            ResetState("连接中断，等待重试 (" + err + ")");
            PublishDisconnected();
            WaitInterruptible(5000);
            continue;
        }

        ProcessConnectionsPayload(body, endpointLabel, uiActive);
        WaitInterruptible(intervalMs);
    }
}

void ProxyApiProbe::ProcessConnectionsPayload(const std::string& jsonBytes, const std::string& endpointLabel, bool buildLiveRows) {
    JsonValue doc;
    if (!JsonValue::Parse(jsonBytes, doc) || !doc.IsObject()) return;
    const JsonValue* connArr = doc.Find("connections");
    if (!connArr || !connArr->IsArray()) return;

    auto nowSteady = std::chrono::steady_clock::now();
    double elapsedSec = std::max(0.25, std::chrono::duration<double>(nowSteady - lastPollTime_).count());
    lastPollTime_ = nowSteady;

    std::string hourBucket = CurrentLocalHourBucket();
    const auto& items = connArr->AsArray();

    std::unordered_map<std::string, BytePair> currentState;
    currentState.reserve(items.size());

    ProbeSnapshot snap;
    snap.source = "proxy";
    snap.connected = true;
    if (buildLiveRows) snap.liveConnections.reserve(items.size());

    int64_t proxyDownDelta = 0;
    int64_t proxyUpDelta = 0;
    int64_t directDownDelta = 0;
    int64_t directUpDelta = 0;

    for (const auto& item : items) {
        if (!item.IsObject()) continue;
        std::string id = GetJsonStr(item, "id");
        if (id.empty()) continue;

        int64_t up = 0, down = 0;
        if (auto* u = item.Find("upload")) up = std::max<int64_t>(0, u->AsInt64(0));
        if (auto* d = item.Find("download")) down = std::max<int64_t>(0, d->AsInt64(0));
        currentState[id] = { up, down };

        int64_t deltaUp = 0, deltaDown = 0;
        if (bootstrapped_) {
            auto it = prevState_.find(id);
            if (it == prevState_.end()) {
                deltaUp = up;
                deltaDown = down;
            } else {
                deltaUp = up >= it->second.up ? (up - it->second.up) : up;
                deltaDown = down >= it->second.down ? (down - it->second.down) : down;
            }
        }

        bool hasDelta = deltaUp > 0 || deltaDown > 0;
        if (!hasDelta && !buildLiveRows) continue;

        ConnMeta m = ExtractMeta(item);

        if (hasDelta) {
            TrafficDelta td;
            td.hourBucket = hourBucket;
            td.source = "proxy";
            td.trafficType = m.trafficType;
            td.process = m.process;
            td.host = m.host;
            td.destIp = m.destIp;
            td.destPort = m.destPort;
            td.protocol = m.protocol;
            td.rule = m.rule;
            td.outbound = m.outbound;
            td.uploadBytes = deltaUp;
            td.downloadBytes = deltaDown;
            snap.deltas.push_back(std::move(td));

            if (m.trafficType == "PROXY") {
                proxyUpDelta += deltaUp;
                proxyDownDelta += deltaDown;
            } else if (m.trafficType == "DIRECT") {
                directUpDelta += deltaUp;
                directDownDelta += deltaDown;
            }
        }

        if (buildLiveRows) {
            LiveConnectionRow lr;
            lr.source = "proxy";
            lr.trafficType = std::move(m.trafficType);
            lr.process = std::move(m.process);
            lr.host = std::move(m.host);
            lr.destIp = std::move(m.destIp);
            lr.destPort = m.destPort;
            lr.protocol = std::move(m.protocol);
            lr.rule = std::move(m.rule);
            lr.outbound = std::move(m.outbound);
            lr.uploadBytes = up;
            lr.downloadBytes = down;
            lr.uploadRateBps = static_cast<int64_t>(static_cast<double>(deltaUp) / elapsedSec);
            lr.downloadRateBps = static_cast<int64_t>(static_cast<double>(deltaDown) / elapsedSec);
            snap.liveConnections.push_back(std::move(lr));
        }
    }

    prevState_ = std::move(currentState);
    bootstrapped_ = true;

    std::string status = "已连接 " + endpointLabel + " · 活跃连接 " + std::to_string(prevState_.size());
    SetStatus(status);

    snap.status = std::move(status);
    snap.proxyDownBps = static_cast<int64_t>(static_cast<double>(proxyDownDelta) / elapsedSec);
    snap.proxyUpBps = static_cast<int64_t>(static_cast<double>(proxyUpDelta) / elapsedSec);
    snap.directDownBps = static_cast<int64_t>(static_cast<double>(directDownDelta) / elapsedSec);
    snap.directUpBps = static_cast<int64_t>(static_cast<double>(directUpDelta) / elapsedSec);
    snap.liveDownloadBps = snap.proxyDownBps + snap.directDownBps;
    snap.liveUploadBps = snap.proxyUpBps + snap.directUpBps;

    if (callback_) callback_(std::move(snap));
}

} // namespace tl
