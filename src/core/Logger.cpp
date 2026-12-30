#include "Logger.h"
#include "../common/Types.h"
#include <windows.h>
#include <atomic>
#include <cstdio>
#include <deque>
#include <filesystem>
#include <fstream>
#include <mutex>

namespace fs = std::filesystem;

namespace tl {

namespace {

constexpr size_t kMaxMemoryEntries = 600;
constexpr uint64_t kMaxLogFileBytes = 2ULL * 1024ULL * 1024ULL; // 2 MB per rotated file

std::mutex g_logMutex;
std::deque<LogEntry> g_ring;
std::wstring g_logDir;
std::wstring g_logPath;
std::ofstream g_logFile;
uint64_t g_currentFileSize = 0;
bool g_initialized = false;
std::atomic<uint64_t> g_logVersion{ 1 };

std::mutex g_crashMutex;
std::function<void()> g_emergencyFlush;
wchar_t g_crashLogPathBuf[MAX_PATH * 2]{};
std::atomic<bool> g_crashLogPathReady{ false };

void RotateIfNeededLocked() {
    if (g_logPath.empty() || g_currentFileSize < kMaxLogFileBytes) return;
    if (g_logFile.is_open()) {
        g_logFile.flush();
        g_logFile.close();
    }
    std::wstring backup1 = g_logPath + L".1";
    std::wstring backup2 = g_logPath + L".2";
    std::error_code ec;
    fs::remove(backup2, ec);
    if (fs::exists(backup1, ec)) {
        fs::rename(backup1, backup2, ec);
    }
    if (fs::exists(g_logPath, ec)) {
        fs::rename(g_logPath, backup1, ec);
    }
    g_logFile.open(g_logPath, std::ios::binary | std::ios::trunc);
    g_currentFileSize = 0;
}

LONG WINAPI UnhandledCrashFilter(EXCEPTION_POINTERS* ep) {
    // SEH 崩溃处理器禁止阻塞等待 g_logMutex 或执行堆/SQLite/COM 调用，防止二次死锁
    if (g_crashLogPathReady.load(std::memory_order_acquire)) {
        HANDLE hFile = CreateFileW(
            g_crashLogPathBuf, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
            SYSTEMTIME st{};
            GetLocalTime(&st);
            DWORD code = (ep && ep->ExceptionRecord) ? ep->ExceptionRecord->ExceptionCode : 0;
            void* addr = (ep && ep->ExceptionRecord) ? ep->ExceptionRecord->ExceptionAddress : nullptr;
            char buf[256];
            int n = std::snprintf(buf, sizeof(buf),
                "[%04u-%02u-%02u %02u:%02u:%02u] FATAL UnhandledException code=0x%08lX addr=%p\r\n",
                st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
                static_cast<unsigned long>(code), addr);
            if (n > 0) {
                DWORD written = 0;
                WriteFile(hFile, buf, static_cast<DWORD>(n), &written, nullptr);
            }
            CloseHandle(hFile);
        }
    }
    try {
        std::function<void()> flushFn;
        if (g_crashMutex.try_lock()) {
            flushFn = g_emergencyFlush;
            g_crashMutex.unlock();
        }
        if (flushFn) {
            flushFn();
        }
    } catch (...) {
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

} // namespace

const char* Logger::LevelName(LogLevel level) {
    switch (level) {
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info:  return "INFO";
        case LogLevel::Warn:  return "WARN";
        case LogLevel::Error: return "ERROR";
        default:              return "INFO";
    }
}

void Logger::Init(const std::wstring& dataDir) {
    std::lock_guard<std::mutex> lock(g_logMutex);
    if (g_logFile.is_open()) {
        g_logFile.flush();
        g_logFile.close();
    }
    g_logDir = dataDir + L"\\logs";
    std::error_code ec;
    fs::create_directories(g_logDir, ec);
    g_logPath = g_logDir + L"\\trafficlens.log";
    std::wstring crashPath = g_logDir + L"\\crash.log";
    if (crashPath.size() < (MAX_PATH * 2 - 1)) {
        wcsncpy_s(g_crashLogPathBuf, crashPath.c_str(), _TRUNCATE);
        g_crashLogPathReady.store(true, std::memory_order_release);
    }
    g_currentFileSize = 0;
    if (fs::exists(g_logPath, ec) && !ec) {
        std::error_code sizeEc;
        auto sz = fs::file_size(g_logPath, sizeEc);
        if (!sizeEc) {
            g_currentFileSize = static_cast<uint64_t>(sz);
        }
    }
    RotateIfNeededLocked();
    if (!g_logFile.is_open()) {
        g_logFile.open(g_logPath, std::ios::binary | std::ios::app);
    }
    g_initialized = true;
}

void Logger::Shutdown() {
    {
        std::lock_guard<std::mutex> lock(g_crashMutex);
        g_emergencyFlush = nullptr;
    }
    std::lock_guard<std::mutex> lock(g_logMutex);
    if (g_logFile.is_open()) {
        g_logFile.flush();
        g_logFile.close();
    }
    g_initialized = false;
}

void Logger::Log(LogLevel level, std::string_view module, std::string_view message) {
    LogEntry entry;
    entry.timestamp = CurrentLocalTimestamp();
    entry.level = level;
    entry.module = std::string(module);
    entry.message = std::string(message);

    std::lock_guard<std::mutex> lock(g_logMutex);
    g_ring.push_back(entry);
    while (g_ring.size() > kMaxMemoryEntries) {
        g_ring.pop_front();
    }
    g_logVersion.fetch_add(1, std::memory_order_relaxed);

    if (g_initialized && g_logFile.is_open()) {
        std::string line;
        line.reserve(entry.timestamp.size() + entry.module.size() + entry.message.size() + 24);
        line += '[';
        line += entry.timestamp;
        line += "] [";
        line += LevelName(level);
        line += "] [";
        line += entry.module;
        line += "] ";
        line += entry.message;
        line += "\r\n";
        g_logFile.write(line.data(), static_cast<std::streamsize>(line.size()));
        if (level >= LogLevel::Warn) {
            g_logFile.flush();
        }
        g_currentFileSize += line.size();
        RotateIfNeededLocked();
    }
}

std::vector<LogEntry> Logger::RecentEntries(size_t maxCount) {
    std::lock_guard<std::mutex> lock(g_logMutex);
    if (g_ring.empty()) return {};
    size_t count = std::min(maxCount, g_ring.size());
    std::vector<LogEntry> out;
    out.reserve(count);
    auto startIt = g_ring.end() - static_cast<std::ptrdiff_t>(count);
    out.insert(out.end(), startIt, g_ring.end());
    return out;
}

uint64_t Logger::Version() {
    return g_logVersion.load(std::memory_order_relaxed);
}

std::wstring Logger::LogFilePath() {
    std::lock_guard<std::mutex> lock(g_logMutex);
    return g_logPath;
}

void Logger::InstallCrashHandler(std::function<void()> emergencyFlush) {
    {
        std::lock_guard<std::mutex> lock(g_crashMutex);
        g_emergencyFlush = std::move(emergencyFlush);
    }
    SetUnhandledExceptionFilter(&UnhandledCrashFilter);
}

bool Logger::ExportDiagnostics(const std::wstring& filePath, const std::string& extraSummary) {
    std::ofstream ofs(filePath, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    const unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
    ofs.write(reinterpret_cast<const char*>(bom), 3);
    ofs << "=== TrafficLens Diagnostics Report ===\r\n";
    ofs << "GeneratedAt: " << CurrentLocalTimestamp() << "\r\n\r\n";
    if (!extraSummary.empty()) {
        ofs << extraSummary << "\r\n\r\n";
    }
    ofs << "=== Recent Log Entries ===\r\n";
    auto entries = RecentEntries(kMaxMemoryEntries);
    for (const auto& e : entries) {
        ofs << '[' << e.timestamp << "] [" << LevelName(e.level) << "] [" << e.module << "] " << e.message << "\r\n";
    }
    ofs.flush();
    return ofs.good();
}

} // namespace tl
