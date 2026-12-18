#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace tl {

enum class LogLevel : int {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3
};

struct LogEntry {
    std::string timestamp;
    LogLevel level = LogLevel::Info;
    std::string module;
    std::string message;
};

class Logger {
public:
    static void Init(const std::wstring& dataDir);
    static void Shutdown();

    static void Log(LogLevel level, std::string_view module, std::string_view message);
    static void Debug(std::string_view module, std::string_view message) { Log(LogLevel::Debug, module, message); }
    static void Info(std::string_view module, std::string_view message)  { Log(LogLevel::Info, module, message); }
    static void Warn(std::string_view module, std::string_view message)  { Log(LogLevel::Warn, module, message); }
    static void Error(std::string_view module, std::string_view message) { Log(LogLevel::Error, module, message); }

    static std::vector<LogEntry> RecentEntries(size_t maxCount = 500);
    static uint64_t Version();
    static std::wstring LogFilePath();

    static void InstallCrashHandler(std::function<void()> emergencyFlush);
    static bool ExportDiagnostics(const std::wstring& filePath, const std::string& extraSummary);
    static const char* LevelName(LogLevel level);
};

} // namespace tl
