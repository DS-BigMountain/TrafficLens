#pragma once

#include "../common/Types.h"
#include "TrafficDatabase.h"
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace tl {

struct ExportRequest {
    std::wstring filePath;
    ExportMode mode = ExportMode::RawHourlyCsv;
    std::optional<int64_t> startEpoch;
    std::optional<int64_t> endEpoch;
    std::string scope = "ALL";
    bool anonymize = false;
    std::vector<WatchRule> watchRules;
    std::unordered_map<std::string, std::string> extraProcessPaths;
};

// 恒定 O(1) 内存流式导出器：支持原始明细 CSV、进程/域名汇总 CSV、原始 JSONL 及可选隐私脱敏
class DataExporter {
public:
    static bool Export(const TrafficDatabase& db, const ExportRequest& req);
};

} // namespace tl
