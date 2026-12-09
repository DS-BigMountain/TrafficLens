#pragma once

#include "../common/Types.h"
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

struct sqlite3;

namespace tl {

class TrafficDatabase {
public:
    explicit TrafficDatabase(const std::wstring& dbPath);
    ~TrafficDatabase();

    TrafficDatabase(const TrafficDatabase&) = delete;
    TrafficDatabase& operator=(const TrafficDatabase&) = delete;

    const std::wstring& DbPath() const { return dbPath_; }

    void FlushBatch(
        const std::unordered_map<TrafficBucketKey, BytePair, TrafficBucketKeyHash>& batch,
        const std::string& nowText);

    OverviewStats GetOverview(
        const std::optional<std::string>& startBucket,
        const std::optional<std::string>& endBucket = std::nullopt) const;

    std::vector<AggregateRow> QueryTopByDimension(
        const std::string& dimension,
        const std::optional<std::string>& startBucket,
        const std::string& scope,
        const std::string& searchKeyword,
        int limit = 50,
        const std::optional<std::string>& endBucket = std::nullopt) const;

    std::vector<CombinedTrafficRow> QueryTopCombined(
        const std::optional<std::string>& startBucket,
        const std::string& scope,
        int limit = 20,
        const std::optional<std::string>& endBucket = std::nullopt) const;

    std::vector<ProcessTreeNode> QueryProcessTree(
        const std::optional<std::string>& startBucket,
        const std::string& scope,
        const std::string& searchKeyword = {},
        int limit = 20,
        const std::optional<std::string>& endBucket = std::nullopt) const;

    std::vector<DetailedFlowRow> QueryDetailedFlows(
        const std::optional<std::string>& startBucket,
        const std::string& scope,
        const std::optional<std::string>& endBucket = std::nullopt) const;

    std::vector<RawFlowExportRow> QueryRawHourlyFlows(
        const std::optional<std::string>& startBucket,
        const std::optional<std::string>& endBucket,
        const std::string& scope) const;

    int DeleteBefore(const std::string& cutoffBucket, bool vacuum = false);
    void ClearAllData();
    std::unordered_map<std::string, std::string> LoadProcessPaths() const;
    void SaveProcessPaths(const std::unordered_map<std::string, std::string>& paths);
    bool ExportCsv(
        const std::wstring& filePath,
        const std::optional<std::string>& startBucket,
        const std::optional<std::string>& endBucket,
        const std::string& scope,
        const std::vector<WatchRule>& watchRules = {},
        const std::unordered_map<std::string, std::string>& extraProcessPaths = {}) const;

private:
    std::wstring dbPath_;
    std::string dbPathUtf8_;
    mutable std::mutex dbMutex_;
    sqlite3* db_ = nullptr;

    void InitializeSchema();
    static void FormatOutboundDistribution(
        std::vector<std::pair<std::string, int64_t>>& items,
        int64_t rowTotal,
        std::string& outSummary,
        std::string& outTooltip);
};

} // namespace tl
