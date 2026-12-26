#pragma once

#include "../common/Types.h"
#include <functional>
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
    bool IsHealthy() const;
    bool RecoveredFromCorruption() const { return recoveredFromCorruption_; }

    bool FlushBatch(
        const std::unordered_map<TrafficBucketKey, TrafficMetrics, TrafficBucketKeyHash>& batch,
        const std::vector<ConnectionEventRow>& events,
        const std::string& nowText);

    std::vector<ConnectionEventRow> QueryConnectionEventsEpoch(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const std::string& searchKeyword = {},
        const DrillFilter& drill = {},
        int limit = 50,
        const std::string& levelFilter = {}) const;

    // 针对尚未留存秒级事件明细的历史小时桶，返回按小时倒序的活跃时段回退记录
    std::vector<ConnectionEventRow> QueryHourlyFallbackEventsEpoch(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const DrillFilter& drill = {},
        int limit = 15) const;

    void CheckpointWal(bool truncate = false);

    // 核心时间纪元查询 API（Schema v2 主接口）
    OverviewStats GetOverviewByEpoch(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch = std::nullopt) const;

    std::vector<HourlyTrendPoint> QueryTimeSeries(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const DrillFilter& drill = {},
        bool hourlyGranularity = true) const;

    std::vector<AggregateRow> QueryTopByDimensionEpoch(
        const std::string& dimension,
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const std::string& searchKeyword,
        const DrillFilter& drill = {},
        int limit = 100) const;

    std::vector<ProcessTreeNode> QueryProcessTreeEpoch(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const std::string& searchKeyword = {},
        const DrillFilter& drill = {},
        int limit = 50) const;

    std::vector<DetailedFlowRow> QueryDetailedFlowsEpoch(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const DrillFilter& drill = {}) const;

    // 恒定内存流式遍历原始小时明细（供 DataExporter 使用）
    bool StreamRawHourlyFlows(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const std::function<bool(const RawFlowExportRow&)>& onRow,
        int64_t* outGrandTotal = nullptr) const;

    // 查询指定下钻上下文的入站方式分布（如 Mixed:7897 / HTTP:7897 / TUN / ETW）
    std::vector<AggregateRow> QueryInboundBreakdownEpoch(
        std::optional<int64_t> startEpoch,
        std::optional<int64_t> endEpoch,
        const std::string& scope,
        const DrillFilter& drill = {},
        int limit = 16) const;

    // 兼容旧字符串桶接口（供平滑过渡）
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

    int DeleteBeforeEpoch(int64_t cutoffEpoch, bool incrementalVacuum = true);
    int DeleteBefore(const std::string& cutoffBucket, bool vacuum = false);
    void ClearAllData();

    DbStats GetDbStats() const;
    bool BackupTo(const std::wstring& destPath) const;
    bool RestoreFrom(const std::wstring& srcPath);

    std::unordered_map<std::string, std::string> LoadProcessPaths() const;
    void SaveProcessPaths(const std::unordered_map<std::string, std::string>& paths);

    bool ExportCsv(
        const std::wstring& filePath,
        const std::optional<std::string>& startBucket,
        const std::optional<std::string>& endBucket,
        const std::string& scope,
        const std::vector<WatchRule>& watchRules = {},
        const std::unordered_map<std::string, std::string>& extraProcessPaths = {}) const;

    static void FormatOutboundDistribution(
        std::vector<std::pair<std::string, int64_t>>& items,
        int64_t rowTotal,
        std::string& outSummary,
        std::string& outTooltip);

private:
    std::wstring dbPath_;
    std::string dbPathUtf8_;
    mutable std::mutex dbMutex_;
    sqlite3* db_ = nullptr;
    bool recoveredFromCorruption_ = false;

    mutable std::unordered_map<std::string, int64_t> dimProcCache_;
    mutable std::unordered_map<std::string, int64_t> dimHostCache_;
    mutable std::unordered_map<std::string, int64_t> dimRuleCache_;
    mutable std::unordered_map<std::string, int64_t> dimOutboundCache_;
    mutable std::unordered_map<std::string, int64_t> dimSrcIpCache_;
    mutable std::unordered_map<std::string, int64_t> dimInTypeCache_;

    void OpenAndInitializeLocked();
    int CheckIntegrityLocked(); // 1=ok, 0=corrupt, -1=transient error/busy
    void QuarantineCorruptDbLocked();
    void PruneOrphanDimensionsLocked();
    void CreateV3TablesLocked();
    void MigrateFromV1IfNeededLocked();
    void MigrateFromV2IfNeededLocked();
    void MigrateToV4IfNeededLocked();
    void LoadDimCachesLocked();
    int64_t GetOrCreateDimIdLocked(
        const char* table,
        std::unordered_map<std::string, int64_t>& cache,
        const std::string& value);

    static int SourceToId(const std::string& s);
    static const char* IdToSource(int id);
    static int EventKindToId(const std::string& k);
    static const char* IdToEventKind(int id);
    static int TypeToId(const std::string& t);
    static const char* IdToType(int id);
    static int ProtoToId(const std::string& p);
    static const char* IdToProto(int id);
};

} // namespace tl
