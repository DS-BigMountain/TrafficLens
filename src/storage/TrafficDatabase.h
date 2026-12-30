#pragma once

#include "../common/Types.h"
#include <functional>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

struct sqlite3;
struct sqlite3_stmt;

namespace tl {

class TrafficDatabase {
public:
    explicit TrafficDatabase(const std::wstring& dbPath);
    ~TrafficDatabase();

    TrafficDatabase(const TrafficDatabase&) = delete;
    TrafficDatabase& operator=(const TrafficDatabase&) = delete;

    bool IsHealthy() const;
    bool RecoveredFromCorruption() const { return recoveredFromCorruption_; }

    bool FlushBatch(
        const std::unordered_map<TrafficBucketKey, TrafficMetrics, TrafficBucketKeyHash>& batch,
        const std::vector<ConnectionEventRow>& events,
        const std::string& nowText,
        std::function<void()> onCommitted = {});

    std::shared_lock<std::shared_mutex> AcquireReadSnapshotGuard() const;
    void InterruptQueries() const;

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

    int DeleteBeforeEpoch(int64_t cutoffEpoch, bool incrementalVacuum = true);
    void ClearAllData();

    DbStats GetDbStats() const;
    bool BackupTo(const std::wstring& destPath) const;
    bool RestoreFrom(const std::wstring& srcPath);

    std::unordered_map<std::string, std::string> LoadProcessPaths() const;
    void SaveProcessPaths(const std::unordered_map<std::string, std::string>& paths);

    static void FormatOutboundDistribution(
        std::vector<std::pair<std::string, int64_t>>& items,
        int64_t rowTotal,
        std::string& outSummary,
        std::string& outTooltip);

private:
    enum class DimTable : size_t {
        Process = 0,
        Host = 1,
        Rule = 2,
        Outbound = 3,
        SourceIp = 4,
        InboundType = 5,
        Count = 6
    };
    static constexpr size_t kDimTableCount = static_cast<size_t>(DimTable::Count);

    std::wstring dbPath_;
    std::string dbPathUtf8_;
    mutable std::mutex dbMutex_;
    mutable std::shared_mutex commitBarrier_;
    mutable std::mutex queryMutex_;
    mutable std::mutex queryHandleMutex_;
    sqlite3* db_ = nullptr;
    sqlite3* queryDb_ = nullptr;
    bool recoveredFromCorruption_ = false;

    sqlite3_stmt* dimInsertStmts_[kDimTableCount] = {};
    sqlite3_stmt* dimSelectStmts_[kDimTableCount] = {};

    mutable std::unordered_map<std::string, int64_t> dimProcCache_;
    mutable std::unordered_map<std::string, int64_t> dimHostCache_;
    mutable std::unordered_map<std::string, int64_t> dimRuleCache_;
    mutable std::unordered_map<std::string, int64_t> dimOutboundCache_;
    mutable std::unordered_map<std::string, int64_t> dimSrcIpCache_;
    mutable std::unordered_map<std::string, int64_t> dimInTypeCache_;

    void OpenAndInitializeLocked();
    bool ApplyPragmasLocked();
    int GetSchemaVersionLocked();
    int GetAutoVacuumModeLocked();
    bool InitializeSchemaAndCachesLocked(bool ensureAutoVacuumIfV5 = false);
    void OpenQueryDbUnderLocks();
    void CloseQueryDbUnderLocks();
    void PrepareDimStmtsLocked();
    void FinalizeDimStmtsLocked();
    int CheckIntegrityLocked(); // 1=ok, 0=corrupt, -1=transient error/busy
    void QuarantineCorruptDbLocked();
    void PruneOrphanDimensionsLocked();
    bool CreateV3TablesLocked();
    bool MigrateFromV1IfNeededLocked();
    bool MigrateFromV2IfNeededLocked();
    bool MigrateToV4IfNeededLocked();
    bool MigrateToV5IfNeededLocked();
    void LoadDimCachesLocked();
    int64_t GetOrCreateDimIdLocked(
        DimTable dim,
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
