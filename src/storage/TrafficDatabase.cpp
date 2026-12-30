#include "TrafficDatabase.h"
#include "../core/Logger.h"
#include "../services/LanDeviceService.h"
#include "../services/Localization.h"
typedef const char* sqlite3_filename;
#include <winsqlite/winsqlite3.h>
#include <algorithm>
#include <cmath>
#include <filesystem>
#include <unordered_set>

namespace fs = std::filesystem;

namespace tl {

namespace {

struct StmtGuard {
    sqlite3_stmt* stmt = nullptr;
    ~StmtGuard() {
        if (stmt) sqlite3_finalize(stmt);
    }
};

std::string ColText(sqlite3_stmt* stmt, int col, const char* fallback = "") {
    const unsigned char* txt = sqlite3_column_text(stmt, col);
    return txt ? reinterpret_cast<const char*>(txt) : fallback;
}

std::string EscapeLikePattern(const std::string& raw) {
    std::string out;
    out.reserve(raw.size() + 8);
    for (char c : raw) {
        if (c == '\\' || c == '%' || c == '_') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

struct KeywordLikeBind {
    std::string likePattern;
    std::vector<std::string> extraClientIps;
};

struct V3Filter {
    std::string whereSql;
    std::optional<int64_t> startEpoch;
    std::optional<int64_t> endEpoch;
    std::optional<int> typeId;
    std::vector<KeywordLikeBind> keywordBinds;
    std::vector<std::pair<int, std::string>> drillTextBinds; // (0=text, 1=intStr)
    std::optional<int> drillPort;
    std::optional<int> drillInboundPort;
    std::optional<int> drillProto;
};

V3Filter BuildV3Filter(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const std::string& keyword,
    const DrillFilter& drill) {
    V3Filter f;
    std::vector<std::string> clauses;
    if (startEpoch.has_value()) {
        clauses.push_back("t.hour_epoch >= ?");
        f.startEpoch = *startEpoch;
    }
    if (endEpoch.has_value()) {
        clauses.push_back("t.hour_epoch <= ?");
        f.endEpoch = *endEpoch;
    }
    if (scope == "PROXY") { clauses.push_back("t.type_id = ?"); f.typeId = 0; }
    else if (scope == "DIRECT") { clauses.push_back("t.type_id = ?"); f.typeId = 1; }
    else if (scope == "SYSTEM") { clauses.push_back("t.type_id = ?"); f.typeId = 2; }
    else if (scope == "REJECT") { clauses.push_back("t.type_id = ?"); f.typeId = 3; }
    else if (scope == "ERROR") { clauses.push_back("t.fail_count > 0"); }

    if (drill.process.has_value() && !drill.process->empty()) {
        clauses.push_back("p.name = ?");
        f.drillTextBinds.emplace_back(0, *drill.process);
    }
    if (drill.host.has_value() && !drill.host->empty()) {
        clauses.push_back("(CASE WHEN h.name != '' THEN h.name ELSE t.dest_ip END) = ?");
        f.drillTextBinds.emplace_back(0, *drill.host);
    }
    if (drill.destIp.has_value() && !drill.destIp->empty()) {
        clauses.push_back("t.dest_ip = ?");
        f.drillTextBinds.emplace_back(0, *drill.destIp);
    }
    if (drill.rule.has_value() && !drill.rule->empty()) {
        clauses.push_back("r.name = ?");
        f.drillTextBinds.emplace_back(0, *drill.rule);
    }
    if (drill.outbound.has_value() && !drill.outbound->empty()) {
        clauses.push_back("o.name = ?");
        f.drillTextBinds.emplace_back(0, *drill.outbound);
    }
    if (drill.sourceIp.has_value() && !drill.sourceIp->empty()) {
        if (*drill.sourceIp == "127.0.0.1") {
            clauses.push_back("(s.name = '' OR s.name = '127.0.0.1' OR s.name = '::1')");
        } else {
            clauses.push_back("s.name = ?");
            f.drillTextBinds.emplace_back(0, *drill.sourceIp);
        }
    }
    if (drill.inboundType.has_value() && !drill.inboundType->empty()) {
        clauses.push_back("it.name = ?");
        f.drillTextBinds.emplace_back(0, *drill.inboundType);
    }
    if (drill.destPort.has_value()) {
        clauses.push_back("t.dest_port = ?");
        f.drillPort = *drill.destPort;
    }
    if (drill.inboundPort.has_value()) {
        clauses.push_back("t.inbound_port = ?");
        f.drillInboundPort = *drill.inboundPort;
    }
    if (drill.protocol.has_value() && !drill.protocol->empty()) {
        int pid = EqualsIgnoreCase(*drill.protocol, "UDP") ? 1 : (EqualsIgnoreCase(*drill.protocol, "TCP") ? 0 : 2);
        clauses.push_back("t.proto_id = ?");
        f.drillProto = pid;
    }

    std::vector<std::string> kwList;
    auto pushUniqueKw = [&](const std::string& raw) {
        std::string t = TrimAscii(raw);
        if (t.empty()) return;
        for (const auto& ex : kwList) {
            if (EqualsIgnoreCase(ex, t)) return;
        }
        kwList.push_back(std::move(t));
    };
    pushUniqueKw(keyword);
    for (const auto& dk : drill.keywords) pushUniqueKw(dk);
    for (const auto& kw : kwList) {
        std::string kwExpr =
            "(LOWER(p.name) LIKE ? ESCAPE '\\' OR LOWER(h.name) LIKE ? ESCAPE '\\' OR LOWER(t.dest_ip) LIKE ? ESCAPE '\\' "
            "OR CAST(t.dest_port AS TEXT) LIKE ? ESCAPE '\\' OR LOWER(r.name) LIKE ? ESCAPE '\\' OR LOWER(o.name) LIKE ? ESCAPE '\\' "
            "OR LOWER(s.name) LIKE ? ESCAPE '\\' OR (t.inbound_port > 0 AND CAST(t.inbound_port AS TEXT) LIKE ? ESCAPE '\\') "
            "OR LOWER(it.name) LIKE ? ESCAPE '\\'";
        auto cm = LanDeviceService::ExpandKeywordForClients(kw);
        if (cm.matchAllHotspot) {
            kwExpr += " OR s.name LIKE '192.168.137.%' OR LOWER(p.name) LIKE '[hotspot]%'";
        }
        if (cm.matchAllRemote) {
            kwExpr += " OR (s.name != '' AND s.name != '127.0.0.1' AND s.name != '::1') OR LOWER(p.name) LIKE '[lan]%' OR LOWER(p.name) LIKE '[hotspot]%'";
        }
        KeywordLikeBind kb;
        kb.likePattern = "%" + EscapeLikePattern(ToLowerAscii(kw)) + "%";
        if (!cm.matchedIps.empty()) {
            kwExpr += " OR s.name IN (";
            for (size_t i = 0; i < cm.matchedIps.size(); ++i) {
                if (i > 0) kwExpr += ",";
                kwExpr += "?";
            }
            kwExpr += ")";
            kb.extraClientIps = std::move(cm.matchedIps);
        }
        kwExpr += ")";
        clauses.push_back(std::move(kwExpr));
        f.keywordBinds.push_back(std::move(kb));
    }

    if (clauses.empty()) {
        f.whereSql = "1=1";
    } else {
        for (size_t i = 0; i < clauses.size(); ++i) {
            if (i > 0) f.whereSql += " AND ";
            f.whereSql += clauses[i];
        }
    }
    return f;
}

int BindV3Filter(sqlite3_stmt* stmt, const V3Filter& f) {
    int idx = 1;
    if (f.startEpoch.has_value()) sqlite3_bind_int64(stmt, idx++, *f.startEpoch);
    if (f.endEpoch.has_value())   sqlite3_bind_int64(stmt, idx++, *f.endEpoch);
    if (f.typeId.has_value())     sqlite3_bind_int(stmt, idx++, *f.typeId);
    for (const auto& [_, txt] : f.drillTextBinds) {
        sqlite3_bind_text(stmt, idx++, txt.c_str(), -1, SQLITE_TRANSIENT);
    }
    if (f.drillPort.has_value())        sqlite3_bind_int(stmt, idx++, *f.drillPort);
    if (f.drillInboundPort.has_value()) sqlite3_bind_int(stmt, idx++, *f.drillInboundPort);
    if (f.drillProto.has_value())       sqlite3_bind_int(stmt, idx++, *f.drillProto);
    for (const auto& kb : f.keywordBinds) {
        for (int i = 0; i < 9; ++i) {
            sqlite3_bind_text(stmt, idx++, kb.likePattern.c_str(), -1, SQLITE_TRANSIENT);
        }
        for (const auto& ip : kb.extraClientIps) {
            sqlite3_bind_text(stmt, idx++, ip.c_str(), -1, SQLITE_TRANSIENT);
        }
    }
    return idx;
}

constexpr const char* kV3FromJoin =
    "FROM traffic_hourly_v3 t "
    "JOIN dim_process p ON t.process_id = p.id "
    "JOIN dim_host h ON t.host_id = h.id "
    "JOIN dim_rule r ON t.rule_id = r.id "
    "JOIN dim_outbound o ON t.outbound_id = o.id "
    "JOIN dim_source_ip s ON t.source_ip_id = s.id "
    "JOIN dim_inbound_type it ON t.inbound_type_id = it.id ";

std::string BuildV3FromJoin(
    const DrillFilter& drill,
    const std::string& keyword,
    bool needP, bool needH, bool needR, bool needO, bool needS, bool needIt) {
    bool hasKw = !TrimAscii(keyword).empty();
    if (!hasKw) {
        for (const auto& dk : drill.keywords) {
            if (!TrimAscii(dk).empty()) { hasKw = true; break; }
        }
    }
    if (hasKw) return kV3FromJoin;

    if (drill.process.has_value() && !drill.process->empty()) needP = true;
    if (drill.host.has_value() && !drill.host->empty()) needH = true;
    if (drill.rule.has_value() && !drill.rule->empty()) needR = true;
    if (drill.outbound.has_value() && !drill.outbound->empty()) needO = true;
    if (drill.sourceIp.has_value() && !drill.sourceIp->empty()) needS = true;
    if (drill.inboundType.has_value() && !drill.inboundType->empty()) needIt = true;

    std::string out = "FROM traffic_hourly_v3 t ";
    if (needP)  out += "JOIN dim_process p ON t.process_id = p.id ";
    if (needH)  out += "JOIN dim_host h ON t.host_id = h.id ";
    if (needR)  out += "JOIN dim_rule r ON t.rule_id = r.id ";
    if (needO)  out += "JOIN dim_outbound o ON t.outbound_id = o.id ";
    if (needS)  out += "JOIN dim_source_ip s ON t.source_ip_id = s.id ";
    if (needIt) out += "JOIN dim_inbound_type it ON t.inbound_type_id = it.id ";
    return out;
}

constexpr const char* kEventFromJoin =
    "FROM connection_events e "
    "JOIN dim_process p ON e.process_id = p.id "
    "JOIN dim_host h ON e.host_id = h.id "
    "JOIN dim_rule r ON e.rule_id = r.id "
    "JOIN dim_outbound o ON e.outbound_id = o.id "
    "JOIN dim_source_ip s ON e.source_ip_id = s.id ";

void FormatOutboundCountDistribution(
    std::vector<std::pair<std::string, int64_t>>& items,
    int64_t totalCount,
    std::string& outSummary,
    std::string& outTooltip) {
    outSummary.clear();
    outTooltip.clear();
    if (totalCount <= 0 || items.empty()) return;

    std::sort(items.begin(), items.end(), [](const auto& a, const auto& b) {
        return a.second > b.second;
    });

    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) outTooltip += "\r\n";
        char buf[128];
        std::snprintf(buf, sizeof(buf), "%.1f%% (%lld)",
            items[i].second * 100.0 / static_cast<double>(totalCount),
            static_cast<long long>(items[i].second));
        outTooltip += items[i].first + ": " + buf;
    }

    auto fmtPart = [totalCount](const std::string& label, int64_t cnt) {
        int pct = static_cast<int>(std::llround(cnt * 100.0 / static_cast<double>(totalCount)));
        return label + " " + std::to_string(pct) + "%";
    };

    if (items.size() <= 2) {
        for (size_t i = 0; i < items.size(); ++i) {
            if (i > 0) outSummary += " · ";
            outSummary += fmtPart(items[i].first, items[i].second);
        }
        return;
    }

    outSummary = fmtPart(items[0].first, items[0].second) + " · " + fmtPart(items[1].first, items[1].second);
    int64_t rest = 0;
    for (size_t i = 2; i < items.size(); ++i) rest += items[i].second;
    double restPct = rest * 100.0 / static_cast<double>(totalCount);
    if (restPct >= 0.5) {
        outSummary += " · " + Localization::T("Common.Other") + " " + std::to_string(static_cast<int>(std::llround(restPct))) + "%";
    }
}

constexpr const char* kDimTableNames[6] = {
    "dim_process",
    "dim_host",
    "dim_rule",
    "dim_outbound",
    "dim_source_ip",
    "dim_inbound_type"
};

constexpr const char* kV3SecondaryIndexesSql = R"SQL(
    CREATE INDEX IF NOT EXISTS idx_v3_type_hour
    ON traffic_hourly_v3 (type_id, hour_epoch);

    CREATE INDEX IF NOT EXISTS idx_v3_proc_hour
    ON traffic_hourly_v3 (process_id, hour_epoch);

    CREATE INDEX IF NOT EXISTS idx_v3_host_hour
    ON traffic_hourly_v3 (host_id, hour_epoch);

    CREATE INDEX IF NOT EXISTS idx_v3_outbound_hour
    ON traffic_hourly_v3 (outbound_id, hour_epoch);

    CREATE INDEX IF NOT EXISTS idx_v3_srcip_hour
    ON traffic_hourly_v3 (source_ip_id, hour_epoch);

    CREATE INDEX IF NOT EXISTS idx_v3_fail_hour
    ON traffic_hourly_v3 (hour_epoch) WHERE fail_count > 0;
)SQL";

std::string JoinInt64List(const std::vector<int64_t>& ids) {
    std::string out;
    out.reserve(ids.size() * 8);
    for (size_t i = 0; i < ids.size(); ++i) {
        if (i > 0) out.push_back(',');
        out += std::to_string(ids[i]);
    }
    return out;
}

std::string BuildPlaceholders(size_t count) {
    std::string out;
    if (count == 0) return out;
    out.reserve(count * 2);
    for (size_t i = 0; i < count; ++i) {
        if (i > 0) out.push_back(',');
        out.push_back('?');
    }
    return out;
}

bool ExecSqlChecked(sqlite3* db, const char* sql, std::string& outErr) {
    char* err = nullptr;
    int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        outErr = err ? err : sqlite3_errmsg(db);
        if (err) sqlite3_free(err);
        return false;
    }
    return true;
}

bool RunChunkedBackup(sqlite3* destDb, sqlite3* srcDb, std::string& outErr) {
    sqlite3_backup* b = sqlite3_backup_init(destDb, "main", srcDb, "main");
    if (!b) {
        outErr = sqlite3_errmsg(destDb);
        return false;
    }
    constexpr int kPagesPerStep = 256;
    constexpr int kMaxBusyRetries = 400; // ~6s total retry budget at 15ms/retry
    int busyRetries = 0;
    int rc = SQLITE_OK;
    do {
        rc = sqlite3_backup_step(b, kPagesPerStep);
        if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) {
            if (++busyRetries > kMaxBusyRetries) {
                break;
            }
            sqlite3_sleep(15);
        }
    } while (rc == SQLITE_OK || rc == SQLITE_BUSY || rc == SQLITE_LOCKED);

    int finishRc = sqlite3_backup_finish(b);
    if (rc == SQLITE_DONE && finishRc == SQLITE_OK) {
        return true;
    }
    outErr = sqlite3_errmsg(destDb);
    return false;
}

} // namespace

int TrafficDatabase::SourceToId(const std::string& s) {
    if (EqualsIgnoreCase(s, "etw")) return 1;
    if (EqualsIgnoreCase(s, "proxy_log")) return 2;
    if (EqualsIgnoreCase(s, "process_proxy")) return 3;
    return 0;
}
const char* TrafficDatabase::IdToSource(int id) {
    switch (id) {
        case 1: return "etw";
        case 2: return "proxy_log";
        case 3: return "process_proxy";
        default: return "proxy";
    }
}
int TrafficDatabase::EventKindToId(const std::string& k) {
    if (EqualsIgnoreCase(k, "REJECT")) return 1;
    if (EqualsIgnoreCase(k, "RELAY_ERROR")) return 2;
    if (EqualsIgnoreCase(k, "CONNECTED")) return 3;
    return 0; // DIAL_ERROR
}
const char* TrafficDatabase::IdToEventKind(int id) {
    switch (id) {
        case 1: return "REJECT";
        case 2: return "RELAY_ERROR";
        case 3: return "CONNECTED";
        default: return "DIAL_ERROR";
    }
}
int TrafficDatabase::TypeToId(const std::string& t) {
    if (EqualsIgnoreCase(t, "PROXY")) return 0;
    if (EqualsIgnoreCase(t, "DIRECT") || EqualsIgnoreCase(t, "PASS")) return 1;
    if (EqualsIgnoreCase(t, "SYSTEM")) return 2;
    if (EqualsIgnoreCase(t, "REJECT") || EqualsIgnoreCase(t, "REJECT-DROP")) return 3;
    return 0;
}
const char* TrafficDatabase::IdToType(int id) {
    switch (id) {
        case 0: return "PROXY";
        case 1: return "DIRECT";
        case 2: return "SYSTEM";
        case 3: return "REJECT";
        default: return "PROXY";
    }
}
int TrafficDatabase::ProtoToId(const std::string& p) {
    if (EqualsIgnoreCase(p, "UDP")) return 1;
    if (EqualsIgnoreCase(p, "TCP")) return 0;
    return 2;
}
const char* TrafficDatabase::IdToProto(int id) {
    switch (id) {
        case 0: return "TCP";
        case 1: return "UDP";
        default: return "OTHER";
    }
}

TrafficDatabase::TrafficDatabase(const std::wstring& dbPath)
    : dbPath_(dbPath), dbPathUtf8_(WideToUtf8(dbPath)) {
    std::error_code ec;
    fs::path p(dbPath);
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
    std::lock_guard<std::mutex> lock(dbMutex_);
    OpenAndInitializeLocked();
}

TrafficDatabase::~TrafficDatabase() {
    InterruptQueries();
    std::lock_guard<std::mutex> dbLock(dbMutex_);
    std::unique_lock<std::shared_mutex> barrier(commitBarrier_);
    std::lock_guard<std::mutex> qLock(queryMutex_);
    CloseQueryDbUnderLocks();
    FinalizeDimStmtsLocked();
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

bool TrafficDatabase::IsHealthy() const {
    std::lock_guard<std::mutex> lock(dbMutex_);
    std::lock_guard<std::mutex> hLock(queryHandleMutex_);
    return db_ != nullptr && queryDb_ != nullptr;
}

std::shared_lock<std::shared_mutex> TrafficDatabase::AcquireReadSnapshotGuard() const {
    return std::shared_lock<std::shared_mutex>(commitBarrier_);
}

void TrafficDatabase::InterruptQueries() const {
    std::lock_guard<std::mutex> lock(queryHandleMutex_);
    if (queryDb_) {
        sqlite3_interrupt(queryDb_);
    }
}

void TrafficDatabase::OpenQueryDbUnderLocks() {
    CloseQueryDbUnderLocks();
    if (!db_) return;
    sqlite3* ro = nullptr;
    int rc = sqlite3_open_v2(
        dbPathUtf8_.c_str(),
        &ro,
        SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX,
        nullptr);
    if (rc != SQLITE_OK) {
        Logger::Error("TrafficDatabase", std::string("Failed opening read-only query connection: ") + (ro ? sqlite3_errmsg(ro) : "out of memory"));
        if (ro) sqlite3_close(ro);
        return;
    }
    std::string pragmaErr;
    if (!ExecSqlChecked(ro, "PRAGMA busy_timeout=5000; PRAGMA query_only=ON; PRAGMA cache_size=-8192; PRAGMA temp_store=MEMORY;", pragmaErr)) {
        Logger::Warn("TrafficDatabase", "Failed configuring read-only query connection pragmas: " + pragmaErr);
    }
    std::lock_guard<std::mutex> hLock(queryHandleMutex_);
    queryDb_ = ro;
}

void TrafficDatabase::CloseQueryDbUnderLocks() {
    std::lock_guard<std::mutex> hLock(queryHandleMutex_);
    if (queryDb_) {
        sqlite3_close(queryDb_);
        queryDb_ = nullptr;
    }
}

void TrafficDatabase::PrepareDimStmtsLocked() {
    FinalizeDimStmtsLocked();
    if (!db_) return;
    for (size_t i = 0; i < kDimTableCount; ++i) {
        std::string insSql = std::string("INSERT OR IGNORE INTO ") + kDimTableNames[i] + " (name) VALUES (?);";
        if (sqlite3_prepare_v2(db_, insSql.c_str(), -1, &dimInsertStmts_[i], nullptr) != SQLITE_OK) {
            Logger::Error("TrafficDatabase", std::string("Failed preparing dim insert for ") + kDimTableNames[i] + ": " + sqlite3_errmsg(db_));
            dimInsertStmts_[i] = nullptr;
        }
        std::string selSql = std::string("SELECT id FROM ") + kDimTableNames[i] + " WHERE name = ?;";
        if (sqlite3_prepare_v2(db_, selSql.c_str(), -1, &dimSelectStmts_[i], nullptr) != SQLITE_OK) {
            Logger::Error("TrafficDatabase", std::string("Failed preparing dim select for ") + kDimTableNames[i] + ": " + sqlite3_errmsg(db_));
            dimSelectStmts_[i] = nullptr;
        }
    }
}

void TrafficDatabase::FinalizeDimStmtsLocked() {
    for (size_t i = 0; i < kDimTableCount; ++i) {
        if (dimInsertStmts_[i]) {
            sqlite3_finalize(dimInsertStmts_[i]);
            dimInsertStmts_[i] = nullptr;
        }
        if (dimSelectStmts_[i]) {
            sqlite3_finalize(dimSelectStmts_[i]);
            dimSelectStmts_[i] = nullptr;
        }
    }
}

int TrafficDatabase::CheckIntegrityLocked() {
    if (!db_) return -1;
    StmtGuard s;
    int rc = sqlite3_prepare_v2(db_, "PRAGMA quick_check(1);", -1, &s.stmt, nullptr);
    if (rc != SQLITE_OK) {
        if (rc == SQLITE_CORRUPT || rc == SQLITE_NOTADB) return 0;
        return -1;
    }
    rc = sqlite3_step(s.stmt);
    if (rc == SQLITE_ROW) {
        std::string res = ColText(s.stmt, 0);
        return EqualsIgnoreCase(res, "ok") ? 1 : 0;
    }
    if (rc == SQLITE_CORRUPT || rc == SQLITE_NOTADB) return 0;
    return -1;
}

void TrafficDatabase::QuarantineCorruptDbLocked() {
    InterruptQueries();
    {
        std::unique_lock<std::shared_mutex> barrier(commitBarrier_);
        std::lock_guard<std::mutex> qLock(queryMutex_);
        CloseQueryDbUnderLocks();
    }
    FinalizeDimStmtsLocked();
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t suf[48];
    std::swprintf(suf, 48, L".corrupt.%04u%02u%02u_%02u%02u%02u",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::error_code ec;
    bool moved = false;
    if (fs::exists(dbPath_, ec)) {
        fs::rename(dbPath_, dbPath_ + suf, ec);
        moved = !ec;
    }
    if (fs::exists(dbPath_ + L"-wal", ec)) {
        fs::rename(dbPath_ + L"-wal", dbPath_ + suf + L"-wal", ec);
    }
    fs::remove(dbPath_ + L"-shm", ec);
    if (moved) {
        recoveredFromCorruption_ = true;
        Logger::Error("TrafficDatabase", "Corrupt database quarantined and recreated cleanly.");
    } else {
        Logger::Error("TrafficDatabase", "Failed to quarantine database file (may be locked).");
    }
}

void TrafficDatabase::PruneOrphanDimensionsLocked() {
    if (!db_) return;
    if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        Logger::Warn("TrafficDatabase", std::string("PruneOrphanDimensions BEGIN failed: ") + sqlite3_errmsg(db_));
        return;
    }
    const char* pruneSql =
        "DELETE FROM dim_process WHERE id NOT IN (SELECT DISTINCT process_id FROM traffic_hourly_v3) "
        "AND id NOT IN (SELECT DISTINCT process_id FROM connection_events);"
        "DELETE FROM dim_host WHERE id NOT IN (SELECT DISTINCT host_id FROM traffic_hourly_v3) "
        "AND id NOT IN (SELECT DISTINCT host_id FROM connection_events);"
        "DELETE FROM dim_rule WHERE id NOT IN (SELECT DISTINCT rule_id FROM traffic_hourly_v3) "
        "AND id NOT IN (SELECT DISTINCT rule_id FROM connection_events);"
        "DELETE FROM dim_outbound WHERE id NOT IN (SELECT DISTINCT outbound_id FROM traffic_hourly_v3) "
        "AND id NOT IN (SELECT DISTINCT outbound_id FROM connection_events);"
        "DELETE FROM dim_source_ip WHERE id NOT IN (SELECT DISTINCT source_ip_id FROM traffic_hourly_v3) "
        "AND id NOT IN (SELECT DISTINCT source_ip_id FROM connection_events);"
        "DELETE FROM dim_inbound_type WHERE id NOT IN (SELECT DISTINCT inbound_type_id FROM traffic_hourly_v3);";
    std::string err;
    bool ok = ExecSqlChecked(db_, pruneSql, err);
    if (ok) {
        ok = ExecSqlChecked(db_, "COMMIT;", err);
    }
    if (!ok) {
        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        Logger::Warn("TrafficDatabase", "PruneOrphanDimensions failed; rolled back: " + err);
    }
    LoadDimCachesLocked();
}

bool TrafficDatabase::ApplyPragmasLocked() {
    if (!db_) return false;
    // Set auto_vacuum=INCREMENTAL before journal_mode=WAL so brand-new empty databases initialize with incremental auto_vacuum.
    const char* pragmas =
        "PRAGMA auto_vacuum=INCREMENTAL;"
        "PRAGMA journal_mode=WAL;"
        "PRAGMA synchronous=NORMAL;"
        "PRAGMA cache_size=-8192;"
        "PRAGMA temp_store=MEMORY;";
    std::string err;
    if (!ExecSqlChecked(db_, pragmas, err)) {
        Logger::Error("TrafficDatabase", "Failed applying SQLite pragmas: " + err);
        return false;
    }
    return true;
}

int TrafficDatabase::GetSchemaVersionLocked() {
    if (!db_) return 0;
    bool hasSchemaMeta = false;
    {
        StmtGuard chk;
        if (sqlite3_prepare_v2(db_, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_meta';", -1, &chk.stmt, nullptr) == SQLITE_OK) {
            hasSchemaMeta = (sqlite3_step(chk.stmt) == SQLITE_ROW);
        }
    }
    if (!hasSchemaMeta) return 0;
    StmtGuard vq;
    if (sqlite3_prepare_v2(db_, "SELECT value FROM schema_meta WHERE key='schema_version';", -1, &vq.stmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(vq.stmt) == SQLITE_ROW) {
            return std::atoi(ColText(vq.stmt, 0).c_str());
        }
    }
    return 0;
}

int TrafficDatabase::GetAutoVacuumModeLocked() {
    if (!db_) return 0;
    StmtGuard q;
    if (sqlite3_prepare_v2(db_, "PRAGMA auto_vacuum;", -1, &q.stmt, nullptr) == SQLITE_OK &&
        sqlite3_step(q.stmt) == SQLITE_ROW) {
        return sqlite3_column_int(q.stmt, 0);
    }
    return 0;
}

bool TrafficDatabase::CreateV3TablesLocked() {
    if (!db_) return false;
    const char* ddl = R"SQL(
        CREATE TABLE IF NOT EXISTS schema_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS dim_process (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE
        );

        CREATE TABLE IF NOT EXISTS dim_host (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE
        );

        CREATE TABLE IF NOT EXISTS dim_rule (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE
        );

        CREATE TABLE IF NOT EXISTS dim_outbound (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE
        );

        CREATE TABLE IF NOT EXISTS dim_source_ip (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE
        );

        CREATE TABLE IF NOT EXISTS dim_inbound_type (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE
        );

        CREATE TABLE IF NOT EXISTS traffic_hourly_v3 (
            hour_epoch INTEGER NOT NULL,
            source_id INTEGER NOT NULL,
            type_id INTEGER NOT NULL,
            process_id INTEGER NOT NULL,
            host_id INTEGER NOT NULL,
            dest_ip TEXT NOT NULL,
            dest_port INTEGER NOT NULL,
            proto_id INTEGER NOT NULL,
            rule_id INTEGER NOT NULL,
            outbound_id INTEGER NOT NULL,
            source_ip_id INTEGER NOT NULL,
            inbound_port INTEGER NOT NULL DEFAULT 0,
            inbound_type_id INTEGER NOT NULL,
            upload_bytes INTEGER NOT NULL DEFAULT 0,
            download_bytes INTEGER NOT NULL DEFAULT 0,
            conn_count INTEGER NOT NULL DEFAULT 0,
            fail_count INTEGER NOT NULL DEFAULT 0,
            UNIQUE (
                hour_epoch, source_id, type_id, process_id, host_id,
                dest_ip, dest_port, proto_id, rule_id, outbound_id,
                source_ip_id, inbound_port, inbound_type_id
            )
        );

        CREATE TABLE IF NOT EXISTS connection_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_epoch INTEGER NOT NULL,
            source_id INTEGER NOT NULL,
            event_kind INTEGER NOT NULL,
            type_id INTEGER NOT NULL,
            process_id INTEGER NOT NULL,
            host_id INTEGER NOT NULL,
            dest_ip TEXT NOT NULL,
            dest_port INTEGER NOT NULL,
            proto_id INTEGER NOT NULL,
            rule_id INTEGER NOT NULL,
            outbound_id INTEGER NOT NULL,
            source_ip_id INTEGER NOT NULL,
            error_reason TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_evt_ts
        ON connection_events (ts_epoch DESC);

        CREATE INDEX IF NOT EXISTS idx_evt_proc_ts
        ON connection_events (process_id, ts_epoch DESC);

        CREATE INDEX IF NOT EXISTS idx_evt_host_ts
        ON connection_events (host_id, ts_epoch DESC);

        CREATE INDEX IF NOT EXISTS idx_evt_kind_ts
        ON connection_events (event_kind, ts_epoch DESC);

        CREATE TABLE IF NOT EXISTS process_paths (
            process_key TEXT PRIMARY KEY,
            exe_path TEXT NOT NULL
        );
    )SQL";
    std::string err;
    if (!ExecSqlChecked(db_, ddl, err)) {
        Logger::Error("TrafficDatabase", "CreateV3TablesLocked DDL failed: " + err);
        return false;
    }
    return true;
}

void TrafficDatabase::LoadDimCachesLocked() {
    dimProcCache_.clear();
    dimHostCache_.clear();
    dimRuleCache_.clear();
    dimOutboundCache_.clear();
    dimSrcIpCache_.clear();
    dimInTypeCache_.clear();

    auto loadOne = [&](const char* sql, std::unordered_map<std::string, int64_t>& dst) {
        StmtGuard s;
        if (sqlite3_prepare_v2(db_, sql, -1, &s.stmt, nullptr) == SQLITE_OK) {
            while (sqlite3_step(s.stmt) == SQLITE_ROW) {
                int64_t id = sqlite3_column_int64(s.stmt, 0);
                std::string name = ColText(s.stmt, 1);
                dst.emplace(std::move(name), id);
            }
        }
    };
    loadOne("SELECT id, name FROM dim_process;", dimProcCache_);
    loadOne("SELECT id, name FROM dim_host;", dimHostCache_);
    loadOne("SELECT id, name FROM dim_rule;", dimRuleCache_);
    loadOne("SELECT id, name FROM dim_outbound;", dimOutboundCache_);
    loadOne("SELECT id, name FROM dim_source_ip;", dimSrcIpCache_);
    loadOne("SELECT id, name FROM dim_inbound_type;", dimInTypeCache_);
}

int64_t TrafficDatabase::GetOrCreateDimIdLocked(
    DimTable dim,
    std::unordered_map<std::string, int64_t>& cache,
    const std::string& value) {
    auto it = cache.find(value);
    if (it != cache.end()) return it->second;

    const size_t idx = static_cast<size_t>(dim);
    if (idx >= kDimTableCount || !db_) return 0;

    if (!dimInsertStmts_[idx]) {
        std::string insSql = std::string("INSERT OR IGNORE INTO ") + kDimTableNames[idx] + " (name) VALUES (?);";
        if (sqlite3_prepare_v2(db_, insSql.c_str(), -1, &dimInsertStmts_[idx], nullptr) != SQLITE_OK) {
            dimInsertStmts_[idx] = nullptr;
            return 0;
        }
    }
    if (!dimSelectStmts_[idx]) {
        std::string selSql = std::string("SELECT id FROM ") + kDimTableNames[idx] + " WHERE name = ?;";
        if (sqlite3_prepare_v2(db_, selSql.c_str(), -1, &dimSelectStmts_[idx], nullptr) != SQLITE_OK) {
            dimSelectStmts_[idx] = nullptr;
            return 0;
        }
    }

    int64_t id = 0;
    sqlite3_stmt* insStmt = dimInsertStmts_[idx];
    sqlite3_reset(insStmt);
    sqlite3_bind_text(insStmt, 1, value.c_str(), static_cast<int>(value.size()), SQLITE_STATIC);
    int insRc = sqlite3_step(insStmt);
    bool insertedNew = (insRc == SQLITE_DONE && sqlite3_changes(db_) > 0);
    if (insertedNew) {
        id = sqlite3_last_insert_rowid(db_);
    }
    sqlite3_reset(insStmt);
    sqlite3_clear_bindings(insStmt);

    if (id <= 0) {
        sqlite3_stmt* selStmt = dimSelectStmts_[idx];
        sqlite3_reset(selStmt);
        sqlite3_bind_text(selStmt, 1, value.c_str(), static_cast<int>(value.size()), SQLITE_STATIC);
        if (sqlite3_step(selStmt) == SQLITE_ROW) {
            id = sqlite3_column_int64(selStmt, 0);
        }
        sqlite3_reset(selStmt);
        sqlite3_clear_bindings(selStmt);
    }

    if (id > 0) cache.emplace(value, id);
    return id;
}

bool TrafficDatabase::MigrateFromV1IfNeededLocked() {
    // 检测是否存在旧版 traffic_hourly 表
    bool hasLegacyTable = false;
    {
        StmtGuard chk;
        if (sqlite3_prepare_v2(db_, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='traffic_hourly';", -1, &chk.stmt, nullptr) == SQLITE_OK) {
            hasLegacyTable = (sqlite3_step(chk.stmt) == SQLITE_ROW);
        }
    }

    if (!hasLegacyTable) {
        return true;
    }

    Logger::Info("TrafficDatabase", "Migrating legacy v1 traffic_hourly table to Schema v5...");
    if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) return false;

    int64_t defSrcIpId = GetOrCreateDimIdLocked(DimTable::SourceIp, dimSrcIpCache_, "127.0.0.1");
    int64_t defInTypeId = GetOrCreateDimIdLocked(DimTable::InboundType, dimInTypeCache_, "");

    const char* upsertHourly = R"SQL(
        INSERT INTO traffic_hourly_v3 (
            hour_epoch, source_id, type_id, process_id, host_id,
            dest_ip, dest_port, proto_id, rule_id, outbound_id,
            source_ip_id, inbound_port, inbound_type_id,
            upload_bytes, download_bytes
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
        ON CONFLICT(hour_epoch, source_id, type_id, process_id, host_id, dest_ip, dest_port, proto_id, rule_id, outbound_id, source_ip_id, inbound_port, inbound_type_id)
        DO UPDATE SET
            upload_bytes = upload_bytes + excluded.upload_bytes,
            download_bytes = download_bytes + excluded.download_bytes;
    )SQL";

    StmtGuard q, uh;
    bool ok =
        defSrcIpId > 0 && defInTypeId > 0 &&
        sqlite3_prepare_v2(db_, "SELECT hour_bucket, source, traffic_type, process, host, dest_ip, dest_port, protocol, rule, outbound, upload_bytes, download_bytes FROM traffic_hourly;", -1, &q.stmt, nullptr) == SQLITE_OK &&
        sqlite3_prepare_v2(db_, upsertHourly, -1, &uh.stmt, nullptr) == SQLITE_OK;

    int64_t migrated = 0;
    if (ok) {
        while (sqlite3_step(q.stmt) == SQLITE_ROW) {
            std::string hb = ColText(q.stmt, 0);
            int64_t hrEpoch = EpochFromLocalHourBucket(hb);
            if (hrEpoch <= 0) hrEpoch = CurrentUtcHourEpoch();

            int srcId = SourceToId(ColText(q.stmt, 1));
            int typeId = TypeToId(ColText(q.stmt, 2));
            int64_t procId = GetOrCreateDimIdLocked(DimTable::Process, dimProcCache_, ColText(q.stmt, 3, "<unknown>"));
            int64_t hostId = GetOrCreateDimIdLocked(DimTable::Host, dimHostCache_, ColText(q.stmt, 4));
            std::string destIp = ColText(q.stmt, 5);
            int destPort = sqlite3_column_int(q.stmt, 6);
            int protoId = ProtoToId(ColText(q.stmt, 7));
            int64_t ruleId = GetOrCreateDimIdLocked(DimTable::Rule, dimRuleCache_, ColText(q.stmt, 8, "<none>"));
            int64_t obId = GetOrCreateDimIdLocked(DimTable::Outbound, dimOutboundCache_, ColText(q.stmt, 9, "<unknown>"));
            int64_t up = sqlite3_column_int64(q.stmt, 10);
            int64_t dn = sqlite3_column_int64(q.stmt, 11);
            if (up <= 0 && dn <= 0) continue;
            if (procId <= 0 || hostId <= 0 || ruleId <= 0 || obId <= 0) { ok = false; break; }

            sqlite3_reset(uh.stmt);
            sqlite3_bind_int64(uh.stmt, 1, hrEpoch);
            sqlite3_bind_int(uh.stmt, 2, srcId);
            sqlite3_bind_int(uh.stmt, 3, typeId);
            sqlite3_bind_int64(uh.stmt, 4, procId);
            sqlite3_bind_int64(uh.stmt, 5, hostId);
            sqlite3_bind_text(uh.stmt, 6, destIp.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int(uh.stmt, 7, destPort);
            sqlite3_bind_int(uh.stmt, 8, protoId);
            sqlite3_bind_int64(uh.stmt, 9, ruleId);
            sqlite3_bind_int64(uh.stmt, 10, obId);
            sqlite3_bind_int64(uh.stmt, 11, defSrcIpId);
            sqlite3_bind_int64(uh.stmt, 12, defInTypeId);
            sqlite3_bind_int64(uh.stmt, 13, up);
            sqlite3_bind_int64(uh.stmt, 14, dn);
            if (sqlite3_step(uh.stmt) != SQLITE_DONE) { ok = false; break; }

            ++migrated;
        }
    }

    if (ok) {
        // 迁移 collector_meta 中的 first_seen_at / last_seen_at
        StmtGuard cm;
        if (sqlite3_prepare_v2(db_, "SELECT key, value FROM collector_meta;", -1, &cm.stmt, nullptr) == SQLITE_OK) {
            while (sqlite3_step(cm.stmt) == SQLITE_ROW) {
                std::string k = ColText(cm.stmt, 0);
                std::string v = ColText(cm.stmt, 1);
                StmtGuard insM;
                if (sqlite3_prepare_v2(db_, "INSERT OR IGNORE INTO schema_meta (key, value) VALUES (?, ?);", -1, &insM.stmt, nullptr) == SQLITE_OK) {
                    sqlite3_bind_text(insM.stmt, 1, k.c_str(), -1, SQLITE_TRANSIENT);
                    sqlite3_bind_text(insM.stmt, 2, v.c_str(), -1, SQLITE_TRANSIENT);
                    sqlite3_step(insM.stmt);
                }
            }
        }
        std::string err;
        ok = ExecSqlChecked(db_,
            "DROP TABLE IF EXISTS traffic_hourly;"
            "DROP TABLE IF EXISTS collector_meta;"
            "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('schema_version', '3');", err);
        if (ok && ExecSqlChecked(db_, "COMMIT;", err)) {
            Logger::Info("TrafficDatabase", "Migration from v1 completed: " + std::to_string(migrated) + " rows migrated.");
            return true;
        }
        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        LoadDimCachesLocked();
        Logger::Error("TrafficDatabase", "Migration from v1 COMMIT failed; rolled back: " + err);
        return false;
    } else {
        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        LoadDimCachesLocked();
        Logger::Error("TrafficDatabase", "Migration from v1 failed; rolled back.");
        return false;
    }
}

bool TrafficDatabase::MigrateFromV2IfNeededLocked() {
    bool hasV2Table = false;
    {
        StmtGuard chk;
        if (sqlite3_prepare_v2(db_, "SELECT 1 FROM sqlite_master WHERE type='table' AND name='traffic_hourly_v2';", -1, &chk.stmt, nullptr) == SQLITE_OK) {
            hasV2Table = (sqlite3_step(chk.stmt) == SQLITE_ROW);
        }
    }

    if (!hasV2Table) {
        return true;
    }

    Logger::Info("TrafficDatabase", "Migrating Schema v2 traffic_hourly_v2 (adding client/inbound dimensions)...");
    if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) return false;

    int64_t defSrcIpId = GetOrCreateDimIdLocked(DimTable::SourceIp, dimSrcIpCache_, "127.0.0.1");
    int64_t defInTypeId = GetOrCreateDimIdLocked(DimTable::InboundType, dimInTypeCache_, "");

    int64_t existingV3Rows = 0;
    {
        StmtGuard cnt;
        if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM traffic_hourly_v3;", -1, &cnt.stmt, nullptr) == SQLITE_OK &&
            sqlite3_step(cnt.stmt) == SQLITE_ROW) {
            existingV3Rows = sqlite3_column_int64(cnt.stmt, 0);
        }
    }

    bool ok = false;
    int64_t migratedRows = 0;
    std::string errMsg;

    if (defSrcIpId > 0 && defInTypeId > 0 && existingV3Rows == 0) {
        // 目标表为空时直接执行单语句批量拷贝（规避 SQLite SELECT ... FROM ... ON CONFLICT 语法解析歧义）
        const char* fastSql = R"SQL(
            INSERT INTO traffic_hourly_v3 (
                hour_epoch, source_id, type_id, process_id, host_id,
                dest_ip, dest_port, proto_id, rule_id, outbound_id,
                source_ip_id, inbound_port, inbound_type_id,
                upload_bytes, download_bytes
            )
            SELECT
                hour_epoch, source_id, type_id, process_id, host_id,
                dest_ip, dest_port, proto_id, rule_id, outbound_id,
                ?, 0, ?,
                upload_bytes, download_bytes
            FROM traffic_hourly_v2;
        )SQL";
        StmtGuard st;
        if (sqlite3_prepare_v2(db_, fastSql, -1, &st.stmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(st.stmt, 1, defSrcIpId);
            sqlite3_bind_int64(st.stmt, 2, defInTypeId);
            if (sqlite3_step(st.stmt) == SQLITE_DONE) {
                migratedRows = sqlite3_changes(db_);
                ok = true;
            } else {
                errMsg = sqlite3_errmsg(db_);
            }
        } else {
            errMsg = sqlite3_errmsg(db_);
        }
    } else if (defSrcIpId > 0 && defInTypeId > 0) {
        // 目标表已有增量记录时采用标准预编译 VALUES UPSERT 逐行无损合并，完全兼容所有 winsqlite3 版本
        const char* selSql =
            "SELECT hour_epoch, source_id, type_id, process_id, host_id, "
            "dest_ip, dest_port, proto_id, rule_id, outbound_id, upload_bytes, download_bytes "
            "FROM traffic_hourly_v2;";
        const char* upsertSql = R"SQL(
            INSERT INTO traffic_hourly_v3 (
                hour_epoch, source_id, type_id, process_id, host_id,
                dest_ip, dest_port, proto_id, rule_id, outbound_id,
                source_ip_id, inbound_port, inbound_type_id,
                upload_bytes, download_bytes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
            ON CONFLICT(
                hour_epoch, source_id, type_id, process_id, host_id,
                dest_ip, dest_port, proto_id, rule_id, outbound_id,
                source_ip_id, inbound_port, inbound_type_id
            )
            DO UPDATE SET
                upload_bytes = upload_bytes + excluded.upload_bytes,
                download_bytes = download_bytes + excluded.download_bytes;
        )SQL";

        StmtGuard sel, up;
        if (sqlite3_prepare_v2(db_, selSql, -1, &sel.stmt, nullptr) == SQLITE_OK &&
            sqlite3_prepare_v2(db_, upsertSql, -1, &up.stmt, nullptr) == SQLITE_OK) {
            ok = true;
            while (true) {
                int rc = sqlite3_step(sel.stmt);
                if (rc == SQLITE_DONE) break;
                if (rc != SQLITE_ROW) {
                    errMsg = sqlite3_errmsg(db_);
                    ok = false;
                    break;
                }
                sqlite3_reset(up.stmt);
                sqlite3_bind_int64(up.stmt, 1, sqlite3_column_int64(sel.stmt, 0));
                sqlite3_bind_int(up.stmt, 2, sqlite3_column_int(sel.stmt, 1));
                sqlite3_bind_int(up.stmt, 3, sqlite3_column_int(sel.stmt, 2));
                sqlite3_bind_int64(up.stmt, 4, sqlite3_column_int64(sel.stmt, 3));
                sqlite3_bind_int64(up.stmt, 5, sqlite3_column_int64(sel.stmt, 4));
                const unsigned char* ipTxt = sqlite3_column_text(sel.stmt, 5);
                sqlite3_bind_text(up.stmt, 6, ipTxt ? reinterpret_cast<const char*>(ipTxt) : "", -1, SQLITE_TRANSIENT);
                sqlite3_bind_int(up.stmt, 7, sqlite3_column_int(sel.stmt, 6));
                sqlite3_bind_int(up.stmt, 8, sqlite3_column_int(sel.stmt, 7));
                sqlite3_bind_int64(up.stmt, 9, sqlite3_column_int64(sel.stmt, 8));
                sqlite3_bind_int64(up.stmt, 10, sqlite3_column_int64(sel.stmt, 9));
                sqlite3_bind_int64(up.stmt, 11, defSrcIpId);
                sqlite3_bind_int64(up.stmt, 12, defInTypeId);
                sqlite3_bind_int64(up.stmt, 13, sqlite3_column_int64(sel.stmt, 10));
                sqlite3_bind_int64(up.stmt, 14, sqlite3_column_int64(sel.stmt, 11));
                if (sqlite3_step(up.stmt) != SQLITE_DONE) {
                    errMsg = sqlite3_errmsg(db_);
                    ok = false;
                    break;
                }
                ++migratedRows;
            }
        } else {
            errMsg = sqlite3_errmsg(db_);
        }
    }

    if (ok) {
        ok = ExecSqlChecked(db_,
            "DROP TABLE IF EXISTS traffic_hourly_v2;"
            "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('schema_version', '3');", errMsg);
        if (ok && ExecSqlChecked(db_, "COMMIT;", errMsg)) {
            Logger::Info("TrafficDatabase", "Migration from Schema v2 completed seamlessly: " + std::to_string(migratedRows) + " rows migrated.");
            return true;
        }
        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        LoadDimCachesLocked();
        Logger::Error("TrafficDatabase", "Migration from Schema v2 COMMIT failed: " + errMsg);
        return false;
    } else {
        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        LoadDimCachesLocked();
        Logger::Error("TrafficDatabase", "Migration from Schema v2 failed: " + errMsg);
        return false;
    }
}

bool TrafficDatabase::InitializeSchemaAndCachesLocked(bool ensureAutoVacuumIfV5) {
    if (!db_) return false;
    ApplyPragmasLocked();

    const int curVer = GetSchemaVersionLocked();
    if (curVer >= 5) {
        if (ensureAutoVacuumIfV5 && GetAutoVacuumModeLocked() != 2) {
            FinalizeDimStmtsLocked();
            std::string err;
            if (!ExecSqlChecked(db_, "PRAGMA auto_vacuum = INCREMENTAL; VACUUM;", err)) {
                Logger::Warn("TrafficDatabase", "Failed enabling incremental auto_vacuum on restored v5 DB: " + err);
            }
        }
        LoadDimCachesLocked();
        PrepareDimStmtsLocked();
        return true;
    }

    if (!CreateV3TablesLocked()) return false;
    LoadDimCachesLocked();
    PrepareDimStmtsLocked();
    if (!MigrateFromV1IfNeededLocked()) return false;
    if (!MigrateFromV2IfNeededLocked()) return false;
    if (!MigrateToV4IfNeededLocked()) return false;
    if (!MigrateToV5IfNeededLocked()) return false;
    return true;
}

void TrafficDatabase::OpenAndInitializeLocked() {
    auto tryOpen = [&](int& outRc) -> bool {
        outRc = sqlite3_open_v2(dbPathUtf8_.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr);
        if (outRc != SQLITE_OK) {
            if (db_) { sqlite3_close(db_); db_ = nullptr; }
            return false;
        }
        sqlite3_busy_timeout(db_, 15000);
        return true;
    };

    int openRc = SQLITE_OK;
    bool opened = tryOpen(openRc);
    int integrity = opened ? CheckIntegrityLocked() : ((openRc == SQLITE_CORRUPT || openRc == SQLITE_NOTADB) ? 0 : -1);
    if (integrity == 0) {
        QuarantineCorruptDbLocked();
        if (!tryOpen(openRc)) {
            Logger::Error("TrafficDatabase", "Fatal: failed to open newly recreated SQLite database.");
            return;
        }
    } else if (!opened || integrity < 0) {
        Logger::Error("TrafficDatabase", "Database open/integrity check failed due to lock or I/O error; refusing destructive quarantine.");
        if (!opened) return;
    }

    InitializeSchemaAndCachesLocked(false);

    std::unique_lock<std::shared_mutex> barrier(commitBarrier_);
    std::lock_guard<std::mutex> qLock(queryMutex_);
    OpenQueryDbUnderLocks();
}

bool TrafficDatabase::MigrateToV4IfNeededLocked() {
    if (!db_) return false;
    bool hasConnCount = false;
    bool hasFailCount = false;
    {
        StmtGuard ti;
        if (sqlite3_prepare_v2(db_, "PRAGMA table_info(traffic_hourly_v3);", -1, &ti.stmt, nullptr) == SQLITE_OK) {
            while (sqlite3_step(ti.stmt) == SQLITE_ROW) {
                std::string col = ColText(ti.stmt, 1);
                if (col == "conn_count") hasConnCount = true;
                else if (col == "fail_count") hasFailCount = true;
            }
        }
    }

    if (hasConnCount && hasFailCount) {
        return true;
    }

    if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) return false;
    bool ok = true;
    std::string err;
    if (!hasConnCount) {
        if (!ExecSqlChecked(db_, "ALTER TABLE traffic_hourly_v3 ADD COLUMN conn_count INTEGER NOT NULL DEFAULT 0;", err)) {
            Logger::Error("TrafficDatabase", "Failed adding conn_count column: " + err);
            ok = false;
        }
    }
    if (ok && !hasFailCount) {
        if (!ExecSqlChecked(db_, "ALTER TABLE traffic_hourly_v3 ADD COLUMN fail_count INTEGER NOT NULL DEFAULT 0;", err)) {
            Logger::Error("TrafficDatabase", "Failed adding fail_count column: " + err);
            ok = false;
        }
    }
    if (ok && ExecSqlChecked(db_, "COMMIT;", err)) {
        Logger::Info("TrafficDatabase", "Added Schema v4 columns (conn_count, fail_count) to traffic_hourly_v3.");
        return true;
    }
    sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
    return false;
}

bool TrafficDatabase::MigrateToV5IfNeededLocked() {
    if (!db_) return false;

    bool isWithoutRowid = false;
    {
        StmtGuard probe;
        int rc = sqlite3_prepare_v2(db_, "SELECT _rowid_ FROM traffic_hourly_v3 LIMIT 1;", -1, &probe.stmt, nullptr);
        if (rc != SQLITE_OK) {
            isWithoutRowid = true;
        }
    }

    if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        Logger::Error("TrafficDatabase", std::string("Schema v5 migration BEGIN failed: ") + sqlite3_errmsg(db_));
        return false;
    }

    std::string err;
    bool ok = true;
    if (isWithoutRowid) {
        Logger::Info("TrafficDatabase", "Migrating traffic_hourly_v3 from WITHOUT ROWID to standard ROWID table (Schema v5)...");
        const char* rebuildSql = R"SQL(
            DROP TABLE IF EXISTS traffic_hourly_v5_new;
            CREATE TABLE traffic_hourly_v5_new (
                hour_epoch INTEGER NOT NULL,
                source_id INTEGER NOT NULL,
                type_id INTEGER NOT NULL,
                process_id INTEGER NOT NULL,
                host_id INTEGER NOT NULL,
                dest_ip TEXT NOT NULL,
                dest_port INTEGER NOT NULL,
                proto_id INTEGER NOT NULL,
                rule_id INTEGER NOT NULL,
                outbound_id INTEGER NOT NULL,
                source_ip_id INTEGER NOT NULL,
                inbound_port INTEGER NOT NULL DEFAULT 0,
                inbound_type_id INTEGER NOT NULL,
                upload_bytes INTEGER NOT NULL DEFAULT 0,
                download_bytes INTEGER NOT NULL DEFAULT 0,
                conn_count INTEGER NOT NULL DEFAULT 0,
                fail_count INTEGER NOT NULL DEFAULT 0,
                UNIQUE (
                    hour_epoch, source_id, type_id, process_id, host_id,
                    dest_ip, dest_port, proto_id, rule_id, outbound_id,
                    source_ip_id, inbound_port, inbound_type_id
                )
            );
            INSERT INTO traffic_hourly_v5_new (
                hour_epoch, source_id, type_id, process_id, host_id,
                dest_ip, dest_port, proto_id, rule_id, outbound_id,
                source_ip_id, inbound_port, inbound_type_id,
                upload_bytes, download_bytes, conn_count, fail_count
            )
            SELECT
                hour_epoch, source_id, type_id, process_id, host_id,
                dest_ip, dest_port, proto_id, rule_id, outbound_id,
                source_ip_id, inbound_port, inbound_type_id,
                upload_bytes, download_bytes, conn_count, fail_count
            FROM traffic_hourly_v3;
            DROP TABLE traffic_hourly_v3;
            ALTER TABLE traffic_hourly_v5_new RENAME TO traffic_hourly_v3;
        )SQL";
        ok = ExecSqlChecked(db_, rebuildSql, err);
    }

    if (ok) {
        ok = ExecSqlChecked(db_, kV3SecondaryIndexesSql, err);
    }
    if (ok) {
        ok = ExecSqlChecked(db_,
            "DROP TABLE IF EXISTS traffic_daily_rollup;"
            "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('schema_version', '5');", err);
    }
    if (ok) {
        ok = ExecSqlChecked(db_, "COMMIT;", err);
    }

    if (!ok) {
        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        Logger::Error("TrafficDatabase", "Schema v5 migration failed; rolled back: " + err);
        return false;
    }

    if (isWithoutRowid) {
        Logger::Info("TrafficDatabase", "Migrated traffic_hourly_v3 to Schema v5 (ROWID + UNIQUE + host_id index, dropped traffic_daily_rollup).");
    }

    if (GetAutoVacuumModeLocked() != 2) {
        FinalizeDimStmtsLocked();
        Logger::Info("TrafficDatabase", "Enabling PRAGMA auto_vacuum=INCREMENTAL via VACUUM...");
        if (!ExecSqlChecked(db_, "PRAGMA auto_vacuum = INCREMENTAL; VACUUM;", err)) {
            Logger::Warn("TrafficDatabase", "Failed enabling incremental auto_vacuum via VACUUM: " + err);
        }
        PrepareDimStmtsLocked();
    }
    return true;
}

bool TrafficDatabase::FlushBatch(
    const std::unordered_map<TrafficBucketKey, TrafficMetrics, TrafficBucketKeyHash>& batch,
    const std::vector<ConnectionEventRow>& events,
    const std::string& nowText,
    std::function<void()> onCommitted) {
    if (batch.empty() && events.empty()) {
        if (onCommitted) {
            std::lock_guard<std::mutex> lock(dbMutex_);
            std::unique_lock<std::shared_mutex> barrier(commitBarrier_);
            onCommitted();
        }
        return true;
    }
    std::lock_guard<std::mutex> lock(dbMutex_);
    if (!db_) {
        Logger::Error("TrafficDatabase", "FlushBatch skipped: database handle is null.");
        return false;
    }

    if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        Logger::Warn("TrafficDatabase", std::string("BEGIN IMMEDIATE failed: ") + sqlite3_errmsg(db_));
        return false;
    }

    const char* upsertHourly = R"SQL(
        INSERT INTO traffic_hourly_v3 (
            hour_epoch, source_id, type_id, process_id, host_id,
            dest_ip, dest_port, proto_id, rule_id, outbound_id,
            source_ip_id, inbound_port, inbound_type_id,
            upload_bytes, download_bytes, conn_count, fail_count
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(hour_epoch, source_id, type_id, process_id, host_id, dest_ip, dest_port, proto_id, rule_id, outbound_id, source_ip_id, inbound_port, inbound_type_id)
        DO UPDATE SET
            upload_bytes = upload_bytes + excluded.upload_bytes,
            download_bytes = download_bytes + excluded.download_bytes,
            conn_count = conn_count + excluded.conn_count,
            fail_count = fail_count + excluded.fail_count;
    )SQL";

    const char* insertEvent = R"SQL(
        INSERT INTO connection_events (
            ts_epoch, source_id, event_kind, type_id, process_id, host_id,
            dest_ip, dest_port, proto_id, rule_id, outbound_id, source_ip_id, error_reason
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
    )SQL";

    bool ok = true;
    {
        StmtGuard uh, ie;
        if ((!batch.empty() && sqlite3_prepare_v2(db_, upsertHourly, -1, &uh.stmt, nullptr) != SQLITE_OK) ||
            (!events.empty() && sqlite3_prepare_v2(db_, insertEvent, -1, &ie.stmt, nullptr) != SQLITE_OK)) {
            ok = false;
        }
        if (ok) {
            for (const auto& [key, val] : batch) {
                if (val.up <= 0 && val.down <= 0 && val.connCount <= 0 && val.failCount <= 0) continue;

                int64_t hrEpoch = key.hourEpoch > 0 ? key.hourEpoch : EpochFromLocalHourBucket(key.hourBucket);
                if (hrEpoch <= 0) hrEpoch = CurrentUtcHourEpoch();

                int srcId = SourceToId(key.source);
                int typeId = TypeToId(key.trafficType);
                int64_t procId = GetOrCreateDimIdLocked(DimTable::Process, dimProcCache_, key.process);
                int64_t hostId = GetOrCreateDimIdLocked(DimTable::Host, dimHostCache_, key.host);
                int protoId = ProtoToId(key.protocol);
                int64_t ruleId = GetOrCreateDimIdLocked(DimTable::Rule, dimRuleCache_, key.rule);
                int64_t obId = GetOrCreateDimIdLocked(DimTable::Outbound, dimOutboundCache_, key.outbound);
                std::string normSrcIp = key.sourceIp.empty() ? "127.0.0.1" : key.sourceIp;
                int64_t srcIpId = GetOrCreateDimIdLocked(DimTable::SourceIp, dimSrcIpCache_, normSrcIp);
                int64_t inTypeId = GetOrCreateDimIdLocked(DimTable::InboundType, dimInTypeCache_, key.inboundType);
                if (procId <= 0 || hostId <= 0 || ruleId <= 0 || obId <= 0 || srcIpId <= 0 || inTypeId <= 0) {
                    ok = false;
                    break;
                }

                sqlite3_reset(uh.stmt);
                sqlite3_bind_int64(uh.stmt, 1, hrEpoch);
                sqlite3_bind_int(uh.stmt, 2, srcId);
                sqlite3_bind_int(uh.stmt, 3, typeId);
                sqlite3_bind_int64(uh.stmt, 4, procId);
                sqlite3_bind_int64(uh.stmt, 5, hostId);
                sqlite3_bind_text(uh.stmt, 6, key.destIp.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int(uh.stmt, 7, key.destPort);
                sqlite3_bind_int(uh.stmt, 8, protoId);
                sqlite3_bind_int64(uh.stmt, 9, ruleId);
                sqlite3_bind_int64(uh.stmt, 10, obId);
                sqlite3_bind_int64(uh.stmt, 11, srcIpId);
                sqlite3_bind_int(uh.stmt, 12, key.inboundPort);
                sqlite3_bind_int64(uh.stmt, 13, inTypeId);
                sqlite3_bind_int64(uh.stmt, 14, val.up);
                sqlite3_bind_int64(uh.stmt, 15, val.down);
                sqlite3_bind_int64(uh.stmt, 16, val.connCount);
                sqlite3_bind_int64(uh.stmt, 17, val.failCount);
                if (sqlite3_step(uh.stmt) != SQLITE_DONE) { ok = false; break; }
            }
        }
        if (ok && !events.empty()) {
            for (const auto& ev : events) {
                int64_t ts = ev.timestampEpoch > 0 ? ev.timestampEpoch : CurrentUtcEpochSeconds();
                int srcId = SourceToId(ev.source);
                int kindId = EventKindToId(ev.eventKind);
                int typeId = TypeToId(ev.trafficType);
                int64_t procId = GetOrCreateDimIdLocked(DimTable::Process, dimProcCache_, ev.process.empty() ? "<system/unknown>" : ev.process);
                int64_t hostId = GetOrCreateDimIdLocked(DimTable::Host, dimHostCache_, ev.host);
                int protoId = ProtoToId(ev.protocol);
                int64_t ruleId = GetOrCreateDimIdLocked(DimTable::Rule, dimRuleCache_, ev.rule.empty() ? "<none>" : ev.rule);
                int64_t obId = GetOrCreateDimIdLocked(DimTable::Outbound, dimOutboundCache_, ev.outbound.empty() ? "<unknown>" : ev.outbound);
                std::string normSrcIp = ev.sourceIp.empty() ? "127.0.0.1" : ev.sourceIp;
                int64_t srcIpId = GetOrCreateDimIdLocked(DimTable::SourceIp, dimSrcIpCache_, normSrcIp);
                if (procId <= 0 || hostId <= 0 || ruleId <= 0 || obId <= 0 || srcIpId <= 0) {
                    ok = false;
                    break;
                }

                sqlite3_reset(ie.stmt);
                sqlite3_bind_int64(ie.stmt, 1, ts);
                sqlite3_bind_int(ie.stmt, 2, srcId);
                sqlite3_bind_int(ie.stmt, 3, kindId);
                sqlite3_bind_int(ie.stmt, 4, typeId);
                sqlite3_bind_int64(ie.stmt, 5, procId);
                sqlite3_bind_int64(ie.stmt, 6, hostId);
                sqlite3_bind_text(ie.stmt, 7, ev.destIp.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int(ie.stmt, 8, ev.destPort);
                sqlite3_bind_int(ie.stmt, 9, protoId);
                sqlite3_bind_int64(ie.stmt, 10, ruleId);
                sqlite3_bind_int64(ie.stmt, 11, obId);
                sqlite3_bind_int64(ie.stmt, 12, srcIpId);
                sqlite3_bind_text(ie.stmt, 13, ev.errorReason.c_str(), -1, SQLITE_TRANSIENT);
                if (sqlite3_step(ie.stmt) != SQLITE_DONE) { ok = false; break; }
            }
            if (ok) {
                int64_t idSpan = 0;
                {
                    StmtGuard spanQ;
                    if (sqlite3_prepare_v2(db_, "SELECT COALESCE(MAX(id) - MIN(id), 0) FROM connection_events;", -1, &spanQ.stmt, nullptr) == SQLITE_OK &&
                        sqlite3_step(spanQ.stmt) == SQLITE_ROW) {
                        idSpan = sqlite3_column_int64(spanQ.stmt, 0);
                    }
                }
                if (idSpan > 105000) {
                    sqlite3_exec(db_,
                        "DELETE FROM connection_events WHERE id <= ("
                        "SELECT id FROM connection_events ORDER BY id DESC LIMIT 1 OFFSET 100000"
                        ");",
                        nullptr, nullptr, nullptr);
                }
            }
        }
    }

    if (ok) {
        {
            StmtGuard m1, m2;
            if (sqlite3_prepare_v2(db_, "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('first_seen_at', ?);", -1, &m1.stmt, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(m1.stmt, 1, nowText.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_step(m1.stmt);
            }
            if (sqlite3_prepare_v2(db_, "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('last_seen_at', ?);", -1, &m2.stmt, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(m2.stmt, 1, nowText.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_step(m2.stmt);
            }
        }
        bool committed = false;
        {
            std::unique_lock<std::shared_mutex> barrier(commitBarrier_);
            if (sqlite3_exec(db_, "COMMIT;", nullptr, nullptr, nullptr) == SQLITE_OK) {
                committed = true;
                if (onCommitted) onCommitted();
            }
        }
        if (!committed) {
            Logger::Error("TrafficDatabase", std::string("COMMIT failed: ") + sqlite3_errmsg(db_));
            sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
            LoadDimCachesLocked();
            return false;
        }
        return true;
    } else {
        Logger::Error("TrafficDatabase", std::string("FlushBatch rolled back: ") + sqlite3_errmsg(db_));
        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        LoadDimCachesLocked();
        return false;
    }
}

void TrafficDatabase::CheckpointWal(bool truncate) {
    std::lock_guard<std::mutex> lock(dbMutex_);
    if (!db_) return;
    sqlite3_exec(db_, truncate ? "PRAGMA wal_checkpoint(TRUNCATE);" : "PRAGMA wal_checkpoint(PASSIVE);", nullptr, nullptr, nullptr);
}

OverviewStats TrafficDatabase::GetOverviewByEpoch(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch) const {
    std::lock_guard<std::mutex> lock(queryMutex_);
    OverviewStats stats;
    if (!queryDb_) return stats;

    {
        StmtGuard s;
        if (sqlite3_prepare_v2(queryDb_, "SELECT key, value FROM schema_meta;", -1, &s.stmt, nullptr) == SQLITE_OK) {
            int rc = SQLITE_OK;
            while ((rc = sqlite3_step(s.stmt)) == SQLITE_ROW) {
                std::string k = ColText(s.stmt, 0);
                std::string v = ColText(s.stmt, 1);
                if (k == "first_seen_at") stats.firstSeenAt = std::move(v);
                else if (k == "last_seen_at") stats.lastSeenAt = std::move(v);
            }
            if (rc == SQLITE_INTERRUPT) return OverviewStats{};
        }
    }

    std::string sql =
        "SELECT type_id, COALESCE(SUM(upload_bytes), 0), COALESCE(SUM(download_bytes), 0), "
        "COALESCE(SUM(conn_count), 0), COALESCE(SUM(fail_count), 0) "
        "FROM traffic_hourly_v3 WHERE 1=1";
    if (startEpoch.has_value()) sql += " AND hour_epoch >= ?";
    if (endEpoch.has_value())   sql += " AND hour_epoch <= ?";
    sql += " GROUP BY type_id;";

    StmtGuard q;
    if (sqlite3_prepare_v2(queryDb_, sql.c_str(), -1, &q.stmt, nullptr) == SQLITE_OK) {
        int idx = 1;
        if (startEpoch.has_value()) sqlite3_bind_int64(q.stmt, idx++, *startEpoch);
        if (endEpoch.has_value())   sqlite3_bind_int64(q.stmt, idx++, *endEpoch);
        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(q.stmt)) == SQLITE_ROW) {
            int tid = sqlite3_column_int(q.stmt, 0);
            int64_t up = sqlite3_column_int64(q.stmt, 1);
            int64_t dn = sqlite3_column_int64(q.stmt, 2);
            int64_t cc = sqlite3_column_int64(q.stmt, 3);
            int64_t fc = sqlite3_column_int64(q.stmt, 4);
            stats.totalConnCount += cc;
            stats.totalFailCount += fc;
            if (tid == 0) { stats.proxyUploadBytes += up; stats.proxyDownloadBytes += dn; }
            else if (tid == 1) { stats.directUploadBytes += up; stats.directDownloadBytes += dn; stats.directBytes += up + dn; }
            else if (tid == 2) { stats.systemUploadBytes += up; stats.systemDownloadBytes += dn; stats.systemEtwBytes += up + dn; }
            else if (tid == 3) { stats.rejectUploadBytes += up; stats.rejectDownloadBytes += dn; stats.rejectConnCount += cc; }
        }
        if (rc == SQLITE_INTERRUPT) return OverviewStats{};
    }
    return stats;
}

std::vector<HourlyTrendPoint> TrafficDatabase::QueryTimeSeries(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const DrillFilter& drill,
    bool hourlyGranularity) const {
    std::lock_guard<std::mutex> lock(queryMutex_);
    std::vector<HourlyTrendPoint> out;
    if (!queryDb_) return out;

    V3Filter f = BuildV3Filter(startEpoch, endEpoch, scope, {}, drill);
    std::string sql =
        "SELECT t.hour_epoch, t.type_id, COALESCE(SUM(t.upload_bytes), 0), COALESCE(SUM(t.download_bytes), 0) " +
        BuildV3FromJoin(drill, {}, false, false, false, false, false, false) + "WHERE " + f.whereSql + " GROUP BY t.hour_epoch, t.type_id ORDER BY t.hour_epoch ASC;";

    std::unordered_map<int64_t, HourlyTrendPoint> buckets;
    std::vector<int64_t> orderedKeys;

    StmtGuard q;
    if (sqlite3_prepare_v2(queryDb_, sql.c_str(), -1, &q.stmt, nullptr) == SQLITE_OK) {
        BindV3Filter(q.stmt, f);
        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(q.stmt)) == SQLITE_ROW) {
            int64_t hr = sqlite3_column_int64(q.stmt, 0);
            int tid = sqlite3_column_int(q.stmt, 1);
            int64_t up = sqlite3_column_int64(q.stmt, 2);
            int64_t dn = sqlite3_column_int64(q.stmt, 3);
            int64_t bKey = hourlyGranularity ? hr : LocalDayStartEpochFromUtcEpoch(hr);

            auto it = buckets.find(bKey);
            if (it == buckets.end()) {
                HourlyTrendPoint pt;
                pt.bucketEpoch = bKey;
                SYSTEMTIME st = UtcEpochToLocalSystemTime(bKey);
                char lbuf[24];
                if (hourlyGranularity) {
                    std::snprintf(lbuf, sizeof(lbuf), "%02u:00", st.wHour);
                } else {
                    std::snprintf(lbuf, sizeof(lbuf), "%02u/%02u", st.wMonth, st.wDay);
                }
                pt.label = lbuf;
                it = buckets.emplace(bKey, std::move(pt)).first;
                orderedKeys.push_back(bKey);
            }
            auto& pt = it->second;
            pt.uploadBytes += up;
            pt.downloadBytes += dn;
            if (tid == 0) pt.proxyBytes += up + dn;
            else if (tid == 1) pt.directBytes += up + dn;
            else if (tid == 2) pt.systemBytes += up + dn;
            else if (tid == 3) pt.rejectBytes += up + dn;
        }
        if (rc == SQLITE_INTERRUPT) return {};
    }

    std::sort(orderedKeys.begin(), orderedKeys.end());
    out.reserve(orderedKeys.size());
    for (int64_t k : orderedKeys) {
        out.push_back(std::move(buckets[k]));
    }
    return out;
}

std::vector<AggregateRow> TrafficDatabase::QueryTopByDimensionEpoch(
    const std::string& dimension,
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const std::string& searchKeyword,
    const DrillFilter& drill,
    int limit) const {
    std::lock_guard<std::mutex> lock(queryMutex_);
    std::vector<AggregateRow> out;
    if (!queryDb_) return out;

    std::string expr = "p.name";
    std::string idExpr = "p.id";
    std::string idCol = "t.process_id";
    bool dimP = true, dimH = false, dimR = false, dimO = false, dimS = false;
    if (dimension == "host") { expr = "CASE WHEN h.name != '' THEN h.name ELSE t.dest_ip END"; idExpr.clear(); idCol.clear(); dimP = false; dimH = true; }
    else if (dimension == "dest_ip") { expr = "t.dest_ip"; idExpr.clear(); idCol.clear(); dimP = false; }
    else if (dimension == "dest_port") { expr = "(CASE t.proto_id WHEN 1 THEN 'UDP' WHEN 0 THEN 'TCP' ELSE 'OTHER' END) || '/' || CAST(t.dest_port AS TEXT)"; idExpr.clear(); idCol.clear(); dimP = false; }
    else if (dimension == "rule") { expr = "r.name"; idExpr = "r.id"; idCol = "t.rule_id"; dimP = false; dimR = true; }
    else if (dimension == "outbound") { expr = "o.name"; idExpr.clear(); idCol.clear(); dimP = false; dimO = true; }
    else if (dimension == "client") { expr = "CASE WHEN s.name != '' THEN s.name ELSE '127.0.0.1' END"; idExpr.clear(); idCol.clear(); dimP = false; dimS = true; }

    V3Filter f = BuildV3Filter(startEpoch, endEpoch, scope, searchKeyword, drill);
    V3Filter scopeOnly = BuildV3Filter(startEpoch, endEpoch, scope, {}, drill);

    int64_t grandTotal = 0;
    {
        std::string sumSql = "SELECT COALESCE(SUM(t.upload_bytes + t.download_bytes), 0) " +
            BuildV3FromJoin(drill, {}, false, false, false, false, false, false) + "WHERE " + scopeOnly.whereSql + ";";
        StmtGuard sumStmt;
        if (sqlite3_prepare_v2(queryDb_, sumSql.c_str(), -1, &sumStmt.stmt, nullptr) == SQLITE_OK) {
            BindV3Filter(sumStmt.stmt, scopeOnly);
            int sumRc = sqlite3_step(sumStmt.stmt);
            if (sumRc == SQLITE_ROW) {
                grandTotal = sqlite3_column_int64(sumStmt.stmt, 0);
            } else if (sumRc == SQLITE_INTERRUPT) {
                return {};
            }
        }
    }

    bool isErrorScope = EqualsIgnoreCase(scope, "ERROR");
    std::string sql =
        "SELECT " + expr + " AS dim_name, "
        "COALESCE(SUM(t.upload_bytes), 0) AS up_b, "
        "COALESCE(SUM(t.download_bytes), 0) AS down_b, "
        "COALESCE(SUM(CASE WHEN t.type_id = 0 THEN t.upload_bytes + t.download_bytes ELSE 0 END), 0) AS proxy_b, "
        "COALESCE(SUM(CASE WHEN t.type_id = 1 THEN t.upload_bytes + t.download_bytes ELSE 0 END), 0) AS direct_b, "
        "COALESCE(SUM(CASE WHEN t.type_id = 2 THEN t.upload_bytes + t.download_bytes ELSE 0 END), 0) AS sys_b, "
        "COALESCE(SUM(CASE WHEN t.type_id = 3 THEN t.upload_bytes + t.download_bytes ELSE 0 END), 0) AS rej_b, "
        "COALESCE(SUM(t.conn_count), 0) AS conn_c, "
        "COALESCE(SUM(t.fail_count), 0) AS fail_c" +
        (idExpr.empty() ? std::string(" ") : (", " + idExpr + " AS dim_id ")) +
        BuildV3FromJoin(drill, searchKeyword, dimP, dimH, dimR, dimO, dimS, false) +
        "WHERE " + f.whereSql + " GROUP BY " + (idExpr.empty() ? std::string("dim_name") : idExpr) + " ORDER BY " +
        (isErrorScope ? "fail_c DESC, (up_b + down_b) DESC, conn_c DESC"
                      : "(up_b + down_b) DESC, fail_c DESC, conn_c DESC");
    if (limit > 0) sql += " LIMIT ?";
    sql += ";";

    std::unordered_set<std::string> topNames;
    std::vector<int64_t> topIds;
    {
        StmtGuard q;
        if (sqlite3_prepare_v2(queryDb_, sql.c_str(), -1, &q.stmt, nullptr) == SQLITE_OK) {
            int nextIdx = BindV3Filter(q.stmt, f);
            if (limit > 0) sqlite3_bind_int(q.stmt, nextIdx, limit);
            int rc = SQLITE_OK;
            while ((rc = sqlite3_step(q.stmt)) == SQLITE_ROW) {
                AggregateRow row;
                row.name = ColText(q.stmt, 0, "<unknown>");
                row.uploadBytes = sqlite3_column_int64(q.stmt, 1);
                row.downloadBytes = sqlite3_column_int64(q.stmt, 2);
                row.proxyBytes = sqlite3_column_int64(q.stmt, 3);
                row.directBytes = sqlite3_column_int64(q.stmt, 4);
                row.systemBytes = sqlite3_column_int64(q.stmt, 5);
                row.rejectBytes = sqlite3_column_int64(q.stmt, 6);
                row.connCount = sqlite3_column_int64(q.stmt, 7);
                row.failCount = sqlite3_column_int64(q.stmt, 8);
                if (!idExpr.empty()) {
                    topIds.push_back(sqlite3_column_int64(q.stmt, 9));
                }
                row.sharePercent = grandTotal > 0 ? (row.TotalBytes() * 100.0 / static_cast<double>(grandTotal)) : 0.0;
                if (dimension == "outbound") {
                    row.primaryOutbound = row.name;
                    row.outboundSummary = row.name;
                }
                topNames.insert(row.name);
                out.push_back(std::move(row));
            }
            if (rc == SQLITE_INTERRUPT) return {};
        }
    }

    if (dimension != "outbound" && !out.empty()) {
        std::string extraFilter;
        std::vector<std::string> extraNameBinds;
        const bool shouldFilterTopN = (limit > 0);

        if (shouldFilterTopN) {
            if (!idCol.empty() && !topIds.empty()) {
                extraFilter = " AND " + idCol + " IN (" + JoinInt64List(topIds) + ")";
            } else if (dimension == "client" && out.size() <= 400) {
                std::vector<std::string> lookupNames;
                lookupNames.reserve(out.size() + 1);
                bool hasLocal = false;
                for (const auto& r : out) {
                    lookupNames.push_back(r.name);
                    if (r.name == "127.0.0.1") hasLocal = true;
                }
                if (hasLocal) lookupNames.emplace_back("");
                std::vector<int64_t> srcIpIds;
                {
                    std::string idSql = "SELECT id FROM dim_source_ip WHERE name IN (" + BuildPlaceholders(lookupNames.size()) + ");";
                    StmtGuard idQ;
                    if (sqlite3_prepare_v2(queryDb_, idSql.c_str(), -1, &idQ.stmt, nullptr) == SQLITE_OK) {
                        for (size_t i = 0; i < lookupNames.size(); ++i) {
                            sqlite3_bind_text(idQ.stmt, static_cast<int>(i + 1), lookupNames[i].c_str(), -1, SQLITE_TRANSIENT);
                        }
                        int rc = SQLITE_OK;
                        while ((rc = sqlite3_step(idQ.stmt)) == SQLITE_ROW) {
                            srcIpIds.push_back(sqlite3_column_int64(idQ.stmt, 0));
                        }
                        if (rc == SQLITE_INTERRUPT) return {};
                    }
                }
                if (!srcIpIds.empty()) {
                    extraFilter = " AND t.source_ip_id IN (" + JoinInt64List(srcIpIds) + ")";
                }
            } else if (dimension == "host" && out.size() <= 400) {
                std::vector<int64_t> hostIds;
                {
                    std::string idSql = "SELECT id FROM dim_host WHERE name = '' OR name IN (" + BuildPlaceholders(out.size()) + ");";
                    StmtGuard idQ;
                    if (sqlite3_prepare_v2(queryDb_, idSql.c_str(), -1, &idQ.stmt, nullptr) == SQLITE_OK) {
                        for (size_t i = 0; i < out.size(); ++i) {
                            sqlite3_bind_text(idQ.stmt, static_cast<int>(i + 1), out[i].name.c_str(), -1, SQLITE_TRANSIENT);
                        }
                        int rc = SQLITE_OK;
                        while ((rc = sqlite3_step(idQ.stmt)) == SQLITE_ROW) {
                            hostIds.push_back(sqlite3_column_int64(idQ.stmt, 0));
                        }
                        if (rc == SQLITE_INTERRUPT) return {};
                    }
                }
                if (!hostIds.empty()) {
                    extraFilter = " AND t.host_id IN (" + JoinInt64List(hostIds) + ")";
                }
                extraFilter += " AND (" + expr + ") IN (" + BuildPlaceholders(out.size()) + ")";
                extraNameBinds.reserve(out.size());
                for (const auto& r : out) extraNameBinds.push_back(r.name);
            } else if (out.size() <= 400) {
                extraFilter = " AND (" + expr + ") IN (" + BuildPlaceholders(out.size()) + ")";
                extraNameBinds.reserve(out.size());
                for (const auto& r : out) extraNameBinds.push_back(r.name);
            }
        }

        std::unordered_map<std::string, std::vector<std::pair<std::string, int64_t>>> obBytesMap;
        std::unordered_map<std::string, std::vector<std::pair<std::string, int64_t>>> obCountMap;
        std::string obSql =
            "SELECT " + expr + " AS dim_name, o.name, "
            "COALESCE(SUM(t.upload_bytes + t.download_bytes), 0) AS total_b, "
            "COALESCE(SUM(CASE WHEN t.conn_count > t.fail_count THEN t.conn_count ELSE t.fail_count END), 0) AS total_c " +
            BuildV3FromJoin(drill, searchKeyword, dimP, dimH, dimR, true, dimS, false) +
            "WHERE " + f.whereSql + extraFilter + " GROUP BY dim_name, o.name ORDER BY total_b DESC, total_c DESC;";
        StmtGuard obQ;
        if (sqlite3_prepare_v2(queryDb_, obSql.c_str(), -1, &obQ.stmt, nullptr) == SQLITE_OK) {
            int nextIdx = BindV3Filter(obQ.stmt, f);
            for (const auto& nm : extraNameBinds) {
                sqlite3_bind_text(obQ.stmt, nextIdx++, nm.c_str(), -1, SQLITE_TRANSIENT);
            }
            int rc = SQLITE_OK;
            while ((rc = sqlite3_step(obQ.stmt)) == SQLITE_ROW) {
                std::string dName = ColText(obQ.stmt, 0, "<unknown>");
                if (!topNames.count(dName)) continue;
                std::string ob = ColText(obQ.stmt, 1, "<unknown>");
                int64_t bytes = sqlite3_column_int64(obQ.stmt, 2);
                int64_t cnt = sqlite3_column_int64(obQ.stmt, 3);
                if (bytes > 0) obBytesMap[dName].emplace_back(ob, bytes);
                if (cnt > 0) obCountMap[dName].emplace_back(std::move(ob), cnt);
            }
            if (rc == SQLITE_INTERRUPT) return {};
        }
        for (auto& row : out) {
            auto itB = obBytesMap.find(row.name);
            if (row.TotalBytes() > 0 && itB != obBytesMap.end() && !itB->second.empty()) {
                FormatOutboundDistribution(itB->second, row.TotalBytes(), row.outboundSummary, row.outboundTooltip);
                if (!itB->second.empty()) row.primaryOutbound = itB->second.front().first;
            } else {
                auto itC = obCountMap.find(row.name);
                if (itC != obCountMap.end() && !itC->second.empty()) {
                    int64_t sumC = 0;
                    for (const auto& kv : itC->second) sumC += kv.second;
                    FormatOutboundCountDistribution(itC->second, sumC, row.outboundSummary, row.outboundTooltip);
                    if (!itC->second.empty()) row.primaryOutbound = itC->second.front().first;
                }
            }
        }
    }

    return out;
}

std::vector<ProcessTreeNode> TrafficDatabase::QueryProcessTreeEpoch(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const std::string& searchKeyword,
    const DrillFilter& drill,
    int limit) const {
    std::lock_guard<std::mutex> lock(queryMutex_);
    std::vector<ProcessTreeNode> nodes;
    if (!queryDb_) return nodes;

    V3Filter f = BuildV3Filter(startEpoch, endEpoch, scope, searchKeyword, drill);
    V3Filter scopeOnly = BuildV3Filter(startEpoch, endEpoch, scope, {}, drill);

    int64_t grandTotal = 0;
    {
        std::string sumSql = "SELECT COALESCE(SUM(t.upload_bytes + t.download_bytes), 0) " +
            BuildV3FromJoin(drill, {}, false, false, false, false, false, false) + "WHERE " + scopeOnly.whereSql + ";";
        StmtGuard sumStmt;
        if (sqlite3_prepare_v2(queryDb_, sumSql.c_str(), -1, &sumStmt.stmt, nullptr) == SQLITE_OK) {
            BindV3Filter(sumStmt.stmt, scopeOnly);
            int sumRc = sqlite3_step(sumStmt.stmt);
            if (sumRc == SQLITE_ROW) grandTotal = sqlite3_column_int64(sumStmt.stmt, 0);
            else if (sumRc == SQLITE_INTERRUPT) return {};
        }
    }

    bool isErrorScope = EqualsIgnoreCase(scope, "ERROR");
    std::string procSql =
        "SELECT p.name, COALESCE(SUM(t.upload_bytes), 0) AS up_b, "
        "COALESCE(SUM(t.download_bytes), 0) AS down_b, "
        "COALESCE(SUM(CASE WHEN t.type_id = 0 THEN t.upload_bytes + t.download_bytes ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN t.type_id = 1 THEN t.upload_bytes + t.download_bytes ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN t.type_id = 2 THEN t.upload_bytes + t.download_bytes ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN t.type_id = 3 THEN t.upload_bytes + t.download_bytes ELSE 0 END), 0), "
        "COALESCE(SUM(t.conn_count), 0) AS conn_c, "
        "COALESCE(SUM(t.fail_count), 0) AS fail_c, "
        "p.id " +
        BuildV3FromJoin(drill, searchKeyword, true, false, false, false, false, false) +
        "WHERE " + f.whereSql + " GROUP BY p.id ORDER BY " +
        (isErrorScope ? "fail_c DESC, (up_b + down_b) DESC, conn_c DESC"
                      : "(up_b + down_b) DESC, fail_c DESC, conn_c DESC");
    if (limit > 0) procSql += " LIMIT ?";
    procSql += ";";

    std::unordered_map<std::string, size_t> procIdxMap;
    std::vector<int64_t> topProcIds;
    {
        StmtGuard q;
        if (sqlite3_prepare_v2(queryDb_, procSql.c_str(), -1, &q.stmt, nullptr) == SQLITE_OK) {
            int nextIdx = BindV3Filter(q.stmt, f);
            if (limit > 0) sqlite3_bind_int(q.stmt, nextIdx, limit);
            int rc = SQLITE_OK;
            while ((rc = sqlite3_step(q.stmt)) == SQLITE_ROW) {
                ProcessTreeNode node;
                node.process = ColText(q.stmt, 0, "<unknown>");
                node.uploadBytes = sqlite3_column_int64(q.stmt, 1);
                node.downloadBytes = sqlite3_column_int64(q.stmt, 2);
                node.proxyBytes = sqlite3_column_int64(q.stmt, 3);
                node.directBytes = sqlite3_column_int64(q.stmt, 4);
                node.systemBytes = sqlite3_column_int64(q.stmt, 5);
                node.rejectBytes = sqlite3_column_int64(q.stmt, 6);
                node.connCount = sqlite3_column_int64(q.stmt, 7);
                node.failCount = sqlite3_column_int64(q.stmt, 8);
                topProcIds.push_back(sqlite3_column_int64(q.stmt, 9));
                node.sharePercent = grandTotal > 0
                    ? (static_cast<double>(node.TotalBytes()) * 100.0 / static_cast<double>(grandTotal))
                    : 0.0;
                procIdxMap[node.process] = nodes.size();
                nodes.push_back(std::move(node));
            }
            if (rc == SQLITE_INTERRUPT) return {};
        }
    }
    if (nodes.empty()) return nodes;

    std::string procFilterSql;
    if (!topProcIds.empty() && limit > 0) {
        procFilterSql = " AND t.process_id IN (" + JoinInt64List(topProcIds) + ")";
    }

    std::unordered_map<size_t, std::unordered_map<std::string, int64_t>> obTotals;
    std::unordered_map<size_t, std::unordered_map<std::string, int64_t>> obCounts;
    std::string childSql =
        "SELECT p.name, CASE WHEN h.name != '' THEN h.name ELSE t.dest_ip END AS host_disp, "
        "t.dest_ip, t.dest_port, o.name, t.type_id, COALESCE(SUM(t.upload_bytes), 0) AS up_b, "
        "COALESCE(SUM(t.download_bytes), 0) AS down_b, "
        "COALESCE(SUM(t.conn_count), 0) AS conn_c, "
        "COALESCE(SUM(t.fail_count), 0) AS fail_c " + BuildV3FromJoin(drill, searchKeyword, true, true, false, true, false, false) +
        "WHERE " + f.whereSql + procFilterSql +
        " GROUP BY t.process_id, host_disp, t.dest_ip, t.dest_port, o.name, t.type_id;";

    {
        StmtGuard cq;
        if (sqlite3_prepare_v2(queryDb_, childSql.c_str(), -1, &cq.stmt, nullptr) == SQLITE_OK) {
            BindV3Filter(cq.stmt, f);
            int rc = SQLITE_OK;
            while ((rc = sqlite3_step(cq.stmt)) == SQLITE_ROW) {
                std::string proc = ColText(cq.stmt, 0, "<unknown>");
                auto it = procIdxMap.find(proc);
                if (it == procIdxMap.end()) continue;

                CombinedTrafficRow child;
                child.process = std::move(proc);
                child.host = ColText(cq.stmt, 1);
                child.destIp = ColText(cq.stmt, 2);
                child.destPort = sqlite3_column_int(cq.stmt, 3);
                child.outbound = ColText(cq.stmt, 4);
                int tid = sqlite3_column_int(cq.stmt, 5);
                child.trafficType = IdToType(tid);
                child.uploadBytes = sqlite3_column_int64(cq.stmt, 6);
                child.downloadBytes = sqlite3_column_int64(cq.stmt, 7);
                child.connCount = sqlite3_column_int64(cq.stmt, 8);
                child.failCount = sqlite3_column_int64(cq.stmt, 9);
                int64_t tot = child.TotalBytes();
                if (tid == 0) child.proxyBytes = tot;
                else if (tid == 1) child.directBytes = tot;
                else if (tid == 2) child.systemBytes = tot;
                else if (tid == 3) child.rejectBytes = tot;
                child.sharePercent = grandTotal > 0
                    ? (static_cast<double>(tot) * 100.0 / static_cast<double>(grandTotal))
                    : 0.0;

                if (!child.outbound.empty()) {
                    if (tot > 0) obTotals[it->second][child.outbound] += tot;
                    int64_t effCnt = std::max(child.connCount, child.failCount);
                    if (effCnt > 0) obCounts[it->second][child.outbound] += effCnt;
                }
                nodes[it->second].children.push_back(std::move(child));
            }
            if (rc == SQLITE_INTERRUPT) return {};
        }
    }

    for (size_t i = 0; i < nodes.size(); ++i) {
        auto& ch = nodes[i].children;
        std::sort(ch.begin(), ch.end(), [isErrorScope](const CombinedTrafficRow& a, const CombinedTrafficRow& b) {
            if (isErrorScope) {
                if (a.failCount != b.failCount) return a.failCount > b.failCount;
                if (a.TotalBytes() != b.TotalBytes()) return a.TotalBytes() > b.TotalBytes();
                return a.connCount > b.connCount;
            }
            if (a.TotalBytes() != b.TotalBytes()) return a.TotalBytes() > b.TotalBytes();
            if (a.failCount != b.failCount) return a.failCount > b.failCount;
            return a.connCount > b.connCount;
        });
        auto obIt = obTotals.find(i);
        if (nodes[i].TotalBytes() > 0 && obIt != obTotals.end() && !obIt->second.empty()) {
            std::vector<std::pair<std::string, int64_t>> obVec(obIt->second.begin(), obIt->second.end());
            FormatOutboundDistribution(obVec, nodes[i].TotalBytes(), nodes[i].outboundSummary, nodes[i].outboundTooltip);
            if (!obVec.empty()) nodes[i].primaryOutbound = obVec.front().first;
        } else {
            auto obCIt = obCounts.find(i);
            if (obCIt != obCounts.end() && !obCIt->second.empty()) {
                std::vector<std::pair<std::string, int64_t>> obVec(obCIt->second.begin(), obCIt->second.end());
                int64_t sumC = 0;
                for (const auto& kv : obVec) sumC += kv.second;
                FormatOutboundCountDistribution(obVec, sumC, nodes[i].outboundSummary, nodes[i].outboundTooltip);
                if (!obVec.empty()) nodes[i].primaryOutbound = obVec.front().first;
            }
        }
    }

    return nodes;
}

std::vector<DetailedFlowRow> TrafficDatabase::QueryDetailedFlowsEpoch(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const DrillFilter& drill) const {
    std::lock_guard<std::mutex> lock(queryMutex_);
    std::vector<DetailedFlowRow> out;
    if (!queryDb_) return out;

    V3Filter f = BuildV3Filter(startEpoch, endEpoch, scope, {}, drill);
    std::string sql =
        "SELECT t.source_id, t.type_id, p.name, h.name, t.dest_ip, t.dest_port, t.proto_id, r.name, o.name, "
        "s.name, t.inbound_port, it.name, "
        "COALESCE(SUM(t.upload_bytes), 0) AS up_b, COALESCE(SUM(t.download_bytes), 0) AS down_b, "
        "COALESCE(SUM(t.conn_count), 0) AS conn_c, COALESCE(SUM(t.fail_count), 0) AS fail_c " +
        std::string(kV3FromJoin) + "WHERE " + f.whereSql +
        " GROUP BY t.source_id, t.type_id, p.name, h.name, t.dest_ip, t.dest_port, t.proto_id, r.name, o.name, s.name, t.inbound_port, it.name "
        "ORDER BY (up_b + down_b) DESC, fail_c DESC, conn_c DESC;";

    StmtGuard q;
    if (sqlite3_prepare_v2(queryDb_, sql.c_str(), -1, &q.stmt, nullptr) == SQLITE_OK) {
        BindV3Filter(q.stmt, f);
        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(q.stmt)) == SQLITE_ROW) {
            DetailedFlowRow r;
            r.source = IdToSource(sqlite3_column_int(q.stmt, 0));
            r.trafficType = IdToType(sqlite3_column_int(q.stmt, 1));
            r.process = ColText(q.stmt, 2);
            r.host = ColText(q.stmt, 3);
            r.destIp = ColText(q.stmt, 4);
            r.destPort = sqlite3_column_int(q.stmt, 5);
            r.protocol = IdToProto(sqlite3_column_int(q.stmt, 6));
            r.rule = ColText(q.stmt, 7);
            r.outbound = ColText(q.stmt, 8);
            r.sourceIp = ColText(q.stmt, 9);
            r.inboundPort = sqlite3_column_int(q.stmt, 10);
            r.inboundType = ColText(q.stmt, 11);
            r.uploadBytes = sqlite3_column_int64(q.stmt, 12);
            r.downloadBytes = sqlite3_column_int64(q.stmt, 13);
            r.connCount = sqlite3_column_int64(q.stmt, 14);
            r.failCount = sqlite3_column_int64(q.stmt, 15);
            out.push_back(std::move(r));
        }
        if (rc == SQLITE_INTERRUPT) return {};
    }
    return out;
}

std::vector<ConnectionEventRow> TrafficDatabase::QueryConnectionEventsEpoch(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const std::string& searchKeyword,
    const DrillFilter& drill,
    int limit,
    const std::string& levelFilter) const {
    std::lock_guard<std::mutex> lock(queryMutex_);
    std::vector<ConnectionEventRow> out;
    if (!queryDb_) return out;

    std::vector<std::string> clauses;
    std::vector<std::string> textBinds;
    std::optional<int64_t> bindStart, bindEndExclusive;
    std::optional<int> bindType, bindPort, bindProto;
    std::vector<KeywordLikeBind> eventKwBinds;

    if (startEpoch.has_value()) {
        clauses.push_back("e.ts_epoch >= ?");
        bindStart = *startEpoch;
    }
    if (endEpoch.has_value()) {
        clauses.push_back("e.ts_epoch < ?");
        bindEndExclusive = *endEpoch + 3600LL;
    }
    if (scope == "PROXY") { clauses.push_back("e.type_id = ?"); bindType = 0; }
    else if (scope == "DIRECT") { clauses.push_back("e.type_id = ?"); bindType = 1; }
    else if (scope == "SYSTEM") { clauses.push_back("e.type_id = ?"); bindType = 2; }
    else if (scope == "REJECT") { clauses.push_back("(e.event_kind = 1 OR e.type_id = 3)"); }
    else if (scope == "ERROR") { clauses.push_back("e.event_kind IN (0, 2)"); }

    if (!levelFilter.empty() && !EqualsIgnoreCase(levelFilter, "ALL")) {
        if (EqualsIgnoreCase(levelFilter, "WARNING")) {
            clauses.push_back("e.event_kind = 0");
        } else if (EqualsIgnoreCase(levelFilter, "ERROR")) {
            clauses.push_back("e.event_kind = 2");
        } else if (EqualsIgnoreCase(levelFilter, "INFO")) {
            clauses.push_back("e.event_kind IN (1, 3)");
        } else if (EqualsIgnoreCase(levelFilter, "DEBUG")) {
            return out;
        }
    }

    if (drill.process.has_value() && !drill.process->empty()) {
        clauses.push_back("p.name = ?");
        textBinds.push_back(*drill.process);
    }
    if (drill.host.has_value() && !drill.host->empty()) {
        clauses.push_back("(CASE WHEN h.name != '' THEN h.name ELSE e.dest_ip END) = ?");
        textBinds.push_back(*drill.host);
    }
    if (drill.destIp.has_value() && !drill.destIp->empty()) {
        clauses.push_back("e.dest_ip = ?");
        textBinds.push_back(*drill.destIp);
    }
    if (drill.rule.has_value() && !drill.rule->empty()) {
        clauses.push_back("r.name = ?");
        textBinds.push_back(*drill.rule);
    }
    if (drill.outbound.has_value() && !drill.outbound->empty()) {
        clauses.push_back("o.name = ?");
        textBinds.push_back(*drill.outbound);
    }
    if (drill.sourceIp.has_value() && !drill.sourceIp->empty()) {
        if (*drill.sourceIp == "127.0.0.1") {
            clauses.push_back("(s.name = '' OR s.name = '127.0.0.1' OR s.name = '::1')");
        } else {
            clauses.push_back("s.name = ?");
            textBinds.push_back(*drill.sourceIp);
        }
    }
    if (drill.destPort.has_value()) {
        clauses.push_back("e.dest_port = ?");
        bindPort = *drill.destPort;
    }
    if (drill.protocol.has_value() && !drill.protocol->empty()) {
        clauses.push_back("e.proto_id = ?");
        bindProto = ProtoToId(*drill.protocol);
    }

    std::vector<std::string> kwList;
    auto pushUniqueKw = [&](const std::string& raw) {
        std::string t = TrimAscii(raw);
        if (t.empty()) return;
        for (const auto& ex : kwList) {
            if (EqualsIgnoreCase(ex, t)) return;
        }
        kwList.push_back(std::move(t));
    };
    pushUniqueKw(searchKeyword);
    for (const auto& dk : drill.keywords) pushUniqueKw(dk);
    for (const auto& kw : kwList) {
        std::string kwExpr =
            "(LOWER(p.name) LIKE ? ESCAPE '\\' OR LOWER(h.name) LIKE ? ESCAPE '\\' OR LOWER(e.dest_ip) LIKE ? ESCAPE '\\' "
            "OR CAST(e.dest_port AS TEXT) LIKE ? ESCAPE '\\' OR LOWER(r.name) LIKE ? ESCAPE '\\' OR LOWER(o.name) LIKE ? ESCAPE '\\' "
            "OR LOWER(s.name) LIKE ? ESCAPE '\\' OR LOWER(e.error_reason) LIKE ? ESCAPE '\\'";
        auto cm = LanDeviceService::ExpandKeywordForClients(kw);
        if (cm.matchAllHotspot) {
            kwExpr += " OR s.name LIKE '192.168.137.%' OR LOWER(p.name) LIKE '[hotspot]%'";
        }
        if (cm.matchAllRemote) {
            kwExpr += " OR (s.name != '' AND s.name != '127.0.0.1' AND s.name != '::1') OR LOWER(p.name) LIKE '[lan]%' OR LOWER(p.name) LIKE '[hotspot]%'";
        }
        KeywordLikeBind kb;
        kb.likePattern = "%" + EscapeLikePattern(ToLowerAscii(kw)) + "%";
        if (!cm.matchedIps.empty()) {
            kwExpr += " OR s.name IN (";
            for (size_t i = 0; i < cm.matchedIps.size(); ++i) {
                if (i > 0) kwExpr += ",";
                kwExpr += "?";
            }
            kwExpr += ")";
            kb.extraClientIps = std::move(cm.matchedIps);
        }
        kwExpr += ")";
        clauses.push_back(std::move(kwExpr));
        eventKwBinds.push_back(std::move(kb));
    }

    std::string whereSql = "1=1";
    if (!clauses.empty()) {
        whereSql.clear();
        for (size_t i = 0; i < clauses.size(); ++i) {
            if (i > 0) whereSql += " AND ";
            whereSql += clauses[i];
        }
    }

    std::string sql =
        "SELECT e.id, e.ts_epoch, e.source_id, e.event_kind, e.type_id, p.name, h.name, "
        "e.dest_ip, e.dest_port, e.proto_id, r.name, o.name, s.name, e.error_reason " +
        std::string(kEventFromJoin) + "WHERE " + whereSql + " ORDER BY e.ts_epoch DESC, e.id DESC";
    if (limit > 0) sql += " LIMIT ?";
    sql += ";";

    StmtGuard q;
    if (sqlite3_prepare_v2(queryDb_, sql.c_str(), -1, &q.stmt, nullptr) == SQLITE_OK) {
        int idx = 1;
        if (bindStart.has_value()) sqlite3_bind_int64(q.stmt, idx++, *bindStart);
        if (bindEndExclusive.has_value()) sqlite3_bind_int64(q.stmt, idx++, *bindEndExclusive);
        if (bindType.has_value()) sqlite3_bind_int(q.stmt, idx++, *bindType);
        for (const auto& t : textBinds) sqlite3_bind_text(q.stmt, idx++, t.c_str(), -1, SQLITE_TRANSIENT);
        if (bindPort.has_value()) sqlite3_bind_int(q.stmt, idx++, *bindPort);
        if (bindProto.has_value()) sqlite3_bind_int(q.stmt, idx++, *bindProto);
        for (const auto& kb : eventKwBinds) {
            for (int i = 0; i < 8; ++i) sqlite3_bind_text(q.stmt, idx++, kb.likePattern.c_str(), -1, SQLITE_TRANSIENT);
            for (const auto& ip : kb.extraClientIps) sqlite3_bind_text(q.stmt, idx++, ip.c_str(), -1, SQLITE_TRANSIENT);
        }
        if (limit > 0) sqlite3_bind_int(q.stmt, idx++, limit);

        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(q.stmt)) == SQLITE_ROW) {
            ConnectionEventRow r;
            r.id = sqlite3_column_int64(q.stmt, 0);
            r.timestampEpoch = sqlite3_column_int64(q.stmt, 1);
            r.source = IdToSource(sqlite3_column_int(q.stmt, 2));
            r.eventKind = IdToEventKind(sqlite3_column_int(q.stmt, 3));
            r.trafficType = IdToType(sqlite3_column_int(q.stmt, 4));
            r.process = ColText(q.stmt, 5);
            r.host = ColText(q.stmt, 6);
            r.destIp = ColText(q.stmt, 7);
            r.destPort = sqlite3_column_int(q.stmt, 8);
            r.protocol = IdToProto(sqlite3_column_int(q.stmt, 9));
            r.rule = ColText(q.stmt, 10);
            r.outbound = ColText(q.stmt, 11);
            r.sourceIp = ColText(q.stmt, 12);
            r.errorReason = ColText(q.stmt, 13);
            out.push_back(std::move(r));
        }
        if (rc == SQLITE_INTERRUPT) return {};
    }
    return out;
}

std::vector<ConnectionEventRow> TrafficDatabase::QueryHourlyFallbackEventsEpoch(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const DrillFilter& drill,
    int limit) const {
    std::lock_guard<std::mutex> lock(queryMutex_);
    std::vector<ConnectionEventRow> out;
    if (!queryDb_) return out;

    V3Filter f = BuildV3Filter(startEpoch, endEpoch, scope, {}, drill);
    std::string sql =
        "SELECT t.hour_epoch, MAX(t.source_id), t.type_id, p.name, h.name, t.dest_ip, t.dest_port, t.proto_id, r.name, o.name, s.name, "
        "COALESCE(SUM(t.upload_bytes), 0) AS up_b, COALESCE(SUM(t.download_bytes), 0) AS down_b, "
        "COALESCE(SUM(t.conn_count), 0) AS conn_c, COALESCE(SUM(t.fail_count), 0) AS fail_c " +
        std::string(kV3FromJoin) + "WHERE " + f.whereSql +
        " GROUP BY t.hour_epoch, t.type_id, p.name, h.name, t.dest_ip, t.dest_port, t.proto_id, r.name, o.name, s.name "
        "ORDER BY t.hour_epoch DESC, (up_b + down_b) DESC, fail_c DESC";
    if (limit > 0) sql += " LIMIT ?";
    sql += ";";

    StmtGuard q;
    if (sqlite3_prepare_v2(queryDb_, sql.c_str(), -1, &q.stmt, nullptr) == SQLITE_OK) {
        int nextIdx = BindV3Filter(q.stmt, f);
        if (limit > 0) sqlite3_bind_int(q.stmt, nextIdx, limit);
        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(q.stmt)) == SQLITE_ROW) {
            ConnectionEventRow r;
            r.timestampEpoch = sqlite3_column_int64(q.stmt, 0);
            r.source = IdToSource(sqlite3_column_int(q.stmt, 1));
            r.eventKind = "HOURLY_HIST";
            r.trafficType = IdToType(sqlite3_column_int(q.stmt, 2));
            r.process = ColText(q.stmt, 3);
            r.host = ColText(q.stmt, 4);
            r.destIp = ColText(q.stmt, 5);
            r.destPort = sqlite3_column_int(q.stmt, 6);
            r.protocol = IdToProto(sqlite3_column_int(q.stmt, 7));
            r.rule = ColText(q.stmt, 8);
            r.outbound = ColText(q.stmt, 9);
            r.sourceIp = ColText(q.stmt, 10);
            int64_t up = sqlite3_column_int64(q.stmt, 11);
            int64_t dn = sqlite3_column_int64(q.stmt, 12);
            int64_t cc = sqlite3_column_int64(q.stmt, 13);
            int64_t fc = sqlite3_column_int64(q.stmt, 14);
            std::string summary = "↓ " + FormatBytes(dn) + " · ↑ " + FormatBytes(up);
            if (fc > 0) summary += " · " + std::to_string(fc) + " err";
            else if (cc > 0) summary += " · " + std::to_string(cc) + "x";
            r.errorReason = std::move(summary);
            out.push_back(std::move(r));
        }
        if (rc == SQLITE_INTERRUPT) return {};
    }
    return out;
}

std::vector<AggregateRow> TrafficDatabase::QueryInboundBreakdownEpoch(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const DrillFilter& drill,
    int limit) const {
    std::lock_guard<std::mutex> lock(queryMutex_);
    std::vector<AggregateRow> out;
    if (!queryDb_) return out;

    V3Filter f = BuildV3Filter(startEpoch, endEpoch, scope, {}, drill);
    std::string expr =
        "CASE "
        "WHEN it.name != '' AND t.inbound_port > 0 THEN it.name || ':' || CAST(t.inbound_port AS TEXT) "
        "WHEN it.name != '' THEN it.name "
        "WHEN t.inbound_port > 0 THEN ':' || CAST(t.inbound_port AS TEXT) "
        "ELSE '<direct/legacy>' END";

    std::string sql =
        "SELECT " + expr + " AS in_label, COALESCE(SUM(t.upload_bytes), 0) AS up_b, COALESCE(SUM(t.download_bytes), 0) AS down_b, "
        "COALESCE(SUM(t.conn_count), 0) AS conn_c, COALESCE(SUM(t.fail_count), 0) AS fail_c " +
        BuildV3FromJoin(drill, {}, false, false, false, false, false, true) + "WHERE " + f.whereSql +
        " GROUP BY in_label ORDER BY (up_b + down_b) DESC";
    if (limit > 0) sql += " LIMIT ?";
    sql += ";";

    int64_t total = 0;
    StmtGuard q;
    if (sqlite3_prepare_v2(queryDb_, sql.c_str(), -1, &q.stmt, nullptr) == SQLITE_OK) {
        int nextIdx = BindV3Filter(q.stmt, f);
        if (limit > 0) sqlite3_bind_int(q.stmt, nextIdx, limit);
        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(q.stmt)) == SQLITE_ROW) {
            AggregateRow r;
            r.name = ColText(q.stmt, 0);
            r.uploadBytes = sqlite3_column_int64(q.stmt, 1);
            r.downloadBytes = sqlite3_column_int64(q.stmt, 2);
            r.connCount = sqlite3_column_int64(q.stmt, 3);
            r.failCount = sqlite3_column_int64(q.stmt, 4);
            total += r.TotalBytes();
            out.push_back(std::move(r));
        }
        if (rc == SQLITE_INTERRUPT) return {};
    }
    if (total > 0) {
        for (auto& r : out) {
            r.sharePercent = static_cast<double>(r.TotalBytes()) * 100.0 / static_cast<double>(total);
        }
    }
    return out;
}

bool TrafficDatabase::StreamRawHourlyFlows(
    std::optional<int64_t> startEpoch,
    std::optional<int64_t> endEpoch,
    const std::string& scope,
    const std::function<bool(const RawFlowExportRow&)>& onRow,
    int64_t* outGrandTotal) const {
    std::lock_guard<std::mutex> lock(queryMutex_);
    if (!queryDb_) return false;

    if (sqlite3_exec(queryDb_, "BEGIN DEFERRED;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        return false;
    }
    struct ReadTxGuard {
        sqlite3* db = nullptr;
        ~ReadTxGuard() {
            if (db) sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        }
    } txGuard{ queryDb_ };

    V3Filter f = BuildV3Filter(startEpoch, endEpoch, scope, {}, {});

    if (outGrandTotal) {
        *outGrandTotal = 0;
        std::string sumSql =
            "SELECT COALESCE(SUM(t.upload_bytes + t.download_bytes), 0) "
            "FROM traffic_hourly_v3 t WHERE " + f.whereSql + ";";
        StmtGuard sq;
        if (sqlite3_prepare_v2(queryDb_, sumSql.c_str(), -1, &sq.stmt, nullptr) != SQLITE_OK) {
            return false;
        }
        BindV3Filter(sq.stmt, f);
        int sumRc = sqlite3_step(sq.stmt);
        if (sumRc == SQLITE_ROW) {
            *outGrandTotal = sqlite3_column_int64(sq.stmt, 0);
        } else if (sumRc != SQLITE_DONE) {
            return false;
        }
    }

    std::string sql =
        "SELECT t.hour_epoch, t.source_id, t.type_id, p.name, h.name, t.dest_ip, t.dest_port, t.proto_id, r.name, o.name, "
        "s.name, t.inbound_port, it.name, t.upload_bytes, t.download_bytes, t.conn_count, t.fail_count " + std::string(kV3FromJoin) +
        "WHERE " + f.whereSql + " ORDER BY t.hour_epoch DESC, (t.upload_bytes + t.download_bytes) DESC, t.fail_count DESC;";

    StmtGuard q;
    if (sqlite3_prepare_v2(queryDb_, sql.c_str(), -1, &q.stmt, nullptr) != SQLITE_OK) {
        return false;
    }
    BindV3Filter(q.stmt, f);
    int rc = SQLITE_OK;
    bool callbackOk = true;
    while ((rc = sqlite3_step(q.stmt)) == SQLITE_ROW) {
        RawFlowExportRow r;
        r.hourBucket = LocalHourBucketFromEpoch(sqlite3_column_int64(q.stmt, 0));
        r.source = IdToSource(sqlite3_column_int(q.stmt, 1));
        r.trafficType = IdToType(sqlite3_column_int(q.stmt, 2));
        r.process = ColText(q.stmt, 3);
        r.host = ColText(q.stmt, 4);
        r.destIp = ColText(q.stmt, 5);
        r.destPort = sqlite3_column_int(q.stmt, 6);
        r.protocol = IdToProto(sqlite3_column_int(q.stmt, 7));
        r.rule = ColText(q.stmt, 8);
        r.outbound = ColText(q.stmt, 9);
        r.sourceIp = ColText(q.stmt, 10);
        r.inboundPort = sqlite3_column_int(q.stmt, 11);
        r.inboundType = ColText(q.stmt, 12);
        r.uploadBytes = sqlite3_column_int64(q.stmt, 13);
        r.downloadBytes = sqlite3_column_int64(q.stmt, 14);
        r.connCount = sqlite3_column_int64(q.stmt, 15);
        r.failCount = sqlite3_column_int64(q.stmt, 16);
        if (!onRow(r)) {
            callbackOk = false;
            break;
        }
    }
    return callbackOk && rc == SQLITE_DONE;
}

void TrafficDatabase::FormatOutboundDistribution(
    std::vector<std::pair<std::string, int64_t>>& items,
    int64_t rowTotal,
    std::string& outSummary,
    std::string& outTooltip) {
    outSummary.clear();
    outTooltip.clear();
    if (rowTotal <= 0 || items.empty()) return;

    std::sort(items.begin(), items.end(), [](const auto& a, const auto& b) {
        return a.second > b.second;
    });

    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) outTooltip += "\r\n";
        char buf[128];
        std::snprintf(buf, sizeof(buf), "%.1f%% (%s)",
            items[i].second * 100.0 / static_cast<double>(rowTotal),
            FormatBytes(items[i].second).c_str());
        outTooltip += items[i].first + ": " + buf;
    }

    auto fmtPart = [rowTotal](const std::string& label, int64_t bytes) {
        int pct = static_cast<int>(std::llround(bytes * 100.0 / static_cast<double>(rowTotal)));
        return label + " " + std::to_string(pct) + "%";
    };

    if (items.size() <= 2) {
        for (size_t i = 0; i < items.size(); ++i) {
            if (i > 0) outSummary += " · ";
            outSummary += fmtPart(items[i].first, items[i].second);
        }
        return;
    }

    outSummary = fmtPart(items[0].first, items[0].second) + " · " + fmtPart(items[1].first, items[1].second);
    int64_t restBytes = 0;
    for (size_t i = 2; i < items.size(); ++i) restBytes += items[i].second;
    double restPct = restBytes * 100.0 / static_cast<double>(rowTotal);
    if (restPct >= 0.5) {
        outSummary += " · " + Localization::T("Common.Other") + " " + std::to_string(static_cast<int>(std::llround(restPct))) + "%";
    }
}

int TrafficDatabase::DeleteBeforeEpoch(int64_t cutoffEpoch, bool incrementalVacuum) {
    std::lock_guard<std::mutex> lock(dbMutex_);
    if (!db_) return 0;

    int deleted = 0;
    if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) return 0;
    bool ok = false;
    {
        StmtGuard del;
        if (sqlite3_prepare_v2(db_, "DELETE FROM traffic_hourly_v3 WHERE hour_epoch < ?;", -1, &del.stmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_int64(del.stmt, 1, cutoffEpoch);
            if (sqlite3_step(del.stmt) == SQLITE_DONE) {
                deleted = sqlite3_changes(db_);
                ok = true;
            }
        }
        if (ok) {
            StmtGuard delE;
            if (sqlite3_prepare_v2(db_, "DELETE FROM connection_events WHERE ts_epoch < ?;", -1, &delE.stmt, nullptr) == SQLITE_OK) {
                sqlite3_bind_int64(delE.stmt, 1, cutoffEpoch);
                sqlite3_step(delE.stmt);
            }
        }
    }

    if (ok && deleted > 0) {
        int64_t minEp = 0;
        StmtGuard minQ;
        if (sqlite3_prepare_v2(db_, "SELECT COALESCE(MIN(hour_epoch), 0) FROM traffic_hourly_v3;", -1, &minQ.stmt, nullptr) == SQLITE_OK) {
            if (sqlite3_step(minQ.stmt) == SQLITE_ROW) minEp = sqlite3_column_int64(minQ.stmt, 0);
        }
        if (minEp <= 0) {
            sqlite3_exec(db_, "DELETE FROM schema_meta WHERE key IN ('first_seen_at', 'last_seen_at');", nullptr, nullptr, nullptr);
        } else {
            StmtGuard upd;
            if (sqlite3_prepare_v2(db_, "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('first_seen_at', ?);", -1, &upd.stmt, nullptr) == SQLITE_OK) {
                std::string first = LocalTimestampFromEpoch(minEp);
                sqlite3_bind_text(upd.stmt, 1, first.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_step(upd.stmt);
            }
        }
    }

    if (ok) {
        if (sqlite3_exec(db_, "COMMIT;", nullptr, nullptr, nullptr) != SQLITE_OK) {
            sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
            ok = false;
        }
    } else {
        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
    }
    if (ok && deleted > 0) {
        PruneOrphanDimensionsLocked();
        if (incrementalVacuum) {
            sqlite3_exec(db_, "PRAGMA incremental_vacuum(200);", nullptr, nullptr, nullptr);
        }
    }
    return ok ? deleted : 0;
}

void TrafficDatabase::ClearAllData() {
    std::lock_guard<std::mutex> lock(dbMutex_);
    if (!db_) return;
    if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        Logger::Error("TrafficDatabase", std::string("ClearAllData BEGIN failed: ") + sqlite3_errmsg(db_));
        return;
    }
    bool ok =
        sqlite3_exec(db_, "DELETE FROM traffic_hourly_v3;", nullptr, nullptr, nullptr) == SQLITE_OK &&
        sqlite3_exec(db_, "DELETE FROM connection_events;", nullptr, nullptr, nullptr) == SQLITE_OK &&
        sqlite3_exec(db_, "DELETE FROM dim_process;", nullptr, nullptr, nullptr) == SQLITE_OK &&
        sqlite3_exec(db_, "DELETE FROM dim_host;", nullptr, nullptr, nullptr) == SQLITE_OK &&
        sqlite3_exec(db_, "DELETE FROM dim_rule;", nullptr, nullptr, nullptr) == SQLITE_OK &&
        sqlite3_exec(db_, "DELETE FROM dim_outbound;", nullptr, nullptr, nullptr) == SQLITE_OK &&
        sqlite3_exec(db_, "DELETE FROM dim_source_ip;", nullptr, nullptr, nullptr) == SQLITE_OK &&
        sqlite3_exec(db_, "DELETE FROM dim_inbound_type;", nullptr, nullptr, nullptr) == SQLITE_OK &&
        sqlite3_exec(db_, "DELETE FROM schema_meta WHERE key IN ('first_seen_at', 'last_seen_at');", nullptr, nullptr, nullptr) == SQLITE_OK;
    if (ok && sqlite3_exec(db_, "COMMIT;", nullptr, nullptr, nullptr) == SQLITE_OK) {
        dimProcCache_.clear();
        dimHostCache_.clear();
        dimRuleCache_.clear();
        dimOutboundCache_.clear();
        dimSrcIpCache_.clear();
        dimInTypeCache_.clear();
        if (GetAutoVacuumModeLocked() != 2) {
            InterruptQueries();
            std::unique_lock<std::shared_mutex> barrier(commitBarrier_);
            std::lock_guard<std::mutex> qLock(queryMutex_);
            CloseQueryDbUnderLocks();
            FinalizeDimStmtsLocked();
            std::string err;
            if (!ExecSqlChecked(db_, "PRAGMA auto_vacuum = INCREMENTAL; VACUUM;", err)) {
                Logger::Warn("TrafficDatabase", "ClearAllData incremental auto_vacuum VACUUM failed: " + err);
            }
            PrepareDimStmtsLocked();
            OpenQueryDbUnderLocks();
            sqlite3_exec(db_, "PRAGMA wal_checkpoint(TRUNCATE);", nullptr, nullptr, nullptr);
        } else {
            sqlite3_exec(db_, "PRAGMA incremental_vacuum(400); PRAGMA wal_checkpoint(TRUNCATE);", nullptr, nullptr, nullptr);
        }
        Logger::Info("TrafficDatabase", "All historical traffic data cleared.");
    } else {
        Logger::Error("TrafficDatabase", std::string("ClearAllData failed; rolled back: ") + sqlite3_errmsg(db_));
        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        LoadDimCachesLocked();
    }
}

DbStats TrafficDatabase::GetDbStats() const {
    std::lock_guard<std::mutex> lock(queryMutex_);
    DbStats st;
    st.schemaVersion = 5;
    st.dailyRowCount = 0;
    st.recoveredFromCorruption = recoveredFromCorruption_;
    st.integrityOk = (queryDb_ != nullptr);
    std::error_code ec;
    if (fs::exists(dbPath_, ec)) st.fileSizeBytes = static_cast<int64_t>(fs::file_size(dbPath_, ec));
    if (fs::exists(dbPath_ + L"-wal", ec)) st.walSizeBytes = static_cast<int64_t>(fs::file_size(dbPath_ + L"-wal", ec));
    if (!queryDb_) return st;

    auto scalarInt = [&](const char* sql) -> int64_t {
        StmtGuard q;
        if (sqlite3_prepare_v2(queryDb_, sql, -1, &q.stmt, nullptr) == SQLITE_OK && sqlite3_step(q.stmt) == SQLITE_ROW) {
            return sqlite3_column_int64(q.stmt, 0);
        }
        return 0;
    };
    st.hourlyRowCount = scalarInt("SELECT COUNT(*) FROM traffic_hourly_v3;");
    st.eventRowCount  = scalarInt("SELECT COUNT(*) FROM connection_events;");
    st.processCount   = scalarInt("SELECT COUNT(*) FROM dim_process;");

    StmtGuard m;
    if (sqlite3_prepare_v2(queryDb_, "SELECT key, value FROM schema_meta;", -1, &m.stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(m.stmt) == SQLITE_ROW) {
            std::string k = ColText(m.stmt, 0);
            std::string v = ColText(m.stmt, 1);
            if (k == "first_seen_at") st.firstSeenAt = std::move(v);
            else if (k == "last_seen_at") st.lastSeenAt = std::move(v);
            else if (k == "schema_version") st.schemaVersion = std::atoi(v.c_str());
        }
    }
    return st;
}

bool TrafficDatabase::BackupTo(const std::wstring& destPath) const {
    std::lock_guard<std::mutex> lock(dbMutex_);
    if (!db_) return false;
    std::error_code ec;
    if (fs::exists(destPath, ec) && fs::equivalent(destPath, dbPath_, ec)) {
        Logger::Error("TrafficDatabase", "Online backup aborted: destination equals active database path.");
        return false;
    }

    std::wstring tmpDest = destPath + L".tmp." + std::to_wstring(GetCurrentProcessId());
    fs::remove(tmpDest, ec);
    std::string tmpUtf8 = WideToUtf8(tmpDest);
    sqlite3* destDb = nullptr;
    if (sqlite3_open_v2(tmpUtf8.c_str(), &destDb, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
        if (destDb) sqlite3_close(destDb);
        fs::remove(tmpDest, ec);
        return false;
    }
    std::string errMsg;
    bool ok = RunChunkedBackup(destDb, db_, errMsg);
    sqlite3_close(destDb);
    if (ok) {
        if (!MoveFileExW(tmpDest.c_str(), destPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            ok = false;
            errMsg = "MoveFileExW failed";
            fs::remove(tmpDest, ec);
        }
    } else {
        fs::remove(tmpDest, ec);
    }
    std::string dstUtf8 = WideToUtf8(destPath);
    if (ok) Logger::Info("TrafficDatabase", "Online backup succeeded to " + dstUtf8);
    else Logger::Error("TrafficDatabase", "Online backup failed to " + dstUtf8 + (errMsg.empty() ? "" : (": " + errMsg)));
    return ok;
}

bool TrafficDatabase::RestoreFrom(const std::wstring& srcPath) {
    std::lock_guard<std::mutex> lock(dbMutex_);
    if (!db_) return false;
    std::error_code ec;
    if (fs::exists(srcPath, ec) && fs::equivalent(srcPath, dbPath_, ec)) {
        Logger::Error("TrafficDatabase", "Restore aborted: source equals active database path.");
        return false;
    }

    std::string srcUtf8 = WideToUtf8(srcPath);
    sqlite3* srcDb = nullptr;
    if (sqlite3_open_v2(srcUtf8.c_str(), &srcDb, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        if (srcDb) sqlite3_close(srcDb);
        return false;
    }
    // 验证源库完整性及是否为有效的 TrafficLens 数据库结构
    bool srcValid = false;
    bool hasTlSchema = false;
    {
        StmtGuard chk;
        if (sqlite3_prepare_v2(srcDb, "PRAGMA quick_check(1);", -1, &chk.stmt, nullptr) == SQLITE_OK &&
            sqlite3_step(chk.stmt) == SQLITE_ROW) {
            srcValid = EqualsIgnoreCase(ColText(chk.stmt, 0), "ok");
        }
        if (srcValid) {
            StmtGuard tbl;
            if (sqlite3_prepare_v2(srcDb,
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name IN "
                "('traffic_hourly_v3', 'traffic_hourly_v2', 'traffic_hourly', 'schema_meta') LIMIT 1;",
                -1, &tbl.stmt, nullptr) == SQLITE_OK) {
                hasTlSchema = (sqlite3_step(tbl.stmt) == SQLITE_ROW);
            }
        }
    }
    if (!srcValid || !hasTlSchema) {
        sqlite3_close(srcDb);
        Logger::Error("TrafficDatabase", "Restore aborted: source file is not a valid TrafficLens database.");
        return false;
    }

    InterruptQueries();
    std::unique_lock<std::shared_mutex> barrier(commitBarrier_);
    std::lock_guard<std::mutex> qLock(queryMutex_);
    CloseQueryDbUnderLocks();
    FinalizeDimStmtsLocked();

    std::string errMsg;
    bool ok = RunChunkedBackup(db_, srcDb, errMsg);
    sqlite3_close(srcDb);
    if (ok) {
        ok = InitializeSchemaAndCachesLocked(true);
        OpenQueryDbUnderLocks();
        if (ok) {
            Logger::Info("TrafficDatabase", "Database restored successfully from " + srcUtf8);
        } else {
            Logger::Error("TrafficDatabase", "Database restored but schema initialization failed for " + srcUtf8);
        }
    } else {
        Logger::Error("TrafficDatabase", "Database restore failed from " + srcUtf8 + (errMsg.empty() ? "" : (": " + errMsg)));
        PrepareDimStmtsLocked();
        LoadDimCachesLocked();
        OpenQueryDbUnderLocks();
    }
    return ok;
}

std::unordered_map<std::string, std::string> TrafficDatabase::LoadProcessPaths() const {
    std::lock_guard<std::mutex> lock(queryMutex_);
    std::unordered_map<std::string, std::string> out;
    if (!queryDb_) return out;
    StmtGuard q;
    if (sqlite3_prepare_v2(queryDb_, "SELECT process_key, exe_path FROM process_paths;", -1, &q.stmt, nullptr) == SQLITE_OK) {
        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(q.stmt)) == SQLITE_ROW) {
            std::string k = ColText(q.stmt, 0);
            std::string v = ColText(q.stmt, 1);
            if (!k.empty() && !v.empty()) out.emplace(std::move(k), std::move(v));
        }
        if (rc == SQLITE_INTERRUPT) return {};
    }
    return out;
}

void TrafficDatabase::SaveProcessPaths(const std::unordered_map<std::string, std::string>& paths) {
    if (paths.empty()) return;
    std::lock_guard<std::mutex> lock(dbMutex_);
    if (!db_) return;
    if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) return;
    StmtGuard ins;
    bool ok = (sqlite3_prepare_v2(db_, "INSERT OR REPLACE INTO process_paths (process_key, exe_path) VALUES (?, ?);", -1, &ins.stmt, nullptr) == SQLITE_OK);
    if (ok && ins.stmt) {
        for (const auto& [k, v] : paths) {
            if (k.empty() || v.empty()) continue;
            sqlite3_reset(ins.stmt);
            sqlite3_bind_text(ins.stmt, 1, k.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(ins.stmt, 2, v.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(ins.stmt) != SQLITE_DONE) { ok = false; break; }
        }
    }
    if (ok) {
        if (sqlite3_exec(db_, "COMMIT;", nullptr, nullptr, nullptr) != SQLITE_OK) {
            sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        }
    } else {
        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
    }
}

} // namespace tl
