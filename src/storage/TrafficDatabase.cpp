#include "TrafficDatabase.h"
#include "../probes/WatchRuleMatcher.h"
#include "../services/Localization.h"
#include "../services/ProcessPathService.h"
// Windows SDK 10.0.26100.0 winsqlite3.h 缺失 sqlite3_filename 前置 typedef 的兼容补丁
typedef const char* sqlite3_filename;
#include <winsqlite/winsqlite3.h>
#include <algorithm>
#include <cmath>
#include <filesystem>
#include <fstream>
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

std::string CsvEscape(const std::string& s) {
    if (s.find(',') != std::string::npos || s.find('"') != std::string::npos ||
        s.find('\n') != std::string::npos || s.find('\r') != std::string::npos) {
        std::string out = "\"";
        for (char c : s) {
            if (c == '"') out += "\"\"";
            else out.push_back(c);
        }
        out.push_back('"');
        return out;
    }
    return s;
}

struct QueryFilter {
    std::string whereSql;
    std::optional<std::string> startBucket;
    std::optional<std::string> endBucket;
    std::optional<std::string> keywordLike;
};

std::string EscapeLikePattern(const std::string& raw) {
    std::string out;
    out.reserve(raw.size() + 8);
    for (char c : raw) {
        if (c == '\\' || c == '%' || c == '_') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

QueryFilter BuildFilter(
    const std::optional<std::string>& startBucket,
    const std::optional<std::string>& endBucket,
    const std::string& scope,
    const std::string& keyword) {
    QueryFilter f;
    std::vector<std::string> clauses;
    if (startBucket.has_value() && !startBucket->empty()) {
        clauses.push_back("hour_bucket >= ?");
        f.startBucket = *startBucket;
    }
    if (endBucket.has_value() && !endBucket->empty()) {
        clauses.push_back("hour_bucket <= ?");
        f.endBucket = *endBucket;
    }
    if (scope == "PROXY") clauses.push_back("traffic_type = 'PROXY'");
    else if (scope == "DIRECT") clauses.push_back("traffic_type = 'DIRECT'");
    else if (scope == "SYSTEM") clauses.push_back("traffic_type = 'SYSTEM'");

    std::string kw = TrimAscii(keyword);
    if (!kw.empty()) {
        clauses.push_back("(LOWER(process) LIKE ? ESCAPE '\\' OR LOWER(host) LIKE ? ESCAPE '\\' OR LOWER(dest_ip) LIKE ? ESCAPE '\\' OR CAST(dest_port AS TEXT) LIKE ? ESCAPE '\\' OR LOWER(rule) LIKE ? ESCAPE '\\' OR LOWER(outbound) LIKE ? ESCAPE '\\')");
        f.keywordLike = "%" + EscapeLikePattern(ToLowerAscii(kw)) + "%";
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

int BindFilterParams(sqlite3_stmt* stmt, const QueryFilter& f) {
    int idx = 1;
    if (f.startBucket.has_value()) {
        sqlite3_bind_text(stmt, idx++, f.startBucket->c_str(), -1, SQLITE_TRANSIENT);
    }
    if (f.endBucket.has_value()) {
        sqlite3_bind_text(stmt, idx++, f.endBucket->c_str(), -1, SQLITE_TRANSIENT);
    }
    if (f.keywordLike.has_value()) {
        for (int i = 0; i < 6; ++i) {
            sqlite3_bind_text(stmt, idx++, f.keywordLike->c_str(), -1, SQLITE_TRANSIENT);
        }
    }
    return idx;
}

} // namespace

TrafficDatabase::TrafficDatabase(const std::wstring& dbPath)
    : dbPath_(dbPath), dbPathUtf8_(WideToUtf8(dbPath)) {
    std::error_code ec;
    fs::path p(dbPath);
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
    InitializeSchema();
}

TrafficDatabase::~TrafficDatabase() {
    std::lock_guard<std::mutex> lock(dbMutex_);
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

void TrafficDatabase::InitializeSchema() {
    std::lock_guard<std::mutex> lock(dbMutex_);
    if (sqlite3_open_v2(dbPathUtf8_.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        return;
    }

    sqlite3_busy_timeout(db_, 15000);
    const char* initSql = R"SQL(
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        PRAGMA cache_size=-4096;
        PRAGMA temp_store=MEMORY;

        CREATE TABLE IF NOT EXISTS traffic_hourly (
            hour_bucket TEXT NOT NULL,
            source TEXT NOT NULL,
            traffic_type TEXT NOT NULL,
            process TEXT NOT NULL,
            host TEXT NOT NULL,
            dest_ip TEXT NOT NULL,
            dest_port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            rule TEXT NOT NULL,
            outbound TEXT NOT NULL,
            upload_bytes INTEGER NOT NULL DEFAULT 0,
            download_bytes INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (
                hour_bucket,
                source,
                traffic_type,
                process,
                host,
                dest_ip,
                dest_port,
                protocol,
                rule,
                outbound
            )
        );

        CREATE INDEX IF NOT EXISTS idx_traffic_bucket_type
        ON traffic_hourly (hour_bucket, traffic_type, source);

        CREATE INDEX IF NOT EXISTS idx_traffic_ip_port
        ON traffic_hourly (dest_ip, dest_port);

        CREATE TABLE IF NOT EXISTS collector_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS process_paths (
            process_key TEXT PRIMARY KEY,
            exe_path TEXT NOT NULL
        );
    )SQL";
    sqlite3_exec(db_, initSql, nullptr, nullptr, nullptr);
}

void TrafficDatabase::FlushBatch(
    const std::unordered_map<TrafficBucketKey, BytePair, TrafficBucketKeyHash>& batch,
    const std::string& nowText) {
    if (batch.empty()) return;
    std::lock_guard<std::mutex> lock(dbMutex_);
    if (!db_) return;

    if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) return;
    bool ok = true;

    {
        // 使用兼容性最佳的 INSERT OR IGNORE + UPDATE 组合，适配全版本 winsqlite3.dll
        const char* insSql = R"SQL(
            INSERT OR IGNORE INTO traffic_hourly (
                hour_bucket, source, traffic_type, process, host,
                dest_ip, dest_port, protocol, rule, outbound,
                upload_bytes, download_bytes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0);
        )SQL";
        const char* updSql = R"SQL(
            UPDATE traffic_hourly
            SET upload_bytes = upload_bytes + ?,
                download_bytes = download_bytes + ?
            WHERE hour_bucket = ? AND source = ? AND traffic_type = ?
              AND process = ? AND host = ? AND dest_ip = ?
              AND dest_port = ? AND protocol = ? AND rule = ? AND outbound = ?;
        )SQL";

        StmtGuard ins, upd;
        if (sqlite3_prepare_v2(db_, insSql, -1, &ins.stmt, nullptr) != SQLITE_OK ||
            sqlite3_prepare_v2(db_, updSql, -1, &upd.stmt, nullptr) != SQLITE_OK) {
            ok = false;
        }

        if (ok && ins.stmt && upd.stmt) {
            for (const auto& [key, val] : batch) {
                if (val.up <= 0 && val.down <= 0) continue;

                sqlite3_reset(ins.stmt);
                sqlite3_bind_text(ins.stmt, 1, key.hourBucket.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(ins.stmt, 2, key.source.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(ins.stmt, 3, key.trafficType.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(ins.stmt, 4, key.process.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(ins.stmt, 5, key.host.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(ins.stmt, 6, key.destIp.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int(ins.stmt, 7, key.destPort);
                sqlite3_bind_text(ins.stmt, 8, key.protocol.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(ins.stmt, 9, key.rule.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(ins.stmt, 10, key.outbound.c_str(), -1, SQLITE_TRANSIENT);
                if (sqlite3_step(ins.stmt) != SQLITE_DONE) { ok = false; break; }

                sqlite3_reset(upd.stmt);
                sqlite3_bind_int64(upd.stmt, 1, val.up);
                sqlite3_bind_int64(upd.stmt, 2, val.down);
                sqlite3_bind_text(upd.stmt, 3, key.hourBucket.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(upd.stmt, 4, key.source.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(upd.stmt, 5, key.trafficType.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(upd.stmt, 6, key.process.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(upd.stmt, 7, key.host.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(upd.stmt, 8, key.destIp.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int(upd.stmt, 9, key.destPort);
                sqlite3_bind_text(upd.stmt, 10, key.protocol.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(upd.stmt, 11, key.rule.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(upd.stmt, 12, key.outbound.c_str(), -1, SQLITE_TRANSIENT);
                if (sqlite3_step(upd.stmt) != SQLITE_DONE) { ok = false; break; }
            }
        }
    }

    if (ok) {
        StmtGuard m1, m2;
        sqlite3_prepare_v2(db_, "INSERT OR IGNORE INTO collector_meta (key, value) VALUES ('first_seen_at', ?);", -1, &m1.stmt, nullptr);
        if (m1.stmt) {
            sqlite3_bind_text(m1.stmt, 1, nowText.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(m1.stmt);
        }
        sqlite3_prepare_v2(db_, "INSERT OR REPLACE INTO collector_meta (key, value) VALUES ('last_seen_at', ?);", -1, &m2.stmt, nullptr);
        if (m2.stmt) {
            sqlite3_bind_text(m2.stmt, 1, nowText.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(m2.stmt);
        }
        sqlite3_exec(db_, "COMMIT;", nullptr, nullptr, nullptr);
    } else {
        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
    }
}

OverviewStats TrafficDatabase::GetOverview(
    const std::optional<std::string>& startBucket,
    const std::optional<std::string>& endBucket) const {
    std::lock_guard<std::mutex> lock(dbMutex_);
    OverviewStats stats;
    if (!db_) return stats;

    {
        StmtGuard s;
        if (sqlite3_prepare_v2(db_, "SELECT key, value FROM collector_meta;", -1, &s.stmt, nullptr) == SQLITE_OK) {
            while (sqlite3_step(s.stmt) == SQLITE_ROW) {
                std::string k = ColText(s.stmt, 0);
                std::string v = ColText(s.stmt, 1);
                if (k == "first_seen_at") stats.firstSeenAt = std::move(v);
                else if (k == "last_seen_at") stats.lastSeenAt = std::move(v);
            }
        }
    }

    QueryFilter f = BuildFilter(startBucket, endBucket, "ALL", {});
    std::string sql = "SELECT traffic_type, COALESCE(SUM(upload_bytes), 0), COALESCE(SUM(download_bytes), 0) "
                      "FROM traffic_hourly WHERE " + f.whereSql + " GROUP BY traffic_type;";

    StmtGuard q;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &q.stmt, nullptr) == SQLITE_OK) {
        BindFilterParams(q.stmt, f);
        while (sqlite3_step(q.stmt) == SQLITE_ROW) {
            std::string t = ColText(q.stmt, 0);
            int64_t up = sqlite3_column_int64(q.stmt, 1);
            int64_t down = sqlite3_column_int64(q.stmt, 2);
            if (t == "PROXY") {
                stats.proxyUploadBytes += up;
                stats.proxyDownloadBytes += down;
            } else if (t == "DIRECT") {
                stats.directBytes += up + down;
            } else if (t == "SYSTEM") {
                stats.systemEtwBytes += up + down;
            }
        }
    }

    return stats;
}

std::vector<AggregateRow> TrafficDatabase::QueryTopByDimension(
    const std::string& dimension,
    const std::optional<std::string>& startBucket,
    const std::string& scope,
    const std::string& searchKeyword,
    int limit,
    const std::optional<std::string>& endBucket) const {
    std::lock_guard<std::mutex> lock(dbMutex_);
    std::vector<AggregateRow> out;
    if (!db_) return out;

    std::string expr = "process";
    if (dimension == "host") expr = "CASE WHEN host != '' THEN host ELSE dest_ip END";
    else if (dimension == "dest_ip") expr = "dest_ip";
    else if (dimension == "dest_port") expr = "protocol || '/' || CAST(dest_port AS TEXT)";
    else if (dimension == "rule") expr = "rule";
    else if (dimension == "outbound") expr = "outbound";

    QueryFilter f = BuildFilter(startBucket, endBucket, scope, searchKeyword);
    QueryFilter scopeOnly = BuildFilter(startBucket, endBucket, scope, {});

    int64_t grandTotal = 0;
    {
        std::string sumSql = "SELECT COALESCE(SUM(upload_bytes + download_bytes), 0) FROM traffic_hourly WHERE " + scopeOnly.whereSql + ";";
        StmtGuard sumStmt;
        if (sqlite3_prepare_v2(db_, sumSql.c_str(), -1, &sumStmt.stmt, nullptr) == SQLITE_OK) {
            BindFilterParams(sumStmt.stmt, scopeOnly);
            if (sqlite3_step(sumStmt.stmt) == SQLITE_ROW) {
                grandTotal = sqlite3_column_int64(sumStmt.stmt, 0);
            }
        }
    }

    std::string sql = "SELECT " + expr + " AS dim_name, COALESCE(SUM(upload_bytes), 0) AS up_b, "
                      "COALESCE(SUM(download_bytes), 0) AS down_b FROM traffic_hourly WHERE " + f.whereSql +
                      " GROUP BY dim_name ORDER BY (up_b + down_b) DESC";
    if (limit > 0) sql += " LIMIT ?";
    sql += ";";

    std::unordered_set<std::string> topNames;
    {
        StmtGuard q;
        if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &q.stmt, nullptr) == SQLITE_OK) {
            int nextIdx = BindFilterParams(q.stmt, f);
            if (limit > 0) sqlite3_bind_int(q.stmt, nextIdx, limit);
            while (sqlite3_step(q.stmt) == SQLITE_ROW) {
                AggregateRow row;
                row.name = ColText(q.stmt, 0, "<unknown>");
                row.uploadBytes = sqlite3_column_int64(q.stmt, 1);
                row.downloadBytes = sqlite3_column_int64(q.stmt, 2);
                row.sharePercent = grandTotal > 0 ? (row.TotalBytes() * 100.0 / static_cast<double>(grandTotal)) : 0.0;
                topNames.insert(row.name);
                out.push_back(std::move(row));
            }
        }
    }

    if (dimension != "outbound" && !out.empty()) {
        std::unordered_map<std::string, std::vector<std::pair<std::string, int64_t>>> obMap;
        std::string obSql = "SELECT " + expr + " AS dim_name, outbound, COALESCE(SUM(upload_bytes + download_bytes), 0) AS total_b "
                            "FROM traffic_hourly WHERE " + f.whereSql + " GROUP BY dim_name, outbound ORDER BY total_b DESC;";
        StmtGuard obQ;
        if (sqlite3_prepare_v2(db_, obSql.c_str(), -1, &obQ.stmt, nullptr) == SQLITE_OK) {
            BindFilterParams(obQ.stmt, f);
            while (sqlite3_step(obQ.stmt) == SQLITE_ROW) {
                std::string dName = ColText(obQ.stmt, 0, "<unknown>");
                if (!topNames.count(dName)) continue;
                std::string ob = ColText(obQ.stmt, 1, "<unknown>");
                int64_t bytes = sqlite3_column_int64(obQ.stmt, 2);
                if (bytes <= 0) continue;
                obMap[dName].emplace_back(std::move(ob), bytes);
            }
        }

        for (auto& row : out) {
            auto it = obMap.find(row.name);
            if (it != obMap.end() && !it->second.empty()) {
                FormatOutboundDistribution(it->second, row.TotalBytes(), row.outboundSummary, row.outboundTooltip);
            }
        }
    }

    return out;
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

std::vector<CombinedTrafficRow> TrafficDatabase::QueryTopCombined(
    const std::optional<std::string>& startBucket,
    const std::string& scope,
    int limit,
    const std::optional<std::string>& endBucket) const {
    std::lock_guard<std::mutex> lock(dbMutex_);
    std::vector<CombinedTrafficRow> out;
    if (!db_) return out;

    QueryFilter f = BuildFilter(startBucket, endBucket, scope, {});

    int64_t grandTotal = 0;
    {
        std::string sumSql = "SELECT COALESCE(SUM(upload_bytes + download_bytes), 0) FROM traffic_hourly WHERE " + f.whereSql + ";";
        StmtGuard sumStmt;
        if (sqlite3_prepare_v2(db_, sumSql.c_str(), -1, &sumStmt.stmt, nullptr) == SQLITE_OK) {
            BindFilterParams(sumStmt.stmt, f);
            if (sqlite3_step(sumStmt.stmt) == SQLITE_ROW) grandTotal = sqlite3_column_int64(sumStmt.stmt, 0);
        }
    }

    std::string sql = "SELECT process, CASE WHEN host != '' THEN host ELSE dest_ip END AS host_disp, "
                      "dest_ip, dest_port, outbound, COALESCE(SUM(upload_bytes), 0) AS up_b, "
                      "COALESCE(SUM(download_bytes), 0) AS down_b FROM traffic_hourly WHERE " + f.whereSql +
                      " GROUP BY process, host_disp, dest_ip, dest_port, outbound ORDER BY (up_b + down_b) DESC";
    if (limit > 0) sql += " LIMIT ?";
    sql += ";";

    StmtGuard q;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &q.stmt, nullptr) == SQLITE_OK) {
        int nextIdx = BindFilterParams(q.stmt, f);
        if (limit > 0) sqlite3_bind_int(q.stmt, nextIdx, limit);
        while (sqlite3_step(q.stmt) == SQLITE_ROW) {
            CombinedTrafficRow row;
            row.process = ColText(q.stmt, 0, "<unknown>");
            row.host = ColText(q.stmt, 1);
            row.destIp = ColText(q.stmt, 2);
            row.destPort = sqlite3_column_int(q.stmt, 3);
            row.outbound = ColText(q.stmt, 4);
            row.uploadBytes = sqlite3_column_int64(q.stmt, 5);
            row.downloadBytes = sqlite3_column_int64(q.stmt, 6);
            row.sharePercent = grandTotal > 0 ? (row.TotalBytes() * 100.0 / static_cast<double>(grandTotal)) : 0.0;
            out.push_back(std::move(row));
        }
    }

    return out;
}

std::vector<ProcessTreeNode> TrafficDatabase::QueryProcessTree(
    const std::optional<std::string>& startBucket,
    const std::string& scope,
    const std::string& searchKeyword,
    int limit,
    const std::optional<std::string>& endBucket) const {
    std::lock_guard<std::mutex> lock(dbMutex_);
    std::vector<ProcessTreeNode> nodes;
    if (!db_) return nodes;

    QueryFilter f = BuildFilter(startBucket, endBucket, scope, searchKeyword);
    QueryFilter scopeOnly = BuildFilter(startBucket, endBucket, scope, {});

    int64_t grandTotal = 0;
    {
        std::string sumSql = "SELECT COALESCE(SUM(upload_bytes + download_bytes), 0) FROM traffic_hourly WHERE " + scopeOnly.whereSql + ";";
        StmtGuard sumStmt;
        if (sqlite3_prepare_v2(db_, sumSql.c_str(), -1, &sumStmt.stmt, nullptr) == SQLITE_OK) {
            BindFilterParams(sumStmt.stmt, scopeOnly);
            if (sqlite3_step(sumStmt.stmt) == SQLITE_ROW) grandTotal = sqlite3_column_int64(sumStmt.stmt, 0);
        }
    }

    // 1. 按进程聚合总流量，并严格按使用量从大到小排序
    std::string procSql = "SELECT process, COALESCE(SUM(upload_bytes), 0) AS up_b, "
                          "COALESCE(SUM(download_bytes), 0) AS down_b FROM traffic_hourly WHERE " + f.whereSql +
                          " GROUP BY process ORDER BY (up_b + down_b) DESC";
    if (limit > 0) procSql += " LIMIT ?";
    procSql += ";";

    std::unordered_map<std::string, size_t> procIdxMap;
    {
        StmtGuard q;
        if (sqlite3_prepare_v2(db_, procSql.c_str(), -1, &q.stmt, nullptr) == SQLITE_OK) {
            int nextIdx = BindFilterParams(q.stmt, f);
            if (limit > 0) sqlite3_bind_int(q.stmt, nextIdx, limit);
            while (sqlite3_step(q.stmt) == SQLITE_ROW) {
                ProcessTreeNode node;
                node.process = ColText(q.stmt, 0, "<unknown>");
                node.uploadBytes = sqlite3_column_int64(q.stmt, 1);
                node.downloadBytes = sqlite3_column_int64(q.stmt, 2);
                node.sharePercent = grandTotal > 0
                    ? (static_cast<double>(node.TotalBytes()) * 100.0 / static_cast<double>(grandTotal))
                    : 0.0;
                procIdxMap[node.process] = nodes.size();
                nodes.push_back(std::move(node));
            }
        }
    }

    if (nodes.empty()) return nodes;

    // 2. 拉取每个进程下的各目标主机分支，并按实际使用量从大到小排序
    std::unordered_map<size_t, std::unordered_map<std::string, int64_t>> obTotals;
    std::string childSql = "SELECT process, CASE WHEN host != '' THEN host ELSE dest_ip END AS host_disp, "
                           "dest_ip, dest_port, outbound, COALESCE(SUM(upload_bytes), 0) AS up_b, "
                           "COALESCE(SUM(download_bytes), 0) AS down_b FROM traffic_hourly WHERE " + f.whereSql +
                           " GROUP BY process, host_disp, dest_ip, dest_port, outbound "
                           "ORDER BY (up_b + down_b) DESC;";

    {
        StmtGuard cq;
        if (sqlite3_prepare_v2(db_, childSql.c_str(), -1, &cq.stmt, nullptr) == SQLITE_OK) {
            BindFilterParams(cq.stmt, f);
            while (sqlite3_step(cq.stmt) == SQLITE_ROW) {
                std::string proc = ColText(cq.stmt, 0, "<unknown>");
                auto it = procIdxMap.find(proc);
                if (it == procIdxMap.end()) continue;

                CombinedTrafficRow child;
                child.process = std::move(proc);
                child.host = ColText(cq.stmt, 1);
                child.destIp = ColText(cq.stmt, 2);
                child.destPort = sqlite3_column_int(cq.stmt, 3);
                child.outbound = ColText(cq.stmt, 4);
                child.uploadBytes = sqlite3_column_int64(cq.stmt, 5);
                child.downloadBytes = sqlite3_column_int64(cq.stmt, 6);
                child.sharePercent = grandTotal > 0
                    ? (static_cast<double>(child.TotalBytes()) * 100.0 / static_cast<double>(grandTotal))
                    : 0.0;

                if (!child.outbound.empty() && child.TotalBytes() > 0) {
                    obTotals[it->second][child.outbound] += child.TotalBytes();
                }
                nodes[it->second].children.push_back(std::move(child));
            }
        }
    }

    // 3. 确保父节点与子节点均严格按使用量降序，并生成父行出站摘要
    for (size_t i = 0; i < nodes.size(); ++i) {
        auto& ch = nodes[i].children;
        std::sort(ch.begin(), ch.end(), [](const CombinedTrafficRow& a, const CombinedTrafficRow& b) {
            return a.TotalBytes() > b.TotalBytes();
        });
        auto obIt = obTotals.find(i);
        if (obIt != obTotals.end() && !obIt->second.empty()) {
            std::vector<std::pair<std::string, int64_t>> obVec(obIt->second.begin(), obIt->second.end());
            std::string dummyTip;
            FormatOutboundDistribution(obVec, nodes[i].TotalBytes(), nodes[i].outboundSummary, dummyTip);
        }
    }

    return nodes;
}

std::vector<DetailedFlowRow> TrafficDatabase::QueryDetailedFlows(
    const std::optional<std::string>& startBucket,
    const std::string& scope,
    const std::optional<std::string>& endBucket) const {
    std::lock_guard<std::mutex> lock(dbMutex_);
    std::vector<DetailedFlowRow> out;
    if (!db_) return out;

    QueryFilter f = BuildFilter(startBucket, endBucket, scope, {});
    std::string sql = "SELECT source, traffic_type, process, host, dest_ip, dest_port, protocol, rule, outbound, "
                      "COALESCE(SUM(upload_bytes), 0) AS up_b, COALESCE(SUM(download_bytes), 0) AS down_b "
                      "FROM traffic_hourly WHERE " + f.whereSql +
                      " GROUP BY source, traffic_type, process, host, dest_ip, dest_port, protocol, rule, outbound "
                      "ORDER BY (up_b + down_b) DESC;";

    StmtGuard q;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &q.stmt, nullptr) == SQLITE_OK) {
        BindFilterParams(q.stmt, f);
        while (sqlite3_step(q.stmt) == SQLITE_ROW) {
            DetailedFlowRow r;
            r.source = ColText(q.stmt, 0);
            r.trafficType = ColText(q.stmt, 1);
            r.process = ColText(q.stmt, 2);
            r.host = ColText(q.stmt, 3);
            r.destIp = ColText(q.stmt, 4);
            r.destPort = sqlite3_column_int(q.stmt, 5);
            r.protocol = ColText(q.stmt, 6);
            r.rule = ColText(q.stmt, 7);
            r.outbound = ColText(q.stmt, 8);
            r.uploadBytes = sqlite3_column_int64(q.stmt, 9);
            r.downloadBytes = sqlite3_column_int64(q.stmt, 10);
            out.push_back(std::move(r));
        }
    }

    return out;
}

std::vector<RawFlowExportRow> TrafficDatabase::QueryRawHourlyFlows(
    const std::optional<std::string>& startBucket,
    const std::optional<std::string>& endBucket,
    const std::string& scope) const {
    std::lock_guard<std::mutex> lock(dbMutex_);
    std::vector<RawFlowExportRow> out;
    if (!db_) return out;

    QueryFilter f = BuildFilter(startBucket, endBucket, scope, {});
    std::string sql = "SELECT hour_bucket, source, traffic_type, process, host, dest_ip, dest_port, "
                      "protocol, rule, outbound, upload_bytes, download_bytes "
                      "FROM traffic_hourly WHERE " + f.whereSql +
                      " ORDER BY hour_bucket DESC, (upload_bytes + download_bytes) DESC;";

    StmtGuard q;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &q.stmt, nullptr) == SQLITE_OK) {
        BindFilterParams(q.stmt, f);
        while (sqlite3_step(q.stmt) == SQLITE_ROW) {
            RawFlowExportRow r;
            r.hourBucket = ColText(q.stmt, 0);
            r.source = ColText(q.stmt, 1);
            r.trafficType = ColText(q.stmt, 2);
            r.process = ColText(q.stmt, 3);
            r.host = ColText(q.stmt, 4);
            r.destIp = ColText(q.stmt, 5);
            r.destPort = sqlite3_column_int(q.stmt, 6);
            r.protocol = ColText(q.stmt, 7);
            r.rule = ColText(q.stmt, 8);
            r.outbound = ColText(q.stmt, 9);
            r.uploadBytes = sqlite3_column_int64(q.stmt, 10);
            r.downloadBytes = sqlite3_column_int64(q.stmt, 11);
            out.push_back(std::move(r));
        }
    }

    return out;
}

int TrafficDatabase::DeleteBefore(const std::string& cutoffBucket, bool vacuum) {
    std::lock_guard<std::mutex> lock(dbMutex_);
    if (!db_) return 0;

    int deleted = 0;
    if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) return 0;
    bool ok = false;
    {
        StmtGuard del;
        if (sqlite3_prepare_v2(db_, "DELETE FROM traffic_hourly WHERE hour_bucket < ?;", -1, &del.stmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(del.stmt, 1, cutoffBucket.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(del.stmt) == SQLITE_DONE) {
                deleted = sqlite3_changes(db_);
                ok = true;
            }
        }
    }

    if (ok && deleted > 0) {
        std::string minBucket;
        StmtGuard minQ;
        if (sqlite3_prepare_v2(db_, "SELECT MIN(hour_bucket) FROM traffic_hourly;", -1, &minQ.stmt, nullptr) == SQLITE_OK) {
            if (sqlite3_step(minQ.stmt) == SQLITE_ROW) {
                minBucket = ColText(minQ.stmt, 0);
            }
        }
        if (minBucket.empty()) {
            sqlite3_exec(db_, "DELETE FROM collector_meta;", nullptr, nullptr, nullptr);
        } else {
            StmtGuard upd;
            if (sqlite3_prepare_v2(db_, "INSERT OR REPLACE INTO collector_meta (key, value) VALUES ('first_seen_at', ?);", -1, &upd.stmt, nullptr) == SQLITE_OK) {
                std::string first = minBucket + ":00";
                sqlite3_bind_text(upd.stmt, 1, first.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_step(upd.stmt);
            }
        }
    }

    sqlite3_exec(db_, ok ? "COMMIT;" : "ROLLBACK;", nullptr, nullptr, nullptr);

    if (ok && deleted > 0 && vacuum) {
        sqlite3_exec(db_, "VACUUM;", nullptr, nullptr, nullptr);
    }
    return ok ? deleted : 0;
}

void TrafficDatabase::ClearAllData() {
    std::lock_guard<std::mutex> lock(dbMutex_);
    if (!db_) return;
    sqlite3_exec(db_, "DELETE FROM traffic_hourly; DELETE FROM collector_meta; VACUUM;", nullptr, nullptr, nullptr);
}

std::unordered_map<std::string, std::string> TrafficDatabase::LoadProcessPaths() const {
    std::lock_guard<std::mutex> lock(dbMutex_);
    std::unordered_map<std::string, std::string> out;
    if (!db_) return out;
    StmtGuard q;
    if (sqlite3_prepare_v2(db_, "SELECT process_key, exe_path FROM process_paths;", -1, &q.stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(q.stmt) == SQLITE_ROW) {
            std::string k = ColText(q.stmt, 0);
            std::string v = ColText(q.stmt, 1);
            if (!k.empty() && !v.empty()) out.emplace(std::move(k), std::move(v));
        }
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
    sqlite3_exec(db_, ok ? "COMMIT;" : "ROLLBACK;", nullptr, nullptr, nullptr);
}

bool TrafficDatabase::ExportCsv(
    const std::wstring& filePath,
    const std::optional<std::string>& startBucket,
    const std::optional<std::string>& endBucket,
    const std::string& scope,
    const std::vector<WatchRule>& watchRules,
    const std::unordered_map<std::string, std::string>& extraProcessPaths) const {
    auto flows = QueryRawHourlyFlows(startBucket, endBucket, scope);
    auto procPaths = LoadProcessPaths();
    for (const auto& [k, v] : extraProcessPaths) {
        if (!k.empty() && !v.empty() && procPaths.find(k) == procPaths.end()) {
            procPaths.emplace(k, v);
        }
    }

    std::vector<std::pair<std::string, CompiledWatchRule>> compiledRules;
    compiledRules.reserve(watchRules.size());
    for (const auto& r : watchRules) {
        if (r.enabled) {
            compiledRules.emplace_back(r.name, CompiledWatchRule(r));
        }
    }

    int64_t grandTotal = 0;
    for (const auto& f : flows) {
        grandTotal += f.TotalBytes();
    }

    std::ofstream ofs(filePath, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;

    // UTF-8 BOM 以便 Excel 直接正确识别中文
    const unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
    ofs.write(reinterpret_cast<const char*>(bom), 3);
    ofs << "HourBucket,Source,TrafficType,Process,ProcessPath,Host,DestIP,DestPort,Protocol,Rule,Outbound,WatchRules,DownloadBytes,UploadBytes,TotalBytes,SharePercent\r\n";

    char pctBuf[32];
    for (const auto& f : flows) {
        std::string procPath;
        std::string normKey = ProcessPathService::NormalizeProcessKey(f.process);
        if (!normKey.empty()) {
            auto pit = procPaths.find(normKey);
            if (pit != procPaths.end()) procPath = pit->second;
        }

        std::string matchedWatch;
        for (const auto& [rName, cr] : compiledRules) {
            if (cr.Matches(f.destIp, f.destPort, f.protocol, f.process, f.host)) {
                if (!matchedWatch.empty()) matchedWatch += "; ";
                matchedWatch += rName;
            }
        }

        int64_t total = f.TotalBytes();
        double share = grandTotal > 0 ? (static_cast<double>(total) * 100.0 / static_cast<double>(grandTotal)) : 0.0;
        std::snprintf(pctBuf, sizeof(pctBuf), "%.4f", share);

        ofs << CsvEscape(f.hourBucket) << ','
            << CsvEscape(f.source) << ','
            << CsvEscape(f.trafficType) << ','
            << CsvEscape(f.process) << ','
            << CsvEscape(procPath) << ','
            << CsvEscape(f.host) << ','
            << CsvEscape(f.destIp) << ','
            << f.destPort << ','
            << CsvEscape(f.protocol) << ','
            << CsvEscape(f.rule) << ','
            << CsvEscape(f.outbound) << ','
            << CsvEscape(matchedWatch) << ','
            << f.downloadBytes << ','
            << f.uploadBytes << ','
            << total << ','
            << pctBuf << "\r\n";
    }
    return ofs.good();
}

} // namespace tl
