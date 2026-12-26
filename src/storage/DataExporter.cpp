#include "DataExporter.h"
#include "../core/Logger.h"
#include "../probes/WatchRuleMatcher.h"
#include "../services/LanDeviceService.h"
#include "../services/ProcessPathService.h"
#include <objbase.h>
#include <cstdio>
#include <cstring>
#include <fstream>

namespace tl {

namespace {

std::string CsvEscape(const std::string& raw) {
    std::string s = raw;
    // 防御 Excel/Calc CSV 公式注入（含前导空白后的 =/+/-/@）
    size_t firstNonWs = 0;
    while (firstNonWs < s.size() && (s[firstNonWs] == ' ' || s[firstNonWs] == '\t')) ++firstNonWs;
    if (!s.empty()) {
        char lead = s[0];
        char firstSig = (firstNonWs < s.size()) ? s[firstNonWs] : '\0';
        if (lead == '=' || lead == '+' || lead == '-' || lead == '@' || lead == '\t' || lead == '\r' ||
            firstSig == '=' || firstSig == '+' || firstSig == '-' || firstSig == '@') {
            s.insert(s.begin(), '\'');
        }
    }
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

std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

uint64_t GenerateExportSalt() {
    GUID g{};
    if (SUCCEEDED(CoCreateGuid(&g))) {
        uint64_t a = 0, b = 0;
        std::memcpy(&a, &g, 8);
        std::memcpy(&b, reinterpret_cast<const uint8_t*>(&g) + 8, 8);
        return a ^ (b * 0x9e3779b97f4a7c15ULL);
    }
    return static_cast<uint64_t>(GetTickCount64()) ^ (static_cast<uint64_t>(GetCurrentProcessId()) << 32);
}

std::string HashAnonymize(const std::string& prefix, const std::string& val, uint64_t salt) {
    if (val.empty() || val[0] == '<') return val;
    uint64_t h = 14695981039346656037ULL ^ salt;
    for (unsigned char c : val) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    h ^= (salt >> 17) ^ (salt << 13);
    h *= 1099511628211ULL;
    char buf[48];
    std::snprintf(buf, sizeof(buf), "%s-%016llx", prefix.c_str(), static_cast<unsigned long long>(h));
    return buf;
}

std::string AnonymizeProcessField(const std::string& proc, uint64_t salt) {
    if (proc.rfind("[Hotspot] ", 0) == 0) {
        return "[Hotspot] " + HashAnonymize("src", proc.substr(10), salt);
    }
    if (proc.rfind("[LAN] ", 0) == 0) {
        return "[LAN] " + HashAnonymize("src", proc.substr(6), salt);
    }
    return proc;
}

std::string AnonymizeRuleField(const std::string& rule, uint64_t salt) {
    if (rule.empty() || rule[0] == '<') return rule;
    size_t lp = rule.find('(');
    size_t rp = rule.rfind(')');
    if (lp != std::string::npos && rp != std::string::npos && rp > lp + 1) {
        std::string kind = rule.substr(0, lp);
        std::string inner = rule.substr(lp + 1, rp - lp - 1);
        return kind + "(" + HashAnonymize("rule", inner, salt) + ")";
    }
    size_t comma = rule.find(',');
    if (comma != std::string::npos && comma + 1 < rule.size()) {
        std::string kind = rule.substr(0, comma);
        std::string inner = rule.substr(comma + 1);
        return kind + "," + HashAnonymize("rule", inner, salt);
    }
    return rule;
}

} // namespace

bool DataExporter::Export(const TrafficDatabase& db, const ExportRequest& req) {
    if (!db.IsHealthy()) {
        Logger::Error("DataExporter", "Export aborted: database handle is unavailable.");
        return false;
    }
    std::ofstream ofs(req.filePath, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        Logger::Error("DataExporter", "Failed to open export destination file.");
        return false;
    }

    const uint64_t salt = req.anonymize ? GenerateExportSalt() : 0ULL;

    if (req.mode == ExportMode::ProcessSummaryCsv || req.mode == ExportMode::HostSummaryCsv) {
        const unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
        ofs.write(reinterpret_cast<const char*>(bom), 3);
        const char* dim = (req.mode == ExportMode::ProcessSummaryCsv) ? "process" : "host";
        auto rows = db.QueryTopByDimensionEpoch(dim, req.startEpoch, req.endEpoch, req.scope, {}, {}, 0);
        ofs << (req.mode == ExportMode::ProcessSummaryCsv
            ? "Process,Outbounds,ConnCount,FailCount,DownloadBytes,UploadBytes,TotalBytes,SharePercent\r\n"
            : "Host,Outbounds,ConnCount,FailCount,DownloadBytes,UploadBytes,TotalBytes,SharePercent\r\n");
        char pctBuf[32];
        for (const auto& r : rows) {
            std::string name = r.name;
            if (req.anonymize) {
                name = (req.mode == ExportMode::HostSummaryCsv)
                    ? HashAnonymize("host", r.name, salt)
                    : AnonymizeProcessField(r.name, salt);
            }
            std::snprintf(pctBuf, sizeof(pctBuf), "%.4f", r.sharePercent);
            ofs << CsvEscape(name) << ','
                << CsvEscape(r.outboundSummary) << ','
                << r.connCount << ','
                << r.failCount << ','
                << r.downloadBytes << ','
                << r.uploadBytes << ','
                << r.TotalBytes() << ','
                << pctBuf << "\r\n";
        }
        ofs.flush();
        return ofs.good();
    }

    auto procPaths = db.LoadProcessPaths();
    for (const auto& [k, v] : req.extraProcessPaths) {
        if (!k.empty() && !v.empty() && procPaths.find(k) == procPaths.end()) {
            procPaths.emplace(k, v);
        }
    }

    std::vector<std::pair<std::string, CompiledWatchRule>> compiledRules;
    compiledRules.reserve(req.watchRules.size());
    for (const auto& r : req.watchRules) {
        if (r.enabled) {
            compiledRules.emplace_back(CompiledWatchRule::LocalizedDisplayName(r), CompiledWatchRule(r));
        }
    }

    int64_t grandTotal = 0;
    if (req.mode == ExportMode::RawHourlyCsv) {
        const unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
        ofs.write(reinterpret_cast<const char*>(bom), 3);
        ofs << "HourBucket,Source,TrafficType,SourceIP,InboundType,InboundPort,Process,ProcessPath,Host,DestIP,DestPort,Protocol,Rule,Outbound,WatchRules,ConnCount,FailCount,DownloadBytes,UploadBytes,TotalBytes,SharePercent\r\n";
    }

    char pctBuf[32];
    bool ok = db.StreamRawHourlyFlows(req.startEpoch, req.endEpoch, req.scope,
        [&](const RawFlowExportRow& f) -> bool {
            std::string procPath;
            std::string normKey = ProcessPathService::NormalizeProcessKey(f.process);
            if (!normKey.empty()) {
                auto pit = procPaths.find(normKey);
                if (pit != procPaths.end()) procPath = pit->second;
            }

            std::string matchedWatch;
            if (!compiledRules.empty()) {
                ParsedIp parsedIp = ParsedIp::Parse(f.destIp);
                for (const auto& [rName, cr] : compiledRules) {
                    if (cr.MatchesParsed(parsedIp, f.destPort, f.protocol, f.process, f.host, f.outbound)) {
                        if (!matchedWatch.empty()) matchedWatch += "; ";
                        matchedWatch += rName;
                    }
                }
            }

            std::string procOut = req.anonymize ? AnonymizeProcessField(f.process, salt) : f.process;
            std::string hostOut = req.anonymize ? HashAnonymize("host", f.host, salt) : f.host;
            std::string ipOut = req.anonymize ? HashAnonymize("ip", f.destIp, salt) : f.destIp;
            std::string srcIpOut = req.anonymize ? HashAnonymize("src", f.sourceIp, salt) : f.sourceIp;
            std::string ruleOut = req.anonymize ? AnonymizeRuleField(f.rule, salt) : f.rule;
            std::string pathOut = req.anonymize ? "" : procPath;

            int64_t total = f.TotalBytes();
            double share = grandTotal > 0 ? (static_cast<double>(total) * 100.0 / static_cast<double>(grandTotal)) : 0.0;
            std::snprintf(pctBuf, sizeof(pctBuf), "%.4f", share);

            if (req.mode == ExportMode::RawHourlyJsonl) {
                ofs << "{\"hour\":\"" << JsonEscape(f.hourBucket)
                    << "\",\"source\":\"" << JsonEscape(f.source)
                    << "\",\"type\":\"" << JsonEscape(f.trafficType)
                    << "\",\"sourceIp\":\"" << JsonEscape(srcIpOut)
                    << "\",\"inboundType\":\"" << JsonEscape(f.inboundType)
                    << "\",\"inboundPort\":" << f.inboundPort
                    << ",\"process\":\"" << JsonEscape(procOut)
                    << "\",\"processPath\":\"" << JsonEscape(pathOut)
                    << "\",\"host\":\"" << JsonEscape(hostOut)
                    << "\",\"destIp\":\"" << JsonEscape(ipOut)
                    << "\",\"destPort\":" << f.destPort
                    << ",\"protocol\":\"" << JsonEscape(f.protocol)
                    << "\",\"rule\":\"" << JsonEscape(ruleOut)
                    << "\",\"outbound\":\"" << JsonEscape(f.outbound)
                    << "\",\"watchRules\":\"" << JsonEscape(matchedWatch)
                    << "\",\"connCount\":" << f.connCount
                    << ",\"failCount\":" << f.failCount
                    << ",\"downBytes\":" << f.downloadBytes
                    << ",\"upBytes\":" << f.uploadBytes
                    << ",\"totalBytes\":" << total
                    << ",\"sharePercent\":" << pctBuf << "}\r\n";
            } else {
                ofs << CsvEscape(f.hourBucket) << ','
                    << CsvEscape(f.source) << ','
                    << CsvEscape(f.trafficType) << ','
                    << CsvEscape(srcIpOut) << ','
                    << CsvEscape(f.inboundType) << ','
                    << f.inboundPort << ','
                    << CsvEscape(procOut) << ','
                    << CsvEscape(pathOut) << ','
                    << CsvEscape(hostOut) << ','
                    << CsvEscape(ipOut) << ','
                    << f.destPort << ','
                    << CsvEscape(f.protocol) << ','
                    << CsvEscape(ruleOut) << ','
                    << CsvEscape(f.outbound) << ','
                    << CsvEscape(matchedWatch) << ','
                    << f.connCount << ','
                    << f.failCount << ','
                    << f.downloadBytes << ','
                    << f.uploadBytes << ','
                    << total << ','
                    << pctBuf << "\r\n";
            }
            return ofs.good();
        }, &grandTotal);

    ofs.flush();
    return ok && ofs.good();
}

} // namespace tl
