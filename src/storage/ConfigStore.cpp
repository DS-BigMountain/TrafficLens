#include "ConfigStore.h"
#include "../common/Json.h"
#include "../core/Logger.h"
#include "../services/Localization.h"
#include <windows.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace fs = std::filesystem;

namespace tl {

namespace {

std::string Base64Encode(const uint8_t* data, size_t len) {
    if (!data || len == 0) return {};
    DWORD outLen = 0;
    if (!CryptBinaryToStringA(data, static_cast<DWORD>(len), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &outLen) || outLen == 0) {
        return {};
    }
    std::string out(outLen, '\0');
    if (!CryptBinaryToStringA(data, static_cast<DWORD>(len), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out.data(), &outLen)) {
        return {};
    }
    while (!out.empty() && out.back() == '\0') out.pop_back();
    return out;
}

std::vector<uint8_t> Base64Decode(const std::string& text) {
    if (text.empty()) return {};
    DWORD outLen = 0;
    if (!CryptStringToBinaryA(text.c_str(), static_cast<DWORD>(text.size()), CRYPT_STRING_BASE64, nullptr, &outLen, nullptr, nullptr) || outLen == 0) {
        return {};
    }
    std::vector<uint8_t> out(outLen);
    if (!CryptStringToBinaryA(text.c_str(), static_cast<DWORD>(text.size()), CRYPT_STRING_BASE64, out.data(), &outLen, nullptr, nullptr)) {
        return {};
    }
    out.resize(outLen);
    return out;
}

} // namespace

ConfigStore::ConfigStore(const std::wstring& dataDirectoryOverride) {
    if (!dataDirectoryOverride.empty()) {
        dataDir_ = dataDirectoryOverride;
    } else {
        PWSTR localAppData = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localAppData)) && localAppData) {
            dataDir_ = std::wstring(localAppData) + L"\\TrafficLens";
            CoTaskMemFree(localAppData);
        } else {
            dataDir_ = L".\\TrafficLensData";
        }
    }

    std::error_code ec;
    fs::create_directories(dataDir_, ec);
    configPath_ = dataDir_ + L"\\config.json";
    dbPath_ = dataDir_ + L"\\trafficlens.db";
}

std::string ConfigStore::ProtectSecretDpapi(const std::string& plain) {
    if (plain.empty()) return {};
    DATA_BLOB inBlob{ static_cast<DWORD>(plain.size()), reinterpret_cast<BYTE*>(const_cast<char*>(plain.data())) };
    DATA_BLOB outBlob{};
    if (!CryptProtectData(&inBlob, L"TrafficLensSecret", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return {};
    }
    std::string b64 = Base64Encode(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);
    return b64;
}

std::string ConfigStore::UnprotectSecretDpapi(const std::string& base64Blob) {
    auto bytes = Base64Decode(base64Blob);
    if (bytes.empty()) return {};
    DATA_BLOB inBlob{ static_cast<DWORD>(bytes.size()), bytes.data() };
    DATA_BLOB outBlob{};
    if (!CryptUnprotectData(&inBlob, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return {};
    }
    std::string plain;
    if (outBlob.pbData && outBlob.cbData > 0) {
        plain.assign(reinterpret_cast<const char*>(outBlob.pbData), outBlob.cbData);
        SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    }
    if (outBlob.pbData) {
        LocalFree(outBlob.pbData);
    }
    return plain;
}

bool ConfigStore::ParseConfigJson(const std::string& text, AppConfig& cfg, bool& modified) {
    JsonValue root;
    if (!JsonValue::Parse(text, root) || !root.IsObject()) return false;

    modified = false;
    cfg = AppConfig{};
    if (auto* v = root.Find("SchemaVersion", true)) cfg.schemaVersion = static_cast<int>(v->AsInt64(1));
    else { cfg.schemaVersion = 1; modified = true; }

    if (auto* v = root.Find("Language", true)) {
        cfg.language = v->AsString("zh-CN");
        if (TrimAscii(cfg.language).empty()) cfg.language = "zh-CN";
    }
    if (auto* v = root.Find("ThemeMode", true)) {
        int m = static_cast<int>(v->AsInt64(0));
        if (m >= 0 && m <= 2) cfg.themeMode = static_cast<ThemeMode>(m);
    }
    if (auto* v = root.Find("UiScalePercent", true)) {
        cfg.uiScalePercent = AppConfig::NormalizeUiScalePercent(static_cast<int>(v->AsInt64(100)));
    }
    if (auto* v = root.Find("ProbeMode", true)) {
        int m = static_cast<int>(v->AsInt64(0));
        if (m >= 0 && m <= 2) cfg.probeMode = static_cast<ProbeMode>(m);
    }
    if (auto* v = root.Find("ProxyEndpointMode", true)) {
        int m = static_cast<int>(v->AsInt64(0));
        if (m >= 0 && m <= 1) cfg.proxyEndpointMode = static_cast<ProxyEndpointMode>(m);
    }
    if (auto* v = root.Find("ManualHost", true)) cfg.manualHost = v->AsString("127.0.0.1");
    if (auto* v = root.Find("ManualPort", true)) cfg.manualPort = std::clamp(static_cast<int>(v->AsInt64(9097)), 1, 65535);
    if (auto* v = root.Find("PreferredPipeName", true)) cfg.preferredPipeName = v->AsString("");

    // 优先解密 DPAPI 保护的凭据，自动无缝迁移旧版明文 ManualSecret；解密失败时保留原密文防止后续保存误擦除
    if (auto* v = root.Find("ManualSecretEnc", true); v && !v->AsString().empty()) {
        std::string rawEnc = v->AsString();
        cfg.manualSecret = UnprotectSecretDpapi(rawEnc);
        if (cfg.manualSecret.empty()) {
            cfg.manualSecretEncPreserved = std::move(rawEnc);
            Logger::Warn("ConfigStore", "Failed to decrypt ManualSecretEnc with DPAPI; preserving encrypted blob.");
        }
    } else if (auto* vPlain = root.Find("ManualSecret", true); vPlain && !vPlain->AsString().empty()) {
        cfg.manualSecret = vPlain->AsString();
        modified = true; // 触发写回以升级至 DPAPI 保护
    }

    if (auto* v = root.Find("UseWebSocketProxy", true)) cfg.useWebSocketProxy = v->AsBool(true);
    if (auto* v = root.Find("PollIntervalSeconds", true)) cfg.pollIntervalSeconds = std::clamp(v->AsDouble(2.0), 1.0, 10.0);
    if (auto* v = root.Find("FlushIntervalSeconds", true)) cfg.flushIntervalSeconds = std::clamp(v->AsDouble(15.0), 5.0, 120.0);
    if (auto* v = root.Find("DualDeduplicate", true)) cfg.dualDeduplicate = v->AsBool(true);
    if (auto* v = root.Find("IgnoreLanTrafficInEtw", true)) cfg.ignoreLanTrafficInEtw = v->AsBool(false);
    if (auto* arr = root.Find("DualExcludeProcesses", true); arr && arr->IsArray()) {
        for (const auto& item : arr->AsArray()) {
            std::string p = TrimAscii(item.AsString());
            if (!p.empty()) cfg.dualExcludeProcesses.push_back(std::move(p));
        }
    }
    if (cfg.dualExcludeProcesses.empty()) {
        cfg.dualExcludeProcesses = AppConfig::DefaultDualExcludeProcesses();
    }

    if (auto* v = root.Find("MinimizeToTrayOnClose", true)) cfg.minimizeToTrayOnClose = v->AsBool(true);
    if (auto* v = root.Find("AutostartEnabled", true)) cfg.autostartEnabled = v->AsBool(false);
    if (auto* v = root.Find("ElevatedAutostart", true)) cfg.elevatedAutostart = v->AsBool(false);
    if (auto* v = root.Find("RememberWindowPlacement", true)) cfg.rememberWindowPlacement = v->AsBool(true);
    if (auto* v = root.Find("PreferredRuleKernel", true)) cfg.preferredRuleKernel = std::clamp(static_cast<int>(v->AsInt64(0)), 0, 3);
    if (auto* v = root.Find("AutoPruneDays", true)) cfg.autoPruneDays = static_cast<int>(v->AsInt64(0));
    if (auto* v = root.Find("WatchPresetsSeeded", true)) cfg.watchPresetsSeeded = v->AsBool(false);

    if (auto* wp = root.Find("WindowPlacement", true); wp && wp->IsObject()) {
        if (auto* f = wp->Find("Valid", true)) cfg.windowPlacement.valid = f->AsBool(false);
        if (auto* f = wp->Find("X", true)) cfg.windowPlacement.x = static_cast<int>(f->AsInt64(0));
        if (auto* f = wp->Find("Y", true)) cfg.windowPlacement.y = static_cast<int>(f->AsInt64(0));
        if (auto* f = wp->Find("Width", true)) cfg.windowPlacement.width = static_cast<int>(f->AsInt64(0));
        if (auto* f = wp->Find("Height", true)) cfg.windowPlacement.height = static_cast<int>(f->AsInt64(0));
        if (auto* f = wp->Find("Maximized", true)) cfg.windowPlacement.maximized = f->AsBool(false);
    }

    if (auto* cw = root.Find("ColumnWidths", true); cw && cw->IsObject()) {
        for (const auto& [tblKey, arrVal] : cw->AsObject()) {
            if (!arrVal.IsArray()) continue;
            std::vector<int> widths;
            for (const auto& num : arrVal.AsArray()) {
                widths.push_back(static_cast<int>(num.AsInt64(0)));
            }
            if (!widths.empty()) cfg.columnWidths[tblKey] = std::move(widths);
        }
    }

    if (auto* rules = root.Find("WatchRules", true); rules && rules->IsArray()) {
        for (const auto& item : rules->AsArray()) {
            if (!item.IsObject()) continue;
            WatchRule r;
            if (auto* f = item.Find("Id", true)) r.id = f->AsString();
            if (r.id.empty()) r.id = GenerateShortId();
            if (r.id == "default-ms-cdn") { modified = true; continue; }
            if (auto* f = item.Find("Name", true)) r.name = f->AsString();
            if (auto* f = item.Find("IpOrCidr", true)) r.ipOrCidr = f->AsString();
            if (auto* f = item.Find("PortSpec", true)) r.portSpec = f->AsString();
            if (auto* f = item.Find("Protocol", true)) r.protocol = f->AsString("ALL");
            if (auto* f = item.Find("ProcessFilter", true)) r.processFilter = f->AsString();
            if (auto* f = item.Find("HostFilter", true)) r.hostFilter = f->AsString();
            if (auto* f = item.Find("ExcludeProcessFilter", true)) r.excludeProcessFilter = f->AsString();
            if (auto* f = item.Find("ExcludeHostFilter", true)) r.excludeHostFilter = f->AsString();
            if (auto* f = item.Find("OutboundFilter", true)) r.outboundFilter = f->AsString();
            if (auto* f = item.Find("DailyQuotaBytes", true)) r.dailyQuotaBytes = std::max<int64_t>(0, f->AsInt64(0));
            if (auto* f = item.Find("RateAlertBps", true)) r.rateAlertBps = std::max<int64_t>(0, f->AsInt64(0));
            if (auto* f = item.Find("Enabled", true)) r.enabled = f->AsBool(true);
            cfg.watchRules.push_back(std::move(r));
        }
    }
    if (!cfg.watchPresetsSeeded) {
        auto presets = AppConfig::DefaultPresetWatchRules();
        for (const auto& pr : presets) {
            bool exists = false;
            for (const auto& cur : cfg.watchRules) {
                if (cur.id == pr.id || (cur.portSpec == pr.portSpec && EqualsIgnoreCase(cur.protocol, pr.protocol) && cur.ipOrCidr.empty() && cur.processFilter.empty() && cur.hostFilter.empty())) {
                    exists = true;
                    break;
                }
            }
            if (!exists) cfg.watchRules.push_back(pr);
        }
        cfg.watchPresetsSeeded = true;
        modified = true;
    }

    if (auto* pp = root.Find("ProcessProxy", true); pp && pp->IsObject()) {
        auto& ppc = cfg.processProxy;
        if (auto* f = pp->Find("Enabled", true)) ppc.enabled = f->AsBool(false);
        if (auto* f = pp->Find("AutoDetectGateway", true)) ppc.autoDetectGateway = f->AsBool(true);
        if (auto* f = pp->Find("SocksHost", true)) {
            std::string h = TrimAscii(f->AsString("127.0.0.1"));
            ppc.socksHost = h.empty() ? "127.0.0.1" : std::move(h);
        }
        if (auto* f = pp->Find("SocksPort", true)) ppc.socksPort = std::clamp(static_cast<int>(f->AsInt64(7897)), 1, 65535);
        if (auto* f = pp->Find("SocksUser", true)) ppc.socksUser = TrimAscii(f->AsString(""));
        if (auto* f = pp->Find("SocksPassEnc", true); f && !f->AsString().empty()) {
            std::string rawEnc = f->AsString();
            ppc.socksPass = UnprotectSecretDpapi(rawEnc);
            if (ppc.socksPass.empty()) {
                ppc.socksPassEncPreserved = std::move(rawEnc);
                Logger::Warn("ConfigStore", "Failed to decrypt SocksPassEnc with DPAPI; preserving encrypted blob.");
            }
        } else if (auto* fPlain = pp->Find("SocksPass", true); fPlain && !fPlain->AsString().empty()) {
            ppc.socksPass = fPlain->AsString();
            modified = true;
        }
        if (auto* f = pp->Find("BypassLan", true)) ppc.bypassLan = f->AsBool(true);
        if (auto* f = pp->Find("FailPolicy", true)) {
            if (f->IsString()) {
                std::string s = ToLowerAscii(TrimAscii(f->AsString()));
                if (s == "failopen" || s == "fail_open" || s == "fail-open" || s == "open") {
                    ppc.failPolicy = ProcessProxyFailPolicy::FailOpen;
                } else {
                    ppc.failPolicy = ProcessProxyFailPolicy::FailClosed;
                }
            } else {
                int fp = static_cast<int>(f->AsInt64(0));
                if (fp >= 0 && fp <= 1) ppc.failPolicy = static_cast<ProcessProxyFailPolicy>(fp);
            }
        }
        if (auto* f = pp->Find("EnableLocalSniff", true)) ppc.enableLocalSniff = f->AsBool(true);
        if (auto* f = pp->Find("DnsUpstream", true)) {
            std::string dns = TrimAscii(f->AsString("1.1.1.1"));
            ppc.dnsUpstream = dns.empty() ? "1.1.1.1" : std::move(dns);
        }
        if (auto* cArr = pp->Find("CustomBypassCidrs", true); cArr && cArr->IsArray()) {
            std::unordered_set<std::string> seenCidrs;
            for (const auto& item : cArr->AsArray()) {
                std::string cidr = TrimAscii(item.AsString());
                if (cidr.empty()) continue;
                if (seenCidrs.insert(ToLowerAscii(cidr)).second) {
                    ppc.customBypassCidrs.push_back(std::move(cidr));
                }
            }
        }
        if (auto* gArr = pp->Find("Groups", true); gArr && gArr->IsArray()) {
            for (const auto& item : gArr->AsArray()) {
                if (!item.IsObject()) continue;
                ProcessProxyGroup g;
                if (auto* f = item.Find("Id", true)) g.id = TrimAscii(f->AsString());
                if (g.id.empty()) g.id = GenerateShortId();
                if (auto* f = item.Find("Name", true)) g.name = TrimAscii(f->AsString());
                if (auto* f = item.Find("Enabled", true)) g.enabled = f->AsBool(true);
                if (auto* f = item.Find("SocksPort", true)) {
                    int sp = static_cast<int>(f->AsInt64(0));
                    g.socksPort = (sp >= 1 && sp <= 65535) ? sp : 0;
                }
                if (auto* f = item.Find("Note", true)) g.note = TrimAscii(f->AsString());
                ppc.groups.push_back(std::move(g));
            }
        }
        if (auto* rArr = pp->Find("Rules", true); rArr && rArr->IsArray()) {
            for (const auto& item : rArr->AsArray()) {
                if (!item.IsObject()) continue;
                ProcessProxyRule r;
                if (auto* f = item.Find("Id", true)) r.id = f->AsString();
                if (r.id.empty()) r.id = GenerateShortId();
                if (auto* f = item.Find("GroupId", true)) r.groupId = TrimAscii(f->AsString());
                if (auto* f = item.Find("Target", true)) r.target = TrimAscii(f->AsString());
                if (r.target.empty()) continue;
                if (auto* f = item.Find("MatchMode", true)) {
                    int m = static_cast<int>(f->AsInt64(0));
                    if (m >= 0 && m <= 2) r.matchMode = static_cast<ProcessProxyMatchMode>(m);
                }
                if (auto* f = item.Find("Action", true)) {
                    if (f->IsString()) {
                        std::string aStr = ToLowerAscii(TrimAscii(f->AsString()));
                        if (aStr == "direct" || aStr == "exclude" || aStr == "bypass") {
                            r.action = ProcessProxyRuleAction::Direct;
                        } else {
                            r.action = ProcessProxyRuleAction::Proxy;
                        }
                    } else {
                        int act = static_cast<int>(f->AsInt64(0));
                        if (act >= 0 && act <= 1) r.action = static_cast<ProcessProxyRuleAction>(act);
                    }
                }
                if (auto* f = item.Find("ProxyTcp", true)) r.proxyTcp = f->AsBool(true);
                if (auto* f = item.Find("ProxyUdp", true)) r.proxyUdp = f->AsBool(true);
                if (auto* f = item.Find("ProxyDns", true)) r.proxyDns = f->AsBool(true);
                if (auto* f = item.Find("IncludeChildren", true)) r.includeChildren = f->AsBool(true);
                if (auto* f = item.Find("Enabled", true)) r.enabled = f->AsBool(true);
                if (auto* f = item.Find("Note", true)) r.note = f->AsString();
                ppc.rules.push_back(std::move(r));
            }
        }
    }
    cfg.processProxy.EnsureValidGroups();

    if (cfg.schemaVersion < 2) {
        cfg.schemaVersion = 2;
        modified = true;
    }
    return true;
}

std::string ConfigStore::SerializeConfigJson(const AppConfig& config, bool includeEncryptedSecret) {
    JsonValue root = JsonValue::MakeObject();
    root.Set("SchemaVersion", 2);
    root.Set("Language", config.language);
    root.Set("ThemeMode", static_cast<int>(config.themeMode));
    root.Set("UiScalePercent", AppConfig::NormalizeUiScalePercent(config.uiScalePercent));
    root.Set("ProbeMode", static_cast<int>(config.probeMode));
    root.Set("ProxyEndpointMode", static_cast<int>(config.proxyEndpointMode));
    root.Set("ManualHost", config.manualHost);
    root.Set("ManualPort", config.manualPort);
    root.Set("PreferredPipeName", config.preferredPipeName);
    if (includeEncryptedSecret) {
        if (!config.manualSecret.empty()) {
            std::string enc = ProtectSecretDpapi(config.manualSecret);
            if (!enc.empty()) root.Set("ManualSecretEnc", enc);
            else if (!config.manualSecretEncPreserved.empty()) root.Set("ManualSecretEnc", config.manualSecretEncPreserved);
            else Logger::Error("ConfigStore", "DPAPI encryption failed for ManualSecret; refusing plaintext write.");
        } else if (!config.manualSecretEncPreserved.empty()) {
            root.Set("ManualSecretEnc", config.manualSecretEncPreserved);
        }
    }
    root.Set("UseWebSocketProxy", config.useWebSocketProxy);
    root.Set("PollIntervalSeconds", config.pollIntervalSeconds);
    root.Set("FlushIntervalSeconds", config.flushIntervalSeconds);
    root.Set("DualDeduplicate", config.dualDeduplicate);
    root.Set("IgnoreLanTrafficInEtw", config.ignoreLanTrafficInEtw);

    JsonValue exProcs = JsonValue::MakeArray();
    for (const auto& p : config.dualExcludeProcesses) exProcs.PushBack(p);
    root.Set("DualExcludeProcesses", std::move(exProcs));

    root.Set("MinimizeToTrayOnClose", config.minimizeToTrayOnClose);
    root.Set("AutostartEnabled", config.autostartEnabled);
    root.Set("ElevatedAutostart", config.elevatedAutostart);
    root.Set("RememberWindowPlacement", config.rememberWindowPlacement);
    root.Set("PreferredRuleKernel", config.preferredRuleKernel);
    root.Set("AutoPruneDays", config.autoPruneDays);
    root.Set("WatchPresetsSeeded", config.watchPresetsSeeded);

    if (config.windowPlacement.valid) {
        JsonValue wp = JsonValue::MakeObject();
        wp.Set("Valid", true);
        wp.Set("X", config.windowPlacement.x);
        wp.Set("Y", config.windowPlacement.y);
        wp.Set("Width", config.windowPlacement.width);
        wp.Set("Height", config.windowPlacement.height);
        wp.Set("Maximized", config.windowPlacement.maximized);
        root.Set("WindowPlacement", std::move(wp));
    }

    if (!config.columnWidths.empty()) {
        JsonValue cw = JsonValue::MakeObject();
        for (const auto& [k, vec] : config.columnWidths) {
            JsonValue arr = JsonValue::MakeArray();
            for (int w : vec) arr.PushBack(w);
            cw.Set(k, std::move(arr));
        }
        root.Set("ColumnWidths", std::move(cw));
    }

    JsonValue rules = JsonValue::MakeArray();
    for (const auto& r : config.watchRules) {
        JsonValue item = JsonValue::MakeObject();
        item.Set("Id", r.id.empty() ? GenerateShortId() : r.id);
        item.Set("Name", r.name);
        item.Set("IpOrCidr", r.ipOrCidr);
        item.Set("PortSpec", r.portSpec);
        item.Set("Protocol", r.protocol);
        item.Set("ProcessFilter", r.processFilter);
        item.Set("HostFilter", r.hostFilter);
        item.Set("ExcludeProcessFilter", r.excludeProcessFilter);
        item.Set("ExcludeHostFilter", r.excludeHostFilter);
        item.Set("OutboundFilter", r.outboundFilter);
        item.Set("DailyQuotaBytes", r.dailyQuotaBytes);
        item.Set("RateAlertBps", r.rateAlertBps);
        item.Set("Enabled", r.enabled);
        rules.PushBack(std::move(item));
    }
    root.Set("WatchRules", std::move(rules));

    {
        ProcessProxyConfig ppc = config.processProxy;
        ppc.EnsureValidGroups();
        JsonValue pp = JsonValue::MakeObject();
        pp.Set("Enabled", ppc.enabled);
        pp.Set("AutoDetectGateway", ppc.autoDetectGateway);
        pp.Set("SocksHost", ppc.socksHost.empty() ? std::string("127.0.0.1") : ppc.socksHost);
        pp.Set("SocksPort", std::clamp(ppc.socksPort, 1, 65535));
        if (!ppc.socksUser.empty()) pp.Set("SocksUser", ppc.socksUser);
        if (includeEncryptedSecret) {
            if (!ppc.socksPass.empty()) {
                std::string enc = ProtectSecretDpapi(ppc.socksPass);
                if (!enc.empty()) pp.Set("SocksPassEnc", enc);
                else if (!ppc.socksPassEncPreserved.empty()) pp.Set("SocksPassEnc", ppc.socksPassEncPreserved);
                else Logger::Error("ConfigStore", "DPAPI encryption failed for SocksPass; refusing plaintext write.");
            } else if (!ppc.socksPassEncPreserved.empty()) {
                pp.Set("SocksPassEnc", ppc.socksPassEncPreserved);
            }
        }
        pp.Set("BypassLan", ppc.bypassLan);
        pp.Set("FailPolicy", static_cast<int>(ppc.failPolicy));
        pp.Set("EnableLocalSniff", ppc.enableLocalSniff);
        {
            std::string dns = TrimAscii(ppc.dnsUpstream);
            pp.Set("DnsUpstream", dns.empty() ? std::string("1.1.1.1") : dns);
        }
        {
            JsonValue cidrArr = JsonValue::MakeArray();
            std::unordered_set<std::string> seenCidrs;
            for (const auto& rawCidr : ppc.customBypassCidrs) {
                std::string cidr = TrimAscii(rawCidr);
                if (cidr.empty()) continue;
                if (seenCidrs.insert(ToLowerAscii(cidr)).second) {
                    cidrArr.PushBack(std::move(cidr));
                }
            }
            pp.Set("CustomBypassCidrs", std::move(cidrArr));
        }
        JsonValue ppGroups = JsonValue::MakeArray();
        for (const auto& g : ppc.groups) {
            JsonValue gObj = JsonValue::MakeObject();
            gObj.Set("Id", g.id);
            gObj.Set("Name", g.name);
            gObj.Set("Enabled", g.enabled);
            if (g.socksPort >= 1 && g.socksPort <= 65535) {
                gObj.Set("SocksPort", g.socksPort);
            }
            gObj.Set("Note", g.note);
            ppGroups.PushBack(std::move(gObj));
        }
        pp.Set("Groups", std::move(ppGroups));
        JsonValue ppRules = JsonValue::MakeArray();
        for (const auto& r : ppc.rules) {
            if (TrimAscii(r.target).empty()) continue;
            JsonValue item = JsonValue::MakeObject();
            item.Set("Id", r.id.empty() ? GenerateShortId() : r.id);
            item.Set("GroupId", r.groupId);
            item.Set("Target", r.target);
            item.Set("MatchMode", static_cast<int>(r.matchMode));
            item.Set("Action", static_cast<int>(r.action));
            item.Set("ProxyTcp", r.proxyTcp);
            item.Set("ProxyUdp", r.proxyUdp);
            item.Set("ProxyDns", r.proxyDns);
            item.Set("IncludeChildren", r.includeChildren);
            item.Set("Enabled", r.enabled);
            item.Set("Note", r.note);
            ppRules.PushBack(std::move(item));
        }
        pp.Set("Rules", std::move(ppRules));
        root.Set("ProcessProxy", std::move(pp));
    }

    return root.Dump(2);
}

AppConfig ConfigStore::Load() const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    std::error_code ec;
    if (fs::exists(configPath_, ec)) {
        std::ifstream ifs(configPath_, std::ios::binary);
        if (!ifs) {
            Logger::Warn("ConfigStore", "Existing config.json could not be opened; using defaults without overwriting file.");
            return AppConfig::CreateDefaults(Localization::DetectSystemDefaultLanguage());
        }
        std::ostringstream ss;
        ss << ifs.rdbuf();
        ifs.close();
        AppConfig cfg;
        bool modified = false;
        if (ParseConfigJson(ss.str(), cfg, modified)) {
            if (modified) SaveLocked(cfg);
            return cfg;
        }
        SYSTEMTIME st{};
        GetLocalTime(&st);
        wchar_t suf[48];
        std::swprintf(suf, 48, L".corrupt.%04u%02u%02u_%02u%02u%02u",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
        ec.clear();
        fs::rename(configPath_, configPath_ + suf, ec);
        if (ec) {
            Logger::Error("ConfigStore", "Failed to back up corrupt config.json (" + ec.message() + "); using defaults without overwriting file.");
            return AppConfig::CreateDefaults(Localization::DetectSystemDefaultLanguage());
        }
        Logger::Warn("ConfigStore", "Corrupt config.json backed up before regenerating defaults.");
    }

    AppConfig defaults = AppConfig::CreateDefaults(Localization::DetectSystemDefaultLanguage());
    SaveLocked(defaults);
    return defaults;
}

void ConfigStore::Save(const AppConfig& config) const {
    std::lock_guard<std::mutex> lock(ioMutex_);
    SaveLocked(config);
}

void ConfigStore::SaveLocked(const AppConfig& config) const {
    std::error_code ec;
    fs::create_directories(dataDir_, ec);
    std::string payload = SerializeConfigJson(config, true);

    std::wstring tmpPath = configPath_ + L".tmp." + std::to_wstring(GetCurrentProcessId())
        + L"." + std::to_wstring(GetCurrentThreadId());
    bool writeOk = false;
    {
        std::ofstream ofs(tmpPath, std::ios::binary | std::ios::trunc);
        if (ofs) {
            ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
            ofs.flush();
            writeOk = ofs.good();
        }
    }
    if (!writeOk) {
        fs::remove(tmpPath, ec);
        Logger::Error("ConfigStore", "Failed writing temporary config file; preserving existing config.json.");
        return;
    }
    if (!MoveFileExW(tmpPath.c_str(), configPath_.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        fs::remove(tmpPath, ec);
        Logger::Error("ConfigStore", "MoveFileExW failed while saving config.json.");
    }
}

bool ConfigStore::ExportConfigToFile(const AppConfig& config, const std::wstring& filePath, bool includeSecret) const {
    std::string payload = SerializeConfigJson(config, includeSecret);
    std::ofstream ofs(filePath, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    ofs.flush();
    return ofs.good();
}

bool ConfigStore::ImportConfigFromFile(const std::wstring& filePath, AppConfig& outConfig) const {
    std::ifstream ifs(filePath, std::ios::binary);
    if (!ifs) return false;
    std::ostringstream ss;
    ss << ifs.rdbuf();
    bool dummyMod = false;
    return ParseConfigJson(ss.str(), outConfig, dummyMod);
}

bool ConfigStore::ExportProcessProxyGroupsJson(
    const ProcessProxyConfig& config,
    const std::vector<std::string>& groupIds,
    const std::string& defaultGroupName,
    std::string& outJson) {
    if (groupIds.empty()) return false;

    JsonValue root = JsonValue::MakeObject();
    root.Set("Format", "TrafficLensProcessProxyPolicy");
    root.Set("Version", 1);

    JsonValue groupsArr = JsonValue::MakeArray();
    for (const auto& gid : groupIds) {
        for (const auto& g : config.groups) {
            if (g.id != gid) continue;
            JsonValue gObj = JsonValue::MakeObject();
            std::string exportName = g.name.empty() ? defaultGroupName : g.name;
            gObj.Set("Name", exportName);
            gObj.Set("Enabled", g.enabled);
            if (g.socksPort >= 1 && g.socksPort <= 65535) {
                gObj.Set("SocksPort", g.socksPort);
            }
            gObj.Set("Note", g.note);

            JsonValue rulesArr = JsonValue::MakeArray();
            for (const auto& r : config.rules) {
                if (r.groupId != g.id || TrimAscii(r.target).empty()) continue;
                JsonValue rObj = JsonValue::MakeObject();
                rObj.Set("Target", r.target);
                rObj.Set("MatchMode", static_cast<int>(r.matchMode));
                rObj.Set("Action", static_cast<int>(r.action));
                rObj.Set("ProxyTcp", r.proxyTcp);
                rObj.Set("ProxyUdp", r.proxyUdp);
                rObj.Set("ProxyDns", r.proxyDns);
                rObj.Set("IncludeChildren", r.includeChildren);
                rObj.Set("Enabled", r.enabled);
                rObj.Set("Note", r.note);
                rulesArr.PushBack(std::move(rObj));
            }
            gObj.Set("Rules", std::move(rulesArr));
            groupsArr.PushBack(std::move(gObj));
            break;
        }
    }
    root.Set("Groups", std::move(groupsArr));
    outJson = root.Dump(2);
    return true;
}

bool ConfigStore::ImportProcessProxyGroupsJson(
    const std::string& jsonText,
    const std::string& defaultGroupName,
    int activeSocksPort,
    ProcessProxyConfig& inOutConfig,
    ProcessProxyImportResult& outResult) {
    outResult = {};
    JsonValue root;
    if (!JsonValue::Parse(jsonText, root) || !root.IsObject()) {
        return false;
    }

    struct ImportedGroup {
        std::string name;
        bool enabled = true;
        int socksPort = 0;
        std::string note;
        std::vector<ProcessProxyRule> rules;
    };
    std::vector<ImportedGroup> parsedGroups;

    auto parseRuleObj = [](const JsonValue& item, ProcessProxyRule& outR) -> bool {
        if (!item.IsObject()) return false;
        outR = ProcessProxyRule{};
        outR.id = GenerateShortId();
        if (auto* f = item.Find("Target", true)) outR.target = TrimAscii(f->AsString());
        if (outR.target.empty()) return false;
        if (auto* f = item.Find("MatchMode", true)) {
            int m = static_cast<int>(f->AsInt64(0));
            if (m >= 0 && m <= 2) outR.matchMode = static_cast<ProcessProxyMatchMode>(m);
        }
        if (auto* f = item.Find("Action", true)) {
            if (f->IsString()) {
                outR.action = EqualsIgnoreCase(TrimAscii(f->AsString()), "Direct")
                    ? ProcessProxyRuleAction::Direct
                    : ProcessProxyRuleAction::Proxy;
            } else {
                outR.action = (f->AsInt64(0) == 1)
                    ? ProcessProxyRuleAction::Direct
                    : ProcessProxyRuleAction::Proxy;
            }
        }
        if (auto* f = item.Find("ProxyTcp", true)) outR.proxyTcp = f->AsBool(true);
        if (auto* f = item.Find("ProxyUdp", true)) outR.proxyUdp = f->AsBool(true);
        if (auto* f = item.Find("ProxyDns", true)) outR.proxyDns = f->AsBool(true);
        if (auto* f = item.Find("IncludeChildren", true)) outR.includeChildren = f->AsBool(true);
        if (auto* f = item.Find("Enabled", true)) outR.enabled = f->AsBool(true);
        if (auto* f = item.Find("Note", true)) outR.note = f->AsString();
        return true;
    };

    if (auto* gArr = root.Find("Groups", true); gArr && gArr->IsArray()) {
        for (const auto& gItem : gArr->AsArray()) {
            if (!gItem.IsObject()) continue;
            ImportedGroup ig;
            if (auto* f = gItem.Find("Name", true)) ig.name = TrimAscii(f->AsString());
            if (ig.name.empty()) continue;
            if (auto* f = gItem.Find("Enabled", true)) ig.enabled = f->AsBool(true);
            if (auto* f = gItem.Find("SocksPort", true)) {
                int sp = static_cast<int>(f->AsInt64(0));
                ig.socksPort = (sp >= 1 && sp <= 65535) ? sp : 0;
            }
            if (auto* f = gItem.Find("Note", true)) ig.note = TrimAscii(f->AsString());
            if (auto* rArr = gItem.Find("Rules", true); rArr && rArr->IsArray()) {
                for (const auto& rItem : rArr->AsArray()) {
                    ProcessProxyRule r;
                    if (parseRuleObj(rItem, r)) ig.rules.push_back(std::move(r));
                }
            }
            parsedGroups.push_back(std::move(ig));
        }
    } else if (auto* pp = root.Find("ProcessProxy", true); pp && pp->IsObject()) {
        std::unordered_map<std::string, size_t> idToIdx;
        if (auto* gArr2 = pp->Find("Groups", true); gArr2 && gArr2->IsArray()) {
            for (const auto& gItem : gArr2->AsArray()) {
                if (!gItem.IsObject()) continue;
                ImportedGroup ig;
                std::string oldId;
                if (auto* f = gItem.Find("Id", true)) oldId = TrimAscii(f->AsString());
                if (auto* f = gItem.Find("Name", true)) ig.name = TrimAscii(f->AsString());
                if (ig.name.empty()) ig.name = defaultGroupName;
                if (auto* f = gItem.Find("Enabled", true)) ig.enabled = f->AsBool(true);
                if (auto* f = gItem.Find("SocksPort", true)) {
                    int sp = static_cast<int>(f->AsInt64(0));
                    ig.socksPort = (sp >= 1 && sp <= 65535) ? sp : 0;
                }
                if (auto* f = gItem.Find("Note", true)) ig.note = TrimAscii(f->AsString());
                idToIdx[oldId] = parsedGroups.size();
                parsedGroups.push_back(std::move(ig));
            }
        }
        if (parsedGroups.empty()) {
            ImportedGroup ig;
            ig.name = defaultGroupName;
            parsedGroups.push_back(std::move(ig));
        }
        if (auto* rArr2 = pp->Find("Rules", true); rArr2 && rArr2->IsArray()) {
            for (const auto& rItem : rArr2->AsArray()) {
                ProcessProxyRule r;
                if (!parseRuleObj(rItem, r)) continue;
                std::string oldGid;
                if (auto* f = rItem.Find("GroupId", true)) oldGid = TrimAscii(f->AsString());
                auto it = idToIdx.find(oldGid);
                size_t gi = (it != idToIdx.end()) ? it->second : 0;
                parsedGroups[gi].rules.push_back(std::move(r));
            }
        }
    }

    if (parsedGroups.empty()) {
        return false;
    }

    inOutConfig.EnsureValidGroups();

    std::unordered_set<int> usedPorts;
    if (activeSocksPort >= 1 && activeSocksPort <= 65535) usedPorts.insert(activeSocksPort);
    if (inOutConfig.socksPort >= 1 && inOutConfig.socksPort <= 65535) usedPorts.insert(inOutConfig.socksPort);
    for (const auto& existing : inOutConfig.groups) {
        if (existing.socksPort >= 1 && existing.socksPort <= 65535) usedPorts.insert(existing.socksPort);
    }

    for (auto& ig : parsedGroups) {
        std::string targetGid;
        for (const auto& existing : inOutConfig.groups) {
            std::string existDisp = existing.name.empty() ? defaultGroupName : existing.name;
            if (EqualsIgnoreCase(existDisp, ig.name)) {
                targetGid = existing.id;
                break;
            }
        }
        if (targetGid.empty()) {
            ProcessProxyGroup ng;
            ng.id = GenerateShortId();
            ng.name = ig.name;
            ng.enabled = ig.enabled;
            if (ig.socksPort >= 1 && ig.socksPort <= 65535 && usedPorts.insert(ig.socksPort).second) {
                ng.socksPort = ig.socksPort;
            } else {
                ng.socksPort = 0;
            }
            ng.note = ig.note;
            targetGid = ng.id;
            inOutConfig.groups.push_back(std::move(ng));
        }
        ++outResult.groupCount;
        outResult.lastGroupId = targetGid;

        for (auto& r : ig.rules) {
            bool dup = false;
            for (const auto& er : inOutConfig.rules) {
                if (er.groupId == targetGid && er.matchMode == r.matchMode && er.action == r.action && EqualsIgnoreCase(er.target, r.target)) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                r.groupId = targetGid;
                inOutConfig.rules.push_back(std::move(r));
                ++outResult.ruleCount;
            }
        }
    }

    inOutConfig.EnsureValidGroups();
    return true;
}

} // namespace tl
