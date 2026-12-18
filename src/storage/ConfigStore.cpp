#include "ConfigStore.h"
#include "../common/Json.h"
#include "../services/Localization.h"
#include <windows.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <filesystem>
#include <fstream>
#include <sstream>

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
    std::string plain(reinterpret_cast<const char*>(outBlob.pbData), outBlob.cbData);
    LocalFree(outBlob.pbData);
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

    // 优先解密 DPAPI 保护的凭据，自动无缝迁移旧版明文 ManualSecret
    if (auto* v = root.Find("ManualSecretEnc", true); v && !v->AsString().empty()) {
        cfg.manualSecret = UnprotectSecretDpapi(v->AsString());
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
    root.Set("ProbeMode", static_cast<int>(config.probeMode));
    root.Set("ProxyEndpointMode", static_cast<int>(config.proxyEndpointMode));
    root.Set("ManualHost", config.manualHost);
    root.Set("ManualPort", config.manualPort);
    root.Set("PreferredPipeName", config.preferredPipeName);
    if (includeEncryptedSecret && !config.manualSecret.empty()) {
        std::string enc = ProtectSecretDpapi(config.manualSecret);
        if (!enc.empty()) root.Set("ManualSecretEnc", enc);
        else root.Set("ManualSecret", config.manualSecret);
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
    return root.Dump(2);
}

AppConfig ConfigStore::Load() const {
    std::error_code ec;
    if (fs::exists(configPath_, ec)) {
        std::ifstream ifs(configPath_, std::ios::binary);
        if (ifs) {
            std::ostringstream ss;
            ss << ifs.rdbuf();
            AppConfig cfg;
            bool modified = false;
            if (ParseConfigJson(ss.str(), cfg, modified)) {
                if (modified) Save(cfg);
                return cfg;
            }
        }
    }

    AppConfig defaults = AppConfig::CreateDefaults(Localization::DetectSystemDefaultLanguage());
    Save(defaults);
    return defaults;
}

void ConfigStore::Save(const AppConfig& config) const {
    std::error_code ec;
    fs::create_directories(dataDir_, ec);
    std::string payload = SerializeConfigJson(config, true);

    std::wstring tmpPath = configPath_ + L".tmp";
    {
        std::ofstream ofs(tmpPath, std::ios::binary | std::ios::trunc);
        if (!ofs) return;
        ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    }
    MoveFileExW(tmpPath.c_str(), configPath_.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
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

} // namespace tl
