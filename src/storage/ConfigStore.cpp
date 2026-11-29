#include "ConfigStore.h"
#include "../common/Json.h"
#include "../services/Localization.h"
#include <shlobj.h>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace fs = std::filesystem;

namespace tl {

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

AppConfig ConfigStore::Load() const {
    // 若已存在配置文件（包含后续覆盖更新），严格沿用既有持久化语言与配置
    std::error_code ec;
    if (fs::exists(configPath_, ec)) {
        std::ifstream ifs(configPath_, std::ios::binary);
        if (ifs) {
            std::ostringstream ss;
            ss << ifs.rdbuf();
            JsonValue root;
            if (JsonValue::Parse(ss.str(), root) && root.IsObject()) {
                AppConfig cfg;
                if (auto* v = root.Find("Language", true)) {
                    cfg.language = v->AsString("zh-CN");
                    if (TrimAscii(cfg.language).empty()) cfg.language = "zh-CN";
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
                if (auto* v = root.Find("ManualSecret", true)) cfg.manualSecret = v->AsString("");
                if (auto* v = root.Find("PollIntervalSeconds", true)) cfg.pollIntervalSeconds = std::clamp(v->AsDouble(2.0), 1.0, 10.0);
                if (auto* v = root.Find("FlushIntervalSeconds", true)) cfg.flushIntervalSeconds = std::clamp(v->AsDouble(15.0), 5.0, 120.0);
                if (auto* v = root.Find("MinimizeToTrayOnClose", true)) cfg.minimizeToTrayOnClose = v->AsBool(true);
                if (auto* v = root.Find("AutostartEnabled", true)) cfg.autostartEnabled = v->AsBool(false);
                if (auto* v = root.Find("AutoPruneDays", true)) cfg.autoPruneDays = static_cast<int>(v->AsInt64(0));
                if (auto* v = root.Find("WatchPresetsSeeded", true)) cfg.watchPresetsSeeded = v->AsBool(false);

                bool modified = false;
                if (auto* rules = root.Find("WatchRules", true); rules && rules->IsArray()) {
                    for (const auto& item : rules->AsArray()) {
                        if (!item.IsObject()) continue;
                        WatchRule r;
                        if (auto* f = item.Find("Id", true)) r.id = f->AsString();
                        if (r.id.empty()) r.id = GenerateShortId();
                        if (r.id == "default-ms-cdn") {
                            modified = true;
                            continue;
                        }
                        if (auto* f = item.Find("Name", true)) r.name = f->AsString();
                        if (auto* f = item.Find("IpOrCidr", true)) r.ipOrCidr = f->AsString();
                        if (auto* f = item.Find("PortSpec", true)) r.portSpec = f->AsString();
                        if (auto* f = item.Find("Protocol", true)) r.protocol = f->AsString("ALL");
                        if (auto* f = item.Find("ProcessFilter", true)) r.processFilter = f->AsString();
                        if (auto* f = item.Find("HostFilter", true)) r.hostFilter = f->AsString();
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
                if (modified) Save(cfg);
                return cfg;
            }
        }
    }

    // 仅在首次启动（config.json 不存在）时依据系统显示语言初始化界面语言
    AppConfig defaults = AppConfig::CreateDefaults(Localization::DetectSystemDefaultLanguage());
    Save(defaults);
    return defaults;
}

void ConfigStore::Save(const AppConfig& config) const {
    std::error_code ec;
    fs::create_directories(dataDir_, ec);

    JsonValue root = JsonValue::MakeObject();
    root.Set("Language", config.language);
    root.Set("ProbeMode", static_cast<int>(config.probeMode));
    root.Set("ProxyEndpointMode", static_cast<int>(config.proxyEndpointMode));
    root.Set("ManualHost", config.manualHost);
    root.Set("ManualPort", config.manualPort);
    root.Set("ManualSecret", config.manualSecret);
    root.Set("PollIntervalSeconds", config.pollIntervalSeconds);
    root.Set("FlushIntervalSeconds", config.flushIntervalSeconds);
    root.Set("MinimizeToTrayOnClose", config.minimizeToTrayOnClose);
    root.Set("AutostartEnabled", config.autostartEnabled);
    root.Set("AutoPruneDays", config.autoPruneDays);
    root.Set("WatchPresetsSeeded", config.watchPresetsSeeded);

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
        item.Set("Enabled", r.enabled);
        rules.PushBack(std::move(item));
    }
    root.Set("WatchRules", std::move(rules));

    std::wstring tmpPath = configPath_ + L".tmp";
    {
        std::ofstream ofs(tmpPath, std::ios::binary | std::ios::trunc);
        if (!ofs) return;
        std::string payload = root.Dump(2);
        ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    }
    MoveFileExW(tmpPath.c_str(), configPath_.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
}

} // namespace tl
