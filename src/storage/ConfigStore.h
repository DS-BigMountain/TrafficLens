#pragma once

#include "../common/Types.h"
#include <mutex>
#include <string>

namespace tl {

class ConfigStore {
public:
    explicit ConfigStore(const std::wstring& dataDirectoryOverride = {});

    const std::wstring& DataDirectory() const { return dataDir_; }
    const std::wstring& ConfigPath() const { return configPath_; }
    const std::wstring& DatabasePath() const { return dbPath_; }

    AppConfig Load() const;
    void Save(const AppConfig& config) const;

    bool ExportConfigToFile(const AppConfig& config, const std::wstring& filePath, bool includeSecret = false) const;
    bool ImportConfigFromFile(const std::wstring& filePath, AppConfig& outConfig) const;

    struct ProcessProxyImportResult {
        size_t groupCount = 0;
        size_t ruleCount = 0;
        std::string lastGroupId;
    };

    static bool ExportProcessProxyGroupsJson(
        const ProcessProxyConfig& config,
        const std::vector<std::string>& groupIds,
        const std::string& defaultGroupName,
        std::string& outJson);

    static bool ImportProcessProxyGroupsJson(
        const std::string& jsonText,
        const std::string& defaultGroupName,
        int activeSocksPort,
        ProcessProxyConfig& inOutConfig,
        ProcessProxyImportResult& outResult);

private:
    std::wstring dataDir_;
    std::wstring configPath_;
    std::wstring dbPath_;
    mutable std::mutex ioMutex_;

    void SaveLocked(const AppConfig& config) const;
    static bool ParseConfigJson(const std::string& text, AppConfig& outCfg, bool& outModified);
    static std::string SerializeConfigJson(const AppConfig& config, bool includeEncryptedSecret);
    static std::string ProtectSecretDpapi(const std::string& plain);
    static std::string UnprotectSecretDpapi(const std::string& base64Blob);
};

} // namespace tl
