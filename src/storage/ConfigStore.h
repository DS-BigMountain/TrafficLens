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
