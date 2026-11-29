#pragma once

#include "../common/Types.h"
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

private:
    std::wstring dataDir_;
    std::wstring configPath_;
    std::wstring dbPath_;
};

} // namespace tl
