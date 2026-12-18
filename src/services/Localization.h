#pragma once

#include <string>
#include <string_view>

namespace tl {

class Localization {
public:
    static std::string DetectSystemDefaultLanguage();
    static void SetLanguage(const std::string& langCode);
    static const std::string& CurrentLanguage();

    static std::string T(std::string_view key);
    static std::wstring TW(std::string_view key);

    static std::string F1(std::string_view key, std::string_view a0);
    static std::string F2(std::string_view key, std::string_view a0, std::string_view a1);
    static std::wstring F1W(std::string_view key, std::wstring_view a0);
    static std::wstring F2W(std::string_view key, std::wstring_view a0, std::wstring_view a1);
};

} // namespace tl
