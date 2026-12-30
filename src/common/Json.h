#pragma once

#include "Types.h"
#include <cerrno>
#include <climits>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace tl {

// 轻量零依赖 RFC 8259 JSON 值模型、解析器与格式化序列化器
class JsonValue {
public:
    enum class Kind { Null, Bool, Int, Double, String, Array, Object };

    JsonValue() = default;
    JsonValue(std::nullptr_t) : kind_(Kind::Null) {}
    JsonValue(bool b) : kind_(Kind::Bool), boolVal_(b) {}
    JsonValue(int v) : kind_(Kind::Int), intVal_(v) {}
    JsonValue(int64_t v) : kind_(Kind::Int), intVal_(v) {}
    JsonValue(double v) : kind_(Kind::Double), doubleVal_(v) {}
    JsonValue(std::string s) : kind_(Kind::String), strVal_(std::move(s)) {}
    JsonValue(const char* s) : kind_(Kind::String), strVal_(s ? s : "") {}

    static JsonValue MakeArray() {
        JsonValue v;
        v.kind_ = Kind::Array;
        return v;
    }
    static JsonValue MakeObject() {
        JsonValue v;
        v.kind_ = Kind::Object;
        return v;
    }

    Kind GetKind() const { return kind_; }
    bool IsNull() const { return kind_ == Kind::Null; }
    bool IsBool() const { return kind_ == Kind::Bool; }
    bool IsNumber() const { return kind_ == Kind::Int || kind_ == Kind::Double; }
    bool IsString() const { return kind_ == Kind::String; }
    bool IsArray() const { return kind_ == Kind::Array; }
    bool IsObject() const { return kind_ == Kind::Object; }

    bool AsBool(bool def = false) const { return kind_ == Kind::Bool ? boolVal_ : def; }
    int64_t AsInt64(int64_t def = 0) const {
        if (kind_ == Kind::Int) return intVal_;
        if (kind_ == Kind::Double) {
            if (!std::isfinite(doubleVal_)) return def;
            if (doubleVal_ < -9223372036854775808.0 || doubleVal_ >= 9223372036854775808.0) return def;
            return static_cast<int64_t>(doubleVal_);
        }
        if (kind_ == Kind::String && !strVal_.empty()) {
            errno = 0;
            char* end = nullptr;
            long long v = std::strtoll(strVal_.c_str(), &end, 10);
            if (errno == 0 && end && *end == '\0') return v;
        }
        return def;
    }
    double AsDouble(double def = 0.0) const {
        if (kind_ == Kind::Double) return doubleVal_;
        if (kind_ == Kind::Int) return static_cast<double>(intVal_);
        return def;
    }
    std::string AsString(std::string_view def = {}) const {
        if (kind_ == Kind::String) return strVal_;
        if (kind_ == Kind::Int) return std::to_string(intVal_);
        if (kind_ == Kind::Double) {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%.15g", doubleVal_);
            return buf;
        }
        return std::string(def);
    }

    const std::vector<JsonValue>& AsArray() const { return arrVal_; }
    std::vector<JsonValue>& AsArray() { return arrVal_; }
    void PushBack(JsonValue v) { arrVal_.push_back(std::move(v)); }

    const std::vector<std::pair<std::string, JsonValue>>& AsObject() const { return objVal_; }
    void Set(std::string key, JsonValue val) {
        for (auto& kv : objVal_) {
            if (kv.first == key) {
                kv.second = std::move(val);
                return;
            }
        }
        objVal_.emplace_back(std::move(key), std::move(val));
    }

    const JsonValue* Find(std::string_view key, bool caseInsensitive = false) const {
        if (kind_ != Kind::Object) return nullptr;
        for (const auto& kv : objVal_) {
            if (!caseInsensitive) {
                if (kv.first == key) return &kv.second;
            } else {
                if (EqualsIgnoreCase(kv.first, key)) return &kv.second;
            }
        }
        return nullptr;
    }

    static void AppendEscapedString(std::string& out, std::string_view s) {
        EscapeString(out, s);
    }

    std::string Dump(int indent = 2) const {
        std::string out;
        if (kind_ == Kind::String) out.reserve(strVal_.size() + 4);
        else if (kind_ == Kind::Array || kind_ == Kind::Object) out.reserve(512);
        else out.reserve(32);
        DumpImpl(out, indent, 0);
        return out;
    }

    static bool Parse(std::string_view text, JsonValue& out) {
        Parser p(text);
        p.SkipWs();
        if (!p.ParseValue(out)) return false;
        p.SkipWs();
        return p.pos_ == p.src_.size();
    }

private:
    Kind kind_ = Kind::Null;
    bool boolVal_ = false;
    int64_t intVal_ = 0;
    double doubleVal_ = 0.0;
    std::string strVal_;
    std::vector<JsonValue> arrVal_;
    std::vector<std::pair<std::string, JsonValue>> objVal_;

    static void EscapeString(std::string& out, std::string_view s) {
        out.push_back('"');
        for (unsigned char c : s) {
            switch (c) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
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
        out.push_back('"');
    }

    void DumpImpl(std::string& out, int indent, int depth) const {
        switch (kind_) {
            case Kind::Null: out += "null"; break;
            case Kind::Bool: out += (boolVal_ ? "true" : "false"); break;
            case Kind::Int: out += std::to_string(intVal_); break;
            case Kind::Double: {
                char buf[64];
                if (std::isfinite(doubleVal_)) {
                    std::snprintf(buf, sizeof(buf), "%.15g", doubleVal_);
                    out += buf;
                } else {
                    out += "0";
                }
                break;
            }
            case Kind::String: EscapeString(out, strVal_); break;
            case Kind::Array: {
                if (arrVal_.empty()) {
                    out += "[]";
                    break;
                }
                out.push_back('[');
                for (size_t i = 0; i < arrVal_.size(); ++i) {
                    if (i > 0) out.push_back(',');
                    if (indent > 0) {
                        out.push_back('\n');
                        out.append(static_cast<size_t>((depth + 1) * indent), ' ');
                    }
                    arrVal_[i].DumpImpl(out, indent, depth + 1);
                }
                if (indent > 0) {
                    out.push_back('\n');
                    out.append(static_cast<size_t>(depth * indent), ' ');
                }
                out.push_back(']');
                break;
            }
            case Kind::Object: {
                if (objVal_.empty()) {
                    out += "{}";
                    break;
                }
                out.push_back('{');
                for (size_t i = 0; i < objVal_.size(); ++i) {
                    if (i > 0) out.push_back(',');
                    if (indent > 0) {
                        out.push_back('\n');
                        out.append(static_cast<size_t>((depth + 1) * indent), ' ');
                    }
                    EscapeString(out, objVal_[i].first);
                    out += (indent > 0 ? ": " : ":");
                    objVal_[i].second.DumpImpl(out, indent, depth + 1);
                }
                if (indent > 0) {
                    out.push_back('\n');
                    out.append(static_cast<size_t>(depth * indent), ' ');
                }
                out.push_back('}');
                break;
            }
        }
    }

    struct Parser {
        std::string_view src_;
        size_t pos_ = 0;
        explicit Parser(std::string_view s) : src_(s) {
            if (src_.size() >= 3 &&
                static_cast<unsigned char>(src_[0]) == 0xEF &&
                static_cast<unsigned char>(src_[1]) == 0xBB &&
                static_cast<unsigned char>(src_[2]) == 0xBF) {
                pos_ = 3;
            }
        }

        void SkipWs() {
            while (pos_ < src_.size()) {
                char c = src_[pos_];
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') ++pos_;
                else break;
            }
        }

        bool ParseValue(JsonValue& out, int depth = 0) {
            if (depth > 64) return false;
            SkipWs();
            if (pos_ >= src_.size()) return false;
            char c = src_[pos_];
            if (c == '{') return ParseObject(out, depth + 1);
            if (c == '[') return ParseArray(out, depth + 1);
            if (c == '"') {
                std::string s;
                if (!ParseString(s)) return false;
                out = JsonValue(std::move(s));
                return true;
            }
            if (c == 't' && src_.substr(pos_, 4) == "true") {
                pos_ += 4;
                out = JsonValue(true);
                return true;
            }
            if (c == 'f' && src_.substr(pos_, 5) == "false") {
                pos_ += 5;
                out = JsonValue(false);
                return true;
            }
            if (c == 'n' && src_.substr(pos_, 4) == "null") {
                pos_ += 4;
                out = JsonValue(nullptr);
                return true;
            }
            if (c == '-' || (c >= '0' && c <= '9')) {
                return ParseNumber(out);
            }
            return false;
        }

        static void AppendUtf8CodePoint(std::string& out, uint32_t cp) {
            if (cp <= 0x7F) {
                out.push_back(static_cast<char>(cp));
            } else if (cp <= 0x7FF) {
                out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else if (cp <= 0xFFFF) {
                out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else if (cp <= 0x10FFFF) {
                out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            }
        }

        bool ParseHex4(uint32_t& val) {
            if (pos_ + 4 > src_.size()) return false;
            val = 0;
            for (int i = 0; i < 4; ++i) {
                char c = src_[pos_++];
                val <<= 4;
                if (c >= '0' && c <= '9') val |= static_cast<uint32_t>(c - '0');
                else if (c >= 'a' && c <= 'f') val |= static_cast<uint32_t>(c - 'a' + 10);
                else if (c >= 'A' && c <= 'F') val |= static_cast<uint32_t>(c - 'A' + 10);
                else return false;
            }
            return true;
        }

        bool ParseString(std::string& out) {
            if (pos_ >= src_.size() || src_[pos_] != '"') return false;
            ++pos_;
            out.clear();
            while (pos_ < src_.size()) {
                char c = src_[pos_++];
                if (c == '"') return true;
                if (c == '\\') {
                    if (pos_ >= src_.size()) return false;
                    char esc = src_[pos_++];
                    switch (esc) {
                        case '"': out.push_back('"'); break;
                        case '\\': out.push_back('\\'); break;
                        case '/': out.push_back('/'); break;
                        case 'b': out.push_back('\b'); break;
                        case 'f': out.push_back('\f'); break;
                        case 'n': out.push_back('\n'); break;
                        case 'r': out.push_back('\r'); break;
                        case 't': out.push_back('\t'); break;
                        case 'u': {
                            uint32_t cp = 0;
                            if (!ParseHex4(cp)) return false;
                            if (cp >= 0xD800 && cp <= 0xDBFF) {
                                size_t savedPos = pos_;
                                bool paired = false;
                                if (pos_ + 6 <= src_.size() && src_[pos_] == '\\' && src_[pos_ + 1] == 'u') {
                                    pos_ += 2;
                                    uint32_t lo = 0;
                                    if (ParseHex4(lo) && lo >= 0xDC00 && lo <= 0xDFFF) {
                                        cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                                        paired = true;
                                    }
                                }
                                if (!paired) {
                                    pos_ = savedPos;
                                    cp = 0xFFFD;
                                }
                            } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                                cp = 0xFFFD;
                            }
                            AppendUtf8CodePoint(out, cp);
                            break;
                        }
                        default: return false;
                    }
                } else if (static_cast<unsigned char>(c) < 0x20) {
                    return false;
                } else {
                    out.push_back(c);
                }
            }
            return false;
        }

        bool ParseNumber(JsonValue& out) {
            size_t start = pos_;
            if (src_[pos_] == '-') ++pos_;
            if (pos_ >= src_.size()) return false;
            if (src_[pos_] == '0') {
                ++pos_;
            } else if (src_[pos_] >= '1' && src_[pos_] <= '9') {
                while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
            } else {
                return false;
            }
            bool isFloat = false;
            if (pos_ < src_.size() && src_[pos_] == '.') {
                isFloat = true;
                ++pos_;
                if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') return false;
                while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
            }
            if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
                isFloat = true;
                ++pos_;
                if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) ++pos_;
                if (pos_ >= src_.size() || src_[pos_] < '0' || src_[pos_] > '9') return false;
                while (pos_ < src_.size() && src_[pos_] >= '0' && src_[pos_] <= '9') ++pos_;
            }
            std::string numStr(src_.substr(start, pos_ - start));
            if (!isFloat) {
                errno = 0;
                char* end = nullptr;
                long long v = std::strtoll(numStr.c_str(), &end, 10);
                if (errno == 0 && end && *end == '\0') {
                    out = JsonValue(static_cast<int64_t>(v));
                    return true;
                }
            }
            errno = 0;
            char* end = nullptr;
            double d = std::strtod(numStr.c_str(), &end);
            if (errno == ERANGE || !end || *end != '\0' || !std::isfinite(d)) return false;
            out = JsonValue(d);
            return true;
        }

        bool ParseArray(JsonValue& out, int depth) {
            ++pos_; // '['
            out = JsonValue::MakeArray();
            SkipWs();
            if (pos_ < src_.size() && src_[pos_] == ']') {
                ++pos_;
                return true;
            }
            while (pos_ < src_.size()) {
                JsonValue elem;
                if (!ParseValue(elem, depth)) return false;
                out.PushBack(std::move(elem));
                SkipWs();
                if (pos_ >= src_.size()) return false;
                if (src_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (src_[pos_] == ']') {
                    ++pos_;
                    return true;
                }
                return false;
            }
            return false;
        }

        bool ParseObject(JsonValue& out, int depth) {
            ++pos_; // '{'
            out = JsonValue::MakeObject();
            SkipWs();
            if (pos_ < src_.size() && src_[pos_] == '}') {
                ++pos_;
                return true;
            }
            std::unordered_map<std::string, size_t> keyIndex;
            while (pos_ < src_.size()) {
                SkipWs();
                std::string key;
                if (!ParseString(key)) return false;
                SkipWs();
                if (pos_ >= src_.size() || src_[pos_] != ':') return false;
                ++pos_;
                JsonValue val;
                if (!ParseValue(val, depth)) return false;
                auto it = keyIndex.find(key);
                if (it != keyIndex.end()) {
                    out.objVal_[it->second].second = std::move(val);
                } else {
                    size_t idx = out.objVal_.size();
                    keyIndex.emplace(key, idx);
                    out.objVal_.emplace_back(std::move(key), std::move(val));
                }
                SkipWs();
                if (pos_ >= src_.size()) return false;
                if (src_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (src_[pos_] == '}') {
                    ++pos_;
                    return true;
                }
                return false;
            }
            return false;
        }
    };
};

} // namespace tl
