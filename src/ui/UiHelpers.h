#pragma once

#include "../common/StringUtil.h"
#include "../common/TimeUtil.h"
#include "DirectRender.h"
#include <shobjidl.h>
#include <cstdio>
#include <string>
#include <vector>

namespace tl {

inline bool PtIn(const RECT& r, POINT p) {
    return PtInRect(&r, p) != FALSE;
}

inline std::wstring FormatEventTimeShortW(int64_t epochSec, bool hourlyOnly = false) {
    if (epochSec <= 0) return L"-";
    SYSTEMTIME st = UtcEpochToLocalSystemTime(epochSec);
    wchar_t buf[32];
    if (hourlyOnly) {
        std::swprintf(buf, 32, L"%02u-%02u %02u:00", st.wMonth, st.wDay, st.wHour);
    } else {
        std::swprintf(buf, 32, L"%02u-%02u %02u:%02u:%02u", st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    }
    return buf;
}

inline std::vector<std::wstring> WrapTextToLinesW(
    HDC hdc,
    const std::wstring& text,
    int maxWidth,
    int maxLines,
    bool* outTruncated = nullptr) {
    if (outTruncated) *outTruncated = false;
    std::vector<std::wstring> out;
    if (text.empty() || maxLines <= 0) return out;
    if (!hdc || maxWidth <= 8) {
        out.push_back(text);
        return out;
    }

    if (text.find_first_of(L"\r\n") == std::wstring::npos) {
        SIZE fullSz{};
        if (DWriteGetTextExtent(hdc, text.c_str(), static_cast<int>(text.size()), &fullSz) && fullSz.cx <= maxWidth) {
            out.push_back(text);
            return out;
        }
    }

    const size_t n = text.size();
    size_t pos = 0;
    auto isBreakAfter = [](wchar_t ch) {
        return ch == L' ' || ch == L'\t' || ch == L'\\' || ch == L'/' ||
               ch == L'·' || ch == L'-' || ch == L':' || ch == L',' || ch == L';';
    };

    while (pos < n && static_cast<int>(out.size()) < maxLines) {
        if (!out.empty()) {
            while (pos < n && (text[pos] == L' ' || text[pos] == L'\t')) ++pos;
            if (pos >= n) break;
        }
        size_t nlPos = text.find_first_of(L"\r\n", pos);
        size_t segEnd = (nlPos == std::wstring::npos) ? n : nlPos;
        size_t segRem = segEnd - pos;
        if (segRem == 0) {
            pos = segEnd + 1;
            if (pos < n && text[segEnd] == L'\r' && text[pos] == L'\n') ++pos;
            continue;
        }
        if (static_cast<int>(out.size()) == maxLines - 1) {
            std::wstring rem = text.substr(pos);
            for (auto& ch : rem) {
                if (ch == L'\r' || ch == L'\n') ch = L' ';
            }
            if (outTruncated) {
                SIZE sz{};
                if (DWriteGetTextExtent(hdc, rem.c_str(), static_cast<int>(rem.size()), &sz) && sz.cx > maxWidth) {
                    *outTruncated = true;
                }
            }
            out.push_back(std::move(rem));
            return out;
        }
        int fit = 0;
        SIZE sz{};
        DWriteGetTextExtentEx(hdc, text.c_str() + pos, static_cast<int>(segRem), maxWidth, &fit, &sz);
        if (fit <= 0) fit = 1;
        size_t lineEnd = pos + static_cast<size_t>(fit);
        if (lineEnd < segEnd) {
            size_t brk = lineEnd;
            while (brk > pos && !isBreakAfter(text[brk - 1])) --brk;
            if (brk > pos && (brk - pos) * 10 >= static_cast<size_t>(fit) * 4) {
                lineEnd = brk;
            }
        }
        std::wstring seg = text.substr(pos, lineEnd - pos);
        while (!seg.empty() && seg.back() == L' ') seg.pop_back();
        out.push_back(std::move(seg));
        pos = lineEnd;
        if (pos == segEnd && nlPos != std::wstring::npos) {
            ++pos;
            if (pos < n && text[segEnd] == L'\r' && text[pos] == L'\n') ++pos;
        }
    }
    return out;
}

inline std::vector<std::wstring> WrapTextLines(
    HDC hdc,
    const std::wstring& text,
    int maxW,
    int maxLines,
    bool& outTruncated) {
    return WrapTextToLinesW(hdc, text, maxW, maxLines, &outTruncated);
}

inline bool PickDirectoryModern(HWND owner, std::wstring& outPath) {
    IFileOpenDialog* pDlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&pDlg))) || !pDlg) {
        return false;
    }
    DWORD opts = 0;
    pDlg->GetOptions(&opts);
    pDlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    bool ok = false;
    if (SUCCEEDED(pDlg->Show(owner))) {
        IShellItem* item = nullptr;
        if (SUCCEEDED(pDlg->GetResult(&item)) && item) {
            PWSTR psz = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &psz)) && psz) {
                outPath = psz;
                CoTaskMemFree(psz);
                ok = true;
            }
            item->Release();
        }
    }
    pDlg->Release();
    return ok;
}

inline std::string SanitizeClashListenerSlug(const std::string& rawName) {
    std::string trimmed = TrimAscii(rawName);
    if (trimmed.empty()) return "Default";
    std::string out;
    out.reserve(trimmed.size());
    for (unsigned char ch : trimmed) {
        if (ch < 0x20 || ch == ':' || ch == '#' || ch == ',' || ch == '"' || ch == '\'' ||
            ch == '[' || ch == ']' || ch == '{' || ch == '}' || ch == '\\' || ch == '/') {
            continue;
        }
        if (ch == ' ' || ch == '\t') {
            if (!out.empty() && out.back() != '-') out.push_back('-');
        } else {
            out.push_back(static_cast<char>(ch));
        }
    }
    while (!out.empty() && out.back() == '-') out.pop_back();
    return out.empty() ? "Policy" : out;
}

inline std::wstring BuildClashListenerYaml(
    const std::string& groupName,
    int port,
    const std::string& clashProxyGroup) {
    std::string listenerName = "TrafficLens-" + SanitizeClashListenerSlug(groupName);
    int usePort = (port >= 1 && port <= 65535) ? port : 7895;
    std::string targetGrp = TrimAscii(clashProxyGroup);
    std::string yaml =
        "listeners:\r\n"
        "  - name: " + listenerName + "\r\n"
        "    type: socks\r\n"
        "    port: " + std::to_string(usePort) + "\r\n"
        "    listen: 127.0.0.1\r\n"
        "    udp: true\r\n";
    if (!targetGrp.empty()) {
        yaml += "    proxy: " + targetGrp + "\r\n";
    }
    return Utf8ToWide(yaml);
}

} // namespace tl
