#include "ProcessIconService.h"
#include "LanDeviceService.h"
#include "ProcessPathService.h"
#include "../common/Types.h"
#include <objidl.h>
#include <shellapi.h>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <vector>

#pragma warning(push)
#pragma warning(disable: 4458)
namespace Gdiplus {
using std::min;
using std::max;
}
#include <gdiplus.h>
#pragma warning(pop)

namespace tl {

namespace {

constexpr size_t kMaxIconCacheEntries = 384;

HICON ExtractPeSmallIcon(const std::wstring& exePath, int iconPx) {
    if (exePath.empty()) return nullptr;
    HICON hIcon = nullptr;
    UINT iconId = 0;
    UINT extracted = PrivateExtractIconsW(exePath.c_str(), 0, iconPx, iconPx, &hIcon, &iconId, 1, LR_DEFAULTCOLOR);
    if (extracted > 0 && extracted != static_cast<UINT>(-1) && hIcon) {
        return hIcon;
    }
    HICON smallIc = nullptr;
    if (ExtractIconExW(exePath.c_str(), 0, nullptr, &smallIc, 1) > 0 && smallIc) {
        return smallIc;
    }
    return nullptr;
}

HICON LoadPngAsIcon(const std::wstring& pngPath, int iconPx) {
    Gdiplus::Bitmap src(pngPath.c_str());
    if (src.GetLastStatus() != Gdiplus::Ok || src.GetWidth() == 0 || src.GetHeight() == 0) return nullptr;
    Gdiplus::Bitmap scaled(iconPx, iconPx, PixelFormat32bppARGB);
    if (scaled.GetLastStatus() != Gdiplus::Ok) return nullptr;
    {
        Gdiplus::Graphics g(&scaled);
        g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);
        g.Clear(Gdiplus::Color(0, 0, 0, 0));
        g.DrawImage(&src, 0, 0, iconPx, iconPx);
    }
    HICON hIcon = nullptr;
    if (scaled.GetHICON(&hIcon) == Gdiplus::Ok && hIcon) {
        return hIcon;
    }
    return nullptr;
}

std::wstring ResolveMsixAssetPng(const std::wstring& pkgRoot, const std::string& relAssetUtf8) {
    if (relAssetUtf8.empty()) return {};
    std::wstring rel = Utf8ToWide(relAssetUtf8);
    for (wchar_t& c : rel) {
        if (c == L'/') c = L'\\';
    }
    std::wstring exact = pkgRoot + L"\\" + rel;
    DWORD attr = GetFileAttributesW(exact.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return exact;
    }
    size_t dot = exact.find_last_of(L'.');
    if (dot == std::wstring::npos) return {};
    std::wstring stem = exact.substr(0, dot);
    std::wstring ext = exact.substr(dot);

    static constexpr const wchar_t* Suffixes[] = {
        L".targetsize-24_altform-unplated",
        L".targetsize-32_altform-unplated",
        L".targetsize-24",
        L".targetsize-32",
        L".scale-125",
        L".scale-150",
        L".scale-100",
        L".scale-200"
    };
    for (const wchar_t* suf : Suffixes) {
        std::wstring cand = stem + suf + ext;
        DWORD a = GetFileAttributesW(cand.c_str());
        if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            return cand;
        }
    }

    WIN32_FIND_DATAW fd{};
    std::wstring pattern = stem + L".*" + ext;
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        size_t slash = exact.find_last_of(L'\\');
        std::wstring dir = (slash != std::wstring::npos) ? exact.substr(0, slash + 1) : L"";
        std::wstring chosen;
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            std::wstring fn(fd.cFileName);
            std::string fnLow = ToLowerAscii(WideToUtf8(fn));
            if (fnLow.find("contrast-") != std::string::npos) continue;
            chosen = dir + fn;
            break;
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
        if (!chosen.empty()) return chosen;
    }
    return {};
}

HICON ExtractMsixManifestIcon(const std::wstring& exePath, int iconPx) {
    namespace fs = std::filesystem;
    fs::path dir = fs::path(exePath).parent_path();
    fs::path manifestPath;
    for (int depth = 0; depth < 4 && !dir.empty(); ++depth) {
        fs::path cand = dir / L"AppxManifest.xml";
        DWORD a = GetFileAttributesW(cand.c_str());
        if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            manifestPath = cand;
            break;
        }
        fs::path parent = dir.parent_path();
        if (parent == dir) break;
        dir = parent;
    }
    if (manifestPath.empty()) return nullptr;

    std::ifstream ifs(manifestPath, std::ios::binary);
    if (!ifs) return nullptr;
    std::ostringstream ss;
    ss << ifs.rdbuf();
    std::string xml = ss.str();
    if (xml.size() > 512 * 1024) xml.resize(512 * 1024);

    std::vector<std::string> relCandidates;
    auto extractAttr = [&](std::string_view attrName) {
        std::string needle = std::string(attrName) + "=\"";
        size_t pos = xml.find(needle);
        if (pos != std::string::npos) {
            size_t start = pos + needle.size();
            size_t end = xml.find('"', start);
            if (end != std::string::npos && end > start) {
                relCandidates.push_back(xml.substr(start, end - start));
            }
        }
    };
    extractAttr("Square44x44Logo");
    extractAttr("Square150x150Logo");

    size_t lStart = xml.find("<Logo>");
    if (lStart != std::string::npos) {
        lStart += 6;
        size_t lEnd = xml.find("</Logo>", lStart);
        if (lEnd != std::string::npos && lEnd > lStart) {
            relCandidates.push_back(TrimAscii(xml.substr(lStart, lEnd - lStart)));
        }
    }

    std::wstring pkgRoot = manifestPath.parent_path().wstring();
    for (const auto& rel : relCandidates) {
        std::wstring png = ResolveMsixAssetPng(pkgRoot, rel);
        if (!png.empty()) {
            if (HICON ic = LoadPngAsIcon(png, iconPx)) return ic;
        }
    }
    return nullptr;
}

HICON ExtractSiblingAppIcon(const std::wstring& exePath, int iconPx) {
    std::string lowerPath = ToLowerAscii(WideToUtf8(exePath));
    if (lowerPath.find("\\windows\\") != std::string::npos ||
        lowerPath.find("\\system32\\") != std::string::npos ||
        lowerPath.find("\\syswow64\\") != std::string::npos) {
        return nullptr;
    }
    size_t slash = exePath.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return nullptr;
    std::wstring dir = exePath.substr(0, slash);
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW((dir + L"\\*.exe").c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) return nullptr;

    HICON found = nullptr;
    int checked = 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::string fnLow = ToLowerAscii(WideToUtf8(fd.cFileName));
        if (fnLow.find("unins") != std::string::npos || fnLow.find("crash") != std::string::npos) continue;
        std::wstring sibPath = dir + L"\\" + fd.cFileName;
        if (_wcsicmp(sibPath.c_str(), exePath.c_str()) == 0) continue;
        if ((found = ExtractPeSmallIcon(sibPath, iconPx)) != nullptr) break;
        if (++checked >= 8) break;
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
    return found;
}

} // namespace

ProcessIconService::ProcessIconService(AsyncTaskRunner& runner) : runner_(runner) {}

ProcessIconService::~ProcessIconService() {
    lifecycle_.Invalidate();
    ClearCache();
}

void ProcessIconService::SetIconSizePx(int iconPx) {
    int clamped = std::clamp(iconPx, 16, 48);
    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (iconPx_ != clamped) {
            iconPx_ = clamped;
            changed = true;
        }
    }
    if (changed) ClearCache();
}

void ProcessIconService::SetReadyCallback(std::function<void()> onIconsReady) {
    std::lock_guard<std::mutex> lock(mutex_);
    onReady_ = std::move(onIconsReady);
}

HICON ProcessIconService::LookupOrQueue(const std::string& processName) {
    std::string trimmed = TrimAscii(processName);
    if (trimmed.empty() || LanDeviceService::IsRemoteProcessTag(trimmed)) {
        return nullptr;
    }
    std::string key = ProcessPathService::NormalizeProcessKey(trimmed);
    if (key.empty() || key[0] == '<' || key == "system" || key.rfind("pid:", 0) == 0 ||
        key.rfind("[hotspot] ", 0) == 0 || key.rfind("[lan] ", 0) == 0) {
        return nullptr;
    }

    uint64_t curVer = ProcessPathService::CacheVersion();
    auto now = std::chrono::steady_clock::now();

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = cache_.find(key);
    if (it != cache_.end()) {
        it->second.lastUsedSeq = ++lruSeq_;
        if (it->second.icon != nullptr) {
            return it->second.icon;
        }
        if (it->second.pathVersion == curVer && now < it->second.retryAfter) {
            return nullptr;
        }
    }
    if (pending_.insert(key).second) {
        ScheduleBatchLocked();
    }
    return nullptr;
}

void ProcessIconService::DrainRetiredIcons() {
    std::vector<HICON> toDestroy;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        toDestroy.swap(retiredIcons_);
    }
    for (HICON h : toDestroy) {
        if (h) DestroyIcon(h);
    }
}

void ProcessIconService::ClearCache() {
    std::vector<HICON> toDestroy;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++generation_;
        toDestroy.swap(retiredIcons_);
        for (auto& [_, entry] : cache_) {
            if (entry.icon) toDestroy.push_back(entry.icon);
        }
        cache_.clear();
        pending_.clear();
    }
    for (HICON h : toDestroy) {
        if (h) DestroyIcon(h);
    }
}

void ProcessIconService::EvictIfNeededLocked() {
    while (cache_.size() > kMaxIconCacheEntries) {
        auto oldest = cache_.begin();
        for (auto it = cache_.begin(); it != cache_.end(); ++it) {
            if (it->second.lastUsedSeq < oldest->second.lastUsedSeq) {
                oldest = it;
            }
        }
        if (oldest->second.icon) retiredIcons_.push_back(oldest->second.icon);
        cache_.erase(oldest);
    }
}

void ProcessIconService::ScheduleBatchLocked() {
    if (workerScheduled_) return;
    workerScheduled_ = true;
    auto token = lifecycle_.GetToken();
    runner_.Post(TaskLane::Icons, [this, token]() {
        RunBatch(token);
    });
}

void ProcessIconService::RunBatch(std::shared_ptr<LifecycleGuard::Token> token) {
    while (token->IsAlive()) {
        std::vector<std::string> batch;
        bool shouldStop = false;
        int targetPx = 16;
        uint64_t batchGen = 0;
        token->WithAlive([&]() {
            std::lock_guard<std::mutex> lock(mutex_);
            if (pending_.empty()) {
                workerScheduled_ = false;
                shouldStop = true;
                return;
            }
            targetPx = iconPx_;
            batchGen = generation_;
            batch.assign(pending_.begin(), pending_.end());
            pending_.clear();
        });
        if (shouldStop || batch.empty()) return;

        ProcessPathService::RefreshRunningProcessCache();
        uint64_t verAfterSnap = ProcessPathService::CacheVersion();
        auto retryAt = std::chrono::steady_clock::now() + std::chrono::seconds(30);

        bool anyLoaded = false;
        bool genStale = false;
        for (const auto& procKey : batch) {
            if (!token->IsAlive()) break;
            HICON hIcon = nullptr;
            std::wstring fullPath = ProcessPathService::ResolveProcessPath(procKey);
            if (!fullPath.empty()) {
                hIcon = ExtractPeSmallIcon(fullPath, targetPx);
                if (!hIcon) hIcon = ExtractMsixManifestIcon(fullPath, targetPx);
                if (!hIcon) hIcon = ExtractSiblingAppIcon(fullPath, targetPx);
            }

            bool committed = false;
            bool alive = token->WithAlive([&]() {
                std::lock_guard<std::mutex> lock(mutex_);
                if (generation_ != batchGen) {
                    genStale = true;
                    return;
                }
                committed = true;
                auto& slot = cache_[procKey];
                slot.lastUsedSeq = ++lruSeq_;
                if (hIcon) {
                    if (slot.icon) retiredIcons_.push_back(slot.icon);
                    slot.icon = hIcon;
                    slot.pathVersion = verAfterSnap;
                    anyLoaded = true;
                } else if (!slot.icon) {
                    slot.pathVersion = verAfterSnap;
                    slot.retryAfter = retryAt;
                }
                EvictIfNeededLocked();
            });
            if (!alive || !committed) {
                if (hIcon) DestroyIcon(hIcon);
                if (!alive || genStale) break;
            }
        }

        if (anyLoaded) {
            std::function<void()> cb;
            token->WithAlive([&]() {
                std::lock_guard<std::mutex> lock(mutex_);
                cb = onReady_;
            });
            if (cb) cb();
        }
    }
    token->WithAlive([&]() {
        std::lock_guard<std::mutex> lock(mutex_);
        workerScheduled_ = false;
    });
}

} // namespace tl
