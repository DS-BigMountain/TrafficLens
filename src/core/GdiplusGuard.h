#pragma once

#include <windows.h>
#include <objidl.h>
#include <algorithm>

#pragma warning(push)
#pragma warning(disable: 4458)
namespace Gdiplus {
using std::min;
using std::max;
}
#include <gdiplus.h>
#pragma warning(pop)

namespace tl {

// RAII GDI+ 运行时守护（纯 CPU 抗锯齿矢量渲染，不加载 Direct3D/显卡驱动）
class GdiplusGuard {
public:
    GdiplusGuard() {
        Gdiplus::GdiplusStartupInput input;
        if (Gdiplus::GdiplusStartup(&token_, &input, nullptr) == Gdiplus::Ok) {
            started_ = true;
        }
    }
    ~GdiplusGuard() {
        if (started_) {
            Gdiplus::GdiplusShutdown(token_);
            started_ = false;
        }
    }
    GdiplusGuard(const GdiplusGuard&) = delete;
    GdiplusGuard& operator=(const GdiplusGuard&) = delete;

private:
    ULONG_PTR token_ = 0;
    bool started_ = false;
};

} // namespace tl
