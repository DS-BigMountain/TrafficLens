#include "CalendarPopup.h"
#include "HoverTooltip.h"
#include "../Theme.h"
#include "../ThemeManager.h"
#include "../VectorGraphics.h"
#include "../../services/Localization.h"
#include <algorithm>
#include <cstdio>
#include <vector>

namespace tl {

namespace {

RECT GetWorkAreaForRect(const RECT& rc) {
    RECT wa{};
    HMONITOR hMon = MonitorFromRect(&rc, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (hMon && GetMonitorInfoW(hMon, &mi)) wa = mi.rcWork;
    else SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    return wa;
}

int DaysInMonth(int year, int month) {
    static constexpr int kDays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (month < 1 || month > 12) return 30;
    int d = kDays[month - 1];
    if (month == 2 && ((year % 4 == 0 && year % 100 != 0) || (year % 400 == 0))) d = 29;
    return d;
}

int FirstDayOfWeek(int year, int month) {
    SYSTEMTIME st{};
    st.wYear = static_cast<WORD>(year);
    st.wMonth = static_cast<WORD>(month);
    st.wDay = 1;
    FILETIME ft{};
    if (!SystemTimeToFileTime(&st, &ft)) return 0;
    SYSTEMTIME out{};
    if (!FileTimeToSystemTime(&ft, &out)) return 0;
    return out.wDayOfWeek;
}

struct CalHit {
    RECT rect{};
    int kind = 0; // 1=StartField, 2=EndField, 3=PrevMonth, 4=NextMonth, 5=Day, 6=Preset, 7=Cancel, 8=Apply
    int val = 0;
};

struct UnifiedCalState {
    bool rangeMode = false;
    UiResources res;
    HWND hwnd = nullptr;
    SYSTEMTIME startDate{};
    SYSTEMTIME endDate{};
    SYSTEMTIME today{};
    int activeField = 0;
    int viewYear = 2026;
    int viewMonth = 1;
    bool done = false;
    bool accepted = false;
    bool mouseTracking = false;
    int hoveredIdx = -1;
    std::vector<CalHit> hits;
    HoverTooltip tooltip;

    RECT rcStartField{}, rcEndField{}, rcCalHdr{};
    int gridTop = 0, presetY = 0, footY = 0;

    void BuildHits(int cw, int ch) {
        auto S = [&](int px) { return res.S(px); };
        hits.clear();
        int pad = S(12);
        int innerW = cw - pad * 2;
        int hdrTop = pad;

        if (rangeMode) {
            int fieldTop = S(30);
            int fieldH = S(38);
            int midGap = S(18);
            int fieldW = (innerW - midGap) / 2;
            rcStartField = { pad, fieldTop, pad + fieldW, fieldTop + fieldH };
            rcEndField   = { cw - pad - fieldW, fieldTop, cw - pad, fieldTop + fieldH };
            hits.push_back({ rcStartField, 1, 0 });
            hits.push_back({ rcEndField,   2, 1 });
            hdrTop = rcStartField.bottom + S(10);
        }

        int hdrH = S(26);
        rcCalHdr = { pad, hdrTop, cw - pad, hdrTop + hdrH };
        int navSz = S(24);
        hits.push_back({ { pad, hdrTop + S(1), pad + navSz, hdrTop + S(1) + navSz }, 3, 0 });
        hits.push_back({ { cw - pad - navSz, hdrTop + S(1), cw - pad, hdrTop + S(1) + navSz }, 4, 0 });

        gridTop = rcCalHdr.bottom + S(22);
        int cellW = innerW / 7;
        int cellH = S(24);
        int firstDow = FirstDayOfWeek(viewYear, viewMonth);
        int days = DaysInMonth(viewYear, viewMonth);
        for (int d = 1; d <= days; ++d) {
            int slot = firstDow + (d - 1);
            int row = slot / 7;
            int col = slot % 7;
            int x = pad + col * cellW;
            int y = gridTop + row * cellH;
            hits.push_back({ { x + S(1), y + S(1), x + cellW - S(1), y + cellH - S(1) }, 5, d });
        }

        if (rangeMode) {
            presetY = ch - pad - S(60);
            int pGap = S(5);
            int pw = (innerW - pGap * 3) / 4;
            for (int i = 0; i < 4; ++i) {
                int px = pad + i * (pw + pGap);
                int ex = (i == 3) ? (cw - pad) : (px + pw);
                hits.push_back({ { px, presetY, ex, presetY + S(24) }, 6, i });
            }
            footY = ch - pad - S(28);
            int applyW = S(70);
            int cancelW = S(64);
            hits.push_back({ { cw - pad - applyW - S(6) - cancelW, footY, cw - pad - applyW - S(6), footY + S(28) }, 7, 0 });
            hits.push_back({ { cw - pad - applyW, footY, cw - pad, footY + S(28) }, 8, 0 });
        } else {
            presetY = ch - pad - S(24);
            int pGap = S(5);
            int pw = (innerW - pGap * 2) / 3;
            for (int i = 0; i < 3; ++i) {
                int px = pad + i * (pw + pGap);
                int ex = (i == 2) ? (cw - pad) : (px + pw);
                hits.push_back({ { px, presetY, ex, presetY + S(24) }, 6, i });
            }
        }
    }

    void Paint(HDC hdc, int cw, int ch) {
        auto S = [&](int px) { return res.S(px); };
        float sf = res.Sf(1.0f);
        const auto& th = ThemeManager::Colors();
        const auto& acc = ThemeManager::Accent();

        HDC memDc = CreateCompatibleDC(hdc);
        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = cw;
        bmi.bmiHeader.biHeight = -ch;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        void* bits = nullptr;
        HBITMAP bmp = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
        if (!bmp) bmp = CreateCompatibleBitmap(hdc, cw, ch);
        HGDIOBJ oldBmp = SelectObject(memDc, bmp);
        RECT rc{ 0, 0, cw, ch };
        FillRect(memDc, &rc, res.brSurface);
        SetBkMode(memDc, TRANSPARENT);
        tooltip.BeginPaintRegion(rc);

        {
            Gdiplus::Graphics g(memDc);
            g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
            g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);

            DrawRoundRectAA(g, rc, 8.0f * sf, ToGpColor(th.bgSurface), ToGpColor(th.borderStrong), 1.0f);

            int pad = S(12);
            HGDIOBJ of = SelectObject(memDc, res.fontHeader);

            if (rangeMode) {
                RECT tRc{ pad, S(8), cw - pad, S(26) };
                SetTextColor(memDc, th.textPrimary);
                DWriteDrawText(memDc, Localization::TW("RangePopup.Title").c_str(), -1, &tRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

                auto drawField = [&](const RECT& fRc, const char* lblKey, const SYSTEMTIME& dt, bool active, bool hover) {
                    COLORREF border = active ? acc.base : (hover ? th.textSecondary : th.borderStrong);
                    COLORREF fill = active ? th.bgSurface : (hover ? th.bgHover : th.bgSurfaceAlt);
                    DrawRoundRectAA(g, fRc, 6.0f * sf, ToGpColor(fill), ToGpColor(border), active ? 1.5f : 1.0f);

                    RECT lRc{ fRc.left + S(9), fRc.top + S(2), fRc.right - S(8), fRc.top + S(16) };
                    SelectObject(memDc, res.fontBadge);
                    SetTextColor(memDc, th.textSecondary);
                    DWriteDrawText(memDc, Localization::TW(lblKey).c_str(), -1, &lRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

                    RECT vRc{ fRc.left + S(9), fRc.top + S(16), fRc.right - S(8), fRc.bottom - S(2) };
                    SelectObject(memDc, res.fontMonoMedium);
                    SetTextColor(memDc, th.textPrimary);
                    std::wstring ds = FormatIsoDateW(dt);
                    DWriteDrawText(memDc, ds.c_str(), -1, &vRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                };

                bool startHover = (hoveredIdx >= 0 && hoveredIdx < static_cast<int>(hits.size()) && hits[static_cast<size_t>(hoveredIdx)].kind == 1);
                bool endHover   = (hoveredIdx >= 0 && hoveredIdx < static_cast<int>(hits.size()) && hits[static_cast<size_t>(hoveredIdx)].kind == 2);
                drawField(rcStartField, "RangePopup.Start", startDate, activeField == 0, startHover);
                drawField(rcEndField,   "RangePopup.End",   endDate,   activeField == 1, endHover);

                RECT dashRc{ rcStartField.right, rcStartField.top, rcEndField.left, rcStartField.bottom };
                SelectObject(memDc, res.fontSmall);
                SetTextColor(memDc, th.textMuted);
                DWriteDrawText(memDc, L"—", -1, &dashRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            }

            wchar_t monBuf[16];
            std::swprintf(monBuf, 16, L"%02d", viewMonth);
            std::wstring mTitle = Localization::F2W("Calendar.MonthTitle", std::to_wstring(viewYear), monBuf);
            RECT mRc{ rcCalHdr.left + S(30), rcCalHdr.top, rcCalHdr.right - S(30), rcCalHdr.bottom };
            SelectObject(memDc, res.fontMedium);
            SetTextColor(memDc, th.textPrimary);
            DWriteDrawText(memDc, mTitle.c_str(), -1, &mRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            bool isEn = (Localization::CurrentLanguage() == "en-US");
            static constexpr const wchar_t* WkZh[7] = { L"日", L"一", L"二", L"三", L"四", L"五", L"六" };
            static constexpr const wchar_t* WkEn[7] = { L"Su", L"Mo", L"Tu", L"We", L"Th", L"Fr", L"Sa" };
            int cellW = (cw - pad * 2) / 7;
            int wkY = rcCalHdr.bottom + S(2);
            SelectObject(memDc, res.fontSmall);
            SetTextColor(memDc, th.textMuted);
            for (int c = 0; c < 7; ++c) {
                RECT wr{ pad + c * cellW, wkY, pad + (c + 1) * cellW, wkY + S(20) };
                DWriteDrawText(memDc, isEn ? WkEn[c] : WkZh[c], -1, &wr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            }

            Gdiplus::Pen sepPen(ToGpColor(th.hairline), 1.0f);
            float sepY = static_cast<float>(presetY - S(8));
            g.DrawLine(&sepPen, static_cast<float>(pad), sepY, static_cast<float>(cw - pad), sepY);

            static constexpr const char* RangePresetKeys[4] = {
                "Calendar.Today", "Calendar.Last7Days", "Calendar.Last30Days", "Calendar.ThisMonth"
            };
            static constexpr const char* SinglePresetKeys[3] = {
                "Calendar.DaysAgo7", "Calendar.DaysAgo30", "Calendar.Today"
            };

            COLORREF accentFg = RGB(255, 255, 255);
            for (size_t i = 0; i < hits.size(); ++i) {
                const auto& h = hits[i];
                bool hover = (static_cast<int>(i) == hoveredIdx);
                if (h.kind == 3 || h.kind == 4) {
                    if (hover) DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(th.bgHover), ToGpColor(th.borderSubtle), 1.0f);
                    float icSz = 12.0f * sf;
                    float ix = static_cast<float>(h.rect.left) + (static_cast<float>(h.rect.right - h.rect.left) - icSz) * 0.5f;
                    float iy = static_cast<float>(h.rect.top) + (static_cast<float>(h.rect.bottom - h.rect.top) - icSz) * 0.5f;
                    DrawVectorIcon(g, h.kind == 3 ? VectorIconId::ChevronLeft : VectorIconId::ChevronRight,
                        ix, iy, icSz, hover ? th.textPrimary : th.textSecondary, 1.55f * sf);
                } else if (h.kind == 5) {
                    SYSTEMTIME cur{};
                    cur.wYear = static_cast<WORD>(viewYear);
                    cur.wMonth = static_cast<WORD>(viewMonth);
                    cur.wDay = static_cast<WORD>(h.val);
                    bool isStart = (CompareLocalDate(cur, startDate) == 0);
                    bool isEnd   = rangeMode && (CompareLocalDate(cur, endDate) == 0);
                    bool inRange = rangeMode && (CompareLocalDate(cur, startDate) > 0 && CompareLocalDate(cur, endDate) < 0);
                    bool isToday = (CompareLocalDate(cur, today) == 0);

                    if (isStart || isEnd) {
                        DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(acc.base), ToGpColor(acc.base, 0), 0.0f);
                    } else if (inRange) {
                        DrawRoundRectAA(g, h.rect, 4.0f * sf, ToGpColor(hover ? th.bgDockTrack : acc.soft), ToGpColor(acc.soft, 0), 0.0f);
                    } else if (hover) {
                        DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(th.bgHover), ToGpColor(th.borderSubtle), 1.0f);
                    } else if (isToday) {
                        DrawRoundRectAA(g, h.rect, 5.0f * sf, ToGpColor(th.bgSurfaceAlt), ToGpColor(th.borderStrong), 1.0f);
                    }

                    SelectObject(memDc, (isStart || isEnd || isToday) ? res.fontMonoMedium : res.fontMonoSmall);
                    SetTextColor(memDc, (isStart || isEnd) ? accentFg : th.textPrimary);
                    std::wstring ds = std::to_wstring(h.val);
                    DWriteDrawText(memDc, ds.c_str(), -1, const_cast<LPRECT>(&h.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                } else if (h.kind == 6) {
                    DrawRoundRectAA(g, h.rect, 5.0f * sf,
                        ToGpColor(hover ? th.bgHover : th.bgSurfaceAlt),
                        ToGpColor(hover ? th.borderStrong : th.borderSubtle), 1.0f);
                    SelectObject(memDc, res.fontSmall);
                    SetTextColor(memDc, hover ? th.textPrimary : th.textBody);
                    const char* key = rangeMode ? RangePresetKeys[h.val] : SinglePresetKeys[h.val];
                    std::wstring presetTxt = Localization::TW(key);
                    RECT pr{ h.rect.left + S(3), h.rect.top, h.rect.right - S(3), h.rect.bottom };
                    DWriteDrawText(memDc, presetTxt.c_str(), -1, &pr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
                    tooltip.RegisterIfTruncated(memDc, presetTxt, pr);
                } else if (h.kind == 7) {
                    DrawRoundRectAA(g, h.rect, 6.0f * sf,
                        ToGpColor(hover ? th.bgHover : th.bgSurface),
                        ToGpColor(th.borderStrong), 1.0f);
                    SelectObject(memDc, res.fontRegular);
                    SetTextColor(memDc, th.textPrimary);
                    DWriteDrawText(memDc, Localization::TW("RangePopup.Cancel").c_str(), -1, const_cast<LPRECT>(&h.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                } else if (h.kind == 8) {
                    DrawRoundRectAA(g, h.rect, 6.0f * sf,
                        ToGpColor(hover ? acc.hover : acc.base),
                        ToGpColor(acc.base, 0), 0.0f);
                    SelectObject(memDc, res.fontRegular);
                    SetTextColor(memDc, accentFg);
                    DWriteDrawText(memDc, Localization::TW("RangePopup.Apply").c_str(), -1, const_cast<LPRECT>(&h.rect), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                }
            }
            SelectObject(memDc, of);
        }

        BitBlt(hdc, 0, 0, cw, ch, memDc, 0, 0, SRCCOPY);
        SelectObject(memDc, oldBmp);
        DeleteObject(bmp);
        DeleteDC(memDc);
    }
};

LRESULT CALLBACK UnifiedCalProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<UnifiedCalState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        st = static_cast<UnifiedCalState*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
        st->hwnd = hwnd;
        return TRUE;
    }
    if (!st) return DefWindowProcW(hwnd, msg, wParam, lParam);

    switch (msg) {
        case WM_ERASEBKGND: return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            st->Paint(hdc, rc.right - rc.left, rc.bottom - rc.top);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_MOUSEMOVE: {
            if (!st->mouseTracking) {
                TRACKMOUSEEVENT tme{ sizeof(tme), TME_LEAVE, hwnd, 0 };
                TrackMouseEvent(&tme);
                st->mouseTracking = true;
            }
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            int found = -1;
            for (size_t i = 0; i < st->hits.size(); ++i) {
                if (PtInRect(&st->hits[i].rect, pt)) { found = static_cast<int>(i); break; }
            }
            if (found != st->hoveredIdx) {
                st->hoveredIdx = found;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            st->tooltip.UpdateMouse(hwnd, pt);
            return 0;
        }
        case WM_MOUSELEAVE:
            st->mouseTracking = false;
            st->tooltip.Hide();
            if (st->hoveredIdx != -1) {
                st->hoveredIdx = -1;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_SETCURSOR:
            if (LOWORD(lParam) == HTCLIENT && st->hoveredIdx >= 0) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
            break;
        case WM_LBUTTONDOWN: {
            st->tooltip.Hide();
            POINT pt{ static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
            for (const auto& h : st->hits) {
                if (!PtInRect(&h.rect, pt)) continue;
                if (h.kind == 1 || h.kind == 2) {
                    st->activeField = (h.kind == 1) ? 0 : 1;
                    const SYSTEMTIME& ref = (st->activeField == 0) ? st->startDate : st->endDate;
                    st->viewYear = ref.wYear;
                    st->viewMonth = ref.wMonth;
                    RECT rc{}; GetClientRect(hwnd, &rc);
                    st->BuildHits(rc.right - rc.left, rc.bottom - rc.top);
                    InvalidateRect(hwnd, nullptr, FALSE);
                } else if (h.kind == 3) {
                    if (st->viewYear > 2000 || st->viewMonth > 1) {
                        if (--st->viewMonth < 1) { st->viewMonth = 12; --st->viewYear; }
                        RECT rc{}; GetClientRect(hwnd, &rc);
                        st->BuildHits(rc.right - rc.left, rc.bottom - rc.top);
                        InvalidateRect(hwnd, nullptr, FALSE);
                    }
                } else if (h.kind == 4) {
                    if (st->viewYear < 2100 || st->viewMonth < 12) {
                        if (++st->viewMonth > 12) { st->viewMonth = 1; ++st->viewYear; }
                        RECT rc{}; GetClientRect(hwnd, &rc);
                        st->BuildHits(rc.right - rc.left, rc.bottom - rc.top);
                        InvalidateRect(hwnd, nullptr, FALSE);
                    }
                } else if (h.kind == 5) {
                    SYSTEMTIME picked{};
                    picked.wYear = static_cast<WORD>(st->viewYear);
                    picked.wMonth = static_cast<WORD>(st->viewMonth);
                    picked.wDay = static_cast<WORD>(h.val);
                    if (!st->rangeMode) {
                        st->startDate = picked;
                        st->accepted = true;
                        st->done = true;
                    } else {
                        if (st->activeField == 0) {
                            st->startDate = picked;
                            if (CompareLocalDate(st->startDate, st->endDate) > 0) st->endDate = picked;
                            st->activeField = 1;
                        } else {
                            if (CompareLocalDate(picked, st->startDate) < 0) st->startDate = picked;
                            else { st->endDate = picked; st->activeField = 0; }
                        }
                        InvalidateRect(hwnd, nullptr, FALSE);
                    }
                } else if (h.kind == 6) {
                    if (!st->rangeMode) {
                        int delta = (h.val == 0) ? -7 : ((h.val == 1) ? -30 : 0);
                        st->startDate = LocalDateFromOffsetDays(delta);
                        st->accepted = true;
                        st->done = true;
                    } else {
                        SYSTEMTIME td = LocalDateFromOffsetDays(0);
                        if (h.val == 0) { st->startDate = td; st->endDate = td; }
                        else if (h.val == 1) { st->startDate = LocalDateFromOffsetDays(-6); st->endDate = td; }
                        else if (h.val == 2) { st->startDate = LocalDateFromOffsetDays(-29); st->endDate = td; }
                        else { st->startDate = td; st->startDate.wDay = 1; st->endDate = td; }
                        st->viewYear = st->endDate.wYear;
                        st->viewMonth = st->endDate.wMonth;
                        RECT rc{}; GetClientRect(hwnd, &rc);
                        st->BuildHits(rc.right - rc.left, rc.bottom - rc.top);
                        InvalidateRect(hwnd, nullptr, FALSE);
                    }
                } else if (h.kind == 7) {
                    st->done = true;
                } else if (h.kind == 8) {
                    if (CompareLocalDate(st->startDate, st->endDate) > 0) std::swap(st->startDate, st->endDate);
                    st->accepted = true;
                    st->done = true;
                }
                return 0;
            }
            return 0;
        }
        case WM_KEYDOWN:
            if (wParam == VK_ESCAPE) { st->done = true; return 0; }
            if (wParam == VK_RETURN && st->rangeMode) {
                if (CompareLocalDate(st->startDate, st->endDate) > 0) std::swap(st->startDate, st->endDate);
                st->accepted = true;
                st->done = true;
                return 0;
            }
            break;
        case WM_ACTIVATE:
            if (LOWORD(wParam) == WA_INACTIVE) st->done = true;
            return 0;
        case WM_CLOSE:
            st->done = true;
            return 0;
        case WM_DESTROY:
            st->done = true;
            return 0;
        case WM_NCDESTROY:
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            st->hwnd = nullptr;
            break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

bool RunPopup(HINSTANCE hInst, HWND owner, const RECT& anchor, UnifiedCalState& st, int baseW, int baseH, bool alignRight) {
    static bool reg = false;
    if (!reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = &UnifiedCalProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.style = CS_DROPSHADOW;
        wc.lpszClassName = L"TrafficLensUnifiedCalPopup";
        RegisterClassExW(&wc);
        reg = true;
    }

    UINT dpi = owner ? GetDpiForWindow(owner) : 96;
    const auto& th = ThemeManager::Colors();
    st.res.Init(dpi, th.bgCanvas, th.bgSurface, th.bgSurfaceAlt, th.bgMuted);
    int popW = st.res.S(baseW);
    int popH = st.res.S(baseH);

    RECT wa = GetWorkAreaForRect(anchor);
    popW = std::min<int>(popW, std::max<int>(200, static_cast<int>(wa.right - wa.left) - st.res.S(16)));
    popH = std::min<int>(popH, std::max<int>(200, static_cast<int>(wa.bottom - wa.top) - st.res.S(16)));
    int x = alignRight ? (anchor.right - popW) : anchor.left;
    int y = anchor.bottom + st.res.S(4);
    if (y + popH > wa.bottom) y = anchor.top - popH - st.res.S(4);
    if (x + popW > wa.right) x = wa.right - popW - st.res.S(8);
    if (x < wa.left) x = wa.left + st.res.S(8);
    if (y < wa.top) y = wa.top + st.res.S(8);

    HWND popup = CreateWindowExW(
        WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
        L"TrafficLensUnifiedCalPopup",
        L"",
        WS_POPUP | WS_CLIPCHILDREN,
        x, y, popW, popH,
        owner, nullptr, hInst, &st);
    if (!popup) return false;

    st.tooltip.Attach(popup, hInst, st.res.dpi);
    st.BuildHits(popW, popH);
    ShowWindow(popup, SW_SHOW);
    SetForegroundWindow(popup);
    UpdateWindow(popup);

    MSG msg{};
    bool gotQuit = false;
    int quitCode = 0;
    while (!st.done) {
        BOOL gm = GetMessageW(&msg, nullptr, 0, 0);
        if (gm == 0) {
            gotQuit = true;
            quitCode = static_cast<int>(msg.wParam);
            break;
        }
        if (gm < 0) break;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    st.tooltip.Detach();
    if (IsWindow(popup)) DestroyWindow(popup);
    if (gotQuit) {
        PostQuitMessage(quitCode);
        return false;
    }
    return st.accepted;
}

} // namespace

bool CalendarPopup::ShowSingleDate(HINSTANCE hInst, HWND owner, const RECT& anchorScreenRect, SYSTEMTIME& inOutDate) {
    UnifiedCalState st;
    st.rangeMode = false;
    st.today = LocalDateFromOffsetDays(0);
    st.startDate = IsValidLocalDate(inOutDate) ? inOutDate : st.today;
    st.endDate = st.startDate;
    st.viewYear = std::clamp<int>(st.startDate.wYear, 2000, 2100);
    st.viewMonth = std::clamp<int>(st.startDate.wMonth, 1, 12);
    if (RunPopup(hInst, owner, anchorScreenRect, st, 248, 268, false)) {
        inOutDate = st.startDate;
        return true;
    }
    return false;
}

bool CalendarPopup::ShowDateRange(HINSTANCE hInst, HWND owner, const RECT& anchorScreenRect, SYSTEMTIME& inOutStart, SYSTEMTIME& inOutEnd) {
    UnifiedCalState st;
    st.rangeMode = true;
    st.today = LocalDateFromOffsetDays(0);
    if (IsValidLocalDate(inOutStart) && IsValidLocalDate(inOutEnd)) {
        st.startDate = inOutStart;
        st.endDate = inOutEnd;
        if (CompareLocalDate(st.startDate, st.endDate) > 0) std::swap(st.startDate, st.endDate);
    } else {
        MakeDefaultCustomDateRange(st.startDate, st.endDate);
    }
    st.viewYear = std::clamp<int>(st.startDate.wYear, 2000, 2100);
    st.viewMonth = std::clamp<int>(st.startDate.wMonth, 1, 12);
    if (RunPopup(hInst, owner, anchorScreenRect, st, 292, 362, true)) {
        inOutStart = st.startDate;
        inOutEnd = st.endDate;
        return true;
    }
    return false;
}

} // namespace tl
