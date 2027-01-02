cmake_minimum_required(VERSION 3.20)
project(TrafficLens VERSION 1.7.5 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# 静态链接 MSVC CRT，确保单文件独立运行且无外部 VC++ 运行库依赖
if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

    # Ninja + MSVC /showIncludes 前缀校验：优先建议配置与构建均设置 VSLANG=1033，
    # 或显式传入 -DCMAKE_CXX_CL_SHOWINCLUDES_PREFIX=...；若探测结果为空或出现 CP936/UTF-8 乱码则自动回退。
    if(CMAKE_GENERATOR MATCHES "Ninja")
        if(NOT CMAKE_CXX_CL_SHOWINCLUDES_PREFIX
           OR CMAKE_CXX_CL_SHOWINCLUDES_PREFIX MATCHES "娉ㄦ剰"
           OR ("$ENV{VSLANG}" STREQUAL "1033" AND NOT CMAKE_CXX_CL_SHOWINCLUDES_PREFIX MATCHES "^Note: including file:"))
            if("$ENV{VSLANG}" STREQUAL "1033")
                set(_tl_showinc_prefix "Note: including file: ")
            else()
                set(_tl_showinc_prefix "注意: 包含文件:  ")
            endif()
            message(STATUS "TrafficLens: normalizing Ninja /showIncludes prefix to '${_tl_showinc_prefix}' (set VSLANG=1033 or -DCMAKE_CXX_CL_SHOWINCLUDES_PREFIX=... for explicit control)")
            set(CMAKE_CXX_CL_SHOWINCLUDES_PREFIX "${_tl_showinc_prefix}")
            set(CMAKE_CL_SHOWINCLUDES_PREFIX "${_tl_showinc_prefix}")
        endif()
    endif()
endif()

set(SOURCES
    src/main.cpp
    src/core/Logger.cpp
    src/core/AsyncTaskRunner.cpp
    src/storage/ConfigStore.cpp
    src/storage/TrafficDatabase.cpp
    src/storage/DataExporter.cpp
    src/probes/DualDeduplicator.cpp
    src/probes/WsClient.cpp
    src/probes/ProxyApiProbe.cpp
    src/probes/EtwNetworkProbe.cpp
    src/probes/WatchRuleMatcher.cpp
    src/redirect/PacketUtils.cpp
    src/redirect/Socks5Client.cpp
    src/redirect/ProcessProxyEngine.cpp
    src/redirect/ProcessProxyRules.cpp
    src/redirect/ProcessProxyTcpRelay.cpp
    src/redirect/ProcessProxyUdpRelay.cpp
    src/redirect/ProcessProxyNdis.cpp
    src/services/Localization.cpp
    src/services/LanDeviceService.cpp
    src/services/ProcessPathService.cpp
    src/services/ProcessIconService.cpp
    src/services/ProxyRuleGenerator.cpp
    src/services/AutostartService.cpp
    src/services/TelemetryCoordinator.cpp
    src/services/TrayService.cpp
    src/ui/ThemeManager.cpp
    src/ui/DirectRender.cpp
    src/ui/VectorGraphics.cpp
    src/ui/widgets/VirtualListView.cpp
    src/ui/widgets/LiveConnectionsTable.cpp
    src/ui/widgets/SparklineChart.cpp
    src/ui/widgets/TrendBarChart.cpp
    src/ui/widgets/KpiScopeStrip.cpp
    src/ui/widgets/HoverTooltip.cpp
    src/ui/widgets/ToastBanner.cpp
    src/ui/widgets/CalendarPopup.cpp
    src/ui/dialogs/AppDialogs.cpp
    src/ui/dialogs/WatchRuleDialog.cpp
    src/ui/dialogs/ExportAndHealthDialogs.cpp
    src/ui/dialogs/ProcessProxyDialogs.cpp
    src/ui/views/OverviewView.cpp
    src/ui/views/AnalyticsView.cpp
    src/ui/views/LiveConnectionsView.cpp
    src/ui/views/WatchlistView.cpp
    src/ui/views/ProcessProxyView.cpp
    src/ui/views/SettingsView.cpp
    src/ui/MainWindow.cpp
    res/TrafficLens.rc
)

set_source_files_properties(res/TrafficLens.rc PROPERTIES
    OBJECT_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/res/TrafficLens.manifest;${CMAKE_CURRENT_SOURCE_DIR}/Assets/TrafficLens.ico"
)

add_executable(TrafficLens WIN32 ${SOURCES})

target_include_directories(TrafficLens PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/res
)

target_compile_definitions(TrafficLens PRIVATE
    UNICODE
    _UNICODE
    NOMINMAX
    WIN32_LEAN_AND_MEAN
    _WIN32_WINNT=0x0A00
    NTDDI_VERSION=0x0A000000
)

if(MSVC)
    target_compile_options(TrafficLens PRIVATE
        /utf-8
        /W4
        $<$<CONFIG:Release>:/Zi /GL /Gy /Gw>
    )
    target_link_options(TrafficLens PRIVATE
        /MANIFEST:NO
        $<$<CONFIG:Release>:/LTCG /OPT:REF /OPT:ICF /DEBUG:FULL>
    )
endif()

target_link_libraries(TrafficLens PRIVATE
    comctl32
    comdlg32
    shell32
    ole32
    uuid
    advapi32
    ws2_32
    iphlpapi
    winhttp
    crypt32
    oleaut32
    taskschd
    uxtheme
    dwmapi
    psapi
    d2d1
    dwrite
    gdiplus
    winsqlite3
)
