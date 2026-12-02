cmake_minimum_required(VERSION 3.22)
project(Dita LANGUAGES CXX)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

find_package(Qt6 COMPONENTS REQUIRED
    Core
    Gui
    Widgets
    PrintSupport
    Charts
    Test
)
find_package(PcapPlusPlus CONFIG REQUIRED)

set(DITA_CORE_SOURCES
    core/analyzer/FlowTypes.h
    core/analyzer/Analyzer.h
    core/analyzer/Analyzer.cpp
    core/analyzer/tcp_analyzer.cpp
    core/analyzer/udp_analyzer.cpp
    core/analyzer/ssh_analyzer.cpp
    core/analyzer/icmp_analyzer.cpp
    core/analyzer/l7_analyzer.cpp
    core/analyzer/utils/Utils.h
    core/analyzer/utils/ip_utils.cpp
    core/analyzer/utils/map_util.cpp
    core/metrics/Capabilities.h
    core/metrics/Capabilities.cpp
    core/metrics/ProcessMetrics.h
    core/metrics/ProcessMetrics.cpp
    Graph/Graph.h
    Graph/Graph.cpp
    DevHandler.h
    DevHandler.cpp
)

add_library(dita_core STATIC ${DITA_CORE_SOURCES})
target_include_directories(dita_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(dita_core PRIVATE -Wall -Wextra)
target_link_libraries(dita_core PUBLIC
    Qt6::Core
    PCAP::PCAP
    PcapPlusPlus::Pcap++
    PcapPlusPlus::Common++
    PcapPlusPlus::Packet++
)

set(DITA_UI_SOURCES
    ui/Theme.h
    ui/Theme.cpp
    ui/TrafficChartWidget.h
    ui/flow_table_model.h
    ui/line_graph.cpp
    ui/service_tab.cpp
    ui/stats_view.cpp
    ui/netutil_tab.h
    ui/netutil_tab.cpp
    ui/alerts.cpp
    mainwindow.cpp
    mainwindow.h
    mainwindow.ui
)

set(NETHOGS_SOURCES
    core/nethogs/src/connection.cpp
    core/nethogs/src/conninode.cpp
    core/nethogs/src/cui.cpp
    core/nethogs/src/decpcap.cpp
    core/nethogs/src/devices.cpp
    core/nethogs/src/inode2prog.cpp
    core/nethogs/src/nethogs.h
    core/nethogs/src/packet.cpp
    core/nethogs/src/process.cpp
)

add_executable(Dita main.cpp ${DITA_UI_SOURCES} ${NETHOGS_SOURCES})
target_link_libraries(Dita PRIVATE
    dita_core
    Qt6::Gui
    Qt6::Widgets
    Qt6::PrintSupport
    Qt6::Charts
    ncurses
)

include(CTest)
if(BUILD_TESTING)
    add_executable(dita_tests tests/test_analyzer.cpp)
    target_compile_options(dita_tests PRIVATE -Wall -Wextra)
    target_link_libraries(dita_tests PRIVATE dita_core Qt6::Test)
    add_test(NAME dita_tests COMMAND dita_tests)

    add_executable(dita_ui_tests
        tests/test_ui_models.cpp
        ui/Theme.h
        ui/Theme.cpp
        ui/TrafficChartWidget.h
        ui/line_graph.cpp
        ui/flow_table_model.h
        ui/service_tab.cpp
        ui/netutil_tab.h
        ui/netutil_tab.cpp
        ui/stats_view.cpp
        ui/alerts.cpp
        mainwindow.cpp
        mainwindow.h
        mainwindow.ui
        ${NETHOGS_SOURCES}
    )
    target_compile_options(dita_ui_tests PRIVATE -Wall -Wextra)
    target_link_libraries(dita_ui_tests PRIVATE
        dita_core
        Qt6::Gui
        Qt6::Widgets
        Qt6::PrintSupport
        Qt6::Charts
        Qt6::Test
        ncurses
    )
    add_test(NAME dita_ui_tests COMMAND dita_ui_tests)
    set_tests_properties(dita_ui_tests PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")

    add_executable(dita_bench tests/bench_analyzer.cpp)
    target_compile_options(dita_bench PRIVATE -Wall -Wextra)
    target_link_libraries(dita_bench PRIVATE dita_core)
endif()
