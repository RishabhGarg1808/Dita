cmake_minimum_required(VERSION 3.22)
project(Dita VERSION 2.0.0 LANGUAGES CXX)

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
target_compile_definitions(Dita PRIVATE DITA_VERSION="${PROJECT_VERSION}")
target_link_libraries(Dita PRIVATE
    dita_core
    Qt6::Gui
    Qt6::Widgets
    Qt6::PrintSupport
    Qt6::Charts
    ncurses
)

include(GNUInstallDirs)
install(TARGETS Dita RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES packaging/dita.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES README.md LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/dita)

set(CPACK_PACKAGE_NAME "dita")
set(CPACK_PACKAGE_VENDOR "Rishabh Garg")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Lightweight Linux network monitor and packet analyzer")
set(CPACK_PACKAGE_CONTACT "Rishabh Garg <rishabhraja8262004@gmail.com>")
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "Rishabh Garg <rishabhraja8262004@gmail.com>")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
set(CPACK_GENERATOR "TGZ;DEB")
set(CPACK_SYSTEM_NAME "linux-${CMAKE_SYSTEM_PROCESSOR}")
set(CPACK_DEBIAN_PACKAGE_SECTION "net")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
include(CPack)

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
