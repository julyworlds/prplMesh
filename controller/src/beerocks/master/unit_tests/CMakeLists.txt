# SPDX-License-Identifier: BSD-2-Clause-Patent
#
# SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
#
# This code is subject to the terms of the BSD+Patent license.
# See LICENSE file for more details.

# Roaming decision tests. They only need the roaming policy module, so they
# also build on their own (fetching googletest):
#   cmake -S controller/src/beerocks/master/unit_tests -B /tmp/rp && \
#   cmake --build /tmp/rp && /tmp/rp/roaming_policy_test

cmake_minimum_required(VERSION 3.14)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(roaming_policy_test CXX)
    set(CMAKE_CXX_STANDARD 14)
    include(FetchContent)
    FetchContent_Declare(googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.tar.gz)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)
    enable_testing()
elseif(NOT BUILD_TESTS)
    return()
else()
    project(roaming_policy_test VERSION ${prplmesh_VERSION})
endif()

add_executable(roaming_policy_test
    ${CMAKE_CURRENT_LIST_DIR}/roaming_policy_test.cpp
    ${CMAKE_CURRENT_LIST_DIR}/probe_rssi_cache_test.cpp
    ${CMAKE_CURRENT_LIST_DIR}/wifi_persist_test.cpp
    ${CMAKE_CURRENT_LIST_DIR}/agent_capabilities_test.cpp
    ${CMAKE_CURRENT_LIST_DIR}/beacon_metrics_parser_test.cpp
    ${CMAKE_CURRENT_LIST_DIR}/station_list_test.cpp
    ${CMAKE_CURRENT_LIST_DIR}/ieee1905_discovery_test.cpp
    ${CMAKE_CURRENT_LIST_DIR}/hostapd_sta_flags_test.cpp
    ${CMAKE_CURRENT_LIST_DIR}/radiotap_signal_test.cpp
    ${CMAKE_CURRENT_LIST_DIR}/capture_policy_test.cpp
    ${CMAKE_CURRENT_LIST_DIR}/arp_request_test.cpp
    ${CMAKE_CURRENT_LIST_DIR}/dnsmasq_leases_test.cpp
    ${CMAKE_CURRENT_LIST_DIR}/../../../../../framework/platform/bpl/common/uci/wifi_persist.cpp
    ${CMAKE_CURRENT_LIST_DIR}/../roaming_policy.cpp
)
target_include_directories(roaming_policy_test PRIVATE ${CMAKE_CURRENT_LIST_DIR}/..
    ${CMAKE_CURRENT_LIST_DIR}/../../../../../common/beerocks/bwl/nl80211
    ${CMAKE_CURRENT_LIST_DIR}/../../../../../framework/platform/bpl/common/uci
    ${CMAKE_CURRENT_LIST_DIR}/../../../../../framework/platform/bpl/dhcp/uci)
target_link_libraries(roaming_policy_test gtest_main)
add_test(NAME roaming_policy_test COMMAND $<TARGET_FILE:roaming_policy_test>)
