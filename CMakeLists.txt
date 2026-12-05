cmake_minimum_required(VERSION 3.12)
cmake_policy(VERSION 3.12)
include(cmake/multiap-helpers.cmake)
project(prplmesh
        LANGUAGES C CXX
        VERSION ${prplmesh_VERSION})

if(NOT DEFINED TARGET_PLATFORM)
    set(TARGET_PLATFORM "linux")
endif()

## Function to generate defines for ODLs
function(process_root_dm ROOT_DM_VAR ROOT_DM_LITERAL_VAR ROOT_DM_HEADER_VAR ROOT_DM_FOOTER_VAR)
    string(REPLACE "." "\\." literal ${${ROOT_DM_VAR}})
    set(${ROOT_DM_HEADER_VAR} "")
    set(${ROOT_DM_FOOTER_VAR} "")

    string(REPLACE "." ";" ROOT_DM_SPLIT ${${ROOT_DM_VAR}})
    
    set(indent "")
    set(header "")
    set(footer "")

    foreach(object IN LISTS ROOT_DM_SPLIT)
        set(header "${header}${indent}%persistent object ${object} {\n")
        set(footer "}\n${footer}")
        set(indent "    ${indent}")
    endforeach()

    set(${ROOT_DM_LITERAL_VAR} "${literal}" PARENT_SCOPE)
    set(${ROOT_DM_HEADER_VAR} "${header}" PARENT_SCOPE)
    set(${ROOT_DM_FOOTER_VAR} "${footer}" PARENT_SCOPE)
endfunction()

## Device.WiFi.DataElements
if (NOT DEFINED DATAELEMENTS_ROOT_DM)
    set(DATAELEMENTS_ROOT_DM "Device.WiFi.DataElements")
endif()

## PrplMesh Controller datamodel root path
if (NOT DEFINED CONTROLLER_ROOT_DM)
    set(CONTROLLER_ROOT_DM "X_PRPLWARE-COM_Controller")
endif()

## PrplMesh Controller IEEE1905 root path
if (NOT DEFINED IEEE1905_ROOT_DM)
    set(IEEE1905_ROOT_DM "IEEE1905")
endif()

## PrplMesh Agent datamodel root path
if (NOT DEFINED AGENT_ROOT_DM)
    set(AGENT_ROOT_DM "X_PRPLWARE-COM_Agent")
endif()

add_definitions(-DDATAELEMENTS_ROOT_DM="${DATAELEMENTS_ROOT_DM}")
add_definitions(-DCONTROLLER_ROOT_DM="${CONTROLLER_ROOT_DM}")
add_definitions(-DIEEE1905_ROOT_DM="${IEEE1905_ROOT_DM}")
add_definitions(-DAGENT_ROOT_DM="${AGENT_ROOT_DM}")


process_root_dm(DATAELEMENTS_ROOT_DM DATAELEMENTS_ROOT_DM_literal DATAELEMENTS_ROOT_DM_Header DATAELEMENTS_ROOT_DM_Footer)
process_root_dm(CONTROLLER_ROOT_DM CONTROLLER_ROOT_DM_literal CONTROLLER_ROOT_DM_Header CONTROLLER_ROOT_DM_Footer)
process_root_dm(IEEE1905_ROOT_DM IEEE1905_ROOT_DM_literal IEEE1905_ROOT_DM_Header IEEE1905_ROOT_DM_Footer)
process_root_dm(AGENT_ROOT_DM AGENT_ROOT_DM_literal AGENT_ROOT_DM_Header AGENT_ROOT_DM_Footer)


## Build options

option (BUILD_AGENT "Build EasyMesh agent" ON)
option (BUILD_CONTROLLER "Build EasyMesh controller" ON)

option(BUILD_SHARED_LIBS "Build shared libraries (.so) instead of static ones (.a)" ON)
option (ENABLE_NBAPI "Build the northbound (high-level) API" ON)
option (ENABLE_VBSS "Build with Virtual BSS support" ON)

option(USE_PRPLMESH_WHM "Use prplMesh Wireless Hardware Manager" ON)
option(PRPLMESH_STOCK_OPENWRT_UCI "Build against stock OpenWrt UCI/ubus without Ambiorix or WHM" OFF)

option (ENABLE_BEEROCKS_CLI "Build beerocks CLI" ON)
option (ENABLE_PRPLMESH_CLI "Build prplMesh CLI" ON)

## Generic checks and defaults

include(FindPkgConfig)
include(GNUInstallDirs)

# Add global project cmake modules path
list(INSERT CMAKE_MODULE_PATH 0 ${CMAKE_CURRENT_SOURCE_DIR}/cmake)

if (CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
    set (CMAKE_INSTALL_PREFIX "${CMAKE_BINARY_DIR}/install" CACHE PATH "default install path" FORCE)
endif()

# Update output directories for easy deployment
set(CMAKE_MULTIAP_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/out)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_MULTIAP_OUTPUT_DIRECTORY}/lib)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_MULTIAP_OUTPUT_DIRECTORY}/bin)

message(STATUS "CMAKE_FIND_ROOT_PATH - ${CMAKE_FIND_ROOT_PATH}")
message(STATUS "CMAKE_INSTALL_PREFIX - ${CMAKE_INSTALL_PREFIX}")
message(STATUS "CMAKE_MODULE_PATH - ${CMAKE_MODULE_PATH}")
message(STATUS "CMAKE_PREFIX_PATH - ${CMAKE_PREFIX_PATH}")
message(STATUS "CMAKE_MULTIAP_OUTPUT_DIRECTORY - ${CMAKE_MULTIAP_OUTPUT_DIRECTORY}")

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "Release")
endif()

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON) # Do not fall back to C++98

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(CMAKE_BUILD_TYPE STREQUAL "Release")
  # When compiling with openWrt, FORTIFY_SOURCE=1 always gets added.
  # Since we anyway use FORTIFY_SOURCE=2 and it cannot be set two times
  # with a different value, we remove the one set externally, and add our own
  string(REGEX REPLACE "-D_FORTIFY_SOURCE=[0-9]" "" CMAKE_C_FLAGS "${CMAKE_C_FLAGS}")
  string(REGEX REPLACE "-D_FORTIFY_SOURCE=[0-9]" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
  string(REGEX REPLACE "-D_FORTIFY_SOURCE=[0-9]" "" CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE}")
  string(REGEX REPLACE "-D_FORTIFY_SOURCE=[0-9]" "" CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")
  add_definitions("-D_FORTIFY_SOURCE=2")
endif()

# Default Compiler flags
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Werror -pthread -Wno-comment -Wno-unused-parameter -Wno-missing-field-initializers -fno-exceptions")
option(PRPLMESH_OPTIMIZE_SIZE "Optimize for size instead of speed (embedded targets)" OFF)
if(PRPLMESH_OPTIMIZE_SIZE)
  set(PRPLMESH_OPT_FLAGS "-Os -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables")
else()
  set(PRPLMESH_OPT_FLAGS "-g1 -O2")
endif()
set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} ${PRPLMESH_OPT_FLAGS} -Wformat -Wformat-security -fPIC -fPIE -fno-exceptions")

# Compiler specific flags
if(CMAKE_CXX_COMPILER_VERSION VERSION_GREATER 9.1)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wno-address-of-packed-member")
    set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -fstack-protector-strong")
else()
    set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -fstack-protector")
endif()

# Release flags
set(CMAKE_CXX_FLAGS "${CMAKE_C_FLAGS} ${CMAKE_CXX_FLAGS}")
set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE} ${CMAKE_C_FLAGS_RELEASE}")
if(PRPLMESH_OPTIMIZE_SIZE)
  set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE} -fvisibility-inlines-hidden")
  set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,--gc-sections -Wl,--as-needed")
  set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,--gc-sections -Wl,--as-needed")
endif()

# Linker Options
# - Setting the "rpath-link" linker variable to help the linker resolve secondery dependecies
#   (Libraries that are not directly referenced by the executable, but a linked library)
# - Setting "rpath" linker to add the cmake installed library folder to the linker search path
#   (Removes the need to set LD_LIBRARY_PATH manually when installing to a none standard location)
SET(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,-rpath-link=${PLATFORM_STAGING_DIR}/usr/lib")

if (CMAKE_BUILD_TYPE STREQUAL "Release")
    SET(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -z noexecstack -z relro -z now -pie")
endif()

list (FIND CMAKE_PLATFORM_IMPLICIT_LINK_DIRECTORIES "${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_LIBDIR}" isSystemDir)
if ("${isSystemDir}" STREQUAL "-1")
    # Make the executables relocatable
    set(CMAKE_INSTALL_RPATH "\$ORIGIN/../${CMAKE_INSTALL_LIBDIR}")
endif ("${isSystemDir}" STREQUAL "-1")
set (CMAKE_INSTALL_RPATH_USE_LINK_PATH TRUE)

set(INSTALL_PATH "/opt/prplmesh" CACHE PATH "prplMesh installation directory")
set(TMP_PATH "/tmp/beerocks")

if(TARGET_PLATFORM STREQUAL "linux")
    set(INSTALL_PATH "${CMAKE_INSTALL_PREFIX}")
endif()

# Default values
set(BEEROCKS_REPEATER_MODE 0)
set(BEEROCKS_MONITOR_POLLING_RATE_MSEC 250)

# Platform specific flags
if (TARGET_PLATFORM STREQUAL "openwrt")

    # The monitor polls the radio and station statistics over nl80211 at this
    # rate: 250 ms woke each radio's monitor about 30 times a second for
    # nothing (clients' metrics go to the controller every 15 s), as on the
    # other production platforms.
    set(BEEROCKS_MONITOR_POLLING_RATE_MSEC 1000)

    option(PRPLMESH_DM_MAPPER "prplMesh DataModel Mapper package enabled" OFF)
    if(PRPLMESH_DM_MAPPER)
        message(STATUS "Enable DM mapper related configuration for Controller and Agent")
        set(INCLUDE_DM_MAPPER_CONFIG "include \"dm_mapper_cfg.odl\";")
    endif()

    option(ENABLE_IEEE1905_USP "Publish IEEE1905 data model on USP" ON)
    if(ENABLE_IEEE1905_USP)
        message(STATUS "Enable IEEE1905 USP related configuration")
        set(INCLUDE_IEEE1905_USP_CONFIG "include \"ieee1905_usp_cfg.odl\";")
    endif()

    if (TARGET_PLATFORM_TYPE STREQUAL "ugw")
        add_definitions(-DBEEROCKS_UGW)
        list(APPEND FEATURES "FEATURE_PRE_ASSOCIATION_STEERING")
        add_definitions(-DFEATURE_PRE_ASSOCIATION_STEERING)
        set(BEEROCKS_BH_WIRE_IFACE "eth0_1" CACHE STRING "Backhaul wire iface")
        set(BEEROCKS_REPEATER_MODE 1)
        set(BEEROCKS_MONITOR_POLLING_RATE_MSEC 1000)
    elseif (TARGET_PLATFORM_TYPE STREQUAL "freedom")
        set(BEEROCKS_BH_WIRE_IFACE "lan1" CACHE STRING "Backhaul wire iface")
        set(BEEROCKS_WLAN2_IFACE "wlan1")
        set(BEEROCKS_WLAN2_STEERING_VAPS "wlan1.0")
    else()
        set(BEEROCKS_BH_WIRE_IFACE "lan0" CACHE STRING "Backhaul wire iface")
        set(BEEROCKS_WLAN2_IFACE "wlan1")
        set(BEEROCKS_WLAN2_STEERING_VAPS "wlan1.0")
    endif()
elseif (TARGET_PLATFORM STREQUAL "rdkb")
    add_definitions(-DBEEROCKS_RDKB)
    list(APPEND FEATURES "FEATURE_PRE_ASSOCIATION_STEERING")
    add_definitions(-DFEATURE_PRE_ASSOCIATION_STEERING)
    set(BEEROCKS_BRIDGE_IFACE  "brlan0" CACHE STRING "LAN bridge")
    set(BEEROCKS_BH_WIRE_IFACE "nsgmii0" CACHE STRING "Backhaul wire iface")
    # Disable fronthaul wired ports
    set(BEEROCKS_FH_WIRE_IFACE "" CACHE STRING "Fronthaul wire iface")
    # Disable file and enable syslog logging
    set(BEEROCKS_LOG_FILES_ENABLED "false" CACHE STRING "Write prplMesh logs into files")
    set(BEEROCKS_LOG_SYSLOG_ENABLED "true" CACHE STRING "Send logs to syslog")
    set(BEEROCKS_LOG_FILES_AUTO_ROLL "false" CACHE STRING "Auto rollback prplMesh logs")
    set(BEEROCKS_LOG_FILES_PATH "/rdklogs/logs" CACHE PATH "prplMesh logs directory")
    set(BEEROCKS_LOG_FILES_SUFFIX ".txt.0" CACHE STRING "prplMesh logs filenames suffix")
    set(BEEROCKS_MONITOR_POLLING_RATE_MSEC 1000)
    set(CMAKE_SKIP_RPATH TRUE)
elseif (TARGET_PLATFORM STREQUAL "linux")
    add_definitions(-DBEEROCKS_LINUX)
    set(BEEROCKS_BH_WIRE_IFACE "eth1" CACHE STRING "Backhaul wire iface")
endif()

if (TARGET_PLATFORM_TYPE STREQUAL "turris-omnia")
    add_compile_definitions(MISALIGNED_DWORD_ACCESS_NEEDS_SPECIAL_HANDLING)
endif()

# Default values - cached (are set only if not previously set)
set(BEEROCKS_WLAN1_IFACE   "wlan0" CACHE STRING "1st WLAN iface")
set(BEEROCKS_WLAN2_IFACE   "wlan2" CACHE STRING "2nd WLAN iface")
set(BEEROCKS_WLAN3_IFACE   "wlan4" CACHE STRING "3rd WLAN iface")
set(BEEROCKS_BRIDGE_IFACE  "br-lan" CACHE STRING "LAN bridge")
set(BEEROCKS_BH_WIRE_IFACE "eth1" CACHE STRING "Backhaul wire iface")

# Logging configuration - cached (are set only if not previously set)
set(BEEROCKS_LOG_FILES_ENABLED   "false" CACHE STRING "Write prplMesh logs into files")
set(BEEROCKS_LOG_FILES_PATH      "/var/log/prplmesh" CACHE PATH "prplMesh logs directory")
set(BEEROCKS_LOG_FILES_SUFFIX    ".log" CACHE STRING "prplMesh logs filenames suffix")
set(BEEROCKS_LOG_FILES_AUTO_ROLL "true" CACHE STRING "Auto rollback prplMesh logs")
set(BEEROCKS_LOG_STDOUT_ENABLED  "false" CACHE STRING "Print logs to stdout")
set(BEEROCKS_LOG_SYSLOG_ENABLED  "true" CACHE STRING "Send logs to syslog")
#full ascending list: trace, debug, info, warning, error, fatal
set(BEEROCKS_SYSLOG_LEVEL_LIST   "error,info,warning,fatal" CACHE STRING "Syslog level list")
if (TARGET_PLATFORM STREQUAL "linux")
    set(BEEROCKS_CONTROLLER_LOG_SIZE "30000000" CACHE STRING "Max controller log size")
    set(BEEROCKS_AGENT_LOG_SIZE "2000000" CACHE STRING "Max agent log size")
else()
    set(BEEROCKS_CONTROLLER_LOG_SIZE "1000000" CACHE STRING "Max controller log size")
    set(BEEROCKS_AGENT_LOG_SIZE "1000000" CACHE STRING "Max agent log size")
endif()

# Test support
option(BUILD_TESTS "build multiap unit tests" OFF)
if (BUILD_TESTS)
    enable_testing()
    message(STATUS "Tests are enabled")

    # Compile GoogleTest statically (so we don't have to install libraries)
    set(BUILD_SHARED_LIBS_SAVED "${BUILD_SHARED_LIBS}")
    set(BUILD_SHARED_LIBS OFF)

    # GoogleTest
    # https://github.com/google/googletest/blob/master/googletest/README.md#incorporating-into-an-existing-cmake-project
    include(cmake/googletest.cmake)

    # Revert it
    set(BUILD_SHARED_LIBS "${BUILD_SHARED_LIBS_SAVED}")
endif()

# Code coverage analysis support
option(COVERAGE "add run-time instrumentation for test coverage analysis" OFF)
if (COVERAGE)
    message(STATUS "Coverage support is enabled")
else()
    message(STATUS "Coverage support is not enabled")
endif()

add_definitions(-DBEEROCKS_VERSION="${prplmesh_VERSION}")
add_definitions(-DBEEROCKS_BUILD_DATE="${BUILD_DATE}")
add_definitions(-DBEEROCKS_REVISION="${PRPLMESH_REVISION}")

## Documentation

add_subdirectory(documentation)

## Programs

# PRPLMESH_MULTICALL builds the programs as one binary, "prplmesh", for
# targets with little flash: the code they share (tlvf, bcl, bwl, ...) is in
# the image once, and with static libraries the symbol tables of the shared
# libraries are gone. The main() of each program is renamed; the binary runs
# the program it is started as, and the programs are installed as symlinks
# to it.
option(PRPLMESH_MULTICALL "Build the programs as one binary" OFF)
if (PRPLMESH_MULTICALL AND (BUILD_SHARED_LIBS OR BUILD_CONTROLLER OR USE_PRPLMESH_WHM))
    message(FATAL_ERROR "PRPLMESH_MULTICALL needs BUILD_SHARED_LIBS, BUILD_CONTROLLER and USE_PRPLMESH_WHM off")
endif()

# prplmesh_program(<name> <main source> [<other sources>...])
# A program: an executable, or with PRPLMESH_MULTICALL a part of "prplmesh".
# Installs it; link it as an executable target (target_link_libraries).
function(prplmesh_program name main_source)
    set(sources ${ARGN})
    list(REMOVE_ITEM sources ${main_source})
    if (PRPLMESH_MULTICALL)
        add_library(${name} OBJECT ${main_source} ${sources})
        string(MAKE_C_IDENTIFIER "prplmesh_main_${name}" entry)
        set_source_files_properties(${main_source} PROPERTIES COMPILE_DEFINITIONS "main=${entry}")
        set_property(GLOBAL APPEND PROPERTY PRPLMESH_PROGRAMS ${name})
    else()
        add_executable(${name} ${main_source} ${sources})
        install(TARGETS ${name} DESTINATION ${CMAKE_INSTALL_BINDIR})
    endif()
endfunction()

## Components

add_subdirectory(framework)
add_subdirectory(common)
if (BUILD_AGENT)
    add_subdirectory(agent)
    add_subdirectory(vendor_message)
endif()
if (BUILD_CONTROLLER)
    add_subdirectory(controller)
endif()

if (PRPLMESH_MULTICALL)
    get_property(programs GLOBAL PROPERTY PRPLMESH_PROGRAMS)
    set(declarations "")
    set(table "")
    foreach(program ${programs})
        string(MAKE_C_IDENTIFIER "prplmesh_main_${program}" entry)
        string(APPEND declarations "int ${entry}(int argc, char *argv[]);\n")
        string(APPEND table "    {\"${program}\", ${entry}},\n")
    endforeach()
    file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/prplmesh_multicall.cpp
"// Generated by CMakeLists.txt (PRPLMESH_MULTICALL)
#include <cstdio>
#include <cstring>

${declarations}
static const struct {
    const char *name;
    int (*main)(int argc, char *argv[]);
} programs[] = {
${table}};

int main(int argc, char *argv[])
{
    const char *name = std::strrchr(argv[0], '/');
    name             = name ? name + 1 : argv[0];
    for (const auto &program : programs) {
        if (!std::strcmp(name, program.name)) {
            return program.main(argc, argv);
        }
    }
    std::fprintf(stderr, \"prplmesh: unknown program %s, start it as one of:\", name);
    for (const auto &program : programs) {
        std::fprintf(stderr, \" %s\", program.name);
    }
    std::fprintf(stderr, \"\\n\");
    return 1;
}
")
    add_executable(prplmesh ${CMAKE_CURRENT_BINARY_DIR}/prplmesh_multicall.cpp)
    set_target_properties(prplmesh PROPERTIES LINK_FLAGS "-Wl,-z,defs")
    target_link_libraries(prplmesh ${programs})
    install(TARGETS prplmesh DESTINATION ${CMAKE_INSTALL_BINDIR})
    foreach(program ${programs})
        install(CODE "file(CREATE_LINK prplmesh \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_BINDIR}/${program}\" SYMBOLIC)")
    endforeach()
endif()

## Version
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/version.in"
    "${CMAKE_CURRENT_BINARY_DIR}/version"
)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/version DESTINATION config)
file(COPY ${CMAKE_CURRENT_BINARY_DIR}/version DESTINATION "${CMAKE_MULTIAP_OUTPUT_DIRECTORY}/config")

## ACL file path in the final prplOS image
set(ACL_DIR /etc/acl/admin)

if (BUILD_CONTROLLER AND ENABLE_NBAPI)
    configure_file(
        "${CMAKE_CURRENT_SOURCE_DIR}/acl/admin/prplmesh.json.in"
        "${CMAKE_CURRENT_BINARY_DIR}/prplmesh.json"
    )

    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/prplmesh.json DESTINATION ${ACL_DIR})
endif()
