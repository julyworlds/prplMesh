/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2016-2020 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifdef ENABLE_NBAPI
#include <memory>
namespace beerocks::nbapi {
class Amxrt;
}
// to guarantee the Amxrt destructor, which destory a connections list,
// be called after AmbiorixImpl/AmbiorixConnection etc, which
// destory one entry in that list.
static std::shared_ptr<beerocks::nbapi::Amxrt> guarantee = nullptr;
#endif

#include "agent_db.h"
#include "backhaul_manager/backhaul_manager.h"
#include "platform_manager/platform_manager.h"
#include "son_slave_thread.h"

#include <algorithm>
#include <iterator>

#include <bcl/beerocks_cmdu_server_factory.h>
#include <bcl/beerocks_config_file.h>
#include <bcl/beerocks_event_loop_impl.h>
#include <bcl/beerocks_logging.h>
#include <bcl/beerocks_timer_factory_impl.h>
#include <bcl/beerocks_timer_manager_impl.h>
#include <bcl/beerocks_utils.h>
#include <bcl/beerocks_version.h>
#include <bcl/network/network_utils.h>
#include <mapf/common/utils.h>

#include <bpl/bpl_cfg.h>

#include <easylogging++.h>

#ifdef ENABLE_NBAPI

#include "ambiorix_impl.h"
#include "nbapi/on_action.h"

#ifndef AGENT_DATAMODEL_PATH
#define AGENT_DATAMODEL_PATH "config/agent/odl/slave_config.odl"
#endif // AGENT_DATAMODEL_PATH

#endif

#include "ambiorix_dummy.h"

// Do not use this macro anywhere else in ire process
// It should only be there in one place in each executable module
BEEROCKS_INIT_BEEROCKS_VERSION

static bool g_running = true;
static int s_signal   = 0;

// Pointer to logger instance
static std::vector<std::shared_ptr<beerocks::logging>> g_loggers;

static void handle_signal()
{
    if (!s_signal)
        return;

    switch (s_signal) {

    // Terminate
    case SIGTERM:
    case SIGINT:
        LOG(INFO) << "Caught signal '" << strsignal(s_signal) << "' Exiting...";
        g_running = false;
        break;

    // Roll log file
    case SIGUSR1: {

        for (auto &logger : g_loggers) {
            CLOG(INFO, logger->get_logger_id()) << "LOG Roll Signal!";
            logger->apply_settings();
            CLOG(INFO, logger->get_logger_id()) << "--- Start of file after roll ---";
        }
        break;
    }
#ifdef ENABLE_NBAPI
    // Handle SIGALRM signal indicating that one of amxp's timers is expired.
    case SIGALRM:
        LOG(INFO) << "LOG amxp Tik tak!";
        amxp_timers_calculate();
        amxp_timers_check();
        break;
#endif //ENABLE_NBAPI
    default:
        LOG(WARNING) << "Unhandled Signal: '" << strsignal(s_signal) << "' Ignoring...";
        break;
    }

    s_signal = 0;
}

static void init_signals()
{
    // Signal handler function
    auto signal_handler = [](int signum) { s_signal = signum; };

    struct sigaction sigterm_action;
    sigterm_action.sa_handler = signal_handler;
    sigemptyset(&sigterm_action.sa_mask);
    sigterm_action.sa_flags = 0;
    sigaction(SIGTERM, &sigterm_action, NULL);

    struct sigaction sigint_action;
    sigint_action.sa_handler = signal_handler;
    sigemptyset(&sigint_action.sa_mask);
    sigint_action.sa_flags = 0;
    sigaction(SIGINT, &sigint_action, NULL);

    struct sigaction sigusr1_action;
    sigusr1_action.sa_handler = signal_handler;
    sigemptyset(&sigusr1_action.sa_mask);
    sigusr1_action.sa_flags = 0;
    sigaction(SIGUSR1, &sigusr1_action, NULL);

#ifdef ENABLE_NBAPI
    struct sigaction sigalrm_action;
    sigalrm_action.sa_handler = signal_handler;
    sigemptyset(&sigalrm_action.sa_mask);
    sigalrm_action.sa_flags = 0;
    sigaction(SIGALRM, &sigalrm_action, NULL);
#endif //ENABLE_NBAPI
}

static bool parse_arguments(int argc, char *argv[])
{
    int opt;
    while ((opt = getopt(argc, argv, "q:")) != -1) {
        switch (opt) {
        case 'q': // query platform: is_master, is_gateway, is_onboarding
        {
            std::string request{optarg};
            std::cout << std::endl
                      << request << "=" << beerocks::PlatformManager::query_db(request)
                      << std::endl;
            exit(0);
        }
        case '?': {
            return false;
        }
        }
    }
    return true;
}

/*
 * Return physical non-WLAN interfaces that are members of the prplMesh bridge.
 */
static std::vector<std::string> get_auto_wired_backhaul_candidates(const std::string &bridge_iface)
{
    auto bridge_ifaces =
        beerocks::net::network_utils::linux_get_iface_list_from_bridge(bridge_iface);
    auto lan_ifaces = beerocks::net::network_utils::linux_get_lan_interfaces();

    std::sort(bridge_ifaces.begin(), bridge_ifaces.end());
    std::sort(lan_ifaces.begin(), lan_ifaces.end());

    std::vector<std::string> candidates;
    std::set_intersection(bridge_ifaces.begin(), bridge_ifaces.end(), lan_ifaces.begin(),
                          lan_ifaces.end(), std::back_inserter(candidates));

    return candidates;
}

static std::string get_sta_iface_from_hostap_iface(const std::string &hostap_iface)
{
    // read the sta_iface from bpl and verify it is available
    std::string sta_iface;
    if (beerocks::bpl::cfg_get_sta_iface(hostap_iface, sta_iface) < 0) {
        LOG(ERROR) << "failed to read sta_iface for slave ";
        return std::string();
    } else {
        if (!beerocks::net::network_utils::linux_iface_exists(sta_iface)) {
            LOG(DEBUG) << "sta iface " << sta_iface << " does not exist, clearing it from config";
            sta_iface.clear();
        }
    }
    return sta_iface;
}

static bool
parse_unsupported_profile_disallow_policy(const std::string &config_value,
                                          beerocks::eUnsupportedProfileDisallowPolicy &policy)
{
    const std::string trimmed_value = beerocks::string_utils::trimmed_substr(config_value);
    if (trimmed_value.empty()) {
        policy = beerocks::eUnsupportedProfileDisallowPolicy::NO_OVERRIDE;
        return true;
    }

    if (trimmed_value.size() != 1 || trimmed_value[0] < '0' || trimmed_value[0] > '2') {
        return false;
    }

    const auto value = static_cast<uint8_t>(trimmed_value[0] - '0');
    return beerocks::unsupported_profile_disallow_policy_from_config_value(value, policy);
}

static void fill_son_slave_config(const beerocks::config_file::sConfigSlave &beerocks_slave_conf,
                                  beerocks::slave_thread::sAgentConfig &agent_conf,
                                  const std::unordered_map<int, std::string> &interfaces_map)
{
    agent_conf.temp_path = beerocks_slave_conf.temp_path;
    agent_conf.vendor    = beerocks_slave_conf.vendor;
    agent_conf.model     = beerocks_slave_conf.model;
    agent_conf.ucc_listener_port =
        (!beerocks_slave_conf.ucc_listener_port.empty())
            ? beerocks::string_utils::stoi(beerocks_slave_conf.ucc_listener_port)
            : static_cast<uint16_t>(beerocks::eGlobals::UCC_LISTENER_PORT);
    agent_conf.bridge_iface             = beerocks_slave_conf.bridge_iface;
    agent_conf.backhaul_preferred_bssid = beerocks_slave_conf.backhaul_preferred_bssid;

    // disable stopping on failure initially. Later on, it will be read from BPL as part of
    // cACTION_PLATFORM_SON_SLAVE_REGISTER_RESPONSE
    agent_conf.stop_on_failure_attempts = 0;

    for (const auto &iface_element : interfaces_map) {
        auto fronthaul_num    = iface_element.first;
        auto &fronthaul_iface = iface_element.second;

        // Fill configuration
        agent_conf.radios[fronthaul_iface].enable_repeater_mode =
            beerocks_slave_conf.enable_repeater_mode[fronthaul_num] == "1";
        agent_conf.radios[fronthaul_iface].hostap_iface_type =
            beerocks::utils::get_iface_type_from_string(
                beerocks_slave_conf.hostap_iface_type[fronthaul_num]);
        agent_conf.radios[fronthaul_iface].hostap_ant_gain =
            (!beerocks_slave_conf.hostap_ant_gain[fronthaul_num].empty())
                ? beerocks::string_utils::stoi(beerocks_slave_conf.hostap_ant_gain[fronthaul_num])
                : 0;
        agent_conf.radios[fronthaul_iface].backhaul_wireless_iface =
            get_sta_iface_from_hostap_iface(fronthaul_iface);
        agent_conf.radios[fronthaul_iface].backhaul_wireless_iface_filter_low =
            (!beerocks_slave_conf.sta_iface_filter_low[fronthaul_num].empty())
                ? beerocks::string_utils::stoi(
                      beerocks_slave_conf.sta_iface_filter_low[fronthaul_num])
                : 0;
    }

    auto db = beerocks::AgentDB::get();

    db->device_conf.operating_system = beerocks::os_utils::get_os_name();
    db->em_handle_third_party        = beerocks_slave_conf.em_handle_third_party;

    if (!beerocks::bpl::get_friendly_name(db->device_conf.device_friendly_name)) {
        db->device_conf.device_friendly_name.clear();
    }
    if (!beerocks::bpl::get_manufacturer(db->device_conf.device_manufacturer)) {
        db->device_conf.device_manufacturer.clear();
    }
    if (!beerocks::bpl::get_model_name(db->device_conf.device_model_name)) {
        db->device_conf.device_model_name.clear();
    }

    //Get the Serial number of the device and current running software version
    //using Ambiorix dm.
    beerocks::bpl::get_software_version(db->device_conf.software_version);
    beerocks::bpl::get_serial_number(db->device_conf.device_serial_number);
}

static std::shared_ptr<beerocks::logging>
init_logger(const std::string &file_name, const beerocks::config_file::SConfigLog &log_config,
            int argc, char **argv, const std::string &logger_id = std::string())
{
    auto logger = std::make_shared<beerocks::logging>(file_name, log_config, logger_id);
    if (!logger) {
        std::cout << "Failed to allocated logger to " << file_name;
        return std::shared_ptr<beerocks::logging>();
    }
    logger->apply_settings();
    CLOG(INFO, logger->get_logger_id())
        << std::endl
        << "Running " << file_name << " Version " << BEEROCKS_VERSION << " Build date "
        << BEEROCKS_BUILD_DATE << std::endl
        << std::endl;
    beerocks::version::log_version(argc, argv, logger->get_logger_id());

    // Redirect stdout / stderr to file
    if (logger->get_log_files_enabled()) {
        beerocks::os_utils::redirect_console_std(log_config.files_path + file_name + "_std.log");
    }

    return logger;
}

static int system_hang_test(const beerocks::config_file::sConfigSlave &beerocks_slave_conf,
                            int argc, char *argv[])
{
    std::string name = std::string("system_hang_test");

    // Init logger
    auto logger = init_logger(name, beerocks_slave_conf.sLog, argc, argv);
    if (!logger) {
        return 1;
    }

    // Write pid file
    beerocks::os_utils::write_pid_file(beerocks_slave_conf.temp_path, name);
    std::string pid_file_path = beerocks_slave_conf.temp_path + "pid/" + name; // for file touching

    // Initialize timers
    auto touch_time_stamp_timeout = std::chrono::steady_clock::now();
    auto error_time_stamp_timeout = std::chrono::steady_clock::now();

    int pid = getpid();

    while (g_running) {
        // Handle signals
        if (s_signal) {
            handle_signal();
            continue;
        }
        if (std::chrono::steady_clock::now() > touch_time_stamp_timeout) {
            LOG(INFO) << "system_hang_test, pid=" << pid;
            beerocks::os_utils::touch_pid_file(pid_file_path);
            touch_time_stamp_timeout =
                std::chrono::steady_clock::now() +
                std::chrono::seconds(beerocks::TOUCH_PID_TIMEOUT_SECONDS) / 4;

            auto err_time_diff = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - error_time_stamp_timeout)
                                     .count();
            if (err_time_diff > ((1000 * beerocks::TOUCH_PID_TIMEOUT_SECONDS) / 2)) {
                LOG(ERROR) << int(err_time_diff)
                           << " msec have passed between the two last prints!";
            }
            error_time_stamp_timeout = std::chrono::steady_clock::now();
        }
        UTILS_SLEEP_MSEC(100);
    }

    return 0;
}

static std::shared_ptr<beerocks::slave_thread>
start_agent_thread(const std::unordered_map<int, std::string> &interfaces_map,
                   const beerocks::config_file::sConfigSlave &beerocks_slave_conf, int argc,
                   char *argv[])
{
    std::string base_agent_name(BEEROCKS_AGENT);

    // Init logger
    auto logger =
        init_logger(base_agent_name, beerocks_slave_conf.sLog, argc, argv, base_agent_name);
    if (!logger) {
        return nullptr;
    }
    g_loggers.push_back(logger);

    beerocks::slave_thread::sAgentConfig agent_conf;
    fill_son_slave_config(beerocks_slave_conf, agent_conf, interfaces_map);

    auto son_slave = std::make_shared<beerocks::slave_thread>(agent_conf, *logger);
    if (!son_slave) {
        CLOG(ERROR, logger->get_logger_id()) << "beerocks::slave_thread allocating has failed!";
        return nullptr;
    }

    if (!son_slave->start()) {
        CLOG(ERROR, logger->get_logger_id()) << "son_slave.start() has failed";
        return nullptr;
    }

    return son_slave;
}

static int run_beerocks_slave(beerocks::config_file::sConfigSlave &beerocks_slave_conf,
                              const std::unordered_map<int, std::string> &interfaces_map, int argc,
                              char *argv[])
{
    // Init logger
    auto agent_logger = init_logger(BEEROCKS_BACKHAUL, beerocks_slave_conf.sLog, argc, argv);
    if (!agent_logger) {
        return 1;
    }
    g_loggers.push_back(agent_logger);

    // Write pid file
    beerocks::os_utils::write_pid_file(beerocks_slave_conf.temp_path, BEEROCKS_AGENT);
    std::string pid_file_path =
        beerocks_slave_conf.temp_path + "pid/" + BEEROCKS_AGENT; // for file touching

    std::set<std::string> slave_ap_ifaces;
    for (auto &elm : interfaces_map) {
        if (!elm.second.empty()) {
            slave_ap_ifaces.insert(elm.second);
        }
    }
    // Create application event loop to wait for blocking I/O operations.
    auto event_loop = std::make_shared<beerocks::EventLoopImpl>();
    LOG_IF(!event_loop, FATAL) << "Unable to create event loop!";

    // Create timer factory to create instances of timers.
    auto timer_factory = std::make_shared<beerocks::TimerFactoryImpl>();
    LOG_IF(!timer_factory, FATAL) << "Unable to create timer factory!";

    // Create timer manager to help using application timers.
    auto timer_manager = std::make_shared<beerocks::TimerManagerImpl>(timer_factory, event_loop);
    LOG_IF(!timer_manager, FATAL) << "Unable to create timer manager!";

    // Create UDS address where the server socket will listen for incoming connection requests.
    std::string platform_manager_uds_path =
        beerocks_slave_conf.temp_path + std::string(BEEROCKS_PLATFORM_UDS);
    auto platform_manager_uds_address =
        beerocks::net::UdsAddress::create_instance(platform_manager_uds_path);
    LOG_IF(!platform_manager_uds_address, FATAL)
        << "Unable to create UDS server address for platform manager!";

    // Create server to exchange CMDU messages with clients connected through a UDS socket
    auto platform_manager_cmdu_server =
        beerocks::CmduServerFactory::create_instance(platform_manager_uds_address, event_loop);
    LOG_IF(!platform_manager_cmdu_server, FATAL)
        << "Unable to create CMDU server for platform manager!";

#ifdef ENABLE_NBAPI
    auto amxrt = std::make_shared<beerocks::nbapi::Amxrt>();
    if (auto init = (amxrt->Initialize(argc, argv, nullptr) != 0)) {
        std::cout << "Beerocks Agent Process Failed to initalize the amxrt lib."
                  << "amxrt_config_init returned : " << init << " shutting down!" << std::endl;
        return init;
    }
    guarantee = amxrt;
    (void)guarantee.use_count();
    auto agent_dm_path = mapf::utils::get_install_path() + AGENT_DATAMODEL_PATH;
    auto funcs_list    = prplmesh::agent::actions::get_func_list();
    auto amb_dm_obj    = std::make_shared<beerocks::nbapi::AmbiorixImpl>(
        event_loop, std::vector<beerocks::nbapi::sActionsCallback>(),
        std::vector<beerocks::nbapi::sEvents>(), funcs_list);
    LOG_IF(!amb_dm_obj, FATAL) << "Unable to create Ambiorix!";
    LOG_IF(!amb_dm_obj->init(agent_dm_path), FATAL) << "Unable to init ambiorix object!";
#else
    auto amb_dm_obj = std::make_shared<beerocks::nbapi::AmbiorixDummy>();
#endif //ENABLE_NBAPI

    beerocks::bpl::set_nbapi_dm(amb_dm_obj);

    {
        auto db = beerocks::AgentDB::get();

        // Load and set traffic separation profile-disallow override (see beerocks_agent.conf).
        const auto &policy_cfg =
            beerocks_slave_conf.profile_x_disallow_override_unsupported_configuration;
        beerocks::eUnsupportedProfileDisallowPolicy policy;
        if (!parse_unsupported_profile_disallow_policy(policy_cfg, policy)) {
            LOG(ERROR) << "Invalid profile_x_disallow_override_unsupported_configuration value '"
                       << policy_cfg << "'. Accepted values: 0 (NO_OVERRIDE), 1 "
                       << "(FORCE_DISALLOW_PROFILE1), 2 (FORCE_DISALLOW_PROFILE2)";
            return 1;
        }
        db->device_conf.unsupported_profile_disallow_policy = policy;
        LOG(DEBUG) << "Set profile_x_disallow_override_unsupported_configuration to "
                   << beerocks::unsupported_profile_disallow_policy_to_string(policy)
                   << " (raw=" << policy_cfg << ")";

        auto on_boot_scan = beerocks::string_utils::stoi(beerocks_slave_conf.on_boot_scan);
        db->device_conf.on_boot_scan = on_boot_scan;
        bool send_btm_to_non_11v_sta =
            beerocks::string_utils::stoi(beerocks_slave_conf.send_btm_to_non_11v_sta);
        db->device_conf.send_btm_to_non_11v_sta = send_btm_to_non_11v_sta;

        auto dwell_time = beerocks::string_utils::stoi(beerocks_slave_conf.dwell_time);
        if (dwell_time > 0) {
            db->device_conf.dwell_time = dwell_time;
            LOG(DEBUG) << "Set dwell_time(msec) to: " << dwell_time;
        } else {
            //Setting dwell_time to 0 makes ChannelScanTask use PREFERRED_DWELLTIME_MS
            db->device_conf.dwell_time = 0;
            LOG(DEBUG) << "dwell_time(msec) not configured or invalid value, default value will be "
                          "used (PREFERRED_DWELLTIME_MS)";
        }

        db->device_conf.enable_auto_chansel_handling =
            beerocks_slave_conf.enable_auto_chansel_handling == "1";
        db->init_data_model(amb_dm_obj);

        auto management_mode = beerocks::bpl::cfg_get_management_mode();

        if (management_mode >= 0) {
            db->device_conf.management_mode = management_mode;
        } else {
            LOG(ERROR) << "Failed reading 'management_mode'";
            return false;
        }

        uint32_t m_ap_profile;
        if (!beerocks::bpl::bpl_cfg_get_agent_multi_ap_profile(m_ap_profile)) {
            LOG(ERROR) << "Failed reading 'multi_ap_profile'";
            m_ap_profile = beerocks::bpl::DEFAULT_MULTI_AP_PROFILE;
        }

        // MULTIAP_PROFILE_1_AS_OF_R4 enum value is not in standard, but it is acted as Profile1
        if (static_cast<wfa_map::tlvProfile2MultiApProfile::eMultiApProfile>(m_ap_profile) ==
            wfa_map::tlvProfile2MultiApProfile::eMultiApProfile::MULTIAP_PROFILE_1_AS_OF_R4) {
            db->device_conf.is_multiap_profile_1_as_of_r4 = true;
            db->device_conf.multi_ap_profile =
                wfa_map::tlvProfile2MultiApProfile::eMultiApProfile::MULTIAP_PROFILE_1;
        } else {
            db->device_conf.multi_ap_profile =
                static_cast<wfa_map::tlvProfile2MultiApProfile::eMultiApProfile>(m_ap_profile);
        }

        /*
         * Wired backhaul discovery mode controls how wired backhaul candidates should be discovered.
         *
         * StaticList: use ifaces from BackhaulWireInterface parameter.
         * Auto: automatic wired candidate discovery. BackhaulWireInterface will be ignored
         */
        std::string backhaul_wire_discovery_mode;
        if (!beerocks::bpl::bpl_cfg_get_backhaul_wire_discovery_mode(
                backhaul_wire_discovery_mode)) {
            // Probably we don't need it with current getter implementation.
            // This is mostly a defensive check.
            LOG(WARNING) << "Failed reading 'backhaul_wire_discovery_mode'";
            backhaul_wire_discovery_mode = "StaticList";
        }

        if (backhaul_wire_discovery_mode == "StaticList") {
            db->device_conf.backhaul_wire_discovery_mode =
                beerocks::AgentDB::sDeviceConf::eBackhaulWireDiscoveryMode::StaticList;
            std::string backhaul_wire_iface_list;
            if (!beerocks::bpl::bpl_cfg_get_backhaul_wire_iface(backhaul_wire_iface_list)) {
                LOG(ERROR) << "Failed reading 'backhaul_wire_iface'";
                return false;
            }

            auto wan_iface_names = beerocks::string_utils::str_split(backhaul_wire_iface_list, ',');

            db->ethernet.wan_candidates.clear();
            for (auto &iface_name : wan_iface_names) {
                beerocks::string_utils::trim(iface_name);

                if (iface_name.empty()) {
                    continue;
                }

                db->ethernet.wan_candidates.emplace_back(iface_name);
            }

            // Temporary compatibility selection
            if (!db->ethernet.wan_candidates.empty()) {
                db->ethernet.wan = db->ethernet.wan_candidates.front();
            } else {
                db->ethernet.wan = {};
            }
        } else if (backhaul_wire_discovery_mode == "Auto") {
            db->device_conf.backhaul_wire_discovery_mode =
                beerocks::AgentDB::sDeviceConf::eBackhaulWireDiscoveryMode::Auto;
            auto candidates = get_auto_wired_backhaul_candidates(beerocks_slave_conf.bridge_iface);
            db->ethernet.wan_candidates.clear();

            for (const auto &candidate : candidates) {
                LOG(INFO) << "Wired backhaul iface candidate=" << candidate;
                db->ethernet.wan_candidates.emplace_back(candidate);
            }

            if (db->ethernet.wan_candidates.empty()) {
                LOG(WARNING) << "No auto wired backhaul candidates found";
                db->ethernet.wan = {};
            } else {
                // Temporary compatibility selection
                db->ethernet.wan = db->ethernet.wan_candidates.front();
                LOG(INFO) << "Selected auto wired backhaul iface=" << db->ethernet.wan.iface_name;
            }
        } else {
            LOG(ERROR) << "Invalid backhaul wire discovery mode: " << backhaul_wire_discovery_mode;
            return false;
        }
        // Destroy `db` to unlock it.
    }

    beerocks::PlatformManager platform_manager(beerocks_slave_conf, interfaces_map, *agent_logger,
                                               std::move(platform_manager_cmdu_server),
                                               timer_manager, event_loop);
    // Start platform manager
    LOG_IF(!platform_manager.start(), FATAL) << "Unable to start platform manager!";

    // Read the number of failures allowed before stopping agent from platform configuration
    int stop_on_failure_attempts = beerocks::bpl::cfg_get_stop_on_failure_attempts();

    // The platform manager updates the beerocks_slave_conf.sta_iface in the init stage
    std::set<std::string> slave_sta_ifaces;
    // Check if there is any sta_iface at all:
    LOG_IF(std::end(beerocks_slave_conf.sta_iface) ==
               std::find_if(std::begin(beerocks_slave_conf.sta_iface),
                            std::end(beerocks_slave_conf.sta_iface),
                            [&](const std::string &s) { return !s.empty(); }),
           WARNING)
        << "No slave sta ifaces!";
    for (int slave_num = 0; slave_num < beerocks::MAX_RADIOS_PER_AGENT; slave_num++) {
        if (!beerocks_slave_conf.sta_iface[slave_num].empty()) {
            slave_sta_ifaces.insert(beerocks_slave_conf.sta_iface[slave_num]);
        }
    }

    beerocks::BackhaulManager backhaul_manager(beerocks_slave_conf, slave_ap_ifaces,
                                               slave_sta_ifaces, stop_on_failure_attempts);

    // Start backhaul manager
    LOG_IF(!backhaul_manager.start(), FATAL) << "Unable to start backhaul manager!";

#ifdef ENABLE_NBAPI
    // Provide the auto WPS callback (decides AP vs bSTA internally)
    prplmesh::agent::actions::set_wps_callback(
        [&backhaul_manager]() -> bool { return backhaul_manager.initiate_wps_pbc_auto(); });
#endif //ENABLE_NBAPI

    auto agent = start_agent_thread(interfaces_map, beerocks_slave_conf, argc, argv);
    if (!agent) {
        LOG(ERROR) << "Failed to start Agent thread";
        return 1;
    }

    auto touch_time_stamp_timeout = std::chrono::steady_clock::now();
    while (g_running) {

        // Handle signals
        if (s_signal) {
            handle_signal();
            continue;
        }

        if (std::chrono::steady_clock::now() > touch_time_stamp_timeout) {
            beerocks::os_utils::touch_pid_file(pid_file_path);
            touch_time_stamp_timeout = std::chrono::steady_clock::now() +
                                       std::chrono::seconds(beerocks::TOUCH_PID_TIMEOUT_SECONDS);
        }

        // Check if all son_slave are still running and break on error.
        if (!agent->is_running()) {
            break;
        }

        // Run application event loop and break on error.
        if (event_loop->run() < 0) {
            LOG(ERROR) << "Event loop failure!";
            break;
        }
    }
    agent->stop();

    LOG(DEBUG) << "backhaul_manager.stop()";
    backhaul_manager.stop();

    LOG(DEBUG) << "platform_manager.stop()";
    platform_manager.stop();

    LOG(DEBUG) << "Bye Bye!";

    return 0;
}

/**
 * @brief Removes the residue files from previous agent process instance.
 *
 * @param path Path to where the agent residual file are located.
 * @param file_name Name of the file to be removed if exist.
 */
static void remove_residual_agent_files(const std::string &path, const std::string &file_name)
{
    int pid_out = -1;
    // If the PID not provided by is-pid-running check.
    if (!beerocks::os_utils::read_pid_file(path, file_name, pid_out)) {
        // If the file doesn't exist or failed to read PID from it - do nothing.
        return;
    }

    // There is no error print to prevent false error prints in case of first boot.
    if (pid_out == -1) {
        return;
    }

    for (int index = 1; index <= beerocks::eBeeRocksIfaceIds::IFACE_TOTAL_VAPS; ++index) {
        // Removes a residual wpa_ctrl files of an old PIDs if exists.
        std::stringstream ss;
        ss << "wpa_ctrl_" << pid_out << "-" << index;
        beerocks::os_utils::remove_residual_files(std::string("/tmp/"), ss.str());
    }
}

int main(int argc, char *argv[])
{
    std::cout << "Beerocks Agent Process Start" << std::endl;

    ELPP_INITIALIZE_SYSLOG("prplmesh", 0, LOG_USER);

    init_signals();

    // Check for version query first, handle and exit if requested.
    std::string module_description;
    if (beerocks::version::handle_version_query(argc, argv, module_description)) {
        return 0;
    }
    //get command line options
    if (!parse_arguments(argc, argv)) {
        std::cout << "Usage: " << argv[0] << std::endl;
        return 1;
    }
    // Initialize the BPL (Beerocks Platform Library)
    if (beerocks::bpl::bpl_init() < 0) {
        LOG(ERROR) << "Failed to initialize BPL!";
        return 1;
    }
    // read slave config file
    std::string slave_config_file_path =
        CONF_FILES_WRITABLE_PATH + std::string(BEEROCKS_AGENT) +
        ".conf"; //search first in platform-specific default directory
    beerocks::config_file::sConfigSlave beerocks_slave_conf;
    if (!beerocks::config_file::read_slave_config_file(slave_config_file_path,
                                                       beerocks_slave_conf)) {
        slave_config_file_path = mapf::utils::get_install_path() + "config/" +
                                 std::string(BEEROCKS_AGENT) +
                                 ".conf"; // if not found, search in beerocks path
        if (!beerocks::config_file::read_slave_config_file(slave_config_file_path,
                                                           beerocks_slave_conf)) {
            std::cout << "config file '" << slave_config_file_path << "' args error." << std::endl;
            return 1;
        }
    }

    // Stock OpenWrt can move the wired EasyMesh backhaul between bridges at
    // runtime (for example from the management LAN to a dedicated SSID
    // network).  Keep every agent component on the UCI-selected bridge rather
    // than the static value shipped in beerocks_agent.conf.
    std::string configured_bridge_iface;
    if (beerocks::bpl::bpl_cfg_get_backhaul_wire_iface(configured_bridge_iface) &&
        !configured_bridge_iface.empty()) {
        beerocks_slave_conf.bridge_iface = configured_bridge_iface;
    } else {
        LOG(WARNING) << "Unable to read backhaul_wire_iface; using bridge_iface='"
                     << beerocks_slave_conf.bridge_iface << "' from agent configuration";
    }

    // beerocks system hang tester
    if (beerocks_slave_conf.enable_system_hang_test == "1") {

        pid_t pid = fork();
        if (pid == 0) {
            // child process
            return system_hang_test(beerocks_slave_conf, argc, argv);
        }
    }
    // Create unordered_map of interfaces.
    // This map contains all the radios that we expect to be there.
    // We don't go to operational until the slaves for these interfaces are operational.
    std::unordered_map<int, std::string> interfaces_map;

    // Controller only mode does not take care of interfaces
    // TODO: MaxLinear DHCP monitoring may need to fill interfaces (PPM-1777)
    beerocks::bpl::BPL_WLAN_IFACE interfaces[beerocks::MAX_RADIOS_PER_AGENT] = {0};
    int num_of_interfaces = beerocks::MAX_RADIOS_PER_AGENT;
    if (beerocks::bpl::cfg_get_all_prplmesh_wifi_interfaces(interfaces, &num_of_interfaces)) {
        std::cout << "ERROR: Failed to read interfaces map" << std::endl;
        return 1;
    }
    std::string mandatory_interfaces;
    std::vector<std::string> mandatory_interfaces_vec;
    // Read the mandatory interfaces list from config and parse it if not empty
    if (beerocks::bpl::bpl_cfg_get_mandatory_interfaces(mandatory_interfaces)) {
        if (!mandatory_interfaces.empty()) {
            mandatory_interfaces_vec = beerocks::string_utils::str_split(mandatory_interfaces, ',');
        }
    }
    for (int i = 0; i < num_of_interfaces; i++) {
        // If interface is mandatory
        if (std::find(mandatory_interfaces_vec.begin(), mandatory_interfaces_vec.end(),
                      interfaces[i].ifname) != mandatory_interfaces_vec.end()) {
            interfaces_map[interfaces[i].radio_num] = std::string(interfaces[i].ifname);
        } else if (beerocks::net::network_utils::linux_iface_exists(interfaces[i].ifname)) {
            // if interface is not mandatory and exists
            interfaces_map[interfaces[i].radio_num] = std::string(interfaces[i].ifname);
        }
    }

    if (interfaces_map.empty()) {
        std::cout << "INFO: No radio interfaces are available" << std::endl;
        return 0;
    }

    // killall running slave
    beerocks::os_utils::kill_pid(beerocks_slave_conf.temp_path + "pid/",
                                 std::string(BEEROCKS_AGENT));

    // Remove any residual agent files not cleared by previous instance
    remove_residual_agent_files(beerocks_slave_conf.temp_path, std::string(BEEROCKS_AGENT));

    // backhaul/platform manager slave
    return run_beerocks_slave(beerocks_slave_conf, interfaces_map, argc, argv);
}
