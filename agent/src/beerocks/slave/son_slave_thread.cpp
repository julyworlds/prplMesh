/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2016-2020 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */
#include "son_slave_thread.h"

#include "agent_db.h"
#include "tlvf_utils.h"

#include "cac_status_database.h"
#include "gate/1905_beacon_query_to_vs.h"
#include "gate/vs_beacon_response_to_1905.h"
#include "tasks/ap_autoconfiguration_task.h"
#include "tasks/capability_reporting_task.h"
#include "tasks/controller_connectivity_task.h"
#include "tasks/link_metrics_collection_task.h"
#include "tasks/proxy_agent_dpp_task.h"
#include "tasks/service_prioritization_task.h"
#include "tasks/spectrum_inquiry_task.h"
#include "tasks/traffic_separation_task.h"
#include "tasks/vbss_task.h"

#include <bcl/beerocks_cmdu_client_factory_factory.h>
#include <bcl/beerocks_cmdu_server_factory.h>
#include <bcl/beerocks_timer_factory_impl.h>
#include <bcl/beerocks_timer_manager_impl.h>
#include <bcl/beerocks_utils.h>
#include <bcl/beerocks_wifi_channel.h>
#include <bcl/network/network_utils.h>
#include <btl/broker_client_factory_factory.h>

#include <beerocks/tlvf/beerocks_message.h>
#include <beerocks/tlvf/beerocks_message_1905_vs.h>
#include <beerocks/tlvf/beerocks_message_action.h>
#include <beerocks/tlvf/beerocks_message_apmanager.h>
#include <beerocks/tlvf/beerocks_message_backhaul.h>
#include <beerocks/tlvf/beerocks_message_control.h>
#include <beerocks/tlvf/beerocks_message_monitor.h>
#include <beerocks/tlvf/beerocks_message_platform.h>
#include <mapf/common/utils.h>

#include <tlvf/AttrList.h>
#include <tlvf/ieee_1905_1/tlvAlMacAddress.h>
#include <tlvf/wfa_map/tlvAgentApMldConfiguration.h>
#include <tlvf/wfa_map/tlvApMetricQuery.h>
#include <tlvf/wfa_map/tlvAssociatedStaExtendedLinkMetrics.h>
#include <tlvf/wfa_map/tlvAssociatedStaLinkMetrics.h>
#include <tlvf/wfa_map/tlvAssociatedStaTrafficStats.h>
#include <tlvf/wfa_map/tlvBackhaulStaMldConfiguration.h>
#include <tlvf/wfa_map/tlvBeaconMetricsResponse.h>
#include <tlvf/wfa_map/tlvChannelPreference.h>
#include <tlvf/wfa_map/tlvChannelSelectionResponse.h>
#include <tlvf/wfa_map/tlvClientAssociationControlRequest.h>
#include <tlvf/wfa_map/tlvClientAssociationEvent.h>
#include <tlvf/wfa_map/tlvEHTOperations.h>
#include <tlvf/wfa_map/tlvErrorCode.h>
#include <tlvf/wfa_map/tlvHigherLayerData.h>
#include <tlvf/wfa_map/tlvOperatingChannelReport.h>
#include <tlvf/wfa_map/tlvProfile2CacCompletionReport.h>
#include <tlvf/wfa_map/tlvProfile2CacStatusReport.h>
#include <tlvf/wfa_map/tlvProfile2ReasonCode.h>
#include <tlvf/wfa_map/tlvProfile2SteeringRequest.h>
#include <tlvf/wfa_map/tlvQoSManagementDescriptor.h>
#include <tlvf/wfa_map/tlvStaMacAddressType.h>
#include <tlvf/wfa_map/tlvSteeringBTMReport.h>
#include <tlvf/wfa_map/tlvSteeringRequest.h>
#include <tlvf/wfa_map/tlvTransmitPowerLimit.h>
#include <tlvf/wfa_map/tlvUnassociatedStaLinkMetricsResponse.h>

#include "gate/1905_beacon_query_to_vs.h"
#include "gate/vs_beacon_response_to_1905.h"

// BPL Error Codes
#include <bpl/bpl_cfg.h>
#include <bpl/bpl_err.h>

#include <easylogging++.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <sstream>
#include <utility>
#include <vector>

#include <sys/socket.h>

//////////////////////////////////////////////////////////////////////////////
///////////////////////////////// Constatnts /////////////////////////////////
//////////////////////////////////////////////////////////////////////////////

constexpr int SLAVE_INIT_DELAY_SEC                                    = 4;
constexpr int WAIT_FOR_PLATFORM_MANAGER_REGISTER_RESPONSE_TIMEOUT_SEC = 600;
constexpr int MONITOR_HEARTBEAT_TIMEOUT_SEC                           = 10;
constexpr int MONITOR_HEARTBEAT_RETRIES                               = 10;
constexpr int AP_MANAGER_HEARTBEAT_TIMEOUT_SEC                        = 10;
constexpr int AP_MANAGER_HEARTBEAT_RETRIES                            = 10;
constexpr std::chrono::seconds WAIT_FOR_FRONTHAUL_JOINED_TIMEOUT_SEC  = std::chrono::seconds(60);
constexpr std::chrono::seconds FRONTHAUL_BSS_TEARDOWN_TIMEOUT{30};

//////////////////////////////////////////////////////////////////////////////
/////////////////////////// Local Module Functions ///////////////////////////
//////////////////////////////////////////////////////////////////////////////

//////////////////////////////////////////////////////////////////////////////
/////////////////////////////// Implementation ///////////////////////////////
//////////////////////////////////////////////////////////////////////////////

using namespace beerocks;
using namespace net;
using namespace son;

namespace {

const std::set<ieee1905_1::eMessageType> generic_ieee1905_message_types = {
    ieee1905_1::eMessageType::ACK_MESSAGE,
    ieee1905_1::eMessageType::LINK_METRIC_QUERY_MESSAGE,
    ieee1905_1::eMessageType::TOPOLOGY_DISCOVERY_MESSAGE,
    ieee1905_1::eMessageType::VENDOR_SPECIFIC_MESSAGE,
};

const std::set<ieee1905_1::eMessageType> easymesh_message_types = {
    ieee1905_1::eMessageType::AP_AUTOCONFIGURATION_RESPONSE_MESSAGE,
    ieee1905_1::eMessageType::AP_AUTOCONFIGURATION_WSC_MESSAGE,
    ieee1905_1::eMessageType::AP_AUTOCONFIGURATION_RENEW_MESSAGE,
    ieee1905_1::eMessageType::AP_MLD_CONFIGURATION_REQUEST_MESSAGE,
    ieee1905_1::eMessageType::BSTA_MLD_CONFIGURATION_REQUEST_MESSAGE,
    ieee1905_1::eMessageType::CLIENT_SECURITY_CONTEXT_REQUEST_MESSAGE,
    ieee1905_1::eMessageType::MULTI_AP_POLICY_CONFIG_REQUEST_MESSAGE,
    ieee1905_1::eMessageType::SERVICE_PRIORITIZATION_REQUEST_MESSAGE,
    ieee1905_1::eMessageType::DPP_CCE_INDICATION_MESSAGE,
    ieee1905_1::eMessageType::VIRTUAL_BSS_REQUEST_MESSAGE,
    ieee1905_1::eMessageType::VIRTUAL_BSS_MOVE_PREPARATION_REQUEST_MESSAGE,
    ieee1905_1::eMessageType::VIRTUAL_BSS_MOVE_CANCEL_REQUEST_MESSAGE,
    ieee1905_1::eMessageType::VIRTUAL_BSS_RESPONSE_MESSAGE,
    ieee1905_1::eMessageType::TRIGGER_CHANNEL_SWITCH_ANNOUNCEMENT_REQUEST_MESSAGE,
    ieee1905_1::eMessageType::CLIENT_ASSOCIATION_CONTROL_REQUEST_MESSAGE,
    ieee1905_1::eMessageType::CLIENT_STEERING_REQUEST_MESSAGE,
    ieee1905_1::eMessageType::AP_METRICS_QUERY_MESSAGE,
    ieee1905_1::eMessageType::ASSOCIATED_STA_LINK_METRICS_QUERY_MESSAGE,
    ieee1905_1::eMessageType::UNASSOCIATED_STA_LINK_METRICS_QUERY_MESSAGE,
    ieee1905_1::eMessageType::BEACON_METRICS_QUERY_MESSAGE,
    ieee1905_1::eMessageType::COMBINED_INFRASTRUCTURE_METRICS_MESSAGE,
    ieee1905_1::eMessageType::CLIENT_CAPABILITY_QUERY_MESSAGE,
    ieee1905_1::eMessageType::AP_CAPABILITY_QUERY_MESSAGE,
    ieee1905_1::eMessageType::BACKHAUL_STA_CAPABILITY_QUERY_MESSAGE,
};

} // namespace

#define EACH_SLAVESTATE(DO)                                                                        \
    DO(STATE_WAIT_BEFORE_INIT)                                                                     \
    DO(STATE_INIT)                                                                                 \
    DO(STATE_LOAD_PLATFORM_CONFIGURATION)                                                          \
    DO(STATE_CONNECT_TO_PLATFORM_MANAGER)                                                          \
    DO(STATE_WAIT_FOR_PLATFORM_MANAGER_REGISTER_RESPONSE)                                          \
    DO(STATE_CONNECT_TO_BACKHAUL_MANAGER)                                                          \
    DO(STATE_WAIT_RETRY_CONNECT_TO_BACKHAUL_MANAGER)                                               \
    DO(STATE_WAIT_FOR_BACKHAUL_MANAGER_REGISTER_RESPONSE)                                          \
    DO(STATE_JOIN_INIT)                                                                            \
    DO(STATE_WAIT_FOR_FRONTHAUL_THREADS_JOINED)                                                    \
    DO(STATE_BACKHAUL_ENABLE)                                                                      \
    DO(STATE_SEND_BACKHAUL_MANAGER_ENABLE)                                                         \
    DO(STATE_WAIT_FOR_BACKHAUL_MANAGER_CONNECTED_NOTIFICATION)                                     \
    DO(STATE_BACKHAUL_MANAGER_CONNECTED)                                                           \
    DO(STATE_WAIT_FOR_AUTO_CONFIGURATION_COMPLETE)                                                 \
    DO(STATE_OPERATIONAL)                                                                          \
    DO(STATE_STOPPED)

enum slave_thread::eSlaveState : int {
#define DEFINE_eSlaveState(X) X,
    EACH_SLAVESTATE(DEFINE_eSlaveState)
#undef DEFINE_eSlaveState
};

auto slave_thread::sSlaveState::operator=(eSlaveState state) -> eSlaveState
{
    cur = state;
    max = std::min(STATE_OPERATIONAL, std::max(max, cur));

    auto to_string = [](eSlaveState e) {
        const char *arr[] = {
#define eSlaveState_to_string(x) #x " (",
            EACH_SLAVESTATE(eSlaveState_to_string)
#undef eSlaveState_to_string
        };

        return arr[e] + (sizeof("STATE_") - 1) + std::to_string(e) + ')';
    };

    AgentDB::get()->dm_set_agent_state(to_string(cur), to_string(max));

    return state;
}
#undef EACH_SLAVESTATE

slave_thread::slave_thread(sAgentConfig conf, beerocks::logging &logger_)
    : cmdu_tx(m_tx_buffer, sizeof(m_tx_buffer)), config(conf), logger(logger_)
{
    thread_name = BEEROCKS_AGENT;

    // Set configuration on Agent database.
    auto db                                  = AgentDB::get();
    db->bridge.iface_name                    = conf.bridge_iface;
    db->backhaul.preferred_bssid             = tlvf::mac_from_string(conf.backhaul_preferred_bssid);
    db->device_conf.stop_on_failure_attempts = conf.stop_on_failure_attempts;

    std::string interfaces;
    for (const auto &radio_map_element : config.radios) {

        const auto &fronthaul_iface = radio_map_element.first;
        const auto &radio_conf      = radio_map_element.second;

        auto &radio_manager                    = m_radio_managers[fronthaul_iface];
        radio_manager.stop_on_failure_attempts = db->device_conf.stop_on_failure_attempts;

        auto radio = db->add_radio(fronthaul_iface, radio_conf.backhaul_wireless_iface);
        if (!radio) {
            m_constructor_failed = true;
            // No need to print here anything, 'add_radio()' does it internally
            return;
        }

        radio->sta_iface_filter_low = radio_conf.backhaul_wireless_iface_filter_low;

        interfaces += fronthaul_iface;
        interfaces += ',';
    }
    if (interfaces.length()) {
        interfaces.pop_back();
    }

    db->dm_set_fronthaul_interfaces(interfaces);
}

slave_thread::~slave_thread()
{
    LOG(DEBUG) << "destructor - agent_reset()";
    stop_slave_thread();
}

bool slave_thread::is_traffic_separation_supported() const
{
    auto db = AgentDB::get();

    return db->device_conf.is_multiap_profile_1_as_of_r4 ||
           db->device_conf.multi_ap_profile >
               wfa_map::tlvProfile2MultiApProfile::eMultiApProfile::MULTIAP_PROFILE_1;
}

bool slave_thread::thread_init()
{
    /** Logger Initialization **/
    logger.set_thread_name(logger.get_module_name());
    logger.attach_current_thread_to_logger_id();

    if (m_constructor_failed) {
        LOG(ERROR) << "Not initalizing the Agent. There was an error in the constructor";
        return false;
    }

    LOG(INFO) << "Agent Info:";
    for (const auto &radio_map_element : config.radios) {

        const auto &fronthaul_iface = radio_map_element.first;
        const auto &radio_conf      = radio_map_element.second;
        LOG(INFO) << "fronthaul_iface=" << fronthaul_iface;
        LOG(INFO) << "fronthaul_iface_type=" << radio_conf.hostap_iface_type;

        if (radio_conf.hostap_iface_type == beerocks::IFACE_TYPE_UNSUPPORTED) {
            LOG(ERROR) << "hostap_iface_type '" << radio_conf.hostap_iface_type << "' UNSUPPORTED!";
            return false;
        }
    }
    /**  Broker Client  **/

    // Create broker client factory to create broker clients when requested
    std::string broker_uds_path = config.temp_path + std::string(BEEROCKS_BROKER_UDS);
    m_broker_client_factory =
        beerocks::btl::create_broker_client_factory(broker_uds_path, m_event_loop);
    LOG_IF(!m_broker_client_factory, FATAL) << "Unable to create broker client factory!";

    // Create an instance of a broker client connected to the broker server that is running in the
    // transport process
    m_broker_client = m_broker_client_factory->create_instance();
    if (!m_broker_client) {
        LOG(ERROR) << "Failed to create instance of broker client";
        return false;
    }

    beerocks::btl::BrokerClient::EventHandlers broker_client_handlers;
    // Install a CMDU-received event handler for CMDU messages received from the transport process.
    // These messages are actually been sent by a remote process and the broker server running in
    // the transport process just forwards them to the broker client.
    broker_client_handlers.on_cmdu_received = [&](uint32_t iface_index, const sMacAddr &dst_mac,
                                                  const sMacAddr &src_mac,
                                                  ieee1905_1::CmduMessageRx &cmdu_rx) {
        handle_cmdu_from_broker(iface_index, dst_mac, src_mac, cmdu_rx);
    };

    // Install a connection-closed event handler.
    // Currently there is no recovery mechanism if connection with broker server gets interrupted
    // (something that happens if the transport process dies). Just log a message and exit
    broker_client_handlers.on_connection_closed = [&]() {
        LOG(ERROR) << "Broker client got disconnected!";
        return false;
    };

    m_broker_client->set_handlers(broker_client_handlers);

    auto subscribed_message_types = generic_ieee1905_message_types;
    if (AgentDB::get()->device_conf.management_mode != BPL_MGMT_MODE_NOT_MULTIAP) {
        subscribed_message_types.insert(easymesh_message_types.begin(),
                                        easymesh_message_types.end());
    }

    // Subscribe for the reception of CMDU messages that this process is interested in
    if (!m_broker_client->subscribe(subscribed_message_types)) {
        LOG(FATAL) << "Failed subscribing to the Bus";
    }

    /** CMDU Server **/

    // Create UDS address where the server socket will listen for incoming connection requests.
    std::string agent_server_uds_path = config.temp_path + std::string(BEEROCKS_AGENT_UDS);
    m_cmdu_server_uds_address = beerocks::net::UdsAddress::create_instance(agent_server_uds_path);
    LOG_IF(!m_cmdu_server_uds_address, FATAL)
        << "Unable to create UDS server address for backhaul manager!";

    // Create server to exchange CMDU messages with clients connected through a UDS socket
    m_cmdu_server =
        beerocks::CmduServerFactory::create_instance(m_cmdu_server_uds_address, m_event_loop);
    LOG_IF(!m_cmdu_server, FATAL) << "Unable to create CMDU server for backhaul manager!";

    beerocks::CmduServer::EventHandlers cmdu_server_handlers{
        .on_client_connected    = nullptr,
        .on_client_disconnected = [&](int fd) { handle_client_disconnected(fd); },
        .on_cmdu_received       = [&](int fd, uint32_t iface_index, const sMacAddr &dst_mac,
                                const sMacAddr &src_mac,
                                ieee1905_1::CmduMessageRx &cmdu_rx) { handle_cmdu(fd, cmdu_rx); },
    };
    m_cmdu_server->set_handlers(cmdu_server_handlers);

    /** Platform Manager Client Factory **/

    // Create UDS address where the server socket will listen for incoming connection requests.
    std::string platform_manager_uds_path = config.temp_path + std::string(BEEROCKS_PLATFORM_UDS);

    // Create CMDU client factory to create CMDU clients connected to CMDU server running in
    // platform manager when requested
    m_platform_manager_cmdu_client_factory =
        beerocks::create_cmdu_client_factory(platform_manager_uds_path, m_event_loop);
    LOG_IF(!m_platform_manager_cmdu_client_factory, FATAL)
        << "Unable to create CMDU client factory!";

    /** Backhaul Manager Client Factory **/

    // Create UDS address where the server socket will listen for incoming connection requests.
    std::string backhaul_manager_uds_path = config.temp_path + std::string(BEEROCKS_BACKHAUL_UDS);

    // Create CMDU client factory to create CMDU clients connected to CMDU server running in
    // platform manager when requested
    m_backhaul_manager_cmdu_client_factory =
        beerocks::create_cmdu_client_factory(backhaul_manager_uds_path, m_event_loop);
    LOG_IF(!m_backhaul_manager_cmdu_client_factory, FATAL)
        << "Unable to create CMDU client factory!";

    /** FSM Timer **/

    // Create timer factory to create instances of timers.
    auto timer_factory = std::make_shared<beerocks::TimerFactoryImpl>();
    LOG_IF(!timer_factory, FATAL) << "Unable to create timer factory!";

    // Create timer manager to help using application timers.
    m_timer_manager = std::make_shared<beerocks::TimerManagerImpl>(timer_factory, m_event_loop);
    LOG_IF(!m_timer_manager, FATAL) << "Unable to create timer manager!";

    // Create a timer to run the FSM periodically
    // Its states wait for messages or for timeouts of seconds; once operational
    // it has nothing to do periodically.
    constexpr auto fsm_timer_period = std::chrono::milliseconds(500);
    m_fsm_timer = m_timer_manager->add_timer("Agent FSM", fsm_timer_period, fsm_timer_period,
                                             [&](int fd, beerocks::EventLoop &loop) {
                                                 fsm_all();
                                                 return true;
                                             });
    LOG_IF(m_fsm_timer == beerocks::net::FileDescriptor::invalid_descriptor, FATAL)
        << "Failed to create the FSM timer";

    LOG(DEBUG) << "FSM timer created with fd=" << m_fsm_timer;

    // Create a timer to run internal tasks periodically
    constexpr auto tasks_timer_period = std::chrono::milliseconds(300);

    m_tasks_timer = m_timer_manager->add_timer(
        "Agent Tasks", tasks_timer_period, tasks_timer_period,
        [&, tasks_timer_period](int fd, beerocks::EventLoop &loop) {
            if (m_fronthaul_bss_teardown.active()) {
                return true;
            }
            // Allow tasks to execute up to 80% of the timer period
            m_task_pool.run_tasks(int(double(tasks_timer_period.count()) * 0.8));
            return true;
        });

    if (m_tasks_timer == beerocks::net::FileDescriptor::invalid_descriptor) {
        LOG(FATAL) << "Failed to create the tasks timer";
        return false;
    }

    auto db = AgentDB::get();
    m_task_pool.add_task_check_mode<ApAutoConfigurationTask>(
        "ApAutoConfigurationTask", db->device_conf.management_mode, *this, cmdu_tx);

    // Plain Profile-1 agents skip TS task registration.
    // The R4 compatibility mode is tracked separately and still enables TS handling.
    if (is_traffic_separation_supported()) {
        m_task_pool.add_task_check_mode<TrafficSeparationTask>(
            "TrafficSeparationTask", db->device_conf.management_mode, *this);
    } else {
        LOG(DEBUG) << "Skip TrafficSeparationTask for plain Multi-AP profile=1 agent";
    }

    m_service_prioritization_task_configurator =
        m_task_pool.add_task_check_mode<ServicePrioritizationTask>(
            "ServicePrioritizationTask", db->device_conf.management_mode, *this, cmdu_tx);
    m_task_pool.add_task_check_mode<ProxyAgentDppTask>(
        "ProxyAgentDppTask", db->device_conf.management_mode, *this, cmdu_tx);
    m_task_pool.add_task_check_mode<ControllerConnectivityTask>(
        "ControllerConnectivityTask", db->device_conf.management_mode, *this, cmdu_tx);
    m_task_pool.add_task_check_mode<CapabilityReportingTask>(
        "CapabilityReportingTask", db->device_conf.management_mode, *this, cmdu_tx);
    m_task_pool.add_task_check_mode<LinkMetricsCollectionTask>("LinkMetricsCollectionTask",
                                                               db->device_conf.management_mode,
                                                               *this, cmdu_tx, m_timer_manager);
    m_task_pool.add_task_check_mode<VbssTask>("VbssTask", db->device_conf.management_mode, *this,
                                              cmdu_tx);

    m_agent_state = STATE_INIT;
    LOG(DEBUG) << "Agent Started";

    return true;
}

void slave_thread::stop_slave_thread()
{
    // Explicit process shutdown cannot wait for further event-loop callbacks.
    m_fronthaul_bss_teardown.reset();
    m_pending_fronthaul_bss_teardown_retries.clear();
    m_current_fronthaul_bss_teardown_retries.clear();
    m_reset_after_fronthaul_bss_teardown = false;
    agent_reset();
    should_stop = true;
}

void slave_thread::agent_reset()
{
    // Socket-disconnect and platform callbacks may also request a reset while AP managers
    // are applying teardown. Only the completion/timeout path may stop them in that phase.
    if (m_fronthaul_bss_teardown.active()) {
        return;
    }
    // If already during reset, return.
    if (m_agent_state < eSlaveState::STATE_LOAD_PLATFORM_CONFIGURATION) {
        return;
    }

    m_agent_resets_counter++;
    LOG(DEBUG) << "agent_reset() #" << m_agent_resets_counter;

    m_radio_managers.do_on_each_radio_manager([&](const sManagedRadio &radio_manager,
                                                  const std::string &fronthaul_iface) {
        auto db = AgentDB::get();

        if (db->device_conf.stop_on_failure_attempts && !radio_manager.stop_on_failure_attempts) {
            LOG(ERROR) << "Reached to max stop on failure attempts!";
            m_stopped = true;
        }

        // If stopped, or backhaul disconnected close the fronthaul.
        if (m_stopped || m_is_backhaul_disconnected) {
            fronthaul_stop(fronthaul_iface);
        }
        return true;
    });

    if (m_service_prioritization_task_configurator) {
        LOG(DEBUG) << "Clearing QOS configurations";
        m_service_prioritization_task_configurator->clear_configuration();
    }

    // If stopped, move to STATE_STOPPED.
    if (m_stopped) {
        LOG(DEBUG) << "goto STATE_STOPPED";
        m_agent_state = STATE_STOPPED;
        platform_notify_error(beerocks::bpl::eErrorCode::SLAVE_STOPPED, "");
        return;
    }

    if (m_is_backhaul_disconnected) {
        // To ensure ApAutoConfigurationTask is inactive during SLAVE_INIT_DELAY_SEC,
        // send an INIT_TASK event to reset its state.
        m_task_pool.send_event(eTaskType::AP_AUTOCONFIGURATION,
                               ApAutoConfigurationTask::eEvent::INIT_TASK);
        m_agent_state_timer_sec =
            std::chrono::steady_clock::now() + std::chrono::seconds(SLAVE_INIT_DELAY_SEC);
        LOG(DEBUG) << "goto STATE_WAIT_BEFORE_INIT";
        m_agent_state = STATE_WAIT_BEFORE_INIT;
        return;
    }

    LOG(DEBUG) << "goto STATE_INIT";
    m_agent_state = STATE_INIT;
}

bool slave_thread::send_fronthaul_bss_teardown(bool report_completion,
                                               const std::string &radio_iface_filter)
{
    bool success = true;
    std::string bridge_iface;
    std::map<std::string, std::vector<sMacAddr>> bssids_by_radio;

    {
        auto db = AgentDB::get();

        // In non-EasyMesh mode, never modify hostapd configuration. EasyMesh and manually
        // configured VAPs cannot currently be distinguished in that mode.
        if (db->device_conf.management_mode == BPL_MGMT_MODE_NOT_MULTIAP) {
            LOG(WARNING) << "non-EasyMesh mode - skip tearing down fronthaul BSSs";
            return true;
        }

        bridge_iface = db->bridge.iface_name;

        // Keep the AgentDB lock only while taking the snapshot used to build the requests below.
        for (const auto &radio_manager_element : m_radio_managers.get()) {
            const auto &radio_iface = radio_manager_element.first;

            if (!radio_iface_filter.empty() && radio_iface != radio_iface_filter) {
                continue;
            }

            auto radio = db->radio(radio_iface);
            if (!radio) {
                LOG(ERROR) << "Cannot tear down fronthaul BSSs: radio " << radio_iface
                           << " was not found in AgentDB";
                success = false;
                continue;
            }

            auto &bssids = bssids_by_radio[radio_iface];
            for (const auto &bss : radio->front.bssids) {
                if (bss.mac != network_utils::ZERO_MAC) {
                    bssids.push_back(bss.mac);
                }
            }
        }
    }

    for (const auto &radio_manager_element : m_radio_managers.get()) {
        const auto &radio_iface   = radio_manager_element.first;
        const auto &radio_manager = radio_manager_element.second;

        if (!radio_iface_filter.empty() && radio_iface != radio_iface_filter) {
            continue;
        }

        const auto bssids_it = bssids_by_radio.find(radio_iface);
        if (bssids_it == bssids_by_radio.end()) {
            continue;
        }

        const auto &bssids            = bssids_it->second;
        const auto teardown_bss_count = bssids.size();
        if (teardown_bss_count == 0) {
            LOG(DEBUG) << "No configured fronthaul BSSs to tear down on " << radio_iface;
            if (report_completion) {
                m_pending_fronthaul_bss_teardown_retries.erase(radio_iface);
            }
            continue;
        }

        if (report_completion) {
            // Interface names survive AP-manager restarts; socket descriptors do not. Retain the
            // radio until a successful HAL response so it can be replayed after Agent reset.
            m_pending_fronthaul_bss_teardown_retries.insert(radio_iface);
        }

        if (radio_manager.ap_manager_fd == net::FileDescriptor::invalid_descriptor) {
            LOG(WARNING) << "Cannot tear down fronthaul BSSs on " << radio_iface
                         << ": AP manager is unavailable";
            success = false;
            continue;
        }

        // Reset VLAN configuration before tearing down the BSSs.
        auto pvid_set_request = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_HOSTAP_SET_PRIMARY_VLAN_ID_REQUEST>(cmdu_tx);
        if (!pvid_set_request) {
            LOG(ERROR) << "Failed building primary VLAN reset for " << radio_iface;
            success = false;
        } else {
            pvid_set_request->primary_vlan_id() = net::UNCONFIGURED_VLAN_ID;
            if (!send_cmdu(radio_manager.ap_manager_fd, cmdu_tx)) {
                LOG(ERROR) << "Failed sending primary VLAN reset to AP manager for " << radio_iface;
                success = false;
            }
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_WIFI_CREDENTIALS_UPDATE_REQUEST>(
            cmdu_tx, report_completion ? m_fronthaul_bss_teardown.request_id() : 0);
        if (!request_out) {
            LOG(ERROR) << "Failed building fronthaul BSS teardown request for " << radio_iface;
            success = false;
            continue;
        }
        request_out->report_teardown_completion() = report_completion;
        if (!request_out->set_bridge_ifname(bridge_iface)) {
            LOG(ERROR) << "Failed setting bridge interface in fronthaul BSS teardown request for "
                       << radio_iface;
            success = false;
            continue;
        }

        bool request_valid = true;
        for (const auto &bssid : bssids) {
            auto wifi_credentials = request_out->create_wifi_credentials();
            if (!wifi_credentials) {
                LOG(ERROR) << "Failed building BSS teardown entry for " << radio_iface;
                success       = false;
                request_valid = false;
                break;
            }

            wifi_credentials->bssid_attr().data = bssid;
            wifi_credentials->bss_type()        = WSC::eWscVendorExtSubelementBssType::TEARDOWN;
            wifi_credentials->set_ssid("");
            wifi_credentials->set_network_key("");
            wifi_credentials->authentication_type_attr().data = WSC::eWscAuth::WSC_AUTH_INVALID;
            wifi_credentials->encryption_type_attr().data     = WSC::eWscEncr::WSC_ENCR_INVALID;

            if (!request_out->add_wifi_credentials(std::move(wifi_credentials))) {
                LOG(ERROR) << "Failed adding BSS teardown entry for " << radio_iface;
                success       = false;
                request_valid = false;
                break;
            }
        }

        if (!request_valid) {
            continue;
        }

        LOG(INFO) << "Sending teardown for " << teardown_bss_count << " fronthaul BSS(s) on "
                  << radio_iface;
        if (!send_cmdu(radio_manager.ap_manager_fd, cmdu_tx)) {
            LOG(ERROR) << "Failed sending fronthaul BSS teardown to AP manager for " << radio_iface;
            success = false;
        } else if (report_completion) {
            m_fronthaul_bss_teardown.add(radio_manager.ap_manager_fd, radio_iface);
        }
    }

    return success;
}

bool slave_thread::read_platform_configuration()
{
    auto db = AgentDB::get();

    char security_type[beerocks::message::WIFI_SECURITY_TYPE_MAX_LENGTH];
    if (bpl::cfg_get_beerocks_credentials(BPL_RADIO_FRONT, db->device_conf.front_radio.ssid,
                                          db->device_conf.front_radio.pass, security_type) < 0) {
        LOG(ERROR) << "Failed reading front Wi-Fi credentials!";
        return false;
    }

    const auto platform_to_bwl_security = [](const std::string &sec) -> bwl::WiFiSec {
        if (!sec.compare("None")) {
            return bwl::WiFiSec::None;
        } else if (!sec.compare("WEP-64")) {
            return bwl::WiFiSec::WEP_64;
        } else if (!sec.compare("WEP-128")) {
            return bwl::WiFiSec::WEP_128;
        } else if (!sec.compare("WPA-Personal")) {
            return bwl::WiFiSec::WPA_PSK;
        } else if (!sec.compare("WPA2-Personal")) {
            return bwl::WiFiSec::WPA2_PSK;
        } else if (!sec.compare("WPA-WPA2-Personal")) {
            return bwl::WiFiSec::WPA_WPA2_PSK;
        } else if (!sec.compare("WPA2-WPA3-Personal")) {
            return bwl::WiFiSec::WPA2_WPA3_PSK;
        } else if (!sec.compare("WPA3-Personal-Transition")) {
            return bwl::WiFiSec::WPA2_WPA3_PSK;
        } else if (!sec.compare("WPA3-Personal")) {
            return bwl::WiFiSec::WPA3_PSK;
        } else if (!sec.compare("OWE")) {
            return bwl::WiFiSec::OWE;
        } else if (!sec.compare("WPA3-Personal-Compatibility")) {
            return bwl::WiFiSec::WPA3_PCM;
        } else {
            return bwl::WiFiSec::Invalid;
        }
    };

    db->device_conf.front_radio.security_type = platform_to_bwl_security(security_type);

    LOG(DEBUG) << "Front Credentials:"
               << " ssid=" << db->device_conf.front_radio.ssid
               << " sec=" << db->device_conf.front_radio.security_type << " pass=***";

    char ssid[beerocks::message::WIFI_SSID_MAX_LENGTH];
    char pass[beerocks::message::WIFI_PASS_MAX_LENGTH];
    if (bpl::cfg_get_beerocks_credentials(BPL_RADIO_BACK, ssid, pass, security_type) < 0) {
        LOG(ERROR) << "Failed reading Wi-Fi back credentials!";
        return false;
    }
    db->device_conf.back_radio.ssid = std::string(ssid, beerocks::message::WIFI_SSID_MAX_LENGTH);
    db->device_conf.back_radio.pass = std::string(pass, beerocks::message::WIFI_PASS_MAX_LENGTH);
    db->device_conf.back_radio.security_type = platform_to_bwl_security(security_type);

    int mem_only_psk = bpl::cfg_get_security_policy();
    if (mem_only_psk < 0) {
        LOG(ERROR) << "Failed reading Wi-Fi security policy!";
        return false;
    }

    db->device_conf.back_radio.mem_only_psk = bool(mem_only_psk);

    LOG(DEBUG) << "Back Credentials:"
               << " ssid=" << db->device_conf.back_radio.ssid
               << " sec=" << db->device_conf.back_radio.security_type
               << " mem_only_psk=" << db->device_conf.back_radio.mem_only_psk << " pass=***";

    for (const auto &radio_manager : m_radio_managers.get()) {
        const auto &fronthaul_iface = radio_manager.first;
        bpl::BPL_WLAN_PARAMS params;
        if (bpl::cfg_get_wifi_params(fronthaul_iface.c_str(), &params) < 0) {
            LOG(ERROR) << "Failed reading '" << fronthaul_iface << "' parameters!";
            return false;
        }

        db->device_conf.front_radio.config[fronthaul_iface].band_enabled       = params.enabled;
        db->device_conf.front_radio.config[fronthaul_iface].configured_channel = params.channel;
        db->device_conf.front_radio.config[fronthaul_iface].sub_band_dfs = params.sub_band_dfs;

        CountryCode current_country;
        current_country[0] = params.country_code[0];
        current_country[1] = params.country_code[1];

        bool db_country_code_empty =
            (db->device_conf.country_code[0] == 0) && (db->device_conf.country_code[1] == 0);

        if (current_country != db->device_conf.country_code && !db_country_code_empty) {
            LOG(ERROR) << "strangely enough this agent exists in more than one country: "
                       << current_country[0] << current_country[1] << " and "
                       << db->device_conf.country_code[0] << db->device_conf.country_code[1];
        }
        // take the latest
        db->device_conf.country_code = current_country;

        LOG(DEBUG) << "wlan settings " << fronthaul_iface << ":";
        LOG(DEBUG) << "band_enabled=" << params.enabled;
        LOG(DEBUG) << "channel=" << params.channel;
        LOG(DEBUG) << "sub_band_dfs=" << params.sub_band_dfs;
        LOG(DEBUG) << "country-code="
                   << (!db_country_code_empty ? std::string(&db->device_conf.country_code[0], 2)
                                              : "(not set)");

        LOG(DEBUG) << "iface=" << fronthaul_iface << " added to wlan params change check";
    }

    const int back_vaps_buff_len =
        BPL_BACK_VAPS_GROUPS * BPL_BACK_VAPS_IN_GROUP * BPL_MAC_ADDR_OCTETS_LEN;
    char back_vaps[back_vaps_buff_len];

    int temp_int;

    if ((temp_int = bpl::cfg_is_master()) < 0) {
        LOG(ERROR) << "Failed reading 'local_controller'";
        return false;
    }
    db->device_conf.local_controller = temp_int;

    if ((temp_int = bpl::cfg_is_non_prplmesh_controller()) < 0) {
        LOG(ERROR) << "Failed reading 'local_non_prplmesh_controller'";
        return false;
    }
    db->device_conf.local_non_prplmesh_controller = temp_int;

    std::string mgmt_mode;
    bpl::cfg_get_management_mode(mgmt_mode);
    db->dm_set_management_mode(mgmt_mode);

    if ((temp_int = bpl::cfg_get_certification_mode()) < 0) {
        LOG(ERROR) << "Failed reading 'certification_mode'";
        return false;
    }
    db->device_conf.certification_mode = temp_int;

    if ((temp_int = bpl::cfg_get_stop_on_failure_attempts()) < 0) {
        LOG(ERROR) << "Failed reading 'stop_on_failure_attempts'";
        return false;
    }
    db->device_conf.stop_on_failure_attempts = temp_int;

    int backhaul_preferred_radio_band = BPL_RADIO_BAND_AUTO;
    if (bpl::cfg_get_preferred_radio_band(&backhaul_preferred_radio_band) < 0) {
        LOG(ERROR) << "Failed reading 'backhaul_preferred_radio_band'!";
    }

    const auto bpl_band_to_freq_type = [](int bpl_band) -> beerocks::eFreqType {
        if (bpl_band == BPL_RADIO_BAND_2G) {
            return beerocks::eFreqType::FREQ_24G;
        } else if (bpl_band == BPL_RADIO_BAND_5G) {
            return beerocks::eFreqType::FREQ_5G;
        } else if (bpl_band == BPL_RADIO_BAND_6G) {
            return beerocks::eFreqType::FREQ_6G;
        } else if (bpl_band == BPL_RADIO_BAND_AUTO) {
            return beerocks::eFreqType::FREQ_AUTO;
        } else {
            return beerocks::eFreqType::FREQ_UNKNOWN;
        }
    };
    db->device_conf.back_radio.backhaul_preferred_radio_band =
        bpl_band_to_freq_type(backhaul_preferred_radio_band);

    if (bpl::cfg_get_backhaul_vaps(back_vaps, back_vaps_buff_len) < 0) {
        LOG(ERROR) << "Failed reading beerocks backhaul_vaps parameters!";
        return false;
    }

    if (!bpl::cfg_get_zwdfs_flag(db->device_conf.zwdfs_flag)) {
        LOG(WARNING) << "cfg_get_zwdfs_flag() failed!, using default configuration: "
                     << beerocks::utils::get_zwdfs_string(db->device_conf.zwdfs_flag);
    }

    if (!bpl::cfg_get_best_channel_rank_threshold(db->device_conf.best_channel_rank_threshold)) {
        LOG(WARNING) << "cfg_get_best_channel_rank_threshold() failed!"
                     << " using default configuration ";
    }

    if (!bpl::cfg_get_multi_chan_bcn_req_duration(db->device_conf.multi_chan_bcn_req_duration)) {
        LOG(WARNING) << "cfg_get_multi_chan_bcn_req_duration() failed!"
                     << " using default configuration ";
    }

    if (!bpl::get_max_prioritization_rules(db->device_conf.max_prioritization_rules)) {
        LOG(WARNING) << "get_max_prioritization_rules() failed!"
                     << " using default configuration ";
    }

    // Check controller connectivity settings
    if (!bpl::get_check_connectivity_to_controller_enable(
            db->device_conf.check_connectivity_to_controller_enable)) {
        LOG(WARNING) << "get_check_connectivity_to_controller_enable() failed!"
                     << " using default configuration ";
    }
    if (!bpl::get_check_indirect_connectivity_to_controller_enable(
            db->device_conf.check_indirect_connectivity_to_controller_enable)) {
        LOG(WARNING) << "check_indirect_connectivity_to_controller_enable() failed!"
                     << " using default configuration ";
    }
    if (!bpl::get_controller_discovery_timeout_seconds(
            db->device_conf.controller_discovery_timeout_seconds)) {
        LOG(WARNING) << "controller_discovery_timeout_seconds() failed!"
                     << " using default configuration ";
    }
    if (!bpl::get_controller_message_timeout_seconds(
            db->device_conf.controller_message_timeout_seconds)) {
        LOG(WARNING) << "get_controller_message_timeout_seconds() failed!"
                     << " using default configuration ";
    }
    if (!bpl::get_controller_heartbeat_state_timeout_seconds(
            db->device_conf.controller_heartbeat_state_timeout_seconds)) {
        LOG(WARNING) << "get_controller_heartbeat_state_timeout_seconds() failed!"
                     << " using default configuration ";
    }

    // Set local_gw flag
    db->device_conf.local_gw =
        (db->device_conf.management_mode == BPL_MGMT_MODE_MULTIAP_CONTROLLER_AGENT ||
         db->device_conf.management_mode == BPL_MGMT_MODE_NONPRPL_CONTROLLER_AGENT ||
         db->device_conf.management_mode == BPL_MGMT_MODE_MULTIAP_CONTROLLER ||
         db->device_conf.management_mode == BPL_MGMT_MODE_NOT_MULTIAP);

    db->ethernet.lan.clear();
    auto lan_ifaces = beerocks::net::network_utils::linux_get_lan_interfaces();
    for (const auto &lan_iface : lan_ifaces) {
        std::string iface_mac;

        if (beerocks::net::network_utils::linux_iface_get_mac(lan_iface, iface_mac)) {
            db->ethernet.lan.emplace_back(lan_iface, tlvf::mac_from_string(iface_mac));
            LOG(DEBUG) << "LAN interface added: " << lan_iface << " - " << iface_mac;
        }
    }

    LOG(DEBUG) << "local_gw: " << db->device_conf.local_gw;
    LOG(DEBUG) << "local_controller: " << db->device_conf.local_controller;
    LOG(DEBUG) << "backhaul_preferred_radio_band: "
               << db->device_conf.back_radio.backhaul_preferred_radio_band;
    LOG(DEBUG) << beerocks::utils::get_zwdfs_string(db->device_conf.zwdfs_flag);
    LOG(DEBUG) << "best_channel_rank_threshold: " << db->device_conf.best_channel_rank_threshold;
    LOG(DEBUG) << "multi_chan_bcn_req_duration: " << db->device_conf.multi_chan_bcn_req_duration;
    LOG(DEBUG) << "max_prioritization_rules: " << db->device_conf.max_prioritization_rules;
    LOG(DEBUG) << "check_connectivity_to_controller_enable: "
               << db->device_conf.check_connectivity_to_controller_enable;
    LOG(DEBUG) << "check_indirect_connectivity_to_controller: "
               << db->device_conf.check_indirect_connectivity_to_controller_enable;

    return true;
}

void slave_thread::platform_notify_error(beerocks::bpl::eErrorCode code,
                                         const std::string &error_data)
{
    if (!m_platform_manager_client) {
        LOG(ERROR) << "Invalid Platform Manager socket!";
        return;
    }

    auto error =
        message_com::create_vs_message<beerocks_message::cACTION_PLATFORM_ERROR_NOTIFICATION>(
            cmdu_tx);

    if (error == nullptr) {
        LOG(ERROR) << "Failed building message!";
        return;
    }

    error->code() = uint32_t(code);
    string_utils::copy_string(error->data(0), error_data.c_str(),
                              message::PLATFORM_ERROR_DATA_SIZE);

    // Send the message
    m_platform_manager_client->send_cmdu(cmdu_tx);
}

void slave_thread::on_thread_stop() { stop_slave_thread(); }

void slave_thread::handle_client_disconnected(int fd)
{
    // if thread is about to terminate, this handler called from bcl might not have valid data.
    // so, no need to handle notification as thread is about to terminate, ignore it.
    if (should_stop) {
        LOG(INFO) << "About to terminate, no need to handle client_disconnected";
        return;
    }

    if (m_fronthaul_bss_teardown.disconnected(fd)) {
        LOG(ERROR) << "AP manager fd=" << fd << " disconnected before completing BSS teardown";
    }

    auto handle_disconnect = [&](const std::string &fronthaul_iface) {
        auto &radio_manager = m_radio_managers[fronthaul_iface];

        bool found_fd = false;
        if (fd == radio_manager.ap_manager_fd) {
            LOG(DEBUG) << "AP Manager " << fronthaul_iface << " disconnected";
            radio_manager.ap_manager_fd = net::FileDescriptor::invalid_descriptor;
            if (radio_manager.monitor_fd != net::FileDescriptor::invalid_descriptor) {
                m_cmdu_server->disconnect(radio_manager.monitor_fd);
            }
            found_fd = true;
        } else if (fd == radio_manager.monitor_fd) {
            LOG(DEBUG) << "Monitor " << fronthaul_iface << " disconnected";
            radio_manager.monitor_fd = net::FileDescriptor::invalid_descriptor;
            AgentDB::get()->dm_fronthaul_disconnected(radio_manager.dm_instance);
            if (radio_manager.ap_manager_fd != net::FileDescriptor::invalid_descriptor) {
                fronthaul_reset(radio_manager);
            }
            found_fd = true;
        }
        if (found_fd) {
            LOG(DEBUG) << "agent_reset!";
            radio_manager.fronthaul_started = false;
            agent_reset();
            return true;
        }
        return false;
    };

    for (auto &radio_manager_map_element : m_radio_managers.get()) {
        const auto &fronthaul_iface = radio_manager_map_element.first;
        if (handle_disconnect(fronthaul_iface)) {
            return;
        }
    }

    const auto &zwdfs_radio_manager = m_radio_managers.get_zwdfs();
    if (zwdfs_radio_manager) {
        if (handle_disconnect(zwdfs_radio_manager->first)) {
            return;
        }
    }
    LOG(INFO) << "Uknown client socket disconnected!";
}

bool slave_thread::fsm_all()
{
    if (m_fronthaul_bss_teardown.active()) {
        if (m_fronthaul_bss_teardown.ready(std::chrono::steady_clock::now())) {
            for (const auto &pending : m_fronthaul_bss_teardown.pending()) {
                LOG(ERROR) << "Timed out waiting for BSS teardown on " << pending.second
                           << (m_reset_after_fronthaul_bss_teardown ? "; continuing Agent reset"
                                                                    : "; finishing teardown retry");
            }

            const bool reset_agent = m_reset_after_fronthaul_bss_teardown;
            m_fronthaul_bss_teardown.reset();
            m_reset_after_fronthaul_bss_teardown = false;

            if (reset_agent) {
                agent_reset();
            } else {
                // A replay is attempted once after the AP manager attaches again. Do not block
                // Agent recovery indefinitely if the AP manager still cannot apply the teardown.
                for (const auto &radio_iface : m_current_fronthaul_bss_teardown_retries) {
                    if (m_pending_fronthaul_bss_teardown_retries.erase(radio_iface) != 0) {
                        LOG(ERROR) << "Final BSS teardown retry failed on " << radio_iface
                                   << "; continuing Agent recovery";
                    }
                }
                m_current_fronthaul_bss_teardown_retries.clear();
            }
        }
        return true;
    }
    auto radio_fsm = [&](const sManagedRadio &radio_manager, const std::string &fronthaul_iface) {
        if (!monitor_heartbeat_check(fronthaul_iface) ||
            !ap_manager_heartbeat_check(fronthaul_iface)) {
            fronthaul_reset(radio_manager);
        }
        return true;
    };

    // Running the FSM only if not on STATE_OPERATIONAL, to perform this state only once.
    // The state will execute once from the state STATE_WAIT_FOR_AUTO_CONFIGURATION_COMPLETE once
    // after the Agent is configured.
    if (m_agent_state != eSlaveState::STATE_OPERATIONAL) {
        if (!agent_fsm()) {
            return false;
        }
    } else {
        if (!m_radio_managers.do_on_each_radio_manager(radio_fsm)) {
            return false;
        }
    }

    return true;
}

bool slave_thread::handle_cmdu(int fd, ieee1905_1::CmduMessageRx &cmdu_rx)
{
    // Find for each radio sockets the message has received.
    std::string fronthaul_iface;
    for (auto &radio_manager_map_element : m_radio_managers.get()) {
        auto &radio_manager = radio_manager_map_element.second;
        if (fd == radio_manager.ap_manager_fd || fd == radio_manager.monitor_fd) {
            fronthaul_iface = radio_manager_map_element.first;
        }
    }

    if (cmdu_rx.getMessageType() == ieee1905_1::eMessageType::VENDOR_SPECIFIC_MESSAGE) {

        const auto &zwdfs_radio_manager = m_radio_managers.get_zwdfs();
        if (fronthaul_iface.empty() && zwdfs_radio_manager) {
            fronthaul_iface = zwdfs_radio_manager->first;
        }

        auto beerocks_header = message_com::parse_intel_vs_message(cmdu_rx);

        if (!beerocks_header) {
            // A vendor specific message of another vendor (a TP-Link
            // extender sends its own): not for us.
            LOG(DEBUG) << "Vendor specific message of another vendor, ignored";
            return false;
        }

        switch (beerocks_header->action()) {
        case beerocks_message::ACTION_CONTROL: {
            return handle_cmdu_control_message(fd, beerocks_header);
        } break;
        case beerocks_message::ACTION_BACKHAUL: {
            return handle_cmdu_backhaul_manager_message(fd, beerocks_header);
        } break;
        case beerocks_message::ACTION_PLATFORM: {
            return handle_cmdu_platform_manager_message(fd, beerocks_header);
        } break;
        case beerocks_message::ACTION_APMANAGER: {
            return handle_cmdu_ap_manager_message(fronthaul_iface, fd, cmdu_rx, beerocks_header);
        } break;
        case beerocks_message::ACTION_MONITOR: {
            return handle_cmdu_monitor_message(fronthaul_iface, fd, beerocks_header);
        } break;
        default: {
            LOG(ERROR) << "Unknown message, action: " << int(beerocks_header->action());
        }
        }
    } else if (!fronthaul_iface.empty() && fd == m_radio_managers[fronthaul_iface].ap_manager_fd) {
        // Handle IEEE 1905.1 messages from the AP Manager
        return handle_cmdu_ap_manager_ieee1905_1_message(fronthaul_iface, fd, cmdu_rx);
    } else if (!fronthaul_iface.empty() && fd == m_radio_managers[fronthaul_iface].monitor_fd) {
        // Handle IEEE 1905.1 messages from the Monitor
        return handle_cmdu_monitor_ieee1905_1_message(fronthaul_iface, fd, cmdu_rx);
    } else {
        // Handle IEEE 1905.1 messages from the Controller
        return handle_cmdu_control_ieee1905_1_message(fd, cmdu_rx);
    }
    return true;
}

bool slave_thread::handle_cmdu_from_broker(uint32_t iface_index, const sMacAddr &dst_mac,
                                           const sMacAddr &src_mac,
                                           ieee1905_1::CmduMessageRx &cmdu_rx)
{
    // A recovered Controller may already send configuration while teardown is pending.
    // Finish the reset first; fresh autoconfiguration will run after backhaul recovery.
    if (m_fronthaul_bss_teardown.active()) {
        return true;
    }
    {
        auto db = AgentDB::get();
        // Filter messages which are not destined to this agent
        if (dst_mac != beerocks::net::network_utils::MULTICAST_1905_MAC_ADDR &&
            dst_mac != db->bridge.mac) {
            LOG(DEBUG) << "handle_cmdu() - dropping msg, dst_mac=" << dst_mac
                       << ", local_bridge_mac=" << db->bridge.mac;
            return true;
        }

        // Update controller last contact time
        if (db->controller_info.bridge_mac == src_mac) {
            db->controller_info.last_controller_contact_time = std::chrono::steady_clock::now();
        }
    }

    switch (cmdu_rx.getMessageType()) {
    case ieee1905_1::eMessageType::VENDOR_SPECIFIC_MESSAGE: {
        auto beerocks_header = message_com::parse_intel_vs_message(cmdu_rx);

        if (!beerocks_header) {
            // A vendor specific message of another vendor (a TP-Link
            // extender sends its own): not for us.
            LOG(DEBUG) << "Vendor specific message of another vendor, ignored";
            return false;
        }

        if (beerocks_header->action() != beerocks_message::ACTION_CONTROL) {
            LOG(ERROR) << "Unknown message, action: " << std::hex << int(beerocks_header->action());
            return false;
        }

        m_task_pool.handle_cmdu(cmdu_rx, iface_index, dst_mac, src_mac,
                                beerocks::net::FileDescriptor::invalid_descriptor, beerocks_header);
        return true;
    }
    case ieee1905_1::eMessageType::CLIENT_ASSOCIATION_CONTROL_REQUEST_MESSAGE:
        return handle_client_association_request(cmdu_rx);
    case ieee1905_1::eMessageType::CLIENT_STEERING_REQUEST_MESSAGE:
        return handle_client_steering_request(cmdu_rx);
    default: {
        m_task_pool.handle_cmdu(cmdu_rx, iface_index, dst_mac, src_mac,
                                beerocks::net::FileDescriptor::invalid_descriptor);
    }
    }
    return true;
}

////////////////////////////////////////////////////////////////////////
////////////////////////// HANDLE CMDU ACTIONS /////////////////////////
////////////////////////////////////////////////////////////////////////

bool slave_thread::handle_cmdu_control_ieee1905_1_message(int fd,
                                                          ieee1905_1::CmduMessageRx &cmdu_rx)
{
    auto cmdu_message_type = cmdu_rx.getMessageType();

    switch (cmdu_message_type) {
    case ieee1905_1::eMessageType::ACK_MESSAGE:
        return handle_ack_message(fd, cmdu_rx);
    case ieee1905_1::eMessageType::AP_METRICS_QUERY_MESSAGE:
        return handle_ap_metrics_query(fd, cmdu_rx);
    case ieee1905_1::eMessageType::BEACON_METRICS_QUERY_MESSAGE:
        return handle_beacon_metrics_query(fd, cmdu_rx);
    case ieee1905_1::eMessageType::HIGHER_LAYER_DATA_MESSAGE:
        return handle_1905_higher_layer_data_message(fd, cmdu_rx);
    case ieee1905_1::eMessageType::UNASSOCIATED_STA_LINK_METRICS_QUERY_MESSAGE:
        return handle_unassoc_sta_link_metric_query(fd, cmdu_rx);
    default:
        LOG(ERROR) << "Unknown CMDU message type: " << std::hex << int(cmdu_message_type);
        return false;
    }

    return true;
}

bool slave_thread::handle_cmdu_ap_manager_ieee1905_1_message(const std::string &fronthaul_iface,
                                                             int fd,
                                                             ieee1905_1::CmduMessageRx &cmdu_rx)
{
    auto cmdu_message_type = cmdu_rx.getMessageType();
    switch (cmdu_message_type) {
    // Forward unhandled messages to the backhaul manager (probably headed to the controller)
    default:
        const auto mid = cmdu_rx.getMessageId();
        LOG(DEBUG) << "Forwarding ieee1905 message " << int(cmdu_message_type)
                   << " to backhaul_manager, mid = " << std::hex << int(mid);

        if (!m_backhaul_manager_client->forward_cmdu(cmdu_rx)) {
            LOG(ERROR) << "Failed forwarding message 0x" << std::hex << int(cmdu_message_type)
                       << " to backhaul_manager";

            return false;
        }
    }

    return true;
}

bool slave_thread::handle_cmdu_monitor_ieee1905_1_message(const std::string &fronthaul_iface,
                                                          int fd,
                                                          ieee1905_1::CmduMessageRx &cmdu_rx)
{
    auto cmdu_message_type = cmdu_rx.getMessageType();
    switch (cmdu_message_type) {
    case ieee1905_1::eMessageType::AP_METRICS_RESPONSE_MESSAGE:
        return handle_monitor_ap_metrics_response(fronthaul_iface, fd, cmdu_rx);
    default:
        LOG(ERROR) << "Unknown CMDU message type: " << std::hex << int(cmdu_message_type);
        return false;
    }
}

bool slave_thread::handle_cmdu_control_message(int fd,
                                               std::shared_ptr<beerocks_header> beerocks_header)
{
    if (beerocks_header->actionhdr()->direction() == beerocks::BEEROCKS_DIRECTION_CONTROLLER) {
        return true;
    }

    // Scope this code block to prevent shadowing of "db" and "radio" variables internally on the
    // switch case.
    std::string fronthaul_iface;
    {
        auto db    = AgentDB::get();
        auto radio = db->get_radio_by_mac(beerocks_header->actionhdr()->radio_mac(),
                                          AgentDB::eMacType::RADIO);
        if (!radio) {
            LOG(DEBUG) << "Radio " << beerocks_header->actionhdr()->radio_mac()
                       << " does not exist on the db";
            return false;
        }

        fronthaul_iface = radio->front.iface_name;

        // ZWDFS Radio should ignore messages from the Controller
        if (radio->front.zwdfs) {
            return true;
        }
    }

    auto &radio_manager = m_radio_managers[fronthaul_iface];

    if (m_agent_state == STATE_STOPPED) {
        return true;
    }

    switch (beerocks_header->action_op()) {
    case beerocks_message::ACTION_CONTROL_ARP_QUERY_REQUEST: {
        LOG(TRACE) << "ACTION_CONTROL_ARP_QUERY_REQUEST";
        auto request_in =
            beerocks_header->addClass<beerocks_message::cACTION_CONTROL_ARP_QUERY_REQUEST>();
        if (request_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_CONTROL_ARP_QUERY_REQUEST failed";
            return false;
        }
        auto request_out =
            message_com::create_vs_message<beerocks_message::cACTION_PLATFORM_ARP_QUERY_REQUEST>(
                cmdu_tx, beerocks_header->id());
        if (request_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        // notify platform manager
        request_out->params() = request_in->params();
        m_platform_manager_client->send_cmdu(cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_CONTROL_HOSTAP_SET_RESTRICTED_FAILSAFE_CHANNEL_REQUEST: {
        LOG(DEBUG) << "received ACTION_CONTROL_HOSTAP_SET_RESTRICTED_FAILSAFE_CHANNEL_REQUEST";

        auto request_in = beerocks_header->addClass<
            beerocks_message::cACTION_CONTROL_HOSTAP_SET_RESTRICTED_FAILSAFE_CHANNEL_REQUEST>();
        if (request_in == nullptr) {
            LOG(ERROR)
                << "addClass cACTION_CONTROL_HOSTAP_SET_RESTRICTED_FAILSAFE_CHANNEL_REQUEST failed";
            return false;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_HOSTAP_SET_RESTRICTED_FAILSAFE_CHANNEL_REQUEST>(
            cmdu_tx);
        if (request_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        LOG(DEBUG) << "send ACTION_APMANAGER_HOSTAP_SET_RESTRICTED_FAILSAFE_CHANNEL_REQUEST";
        request_out->params() = request_in->params();
        send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_CONTROL_BSS_SET_QOS_MANAGEMENT_REQUEST: {
        LOG(DEBUG) << "received ACTION_CONTROL_BSS_SET_QOS_MANAGEMENT_REQUEST";

        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_BSS_SET_QOS_MANAGEMENT_REQUEST>();
        if (request_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_CONTROL_BSS_SET_QOS_MANAGEMENT_REQUEST failed";
            return false;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_BSS_SET_QOS_MANAGEMENT_REQUEST>(cmdu_tx);
        if (request_out == nullptr) {
            LOG(ERROR) << "Failed building ACTION_APMANAGER_BSS_SET_QOS_MANAGEMENT_REQUEST";
            return false;
        }

        request_out->bssid()       = request_in->bssid();
        request_out->mscs_enable() = request_in->mscs_enable();
        request_out->scs_enable()  = request_in->scs_enable();

        send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_CONTROL_HOSTAP_CHANNEL_SWITCH_ACS_START: {
        LOG(DEBUG) << "received ACTION_CONTROL_HOSTAP_CHANNEL_SWITCH_ACS_START";
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_HOSTAP_CHANNEL_SWITCH_ACS_START>();
        if (request_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_CONTROL_HOSTAP_CHANNEL_SWITCH_ACS_START failed";
            return false;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_HOSTAP_CHANNEL_SWITCH_ACS_START>(
            cmdu_tx, beerocks_header->id());
        if (request_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        LOG(DEBUG) << "send cACTION_APMANAGER_HOSTAP_CHANNEL_SWITCH_ACS_START " << fronthaul_iface;
        request_out->cs_params() = request_in->cs_params();
        send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_CONTROL_CLIENT_START_MONITORING_REQUEST: {
        LOG(DEBUG) << "received ACTION_CONTROL_CLIENT_START_MONITORING_REQUEST";
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_CLIENT_START_MONITORING_REQUEST>();
        if (request_in == nullptr) {
            LOG(ERROR) << "addClass ACTION_CONTROL_CLIENT_START_MONITORING_REQUEST failed";
            return false;
        }

        std::string client_mac = tlvf::mac_to_string(request_in->params().mac);
        std::string client_bridge_4addr_mac =
            tlvf::mac_to_string(request_in->params().bridge_4addr_mac);
        std::string client_ip = network_utils::ipv4_to_string(request_in->params().ipv4);

        LOG(DEBUG) << "START_MONITORING_REQUEST: mac=" << client_mac << " ip=" << client_ip
                   << " bridge_4addr_mac=" << client_bridge_4addr_mac;

        //notify monitor
        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_MONITOR_CLIENT_START_MONITORING_REQUEST>(
            cmdu_tx, beerocks_header->id());
        if (request_out == nullptr) {
            LOG(ERROR) << "Failed building ACTION_MONITOR_CLIENT_START_MONITORING_REQUEST message!";
            return false;
        }
        request_out->params() = request_in->params();
        send_cmdu(radio_manager.monitor_fd, cmdu_tx);
        break;
    }

    case beerocks_message::ACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_REQUEST: {
        LOG(DEBUG) << "received ACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_REQUEST";

        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_REQUEST>();
        if (request_in == nullptr) {
            LOG(ERROR) << "addClass ACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_REQUEST failed";
            return false;
        }

        auto db = AgentDB::get();
#ifdef BWL_TYPE_NL80211
        // The nl80211 backhaul station can't measure other stations (its
        // measurement never answers, which leaves the backhaul manager busy
        // for good): the access point measures them, as on a wired backhaul.
        constexpr bool bsta_measures = false;
        // It listens to their frames, the client's IP address only lets it
        // make an idle client answer: never a monitor (ARP) measurement.
        constexpr bool ap_measures_cross = true;
#else
        constexpr bool bsta_measures     = true;
        constexpr bool ap_measures_cross = false;
#endif
        if (bsta_measures && request_in->params().cross &&
            (request_in->params().ipv4.oct[0] == 0) &&
            db->backhaul.connection_type == AgentDB::sBackhaul::eConnectionType::Wireless) {
            auto request_out = message_com::create_vs_message<
                beerocks_message::cACTION_BACKHAUL_CLIENT_RX_RSSI_MEASUREMENT_REQUEST>(
                cmdu_tx, beerocks_header->id());
            if (request_out == nullptr) {
                LOG(ERROR) << "Failed building ACTION_BACKHAUL_CLIENT_RX_RSSI_MEASUREMENT_REQUEST "
                              "message!";
                return false;
            }

            request_out->params() = request_in->params();
            m_backhaul_manager_client->send_cmdu(cmdu_tx);
        } else if (request_in->params().cross &&
                   (ap_measures_cross ||
                    request_in->params().ipv4.oct[0] ==
                        0)) { // unconnected client cross --> send to ap_manager
            auto request_out = message_com::create_vs_message<
                beerocks_message::cACTION_APMANAGER_CLIENT_RX_RSSI_MEASUREMENT_REQUEST>(
                cmdu_tx, beerocks_header->id());
            if (request_out == nullptr) {
                LOG(ERROR) << "Failed building ACTION_APMANAGER_CLIENT_RX_RSSI_MEASUREMENT_REQUEST "
                              "message!";
                return false;
            }
            request_out->params() = request_in->params();
            send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);
        } else {
            auto request_out = message_com::create_vs_message<
                beerocks_message::cACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_REQUEST>(
                cmdu_tx, beerocks_header->id());
            if (request_out == nullptr) {
                LOG(ERROR)
                    << "Failed building ACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_REQUEST message!";
                return false;
            }
            request_out->params() = request_in->params();
            send_cmdu(radio_manager.monitor_fd, cmdu_tx);
        }

        LOG(INFO) << "rx_rssi measurement request for client mac=" << request_in->params().mac
                  << " ip=" << network_utils::ipv4_to_string(request_in->params().ipv4)
                  << " channel=" << int(request_in->params().channel) << " bandwidth="
                  << beerocks::utils::convert_bandwidth_to_string(
                         (beerocks::eWiFiBandwidth)request_in->params().bandwidth)
                  << " cross=" << int(request_in->params().cross)
                  << " id=" << int(beerocks_header->id());
        break;
    }
    case beerocks_message::ACTION_CONTROL_CLIENT_DISCONNECT_REQUEST: {
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_CLIENT_DISCONNECT_REQUEST>();
        if (request_in == nullptr) {
            LOG(ERROR) << "addClass ACTION_CONTROL_CLIENT_DISCONNECT_REQUEST failed";
            return false;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_CLIENT_DISCONNECT_REQUEST>(cmdu_tx,
                                                                           beerocks_header->id());
        if (request_out == nullptr) {
            LOG(ERROR) << "Failed building ACTION_APMANAGER_CLIENT_DISCONNECT_REQUEST message!";
            return false;
        }

        request_out->mac()    = request_in->mac();
        request_out->vap_id() = request_in->vap_id();
        request_out->type()   = request_in->type();
        request_out->reason() = request_in->reason();
        request_out->src()    = request_in->src();

        send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_CONTROL_CLIENT_NEW_IP_ADDRESS_NOTIFICATION: {
        LOG(DEBUG) << "received ACTION_CONTROL_CLIENT_NEW_IP_ADDRESS_NOTIFICATION";
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_CLIENT_NEW_IP_ADDRESS_NOTIFICATION>();
        if (!notification_in) {
            LOG(ERROR) << "addClass ACTION_CONTROL_CLIENT_NEW_IP_ADDRESS_NOTIFICATION failed";
            return false;
        }

        // Notify monitor
        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_MONITOR_CLIENT_NEW_IP_ADDRESS_NOTIFICATION>(cmdu_tx);
        if (!notification_out) {
            LOG(ERROR)
                << "Failed building cACTION_MONITOR_CLIENT_NEW_IP_ADDRESS_NOTIFICATION message!";
            return false;
        }

        notification_out->mac()  = notification_in->mac();
        notification_out->ipv4() = notification_in->ipv4();
        send_cmdu(radio_manager.monitor_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_CONTROL_CHANGE_MODULE_LOGGING_LEVEL: {
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_CHANGE_MODULE_LOGGING_LEVEL>();
        if (request_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_CONTROL_CHANGE_MODULE_LOGGING_LEVEL failed";
            return false;
        }
        bool all = false;
        if (request_in->params().module_name == beerocks::BEEROCKS_PROCESS_ALL) {
            all = true;
        }
        if (all || request_in->params().module_name == beerocks::BEEROCKS_PROCESS_SLAVE) {
            logger.set_log_level_state((eLogLevel)request_in->params().log_level,
                                       request_in->params().enable);
        }
        if (all || request_in->params().module_name == beerocks::BEEROCKS_PROCESS_MONITOR) {
            auto request_out = message_com::create_vs_message<
                beerocks_message::cACTION_MONITOR_CHANGE_MODULE_LOGGING_LEVEL>(cmdu_tx);
            if (request_out == nullptr) {
                LOG(ERROR) << "Failed building message!";
                return false;
            }
            request_out->params() = request_in->params();
            send_cmdu(radio_manager.monitor_fd, cmdu_tx);
        }
        if (all || request_in->params().module_name == beerocks::BEEROCKS_PROCESS_PLATFORM) {
            auto request_out = message_com::create_vs_message<
                beerocks_message::cACTION_PLATFORM_CHANGE_MODULE_LOGGING_LEVEL>(cmdu_tx);
            if (request_out == nullptr) {
                LOG(ERROR) << "Failed building message!";
                return false;
            }
            request_out->params() = request_in->params();
            m_platform_manager_client->send_cmdu(cmdu_tx);
        }
        break;
    }
    case beerocks_message::ACTION_CONTROL_HOSTAP_STATS_MEASUREMENT_REQUEST: {
        if (radio_manager.monitor_fd == beerocks::net::FileDescriptor::invalid_descriptor) {
            break;
        }
        // LOG(TRACE) << "received ACTION_CONTROL_HOSTAP_STATS_MEASUREMENT_REQUEST"; // floods the log
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_HOSTAP_STATS_MEASUREMENT_REQUEST>();
        if (request_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_CONTROL_HOSTAP_STATS_MEASUREMENT_REQUEST failed";
            return false;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_MONITOR_HOSTAP_STATS_MEASUREMENT_REQUEST>(
            cmdu_tx, beerocks_header->id());
        if (request_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        request_out->sync() = request_in->sync();
        send_cmdu(radio_manager.monitor_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_CONTROL_HOSTAP_SET_NEIGHBOR_11K_REQUEST: {
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_HOSTAP_SET_NEIGHBOR_11K_REQUEST>();
        if (request_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_CONTROL_HOSTAP_SET_NEIGHBOR_11K_REQUEST failed";
            return false;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_HOSTAP_SET_NEIGHBOR_11K_REQUEST>(
            cmdu_tx, beerocks_header->id());
        if (request_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        request_out->params() = request_in->params();
        send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_CONTROL_HOSTAP_REMOVE_NEIGHBOR_11K_REQUEST: {
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_HOSTAP_REMOVE_NEIGHBOR_11K_REQUEST>();
        if (request_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_CONTROL_HOSTAP_REMOVE_NEIGHBOR_11K_REQUEST failed";
            return false;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_HOSTAP_REMOVE_NEIGHBOR_11K_REQUEST>(
            cmdu_tx, beerocks_header->id());
        if (request_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        request_out->params() = request_in->params();
        send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_CONTROL_CLIENT_BEACON_11K_REQUEST: {
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_CLIENT_BEACON_11K_REQUEST>();
        if (request_in == nullptr) {
            LOG(ERROR) << "addClass ACTION_CONTROL_CLIENT_BEACON_11K_REQUEST failed";
            return false;
        }

        auto db = AgentDB::get();

        //LOG(DEBUG) << "ACTION_CONTROL_CLIENT_BEACON_11K_REQUEST";
        // override ssid in case of:
        if (request_in->params().use_optional_ssid &&
            std::string((char *)request_in->params().ssid).empty()) {
            //LOG(DEBUG) << "ssid field is empty! using slave ssid -> " << config.ssid;
            string_utils::copy_string(request_in->params().ssid, db->device_conf.front_radio.ssid,
                                      message::WIFI_SSID_MAX_LENGTH);
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_MONITOR_CLIENT_BEACON_11K_REQUEST>(cmdu_tx,
                                                                         beerocks_header->id());
        if (request_out == nullptr) {
            LOG(ERROR) << "Failed building ACTION_MONITOR_CLIENT_BEACON_11K_REQUEST message!";
            return false;
        }
        request_out->params() = request_in->params();

        send_cmdu(radio_manager.monitor_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_CONTROL_HOSTAP_UPDATE_STOP_ON_FAILURE_ATTEMPTS_REQUEST: {
        auto request_in = beerocks_header->addClass<
            beerocks_message::cACTION_CONTROL_HOSTAP_UPDATE_STOP_ON_FAILURE_ATTEMPTS_REQUEST>();
        if (request_in == nullptr) {
            LOG(ERROR)
                << "addClass cACTION_CONTROL_HOSTAP_UPDATE_STOP_ON_FAILURE_ATTEMPTS_REQUEST failed";
            return false;
        }
        auto db = AgentDB::get();

        db->device_conf.stop_on_failure_attempts = request_in->attempts();
        radio_manager.stop_on_failure_attempts   = db->device_conf.stop_on_failure_attempts;
        LOG(DEBUG) << "stop_on_failure_attempts new value: "
                   << db->device_conf.stop_on_failure_attempts;

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_UPDATE_STOP_ON_FAILURE_ATTEMPTS_REQUEST>(cmdu_tx);
        if (request_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        request_out->attempts() = request_in->attempts();
        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_CONTROL_STEERING_CLIENT_SET_GROUP_REQUEST: {
        LOG(TRACE) << "ACTION_CONTROL_STEERING_CLIENT_SET_GROUP_REQUEST";
        auto update =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_STEERING_CLIENT_SET_GROUP_REQUEST>();
        if (update == nullptr) {
            LOG(ERROR) << "addClass failed";
            return false;
        }

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_MONITOR_STEERING_CLIENT_SET_GROUP_REQUEST>(
            cmdu_tx, beerocks_header->id());

        if (notification_out == nullptr) {
            LOG(ERROR)
                << "Failed building cACTION_MONITOR_STEERING_CLIENT_SET_GROUP_REQUEST message!";
            break;
        }
        notification_out->params() = update->params();

        LOG(DEBUG) << std::endl
                   << "remove = " << int(update->params().remove) << std::endl
                   << "steeringGroupIndex = " << update->params().steeringGroupIndex << std::endl
                   << "bssid = " << update->params().cfg.bssid << std::endl
                   << "utilCheckIntervalSec = " << update->params().cfg.utilCheckIntervalSec
                   << std::endl
                   << "utilAvgCount = " << update->params().cfg.utilAvgCount << std::endl
                   << "inactCheckIntervalSec = " << update->params().cfg.inactCheckIntervalSec
                   << std::endl
                   << "inactCheckThresholdSec = " << update->params().cfg.inactCheckThresholdSec
                   << std::endl;

        send_cmdu(radio_manager.monitor_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_CONTROL_STEERING_CLIENT_SET_REQUEST: {
        auto update =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_STEERING_CLIENT_SET_REQUEST>();
        if (update == nullptr) {
            LOG(ERROR) << "addClass failed";
            return false;
        }
        LOG(TRACE) << "ACTION_CONTROL_STEERING_CLIENT_SET_REQUEST for BSSID "
                   << update->params().bssid;

        // send to Monitor
        auto notification_mon_out = message_com::create_vs_message<
            beerocks_message::cACTION_MONITOR_STEERING_CLIENT_SET_REQUEST>(cmdu_tx,
                                                                           beerocks_header->id());

        if (notification_mon_out == nullptr) {
            LOG(ERROR) << "Failed building cACTION_MONITOR_STEERING_CLIENT_SET_REQUEST message!";
            break;
        }

        notification_mon_out->params() = update->params();

        send_cmdu(radio_manager.monitor_fd, cmdu_tx);

        // send to AP MANAGER
        auto notification_ap_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_STEERING_CLIENT_SET_REQUEST>(cmdu_tx,
                                                                             beerocks_header->id());

        if (notification_ap_out == nullptr) {
            LOG(ERROR) << "Failed building cACTION_APMANAGER_STEERING_CLIENT_SET_REQUEST message!";
            break;
        }

        notification_ap_out->params() = update->params();

        LOG(DEBUG) << std::endl
                   << "remove = " << notification_ap_out->params().remove << std::endl
                   << "steeringGroupIndex = " << notification_ap_out->params().steeringGroupIndex
                   << std::endl
                   << "client_mac = " << notification_ap_out->params().client_mac << std::endl
                   << "bssid = " << update->params().bssid << std::endl
                   << "config.snrProbeHWM = " << notification_ap_out->params().config.snrProbeHWM
                   << std::endl
                   << "config.snrProbeLWM = " << notification_ap_out->params().config.snrProbeLWM
                   << std::endl
                   << "config.snrAuthHWM = " << notification_ap_out->params().config.snrAuthHWM
                   << std::endl
                   << "config.snrAuthLWM = " << notification_ap_out->params().config.snrAuthLWM
                   << std::endl
                   << "config.snrInactXing = " << notification_ap_out->params().config.snrInactXing
                   << std::endl
                   << "config.snrHighXing = " << notification_ap_out->params().config.snrHighXing
                   << std::endl
                   << "config.snrLowXing = " << notification_ap_out->params().config.snrLowXing
                   << std::endl
                   << "config.authRejectReason = "
                   << notification_ap_out->params().config.authRejectReason << std::endl;

        send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);

        break;
    }
    case beerocks_message::ACTION_CONTROL_CHANNEL_SCAN_TRIGGER_SCAN_REQUEST: {
        LOG(TRACE) << "ACTION_CONTROL_CHANNEL_SCAN_TRIGGER_SCAN_REQUEST";
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_CHANNEL_SCAN_TRIGGER_SCAN_REQUEST>();
        if (!request_in) {
            LOG(ERROR) << "addClass cACTION_CONTROL_CHANNEL_SCAN_TRIGGER_SCAN_REQUEST failed";
            return false;
        }

        auto db = AgentDB::get();

        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            return false;
        }

        bool radio_5g = (radio->wifi_channel.get_freq_type() == beerocks::FREQ_5G);

        // If received scan request and ZWDFS CAC is about to finish refuse to start the
        // background scan only on the 5G radio.
        LOG(DEBUG) << "zwdfs_cac_remaining_time_sec=" << db->statuses.zwdfs_cac_remaining_time_sec;
        if (radio_5g && db->statuses.zwdfs_cac_remaining_time_sec > 0) {
            constexpr uint8_t ETSI_CAC_TIME_SEC = 72; // ETSI CAC time sec (60) * factor of 1.2
            float dwell_time_sec                = request_in->scan_params().dwell_time_ms / 1000.0;
            auto number_of_channel_to_scan      = request_in->scan_params().channel_pool_size;

            constexpr float SCAN_TIME_FACTOR = 89.1;
            // scan time factor (89.1) is calculated in this way:
            // factor * (scan_break_time / slice_size + 1) = 89.1
            // when: factor=1.1, scan_break_time=1600ms, slice_size=20ms
            auto total_scan_time = number_of_channel_to_scan * dwell_time_sec * SCAN_TIME_FACTOR;
            LOG(DEBUG) << "total_scan_time=" << total_scan_time
                       << " on number_of_channels=" << number_of_channel_to_scan;

            if (db->statuses.zwdfs_cac_remaining_time_sec < ETSI_CAC_TIME_SEC &&
                db->statuses.zwdfs_cac_remaining_time_sec < total_scan_time) {
                LOG(DEBUG) << "Refuse DCS scan";
                auto notification = message_com::create_vs_message<
                    beerocks_message::cACTION_MONITOR_CHANNEL_SCAN_ABORTED_NOTIFICATION>(cmdu_tx);
                if (!notification) {
                    LOG(ERROR)
                        << "Failed building cACTION_MONITOR_CHANNEL_SCAN_ABORTED_NOTIFICATION msg";
                    return false;
                }

                send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
                break;
            }
        }

        radio->statuses.channel_scan_in_progress = true;

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_MONITOR_CHANNEL_SCAN_TRIGGER_SCAN_REQUEST>(cmdu_tx);
        if (!request_out) {
            LOG(ERROR)
                << "Failed building cACTION_MONITOR_CHANNEL_SCAN_TRIGGER_SCAN_REQUEST message!";
            return false;
        }

        request_out->scan_params() = request_in->scan_params();

        LOG(DEBUG) << "send cACTION_MONITOR_CHANNEL_SCAN_TRIGGER_SCAN_REQUEST";
        send_cmdu(radio_manager.monitor_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_CONTROL_CHANNEL_SCAN_DUMP_RESULTS_REQUEST: {
        LOG(TRACE) << "ACTION_CONTROL_CHANNEL_SCAN_DUMP_RESULTS_REQUEST";
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_CONTROL_CHANNEL_SCAN_DUMP_RESULTS_REQUEST>();
        if (!request_in) {
            LOG(ERROR) << "addClass cACTION_CONTROL_CHANNEL_SCAN_DUMP_RESULTS_REQUEST failed";
            return false;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_MONITOR_CHANNEL_SCAN_DUMP_RESULTS_REQUEST>(cmdu_tx);
        if (!request_out) {
            LOG(ERROR)
                << "Failed building cACTION_MONITOR_CHANNEL_SCAN_DUMP_RESULTS_REQUEST message!";
            return false;
        }

        LOG(DEBUG) << "send cACTION_MONITOR_CHANNEL_SCAN_DUMP_RESULTS_REQUEST";
        send_cmdu(radio_manager.monitor_fd, cmdu_tx);
        break;
    }
    default: {
        LOG(ERROR) << "Unknown CONTROL message, action_op: " << int(beerocks_header->action_op());
        return false;
    }
    }

    return true;
}

bool slave_thread::handle_cmdu_backhaul_manager_message(
    int fd, std::shared_ptr<beerocks_header> beerocks_header)
{
    if (!m_backhaul_manager_client) {
        LOG(ERROR) << "backhaul_socket == nullptr";
        return true;
    }

    switch (beerocks_header->action_op()) {
    case beerocks_message::ACTION_BACKHAUL_REGISTER_RESPONSE: {
        LOG(DEBUG) << "received ACTION_BACKHAUL_REGISTER_RESPONSE";
        if (m_agent_state == STATE_WAIT_FOR_BACKHAUL_MANAGER_REGISTER_RESPONSE) {
            auto response =
                beerocks_header->addClass<beerocks_message::cACTION_BACKHAUL_REGISTER_RESPONSE>();
            if (!response) {
                LOG(ERROR) << "Failed building message!";
                return false;
            }
            LOG(DEBUG) << "goto STATE_JOIN_INIT";
            m_agent_state = STATE_JOIN_INIT;
        } else {
            LOG(ERROR) << "slave_state != STATE_WAIT_FOR_BACKHAUL_MANAGER_REGISTER_RESPONSE";
        }
        break;
    }

    case beerocks_message::ACTION_BACKHAUL_ENABLE_APS_REQUEST: {
        auto notification_in =
            beerocks_header->addClass<beerocks_message::cACTION_BACKHAUL_ENABLE_APS_REQUEST>();
        if (!notification_in) {
            LOG(ERROR) << "Failed building cACTION_BACKHAUL_ENABLE_APS_REQUEST message!";
            return false;
        }

        auto front_iface_str = notification_in->iface();
        LOG(DEBUG) << "Received ACTION_BACKHAUL_ENABLE_APS_REQUEST iface=" << front_iface_str;

        auto &radio_manager = m_radio_managers[front_iface_str];

        auto notification_out =
            message_com::create_vs_message<beerocks_message::cACTION_APMANAGER_ENABLE_APS_REQUEST>(
                cmdu_tx);
        if (!notification_out) {
            LOG(ERROR) << "Failed building ACTION_APMANAGER_ENABLE_APS_REQUEST message!";
            return false;
        }

        notification_out->channel()        = notification_in->channel();
        notification_out->bandwidth()      = notification_in->bandwidth();
        notification_out->center_channel() = notification_in->center_channel();
        LOG(DEBUG) << "Sending ACTION_APMANAGER_ENABLE_APS_REQUEST";
        send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);

        radio_manager.configuration_in_progress = true;

        break;
    }

    case beerocks_message::ACTION_BACKHAUL_CONNECTED_NOTIFICATION: {

        auto notification =
            beerocks_header->addClass<beerocks_message::cACTION_BACKHAUL_CONNECTED_NOTIFICATION>();
        if (!notification) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        LOG(DEBUG) << "received ACTION_BACKHAUL_CONNECTED_NOTIFICATION";

        if (m_agent_state != STATE_WAIT_FOR_BACKHAUL_MANAGER_CONNECTED_NOTIFICATION) {
            LOG(WARNING) << "Unexpected Backhaul connected notification, Agent state="
                         << m_agent_state;
        }

        LOG(DEBUG) << "goto STATE_BACKHAUL_MANAGER_CONNECTED";
        m_agent_state = STATE_BACKHAUL_MANAGER_CONNECTED;

        m_task_pool.send_event(eTaskType::CONTROLLER_CONNECTIVITY,
                               ControllerConnectivityTask::eEvent::BACKHAUL_MANAGER_CONNECTED);
        break;
    }
    case beerocks_message::ACTION_BACKHAUL_DISCONNECTED_NOTIFICATION: {

        if (m_agent_state <= STATE_JOIN_INIT) {
            break;
        }

        LOG(DEBUG) << "ACTION_BACKHAUL_DISCONNECTED_NOTIFICATION";

        auto notification =
            beerocks_header
                ->addClass<beerocks_message::cACTION_BACKHAUL_DISCONNECTED_NOTIFICATION>();
        if (!notification) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        m_is_backhaul_disconnected = true;

        m_stopped |= bool(notification->stopped());

        // Duplicate disconnect notifications must not restart the wait or stop AP managers.
        if (m_fronthaul_bss_teardown.active()) {
            break;
        }

        ControllerConnectivityTask::sBackhaulDisconnectedEvent disconnect_event;
        disconnect_event.teardown_fronthaul = bool(notification->teardown_fronthaul());
        m_task_pool.send_event(
            eTaskType::CONTROLLER_CONNECTIVITY,
            ControllerConnectivityTask::eEvent::BACKHAUL_DISCONNECTED_NOTIFICATION,
            &disconnect_event);

        if (notification->teardown_fronthaul()) {
            m_fronthaul_bss_teardown.start(std::chrono::steady_clock::now() +
                                           FRONTHAUL_BSS_TEARDOWN_TIMEOUT);
            m_reset_after_fronthaul_bss_teardown = true;
            m_current_fronthaul_bss_teardown_retries.clear();
            m_task_pool.send_event(eTaskType::AP_AUTOCONFIGURATION,
                                   ApAutoConfigurationTask::eEvent::INIT_TASK);
            if (!send_fronthaul_bss_teardown(true)) {
                LOG(ERROR) << "Failed to send one or more fronthaul teardown requests; waiting "
                              "for the remaining AP managers before Agent reset";
            }
            // fsm_all() continues reset after all responses arrive or the deadline expires.
            break;
        } else {
            LOG(DEBUG) << "Backhaul Manager restart does not require fronthaul BSS teardown";
        }

        agent_reset();
        break;
    }
    case beerocks_message::ACTION_BACKHAUL_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE: {
        LOG(DEBUG) << "ACTION_BACKHAUL_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE";

        auto response_in = beerocks_header->addClass<
            beerocks_message::cACTION_BACKHAUL_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE>();
        if (!response_in) {
            LOG(ERROR)
                << "Failed building ACTION_BACKHAUL_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE message!";
            return false;
        }

        LOG(DEBUG) << "ACTION_BACKHAUL_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE mac="
                   << response_in->params().result.mac
                   << " rx_rssi=" << int(response_in->params().rx_rssi)
                   << " id=" << int(beerocks_header->id());

        auto response_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE>(
            cmdu_tx, beerocks_header->id());

        if (response_out == nullptr) {
            LOG(ERROR)
                << "Failed building ACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE message!";
            break;
        }

        response_out->params()            = response_in->params();
        response_out->params().src_module = beerocks::BEEROCKS_ENTITY_BACKHAUL_MANAGER;

        auto db = AgentDB::get();
        // The Agent send the request message to the Controller only if the backhaul link is
        // wireless. The Controller expects a response from the backhaul manager radio.
        send_cmdu_to_controller(db->backhaul.selected_iface_name, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_BACKHAUL_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE: {
        LOG(DEBUG) << "ACTION_BACKHAUL_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE";
        auto response_in = beerocks_header->addClass<
            beerocks_message::cACTION_BACKHAUL_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE>();
        if (!response_in) {
            LOG(ERROR) << "Failed building ACTION_BACKHAUL_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE "
                          "message!";
            return false;
        }

        auto response_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE>(
            cmdu_tx, beerocks_header->id());

        if (!response_out) {
            LOG(ERROR) << "Failed building ACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE "
                          "message!";
            break;
        }
        response_out->mac() = response_in->mac();
        auto db             = AgentDB::get();
        // The Agent send the request message to the Controller only if the backhaul link is
        // wireless. The Controller expects a response from the backhaul manager radio.
        send_cmdu_to_controller(db->backhaul.selected_iface_name, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_BACKHAUL_START_WPS_PBC_REQUEST: {
        auto request_in =
            beerocks_header->addClass<beerocks_message::cACTION_BACKHAUL_START_WPS_PBC_REQUEST>();
        if (!request_in) {
            LOG(ERROR) << "addClass cACTION_BACKHAUL_START_WPS_PBC_REQUEST failed";
            return false;
        }
        std::string iface = request_in->iface();

        LOG(DEBUG) << "ACTION_BACKHAUL_START_WPS_PBC_REQUEST iface=" << iface;

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_START_WPS_PBC_REQUEST>(cmdu_tx);

        if (!request_out) {
            LOG(ERROR) << "Failed building message cACTION_APMANAGER_START_WPS_PBC_REQUEST!";
            return false;
        }
        auto &radio_manager = m_radio_managers[iface];
        send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_BACKHAUL_SET_ASSOC_DISALLOW_REQUEST: {
        auto &radio_mac = beerocks_header->actionhdr()->radio_mac();
        auto db         = AgentDB::get();
        auto radio      = db->get_radio_by_mac(radio_mac, AgentDB::eMacType::RADIO);
        if (!radio) {
            break;
        }
        auto &radio_manager = m_radio_managers[radio->front.iface_name];

        if (radio_manager.ap_manager_fd == beerocks::net::FileDescriptor::invalid_descriptor) {
            LOG(ERROR) << "ap_manager_fd is invalid";
            return false;
        }
        LOG(DEBUG) << "ACTION_BACKHAUL_SET_ASSOC_DISALLOW_REQUEST";
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_BACKHAUL_SET_ASSOC_DISALLOW_REQUEST>();
        if (!request_in) {
            LOG(ERROR) << "addClass cACTION_BACKHAUL_SET_ASSOC_DISALLOW_REQUEST failed";
            return false;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_SET_ASSOC_DISALLOW_REQUEST>(cmdu_tx);
        if (!request_out) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        request_out->enable() = request_in->enable();
        request_out->bssid()  = request_in->bssid();
        LOG(DEBUG) << "send ACTION_APMANAGER_SET_ASSOC_DISALLOW_REQUEST";
        send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_BACKHAUL_CHANNELS_LIST_REQUEST: {
        auto &radio_mac = beerocks_header->actionhdr()->radio_mac();
        auto db         = AgentDB::get();
        auto radio      = db->get_radio_by_mac(radio_mac, AgentDB::eMacType::RADIO);
        if (!radio) {
            break;
        }
        auto &radio_manager = m_radio_managers[radio->front.iface_name];

        auto request_in =
            beerocks_header->addClass<beerocks_message::cACTION_BACKHAUL_CHANNELS_LIST_REQUEST>();
        if (!request_in) {
            LOG(ERROR) << "Failed building cACTION_BACKHAUL_CHANNELS_LIST_REQUEST "
                          "message!";
            return false;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_CHANNELS_LIST_REQUEST>(cmdu_tx);

        if (!request_out) {
            LOG(ERROR) << "Failed building "
                          "cACTION_APMANAGER_CHANNELS_LIST_REQUEST "
                          "message!";
            return false;
        }
        send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_BACKHAUL_HOSTAP_CHANNEL_SWITCH_ACS_START: {
        auto &radio_mac = beerocks_header->actionhdr()->radio_mac();
        auto db         = AgentDB::get();
        auto radio      = db->get_radio_by_mac(radio_mac, AgentDB::eMacType::RADIO);
        if (!radio) {
            break;
        }
        auto &radio_manager = m_radio_managers[radio->front.iface_name];

        LOG(DEBUG) << "received ACTION_BACKHAUL_HOSTAP_CHANNEL_SWITCH_ACS_START";
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_BACKHAUL_HOSTAP_CHANNEL_SWITCH_ACS_START>();
        if (!request_in) {
            LOG(ERROR) << "addClass cACTION_BACKHAUL_HOSTAP_CHANNEL_SWITCH_ACS_START failed";
            return false;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_HOSTAP_CHANNEL_SWITCH_ACS_START>(cmdu_tx);
        if (!request_out) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        LOG(DEBUG) << "send cACTION_APMANAGER_HOSTAP_CHANNEL_SWITCH_ACS_START";
        request_out->cs_params()           = request_in->cs_params();
        request_out->tx_limit()            = request_in->tx_limit();
        request_out->tx_limit_valid()      = request_in->tx_limit_valid();
        request_out->sr_params()           = request_in->sr_params();
        request_out->spatial_reuse_valid() = request_in->spatial_reuse_valid();
        request_out->eo_params()           = request_in->eo_params();
        request_out->eht_operation_valid() = request_in->eht_operation_valid();
        send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);
        break;
    }

    case beerocks_message::ACTION_BACKHAUL_HOSTAP_CANCEL_ACTIVE_CAC_REQUEST: {
        auto &radio_mac = beerocks_header->actionhdr()->radio_mac();
        auto db         = AgentDB::get();
        auto radio      = db->get_radio_by_mac(radio_mac, AgentDB::eMacType::RADIO);
        if (!radio) {
            break;
        }
        auto &radio_manager = m_radio_managers[radio->front.iface_name];

        LOG(DEBUG) << "received ACTION_BACKHAUL_HOSTAP_CANCEL_ACTIVE_CAC_REQUEST";
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_BACKHAUL_HOSTAP_CANCEL_ACTIVE_CAC_REQUEST>();
        if (!request_in) {
            LOG(ERROR) << "addClass cACTION_BACKHAUL_HOSTAP_CANCEL_ACTIVE_CAC_REQUEST failed";
            return false;
        }

        // we are about to (re)configure
        radio_manager.configuration_in_progress = true;

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_HOSTAP_CANCEL_ACTIVE_CAC_REQUEST>(cmdu_tx);
        if (!request_out) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        LOG(DEBUG) << "send cACTION_APMANAGER_HOSTAP_CANCEL_ACTIVE_CAC_REQUEST";
        request_out->cs_params() = request_in->cs_params();
        send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);
        break;
    }

    case beerocks_message::ACTION_BACKHAUL_HOSTAP_ZWDFS_ANT_CHANNEL_SWITCH_REQUEST: {
        LOG(TRACE) << "Received ACTION_BACKHAUL_HOSTAP_ZWDFS_ANT_CHANNEL_SWITCH_REQUEST";

        if (!m_radio_managers.get_zwdfs()) {
            LOG(ERROR) << "ZWDFS radio context is not initialized";
            auto response = message_com::create_vs_message<
                beerocks_message::cACTION_APMANAGER_HOSTAP_ZWDFS_ANT_CHANNEL_SWITCH_RESPONSE>(
                cmdu_tx);

            if (!response) {
                LOG(ERROR) << "Failed building "
                              "cACTION_APMANAGER_HOSTAP_ZWDFS_ANT_CHANNEL_SWITCH_RESPONSE "
                              "message!";
                return false;
            }

            // Return the response through the first radio context.
            m_backhaul_manager_client->send_cmdu(cmdu_tx);
        }
        auto request_in = beerocks_header->addClass<
            beerocks_message::cACTION_BACKHAUL_HOSTAP_ZWDFS_ANT_CHANNEL_SWITCH_REQUEST>();
        if (!request_in) {
            LOG(ERROR)
                << "Failed building cACTION_BACKHAUL_HOSTAP_ZWDFS_ANT_CHANNEL_SWITCH_REQUEST "
                   "message!";
            return false;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_HOSTAP_ZWDFS_ANT_CHANNEL_SWITCH_REQUEST>(cmdu_tx);

        if (!request_out) {
            LOG(ERROR) << "Failed building "
                          "cACTION_APMANAGER_HOSTAP_ZWDFS_ANT_CHANNEL_SWITCH_REQUEST "
                          "message!";
            return false;
        }
        request_out->channel()          = request_in->channel();
        request_out->bandwidth()        = request_in->bandwidth();
        request_out->ant_switch_on()    = request_in->ant_switch_on();
        request_out->center_frequency() = request_in->center_frequency();
        send_cmdu(m_radio_managers.get_zwdfs()->second.ap_manager_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_BACKHAUL_RADIO_DISABLE_REQUEST: {
        auto request_in =
            beerocks_header->addClass<beerocks_message::cACTION_BACKHAUL_RADIO_DISABLE_REQUEST>();
        if (!request_in) {
            LOG(ERROR) << "addClass cACTION_BACKHAUL_RADIO_DISABLE_REQUEST failed";
            return false;
        }
        std::string iface = request_in->iface();

        LOG(DEBUG) << "ACTION_BACKHAUL_RADIO_DISABLE_REQUEST iface=" << iface;

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_RADIO_DISABLE_REQUEST>(cmdu_tx);

        if (!request_out) {
            LOG(ERROR) << "Failed building message cACTION_APMANAGER_RADIO_DISABLE_REQUEST!";
            return false;
        }
        auto &radio_manager                     = m_radio_managers[iface];
        radio_manager.configuration_in_progress = true;
        send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_BACKHAUL_RADIO_TEAR_DOWN_REQUEST: {
        LOG(DEBUG) << "ACTION_BACKHAUL_RADIO_TEAR_DOWN_REQUEST";
        if (!send_fronthaul_bss_teardown()) {
            LOG(ERROR) << "Failed to tear down one or more fronthaul radios";
        }
        break;
    }
    case beerocks_message::ACTION_BACKHAUL_CHANNEL_SCAN_TRIGGER_SCAN_REQUEST: {
        auto &radio_mac = beerocks_header->actionhdr()->radio_mac();
        auto db         = AgentDB::get();
        auto radio      = db->get_radio_by_mac(radio_mac, AgentDB::eMacType::RADIO);
        if (!radio) {
            break;
        }
        auto &radio_manager = m_radio_managers[radio->front.iface_name];

        LOG(TRACE) << "ACTION_BACKHAUL_CHANNEL_SCAN_TRIGGER_SCAN_REQUEST";
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_BACKHAUL_CHANNEL_SCAN_TRIGGER_SCAN_REQUEST>();
        if (!request_in) {
            LOG(ERROR) << "addClass cACTION_BACKHAUL_CHANNEL_SCAN_TRIGGER_SCAN_REQUEST failed";
            return false;
        }

        bool radio_5g = (radio->wifi_channel.get_freq_type() == beerocks::FREQ_5G);

        // If received scan request and ZWDFS CAC is about to finish refuse to start the
        // background scan only on the 5G radio.
        LOG(DEBUG) << "zwdfs_cac_remaining_time_sec=" << db->statuses.zwdfs_cac_remaining_time_sec;
        if (radio_5g && db->statuses.zwdfs_cac_remaining_time_sec > 0) {
            constexpr uint8_t ETSI_CAC_TIME_SEC = 72; // ETSI CAC time sec (60) * factor of 1.2
            float dwell_time_sec                = request_in->scan_params().dwell_time_ms / 1000.0;
            auto number_of_channel_to_scan      = request_in->scan_params().channel_pool_size;

            constexpr float SCAN_TIME_FACTOR = 89.1;
            // scan time factor (89.1) is calculated in this way:
            // factor * (scan_break_time / slice_size + 1) = 89.1
            // when: factor=1.1, scan_break_time=1600ms, slice_size=20ms
            auto total_scan_time = number_of_channel_to_scan * dwell_time_sec * SCAN_TIME_FACTOR;
            LOG(DEBUG) << "total_scan_time=" << total_scan_time
                       << " on number_of_channels=" << number_of_channel_to_scan;

            if (db->statuses.zwdfs_cac_remaining_time_sec < ETSI_CAC_TIME_SEC &&
                db->statuses.zwdfs_cac_remaining_time_sec < total_scan_time) {
                LOG(DEBUG) << "Refuse DCS scan";
                auto notification = message_com::create_vs_message<
                    beerocks_message::cACTION_MONITOR_CHANNEL_SCAN_ABORTED_NOTIFICATION>(cmdu_tx);
                if (!notification) {
                    LOG(ERROR)
                        << "Failed building cACTION_MONITOR_CHANNEL_SCAN_ABORTED_NOTIFICATION msg";
                    return false;
                }

                send_cmdu_to_controller(radio->front.iface_name, cmdu_tx);
                break;
            }
        }

        radio->statuses.channel_scan_in_progress = true;

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_MONITOR_CHANNEL_SCAN_TRIGGER_SCAN_REQUEST>(cmdu_tx);
        if (!request_out) {
            LOG(ERROR)
                << "Failed building cACTION_MONITOR_CHANNEL_SCAN_TRIGGER_SCAN_REQUEST message!";
            return false;
        }
        request_out->cert_mode()   = request_in->cert_mode();
        request_out->scan_params() = request_in->scan_params();

        LOG(DEBUG) << "send ACTION_MONITOR_CHANNEL_SCAN_TRIGGER_SCAN_REQUEST";
        send_cmdu(radio_manager.monitor_fd, cmdu_tx);
        break;
    }

    case beerocks_message::ACTION_BACKHAUL_CHANNEL_SCAN_DUMP_RESULTS_REQUEST: {
        LOG(TRACE) << "ACTION_BACKHAUL_CHANNEL_SCAN_DUMP_RESULTS_REQUEST";
        auto &radio_mac = beerocks_header->actionhdr()->radio_mac();
        auto db         = AgentDB::get();
        auto radio      = db->get_radio_by_mac(radio_mac, AgentDB::eMacType::RADIO);
        if (!radio) {
            break;
        }
        auto &radio_manager = m_radio_managers[radio->front.iface_name];

        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_BACKHAUL_CHANNEL_SCAN_DUMP_RESULTS_REQUEST>();
        if (!request_in) {
            LOG(ERROR) << "addClass cACTION_BACKHAUL_CHANNEL_SCAN_DUMP_RESULTS_REQUEST failed";
            return false;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_MONITOR_CHANNEL_SCAN_DUMP_RESULTS_REQUEST>(cmdu_tx);
        if (!request_out) {
            LOG(ERROR)
                << "Failed building cACTION_MONITOR_CHANNEL_SCAN_DUMP_RESULTS_REQUEST message!";
            return false;
        }

        LOG(DEBUG) << "send cACTION_MONITOR_CHANNEL_SCAN_DUMP_RESULTS_REQUEST";
        send_cmdu(radio_manager.monitor_fd, cmdu_tx);
        break;
    }

    case beerocks_message::ACTION_BACKHAUL_CHANNEL_SCAN_ABORT_REQUEST: {
        auto &radio_mac = beerocks_header->actionhdr()->radio_mac();
        auto db         = AgentDB::get();
        auto radio      = db->get_radio_by_mac(radio_mac, AgentDB::eMacType::RADIO);
        if (!radio) {
            break;
        }
        auto &radio_manager = m_radio_managers[radio->front.iface_name];

        LOG(TRACE) << "ACTION_BACKHAUL_CHANNEL_SCAN_ABORT_REQUEST";
        auto request_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_BACKHAUL_CHANNEL_SCAN_ABORT_REQUEST>();
        if (!request_in) {
            LOG(ERROR) << "addClass cACTION_BACKHAUL_CHANNEL_SCAN_ABORT_REQUEST failed";
            return false;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_MONITOR_CHANNEL_SCAN_ABORT_REQUEST>(cmdu_tx);
        if (!request_out) {
            LOG(ERROR) << "Failed building cACTION_MONITOR_CHANNEL_SCAN_ABORT_REQUEST message!";
            return false;
        }

        LOG(DEBUG) << "send cACTION_MONITOR_CHANNEL_SCAN_ABORT_REQUEST";
        send_cmdu(radio_manager.monitor_fd, cmdu_tx);
        break;
    }

    case beerocks_message::ACTION_BACKHAUL_PLATFORM_ACS: {
        auto &radio_mac = beerocks_header->actionhdr()->radio_mac();
        auto db         = AgentDB::get();
        auto radio      = db->get_radio_by_mac(radio_mac, AgentDB::eMacType::RADIO);
        if (!radio) {
            break;
        }
        auto &radio_manager = m_radio_managers[radio->front.iface_name];

        auto request_in =
            beerocks_header->addClass<beerocks_message::cACTION_BACKHAUL_PLATFORM_ACS>();
        if (!request_in) {
            LOG(ERROR) << "addClass ACTION_BACKHAUL_PLATFORM_ACS failed";
            return false;
        }

        auto request_out =
            message_com::create_vs_message<beerocks_message::cACTION_APMANAGER_PLATFORM_ACS>(
                cmdu_tx);
        if (!request_out) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        auto params_in = request_in->acs_params();
        if (!params_in) {
            LOG(ERROR) << "Failed to get ACS params";
            return false;
        }

        auto params_out = request_out->create_acs_params();
        if (!params_out) {
            LOG(ERROR) << "Failed to create ACS params";
            return false;
        }

        for (size_t i = 0; i < params_in->acs_list_length(); ++i) {
            auto exclude_list = params_out->create_acs_list();
            if (!exclude_list) {
                LOG(ERROR) << "Failed to create exclude list";
                return false;
            }

            auto acs_list_entry_tuple_in = params_in->acs_list(i);
            if (!std::get<0>(acs_list_entry_tuple_in)) {
                LOG(ERROR) << "Failed to get ACS list";
                return false;
            }

            auto &acs_list_entry_in = std::get<1>(acs_list_entry_tuple_in);

            if (!exclude_list->alloc_exclude_channels(
                    acs_list_entry_in.exclude_channels_length())) {
                LOG(ERROR) << "Failed to allocate exclude list";
                return false;
            }

            if (!params_out->add_acs_list(exclude_list)) {
                LOG(ERROR) << "Failed to add exclude list";
                return false;
            }

            auto acs_list_entry_tuple_out = params_out->acs_list(i);
            if (!std::get<0>(acs_list_entry_tuple_out)) {
                LOG(ERROR) << "Failed to get ACS list";
                return false;
            }

            auto &acs_list_entry_out = std::get<1>(acs_list_entry_tuple_out);

            acs_list_entry_out.opclass() = acs_list_entry_in.opclass();

            for (size_t j = 0; j < acs_list_entry_in.exclude_channels_length(); ++j) {
                *acs_list_entry_out.exclude_channels(j) = *acs_list_entry_in.exclude_channels(j);
            }
        }

        if (!request_out->add_acs_params(params_out)) {
            LOG(ERROR) << "Failed to add ACS params";
            return false;
        }

        if (!send_cmdu(radio_manager.ap_manager_fd, cmdu_tx)) {
            LOG(ERROR) << "Failed to send cmdu!";
        }
        break;
    }
    case beerocks_message::ACTION_BACKHAUL_APPLY_VLAN_POLICY_REQUEST: {
        task_pool_try_send_event(eTaskType::TRAFFIC_SEPARATION,
                                 TrafficSeparationTask::eEvent::TS_APPLY);
        break;
    }
    default: {
        LOG(ERROR) << "Unknown BACKHAUL_MANAGER message, action_op: "
                   << int(beerocks_header->action_op());
        return false;
    }
    }

    return true;
}

bool slave_thread::handle_cmdu_platform_manager_message(
    int fd, std::shared_ptr<beerocks_header> beerocks_header)
{
    switch (beerocks_header->action_op()) {
    case beerocks_message::ACTION_PLATFORM_SON_SLAVE_REGISTER_RESPONSE: {
        LOG(TRACE) << "ACTION_PLATFORM_SON_SLAVE_REGISTER_RESPONSE";
        if (m_agent_state == STATE_WAIT_FOR_PLATFORM_MANAGER_REGISTER_RESPONSE) {
            auto response =
                beerocks_header
                    ->addClass<beerocks_message::cACTION_PLATFORM_SON_SLAVE_REGISTER_RESPONSE>();
            if (!response) {
                LOG(ERROR) << "addClass cACTION_PLATFORM_SON_SLAVE_REGISTER_RESPONSE failed";
                return false;
            }

            /**
             * On GW platform the ethernet interface which is used for backhaul connection must be
             * empty since the GW doesn't need wired backhaul connection. Since it is being set on
             * the constructor from the agent configuration file, clear it here when we know if the
             * agent runs on a GW.
             */
            auto db = AgentDB::get();
            if (db->device_conf.local_gw) {
                db->ethernet.wan.iface_name.clear();
                db->ethernet.wan.mac = network_utils::ZERO_MAC;
            }

            // Rest the stop_on_failure_attempts counter
            m_radio_managers.do_on_each_radio_manager(
                [&](sManagedRadio &radio_manager, const std::string &fronthaul_iface) -> bool {
                    radio_manager.stop_on_failure_attempts =
                        db->device_conf.stop_on_failure_attempts;
                    return true;
                });

            LOG(TRACE) << "goto STATE_CONNECT_TO_BACKHAUL_MANAGER";
            m_agent_state = STATE_CONNECT_TO_BACKHAUL_MANAGER;
        } else {
            LOG(ERROR) << "slave_state != STATE_WAIT_FOR_PLATFORM_MANAGER_REGISTER_RESPONSE";
        }
        break;
    }
    case beerocks_message::ACTION_PLATFORM_ARP_MONITOR_NOTIFICATION: {
        // LOG(TRACE) << "ACTION_PLATFORM_ARP_MONITOR_NOTIFICATION";
        if (!link_to_controller()) {
            return true;
        }
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_PLATFORM_ARP_MONITOR_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_PLATFORM_ARP_MONITOR_NOTIFICATION failed";
            return false;
        }

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CLIENT_ARP_MONITOR_NOTIFICATION>(cmdu_tx);
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        notification_out->params() = notification_in->params();
        send_cmdu_to_controller({}, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_PLATFORM_WLAN_PARAMS_CHANGED_NOTIFICATION: {
        LOG(TRACE) << "ACTION_PLATFORM_WLAN_PARAMS_CHANGED_NOTIFICATION";

        auto notification =
            beerocks_header
                ->addClass<beerocks_message::cACTION_PLATFORM_WLAN_PARAMS_CHANGED_NOTIFICATION>();
        if (!notification) {
            LOG(ERROR) << "addClass cACTION_PLATFORM_WLAN_PARAMS_CHANGED_NOTIFICATION failed";
            return false;
        }

        auto fronthaul_iface = notification->iface_name();

        // slave only reacts to band_enabled change
        auto db = AgentDB::get();
        if (db->device_conf.front_radio.config.at(fronthaul_iface).band_enabled !=
            notification->wlan_settings().band_enabled) {
            LOG(DEBUG) << "band_enabled changed - performing agent_reset";
            agent_reset();
        }
        break;
    }
    case beerocks_message::ACTION_PLATFORM_DHCP_MONITOR_NOTIFICATION: {
        auto notification =
            beerocks_header
                ->addClass<beerocks_message::cACTION_PLATFORM_DHCP_MONITOR_NOTIFICATION>();
        if (notification == nullptr) {
            LOG(ERROR) << "addClass ACTION_PLATFORM_DHCP_MONITOR_NOTIFICATION failed";
            return false;
        }

        if (notification->op() == beerocks_message::eDHCPOp_Add ||
            notification->op() == beerocks_message::eDHCPOp_Old) {
            std::string client_mac = tlvf::mac_to_string(notification->mac());
            std::string client_ip  = network_utils::ipv4_to_string(notification->ipv4());

            LOG(DEBUG) << "ACTION_DHCP_LEASE_ADDED_NOTIFICATION mac " << client_mac
                       << " ip = " << client_ip << " name="
                       << std::string(notification->hostname(message::NODE_NAME_LENGTH));

            // notify master
            auto master_notification = message_com::create_vs_message<
                beerocks_message::cACTION_CONTROL_CLIENT_DHCP_COMPLETE_NOTIFICATION>(cmdu_tx);
            if (!master_notification) {
                LOG(ERROR) << "Failed building message!";
                return false;
            }

            master_notification->mac()  = notification->mac();
            master_notification->ipv4() = notification->ipv4();
            string_utils::copy_string(master_notification->name(message::NODE_NAME_LENGTH),
                                      notification->hostname(message::NODE_NAME_LENGTH),
                                      message::NODE_NAME_LENGTH);
            send_cmdu_to_controller({}, cmdu_tx);

        } else {
            LOG(DEBUG) << "ACTION_PLATFORM_DHCP_MONITOR_NOTIFICATION op " << notification->op()
                       << " mac " << notification->mac()
                       << " ip = " << network_utils::ipv4_to_string(notification->ipv4());
        }
        break;
    }
    case beerocks_message::ACTION_PLATFORM_ARP_QUERY_RESPONSE: {
        LOG(TRACE) << "ACTION_PLATFORM_ARP_QUERY_RESPONSE";
        auto response =
            beerocks_header->addClass<beerocks_message::cACTION_PLATFORM_ARP_QUERY_RESPONSE>();
        if (!response) {
            LOG(ERROR) << "addClass cACTION_PLATFORM_ARP_QUERY_RESPONSE failed";
            return false;
        }

        auto response_out =
            message_com::create_vs_message<beerocks_message::cACTION_CONTROL_ARP_QUERY_RESPONSE>(
                cmdu_tx, beerocks_header->id());
        if (response_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        response_out->params() = response->params();
        send_cmdu_to_controller({}, cmdu_tx);
        break;
    }

    default: {
        LOG(ERROR) << "Unknown PLATFORM_MANAGER message, action_op: "
                   << int(beerocks_header->action_op());
        return false;
    }
    }

    return true;
}

bool slave_thread::process_client_association(
    const std::shared_ptr<beerocks_message::cACTION_APMANAGER_CLIENT_ASSOCIATED_NOTIFICATION>
        notification_in)
{
    if (!notification_in) {
        LOG(ERROR) << "Invalid notification pointer";
        return false;
    }

    auto db          = AgentDB::get();
    auto &client_mac = notification_in->mac();
    auto &bssid      = notification_in->bssid();

    // Handle MLO client
    if (notification_in->is_mlo()) {
        const auto num_affiliated = notification_in->num_affiliated_sta();
        if (num_affiliated > beerocks::message::DEV_MAX_RADIOS) {
            LOG(ERROR) << "Invalid num_affiliated_sta=" << int(num_affiliated)
                       << " (max=" << int(beerocks::message::DEV_MAX_RADIOS) << ")";
            return false;
        }

        AgentDB::sAssociatedStaMld mld_info;
        mld_info.mld_config.sta_mld_mac = client_mac;
        mld_info.mld_config.ap_mld_mac  = bssid;
        mld_info.mld_config.mld_mode =
            static_cast<beerocks::eMLOModes>(notification_in->mlo_modes());
        LOG(DEBUG) << "Mld_mode: " << std::hex << static_cast<int>(mld_info.mld_config.mld_mode)
                   << std::dec << ", Number of affiliated STAs=" << int(num_affiliated);

        const auto association_frame_length = notification_in->association_frame_length();
        if (association_frame_length > beerocks::message::ASSOCIATION_MAX_LENGTH) {
            LOG(ERROR) << "Invalid association frame length=" << association_frame_length
                       << " (max=" << beerocks::message::ASSOCIATION_MAX_LENGTH << ")";
            return false;
        }
        if (association_frame_length > 0) {
            auto association_frame = notification_in->association_frame();
            if (!association_frame) {
                LOG(ERROR) << "Failed to get association frame for MLO client " << client_mac;
                return false;
            }
            mld_info.association_frame.assign(association_frame,
                                              association_frame + association_frame_length);
        }

        for (size_t idx = 0; idx < num_affiliated; ++idx) {
            auto affiliated_tuple = notification_in->affiliated_sta(idx);

            if (!std::get<0>(affiliated_tuple)) {
                LOG(ERROR) << "Affiliated STA[" << idx
                           << "] tuple read failed - invalid index or corrupted data";
                continue;
            }

            auto &affiliated_sta_obj = std::get<1>(affiliated_tuple);
            if (!affiliated_sta_obj.isInitialized()) {
                LOG(ERROR) << "Affiliated STA[" << idx << "] object is not initialized!";
                continue;
            }

            AgentDB::sAssociatedStaMld::sAffiliatedSta affiliated_entry{};
            affiliated_entry.bssid              = affiliated_sta_obj.bssid();
            affiliated_entry.affiliated_sta_mac = affiliated_sta_obj.mac();

            if (affiliated_entry.affiliated_sta_mac == beerocks::net::network_utils::ZERO_MAC) {
                LOG(ERROR) << "Affiliated STA[" << idx << "] has ZERO MAC address!";
                continue;
            }

            LOG(DEBUG) << "Affiliated STA[" << idx
                       << "] MAC=" << affiliated_entry.affiliated_sta_mac
                       << ", BSSID=" << affiliated_entry.bssid;

            mld_info.affiliated_stas.push_back(affiliated_entry);
        }

        if (!mld_info.affiliated_stas.empty()) {
            LOG(INFO) << "Storing MLO client in associated_sta_mlds: STA MLD=" << client_mac
                      << ", AP MLD=" << bssid
                      << ", affiliated_stas count=" << mld_info.affiliated_stas.size();
            db->associated_sta_mlds[client_mac] = std::move(mld_info);
            LOG(INFO) << "MLO client stored successfully (total in map: "
                      << db->associated_sta_mlds.size() << ")";
            return true;
        } else {
            LOG(WARNING) << "MLO client has no affiliated STAs, storing anyway STA MLD="
                         << client_mac << ", AP MLD=" << bssid;
            db->associated_sta_mlds[client_mac] = std::move(mld_info);
            LOG(INFO) << "MLO client stored successfully (total in map: "
                      << db->associated_sta_mlds.size() << ")";
            return true;
        }
    } else {
        // Handle legacy (non-MLO) client

        // Clear any exact WDS trunk from a previous legacy association before
        // erasing it. Otherwise a roam/steer that associates on a new bssid
        // before the old disconnect arrives can leave the old WDS iface managed.
        for (const auto *existing_radio : db->get_radios_list()) {
            if (!existing_radio) {
                continue;
            }

            const auto client_it = existing_radio->associated_clients.find(client_mac);
            if (client_it == existing_radio->associated_clients.end()) {
                continue;
            }

            const auto &existing_client = client_it->second;
            if (existing_client.bssid == bssid || existing_client.wds_iface_name.empty()) {
                continue;
            }

            task_pool_try_send_event(eTaskType::TRAFFIC_SEPARATION,
                                     TrafficSeparationTask::eEvent::TS_CLEAR_WDS_IFACE,
                                     existing_client.wds_iface_name.c_str());
            task_pool_try_send_event(eTaskType::SERVICE_PRIORITIZATION,
                                     ServicePrioritizationTask::eEvent::QOS_CLEAR_WDS_IFACE,
                                     existing_client.wds_iface_name.c_str());
        }

        // Erase client details to clear any previous association information.
        // This is needed during steering and roaming operations to ensure clean state.
        // Note: This erase operation is NOT applicable for MLO clients - we do not delete
        // MLO station entries from associated_sta_mlds when MLO station associates,
        // as MLO clients maintain their association across multiple links.
        db->erase_client(client_mac);

        // Get radio for the legacy client using BSSID
        auto radio = db->get_radio_by_mac(bssid, AgentDB::eMacType::BSSID);
        if (!radio) {
            LOG(DEBUG) << "Radio containing bssid " << bssid << " not found";
            return false;
        }

        radio->associated_clients.emplace(
            client_mac, AgentDB::sRadio::sClient{bssid, notification_in->association_frame_length(),
                                                 notification_in->association_frame(),
                                                 notification_in->capabilities().btm_supported});

        auto pending_wds_it = m_pending_wds_iface_notifications.find(client_mac);
        if (pending_wds_it != m_pending_wds_iface_notifications.end()) {
            if (pending_wds_it->second.bssid == bssid) {
                set_client_wds_iface(*radio, client_mac, bssid, pending_wds_it->second.iface_name);
            } else {
                LOG(DEBUG) << "Dropping cached WDS iface notification for " << client_mac
                           << ", bssid=" << pending_wds_it->second.bssid
                           << ", association_bssid=" << bssid;
            }
            m_pending_wds_iface_notifications.erase(pending_wds_it);
        }

        auto client_it = radio->associated_clients.find(client_mac);
        if (client_it != radio->associated_clients.end() &&
            client_it->second.wds_iface_name.empty() && notification_in->multi_ap_profile() != 0) {
            const auto bss_it = std::find_if(radio->front.bssids.begin(), radio->front.bssids.end(),
                                             [&](const auto &bss) { return bss.mac == bssid; });
            std::string bss_iface_name;
            std::vector<std::string> wds_ifaces;

            if (bss_it != radio->front.bssids.end() && bss_it->backhaul_bss) {
                if (!network_utils::linux_iface_get_name(bssid, bss_iface_name)) {
                    bss_iface_name = bss_it->iface_name;
                }

                if (!bss_iface_name.empty()) {
                    for (const auto &wds_iface :
                         network_utils::get_bss_ifaces(bss_iface_name, db->bridge.iface_name)) {
                        if (wds_iface == bss_iface_name) {
                            continue;
                        }

                        wds_ifaces.push_back(wds_iface);
                    }
                }
            }

            if (wds_ifaces.empty()) {
                LOG(DEBUG) << "No WDS iface recovered from BH STA association sta_mac="
                           << client_mac << " bssid=" << bssid << " bss_iface=" << bss_iface_name;
            } else if (wds_ifaces.size() == 1) {
                LOG(INFO) << "Recovered WDS iface from BH STA association sta_mac=" << client_mac
                          << " bssid=" << bssid << " wds_iface=" << wds_ifaces.front();
                set_client_wds_iface(*radio, client_mac, bssid, wds_ifaces.front());
            } else {
                for (const auto &wds_iface : wds_ifaces) {
                    LOG(INFO) << "Recovered WDS iface from BH STA association sta_mac="
                              << client_mac << " bssid=" << bssid << " wds_iface=" << wds_iface;
                    task_pool_try_send_event(eTaskType::TRAFFIC_SEPARATION,
                                             TrafficSeparationTask::eEvent::TS_NEW_WDS_IFACE,
                                             wds_iface.c_str());
                    task_pool_try_send_event(eTaskType::SERVICE_PRIORITIZATION,
                                             ServicePrioritizationTask::eEvent::QOS_NEW_WDS_IFACE,
                                             wds_iface.c_str());
                }
            }
        }
        return true;
    }
}

bool slave_thread::set_client_wds_iface(AgentDB::sRadio &radio, const sMacAddr &client_mac,
                                        const sMacAddr &bssid, const std::string &wds_iface_name)
{
    auto client_it = radio.associated_clients.find(client_mac);
    if (client_it == radio.associated_clients.end()) {
        LOG(DEBUG) << "Ignoring stale WDS iface notification for " << client_mac
                   << ", client is not associated anymore";
        return true;
    }

    auto &client = client_it->second;
    if (client.bssid != bssid) {
        LOG(DEBUG) << "Ignoring stale WDS iface notification for " << client_mac
                   << ", bssid=" << bssid << ", db_bssid=" << client.bssid;
        return true;
    }

    if (client.wds_iface_name == wds_iface_name) {
        return true;
    }

    if (!client.wds_iface_name.empty()) {
        task_pool_try_send_event(eTaskType::TRAFFIC_SEPARATION,
                                 TrafficSeparationTask::eEvent::TS_CLEAR_WDS_IFACE,
                                 client.wds_iface_name.c_str());
        task_pool_try_send_event(eTaskType::SERVICE_PRIORITIZATION,
                                 ServicePrioritizationTask::eEvent::QOS_CLEAR_WDS_IFACE,
                                 client.wds_iface_name.c_str());
    }

    client.wds_iface_name = wds_iface_name;
    task_pool_try_send_event(eTaskType::TRAFFIC_SEPARATION,
                             TrafficSeparationTask::eEvent::TS_NEW_WDS_IFACE,
                             client.wds_iface_name.c_str());
    task_pool_try_send_event(eTaskType::SERVICE_PRIORITIZATION,
                             ServicePrioritizationTask::eEvent::QOS_NEW_WDS_IFACE,
                             client.wds_iface_name.c_str());

    return true;
}

bool slave_thread::handle_client_wds_iface_notification(
    const std::shared_ptr<beerocks_message::cACTION_APMANAGER_WDS_IFACE_NOTIFICATION>
        notification_in)
{
    if (!notification_in) {
        LOG(ERROR) << "Invalid notification pointer";
        return false;
    }

    auto db = AgentDB::get();

    const auto &client_mac           = notification_in->mac();
    const auto &bssid                = notification_in->bssid();
    const std::string wds_iface_name = notification_in->wds_iface_name_str();

    if (wds_iface_name.empty()) {
        auto pending_wds_it = m_pending_wds_iface_notifications.find(client_mac);
        if (pending_wds_it != m_pending_wds_iface_notifications.end() &&
            pending_wds_it->second.bssid == bssid) {
            m_pending_wds_iface_notifications.erase(pending_wds_it);
        }

        auto radio = db->get_radio_by_mac(bssid, AgentDB::eMacType::BSSID);
        if (!radio) {
            LOG(DEBUG) << "Ignoring stale cleared WDS iface notification, bssid not found: "
                       << bssid;
            return true;
        }

        auto client_it = radio->associated_clients.find(client_mac);
        if (client_it == radio->associated_clients.end() || client_it->second.bssid != bssid) {
            LOG(DEBUG) << "Ignoring stale cleared WDS iface notification for " << client_mac
                       << ", bssid=" << bssid;
            return true;
        }

        auto &client = client_it->second;
        if (client.wds_iface_name.empty()) {
            return true;
        }

        task_pool_try_send_event(eTaskType::TRAFFIC_SEPARATION,
                                 TrafficSeparationTask::eEvent::TS_CLEAR_WDS_IFACE,
                                 client.wds_iface_name.c_str());
        task_pool_try_send_event(eTaskType::SERVICE_PRIORITIZATION,
                                 ServicePrioritizationTask::eEvent::QOS_CLEAR_WDS_IFACE,
                                 client.wds_iface_name.c_str());
        client.wds_iface_name.clear();
        return true;
    }

    auto radio = db->get_radio_by_mac(bssid, AgentDB::eMacType::BSSID);
    if (!radio) {
        LOG(DEBUG) << "Ignoring stale WDS iface notification, bssid not found: " << bssid;
        return true;
    }

    const auto bss_it = std::find_if(radio->front.bssids.begin(), radio->front.bssids.end(),
                                     [&](const auto &bss) { return bss.mac == bssid; });
    if (bss_it == radio->front.bssids.end() || !bss_it->backhaul_bss) {
        LOG(DEBUG) << "Ignoring WDS iface notification for non-backhaul bssid " << bssid;
        return true;
    }

    auto client_it = radio->associated_clients.find(client_mac);
    if (client_it == radio->associated_clients.end()) {
        LOG(DEBUG) << "Caching WDS iface notification for " << client_mac
                   << " until client association is processed";
        m_pending_wds_iface_notifications[client_mac] = {.bssid      = bssid,
                                                         .iface_name = wds_iface_name};
        return true;
    }

    return set_client_wds_iface(*radio, client_mac, bssid, wds_iface_name);
}

bool slave_thread::affiliated_link_change_missing_client(const sMacAddr &sta_mld_mac,
                                                         uint8_t action)
{
    if (action == bwl::AFFILIATED_LINK_ACTION_REMOVE) {
        LOG(DEBUG) << "MLO client not found for REMOVE (idempotent): " << sta_mld_mac;
        return true;
    }
    if (action == bwl::AFFILIATED_LINK_ACTION_ADD) {
        LOG(DEBUG) << "MLO client not found for ADD; client must associate first: " << sta_mld_mac;
        return true;
    }
    LOG(WARNING) << "Unknown affiliated link action " << int(action) << " with no MLO client";
    return true;
}

bool slave_thread::affiliated_link_add(AgentDB::sAssociatedStaMld &mld_info,
                                       const sMacAddr &sta_mld_mac,
                                       const sMacAddr &affiliated_sta_mac, const sMacAddr &bssid)
{
    for (const auto &link : mld_info.affiliated_stas) {
        if (link.affiliated_sta_mac == affiliated_sta_mac && link.bssid == bssid) {
            LOG(DEBUG) << "Affiliated link already exists, skipping ADD";
            return true;
        }
    }
    AgentDB::sAssociatedStaMld::sAffiliatedSta new_link{};
    new_link.affiliated_sta_mac = affiliated_sta_mac;
    new_link.bssid              = bssid;
    mld_info.affiliated_stas.push_back(new_link);
    LOG(INFO) << "Affiliated link added - STA MLD: " << sta_mld_mac
              << ", Affiliated MAC: " << affiliated_sta_mac << ", BSSID: " << bssid
              << ", Total links: " << mld_info.affiliated_stas.size();
    return true;
}

bool slave_thread::affiliated_link_remove(AgentDB::sAssociatedStaMld &mld_info,
                                          const sMacAddr &sta_mld_mac,
                                          const sMacAddr &affiliated_sta_mac, const sMacAddr &bssid)
{
    const auto before = mld_info.affiliated_stas.size();
    auto it = std::remove_if(mld_info.affiliated_stas.begin(), mld_info.affiliated_stas.end(),
                             [&](const AgentDB::sAssociatedStaMld::sAffiliatedSta &link) {
                                 return link.affiliated_sta_mac == affiliated_sta_mac &&
                                        link.bssid == bssid;
                             });
    if (it == mld_info.affiliated_stas.end()) {
        LOG(WARNING) << "Affiliated link not found for removal - STA MLD: " << sta_mld_mac
                     << ", Affiliated MAC: " << affiliated_sta_mac << ", BSSID: " << bssid;
        return true;
    }
    mld_info.affiliated_stas.erase(it, mld_info.affiliated_stas.end());
    LOG(INFO) << "Affiliated link removed - STA MLD: " << sta_mld_mac
              << ", Affiliated MAC: " << affiliated_sta_mac << ", BSSID: " << bssid
              << ", Remaining links: " << mld_info.affiliated_stas.size();
    LOG(DEBUG) << "Removed " << (before - mld_info.affiliated_stas.size()) << " link(s)";
    return true;
}

bool slave_thread::handle_cmdu_ap_manager_message(const std::string &fronthaul_iface, int fd,
                                                  ieee1905_1::CmduMessageRx &cmdu_rx,
                                                  std::shared_ptr<beerocks_header> beerocks_header)
{
    if (beerocks_header->action_op() == beerocks_message::ACTION_APMANAGER_BSS_TEARDOWN_RESPONSE) {
        auto response =
            beerocks_header->addClass<beerocks_message::cACTION_APMANAGER_BSS_TEARDOWN_RESPONSE>();
        if (!response) {
            LOG(ERROR) << "Failed parsing BSS teardown response";
            return false;
        }
        if (!m_fronthaul_bss_teardown.complete(fd, beerocks_header->id())) {
            LOG(DEBUG) << "Ignoring stale or unexpected BSS teardown response from "
                       << fronthaul_iface;
            return true;
        }
        if (!response->success()) {
            LOG(ERROR) << "BSS teardown failed on " << fronthaul_iface
                       << (m_reset_after_fronthaul_bss_teardown
                               ? "; continuing reset after the remaining AP managers finish"
                               : "; pending retry will be abandoned after this replay");
        } else {
            m_pending_fronthaul_bss_teardown_retries.erase(fronthaul_iface);
            LOG(INFO) << "BSS teardown completed on " << fronthaul_iface;
        }
        return true;
    }

    if (beerocks_header->action_op() == beerocks_message::ACTION_APMANAGER_UP_NOTIFICATION) {
        auto notification =
            beerocks_header->addClass<beerocks_message::cACTION_APMANAGER_UP_NOTIFICATION>();
        if (!notification) {
            LOG(ERROR) << "addClass cACTION_APMANAGER_UP_NOTIFICATION failed";
            return false;
        }

        auto iface          = notification->iface_name();
        auto &radio_manager = m_radio_managers[iface];
        LOG(INFO) << "Received ACTION_APMANAGER_UP_NOTIFICATION from fronthaul " << iface;
        if (radio_manager.ap_manager_fd != beerocks::net::FileDescriptor::invalid_descriptor) {
            LOG(FATAL) << "AP manager opened new socket altough there is already open socket to it";
        }

        radio_manager.ap_manager_fd = fd;

        m_cmdu_server->set_client_name(fd, std::string("ap manager") + iface);

        auto config_msg =
            message_com::create_vs_message<beerocks_message::cACTION_APMANAGER_CONFIGURE>(cmdu_tx);
        if (!config_msg) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        auto db               = AgentDB::get();
        config_msg->channel() = db->device_conf.front_radio.config.at(iface).configured_channel;
        config_msg->certification_mode() = db->device_conf.certification_mode;
        config_msg->multi_ap_profile()   = static_cast<uint8_t>(db->device_conf.multi_ap_profile);

        std::string hostapd_ctrl_path;
        if (!bpl::bpl_cfg_get_hostapd_ctrl_path(iface, hostapd_ctrl_path)) {
            LOG(ERROR) << "Couldn't get hostapd control path for interface " << iface;
            return true;
        }

        std::set<std::string> monitored_vap_ifaces;
        if (!bpl::bpl_cfg_get_monitored_BSSs_by_radio_iface(iface, monitored_vap_ifaces)) {
            LOG(DEBUG) << "Failed to get monitored VAPs for interface " << iface;
            monitored_vap_ifaces.clear();
        }

        auto clients_measurement_mode = bpl::eClientsMeasurementMode::ENABLE_ALL;
#ifndef FEATURE_PRE_ASSOCIATION_STEERING
        if (!bpl::cfg_get_clients_measurement_mode(clients_measurement_mode)) {
            LOG(WARNING) << "Failed to read clients measurement mode, using ENABLE_ALL";
            clients_measurement_mode = bpl::eClientsMeasurementMode::ENABLE_ALL;
        }
#endif

        LOG(DEBUG) << "Client measurement mode for " << iface << ": " << clients_measurement_mode;
        config_msg->clients_measurement_mode() = static_cast<uint8_t>(clients_measurement_mode);

        string_utils::copy_string(config_msg->bridge_iface().iface_name,
                                  db->bridge.iface_name.c_str(),
                                  beerocks::message::IFACE_NAME_LENGTH);

        if (!config_msg->set_hostapd_ctrl_path(hostapd_ctrl_path)) {
            LOG(ERROR) << "Failed to serialize hostapd control path for interface " << iface;
            return true;
        }

        if (monitored_vap_ifaces.size() > beerocks::IFACE_TOTAL_VAPS ||
            !config_msg->alloc_monitored_vap_ifaces(monitored_vap_ifaces.size())) {
            LOG(ERROR) << "Failed to serialize monitored VAPs for interface " << iface;
            return true;
        }

        size_t monitored_vap_index = 0;
        for (const auto &monitored_vap_iface : monitored_vap_ifaces) {
            if (monitored_vap_iface.empty() ||
                monitored_vap_iface.length() >= beerocks::message::IFACE_NAME_LENGTH) {
                LOG(ERROR) << "Invalid monitored VAP interface name '" << monitored_vap_iface
                           << "' for radio " << iface;
                return true;
            }

            auto monitored_vap = config_msg->monitored_vap_ifaces(monitored_vap_index++);
            if (!std::get<0>(monitored_vap)) {
                LOG(ERROR) << "Failed to access serialized monitored VAP for interface " << iface;
                return true;
            }
            auto &monitored_vap_entry = std::get<1>(monitored_vap);
            monitored_vap_entry       = {};
            string_utils::copy_string(monitored_vap_entry.iface_name, monitored_vap_iface.c_str(),
                                      beerocks::message::IFACE_NAME_LENGTH);
        }

        radio_manager.dm_instance = db->dm_create_fronthaul_object(iface);

        if (!send_cmdu(radio_manager.ap_manager_fd, cmdu_tx)) {
            return false;
        }
        return true;
    }

    if (fronthaul_iface.empty()) {
        LOG(FATAL) << "Received message from unknown socket, fronthaul_iface is empty. action_op: "
                   << beerocks_header->action_op() << ", incoming fd=" << fd;
    }

    auto &radio_manager = m_radio_managers[fronthaul_iface];

    if (beerocks_header->action_op() == beerocks_message::ACTION_APMANAGER_STATE_NOTIFICATION) {
        auto notification =
            beerocks_header->addClass<beerocks_message::cACTION_APMANAGER_STATE_NOTIFICATION>();

        if (!notification) {
            LOG(ERROR) << "addClass cACTION_APMANAGER_STATE_NOTIFICATION failed";
            return false;
        }

        AgentDB::get()->dm_set_fronthaul_state(
            radio_manager.dm_instance, notification->curstate_str(), notification->maxstate_str());

        return true;
    }

    if (beerocks_header->action_op() == beerocks_message::ACTION_APMANAGER_HEARTBEAT_NOTIFICATION) {
        radio_manager.ap_manager_last_seen       = std::chrono::steady_clock::now();
        radio_manager.ap_manager_retries_counter = 0;
        return true;
    }

    switch (beerocks_header->action_op()) {
    case beerocks_message::ACTION_APMANAGER_JOINED_NOTIFICATION: {
        LOG(INFO) << "received ACTION_APMANAGER_JOINED_NOTIFICATION " << fronthaul_iface;
        auto notification =
            beerocks_header->addClass<beerocks_message::cACTION_APMANAGER_JOINED_NOTIFICATION>();
        if (notification == nullptr) {
            LOG(ERROR) << "addClass cACTION_APMANAGER_JOINED_NOTIFICATION failed";
            return false;
        }
        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            return false;
        }

        const bool prev_ht_supported  = radio->ht_supported;
        const bool prev_vht_supported = radio->vht_supported;
        const bool prev_he_supported  = radio->he_supported;
        const bool prev_eht_supported = radio->eht_supported;

        radio->front.iface_mac    = notification->params().iface_mac;
        radio->number_of_antennas = notification->params().ant_num;
        radio->antenna_gain_dB    = notification->params().ant_gain;
        radio->tx_power_dB        = notification->params().tx_power;
        radio->max_supported_bw   = notification->params().max_bandwidth;

        radio->supported_standards = notification->params().supported_standards;

        radio->ht_supported  = notification->params().ht_supported;
        radio->ht_capability = notification->params().ht_capability;
        std::copy_n(notification->params().ht_mcs_set, beerocks::message::HT_MCS_SET_SIZE,
                    radio->ht_mcs_set.begin());

        radio->vht_supported  = notification->params().vht_supported;
        radio->vht_capability = notification->params().vht_capability;
        std::copy_n(notification->params().vht_mcs_set, beerocks::message::VHT_MCS_SET_SIZE,
                    radio->vht_mcs_set.begin());

        radio->he_supported     = notification->params().he_supported;
        radio->he_capability    = notification->params().he_capability;
        radio->wifi6_capability = notification->params().wifi6_capability;
        std::copy_n(notification->params().he_mcs_set, beerocks::message::HE_MCS_SET_SIZE,
                    radio->he_mcs_set.begin());

        radio->eht_supported = notification->params().eht_supported;

        const bool radio_capabilities_changed = (prev_ht_supported != radio->ht_supported) ||
                                                (prev_vht_supported != radio->vht_supported) ||
                                                (prev_he_supported != radio->he_supported) ||
                                                (prev_eht_supported != radio->eht_supported);

        if (radio->eht_supported) {
            radio->ap_modes_support.str_support    = (notification->params().ap_modes_support &
                                                   beerocks_message::eMLOModes::eMLOModes_str);
            radio->ap_modes_support.nstr_support   = (notification->params().ap_modes_support &
                                                    beerocks_message::eMLOModes::eMLOModes_nstr);
            radio->ap_modes_support.emlsr_support  = (notification->params().ap_modes_support &
                                                     beerocks_message::eMLOModes::eMLOModes_emlsr);
            radio->ap_modes_support.emlmr_support  = (notification->params().ap_modes_support &
                                                     beerocks_message::eMLOModes::eMLOModes_emlmr);
            radio->bsta_modes_support.str_support  = (notification->params().bsta_modes_support &
                                                     beerocks_message::eMLOModes::eMLOModes_str);
            radio->bsta_modes_support.nstr_support = (notification->params().bsta_modes_support &
                                                      beerocks_message::eMLOModes::eMLOModes_nstr);
            radio->bsta_modes_support.emlsr_support =
                (notification->params().bsta_modes_support &
                 beerocks_message::eMLOModes::eMLOModes_emlsr);
            radio->bsta_modes_support.emlmr_support =
                (notification->params().bsta_modes_support &
                 beerocks_message::eMLOModes::eMLOModes_emlmr);

            LOG(DEBUG) << "Param method, EHT Supported: " << radio->eht_supported << "\n"
                       << "[WiFi7] AP MLO Modes [STR=" << radio->ap_modes_support.str_support
                       << ", NSTR=" << radio->ap_modes_support.nstr_support
                       << ", EMLSR=" << radio->ap_modes_support.emlsr_support
                       << ", EMLMR=" << radio->ap_modes_support.emlmr_support << "]\n"
                       << "| BSTA MLO Modes [STR=" << radio->bsta_modes_support.str_support
                       << ", NSTR=" << radio->bsta_modes_support.nstr_support
                       << ", EMLSR=" << radio->bsta_modes_support.emlsr_support
                       << ", EMLMR=" << radio->bsta_modes_support.emlmr_support << "]";

            db->device_conf.max_num_mlds       = notification->params().max_num_mlds;
            db->device_conf.ap_maximum_links   = notification->params().ap_maximum_links;
            db->device_conf.bsta_maximum_links = notification->params().bsta_maximum_links;
            LOG(DEBUG) << " Max num of MLDs " << db->device_conf.max_num_mlds
                       << ", Max AP MLD Links " << db->device_conf.ap_maximum_links
                       << ", Max bSTA MLD Links " << db->device_conf.bsta_maximum_links;
        }

        save_channel_params_to_db(fronthaul_iface, notification->cs_params());
        if (notification->params().frequency_band != radio->wifi_channel.get_freq_type()) {
            LOG(ERROR) << "Radio wifi channel's frequncy types does not match the frequency type "
                          "of ACTION_APMANAGER_JOINED_NOTIFICATION message";
            return false;
        }

        radio->front.zwdfs                 = notification->params().zwdfs;
        radio->front.hybrid_mode_supported = notification->params().hybrid_mode_supported;

        radio->front.radio_max_bss =
            std::min(notification->radio_max_bss(), uint8_t(radio->front.bssids.size()));

        radio->front.rsn_override_support =
            static_cast<bool>(notification->radio_rsn_override_support());
        radio->mscs_supported = static_cast<bool>(notification->radio_mscs_support());
        radio->scs_supported  = static_cast<bool>(notification->radio_scs_support());

        LOG(DEBUG) << "Radio : "
                   << beerocks::utils::convert_frequency_type_to_string(
                          notification->params().frequency_band)
                   << " : ZWDFS AP: " << radio->front.zwdfs << " MRSNO Support "
                   << radio->front.rsn_override_support << " MSCS support " << radio->mscs_supported
                   << " SCS support " << radio->scs_supported;

        fill_channel_list_to_agent_db(fronthaul_iface, notification->channel_list());

        update_vaps_info(fronthaul_iface, notification->vap_list().vaps);
        update_vaps_type(fronthaul_iface, notification->vap_type_list().vap_types);

        if (m_pending_fronthaul_bss_teardown_retries.count(fronthaul_iface) != 0) {
            // AP_MANAGER_UP precedes HAL attachment. Replay only after JOINED, when the HAL is
            // operational and the AgentDB BSS list has been refreshed from the AP manager.
            if (!m_fronthaul_bss_teardown.active()) {
                m_fronthaul_bss_teardown.start(std::chrono::steady_clock::now() +
                                               FRONTHAUL_BSS_TEARDOWN_TIMEOUT);
                m_reset_after_fronthaul_bss_teardown = false;
                m_current_fronthaul_bss_teardown_retries.clear();
            }
            if (!m_reset_after_fronthaul_bss_teardown) {
                m_current_fronthaul_bss_teardown_retries.insert(fronthaul_iface);
            }
            if (!send_fronthaul_bss_teardown(true, fronthaul_iface)) {
                LOG(ERROR) << "Failed replaying pending BSS teardown on " << fronthaul_iface;
            }
        }

        if (radio_capabilities_changed && db->statuses.ap_autoconfiguration_completed) {
            LOG(INFO) << "Radio capabilities changed on " << fronthaul_iface
                      << ", sending AP_CAPABILITY_REPORT_MESSAGE";
            m_task_pool.send_event(eTaskType::CAPABILITY_REPORTING,
                                   CapabilityReportingTask::eEvent::AP_CAPABILITY);
        }

        radio->chipset_vendor = notification->params().chipset_vendor;

        // cac
        save_cac_capabilities_params_to_db(fronthaul_iface);

        if (radio->chipset_vendor.empty()) {
            beerocks::bpl::get_ruid_chipset_vendor(radio->front.iface_mac, radio->chipset_vendor);
        }

        if (radio->front.zwdfs) {
            auto request = message_com::create_vs_message<
                beerocks_message::cACTION_BACKHAUL_ZWDFS_RADIO_DETECTED>(cmdu_tx);

            if (!request) {
                LOG(ERROR) << "Failed building message!";
                break;
            }
            request->set_front_iface_name(fronthaul_iface);
            LOG(DEBUG) << "send ACTION_BACKHAUL_ZWDFS_RADIO_DETECTED for mac " << fronthaul_iface;
            m_backhaul_manager_client->send_cmdu(cmdu_tx);

            db->remove_radio_from_radios_list(fronthaul_iface);

            auto &radio_managers = m_radio_managers.get();
            auto radio_ctx_iter  = radio_managers.find(fronthaul_iface);
            if (radio_managers.end() != radio_ctx_iter) {
                // If getting here, the code below must be the last in this function, so the deleted
                // radio context will not be accessed.
                m_radio_managers.set_zwdfs(radio_ctx_iter);
            }
            return true;
        }
        break;
    }
    case beerocks_message::ACTION_APMANAGER_HOSTAP_SET_RESTRICTED_FAILSAFE_CHANNEL_RESPONSE: {
        auto response_in = beerocks_header->addClass<
            beerocks_message::cACTION_APMANAGER_HOSTAP_SET_RESTRICTED_FAILSAFE_CHANNEL_RESPONSE>();
        if (response_in == nullptr) {
            LOG(ERROR) << "addClass "
                          "cACTION_APMANAGER_HOSTAP_SET_RESTRICTED_FAILSAFE_CHANNEL_RESPONSE "
                          "failed";
            return false;
        }
        LOG(INFO) << "received ACTION_APMANAGER_HOSTAP_SET_RESTRICTED_FAILSAFE_CHANNEL_RESPONSE";

        auto response_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_HOSTAP_SET_RESTRICTED_FAILSAFE_CHANNEL_RESPONSE>(
            cmdu_tx);
        if (response_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        response_out->success() = response_in->success();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_HOSTAP_AP_DISABLED_NOTIFICATION: {
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_APMANAGER_HOSTAP_AP_DISABLED_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_APMANAGER_HOSTAP_AP_DISABLED_NOTIFICATION failed";
            return false;
        }
        LOG(INFO) << "received ACTION_APMANAGER_HOSTAP_AP_DISABLED_NOTIFICATION on vap_id="
                  << int(notification_in->vap_id());
        if (notification_in->vap_id() == beerocks::IFACE_RADIO_ID) {

            auto notification_out = message_com::create_vs_message<
                beerocks_message::cACTION_BACKHAUL_AP_DISABLED_NOTIFICATION>(cmdu_tx);

            notification_out->set_iface(fronthaul_iface);
            m_backhaul_manager_client->send_cmdu(cmdu_tx);

            LOG(WARNING) << __FUNCTION__ << "AP_Disabled on radio, slave reset";
            if (radio_manager.configuration_in_progress) {
                LOG(INFO) << "configuration in progress, ignoring";
                break;
            }
            fronthaul_reset(radio_manager);
        } else {
            auto db    = AgentDB::get();
            auto radio = db->radio(fronthaul_iface);
            if (!radio) {
                LOG(ERROR) << "radio not found for iface " << fronthaul_iface;
                return false;
            }

            const int vap_id  = int(notification_in->vap_id());
            const int vap_idx = vap_id - int(beerocks::IFACE_VAP_ID_MIN);

            if (vap_idx >= 0 && vap_idx < int(beerocks::IFACE_TOTAL_VAPS)) {
                auto &bss          = radio->front.bssids[vap_idx];
                const auto bss_mac = bss.mac;

                // Keep the BSS entry for config matching, but drop its
                // operational bit now. A later TS rebuild must not treat a
                // just-disabled FH VAP as still present.
                bss.enabled = false;
                if (bss.backhaul_bss) {
                    // Clear exact WDS state while keeping the BSS entry
                    // available for later autoconfiguration matching.
                    for (const auto &client_kv : radio->associated_clients) {
                        const auto &client = client_kv.second;
                        if (client.bssid != bss_mac || client.wds_iface_name.empty()) {
                            continue;
                        }

                        LOG(DEBUG) << "Trigger traffic separation on AP_DISABLED for "
                                      "WDS iface="
                                   << client.wds_iface_name << ", bss=" << bss.iface_name;
                        task_pool_try_send_event(eTaskType::TRAFFIC_SEPARATION,
                                                 TrafficSeparationTask::eEvent::TS_CLEAR_WDS_IFACE,
                                                 client.wds_iface_name.c_str());
                        task_pool_try_send_event(
                            eTaskType::SERVICE_PRIORITIZATION,
                            ServicePrioritizationTask::eEvent::QOS_CLEAR_WDS_IFACE,
                            client.wds_iface_name.c_str());
                    }
                }
                if (bss.fronthaul_bss && !bss.backhaul_bss && !bss.iface_name.empty()) {
                    LOG(DEBUG) << "Trigger traffic separation on AP_DISABLED for "
                                  "pure FH iface="
                               << bss.iface_name;
                    task_pool_try_send_event(eTaskType::TRAFFIC_SEPARATION,
                                             TrafficSeparationTask::eEvent::TS_CLEAR_FH_IFACE,
                                             bss.iface_name.c_str());
                }
            } else {
                LOG(WARNING) << "invalid vap_id " << vap_id << " for AP disabled notification";
            }

            auto notification_out = message_com::create_vs_message<
                beerocks_message::cACTION_CONTROL_HOSTAP_AP_DISABLED_NOTIFICATION>(cmdu_tx);
            if (notification_out == nullptr) {
                LOG(ERROR) << "Failed building message!";
                return false;
            }

            notification_out->vap_id() = notification_in->vap_id();
            send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        }
        break;
    }
    case beerocks_message::ACTION_APMANAGER_ENABLE_APS_RESPONSE: {
        radio_manager.configuration_in_progress = false;
        LOG(INFO) << "received ACTION_APMANAGER_ENABLE_APS_RESPONSE";

        auto response =
            beerocks_header->addClass<beerocks_message::cACTION_APMANAGER_ENABLE_APS_RESPONSE>();
        if (!response) {
            LOG(ERROR) << "addClass cACTION_APMANAGER_ENABLE_APS_RESPONSE failed";
            return false;
        }

        if (!response->success()) {
            LOG(ERROR) << "failed to enable APs";
            fronthaul_reset(radio_manager);
        }

        break;
    }
    case beerocks_message::ACTION_APMANAGER_HOSTAP_ACS_NOTIFICATION: {
        LOG(INFO) << "ACTION_APMANAGER_HOSTAP_ACS_NOTIFICATION";
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_APMANAGER_HOSTAP_ACS_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass ACTION_APMANAGER_HOSTAP_ACS_NOTIFICATION failed";
            return false;
        }

        save_channel_params_to_db(fronthaul_iface, notification_in->cs_params());

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_HOSTAP_ACS_NOTIFICATION>(cmdu_tx,
                                                                       beerocks_header->id());
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        notification_out->cs_params() = notification_in->cs_params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        send_operating_channel_report(fronthaul_iface);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_HOSTAP_CSA_NOTIFICATION: {
        LOG(INFO) << "ACTION_APMANAGER_HOSTAP_CSA_NOTIFICATION";

        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_APMANAGER_HOSTAP_CSA_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_APMANAGER_HOSTAP_CSA_ERROR_NOTIFICATION failed";
            return false;
        }

        save_channel_params_to_db(fronthaul_iface, notification_in->cs_params());

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_HOSTAP_CSA_NOTIFICATION>(cmdu_tx,
                                                                       beerocks_header->id());
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        notification_out->cs_params() = notification_in->cs_params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);

        auto notification_out_bhm = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_HOSTAP_CSA_NOTIFICATION>(cmdu_tx);
        if (!notification_out_bhm) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        notification_out_bhm->cs_params() = notification_in->cs_params();

        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            break;
        }
        auto action_header         = message_com::get_beerocks_header(cmdu_tx)->actionhdr();
        action_header->radio_mac() = radio->front.iface_mac;

        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_HOSTAP_CSA_ERROR_NOTIFICATION: {
        LOG(INFO) << "received ACTION_APMANAGER_HOSTAP_CSA_ERROR_NOTIFICATION";
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_APMANAGER_HOSTAP_CSA_ERROR_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_APMANAGER_HOSTAP_CSA_ERROR_NOTIFICATION failed";
            return false;
        }

        save_channel_params_to_db(fronthaul_iface, notification_in->cs_params());

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_HOSTAP_CSA_ERROR_NOTIFICATION>(cmdu_tx,
                                                                             beerocks_header->id());
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        notification_out->cs_params() = notification_in->cs_params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);

        auto notification_out_bhm = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_HOSTAP_CSA_ERROR_NOTIFICATION>(cmdu_tx);
        if (!notification_out_bhm) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        notification_out_bhm->cs_params() = notification_in->cs_params();

        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            break;
        }
        auto action_header         = message_com::get_beerocks_header(cmdu_tx)->actionhdr();
        action_header->radio_mac() = radio->front.iface_mac;

        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE: {
        auto response_in = beerocks_header->addClass<
            beerocks_message::cACTION_APMANAGER_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE>();
        if (response_in == nullptr) {
            LOG(ERROR) << "addClass ACTION_APMANAGER_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE failed";
            return false;
        }
        LOG(INFO) << "APMANAGER_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE mac="
                  << response_in->params().result.mac
                  << " rx_rssi=" << int(response_in->params().rx_rssi)
                  << " id=" << int(beerocks_header->id());

        auto response_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE>(
            cmdu_tx, beerocks_header->id());

        if (response_out == nullptr) {
            LOG(ERROR)
                << "Failed building ACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE message!";
            break;
        }

        response_out->params()            = response_in->params();
        response_out->params().src_module = beerocks::BEEROCKS_ENTITY_AP_MANAGER;
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_CLIENT_DISCONNECTED_NOTIFICATION: {
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_APMANAGER_CLIENT_DISCONNECTED_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass ACTION_APMANAGER_CLIENT_DISCONNECTED_NOTIFICATION failed";
            return false;
        }

        auto &client_mac = notification_in->params().mac;
        auto &bssid      = notification_in->params().bssid;
        LOG(INFO) << "client disconnected sta_mac=" << client_mac << " from bssid=" << bssid;

        // If exists, remove client association information for disconnected client.
        auto db    = AgentDB::get();
        auto radio = db->get_radio_by_mac(bssid, AgentDB::eMacType::BSSID);
        if (radio) {
            auto client_it = radio->associated_clients.find(client_mac);
            if (client_it != radio->associated_clients.end() && client_it->second.bssid == bssid &&
                !client_it->second.wds_iface_name.empty()) {
                const auto &wds_iface_name = client_it->second.wds_iface_name;
                task_pool_try_send_event(eTaskType::TRAFFIC_SEPARATION,
                                         TrafficSeparationTask::eEvent::TS_CLEAR_WDS_IFACE,
                                         wds_iface_name.c_str());
                task_pool_try_send_event(eTaskType::SERVICE_PRIORITIZATION,
                                         ServicePrioritizationTask::eEvent::QOS_CLEAR_WDS_IFACE,
                                         wds_iface_name.c_str());
            }
        }
        auto pending_wds_it = m_pending_wds_iface_notifications.find(client_mac);
        if (pending_wds_it != m_pending_wds_iface_notifications.end() &&
            pending_wds_it->second.bssid == bssid) {
            m_pending_wds_iface_notifications.erase(pending_wds_it);
        }

        // Find if STA is MLD, if so update BSSID as AP MLD MAC
        auto mld_it = db->associated_sta_mlds.find(client_mac);
        if (mld_it != db->associated_sta_mlds.end()) {
            LOG(DEBUG) << "Removing MLO client from associated_sta_mlds: STA MLD=" << client_mac
                       << ", AP MLD=" << mld_it->second.mld_config.ap_mld_mac;

            bssid = mld_it->second.mld_config.ap_mld_mac;

            db->erase_client(client_mac);
            mld_it = db->associated_sta_mlds.end();
        } else {
            db->erase_client(client_mac, bssid);
        }

        // notify master
        if (!link_to_controller()) {
            LOG(DEBUG) << "Controller is not connected";
            return true;
        }

        // build 1905.1 message CMDU to send to the controller
        if (!cmdu_tx.create(0, ieee1905_1::eMessageType::TOPOLOGY_NOTIFICATION_MESSAGE)) {
            LOG(ERROR) << "cmdu creation of type TOPOLOGY_NOTIFICATION_MESSAGE, has failed";
            return false;
        }

        auto tlvAlMacAddress = cmdu_tx.addClass<ieee1905_1::tlvAlMacAddress>();
        if (!tlvAlMacAddress) {
            LOG(ERROR) << "addClass ieee1905_1::tlvAlMacAddress failed";
            return false;
        }
        tlvAlMacAddress->mac() = db->bridge.mac;

        auto client_association_event_tlv = cmdu_tx.addClass<wfa_map::tlvClientAssociationEvent>();
        if (!client_association_event_tlv) {
            LOG(ERROR) << "addClass tlvClientAssociationEvent failed";
            return false;
        }
        client_association_event_tlv->client_mac() = client_mac;
        client_association_event_tlv->bssid()      = bssid;
        client_association_event_tlv->association_event() =
            wfa_map::tlvClientAssociationEvent::CLIENT_HAS_LEFT_THE_BSS;

        if (!db->controller_info.prplmesh_controller) {
            LOG(DEBUG) << "non-prplMesh, not adding ClientAssociationEvent VS TLV";
        } else {
            // Add vendor specific tlv
            auto vs_tlv =
                message_com::add_vs_tlv<beerocks_message::tlvVsClientAssociationEvent>(cmdu_tx);

            if (!vs_tlv) {
                LOG(ERROR) << "add_vs_tlv tlvVsClientAssociationEvent failed";
                return false;
            }

            vs_tlv->mac()               = notification_in->params().mac;
            vs_tlv->bssid()             = notification_in->params().bssid;
            vs_tlv->vap_id()            = notification_in->params().vap_id;
            vs_tlv->disconnect_reason() = notification_in->params().reason;
            vs_tlv->disconnect_source() = notification_in->params().source;
            vs_tlv->disconnect_type()   = notification_in->params().type;
        }

        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);

        // profile-2

        // build 1905.1 0x8022 Client Disassociation Stats
        // message CMDU to send to the controller
        if (!cmdu_tx.create(0, ieee1905_1::eMessageType::CLIENT_DISASSOCIATION_STATS_MESSAGE)) {
            LOG(ERROR) << "cmdu creation of type CLIENT_DISASSOCIATION_STATS_MESSAGE, has failed";
            return false;
        }

        // 17.2.23 STA MAC Address Type
        auto sta_mac_address_tlv = cmdu_tx.addClass<wfa_map::tlvStaMacAddressType>();
        if (!sta_mac_address_tlv) {
            LOG(ERROR) << "addClass sta_mac_address_tlv failed";
            return false;
        }
        sta_mac_address_tlv->sta_mac() = notification_in->params().mac;

        // 17.2.64 Reason Code
        auto reason_code_tlv = cmdu_tx.addClass<wfa_map::tlvProfile2ReasonCode>();
        if (!reason_code_tlv) {
            LOG(ERROR) << "addClass reason_code_tlv failed";
            return false;
        }
        reason_code_tlv->reason_code() = static_cast<wfa_map::tlvProfile2ReasonCode::eReasonCode>(
            notification_in->params().reason);

        // 17.2.35 Associated STA Traffic Stats
        // TEMPORARY: adding empty statistics
        auto associated_sta_traffic_stats_tlv =
            cmdu_tx.addClass<wfa_map::tlvAssociatedStaTrafficStats>();
        if (!associated_sta_traffic_stats_tlv) {
            LOG(ERROR) << "addClass associated_sta_traffic_stats_tlv failed";
            return false;
        }
        associated_sta_traffic_stats_tlv->sta_mac() = notification_in->params().mac;

        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);

        break;
    }
    case beerocks_message::ACTION_APMANAGER_ACK: {
        auto response_in = beerocks_header->addClass<beerocks_message::cACTION_APMANAGER_ACK>();
        if (!response_in) {
            LOG(ERROR) << "addClass ACTION_APMANAGER_CLIENT_BSS_STEER_RESPONSE failed";
            return false;
        }

        auto cmdu_tx_header =
            cmdu_tx.create(beerocks_header->id(), ieee1905_1::eMessageType::ACK_MESSAGE);

        if (!cmdu_tx_header) {
            LOG(ERROR) << "cmdu creation of type ACK_MESSAGE, has failed";
            return false;
        }

        LOG(DEBUG) << "sending ACK message back to controller with mid: " << std::hex
                   << beerocks_header->id();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_CLIENT_BSS_STEER_RESPONSE: {
        auto response_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_APMANAGER_CLIENT_BSS_STEER_RESPONSE>();
        if (response_in == nullptr) {
            LOG(ERROR) << "addClass ACTION_APMANAGER_CLIENT_BSS_STEER_RESPONSE failed";
            return false;
        }
        LOG(INFO) << "ACTION_APMANAGER_CLIENT_BSS_STEER_RESPONSE, rep_mode="
                  << int(response_in->params().status_code);

        if (!cmdu_tx.create(0, ieee1905_1::eMessageType::CLIENT_STEERING_BTM_REPORT_MESSAGE)) {
            LOG(ERROR) << "cmdu creation of type CLIENT_STEERING_BTM_REPORT_MESSAGE, has failed";
            return false;
        }
        auto steering_btm_report_tlv = cmdu_tx.addClass<wfa_map::tlvSteeringBTMReport>();
        if (!steering_btm_report_tlv) {
            LOG(ERROR) << "addClass wfa_map::tlvSteeringBTMReport failed";
            return false;
        }
        //TODO Add target BSSID
        steering_btm_report_tlv->sta_mac() = response_in->params().mac;
        steering_btm_report_tlv->btm_status_code() =
            static_cast<wfa_map::tlvSteeringBTMReport::eBTMStatusCode>(
                response_in->params().status_code);
        if (steering_btm_report_tlv->btm_status_code() == wfa_map::tlvSteeringBTMReport::ACCEPT) {
            steering_btm_report_tlv->set_target_bssid(response_in->params().target_bssid);
        }

        /*
            If ACTION_APMANAGER_CLIENT_BSS_STEER_RESPONSE contains
            non-zero MAC fill up BSSID (client associated with) for
            CLIENT_STEERING_BTM_REPORT_MESSAGE otherwise find BSSID
            in the AgentDB.
        */
        if (response_in->params().source_bssid != net::network_utils::ZERO_MAC) {
            steering_btm_report_tlv->bssid() = response_in->params().source_bssid;
        } else {
            auto agent_db = AgentDB::get();

            /*
                For finding BSSID in AgentDB need to find STA entry.
                STA entry can be found by checking associated clients list
                per radio.
            */
            steering_btm_report_tlv->bssid() = net::network_utils::ZERO_MAC;
            for (const auto &radio : agent_db->get_radios_list()) {
                auto sta =
                    find_if(radio->associated_clients.begin(), radio->associated_clients.end(),
                            [&](const std::pair<sMacAddr, AgentDB::sRadio::sClient> &sta) {
                                return sta.first == steering_btm_report_tlv->sta_mac();
                            });
                if (sta != radio->associated_clients.end()) {
                    steering_btm_report_tlv->bssid() = sta->second.bssid;
                    break;
                }
            }
        }

        LOG(DEBUG) << "sending CLIENT_STEERING_BTM_REPORT_MESSAGE back to controller";
        LOG(DEBUG) << "BTM report source bssid: " << steering_btm_report_tlv->bssid();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE: {
        auto response_in = beerocks_header->addClass<
            beerocks_message::cACTION_APMANAGER_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE>();
        if (response_in == nullptr) {
            LOG(ERROR)
                << "addClass ACTION_APMANAGER_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE failed";
            return false;
        }

        auto response_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE>(
            cmdu_tx, beerocks_header->id());
        if (response_out == nullptr) {
            LOG(ERROR) << "Failed building ACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE "
                          "message!";
            break;
        }
        LOG(INFO) << "ACTION_APMANAGER_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE";
        response_out->mac() = response_in->mac();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_HOSTAP_DFS_CAC_STARTED_NOTIFICATION: {
        auto notification_in = beerocks_header->addClass<
            beerocks_message::cACTION_APMANAGER_HOSTAP_DFS_CAC_STARTED_NOTIFICATION>();
        if (!notification_in) {
            LOG(ERROR) << "addClass ACTION_APMANAGER_HOSTAP_DFS_CAC_STARTED_NOTIFICATION failed";
            return false;
        }
        LOG(TRACE) << "received ACTION_APMANAGER_HOSTAP_DFS_CAC_STARTED_NOTIFICATION";

        auto notification_out_bhm = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_HOSTAP_DFS_CAC_STARTED_NOTIFICATION>(cmdu_tx);
        if (!notification_out_bhm) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        notification_out_bhm->params() = notification_in->params();

        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            break;
        }
        auto action_header         = message_com::get_beerocks_header(cmdu_tx)->actionhdr();
        action_header->radio_mac() = radio->front.iface_mac;

        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_HOSTAP_DFS_CAC_COMPLETED_NOTIFICATION: {
        auto notification_in = beerocks_header->addClass<
            beerocks_message::cACTION_APMANAGER_HOSTAP_DFS_CAC_COMPLETED_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass sACTION_APMANAGER_HOSTAP_DFS_CAC_COMPLETED_NOTIFICATION failed";
            return false;
        }
        LOG(TRACE) << "received ACTION_APMANAGER_HOSTAP_DFS_CAC_COMPLETED_NOTIFICATION";

        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            return false;
        }

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_HOSTAP_DFS_CAC_COMPLETED_NOTIFICATION>(cmdu_tx);
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        notification_out->params() = notification_in->params();

        /**
         * The Controller is not familiar with ZWDFS radio interface, so
         * avoid sending CMDU to the controller when the radio
         * interface is a ZWDFS radio interface.
         */
        if (!radio->front.zwdfs) {
            send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        }

        auto notification_out_bhm = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_HOSTAP_DFS_CAC_COMPLETED_NOTIFICATION>(cmdu_tx);
        if (!notification_out_bhm) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        notification_out_bhm->params() = notification_in->params();

        auto action_header         = message_com::get_beerocks_header(cmdu_tx)->actionhdr();
        action_header->radio_mac() = radio->front.iface_mac;

        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_HOSTAP_DFS_CHANNEL_AVAILABLE_NOTIFICATION: {
        auto notification_in = beerocks_header->addClass<
            beerocks_message::cACTION_APMANAGER_HOSTAP_DFS_CHANNEL_AVAILABLE_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR)
                << "addClass cACTION_APMANAGER_HOSTAP_DFS_CHANNEL_AVAILABLE_NOTIFICATION failed";
            return false;
        }
        LOG(TRACE) << "received ACTION_APMANAGER_HOSTAP_DFS_CHANNEL_AVAILABLE_NOTIFICATION";

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_HOSTAP_DFS_CHANNEL_AVAILABLE_NOTIFICATION>(cmdu_tx);
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        notification_out->params() = notification_in->params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_CLIENT_ASSOCIATED_NOTIFICATION: {
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_APMANAGER_CLIENT_ASSOCIATED_NOTIFICATION>();
        if (!notification_in) {
            LOG(ERROR) << "addClass cACTION_APMANAGER_CLIENT_ASSOCIATED_NOTIFICATION failed";
            return false;
        }
        LOG(TRACE) << "received ACTION_APMANAGER_CLIENT_ASSOCIATED_NOTIFICATION";
        auto &client_mac = notification_in->mac();
        auto &bssid      = notification_in->bssid();
        LOG(INFO) << "Client associated sta_mac=" << client_mac << " to bssid=" << bssid
                  << " is_mlo=" << notification_in->is_mlo();

        // Check if the client is an Multi-AP Agent, '0' means a regular station.
        if (notification_in->multi_ap_profile() != 0) {
            // TODO:
            // If the Multi-AP Agent supports "Combined Profile-1 and Profile-2" mode, need to
            // configure the bBSS to support it on L2.
        }

        // Save information AgentDB
        auto db = AgentDB::get();

        // Set client association information for associated client
        auto radio = db->get_radio_by_mac(bssid, AgentDB::eMacType::BSSID);
        if (!radio) {
            LOG(DEBUG) << "Radio containing bssid " << bssid << " not found";
            break;
        }

        if (!process_client_association(notification_in)) {
            LOG(WARNING) << "Failed to process client association for " << client_mac;
        }

        if (!link_to_controller()) {
            LOG(DEBUG) << "Controller is not connected";
            return true;
        }

        // build 1905.1 message CMDU to send to the controller
        if (!cmdu_tx.create(0, ieee1905_1::eMessageType::TOPOLOGY_NOTIFICATION_MESSAGE)) {
            LOG(ERROR) << "cmdu creation of type TOPOLOGY_NOTIFICATION_MESSAGE, has failed";
            return false;
        }

        auto tlvAlMacAddress = cmdu_tx.addClass<ieee1905_1::tlvAlMacAddress>();
        if (!tlvAlMacAddress) {
            LOG(ERROR) << "addClass ieee1905_1::tlvAlMacAddress failed";
            return false;
        }
        tlvAlMacAddress->mac() = db->bridge.mac;

        auto client_association_event_tlv = cmdu_tx.addClass<wfa_map::tlvClientAssociationEvent>();
        if (!client_association_event_tlv) {
            LOG(ERROR) << "addClass tlvClientAssociationEvent failed";
            return false;
        }
        client_association_event_tlv->client_mac() = notification_in->mac();
        client_association_event_tlv->bssid()      = notification_in->bssid();
        client_association_event_tlv->association_event() =
            wfa_map::tlvClientAssociationEvent::CLIENT_HAS_JOINED_THE_BSS;
        if (client_association_event_tlv->client_mac() != beerocks::net::network_utils::ZERO_MAC)
            LOG(DEBUG) << "Added Client Association event TLV for Client: "
                       << client_association_event_tlv->client_mac();

        if (!db->controller_info.prplmesh_controller) {
            LOG(DEBUG) << "non-prlMesh, not adding ClientAssociationEvent VS TLV";
        } else {
            // Add vendor specific tlv
            auto vs_tlv =
                message_com::add_vs_tlv<beerocks_message::tlvVsClientAssociationEvent>(cmdu_tx);

            if (!vs_tlv) {
                LOG(ERROR) << "add_vs_tlv tlvVsClientAssociationEvent failed";
                return false;
            }

            vs_tlv->mac()          = notification_in->mac();
            vs_tlv->bssid()        = notification_in->bssid();
            vs_tlv->vap_id()       = notification_in->vap_id();
            vs_tlv->capabilities() = notification_in->capabilities();
        }
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);

        break;
    }
    case beerocks_message::ACTION_APMANAGER_WDS_IFACE_NOTIFICATION: {
        auto notification_in =
            beerocks_header->addClass<beerocks_message::cACTION_APMANAGER_WDS_IFACE_NOTIFICATION>();
        if (!notification_in) {
            LOG(ERROR) << "addClass cACTION_APMANAGER_WDS_IFACE_NOTIFICATION "
                          "failed";
            return false;
        }

        LOG(INFO) << "WDS iface ready sta_mac=" << notification_in->mac()
                  << " bssid=" << notification_in->bssid()
                  << " iface=" << notification_in->wds_iface_name_str();

        if (!handle_client_wds_iface_notification(notification_in)) {
            LOG(WARNING) << "Failed to process WDS iface notification for "
                         << notification_in->mac();
        }

        break;
    }

    case beerocks_message::ACTION_APMANAGER_AFFILIATED_LINK_CHANGED_NOTIFICATION: {
        auto notification_in = beerocks_header->addClass<
            beerocks_message::cACTION_APMANAGER_AFFILIATED_LINK_CHANGED_NOTIFICATION>();
        if (!notification_in) {
            LOG(ERROR) << " addClass cACTION_APMANAGER_AFFILIATED_LINK_CHANGED_NOTIFICATION failed";
            return false;
        }

        auto &sta_mld_mac        = notification_in->sta_mld_mac();
        auto &affiliated_sta_mac = notification_in->affiliated_sta_mac();
        auto &bssid              = notification_in->bssid();
        uint8_t action           = notification_in->action();

        LOG(INFO) << " Processing affiliated link change - STA MLD: " << sta_mld_mac
                  << ", Affiliated MAC: " << affiliated_sta_mac << ", BSSID: " << bssid
                  << ", Action: " << (action == bwl::AFFILIATED_LINK_ACTION_ADD ? "ADD" : "REMOVE");

        auto db     = AgentDB::get();
        auto mld_it = db->associated_sta_mlds.find(sta_mld_mac);

        if (mld_it == db->associated_sta_mlds.end()) {
            return affiliated_link_change_missing_client(sta_mld_mac, action);
        }
        auto &mld_info = mld_it->second;

        switch (action) {
        case bwl::AFFILIATED_LINK_ACTION_ADD:
            return affiliated_link_add(mld_info, sta_mld_mac, affiliated_sta_mac, bssid);
        case bwl::AFFILIATED_LINK_ACTION_REMOVE:
            return affiliated_link_remove(mld_info, sta_mld_mac, affiliated_sta_mac, bssid);
        default:
            LOG(WARNING) << "Unknown affiliated link action: " << int(action);
            return true;
        }
    }

    case beerocks_message::ACTION_APMANAGER_STEERING_EVENT_PROBE_REQ_NOTIFICATION: {
        auto notification_in = beerocks_header->addClass<
            beerocks_message::cACTION_APMANAGER_STEERING_EVENT_PROBE_REQ_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_APMANAGER_STEERING_EVENT_PROBE_REQ_NOTIFICATION failed";
            return false;
        }

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_STEERING_EVENT_PROBE_REQ_NOTIFICATION>(
            cmdu_tx, beerocks_header->id());
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        notification_out->params() = notification_in->params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }

    case beerocks_message::ACTION_APMANAGER_STEERING_EVENT_AUTH_FAIL_NOTIFICATION: {
        auto notification_in = beerocks_header->addClass<
            beerocks_message::cACTION_APMANAGER_STEERING_EVENT_AUTH_FAIL_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass "
                          "cACTION_APMANAGER_CLIENT_ScACTION_APMANAGER_STEERING_EVENT_AUTH_FAIL_"
                          "NOTIFICATIONOFTBLOCK_NOTIFICATION failed";
            return false;
        }

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_STEERING_EVENT_AUTH_FAIL_NOTIFICATION>(
            cmdu_tx, beerocks_header->id());
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        notification_out->params() = notification_in->params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_CLIENT_DISCONNECT_RESPONSE: {
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_APMANAGER_CLIENT_DISCONNECT_RESPONSE>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_APMANAGER_CLIENT_DISCONNECT_RESPONSE failed";
            return false;
        }

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CLIENT_DISCONNECT_RESPONSE>(cmdu_tx);
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        notification_out->params() = notification_in->params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_STEERING_CLIENT_SET_RESPONSE: {
        LOG(DEBUG) << "ACTION_APMANAGER_STEERING_CLIENT_SET_RESPONSE";
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_APMANAGER_STEERING_CLIENT_SET_RESPONSE>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_APMANAGER_CLIENT_DISCONNECT_RESPONSE failed";
            return false;
        }

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_STEERING_CLIENT_SET_RESPONSE>(cmdu_tx);
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        notification_out->params() = notification_in->params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_CHANNELS_LIST_RESPONSE: {
        LOG(TRACE) << "received ACTION_APMANAGER_CHANNELS_LIST_RESPONSE";
        auto response =
            beerocks_header->addClass<beerocks_message::cACTION_APMANAGER_CHANNELS_LIST_RESPONSE>();
        if (!response) {
            LOG(ERROR) << "addClass cACTION_APMANAGER_CHANNELS_LIST_RESPONSE failed";
            return false;
        }

        fill_channel_list_to_agent_db(fronthaul_iface, response->channel_list());

        // Forward channels list to the Backhaul manager
        auto response_out = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_CHANNELS_LIST_RESPONSE>(cmdu_tx);
        if (!response_out) {
            LOG(ERROR) << "Failed to build message";
            break;
        }
        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            break;
        }
        auto action_header         = message_com::get_beerocks_header(cmdu_tx)->actionhdr();
        action_header->radio_mac() = radio->front.iface_mac;

        m_backhaul_manager_client->send_cmdu(cmdu_tx);

        break;
    }
    case beerocks_message::ACTION_APMANAGER_HOSTAP_CANCEL_ACTIVE_CAC_RESPONSE: {
        // no more configuration
        radio_manager.configuration_in_progress = false;

        LOG(DEBUG) << "received ACTION_BACKHAUL_HOSTAP_CANCEL_ACTIVE_CAC_RESPONSE";
        auto response_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_BACKHAUL_HOSTAP_CANCEL_ACTIVE_CAC_RESPONSE>();
        if (!response_in) {
            LOG(ERROR) << "addClass cACTION_BACKHAUL_HOSTAP_CANCEL_ACTIVE_CAC_RESPONSE failed";
            return false;
        }

        // report about the status
        auto response_out = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_HOSTAP_CANCEL_ACTIVE_CAC_RESPONSE>(cmdu_tx);
        if (!response_out) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        response_out->success() = response_in->success();

        LOG(DEBUG) << "send cACTION_BACKHAUL_HOSTAP_CANCEL_ACTIVE_CAC_RESPONSE";
        m_backhaul_manager_client->send_cmdu(cmdu_tx);

        // take actions when the cancelation failed
        if (!response_in->success()) {
            LOG(ERROR) << "cancel active cac failed - resetting the slave";
            fronthaul_reset(radio_manager);
        }

        break;
    }
    case beerocks_message::ACTION_APMANAGER_HOSTAP_ZWDFS_ANT_CHANNEL_SWITCH_RESPONSE: {
        auto notification_in = beerocks_header->addClass<
            beerocks_message::cACTION_APMANAGER_HOSTAP_ZWDFS_ANT_CHANNEL_SWITCH_RESPONSE>();
        if (!notification_in) {
            LOG(ERROR)
                << "addClass ACTION_APMANAGER_HOSTAP_ZWDFS_ANT_CHANNEL_SWITCH_RESPONSE failed";
            return false;
        }
        LOG(TRACE) << "received ACTION_APMANAGER_HOSTAP_ZWDFS_ANT_CHANNEL_SWITCH_RESPONSE";

        auto notification_out_bhm = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_HOSTAP_ZWDFS_ANT_CHANNEL_SWITCH_RESPONSE>(cmdu_tx);
        if (!notification_out_bhm) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        notification_out_bhm->success() = notification_in->success();

        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            break;
        }
        auto action_header         = message_com::get_beerocks_header(cmdu_tx)->actionhdr();
        action_header->radio_mac() = radio->front.iface_mac;

        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_APMANAGER_HOSTAP_SPATIAL_REUSE_REPORT_NOTIFICATION: {
        auto notification = beerocks_header->addClass<
            beerocks_message::cACTION_APMANAGER_HOSTAP_SPATIAL_REUSE_REPORT_NOTIFICATION>();
        if (!notification) {
            LOG(ERROR)
                << "addClass ACTION_APMANAGER_HOSTAP_SPATIAL_REUSE_REPORT_NOTIFICATION failed";
            return false;
        }
        LOG(TRACE) << "received ACTION_APMANAGER_HOSTAP_SPATIAL_REUSE_REPORT_NOTIFICATION";

        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);

        if (!radio) {
            LOG(DEBUG) << "Radio " << beerocks_header->actionhdr()->radio_mac()
                       << " does not exist on the db";
            break;
        }
        const auto &sender_iface_name = radio->front.iface_name;
        LOG(DEBUG) << "received ACTION_APMANAGER_HOSTAP_SPATIAL_REUSE_REPORT_NOTIFICATION from "
                   << sender_iface_name;

        radio->spatial_reuse_params.bss_color         = notification->sr_params().bss_color;
        radio->spatial_reuse_params.partial_bss_color = notification->sr_params().partial_bss_color;
        radio->spatial_reuse_params.hesiga_spatial_reuse_value15_allowed =
            notification->sr_params().hesiga_spatial_reuse_value15_allowed;
        radio->spatial_reuse_params.srg_information_valid =
            notification->sr_params().srg_information_valid;
        radio->spatial_reuse_params.non_srg_offset_valid =
            notification->sr_params().non_srg_offset_valid;
        radio->spatial_reuse_params.psr_disallowed = notification->sr_params().psr_disallowed;
        radio->spatial_reuse_params.non_srg_obsspd_max_offset =
            notification->sr_params().non_srg_obsspd_max_offset;
        radio->spatial_reuse_params.srg_obsspd_min_offset =
            notification->sr_params().srg_obsspd_min_offset;
        radio->spatial_reuse_params.srg_obsspd_max_offset =
            notification->sr_params().srg_obsspd_max_offset;
        radio->spatial_reuse_params.srg_bss_color_bitmap =
            notification->sr_params().srg_bss_color_bitmap;
        radio->spatial_reuse_params.srg_partial_bssid_bitmap =
            notification->sr_params().srg_partial_bssid_bitmap;
        radio->spatial_reuse_params.neighbor_bss_color_in_use_bitmap =
            notification->sr_params().neighbor_bss_color_in_use_bitmap;

        LOG(DEBUG) << "Added spatial reuse params to the agent DB for interface : "
                   << sender_iface_name;

        break;
    }
    case beerocks_message::ACTION_APMANAGER_QOS_MANAGEMENT_DESCRIPTOR_REQUEST: {
        LOG(DEBUG) << "Received QoS Management Descriptor Request";

        auto tlv_qos_mgmt_desc_list = cmdu_rx.getClassList<wfa_map::tlvQoSManagementDescriptor>();
        if (tlv_qos_mgmt_desc_list.empty()) {
            LOG(ERROR) << "getClassList<wfa_map::tlvQoSManagementDescriptor> failed";
            return false;
        }

        // Forwarding QoS Management Descriptor TLV to the controller
        if (!cmdu_tx.create(0, ieee1905_1::eMessageType::QOS_MANAGEMENT_NOTIFICATION_MESSAGE)) {
            LOG(ERROR) << "cmdu creation of type QOS_MANAGEMENT_NOTIFICATION_MESSAGE failed!";
            return false;
        }

        for (const auto &tlv_qos_mgmt_desc_in : tlv_qos_mgmt_desc_list) {
            auto tlv_qos_mgmt_desc_out = cmdu_tx.addClass<wfa_map::tlvQoSManagementDescriptor>();
            if (!tlv_qos_mgmt_desc_out) {
                LOG(ERROR) << "addClass wfa_map::tlvQoSManagementDescriptor failed!";
                return false;
            }

            tlv_qos_mgmt_desc_out->bssid()      = tlv_qos_mgmt_desc_in->bssid();
            tlv_qos_mgmt_desc_out->client_mac() = tlv_qos_mgmt_desc_in->client_mac();
            if (!tlv_qos_mgmt_desc_out->set_descriptor_element(
                    tlv_qos_mgmt_desc_in->descriptor_element(),
                    tlv_qos_mgmt_desc_in->descriptor_element_length())) {
                LOG(ERROR) << "set_descriptor_element failed";
                return false;
            }
            tlv_qos_mgmt_desc_out->qmid() = tlv_qos_mgmt_desc_in->qmid();
        }

        if (!send_cmdu_to_controller(fronthaul_iface, cmdu_tx)) {
            LOG(ERROR) << "send_cmdu_to_controller failed";
            return false;
        }
        break;
    }
    default: {
        if (!m_task_pool.handle_cmdu(cmdu_rx, 0, {}, {}, fd, beerocks_header)) {
            LOG(ERROR) << "Unknown AP_MANAGER message, action_op: "
                       << int(beerocks_header->action_op());
            return false;
        }
    }
    }

    return true;
}

bool slave_thread::handle_cmdu_monitor_message(const std::string &fronthaul_iface, int fd,
                                               std::shared_ptr<beerocks_header> beerocks_header)
{
    if (beerocks_header->action_op() == beerocks_message::ACTION_MONITOR_JOINED_NOTIFICATION) {
        auto notification =
            beerocks_header->addClass<beerocks_message::cACTION_MONITOR_JOINED_NOTIFICATION>();
        if (!notification) {
            LOG(ERROR) << "addClass cACTION_APMANAGER_JOINED_NOTIFICATION failed";
            return false;
        }
        LOG(DEBUG) << "Received ACTION_MONITOR_JOINED_NOTIFICATION " << notification->iface_name();
        auto &radio_manager = m_radio_managers[notification->iface_name()];
        if (radio_manager.monitor_fd != beerocks::net::FileDescriptor::invalid_descriptor) {
            LOG(FATAL) << "Monitor opened a new socket altough there is already open socket to it";
        }

        radio_manager.monitor_fd = fd;
        static const std::string client_name("monitor ");
        m_cmdu_server->set_client_name(fd, client_name + notification->iface_name());

        if (m_agent_state != STATE_WAIT_FOR_FRONTHAUL_THREADS_JOINED) {
            LOG(WARNING) << "ACTION_MONITOR_JOINED_NOTIFICATION, but slave_state != "
                            "STATE_WAIT_FOR_FRONTHAUL_THREADS_JOINED";
        }
        return true;
    }

    if (fronthaul_iface.empty()) {
        LOG(FATAL) << "Received message from unknown socket, fronthaul_iface is empty. action_op: "
                   << beerocks_header->action_op() << ", incoming fd=" << fd;
    }
    auto &radio_manager = m_radio_managers[fronthaul_iface];

    if (radio_manager.monitor_fd != fd) {
        LOG(FATAL) << "Unknown socket, ACTION_MONITOR action_op: "
                   << int(beerocks_header->action_op());
        return true;
    }

    if (!link_to_controller()) {
        //Removing this log since it is flooding.
        //LOG(DEBUG) << "link_to_controller is broken!";
        return true;
    }

    switch (beerocks_header->action_op()) {
    case beerocks_message::ACTION_MONITOR_HEARTBEAT_NOTIFICATION: {
        radio_manager.monitor_last_seen       = std::chrono::steady_clock::now();
        radio_manager.monitor_retries_counter = 0;
        break;
    }
    case beerocks_message::ACTION_MONITOR_HOSTAP_AP_DISABLED_NOTIFICATION: {
        auto response_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_HOSTAP_AP_DISABLED_NOTIFICATION>();
        if (response_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_MONITOR_HOSTAP_AP_DISABLED_NOTIFICATION failed";
            return false;
        }
        LOG(INFO) << "received ACTION_MONITOR_HOSTAP_AP_DISABLED_NOTIFICATION";
        if (response_in->vap_id() == beerocks::IFACE_RADIO_ID) {
            LOG(WARNING) << __FUNCTION__ << "AP_Disabled on radio, slave reset";
            if (radio_manager.configuration_in_progress) {
                LOG(INFO) << "configuration is in progress, ignoring";
                break;
            }
            fronthaul_reset(radio_manager);
        }
        break;
    }
    case beerocks_message::ACTION_MONITOR_CLIENT_START_MONITORING_RESPONSE: {
        auto response_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_CLIENT_START_MONITORING_RESPONSE>();
        if (!response_in) {
            LOG(ERROR) << "addClass cACTION_MONITOR_CLIENT_START_MONITORING_RESPONSE failed";
            break;
        }

        auto response_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CLIENT_START_MONITORING_RESPONSE>(
            cmdu_tx, beerocks_header->id());
        if (!response_out) {
            LOG(ERROR)
                << "Failed building cACTION_CONTROL_CLIENT_START_MONITORING_RESPONSE message!";
            break;
        }
        response_out->success() = response_in->success();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE: {
        auto response_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE>();
        if (response_in == nullptr) {
            LOG(ERROR) << "addClass ACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE failed";
            break;
        }
        LOG(INFO) << "ACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE mac="
                  << response_in->params().result.mac
                  << " rx_rssi=" << int(response_in->params().rx_rssi)
                  << " id=" << int(beerocks_header->id());

        auto response_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE>(
            cmdu_tx, beerocks_header->id());
        if (response_out == nullptr) {
            LOG(ERROR)
                << "Failed building ACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_RESPONSE message!";
            break;
        }

        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            LOG(ERROR) << "Failed to retrieve radio from the Agent DB";
            return false;
        }
        auto action_header         = message_com::get_beerocks_header(cmdu_tx)->actionhdr();
        action_header->radio_mac() = radio->front.iface_mac;

        response_out->params()            = response_in->params();
        response_out->params().src_module = beerocks::BEEROCKS_ENTITY_MONITOR;
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_START_NOTIFICATION: {
        auto notification_in = beerocks_header->addClass<
            beerocks_message::cACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_START_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR)
                << "addClass ACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_START_NOTIFICATION failed";
            break;
        }

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_START_NOTIFICATION>(
            cmdu_tx, beerocks_header->id());
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building "
                          "ACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_START_NOTIFICATION message!";
            break;
        }
        notification_out->mac() = notification_in->mac();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_HOSTAP_STATS_MEASUREMENT_RESPONSE: {
        /*
             * the following code will break if the structure of
             * message::sACTION_MONITOR_HOSTAP_STATS_MEASUREMENT_RESPONSE
             * will be different from
             * message::sACTION_CONTROL_HOSTAP_STATS_MEASUREMENT_RESPONSE
             */

        // LOG(DEBUG) << "Received ACTION_MONITOR_HOSTAP_STATS_MEASUREMENT_RESPONSE"; // the print is flooding the log

        auto response_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_HOSTAP_STATS_MEASUREMENT_RESPONSE>();
        if (response_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_MONITOR_HOSTAP_STATS_MEASUREMENT_RESPONSE failed";
            return false;
        }

        auto response_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_HOSTAP_STATS_MEASUREMENT_RESPONSE>(
            cmdu_tx, beerocks_header->id());
        if (response_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }

        auto ap_stats_size = response_in->ap_stats_size();
        if (ap_stats_size > 0) {
            if (!response_out->alloc_ap_stats(ap_stats_size)) {
                LOG(ERROR) << "Failed buffer allocation to size=" << int(ap_stats_size);
                break;
            }
            auto ap_stats_tuple_in  = response_in->ap_stats(0);
            auto ap_stats_tuple_out = response_out->ap_stats(0);
            std::copy_n(&std::get<1>(ap_stats_tuple_in), ap_stats_size,
                        &std::get<1>(ap_stats_tuple_out));
        }

        auto sta_stats_size = response_in->sta_stats_size();
        if (sta_stats_size > 0) {
            if (!response_out->alloc_sta_stats(sta_stats_size)) {
                LOG(ERROR) << "Failed buffer allocation to size=" << int(sta_stats_size);
                break;
            }
            auto sta_stats_tuple_in  = response_in->sta_stats(0);
            auto sta_stats_tuple_out = response_out->sta_stats(0);
            std::copy_n(&std::get<1>(sta_stats_tuple_in), sta_stats_size,
                        &std::get<1>(sta_stats_tuple_out));
        }

        // LOG(DEBUG) << "send ACTION_CONTROL_HOSTAP_STATS_MEASUREMENT_RESPONSE"; // the print is flooding the log

        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CLIENT_ASSOCIATED_STA_LINK_METRIC_RESPONSE: {
        auto response_in = beerocks_header->addClass<
            beerocks_message::cACTION_MONITOR_CLIENT_ASSOCIATED_STA_LINK_METRIC_RESPONSE>();
        if (!response_in) {
            LOG(ERROR)
                << "addClass ACTION_MONITOR_CLIENT_ASSOCIATED_STA_LINK_METRIC_RESPONSE failed";
            return false;
        }

        auto mid = beerocks_header->id();

        if (!cmdu_tx.create(
                mid, ieee1905_1::eMessageType::ASSOCIATED_STA_LINK_METRICS_RESPONSE_MESSAGE)) {
            LOG(ERROR) << "cmdu creation of type ASSOCIATED_STA_LINK_METRICS_RESPONSE_MESSAGE "
                          "has failed";
            return false;
        }

        auto response_out = cmdu_tx.addClass<wfa_map::tlvAssociatedStaLinkMetrics>();
        if (!response_out) {
            LOG(ERROR) << "adding wfa_map::tlvAssociatedStaLinkMetrics failed";
            return false;
        }

        response_out->sta_mac() = response_in->sta_mac();

        if (!response_out->alloc_bssid_info_list(response_in->bssid_info_list_length())) {
            LOG(ERROR) << "alloc_per_bss_sta_link_metrics failed";
            return false;
        }

        auto db = AgentDB::get();

        for (size_t i = 0; i < response_out->bssid_info_list_length(); ++i) {
            auto &bss_in     = std::get<1>(response_in->bssid_info_list(i));
            auto &bss_out    = std::get<1>(response_out->bssid_info_list(i));
            auto &client_mac = response_out->sta_mac();

            auto radio = db->get_radio_by_mac(client_mac, AgentDB::eMacType::CLIENT);
            if (!radio) {
                LOG(ERROR) << "radio for client mac " << client_mac << " not found";
                return false;
            }

            // If get_radio_by_mac() found the radio, it means that 'client_mac' is on the radio
            // 'associated_clients' list.
            bss_out.bssid = radio->associated_clients.at(client_mac).bssid;
            if (bss_out.bssid == beerocks::net::network_utils::ZERO_MAC) {
                LOG(ERROR) << "bssid is ZERO_MAC";
                return false;
            }

            bss_out.earliest_measurement_delta = bss_in.earliest_measurement_delta;
            bss_out.downlink_estimated_mac_data_rate_mbps =
                bss_in.downlink_estimated_mac_data_rate_mbps;
            bss_out.uplink_estimated_mac_data_rate_mbps =
                bss_in.uplink_estimated_mac_data_rate_mbps;
            bss_out.sta_measured_uplink_rcpi_dbm_enc = bss_in.sta_measured_uplink_rcpi_dbm_enc;
        }

        // adding (currently empty) an associated sta EXTENDED link metrics tlv.
        // The values will be filled part of PPM-1259
        auto extended = cmdu_tx.addClass<wfa_map::tlvAssociatedStaExtendedLinkMetrics>();
        if (!extended) {
            LOG(ERROR) << "adding wfa_map::tlvAssociatedStaExtendedLinkMetrics failed";
            return false;
        }

        extended->associated_sta() = response_in->sta_mac();

        if (!extended->alloc_metrics_list(response_in->bssid_info_list_length())) {
            LOG(ERROR) << "allocation of per BSS STA metrics failed";
            return false;
        }

        LOG(DEBUG) << "Send AssociatedStaLinkMetrics to controller, mid = " << mid;
        send_cmdu_to_controller({}, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CLIENT_UNASSOCIATED_STA_LINK_METRIC_RESPONSE: {
        auto response_in = beerocks_header->addClass<
            beerocks_message::cACTION_MONITOR_CLIENT_UNASSOCIATED_STA_LINK_METRIC_RESPONSE>();
        if (!response_in) {
            LOG(ERROR)
                << "addClass ACTION_MONITOR_CLIENT_UNASSOCIATED_STA_LINK_METRIC_RESPONSE failed";
            return false;
        }

        auto mid = beerocks_header->id();

        if (!cmdu_tx.create(
                mid, ieee1905_1::eMessageType::UNASSOCIATED_STA_LINK_METRICS_RESPONSE_MESSAGE)) {
            LOG(ERROR) << "cmdu creation of type UNASSOCIATED_STA_LINK_METRICS_RESPONSE_MESSAGE "
                          "has failed";
            return false;
        }

        using stations_stats = wfa_map::tlvUnassociatedStaLinkMetricsResponse::sStaMetrics;
        std::unordered_map<uint8_t, std::list<stations_stats>> map_stations_per_operating_class;

        for (size_t count = 0; count < response_in->stations_list_length(); count++) {
            beerocks_message::sUnassociatedStationStats &station_in =
                std::get<1>(response_in->stations_list(count));

            auto &stations_of_operating_class =
                map_stations_per_operating_class[station_in.operating_class];

            if (station_in.time_stamp == 0 || station_in.signal_strength == 0) {
                LOG(ERROR) << "Invalid measurement for station " << station_in.sta_mac
                           << " (signal_strength=" << station_in.signal_strength
                           << ", time_stamp=" << station_in.time_stamp << ")";
                continue;
            }

            stations_stats one_station_stats;
            one_station_stats.channel_number = station_in.channel;
            one_station_stats.uplink_rcpi_dbm_enc =
                wireless_utils::convert_rcpi_from_rssi(station_in.signal_strength);
            one_station_stats.sta_mac = station_in.sta_mac;
            one_station_stats.measurement_to_report_delta_msec =
                (uint32_t)std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch() -
                    std::chrono::milliseconds(station_in.time_stamp))
                    .count();

            stations_of_operating_class.push_back(one_station_stats);
        }

        //Now send a telemetries to the controller, each telemetry with only 1 operating_class
        for (auto &operating_class : map_stations_per_operating_class) {
            auto response_out = cmdu_tx.addClass<wfa_map::tlvUnassociatedStaLinkMetricsResponse>();
            if (!response_out) {
                LOG(ERROR) << "adding wfa_map::tlvUnassociatedStaLinkMetricsResponse failed";
                return false;
            }
            response_out->operating_class_of_channel_list() = operating_class.first;
            if (!response_out->alloc_sta_list(operating_class.second.size())) {
                LOG(ERROR) << "alloc_sta_list for unassociated STA metrics failed";
                return false;
            }
            size_t count(0);
            for (auto &station : operating_class.second) {
                auto &stats_out          = std::get<1>(response_out->sta_list(count++));
                stats_out.channel_number = station.channel_number;
                stats_out.measurement_to_report_delta_msec =
                    station.measurement_to_report_delta_msec;
                stats_out.sta_mac             = station.sta_mac;
                stats_out.uplink_rcpi_dbm_enc = station.uplink_rcpi_dbm_enc;
            }

            LOG(DEBUG)
                << "Send tlvUnassociatedStaLinkMetricsResponse to controller with operating_class= "
                << operating_class.first << "and  mid = " << mid;
            send_cmdu_to_controller({}, cmdu_tx);
        }
        break;
    }
    case beerocks_message::ACTION_MONITOR_HOSTAP_LOAD_MEASUREMENT_NOTIFICATION: {
        auto notification_in = beerocks_header->addClass<
            beerocks_message::cACTION_MONITOR_HOSTAP_LOAD_MEASUREMENT_NOTIFICATION>();
        if (!notification_in) {
            LOG(ERROR) << "addClass cACTION_MONITOR_HOSTAP_LOAD_MEASUREMENT_NOTIFICATION failed";
            return false;
        }
        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_HOSTAP_LOAD_MEASUREMENT_NOTIFICATION>(
            cmdu_tx, beerocks_header->id());
        if (!notification_out) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        notification_out->params() = notification_in->params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CLIENT_NO_RESPONSE_NOTIFICATION: {
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_CLIENT_NO_RESPONSE_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass ACTION_MONITOR_CLIENT_NO_RESPONSE_NOTIFICATION failed";
            break;
        }
        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CLIENT_NO_RESPONSE_NOTIFICATION>(
            cmdu_tx, beerocks_header->id());
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building ACTION_CONTROL_CLIENT_NO_RESPONSE_NOTIFICATION message!";
            break;
        }
        notification_out->mac() = notification_in->mac();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CLIENT_BEACON_11K_RESPONSE: {
        int mid = int(beerocks_header->id());
        LOG(TRACE) << "ACTION_MONITOR_CLIENT_BEACON_11K_RESPONSE id: 0x" << std::hex << mid;

        // flow:
        // 1. extract data from response_in (vendor specific response) and build
        // with the extracted data 1905 reponse_out message
        // 2. send ALSO vs response.
        // The reason for sending _both_ responses is because the 1905 response
        // does not contain the data itself, it is being sent just to pass certification tests

        // response in
        auto response_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_CLIENT_BEACON_11K_RESPONSE>();
        if (response_in == nullptr) {
            LOG(ERROR) << "addClass ACTION_MONITOR_CLIENT_BEACON_11K_RESPONSE failed";
            break;
        }

        // old vs response:
        auto response_out_vs = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CLIENT_BEACON_11K_RESPONSE>(cmdu_tx,
                                                                          beerocks_header->id());
        if (response_out_vs == nullptr) {
            LOG(ERROR) << "Failed building ACTION_CONTROL_CLIENT_BEACON_11K_RESPONSE message!";
            break;
        }
        response_out_vs->params() = response_in->params();

        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        // end old response

        // new 1905 response:
        if (!cmdu_tx.create(mid, ieee1905_1::eMessageType::BEACON_METRICS_RESPONSE_MESSAGE)) {
            LOG(ERROR) << "cmdu creation of type BEACON_METRICS_RESPONSE_MESSAGE, has failed";
            return false;
        }

        auto response_out_1905 = cmdu_tx.addClass<wfa_map::tlvBeaconMetricsResponse>();
        if (response_out_1905 == nullptr) {
            LOG(ERROR) << "addClass wfa_map::tlvBeaconMetricsResponse failed";
            return false;
        }

        if (!gate::load(cmdu_tx, response_in)) {
            LOG(ERROR) << "unable to load vs beacon response into 1905";
            return false;
        }

        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        // end new 1905 response

        break;
    }
    case beerocks_message::ACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE: {
        LOG(INFO) << "ACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE: action_op: "
                  << int(beerocks_header->action_op());
        auto response_in = beerocks_header->addClass<
            beerocks_message::cACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE>();
        if (response_in == nullptr) {
            LOG(ERROR) << "addClass ACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE failed";
            break;
        }
        auto response_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE>(
            cmdu_tx, beerocks_header->id());
        if (response_out == nullptr) {
            LOG(ERROR) << "Failed building ACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_CMD_RESPONSE "
                          "message!";
            break;
        }
        response_out->mac() = response_in->mac();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CLIENT_NO_ACTIVITY_NOTIFICATION: {
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_CLIENT_NO_ACTIVITY_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass ACTION_MONITOR_CLIENT_NO_ACTIVITY_NOTIFICATION failed";
            break;
        }
        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CLIENT_NO_ACTIVITY_NOTIFICATION>(
            cmdu_tx, beerocks_header->id());
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building ACTION_CONTROL_CLIENT_NO_ACTIVITY_NOTIFICATION message!";
            break;
        }
        // Only mac id is the part of notification now, if this changes in future this message will break
        notification_out->mac() = notification_in->mac();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_HOSTAP_ACTIVITY_NOTIFICATION: {
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_HOSTAP_ACTIVITY_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_MONITOR_HOSTAP_ACTIVITY_NOTIFICATION failed";
            return false;
        }

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_HOSTAP_ACTIVITY_NOTIFICATION>(cmdu_tx);
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        notification_out->params() = notification_in->params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_NOTIFICATION: {
        auto notification_in = beerocks_header->addClass<
            beerocks_message::cACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_MONITOR_CLIENT_RX_RSSI_MEASUREMENT_NOTIFICATION failed";
            return false;
        }

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CLIENT_RX_RSSI_MEASUREMENT_NOTIFICATION>(cmdu_tx);
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        notification_out->params() = notification_in->params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_STEERING_EVENT_CLIENT_ACTIVITY_NOTIFICATION: {
        auto notification_in = beerocks_header->addClass<
            beerocks_message::cACTION_MONITOR_STEERING_EVENT_CLIENT_ACTIVITY_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR)
                << "addClass cACTION_MONITOR_STEERING_EVENT_CLIENT_ACTIVITY_NOTIFICATION failed";
            return false;
        }

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_STEERING_EVENT_CLIENT_ACTIVITY_NOTIFICATION>(cmdu_tx);
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building  "
                          "cACTION_CONTROL_STEERING_EVENT_CLIENT_ACTIVITY_NOTIFICATION message!";
            return false;
        }
        notification_out->params() = notification_in->params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_STEERING_EVENT_SNR_XING_NOTIFICATION: {
        auto notification_in = beerocks_header->addClass<
            beerocks_message::cACTION_MONITOR_STEERING_EVENT_SNR_XING_NOTIFICATION>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_MONITOR_STEERING_EVENT_SNR_XING_NOTIFICATION failed";
            return false;
        }

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_STEERING_EVENT_SNR_XING_NOTIFICATION>(cmdu_tx);
        if (notification_out == nullptr) {
            LOG(ERROR)
                << "Failed building cACTION_CONTROL_STEERING_EVENT_SNR_XING_NOTIFICATION message!";
            return false;
        }
        notification_out->params() = notification_in->params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_STEERING_CLIENT_SET_GROUP_RESPONSE: {
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_STEERING_CLIENT_SET_GROUP_RESPONSE>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_MONITOR_STEERING_CLIENT_SET_GROUP_RESPONSE failed";
            return false;
        }

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_STEERING_CLIENT_SET_GROUP_RESPONSE>(cmdu_tx);
        if (notification_out == nullptr) {
            LOG(ERROR)
                << "Failed building cACTION_CONTROL_STEERING_CLIENT_SET_GROUP_RESPONSE message!";
            return false;
        }
        notification_out->params() = notification_in->params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_STEERING_CLIENT_SET_RESPONSE: {
        LOG(DEBUG) << "ACTION_MONITOR_STEERING_CLIENT_SET_RESPONSE";
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_STEERING_CLIENT_SET_RESPONSE>();
        if (notification_in == nullptr) {
            LOG(ERROR) << "addClass cACTION_MONITOR_STEERING_CLIENT_SET_RESPONSE failed";
            return false;
        }

        auto notification_out = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_STEERING_CLIENT_SET_RESPONSE>(cmdu_tx);
        if (notification_out == nullptr) {
            LOG(ERROR) << "Failed building cACTION_CONTROL_STEERING_CLIENT_SET_RESPONSE message!";
            return false;
        }
        notification_out->params() = notification_in->params();
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CHANNEL_SCAN_TRIGGER_SCAN_RESPONSE: {
        auto response_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_CHANNEL_SCAN_TRIGGER_SCAN_RESPONSE>();
        if (!response_in) {
            LOG(ERROR) << "addClass cACTION_MONITOR_CHANNEL_SCAN_TRIGGER_SCAN_RESPONSE failed";
            return false;
        }

        auto response_out_controller = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CHANNEL_SCAN_TRIGGER_SCAN_RESPONSE>(cmdu_tx);
        if (!response_out_controller) {
            LOG(ERROR) << "Failed building cACTION_CONTROL_CHANNEL_SCAN_TRIGGER_SCAN_RESPONSE";
            return false;
        }

        response_out_controller->success() = response_in->success();

        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);

        auto response_out_backhaul = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_CHANNEL_SCAN_TRIGGER_SCAN_RESPONSE>(cmdu_tx);
        if (!response_out_backhaul) {
            LOG(ERROR) << "Failed building cACTION_BACKHAUL_CHANNEL_SCAN_TRIGGER_SCAN_RESPONSE";
            return false;
        }

        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            LOG(ERROR) << "Failed to retrieve radio from the Agent DB";
            return false;
        }

        auto action_header               = message_com::get_beerocks_header(cmdu_tx)->actionhdr();
        action_header->radio_mac()       = radio->front.iface_mac;
        response_out_backhaul->success() = response_in->success();
        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CHANNEL_SCAN_DUMP_RESULTS_RESPONSE: {
        auto response_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_CHANNEL_SCAN_DUMP_RESULTS_RESPONSE>();
        if (!response_in) {
            LOG(ERROR) << "addClass cACTION_MONITOR_CHANNEL_SCAN_DUMP_RESULTS_RESPONSE failed";
            return false;
        }

        auto response_out_backhaul = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_CHANNEL_SCAN_DUMP_RESULTS_RESPONSE>(cmdu_tx);
        if (!response_out_backhaul) {
            LOG(ERROR) << "Failed building cACTION_BACKHAUL_CHANNEL_SCAN_DUMP_RESULTS_RESPONSE";
            return false;
        }

        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            LOG(ERROR) << "Failed to retrieve radio from the Agent DB";
            return false;
        }

        auto action_header               = message_com::get_beerocks_header(cmdu_tx)->actionhdr();
        action_header->radio_mac()       = radio->front.iface_mac;
        response_out_backhaul->success() = response_in->success();
        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CHANNEL_SCAN_ABORT_RESPONSE: {
        auto response_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_CHANNEL_SCAN_ABORT_RESPONSE>();
        if (!response_in) {
            LOG(ERROR) << "addClass cACTION_MONITOR_CHANNEL_SCAN_ABORT_RESPONSE failed";
            return false;
        }

        auto response_out_backhaul = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_CHANNEL_SCAN_ABORT_RESPONSE>(cmdu_tx);
        if (!response_out_backhaul) {
            LOG(ERROR) << "Failed building cACTION_BACKHAUL_CHANNEL_SCAN_ABORT_RESPONSE";
            return false;
        }

        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            LOG(ERROR) << "Failed to retrieve radio from the Agent DB";
            return false;
        }

        auto action_header               = message_com::get_beerocks_header(cmdu_tx)->actionhdr();
        action_header->radio_mac()       = radio->front.iface_mac;
        response_out_backhaul->success() = response_in->success();
        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CHANNEL_SCAN_TRIGGERED_NOTIFICATION: {
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_CHANNEL_SCAN_TRIGGERED_NOTIFICATION>();
        if (!notification_in) {
            LOG(ERROR) << "addClass cACTION_MONITOR_CHANNEL_SCAN_TRIGGERED_NOTIFICATION failed";
            return false;
        }

        auto notification_out_controller = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CHANNEL_SCAN_TRIGGERED_NOTIFICATION>(cmdu_tx);
        if (!notification_out_controller) {
            LOG(ERROR) << "Failed building cACTION_CONTROL_CHANNEL_SCAN_TRIGGERED_NOTIFICATION !";
            return false;
        }
        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);

        auto notification_out_backhaul = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_CHANNEL_SCAN_TRIGGERED_NOTIFICATION>(cmdu_tx);
        if (!notification_out_backhaul) {
            LOG(ERROR) << "Failed building cACTION_BACKHAUL_CHANNEL_SCAN_TRIGGERED_NOTIFICATION !";
            return false;
        }

        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            LOG(ERROR) << "Failed to retrieve radio from the Agent DB";
            return false;
        }

        auto action_header         = message_com::get_beerocks_header(cmdu_tx)->actionhdr();
        action_header->radio_mac() = radio->front.iface_mac;
        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CHANNEL_SCAN_RESULTS_NOTIFICATION: {
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_CHANNEL_SCAN_RESULTS_NOTIFICATION>();
        if (!notification_in) {
            LOG(ERROR) << "addClass cACTION_MONITOR_CHANNEL_SCAN_RESULTS_NOTIFICATION failed";
            return false;
        }

        auto notification_out_controller = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CHANNEL_SCAN_RESULTS_NOTIFICATION>(cmdu_tx);
        if (!notification_out_controller) {
            LOG(ERROR) << "Failed building cACTION_CONTROL_CHANNEL_SCAN_RESULTS_NOTIFICATION !";
            return false;
        }

        notification_out_controller->scan_results() = notification_in->scan_results();
        notification_out_controller->is_dump()      = notification_in->is_dump();

        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);

        auto notification_out_backhaul = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_CHANNEL_SCAN_RESULTS_NOTIFICATION>(cmdu_tx);
        if (!notification_out_backhaul) {
            LOG(ERROR) << "Failed building cACTION_BACKHAUL_CHANNEL_SCAN_RESULTS_NOTIFICATION !";
            return false;
        }

        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            LOG(ERROR) << "Failed to retrieve radio from the Agent DB";
            return false;
        }

        auto action_header         = message_com::get_beerocks_header(cmdu_tx)->actionhdr();
        action_header->radio_mac() = radio->front.iface_mac;
        notification_out_backhaul->scan_results() = notification_in->scan_results();
        notification_out_backhaul->is_dump()      = notification_in->is_dump();
        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CHANNEL_SCAN_FINISHED_NOTIFICATION: {
        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_CHANNEL_SCAN_FINISHED_NOTIFICATION>();
        if (!notification_in) {
            LOG(ERROR) << "addClass cACTION_MONITOR_CHANNEL_SCAN_FINISHED_NOTIFICATION failed";
            return false;
        }

        auto notification_out_controller = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CHANNEL_SCAN_FINISHED_NOTIFICATION>(cmdu_tx);
        if (!notification_out_controller) {
            LOG(ERROR) << "Failed building cACTION_CONTROL_CHANNEL_SCAN_FINISHED_NOTIFICATION !";
            return false;
        }

        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);

        auto notification_out_backhaul = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_CHANNEL_SCAN_FINISHED_NOTIFICATION>(cmdu_tx);
        if (!notification_out_backhaul) {
            LOG(ERROR) << "Failed building cACTION_BACKHAUL_CHANNEL_SCAN_FINISHED_NOTIFICATION !";
            return false;
        }

        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            LOG(ERROR) << "Failed to retrieve radio from the Agent DB";
            return false;
        }

        auto action_header         = message_com::get_beerocks_header(cmdu_tx)->actionhdr();
        action_header->radio_mac() = radio->front.iface_mac;
        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        break;
    }
    case beerocks_message::ACTION_MONITOR_CHANNEL_SCAN_ABORTED_NOTIFICATION: {

        LOG(DEBUG) << "Received ACTION_MONITOR_CHANNEL_SCAN_ABORTED_NOTIFICATION";

        auto notification_in =
            beerocks_header
                ->addClass<beerocks_message::cACTION_MONITOR_CHANNEL_SCAN_ABORTED_NOTIFICATION>();
        if (!notification_in) {
            LOG(ERROR) << "addClass cACTION_MONITOR_CHANNEL_SCAN_ABORTED_NOTIFICATION failed";
            return false;
        }

        auto notification_out_controller = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_CHANNEL_SCAN_ABORT_NOTIFICATION>(cmdu_tx);
        if (!notification_out_controller) {
            LOG(ERROR) << "Failed building cACTION_CONTROL_CHANNEL_SCAN_ABORT_NOTIFICATION!";
            return false;
        }

        send_cmdu_to_controller(fronthaul_iface, cmdu_tx);

        auto notification_out_backhaul = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_CHANNEL_SCAN_ABORTED_NOTIFICATION>(cmdu_tx);
        if (!notification_out_backhaul) {
            LOG(ERROR) << "Failed building cACTION_BACKHAUL_CHANNEL_SCAN_ABORTED_NOTIFICATION!";
            return false;
        }

        auto db    = AgentDB::get();
        auto radio = db->radio(fronthaul_iface);
        if (!radio) {
            LOG(ERROR) << "Failed to retrieve radio from the Agent DB";
            return false;
        }

        auto action_header         = message_com::get_beerocks_header(cmdu_tx)->actionhdr();
        action_header->radio_mac() = radio->front.iface_mac;
        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        break;
    }
    default: {
        LOG(ERROR) << "Unknown MONITOR message, action_op: " << int(beerocks_header->action_op());
        return false;
    }
    }

    return true;
}

bool slave_thread::agent_fsm()
{
    switch (m_agent_state) {
    case STATE_WAIT_BEFORE_INIT: {
        if (std::chrono::steady_clock::now() > m_agent_state_timer_sec) {
            LOG(TRACE) << "goto STATE_INIT";
            m_agent_state = STATE_INIT;
        }
        break;
    }
    case STATE_INIT: {
        LOG(INFO) << "STATE_INIT";

        auto db = AgentDB::get();
        std::string iface_mac;
        if (!network_utils::linux_iface_get_mac(db->bridge.iface_name, iface_mac)) {
            LOG(ERROR) << "Failed reading addresses from the bridge!";
            platform_notify_error(bpl::eErrorCode::BH_READING_DATA_FROM_THE_BRIDGE, "");
            m_radio_managers.do_on_each_radio_manager(
                [&](sManagedRadio &radio_manager, const std::string &fronthaul_iface) {
                    radio_manager.stop_on_failure_attempts--;
                    return true;
                });
            agent_reset();
            break;
        }

        // Update bridge parameters on AgentDB.
        db->bridge.mac = tlvf::mac_from_string(iface_mac);

        // On GW Platform, we clear the WAN interface from the database, once getting the
        // configuration from the Platform Manager. Since we initialize the local_gw flag later,
        // check if the WAN interface is empty instead of the local_gw flag.
        if (!db->ethernet.wan.iface_name.empty()) {
            if (!network_utils::linux_iface_get_mac(db->ethernet.wan.iface_name, iface_mac)) {
                LOG(ERROR) << "Failed reading wan mac address! iface="
                           << db->ethernet.wan.iface_name;
                m_radio_managers.do_on_each_radio_manager(
                    [&](sManagedRadio &radio_manager, const std::string &fronthaul_iface) {
                        radio_manager.stop_on_failure_attempts--;
                        return true;
                    });
                agent_reset();
            }

            // Update wan parameters on AgentDB.
            db->ethernet.wan.mac = tlvf::mac_from_string(iface_mac);
        }

        m_task_pool.send_event(eTaskType::AP_AUTOCONFIGURATION,
                               ApAutoConfigurationTask::eEvent::INIT_TASK);

        // Clear the channel_list
        // When FCC/ETSI is set, the prplmesh is not restarted, but the salve is.
        // Must clear the map to prevent residues of previous country configuration.
        // This is needed since the map is not cleared when read.
        m_radio_managers.do_on_each_radio_manager(
            [&](const sManagedRadio &radio_manager, const std::string &fronthaul_iface) {
                auto radio = db->radio(fronthaul_iface);
                if (!radio) {
                    return false;
                }
                if (radio_manager.ap_manager_fd == FileDescriptor::invalid_descriptor) {
                    radio->channels_list.clear();
                }
                return true;
            });

        m_agent_state = STATE_LOAD_PLATFORM_CONFIGURATION;
        break;
    }
    case STATE_LOAD_PLATFORM_CONFIGURATION: {
        LOG(DEBUG) << "STATE_LOAD_CONFIGURATION";
        if (!read_platform_configuration()) {
            LOG(ERROR) << "Read platform configuration failed";
            break;
        }

        m_task_pool.send_event(eTaskType::CONTROLLER_CONNECTIVITY,
                               ControllerConnectivityTask::eEvent::INIT_TASK);

        m_agent_state = STATE_CONNECT_TO_PLATFORM_MANAGER;
        break;
    }
    case STATE_CONNECT_TO_PLATFORM_MANAGER: {
        LOG(DEBUG) << "STATE_CONNECT_TO_PLATFORM_MANAGER";

        // Connect/Reconnect to the platform manager
        if (!m_platform_manager_client) {
            m_platform_manager_client = m_platform_manager_cmdu_client_factory->create_instance();

            LOG_IF(!m_platform_manager_client, FATAL) << "Failed connecting to Platform Manager!";

            beerocks::CmduClient::EventHandlers handlers;
            handlers.on_cmdu_received = [&](uint32_t iface_index, const sMacAddr &dst_mac,
                                            const sMacAddr &src_mac,
                                            ieee1905_1::CmduMessageRx &cmdu_rx) {
                handle_cmdu(m_platform_manager_client->get_fd(), cmdu_rx);
            };

            handlers.on_connection_closed = [&]() {
                LOG(ERROR) << "Client to Platform Manager disconnected, restarting "
                              "Agent";
                // Don't put here a "m_platform_manager_client.reset()" since it will destruct this
                // function before it ends, and will lead to a crash.
                LOG(DEBUG) << "goto STATE_STOPPED";
                m_agent_state = STATE_STOPPED;
                return true;
            };
            m_platform_manager_client->set_handlers(handlers);
        } else {
            LOG(DEBUG) << "Using existing client to Platform Manager";
        }

        // CMDU Message
        auto request = message_com::create_vs_message<
            beerocks_message::cACTION_PLATFORM_SON_SLAVE_REGISTER_REQUEST>(cmdu_tx);

        if (!request) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        m_platform_manager_client->send_cmdu(cmdu_tx);

        LOG(TRACE) << "send ACTION_PLATFORM_SON_SLAVE_REGISTER_REQUEST";
        LOG(TRACE) << "goto STATE_WAIT_FOR_PLATFORM_MANAGER_REGISTER_RESPONSE";
        m_agent_state_timer_sec =
            std::chrono::steady_clock::now() +
            std::chrono::seconds(WAIT_FOR_PLATFORM_MANAGER_REGISTER_RESPONSE_TIMEOUT_SEC);
        m_agent_state = STATE_WAIT_FOR_PLATFORM_MANAGER_REGISTER_RESPONSE;
        break;
    }
    case STATE_WAIT_FOR_PLATFORM_MANAGER_REGISTER_RESPONSE: {
        if (std::chrono::steady_clock::now() > m_agent_state_timer_sec) {
            LOG(ERROR) << "STATE_WAIT_FOR_PLATFORM_MANAGER_REGISTER_RESPONSE timeout!";
            platform_notify_error(bpl::eErrorCode::SLAVE_PLATFORM_MANAGER_REGISTER_TIMEOUT, "");
            m_radio_managers.do_on_each_radio_manager(
                [&](sManagedRadio &radio_manager, const std::string &fronthaul_iface) {
                    radio_manager.stop_on_failure_attempts--;
                    return true;
                });
            agent_reset();
        }
        break;
    }
    case STATE_CONNECT_TO_BACKHAUL_MANAGER: {
        m_is_backhaul_disconnected = false;

        // Connect/Reconnect to the backhaul manager
        if (!m_backhaul_manager_client) {
            m_backhaul_manager_client = m_backhaul_manager_cmdu_client_factory->create_instance();

            LOG_IF(!m_backhaul_manager_client, FATAL) << "Failed connecting to Backhaul Manager!";

            beerocks::CmduClient::EventHandlers handlers;
            handlers.on_cmdu_received = [&](uint32_t iface_index, const sMacAddr &dst_mac,
                                            const sMacAddr &src_mac,
                                            ieee1905_1::CmduMessageRx &cmdu_rx) {
                handle_cmdu(m_backhaul_manager_client->get_fd(), cmdu_rx);
            };
            handlers.on_connection_closed = [&]() {
                LOG(ERROR) << "Client to Backhaul Manager disconnected, stopping the Agent";
                // Don't put here a "m_backhaul_manager_client.reset()" since it will destruct this
                // function before it ends, and will lead to a crash.
                LOG(DEBUG) << "goto STATE_STOPPED";
                m_agent_state = STATE_STOPPED;
                return true;
            };
            m_backhaul_manager_client->set_handlers(handlers);
        } else {
            LOG(DEBUG) << "Using existing client to Backhaul Manager";
        }

        // CMDU Message
        auto request =
            message_com::create_vs_message<beerocks_message::cACTION_BACKHAUL_REGISTER_REQUEST>(
                cmdu_tx);

        if (request == nullptr) {
            LOG(ERROR) << "Failed building message!";
            break;
        }

        auto db = AgentDB::get();

        LOG(INFO) << "ACTION_BACKHAUL_REGISTER_REQUEST";

        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        LOG(TRACE) << "send ACTION_BACKHAUL_REGISTER_REQUEST";
        LOG(TRACE) << "goto STATE_WAIT_FOR_BACKHAUL_MANAGER_REGISTER_RESPONSE";
        m_agent_state = STATE_WAIT_FOR_BACKHAUL_MANAGER_REGISTER_RESPONSE;

        break;
    }
    case STATE_WAIT_RETRY_CONNECT_TO_BACKHAUL_MANAGER: {
        if (std::chrono::steady_clock::now() > m_agent_state_timer_sec) {
            LOG(DEBUG) << "retrying to connect connecting to backhaul manager";
            LOG(TRACE) << "goto STATE_CONNECT_TO_BACKHAUL_MANAGER";
            m_agent_state = STATE_CONNECT_TO_BACKHAUL_MANAGER;
        }
        break;
    }
    case STATE_WAIT_FOR_BACKHAUL_MANAGER_REGISTER_RESPONSE: {
        break;
    }
    case STATE_JOIN_INIT: {

        bool all_radios_disabled = true;
        auto db                  = AgentDB::get();

        // Dummy agent skips fronthaul management
        if (db->agent_is_dummy()) {
            LOG(TRACE) << "management_mode=" << db->device_conf.management_mode
                       << " skips fronthaul management, goto STATE_BACKHAUL_ENABLE";
            m_agent_state = STATE_BACKHAUL_ENABLE;
            break;
        }

        for (const auto &radio_conf_element : db->device_conf.front_radio.config) {
            auto &radio_iface = radio_conf_element.first;
            auto &radio_conf  = radio_conf_element.second;
            LOG_IF(!radio_conf.band_enabled, DEBUG) << "radio " << radio_iface << " is disabled";
            all_radios_disabled &= !radio_conf.band_enabled;
        }

        if (all_radios_disabled) {
            LOG(TRACE) << "goto STATE_BACKHAUL_ENABLE";
            m_agent_state = STATE_BACKHAUL_ENABLE;
            break;
        }

        m_radio_managers.do_on_each_radio_manager(
            [&](const sManagedRadio &radio_manager, const std::string &fronthaul_iface) {
                auto db = AgentDB::get();
                if (!db->device_conf.front_radio.config.at(fronthaul_iface).band_enabled) {
                    return true;
                }
                auto radio = db->radio(fronthaul_iface);
                if (radio) {
                    // Set zwdfs to initial value.
                    radio->front.zwdfs = false;
                }
                if (!radio_manager.fronthaul_started) {
                    // Start the fronthaul process. Before starting, kill the existing one.
                    fronthaul_stop(fronthaul_iface);
                    fronthaul_start(fronthaul_iface);
                }
                return true;
            });

        LOG(TRACE) << "goto STATE_WAIT_FOR_FRONTHAUL_THREADS_JOINED";
        m_agent_state_timer_sec =
            std::chrono::steady_clock::now() + WAIT_FOR_FRONTHAUL_JOINED_TIMEOUT_SEC;
        m_agent_state = STATE_WAIT_FOR_FRONTHAUL_THREADS_JOINED;
        break;
    }
    case STATE_WAIT_FOR_FRONTHAUL_THREADS_JOINED: {

        bool all_fronthauls_joined = true;
        std::vector<std::string> pending_fronthauls;
        m_radio_managers.do_on_each_radio_manager([&](const sManagedRadio &radio_manager,
                                                      const std::string &fronthaul_iface) {
            auto db = AgentDB::get();
            if (!db->device_conf.front_radio.config.at(fronthaul_iface).band_enabled) {
                return true;
            }

            // ZWDFS Monitor will not join
            auto radio = db->radio(fronthaul_iface);
            if (radio && radio->front.zwdfs) {
                return true;
            }

            bool fronthaul_joined =
                (radio_manager.ap_manager_fd != beerocks::net::FileDescriptor::invalid_descriptor &&
                 radio_manager.monitor_fd != beerocks::net::FileDescriptor::invalid_descriptor);
            if (!fronthaul_joined) {
                pending_fronthauls.push_back(fronthaul_iface);
            }

            all_fronthauls_joined &= fronthaul_joined;
            return true;
        });

        if (all_fronthauls_joined) {
            LOG(TRACE) << "goto STATE_BACKHAUL_ENABLE";
            m_agent_state = STATE_BACKHAUL_ENABLE;
        } else if (std::chrono::steady_clock::now() > m_agent_state_timer_sec) {
            if (pending_fronthauls.empty()) {
                LOG(ERROR) << "Timed out while waiting for fronthauls";
                break;
            }
            std::stringstream ss;
            for (auto it = pending_fronthauls.begin(); it != pending_fronthauls.end(); it++) {
                if (it != pending_fronthauls.begin()) {
                    ss << ",";
                }
                ss << *it;
            }
            LOG(ERROR) << "Timed out while waiting for fronthaul(s) " << ss.str() << " to connect.";
            // Set all radios to "not started" in order to manually restart them in the STATE_JOIN_INIT.
            m_radio_managers.do_on_each_radio_manager(
                [&](sManagedRadio &radio_manager, const std::string &fronthaul_iface) {
                    radio_manager.fronthaul_started = false;
                    return true;
                });
            LOG(DEBUG) << "goto STATE_JOIN_INIT";
            m_agent_state = STATE_JOIN_INIT;
        }
        break;
    }
    case STATE_BACKHAUL_ENABLE: {
        bool error = false;
        auto db    = AgentDB::get();

        if (db->device_conf.local_gw) {
            LOG(TRACE) << "goto STATE_SEND_BACKHAUL_MANAGER_ENABLE";
            m_agent_state = STATE_SEND_BACKHAUL_MANAGER_ENABLE;
            break;
        }

        // Go over all the radios and check if at least for one of them a wireless backhaul is
        // defined.
        bool backhaul_wireless_iface_exist = false;
        for (const auto &radio_conf_element : config.radios) {
            if (!radio_conf_element.second.backhaul_wireless_iface.empty()) {
                backhaul_wireless_iface_exist = true;
                break;
            }
        }
        if (db->ethernet.wan.iface_name.empty() && !backhaul_wireless_iface_exist) {
            LOG(DEBUG) << "No valid backhaul iface!";
            platform_notify_error(bpl::eErrorCode::CONFIG_NO_VALID_BACKHAUL_INTERFACE, "");
            error = true;
        }

        if (error) {
            m_radio_managers.do_on_each_radio_manager(
                [&](sManagedRadio &radio_manager, const std::string &fronthaul_iface) {
                    radio_manager.stop_on_failure_attempts--;
                    return true;
                });
            agent_reset();
        } else {
            // backhaul manager will request for backhaul iface and tx enable after receiving
            // ACTION_BACKHAUL_ENABLE, when wireless connection is required
            LOG(TRACE) << "goto STATE_SEND_BACKHAUL_MANAGER_ENABLE";
            m_agent_state = STATE_SEND_BACKHAUL_MANAGER_ENABLE;
        }
        break;
    }
    case STATE_SEND_BACKHAUL_MANAGER_ENABLE: {

        // CMDU Message
        auto bh_enable =
            message_com::create_vs_message<beerocks_message::cACTION_BACKHAUL_ENABLE>(cmdu_tx);
        if (bh_enable == nullptr) {
            LOG(ERROR) << "Failed building message!";
            break;
        }

        auto db = AgentDB::get();

        // Send the message
        LOG(DEBUG) << "send ACTION_BACKHAUL_ENABLE";
        m_backhaul_manager_client->send_cmdu(cmdu_tx);

        // Next state
        LOG(TRACE) << "goto STATE_WAIT_FOR_BACKHAUL_MANAGER_CONNECTED_NOTIFICATION";
        m_agent_state = STATE_WAIT_FOR_BACKHAUL_MANAGER_CONNECTED_NOTIFICATION;
        break;
    }
    case STATE_WAIT_FOR_BACKHAUL_MANAGER_CONNECTED_NOTIFICATION: {
        break;
    }
    case STATE_BACKHAUL_MANAGER_CONNECTED: {
        LOG(TRACE) << "BACKHAUL LINK CONNECTED";

        LOG(DEBUG) << "sending "
                      "ACTION_PLATFORM_SON_SLAVE_BACKHAUL_CONNECTION_COMPLETE_NOTIFICATION to "
                      "platform manager";
        auto notification = message_com::create_vs_message<
            beerocks_message::cACTION_PLATFORM_SON_SLAVE_BACKHAUL_CONNECTION_COMPLETE_NOTIFICATION>(
            cmdu_tx);

        if (notification == nullptr) {
            LOG(ERROR) << "Failed building message!";
            return false;
        }
        m_platform_manager_client->send_cmdu(cmdu_tx);

        auto db = AgentDB::get();

        // Configure the transport process to bind the al_mac address
        if (!m_broker_client->configure_al_mac(db->bridge.mac)) {
            LOG(FATAL) << "Failed configuring transport process!";
        }

        // In certification mode, if prplMesh is configured with local controller, do not enable
        // the transport process until agent has connected to controller. This way we prevent
        // the agent from connecting to another controller in the testbed, which might still be
        // running from a previous test.
        if (!(db->device_conf.certification_mode && db->device_conf.local_controller)) {
            // Configure the transport process to use the network bridge
            if (!m_broker_client->configure_interfaces(db->bridge.iface_name, {}, true, true)) {
                LOG(FATAL) << "Failed configuring transport process!";
            }
        }
        LOG(TRACE) << "goto STATE_WAIT_FOR_AUTO_CONFIGURATION_COMPLETE";
        m_agent_state = STATE_WAIT_FOR_AUTO_CONFIGURATION_COMPLETE;
        if (db->device_conf.management_mode != BPL_MGMT_MODE_MULTIAP_CONTROLLER) {
            m_task_pool.send_event(eTaskType::AP_AUTOCONFIGURATION,
                                   ApAutoConfigurationTask::eEvent::START_AP_AUTOCONFIGURATION);
        } else {
            m_task_pool.send_event(eTaskType::AP_AUTOCONFIGURATION,
                                   ApAutoConfigurationTask::eEvent::INIT_TASK);
        }
        break;
    }
    case STATE_WAIT_FOR_AUTO_CONFIGURATION_COMPLETE: {
        auto db = AgentDB::get();
        if (db->statuses.ap_autoconfiguration_completed ||
            db->device_conf.management_mode == BPL_MGMT_MODE_NOT_MULTIAP) {
            LOG(TRACE) << "goto STATE_OPERATIONAL";
            m_agent_state = STATE_OPERATIONAL;

            // Make sure OPERATIONAL state will be done right away.
            return agent_fsm();
        }
        break;
    }
    // Note: The state STATE_OPERATIONAL occurs only once after every Agent reset.
    // See state STATE_WAIT_FOR_AUTO_CONFIGURATION_COMPLETE.
    case STATE_OPERATIONAL: {
        LOG(TRACE) << "Agent is in STATE_OPERATIONAL";

        // In certification mode, if prplMesh is configured with local controller, do not enable the
        // transport process until agent has connected to controller. This way we prevent the agent
        // from connecting to another controller in the testbed, which might still be running from a
        // previous test.
        auto db = AgentDB::get();
        if (db->device_conf.certification_mode && db->device_conf.local_controller) {
            // Configure the transport process to use the network bridge
            if (!m_broker_client->configure_interfaces(db->bridge.iface_name, {}, true, true)) {
                LOG(FATAL) << "Failed configuring transport process!";
                break;
            }
        }

        const auto &radio = db->get_radios_list();
        for (const auto &radio_to_update : radio) {
            auto counter_update = message_com::create_vs_message<
                beerocks_message::cACTION_MONITOR_BYTE_COUNTER_UNITS_UPDATE_NOTIFICATION>(cmdu_tx);
            if (!counter_update) {
                LOG(ERROR) << "Failed building message!";
                return false;
            }

            auto units = static_cast<uint8_t>(db->device_conf.byte_counter_units);
            counter_update->byte_counter_units() =
                static_cast<beerocks_message::eByteCounterUnits>(units);

            send_cmdu(m_radio_managers[radio_to_update->front.iface_name].monitor_fd, cmdu_tx);
        }

        // On certification mode, if on boot scan is enabled, trigger On Boot Scan
        if (db->device_conf.certification_mode && db->device_conf.on_boot_scan > 0) {
            // If on_boot_scan=1 then the On Boot Scan needs to be done on 5GHz radio.
            // If on_boot_scan=2 then the On Boot Scan needs to be done on 2.4GHz radio.
            LOG(DEBUG) << "On Boot Scan is enabled";
            auto on_boot_scan_request = message_com::create_vs_message<
                beerocks_message::cACTION_BACKHAUL_TRIGGER_ON_BOOT_SCAN>(cmdu_tx);
            if (!on_boot_scan_request) {
                LOG(ERROR) << "Failed building message!";
                return false;
            }
            beerocks::eFreqType freq_type_to_scan;
            switch (db->device_conf.on_boot_scan) {
            case 1:
                freq_type_to_scan = beerocks::FREQ_5G;
                break;
            case 2:
                freq_type_to_scan = beerocks::FREQ_24G;
                break;
            default:
                freq_type_to_scan = beerocks::FREQ_UNKNOWN;
                LOG(ERROR) << "Invalid radio config, not triggering On Boot Scan";
                break;
            }
            if (freq_type_to_scan != beerocks::FREQ_UNKNOWN) {
                for (const auto &radio_to_scan : radio) {
                    if (radio_to_scan->wifi_channel.get_freq_type() == freq_type_to_scan &&
                        radio_to_scan->front.iface_mac != network_utils::ZERO_MAC) {
                        on_boot_scan_request->radio_mac() = radio_to_scan->front.iface_mac;
                        break;
                    }
                }
                // Send the message
                LOG(DEBUG) << "Triggering On Boot Scan on radio: "
                           << on_boot_scan_request->radio_mac();
                m_backhaul_manager_client->send_cmdu(cmdu_tx);
            }
        }

        m_radio_managers.do_on_each_radio_manager(
            [&](sManagedRadio &radio_manager, const std::string &fronthaul_iface) -> bool {
                auto db                                = AgentDB::get();
                radio_manager.stop_on_failure_attempts = db->device_conf.stop_on_failure_attempts;
                return true;
            });
        break;
    }
    case STATE_STOPPED: {
        m_task_pool.send_event(eTaskType::LINK_METRICS_COLLECTION,
                               LinkMetricsCollectionTask::eEvent::RESET_QUERIES);

        if (m_platform_manager_client) {
            m_platform_manager_client.reset();
        }

        if (m_backhaul_manager_client) {
            m_backhaul_manager_client.reset();
        }
        break;
    }
    default: {
        LOG(ERROR) << "Unknown state!";
        break;
    }
    }
    return true;
}

void slave_thread::fronthaul_stop(const std::string &fronthaul_iface)
{
    LOG(INFO) << "fronthaul stop " << fronthaul_iface;

    // Kill Fronthaul pid
    os_utils::kill_pid(config.temp_path + "pid/",
                       std::string(BEEROCKS_FRONTHAUL) + "_" + fronthaul_iface);
}

void slave_thread::fronthaul_start(const std::string &fronthaul_iface)
{
    LOG(INFO) << "fronthaul start " << fronthaul_iface;

    m_radio_managers[fronthaul_iface].fronthaul_started = true;

    // Start new Fronthaul process
    std::string file_name = "./" + std::string(BEEROCKS_FRONTHAUL);

    // Check if file does not exist in current location
    if (access(file_name.c_str(), F_OK) == -1) {
        file_name = mapf::utils::get_install_path() + "bin/" + std::string(BEEROCKS_FRONTHAUL);
    }

    std::string env("");
    int index = -1;
    if (bpl::cfg_get_wifi_universal_index(fronthaul_iface, index) == 0) {
        if (index != -1) {
            env = "PRPLMESH_FRONTHAUL_SUB_IDENTIFIER=wlan";
            env += std::to_string(index);
            LOG(INFO) << fronthaul_iface << " uses env " << env;
        }
    }
    std::string cmd = env + " " + file_name + " -i " + fronthaul_iface;
    SYSTEM_CALL(cmd, true);
}

bool slave_thread::monitor_heartbeat_check(const std::string &fronthaul_iface)
{
    auto &radio_manager = m_radio_managers[fronthaul_iface];
    if (radio_manager.monitor_fd == beerocks::net::FileDescriptor::invalid_descriptor) {
        return true;
    }
    auto now = std::chrono::steady_clock::now();
    int time_elapsed_secs =
        std::chrono::duration_cast<std::chrono::seconds>(now - radio_manager.monitor_last_seen)
            .count();
    if (time_elapsed_secs > MONITOR_HEARTBEAT_TIMEOUT_SEC) {
        radio_manager.monitor_retries_counter++;
        radio_manager.monitor_last_seen = now;
        LOG(INFO) << "time_elapsed_secs > MONITOR_HEARTBEAT_TIMEOUT_SEC monitor_retries_counter = "
                  << radio_manager.monitor_retries_counter;
    }
    if (radio_manager.monitor_retries_counter >= MONITOR_HEARTBEAT_RETRIES) {
        LOG(INFO)
            << "monitor_retries_counter >= MONITOR_HEARTBEAT_RETRIES monitor_retries_counter = "
            << radio_manager.monitor_retries_counter << " agent_reset!";
        radio_manager.monitor_retries_counter = 0;
        return false;
    }
    return true;
}

bool slave_thread::ap_manager_heartbeat_check(const std::string &fronthaul_iface)
{
    auto &radio_manager = m_radio_managers[fronthaul_iface];

    if (radio_manager.ap_manager_fd == beerocks::net::FileDescriptor::invalid_descriptor) {
        return true;
    }
    auto now = std::chrono::steady_clock::now();
    int time_elapsed_secs =
        std::chrono::duration_cast<std::chrono::seconds>(now - radio_manager.ap_manager_last_seen)
            .count();
    if (time_elapsed_secs > AP_MANAGER_HEARTBEAT_TIMEOUT_SEC) {
        radio_manager.ap_manager_retries_counter++;
        radio_manager.ap_manager_last_seen = now;
        LOG(INFO) << "time_elapsed_secs > AP_MANAGER_HEARTBEAT_TIMEOUT_SEC "
                     "ap_manager_retries_counter = "
                  << radio_manager.ap_manager_retries_counter;
    }
    if (radio_manager.ap_manager_retries_counter >= AP_MANAGER_HEARTBEAT_RETRIES) {
        LOG(INFO) << "ap_manager_retries_counter >= AP_MANAGER_HEARTBEAT_RETRIES "
                     "ap_manager_retries_counter = "
                  << radio_manager.ap_manager_retries_counter << " agent_reset!";
        radio_manager.ap_manager_retries_counter = 0;
        return false;
    }
    return true;
}

bool slave_thread::link_to_controller()
{
    auto db = AgentDB::get();

    // ap_autoconfiguration_completed means the agent was configured at least once. When controller
    // connectivity monitoring is active, use the live status so tasks stop sending controller-bound
    // messages after the backhaul path is lost.
    if (db->device_conf.certification_mode || db->device_conf.local_controller ||
        !db->device_conf.check_connectivity_to_controller_enable) {
        return db->statuses.ap_autoconfiguration_completed;
    }

    return db->statuses.controller_connected;
}

bool slave_thread::send_cmdu_to_mac(const sMacAddr &dst_mac, ieee1905_1::CmduMessageTx &cmdu_tx)
{
    auto db = AgentDB::get();
    return m_broker_client->send_cmdu(cmdu_tx, dst_mac, db->bridge.mac);
}

bool slave_thread::send_cmdu_to_controller(const std::string &fronthaul_iface,
                                           ieee1905_1::CmduMessageTx &cmdu_tx)
{
    auto db = AgentDB::get();
    if (cmdu_tx.getMessageType() == ieee1905_1::eMessageType::VENDOR_SPECIFIC_MESSAGE) {
        if (!db->controller_info.prplmesh_controller) {
            return true; // don't send VS messages to non prplmesh controllers
        }
        auto beerocks_header = message_com::get_beerocks_header(cmdu_tx);
        if (!beerocks_header) {
            LOG(ERROR) << "Failed getting beerocks_header!";
            return false;
        }

        auto radio = db->radio(fronthaul_iface);
        if (radio) {
            beerocks_header->actionhdr()->radio_mac() = radio->front.iface_mac;
        }
        beerocks_header->actionhdr()->direction() = beerocks::BEEROCKS_DIRECTION_CONTROLLER;
    }

    const auto src_addr = db->bridge.mac;
    sMacAddr dst_addr;
    switch (cmdu_tx.getMessageType()) {
    case ieee1905_1::eMessageType::TOPOLOGY_NOTIFICATION_MESSAGE:
    case ieee1905_1::eMessageType::AP_AUTOCONFIGURATION_SEARCH_MESSAGE:
    case ieee1905_1::eMessageType::ASSOCIATION_STATUS_NOTIFICATION_MESSAGE:
        dst_addr = network_utils::MULTICAST_1905_MAC_ADDR;
        break;
    default:
        dst_addr = db->controller_info.bridge_mac;
        break;
    }

    if (dst_addr == network_utils::ZERO_MAC) {
        LOG(WARNING) << "Dropping CMDU type=0x" << std::hex << int(cmdu_tx.getMessageType())
                     << std::dec << " on iface=" << fronthaul_iface
                     << ": destination MAC address is empty";
        return false;
    }

    if (src_addr == network_utils::ZERO_MAC) {
        LOG(WARNING) << "Dropping CMDU type=0x" << std::hex << int(cmdu_tx.getMessageType())
                     << std::dec << " on iface=" << fronthaul_iface
                     << ": source MAC address is empty";
        return false;
    }

    return m_broker_client->send_cmdu(cmdu_tx, dst_addr, src_addr);
}

void slave_thread::fsm_stop() { m_agent_state = STATE_STOPPED; }

bool slave_thread::send_cmdu(int fd, ieee1905_1::CmduMessageTx &cmdu_tx)
{
    return m_cmdu_server->send_cmdu(fd, cmdu_tx);
}

bool slave_thread::forward_cmdu_to_uds(int fd, ieee1905_1::CmduMessageRx &cmdu_rx)
{
    return m_cmdu_server->forward_cmdu(fd, 0, {}, {}, cmdu_rx);
}

bool slave_thread::forward_cmdu_to_controller(ieee1905_1::CmduMessageRx &cmdu_rx)
{
    auto db                 = AgentDB::get();
    const auto message_type = cmdu_rx.getMessageType();
    const auto src_addr     = db->bridge.mac;
    sMacAddr dst_addr;
    switch (message_type) {
    case ieee1905_1::eMessageType::TOPOLOGY_NOTIFICATION_MESSAGE:
    case ieee1905_1::eMessageType::AP_AUTOCONFIGURATION_SEARCH_MESSAGE:
    case ieee1905_1::eMessageType::ASSOCIATION_STATUS_NOTIFICATION_MESSAGE:
        dst_addr = network_utils::MULTICAST_1905_MAC_ADDR;
        break;
    default:
        dst_addr = db->controller_info.bridge_mac;
        break;
    }

    if (dst_addr == network_utils::ZERO_MAC) {
        LOG(WARNING) << "Dropping forwarded CMDU type=0x" << std::hex << int(message_type)
                     << std::dec << " on iface=<unknown>: destination MAC address is empty";
        return false;
    }

    if (src_addr == network_utils::ZERO_MAC) {
        LOG(WARNING) << "Dropping forwarded CMDU type=0x" << std::hex << int(message_type)
                     << std::dec << " on iface=<unknown>: source MAC address is empty";
        return false;
    }

    return m_broker_client->forward_cmdu(cmdu_rx, dst_addr, src_addr);
}

bool slave_thread::handle_client_association_request(ieee1905_1::CmduMessageRx &cmdu_rx)
{
    const auto mid = cmdu_rx.getMessageId();
    LOG(DEBUG) << "Received CLIENT_ASSOCIATION_CONTROL_REQUEST_MESSAGE, mid=" << std::dec
               << int(mid);

    auto association_control_request_tlv =
        cmdu_rx.getClass<wfa_map::tlvClientAssociationControlRequest>();
    if (!association_control_request_tlv) {
        LOG(ERROR) << "addClass wfa_map::tlvClientAssociationControlRequest failed";
        return false;
    }

    const auto &bssid = association_control_request_tlv->bssid_to_block_client();

    auto db    = AgentDB::get();
    auto radio = db->get_radio_by_mac(bssid, AgentDB::eMacType::BSSID);
    if (!radio) {
        LOG(ERROR) << "BSSID " << bssid << " was not found in any of the Agent radios";
        return false;
    }
    /**
     * 'sta_connected' list contains all STAs reported in ClientAssociationControlRequest tlv with
     * information on whether it is connected to the involved AP.
     * Client Association Control request specify 4 differents control parameter :
     *  - BLOCK : All STA connected to the AP specified in the tlv must be reported in an error code
     *            tlv in the ACK returned. And no disallow request are performed for them.
     *  - INDEFINITE_BLOCK/TIMED_BLOCK : All STA connected to the AP specified in the tlv must be disconnected
     *                                   and then blacklisted
     */
    std::multimap<bool, sMacAddr> sta_connected = {};
    auto block = association_control_request_tlv->association_control();
    if (block == wfa_map::tlvClientAssociationControlRequest::UNBLOCK) {
        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_CLIENT_ALLOW_REQUEST>(cmdu_tx, mid);
        if (!request_out) {
            LOG(ERROR) << "Failed building ACTION_APMANAGER_CLIENT_ALLOW_REQUEST message!";
            return false;
        }
        if (!request_out->alloc_mac(association_control_request_tlv->sta_list_length())) {
            LOG(ERROR) << "alloc_mac failed";
            return false;
        }
        for (size_t sta_idx = 0; sta_idx < association_control_request_tlv->sta_list_length();
             sta_idx++) {
            auto sta_tuple = association_control_request_tlv->sta_list(sta_idx);
            if (!std::get<0>(sta_tuple)) {
                LOG(ERROR) << "Failed to get STA from tlvClientAssociationControlRequest";
            }
            auto &sta_mac = std::get<1>(request_out->mac(sta_idx));

            sta_mac = std::get<1>(sta_tuple);
        }
        request_out->bssid() = bssid;
    } else {
        for (size_t sta_idx = 0; sta_idx < association_control_request_tlv->sta_list_length();
             sta_idx++) {
            auto sta_tuple = association_control_request_tlv->sta_list(sta_idx);
            if (!std::get<0>(sta_tuple)) {
                LOG(ERROR) << "Failed to get STA from tlvClientAssociationControlRequest";
            }

            auto associated_sta = find_if(
                radio->associated_clients.begin(), radio->associated_clients.end(),
                [&](const std::pair<sMacAddr, AgentDB::sRadio::sClient> &sta) {
                    return ((sta.first == std::get<1>(sta_tuple)) && (sta.second.bssid == bssid));
                });
            sta_connected.insert(std::pair<bool, sMacAddr>(
                (associated_sta != radio->associated_clients.end()), std::get<1>(sta_tuple)));
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_CLIENT_DISALLOW_REQUEST>(cmdu_tx, mid);
        if (!request_out) {
            LOG(ERROR) << "Failed building ACTION_APMANAGER_CLIENT_DISALLOW_REQUEST message!";
            return false;
        }
        size_t disallow_sta_length = ((block == wfa_map::tlvClientAssociationControlRequest::BLOCK)
                                          ? sta_connected.count(false)
                                          : sta_connected.size());
        if (!request_out->alloc_sta(disallow_sta_length)) {
            LOG(ERROR) << "alloc_sta failed";
            return false;
        }
        size_t sta_idx = 0;
        for (auto &sta : sta_connected) {
            if ((block == wfa_map::tlvClientAssociationControlRequest::BLOCK) && sta.first) {
                continue;
            }
            auto &sta_info    = std::get<1>(request_out->sta(sta_idx++));
            sta_info.disassoc = sta.first;
            sta_info.mac      = sta.second;
        }
        request_out->bssid()               = bssid;
        request_out->association_control() = block;
        request_out->validity_period_sec() =
            (block != wfa_map::tlvClientAssociationControlRequest::INDEFINITE_BLOCK)
                ? association_control_request_tlv->validity_period_sec()
                : 0;
    }

    const auto &radio_manager = m_radio_managers[radio->front.iface_name];

    send_cmdu(radio_manager.ap_manager_fd, cmdu_tx);

    if (!cmdu_tx.create(mid, ieee1905_1::eMessageType::ACK_MESSAGE)) {
        LOG(ERROR) << "cmdu creation of type ACK_MESSAGE, has failed";
        return false;
    }

    if (block == wfa_map::tlvClientAssociationControlRequest::BLOCK) {
        for (const auto &sta : sta_connected) {
            if (sta.first) {
                auto error_code_tlv = cmdu_tx.addClass<wfa_map::tlvErrorCode>();
                if (!error_code_tlv) {
                    LOG(ERROR) << "addClass wfa_map::tlvErrorCode has failed";
                    continue;
                }

                error_code_tlv->reason_code() =
                    wfa_map::tlvErrorCode::STA_ASSOCIATED_WITH_A_BSS_OPERATED_BY_THE_AGENT;

                error_code_tlv->sta_mac() = sta.second;
            }
        }
    }

    LOG(DEBUG) << "sending ACK message back to controller with mid: " << std::hex << mid;
    return send_cmdu_to_controller(radio->front.iface_name, cmdu_tx);
}

bool slave_thread::handle_1905_higher_layer_data_message(int fd, ieee1905_1::CmduMessageRx &cmdu_rx)
{
    const auto mid = cmdu_rx.getMessageId();
    LOG(DEBUG) << "Received HIGHER_LAYER_DATA_MESSAGE , mid=" << std::hex << int(mid);

    auto tlvHigherLayerData = cmdu_rx.getClass<wfa_map::tlvHigherLayerData>();
    if (!tlvHigherLayerData) {
        LOG(ERROR) << "addClass wfa_map::tlvHigherLayerData failed";
        return false;
    }

    const auto protocol       = tlvHigherLayerData->protocol();
    const auto payload_length = tlvHigherLayerData->payload_length();
    LOG(DEBUG) << "Protocol: " << std::hex << int(protocol);
    LOG(DEBUG) << "Payload-Length: " << std::hex << int(payload_length);

    // Build ACK message CMDU
    auto cmdu_tx_header = cmdu_tx.create(mid, ieee1905_1::eMessageType::ACK_MESSAGE);
    if (!cmdu_tx_header) {
        LOG(ERROR) << "cmdu creation of type ACK_MESSAGE, has failed";
        return false;
    }
    LOG(DEBUG) << "Sending ACK message to the originator, mid=" << std::hex << mid;

    return send_cmdu_to_controller({}, cmdu_tx);
}

bool slave_thread::handle_ack_message(int fd, ieee1905_1::CmduMessageRx &cmdu_rx)
{
    // TODO - this is a stub handler for the purpose of controller certification testing,
    //       will be implemented later on agent certification
    const auto mid = cmdu_rx.getMessageId();
    LOG(DEBUG) << "Received ACK_MESSAGE, mid=" << std::dec << int(mid);
    return true;
}

bool slave_thread::handle_client_steering_request(ieee1905_1::CmduMessageRx &cmdu_rx)
{
    const auto mid = cmdu_rx.getMessageId();

    auto steering_request_tlv          = cmdu_rx.getClass<wfa_map::tlvSteeringRequest>();
    auto steering_request_tlv_profile2 = cmdu_rx.getClass<wfa_map::tlvProfile2SteeringRequest>();
    if (!steering_request_tlv && !steering_request_tlv_profile2) {
        LOG(ERROR) << "addClass wfa_map::tlvSteeringRequest failed";
        return false;
    }

    LOG(DEBUG) << "Received CLIENT_STEERING_REQUEST_MESSAGE , mid=" << std::hex << int(mid);

    auto request_mode = steering_request_tlv_profile2
                            ? steering_request_tlv_profile2->request_flags().request_mode
                            : steering_request_tlv->request_flags().request_mode;
    LOG(DEBUG) << "request_mode: " << std::hex << int(request_mode);

    if (request_mode ==
        wfa_map::tlvSteeringRequest::REQUEST_IS_A_STEERING_MANDATE_TO_TRIGGER_STEERING) {
        // TODO Handle 0 or more then 1 sta in list, currenlty cli steers only 1 client
        LOG(DEBUG) << "Request Mode bit is set - Steering Mandate";

        sMacAddr sta_mac = steering_request_tlv_profile2
                               ? std::get<1>(steering_request_tlv_profile2->sta_list(0))
                               : std::get<1>(steering_request_tlv->sta_list(0));

        sMacAddr source_bssid = steering_request_tlv_profile2
                                    ? steering_request_tlv_profile2->bssid()
                                    : steering_request_tlv->bssid();

        auto db    = AgentDB::get();
        auto radio = db->get_radio_by_mac(source_bssid, AgentDB::eMacType::BSSID);
        if (!radio) {
            LOG(ERROR) << "Radio with BSSID " << source_bssid
                       << " as requested on steering request, not found ";
            return false;
        }

        auto associated_sta = radio->associated_clients.find(sta_mac);
        if (associated_sta == radio->associated_clients.end()) {
            if (!cmdu_tx.create(mid, ieee1905_1::eMessageType::ACK_MESSAGE)) {
                LOG(ERROR) << "cmdu creation of type ACK_MESSAGE, has failed";
                return false;
            }
            auto error_code_tlv = cmdu_tx.addClass<wfa_map::tlvErrorCode>();
            if (!error_code_tlv) {
                LOG(ERROR) << "addClass wfa_map::tlvErrorCode has failed";
                return false;
            }
            error_code_tlv->reason_code() =
                wfa_map::tlvErrorCode::STA_NOT_ASSOCIATED_WITH_ANY_BSS_OPERATED_BY_THE_AGENT;
            error_code_tlv->sta_mac() = sta_mac;
            LOG(DEBUG) << "sending ACK message back to controller with mid: " << std::hex << mid;
            return send_cmdu_to_controller({}, cmdu_tx);
        }

        /* Skip BTM steering if:
         * 1. The STA is explicitly listed in the BTM steering disallowed set.
         * 2. The STA does not support 802.11v and the configuration disallows
         * sending BTM to non-11v STAs.
         */
        auto btm = db->steering_policy.btm_steering_disallowed.find(sta_mac);
        if (btm != db->steering_policy.btm_steering_disallowed.end() ||
            (!associated_sta->second.supports_11v && !db->device_conf.send_btm_to_non_11v_sta)) {
            if (!cmdu_tx.create(mid, ieee1905_1::eMessageType::ACK_MESSAGE)) {
                LOG(ERROR) << "cmdu creation of type ACK_MESSAGE, has failed";
                return false;
            }
            LOG(DEBUG) << "Sending ACK message back to controller with mid:" << std::hex << mid;
            if (!send_cmdu_to_controller({}, cmdu_tx)) {
                return false;
            }

            auto request_out = message_com::create_vs_message<
                beerocks_message::cACTION_APMANAGER_CLIENT_DISCONNECT_REQUEST>(cmdu_tx, mid);
            if (request_out == nullptr) {
                LOG(ERROR) << "Failed building ACTION_APMANAGER_CLIENT_DISCONNECT_REQUEST message!";
                return false;
            }

            auto it = std::find_if(radio->front.bssids.begin(), radio->front.bssids.end(),
                                   [&](const beerocks::AgentDB::sRadio::sFront::sBssid &bssid) {
                                       return bssid.mac == source_bssid;
                                   });

            int8_t index =
                (it != radio->front.bssids.end()) ? it - radio->front.bssids.begin() : -1;

            request_out->mac()    = sta_mac;
            request_out->vap_id() = index;
            request_out->type()   = beerocks_message::eDisconnect_Type_Deauth;
            request_out->reason() = wfa_map::tlvProfile2ReasonCode::INVALID_AUTHENTICATION;
            request_out->src()    = beerocks_message::eClient_Disconnect_Source_Ignore;

            if (!send_cmdu(m_radio_managers[radio->front.iface_name].ap_manager_fd, cmdu_tx)) {
                LOG(ERROR) << "Failed to send cmdu!";
                return false;
            }

            // STA is about to be kicked, remove it from db immediately. Otherwise, if a
            // client association control message arrives right after this message, the STA
            // still appears connected. This is a race condition situation.
            db->erase_client(sta_mac, source_bssid);
            return true;
        }

        auto request_out = message_com::create_vs_message<
            beerocks_message::cACTION_APMANAGER_CLIENT_BSS_STEER_REQUEST>(cmdu_tx, mid);
        if (!request_out) {
            LOG(ERROR) << "Failed building ACTION_APMANAGER_CLIENT_BSS_STEER_REQUEST message!";
            return false;
        }

        request_out->params().mac       = sta_mac;
        request_out->params().cur_bssid = source_bssid;

        if (steering_request_tlv_profile2) {
            auto bssid_list = steering_request_tlv_profile2->target_bssid_list(0);
            request_out->params().disassoc_timer_ms =
                steering_request_tlv_profile2->btm_disassociation_timer_ms();
            request_out->params().target.bssid = std::get<1>(bssid_list).target_bssid;
            request_out->params().target.operating_class =
                std::get<1>(bssid_list).target_bss_operating_class;
            request_out->params().target.channel =
                std::get<1>(bssid_list).target_bss_channel_number;
            request_out->params().disassoc_imminent =
                steering_request_tlv_profile2->request_flags().btm_disassociation_imminent_bit;
            request_out->params().abridged =
                steering_request_tlv_profile2->request_flags().btm_abridged_bit;
            request_out->params().target.reason = std::get<1>(bssid_list).target_bss_reason_code;
        } else {
            auto bssid_list = steering_request_tlv->target_bssid_list(0);
            request_out->params().disassoc_timer_ms =
                steering_request_tlv->btm_disassociation_timer_ms();
            request_out->params().target.bssid = std::get<1>(bssid_list).target_bssid;
            request_out->params().target.operating_class =
                std::get<1>(bssid_list).target_bss_operating_class;
            request_out->params().target.channel =
                std::get<1>(bssid_list).target_bss_channel_number;
            request_out->params().disassoc_imminent =
                steering_request_tlv->request_flags().btm_disassociation_imminent_bit;
            request_out->params().abridged = steering_request_tlv->request_flags().btm_abridged_bit;
            request_out->params().target.reason = -1; // Mark that reason is not added
        }

        send_cmdu(m_radio_managers[radio->front.iface_name].ap_manager_fd, cmdu_tx);
        return true;
    } else {

        // Handling of steering opportunity

        // NOTE: the implementation below does not actually take the steering
        // opportunity and tries to steer. Instead, it just reports ACK
        // and steering-completed.
        // Taking no action is a legitimate result of steering opportunity request,
        // and this is what is done here.
        // Later in time we may actually implement the opportunity to steer.

        LOG(DEBUG) << "Request Mode bit is not set - Steering Opportunity";

        auto cmdu_tx_header = cmdu_tx.create(mid, ieee1905_1::eMessageType::ACK_MESSAGE);

        if (!cmdu_tx_header) {
            LOG(ERROR) << "cmdu creation of type ACK_MESSAGE, has failed";
            return false;
        }

        LOG(DEBUG) << "sending ACK message back to controller with mid: " << std::hex << mid;
        send_cmdu_to_controller({}, cmdu_tx);

        // build and send steering completed message
        cmdu_tx_header = cmdu_tx.create(0, ieee1905_1::eMessageType::STEERING_COMPLETED_MESSAGE);

        if (!cmdu_tx_header) {
            LOG(ERROR) << "cmdu creation of type STEERING_COMPLETED_MESSAGE, has failed";
            return false;
        }
        LOG(DEBUG) << "sending STEERING_COMPLETED_MESSAGE back to controller";
        return send_cmdu_to_controller({}, cmdu_tx);
    }
}

bool slave_thread::handle_beacon_metrics_query(int fd, ieee1905_1::CmduMessageRx &cmdu_rx)
{
    auto mid = cmdu_rx.getMessageId();
    LOG(DEBUG) << "Received BEACON_METRICS_QUERY_MESSAGE, mid=" << std::hex << int(mid);

    // create vs message
    auto request_out =
        message_com::create_vs_message<beerocks_message::cACTION_MONITOR_CLIENT_BEACON_11K_REQUEST>(
            cmdu_tx, mid);
    if (request_out == nullptr) {
        LOG(ERROR) << "Failed building ACTION_MONITOR_CLIENT_BEACON_11K_REQUEST message!";
        return false;
    }

    if (!gate::load(request_out, cmdu_rx)) {
        LOG(ERROR) << "failed translating 1905 message to vs message";
        return false;
    }

    auto db    = AgentDB::get();
    auto radio = db->get_radio_by_mac(request_out->params().sta_mac, AgentDB::eMacType::CLIENT);
    if (!radio) {
        LOG(ERROR) << "Radio with connected sta_mac " << request_out->params().sta_mac
                   << " as requested on beacon metrics query, not found ";
        return false;
    }

    send_cmdu(m_radio_managers[radio->front.iface_name].monitor_fd, cmdu_tx);
    return true;
}

bool slave_thread::handle_unassoc_sta_link_metric_query(int fd, ieee1905_1::CmduMessageRx &cmdu_rx)
{
    auto db = AgentDB::get();
    for (auto radio : db->get_radios_list()) {
        if (!forward_cmdu_to_uds(m_radio_managers[radio->front.iface_name].ap_manager_fd,
                                 cmdu_rx)) {
            LOG(ERROR) << "Failed sending UNASSOCIATED_STA_LINK_METRICS_QUERY_MESSAGE message to "
                          "ap_manager_socket ";
        }
    }

    return true;
}

bool slave_thread::handle_ap_metrics_query(int fd, ieee1905_1::CmduMessageRx &cmdu_rx)
{
    // Extract the first bssid on the query to find out on which fronthaul the request has been
    // sent to. This code is temporary and eventually will be merged with the handler in the
    // LinkMetricsCollectionTask and move there. PPM-352.
    auto tlvApMetricQuery = cmdu_rx.getClass<wfa_map::tlvApMetricQuery>();

    // List of radio interface names to forward the message.
    std::unordered_set<std::string> radios_to_forward;
    for (auto i = 0; i < tlvApMetricQuery->bssid_list_length(); i++) {
        auto bssid_tuple = tlvApMetricQuery->bssid_list(0);
        if (!std::get<0>(bssid_tuple)) {
            LOG(ERROR) << "Failed to get bssid from tlvApMetricQuery";
        }
        // Check only the first bssid since link_metrics_collection_task is splitting the message
        // in a way that each of the splitted messages will have only BSSs of a single radio.
        auto &bssid = std::get<1>(tlvApMetricQuery->bssid_list(0));
        auto db     = AgentDB::get();
        auto radio  = db->get_radio_by_mac(bssid, AgentDB::eMacType::BSSID);
        if (!radio) {
            LOG(ERROR) << "Radio with BSSID " << bssid
                       << " as requested on ap metrics query, not found ";
            return false;
        }
        radios_to_forward.insert(radio->front.iface_name);
    }

    std::for_each(
        radios_to_forward.begin(), radios_to_forward.end(), [&](const std::string &radio_iface) {
            if (!forward_cmdu_to_uds(m_radio_managers[radio_iface].monitor_fd, cmdu_rx)) {
                LOG(ERROR) << "Failed sending AP_METRICS_QUERY_MESSAGE message to monitor_socket "
                           << radio_iface;
            }
        });

    return true;
}

bool slave_thread::handle_monitor_ap_metrics_response(const std::string &fronthaul_iface, int fd,
                                                      ieee1905_1::CmduMessageRx &cmdu_rx)
{
    LOG(DEBUG) << "Received AP_METRICS_QUERY_RESPONSE, mid=" << std::hex << cmdu_rx.getMessageId();

    if (!m_task_pool.handle_cmdu(cmdu_rx, 0, {}, {}, fd)) {
        LOG(ERROR) << "Failed handling AP_METRICS_RESPONSE_MESSAGE message";
        return false;
    }
    return true;
}

bool slave_thread::send_operating_channel_report(const std::string &fronthaul_iface)
{
    // build and send operating channel report message
    if (!cmdu_tx.create(0, ieee1905_1::eMessageType::OPERATING_CHANNEL_REPORT_MESSAGE)) {
        LOG(ERROR) << "cmdu creation of type OPERATING_CHANNEL_REPORT_MESSAGE, has failed";
        return false;
    }

    auto db    = AgentDB::get();
    auto radio = db->radio(fronthaul_iface);
    if (!radio) {
        LOG(DEBUG) << "Radio of interface " << fronthaul_iface << " does not exist on the db";
        return false;
    }

    if (!tlvf_utils::create_operating_channel_report(cmdu_tx, radio->front.iface_mac)) {
        LOG(ERROR) << "Failed adding Operating Channel Report TLV";
        return false;
    }
    return send_cmdu_to_controller(fronthaul_iface, cmdu_tx);
}

void slave_thread::fill_channel_list_to_agent_db(
    const std::string &fronthaul_iface,
    const std::shared_ptr<beerocks_message::cChannelList> &channel_list_class)
{
    if (!channel_list_class) {
        LOG(ERROR) << "Channel list is nullptr";
        return;
    }

    auto db    = AgentDB::get();
    auto radio = db->radio(fronthaul_iface);
    if (!radio) {
        return;
    }

    // Copy channels list to the AgentDB
    auto channels_list_length = channel_list_class->channels_list_length();
    for (uint8_t ch_idx = 0; ch_idx < channels_list_length; ch_idx++) {
        auto &channel_info = std::get<1>(channel_list_class->channels_list(ch_idx));
        auto channel       = channel_info.beacon_channel();

        radio->channels_list[channel].tx_power_dbm = channel_info.tx_power_dbm();
        radio->channels_list[channel].dfs_state    = channel_info.dfs_state();

        auto supported_bw_size = channel_info.supported_bandwidths_length();
        auto &bw_vec           = radio->channels_list[channel].supported_bw_list;
        bw_vec.resize(supported_bw_size);
        std::copy_n(&std::get<1>(channel_info.supported_bandwidths(0)), supported_bw_size,
                    bw_vec.begin());
    }

    // Summarize all channels in one concise DEBUG log
    {
        std::ostringstream oss;
        oss << "[";
        bool first_chan = true;
        for (const auto &entry : radio->channels_list) {
            int ch              = entry.first;
            const auto &bw_list = entry.second.supported_bw_list;
            if (bw_list.empty())
                continue;

            if (!first_chan)
                oss << ",";
            first_chan = false;

            oss << ch << "(";
            for (size_t i = 0; i < bw_list.size(); ++i) {
                if (i)
                    oss << ",";
                oss << beerocks::utils::convert_bandwidth_to_string(
                    beerocks::eWiFiBandwidth(bw_list[i].bandwidth));
            }
            oss << ")";
        }
        oss << "]";

        //[36(20MHz,40MHz,80MHz,160MHz),40(20MHz,40MHz,80MHz,160MHz),…]
        LOG(DEBUG) << "fronthaul_iface=" << fronthaul_iface << " channels_summary=" << oss.str();
    }
}

void slave_thread::save_channel_params_to_db(const std::string &fronthaul_iface,
                                             beerocks_message::sApChannelSwitch params)
{
    auto db    = AgentDB::get();
    auto radio = db->radio(fronthaul_iface);
    if (!radio) {
        LOG(DEBUG) << "Radio of interface " << fronthaul_iface << " does not exist on the db";
        return;
    }

    radio->tx_power_dB = params.tx_power;

    radio->wifi_channel =
        beerocks::WifiChannel(params.channel, params.vht_center_frequency,
                              static_cast<beerocks::eWiFiBandwidth>(params.bandwidth));

    if (params.channel_ext_above_primary != radio->wifi_channel.get_ext_above_primary()) {
        LOG(ERROR) << "the channel_ext_above_primary" << params.channel_ext_above_primary
                   << " does not the same as wifi channel's channel_ext_above_primary"
                   << radio->wifi_channel.get_ext_above_primary();
    }
}

void slave_thread::save_cac_capabilities_params_to_db(const std::string &fronthaul_iface)
{
    auto db    = AgentDB::get();
    auto radio = db->radio(fronthaul_iface);
    if (!radio) {
        LOG(DEBUG) << "Radio of interface " << fronthaul_iface << " does not exist on the db";
        return;
    }
    if (radio->wifi_channel.get_freq_type() == beerocks::FREQ_5G) {
        AgentDB::sRadio::sCacCapabilities::sCacMethodCapabilities cac_capabilities_local;

        // we'll update the value when we receive cac-started event.
        // there is no way to query the hardware until a CAC is
        // actually performed.
        // Until PPM-855 is solved we will set the value to 10 minutes as default.
        cac_capabilities_local.cac_duration_sec = 600;

        for (const auto &channel_info_element : radio->channels_list) {
            auto channel       = channel_info_element.first;
            auto &channel_info = channel_info_element.second;
            if (channel_info.dfs_state == beerocks_message::eDfsState::NOT_DFS) {
                continue;
            }
            for (auto &bw_info : channel_info.supported_bw_list) {
                auto wifi_channel =
                    beerocks::WifiChannel(channel, beerocks::FREQ_5G, bw_info.bandwidth);
                auto operating_class = wireless_utils::get_operating_class_by_channel(wifi_channel);
                if (operating_class == 0) {
                    continue;
                }
                cac_capabilities_local.operating_classes[operating_class].push_back(
                    wifi_channel.get_channel());
            }
        }

        cac_capabilities_local.cac_method = wfa_map::eCacMethod::CONTINUOUS_CAC;

        // insert "regular" 5g
        radio->cac_capabilities.cac_method_capabilities.insert(
            std::make_pair(cac_capabilities_local.cac_method, cac_capabilities_local));

        // insert zwdfs 5g
        if (radio->front.zwdfs) {
            cac_capabilities_local.cac_method = wfa_map::eCacMethod::MIMO_DIMENSION_REDUCED;
            radio->cac_capabilities.cac_method_capabilities.insert(
                std::make_pair(cac_capabilities_local.cac_method, cac_capabilities_local));
        }
    }
}

bool slave_thread::update_vaps_info(const std::string &iface,
                                    const beerocks_message::sVapInfo *vaps)
{
    auto db    = AgentDB::get();
    auto radio = db->radio(iface);
    if (!radio) {
        return false;
    }
    for (uint8_t vap_idx = 0; vap_idx < eBeeRocksIfaceIds::IFACE_TOTAL_VAPS; vap_idx++) {
        auto &bss = radio->front.bssids[vap_idx];

        const bool has_bssid  = (vaps[vap_idx].mac != network_utils::ZERO_MAC);
        const auto iface_name = std::string(vaps[vap_idx].iface_name);
        // Save the previous BSS role/operational state before overwriting this
        // DB entry. After the update we compare old vs new values to detect
        // real transitions (pure-FH enable/disable or backhaul policy change)
        // and reconcile exact FH/WDS TS entries only when the effective state changed.
        const bool was_enabled           = bss.enabled;
        const bool was_pure_fh_bss       = bss.fronthaul_bss && !bss.backhaul_bss;
        const bool was_backhaul_bss      = bss.backhaul_bss;
        const bool disallow_profile1_was = bss.backhaul_bss_disallow_profile1_agent_association;
        const bool disallow_profile2_was = bss.backhaul_bss_disallow_profile2_agent_association;
        const auto previous_bssid        = bss.mac;
        const std::string previous_iface_name = bss.iface_name;
        const bool is_enabled                 = has_bssid && !iface_name.empty() &&
                                network_utils::linux_iface_is_up_and_running(iface_name);

        const auto clear_previous_fh_iface = [&]() {
            if (!was_enabled || !was_pure_fh_bss || previous_iface_name.empty()) {
                return;
            }

            LOG(DEBUG) << "Trigger traffic separation on VAPS_LIST_UPDATE "
                          "disable for pure FH iface="
                       << previous_iface_name;
            task_pool_try_send_event(eTaskType::TRAFFIC_SEPARATION,
                                     TrafficSeparationTask::eEvent::TS_CLEAR_FH_IFACE,
                                     previous_iface_name.c_str());
        };

        const auto clear_previous_wds_ts = [&]() {
            if (!was_backhaul_bss || previous_bssid == network_utils::ZERO_MAC) {
                return;
            }

            for (const auto &client_kv : radio->associated_clients) {
                const auto &client = client_kv.second;
                if (client.bssid != previous_bssid || client.wds_iface_name.empty()) {
                    continue;
                }

                LOG(DEBUG) << "Trigger traffic separation on VAPS_LIST_UPDATE for WDS iface="
                           << client.wds_iface_name << ", bssid=" << previous_bssid;
                task_pool_try_send_event(eTaskType::TRAFFIC_SEPARATION,
                                         TrafficSeparationTask::eEvent::TS_CLEAR_WDS_IFACE,
                                         client.wds_iface_name.c_str());
                task_pool_try_send_event(eTaskType::SERVICE_PRIORITIZATION,
                                         ServicePrioritizationTask::eEvent::QOS_CLEAR_WDS_IFACE,
                                         client.wds_iface_name.c_str());
            }
        };

        const auto retrigger_wds_ts = [&](const char *source) {
            for (const auto &client_kv : radio->associated_clients) {
                const auto &client = client_kv.second;
                if (client.bssid != bss.mac || client.wds_iface_name.empty()) {
                    continue;
                }

                LOG(DEBUG) << "Trigger traffic separation on " << source
                           << " disallow change for WDS iface=" << client.wds_iface_name
                           << ", bss=" << bss.iface_name;
                task_pool_try_send_event(eTaskType::TRAFFIC_SEPARATION,
                                         TrafficSeparationTask::eEvent::TS_CLEAR_WDS_IFACE,
                                         client.wds_iface_name.c_str());
                task_pool_try_send_event(eTaskType::SERVICE_PRIORITIZATION,
                                         ServicePrioritizationTask::eEvent::QOS_CLEAR_WDS_IFACE,
                                         client.wds_iface_name.c_str());
                task_pool_try_send_event(eTaskType::TRAFFIC_SEPARATION,
                                         TrafficSeparationTask::eEvent::TS_NEW_WDS_IFACE,
                                         client.wds_iface_name.c_str());
                task_pool_try_send_event(eTaskType::SERVICE_PRIORITIZATION,
                                         ServicePrioritizationTask::eEvent::QOS_NEW_WDS_IFACE,
                                         client.wds_iface_name.c_str());
            }
        };

        // Keep BSS identity as soon as a MAC is reported. Some startup VAP
        // snapshots reach us before SSID is populated, and AP_ENABLED later
        // matches the BSS by MAC only.
        bss.active  = has_bssid;
        bss.enabled = is_enabled;
        if (!bss.active) {
            clear_previous_fh_iface();
            clear_previous_wds_ts();

            // Set all values to their default state
            bss.iface_name                                       = "";
            bss.mac                                              = network_utils::ZERO_MAC;
            bss.ssid                                             = "";
            bss.fronthaul_bss                                    = false;
            bss.backhaul_bss                                     = false;
            bss.backhaul_bss_disallow_profile1_agent_association = false;
            bss.backhaul_bss_disallow_profile2_agent_association = false;
            bss.enabled                                          = false;
            bss.link_id                                          = DISABLED_MLDUNIT;
            bss.apmld_mac                                        = network_utils::ZERO_MAC;
            continue;
        }
        bss.iface_name    = iface_name;
        bss.mac           = vaps[vap_idx].mac;
        bss.ssid          = vaps[vap_idx].ssid;
        bss.fronthaul_bss = vaps[vap_idx].fronthaul_vap;
        bss.backhaul_bss  = vaps[vap_idx].backhaul_vap;
        bss.backhaul_bss_disallow_profile1_agent_association =
            vaps[vap_idx].profile1_backhaul_sta_association_disallowed;
        bss.backhaul_bss_disallow_profile2_agent_association =
            vaps[vap_idx].profile2_backhaul_sta_association_disallowed;

        bss.link_id   = vaps[vap_idx].link_id;
        bss.apmld_mac = vaps[vap_idx].ap_mld_mac;

        LOG(DEBUG) << "BSS " << bss.iface_name << ", bssid: " << bss.mac << ", ssid:" << bss.ssid
                   << ", enabled: " << bss.enabled << ", fBSS: " << bss.fronthaul_bss
                   << ", bBSS: " << bss.backhaul_bss
                   << ", p1_dis: " << bss.backhaul_bss_disallow_profile1_agent_association
                   << ", p2_dis: " << bss.backhaul_bss_disallow_profile2_agent_association
                   << ", mld_id: " << bss.mld_id << ", link_id: " << bss.link_id
                   << ", apmld_mac: " << bss.apmld_mac;

        const bool is_pure_fh_bss =
            bss.enabled && bss.fronthaul_bss && !bss.backhaul_bss && !bss.iface_name.empty();

        if (was_enabled && was_pure_fh_bss &&
            (!is_pure_fh_bss || previous_iface_name != bss.iface_name)) {
            // Some local DM disable/retype flows only surface in the next VAP
            // snapshot. Clear the previously managed pure-FH iface even when
            // the new snapshot already removed or changed that BSS entry.
            clear_previous_fh_iface();
        }

        if (was_backhaul_bss && (!bss.backhaul_bss || previous_bssid != bss.mac)) {
            clear_previous_wds_ts();
        }

        if (is_pure_fh_bss &&
            (!was_enabled || !was_pure_fh_bss || previous_iface_name != bss.iface_name)) {
            LOG(DEBUG) << "Trigger traffic separation on VAPS_LIST_UPDATE "
                          "enable for pure FH iface="
                       << bss.iface_name;
            task_pool_try_send_event(eTaskType::TRAFFIC_SEPARATION,
                                     TrafficSeparationTask::eEvent::TS_NEW_FH_IFACE,
                                     bss.iface_name.c_str());
        }

        const bool disallow_changed =
            was_backhaul_bss && bss.backhaul_bss && previous_bssid == bss.mac &&
            (disallow_profile1_was != bss.backhaul_bss_disallow_profile1_agent_association ||
             disallow_profile2_was != bss.backhaul_bss_disallow_profile2_agent_association);
        if (disallow_changed) {
            retrigger_wds_ts("VAPS_LIST_UPDATE");
        }

        for (auto &ap_mld_conf : db->ap_mld_configurations) {
            if (ap_mld_conf.mld_config.mld_ssid == bss.ssid) {
                ap_mld_conf.mld_config.mld_mac = vaps[vap_idx].ap_mld_mac;
                LOG(DEBUG) << "AP MLD MAC for SSID: " << bss.ssid << ", BSSID: " << bss.mac
                           << ", AP MLD MAC: " << ap_mld_conf.mld_config.mld_mac;
                for (auto &affiliated_ap : ap_mld_conf.affiliated_aps) {
                    if (affiliated_ap.ruid == radio->front.iface_mac) {
                        LOG(DEBUG) << "Affiliated AP found ruid: " << affiliated_ap.ruid
                                   << ", ap bssid: " << bss.mac << ", link_id: " << bss.link_id;
                        affiliated_ap.bssid   = bss.mac;
                        affiliated_ap.link_id = bss.link_id;
                        break;
                    }
                }
                break;
            }
        }
    }
    return true;
}

bool slave_thread::update_vaps_type(const std::string &iface,
                                    const beerocks_message::sVapType vap_types[])
{
    auto db    = AgentDB::get();
    auto radio = db->radio(iface);
    if (!radio) {
        return false;
    }

    for (uint8_t vap_idx = 0; vap_idx < eBeeRocksIfaceIds::IFACE_TOTAL_VAPS; vap_idx++) {
        auto &bss = radio->front.bssids[vap_idx];

        if (!bss.active) {
            bss.vap_type = eVapType::OTHER;
            bss.vap_label.clear();
            continue;
        }

        // Optional safety: validate sender kept the same mapping
        const int expected_vap_id = int(beerocks::IFACE_VAP_ID_MIN) + int(vap_idx);
        if (vap_types[vap_idx].vap_id != expected_vap_id) {
            LOG(WARNING) << "vap_types mapping mismatch: idx=" << int(vap_idx)
                         << " expected_vap_id=" << expected_vap_id
                         << " got=" << int(vap_types[vap_idx].vap_id) << " (keeping OTHER)";
            bss.vap_type = eVapType::OTHER;
            bss.vap_label.clear();
            continue;
        }

        const auto raw = static_cast<uint8_t>(vap_types[vap_idx].vap_type);
        bss.vap_type = eVapTypeValidate::check(raw) ? vap_types[vap_idx].vap_type : eVapType::OTHER;
        bss.vap_label = std::string(vap_types[vap_idx].vap_label);

        LOG(DEBUG) << "Updated vap_type: iface=" << bss.iface_name << " idx=" << int(vap_idx)
                   << " vap_id=" << int(vap_types[vap_idx].vap_id)
                   << " vap_type=" << eVapType_str(bss.vap_type) << " vap_label=" << bss.vap_label;
    }

    return true;
}

bool slave_thread::add_agent_ap_mld_configuration_tlv(ieee1905_1::CmduMessageTx &cmdu_tx)
{
    auto db(AgentDB::get());

    if (!db->ap_mld_configurations.empty()) {
        auto tlvAgentApMldConfiguration = cmdu_tx.addClass<wfa_map::tlvAgentApMldConfiguration>();
        if (!tlvAgentApMldConfiguration) {
            LOG(ERROR) << "addClass wfa_map::tlvAgentAPMLDConfiguration failed";
            return false;
        }

        for (const auto &ap_mld_conf : db->ap_mld_configurations) {

            auto ap_mld(tlvAgentApMldConfiguration->create_ap_mld());
            ap_mld->ap_mld_mac_addr_valid().is_valid =
                (ap_mld_conf.mld_config.mld_mac != net::network_utils::ZERO_MAC);
            ap_mld->set_ssid(ap_mld_conf.mld_config.mld_ssid);
            ap_mld->ap_mld_mac_addr() = ap_mld_conf.mld_config.mld_mac;
            if (ap_mld_conf.mld_config.mld_mode & beerocks::MLO_MODE_STR) {
                ap_mld->modes().str = 1;
            }
            if (ap_mld_conf.mld_config.mld_mode & beerocks::MLO_MODE_NSTR) {
                ap_mld->modes().nstr = 1;
            }
            if (ap_mld_conf.mld_config.mld_mode & beerocks::MLO_MODE_EMLSR) {
                ap_mld->modes().emlsr = 1;
            }
            if (ap_mld_conf.mld_config.mld_mode & beerocks::MLO_MODE_EMLMR) {
                ap_mld->modes().emlmr = 1;
            }

            LOG(DEBUG) << "Sending AP MLD configuration for " << ap_mld_conf.mld_config.mld_ssid
                       << " [mac=" << ap_mld_conf.mld_config.mld_mac << ", mode=" << std::hex
                       << ap_mld_conf.mld_config.mld_mode << "]";

            for (const auto &affiliated_ap_conf : ap_mld_conf.affiliated_aps) {

                auto affiliated_ap(ap_mld->create_affiliated_ap());
                affiliated_ap->affiliated_ap_fields_valid().affiliated_ap_mac_addr_valid =
                    (affiliated_ap_conf.bssid != net::network_utils::ZERO_MAC);
                affiliated_ap->affiliated_ap_fields_valid().linkid_valid =
                    (affiliated_ap_conf.bssid != net::network_utils::ZERO_MAC);
                affiliated_ap->ruid()                   = affiliated_ap_conf.ruid;
                affiliated_ap->affiliated_ap_mac_addr() = affiliated_ap_conf.bssid;
                affiliated_ap->linkid()                 = affiliated_ap_conf.link_id;

                if (!ap_mld->add_affiliated_ap(std::move(affiliated_ap))) {
                    LOG(ERROR)
                        << "add_affiliated_ap() failed in tlvAgentApMldConfiguration.affiliated_ap";
                    return false;
                }
            }

            if (!tlvAgentApMldConfiguration->add_ap_mld(std::move(ap_mld))) {
                LOG(ERROR) << "add_ap_mld() failed in tlvAgentApMldConfiguration";
                return false;
            }
        }
    }

    return true;
}

bool slave_thread::add_backhaul_sta_mld_configuration_tlv(ieee1905_1::CmduMessageTx &cmdu_tx)
{
    auto db(AgentDB::get());

    if (!(db->bsta_mld_configuration)) {
        LOG(DEBUG) << "No bsta_mld_configuration in agent database";
        return true;
    }
    auto tlvBackhaulStaMldConfiguration =
        cmdu_tx.addClass<wfa_map::tlvBackhaulStaMldConfiguration>();
    if (!tlvBackhaulStaMldConfiguration) {
        LOG(ERROR) << "addClass wfa_map::tlvBackhaulStaMldConfiguration failed";
        return false;
    }

    tlvBackhaulStaMldConfiguration->addr_valid().bsta_mld_mac_addr_valid =
        (db->bsta_mld_configuration->mld_config.mld_mac != net::network_utils::ZERO_MAC);
    tlvBackhaulStaMldConfiguration->addr_valid().ap_mld_mac_addr_valid =
        (db->bsta_mld_configuration->ap_mld_mac != net::network_utils::ZERO_MAC);
    tlvBackhaulStaMldConfiguration->bsta_mld_mac_addr() =
        db->bsta_mld_configuration->mld_config.mld_mac;

    // mac to which bh is connected
    tlvBackhaulStaMldConfiguration->ap_mld_mac_addr() = db->bsta_mld_configuration->ap_mld_mac;

    if (db->bsta_mld_configuration->mld_config.mld_mode & beerocks::MLO_MODE_STR) {
        tlvBackhaulStaMldConfiguration->modes().str = 1;
    }
    if (db->bsta_mld_configuration->mld_config.mld_mode & beerocks::MLO_MODE_NSTR) {
        tlvBackhaulStaMldConfiguration->modes().nstr = 1;
    }
    if (db->bsta_mld_configuration->mld_config.mld_mode & beerocks::MLO_MODE_EMLSR) {
        tlvBackhaulStaMldConfiguration->modes().emlsr = 1;
    }
    if (db->bsta_mld_configuration->mld_config.mld_mode & beerocks::MLO_MODE_EMLMR) {
        tlvBackhaulStaMldConfiguration->modes().emlmr = 1;
    }

    LOG(DEBUG) << "Sending BH Sta MLD configuration for "
               << db->bsta_mld_configuration->mld_config.mld_ssid
               << " [bsta_mld_mac=" << db->bsta_mld_configuration->mld_config.mld_mac
               << " ap_mld_mac=" << db->bsta_mld_configuration->ap_mld_mac << ", mode=" << std::hex
               << db->bsta_mld_configuration->mld_config.mld_mode << "]";

    for (const auto &affiliated_bsta_kv : db->bsta_mld_configuration->affiliated_bstas) {

        const sMacAddr &affiliated_ruid = affiliated_bsta_kv.first;
        const AgentDB::sBStaMLDConfiguration::sAffiliatedBSta &affiliated_bsta_conf =
            affiliated_bsta_kv.second;
        auto affiliated_bsta(tlvBackhaulStaMldConfiguration->create_affiliated_bsta());
        affiliated_bsta->affiliated_bsta_mac_addr_valid().is_valid =
            (affiliated_bsta_conf.mac_addr != net::network_utils::ZERO_MAC);
        affiliated_bsta->ruid()                     = affiliated_ruid;
        affiliated_bsta->affiliated_bsta_mac_addr() = affiliated_bsta_conf.mac_addr;

        LOG(INFO) << "Added affiliated_bsta:"
                  << " RUID = " << affiliated_bsta->ruid()
                  << ", Affiliated MAC = " << affiliated_bsta->affiliated_bsta_mac_addr();

        if (!tlvBackhaulStaMldConfiguration->add_affiliated_bsta(std::move(affiliated_bsta))) {
            LOG(ERROR) << "add_affiliated_bsta() failed in tlvBackhaulStaMldConfiguration";
            return false;
        }
    }

    return true;
}

bool slave_thread::add_eht_operations_tlv(ieee1905_1::CmduMessageTx &cmdu_tx)
{
    LOG(DEBUG) << "adding tlvEHTOperations";
    auto db = AgentDB::get();

    bool any_eht_radio = false;
    for (const auto radio : db->get_radios_list()) {
        if (radio && radio->eht_supported) {
            any_eht_radio = true;
            break;
        }
    }
    if (!any_eht_radio) {
        LOG(INFO) << "no radio with EHT support";
        return true;
    }

    auto tlv = cmdu_tx.addClass<wfa_map::tlvEHTOperations>();

    if (!tlv) {
        LOG(ERROR) << "Error creating TLV_EHT_OPERATIONS";
        return false;
    }

    for (const auto radio : db->get_radios_list()) {
        if (!radio) {
            continue;
        }

        if (!radio->eht_supported) {
            continue;
        }

        // eht operations tlv radio
        auto eht_operations_radio = tlv->create_radio_entries();
        if (!eht_operations_radio) {
            LOG(ERROR) << "Failed creating eht_operations_radio";
            return false;
        }

        // only front provided for now
        eht_operations_radio->ruid() = radio->front.iface_mac;
        for (const auto &bss : radio->front.bssids) {
            if (bss.mac == beerocks::net::network_utils::ZERO_MAC) {
                continue;
            }

            // eht operations tlv bss
            auto eht_operations_bss = eht_operations_radio->create_bss_entries();
            if (!eht_operations_bss) {
                LOG(ERROR) << "Failed creating eht_operations_bss";
                return false;
            }

            eht_operations_bss->bssid() = bss.mac;

            const auto eht_ops =
                reinterpret_cast<const beerocks::net::sEHTOperations *>(&bss.eht_operations);

            // operation parameters
            eht_operations_bss->flags().eht_operation_information_valid =
                eht_ops->operation_parameters.eht_operation_information_valid;
            eht_operations_bss->flags().disabled_subchannel_valid =
                eht_ops->operation_parameters.disabled_subchannel_valid;
            eht_operations_bss->flags().group_addressed_bu_indication_limit =
                eht_ops->operation_parameters.group_addressed_bu_indication_limit;
            eht_operations_bss->flags().group_addressed_bu_indication_exponent =
                eht_ops->operation_parameters.group_addressed_bu_indication_exponent;

            // basic eht-mcs and nss set
            eht_operations_bss->basic_eht_mcs_and_nss_set() = eht_ops->basic_eht_mcs_and_nss_set;

            // operation informations
            eht_operations_bss->control() = eht_ops->operation_informations.control;
            eht_operations_bss->ccfs0()   = eht_ops->operation_informations.ccfs0;
            eht_operations_bss->ccfs1()   = eht_ops->operation_informations.ccfs1;
            eht_operations_bss->disabled_subchannel_bitmap() =
                eht_ops->operation_informations.disabled_subchannel_bitmap;

            if (!eht_operations_radio->add_bss_entries(std::move(eht_operations_bss))) {
                LOG(ERROR) << "Failed adding BSS entry in eht operation TLV for ssid " << bss.ssid;
                return false;
            }
        }

        if (!tlv->add_radio_entries(std::move(eht_operations_radio))) {
            LOG(ERROR) << "Failed adding Radio entry in eht operation TLV for mac "
                       << radio->front.iface_mac;
            return false;
        }
    }

    return true;
}

bool slave_thread::send_event(eEvent event, uint32_t iface_index)
{
    switch (event) {
    case CONTROLLER_DISCOVERED:
        m_task_pool.send_event(eTaskType::CONTROLLER_CONNECTIVITY,
                               ControllerConnectivityTask::eEvent::CONTROLLER_DISCOVERED);
        return true;
    case CONTROLLER_EARLY_AP_CAPABILITY:
        m_task_pool.send_event(eTaskType::CAPABILITY_REPORTING,
                               CapabilityReportingTask::eEvent::EARLY_AP_CAPABILITY);
        return true;
    case WIRED_ONBOARDING_FAILED: {
        // Wired controller discovery timed out (30 seconds).
        auto request = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_WIRED_ONBOARDING_FAILED>(cmdu_tx);

        if (!request) {
            LOG(ERROR) << "Failed building ACTION_BACKHAUL_WIRED_ONBOARDING_FAILED";
            return false;
        }
        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        return true;
    }
    case WIRED_CONTROLLER_DETECTED: {
        // AP-Autoconfiguration response arrived on a network interface while the
        // BackhaulManager is in wireless fallback. Forward the ingress interface so
        // BackhaulManager can decide whether it is one of the wired candidates.
        auto request = message_com::create_vs_message<
            beerocks_message::cACTION_BACKHAUL_WIRED_CONTROLLER_DETECTED>(cmdu_tx);

        if (!request) {
            LOG(ERROR) << "Failed building ACTION_BACKHAUL_WIRED_CONTROLLER_DETECTED";
            return false;
        }

        request->iface_index() = iface_index;
        m_backhaul_manager_client->send_cmdu(cmdu_tx);
        return true;
    }
    default:
        LOG(DEBUG) << "No known target for event " << event;
        return false;
    }
}
