/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2021 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _AGENT_MONITORING_TASK_H_
#define _AGENT_MONITORING_TASK_H_

#include "../db/db.h"
#include "../roaming_policy.h"
#include "task.h"
#include "task_pool.h"

#include <tlvf/WSC/m1.h>
#include <tlvf/wfa_map/tlvApOperationalBSS.h>
#include <tlvf/wfa_map/tlvAssociatedClients.h>

#include <string>
#include <unordered_map>

namespace son {
class agent_monitoring_task : public task {

public:
    agent_monitoring_task(db &database_, ieee1905_1::CmduMessageTx &cmdu_tx_, task_pool &tasks_,
                          const std::string &task_name_ = std::string("agent_monitoring"));
    bool handle_ieee1905_1_msg(const sMacAddr &src_mac,
                               ieee1905_1::CmduMessageRx &cmdu_rx) override;

    /**
     * @brief Replace an Agent's policy with the controller Traffic Separation override.
     *
     * The generated mapping is stored in the controller database and DataElements DM.
     */
    static bool apply_traffic_separation_override(db &database, const sMacAddr &al_mac);

    /**
     * @brief Add the Traffic Separation Policy TLV.
     *
     * An empty SSID-to-VID mapping intentionally creates an empty Traffic
     * Separation Policy TLV, which disables Traffic Separation on the Agent.
     */
    static bool add_traffic_separation_policy_tlv(
        ieee1905_1::CmduMessageTx &cmdu_tx,
        const std::list<wireless_utils::sTrafficSeparationSsid> &traffic_separation_configs);

    /** @brief Add the Default 802.1Q Settings TLV and update the DataElements DM. */
    static bool
    add_default_8021q_settings_tlv(db &database, ieee1905_1::CmduMessageTx &cmdu_tx,
                                   const sMacAddr &al_mac,
                                   const wireless_utils::s8021QSettings &default_8021q_config);

    /** @brief Add the Default 802.1Q Settings TLV to a BSS Configuration Response. */
    static bool add_profile_2default_802q_settings_tlv(db &database,
                                                       ieee1905_1::CmduMessageTx &cmdu_tx,
                                                       const sMacAddr &al_mac);

    enum Event : uint8_t {
        DISCONNECTED,
        CONFIGURE_QOS,
        /** Apply a changed controller Traffic Separation override to Agents. */
        CONFIGURE_TRAFFIC_SEPARATION_OVERRIDE,
    };

protected:
    void work() override;
    virtual void handle_event(int event_type, void *obj) override;

private:
    db &database;
    ieee1905_1::CmduMessageTx &cmdu_tx;
    task_pool &tasks;

    /** @brief Resend the Metric Reporting Policy where the roaming threshold derived from the mesh links changed. */
    void update_mesh_rcpi_thresholds();
    /** Roaming threshold of a radio (RCPI), 0 if unknown. */
    uint8_t mesh_rcpi_threshold(const Agent &agent, const Agent::sRadio &radio);
    /** Same for a band of the agent; with_manual false gives the automatic one. */
    uint8_t mesh_rcpi_threshold(const Agent &agent, bool radio_is_24g, bool with_manual);
    /** Write the thresholds in use to MESH_THRESHOLDS_FILE (JSON by AL MAC). */
    void publish_mesh_thresholds();
    static constexpr const char *MESH_THRESHOLDS_FILE = "/tmp/prplmesh_roaming_thresholds.json";
    std::string m_published_thresholds;
    /** Write what each agent was seen doing to AGENT_FEATURES_FILE (JSON by AL MAC). */
    void publish_agent_features();
    static constexpr const char *AGENT_FEATURES_FILE = "/tmp/prplmesh_agent_features.json";
    std::string m_published_features;
    /** Smoothed RSSI of the strongest mesh link of each agent. */
    struct sMeshLinkAverage {
        son::roaming::cSmoothedRssi rssi;
        beerocks::eFreqType band = beerocks::FREQ_5G;
    };
    std::unordered_map<sMacAddr, sMeshLinkAverage> m_mesh_link_rssi;
    /** Roaming thresholds set by hand (dBm for 5/6 GHz and 2.4 GHz, 0 = automatic). */
    std::unordered_map<sMacAddr, std::pair<int, int>> m_manual_thresholds;
    std::chrono::steady_clock::time_point m_next_rcpi_threshold_update{};

    /** @brief Give the BSSes of prplMesh agents the other agents' BSSes with the same SSID as 802.11k neighbors. */
    void update_neighbor_reports();
    std::chrono::steady_clock::time_point m_next_neighbor_report_update{};
    /** Neighbor entries already sent ("<local bssid> <neighbor bssid>") and their channel. */
    std::unordered_map<std::string, uint8_t> m_neighbor_reports_sent;
    unsigned m_neighbor_report_rounds = 0;

    struct sBssStats {
        uint32_t unicast_bytes_sent;
        uint32_t unicast_bytes_received;
        uint32_t multicast_bytes_sent;
        uint32_t multicast_bytes_received;
        uint32_t broadcast_bytes_sent;
        uint32_t broadcast_bytes_received;
    };

    struct sRadioStats {
        uint8_t utilization;
        uint8_t transmit;
        uint8_t receive_self;
        uint8_t receive_other;
        uint8_t noise;
    };

    /**
    * key = BSSID, value = latest BSS statistics
    */
    beerocks::mac_map<sBssStats> m_bss_stats;

    /**
    * key = RUID, value = latest Radio statistics
    */
    beerocks::mac_map<sRadioStats> m_radio_stats;

    bool m_ap_autoconfig_renew_sent = false;

    /**
     * Flag indicating whether M1-triggered agent requests and queries are currently deferred.
     */
    bool m_m1_task_defer_armed = false;

    /**
     * Time point representing the earliest moment at which deferred
     * M1-triggered agent requests and queries may begin to be launched.
     */
    std::chrono::steady_clock::time_point m_m1_task_not_before{};

    /**
     * @brief Key = Agents mac, value = list with paths to AgentConnectedEvent
     * NBAPI object.
     */
    std::unordered_map<sMacAddr, std::queue<std::string>> m_agents;

    /**
     * @brief Queue with paths to NBAPI AgentConnectedEvent objects.
     */
    std::queue<std::string> m_disconnected;

    /**
     * @brief Map with key=ruid and value BSSes that were configured
     * for radio with ruid (key) in M2.
     */
    std::unordered_map<sMacAddr, std::list<wireless_utils::sBssInfoConf>> m_bss_configured;

    /*
    * The maximum amount of NBAPI AgentConnected (Disconnected) events per one Agent.
    */
    const uint8_t MAX_EVENT_HISTORY_SIZE = 7;

    /**
     * @brief Recive Topology Response message, checks that Agent configured BSSes
     * reported in M2 message. If it's so agent monitoring should start.
     * @param src_mac MAC address of agent.
     * @param cmdu_rx is a Topology Response message.
     */
    bool start_agent_monitoring(const sMacAddr &src_mac, ieee1905_1::CmduMessageRx &cmdu_rx);

    /**
     * @brief Schedules the agent requests and queries triggered by the reception of an M1 message.
     *
     * @param m1 M1 message.
     * @param cmdu_rx AP Autoconfiguration WSC message.
     * @return true on success, false otherwise.
     */
    bool schedule_task(std::shared_ptr<WSC::m1> m1, ieee1905_1::CmduMessageRx &cmdu_rx);

    /**
     * @brief Launches the deferred requests and queries triggered by M1 for the specified agent.
     *
     * @param agent Target agent to which the requests and queries are sent.
     * @return true on success, false otherwise.
     */
    bool execute_deferred_task(const Agent &agent);

    /**
     * @brief Sends 'CHANNEL_SELECTION_REQUEST_MESSAGE' without any TLVs included,
     * to get Operating Channel Report back from agents.
     *
     * If a Channel Selection Request message contains zero Channel Preference TLVs,
     * it is indicating the highest preference for all channels and operating classes supported
     * by all of the Multi-AP Agent’s radios.
     *
     * Operating Channel Report should be sent back from the Agent after this empty message.
     * That way operating classes are registered to data model.
     *
     * @param dst_mac Destination MAC address.
     * @param cmdu_tx CMDU to be transmitted.
     * @return True on success, false otherwise.
    */
    bool send_tlv_empty_channel_selection_request(const sMacAddr &dst_mac,
                                                  ieee1905_1::CmduMessageTx &cmdu_tx);

    /**
     * @brief Sends Multi-AP Policy Config Request message.
     *
     * @param dst_mac Destination MAC address.
     * @param cmdu_tx CMDU to be transmitted.
     * @return True on success, false otherwise.
    */
    bool send_multi_ap_policy_config_request(const sMacAddr &dst_mac,
                                             ieee1905_1::CmduMessageTx &cmdu_tx);

    /**
     * @brief Sends Backhaul STA Capability Query Message to Agent.
     * 
     * Backhaul STA Capability Query/Response is only supported by Profile2 or higher profile agents
     *
     * @param dst_mac Destination MAC address.
     * @param cmdu_tx CMDU to be transmitted.
     * @return True on success, false otherwise.
    */
    bool send_backhaul_sta_capability_query(const sMacAddr &dst_mac,
                                            ieee1905_1::CmduMessageTx &cmdu_tx);

    /**
     * @brief Send Service Prioritization Request message to an Agent.
     *
     * Initiates Agent configuration for service prioritization and QoS management descriptors.
     *
     * @param agent Target Agent where configuration must be sent
     * @return True on success, false otherwise.
    */
    bool send_prioritization(const Agent &agent);

    /**
     * @brief Send QoS management enablement settings to an Agent.
     *
     * @param agent Target Agent where configuration must be sent.
     * @return True on success, false otherwise.
     */
    bool send_qos_management_settings(const Agent &agent);

    /**
     * @brief Add NBAPI AgentConnected event and its sub-objects: Radios, BSSes, STAs to data model.
     *
     * @param device_mac Mac address of Agent for which AgentConnected event will be created.
     * @param ap_op_bss_tlv AP Operational BSS TLV.
     ​* @return Path to NBAPI AgentConnected object, empty string otherwise.
    ​ */
    std::string
    dm_add_agent_connected_event(const sMacAddr &device_mac,
                                 std::shared_ptr<wfa_map::tlvApOperationalBSS> &ap_op_bss_tlv,
                                 ieee1905_1::CmduMessageRx &cmdu_rx);

    /**
     * @brief Store in 'bss_stats' last received BSS statistics.
     * @param cmdu_rx The AP Metrics Response message.
     */
    void save_bss_statistics(ieee1905_1::CmduMessageRx &cmdu_rx);

    /**
     * @brief Store in 'radio_stats' last received radio statistics.
     * @param src_mac Source mac.
     * @param cmdu_rx The AP Metrics Response message.
     */
    void save_radio_statistics(const sMacAddr &src_mac, ieee1905_1::CmduMessageRx &cmdu_rx);

    /**
     * @brief Search for appropriate BSS from bss list of tlvAssociatedClients,
     * for each STA from its list of clients create NBAPI
     * STA object and attach this object to AgentConnected.
     *
     * @param obj_path Path to object to which STA will be attached.
     * @param bssid ​BSSID to search in the list.
     * @param assoc_client_tlv tlvAssociatedClients.
    ​ */
    void dm_add_sta_to_agent_connected_event(
        const std::string &obj_path, const sMacAddr &bssid,
        std::shared_ptr<wfa_map::tlvAssociatedClients> &assoc_client_tlv);

    /**
     * @brief Add Neighbor of AgentConnected event to NBAPI data model.
     * Ex. Device.WiFi.DataElements.AgentConnectedEvent.AgentConnected.1.Neighbor.3
     *
     * @param event_path Path to AgentConnected event to which neighbor will be added.
     * @param cmdu_rx Topology Response message.
     * @return True on success, false otherwise.
     */
    bool dm_add_neighbor_to_agent_connected_event(const std::string &event_path,
                                                  ieee1905_1::CmduMessageRx &cmdu_rx);

    /**
     * @brief Adds NBAPI AgentDisconnectedEvent object, all its sub-objects and set values
     * for it's parameters parameters.
     * @param src_mac MAC address of agent.
     * @return True on success, false otherwise.
     */
    bool dm_add_agent_disconnected_event(const sMacAddr &agent_mac);

    /**
     * @brief Set values for parameters of NBAPI AgentDisconnected, adds its sub-objects.
     * @param agent_discon_path Path to NBAPI AgentDisconnectedEvent object.
     * @param src_mac MAC address of agent.
     * @return True on success, false otherwise.
     */
    bool dm_set_agent_disconnected_event_params(const std::string &agent_discon_path,
                                                const sMacAddr &agent_mac);
};

} // namespace son

#endif
