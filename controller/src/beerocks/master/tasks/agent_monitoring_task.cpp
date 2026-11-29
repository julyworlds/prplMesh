/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2021 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#include "agent_monitoring_task.h"
#include "../roaming_policy.h"
#include "../db/db_algo.h"
#include "../son_actions.h"

#include <bcl/beerocks_string_utils.h>
#include <beerocks/tlvf/beerocks_message_control.h>
#include <bpl/bpl_cfg.h>
#include <easylogging++.h>
#include <tlvf/ieee_1905_1/tlv1905NeighborDevice.h>
#include <tlvf/ieee_1905_1/tlvDeviceInformation.h>
#include <tlvf/wfa_map/tlvApExtendedMetrics.h>
#include <tlvf/wfa_map/tlvApOperationalBSS.h>
#include <tlvf/wfa_map/tlvClientAssociationEvent.h>
#include <tlvf/wfa_map/tlvMetricReportingPolicy.h>
#include <tlvf/wfa_map/tlvProfile2Default802dotQSettings.h>
#include <tlvf/wfa_map/tlvProfile2RadioMetrics.h>
#include <tlvf/wfa_map/tlvProfile2TrafficSeparationPolicy.h>
#include <tlvf/wfa_map/tlvProfile2UnsuccessfulAssociationPolicy.h>
#include <tlvf/wfa_map/tlvQoSManagementDescriptor.h>
#include <tlvf/wfa_map/tlvQoSManagementPolicy.h>
#include <tlvf/wfa_map/tlvSteeringPolicy.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <set>
#include <string>
#include <utility>
#include <vector>

using namespace beerocks;
using namespace net;
using namespace son;

constexpr std::chrono::seconds M1_TASK_RESCHEDULE_DELAY{1};

namespace {
constexpr int MIN_TS_VID = 1;
constexpr int MAX_TS_VID = 4094;

bool is_valid_ts_vid(const int vid) { return (vid >= MIN_TS_VID) && (vid <= MAX_TS_VID); }

/**
 * @brief Read the live controller-specific Traffic Separation override state.
 *
 * This state is separate from the standard TR-181 SetTrafficSeparation input.
 * It is read when the override is applied and while building policy TLVs so
 * runtime changes also affect later Agent onboarding and configuration renewals.
 */
bool is_traffic_separation_override_enabled()
{
    bool ts_override_enabled = bpl::DEFAULT_IS_TRAFFIC_SEPARATION_ENABLED;
    if (!bpl::cfg_get_is_traffic_separation_enabled(ts_override_enabled)) {
        LOG(ERROR) << "Failed to read "
                      "is_traffic_separation_enabled, "
                      "using default is_ts_enabled="
                   << bpl::DEFAULT_IS_TRAFFIC_SEPARATION_ENABLED;
    }

    return ts_override_enabled;
}
} // namespace

/**
 * @brief Replace an Agent's Traffic Separation policy with the controller override.
 *
 * Builds the SSID-to-VID mapping from the Agent's configured fronthaul BSSes
 * and the override PrivateVID and GuestVID values, then stores it in both the
 * controller database and DataElements DM.
 *
 * @param database Controller database.
 * @param al_mac Agent AL-MAC address.
 * @return True when the complete override was stored, otherwise false.
 */
bool agent_monitoring_task::apply_traffic_separation_override(db &database, const sMacAddr &al_mac)
{
    auto agent = database.m_agents.get(al_mac);
    if (!agent) {
        LOG(ERROR) << "Agent with mac is not found in database mac=" << al_mac;
        return false;
    }

    int private_vid = bpl::DEFAULT_PRIVATE_VLAN_ID;
    if (!bpl::cfg_get_traffic_separation_private_vid(private_vid)) {
        LOG(ERROR) << "Failed to read TrafficSeparation.PrivateVID, using default value="
                   << bpl::DEFAULT_PRIVATE_VLAN_ID;
    }

    int guest_vid = bpl::DEFAULT_GUEST_VLAN_ID;
    if (!bpl::cfg_get_traffic_separation_guest_vid(guest_vid)) {
        LOG(ERROR) << "Failed to read TrafficSeparation.GuestVID, using default value="
                   << bpl::DEFAULT_GUEST_VLAN_ID;
    }

    if (!is_valid_ts_vid(private_vid)) {
        LOG(WARNING) << "Invalid PrivateVID=" << private_vid
                     << ", using default value=" << bpl::DEFAULT_PRIVATE_VLAN_ID;
        private_vid = bpl::DEFAULT_PRIVATE_VLAN_ID;
    }

    if (!is_valid_ts_vid(guest_vid)) {
        LOG(WARNING) << "Invalid GuestVID=" << guest_vid
                     << ", using default value=" << bpl::DEFAULT_GUEST_VLAN_ID;
        guest_vid = bpl::DEFAULT_GUEST_VLAN_ID;
    }

    std::list<wireless_utils::sTrafficSeparationSsid> traffic_separation_configs;
    std::set<std::string> unique_ssids;
    for (const auto &bss_info : database.get_bss_info_configuration(al_mac)) {
        if (bss_info.ssid.empty()) {
            continue;
        }
        if (bss_info.backhaul && !bss_info.fronthaul) {
            continue;
        }
        if (!unique_ssids.insert(bss_info.ssid).second) {
            continue;
        }

        wireless_utils::sTrafficSeparationSsid config;
        config.ssid = bss_info.ssid;
        config.vlan_id =
            static_cast<uint16_t>(bss_info.vap_type == eVapType::GUEST ? guest_vid : private_vid);
        traffic_separation_configs.push_back(std::move(config));
    }

    if (traffic_separation_configs.empty()) {
        LOG(WARNING) << "No fronthaul SSIDs found for Traffic Separation override policy";
    }

    if (!database.dm_clear_device_ssid_to_vid_map(*agent)) {
        LOG(ERROR) << "Failed clearing Traffic Separation override policy for agent " << al_mac;
        return false;
    }
    for (const auto &config : traffic_separation_configs) {
        if (!database.dm_set_device_ssid_to_vid_map(*agent, config)) {
            LOG(ERROR) << "Failed setting Traffic Separation override policy for agent " << al_mac;
            return false;
        }
    }

    database.clear_traffic_separation_configurations(al_mac);
    for (const auto &config : traffic_separation_configs) {
        database.add_traffic_separation_configuration(al_mac, config);
    }

    wireless_utils::s8021QSettings default_8021q_config{static_cast<uint16_t>(private_vid), 0};
    database.add_default_8021q_settings(al_mac, default_8021q_config);
    return true;
}

bool agent_monitoring_task::add_traffic_separation_policy_tlv(
    ieee1905_1::CmduMessageTx &cmdu_tx,
    const std::list<wireless_utils::sTrafficSeparationSsid> &traffic_separation_configs)
{
    auto tlv_traffic_policy = cmdu_tx.addClass<wfa_map::tlvProfile2TrafficSeparationPolicy>();
    if (!tlv_traffic_policy) {
        LOG(ERROR) << "Failed adding tlvProfile2TrafficSeparationPolicy";
        return false;
    }

    for (const auto &config : traffic_separation_configs) {
        auto ssid_vlan_id_entry = tlv_traffic_policy->create_ssids_vlan_id_list();
        if (!ssid_vlan_id_entry) {
            LOG(ERROR) << "Failed creating ssid_vlan_id entry";
            return false;
        }
        if (!ssid_vlan_id_entry->set_ssid_name(config.ssid)) {
            LOG(ERROR) << "Failed setting ssid";
            return false;
        }
        ssid_vlan_id_entry->vlan_id() = config.vlan_id;
        if (!tlv_traffic_policy->add_ssids_vlan_id_list(std::move(ssid_vlan_id_entry))) {
            LOG(ERROR) << "Failed adding ssid_vlan_entry";
            return false;
        }
    }

    return true;
}

bool agent_monitoring_task::add_default_8021q_settings_tlv(
    db &database, ieee1905_1::CmduMessageTx &cmdu_tx, const sMacAddr &al_mac,
    const wireless_utils::s8021QSettings &config)
{
    auto agent = database.m_agents.get(al_mac);
    if (!agent) {
        LOG(ERROR) << "Agent with mac is not found in database mac=" << al_mac;
        return false;
    }

    auto default_8021q_settings = cmdu_tx.addClass<wfa_map::tlvProfile2Default802dotQSettings>();
    if (!default_8021q_settings) {
        LOG(ERROR) << "Failed adding tlvProfile2Default802dotQSettings";
        return false;
    }

    default_8021q_settings->primary_vlan_id() = config.primary_vlan_id;
    default_8021q_settings->default_pcp()     = config.default_pcp;

    if (!database.dm_set_default_8021q(*agent, config.primary_vlan_id, config.default_pcp)) {
        LOG(ERROR) << "Failed to set default 802.1Q parameters for agent " << al_mac;
        return false;
    }

    return true;
}

namespace {
/**
 * @brief Add a QoS Management Policy TLV from controller DB state.
 */
bool add_qos_management_policy_tlv(db &database, ieee1905_1::CmduMessageTx &cmdu_tx)
{
    auto qos_management_policy_tlv = cmdu_tx.addClass<wfa_map::tlvQoSManagementPolicy>();
    if (!qos_management_policy_tlv) {
        LOG(ERROR) << "addClass wfa_map::tlvQoSManagementPolicy has failed";
        return false;
    }

    const auto &mscs_list = database.get_mscs_disallowed_sta_list();
    const auto &scs_list  = database.get_scs_disallowed_sta_list();

    if (mscs_list.size() > std::numeric_limits<uint8_t>::max() ||
        scs_list.size() > std::numeric_limits<uint8_t>::max()) {
        LOG(ERROR) << "QoS management policy list exceeds TLV capacity";
        return false;
    }

    if (!mscs_list.empty() &&
        !qos_management_policy_tlv->alloc_mscs_disallowed_sta_list(mscs_list.size())) {
        LOG(ERROR) << "alloc_mscs_disallowed_sta_list() has failed";
        return false;
    }

    for (size_t index = 0; index < mscs_list.size(); ++index) {
        auto entry = qos_management_policy_tlv->mscs_disallowed_sta_list(index);
        if (!std::get<0>(entry)) {
            LOG(ERROR) << "Failed to get mscs_disallowed_sta_list entry " << index;
            return false;
        }
        std::get<1>(entry) = mscs_list[index];
    }

    if (!scs_list.empty() &&
        !qos_management_policy_tlv->alloc_scs_disallowed_sta_list(scs_list.size())) {
        LOG(ERROR) << "alloc_scs_disallowed_sta_list() has failed";
        return false;
    }

    for (size_t index = 0; index < scs_list.size(); ++index) {
        auto entry = qos_management_policy_tlv->scs_disallowed_sta_list(index);
        if (!std::get<0>(entry)) {
            LOG(ERROR) << "Failed to get scs_disallowed_sta_list entry " << index;
            return false;
        }
        std::get<1>(entry) = scs_list[index];
    }

    return true;
}
} // namespace

agent_monitoring_task::agent_monitoring_task(db &database_, ieee1905_1::CmduMessageTx &cmdu_tx_,
                                             task_pool &tasks_, const std::string &task_name_)
    : task(task_name_), database(database_), cmdu_tx(cmdu_tx_), tasks(tasks_)
{
    // Roaming thresholds set by hand (read once: the service restarts when
    // the settings change).
    std::vector<beerocks::bpl::sAgentRoamingThreshold> manual;
    beerocks::bpl::cfg_get_agent_roaming_thresholds(manual);
    for (const auto &t : manual) {
        auto al_mac = tlvf::mac_from_string(t.al_mac);
        if (al_mac == beerocks::net::network_utils::ZERO_MAC) {
            LOG(WARNING) << "Ignoring roaming threshold for invalid AL MAC " << t.al_mac;
            continue;
        }
        LOG(INFO) << "Roaming threshold of agent " << al_mac << " set by hand: "
                  << t.threshold_dbm << " dBm (5/6 GHz), " << t.threshold_24g_dbm
                  << " dBm (2.4 GHz, 0 = derived)";
        m_manual_thresholds[al_mac] = {t.threshold_dbm, t.threshold_24g_dbm};
    }
}

namespace {

// A client becomes a roaming candidate once its uplink RSSI drops below the
// RSSI at which its agent hears its nearest mesh neighbour minus 10 % of it:
// it is then about as far away as the other agent, which may serve it better.
// The threshold only decides when a client is evaluated; whether it moves is
// decided by comparing the access points (11k measurements), so it is not
// capped: with agents close to each other most clients are simply evaluated
// more often. The floor keeps a very weak mesh link from disabling roaming.
// Without a wireless mesh link (wired backhaul) there is no RSSI between the
// agents to derive the threshold from: assume a 5 GHz link at this RSSI
// (threshold -65 dBm on 5 GHz, band-adjusted on 2.4 GHz) unless
// sta_reporting_rcpi_threshold is configured.
constexpr auto MESH_ROAMING_THRESHOLD_PERIOD  = std::chrono::seconds(15);

/**
 * Strongest wireless mesh link of an agent, as RSSI (dBm) and band.
 *
 * The backhaul stations (bSTA) connected to a backhaul BSS are the links of
 * other agents (a combined BSS also has clients, which must not count), and
 * the RSSI the parent measures for them is the RSSI of that mesh link. It
 * counts for the parent and for the agent owning the
 * backhaul station (found by its interfaces, or as a child of the parent).
 * This doesn't rely on agent->backhaul, which is inferred as wired for
 * extenders whose WDS link shows up as a bridged LAN neighbour.
 */
bool strongest_mesh_link(db &database, const Agent &agent, int &rssi, beerocks::eFreqType &band)
{
    bool found = false;

    for (const auto &parent : database.get_all_connected_agents()) {
        if (!parent) {
            continue;
        }
        for (const auto &radio : parent->radios) {
            for (const auto &bss : radio.second->bsses) {
                if (!bss.second || !bss.second->backhaul) {
                    continue;
                }
                for (const auto &sta_entry : bss.second->connected_stations) {
                    const auto &sta = sta_entry.second;
                    if (!sta || !son::roaming::is_mesh_link(true, sta->is_bSta()) ||
                        !sta->stats_info || sta->stats_info->rx_rssi == beerocks::RSSI_INVALID) {
                        continue;
                    }

                    bool involved = parent.get() == &agent;
                    if (!involved) {
                        involved = agent.interfaces.find(sta_entry.first) != agent.interfaces.end() ||
                                   agent.backhaul.backhaul_interface == sta_entry.first ||
                                   agent.backhaul.parent_agent.lock() == parent;
                    }
                    if (!involved) {
                        continue;
                    }

                    int link_rssi = sta->stats_info->rx_rssi;
                    if (!found || link_rssi > rssi) {
                        rssi  = link_rssi;
                        band  = radio.second->get_band();
                        found = true;
                    }
                }
            }
        }
    }
    return found;
}

} // namespace

uint8_t agent_monitoring_task::mesh_rcpi_threshold(const Agent &agent, const Agent::sRadio &radio)
{
    return mesh_rcpi_threshold(agent, radio.get_band() == beerocks::FREQ_24G, true);
}

uint8_t agent_monitoring_task::mesh_rcpi_threshold(const Agent &agent, bool radio_is_24g,
                                                   bool with_manual)
{
    son::roaming::sMeshLink link;
    beerocks::eFreqType link_band = beerocks::FREQ_5G;
    link.have_link        = strongest_mesh_link(database, agent, link.link_rssi_dbm, link_band);
    // The averaged link, also when the link is missing from one sample.
    auto smoothed = m_mesh_link_rssi.find(agent.al_mac);
    if (smoothed != m_mesh_link_rssi.end() && smoothed->second.rssi.valid()) {
        link.have_link     = true;
        link.link_rssi_dbm = smoothed->second.rssi.dbm();
        link_band          = smoothed->second.band;
    }
    link.link_is_24g      = link_band == beerocks::FREQ_24G;
    link.radio_is_24g     = radio_is_24g;
    link.connected_agents = database.get_all_connected_agents().size();
    link.configured_rcpi  = database.config.sta_reporting_rcpi_threshold;
    link.band_delta_db    = database.config.roaming_band_pathloss_delta_db;
    link.margin_percent   = database.config.roaming_hysteresis_percent_bonus;
    auto manual           = m_manual_thresholds.find(agent.al_mac);
    if (with_manual && manual != m_manual_thresholds.end()) {
        link.manual_dbm     = manual->second.first;
        link.manual_24g_dbm = manual->second.second;
    }
    return son::roaming::mesh_threshold_rcpi(link);
}

void agent_monitoring_task::update_mesh_rcpi_thresholds()
{
    for (const auto &agent : database.get_all_connected_agents()) {
        if (!agent) {
            continue;
        }
        int link_rssi;
        beerocks::eFreqType link_band;
        auto &smoothed = m_mesh_link_rssi[agent->al_mac];
        if (strongest_mesh_link(database, *agent, link_rssi, link_band)) {
            smoothed.rssi.add(link_rssi);
            smoothed.band = link_band;
        } else {
            smoothed.rssi.miss();
        }
        for (const auto &radio : agent->radios) {
            int wanted  = mesh_rcpi_threshold(*agent, *radio.second);
            int current = radio.second->metric_reporting_policies.sta_reporting_rcpi_threshold;
            if (!son::roaming::mesh_threshold_update_needed(current, wanted)) {
                continue;
            }
            LOG(INFO) << "Roaming threshold of agent " << agent->al_mac << " changes ("
                      << "RCPI " << current << " -> " << wanted << "), sending policy";
            if (!send_multi_ap_policy_config_request(agent->al_mac, cmdu_tx)) {
                LOG(ERROR) << "Failed to send Metric Reporting Policy to " << agent->al_mac;
            }
            break; // the policy covers all radios of the agent
        }
    }
    publish_mesh_thresholds();
}

void agent_monitoring_task::publish_agent_features()
{
    // What each agent was seen doing, for the web interface: why a client
    // of an agent is measured or moved one way or another.
    auto now         = std::chrono::steady_clock::now();
    std::string json = "{";
    for (const auto &agent : database.get_all_connected_agents()) {
        if (!agent) {
            continue;
        }
        auto &features   = database.agent_features(*agent);
        bool unassoc     = false;
        bool self_steers = false;
        for (const auto &radio : agent->radios) {
            const auto &caps = radio.second->ap_capabilities;
            unassoc |= caps.support_unassociated_sta_link_metrics_on_operating_bssid ||
                       caps.support_unassociated_sta_link_metrics_on_non_operating_bssid;
            self_steers |= caps.support_agent_initiated_rcpi_based_steering;
        }
        const char *events = features.association_events       ? "yes"
                             : features.clients_without_events ? "no"
                                                               : "unknown";
        if (json.size() > 1) {
            json += ",";
        }
        json += "\"" + tlvf::mac_to_string(agent->al_mac) + "\":{" +
                "\"prplmesh\":" + (agent->is_prplmesh ? "true" : "false") +
                ",\"beacon_metrics\":\"" +
                son::roaming::to_string(features.beacon_metrics.state()) + "\"" +
                ",\"beacon_metrics_in_use\":" +
                (features.beacon_metrics.usable(now) ? "true" : "false") +
                ",\"btm_steering\":\"" +
                son::roaming::to_string(features.btm_steering.state()) + "\"" +
                ",\"btm_steering_in_use\":" +
                (features.btm_steering.usable(now) ? "true" : "false") +
                ",\"association_events\":\"" + events + "\"" +
                ",\"unassociated_metrics\":" + (unassoc ? "true" : "false") +
                ",\"agent_initiated_steering\":" + (self_steers ? "true" : "false") + "}";
    }
    json += "}\n";
    if (json == m_published_features) {
        return;
    }
    const std::string tmp = std::string(AGENT_FEATURES_FILE) + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out) {
            return;
        }
        out << json;
    }
    if (std::rename(tmp.c_str(), AGENT_FEATURES_FILE) == 0) {
        m_published_features = json;
    }
}

void agent_monitoring_task::publish_mesh_thresholds()
{
    // Thresholds in use, for the web interface: the automatic one is shown
    // as the default of the per agent setting.
    std::string json = "{";
    for (const auto &agent : database.get_all_connected_agents()) {
        if (!agent) {
            continue;
        }
        auto dbm = [](uint8_t rcpi) {
            return rcpi ? std::to_string(son::roaming::rcpi_to_dbm(rcpi)) : std::string("null");
        };
        if (json.size() > 1) {
            json += ",";
        }
        json += "\"" + tlvf::mac_to_string(agent->al_mac) + "\":{" +
                "\"auto_dbm\":" + dbm(mesh_rcpi_threshold(*agent, false, false)) +
                ",\"auto_24g_dbm\":" + dbm(mesh_rcpi_threshold(*agent, true, false)) +
                ",\"dbm\":" + dbm(mesh_rcpi_threshold(*agent, false, true)) +
                ",\"24g_dbm\":" + dbm(mesh_rcpi_threshold(*agent, true, true)) + "}";
    }
    json += "}\n";
    publish_agent_features();
    if (json == m_published_thresholds) {
        return;
    }
    const std::string tmp = std::string(MESH_THRESHOLDS_FILE) + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out) {
            return;
        }
        out << json;
    }
    if (std::rename(tmp.c_str(), MESH_THRESHOLDS_FILE) == 0) {
        m_published_thresholds = json;
    }
}

void agent_monitoring_task::update_neighbor_reports()
{
    // 20 MHz global operating class of a primary channel.
    auto op_class_of = [](int chan) -> uint8_t {
        if (chan >= 1 && chan <= 13)
            return 81;
        if (chan == 14)
            return 82;
        if (chan >= 36 && chan <= 48)
            return 115;
        if (chan >= 52 && chan <= 64)
            return 118;
        if (chan >= 100 && chan <= 144)
            return 121;
        if (chan >= 149 && chan <= 165)
            return 125;
        return 0;
    };

    auto agents = database.get_all_connected_agents();
    for (const auto &local : agents) {
        if (!local || !local->is_prplmesh) {
            continue; // only prplMesh agents can be told their neighbors
        }
        for (const auto &local_radio : local->radios) {
            for (const auto &local_bss : local_radio.second->bsses) {
                const auto &lbss = local_bss.second;
                if (!lbss || lbss->ssid.empty() || (lbss->backhaul && !lbss->fronthaul) ||
                    lbss->get_vap_id() < 0) {
                    continue;
                }
                for (const auto &remote : agents) {
                    if (!remote || remote->al_mac == local->al_mac) {
                        continue;
                    }
                    for (const auto &remote_radio : remote->radios) {
                        auto wifi_channel =
                            database.get_radio_wifi_channel(remote_radio.second->radio_uid);
                        if (wifi_channel.is_empty()) {
                            continue;
                        }
                        uint8_t chan = wifi_channel.get_channel();
                        for (const auto &remote_bss : remote_radio.second->bsses) {
                            const auto &rbss = remote_bss.second;
                            if (!rbss || rbss->ssid != lbss->ssid) {
                                continue;
                            }
                            auto key = tlvf::mac_to_string(lbss->bssid) + " " +
                                       tlvf::mac_to_string(rbss->bssid);
                            auto sent = m_neighbor_reports_sent.find(key);
                            if (sent != m_neighbor_reports_sent.end() && sent->second == chan) {
                                continue;
                            }

                            auto request = message_com::create_vs_message<
                                beerocks_message::cACTION_CONTROL_HOSTAP_SET_NEIGHBOR_11K_REQUEST>(
                                cmdu_tx);
                            if (!request) {
                                LOG(ERROR) << "Failed building SET_NEIGHBOR_11K_REQUEST";
                                return;
                            }
                            auto &params = request->params();
                            memset(&params, 0, sizeof(params));
                            params.bssid = rbss->bssid;
                            string_utils::copy_string(params.ssid, rbss->ssid.c_str(),
                                                      sizeof(params.ssid));
                            bool is_5g                  = chan > 14;
                            params.op_class             = op_class_of(chan);
                            params.channel              = chan;
                            params.phy_type             = is_5g ? 9 : 7; // VHT : HT
                            params.ap_reachabilty       = 3;             // reachable
                            params.security             = 1;
                            params.qos                  = 1;
                            params.radio_measurement    = 1;
                            params.high_throughput      = 1;
                            params.very_high_throughput = is_5g ? 1 : 0;
                            params.vap_id               = lbss->get_vap_id();

                            LOG(INFO) << "11k neighbor " << rbss->bssid << " (" << rbss->ssid
                                      << ", channel " << int(chan) << ") for " << lbss->bssid;
                            son_actions::send_cmdu_to_agent(
                                local->al_mac, cmdu_tx, database,
                                tlvf::mac_to_string(local_radio.second->radio_uid));
                            m_neighbor_reports_sent[key] = chan;
                        }
                    }
                }
            }
        }
    }
}

void agent_monitoring_task::work()
{
    auto now_thr = std::chrono::steady_clock::now();
    if (now_thr >= m_next_rcpi_threshold_update) {
        m_next_rcpi_threshold_update = now_thr + MESH_ROAMING_THRESHOLD_PERIOD;
        update_mesh_rcpi_thresholds();
    }
    if (now_thr >= m_next_neighbor_report_update) {
        m_next_neighbor_report_update = now_thr + std::chrono::seconds(60);
        // hostapd forgets its neighbor list when it restarts (wifi reload):
        // send everything again every 10 minutes, changes in between.
        if (++m_neighbor_report_rounds % 10 == 0) {
            m_neighbor_reports_sent.clear();
        }
        update_neighbor_reports();
    }

    if (!m_ap_autoconfig_renew_sent) {
        /**
         * Usually, the ap-configuration sequence is started when the agent sends the ap-config
         * search request message, to which the controller responds with the ap-config response
         * message.
         * But with the scenario presented in PPM-1390, the controller process is restarted and
         * loads without ever receiving an ap-config search request message.
         * To resolve this, we can initialize the ap-config "handshake" by sending a ap-config
         * renew message, informing the agent of a newly restarted controller process.
         * To make sure all the tasks in the controller are running correctly, we need to send
         * the ap-config renew message after the controller finished its startup function,
         * during the event loop handling.
         * Doing this will give all the controller tasks enough time to finish their
         * initialization.
         * Since the agent_monitoring_task is responsible for handling the AGENT_JOIN as well as
         * the WSC autoconfiguration, it was suggested as the best place to send the ap-config
         * renew message from.
         **/
        son_actions::send_ap_config_renew_msg(cmdu_tx, database);
        m_ap_autoconfig_renew_sent = true;
    }

    /**
     * M1-triggered task scheduling policy:
     *
     * M1 messages may arrive in bursts when many agents respond at nearly the
     * same time, and an agent may also send one M1 per radio. To avoid
     * generating and sending the associated device-level requests and queries
     * immediately for every received M1, their launch is temporarily deferred.
     *
     * This helps the controller remain responsive so it can continue handling
     * incoming M1 messages and replying with the corresponding M2 messages in
     * a timely manner.
     *
     * Once the defer window expires, pending work is drained without
     * additional delay until a new M1 arrival arms deferral again.
     **/
    if (m_m1_task_defer_armed && std::chrono::steady_clock::now() < m_m1_task_not_before) {
        return;
    }

    // Defer window has expired (or was not armed). Allow draining.
    m_m1_task_defer_armed = false;

    /**
     * Launch at most one pending M1-triggered task per work() invocation.
     *
     * This prevents monopolizing the event loop and helps keep the controller
     * responsive while draining queued agent requests and queries across
     * successive work() calls.
     **/
    for (const auto &agent : database.get_all_connected_agents()) {
        if (agent->is_m1_task_pending) {
            execute_deferred_task(*agent);
            agent->is_m1_task_pending = false;
            break;
        }
    }
}

bool agent_monitoring_task::handle_ieee1905_1_msg(const sMacAddr &src_mac,
                                                  ieee1905_1::CmduMessageRx &cmdu_rx)
{
    switch (cmdu_rx.getMessageType()) {
    case ieee1905_1::eMessageType::AP_AUTOCONFIGURATION_WSC_MESSAGE: {
        auto tlvWsc = cmdu_rx.getClass<ieee1905_1::tlvWsc>();
        if (!tlvWsc) {
            LOG(ERROR) << "getClass<ieee1905_1::tlvWsc> failed";
            return false;
        }

        auto m1 = WSC::m1::parse(*tlvWsc);
        if (!m1) {
            LOG(INFO) << "Not a valid M1 - Ignoring WSC CMDU";
            return false;
        }
        /**
         * Handle bursts of M1 messages by deferring M1-triggered device-level
         * requests and queries and coalescing per-agent work.
         *
         * Design overview:
         *
         * Each radio of an agent sends its own WSC M1 during autoconfiguration,
         * and multiple agents may also send M1 messages at nearly the same time
         * (e.g. after AP Autoconfiguration Renew).
         *
         * Without deferral, the controller would immediately generate and send
         * device-level requests and queries for every received M1. This can cause
         * spikes in controller work, redundant executions for multi-radio agents,
         * and delays in sending the corresponding M2 messages.
         *
         * To address this, the M1-triggered work is scheduled for deferred
         * execution. This allows the controller to remain responsive when bursts
         * of M1 messages occur, while also enabling the requests and queries to
         * be coalesced so they are sent once per agent instead of once per radio.
         **/
        return schedule_task(m1, cmdu_rx);
    }
    case ieee1905_1::eMessageType::TOPOLOGY_RESPONSE_MESSAGE: {
        start_agent_monitoring(src_mac, cmdu_rx);
        break;
    }
    case ieee1905_1::eMessageType::AP_METRICS_RESPONSE_MESSAGE: {
        save_bss_statistics(cmdu_rx);
        save_radio_statistics(src_mac, cmdu_rx);
        break;
    }
    default: {
        return false;
    }
    }
    return true;
}

void agent_monitoring_task::handle_event(int event_type, void *obj)
{
    switch (event_type) {
    case (DISCONNECTED): {
        if (!obj) {
            LOG(ERROR) << "Missing required Agent MAC";
            return;
        }

        std::string agent_mac = *static_cast<std::string *>(obj);
        auto agent            = database.m_agents.get(tlvf::mac_from_string(agent_mac));
        if (!agent) {
            LOG(INFO) << "Agent with mac is not found in database mac=" << agent_mac;
            return;
        }

        dm_add_agent_disconnected_event(agent->al_mac);
        break;
    }
    case (CONFIGURE_QOS): {
        for (const auto &agent : database.m_agents) {
            if (!send_qos_management_settings(*agent.second)) {
                LOG(ERROR) << "Failed to send QoS management settings to agent "
                           << agent.second->al_mac;
            }

            if (!send_multi_ap_policy_config_request(agent.second->al_mac, cmdu_tx)) {
                LOG(ERROR) << "Failed to send QoS management policy to agent "
                           << agent.second->al_mac;
            }

            if (!send_prioritization(*agent.second)) {
                LOG(ERROR) << "Failed to send prioritization/QM descriptors to agent "
                           << agent.second->al_mac;
            }
        }
        break;
    }
    case (CONFIGURE_TRAFFIC_SEPARATION_OVERRIDE): {
        const bool ts_override_enabled = is_traffic_separation_override_enabled();

        for (const auto &agent_entry : database.m_agents) {
            auto agent = agent_entry.second;
            if (!agent) {
                continue;
            }

            agent->traffic_separation_override_reset_state = Agent::eTsResetState::NONE;

            if (!ts_override_enabled) {
                const bool had_traffic_separation_policy =
                    !database.get_traffic_separation_configuration(agent->al_mac).empty();
                const bool dm_clear_succeeded = database.dm_clear_device_ssid_to_vid_map(*agent);
                if (!dm_clear_succeeded) {
                    LOG(ERROR) << "Failed clearing Traffic Separation override policy for agent "
                               << agent->al_mac;
                }
                database.clear_traffic_separation_configurations(agent->al_mac);
                database.clear_default_8021q_settings(agent->al_mac);

                const bool profile_2_or_later =
                    agent->profile >=
                    wfa_map::tlvProfile2MultiApProfile::eMultiApProfile::MULTIAP_PROFILE_2;
                const bool profile_2_capabilities_reported =
                    agent->traffic_separation_support || agent->max_total_number_of_vids > 0;
                agent->traffic_separation_override_reset_state =
                    (!dm_clear_succeeded || profile_2_or_later || profile_2_capabilities_reported ||
                     had_traffic_separation_policy)
                        ? Agent::eTsResetState::PENDING
                        : Agent::eTsResetState::NONE;

                if (agent->traffic_separation_override_reset_state == Agent::eTsResetState::NONE) {
                    continue;
                }
            }

            if (!send_multi_ap_policy_config_request(agent->al_mac, cmdu_tx)) {
                LOG(ERROR) << "Failed sending Traffic Separation override policy to agent "
                           << agent->al_mac;
            }
        }
        break;
    }
    default:
        break;
    }
}

bool agent_monitoring_task::start_agent_monitoring(const sMacAddr &src_mac,
                                                   ieee1905_1::CmduMessageRx &cmdu_rx)
{
    LOG(DEBUG) << "Starting agent monitoring for agent " << src_mac;
    auto tlvDeviceInformation = cmdu_rx.getClass<ieee1905_1::tlvDeviceInformation>();
    if (!tlvDeviceInformation) {
        LOG(ERROR) << "ieee1905_1::tlvDeviceInformation not found";
        return false;
    }

    const auto &al_mac = tlvDeviceInformation->mac();
    auto ap_op_bss_tlv = cmdu_rx.getClass<wfa_map::tlvApOperationalBSS>();
    if (!ap_op_bss_tlv) {
        LOG(ERROR) << "ieee1905_1::tlvApOperationalBSS not found";
        return false;
    }

    for (uint8_t i = 0; i < ap_op_bss_tlv->radio_list_length(); i++) {
        auto radio_entry   = std::get<1>(ap_op_bss_tlv->radio_list(i));
        auto ruid          = radio_entry.radio_uid();
        auto bsses_from_m2 = m_bss_configured[ruid];

        if (radio_entry.radio_bss_list_length() != bsses_from_m2.size()) {

            LOG(DEBUG) << "Not all BSSes from M2 configured by agent";
            // Not all BSSes from M2 configured by Agents radio
            return false;
        }

        for (uint8_t j = 0; j < radio_entry.radio_bss_list_length(); j++) {
            auto bss_entry = std::get<1>(radio_entry.radio_bss_list(j));
            bool found     = false;

            for (const auto &bss_from_m2 : bsses_from_m2) {
                if (bss_from_m2.ssid == bss_entry.ssid_str()) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                LOG(WARNING) << "Configured BSS [" << bss_entry.ssid_str()
                             << "] for radio: " << ruid << " of device " << al_mac
                             << "came from nowhere (wasn't specified in M2)";
                return false;
            }
        }
        for (const auto &bss_from_m2 : bsses_from_m2) {
            bool found = false;

            for (uint8_t j = 0; j < radio_entry.radio_bss_list_length(); j++) {
                auto bss_entry = std::get<1>(radio_entry.radio_bss_list(j));
                if (bss_from_m2.ssid == bss_entry.ssid_str()) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                LOG(WARNING) << "BSS [" << bss_from_m2.ssid
                             << "] reported in M2 was not configured for : " << ruid
                             << " of device " << al_mac;
                return false;
            }
        }
    }

    if (m_agents.count(src_mac)) {
        dm_add_agent_disconnected_event(src_mac); // Agent reconnecting.

        if (!database.dm_check_objects_limit(m_agents[src_mac], MAX_EVENT_HISTORY_SIZE)) {
            return false;
        }
    }
    auto agent_connected_event_path = dm_add_agent_connected_event(src_mac, ap_op_bss_tlv, cmdu_rx);

    if (agent_connected_event_path.empty() && NBAPI_ON) {
        LOG(ERROR) << "Failed to add AgentConnectedEvent";
        return false;
    }
    m_agents[src_mac].push(agent_connected_event_path);

    if (!dm_add_neighbor_to_agent_connected_event(agent_connected_event_path, cmdu_rx)) {
        LOG(ERROR) << "Failed to add " << agent_connected_event_path << ".Neighbor";
        return false;
    }
    if (database.get_agent_monitoring_task_id() == db::TASK_ID_NOT_FOUND) {
        database.assign_agent_monitoring_task_id(id);
    }

    auto agent = database.m_agents.get(al_mac);
    if (agent && agent->traffic_separation_override_reset_state == Agent::eTsResetState::SENT) {
        LOG(DEBUG) << "Traffic Separation override reset completed during onboarding for agent "
                   << al_mac;
        agent->traffic_separation_override_reset_state = Agent::eTsResetState::NONE;
    }
    return true;
}

bool agent_monitoring_task::schedule_task(std::shared_ptr<WSC::m1> m1,
                                          ieee1905_1::CmduMessageRx &cmdu_rx)
{
    // Extract the radio UID from the M1 and cache the BSS configuration for it.
    auto radio_basic_caps = cmdu_rx.getClass<wfa_map::tlvApRadioBasicCapabilities>();
    if (!radio_basic_caps) {
        LOG(ERROR) << "getClass<wfa_map::tlvApRadioBasicCapabilities> failed";
        return false;
    }

    auto ruid              = radio_basic_caps->radio_uid();
    m_bss_configured[ruid] = database.get_configured_bss_info(ruid);

    /**
     * Defer the agent requests and queries triggered by the reception of a
     * WSC M1 message.
     *
     * Bursts of M1 messages may occur when many agents respond at nearly the
     * same time, and an agent also sends one M1 per radio during
     * autoconfiguration. Since the associated requests and queries are
     * device-level, generating and sending them immediately for every M1 may
     * increase controller load, delay the corresponding M2 responses, and
     * cause redundant executions for multi-radio agents.
     *
     * If the controller fails to respond with M2 before
     * AUTOCONFIG_M2_TIMEOUT_SECONDS expires, the agent may re-send M1,
     * potentially exacerbating the burst and adding further load.
     *
     * A short deferral window is therefore introduced so the controller can
     * remain responsive during M1 bursts while coalescing per-agent work.
     **/

    auto agent = database.m_agents.get(m1->mac_addr());
    if (!agent) {
        LOG(ERROR) << "Agent with mac is not found in database mac=" << m1->mac_addr();
        return false;
    }

    // Mark the agent's M1-triggered requests and queries as pending.
    agent->is_m1_task_pending = true;

    // M1 messages may arrive in bursts from many agents, and also per radio
    // from the same agent. Arm deferral so the corresponding requests and
    // queries can be launched later in a coalesced manner.
    m_m1_task_defer_armed = true;
    m_m1_task_not_before  = std::chrono::steady_clock::now() + M1_TASK_RESCHEDULE_DELAY;

    return true;
}

bool agent_monitoring_task::execute_deferred_task(const Agent &agent)
{
    if (!send_multi_ap_policy_config_request(agent.al_mac, cmdu_tx)) {
        LOG(ERROR) << "Failed to send Metric Reporting Policy to radio agent=" << agent.al_mac;
    }

    if (!send_tlv_empty_channel_selection_request(agent.al_mac, cmdu_tx)) {
        LOG(ERROR) << "Failed to send Channel Selection Request to radio agent=" << agent.al_mac;
    }

    if (!database.setting_certification_mode()) {
        // trigger Topology query
        LOG(TRACE) << "Sending Topology Query to " << agent.al_mac;
        son_actions::send_topology_query_msg(agent.al_mac, cmdu_tx, database);

        // trigger channel selection
        if (!cmdu_tx.create(0, ieee1905_1::eMessageType::CHANNEL_PREFERENCE_QUERY_MESSAGE)) {
            LOG(ERROR) << "Failed building message CHANNEL_PREFERENCE_QUERY_MESSAGE!";
            return false;
        }
        son_actions::send_cmdu_to_agent(agent.al_mac, cmdu_tx, database);
    }

    if (!database.setting_certification_mode()) {
        // trigger AP capability query
        if (!cmdu_tx.create(0, ieee1905_1::eMessageType::AP_CAPABILITY_QUERY_MESSAGE)) {
            LOG(ERROR) << "Failed building message AP_CAPABILITY_QUERY_MESSAGE!";
            return false;
        }
        son_actions::send_cmdu_to_agent(agent.al_mac, cmdu_tx, database);
    }

    if (agent.profile > wfa_map::tlvProfile2MultiApProfile::eMultiApProfile::MULTIAP_PROFILE_1) {

        if (!send_backhaul_sta_capability_query(agent.al_mac, cmdu_tx)) {
            LOG(ERROR) << "Failed to send Backhaul STA Capability Query to agent=" << agent.al_mac;
        }

        if (!send_qos_management_settings(agent)) {
            LOG(ERROR) << "Failed sending QoS management settings to agent " << agent.al_mac;
        }

        if (!send_prioritization(agent)) {
            LOG(ERROR) << "Failed sending Service Prioritization/QM descriptors to agent "
                       << agent.al_mac;
        }
    }

    return true;
}

bool agent_monitoring_task::send_multi_ap_policy_config_request(const sMacAddr &dst_mac,
                                                                ieee1905_1::CmduMessageTx &cmdu_tx)
{
    if (!cmdu_tx.create(0, ieee1905_1::eMessageType::MULTI_AP_POLICY_CONFIG_REQUEST_MESSAGE)) {
        LOG(ERROR) << "Failed building MULTI_AP_POLICY_CONFIG_REQUEST_MESSAGE ! ";
        return false;
    }

    auto agent = database.m_agents.get(dst_mac);
    if (!agent) {
        LOG(ERROR) << "Agent with mac is not found in database mac=" << dst_mac;
        return false;
    }

    uint8_t num_bsss = 0;
    for (const auto &radio : agent->radios) {
        num_bsss += m_bss_configured[radio.second->radio_uid].size();
    }

    // Reapply an enabled override during onboarding and configuration renewals,
    // superseding any SSID-to-VID mapping previously supplied through TR-181.
    const bool ts_override_enabled = is_traffic_separation_override_enabled();
    const bool ts_override_reset_pending =
        agent->traffic_separation_override_reset_state != Agent::eTsResetState::NONE;
    if (num_bsss && ts_override_enabled && !ts_override_reset_pending &&
        !apply_traffic_separation_override(database, dst_mac)) {
        return false;
    }

    if (ts_override_reset_pending && !database.dm_clear_device_ssid_to_vid_map(*agent)) {
        LOG(ERROR) << "Failed clearing Traffic Separation override policy for agent " << dst_mac;
        return false;
    }
    const auto &traffic_separation_configs =
        ts_override_reset_pending ? std::list<wireless_utils::sTrafficSeparationSsid>{}
                                  : database.get_traffic_separation_configuration(dst_mac);
    if (ts_override_reset_pending ||
        (num_bsss && (!traffic_separation_configs.empty() || ts_override_enabled))) {
        const auto default_8021q_config = ts_override_reset_pending
                                              ? wireless_utils::s8021QSettings{}
                                              : database.get_default_8021q_setting(dst_mac);
        if (!add_traffic_separation_policy_tlv(cmdu_tx, traffic_separation_configs)) {
            return false;
        }
        if (!add_default_8021q_settings_tlv(database, cmdu_tx, dst_mac, default_8021q_config)) {
            return false;
        }
    }

    auto metric_reporting_policy_tlv = cmdu_tx.addClass<wfa_map::tlvMetricReportingPolicy>();
    if (!metric_reporting_policy_tlv) {
        LOG(ERROR) << "addClass wfa_map::tlvMetricReportingPolicy has failed";
        return false;
    }

    metric_reporting_policy_tlv->metrics_reporting_interval_sec() =
        database.config.link_metrics_request_interval_seconds.count();

    if (!metric_reporting_policy_tlv->alloc_metrics_reporting_conf_list(agent->radios.size())) {
        LOG(ERROR) << "alloc_metrics_reporting_conf_list() has failed";
        return false;
    }

    uint8_t radio_idx = 0;
    for (const auto &radio : agent->radios) {
        if (!std::get<0>(metric_reporting_policy_tlv->metrics_reporting_conf_list(radio_idx))) {
            LOG(ERROR) << "Failed to get metrics_reporting_conf from TLV_METRIC_REPORTING_POLICY";
            return false;
        }

        auto &reporting_conf =
            std::get<1>(metric_reporting_policy_tlv->metrics_reporting_conf_list(radio_idx));

        reporting_conf.radio_uid = radio.second->radio_uid;
        reporting_conf.policy.include_associated_sta_link_metrics_tlv_in_ap_metrics_response =
            radio.second->metric_reporting_policies.assoc_sta_link_metrics_inclusion_policy =
                database.config.assoc_sta_link_metrics_inclusion_policy;
        reporting_conf.policy.include_associated_sta_traffic_stats_tlv_in_ap_metrics_response =
            radio.second->metric_reporting_policies.assoc_sta_traffic_stats_inclusion_policy =
                database.config.assoc_sta_traffic_stats_inclusion_policy;
        reporting_conf.policy
            .include_associated_wifi_6_sta_status_report_tlv_in_ap_metrics_response =
            radio.second->metric_reporting_policies.assoc_wifi6_sta_status_report_inclusion_policy =
                database.config.assoc_wifi6_sta_status_report_inclusion_policy;

        // Roaming threshold derived from the mesh links; the configured
        // value only when it can't be derived (no wireless mesh link yet).
        uint8_t rcpi_threshold = mesh_rcpi_threshold(*agent, *radio.second);
        if (!rcpi_threshold) {
            rcpi_threshold = database.config.sta_reporting_rcpi_threshold;
        }
        LOG(INFO) << "STA RCPI reporting threshold for radio " << radio.second->radio_uid << ": "
                  << int(rcpi_threshold)
                  << (rcpi_threshold ? " (" + std::to_string(rcpi_threshold / 2 - 110) + " dBm)"
                                     : std::string(" (disabled)"));
        reporting_conf.sta_metrics_reporting_rcpi_threshold =
            radio.second->metric_reporting_policies.sta_reporting_rcpi_threshold = rcpi_threshold;
        reporting_conf.sta_metrics_reporting_rcpi_hysteresis_margin_override =
            radio.second->metric_reporting_policies
                .sta_reporting_rcpi_hyst_margin_override_threshold =
                database.config.sta_reporting_rcpi_hysteresis_margin_override_threshold;
        reporting_conf.ap_channel_utilization_reporting_threshold =
            radio.second->metric_reporting_policies.ap_reporting_channel_utilization_threshold =
                database.config.ap_reporting_channel_utilization_threshold;
        radio_idx++;
    }

    if (!database.dm_set_metric_reporting_policies(*agent)) {
        LOG(ERROR) << "Failed to set metric reporting policy parameters in DM for Agent"
                   << agent->al_mac;
        return false;
    }

    if (agent->profile > wfa_map::tlvProfile2MultiApProfile::eMultiApProfile::MULTIAP_PROFILE_1) {
        auto unsuccessful_association_policy_tlv =
            cmdu_tx.addClass<wfa_map::tlvProfile2UnsuccessfulAssociationPolicy>();

        if (!unsuccessful_association_policy_tlv) {
            LOG(ERROR) << "addClass wfa_map::tlvProfile2UnsuccessfulAssociationPolicy has failed";
            return false;
        }

        unsuccessful_association_policy_tlv->report_unsuccessful_associations().report =
            agent->unsuccessful_assoc_report_policy =
                database.config.unsuccessful_assoc_report_policy;

        unsuccessful_association_policy_tlv->maximum_reporting_rate() =
            agent->unsuccessful_assoc_max_reporting_rate =
                database.config.unsuccessful_assoc_max_reporting_rate;

        if (!database.dm_set_device_unsuccessful_association_policy(*agent)) {
            LOG(ERROR) << "Failed to set Unsuccessful Association policy in DM for Agent "
                       << agent->al_mac;
            return false;
        }
    }

    auto steering_policy_tlv = cmdu_tx.addClass<wfa_map::tlvSteeringPolicy>();
    if (!steering_policy_tlv) {
        LOG(ERROR) << "addClass wfa_map::tlvSteeringPolicy has failed";
        return false;
    }

    if (!agent->disallowed_local_steering_stations.empty() &&
        !steering_policy_tlv->alloc_local_steering_disallowed_sta_list(
            agent->disallowed_local_steering_stations.size())) {
        LOG(ERROR) << "alloc_local_steering_disallowed_sta_list() has failed!";
        return false;
    }

    uint8_t sta_idx = 0;
    for (const auto &sta : agent->disallowed_local_steering_stations) {
        auto &sta_mac =
            std::get<1>(steering_policy_tlv->local_steering_disallowed_sta_list(sta_idx));
        sta_mac = sta.first;
        sta_idx++;
    }

    if (!agent->disallowed_btm_steering_stations.empty() &&
        !steering_policy_tlv->alloc_btm_steering_disallowed_sta_list(
            agent->disallowed_btm_steering_stations.size())) {
        LOG(ERROR) << "alloc_btm_steering_disallowed_sta_list() has failed!";
        return false;
    }

    sta_idx = 0;
    for (const auto &sta : agent->disallowed_btm_steering_stations) {
        auto &sta_mac = std::get<1>(steering_policy_tlv->btm_steering_disallowed_sta_list(sta_idx));
        sta_mac       = sta.first;
        sta_idx++;
    }

    if (!steering_policy_tlv->alloc_radio_ap_control_policy_list(agent->radios.size())) {
        LOG(ERROR) << "alloc_radio_ap_control_policy_list() has failed!";
        return false;
    }

    radio_idx = 0;
    for (const auto &radio : agent->radios) {
        if (!std::get<0>(steering_policy_tlv->radio_ap_control_policy_list(radio_idx))) {
            LOG(ERROR) << "Failed to get radio_ap_control_policy_list from TLV_STEERING_POLICY";
            return false;
        }
        auto &radio_ap_control_policy =
            std::get<1>(steering_policy_tlv->radio_ap_control_policy_list(radio_idx));

        // Agents that aren't prplMesh: by default (agent_steering 0) the
        // controller decides for their clients, measuring them from its own
        // agents when they drop below the roaming threshold. Optionally the
        // agent may steer them itself (RCPI-based steering), but it picks the
        // target on its own, so only with a poor-signal threshold.
        int agent_mode = 0, agent_threshold_dbm = -75;
        if (!agent->is_prplmesh) {
            beerocks::bpl::cfg_get_agent_steering(agent_mode, agent_threshold_dbm);
        }
        auto policy = son::roaming::agent_steering(
            agent->is_prplmesh, database.config.steering_policy,
            database.config.rcpi_steering_threshold, agent_mode, agent_threshold_dbm,
            mesh_rcpi_threshold(*agent, *radio.second));
        auto steering_policy = wfa_map::tlvSteeringPolicy::eSteeringPolicy(policy.policy);
        auto rcpi_steering_threshold = policy.rcpi_threshold;
        if (!agent->is_prplmesh) {
            LOG(INFO) << "Agent-initiated steering for radio " << radio.second->radio_uid
                      << ": policy " << int(policy.policy) << ", RCPI "
                      << int(policy.rcpi_threshold);
        }
        radio_ap_control_policy.radio_ap_mac    = radio.second->radio_uid;
        radio_ap_control_policy.steering_policy = radio.second->steering_policies.steering_policy =
            steering_policy;
        radio_ap_control_policy.channel_utilization_threshold =
            radio.second->steering_policies.channel_utilization_threshold =
                database.config.channel_utilization_threshold;
        radio_ap_control_policy.rcpi_steering_threshold =
            radio.second->steering_policies.rcpi_steering_threshold = rcpi_steering_threshold;
        radio_idx++;
    }

    if (!database.dm_set_steering_policies(*agent)) {
        LOG(ERROR) << "Failed to set steering policy parameters in DM for Agent" << agent->al_mac;
        return false;
    }

    if (!add_qos_management_policy_tlv(database, cmdu_tx)) {
        LOG(ERROR) << "Failed to add QoS Management Policy TLV";
        return false;
    }

    const bool sent = son_actions::send_cmdu_to_agent(dst_mac, cmdu_tx, database);
    if (sent && agent->traffic_separation_override_reset_state != Agent::eTsResetState::NONE) {
        // TODO: Use an Agent-applied Traffic Separation completion signal (PPM-4212).
        agent->traffic_separation_override_reset_state = Agent::eTsResetState::SENT;
    }
    return sent;
}

bool agent_monitoring_task::send_backhaul_sta_capability_query(const sMacAddr &dst_mac,
                                                               ieee1905_1::CmduMessageTx &cmdu_tx)
{
    LOG(DEBUG) << "Preparing BACKHAUL_STA_CAPABILITY_QUERY_MESSAGE, dst_mac=" << dst_mac;
    if (!cmdu_tx.create(0, ieee1905_1::eMessageType::BACKHAUL_STA_CAPABILITY_QUERY_MESSAGE)) {
        LOG(ERROR) << "Failed building BACKHAUL_STA_CAPABILITY_QUERY_MESSAGE ! ";
        return false;
    }

    return son_actions::send_cmdu_to_agent(dst_mac, cmdu_tx, database);
}

bool agent_monitoring_task::send_prioritization(const Agent &agent)
{
    int64_t activeRule{-1};
    uint8_t precedence{0};
    for (const auto &rule : agent.service_prioritization.rules) {
        if (rule.second.bits_field2.always_match) {
            if (rule.second.precedence >= precedence) {
                precedence = rule.second.precedence;
                activeRule = rule.first;
            }
        }
    }

    const auto descriptors = database.get_controller_qm_descriptors(agent.al_mac);
    const bool should_include_service_prioritization_rule =
        (activeRule >= 0) && (agent.max_prioritization_rules > 0) && agent.prioritization_support;

    if (!should_include_service_prioritization_rule && descriptors.empty()) {
        return true;
    }

    if (!cmdu_tx.create(0, ieee1905_1::eMessageType::SERVICE_PRIORITIZATION_REQUEST_MESSAGE)) {
        LOG(ERROR) << "Failed creating Service Prioritization request message";
        return false;
    }

    if (should_include_service_prioritization_rule) {
        auto priorityRequest = cmdu_tx.addClass<wfa_map::tlvServicePrioritizationRule>();
        if (!priorityRequest) {
            LOG(ERROR) << "Failed adding Service Prioritization Rule TLV";
            return false;
        }

        priorityRequest->rule_params() = agent.service_prioritization.rules.at(activeRule);
        priorityRequest->rule_params().bits_field1.add_remove = 1;

        constexpr uint8_t USE_DSCP{0x08};
        if (priorityRequest->rule_params().output == USE_DSCP) {

            //TODO add DSCP map if exists (PPM 2386)
        }
    }

    for (const auto &descriptor : descriptors) {
        auto descriptor_tlv = cmdu_tx.addClass<wfa_map::tlvQoSManagementDescriptor>();
        if (!descriptor_tlv) {
            LOG(ERROR) << "Failed adding QoS Management Descriptor TLV";
            return false;
        }

        const auto descriptor_bytes = beerocks::string_utils::hex_to_bytes<std::vector<uint8_t>>(
            descriptor.descriptor_element);
        if (descriptor_bytes.empty() && !descriptor.descriptor_element.empty()) {
            LOG(ERROR) << "Failed converting descriptor hex string for client "
                       << descriptor.client_mac;
            return false;
        }

        descriptor_tlv->qmid()       = descriptor.qmid;
        descriptor_tlv->bssid()      = descriptor.bssid;
        descriptor_tlv->client_mac() = descriptor.client_mac;
        if (!descriptor_tlv->set_descriptor_element(descriptor_bytes.data(),
                                                    descriptor_bytes.size())) {
            LOG(ERROR) << "Failed setting descriptor element for client " << descriptor.client_mac;
            return false;
        }
    }

    if (!son_actions::send_cmdu_to_agent(agent.al_mac, cmdu_tx, database)) {
        return false;
    }

    if (!database.clear_transient_controller_qm_descriptors(agent.al_mac)) {
        LOG(ERROR) << "Failed clearing transient QoS management descriptors for agent "
                   << agent.al_mac;
        return false;
    }

    return true;
}

bool agent_monitoring_task::send_qos_management_settings(const Agent &agent)
{
    const auto settings_list = database.get_bss_qos_management_settings(agent.al_mac);
    for (const auto &entry : settings_list) {
        if (!entry.second.valid) {
            continue;
        }

        auto bss = database.get_bss(entry.first, agent.al_mac);
        if (!bss) {
            LOG(WARNING) << "Skipping stale QoS management settings for unknown BSS "
                         << entry.first;
            continue;
        }

        auto request = message_com::create_vs_message<
            beerocks_message::cACTION_CONTROL_BSS_SET_QOS_MANAGEMENT_REQUEST>(cmdu_tx);
        if (!request) {
            LOG(ERROR) << "Failed building ACTION_CONTROL_BSS_SET_QOS_MANAGEMENT_REQUEST";
            return false;
        }

        request->bssid()       = entry.first;
        request->mscs_enable() = entry.second.mscs_enable;
        request->scs_enable()  = entry.second.scs_enable;

        if (!son_actions::send_cmdu_to_agent(agent.al_mac, cmdu_tx, database,
                                             tlvf::mac_to_string(bss->radio.radio_uid))) {
            LOG(ERROR) << "Failed sending QoS management settings to agent " << agent.al_mac
                       << " for BSS " << entry.first;
            return false;
        }
    }

    return true;
}

bool agent_monitoring_task::send_tlv_empty_channel_selection_request(
    const sMacAddr &dst_mac, ieee1905_1::CmduMessageTx &cmdu_tx)
{
    if (!cmdu_tx.create(0, ieee1905_1::eMessageType::CHANNEL_SELECTION_REQUEST_MESSAGE)) {
        LOG(ERROR) << "Failed building CHANNEL_SELECTION_REQUEST_MESSAGE ! ";
        return false;
    }
    return son_actions::send_cmdu_to_agent(dst_mac, cmdu_tx, database);
}

bool agent_monitoring_task::add_profile_2default_802q_settings_tlv(
    db &database, ieee1905_1::CmduMessageTx &cmdu_tx, const sMacAddr &al_mac)
{
    const auto default_8021q_config = database.get_default_8021q_setting(al_mac);

    return add_default_8021q_settings_tlv(database, cmdu_tx, al_mac, default_8021q_config);
}

void agent_monitoring_task::dm_add_sta_to_agent_connected_event(
    const std::string &obj_path, const sMacAddr &bssid,
    std::shared_ptr<wfa_map::tlvAssociatedClients> &assoc_client_tlv)
{
    auto ambiorix_dm = database.get_ambiorix_obj();

    if (!ambiorix_dm) {
        LOG(ERROR) << "Failed to get Ambiorix datamodel";
        return;
    }
    for (int i = 0; i < assoc_client_tlv->bss_list_length(); i++) {
        auto bss = std::get<1>(assoc_client_tlv->bss_list(i));

        if (bssid == bss.bssid()) {
            for (int j = 0; j < bss.clients_associated_list_length(); j++) {
                auto sta      = std::get<1>(bss.clients_associated_list(j));
                auto sta_path = ambiorix_dm->add_instance(obj_path + ".STA");

                if (sta_path.empty() && NBAPI_ON) {
                    LOG(ERROR) << "Failed to add " << obj_path << ".STA, mac: " << sta.mac();
                    return;
                }
                ambiorix_dm->set_current_time(sta_path);
                ambiorix_dm->set(sta_path, "MACAddress", sta.mac());
                ambiorix_dm->set(sta_path, "LastConnectTime",
                                 sta.time_since_last_association_sec());
            }
            return;
        }
    }
}

std::string agent_monitoring_task::dm_add_agent_connected_event(
    const sMacAddr &agent_mac, std::shared_ptr<wfa_map::tlvApOperationalBSS> &ap_op_bss_tlv,
    ieee1905_1::CmduMessageRx &cmdu_rx)
{
    auto ambiorix_dm = database.get_ambiorix_obj();

    if (!ambiorix_dm) {
        LOG(ERROR) << "Failed to get Ambiorix datamodel";
        return {};
    }

    auto tlv_assoc_client = cmdu_rx.getClass<wfa_map::tlvAssociatedClients>();

    if (!tlv_assoc_client) {
        LOG(DEBUG) << "getClass tlvAssociatedClients failed";
    }

    std::string agent_connected_event_path =
        CONTROLLER_ROOT_DM ".AgentConnectedEvent.AgentConnected";
    std::string agent_connected_path = ambiorix_dm->add_instance(agent_connected_event_path);

    if (agent_connected_path.empty() && NBAPI_ON) {
        LOG(ERROR) << "Failed to add " << agent_connected_event_path << ", mac: " << agent_mac;
        return {};
    }

    ambiorix_dm->set(agent_connected_path, "ID", agent_mac);
    ambiorix_dm->set_current_time(agent_connected_path);
    for (int i = 0; i < ap_op_bss_tlv->radio_list_length(); i++) {
        auto radio      = std::get<1>(ap_op_bss_tlv->radio_list(i));
        auto radio_path = ambiorix_dm->add_instance(agent_connected_path + ".Radio");

        if (radio_path.empty() && NBAPI_ON) {
            LOG(ERROR) << "Failed to add " << agent_connected_path
                       << ".Radio, mac: " << radio.radio_uid();
            return agent_connected_path;
        }
        ambiorix_dm->set(radio_path, "ID", radio.radio_uid());
        for (int j = 0; j < radio.radio_bss_list_length(); j++) {
            auto bss      = std::get<1>(radio.radio_bss_list(j));
            auto bss_path = ambiorix_dm->add_instance(radio_path + ".BSS");

            if (bss_path.empty() && NBAPI_ON) {
                LOG(ERROR) << "Failed to add " << radio_path << ".BSS BSSID: " << bss.radio_bssid();
                return agent_connected_path;
            }
            ambiorix_dm->set(bss_path, "BSSID", bss.radio_bssid());
            ambiorix_dm->set(bss_path, "SSID", bss.ssid_str());
            if (tlv_assoc_client) {
                dm_add_sta_to_agent_connected_event(bss_path, bss.radio_bssid(), tlv_assoc_client);
            }
        }
    }
    return agent_connected_path;
}

bool agent_monitoring_task::dm_add_neighbor_to_agent_connected_event(
    const std::string &event_path, ieee1905_1::CmduMessageRx &cmdu_rx)
{
    auto ambiorix_dm = database.get_ambiorix_obj();

    if (!ambiorix_dm) {
        LOG(ERROR) << "Failed to get Ambiorix datamodel";
        return {};
    }

    auto tlv1905NeighborDeviceList = cmdu_rx.getClassList<ieee1905_1::tlv1905NeighborDevice>();
    for (const auto &tlv1905NeighborDevice : tlv1905NeighborDeviceList) {
        if (!tlv1905NeighborDevice) {
            LOG(ERROR) << "getClassList<ieee1905_1::tlv1905NeighborDevice> failed";
            return false;
        }
        auto device_count = tlv1905NeighborDevice->mac_al_1905_device_length() /
                            sizeof(ieee1905_1::tlv1905NeighborDevice::sMacAl1905Device);
        for (size_t i = 0; i < device_count; i++) {
            const auto neighbor_al_mac_tuple = tlv1905NeighborDevice->mac_al_1905_device(i);

            if (!std::get<0>(neighbor_al_mac_tuple)) {
                LOG(ERROR) << "Failed to get al_mac element.";
                return false;
            }

            auto &neighbor_mac = std::get<1>(neighbor_al_mac_tuple).mac;
            auto neighbor_path = ambiorix_dm->add_instance(event_path + ".Neighbor");

            if (neighbor_path.empty() && NBAPI_ON) {
                LOG(ERROR) << "Failed to add " << event_path << ".Neighbor";
                return false;
            }
            if (!ambiorix_dm->set(neighbor_path, "ID", neighbor_mac)) {
                LOG(ERROR) << "Failed to set ID for : " << neighbor_path;
                return false;
            }
        }
    }
    return true;
}

void agent_monitoring_task::save_bss_statistics(ieee1905_1::CmduMessageRx &cmdu_rx)
{
    for (auto ap_extended_metric_tlv : cmdu_rx.getClassList<wfa_map::tlvApExtendedMetrics>()) {
        auto bss_stats = std::make_shared<sBssStats>();

        bss_stats->unicast_bytes_sent       = ap_extended_metric_tlv->unicast_bytes_sent();
        bss_stats->unicast_bytes_received   = ap_extended_metric_tlv->unicast_bytes_received();
        bss_stats->multicast_bytes_sent     = ap_extended_metric_tlv->multicast_bytes_sent();
        bss_stats->multicast_bytes_received = ap_extended_metric_tlv->multicast_bytes_received();
        bss_stats->broadcast_bytes_sent     = ap_extended_metric_tlv->broadcast_bytes_sent();
        bss_stats->broadcast_bytes_received = ap_extended_metric_tlv->broadcast_bytes_received();
        m_bss_stats[ap_extended_metric_tlv->bssid()] = bss_stats;
    }
}

void agent_monitoring_task::save_radio_statistics(const sMacAddr &src_mac,
                                                  ieee1905_1::CmduMessageRx &cmdu_rx)
{
    auto radio_metrics_tlv = cmdu_rx.getClass<wfa_map::tlvProfile2RadioMetrics>();
    auto agent             = database.m_agents.get(src_mac);

    if (!agent) {
        LOG(ERROR) << "Agent with mac is not found in database mac=" << src_mac;
        return;
    }
    if (!radio_metrics_tlv) {
        if (agent->profile >
            wfa_map::tlvProfile2MultiApProfile::eMultiApProfile::MULTIAP_PROFILE_1) {
            LOG(DEBUG) << "Agent " << src_mac << " has profile " << agent->profile
                       << ", it should have included Profile2 Radio Metrics!";
        }
        return;
    }

    auto radio_stats = std::make_shared<sRadioStats>();

    radio_stats->noise                            = radio_metrics_tlv->noise();
    radio_stats->transmit                         = radio_metrics_tlv->transmit();
    radio_stats->receive_self                     = radio_metrics_tlv->receive_self();
    radio_stats->receive_other                    = radio_metrics_tlv->receive_other();
    radio_stats->utilization                      = 0; // TO DO: PPM-1136
    m_radio_stats[radio_metrics_tlv->radio_uid()] = radio_stats;
}

bool agent_monitoring_task::dm_add_agent_disconnected_event(const sMacAddr &agent_mac)
{
    if (!database.dm_check_objects_limit(m_disconnected, MAX_EVENT_HISTORY_SIZE)) {
        LOG(ERROR) << "Failed to remove overflow AgentDisconnectedEvent objects.";
        return false;
    }

    auto ambiorix_dm = database.get_ambiorix_obj();

    if (!ambiorix_dm) {
        LOG(ERROR) << "ambiorix_dm is nullptr";
        return false;
    }

    std::string agent_discon_event_path =
        CONTROLLER_ROOT_DM ".AgentDisconnectedEvent.AgentDisconnected";
    std::string agent_discon_path = ambiorix_dm->add_instance(agent_discon_event_path);

    if (agent_discon_path.empty()) {
        LOG(ERROR) << "Failed to add " << agent_discon_event_path << " for mac: " << agent_mac;
        return false;
    }
    m_disconnected.push(agent_discon_path);
    if (!ambiorix_dm->set(agent_discon_path, "ID", agent_mac)) {
        LOG(ERROR) << "Failed to set " << agent_discon_path << "ID";
        return false;
    }
    if (!dm_set_agent_disconnected_event_params(agent_discon_path, agent_mac)) {
        return false;
    }
    return true;
}

bool agent_monitoring_task::dm_set_agent_disconnected_event_params(
    const std::string &agent_discon_path, const sMacAddr &agent_mac)
{
    bool ok          = true;
    auto ambiorix_dm = database.get_ambiorix_obj();

    if (!ambiorix_dm) {
        LOG(ERROR) << "ambiorix_dm is nullptr";
        return false;
    }

    auto agent = database.m_agents.get(agent_mac);

    if (!agent) {
        LOG(ERROR) << "Agent with mac is not found in database mac=" << agent_mac;
        return false;
    }
    for (const auto &radio : agent->radios) {

        auto radio_path = ambiorix_dm->add_instance(agent_discon_path + ".Radio");

        if (radio_path.empty() && NBAPI_ON) {
            LOG(ERROR) << "Failed to add " << agent_discon_path + ".Radio"
                       << ". MAC: " << radio.first;
            return false;
        }
        ok &= ambiorix_dm->set(radio_path, "ID", radio.first);
        auto radio_stats = m_radio_stats.get(radio.first);

        if (radio_stats) {
            ok &= ambiorix_dm->set(radio_path, "Utilization", radio_stats->utilization);
            ok &= ambiorix_dm->set(radio_path, "Transmit", radio_stats->transmit);
            ok &= ambiorix_dm->set(radio_path, "ReceiveSelf", radio_stats->receive_self);
            ok &= ambiorix_dm->set(radio_path, "ReceiveOther", radio_stats->receive_other);
            ok &= ambiorix_dm->set(radio_path, "Noise", radio_stats->noise);
            if (!ok) {
                LOG(ERROR) << "Failed to set parameter for " << radio_path;
                return false;
            }
        }
        for (const auto &bss : radio.second->bsses) {

            auto bss_path = ambiorix_dm->add_instance(radio_path + ".BSS");

            if (bss_path.empty() && NBAPI_ON) {
                LOG(ERROR) << "Failed to add " << radio_path + ".BSS"
                           << ". BSSID: " << bss.first;
                return false;
            }
            ok &= ambiorix_dm->set(bss_path, "BSSID", bss.first);
            auto bss_stats = m_bss_stats.get(bss.first);

            if (bss_stats) {
                ok &= ambiorix_dm->set(bss_path, "UnicastBytesSent", bss_stats->unicast_bytes_sent);
                ok &= ambiorix_dm->set(bss_path, "UnicastBytesReceived",
                                       bss_stats->unicast_bytes_received);
                ok &= ambiorix_dm->set(bss_path, "MulticastBytesSent",
                                       bss_stats->multicast_bytes_sent);
                ok &= ambiorix_dm->set(bss_path, "MulticastBytesReceived",
                                       bss_stats->multicast_bytes_received);
                ok &= ambiorix_dm->set(bss_path, "BroadcastBytesSent",
                                       bss_stats->broadcast_bytes_sent);
                ok &= ambiorix_dm->set(bss_path, "BroadcastBytesReceived",
                                       bss_stats->broadcast_bytes_received);
                if (!ok) {
                    LOG(ERROR) << "Failed to set parameter for " << bss_path;
                    return false;
                }
            }
            for (const auto &sta : bss.second->connected_stations) {

                auto sta_path = ambiorix_dm->add_instance(bss_path + ".STA");

                if (sta_path.empty() && NBAPI_ON) {
                    LOG(ERROR) << "Failed to add " << bss_path + ".STA"
                               << ". MAC: " << sta.first;
                    return false;
                }
                if (!ambiorix_dm->set(sta_path, "MACAddress", sta.first)) {
                    LOG(ERROR) << "Failed to set MACAddress for " << sta_path;
                    return false;
                }
            }
        }
    }

    auto neighbors = database.get_1905_1_neighbors(agent_mac);

    for (const auto &neighbor : neighbors) {
        auto neighbor_path = ambiorix_dm->add_instance(agent_discon_path + ".Neighbor");

        if (neighbor_path.empty() && NBAPI_ON) {
            LOG(ERROR) << "Failed to add " << agent_discon_path + ".Neighbor"
                       << ". MAC: " << neighbor;
            return false;
        }
        ok &= ambiorix_dm->set(neighbor_path, "ID", neighbor);
    }
    if (!ok) {
        LOG(ERROR) << "Failed to set some of parameter for " << agent_discon_path;
    }
    return ok;
}
