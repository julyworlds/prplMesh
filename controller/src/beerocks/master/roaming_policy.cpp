/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#include "roaming_policy.h"

#include <algorithm>
#include <cstdlib>
#include <deque>
#include <cmath>
#include <set>

namespace son {
namespace roaming {

const char *to_string(eDecision decision)
{
    switch (decision) {
    case eDecision::IGNORE_BACKHAUL:
        return "backhaul station, not a client";
    case eDecision::ABOVE_THRESHOLD:
        return "above the roaming threshold";
    case eDecision::AGENT_STEERS:
        return "steered by its agent";
    case eDecision::NO_11V:
        return "does not support 11v, leaving it alone";
    case eDecision::UNKNOWN_11V:
        return "11v support unknown on an agent that would disconnect it, leaving it alone";
    case eDecision::CONFIRMING:
        return "below the threshold once, waiting for another report";
    case eDecision::SETTLING:
        return "just arrived at its access point, waiting before evaluating it";
    case eDecision::AGENT_CANNOT_STEER:
        return "its agent doesn't send BSS transition requests and disconnecting is off";
    case eDecision::NO_MEASUREMENT:
        return "nothing to compare the access points with, leaving it alone";
    case eDecision::COOLDOWN:
        return "evaluated recently";
    case eDecision::EVALUATE:
        return "evaluating";
    case eDecision::SUGGEST:
        return "nothing can measure it, suggesting another access point (11v)";
    case eDecision::SUGGESTION_DECLINED:
        return "declined a suggestion recently, waiting";
    }
    return "?";
}

eSupport beacon_report_support(bool rrm_unknown, bool rrm, bool beacon_active,
                               bool beacon_passive, bool beacon_table)
{
    if (rrm_unknown) {
        return eSupport::UNKNOWN;
    }
    return rrm && (beacon_active || beacon_passive || beacon_table) ? eSupport::YES
                                                                     : eSupport::NO;
}

uint8_t beacon_measurement_mode(bool beacon_active, bool beacon_passive, bool beacon_table)
{
    if (!beacon_active && !beacon_passive && beacon_table) {
        return BEACON_MODE_TABLE;
    }
    if (!beacon_active && beacon_passive) {
        return BEACON_MODE_PASSIVE;
    }
    return BEACON_MODE_ACTIVE;
}

bool place_reported_station(const sReportedStation &station)
{
    if (!station.reported_by_owner) {
        return false;
    }
    if (!station.known) {
        // prplMesh agents send association events for every client that
        // completes its connection: one they only list in their metrics
        // (associated, but its WPA handshake never finished) isn't connected.
        return !station.reporter_is_prplmesh;
    }
    if (station.on_reported_bss || station.reporter_is_prplmesh) {
        return false;
    }
    return !station.connected || !station.parent_is_prplmesh;
}

eDecision decide(const sStation &station)
{
    if (station.backhaul_sta) {
        return eDecision::IGNORE_BACKHAUL;
    }
    if (!station.threshold_dbm || station.rssi_dbm >= station.threshold_dbm) {
        return eDecision::ABOVE_THRESHOLD;
    }
    if (!station.host_is_prplmesh &&
        station.host_agent_steering != AGENT_STEERING_DISALLOWED) {
        return eDecision::AGENT_STEERS;
    }
    switch (steer_method(station.btm, station.host_is_prplmesh, station.allow_disconnect,
                         station.host_btm_usable)) {
    case eSteerMethod::NONE:
        if (station.btm == eSupport::NO) {
            return eDecision::NO_11V;
        }
        if (!station.host_btm_usable) {
            return eDecision::AGENT_CANNOT_STEER;
        }
        return eDecision::UNKNOWN_11V;
    default:
        break;
    }

    // Measurements of the other access points: 11k from the client (relayed
    // by its agent, the EasyMesh Beacon Metrics Query for agents that aren't
    // prplMesh) until it turns out it never answers, or the prplMesh agents
    // measuring the client themselves.
    bool measurable = choose_measurement(station.beacon_report, station.beacon_report_unresponsive,
                                         station.host_beacon_usable,
                                         station.cross_measurement) != eMeasurement::NONE;
    // Without a measurement, a client known to support 802.11v can still be
    // told about the other access points: it decides itself.
    bool can_suggest = station.btm == eSupport::YES &&
                       steer_method(station.btm, station.host_is_prplmesh, false,
                                    station.host_btm_usable) == eSteerMethod::BTM;
    if (!measurable && !can_suggest) {
        return eDecision::NO_MEASUREMENT;
    }
    if (station.samples_below < MIN_SAMPLES_BELOW) {
        return eDecision::CONFIRMING;
    }
    if (station.reports_on_bss < MIN_REPORTS_ON_BSS) {
        return eDecision::SETTLING;
    }
    if (station.cooldown) {
        return eDecision::COOLDOWN;
    }
    if (!measurable) {
        return station.suggestion_allowed ? eDecision::SUGGEST : eDecision::SUGGESTION_DECLINED;
    }
    return eDecision::EVALUATE;
}

bool standard_unassoc_candidate(bool agent_is_prplmesh, bool advertises_on_channel,
                                int radio_channel, int client_channel, bool learned_usable)
{
    return !agent_is_prplmesh && advertises_on_channel && radio_channel > 0 &&
           radio_channel == client_channel && learned_usable;
}

bool compare_candidates_by_signal(bool prefer_signal_strength, bool rssi_from_link_metrics,
                                  bool below_mesh_threshold)
{
    return prefer_signal_strength || rssi_from_link_metrics || below_mesh_threshold;
}

bool link_metric_rssi_dbm(uint8_t raw, bool reporter_is_prplmesh, int &dbm)
{
    if (reporter_is_prplmesh) {
        dbm = int8_t(raw);
        return dbm < 0 && dbm > -128;
    }
    if (raw == 0 || raw > 220) { // RCPI 255: not available
        return false;
    }
    dbm = raw / 2 - 110;
    return true;
}

bool downlink_correction_db(int current_hears_candidate, int candidate_hears_current,
                            int &correction)
{
    int difference = current_hears_candidate - candidate_hears_current;
    if (difference > MAX_LINK_ASYMMETRY_DB || difference < -MAX_LINK_ASYMMETRY_DB) {
        return false;
    }
    correction = difference;
    return true;
}

bool mesh_pair_link_dbm(const MeshHearing &hearing, const std::string &a, const std::string &b,
                        int &dbm)
{
    auto ab = hearing.find({a, b});
    auto ba = hearing.find({b, a});
    if (ab != hearing.end() && ba != hearing.end()) {
        dbm = std::min(ab->second, ba->second);
        return true;
    }
    if (ab != hearing.end()) {
        dbm = ab->second;
        return true;
    }
    if (ba != hearing.end()) {
        dbm = ba->second;
        return true;
    }
    return false;
}

bool mesh_strongest_link_dbm(const MeshHearing &hearing, const std::string &agent, int &dbm)
{
    std::set<std::string> neighbours;
    for (const auto &entry : hearing) {
        if (entry.first.first == agent) {
            neighbours.insert(entry.first.second);
        } else if (entry.first.second == agent) {
            neighbours.insert(entry.first.first);
        }
    }
    bool found = false;
    for (const auto &neighbour : neighbours) {
        int link;
        if (mesh_pair_link_dbm(hearing, agent, neighbour, link) && (!found || link > dbm)) {
            dbm   = link;
            found = true;
        }
    }
    return found;
}

bool mesh_downlink_correction_db(const MeshHearing &hearing, const std::string &current,
                                 const std::string &candidate, int &correction)
{
    if (current == candidate) {
        correction = 0;
        return true;
    }
    // Breadth first over links measured both ways, keeping each agent's
    // accumulated difference: hears(previous <- next) - hears(next <- previous).
    std::map<std::string, int> difference{{current, 0}};
    std::deque<std::string> queue{current};
    while (!queue.empty()) {
        auto agent = queue.front();
        queue.pop_front();
        for (const auto &entry : hearing) {
            if (entry.first.first != agent) {
                continue;
            }
            const auto &next = entry.first.second;
            auto back        = hearing.find({next, agent});
            if (back == hearing.end() || difference.count(next)) {
                continue;
            }
            difference[next] = difference[agent] + entry.second - back->second;
            if (next == candidate) {
                int total = difference[next];
                if (total > MAX_LINK_ASYMMETRY_DB || total < -MAX_LINK_ASYMMETRY_DB) {
                    return false;
                }
                correction = total;
                return true;
            }
            queue.push_back(next);
        }
    }
    return false;
}

bool candidate_through_siblings(bool backhaul_radio, bool gateway, bool serves_client_ssid)
{
    return backhaul_radio && gateway && !serves_client_ssid;
}

bool supports_band(bool advertised, bool connected_on_band)
{
    return advertised || connected_on_band;
}

eCandidateEstimate candidate_estimate(bool prefer_signal_strength, bool phy_rate_estimated,
                                      bool below_phy_rate_range)
{
    if (!prefer_signal_strength && phy_rate_estimated) {
        return eCandidateEstimate::PHY_RATE;
    }
    if (prefer_signal_strength || below_phy_rate_range) {
        return eCandidateEstimate::SIGNAL;
    }
    return eCandidateEstimate::SKIP;
}

bool rssi_from_link_metrics(bool host_is_prplmesh, bool client_ip_known)
{
    return !host_is_prplmesh || !client_ip_known;
}

int suggestion_wait_minutes(int declined)
{
    if (declined <= 0) {
        return 0;
    }
    if (declined >= 4) {
        return 240;
    }
    return 30 << (declined - 1);
}

bool suggestion_allowed(const sSuggestions &history, int rssi_dbm,
                        std::chrono::steady_clock::time_point now)
{
    if (history.declined <= 0) {
        return true;
    }
    if (rssi_dbm <= history.rssi_dbm - SUGGEST_RSSI_DROP_DB) {
        return true;
    }
    return now - history.last >= std::chrono::minutes(suggestion_wait_minutes(history.declined));
}

void suggestion_sent(sSuggestions &history, int rssi_dbm, std::chrono::steady_clock::time_point now)
{
    history.declined++;
    history.rssi_dbm = rssi_dbm;
    history.last     = now;
    history.next_target++;
}

int suggestion_target(const std::vector<bool> &same_band, int next_target)
{
    std::vector<int> order;
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < same_band.size(); i++) {
            if (same_band[i] == (pass == 0)) {
                order.push_back(int(i));
            }
        }
    }
    if (order.empty()) {
        return -1;
    }
    // Rotate among the same-band ones while there are any.
    int same = 0;
    for (bool b : same_band) {
        same += b ? 1 : 0;
    }
    int pool = same ? same : int(order.size());
    return order[(next_target < 0 ? 0 : next_target) % pool];
}

eSteerMethod steer_method(eSupport btm, bool host_is_prplmesh, bool allow_disconnect,
                          bool host_btm_usable)
{
    // prplMesh agents only send a BSS transition request, which a client
    // without 802.11v ignores: trying is harmless when support is unknown.
    // Other agents disconnect a client that doesn't support it. An agent
    // that doesn't send BSS transition requests at all can only move a
    // client by disconnecting it.
    bool btm_usable = btm == eSupport::YES || (btm == eSupport::UNKNOWN && host_is_prplmesh);
    if (btm_usable && host_btm_usable) {
        return eSteerMethod::BTM;
    }
    return allow_disconnect ? eSteerMethod::DISCONNECT : eSteerMethod::NONE;
}

eMeasurement choose_measurement(eSupport client_beacon, bool client_unresponsive,
                                bool host_beacon_usable, bool candidates_can_measure)
{
    if (client_beacon != eSupport::NO && !client_unresponsive && host_beacon_usable) {
        return eMeasurement::BEACON_REPORT;
    }
    return candidates_can_measure ? eMeasurement::CANDIDATES : eMeasurement::NONE;
}

eSupport client_beacon_support(bool probe_answered, bool probed, eSupport capabilities)
{
    if (probe_answered || capabilities == eSupport::YES) {
        return eSupport::YES;
    }
    if (capabilities == eSupport::UNKNOWN && probed) {
        return eSupport::NO;
    }
    return capabilities;
}

const char *to_string(eFeatureState state)
{
    switch (state) {
    case eFeatureState::UNKNOWN:
        return "unknown";
    case eFeatureState::WORKS:
        return "works";
    case eFeatureState::BROKEN:
        return "not working";
    }
    return "?";
}

int steer_backoff_seconds(int failed_evaluations)
{
    if (failed_evaluations <= 0) {
        return 60;
    }
    if (failed_evaluations >= STEER_MAX_ATTEMPTS) {
        return 1800;
    }
    if (failed_evaluations == 1) {
        return 180;
    }
    return 600;
}

sAgentSteering agent_steering(bool is_prplmesh, uint8_t controller_policy, uint8_t controller_rcpi,
                              int agent_mode, int agent_threshold_dbm, uint8_t mesh_rcpi)
{
    if (is_prplmesh) {
        return {controller_policy, controller_rcpi};
    }
    if (agent_mode < AGENT_STEERING_DISALLOWED || agent_mode > AGENT_STEERING_ALLOWED) {
        agent_mode = AGENT_STEERING_DISALLOWED;
    }
    uint8_t rcpi = agent_threshold_dbm ? dbm_to_rcpi(agent_threshold_dbm) : mesh_rcpi;
    return {static_cast<uint8_t>(agent_mode), rcpi};
}

uint32_t steering_disassoc_timer_ms(bool source_is_prplmesh, uint32_t configured_ms)
{
    return source_is_prplmesh ? configured_ms : 0;
}

uint8_t mesh_threshold_rcpi(const sMeshLink &link)
{
    int manual = 0;
    if (link.radio_is_24g) {
        manual = link.manual_24g_dbm
                     ? link.manual_24g_dbm
                     : (link.manual_dbm
                            ? link.manual_dbm + link.band_delta_db - link.margin_24g_db
                            : 0);
    } else {
        manual = link.manual_dbm;
    }
    if (manual) {
        return dbm_to_rcpi(std::max(-110, std::min(manual, 0)));
    }

    int threshold    = 0;
    bool link_is_24g = link.link_is_24g;
    if (!link.have_link) {
        if (link.connected_agents < 2) {
            return 0; // no other agent to roam to
        }
        if (link.configured_rcpi) {
            return link.configured_rcpi;
        }
        threshold   = MESH_ROAMING_FALLBACK_THRESHOLD_DBM;
        link_is_24g = false;
    } else {
        int margin = int(std::lround(std::abs(link.link_rssi_dbm) * link.above_link_percent / 100.0));
        threshold  = link.link_rssi_dbm + margin;
    }

    // 2.4 GHz loses less signal over the same distance.
    if (link.radio_is_24g && !link_is_24g) {
        threshold += link.band_delta_db;
    } else if (!link.radio_is_24g && link_is_24g) {
        threshold -= link.band_delta_db;
    }
    if (link.radio_is_24g) {
        threshold -= link.margin_24g_db;
    }
    threshold = std::max(MESH_ROAMING_THRESHOLD_MIN_DBM, threshold);
    threshold = std::min(threshold, 0); // RCPI tops out at 0 dBm
    return dbm_to_rcpi(threshold);
}

uint8_t op_class_20mhz(int channel)
{
    if (channel >= 1 && channel <= 13)
        return 81;
    if (channel == 14)
        return 82;
    if (channel >= 36 && channel <= 48)
        return 115;
    if (channel >= 52 && channel <= 64)
        return 118;
    if (channel >= 100 && channel <= 144)
        return 121;
    if (channel >= 149 && channel <= 161)
        return 124;
    if (channel >= 165 && channel <= 177)
        return 125;
    return 0;
}

bool is_mesh_link(bool bss_backhaul, bool station_is_bsta)
{
    return bss_backhaul && station_is_bsta;
}

bool mesh_threshold_update_needed(uint8_t current_rcpi, uint8_t wanted_rcpi)
{
    if (!wanted_rcpi) {
        return false;
    }
    return std::abs(int(wanted_rcpi) - int(current_rcpi)) >= MESH_ROAMING_THRESHOLD_HYST_RCPI;
}

bool strongest_scan_signal(const std::vector<ScanNeighbor> &heard,
                           const std::set<std::string> &bssids, int &dbm)
{
    bool found = false;
    for (const auto &neighbor : heard) {
        if (neighbor.dbm >= 0 || neighbor.dbm < -100 || !bssids.count(neighbor.bssid)) {
            continue;
        }
        if (!found || neighbor.dbm > dbm) {
            dbm   = neighbor.dbm;
            found = true;
        }
    }
    return found;
}

bool want_scan_links(int mode, const std::set<std::string> &agents, const MeshHearing &measured)
{
    if (mode == SCAN_LINKS_ALWAYS) {
        return agents.size() > 1;
    }
    if (mode != SCAN_LINKS_AUTO || agents.size() < 2) {
        return false;
    }
    for (const auto &agent : agents) {
        bool linked = false;
        for (const auto &entry : measured) {
            if (entry.first.first == agent || entry.first.second == agent) {
                linked = true;
                break;
            }
        }
        if (!linked) {
            return true;
        }
    }
    return false;
}

bool station_may_have_left(bool agent_reports_departures, bool agent_reports_link_metrics,
                           int silent_sec)
{
    // An agent that never reports link metrics gives nothing to notice the
    // silence by; one that reports departures needs no check.
    return !agent_reports_departures && agent_reports_link_metrics &&
           silent_sec >= SILENT_STATION_SEC;
}

bool btm_quick_retry(int btm_status_code, bool already_retried)
{
    return !already_retried && (btm_status_code == 6 || btm_status_code == 7);
}

std::set<std::string> downlink_ties(int current_dl,
                                    const std::map<std::string, int> &candidates_dl)
{
    std::set<std::string> ties;
    for (const auto &candidate : candidates_dl) {
        if (std::abs(candidate.second - current_dl) <= DOWNLINK_TIE_DB) {
            ties.insert(candidate.first);
        }
    }
    return ties;
}

std::string uplink_tiebreak(int current_ul, const std::map<std::string, int> &candidates_ul)
{
    constexpr int LOWEST_VALID_DBM = -100;
    if (current_ul < LOWEST_VALID_DBM || current_ul >= 0) {
        return std::string(); // nothing to compare with
    }
    std::string best;
    int best_ul = current_ul + UPLINK_TIEBREAK_MARGIN_DB - 1;
    for (const auto &candidate : candidates_ul) {
        if (candidate.second < LOWEST_VALID_DBM || candidate.second >= 0) {
            continue;
        }
        if (candidate.second > best_ul) {
            best    = candidate.first;
            best_ul = candidate.second;
        }
    }
    return best;
}

} // namespace roaming
} // namespace son
