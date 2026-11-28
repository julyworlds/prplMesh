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
    case eDecision::NO_MEASUREMENT:
        return "nothing to compare the access points with, leaving it alone";
    case eDecision::COOLDOWN:
        return "evaluated recently";
    case eDecision::EVALUATE:
        return "evaluating";
    }
    return "?";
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
    if (station.btm == eSupport::NO) {
        return eDecision::NO_11V;
    }

    // Measurements of the other access points: 11k from the client, which
    // only prplMesh agents relay (other agents ignore the Beacon Metrics
    // Query), or the prplMesh agents measuring the client themselves.
    bool beacon_report = station.host_is_prplmesh && station.beacon_report != eSupport::NO &&
                         !station.beacon_report_unresponsive;
    if (!beacon_report && !station.cross_measurement) {
        return eDecision::NO_MEASUREMENT;
    }
    if (station.cooldown) {
        return eDecision::COOLDOWN;
    }
    return eDecision::EVALUATE;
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
                     : (link.manual_dbm ? link.manual_dbm + link.band_delta_db : 0);
    } else {
        manual = link.manual_dbm;
    }
    if (manual) {
        return dbm_to_rcpi(std::max(-110, std::min(manual, 0)));
    }

    int link_rssi    = link.link_rssi_dbm;
    bool link_is_24g = link.link_is_24g;
    if (!link.have_link) {
        if (link.connected_agents < 2) {
            return 0; // no other agent to roam to
        }
        if (link.configured_rcpi) {
            return link.configured_rcpi;
        }
        link_rssi   = MESH_ROAMING_FALLBACK_LINK_DBM;
        link_is_24g = false;
    }

    int threshold = link_rssi + MESH_ROAMING_MARGIN_DB;
    // 2.4 GHz loses less signal over the same distance.
    if (link.radio_is_24g && !link_is_24g) {
        threshold += link.band_delta_db;
    } else if (!link.radio_is_24g && link_is_24g) {
        threshold -= link.band_delta_db;
    }
    threshold = std::max(MESH_ROAMING_THRESHOLD_MIN_DBM, threshold);
    threshold = std::min(threshold, 0); // RCPI tops out at 0 dBm
    return dbm_to_rcpi(threshold);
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

} // namespace roaming
} // namespace son
