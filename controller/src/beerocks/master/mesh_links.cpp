/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#include "mesh_links.h"
#include "db/db.h"

#include <tlvf/tlvftypes.h>

#include <set>
#include <vector>

namespace son {

namespace {

/**
 * The backhaul station of @a talker connected to a backhaul BSS of @a
 * listener: the signal the listener measures for it is how it hears the
 * talker. Found by the talker's interfaces, or as a child of the listener.
 */
bool hears_backhaul_station(const Agent &listener, const Agent &talker, int &dbm,
                            beerocks::eFreqType &band)
{
    bool found  = false;
    auto parent = talker.backhaul.parent_agent.lock();
    for (const auto &radio : listener.radios) {
        for (const auto &bss : radio.second->bsses) {
            if (!bss.second || !bss.second->backhaul) {
                continue;
            }
            for (const auto &sta_entry : bss.second->connected_stations) {
                const auto &sta = sta_entry.second;
                if (!sta || !sta->is_bSta() || !sta->stats_info ||
                    sta->stats_info->rx_rssi == beerocks::RSSI_INVALID) {
                    continue;
                }
                bool talkers = talker.interfaces.find(sta_entry.first) != talker.interfaces.end() ||
                               talker.backhaul.backhaul_interface == sta_entry.first ||
                               (parent && parent->al_mac == listener.al_mac);
                if (talkers && (!found || sta->stats_info->rx_rssi > dbm)) {
                    dbm   = sta->stats_info->rx_rssi;
                    band  = radio.second->get_band();
                    found = true;
                }
            }
        }
    }
    return found;
}

/** The listener's 1905 Receiver Link Metrics for the talker. */
bool hears_link_metrics(db &database, const Agent &listener, const Agent &talker, int &dbm,
                        beerocks::eFreqType &band)
{
    auto &link_metrics = database.get_link_metric_data_map();
    auto reporter      = link_metrics.find(listener.al_mac);
    if (reporter == link_metrics.end()) {
        return false;
    }
    auto neighbor = reporter->second.find(talker.al_mac);
    if (neighbor == reporter->second.end()) {
        return false;
    }
    bool found = false;
    for (const auto &link : neighbor->second.receiverLinkMetrics) {
        int link_dbm;
        if (!roaming::link_metric_rssi_dbm(link.link_metric_info.rssi_db, listener.is_prplmesh,
                                           link_dbm) ||
            (found && link_dbm <= dbm)) {
            continue;
        }
        dbm   = link_dbm;
        found = true;
        // The band of the radio either end of the link belongs to (a BSS).
        auto radio = database.get_radio_by_bssid(link.neighbor_interface_mac);
        if (!radio) {
            radio = database.get_radio_by_bssid(link.rc_interface_mac);
        }
        band = radio ? radio->get_band() : beerocks::FREQ_5G;
    }
    return found;
}

/** The talker's BSSs in the listener's stored channel scan results. */
bool hears_channel_scan(const Agent &listener, const Agent &talker, int &dbm,
                        beerocks::eFreqType &band)
{
    std::set<std::string> bssids;
    for (const auto &radio : talker.radios) {
        for (const auto &bss : radio.second->bsses) {
            bssids.insert(tlvf::mac_to_string(bss.first));
        }
    }
    if (bssids.empty()) {
        return false;
    }
    bool found = false;
    for (const auto &radio : listener.radios) {
        std::vector<roaming::ScanNeighbor> heard;
        for (const auto &report : radio.second->scan_report) {
            for (const auto &neighbor : report.second.neighbors) {
                heard.push_back({tlvf::mac_to_string(neighbor.bssid), neighbor.signal_strength_dBm});
            }
        }
        int radio_dbm;
        if (roaming::strongest_scan_signal(heard, bssids, radio_dbm) &&
            (!found || radio_dbm > dbm)) {
            dbm   = radio_dbm;
            band  = radio.second->get_band();
            found = true;
        }
    }
    return found;
}

} // namespace

sMeshLinks collect_mesh_links(db &database, bool with_scan)
{
    sMeshLinks links;
    auto agents = database.get_all_connected_agents();
    for (const auto &listener : agents) {
        for (const auto &talker : agents) {
            if (!listener || !talker || listener == talker) {
                continue;
            }
            int dbm;
            auto band = beerocks::FREQ_5G;
            auto key  = std::make_pair(tlvf::mac_to_string(listener->al_mac),
                                      tlvf::mac_to_string(talker->al_mac));
            if (hears_backhaul_station(*listener, *talker, dbm, band) ||
                hears_link_metrics(database, *listener, *talker, dbm, band)) {
                links.hearing[key] = dbm;
                links.band[key]    = band;
            } else if (with_scan && hears_channel_scan(*listener, *talker, dbm, band)) {
                links.hearing[key] = dbm;
                links.band[key]    = band;
                links.from_scan.insert(key);
            }
        }
    }
    return links;
}

} // namespace son
