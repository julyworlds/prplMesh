/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _BPL_WIFI_PERSIST_H_
#define _BPL_WIFI_PERSIST_H_

#include <cstdint>
#include <map>
#include <string>
#include <vector>

/**
 * The networks an agent receives from the controller (AP-Autoconfiguration
 * WSC M2) are applied to hostapd directly, which OpenWrt regenerates from
 * /etc/config/wireless on every WiFi reload. An OpenWrt extender (agent only)
 * keeps them in /etc/config/wireless instead: this plans the changes to the
 * wifi-iface sections of a radio, without touching UCI, so it can be tested.
 */
namespace beerocks {
namespace bpl {
namespace wifi_persist {

/** A network from the controller (one M2). */
struct sBss {
    std::string ssid;
    std::string key;
    uint16_t auth       = 0; // WSC authentication type bits
    uint16_t encryption = 0; // WSC encryption type bits
    bool hidden         = false;
    bool fronthaul      = false;
    bool backhaul       = false;
    bool teardown       = false;
};

/** A wifi-iface section (options as UCI strings, list options as their values). */
struct sSection {
    std::string name;
    std::map<std::string, std::string> options;
    std::map<std::string, std::vector<std::string>> lists;
};

/** Changes to the wireless configuration. */
struct sPlan {
    /** Sections to create (named, type wifi-iface), before setting them. */
    std::vector<std::string> add;
    /** Options to set per section; an empty value removes the option. */
    std::map<std::string, std::map<std::string, std::string>> set;
    /** Values to append per section to list options (e.g. hostapd_bss_options). */
    std::map<std::string, std::map<std::string, std::vector<std::string>>> append;
    /** Whether anything changes. */
    bool changed() const { return !add.empty() || !set.empty() || !append.empty(); }
};

/** List option with the extra hostapd settings of a network. */
constexpr const char *BSS_OPTIONS_LIST = "hostapd_bss_options";

/** Option marking the sections prplMesh manages. */
constexpr const char *MANAGED_OPTION = "prplmesh";

/** UCI encryption ("psk2+ccmp", "sae-mixed", "sae", "none"...) of WSC types. */
std::string uci_encryption(uint16_t auth, uint16_t encryption);

/**
 * Plan the wireless configuration of a radio for the networks received.
 *
 * Each network goes to the AP section of the radio with the same SSID, else
 * to a section prplMesh manages, else to a new one ("pm_<device>_<n>").
 * Managed sections left over are disabled, except the one of the radio's
 * interface (@a radio_ifname): the agent attaches to the radio through it,
 * and without it would never receive the networks that enable it again. It
 * is tried first for a network, and kept (enabled) when none goes to it. The
 * user's other networks are never touched. Every network gets management frame notifications, which
 * the agent needs to read the capabilities (802.11k/v...) of the stations
 * associating to it. Fronthaul networks get 802.11k/v, and when a backhaul
 * network is configured, its credentials and WPS so the extender can onboard
 * further extenders. Only real changes end up in the plan.
 *
 * @param device The radio (wifi-device section name).
 * @param sections All wifi-iface sections, in order.
 * @param networks The networks received for this radio.
 * @param default_network Network (bridge) of new sections, e.g. "lan".
 * @param radio_ifname Interface of the radio the agent attaches to (the
 * prplmesh hostap_iface, e.g. "pm-radio1-ap"), empty if none.
 */
sPlan plan(const std::string &device, const std::vector<sSection> &sections,
           const std::vector<sBss> &networks, const std::string &default_network,
           const std::string &radio_ifname = std::string());

} // namespace wifi_persist
} // namespace bpl
} // namespace beerocks

#endif // _BPL_WIFI_PERSIST_H_
