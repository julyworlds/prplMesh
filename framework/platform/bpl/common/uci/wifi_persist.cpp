/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#include "wifi_persist.h"

#include <algorithm>
#include <set>

namespace beerocks {
namespace bpl {
namespace wifi_persist {

namespace {

// WSC authentication and encryption type bits.
constexpr uint16_t AUTH_WPAPSK  = 0x0002;
constexpr uint16_t AUTH_WPA2PSK = 0x0020;
constexpr uint16_t AUTH_SAE     = 0x0040;
constexpr uint16_t ENCR_TKIP    = 0x0004;
constexpr uint16_t ENCR_AES     = 0x0008;

std::string option(const sSection &section, const std::string &name)
{
    auto it = section.options.find(name);
    return it == section.options.end() ? std::string() : it->second;
}

bool is_ap_of(const sSection &section, const std::string &device)
{
    return option(section, "device") == device && option(section, "mode") == "ap";
}

bool is_managed(const sSection &section) { return option(section, MANAGED_OPTION) == "1"; }

/** Whether a section's hostapd_bss_options set the key of "key=value". */
bool has_bss_option(const sSection &section, const std::string &setting)
{
    auto key        = setting.substr(0, setting.find('=') + 1);
    auto sets_key   = [&](const std::string &value) { return value.compare(0, key.size(), key) == 0; };
    auto list       = section.lists.find(BSS_OPTIONS_LIST);
    if (list != section.lists.end() &&
        std::any_of(list->second.begin(), list->second.end(), sets_key)) {
        return true;
    }
    // A single value may also be written as a plain option.
    return sets_key(option(section, BSS_OPTIONS_LIST));
}

/** Lets hostapd hand the (re)association requests to the agent. */
constexpr char NOTIFY_MGMT_FRAMES[] = "notify_mgmt_frames=1";

} // namespace

std::string uci_encryption(uint16_t auth, uint16_t encryption)
{
    bool sae  = auth & AUTH_SAE;
    bool psk2 = auth & AUTH_WPA2PSK;
    bool psk  = auth & AUTH_WPAPSK;
    if (sae && psk2) {
        return "sae-mixed";
    }
    if (sae) {
        return "sae";
    }
    std::string cipher;
    if ((encryption & ENCR_AES) && (encryption & ENCR_TKIP)) {
        cipher = "+tkip+ccmp";
    } else if (encryption & ENCR_TKIP) {
        cipher = "+tkip";
    } else {
        cipher = "+ccmp";
    }
    if (psk2 && psk) {
        return "psk-mixed" + cipher;
    }
    if (psk2) {
        return "psk2" + cipher;
    }
    if (psk) {
        return "psk" + cipher;
    }
    return "none";
}

sPlan plan(const std::string &device, const std::vector<sSection> &sections,
           const std::vector<sBss> &networks, const std::string &default_network,
           const std::string &radio_ifname)
{
    sPlan result;

    // The section of the interface the agent attaches to the radio through.
    const sSection *radio_section = nullptr;
    for (const auto &section : sections) {
        if (!radio_ifname.empty() && is_ap_of(section, device) &&
            option(section, "ifname") == radio_ifname) {
            radio_section = &section;
            break;
        }
    }

    // The backhaul network of the radio, handed out by its fronthaul
    // networks so this extender can onboard further extenders with WPS.
    const sBss *backhaul = nullptr;
    for (const auto &bss : networks) {
        if (!bss.teardown && bss.backhaul && !bss.fronthaul) {
            backhaul = &bss;
            break;
        }
    }

    std::set<std::string> used;
    std::set<std::string> names;
    for (const auto &section : sections) {
        names.insert(section.name);
    }
    std::map<std::string, const sSection *> by_name;
    for (const auto &section : sections) {
        by_name[section.name] = &section;
    }

    auto desire = [&](const std::string &name, const std::map<std::string, std::string> &want) {
        auto existing = by_name.find(name);
        std::map<std::string, std::string> changes;
        for (const auto &opt : want) {
            std::string current =
                existing == by_name.end() ? std::string() : option(*existing->second, opt.first);
            if (current != opt.second) {
                changes[opt.first] = opt.second;
            }
        }
        if (!changes.empty()) {
            result.set[name].insert(changes.begin(), changes.end());
        }
    };

    for (const auto &bss : networks) {
        if (bss.teardown) {
            continue; // its section is disabled below, unless another network takes it
        }

        // Same SSID first, then a section prplMesh manages, else a new one.
        const sSection *target = nullptr;
        for (const auto &section : sections) {
            if (is_ap_of(section, device) && !used.count(section.name) &&
                option(section, "ssid") == bss.ssid) {
                target = &section;
                break;
            }
        }
        if (!target && radio_section && !used.count(radio_section->name)) {
            target = radio_section;
        }
        if (!target) {
            for (const auto &section : sections) {
                if (is_ap_of(section, device) && !used.count(section.name) &&
                    is_managed(section)) {
                    target = &section;
                    break;
                }
            }
        }
        std::string name;
        std::string network = default_network;
        if (target) {
            name = target->name;
            if (!option(*target, "network").empty()) {
                network = option(*target, "network");
            }
        } else {
            for (int n = 0;; n++) {
                name = "pm_" + device + "_" + std::to_string(n);
                if (!names.count(name)) {
                    break;
                }
            }
            names.insert(name);
            result.add.push_back(name);
        }
        used.insert(name);

        std::string encryption = uci_encryption(bss.auth, bss.encryption);
        std::map<std::string, std::string> want = {
            {"device", device},
            {"mode", "ap"},
            {"network", network},
            {"ssid", bss.ssid},
            {"encryption", encryption},
            {"key", encryption == "none" ? std::string() : bss.key},
            {"hidden", bss.hidden ? "1" : ""},
            {"disabled", ""},
            {MANAGED_OPTION, "1"},
        };
        if (bss.backhaul) {
            want["multi_ap"] = bss.fronthaul ? "3" : "1";
            want["wds"]      = "1";
        } else {
            want["multi_ap"] = "2";
            want["wds"]      = "";
        }
        if (bss.fronthaul) {
            want["ieee80211k"]     = "1";
            want["bss_transition"] = "1";
            bool onboarding        = backhaul && !bss.backhaul;
            want["multi_ap_backhaul_ssid"] = onboarding ? backhaul->ssid : "";
            want["multi_ap_backhaul_key"]  = onboarding ? backhaul->key : "";
            want["wps_pushbutton"]         = onboarding ? "1" : "";
        }
        desire(name, want);

        auto existing = by_name.find(name);
        if (existing == by_name.end() || !has_bss_option(*existing->second, NOTIFY_MGMT_FRAMES)) {
            result.append[name][BSS_OPTIONS_LIST].push_back(NOTIFY_MGMT_FRAMES);
        }
    }

    // Managed sections no network went to: disabled (kept for next time),
    // except the radio's: the agent couldn't attach to the radio any more.
    for (const auto &section : sections) {
        if (!is_ap_of(section, device) || !is_managed(section) || used.count(section.name)) {
            continue;
        }
        if (&section == radio_section) {
            desire(section.name, {{"disabled", ""}});
        } else {
            desire(section.name, {{"disabled", "1"}});
        }
    }

    return result;
}

} // namespace wifi_persist
} // namespace bpl
} // namespace beerocks
