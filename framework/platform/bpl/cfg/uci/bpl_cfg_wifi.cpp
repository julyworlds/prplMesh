/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2022 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#include <bpl/bpl_cfg.h>

#include "../../common/uci/bpl_uci.h"
#include "../../common/uci/wifi_persist.h"
#include "../../common/utils/utils.h"
#include "../../common/utils/utils_net.h"

#include "bpl_cfg_helper.h"
#include "bpl_cfg_uci.h"
#include "bpl_cfg_wifi_utils.h"

#include <bcl/beerocks_string_utils.h>
#include <mapf/common/logger.h>
#include <mapf/common/utils.h>

#include <sstream>
#include <utility>

using namespace mapf;

namespace beerocks {
namespace bpl {

static bool same_bss_profile(const son::wireless_utils::sBssInfoConf &lhs,
                             const son::wireless_utils::sBssInfoConf &rhs)
{
    return lhs.ssid == rhs.ssid && lhs.authentication_type == rhs.authentication_type &&
           lhs.encryption_type == rhs.encryption_type && lhs.network_key == rhs.network_key &&
           lhs.fronthaul == rhs.fronthaul && lhs.backhaul == rhs.backhaul;
}

static void
add_or_merge_bss_profile(std::list<son::wireless_utils::sBssInfoConf> &wireless_settings,
                         son::wireless_utils::sBssInfoConf configuration)
{
    for (auto &existing : wireless_settings) {
        if (!same_bss_profile(existing, configuration)) {
            continue;
        }
        existing.operating_class.splice(existing.operating_class.end(),
                                        configuration.operating_class);
        existing.operating_class.sort();
        existing.operating_class.unique();
        return;
    }
    wireless_settings.push_back(std::move(configuration));
}

static bool
bpl_cfg_get_explicit_bss_profiles(std::list<son::wireless_utils::sBssInfoConf> &wireless_settings)
{
    std::vector<std::string> sections;
    if (!uci_get_all_sections("prplmesh", "bss_profile", sections)) {
        LOG(ERROR) << "No explicit prplmesh bss_profile sections found";
        return false;
    }

    for (const auto &section_name : sections) {
        OptionsUnorderedMap options;
        if (!uci_get_section("prplmesh", "bss_profile", section_name, options)) {
            LOG(ERROR) << "Failed to read explicit BSS profile " << section_name;
            return false;
        }

        son::wireless_utils::sBssInfoConf configuration{};
        configuration.ssid        = options["ssid"];
        configuration.network_key = options["key"];
        // An absent encryption option must not silently fall back to an
        // open network; intentionally open profiles say 'none' explicitly.
        // With a password it means the default (WPA2/WPA3 mixed): web forms
        // drop options equal to their default.
        if (options["encryption"].empty()) {
            if (options["key"].empty()) {
                LOG(ERROR) << "Missing encryption in explicit BSS profile " << section_name;
                return false;
            }
            LOG(WARNING) << "No encryption in BSS profile " << section_name
                         << ", using the default sae-mixed";
            options["encryption"] = "sae-mixed";
        }
        configuration.authentication_type =
            wifi_cfg_utils::authentication_from_uci(options["encryption"]);
        configuration.encryption_type = wifi_cfg_utils::encryption_from_uci(options["encryption"]);
        configuration.fronthaul       = wifi_cfg_utils::parse_bool(options["fronthaul"], true);
        configuration.backhaul        = wifi_cfg_utils::parse_bool(options["backhaul"], false);

        std::istringstream bands(options["bands"]);
        std::string band;
        while (bands >> band) {
            if (!wifi_cfg_utils::append_operating_classes(band, configuration.operating_class)) {
                LOG(ERROR) << "Invalid band '" << band << "' in BSS profile " << section_name;
                return false;
            }
        }

        if (configuration.ssid.empty() || configuration.operating_class.empty() ||
            configuration.authentication_type == WSC::eWscAuth::WSC_AUTH_INVALID ||
            configuration.encryption_type == WSC::eWscEncr::WSC_ENCR_INVALID) {
            LOG(ERROR) << "Incomplete or invalid explicit BSS profile " << section_name;
            return false;
        }

        if (configuration.authentication_type != WSC::eWscAuth::WSC_AUTH_OPEN) {
            const std::string &key = configuration.network_key;
            bool valid_key         = key.length() >= 8 && key.length() <= 64;
            if (valid_key && key.length() == 64) {
                // 64 characters mean a raw PSK, which is hexadecimal only;
                // passphrases are limited to 8..63 characters.
                valid_key = key.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos;
            }
            if (!valid_key) {
                LOG(ERROR) << "Missing or invalid key in secured explicit BSS profile "
                           << section_name;
                return false;
            }
        }

        add_or_merge_bss_profile(wireless_settings, std::move(configuration));
    }

    return !wireless_settings.empty();
}

static bool bpl_cfg_get_bss_configuration(const std::string &section_name,
                                          son::wireless_utils::sBssInfoConf &configuration)
{
    OptionsUnorderedMap options;
    if (!uci_get_section("wireless", "wifi-iface", section_name, options)) {
        LOG(ERROR) << "Failed to get values for section " << section_name;
        return false;
    }

    // Fill in wireless credentials from option values read from UCI configuration.
    configuration.ssid = options["ssid"];

    configuration.authentication_type =
        wifi_cfg_utils::authentication_from_uci(options["encryption"]);
    configuration.encryption_type = wifi_cfg_utils::encryption_from_uci(options["encryption"]);

    configuration.network_key = options["key"];

    return true;
}

int cfg_get_all_prplmesh_wifi_interfaces(BPL_WLAN_IFACE *interfaces, int *num_of_interfaces)
{
    if (!interfaces) {
        MAPF_ERR("cfg_get_all_prplmesh_wifi_interfaces: invalid input: interfaces is NULL");
        return RETURN_ERR;
    }
    if (!num_of_interfaces) {
        MAPF_ERR("cfg_get_all_prplmesh_wifi_interfaces: invalid input: num_of_interfaces is NULL");
        return RETURN_ERR;
    }
    if (*num_of_interfaces < 1) {
        MAPF_ERR(
            "cfg_get_all_prplmesh_wifi_interfaces: invalid input: max num_of_interfaces value < 1");
        return RETURN_ERR;
    }

    std::unordered_map<std::string, std::string> hostapd_ifaces;
    if (cfg_get_prplmesh_hostapd_ifaces(hostapd_ifaces) == RETURN_ERR) {
        MAPF_DBG("cfg_get_all_prplmesh_wifi_interfaces: failed to get avaliable interfaces");
        return RETURN_ERR;
    }

    if (*num_of_interfaces < (int)hostapd_ifaces.size()) {
        MAPF_ERR("cfg_get_all_prplmesh_wifi_interfaces: invalid input: max num_of_interfaces < "
                 "number of avaliable interfaces");
        return RETURN_ERR;
    }

    int iface_idx = 0;
    for (const auto &iface_iter : hostapd_ifaces) {
        // the `first` element of iface_iter is a string structured "radioN" where N represents the
        // given interface's index
        interfaces[iface_idx].radio_num = atoi(iface_iter.first.substr(5).c_str());
        strncpy_s(interfaces[iface_idx].ifname, IFNAMSIZ, iface_iter.second.c_str(), IFNAMSIZ - 1);
        iface_idx++;
    }

    *num_of_interfaces = iface_idx;

    return RETURN_OK;
}

int cfg_get_wifi_params(const std::string &iface, struct BPL_WLAN_PARAMS *wlan_params)
{
    if (!wlan_params) {
        MAPF_ERR("cfg_get_wifi_params: invalid input: wlan_params = " << intptr_t(wlan_params));
        return RETURN_ERR;
    }

    // The UCI "disabled" setting is optional, defaults to false if not present
    bool disabled = false;
    cfg_uci_get_wireless_bool(TYPE_RADIO, iface.c_str(), "disabled", &disabled);
    wlan_params->enabled = !disabled;

    if (cfg_uci_get_wireless_bool(TYPE_RADIO, iface.c_str(), "sub_band_dfs",
                                  &wlan_params->sub_band_dfs) == RETURN_ERR) {
        // Failed to find "sub_band_dfs", set to to default value.
        wlan_params->sub_band_dfs = false;
    }

    // The UCI "channel" setting is not documented as optional, but for Intel
    // wireless (as probably for other drivers) it is. We do not want to
    // fail when wifi still works fine, so default to "auto" (0) and if
    // can't get the channel from UCI just move on.
    wlan_params->channel = 0;
    cfg_get_channel(iface, &wlan_params->channel);

    // country code
    char alpha_2[MAX_UCI_BUF_LEN] = {0};
    cfg_uci_get_wireless_from_ifname(TYPE_RADIO, iface.c_str(), "country", alpha_2);

    wlan_params->country_code[0] = alpha_2[0];
    wlan_params->country_code[1] = alpha_2[1];

    return RETURN_OK;
}

int cfg_get_wifi_universal_index(const std::string &iface, int &index)
{
    index = -1;
    return RETURN_OK;
}

bool bpl_cfg_get_wireless_settings(std::list<son::wireless_utils::sBssInfoConf> &wireless_settings)
{
    int use_explicit_profiles = 0;
    if (cfg_get_prplmesh_param_int_default("use_explicit_bss_profiles", &use_explicit_profiles,
                                           0) != RETURN_OK) {
        return false;
    }
    if (use_explicit_profiles != 0) {
        return bpl_cfg_get_explicit_bss_profiles(wireless_settings);
    }

    // Get all "wireless.wifi-iface" section names in UCI configuration
    const std::string package_name = "wireless";
    const std::string section_type = "wifi-iface";
    std::vector<std::string> sections;
    if (!uci_get_all_sections(package_name, section_type, sections)) {
        LOG(ERROR) << "Failed to get section names";
        return false;
    }

    // Read SSID and WiFi credentials from each "wireless.wifi-iface" section found.
    for (const auto &section_name : sections) {
        std::string mode;
        if (!uci_get_option(package_name, section_type, section_name, "mode", mode)) {
            LOG(DEBUG) << "Failed to get 'mode' from section " << section_name;
            continue;
        }

        // Silently ignore sections that do not configure an AP.
        if (mode != "ap") {
            continue;
        }

        std::string exclude_hostap_iface;
        if (!uci_get_option("prplmesh", "prplmesh", "config", "exclude_hostap_iface",
                            exclude_hostap_iface)) {
            LOG(DEBUG) << "Failed to get 'exclude_hostap_iface' from prplmesh configuration";
        }

        if (exclude_hostap_iface == "1") {
            std::string ifname;
            if (!uci_get_option(package_name, section_type, section_name, "ifname",
                                ifname)) { //ifname = wlan0 or wlan0.0 etc
                LOG(DEBUG) << "No 'ifname' found for section " << section_name;
                continue;
            }

            std::string base_radio;
            if (!uci_find_section_by_option("prplmesh", "wifi-device", "hostap_iface", ifname,
                                            base_radio)) {
                LOG(DEBUG) << "Failed to get hostap-iface from section prplmesh configuration";
                continue;
            }

            // Silently ignore radio configurations, only VAPS are needed.
            if (!base_radio.empty()) {
                continue;
            }
        }

        std::string hidden;
        uci_get_option(package_name, section_type, section_name, "hidden", hidden);
        // the hidden option might not exist, in which case we treat
        // it as if it was 0 (i.e. we don't skip the section).

        std::string disabled;
        uci_get_option(package_name, section_type, section_name, "disabled", disabled);
        // the disabled option might not exist, in which case we treat
        // it as if it was 0 (i.e. we don't skip the section).

        if (hidden == "1" || disabled == "1") {
            LOG(INFO) << "Skipping section for hidden or disabled BSS: " << section_name;
            continue;
        }

        std::string ssid;
        uci_get_option(package_name, section_type, section_name, "ssid", ssid);
        // the SSID might not be set, in which case we treat
        // it as if it was an empty string (i.e. we *do* skip the section).
        if (ssid.empty()) {
            LOG(INFO) << "Skipping configuration for section with unset or empty SSID: "
                      << section_name;
            continue;
        }

        son::wireless_utils::sBssInfoConf configuration{};
        if (!bpl_cfg_get_bss_configuration(section_name, configuration)) {
            LOG(DEBUG) << "Failed to get SSID and WiFi credentials from section " << section_name;
            continue;
        }

        if (configuration.authentication_type == WSC::eWscAuth::WSC_AUTH_INVALID ||
            configuration.encryption_type == WSC::eWscEncr::WSC_ENCR_INVALID) {
            LOG(INFO) << "Skipping configuration for section with invalid authentication or "
                         "encryption type: "
                      << section_name;
            continue;
        }

        // Operating classes are not specified in UCI configuration, but we can guess based on
        // the mode used by hostapd that was set for the radio.
        // To get the mode, first get the device and then the mode inside the section for that
        // device.
        std::string device;
        if (!uci_get_option(package_name, section_type, section_name, "device", device)) {
            LOG(DEBUG) << "Failed to get 'device' from section " << section_name;
            continue;
        }

        // Modern OpenWrt uses option "band". Fall back to legacy "hwmode".
        std::string band;
        uci_get_option(package_name, "wifi-device", device, "band", band);
        std::string hwmode;
        uci_get_option(package_name, "wifi-device", device, "hwmode", hwmode);

        // The mode used by upstream hostapd (11b, 11g, 11n, 11ac, 11ax) is governed by several parameters in
        // the configuration file. However, as explained in the comment below from hostapd.conf, the
        // hw_mode parameter is sufficient to determine the band.
        //
        // # Operation mode (a = IEEE 802.11a (5 GHz), b = IEEE 802.11b (2.4 GHz),
        // # g = IEEE 802.11g (2.4 GHz), ad = IEEE 802.11ad (60 GHz); a/g options are used
        // # with IEEE 802.11n (HT), too, to specify band). For IEEE 802.11ac (VHT), this
        // # needs to be set to hw_mode=a. For IEEE 802.11ax (HE) on 6 GHz this needs
        // # to be set to hw_mode=a.
        //
        // Note that this will need to be revisited for 6GHz operation, which we don't support at
        // the moment.
        //
        // For MaxLinear's devices, by default '11bgnax' is used for 2.4Ghz bands, and '11anacax' is
        // used for 5Ghz bands (see 'files/scripts/lib/netifd/wireless/mac80211.sh' in the swpal package).
        const auto band_or_hwmode = band.empty() ? hwmode : band;
        if (!wifi_cfg_utils::append_operating_classes(band_or_hwmode,
                                                      configuration.operating_class)) {
            LOG(DEBUG) << "Failed to get frequency band for SSID " << configuration.ssid
                       << " from band/hwmode " << band_or_hwmode;
            continue;
        }

        // Multi - AP
        std::string management_mode;
        uci_get_option("prplmesh", "prplmesh", "config", "management_mode", management_mode);
        if (management_mode == "Not-Multi-AP") {
            configuration.fronthaul = true;
            configuration.backhaul  = false;
        } else {
            std::string multi_ap;
            uci_get_option(package_name, section_type, section_name, "multi_ap", multi_ap);
            if (multi_ap.empty()) {
                LOG(INFO)
                    << "multi_ap configuration is not found, assign as only fronthaul support";
                configuration.fronthaul = true;
                configuration.backhaul  = false;
            } else {
                switch (beerocks::string_utils::stoi(multi_ap)) {
                case beerocks::eBssType::BSS_TYPE_BACKHAUL:
                    configuration.fronthaul = false;
                    configuration.backhaul  = true;
                    break;
                case beerocks::eBssType::BSS_TYPE_FRONTHAUL:
                    configuration.fronthaul = true;
                    configuration.backhaul  = false;
                    break;
                case beerocks::eBssType::BSS_TYPE_BACK_FRONTHAUL:
                    configuration.fronthaul = true;
                    configuration.backhaul  = true;
                    break;
                default:
                    LOG(ERROR) << "Multi AP configuration value is unrecognized " << multi_ap
                               << ", assign as only fronthaul support";
                    configuration.fronthaul = true;
                    configuration.backhaul  = false;
                    break;
                }
            }
        }

        LOG(DEBUG) << "Configuration added for SSID " << configuration.ssid
                   << " (band/hwmode = " << band_or_hwmode << ")";

        add_or_merge_bss_profile(wireless_settings, std::move(configuration));
    }

    return true;
}

bool bpl_cfg_persist_wifi_configuration(
    const std::string &hostap_iface,
    const std::list<son::wireless_utils::sBssInfoConf> &bss_info_conf_list, std::string &device,
    bool &changed)
{
    changed = false;

    std::string management_mode;
    uci_get_option("prplmesh", "prplmesh", "config", "management_mode", management_mode);
    if (management_mode != "Multi-AP-Agent") {
        return true; // the wireless configuration is the user's
    }

    std::string radio_section;
    if (!uci_find_section_by_option("prplmesh", "wifi-device", "hostap_iface", hostap_iface,
                                    radio_section) ||
        radio_section.empty() ||
        !uci_get_option("prplmesh", "wifi-device", radio_section, "wireless_device", device) ||
        device.empty()) {
        LOG(ERROR) << "No wireless device configured for " << hostap_iface;
        return false;
    }

    std::vector<std::string> names;
    if (!uci_get_all_sections("wireless", "wifi-iface", names)) {
        LOG(ERROR) << "Failed to read the wireless configuration";
        return false;
    }
    std::vector<wifi_persist::sSection> sections;
    for (const auto &name : names) {
        OptionsUnorderedMap options;
        if (!uci_get_section("wireless", "wifi-iface", name, options)) {
            continue;
        }
        wifi_persist::sSection section{name, {options.begin(), options.end()}, {}};
        std::vector<std::string> bss_options;
        if (uci_get_list("wireless", name, wifi_persist::BSS_OPTIONS_LIST, bss_options) &&
            !bss_options.empty()) {
            section.lists[wifi_persist::BSS_OPTIONS_LIST] = bss_options;
        }
        sections.push_back(std::move(section));
    }

    std::vector<wifi_persist::sBss> networks;
    for (const auto &conf : bss_info_conf_list) {
        wifi_persist::sBss bss;
        bss.ssid       = conf.ssid;
        bss.key        = conf.network_key;
        bss.auth       = uint16_t(conf.authentication_type);
        bss.encryption = uint16_t(conf.encryption_type);
        // A backhaul-only network is hidden unless the controller says otherwise.
        bss.hidden = conf.hidden_ssid == WSC::eWscVendorExtHiddenSsid::ENABLED ||
                     (conf.hidden_ssid == WSC::eWscVendorExtHiddenSsid::UNSET && conf.backhaul &&
                      !conf.fronthaul);
        bss.fronthaul  = conf.fronthaul;
        bss.backhaul   = conf.backhaul;
        bss.teardown   = conf.teardown;
        networks.push_back(bss);
    }

    auto plan = wifi_persist::plan(device, sections, networks, "lan", hostap_iface);
    if (!plan.changed()) {
        LOG(DEBUG) << "Wireless configuration of " << device << " already up to date";
        return true;
    }
    for (const auto &name : plan.add) {
        if (!uci_add_section("wireless", "wifi-iface", name, false)) {
            LOG(ERROR) << "Failed to add wireless section " << name;
            return false;
        }
    }
    for (const auto &section : plan.set) {
        OptionsUnorderedMap options(section.second.begin(), section.second.end());
        if (!uci_set_section("wireless", "wifi-iface", section.first, options, false)) {
            LOG(ERROR) << "Failed to set wireless section " << section.first;
            return false;
        }
        LOG(INFO) << "Wireless section " << section.first << ": " << options.size()
                  << " option(s) updated from the controller's configuration";
    }
    for (const auto &section : plan.append) {
        for (const auto &list : section.second) {
            for (const auto &value : list.second) {
                if (!uci_add_list("wireless", section.first, list.first, value, false)) {
                    LOG(ERROR) << "Failed to add " << value << " to wireless section "
                               << section.first;
                    return false;
                }
                LOG(INFO) << "Wireless section " << section.first << ": " << list.first
                          << " += " << value;
            }
        }
    }
    if (!uci_commit_changes("wireless")) {
        LOG(ERROR) << "Failed to commit the wireless configuration";
        return false;
    }
    changed = true;
    return true;
}

bool bpl_cfg_get_wifi_credentials(const std::string &iface,
                                  son::wireless_utils::sBssInfoConf &configuration)
{
    // Find the "wireless.wifi-iface" section in UCI configuration for the given interface
    std::string section_name;
    if (!cfg_get_prplmesh_wireless_section(iface, section_name)) {
        LOG(ERROR) << "Failed to find configuration section for interface " << iface;
        return false;
    }

    if (section_name.empty()) {
        LOG(ERROR) << "Configuration for interface " << iface << " not found";
        return false;
    }

    // Get SSID and wireless credentials for the given interface.
    if (!bpl_cfg_get_bss_configuration(section_name, configuration)) {
        LOG(ERROR) << "Failed to get wireless configuration for interface " << iface
                   << " at section " << section_name;
        return false;
    }

    return true;
}

bool bpl_cfg_get_mld_info_config(const std::string &ssid, int8_t mld_id,
                                 son::wireless_utils::sMldInfoConf &mld_info_config)
{
    LOG(WARNING) << "bpl_cfg_get_mld_info_config is not implemented";
    return false;
}

bool bpl_cfg_get_mandatory_interfaces(std::string &mandatory_interfaces)
{
    mandatory_interfaces.clear();

    constexpr int MANDATORY_INTERFACES_SIZE = IFNAMSIZ * BPL_NUM_OF_INTERFACES + 1;
    char tmp_mandatory_interfaces[MANDATORY_INTERFACES_SIZE];

    if (cfg_get_prplmesh_param("mandatory_interfaces", tmp_mandatory_interfaces,
                               MANDATORY_INTERFACES_SIZE) < 0) {
        LOG(DEBUG) << "Optional parameter mandatory_interfaces doesn't exist";
        return true;
    }

    mandatory_interfaces = std::string(tmp_mandatory_interfaces);

    return true;
}

bool bpl_cfg_get_wpa_supplicant_ctrl_path(const std::string &iface, std::string &wpa_ctrl_path)
{
    const char *path{"/var/run/wpa_supplicant/"};
    wpa_ctrl_path = path + iface;
    return true;
}

bool bpl_cfg_get_hostapd_ctrl_path(const std::string &iface, std::string &hostapd_ctrl_path)
{
    const char *path{"/var/run/hostapd/"};
    hostapd_ctrl_path = path + iface;
    return true;
}

int cfg_get_sta_iface(const std::string &iface, std::string &sta_iface)
{
    // Find the "prplmesh.wifi-device" section in UCI configuration for the given interface
    const std::string package_name = "prplmesh";
    const std::string section_type = "wifi-device";
    std::string section_name;
    if (!uci_find_section_by_option(package_name, section_type, "hostap_iface", iface,
                                    section_name)) {
        LOG(ERROR) << "Failed to find configuration section for interface " << iface;
        return RETURN_ERR;
    }

    if (section_name.empty()) {
        LOG(ERROR) << "Configuration for interface " << iface << " not found";
        return RETURN_ERR;
    }

    // Get the name of the STA interface for the given Host AP interface
    std::string option_value;
    if (!uci_get_option(package_name, section_type, section_name, "sta_iface", option_value)) {
        LOG(ERROR) << "Failed to get STA interface for Host AP interface " << iface;
        return RETURN_ERR;
    }

    sta_iface = std::move(option_value);

    return RETURN_OK;
}

int cfg_get_hostap_iface(int32_t radio_num, std::string &hostap_iface)
{
    if (radio_num < 0) {
        MAPF_ERR("cfg_get_hostap_iface: invalid input: radio_num < 0");
        return RETURN_ERR;
    }

    char iface_c_str[IFNAMSIZ] = {0};
    auto result = cfg_get_prplmesh_radio_param(radio_num, "hostap_iface", iface_c_str, IFNAMSIZ);
    if (result != RETURN_OK) {
        hostap_iface.clear();
        return result;
    }
    hostap_iface = std::string(iface_c_str);
    return result;
}

bool bpl_cfg_get_monitored_BSSs_by_radio_iface(const std::string &iface,
                                               std::set<std::string> &monitored_BSSs)
{
    // To get the correct VAP list for a given interface name, we first need to get all the
    // avaliable ifaces in relation to their sections.
    // Key: Section, Value: Radio iface
    std::unordered_map<std::string, std::string> radio_ifaces;
    if (cfg_get_prplmesh_hostapd_ifaces(radio_ifaces) == RETURN_ERR) {
        LOG(ERROR) << "Failed to get avaliable interfaces!";
        return false;
    }
    // Iterate over the interface names to find the matching section
    const auto it = std::find_if(radio_ifaces.begin(), radio_ifaces.end(),
                                 [&iface](std::pair<std::string, std::string> const &item) {
                                     return (item.second == iface);
                                 });
    if (it == radio_ifaces.end()) {
        LOG(ERROR) << "Failed to find matching iface " << iface;
        return false;
    }
    // Once the correct section is found we can get the monitored_bsss option.
    const std::string package_name = "prplmesh";
    const std::string section_type = "wifi-device";
    const std::string option_name  = "hostap_iface_monitor_vaps";
    std::string monitored_bsss;
    if (!uci_get_option(package_name, section_type, (*it).first, option_name, monitored_bsss)) {
        LOG(DEBUG) << "Failed to get 'hostap_iface_monitor_vaps' from section " << (*it).first;
        return true;
    }
    // the monitored_bsss option is a list seperated by the ',' delimiter
    auto monitored_BSSs_vec = beerocks::string_utils::str_split(monitored_bsss, ',');
    monitored_BSSs =
        std::move(std::set<std::string>(monitored_BSSs_vec.begin(), monitored_BSSs_vec.end()));
    return true;
    // break monitor vaps to vector
}

} // namespace bpl
} // namespace beerocks
