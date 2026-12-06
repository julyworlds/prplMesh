/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2016-2022 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#include <bpl/bpl_cfg.h>

#include "../../common/uci/bpl_uci.h"
#include "../../common/utils/utils.h"
#include "../../common/utils/utils_net.h"

#include "bpl_cfg_helper.h"
#include "bpl_cfg_uci.h"

#include <bcl/beerocks_string_utils.h>
#include <bcl/beerocks_version.h>
#include <mapf/common/logger.h>
#include <mapf/common/utils.h>

#include <cstring>
#include <fstream>

using namespace mapf;

namespace beerocks {
namespace bpl {

static bool read_device_info_file(const char *path, std::string &value)
{
    std::ifstream input(path, std::ios::binary);
    if (!input.good()) {
        return false;
    }

    std::getline(input, value, '\0');
    auto line_end = value.find_first_of("\r\n");
    if (line_end != std::string::npos) {
        value.erase(line_end);
    }
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) {
        value.pop_back();
    }
    auto first = value.find_first_not_of(" \t");
    if (first == std::string::npos) {
        value.clear();
        return false;
    }
    value.erase(0, first);
    return true;
}

bool bpl_cfg_get_agent_mac(std::string &agent_mac)
{
    agent_mac = DEFAULT_AGENT_MAC;
    return true;
}

bool bpl_cfg_get_airties_cloud_credentials(std::string &client_id, std::string &client_secret)
{
    client_id     = DEFAULT_AIRTIES_CLOUD_CLIENT_ID;
    client_secret = DEFAULT_AIRTIES_CLOUD_CLIENT_SECRET;
    return true;
}

bool bpl_cfg_get_wifi_radio_temperature(const std::string &iface_name, uint8_t &radio_temperature)
{
    (void)iface_name;
    radio_temperature = DEFAULT_WIFI_RADIO_TEMPERATURE;
    return true;
}

int cfg_get_hostap_iface_steer_vaps(int32_t radio_num,
                                    char hostap_iface_steer_vaps[BPL_LOAD_STEER_ON_VAPS_LEN])
{
    if (!hostap_iface_steer_vaps) {
        MAPF_ERR("invalid input: hostap_iface_steer_vaps is NULL");
        return RETURN_ERR;
    }

    if (radio_num < 0) {
        MAPF_ERR("invalid input: radio_num < 0");
        return RETURN_ERR;
    }

    return cfg_get_prplmesh_radio_param(radio_num, "hostap_iface_steer_vaps",
                                        hostap_iface_steer_vaps, BPL_LOAD_STEER_ON_VAPS_LEN);
}

int cfg_is_non_prplmesh_controller()
{
    return cfg_get_management_mode() == BPL_MGMT_MODE_NONPRPL_CONTROLLER_AGENT;
}

int cfg_is_master()
{
    switch (cfg_get_management_mode()) {
    case BPL_MGMT_MODE_MULTIAP_CONTROLLER_AGENT:
        return 1;
    case BPL_MGMT_MODE_NONPRPL_CONTROLLER_AGENT:
        return 1;
    case BPL_MGMT_MODE_MULTIAP_CONTROLLER:
        return 1;
    case BPL_MGMT_MODE_NOT_MULTIAP:
        return 1;
    case BPL_MGMT_MODE_MULTIAP_AGENT:
        return 0;
    default:
        return -1;
    }
}

int cfg_get_management_mode()
{
    int retVal                                = 0;
    char mgmt_mode[BPL_GW_DB_MANAGE_MODE_LEN] = {0};
    if (cfg_get_prplmesh_param("management_mode", mgmt_mode, BPL_GW_DB_MANAGE_MODE_LEN) < 0 ||
        !mgmt_mode[0]) {
        // Missing (e.g. dropped by a web form because it equals the
        // default): the package default, as the init script assumes.
        MAPF_WARN("cfg_get_management_mode: management_mode not set, using "
                  "Multi-AP-Controller-and-Agent");
        retVal = BPL_MGMT_MODE_MULTIAP_CONTROLLER_AGENT;
    } else {
        std::string mode_str(mgmt_mode);
        if (mode_str == "Multi-AP-Controller-and-Agent") {
            retVal = BPL_MGMT_MODE_MULTIAP_CONTROLLER_AGENT;
        } else if (mode_str == "Non-Prpl-Controller-and-Agent") {
            retVal = BPL_MGMT_MODE_NONPRPL_CONTROLLER_AGENT;
        } else if (mode_str == "Multi-AP-Controller") {
            retVal = BPL_MGMT_MODE_MULTIAP_CONTROLLER;
        } else if (mode_str == "Multi-AP-Agent") {
            retVal = BPL_MGMT_MODE_MULTIAP_AGENT;
        } else if (mode_str == "Not-Multi-AP") {
            retVal = BPL_MGMT_MODE_NOT_MULTIAP;
        } else {
            MAPF_ERR("cfg_get_management_mode: Unexpected management_mode");
            retVal = -1;
        }
    }
    return retVal;
}

int cfg_get_management_mode(std::string &mode)
{
    mode.assign(BPL_GW_DB_MANAGE_MODE_LEN, '\0');
    if (cfg_get_prplmesh_param("management_mode", &mode[0], BPL_GW_DB_MANAGE_MODE_LEN) < 0 ||
        !mode[0]) {
        mode = "Multi-AP-Controller-and-Agent"; // package default when not set
        return RETURN_OK;
    }
    mode.resize(strnlen(mode.c_str(), BPL_GW_DB_MANAGE_MODE_LEN));
    return RETURN_OK;
}

int cfg_get_certification_mode()
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("certification_mode", &retVal) == RETURN_ERR) {
        MAPF_ERR("cfg_get_certification_mode: Failed to read certification_mode parameter\n");
        return RETURN_ERR;
    }
    return retVal;
}

int cfg_get_load_steer_on_vaps(int num_of_interfaces,
                               char load_steer_on_vaps[BPL_LOAD_STEER_ON_VAPS_LEN])
{
    if (num_of_interfaces < 1) {
        MAPF_ERR("invalid input: max num_of_interfaces value < 1");
        return RETURN_ERR;
    }

    if (!load_steer_on_vaps) {
        MAPF_ERR("invalid input: load_steer_on_vaps is NULL");
        return RETURN_ERR;
    }

    std::string load_steer_on_vaps_str;
    char hostap_iface_steer_vaps[BPL_LOAD_STEER_ON_VAPS_LEN] = {0};
    for (int index = 0; index < num_of_interfaces; index++) {
        if (cfg_get_hostap_iface_steer_vaps(index, hostap_iface_steer_vaps) == RETURN_OK) {
            if (std::string(hostap_iface_steer_vaps).length() > 0) {
                if (!load_steer_on_vaps_str.empty()) {
                    load_steer_on_vaps_str.append(",");
                }
                load_steer_on_vaps_str.append(std::string(hostap_iface_steer_vaps));
                MAPF_DBG("adding interface " << hostap_iface_steer_vaps
                                             << " to the steer on vaps list");
            }
        }
    }

    if (load_steer_on_vaps_str.empty()) {
        MAPF_DBG("steer on vaps list is not configured");
        return RETURN_OK;
    }

    mapf::utils::copy_string(load_steer_on_vaps, load_steer_on_vaps_str.c_str(),
                             BPL_LOAD_STEER_ON_VAPS_LEN);

    return RETURN_OK;
}

int cfg_get_dcs_channel_pool(const BPL_WLAN_IFACE &iface,
                             char channel_pool[BPL_DCS_CHANNEL_POOL_LEN])
{
    if (!channel_pool) {
        MAPF_ERR("invalid input: channel_pool is NULL");
        return RETURN_ERR;
    }

    if (iface.radio_num < 0) {
        MAPF_ERR("invalid input: iface.radio_num < 0");
        return RETURN_ERR;
    }

    return cfg_get_prplmesh_radio_param(iface.radio_num, "dcs_channel_pool", channel_pool,
                                        BPL_DCS_CHANNEL_POOL_LEN);
}

int cfg_get_stop_on_failure_attempts()
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("stop_on_failure_attempts", &retVal,
                                           DEFAULT_STOP_ON_FAILURE_ATTEMPTS) == RETURN_ERR) {

        MAPF_INFO("cfg_get_stop_on_failure_attempts: Failed to read stop_on_failure_attempts "
                  "parameter\n");
        return RETURN_ERR;
    }
    return retVal;
}

int cfg_is_onboarding()
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("onboarding", &retVal) == RETURN_ERR) {
        MAPF_ERR("cfg_is_onboarding: Failed to read Onboarding parameter\n");
        return RETURN_ERR;
    }
    return retVal;
}

bool cfg_get_band_steering(bool &band_steering)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("band_steering", &retVal) == RETURN_ERR) {
        return false;
    }

    band_steering = (retVal == 1);
    return true;
}

bool cfg_set_band_steering(bool band_steering)
{
    std::string option = "band_steering";
    std::string value  = std::to_string(((int)band_steering));

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_daisy_chaining_disabled(bool &daisy_chaining_disabled)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("daisy_chaining_disabled", &retVal) == RETURN_ERR) {
        return false;
    }

    daisy_chaining_disabled = (retVal == 1);
    return true;
}

bool cfg_set_daisy_chaining_disabled(bool daisy_chaining_disabled)
{
    std::string option = "daisy_chaining_disabled";
    std::string value  = std::to_string(((int)daisy_chaining_disabled));

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_client_11k_roaming(bool &eleven_k_roaming)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("client_11k_roaming", &retVal) == RETURN_ERR) {
        return false;
    }

    eleven_k_roaming = (retVal == 1);
    return true;
}

bool cfg_set_client_11k_roaming(bool eleven_k_roaming)
{
    std::string option = "client_11k_roaming";
    std::string value  = std::to_string(((int)eleven_k_roaming));

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_client_roaming(bool &client_roaming)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("client_roaming", &retVal) == RETURN_ERR) {
        return false;
    }

    client_roaming = (retVal == 1);
    return true;
}

bool cfg_set_client_roaming(bool client_roaming)
{
    std::string option = "client_roaming";
    std::string value  = std::to_string(((int)client_roaming));

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_load_balancing(bool &load_balancing)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("load_balancing", &retVal) == RETURN_ERR) {
        return false;
    }

    load_balancing = (retVal == 1);
    return true;
}

bool cfg_set_load_balancing(bool load_balancing)
{
    std::string option = "load_balancing";
    std::string value  = std::to_string(((int)load_balancing));

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_channel_select_task(bool &channel_select_task_enabled)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("channel_select_task_enabled", &retVal) == RETURN_ERR) {
        return false;
    }

    channel_select_task_enabled = (retVal == 1);
    return true;
}

bool cfg_set_channel_select_task(bool channel_select_task_enabled)
{
    std::string option = "channel_select_task_enabled";
    std::string value  = std::to_string(((int)channel_select_task_enabled));

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_dfs_reentry(bool &dfs_reentry_enabled)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("dfs_reentry", &retVal) == RETURN_ERR) {
        return false;
    }

    dfs_reentry_enabled = (retVal == 1);
    return true;
}

bool cfg_set_dfs_reentry(bool dfs_reentry_enabled)
{
    std::string option = "dfs_reentry";
    std::string value  = std::to_string(((int)dfs_reentry_enabled));

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_dfs_task(bool &dfs_task_enabled)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("dfs_task_enabled", &retVal) == RETURN_ERR) {
        return false;
    }

    dfs_task_enabled = (retVal == 1);
    return true;
}

bool cfg_set_dfs_task(bool dfs_task_enabled)
{
    std::string option = "dfs_task_enabled";
    std::string value  = std::to_string(((int)dfs_task_enabled));

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_health_check(bool &health_check_enabled)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("health_check_enabled", &retVal) == RETURN_ERR) {
        return false;
    }

    health_check_enabled = (retVal == 1);
    return true;
}

bool cfg_set_health_check(bool health_check_enabled)
{
    std::string option = "health_check_enabled";
    std::string value  = std::to_string(((int)health_check_enabled));

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_ire_roaming(bool &ire_roaming)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("ire_roaming", &retVal) == RETURN_ERR) {
        return false;
    }

    ire_roaming = (retVal == 1);
    return true;
}

bool cfg_set_ire_roaming(bool ire_roaming)
{
    std::string option = "ire_roaming";
    std::string value  = std::to_string(((int)ire_roaming));

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_optimal_path_prefer_signal_strenght(bool &optimal_path_prefer_signal_strenght)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("optimal_path_prefer_signal_strenght", &retVal) == RETURN_ERR) {
        return false;
    }

    optimal_path_prefer_signal_strenght = (retVal == 1);
    return true;
}

bool cfg_set_optimal_path_prefer_signal_strenght(bool optimal_path_prefer_signal_strenght)
{
    std::string option = "optimal_path_prefer_signal_strenght";
    std::string value  = std::to_string(((int)optimal_path_prefer_signal_strenght));

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_diagnostics_measurements(bool &diagnostics_measurements)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("diagnostics_measurements", &retVal) == RETURN_ERR) {
        return false;
    }

    diagnostics_measurements = (retVal == 1);
    return true;
}

bool cfg_set_diagnostics_measurements(bool diagnostics_measurements)
{
    std::string option = "diagnostics_measurements";
    std::string value  = std::to_string(((int)diagnostics_measurements));

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_diagnostics_measurements_polling_rate_sec(
    int &diagnostics_measurements_polling_rate_sec)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("diagnostics_measurements_polling_rate_sec", &retVal,
                                           DEFAULT_DIAGNOSTICS_MEASUREMENT_POLLING_RATE_SEC) ==
        RETURN_ERR) {
        MAPF_INFO("Failed to read diagnostics_measurements_polling_rate_sec parameter - setting "
                  "default value");
        return false;
    }

    diagnostics_measurements_polling_rate_sec = retVal;

    return true;
}

bool cfg_set_diagnostics_measurements_polling_rate_sec(
    const int &diagnostics_measurements_polling_rate_sec)
{
    std::string option = "diagnostics_measurements_polling_rate_sec";
    std::string value  = std::to_string(diagnostics_measurements_polling_rate_sec);

    return cfg_set_prplmesh_config_no_commit(option, value);
}

int cfg_get_preferred_radio_band(int *preferred_radio_band)
{
    if (!preferred_radio_band) {
        return RETURN_OK;
    }

    *preferred_radio_band = BPL_RADIO_BAND_AUTO;

    char backhaul_band[BPL_BACKHAUL_BAND_LEN] = {0};
    if (cfg_get_prplmesh_param("backhaul_band", backhaul_band, BPL_BACKHAUL_BAND_LEN) ==
        RETURN_ERR) {
        return RETURN_OK; // not set: automatic
    }

    std::string preferred_bh_band(backhaul_band);
    if (preferred_bh_band == "2.4GHz") {
        *preferred_radio_band = BPL_RADIO_BAND_2G;
    } else if (preferred_bh_band == "5GHz") {
        *preferred_radio_band = BPL_RADIO_BAND_5G;
    } else if (preferred_bh_band == "6GHz") {
        *preferred_radio_band = BPL_RADIO_BAND_6G;
    } else if (preferred_bh_band != "auto") {
        MAPF_ERR("cfg_get_preferred_radio_band: unknown backhaul_band value\n");
        return RETURN_ERR;
    }

    return RETURN_OK;
}

int cfg_get_backhaul_vaps(char *backhaul_vaps_buf, const int buf_len) { return 0; }

int cfg_get_beerocks_credentials(const int radio_dir, char ssid[BPL_SSID_LEN],
                                 char pass[BPL_PASS_LEN], char sec[BPL_SEC_LEN])
{
    // libuci drops options set to '', so an unset SSID or key reads as
    // missing: treat it as empty rather than failing the whole agent.
    auto get_optional = [](const char *param, char *buf, size_t buf_len) {
        if (cfg_get_prplmesh_param(param, buf, buf_len) < 0) {
            buf[0] = '\0';
        }
    };

    get_optional("ssid", ssid, BPL_SSID_LEN);
    if (cfg_get_prplmesh_param("mode_enabled", sec, BPL_SEC_LEN) < 0) {
        return RETURN_ERR;
    }
    if (!strcmp(sec, "WEP-64") || !strcmp(sec, "WEP-128")) {
        get_optional("wep_key", pass, BPL_PASS_LEN);
    } else {
        get_optional("key_passphrase", pass, BPL_PASS_LEN);
    }

    return RETURN_OK;
}

int cfg_get_security_policy()
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("mem_only_psk", &retVal) == RETURN_ERR) {
        MAPF_ERR("cfg_get_security_policy: Failed to read mem_only_psk parameter\n");
        return RETURN_ERR;
    }
    return retVal;
}

int cfg_notify_onboarding_completed(const char ssid[BPL_SSID_LEN], const char pass[BPL_PASS_LEN],
                                    const char sec[BPL_SEC_LEN], const std::string &iface_name,
                                    const int success)
{
    //return (sl_beerocks_notify_onboarding_completed(ssid, pass, sec, iface_name, success) ? 0 : -1);
    return 0;
}

int cfg_notify_error(int code, const char data[BPL_ERROR_STRING_LEN]) { return 0; }

int cfg_get_administrator_credentials(char pass[BPL_PASS_LEN]) { return 0; }

bool cfg_get_zwdfs_flag(int &flag)
{
    if (cfg_get_prplmesh_param_int_default("zwdfs_flag", &flag, DEFAULT_ZWDFS_DISABLE) ==
        RETURN_ERR) {
        MAPF_ERR("Failed to read zwdfs_flag parameter");
        return false;
    }

    return true;
}

bool cfg_get_best_channel_rank_threshold(uint32_t &threshold)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("best_channel_rank_th", &retVal,
                                           DEFAULT_BEST_CHANNEL_RANKING_TH) == RETURN_ERR) {
        MAPF_ERR("Failed to read best_channel_rank_th parameter");
        return false;
    }

    if (retVal < 0) {
        MAPF_ERR("best_channel_rank_th is configured to a negative value");
        return false;
    }

    threshold = retVal;

    return true;
}

bool cfg_get_multi_chan_bcn_req_duration(uint16_t &duration)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("multi_chan_bcn_req_duration", &retVal,
                                           DEFAULT_MULTI_CHAN_BCN_REQ_DURATION) == RETURN_ERR) {
        MAPF_ERR("Failed to read multi_chan_bcn_req_duration parameter");
        return false;
    }

    if (retVal <= 0) {
        MAPF_ERR("multi_chan_bcn_req_duration is configured to a non-positive value");
        return false;
    }

    duration = static_cast<uint16_t>(retVal);
    return true;
}

bool cfg_get_persistent_db_enable(bool &enable)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("persistent_db", &retVal, DEFAULT_PERSISTENT_DB) ==
        RETURN_ERR) {
        MAPF_ERR("Failed to read persistent-db-enable parameter");
        return false;
    }

    enable = (retVal == 1);

    return true;
}

bool cfg_get_persistent_db_commit_changes_interval(unsigned int &interval_sec)
{
    int commit_changes_value = DEFAULT_COMMIT_CHANGES_INTERVAL_VALUE_SEC;

    if (cfg_get_prplmesh_param_int_default("commit_changes_interval", &commit_changes_value,
                                           DEFAULT_COMMIT_CHANGES_INTERVAL_VALUE_SEC) ==
        RETURN_ERR) {
        MAPF_ERR("Failed to read commit_changes_interval parameter");
        return false;
    }

    interval_sec = commit_changes_value;

    return true;
}

bool cfg_get_clients_persistent_db_max_size(int &max_size)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("clients_persistent_db_max_size", &retVal,
                                           DEFAULT_CLIENTS_PERSISTENT_DB_MAX_SIZE) == RETURN_ERR) {
        MAPF_ERR("Failed to read clients-persistent-db-max-size parameter");
        return false;
    }

    max_size = retVal;

    return true;
}

bool cfg_get_steer_history_persistent_db_max_size(size_t &max_size)
{
    int retVal = -1;

    if (cfg_get_prplmesh_param_int_default("steer_history_db_max_size", &retVal,
                                           DEFAULT_STEER_HISTORY_PERSISTENT_DB_MAX_SIZE) ==
        RETURN_ERR) {
        MAPF_ERR("Failed to read steer-history-persistent-db-max-size parameter");
        return false;
    }
    if (retVal < 0) {
        MAPF_ERR("Invalid steer-history-persistent-db-max-size value: " << retVal);
        return false;
    }
    max_size = static_cast<size_t>(retVal);
    return true;
}

bool cfg_get_max_timelife_delay_minutes(int &max_timelife_delay_minutes)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("max_timelife_delay_minutes", &retVal,
                                           DEFAULT_MAX_TIMELIFE_DELAY_MINUTES) == RETURN_ERR) {
        MAPF_ERR("Failed to read max-timelife-delay-minutes parameter");
        return false;
    }

    max_timelife_delay_minutes = retVal;

    return true;
}

bool cfg_get_unfriendly_device_max_timelife_delay_minutes(
    int &unfriendly_device_max_timelife_delay_minutes)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("unfriendly_device_max_timelife_delay_minutes", &retVal,
                                           DEFAULT_UNFRIENDLY_DEVICE_MAX_TIMELIFE_DELAY_MINUTES) ==
        RETURN_ERR) {
        MAPF_ERR("Failed to read unfriendly-device-max-timelife-delay-minutes parameter");
        return false;
    }

    unfriendly_device_max_timelife_delay_minutes = retVal;

    return true;
}

bool cfg_get_persistent_db_aging_interval(int &persistent_db_aging_interval_sec)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("persistent_db_aging_interval_sec", &retVal,
                                           DEFAULT_PERSISTENT_DB_AGING_INTERVAL_SEC) ==
        RETURN_ERR) {
        MAPF_ERR("Failed to read persistent-db-aging-interval-sec parameter - setting "
                 "default value");
        return false;
    }

    persistent_db_aging_interval_sec = retVal;

    return true;
}

bool cfg_get_link_metrics_request_interval(std::chrono::seconds &link_metrics_request_interval_sec)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default(
            "link_metrics_request_interval_sec", &retVal,
            DEFAULT_LINK_METRICS_REQUEST_INTERVAL_VALUE_SEC.count()) == RETURN_ERR) {
        MAPF_INFO("Failed to read link_metrics_request_interval_sec parameter - setting "
                  "default value");
        return false;
    }

    link_metrics_request_interval_sec = std::chrono::seconds{retVal};
    return true;
}

bool cfg_get_higher_layer_request_interval(std::chrono::seconds &) { return false; }

bool cfg_set_link_metrics_request_interval(std::chrono::seconds &link_metrics_request_interval_sec)
{
    std::string option = "link_metrics_request_interval_sec";
    std::string value  = std::to_string(link_metrics_request_interval_sec.count());

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_unsuccessful_assoc_report_policy(bool &unsuccessful_assoc_report_policy)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("unsuccessful_assoc_report_policy", &retVal,
                                           DEFAULT_UNSUCCESSFUL_ASSOC_REPORT_POLICY) ==
        RETURN_ERR) {
        MAPF_DBG("Failed to read unsuccessful_assoc_report_policy parameter - setting "
                 "default value");
        return false;
    }

    unsuccessful_assoc_report_policy = retVal;

    return true;
}

bool cfg_get_unsuccessful_assoc_max_reporting_rate(
    unsigned int &unsuccessful_assoc_max_reporting_rate)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default(
            "unsuccessful_assoc_max_reporting_rate", &retVal,
            DEFAULT_UNSUCCESSFUL_ASSOC_MAX_REPORTING_ATTEMPTS_PER_MINUTE) == RETURN_ERR) {
        MAPF_DBG("Failed to read unsuccessful_assoc_max_reporting_rate parameter - setting "
                 "default value");
        return false;
    }

    if (retVal < 0) {
        MAPF_ERR("unsuccessful_assoc_max_reporting_rate is configured to a negative value");
        return false;
    }

    unsuccessful_assoc_max_reporting_rate = retVal;

    return true;
}

bool bpl_cfg_get_backhaul_wire_discovery_mode(std::string &mode)
{
    const int mode_size        = 20; // this should be enough to describe 'StaticList' or 'Auto'.
    char mode_local[mode_size] = {};

    int retVal = cfg_get_prplmesh_param("backhaul_wire_discovery_mode", mode_local, mode_size);
    if (retVal == RETURN_ERR) {
        mode = "StaticList";
        return true;
    }

    mode = mode_local;

    return true;
}

bool bpl_cfg_get_backhaul_wire_iface(std::string &iface)
{
    char ifname[IFNAMSIZ + 1] = {0};

    int retVal = cfg_get_prplmesh_param("backhaul_wire_iface", ifname, IFNAMSIZ);
    if (retVal == RETURN_ERR) {
        MAPF_ERR("bpl_cfg_get_backhaul_wire_iface: Failed to read backhaul_wire_iface parameter\n");
        return false;
    }

    iface = ifname;

    return true;
}

bool bpl_cfg_get_agent_multi_ap_profile(uint32_t &profile)
{
    profile = DEFAULT_MULTI_AP_PROFILE;
    return true;
}

bool cfg_get_roaming_hysteresis_percent_bonus(int &roaming_hysteresis_percent_bonus)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("roaming_hysteresis_percent_bonus", &retVal) == RETURN_ERR) {
        return false;
    }

    roaming_hysteresis_percent_bonus = retVal;
    return true;
}

bool cfg_set_roaming_hysteresis_percent_bonus(int roaming_hysteresis_percent_bonus)
{
    std::string option = "roaming_hysteresis_percent_bonus";
    std::string value  = std::to_string(roaming_hysteresis_percent_bonus);

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_steering_disassoc_timer_msec(std::chrono::milliseconds &steering_disassoc_timer_msec)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("steering_disassoc_timer_msec", &retVal) == RETURN_ERR) {
        return false;
    }

    steering_disassoc_timer_msec = std::chrono::milliseconds{retVal};
    return true;
}

bool cfg_set_steering_disassoc_timer_msec(std::chrono::milliseconds steering_disassoc_timer_msec)
{
    std::string option = "steering_disassoc_timer_msec";
    std::string value  = std::to_string(steering_disassoc_timer_msec.count());

    return cfg_set_prplmesh_config_no_commit(option, value);
}

bool cfg_get_clients_measurement_mode(eClientsMeasurementMode &clients_measurement_mode)
{
    int val = -1;
    if (cfg_get_prplmesh_param_int_default("clients_measurement_mode", &val,
                                           int(eClientsMeasurementMode::ENABLE_ALL)) ==
        RETURN_ERR) {
        clients_measurement_mode = eClientsMeasurementMode::ENABLE_ALL;
        LOG(ERROR) << "Failed to read clients_measurement_mode parameter, "
                      "default value: ENABLE_ALL";
        return false;
    }

    if (val > int(eClientsMeasurementMode::ONLY_CLIENTS_SELECTED_FOR_STEERING)) {
        LOG(WARNING) << "clients_measurement_mode is set to invalid value - setting "
                        "default value: ENABLE_ALL";
        clients_measurement_mode = eClientsMeasurementMode::ENABLE_ALL;
    } else {
        clients_measurement_mode = eClientsMeasurementMode(val);
    }

    return true;
}

bool cfg_get_rssi_measurements_timeout(int &rssi_measurements_timeout_msec)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("rssi_measurements_timeout", &retVal,
                                           DEFAULT_RSSI_MEASUREMENT_TIMEOUT_MSEC) == RETURN_ERR) {
        MAPF_ERR("Failed to read rssi_measurements_timeout parameter");
        return false;
    }

    rssi_measurements_timeout_msec = retVal;

    return true;
}

bool cfg_get_beacon_measurements_timeout(int &beacon_measurements_timeout_msec)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("beacon_measurements_timeout", &retVal,
                                           DEFAULT_BEACON_MEASUREMENT_TIMEOUT_MSEC) == RETURN_ERR) {
        MAPF_ERR("Failed to read beacon_measurements_timeout parameter");
        return false;
    }

    beacon_measurements_timeout_msec = retVal;

    return true;
}

bool cfg_get_sta_reporting_rcpi_threshold(unsigned int &sta_reporting_rcpi_threshold)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("sta_reporting_rcpi_threshold", &retVal) == RETURN_ERR) {
        MAPF_ERR("Failed to read sta_reporting_rcpi_threshold parameter - setting default value");
        return false;
    }

    if (retVal < 0) {
        MAPF_ERR("sta_reporting_rcpi_threshold is configured to a negative value");
        return false;
    }

    sta_reporting_rcpi_threshold = retVal;

    return true;
}

bool cfg_get_sta_reporting_rcpi_hyst_margin_override_threshold(
    unsigned int &sta_reporting_rcpi_hyst_margin_override_threshold)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("sta_reporting_rcpi_hysteresis_margin_override_threshold",
                                   &retVal) == RETURN_ERR) {
        MAPF_ERR("Failed to read sta_reporting_rcpi_hysteresis_margin_override_threshold parameter "
                 "- setting default value");
        return false;
    }

    if (retVal < 0) {
        MAPF_ERR("sta_reporting_rcpi_hysteresis_margin_override_threshold is configured to a "
                 "negative value");
        return false;
    }

    sta_reporting_rcpi_hyst_margin_override_threshold = retVal;

    return true;
}

bool cfg_get_ap_reporting_channel_utilization_threshold(
    unsigned int &ap_reporting_channel_utilization_threshold)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("ap_reporting_channel_utilization_threshold", &retVal) ==
        RETURN_ERR) {
        MAPF_ERR("Failed to read ap_reporting_channel_utilization_threshold parameter - setting "
                 "default value");
        return false;
    }

    if (retVal < 0) {
        MAPF_ERR("ap_reporting_channel_utilization_threshold is configured to a negative value");
        return false;
    }

    ap_reporting_channel_utilization_threshold = retVal;

    return true;
}

bool cfg_get_assoc_sta_traffic_stats_inclusion_policy(
    bool &assoc_sta_traffic_stats_inclusion_policy)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("assoc_sta_traffic_stats_inclusion_policy", &retVal) ==
        RETURN_ERR) {
        MAPF_ERR("Failed to read assoc_sta_traffic_stats_inclusion_policy parameter - setting "
                 "default value");
        return false;
    }

    assoc_sta_traffic_stats_inclusion_policy = retVal > 0;

    return true;
}

bool cfg_get_assoc_sta_link_metrics_inclusion_policy(bool &assoc_sta_link_metrics_inclusion_policy)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("assoc_sta_link_metrics_inclusion_policy", &retVal) ==
        RETURN_ERR) {
        MAPF_ERR("Failed to read assoc_sta_link_metrics_inclusion_policy parameter - setting "
                 "default value");
        return false;
    }

    assoc_sta_link_metrics_inclusion_policy = retVal > 0;

    return true;
}

bool cfg_get_assoc_wifi6_sta_status_report_inclusion_policy(
    bool &assoc_wifi6_sta_status_report_inclusion_policy)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("assoc_wifi6_sta_status_report_inclusion_policy", &retVal) ==
        RETURN_ERR) {
        MAPF_ERR(
            "Failed to read assoc_wifi6_sta_status_report_inclusion_policy parameter - setting "
            "default value");
        return false;
    }

    assoc_wifi6_sta_status_report_inclusion_policy = retVal > 0;

    return true;
}

bool cfg_get_steering_policy(unsigned int &steering_policy)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("steering_policy", &retVal) == RETURN_ERR) {
        MAPF_ERR("Failed to read steering_policy parameter - setting default value");
        return false;
    }

    steering_policy = retVal;

    return true;
}

bool cfg_get_channel_utilization_threshold(unsigned int &channel_utilization_threshold)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("channel_utilization_threshold", &retVal) == RETURN_ERR) {
        MAPF_ERR("Failed to read channel_utilization_threshold parameter - setting default value");
        return false;
    }

    if (retVal < 0) {
        MAPF_ERR("channel_utilization_threshold is configured to a negative value");
        return false;
    }

    channel_utilization_threshold = retVal;

    return true;
}

bool cfg_get_agent_steering(int &mode, int &threshold_dbm)
{
    bool ok = cfg_get_prplmesh_param_int_default("agent_steering", &mode, 0) == RETURN_OK;
    ok &= cfg_get_prplmesh_param_int_default("agent_steering_threshold_dbm", &threshold_dbm,
                                             -75) == RETURN_OK;
    if (mode < 0 || mode > 2) {
        mode = 0;
    }
    if (threshold_dbm > 0 || threshold_dbm < -110) {
        threshold_dbm = -75;
    }
    return ok;
}

bool cfg_get_legacy_client_steering(bool &enable)
{
    int value = 0;
    bool ok   = cfg_get_prplmesh_param_int_default("legacy_client_steering", &value, 0) == RETURN_OK;
    enable    = value == 1;
    return ok;
}

bool cfg_get_follow_controller_24g_channel(bool &enable)
{
    int value = 1;
    bool ok =
        cfg_get_prplmesh_param_int_default("follow_controller_24g_channel", &value, 1) == RETURN_OK;
    enable = value == 1;
    return ok;
}

bool cfg_get_roaming_24g_margin(int &margin_db)
{
    return cfg_get_prplmesh_param_int_default("roaming_24g_margin_db", &margin_db, 6) ==
           RETURN_OK;
}

bool cfg_get_roaming_scan_links(int &mode)
{
    return cfg_get_prplmesh_param_int_default("roaming_scan_links", &mode, 1) == RETURN_OK;
}

bool cfg_get_roaming_threshold_above_link(int &percent)
{
    return cfg_get_prplmesh_param_int_default("roaming_threshold_above_link_percent", &percent,
                                              3) == RETURN_OK;
}

bool cfg_get_agent_roaming_thresholds(std::vector<sAgentRoamingThreshold> &thresholds)
{
    thresholds.clear();
    std::unordered_map<std::string, std::string> macs, thr, thr_24g;
    if (cfg_uci_get_all_options_by_section_type((char *)"prplmesh", (char *)"agent",
                                                (char *)"al_mac", macs) != RETURN_OK) {
        return false;
    }
    cfg_uci_get_all_options_by_section_type((char *)"prplmesh", (char *)"agent",
                                            (char *)"roaming_threshold_dbm", thr);
    cfg_uci_get_all_options_by_section_type((char *)"prplmesh", (char *)"agent",
                                            (char *)"roaming_threshold_24g_dbm", thr_24g);

    auto dbm_of = [](const std::unordered_map<std::string, std::string> &m,
                     const std::string &section) {
        auto it = m.find(section);
        if (it == m.end()) {
            return 0;
        }
        int dbm = static_cast<int>(beerocks::string_utils::stoi(it->second));
        return (dbm < 0 && dbm >= -110) ? dbm : 0;
    };
    for (const auto &entry : macs) {
        sAgentRoamingThreshold t;
        t.al_mac            = entry.second;
        t.threshold_dbm     = dbm_of(thr, entry.first);
        t.threshold_24g_dbm = dbm_of(thr_24g, entry.first);
        if (t.threshold_dbm || t.threshold_24g_dbm) {
            thresholds.push_back(t);
        }
    }
    return true;
}

bool cfg_get_rcpi_steering_threshold(unsigned int &rcpi_steering_threshold)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int("rcpi_steering_threshold", &retVal) == RETURN_ERR) {
        MAPF_ERR("Failed to read rcpi_steering_threshold parameter - setting default value");
        return false;
    }

    if (retVal < 0) {
        MAPF_ERR("rcpi_steering_threshold is configured to a negative value");
        return false;
    }

    rcpi_steering_threshold = retVal;

    return true;
}

bool get_check_connectivity_to_controller_enable(bool &check_connectivity_enable)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("check_connectivity_to_controller_enable", &retVal,
                                           DEFAULT_CHECK_CONNECTIVITY_TO_CONTROLLER_ENABLE) ==
        RETURN_ERR) {
        MAPF_INFO("Failed to read check_connectivity_to_controller_enable parameter");
        return false;
    }

    check_connectivity_enable = (retVal == 1);
    return true;
}

bool get_check_indirect_connectivity_to_controller_enable(bool &check_indirect_connectivity_enable)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default(
            "check_indirect_connectivity_to_controller_enable", &retVal,
            DEFAULT_CHECK_INDIRECT_CONNECTIVITY_TO_CONTROLLER_ENABLE) == RETURN_ERR) {
        MAPF_INFO("Failed to read check_indirect_connectivity_to_controller_enable parameter");
        return false;
    }

    check_indirect_connectivity_enable = (retVal == 1);
    return true;
}

bool get_controller_discovery_timeout_seconds(std::chrono::seconds &timeout_seconds)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("controller_discovery_timeout_seconds", &retVal,
                                           DEFAULT_CONTROLLER_DISCOVERY_TIMEOUT_SEC.count()) ==
        RETURN_ERR) {
        MAPF_INFO("Failed to read controller_discovery_timeout_seconds parameter - setting "
                  "default value");
        return false;
    }

    timeout_seconds = std::chrono::seconds{retVal};
    return true;
}

bool get_controller_message_timeout_seconds(std::chrono::seconds &timeout_seconds)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default("controller_message_timeout_seconds", &retVal,
                                           DEFAULT_CONTROLLER_MESSAGE_TIMEOUT_SEC.count()) ==
        RETURN_ERR) {
        MAPF_INFO("Failed to read controller_message_timeout_seconds parameter - setting "
                  "default value");
        return false;
    }

    timeout_seconds = std::chrono::seconds{retVal};
    return true;
}

bool get_controller_heartbeat_state_timeout_seconds(std::chrono::seconds &timeout_seconds)
{
    int retVal = -1;
    if (cfg_get_prplmesh_param_int_default(
            "controller_heartbeat_state_timeout_seconds", &retVal,
            DEFAULT_CONTROLLER_HEARTBEAT_STATE_TIMEOUT_SEC.count()) == RETURN_ERR) {
        MAPF_INFO("Failed to read controller_heartbeat_state_timeout_seconds parameter - setting "
                  "default value");
        return false;
    }

    timeout_seconds = std::chrono::seconds{retVal};
    return true;
}

bool cfg_get_private_bridge_iface(std::string &bridge_iface)
{
    if (bpl_cfg_get_backhaul_wire_iface(bridge_iface) && !bridge_iface.empty()) {
        return true;
    }

    bridge_iface = DEFAULT_PRIVATE_BRIDGE_IFACE;
    return false;
}

bool cfg_get_guest_bridge_iface(std::string &bridge_iface)
{
    bridge_iface = DEFAULT_GUEST_BRIDGE_IFACE;
    return true;
}

bool cfg_get_is_traffic_separation_enabled(bool &is_traffic_separation_enabled)
{
    is_traffic_separation_enabled = DEFAULT_IS_TRAFFIC_SEPARATION_ENABLED;
    return true;
}

bool cfg_get_traffic_separation_private_vid(int &private_vid)
{
    private_vid = DEFAULT_PRIVATE_VLAN_ID;
    return true;
}

bool cfg_get_traffic_separation_guest_vid(int &guest_vid)
{
    guest_vid = DEFAULT_GUEST_VLAN_ID;
    return true;
}

bool cfg_commit_changes() { return uci_commit_changes("prplmesh"); }

bool get_friendly_name(std::string &friendly_name)
{
    if (!read_device_info_file("/proc/sys/kernel/hostname", friendly_name)) {
        return get_model_name(friendly_name);
    }
    return true;
}

bool get_serial_number(std::string &serial_number)
{
    if (!read_device_info_file("/sys/firmware/devicetree/base/serial-number", serial_number) &&
        !read_device_info_file("/proc/device-tree/serial-number", serial_number) &&
        !read_device_info_file("/tmp/sysinfo/board_name", serial_number)) {
        serial_number = "openwrt-prplmesh";
    }
    return true;
}

bool get_software_version(std::string &software_version)
{
    software_version = beerocks::version::get_module_version();
    return true;
}

bool get_manufacturer(std::string &manufacturer)
{
    if (!read_device_info_file("/tmp/sysinfo/board_name", manufacturer)) {
        manufacturer = "OpenWrt";
        return true;
    }

    auto separator = manufacturer.find(',');
    if (separator != std::string::npos) {
        manufacturer.erase(separator);
    }
    return true;
}

bool get_model_name(std::string &model_name)
{
    if (!read_device_info_file("/tmp/sysinfo/model", model_name)) {
        model_name = "OpenWrt";
    }
    return true;
}

bool get_model_number(std::string &model_number)
{
    if (!read_device_info_file("/tmp/sysinfo/board_name", model_number)) {
        return get_model_name(model_number);
    }
    return true;
}

bool get_ruid_chipset_vendor(const sMacAddr &ruid, std::string &chipset_vendor)
{
    (void)ruid;
    chipset_vendor = "generic-nl80211";
    return true;
}

bool get_max_prioritization_rules(uint32_t &max_prioritization_rules)
{
    max_prioritization_rules = 1;
    return true;
}

} // namespace bpl
} // namespace beerocks
