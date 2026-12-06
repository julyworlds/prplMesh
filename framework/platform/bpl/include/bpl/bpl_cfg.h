/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2016-2022 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _BPL_CFG_H_
#define _BPL_CFG_H_

#include "bpl.h"
#include "bpl_err.h"

#include <bcl/son/son_wireless_utils.h>

#include <memory>
#include <net/if.h>
#include <stdint.h>
#include <string>
#include <vector>

namespace beerocks {
namespace nbapi {
class Ambiorix;
}
namespace bpl {

/****************************************************************************/
/******************************* Definitions ********************************/
/****************************************************************************/

/**
 * @brief The possible clients measurement modes are:
 * disable_all - No client is measured (there are some use-cases where prplmesh doesn't manage the clients in the platform)
 * enable_all - The default configuration. All connected clients are measured.
 * only_clients_selected_for_steering - Only clients that are selected for steering (by sending
 * the ACTION_MONITOR_STEERING_CLIENT_SET_REQUEST to the monitor) will be measured. This mode is useful for systems with
 * many clients where only several are configured for steering - so no need to monitor the rest of clients.
 */
enum class eClientsMeasurementMode : uint8_t {
    DISABLE_ALL = 0,
    ENABLE_ALL,
    ONLY_CLIENTS_SELECTED_FOR_STEERING
};
// Enum AutoPrint generated code snippet begining- DON'T EDIT!
// clang-format off
static const char *eClientsMeasurementMode_str(eClientsMeasurementMode enum_value) {
    switch (enum_value) {
    case eClientsMeasurementMode::DISABLE_ALL:                        return "eClientsMeasurementMode::DISABLE_ALL";
    case eClientsMeasurementMode::ENABLE_ALL:                         return "eClientsMeasurementMode::ENABLE_ALL";
    case eClientsMeasurementMode::ONLY_CLIENTS_SELECTED_FOR_STEERING: return "eClientsMeasurementMode::ONLY_CLIENTS_SELECTED_FOR_STEERING";
    }
    static std::string out_str = std::to_string(int(enum_value));
    return out_str.c_str();
}
inline std::ostream &operator<<(std::ostream &out, eClientsMeasurementMode value) { return out << eClientsMeasurementMode_str(value); }
// clang-format on
// Enum AutoPrint generated code snippet end

/* Wi-Fi Settings */
#define BPL_DEV_INFO_LEN (32 + 4) /* Device information string length */
#define BPL_SSID_LEN (32 + 1)     /* Maximal length of Wi-Fi SSID */
#define BPL_PASS_LEN (64 + 1)     /* Maximal length of Wi-Fi password */
#define BPL_SEC_LEN 32            /* Maximal length of Wi-Fi security string */
#define BPL_NUM_OF_INTERFACES 7   /* Maximal number of Interfaces: (3 APs + 3 STAs) + 1 Wired */
#define BPL_MNS_DATA_LEN 256      /* Maximal length of BPL MNS data */
#define BPL_BACK_VAPS_GROUPS 4 /* Backhaul VAPs Groups size, group contain 1 Vap for every radio */
#define BPL_BACK_VAPS_IN_GROUP 3   /* Number of VAPs in 1 VAP group */
#define BPL_MAC_ADDR_OCTETS_LEN 6  /* Number of octets in mac address */
#define BPL_IPV4_ADDR_OCTETS_LEN 4 /* Number of octets in ipv4 address */
#define BPL_BACKHAUL_BAND_LEN 7    /* Max length of backhaul preferred band: 2.4GHz/5GHz/auto */

/* Radio Direction */
#define BPL_RADIO_BAND_AUTO 0
#define BPL_RADIO_FRONT 0
#define BPL_RADIO_BACK 1

/* Radio Band */
#define BPL_RADIO_BAND_5G 5
#define BPL_RADIO_BAND_2G 2
#define BPL_RADIO_BAND_6G 6

/* Platform Management Mode */
#define BPL_MGMT_MODE_MULTIAP_CONTROLLER_AGENT 0 /* EasyMesh controller and agent */
#define BPL_MGMT_MODE_MULTIAP_CONTROLLER 1       /* EasyMesh controller */
#define BPL_MGMT_MODE_MULTIAP_AGENT 2            /* EasyMesh agent */
#define BPL_MGMT_MODE_NONPRPL_CONTROLLER_AGENT 3 /* Non-prpl controller and agent */
#define BPL_MGMT_MODE_NOT_MULTIAP 4              /* Non EasyMesh */

/* Platform Certification Mode */
#define BPL_CERTIFICATION_MODE_OFF 0
#define BPL_CERTIFICATION_MODE_ON 1

/* Platform Information */
#define BPL_USER_PASS_LEN (64 + 1)           /* Maximal length of USER_PASS */
#define BPL_SERIAL_NUMBER_LEN (64 + 1)       /* Maximal length of SERIAL_NUMBER */
#define BPL_LOAD_STEER_ON_VAPS_LEN (127 + 1) /* Maximal length of LOAD_STEER_ON_VAPS string */
#define BPL_COUNTRY_CODE_LEN (2 + 1)         /* Maximal length of "2 letters country code" */

/* Platform notification types */
#define BPL_NOTIF_VER_MISMATCH 1 /* Version mismatch detected */
#define BPL_NOTIF_ERROR 2        /* Error notification */
#define BPL_NOTIF_WPS_START 3    /* WPS button pressed */
#define BPL_NOTIF_MNS_OPER 4     /* MNS operation request */
#define BPL_NOTIF_WPS_COMPLETE 5 /* Set WPS Status */

/* Wi-Fi Security Mode Strings */
#define BPL_WLAN_SEC_NONE_STR "None"
#define BPL_WLAN_SEC_WEP64_STR "WEP-64"
#define BPL_WLAN_SEC_WEP128_STR "WEP-128"
#define BPL_WLAN_SEC_WPA_PSK_STR "WPA-Personal"
#define BPL_WLAN_SEC_WPA2_PSK_STR "WPA2-Personal"
#define BPL_WLAN_SEC_WPA_WPA2_PSK_STR "WPA-WPA2-Personal"
#define BPL_WLAN_SEC_WPA2_WPA3_PSK_STR "WPA2-WPA3-Personal"
#define BPL_WLAN_SEC_WPA3_PSK_STR "WPA3-Personal"

/* Gateway database */
#define BPL_GW_DB_MANAGE_MODE_LEN (127 + 1) /* Maximal length of MANAGEMENT MODE string */

/* Default values */
constexpr char DEFAULT_AGENT_MAC[]                   = "00:00:00:00:00:00";
constexpr char DEFAULT_AIRTIES_CLOUD_CLIENT_ID[]     = "";
constexpr char DEFAULT_AIRTIES_CLOUD_CLIENT_SECRET[] = "";
constexpr uint8_t DEFAULT_WIFI_RADIO_TEMPERATURE     = 0;

constexpr int DEFAULT_STOP_ON_FAILURE_ATTEMPTS            = 1;
constexpr int DEFAULT_DFS_REENTRY                         = 1;
constexpr int DEFAULT_BAND_STEERING                       = 0;
constexpr int DEFAULT_CLIENT_ROAMING                      = 0;
constexpr int DEFAULT_CHANNEL_SELECT_TASK                 = 1;
constexpr int DEFAULT_DYNAMIC_CHANNEL_SELECT_TASK         = 1;
constexpr int DEFAULT_DIAGNOSTICS_MEASUREMENTS            = 1;
constexpr int DEFAULT_DIAGNOSTICS_POLLING_RATE_SEC        = 10;
constexpr int DEFAULT_IRE_ROAMING                         = 1;
constexpr int DEFAULT_11K_ROAMING                         = 1;
constexpr int DEFAULT_HEALTH_CHECK                        = 0;
constexpr int DEFAULT_LOAD_BALANCING                      = 0;
constexpr int DEFAULT_OPTIMAL_PATH_PREFER_SIGNAL_STRENGTH = 0;
constexpr int DEFAULT_ROAMING_HYSTERESIS_PERCENT_BONUS    = 10;
constexpr int DEFAULT_DAISY_CHAINING_DISABLED             = 0;
constexpr std::chrono::milliseconds DEFAULT_STEERING_DISASSOC_TIMER_MSEC{200};

// by-default the persistent DB is disabled to allow backwards compatability
// if the parameter is not configured in the prplmesh config and set to 1, DB is disabled
constexpr int DEFAULT_PERSISTENT_DB = 0;
// The default value in seconds for the interval between periodic commits of persistent DB data.
constexpr unsigned int DEFAULT_COMMIT_CHANGES_INTERVAL_VALUE_SEC = 10;
// the DB of clients is limited in size to prevent high memory consumption
// this is configurable to enable flexibility and support for low-memory platforms
// by default, the number of clients's configuration to be cached is limited to 256
constexpr int DEFAULT_CLIENTS_PERSISTENT_DB_MAX_SIZE = 256;
// the DB of client's steer history is limited in size to prevent high memory consumption
// this is configurable to enable flexibility and support for low-memory platforms
// by default, the number of steer history entries is limited to 24
constexpr int DEFAULT_STEER_HISTORY_PERSISTENT_DB_MAX_SIZE = 24;
// the persistent data of clients has aging limit
// by default, the limit is 365 days scaled to minutes, but it is configurable via the UCI
constexpr int DEFAULT_MAX_TIMELIFE_DELAY_MINUTES = 365 * 24 * 60;
// the timelife of unfriendly-devices is set separately and can be shorter than the timelife
// TODO: add description of "unfriendly-device" and how it is determined
// by default, the limit is 1 day scaled to minutes, but it is configurable via the UCI
constexpr int DEFAULT_UNFRIENDLY_DEVICE_MAX_TIMELIFE_DELAY_MINUTES = 1 * 24 * 60;
// the persistent DB's aging mechanism needs to be checked periodically.
// by default, the interval in which the aging mechanism needs to be checked is once per hour.
constexpr int DEFAULT_PERSISTENT_DB_AGING_INTERVAL_SEC = 3600;
// by default zwdfs functionality is disabled
constexpr int DEFAULT_ZWDFS_DISABLE = 0;
// Channel ranking used to determine best channel candidate.
// Using threshold to avoid high frequency channel switch.
// By default best channel ranking threshold is 0.
constexpr int DEFAULT_BEST_CHANNEL_RANKING_TH = 0;
// Duration (in TUs) of each per-channel beacon measurement request in a multi-channel 11k query.
constexpr uint16_t DEFAULT_MULTI_CHAN_BCN_REQ_DURATION = 20;

// Default Multi-AP Profile is R2
constexpr int DEFAULT_MULTI_AP_PROFILE = 2;

// Link metrics tasks send request with this interval.
constexpr std::chrono::seconds DEFAULT_LINK_METRICS_REQUEST_INTERVAL_VALUE_SEC{60};

/** IEEE1905 task requests with this interval. */
constexpr std::chrono::seconds DEFAULT_HIGHER_LAYER_REQUEST_INTERVAL_VALUE_SEC{60};

// Default DHCP tasks process lease information with this interval.
constexpr std::chrono::seconds DEFAULT_DHCP_MONITOR_INTERVAL_VALUE_SEC{300};

// Default policy for report unsuccessful associations.
constexpr int DEFAULT_UNSUCCESSFUL_ASSOC_REPORT_POLICY = 1;

// Default value in attempts per minute for maximum rate for reporting unsuccessful association attempts
constexpr unsigned int DEFAULT_UNSUCCESSFUL_ASSOC_MAX_REPORTING_ATTEMPTS_PER_MINUTE = 30;

// Default value for the diagnostics measurements interval in seconds
constexpr int DEFAULT_DIAGNOSTICS_MEASUREMENT_POLLING_RATE_SEC = 10;

// Default DCS Channel Pool
constexpr int BPL_DCS_CHANNEL_POOL_LEN    = 128;
constexpr char DEFAULT_DCS_CHANNEL_POOL[] = "0";

constexpr int DEFAULT_RSSI_MEASUREMENT_TIMEOUT_MSEC   = 10000;
constexpr int DEFAULT_BEACON_MEASUREMENT_TIMEOUT_MSEC = 6000;

// Default value in enabling controller connectivity task
constexpr bool DEFAULT_CHECK_CONNECTIVITY_TO_CONTROLLER_ENABLE = true;
// Default value in enabling checking indirect controller connectivity
constexpr bool DEFAULT_CHECK_INDIRECT_CONNECTIVITY_TO_CONTROLLER_ENABLE = true;
// Default value for controller discovery timeout in controller connectivity task
constexpr std::chrono::seconds DEFAULT_CONTROLLER_DISCOVERY_TIMEOUT_SEC{120};
// Default value for controller message timeout in controller connectivity task
constexpr std::chrono::seconds DEFAULT_CONTROLLER_MESSAGE_TIMEOUT_SEC{70};
// Default value for heartbeat state timeout in controller connectivity task
constexpr std::chrono::seconds DEFAULT_CONTROLLER_HEARTBEAT_STATE_TIMEOUT_SEC{30};

/* Metric Reporting policies (applied to a specific radio) */
// Default value for STA Metrics reporting RCPI threshold (encoded per [Table 9-176/802.11-2020])
constexpr unsigned int DEFAULT_STA_REPORTING_RCPI_THRESHOLD{0};
// Default value for STA Metrics reporting RCPI hysteresis margin override in decibels (dB)
constexpr unsigned int DEFAULT_STA_REPORTING_RCPI_HYSTERESIS_MARGIN_OVERRIDE_THRESHOLD{0};
// Default value for AP Metrics channel utilization reporting threshold
constexpr unsigned int DEFAULT_AP_REPORTING_CHANNEL_UTILIZATION_THRESHOLD{0};
// Default policy for inclusion of Associated STA Traffic Stats TLV
constexpr int DEFAULT_ASSOC_STA_TRAFFIC_STATS_INCLUSION_POLICY = 1;
// Default policy for inclusion of Associated STA Link Metrics TLV
constexpr int DEFAULT_ASSOC_STA_LINK_METRICS_INCLUSION_POLICY = 1;
// Default policy for inclusion of Associated Wi-Fi 6 STA Status Report TLV
constexpr int DEFAULT_ASSOC_WIFI6_STA_STATUS_REPORT_INCLUSION_POLICY = 1;

/* Steering policies (applied to a specific radio) */
// Default value for steering policy
constexpr unsigned int DEFAULT_STEERING_POLICY{0};
// Default value for channel utilization threshold
// Defined per Basic Service Set (BSS) Load element [Section 9.4.2.27/802.11-2020]
constexpr unsigned int DEFAULT_CHANNEL_UTILIZATION_THRESHOLD{0};
// Default value for RCPI steering threshold (encoded per [Table 9-176/802.11-2020])
constexpr unsigned int DEFAULT_RCPI_STEERING_THRESHOLD{0};

/* Bridge names */
constexpr char DEFAULT_PRIVATE_BRIDGE_IFACE[] = "br-lan";
constexpr char DEFAULT_GUEST_BRIDGE_IFACE[]   = "br-guest";

/* Traffic separation configuration */
// Default enable flag for traffic separation
constexpr bool DEFAULT_IS_TRAFFIC_SEPARATION_ENABLED = false;
// Default private network VLAN id
constexpr int DEFAULT_PRIVATE_VLAN_ID = 10;
// Default guest network VLAN id
constexpr int DEFAULT_GUEST_VLAN_ID = 20;

/****************************************************************************/
/******************************* Structures *********************************/
/****************************************************************************/

/* Error Notification */
struct BPL_ERROR {

    /* Error code of type BPL_ERR_... */
    int code;

    /* Custom string data reported by the module */
    char data[BPL_ERROR_STRING_LEN];
};

/* Wi-Fi Credentials */
struct BPL_WIFI_CREDENTIALS {

    /* Wi-Fi SSID */
    char ssid[BPL_SSID_LEN];

    /* Wi-Fi KeyPassphrase */
    char pass[BPL_PASS_LEN];

    /* Wi-Fi Security Mode */
    char sec[BPL_SEC_LEN];
};

/* WPS Trigger params */
struct BPL_WPS_PARAMS {

    /* Wi-Fi interface name */
    char ifname[IFNAMSIZ];

    /* wps type (0-pbc, 1-pin) */
    int wps_type;
};

enum BPL_WPS_TYPE { BPL_WPS_PBC = 0, BPL_WPS_PIN };
// Enum AutoPrint generated code snippet begining- DON'T EDIT!
// clang-format off
static const char *BPL_WPS_TYPE_str(BPL_WPS_TYPE enum_value) {
    switch (enum_value) {
    case BPL_WPS_PBC: return "BPL_WPS_PBC";
    case BPL_WPS_PIN: return "BPL_WPS_PIN";
    }
    static std::string out_str = std::to_string(int(enum_value));
    return out_str.c_str();
}
inline std::ostream &operator<<(std::ostream &out, BPL_WPS_TYPE value) { return out << BPL_WPS_TYPE_str(value); }
// clang-format on
// Enum AutoPrint generated code snippet end

/* MNS operation params */
struct BPL_MNS_PARAMS {
    /* operation of type BPL_MNS_OP_... */
    int op;

    /* data */
    char data[BPL_MNS_DATA_LEN];
};

enum BPL_MNS_OP {
    BPL_MNS_OP_RESET = 0,
};
// Enum AutoPrint generated code snippet begining- DON'T EDIT!
// clang-format off
static const char *BPL_MNS_OP_str(BPL_MNS_OP enum_value) {
    switch (enum_value) {
    case BPL_MNS_OP_RESET: return "BPL_MNS_OP_RESET";
    }
    static std::string out_str = std::to_string(int(enum_value));
    return out_str.c_str();
}
inline std::ostream &operator<<(std::ostream &out, BPL_MNS_OP value) { return out << BPL_MNS_OP_str(value); }
// clang-format on
// Enum AutoPrint generated code snippet end

/* Interface state for the platform*/
struct BPL_NOTIF_WPS_COMPLETE_NOTIFICATION {

    /* Wi-Fi SSID */
    char ssid[BPL_SSID_LEN];

    /* Wi-Fi KeyPassphrase */
    char pass[BPL_PASS_LEN];

    /* Wi-Fi Security Mode */
    char sec[BPL_SEC_LEN];

    /* Wi-Fi interface name */
    char ifname[IFNAMSIZ];

    /* WPS Status success=0/fail=1*/
    int status;
};

/* WLAN params */
struct BPL_WLAN_PARAMS {

    /* Wi-Fi AP enable */
    int enabled;

    /* Wi-Fi Channel (0 for ACS) */
    int channel;

    /* Sub band DFS channel enable */
    bool sub_band_dfs;

    /* country code */
    char country_code[BPL_COUNTRY_CODE_LEN];
};

/**
 * a structure to couple together radio-number (also correlates to slave-number) and interface name
 */
struct BPL_WLAN_IFACE {
    int radio_num;
    char ifname[IFNAMSIZ];
    eFreqType freq_type;
};

/****************************************************************************/
/******************************** Functions *********************************/
/****************************************************************************/

/**
 * @brief Register the process-local NBAPI data model used by BPL cfg.
 *
 * Supported on DM backend. Linux/UCI backends ignore the pointer.
 *
 * @param[in] dm NBAPI data model object.
 */
void set_nbapi_dm(const std::shared_ptr<nbapi::Ambiorix> &dm);

/**
 * Returns whether the current platform is configured as Master.
 *
 * @return 1 Master.
 * @return 0 IRE.
 * @return -1 Error.
 */
int cfg_is_master();

/*
 * Returns whether the current platform has non-prplmesh controller
 *
 * return 1 for non-prplmesh controller
 * return 0 for prplmesh controller
 */
int cfg_is_non_prplmesh_controller();

/**
 * Returns the current management mode configuration.
 *
 * @return valid possibilities:
 *   BPL_MGMT_MODE_MULTIAP_CONTROLLER_AGENT,
 *   BPL_MGMT_MODE_MULTIAP_CONTROLLER,
 *   BPL_MGMT_MODE_MULTIAP_AGENT,
 *   BPL_MGMT_MODE_NOT_MULTIAP
 * @return -1 Error.
 */
int cfg_get_management_mode();

/**
 * @param reference to set the current management mode str
 * 
 * @returns <0 on error
 */
int cfg_get_management_mode(std::string &mode);

/**
 * @param reference to set the current management mode str from Agent Info
 *
 * @returns RETURN_OK on success, RETURN_ERR on error
 */
int cfg_get_management_mode_agent_info(std::string &mode);

/**
 * Returns certification mode value.
 *
 * @return BPL_CERTIFICATION_MODE_ON Certification mode is ON.
 * @return BPL_CERTIFICATION_MODE_OFF Certification mode is OFF.
 * @return -1 Error.
 */
int cfg_get_certification_mode();

/**
 * Returns the comma-separated list of VAPs to steer on.
 *
 * @param [int] num_of_interfaces Max num of interfaces.
 * @param [out] load_steer_on_vaps VAPs to steer on (up to 128 bytes in length).
 *
 * @return 0 Success.
 * @return -1 Error.
 */
int cfg_get_load_steer_on_vaps(int num_of_interfaces,
                               char load_steer_on_vaps[BPL_LOAD_STEER_ON_VAPS_LEN]);

/**
 *
 */
int cfg_get_dcs_channel_pool(const BPL_WLAN_IFACE &iface,
                             char channel_pool[BPL_DCS_CHANNEL_POOL_LEN]);

/**
 * Returns the maximum number of failures allowed on agent before stopping its execution.
 *
 * @return Maximum number of failures allowed or 0 to retry indefinitely.
 * @return -1 Error.
 */
int cfg_get_stop_on_failure_attempts();

/**
 * Returns whether the platform is in onboarding state.
 *
 * @return 1 Platform is in onboarding state.
 * @return 0 Platform is NOT in onboarding state.
 * @return -1 Error.
 */
int cfg_is_onboarding();

/**
 * @brief Returns whether Band Steering feature is enabled or not.
 *
 * @param [out] enable true if the Band Steering is enabled and false otherwise.
 * @return true on success, otherwise false.
 */
bool cfg_get_band_steering(bool &band_steering);

/**
 * @brief Sets Band Steering in configuration.
 *
 * @param[in] band_steering  true for enabled band_steering.
 * @return true on success, otherwise false
 */
bool cfg_set_band_steering(bool band_steering);

/**
 * @brief Returns whether Daisy Chaining feature is enabled or not.
 *
 * @param [out] enable true if the Daisy Chaining is enabled and false otherwise.
 * @return true on success, otherwise false.
 */
bool cfg_get_daisy_chaining_disabled(bool &daisy_chaining_disabled);

/**
 * @brief Sets Daisy Chaining in configuration.
 *
 * @param[in] daisy_chaining_disabled  true for enabled daisy_chaining_disabled.
 * @return true on success, otherwise false
 */
bool cfg_set_daisy_chaining_disabled(bool daisy_chaining_disabled);

/**
 * @brief Returns whether 11k Roaming feature is enabled or not.
 *
 * @param [out] enable true if the 11k Roaming is enabled and false otherwise.
 * @return true on success, otherwise false.
 */
bool cfg_get_client_11k_roaming(bool &eleven_k_roaming);

/**
 * @brief Sets 11k Roaming in configuration.
 *
 * @param[in] band_steering  true for enabled 11k Roaming.
 * @return true on success, otherwise false
 */
bool cfg_set_client_11k_roaming(bool eleven_k_roaming);

/**
 * @brief Returns whether Client Roaming feature is enabled or not.
 *
 * @param [out] enable true if the Client Roaming is enabled and false otherwise.
 * @return true on success, otherwise false.
 */
bool cfg_get_client_roaming(bool &client_roaming);

/**
 * @brief Sets Client Roaming in configuration.
 *
 * @param[in] client_roaming  true for enabled client_roaming.
 * @return true on success, otherwise false
 */
bool cfg_set_client_roaming(bool client_roaming);

/**
 * @brief Returns whether Load Balancing feature is enabled or not.
 *
 * @param [out] enable true if the Load Balancing is enabled and false otherwise.
 * @return true on success, otherwise false.
 */
bool cfg_get_load_balancing(bool &load_balancing);

/**
 * @brief Sets Load Balancing in configuration.
 *
 * @param[in] load_balancing true for enabled Load Balancing.
 * @return true on success, otherwise false
 */
bool cfg_set_load_balancing(bool load_balancing);

/**
 * @brief Returns whether Channel Select Task is enabled or not.
 *
 * @param [out] enable true if the Channel Select Task is enabled and false otherwise.
 * @return true on success, otherwise false.
 */
bool cfg_get_channel_select_task(bool &channel_select_task);

/**
 * @brief Sets Channel Select Task in configuration.
 *
 * @param[in] channel_select_task  true for enabled channel_select_task.
 * @return true on success, otherwise false
 */
bool cfg_set_channel_select_task(bool channel_select_task);

/**
 * @brief Returns whether DFS Re-Entry is enabled or not.
 *
 *@param [out] enable true if the DFS Re-Entry is enabled and false otherwise.
 * @return true on success, otherwise false.
 */
bool cfg_get_dfs_reentry(bool &dfs_reentry_enabled);

/**
 * @brief Sets DFS Re-Entry option in configuration.
 *
 * @param[in] dfs_reentry_enabled  true for enabled dfs_reentry_enabled.
 * @return true on success, otherwise false
 */
bool cfg_set_dfs_reentry(bool dfs_reentry_enabled);

/**
 * @brief Returns whether DFS Task is enabled or not.
 *
 * @param [out] enable true if the DFS Task is enabled and false otherwise.
 * @return true on success, otherwise false.
 */
bool cfg_get_dfs_task(bool &dfs_task_enabled);

/**
 * @brief Sets DFS Task in configuration.
 *
 * @param[in] dfs_task_enabled  true for enabled dfs_task_enabled.
 * @return true on success, otherwise false
 */
bool cfg_set_dfs_task(bool dfs_task_enabled);

/**
 * @brief Returns whether Health Check Task is enabled or not.
 *
 *@param [out] enable true if the Health Check Task is enabled and false otherwise.
 * @return true on success, otherwise false.
 */
bool cfg_get_health_check(bool &health_check_enabled);

/**
 * @brief Sets Health Check Task in configuration.
 *
 * @param[in] health_check_enabled  true for enabled dfs_task_enabled.
 * @return true on success, otherwise false
 */
bool cfg_set_health_check(bool health_check_enabled);

/**
 * @brief Returns whether IRE Roaming Flag is enabled or not.
 *
 *@param [out] enable true if the IRE Roaming Flag is enabled and false otherwise.
 * @return true on success, otherwise false.
 */
bool cfg_get_ire_roaming(bool &ire_roaming);

/**
 * @brief Sets IRE Roaming Flag in configuration.
 *
 * @param[in] ire_roaming IRE Roaming Flag.
 * @return true on success, otherwise false
 */
bool cfg_set_ire_roaming(bool ire_roaming);

/**
 * @brief Returns whether Optimal Path Task Prefer Signal Strenght is enabled or not.
 *
 *@param [out] enable true if the Prefer Signal Strenght is enabled and false otherwise.
 * @return true on success, otherwise false.
 */
bool cfg_get_optimal_path_prefer_signal_strenght(bool &optimal_path_prefer_signal_strenght);

/**
 * @brief Sets Optimal Path Prefer Signal Strenght in configuration.
 *
 * @param[in] health_check_enabled  true for enabled preference.
 * @return true on success, otherwise false
 */
bool cfg_set_optimal_path_prefer_signal_strenght(bool optimal_path_prefer_signal_strenght);

/**
 * @brief Returns whether Statistics Polling Task is enabled or not.
 *
 *@param [out] enable true if the Statistics Polling Task is enabled and false otherwise.
 * @return true on success, otherwise false.
 */
bool cfg_get_diagnostics_measurements(bool &diagnostics_measurements);

/**
 * @brief Sets Statistics Polling Task in configuration.
 *
 * @param[in] health_check_enabled  true for enabled preference.
 * @return true on success, otherwise false
 */
bool cfg_set_diagnostics_measurements(bool diagnostics_measurements);

/**
 * @brief Returns the Statistics Polling Task poll rate in seconds.
 *
 *@param [out] diagnostics_measurements_polling_rate_sec value from uci config if present,
 * 10seconds default value otherwise
 * @return true on success, otherwise false.
 */
bool cfg_get_diagnostics_measurements_polling_rate_sec(
    int &diagnostics_measurements_polling_rate_sec);

/**
 * @brief Sets the Statistics Polling Task poll rate in seconds in configuration.
 *
 * @param[in] diagnostics_measurements_polling_rate_sec poll rate in seconds
 * @return true on success, otherwise false
 */
bool cfg_set_diagnostics_measurements_polling_rate_sec(
    const int &diagnostics_measurements_polling_rate_sec);

/**
 * Returns miscellaneous Wi-Fi parameters.
 *
 * @param [in] iface Interface name for the requested parameters.
 * @param [out] WLAN parameters structure.
 *
 * NOTE: NULL output parameters should not be filled.
 *
 * @return 0 Success.
 * @return -1 Error.
 */
int cfg_get_wifi_params(const std::string &iface, struct BPL_WLAN_PARAMS *wlan_params);

/**
 * Returns universal index for given radio name
 *
 * @param [in] iface Interface name for the requested parameters.
 * @param [out] index.
 *
 * Rationals: why to do this
 *
 * interfaces name varies among boards, i.e.
 *   wlan0/wlan1/wlan2
 *   wlan1/wlan2/wlan4
 * even in data model, alias name varies, i.e
 *   wlan0 -> radio0
 *   wlan0 -> radio0_band0
 *
 * in some cases, deterministic & unique identifier is wanted
 * i.e. in log usage, we need to distinguish log lines from different radios
 *
 * @return 0 Success.
 * @return -1 Error.
 */
int cfg_get_wifi_universal_index(const std::string &iface, int &index);

/**
 * Returns the preferred radio band for wireless backhaul.
 *
 * @param[out] preferred_radio_band One of the BPL_RADIO_BAND_* values when non-null.
 *
 * @return 0 Success.
 * @return -1 Error.
 */
int cfg_get_preferred_radio_band(int *preferred_radio_band);

/**
 * Returns backhaul vaps list.
 *
 * @param [out] backhaul_vaps_buf buffer for backhaul vaps list.
 * @param [in]  buf_len buffer length.
 *
 * @return 0 Success.
 * @return -1 Error.
 */
int cfg_get_backhaul_vaps(char *backhaul_vaps_buf, const int buf_len);

/**
 * Returns the platform Wi-Fi settings.
 *
 * @param [in] radio_dir radio direction (BPL_RADIO_FRONT/BPL_RADIO_BACK)
 * @param [out] ssid SSID (up to 32 bytes in length).
 * @param [out] pass Password (up to 64 bytes in length).
 * @param [out] sec Security Mode (up to 32 bytes in length).
 *
 * NOTE: NULL output parameters should not be filled.
 *
 * @return 0 Success.
 * @return -1 Error.
 */
int cfg_get_beerocks_credentials(const int radio_dir, char ssid[BPL_SSID_LEN],
                                 char pass[BPL_PASS_LEN], char sec[BPL_SEC_LEN]);

/**
 * @brief Returns the platform SDL policy which is represented by 'mem_only_psk' flag.
 * 'mem_only_psk' flag sets whether the platform shall save the credentials in some encrypted DB so
 * the wpa-supplicant will get from there in runtime, without supply it on `connect` API, or not.
 *
 * @return mem_only_psk flag on success.
 * @return -1 Error.
 */
int cfg_get_security_policy();

/**
 * Set platform onboarding state.
 *
 * @param [in] enable, 0= disable, 1 = enable.
 *
 * @return 0 Success.
 * @return -1 Error.
 */
int cfg_set_onboarding(int enable);

/**
 * Notify the platform on onboarding completed.
 *
 * @param [in] ssid SSID (up to 32 bytes in length).
 * @param [in] pass Password (up to 64 bytes in length).
 * @param [in] sec Security Mode (up to 32 bytes in length).
 * @param [in] iface_name Interface name (up to 32 bytes in length).
 * @param [in] success Success of onboarding (0 - failure, 1 - success).
 */
int cfg_notify_onboarding_completed(const char ssid[BPL_SSID_LEN], const char pass[BPL_PASS_LEN],
                                    const char sec[BPL_SEC_LEN], const std::string &iface_name,
                                    const int success);

/**
 * Notify the platform about an error.
 *
 * @param [in] error_code Error code (of type BPL_ERR...)
 * @param [in] error_str "printf" style formatted string.
 *
 * @return 0 Success.
 * @return -1 Error.
 */
int cfg_notify_error(int code, const char str[BPL_ERROR_STRING_LEN]);

/**
 * Returns the platform administrator password.
 *
 * @param [out] pass Password (up to 64 bytes in length).
 *
 * @return 0 Success.
 * @return -1 Error.
 */
int cfg_get_administrator_credentials(char pass[BPL_USER_PASS_LEN]);

/**
 * Returns the STA interface for the specified radio id.
 *
 * @param [in] iface Interface name for the requested parameters.
 * @param [out] sta_iface name of STA interface (up to 32 bytes in length).
 *
 * @return 0 Success.
 * @return -1 Error, or no sta_iface is configured.
 */
int cfg_get_sta_iface(const std::string &iface, std::string &sta_iface);

/**
 * Returns the HOSTAP interface for the specified radio id.
 *
 * @param [in] radio_num radio number in prplmesh UCI for the requested parameters.
 * @param [out] hostap_iface name of HOSTAP interface (up to 32 bytes in length).
 *
 * @return 0 Success.
 * @return -1 Error, or no hostap_iface is configured.
 */
int cfg_get_hostap_iface(int32_t radio_num, std::string &hostap_iface);

/**
 * Returns all the HOSTAP interfaces available in prplmesh config file
 *
 * @param [out] interfaces list of HOSTAP interfaces of type BPL_WLAN_IFACE.
 * @param [int/out] num_of_interfaces in:max num of interfaces, out:actual num of interfaces.
 *
 * @return 0 Success.
 * @return -1 Error, or no hostap_iface is configured.
 */
int cfg_get_all_prplmesh_wifi_interfaces(BPL_WLAN_IFACE *interfaces, int *num_of_interfaces);

/**
 * @brief Returns whether the zwdfs feature is enabled.
 *
 * @param [out] flag bitwise value of the ZWDFS modes of operation.
 * @return true on success, otherwise false.
 */
bool cfg_get_zwdfs_flag(int &flag);

/**
 * @brief Returns best channel ranking threshold.
 *
 * @param [out] threshold Ranking value used to determine best channel candidate.
 * Threshold will be used to avoid high frequency channel switch.
 * @return true on success, otherwise false.
 */
bool cfg_get_best_channel_rank_threshold(uint32_t &threshold);

/**
 * @brief Returns the per-channel beacon measurement request duration for multi-channel 11k queries.
 *
 * @param [out] duration Duration in TUs for each beacon measurement request.
 * @return true on success, otherwise false.
 */
bool cfg_get_multi_chan_bcn_req_duration(uint16_t &duration);

/**
 * @brief Returns whether the persistent DB is enabled.
 *
 * @param [out] enable true if the DB is enabled and false otherwise.
 * @return true on success, otherwise false.
 */
bool cfg_get_persistent_db_enable(bool &enable);

/**
 * @brief Returns commit_changes_interval (seconds) value.
 *
 * @param[out] interval_sec The interval in seconds between periodic persistent data commit operations.
 * @return true on success, otherwise false.
 */
bool cfg_get_persistent_db_commit_changes_interval(unsigned int &interval_sec);

/**
 * @brief Returns the max number of clients in the persistent DB.
 *
 * @param [out] max_size Max number of clients the persistent-db supports.
 * @return true on success, otherwise false.
 */
bool cfg_get_clients_persistent_db_max_size(int &max_size);

/**
 * @brief Returns the max number of steer history entries in the persistent DB.
 *
 * @param [out] max_size Max number of steer history entries the persistent-db supports.
 * @return true on success, otherwise false.
 */
bool cfg_get_steer_history_persistent_db_max_size(size_t &max_size);

/**
 * @brief Returns the max time-life delay of clients (used for aging of client's persistent data).
 *
 * @param [out] max_timelife_delay_minutes Max clients' timelife delay.
 * @return true on success, otherwise false.
 */
bool cfg_get_max_timelife_delay_minutes(int &max_timelife_delay_minutes);

/**
 * @brief Returns the max time-life delay for unfriendly clients.
 *
 * @param [out] unfriendly_device_max_timelife_delay_minutes Max unfriendly clients' timelife delay.
 * @return true on success, otherwise false.
 */
bool cfg_get_unfriendly_device_max_timelife_delay_minutes(
    int &unfriendly_device_max_timelife_delay_minutes);

/**
 * @brief Returns the interval to check the persistent DB aging
 *
 * @param [out] persistent_db_aging_interval Interval for checking persistent DB aging.
 * @return true on success, otherwise false
 */
bool cfg_get_persistent_db_aging_interval(int &persistent_db_aging_interval_sec);

/**
 * @brief Returns configured WPA Control Path for the given interface.
 *
 * @param [in] Interface name
 * @param [out] WPA Control Path
 * @return true on success, otherwise false.
 */
bool bpl_cfg_get_wpa_supplicant_ctrl_path(const std::string &iface, std::string &wpa_ctrl_path);

/**
 * @brief Returns configured Hostapd Control Path for the given interface.
 *
 * @param [in] Interface name
 * @param [out] Hostapd Control Path
 * @return true on success, otherwise false.
 */
bool bpl_cfg_get_hostapd_ctrl_path(const std::string &iface, std::string &hostapd_ctrl_path);

/**
 * @brief Reads wireless settings (SSIDs and WiFi credentials) for all fronthaul interfaces.
 *
 * This method is intended to be used from the controller, to import existing wireless settings and
 * later apply them to the whole network.
 *
 * @param [out] wireless_settings List of wireless network configurations.
 * @return true on success and false otherwise.
 */
bool bpl_cfg_get_wireless_settings(std::list<son::wireless_utils::sBssInfoConf> &wireless_settings);

/**
 * @brief Keep the networks received from the controller in the platform's
 * wireless configuration (OpenWrt: /etc/config/wireless).
 *
 * Only on an agent-only device (management_mode Multi-AP-Agent): on the
 * controller's device the wireless configuration is the user's. Networks go
 * to the AP sections of the radio with the same SSID or managed by prplMesh,
 * new sections are added, unused managed ones disabled.
 *
 * @param [in] hostap_iface Main interface of the radio.
 * @param [in] bss_info_conf_list Networks received for the radio.
 * @param [out] device Wireless device (radio) section of the interface.
 * @param [out] changed Whether the configuration changed (a WiFi reload of
 *              the device is then needed to keep it consistent).
 * @return true on success (also when nothing had to change or the device
 *         isn't agent-only), false on error.
 */
bool bpl_cfg_persist_wifi_configuration(
    const std::string &hostap_iface,
    const std::list<son::wireless_utils::sBssInfoConf> &bss_info_conf_list, std::string &device,
    bool &changed);

/**
 * @brief Reads wireless network configuration for the given interface.
 *
 * @param [in] iface Interface name.
 * @param [out] configuration Wireless network configuration.
 * @return true on success and false otherwise.
 */
bool bpl_cfg_get_wifi_credentials(const std::string &iface,
                                  son::wireless_utils::sBssInfoConf &configuration);

/**
 * @brief Reads MLD configuration from Device.WiFi.APMLD.*.MLDConfig for a given mld_id 
 *
 * @param [in] ssid SSID of an access point 
 * @param [in] mld_id MLD id of corresponding APMLD
 * @param [out] mld_info_config MLD configuration
 * @return true on success and false otherwise.
 */
bool bpl_cfg_get_mld_info_config(const std::string &ssid, int8_t mld_id,
                                 son::wireless_utils::sMldInfoConf &mld_info_config);

/**
 * @brief Fill MLD configuration with default values 
 *
 * @param [in] ssid SSID of an access point 
 * @param [out] mld_info_config default MLD configuration
 */
inline void bpl_cfg_get_default_mld_info_config(const std::string &ssid,
                                                son::wireless_utils::sMldInfoConf &mld_info_config)
{
    mld_info_config.ssid  = ssid;
    mld_info_config.str   = true;
    mld_info_config.nstr  = false;
    mld_info_config.emlsr = true;
    mld_info_config.emlmr = false;
}

/**
 * @brief Reads link metrics request interval configuration for periodic requests from agents.
 *
 * @param [out] link_metrics_request_interval_sec Interval for periodic link metrics request.
 * @return true on success, otherwise false
 */
bool cfg_get_link_metrics_request_interval(std::chrono::seconds &link_metrics_request_interval_sec);

/**
 * @brief Reads higher layer request interval configuration for periodic requests from agents.
 *
 * @param [out] higher_layer_request_interval_sec Interval for periodic higher layer request.
 * @return true on success, otherwise false
 */
bool cfg_get_higher_layer_request_interval(std::chrono::seconds &higher_layer_request_interval_sec);

/**
 * @brief Sets link metrics request interval configuration for periodic requests from agents.
 *
 * @param [in] link_metrics_request_interval_sec Interval for periodic link metrics request to set.
 * @return true on success, otherwise false
 */
bool cfg_set_link_metrics_request_interval(std::chrono::seconds &link_metrics_request_interval_sec);

/**
 * @brief Reads policy setting for report unsuccessful associations.
 *
 * @param [out] unsuccessful_assoc_report_policy Policy setting for report unsuccessful associations.
 * @return true on success, otherwise false
 */
bool cfg_get_unsuccessful_assoc_report_policy(bool &unsuccessful_assoc_report_policy);

/**
 * @brief Reads maximum rate for reporting unsuccessful association attempts.
 *
 * @param [out] max_reporting_rate Maximum reporting rate.value in attempts per minute.
 * @return true on success, otherwise false
 */
bool cfg_get_unsuccessful_assoc_max_reporting_rate(unsigned int &max_reporting_rate);

/**
 * @brief Reads mandatory interfaces configuration.
 *
 * @param[out] mandatory_interfaces Comma-separated list of interfaces which are mandatory and need to create son_slaves for even if currently they are down.
 * @return true on success, otherwise false
 */
bool bpl_cfg_get_mandatory_interfaces(std::string &mandatory_interfaces);

/**
 * @brief Returns wire backhaul interface discovery mode.
 *
 * @param [out] mode Wire backhaul discovery mode.
 * @return true on success, otherwise false.
 */
bool bpl_cfg_get_backhaul_wire_discovery_mode(std::string &mode);

/**
 * @brief Returns wire backhaul interface.
 *
 * @param [out] iface Wire backhaul interface name.
 * @return true on success, otherwise false.
 */
bool bpl_cfg_get_backhaul_wire_iface(std::string &iface);

/**
 * @brief Returns Multi-AP Profile from Agent DM.
 *
 * Values:
 *   1 = Profile 1 (NO Multi-APProfile TLV added since Profile 1 does not support MultiAp Profile)
 *   2 = Profile 2
 *   3 = Profile 3
 *   4 = Profile 1 as of Release 4
 *
 * @param [out] profile Multi-AP profile (uint32_t)
 * @return true on success, otherwise false.
 */
bool bpl_cfg_get_agent_multi_ap_profile(uint32_t &profile);

/**
 * @brief Reads roaming hysteresis percent bonus.
 *
 * Bonus (in %) given to current BSS as hysteresis. Setting this to 0 gives no hysteresis at all,
 * setting to 20 means that an alternative AP has to be estimated to be 20% better than the current one before it's considered.
 * Maximum value is 10000.
 *
 * @param[out] roaming_hysteresis_percent_bonus roaming hysteresis percentage.
 * @return true on success, otherwise false
 */
bool cfg_get_roaming_hysteresis_percent_bonus(int &roaming_hysteresis_percent_bonus);

/**
 * @brief Sets roaming hysteresis percentage in configuration.
 *
 * @param[in] roaming_hysteresis_percent_bonus roaming hysteresis percentage.
 * @return true on success, otherwise false
 */
bool cfg_set_roaming_hysteresis_percent_bonus(int roaming_hysteresis_percent_bonus);

/**
 * @brief Reads steering disassociation timer in milliseconds.
 *
 * It is the time before the STA is forcefully disassociated.
 * When STA is triggered to steer, it is not allowed to return to the original BSS in this time period.
 * Value should be exceed 32-bit. So maximum value is 4 billion, which corresponds to about a month and a half.
 *
 * @param[out] steering_disassoc_timer_msec  steering disassociation timer in milliseconds.
 * @return true on success, otherwise false
 */
bool cfg_get_steering_disassoc_timer_msec(std::chrono::milliseconds &steering_disassoc_timer_msec);

/**
 * @brief Sets steering disassociation timer in milliseconds in configuration.
 *
 * @param[in] steering_disassoc_timer_msec  steering disassociation timer in milliseconds.
 * @return true on success, otherwise false
 */
bool cfg_set_steering_disassoc_timer_msec(std::chrono::milliseconds steering_disassoc_timer_msec);

/**
 * @brief Reads Clients stats/measurements mode.
 *
 * @param[out] clients_measurement_mode Clients measurements mode. @see eClientsMeasurementMode.
 * @return true on success, otherwise false
 */
bool cfg_get_clients_measurement_mode(eClientsMeasurementMode &clients_measurement_mode);

/**
 * @brief Get radio's monitored VAP interface names by radio interface.
 *
 * @param [in] iface Radio interface name.
 * @param [out] monitored_BSSs Set of VAP interface names to monitor.
 * @return true on success, otherwise false.
 */
bool bpl_cfg_get_monitored_BSSs_by_radio_iface(const std::string &iface,
                                               std::set<std::string> &monitored_BSSs);

/**
 * @brief Get Agent AL-MAC address.
 *
 * The DM backend reads Agent Info. Linux/UCI backends return DEFAULT_AGENT_MAC.
 *
 * @param[out] agent_mac Agent MAC address string.
 * @return true on success, otherwise false.
 */
bool bpl_cfg_get_agent_mac(std::string &agent_mac);

/**
 * @brief Get AirTies cloud credentials.
 *
 * The DM backend reads CloudComm through the common WBAPI client. Linux/UCI backends return
 * DEFAULT_AIRTIES_CLOUD_CLIENT_ID and DEFAULT_AIRTIES_CLOUD_CLIENT_SECRET.
 *
 * @param[out] client_id AirTies cloud client ID.
 * @param[out] client_secret AirTies cloud client secret.
 * @return true on success, otherwise false.
 */
bool bpl_cfg_get_airties_cloud_credentials(std::string &client_id, std::string &client_secret);

/**
 * @brief Get Wi-Fi radio temperature by interface name.
 *
 * The DM backend reads the radio DM. Linux/UCI backends return
 * DEFAULT_WIFI_RADIO_TEMPERATURE.
 *
 * @param[in] iface_name Radio interface name.
 * @param[out] radio_temperature Radio temperature in Celsius.
 * @return true on success, otherwise false.
 */
bool bpl_cfg_get_wifi_radio_temperature(const std::string &iface_name, uint8_t &radio_temperature);

/**
 * @brief Get the device friendly name.
 *
 * @param[out] friendly_name Friendly name of the device.
 * @return true on success, otherwise false.
 */
bool get_friendly_name(std::string &friendly_name);

/**
 * @brief Get a string identifying the particular device that is unique for the indicated model
 * and manufacturer.
 *
 * @note It is the manufacturer responsibility to override implementation of this function and
 * and return a correct string.
 *
 * @param [out] serial_number  Serial number of the device.
 * @return true on success, otherwise false.
 */
bool get_serial_number(std::string &serial_number);

/**
 * @brief Get a string identifying the software version
 *
 * @param [out] software_version  current running software version on the device.
 * @return true on success, otherwise false.
 */
bool get_software_version(std::string &software_version);

/**
 * @brief Get a string identifying the manufacturer
 *
 * @param [out] manufacturer  manufacturer of the device.
 * @return true on success, otherwise false.
 */
bool get_manufacturer(std::string &manufacturer);

/**
 * @brief Get a string identifying the model name
 *
 * @param [out] model_name  model name of the device.
 * @return true on success, otherwise false.
 */
bool get_model_name(std::string &model_name);

/**
 * @brief Get a string identifying the model number
 *
 * @param [out] model_number  model number of the device.
 * @return true on success, otherwise false.
 */
bool get_model_number(std::string &model_number);

/**
 * @brief Get a string identifying the Wi-Fi chip vendor a radio.
 *
 * @note It is the manufacturer responsibility to override implementation of this function and
 * and return a correct string.
 *
 * @param [in] ruid  Radio UID of the radio to get the chipset vendor from.
 * @param [out] chipset_vendor  Chipset vendor of the radio specified by @a ruid.
 * @return true on success, otherwise false.
 */
bool get_ruid_chipset_vendor(const sMacAddr &ruid, std::string &chipset_vendor);

/**
 * @brief Get the maximum service prioritization rules supported by the Multi-AP Agent.
 *
 * @note It is the manufacturer responsibility to override implementation of this function and
 * and return a correct string.
 *
 * @param [out] max_prioritization_rules The maximum service prioritization rules supported by the
 * Multi-AP Agent. If not supported set to zero.
 * @return true on success, otherwise false.
 */
bool get_max_prioritization_rules(uint32_t &max_prioritization_rules);

/**
 * @brief Get the RSSI measurements timeout which will be used by the Optimal-Path task.
 *
 * @param [out] rssi_measurements_timeout_msec RSSI measurements timeout in milliseconds.
 *
 * @return true on success, otherwise false.
 */
bool cfg_get_rssi_measurements_timeout(int &rssi_measurements_timeout_msec);

/**
 * @brief Get the 11K beacon measurements timeout which will be used by the Optimal-Path task.
 *
 * @param [out] beacon_measurements_timeout_msec 11K beacon measurements timeout in milliseconds.
 *
 * @return true on success, otherwise false.
 */
bool cfg_get_beacon_measurements_timeout(int &beacon_measurements_timeout_msec);

/**
 * @brief Get the STA Metrics reporting RCPI threshold (encoded per [Table 9-176/802.11-2020]).
 *
 * @param [out] sta_reporting_rcpi_threshold STA Metrics reporting RCPI threshold.
 *
 * @return True on success, otherwise false.
 */
bool cfg_get_sta_reporting_rcpi_threshold(unsigned int &sta_reporting_rcpi_threshold);

/**
 * @brief Get the STA Metrics reporting RCPI hysteresis margin override threshold.
 *
 * @param [out] sta_reporting_rcpi_hyst_margin_override_threshold STA Metrics reporting RCPI hysteresis margin override threshold in decibels (dB).
 *
 * @return True on success, otherwise false.
 */
bool cfg_get_sta_reporting_rcpi_hyst_margin_override_threshold(
    unsigned int &sta_reporting_rcpi_hyst_margin_override_threshold);

/**
 * @brief Get the AP Metrics channel utilization reporting threshold.
 * 
 * Similar to channel utilization measurement in [Section 9.4.2.27/802.11-2020]
 *
 * @param [out] ap_reporting_channel_utilization_threshold AP Metrics channel utilization reporting threshold.
 *
 * @return True on success, otherwise false.
 */
bool cfg_get_ap_reporting_channel_utilization_threshold(
    unsigned int &ap_reporting_channel_utilization_threshold);

/**
 * @brief Get policy for inclusion of Associated STA Traffic Stats TLV.
 *
 * @param [out] assoc_sta_traffic_stats_inclusion_policy Policy for inclusion of Associated STA Traffic Stats TLV.
 *
 * @return True on success, otherwise false.
 */
bool cfg_get_assoc_sta_traffic_stats_inclusion_policy(
    bool &assoc_sta_traffic_stats_inclusion_policy);

/**
 * @brief Get policy for inclusion of Associated STA Link Metrics TLV.
 *
 * @param [out] assoc_sta_link_metrics_inclusion_policy Policy for inclusion of Associated STA Link Metrics TLV.
 *
 * @return True on success, otherwise false.
 */
bool cfg_get_assoc_sta_link_metrics_inclusion_policy(bool &assoc_sta_link_metrics_inclusion_policy);

/**
 * @brief Get policy for inclusion of Associated Wi-Fi 6 STA Status Report TLV.
 *
 * @param [out] assoc_wifi6_sta_status_report_inclusion_policy Policy for inclusion of Associated Wi-Fi 6 STA Status Report TLV.
 *
 * @return True on success, otherwise false.
 */
bool cfg_get_assoc_wifi6_sta_status_report_inclusion_policy(
    bool &assoc_wifi6_sta_status_report_inclusion_policy);

/**
 * @brief Get the steering policy.
 *
 * @param [out] steering_policy Steering policy.
 *
 * @return True on success, otherwise false.
 */
bool cfg_get_steering_policy(unsigned int &steering_policy);

/**
 * @brief Get the channel utilization threshold.
 * 
 * Defined per Basic Service Set (BSS) Load element [Section 9.4.2.27/802.11-2020].
 *
 * @param [out] channel_utilization_threshold Channel utilization threshold.
 *
 * @return True on success, otherwise false.
 */
bool cfg_get_channel_utilization_threshold(unsigned int &channel_utilization_threshold);

/**
 * @brief Get the RCPI steering threshold (encoded per [Table 9-176/802.11-2020])
 *
 * @param [out] rcpi_steering_threshold RCPI steering threshold.
 *
 * @return True on success, otherwise false.
 */
bool cfg_get_rcpi_steering_threshold(unsigned int &rcpi_steering_threshold);

/**
 * @brief Agent-initiated steering for agents that are not prplMesh.
 *
 * With policy 0 the controller decides for their clients too (measuring
 * them from its own agents); 1 and 2 let the agent move a client whose
 * signal drops below the threshold, to an access point it picks itself.
 *
 * @param [out] mode Steering policy (0 disallowed, 1 RCPI-based mandated,
 *              2 RCPI-based allowed), "agent_steering", default 0.
 * @param [out] threshold_dbm RSSI threshold in dBm (a poor signal: the
 *              agent may steer below it), 0 to use the roaming threshold
 *              derived from the mesh links, "agent_steering_threshold_dbm",
 *              default -75.
 *
 * @return True on success, otherwise false (defaults are set anyway).
 */
bool cfg_get_agent_steering(int &mode, int &threshold_dbm);

/**
 * @brief Whether clients without 802.11v may be moved by disconnecting them.
 *
 * They are blocked on their access point and disconnected, so they reconnect
 * to the one the controller picked ("legacy_client_steering", default off:
 * such clients are left alone).
 */
bool cfg_get_legacy_client_steering(bool &enable);

/**
 * @brief Whether the 2.4 GHz radios of the agents are kept on the channel of
 * the controller's own 2.4 GHz radio, at 20 MHz ("follow_controller_24g_channel",
 * default on).
 *
 * Access points of one mesh on overlapping 2.4 GHz channels interfere without
 * sharing the air; on the same channel they take turns.
 */
bool cfg_get_follow_controller_24g_channel(bool &enable);

/**
 * @brief Extra margin of the 2.4 GHz roaming thresholds (dB).
 *
 * A 2.4 GHz client is evaluated this much later than one on 5 GHz at the
 * same place: its narrower channel has less noise, it keeps working with
 * less signal ("roaming_24g_margin_db", default 6).
 */
bool cfg_get_roaming_24g_margin(int &margin_db);

/**
 * @brief When the controller asks the agents for their stored channel scan
 * results to know how agents without a measured link (a wired backhaul) hear
 * each other: 0 never, 1 only then (default), 2 always ("roaming_scan_links").
 * It never asks for a fresh scan.
 */
bool cfg_get_roaming_scan_links(int &mode);

/**
 * @brief Roaming threshold relative to the mesh link: the signal at which an
 * agent hears its nearest mesh agent plus this percentage of it; negative
 * puts it below the link ("roaming_threshold_above_link_percent", default 3).
 */
bool cfg_get_roaming_threshold_above_link(int &percent);

/** Roaming threshold of an agent set by hand ("agent" sections). */
struct sAgentRoamingThreshold {
    /** AL MAC of the agent ("al_mac"). */
    std::string al_mac;
    /** Threshold of its 5 and 6 GHz radios in dBm, 0 for automatic ("roaming_threshold_dbm"). */
    int threshold_dbm = 0;
    /** Threshold of its 2.4 GHz radios in dBm, 0 to derive it ("roaming_threshold_24g_dbm"). */
    int threshold_24g_dbm = 0;
};

/**
 * @brief Roaming thresholds set by hand for some agents.
 *
 * By default the roaming threshold of a radio is derived from the signal
 * between the agents (mesh link + margin); these replace it for an agent.
 *
 * @param [out] thresholds One entry per configured agent.
 * @return True on success, false if they couldn't be read.
 */
bool cfg_get_agent_roaming_thresholds(std::vector<sAgentRoamingThreshold> &thresholds);

/**
 * @brief Reads enable flag setting for checking connectivity to the Controller from agent
 *
 * If this flag is set to true,
 * checking connectivity task and its main functionality is enabled.
 * Backhaul connection and controller connectivity checking is enabled.
 *
 * If this flag is set to false,
 * controller connectivity task does not enable connectivity features.
 *
 * @param [out] check_connectivity_enable enable/disable check connectivity task
 * @return true on success, otherwise false
 */
bool get_check_connectivity_to_controller_enable(bool &check_connectivity_enable);

/**
 * @brief Reads enable flag setting for checking indirect connectivity to the Controller from the Agent.
 *
 * If this flag is set to true,
 * indirectly connected agent's to controller connectivity is checked by the amount of message timeout.
 *
 * Indirect connection indicates that the agent does not have a direct link to the controller.
 * So, the agent does not appear on the neighbor list on the controller and it does not receive periodic
 * TOPOLOGY_DISCOVERY from the controller.
 *
 * If this flag is set to false,
 * indirectly connected agents could wait until their parent to fix its connectivity to the controller.
 * Controller connectivity task does not intervene in that scenario.
 *
 * @param [out] check_indirect_connectivity_enable enable/disable checking of indirect connectivity
 * @return true on success, otherwise false
 */
bool get_check_indirect_connectivity_to_controller_enable(bool &check_indirect_connectivity_enable);

/**
 * @brief Reads controller discovery timeout in seconds.
 *
 * When the backhaul link is established, the Agent enters into a 'Controller discovery' state.
 * If the Controller is not discovered within this timeout, need to send a 'disconnect' command
 * to the backhaul manager.
 *
 * @param[out] timeout_seconds controller discovery timeout in seconds.
 * @return true on success, otherwise false
 */
bool get_controller_discovery_timeout_seconds(std::chrono::seconds &timeout_seconds);

/**
 * @brief Reads controller message timeout in seconds.
 *
 * Time differences of latest message of controller with current time is compared
 * this configuration paramater (timeout).
 *
 * If it exceeds the timeout, heartbeat (message_timeout) stage is started in controller connectivity task.
 *
 * @param[out] timeout_seconds controller message timeout in seconds.
 * @return true on success, otherwise false
 */
bool get_controller_message_timeout_seconds(std::chrono::seconds &timeout_seconds);

/**
 * @brief Reads controller heartbeat stage timeout in seconds.
 *
 * Time differences of latest message of controller with current time is compared
 * total value of message timeout and heartbeat timeout to decide disconnection from controller.
 *
 * If it exceeds the timeout, heartbeat (message_timeout) stage is finished and disconnection stage is
 * started in controller connectivity task.
 *
 * @param[out] timeout_seconds controller heartbeat state timeout in seconds.
 * @return true on success, otherwise false
 */
bool get_controller_heartbeat_state_timeout_seconds(std::chrono::seconds &timeout_seconds);

/**
 * @brief Reads private bridge iface name
 * 
 * @param[out] bridge_iface - name of the private bridge iface
 * @return true if success, false otherwise
 */
bool cfg_get_private_bridge_iface(std::string &bridge_iface);

/**
 * @brief Reads guest bridge iface name
 * 
 * @param[out] bridge_iface - name of the guest bridge iface
 * @return true if success, false otherwise
 */
bool cfg_get_guest_bridge_iface(std::string &bridge_iface);

/**
 * @brief Reads flag that specifies if traffic separation is enabled
 * 
 * @param[out] is_traffic_separation_enabled - flag that says if TS is enabled
 * @return true if success, false otherwise
 */
bool cfg_get_is_traffic_separation_enabled(bool &is_traffic_separation_enabled);

/**
 * @brief Reads VLAN ID for private/home SSIDs used by Traffic Separation.
 *
 * Reads `TrafficSeparation.PrivateVID`.
 * 
 * @param[out] private_vid - VLAN ID for private/home SSIDs
 * @return true if success, false otherwise
 */
bool cfg_get_traffic_separation_private_vid(int &private_vid);

/**
 * @brief Reads VLAN ID for guest SSIDs used by Traffic Separation.
 *
 * Reads `TrafficSeparation.GuestVID`.
 * 
 * @param[out] guest_vid - VLAN ID for guest SSIDs
 * @return true if success, false otherwise
 */
bool cfg_get_traffic_separation_guest_vid(int &guest_vid);

/**
 * @brief Commit changes to prplmesh. uci package
 *
 * Used to close a sequence of set_no_commit operations
 *
 * @return true on success, otherwise false
 */
bool cfg_commit_changes();

} // namespace bpl
} // namespace beerocks

#endif /* _BPL_CFG_H_ */
