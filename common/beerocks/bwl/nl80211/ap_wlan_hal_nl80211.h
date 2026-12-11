/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2016-2020 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _BWL_AP_WLAN_HAL_NL80211_H_
#define _BWL_AP_WLAN_HAL_NL80211_H_

#include "base_wlan_hal_nl80211.h"
#include "capture_policy.h"
#include "probe_rssi_cache.h"
#include <bwl/ap_wlan_hal.h>

#include <atomic>
#include <set>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace bwl {
namespace nl80211 {

/*!
 * Hardware abstraction layer for WLAN Access Point.
 */
class ap_wlan_hal_nl80211 : public base_wlan_hal_nl80211, public ap_wlan_hal {

    // Public methods
public:
    /*!
     * Constructor.
     *
     * @param [in] iface_name AP interface name.
     * @param [in] callback Callback for handling internal events.
     */
    ap_wlan_hal_nl80211(const std::string &iface_name, hal_event_cb_t callback,
                        const hal_conf_t &hal_conf);

    virtual ~ap_wlan_hal_nl80211();

    virtual HALState attach(bool block = false) override;
    bool refresh_radio_info() override;
    virtual bool enable() override;
    virtual bool disable() override;
    virtual bool set_channel(int chan, beerocks::eWiFiBandwidth bw, int center_channel) override;
    virtual bool sta_allow(const sMacAddr &mac, const sMacAddr &bssid) override;
    virtual bool sta_deny(const sMacAddr &mac, const sMacAddr &bssid) override;
    virtual bool clear_blacklist() override;
    virtual bool sta_acceptlist_modify(const sMacAddr &mac, const sMacAddr &bssid,
                                       bwl::sta_acl_action action) override;
    virtual bool set_macacl_type(const eMacACLType &acl_type, const sMacAddr &bssid) override;
    virtual bool sta_disassoc(int8_t vap_id, const std::string &mac, uint32_t reason = 0) override;
    virtual bool sta_deauth(int8_t vap_id, const std::string &mac, uint32_t reason = 0) override;
    virtual bool sta_bss_steer(const sBtmRequestParams &params) override;
    virtual bool set_neighbor_report(int vap_id, const sMacAddr &bssid, const std::string &ssid,
                                     uint32_t bssid_info, uint8_t op_class, uint8_t channel,
                                     uint8_t phy_type) override;
    virtual bool
    update_vap_credentials(std::list<son::wireless_utils::sBssInfoConf> &bss_info_conf_list,
                           const std::string &backhaul_wps_ssid,
                           const std::string &backhaul_wps_passphrase,
                           const std::string &bridge_ifname) override;
    virtual bool sta_unassoc_rssi_measurement(const std::string &mac, int chan,
                                              beerocks::eWiFiBandwidth bw, int vht_center_frequency,
                                              int delay, int window_size) override;
    virtual void set_unassoc_rssi_measurement_ipv4(const std::string &ipv4) override
    {
        m_unassoc_ipv4 = ipv4;
    }
    virtual bool sta_softblock_add(const std::string &vap_name, const std::string &client_mac,
                                   uint8_t reject_error_code, uint8_t probe_snr_threshold_hi,
                                   uint8_t probe_snr_threshold_lo,
                                   uint8_t authetication_snr_threshold_hi,
                                   uint8_t authetication_snr_threshold_lo) override;
    virtual bool sta_softblock_remove(const std::string &vap_name,
                                      const std::string &client_mac) override;
    virtual bool switch_channel(int chan, beerocks::eWiFiBandwidth bw, int vht_center_frequency,
                                int csa_beacon_count) override;
    virtual bool cancel_cac(int chan, beerocks::eWiFiBandwidth bw, int vht_center_frequency,
                            int secondary_chan) override;
    virtual bool failsafe_channel_set(int chan, int bw, int vht_center_frequency) override;
    virtual bool failsafe_channel_get(int &chan, int &bw) override;
    virtual bool is_zwdfs_supported() override;
    virtual bool set_zwdfs_antenna(bool enable) override;
    virtual bool is_zwdfs_antenna_enabled() override;
    virtual bool hybrid_mode_supported() override;
    virtual bool restricted_channels_set(char *channel_list) override;
    virtual bool restricted_channels_get(char *channel_list) override;
    virtual bool read_acs_report() override;
    virtual bool set_tx_power_limit(int tx_pow_limit) override;

    /**
     * @brief Generates connected events for already connected clients.
     *
     * @see ap_wlan_hal::generate_connected_clients_events
     */
    virtual bool generate_connected_clients_events(
        bool &is_finished_all_clients,
        const std::chrono::steady_clock::time_point max_iteration_timeout =
            std::chrono::steady_clock::time_point::max()) override;

    /**
     * @brief Clear progress of generate-connected-clients-events.
     * 
     * @see ap_wlan_hal::pre_generate_connected_clients_events
     */
    virtual bool pre_generate_connected_clients_events() override;
    virtual bool supports_connected_clients_reconciliation() const override { return true; }
    virtual void request_full_connected_clients_sweep() override { m_full_sweep = true; }

    virtual bool start_wps_pbc() override;
    virtual bool set_mbo_assoc_disallow(const std::string &bssid, bool enable) override;
    virtual bool set_radio_mbo_assoc_disallow(bool enable) override;
    virtual bool set_primary_vlan_id(uint16_t primary_vlan_id) override;
    virtual bool set_disabled_subchannels(uint16_t bitmap) override;
    virtual bool set_cce_indication(uint16_t advertise_cce) override;
    virtual int add_bss(std::string &ifname, son::wireless_utils::sBssInfoConf &bss_conf,
                        std::string &bridge, bool vbss) override;
    virtual bool remove_bss(std::string &ifname) override;
    virtual bool add_key(const std::string &ifname, const sKeyInfo &key_info) override;
    virtual bool add_station(const std::string &ifname, const sMacAddr &mac,
                             std::vector<uint8_t> &raw_assoc_frame) override;
    virtual bool get_key(const std::string &ifname, sKeyInfo &key_info) override;
    virtual bool send_delba(const std::string &ifname, const sMacAddr &dst, const sMacAddr &src,
                            const sMacAddr &bssid) override;
    virtual void send_unassoc_sta_link_metric_query(
        std::shared_ptr<wfa_map::tlvUnassociatedStaLinkMetricsQuery> &query) override;
    virtual bool prepare_unassoc_sta_link_metrics_response(
        std::shared_ptr<wfa_map::tlvUnassociatedStaLinkMetricsResponse> &response) override;
    virtual bool set_beacon_da(const std::string &ifname, const sMacAddr &mac) override;
    virtual bool update_beacon(const std::string &ifname) override;
    virtual bool set_no_deauth_unknown_sta(const std::string &ifname, bool value) override;
    virtual bool set_spatial_reuse_config(
        son::wireless_utils::sSpatialReuseParams &spatial_reuse_params) override;
    virtual bool get_spatial_reuse_config(
        son::wireless_utils::sSpatialReuseParams &spatial_reuse_params) override;
    virtual bool change_radio_mode_config(
        const airties::tlvAirtiesRadioCapability::sStandards &operating_standards) override;
    virtual bool update_mld_mode(std::string ssid, uint8_t mld_mode) override;
    virtual bool update_mld_unit(std::string ssid_alias, int8_t mld_unit,
                                 bool reconfigure) override;
    virtual bool configure_service_priority(const uint8_t *data) override;
    virtual bool
    start_platform_acs(const std::shared_ptr<airties::cACSChannelList> &acs_list) override;

    // Protected methods:
protected:
    virtual bool process_nl80211_event(parsed_obj_map_t &parsed_obj) override;

    // Overload for AP events
    bool event_queue_push(ap_wlan_hal::Event event, std::shared_ptr<void> data = {})
    {
        return base_wlan_hal::event_queue_push(int(event), data);
    }

private:
    // Probe requests heard by the radio (hostapd ubus events), used to
    // measure stations of other access points without a monitor interface.
    ProbeRssiCache m_probe_rssi;
    std::thread m_probe_thread;
    std::atomic<bool> m_probe_stop{false};
    std::atomic<int> m_probe_listener_pid{-1};

    /** Measures a station without recent probe requests from its frames. */
    std::thread m_capture_thread;
    std::atomic<bool> m_capture_busy{false};
    // IPv4 address of the station of the next unassociated measurement.
    std::string m_unassoc_ipv4;
    CapturePolicy m_capture_policy;
    /** Pushes the response to an unassociated station measurement. */
    void push_unassoc_rssi(const sMacAddr &mac, int dbm, int samples);
    void probe_listener(const std::string &ifname);

    // Connected-clients import and reconciliation (STA-FIRST/STA-NEXT sweep)
    static constexpr int INVALID_VAP_ID = -1;
    std::set<int> m_completed_vaps;
    std::set<int> m_enumerated_vaps;
    std::unordered_set<sMacAddr> m_handled_clients;
    std::unordered_map<sMacAddr, int> m_connected_clients;
    std::unordered_map<sMacAddr, int> m_clients_before_sweep;
    bool m_full_sweep = false; // report unchanged clients too in the next sweep
    sMacAddr m_prev_client_mac = {};
    bool m_queried_first       = false;
    int m_vap_id_in_progress   = INVALID_VAP_ID;
    int m_vap_restart_count    = 0;

    // Unassociated measurement state variables
    std::chrono::steady_clock::time_point m_unassoc_measure_start;
    int m_unassoc_measure_window_size = 0;
    int m_unassoc_measure_delay       = 0;

    bool m_drop_csa = false;
    std::chrono::steady_clock::time_point m_csa_event_filtering_timestamp;
    // (re)association requests. only the last one is stored to
    // include it in STA-CONNECTED:
    std::unordered_map<std::string, std::shared_ptr<sMGMT_FRAME_NOTIFICATION>>
        m_latest_assoc_frame = {};
    uint16_t m_aid           = 2007; // AIDs must be in the range 1-2007
};

} // namespace nl80211
} // namespace bwl

#endif // _BWL_AP_WLAN_HAL_NL80211_H_
