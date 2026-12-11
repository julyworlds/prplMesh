/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2016-2020 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _OPTIMAL_PATH_TASK_H_
#define _OPTIMAL_PATH_TASK_H_

#include "../db/db.h"
#include "task.h"
#include "task_pool.h"

#include <map>
#include <set>
#include <string>

#define MEAS_MAX_DELAY_ALLOWED 10

namespace son {

class optimal_path_task : public task {
public:
    optimal_path_task(db &database_, ieee1905_1::CmduMessageTx &cmdu_tx_, task_pool &tasks_,
                      const std::string &sta_mac_, int starting_delay_ms_ = 0,
                      const std::string &task_name_ = std::string("optimal_path"),
                      bool below_mesh_threshold_    = false);
    virtual ~optimal_path_task() {}
    bool handle_ieee1905_1_msg(const sMacAddr &src_mac,
                               ieee1905_1::CmduMessageRx &cmdu_rx) override;

    /////////////// FOR DEBUG ONLY ////////////////
    static int cli_beacon_request_duration;
    static int cli_beacon_request_rand_ival;
    static beerocks::eMeasurementMode11K cli_beacon_request_mode;
    ///////////////////////////////////////////////

protected:
    virtual void work() override;
    virtual void
    handle_response(std::string slave_mac,
                    std::shared_ptr<beerocks::beerocks_header> beerocks_header) override;
    virtual void handle_responses_timeout(
        std::unordered_multimap<std::string, beerocks_message::eActionOp_CONTROL> timed_out_macs)
        override;
    virtual void handle_pending_task_ended(int task_id) override;

private:
    bool check_if_sta_can_steer_to_ap(const std::string &ap);
    /** Compare the cross measured candidates by signal rather than PHY rate. */
    bool compare_by_signal();
    /** Compare the beacon report candidates by signal rather than PHY rate. */
    bool compare_beacon_reports_by_signal();
    /** Started because the client fell below the mesh threshold. */
    bool m_below_mesh_threshold = false;
    /** Channel of the station, or of its access point when not known yet. */
    beerocks::WifiChannel sta_channel();
    /** Signal correction of a candidate for the client's downlink (dB). */
    int downlink_correction(const std::string &candidate);
    /** The station supports the band: advertised, or connected on it. */
    bool sta_supports_band(bool is_5ghz);
    /** Standard Unassociated STA Link Metrics Query to a candidate radio of another agent. */
    void send_std_unassoc_query(const std::string &hostap, const std::string &client_mac,
                                int channel);
    /** The candidate measurement: standard query or prplMesh request. */
    void request_candidate_measurement(const std::string &hostap, const std::string &client_mac,
                                       int channel);
    void send_rssi_measurement_request(const sMacAddr &agent_mac, const std::string &client_mac,
                                       int channel, const std::string &hostap, int id);
    bool assert_original_parent();
    bool calculate_measurement_delay(const std::set<std::string> &temp_cross_hostaps,
                                     const std::string &sta_ap, const std::string &sta_mac);
    bool ready_to_pick_optimal_path(const std::set<std::string> &temp_cross_hostaps,
                                    const std::string &sta_ap, const std::string &sta_mac);
    bool is_measurement_valid(const std::set<std::string> &temp_cross_hostaps,
                              const std::string &sta_ap, const std::string &sta_mac);
    bool all_measurement_succeed(const std::set<std::string> &temp_cross_hostaps,
                                 const std::string &sta_ap, const std::string &sta_mac);
    bool is_delay_match_window(const std::set<std::string> &temp_cross_hostaps,
                               const std::string &sta_ap);
    void change_measurement_window_size(const std::string &sta_ap, bool inc);
    bool get_station_default_capabilities(beerocks::eFreqType freq_type,
                                          beerocks::message::sRadioCapabilities &default_sta_cap);
    void print_station_capabilities(const beerocks::message::sRadioCapabilities *sta_capabilities);

    double calculate_weighted_phy_rate(const Station &client);
    bool is_hostap_on_cs_process(const std::string &radio_mac);

    template <typename C>
    void remove_all_client_non_selected_band_radios(C &radios, const sMacAddr &client);
    db &database;
    ieee1905_1::CmduMessageTx &cmdu_tx;
    task_pool &tasks;
    std::string sta_mac;
    int starting_delay_ms   = 0;
    bool sta_support_11k    = false;
    bool started_as_client  = false;
    bool is_force_steer     = false;
    int sticky_roaming_rssi = 0;
    std::string current_hostap_vap;
    std::string current_hostap;
    std::string current_hostap_ssid;
    std::string chosen_hostap;
    std::string chosen_bssid;
    std::string chosen_method;

    enum states {
        //common states:
        START = 0,

        //11k states:
        FILL_POTENTIAL_AP_LIST_11K,
        REQUEST_11K_MEASUREMENTS_BY_BSSID,
        FIND_AND_PICK_HOSTAP_11K,

        // cross states:
        FILL_POTENTIAL_AP_LIST_CROSS,
        REQUEST_CROSS_RSSI_MEASUREMENTS,
        FIND_AND_PICK_HOSTAP_CROSS,
        SEND_STEER_ACTION,
        WAIT_FOR_HANDOVER,
    };
    int state = START;

    //11K
    std::unordered_map<std::string, bool>
        potential_11k_aps; // key = ap_mac, value = is_valid_measurement
    std::unordered_map<std::string, bool>::iterator potential_ap_iter =
        std::unordered_map<std::string, bool>::iterator();
    sMacAddr current_agent_mac;
    uint8_t valid_beacon_measurement_report_count  = 0;
    uint8_t beacon_measurement_request_cycle_count = 0;
    uint8_t iterator_element_counter               = 0;

    /////////////// FOR DEBUG ONLY ////////////////
    bool use_cli_value = false;
    ///////////////////////////////////////////////

    beerocks_message::sBeaconRequest11k measurement_request = {};

    //CROSS
    std::set<std::string> hostaps;
    /** Candidates measured with the standard Unassociated STA Link Metrics Query. */
    std::set<std::string> m_std_unassoc_hostaps;
    /** Of those, already asked in this evaluation (the query isn't repeated). */
    std::set<std::string> m_std_unassoc_asked;
    /** The RSSI at the current AP came from the link metrics (no PHY rate measured). */
    bool m_rssi_from_link_metrics = false;
    /** Downlink of each candidate from the client's beacon reports, without hysteresis. */
    std::map<std::string, int> m_beacon_dl_rssi;
    /** Candidates whose downlink ties the current AP's: the uplink decides. */
    std::set<std::string> m_uplink_tiebreak_hostaps;
    int calculate_measurement_delay_count = 0;
    /** Beacon report mode for this station (son::roaming::BEACON_MODE_*). */
    uint8_t m_beacon_mode = 1;
};

} // namespace son

#endif
