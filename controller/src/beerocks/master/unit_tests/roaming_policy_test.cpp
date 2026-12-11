/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

/*
 * What the controller does with each kind of device when its uplink signal
 * is reported. The mesh in mind: a prplMesh router (controller + agent) and
 * an extender that is not prplMesh (e.g. TP-Link RE500X), connected to the
 * router through its backhaul station (bSTA). Roaming threshold of a radio:
 * signal at which its agent hears the other agent + 4 dB (-51 -> -47 dBm).
 */

#include "roaming_policy.h"

#include <gtest/gtest.h>

#include <vector>

using namespace son::roaming;

namespace {

constexpr int THRESHOLD = -47;

/** A phone on the router, below the threshold, supporting 11k and 11v. */
sStation router_client()
{
    sStation s;
    s.host_is_prplmesh = true;
    s.rssi_dbm         = -65;
    s.threshold_dbm    = THRESHOLD;
    s.btm              = eSupport::YES;
    s.beacon_report    = eSupport::YES;
    return s;
}

/** The same phone on the extender, with the default policy (0). */
sStation extender_client()
{
    sStation s            = router_client();
    s.host_is_prplmesh    = false;
    s.host_agent_steering = AGENT_STEERING_DISALLOWED;
    return s;
}

/** The extender's backhaul station, associated to the router. */
sStation extender_bsta()
{
    sStation s     = router_client();
    s.backhaul_sta = true;
    s.rssi_dbm     = -51; // below the router's threshold (-47)
    return s;
}

} // namespace

// --- Backhaul stations ---------------------------------------------------

TEST(roaming_backhaul, extender_bsta_is_never_steered)
{
    EXPECT_EQ(decide(extender_bsta()), eDecision::IGNORE_BACKHAUL);
}

TEST(roaming_backhaul, even_with_a_very_weak_link)
{
    auto s     = extender_bsta();
    s.rssi_dbm = -85;
    EXPECT_EQ(decide(s), eDecision::IGNORE_BACKHAUL);
}

TEST(roaming_backhaul, even_on_a_non_prplmesh_parent)
{
    auto s             = extender_bsta();
    s.host_is_prplmesh = false;
    EXPECT_EQ(decide(s), eDecision::IGNORE_BACKHAUL);
}

// --- Threshold -----------------------------------------------------------

TEST(roaming_threshold, client_at_or_above_threshold_is_not_investigated)
{
    auto s     = router_client();
    s.rssi_dbm = THRESHOLD;
    EXPECT_EQ(decide(s), eDecision::ABOVE_THRESHOLD);
    s.rssi_dbm = -40;
    EXPECT_EQ(decide(s), eDecision::ABOVE_THRESHOLD);
}

TEST(roaming_threshold, no_threshold_means_no_roaming)
{
    auto s          = router_client();
    s.threshold_dbm = 0;
    s.rssi_dbm      = -80;
    EXPECT_EQ(decide(s), eDecision::ABOVE_THRESHOLD);
}

// --- Clients of the router (prplMesh agent) ------------------------------

TEST(roaming_router_client, below_threshold_with_11k_and_11v_is_evaluated)
{
    EXPECT_EQ(decide(router_client()), eDecision::EVALUATE);
}

TEST(roaming_router_client, unknown_capabilities_are_tried)
{
    auto s          = router_client();
    s.btm           = eSupport::UNKNOWN;
    s.beacon_report = eSupport::UNKNOWN;
    EXPECT_EQ(decide(s), eDecision::EVALUATE);
}

TEST(roaming_router_client, without_11v_it_is_left_alone)
{
    auto s = router_client();
    s.btm  = eSupport::NO;
    EXPECT_EQ(decide(s), eDecision::NO_11V);
}

TEST(roaming_router_client, without_11k_and_no_cross_measurement_it_gets_a_suggestion)
{
    auto s          = router_client();
    s.beacon_report = eSupport::NO;
    s.btm           = eSupport::YES;
    EXPECT_EQ(decide(s), eDecision::SUGGEST);
}

TEST(roaming_router_client, unresponsive_to_11k_it_gets_a_suggestion)
{
    // macOS: advertises table mode, answers with empty reports.
    auto s                       = router_client();
    s.beacon_report_unresponsive = true;
    s.btm                        = eSupport::YES;
    EXPECT_EQ(decide(s), eDecision::SUGGEST);
}

TEST(roaming_router_client, no_measurement_and_11v_not_known_is_left_alone)
{
    auto s                       = router_client();
    s.beacon_report_unresponsive = true;
    s.btm                        = eSupport::UNKNOWN;
    EXPECT_EQ(decide(s), eDecision::NO_MEASUREMENT);
}

TEST(roaming_router_client, suggestion_needs_confirmation_and_respects_cooldown)
{
    auto s                       = router_client();
    s.beacon_report_unresponsive = true;
    s.btm                        = eSupport::YES;
    s.samples_below              = 1;
    EXPECT_EQ(decide(s), eDecision::CONFIRMING);
    s.samples_below = MIN_SAMPLES_BELOW;
    s.cooldown      = true;
    EXPECT_EQ(decide(s), eDecision::COOLDOWN);
}

TEST(roaming_router_client, declined_suggestion_waits)
{
    auto s                       = router_client();
    s.beacon_report_unresponsive = true;
    s.btm                        = eSupport::YES;
    s.suggestion_allowed         = false;
    EXPECT_EQ(decide(s), eDecision::SUGGESTION_DECLINED);
}

TEST(roaming_router_client, suggestion_never_disconnects)
{
    // Even with disconnecting allowed, a client that can't be measured is
    // only ever suggested to move.
    auto s                       = router_client();
    s.beacon_report_unresponsive = true;
    s.btm                        = eSupport::NO;
    s.allow_disconnect           = true;
    EXPECT_EQ(decide(s), eDecision::NO_MEASUREMENT);
}

TEST(roaming_router_client, just_arrived_is_not_evaluated)
{
    // A Pixel walked from the extender to the router and roamed by itself:
    // its average still carries the signal from the way, and it chose the
    // router with its own scan. Don't push it back right away.
    auto s           = router_client();
    s.reports_on_bss = 2;
    EXPECT_EQ(decide(s), eDecision::SETTLING);
    s.reports_on_bss = MIN_REPORTS_ON_BSS;
    EXPECT_EQ(decide(s), eDecision::EVALUATE);
}

TEST(client_signal, counts_reports_on_the_current_bss)
{
    cClientSignal signal;
    signal.add(-70, -60, "a");
    signal.add(-70, -60, "a");
    EXPECT_EQ(signal.reports_on_bss(), 2);
    signal.add(-50, -60, "b"); // roamed
    EXPECT_EQ(signal.reports_on_bss(), 1);
    EXPECT_EQ(signal.reports_below(), 0);
}

// --- Suggestions -------------------------------------------------------------

TEST(suggestions, waits_grow_after_each_declined_one)
{
    EXPECT_EQ(suggestion_wait_minutes(0), 0);
    EXPECT_EQ(suggestion_wait_minutes(1), 30);
    EXPECT_EQ(suggestion_wait_minutes(2), 60);
    EXPECT_EQ(suggestion_wait_minutes(3), 120);
    EXPECT_EQ(suggestion_wait_minutes(4), 240);
    EXPECT_EQ(suggestion_wait_minutes(9), 240);
}

TEST(suggestions, first_one_is_sent_right_away)
{
    sSuggestions h;
    EXPECT_TRUE(suggestion_allowed(h, -70, std::chrono::steady_clock::now()));
}

TEST(suggestions, declined_one_is_not_repeated_soon)
{
    auto t0 = std::chrono::steady_clock::now();
    sSuggestions h;
    suggestion_sent(h, -70, t0);
    EXPECT_FALSE(suggestion_allowed(h, -70, t0 + std::chrono::minutes(1)));
    EXPECT_FALSE(suggestion_allowed(h, -72, t0 + std::chrono::minutes(29)));
    EXPECT_TRUE(suggestion_allowed(h, -70, t0 + std::chrono::minutes(30)));
    suggestion_sent(h, -70, t0 + std::chrono::minutes(30));
    EXPECT_FALSE(suggestion_allowed(h, -70, t0 + std::chrono::minutes(89)));
    EXPECT_TRUE(suggestion_allowed(h, -70, t0 + std::chrono::minutes(90)));
}

TEST(suggestions, much_worse_signal_allows_another_one)
{
    auto t0 = std::chrono::steady_clock::now();
    sSuggestions h;
    suggestion_sent(h, -70, t0);
    EXPECT_FALSE(suggestion_allowed(h, -75, t0 + std::chrono::minutes(2)));
    EXPECT_TRUE(suggestion_allowed(h, -76, t0 + std::chrono::minutes(2)));
    // ...once per further drop.
    suggestion_sent(h, -76, t0 + std::chrono::minutes(2));
    EXPECT_FALSE(suggestion_allowed(h, -78, t0 + std::chrono::minutes(3)));
}

TEST(suggestions, same_band_candidates_first_and_rotated)
{
    // 0: 2.4 GHz, 1: 5 GHz, 2: 5 GHz
    std::vector<bool> same_band = {false, true, true};
    EXPECT_EQ(suggestion_target(same_band, 0), 1);
    EXPECT_EQ(suggestion_target(same_band, 1), 2);
    EXPECT_EQ(suggestion_target(same_band, 2), 1);
}

TEST(suggestions, other_band_when_nothing_else)
{
    EXPECT_EQ(suggestion_target({false}, 3), 0);
    EXPECT_EQ(suggestion_target({}, 0), -1);
}

TEST(roaming_router_client, without_11k_but_measurable_by_other_agents_is_evaluated)
{
    auto s              = router_client();
    s.beacon_report     = eSupport::NO;
    s.cross_measurement = true;
    EXPECT_EQ(decide(s), eDecision::EVALUATE);
}

TEST(roaming_router_client, not_evaluated_twice_in_a_row)
{
    auto s     = router_client();
    s.cooldown = true;
    EXPECT_EQ(decide(s), eDecision::COOLDOWN);
}

// --- Clients of the extender (not prplMesh) ------------------------------

TEST(roaming_extender_client, extender_steering_its_clients_is_left_to_it)
{
    auto s                = extender_client();
    s.host_agent_steering = AGENT_STEERING_ALLOWED;
    EXPECT_EQ(decide(s), eDecision::AGENT_STEERS);
    s.host_agent_steering = AGENT_STEERING_MANDATED;
    EXPECT_EQ(decide(s), eDecision::AGENT_STEERS);
}

TEST(roaming_extender_client, 11k_through_the_extender_is_tried)
{
    // EasyMesh Beacon Metrics Query: the extender must relay it to a client
    // that supports 802.11k beacon reports.
    EXPECT_EQ(decide(extender_client()), eDecision::EVALUATE);
}

TEST(roaming_extender_client, extender_not_relaying_11k_and_no_cross_measurement)
{
    // The client never answered through the extender, and nobody can
    // measure it: nothing to compare. With 802.11v it is told about the
    // other access points and decides; without, it stays where it is.
    auto s                       = extender_client();
    s.beacon_report_unresponsive = true;
    s.btm                        = eSupport::YES;
    EXPECT_EQ(decide(s), eDecision::SUGGEST);
    s.btm = eSupport::UNKNOWN;
    EXPECT_EQ(decide(s), eDecision::UNKNOWN_11V);
}

TEST(roaming_extender_client, measurable_by_the_router_is_evaluated)
{
    auto s              = extender_client();
    s.cross_measurement = true;
    EXPECT_EQ(decide(s), eDecision::EVALUATE);
}

TEST(roaming_extender_client, without_11v_it_is_left_alone)
{
    auto s              = extender_client();
    s.cross_measurement = true;
    s.btm               = eSupport::NO;
    EXPECT_EQ(decide(s), eDecision::NO_11V);
}

TEST(roaming_extender_client, above_threshold_it_is_left_alone)
{
    auto s              = extender_client();
    s.cross_measurement = true;
    s.rssi_dbm          = -43;
    EXPECT_EQ(decide(s), eDecision::ABOVE_THRESHOLD);
}

// --- Steering Policy sent to each agent ----------------------------------

TEST(agent_steering_policy, prplmesh_agent_gets_the_controller_policy)
{
    auto p = agent_steering(true, 0, 0, AGENT_STEERING_ALLOWED, -75, dbm_to_rcpi(-47));
    EXPECT_EQ(p.policy, 0);
    EXPECT_EQ(p.rcpi_threshold, 0);
}

TEST(agent_steering_policy, other_agent_is_disallowed_by_default)
{
    auto p = agent_steering(false, 0, 0, AGENT_STEERING_DISALLOWED, -75, dbm_to_rcpi(-47));
    EXPECT_EQ(p.policy, AGENT_STEERING_DISALLOWED);
}

TEST(agent_steering_policy, other_agent_allowed_uses_a_poor_signal_threshold)
{
    auto p = agent_steering(false, 0, 0, AGENT_STEERING_ALLOWED, -75, dbm_to_rcpi(-47));
    EXPECT_EQ(p.policy, AGENT_STEERING_ALLOWED);
    EXPECT_EQ(rcpi_to_dbm(p.rcpi_threshold), -75);
}

TEST(agent_steering_policy, threshold_zero_means_the_mesh_threshold)
{
    auto p = agent_steering(false, 0, 0, AGENT_STEERING_ALLOWED, 0, dbm_to_rcpi(-47));
    EXPECT_EQ(rcpi_to_dbm(p.rcpi_threshold), -47);
}

TEST(agent_steering_policy, invalid_mode_falls_back_to_disallowed)
{
    auto p = agent_steering(false, 0, 0, 7, -75, dbm_to_rcpi(-47));
    EXPECT_EQ(p.policy, AGENT_STEERING_DISALLOWED);
}

// --- Steering requests ---------------------------------------------------

TEST(steering_request, other_agents_never_get_a_disassociation_timer)
{
    EXPECT_EQ(steering_disassoc_timer_ms(false, 200), 0u);
}

TEST(steering_request, prplmesh_agents_get_the_configured_timer)
{
    // The prplMesh nl80211 agent sends it as an urgent request without a
    // timer anyway (hostapd only disassociates when a timer is set).
    EXPECT_EQ(steering_disassoc_timer_ms(true, 200), 200u);
}

// --- Roaming threshold ---------------------------------------------------

TEST(mesh_threshold, wireless_link_minus_ten_percent)
{
    // Evaluated once clearly past the other agent: the link at -51 dBm, the
    // client below -56 dBm.
    sMeshLink l;
    l.above_link_percent = -10; // the former default
    l.have_link        = true;
    l.link_rssi_dbm    = -51;
    l.connected_agents = 2;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -56);
}

TEST(mesh_threshold, follows_the_above_link_setting)
{
    sMeshLink l;
    l.have_link        = true;
    l.link_rssi_dbm    = -50;
    l.connected_agents = 2;
    l.above_link_percent = -20;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -60);
    l.above_link_percent = 0;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -50);
    l.above_link_percent = 3;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -48);
}

TEST(mesh_threshold, band_adjusted_on_24ghz)
{
    sMeshLink l;
    l.above_link_percent = -10; // the former default
    l.have_link        = true;
    l.link_rssi_dbm    = -51;
    l.radio_is_24g     = true;
    l.connected_agents = 2;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -48);
}

TEST(mesh_threshold, floored_for_a_weak_link)
{
    sMeshLink l;
    l.have_link        = true;
    l.link_rssi_dbm    = -95;
    l.connected_agents = 2;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), MESH_ROAMING_THRESHOLD_MIN_DBM);
}

TEST(mesh_threshold, single_agent_has_no_threshold)
{
    sMeshLink l;
    l.connected_agents = 1;
    EXPECT_EQ(mesh_threshold_rcpi(l), 0);
}

TEST(mesh_threshold, wired_backhaul_uses_the_configured_value)
{
    sMeshLink l;
    l.connected_agents = 2;
    l.configured_rcpi  = dbm_to_rcpi(-70);
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -70);
}

TEST(mesh_threshold, wired_backhaul_fallback)
{
    sMeshLink l;
    l.connected_agents = 2;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -65);
}

// --- Mesh link and policy updates ----------------------------------------

TEST(mesh_link, extender_bsta_on_the_backhaul_bss_is_the_link)
{
    EXPECT_TRUE(is_mesh_link(true, true));
}

TEST(mesh_link, phone_on_a_combined_backhaul_bss_is_not_a_link)
{
    // A phone next to the access point (-37 dBm) used to be taken as the mesh
    // link, raising the threshold to -33 dBm.
    EXPECT_FALSE(is_mesh_link(true, false));
}

TEST(mesh_link, station_on_a_fronthaul_bss_is_not_a_link)
{
    EXPECT_FALSE(is_mesh_link(false, false));
}

TEST(policy_update, first_threshold_is_sent)
{
    EXPECT_TRUE(mesh_threshold_update_needed(0, dbm_to_rcpi(-47)));
}

TEST(policy_update, link_jitter_does_not_resend_the_policy)
{
    // Seen on the router: link RSSI moving a few dB every 15 s.
    EXPECT_FALSE(mesh_threshold_update_needed(dbm_to_rcpi(-47), dbm_to_rcpi(-44)));
    EXPECT_FALSE(mesh_threshold_update_needed(dbm_to_rcpi(-47), dbm_to_rcpi(-50)));
    EXPECT_FALSE(mesh_threshold_update_needed(dbm_to_rcpi(-47), dbm_to_rcpi(-47) + 7));
}

TEST(policy_update, a_real_change_is_sent)
{
    EXPECT_TRUE(mesh_threshold_update_needed(dbm_to_rcpi(-47), dbm_to_rcpi(-43)));
    EXPECT_TRUE(mesh_threshold_update_needed(dbm_to_rcpi(-47), dbm_to_rcpi(-55)));
}

TEST(policy_update, unknown_threshold_is_not_sent)
{
    EXPECT_FALSE(mesh_threshold_update_needed(dbm_to_rcpi(-47), 0));
}

// --- Mesh link RSSI smoothing --------------------------------------------

TEST(mesh_link_rssi, first_sample_is_taken_as_is)
{
    cSmoothedRssi r;
    EXPECT_FALSE(r.valid());
    r.add(-51);
    EXPECT_TRUE(r.valid());
    EXPECT_EQ(r.dbm(), -51);
}

TEST(mesh_link_rssi, jumpy_samples_of_a_steady_link_do_not_resend_the_policy)
{
    // Samples seen every 15 s for the extender's backhaul station.
    const int samples[] = {-51, -45, -51, -51, -45, -51, -45, -45, -51, -51, -45, -51,
                           -45, -51, -51, -45, -51, -45, -51, -51, -45, -45, -51, -45};
    cSmoothedRssi r;
    uint8_t sent = 0;
    int updates  = 0;
    int last     = 0; // sample after which the policy was last sent
    int n        = 0;
    for (int s : samples) {
        n++;
        r.add(s);
        sMeshLink l;
        l.above_link_percent = -10;
        l.have_link        = true;
        l.link_rssi_dbm    = r.dbm();
        l.connected_agents = 2;
        auto wanted        = mesh_threshold_rcpi(l);
        if (mesh_threshold_update_needed(sent, wanted)) {
            sent = wanted;
            updates++;
            last = n;
        }
    }
    // The first sample, then at most one correction while the average settles.
    EXPECT_LE(updates, 2);
    EXPECT_LE(last, 8);
    EXPECT_NEAR(rcpi_to_dbm(sent), -48 - 5, 2); // average link - 10 %
}

TEST(mesh_link_rssi, a_lasting_change_is_followed)
{
    cSmoothedRssi r;
    r.add(-51);
    for (int i = 0; i < 12; i++) {
        r.add(-61);
    }
    EXPECT_NEAR(r.dbm(), -61, 1);
}

// --- Thresholds set by hand ----------------------------------------------

namespace {
sMeshLink measured_link(bool radio_is_24g)
{
    sMeshLink l;
    l.above_link_percent = -10; // the former default
    l.have_link        = true;
    l.link_rssi_dbm    = -51;
    l.radio_is_24g     = radio_is_24g;
    l.connected_agents = 2;
    return l;
}
} // namespace

TEST(manual_threshold, replaces_the_automatic_one)
{
    auto l       = measured_link(false);
    l.manual_dbm = -65;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -65);
}

TEST(manual_threshold, 24ghz_is_derived_from_the_5ghz_one)
{
    auto l       = measured_link(true);
    l.manual_dbm = -65;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -57);
}

TEST(manual_threshold, 24ghz_set_on_its_own)
{
    auto l           = measured_link(true);
    l.manual_dbm     = -65;
    l.manual_24g_dbm = -70;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -70);
}

TEST(manual_threshold, only_24ghz_set_keeps_5ghz_automatic)
{
    auto l           = measured_link(false);
    l.manual_24g_dbm = -70;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -56);
}

TEST(manual_threshold, not_set_is_automatic)
{
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(measured_link(false))), -56);
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(measured_link(true))), -48);
}

TEST(manual_threshold, applies_without_a_measured_link)
{
    sMeshLink l;
    l.connected_agents = 2;
    l.manual_dbm       = -60;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -60);
}

TEST(mesh_link_rssi, a_missing_sample_keeps_the_average)
{
    cSmoothedRssi r;
    r.add(-51);
    r.miss();
    EXPECT_TRUE(r.valid());
    EXPECT_EQ(r.dbm(), -51);
}

TEST(mesh_link_rssi, a_link_gone_for_good_is_forgotten)
{
    cSmoothedRssi r;
    r.add(-51);
    for (int i = 0; i < cSmoothedRssi::MAX_MISSES; i++) {
        r.miss();
    }
    EXPECT_FALSE(r.valid());
    r.add(-60);
    EXPECT_EQ(r.dbm(), -60);
}

// --- Confirmation, 802.11v and disconnection -----------------------------

TEST(roaming_confirmation, one_report_below_the_threshold_is_not_enough)
{
    auto s          = router_client();
    s.samples_below = 1;
    EXPECT_EQ(decide(s), eDecision::CONFIRMING);
}

TEST(roaming_confirmation, two_reports_in_a_row_are_evaluated)
{
    auto s          = router_client();
    s.samples_below = 2;
    EXPECT_EQ(decide(s), eDecision::EVALUATE);
}

TEST(roaming_11v, unknown_support_on_the_router_is_tried)
{
    // The router only sends a BSS transition request: harmless if ignored.
    EXPECT_EQ(steer_method(eSupport::UNKNOWN, true, false), eSteerMethod::BTM);
}

TEST(roaming_11v, unknown_support_on_the_extender_is_left_alone)
{
    // The extender would disconnect a client without 802.11v (EasyMesh 11.5).
    auto s              = extender_client();
    s.cross_measurement = true;
    s.btm               = eSupport::UNKNOWN;
    EXPECT_EQ(decide(s), eDecision::UNKNOWN_11V);
}

TEST(roaming_11v, known_support_on_the_extender_is_evaluated)
{
    // Known from when the phone was on the router.
    auto s              = extender_client();
    s.cross_measurement = true;
    s.btm               = eSupport::YES;
    EXPECT_EQ(decide(s), eDecision::EVALUATE);
    EXPECT_EQ(steer_method(s.btm, false, false), eSteerMethod::BTM);
}

TEST(roaming_disconnect, never_by_default)
{
    EXPECT_EQ(steer_method(eSupport::NO, true, false), eSteerMethod::NONE);
    EXPECT_EQ(steer_method(eSupport::NO, false, false), eSteerMethod::NONE);
    EXPECT_EQ(steer_method(eSupport::UNKNOWN, false, false), eSteerMethod::NONE);
}

TEST(roaming_disconnect, allowed_for_clients_without_11v)
{
    auto s             = router_client();
    s.btm              = eSupport::NO;
    s.allow_disconnect = true;
    EXPECT_EQ(decide(s), eDecision::EVALUATE);
    EXPECT_EQ(steer_method(eSupport::NO, true, true), eSteerMethod::DISCONNECT);
    EXPECT_EQ(steer_method(eSupport::UNKNOWN, false, true), eSteerMethod::DISCONNECT);
}

TEST(roaming_disconnect, never_for_a_client_with_11v)
{
    EXPECT_EQ(steer_method(eSupport::YES, true, true), eSteerMethod::BTM);
    EXPECT_EQ(steer_method(eSupport::YES, false, true), eSteerMethod::BTM);
    EXPECT_EQ(steer_method(eSupport::UNKNOWN, true, true), eSteerMethod::BTM);
}

// --- Back-off after evaluations that didn't move the client --------------

TEST(roaming_backoff, grows_with_each_evaluation_that_did_not_move_it)
{
    EXPECT_EQ(steer_backoff_seconds(0), 60);
    EXPECT_EQ(steer_backoff_seconds(1), 180);
    EXPECT_EQ(steer_backoff_seconds(2), 600);
    EXPECT_EQ(steer_backoff_seconds(STEER_MAX_ATTEMPTS - 1), 600);
}

TEST(roaming_backoff, almost_gives_up_after_the_maximum_attempts)
{
    EXPECT_EQ(steer_backoff_seconds(STEER_MAX_ATTEMPTS), 1800);
    EXPECT_EQ(steer_backoff_seconds(STEER_MAX_ATTEMPTS + 10), 1800);
}

// --- Operating class of measurement requests -----------------------------

TEST(op_class, primary_channel_uses_its_20mhz_class)
{
    // "class 128, channel 36" (80 MHz class with a primary channel) was
    // sent in Beacon Metrics Queries: invalid, ignored.
    EXPECT_EQ(op_class_20mhz(36), 115);
    EXPECT_EQ(op_class_20mhz(48), 115);
    EXPECT_EQ(op_class_20mhz(52), 118);
    EXPECT_EQ(op_class_20mhz(100), 121);
    EXPECT_EQ(op_class_20mhz(149), 124);
    EXPECT_EQ(op_class_20mhz(165), 125);
    EXPECT_EQ(op_class_20mhz(1), 81);
    EXPECT_EQ(op_class_20mhz(11), 81);
    EXPECT_EQ(op_class_20mhz(14), 82);
}

TEST(op_class, unknown_channel)
{
    EXPECT_EQ(op_class_20mhz(0), 0);
    EXPECT_EQ(op_class_20mhz(200), 0);
}

// --- 802.11k beacon report support ---------------------------------------

TEST(beacon_report_support, radio_measurement_without_beacon_reports_is_no)
{
    // RM Enabled Capabilities element (neighbor reports) but no beacon
    // report bits at all: it can't answer a Beacon Metrics Query.
    EXPECT_EQ(beacon_report_support(false, true, false, false, false), eSupport::NO);
}

TEST(beacon_report_support, active_or_passive_beacon_reports_are_yes)
{
    EXPECT_EQ(beacon_report_support(false, true, true, false, false), eSupport::YES);
    EXPECT_EQ(beacon_report_support(false, true, false, true, false), eSupport::YES);
}

TEST(beacon_report_support, no_radio_measurement_is_no)
{
    EXPECT_EQ(beacon_report_support(false, false, false, false, false), eSupport::NO);
}

TEST(beacon_report_support, capabilities_not_from_the_frame_are_unknown)
{
    EXPECT_EQ(beacon_report_support(true, false, false, false, false), eSupport::UNKNOWN);
}

TEST(beacon_report_support, table_mode_only_is_yes)
{
    // The Mac: neighbor reports, link measurement and beacon table mode.
    EXPECT_EQ(beacon_report_support(false, true, false, false, true), eSupport::YES);
}

TEST(beacon_measurement_mode, active_when_supported)
{
    // Pixel 8: active, passive and table.
    EXPECT_EQ(beacon_measurement_mode(true, true, true), BEACON_MODE_ACTIVE);
    EXPECT_EQ(beacon_measurement_mode(true, false, false), BEACON_MODE_ACTIVE);
}

TEST(beacon_measurement_mode, passive_without_active)
{
    EXPECT_EQ(beacon_measurement_mode(false, true, true), BEACON_MODE_PASSIVE);
}

TEST(beacon_measurement_mode, table_when_it_is_the_only_one)
{
    // The Mac ignores active and passive requests.
    EXPECT_EQ(beacon_measurement_mode(false, false, true), BEACON_MODE_TABLE);
}

TEST(beacon_measurement_mode, modes_match_the_controller_values)
{
    EXPECT_EQ(BEACON_MODE_PASSIVE, 0);
    EXPECT_EQ(BEACON_MODE_ACTIVE, 1);
    EXPECT_EQ(BEACON_MODE_TABLE, 2);
}

// --- Stations reported by agents (Associated STA Link Metrics) ----------

namespace {
/** The Pixel reported by the TP-Link while the controller has it elsewhere. */
sReportedStation reported_by_extender()
{
    sReportedStation s;
    s.known                = true;
    s.on_reported_bss      = false;
    s.connected            = false; // the router reported its disconnection
    s.parent_is_prplmesh   = true;  // last seen on the router
    s.reported_by_owner    = true;
    s.reporter_is_prplmesh = false; // TP-Link: no association events
    return s;
}
} // namespace

TEST(reported_station, unknown_station_on_the_extender_is_added)
{
    auto s  = reported_by_extender();
    s.known = false;
    EXPECT_TRUE(place_reported_station(s));
}

TEST(reported_station, unknown_station_on_a_prplmesh_agent_waits_for_its_event)
{
    // Seen: a client that associates to the router every 20 s and never
    // finishes its WPA handshake was added from the router's metrics, and
    // then sent beacon requests that hostapd refused ("not connected").
    sReportedStation s;
    s.known                = false;
    s.reporter_is_prplmesh = true;
    EXPECT_FALSE(place_reported_station(s));
}

TEST(reported_station, moved_to_the_extender_is_followed)
{
    // Seen: the Pixel left the router for the TP-Link, the controller kept
    // it on the router and ignored the TP-Link's metrics.
    EXPECT_TRUE(place_reported_station(reported_by_extender()));
}

TEST(reported_station, still_connected_on_a_prplmesh_agent_stays)
{
    // Just moved back to the router: a last report from the TP-Link must not
    // pull it back (the router sent its association event).
    auto s      = reported_by_extender();
    s.connected = true;
    EXPECT_FALSE(place_reported_station(s));
}

TEST(reported_station, between_two_other_agents_the_report_is_followed)
{
    // From one TP-Link to another: neither sends association events.
    auto s               = reported_by_extender();
    s.connected          = true;
    s.parent_is_prplmesh = false;
    EXPECT_TRUE(place_reported_station(s));
}

TEST(reported_station, prplmesh_agents_report_moves_with_events)
{
    auto s                 = reported_by_extender();
    s.reporter_is_prplmesh = true;
    EXPECT_FALSE(place_reported_station(s));
}

TEST(reported_station, already_on_the_reported_bss)
{
    auto s            = reported_by_extender();
    s.on_reported_bss = true;
    EXPECT_FALSE(place_reported_station(s));
}

TEST(reported_station, report_about_another_agents_bss_is_ignored)
{
    auto s              = reported_by_extender();
    s.reported_by_owner = false;
    EXPECT_FALSE(place_reported_station(s));
}

// --- Averaged client signal against the threshold ------------------------

namespace {
int reports_until_candidate(const std::vector<int> &reports, int threshold)
{
    cClientSignal signal;
    int n = 0;
    for (int dbm : reports) {
        n++;
        signal.add(dbm, threshold, "bss");
        sStation s       = router_client();
        s.rssi_dbm       = signal.dbm();
        s.threshold_dbm  = threshold;
        s.samples_below  = signal.reports_below();
        if (decide(s) == eDecision::EVALUATE) {
            return n;
        }
    }
    return 0;
}
} // namespace

TEST(client_signal, jumping_around_the_threshold_still_triggers)
{
    // Seen with the Pixel on the TP-Link near the router: never two reports
    // in a row below -41, so it was never evaluated.
    EXPECT_GT(reports_until_candidate({-39, -45, -40, -43, -44, -40, -43}, -41), 0);
}

TEST(client_signal, one_bad_report_of_a_good_client_does_not)
{
    EXPECT_EQ(reports_until_candidate({-38, -38, -48, -38, -38, -37}, -41), 0);
}

TEST(client_signal, client_clearly_below_triggers_on_the_second_report)
{
    EXPECT_EQ(reports_until_candidate({-55, -56, -55}, -41), 2);
}

TEST(client_signal, client_above_never_triggers)
{
    EXPECT_EQ(reports_until_candidate({-35, -36, -34, -38, -35}, -41), 0);
}

TEST(client_signal, another_bss_starts_afresh)
{
    cClientSignal signal;
    signal.add(-60, -41, "router");
    signal.add(-60, -41, "router");
    EXPECT_EQ(signal.reports_below(), 2);
    signal.add(-38, -41, "tplink");
    EXPECT_EQ(signal.dbm(), -38);
    EXPECT_EQ(signal.reports_below(), 0);
}

// --- Gateway radios as candidates for clients of other agents -------------

TEST(gateway_candidates, dual_band_gateway_5ghz_radio_is_a_candidate)
{
    // Seen: the router's 5 GHz radio carries the backhaul BSS and the 5 GHz
    // fronthaul; it was replaced by its 2.4 GHz sibling (another SSID) and a
    // Mac on the TP-Link could never be steered back to the router.
    EXPECT_FALSE(candidate_through_siblings(true, true, true));
}

TEST(gateway_candidates, dedicated_backhaul_radio_is_measured_through_siblings)
{
    EXPECT_TRUE(candidate_through_siblings(true, true, false));
}

TEST(gateway_candidates, other_radios_are_candidates)
{
    EXPECT_FALSE(candidate_through_siblings(false, true, false));
    EXPECT_FALSE(candidate_through_siblings(true, false, false));
}

// --- Downlink correction from the signal between access points -----------

TEST(link_metric_rssi, prplmesh_agents_report_dbm)
{
    int dbm = 0;
    ASSERT_TRUE(link_metric_rssi_dbm(uint8_t(int8_t(-40)), true, dbm));
    EXPECT_EQ(dbm, -40);
    EXPECT_FALSE(link_metric_rssi_dbm(0, true, dbm));
}

TEST(link_metric_rssi, other_agents_report_rcpi)
{
    // Seen: the TP-Link reports its link with the router as 150.
    int dbm = 0;
    ASSERT_TRUE(link_metric_rssi_dbm(150, false, dbm));
    EXPECT_EQ(dbm, -35);
    EXPECT_FALSE(link_metric_rssi_dbm(255, false, dbm));
    EXPECT_FALSE(link_metric_rssi_dbm(0, false, dbm));
}

TEST(downlink_correction, louder_candidate_gains_the_difference)
{
    // Mac on the TP-Link (heard at -47); the router hears it at -48. The
    // TP-Link hears the router at -35 and the router hears the TP-Link at
    // -48: the router transmits 13 dB louder, so the Mac hears it better.
    int correction = 0;
    ASSERT_TRUE(downlink_correction_db(-35, -48, correction));
    EXPECT_EQ(correction, 13);
    EXPECT_GT(-48 + correction, -47 + 47 / 10); // beats the current AP's hysteresis
}

TEST(downlink_correction, quieter_candidate_loses_the_difference)
{
    int correction = 0;
    ASSERT_TRUE(downlink_correction_db(-48, -35, correction));
    EXPECT_EQ(correction, -13);
}

TEST(downlink_correction, implausible_asymmetry_is_ignored)
{
    int correction = 7;
    EXPECT_FALSE(downlink_correction_db(-30, -60, correction));
    EXPECT_EQ(correction, 7);
}

// --- Mesh links of several agents (extenders in series) ------------------

namespace {
// Router R, TP-Link A linked to R, extender B linked to A only.
MeshHearing chain()
{
    MeshHearing h;
    h[{"R", "A"}] = -48; // R hears A (A's backhaul station)
    h[{"A", "R"}] = -35; // A hears R (A's Receiver Link Metric, RCPI 150)
    h[{"A", "B"}] = -60;
    h[{"B", "A"}] = -56;
    return h;
}
} // namespace

TEST(mesh_links, pair_link_is_the_weaker_direction)
{
    int dbm = 0;
    ASSERT_TRUE(mesh_pair_link_dbm(chain(), "R", "A", dbm));
    EXPECT_EQ(dbm, -48); // same as from the backhaul station alone
}

TEST(mesh_links, pair_link_from_one_direction_only)
{
    // A parent that doesn't report its child's backhaul station: the child's
    // link metrics still give the link.
    MeshHearing h;
    h[{"B", "A"}] = -56;
    int dbm       = 0;
    ASSERT_TRUE(mesh_pair_link_dbm(h, "A", "B", dbm));
    EXPECT_EQ(dbm, -56);
    EXPECT_FALSE(mesh_pair_link_dbm(h, "A", "R", dbm));
}

TEST(mesh_links, middle_extender_uses_its_nearest_neighbour)
{
    int dbm = 0;
    ASSERT_TRUE(mesh_strongest_link_dbm(chain(), "A", dbm));
    EXPECT_EQ(dbm, -48);
    ASSERT_TRUE(mesh_strongest_link_dbm(chain(), "B", dbm));
    EXPECT_EQ(dbm, -60);
    EXPECT_FALSE(mesh_strongest_link_dbm(chain(), "C", dbm)); // wired: fallback
}

TEST(mesh_links, direct_correction_matches_the_pair_correction)
{
    int correction = 0;
    ASSERT_TRUE(mesh_downlink_correction_db(chain(), "A", "R", correction));
    EXPECT_EQ(correction, 13);
    ASSERT_TRUE(mesh_downlink_correction_db(chain(), "R", "A", correction));
    EXPECT_EQ(correction, -13);
}

TEST(mesh_links, correction_adds_up_along_the_chain)
{
    // B -> A: A transmits 4 dB louder than B; A -> R: R 13 dB louder than A.
    int correction = 0;
    ASSERT_TRUE(mesh_downlink_correction_db(chain(), "B", "R", correction));
    EXPECT_EQ(correction, 17);
    ASSERT_TRUE(mesh_downlink_correction_db(chain(), "R", "B", correction));
    EXPECT_EQ(correction, -17);
}

TEST(mesh_links, no_correction_without_links_measured_both_ways)
{
    auto h = chain();
    h.erase({"B", "A"});
    int correction = 7;
    EXPECT_FALSE(mesh_downlink_correction_db(h, "B", "R", correction));
    EXPECT_EQ(correction, 7);
}

TEST(mesh_links, implausible_chain_is_ignored)
{
    auto h        = chain();
    h[{"A", "B"}] = -60;
    h[{"B", "A"}] = -40; // A 20 dB louder than B: 33 dB with the router
    int correction = 0;
    EXPECT_FALSE(mesh_downlink_correction_db(h, "B", "R", correction));
}

// --- Extra margin of 2.4 GHz thresholds ----------------------------------

TEST(mesh_threshold_24g, evaluated_later_than_5ghz_at_the_same_place)
{
    // Link at -50 dBm: 5 GHz -55 dBm; the same place on 2.4 GHz is -47 dBm,
    // and with 6 dB of margin a 2.4 GHz client waits until -53 dBm.
    sMeshLink l;
    l.above_link_percent = -10; // the former default
    l.have_link        = true;
    l.link_rssi_dbm    = -50;
    l.connected_agents = 2;
    l.margin_24g_db    = 6;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -55);
    l.radio_is_24g = true;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -53);
}

TEST(mesh_threshold_24g, applies_to_the_24ghz_threshold_derived_by_hand)
{
    auto l          = measured_link(true);
    l.manual_dbm    = -65;
    l.margin_24g_db = 6;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -63);
}

TEST(mesh_threshold_24g, explicit_24ghz_threshold_by_hand_is_kept)
{
    auto l           = measured_link(true);
    l.manual_24g_dbm = -70;
    l.margin_24g_db  = 6;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -70);
}

// Stored channel scan results as a source of mesh links (wired extenders).

TEST(scan_links, strongest_signal_of_the_agent_bsses)
{
    std::vector<ScanNeighbor> heard = {{"aa:aa:aa:aa:aa:01", -71},
                                       {"bb:bb:bb:bb:bb:01", -48},
                                       {"aa:aa:aa:aa:aa:02", -63},
                                       {"cc:cc:cc:cc:cc:01", -30}};
    int dbm = 0;
    EXPECT_TRUE(strongest_scan_signal(heard, {"aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"}, dbm));
    EXPECT_EQ(dbm, -63);
    EXPECT_TRUE(strongest_scan_signal(heard, {"bb:bb:bb:bb:bb:01"}, dbm));
    EXPECT_EQ(dbm, -48);
}

TEST(scan_links, agent_not_heard)
{
    int dbm = 0;
    EXPECT_FALSE(strongest_scan_signal({{"cc:cc:cc:cc:cc:01", -40}}, {"aa:aa:aa:aa:aa:01"}, dbm));
    EXPECT_FALSE(strongest_scan_signal({}, {"aa:aa:aa:aa:aa:01"}, dbm));
    EXPECT_FALSE(strongest_scan_signal({{"aa:aa:aa:aa:aa:01", -40}}, {}, dbm));
}

TEST(scan_links, signals_that_are_not_measurements_are_ignored)
{
    int dbm = 0;
    // 0 dBm or more, and below -100 (an RCPI of 0 converts to -110)
    EXPECT_FALSE(strongest_scan_signal({{"aa:aa:aa:aa:aa:01", 0}, {"aa:aa:aa:aa:aa:02", -110}},
                                       {"aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"}, dbm));
    EXPECT_TRUE(strongest_scan_signal({{"aa:aa:aa:aa:aa:01", 5}, {"aa:aa:aa:aa:aa:02", -80}},
                                      {"aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02"}, dbm));
    EXPECT_EQ(dbm, -80);
}

TEST(scan_links, auto_only_when_an_agent_has_no_measured_link)
{
    std::set<std::string> agents = {"gw", "re1", "re2"};
    MeshHearing measured         = {{{"gw", "re1"}, -50}, {{"re1", "gw"}, -52}};
    // re2 (wired) has no link: ask
    EXPECT_TRUE(want_scan_links(SCAN_LINKS_AUTO, agents, measured));
    // every agent has one (in either direction): don't
    measured[{"re2", "re1"}] = -60;
    EXPECT_FALSE(want_scan_links(SCAN_LINKS_AUTO, agents, measured));
}

TEST(scan_links, modes)
{
    std::set<std::string> two = {"gw", "re1"};
    MeshHearing linked        = {{{"gw", "re1"}, -50}};
    EXPECT_FALSE(want_scan_links(SCAN_LINKS_OFF, two, {}));
    EXPECT_TRUE(want_scan_links(SCAN_LINKS_ALWAYS, two, linked));
    // a single agent has nothing to hear
    EXPECT_FALSE(want_scan_links(SCAN_LINKS_ALWAYS, {"gw"}, {}));
    EXPECT_FALSE(want_scan_links(SCAN_LINKS_AUTO, {"gw"}, {}));
    // unknown modes do nothing
    EXPECT_FALSE(want_scan_links(7, two, {}));
}

TEST(scan_links, scan_link_feeds_the_threshold_like_any_link)
{
    // The extender hears the gateway's BSS at -58 in its scan: that is its
    // link, so its threshold is the usual link minus 10 %.
    MeshHearing hearing = {{{"re1", "gw"}, -58}};
    int dbm             = 0;
    ASSERT_TRUE(mesh_strongest_link_dbm(hearing, "re1", dbm));
    EXPECT_EQ(dbm, -58);
    sMeshLink link;
    link.have_link      = true;
    link.link_rssi_dbm  = dbm;
    link.above_link_percent = -10;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(link)), -64);
}

// Clients that left an agent that doesn't report departures.

TEST(silent_station, checked_after_three_minutes_without_reports)
{
    // TP-Link: no departures, reports link metrics
    EXPECT_FALSE(station_may_have_left(false, true, 30));
    EXPECT_FALSE(station_may_have_left(false, true, SILENT_STATION_SEC - 1));
    EXPECT_TRUE(station_may_have_left(false, true, SILENT_STATION_SEC));
    EXPECT_TRUE(station_may_have_left(false, true, 3600));
}

TEST(silent_station, agents_reporting_departures_need_no_check)
{
    EXPECT_FALSE(station_may_have_left(true, true, 3600));
}

TEST(silent_station, agents_without_link_metrics_give_no_silence)
{
    EXPECT_FALSE(station_may_have_left(false, false, 3600));
}


TEST(op_class_20mhz, wide_aps_are_asked_by_their_primary_channel)
{
    // a 40 MHz AP on channel 2 is asked as class 81, not 83; an 80 MHz AP
    // on 36 as 115, not 128
    EXPECT_EQ(op_class_20mhz(2), 81);
    EXPECT_EQ(op_class_20mhz(9), 81);
    EXPECT_EQ(op_class_20mhz(36), 115);
}

// A quick retry after a client rejects a transition to a BSS it doesn't know.

TEST(btm_quick_retry, target_unknown_to_the_client)
{
    EXPECT_TRUE(btm_quick_retry(6, false)); // candidate list provided (Pixel)
    EXPECT_TRUE(btm_quick_retry(7, false)); // no suitable candidates
}

TEST(btm_quick_retry, only_once)
{
    EXPECT_FALSE(btm_quick_retry(6, true));
    EXPECT_FALSE(btm_quick_retry(7, true));
}

TEST(btm_quick_retry, other_answers_keep_the_backoff)
{
    EXPECT_FALSE(btm_quick_retry(0, false)); // accepted
    EXPECT_FALSE(btm_quick_retry(1, false)); // unspecified rejection
    EXPECT_FALSE(btm_quick_retry(2, false)); // insufficient beacons
    EXPECT_FALSE(btm_quick_retry(8, false)); // leaving the ESS
}

TEST(mesh_threshold, three_percent_above_the_link_by_default)
{
    // A client by the router hears the extender about as well as the router
    // does (-50 dBm): it must be evaluated, so the threshold is a little
    // above the link.
    sMeshLink l;
    l.have_link        = true;
    l.link_rssi_dbm    = -50;
    l.connected_agents = 2;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -48);
    l.link_rssi_dbm = -47;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -46);
    // 2.4 GHz radio: band delta and its extra margin as before
    l.link_rssi_dbm = -50;
    l.radio_is_24g  = true;
    l.band_delta_db = 8;
    l.margin_24g_db = 6;
    EXPECT_EQ(rcpi_to_dbm(mesh_threshold_rcpi(l)), -46);
}

// A client hearing two access points about as well (beacon reports) roams to
// the one hearing it clearly better.

TEST(downlink_tie, within_one_db_is_a_tie)
{
    auto ties = downlink_ties(-79, {{"extender", -79}, {"above", -78}, {"below", -80}});
    EXPECT_EQ(ties, (std::set<std::string>{"extender", "above", "below"}));
}

TEST(downlink_tie, two_db_apart_is_no_tie)
{
    EXPECT_TRUE(downlink_ties(-79, {{"stronger", -77}, {"weaker", -81}}).empty());
}

TEST(uplink_tiebreak, clearly_better_heard_candidate_wins)
{
    // The router heard the phone at -85 dBm, the extender at -76.
    EXPECT_EQ(uplink_tiebreak(-85, {{"extender", -76}}), "extender");
}

TEST(uplink_tiebreak, margin_is_needed)
{
    EXPECT_EQ(uplink_tiebreak(-69, {{"extender", -65}}), "");
    EXPECT_EQ(uplink_tiebreak(-70, {{"extender", -64}}), "extender");
    EXPECT_EQ(uplink_tiebreak(-70, {{"extender", -65}}), "");
}

TEST(uplink_tiebreak, best_heard_candidate_wins)
{
    EXPECT_EQ(uplink_tiebreak(-85, {{"far", -78}, {"near", -70}}), "near");
}

TEST(uplink_tiebreak, invalid_measurements_are_ignored)
{
    EXPECT_EQ(uplink_tiebreak(-85, {{"extender", -127}}), "");
    EXPECT_EQ(uplink_tiebreak(-127, {{"extender", -70}}), "");
    EXPECT_EQ(uplink_tiebreak(-85, {}), "");
}
