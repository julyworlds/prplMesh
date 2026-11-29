/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

/*
 * Learning what each agent does, and choosing the standard EasyMesh
 * mechanisms while they work: a complete agent never gets the fallbacks, an
 * agent that ACKs but doesn't act (TP-Link RE500X v2) does.
 */

#include "roaming_policy.h"

#include <gtest/gtest.h>

using namespace son::roaming;
using clk = cLearnedFeature::clock;

namespace {
const auto T0 = clk::time_point(std::chrono::hours(100));

sStation extender_client_11kv()
{
    sStation s;
    s.host_is_prplmesh  = false;
    s.rssi_dbm          = -60;
    s.threshold_dbm     = -41;
    s.btm               = eSupport::YES;
    s.beacon_report     = eSupport::YES;
    s.cross_measurement = true;
    return s;
}
} // namespace

// --- Learning a feature ---------------------------------------------------

TEST(learned_feature, untried_is_usable)
{
    cLearnedFeature f;
    EXPECT_EQ(f.state(), eFeatureState::UNKNOWN);
    EXPECT_TRUE(f.usable(T0));
}

TEST(learned_feature, one_failure_is_not_enough)
{
    // The client may have failed, not the agent.
    cLearnedFeature f;
    f.failure(T0);
    EXPECT_EQ(f.state(), eFeatureState::UNKNOWN);
    EXPECT_TRUE(f.usable(T0));
}

TEST(learned_feature, repeated_failures_mark_it_broken)
{
    cLearnedFeature f;
    for (int i = 0; i < cLearnedFeature::FAILURES_TO_BROKEN; i++) {
        f.failure(T0);
    }
    EXPECT_EQ(f.state(), eFeatureState::BROKEN);
    EXPECT_FALSE(f.usable(T0 + std::chrono::minutes(10)));
}

TEST(learned_feature, a_success_marks_it_working)
{
    cLearnedFeature f;
    f.failure(T0);
    f.success(T0);
    EXPECT_EQ(f.state(), eFeatureState::WORKS);
    EXPECT_EQ(f.failures(), 0);
}

TEST(learned_feature, a_working_feature_survives_occasional_failures)
{
    cLearnedFeature f;
    f.success(T0);
    for (int i = 0; i < cLearnedFeature::FAILURES_TO_BROKEN_IF_WORKED - 1; i++) {
        f.failure(T0);
    }
    EXPECT_EQ(f.state(), eFeatureState::WORKS);
    f.failure(T0);
    EXPECT_EQ(f.state(), eFeatureState::BROKEN);
}

TEST(learned_feature, a_broken_feature_is_retried_later)
{
    cLearnedFeature f;
    f.failure(T0);
    f.failure(T0);
    auto later = T0 + std::chrono::hours(int(cLearnedFeature::RETRY_AFTER_HOURS));
    EXPECT_TRUE(f.usable(later));
    // The retry fails: wait again.
    f.failure(later);
    EXPECT_FALSE(f.usable(later + std::chrono::hours(1)));
    // Or it works now (firmware upgrade).
    f.success(later + std::chrono::hours(int(cLearnedFeature::RETRY_AFTER_HOURS)));
    EXPECT_EQ(f.state(), eFeatureState::WORKS);
}

TEST(learned_feature, prplmesh_agents_are_known_complete)
{
    sAgentFeatures a;
    a.set_known_complete(T0);
    EXPECT_EQ(a.beacon_metrics.state(), eFeatureState::WORKS);
    EXPECT_EQ(a.btm_steering.state(), eFeatureState::WORKS);
    EXPECT_TRUE(a.association_events);
}

// --- Choosing the measurement --------------------------------------------

TEST(choose_measurement, beacon_report_first)
{
    EXPECT_EQ(choose_measurement(eSupport::YES, false, true, true), eMeasurement::BEACON_REPORT);
    EXPECT_EQ(choose_measurement(eSupport::UNKNOWN, false, true, false),
              eMeasurement::BEACON_REPORT);
}

TEST(choose_measurement, candidates_when_the_agent_does_not_relay_11k)
{
    EXPECT_EQ(choose_measurement(eSupport::YES, false, false, true), eMeasurement::CANDIDATES);
}

TEST(choose_measurement, candidates_when_the_client_has_no_11k)
{
    EXPECT_EQ(choose_measurement(eSupport::NO, false, true, true), eMeasurement::CANDIDATES);
    EXPECT_EQ(choose_measurement(eSupport::YES, true, true, true), eMeasurement::CANDIDATES);
}

TEST(choose_measurement, nothing_left)
{
    EXPECT_EQ(choose_measurement(eSupport::YES, false, false, false), eMeasurement::NONE);
    EXPECT_EQ(choose_measurement(eSupport::NO, false, true, false), eMeasurement::NONE);
}

TEST(client_beacon_support, capabilities_win_over_a_failed_probe)
{
    // macOS: ignores the active probe, answers table mode.
    EXPECT_EQ(client_beacon_support(false, true, eSupport::YES), eSupport::YES);
}

TEST(client_beacon_support, answered_probe_is_enough)
{
    EXPECT_EQ(client_beacon_support(true, true, eSupport::UNKNOWN), eSupport::YES);
    EXPECT_EQ(client_beacon_support(true, true, eSupport::NO), eSupport::YES);
}

TEST(client_beacon_support, failed_probe_without_capabilities_is_no)
{
    EXPECT_EQ(client_beacon_support(false, true, eSupport::UNKNOWN), eSupport::NO);
    EXPECT_EQ(client_beacon_support(false, true, eSupport::NO), eSupport::NO);
}

TEST(client_beacon_support, not_probed_keeps_the_capabilities)
{
    // Clients of other EasyMesh agents aren't probed.
    EXPECT_EQ(client_beacon_support(false, false, eSupport::UNKNOWN), eSupport::UNKNOWN);
    EXPECT_EQ(client_beacon_support(false, false, eSupport::NO), eSupport::NO);
}

TEST(choose_measurement, table_only_client_on_a_prplmesh_agent)
{
    auto support = client_beacon_support(false, true, eSupport::YES);
    EXPECT_EQ(choose_measurement(support, false, true, false), eMeasurement::BEACON_REPORT);
}

TEST(client_beacon_reports, one_refusal_does_not_stop_asking)
{
    // A Pixel refuses a beacon request while it roams (report mode
    // "refused"): it has answered before, so it keeps being asked.
    auto t0 = clk::now();
    cLearnedFeature reports;
    reports.success(t0);
    reports.failure(t0);
    EXPECT_TRUE(reports.usable(t0));
    reports.failure(t0);
    reports.failure(t0);
    EXPECT_TRUE(reports.usable(t0));
    reports.failure(t0);
    EXPECT_FALSE(reports.usable(t0));
}

TEST(client_beacon_reports, client_that_never_answers_stops_after_two)
{
    // macOS: empty table reports every time.
    auto t0 = clk::now();
    cLearnedFeature reports;
    reports.failure(t0);
    EXPECT_TRUE(reports.usable(t0));
    reports.failure(t0);
    EXPECT_FALSE(reports.usable(t0));
    EXPECT_TRUE(reports.usable(t0 + std::chrono::hours(6)));
}

TEST(standard_unassoc, extender_radio_on_the_client_channel)
{
    // RE500X 2.4 GHz radio on channel 3, client of the router on channel 3.
    EXPECT_TRUE(standard_unassoc_candidate(false, true, 3, 3, true));
}

TEST(standard_unassoc, not_for_prplmesh_agents_or_other_channels)
{
    EXPECT_FALSE(standard_unassoc_candidate(true, true, 36, 36, true));  // own measurement
    EXPECT_FALSE(standard_unassoc_candidate(false, false, 36, 36, true)); // not advertised
    EXPECT_FALSE(standard_unassoc_candidate(false, true, 36, 44, true));  // only on its channel
    EXPECT_FALSE(standard_unassoc_candidate(false, true, 0, 0, true));    // channel unknown
}

TEST(standard_unassoc, client_without_ip_is_measured_from_link_metrics)
{
    // A Mac on the router whose IP the controller never learned: the router
    // agent answers its own measurement with -127, so the RSSI comes from the
    // link metrics and the extender is asked directly.
    EXPECT_TRUE(rssi_from_link_metrics(true, false));
    EXPECT_TRUE(rssi_from_link_metrics(false, true)); // extender host
    EXPECT_FALSE(rssi_from_link_metrics(true, true)); // synchronised measurement
}

TEST(candidate_estimate, preferred_signal_compares_normal_signals)
{
    // Mac on the router at -67 dBm, heard by the extender at -40 dBm: both
    // estimate a PHY rate fine, and with the signal preferred both must
    // still be compared (they were skipped, and nothing was ever chosen).
    EXPECT_EQ(candidate_estimate(true, true, false), eCandidateEstimate::SIGNAL);
    EXPECT_EQ(candidate_estimate(true, false, true), eCandidateEstimate::SIGNAL);
}

TEST(candidate_estimate, link_metrics_rssi_is_compared_by_signal)
{
    // The preference was off (overridden by the data model) and the Mac's
    // PHY rate unknown: compare by signal anyway.
    EXPECT_TRUE(compare_candidates_by_signal(false, true));
    EXPECT_TRUE(compare_candidates_by_signal(true, false));
    EXPECT_FALSE(compare_candidates_by_signal(false, false));
}

TEST(candidate_estimate, below_mesh_threshold_is_compared_by_signal)
{
    // Estimated rates saturate: -52 dBm and -42 dBm give the same top rate,
    // and the bonus of the current AP kept a phone on the extender.
    EXPECT_TRUE(compare_candidates_by_signal(false, false, true));
    EXPECT_FALSE(compare_candidates_by_signal(false, false, false));
}

TEST(candidate_estimate, client_on_a_band_supports_it)
{
    EXPECT_TRUE(supports_band(false, true)); // Mac on 5 GHz, no capabilities stored
    EXPECT_TRUE(supports_band(true, false));
    EXPECT_FALSE(supports_band(false, false));
}

TEST(candidate_estimate, phy_rate_unless_below_its_range)
{
    EXPECT_EQ(candidate_estimate(false, true, false), eCandidateEstimate::PHY_RATE);
    EXPECT_EQ(candidate_estimate(false, false, true), eCandidateEstimate::SIGNAL);
    EXPECT_EQ(candidate_estimate(false, false, false), eCandidateEstimate::SKIP);
}

TEST(standard_unassoc, radio_answering_empty_is_dropped_then_retried)
{
    // RE500X 5 GHz: advertised, but the driver has no signal for probes.
    auto t0 = clk::now();
    cLearnedFeature radio;
    radio.failure(t0);
    EXPECT_TRUE(standard_unassoc_candidate(false, true, 36, 36, radio.usable(t0)));
    radio.failure(t0);
    EXPECT_FALSE(standard_unassoc_candidate(false, true, 36, 36, radio.usable(t0)));
    EXPECT_TRUE(standard_unassoc_candidate(false, true, 36, 36,
                                           radio.usable(t0 + std::chrono::hours(6))));
}

TEST(standard_unassoc, waits_for_a_slow_measurement)
{
    // RE500X 5 GHz: listens 7 s and answers after 7-9 s.
    EXPECT_GE(STANDARD_UNASSOC_TIMEOUT_MS, 10000);
}

TEST(standard_unassoc, empty_5ghz_leaves_the_mac_to_suggestions)
{
    // Mac on the router (5 GHz, empty table reports, BTM): with the
    // extender's 5 GHz measurement learned as empty nothing can measure it.
    sStation s;
    s.host_is_prplmesh           = true;
    s.rssi_dbm                   = -70;
    s.threshold_dbm              = -60;
    s.btm                        = eSupport::YES;
    s.beacon_report              = eSupport::YES;
    s.beacon_report_unresponsive = true;
    s.cross_measurement          = true; // extender radio still usable
    EXPECT_EQ(decide(s), eDecision::EVALUATE);
    s.cross_measurement = false; // learned empty
    EXPECT_EQ(decide(s), eDecision::SUGGEST);
}

// --- Choosing how to steer -----------------------------------------------

TEST(choose_steering, btm_through_an_agent_that_sends_it)
{
    EXPECT_EQ(steer_method(eSupport::YES, false, false, true), eSteerMethod::BTM);
}

TEST(choose_steering, agent_without_btm_cannot_move_it_without_disconnecting)
{
    EXPECT_EQ(steer_method(eSupport::YES, false, false, false), eSteerMethod::NONE);
    EXPECT_EQ(steer_method(eSupport::YES, false, true, false), eSteerMethod::DISCONNECT);
}

// --- Whole decisions -------------------------------------------------------

TEST(agent_scenario, complete_easymesh_agent_uses_the_standard_way)
{
    // An agent that relays 11k and sends BTM: evaluated with 11k, moved
    // with BTM, never disconnected even with the option on.
    sAgentFeatures agent;
    agent.beacon_metrics.success(T0);
    agent.btm_steering.success(T0);
    auto s               = extender_client_11kv();
    s.allow_disconnect   = true;
    s.host_beacon_usable = agent.beacon_metrics.usable(T0);
    s.host_btm_usable    = agent.btm_steering.usable(T0);
    EXPECT_EQ(decide(s), eDecision::EVALUATE);
    EXPECT_EQ(choose_measurement(s.beacon_report, false, s.host_beacon_usable, true),
              eMeasurement::BEACON_REPORT);
    EXPECT_EQ(steer_method(s.btm, false, s.allow_disconnect, s.host_btm_usable),
              eSteerMethod::BTM);
}

TEST(agent_scenario, extender_that_acks_but_does_not_act)
{
    // RE500X v2: Beacon Metrics Queries and BTM are ACKed and dropped.
    sAgentFeatures agent;
    for (int i = 0; i < cLearnedFeature::FAILURES_TO_BROKEN; i++) {
        agent.beacon_metrics.failure(T0);
        agent.btm_steering.failure(T0);
    }
    auto now             = T0 + std::chrono::minutes(5);
    auto s               = extender_client_11kv();
    s.host_beacon_usable = agent.beacon_metrics.usable(now);
    s.host_btm_usable    = agent.btm_steering.usable(now);

    // Measured by the router (probe requests), not with 11k any more.
    EXPECT_EQ(choose_measurement(s.beacon_report, false, s.host_beacon_usable, true),
              eMeasurement::CANDIDATES);
    // No BTM through it: left alone by default...
    EXPECT_EQ(decide(s), eDecision::AGENT_CANNOT_STEER);
    // ...or disconnected when allowed.
    s.allow_disconnect = true;
    EXPECT_EQ(decide(s), eDecision::EVALUATE);
    EXPECT_EQ(steer_method(s.btm, false, true, s.host_btm_usable), eSteerMethod::DISCONNECT);
}

TEST(agent_scenario, extender_without_any_measurement)
{
    // No 11k relay and nobody can measure its client: nothing to compare,
    // the client is told about the other access points while the extender
    // sends BSS transition requests...
    auto s               = extender_client_11kv();
    s.host_beacon_usable = false;
    s.cross_measurement  = false;
    EXPECT_EQ(decide(s), eDecision::SUGGEST);
    // ...and left alone once it turns out it doesn't.
    s.host_btm_usable = false;
    EXPECT_EQ(decide(s), eDecision::AGENT_CANNOT_STEER);
}

TEST(agent_scenario, router_clients_are_unaffected)
{
    sAgentFeatures router;
    router.set_known_complete(T0);
    sStation s;
    s.rssi_dbm           = -65;
    s.threshold_dbm      = -47;
    s.btm                = eSupport::YES;
    s.beacon_report      = eSupport::YES;
    s.host_beacon_usable = router.beacon_metrics.usable(T0);
    s.host_btm_usable    = router.btm_steering.usable(T0);
    EXPECT_EQ(decide(s), eDecision::EVALUATE);
}
