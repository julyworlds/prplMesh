/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _ROAMING_POLICY_H_
#define _ROAMING_POLICY_H_

#include "agent_capabilities.h"

#include <chrono>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

/**
 * Client roaming decisions, kept free of the controller database so they can
 * be unit tested: the controller gathers the facts and these functions say
 * what to do with each kind of device (client of a prplMesh agent, client of
 * another EasyMesh agent, backhaul station of an extender).
 */
namespace son {
namespace roaming {

/** Whether a station supports a feature: known from its capabilities or not. */
enum class eSupport : uint8_t { UNKNOWN, YES, NO };

/**
 * 802.11k beacon report support from the RM Enabled Capabilities of the
 * association frame. A station may have the element (neighbor reports, link
 * measurements...) without beacon reports: only the beacon report bits
 * count, any of active, passive or table (answered from its last scan).
 * rrm_unknown when the capabilities didn't come from the frame.
 */
eSupport beacon_report_support(bool rrm_unknown, bool rrm, bool beacon_active,
                               bool beacon_passive, bool beacon_table);

/** Beacon report measurement modes (as beerocks::eMeasurementMode11K). */
constexpr uint8_t BEACON_MODE_PASSIVE = 0;
constexpr uint8_t BEACON_MODE_ACTIVE  = 1;
constexpr uint8_t BEACON_MODE_TABLE   = 2;

/**
 * Mode to ask a station for beacon reports in: active when it supports it
 * (it probes and listens right away), else passive, else table (it answers
 * from its last scan: macOS only offers this one).
 */
uint8_t beacon_measurement_mode(bool beacon_active, bool beacon_passive, bool beacon_table);

/** What the controller knows of a station reported in Associated STA Link Metrics. */
struct sReportedStation {
    /** The controller knows the station. */
    bool known = false;
    /** It is known on the reported BSS. */
    bool on_reported_bss = false;
    /** It is connected where the controller has it. */
    bool connected = false;
    /** The agent the controller has it on is prplMesh. */
    bool parent_is_prplmesh = true;
    /** The reported BSS belongs to the agent that sent the report. */
    bool reported_by_owner = true;
    /** That agent is prplMesh. */
    bool reporter_is_prplmesh = true;
};

/**
 * Whether to put a station reported by an agent on the reported BSS.
 *
 * Unknown stations reported by agents that aren't prplMesh are added (prplMesh
 * agents send association events, and list in their metrics clients still in
 * their WPA handshake). Agents that aren't prplMesh (TP-Link) send no
 * association events, so their report is how the controller learns a client
 * moved to them: a station still on another BSS where it isn't connected, or
 * on another such agent, is moved. A prplMesh agent that still has it
 * connected wins (it reports the departure), so a stale report right after a
 * move doesn't pull the station back.
 */
bool place_reported_station(const sReportedStation &station);

/** Agent-initiated steering policies (Steering Policy TLV). */
constexpr uint8_t AGENT_STEERING_DISALLOWED = 0;
constexpr uint8_t AGENT_STEERING_MANDATED   = 1;
constexpr uint8_t AGENT_STEERING_ALLOWED    = 2;

/**
 * Reports in a row below the threshold before a client is evaluated: one
 * bad sample (a phone turned in the hand) doesn't make it a candidate.
 */
constexpr int MIN_SAMPLES_BELOW = 2;

/**
 * Reports on its current BSS before a client is evaluated (about a minute
 * with 15 s reports): a client that just picked an access point decided
 * with its own scan, and the first reports still carry the signal from
 * the way there.
 */
constexpr int MIN_REPORTS_ON_BSS = 4;

/** Facts about a station whose uplink signal was reported. */
struct sStation {
    /** Backhaul station of an extender (its link to the mesh), not a client. */
    bool backhaul_sta = false;
    /** The agent the station is associated to is prplMesh. */
    bool host_is_prplmesh = true;
    /** Agent-initiated steering policy given to that agent. */
    uint8_t host_agent_steering = AGENT_STEERING_DISALLOWED;
    /** Uplink RSSI measured by its access point (dBm). */
    int rssi_dbm = 0;
    /** Roaming threshold of its radio (dBm), 0 if none. */
    int threshold_dbm = 0;
    /** 802.11v BSS transition management. */
    eSupport btm = eSupport::UNKNOWN;
    /** 802.11k beacon reports. */
    eSupport beacon_report = eSupport::UNKNOWN;
    /** It was asked for a beacon report and never answered. */
    bool beacon_report_unresponsive = false;
    /**
     * Some prplMesh agent can measure it while it is associated elsewhere
     * (unassociated STA measurement on its channel).
     */
    bool cross_measurement = false;
    /** Evaluated recently, or an evaluation is still running. */
    bool cooldown = false;
    /** Reports in a row below the threshold, this one included. */
    int samples_below = MIN_SAMPLES_BELOW;
    /** Reports since it arrived at its current BSS, this one included. */
    int reports_on_bss = MIN_REPORTS_ON_BSS;
    /**
     * Clients without 802.11v may be moved by disconnecting them
     * (legacy_client_steering, off by default).
     */
    bool allow_disconnect = false;
    /** Its agent relays beacon reports (learned, see agent_capabilities.h). */
    bool host_beacon_usable = true;
    /** Its agent sends the BSS transition requests it is asked to (learned). */
    bool host_btm_usable = true;
    /**
     * A suggestion may be sent now (see suggestion_allowed): it wasn't
     * declined recently, or its signal dropped further since.
     */
    bool suggestion_allowed = true;
};

/** What to do when a station's uplink signal is reported. */
enum class eDecision : uint8_t {
    /** Backhaul link of an extender: never steered as a client. */
    IGNORE_BACKHAUL,
    /** Signal at or above the roaming threshold (or no threshold). */
    ABOVE_THRESHOLD,
    /** Its agent steers its clients itself (agent-initiated steering). */
    AGENT_STEERS,
    /** Can't be moved without disconnecting it (no 802.11v). */
    NO_11V,
    /**
     * On an agent that isn't prplMesh and not known to support 802.11v:
     * a steering request makes that agent disconnect a client without it
     * (EasyMesh 11.5), so it isn't sent.
     */
    UNKNOWN_11V,
    /** Below the threshold, waiting for another report to confirm it. */
    CONFIRMING,
    /** Just arrived at its access point (it chose it): not evaluated yet. */
    SETTLING,
    /**
     * Supports 802.11v but its agent doesn't send BSS transition requests,
     * and disconnecting it isn't allowed.
     */
    AGENT_CANNOT_STEER,
    /** Nothing to compare the access points with. */
    NO_MEASUREMENT,
    /** Evaluated a moment ago. */
    COOLDOWN,
    /** Compare the access points (11k or cross measurements). */
    EVALUATE,
    /**
     * Nothing can measure it, but it supports 802.11v: send it a BSS
     * transition request without disassociation imminent and let it decide
     * (it scans and moves only if the other access point is better).
     */
    SUGGEST,
    /** It declined a suggestion recently and its signal didn't drop further. */
    SUGGESTION_DECLINED,
};

const char *to_string(eDecision decision);

/** Decide what to do with a station whose uplink signal was reported. */
eDecision decide(const sStation &station);

/** How a client is moved once the evaluation picked another access point. */
enum class eSteerMethod : uint8_t {
    /** 802.11v BSS transition request: the client moves without disconnecting. */
    BTM,
    /** Blocked on its access point and disconnected, it reconnects elsewhere. */
    DISCONNECT,
    /** Not moved. */
    NONE,
};

/**
 * Steering method for a client: BTM unless it is known (or, on an agent that
 * isn't prplMesh, not known) to support it; then disconnecting it only when
 * allowed.
 */
eSteerMethod steer_method(eSupport btm, bool host_is_prplmesh, bool allow_disconnect,
                          bool host_btm_usable = true);

/** How the access points are compared for a client, best first. */
enum class eMeasurement : uint8_t {
    /** 802.11k beacon report from the client, relayed by its agent. */
    BEACON_REPORT,
    /** The candidate agents measure the client (unassociated STA metrics). */
    CANDIDATES,
    /** Nothing to compare with. */
    NONE,
};

/**
 * Pick the measurement: the client's beacon report while it can give one and
 * its agent relays it, else the candidates' measurement, else none.
 */
eMeasurement choose_measurement(eSupport client_beacon, bool client_unresponsive,
                                bool host_beacon_usable, bool candidates_can_measure);

/**
 * Whether a client gives beacon reports, from the probe made when it connects
 * to a prplMesh agent and from the capabilities in its association request.
 * The capabilities win when they say yes: the probe is a single request in
 * one mode and a client may answer only another one (macOS answers table
 * mode only). A failed probe counts as no when the capabilities are unknown.
 */
eSupport client_beacon_support(bool probe_answered, bool probed, eSupport capabilities);

/**
 * Seconds before a client is evaluated again, after evaluations that didn't
 * move it (it stayed, refused, or nothing better was found): 60 s, 180 s,
 * 600 s, and 1800 s after STEER_MAX_ATTEMPTS.
 */
int steer_backoff_seconds(int failed_evaluations);

/**
 * Suggestions (eDecision::SUGGEST) to a client on one BSS. A client still
 * there after a suggestion declined it (or ignored it): the next one waits
 * suggestion_wait_minutes, unless its signal dropped SUGGEST_RSSI_DROP_DB
 * since the last one. Each suggestion proposes the next candidate.
 */
struct sSuggestions {
    int declined   = 0;
    int rssi_dbm   = 0;
    int next_target = 0;
    std::chrono::steady_clock::time_point last{};
};

constexpr int SUGGEST_RSSI_DROP_DB = 6;

/** Minutes after `declined` suggestions: 0, 30, 60, 120, then 240. */
int suggestion_wait_minutes(int declined);

bool suggestion_allowed(const sSuggestions &history, int rssi_dbm,
                        std::chrono::steady_clock::time_point now);

/** Record a suggestion sent (counted as declined until the client moves). */
void suggestion_sent(sSuggestions &history, int rssi_dbm, std::chrono::steady_clock::time_point now);

/**
 * Candidate to suggest: those on the client's band first, rotating with
 * next_target.
 *
 * @param same_band For each candidate, whether it is on the client's band.
 * @return Index into same_band, -1 if there is none.
 */
int suggestion_target(const std::vector<bool> &same_band, int next_target);

/**
 * Whether a radio of another agent can measure a client with the standard
 * Unassociated STA Link Metrics Query (agents that aren't prplMesh; the
 * prplMesh ones use their own measurement): it advertises it on its
 * operating channel, it is on the client's channel, and it hasn't been
 * learned to answer empty (see db::radio_unassoc_metrics).
 */
bool standard_unassoc_candidate(bool agent_is_prplmesh, bool advertises_on_channel,
                                int radio_channel, int client_channel, bool learned_usable);

/**
 * Packet count given to a measurement from an Unassociated STA Link Metrics
 * Response (it has none): enough for the cross measurement to count it.
 */
constexpr int8_t STANDARD_UNASSOC_PACKETS = 5;

/**
 * Wait for an Unassociated STA Link Metrics Response: an RE500X listens 7 s
 * on its channel and answers after 7-9 s.
 */
constexpr int STANDARD_UNASSOC_TIMEOUT_MS = 15000;

/**
 * Whether a client supports a band: advertised in its capabilities, or
 * connected on it (a client whose capabilities were never filled in, a Mac
 * on 5 GHz, must not lose every 5 GHz candidate).
 */
bool supports_band(bool advertised, bool connected_on_band);

/**
 * Whether a radio of another agent is measured for a client through its
 * siblings instead of being a candidate itself: a gateway's backhaul radio
 * that serves no BSS with the client's SSID (a dedicated backhaul radio of a
 * tri-band gateway). A radio serving clients too (a dual band gateway's
 * 5 GHz radio, also carrying the backhaul BSS) is a candidate: otherwise no
 * client of an extender could be steered back to the gateway.
 */
bool candidate_through_siblings(bool backhaul_radio, bool gateway, bool serves_client_ssid);

/**
 * RSSI (dBm) of a 1905 Receiver Link Metric: prplMesh agents report the
 * signal in dBm (as int8), other agents (a TP-Link RE500X) the RCPI of
 * EasyMesh. False if it carries none.
 */
bool link_metric_rssi_dbm(uint8_t raw, bool reporter_is_prplmesh, int &dbm);

/** Largest difference of transmit power (antennas included) taken as real. */
constexpr int MAX_LINK_ASYMMETRY_DB = 20;

/**
 * Correction to compare a candidate access point with the current one by the
 * signal the client would receive, from their uplink measurements.
 *
 * Both measure how they hear the client; the client hears each one by its
 * transmit power instead, and access points differ (a TP-Link at 12 dBm, a
 * router at 20 dBm with more antennas). How the two hear each other gives
 * that difference: the current one hears the candidate louder than the other
 * way round by as much as the candidate transmits louder. Added to the
 * candidate's uplink signal. False (no correction) if implausible.
 *
 * @param current_hears_candidate dBm at which the current AP hears the candidate
 * @param candidate_hears_current dBm at which the candidate hears the current AP
 */
bool downlink_correction_db(int current_hears_candidate, int candidate_hears_current,
                            int &correction);

/**
 * Signal between the agents of a mesh, as each measured it: key (listener,
 * talker), value the dBm at which the listener hears the talker (from the
 * signal of a backhaul station, or 1905 Receiver Link Metrics).
 */
using MeshHearing = std::map<std::pair<std::string, std::string>, int>;

/**
 * Signal of the link between two agents for roaming thresholds: the weaker
 * direction when both were measured (a client is not evaluated too early
 * because one of them transmits louder), else the one measured.
 */
bool mesh_pair_link_dbm(const MeshHearing &hearing, const std::string &a, const std::string &b,
                        int &dbm);

/**
 * Strongest link of an agent with any other agent (its nearest neighbour).
 * False if none of its links was measured.
 */
bool mesh_strongest_link_dbm(const MeshHearing &hearing, const std::string &agent, int &dbm);

/**
 * Clients of agents that don't report departures (no Client Association
 * Event, e.g. a TP-Link extender) stay "connected" after leaving. One the
 * agent stops listing in its link metrics for this long is checked by asking
 * the agent for its topology (its client list); at most one query per agent
 * this often.
 */
constexpr int SILENT_STATION_SEC        = 180;
constexpr int SILENT_STATION_QUERY_SEC  = 120;

/** Whether a client may have left without its agent saying so. */
bool station_may_have_left(bool agent_reports_departures, bool agent_reports_link_metrics,
                           int silent_sec);

/**
 * A client that rejects a BSS transition because the target isn't among the
 * BSSs it knows (BTM status 6, "candidate list provided", or 7, "no suitable
 * candidates") usually scans the candidates' channels right then: one
 * evaluation this soon after finds it knowing the target (a Pixel rejected
 * twice, 3 minutes apart, and accepted the third time). Once per client and
 * BSS; later rejections keep the usual backoff.
 */
constexpr int BTM_QUICK_RETRY_SEC = 20;

bool btm_quick_retry(int btm_status_code, bool already_retried);

/** A BSS a radio heard in a channel scan and its signal (dBm). */
struct ScanNeighbor {
    std::string bssid;
    int dbm;
};

/**
 * How a radio hears an agent from its channel scan: the strongest of the
 * heard BSSs that belong to the agent (@a bssids). Signals outside -100..-1
 * dBm are not measurements.
 */
bool strongest_scan_signal(const std::vector<ScanNeighbor> &heard,
                           const std::set<std::string> &bssids, int &dbm);

/** roaming_scan_links: when stored channel scan results are asked for. */
enum eScanLinks : int {
    /** Never. */
    SCAN_LINKS_OFF = 0,
    /** When an agent has no link measured otherwise (a wired extender). */
    SCAN_LINKS_AUTO = 1,
    /** Always (to look at what the agents report). */
    SCAN_LINKS_ALWAYS = 2,
};

/** Each radio is asked for its stored channel scan results at most this often. */
constexpr int SCAN_LINKS_REQUEST_INTERVAL_SEC = 600;

/**
 * Whether to ask the agents for their stored channel scan results (never a
 * fresh scan, which takes the radio off its channel): according to @a mode,
 * and in auto mode when one of the @a agents has no link in @a measured (the
 * links from the other sources).
 */
bool want_scan_links(int mode, const std::set<std::string> &agents, const MeshHearing &measured);

/**
 * Downlink correction between two agents that may not be linked directly
 * (extenders in series): the transmit power differences add up along the
 * shortest path of links measured both ways. False without such a path or
 * beyond MAX_LINK_ASYMMETRY_DB.
 *
 * @param correction how much louder the candidate transmits than the current
 *        agent (dB), added to the candidate's uplink signal
 */
bool mesh_downlink_correction_db(const MeshHearing &hearing, const std::string &current,
                                 const std::string &candidate, int &correction);

/**
 * Whether candidates are compared by signal rather than estimated PHY rate:
 * when preferred; when the RSSI at the current access point came from the
 * link metrics, which give no PHY rate of the client to base an estimate on
 * (a Mac at -68 dBm on the router was kept there against -39 dBm at the
 * extender); or when the evaluation started because the client fell below
 * the mesh threshold, a signal decision (estimated rates saturate: a phone
 * at -52 dBm on the extender stayed there against -42 dBm at the router).
 */
bool compare_candidates_by_signal(bool prefer_signal_strength, bool rssi_from_link_metrics,
                                  bool below_mesh_threshold = false);

/** How a roaming candidate measured from the access point side is compared. */
enum class eCandidateEstimate {
    /** By the estimated PHY rate. */
    PHY_RATE,
    /** By the signal (uplink RSSI). */
    SIGNAL,
    /** Not at all: no usable estimate. */
    SKIP,
};

/**
 * The PHY rate comparison needs a successful estimate and isn't preferred;
 * the signal comparison is used when preferred (optimal_path_prefer_signal_
 * strength) or when the signal is below the PHY rate table. A preferred
 * signal comparison must not depend on the PHY rate estimate failing.
 */
eCandidateEstimate candidate_estimate(bool prefer_signal_strength, bool phy_rate_estimated,
                                      bool below_phy_rate_range);

/**
 * Whether the RSSI of a client at its current AP is taken from the Associated
 * STA Link Metrics, measuring it from the candidates directly, instead of a
 * synchronised prplMesh measurement. That measurement needs a prplMesh host
 * and the client's IP address: without the IP, the host agent takes it for a
 * client of another AP and answers with no signal.
 */
bool rssi_from_link_metrics(bool host_is_prplmesh, bool client_ip_known);

/** Steering type of a client steered by disconnecting it (eSteerMethod::DISCONNECT). */
constexpr const char *STEERING_TYPE_DISCONNECT = " disconnect (no 11v) ";
constexpr int STEER_MAX_ATTEMPTS = 5;

/** Agent-initiated steering policy and RCPI threshold for an agent's radio. */
struct sAgentSteering {
    uint8_t policy;
    uint8_t rcpi_threshold;
};

/**
 * Steering Policy for a radio.
 *
 * prplMesh agents get the controller's configured policy (the controller
 * steers their clients). Other agents get the configured agent_steering mode
 * and threshold: 0 by default, the controller decides for their clients.
 *
 * @param is_prplmesh The agent is prplMesh.
 * @param controller_policy, controller_rcpi Configured steering_policy and
 *        rcpi_steering_threshold.
 * @param agent_mode agent_steering (0, 1 or 2).
 * @param agent_threshold_dbm agent_steering_threshold_dbm, 0 for the mesh
 *        roaming threshold.
 * @param mesh_rcpi Roaming threshold of the radio (RCPI), 0 if unknown.
 */
sAgentSteering agent_steering(bool is_prplmesh, uint8_t controller_policy, uint8_t controller_rcpi,
                              int agent_mode, int agent_threshold_dbm, uint8_t mesh_rcpi);

/**
 * BTM disassociation timer to put in a Client Steering Request.
 *
 * Other agents honour it and disconnect the client when it expires: they
 * get 0 (urge it to move, never disconnect it).
 */
uint32_t steering_disassoc_timer_ms(bool source_is_prplmesh, uint32_t configured_ms);

/** Inputs of the roaming threshold of a radio. */
struct sMeshLink {
    /** RSSI of the strongest wireless mesh link of the agent is known. */
    bool have_link = false;
    int link_rssi_dbm = 0;
    bool link_is_24g  = false;
    bool radio_is_24g = false;
    /** Agents in the mesh. */
    int connected_agents = 0;
    /** sta_reporting_rcpi_threshold (RCPI), 0 if not configured. */
    uint8_t configured_rcpi = 0;
    /** roaming_band_pathloss_delta_db. */
    int band_delta_db = 8;
    /**
     * Threshold set by hand for the agent (dBm, 0 for automatic): for its
     * 5/6 GHz radios, and for its 2.4 GHz radios (derived from the 5 GHz one
     * with the band delta when only that one is set).
     */
    int manual_dbm     = 0;
    int manual_24g_dbm = 0;
    /**
     * roaming_threshold_above_link_percent: the threshold is the link signal
     * plus this percentage of it (negative: below the link).
     */
    int above_link_percent = 3;
    /**
     * roaming_24g_margin_db: 2.4 GHz clients are evaluated this much later
     * than 5 GHz ones at the same place (less noise on a narrower channel).
     */
    int margin_24g_db = 0;
};

constexpr int MESH_ROAMING_THRESHOLD_MIN_DBM      = -80;
constexpr int MESH_ROAMING_FALLBACK_THRESHOLD_DBM = -65;

/**
 * Roaming threshold of a radio (RCPI), 0 if none.
 *
 * A client the agent hears as weakly as its nearest mesh agent is about as
 * far away as that agent: next to it, a client is about as close to the
 * other agent too. It is evaluated a little before that point, so that one
 * standing by the other agent is: the RSSI of the mesh link plus
 * above_link_percent of it, -48 dBm for a link at -50 dBm with 3 %. The
 * evaluation then compares what the client hears, and the hysteresis of the
 * decision keeps it where it is unless the other access point is clearly
 * better. 2.4 GHz is band adjusted,
 * floored, and without a wireless link (wired backhaul) the configured value
 * or a fallback is used. A threshold set by hand for the agent replaces all
 * of that.
 */
uint8_t mesh_threshold_rcpi(const sMeshLink &link);

/**
 * Whether a station tells the RSSI of a mesh link: only backhaul stations of
 * extenders count. A backhaul BSS may also be a fronthaul one (combined), and
 * a phone next to the access point must not raise the roaming threshold.
 */
bool is_mesh_link(bool bss_backhaul, bool station_is_bsta);

/**
 * Mesh link RSSI averaged over the samples taken every few seconds: the RSSI
 * reported for a backhaul station jumps several dB between samples (-51 /
 * -45 dBm on a steady link), and the threshold must not follow it.
 */
class cSmoothedRssi {
public:
    /** Weight of a new sample (mesh links). */
    static constexpr double WEIGHT = 0.25;

    /** Samples in a row without the link before it is forgotten. */
    static constexpr int MAX_MISSES = 8;

    explicit cSmoothedRssi(double weight = WEIGHT) : m_weight(weight) {}

    void add(int dbm)
    {
        m_value  = m_valid ? m_value + m_weight * (dbm - m_value) : dbm;
        m_valid  = true;
        m_misses = 0;
    }
    /**
     * No sample this time (the link wasn't found in the database). A miss
     * now and then keeps the average; a link gone for good is forgotten.
     */
    void miss()
    {
        if (m_valid && ++m_misses >= MAX_MISSES) {
            m_valid = false;
        }
    }
    bool valid() const { return m_valid; }
    int dbm() const { return static_cast<int>(m_value < 0 ? m_value - 0.5 : m_value + 0.5); }

private:
    double m_weight;
    double m_value = 0;
    bool m_valid   = false;
    int m_misses   = 0;
};

/**
 * Uplink signal of a client against its roaming threshold, from its reports.
 *
 * The reports of a client near the threshold jump a few dB around it (seen:
 * -39/-45 dBm against -41), so neither one sample nor two in a row below it
 * is a good trigger. The signal is averaged, and the client is a candidate
 * once the average has been below the threshold in consecutive reports: a
 * single bad sample of a client well above it doesn't count either.
 */
class cClientSignal {
public:
    /** Weight of a new report. */
    static constexpr double WEIGHT = 0.5;

    /** Add a report; threshold 0 if none. Starts afresh on another BSS. */
    void add(int dbm, int threshold_dbm, const std::string &bss = std::string())
    {
        if (bss != m_bss) {
            *this = cClientSignal();
            m_bss = bss;
        }
        m_avg.add(dbm);
        m_reports++;
        if (threshold_dbm && m_avg.dbm() < threshold_dbm) {
            m_below++;
        } else {
            m_below = 0;
        }
    }
    /** Average signal (dBm). */
    int dbm() const { return m_avg.dbm(); }
    /** Consecutive reports with the average below the threshold. */
    int reports_below() const { return m_below; }
    /** Reports since it arrived at this BSS. */
    int reports_on_bss() const { return m_reports; }

private:
    cSmoothedRssi m_avg{WEIGHT};
    int m_below   = 0;
    int m_reports = 0;
    std::string m_bss;
};

/** Policy resend hysteresis (RCPI units, 0.5 dB each). */
constexpr int MESH_ROAMING_THRESHOLD_HYST_RCPI = 8;

/**
 * Whether the roaming threshold given to an agent should be updated: only
 * when it moved at least the hysteresis, so link RSSI jitter doesn't make
 * the controller send policy after policy.
 *
 * @param current_rcpi Threshold the agent has (0 if none sent yet).
 * @param wanted_rcpi Threshold computed now (0 if unknown).
 */
bool mesh_threshold_update_needed(uint8_t current_rcpi, uint8_t wanted_rcpi);

/**
 * Global operating class of a 20 MHz channel (2.4 and 5 GHz), 0 if unknown.
 *
 * 802.11 measurement and BSS transition requests name a channel by its
 * operating class and number: for the 80 MHz classes (128) the number is the
 * center channel, so "class 128, channel 36" is invalid and stations ignore
 * the request. The 20 MHz class of the primary channel is always valid.
 */
uint8_t op_class_20mhz(int channel);

/**
 * Largest difference (dB) between the signals a client reports hearing the
 * current access point and a candidate at (beacon reports) that is a tie.
 */
constexpr int DOWNLINK_TIE_DB = 1;

/**
 * How much better (dB) a candidate must hear a client than its current access
 * point to win a downlink tie.
 */
constexpr int UPLINK_TIEBREAK_MARGIN_DB = 6;

/**
 * Candidates whose downlink ties the current access point's (beacon reports,
 * dBm): the client hears them about as well, so which one hears the client
 * better (uplink) decides. A Pixel heard the router and the extender at -79
 * dBm both, while the router heard it at -85 dBm and the extender at -76.
 *
 * @param current_dl The current access point's downlink.
 * @param candidates_dl The other candidates' downlinks.
 */
std::set<std::string> downlink_ties(int current_dl,
                                    const std::map<std::string, int> &candidates_dl);

/**
 * Of candidates tied on the downlink, the one hearing the client best (uplink
 * RSSI, dBm) if at least UPLINK_TIEBREAK_MARGIN_DB better than the current
 * access point, else none (empty). Invalid measurements (RSSI_INVALID or
 * below -100 dBm) are ignored.
 */
std::string uplink_tiebreak(int current_ul, const std::map<std::string, int> &candidates_ul);

inline int rcpi_to_dbm(uint8_t rcpi) { return rcpi / 2 - 110; }
inline uint8_t dbm_to_rcpi(int dbm) { return static_cast<uint8_t>((dbm + 110) * 2); }

} // namespace roaming
} // namespace son

#endif // _ROAMING_POLICY_H_
