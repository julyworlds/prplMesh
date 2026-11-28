/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _AGENT_CAPABILITIES_H_
#define _AGENT_CAPABILITIES_H_

#include <chrono>
#include <cstdint>

/**
 * What each agent actually does, learned from what happens rather than taken
 * from what it advertises: an EasyMesh agent may ACK a Beacon Metrics Query
 * or a Client Steering Request and never act on it (a TP-Link RE500X v2 has
 * empty beacon request and BTM functions in its firmware). The roaming
 * decisions use the standard mechanisms while they work, and fall back only
 * on agents where they don't.
 */
namespace son {
namespace roaming {

enum class eFeatureState : uint8_t {
    /** Not tried yet. */
    UNKNOWN,
    /** Seen working. */
    WORKS,
    /** Tried and never seen working. */
    BROKEN,
};

const char *to_string(eFeatureState state);

/**
 * A feature of an agent learned from its outcomes.
 *
 * An untried feature becomes BROKEN after FAILURES_TO_BROKEN failures in a
 * row (a client can fail on its own, so one isn't enough); a working one
 * needs more (it has worked before). Any success makes it WORKS. A BROKEN
 * feature is tried again after RETRY_AFTER (firmware upgrades happen).
 */
class cLearnedFeature {
public:
    using clock = std::chrono::steady_clock;

    static constexpr int FAILURES_TO_BROKEN          = 2;
    static constexpr int FAILURES_TO_BROKEN_IF_WORKED = 4;
    static constexpr int RETRY_AFTER_HOURS           = 6;

    void success(clock::time_point now)
    {
        m_state    = eFeatureState::WORKS;
        m_failures = 0;
        m_since    = now;
    }

    void failure(clock::time_point now)
    {
        m_failures++;
        int limit = m_state == eFeatureState::WORKS ? FAILURES_TO_BROKEN_IF_WORKED
                                                    : FAILURES_TO_BROKEN;
        if (m_state == eFeatureState::BROKEN || m_failures >= limit) {
            m_state = eFeatureState::BROKEN;
            m_since = now; // a failed retry waits again
        }
    }

    /** Whether to use the feature now (BROKEN ones are retried after a while). */
    bool usable(clock::time_point now) const
    {
        return m_state != eFeatureState::BROKEN ||
               now - m_since >= std::chrono::hours(int(RETRY_AFTER_HOURS));
    }

    eFeatureState state() const { return m_state; }
    int failures() const { return m_failures; }

private:
    eFeatureState m_state = eFeatureState::UNKNOWN;
    int m_failures        = 0;
    clock::time_point m_since{};
};

/** What the controller learned about an agent. */
struct sAgentFeatures {
    /** It relays Beacon Metrics Queries to its clients and returns the reports. */
    cLearnedFeature beacon_metrics;
    /** It sends the BSS transition request of a Client Steering Request. */
    cLearnedFeature btm_steering;
    /** It sent a Topology Notification with a Client Association Event TLV. */
    bool association_events = false;
    /** Clients were found on it without such an event (topology or metrics). */
    bool clients_without_events = false;

    /** prplMesh agents are known to do all of it. */
    void set_known_complete(cLearnedFeature::clock::time_point now)
    {
        beacon_metrics.success(now);
        btm_steering.success(now);
        association_events = true;
    }
};

} // namespace roaming
} // namespace son

#endif // _AGENT_CAPABILITIES_H_
