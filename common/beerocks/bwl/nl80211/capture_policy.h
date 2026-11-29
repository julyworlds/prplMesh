/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _BWL_CAPTURE_POLICY_H_
#define _BWL_CAPTURE_POLICY_H_

#include <chrono>

namespace bwl {

/**
 * Monitor interface captures are rare and spaced: a dual band chip (MT7915)
 * hung, both radios with it, after captures on the two bands. One capture at
 * a time on the whole device (a lock shared by the radios' processes) and at
 * most one per radio every MIN_INTERVAL.
 */
struct CapturePolicy {
    using clock = std::chrono::steady_clock;
    static constexpr int MIN_INTERVAL_SEC = 60;

    /** Whether a capture may start now; if so it counts as started. */
    bool start(clock::time_point now)
    {
        if (m_started && now - m_last < std::chrono::seconds(int(MIN_INTERVAL_SEC))) {
            return false;
        }
        m_started = true;
        m_last    = now;
        return true;
    }

private:
    bool m_started = false;
    clock::time_point m_last{};
};

/** Lock file shared by the processes of all the radios. */
constexpr const char *MONITOR_CAPTURE_LOCK = "/var/run/prplmesh_monitor_capture.lock";

} // namespace bwl

#endif // _BWL_CAPTURE_POLICY_H_
