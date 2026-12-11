/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _BWL_MONITOR_CAPTURE_H_
#define _BWL_MONITOR_CAPTURE_H_

#include <tlvf/tlvftypes.h>

#include <string>

namespace bwl {

/**
 * Measure how an AP radio hears a station that is connected elsewhere (it
 * sends no probe requests then), as drivers with an unassociated station
 * measurement do: listen to its frames on a monitor interface.
 *
 * The monitor interface is added on the radio of @a ap_iface for @a
 * duration_ms only and always removed. It never changes the channel (it
 * listens on the one the radio uses) nor touches the AP interfaces. Radios
 * whose driver can't add a monitor interface next to an AP give no
 * measurement.
 *
 * With @a station_ipv4, unicast ARP requests are sent to the station
 * through the bridge of @a ap_iface while listening, so that it answers
 * even when idle (it receives them through the AP it is connected to).
 *
 * @param[out] dbm average signal of the station's frames
 * @param[out] frames number of frames heard
 * @param[in] station_ipv4 IPv4 address of the station, empty or "0.0.0.0" if unknown
 * @return true if at least one frame from the station was heard
 */
bool monitor_capture_signal(const std::string &ap_iface, const sMacAddr &station, int duration_ms,
                            int &dbm, int &frames, const std::string &station_ipv4 = std::string());

} // namespace bwl

#endif // _BWL_MONITOR_CAPTURE_H_
