/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _BWL_HOSTAPD_STA_FLAGS_H_
#define _BWL_HOSTAPD_STA_FLAGS_H_

#include <string>

namespace bwl {

/**
 * Whether a station in a hostapd STA/STA-FIRST/STA-NEXT reply is connected:
 * its "flags" line has [AUTHORIZED]. An associated station without it is still
 * in its WPA handshake (or failing it: a wrong passphrase), and hostapd sends
 * AP-STA-CONNECTED only once it is authorized.
 */
inline bool hostapd_sta_connected(const std::string &flags)
{
    return flags.find("[ASSOC]") != std::string::npos &&
           flags.find("[AUTHORIZED]") != std::string::npos;
}

} // namespace bwl

#endif // _BWL_HOSTAPD_STA_FLAGS_H_
