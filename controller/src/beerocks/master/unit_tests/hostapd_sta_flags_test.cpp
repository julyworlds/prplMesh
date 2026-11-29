/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#include "hostapd_sta_flags.h"

#include <gtest/gtest.h>

namespace {

TEST(hostapd_sta_flags, authorized_station_is_connected)
{
    EXPECT_TRUE(bwl::hostapd_sta_connected("[AUTH][ASSOC][AUTHORIZED][WMM][HT][VHT]"));
}

TEST(hostapd_sta_flags, station_in_its_handshake_is_not_connected)
{
    // Seen: a client with a wrong passphrase stays associated for 9 s, then
    // hostapd deauthenticates it; it was imported as connected meanwhile.
    EXPECT_FALSE(bwl::hostapd_sta_connected("[AUTH][ASSOC][WMM][HT]"));
}

TEST(hostapd_sta_flags, authenticated_only_is_not_connected)
{
    EXPECT_FALSE(bwl::hostapd_sta_connected("[AUTH]"));
    EXPECT_FALSE(bwl::hostapd_sta_connected(""));
}

} // namespace
