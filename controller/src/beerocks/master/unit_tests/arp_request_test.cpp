/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

/*
 * The ARP request a candidate access point sends to an idle station so that
 * it transmits while the access point listens to it.
 */

#include "arp_request.h"

#include <gtest/gtest.h>

#include <vector>

TEST(arp_request, unicast_request_for_the_station)
{
    const uint8_t ap_mac[6]  = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    const uint8_t ap_ip[4]   = {192, 0, 2, 1};
    const uint8_t sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const uint8_t sta_ip[4]  = {192, 0, 2, 35};
    auto f = bwl::arp_request_frame(ap_mac, ap_ip, sta_mac, sta_ip);
    std::vector<uint8_t> frame(f.begin(), f.end());

    std::vector<uint8_t> want = {
        // Ethernet: to the station only, from the access point, ARP
        0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06,
        // Ethernet/IPv4, 6/4, request
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
        // sender: the access point
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 192, 0, 2, 1,
        // target: unknown hardware address, the station's IP
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 192, 0, 2, 35};
    EXPECT_EQ(frame, want);
}
