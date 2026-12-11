/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

/*
 * The DHCP leases of stock OpenWrt, read from the lease file of dnsmasq.
 */

#include "dnsmasq_leases.h"

#include <gtest/gtest.h>

#include <sstream>

using namespace beerocks::bpl;

TEST(dnsmasq_leases, ipv4_leases_are_read)
{
    std::istringstream file("1767225600 02:11:22:33:44:55 192.0.2.35 laptop 01:02:11:22:33:44:55\n"
                            "1767220000 02:66:77:88:99:aa 192.0.2.59 * *\n");
    auto leases = parse_dnsmasq_leases(file);
    ASSERT_EQ(leases.size(), 2u);
    EXPECT_EQ(leases[0].mac, "02:11:22:33:44:55");
    EXPECT_EQ(leases[0].ip, "192.0.2.35");
    EXPECT_EQ(leases[0].host_name, "laptop");
    EXPECT_EQ(leases[0].expiry, 1767225600);
    // A client that sent no host name.
    EXPECT_EQ(leases[1].host_name, "");
}

TEST(dnsmasq_leases, infinite_lease)
{
    std::istringstream file("0 02:aa:bb:cc:dd:ee 192.0.2.11 server *\n");
    auto leases = parse_dnsmasq_leases(file);
    ASSERT_EQ(leases.size(), 1u);
    EXPECT_EQ(leases[0].expiry, 0);
}

TEST(dnsmasq_leases, duid_ipv6_and_malformed_lines_are_skipped)
{
    std::istringstream file("duid 00:01:00:01:2c:aa:bb:cc:dd:ee:ff:00:11:22\n"
                            "1767225600 1234567 2001:db8::10 phone 00:01:02\n"
                            "garbage\n"
                            "\n"
                            "notanumber 02:11:22:33:44:55 192.0.2.35 laptop *\n"
                            "1767225600 02:11:22:33:44 192.0.2.35 laptop *\n"
                            "1767225600 02:11:22:33:44:55 192.0.2.35 laptop *\n");
    auto leases = parse_dnsmasq_leases(file);
    ASSERT_EQ(leases.size(), 1u);
    EXPECT_EQ(leases[0].ip, "192.0.2.35");
}
