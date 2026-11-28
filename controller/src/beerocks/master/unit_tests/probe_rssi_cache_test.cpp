/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

/*
 * Measuring a client of another access point from the probe requests the
 * router hears (hostapd ubus events), without a monitor interface.
 */

#include "probe_rssi_cache.h"

#include <gtest/gtest.h>

using namespace bwl::nl80211;
using clk = ProbeRssiCache::clock;

TEST(probe_event, hostapd_probe_event_is_parsed)
{
    std::string mac;
    int dbm = 0;
    EXPECT_TRUE(parse_probe_event(
        R"({ "probe": {"address":"42:13:85:40:B7:4F","ifname":"phy1-ap0","target":"ff:ff:ff:ff:ff:ff","signal":-65,"freq":5180} })",
        mac, dbm));
    EXPECT_EQ(mac, "42:13:85:40:b7:4f");
    EXPECT_EQ(dbm, -65);
}

TEST(probe_event, other_events_are_ignored)
{
    std::string mac;
    int dbm = 0;
    EXPECT_FALSE(parse_probe_event(
        R"({ "auth": {"address":"42:13:85:40:b7:4f","signal":-65} })", mac, dbm));
    EXPECT_FALSE(parse_probe_event(R"({ "probe": {"address":"42:13","signal":-65} })", mac, dbm));
    EXPECT_FALSE(parse_probe_event(R"({ "probe": {"address":"42:13:85:40:b7:4f"} })", mac, dbm));
}

TEST(probe_cache, recent_probes_measure_the_station)
{
    ProbeRssiCache c;
    auto t = clk::now();
    c.add("42:13:85:40:b7:4f", -64, t);
    c.add("42:13:85:40:b7:4f", -66, t + std::chrono::seconds(2));
    int dbm, samples;
    ASSERT_TRUE(c.get("42:13:85:40:b7:4f", t + std::chrono::seconds(3), dbm, samples));
    EXPECT_EQ(samples, 2);
    EXPECT_NEAR(dbm, -65, 1);
}

TEST(probe_cache, old_probes_are_not_a_measurement)
{
    // A phone with a good signal on the extender hardly scans: what the
    // router heard a minute ago says nothing about where it is now.
    ProbeRssiCache c;
    auto t = clk::now();
    c.add("42:13:85:40:b7:4f", -60, t);
    int dbm, samples;
    EXPECT_FALSE(c.get("42:13:85:40:b7:4f",
                       t + std::chrono::seconds(int(ProbeRssiCache::MAX_AGE_SEC) + 1), dbm, samples));
}

TEST(probe_cache, unknown_station_is_not_measured)
{
    ProbeRssiCache c;
    int dbm, samples;
    EXPECT_FALSE(c.get("42:13:85:40:b7:4f", clk::now(), dbm, samples));
}

TEST(probe_cache, invalid_signals_are_ignored)
{
    ProbeRssiCache c;
    auto t = clk::now();
    c.add("42:13:85:40:b7:4f", 0, t);
    c.add("42:13:85:40:b7:4f", -200, t);
    int dbm, samples;
    EXPECT_FALSE(c.get("42:13:85:40:b7:4f", t, dbm, samples));
}

TEST(probe_cache, random_addresses_do_not_grow_it_forever)
{
    ProbeRssiCache c;
    auto t = clk::now();
    for (size_t i = 0; i < size_t(ProbeRssiCache::MAX_STATIONS) + 100; i++) {
        char mac[18];
        snprintf(mac, sizeof(mac), "02:00:00:00:%02zx:%02zx", (i >> 8) & 0xff, i & 0xff);
        c.add(mac, -70, t);
    }
    EXPECT_LE(c.size(), size_t(ProbeRssiCache::MAX_STATIONS));
    // Once they are old, new stations replace them.
    c.add("42:13:85:40:b7:4f", -60, t + std::chrono::seconds(int(ProbeRssiCache::MAX_AGE_SEC) + 1));
    int dbm, samples;
    EXPECT_TRUE(c.get("42:13:85:40:b7:4f",
                      t + std::chrono::seconds(int(ProbeRssiCache::MAX_AGE_SEC) + 1), dbm, samples));
}
