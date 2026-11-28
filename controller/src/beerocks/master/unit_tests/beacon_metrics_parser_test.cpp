/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#include "beacon_metrics_parser.h"

#include <gtest/gtest.h>

using namespace son::roaming;

namespace {

const std::vector<uint8_t> STA = {0x42, 0x13, 0x85, 0x40, 0xb7, 0x4f};

std::vector<uint8_t> header(uint8_t count)
{
    auto v = STA;
    v.push_back(0); // reserved
    v.push_back(count);
    return v;
}

/** A beacon report element for bssid ending in `last`, with rcpi. */
std::vector<uint8_t> report(uint8_t last, uint8_t rcpi, std::vector<uint8_t> subelements = {})
{
    std::vector<uint8_t> e = {39, 0, 0x01, 0x00, 5, 115, 36};
    for (int i = 0; i < 8; i++) {
        e.push_back(0); // start time
    }
    e.push_back(0x32); // duration 50
    e.push_back(0x00);
    e.push_back(0x09); // frame info: phy type 9
    e.push_back(rcpi);
    e.push_back(0x20); // rsni
    for (uint8_t b : {0xc0, 0x3a, 0x55, 0x7c, 0x2e}) {
        e.push_back(b);
    }
    e.push_back(last);
    e.push_back(0); // antenna
    for (int i = 0; i < 4; i++) {
        e.push_back(0x11); // parent tsf
    }
    e.insert(e.end(), subelements.begin(), subelements.end());
    e[1] = uint8_t(e.size() - 2);
    return e;
}

/** A refused request: token, mode "refused", type beacon. */
std::vector<uint8_t> refused() { return {39, 3, 0x02, 0x04, 5}; }

void append(std::vector<uint8_t> &v, const std::vector<uint8_t> &e)
{
    v.insert(v.end(), e.begin(), e.end());
}

} // namespace

TEST(beacon_metrics_parser, single_report)
{
    auto v = header(1);
    append(v, report(0xa6, 140));
    sBeaconMetricsResponse r;
    ASSERT_TRUE(parse_beacon_metrics_response(v.data(), v.size(), r));
    EXPECT_EQ(r.sta_mac[5], 0x4f);
    ASSERT_EQ(r.reports.size(), 1u);
    EXPECT_EQ(r.reports[0].rcpi, 140);
    EXPECT_EQ(r.reports[0].rsni, 0x20);
    EXPECT_EQ(r.reports[0].bssid[5], 0xa6);
    EXPECT_EQ(r.reports[0].channel, 36);
    EXPECT_EQ(r.reports[0].op_class, 115);
    EXPECT_EQ(r.reports[0].duration, 50);
    EXPECT_EQ(r.reports[0].phy_type, 9);
    EXPECT_EQ(r.reports[0].parent_tsf, 0x11111111u);
}

TEST(beacon_metrics_parser, refused_element_first_does_not_hide_the_reports)
{
    // TP-Link RE500X relaying a Pixel: a "refused" element, then reports.
    auto v = header(3);
    append(v, refused());
    append(v, report(0xa6, 150));
    append(v, report(0x1a, 120));
    sBeaconMetricsResponse r;
    ASSERT_TRUE(parse_beacon_metrics_response(v.data(), v.size(), r));
    EXPECT_EQ(r.without_report, 1);
    ASSERT_EQ(r.reports.size(), 2u);
    EXPECT_EQ(r.reports[0].bssid[5], 0xa6);
    EXPECT_EQ(r.reports[1].bssid[5], 0x1a);
    EXPECT_EQ(r.reports[1].rcpi, 120);
}

TEST(beacon_metrics_parser, optional_subelements_are_skipped)
{
    // Reported frame body fragment ID and last beacon report indication.
    auto v = header(2);
    append(v, report(0xa6, 150, {2, 2, 0x00, 0x00, 164, 1, 1}));
    append(v, report(0x1a, 120));
    sBeaconMetricsResponse r;
    ASSERT_TRUE(parse_beacon_metrics_response(v.data(), v.size(), r));
    ASSERT_EQ(r.reports.size(), 2u);
    EXPECT_EQ(r.reports[1].bssid[5], 0x1a);
}

TEST(beacon_metrics_parser, only_refused)
{
    auto v = header(1);
    append(v, refused());
    sBeaconMetricsResponse r;
    ASSERT_TRUE(parse_beacon_metrics_response(v.data(), v.size(), r));
    EXPECT_TRUE(r.reports.empty());
    EXPECT_EQ(r.without_report, 1);
}

TEST(beacon_metrics_parser, count_field_is_not_trusted)
{
    auto v = header(0); // says none
    append(v, report(0xa6, 150));
    sBeaconMetricsResponse r;
    ASSERT_TRUE(parse_beacon_metrics_response(v.data(), v.size(), r));
    EXPECT_EQ(r.reports.size(), 1u);
}

TEST(beacon_metrics_parser, truncated_and_foreign_elements)
{
    auto v = header(2);
    append(v, {221, 3, 0x00, 0x10, 0x18}); // vendor element
    auto e = report(0xa6, 150);
    e.resize(e.size() - 5); // cut
    append(v, e);
    sBeaconMetricsResponse r;
    ASSERT_TRUE(parse_beacon_metrics_response(v.data(), v.size(), r));
    EXPECT_EQ(r.ignored, 1);
    EXPECT_TRUE(r.reports.empty());
    EXPECT_FALSE(parse_beacon_metrics_response(v.data(), 5, r));
}
