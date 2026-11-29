/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#include "radiotap_signal.h"

#include <gtest/gtest.h>

#include <vector>

namespace {

const uint8_t MAC[6]   = {0x66, 0xea, 0x5f, 0x7a, 0xed, 0xf0};
const uint8_t OTHER[6] = {0x42, 0x13, 0x85, 0x40, 0xb7, 0x4f};
const uint8_t AP[6]    = {0xc0, 0x3a, 0x55, 0x7c, 0x2e, 0xa6};

/** Radiotap with flags, rate, channel and antenna signal (no TSFT). */
std::vector<uint8_t> radiotap(int8_t signal, uint8_t flags = 0)
{
    // present: flags(1) rate(2) channel(3) antenna signal(5)
    return {0x00, 0x00, 14, 0x00, 0x2e, 0x00, 0x00, 0x00,
            flags, 0x0c, 0x3c, 0x14, 0x40, 0x01, uint8_t(signal)};
}

/** A QoS data frame (frame control 0x88) from @a transmitter to the AP. */
std::vector<uint8_t> data_frame(const uint8_t transmitter[6])
{
    std::vector<uint8_t> f = {0x88, 0x01, 0x00, 0x00};
    f.insert(f.end(), AP, AP + 6);
    f.insert(f.end(), transmitter, transmitter + 6);
    f.insert(f.end(), AP, AP + 6);
    f.insert(f.end(), {0x00, 0x00, 0x00, 0x00});
    return f;
}

std::vector<uint8_t> concat(std::vector<uint8_t> a, const std::vector<uint8_t> &b)
{
    a.insert(a.end(), b.begin(), b.end());
    // radiotap length counts only the header
    return a;
}

TEST(radiotap_signal, frame_from_the_station_gives_its_signal)
{
    auto rt = radiotap(-47);
    rt[2]   = uint8_t(rt.size());
    auto f  = concat(rt, data_frame(MAC));
    int dbm = 0;
    ASSERT_TRUE(bwl::radiotap_frame_signal(f.data(), f.size(), MAC, dbm));
    EXPECT_EQ(dbm, -47);
}

TEST(radiotap_signal, frames_from_other_stations_are_ignored)
{
    auto rt = radiotap(-47);
    rt[2]   = uint8_t(rt.size());
    auto f  = concat(rt, data_frame(OTHER));
    int dbm = 0;
    EXPECT_FALSE(bwl::radiotap_frame_signal(f.data(), f.size(), MAC, dbm));
}

TEST(radiotap_signal, ack_has_no_transmitter)
{
    // An ACK to the station carries its address as address 1 only; the bytes
    // after it must not be read as a transmitter.
    auto rt = radiotap(-60);
    rt[2]   = uint8_t(rt.size());
    std::vector<uint8_t> ack = {0xd4, 0x00, 0x00, 0x00};
    ack.insert(ack.end(), MAC, MAC + 6);
    ack.insert(ack.end(), MAC, MAC + 6);
    auto f  = concat(rt, ack);
    int dbm = 0;
    EXPECT_FALSE(bwl::radiotap_frame_signal(f.data(), f.size(), MAC, dbm));
}

TEST(radiotap_signal, bad_fcs_is_ignored)
{
    auto rt = radiotap(-47, 0x40);
    rt[2]   = uint8_t(rt.size());
    auto f  = concat(rt, data_frame(MAC));
    int dbm = 0;
    EXPECT_FALSE(bwl::radiotap_frame_signal(f.data(), f.size(), MAC, dbm));
}

TEST(radiotap_signal, fields_are_aligned_after_tsft_and_extra_bitmaps)
{
    // Two presence bitmaps (bit 31 set in the first), then TSFT aligned to 8,
    // flags, rate, channel aligned to 2, antenna signal.
    std::vector<uint8_t> rt = {0x00, 0x00, 0x00, 0x00,
                               0x2f, 0x00, 0x00, 0x80, // TSFT flags rate channel signal, ext
                               0x00, 0x00, 0x00, 0x00, // second bitmap
                               1, 2, 3, 4, 5, 6, 7, 8, // TSFT at offset 16 (aligned)
                               0x10, 0x0c,             // flags (no bad FCS), rate
                               0x3c, 0x14, 0x40, 0x01, // channel at offset 26
                               uint8_t(int8_t(-52))};
    rt.insert(rt.begin() + 12, {0, 0, 0, 0}); // pad TSFT to offset 16
    rt[2]   = uint8_t(rt.size());
    auto f  = concat(rt, data_frame(MAC));
    int dbm = 0;
    ASSERT_TRUE(bwl::radiotap_frame_signal(f.data(), f.size(), MAC, dbm));
    EXPECT_EQ(dbm, -52);
}

TEST(radiotap_signal, truncated_frames_are_rejected)
{
    auto rt = radiotap(-47);
    rt[2]   = uint8_t(rt.size());
    auto f  = concat(rt, data_frame(MAC));
    int dbm = 0;
    EXPECT_FALSE(bwl::radiotap_frame_signal(f.data(), rt.size() + 12, MAC, dbm));
    EXPECT_FALSE(bwl::radiotap_frame_signal(f.data(), 6, MAC, dbm));
}

} // namespace
