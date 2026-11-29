/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#include "db/station_list.h"

#include <gtest/gtest.h>

#include <string>
#include <unordered_map>

namespace {

struct sFakeStation {
    explicit sFakeStation(const std::string &m) : mac(m) {}
    std::string mac;
    bool connected = false;
};

// Same add() as beerocks::mac_map: an existing entry is kept.
struct cFakeList : std::unordered_map<std::string, std::shared_ptr<sFakeStation>> {
    void add(const std::shared_ptr<sFakeStation> &s) { emplace(s->mac, s); }
    std::shared_ptr<sFakeStation> get(const std::string &mac) const
    {
        auto it = find(mac);
        return it == end() ? nullptr : it->second;
    }
};

const std::string PIXEL = "42:13:85:40:b7:4f";

TEST(station_list, recreated_station_replaces_the_old_object)
{
    // The extender's topology removed the Pixel while it reconnected; its
    // association event then created a new object for the same BSS.
    cFakeList bss;
    auto old_object = std::make_shared<sFakeStation>(PIXEL);
    son::put_in_list(bss, old_object);

    auto new_object       = std::make_shared<sFakeStation>(PIXEL);
    new_object->connected = true;
    son::put_in_list(bss, new_object);

    ASSERT_EQ(bss.size(), 1u);
    EXPECT_EQ(bss.get(PIXEL), new_object);
    EXPECT_TRUE(bss.get(PIXEL)->connected);
}

TEST(station_list, same_object_is_kept)
{
    cFakeList bss;
    auto station = std::make_shared<sFakeStation>(PIXEL);
    son::put_in_list(bss, station);
    son::put_in_list(bss, station);
    ASSERT_EQ(bss.size(), 1u);
    EXPECT_EQ(bss.get(PIXEL), station);
}

TEST(station_list, removing_an_old_object_keeps_the_new_one)
{
    cFakeList bss;
    auto old_object = std::make_shared<sFakeStation>(PIXEL);
    auto new_object = std::make_shared<sFakeStation>(PIXEL);
    son::put_in_list(bss, new_object);
    son::take_from_list(bss, old_object);
    EXPECT_EQ(bss.get(PIXEL), new_object);
    son::take_from_list(bss, new_object);
    EXPECT_TRUE(bss.empty());
}

} // namespace
