/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#include "tasks/ieee1905_discovery.h"

#include <gtest/gtest.h>

namespace {

TEST(ieee1905_discovery, first_local_response_completes_discovery)
{
    EXPECT_TRUE(son::is_first_local_topology_response(true, true));
}

TEST(ieee1905_discovery, later_local_responses_are_periodic_updates)
{
    // Once the first response was handled the local AL is not discovered again,
    // even if it never made it into the data model.
    EXPECT_FALSE(son::is_first_local_topology_response(true, false));
}

TEST(ieee1905_discovery, remote_responses_are_not_local_discovery)
{
    EXPECT_FALSE(son::is_first_local_topology_response(false, true));
    EXPECT_FALSE(son::is_first_local_topology_response(false, false));
}

} // namespace
