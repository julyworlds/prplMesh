/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#include "capture_policy.h"

#include <gtest/gtest.h>

namespace {

using bwl::CapturePolicy;
using std::chrono::seconds;

TEST(capture_policy, first_capture_starts)
{
    CapturePolicy policy;
    EXPECT_TRUE(policy.start(CapturePolicy::clock::time_point(seconds(1000))));
}

TEST(capture_policy, captures_are_spaced)
{
    CapturePolicy policy;
    auto t0 = CapturePolicy::clock::time_point(seconds(1000));
    ASSERT_TRUE(policy.start(t0));
    EXPECT_FALSE(policy.start(t0 + seconds(10)));
    EXPECT_FALSE(policy.start(t0 + seconds(int(CapturePolicy::MIN_INTERVAL_SEC) - 1)));
    EXPECT_TRUE(policy.start(t0 + seconds(int(CapturePolicy::MIN_INTERVAL_SEC))));
}

TEST(capture_policy, refused_attempt_does_not_restart_the_interval)
{
    CapturePolicy policy;
    auto t0 = CapturePolicy::clock::time_point(seconds(1000));
    ASSERT_TRUE(policy.start(t0));
    ASSERT_FALSE(policy.start(t0 + seconds(50)));
    EXPECT_TRUE(policy.start(t0 + seconds(int(CapturePolicy::MIN_INTERVAL_SEC))));
}

} // namespace
