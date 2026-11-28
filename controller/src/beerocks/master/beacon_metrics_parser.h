/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _BEACON_METRICS_PARSER_H_
#define _BEACON_METRICS_PARSER_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace son {
namespace roaming {

/** A beacon report (802.11-2020 9.4.2.21.7) from a Measurement Report element. */
struct sBeaconReportEntry {
    uint8_t token    = 0;
    uint8_t req_mode = 0;
    uint8_t op_class = 0;
    uint8_t channel  = 0;
    uint16_t duration = 0;
    uint8_t phy_type  = 0;
    uint8_t rcpi      = 0;
    uint8_t rsni      = 0;
    std::array<uint8_t, 6> bssid{};
    uint8_t antenna_id  = 0;
    uint32_t parent_tsf = 0;
};

/** Content of a Beacon Metrics Response TLV (EasyMesh 17.2.28). */
struct sBeaconMetricsResponse {
    std::array<uint8_t, 6> sta_mac{};
    std::vector<sBeaconReportEntry> reports;
    /** Elements without a report: refused, incapable or late (mode bits). */
    int without_report = 0;
    /** Elements that aren't beacon measurement reports. */
    int ignored = 0;
};

constexpr uint8_t ELEMENT_MEASUREMENT_REPORT = 39;
constexpr uint8_t MEASUREMENT_TYPE_BEACON    = 5;
/** Measurement report mode: late, incapable, refused. */
constexpr uint8_t MEASUREMENT_MODE_NO_REPORT = 0x02 | 0x04 | 0x08;
/** Fixed part of a beacon report, after token, mode and type. */
constexpr size_t BEACON_REPORT_FIXED_LENGTH = 26;

/**
 * Parse the value of a Beacon Metrics Response TLV (after type and length).
 *
 * Each Measurement Report element is read with its own length: a client
 * refusing the request sends a 3 byte element (no report), and reports may
 * carry optional subelements (reported frame body, last report indication).
 * Reading them as fixed 26 byte reports misreads everything after.
 *
 * @return false if the value is too short to hold the station address.
 */
inline bool parse_beacon_metrics_response(const uint8_t *value, size_t length,
                                          sBeaconMetricsResponse &out)
{
    out = {};
    if (!value || length < 8) {
        return false;
    }
    for (size_t i = 0; i < 6; i++) {
        out.sta_mac[i] = value[i];
    }
    // value[6] reserved, value[7] number of elements (not trusted: the
    // elements are read while they fit).
    size_t pos = 8;
    while (pos + 2 <= length) {
        uint8_t id  = value[pos];
        uint8_t len = value[pos + 1];
        size_t body = pos + 2;
        if (body + len > length) {
            break; // truncated element
        }
        if (id != ELEMENT_MEASUREMENT_REPORT || len < 3 ||
            value[body + 2] != MEASUREMENT_TYPE_BEACON) {
            out.ignored++;
        } else if ((value[body + 1] & MEASUREMENT_MODE_NO_REPORT) ||
                   len < 3 + BEACON_REPORT_FIXED_LENGTH) {
            out.without_report++;
        } else {
            const uint8_t *r = value + body;
            sBeaconReportEntry e;
            e.token    = r[0];
            e.req_mode = r[1];
            e.op_class = r[3];
            e.channel  = r[4];
            // r[5..12] actual measurement start time
            e.duration = uint16_t(r[13] | (r[14] << 8));
            e.phy_type = r[15] & 0x7f;
            e.rcpi     = r[16];
            e.rsni     = r[17];
            for (size_t i = 0; i < 6; i++) {
                e.bssid[i] = r[18 + i];
            }
            e.antenna_id = r[24];
            e.parent_tsf = uint32_t(r[25]) | (uint32_t(r[26]) << 8) | (uint32_t(r[27]) << 16) |
                           (uint32_t(r[28]) << 24);
            out.reports.push_back(e);
        }
        pos = body + len;
    }
    return true;
}

} // namespace roaming
} // namespace son

#endif // _BEACON_METRICS_PARSER_H_
