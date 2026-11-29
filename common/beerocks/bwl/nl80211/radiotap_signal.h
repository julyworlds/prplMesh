/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _BWL_RADIOTAP_SIGNAL_H_
#define _BWL_RADIOTAP_SIGNAL_H_

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace bwl {

/**
 * Signal of a frame captured on a monitor interface, if a given station sent
 * it.
 *
 * @param frame radiotap header followed by the 802.11 frame
 * @param transmitter the station (its address must be the frame's address 2)
 * @param[out] dbm the radiotap antenna signal of the frame
 * @return false for frames from other stations, without a transmitter address
 * (CTS, ACK), with a bad FCS or without a signal field.
 */
inline bool radiotap_frame_signal(const uint8_t *frame, size_t len, const uint8_t transmitter[6],
                                  int &dbm)
{
    auto le16 = [&](size_t off) { return uint32_t(frame[off]) | uint32_t(frame[off + 1]) << 8; };
    auto le32 = [&](size_t off) { return le16(off) | le16(off + 2) << 16; };

    if (len < 8 || frame[0] != 0) {
        return false;
    }
    const size_t radiotap_len = le16(2);
    if (radiotap_len < 8 || radiotap_len > len) {
        return false;
    }

    // Presence bitmaps: the first describes the standard fields; more follow
    // while bit 31 is set.
    size_t off        = 4;
    uint32_t present  = 0;
    uint32_t word     = 0;
    bool first_bitmap = true;
    do {
        if (off + 4 > radiotap_len) {
            return false;
        }
        word = le32(off);
        if (first_bitmap) {
            present = word;
        }
        first_bitmap = false;
        off += 4;
    } while (word & 0x80000000u);

    // Fields 0 to 5 in order (TSFT, flags, rate, channel, FHSS, antenna
    // signal), each aligned to its natural size from the start of the header.
    static const struct {
        uint8_t align;
        uint8_t size;
    } fields[] = {{8, 8}, {1, 1}, {1, 1}, {2, 4}, {2, 2}, {1, 1}};
    constexpr int FLAGS = 1, ANTENNA_SIGNAL = 5;
    constexpr uint8_t FLAG_BAD_FCS = 0x40;

    uint8_t flags    = 0;
    bool have_signal = false;
    int8_t signal    = 0;
    for (int field = 0; field <= ANTENNA_SIGNAL; field++) {
        if (!(present & (1u << field))) {
            continue;
        }
        off = (off + fields[field].align - 1) & ~size_t(fields[field].align - 1);
        if (off + fields[field].size > radiotap_len) {
            return false;
        }
        if (field == FLAGS) {
            flags = frame[off];
        } else if (field == ANTENNA_SIGNAL) {
            signal      = int8_t(frame[off]);
            have_signal = true;
        }
        off += fields[field].size;
    }
    if (!have_signal || (flags & FLAG_BAD_FCS) || signal >= 0) {
        return false;
    }

    // 802.11 header: frame control, duration, address 1, address 2.
    const uint8_t *header    = frame + radiotap_len;
    const size_t header_len  = len - radiotap_len;
    constexpr size_t ADDR2   = 10;
    constexpr uint8_t CONTROL = 1, CTS = 0xC, ACK = 0xD;
    if (header_len < ADDR2 + 6) {
        return false;
    }
    const uint8_t type    = (header[0] >> 2) & 0x3;
    const uint8_t subtype = header[0] >> 4;
    if (type == 3 || (type == CONTROL && (subtype == CTS || subtype == ACK))) {
        return false;
    }
    if (std::memcmp(header + ADDR2, transmitter, 6) != 0) {
        return false;
    }
    dbm = signal;
    return true;
}

} // namespace bwl

#endif // _BWL_RADIOTAP_SIGNAL_H_
