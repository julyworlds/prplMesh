/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _BWL_ARP_REQUEST_H_
#define _BWL_ARP_REQUEST_H_

#include <array>
#include <cstdint>
#include <cstring>

namespace bwl {

/** Size of an Ethernet frame carrying an ARP request (no padding). */
constexpr size_t ARP_REQUEST_FRAME_LEN = 42;

/**
 * An Ethernet frame with an ARP request for @a target_ip, sent unicast to
 * @a target_mac (as a cache refresh): only that station receives it, and it
 * answers whatever firewall it runs, so it transmits while it is listened to.
 * Addresses are in network order.
 */
inline std::array<uint8_t, ARP_REQUEST_FRAME_LEN>
arp_request_frame(const uint8_t sender_mac[6], const uint8_t sender_ip[4],
                  const uint8_t target_mac[6], const uint8_t target_ip[4])
{
    std::array<uint8_t, ARP_REQUEST_FRAME_LEN> f{};
    // Ethernet: destination, source, type ARP
    std::memcpy(&f[0], target_mac, 6);
    std::memcpy(&f[6], sender_mac, 6);
    f[12] = 0x08;
    f[13] = 0x06;
    // ARP: Ethernet/IPv4, 6/4 byte addresses, request
    const uint8_t header[] = {0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01};
    std::memcpy(&f[14], header, sizeof(header));
    std::memcpy(&f[22], sender_mac, 6);
    std::memcpy(&f[28], sender_ip, 4);
    // target hardware address unknown: zeros
    std::memcpy(&f[38], target_ip, 4);
    return f;
}

} // namespace bwl

#endif // _BWL_ARP_REQUEST_H_
