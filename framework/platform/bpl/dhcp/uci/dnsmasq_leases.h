/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _BPL_DNSMASQ_LEASES_H_
#define _BPL_DNSMASQ_LEASES_H_

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <istream>
#include <sstream>
#include <string>
#include <vector>

namespace beerocks {
namespace bpl {

/** Lease file of dnsmasq on OpenWrt, unless /etc/config/dhcp sets another. */
constexpr char DNSMASQ_LEASE_FILE[] = "/tmp/dhcp.leases";

/** An IPv4 lease of dnsmasq. */
struct sDnsmasqLease {
    std::string mac;       // lower case, as dnsmasq writes it
    std::string ip;        // dotted IPv4 address
    std::string host_name; // empty when the client sent none
    int64_t expiry = 0;    // epoch seconds, 0 for an infinite lease
};

/**
 * The IPv4 leases of a dnsmasq lease file, whose lines are
 * "<expiry> <mac> <ip> <host name or *> <client id or *>". The "duid" line
 * and IPv6 leases (when dnsmasq also serves DHCPv6) are skipped, as are
 * malformed lines.
 */
inline std::vector<sDnsmasqLease> parse_dnsmasq_leases(std::istream &in)
{
    std::vector<sDnsmasqLease> leases;
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream fields(line);
        std::string expiry, mac, ip, host_name;
        if (!(fields >> expiry >> mac >> ip >> host_name)) {
            continue;
        }
        // IPv6 lease lines have an IAID instead of the MAC address.
        if (expiry == "duid" || mac.size() != 17 || ip.find('.') == std::string::npos) {
            continue;
        }
        // Built without exceptions: no std::stoll.
        char *end = nullptr;
        errno     = 0;
        auto secs = std::strtoll(expiry.c_str(), &end, 10);
        if (end == expiry.c_str() || *end != '\0' || errno == ERANGE) {
            continue;
        }
        sDnsmasqLease lease;
        lease.expiry    = secs;
        lease.mac       = mac;
        lease.ip        = ip;
        lease.host_name = host_name == "*" ? std::string() : host_name;
        leases.push_back(lease);
    }
    return leases;
}

} // namespace bpl
} // namespace beerocks

#endif // _BPL_DNSMASQ_LEASES_H_
