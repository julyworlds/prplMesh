/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _MESH_LINKS_H_
#define _MESH_LINKS_H_

#include "roaming_policy.h"

#include <bcl/beerocks_defines.h>

namespace son {

class db;

/** Signal between the connected agents and the band of each measurement. */
struct sMeshLinks {
    roaming::MeshHearing hearing;
    std::map<std::pair<std::string, std::string>, beerocks::eFreqType> band;
};

/**
 * How each connected agent hears the others, from what the controller
 * already gets (EasyMesh, standard for any agent):
 * - the signal a parent measures for the backhaul station of another agent
 *   connected to its backhaul BSS (Associated STA Link Metrics);
 * - otherwise the RSSI of its 1905 Receiver Link Metrics for that agent
 *   (dBm from prplMesh agents, RCPI from others).
 * Agents without any (a wired backhaul) are missing: their thresholds use the
 * fallback.
 */
sMeshLinks collect_mesh_links(db &database);

} // namespace son

#endif // _MESH_LINKS_H_
