/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _IEEE1905_DISCOVERY_H_
#define _IEEE1905_DISCOVERY_H_

namespace son {

/**
 * Whether a Topology Response is the one that completes the discovery of the
 * local AL: the first one after the query, whether or not the AL could be added
 * to the data model (builds without NBAPI have no data model).
 */
inline bool is_first_local_topology_response(bool is_local_al, bool first_response_pending)
{
    return is_local_al && first_response_pending;
}

} // namespace son

#endif // _IEEE1905_DISCOVERY_H_
