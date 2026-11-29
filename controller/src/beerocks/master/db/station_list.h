/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _STATION_LIST_H_
#define _STATION_LIST_H_

#include <memory>

namespace son {

/**
 * Put a station in a BSS list, replacing an older object with the same MAC.
 *
 * A station removed from the database and created again (it left and came
 * back between two topology reports) is a new object: the add() of a
 * beerocks::mac_map keeps the old one, which would stay in the list with its disconnected state.
 */
template <class List, class T> void put_in_list(List &list, const std::shared_ptr<T> &item)
{
    auto it = list.find(item->mac);
    if (it != list.end() && it->second != item) {
        list.erase(it);
    }
    list.add(item);
}

/** Take a station out of a list, only if the list holds that same object. */
template <class List, class T> void take_from_list(List &list, const std::shared_ptr<T> &item)
{
    auto it = list.find(item->mac);
    if (it != list.end() && it->second == item) {
        list.erase(it);
    }
}

} // namespace son

#endif // _STATION_LIST_H_
