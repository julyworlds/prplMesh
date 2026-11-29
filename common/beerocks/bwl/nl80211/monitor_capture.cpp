/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#include "monitor_capture.h"
#include "capture_policy.h"
#include "radiotap_signal.h"

#include <easylogging++.h>

#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/nl80211.h>
#include <net/if.h>
#include <netlink/genl/ctrl.h>
#include <netlink/genl/genl.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <fstream>
#include <functional>

namespace bwl {

namespace {

int wiphy_index(const std::string &iface)
{
    std::ifstream file("/sys/class/net/" + iface + "/phy80211/index");
    int index = -1;
    file >> index;
    return file ? index : -1;
}

bool nl80211_command(uint8_t command, const std::function<bool(nl_msg *)> &fill)
{
    nl_sock *sock = nl_socket_alloc();
    if (!sock) {
        return false;
    }
    bool ok = false;
    if (genl_connect(sock) == 0) {
        int family = genl_ctrl_resolve(sock, "nl80211");
        nl_msg *msg = family >= 0 ? nlmsg_alloc() : nullptr;
        if (msg) {
            if (genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, family, 0, 0, command, 0) &&
                fill(msg)) {
                ok = nl_send_sync(sock, msg) == 0; // frees the message
            } else {
                nlmsg_free(msg);
            }
        }
    }
    nl_socket_free(sock);
    return ok;
}

bool delete_interface(const std::string &name)
{
    unsigned int ifindex = if_nametoindex(name.c_str());
    if (!ifindex) {
        return true;
    }
    return nl80211_command(NL80211_CMD_DEL_INTERFACE, [&](nl_msg *msg) {
        return nla_put_u32(msg, NL80211_ATTR_IFINDEX, ifindex) == 0;
    });
}

bool add_monitor_interface(int wiphy, const std::string &name)
{
    // No monitor flags: mac80211 then passes up the frames of other BSSs.
    return nl80211_command(NL80211_CMD_NEW_INTERFACE, [&](nl_msg *msg) {
        return nla_put_u32(msg, NL80211_ATTR_WIPHY, wiphy) == 0 &&
               nla_put_string(msg, NL80211_ATTR_IFNAME, name.c_str()) == 0 &&
               nla_put_u32(msg, NL80211_ATTR_IFTYPE, NL80211_IFTYPE_MONITOR) == 0;
    });
}

bool set_interface_up(const std::string &name)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }
    ifreq ifr{};
    strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
    bool ok = ioctl(fd, SIOCGIFFLAGS, &ifr) == 0;
    if (ok) {
        ifr.ifr_flags |= IFF_UP;
        ok = ioctl(fd, SIOCSIFFLAGS, &ifr) == 0;
    }
    close(fd);
    return ok;
}

/** Removes the monitor interface however the capture ends. */
struct MonitorInterface {
    explicit MonitorInterface(const std::string &name_) : name(name_) {}
    ~MonitorInterface()
    {
        if (!delete_interface(name)) {
            LOG(ERROR) << "Failed to remove monitor interface " << name;
        }
    }
    std::string name;
};

} // namespace

bool monitor_capture_signal(const std::string &ap_iface, const sMacAddr &station, int duration_ms,
                            int &dbm, int &frames)
{
    frames = 0;

    // One monitor interface at a time on the device: the radios of a dual
    // band chip run in different processes. Busy: no measurement, no wait.
    int lock_fd = open(MONITOR_CAPTURE_LOCK, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock_fd < 0) {
        LOG(WARNING) << "Failed to open " << MONITOR_CAPTURE_LOCK << ": no measurement";
        return false;
    }
    if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        LOG(INFO) << "Another radio is capturing: no measurement";
        close(lock_fd);
        return false;
    }
    struct LockGuard {
        int fd;
        ~LockGuard()
        {
            flock(fd, LOCK_UN);
            close(fd);
        }
    } lock_guard{lock_fd};

    int wiphy = wiphy_index(ap_iface);
    if (wiphy < 0) {
        LOG(WARNING) << "No wireless radio for " << ap_iface;
        return false;
    }
    const std::string name = "pmmon" + std::to_string(wiphy);

    // One left by a capture that didn't finish (agent killed).
    delete_interface(name);

    if (!add_monitor_interface(wiphy, name)) {
        LOG(WARNING) << "The driver of " << ap_iface
                     << " can't add a monitor interface: no measurement";
        return false;
    }
    MonitorInterface monitor(name);

    if (!set_interface_up(name)) {
        LOG(WARNING) << "Failed to bring " << name << " up: no measurement";
        return false;
    }

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        LOG(WARNING) << "Failed to open a capture socket: " << strerror(errno);
        return false;
    }
    sockaddr_ll addr{};
    addr.sll_family   = AF_PACKET;
    addr.sll_protocol = htons(ETH_P_ALL);
    addr.sll_ifindex  = int(if_nametoindex(name.c_str()));
    if (bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
        LOG(WARNING) << "Failed to bind the capture socket: " << strerror(errno);
        close(fd);
        return false;
    }

    using clock         = std::chrono::steady_clock;
    const auto deadline = clock::now() + std::chrono::milliseconds(duration_ms);
    long sum            = 0;
    uint8_t buffer[4096];
    while (true) {
        auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - clock::now())
                        .count();
        if (left <= 0) {
            break;
        }
        pollfd pfd{fd, POLLIN, 0};
        if (poll(&pfd, 1, int(left)) <= 0) {
            continue;
        }
        ssize_t len;
        while ((len = recv(fd, buffer, sizeof(buffer), MSG_DONTWAIT)) > 0) {
            int signal;
            if (radiotap_frame_signal(buffer, size_t(len), station.oct, signal)) {
                sum += signal;
                frames++;
            }
        }
    }
    close(fd);

    if (!frames) {
        return false;
    }
    dbm = int(sum / frames);
    return true;
}

} // namespace bwl
