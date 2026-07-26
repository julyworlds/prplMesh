/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

/*
 * Minimal client for the hostapd / wpa_supplicant control interface.
 *
 * Self-contained implementation of the documented control interface
 * protocol (https://w1.fi/wpa_supplicant/devel/ctrl_iface_page.html) with
 * the same API as hostap's wpa_ctrl.h, so BWL can talk to the control
 * sockets of an already installed hostapd without needing a hostapd
 * source tree at build time. Only UNIX datagram sockets are supported.
 */

#ifndef BWL_WPA_CTRL_COMPAT_H_
#define BWL_WPA_CTRL_COMPAT_H_

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct wpa_ctrl;

/* Open a connection to the daemon control socket at @ctrl_path.
 * Returns NULL on failure. */
struct wpa_ctrl *wpa_ctrl_open(const char *ctrl_path);

/* Same as wpa_ctrl_open(), but create the local client socket inside
 * @cli_path instead of /tmp. */
struct wpa_ctrl *wpa_ctrl_open2(const char *ctrl_path, const char *cli_path);

/* Close the connection and remove the local client socket. */
void wpa_ctrl_close(struct wpa_ctrl *ctrl);

/* Send @cmd and wait for the solicited reply. Unsolicited event messages
 * arriving while waiting are passed to @msg_cb when given and dropped
 * otherwise. On entry *reply_len holds the size of @reply; on success it
 * is set to the reply size (the reply is not NUL terminated). Returns 0
 * on success, -1 on error and -2 on timeout. */
int wpa_ctrl_request(struct wpa_ctrl *ctrl, const char *cmd, size_t cmd_len, char *reply,
                     size_t *reply_len, void (*msg_cb)(char *msg, size_t len));

/* Register (unregister) this connection as an event monitor.
 * Returns 0 on success, -1 on failure and -2 on timeout. */
int wpa_ctrl_attach(struct wpa_ctrl *ctrl);
int wpa_ctrl_detach(struct wpa_ctrl *ctrl);

/* Receive one pending message. Sizes behave as in wpa_ctrl_request().
 * Returns 0 on success and -1 on error. */
int wpa_ctrl_recv(struct wpa_ctrl *ctrl, char *reply, size_t *reply_len);

/* Return 1 when a message is waiting, 0 when not, -1 on error. */
int wpa_ctrl_pending(struct wpa_ctrl *ctrl);

/* File descriptor of the underlying socket for select()/poll() loops. */
int wpa_ctrl_get_fd(struct wpa_ctrl *ctrl);

#ifdef __cplusplus
}
#endif

#endif /* BWL_WPA_CTRL_COMPAT_H_ */
