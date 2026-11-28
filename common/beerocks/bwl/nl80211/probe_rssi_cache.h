/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

#ifndef _BWL_PROBE_RSSI_CACHE_H_
#define _BWL_PROBE_RSSI_CACHE_H_

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>

namespace bwl {
namespace nl80211 {

/**
 * Signal of the probe requests heard from each station.
 *
 * A station associated to another access point (e.g. a mesh extender that
 * isn't prplMesh) sends probe requests on every channel when it scans, which
 * phones do more and more as their signal drops: the radio hears them without
 * a monitor interface (hostapd reports them on ubus). Recent samples measure
 * the station as an unassociated station.
 */
class ProbeRssiCache {
public:
    using clock = std::chrono::steady_clock;

    /** Samples older than this are not used. */
    static constexpr int MAX_AGE_SEC = 30;
    /** Samples kept per station. */
    static constexpr size_t MAX_SAMPLES = 16;
    /** Stations kept (probe requests with random addresses come and go). */
    static constexpr size_t MAX_STATIONS = 512;

    void add(const std::string &mac, int dbm, clock::time_point now)
    {
        if (dbm >= 0 || dbm < -120) {
            return;
        }
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_samples.size() >= MAX_STATIONS && m_samples.find(mac) == m_samples.end()) {
            prune(now);
            if (m_samples.size() >= MAX_STATIONS) {
                return;
            }
        }
        auto &samples = m_samples[mac];
        samples.push_back({now, dbm});
        while (samples.size() > MAX_SAMPLES) {
            samples.pop_front();
        }
    }

    /**
     * Average signal (dBm, averaged in mW) of the recent samples of a station.
     *
     * @param [out] dbm Average signal.
     * @param [out] samples Number of samples used.
     * @return false if there is no recent sample.
     */
    bool get(const std::string &mac, clock::time_point now, int &dbm, int &samples) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        samples = 0;
        auto it = m_samples.find(mac);
        if (it == m_samples.end()) {
            return false;
        }
        double sum_mw = 0;
        for (const auto &sample : it->second) {
            if (now - sample.time > std::chrono::seconds(int(MAX_AGE_SEC))) {
                continue;
            }
            sum_mw += std::pow(10.0, sample.dbm / 10.0);
            samples++;
        }
        if (!samples) {
            return false;
        }
        dbm = static_cast<int>(std::lround(10 * std::log10(sum_mw / samples)));
        return true;
    }

    size_t size() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_samples.size();
    }

private:
    struct sSample {
        clock::time_point time;
        int dbm;
    };

    /** Drop the stations without a recent sample (lock held). */
    void prune(clock::time_point now)
    {
        for (auto it = m_samples.begin(); it != m_samples.end();) {
            if (it->second.empty() ||
                now - it->second.back().time > std::chrono::seconds(int(MAX_AGE_SEC))) {
                it = m_samples.erase(it);
            } else {
                ++it;
            }
        }
    }

    mutable std::mutex m_mutex;
    std::unordered_map<std::string, std::deque<sSample>> m_samples;
};

/**
 * Parse a probe request event printed by "ubus subscribe hostapd.<iface>":
 * { "probe": {"address":"aa:bb:cc:dd:ee:ff", ..., "signal":-65, ...} }
 *
 * @param [out] mac Station address, lower case.
 * @param [out] dbm Signal.
 * @return false if the line isn't a probe request event with both.
 */
inline bool parse_probe_event(const std::string &line, std::string &mac, int &dbm)
{
    if (line.find("\"probe\"") == std::string::npos) {
        return false;
    }
    static const std::string address_key = "\"address\":\"";
    auto pos                             = line.find(address_key);
    if (pos == std::string::npos) {
        return false;
    }
    pos += address_key.size();
    auto end = line.find('"', pos);
    if (end == std::string::npos || end - pos != 17) {
        return false;
    }
    mac = line.substr(pos, end - pos);
    std::transform(mac.begin(), mac.end(), mac.begin(),
                   [](unsigned char c) { return std::tolower(c); });

    static const std::string signal_key = "\"signal\":";
    pos                                 = line.find(signal_key);
    if (pos == std::string::npos) {
        return false;
    }
    char *num_end = nullptr;
    long value    = std::strtol(line.c_str() + pos + signal_key.size(), &num_end, 10);
    if (num_end == line.c_str() + pos + signal_key.size()) {
        return false;
    }
    dbm = static_cast<int>(value);
    return true;
}

} // namespace nl80211
} // namespace bwl

#endif // _BWL_PROBE_RSSI_CACHE_H_
