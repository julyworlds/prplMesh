/* SPDX-License-Identifier: BSD-2-Clause-Patent */

#ifndef BPL_CFG_WIFI_UTILS_H_
#define BPL_CFG_WIFI_UTILS_H_

#include <algorithm>
#include <cctype>
#include <chrono>
#include <list>
#include <string>
#include <unordered_set>
#include <vector>

#include <bcl/son/son_wireless_utils.h>

namespace beerocks {
namespace bpl {
namespace wifi_cfg_utils {

inline bool starts_with(const std::string &value, const std::string &prefix)
{
    return value.compare(0, prefix.size(), prefix) == 0;
}

inline bool contains(const std::string &value, const std::string &substring)
{
    return value.find(substring) != std::string::npos;
}

inline WSC::eWscAuth authentication_from_uci(const std::string &encryption)
{
    if (encryption.empty() || encryption == "none") {
        return WSC::eWscAuth::WSC_AUTH_OPEN;
    }
    if (starts_with(encryption, "sae-mixed") || starts_with(encryption, "psk2+sae")) {
        return WSC::eWscAuth(WSC::eWscAuth::WSC_AUTH_WPA2PSK | WSC::eWscAuth::WSC_AUTH_SAE);
    }
    if (starts_with(encryption, "psk2")) {
        return WSC::eWscAuth::WSC_AUTH_WPA2PSK;
    }
    if (starts_with(encryption, "sae")) {
        return WSC::eWscAuth::WSC_AUTH_SAE;
    }
    return WSC::eWscAuth::WSC_AUTH_INVALID;
}

inline WSC::eWscEncr encryption_from_uci(const std::string &encryption)
{
    if (encryption.empty() || encryption == "none") {
        return WSC::eWscEncr::WSC_ENCR_NONE;
    }
    if (contains(encryption, "+tkip")) {
        return WSC::eWscEncr::WSC_ENCR_TKIP;
    }
    if (starts_with(encryption, "psk2") || starts_with(encryption, "sae") ||
        contains(encryption, "+aes") || contains(encryption, "+ccmp")) {
        return WSC::eWscEncr::WSC_ENCR_AES;
    }
    return WSC::eWscEncr::WSC_ENCR_INVALID;
}

inline std::string encryption_to_uci(WSC::eWscAuth authentication, WSC::eWscEncr encryption)
{
    const auto auth_bits = static_cast<uint16_t>(authentication);
    if ((auth_bits & WSC::eWscAuth::WSC_AUTH_WPA2PSK) &&
        (auth_bits & WSC::eWscAuth::WSC_AUTH_SAE)) {
        return "sae-mixed";
    }
    if (authentication == WSC::eWscAuth::WSC_AUTH_SAE) {
        return "sae";
    }
    if (authentication == WSC::eWscAuth::WSC_AUTH_WPA2PSK) {
        if (encryption == WSC::eWscEncr::WSC_ENCR_TKIP) {
            return "psk2+tkip";
        }
        return "psk2+aes";
    }
    return "none";
}

inline bool append_operating_classes(const std::string &band_or_hwmode,
                                     std::list<uint8_t> &operating_classes)
{
    std::string value = band_or_hwmode;
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    std::string band;
    if (value == "2g" || value == "2.4g" || value == "24g" || value.empty() || value == "11b" ||
        value == "11g" || value == "11bgnax") {
        band = "24g";
    } else if (value == "5g" || value == "5ghz" || value == "11a" || value == "11anacax") {
        band = "5g";
    } else if (value == "6g" || value == "6ghz") {
        band = "6g";
    } else {
        return false;
    }

    auto classes = son::wireless_utils::string_to_wsc_oper_class(band);
    operating_classes.splice(operating_classes.end(), classes);
    operating_classes.sort();
    operating_classes.unique();
    return true;
}

inline bool parse_bool(const std::string &value, bool default_value)
{
    if (value.empty()) {
        return default_value;
    }
    std::string normalized = value;
    std::transform(normalized.begin(), normalized.end(), normalized.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (normalized == "1" || normalized == "true" || normalized == "yes" || normalized == "on") {
        return true;
    }
    if (normalized == "0" || normalized == "false" || normalized == "no" || normalized == "off") {
        return false;
    }
    return default_value;
}

inline bool select_unique_wireless_section(const std::vector<std::string> &candidates,
                                           std::string &section_name)
{
    section_name.clear();
    if (candidates.size() != 1 || candidates.front().empty()) {
        return false;
    }
    section_name = candidates.front();
    return true;
}

} // namespace wifi_cfg_utils
} // namespace bpl
} // namespace beerocks

#endif // BPL_CFG_WIFI_UTILS_H_
