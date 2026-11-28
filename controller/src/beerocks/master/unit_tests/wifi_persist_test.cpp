/* SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * SPDX-FileCopyrightText: 2026 the prplMesh contributors (see AUTHORS.md)
 *
 * This code is subject to the terms of the BSD+Patent license.
 * See LICENSE file for more details.
 */

/*
 * An OpenWrt extender (agent only) keeping the networks it receives from
 * the controller in /etc/config/wireless.
 */

#include "wifi_persist.h"

#include <gtest/gtest.h>

using namespace beerocks::bpl::wifi_persist;

namespace {

constexpr uint16_t WPA2PSK = 0x0020, SAE = 0x0040, AES = 0x0008;

sBss fronthaul(const std::string &ssid)
{
    sBss b;
    b.ssid       = ssid;
    b.key        = "fronthaul-key";
    b.auth       = WPA2PSK | SAE;
    b.encryption = AES;
    b.fronthaul  = true;
    return b;
}

sBss backhaul()
{
    sBss b;
    b.ssid       = "WLAN-JK-BH";
    b.key        = "backhaul-key";
    b.auth       = WPA2PSK;
    b.encryption = AES;
    b.hidden     = true;
    b.backhaul   = true;
    return b;
}

/** The placeholder the setup creates on each radio of an extender. */
sSection placeholder(const std::string &device)
{
    return {"pm_" + device + "_ap",
            {{"device", device},
             {"mode", "ap"},
             {"network", "lan"},
             {"ifname", "pm-" + device + "-ap"},
             {"ssid", "EasyMesh-setup"},
             {"encryption", "psk2"},
             {"key", "random"},
             {"hidden", "1"},
             {"prplmesh", "1"}}};
}

/** Apply a plan, as UCI would. */
std::vector<sSection> apply(std::vector<sSection> sections, const sPlan &p)
{
    for (const auto &name : p.add) {
        sections.push_back({name, {}});
    }
    for (auto &section : sections) {
        auto it = p.set.find(section.name);
        if (it == p.set.end()) {
            continue;
        }
        for (const auto &opt : it->second) {
            if (opt.second.empty()) {
                section.options.erase(opt.first);
            } else {
                section.options[opt.first] = opt.second;
            }
        }
    }
    return sections;
}

const sSection &find(const std::vector<sSection> &sections, const std::string &name)
{
    for (const auto &s : sections) {
        if (s.name == name) {
            return s;
        }
    }
    static sSection none;
    ADD_FAILURE() << "no section " << name;
    return none;
}

} // namespace

TEST(wifi_persist, fronthaul_goes_to_the_placeholder)
{
    std::vector<sSection> sections = {placeholder("radio1")};
    auto p = plan("radio1", sections, {fronthaul("WLAN-JK-5G")}, "lan");
    EXPECT_TRUE(p.add.empty());
    auto after   = apply(sections, p);
    const auto &s = find(after, "pm_radio1_ap");
    EXPECT_EQ(s.options.at("ssid"), "WLAN-JK-5G");
    EXPECT_EQ(s.options.at("encryption"), "sae-mixed");
    EXPECT_EQ(s.options.at("key"), "fronthaul-key");
    EXPECT_EQ(s.options.at("ieee80211k"), "1");
    EXPECT_EQ(s.options.at("bss_transition"), "1");
    EXPECT_EQ(s.options.at("multi_ap"), "2");
    EXPECT_EQ(s.options.count("hidden"), 0u);
    // The interface name stays, so prplMesh keeps finding its radio.
    EXPECT_EQ(s.options.at("ifname"), "pm-radio1-ap");
}

TEST(wifi_persist, backhaul_gets_a_new_section)
{
    std::vector<sSection> sections = {placeholder("radio1")};
    auto p = plan("radio1", sections, {fronthaul("WLAN-JK-5G"), backhaul()}, "lan");
    ASSERT_EQ(p.add.size(), 1u);
    EXPECT_EQ(p.add[0], "pm_radio1_0");
    auto after    = apply(sections, p);
    const auto &b = find(after, "pm_radio1_0");
    EXPECT_EQ(b.options.at("ssid"), "WLAN-JK-BH");
    EXPECT_EQ(b.options.at("encryption"), "psk2+ccmp");
    EXPECT_EQ(b.options.at("multi_ap"), "1");
    EXPECT_EQ(b.options.at("wds"), "1");
    EXPECT_EQ(b.options.at("hidden"), "1");
    EXPECT_EQ(b.options.at("network"), "lan");
    EXPECT_EQ(b.options.at("prplmesh"), "1");
}

TEST(wifi_persist, fronthaul_hands_out_the_backhaul_for_further_extenders)
{
    std::vector<sSection> sections = {placeholder("radio1")};
    auto after = apply(sections, plan("radio1", sections, {fronthaul("WLAN-JK-5G"), backhaul()}, "lan"));
    const auto &f = find(after, "pm_radio1_ap");
    EXPECT_EQ(f.options.at("multi_ap_backhaul_ssid"), "WLAN-JK-BH");
    EXPECT_EQ(f.options.at("multi_ap_backhaul_key"), "backhaul-key");
    EXPECT_EQ(f.options.at("wps_pushbutton"), "1");
}

TEST(wifi_persist, same_configuration_again_changes_nothing)
{
    // Every onboarding sends the M2 again: no WiFi reload unless it changed.
    std::vector<sSection> sections = {placeholder("radio1")};
    std::vector<sBss> networks     = {fronthaul("WLAN-JK-5G"), backhaul()};
    auto after                     = apply(sections, plan("radio1", sections, networks, "lan"));
    auto again                     = plan("radio1", after, networks, "lan");
    EXPECT_FALSE(again.changed());
}

TEST(wifi_persist, changed_password_is_applied)
{
    std::vector<sSection> sections = {placeholder("radio1")};
    auto after = apply(sections, plan("radio1", sections, {fronthaul("WLAN-JK-5G")}, "lan"));
    auto net   = fronthaul("WLAN-JK-5G");
    net.key    = "new-key";
    auto p     = plan("radio1", after, {net}, "lan");
    ASSERT_TRUE(p.changed());
    ASSERT_EQ(p.set.size(), 1u);
    EXPECT_EQ(p.set.at("pm_radio1_ap").at("key"), "new-key");
    EXPECT_EQ(p.set.at("pm_radio1_ap").size(), 1u);
}

TEST(wifi_persist, users_other_networks_are_untouched)
{
    sSection guest = {"guest",
                      {{"device", "radio1"},
                       {"mode", "ap"},
                       {"network", "guest"},
                       {"ssid", "Guest"},
                       {"encryption", "psk2"}}};
    std::vector<sSection> sections = {placeholder("radio1"), guest};
    auto p = plan("radio1", sections, {fronthaul("WLAN-JK-5G"), backhaul()}, "lan");
    EXPECT_EQ(p.set.count("guest"), 0u);
}

TEST(wifi_persist, a_section_with_the_same_ssid_is_reused)
{
    // E.g. the user created the network by hand before joining the mesh.
    sSection own = {"default_radio1",
                    {{"device", "radio1"},
                     {"mode", "ap"},
                     {"network", "lan"},
                     {"ssid", "WLAN-JK-5G"},
                     {"encryption", "psk2"},
                     {"key", "old"}}};
    std::vector<sSection> sections = {own, placeholder("radio1")};
    auto after = apply(sections, plan("radio1", sections, {fronthaul("WLAN-JK-5G")}, "lan"));
    EXPECT_EQ(find(after, "default_radio1").options.at("key"), "fronthaul-key");
    EXPECT_EQ(find(after, "default_radio1").options.at("prplmesh"), "1");
    // The unused placeholder is disabled, not deleted.
    EXPECT_EQ(find(after, "pm_radio1_ap").options.at("disabled"), "1");
}

TEST(wifi_persist, network_removed_by_the_controller_is_disabled)
{
    std::vector<sSection> sections = {placeholder("radio1")};
    auto after = apply(sections, plan("radio1", sections, {fronthaul("WLAN-JK-5G"), backhaul()}, "lan"));
    // The controller now only sends the fronthaul network.
    auto p      = plan("radio1", after, {fronthaul("WLAN-JK-5G")}, "lan");
    auto final_ = apply(after, p);
    EXPECT_EQ(find(final_, "pm_radio1_0").options.at("disabled"), "1");
    EXPECT_EQ(find(final_, "pm_radio1_ap").options.count("disabled"), 0u);
    // Without a backhaul, no credentials are handed out.
    EXPECT_EQ(find(final_, "pm_radio1_ap").options.count("wps_pushbutton"), 0u);
}

TEST(wifi_persist, teardown_disables_the_radio_networks)
{
    std::vector<sSection> sections = {placeholder("radio1")};
    auto after = apply(sections, plan("radio1", sections, {fronthaul("WLAN-JK-5G")}, "lan"));
    sBss teardown;
    teardown.teardown = true;
    auto final_       = apply(after, plan("radio1", after, {teardown}, "lan"));
    EXPECT_EQ(find(final_, "pm_radio1_ap").options.at("disabled"), "1");
}

TEST(wifi_persist, other_radios_are_untouched)
{
    std::vector<sSection> sections = {placeholder("radio0"), placeholder("radio1")};
    auto p = plan("radio1", sections, {fronthaul("WLAN-JK-5G")}, "lan");
    EXPECT_EQ(p.set.count("pm_radio0_ap"), 0u);
}

TEST(wifi_persist, backhaul_station_is_untouched)
{
    sSection bsta = {"pm_bsta",
                     {{"device", "radio1"},
                      {"mode", "sta"},
                      {"multi_ap", "1"},
                      {"ssid", "WLAN-JK-BH"},
                      {"prplmesh", "1"}}};
    std::vector<sSection> sections = {placeholder("radio1"), bsta};
    auto p = plan("radio1", sections, {fronthaul("WLAN-JK-5G"), backhaul()}, "lan");
    EXPECT_EQ(p.set.count("pm_bsta"), 0u);
}

TEST(wifi_persist, new_section_names_do_not_clash)
{
    std::vector<sSection> sections = {placeholder("radio1"), {"pm_radio1_0", {{"device", "radio0"}, {"mode", "ap"}}}};
    auto p = plan("radio1", sections, {fronthaul("WLAN-JK-5G"), backhaul()}, "lan");
    ASSERT_EQ(p.add.size(), 1u);
    EXPECT_EQ(p.add[0], "pm_radio1_1");
}

TEST(wifi_persist_encryption, wsc_types_to_uci)
{
    EXPECT_EQ(uci_encryption(WPA2PSK | SAE, AES), "sae-mixed");
    EXPECT_EQ(uci_encryption(SAE, AES), "sae");
    EXPECT_EQ(uci_encryption(WPA2PSK, AES), "psk2+ccmp");
    EXPECT_EQ(uci_encryption(WPA2PSK | 0x0002, AES | 0x0004), "psk-mixed+tkip+ccmp");
    EXPECT_EQ(uci_encryption(0x0001, 0x0001), "none");
}

TEST(wifi_persist_encryption, open_network_has_no_key)
{
    std::vector<sSection> sections = {placeholder("radio1")};
    sBss open;
    open.ssid       = "Open";
    open.key        = "ignored";
    open.auth       = 0x0001;
    open.encryption = 0x0001;
    open.fronthaul  = true;
    auto after      = apply(sections, plan("radio1", sections, {open}, "lan"));
    EXPECT_EQ(find(after, "pm_radio1_ap").options.at("encryption"), "none");
    EXPECT_EQ(find(after, "pm_radio1_ap").options.count("key"), 0u);
}
