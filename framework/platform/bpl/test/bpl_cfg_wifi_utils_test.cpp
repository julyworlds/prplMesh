/* SPDX-License-Identifier: BSD-2-Clause-Patent */

#include "../cfg/uci/bpl_cfg_wifi_utils.h"

#include <gtest/gtest.h>

using namespace beerocks::bpl::wifi_cfg_utils;

TEST(BplCfgWifiUtils, MapsStockOpenWrtSecurityModes)
{
    EXPECT_EQ(WSC::eWscAuth::WSC_AUTH_WPA2PSK, authentication_from_uci("psk2"));
    EXPECT_EQ(WSC::eWscAuth::WSC_AUTH_SAE, authentication_from_uci("sae"));
    const auto transition = authentication_from_uci("sae-mixed");
    EXPECT_NE(0, static_cast<uint16_t>(transition) & WSC::eWscAuth::WSC_AUTH_WPA2PSK);
    EXPECT_NE(0, static_cast<uint16_t>(transition) & WSC::eWscAuth::WSC_AUTH_SAE);
    EXPECT_EQ(WSC::eWscEncr::WSC_ENCR_AES, encryption_from_uci("sae-mixed"));
}

TEST(BplCfgWifiUtils, MapsSecurityBackToUci)
{
    const auto transition =
        static_cast<WSC::eWscAuth>(WSC::eWscAuth::WSC_AUTH_WPA2PSK | WSC::eWscAuth::WSC_AUTH_SAE);
    EXPECT_EQ("psk2+aes",
              encryption_to_uci(WSC::eWscAuth::WSC_AUTH_WPA2PSK, WSC::eWscEncr::WSC_ENCR_AES));
    EXPECT_EQ("sae", encryption_to_uci(WSC::eWscAuth::WSC_AUTH_SAE, WSC::eWscEncr::WSC_ENCR_AES));
    EXPECT_EQ("sae-mixed", encryption_to_uci(transition, WSC::eWscEncr::WSC_ENCR_AES));
}

TEST(BplCfgWifiUtils, MergesTwoFourFiveAndSixGhzOperatingClasses)
{
    std::list<uint8_t> classes;
    EXPECT_TRUE(append_operating_classes("2g", classes));
    EXPECT_TRUE(append_operating_classes("5g", classes));
    EXPECT_TRUE(append_operating_classes("6g", classes));
    EXPECT_NE(classes.end(), std::find(classes.begin(), classes.end(), 81));
    EXPECT_NE(classes.end(), std::find(classes.begin(), classes.end(), 115));
    EXPECT_NE(classes.end(), std::find(classes.begin(), classes.end(), 131));

    const auto before = classes;
    EXPECT_FALSE(append_operating_classes("invalid-band", classes));
    EXPECT_EQ(before, classes);
}

TEST(BplCfgWifiUtils, ParsesExplicitBooleansWithSafeDefault)
{
    EXPECT_TRUE(parse_bool("yes", false));
    EXPECT_FALSE(parse_bool("off", true));
    EXPECT_TRUE(parse_bool("invalid", true));
}

TEST(BplCfgWifiUtils, SelectsOnlyAnUnambiguousWirelessSection)
{
    const std::vector<std::string> none;
    const std::vector<std::string> one{"default_radio0"};
    const std::vector<std::string> two{"default_radio0", "guest_radio0"};
    std::string selected;

    EXPECT_FALSE(select_unique_wireless_section(none, selected));
    EXPECT_TRUE(selected.empty());

    EXPECT_TRUE(select_unique_wireless_section(one, selected));
    EXPECT_EQ("default_radio0", selected);

    EXPECT_FALSE(select_unique_wireless_section(two, selected));
    EXPECT_TRUE(selected.empty());
}
