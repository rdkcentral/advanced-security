/**
* Copyright 2024 Comcast Cable Communications Management, LLC
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
* http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*
* SPDX-License-Identifier: Apache-2.0
*/

/*
 * Additional L1 tests for source/AdvSecurityDml/cosa_adv_security_dml.c,
 * targeting the "Unsupported parameter" and "value already matches current
 * state" short-circuit branches that repeat across the many
 * <Feature>_RFC_SetParamBoolValue()/<Feature>_RFC_GetParamBoolValue()
 * functions in that file, plus a few additional validate/commit/rollback
 * and unsupported-parameter branches that were not yet exercised by
 * CcspAdvSecurityDmlTest.cpp.
 *
 * These branches need no mock expectations at all (they return before
 * calling into any mocked dependency), so each test only allocates the
 * minimal g_pAdvSecAgent sub-structure it touches.
 */

#include "CcspAdvSecurityMock.h"

typedef void* ANSC_HANDLE;

class CcspAdvSecurityDmlExtraTestFixture : public ::testing::Test {
protected:
    void SetUp() override {
        g_syscfgMock = new SyscfgMock();
        g_securewrapperMock = new SecureWrapperMock();
        g_msgpackMock = new msgpackMock();
        g_usertimeMock = new UserTimeMock();
        g_safecLibMock = new SafecLibMock();
        g_anscMemoryMock = new AnscMemoryMock();
        g_baseapiMock = new BaseAPIMock();
        g_traceMock = new TraceMock();
        g_base64Mock = new base64Mock();
        g_rbusMock = new rbusMock();
        g_cmHALMock = new CmHalMock();
        g_platformHALMock = new PlatformHalMock();
        g_cjsonMock = new cjsonMock();
        g_syseventMock = new SyseventMock();
        g_webconfigFwMock = new webconfigFwMock();
        g_anscWrapperApiMock = new AnscWrapperApiMock();
        g_telemetryMock = new telemetryMock();
        g_pAdvSecAgent = nullptr;
    }

    void TearDown() override {
        delete g_syscfgMock;
        delete g_securewrapperMock;
        delete g_msgpackMock;
        delete g_usertimeMock;
        delete g_safecLibMock;
        delete g_anscMemoryMock;
        delete g_baseapiMock;
        delete g_traceMock;
        delete g_base64Mock;
        delete g_rbusMock;
        delete g_cmHALMock;
        delete g_platformHALMock;
        delete g_cjsonMock;
        delete g_syseventMock;
        delete g_webconfigFwMock;
        delete g_anscWrapperApiMock;
        delete g_telemetryMock;
        g_syscfgMock = nullptr;
        g_securewrapperMock = nullptr;
        g_msgpackMock = nullptr;
        g_usertimeMock = nullptr;
        g_safecLibMock = nullptr;
        g_anscMemoryMock = nullptr;
        g_baseapiMock = nullptr;
        g_traceMock = nullptr;
        g_base64Mock = nullptr;
        g_rbusMock = nullptr;
        g_cmHALMock = nullptr;
        g_platformHALMock = nullptr;
        g_cjsonMock = nullptr;
        g_syseventMock = nullptr;
        g_webconfigFwMock = nullptr;
        g_anscWrapperApiMock = nullptr;
        g_telemetryMock = nullptr;

        if (g_pAdvSecAgent) {
            free(g_pAdvSecAgent->pAdvPC_RFC);
            free(g_pAdvSecAgent->pPrivProt_RFC);
            free(g_pAdvSecAgent->pDFIcmpv6_RFC);
            free(g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC);
            free(g_pAdvSecAgent->pAdvSecOTM_RFC);
            free(g_pAdvSecAgent->pAdvSecUserSpace_RFC);
            free(g_pAdvSecAgent->pAdvNetworkIntelligence_RFC);
            free(g_pAdvSecAgent->pAdvWifiDataCollection_RFC);
            free(g_pAdvSecAgent->pAdvSecAgent_RFC);
            free(g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC);
            free(g_pAdvSecAgent);
        }
        g_pAdvSecAgent = nullptr;
    }
};

/* ---- AdvancedParentalControl_RFC_SetParamBoolValue: lines 2353-2354 (short
 * circuit) and 2367 (unsupported parameter) ---- */

TEST_F(CcspAdvSecurityDmlExtraTestFixture, AdvancedParentalControl_RFC_SetParamBoolValue_SameValue_ReturnsTrueNoOp) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvPC_RFC = (COSA_DATAMODEL_ADVPC_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVPC_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvPC_RFC, nullptr);
    g_pAdvSecAgent->pAdvPC_RFC->bEnable = TRUE;

    BOOL result = AdvancedParentalControl_RFC_SetParamBoolValue(NULL, (char*)"Enable", TRUE);

    EXPECT_TRUE(result);
}

TEST_F(CcspAdvSecurityDmlExtraTestFixture, AdvancedParentalControl_RFC_SetParamBoolValue_UnsupportedParam_ReturnsFalse) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvPC_RFC = (COSA_DATAMODEL_ADVPC_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVPC_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvPC_RFC, nullptr);
    g_pAdvSecAgent->pAdvPC_RFC->bEnable = TRUE;

    BOOL result = AdvancedParentalControl_RFC_SetParamBoolValue(NULL, (char*)"NotAParam", TRUE);

    EXPECT_FALSE(result);
}

/* ---- PrivacyProtection_RFC_SetParamBoolValue: lines 2478-2479, 2492 ---- */

TEST_F(CcspAdvSecurityDmlExtraTestFixture, PrivacyProtection_RFC_SetParamBoolValue_SameValue_ReturnsTrueNoOp) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pPrivProt_RFC = (COSA_DATAMODEL_PRIVACYPROTECTION_RFC *)malloc(sizeof(COSA_DATAMODEL_PRIVACYPROTECTION_RFC));
    ASSERT_NE(g_pAdvSecAgent->pPrivProt_RFC, nullptr);
    g_pAdvSecAgent->pPrivProt_RFC->bEnable = FALSE;

    BOOL result = PrivacyProtection_RFC_SetParamBoolValue(NULL, (char*)"Enable", FALSE);

    EXPECT_TRUE(result);
}

TEST_F(CcspAdvSecurityDmlExtraTestFixture, PrivacyProtection_RFC_SetParamBoolValue_UnsupportedParam_ReturnsFalse) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pPrivProt_RFC = (COSA_DATAMODEL_PRIVACYPROTECTION_RFC *)malloc(sizeof(COSA_DATAMODEL_PRIVACYPROTECTION_RFC));
    ASSERT_NE(g_pAdvSecAgent->pPrivProt_RFC, nullptr);
    g_pAdvSecAgent->pPrivProt_RFC->bEnable = FALSE;

    BOOL result = PrivacyProtection_RFC_SetParamBoolValue(NULL, (char*)"Bogus", TRUE);

    EXPECT_FALSE(result);
}

/* ---- DeviceFingerPrintICMPv6_RFC_SetParamBoolValue: lines 2602-2603, 2615 ---- */

TEST_F(CcspAdvSecurityDmlExtraTestFixture, DeviceFingerPrintICMPv6_RFC_SetParamBoolValue_SameValue_ReturnsTrueNoOp) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pDFIcmpv6_RFC = (COSA_DATAMODEL_DEVICEFINGERPRINTICMPv6_RFC *)malloc(sizeof(COSA_DATAMODEL_DEVICEFINGERPRINTICMPv6_RFC));
    ASSERT_NE(g_pAdvSecAgent->pDFIcmpv6_RFC, nullptr);
    g_pAdvSecAgent->pDFIcmpv6_RFC->bEnable = TRUE;

    BOOL result = DeviceFingerPrintICMPv6_RFC_SetParamBoolValue(NULL, (char*)"Enable", TRUE);

    EXPECT_TRUE(result);
}

TEST_F(CcspAdvSecurityDmlExtraTestFixture, DeviceFingerPrintICMPv6_RFC_SetParamBoolValue_UnsupportedParam_ReturnsFalse) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pDFIcmpv6_RFC = (COSA_DATAMODEL_DEVICEFINGERPRINTICMPv6_RFC *)malloc(sizeof(COSA_DATAMODEL_DEVICEFINGERPRINTICMPv6_RFC));
    ASSERT_NE(g_pAdvSecAgent->pDFIcmpv6_RFC, nullptr);
    g_pAdvSecAgent->pDFIcmpv6_RFC->bEnable = TRUE;

    BOOL result = DeviceFingerPrintICMPv6_RFC_SetParamBoolValue(NULL, (char*)"Bogus", TRUE);

    EXPECT_FALSE(result);
}

/* ---- WS_Discovery_Analysis_RFC_SetParamBoolValue: lines 2725-2726, 2738 ---- */

TEST_F(CcspAdvSecurityDmlExtraTestFixture, WS_Discovery_Analysis_RFC_SetParamBoolValue_SameValue_ReturnsTrueNoOp) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC = (COSA_DATAMODEL_WSDISCOVERYANALYSIS_RFC *)malloc(sizeof(COSA_DATAMODEL_WSDISCOVERYANALYSIS_RFC));
    ASSERT_NE(g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC, nullptr);
    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC->bEnable = FALSE;

    BOOL result = WS_Discovery_Analysis_RFC_SetParamBoolValue(NULL, (char*)"Enable", FALSE);

    EXPECT_TRUE(result);
}

TEST_F(CcspAdvSecurityDmlExtraTestFixture, WS_Discovery_Analysis_RFC_SetParamBoolValue_UnsupportedParam_ReturnsFalse) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC = (COSA_DATAMODEL_WSDISCOVERYANALYSIS_RFC *)malloc(sizeof(COSA_DATAMODEL_WSDISCOVERYANALYSIS_RFC));
    ASSERT_NE(g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC, nullptr);
    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC->bEnable = FALSE;

    BOOL result = WS_Discovery_Analysis_RFC_SetParamBoolValue(NULL, (char*)"Bogus", TRUE);

    EXPECT_FALSE(result);
}

/* ---- AdvancedSecurityOTM_RFC_SetParamBoolValue: lines 2848-2849, 2861 ---- */

TEST_F(CcspAdvSecurityDmlExtraTestFixture, AdvancedSecurityOTM_RFC_SetParamBoolValue_SameValue_ReturnsTrueNoOp) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecOTM_RFC = (COSA_DATAMODEL_ADVSECOTM_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECOTM_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecOTM_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecOTM_RFC->bEnable = TRUE;

    BOOL result = AdvancedSecurityOTM_RFC_SetParamBoolValue(NULL, (char*)"Enable", TRUE);

    EXPECT_TRUE(result);
}

TEST_F(CcspAdvSecurityDmlExtraTestFixture, AdvancedSecurityOTM_RFC_SetParamBoolValue_UnsupportedParam_ReturnsFalse) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecOTM_RFC = (COSA_DATAMODEL_ADVSECOTM_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECOTM_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecOTM_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecOTM_RFC->bEnable = TRUE;

    BOOL result = AdvancedSecurityOTM_RFC_SetParamBoolValue(NULL, (char*)"Bogus", TRUE);

    EXPECT_FALSE(result);
}

/* ---- AdvanceSecurityUserSpace_RFC_SetParamBoolValue: lines 3099-3101 (both
 * interlock-guard branches), 3105-3107 (short circuit) ---- */

TEST_F(CcspAdvSecurityDmlExtraTestFixture, AdvanceSecurityUserSpace_RFC_SetParamBoolValue_WifiDataCollectionDependent_ReturnsFalse) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecUserSpace_RFC = (COSA_DATAMODEL_ADVSECUSERSPACE_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECUSERSPACE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecUserSpace_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecUserSpace_RFC->bEnable = TRUE;
    g_pAdvSecAgent->pAdvWifiDataCollection_RFC = (COSA_DATAMODEL_ADVSECWIFIDATACOLLECTION_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECWIFIDATACOLLECTION_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvWifiDataCollection_RFC, nullptr);
    g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable = TRUE;
    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC = (COSA_DATAMODEL_ADVSECNETWORKINTELLIGENCE_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECNETWORKINTELLIGENCE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvNetworkIntelligence_RFC, nullptr);
    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC->bEnable = FALSE;

    BOOL result = AdvanceSecurityUserSpace_RFC_SetParamBoolValue(NULL, (char*)"Enable", FALSE);

    EXPECT_FALSE(result);
}

TEST_F(CcspAdvSecurityDmlExtraTestFixture, AdvanceSecurityUserSpace_RFC_SetParamBoolValue_NetworkIntelligenceDependent_ReturnsFalse) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecUserSpace_RFC = (COSA_DATAMODEL_ADVSECUSERSPACE_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECUSERSPACE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecUserSpace_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecUserSpace_RFC->bEnable = TRUE;
    g_pAdvSecAgent->pAdvWifiDataCollection_RFC = (COSA_DATAMODEL_ADVSECWIFIDATACOLLECTION_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECWIFIDATACOLLECTION_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvWifiDataCollection_RFC, nullptr);
    g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable = FALSE;
    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC = (COSA_DATAMODEL_ADVSECNETWORKINTELLIGENCE_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECNETWORKINTELLIGENCE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvNetworkIntelligence_RFC, nullptr);
    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC->bEnable = TRUE;

    BOOL result = AdvanceSecurityUserSpace_RFC_SetParamBoolValue(NULL, (char*)"Enable", FALSE);

    EXPECT_FALSE(result);
}

TEST_F(CcspAdvSecurityDmlExtraTestFixture, AdvanceSecurityUserSpace_RFC_SetParamBoolValue_SameValue_ReturnsTrueNoOp) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecUserSpace_RFC = (COSA_DATAMODEL_ADVSECUSERSPACE_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECUSERSPACE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecUserSpace_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecUserSpace_RFC->bEnable = FALSE;
    g_pAdvSecAgent->pAdvWifiDataCollection_RFC = (COSA_DATAMODEL_ADVSECWIFIDATACOLLECTION_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECWIFIDATACOLLECTION_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvWifiDataCollection_RFC, nullptr);
    g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable = FALSE;
    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC = (COSA_DATAMODEL_ADVSECNETWORKINTELLIGENCE_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECNETWORKINTELLIGENCE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvNetworkIntelligence_RFC, nullptr);
    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC->bEnable = FALSE;

    BOOL result = AdvanceSecurityUserSpace_RFC_SetParamBoolValue(NULL, (char*)"Enable", FALSE);

    EXPECT_TRUE(result);
}

TEST_F(CcspAdvSecurityDmlExtraTestFixture, AdvanceSecurityUserSpace_RFC_SetParamBoolValue_DisableRequested_StaysDefaultedTrue_ReturnsFalse) {
    /* Lines 3116-3117, 3120: the DeInit call is commented out in production;
     * disabling (when not already disabled, and neither interlock guard
     * applies) always logs and returns FALSE. */
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecUserSpace_RFC = (COSA_DATAMODEL_ADVSECUSERSPACE_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECUSERSPACE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecUserSpace_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecUserSpace_RFC->bEnable = TRUE;
    g_pAdvSecAgent->pAdvWifiDataCollection_RFC = (COSA_DATAMODEL_ADVSECWIFIDATACOLLECTION_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECWIFIDATACOLLECTION_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvWifiDataCollection_RFC, nullptr);
    g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable = FALSE;
    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC = (COSA_DATAMODEL_ADVSECNETWORKINTELLIGENCE_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECNETWORKINTELLIGENCE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvNetworkIntelligence_RFC, nullptr);
    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC->bEnable = FALSE;

    BOOL result = AdvanceSecurityUserSpace_RFC_SetParamBoolValue(NULL, (char*)"Enable", FALSE);

    EXPECT_FALSE(result);
}

TEST_F(CcspAdvSecurityDmlExtraTestFixture, AdvanceSecurityUserSpace_RFC_SetParamBoolValue_UnsupportedParam_ReturnsFalse) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecUserSpace_RFC = (COSA_DATAMODEL_ADVSECUSERSPACE_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECUSERSPACE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecUserSpace_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecUserSpace_RFC->bEnable = TRUE;
    g_pAdvSecAgent->pAdvWifiDataCollection_RFC = nullptr;
    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC = nullptr;

    BOOL result = AdvanceSecurityUserSpace_RFC_SetParamBoolValue(NULL, (char*)"Bogus", TRUE);

    EXPECT_FALSE(result);
}

/* ---- AdvSecAgent_RFC_SetParamBoolValue: short circuit + unsupported param ---- */

TEST_F(CcspAdvSecurityDmlExtraTestFixture, AdvSecAgent_RFC_SetParamBoolValue_SameValue_ReturnsTrueNoOp) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecAgent_RFC = (COSA_DATAMODEL_ADVSECAGENT_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECAGENT_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecAgent_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecAgent_RFC->bEnable = TRUE;

    BOOL result = AdvSecAgent_RFC_SetParamBoolValue(NULL, (char*)"Enable", TRUE);

    EXPECT_TRUE(result);
}

TEST_F(CcspAdvSecurityDmlExtraTestFixture, AdvSecAgent_RFC_SetParamBoolValue_UnsupportedParam_ReturnsFalse) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecAgent_RFC = (COSA_DATAMODEL_ADVSECAGENT_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECAGENT_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecAgent_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecAgent_RFC->bEnable = TRUE;

    BOOL result = AdvSecAgent_RFC_SetParamBoolValue(NULL, (char*)"Bogus", TRUE);

    EXPECT_FALSE(result);
}

/* ---- AdvSecSafeBrowsing_RFC_SetParamBoolValue: short circuit, UserSpace
 * interlock-disabled branch, and unsupported param ---- */

TEST_F(CcspAdvSecurityDmlExtraTestFixture, AdvSecSafeBrowsing_RFC_SetParamBoolValue_SameValue_ReturnsTrueNoOp) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC = (COSA_DATAMODEL_ADVSECSAFEBROWSING_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECSAFEBROWSING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC->bEnable = TRUE;
    g_pAdvSecAgent->pAdvSecUserSpace_RFC = nullptr;

    BOOL result = AdvSecSafeBrowsing_RFC_SetParamBoolValue(NULL, (char*)"Enable", TRUE);

    EXPECT_TRUE(result);
}

TEST_F(CcspAdvSecurityDmlExtraTestFixture, AdvSecSafeBrowsing_RFC_SetParamBoolValue_UserSpaceNotEnabled_ReturnsFalse) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC = (COSA_DATAMODEL_ADVSECSAFEBROWSING_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECSAFEBROWSING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC->bEnable = FALSE;
    g_pAdvSecAgent->pAdvSecUserSpace_RFC = (COSA_DATAMODEL_ADVSECUSERSPACE_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECUSERSPACE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecUserSpace_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecUserSpace_RFC->bEnable = FALSE;

    BOOL result = AdvSecSafeBrowsing_RFC_SetParamBoolValue(NULL, (char*)"Enable", TRUE);

    EXPECT_FALSE(result);
}

TEST_F(CcspAdvSecurityDmlExtraTestFixture, AdvSecSafeBrowsing_RFC_SetParamBoolValue_UnsupportedParam_ReturnsFalse) {
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC = (COSA_DATAMODEL_ADVSECSAFEBROWSING_RFC *)malloc(sizeof(COSA_DATAMODEL_ADVSECSAFEBROWSING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC->bEnable = TRUE;
    g_pAdvSecAgent->pAdvSecUserSpace_RFC = nullptr;

    BOOL result = AdvSecSafeBrowsing_RFC_SetParamBoolValue(NULL, (char*)"Bogus", TRUE);

    EXPECT_FALSE(result);
}
