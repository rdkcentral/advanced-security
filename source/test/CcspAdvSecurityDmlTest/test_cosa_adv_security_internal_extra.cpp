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
 * New coverage for source/AdvSecurityDml/cosa_adv_security_internal.c.
 *
 * This file targets the dense family of near-identical "<Feature>Init" /
 * "<Feature>DeInit" RFC enable/disable functions (lines ~3564-4341 and the
 * Raptr pair at ~4400-4429). Each such function:
 *   1. Persists the RFC flag via CosaSetSysCfgUlong() (sprintf_s + syscfg_set
 *      + syscfg_commit). If the syscfg_set step fails, the function returns
 *      ANSC_STATUS_FAILURE immediately without touching bEnable or invoking
 *      v_secure_system() - this is the "SyscfgSetFails" branch below.
 *   2. Sets g_pAdvSecAgent->p<Feature>_RFC->bEnable.
 *   3. (Most, but not Raptr/UserSpace) shells out via v_secure_system() to
 *      start_adv_security.sh with an -enableXXX/-disableXXX flag, and logs an
 *      error if WIFEXITED()/WEXITSTATUS() indicate failure - this is the
 *      "SecureSystemFails" branch below. The function still returns
 *      ANSC_STATUS_SUCCESS in that case because the shell-out result does not
 *      affect returnStatus.
 *
 * For CosaAdvSecSATEInit/DeInit, CosaAdvSecTCPTrackerFilterDevicesInit/DeInit,
 * CosaAdvSecDoHBlockingInit/DeInit and CosaAdvSecDNSECHBlockingInit/DeInit no
 * prior tests existed at all, so both the happy path and both failure
 * branches are covered here.
 */

#include "CcspAdvSecurityMock.h"

class CcspAdvSecurityInternalExtraTestFixture : public ::testing::Test {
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
    }
};

using ::testing::_;
using ::testing::Return;
using ::testing::StrEq;
using ::testing::HasSubstr;


TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvDFIcmpv6Init_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_DFICMPv6RFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pDFIcmpv6_RFC = (PCOSA_DATAMODEL_DEVICEFINGERPRINTICMPv6_RFC)malloc(sizeof(COSA_DATAMODEL_DEVICEFINGERPRINTICMPv6_RFC));
    ASSERT_NE(g_pAdvSecAgent->pDFIcmpv6_RFC, nullptr);
    g_pAdvSecAgent->pDFIcmpv6_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvDFIcmpv6Init(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pDFIcmpv6_RFC->bEnable);

    free(g_pAdvSecAgent->pDFIcmpv6_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvDFIcmpv6Init_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_DFICMPv6RFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pDFIcmpv6_RFC = (PCOSA_DATAMODEL_DEVICEFINGERPRINTICMPv6_RFC)malloc(sizeof(COSA_DATAMODEL_DEVICEFINGERPRINTICMPv6_RFC));
    ASSERT_NE(g_pAdvSecAgent->pDFIcmpv6_RFC, nullptr);
    g_pAdvSecAgent->pDFIcmpv6_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableICMP6 &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvDFIcmpv6Init(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pDFIcmpv6_RFC->bEnable);

    free(g_pAdvSecAgent->pDFIcmpv6_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvDFIcmpv6DeInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_DFICMPv6RFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pDFIcmpv6_RFC = (PCOSA_DATAMODEL_DEVICEFINGERPRINTICMPv6_RFC)malloc(sizeof(COSA_DATAMODEL_DEVICEFINGERPRINTICMPv6_RFC));
    ASSERT_NE(g_pAdvSecAgent->pDFIcmpv6_RFC, nullptr);
    g_pAdvSecAgent->pDFIcmpv6_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvDFIcmpv6DeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pDFIcmpv6_RFC->bEnable);

    free(g_pAdvSecAgent->pDFIcmpv6_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvDFIcmpv6DeInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_DFICMPv6RFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pDFIcmpv6_RFC = (PCOSA_DATAMODEL_DEVICEFINGERPRINTICMPv6_RFC)malloc(sizeof(COSA_DATAMODEL_DEVICEFINGERPRINTICMPv6_RFC));
    ASSERT_NE(g_pAdvSecAgent->pDFIcmpv6_RFC, nullptr);
    g_pAdvSecAgent->pDFIcmpv6_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableICMP6 &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvDFIcmpv6DeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pDFIcmpv6_RFC->bEnable);

    free(g_pAdvSecAgent->pDFIcmpv6_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaWSDisInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_WSDisAnaRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC = (PCOSA_DATAMODEL_WSDISCOVERYANALYSIS_RFC)malloc(sizeof(COSA_DATAMODEL_WSDISCOVERYANALYSIS_RFC));
    ASSERT_NE(g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC, nullptr);
    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaWSDisInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC->bEnable);

    free(g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaWSDisInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_WSDisAnaRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC = (PCOSA_DATAMODEL_WSDISCOVERYANALYSIS_RFC)malloc(sizeof(COSA_DATAMODEL_WSDISCOVERYANALYSIS_RFC));
    ASSERT_NE(g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC, nullptr);
    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableWSDiscovery &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaWSDisInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC->bEnable);

    free(g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaWSDisDeInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_WSDisAnaRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC = (PCOSA_DATAMODEL_WSDISCOVERYANALYSIS_RFC)malloc(sizeof(COSA_DATAMODEL_WSDISCOVERYANALYSIS_RFC));
    ASSERT_NE(g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC, nullptr);
    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaWSDisDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC->bEnable);

    free(g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaWSDisDeInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_WSDisAnaRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC = (PCOSA_DATAMODEL_WSDISCOVERYANALYSIS_RFC)malloc(sizeof(COSA_DATAMODEL_WSDISCOVERYANALYSIS_RFC));
    ASSERT_NE(g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC, nullptr);
    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableWSDiscovery &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaWSDisDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC->bEnable);

    free(g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecOTMInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_AdvSecOTMRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecOTM_RFC = (PCOSA_DATAMODEL_ADVSECOTM_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECOTM_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecOTM_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecOTM_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecOTMInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecOTM_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecOTM_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecOTMInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_AdvSecOTMRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecOTM_RFC = (PCOSA_DATAMODEL_ADVSECOTM_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECOTM_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecOTM_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecOTM_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableOTM &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecOTMInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecOTM_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecOTM_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecOTMDeInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_AdvSecOTMRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecOTM_RFC = (PCOSA_DATAMODEL_ADVSECOTM_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECOTM_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecOTM_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecOTM_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecOTMDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecOTM_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecOTM_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecOTMDeInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_AdvSecOTMRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecOTM_RFC = (PCOSA_DATAMODEL_ADVSECOTM_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECOTM_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecOTM_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecOTM_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableOTM &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecOTMDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecOTM_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecOTM_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecAgentInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_AdvSecAgentRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecAgent_RFC = (PCOSA_DATAMODEL_ADVSECAGENT_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECAGENT_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecAgent_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecAgent_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecAgentInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecAgent_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecAgent_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecAgentInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_AdvSecAgentRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecAgent_RFC = (PCOSA_DATAMODEL_ADVSECAGENT_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECAGENT_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecAgent_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecAgent_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableAGT &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecAgentInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecAgent_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecAgent_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecAgentDeInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_AdvSecAgentRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecAgent_RFC = (PCOSA_DATAMODEL_ADVSECAGENT_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECAGENT_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecAgent_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecAgent_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecAgentDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecAgent_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecAgent_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecAgentDeInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_AdvSecAgentRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecAgent_RFC = (PCOSA_DATAMODEL_ADVSECAGENT_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECAGENT_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecAgent_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecAgent_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableAGT &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecAgentDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecAgent_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecAgent_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecSafeBrowsingInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_AdvSecSafeBrowsingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC = (PCOSA_DATAMODEL_ADVSECSAFEBROWSING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECSAFEBROWSING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecSafeBrowsingInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecSafeBrowsingInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_AdvSecSafeBrowsingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC = (PCOSA_DATAMODEL_ADVSECSAFEBROWSING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECSAFEBROWSING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableSBRule &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecSafeBrowsingInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecSafeBrowsingDeInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_AdvSecSafeBrowsingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC = (PCOSA_DATAMODEL_ADVSECSAFEBROWSING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECSAFEBROWSING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecSafeBrowsingDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecSafeBrowsingDeInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_AdvSecSafeBrowsingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC = (PCOSA_DATAMODEL_ADVSECSAFEBROWSING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECSAFEBROWSING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableSBRule &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecSafeBrowsingDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecCujoTelemetryWiFiFPInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_AdvSecCujoTelemetryWiFiFPRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTELEMETRYWIFIFP_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECCUJOTELEMETRYWIFIFP_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecCujoTelemetryWiFiFPInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecCujoTelemetryWiFiFPInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_AdvSecCujoTelemetryWiFiFPRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTELEMETRYWIFIFP_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECCUJOTELEMETRYWIFIFP_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableCTW &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecCujoTelemetryWiFiFPInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecCujoTelemetryWiFiFPDeInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_AdvSecCujoTelemetryWiFiFPRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTELEMETRYWIFIFP_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECCUJOTELEMETRYWIFIFP_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecCujoTelemetryWiFiFPDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecCujoTelemetryWiFiFPDeInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_AdvSecCujoTelemetryWiFiFPRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTELEMETRYWIFIFP_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECCUJOTELEMETRYWIFIFP_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableCTW &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecCujoTelemetryWiFiFPDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecCujoTracerInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_AdvSecCujoTracerRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTracer_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTRACER_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECCUJOTRACER_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecCujoTracer_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTracer_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecCujoTracerInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecCujoTracer_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecCujoTracer_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecCujoTracerInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_AdvSecCujoTracerRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTracer_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTRACER_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECCUJOTRACER_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecCujoTracer_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTracer_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableCT &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecCujoTracerInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecCujoTracer_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecCujoTracer_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecCujoTracerDeInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_AdvSecCujoTracerRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTracer_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTRACER_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECCUJOTRACER_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecCujoTracer_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTracer_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecCujoTracerDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecCujoTracer_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecCujoTracer_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecCujoTracerDeInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_AdvSecCujoTracerRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTracer_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTRACER_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECCUJOTRACER_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecCujoTracer_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTracer_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableCT &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecCujoTracerDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecCujoTracer_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecCujoTracer_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecCujoTelemetryInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_AdvSecCujoTelemetryRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTELEMETRY_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECCUJOTELEMETRY_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecCujoTelemetryInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecCujoTelemetryInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_AdvSecCujoTelemetryRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTELEMETRY_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECCUJOTELEMETRY_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableCTD &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecCujoTelemetryInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecCujoTelemetryDeInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_AdvSecCujoTelemetryRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTELEMETRY_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECCUJOTELEMETRY_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecCujoTelemetryDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecCujoTelemetryDeInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_AdvSecCujoTelemetryRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTELEMETRY_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECCUJOTELEMETRY_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    /* 256 == exit status with WEXITSTATUS()==1, WIFEXITED()==true: exercises
     * the "enable/disable failed rc = %d" error-log branch while the
     * function itself still returns ANSC_STATUS_SUCCESS. */
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableCTD &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecCujoTelemetryDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecSATEInit_Success)
{
    const char *key = "Adv_SATERFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecSATE_RFC = (PCOSA_DATAMODEL_ADVSECSATE_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECSATE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecSATE_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableSATE &"), _))
        .Times(1)
        .WillOnce(Return(0));

    ANSC_STATUS status = CosaAdvSecSATEInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecSATE_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecSATEInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_SATERFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecSATE_RFC = (PCOSA_DATAMODEL_ADVSECSATE_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECSATE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecSATE_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecSATEInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecSATE_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecSATEInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_SATERFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecSATE_RFC = (PCOSA_DATAMODEL_ADVSECSATE_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECSATE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecSATE_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableSATE &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecSATEInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecSATE_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecSATEDeInit_Success)
{
    const char *key = "Adv_SATERFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecSATE_RFC = (PCOSA_DATAMODEL_ADVSECSATE_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECSATE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecSATE_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableSATE &"), _))
        .Times(1)
        .WillOnce(Return(0));

    ANSC_STATUS status = CosaAdvSecSATEDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecSATE_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecSATEDeInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_SATERFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecSATE_RFC = (PCOSA_DATAMODEL_ADVSECSATE_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECSATE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecSATE_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecSATEDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecSATE_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecSATEDeInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_SATERFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecSATE_RFC = (PCOSA_DATAMODEL_ADVSECSATE_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECSATE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecSATE_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableSATE &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecSATEDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecSATE_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecTCPTrackerFilterDevicesInit_Success)
{
    const char *key = "Adv_TCPTrackerFilterDevicesRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC = (PCOSA_DATAMODEL_ADVSECTCPTRACKERFILTERDEVICES_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECTCPTRACKERFILTERDEVICES_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableTCPTrackerFilterDevices &"), _))
        .Times(1)
        .WillOnce(Return(0));

    ANSC_STATUS status = CosaAdvSecTCPTrackerFilterDevicesInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecTCPTrackerFilterDevicesInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_TCPTrackerFilterDevicesRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC = (PCOSA_DATAMODEL_ADVSECTCPTRACKERFILTERDEVICES_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECTCPTRACKERFILTERDEVICES_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecTCPTrackerFilterDevicesInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecTCPTrackerFilterDevicesInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_TCPTrackerFilterDevicesRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC = (PCOSA_DATAMODEL_ADVSECTCPTRACKERFILTERDEVICES_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECTCPTRACKERFILTERDEVICES_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableTCPTrackerFilterDevices &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecTCPTrackerFilterDevicesInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecTCPTrackerFilterDevicesDeInit_Success)
{
    const char *key = "Adv_TCPTrackerFilterDevicesRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC = (PCOSA_DATAMODEL_ADVSECTCPTRACKERFILTERDEVICES_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECTCPTRACKERFILTERDEVICES_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableTCPTrackerFilterDevices &"), _))
        .Times(1)
        .WillOnce(Return(0));

    ANSC_STATUS status = CosaAdvSecTCPTrackerFilterDevicesDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecTCPTrackerFilterDevicesDeInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_TCPTrackerFilterDevicesRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC = (PCOSA_DATAMODEL_ADVSECTCPTRACKERFILTERDEVICES_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECTCPTRACKERFILTERDEVICES_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecTCPTrackerFilterDevicesDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecTCPTrackerFilterDevicesDeInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_TCPTrackerFilterDevicesRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC = (PCOSA_DATAMODEL_ADVSECTCPTRACKERFILTERDEVICES_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECTCPTRACKERFILTERDEVICES_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableTCPTrackerFilterDevices &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecTCPTrackerFilterDevicesDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecDoHBlockingInit_Success)
{
    const char *key = "Adv_DoHBlockingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC = (PCOSA_DATAMODEL_ADVSECDOHBLOCKING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECDOHBLOCKING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecDoHBlocking_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableDoHBlocking &"), _))
        .Times(1)
        .WillOnce(Return(0));

    ANSC_STATUS status = CosaAdvSecDoHBlockingInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecDoHBlocking_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecDoHBlockingInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_DoHBlockingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC = (PCOSA_DATAMODEL_ADVSECDOHBLOCKING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECDOHBLOCKING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecDoHBlocking_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecDoHBlockingInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecDoHBlocking_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecDoHBlockingInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_DoHBlockingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC = (PCOSA_DATAMODEL_ADVSECDOHBLOCKING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECDOHBLOCKING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecDoHBlocking_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableDoHBlocking &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecDoHBlockingInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecDoHBlocking_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecDoHBlockingDeInit_Success)
{
    const char *key = "Adv_DoHBlockingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC = (PCOSA_DATAMODEL_ADVSECDOHBLOCKING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECDOHBLOCKING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecDoHBlocking_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableDoHBlocking &"), _))
        .Times(1)
        .WillOnce(Return(0));

    ANSC_STATUS status = CosaAdvSecDoHBlockingDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecDoHBlocking_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecDoHBlockingDeInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_DoHBlockingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC = (PCOSA_DATAMODEL_ADVSECDOHBLOCKING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECDOHBLOCKING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecDoHBlocking_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecDoHBlockingDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecDoHBlocking_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecDoHBlockingDeInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_DoHBlockingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC = (PCOSA_DATAMODEL_ADVSECDOHBLOCKING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECDOHBLOCKING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecDoHBlocking_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableDoHBlocking &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecDoHBlockingDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecDoHBlocking_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecDNSECHBlockingInit_Success)
{
    const char *key = "Adv_DNSECHBlockingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC = (PCOSA_DATAMODEL_ADVSECDNSECHBLOCKING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECDNSECHBLOCKING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableDNSECHBlocking &"), _))
        .Times(1)
        .WillOnce(Return(0));

    ANSC_STATUS status = CosaAdvSecDNSECHBlockingInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecDNSECHBlockingInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_DNSECHBlockingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC = (PCOSA_DATAMODEL_ADVSECDNSECHBLOCKING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECDNSECHBLOCKING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecDNSECHBlockingInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecDNSECHBlockingInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_DNSECHBlockingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC = (PCOSA_DATAMODEL_ADVSECDNSECHBLOCKING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECDNSECHBLOCKING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -enableDNSECHBlocking &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecDNSECHBlockingInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecDNSECHBlockingDeInit_Success)
{
    const char *key = "Adv_DNSECHBlockingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC = (PCOSA_DATAMODEL_ADVSECDNSECHBLOCKING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECDNSECHBLOCKING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableDNSECHBlocking &"), _))
        .Times(1)
        .WillOnce(Return(0));

    ANSC_STATUS status = CosaAdvSecDNSECHBlockingDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecDNSECHBlockingDeInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_DNSECHBlockingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC = (PCOSA_DATAMODEL_ADVSECDNSECHBLOCKING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECDNSECHBLOCKING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecDNSECHBlockingDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecDNSECHBlockingDeInit_SecureSystemFails_StillReturnsSuccess)
{
    const char *key = "Adv_DNSECHBlockingRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC = (PCOSA_DATAMODEL_ADVSECDNSECHBLOCKING_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECDNSECHBLOCKING_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -disableDNSECHBlocking &"), _))
        .Times(1)
        .WillOnce(Return(256));

    ANSC_STATUS status = CosaAdvSecDNSECHBlockingDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_SUCCESS);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC);
    free(g_pAdvSecAgent);
}

/* CosaAdvSecUserSpaceInit only persists the RFC flag via syscfg; it never
 * shells out via v_secure_system (CosaAdvSecUserSpaceDeInit is commented out
 * in production and has no corresponding test target). Only the syscfg_set
 * failure branch is missing coverage; the happy path is already exercised by
 * CcspAdvSecurityInternalTest.cpp's CosaAdvSecUserSpaceInit test. */
TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecUserSpaceInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_AdvSecUserSpaceRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSecUserSpace_RFC = (PCOSA_DATAMODEL_ADVSECUSERSPACE_RFC)malloc(sizeof(COSA_DATAMODEL_ADVSECUSERSPACE_RFC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSecUserSpace_RFC, nullptr);
    g_pAdvSecAgent->pAdvSecUserSpace_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecUserSpaceInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pAdvSecUserSpace_RFC->bEnable);

    free(g_pAdvSecAgent->pAdvSecUserSpace_RFC);
    free(g_pAdvSecAgent);
}

/* CosaAdvSecAgentRaptrInit/DeInit (fixed in Part 1 of this change - see
 * CcspAdvSecurityInternalTest.cpp) only persist the RFC flag via syscfg; they
 * never shell out via v_secure_system. The happy path for both is already
 * covered there; only the syscfg_set failure branch is missing. */
TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecAgentRaptrInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_RaptrRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pRaptr_RFC = (COSA_DATAMODEL_RAPTR_RFC *)malloc(sizeof(COSA_DATAMODEL_RAPTR_RFC));
    ASSERT_NE(g_pAdvSecAgent->pRaptr_RFC, nullptr);
    g_pAdvSecAgent->pRaptr_RFC->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecAgentRaptrInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(FALSE, g_pAdvSecAgent->pRaptr_RFC->bEnable);

    free(g_pAdvSecAgent->pRaptr_RFC);
    free(g_pAdvSecAgent);
}

TEST_F(CcspAdvSecurityInternalExtraTestFixture, CosaAdvSecAgentRaptrDeInit_SyscfgSetFails_ReturnsFailure)
{
    const char *key = "Adv_RaptrRFCEnable";

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pRaptr_RFC = (COSA_DATAMODEL_RAPTR_RFC *)malloc(sizeof(COSA_DATAMODEL_RAPTR_RFC));
    ASSERT_NE(g_pAdvSecAgent->pRaptr_RFC, nullptr);
    g_pAdvSecAgent->pRaptr_RFC->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(StrEq(key), _))
        .Times(1)
        .WillOnce(Return(-1));

    ANSC_STATUS status = CosaAdvSecAgentRaptrDeInit(NULL);

    EXPECT_EQ(status, ANSC_STATUS_FAILURE);
    EXPECT_EQ(TRUE, g_pAdvSecAgent->pRaptr_RFC->bEnable);

    free(g_pAdvSecAgent->pRaptr_RFC);
    free(g_pAdvSecAgent);
}
