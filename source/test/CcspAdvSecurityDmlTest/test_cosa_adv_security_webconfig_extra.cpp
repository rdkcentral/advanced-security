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
 * Additional coverage for cosa_adv_security_webconfig.c.
 *
 * CcspAdvSecurityWebconfigTest.cpp already exercises the success/`SUBDOC_NOT_SUPPORTED`
 * paths of these functions. This file adds the remaining branches: safec_lib failure
 * paths in the blob-version get/set helpers, the strcpy_s failure path in
 * advsec_webconfig_init(), the subdoc-match branches (success/failure/enabled/disabled)
 * of advsec_webconfig_process_request(), the NULL subdoc-blob path, and
 * advsec_webconfig_rollback().
 */

#include "CcspAdvSecurityMock.h"

class CcspAdvSecurityWebconfigExtraTestFixture : public ::testing::Test {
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
        g_pAdvSecAgent = nullptr;
    }
};

/* ---- advsec_webconfig_get_blobversion ---- */

TEST_F(CcspAdvSecurityWebconfigExtraTestFixture, advsec_webconfig_get_blobversion_SprintfFails_ReturnsZero) {
    char subdoc[] = "test";

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(-1));

    uint32_t result = advsec_webconfig_get_blobversion(subdoc);

    EXPECT_EQ(0u, result);
}

/* ---- advsec_webconfig_set_blobversion ---- */

TEST_F(CcspAdvSecurityWebconfigExtraTestFixture, advsec_webconfig_set_blobversion_FirstSprintfFails_ReturnsNegativeOne) {
    char subdoc[] = "test";
    uint32_t version = 1;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(-1));

    int result = advsec_webconfig_set_blobversion(subdoc, version);

    EXPECT_EQ(-1, result);
}

TEST_F(CcspAdvSecurityWebconfigExtraTestFixture, advsec_webconfig_set_blobversion_SecondSprintfFails_ReturnsNegativeOne) {
    char subdoc[] = "test";
    uint32_t version = 1;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .WillOnce(Return(0))
        .WillOnce(Return(-1));

    int result = advsec_webconfig_set_blobversion(subdoc, version);

    EXPECT_EQ(-1, result);
}

TEST_F(CcspAdvSecurityWebconfigExtraTestFixture, advsec_webconfig_set_blobversion_CommitFails_ReturnsNegativeOne) {
    char subdoc[] = "test";
    uint32_t version = 1;

    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(2)
        .WillRepeatedly(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(_, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(1)
        .WillOnce(Return(1));

    int result = advsec_webconfig_set_blobversion(subdoc, version);

    EXPECT_EQ(-1, result);
}

/* ---- advsec_webconfig_init ---- */

TEST_F(CcspAdvSecurityWebconfigExtraTestFixture, advsec_webconfig_init_StrcpyFails_SkipsRegisterSubDocs) {
    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_safecLibMock, _strcpy_s_chk(_, _, _, _))
        .Times(1)
        .WillOnce(Return(ESNULLP));
    EXPECT_CALL(*g_anscMemoryMock, AnscFreeMemoryOrig(_))
        .Times(1);
    EXPECT_CALL(*g_webconfigFwMock, register_sub_docs(_, _, _, _))
        .Times(0);

    advsec_webconfig_init();
}

/* ---- advsec_webconfig_process_request (subdoc-match branches) ---- */

TEST_F(CcspAdvSecurityWebconfigExtraTestFixture, advsec_webconfig_process_request_MatchFingerprintEnabled_SetsEnabledMessage) {
    advsecurityparam_t feature = {};
    advsecuritydoc_t advsec;
    advsec.param = &feature;
    advsec.subdoc_name = strdup(ADVSEC_WEBCONFIG_SUBDOC_NAME);
    advsec.param->fingerprint_enable = true;
    advsec.param->softflowd_enable = true;
    advsec.param->safebrowsing_enable = true;
    advsec.param->parental_control_activate = true;
    advsec.param->privacy_protection_activate = true;

    int comparisonResult = 0; /* subdoc matches */

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSec = (COSA_DATAMODEL_ADVSEC *)malloc(sizeof(COSA_DATAMODEL_ADVSEC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSec, nullptr);
    g_pAdvSecAgent->pAdvSec->pSoftFlowd = (COSA_DATAMODEL_SOFTFLOWD *)malloc(sizeof(COSA_DATAMODEL_SOFTFLOWD));
    ASSERT_NE(g_pAdvSecAgent->pAdvSec->pSoftFlowd, nullptr);
    g_pAdvSecAgent->pAdvSec->pSafeBrows = (COSA_DATAMODEL_SB *)malloc(sizeof(COSA_DATAMODEL_SB));
    ASSERT_NE(g_pAdvSecAgent->pAdvSec->pSafeBrows, nullptr);
    g_pAdvSecAgent->pAdvPC = (COSA_DATAMODEL_ADVPARENTALCONTROL *)malloc(sizeof(COSA_DATAMODEL_ADVPARENTALCONTROL));
    ASSERT_NE(g_pAdvSecAgent->pAdvPC, nullptr);
    g_pAdvSecAgent->pPrivProt = (COSA_DATAMODEL_PRIVACYPROTECTION *)malloc(sizeof(COSA_DATAMODEL_PRIVACYPROTECTION));
    ASSERT_NE(g_pAdvSecAgent->pPrivProt, nullptr);

    g_pAdvSecAgent->bEnable = TRUE;
    g_pAdvSecAgent->pAdvSec->pSafeBrows->bEnable = TRUE;
    g_pAdvSecAgent->pAdvSec->pSoftFlowd->bEnable = TRUE;
    g_pAdvSecAgent->pAdvPC->bEnable = TRUE;
    g_pAdvSecAgent->pPrivProt->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_safecLibMock, _strcmp_s_chk(_, _, _, _, _, _))
        .Times(1)
        .WillOnce(DoAll(SetArgPointee<3>(comparisonResult), Return(EOK)));
    EXPECT_CALL(*g_securewrapperMock, v_secure_system(HasSubstr("/usr/ccsp/advsec/start_adv_security.sh -configure_features &"), _))
        .Times(1)
        .WillOnce(Return(0));

    pErr result = advsec_webconfig_process_request(&advsec);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->ErrorCode, BLOB_EXEC_SUCCESS);
    EXPECT_STREQ(result->ErrorMsg, "enabled");

    free(result);
    free(g_pAdvSecAgent->pAdvSec->pSafeBrows);
    free(g_pAdvSecAgent->pAdvSec->pSoftFlowd);
    free(g_pAdvSecAgent->pAdvSec);
    free(g_pAdvSecAgent->pAdvPC);
    free(g_pAdvSecAgent->pPrivProt);
    free(g_pAdvSecAgent);
    g_pAdvSecAgent = nullptr;
    free(advsec.subdoc_name);
}

TEST_F(CcspAdvSecurityWebconfigExtraTestFixture, advsec_webconfig_process_request_MatchFingerprintDisabled_SetsDisabledMessage) {
    advsecurityparam_t feature = {};
    advsecuritydoc_t advsec;
    advsec.param = &feature;
    advsec.subdoc_name = strdup(ADVSEC_WEBCONFIG_SUBDOC_NAME);
    advsec.param->fingerprint_enable = false;
    advsec.param->softflowd_enable = false;
    advsec.param->safebrowsing_enable = false;
    advsec.param->parental_control_activate = false;
    advsec.param->privacy_protection_activate = false;

    int comparisonResult = 0; /* subdoc matches */

    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pAdvSec = (COSA_DATAMODEL_ADVSEC *)malloc(sizeof(COSA_DATAMODEL_ADVSEC));
    ASSERT_NE(g_pAdvSecAgent->pAdvSec, nullptr);
    g_pAdvSecAgent->pAdvSec->pSoftFlowd = (COSA_DATAMODEL_SOFTFLOWD *)malloc(sizeof(COSA_DATAMODEL_SOFTFLOWD));
    ASSERT_NE(g_pAdvSecAgent->pAdvSec->pSoftFlowd, nullptr);
    g_pAdvSecAgent->pAdvSec->pSafeBrows = (COSA_DATAMODEL_SB *)malloc(sizeof(COSA_DATAMODEL_SB));
    ASSERT_NE(g_pAdvSecAgent->pAdvSec->pSafeBrows, nullptr);
    g_pAdvSecAgent->pAdvPC = (COSA_DATAMODEL_ADVPARENTALCONTROL *)malloc(sizeof(COSA_DATAMODEL_ADVPARENTALCONTROL));
    ASSERT_NE(g_pAdvSecAgent->pAdvPC, nullptr);
    g_pAdvSecAgent->pPrivProt = (COSA_DATAMODEL_PRIVACYPROTECTION *)malloc(sizeof(COSA_DATAMODEL_PRIVACYPROTECTION));
    ASSERT_NE(g_pAdvSecAgent->pPrivProt, nullptr);

    /* Agent currently enabled for every sub-feature; feature flags all request
     * disable, so advsec_webconfig_handle_blob() takes the fingerprint-mismatch
     * branch and calls CosaAdvSecDeInit(), which performs 5 syscfg writes. */
    g_pAdvSecAgent->bEnable = TRUE;
    g_pAdvSecAgent->pAdvSec->pSafeBrows->bEnable = TRUE;
    g_pAdvSecAgent->pAdvSec->pSoftFlowd->bEnable = TRUE;
    g_pAdvSecAgent->pAdvPC->bEnable = TRUE;
    g_pAdvSecAgent->pPrivProt->bEnable = TRUE;

    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_safecLibMock, _strcmp_s_chk(_, _, _, _, _, _))
        .Times(1)
        .WillOnce(DoAll(SetArgPointee<3>(comparisonResult), Return(EOK)));
    EXPECT_CALL(*g_syscfgMock, syscfg_set_nns(_, _))
        .Times(5)
        .WillRepeatedly(Return(0));
    EXPECT_CALL(*g_syscfgMock, syscfg_commit())
        .Times(5)
        .WillRepeatedly(Return(0));
    EXPECT_CALL(*g_safecLibMock, _sprintf_s_chk(_, _, _, _))
        .Times(5)
        .WillRepeatedly(Return(0));

    pErr result = advsec_webconfig_process_request(&advsec);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->ErrorCode, BLOB_EXEC_SUCCESS);
    EXPECT_STREQ(result->ErrorMsg, "disabled");

    free(result);
    free(g_pAdvSecAgent->pAdvSec->pSafeBrows);
    free(g_pAdvSecAgent->pAdvSec->pSoftFlowd);
    free(g_pAdvSecAgent->pAdvSec);
    free(g_pAdvSecAgent->pAdvPC);
    free(g_pAdvSecAgent->pPrivProt);
    free(g_pAdvSecAgent);
    g_pAdvSecAgent = nullptr;
    free(advsec.subdoc_name);
}

TEST_F(CcspAdvSecurityWebconfigExtraTestFixture, advsec_webconfig_process_request_HandleBlobFails_SetsErrorCode) {
    advsecurityparam_t feature = {};
    advsecuritydoc_t advsec;
    advsec.param = &feature;
    advsec.subdoc_name = strdup(ADVSEC_WEBCONFIG_SUBDOC_NAME);
    advsec.param->fingerprint_enable = false;

    int comparisonResult = 0; /* subdoc matches */

    /* feature->fingerprint_enable == agent->bEnable (both FALSE) and !bEnable
     * is true, so advsec_webconfig_handle_blob() returns ADVSEC_FAILURE
     * immediately, before touching any sub-structures. */
    g_pAdvSecAgent = (COSA_DATAMODEL_AGENT *)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->bEnable = FALSE;

    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_safecLibMock, _strcmp_s_chk(_, _, _, _, _, _))
        .Times(1)
        .WillOnce(DoAll(SetArgPointee<3>(comparisonResult), Return(EOK)));

    pErr result = advsec_webconfig_process_request(&advsec);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->ErrorCode, ADVSEC_FAILURE);
    EXPECT_NE(result->ErrorCode, BLOB_EXEC_SUCCESS);

    free(result);
    free(g_pAdvSecAgent);
    g_pAdvSecAgent = nullptr;
    free(advsec.subdoc_name);
}

TEST_F(CcspAdvSecurityWebconfigExtraTestFixture, advsec_webconfig_process_request_NullAdvsecPointer_SetsNullBlobErrorCode) {
    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));

    pErr result = advsec_webconfig_process_request(NULL);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->ErrorCode, NULL_BLOB_EXEC_POINTER);

    free(result);
}

/* ---- advsec_webconfig_rollback ---- */

TEST_F(CcspAdvSecurityWebconfigExtraTestFixture, advsec_webconfig_rollback_AlwaysReturnsZero) {
    int result = advsec_webconfig_rollback();

    EXPECT_EQ(0, result);
}
