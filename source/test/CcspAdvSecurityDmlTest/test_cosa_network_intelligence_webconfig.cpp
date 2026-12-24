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
 * New coverage for cosa_network_intelligence_webconfig.c (0% covered, no prior tests).
 */

#include "CcspAdvSecurityMock.h"

extern "C" {
#include "cosa_network_intelligence_webconfig.h"
#include "networkintelligence_param.h"
}

class CcspNetworkIntelligenceWebconfigTestFixture : public ::testing::Test {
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

/* ---- ni_webconfig_process_request: NULL-pointer short-circuit branches ---- */

TEST_F(CcspNetworkIntelligenceWebconfigTestFixture, ni_webconfig_process_request_NullData_SetsNullBlobErrorCode) {
    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));

    pErr result = ni_webconfig_process_request(NULL);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->ErrorCode, NULL_BLOB_EXEC_POINTER);

    free(result);
}

TEST_F(CcspNetworkIntelligenceWebconfigTestFixture, ni_webconfig_process_request_NullSubdocName_SetsNullBlobErrorCode) {
    networkintelligenceparam_t feature = {};
    networkintelligencedoc_t ni;
    ni.param = &feature;
    ni.subdoc_name = NULL;

    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));

    pErr result = ni_webconfig_process_request(&ni);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->ErrorCode, NULL_BLOB_EXEC_POINTER);

    free(result);
}

TEST_F(CcspNetworkIntelligenceWebconfigTestFixture, ni_webconfig_process_request_NullParam_SetsNullBlobErrorCode) {
    networkintelligencedoc_t ni;
    ni.subdoc_name = strdup(NI_WEBCONFIG_SUBDOC_NAME);
    ni.param = NULL;

    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));

    pErr result = ni_webconfig_process_request(&ni);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->ErrorCode, NULL_BLOB_EXEC_POINTER);

    free(result);
    free(ni.subdoc_name);
}

/* ---- ni_webconfig_process_request: subdoc match / mismatch ---- */

TEST_F(CcspNetworkIntelligenceWebconfigTestFixture, ni_webconfig_process_request_SubdocMismatch_SetsSubdocNotSupported) {
    networkintelligenceparam_t feature = {};
    networkintelligencedoc_t ni;
    ni.param = &feature;
    ni.subdoc_name = strdup(NI_WEBCONFIG_SUBDOC_NAME);

    int comparisonResult = 1; /* mismatch */

    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_safecLibMock, _strcmp_s_chk(_, _, _, _, _, _))
        .Times(1)
        .WillOnce(DoAll(SetArgPointee<3>(comparisonResult), Return(EOK)));

    pErr result = ni_webconfig_process_request(&ni);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->ErrorCode, SUBDOC_NOT_SUPPORTED);

    free(result);
    free(ni.subdoc_name);
}

TEST_F(CcspNetworkIntelligenceWebconfigTestFixture, ni_webconfig_process_request_HandleBlobFails_SetsErrorCode) {
    networkintelligenceparam_t feature = {};
    feature.network_intelligence_activate = true;
    networkintelligencedoc_t ni;
    ni.param = &feature;
    ni.subdoc_name = strdup(NI_WEBCONFIG_SUBDOC_NAME);

    int comparisonResult = 0; /* subdoc matches */

    /* g_pAdvSecAgent == NULL forces ni_webconfig_handle_blob() to return
     * ADVSEC_FAILURE immediately. */
    g_pAdvSecAgent = NULL;

    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_safecLibMock, _strcmp_s_chk(_, _, _, _, _, _))
        .Times(1)
        .WillOnce(DoAll(SetArgPointee<3>(comparisonResult), Return(EOK)));

    pErr result = ni_webconfig_process_request(&ni);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->ErrorCode, ADVSEC_FAILURE);
    EXPECT_NE(result->ErrorCode, BLOB_EXEC_SUCCESS);

    free(result);
    free(ni.subdoc_name);
}

TEST_F(CcspNetworkIntelligenceWebconfigTestFixture, ni_webconfig_process_request_ActivateAlreadySet_SetsActivatedMessage) {
    networkintelligenceparam_t feature = {};
    feature.network_intelligence_activate = true;
    networkintelligencedoc_t ni;
    ni.param = &feature;
    ni.subdoc_name = strdup(NI_WEBCONFIG_SUBDOC_NAME);

    int comparisonResult = 0; /* subdoc matches */

    COSA_DATAMODEL_NETWORKINTELLIGENCE niModel;
    niModel.bActivate = TRUE;
    COSA_DATAMODEL_ADVSECNETWORKINTELLIGENCE_RFC rfcModel;
    rfcModel.bEnable = TRUE;
    rfcModel.uMemoryLimit = 0;

    /* feature->network_intelligence_activate (TRUE) == pNetworkIntelligence->bActivate
     * (TRUE) takes the "already set" fast path in ni_webconfig_handle_blob(),
     * which returns BLOB_EXEC_SUCCESS without touching any other mocks. */
    g_pAdvSecAgent = (PCOSA_DATAMODEL_AGENT)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pNetworkIntelligence = &niModel;
    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC = &rfcModel;

    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_safecLibMock, _strcmp_s_chk(_, _, _, _, _, _))
        .Times(1)
        .WillOnce(DoAll(SetArgPointee<3>(comparisonResult), Return(EOK)));

    pErr result = ni_webconfig_process_request(&ni);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->ErrorCode, BLOB_EXEC_SUCCESS);
    EXPECT_STREQ(result->ErrorMsg, "activated");

    free(result);
    free(g_pAdvSecAgent);
    g_pAdvSecAgent = nullptr;
    free(ni.subdoc_name);
}

TEST_F(CcspNetworkIntelligenceWebconfigTestFixture, ni_webconfig_process_request_DeactivateAlreadySet_SetsDeactivatedMessage) {
    networkintelligenceparam_t feature = {};
    feature.network_intelligence_activate = false;
    networkintelligencedoc_t ni;
    ni.param = &feature;
    ni.subdoc_name = strdup(NI_WEBCONFIG_SUBDOC_NAME);

    int comparisonResult = 0; /* subdoc matches */

    COSA_DATAMODEL_NETWORKINTELLIGENCE niModel;
    niModel.bActivate = FALSE;
    COSA_DATAMODEL_ADVSECNETWORKINTELLIGENCE_RFC rfcModel;
    rfcModel.bEnable = TRUE;
    rfcModel.uMemoryLimit = 0;

    g_pAdvSecAgent = (PCOSA_DATAMODEL_AGENT)malloc(sizeof(COSA_DATAMODEL_AGENT));
    ASSERT_NE(g_pAdvSecAgent, nullptr);
    g_pAdvSecAgent->pNetworkIntelligence = &niModel;
    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC = &rfcModel;

    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_safecLibMock, _strcmp_s_chk(_, _, _, _, _, _))
        .Times(1)
        .WillOnce(DoAll(SetArgPointee<3>(comparisonResult), Return(EOK)));

    pErr result = ni_webconfig_process_request(&ni);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->ErrorCode, BLOB_EXEC_SUCCESS);
    EXPECT_STREQ(result->ErrorMsg, "deactivated");

    free(result);
    free(g_pAdvSecAgent);
    g_pAdvSecAgent = nullptr;
    free(ni.subdoc_name);
}

/* ---- ni_webconfig_rollback ---- */

TEST_F(CcspNetworkIntelligenceWebconfigTestFixture, ni_webconfig_rollback_AlwaysReturnsZero) {
    int result = ni_webconfig_rollback();

    EXPECT_EQ(0, result);
}

/* ---- ni_webconfig_free_resources ---- */

TEST_F(CcspNetworkIntelligenceWebconfigTestFixture, ni_webconfig_free_resources_NullArg_DoesNotFreeAnything) {
    EXPECT_CALL(*g_anscMemoryMock, AnscFreeMemoryOrig(_))
        .Times(0);

    ni_webconfig_free_resources(NULL);
}

TEST_F(CcspNetworkIntelligenceWebconfigTestFixture, ni_webconfig_free_resources_NonNullArgNullUserData_FreesOnlyExecData) {
    execData *blob_exec_data = (execData *)malloc(sizeof(execData));
    ASSERT_NE(blob_exec_data, nullptr);
    blob_exec_data->user_data = NULL;

    EXPECT_CALL(*g_anscMemoryMock, AnscFreeMemoryOrig(_))
        .Times(1);

    ni_webconfig_free_resources(blob_exec_data);
}

TEST_F(CcspNetworkIntelligenceWebconfigTestFixture, ni_webconfig_free_resources_NonNullArgWithUserData_DestroysDocAndFreesData) {
    execData *blob_exec_data = (execData *)malloc(sizeof(execData));
    ASSERT_NE(blob_exec_data, nullptr);
    networkintelligencedoc_t *nd = (networkintelligencedoc_t *)malloc(sizeof(networkintelligencedoc_t));
    ASSERT_NE(nd, nullptr);
    nd->subdoc_name = strdup("networkintelligence");
    nd->param = (networkintelligenceparam_t *)malloc(sizeof(networkintelligenceparam_t));
    ASSERT_NE(nd->param, nullptr);
    blob_exec_data->user_data = nd;

    /* subdoc_name + param + nd (via networkintelligencedoc_destroy) + blob_exec_data */
    EXPECT_CALL(*g_anscMemoryMock, AnscFreeMemoryOrig(_))
        .Times(4);

    ni_webconfig_free_resources(blob_exec_data);

    /* AnscFreeMemoryOrig is mocked, so the real free() never ran; release the
     * test's own allocations to avoid leaking. */
    free(nd->subdoc_name);
    free(nd->param);
    free(nd);
}
