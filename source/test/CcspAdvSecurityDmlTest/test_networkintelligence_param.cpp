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
 * New coverage for networkintelligence_param.c (0% covered, no prior tests).
 *
 * process_networkintelligenceparams() and process_networkintelligencedoc() are not
 * declared in networkintelligence_param.h (they are internal helpers used only via
 * function pointers from comp_helper_convert()), but they have external linkage, so
 * they are forward-declared here and exercised directly with hand-built msgpack
 * objects. This avoids depending on the unrelated comp_helper_convert()/msgpack_unpack
 * plumbing (defined in advsecurity_helpers.c, outside this task's scope) to reach
 * these functions' branches.
 */

#include "CcspAdvSecurityMock.h"

extern "C" {
#include "networkintelligence_param.h"
}

extern "C" {
int process_networkintelligenceparams( networkintelligenceparam_t *e, msgpack_object_map *map );
int process_networkintelligencedoc( networkintelligencedoc_t *nd, int num, ... );
}

class NetworkIntelligenceParamTestFixture : public ::testing::Test {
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
    }
};

/* ---- networkintelligencedoc_convert ---- */

TEST_F(NetworkIntelligenceParamTestFixture, networkintelligencedoc_convert_NullBuffer_ReturnsAllocatedDoc) {
    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));

    networkintelligencedoc_t *result = networkintelligencedoc_convert(NULL, 0);

    ASSERT_NE(result, nullptr);

    free(result);
}

/* ---- networkintelligencedoc_destroy ---- */

TEST_F(NetworkIntelligenceParamTestFixture, networkintelligencedoc_destroy_NullDoc_NoFreesPerformed) {
    EXPECT_CALL(*g_anscMemoryMock, AnscFreeMemoryOrig(_))
        .Times(0);

    networkintelligencedoc_destroy(NULL);
}

TEST_F(NetworkIntelligenceParamTestFixture, networkintelligencedoc_destroy_FullyPopulatedDoc_FreesSubdocParamAndDoc) {
    networkintelligencedoc_t *nd = (networkintelligencedoc_t *)malloc(sizeof(networkintelligencedoc_t));
    ASSERT_NE(nd, nullptr);
    nd->subdoc_name = strdup("networkintelligence");
    nd->param = (networkintelligenceparam_t *)malloc(sizeof(networkintelligenceparam_t));
    ASSERT_NE(nd->param, nullptr);

    EXPECT_CALL(*g_anscMemoryMock, AnscFreeMemoryOrig(_))
        .Times(3);

    networkintelligencedoc_destroy(nd);

    free(nd->subdoc_name);
    free(nd->param);
    free(nd);
}

TEST_F(NetworkIntelligenceParamTestFixture, networkintelligencedoc_destroy_NullFields_FreesOnlyTheDocItself) {
    networkintelligencedoc_t *nd = (networkintelligencedoc_t *)malloc(sizeof(networkintelligencedoc_t));
    ASSERT_NE(nd, nullptr);
    nd->subdoc_name = NULL;
    nd->param = NULL;

    EXPECT_CALL(*g_anscMemoryMock, AnscFreeMemoryOrig(_))
        .Times(1);

    networkintelligencedoc_destroy(nd);

    free(nd);
}

/* ---- networkintelligencedoc_strerror ---- */

TEST_F(NetworkIntelligenceParamTestFixture, networkintelligencedoc_strerror_ErrnumZero_ReturnsNoErrorsImmediately) {
    const char *msg = networkintelligencedoc_strerror(0); /* OK */

    ASSERT_NE(msg, nullptr);
    EXPECT_STREQ(msg, "No errors.");
}

TEST_F(NetworkIntelligenceParamTestFixture, networkintelligencedoc_strerror_InvalidVersion_ReturnsVersionStringAfterIterating) {
    const char *msg = networkintelligencedoc_strerror(5); /* INVALID_VERSION, several entries in */

    ASSERT_NE(msg, nullptr);
    EXPECT_STREQ(msg, "Invalid 'version' value.");
}

TEST_F(NetworkIntelligenceParamTestFixture, networkintelligencedoc_strerror_UnknownErrnum_ReturnsUnknownErrorString) {
    const char *msg = networkintelligencedoc_strerror(999);

    ASSERT_NE(msg, nullptr);
    EXPECT_STREQ(msg, "Unknown error.");
}

/* ---- process_networkintelligenceparams ---- */

TEST_F(NetworkIntelligenceParamTestFixture, process_networkintelligenceparams_MatchingBooleanKey_ActivatesFlagAndReturnsSuccess) {
    const char *key_name = "NetworkIntelligenceActivate";

    msgpack_object_kv kv;
    memset(&kv, 0, sizeof(kv));
    kv.key.type = MSGPACK_OBJECT_STR;
    kv.key.via.str.ptr = key_name;
    kv.key.via.str.size = (uint32_t)strlen(key_name);
    kv.val.type = MSGPACK_OBJECT_BOOLEAN;
    kv.val.via.boolean = true;

    msgpack_object_map map;
    map.size = 1;
    map.ptr = &kv;

    networkintelligenceparam_t e = {};
    int ret = process_networkintelligenceparams(&e, &map);

    EXPECT_EQ(0, ret);
    EXPECT_TRUE(e.network_intelligence_activate);
}

TEST_F(NetworkIntelligenceParamTestFixture, process_networkintelligenceparams_NonMatchingKeyName_ReturnsError) {
    const char *key_name = "SomethingElse";

    msgpack_object_kv kv;
    memset(&kv, 0, sizeof(kv));
    kv.key.type = MSGPACK_OBJECT_STR;
    kv.key.via.str.ptr = key_name;
    kv.key.via.str.size = (uint32_t)strlen(key_name);
    kv.val.type = MSGPACK_OBJECT_BOOLEAN;
    kv.val.via.boolean = true;

    msgpack_object_map map;
    map.size = 1;
    map.ptr = &kv;

    networkintelligenceparam_t e = {};
    int ret = process_networkintelligenceparams(&e, &map);

    EXPECT_EQ(-1, ret);
    EXPECT_FALSE(e.network_intelligence_activate);
}

TEST_F(NetworkIntelligenceParamTestFixture, process_networkintelligenceparams_KeyNotString_ReturnsError) {
    msgpack_object_kv kv;
    memset(&kv, 0, sizeof(kv));
    kv.key.type = MSGPACK_OBJECT_BOOLEAN; /* not a string key */
    kv.val.type = MSGPACK_OBJECT_BOOLEAN;
    kv.val.via.boolean = true;

    msgpack_object_map map;
    map.size = 1;
    map.ptr = &kv;

    networkintelligenceparam_t e = {};
    int ret = process_networkintelligenceparams(&e, &map);

    EXPECT_EQ(-1, ret);
}

TEST_F(NetworkIntelligenceParamTestFixture, process_networkintelligenceparams_ValueNotBoolean_ReturnsError) {
    const char *key_name = "NetworkIntelligenceActivate";

    msgpack_object_kv kv;
    memset(&kv, 0, sizeof(kv));
    kv.key.type = MSGPACK_OBJECT_STR;
    kv.key.via.str.ptr = key_name;
    kv.key.via.str.size = (uint32_t)strlen(key_name);
    kv.val.type = MSGPACK_OBJECT_POSITIVE_INTEGER; /* not boolean */
    kv.val.via.u64 = 1;

    msgpack_object_map map;
    map.size = 1;
    map.ptr = &kv;

    networkintelligenceparam_t e = {};
    int ret = process_networkintelligenceparams(&e, &map);

    EXPECT_EQ(-1, ret);
}

TEST_F(NetworkIntelligenceParamTestFixture, process_networkintelligenceparams_EmptyMap_ReturnsError) {
    msgpack_object_map map;
    map.size = 0;
    map.ptr = NULL;

    networkintelligenceparam_t e = {};
    int ret = process_networkintelligenceparams(&e, &map);

    EXPECT_EQ(-1, ret);
}

TEST_F(NetworkIntelligenceParamTestFixture, process_networkintelligenceparams_MultipleEntriesMatchOnSecond_ReturnsSuccess) {
    const char *other_key = "Other";
    const char *match_key = "NetworkIntelligenceActivate";

    msgpack_object_kv kv[2];
    memset(kv, 0, sizeof(kv));
    kv[0].key.type = MSGPACK_OBJECT_STR;
    kv[0].key.via.str.ptr = other_key;
    kv[0].key.via.str.size = (uint32_t)strlen(other_key);
    kv[0].val.type = MSGPACK_OBJECT_BOOLEAN;
    kv[0].val.via.boolean = false;

    kv[1].key.type = MSGPACK_OBJECT_STR;
    kv[1].key.via.str.ptr = match_key;
    kv[1].key.via.str.size = (uint32_t)strlen(match_key);
    kv[1].val.type = MSGPACK_OBJECT_BOOLEAN;
    kv[1].val.via.boolean = true;

    msgpack_object_map map;
    map.size = 2;
    map.ptr = kv;

    networkintelligenceparam_t e = {};
    int ret = process_networkintelligenceparams(&e, &map);

    EXPECT_EQ(0, ret);
    EXPECT_TRUE(e.network_intelligence_activate);
}

/* ---- process_networkintelligencedoc ---- */

TEST_F(NetworkIntelligenceParamTestFixture, process_networkintelligencedoc_MissingMapObject_ReturnsError) {
    msgpack_object str_obj = {};
    msgpack_object ver_obj = {};
    msgpack_object txn_obj = {};

    networkintelligencedoc_t nd = {};
    int ret = process_networkintelligencedoc(&nd, 4, (msgpack_object *)NULL, &str_obj, &ver_obj, &txn_obj);

    EXPECT_EQ(-1, ret);
}

TEST_F(NetworkIntelligenceParamTestFixture, process_networkintelligencedoc_MissingTransactionIdObject_ReturnsError) {
    msgpack_object map_obj = {};
    msgpack_object str_obj = {};
    msgpack_object ver_obj = {};

    networkintelligencedoc_t nd = {};
    int ret = process_networkintelligencedoc(&nd, 4, &map_obj, &str_obj, &ver_obj, (msgpack_object *)NULL);

    EXPECT_EQ(-1, ret);
}

TEST_F(NetworkIntelligenceParamTestFixture, process_networkintelligencedoc_WrongMapType_ReturnsError) {
    msgpack_object map_obj = {};
    map_obj.type = MSGPACK_OBJECT_BOOLEAN; /* should be MSGPACK_OBJECT_MAP */

    msgpack_object str_obj = {};
    str_obj.type = MSGPACK_OBJECT_STR;
    str_obj.via.str.ptr = "x";
    str_obj.via.str.size = 1;

    msgpack_object ver_obj = {};
    ver_obj.type = MSGPACK_OBJECT_POSITIVE_INTEGER;
    ver_obj.via.u64 = 1;

    msgpack_object txn_obj = {};
    txn_obj.type = MSGPACK_OBJECT_POSITIVE_INTEGER;
    txn_obj.via.u64 = 1;

    networkintelligencedoc_t nd = {};
    int ret = process_networkintelligencedoc(&nd, 4, &map_obj, &str_obj, &ver_obj, &txn_obj);

    EXPECT_EQ(-1, ret);
}

TEST_F(NetworkIntelligenceParamTestFixture, process_networkintelligencedoc_WrongTransactionIdType_ReturnsError) {
    msgpack_object_map inner_map;
    inner_map.size = 0;
    inner_map.ptr = NULL;

    msgpack_object map_obj = {};
    map_obj.type = MSGPACK_OBJECT_MAP;
    map_obj.via.map = inner_map;

    msgpack_object str_obj = {};
    str_obj.type = MSGPACK_OBJECT_STR;
    str_obj.via.str.ptr = "networkintelligence";
    str_obj.via.str.size = (uint32_t)strlen("networkintelligence");

    msgpack_object ver_obj = {};
    ver_obj.type = MSGPACK_OBJECT_POSITIVE_INTEGER;
    ver_obj.via.u64 = 1;

    msgpack_object txn_obj = {};
    txn_obj.type = MSGPACK_OBJECT_STR; /* should be MSGPACK_OBJECT_POSITIVE_INTEGER */
    txn_obj.via.str.ptr = "1";
    txn_obj.via.str.size = 1;

    networkintelligencedoc_t nd = {};
    int ret = process_networkintelligencedoc(&nd, 4, &map_obj, &str_obj, &ver_obj, &txn_obj);

    EXPECT_EQ(-1, ret);
}

TEST_F(NetworkIntelligenceParamTestFixture, process_networkintelligencedoc_ParamsProcessingFails_ReturnsError) {
    const char *non_matching_key = "Other";
    msgpack_object_kv kv;
    memset(&kv, 0, sizeof(kv));
    kv.key.type = MSGPACK_OBJECT_STR;
    kv.key.via.str.ptr = non_matching_key;
    kv.key.via.str.size = (uint32_t)strlen(non_matching_key);
    kv.val.type = MSGPACK_OBJECT_BOOLEAN;
    kv.val.via.boolean = false;

    msgpack_object_map inner_map;
    inner_map.size = 1;
    inner_map.ptr = &kv;

    msgpack_object map_obj = {};
    map_obj.type = MSGPACK_OBJECT_MAP;
    map_obj.via.map = inner_map;

    msgpack_object str_obj = {};
    str_obj.type = MSGPACK_OBJECT_STR;
    str_obj.via.str.ptr = "networkintelligence";
    str_obj.via.str.size = (uint32_t)strlen("networkintelligence");

    msgpack_object ver_obj = {};
    ver_obj.type = MSGPACK_OBJECT_POSITIVE_INTEGER;
    ver_obj.via.u64 = 1;

    msgpack_object txn_obj = {};
    txn_obj.type = MSGPACK_OBJECT_POSITIVE_INTEGER;
    txn_obj.via.u64 = 2;

    networkintelligencedoc_t nd = {};
    int ret = process_networkintelligencedoc(&nd, 4, &map_obj, &str_obj, &ver_obj, &txn_obj);

    EXPECT_EQ(-1, ret);
    ASSERT_NE(nd.subdoc_name, nullptr);
    EXPECT_STREQ(nd.subdoc_name, "networkintelligence");
    EXPECT_EQ(nd.version, 1u);
    EXPECT_EQ(nd.transaction_id, 2u);
    ASSERT_NE(nd.param, nullptr);

    free(nd.subdoc_name);
    free(nd.param);
}

TEST_F(NetworkIntelligenceParamTestFixture, process_networkintelligencedoc_ValidDoc_ReturnsSuccessAndPopulatesFields) {
    const char *key_name = "NetworkIntelligenceActivate";
    msgpack_object_kv kv;
    memset(&kv, 0, sizeof(kv));
    kv.key.type = MSGPACK_OBJECT_STR;
    kv.key.via.str.ptr = key_name;
    kv.key.via.str.size = (uint32_t)strlen(key_name);
    kv.val.type = MSGPACK_OBJECT_BOOLEAN;
    kv.val.via.boolean = true;

    msgpack_object_map inner_map;
    inner_map.size = 1;
    inner_map.ptr = &kv;

    msgpack_object map_obj = {};
    map_obj.type = MSGPACK_OBJECT_MAP;
    map_obj.via.map = inner_map;

    msgpack_object str_obj = {};
    str_obj.type = MSGPACK_OBJECT_STR;
    str_obj.via.str.ptr = "networkintelligence";
    str_obj.via.str.size = (uint32_t)strlen("networkintelligence");

    msgpack_object ver_obj = {};
    ver_obj.type = MSGPACK_OBJECT_POSITIVE_INTEGER;
    ver_obj.via.u64 = 3;

    msgpack_object txn_obj = {};
    txn_obj.type = MSGPACK_OBJECT_POSITIVE_INTEGER;
    txn_obj.via.u64 = 7;

    networkintelligencedoc_t nd = {};
    int ret = process_networkintelligencedoc(&nd, 4, &map_obj, &str_obj, &ver_obj, &txn_obj);

    EXPECT_EQ(0, ret);
    ASSERT_NE(nd.subdoc_name, nullptr);
    EXPECT_STREQ(nd.subdoc_name, "networkintelligence");
    EXPECT_EQ(nd.version, 3u);
    EXPECT_EQ(nd.transaction_id, 7u);
    ASSERT_NE(nd.param, nullptr);
    EXPECT_TRUE(nd.param->network_intelligence_activate);

    free(nd.subdoc_name);
    free(nd.param);
}
