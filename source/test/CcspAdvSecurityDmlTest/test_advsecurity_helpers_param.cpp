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
 * New L1 unit tests for:
 *   - source/AdvSecurityDml/advsecurity_helpers.c
 *   - source/AdvSecurityDml/advsecurity_param.c
 *
 * These two files are NOT modified by this test file. A handful of
 * functions in those files are internal helpers (declared without
 * "static" but not exposed via any header), so this file forward
 * declares them with extern "C" linkage, exactly matching their
 * prototypes in the .c files, in order to unit test them directly.
 */

#include "CcspAdvSecurityMock.h"

#include <cerrno>
#include <cstdarg>
#include <cstdlib>
#include <cstring>

using ::testing::Invoke;

/*----------------------------------------------------------------------------*/
/* Forward declarations of internal (non-static, but non-header-exposed)      */
/* functions under test.                                                      */
/*----------------------------------------------------------------------------*/
extern "C" {
    /* advsecurity_helpers.c */
    msgpack_object* __finder_comp( const char *name,
                              msgpack_object_type expect_type,
                              msgpack_object_map *map );

    /* advsecurity_param.c */
    int process_advsecurityparams( advsecurityparam_t *e, msgpack_object_map *map );
    int process_advsecuritydoc( advsecuritydoc_t *ad, int num, ... );
}

/*----------------------------------------------------------------------------*/
/* Local helpers                                                              */
/*----------------------------------------------------------------------------*/
namespace {

/* A small, independent struct used as the "payload" struct_size for
 * comp_helper_convert so these tests do not depend on advsecuritydoc_t. */
struct TestStruct {
    int a;
    int b;
};

msgpack_object MakeStrObj(const char *s, size_t len) {
    msgpack_object o = {};
    o.type = MSGPACK_OBJECT_STR;
    o.via.str.ptr = s;
    o.via.str.size = static_cast<uint32_t>(len);
    return o;
}

msgpack_object MakeBoolObj(bool v) {
    msgpack_object o = {};
    o.type = MSGPACK_OBJECT_BOOLEAN;
    o.via.boolean = v;
    return o;
}

msgpack_object MakeUintObj(uint64_t v) {
    msgpack_object o = {};
    o.type = MSGPACK_OBJECT_POSITIVE_INTEGER;
    o.via.u64 = v;
    return o;
}

msgpack_object MakeMapObj(msgpack_object_kv *ptr, uint32_t size) {
    msgpack_object o = {};
    o.type = MSGPACK_OBJECT_MAP;
    o.via.map.ptr = ptr;
    o.via.map.size = size;
    return o;
}

msgpack_object_kv MakeBoolKv(const char *key, bool val) {
    msgpack_object_kv kv;
    kv.key = MakeStrObj(key, strlen(key));
    kv.val = MakeBoolObj(val);
    return kv;
}

/* Call-counting process/destroy stubs used with comp_helper_convert(). */
int g_testProcessCalls = 0;
int g_testProcessReturn = 0;
int g_testDestroyCalls = 0;

int TestProcessStub(void *p, int num, ...) {
    (void)p;
    (void)num;
    g_testProcessCalls++;
    return g_testProcessReturn;
}

void TestDestroyStub(void *p) {
    g_testDestroyCalls++;
    free(p);
}

}  // namespace

/*----------------------------------------------------------------------------*/
/* Fixture                                                                     */
/*----------------------------------------------------------------------------*/
class AdvSecurityHelpersParamTestFixture : public ::testing::Test {
protected:
    void SetUp() override {
        g_msgpackMock = new msgpackMock();
        g_safecLibMock = new SafecLibMock();
        g_anscMemoryMock = new AnscMemoryMock();
        g_traceMock = new TraceMock();

        g_testProcessCalls = 0;
        g_testProcessReturn = 0;
        g_testDestroyCalls = 0;
        errno = 0;
    }

    void TearDown() override {
        delete g_msgpackMock;
        delete g_safecLibMock;
        delete g_anscMemoryMock;
        delete g_traceMock;
        g_msgpackMock = nullptr;
        g_safecLibMock = nullptr;
        g_anscMemoryMock = nullptr;
        g_traceMock = nullptr;
    }
};

/*============================================================================*/
/* __finder_comp (advsecurity_helpers.c)                                      */
/*============================================================================*/

TEST_F(AdvSecurityHelpersParamTestFixture, FinderComp_NullName_ReturnsNull) {
    msgpack_object_kv kv[1];
    kv[0].key = MakeStrObj("anything", strlen("anything"));
    kv[0].val = MakeBoolObj(true);
    msgpack_object_map map = {};
    map.size = 1;
    map.ptr = kv;

    msgpack_object *result = __finder_comp(nullptr, MSGPACK_OBJECT_BOOLEAN, &map);

    EXPECT_EQ(result, nullptr);
}

TEST_F(AdvSecurityHelpersParamTestFixture, FinderComp_EmptyMap_ReturnsNullMissingWrapper) {
    msgpack_object_map map = {};
    map.size = 0;
    map.ptr = nullptr;

    errno = 0;
    msgpack_object *result = __finder_comp("Target", MSGPACK_OBJECT_BOOLEAN, &map);

    EXPECT_EQ(result, nullptr);
    EXPECT_EQ(errno, HELPERS_MISSING_WRAPPER);
}

TEST_F(AdvSecurityHelpersParamTestFixture, FinderComp_MatchingTypeAndName_ReturnsValue) {
    msgpack_object_kv kv[1];
    kv[0].key = MakeStrObj("Target", strlen("Target"));
    kv[0].val = MakeBoolObj(true);
    msgpack_object_map map = {};
    map.size = 1;
    map.ptr = kv;

    msgpack_object *result = __finder_comp("Target", MSGPACK_OBJECT_BOOLEAN, &map);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result, &kv[0].val);
    EXPECT_TRUE(result->via.boolean);
}

TEST_F(AdvSecurityHelpersParamTestFixture, FinderComp_MatchingTypeNonMatchingName_ReturnsNullMissingWrapper) {
    msgpack_object_kv kv[1];
    kv[0].key = MakeStrObj("Other", strlen("Other"));
    kv[0].val = MakeBoolObj(true);
    msgpack_object_map map = {};
    map.size = 1;
    map.ptr = kv;

    errno = 0;
    msgpack_object *result = __finder_comp("Target", MSGPACK_OBJECT_BOOLEAN, &map);

    EXPECT_EQ(result, nullptr);
    EXPECT_EQ(errno, HELPERS_MISSING_WRAPPER);
}

TEST_F(AdvSecurityHelpersParamTestFixture, FinderComp_NonMatchingTypeMatchingPrefix_ReturnsValue) {
    /* key type differs from val.type expected, so __finder_comp falls back to
     * strncmp(key, name, strlen(name)); "TargetExtra" shares the "Target"
     * prefix so this must still match and return the value. */
    msgpack_object_kv kv[1];
    kv[0].key = MakeStrObj("TargetExtra", strlen("TargetExtra"));
    kv[0].val = MakeUintObj(5);  /* not MSGPACK_OBJECT_BOOLEAN */
    msgpack_object_map map = {};
    map.size = 1;
    map.ptr = kv;

    msgpack_object *result = __finder_comp("Target", MSGPACK_OBJECT_BOOLEAN, &map);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result, &kv[0].val);
}

TEST_F(AdvSecurityHelpersParamTestFixture, FinderComp_NonMatchingTypeNonMatchingPrefix_ReturnsNullMissingWrapper) {
    msgpack_object_kv kv[1];
    kv[0].key = MakeStrObj("Other", strlen("Other"));
    kv[0].val = MakeUintObj(5);  /* not MSGPACK_OBJECT_BOOLEAN */
    msgpack_object_map map = {};
    map.size = 1;
    map.ptr = kv;

    errno = 0;
    msgpack_object *result = __finder_comp("Target", MSGPACK_OBJECT_BOOLEAN, &map);

    EXPECT_EQ(result, nullptr);
    EXPECT_EQ(errno, HELPERS_MISSING_WRAPPER);
}

TEST_F(AdvSecurityHelpersParamTestFixture, FinderComp_NonStringKey_ReturnsNullMissingWrapper) {
    msgpack_object_kv kv[1];
    kv[0].key = MakeUintObj(1);  /* key.type != MSGPACK_OBJECT_STR */
    kv[0].val = MakeBoolObj(true);
    msgpack_object_map map = {};
    map.size = 1;
    map.ptr = kv;

    errno = 0;
    msgpack_object *result = __finder_comp("Target", MSGPACK_OBJECT_BOOLEAN, &map);

    EXPECT_EQ(result, nullptr);
    EXPECT_EQ(errno, HELPERS_MISSING_WRAPPER);
}

/*============================================================================*/
/* comp_helper_convert (advsecurity_helpers.c)                                */
/*============================================================================*/

TEST_F(AdvSecurityHelpersParamTestFixture, CompHelperConvert_MallocFails_ReturnsNullOutOfMemory) {
    /* struct_size == SIZE_MAX forces the internal malloc() to fail
     * deterministically, without needing a malloc mock. */
    errno = 0;
    void *result = comp_helper_convert(nullptr, 0, static_cast<size_t>(-1),
                                        "advsecurity", MSGPACK_OBJECT_MAP, true,
                                        TestProcessStub, TestDestroyStub);

    EXPECT_EQ(result, nullptr);
    EXPECT_EQ(errno, HELPERS_OUT_OF_MEMORY);
    EXPECT_EQ(g_testProcessCalls, 0);
    EXPECT_EQ(g_testDestroyCalls, 0);
}

TEST_F(AdvSecurityHelpersParamTestFixture, CompHelperConvert_NullBuffer_ReturnsAllocatedStruct) {
    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));

    void *result = comp_helper_convert(nullptr, 0, sizeof(TestStruct),
                                        "advsecurity", MSGPACK_OBJECT_MAP, true,
                                        TestProcessStub, TestDestroyStub);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(g_testProcessCalls, 0);
    EXPECT_EQ(g_testDestroyCalls, 0);
    free(result);
}

TEST_F(AdvSecurityHelpersParamTestFixture, CompHelperConvert_UnexpectedTopLevelType_DestroysAndReturnsNull) {
    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_msgpackMock, msgpack_unpack_next(_, _, _, _))
        .WillOnce(Invoke([](msgpack_unpacked *result, const char *, size_t, size_t *off)
                              -> msgpack_unpack_return {
            result->data.type = MSGPACK_OBJECT_NIL;  /* not MSGPACK_OBJECT_MAP */
            *off = 1;                                /* nonzero: evaluate the type check */
            return MSGPACK_UNPACK_SUCCESS;
        }));

    const char buf[] = "x";
    void *result = comp_helper_convert(buf, sizeof(buf), sizeof(TestStruct),
                                        "advsecurity", MSGPACK_OBJECT_MAP, false,
                                        TestProcessStub, TestDestroyStub);

    EXPECT_EQ(result, nullptr);
    EXPECT_EQ(g_testProcessCalls, 0);
    EXPECT_EQ(g_testDestroyCalls, 1);
}

TEST_F(AdvSecurityHelpersParamTestFixture, CompHelperConvert_NullWrapper_DestroysAndReturnsNull) {
    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_msgpackMock, msgpack_unpack_next(_, _, _, _))
        .WillOnce(Invoke([](msgpack_unpacked *result, const char *, size_t, size_t *off)
                              -> msgpack_unpack_return {
            result->data = MakeMapObj(nullptr, 0);
            *off = 1;
            return MSGPACK_UNPACK_SUCCESS;
        }));

    const char buf[] = "x";
    void *result = comp_helper_convert(buf, sizeof(buf), sizeof(TestStruct),
                                        nullptr /* wrapper */, MSGPACK_OBJECT_MAP, false,
                                        TestProcessStub, TestDestroyStub);

    EXPECT_EQ(result, nullptr);
    EXPECT_EQ(g_testProcessCalls, 0);
    EXPECT_EQ(g_testDestroyCalls, 1);
}

TEST_F(AdvSecurityHelpersParamTestFixture, CompHelperConvert_ParametersWrapperMatchProcessSuccess_ReturnsObject) {
    msgpack_object_kv kv[1];
    kv[0].key = MakeStrObj("parameters", strlen("parameters"));
    kv[0].val = MakeBoolObj(true);

    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_msgpackMock, msgpack_unpack_next(_, _, _, _))
        .WillOnce(Invoke([&kv](msgpack_unpacked *result, const char *, size_t, size_t *off)
                             -> msgpack_unpack_return {
            result->data = MakeMapObj(kv, 1);
            *off = 1;
            return MSGPACK_UNPACK_SUCCESS;
        }));
    EXPECT_CALL(*g_safecLibMock,
                _strcmp_s_chk(StrEq("parameters"), strlen("parameters"), StrEq("parameters"), _, _, _))
        .Times(1)
        .WillOnce(DoAll(SetArgPointee<3>(0), Return(EOK)));

    g_testProcessReturn = 0;
    void *result = comp_helper_convert("x", 1, sizeof(TestStruct), "parameters",
                                        MSGPACK_OBJECT_BOOLEAN, false,
                                        TestProcessStub, TestDestroyStub);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(g_testProcessCalls, 1);
    EXPECT_EQ(g_testDestroyCalls, 0);
    free(result);
}

TEST_F(AdvSecurityHelpersParamTestFixture, CompHelperConvert_ParametersWrapperProcessFails_ReturnsNullInvalidFirstElement) {
    msgpack_object_kv kv[1];
    kv[0].key = MakeStrObj("parameters", strlen("parameters"));
    kv[0].val = MakeBoolObj(true);

    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_msgpackMock, msgpack_unpack_next(_, _, _, _))
        .WillOnce(Invoke([&kv](msgpack_unpacked *result, const char *, size_t, size_t *off)
                             -> msgpack_unpack_return {
            result->data = MakeMapObj(kv, 1);
            *off = 1;
            return MSGPACK_UNPACK_SUCCESS;
        }));
    EXPECT_CALL(*g_safecLibMock,
                _strcmp_s_chk(StrEq("parameters"), strlen("parameters"), StrEq("parameters"), _, _, _))
        .Times(1)
        .WillOnce(DoAll(SetArgPointee<3>(0), Return(EOK)));

    g_testProcessReturn = 1;  /* force the process callback to report failure */
    errno = 0;
    void *result = comp_helper_convert("x", 1, sizeof(TestStruct), "parameters",
                                        MSGPACK_OBJECT_BOOLEAN, false,
                                        TestProcessStub, TestDestroyStub);

    EXPECT_EQ(result, nullptr);
    EXPECT_EQ(g_testProcessCalls, 1);
    EXPECT_EQ(g_testDestroyCalls, 1);
    EXPECT_EQ(errno, HELPERS_INVALID_FIRST_ELEMENT);
}

TEST_F(AdvSecurityHelpersParamTestFixture, CompHelperConvert_ParametersWrapperOptionalMissingInner_ReturnsObjectWithoutProcess) {
    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_msgpackMock, msgpack_unpack_next(_, _, _, _))
        .WillOnce(Invoke([](msgpack_unpacked *result, const char *, size_t, size_t *off)
                              -> msgpack_unpack_return {
            result->data = MakeMapObj(nullptr, 0);  /* "parameters" key absent */
            *off = 1;
            return MSGPACK_UNPACK_SUCCESS;
        }));
    EXPECT_CALL(*g_safecLibMock,
                _strcmp_s_chk(StrEq("parameters"), strlen("parameters"), StrEq("parameters"), _, _, _))
        .Times(1)
        .WillOnce(DoAll(SetArgPointee<3>(0), Return(EOK)));

    void *result = comp_helper_convert("x", 1, sizeof(TestStruct), "parameters",
                                        MSGPACK_OBJECT_BOOLEAN, true /* optional */,
                                        TestProcessStub, TestDestroyStub);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(g_testProcessCalls, 0);
    EXPECT_EQ(g_testDestroyCalls, 0);
    free(result);
}

TEST_F(AdvSecurityHelpersParamTestFixture, CompHelperConvert_NonParametersWrapperAllFound_ReturnsObject) {
    msgpack_object_kv kv[4];
    kv[0].key = MakeStrObj("advsecurity", strlen("advsecurity"));
    kv[0].val = MakeBoolObj(true);
    kv[1].key = MakeStrObj("subdoc_name", strlen("subdoc_name"));
    kv[1].val = MakeBoolObj(true);
    kv[2].key = MakeStrObj("version", strlen("version"));
    kv[2].val = MakeBoolObj(true);
    kv[3].key = MakeStrObj("transaction_id", strlen("transaction_id"));
    kv[3].val = MakeBoolObj(true);

    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_msgpackMock, msgpack_unpack_next(_, _, _, _))
        .WillOnce(Invoke([&kv](msgpack_unpacked *result, const char *, size_t, size_t *off)
                             -> msgpack_unpack_return {
            result->data = MakeMapObj(kv, 4);
            *off = 1;
            return MSGPACK_UNPACK_SUCCESS;
        }));
    EXPECT_CALL(*g_safecLibMock,
                _strcmp_s_chk(StrEq("parameters"), strlen("parameters"), StrEq("advsecurity"), _, _, _))
        .Times(1)
        .WillOnce(DoAll(SetArgPointee<3>(1), Return(EOK)));  /* ind != 0 */

    g_testProcessReturn = 0;
    void *result = comp_helper_convert("x", 1, sizeof(TestStruct), "advsecurity",
                                        MSGPACK_OBJECT_BOOLEAN, false,
                                        TestProcessStub, TestDestroyStub);

    ASSERT_NE(result, nullptr);
    EXPECT_EQ(g_testProcessCalls, 1);
    EXPECT_EQ(g_testDestroyCalls, 0);
    free(result);
}

TEST_F(AdvSecurityHelpersParamTestFixture, CompHelperConvert_NonParametersWrapperMissingElement_ReturnsNullInvalidFirstElement) {
    /* Only 3 of the 4 required entries are present: "transaction_id" is missing. */
    msgpack_object_kv kv[3];
    kv[0].key = MakeStrObj("advsecurity", strlen("advsecurity"));
    kv[0].val = MakeBoolObj(true);
    kv[1].key = MakeStrObj("subdoc_name", strlen("subdoc_name"));
    kv[1].val = MakeBoolObj(true);
    kv[2].key = MakeStrObj("version", strlen("version"));
    kv[2].val = MakeBoolObj(true);

    EXPECT_CALL(*g_safecLibMock, _memset_s_chk(_, _, _, _, _))
        .Times(1)
        .WillOnce(Return(0));
    EXPECT_CALL(*g_msgpackMock, msgpack_unpack_next(_, _, _, _))
        .WillOnce(Invoke([&kv](msgpack_unpacked *result, const char *, size_t, size_t *off)
                             -> msgpack_unpack_return {
            result->data = MakeMapObj(kv, 3);
            *off = 1;
            return MSGPACK_UNPACK_SUCCESS;
        }));
    EXPECT_CALL(*g_safecLibMock,
                _strcmp_s_chk(StrEq("parameters"), strlen("parameters"), StrEq("advsecurity"), _, _, _))
        .Times(1)
        .WillOnce(DoAll(SetArgPointee<3>(1), Return(EOK)));

    errno = 0;
    void *result = comp_helper_convert("x", 1, sizeof(TestStruct), "advsecurity",
                                        MSGPACK_OBJECT_BOOLEAN, false,
                                        TestProcessStub, TestDestroyStub);

    EXPECT_EQ(result, nullptr);
    EXPECT_EQ(g_testProcessCalls, 0);
    EXPECT_EQ(g_testDestroyCalls, 1);
    EXPECT_EQ(errno, HELPERS_INVALID_FIRST_ELEMENT);
}

/*============================================================================*/
/* advsecuritydoc_destroy (advsecurity_param.c)                               */
/*============================================================================*/

TEST_F(AdvSecurityHelpersParamTestFixture, AdvSecurityDocDestroy_NullPointer_NoOp) {
    EXPECT_CALL(*g_anscMemoryMock, AnscFreeMemoryOrig(_)).Times(0);

    advsecuritydoc_destroy(nullptr);
}

TEST_F(AdvSecurityHelpersParamTestFixture, AdvSecurityDocDestroy_AllFieldsSet_FreesSubdocNameParamAndSelf) {
    advsecuritydoc_t doc = {};
    doc.subdoc_name = strdup("name");
    ASSERT_NE(doc.subdoc_name, nullptr);
    doc.param = static_cast<advsecurityparam_t *>(malloc(sizeof(advsecurityparam_t)));
    ASSERT_NE(doc.param, nullptr);
    doc.version = 1;
    doc.transaction_id = 1;

    /* AnscFreeMemoryOrig is mocked (it does not really free), so exactly 3
     * calls are expected: subdoc_name, param, and the doc itself. */
    EXPECT_CALL(*g_anscMemoryMock, AnscFreeMemoryOrig(_)).Times(3);

    advsecuritydoc_destroy(&doc);

    /* The mock did not actually free these real heap blocks; release them
     * here so this test does not leak. */
    free(doc.subdoc_name);
    free(doc.param);
}

/*============================================================================*/
/* advsecuritydoc_strerror (advsecurity_param.c)                              */
/*============================================================================*/

TEST_F(AdvSecurityHelpersParamTestFixture, AdvSecurityDocStrerror_Ok_ReturnsNoErrorsText) {
    EXPECT_STREQ(advsecuritydoc_strerror(HELPERS_OK), "No errors.");
}

TEST_F(AdvSecurityHelpersParamTestFixture, AdvSecurityDocStrerror_OutOfMemory_ReturnsOutOfMemoryText) {
    EXPECT_STREQ(advsecuritydoc_strerror(HELPERS_OUT_OF_MEMORY), "Out of memory.");
}

TEST_F(AdvSecurityHelpersParamTestFixture, AdvSecurityDocStrerror_InvalidVersion_ReturnsInvalidVersionText) {
    /* advsecurity_param.c declares a private (non-exposed) enum:
     *   OK(=HELPERS_OK=0), OUT_OF_MEMORY(=1), INVALID_FIRST_ELEMENT(=2),
     *   MISSING_ENTRY(=HELPERS_MISSING_WRAPPER=3), INVALID_OBJECT(=4),
     *   INVALID_VERSION(=5).
     * INVALID_VERSION is not visible from this test file, so its raw value
     * (5) is used directly. */
    EXPECT_STREQ(advsecuritydoc_strerror(5), "Invalid 'version' value.");
}

TEST_F(AdvSecurityHelpersParamTestFixture, AdvSecurityDocStrerror_InvalidObject_ReturnsInvalidObjectText) {
    /* See comment above: INVALID_OBJECT's raw value is 4. */
    EXPECT_STREQ(advsecuritydoc_strerror(4), "Invalid 'value' array.");
}

TEST_F(AdvSecurityHelpersParamTestFixture, AdvSecurityDocStrerror_UnknownValue_ReturnsUnknownErrorText) {
    EXPECT_STREQ(advsecuritydoc_strerror(9999), "Unknown error.");
}

/*============================================================================*/
/* process_advsecurityparams (advsecurity_param.c)                           */
/*============================================================================*/

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityParams_AllFieldsMatched_ReturnsSuccess) {
    msgpack_object_kv kv[5] = {
        MakeBoolKv("FingerPrintEnable", true),
        MakeBoolKv("SoftflowdEnable", true),
        MakeBoolKv("SafeBrowsingEnable", true),
        MakeBoolKv("ParentalControlActivate", true),
        MakeBoolKv("PrivacyProtectionActivate", true),
    };
    msgpack_object_map map = {};
    map.size = 5;
    map.ptr = kv;

    advsecurityparam_t param = {};
    errno = -1;
    int rv = process_advsecurityparams(&param, &map);

    EXPECT_EQ(rv, 0);
    EXPECT_EQ(errno, HELPERS_OK);
    EXPECT_TRUE(param.fingerprint_enable);
    EXPECT_TRUE(param.softflowd_enable);
    EXPECT_TRUE(param.safebrowsing_enable);
    EXPECT_TRUE(param.parental_control_activate);
    EXPECT_TRUE(param.privacy_protection_activate);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityParams_EmptyMap_ReturnsFailure) {
    msgpack_object_map map = {};
    map.size = 0;
    map.ptr = nullptr;

    advsecurityparam_t param = {};
    int rv = process_advsecurityparams(&param, &map);

    EXPECT_EQ(rv, -1);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityParams_PartialMatch_ReturnsFailure) {
    msgpack_object_kv kv[2] = {
        MakeBoolKv("FingerPrintEnable", true),
        MakeBoolKv("SoftflowdEnable", false),
    };
    msgpack_object_map map = {};
    map.size = 2;
    map.ptr = kv;

    advsecurityparam_t param = {};
    int rv = process_advsecurityparams(&param, &map);

    EXPECT_EQ(rv, -1);
    EXPECT_TRUE(param.fingerprint_enable);
    EXPECT_FALSE(param.softflowd_enable);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityParams_NonStringKey_SkipsEntryReturnsFailure) {
    msgpack_object_kv kv[1];
    kv[0].key = MakeUintObj(1);  /* key.type != MSGPACK_OBJECT_STR */
    kv[0].val = MakeBoolObj(true);
    msgpack_object_map map = {};
    map.size = 1;
    map.ptr = kv;

    advsecurityparam_t param = {};
    int rv = process_advsecurityparams(&param, &map);

    EXPECT_EQ(rv, -1);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityParams_NonBooleanValue_SkipsEntryReturnsFailure) {
    msgpack_object_kv kv[1];
    kv[0].key = MakeStrObj("FingerPrintEnable", strlen("FingerPrintEnable"));
    kv[0].val = MakeUintObj(1);  /* val.type != MSGPACK_OBJECT_BOOLEAN */
    msgpack_object_map map = {};
    map.size = 1;
    map.ptr = kv;

    advsecurityparam_t param = {};
    int rv = process_advsecurityparams(&param, &map);

    EXPECT_EQ(rv, -1);
    EXPECT_FALSE(param.fingerprint_enable);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityParams_UnmatchedKeyName_SkipsEntryReturnsFailure) {
    msgpack_object_kv kv[1];
    kv[0].key = MakeStrObj("UnknownKey", strlen("UnknownKey"));
    kv[0].val = MakeBoolObj(true);
    msgpack_object_map map = {};
    map.size = 1;
    map.ptr = kv;

    advsecurityparam_t param = {};
    int rv = process_advsecurityparams(&param, &map);

    EXPECT_EQ(rv, -1);
}

/*============================================================================*/
/* process_advsecuritydoc (advsecurity_param.c)                              */
/*============================================================================*/

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityDoc_NullObj_ReturnsFailure) {
    msgpack_object obj1 = MakeStrObj("name", strlen("name"));
    msgpack_object obj2 = MakeUintObj(1);
    msgpack_object obj3 = MakeUintObj(2);
    advsecuritydoc_t doc = {};

    int rv = process_advsecuritydoc(&doc, 4, static_cast<msgpack_object *>(nullptr), &obj1, &obj2, &obj3);

    EXPECT_EQ(rv, -1);
    EXPECT_EQ(doc.subdoc_name, nullptr);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityDoc_NullSubdocNameObj_ReturnsFailure) {
    msgpack_object obj = MakeMapObj(nullptr, 0);
    msgpack_object obj2 = MakeUintObj(1);
    msgpack_object obj3 = MakeUintObj(2);
    advsecuritydoc_t doc = {};

    int rv = process_advsecuritydoc(&doc, 4, &obj, static_cast<msgpack_object *>(nullptr), &obj2, &obj3);

    EXPECT_EQ(rv, -1);
    EXPECT_EQ(doc.subdoc_name, nullptr);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityDoc_NullVersionObj_ReturnsFailure) {
    msgpack_object obj = MakeMapObj(nullptr, 0);
    msgpack_object obj1 = MakeStrObj("name", strlen("name"));
    msgpack_object obj3 = MakeUintObj(2);
    advsecuritydoc_t doc = {};

    int rv = process_advsecuritydoc(&doc, 4, &obj, &obj1, static_cast<msgpack_object *>(nullptr), &obj3);

    EXPECT_EQ(rv, -1);
    EXPECT_EQ(doc.subdoc_name, nullptr);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityDoc_NullTransactionIdObj_ReturnsFailure) {
    msgpack_object obj = MakeMapObj(nullptr, 0);
    msgpack_object obj1 = MakeStrObj("name", strlen("name"));
    msgpack_object obj2 = MakeUintObj(1);
    advsecuritydoc_t doc = {};

    int rv = process_advsecuritydoc(&doc, 4, &obj, &obj1, &obj2, static_cast<msgpack_object *>(nullptr));

    EXPECT_EQ(rv, -1);
    EXPECT_EQ(doc.subdoc_name, nullptr);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityDoc_ObjNotMap_ReturnsFailure) {
    msgpack_object obj = MakeStrObj("notamap", strlen("notamap"));  /* should be MAP */
    msgpack_object obj1 = MakeStrObj("name", strlen("name"));
    msgpack_object obj2 = MakeUintObj(1);
    msgpack_object obj3 = MakeUintObj(2);
    advsecuritydoc_t doc = {};

    int rv = process_advsecuritydoc(&doc, 4, &obj, &obj1, &obj2, &obj3);

    EXPECT_EQ(rv, -1);
    EXPECT_EQ(doc.subdoc_name, nullptr);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityDoc_SubdocNameObjNotStr_ReturnsFailure) {
    msgpack_object obj = MakeMapObj(nullptr, 0);
    msgpack_object obj1 = MakeUintObj(1);  /* should be STR */
    msgpack_object obj2 = MakeUintObj(1);
    msgpack_object obj3 = MakeUintObj(2);
    advsecuritydoc_t doc = {};

    int rv = process_advsecuritydoc(&doc, 4, &obj, &obj1, &obj2, &obj3);

    EXPECT_EQ(rv, -1);
    EXPECT_EQ(doc.subdoc_name, nullptr);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityDoc_VersionObjNotInteger_ReturnsFailure) {
    msgpack_object obj = MakeMapObj(nullptr, 0);
    msgpack_object obj1 = MakeStrObj("name", strlen("name"));
    msgpack_object obj2 = MakeStrObj("notanumber", strlen("notanumber"));  /* should be POSITIVE_INTEGER */
    msgpack_object obj3 = MakeUintObj(2);
    advsecuritydoc_t doc = {};

    int rv = process_advsecuritydoc(&doc, 4, &obj, &obj1, &obj2, &obj3);

    EXPECT_EQ(rv, -1);
    EXPECT_EQ(doc.subdoc_name, nullptr);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityDoc_TransactionIdObjNotInteger_ReturnsFailure) {
    msgpack_object obj = MakeMapObj(nullptr, 0);
    msgpack_object obj1 = MakeStrObj("name", strlen("name"));
    msgpack_object obj2 = MakeUintObj(1);
    msgpack_object obj3 = MakeStrObj("notanumber", strlen("notanumber"));  /* should be POSITIVE_INTEGER */
    advsecuritydoc_t doc = {};

    int rv = process_advsecuritydoc(&doc, 4, &obj, &obj1, &obj2, &obj3);

    EXPECT_EQ(rv, -1);
    EXPECT_EQ(doc.subdoc_name, nullptr);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityDoc_AllocateMemoryFails_ReturnsFailure) {
    msgpack_object obj = MakeMapObj(nullptr, 0);
    msgpack_object obj1 = MakeStrObj("subdocname", strlen("subdocname"));
    msgpack_object obj2 = MakeUintObj(3);
    msgpack_object obj3 = MakeUintObj(4);
    advsecuritydoc_t doc = {};

    EXPECT_CALL(*g_anscMemoryMock, Ansc_AllocateMemory_Callback(_))
        .Times(1)
        .WillOnce(Return(nullptr));

    int rv = process_advsecuritydoc(&doc, 4, &obj, &obj1, &obj2, &obj3);

    EXPECT_EQ(rv, -1);
    /* strndup() of subdoc_name happens before the allocation failure, so it
     * is expected to have succeeded and must be released by this test. */
    ASSERT_NE(doc.subdoc_name, nullptr);
    EXPECT_STREQ(doc.subdoc_name, "subdocname");
    EXPECT_EQ(doc.param, nullptr);

    free(doc.subdoc_name);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityDoc_ProcessParamsFails_ReturnsFailure) {
    /* Only 1 of the 5 required boolean fields is present, so the inner
     * process_advsecurityparams() call fails. */
    msgpack_object_kv kv[1];
    kv[0].key = MakeStrObj("FingerPrintEnable", strlen("FingerPrintEnable"));
    kv[0].val = MakeBoolObj(true);
    msgpack_object obj = MakeMapObj(kv, 1);
    msgpack_object obj1 = MakeStrObj("subdocname", strlen("subdocname"));
    msgpack_object obj2 = MakeUintObj(3);
    msgpack_object obj3 = MakeUintObj(4);
    advsecuritydoc_t doc = {};

    advsecurityparam_t *paramBuf = static_cast<advsecurityparam_t *>(malloc(sizeof(advsecurityparam_t)));
    ASSERT_NE(paramBuf, nullptr);
    EXPECT_CALL(*g_anscMemoryMock, Ansc_AllocateMemory_Callback(_))
        .Times(1)
        .WillOnce(Return(paramBuf));

    int rv = process_advsecuritydoc(&doc, 4, &obj, &obj1, &obj2, &obj3);

    EXPECT_EQ(rv, -1);
    ASSERT_NE(doc.subdoc_name, nullptr);
    EXPECT_EQ(doc.param, paramBuf);

    free(doc.subdoc_name);
    free(paramBuf);
}

TEST_F(AdvSecurityHelpersParamTestFixture, ProcessAdvSecurityDoc_AllValid_ReturnsSuccessAndPopulatesFields) {
    msgpack_object_kv kv[5] = {
        MakeBoolKv("FingerPrintEnable", true),
        MakeBoolKv("SoftflowdEnable", true),
        MakeBoolKv("SafeBrowsingEnable", true),
        MakeBoolKv("ParentalControlActivate", true),
        MakeBoolKv("PrivacyProtectionActivate", true),
    };
    msgpack_object obj = MakeMapObj(kv, 5);
    msgpack_object obj1 = MakeStrObj("mysubdoc", strlen("mysubdoc"));
    msgpack_object obj2 = MakeUintObj(7);
    msgpack_object obj3 = MakeUintObj(42);
    advsecuritydoc_t doc = {};

    advsecurityparam_t *paramBuf = static_cast<advsecurityparam_t *>(malloc(sizeof(advsecurityparam_t)));
    ASSERT_NE(paramBuf, nullptr);
    EXPECT_CALL(*g_anscMemoryMock, Ansc_AllocateMemory_Callback(_))
        .Times(1)
        .WillOnce(Return(paramBuf));

    int rv = process_advsecuritydoc(&doc, 4, &obj, &obj1, &obj2, &obj3);

    EXPECT_EQ(rv, 0);
    ASSERT_NE(doc.subdoc_name, nullptr);
    EXPECT_STREQ(doc.subdoc_name, "mysubdoc");
    EXPECT_EQ(doc.version, 7u);
    EXPECT_EQ(doc.transaction_id, 42);
    ASSERT_EQ(doc.param, paramBuf);
    EXPECT_TRUE(doc.param->fingerprint_enable);
    EXPECT_TRUE(doc.param->softflowd_enable);
    EXPECT_TRUE(doc.param->safebrowsing_enable);
    EXPECT_TRUE(doc.param->parental_control_activate);
    EXPECT_TRUE(doc.param->privacy_protection_activate);

    free(doc.subdoc_name);
    free(paramBuf);
}
