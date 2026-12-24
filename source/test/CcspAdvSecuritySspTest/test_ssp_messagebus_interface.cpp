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

/* Unit tests for source/AdvSecuritySsp/ssp_messagebus_interface.c.
 *
 * Covers: ssp_AdvsecMbi_Initialize, ssp_AdvsecMbi_Finalize,
 * ssp_AdvsecMbi_Buscheck, ssp_AdvsecMbi_FreeResources -- all four are
 * simple, dependency-free functions (trace + fixed return value) and
 * are fully covered here for every branch of their UNREFERENCED_PARAMETER
 * usage (NULL vs non-NULL user_data; CCSP_COMMON_COMPONENT_FREERESOURCES_
 * PRIORITY_High vs _Low).
 *
 * NOT covered: ssp_AdvsecMbi_MessageBusEngage() (guarded by
 * #ifdef _ANSC_LINUX, lines 46-137). This function is compiled (so that
 * the four functions above can be compiled as part of the same
 * translation unit and get gcov line/function coverage credit) but is
 * never called from any test here, because it requires new
 * gmock-broadband mocks that do not exist yet:
 *   - CCSP_Message_Bus_Init / Ansc_AllocateMemory_Callback /
 *     Ansc_FreeMemory_Callback / strcpy_s: already mocked
 *     (libmock_ccsp_common / libmock_safec_lib), but with no
 *     EXPECT_CALL configured in this PR, so this function's lines
 *     remain at 0% coverage.
 *   - CcspBaseIf_SetCallback, CcspBaseIf_Register_Event,
 *     CCSP_Msg_SleepInMilliSeconds, and the 9 CcspCcMbi_* base-
 *     interface callbacks: given test-local stub bodies in
 *     ssp_test_stubs.c purely to satisfy the linker (see that file's
 *     header comment and the PR "Missing mocks" section).
 */

#include "SspTestMock.h"

class SspMessageBusInterfaceTest : public ::testing::Test {
protected:
    void SetUp() override {}
    void TearDown() override {}
};

TEST_F(SspMessageBusInterfaceTest, Initialize_NullUserData_ReturnsAnscStatusSuccess)
{
    EXPECT_EQ(ssp_AdvsecMbi_Initialize(NULL), ANSC_STATUS_SUCCESS);
}

TEST_F(SspMessageBusInterfaceTest, Initialize_NonNullUserData_ReturnsAnscStatusSuccess)
{
    int dummy_user_data = 42;
    EXPECT_EQ(ssp_AdvsecMbi_Initialize(&dummy_user_data), ANSC_STATUS_SUCCESS);
}

TEST_F(SspMessageBusInterfaceTest, Finalize_NullUserData_ReturnsAnscStatusSuccess)
{
    EXPECT_EQ(ssp_AdvsecMbi_Finalize(NULL), ANSC_STATUS_SUCCESS);
}

TEST_F(SspMessageBusInterfaceTest, Finalize_NonNullUserData_ReturnsAnscStatusSuccess)
{
    int dummy_user_data = 42;
    EXPECT_EQ(ssp_AdvsecMbi_Finalize(&dummy_user_data), ANSC_STATUS_SUCCESS);
}

TEST_F(SspMessageBusInterfaceTest, Buscheck_NullUserData_ReturnsZero)
{
    EXPECT_EQ(ssp_AdvsecMbi_Buscheck(NULL), 0);
}

TEST_F(SspMessageBusInterfaceTest, Buscheck_NonNullUserData_ReturnsZero)
{
    int dummy_user_data = 42;
    EXPECT_EQ(ssp_AdvsecMbi_Buscheck(&dummy_user_data), 0);
}

TEST_F(SspMessageBusInterfaceTest, FreeResources_HighPriorityNullUserData_ReturnsAnscStatusSuccess)
{
    EXPECT_EQ(
        ssp_AdvsecMbi_FreeResources(CCSP_COMMON_COMPONENT_FREERESOURCES_PRIORITY_High, NULL),
        ANSC_STATUS_SUCCESS);
}

TEST_F(SspMessageBusInterfaceTest, FreeResources_LowPriorityNonNullUserData_ReturnsAnscStatusSuccess)
{
    int dummy_user_data = 42;
    EXPECT_EQ(
        ssp_AdvsecMbi_FreeResources(CCSP_COMMON_COMPONENT_FREERESOURCES_PRIORITY_Low, &dummy_user_data),
        ANSC_STATUS_SUCCESS);
}
