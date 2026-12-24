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

/* Unit tests for source/AdvSecuritySsp/ssp_messagebus_interface_priv.c
 * (53 lines, no external dependencies). Both functions in this file are
 * fully covered: ssp_AdvsecMbi_WaitConditionReady() is an intentional
 * no-op (UNREFERENCED_PARAMETER x4 + return) and ssp_AdvsecMbi_GetHealth()
 * always returns -1. */

#include "SspTestMock.h"

TEST(SspMessageBusInterfacePrivTest, WaitConditionReady_AllNullArgs_ReturnsWithoutCrashing)
{
    EXPECT_NO_FATAL_FAILURE(
        ssp_AdvsecMbi_WaitConditionReady(NULL, NULL, NULL, NULL));
}

TEST(SspMessageBusInterfacePrivTest, WaitConditionReady_ValidArgs_ReturnsWithoutCrashing)
{
    int  fake_bus_handle = 0;
    char dbus_path[]        = "/com/cisco/spvtg/ccsp/PSM";
    char src_component_id[] = "com.cisco.spvtg.ccsp.advsec";

    EXPECT_NO_FATAL_FAILURE(
        ssp_AdvsecMbi_WaitConditionReady(
            &fake_bus_handle,
            "com.cisco.spvtg.ccsp.psm",
            dbus_path,
            src_component_id));
}

TEST(SspMessageBusInterfacePrivTest, GetHealth_Always_ReturnsMinusOne)
{
    EXPECT_EQ(ssp_AdvsecMbi_GetHealth(), -1);
}

TEST(SspMessageBusInterfacePrivTest, GetHealth_CalledRepeatedly_IsStableAcrossCalls)
{
    EXPECT_EQ(ssp_AdvsecMbi_GetHealth(), -1);
    EXPECT_EQ(ssp_AdvsecMbi_GetHealth(), -1);
    EXPECT_EQ(ssp_AdvsecMbi_GetHealth(), -1);
}
