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
 * New coverage for plugin_main.c (0% covered, no prior tests).
 *
 * COSA_Init()'s success path registers ~40 DML callbacks through a
 * PCOSA_PLUGIN_INFO structure (defined in the external, vendor-supplied
 * cosa_plugin_api.h, not present in this repository or in gmock-broadband) and
 * then calls CosaSecurityCreate()/CosaSecurityInitialize() (cosa_adv_security_internal.c,
 * outside this task's scope and not exercised by any existing test). Fabricating that
 * external struct and safely driving those uncharacterized internal functions cannot be
 * done without guessing an ABI this suite has no visibility into, so only the safe,
 * self-contained branches are covered here. See the report for the resulting gap.
 */

#include "CcspAdvSecurityMock.h"

extern "C" {
#include "plugin_main.h"
}

class PluginMainTestFixture : public ::testing::Test {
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

/* ---- COSA_Init: unsupported-version short-circuit ----
 * hCosaPlugInfo is cast to PCOSA_PLUGIN_INFO but never dereferenced on this
 * path, so passing NULL is safe regardless of the real struct's layout. */

TEST_F(PluginMainTestFixture, COSA_Init_VersionBelowSupported_ReturnsNegativeOneWithoutTouchingPlugInfo) {
    int result = COSA_Init(0, NULL);

    EXPECT_EQ(-1, result);
}

/* ---- COSA_IsObjectSupported: always returns TRUE ---- */

TEST_F(PluginMainTestFixture, COSA_IsObjectSupported_AnyObjectName_ReturnsTrue) {
    BOOL result = COSA_IsObjectSupported((char *)"AnyObject");

    EXPECT_TRUE(result);
}

TEST_F(PluginMainTestFixture, COSA_IsObjectSupported_NullObjectName_ReturnsTrue) {
    BOOL result = COSA_IsObjectSupported(NULL);

    EXPECT_TRUE(result);
}

/* ---- COSA_Unload: NULL-agent branch ---- */

TEST_F(PluginMainTestFixture, COSA_Unload_NullAgent_LeavesAgentNull) {
    g_pAdvSecAgent = NULL;

    COSA_Unload();

    EXPECT_EQ(g_pAdvSecAgent, nullptr);
}
