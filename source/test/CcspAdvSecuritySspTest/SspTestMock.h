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

#ifndef SSP_TEST_MOCK_H
#define SSP_TEST_MOCK_H

#include <gtest/gtest.h>
#include <gmock/gmock.h>

/* gmock-broadband mocks linked via libmock_ccsp_common.la,
 * libmock_safec_lib.la, libmock_telemetry.la, libmock_webconfigframework.la
 * (see Makefile.am). Not all of these are exercised by the SSP tests yet,
 * but they are declared here for symmetry with CcspAdvSecurityMock.h and
 * for future SSP test files to reuse. */
#include <mocks/mock_messagebus.h>
#include <mocks/mock_ansc_memory.h>
#include <mocks/mock_safec_lib.h>
#include <mocks/mock_telemetry.h>
#include <mocks/mock_webconfigframework.h>

extern MessageBusMock   *g_messagebusMock;
extern AnscMemoryMock   *g_anscMemoryMock;
extern SafecLibMock     *g_safecLibMock;
extern telemetryMock    *g_telemetryMock;
extern webconfigFwMock  *g_webconfigFwMock;

using ::testing::_;
using ::testing::Return;
using ::testing::Invoke;
using ::testing::DoAll;
using ::testing::SetArgPointee;

extern "C" {
#include "ssp_global.h"
#include "ssp_internal.h"
#include "ssp_messagebus_interface.h"
}

#endif // SSP_TEST_MOCK_H
