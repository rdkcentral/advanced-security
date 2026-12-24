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

/**********************************************************************

    module: ssp_test_stubs.c

    description:

        Test-local stub implementations and global-variable storage,
        required ONLY to satisfy the linker when compiling the real,
        unmodified production files
            source/AdvSecuritySsp/ssp_messagebus_interface.c
            source/AdvSecuritySsp/ssp_main.c (via libsspmain_testable.la)
        into the CcspAdvSecuritySspTest_gtest.bin unit test binary.

        None of the functions below are themselves unit tested, and
        none of the production code paths that reach them are
        exercised by any test in this suite (ssp_AdvsecMbi_MessageBusEngage,
        cmd_dispatch(), main()). They exist purely so that the testable
        functions in the SAME translation units (ssp_AdvsecMbi_Initialize,
        ssp_AdvsecMbi_Finalize, ssp_AdvsecMbi_Buscheck,
        ssp_AdvsecMbi_FreeResources, get_gSubsystem_type_from_name,
        isCujoBlocklisted, drop_root) can be compiled, linked, and
        instrumented for gcov coverage.

        See the PR description / coverage report for the full list of
        gmock-broadband mocks that would need to be added (CcspBaseIf_*
        base-interface functions, CcspCcMbi_* helper callbacks,
        DslhCreateCpeController and its PDSLH_CPE_CONTROLLER_OBJECT
        interface family, MsgHelper_CreateCcdMbiIf, dm_pack_create_func,
        COSAAcquireFunction, AnscGetComponentMemorySize) before the
        corresponding production code (ssp_AdvsecMbi_MessageBusEngage,
        all of ssp_action.c, cmd_dispatch()'s 'e'/'r'/'m'/'t' branches)
        can be meaningfully unit tested instead of merely linked.

        Exact signatures below were verified against the upstream
        rdkcentral/common-library headers ccsp_base_api.h and
        ccsp_message_bus.h (not vendored in this repository) rather
        than guessed; see PR report for links.

**********************************************************************/

#include "ssp_global.h"
#include "ssp_internal.h"

/* ---------------------------------------------------------------------
 * Storage for globals that are normally defined in ssp_main.c's
 * ssp_messagebus_interface.c-adjacent production data, but are only
 * referenced inside the untested ssp_AdvsecMbi_MessageBusEngage().
 * ------------------------------------------------------------------- */
ANSC_HANDLE g_MessageBusHandle_Irep = NULL;
char        g_SubSysPrefix_Irep[32] = {0};

/* ---------------------------------------------------------------------
 * CCSP base-interface functions with no gmock-broadband mock yet.
 * Only ever referenced from ssp_AdvsecMbi_MessageBusEngage(), which
 * this suite does not call. See PR report "Missing mocks" section.
 * Signatures verified against ccsp_base_api.h.
 * ------------------------------------------------------------------- */
void CcspBaseIf_SetCallback(void* bus_handle, CCSP_Base_Func_CB* func)
{
    (void)bus_handle;
    (void)func;
}

int CcspBaseIf_Register_Event(void* bus_handle, const char* sender, const char* event_name)
{
    (void)bus_handle;
    (void)sender;
    (void)event_name;
    return CCSP_Message_Bus_OK;
}

/* Signature verified against ccsp_message_bus.h. */
void CCSP_Msg_SleepInMilliSeconds(int milliSecond)
{
    (void)milliSecond;
}

/* ---------------------------------------------------------------------
 * CcspCcMbi_* callbacks: their addresses are taken (not called) inside
 * ssp_AdvsecMbi_MessageBusEngage() to populate a CCSP_Base_Func_CB.
 * Signatures must exactly match the CCSPBASEIF_* function-pointer
 * typedefs in ccsp_base_api.h (verified against upstream header; any
 * mismatch would be caught as a compile error at the assignment site
 * in ssp_messagebus_interface.c).
 * ------------------------------------------------------------------- */
int CcspCcMbi_GetParameterValues(unsigned int writeID, char *parameterNames[], int size,
                                  int *val_size, parameterValStruct_t ***val, void *user_data)
{
    (void)writeID; (void)parameterNames; (void)size; (void)user_data;
    if (val_size) *val_size = 0;
    if (val) *val = NULL;
    return 0;
}

int CcspCcMbi_SetParameterValues(int sessionId, unsigned int writeID, parameterValStruct_t *val,
                                  int size, dbus_bool commit, char **invalidParameterName,
                                  void *user_data)
{
    (void)sessionId; (void)writeID; (void)val; (void)size; (void)commit; (void)user_data;
    if (invalidParameterName) *invalidParameterName = NULL;
    return 0;
}

int CcspCcMbi_SetCommit(int sessionId, unsigned int writeID, dbus_bool commit, void *user_data)
{
    (void)sessionId; (void)writeID; (void)commit; (void)user_data;
    return 0;
}

int CcspCcMbi_SetParameterAttributes(int sessionId, parameterAttributeStruct_t *val, int size,
                                      void *user_data)
{
    (void)sessionId; (void)val; (void)size; (void)user_data;
    return 0;
}

int CcspCcMbi_GetParameterAttributes(char *parameterNames[], int size, int *val_size,
                                      parameterAttributeStruct_t ***val, void *user_data)
{
    (void)parameterNames; (void)size; (void)user_data;
    if (val_size) *val_size = 0;
    if (val) *val = NULL;
    return 0;
}

int CcspCcMbi_AddTblRow(int sessionId, char *objectName, int *instanceNumber, void *user_data)
{
    (void)sessionId; (void)objectName; (void)user_data;
    if (instanceNumber) *instanceNumber = 0;
    return 0;
}

int CcspCcMbi_DeleteTblRow(int sessionId, char *objectName, void *user_data)
{
    (void)sessionId; (void)objectName; (void)user_data;
    return 0;
}

int CcspCcMbi_GetParameterNames(char *parameterName, dbus_bool nextLevel, int *size,
                                 parameterInfoStruct_t ***val, void *user_data)
{
    (void)parameterName; (void)nextLevel; (void)user_data;
    if (size) *size = 0;
    if (val) *val = NULL;
    return 0;
}

void CcspCcMbi_CurrentSessionIdSignal(int priority, int sessionID, void *user_data)
{
    (void)priority; (void)sessionID; (void)user_data;
}

/* ---------------------------------------------------------------------
 * Stand-ins for ssp_action.c, which this PR does NOT compile or test
 * (needs new gmock-broadband mocks for DslhCreateCpeController and the
 * PDSLH_CPE_CONTROLLER_OBJECT interface, MsgHelper_CreateCcdMbiIf,
 * dm_pack_create_func, COSAAcquireFunction, AnscGetComponentMemorySize
 * -- see PR report). Provided only so that ssp_main.c's cmd_dispatch()
 * and main() can link; their bodies are never exercised by any test.
 * ------------------------------------------------------------------- */
ANSC_STATUS ssp_create_advsec(void)
{
    return ANSC_STATUS_SUCCESS;
}

ANSC_STATUS ssp_engage_advsec(void)
{
    return ANSC_STATUS_SUCCESS;
}

ANSC_STATUS ssp_cancel_advsec(void)
{
    return ANSC_STATUS_SUCCESS;
}

/* ---------------------------------------------------------------------
 * Ansc component-memory diagnostics helpers and pComponentName storage,
 * referenced only from the untested 'm'/'t' branches of cmd_dispatch().
 * ------------------------------------------------------------------- */
char *pComponentName = NULL;

void AnscPrintComponentMemoryTable(char *pName)
{
    (void)pName;
}

void AnscTraceMemoryTable(void)
{
}
