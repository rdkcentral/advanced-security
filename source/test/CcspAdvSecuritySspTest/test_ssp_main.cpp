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

/* Unit tests for the testable top-level helper functions in
 * source/AdvSecuritySsp/ssp_main.c (compiled into libsspmain_testable.la
 * with "main" preprocessor-renamed -- see that Makefile.am comment and
 * ssp_test_stubs.c -- so this is the real, unmodified production file).
 *
 * Covered:
 *   - get_gSubsystem_type_from_name(): pure parsing/validation logic,
 *     NULL-argument guard, and all four recognized subsystem-type
 *     argument names plus an unrecognized one.
 *   - isCujoBlocklisted(): real file-based logic reading the hard-coded
 *     path "/opt/secure/Blocklist_file.txt" (BLOCKLIST_FILE, private to
 *     ssp_main.c, duplicated here as a literal for black-box testing --
 *     not a production code change). Exercises: file absent, file
 *     present and containing "cujo-agent", file present but not
 *     containing it.
 *   - drop_root(): exercises both branches via the real isCujoBlocklisted()
 *     return value (not mocked -- same production function, driven by the
 *     same real file), and asserts the resulting presence/absence of
 *     "/tmp/advsec_cujo_agent_root_priv" (ADVSEC_CUJO_AGENT_ROOT_PRIV).
 *
 * NOT covered (explicitly unreachable/untestable in a unit-test context,
 * per project policy -- see PR report for exact file:line references):
 *   - main(): argument-parsing loop beyond get_gSubsystem_type_from_name's
 *     own logic, daemonize()/signal()/breakpad wiring, and the infinite
 *     `while(1) sleep(30);` daemon loop.
 *   - daemonize(): forks and calls exit()/_exit().
 *   - sig_handler(): installed as a real OS signal handler; calling it
 *     under gtest would call exit()/_print_stack_backtrace() mid-test-run.
 *   - _print_stack_backtrace(): only reachable from sig_handler()'s
 *     default branch.
 *   - cmd_dispatch(): all of its branches transitively require
 *     ssp_create_advsec/ssp_engage_advsec/ssp_cancel_advsec (ssp_action.c,
 *     not unit-testable yet -- see PR report) and
 *     ssp_AdvsecMbi_MessageBusEngage (also not exercised -- see
 *     test_ssp_messagebus_interface.cpp). This file links test-local
 *     stub stand-ins for these (ssp_test_stubs.c) purely so ssp_main.c
 *     compiles; cmd_dispatch()'s own branch logic is therefore compiled
 *     but not unit tested here.
 *
 * Note: get_gSubsystem_type_from_name() and isCujoBlocklisted()/
 * drop_root() have external ("C") linkage in ssp_main.c but are not
 * declared in any installed header (ssp_internal.h only declares
 * cmd_dispatch/load_data_model/etc). They are forward-declared here
 * with extern "C" to call the real, already-linked symbols -- this
 * does not modify production code. get_gSubsystem_type_from_name()'s
 * second parameter is declared here as `int *` rather than
 * `enum subsytemType_e *` (a private, file-scope enum type this test
 * file cannot otherwise name); on this ABI an enum with only a handful
 * of small, non-negative enumerators is represented as a plain `int`,
 * so this is layout-compatible, and the four expected integer values
 * below (0=SUBSYS, 1=C, 2=DEBUG, 3=LOGFILE) were taken directly from
 * ssp_main.c's `gSubsystem_type_table[]` declaration order.
 */

#include "SspTestMock.h"

#include <cstdio>
#include <cstring>
#include <cerrno>
#include <sys/stat.h>
#include <sys/types.h>

extern "C" {
int  get_gSubsystem_type_from_name(char *name, int *type_ptr);
int  isCujoBlocklisted(void);
void drop_root(void);
}

namespace {

constexpr const char *kBlocklistFile       = "/opt/secure/Blocklist_file.txt";
constexpr const char *kBlocklistDir        = "/opt/secure";
constexpr const char *kCujoAgentRootPriv   = "/tmp/advsec_cujo_agent_root_priv";

void RemoveFileIfExists(const char *path)
{
    std::remove(path);
}

void WriteFileContents(const char *path, const char *contents)
{
    FILE *fp = std::fopen(path, "w");
    ASSERT_NE(fp, nullptr) << "Could not create " << path;
    std::fputs(contents, fp);
    std::fclose(fp);
}

bool FileExists(const char *path)
{
    struct stat st;
    return ::stat(path, &st) == 0;
}

} // namespace

/* ------------------------- get_gSubsystem_type_from_name ---------------- */

class GetGSubsystemTypeFromNameTest : public ::testing::Test {
protected:
    void SetUp() override
    {
        /* Delegate the real strcmp_s(name, strsize, table_name, result)
         * contract to libc strcmp so every table entry is compared with
         * production semantics, regardless of how many times (1-4) the
         * loop in get_gSubsystem_type_from_name() calls it for a given
         * input. */
        ON_CALL(*g_safecLibMock, strcmp_s(::testing::_, ::testing::_, ::testing::_, ::testing::_))
            .WillByDefault(Invoke(
                [](const char *s1, rsize_t, const char *s2, int *result) -> errno_t {
                    *result = strcmp(s1, s2);
                    return EOK;
                }));
    }
};

TEST_F(GetGSubsystemTypeFromNameTest, NullName_ReturnsZeroWithoutTouchingTypePtr)
{
    int type_value = -1;
    EXPECT_EQ(get_gSubsystem_type_from_name(NULL, &type_value), 0);
    EXPECT_EQ(type_value, -1);
}

TEST_F(GetGSubsystemTypeFromNameTest, NullTypePtr_ReturnsZero)
{
    char name[] = "-subsys";
    EXPECT_EQ(get_gSubsystem_type_from_name(name, NULL), 0);
}

TEST_F(GetGSubsystemTypeFromNameTest, SubsysName_ReturnsOneAndSetsSubsysType)
{
    char name[] = "-subsys";
    int  type_value = -1;
    EXPECT_EQ(get_gSubsystem_type_from_name(name, &type_value), 1);
    EXPECT_EQ(type_value, 0); /* SUBSYS */
}

TEST_F(GetGSubsystemTypeFromNameTest, CName_ReturnsOneAndSetsCType)
{
    char name[] = "-c";
    int  type_value = -1;
    EXPECT_EQ(get_gSubsystem_type_from_name(name, &type_value), 1);
    EXPECT_EQ(type_value, 1); /* C */
}

TEST_F(GetGSubsystemTypeFromNameTest, DebugName_ReturnsOneAndSetsDebugType)
{
    char name[] = "-DEBUG";
    int  type_value = -1;
    EXPECT_EQ(get_gSubsystem_type_from_name(name, &type_value), 1);
    EXPECT_EQ(type_value, 2); /* DEBUG */
}

TEST_F(GetGSubsystemTypeFromNameTest, LogfileName_ReturnsOneAndSetsLogfileType)
{
    char name[] = "-LOGFILE";
    int  type_value = -1;
    EXPECT_EQ(get_gSubsystem_type_from_name(name, &type_value), 1);
    EXPECT_EQ(type_value, 3); /* LOGFILE */
}

TEST_F(GetGSubsystemTypeFromNameTest, UnrecognizedName_ReturnsZeroWithoutTouchingTypePtr)
{
    char name[] = "-not-a-real-flag";
    int  type_value = -1;
    EXPECT_EQ(get_gSubsystem_type_from_name(name, &type_value), 0);
    EXPECT_EQ(type_value, -1);
}

/* ------------------------------ isCujoBlocklisted ------------------------ */

class IsCujoBlocklistedTest : public ::testing::Test {
protected:
    void SetUp() override
    {
        RemoveFileIfExists(kBlocklistFile);
    }

    void TearDown() override
    {
        RemoveFileIfExists(kBlocklistFile);
    }
};

TEST_F(IsCujoBlocklistedTest, FileAbsent_ReturnsFalse)
{
    EXPECT_FALSE(FileExists(kBlocklistFile));
    EXPECT_EQ(isCujoBlocklisted(), 0);
}

TEST_F(IsCujoBlocklistedTest, FilePresentContainingProcessName_ReturnsTrue)
{
    /* /opt/secure may not exist in a bare CI container; this mirrors the
     * already-established pattern in CcspAdvSecurityInternalTest.cpp of
     * creating/removing hard-coded production file paths from within a
     * unit test. See PR report "risks" section: this requires the test
     * container to permit creating /opt/secure. */
    ::mkdir(kBlocklistDir, 0777);
    ASSERT_NO_FATAL_FAILURE(WriteFileContents(kBlocklistFile, "some-prefix cujo-agent some-suffix"));

    EXPECT_NE(isCujoBlocklisted(), 0);
}

TEST_F(IsCujoBlocklistedTest, FilePresentNotContainingProcessName_ReturnsFalse)
{
    ::mkdir(kBlocklistDir, 0777);
    ASSERT_NO_FATAL_FAILURE(WriteFileContents(kBlocklistFile, "some-other-process"));

    EXPECT_EQ(isCujoBlocklisted(), 0);
}

TEST_F(IsCujoBlocklistedTest, FilePresentButEmpty_ReturnsFalse)
{
    ::mkdir(kBlocklistDir, 0777);
    ASSERT_NO_FATAL_FAILURE(WriteFileContents(kBlocklistFile, ""));

    EXPECT_EQ(isCujoBlocklisted(), 0);
}

/* --------------------------------- drop_root ----------------------------- */

class DropRootTest : public ::testing::Test {
protected:
    void SetUp() override
    {
        RemoveFileIfExists(kBlocklistFile);
        RemoveFileIfExists(kCujoAgentRootPriv);
    }

    void TearDown() override
    {
        RemoveFileIfExists(kBlocklistFile);
        RemoveFileIfExists(kCujoAgentRootPriv);
    }
};

TEST_F(DropRootTest, NotBlocklisted_DoesNotCreateRootPrivFile)
{
    ASSERT_FALSE(FileExists(kBlocklistFile));

    drop_root();

    EXPECT_FALSE(FileExists(kCujoAgentRootPriv));
}

TEST_F(DropRootTest, Blocklisted_CreatesRootPrivFile)
{
    ::mkdir(kBlocklistDir, 0777);
    ASSERT_NO_FATAL_FAILURE(WriteFileContents(kBlocklistFile, "cujo-agent"));

    drop_root();

    EXPECT_TRUE(FileExists(kCujoAgentRootPriv));
}
