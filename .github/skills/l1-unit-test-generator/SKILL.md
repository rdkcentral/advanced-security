# L1 Unit Test Generator — advanced-security

## Purpose
Generate new **L1 (gtest/gmock) unit test cases** that cover the source code
changes introduced by the *current pull request* in the `advanced-security`
(RDK-B) repository, without modifying production code or existing test cases.
This skill is delivered to GitHub's native Copilot coding agent as a PR
comment by the `l1-ai-unit-test-generator` GitHub Actions workflow
(`.github/workflows/l1-ai-unit-test-generator.yml`) after the `Unit tests`
workflow has completed successfully for the PR.

## Repository layout you must know
- `source/AdvSecurityDml/` — production C sources/headers for the Advanced
  Security and Network Intelligence data-model components
  (`cosa_adv_security_dml.c`, `cosa_adv_security_internal.c`,
  `advsecurity_helpers.c`, `advsecurity_param.c`,
  `cosa_adv_security_webconfig.c`, `cosa_network_intelligence_webconfig.c`,
  `networkintelligence_param.c`, `plugin_main.c`).
- `source/AdvSecuritySsp/` — SSP (Stub Sub Process) sources.
- `source/test/CcspAdvSecurityDmlTest/` — the **only** gtest suite in this
  repo today:
  - `CcspAdvSecurityDmlTest.cpp` — tests for `cosa_adv_security_dml.c` /
    `advsecurity_helpers.c` / `advsecurity_param.c` APIs.
  - `CcspAdvSecurityInternalTest.cpp` — tests for
    `cosa_adv_security_internal.c`.
  - `CcspAdvSecurityWebconfigTest.cpp` — tests for
    `cosa_adv_security_webconfig.c` / `cosa_network_intelligence_webconfig.c`
    / `networkintelligence_param.c`.
  - `CcspAdvSecurityMock.h` / `CcspAdvSecurityMock.cpp` — gmock mock classes
    and the global mock pointers (`g_syscfgMock`, `g_securewrapperMock`,
    `g_rbusMock`, `g_cmHALMock`, `g_platformHALMock`, `g_cjsonMock`,
    `g_syseventMock`, `g_webconfigFwMock`, `g_telemetryMock`, etc.) that back
    the mocked dependency libraries.
  - `gtest_main.cpp` — test binary entry point; writes the JSON report to
    `/tmp/Gtest_Report/CcspAdvsecurityDmlTest_gtest_report.json`. Do not edit.
  - `Makefile.am` — builds `CcspAdvSecurityDmlTest_gtest.bin`, statically
    links production `.c` files directly (whitebox testing) plus the mock
    libraries from gmock-broadband (`libmock_syscfg`, `libmock_secure_wrapper`,
    `libmock_msgpack`, `libmock_safec_lib`, `libmock_telemetry`,
    `libmock_webconfigframework`, `libmock_base64`, `libmock_rbus`,
    `libmock_cm_hal`, `libmock_platform_hal`, `libmock_cjson`,
    `libmock_sysevent`, `libmock_ccsp_common`). Built with
    `-fprofile-arcs -ftest-coverage` / `--coverage` for gcov/lcov.
- `source/test/run_ut.sh` — clones/updates the **gmock-broadband**
  (`RdkbGMock`) dependency, runs `autogen.sh` + `./configure
  --enable-unitTestDockerSupport`, builds every `Makefile` under
  `source/test`, runs every produced `*.bin`, then captures coverage with
  `lcov`/`genhtml` into `coverage.info` / `out/`.

## gmock-broadband (https://github.com/rdkcentral/gmock-broadband)
`gmock-broadband` (checked out locally as `RdkbGMock` by `run_ut.sh`) is the
shared RDK-B mocking framework. Key facts to use when writing new tests:
- It provides prebuilt gmock wrapper libraries (`libmock_*.la`) for common
  RDK-B dependencies: `syscfg`, `secure_wrapper`, `msgpack`, `safec_lib`,
  `telemetry`, `webconfigframework`, `base64`, `rbus`, `cm_hal`,
  `platform_hal`, `cjson`, `sysevent`, `ccsp_common`, etc. Each exposes a
  singleton-style mock object (`NiceMock`/`StrictMock` compatible) accessed
  through a global pointer declared in `CcspAdvSecurityMock.h` (e.g.
  `g_rbusMock`, `g_cmHALMock`).
- `docker_scripts/run_dependency.sh` and `docker_scripts/export_var.sh`
  install headers/libs under `$HOME/usr/local` and export
  `C_INCLUDE_PATH` / `CPLUS_INCLUDE_PATH` so production `.c` files compile
  against the mocked headers instead of the real hardware/OS APIs.
- New test cases should **reuse the existing mock objects** already declared
  in `CcspAdvSecurityMock.h`. Only propose a change under `RdkbGMock` /
  `gmock-broadband` itself if a brand-new dependency symbol has no existing
  mock — in that case, clearly call this out in the generated report instead
  of trying to modify the submodule-like dependency.

## What you must produce
1. Read the unified diff of the current PR (`source/**` changes only,
   provided to you as `pr.diff`) together with the full contents of the
   changed files **after** the PR change.
2. For every changed/added function, branch, or error path in
   `source/AdvSecurityDml/*.c` (and corresponding headers) that is not
   already exercised by an existing `TEST_F` in
   `source/test/CcspAdvSecurityDmlTest/*.cpp`, add **new** `TEST_F` cases:
   - Put the test in the file that already matches the production file
     being changed (see mapping above). Only create a new `.cpp`/fixture if
     the PR adds a brand-new production source file with no matching test
     file; in that case also add the new file to
     `source/test/CcspAdvSecurityDmlTest/Makefile.am`
     (`..._gtest_bin_SOURCES`) and to the top of the new file, keep the
     Apache-2.0 SPDX header used by the other files in this repo.
   - Reuse the existing `CcspAdvSecurityDmlTestFixture` (or the fixture used
     by the target file) and the existing global mock pointers; do not
     declare new global mocks unless the PR introduces a dependency that has
     no existing mock.
   - Follow the existing Arrange/Act/Assert style, `EXPECT_CALL`/`ON_CALL`
     usage, and naming convention `TEST_F(<Fixture>, <FunctionName>_<Scenario>)`
     already used in the suite.
   - Cover both success and failure/edge paths introduced by the diff
     (return-code branches, NULL/invalid-parameter checks, boundary values).
3. **Never** modify production code (`source/AdvSecurityDml`,
   `source/AdvSecuritySsp`) and **never** edit or delete existing `TEST_F`
   bodies — only append new tests (and, if strictly required, new
   `#include`s at the top of the file).
4. Keep changes buildable: match existing includes, types, and helper
   patterns already present in the test file you are editing.

## Constraints
- Only touch files under `source/test/`.
- Do not change `run_ut.sh`, `gtest_main.cpp`, or any workflow/CI file.
- Do not fabricate test results or coverage numbers — the workflow computes
  those separately from the actual `run_ut.sh` execution.
- If no meaningful new test can be added for the diff (e.g. the PR only
  touches comments, build files, or docs), make no source changes and say so.
