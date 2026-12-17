# L1 AI Unit Test Generator

This directory contains the tooling behind the `L1 AI Unit Test Generator`
GitHub Actions workflow
([`.github/workflows/l1-ai-unit-test-generator.yml`](../../workflows/l1-ai-unit-test-generator.yml)).

## What it does

After the existing `Unit tests` check (`L1-tests.yml`, running
`source/test/run_ut.sh`) completes **successfully** for a pull request, this
workflow:

1. Checks out the PR head branch and computes the merge-base with the PR's
   target branch.
2. Builds and runs the L1 (gtest/gmock) suite at the merge-base revision
   ("baseline" — the target branch without this PR's changes) and records
   test pass/fail counts plus per-file and overall line/function coverage.
3. Builds and runs the suite again at the PR head revision ("current PR,
   before new tests") and records the same stats.
4. Invokes the GitHub Copilot CLI, loaded with the
   [`l1-unit-test-generator`](../../skills/l1-unit-test-generator/SKILL.md)
   skill (which documents this repo's test layout and the
   [gmock-broadband](https://github.com/rdkcentral/gmock-broadband) mocking
   framework), to add new `TEST_F` cases under `source/test/` that cover the
   PR's production source changes.
5. Re-runs the suite with the generated tests and re-measures coverage.
6. Computes "diff coverage" — the percentage of the PR's own changed lines
   that are exercised by the test suite.
7. Writes `source/test/L1_UnitTest_Report_PR<number>.md` containing:
   1. Baseline (target branch, no PR changes) test results + coverage.
   2. Current PR (with the AI-generated tests) test results + coverage.
   3. The overall coverage increase (in %) contributed by the new tests.
   4. The coverage (in %) of only the lines changed by the PR.
8. Commits the generated tests and the report as a new commit, pushed
   directly onto the same PR branch.

If the `Unit tests` check does not pass, or the PR comes from a fork, the
job's `if:` condition skips all of the above — the workflow does not add any
commit.

## Scripts

| Script | Purpose |
|---|---|
| `measure.sh <label>` | Cleans, builds, runs `run_ut.sh`, and writes `measurements/<label>_tests.json` + `measurements/<label>_lcov.json` (+ raw `coverage.info`). |
| `generate_tests.sh <base-sha> <head-sha> <pr-number>` | Diffs the PR's production sources, prompts the `copilot` CLI with the skill file, and verifies only `source/test/` was touched. |
| `parse_gtest_report.py` | Summarizes one or more gtest JSON reports into pass/fail/skip counts. |
| `parse_lcov.py` | Parses an lcov tracefile into per-file + overall line/function coverage. |
| `diff_coverage.py` | Cross-references a unified diff with lcov data to compute coverage of only the changed lines. |
| `generate_report.py` | Combines the above into the final markdown report. |

## Requirements

- The `copilot` CLI (`@github/copilot` npm package) must be available and
  authenticated via the `COPILOT_CLI_TOKEN` repository secret, which the
  workflow exposes to the CLI as `COPILOT_GITHUB_TOKEN` (the CLI's auth
  token env var, checked before `GH_TOKEN`/`GITHUB_TOKEN`) — a token with
  GitHub Copilot access.
- `GITHUB_TOKEN` needs `contents: write` to push the generated commit (set at
  the workflow level).
