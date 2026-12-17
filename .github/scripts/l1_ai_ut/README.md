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
4. Requests GitHub's native, hosted **Copilot coding agent** (the same bot
   used by "assign to Copilot" on an issue/PR) to add new `TEST_F` cases
   under `source/test/` covering the PR's production source changes. This is
   done purely through the standard GitHub REST API — assigning the PR to
   the Copilot bot and posting the task (including the
   [`l1-unit-test-generator`](../../skills/l1-unit-test-generator/SKILL.md)
   skill, which documents this repo's test layout and the
   [gmock-broadband](https://github.com/rdkcentral/gmock-broadband) mocking
   framework) as a PR comment — then polling until the agent pushes its own
   commit to the PR branch. No CLI is installed in the runner.
5. Re-runs the suite with the generated tests and re-measures coverage.
6. Computes "diff coverage" — the percentage of the PR's own changed lines
   that are exercised by the test suite.
7. Writes `source/test/L1_UnitTest_Report_PR<number>.md` containing:
   1. Baseline (target branch, no PR changes) test results + coverage.
   2. Current PR (with the AI-generated tests) test results + coverage.
   3. The overall coverage increase (in %) contributed by the new tests.
   4. The coverage (in %) of only the lines changed by the PR.
8. Commits the report as a new commit, pushed directly onto the same PR
   branch (on top of the Copilot coding agent's own test commit, if any).

If the `Unit tests` check does not pass, or the PR comes from a fork, the
job's `if:` condition skips all of the above — the workflow does not add any
commit.

## Scripts

| Script | Purpose |
|---|---|
| `measure.sh <label>` | Cleans, builds, runs `run_ut.sh`, and writes `measurements/<label>_tests.json` + `measurements/<label>_lcov.json` (+ raw `coverage.info`). |
| `request_copilot_agent.sh <base-sha> <head-sha> <pr-number> <head-ref>` | Diffs the PR's production sources, assigns the PR to the Copilot coding agent bot and posts the task (skill + diff) as a PR comment via the REST API, then polls until the agent pushes a new commit and checks it out. |
| `parse_gtest_report.py` | Summarizes one or more gtest JSON reports into pass/fail/skip counts. |
| `parse_lcov.py` | Parses an lcov tracefile into per-file + overall line/function coverage. |
| `diff_coverage.py` | Cross-references a unified diff with lcov data to compute coverage of only the changed lines. |
| `generate_report.py` | Combines the above into the final markdown report. |

## Requirements

- The repository must have the GitHub Copilot coding agent feature enabled
  (so it appears in `GET /repos/{owner}/{repo}/assignees`); no CLI
  install or separate Copilot API token is required.
- Optionally set the `COPILOT_CLI_TOKEN` repository secret to a token
  belonging to a real collaborator account (rather than the default
  `GITHUB_TOKEN`) when assigning/commenting as `github-actions[bot]` isn't
  picked up by the coding agent.
- `GITHUB_TOKEN` needs `contents: write`, `pull-requests: write`, and
  `issues: write` (set at the workflow level) to assign the PR, comment, and
  push the generated commit.
