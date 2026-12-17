#!/usr/bin/env bash
# Invoke the GitHub Copilot CLI agent, loaded with the l1-unit-test-generator
# skill, to add new L1 (gtest) unit test cases for the diff between
# $BASE_SHA and $HEAD_SHA. Only files under source/test/ may be touched.
#
# Usage: generate_tests.sh <base-sha> <head-sha> <pr-number>
#
# Requires the `copilot` CLI (npm package @github/copilot) to be installed
# and authenticated. The CLI reads COPILOT_GITHUB_TOKEN / GH_TOKEN /
# GITHUB_TOKEN (in that precedence) for auth; set COPILOT_GITHUB_TOKEN to a
# token with Copilot access.
set -euo pipefail

base_sha="${1:?usage: generate_tests.sh <base-sha> <head-sha> <pr-number>}"
head_sha="${2:?usage: generate_tests.sh <base-sha> <head-sha> <pr-number>}"
pr_number="${3:?usage: generate_tests.sh <base-sha> <head-sha> <pr-number>}"

repo_root="$(pwd)"
scripts_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
skill_path="${repo_root}/.github/skills/l1-unit-test-generator/SKILL.md"
work_dir="${repo_root}/measurements"
summary_file="${work_dir}/generated_summary.txt"
diff_file="${work_dir}/pr.diff"
# Allow the caller to point at a snapshot of the skill file taken before
# switching revisions (see the workflow's "Snapshot tooling" step), since the
# checked-out tree may not contain .github/ at older/merge-base revisions.
skill_path="${SKILL_PATH:-${skill_path}}"

mkdir -p "${work_dir}"

git diff --unified=3 "${base_sha}" "${head_sha}" -- source/AdvSecurityDml source/AdvSecuritySsp > "${diff_file}"

if [[ ! -s "${diff_file}" ]]; then
    echo "[generate_tests.sh] No production source changes in this PR; skipping test generation." | tee "${summary_file}"
    exit 0
fi

if ! command -v copilot >/dev/null 2>&1; then
    echo "[generate_tests.sh] ERROR: 'copilot' CLI not found on PATH." >&2
    exit 1
fi

prompt_file="${work_dir}/prompt.md"
{
    echo "You are generating new L1 (gtest/gmock) unit tests for pull request #${pr_number}"
    echo "in the rdkcentral/advanced-security repository."
    echo
    echo "Follow the instructions in the skill file below exactly."
    echo
    echo "## Skill: l1-unit-test-generator"
    echo
    cat "${skill_path}"
    echo
    echo "## Unified diff of this PR's production source changes (base ${base_sha} -> head ${head_sha})"
    echo
    echo '```diff'
    cat "${diff_file}"
    echo '```'
    echo
    echo "## Task"
    echo "1. Review the diff above and the current contents of the changed files."
    echo "2. Add new TEST_F cases to the matching file(s) under"
    echo "   source/test/CcspAdvSecurityDmlTest/ following the skill instructions."
    echo "3. Only create/edit files under source/test/."
    echo "4. When finished, write a short (<=15 lines) plain-text summary of what"
    echo "   you added (or why nothing was added) to ${summary_file}."
} > "${prompt_file}"

echo "[generate_tests.sh] Invoking copilot CLI..."
# -p/--prompt already runs non-interactively and exits after completion;
# there is no separate --no-interactive flag.
copilot -p "$(cat "${prompt_file}")" \
    --allow-tool 'write' \
    --allow-tool 'shell(git diff)' \
    --allow-tool 'shell(git status)' \
    --log-level info

if [[ ! -s "${summary_file}" ]]; then
    echo "AI agent ran but did not produce a summary file." > "${summary_file}"
fi

echo "[generate_tests.sh] Verifying only source/test/ was modified..."
changed_files="$(git status --porcelain | awk '{print $2}')"
offending="$(echo "${changed_files}" | grep -v '^source/test/' || true)"
if [[ -n "${offending}" ]]; then
    echo "[generate_tests.sh] ERROR: AI agent modified files outside source/test/, reverting them:" >&2
    echo "${offending}" >&2
    while IFS= read -r f; do
        [[ -n "$f" ]] && git checkout -- "$f" 2>/dev/null || git clean -f -- "$f" 2>/dev/null || true
    done <<< "${offending}"
fi

echo "[generate_tests.sh] Done."
