#!/usr/bin/env bash
# Request GitHub's native, hosted Copilot coding agent (the same bot used by
# "assign to Copilot" on an issue/PR, or by @mentioning @copilot in a comment)
# to add new L1 (gtest) unit test cases for the diff between $BASE_SHA and
# $HEAD_SHA, then wait for it to push a commit onto the PR branch.
#
# This intentionally avoids installing/running the Copilot CLI inside the
# runner (which requires its own Copilot-entitled token and can be blocked by
# org CLI policy, independent of whether the coding agent itself is enabled).
# Instead it uses only the standard GitHub REST API: assign the PR to the
# Copilot bot and post the task as a PR comment, then poll for the bot's
# commit.
#
# Usage: request_copilot_agent.sh <base-sha> <head-sha> <pr-number> <head-ref>
#
# Requires GH_TOKEN (a token belonging to a collaborator account, so the
# assignment/comment is attributed to a real actor the coding agent will act
# on behalf of -- a plain workflow GITHUB_TOKEN may be ignored by the agent).
set -euo pipefail

base_sha="${1:?usage: request_copilot_agent.sh <base-sha> <head-sha> <pr-number> <head-ref>}"
head_sha="${2:?usage: request_copilot_agent.sh <base-sha> <head-sha> <pr-number> <head-ref>}"
pr_number="${3:?usage: request_copilot_agent.sh <base-sha> <head-sha> <pr-number> <head-ref>}"
head_ref="${4:?usage: request_copilot_agent.sh <base-sha> <head-sha> <pr-number> <head-ref>}"

: "${GH_TOKEN:?GH_TOKEN must be set}"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must be set}"

# Max time to wait for the coding agent to push a commit, in 30s polls.
max_polls="${COPILOT_AGENT_MAX_POLLS:-60}" # 60 * 30s = 30 minutes

repo_root="$(pwd)"
scripts_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
skill_path="${SKILL_PATH:-${repo_root}/.github/skills/l1-unit-test-generator/SKILL.md}"
work_dir="${repo_root}/measurements"
summary_file="${work_dir}/generated_summary.txt"
diff_file="${work_dir}/pr.diff"
api="https://api.github.com/repos/${GITHUB_REPOSITORY}"

mkdir -p "${work_dir}"

curl_json() {
    curl -sS -H "Authorization: Bearer ${GH_TOKEN}" -H "Accept: application/vnd.github+json" "$@"
}

git diff --unified=3 "${base_sha}" "${head_sha}" -- source/AdvSecurityDml source/AdvSecuritySsp > "${diff_file}"

if [[ ! -s "${diff_file}" ]]; then
    echo "[request_copilot_agent.sh] No production source changes in this PR; skipping test generation." | tee "${summary_file}"
    exit 0
fi

echo "[request_copilot_agent.sh] Looking up the GitHub Copilot coding agent's bot login..."
copilot_login="$(curl_json "${api}/assignees?per_page=100" | jq -r '[.[] | select(.login | test("copilot"; "i"))][0].login // empty')"

if [[ -z "${copilot_login}" ]]; then
    echo "[request_copilot_agent.sh] WARNING: no Copilot coding agent assignee found for this repo (feature may not be enabled)." | tee "${summary_file}"
    exit 0
fi
echo "[request_copilot_agent.sh] Using Copilot bot login: ${copilot_login}"

body_file="${work_dir}/agent_request.md"
{
    echo "@${copilot_login} please add new L1 (gtest/gmock) unit test cases for this pull request's changes."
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
    echo "4. Commit and push the new tests directly to this PR's branch (${head_ref})."
} > "${body_file}"

echo "[request_copilot_agent.sh] Assigning PR #${pr_number} to ${copilot_login}..."
curl_json -X POST "${api}/issues/${pr_number}/assignees" \
    -d "$(jq -n --arg login "${copilot_login}" '{assignees: [$login]}')" >/dev/null

echo "[request_copilot_agent.sh] Posting task as a PR comment..."
jq -n --rawfile body "${body_file}" '{body: $body}' | curl_json -X POST "${api}/issues/${pr_number}/comments" -d @- >/dev/null

echo "[request_copilot_agent.sh] Waiting for ${copilot_login} to push a commit to ${head_ref}..."
new_sha=""
for _ in $(seq 1 "${max_polls}"); do
    sleep 30
    current_sha="$(curl_json "${api}/pulls/${pr_number}" | jq -r '.head.sha')"
    if [[ -n "${current_sha}" && "${current_sha}" != "${head_sha}" ]]; then
        new_sha="${current_sha}"
        break
    fi
    echo "[request_copilot_agent.sh] ...still waiting (head sha unchanged: ${head_sha})"
done

if [[ -z "${new_sha}" ]]; then
    echo "The Copilot coding agent did not push a commit within the wait window." > "${summary_file}"
    echo "[request_copilot_agent.sh] Timed out waiting for a new commit." >&2
    exit 0
fi

echo "[request_copilot_agent.sh] New commit detected: ${new_sha}. Fetching and checking it out..."
git fetch origin "${head_ref}"
git checkout "${new_sha}"
echo "${new_sha}" > "${work_dir}/ai_head_sha.txt"

echo "AI agent (${copilot_login}) pushed commit ${new_sha} with new L1 test cases." > "${summary_file}"
echo "[request_copilot_agent.sh] Done."
