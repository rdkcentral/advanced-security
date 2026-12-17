#!/usr/bin/env bash
# Build, run and measure the L1 (gtest) unit test suite for whatever revision
# is currently checked out, writing normalized JSON results into
# measurements/<label>_tests.json and measurements/<label>_lcov.json.
#
# Usage: measure.sh <label>
#
# Must be run from the repository root. Keeps the RdkbGMock (gmock-broadband)
# checkout and the measurements/ directory across invocations so the
# dependency is only cloned once per workflow run; everything else produced
# by a previous build (object files, coverage.info, out/) is cleaned first
# so successive measurements (baseline / PR head / post-generation) do not
# leak state into each other.
set -euo pipefail

label="${1:?usage: measure.sh <label>}"
repo_root="$(pwd)"
scripts_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
measurements_dir="${repo_root}/measurements"

mkdir -p "${measurements_dir}"

echo "[measure.sh] Cleaning previous build artifacts before measuring '${label}'..."
# Keep RdkbGMock (expensive to re-clone), measurements/ (our running results)
# and .github/ (this tooling itself may be untracked at older/merge-base
# revisions during the baseline measurement) across checkouts.
git clean -fdx -e RdkbGMock -e measurements -e .github -- . || true
rm -rf /tmp/Gtest_Report
mkdir -p /tmp/Gtest_Report

echo "[measure.sh] Running source/test/run_ut.sh for '${label}'..."
bash source/test/run_ut.sh

echo "[measure.sh] Collecting gtest JSON reports for '${label}'..."
mapfile -t gtest_reports < <(find /tmp/Gtest_Report -type f -name '*.json' | sort)
if [[ ${#gtest_reports[@]} -eq 0 ]]; then
    echo "[measure.sh] ERROR: no gtest JSON reports found under /tmp/Gtest_Report" >&2
    exit 1
fi
python3 "${scripts_dir}/parse_gtest_report.py" "${gtest_reports[@]}" > "${measurements_dir}/${label}_tests.json"

echo "[measure.sh] Collecting lcov coverage for '${label}'..."
if [[ ! -f coverage.info ]]; then
    echo "[measure.sh] ERROR: coverage.info was not produced by run_ut.sh" >&2
    exit 1
fi
cp coverage.info "${measurements_dir}/${label}_coverage.info"
python3 "${scripts_dir}/parse_lcov.py" "${measurements_dir}/${label}_coverage.info" --json > "${measurements_dir}/${label}_lcov.json"

echo "[measure.sh] Done. Results:"
echo "  ${measurements_dir}/${label}_tests.json"
echo "  ${measurements_dir}/${label}_lcov.json"
echo "  ${measurements_dir}/${label}_coverage.info"
