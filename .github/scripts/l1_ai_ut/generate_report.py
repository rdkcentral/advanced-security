#!/usr/bin/env python3
"""Build the final L1 unit test markdown report for a PR.

Usage:
    generate_report.py <output.md> \
        --pr <number> --base-ref <ref> --head-sha <sha> \
        --baseline-tests baseline_tests.json --baseline-lcov baseline_lcov.json \
        --prehead-tests prehead_tests.json --prehead-lcov prehead_lcov.json \
        --posthead-tests posthead_tests.json --posthead-lcov posthead_lcov.json \
        --diff-coverage diff_coverage.json \
        [--generated-tests-summary generated_summary.txt]

All *_tests.json files are the output of parse_gtest_report.py, all *_lcov.json
files are the output of parse_lcov.py --json, diff_coverage.json is the output
of diff_coverage.py.
"""
import argparse
import json
from datetime import datetime, timezone


def load(path):
    if not path:
        return None
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def fmt_pct(value):
    return "n/a" if value is None else f"{value:.2f}%"


def tests_table(tests):
    if tests is None:
        return "_not available_"
    lines = [
        "| Total | Passed | Failed | Skipped |",
        "|---|---|---|---|",
        f"| {tests['total']} | {tests['passed']} | {tests['failed']} | {tests['skipped']} |",
    ]
    if tests["failed_tests"]:
        lines.append("")
        lines.append("Failed tests:")
        for name in tests["failed_tests"]:
            lines.append(f"- `{name}`")
    return "\n".join(lines)


def per_file_table(lcov):
    if lcov is None:
        return "_not available_"
    rows = [
        "| File | Lines Hit/Found | Line % | Funcs Hit/Found | Func % |",
        "|---|---|---|---|---|",
    ]
    for path, stats in sorted(lcov["files"].items()):
        rows.append(
            f"| `{path}` | {stats['lines_hit']}/{stats['lines_found']} | "
            f"{stats['line_pct']:.2f}% | {stats['funcs_hit']}/{stats['funcs_found']} | "
            f"{stats['func_pct']:.2f}% |"
        )
    overall = lcov["overall"]
    rows.append(
        f"| **OVERALL** | **{overall['lines_hit']}/{overall['lines_found']}** | "
        f"**{overall['line_pct']:.2f}%** | **{overall['funcs_hit']}/{overall['funcs_found']}** | "
        f"**{overall['func_pct']:.2f}%** |"
    )
    return "\n".join(rows)


def diff_coverage_table(diff_cov):
    if diff_cov is None:
        return "_not available_"
    rows = [
        "| File | Changed Lines Covered | Diff Coverage % |",
        "|---|---|---|",
    ]
    for path, stats in sorted(diff_cov["files"].items()):
        rows.append(
            f"| `{path}` | {stats['covered_lines']}/{stats['changed_lines']} | "
            f"{fmt_pct(stats['pct'])} |"
        )
    overall = diff_cov["overall"]
    rows.append(
        f"| **OVERALL** | **{overall['covered_lines']}/{overall['changed_lines']}** | "
        f"**{fmt_pct(overall['pct'])}** |"
    )
    return "\n".join(rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output")
    parser.add_argument("--pr", required=True)
    parser.add_argument("--base-ref", required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--baseline-tests", required=True)
    parser.add_argument("--baseline-lcov", required=True)
    parser.add_argument("--prehead-tests", required=True)
    parser.add_argument("--prehead-lcov", required=True)
    parser.add_argument("--posthead-tests")
    parser.add_argument("--posthead-lcov")
    parser.add_argument("--diff-coverage")
    parser.add_argument("--generated-tests-summary")
    args = parser.parse_args()

    baseline_tests = load(args.baseline_tests)
    baseline_lcov = load(args.baseline_lcov)
    prehead_tests = load(args.prehead_tests)
    prehead_lcov = load(args.prehead_lcov)
    posthead_tests = load(args.posthead_tests)
    posthead_lcov = load(args.posthead_lcov)
    diff_cov = load(args.diff_coverage)

    # Section 2 reflects the PR state used for the increase/diff-coverage
    # calculations: if AI-generated tests were added and re-measured, use
    # that post-generation run; otherwise fall back to the pre-generation
    # PR run.
    section2_tests = posthead_tests or prehead_tests
    section2_lcov = posthead_lcov or prehead_lcov
    section2_label = (
        "PR head + AI-generated L1 tests"
        if posthead_tests is not None
        else "PR head (no new L1 tests were generated)"
    )

    baseline_line_pct = baseline_lcov["overall"]["line_pct"] if baseline_lcov else None
    baseline_func_pct = baseline_lcov["overall"]["func_pct"] if baseline_lcov else None
    section2_line_pct = section2_lcov["overall"]["line_pct"] if section2_lcov else None
    section2_func_pct = section2_lcov["overall"]["func_pct"] if section2_lcov else None

    line_increase = (
        round(section2_line_pct - baseline_line_pct, 2)
        if baseline_line_pct is not None and section2_line_pct is not None
        else None
    )
    func_increase = (
        round(section2_func_pct - baseline_func_pct, 2)
        if baseline_func_pct is not None and section2_func_pct is not None
        else None
    )

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    doc = f"""# L1 Unit Test Report — PR #{args.pr}

_Generated by the `l1-ai-unit-test-generator` workflow on {now}._

- Base ref: `{args.base_ref}`
- PR head commit: `{args.head_sha}`

## 1. Baseline — current PR target branch, without this PR's changes

**Test results**

{tests_table(baseline_tests)}

**Coverage (per file)**

{per_file_table(baseline_lcov)}

## 2. {section2_label}

**Test results**

{tests_table(section2_tests)}

**Coverage (per file)**

{per_file_table(section2_lcov)}

## 3. Overall coverage increase from the new L1 test cases added for this PR

| Metric | Baseline | {section2_label} | Increase |
|---|---|---|---|
| Line coverage | {fmt_pct(baseline_line_pct)} | {fmt_pct(section2_line_pct)} | {fmt_pct(line_increase)} |
| Function coverage | {fmt_pct(baseline_func_pct)} | {fmt_pct(section2_func_pct)} | {fmt_pct(func_increase)} |

## 4. Coverage of only the lines changed by this PR (diff coverage)

{diff_coverage_table(diff_cov)}

"""

    if args.generated_tests_summary:
        try:
            with open(args.generated_tests_summary, "r", encoding="utf-8") as handle:
                summary = handle.read().strip()
        except OSError:
            summary = ""
        if summary:
            doc += f"## AI-generated test notes\n\n{summary}\n"

    with open(args.output, "w", encoding="utf-8") as handle:
        handle.write(doc)


if __name__ == "__main__":
    main()
