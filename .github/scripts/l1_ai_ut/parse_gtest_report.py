#!/usr/bin/env python3
"""Parse a GoogleTest JSON report and summarize pass/fail/skip counts.

Usage:
    parse_gtest_report.py <path-to-gtest-report.json> [more.json ...]

Multiple report files (one per gtest binary) can be supplied; their counts
are summed. Prints a single-line JSON summary to stdout:

    {"total": N, "passed": N, "failed": N, "skipped": N, "failed_tests": [...]}
"""
import json
import sys


def summarize(paths):
    total = passed = failed = skipped = 0
    failed_tests = []

    for path in paths:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"warning: could not read {path}: {exc}", file=sys.stderr)
            continue

        for suite in data.get("testsuites", []):
            suite_name = suite.get("name", "")
            for test in suite.get("testsuite", []):
                status = test.get("status", "RUN")
                name = f"{suite_name}.{test.get('name', '')}"
                if status == "NOTRUN":
                    skipped += 1
                    continue
                total += 1
                if test.get("failures"):
                    failed += 1
                    failed_tests.append(name)
                else:
                    passed += 1

    return {
        "total": total,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "failed_tests": failed_tests,
    }


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 1
    print(json.dumps(summarize(argv[1:])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
