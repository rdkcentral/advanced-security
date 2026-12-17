#!/usr/bin/env python3
"""Compute coverage of only the lines changed/added by a PR (diff coverage).

Usage:
    diff_coverage.py <unified-diff-file> <lcov-coverage-json>

<unified-diff-file> must be produced with `git diff --unified=0 <base> <head>
-- source` (so only added/modified lines in the new file are reported).
<lcov-coverage-json> must be the JSON produced by `parse_lcov.py --json` for
the coverage.info captured against the *new* (head) revision.

Prints a JSON document:
{
  "files": {"<path>": {"changed_lines": N, "covered_lines": N, "pct": F}, ...},
  "overall": {"changed_lines": N, "covered_lines": N, "pct": F}
}
"""
import json
import re
import sys


HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def parse_unified_diff(path):
    """Return {new_file_path: set(added_line_numbers_in_new_file)}."""
    changed = {}
    current_file = None
    new_lineno = None

    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.rstrip("\n")
            if line.startswith("+++ "):
                target = line[4:]
                if target == "/dev/null":
                    current_file = None
                else:
                    # strip the leading "b/" prefix git adds
                    current_file = target.split("\t")[0]
                    if current_file.startswith("b/"):
                        current_file = current_file[2:]
                    changed.setdefault(current_file, set())
                continue
            if line.startswith("@@"):
                match = HUNK_RE.match(line)
                if match and current_file is not None:
                    new_lineno = int(match.group(1))
                continue
            if current_file is None or new_lineno is None:
                continue
            if line.startswith("+") and not line.startswith("+++"):
                changed[current_file].add(new_lineno)
                new_lineno += 1
            elif line.startswith("-") and not line.startswith("---"):
                # removed line: does not consume a new-file line number
                continue
            elif line.startswith("\\"):
                continue
            else:
                new_lineno += 1

    return changed


def match_lcov_path(rel_path, lcov_files):
    """lcov SF: entries are absolute build paths; match by suffix."""
    for lcov_path in lcov_files:
        if lcov_path == rel_path or lcov_path.endswith("/" + rel_path):
            return lcov_path
    return None


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 1

    diff_path, lcov_json_path = argv[1], argv[2]
    changed = parse_unified_diff(diff_path)

    with open(lcov_json_path, "r", encoding="utf-8") as handle:
        lcov = json.load(handle)
    lcov_files = lcov.get("files", {})

    result_files = {}
    overall_changed = overall_covered = 0

    for rel_path, lines in changed.items():
        if not lines:
            continue
        lcov_path = match_lcov_path(rel_path, lcov_files)
        if lcov_path is None:
            # No coverage data for this file (e.g. header-only, or not
            # built/instrumented) -- report as 0 coverable lines.
            result_files[rel_path] = {
                "changed_lines": 0,
                "covered_lines": 0,
                "pct": None,
            }
            continue

        file_line_data = {
            int(no): cnt for no, cnt in lcov_files[lcov_path]["lines"].items()
        }
        coverable = [no for no in lines if no in file_line_data]
        covered = [no for no in coverable if file_line_data[no] > 0]

        changed_count = len(coverable)
        covered_count = len(covered)
        pct = round((covered_count / changed_count) * 100.0, 2) if changed_count else None

        result_files[rel_path] = {
            "changed_lines": changed_count,
            "covered_lines": covered_count,
            "pct": pct,
        }
        overall_changed += changed_count
        overall_covered += covered_count

    overall_pct = (
        round((overall_covered / overall_changed) * 100.0, 2)
        if overall_changed
        else None
    )

    print(
        json.dumps(
            {
                "files": result_files,
                "overall": {
                    "changed_lines": overall_changed,
                    "covered_lines": overall_covered,
                    "pct": overall_pct,
                },
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
