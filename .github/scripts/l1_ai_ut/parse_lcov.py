#!/usr/bin/env python3
"""Parse an lcov tracefile (coverage.info) into per-file and overall
line/function coverage statistics.

Usage:
    parse_lcov.py <coverage.info> [--json]

Without --json, prints a human readable table. With --json, prints a JSON
document shaped like:

{
  "files": {
    "<path>": {"lines_found": N, "lines_hit": N, "line_pct": F,
               "funcs_found": N, "funcs_hit": N, "func_pct": F,
               "lines": {"<lineno>": <hitcount>, ...}},
    ...
  },
  "overall": {"lines_found": N, "lines_hit": N, "line_pct": F,
              "funcs_found": N, "funcs_hit": N, "func_pct": F}
}
"""
import json
import sys


def pct(hit, found):
    if found == 0:
        return 100.0
    return round((hit / found) * 100.0, 2)


def parse_lcov(path):
    files = {}
    current = None
    current_name = None

    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if line.startswith("SF:"):
                current_name = line[3:]
                current = {
                    "lines_found": 0,
                    "lines_hit": 0,
                    "funcs_found": 0,
                    "funcs_hit": 0,
                    "lines": {},
                }
                files[current_name] = current
            elif line.startswith("DA:") and current is not None:
                rest = line[3:].split(",")
                lineno, count = int(rest[0]), int(rest[1])
                current["lines"][lineno] = count
            elif line.startswith("LF:") and current is not None:
                current["lines_found"] = int(line[3:])
            elif line.startswith("LH:") and current is not None:
                current["lines_hit"] = int(line[3:])
            elif line.startswith("FNF:") and current is not None:
                current["funcs_found"] = int(line[4:])
            elif line.startswith("FNH:") and current is not None:
                current["funcs_hit"] = int(line[4:])
            elif line == "end_of_record":
                current = None
                current_name = None

    overall = {"lines_found": 0, "lines_hit": 0, "funcs_found": 0, "funcs_hit": 0}
    for stats in files.values():
        stats["line_pct"] = pct(stats["lines_hit"], stats["lines_found"])
        stats["func_pct"] = pct(stats["funcs_hit"], stats["funcs_found"])
        overall["lines_found"] += stats["lines_found"]
        overall["lines_hit"] += stats["lines_hit"]
        overall["funcs_found"] += stats["funcs_found"]
        overall["funcs_hit"] += stats["funcs_hit"]

    overall["line_pct"] = pct(overall["lines_hit"], overall["lines_found"])
    overall["func_pct"] = pct(overall["funcs_hit"], overall["funcs_found"])

    return {"files": files, "overall": overall}


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 1

    as_json = "--json" in argv[2:]
    result = parse_lcov(argv[1])

    if as_json:
        print(json.dumps(result))
        return 0

    print(f"{'File':60s} {'Line %':>8s} {'Func %':>8s}")
    for name, stats in sorted(result["files"].items()):
        print(f"{name:60s} {stats['line_pct']:8.2f} {stats['func_pct']:8.2f}")
    overall = result["overall"]
    print(f"{'OVERALL':60s} {overall['line_pct']:8.2f} {overall['func_pct']:8.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
