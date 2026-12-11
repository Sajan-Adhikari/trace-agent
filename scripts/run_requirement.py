#!/usr/bin/env python3
"""Run the tests that docs/requirements-guide.md names for one requirement, a group or all of them.

Usage: scripts/run_requirement.py FR-1.1 | FR-1 | all [--board] [--board-freshness raise]
       scripts/run_requirement.py --check
"""
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs" / "requirements-guide.md"
PYTHON = ROOT / ".trace_env" / "bin" / "python"
FAILED = {"FAILED", "ERROR", "FAIL"}


def read_guide() -> dict:
    reqs, current = {}, None
    for line in GUIDE.read_text().splitlines():
        if m := re.match(r"## (FR-\d+\.\d+) (.+)", line):
            current = reqs.setdefault(m[1], {"title": m[2], "tests": []})
        elif current and line.startswith("| `"):
            if not (m := re.match(r"\| `([^`]+::[^`]+)` \| (.+?) \| (.+?) \|$", line)):
                sys.exit(f"{GUIDE.name}: cannot read this row: {line}")
            current["tests"].append({"id": m[1], "checks": m[2].replace("`", ""), "input": m[3]})
    return reqs


def select(reqs: dict, arg: str) -> list:
    chosen = list(reqs) if arg == "all" else [r for r in reqs if r == arg or r.startswith(arg + ".")]
    if not chosen:
        sys.exit(f"{arg} is not in {GUIDE.name}")
    return chosen


def by_file(ids: list, suffix: str) -> dict:
    files = {}
    for test_id in ids:
        path, name = test_id.split("::", 1)
        if path.endswith(suffix):
            files.setdefault(path, []).append((test_id, name))
    return files


def run(cmd: list, cwd: Path = ROOT) -> str:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True).stdout


def pytest_nodes(ids: list) -> list:
    files = list(dict.fromkeys(i.split("::")[0] for i in ids))
    return run([str(PYTHON), "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", *files]).splitlines()


def exists(test_id: str, nodes: list) -> bool:
    return any(n == test_id or n.startswith(test_id + "[") for n in nodes)


def pytest_results(ids: list, flags: list) -> dict:
    """Each listed id -> its cases as (status, skip reason); an id without [case] covers all its cases."""
    ids = [i for i in ids if i.split("::")[0].endswith(".py")]
    if not ids:
        return {}
    # One block per file: a module's board fixtures sign once, and their epochs must not go down.
    ids = [i for path in dict.fromkeys(i.split("::")[0] for i in ids) for i in ids if i.split("::")[0] == path]
    nodes = pytest_nodes(ids)
    existing = [i for i in ids if exists(i, nodes)]  # pytest runs nothing if one id is unknown
    if not existing:
        return {i: [] for i in ids}
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.xml"
        out = run([str(PYTHON), "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={report}", *flags, *existing])
        found = []
        for case in ET.parse(report).iter("testcase") if report.exists() else []:
            node = case.get("classname").replace(".", "/") + ".py::" + case.get("name")
            outcome = next((c for c in case if c.tag in ("failure", "error", "skipped")), None)
            status = {"failure": "FAILED", "error": "ERROR", "skipped": "SKIPPED"}.get(getattr(outcome, "tag", ""), "PASSED")
            found.append((node, status, outcome.get("message", "") if status == "SKIPPED" else ""))
    for line in out.splitlines():
        if line.startswith("!") and "Exit" in line:
            print(f"pytest stopped: {line.strip('! ')}")
    return {i: [(s, why) for node, s, why in found if node == i or node.startswith(i + "[")] for i in ids}


def rust_results(ids: list) -> dict:
    results = {}
    for path, tests in by_file(ids, ".rs").items():
        out = run(["cargo", "test", "--release", "--test", Path(path).stem, "--", "--exact", *[n for _, n in tests]],
                  ROOT / "rae")
        for test_id, name in tests:
            m = re.search(rf"^test {re.escape(name)} \.\.\. (\w+)", out, re.M)
            results[test_id] = [({"ok": "PASSED", "ignored": "SKIPPED"}.get(m[1], "FAILED"), "")] if m else []
    return results


def rego_results(ids: list) -> dict:
    results = {}
    for path, tests in by_file(ids, ".rego").items():
        package = re.search(r"^package (\S+)", (ROOT / path).read_text(), re.M)[1]
        prefix = r"data\." + re.escape(package) + r"\."
        names = "|".join(re.escape(n) for _, n in tests)
        out = run(["opa", "test", str((ROOT / path).parent), "-v", "-r", f"^{prefix}({names})$"])
        for test_id, name in tests:
            m = re.search(rf"^{prefix}{re.escape(name)}: (\w+)", out, re.M)
            results[test_id] = [({"PASS": "PASSED"}.get(m[1], "FAILED"), "")] if m else []
    return results


def verdict(cases: list) -> str:
    statuses = {s for s, _ in cases}
    if not cases:
        return "NOT FOUND"
    if FAILED & statuses:
        return "FAIL"
    return "SKIP" if statuses == {"SKIPPED"} else "PASS"


def report(reqs: dict, chosen: list, flags: list) -> int:
    ids = list(dict.fromkeys(t["id"] for r in chosen for t in reqs[r]["tests"]))
    results = {**pytest_results(ids, flags), **rust_results(ids), **rego_results(ids)}
    counts = {"PASS": 0, "FAIL": 0, "SKIP": 0}
    for r in chosen:
        print(f"\n{r}  {reqs[r]['title']}")
        verdicts = []
        for t in reqs[r]["tests"]:
            cases = results.get(t["id"], [])
            v = verdict(cases)
            verdicts.append(v)
            count = f" ({len(cases)} cases)" if len(cases) > 1 else ""
            why = next((w for s, w in cases if s == "SKIPPED" and w), "") if v == "SKIP" else ""
            print(f"  {v:<9} {t['id']}{count}\n            {t['checks']}  [{t['input']}]"
                  + (f"\n            skipped: {why}" if why else ""))
        if not verdicts:
            print("  no tests named")
        overall = ("FAIL" if not verdicts or {"FAIL", "NOT FOUND"} & set(verdicts)
                   else "SKIP" if "PASS" not in verdicts else "PASS")
        counts[overall] += 1
        skipped = verdicts.count("SKIP")
        print(f"  => {overall}" + (f" ({skipped} of {len(verdicts)} skipped)" if skipped and overall == "PASS" else ""))
    print(f"\n{len(chosen)} requirements: {counts['PASS']} pass, {counts['FAIL']} fail, {counts['SKIP']} skipped")
    return 1 if counts["FAIL"] else 0


def check(reqs: dict) -> int:
    """Every test the guide names must exist."""
    ids = list(dict.fromkeys(t["id"] for r in reqs.values() for t in r["tests"]))
    py = [i for i in ids if i.split("::")[0].endswith(".py")]
    nodes = pytest_nodes(py)
    missing = [i for i in py if not exists(i, nodes)]
    for path, tests in by_file(ids, ".rs").items():
        listed = run(["cargo", "test", "--release", "--test", Path(path).stem, "--", "--list"], ROOT / "rae")
        missing += [i for i, n in tests if f"{n}: test" not in listed.splitlines()]
    for path, tests in by_file(ids, ".rego").items():
        text = (ROOT / path).read_text()
        missing += [i for i, n in tests if not re.search(rf"^{re.escape(n)}\b", text, re.M)]
    for i in missing:
        print(f"NOT FOUND  {i}")
    print(f"{len(ids)} tests named for {len(reqs)} requirements; {len(missing)} not found")
    return 1 if missing else 0


def main() -> int:
    args = sys.argv[1:]
    reqs = read_guide()
    if args == ["--check"]:
        return check(reqs)
    flags, rest = [], []
    while args:
        a = args.pop(0)
        if a == "--board":
            flags.append(a)
        elif a == "--board-freshness" and args:
            flags += [a, args.pop(0)]
        else:
            rest.append(a)
    if len(rest) != 1:
        sys.exit(__doc__)
    return report(reqs, select(reqs, rest[0]), flags)


if __name__ == "__main__":
    sys.exit(main())
