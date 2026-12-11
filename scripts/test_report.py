#!/usr/bin/env python3
"""Run the three test suites and write the test catalog with a Result column to docs/test-results/<date>.md.
Usage: scripts/test_report.py [pytest options, such as --board --sandbox]
"""
import json
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "docs/test-catalog.md"
OUT_DIR = ROOT / "docs/test-results"
PYTHON = ROOT / ".trace_env/bin/python"
RUST_STATUS = {"ok": "Pass", "FAILED": "Fail", "ignored": "Skipped"}


def output(cmd, cwd=ROOT):
    return subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout


def python_results(pytest_args):
    with tempfile.TemporaryDirectory() as tmp:
        xml = Path(tmp) / "pytest.xml"
        output([PYTHON, "-m", "pytest", "tests", "-q", f"--junitxml={xml}", *pytest_args])
        cases = list(ET.parse(xml).getroot().iter("testcase"))
    for case in cases:
        tags = {child.tag for child in case}
        status = "Fail" if tags & {"failure", "error"} else "Skipped" if "skipped" in tags else "Pass"
        yield case.get("classname").replace(".", "/") + ".py", case.get("name"), status


def rust_results():
    file = None
    for line in output(["cargo", "test", "--release", "--no-fail-fast"], cwd=ROOT / "rae").splitlines():
        if m := re.match(r"\s+Running (?:unittests )?(\S+)", line):
            file = "rae/" + m[1]
        elif m := re.match(r"test (\S+) \.\.\. (ok|FAILED|ignored)", line):
            yield file, m[1], RUST_STATUS[m[2]]


def rego_results():
    for case in json.loads(output(["opa", "test", "rae/policy/", "--format", "json"])):
        status = "Fail" if case.get("fail") or case.get("error") else "Skipped" if case.get("skip") else "Pass"
        yield case["location"]["file"], case["name"], status


def names_in(cell):
    """`test_row[a]`, `[b]` means test_row[a] and test_row[b]."""
    names = []
    for name in re.findall(r"`([^`]+)`", cell):
        names.append(names[-1].split("[")[0] + name if name.startswith("[") else name)
    return names


def is_case(run_name, name):
    return run_name == name or run_name.endswith("::" + name) or ("[" not in name and run_name.startswith(name + "["))


def verdict(statuses):
    count = Counter(statuses)
    if not statuses:
        return "Not run"
    if count["Fail"]:
        return "Fail"
    if not count["Pass"]:
        return "Skipped"
    return f"Pass ({count['Skipped']} skipped)" if count["Skipped"] else "Pass"


def report(catalog, results):
    """The catalog's lines with a Result column on every table, and the totals per level."""
    lines, totals, matched = [], defaultdict(Counter), set()
    level = file = None
    for line in catalog.splitlines()[1:]:
        if line.startswith("## "):
            level = line[3:]
        elif m := re.match(r"`([\w/.]+\.(?:py|rs|rego))`", line):
            file = m[1]
        elif line.startswith("| Test "):
            line += " Result |"
        elif line.startswith("|---"):
            line += "---|"
        elif line.startswith("| `"):
            names = names_in(line.split("|")[1])
            hits = {run: status for run, status in results[file].items() if any(is_case(run, n) for n in names)}
            matched |= {(file, run) for run in hits}
            result = verdict(list(hits.values()))
            totals[level][result.split(" (")[0]] += 1
            line += f" {result} |"
        lines.append(line)
    unlisted = sorted((f, run) for f, runs in results.items() for run in runs if (f, run) not in matched)
    return lines, totals, unlisted


def main():
    pytest_args = sys.argv[1:]
    results = defaultdict(dict)
    for suite in (python_results(pytest_args), rust_results(), rego_results()):
        for file, name, status in suite:
            results[file][name] = status

    lines, totals, unlisted = report(CATALOG.read_text(), results)
    commit = output(["git", "rev-parse", "--short", "HEAD"]).strip()
    if output(["git", "status", "--porcelain"]).strip():
        commit += " with uncommitted changes"
    columns = ["Pass", "Fail", "Skipped", "Not run"]
    head = [
        f"# Test results, {date.today()}",
        "",
        f"Commit {commit}. Made by `{' '.join(['scripts/test_report.py', *pytest_args])}`: the test catalog",
        "with the result of each test in this run. A row that names several cases passes only if all of them pass.",
        "",
        "| Level | " + " | ".join(columns) + " |",
        "|---|" + "---|" * len(columns),
        *(f"| {level} | " + " | ".join(str(count[c]) for c in columns) + " |" for level, count in totals.items()),
    ]
    tail = ["", "## Run but not in the catalog", "", *(f"- `{file}` `{name}`" for file, name in unlisted)] if unlisted else []

    OUT_DIR.mkdir(exist_ok=True)
    out = OUT_DIR / f"{date.today()}.md"
    out.write_text("\n".join(head + lines + tail) + "\n")
    print(f"{out.relative_to(ROOT)}: " + ", ".join(f"{sum(c[col] for c in totals.values())} {col.lower()}" for col in columns))
    return 1 if any(count["Fail"] for count in totals.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
