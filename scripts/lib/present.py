"""The readable lines the demo scripts print inside ui.sh's stages: header, steps, appraisal, verdict.
Display only: the RAE has already decided.
"""
import json
import os
import re
import sys
import time
from pathlib import Path

KEY = 13  # width of a "key:" column, as in ui_kv

# Colour as in ui.sh: only on a terminal, and not when NO_COLOR is set.
if sys.stdout.isatty() and not os.environ.get("NO_COLOR"):
    BOLD, GREEN, RED, RESET = "\033[1m", "\033[32m", "\033[31m", "\033[0m"
else:
    BOLD = GREEN = RED = RESET = ""


def title(text, note):
    print(f"\n    {BOLD}{text}{RESET} ({note})")


def decision(word):
    return f"{GREEN if word.startswith('allow') else RED}{word}{RESET}"


def kv(key, value, indent="    "):
    """An aligned 'key: value' line; an empty key continues the line above."""
    print(f"{indent}{(key + ':') if key else '':<{KEY}}{value}")


# What the checks a demonstration produces mean, by check name (or name prefix, longest wins).
# A reason that matches nothing is printed exactly as the RAE returned it.
MEANING = {
    "evidence.record_missing": "no signed session record was made",
    "evidence.challenge": "the run's challenge.json is missing or not the RAE's",
    "eat.none": "no device EAT: signed with the software key, not the ECC608",
    "eat.epoch": "the device EAT was made at an older epoch",
    "session.eat.signature": "the device EAT is not signed by the enrolled ECC608 key",
    "session.eat.enrollment": "the device EAT's key is not the enrolled one",
    "session.eat.": "the device EAT does not match this session record",
    "session.record.signature": "the session record's signature does not verify under the enrolled key",
    "session.record.key": "the session record names a key that is not enrolled",
    "session.file.": "a file the signed record binds was changed or removed after signing",
    "session.audit_chain": "cMCP's audit chain is broken: tool events deleted, reordered or changed",
    "session.claim.window": "cMCP's claim is outside the session's challenge window",
    "ledger.closed": "this session already has an outcome: the evidence is being reused",
    "ledger.epoch": "the session was issued at an older epoch",
    "ledger.expired": "the session's 900 s challenge window has ended",
    "ledger.nonce": "the nonce is not the one the RAE issued",
    "ledger.unknown": "the RAE never issued this session",
    "refvalue.": "differs from the approved reference value",
}
CHECK = re.compile(r"^([a-z_]+(?:\.[A-Za-z0-9_\-]+)+) \(([a-z]+)\)$")


def readable(reason):
    """'check (class)' gets its meaning after it; anything else is already a sentence."""
    m = CHECK.match(reason)
    if not m:
        return reason
    name = m.group(1)
    keys = [k for k in MEANING if name == k or (k.endswith(".") and name.startswith(k))]
    return f"{reason}: {MEANING[max(keys, key=len)]}" if keys else reason


def header(run_dir, signer, scenario):
    c = json.loads((Path(run_dir) / "challenge.json").read_text())
    kv("session", f"{c['session']}  (agent {c['agent']}, scenario {scenario})")
    window = c["expires_at"] - c["issued_at"]
    kv("challenge", f"nonce {c['nonce'][:8]}…{c['nonce'][-4:]}, epoch {c['epoch']}, {window} s to appraise")
    if signer == "software":
        kv("signer", "software key on the Mac (not the ECC608; no device EAT)")
    else:
        kv("signer", "ECC608 through the UNO R4 (session record and device EAT)")
    kv("output", run_dir)


STEP = re.compile(r"^\[(\d+)\]\s+(\S+)\s+->\s+(allowed|denied)(?::\s*(.*))?$")


def short_reason(text):
    """A denial's reason in one short line: the JSON error code, else the JSON error, else the message."""
    for field in ("error_code", "error"):
        m = re.search(rf'"{field}"\s*:\s*"([^"]+)"', text)
        if m:
            return m.group(1)
    text = text.replace("<", "").replace(">", "")
    return text if len(text) <= 70 else text[:67] + "..."


def steps(run_dir):
    out = Path(run_dir) / "fixture-stdout.txt"
    lines = out.read_text().splitlines() if out.exists() else []
    title("What the agent reports", "its own output, in fixture-stdout.txt")
    for line in lines:
        m = STEP.match(line)
        if m:
            n, name, result, reason = m.groups()
            tail = f"  {short_reason(reason)}" if result == "denied" and reason else ""
            print(f"      step {n}  {name:<19}{decision(result)}{tail}")
        elif line.startswith("fixture: "):
            print(f"      {line[len('fixture: '):]}")
        elif line and not line.startswith("scenario: "):
            print(f"      {line}")
    if not lines:
        print("      nothing (no fixture-stdout.txt)")
    print()


def result_of(path):
    path = Path(path) if path else None
    return json.loads(path.read_text()) if path and path.exists() else None


def evidence_summary(claims, source):
    title("What the evidence shows", f"the RAE's facts, {source}")
    facts = (claims or {}).get("facts")
    if not facts or (facts.get("transcript_complete") is None and not facts.get("tool_calls")):
        print("      no facts: there is no session record to read them from\n")
        return
    calls = facts.get("tool_calls") or []
    if calls:
        for c in calls:
            rule = "" if c["decision"] == "allow" else f"  ({c.get('rule') or 'no rule recorded'})"
            print(f"      cMCP       {c['tool']:<25}{decision(c['decision'])}{rule}")
    else:
        print("      cMCP       no tool calls")
    for d in facts.get("destinations") or []:
        print(f"      OpenShell  {d['destination']:<25}{decision(d['action'])} x{d['count']}")
    complete = facts.get("transcript_complete")
    word = {True: "complete", False: "NOT complete", None: "unknown"}[complete]
    print(f"      transcript {word} (gateway calls); input served: {'yes' if facts.get('input_served') else 'no'}\n")


def appraisal(run_dir, v):
    if "outcome" not in v:
        print("    what the evidence shows: no summary (the RAE wrote no appraisal)")
        kv("appraisal", f"nothing recorded: {v.get('error', v)}")
        return
    a = v.get("appraisal")  # absent in a dry run, which carries its facts itself and writes no file
    if "facts" in v:
        evidence_summary({"facts": v["facts"]}, "dry run, nothing signed")
    else:
        evidence_summary(result_of((a or {}).get("file")), "from the appraisal result")
    kv("outcome", f"{v['outcome']} (recorded: {v.get('recorded')})")
    details = {f"{f['check']} ({f['class']})": f["detail"] for f in v.get("findings", [])}
    for r in v.get("reasons", []):
        kv("reason", readable(r))
        if r in details:
            kv("", details[r])
    if v.get("obligations"):
        kv("obligations", ", ".join(v["obligations"]))
    lease = v.get("lease")
    if lease:
        until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(lease["expires_at"]))
        caps = ", ".join(lease["capabilities"]) or "no capabilities"
        approval = "; needs the operator's approval" if lease.get("needs_approval") else ""
        kv("lease", f"{lease['id']}  {caps}  until {until} ({lease['expires_at'] - lease['issued_at']} s{approval})")
        kv("", f"check: rae lease check {lease['id']}")
    else:
        kv("lease", "no lease")
    if not a:
        kv("appraisal", "none written (dry run)")
        return
    kv("appraisal", f"{a['file']}")
    kv("", "unsigned; the ledger's outcome event holds its SHA-256")


def verdict(v):
    if "outcome" not in v:
        print(f"\tthe RAE recorded nothing: {v.get('error', 'no answer')}")
    else:
        lease = "lease issued" if v.get("lease") else "no lease"
        reasons = v.get("reasons") or [""]
        more = f" (+{len(reasons) - 1} more)" if len(reasons) > 1 else ""
        print(f"{v['outcome']}\t{readable(reasons[0])}{more} ({lease})")


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "header" and len(argv) == 5:
        header(argv[2], argv[3], argv[4])
    elif cmd == "steps" and len(argv) == 3:
        steps(argv[2])
    elif cmd == "appraisal" and len(argv) == 3:
        appraisal(argv[2], json.load(sys.stdin))
    elif cmd == "verdict" and len(argv) == 2:
        verdict(json.load(sys.stdin))
    else:
        print("usage: present.py header RUN-DIR SIGNER SCENARIO | steps RUN-DIR | appraisal RUN-DIR | verdict",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
