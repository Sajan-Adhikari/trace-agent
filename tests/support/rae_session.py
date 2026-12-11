"""Scratch RAE sessions for tests that re-collect a copy of a run: writes the RAE's issue line for the
run's own session into a scratch ledger.
"""
import json
import secrets
import time
from pathlib import Path

WINDOW_S = 900


def issue_for(run_dir: Path, state: Path) -> dict:
    """Make the run's session known to the scratch RAE, as issued and without an outcome, and give the run
    a matching challenge.json. Copies of one run share its session."""
    run = json.loads((run_dir / "run.json").read_text())
    ledger = state / "nonce-ledger.jsonl"
    fields = ("session", "agent", "nonce", "epoch", "issued_at", "expires_at")
    for line in (ledger.read_text().splitlines() if ledger.exists() else []):
        entry = json.loads(line)
        if entry.get("session") == run["session_id"]:
            challenge = {k: entry[k] for k in fields}
            break
    else:
        path = run_dir / "challenge.json"
        if path.exists():
            challenge = json.loads(path.read_text())
        else:
            issued_at = int(time.time())
            challenge = {
                "session": run["session_id"], "agent": f"{run.get('fixture', 'gateway')}-fixture",
                "nonce": secrets.token_hex(32), "epoch": 1,
                "issued_at": issued_at, "expires_at": issued_at + WINDOW_S,
            }
        with open(ledger, "a") as f:
            f.write(json.dumps({"event": "issued", "state": "issued", "issuer": "rae", **challenge}) + "\n")
    (run_dir / "challenge.json").write_text(json.dumps(challenge, indent=2) + "\n")
    return challenge
