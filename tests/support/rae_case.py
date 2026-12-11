"""Helpers for tests that run the `rae` binary against a scratch copy of a real run.
`Case` gives the copy its own ledger and keys, so the real evidence is never touched.
"""
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import rae_session
from rust_verify import RAE  # built once per session by tests/conftest.py

ROOT = Path(__file__).resolve().parents[2]

REAL_LEDGER = ROOT / "rae" / "state" / "nonce-ledger.jsonl"


class Case:
    def __init__(self, scratch: Path, source: Path, name: str):
        self.dir = Path(tempfile.mkdtemp(dir=scratch, prefix=name.replace(" ", "-")[:20] + "-"))
        self.run = self.dir / source.name
        shutil.copytree(source, self.run)
        self.state = self.dir / "state"
        self.state.mkdir()
        challenge = rae_session.issue_for(self.run, self.state)
        # the run's own epoch (the real epoch moves on with each recovery)
        (self.state / "epoch.json").write_text(json.dumps({"epoch": challenge["epoch"], "issuer": "rae"}))
        self.keys = self.dir / "keys"
        shutil.copytree(ROOT / "trust" / "keys", self.keys)
        self.issued_at = challenge["issued_at"]

    def rae(self, *args: str, at: int = 60) -> tuple[int, dict]:
        """Run `rae` on this case's ledger, with the clock `at` seconds after the challenge was issued."""
        out = subprocess.run([str(RAE), "--state-dir", str(self.state), "--now", str(self.issued_at + at), *args],
                             capture_output=True, text=True)
        return out.returncode, (json.loads(out.stdout) if out.stdout.strip() else {})

    def appraise(self, at: int = 60, *extra: str) -> tuple[int, dict]:
        return self.rae("appraise", str(self.run), "--keys-dir", str(self.keys), *extra, at=at)


def findings(result: dict) -> set[str]:
    """The `check:class` names of a verdict's findings."""
    return {f"{f['check']}:{f['class']}" for f in result.get("findings", [])}
