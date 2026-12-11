"""The Rust binaries the tests use: `trace-verify` and `rae`, built once per test session (release).
`check_bundle(run_dir, now=None)` returns the problems `trace-verify` printed; [] means the record verified.
"""
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / "rae" / "target" / "release"
RAE = RELEASE / "rae"
BIN = RELEASE / "trace-verify"
_built = False


def build() -> None:
    global _built
    if not _built:
        subprocess.run(["cargo", "build", "--release", "--quiet"], cwd=ROOT / "rae", check=True)
        _built = True


def check_bundle(run_dir: Path, now: int | None = None) -> list[str]:
    build()
    if now is None:
        now = json.loads((Path(run_dir) / "session-record.trace.json").read_text())["iat"]
    cmd = [str(BIN), str(run_dir), "--now", str(now)]
    p = subprocess.run(cmd, capture_output=True, text=True)
    assert p.returncode in (0, 1), f"trace-verify exited {p.returncode}: {p.stderr}"
    return [line[4:] for line in p.stdout.splitlines() if line.startswith("  - ")]
