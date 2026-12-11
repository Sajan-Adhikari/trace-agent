"""`--signer software` signs with the software key and never touches the board (stubbed away here)."""
import json
import runpy
import shutil
import sys

import pytest

import board
from runs import ROOT

BUILD = ROOT / "evidence" / "session_record" / "build.py"
WRITTEN = ("session-provenance.json", "session-record.trace.json", "session-record.eat.cbor")


@pytest.fixture
def scratch_run(gateway_run, tmp_path):
    copy = tmp_path / gateway_run.name
    shutil.copytree(gateway_run, copy)
    for name in WRITTEN:
        (copy / name).unlink(missing_ok=True)
    for pattern in ("appraisal*.json", "appraisal*.ear.jwt"):
        for ear in copy.glob(pattern):
            ear.unlink()
    return copy


@pytest.fixture
def plain_run(monkeypatch, scratch_run):
    """Run build.py with the board gone. Returns a function giving (exit status, whether the serial layer was touched)."""
    touched = []

    def no_board() -> str:
        raise board.BoardError("no UNO R4 found (no /dev/cu.usbmodem* port); is the board plugged in?")

    def forbidden_serial(*a, **k):
        touched.append(a)
        raise AssertionError("test must not open a serial port")

    monkeypatch.setattr(board, "find_port", no_board)
    monkeypatch.setattr(board.serial, "Serial", forbidden_serial)
    monkeypatch.syspath_prepend(str(BUILD.parent))

    def run(*extra: str):
        monkeypatch.setattr(sys, "argv", [str(BUILD), str(scratch_run), *extra])
        try:
            runpy.run_path(str(BUILD), run_name="__main__")
            status = 0
        except SystemExit as exc:
            status = exc.code
        return status, bool(touched)

    return run


def written(run) -> list[str]:
    return [n for n in WRITTEN if (run / n).exists()]


def test_explicit_signer_software_still_signs_without_the_board(plain_run, scratch_run):
    status, touched = plain_run("--signer", "software")
    assert status in (0, None), f"status={status!r}"
    assert written(scratch_run) == ["session-provenance.json", "session-record.trace.json"]
    assert not touched
    record = json.loads((scratch_run / "session-record.trace.json").read_text())
    assert record["cnf"]["jwk"]["kty"] == "OKP", "the software key is Ed25519, not the ECC608's P-256"
