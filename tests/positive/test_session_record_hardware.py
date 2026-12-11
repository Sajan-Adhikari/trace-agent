"""The session record's hardware path without the board: a fake board stands in for the UNO R4,
so what the builder sends it and what it writes can be checked anywhere."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import build
from board import BoardError
from record import b64url
from enrollment import EAT_KEY_PATH, RECORD_KEY_PATH, load
import p256_formats
import signers
from rust_verify import check_bundle
from signers import Ecc608Signer, SigningError
from signers import record_digest

ROOT = Path(__file__).resolve().parents[2]

NEW_FILES = {"session-provenance.json", "session-record.trace.json", "session-record.eat.cbor"}


class FakeBoard:
    def __init__(self, refuse_eat=False):
        self.requests, self.refuse_eat = [], refuse_eat

    def sign_trace(self, challenge, digest):
        self.requests.append(("TRACE", challenge, digest))
        return b"\x01" * 64

    def sign_eat(self, challenge, digest):
        self.requests.append(("EAT", challenge, digest))
        if self.refuse_eat:
            raise BoardError("board refused SIGN_EAT: ERR 8 nonce_replayed")
        return b"fake eat"

    def close(self):
        pass


@pytest.fixture
def run_copy(tmp_path, gateway_run):
    copy = tmp_path / gateway_run.name
    shutil.copytree(gateway_run, copy, symlinks=True)
    for name in NEW_FILES:
        (copy / name).unlink(missing_ok=True)
    for pattern in ("appraisal*.json", "appraisal*.ear.jwt"):
        for ear in copy.glob(pattern):
            ear.unlink()
    return copy


def signer(board):
    return Ecc608Signer(board, load(RECORD_KEY_PATH), load(EAT_KEY_PATH))


def test_board_gets_the_challenge_and_the_record_digest(run_copy):
    board = FakeBoard()
    signed = build.build(run_copy, hardware=signer(board))
    challenge = json.loads((run_copy / "challenge.json").read_text())
    nonce = bytes.fromhex(challenge["nonce"])
    digest = record_digest(signed)
    assert [(kind, c.nonce, c.session, c.epoch, d) for kind, c, d in board.requests] == [
        (kind, nonce, challenge["session"], challenge["epoch"], digest) for kind in ("TRACE", "EAT")]
    assert signed["cnf"]["jwk"] == load(RECORD_KEY_PATH).jwk
    assert signed["runtime"]["nonce"] == b64url(nonce)
    assert {p.name for p in run_copy.iterdir()} >= NEW_FILES
    assert (run_copy / "session-record.eat.cbor").read_bytes() == b"fake eat"


def test_eat_refused_writes_nothing(run_copy):
    with pytest.raises(build.BuildError, match="EAT failed"):
        build.build(run_copy, hardware=signer(FakeBoard(refuse_eat=True)))
    assert not any((run_copy / n).exists() for n in NEW_FILES)
    assert not list(run_copy.glob(".*.tmp"))


def test_no_board_writes_nothing(run_copy):
    out = subprocess.run([sys.executable, str(ROOT / "evidence/session_record/build.py"), str(run_copy),
                          "--port", "/dev/no-such-board"], capture_output=True, text=True)
    assert out.returncode == 1
    assert "hardware signer unavailable" in out.stderr
    assert not any((run_copy / n).exists() for n in NEW_FILES)


def test_what_the_board_returns_is_saved_as_received_and_the_verifier_rejects_it(run_copy):
    """The builder judges nothing: the fake board's signature and EAT are written as returned."""
    signed = build.build(run_copy, hardware=signer(FakeBoard()))
    assert (run_copy / "session-record.eat.cbor").read_bytes() == b"fake eat"
    problems = check_bundle(run_copy, now=signed["iat"])
    assert [p.split(" ")[0] for p in problems] == ["session.record.signature"], problems


def test_wrong_slot_0_key_is_refused_before_signing(monkeypatch):
    slot2_xy = p256_formats.jwk_to_raw_public_key(load(RECORD_KEY_PATH).jwk)
    signs = []

    class WrongSlot0Board:
        def __init__(self, port=None): pass
        def public_key(self): return slot2_xy
        def public_key_eat(self): return slot2_xy  # not the enrolled slot 0 key
        def sign_trace(self, *a): signs.append(a); raise AssertionError
        def sign_eat(self, *a): signs.append(a); raise AssertionError
        def close(self): pass

    monkeypatch.setattr(signers, "Board", WrongSlot0Board)
    with pytest.raises(SigningError, match="ecc608-0x36-slot0"):
        signers.open_ecc608(None)
    assert not signs
