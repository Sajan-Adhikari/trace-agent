"""Hardware test: the broker's freshness rules (nonce replay per command, epoch never goes down).
RAISES THE BOARD'S EPOCH to the maximum: `--board-freshness raise`, replug, then `--board-freshness after-reset`.
"""
import json
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

D = "CD" * 32
SESSION = "freshness"
HANDOFF = Path(tempfile.gettempdir()) / "trace_freshness_phase1.json"
MAX_EPOCH = 4294967295

raise_phase = pytest.mark.board_freshness_raise
after_reset = pytest.mark.board_freshness_after_reset


def nonce() -> str:
    return os.urandom(32).hex().upper()


@pytest.fixture(scope="module")
def sign(signer):
    """sign("trace" or "eat", nonce, epoch) -> the board's reply line."""
    def do(kind: str, n: str, epoch: int) -> str:
        name, domain = ("SIGN_TRACE", "TRACE1") if kind == "trace" else ("SIGN_EAT", "EAT1")
        return signer.raw(f"{name} {domain} {n} {SESSION} {epoch} {D}") or "<no reply>"
    return do


def accepted(reply: str) -> bool:
    return reply.startswith("OK ")


@pytest.fixture(scope="module")
def nonces():
    """Nonces that one test uses and a later one uses again."""
    return SimpleNamespace(replay=nonce(), stale=nonce(), last=nonce())


@pytest.fixture(scope="module")
def clean_board(sign):
    probe = sign("trace", nonce(), 1)
    if probe.startswith("ERR 9 "):
        pytest.exit("the board already holds an epoch above 1 from an earlier run: unplug and replug it, then rerun",
                    returncode=1)
    return probe


@raise_phase
def test_sign_trace_with_a_new_nonce_is_accepted(clean_board, sign, nonces):
    assert accepted(r := sign("trace", nonces.replay, 1)), r


@raise_phase
def test_sign_trace_with_the_same_nonce_is_refused_8(clean_board, sign, nonces):
    assert (r := sign("trace", nonces.replay, 1)).startswith("ERR 8 "), r


@raise_phase
def test_sign_eat_with_that_same_nonce_is_accepted_nonces_are_separate_per_command(clean_board, sign, nonces):
    assert accepted(r := sign("eat", nonces.replay, 1)), r


@raise_phase
def test_sign_eat_with_the_same_nonce_again_is_refused_8(clean_board, sign, nonces):
    assert (r := sign("eat", nonces.replay, 1)).startswith("ERR 8 "), r


@raise_phase
def test_a_higher_epoch_2_is_accepted(clean_board, sign):
    assert accepted(r := sign("trace", nonce(), 2)), r


@raise_phase
def test_sign_trace_with_a_lower_epoch_is_refused_9(clean_board, sign, nonces):
    assert (r := sign("trace", nonces.stale, 1)).startswith("ERR 9 "), r


@raise_phase
def test_sign_eat_with_a_lower_epoch_is_refused_9(clean_board, sign):
    assert (r := sign("eat", nonce(), 1)).startswith("ERR 9 "), r


@raise_phase
def test_a_refused_request_burned_no_nonce_the_same_nonce_works_with_epoch_2(clean_board, sign, nonces):
    assert accepted(r := sign("trace", nonces.stale, 2)), r


@raise_phase
def test_the_same_epoch_2_is_accepted(clean_board, sign):
    assert accepted(r := sign("eat", nonce(), 2)), r


@raise_phase
def test_the_largest_epoch_is_accepted(clean_board, sign):
    assert accepted(r := sign("trace", nonce(), MAX_EPOCH)), r


@raise_phase
def test_last_nonce_before_the_power_cycle_is_accepted_and_handed_to_part_2(clean_board, sign, nonces):
    assert accepted(r := sign("trace", nonces.last, MAX_EPOCH)), r
    HANDOFF.write_text(json.dumps({"nonce": nonces.last}))


@pytest.fixture(scope="module")
def handed_off_nonce():
    if not HANDOFF.exists():
        pytest.exit(f"{HANDOFF} not found: run --board-freshness raise first", returncode=1)
    yield json.loads(HANDOFF.read_text())["nonce"]
    HANDOFF.unlink(missing_ok=True)


@after_reset
def test_after_the_power_cycle_the_epoch_is_forgotten_epoch_1_is_accepted(handed_off_nonce, sign):
    assert accepted(r := sign("trace", nonce(), 1)), r + "  (was the board really power-cycled?)"


@after_reset
def test_after_the_power_cycle_the_old_nonce_is_accepted_again(handed_off_nonce, sign):
    assert accepted(r := sign("trace", handed_off_nonce, 1)), r
