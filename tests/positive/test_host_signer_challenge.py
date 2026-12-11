"""No-board tests for the host side of the trace_signer protocol (board.py): request lines, the handshake
and replies, against a scripted fake serial port.
"""
import time

import pytest

import board
from board import Challenge, Board, BoardError, format_sign_request

N = bytes(range(32))
D = bytes(range(100, 132))
C = Challenge(nonce=N, session="20261010T181350Z-0d6337a6", epoch=7)
BANNER = "READY trace_signer"
OTHER_SKETCH = "READY other_sketch 1"
KEY = "AB" * 64
MAX_UINT32 = 4294967295


def test_sign_trace_line_is_exactly_name_domain_nonce_session_epoch_digest():
    line = format_sign_request("TRACE", C, D)
    assert line == f"SIGN_TRACE TRACE1 {N.hex().upper()} 20261010T181350Z-0d6337a6 7 {D.hex().upper()}"


def test_sign_eat_line_uses_the_eat1_domain():
    assert format_sign_request("EAT", C, D).startswith("SIGN_EAT EAT1 ")


def test_longest_request_fits_the_256_byte_line_limit():
    longest = format_sign_request("TRACE", Challenge(nonce=N, session="x" * 48, epoch=MAX_UINT32), D)
    assert len(longest + "\n") <= 256


BAD_REQUESTS = {
    "nonce of 31 bytes": lambda: format_sign_request("TRACE", Challenge(N[:31], "s", 1), D),
    "empty session": lambda: format_sign_request("TRACE", Challenge(N, "", 1), D),
    "session of 49 characters": lambda: format_sign_request("TRACE", Challenge(N, "a" * 49, 1), D),
    "session ending in a newline": lambda: format_sign_request("TRACE", Challenge(N, "a\n", 1), D),
    "negative epoch": lambda: format_sign_request("TRACE", Challenge(N, "s", -1), D),
    "epoch 2^32": lambda: format_sign_request("TRACE", Challenge(N, "s", 2**32), D),
    "epoch True": lambda: format_sign_request("TRACE", Challenge(N, "s", True), D),
    "epoch as a string": lambda: format_sign_request("TRACE", Challenge(N, "s", "1"), D),
    "digest of 31 bytes": lambda: format_sign_request("TRACE", C, D[:31]),
    "unknown kind": lambda: format_sign_request("PUBKEY", C, D),
}


@pytest.mark.parametrize("label", BAD_REQUESTS)
def test_invalid_request_is_rejected_before_sending(label):
    with pytest.raises(BoardError):
        BAD_REQUESTS[label]()


def test_epoch_0_and_4294967295_are_allowed():
    assert format_sign_request("EAT", Challenge(N, "s", 0), D).split()[4] == "0"
    assert format_sign_request("EAT", Challenge(N, "s", MAX_UINT32), D).split()[4] == str(MAX_UINT32)


class FakeSerial:
    """Answers each written line from `script` (dict line -> reply) and shows `banner` at open."""

    def __init__(self, banner: str | None, script: dict[str, str]):
        self.buf = (banner + "\n").encode() if banner else b""
        self.script = script
        self.written: list[str] = []

    def read_until(self, _term=b"\n"):
        if b"\n" in self.buf:
            i = self.buf.index(b"\n") + 1
            out, self.buf = self.buf[:i], self.buf[i:]
            return out
        time.sleep(0.01)
        return b""

    def reset_input_buffer(self):
        self.buf = b""

    def write(self, data: bytes):
        line = data.decode("latin-1").rstrip("\n")
        self.written.append(line)
        self.buf += (self.script.get(line, "ERR 2 unknown_request") + "\n").encode()

    def close(self):
        pass


@pytest.fixture
def open_fake(monkeypatch):
    """Factory: a Board talking to a scripted fake port (`._fake` holds the port)."""
    def make(banner, script) -> Board:
        fake = FakeSerial(banner, script)
        monkeypatch.setattr(board.serial, "Serial", lambda *a, **k: fake)
        signer = Board("/dev/fake")
        signer._fake = fake
        return signer
    return make


def test_another_sketch_is_refused_with_a_clear_message(open_fake):
    with pytest.raises(BoardError, match="not running trace_signer .*upload firmware/uno-r4/trace_signer"):
        open_fake(OTHER_SKETCH, {})


def test_no_banner_but_pubkey_eat_answered_is_accepted(open_fake):
    assert open_fake(None, {"PUBKEY_EAT": "OK " + KEY}) is not None


def test_no_banner_and_a_chip_error_to_pubkey_eat_is_still_accepted(open_fake):
    assert open_fake(None, {"PUBKEY_EAT": "ERR 12 chip_failed_pubkey_eat"}) is not None


def test_no_banner_and_pubkey_eat_unknown_is_refused(open_fake):
    with pytest.raises(BoardError, match="not running trace_signer "):
        open_fake(None, {})


def test_no_banner_and_a_garbage_reply_is_refused(open_fake):
    with pytest.raises(BoardError, match="not running trace_signer "):
        open_fake(None, {"PUBKEY_EAT": "garbage"})


REPLY_HEX = "A1B2" * 100  # a 200-byte answer, longer than a signature


@pytest.fixture
def signer(open_fake):
    return open_fake(BANNER, {
        "PUBKEY": "OK " + KEY,
        "PUBKEY_EAT": "OK " + KEY,
        format_sign_request("TRACE", C, D): "OK " + "11" * 64,
        format_sign_request("EAT", C, D): "OK " + REPLY_HEX,
    })


@pytest.fixture
def faulty_signer(open_fake):
    return open_fake(BANNER, {
        format_sign_request("TRACE", C, D): "OK " + "11" * 63,
        format_sign_request("EAT", C, D): "ERR 8 nonce_replayed",
    })


def test_public_key_and_public_key_eat_return_64_bytes(signer):
    assert len(signer.public_key()) == 64
    assert len(signer.public_key_eat()) == 64


def test_sign_trace_returns_the_64_byte_signature(signer):
    assert signer.sign_trace(C, D) == bytes.fromhex("11" * 64)


def test_sign_eat_returns_a_long_cose_reply_in_full(signer):
    assert signer.sign_eat(C, D) == bytes.fromhex(REPLY_HEX)


def test_sign_trace_refuses_a_reply_that_is_not_exactly_128_hex(faulty_signer):
    with pytest.raises(BoardError, match="malformed"):
        faulty_signer.sign_trace(C, D)


def test_an_err_reply_raises_with_the_boards_error(faulty_signer):
    with pytest.raises(BoardError, match="ERR 8 nonce_replayed"):
        faulty_signer.sign_eat(C, D)
