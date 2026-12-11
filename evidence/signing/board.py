"""Host client for the UNO R4 trace_signer firmware (firmware/protocol/README.md).

Every failure raises BoardError and nothing is retried, so the caller fails closed.
"""
import argparse
import glob
import hashlib
import os
import re
import time
from dataclasses import dataclass

import serial

BAUD = 115200
BANNER = "READY trace_signer"
DOMAIN_TRACE = "TRACE1"
DOMAIN_EAT = "EAT1"
REPLY_TIMEOUT_S = 5.0  # Sign is at most 665 ms on the chip; the rest is USB and wake.
_HEX128 = re.compile(r"^[0-9A-F]{128}$")
_HEX_ANY = re.compile(r"^(?:[0-9A-F]{2}){1,700}$")  # a COSE_Sign1 is at most 340 bytes
_SESSION = re.compile(r"[A-Za-z0-9._:-]{1,48}")


class BoardError(RuntimeError):
    """The board is unavailable or refused the request."""


@dataclass(frozen=True)
class Challenge:
    nonce: bytes
    session: str
    epoch: int

    def check(self) -> None:
        if len(self.nonce) != 32:
            raise BoardError(f"nonce must be 32 bytes, got {len(self.nonce)}")
        if not _SESSION.fullmatch(self.session):
            raise BoardError(f"session {self.session!r} must be 1-48 characters from A-Z a-z 0-9 . _ : -")
        if not (isinstance(self.epoch, int) and not isinstance(self.epoch, bool) and 0 <= self.epoch <= 0xFFFFFFFF):
            raise BoardError(f"epoch must be an unsigned 32-bit integer, got {self.epoch!r}")


def format_sign_request(kind: str, challenge: Challenge, digest: bytes) -> str:
    """The request line for `kind` ('TRACE' or 'EAT'): NAME DOMAIN nonce session epoch digest."""
    if kind not in ("TRACE", "EAT"):
        raise BoardError(f"unknown signing kind {kind!r}")
    challenge.check()
    if len(digest) != 32:
        raise BoardError(f"digest must be 32 bytes, got {len(digest)}")
    name, domain = ("SIGN_TRACE", DOMAIN_TRACE) if kind == "TRACE" else ("SIGN_EAT", DOMAIN_EAT)
    return f"{name} {domain} {challenge.nonce.hex().upper()} {challenge.session} {challenge.epoch} {digest.hex().upper()}"


def find_port() -> str:
    ports = sorted(glob.glob("/dev/cu.usbmodem*"))
    if not ports:
        raise BoardError("no UNO R4 found (no /dev/cu.usbmodem* port); is the board plugged in?")
    if len(ports) > 1:
        raise BoardError(f"several USB serial boards found {ports}; pass the port explicitly")
    return ports[0]


class Board:
    def __init__(self, port: str | None = None):
        self.port = port or find_port()
        try:
            self._ser = serial.Serial(self.port, BAUD, timeout=0.2)
        except serial.SerialException as exc:
            raise BoardError(f"cannot open {self.port}: {exc}") from exc
        self._handshake()

    def close(self) -> None:
        self._ser.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _readline(self, timeout_s: float) -> str | None:
        deadline = time.monotonic() + timeout_s
        buf = b""
        while time.monotonic() < deadline:
            buf += self._ser.read_until(b"\n")
            if buf.endswith(b"\n"):
                return buf.decode("ascii", errors="replace").strip()
        return None

    def _handshake(self) -> None:
        """Accept the boot banner or, if the board was already running, an answer to PUBKEY_EAT.
        Any other sketch replies ERR 2, something else or nothing."""
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if self._readline(deadline - time.monotonic()) == BANNER:
                return
        reply = self.raw("PUBKEY_EAT")
        if reply is None or reply.startswith("ERR 2 ") or not reply.startswith(("OK ", "ERR ")):
            raise BoardError(
                f"{self.port} is not running trace_signer (got {reply!r}); "
                "upload firmware/uno-r4/trace_signer"
            )

    def _request(self, line: str, reply_pattern: re.Pattern = _HEX128) -> bytes:
        name = line.split()[0]
        try:
            self._ser.reset_input_buffer()
            self._ser.write(line.encode("ascii") + b"\n")
            reply = self._readline(REPLY_TIMEOUT_S)
        except (OSError, serial.SerialException) as exc:  # the board left the USB bus mid-request
            raise BoardError(f"{self.port} failed during {name}: {exc}") from exc
        if reply is None:
            raise BoardError(f"no reply to {name} within {REPLY_TIMEOUT_S}s")
        if reply.startswith("ERR "):
            raise BoardError(f"board refused {name}: {reply}")
        if not reply.startswith("OK ") or not reply_pattern.match(reply[3:]):
            raise BoardError(f"malformed reply to {name}: {reply!r}")
        return bytes.fromhex(reply[3:])

    def public_key(self) -> bytes:
        """X||Y of the record key (slot 2)."""
        return self._request("PUBKEY")

    def public_key_eat(self) -> bytes:
        """X||Y of the EAT key (slot 0)."""
        return self._request("PUBKEY_EAT")

    def sign_trace(self, challenge: Challenge, digest: bytes) -> bytes:
        """64-byte r||s over `digest`, by the record key (slot 2)."""
        return self._request(format_sign_request("TRACE", challenge, digest))

    def sign_eat(self, challenge: Challenge, digest: bytes) -> bytes:
        """A complete COSE_Sign1 EAT, built and signed by the board with the EAT key (slot 0)."""
        return self._request(format_sign_request("EAT", challenge, digest), _HEX_ANY)

    def raw(self, line: str) -> str | None:
        """Send any line and return the reply line (the handshake's probe and the error-case tests)."""
        self._ser.reset_input_buffer()
        self._ser.write(line.encode("latin-1") + b"\n")
        return self._readline(REPLY_TIMEOUT_S)


if __name__ == "__main__":
    import p256_formats

    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--port")
    args = parser.parse_args()
    with Board(args.port) as board:
        from agentrust_trace.sign import jwk_thumbprint

        jwk = p256_formats.raw_public_key_to_jwk(board.public_key())
        eat_jwk = p256_formats.raw_public_key_to_jwk(board.public_key_eat())
        print(f"port:            {board.port}")
        print(f"record key:      {jwk_thumbprint(jwk)}  (slot 2)")
        print(f"EAT key:         {jwk_thumbprint(eat_jwk)}  (slot 0)")
        digest = hashlib.sha256(b"board self-check").digest()
        challenge = Challenge(nonce=os.urandom(32), session="board-selfcheck", epoch=1)
        sig = board.sign_trace(challenge, digest)
        p256_formats.verify_digest_signature(digest, sig, jwk)
        print(f"TRACE signature: {sig.hex().upper()}  (verifies)")
        cose = board.sign_eat(challenge, digest)
        print(f"EAT:             {len(cose)} bytes COSE_Sign1 (not verified here; see tests/positive/test_eat_firmware.py)")
