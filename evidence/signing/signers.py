"""Hardware signing of a session record with the ECC608 through the UNO R4.
open_ecc608 checks the board holds the enrolled keys; every failure raises SigningError.
"""
import hashlib
from typing import Any

import rfc8785

from agentrust_trace.sign import jwk_thumbprint

from enrollment import EAT_KEY_PATH, RECORD_KEY_PATH, Enrollment, EnrollmentError, load
from board import Challenge, Board, BoardError
from p256_formats import P256FormatError, b64url, raw_public_key_to_jwk
from repo_files import rel


def signing_input(record: dict[str, Any]) -> bytes:
    """RFC 8785 canonical bytes of the record without `signature` (TRACE v0.2 §3.2.2)."""
    return rfc8785.dumps({k: v for k, v in record.items() if k != "signature"})


def record_digest(record: dict[str, Any]) -> bytes:
    return hashlib.sha256(signing_input(record)).digest()


class SigningError(Exception):
    """No record can be signed: the key or the board is missing, refuses, or holds another key."""


class Ecc608Signer:
    verify_with = rel(RECORD_KEY_PATH)

    def __init__(self, board, record_key: Enrollment, eat_key: Enrollment):
        self.board, self.record_key, self.eat_key = board, record_key, eat_key

    def sign(self, record: dict, challenge: Challenge) -> tuple[dict, bytes]:
        """ES256 over SHA-256 of the RFC 8785 record (signature absent) by slot 2, then the device EAT for the
        same challenge and digest by slot 0. The board validates the challenge in both requests."""
        record = {**record, "cnf": {"jwk": self.record_key.jwk}}
        digest = record_digest(record)
        try:
            signed = {**record, "signature": b64url(self.board.sign_trace(challenge, digest))}
        except BoardError as exc:
            raise SigningError(f"hardware signing failed: {exc}") from exc
        try:
            eat = self.board.sign_eat(challenge, digest)  # saved as received; the verifier checks it
        except BoardError as exc:
            raise SigningError(f"EAT failed (no record written): {exc}") from exc
        return signed, eat

    def close(self) -> None:
        self.board.close()


def open_ecc608(port: str | None = None) -> Ecc608Signer:
    for path, flag in ((RECORD_KEY_PATH, ""), (EAT_KEY_PATH, " --slot 0")):
        if not path.exists():
            raise SigningError(f"{rel(path)} missing — run scripts/enroll_ecc608_key.py{flag}")
    try:
        keys = (load(RECORD_KEY_PATH), load(EAT_KEY_PATH))
    except EnrollmentError as exc:
        raise SigningError(str(exc)) from exc
    try:
        board = Board(port)
    except BoardError as exc:
        raise SigningError(f"hardware signer unavailable: {exc}") from exc
    try:
        live = (raw_public_key_to_jwk(board.public_key()), raw_public_key_to_jwk(board.public_key_eat()))
    except (P256FormatError, BoardError) as exc:
        board.close()
        raise SigningError(f"hardware signer unavailable: {exc}") from exc
    for jwk, key, path in zip(live, keys, (RECORD_KEY_PATH, EAT_KEY_PATH)):
        if jwk_thumbprint(jwk) != key.thumbprint:
            board.close()
            raise SigningError(f"board key {jwk_thumbprint(jwk)} is not the enrolled key {key.thumbprint} ({rel(path)})")
    return Ecc608Signer(board, *keys)
