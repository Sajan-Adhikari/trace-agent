"""The ECC608's trusted public keys, saved once at enrollment (scripts/enroll_ecc608_key.py).
load() checks a file against itself: the JWK, its thumbprint, and for the EAT key its kid and serial.
"""
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from agentrust_trace.sign import jwk_thumbprint

from p256_formats import jwk_to_raw_public_key
from repo_files import ROOT, shown

RECORD_KEY_PATH = ROOT / "trust" / "keys" / "ecc608-0x36-slot2.jwk.json"
EAT_KEY_PATH = ROOT / "trust" / "keys" / "ecc608-0x36-slot0.jwk.json"


class EnrollmentError(ValueError):
    """An enrollment file is missing a field, does not parse, or holds a key that does not check out."""


@dataclass(frozen=True)
class Enrollment:
    jwk: dict
    thumbprint: str
    kid: bytes | None     # EAT key only
    serial: bytes | None  # EAT key only
    path: Path


def load(path: Path) -> Enrollment:
    try:
        data = json.loads(Path(path).read_text())
        jwk = data["jwk"]
        xy = jwk_to_raw_public_key(jwk)
        thumbprint = jwk_thumbprint(jwk)
        kid = bytes.fromhex(data["kid"]) if "kid" in data else None
        serial = bytes.fromhex(data["device"]["serial"]) if kid is not None else None
        stated = data["thumbprint"]
    except (OSError, ValueError, KeyError, TypeError) as exc:  # P256FormatError is a ValueError
        raise EnrollmentError(f"{shown(path)}: not a usable enrollment: {exc}") from exc
    if thumbprint != stated:
        raise EnrollmentError(f"{shown(path)}: thumbprint does not match its own jwk")
    if kid is not None and hashlib.sha256(xy).digest() != kid:
        raise EnrollmentError(f"{shown(path)}: kid is not SHA-256 of the enrolled key's X||Y")
    if kid is not None and len(serial) != 9:
        raise EnrollmentError(f"{shown(path)}: device serial must be 9 bytes, got {len(serial)}")
    return Enrollment(jwk=jwk, thumbprint=thumbprint, kid=kid, serial=serial, path=Path(path))
