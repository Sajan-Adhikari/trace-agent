"""P-256 keys and signatures in the chip's raw bytes (X||Y, r||s) and the standard forms (JWK, base64url, DER).
Rejects a malformed or off-curve key; checks a signature over a precomputed SHA-256 digest.
"""
import base64
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature


class P256FormatError(ValueError):
    """The key, signature or base64url value is not acceptable. Every rejection raises this."""


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str, *, field: str) -> bytes:
    if not isinstance(value, str) or not value or "=" in value:
        raise P256FormatError(f"{field} must be unpadded base64url")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError as exc:
        raise P256FormatError(f"{field} is not valid base64url") from exc


def raw_public_key_to_jwk(raw: bytes) -> dict[str, str]:
    """64-byte X||Y (what the ECC608 returns) -> EC P-256 public JWK."""
    if len(raw) != 64:
        raise P256FormatError(f"P-256 public key must be 64 bytes X||Y, got {len(raw)}")
    jwk = {"kty": "EC", "crv": "P-256", "x": b64url(raw[:32]), "y": b64url(raw[32:])}
    jwk_to_public_key(jwk)  # rejects a point that is not on the curve
    return jwk


def jwk_to_raw_public_key(jwk: dict[str, Any]) -> bytes:
    jwk_to_public_key(jwk)  # rejects a bad JWK or a point that is not on the curve
    return b64url_decode(jwk["x"], field="jwk.x") + b64url_decode(jwk["y"], field="jwk.y")


def jwk_to_public_key(jwk: dict[str, Any]) -> ec.EllipticCurvePublicKey:
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise P256FormatError("key must be an EC P-256 JWK")
    if set(jwk) - {"kty", "crv", "x", "y", "kid", "alg", "use"}:
        raise P256FormatError("JWK has unexpected members (a public key JWK must not carry private parts)")
    x = b64url_decode(jwk.get("x"), field="jwk.x")
    y = b64url_decode(jwk.get("y"), field="jwk.y")
    if len(x) != 32 or len(y) != 32:
        raise P256FormatError("P-256 JWK coordinates must be 32 bytes each")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + x + y)
    except ValueError as exc:
        raise P256FormatError("JWK is not a valid P-256 point") from exc


def raw_signature_to_der(sig: bytes) -> bytes:
    if len(sig) != 64:
        raise P256FormatError(f"ES256 signature must be 64 bytes r||s, got {len(sig)}")
    return encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))


def verify_digest_signature(digest: bytes, sig: bytes, jwk: dict[str, Any]) -> None:
    """Check a raw r||s signature over a precomputed SHA-256 digest (the chip's view)."""
    try:
        jwk_to_public_key(jwk).verify(raw_signature_to_der(sig), digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    except InvalidSignature as exc:
        raise P256FormatError("signature does not verify") from exc
