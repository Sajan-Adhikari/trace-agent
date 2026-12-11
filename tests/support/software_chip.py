"""Test helpers that make a software P-256 key behave like the ECC608: its public key as a JWK, and its
DER signature as the raw 64-byte r||s the chip returns."""
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from p256_formats import raw_public_key_to_jwk


def public_key_to_jwk(key: ec.EllipticCurvePublicKey) -> dict[str, str]:
    numbers = key.public_numbers()
    return raw_public_key_to_jwk(numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big"))


def der_signature_to_raw(der: bytes) -> bytes:
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")
