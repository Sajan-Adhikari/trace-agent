"""P-256 format and pre-image checks (p256_formats.py, signers.py), no board needed.
Needs a normal gateway run (newest, or --run).
"""
import json

import pytest
from agentrust_trace.sign import _canonical_bytes
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

import p256_formats
import software_chip
import signers as trace_record


def chip_like_sign(record: dict, key: ec.EllipticCurvePrivateKey) -> dict:
    """Sign the way the hardware path does: set cnf.jwk, sign the 32-byte digest, store r||s."""
    record = {**record, "cnf": {"jwk": software_chip.public_key_to_jwk(key.public_key())}}
    record.pop("signature", None)
    der = key.sign(trace_record.record_digest(record), ec.ECDSA(Prehashed(hashes.SHA256())))
    return {**record, "signature": p256_formats.b64url(software_chip.der_signature_to_raw(der))}


@pytest.fixture(scope="module")
def base(gateway_run):
    return json.loads((gateway_run / "session-record.trace.json").read_text())


@pytest.fixture(scope="module")
def enrolled():
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture(scope="module")
def enrolled_jwk(enrolled):
    return software_chip.public_key_to_jwk(enrolled.public_key())


@pytest.fixture(scope="module")
def signed(base, enrolled):
    return chip_like_sign(base, enrolled)


@pytest.fixture(scope="module")
def raw_signature(signed):
    return p256_formats.b64url_decode(signed["signature"], field="signature")


def test_pre_image_equals_the_bytes_agentrust_trace_signs(signed):
    unsigned = {k: v for k, v in signed.items() if k != "signature"}
    assert trace_record.signing_input(signed) == _canonical_bytes(unsigned)


def test_signature_verifies_over_the_32_byte_digest(signed, raw_signature, enrolled_jwk):
    p256_formats.verify_digest_signature(trace_record.record_digest(signed), raw_signature, enrolled_jwk)


def test_raw_and_der_signature_round_trip(raw_signature):
    assert software_chip.der_signature_to_raw(p256_formats.raw_signature_to_der(raw_signature)) == raw_signature
