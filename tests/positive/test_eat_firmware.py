"""Hardware test (`--board`, after test_broker_errors): SIGN_EAT output is exactly the EAT of eat-claims.md, signed by slot 0.
Uses epochs 0 then 1, so the board ends at the collector's epoch.
"""
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

import p256_formats
import eat_reference as ref
from board import Challenge, BoardError

pytestmark = pytest.mark.board

ROOT = Path(__file__).resolve().parents[2]
SLOT0 = ROOT / "trust" / "keys" / "ecc608-0x36-slot0.jwk.json"
SLOT2 = ROOT / "trust" / "keys" / "ecc608-0x36-slot2.jwk.json"

# (label, session, epoch, digest). Epochs never decrease.
INPUTS = [
    ("short session, epoch 0", "s", 0, hashlib.sha256(b"one").digest()),
    ("session id of a real run, epoch 0", "20261010T181350Z-0d6337a6", 0, bytes(32)),
    ("all allowed punctuation, epoch 1", "a.b_c:d-E9", 1, b"\xff" * 32),
    ("48-character session, epoch 1", "x" * 48, 1, hashlib.sha256(b"four").digest()),
]
LABELS = [i[0] for i in INPUTS]


def verifies(digest: bytes, sig: bytes, jwk: dict) -> bool:
    try:
        p256_formats.verify_digest_signature(digest, sig, jwk)
        return True
    except p256_formats.P256FormatError:
        return False


@pytest.fixture(scope="module")
def enrolled():
    slot0, slot2 = json.loads(SLOT0.read_text()), json.loads(SLOT2.read_text())
    return SimpleNamespace(jwk0=slot0["jwk"], jwk2=slot2["jwk"], kid=bytes.fromhex(slot0["kid"]))


@pytest.fixture(scope="module")
def keys(signer):
    return SimpleNamespace(pub0=signer.public_key_eat(), pub2=signer.public_key())


@pytest.fixture(scope="module")
def eat_replies(signer, enrolled):
    """SIGN_EAT for each input, in order (epochs 0, 0, 1, 1): label -> (challenge, cose or the error)."""
    got = {}
    for label, session, epoch, digest in INPUTS:
        challenge = Challenge(nonce=os.urandom(32), session=session, epoch=epoch)
        try:
            got[label] = (challenge, signer.sign_eat(challenge, digest))
        except BoardError as exc:
            hint = " (board holds a higher epoch: unplug and replug it)" if "ERR 9" in str(exc) else ""
            got[label] = (challenge, f"{exc}{hint}")
    return got


@pytest.fixture(scope="module")
def separation(signer, eat_replies):
    """A SIGN_TRACE signature at epoch 1 (after the inputs above)."""
    digest = hashlib.sha256(b"separation").digest()
    trace_sig = signer.sign_trace(Challenge(nonce=os.urandom(32), session="sep-check", epoch=1), digest)
    return SimpleNamespace(digest=digest, trace_sig=trace_sig)


def test_pubkey_eat_equals_the_enrolled_slot_0_key(keys, enrolled):
    assert p256_formats.raw_public_key_to_jwk(keys.pub0) == enrolled.jwk0


def test_pubkey_equals_the_enrolled_slot_2_key(keys, enrolled):
    assert p256_formats.raw_public_key_to_jwk(keys.pub2) == enrolled.jwk2


def reply_for(eat_replies, label):
    challenge, cose = eat_replies[label]
    assert isinstance(cose, bytes), f"SIGN_EAT failed: {cose}"
    return challenge, cose


def expected_for(label, challenge, enrolled):
    _, session, epoch, digest = next(i for i in INPUTS if i[0] == label)
    return ref.expected_parts(challenge.nonce, session, epoch, digest, enrolled.kid)


@pytest.mark.parametrize("label", LABELS)
def test_sign_eat_is_identical_to_the_reference_cose_sign1(eat_replies, enrolled, label):
    challenge, cose = reply_for(eat_replies, label)
    protected, payload, _ = expected_for(label, challenge, enrolled)
    assert cose == ref.cose_sign1(protected, payload, cose[-64:])


@pytest.mark.parametrize("label", LABELS)
def test_sign_eat_signature_verifies_under_the_slot_0_key(eat_replies, enrolled, label):
    challenge, cose = reply_for(eat_replies, label)
    _, _, sig_structure = expected_for(label, challenge, enrolled)
    assert verifies(hashlib.sha256(sig_structure).digest(), cose[-64:], enrolled.jwk0)


def test_sign_trace_signature_verifies_under_slot_2_over_the_digest(separation, enrolled):
    assert verifies(separation.digest, separation.trace_sig, enrolled.jwk2)
