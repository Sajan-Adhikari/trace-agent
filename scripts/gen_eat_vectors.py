#!/usr/bin/env python3
"""Reference EAT vectors for claim set v1 (firmware/protocol/eat-claims.md), signed with a software test key.
Deterministic (RFC 6979). `--check` exits 1 if the file on disk differs.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evidence"))
PROFILE = "urn:uuid:fbbe8e5a-0a1d-4e19-a603-1f8706db4da1"
SERIAL = bytes.fromhex("012311FE6E4680DD01")  # ECC608 0x36 serial, from the identity dump
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


from reference_values import SWNAME, SWVERSION  # noqa: E402


def claims(nonce, session, epoch, digest, serial=SERIAL, profile=PROFILE, swversion=None,
           extra=None, order=None):
    """The claim map, keys sorted by their encoding unless `order` is given."""
    entries = {
        10: nonce,
        265: profile,
        270: SWNAME,
        271: [SWVERSION] if swversion is None else swversion,
        -70001: session,
        -70002: epoch,
        -70003: digest,
        -70004: serial,
        **(extra or {}),
    }
    keys = order if order is not None else sorted(entries, key=cbor2.dumps)
    return {k: entries[k] for k in keys}


def test_key(label: str) -> ec.EllipticCurvePrivateKey:
    scalar = int.from_bytes(hashlib.sha256(label.encode()).digest(), "big") % (N - 1) + 1
    return ec.derive_private_key(scalar, ec.SECP256R1())


def xy(pub: ec.EllipticCurvePublicKey) -> bytes:
    n = pub.public_numbers()
    return n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")


def build(inputs, signer, kid_pub=None, *, kid=None, tamper_payload=None, **claim_kw):
    if kid is not None:
        kid_bytes = kid
    else:  # SHA-256 of the 64-byte X||Y public key, of kid_pub if given, else of the signer
        kid_bytes = hashlib.sha256(xy((kid_pub or signer).public_key())).digest()
    protected = cbor2.dumps({1: -7, 4: kid_bytes})
    payload = cbor2.dumps(claims(inputs["nonce"], inputs["session"], inputs["epoch"], inputs["digest"], **claim_kw))
    sig_structure = cbor2.dumps(["Signature1", protected, b"", payload])
    digest = hashlib.sha256(sig_structure).digest()
    der = signer.sign(sig_structure, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r, s = decode_dss_signature(der)
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    if tamper_payload is not None:
        payload = tamper_payload(payload)
    cose = cbor2.dumps([protected, {}, payload, signature])
    return {"protected": protected, "payload": payload, "sig_structure": sig_structure,
            "sig_structure_sha256": digest, "signature": signature, "cose": cose, "kid": kid_bytes}


def flip(payload: bytes) -> bytes:  # change the last byte (the last serial byte)
    return payload[:-1] + bytes([payload[-1] ^ 0x01])


def vectors():
    good, other = test_key("trace-agent eat test key v1"), test_key("trace-agent eat OTHER key")
    base = {
        "nonce": bytes.fromhex("7B91397B90C232C77F0629D100672285C184363AC0C2F84E66819986F8B4DE94"),
        "session": "20261010T181350Z-0d6337a6",
        "epoch": 1,
        "digest": hashlib.sha256(b"eat-protocol reference record").digest(),
    }
    wrong_kid = hashlib.sha256(b"not the enrolled key").digest()
    cases = [
        ("valid", base, dict(signer=good), True, None),
        ("valid_epoch_large", {**base, "epoch": 70000}, dict(signer=good), True, None),
        ("valid_max_session", {**base, "session": "A" * 48}, dict(signer=good), True, None),
        ("wrong_profile", base, dict(signer=good, profile=PROFILE[:-1] + "0"), False, "profile"),
        ("tampered_payload", base, dict(signer=good, tamper_payload=flip), False, "signature"),
        ("wrong_kid", base, dict(signer=good, kid=wrong_kid), False, "kid"),
        ("wrong_signer", base, dict(signer=other, kid_pub=good), False, "signature"),
        ("extra_claim", base, dict(signer=good, extra={-70005: 1}), False, "claims"),
        ("claims_out_of_order", base, dict(signer=good, order=[265, 10, 270, 271, -70001, -70002, -70003, -70004]),
         False, "claims"),
        ("swversion_plain_string", base, dict(signer=good, swversion="2"), False, "claims"),
    ]
    out = []
    for name, inputs, kw, valid, reason in cases:
        signer = kw.pop("signer")
        built = build(inputs, signer, **kw)
        out.append({
            "name": name,
            "inputs": {"nonce": inputs["nonce"].hex().upper(), "session": inputs["session"],
                       "epoch": inputs["epoch"], "digest": inputs["digest"].hex().upper(),
                       "serial": SERIAL.hex().upper()},
            "protected": built["protected"].hex().upper(),
            "payload": built["payload"].hex().upper(),
            "sig_structure": built["sig_structure"].hex().upper(),
            "sig_structure_sha256": built["sig_structure_sha256"].hex().upper(),
            "signature": built["signature"].hex().upper(),
            "cose_sign1": built["cose"].hex().upper(),
            "expect": {"valid": valid, **({"reason": reason} if reason else {})},
        })
    return {
        "about": "EAT claim set v1 reference vectors. Software test keys, NOT the "
                 "ECC608. 'valid' means: COSE structure, profile, claim set, kid and signature all accept "
                 "against the trusted key below. Pair-level checks (nonce, session, epoch, digest) are "
                 "tested by the verifier with these inputs.",
        "profile": PROFILE,
        "trusted_key": {"xy": xy(good.public_key()).hex().upper(),
                        "kid": hashlib.sha256(xy(good.public_key())).hexdigest().upper()},
        "cases": out,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "tests" / "vectors" / "eat_v1.json"))
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    text = json.dumps(vectors(), indent=2) + "\n"
    out = Path(args.out)
    if args.check:
        same = out.exists() and out.read_text() == text
        print("OK    vectors match the generator" if same else "FAIL  vectors differ from the generator")
        return 0 if same else 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    print(f"wrote {out} ({len(vectors()['cases'])} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
