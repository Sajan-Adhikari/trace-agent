#!/usr/bin/env python3
"""Enroll an ECC608 signing key (0x36 slot 2 or slot 0) as a trusted verification key, trust on first use.
Refuses to overwrite an enrollment that names a different key.
"""
import argparse
import datetime
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evidence" / "signing"))
import p256_formats  # noqa: E402
from board import Board, BoardError  # noqa: E402
from agentrust_trace.sign import jwk_thumbprint  # noqa: E402

KEYS_DIR = ROOT / "trust" / "keys"
WEEK3_DUMP = ROOT / "firmware" / "uno-r4" / "hardware_bring_up" / "evidence" / "2026-10-04" / "ecc608_identity_decoded.json"
DEVICE = "0x36 TFLXTLS TrustFLEX"

SLOTS = {
    "2": {
        "file": KEYS_DIR / "ecc608-0x36-slot2.jwk.json",
        "purpose": "Trusted ES256 key for TRACE record signatures (record cnf.jwk must equal this key)",
        "policy": "P-256, ExtSig, ReqRandom set, ReqAuth clear, WriteConfig 0x2 (GenKey can regenerate it); "
                  "trace_signer firmware cannot send private-key GenKey",
        "request": "PUBKEY",
    },
    "0": {
        "file": KEYS_DIR / "ecc608-0x36-slot0.jwk.json",
        "purpose": "Trusted ES256 key for device EAT signatures (EAT kid must equal the kid below)",
        "policy": "P-256, ExtSig, ReqRandom set, ReqAuth clear, WriteConfig 0 (GenKey cannot regenerate it)",
        "request": "PUBKEY_EAT",
    },
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slot", choices=sorted(SLOTS), default="2")
    ap.add_argument("--port")
    args = ap.parse_args()
    slot = args.slot
    cfg = SLOTS[slot]
    enrollment = cfg["file"]

    week3 = json.loads(WEEK3_DUMP.read_text())["devices"][DEVICE]
    expected = week3["public_keys"][slot]["thumbprint"]

    try:
        with Board(args.port) as signer:
            raw = signer.public_key_eat() if slot == "0" else signer.public_key()
            other_raw = signer.public_key() if slot == "0" else signer.public_key_eat()
            port = signer.port
        jwk = p256_formats.raw_public_key_to_jwk(raw)
    except (BoardError, p256_formats.P256FormatError) as exc:
        sys.exit(f"enrollment failed: {exc}")
    thumbprint = jwk_thumbprint(jwk)
    if thumbprint != expected:
        sys.exit(f"enrollment failed: board reports {thumbprint}, Week 3 dump has {expected} for "
                 f"{DEVICE} slot {slot}. Wrong board or regenerated slot; investigate before enrolling.")
    if raw == other_raw:
        sys.exit("enrollment failed: the record key (slot 2) and the EAT key (slot 0) are identical; "
                 "they must be different keys")

    if enrollment.exists():
        current = json.loads(enrollment.read_text())
        if current["thumbprint"] != thumbprint:
            sys.exit(f"{enrollment} already enrolls {current['thumbprint']}; refusing to replace it")
        print(f"already enrolled, unchanged: slot {slot} {thumbprint}")
        return 0

    record = {
        "purpose": cfg["purpose"],
        "jwk": jwk,
        "thumbprint": thumbprint,
        "thumbprint_method": "RFC 7638, SHA-256",
    }
    if slot == "0":
        record["kid"] = hashlib.sha256(raw).hexdigest().upper()
        record["kid_method"] = "SHA-256 over the 64-byte X||Y public key (EAT COSE protected header kid)"
    record.update({
        "device": {
            "i2c_address": "0x36",
            "product": "ATECC608C TFLXTLS (TrustFLEX), MIKROE ECC608 Trust Click",
            "serial": week3["serial"],
        },
        "slot": int(slot),
        "slot_policy": cfg["policy"],
        "enrolled_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "method": f"Read via trace_signer {cfg['request']} over USB ({port}); identical to the Week 3 "
                  f"read-only identity dump ({WEEK3_DUMP.relative_to(ROOT)}).",
        "trust_basis": "Trust on first use: read from the device over USB on the enrollment date. "
                       "Not proven by a manufacturer certificate chain.",
    })
    enrollment.write_text(json.dumps(record, indent=2) + "\n")
    print(f"enrolled slot {slot} {thumbprint} -> {enrollment.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
