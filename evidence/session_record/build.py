#!/usr/bin/env python3
"""Build and sign a finished gateway session's record. It gathers and writes; the RAE judges.
Usage: .trace_env/bin/python evidence/session_record/build.py runs/<session-id> [--signer software] [--port P]
"""
import argparse
import json
import os
import sys
from pathlib import Path

from agentrust_trace import sign_record
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from provenance import BYPRODUCTS, DEPENDENCIES, ProvenanceError, build_statement, load_json
from record import STATEMENT_FILE, build_record

ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(ROOT / "evidence" / "signing"))
from board import Challenge  # noqa: E402
from signers import Ecc608Signer, SigningError, open_ecc608  # noqa: E402

SIGNING_KEY = ROOT / "secrets" / "trace_signing_key.pem"
VERIFY_WITH = ROOT / "trust" / "keys" / "verifier_public_key.pem"
RECORD_FILE = "session-record.trace.json"
EAT_FILE = "session-record.eat.cbor"


class BuildError(Exception):
    """No session record can be written for this run."""


def load_key() -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(SIGNING_KEY.read_bytes(), password=None)
    except (OSError, ValueError) as exc:
        raise BuildError(f"cannot load the software signing key {SIGNING_KEY}: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise BuildError(f"{SIGNING_KEY} is not an Ed25519 key")
    return key


def check_challenge(run_dir: Path) -> None:
    """Refuse a challenge.json the board or the record cannot use, naming the field; the RAE judges the rest."""
    challenge = load_json(run_dir, DEPENDENCIES["challenge"])
    nonce, epoch = challenge.get("nonce"), challenge.get("epoch")
    if not (isinstance(nonce, str) and len(nonce) == 64 and all(c in "0123456789abcdefABCDEF" for c in nonce)):
        raise ProvenanceError("challenge.json nonce is not 32 bytes of hex")
    if not (isinstance(epoch, int) and not isinstance(epoch, bool) and epoch > 0):
        raise ProvenanceError("challenge.json epoch is not a positive integer")
    for field in ("agent", "session"):
        if not (isinstance(challenge.get(field), str) and challenge[field]):
            raise ProvenanceError(f"challenge.json {field} is missing")


def board_challenge(run_dir: Path) -> Challenge:
    challenge = load_json(run_dir, DEPENDENCIES["challenge"])
    try:
        return Challenge(nonce=bytes.fromhex(challenge["nonce"]), session=challenge["session"], epoch=challenge["epoch"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ProvenanceError(f"challenge.json has no usable nonce, session and epoch: {exc}") from exc


def write_together(run_dir: Path, files: list[tuple[str, bytes]]) -> None:
    """Write every file under a temporary name, then rename them into place: a failure leaves none behind."""
    written = []
    try:
        for name, data in files:
            tmp = run_dir / f".{name}.tmp"
            written.append(tmp)
            tmp.write_bytes(data)
        for (name, _), tmp in zip(files, written):
            os.replace(tmp, run_dir / name)
    except OSError as exc:
        for (name, _), tmp in zip(files, written):
            tmp.unlink(missing_ok=True)
            (run_dir / name).unlink(missing_ok=True)
        raise BuildError(f"cannot write the session record: {exc}") from exc


def build(run_dir: Path, key: Ed25519PrivateKey | None = None, hardware: Ecc608Signer | None = None) -> dict:
    """Write the statement, the record and, with `hardware` (an open board), its EAT; returns the signed record."""
    run_dir = Path(run_dir).resolve()
    present = [n for n in (STATEMENT_FILE, RECORD_FILE, EAT_FILE) if (run_dir / n).exists() or (run_dir / n).is_symlink()]
    if present:
        raise BuildError(f"{run_dir.name} already has {', '.join(present)}: a session record is never rewritten")
    appraised = sorted(p.name for p in run_dir.glob("appraisal*.json"))
    if appraised:
        raise BuildError(f"{run_dir.name} was already appraised ({', '.join(appraised)}): its evidence is not rewritten")
    try:
        if load_json(run_dir, BYPRODUCTS["run"]).get("fixture") != "gateway":
            raise BuildError(f"{run_dir.name} is not a gateway run: only gateway runs are collected")
        check_challenge(run_dir)
        statement_bytes = (json.dumps(build_statement(run_dir), indent=2) + "\n").encode()
        record = build_record(run_dir, statement_bytes)
        challenge = board_challenge(run_dir) if hardware else None
    except ProvenanceError as exc:
        raise BuildError(str(exc)) from exc
    files = [(STATEMENT_FILE, statement_bytes)]
    if hardware:
        try:
            signed, eat = hardware.sign(record, challenge)
        except SigningError as exc:
            raise BuildError(str(exc)) from exc
        files.append((EAT_FILE, eat))
    else:
        signed = sign_record(record, key or load_key())
    files.insert(1, (RECORD_FILE, (json.dumps(signed, indent=2) + "\n").encode()))
    write_together(run_dir, files)
    return signed


def main() -> int:
    parser = argparse.ArgumentParser(description="Add the session record to a gateway run directory.")
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--signer", choices=("hardware", "software"), default="hardware",
                        help="hardware (default): the ECC608, failing closed; software: the Ed25519 key, by hand")
    parser.add_argument("--port", help="the UNO R4's serial port (default: the only /dev/cu.usbmodem*)")
    args = parser.parse_args()
    hardware = None
    try:
        if args.signer == "hardware":
            hardware = open_ecc608(args.port)  # before anything is built: a fault leaves no file
        signed = build(args.run_dir, hardware=hardware)
    except (BuildError, SigningError) as exc:
        print(f"no session record: {exc}", file=sys.stderr)
        return 1
    finally:
        if hardware:
            hardware.close()
    verify_with = hardware.verify_with if hardware else VERIFY_WITH.relative_to(ROOT)
    print(f"statement: {args.run_dir / STATEMENT_FILE}")
    print(f"record:    {args.run_dir / RECORD_FILE}  (subject {signed['subject']}; verify with {verify_with})")
    if hardware:
        print(f"eat:       {args.run_dir / EAT_FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
