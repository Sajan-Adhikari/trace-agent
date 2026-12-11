#!/usr/bin/env python3
"""Decode the serial output of firmware/uno-r4/hardware_bring_up/ecc608_identity and check it across runs.
Usage: decode_ecc608.py <serial-log> [--json out.json]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys

from cryptography.hazmat.primitives.asymmetric import ec

NAMES = {0x35: "TNGTLS Trust&GO", 0x36: "TFLXTLS TrustFLEX", 0x38: "TMNGTLS TrustMANAGER"}
KEY_TYPES = {4: "P256", 6: "AES", 7: "SHA/other"}
UNLOCKED_RANDOM_PATTERN = bytes.fromhex("ffff0000") * 8


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def parse_runs(text: str) -> list[dict[int, dict[str, str]]]:
    runs, cur = [], None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("BEGIN"):
            cur = {}
        elif line == "END" and cur is not None:
            runs.append(cur)
            cur = None
        elif cur is not None and (m := re.match(r"DEV ([0-9A-F]+) (\S+) (.+)$", line)):
            cur.setdefault(int(m[1], 16), {})[m[2]] = m[3]
    return runs


def decode_config(cfg: bytes) -> dict:
    u16 = lambda off: cfg[off] | (cfg[off + 1] << 8)
    slot_locked = u16(88)
    slots = []
    for s in range(16):
        sc, kc = u16(20 + 2 * s), u16(96 + 2 * s)
        private = bool(kc & 0x01)
        key_type = (kc >> 2) & 0x07
        entry = {
            "slot": s,
            "slot_config": f"0x{sc:04X}",
            "key_config": f"0x{kc:04X}",
            "private": private,
            "key_type": KEY_TYPES.get(key_type, str(key_type)),
            "pub_info": bool(kc & 0x02),
            "req_random": bool(kc & 0x40),
            "req_auth": bool(kc & 0x80),
            "auth_key": (kc >> 8) & 0x0F,
            "slot_locked": not (slot_locked >> s) & 1,
            "write_config": (sc >> 12) & 0x0F,
        }
        if private:
            entry.update(
                ext_sig=bool(sc & 0x01),
                int_sig=bool(sc & 0x02),
                ecdh=bool(sc & 0x04),
                # ExtSig + P256 + no ReqAuth. ReqRandom is reported but not blocking: slots with it set
                # (Trust&GO slot 0, TrustFLEX 0x36 slots 2 and 0) still sign external digests.
                external_digest_signing_candidate=bool(
                    sc & 0x01 and key_type == 4 and not kc & 0x80
                ),
            )
        slots.append(entry)
    return {
        "serial": (cfg[0:4] + cfg[8:13]).hex().upper(),
        "rev_num": cfg[4:8].hex().upper(),
        "i2c_address_byte": f"0x{cfg[16]:02X} (7-bit 0x{cfg[16] >> 1:02X})",
        "chip_mode": f"0x{cfg[19]:02X}",
        "config_locked": cfg[87] == 0x00,
        "data_otp_locked": cfg[86] == 0x00,
        "slots": slots,
    }


def pubkey_info(raw: bytes) -> dict:
    x, y = raw[:32], raw[32:]
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + raw)  # raises if off-curve
    jwk = {"crv": "P-256", "kty": "EC", "x": b64url(x), "y": b64url(y)}
    canon = json.dumps(jwk, separators=(",", ":"), sort_keys=True).encode()
    return {"jwk": jwk, "thumbprint": b64url(hashlib.sha256(canon).digest())}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--json")
    args = ap.parse_args()

    runs = parse_runs(open(args.log, encoding="utf-8", errors="replace").read())
    if not runs:
        print("no complete BEGIN..END run in log", file=sys.stderr)
        return 1

    failures, report = [], {"runs": len(runs), "devices": {}}
    for addr in sorted({a for r in runs for a in r}):
        name = f"0x{addr:02X} {NAMES.get(addr, '?')}"
        per_run = [r.get(addr, {}) for r in runs]
        first = per_run[0]
        dev: dict = {"name": name}
        print(f"\n=== {name} ({len(runs)} run(s)) ===")

        def fail(msg: str) -> None:
            failures.append(f"{name}: {msg}")
            print(f"  FAIL {msg}")

        dev["info"] = first.get("INFO")
        print(f"  info/revision : {dev['info']}")
        for i, run in enumerate(per_run):
            info = run.get("INFO", "")
            if info.startswith("ERR") or len(info) != 8:
                fail(f"info run {i + 1}: {info or 'missing'}")

        cfg_hex = first.get("CONFIG", "")
        if cfg_hex.startswith("ERR") or len(cfg_hex) != 256:
            fail(f"config read: {cfg_hex or 'missing'}")
            report["devices"][name] = dev
            continue
        cfg = decode_config(bytes.fromhex(cfg_hex))
        dev["config_hex"] = cfg_hex
        dev.update(cfg)
        print(f"  serial        : {cfg['serial']}")
        print(f"  I2C addr byte : {cfg['i2c_address_byte']}   chip_mode {cfg['chip_mode']}")
        print(f"  locks         : config={'LOCKED' if cfg['config_locked'] else 'unlocked'}"
              f"  data/otp={'LOCKED' if cfg['data_otp_locked'] else 'unlocked'}")

        for i, run in enumerate(per_run):
            if run.get("CONFIG") != cfg_hex:
                fail(f"config differs in run {i + 1}")
            st = run.get("SELFTEST")
            if st != "00":
                fail(f"selftest run {i + 1}: {st}")
            r1, r2 = run.get("RANDOM1", ""), run.get("RANDOM2", "")
            if r1.startswith("ERR") or r2.startswith("ERR") or len(r1) != 64 or len(r2) != 64:
                fail(f"random run {i + 1}: {r1} / {r2}")
            elif r1 == r2:
                fail(f"random run {i + 1}: two reads identical")
            elif bytes.fromhex(r1) == UNLOCKED_RANDOM_PATTERN:
                fail(f"random run {i + 1}: test pattern (config unlocked?)")
        print(f"  selftest      : {[r.get('SELFTEST') for r in per_run]}")
        print(f"  random        : {sum(1 for r in per_run if r.get('RANDOM1') != r.get('RANDOM2'))}"
              f"/{len(runs)} runs produced two different values")

        print("  private-key slots:")
        dev["public_keys"] = {}
        for s in cfg["slots"]:
            if not s["private"]:
                continue
            key = f"PUBKEY{s['slot']}"
            values = {r.get(key) for r in per_run}
            pk = first.get(key, "missing")
            flags = ", ".join(f for f in ("ext_sig", "int_sig", "ecdh", "req_random", "req_auth",
                                           "pub_info", "slot_locked") if s[f])
            cand = "  <-- external-digest signing candidate" if s["external_digest_signing_candidate"] else ""
            print(f"    slot {s['slot']:>2}: {s['key_type']:<4} SlotConfig {s['slot_config']} "
                  f"KeyConfig {s['key_config']} [{flags}]{cand}")
            if len(values) != 1:
                fail(f"slot {s['slot']} public key differs across runs")
            if pk.startswith("ERR") or len(pk) != 128:
                print(f"             public key: {pk}")
                continue
            try:
                info = pubkey_info(bytes.fromhex(pk))
            except ValueError:
                fail(f"slot {s['slot']} public key is not a valid P-256 point")
                continue
            dev["public_keys"][s["slot"]] = info
            print(f"             thumbprint {info['thumbprint']}")
        report["devices"][name] = dev

    report["failures"] = failures
    print(f"\nRESULT: {'PASS' if not failures else 'FAIL'} ({len(failures)} failure(s), {len(runs)} run(s))")
    if args.json:
        with open(args.json, "w") as f:
            json.dump(report, f, indent=2)
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
