# Device EAT design

Why the device EAT looks the way it does, and what is checked on it. The wire format is defined
in `firmware/protocol/eat-claims.md` (claim set, COSE_Sign1, sizes) and
`firmware/protocol/README.md` (the board's requests, errors and freshness rules); this file
does not repeat it.

## What the EAT is for

A hardware session produces two signed files, checked as a pair:

| File | Format | Signed by | Says |
|---|---|---|---|
| `session-record.trace.json` | TRACE v0.2 JSON, ES256 `signature` over its RFC 8785 form | ECC608 0x36 slot 2 | what ran in the session |
| `session-record.eat.cbor` | untagged COSE_Sign1 over a CBOR claim set (RFC 9711), ES256 | ECC608 0x36 slot 0, built on the board | which device signed which record, for which challenge |

The EAT is Level 0 evidence: it identifies the signing chip and binds it to the record digest.
It measures nothing; `swname`, `swversion` and the serial are declared by the firmware, and the
UNO has no secure boot.

## Signing flow

```
rae session open            -> challenge.json: nonce, session, epoch, agent
builder (signers.py)        -> record.runtime.nonce = nonce; D = SHA-256(RFC 8785 record without signature)
board  SIGN_TRACE TRACE1 nonce session epoch D  -> slot 2 signs D            -> record.signature
board  SIGN_EAT   EAT1   nonce session epoch D  -> board builds the claim set and Sig_structure,
                                                    slot 0 signs it            -> session-record.eat.cbor
```

The builder saves the EAT exactly as the board sent it and checks nothing; the RAE judges it.
A hardware run that cannot sign writes no record (no software fallback).

## Decisions

| Question | Decision |
|---|---|
| One key or two | Two. `SIGN_TRACE` signs a host-supplied digest, so if the same key signed EATs a host could pass off the hash of a forged EAT as a record digest. Slot 2 signs only record digests; slot 0 signs only Sig_structures the board built itself. The slot is fixed per request in firmware. |
| Where nonce, session and epoch live | The EAT carries all three. The record echoes the nonce in `runtime.nonce` (TRACE v0.2 §3.2.2) and names the session in `subject` (`spiffe://…/sandbox/<session>`). The epoch is only in the EAT: TRACE v0.2 has no field for it. |
| Who issues them | The RAE (`rae session open`), which also holds the epoch and raises it when recovery completes. |
| ES256 in a TRACE record | Allowed by TRACE v0.2 §3.2.1 (ES256, ES384 or EdDSA). The reference library signs Ed25519 only, so the project signs and verifies ES256 itself. |
| Canonical form | RFC 8785: `rfc8785` on the host, `serde_jcs` in the RAE. |
| Signature encoding | The ECC608's raw 64-byte r‖s, which is already the JWS and COSE ES256 form. |
| Profile | `urn:uuid:fbbe8e5a-0a1d-4e19-a603-1f8706db4da1` (claim set 1). A UUID URN because the project owns no domain for a tag URI. A new claim set gets a new identifier; the verifier matches exactly. |
| `kid` | SHA-256 of the slot 0 key's 64-byte X‖Y, which the board can compute. The record key keeps its RFC 7638 thumbprint. |
| Device identity | `kid` plus a private serial claim (-70004). No `ueid`: the 9-byte serial fits none of its types. |
| Time | No `iat`: the UNO has no trusted clock. Freshness comes from the RAE's nonce, single use and the 900 s window. |
| Private claims | -70001 session, -70002 epoch, -70003 record digest, -70004 serial. Final; never reused. |
| Key trust | Trust on first use: both keys read over USB and matched against the 2026-10-04 identity dump (`scripts/enroll_ecc608_key.py`). No revocation. |

## What the RAE checks

One verification path (`rae/src/verifier/session_record.rs`, `eat.rs`, `freshness.rs`) serves
`trace-verify` and `rae appraise`.

| Check | Finding when it fails | Class |
|---|---|---|
| An EAT is present exactly when the record is hardware-signed | `session.eat.missing`, `session.eat.unexpected` | tamper |
| COSE_Sign1 is well formed: protected header holds only `alg` -7 and a 32-byte `kid`, empty unprotected header, 64-byte signature | `session.eat.signature` | tamper |
| The claim set is exactly the eight claims of version 1, in order, with the right types and the exact profile | `session.eat.signature` | tamper |
| `kid` equals the enrolled slot 0 key's, and the signature verifies under it | `session.eat.signature` | tamper |
| The record digest claim equals SHA-256 of this record's RFC 8785 form | `session.eat.digest` | tamper |
| The serial claim equals the enrolled device's serial | `session.eat.serial` | tamper |
| The epoch claim equals the current epoch (`appraise`) | `eat.epoch` | replay if lower, tamper if higher |
| `swname` and `swversion` equal the approved `device_firmware` values in `trust/reference-values.json` (`appraise`) | `refvalue.device_firmware.*` | unapproved |
| A software-signed record has no EAT (`appraise`) | `eat.none` | incomplete |

The EAT's nonce and session claims are not compared on their own. They are covered through the
record: the EAT signs the record's digest, and the record's `runtime.nonce` and `subject` are
checked against the RAE's ledger.

The board adds its own freshness rules before signing: per-request single-use nonce and a
non-decreasing epoch, held in RAM (`firmware/protocol/README.md`).

