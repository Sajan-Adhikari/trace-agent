# Device EAT, claim set version 1

One reference for the firmware that builds it and the Rust verifier that checks it. Level 0 evidence: the
EAT says which ECC608 signed which TRACE record digest for which challenge. It is not
attestation of the Mac, the VM, the sandbox or the agent.

Standards: RFC 9711 (EAT), RFC 9052 (COSE), RFC 8949 (CBOR), RFC 7638 (JWK thumbprint).
Claim keys checked against the IANA CWT Claims registry and RFC 9711 on 2026-10-10.

## Profile

`urn:uuid:fbbe8e5a-0a1d-4e19-a603-1f8706db4da1` is claim-set version 1. A new claim set gets
a new identifier; a verifier accepts only the identifiers it knows, by exact string match.

## Claims

A CBOR map of exactly eight entries, definite length, shortest-form integers, keys in
ascending order of their encoded bytes (RFC 8949 4.2). Anything else is rejected.

| Order | Key | Encoded key | Name | Type | Source |
|---|---|---|---|---|---|
| 1 | 10 | `0A` | `eat_nonce` | bstr, exactly 32 bytes | request `nonce` |
| 2 | 265 | `19 01 09` | `eat_profile` | tstr, the profile above (45 characters) | firmware constant |
| 3 | 270 | `19 01 0E` | `swname` | tstr, `trace_signer` | firmware constant |
| 4 | 271 | `19 01 0F` | `swversion` | array of one tstr: `["3"]`, the firmware version (firmware 2 sent `["2"]`; the protocol is still 2; no scheme) | firmware constant |
| 5 | -70001 | `3A 00 01 11 70` | session id | tstr, 1 to 48 characters | request `session` |
| 6 | -70002 | `3A 00 01 11 71` | recovery epoch | uint, 0 to 4294967295 | request `epoch` |
| 7 | -70003 | `3A 00 01 11 72` | TRACE record digest `D` | bstr, exactly 32 bytes | request `digest` |
| 8 | -70004 | `3A 00 01 11 73` | device serial | bstr, exactly 9 bytes | ECC608 0x36 serial, read by the board |

`swname`, `swversion` and the serial are declared by the firmware. The UNO has no secure
boot and the ECC608 measures nothing, so they are not measurements. `swversion` may appear
only together with `swname` (RFC 9711). No other claim is allowed: no `iat` (the UNO has
no trusted clock), no `ueid` (a 9-byte serial fits none of its types), no measurement claims.

### Private claim numbers (final)

`-70001` session id, `-70002` recovery epoch, `-70003` TRACE record digest, `-70004` device
serial. Labels below -65536 are private use (IANA CWT Claims registry). These four numbers
are final: never reuse one for a different meaning, and add new private claims at `-70005`
and below, in a new claim-set version.

## COSE_Sign1

An untagged four-element CBOR array (RFC 9052 4.2):

```
[ protected   : bstr .cbor { 1: -7, 4: h'<kid>' },
  unprotected : {},
  payload     : bstr .cbor <claim map above>,
  signature   : bstr, 64 bytes ]
```

- Protected header: `alg` (1) = `-7` (ES256), `kid` (4) = 32 bytes, **SHA-256 of the 64-byte
  X‖Y public key** of the EAT key (slot 0). Encoded `A2 01 26 04 58 20 <kid>`.
- Unprotected header: the empty map `A0`.
- Not tagged (RFC 9711 leaves tagging to the profile; the profile identifier says what the
  object is).

### What is signed

```
Sig_structure = [ "Signature1", protected_bstr, h'' , payload_bstr ]
```

encoded as `84 6A 'Signature1' 58 26 <38 protected bytes> 40 58 <len> <payload>` (lengths
shown for a 25-character session id). The signature is ES256 over `SHA-256(Sig_structure)`:
raw 64-byte `r‖s`, no DER, made by TrustFLEX 0x36 slot 0.

A verifier rebuilds the `Sig_structure` from the protected and payload byte strings **as
received**; it never decodes and re-encodes them.

### Size

Protected header 38 bytes, payload 200 bytes with a 25-character session and a one-byte
epoch (at most 227 bytes), COSE array about 310 bytes (at most 337).

## kid and enrollment

The EAT key's enrollment record is `trust/keys/ecc608-0x36-slot0.jwk.json`, with the
JWK, its RFC 7638 thumbprint, the `kid` above, and the device serial. A verifier accepts an
EAT only if its `kid` equals the enrolled key's `kid` and the signature verifies under the
enrolled key. `scripts/enroll_ecc608_key.py` writes the file.

## Verifier rejects

Not a COSE_Sign1 array of four; `alg` other than -7; `kid` not the enrolled one; an
`eat_profile` that differs in any character; a missing, extra, duplicate or mistyped claim;
a nonce, digest or serial of the wrong length; claims out of order; a bad signature.
