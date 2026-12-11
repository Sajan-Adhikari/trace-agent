# trace_signer USB serial protocol

Firmware: `firmware/uno-r4/trace_signer/`. The board names one version only, its firmware
version `"3"`, declared in the EAT (`swversion`); the banner carries no number. The EAT's
claims and bytes are in [`eat-claims.md`](eat-claims.md).

## Transport

USB serial, 115200 baud, 8N1. One request per line and one response per line,
terminated by `\n`; a `\r` before it is ignored. At boot the board prints:

```
READY trace_signer
```

A host should wait for this line before sending. The banner is printed once, at boot, and only
reaches a host that already has the port open (press RESET with the port open to see it). A host
that sees another banner, or none, sends `PUBKEY_EAT` and refuses the board unless it answers `OK …`
or a chip error (`ERR` other than 2).

## Requests

| Request | Response | Meaning |
|---|---|---|
| `PUBKEY` | `OK <128 hex>` | P-256 public key X‖Y of the **record** key, TrustFLEX 0x36 slot 2 |
| `PUBKEY_EAT` | `OK <128 hex>` | P-256 public key X‖Y of the **EAT** key, TrustFLEX 0x36 slot 0 |
| `SIGN_TRACE TRACE1 <nonce> <session> <epoch> <digest>` | `OK <128 hex>` | ES256 signature r‖s over the 32-byte digest, by slot 2 |
| `SIGN_EAT EAT1 <nonce> <session> <epoch> <digest>` | `OK <hex>` | a complete COSE_Sign1 EAT (see `eat-claims.md`), signed by slot 0 |

Fields are separated by exactly one space; the request name is case-sensitive.

| Field | Rule |
|---|---|
| domain | `TRACE1` for `SIGN_TRACE`, `EAT1` for `SIGN_EAT`, exactly |
| nonce | exactly 64 hex characters (32 bytes), either case |
| session | 1 to 48 characters from `A-Z a-z 0-9 . _ : -` |
| epoch | unsigned decimal integer, no leading zeros (`0` alone is allowed), at most 4294967295 |
| digest | exactly 64 hex characters (32 bytes), either case |

- Response hex is upper case. `SIGN_EAT` returns at most 340 bytes (680 hex characters);
  the response line is not subject to the input line limit.
- The **TRACE digest is used as-is**: the host computes it (SHA-256 of the RFC 8785
  canonical TRACE record with `signature` absent). The board does not hash it, and it
  signs only the digest. The other fields are validated and are **not** part of the TRACE
  signature.
- For `SIGN_EAT` the board builds the claim set and the bytes to sign itself. The host
  supplies only nonce, session, epoch and digest, and cannot supply anything that is
  signed with the slot 0 key.
- The host cannot choose the device, the slot, or the chip command.
- Longest valid request: `SIGN_TRACE` (10) + `TRACE1` (6) + nonce (64) + session (48) +
  epoch (10) + digest (64) + 5 spaces = 207 bytes. The input line limit is 256 bytes.

## Freshness rules

- **Per-command nonce.** The board remembers the nonce of the last *successful*
  `SIGN_TRACE` and of the last successful `SIGN_EAT`. A request repeating its own command's
  last nonce is refused (code 8). A `SIGN_TRACE` and a `SIGN_EAT` with the same nonce are
  both accepted, once each.
- **Epoch.** The board remembers the highest epoch it has accepted and refuses a lower one
  (code 9). The same or a higher epoch is accepted and becomes the new highest.
- State is recorded only after the signature has been produced, so a chip fault does not
  burn a nonce. State is in RAM only: a reset forgets it. The board has no clock and cannot
  tell that a nonce is old; only the verifier's nonce ledger does.

## Errors

`ERR <code> <reason>`. After any error the board keeps accepting requests. Checks run in
this order and the first failure is reported.

| Code | Reason | When |
|---|---|---|
| 1 | `line_too_long` | line longer than 256 bytes (discarded up to the newline) |
| 2 | `unknown_request` | an unknown request name, a blank line, or a known name with the wrong number of fields (missing or extra) |
| 4 | `bad_domain` | the domain is not the one for this request (`TRACE1` / `EAT1`) |
| 5 | `bad_nonce` | nonce is not exactly 64 hex characters |
| 6 | `bad_session` | session is empty, longer than 48, or has a character outside the allowed set |
| 7 | `bad_epoch` | epoch is not an unsigned decimal integer without leading zeros, or exceeds 32 bits |
| 3 | `digest_must_be_64_hex` | digest is not exactly 64 hex characters |
| 8 | `nonce_replayed` | nonce equals this command's last successful nonce |
| 9 | `epoch_stale` | epoch is lower than the highest accepted |
| 12 | `chip_failed_<op>` | a chip operation failed; `<op>` is `serial`, `pubkey`, `pubkey_eat`, `sign_trace` or `sign_eat`. The library reports only that it failed, not why (no wake, I2C, CRC, or a chip status byte all look alike) |
| 12 | `eat_build_failed` | the firmware's own EAT builder ran out of buffer (should never happen) |
| 14 | `sha_self_test_failed` | the firmware's SHA-256 known-answer test at boot failed; `SIGN_EAT` is refused (`SIGN_TRACE` does not use it) |

Codes 10, 11 and 13 are not used. To see the chip's raw status byte, use the `ecc608_identity`
sketch.

## What the board sends to the chip

Only these, all on 0x36, through ArduinoECCX08 1.4.1 behind `chip.h` / `chip.cpp`:

| Request | Library call (ECC608 commands) |
|---|---|
| `PUBKEY` | `generatePublicKey(2)`: GenKey `0x40` mode `0x00` (public key only), key 2 |
| `PUBKEY_EAT` | `generatePublicKey(0)`: GenKey `0x40` mode `0x00` (public key only), key 0 |
| `SIGN_TRACE` | `ecSign(2, digest)`: Random `0x1B` mode `0x00`; Nonce `0x16` mode `0x03` (into TempKey) with the digest; Sign `0x41` mode `0x80`, key 2 |
| `SIGN_EAT` | `ecSign(0, hash)`: the same, with SHA-256 of the `Sig_structure`, key 0 |

`SIGN_EAT` hashes the `Sig_structure` in firmware (a software SHA-256, `sha256.h`, with a
known-answer test at boot), so the chip's SHA command is not used. The serial number is read
once with `serialNumber()` (config-zone Reads) and cached with the slot 0 public key. `chip.cpp`
is the only code that reaches the library and offers no Write, Lock, private-key GenKey or counter
operation (checked by `tests/firmware_host/test_chip_boundary.py`).

## Example

```
< READY trace_signer
> PUBKEY
< OK 3A9F...(128 hex)
> SIGN_TRACE TRACE1 7B91397B90C232C77F0629D100672285C184363AC0C2F84E66819986F8B4DE94 20261010T181350Z-0d6337a6 1 9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08
< OK 1C44...(128 hex)
> SIGN_TRACE TRACE1 7B91397B90C232C77F0629D100672285C184363AC0C2F84E66819986F8B4DE94 20261010T181350Z-0d6337a6 1 9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08
< ERR 8 nonce_replayed
> SIGN_EAT EAT1 7B91397B90C232C77F0629D100672285C184363AC0C2F84E66819986F8B4DE94 20261010T181350Z-0d6337a6 1 9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08
< OK 8478...(COSE_Sign1)
> SIGN_EAT TRACE1 7B91...DE94 20261010T181350Z-0d6337a6 1 9F86...0A08
< ERR 4 bad_domain
> SIGN slot=0
< ERR 2 unknown_request
```
