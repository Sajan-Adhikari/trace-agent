# ECC608 0x36 slot 0 has a Microchip certificate chain (2026-10-25)

Open item in `docs/eat-design.md`: does the 0x36 TrustFLEX chip hold a Microchip certificate for
its slot 0 key (the EAT key) that could replace trust on first use? **Yes.**

## Result

```
Crypto Authentication Root CA 002  (Microchip; self-signed, verifies)
  sha256 fingerprint a5b883bf22933f43a9414fedcd4da87dd468e7301d875b86c5b783f22a0116bd
  └─ Crypto Authentication Signer 29D0   (from slot 12 + slot 11)  verifies under the root
       └─ CN=sn012311FE6E4680DD01        (from slot 10 + slot 0)   verifies under the signer
            public key == slot 0 public key == evidence/keys/ecc608-0x36-slot0.jwk.json
            valid 2024-03-29 to 2052-03-29
```

`openssl verify -CAfile microchip-root-ca-002.crt -untrusted 0x36-signer.crt 0x36-device.crt`: OK.
Control: the 0x35 Trust&GO signer certificate (Signer 2910) rebuilt the same way also verifies under the root.

## How

1. Read only. `firmware/uno-r4/hardware_bring_up/ecc608_cert_read/` (Read of data slots 10 to 12 only; no Write, Lock,
   GenKey, Sign or Nonce) was flashed, run once (`ecc608_cert_slots.log`), and `trace_signer` was
   flashed back; `hw_signer.py` then showed the same slot 2 and slot 0 keys as the enrollment files.
   Slots 10 to 12 on 0x36 have IsSecret = 0 (readable in the clear), the same layout as 0x35.
2. Rebuilt the X.509 certificates on the Mac with `scripts/rebuild_ecc608_cert_chain.py` from the
   compressed certificates, the 2026-10-11 identity log (config zone serial, slot 0 public key) and
   Microchip's CryptoAuthLib certificate definitions (`app/tng`: `tflxtls_cert_def_4_device.c`,
   `tngtls_cert_def_1_signer.c`, `tng_root_cert.c`), commit `d49c7d578efb09d4a498d5ab86839d4c17812f15`
   of github.com/MicrochipTech/cryptoauthlib, parsed as data. The device definition names
   `private_key_slot = 0` and the compressed certificate in slot 10.

## Files

| File | What |
|---|---|
| `ecc608_cert_slots.log` | Raw slots 10, 11, 12 of 0x35 and 0x36 |
| `microchip-root-ca-002.crt` | Root certificate, from CryptoAuthLib's `tng_root_cert.c` |
| `0x36-signer.crt`, `0x36-device.crt` | Rebuilt chain for the 0x36 slot 0 key |
| `0x35-signer.crt` | Control (Trust&GO signer) |

## Limits

- The root came from Microchip's GitHub repository; its fingerprint above has not yet been compared with a
  second Microchip source.
- The certificate proves the slot 0 key is in a genuine Microchip ECC608. It measures nothing: records stay
  TRACE Level 0. The slot 2 (record) key has no certificate; it stays trust on first use.
- Slots 10 to 12 have WriteConfig "always" (data zone locked, slots still writable), so their bytes are not
  protected by the chip. The certificate signatures are what protect them.
- Nothing in the verifier uses the chain yet.
