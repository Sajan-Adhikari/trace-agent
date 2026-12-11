# Identity dump after the protocol 2 work, compared with Week 3

Taken 2026-10-11 with `firmware/uno-r4/hardware_bring_up/ecc608_identity` (read-only) on the board that had run
`trace_signer` protocol 2 (SIGN_TRACE with slot 2, SIGN_EAT with slot 0, many signatures).
Decoded with `firmware/uno-r4/hardware_bring_up/scripts/decode_ecc608.py`: RESULT PASS.

Compared field by field with `firmware/uno-r4/hardware_bring_up/evidence/2026-10-04/ecc608_identity_decoded.json`,
for 0x35, 0x36 and 0x38: chip_mode, config_hex (128 bytes), config_locked, data_otp_locked,
i2c_address_byte, info, name, public_keys, rev_num, serial, slots.

Result: **every field identical on all three devices.** The firmware's chip-command allowlist
held: no configuration, lock state or public key changed. (This dump is one run; the Week 3 dump
has several. It is evidence of no change, not a second repeatability test.)
