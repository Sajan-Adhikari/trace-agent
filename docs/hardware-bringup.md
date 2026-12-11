# Hardware bring-up

The signing board: an Arduino UNO R4 WiFi running `firmware/uno-r4/trace_signer` (firmware 3),
with a MIKROE ECC608 Trust Click on a Click Shield. Only one of the Click's three chips is used.
Commands are in `docs/commands.md` §2 and §3.

## Golden rule

The ECC608's config and data zones can be locked for good, and a slot key can be replaced. A
wrong command can ruin the device for this project.

- No Write, no Lock, no private-key GenKey, no counter command, on any chip.
- Sign and read public keys only on **0x36, slot 2 or slot 0**. Nothing is sent to 0x35 or 0x38.
- Never run library examples that provision, write or lock (ArduinoECCX08's CSR and
  provisioning sketches do).
- Flash only a build you just made: `arduino-cli upload` sends the last build.

`trace_signer` keeps to this in code. Only `chip.h`/`chip.cpp` reach the chip, and they offer six
functions: `begin`, `serial`, `publicKeyTrace`, `publicKeyEat`, `signTrace`, `signEat`. Behind them
are four ArduinoECCX08 calls (`begin`, `serialNumber`, `generatePublicKey`, `ecSign`) on an
`ECCX08Class` bound to 0x36. `SIGN_TRACE` always uses slot 2 and `SIGN_EAT` always slot 0; the host
cannot choose the slot. `tests/firmware_host/test_chip_boundary.py` fails if another file
includes the library or `chip.cpp` calls anything else.

**Limitation:** the UNO has no secure boot. Anyone with the USB port can flash other firmware and
send any command to the chips. The private keys still cannot be read out (no slot allows it),
but the rule above would no longer hold.

## The hardware

| Part | Detail |
|---|---|
| Board | Arduino UNO R4 WiFi, FQBN `arduino:renesas_uno:unor4wifi`, serial port `/dev/cu.usbmodem*` |
| Shield | MIKROE Arduino UNO Click Shield, Click in mikroBUS socket 1 |
| Click | MIKROE ECC608 Trust Click (6774), VCC SEL on 3V3 |
| I²C | the Click provides the pull-ups (the R4 has none on A4/A5); do not use the Qwiic port (`Wire1`) |
| Toolchain | core `arduino:renesas_uno` 1.6.0, library ArduinoECCX08 1.4.1, pinned in `trace_signer/sketch.yaml` |

The three chips on the Click, all with config and data zones locked by Microchip:

| Address | Chip | Used |
|---|---|---|
| 0x35 | Trust&GO | no |
| 0x36 | TrustFLEX | yes: the signing chip |
| 0x38 | TrustMANAGER | no |

The two keys on 0x36 (both P-256, external-message signing, ReqRandom set):

| Slot | Signs | Enrollment | Can GenKey replace it? |
|---|---|---|---|
| 2 | the session record (`SIGN_TRACE`) | `trust/keys/ecc608-0x36-slot2.jwk.json` | yes (WriteConfig 0x2), so never send it |
| 0 | the device EAT (`SIGN_EAT`) | `trust/keys/ecc608-0x36-slot0.jwk.json` | no (WriteConfig 0) |

Each enrollment file holds the public key, its thumbprint and the chip's serial. Both keys are
trusted on first use: read from the device over USB and matched against the identity dump, with
no Microchip certificate chain checked.

## Bringing up a board

For a new setup, or after the board misbehaves:

1. Plug in the board with a data USB-C cable; `arduino-cli board list` must show an UNO R4 WiFi.
2. Compile and flash `trace_signer` (`docs/commands.md` §3).
3. Check it answers and signs: `.trace_env/bin/python evidence/signing/board.py`. Both
   thumbprints must equal the `thumbprint` in the two enrollment files.
4. Enroll, only when `trust/keys/` has no enrollment yet: `scripts/enroll_ecc608_key.py --slot 2`,
   then `--slot 0`. The script refuses a key that differs from the identity dump.
5. Run the board tests: `.trace_env/bin/python -m pytest tests --board`.

## Setting up another board

The steps above assume the board this repository was built with. The enrolled keys, the six
recorded runs and the EAT test vectors all belong to that board. With a different board (same
parts as "The hardware"), follow the same path that was used here: dump the chip's identity,
check it, then enroll the two public keys. Step 6 has not been tried on a second board.

1. **Assemble.** Click Shield on the UNO R4 WiFi, ECC608 Trust Click in mikroBUS socket 1,
   VCC SEL on 3V3. Plug in with a data USB-C cable and find the port:

   ```bash
   arduino-cli board list
   ```

2. **Dump the chip's identity (read-only).** Flash the diagnostic sketch and open the monitor:

   ```bash
   arduino-cli compile --fqbn arduino:renesas_uno:unor4wifi firmware/uno-r4/hardware_bring_up/ecc608_identity
   arduino-cli upload --fqbn arduino:renesas_uno:unor4wifi -p /dev/cu.usbmodemXXXX firmware/uno-r4/hardware_bring_up/ecc608_identity
   arduino-cli monitor -p /dev/cu.usbmodemXXXX --config 115200
   ```

   Save the printed lines, from `BEGIN` to `END`, in a file (for example `identity.log`).

3. **Decode and check it.**

   ```bash
   .trace_env/bin/python firmware/uno-r4/hardware_bring_up/scripts/decode_ecc608.py identity.log --json identity.json
   ```

   For the chip at 0x36 the output must show `locks : config=LOCKED  data/otp=LOCKED`,
   `selftest : ['00', ...]` (00 is a pass) and a public key with a thumbprint for slot 0 and slot 2. Note the two thumbprints and the
   serial. If the zones are not locked, stop: this project never writes or locks a chip.

4. **Flash the signing firmware** (`docs/commands.md` §3), compiling first:

   ```bash
   arduino-cli compile --profile unor4wifi firmware/uno-r4/trace_signer
   arduino-cli upload --profile unor4wifi -p /dev/cu.usbmodemXXXX firmware/uno-r4/trace_signer
   ```

5. **Read the public keys through the firmware.** This prints both thumbprints and signs one
   test digest; they must equal the two from step 3:

   ```bash
   .trace_env/bin/python evidence/signing/board.py --port /dev/cu.usbmodemXXXX
   ```

6. **Enroll the two public keys.** The script reads each key over USB and writes it to
   `trust/keys/` only if it matches the identity dump. It reads the dump from one fixed place
   and will not replace an existing enrollment, so for a different board first put your
   `identity.json` at `firmware/uno-r4/hardware_bring_up/evidence/2026-10-04/ecc608_identity_decoded.json`
   and remove the two `trust/keys/ecc608-0x36-slot*.jwk.json` files. Then:

   ```bash
   .trace_env/bin/python scripts/enroll_ecc608_key.py --slot 2
   .trace_env/bin/python scripts/enroll_ecc608_key.py --slot 0
   ```

The private keys never leave the chip; only the public halves are read and stored.

After step 6 the repository trusts the new board and no longer the original one. The six recorded
runs then fail verification, so the Rust tests that replay them fail until six new runs are
recorded and pinned in `rae/tests/common/mod.rs`, and `tests/vectors/eat_v1.json` names the old
key.

## Diagnostic sketches

All in `firmware/uno-r4/hardware_bring_up/`, all read-only. Flash `trace_signer` back afterwards.

| Sketch | What it does |
|---|---|
| `ecc608_identity` | per chip: Info, config zone, Random twice, SelfTest, public keys. Decode the log with `scripts/decode_ecc608.py <log> [--json out.json]` |
| `eccx08_library_test` | ArduinoECCX08 on 0x36: serial, lock state, random, slot 2 public key and signatures |

Build them with `arduino-cli compile --fqbn arduino:renesas_uno:unor4wifi <sketch-dir>`.
Read their output in a terminal with `arduino-cli monitor -p <port> --config 115200`: it prints
nothing when not on a terminal, and the R4 needs the baud rate set or the output is garbled.

## Known behaviour

- **ECC608s do not ACK until woken**, and one wake pulse wakes every chip on the bus. A plain I²C
  scanner shows nothing. The other chips must be put back to sleep, or their watchdog expires
  (status `0xEE`).
- **The board can stop answering after being idle** (cause not investigated). The runner checks
  the board first and says so; unplug and replug.
- **ArduinoECCX08 does not list `renesas_uno`**; the compiler warns, and it works. A chip failure
  reaches the host as `ERR 12 chip_failed_<op>`, without the chip's status byte. Use
  `ecc608_identity` to see raw status bytes.

## Evidence

`firmware/uno-r4/hardware_bring_up/evidence/<date>/` holds the bring-up record, one folder per
day of work on the board. `2026-10-04/ecc608_identity_decoded.json` is required:
`enroll_ecc608_key.py` checks the board's keys against it.
