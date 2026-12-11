# Firmware bill of materials: trace_signer

Firmware 3 (2026-11-04), `firmware/uno-r4/trace_signer/`, built for
the UNO R4 WiFi. The versions are pinned in `firmware/uno-r4/trace_signer/sketch.yaml`
(`arduino-cli compile --profile unor4wifi`); a profile build is byte-identical to a plain build
from the same build folder (checked 2026-11-04). The current build is 64,052 bytes.

| Component | Version | Licence | Source | Used for |
|---|---|---|---|---|
| ArduinoECCX08 | 1.4.1 | LGPL-2.1 | Arduino library index; https://github.com/arduino-libraries/ArduinoECCX08 | every ECC608 operation, only through `chip.cpp` |
| Arduino core `arduino:renesas_uno` | 1.6.0 | LGPL-2.1 (Arduino core) | Arduino board index | board support, `Wire` (I2C), `Serial` |
| arm-none-eabi-gcc | 7-2017q4 | GPL (toolchain; not linked into the firmware) | installed with the core | compiler |
| `sha256.h`, `eat_cose.h`, `chip.h`, `chip.cpp`, `trace_signer.ino` | this repo | project | `firmware/uno-r4/trace_signer/` | broker, EAT building, SHA-256 |

**ArduinoECCX08 notes**
- Its `library.properties` does not list `renesas_uno`, so the compiler warns that it "may be
  incompatible". It was accepted on a read-only test on 0x36 (`firmware/uno-r4/hardware_bring_up/eccx08_library_test`,
  `firmware/uno-r4/hardware_bring_up/evidence/2026-11-04/eccx08_library_test_output.txt`) and the board test suites.
- Source digest (SHA-256 of the `shasum -a 256` lines of every file under `src/`, sorted):
  `2b1629a4337740adb8b8e8e067aa42c8ef9cc433a716a83e301f340cc305d12c`. The copy the profile
  installs (`~/Library/Arduino15/internal/ArduinoECCX08_1.4.1_*`) is identical to the user copy.
- LGPL-2.1: the library is used unmodified and the firmware's source is in this repository.
