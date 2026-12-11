# Hardware bill of materials (HBOM)

Every physical part this project runs on, as of 2026-11-30. The software list is in
[`../README.md`](../README.md).

Photo of the assembled signer: [`photos/2026-10-04-uno-r4-wifi-click-shield-ecc608.jpg`](photos/2026-10-04-uno-r4-wifi-click-shield-ecc608.jpg).

**Source** says where each value comes from: *read* means read from the device by a command,
*label* means printed on the board, *catalogue* means taken from the maker's product page and
not checked against this unit.

## 1. Host computer

| Item | Value | Source |
|---|---|---|
| Computer | Apple MacBook Air, model identifier `MacBookAir10,1` | read (`sysctl hw.model`) |
| Processor | Apple M1, arm64 | read |
| Memory | 8 GB | read (`sysctl hw.memsize`) |
| Internal disk | 228 GB | read (`df`) |
| Role | Runs the RAE, cMCP, OpenShell, the Colima VM and the sandbox | |

The plan's equipment table assumed 16 GB; 8 GB is a recorded deviation.
Colima is sized 2 vCPU / 3 GB because of it.

## 2. Hardware signer

Three boards stacked, connected to the Mac by one USB-C cable.

| # | Item | Maker, part number | Details | Source |
|---|---|---|---|---|
| 1 | Arduino UNO R4 WiFi | Arduino, ABX00087 | FQBN `arduino:renesas_uno:unor4wifi`. Runs the `trace_signer` firmware. I/O is 5 V. | variant: read (`arduino-cli board list`); part number: catalogue |
| 1a | Main microcontroller | Renesas RA4M1 (R7FA4M1AB3CFM), Arm Cortex-M4 | Runs `trace_signer`. No secure boot. | catalogue |
| 1b | USB bridge and radio module | Espressif ESP32-S3-MINI-1 | Carries the USB serial link to the Mac. WiFi and Bluetooth are not used. | catalogue |
| 2 | Arduino UNO Click Shield | MIKROE, MIKROE-1581 | Two mikroBUS sockets. The Click is in **socket 1**; socket 2 is empty. | name and socket: label and photo; part number: catalogue |
| 3 | ECC608 Trust Click | MIKROE, MIKROE-6774 | Three ECC608 secure elements on one I2C bus. VCC SEL jumper on **3V3**. The Click has the I2C pull-ups. | name: label; jumper: photo and `docs/hardware-bringup.md` |
| 4 | USB-C cable | not recorded | Must carry data, not only power. | |

## 3. Secure elements on the ECC608 Trust Click

All three answered the wake call, report Info `00006005`, and have locked config and data zones
(read 2026-10-04, `firmware/uno-r4/hardware_bring_up/evidence/2026-10-04/`).

| I2C address | Device | Serial number | Used for |
|---|---|---|---|
| 0x35 | ATECC608C-TNGTLS (Trust&GO) | `01230C3F614B3BB801` | not used |
| 0x36 | ATECC608C-TFLXTLS (TrustFLEX) | `012311FE6E4680DD01` | **the signer.** Slot 2 signs the session record, slot 0 signs the device EAT |
| 0x38 | ECC608-TMNGTLS (TrustMANAGER) | `012387B5BEB1CAD601` | not used |

The public keys of 0x36 are enrolled in `trust/keys/ecc608-0x36-slot2.jwk.json` and
`trust/keys/ecc608-0x36-slot0.jwk.json`. The private keys cannot leave the chip.

## 4. Firmware on the hardware

| Where | Firmware | Version | Source |
|---|---|---|---|
| RA4M1 (UNO R4 WiFi) | `trace_signer` | 3 (protocol 2) | the reference value in `trust/reference-values.json`; components in [`../firmware.md`](../firmware.md) |
| ESP32-S3 (UNO R4 WiFi) | Arduino's USB bridge firmware | not read | |
| ECC608 devices | Microchip factory configuration | Info `00006005` | read |

## 5. Not recorded yet

These are the open items of Step 0 in `docs/hardware-bringup.md`. The board was not plugged in
when this list was written.

- UNO R4 WiFi: board serial number, USB vendor and product id (`system_profiler SPUSBDataType`
  with the board connected), board revision.
- Click Shield and ECC608 Trust Click: revision markings on the boards. The two MIKROE part
  numbers and the Arduino part number above are from the makers' catalogues.
- ESP32-S3 bridge firmware version.
- USB-C cable make.

## 6. What the hardware does not give

The ECC608 protects the signing key. It does not measure macOS, the container runtime or the
agent process, and the board signs what the host sends it. The evidence is therefore TRACE
Level 0-compatible, not Level 1 hardware attestation of the Mac (`README.md`).

The UNO R4 has no secure boot, so anyone who reaches the USB port can upload other firmware. The
ECC608 keys still cannot be exported.
