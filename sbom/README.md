# Software bill of materials (SBOM)

Every third-party software component this project runs or is built from, with the version that
was installed on the project Mac on 2026-11-30. The hardware list is in
[`hbom/README.md`](hbom/README.md).

A component is listed here if it is part of the running system or changes what is built. Editors,
PDF readers and the course documents are not components and are not listed.

**Direct** means the project installs or imports it. **Transitive** means it came in because a
direct component needs it.

## 1. Where each part runs

The project is five separate environments. Each has its own component list below.

| Environment | What runs there | Versions fixed by |
|---|---|---|
| Host (macOS) | The runner scripts, the RAE (`rae`, `trace-verify`), OPA, the OpenShell gateway, Colima | `Brewfile` (names only, no versions), `rae/Cargo.lock` |
| `.trace_env` (Python venv) | The session-record builder, the signers, the tests | `requirements.txt` (every package pinned with `==`) |
| `.cmcp_env` (Python venv) | The cMCP gateway | `gateway/requirements.txt` (every package pinned with `==`) |
| Sandbox (container in the Colima VM) | The fixture, `sandbox/gateway-fixture/fixture.py` | The image digest in `trust/reference-values.json` |
| Board (UNO R4 WiFi) | The `trace_signer` firmware | `firmware/uno-r4/trace_signer/sketch.yaml` |

## 2. Host platform and tools

Installed versions (`brew list --versions`). Homebrew installs the newest version, so these are
the versions the project was verified with, not pinned ones.

| Component | Version | Licence | Source | Used for |
|---|---|---|---|---|
| macOS | 26.6.2 (25G83), arm64 | Apple (proprietary) | Apple | host operating system |
| Xcode Command Line Tools | 26.0 | Apple (proprietary) | `xcode-select --install` | linker for `cargo build`, `git` 2.50.1 |
| Homebrew | 7.0.10 | BSD-2-Clause | https://brew.sh | installs the tools below |
| OpenShell | 0.0.116 | Apache-2.0 | https://github.com/NVIDIA/OpenShell (tap `nvidia/openshell`) | sandbox engine: Landlock file rules, network proxy, OCSF log |
| Colima | 0.10.3 | MIT | https://colima.run | Linux VM that runs the containers |
| Lima | 2.2.0 | Apache-2.0 | https://lima-vm.io (installed with Colima) | the VM layer under Colima |
| Docker CLI | 29.8.1 | Apache-2.0 | https://www.docker.com | talks to the Docker engine in the VM |
| Docker engine (inside the Colima VM) | 29.5.2 | Apache-2.0 | part of the Colima VM image | runs the sandbox container |
| OPA | 1.20.2 | Apache-2.0 | https://www.openpolicyagent.org | evaluates the appraisal and lease policy (`rae/policy/`) |
| arduino-cli | 1.5.1 | GPL-3.0-only (a tool, not linked into anything) | https://arduino.github.io/arduino-cli | builds and uploads the firmware |
| Python (host) | 3.14.2 | PSF-2.0 | https://www.python.org | both virtual environments, `scripts/lib/present.py` |
| Rust (`rustc`, `cargo`) | 1.89.0 | MIT OR Apache-2.0 | https://rustup.rs | builds the RAE |
| OpenSSL | 3.6.4 | Apache-2.0 | Homebrew | `openssl rand` names the publish sandbox (`scripts/publish_result.sh`) |

Installed by the `Brewfile` but not called by the session pipeline:

| Component | Version | Licence | Used for |
|---|---|---|---|
| Syft | 1.52.0 | Apache-2.0 | generates `cyclonedx/rae.cdx.json` (section 8) |
| docker-compose | 5.5.1 | Apache-2.0 | not used |
| jq | 1.8.2 | MIT | reading JSON by hand |
| gh | 2.101.0 | MIT | GitHub from the terminal |
| cyclonedx-bom (`cyclonedx-py`) | 7.4.0 | Apache-2.0 | generates the two Python CycloneDX files (section 8); installed with `pip install --user` |

## 3. `.trace_env`: signing, session record, tests

Python 3.14.2. 23 pinned packages; the environment matches `requirements.txt` exactly
(`pip freeze` compared on 2026-11-30). `pip` 26.2.1 (MIT) is also in the environment.

| Package | Version | Licence | Direct or needed by | Used for |
|---|---|---|---|---|
| agentrust-trace | 0.10.0 | Apache-2.0 | direct | the TRACE library: builds and signs the session record |
| cryptography | 50.0.1 | Apache-2.0 OR BSD-3-Clause | direct (also agentrust-trace) | keys, P-256 and Ed25519 signatures |
| rfc8785 | 0.1.4 | Apache-2.0 | direct (also agentrust-trace) | JSON canonical form before signing |
| pyserial | 3.5 | BSD-3-Clause | direct | USB serial link to the board |
| cbor2 | 6.2.0.post2 | MIT | direct, test tooling only | `scripts/gen_eat_vectors.py` builds the EAT test vectors |
| jsonschema | 4.26.0 | MIT | direct in tests (also agentrust-trace) | schema checks |
| pytest | 9.1.1 | MIT | direct, tests only | test runner |
| pydantic | 2.13.5 | MIT | agentrust-trace | |
| pydantic-core | 2.46.5 | MIT | pydantic | |
| annotated-types | 0.8.0 | MIT | pydantic | |
| typing-inspection | 0.4.4 | MIT | pydantic | |
| typing-extensions | 4.16.0 | PSF-2.0 | pydantic, cryptography, referencing | |
| referencing | 0.37.0 | MIT | agentrust-trace, jsonschema | |
| jsonschema-specifications | 2025.9.1 | MIT | jsonschema | |
| rpds-py | 2026.6.3 | MIT | jsonschema, referencing | |
| attrs | 26.1.0 | MIT | jsonschema, referencing | |
| rfc3986-validator | 0.1.1 | MIT | agentrust-trace | |
| cffi | 2.1.1 | MIT-0 | cryptography | |
| pycparser | 3.0 | BSD-3-Clause | cffi | |
| iniconfig | 2.3.1 | MIT | pytest | |
| packaging | 26.3 | Apache-2.0 OR BSD-2-Clause | pytest | |
| pluggy | 1.7.0 | MIT | pytest | |
| Pygments | 2.21.0 | BSD-2-Clause | pytest | |

## 4. `.cmcp_env`: the cMCP gateway

Python 3.14.2. 30 pinned packages; the environment matches `gateway/requirements.txt` exactly
(`pip freeze` compared on 2026-11-30). `pip` 25.3 (MIT) is also in the environment.

The project installs one package here, `cmcp-runtime`. Everything else, the Cedar policy engine
included, is a dependency of it.

| Package | Version | Licence | Needed by | Used for |
|---|---|---|---|---|
| cmcp-runtime | 0.7.0 | MIT | direct | the cMCP gateway: every tool call of the fixture goes through it |
| cedarpy | 4.12.1 | Apache-2.0 (from its `LICENSE` file; not declared in its metadata) | cmcp-runtime | the Cedar policy engine: decides each tool call |
| agentrust-trace | 0.10.0 | Apache-2.0 | cmcp-runtime | cMCP's TRACE claim |
| agent-manifest | 0.15.0 | Apache-2.0 | cmcp-runtime | |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause | cmcp-runtime, agent-manifest, agentrust-trace | cMCP's signatures |
| rfc8785 | 0.1.4 | Apache-2.0 | cmcp-runtime, agentrust-trace | |
| uvicorn | 0.54.0 | BSD-3-Clause | cmcp-runtime | cMCP's HTTP server |
| starlette | 1.8.0 | BSD-3-Clause | cmcp-runtime | |
| httpx | 0.28.1 | BSD-3-Clause | cmcp-runtime | |
| httpcore | 1.0.9 | BSD-3-Clause | httpx | |
| h11 | 0.16.0 | MIT | httpcore, uvicorn | |
| anyio | 4.15.1 | MIT | cmcp-runtime, httpx, starlette | |
| idna | 3.20 | BSD-3-Clause | anyio, httpx | |
| certifi | 2026.7.22 | MPL-2.0 | httpx, httpcore | |
| click | 8.5.0 | BSD-3-Clause | cmcp-runtime, uvicorn | |
| PyYAML | 6.0.3 | MIT | cmcp-runtime | cMCP's YAML configuration |
| cbor2 | 6.1.5 | MIT | agent-manifest | |
| pydantic | 2.14.1 | MIT | agent-manifest, agentrust-trace | |
| pydantic-core | 2.50.1 | MIT | pydantic | |
| annotated-types | 0.8.0 | MIT | pydantic | |
| typing-inspection | 0.4.4 | MIT | pydantic | |
| typing-extensions | 4.16.0 | PSF-2.0 | pydantic, cryptography, anyio, starlette, uvicorn | |
| jsonschema | 4.26.0 | MIT | agentrust-trace | |
| jsonschema-specifications | 2025.9.1 | MIT | jsonschema | |
| referencing | 0.37.0 | MIT | agentrust-trace, jsonschema | |
| rpds-py | 2026.9.1 | MIT | jsonschema, referencing | |
| attrs | 26.1.0 | MIT | jsonschema, referencing | |
| rfc3986-validator | 0.1.1 | MIT | agentrust-trace | |
| cffi | 2.1.1 | MIT-0 | cryptography | |
| pycparser | 3.11 | BSD-3-Clause | cffi | |

The two environments hold six packages at different versions (`cbor2`, `cryptography`,
`pycparser`, `pydantic`, `pydantic-core`, `rpds-py`). This is why they are kept apart: cMCP's
dependencies cannot change the versions the signing code was verified with.

## 5. RAE (Rust): `rae` and `trace-verify`

Built with `rustc` 1.89.0, edition 2024. `rae/Cargo.lock` is committed and holds 145 packages:
the project's own (`trace_verify`) and 144 third-party crates. 120 of the 144 are linked into the
binaries on this Mac (`cargo tree -e normal`), 4 more run only at build time, and the remaining 20
are not used on this Mac (18 of them are for other platforms). The RAE asks for 14; the other 130 are their
dependencies. `jsonschema` alone brings 66, `p256` 38 and `ed25519-dalek` 27 (the sets overlap).

The 14 crates the RAE asks for in `rae/Cargo.toml`:

| Crate | Version | Licence | Used for |
|---|---|---|---|
| coset | 0.4.2 (pinned `=`) | Apache-2.0 | parses the device EAT (COSE_Sign1) |
| p256 | 0.14.0 | Apache-2.0 OR MIT | verifies the ECC608's ES256 signatures |
| ed25519-dalek | 3.0.0 | BSD-3-Clause | verifies software-signed records |
| sha2 | 0.11.0 | MIT OR Apache-2.0 | SHA-256 of every bound file |
| serde | 1.0.229 | MIT OR Apache-2.0 | JSON to Rust types |
| serde_json | 1.0.152 | MIT OR Apache-2.0 | JSON |
| serde_jcs | 0.2.0 | MIT OR Apache-2.0 | JSON canonical form (RFC 8785) |
| jsonschema | 0.58.6 | MIT | checks the record against the TRACE v0.2 schema (`rae/schema/trace-v0.2.json`) |
| base64 | 0.23.1 | MIT OR Apache-2.0 | base64url fields |
| hex | 0.4.3 | MIT OR Apache-2.0 | digests as text |
| regex | 1.13.1 | MIT OR Apache-2.0 | field format checks |
| time | 0.3.55 | MIT OR Apache-2.0 | timestamps and the challenge window |
| getrandom | 0.4.3 | MIT OR Apache-2.0 | the challenge nonce |
| tempfile | 3.27.0 | MIT OR Apache-2.0 | private copy of the policy bundle for OPA |

`ciborium` 0.2.2 (Apache-2.0) comes with `coset`.

Licences of all 144 third-party crates (`cargo metadata`): every one offers MIT, Apache-2.0,
BSD, Zlib, Unlicense or MIT-0; `unicode-ident` adds Unicode-3.0 for its data tables. None is
GPL-only or LGPL-only (`r-efi` offers LGPL as one of three choices). The full list with versions
is `cyclonedx/rae.cdx.json`.

## 6. Sandbox image

| Component | Version | Source | Used for |
|---|---|---|---|
| `ghcr.io/nvidia/openshell-community/sandboxes/base` | `sha256:aeef1c63f00e2913ea002ccb3aaf925f338b5c5d70e63576f0d95c16a138044e` | GitHub Container Registry (NVIDIA OpenShell community) | the container the fixture runs in |
| Python inside the image | 3.12.3 (`/usr/bin/python3.12`) | the image | runs `fixture.py` |

The runner refuses any other digest. Nothing is installed into the sandbox: the fixture imports
only Python's standard library (`hashlib`, `json`, `sys`, `urllib`).

## 7. Firmware

See [`firmware.md`](firmware.md): ArduinoECCX08 1.4.1, Arduino core `arduino:renesas_uno` 1.6.0,
`arm-none-eabi-gcc` 7-2017q4.

## 8. Machine-readable files

`cyclonedx/` holds the same lists in CycloneDX JSON, the format SBOM tools read.

| File | Lists | Made with |
|---|---|---|
| `cyclonedx/trace-env.cdx.json` | `.trace_env`, 24 packages with licences | cyclonedx-py 7.4.0 |
| `cyclonedx/cmcp-env.cdx.json` | `.cmcp_env`, 31 packages with licences (`cedarpy` declares none) | cyclonedx-py 7.4.0 |
| `cyclonedx/rae.cdx.json` | all 145 packages in `rae/Cargo.lock`: `trace_verify` and 144 third-party crates (no licences: the lock file has none) | Syft 1.52.0 |

To make them again after a version change, from the repository root:

```bash
python3 -m cyclonedx_py environment .trace_env/bin/python --output-reproducible --of JSON -o sbom/cyclonedx/trace-env.cdx.json
```

```bash
python3 -m cyclonedx_py environment .cmcp_env/bin/python --output-reproducible --of JSON -o sbom/cyclonedx/cmcp-env.cdx.json
```

```bash
(cd rae && SYFT_FILE_METADATA_SELECTION=none syft scan dir:. --base-path . --override-default-catalogers rust-cargo-lock-cataloger --source-name rae --source-version 0.1.0 -o cyclonedx-json=../sbom/cyclonedx/rae.cdx.json)
```

The tables in this file are kept by hand; update them in the same change.

## 9. What this SBOM does not cover

- **Inside the sandbox image.** The image is listed as one component by digest. Its own packages
  (the Linux distribution and what NVIDIA installed) are not itemised. Syft can do it
  (`syft <image>`), but it needs about 4 GB of temporary disk.
- **Homebrew tools are not pinned.** The `Brewfile` has names only, so a new machine gets newer
  versions than the table in section 2.
- **Homebrew's own dependencies** of those tools (other than Lima) are not listed.
- **Standard libraries** (Python's, Rust's `std`) are covered by the Python and Rust versions.
- **The ESP32-S3 bridge firmware** on the UNO R4 WiFi is listed in the HBOM, not here; its
  version was not read.
- **The project's own files** (the fixture, the policies, the tool catalog) are not third-party
  components. Their approved digests are in `trust/reference-values.json`.
