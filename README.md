# Hardware-signed evidence for AI agent execution

An untrusted agent runs in a sandbox and can act only through a gateway. What it did is
collected from outside the sandbox, signed by a hardware key, and judged by an
independent appraiser before the agent's result may be published.

Saint Martin's University capstone project (Hardware Signed TRACE AI Agent).

## What it claims, and what it does not

This is **TRACE Level 0-compatible evidence with an ECC608-protected signing identity
and independent Rust appraisal**.

It is **not** TRACE Level 1 hardware attestation of the Mac. The ECC608 protects the
signing key; it does not measure macOS, the container runtime or the agent process. The
board signs what the host sends it, so the signature proves which device signed and that
the record is fresh for one challenge, not that the host told the truth.

The agent is a deterministic script, not a model. Known limits are in
[`threat-model.md`](docs/security/threat-model.md), section 7.

## How one session runs

`./scripts/run_fixture_session.sh` drives every step.

| # | Step | Where |
|---|---|---|
| 1 | Refuse to start if the image, policies, agent script or tool catalog differ from the reference values | `evidence/reference_values.py`, `trust/reference-values.json` |
| 2 | The appraiser (RAE) opens the session and issues a challenge (nonce, valid 900 s) | `rae/src/session.rs` |
| 3 | The gateway (cMCP) starts with its Cedar policy and tool server | `gateway/` |
| 4 | The agent runs in a default-deny OpenShell sandbox; its only exit is the gateway | `sandbox/gateway-fixture/fixture.py`, `sandbox/openshell-policy/` |
| 5 | Evidence is collected from outside the sandbox: the gateway's hash-chained audit log, the sandbox's own log, the policies used | `scripts/stages/collect.sh` |
| 6 | Every evidence file is listed by SHA-256 in a statement; the ECC608 signs the record that binds it | `evidence/session_record/`, `evidence/signing/`, `firmware/` |
| 7 | The RAE verifies the evidence and an OPA policy decides `allow`, `restrict`, `deny` or `quarantine` | `rae/src/verifier/`, `rae/src/appraisal/`, `rae/policy/` |
| 8 | Only an `allow` gets a lease. A person approves it, and the result is published once | `rae/src/lease.rs`, `scripts/publish_result.sh` |
| 9 | A quarantined agent is refused new sessions until recovery | `rae/src/recovery.rs`, `scripts/recover_agent.sh` |

The four outcomes:

| Outcome | When | Effect |
|---|---|---|
| `allow` | Evidence valid and complete, hardware-signed, task stayed inside its approved tools | Lease to publish, after approval |
| `restrict` | A forbidden attempt was blocked, or the record is software-signed | No lease |
| `deny` | Evidence missing, late, or the task was not completed | No lease; a fresh session is needed |
| `quarantine` | Evidence tampered or replayed, values not approved, or a forbidden action succeeded | Agent stopped until recovery |

## Repository layout

| Path | What is in it |
|---|---|
| `sandbox/` | The agent script and the OpenShell sandbox policies |
| `gateway/` | cMCP configuration, the Cedar policy bundle, the tool server |
| `evidence/` | The session-record builder, the signers, the approved-values tool |
| `firmware/` | UNO R4 signing firmware and its serial protocol |
| `rae/` | The appraiser (Rust): verifier, appraisal, ledger, leases, recovery, OPA policy |
| `scripts/` | The session runner (its stages in `scripts/stages/`, shared settings and steps in `scripts/lib/`), publish and recovery scripts, demos |
| `trust/` | Public keys and the approved reference values |
| `tests/` | Python tests: `positive/`, `adversarial/`, `firmware_host/`, their helpers in `support/` (import paths are in `pytest.ini`) |
| `runs/` | Session output (ignored), except the six recorded runs the tests read |
| `docs/` | Setup, commands, threat model, design notes, test catalog |
| `sbom/` | Software and hardware bills of materials |

## What you need to run it

A full run, one that ends in `allow` and a published result, needs the signing board: an Arduino
UNO R4 WiFi with a MIKROE ECC608 Trust Click. Without the board the runner stops and makes no
record. The keys enrolled in `trust/keys/` belong to the one board this project was built with.

| You have | You can |
|---|---|
| No board | Run the tests, replay the six recorded hardware-signed runs through the verifier, and run a software-signed session (always `restrict`: no lease, nothing published) |
| The original board | Everything |
| Another board of the same parts | Everything, after enrolling its keys: [`docs/hardware-bringup.md`](docs/hardware-bringup.md), "Setting up another board". The recorded runs then no longer verify |

One thing is bound to the original machine: the recorded software-signed run verifies only with
the software key it was signed with, so the tests that read it fail under a newly made key. In a
copy that is 18 Python tests and 7 Rust tests (`cargo test --release --no-fail-fast` shows them
all); one of the seven, `real_runs_verify_with_the_ledger`, also needs the original ledger.

A session also needs macOS on Apple Silicon with Colima and OpenShell (`docs/commands.md` §1).
The prototype was built and tested only on macOS on Apple Silicon; Linux and Windows were not tried.

## Setup

Do this once. Each step's commands are in [`docs/commands.md`](docs/commands.md), in the section named.

| # | Step | Section |
|---|---|---|
| 1 | Install the tools: `brew bundle` (Colima, Docker CLI, OPA, arduino-cli, OpenShell), then Rust and Python 3.14 yourself | §1 |
| 2 | Build the appraiser: `cargo build --release --manifest-path rae/Cargo.toml` | §1 |
| 3 | Make the two Python environments, `.trace_env` and `.cmcp_env` | §1 |
| 4 | Start Colima (2 vCPU, 3 GB) and OpenShell | §1 |
| 5 | Make the software signing key: the Python tests and `--signer software` need it | §2 |
| 6 | With the board: flash the signing firmware and check that it answers | §3 |

The tests need steps 1 to 3 and 5. A session also needs steps 4 and 6. The reference values
are already approved; approve them again only after changing a file they cover (§10).

## Running a session

Check that everything a session needs is ready (it starts and changes nothing):

```bash
./scripts/preflight.sh
```

Run a session:

```bash
./scripts/run_fixture_session.sh
```

Without the board, sign with the software key (the outcome is `restrict`):

```bash
./scripts/run_fixture_session.sh --signer software
```

What comes next depends on the outcome:

| Outcome | Next | Section |
|---|---|---|
| `allow` | Review the lease, approve it (a person's step), then publish the result once with `scripts/publish_result.sh` | §8 |
| `restrict`, `deny` | Nothing is published; run a fresh session | §5 |
| `quarantine` | No new session until `scripts/recover_agent.sh` completes; recovery raises the epoch | §9 |

`--scenario NAME` adds a forbidden attempt to the session (§5).

## Tests

The tests need setup steps 1 to 3 and 5.

```bash
cd rae && cargo test --release
```

```bash
opa test rae/policy/
```

```bash
.trace_env/bin/python -m pytest tests
```

The Rust tests replay recorded sessions from `runs/` through the real verifier, so the
hardware evidence can be checked without the board. Python tests that need the board or
a live sandbox are skipped unless asked for. What each permanent test proves is in
[`docs/test-catalog.md`](docs/test-catalog.md).

To check one functional requirement of the SRS, run only the tests that check it.
[`docs/requirements-guide.md`](docs/requirements-guide.md) names them for each requirement:

```bash
scripts/run_requirement.py FR-1.1
```

The acceptance tests of SRS 8.5, one per use case, can be shown live one at a time
(`docs/commands.md` §14):

```bash
scripts/demos/acceptance_demo.sh uat5
```

## Documents

| Document | Purpose |
|---|---|
| [`docs/commands.md`](docs/commands.md) | Command reference |
| [`threat-model.md`](docs/security/threat-model.md) | Assets, adversaries, threats and what the project does not prove |
| [`trust-boundary.md`](docs/security/trust-boundary.md) | The three trust zones, the flows and the four checked crossings |
