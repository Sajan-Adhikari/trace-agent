# Architecture

Written 2026-11-30 from the code as it is. Trust zones and their checks: `docs/security/trust-boundary.md`.

## In one paragraph

An untrusted agent (a deterministic script) runs in an OpenShell sandbox. Its only way out
is the cMCP gateway, which checks each tool call against a Cedar policy and logs it in a
hash-chained audit log. After the run, the Mac collects the evidence from outside the
sandbox, lists every file by SHA-256 in a TRACE record, and has the ECC608 sign it. The
Rust appraiser (RAE) re-verifies everything from the bytes and asks an OPA policy for one
of four outcomes. Only `allow` gets a lease; after a person approves it, the agent may
publish its result once.

The claim: **TRACE Level 0-compatible evidence with an ECC608-protected signing identity
and independent Rust appraisal.** Never Level 1: the chip protects the key; it measures
nothing on the Mac.

## Where each part runs

```
Mac (trusted control plane)                          UNO R4 board (USB serial)
 ├─ session runner     scripts/run_fixture_session.sh   ├─ firmware  firmware/uno-r4/trace_signer/
 │   ├─ its stages     scripts/stages/                  └─ ECC608    0x36: slot 2 record, slot 0 EAT
 │   └─ shared parts   scripts/lib/ (config.sh: image pin and paths; session_steps.sh; ui.sh)
 ├─ reference values    evidence/reference_values.py
 ├─ cMCP gateway       127.0.0.1:8443, gateway/
 │   └─ tool server    gateway/tool_server.py (stdio, no port)
 ├─ evidence builder   evidence/session_record/, evidence/signing/
 ├─ RAE                rae/ (Rust) + opa eval on rae/policy/
 │   └─ ledger         rae/state/ (nonce-ledger.jsonl, epoch.json)
 ├─ publish, recovery  scripts/publish_result.sh, scripts/recover_agent.sh
 └─ Colima VM (2 vCPU, 3 GB)
     └─ OpenShell sandbox (pinned image, default deny)      <- untrusted
         └─ agent      sandbox/gateway-fixture/fixture.py
```

## One session, in order

| # | Step | Code | Output |
|---|---|---|---|
| 1 | Refuse to start if image, sandbox policy, agent script, catalog, tool server, Cedar or OPA bundle differs from the reference values | `evidence/reference_values.py check`, `trust/reference-values.json` | nothing started on a mismatch |
| 2 | RAE opens the session: nonce, session id, epoch, valid 900 s. A quarantined agent gets none | `rae session open`, `rae/src/session.rs` | `challenge.json` |
| 3 | Start cMCP with the Cedar bundle and tool catalog | `gateway/gateway_ctl.py start` | |
| 4 | Create the sandbox and run the agent. It calls `read_file` / `write_file` over `host.lima.internal:8443/mcp` | `openshell sandbox create/exec`, `fixture.py` | `fixture-stdout.txt` |
| 5 | Collect from outside: effective policy, OCSF log, cMCP's signed claim and audit export, `result.txt` | runner, `gateway_ctl.py collect` | `run.json`, `ocsf.jsonl`, `gateway/` |
| 6 | Build the statement (every file by SHA-256) and the TRACE record; the board signs the record and builds the EAT | `evidence/session_record/build.py`, `evidence/signing/board.py` | `session-provenance.json`, `session-record.trace.json`, `session-record.eat.cbor` |
| 7 | RAE verifies, builds facts, `opa eval` decides, ledger records the outcome | `rae appraise`, `rae/src/verifier/`, `rae/src/appraisal/` | `appraisal.json` |
| 8 | `allow` only: a person runs `rae lease approve`; a fresh publish sandbox sends one `publish_result` | `scripts/publish_result.sh`, `rae/src/lease.rs` | `published/<session>/` |
| 9 | `quarantine`: no new session until recovery, which raises the epoch | `scripts/recover_agent.sh`, `rae/src/recovery.rs` | |

Every opened session is appraised, even one that stopped before collection (then `deny`).
The sandbox is kept until the verdict.

## The four outcomes

| Outcome | When | Effect |
|---|---|---|
| `allow` | Evidence valid, complete, hardware-signed; only approved tools and destinations used | Lease, after a person approves |
| `restrict` | A forbidden attempt was blocked, or the record is software-signed | No lease |
| `deny` | Evidence missing or late, or the task not done | No lease |
| `quarantine` | Evidence changed or replayed, values not approved, or a forbidden action succeeded | Agent stopped until recovery |

Decided in `rae/policy/appraisal.rego`; lease terms in `rae/policy/lease.rego`.

## The four trust boundaries

| Boundary | What crosses | Main checks |
|---|---|---|
| 1. Agent to cMCP | `tools/call` over HTTP | OpenShell proxy (one host, port, path, tool names); Cedar (read `input.txt`, write `result.txt` only); audit log; tool server refuses paths outside the workspace |
| 2. Mac to board | 32-byte digest + nonce, session, epoch in; signature out | Firmware validates every field; fixed slots; board builds the EAT itself; no repeat of last nonce, no lower epoch (RAM only) |
| 3. Run directory to RAE | Every evidence file | Record signature under the enrolled key; every file digest; audit chain vs cMCP's claim; EAT binds this record; nonce issued and window open; values approved |
| 4. Tool server to RAE | The lease id of a `publish_result` call | `rae lease check` on every call, never a cached answer; the file's SHA-256 equals the lease's; one publish per session |

Boundary 2 is the thinnest: the board signs whatever digest the Mac sends.

## The RAE (`rae/src/`)

| Module | Job |
|---|---|
| `session.rs` | Open a session, issue the challenge |
| `verifier/` | `record.rs` signature, `session_record.rs` statement and file digests (the one verification path for `trace-verify` and `rae appraise`), `gateway.rs` audit chain, `eat.rs` device EAT, `freshness.rs` freshness, `findings.rs` named findings |
| `appraisal/` | `refvalues.rs` reference values, `facts.rs` facts for OPA, `policy.rs` runs `opa eval`, `appraise.rs` writes `appraisal.json` and the outcome |
| `ledger/` | Append-only events under one lock: challenges, outcomes, leases, approvals, agent state, epoch |
| `lease.rs`, `recovery.rs` | Is a lease valid now; recovery obligations and epoch raise |
| `bin/rae.rs`, `bin/trace-verify.rs` | The two binaries |

## Signing board

| Device | I2C addr | Use |
|---|---|---|
| ATECC608C TFLXTLS (TrustFLEX) | 0x36 | **The only one used.** Slot 2 signs the record (ES256), slot 0 signs the EAT (COSE_Sign1) |
| ATECC608C TNGTLS (Trust&GO) | 0x35 | Not used |
| ECC608 TMNGTLS (TrustManager) | 0x38 | Not used |

Serial protocol (115200 baud, one line each way): `PUBKEY`, `PUBKEY_EAT`,
`SIGN_TRACE TRACE1 <nonce> <session> <epoch> <digest>`,
`SIGN_EAT EAT1 <nonce> <session> <epoch> <digest>`. The Mac cannot choose a slot or a chip
command. Full rules and error codes: `firmware/protocol/README.md`; EAT claims:
`firmware/protocol/eat-claims.md`. Only `chip.h`/`chip.cpp` talk to the chip.
Golden rule (no Write, Lock, GenKey or counter): `docs/hardware-bringup.md`.

`--signer software` signs with an Ed25519 key, makes no EAT, and always gives `restrict`.

## Publishing under a lease

`publish_result.sh` verifies the record, starts cMCP and a fresh sandbox with
`gateway-publish.yaml`, and the agent sends one `publish_result` with the lease id. The tool
server runs `rae lease check` on every call and publishes only the bytes whose SHA-256 the
lease names, once, to `published/<session>/` with a receipt. A later outcome, quarantine,
recovery or epoch raise revokes the lease. The publish step is not signed or appraised.

## Where to read more

| Topic | File |
|---|---|
| Commands | `docs/commands.md` |
| Threats, limits | `docs/security/threat-model.md` |
| EAT design | `docs/eat-design.md` |
| Trust zones and boundaries | `docs/security/trust-boundary.md` |
