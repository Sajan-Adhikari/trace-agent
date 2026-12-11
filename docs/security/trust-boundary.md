# Trust boundary

Written 2026-11-29 from the code as it is; rewritten 2026-12-01 as three zones, with the
host in five parts. The threats are in [`threat-model.md`](threat-model.md); what the
project does not prove is in its sections 6 to 8.

## The statement

Hardware protects the signing key, the host is assumed, the sandbox is untrusted.

The project has three trust zones:

| Zone | What it is | Trust |
|---|---|---|
| Z1 · Sandbox | The agent in an OpenShell sandbox (Colima VM) | Untrusted: it is the thing being judged |
| Z2 · macOS host | The control plane outside the sandbox, in five parts (Z2.1 to Z2.5) | Trusted by assumption: each part is trusted to do its own job, and nothing verifies that |
| Z3 · Signing board | The UNO R4: its firmware (`trace_signer`) and the ECC608 (I2C 0x36), key slots 2 and 0 | The private keys are protected by hardware: they cannot be read out. The firmware is trusted by assumption |

A trust boundary is a point where components with different levels of trust exchange
data. Every boundary needs a check on what crosses it.

Figure 1. The three trust zones, the five parts of the macOS host, and where a check happens.

![Trust boundaries inside the macOS host](trust-boundary.png)

## Z1 · Sandbox (untrusted)

| Component | Why it is untrusted |
|---|---|
| The agent (`sandbox/gateway-fixture/fixture.py`), its input, every tool call it sends, everything it prints | It is the thing being judged |

## Z2 · macOS host (trusted by assumption)

Being on the Mac does not make a component untrusted. Everything on the Mac outside the
sandbox is trusted by assumption. Each part is trusted for one job:

| Part | Components | Trusted to |
|---|---|---|
| Z2.1 · OpenShell enforcement | OpenShell in the Colima VM: Landlock for files, the proxy for the network, the pinned image, `sandbox/openshell-policy/` | Contain the agent and export the OCSF log |
| Z2.2 · cMCP gateway (enforcement point) | cMCP on `127.0.0.1:8443` with the Cedar policy and the tool catalog | Decide and log every tool call the agent makes |
| Z2.3 · MCP tool server | `gateway/tool_server.py`, started by cMCP over stdio | Perform only the allowed file operations, and check the lease before publishing |
| Z2.4 · Builder | `scripts/run_fixture_session.sh`, `evidence/session_record/build.py`, `evidence/signing/` | Collect the evidence as it happened, hash it, and ask the board to sign it. It judges nothing |
| Z2.5 · Verifier (RAE) | `rae/`: verifier, appraisal, OPA policy; the ledger (`rae/state/`) and the trust store (`trust/`) | Issue challenges, judge the evidence, and keep the ledger and the enrolled keys |

Z2.5 is one boundary: the RAE reads its ledger and trust store without a check. The
Builder reads `trust/` too, for an early refusal (`reference_values.py check`, and the
board's keys against the enrolled ones); the RAE's own check is the one that decides.

The operator is an actor, not a zone. They approve reference values, leases and recovery,
and are trusted but not authenticated.

A run directory (`runs/<session>/`) is untrusted once it is on disk: anyone could edit,
swap or replay it later. That is why Z2.5 re-verifies it rather than trusting Z2.4.

## The flows

The numbers match Figure 1.

| # | From → to | What crosses |
|---|---|---|
| 1 | Z2.5 → Z2.4 | The challenge: nonce, epoch, session id (`challenge.json`) |
| 2 | Z1 → Z2.2 | The agent's tool calls, on the one `/mcp` path |
| 3 | Z2.2 ↔ Z2.3 | The allowed tool calls and their results, over stdio |
| 4 | Z2.1 and Z2.2 → Z2.4 | OpenShell's OCSF log and cMCP's hash-chained audit log |
| 5 | Z2.4 ↔ Z3 | Over USB serial: a 32-byte digest in, checked by the firmware; a signature and the device EAT out, verified later at flow 7 |
| 6 | Z2.4 → run directory | The evidence bundle, saved to `runs/<session>/` |
| 7 | Run directory → Z2.5 | The evidence bundle, read back from disk and re-verified |
| 8 | Z2.5: verifier ↔ ledger | The session outcome; at publish time, the lease |
| 9 | Z2.3 → Z2.5 | `rae lease check` on every `publish_result` call (publish step only) |

Flows 2, 5 (the request), 7 and 9 are checked where they arrive; they are the four boundaries below.
Flows 3, 4, 6 and 8 are trusted without a check: that is the host assumption.

## The four boundaries

### Z1 → Z2.2: containment (flow 2)

The agent's only way out of the sandbox is one HTTP path to cMCP
(`host.lima.internal:8443/mcp`). It never reaches the MCP tool server, which has no
network port.

| Check | Where |
|---|---|
| Only that host, port and path; only `tools/call` for `read_file` and `write_file` | OpenShell's proxy, `sandbox/openshell-policy/gateway-fixture.yaml` |
| Reads only `input.txt`, writes only `result.txt`; everything else denied | Cedar, `gateway/cedar_policy_bundle/fixture.cedar` |
| Every decision, allow or deny, written to a hash-chained audit log | cMCP |
| Paths resolved and refused if they leave the workspace (second layer) | `gateway/tool_server.py` |

### Z2.4 → Z3: key custody (flow 5)

A 32-byte digest goes in and a signature comes out. The private key never crosses.

| Check | Where |
|---|---|
| Line length, request name, field count, domain, and the exact form of nonce, session, epoch and digest | Firmware, `firmware/uno-r4/trace_signer/trace_signer.ino` |
| The slot is fixed per request; the Mac cannot choose a slot or a chip command | Firmware, `chip.cpp` |
| For the EAT, the board builds and hashes the signed bytes itself | Firmware, `eat_cose.h` |
| An immediate repeat of the last nonce is refused; a lower epoch is refused (RAM only) | Firmware |
| The board's public keys must match the enrolled ones before anything is signed | `evidence/signing/signers.py` |
| The private key cannot be read out (private-key slots, configuration locked) | The chip itself |

Not checked here: who is asking, whether the digest is true, and whether the nonce was
issued by the RAE. This is the thinnest boundary.

### Run directory → Z2.5: verification (flows 6 and 7)

The RAE believes nothing in the run directory. It re-verifies from the bytes.

| Check | Where |
|---|---|
| Record signature under the enrolled key; the record's key must be the enrolled key | `rae/src/verifier/record.rs` |
| Every named file matches its SHA-256 in the signed statement; no `..`, absolute paths or symlinks | `rae/src/verifier/session_record.rs` |
| The audit chain replays and matches cMCP's claim; the tool calls OpenShell allowed equal cMCP's, in order | `rae/src/verifier/gateway.rs` |
| The device EAT verifies, comes from the enrolled chip and binds this record | `rae/src/verifier/eat.rs` |
| Freshness: the nonce is the one issued, the session has no outcome yet, the 900 s window is open, the epoch is current | `rae/src/verifier/freshness.rs`, the ledger |
| Image, policies, catalog, agent script and firmware version equal the reference values | `rae/src/appraisal/refvalues.rs` |
| The OPA policy decides allow, restrict, deny or quarantine; only allow gets a lease | `rae/policy/` |

### Z2.3 → Z2.5: lease check (flow 9)

Publishing happens after the session, from a fresh publish sandbox. Cedar cannot see
leases, so the tool server asks the RAE on every `publish_result` call.

| Check | Where |
|---|---|
| The lease is granted, approved, unexpired, not superseded, for the current epoch, and its agent is not quarantined or in recovery; never a cached answer | `rae lease check`, called by `gateway/tool_server.py` |
| The session comes from the RAE's lease record, not from the caller | `gateway/tool_server.py` |
| The file's SHA-256 equals the lease's `result_sha256` | `gateway/tool_server.py` |
| A session publishes at most once | `gateway/tool_server.py` |

The publish step itself is unsigned and unappraised.

## What Z3 adds to the assumption

The chip is trusted for one thing: the key cannot be copied out. The firmware that checks
the request is ordinary software on the board; the chip does not attest it. A signed run cannot be edited
afterwards, and a new one cannot be forged without the board, a live nonce and the
900 s window.

Z2.5 is independent code that re-verifies everything, but it runs on the same Mac as
Z2.4, with its ledger and keys in plain files.

## The limitation that goes with it

If Z2 is compromised during a session, it can give the chip a false record and get a
genuine signature. This is TRACE Level 0 evidence: the hardware protects the signing
identity; it does not attest the host.
