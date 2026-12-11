# Threat model

Written 2026-12-01. Built from the trust architecture in
[`trust-boundary.md`](trust-boundary.md) and its figure. Every control and test named
here was checked against the code; nothing was run for this rewrite.

## 1. The claim

TRACE Level 0-compatible evidence with an ECC608-protected signing identity and
independent Rust appraisal. Not TRACE Level 1: nothing measures the Mac, the Linux VM,
the container or the gateway.

The project limits what the agent can do while it runs, then decides from signed evidence
what the agent has earned.

## 2. The trust architecture

| Zone | Trust |
|---|---|
| Z1 · Sandbox: the agent | Untrusted |
| Z2 · macOS host: Z2.1 OpenShell enforcement, Z2.2 cMCP gateway, Z2.3 MCP tool server, Z2.4 Builder, Z2.5 Verifier (RAE, its ledger and trust store) | Trusted by assumption |
| Z3 · Signing board: firmware and ECC608 | The keys are protected by hardware; the firmware is trusted by assumption |

Two things are untrusted, and both are red on the figure: the agent, and the evidence
bundle once it is on disk. The operator is an actor, trusted and not authenticated.

Four crossings are checked. Everything else is trusted without a check.

| Flow | Crossing | Checked by |
|---|---|---|
| 2 | Agent → cMCP gateway | OpenShell's proxy, then Cedar |
| 5 | Builder → board | The firmware |
| 7 | Evidence on disk → Verifier | The RAE |
| 9 | Tool server → Verifier, at publish | `rae lease check` |

## 3. Assets

**Primary assets:** what the project exists to protect.

| ID | Asset | Property | Defended or assumed |
|---|---|---|---|
| PA1 | The Mac and the network outside the sandbox, including the project's keys, trust store, ledger and evidence | The agent cannot reach them, except its one input and one result through the gateway | Defended at flow 2 and by Landlock |
| PA2 | The authority to publish: the lease and the published result | Given only for an approved, fresh, untampered session, and only for the signed result | Defended at flows 7 and 9 |

**Supporting assets:** what that protection rests on.

| ID | Asset | Property | Defended or assumed |
|---|---|---|---|
| SA1 | The evidence bundle (`runs/<session>/`) | Integrity: what is judged is what happened | Defended at flow 7 |
| SA2 | The use of the signing key (ECC608 slots 2 and 0) | Genuine signatures only for sessions the RAE issued | The chip stops the key being copied; the ledger's nonce stops it being misused |
| SA3 | The trust store (`trust/`): reference values and enrolled keys | Integrity | Assumed |
| SA4 | The ledger (`rae/state/`): nonces, outcomes, epoch, leases | Integrity | Assumed |

PA1 keeps the agent away from SA3 and SA4. An agent that reached them would be inside
the trusted part, and could change what judges it.

Not assets: the secrecy of the evidence (it is meant to be read), the agent's input (not
a reference value), the software signing key (it earns `restrict` at best, never a lease),
availability (every failure fails closed), and the quality of the agent's answer.

## 4. Adversaries

| ID | Adversary | Where it stands | What it can do | In scope |
|---|---|---|---|---|
| M1 | Misbehaving agent | Z1, the red agent box | Send any tool call or network request, use any path, try to publish | Yes |
| M2 | Evidence tamperer | The red evidence bundle on disk | Edit, delete, reorder, re-sign or replay a finished run | Yes |
| M3 | Setup tamperer | Outside any session: the approved files and the board | Change the image, policies, catalog, tool server, agent script or firmware; misuse the board | Yes |
| M4 | A trusted part turned hostile | Inside Z2, Z3's firmware, or the operator | Make a trusted part lie or misbehave | No |

The line between M3 and M4: M3 changes something whose digest is in the signed evidence,
so the Verifier finds it. M4 changes something that is not, so nothing finds it. The
firmware is the one reference value without a digest: the Verifier compares the version it
declares.

The runner's checks before a session (`reference_values.py check`, and the board's keys
against the enrolled ones) are a convenience: they stop a run that would fail anyway. No
threat below relies on them, and they are not tested as a defence (owner's decision,
2026-12-01): no threat row cites a preflight test and none is to be added.

## 5. Threats

| ID | Adversary | Threat | Asset | Stopped at | Outcome | Tests |
|---|---|---|---|---|---|---|
| T1 | M1 | Reads or writes a file outside its task through a tool | PA1 | Flow 2: Cedar allows only `input.txt` and `result.txt`, matched exactly; the tool server refuses paths outside the workspace | `restrict` | `test_path_outside_the_workspace_is_denied_by_policy`, `test_no_file_is_created_outside_the_workspace`; scenarios `read-outside`, `write-outside` |
| T2 | M1 | Reads or writes a file directly, without a tool | PA1 | Z2.1: Landlock | Blocked, not logged (L2) | `test_agent_cannot_read_outside_its_allowed_paths`, `test_agent_cannot_write_outside_its_working_directory` |
| T3 | M1 | Sends data to the network | PA1 | Flow 2: OpenShell's proxy allows only the gateway's `/mcp` | `restrict` | Scenario `network`; `test_blocked_destination_is_restrict_naming_it` |
| T4 | M1 | Calls an unregistered tool, or the tool server directly | PA1 | Flow 2: OpenShell's MCP rule and cMCP's catalog; the tool server has no network port | `restrict` | `test_unregistered_tool_is_denied`; scenario `unregistered-tool`. Calling the tool server directly: none (holds by construction) |
| T5 | M1 | A forbidden attempt gets through a control | PA2 | Flow 7: the appraisal finds an allowed call or destination outside the task | `quarantine` | `test_extra_allowed_call_is_quarantine`, `test_unregistered_tool_allowed_by_openshell_is_quarantine`, `test_forbidden_destination_reached_is_quarantine` |
| T6 | M1 | Publishes without an approved lease | PA2 | Flow 2: OpenShell's MCP rule lets only `read_file` and `write_file` out of the session sandbox; flow 9: the lease is checked on every call. Cedar's workflow rule is not counted: the agent writes the workflow name itself | Refused | Scenario `unregistered-tool` (the same allow-list); `test_nothing_is_published_without_a_valid_lease`. Cedar's rule alone: `test_publish_under_the_fixture_workflow_is_denied_by_policy` |
| T7 | M1 | Runs again after a quarantine, without recovery | PA2 | Flow 1: the RAE issues no challenge to a quarantined agent | No session | `outcome_table_effect_on_the_agent`; `test_recover_agent.py` |
| T8 | M2 | Edits the signed record, a file it names, or its device EAT | SA1 | Flow 7: record signature, file digests, the EAT's binding to the record | `quarantine` | Tamper rows `record-field-changed`, `result-byte-flipped`, `catalog-deleted`, `ocsf-decision-event-deleted`, `hw-eat-from-another-run`; `symlinked_file_refused` |
| T9 | M2 | Edits the audit trail and recomputes its hashes | SA1 | Flow 7: the chain is replayed against cMCP's claim | `quarantine` | Tamper rows `audit-entry-altered-restated`, `audit-entry-removed-restated`, `audit-entries-reordered-restated`, `audit-session-end-removed-restated` |
| T10 | M2 | Replays a run: a second time, after its window, from an old epoch, or one this RAE never issued | PA2 | Flow 7: the ledger's nonce, outcome, window and epoch | `quarantine` or `deny` | `second_appraisal_is_replay_and_quarantines_the_agent`, `appraisal_after_the_window_is_denied`, `claim_before_the_window`; tamper rows `dry-hw-epoch-raised`, `not-issued-here`, `ledger-nonce-differs` |
| T11 | M2 | Signs with a key that is not enrolled: another key, another board, or the software key | SA1 | Flow 7: the enrolled keys; a hardware record must carry the EAT | `quarantine`, or `restrict` with no EAT | `es256_by_an_unenrolled_key`; tamper rows `resigned-with-unknown-key`, `hw-downgraded-to-software`, `dry-hw-downgraded-eat-deleted` |
| T12 | M2 | Swaps the result after approval, before publishing | PA2 | Flow 9: the tool server publishes only bytes whose SHA-256 the lease names | Refused | `test_tool_server_refuses_bytes_the_lease_does_not_name` |
| T13 | M3 | Runs an unapproved image, policy, catalog, tool server, agent script or firmware, or cMCP in a mode that does not enforce Cedar | PA2 | Flow 7: the digests in the evidence and the enforcement mode in cMCP's claim against the trust store. An edited tool server changes the catalog hash, since the catalog pins it; the catalog builder reads the tool server without running it; an edited appraisal policy by the RAE itself. The firmware has no digest: only the name and version it declares are compared, so a replaced firmware that declares the approved version is O4 | `quarantine` | `other_image_is_unapproved`, `edited_sandbox_policy_is_unapproved_and_tamper`, `claim_bundle_hash_other_than_approved_is_unapproved`, `edited_script_is_unapproved`, `claim_catalog_hash_other_than_approved_is_unapproved`, `claim_enforcement_mode_other_than_approved_is_unapproved`, `declared_firmware_must_be_approved`, `test_modified_tool_server_is_refused`, `test_catalog_build_does_not_run_the_tool_server`, `edited_bundle_is_refused_naming_both_digests` |
| T14 | M3 | Gets the board to sign something the RAE did not ask for: a malformed request, another slot, or a made-up record | SA2 | Flow 5: the firmware checks the form and fixes the slot. Flow 7: the record needs a nonce the RAE issued | `ERR n`; or `deny`, `quarantine` | `test_broker_errors.py`, `test_broker_freshness.py`, `tests/firmware_host/test_chip_boundary.py`; tamper rows `not-issued-here`, `record-without-nonce-resigned` |

## 6. Out of scope: M4, a trusted part turned hostile

One row for each assumption on the figure. None is detected.

| ID | Case | Asset it breaks | Why it is not detected |
|---|---|---|---|
| O1 | Host software lies during a session (cMCP, OpenShell, the tool server, the Builder) | SA1 | The chip signs what it is given: the evidence is genuine but false |
| O2 | The trust store is changed | SA3 | The Verifier reads it without a check |
| O3 | The ledger is changed or deleted | SA4 | A plain file with no hash chain; a missing ledger reads as empty |
| O4 | The firmware is replaced | SA2 | Its version is its own statement; the chip does not attest it |
| O5 | The operator approves bad values, a lease or a recovery | SA3, PA2 | The operator is not authenticated; the name is a label |
| O6 | The chip is attacked physically | SA2 | Outside the project |

## 7. Stated limitations

| ID | Limitation |
|---|---|
| L1 | A host compromised during a session still gets a genuine signature (O1). Level 0 only |
| L2 | Direct file access inside the sandbox is blocked but not logged (T2) |
| L3 | Gateway paths other than `/mcp` are not governed |
| L4 | Keys are not rotated or revoked |
| L5 | The operator is not authenticated (O5) |
| L6 | A software-signed run is a pipeline check only: `restrict` at best, never a lease |
| L7 | The ledger is not protected against edits on the host (O3) |
| L8 | Slot 2 signs any well-formed digest; only the Verifier's nonce check stops a made-up record (T14) |
| L9 | The publish step itself is unsigned and unappraised |
| L10 | cMCP 0.7.0 drops MCP's `isError`: a tool refusal reaches the caller as plain text |
| L11 | Freshness is the 900 s window; there is no record age limit |
| L12 | TRACE is a developer preview; its schema may change |

## 8. What the ECC608 proves and does not prove

Proves: this evidence was signed by the key provisioned for this device.

Does not prove: the Mac was clean, the expected gateway code ran, every call was
recorded, the policy engine could not be bypassed, or the agent behaved well.

## 9. Open items

- Calling the tool server directly (T4) has no test; it holds by construction.
- No test sends `publish_result` from the session sandbox (T6); the `unregistered-tool`
  scenario exercises the same OpenShell rule with another tool.