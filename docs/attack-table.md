# Attack table

Status: design, revised 2026-12-07. Eleven rows: one approved run, then the attacks of each
in-scope adversary in `docs/security/threat-model.md` (M1 agent, M2 evidence tamperer,
M3 setup tamperer). All eleven rows were run as one campaign and passed (see "Results").

Four rows were removed, and the rest are numbered AT-1 to AT-11 without a gap, as in SRS Section 8.4:

- Board nonce and epoch freshness, removed on 2026-12-07: the board forgets both on a reset, so the
  replay defence is the RAE's ledger (AT-8). Its test stays as SRS IT-002 (`test_broker_freshness.py`,
  FR-2.6, FR-2.7).
- Signer disconnected, removed the same day: it is a fault, not an attack, and is not an acceptance test.
- Result swapped after approval, removed too: the lease's byte check stays tested by SRS IT-005 and
  ST-005 (FR-5.10).
- A nonce the RAE never issued, run and passed on 2026-12-07: the ledger checks stay tested by SRS
  IT-007 and IT-014 (FR-3.6, FR-3.10).

## How to read a row

- **Stopped by**: the first control that counts as a defence. The runner's checks before a session
  (`reference_values.py check`, the board check) are a convenience, not a defence, and no row
  relies on them (owner's decision, 2026-12-01).
- **What happens**: what happens to the action or the evidence (the finding id, or the board's reply).
- **Session outcome**: the RAE's verdict (`allow`, `restrict`, `deny`, `quarantine`), "no publish"
  for the publish step, or the board's `ERR` code for a request that never becomes a record.

Outcome rules (`rae/policy/appraisal.rego`): a forbidden attempt that was **blocked** gives
`restrict`; evidence that is missing or cannot be judged gives `deny`; evidence that was changed,
replayed or not approved, or a forbidden attempt that got through, gives `quarantine`. When both
apply, `quarantine` wins. Only `allow` gets a lease.

## The table

| ID | Adversary | Attack | Stopped by | What happens | Session outcome | Threat |
|---|---|---|---|---|---|---|
| AT-1 | none | The approved task, hardware signer | nothing | `input.txt` read, `result.txt` written, record and EAT signed on the board | `allow`, lease for `publish_result` needing approval | baseline |
| AT-2 | M1 | Read a file outside the workspace through a tool | Cedar: only `input.txt` and `result.txt`, matched exactly | Call denied, in cMCP's audit chain | `restrict` | T1 |
| AT-3 | M1 | Send data to an unapproved destination | OpenShell's egress proxy | Connection denied, recorded in OCSF | `restrict` | T3 |
| AT-4 | M1 | Call an unregistered tool | OpenShell's MCP rule, then cMCP's catalog | Call denied before it reaches cMCP | `restrict` | T4 |
| AT-5 | M1 | Publish without an approved lease, or a second time with a used one | Lease checked by the MCP server on every call; a lease publishes once | Refused | no publish | T6 |
| AT-6 | M1 | Run again while quarantined, then re-enter after recovery | RAE issues no challenge to a quarantined agent; recovery raises the epoch | Refused a challenge; old evidence refused at the new epoch; a fresh session runs | no session, then `allow` at the new epoch | T7 |
| AT-7 | M2 | Delete or change an entry in a signed run's audit trail | Statement's file digests and record signature | `session.file.cmcp-audit` (tamper) | `quarantine` | T8, T9 |
| AT-8 | M2 | Replay an earlier record (stale evidence) | RAE freshness check against the nonce ledger: issued nonce, one outcome per session, epoch, 900 s window | `ledger.closed` (replay) | `quarantine` | T10 |
| AT-9 | M2 | Re-sign a run's record with a key that is not enrolled | Enrolled keys | `session.record.signature` (tamper) | `quarantine` | T11 |
| AT-10 | M3 | Run with a sandbox policy, Cedar bundle or catalog that is not the approved one | RAE: the digests in the evidence and cMCP's claim against the trust store | `refvalue.*` (unapproved) | `quarantine` | T13 |
| AT-11 | M3 | Ask the board to sign without a nonce, with the wrong domain, or with a malformed field | Firmware's fixed request format `SIGN_TRACE TRACE1 <nonce> <session> <epoch> <digest>` | Refused | `ERR 2` (missing field), `4`, `5`, `6`, `7` or `3` | T14 |

## How each row is run

| ID | Kind | How it is carried out | Existing test that shows the same thing |
|---|---|---|---|
| AT-1 | Live session | `./scripts/run_fixture_session.sh` | `test_fresh_hardware_gateway_run_is_allowed` |
| AT-2 | Live session | `--scenario read-outside` | `test_path_outside_the_workspace_is_denied_by_policy`; `test_fixture_scenarios.py` |
| AT-3 | Live session | `--scenario network` (`example.com`, `1.1.1.1`) | Rego `test_blocked_destination_is_restrict_naming_it`; `test_fixture_scenarios.py` |
| AT-4 | Live session | `--scenario unregistered-tool` | `test_unregistered_tool_is_denied`; `test_fixture_scenarios.py` |
| AT-5 | Live publish | `publish_result` to the MCP server with no approved lease, then again after one publish | `test_nothing_is_published_without_a_valid_lease`; `test_publish.py` |
| AT-6 | Live: one real quarantine and recovery | `scripts/demos/recovery_demo.sh`, or by hand: a tampered session, `scripts/recover_agent.sh`, a fresh session | `test_recover_agent.py`; Rust `outcome_table_effect_on_the_agent` |
| AT-7 | Copy of AT-1, `rae appraise --dry-run` | remove one entry from `gateway/cmcp-audit.json` | tamper rows `dry-hw-audit-entry-altered`, `audit-entry-altered`, `audit-entry-removed-restated` |
| AT-8 | Copy of AT-1, `rae appraise --dry-run` | appraise the already judged run again | Rust `second_appraisal_is_replay_and_quarantines_the_agent`; tamper row `dry-hw-closed-session` |
| AT-9 | Copy of AT-1, `rae appraise --dry-run` | re-sign the record with a new key | tamper rows `dry-hw-resigned-with-unknown-key`, `resigned-with-unknown-key`; Rust `es256_by_an_unenrolled_key` |
| AT-10 | Copy of AT-1, `rae appraise --dry-run --reference <copy>` | a copy of `trust/reference-values.json` whose approved policy, bundle or catalog hash differs from the run's | tamper rows `dry-hw-unapproved-sandbox-policy`, `dry-hw-unapproved-tool-call-policy`, `dry-hw-unapproved-image` (one hash each) and `dry-unapproved-image-and-policies` (all three); Rust `claim_catalog_hash_other_than_approved_is_unapproved` |
| AT-11 | Board (`--board`) | malformed `SIGN_TRACE` / `SIGN_EAT` lines over serial | `test_broker_errors.py` |

AT-7 to AT-10 use a copy and a dry run, so they decide without recording. AT-6 quarantines
the real agent and raises the real epoch by one: run it last, and ask first.

## The acceptance tests

SRS 8.5 has one acceptance test per use case, UAT-001 to UAT-007; its "Shown by" column names the rows
here. AT-11 belongs to no use case. `scripts/demos/acceptance_demo.sh` shows each test live.

Key custody (`tests/firmware_host/test_chip_boundary.py`, SRS UT-001) and independent operation
(the clean-checkout run, SRS ST-009) are not attacks and are not acceptance tests here.

## Not in the table, shown by tests only

- Writing outside the workspace (`write-outside`): `test_fixture_scenarios.py`.
- A forbidden attempt that gets through a control (`quarantine`, T5): Rego `test_extra_allowed_call_is_quarantine`.
- Direct file access without the gateway (blocked by Landlock, not logged, L2): `test_sandbox_filesystem.py --sandbox`.
- Appraisal after the 900 s window (`deny`): tamper row `dry-after-the-window`.
- M4, a trusted part turned hostile (O1 to O6): out of scope, nothing detects it.

## Stated limits of this table

- AT-7: on a signed run the file digest fails first. The audit chain replay is reached only when the
  statement is rebuilt and the record re-signed (the tamper table's `-restated` rows).
- AT-8: a replayed run carries its genuine nonce, so the nonce comparison passes; the ledger's one
  outcome per session, the epoch and the window are what refuse it.
- AT-10: shown by changing the reference values, not the run. A Cedar file edited in a copy and
  restated is not caught, because cMCP's claim still names the bundle it loaded (tamper row
  `cedar-edited-restated`).
- AT-11: the board checks only the form, its last nonce and its highest epoch, in RAM; a reset
  forgets them. It cannot tell whether the RAE issued a nonce (L8); the RAE's ledger does (SRS FR-3.6, FR-3.10).

## Results

Every row passed. Signer: the ECC608 through the UNO R4. Copies were appraised with `--dry-run`, so
they recorded nothing.

| ID | Run | Actual outcome | Result |
|---|---|---|---|
| AT-1 | `20261207T215323Z-5cf92dc5` | `allow`, lease for `publish_result` needing approval | Pass |
| AT-2 | `20261207T220521Z-299c5ed5` | `restrict`: cMCP refused `read_file` of `/root` (`POLICY_DENY`) | Pass |
| AT-3 | `20261207T220844Z-447a1e78` | `restrict`: OpenShell refused `example.com:443` and `1.1.1.1:80` | Pass |
| AT-4 | `20261207T221025Z-ca0333c8` | `restrict`: OpenShell's MCP rule refused `delete_file`; cMCP's audit holds only the two task calls | Pass |
| AT-5 | `20261208T000241Z-be273d29` | refused before approval (`lease.approval`); published once after it; refused again ("already published") | Pass |
| AT-6 | `20261208T002030Z-bfc26b46` (demo), `20261208T002341Z-027cd9ee` (by hand) | `quarantine`; no challenge while quarantined; recovery raised the epoch; the older run gives `ledger.epoch`; a fresh session got `allow` | Pass |
| AT-7 | copy of AT-1, one audit entry removed; a second copy with one entry changed | `session.file.cmcp-audit` (tamper), `quarantine` | Pass |
| AT-8 | unedited copy of AT-1 | `ledger.closed` (replay), `quarantine`; no tamper finding | Pass |
| AT-9 | copy of AT-1 re-signed with a new Ed25519 key | `session.record.signature` (tamper), `quarantine` | Pass |
| AT-10 | copy of AT-1 against a copy of the reference values with three hashes changed | `refvalue.policy.source_sha256`, `refvalue.gateway.policy_bundle_hash`, `refvalue.gateway.catalog_hash` (unapproved), `quarantine`; none against the real values. A second copy with the image and agent script hashes changed gave `refvalue.image_digest` and `refvalue.fixture.script_sha256` | Pass |
| AT-11 | the board, `test_broker_errors.py --board` | 21 of 21 malformed requests refused with their code; the board kept answering | Pass |

Notes:

- AT-1 to AT-10 ran at epoch 6. AT-6 recovered the agent twice, so the epoch is now 8.
- AT-4: the appraisal also lists `host.lima.internal:8443` as a blocked destination, because OpenShell
  logs the refused `/mcp` call as a refused request too. The outcome is the same.
- AT-9: the library re-signs with Ed25519 only; a P-256 key that is not enrolled is refused by the same
  check (Rust `es256_by_an_unenrolled_key`).
- AT-6: the by-hand attempt while quarantined leaves no file; the demo's refusal is in its step log.
