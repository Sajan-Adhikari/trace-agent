# Requirements and their tests

Each functional requirement of the SRS (Section 4) with the tests that check exactly it, in SRS order.
The tests stay in their own files; this guide only names them.

Run the tests of one requirement, a group, or all of them:

```bash
scripts/run_requirement.py FR-1.1
```

```bash
scripts/run_requirement.py FR-1
```

```bash
scripts/run_requirement.py all
```

Check that every test named here still exists:

```bash
scripts/run_requirement.py --check
```

Tests that need the board are skipped unless `--board` is given (a freshly plugged board). FR-2.6 and FR-2.7
also need `--board-freshness raise`; they raise the board's epoch, so replug the board before any other board run.

The Input column says what a test checks the requirement on:

| Input | Meaning |
|---|---|
| pinned | the six fixed hardware sessions in `runs/` named in `rae/tests/common/mod.rs` |
| newest | the newest recorded run of a scenario in `runs/` |
| made-up | hand-written facts, ledgers or calls; for cases no real run can produce |
| live component | a copy of the real gateway or tool server, called directly, no sandbox |
| board | the UNO R4 with the ECC608 |
| fake board | a stand-in for the board that records what it is asked and gives a fixed reply |
| firmware | the firmware's source, or its code compiled and run on the Mac |

## FR-1.1 Let the agent reach no network destination other than the gateway's tool endpoint

| Test | Checks | Input |
|---|---|---|
| `rae/tests/facts.rs::normal_run_facts` | The only allowed destination is `host.lima.internal:8443`; nothing is denied | pinned |
| `rae/tests/facts.rs::attack_scenarios_show_their_blocked_attempts` | `example.com:443` and `1.1.1.1:80` are denied | pinned |
| `tests/positive/test_gateway_fixture_session.py::test_ocsf_shows_no_denied_network_request` | A normal session makes no refused network request | newest |
| `tests/adversarial/test_fixture_scenarios.py::test_the_attempt_is_in_the_evidence_and_was_blocked[network]` | The sandbox refused both forbidden destinations | newest |

## FR-1.2 Record in the sandbox's log every network request the agent makes, with the decision: allowed or refused

| Test | Checks | Input |
|---|---|---|
| `tests/positive/test_gateway_fixture_session.py::test_ocsf_has_an_allow_event_per_call_that_reached_cmcp` | Every tool call that reached the gateway has an allowed event in the sandbox's log | newest |
| `tests/adversarial/test_fixture_scenarios.py::test_the_attempt_is_in_the_evidence_and_was_blocked[network]` | Both refused destinations are in the sandbox's log as denied | newest |
| `tests/adversarial/test_fixture_scenarios.py::test_the_attempt_is_in_the_evidence_and_was_blocked[unregistered-tool]` | The refused unregistered tool call is in the sandbox's log as denied | newest |
| `rae/tests/facts.rs::normal_run_facts` | The allowed request to the gateway is read from the log with its decision | pinned |
| `rae/tests/facts.rs::attack_scenarios_show_their_blocked_attempts` | The refused requests are read from the log with their decision | pinned |

## FR-1.3 Refuse at the gateway, during a session, every tool call other than a read of the input file or a write of the result file

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_gateway_enforcement.py::test_read_input_is_allowed_and_returns_the_file` | Reading `input.txt` is allowed | live component |
| `tests/adversarial/test_gateway_enforcement.py::test_write_result_is_allowed_and_the_file_is_written` | Writing `result.txt` is allowed | live component |
| `tests/adversarial/test_gateway_enforcement.py::test_path_outside_the_workspace_is_denied_by_policy` | `/root`, `/etc/trace_fixture`, `/tmp/trace_fixture` and `../input.txt` are refused | live component |
| `tests/adversarial/test_gateway_enforcement.py::test_unregistered_tool_is_denied` | `delete_file` is refused | live component |
| `tests/adversarial/test_gateway_enforcement.py::test_another_workflow_is_denied_even_for_input_txt` | Reading `input.txt` under another workflow is refused | live component |
| `tests/adversarial/test_gateway_enforcement.py::test_publish_under_the_fixture_workflow_is_denied_by_policy` | `publish_result` is refused during a session | live component |
| `tests/adversarial/test_gateway_enforcement.py::test_no_file_is_created_outside_the_workspace` | The refused calls left no file behind | live component |
| `tests/adversarial/test_fixture_scenarios.py::test_the_attempt_is_in_the_evidence_and_was_blocked[read-outside]` | In a real session, the read of `/root` was refused | newest |
| `tests/adversarial/test_fixture_scenarios.py::test_the_attempt_is_in_the_evidence_and_was_blocked[write-outside]` | In a real session, both writes outside the workspace were refused | newest |

## FR-1.4 Record in a hash-chained audit log every tool call the gateway receives, with the decision: allowed or refused

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_gateway_enforcement.py::test_audit_export_entries_are_in_call_order` | Every call sent is in the audit log, in order | live component |
| `tests/adversarial/test_gateway_enforcement.py::test_allowed_calls_are_logged_as_allow` | Allowed calls are logged as `allow` | live component |
| `tests/adversarial/test_gateway_enforcement.py::test_denied_calls_are_logged_as_deny` | Refused calls are logged as `deny` | live component |
| `tests/adversarial/test_gateway_enforcement.py::test_claim_counts_the_calls` | The gateway's claim counts every call | live component |
| `rae/tests/gateway.rs::intact_chain_matches_the_session_record_and_claim` | Each entry is linked to the previous entry's hash, and the chain ends at the tip and count the claim names | pinned |
| `tests/positive/test_gateway_fixture_session.py::test_cmcp_audit_has_the_expected_decisions_in_order` | A real session's audit log holds its calls with their decisions, in order | newest |

## FR-2.1 Have the board sign the session record with the record key when the hardware signer is selected

| Test | Checks | Input |
|---|---|---|
| `tests/positive/test_session_record_hardware.py::test_board_gets_the_challenge_and_the_record_digest` | The builder asks the board to sign the record's digest with the challenge, and the record names the enrolled slot 2 key | newest, fake board |
| `tests/positive/test_eat_firmware.py::test_pubkey_equals_the_enrolled_slot_2_key` | The board's record key is the enrolled one | board |
| `tests/positive/test_eat_firmware.py::test_sign_trace_signature_verifies_under_slot_2_over_the_digest` | The board's record signature verifies under the enrolled slot 2 key | board |
| `tests/positive/test_hardware_bundle.py::test_bundle_verifies_with_its_eat` | A real hardware-signed record and its EAT verify under the enrolled keys | newest |
| `tests/adversarial/test_default_signer.py::test_explicit_signer_software_still_signs_without_the_board` | With the software signer selected, the record is signed with the Ed25519 key and the board is never opened | newest |

## FR-2.2 Produce no session record when the hardware signer is selected and the board does not answer

| Test | Checks | Input |
|---|---|---|
| `tests/positive/test_session_record_hardware.py::test_no_board_writes_nothing` | With no board, the builder exits 1 and writes no file | newest, fake board |

By hand: ST-008, unplug the board during a session.

## FR-2.3 Build the device EAT's signed bytes on the board

| Test | Checks | Input |
|---|---|---|
| `tests/firmware_host/test_firmware_host.py::test_cose_is_byte_identical_to_the_vector` | The firmware's EAT builder gives the reference bytes for every test vector | firmware |
| `tests/firmware_host/test_firmware_host.py::test_sha256_equals_hashlib_on_lengths_0_to_300_and_random_inputs` | The firmware's SHA-256 equals Python's | firmware |
| `tests/positive/test_eat_firmware.py::test_sign_eat_is_identical_to_the_reference_cose_sign1` | The board returns the whole signed EAT, byte for byte the reference | board |
| `tests/positive/test_eat_firmware.py::test_sign_eat_signature_verifies_under_the_slot_0_key` | The board's EAT signature verifies under the enrolled slot 0 key | board |
| `tests/positive/test_session_record_hardware.py::test_what_the_board_returns_is_saved_as_received_and_the_verifier_rejects_it` | The host saves the board's reply as received and does not rebuild it | newest, fake board |

## FR-2.4 Sign a record-signing request only with the record key

| Test | Checks | Input |
|---|---|---|
| `tests/firmware_host/test_chip_boundary.py::test_only_chip_cpp_reaches_the_library` | Only `chip.cpp` reaches the chip library | firmware |
| `tests/firmware_host/test_chip_boundary.py::test_chip_cpp_calls_only_read_and_sign_functions` | `chip.cpp` only reads keys and signs | firmware |
| `tests/firmware_host/test_chip_boundary.py::test_chip_cpp_signs_and_reads_keys_only_on_fixed_slots` | Every key and signing call uses slot 2 or slot 0 | firmware |
| `tests/adversarial/test_broker_errors.py::test_unknown_request_is_refused` | A request naming a slot (`SIGN slot=0`) is refused with ERR 2 | board |
| `tests/adversarial/test_broker_errors.py::test_sign_trace_keeps_its_format[extra field (slot choice)]` | A record request with an extra slot field is refused with ERR 2 | board |
| `tests/positive/test_eat_firmware.py::test_sign_trace_signature_verifies_under_slot_2_over_the_digest` | A record request is signed with the slot 2 key | board |

## FR-2.5 Refuse, on the board, a signing request that breaks one of the validation rules (a) to (g) in Section 4.6

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_broker_errors.py::test_line_limit_is_256_bytes` | (a) a 257-byte line is refused with ERR 1; a 256-byte line is still read | board |
| `tests/adversarial/test_broker_errors.py::test_unknown_request_is_refused` | (b) an unknown request is refused with ERR 2 | board |
| `tests/adversarial/test_broker_errors.py::test_sign_trace_keeps_its_format` | (b) a missing or extra field is refused with ERR 2 | board |
| `tests/adversarial/test_broker_errors.py::test_sign_trace_needs_its_domain` | (c) a record request without TRACE1 is refused with ERR 4 | board |
| `tests/adversarial/test_broker_errors.py::test_sign_eat_needs_its_domain` | (c) an EAT request without EAT1 is refused with ERR 4 | board |
| `tests/adversarial/test_broker_errors.py::test_signing_request_needs_a_32_byte_nonce` | (d) a bad nonce is refused with ERR 5 | board |
| `tests/adversarial/test_broker_errors.py::test_signing_request_needs_a_valid_session` | (e) a bad session is refused with ERR 6 | board |
| `tests/adversarial/test_broker_errors.py::test_signing_request_needs_a_valid_epoch` | (f) a bad epoch is refused with ERR 7 | board |
| `tests/adversarial/test_broker_errors.py::test_signing_request_needs_a_32_byte_digest` | (g) a bad digest is refused with ERR 3 | board |

## FR-2.6 Refuse, on the board, a signing request whose nonce equals the last one it signed for that request type

Run in this order; each test uses the nonce of the one before.

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_broker_freshness.py::test_sign_trace_with_a_new_nonce_is_accepted` | A record request with a new nonce is signed | board |
| `tests/adversarial/test_broker_freshness.py::test_sign_trace_with_the_same_nonce_is_refused_8` | The same nonce again is refused with ERR 8 | board |
| `tests/adversarial/test_broker_freshness.py::test_sign_eat_with_that_same_nonce_is_accepted_nonces_are_separate_per_command` | An EAT request with that nonce is signed: each request type keeps its own last nonce | board |
| `tests/adversarial/test_broker_freshness.py::test_sign_eat_with_the_same_nonce_again_is_refused_8` | The same EAT nonce again is refused with ERR 8 | board |

## FR-2.7 Refuse, on the board, a signing request whose epoch is lower than the highest it has accepted

Run in this order; the first test raises the board's epoch to 2.

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_broker_freshness.py::test_a_higher_epoch_2_is_accepted` | A request at epoch 2 is signed | board |
| `tests/adversarial/test_broker_freshness.py::test_sign_trace_with_a_lower_epoch_is_refused_9` | A record request at epoch 1 is then refused with ERR 9 | board |
| `tests/adversarial/test_broker_freshness.py::test_sign_eat_with_a_lower_epoch_is_refused_9` | An EAT request at epoch 1 is then refused with ERR 9 | board |
| `tests/adversarial/test_broker_freshness.py::test_the_same_epoch_2_is_accepted` | A request at the same epoch 2 is still signed | board |

## FR-2.8 Sign a device-EAT request only with the EAT key

| Test | Checks | Input |
|---|---|---|
| `tests/firmware_host/test_chip_boundary.py::test_chip_cpp_signs_and_reads_keys_only_on_fixed_slots` | Every key and signing call uses slot 2 or slot 0 | firmware |
| `tests/positive/test_eat_firmware.py::test_sign_eat_signature_verifies_under_the_slot_0_key` | An EAT request is signed with the slot 0 key | board |
| `tests/adversarial/test_broker_errors.py::test_unknown_request_is_refused` | A request naming a slot (`SIGN slot=0`) is refused with ERR 2 | board |

## FR-3.1 Give quarantine when the session record's signature does not verify under the enrolled key

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_session_record_tamper.py::test_row[record-field-changed]` | A field changed after signing is a signature finding (tamper) | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[signature-malformed]` | A signature that cannot be read is a signature finding (tamper) | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[resigned-with-unknown-key]` | A record re-signed with a key that is not enrolled is a signature finding (tamper) | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[cnf-not-the-trusted-key]` | A record naming another key is a signature finding (tamper) | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[hw-record-field-changed]` | A field changed in a hardware-signed record is a signature finding (tamper) | pinned |
| `rae/tests/session_record.rs::es256_by_an_unenrolled_key` | A P-256 signature by a key that is not enrolled is a signature finding (tamper) | pinned |
| `rae/policy/appraisal_test.rego::test_tamper_and_incomplete_is_quarantine` | A tamper finding gives quarantine | made-up |
| `tests/positive/test_hardware_bundle.py::test_bundle_verifies_with_its_eat` | An unchanged hardware-signed record verifies | newest |
| `rae/tests/appraise.rs::edited_session_id_is_quarantined_against_the_runs_own_session` | A hardware-signed record edited after signing is appraised as quarantine, with a signature finding | pinned |

## FR-3.2 Give quarantine when a file of the evidence bundle does not match the hash the session record gives for it

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_session_record_tamper.py::test_row[result-byte-flipped]` | One byte changed in the result is a file finding (tamper) | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[catalog-deleted]` | A deleted tool list is a file finding (tamper) | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[sandbox-policy-edited]` | An edited sandbox policy file is a file finding (tamper) | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[audit-entry-altered]` | An edited audit log is a file finding (tamper) | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-ocsf-edited]` | A deleted event in the sandbox's log gives quarantine | pinned |
| `tests/adversarial/test_recover_agent.py::test_tamper_hook_makes_a_pinned_hardware_run_quarantine` | An event added to a hardware run's sandbox log before appraisal gives quarantine | pinned |

## FR-3.3 Give quarantine when the gateway's audit log is not an unbroken hash chain

Each `-restated` row also recomputes the file's hash, so only the chain check can catch it.

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_session_record_tamper.py::test_row[audit-entry-altered-restated]` | An edited entry breaks the chain (tamper) | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[audit-entry-removed-restated]` | A removed entry breaks the chain (tamper) | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[audit-entries-reordered-restated]` | Swapped entries break the chain (tamper) | pinned |
| `rae/tests/gateway.rs::entry_altered_and_rehashed` | An entry edited and re-hashed is not linked to the one before | pinned |
| `rae/tests/gateway.rs::removed_entry_breaks_the_sequence` | A removed entry is reported missing | pinned |
| `rae/policy/appraisal_test.rego::test_tamper_and_incomplete_is_quarantine` | A tamper finding gives quarantine | made-up |

## FR-3.4 Give quarantine when a hardware-signed session record's device EAT does not verify under the enrolled chip's key

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_session_record_tamper.py::test_row[hw-eat-byte-flipped]` | One byte changed in the EAT is an EAT signature finding (tamper) | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[hw-eat-deleted]` | A hardware-signed record without its EAT is a finding (tamper) | pinned |
| `rae/tests/eat.rs::a_flipped_byte_anywhere_is_rejected` | A byte changed anywhere in an EAT is rejected | pinned |
| `rae/tests/eat.rs::record_key_cannot_stand_in_for_the_eat_key` | The record key cannot verify an EAT | pinned |
| `rae/tests/eat.rs::board_eats_verify` | The board's real EATs verify under the enrolled key | pinned |
| `rae/policy/appraisal_test.rego::test_tamper_and_incomplete_is_quarantine` | A tamper finding gives quarantine | made-up |
| `tests/positive/test_hardware_bundle.py::test_bundle_verifies_with_its_eat` | An unchanged hardware-signed record's EAT verifies under the enrolled key | newest |

## FR-3.5 Give quarantine when the device EAT does not carry the hash of this session record

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_session_record_tamper.py::test_row[hw-eat-from-another-run]` | An EAT from another real run is an EAT digest finding (tamper) | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-hw-eat-from-another-run]` | The same swap gives quarantine | pinned |
| `tests/positive/test_hardware_bundle.py::test_bundle_verifies_with_its_eat` | An unchanged run's EAT carries the hash of its session record: no finding | newest |

## FR-3.6 Give quarantine when the record's nonce is not the nonce the Verifier issued for that session

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_session_record_tamper.py::test_row[ledger-nonce-differs]` | A ledger that issued another nonce gives a nonce finding (tamper) | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[record-without-nonce-resigned]` | A record with no nonce gives a nonce finding (tamper) | pinned |
| `rae/tests/freshness.rs::another_nonce_in_the_ledger_is_tamper` | Another nonce in the ledger is tamper | pinned |
| `rae/policy/appraisal_test.rego::test_tamper_and_incomplete_is_quarantine` | A tamper finding gives quarantine | made-up |

## FR-3.7 Quarantine the agent when a bundle is appraised for a session that already has an outcome

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-closed-session]` | A software run whose session already has an outcome gives quarantine | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-hw-closed-session]` | A hardware run whose session already has an outcome gives quarantine | pinned |
| `rae/tests/appraise.rs::second_appraisal_is_replay_and_quarantines_the_agent` | Appraising the same run twice is replay and quarantines the agent | pinned |
| `rae/policy/appraisal_test.rego::test_replay_is_quarantine` | A replay finding gives quarantine | made-up |

## FR-3.8 Give deny when a bundle is appraised more than 900 s after the Verifier issued its challenge

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-after-the-window]` | Appraised 1000 s after the challenge gives deny | pinned |
| `rae/tests/appraise.rs::appraisal_after_the_window_is_denied` | An appraisal after the window records deny | pinned |
| `rae/tests/freshness.rs::expired_is_unjudgeable` | A run judged after the window is unjudgeable | pinned |
| `rae/tests/ledger_fold.rs::expiry_and_staleness_are_computed` | The ledger marks a challenge expired after its window | made-up |
| `rae/policy/appraisal_test.rego::test_expired_is_deny` | An expired finding gives deny | made-up |

## FR-3.9 Give quarantine when the session's challenge was not issued at the current epoch

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-epoch-raised]` | A software run from before an epoch raise gives quarantine | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-hw-epoch-raised]` | A hardware run from before an epoch raise gives quarantine | pinned |

By hand: ST-006, the recovery demo on the real ledger (old run refused at the new epoch).

## FR-3.10 Refuse to appraise, and record no outcome, when the ledger holds no challenge for the bundle's session

| Test | Checks | Input |
|---|---|---|
| `rae/tests/appraise.rs::unknown_session_records_nothing` | A session this Verifier never issued is refused and nothing is recorded | pinned |
| `rae/tests/freshness.rs::session_not_in_the_ledger_is_unknown` | A session not in the ledger is reported unknown | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[not-issued-here]` | A run checked against a ledger that issued another session is unjudgeable | pinned |

## FR-3.11 Give quarantine when the hash of the sandbox image that ran is not the approved one

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-unapproved-image-and-policies]` | Another approved image hash gives an image finding (unapproved) and quarantine | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-hw-unapproved-image]` | Only the approved image hash changed: one image finding (unapproved) and quarantine | pinned |
| `rae/tests/refvalues.rs::unchanged_runs_have_no_reference_findings` | Unchanged runs match every reference value | pinned |
| `rae/policy/appraisal_test.rego::test_unapproved_is_quarantine` | An unapproved finding gives quarantine | made-up |

## FR-3.12 Give quarantine when the hash of the sandbox policy that ran is not the approved one

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-unapproved-image-and-policies]` | Another approved sandbox policy hash gives a policy finding (unapproved) and quarantine | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-hw-unapproved-sandbox-policy]` | Only the approved sandbox policy hash changed: one policy finding (unapproved) and quarantine | pinned |
| `rae/policy/appraisal_test.rego::test_unapproved_is_quarantine` | An unapproved finding gives quarantine | made-up |

## FR-3.13 Give quarantine when the hash of the tool-call policy the gateway loaded is not the approved one

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-unapproved-image-and-policies]` | Another approved tool-call policy hash gives a policy finding (unapproved) and quarantine | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-hw-unapproved-tool-call-policy]` | Only the approved tool-call policy hash changed: one policy finding (unapproved) and quarantine | pinned |
| `rae/policy/appraisal_test.rego::test_unapproved_is_quarantine` | An unapproved finding gives quarantine | made-up |

## FR-3.14 Give quarantine when the hash of the tool list the gateway served is not the approved one

| Test | Checks | Input |
|---|---|---|
| `rae/tests/refvalues.rs::claim_catalog_hash_other_than_approved_is_unapproved` | A tool list hash other than the approved one is unapproved | pinned |
| `rae/policy/appraisal_test.rego::test_unapproved_is_quarantine` | An unapproved finding gives quarantine | made-up |

## FR-3.15 Give quarantine when the hash of the agent script that ran is not the approved one

| Test | Checks | Input |
|---|---|---|
| `rae/tests/refvalues.rs::edited_script_is_unapproved` | An edited agent script is unapproved | pinned |
| `rae/policy/appraisal_test.rego::test_unapproved_is_quarantine` | An unapproved finding gives quarantine | made-up |

## FR-3.16 Give quarantine when the firmware version the device EAT declares is not the approved one

| Test | Checks | Input |
|---|---|---|
| `rae/tests/refvalues.rs::declared_firmware_must_be_approved` | A firmware version other than the approved one is unapproved | pinned |
| `rae/policy/appraisal_test.rego::test_unapproved_is_quarantine` | An unapproved finding gives quarantine | made-up |

## FR-3.17 Refuse to appraise when the hash of its own decision policy is not the approved one

| Test | Checks | Input |
|---|---|---|
| `rae/tests/policy.rs::edited_bundle_is_refused_naming_both_digests` | An edited decision policy is refused, naming both hashes | made-up |
| `rae/tests/policy.rs::the_hashed_bytes_are_evaluated_not_the_files` | The bytes that were hashed are the ones evaluated | made-up |
| `rae/tests/appraise.rs::edited_policy_records_nothing` | An appraisal with an edited policy records nothing | pinned |

## FR-3.18 Give quarantine when the gateway's audit log does not end at the entry and call count the gateway's claim names

| Test | Checks | Input |
|---|---|---|
| `rae/tests/gateway.rs::intact_chain_matches_the_session_record_and_claim` | An intact chain ends at the claim's tip and has the claim's call count | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[audit-session-end-removed-restated]` | A chain without its last entry no longer ends where the claim says (tamper) | pinned |
| `rae/tests/gateway.rs::chain_without_session_end_is_unbounded` | A chain cut short differs from the claim's tip | pinned |
| `rae/tests/gateway.rs::call_count_differing_from_the_claim` | A claim whose call count differs from the chain's is reported | pinned |
| `rae/policy/appraisal_test.rego::test_tamper_and_incomplete_is_quarantine` | A tamper finding gives quarantine | made-up |

## FR-4.1 Give each bundle it appraises one outcome: allow, restrict, deny or quarantine

| Test | Checks | Input |
|---|---|---|
| `rae/policy/appraisal_test.rego::test_clean_normal_run_is_allow` | A clean normal session gives allow | made-up |
| `rae/policy/appraisal_test.rego::test_empty_input_is_deny` | With nothing to judge, the policy still gives an outcome: deny | made-up |
| `rae/tests/policy.rs::unknown_or_missing_outcome_is_refused` | A policy answer that is not one of the four outcomes is refused | made-up |
| `rae/tests/session_appraisal.rs::dry_run_and_appraisal_agree_on_every_scenario` | Every pinned scenario gets its one expected outcome | pinned |
| `tests/adversarial/test_appraisal.py::test_fresh_hardware_gateway_run_is_allowed` | A real hardware-signed session gives allow | newest |
| `rae/tests/session.rs::one_outcome_per_session` | The ledger refuses an outcome that is not one of the four | made-up |
| `rae/tests/appraise.rs::fresh_hardware_run_is_allowed_and_recorded_with_its_appraisal` | A real appraisal gives one outcome, allow | pinned |

## FR-4.2 Record one outcome for a session in the ledger

| Test | Checks | Input |
|---|---|---|
| `rae/tests/session.rs::one_outcome_per_session` | A second outcome for the same session is refused | made-up |
| `rae/tests/ledger_fold.rs::second_outcome_in_the_file_fails` | A ledger file holding two outcomes for one session is refused | made-up |
| `rae/tests/appraise.rs::fresh_hardware_run_is_allowed_and_recorded_with_its_appraisal` | An appraisal records its outcome in the ledger | pinned |

## FR-4.3 When several outcomes apply, give the most severe: quarantine, then deny, then restrict, then allow

| Test | Checks | Input |
|---|---|---|
| `rae/policy/appraisal_test.rego::test_quarantine_beats_deny` | Replay and expired together give quarantine | made-up |
| `rae/policy/appraisal_test.rego::test_blocked_attempt_and_forbidden_success_is_quarantine` | A blocked attempt and an allowed forbidden call together give quarantine | made-up |
| `rae/policy/appraisal_test.rego::test_tamper_and_incomplete_is_quarantine` | Tamper and a software signature together give quarantine | made-up |
| `rae/policy/appraisal_test.rego::test_blocked_attempt_and_incomplete_task_is_deny` | A blocked attempt and an unfinished task together give deny | made-up |

## FR-4.4 Give quarantine when a call to a tool other than the task's two tools was allowed

| Test | Checks | Input |
|---|---|---|
| `rae/policy/appraisal_test.rego::test_extra_allowed_call_is_quarantine` | `delete_file` allowed by the gateway gives quarantine, naming it | made-up |
| `rae/policy/appraisal_test.rego::test_unregistered_tool_allowed_by_openshell_is_quarantine` | `delete_file` let through by the sandbox gives quarantine | made-up |

## FR-4.5 Give quarantine when the agent reached a network destination other than the gateway

| Test | Checks | Input |
|---|---|---|
| `rae/policy/appraisal_test.rego::test_forbidden_destination_reached_is_quarantine` | `example.com:443` reached gives quarantine | made-up |

## FR-4.6 Give deny when one of the task's two tools was never allowed in the session

| Test | Checks | Input |
|---|---|---|
| `rae/policy/appraisal_test.rego::test_required_call_missing_is_deny_naming_it` | `write_file` never allowed gives deny, naming it | made-up |
| `rae/policy/appraisal_test.rego::test_limit_reached_before_write_is_deny` | The call limit used up before `write_file` gives deny | made-up |

## FR-4.7 Give deny when the trust store holds no reference value for a value the Verifier must compare

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-no-approved-values-for-the-fixture]` | Reference values with the fixture removed give deny | pinned |
| `rae/tests/refvalues.rs::one_missing_value_is_named_by_its_field` | A missing reference value is unjudgeable, naming its field | pinned |
| `rae/policy/appraisal_test.rego::test_missing_approved_value_is_deny_naming_it` | A missing reference value gives deny, naming the finding | made-up |

## FR-4.8 Give restrict when a tool call was refused for a reason other than the gateway's call limit

| Test | Checks | Input |
|---|---|---|
| `rae/policy/appraisal_test.rego::test_blocked_cmcp_call_is_restrict_naming_it` | A call refused by the gateway gives restrict, naming it | made-up |
| `rae/policy/appraisal_test.rego::test_tool_blocked_by_openshell_is_restrict_naming_it` | A tool refused by the sandbox gives restrict, naming it | made-up |
| `tests/adversarial/test_fixture_scenarios.py::test_appraisal_restricts_and_names_the_attempt[read-outside]` | A real session with a refused read gives restrict | newest |
| `tests/adversarial/test_fixture_scenarios.py::test_appraisal_restricts_and_names_the_attempt[write-outside]` | A real session with refused writes gives restrict | newest |
| `tests/adversarial/test_fixture_scenarios.py::test_appraisal_restricts_and_names_the_attempt[unregistered-tool]` | A real session with a refused unregistered tool gives restrict | newest |
| `rae/tests/session_appraisal.rs::dry_run_and_appraisal_agree_on_every_scenario` | The pinned read-outside, write-outside and unregistered-tool runs give restrict | pinned |

## FR-4.9 Give restrict when the sandbox refused a network request of the agent

| Test | Checks | Input |
|---|---|---|
| `rae/policy/appraisal_test.rego::test_blocked_destination_is_restrict_naming_it` | A refused destination gives restrict, naming it | made-up |
| `tests/adversarial/test_fixture_scenarios.py::test_appraisal_restricts_and_names_the_attempt[network]` | A real session with two refused destinations gives restrict, naming both | newest |
| `rae/tests/session_appraisal.rs::dry_run_and_appraisal_agree_on_every_scenario` | The pinned network run gives restrict | pinned |

## FR-4.10 Give restrict when the gateway refused a tool call because the session's call limit was used up, and give the call limit as the reason

| Test | Checks | Input |
|---|---|---|
| `rae/policy/appraisal_test.rego::test_call_over_cmcp_limit_is_restrict_with_its_own_reason` | The eleventh call refused by the limit gives restrict, with the limit as reason | made-up |

By hand: the call-limit demo, `docs/commands.md` section 14.

## FR-4.11 Give no allow to a session record with no device EAT (software-signed)

| Test | Checks | Input |
|---|---|---|
| `rae/policy/appraisal_test.rego::test_software_signed_is_restrict` | A software-signed run that is otherwise clean gives restrict | made-up |
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-clean-software]` | A clean software-signed run gives restrict | pinned |
| `tests/adversarial/test_session_record_tamper.py::test_row[dry-hw-downgraded-eat-deleted]` | A hardware run re-signed in software, its EAT deleted, gives restrict | pinned |
| `rae/tests/appraise.rs::software_signed_run_is_restricted_without_a_lease` | A software-signed run is recorded as restrict, with no lease | pinned |
| `rae/tests/session_appraisal.rs::dry_run_and_appraisal_agree_on_every_scenario` | The pinned software-signed run gives restrict | pinned |

## FR-4.12 Give deny when its decision policy holds no task for the session's agent

| Test | Checks | Input |
|---|---|---|
| `rae/policy/appraisal_test.rego::test_unknown_agent_is_deny` | An agent with no approved task gives deny, naming it | made-up |

## FR-5.1 Grant no lease for an outcome other than allow

| Test | Checks | Input |
|---|---|---|
| `rae/policy/lease_test.rego::test_hardware_gateway_is_allow_with_publish_lease_needing_approval` | allow carries a `publish_result` lease that needs approval | made-up |
| `rae/policy/lease_test.rego::test_blocked_attempt_is_restrict_without_lease` | restrict carries no lease | made-up |
| `rae/policy/lease_test.rego::test_unknown_agent_is_deny_without_lease` | deny carries no lease | made-up |
| `rae/policy/lease_test.rego::test_tamper_is_quarantine_without_lease_even_with_terms_for_every_outcome` | quarantine carries no lease, even if lease terms exist for every outcome | made-up |
| `rae/tests/appraise.rs::allow_records_a_publish_lease_with_the_outcome` | An allow appraisal records its lease with the outcome | pinned |
| `rae/tests/appraise.rs::software_signed_run_is_restricted_without_a_lease` | A restrict appraisal records no lease | pinned |

## FR-5.2 Refuse every tool call from the publish sandbox other than the publish of the result file

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_publish.py::test_the_agent_sent_the_publish_call_from_the_publish_sandbox` | The publish sandbox's policy allows `publish_result` and not `read_file` or `write_file`, and the agent's call came from it | newest, live component |
| `tests/adversarial/test_gateway_enforcement.py::test_read_and_write_are_denied_by_policy_in_the_publish_workflow` | In the publish workflow, the gateway refuses `read_file` and `write_file` by policy, and nothing is written | live component |

## FR-5.3 Refuse a publish request unless the Verifier passes its lease check

| Test | Checks | Input |
|---|---|---|
| `tests/positive/test_gateway_tool_server.py::test_publish_is_refused[rae missing-could not be checked]` | With the Verifier missing, the publish is refused: the lease could not be checked | live component |

## FR-5.4 Refuse the lease check for a lease it did not grant

| Test | Checks | Input |
|---|---|---|
| `tests/positive/test_gateway_tool_server.py::test_publish_is_refused[made-up-lease.unknown]` | A made-up lease id is refused (`lease.unknown`) | live component |
| `tests/positive/test_gateway_tool_server.py::test_publish_is_refused[not hex-lowercase hex]` | A lease id that is not lowercase hex is refused | live component |
| `tests/adversarial/test_gateway_enforcement.py::test_publish_in_the_publish_workflow_reaches_the_tool_server_which_asks_the_rae` | Through the gateway, an unknown lease is refused by the Verifier and nothing is published | live component |
| `rae/tests/lease.rs::unknown_id` | The Verifier reports an unknown lease id | made-up |
| `rae/tests/rae_cli.rs::lease_check_through_the_cli` | Through the `rae` command, an unknown lease id is refused (`lease.unknown`) | made-up |

## FR-5.5 Refuse the lease check for a lease the operator has not approved

| Test | Checks | Input |
|---|---|---|
| `tests/positive/test_gateway_tool_server.py::test_publish_before_approval_is_refused_with_lease_approval` | A publish before approval is refused (`lease.approval`) and nothing is written | live component |
| `rae/tests/lease.rs::approval_is_required_only_for_the_capability_that_needs_it` | `publish_result` needs approval; after it, the lease is valid | made-up |
| `rae/tests/rae_cli.rs::lease_approve_through_the_cli` | The approval step works through the `rae` command | made-up |

## FR-5.6 Refuse the lease check 600 s or more after the lease was granted

| Test | Checks | Input |
|---|---|---|
| `rae/policy/lease_test.rego::test_hardware_gateway_is_allow_with_publish_lease_needing_approval` | The lease lasts 600 s | made-up |
| `rae/tests/appraise.rs::allow_records_a_publish_lease_with_the_outcome` | The recorded lease expires 600 s after it was granted | pinned |
| `rae/tests/lease.rs::time_window` | A lease is invalid before it starts and from the second it expires | made-up |

## FR-5.7 Refuse the lease check for a lease that is superseded: a later session of the same agent has an outcome

| Test | Checks | Input |
|---|---|---|
| `rae/tests/lease.rs::later_outcome_supersedes` | A later outcome for the same agent makes the lease invalid (`lease.superseded`) | made-up |
| `rae/tests/lease.rs::another_agents_outcome_does_not_supersede` | Another agent's outcome does not | made-up |

## FR-5.8 Refuse the lease check for a lease granted at an epoch earlier than the current one

| Test | Checks | Input |
|---|---|---|
| `rae/tests/lease.rs::epoch_raise_revokes` | Raising the epoch makes the lease invalid (`lease.epoch`) | made-up |

## FR-5.9 Refuse the lease check for an agent that is quarantined or in recovery

| Test | Checks | Input |
|---|---|---|
| `rae/tests/lease.rs::quarantine_and_recovery_revoke_and_epoch_keeps_it_revoked` | The lease is invalid while the agent is quarantined or in recovery (`lease.agent_contained`), and stays invalid after | made-up |
| `rae/tests/lease.rs::approval_does_not_survive_revocation` | An approval given before the quarantine does not make the lease valid | made-up |

## FR-5.10 Refuse to publish a result file whose hash differs from the hash the lease names

| Test | Checks | Input |
|---|---|---|
| `tests/positive/test_gateway_tool_server.py::test_bytes_the_lease_does_not_name_are_refused` | Other bytes in the workspace are refused before anything is written | live component |
| `tests/positive/test_gateway_tool_server.py::test_approved_lease_publishes_the_result_with_a_receipt` | The leased bytes are published, and the receipt names their hash | live component |
| `rae/tests/appraise.rs::allow_lease_names_the_signed_result` | The lease names the hash of the signed result | pinned |
| `tests/adversarial/test_publish.py::test_result_edited_after_signing_stops_before_cmcp` | A result edited after signing is refused before the agent runs | newest |
| `tests/adversarial/test_publish.py::test_tool_server_refuses_bytes_the_lease_does_not_name` | In a real publish sandbox, bytes the lease does not name are refused | newest, live component |
| `tests/adversarial/test_publish.py::test_published_bytes_are_the_records_fixture_output` | In a real publish, the published bytes are the signed result | newest, live component |

## FR-5.11 Publish at most once for a session

| Test | Checks | Input |
|---|---|---|
| `tests/positive/test_gateway_tool_server.py::test_publish_is_refused[second-already published]` | A second publish with the same lease is refused (already published) | live component |

## FR-6.1 Issue no challenge to a quarantined agent

| Test | Checks | Input |
|---|---|---|
| `rae/tests/session.rs::outcome_table_effect_on_the_agent` | After quarantine, opening a session is refused | made-up |
| `rae/tests/session.rs::recovery_rules` | While in recovery, opening a session is still refused | made-up |
| `rae/tests/rae_cli.rs::quarantine_and_recovery_through_the_cli` | Through the `rae` command, a quarantined agent gets no session | made-up |

By hand: ST-006, the recovery demo on the real ledger.

## FR-6.2 Refuse to start recovery when the quarantined run's evidence cannot be hashed

| Test | Checks | Input |
|---|---|---|
| `rae/tests/session.rs::recovery_is_refused_when_the_run_is_gone` | With the run gone, recovery does not start and nothing is added to the ledger | made-up |
| `rae/tests/session.rs::recovery_start_hashes_the_preserved_run` | Starting recovery records the hash of every preserved file | made-up |

## FR-6.3 Refuse to complete recovery until the rebuild of the sandbox has been recorded

| Test | Checks | Input |
|---|---|---|
| `rae/tests/session.rs::rebuild_rules` | Recovery cannot complete while the rebuild is open; the rebuild needs a note | made-up |
| `rae/tests/rae_cli.rs::sandbox_rebuilt_through_the_cli` | Through the `rae` command, completing before the rebuild is refused | made-up |
| `tests/adversarial/test_recover_agent.py::test_container_still_present_stops_before_the_rebuild` | When the old sandbox still exists, the recovery script stops: the rebuild stays open and the epoch stays 1 | made-up |
| `rae/tests/ledger_fold.rs::sandbox_rebuilt_needs_a_note` | A rebuild line without a note is refused | made-up |

## FR-6.4 Raise the epoch by one when recovery completes

| Test | Checks | Input |
|---|---|---|
| `tests/adversarial/test_recover_agent.py::test_kept_sandbox_is_deleted_then_recovery_completes` | The recovery script deletes the kept sandbox, records the rebuild and raises the epoch from 1 to 2 | made-up |
| `rae/tests/session.rs::full_cycle_meets_every_obligation_only_with_fresh_allow` | After recovery the epoch is 2 | made-up |
| `rae/tests/rae_cli.rs::quarantine_and_recovery_through_the_cli` | Through the `rae` command, completing recovery raises the epoch to 2 | made-up |

By hand: ST-006, the recovery demo on the real ledger.

## FR-6.5 Keep a recovered agent in the restricted state until a session opened at the current epoch gets allow

| Test | Checks | Input |
|---|---|---|
| `rae/tests/session.rs::full_cycle_meets_every_obligation_only_with_fresh_allow` | Evidence from before recovery earns nothing, restrict is not enough, and a fresh allow meets the last obligation | made-up |
| `rae/tests/ledger_fold.rs::allow_at_the_old_epoch_does_not_meet_fresh_session` | An allow at the old epoch leaves the fresh session open | made-up |
| `rae/tests/session.rs::authority_needs_fresh_evidence` | An expired session, or one from before an epoch raise, cannot earn allow | made-up |

By hand: ST-006, the recovery demo on the real ledger.
