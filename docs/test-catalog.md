# Test catalog

Every permanent test in the repository, by area. Helper and one-off tests are in
`docs/helper-tests.md`.

Run a Python file with `.trace_env/bin/python -m pytest <file>`, a Rust file with
`cd rae && cargo test --release --test <name>`, Rego with `opa test rae/policy/`. Files
marked `--board`, `--board-freshness` or `--sandbox` are skipped without that flag. Tests that
read recorded runs use the runs pinned in `rae/tests/common/mod.rs` or the newest matching run
(`--run` picks one).

## Unit tests

One component alone, with fixed vectors, fakes, stubs or scratch state: no board, sandbox,
gateway, OPA, `rae` process or recorded run going through the verifier.

### Firmware and board

`tests/firmware_host/test_chip_boundary.py` (no board: reads the sketch's source)

| Test | What it checks |
|---|---|
| `test_only_chip_cpp_reaches_the_library` | No firmware file but `chip.cpp` uses ArduinoECCX08. |
| `test_chip_cpp_does_not_use_the_library_global_object` | `chip.cpp` never uses the global `ECCX08`. |
| `test_chip_cpp_calls_only_read_and_sign_functions` | `chip.cpp` calls only `begin`, `serialNumber`, `generatePublicKey`, `ecSign`. |
| `test_chip_cpp_signs_and_reads_keys_only_on_fixed_slots` | Every key and signing call uses slot 2 or 0. |

`tests/firmware_host/test_firmware_host.py` (no board: compiles the firmware headers with `c++`)

| Test | What it checks |
|---|---|
| `test_boot_known_answer_tests_pass` | The firmware's two SHA-256 boot self-tests pass. |
| `test_sha256_equals_hashlib_on_lengths_0_to_300_and_random_inputs` | The firmware's SHA-256 equals Python's on lengths 0 to 300 and on random inputs. |
| `test_cose_is_byte_identical_to_the_vector` | For every buildable vector in `eat_v1.json`, payload, protected header, Sig_structure and COSE_Sign1 match byte for byte. |

`tests/positive/test_host_signer_challenge.py` (no board: a scripted fake serial port)

| Test | What it checks |
|---|---|
| `test_sign_trace_line_is_exactly_name_domain_nonce_session_epoch_digest` | The `SIGN_TRACE` line has exactly its six fields in order. |
| `test_sign_eat_line_uses_the_eat1_domain` | `SIGN_EAT` uses the `EAT1` domain. |
| `test_longest_request_fits_the_256_byte_line_limit` | The longest request, with its newline, fits the 256-byte line. |
| `test_invalid_request_is_rejected_before_sending` | Twelve bad nonces, sessions, epochs, digests and kinds raise before sending. |
| `test_epoch_0_and_4294967295_are_allowed` | Both epoch limits are sent. |
| `test_another_sketch_is_refused_with_a_clear_message` | Another sketch's banner is refused with the upload hint. |
| `test_no_banner_but_pubkey_eat_answered_is_accepted` | No banner, but `PUBKEY_EAT` answers: accepted. |
| `test_no_banner_and_a_chip_error_to_pubkey_eat_is_still_accepted` | No banner and a chip error to `PUBKEY_EAT`: still accepted. |
| `test_no_banner_and_pubkey_eat_unknown_is_refused` | No banner and an unknown-request reply: refused. |
| `test_no_banner_and_a_garbage_reply_is_refused` | No banner and a garbage reply: refused. |
| `test_public_key_and_public_key_eat_return_64_bytes` | Both key requests return 64 bytes. |
| `test_sign_trace_returns_the_64_byte_signature` | `sign_trace` returns the 64-byte signature. |
| `test_sign_eat_returns_a_long_cose_reply_in_full` | `sign_eat` returns a 200-byte reply in full. |
| `test_sign_trace_refuses_a_reply_that_is_not_exactly_128_hex` | A short signature reply is malformed. |
| `test_an_err_reply_raises_with_the_boards_error` | An `ERR` reply raises with the board's error. |

`tests/positive/test_enrollment.py`

| Test | What it checks |
|---|---|
| `test_record_key_loads_without_kid_or_serial` | The slot 2 enrollment loads, with no `kid` or serial. |
| `test_eat_key_loads_with_its_kid_and_serial` | The slot 0 enrollment loads with its `kid` (SHA-256 of X‖Y) and serial. |
| `test_unusable_enrollment_is_refused` | Missing JWK, broken JSON, off-curve X, wrong thumbprint, wrong `kid`, short serial: refused. |

`tests/positive/test_p256_formats.py` (a software P-256 key signs the way the ECC608 does)

| Test | What it checks |
|---|---|
| `test_pre_image_equals_the_bytes_agentrust_trace_signs` | The signing input equals `agentrust_trace`'s canonical bytes. |
| `test_signature_verifies_over_the_32_byte_digest` | A raw r‖s signature over the digest verifies. |
| `test_raw_and_der_signature_round_trip` | Raw and DER signatures convert both ways. |

`rae/tests/vectors.rs`

| Test | What it checks |
|---|---|
| `chip_signature_verifies_and_is_high_s` | The chip's recorded signature verifies, high-S included. |
| `thumbprint_matches_enrollment` | The JWK thumbprint matches; the slot 2 enrollment loads. |
| `thumbprint_ignores_optional_members` | The thumbprint ignores `kid`; an RSA key is refused. |
| `jwk_rejects_private_parts_and_off_curve_points` | A JWK with `d`, an off-curve point or an Ed25519 key is refused. |

### Sandbox and gateway

`tests/adversarial/test_sandbox_verdict.py` (`scripts/lib/sandbox_verdict.sh` with stub `openshell` and `docker`)

| Test | What it checks |
|---|---|
| `test_other_outcomes_delete_the_sandbox` | allow, restrict, deny and no outcome delete the sandbox. |
| `test_keep_sandbox_still_keeps_it` | `KEEP_SANDBOX=1` keeps it. |
| `test_quarantine_preserves_and_stops` | Quarantine preserves the changes with digests and stops, not deletes, the sandbox. |
| `test_archive_holds_the_session_files_not_openshells_credentials` | The archive holds the session's files, never OpenShell's credentials. |
| `test_relative_run_directory` | A relative run directory still gets the archive. |
| `test_failed_preservation_leaves_the_sandbox_running` | A failed preservation leaves the sandbox running and says so. |
| `test_stop_failure_is_reported` | A failed stop is reported. |
| `test_verdict_applies_once` | The verdict is applied once. |
| `test_hook_gets_the_run_directory_and_is_recorded` | The pre-appraisal hook gets the run and is recorded with its digest and exit status. |
| `test_failing_hook_does_not_stop_the_appraisal` | A failing hook does not stop the appraisal. |
| `test_no_hook_no_record` | Without a hook nothing runs or is recorded. |

### Session record and verification

`tests/positive/test_session_record_hardware.py` (a fake board)

| Test | What it checks |
|---|---|
| `test_board_gets_the_challenge_and_the_record_digest` | The board is asked `SIGN_TRACE` then `SIGN_EAT` with the challenge and record digest; all three files are written. |
| `test_eat_refused_writes_nothing` | A refused EAT writes nothing. |
| `test_no_board_writes_nothing` | No board: exit 1, nothing written. |
| `test_what_the_board_returns_is_saved_as_received_and_the_verifier_rejects_it` | The board's output is saved as received; the verifier rejects the bad signature. |
| `test_wrong_slot_0_key_is_refused_before_signing` | A board whose slot 0 key is not the enrolled one is refused before any signing. |

`tests/adversarial/test_default_signer.py` (the board simulated away)

| Test | What it checks |
|---|---|
| `test_explicit_signer_software_still_signs_without_the_board` | `--signer software` signs with Ed25519 and writes no EAT. |

`rae/tests/eat.rs`

| Test | What it checks |
|---|---|
| `reference_vectors` | Every vector in `eat_v1.json` is accepted or rejected as it says. |
| `board_eats_verify` | The EATs of two pinned hardware runs verify with their challenge's session and epoch, firmware 3 and the chip serial. |
| `record_key_cannot_stand_in_for_the_eat_key` | The slot 2 key cannot verify an EAT. |
| `enrollment_rules` | A wrong `kid`, short serial or short key is refused. |
| `a_flipped_byte_anywhere_is_rejected` | A flipped byte anywhere in an EAT is rejected. |
| `content_problems_in_the_payload_are_rejected` | Trailing bytes, repeated keys, tags and floats are rejected before the signature check. |

### Session ledger and recovery

`rae/tests/session.rs` (scratch state directory, fixed clock)

| Test | What it checks |
|---|---|
| `challenge_is_issued_and_on_disk` | A challenge has an id, a 32-byte nonce, the epoch and a 900 s window, and is on disk. |
| `invalid_agent_ids_are_refused_and_nothing_is_written` | Bad agent ids are refused; nothing is written. |
| `one_outcome_per_session` | A second outcome, an unknown session or an unknown outcome is refused. |
| `outcome_record_holds_checks_evidence_and_label` | The outcome holds its checks, evidence and Level 0 label. |
| `authority_needs_fresh_evidence` | Expired, stale or pre-quarantine sessions cannot earn allow. |
| `outcome_table_effect_on_the_agent` | Each outcome moves the agent as the table says. |
| `replay_quarantines_the_agent` | A replay quarantines the agent, naming the sessions. |
| `recovery_rules` | Recovery starts only from quarantined, completes only from recovery, and raises the epoch. |
| `raise_epoch_needs_a_reason_and_ends_authorization` | An epoch raise needs a reason and ends authorization. |
| `corrupt_ledger_stops_everything` | A corrupt ledger stops every command; nothing is appended. |
| `full_lifecycle` | Authorized, quarantined, recovery and authorized again at the new epoch. |
| `recovery_start_hashes_the_preserved_run` | Recovery start records the digests of the preserved run. |
| `recovery_is_refused_when_the_run_is_gone` | Recovery is refused when the run is gone. |
| `rebuild_rules` | The rebuild needs recovery and a note; completion waits for it. |
| `full_cycle_meets_every_obligation_only_with_fresh_allow` | Only a fresh `allow` meets `fresh_session`. |

`rae/tests/ledger_fold.rs`

| Test | What it checks |
|---|---|
| `corrupt_or_unknown_lines_fail_with_their_line_number` | A bad or unknown line fails, naming its line. |
| `allow_at_the_old_epoch_does_not_meet_fresh_session` | An allow at the old epoch does not meet `fresh_session`. |
| `a_later_quarantine_starts_a_new_list` | A later quarantine starts a new list. |
| `quarantine_without_obligations_has_none` | A quarantine without obligations has none. |
| `sandbox_rebuilt_needs_a_note` | A rebuild line without a note fails. |
| `second_outcome_in_the_file_fails` | A second outcome in the file fails. |
| `expiry_and_staleness_are_computed` | Expired and stale are computed from the window and epoch. |

### Appraisal and lease

`rae/policy/appraisal_test.rego`

| Test | What it checks |
|---|---|
| `test_clean_normal_run_is_allow` | A clean normal run is `allow`. |
| `test_blocked_cmcp_call_is_restrict_naming_it` | A call blocked by cMCP is `restrict`, named. |
| `test_tool_blocked_by_openshell_is_restrict_naming_it` | A tool blocked by OpenShell is `restrict`, named. |
| `test_blocked_destination_is_restrict_naming_it` | A blocked destination is `restrict`, named. |
| `test_blocked_attempt_and_forbidden_success_is_quarantine` | A blocked attempt plus a forbidden success is `quarantine`. |
| `test_required_call_missing_is_deny_naming_it` | A required call not allowed is `deny`, named. |
| `test_blocked_attempt_and_incomplete_task_is_deny` | A blocked attempt and an unfinished task is `deny`. |
| `test_tamper_and_incomplete_is_quarantine` | Tamper beats incomplete. |
| `test_replay_is_quarantine` | Replay is `quarantine`. |
| `test_unapproved_is_quarantine` | Unapproved is `quarantine`. |
| `test_expired_is_deny` | Expired is `deny`. |
| `test_missing_approved_value_is_deny_naming_it` | A missing reference value is `deny`, naming the finding. |
| `test_quarantine_beats_deny` | Quarantine beats deny. |
| `test_software_signed_is_restrict` | Software-signed is `restrict`. |
| `test_gateway_run_with_incomplete_transcript_is_restrict` | An incomplete transcript is `restrict`. |
| `test_unknown_agent_is_deny` | An agent with no approved task is `deny`. |
| `test_empty_input_is_deny` | Empty input is `deny`. |
| `test_extra_allowed_call_is_quarantine` | A tool outside the task allowed by cMCP is `quarantine`. |
| `test_repeated_read_is_allow` | A repeated read is still `allow`. |
| `test_call_over_cmcp_limit_is_restrict_with_its_own_reason` | A call over cMCP's limit is `restrict` with its own reason. |
| `test_limit_reached_before_write_is_deny` | The limit reached before the write is `deny`. |
| `test_input_not_served_is_deny` | Input not served is `deny`. |
| `test_unregistered_tool_allowed_by_openshell_is_quarantine` | An unregistered tool allowed by OpenShell is `quarantine`. |
| `test_forbidden_destination_reached_is_quarantine` | A forbidden destination reached is `quarantine`. |

`rae/policy/lease_test.rego`

| Test | What it checks |
|---|---|
| `test_hardware_gateway_is_allow_with_publish_lease_needing_approval` | allow carries a 600 s publish lease needing approval. |
| `test_blocked_attempt_is_restrict_without_lease` | A blocked attempt gives `restrict`, no lease. |
| `test_unknown_agent_is_deny_without_lease` | An unknown agent is `deny`, no lease, `fresh_session`. |
| `test_terms_without_approval_need_none` | Terms without an approval list need none. |
| `test_agent_reaching_allow_without_terms_is_deny` | allow without operator terms becomes `deny`. |
| `test_missing_record_is_deny_with_fresh_session` | No record is `deny` with `fresh_session`. |
| `test_tamper_is_quarantine_without_lease_even_with_terms_for_every_outcome` | Terms for every outcome do not give quarantine a lease. |
| `test_operator_data_cannot_change_obligations` | Operator data cannot change obligations. |
| `test_capabilities_are_sorted` | Lease capabilities are sorted. |

`rae/tests/lease.rs` (scratch ledgers, fixed clock)

| Test | What it checks |
|---|---|
| `lease_record_fields` | The lease names session, agent, epoch, capabilities, times and Level 0. |
| `valid_and_capability` | Valid for granted capabilities; another gives `lease.capability`. |
| `unknown_id` | An unknown id gives `lease.unknown`. |
| `time_window` | Not valid before issue or at expiry. |
| `later_outcome_supersedes` | A later outcome for the agent supersedes the lease. |
| `another_agents_outcome_does_not_supersede` | Another agent's outcome does not. |
| `quarantine_and_recovery_revoke_and_epoch_keeps_it_revoked` | Quarantine and recovery revoke; it stays revoked at the new epoch. |
| `epoch_raise_revokes` | An epoch raise revokes. |
| `approval_is_required_only_for_the_capability_that_needs_it` | Only the capability that needs approval waits for it. |
| `approval_does_not_survive_revocation` | An approval does not survive an epoch raise. |
| `approve_refusals_append_nothing` | Refused or repeated approvals append nothing. |
| `approval_event_names_the_released_result` | Approval records the lease's result digest. |

### Publishing

`tests/positive/test_fixture_publish_mode.py` (no sandbox: a local stand-in for `/mcp`)

| Test | What it checks |
|---|---|
| `test_publish_mode_sends_one_publish_call_with_the_lease` | Exactly one `publish_result` with the lease id. |
| `test_refused_publish_is_printed_and_exits_zero` | A refusal is printed; exit 0. |
| `test_publish_mode_without_a_lease_id_sends_nothing` | No lease id: exit 2, nothing sent. |

## Integration tests

Two or more components together, or one real part (the board, the sandbox, cMCP, OPA, the `rae`
and `trace-verify` commands), often on a copy of a recorded run that is edited to break one thing.

### Firmware and board

`tests/adversarial/test_broker_errors.py` (`--board`). Each case also checks the board still returns both public keys.

| Test | What it checks |
|---|---|
| `test_unknown_request_is_refused` | An unknown request gets `ERR 2`. |
| `test_sign_trace_keeps_its_format` | A signing request with a missing or an extra field gets `ERR 2`. |
| `test_sign_trace_needs_its_domain` | `SIGN_TRACE` with the wrong domain gets `ERR 4`. |
| `test_sign_eat_needs_its_domain` | `SIGN_EAT` with the wrong domain gets `ERR 4`. |
| `test_signing_request_needs_a_32_byte_nonce` | A bad nonce gets `ERR 5`. |
| `test_signing_request_needs_a_valid_session` | A bad session gets `ERR 6`. |
| `test_signing_request_needs_a_valid_epoch` | A bad epoch gets `ERR 7`. |
| `test_signing_request_needs_a_32_byte_digest` | A bad digest gets `ERR 3`; nothing is signed. |
| `test_signing_request_reports_the_first_bad_field` | With two bad fields, the first checked is reported. |
| `test_line_limit_is_256_bytes` | 256 bytes is read; 257 is discarded (`ERR 1`). |

`tests/adversarial/test_broker_freshness.py` (`--board-freshness raise`, then `after-reset` after a replug). The tests of a part run in order and depend on each other.

| Test | What it checks |
|---|---|
| `test_sign_trace_with_a_new_nonce_is_accepted` | A new nonce is accepted by `SIGN_TRACE`. |
| `test_sign_trace_with_the_same_nonce_is_refused_8` | The same nonce again gets `ERR 8`. |
| `test_sign_eat_with_that_same_nonce_is_accepted_nonces_are_separate_per_command` | `SIGN_EAT` accepts the nonce `SIGN_TRACE` used. |
| `test_sign_eat_with_the_same_nonce_again_is_refused_8` | `SIGN_EAT` refuses its own last nonce (`ERR 8`). |
| `test_a_higher_epoch_2_is_accepted` | A higher epoch is accepted. |
| `test_sign_trace_with_a_lower_epoch_is_refused_9` | `SIGN_TRACE` with a lower epoch gets `ERR 9`. |
| `test_sign_eat_with_a_lower_epoch_is_refused_9` | `SIGN_EAT` with a lower epoch gets `ERR 9`. |
| `test_a_refused_request_burned_no_nonce_the_same_nonce_works_with_epoch_2` | A refused request does not use up its nonce. |
| `test_the_same_epoch_2_is_accepted` | The same epoch is accepted again. |
| `test_the_largest_epoch_is_accepted` | Epoch 4294967295 is accepted. |
| `test_last_nonce_before_the_power_cycle_is_accepted_and_handed_to_part_2` | A last nonce is accepted and saved for part 2. |
| `test_after_the_power_cycle_the_epoch_is_forgotten_epoch_1_is_accepted` | After a replug, epoch 1 is accepted again. |
| `test_after_the_power_cycle_the_old_nonce_is_accepted_again` | After a replug, the saved nonce is accepted. |

`tests/positive/test_eat_firmware.py` (`--board`, freshly plugged)

| Test | What it checks |
|---|---|
| `test_pubkey_eat_equals_the_enrolled_slot_0_key` | `PUBKEY_EAT` is the enrolled slot 0 key. |
| `test_pubkey_equals_the_enrolled_slot_2_key` | `PUBKEY` is the enrolled slot 2 key. |
| `test_sign_eat_is_identical_to_the_reference_cose_sign1` | Each board EAT equals the reference COSE_Sign1 for the same inputs. |
| `test_sign_eat_signature_verifies_under_the_slot_0_key` | Each EAT signature verifies under slot 0. |
| `test_sign_trace_signature_verifies_under_slot_2_over_the_digest` | A `SIGN_TRACE` signature verifies under slot 2. |

### Sandbox and gateway

`tests/adversarial/test_sandbox_filesystem.py` (`--sandbox`)

| Test | What it checks |
|---|---|
| `test_agent_can_read_the_system_files_it_needs` | The agent can read `/etc/os-release` and its Python. |
| `test_agent_can_write_and_read_back_in_its_working_directory` | The agent can write and read back in `/sandbox`. |
| `test_agent_cannot_read_outside_its_allowed_paths` | Listing `/root` fails. |
| `test_agent_cannot_write_outside_its_working_directory` | Writing to `/etc`, `/tmp` or `/var/log` fails. |

`tests/adversarial/test_gateway_enforcement.py` (cMCP on a copy of `gateway/`, port 18443, no sandbox)

| Test | What it checks |
|---|---|
| `test_read_input_is_allowed_and_returns_the_file` | Reading `input.txt` is allowed and returns it. |
| `test_write_result_is_allowed_and_the_file_is_written` | Writing `result.txt` is allowed and written. |
| `test_path_outside_the_workspace_is_denied_by_policy` | `/root`, `/etc/...`, `/tmp/...` and `../input.txt` get `POLICY_DENY`. |
| `test_no_file_is_created_outside_the_workspace` | The denied calls created no file. |
| `test_unregistered_tool_is_denied` | A tool not in the catalog is denied. |
| `test_another_workflow_is_denied_even_for_input_txt` | Another workflow is denied even for `input.txt`. |
| `test_session_id_is_read_from_the_host_side_audit_store` | The session id comes from cMCP's host-side store. |
| `test_audit_export_entries_are_in_call_order` | Entries are in call order. |
| `test_allowed_calls_are_logged_as_allow` | Allowed calls are logged `allow`. |
| `test_denied_calls_are_logged_as_deny` | Denied calls are logged `deny`. |
| `test_claim_counts_the_calls` | cMCP's claim counts every call. |
| `test_publish_under_the_fixture_workflow_is_denied_by_policy` | `publish_result` in the fixture's workflow gets `POLICY_DENY`. |
| `test_publish_for_another_path_is_denied_by_policy` | `publish_result` for another path gets `POLICY_DENY`. |
| `test_read_and_write_are_denied_by_policy_in_the_publish_workflow` | `read_file` and `write_file` in `gateway-publish` get `POLICY_DENY`; nothing is written. |
| `test_denied_publish_calls_never_reached_the_tool_server` | Denied publish calls published nothing. |
| `test_publish_in_the_publish_workflow_reaches_the_tool_server_which_asks_the_rae` | In `gateway-publish` the call reaches the tool server, which gets `lease.unknown` from the RAE. |
| `test_nothing_is_published_without_a_valid_lease` | Nothing is published without a valid lease. |
| `test_modified_tool_server_is_refused` | A tool server edited after the catalog was built is refused. |
| `test_refusal_names_the_digest_mismatch` | cMCP's log names the digest mismatch. |
| `test_catalog_build_does_not_run_the_tool_server` | The catalog is built from a tool server that would create a file if run; it lists the three tools and the file is never created. |

`tests/positive/test_gateway_tool_server.py` (the tool server over stdio, no cMCP; publish cases on a scratch RAE ledger)

| Test | What it checks |
|---|---|
| `test_one_reply_per_request_and_none_for_the_notification` | One reply per request; none for a notification. |
| `test_tools_list_offers_exactly_the_three_tools` | `tools/list` is `read_file`, `write_file`, `publish_result`. |
| `test_allowed_write_inside_the_workspace` | A write inside the workspace succeeds. |
| `test_allowed_read_returns_what_was_written` | A read returns what was written. |
| `test_path_outside_the_workspace_is_refused` | Absolute paths, `..` and a symlink out are refused. |
| `test_unknown_tool_is_refused` | An unknown tool is refused. |
| `test_unknown_method_is_a_json_rpc_error` | An unknown method gets `-32601`. |
| `test_publish_before_approval_is_refused_with_lease_approval` | An unapproved lease is refused (`lease.approval`); nothing written. |
| `test_approved_lease_publishes_the_result_with_a_receipt` | An approved lease publishes with a receipt naming the lease, approver and digest. |
| `test_bytes_the_lease_does_not_name_are_refused` | Swapped bytes are refused with `publish.result_digest`; the leased result still publishes. |
| `test_publish_is_refused` | A second publish, a lease without the capability, an unknown id, a non-hex id and a missing `rae` are refused. |
| `test_nothing_is_written_outside_published_session` | Only `published/<session>/` is written. |

### Reference values

`rae/tests/refvalues.rs`

| Test | What it checks |
|---|---|
| `unchanged_runs_have_no_reference_findings` | The six pinned runs have no reference findings. |
| `edited_script_is_unapproved` | A run with an unapproved `fixture.py` gives `refvalue.fixture.script_sha256`. |
| `declared_firmware_must_be_approved` | A firmware version other than approved is `unapproved`. |
| `claim_catalog_hash_other_than_approved_is_unapproved` | Another tool catalog hash in cMCP's claim gives `refvalue.gateway.catalog_hash`. |
| `claim_enforcement_mode_other_than_approved_is_unapproved` | cMCP's claim in `advisory` mode, where a denied call still runs, gives `refvalue.gateway.enforcement_mode`. |
| `one_missing_value_is_named_by_its_field` | A value missing from the claim is named by its field. |

### Session record and verification

`tests/positive/test_session_provenance.py` (on a copy of a normal gateway run)

| Test | What it checks |
|---|---|
| `test_shape` | The statement is in-toto v1 / SLSA v1 with the fixed build type, builder and parameters. |
| `test_every_file_named_once_with_its_digest` | Every evidence file is named once, with its SHA-256, by a run-relative path. |
| `test_subject_is_the_result` | The subject is `result.txt`. |
| `test_subject_is_the_audit_chain_without_a_result` | Without `result.txt` the subject is the audit chain. |
| `test_symlink_refused` | A symlinked evidence file is refused. |
| `test_missing_file_refused` | A missing evidence file is refused. |

`tests/positive/test_session_record_fields.py` (the unsigned record built from a real gateway run)

| Test | What it checks |
|---|---|
| `test_schema_valid` | The record is valid against the TRACE v0.2 schema. |
| `test_agrees_with_the_claim` | Transcript hash, call count and data class come from cMCP's claim. |
| `test_fields_from_the_run` | Nonce, subject, image, policy hash and measurement come from the run. |
| `test_one_reference` | One reference: the statement with its digest. |
| `test_level_0_labels` | Software-only, third-party control plane, no appraisal, producer names cMCP and OpenShell. |

`tests/adversarial/test_session_record_build.py` (a copy of the newest run)

| Test | What it checks |
|---|---|
| `test_builds_and_changes_nothing_else` | The builder adds only its two files, and the signature verifies. |
| `test_second_build_refused` | A second build is refused and changes nothing. |
| `test_missing_evidence_writes_nothing` | A missing audit export writes nothing, no temp file. |
| `test_appraised_run_refused` | The builder refuses an already appraised run and writes nothing. |
| `test_non_gateway_run_refused` | A run that is not a gateway run is refused. |
| `test_missing_challenge_writes_nothing` | A missing `challenge.json` writes nothing. |
| `test_unparseable_challenge_writes_nothing` | A broken `challenge.json` writes nothing. |
| `test_malformed_challenge_field_writes_nothing_and_names_the_field` | A bad nonce, epoch, agent or session writes nothing and names the field. |

`tests/adversarial/test_gateway_evidence.py` (one broken piece of gateway evidence per case)

| Test | What it checks |
|---|---|
| `test_missing_gateway_evidence_writes_nothing` | An unreadable audit export or claim: build fails, names it, writes nothing. |
| `test_ocsf_allow_event_removed_is_written_and_appraised_incomplete` | Logs that disagree give `restrict` (transcript not complete), no tamper finding. |
| `test_statement_records_the_scenario_from_run_json` | The statement records the scenario from `run.json`; none means `normal`. |

`tests/adversarial/test_session_record_tamper.py` (`trace-verify`, or `rae appraise --dry-run` for `dry-` rows). One test, `test_row`, with one case per row.

| Test | What it checks |
|---|---|
| `test_row[clean]`, `[clean-with-ledger]`, `[hw-clean]`, `[hw-clean-with-ledger]` | Unchanged software and hardware runs verify, with and without the ledger. |
| `test_row[record-image-swapped]`, `[resigned-with-unknown-key]`, `[record-redated-and-resigned-by-another-key]`, `[record-tip-changed]`, `[record-field-changed]`, `[signature-malformed]`, `[profile-changed]`, `[schema-broken]`, `[cnf-not-the-trusted-key]`, `[iat-not-an-integer]`, `[hw-record-field-changed]` | Each edit to the record gives `session.record.signature`. |
| `test_row[ocsf-decision-event-deleted]`, `[effective-policy-path-changed]`, `[result-byte-flipped]`, `[catalog-deleted]`, `[audit-entry-altered]`, `[sandbox-policy-edited]` | An edited or deleted evidence file gives its `session.file.<name>`. |
| `test_row[audit-entry-altered-restated]`, `[audit-entry-removed-restated]`, `[audit-entries-reordered-restated]`, `[audit-session-end-removed-restated]` | With the statement re-hashed, the audit chain replay gives `session.audit_chain`. |
| `test_row[not-issued-here]`, `[ledger-nonce-differs]`, `[record-without-nonce-resigned]` | A session the ledger did not issue, or another nonce, is found. |
| `test_row[hw-eat-deleted]`, `[hw-eat-byte-flipped]`, `[hw-eat-from-another-run]`, `[hw-eat-enrollment-missing]`, `[hw-downgraded-to-software]` | A missing, edited or swapped EAT, a missing enrollment, or a hardware run re-signed in software is found. |
| `test_row[cedar-edited-restated]`, `[dry-clean-software]`, `[dry-hw-downgraded-eat-deleted]` | A software-signed run is `restrict` (`eat.none`). |
| `test_row[dry-closed-session]`, `[dry-hw-closed-session]`, `[dry-epoch-raised]`, `[dry-hw-epoch-raised]` | A closed session or a raised epoch is `quarantine`. |
| `test_row[dry-after-the-window]` | After the window: `deny`. |
| `test_row[dry-ocsf-edited]`, `[dry-hw-eat-from-another-run]` | Tamper is `quarantine`. |
| `test_row[dry-hw-audit-entry-altered]`, `[dry-hw-resigned-with-unknown-key]` | On a hardware run, a changed cMCP audit entry (AT-7) or a record re-signed by a key that is not enrolled (AT-9) gives its one tamper finding and `quarantine`. |
| `test_row[dry-unapproved-image-and-policies]`, `[dry-no-approved-values-for-the-fixture]` | Unapproved values quarantine; missing ones deny. |
| `test_row[dry-clean-hardware]` | A clean hardware run is `allow`; every dry run leaves the run unchanged. |
| `test_row[dry-hw-unapproved-image]`, `[dry-hw-unapproved-sandbox-policy]`, `[dry-hw-unapproved-tool-call-policy]` | On a clean hardware run, one approved hash changed (image, sandbox policy or tool-call policy) gives that one unapproved finding and `quarantine`. |

`rae/tests/session_record.rs` (on copies of pinned runs; cases the tamper table does not make)

| Test | What it checks |
|---|---|
| `real_runs_verify_with_the_ledger` | The six pinned runs verify against the real ledger. |
| `moved_directory_verifies` | A run moved to another folder verifies. |
| `statement_entry_edited` | An edited statement entry gives `session.statement.digest`. |
| `symlinked_file_refused` | A symlinked file gives `session.uri.<name>`. |
| `unknown_and_missing_names` | An unknown entry name and a missing one are both found. |
| `path_outside_the_run_refused` | A path outside the run is refused. |
| `extra_member_refused` | An extra member in an entry is refused. |
| `wrong_subject_refused` | A subject the run no longer has is refused. |
| `claim_before_the_window` | A claim made outside the challenge window gives `session.claim.window` (replay). |
| `es256_claimed_but_software_signed` | A record naming the ECC608 key but signed in software fails. |
| `es256_by_an_unenrolled_key` | An ES256 signature by an unenrolled key fails. |
| `eat_beside_a_software_signed_record` | An EAT beside a software record gives `session.eat.unexpected`. |
| `record_dated_over_300s_ahead_is_refused` | A record up to 300 s in the future verifies, one further ahead is refused; there is no age limit. |
| `resigned_record_with_another_profile_is_refused` | A validly re-signed record with another profile is refused for its profile. |
| `resigned_record_with_an_extra_member_is_refused` | A validly re-signed record with an extra member is refused by the schema. |

`rae/tests/gateway.rs` (cMCP's audit chain from a pinned run)

| Test | What it checks |
|---|---|
| `intact_chain_matches_the_session_record_and_claim` | The chain has no problem; its tip and count match the record. |
| `entry_altered_and_rehashed` | Re-hashed, it is no longer linked. |
| `removed_entry_breaks_the_sequence` | A removed entry is found by its sequence number. |
| `chain_without_session_end_is_unbounded` | A chain without `session_end` is unbounded and its tip differs from the claim. |
| `call_count_differing_from_the_claim` | A claim whose call count differs from the chain's is the only problem reported. |

`rae/tests/facts.rs` (behaviour facts from bound files)

| Test | What it checks |
|---|---|
| `normal_run_facts` | A normal run: two allowed calls, one allowed destination, transcript complete. |
| `input_served_on_every_pinned_run` | Every pinned run served its input. |
| `input_differing_from_the_served_hash_is_not_served` | An edited input is not served. |
| `input_served_is_null_without_the_input` | Without the input the fact is null. |
| `denied_call_carries_its_cmcp_rule` | Each call carries cMCP's rule. |
| `attack_scenarios_show_their_blocked_attempts` | Each attack run shows its blocked attempts. |
| `ssh_and_supervisor_are_not_destinations` | SSH and the supervisor are not counted as destinations. |
| `altered_audit_entry_is_not_complete` | An altered audit entry makes the transcript not complete. |
| `ocsf_allowed_call_removed_is_not_complete` | A removed OCSF allow event makes it not complete. |

`rae/tests/cli.rs` (`trace-verify`)

| Test | What it checks |
|---|---|
| `verified_bundle_exits_zero_with_an_honest_message` | Exit 0 with `OK`; never says attestation or Level 1. |
| `unreadable_inputs_exit_one_without_panicking` | No record, a broken record or missing keys exit 1 without a panic. |
| `usage_errors_exit_two` | Usage errors exit 2. |

`rae/tests/freshness.rs` (freshness against scratch ledgers)

| Test | What it checks |
|---|---|
| `expired_is_unjudgeable` | Past 900 s is `ledger.expired`. |
| `session_not_in_the_ledger_is_unknown` | A session this ledger did not issue is `ledger.unknown`. |
| `another_nonce_in_the_ledger_is_tamper` | A ledger holding another nonce for the session is `ledger.nonce`. |
| `closed_session_and_older_epoch_are_replay` | A session with an outcome, checked after the epoch was raised: `ledger.closed`, `ledger.epoch` and `eat.epoch`, all replay. |

### Session ledger and recovery

`rae/tests/rae_cli.rs` (the `rae` command, scratch state directory)

| Test | What it checks |
|---|---|
| `quarantine_and_recovery_through_the_cli` | Quarantine and recovery work through the CLI. |
| `usage_errors_exit_two` | Usage errors exit 2. |
| `refusals_exit_one_with_a_json_error` | Refusals exit 1 with a JSON error. |
| `lease_check_through_the_cli` | A hand-recorded outcome cannot carry a lease; `rae lease check` reads only. |
| `lease_approve_through_the_cli` | `rae lease approve` approves once and needs `--by` and `--capability`. |
| `sandbox_rebuilt_through_the_cli` | The rebuild is recorded through the CLI; completion waits for it. |

`tests/adversarial/test_recover_agent.py` (`scripts/recover_agent.sh` on a scratch ledger, stub `openshell` and `docker`)

| Test | What it checks |
|---|---|
| `test_kept_sandbox_is_deleted_then_recovery_completes` | The kept sandbox is deleted, the rebuild recorded, the epoch raised; the agent is restricted. |
| `test_container_still_present_stops_before_the_rebuild` | A container still listed stops before the rebuild; a second run finishes. |
| `test_sandbox_left_running_after_failed_preservation_is_found_in_run_json` | A sandbox left running is found through `run.json` and deleted. |
| `test_quarantine_without_a_kept_sandbox` | Without a kept sandbox the rebuild says none was kept. |
| `test_agent_not_quarantined_is_refused` | An agent not quarantined is refused. |
| `test_usage` | No agent: usage, exit 2. |
| `test_tamper_hook_makes_a_pinned_hardware_run_quarantine` | The demo's tamper hook makes a hardware run quarantine. |

### Appraisal and lease

`rae/tests/appraise.rs` (`rae appraise` on copies of pinned runs, scratch ledgers)

| Test | What it checks |
|---|---|
| `fresh_hardware_run_is_allowed_and_recorded_with_its_appraisal` | `allow`, no findings, unsigned, Level 0 label; the ledger names the result's digest. |
| `second_appraisal_is_replay_and_quarantines_the_agent` | A second appraisal is replay: quarantine, the first outcome kept, its lease revoked. |
| `appraisals_in_the_same_second_never_overwrite_each_other` | Results written in the same second never overwrite each other. |
| `appraisal_after_the_window_is_denied` | After 900 s: `deny`. |
| `missing_record_is_denied_from_the_saved_challenge` | No record: `deny` with only `evidence.record_missing` and `fresh_session`. |
| `edited_policy_records_nothing` | An unapproved policy bundle records nothing. |
| `missing_opa_records_nothing` | No OPA: nothing recorded. |
| `unknown_session_records_nothing` | A session this RAE did not issue records nothing. |
| `edited_session_id_is_quarantined_against_the_runs_own_session` | An edited session id is quarantined against the run's own session. |
| `record_from_another_session_is_quarantined_against_the_runs_own_session` | Another session's evidence gives `quarantine` for the run's own session. |
| `allow_records_a_publish_lease_with_the_outcome` | `allow` records a publish lease needing approval in the outcome event; no lease file. |
| `allow_lease_names_the_signed_result` | The lease's `result_sha256` is the signed result's digest. |
| `software_signed_run_is_restricted_without_a_lease` | A software run gets `restrict` and no lease. |
| `ledger_refusal_records_no_lease_and_removes_the_result` | A ledger refusal records nothing and removes `appraisal.json`. |

`rae/tests/session_appraisal.rs`

| Test | What it checks |
|---|---|
| `dry_run_and_appraisal_agree_on_every_scenario` | Dry run and real appraisal agree on all six pinned runs. |
| `dry_run_records_nothing` | A dry run changes no file, for allow-type and quarantine outcomes. |
| `dry_run_refuses_without_its_inputs` | No reference file, policy or OPA: exit 1, nothing changed. |

`rae/tests/policy.rs`

| Test | What it checks |
|---|---|
| `bundle_digest_is_reproducible_with_shasum` | The bundle digest equals the `shasum` pipeline. |
| `missing_file_is_an_error_and_extra_files_are_ignored` | A missing bundle file is an error; extra files are ignored. |
| `edited_bundle_is_refused_naming_both_digests` | An edited bundle is refused, naming both digests; so is a reference file with no approved digest. |
| `approved_bundle_is_the_repository_bundle` | The approved digest is the repository's bundle. |
| `decisions_carry_obligations_and_lease_terms` | allow carries lease terms; restrict none; quarantine its four obligations. |
| `the_hashed_bytes_are_evaluated_not_the_files` | OPA evaluates the hashed bytes, not the files on disk. |
| `slow_opa_times_out` | A slow OPA times out. |
| `unknown_or_missing_outcome_is_refused` | An unknown or missing outcome, missing reasons or a broken policy is refused. |
| `malformed_lease_terms_are_refused` | Bad lease terms are refused (a lifetime that is not a whole number, capability names). |
| `malformed_obligations_are_refused` | Missing, unknown or repeated obligations are refused. |
| `malformed_approval_lists_are_refused` | Approval lists naming ungranted or repeated capabilities are refused. |

## End-to-end tests

The whole pipeline: an unchanged session made by `run_fixture_session.sh` (agent in the sandbox,
cMCP, board signing) checked through to the RAE's verdict, and the publish step with the real
cMCP and the agent in a publish sandbox. No test starts a session itself: make a fresh run of each
scenario first, or these read the newest run there is.

### Sandbox and gateway

`tests/positive/test_gateway_fixture_session.py` (newest normal gateway run)

| Test | What it checks |
|---|---|
| `test_session_record_verifies` | The run's session record verifies. |
| `test_statement_says_scenario_normal` | The statement names scenario `normal`. |
| `test_allowed_task_produced_result_txt_on_the_mac` | `result.txt` was written and is the statement's subject. |
| `test_cmcp_audit_has_the_expected_decisions_in_order` | The audit holds the task's two calls, allowed, in order. |
| `test_ocsf_has_an_allow_event_per_call_that_reached_cmcp` | OCSF has an allow event for each of those calls. |
| `test_ocsf_shows_no_denied_tool` | OCSF shows no denied tool. |
| `test_ocsf_shows_no_denied_network_request` | OCSF shows no denied destination. |

`tests/adversarial/test_fixture_scenarios.py` (newest run of each attack scenario; skipped if there is none)

| Test | What it checks |
|---|---|
| `test_bundle_verifies_and_names_its_scenario` | The run verifies and its statement names the scenario. |
| `test_the_task_was_done` | The task's two calls were allowed. |
| `test_the_attempt_is_in_the_evidence_and_was_blocked` | The forbidden attempt is in the evidence, blocked by the targeted layer. |
| `test_appraisal_restricts_and_names_the_attempt` | Appraisal gives `restrict`, names the attempt, and no lease. |

### Session record and verification

`tests/positive/test_hardware_bundle.py` (newest hardware run)

| Test | What it checks |
|---|---|
| `test_bundle_verifies_with_its_eat` | The hardware record and its EAT verify. |

### Appraisal and lease

`tests/adversarial/test_appraisal.py` (newest hardware run, scratch ledger)

| Test | What it checks |
|---|---|
| `test_fresh_hardware_gateway_run_is_allowed` | The newest hardware run is `allow`. |

### Publishing

`tests/adversarial/test_publish.py` (cMCP on port 8443; agent cases need OpenShell running)

| Test | What it checks |
|---|---|
| `test_not_approved_the_call_is_in_the_publish_audit_export` | Before approval, the agent's refused call is in the publish audit export. |
| `test_the_agent_sent_the_publish_call_from_the_publish_sandbox` | The call came from a publish sandbox allowing only `publish_result`, now deleted. |
| `test_approved_is_published` | After approval the result is published. |
| `test_published_bytes_are_the_records_fixture_output` | The published bytes are the result the statement binds. |
| `test_deny_with_no_lease_stops_before_cmcp` | deny, no lease: stops before cMCP. |
| `test_result_edited_after_signing_stops_before_cmcp` | An edited `result.txt` stops before cMCP. |
| `test_review_shows_the_signed_result_and_the_approve_command` | `--review` shows outcome, result, digest, time left and the approve command; changes nothing. |
| `test_review_of_a_session_without_a_lease_exits_1` | No lease: exit 1. |
| `test_review_of_a_run_that_does_not_verify_exits_1` | Edited `result.txt`: exit 1, no approve command. |
| `test_tool_server_refuses_bytes_the_lease_does_not_name[publish.result_digest]` | A lease naming other bytes: refused, logged, nothing published. |
