# Sign: build the session record and sign it. Sourced by run_fixture_session.sh.

# reads: SIGNER RUN_DIR COLLECT_ARGS; sets: COLLECT_EXIT
stage_sign() {
  local SIGNED_BY
  if [[ "$SIGNER" == "software" ]]; then SIGNED_BY="the software key"; else SIGNED_BY="the ECC608"; fi
  ui_stage "Building the session record and signing it with $SIGNED_BY"
  set +e
  ui_quiet "$RUN_DIR/logs/session-record-build.txt" "$PY" evidence/session_record/build.py "$RUN_DIR" ${COLLECT_ARGS[@]+"${COLLECT_ARGS[@]}"}
  COLLECT_EXIT=$?
  if [[ $COLLECT_EXIT -eq 0 ]]; then
    # Reported from the files written, not from what the builder printed. A hardware run that
    # cannot sign writes nothing (no fallback), so a record here was signed by $SIGNED_BY.
    ui_ok
    ui_kv "record" "session-record.trace.json + session-provenance.json, signed by $SIGNED_BY"
    if [[ -f "$RUN_DIR/session-record.eat.cbor" ]]; then
      ui_kv "device EAT" "session-record.eat.cbor, made and signed on the board"
    elif [[ "$SIGNER" == "software" ]]; then
      ui_kv "device EAT" "none (software signer)"
    else
      ui_kv "device EAT" "missing (the RAE judges it)"
    fi
    run_pre_appraisal_hook
  else
    ui_fail "no session record was made; the RAE appraises the session anyway"
  fi
}
