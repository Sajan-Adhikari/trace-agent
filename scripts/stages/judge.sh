# Judge: the RAE's appraisal and the verdict line. Sourced by run_fixture_session.sh.

# Sets APPRAISE_EXIT and APPRAISAL. APPRAISED is set first: a second appraisal of the same
# run is a replay and would quarantine the agent.
appraise_run() {
  APPRAISED=1
  ui_stage "Appraising the session (RAE, approved policy through OPA)"
  APPRAISAL="$("$RAE_BIN" ${RAE_ARGS[@]+"${RAE_ARGS[@]}"} appraise "$RUN_DIR" 2>"$RUN_DIR/logs/rae-appraise.stderr.txt")"
  APPRAISE_EXIT=$?
  if [[ $APPRAISE_EXIT -eq 0 ]]; then
    OUTCOME="$(printf '%s' "$APPRAISAL" | "$PY" -c 'import json, sys; print(json.load(sys.stdin).get("outcome", ""))' 2>/dev/null || true)"
    ui_ok "outcome recorded in the ledger"
  else
    ui_fail "the RAE recorded nothing (exit $APPRAISE_EXIT)"
  fi
  printf '%s' "$APPRAISAL" | "${PRESENT[@]}" appraisal "$RUN_DIR" \
    || ui_detail "the RAE's answer could not be read: ${APPRAISAL:-(empty; see $RUN_DIR/logs/rae-appraise.stderr.txt)}"
}

print_verdict() {
  [[ -n "$APPRAISAL" ]] || return 0
  local line
  line="$(printf '%s' "$APPRAISAL" | "${PRESENT[@]}" verdict 2>/dev/null)" || return 0
  ui_verdict "${line%%$'\t'*}" "${line#*$'\t'}"
}
