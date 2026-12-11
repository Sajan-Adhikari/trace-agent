# Open: the RAE's challenge, then the run directory. Sourced by run_fixture_session.sh.

# reads: AGENT PREP_DIR SIGNER SCENARIO; sets: SESSION_ID SANDBOX RUN_DIR UPLOAD
stage_open_session() {
  local CHALLENGE RAE_EXIT RAND
  # The challenge comes before cMCP and the sandbox: a quarantined or recovering agent gets
  # none, so it never runs. The RAE's JSON is kept unchanged as challenge.json.
  ui_stage "Opening the session with the RAE (agent $AGENT)"
  set +e
  CHALLENGE="$("$RAE_BIN" ${RAE_ARGS[@]+"${RAE_ARGS[@]}"} session open --agent "$AGENT" 2>"$PREP_DIR/logs/rae-session-open.stderr.txt")"
  RAE_EXIT=$?
  set -e
  if [[ $RAE_EXIT -ne 0 ]]; then
    ui_fail "the RAE issued no challenge for agent $AGENT (exit $RAE_EXIT): $(printf '%s' "$CHALLENGE" | "$PY" -c 'import json, sys; print(json.load(sys.stdin).get("error"))' 2>/dev/null || printf '%s' "$CHALLENGE")"
    exit 1
  fi
  SESSION_ID="$(printf '%s' "$CHALLENGE" | "$PY" -c 'import json, sys; print(json.load(sys.stdin)["session"])')"
  RAND="${SESSION_ID##*-}"
  SANDBOX="fixture-$RAND"   # OpenShell caps sandbox names at 19 characters
  RUN_DIR="runs/$SESSION_ID"
  mkdir -p "$RUN_DIR"
  printf '%s\n' "$CHALLENGE" >"$RUN_DIR/challenge.json"
  mv "$PREP_DIR/snapshot" "$RUN_DIR/snapshot"
  UPLOAD="$RUN_DIR/snapshot/$UPLOAD_DIR:/sandbox"
  mkdir -p "$RUN_DIR/gateway"
  mv "$PREP_DIR/build-catalog.txt" "$RUN_DIR/gateway/build-catalog.txt"
  mv "$PREP_DIR/pre-session/policy-source.yaml" "$RUN_DIR/policy-source.yaml"
  mv "$PREP_DIR/pre-session/policies" "$RUN_DIR/gateway/policies"
  mv "$PREP_DIR/pre-session/catalog.json" "$RUN_DIR/gateway/catalog.json"
  mv "$PREP_DIR/logs" "$RUN_DIR/logs"
  ui_ok "challenge issued and saved as challenge.json"
  "${PRESENT[@]}" header "$RUN_DIR" "$SIGNER" "$SCENARIO"
}
