# Run: cMCP, the sandbox, the agent. Sourced by run_fixture_session.sh.

# reads: RUN_DIR; sets: GATEWAY_STARTED
stage_start_gateway() {
  ui_stage "Starting cMCP (the MCP gateway) on 127.0.0.1:8443"
  GATEWAY_STARTED=1
  ui_quiet "$RUN_DIR/logs/cmcp-start.txt" "$PY" "$GATEWAY_CTL" start --log "$RUN_DIR/gateway/cmcp.log" \
    || { ui_fail "cMCP did not start (its log: $RUN_DIR/gateway/cmcp.log)"; exit 1; }
  ui_ok
}

# reads: SANDBOX RUN_DIR UPLOAD IMAGE_REF POLICY; sets: STARTED_AT
stage_create_sandbox() {
  local DIGEST
  ui_stage "Creating the sandbox $SANDBOX from the pinned image"
  ui_quiet "$RUN_DIR/logs/ocsf-setting.txt" openshell settings set --global --key ocsf_json_enabled --value true --yes \
    || { ui_fail "could not turn on OpenShell's OCSF JSONL export"; exit 1; }
  STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  openshell sandbox create --name "$SANDBOX" --from "$IMAGE_REF" --policy "$RUN_DIR/policy-source.yaml" \
    --upload "$UPLOAD" --detach >"$RUN_DIR/sandbox-create.log" 2>&1 \
    || { ui_fail "OpenShell could not create the sandbox (see $RUN_DIR/sandbox-create.log)"; exit 1; }

  sandbox_ready "$SANDBOX" || { ui_fail "the sandbox never became Ready (180 s)"; exit 1; }
  DIGEST="${IMAGE_REF##*@}"
  ui_ok "ready; image ${DIGEST:0:19}…, policy $(basename "$POLICY")"
}

# reads: SANDBOX SESSION_ID SCENARIO RUN_DIR; sets: FIXTURE_EXIT FINISHED_AT
stage_run_agent() {
  ui_stage "Running the agent (the fixture) in the sandbox"
  set +e
  openshell sandbox exec -n "$SANDBOX" -- "${FIXTURE_CMD[@]}" "$SESSION_ID" "$SCENARIO" </dev/null \
    >"$RUN_DIR/fixture-stdout.txt" 2>"$RUN_DIR/logs/fixture.stderr.txt"
  FIXTURE_EXIT=$?
  set -e
  FINISHED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  ui_ok "the agent exited $FIXTURE_EXIT (not judged: the RAE decides from the evidence)"
  "${PRESENT[@]}" steps "$RUN_DIR"
  [[ ! -s "$RUN_DIR/logs/fixture.stderr.txt" ]] || ui_detail "the agent also wrote to stderr: $RUN_DIR/logs/fixture.stderr.txt"
}
