# Collect: the evidence, read from outside the sandbox. Sourced by run_fixture_session.sh.

# reads: SANDBOX RUN_DIR SESSION_ID STARTED_AT FINISHED_AT FIXTURE_EXIT; sets: nothing
stage_collect() {
  local CONTAINER IMAGE_ID
  ui_stage "Collecting evidence from outside the sandbox"
  # Let the supervisor flush its final events before reading the log.
  sleep 12
  openshell policy get "$SANDBOX" --full >"$RUN_DIR/effective-policy.txt"

  CONTAINER="$(docker ps --format '{{.Names}}' | grep -- "--${SANDBOX}-" | head -n1)"
  [[ -n "$CONTAINER" ]] || { ui_fail "could not find the sandbox container"; exit 1; }
  docker exec "$CONTAINER" sh -c 'cat /var/log/openshell-ocsf.*.log' >"$RUN_DIR/ocsf.jsonl"
  docker exec "$CONTAINER" sh -c 'cat /var/log/openshell.*.log' >"$RUN_DIR/openshell-shorthand.log"
  IMAGE_ID="$(docker inspect "$CONTAINER" --format '{{.Image}}')"

  # cMCP's claim, audit export and result.txt. Not fatal here: if anything is missing, the
  # builder refuses to build a record and names what is missing.
  ui_quiet "$RUN_DIR/logs/cmcp-collect.txt" "$PY" "$GATEWAY_CTL" collect --out "$RUN_DIR/gateway" \
    || ui_detail "warning: cMCP's session could not be collected"
  cp gateway/workspace/result.txt "$RUN_DIR/gateway/result.txt" 2>/dev/null || ui_detail "warning: no result.txt in gateway/workspace"
  ui_quiet "$RUN_DIR/logs/cmcp-stop.txt" "$PY" "$GATEWAY_CTL" stop

  python3 - "$RUN_DIR/run.json" <<EOF
import json, sys
json.dump({
    "session_id": "$SESSION_ID",
    "sandbox_name": "$SANDBOX",
    "container_name": "$CONTAINER",
    "image_ref": "$IMAGE_REF",
    "image_id": "$IMAGE_ID",
    "policy_path": "$POLICY",
    "openshell_version": "$(openshell --version | awk '{print $2}')",
    "started_at": "$STARTED_AT",
    "finished_at": "$FINISHED_AT",
    "fixture": "$FIXTURE",
    "scenario": "$SCENARIO",
    "fixture_exit_code": $FIXTURE_EXIT,
}, open(sys.argv[1], "w"), indent=2)
EOF

  stop_gateway   # the sandbox stays until the verdict; the EXIT trap appraises the run if anything below stops the script
  ui_ok "OCSF log ($(wc -l <"$RUN_DIR/ocsf.jsonl" | tr -d ' ') events), effective policy, cMCP claim and audit, result.txt"
}
