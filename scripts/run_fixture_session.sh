#!/usr/bin/env bash
# AI-assisted: written with Claude Code (Final Report, Appendix I, Table I.1 row 14).
# Run one fixture session end to end, outside the sandbox, and collect its evidence in runs/<session-id>/.
# Usage: ./scripts/run_fixture_session.sh [--scenario NAME] [--signer {hardware,software}] [--port PORT]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"
source scripts/lib/config.sh
source scripts/lib/session_steps.sh
# Noisy output goes to the run's logs/, which the signed record does not bind.
source scripts/lib/ui.sh
source scripts/lib/sandbox_verdict.sh
for stage in check open run collect sign judge; do source "scripts/stages/$stage.sh"; done

UPLOAD_DIR="sandbox/gateway-fixture"
FIXTURE=gateway   # the only fixture; the name the reference values and run.json use
PRESENT=("$PY" scripts/lib/present.py)

# The session's variables, and the stage that sets each.
SIGNER="" PORT="" SCENARIO="" COLLECT_ARGS=()   # stage_options
SESSION_ID="" SANDBOX="" RUN_DIR="" UPLOAD=""   # stage_open_session
GATEWAY_STARTED=0                               # stage_start_gateway
STARTED_AT=""                                   # stage_create_sandbox
FIXTURE_EXIT="" FINISHED_AT=""                  # stage_run_agent
COLLECT_EXIT=""                                 # stage_sign
APPRAISED=0   # set before `rae appraise` starts: a run is appraised at most once
OUTCOME=""    # the outcome this run's appraisal recorded, if any (decides the sandbox's fate)
APPRAISAL=""  # the RAE's answer to `rae appraise`, for the summary and the verdict line
APPRAISE_EXIT=""

stop_gateway() {
  # Never leave behind a cMCP this run started, and never stop one it did not start.
  if [[ "${GATEWAY_STARTED:-0}" == "1" ]]; then
    "$PY" "$GATEWAY_CTL" stop >/dev/null 2>&1 || true
  fi
  rm -rf "$PREP_DIR"
  GATEWAY_STARTED=0
}

# On every exit: clean up, and have the RAE deny a session that stopped before collection,
# inside the 900 s window rather than letting it lapse. Such a run never exits 0.
on_exit() {
  local status=$?
  set +e
  [[ $UI_OPEN -eq 0 ]] || ui_fail "stopped here (exit status $status)"
  stop_gateway
  if [[ "$APPRAISED" == "0" && -n "$RUN_DIR" && -f "$RUN_DIR/challenge.json" ]]; then
    ui_detail "the run stopped before collection; the RAE appraises session $SESSION_ID anyway"
    appraise_run
    [[ $status -ne 0 ]] || status=1
  fi
  finish_sandbox
  print_verdict
  [[ $PRESERVE_FAILED -eq 0 || $status -ne 0 ]] || status=1
  exit "$status"
}

stage_options "$@"
PREP_DIR="$(mktemp -d)"   # catalog build output and snapshot, moved into the run directory once it exists
mkdir -p "$PREP_DIR/logs"   # moved into the run as logs/ once the run directory exists
trap on_exit EXIT

# Each stage is called as a plain statement: inside `if` or `||`, set -e would not apply in it.
stage_preflight
stage_prepare_gateway
stage_reference_check
stage_open_session
UI_CLOCK=$SECONDS
stage_start_gateway
stage_create_sandbox
stage_run_agent
stage_collect
stage_sign

# Appraise every opened session, also when collection failed (no record: denied).
appraise_run
finish_sandbox
set -e
if [[ $COLLECT_EXIT -ne 0 || $APPRAISE_EXIT -ne 0 || $PRESERVE_FAILED -ne 0 ]]; then
  exit 1
fi
