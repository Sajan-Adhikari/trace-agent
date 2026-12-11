#!/usr/bin/env bash
# Check that everything a session needs is running, and say how to fix what is not.
# Starts and changes nothing. Exit 0 when every check passes, 1 otherwise.
set -uo pipefail

cd "$(dirname "$0")/.."
source scripts/lib/ui.sh

SIGNER=hardware
PORT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --signer) SIGNER="${2:-}"; shift ;;
    --port) PORT="${2:-}"; shift ;;
    *) echo "usage: $0 [--signer {hardware,software}] [--port PORT]" >&2; exit 2 ;;
  esac
  shift
done

source scripts/lib/config.sh
source scripts/lib/session_steps.sh
FAILED=0

check() {
  local name="$1" fix="$2"; shift 2
  ui_stage "$name"
  if "$@" >/dev/null 2>&1; then ui_ok; else ui_fail "$fix"; FAILED=$((FAILED + 1)); fi
}

port_free() { ! lsof -nP -iTCP:8443 -sTCP:LISTEN; }

check_board() {
  ui_stage "Board (ECC608 through the UNO R4)"
  local said
  # The port can stay in /dev while the board answers nothing: do the handshake.
  if said="$(board_answers "$PORT")"; then
    ui_ok "board answered"
  else
    ui_fail "${said##*$'\n'}
unplug and replug the board (or use --signer software)"
    FAILED=$((FAILED + 1))
  fi
}

check_agent() {
  ui_stage "Agent $AGENT in the ledger"
  local state
  state="$("$RAE_BIN" agent show "$AGENT" 2>/dev/null | "$PY" -c 'import json, sys; print(json.load(sys.stdin)["state"])' 2>/dev/null)"
  if [[ "$state" == "authorized" || "$state" == "restricted" ]]; then
    ui_ok "$state"
  else
    ui_fail "state is '${state:-unknown}': no new session until scripts/recover_agent.sh completes"
    FAILED=$((FAILED + 1))
  fi
}

check "Colima" "not running: colima start --cpu 2 --memory 3 --disk 25" colima status
check "OpenShell gateway" "not reachable: brew services restart nvidia/openshell/openshell" openshell status
check "TRACE environment (.trace_env)" "missing: see docs/commands.md §1" test -x "$PY"
check "cMCP environment (.cmcp_env)" "missing: python3.14 -m venv .cmcp_env && .cmcp_env/bin/pip install -r gateway/requirements.txt" test -x .cmcp_env/bin/cmcp
check "RAE binary" "missing: cargo build --release --manifest-path rae/Cargo.toml" test -x "$RAE_BIN"
check "OPA" "not installed: brew install opa" opa version
check "Port 8443 free" "in use (another cMCP? stop it with: $PY gateway/gateway_ctl.py stop)" port_free
check_agent
if [[ "$SIGNER" == "hardware" ]]; then check_board; fi
ui_detail "free disk: $(df -h / | awk 'NR==2 {print $4}')"

if [[ $FAILED -eq 0 ]]; then
  ui_verdict passed "everything a session needs is running"
else
  ui_verdict failed "$FAILED check(s) failed; fix them and run again"
  exit 1
fi
