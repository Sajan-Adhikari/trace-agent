#!/usr/bin/env bash
# Recovery and re-entry demo on the REAL ledger with the ECC608: allow, quarantine, recover, allow again.
# RAISES THE REAL EPOCH. Needs the board and Colima. Logs: evidence/demos/recovery-<time>/.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$REPO_ROOT"

AGENT=gateway-fixture
R=rae/target/release/rae
LOGS="evidence/demos/recovery-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$LOGS"
SUMMARY=()

source scripts/lib/ui.sh
UI_STAGE_N=-1
die() { ui_fail "DEMO FAILED: $*"; ui_detail "logs: $LOGS"; exit 1; }
ok() { ui_detail "ok: $*"; SUMMARY+=("$*"); }

agent_state() { "$R" agent show "$AGENT" | python3 -c 'import json, sys; print(json.load(sys.stdin)["state"])'; }
expect_state() {
  local got
  got="$(agent_state)"
  [[ "$got" == "$1" ]] || die "agent should be $1, it is $got"
  ok "agent $AGENT is $got"
}
epoch() { "$R" epoch show | python3 -c 'import json, sys; print(json.load(sys.stdin)["epoch"])'; }

# run_session LOG [env...]: one runner session; sets RUN (its directory) and OUTCOME (read from the
# ledger, not from the screen; empty if none).
run_session() {
  local log="$LOGS/$1"
  shift
  env "$@" ./scripts/run_fixture_session.sh >"$log" 2>&1
  RUN_EXIT=$?
  RUN="$(sed -n 's/^ *output: *\(runs\/[^ ]*\).*$/\1/p' "$log" | head -n1)"
  OUTCOME=""
  if [[ -n "$RUN" ]]; then
    OUTCOME="$("$R" session show "$(basename "$RUN")" | python3 -c 'import json, sys; print((json.load(sys.stdin).get("outcome") or {}).get("outcome") or "")')"
  fi
  ui_break
  grep -E '^ +(session|outcome|reason|obligations|lease):|^\[[0-9]+\] (Pre-appraisal|Quarantine|Opening)|^(ALLOW|RESTRICT|DENY|QUARANTINE|NOTHING) |FAILED' "$log" \
    | sed 's/^/    | /'
}

ui_stage "Preflight: board, RAE, agent state"
ls /dev/cu.usbmodem* >/dev/null 2>&1 || die "no UNO R4 on USB: the demo signs on hardware"
# The handshake only (no signing): a board that is plugged in but silent would otherwise cost a
# denied session in step 1. A reset or replug brings it back.
.trace_env/bin/python -c 'import sys; sys.path.insert(0, "evidence/signing"); from board import Board; Board().close()' \
  >"$LOGS/preflight-board.log" 2>&1 || die "the board does not answer the trace_signer handshake (reset or replug it): $(tail -n1 "$LOGS/preflight-board.log")"
cargo build --release --quiet --manifest-path rae/Cargo.toml --bin rae || die "cannot build the RAE"
case "$(agent_state)" in
  quarantined|recovery) die "agent $AGENT is already $(agent_state): recover it first (scripts/recover_agent.sh $AGENT)" ;;
esac
EPOCH0="$(epoch)"
ok "board present, agent $(agent_state), epoch $EPOCH0"
ui_ok

ui_stage "Clean hardware run: Restricted -> Authorized (Valid appraisal)"
run_session step1-clean.log
[[ $RUN_EXIT -eq 0 && "$OUTCOME" == "allow" ]] || die "step 1 should be allow (exit $RUN_EXIT, outcome '$OUTCOME'): see $LOGS/step1-clean.log"
RUN1="$RUN"
ok "run $RUN1: allow"
expect_state authorized
ui_ok

ui_stage "Tampered hardware run: Authorized -> Quarantined (Violation or anomaly)"
run_session step2-tampered.log TRACE_PRE_APPRAISAL_HOOK=scripts/demos/tamper_ocsf.sh
[[ $RUN_EXIT -eq 0 && "$OUTCOME" == "quarantine" ]] || die "step 2 should be quarantine (exit $RUN_EXIT, outcome '$OUTCOME')"
RUN2="$RUN"
[[ -f "$RUN2/pre-appraisal-hook.txt" ]] || die "no pre-appraisal-hook.txt in $RUN2"
(cd "$RUN2/preserved" && shasum -a 256 -c SHA256SUMS >/dev/null) || die "$RUN2/preserved/ is missing or does not match SHA256SUMS"
SANDBOX2="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["sandbox"])' "$RUN2/preserved/sandbox.json")"
[[ "$(openshell sandbox get "$SANDBOX2" 2>/dev/null)" =~ Phase:[^$'\n']*Stopped ]] || die "sandbox $SANDBOX2 should be kept and stopped"
ok "run $RUN2: quarantine; preserved/ verified; sandbox $SANDBOX2 kept, stopped"
expect_state quarantined
ui_ok

ui_stage "A plain run while quarantined: refused before any sandbox"
run_session step3-refused.log
[[ $RUN_EXIT -ne 0 && -z "$RUN" ]] || die "step 3 should be refused before a session (exit $RUN_EXIT, run '$RUN')"
grep -q "quarantined" "$LOGS/step3-refused.log" || die "step 3 did not say the agent is quarantined"
ok "refused: no challenge for a quarantined agent"
expect_state quarantined
ui_ok

ui_stage "Recovery: Quarantined -> Recovery (Preserve evidence) -> Restricted (New epoch and clean restart)"
./scripts/recover_agent.sh "$AGENT" >"$LOGS/step4-recovery.log" 2>&1 || die "recovery failed: see $LOGS/step4-recovery.log"
ui_break
grep -E '^\[[0-9]+\] |state: |epoch:|^RESTRICTED' "$LOGS/step4-recovery.log" | sed 's/^/    | /'
grep -q "state: recovery" "$LOGS/step4-recovery.log" || die "the agent never read as recovery"
ok "agent read as recovery while its evidence was preserved"
openshell sandbox get "$SANDBOX2" >/dev/null 2>&1 && die "sandbox $SANDBOX2 still exists"
ok "suspect sandbox $SANDBOX2 deleted"
[[ "$(epoch)" -eq $((EPOCH0 + 1)) ]] || die "the epoch should be $((EPOCH0 + 1)), it is $(epoch)"
ok "epoch $EPOCH0 -> $(epoch)"
expect_state restricted
ui_ok

ui_stage "Step 1's run after recovery: older epoch"
"$R" appraise "$RUN1" --dry-run >"$LOGS/step5-old-run.json" 2>&1
python3 -c 'import json, sys; sys.exit(0 if any(f["check"] == "ledger.epoch" for f in json.load(open(sys.argv[1])).get("findings", [])) else 1)' \
  "$LOGS/step5-old-run.json" || die "rae appraise $RUN1 --dry-run should report ledger.epoch"
ok "rae appraise $RUN1 --dry-run reports ledger.epoch"
ui_ok

ui_stage "Fresh hardware run: Restricted -> Authorized (Fresh appraisal)"
run_session step6-fresh.log
[[ $RUN_EXIT -eq 0 && "$OUTCOME" == "allow" ]] || die "step 6 should be allow (exit $RUN_EXIT, outcome '$OUTCOME')"
ok "run $RUN: allow at epoch $(epoch)"
expect_state authorized
"$R" agent show "$AGENT" | python3 -c '
import json, sys
o = json.load(sys.stdin).get("obligations", [])
print("    obligations: " + ", ".join(f"{x["obligation"]} {x["state"]}" for x in o))
sys.exit(0 if len(o) == 4 and all(x["state"] == "met" for x in o) else 1)' || die "every obligation should be met"
ok "all four obligations met"
ui_ok

ui_verdict passed "recovery demo: ${#SUMMARY[@]} checks met; step logs in $LOGS"
