#!/usr/bin/env bash
# Recover a quarantined agent, stopping at the first failure: recover-begin, delete the kept sandboxes,
# sandbox-rebuilt, recover-complete (epoch + 1).
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

source scripts/lib/config.sh
AGENT="${1:-}"
[[ -n "$AGENT" && $# -eq 1 ]] || { echo "usage: scripts/recover_agent.sh AGENT"; exit 2; }

rae() { "$RAE_BIN" ${RAE_ARGS[@]+"${RAE_ARGS[@]}"} "$@"; }
source scripts/lib/ui.sh
fail() { ui_fail "recovery stopped: $*"; show_agent; exit 1; }

show_agent() {
  rae agent show "$AGENT" | python3 -c '
import json, sys
v = json.load(sys.stdin)
print(f"    agent:       {v.get("agent")}  state: {v.get("state")}")
for o in v.get("obligations", []):
    print(f"      {o["obligation"]:<18} {o["state"]}" + (f"  ({o["by"]})" if o["state"] == "met" else ""))
'
}

ui_stage "Reading agent $AGENT from the RAE"
state="$(rae agent show "$AGENT" | python3 -c 'import json, sys; print(json.load(sys.stdin).get("state", ""))')" \
  || fail "the RAE cannot show agent $AGENT"
case "$state" in
  quarantined)
    ui_ok "quarantined"
    ui_stage "Starting recovery: the RAE hashes the quarantined runs' evidence (rae agent recover-begin)"
    rae agent recover-begin "$AGENT" --note "scripts/recover_agent.sh" >/dev/null || fail "recover-begin was refused (see above)"
    ui_ok "preserve_evidence met"
    show_agent ;;
  recovery) ui_ok "already in recovery (an earlier attempt): continuing" ;;
  *) ui_fail "agent $AGENT is $state: recovery starts only from quarantined"; exit 1 ;;
esac

# The suspect sandboxes: preserved/sandbox.json (kept by the runner) or run.json (left running when its
# preservation failed) in each quarantined session's run; only those that still exist are deleted.
KEPT_LIST="$(rae agent show "$AGENT" | python3 -c '
import json, subprocess, sys
from pathlib import Path
rae = sys.argv[1:]
for s in json.load(sys.stdin).get("quarantine_sessions", []):
    out = json.loads(subprocess.run(rae + ["session", "show", s], capture_output=True, text=True).stdout or "{}")
    ear = ((out.get("outcome") or {}).get("evidence") or {}).get("appraisal", {}).get("file")
    run = Path(ear).parent if ear else None
    meta = None
    for f, keys in ((run / "preserved" / "sandbox.json", ("sandbox", "container")) if run else (None, None),
                    (run / "run.json", ("sandbox_name", "container_name")) if run else (None, None)):
        if f and f.is_file():
            m = json.loads(f.read_text())
            if m.get(keys[0]):
                meta = (m[keys[0]], m.get(keys[1]) or "-")
                break
    print(f"{s} {meta[0]} {meta[1]}" if meta else f"{s} - -")
' "$RAE_BIN" ${RAE_ARGS[@]+"${RAE_ARGS[@]}"})" || fail "cannot read the quarantined sessions"

DELETED=""
NOT_KEPT=""
ui_stage "Finding the suspect sandboxes of the quarantined sessions"
ui_ok "$(printf '%s\n' "$KEPT_LIST" | grep -c .) quarantined session(s)"
while read -r session sandbox container; do
  [[ -n "${session:-}" ]] || continue
  if [[ "$sandbox" == "-" ]] || ! openshell sandbox get "$sandbox" >/dev/null 2>&1; then
    NOT_KEPT="${NOT_KEPT:+$NOT_KEPT }$session"   # no sandbox left for this session (e.g. a replayed run's)
    continue
  fi
  ui_stage "Deleting suspect sandbox $sandbox (session $session)"
  openshell sandbox delete "$sandbox" >/dev/null 2>&1 || true
  if openshell sandbox get "$sandbox" >/dev/null 2>&1; then
    fail "sandbox $sandbox still exists after deletion"
  fi
  # captured, not piped into grep -q: under pipefail an early grep exit (SIGPIPE) would hide a match
  if [[ $'\n'"$(docker ps -a --format '{{.Names}}')"$'\n' == *$'\n'"$container"$'\n'* ]]; then
    fail "container $container still exists after deleting sandbox $sandbox"
  fi
  DELETED="${DELETED:+$DELETED }$sandbox"
  ui_ok "checked: no sandbox and no container left"
done <<<"$KEPT_LIST"
[[ -z "$NOT_KEPT" ]] || ui_detail "no sandbox left to delete for: $NOT_KEPT"

if rae agent show "$AGENT" | python3 -c '
import json, sys
v = json.load(sys.stdin)
sys.exit(0 if any(o["obligation"] == "rebuild_sandbox" and o["state"] == "open" for o in v.get("obligations", [])) else 1)'; then
  if [[ -n "$DELETED" ]]; then
    note="deleted $DELETED; checked: no sandbox and no container left; the next session is created from the pinned image"
  else
    note="no sandbox was kept: ${NOT_KEPT:-none}; the next session is created from the pinned image"
  fi
  ui_stage "Recording the rebuild (rae agent sandbox-rebuilt)"
  rae agent sandbox-rebuilt "$AGENT" --note "$note" >/dev/null || fail "sandbox-rebuilt was refused (see above)"
  ui_ok "rebuild_sandbox met (the operator's statement, after the check above)"
  show_agent
fi

ui_stage "Completing recovery: raising the epoch (rae agent recover-complete)"
done_json="$(rae agent recover-complete "$AGENT")" || fail "recover-complete was refused: $done_json"
EPOCH="$(printf '%s' "$done_json" | python3 -c 'import json, sys; print(json.load(sys.stdin)["epoch"])')"
ui_ok "raise_epoch met"
show_agent
ui_kv "epoch" "$EPOCH"
ui_kv "next" "a fresh session at this epoch that receives allow meets fresh_session (./scripts/run_fixture_session.sh)"
ui_verdict restricted "agent $AGENT at epoch $EPOCH: evidence from earlier epochs no longer counts; only a fresh allowed session restores it"
