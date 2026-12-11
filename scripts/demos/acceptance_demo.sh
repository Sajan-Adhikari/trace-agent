#!/usr/bin/env bash
# The acceptance tests of SRS 8.5 for a live demonstration: each prints the outcome and findings the system gives.
# Copies are appraised with --dry-run in a temporary folder; only uat1, uat3, uat4 and uat6 change the ledger.
set -uo pipefail
cd "$(dirname "$0")/../.."
source scripts/lib/ui.sh

R=rae/target/release/rae
PY=.trace_env/bin/python
SCENARIOS=(uat1 uat2 uat3 uat4 uat5 uat6 uat7)

usage() {
  cat <<'EOF'
usage: scripts/demos/acceptance_demo.sh <test>

  uat1  UC-001 run an approved session: allow and a lease (AT-1; records a session)
  uat2  UC-002 one outcome per session, a lease only for allow, waiting for approval (AT-1, AT-2; read only)
  uat3  UC-003 publish refused before approval, once after it, refused again (AT-5; run within 600 s of uat1)
  uat4  UC-004 forbidden read, tool and destination: restrict (AT-2 to AT-4; records three sessions)
        uat4 read-outside | unregistered-tool | network runs one of them
  uat5  UC-005 changed, replayed, re-signed and unapproved evidence: quarantine (AT-7 to AT-10; dry runs)
  uat6  UC-006 quarantine, recovery, re-entry (AT-6; RAISES THE REAL EPOCH, asks first)
  uat7  UC-007 offline verification: unchanged passes, one changed file is named (ST-003, IT-007; read only)
EOF
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

newest() {
  "$PY" -c 'import sys; sys.path.insert(0, "tests/support"); import runs; print(runs.newest(scenario=sys.argv[1], hardware=True))' "$1" \
    || { ui_fail "no hardware run of '$1': run ./scripts/run_fixture_session.sh first"; exit 1; }
}

lease_of() { "$R" session show "$1" | jq -r '.outcome.evidence.lease.id // empty'; }

show_run() {
  local s; s="$(basename "$1")"
  ui_kv "session" "$s"
  ui_kv "outcome" "$(jq -r .outcome "$1/appraisal.json")"
  jq -r '.reasons[]' "$1/appraisal.json" | while IFS= read -r line; do ui_detail "$line"; done
  local l; l="$(lease_of "$s" || true)"; ui_kv "lease" "${l:-no lease}"
}

# copy_run NAME: a fresh copy of the newest approved run, in TMP; sets COPY.
copy_run() {
  local src; src="$(newest normal)" || exit 1
  COPY="$TMP/$1"
  cp -R "$src" "$COPY"
}

# dry RUN PREFIX [ARGS]: appraise RUN without recording; print the outcome, findings starting with PREFIX first.
dry() {
  local out; out="$("$R" appraise "$1" --dry-run "${@:3}" 2>&1)"
  ui_kv "outcome" "$(jq -r '.outcome // .error' <<<"$out")"
  jq -r --arg k "$2" '(.findings // []) | map(select(.check | startswith($k))) + map(select(.check | startswith($k) | not))
    | .[] | "\(.check) (\(.class))"' <<<"$out" | while IFS= read -r line; do ui_detail "$line"; done
}

uat1() {
  ui_stage "UAT-001: the approved task"
  ./scripts/run_fixture_session.sh
  show_run "$(newest normal)"
}

uat2() {
  local run s lease
  for sc in normal read-outside; do
    run="$(newest "$sc")"; s="$(basename "$run")"
    ui_stage "UAT-002: the outcome of the newest '$sc' session"
    show_run "$run"
    lease="$(lease_of "$s")"
    [[ -n "$lease" ]] && "$R" lease check "$lease" --capability publish_result | jq -r '"valid: \(.valid)", (.findings[]? | "\(.check)")' \
      | while IFS= read -r line; do ui_detail "$line"; done
  done
}

uat3() {
  local s; s="$(basename "$(newest normal)")"
  ui_stage "UAT-003: publish before approval (expect a refusal)"
  ./scripts/publish_result.sh "$s"
  ui_stage "UAT-003: what approving would release"
  ./scripts/publish_result.sh "$s" --review || return 1
  read -rp "Approve the lease yourself with the command above, then press Enter " _
  ui_stage "UAT-003: publish after approval (expect it published)"
  ./scripts/publish_result.sh "$s"
  ui_stage "UAT-003: publish a second time (expect a refusal)"
  ./scripts/publish_result.sh "$s"
}

uat4() {
  for sc in ${1:-read-outside unregistered-tool network}; do
    ui_stage "UAT-004: scenario $sc"
    ./scripts/run_fixture_session.sh --scenario "$sc"
    show_run "$(newest "$sc")"
  done
}

uat5() {
  ui_stage "UAT-005 (AT-8): one entry removed from the audit log"
  copy_run audit
  jq '.entries |= .[1:]' "$COPY/gateway/cmcp-audit.json" >"$TMP/a.json" && mv "$TMP/a.json" "$COPY/gateway/cmcp-audit.json"
  dry "$COPY" session.file

  ui_stage "UAT-005 (AT-9): the judged run appraised again"
  copy_run replay
  dry "$COPY" ledger.

  ui_stage "UAT-005 (AT-10): the record re-signed with a key that is not enrolled"
  copy_run signer
  "$PY" - "$COPY/session-record.trace.json" <<'EOF'
import json, sys
from agentrust_trace import generate_key, sign_record
rec = json.load(open(sys.argv[1])); rec.pop("signature", None)
open(sys.argv[1], "w").write(json.dumps(sign_record(rec, generate_key()), indent=2) + "\n")
EOF
  dry "$COPY" session.record

  ui_stage "UAT-005 (AT-11): reference values for another image, agent, policy, Cedar bundle and tool list"
  copy_run setup
  jq '("sha256:" + "0" * 64) as $z | .image_digest = $z
      | .fixtures.gateway |= with_entries(if .key | test("sha256$|hash$") then .value = $z end)' \
    trust/reference-values.json >"$TMP/reference.json"
  dry "$COPY" refvalue. --reference "$TMP/reference.json"
}

uat6() {
  ui_stage "UAT-006: quarantine, recovery and re-entry on the real ledger"
  read -rp "This quarantines the real agent and raises the real epoch. Type yes to go on: " ok
  [[ "$ok" == yes ]] || { ui_detail "not run"; return 0; }
  scripts/demos/recovery_demo.sh
}

uat7() {
  ui_stage "UAT-007: the newest approved run, unchanged"
  copy_run verify
  rae/target/release/trace-verify "$COPY"
  ui_kv "exit" "$?"
  ui_stage "UAT-007: the same run with its result file changed"
  echo "changed" >>"$COPY/gateway/result.txt"
  rae/target/release/trace-verify "$COPY"
  ui_kv "exit" "$?"
}

case "${1:-}" in
  "" | -h | --help) usage ;;
  *)
    [[ " ${SCENARIOS[*]} " == *" $1 "* ]] || { echo "unknown test: $1"; usage; exit 2; }
    "$@"
    ;;
esac
