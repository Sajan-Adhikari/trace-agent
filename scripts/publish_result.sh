#!/usr/bin/env bash
# Publish an appraised session's result: the agent sends one publish_result under its lease (docs/commands.md §8).
# Exit 0 only when the tool's answer and the receipt agree (cMCP 0.7.0 drops isError).
set -euo pipefail
cd "$(dirname "$0")/.."

SESSION="${1:-}"
[[ -n "$SESSION" && "$SESSION" != --* ]] || { echo "usage: $0 <session-id> [--lease <lease-id>] [--run-dir <dir>] [--review]"; exit 2; }
shift
LEASE=""
RUN_DIR="runs/$SESSION"
REVIEW=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --lease) LEASE="${2:-}"; shift 2 ;;
    --run-dir) RUN_DIR="${2:-}"; shift 2 ;;
    --review) REVIEW=1; shift ;;
    *) echo "unknown option $1"; exit 2 ;;
  esac
done

source scripts/lib/config.sh
source scripts/lib/session_steps.sh
# Absolute, and exported: cMCP's tool server inherits them but runs in gateway/.
RAE_BIN="$(cd "$(dirname "$RAE_BIN")" && pwd)/$(basename "$RAE_BIN")"
export RAE_BIN
TRACE_VERIFY="$(dirname "$RAE_BIN")/trace-verify"
if [[ -n "${RAE_STATE_DIR:-}" ]]; then
  RAE_STATE_DIR="$(cd "$RAE_STATE_DIR" && pwd)"
  export RAE_STATE_DIR
  RAE_ARGS=(--state-dir "$RAE_STATE_DIR")
fi
IMAGE_DIGEST="${IMAGE_REF##*@}"
# Where the tool server publishes (tests point it at a scratch folder); absolute, exported.
PUBLISHED_DIR="${PUBLISHED_DIR:-published}"
mkdir -p "$PUBLISHED_DIR"
PUBLISHED_DIR="$(cd "$PUBLISHED_DIR" && pwd)"
export PUBLISHED_DIR
GATEWAY_STARTED=0
SANDBOX=""

# Command output goes to LOGS, moved into the publish folder once it exists (--review writes nothing).
source scripts/lib/ui.sh
LOGS="$(mktemp -d)"
OUT=""
on_exit() {
  local status=$?
  set +e
  [[ $UI_OPEN -eq 0 ]] || ui_fail "stopped here (exit status $status)"
  if [[ -n "$SANDBOX" ]]; then openshell sandbox delete "$SANDBOX" >/dev/null 2>&1 || true; fi
  if [[ "$GATEWAY_STARTED" == "1" ]]; then "$PY" "$GATEWAY_CTL" stop >/dev/null 2>&1 || true; fi
  if [[ -n "$OUT" && -d "$OUT" ]]; then mkdir -p "$OUT/logs" && cp "$LOGS"/* "$OUT/logs/" 2>/dev/null; fi
  rm -rf "$LOGS"
  exit "$status"
}
trap on_exit EXIT
json_field() { "$PY" -c 'import json, sys
v = json.load(sys.stdin)
for k in sys.argv[1].split("."):
    v = v.get(k) if isinstance(v, dict) else None
print("" if v is None else v)' "$1"; }

ui_stage "Finding the lease of session $SESSION (RAE)"
[[ -f "$RUN_DIR/challenge.json" ]] || { ui_fail "no run directory with a challenge at $RUN_DIR"; exit 1; }
[[ -f "$RUN_DIR/gateway/result.txt" ]] || { ui_fail "$RUN_DIR has no gateway/result.txt: only a gateway session can publish"; exit 1; }
SHOWN="$("$RAE_BIN" ${RAE_ARGS[@]+"${RAE_ARGS[@]}"} session show "$SESSION")" || { ui_fail "the RAE does not know session $SESSION: $SHOWN"; exit 1; }
if [[ -z "$LEASE" ]]; then
  LEASE="$(printf '%s' "$SHOWN" | json_field outcome.evidence.lease.id)"
  if [[ -z "$LEASE" ]]; then
    ui_fail "session $SESSION has no lease (outcome: $(printf '%s' "$SHOWN" | json_field outcome.outcome)): nothing to publish"
    exit 1
  fi
fi
CHECKED="$("$RAE_BIN" ${RAE_ARGS[@]+"${RAE_ARGS[@]}"} lease check "$LEASE" --capability publish_result || true)"
ui_ok
ui_kv "lease" "$LEASE  (now: $(printf '%s' "$CHECKED" | "$PY" -c 'import json, sys
v = json.load(sys.stdin)
print("valid" if v.get("valid") else "not valid: " + ", ".join(f["check"] for f in v.get("findings", [])))'))"

ui_stage "Verifying the run's signed session record (trace-verify)"
[[ -f "$RUN_DIR/session-record.trace.json" ]] || { ui_fail "$RUN_DIR has no signed session record: nothing to publish"; exit 1; }
ui_quiet "$LOGS/trace-verify.txt" "$TRACE_VERIFY" "$RUN_DIR" || { ui_fail "the run does not verify: nothing is published"; exit 1; }
ui_ok "the record verifies, and the result.txt it binds is unchanged"

if [[ "$REVIEW" == "1" ]]; then
  ui_stage "Review: what approving lease $LEASE would release"
  set +e
  SAID="$(printf '%s' "$SHOWN" | "$PY" -c 'import datetime, hashlib, json, sys, time
from pathlib import Path
shown, run, lease_id, approve = json.load(sys.stdin), Path(sys.argv[1]), sys.argv[2], sys.argv[3]
leased = (json.loads(sys.argv[4] or "{}").get("lease") or {}).get("result_sha256")  # from rae lease check
outcome = shown.get("outcome") or {}
lease = (outcome.get("evidence") or {}).get("lease") or {}
reasons = ((outcome.get("evidence") or {}).get("appraisal") or {}).get("reasons") or []
data = (run / "gateway" / "result.txt").read_bytes()
subject = json.loads((run / "session-provenance.json").read_text())["subject"]
signed = next(s["digest"]["sha256"] for s in subject if s["name"] == "result")
digest = hashlib.sha256(data).hexdigest()
expires, needs = lease.get("expires_at"), lease.get("needs_approval")
session, agent, decided = shown.get("session"), shown.get("agent"), outcome.get("outcome")
def kv(k, v): print(f"    {k + chr(58):<13} {v}" if len(k) >= 12 else f"    {k + chr(58):<13}{v}")
kv("session", f"{session}  (agent {agent})")
kv("outcome", decided)
for r in reasons:
    kv("reason", r)
if lease.get("id") == lease_id and expires:
    left = int(expires - time.time())
    at = datetime.datetime.fromtimestamp(expires, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    when = f"{left} s left" if left > 0 else "EXPIRED: an approval is refused, nothing can be published"
    kv("lease", f"{lease_id}  needs approval for {needs}; expires {at} ({when})")
else:
    kv("lease", f"{lease_id}  (given with --lease; not the session outcome lease)")
kv("result.txt", f"sha256:{digest}  ({len(data)} bytes; the signed record binds sha256:{signed})")
kv("lease names", f"{leased}  (the only bytes this lease can publish)" if leased
   else "no result: the lease was issued before results were bound, so it cannot publish")
print("    ----- result.txt -----")
sys.stdout.write(data.decode(errors="replace"))  # as it is: the reviewer reads the exact text
print("    ----- end -----")
kv("approve with", approve)
sys.exit(1 if digest != signed else 3 if leased != f"sha256:{signed}" else 0)' "$RUN_DIR" "$LEASE" \
    "$RAE_BIN${RAE_ARGS[*]+ ${RAE_ARGS[*]}} lease approve $LEASE --capability publish_result --by <name>" "$CHECKED")"
  status=$?
  set -e
  case $status in
    0) ui_ok "nothing was changed or published" ;;
    3) ui_fail "the lease names no result, or not the signed one: it cannot publish"; status=1 ;;
    *) ui_fail "result.txt is not the signed result" ;;
  esac
  printf '%s\n' "$SAID"
  exit $status
fi

ui_stage "Checking the gateway and the publish sandbox rule against the approved reference values"
if lsof -nP -iTCP:8443 -sTCP:LISTEN >/dev/null 2>&1; then
  ui_fail "port 8443 is already in use (a session running, or a cMCP left over: $PY $GATEWAY_CTL stop)"
  exit 1
fi
rm -rf gateway/state gateway/workspace
mkdir -p gateway/state gateway/workspace
ui_quiet "$LOGS/build-catalog.txt" "$PY" gateway/build_catalog.py || { ui_fail "could not build the tool catalog"; exit 1; }
ui_quiet "$LOGS/reference-check-gateway.txt" "$PY" evidence/reference_values.py check --fixture gateway --image "$IMAGE_DIGEST" \
  || { ui_fail "the gateway differs from trust/reference-values.json: nothing was started"; exit 1; }
ui_quiet "$LOGS/reference-check-publish.txt" "$PY" evidence/reference_values.py check --fixture gateway-publish --image "$IMAGE_DIGEST" \
  || { ui_fail "the publish sandbox rule differs from trust/reference-values.json: nothing was started"; exit 1; }
[[ -d "$RUN_DIR/snapshot/sandbox/gateway-fixture" ]] || { ui_fail "$RUN_DIR has no snapshot of the fixture: nothing to run"; exit 1; }
# The publish sandbox runs the run's own fixture, the code that was appraised. Whether it has a
# publish mode is read from the source, never by running it.
grep -q '^def publish(' "$RUN_DIR/snapshot/sandbox/gateway-fixture/fixture.py" \
  || { ui_fail "the run's fixture has no publish mode: the agent cannot publish it"; exit 1; }
cp "$RUN_DIR/gateway/result.txt" gateway/workspace/result.txt
OUT="$RUN_DIR/publish/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
ui_ok "match; publish evidence goes to $OUT"

ui_stage "Starting cMCP (the MCP gateway) on 127.0.0.1:8443"
GATEWAY_STARTED=1
ui_quiet "$LOGS/cmcp-start.txt" "$PY" "$GATEWAY_CTL" start --log "$OUT/cmcp.log" || { ui_fail "cMCP did not start (its log: $OUT/cmcp.log)"; exit 1; }
ui_ok

# OpenShell caps sandbox names at 19 characters.
SANDBOX="publish-$(openssl rand -hex 4)"
ui_stage "Creating the publish sandbox $SANDBOX (pinned image, $(basename "$PUBLISH_POLICY"): publish_result only)"
openshell sandbox create --name "$SANDBOX" --from "$IMAGE_REF" --policy "$PUBLISH_POLICY" \
  --upload "$RUN_DIR/snapshot/sandbox/gateway-fixture:/sandbox" --detach >"$OUT/sandbox-create.log" 2>&1 \
  || { ui_fail "the publish sandbox could not be created (see $OUT/sandbox-create.log)"; exit 1; }
sandbox_ready "$SANDBOX" \
  || { ui_fail "the publish sandbox never became Ready: nothing is published"; exit 1; }
ui_ok "ready; runs the run's own fixture snapshot"

ui_stage "The agent publishes (fixture publish mode, workflow gateway-publish)"
set +e
openshell sandbox exec -n "$SANDBOX" -- "${FIXTURE_CMD[@]}" "$SESSION-publish" publish "$LEASE" </dev/null \
  >"$OUT/fixture-stdout.txt" 2>"$LOGS/fixture.stderr.txt"
FIXTURE_EXIT=$?
set -e
openshell policy get "$SANDBOX" --full >"$OUT/effective-policy.txt" 2>&1 || true
openshell sandbox delete "$SANDBOX" >/dev/null 2>&1 || true
SANDBOX=""
ui_ok "the agent exited $FIXTURE_EXIT; sandbox deleted"

"$PY" - "$LEASE" "$SESSION" "$OUT" "$RUN_DIR/gateway/result.txt" "$FIXTURE_EXIT" <<'EOF'
import hashlib, json, os, sys
from pathlib import Path
lease_id, session, out, result, fixture_exit = sys.argv[1:6]
out = Path(out)
lines = (out / "fixture-stdout.txt").read_text(errors="replace").splitlines()
line = next((l for l in lines if "publish_result" in l and "->" in l), "")
_, _, after = line.partition("-> ")
text = after.removeprefix("reply: ") if after.startswith("reply: ") else None
digest = "sha256:" + hashlib.sha256(Path(result).read_bytes()).hexdigest()
receipt_path = Path(os.environ["PUBLISHED_DIR"]) / session / "publication.json"
receipt = json.loads(receipt_path.read_text()) if receipt_path.exists() else None
published = bool(text and text.startswith(f"published {session}/") and receipt
                 and receipt.get("lease") == lease_id and receipt.get("sha256") == digest
                 and receipt.get("lease_result_sha256") == digest)  # the run's result.txt verified as the signed one
(out / "publish.json").write_text(json.dumps({
    "session": session, "lease": lease_id, "caller": "agent (fixture publish mode, publish sandbox)",
    "fixture_exit": int(fixture_exit), "fixture_line": line, "tool_text": text, "result_sha256": digest,
    "published": published, "receipt": str(receipt_path) if published else None}, indent=2) + "\n")
print(f"    {'tool:':<13}{text if text is not None else (after or 'no reply line from the fixture')[:300]}")
print(f"    {'published:':<13}{'yes, ' + str(receipt_path.parent) if published else 'no'}")
EOF

ui_stage "Collecting the publish evidence (cMCP claim and audit export)"
# No tool call reached cMCP (the sandbox could not reach it): nothing to collect, and nothing published.
ui_quiet "$LOGS/cmcp-collect.txt" "$PY" "$GATEWAY_CTL" collect --out "$OUT" \
  || ui_detail "warning: no cMCP session with a tool call to collect"
ui_quiet "$LOGS/cmcp-stop.txt" "$PY" "$GATEWAY_CTL" stop
GATEWAY_STARTED=0
ui_ok
ui_kv "evidence" "$OUT (cMCP claim and audit export, fixture output, effective policy, publish.json; not signed)"
if "$PY" -c 'import json, sys; sys.exit(0 if json.load(open(sys.argv[1]))["published"] else 1)' "$OUT/publish.json"; then
  ui_verdict published "$PUBLISHED_DIR/$SESSION"
else
  ui_verdict "not published" "$("$PY" -c 'import json, sys; print(json.load(open(sys.argv[1]))["tool_text"] or "no reply from the tool")' "$OUT/publish.json")"
  exit 1
fi
