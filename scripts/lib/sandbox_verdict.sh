# What happens to a session's sandbox once the appraisal has decided, and the pre-appraisal hook.
# `quarantine` preserves and stops it; any other outcome deletes it unless KEEP_SANDBOX=1.

PRESERVE_FAILED=0

declare -F ui_stage >/dev/null || source "$(dirname "${BASH_SOURCE[0]}")/ui.sh"

# Paths OpenShell injects into every sandbox (supervisor binary, credentials, runtime sockets).
# Listed in changes.txt, never copied into the run: the credentials must not leave.
OPENSHELL_INJECTED='^/(etc/openshell|etc/openshell-tls|opt/openshell|run)(/|$)'

# Returns non-zero, saying why, if anything cannot be read.
preserve_sandbox() {
  local run="$1" sb="$2" out="$1/preserved" container stage p
  container="$(docker ps -a --format '{{.Names}}' | grep -- "--${sb}-" | head -n1)"
  [[ -n "$container" ]] || { echo "preserve: no container for sandbox $sb"; return 1; }
  mkdir -p "$out" || return 1
  out="$(cd "$out" && pwd)"   # absolute: the archive is written from inside a staging directory
  docker inspect "$container" >"$out/docker-inspect.json" || { echo "preserve: docker inspect failed"; return 1; }
  docker diff "$container" >"$out/changes.txt" || { echo "preserve: docker diff failed"; return 1; }
  stage="$(mktemp -d)"
  # Added or changed paths outside OpenShell's own, copied one by one with docker cp. A path with listed
  # paths below it is a directory and is not copied; deleted paths are in changes.txt only.
  local files
  files="$(python3 - "$out/changes.txt" "$OPENSHELL_INJECTED" <<'EOF'
import re, sys
entries = [line.split(" ", 1) for line in open(sys.argv[1]).read().splitlines() if " " in line]
paths = {p for _, p in entries}
injected = re.compile(sys.argv[2])
for kind, p in entries:
    if kind != "D" and not injected.search(p) and not any(q.startswith(p.rstrip("/") + "/") for q in paths):
        print(p)
EOF
)" || { echo "preserve: cannot read changes.txt"; rm -rf "$stage"; return 1; }
  while IFS= read -r p; do
    [[ -n "$p" ]] || continue
    mkdir -p "$stage$(dirname "$p")"
    docker cp "$container:$p" "$stage$p" >/dev/null 2>&1 || { echo "preserve: cannot copy $p"; rm -rf "$stage"; return 1; }
    [[ -d "$stage$p" && ! -L "$stage$p" ]] && rm -rf "$stage$p"
  done <<<"$files"
  find "$stage" -mindepth 1 -type d -empty -delete 2>/dev/null
  find "$stage" -mindepth 1 ! -type f ! -type d -delete 2>/dev/null   # links and specials are listed, not kept
  # COPYFILE_DISABLE / --no-mac-metadata: no AppleDouble ._ entries from macOS tar
  (cd "$stage" && find . -type f | LC_ALL=C sort | COPYFILE_DISABLE=1 tar --no-mac-metadata -cf "$out/changes.tar" -T -) \
    || { echo "preserve: cannot write changes.tar"; rm -rf "$stage"; return 1; }
  rm -rf "$stage"
  python3 - "$out" "$sb" "$container" <<'EOF' || return 1
import json, sys, time
out, sandbox, container = sys.argv[1:]
image = json.load(open(f"{out}/docker-inspect.json"))[0].get("Image")
json.dump({"sandbox": sandbox, "container": container, "image_id": image,
           "preserved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, open(f"{out}/sandbox.json", "w"), indent=2)
EOF
  (cd "$out" && shasum -a 256 sandbox.json docker-inspect.json changes.txt changes.tar >SHA256SUMS) || return 1
}

# `openshell sandbox stop` returns before the sandbox is down.
wait_stopped() {
  local i
  for ((i = 0; i < 60; i++)); do
    # captured, not piped into grep -q: under pipefail (the runner's) grep's early exit makes the
    # pipeline fail with SIGPIPE even when the phase is Stopped
    [[ "$(openshell sandbox get "$1" 2>/dev/null)" =~ Phase:[^$'\n']*Stopped ]] && return 0
    sleep 1
  done
  echo "sandbox $1 did not reach phase Stopped within 60 s"
  return 1
}

finish_sandbox() {
  [[ -n "${SANDBOX:-}" ]] || return 0
  local sb="$SANDBOX"
  SANDBOX=""
  local why
  if [[ "${OUTCOME:-}" == "quarantine" ]]; then
    ui_stage "Quarantine: preserving sandbox $sb into the run's preserved/ and stopping it"
    # preserve_sandbox and wait_stopped say why they failed; captured so it lands under the stage
    if ! why="$(preserve_sandbox "$RUN_DIR" "$sb" 2>&1)"; then
      ui_fail "preservation of sandbox $sb failed ($why): it is left running for recovery"
      PRESERVE_FAILED=1
    elif ! openshell sandbox stop "$sb" >/dev/null 2>&1 || ! why="$(wait_stopped "$sb")"; then
      ui_fail "sandbox $sb was preserved but could not be stopped${why:+ ($why)}: it is left running"
      PRESERVE_FAILED=1
    else
      ui_ok "stopped, not deleted: recovery deletes it (scripts/recover_agent.sh)"
    fi
  elif [[ "${KEEP_SANDBOX:-0}" == "1" ]]; then
    ui_detail "KEEP_SANDBOX=1: leaving sandbox $sb running (delete with: openshell sandbox delete $sb)"
  else
    openshell sandbox delete "$sb" >/dev/null 2>&1 || true
    ui_detail "sandbox $sb deleted (outcome ${OUTCOME:-none}: nothing to preserve)"
  fi
}

# For demonstrations and tests only. A failing hook does not stop the appraisal.
run_pre_appraisal_hook() {
  local hook="${TRACE_PRE_APPRAISAL_HOOK:-}" status digest said line
  [[ -n "$hook" ]] || return 0
  ui_stage "Pre-appraisal hook $(basename "$hook") (TRACE_PRE_APPRAISAL_HOOK; demonstrations and tests only)"
  digest="$(shasum -a 256 "$hook" 2>/dev/null | awk '{print $1}')"
  said="$("$hook" "$RUN_DIR" 2>&1)"
  status=$?
  printf 'hook: %s\nsha256: %s\nexit_status: %s\n' "$hook" "${digest:-unreadable}" "$status" >"$RUN_DIR/pre-appraisal-hook.txt"
  if [[ $status -eq 0 ]]; then ui_ok "recorded in pre-appraisal-hook.txt"; else ui_fail "the hook exited $status; appraising anyway"; fi
  while IFS= read -r line; do [[ -z "$line" ]] || ui_detail "hook: $line"; done <<<"$said"
  return 0
}
