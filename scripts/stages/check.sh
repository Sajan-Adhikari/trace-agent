# Check: everything that must hold before a session is opened. Sourced by run_fixture_session.sh.

# reads: the command line; sets: SIGNER PORT SCENARIO COLLECT_ARGS
stage_options() {
  ui_stage "Checking the scenario and the signer"
  SIGNER=hardware
  PORT=""
  SCENARIO=normal
  local ARGS=("$@") i SCENARIOS BOARD_SAID
  COLLECT_ARGS=()   # passed on to the session-record builder (everything but --scenario)
  for ((i = 0; i < ${#ARGS[@]}; i++)); do
    case "${ARGS[i]}" in
      --fixture | --fixture=*)
        ui_fail "--fixture is not an option: every session is the gateway fixture"
        exit 1 ;;
      --scenario) SCENARIO="${ARGS[i+1]:-}"; i=$((i + 1)); continue ;;
      --scenario=*) SCENARIO="${ARGS[i]#--scenario=}"; continue ;;
      --signer) SIGNER="${ARGS[i+1]:-}" ;;
      --signer=*) SIGNER="${ARGS[i]#--signer=}" ;;
      --port) PORT="${ARGS[i+1]:-}" ;;
      --port=*) PORT="${ARGS[i]#--port=}" ;;
    esac
    COLLECT_ARGS+=("${ARGS[i]}")
  done
  # The scenario names are the keys of the fixture's SCENARIOS dict, read from its source: the agent's
  # script never runs on the host.
  SCENARIOS="$(python3 -I -c 'import ast, sys
for n in ast.parse(open(sys.argv[1]).read()).body:
    if isinstance(n, ast.Assign) and [getattr(t, "id", None) for t in n.targets] == ["SCENARIOS"] and isinstance(n.value, ast.Dict):
        print("\n".join(ast.literal_eval(k) for k in n.value.keys))
        break
else:
    sys.exit(f"{sys.argv[1]} has no module-level SCENARIOS dict")' sandbox/gateway-fixture/fixture.py)" \
    || { ui_fail "could not read the scenario names from the fixture"; exit 1; }
  if ! grep -qxF -- "$SCENARIO" <<<"$SCENARIOS"; then
    ui_fail "unknown scenario '$SCENARIO'; scenarios: $(paste -sd, - <<<"$SCENARIOS" | sed 's/,/, /g')"
    exit 1
  fi
  # Fail before the sandbox run if no board is plugged in; the builder still checks its keys.
  if [[ "$SIGNER" == "hardware" ]]; then
    if [[ -n "$PORT" ]]; then
      [[ -e "$PORT" ]] || { ui_fail "hardware signer unavailable: $PORT does not exist; is the board plugged in? (--signer software signs with the software key instead)"; exit 1; }
    elif ! compgen -G '/dev/cu.usbmodem*' >/dev/null; then
      ui_fail "hardware signer unavailable: no UNO R4 found (no /dev/cu.usbmodem* port); is the board plugged in? (--signer software signs with the software key instead)"
      exit 1
    fi
    # The port can stay in /dev after the Mac sleeps while the board answers nothing: do the board
    # client's handshake so a silent board stops the run here, not after the sandbox has run.
    if ! BOARD_SAID="$(board_answers "$PORT")"; then
      ui_fail "hardware signer unavailable: ${BOARD_SAID##*$'\n'}
unplug and replug the board, then run again (--signer software signs with the software key instead)"
      exit 1
    fi
    ui_ok "scenario $SCENARIO; signer: ECC608 through the UNO R4 ($(compgen -G "${PORT:-/dev/cu.usbmodem*}" | head -n1)), board answered"
  elif [[ "$SIGNER" == "software" ]]; then
    ui_ok "scenario $SCENARIO; signer: software key (not the ECC608)"
  else
    ui_ok "scenario $SCENARIO; signer: $SIGNER (the session-record builder checks it)"
  fi
}

# reads: RAE_BIN PREP_DIR FIXTURE; sets: nothing
stage_preflight() {
  ui_stage "Preflight (Colima, OpenShell, RAE, cMCP)"
  colima status >/dev/null 2>&1 || { ui_fail "Colima is not running (colima start --cpu 2 --memory 3 --disk 25)"; exit 1; }
  openshell status >/dev/null 2>&1 || { ui_fail "OpenShell gateway not reachable (brew services restart nvidia/openshell/openshell)"; exit 1; }
  if [[ "$RAE_BIN" == "rae/target/release/rae" ]]; then
    # a no-op when up to date; never run a stale RAE after a change under rae/
    ui_quiet "$PREP_DIR/logs/rae-build.txt" cargo build --release --quiet --manifest-path rae/Cargo.toml --bin rae \
      || { ui_fail "could not build the RAE (rae/)"; exit 1; }
  fi
  [[ -x "$RAE_BIN" ]] || { ui_fail "RAE binary $RAE_BIN is missing (cargo build --release --manifest-path rae/Cargo.toml)"; exit 1; }
  # The files the session uploads or serves, copied once; uploaded and hashed from snapshot/.
  ui_quiet "$PREP_DIR/logs/snapshot.txt" "$PY" evidence/reference_values.py snapshot --fixture "$FIXTURE" --out "$PREP_DIR/snapshot" \
    || { ui_fail "could not snapshot the fixture and its input"; exit 1; }
  [[ -x .cmcp_env/bin/cmcp ]] || {
    ui_fail "cMCP environment missing: python3.14 -m venv .cmcp_env && .cmcp_env/bin/pip install -r gateway/requirements.txt"
    exit 1
  }
  if lsof -nP -iTCP:8443 -sTCP:LISTEN >/dev/null 2>&1; then
    ui_fail "port 8443 is already in use (another cMCP? stop it with: $PY $GATEWAY_CTL stop)"
    exit 1
  fi
  ui_ok
}

# reads: PREP_DIR POLICY; sets: nothing
stage_prepare_gateway() {
  ui_stage "Preparing the cMCP gateway (catalog, workspace, state)"
  rm -rf gateway/state gateway/workspace   # fixed paths, rebuilt every session
  mkdir -p gateway/state gateway/workspace
  cp "$PREP_DIR/snapshot/gateway/input.txt" gateway/workspace/input.txt
  "$PY" gateway/build_catalog.py >"$PREP_DIR/build-catalog.txt"
  ui_ok

  # Copied before the check and before cMCP and the sandbox start: the run keeps pre-session bytes.
  mkdir -p "$PREP_DIR/pre-session"
  cp "$POLICY" "$PREP_DIR/pre-session/policy-source.yaml"
  cp -R gateway/cedar_policy_bundle "$PREP_DIR/pre-session/policies"
  cp gateway/state/catalog.json "$PREP_DIR/pre-session/catalog.json"
}

# reads: PREP_DIR POLICY FIXTURE IMAGE_REF; sets: nothing
stage_reference_check() {
  # Stop before cMCP and any sandbox if a reference value differs. No override: approve instead.
  ui_stage "Checking against the approved reference values"
  ui_quiet "$PREP_DIR/logs/reference-check.txt" "$PY" evidence/reference_values.py check --fixture "$FIXTURE" --image "${IMAGE_REF##*@}" \
    || { ui_fail "this session differs from trust/reference-values.json: nothing was started"; exit 1; }
  # The check read the live files: they must still be the copies the run will keep.
  cmp -s "$POLICY" "$PREP_DIR/pre-session/policy-source.yaml" \
    && diff -r -q gateway/cedar_policy_bundle "$PREP_DIR/pre-session/policies" >/dev/null \
    && cmp -s gateway/state/catalog.json "$PREP_DIR/pre-session/catalog.json" \
    || { ui_fail "the sandbox policy, Cedar bundle or catalog changed while it was checked"; exit 1; }
  ui_ok "image, sandbox policy, fixture script, catalog, tool server, Cedar and OPA bundles match"
}
