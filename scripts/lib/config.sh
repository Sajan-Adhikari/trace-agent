# Settings the session scripts share. Sourced from the repository root.

# Pinned sandbox image; reference_values.py reads this line. Change it deliberately.
IMAGE_REF="ghcr.io/nvidia/openshell-community/sandboxes/base@sha256:aeef1c63f00e2913ea002ccb3aaf925f338b5c5d70e63576f0d95c16a138044e"
POLICY="sandbox/openshell-policy/gateway-fixture.yaml"
PUBLISH_POLICY="sandbox/openshell-policy/gateway-publish.yaml"
# /usr/bin/python3.12: the only program the sandbox policies let reach cMCP.
FIXTURE_CMD=(/usr/bin/python3.12 /sandbox/gateway-fixture/fixture.py)
PY=.trace_env/bin/python
GATEWAY_CTL=gateway/gateway_ctl.py
AGENT="gateway-fixture"

# RAE_STATE_DIR points the RAE at another ledger (tests).
RAE_BIN="${RAE_BIN:-rae/target/release/rae}"
RAE_ARGS=()
if [[ -n "${RAE_STATE_DIR:-}" ]]; then RAE_ARGS=(--state-dir "$RAE_STATE_DIR"); fi
