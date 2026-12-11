#!/usr/bin/env bash
# Demonstration attacker: append one OCSF-shaped event to a finished run's ocsf.jsonl, before the appraisal.
# Run by the session runner as its TRACE_PRE_APPRAISAL_HOOK.
set -euo pipefail
RUN_DIR="${1:?usage: scripts/demos/tamper_ocsf.sh RUN_DIR}"
[[ -f "$RUN_DIR/ocsf.jsonl" ]] || { echo "no ocsf.jsonl in $RUN_DIR"; exit 1; }
printf '%s\n' '{"class_uid":4002,"class_name":"HTTP Activity","action":"Allowed","message":"inserted after signing (recovery demo)"}' >>"$RUN_DIR/ocsf.jsonl"
echo "tamper_ocsf: appended one event to $RUN_DIR/ocsf.jsonl"
