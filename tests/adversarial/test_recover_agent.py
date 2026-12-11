"""scripts/recover_agent.sh: Quarantined -> Recovery -> Restricted, in order, on a scratch ledger.
Runs the real `rae` with stub `openshell` and `docker`; real sandboxes are never touched.
"""
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RAE = ROOT / "rae" / "target" / "release" / "rae"
SCRIPT = ROOT / "scripts" / "recover_agent.sh"
AGENT = "gateway-fixture"
SANDBOX = "fixture-1234abcd"
CONTAINER = f"openshell-default--{SANDBOX}-0000"
FOUR = ["preserve_evidence", "rebuild_sandbox", "raise_epoch", "fresh_session"]

# Deleting marks the sandbox gone; `get` fails once it is; `docker ps -a` lists the container
# until then, or always when STUB_CONTAINER_STAYS=1.
OPENSHELL = r"""#!/usr/bin/env bash
echo "openshell $*" >>"$STUB_LOG"
case "$2" in
  delete) touch "$STUB_DIR/deleted-$3" ;;
  get) [[ -e "$STUB_DIR/deleted-$3" ]] && exit 1 ;;
esac
exit 0
"""
DOCKER = r"""#!/usr/bin/env bash
echo "docker $*" >>"$STUB_LOG"
if [[ "$1" == "ps" ]]; then
  if [[ "${STUB_CONTAINER_STAYS:-0}" == "1" || ! -e "$STUB_DIR/deleted-$STUB_SANDBOX" ]]; then
    echo "$STUB_CONTAINER"
  fi
fi
exit 0
"""


@pytest.fixture
def ctx(tmp_path):
    stub = tmp_path / "bin"
    stub.mkdir()
    for name, text in [("openshell", OPENSHELL), ("docker", DOCKER)]:
        (stub / name).write_text(text)
        (stub / name).chmod(0o755)
    state = tmp_path / "state"
    env = dict(os.environ, PATH=f"{stub}:{os.environ['PATH']}", RAE_STATE_DIR=str(state), STUB_LOG=str(tmp_path / "calls.log"),
               STUB_DIR=str(tmp_path), STUB_SANDBOX=SANDBOX, STUB_CONTAINER=CONTAINER)
    return {"tmp": tmp_path, "state": state, "env": env}


def rae(ctx, *args) -> dict:
    p = subprocess.run([str(RAE), "--state-dir", str(ctx["state"]), *args], capture_output=True, text=True)
    return json.loads(p.stdout or "{}")


def quarantine(ctx, kept: bool = True) -> str:
    """A session quarantined by appraisal, its run holding an EAR and, if kept, preserved/sandbox.json."""
    s = rae(ctx, "session", "open", "--agent", AGENT)["session"]
    run = ctx["tmp"] / "runs" / s
    (run / "preserved").mkdir(parents=True)
    (run / "appraisal.ear.jwt").write_text("ear\n")
    if kept:
        (run / "preserved" / "sandbox.json").write_text(json.dumps({"sandbox": SANDBOX, "container": CONTAINER}))
    evidence = {"appraisal": {"file": str(run / "appraisal.ear.jwt"), "obligations": FOUR}}
    assert rae(ctx, "outcome", "record", "--session", s, "--outcome", "quarantine", "--evidence", json.dumps(evidence))["agent"]["state"] == "quarantined"
    return s


def recover(ctx, **extra):
    return subprocess.run(["bash", str(SCRIPT), AGENT], env=dict(ctx["env"], **extra), capture_output=True, text=True, cwd=ROOT)


def obligations(ctx) -> dict:
    return {o["obligation"]: o["state"] for o in rae(ctx, "agent", "show", AGENT).get("obligations", [])}


def test_kept_sandbox_is_deleted_then_recovery_completes(ctx):
    quarantine(ctx)
    p = recover(ctx)
    assert p.returncode == 0, p.stdout + p.stderr
    log = (ctx["tmp"] / "calls.log").read_text()
    assert f"openshell sandbox delete {SANDBOX}" in log and f"openshell sandbox get {SANDBOX}" in log
    agent = rae(ctx, "agent", "show", AGENT)
    assert agent["state"] == "restricted"
    assert rae(ctx, "epoch", "show")["epoch"] == 2
    assert obligations(ctx) == {"preserve_evidence": "met", "rebuild_sandbox": "met", "raise_epoch": "met", "fresh_session": "open"}
    states = [line.split("state: ")[1] for line in p.stdout.splitlines() if "state: " in line]
    assert states[0] == "recovery" and states[-1] == "restricted", p.stdout
    events = [json.loads(line) for line in (ctx["state"] / "nonce-ledger.jsonl").read_text().splitlines()]
    rebuilt = [e for e in events if e.get("event") == "sandbox_rebuilt"]
    assert len(rebuilt) == 1 and SANDBOX in rebuilt[0]["note"]
    assert "epoch:       2" in p.stdout


def test_container_still_present_stops_before_the_rebuild(ctx):
    quarantine(ctx)
    p = recover(ctx, STUB_CONTAINER_STAYS="1")
    assert p.returncode == 1 and "still exists" in p.stdout, p.stdout
    assert rae(ctx, "agent", "show", AGENT)["state"] == "recovery"
    assert obligations(ctx)["rebuild_sandbox"] == "open"
    assert rae(ctx, "epoch", "show")["epoch"] == 1
    # once the container is gone, running it again continues from recovery and finishes
    p = recover(ctx)
    assert p.returncode == 0 and "already in recovery" in p.stdout, p.stdout
    assert rae(ctx, "epoch", "show")["epoch"] == 2


def test_sandbox_left_running_after_failed_preservation_is_found_in_run_json(ctx):
    s = quarantine(ctx, kept=False)
    (ctx["tmp"] / "runs" / s / "run.json").write_text(json.dumps({"sandbox_name": SANDBOX, "container_name": CONTAINER}))
    p = recover(ctx)
    assert p.returncode == 0, p.stdout + p.stderr
    assert f"openshell sandbox delete {SANDBOX}" in (ctx["tmp"] / "calls.log").read_text()


def test_quarantine_without_a_kept_sandbox(ctx):
    s = quarantine(ctx, kept=False)
    (ctx["tmp"] / "runs" / s / "run.json").write_text(json.dumps({"sandbox_name": "fixture-gone", "container_name": "x"}))
    (ctx["tmp"] / "deleted-fixture-gone").touch()   # deleted after its first outcome
    p = recover(ctx)
    assert p.returncode == 0, p.stdout + p.stderr
    events = [json.loads(line) for line in (ctx["state"] / "nonce-ledger.jsonl").read_text().splitlines()]
    note = next(e["note"] for e in events if e.get("event") == "sandbox_rebuilt")
    assert note.startswith("no sandbox was kept"), note
    assert "openshell sandbox delete" not in (ctx["tmp"] / "calls.log").read_text()


def test_agent_not_quarantined_is_refused(ctx):
    rae(ctx, "session", "open", "--agent", AGENT)
    p = recover(ctx)
    assert p.returncode == 1 and "starts only from quarantined" in p.stdout
    assert rae(ctx, "epoch", "show")["epoch"] == 1


def test_usage(ctx):
    p = subprocess.run(["bash", str(SCRIPT)], env=ctx["env"], capture_output=True, text=True, cwd=ROOT)
    assert p.returncode == 2 and "usage" in p.stdout


def test_tamper_hook_makes_a_pinned_hardware_run_quarantine(tmp_path):
    from rae_case import Case, findings
    from runs import newest
    source = ROOT / "runs" / "20261209T173613Z-2b6a8720"   # pinned hardware normal run (allow)
    if not source.exists():
        source = newest(hardware=True)
    case = Case(tmp_path, source, "tamper-hook")
    subprocess.run(["bash", str(ROOT / "scripts" / "demos" / "tamper_ocsf.sh"), str(case.run)], check=True, capture_output=True)
    code, verdict = case.appraise(60, "--dry-run")
    assert code == 0, verdict
    assert verdict["outcome"] == "quarantine", verdict
    assert "session.file.openshell-ocsf:tamper" in findings(verdict), findings(verdict)
    assert verdict["obligations"] == FOUR
