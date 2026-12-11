"""The sandbox after the verdict, and the pre-appraisal hook (scripts/lib/sandbox_verdict.sh).
The functions are sourced in bash with stub `openshell` and `docker` on PATH: no sandbox, Docker or RAE.
"""
import hashlib
import json
import os
import subprocess
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "scripts" / "lib" / "sandbox_verdict.sh"
SANDBOX = "fixture-1234abcd"
CONTAINER = f"openshell-default--{SANDBOX}-0000"

# `docker diff` of a normal session, as the real container answered (shortened).
DIFF = """C /etc
A /etc/openshell/auth/sandbox.jwt
A /etc/openshell/tls/client/tls.key
A /etc/openshell-tls/ca-bundle.pem
A /opt/openshell/bin/openshell-sandbox
C /sandbox
A /sandbox/gateway-fixture
A /sandbox/gateway-fixture/fixture.py
A /run/openshell/ssh.sock
C /var/log
A /var/log/openshell-ocsf.2026-11-01.log
A /empty-dir
D /tmp/gone
"""
# What `docker cp` finds in the container: regular files; /sandbox/gateway-fixture is a directory.
FILES = {
    "/etc/openshell/auth/sandbox.jwt": "SECRET-TOKEN",
    "/etc/openshell/tls/client/tls.key": "SECRET-KEY",
    "/etc/openshell-tls/ca-bundle.pem": "ca",
    "/opt/openshell/bin/openshell-sandbox": "binary",
    "/sandbox/gateway-fixture/fixture.py": "print('fixture')\n",
    "/var/log/openshell-ocsf.2026-11-01.log": '{"class_uid": 4002}\n',
}

DOCKER = r"""#!/usr/bin/env python3
import json, os, shutil, sys
calls = os.environ["STUB_LOG"]
open(calls, "a").write("docker " + " ".join(sys.argv[1:]) + "\n")
mode = os.environ.get("STUB_DOCKER", "ok")
files = json.loads(os.environ["STUB_FILES"])
cmd = sys.argv[1]
if cmd == "ps":
    if mode != "no-container":
        print(os.environ["STUB_CONTAINER"])
elif cmd == "inspect":
    if mode == "inspect-fails":
        sys.exit(1)
    print(json.dumps([{"Name": os.environ["STUB_CONTAINER"], "Image": "sha256:" + "ab" * 32}]))
elif cmd == "diff":
    sys.stdout.write(os.environ["STUB_DIFF"])
elif cmd == "cp":
    src, dst = sys.argv[2].split(":", 1)[1], sys.argv[3]
    if src in files:
        open(dst, "w").write(files[src])
    elif any(f.startswith(src + "/") for f in files) or src in ("/etc", "/var/log", "/empty-dir"):
        # a directory: docker cp copies the whole tree, here with a file the session did not change
        os.makedirs(dst, exist_ok=True)
        open(os.path.join(dst, "unchanged-by-the-session"), "w").write("x")
    else:
        sys.exit(1)
"""

OPENSHELL = r"""#!/usr/bin/env bash
echo "openshell $*" >>"$STUB_LOG"
[[ "${STUB_OPENSHELL:-ok}" == "stop-fails" && "$2" == "stop" ]] && exit 1
if [[ "$2" == "get" ]]; then
  # like the real one: phase Stopped only after the stop has taken effect
  [[ "$(grep -c "sandbox stop" "$STUB_LOG")" -gt 0 ]] && printf '  \033[2mPhase:\033[0m Stopped\n' || printf '  Phase: Ready\n'
fi
exit 0
"""


@pytest.fixture
def env(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, text in [("docker", DOCKER), ("openshell", OPENSHELL)]:
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    run = tmp_path / "run"
    run.mkdir()
    e = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", STUB_LOG=str(tmp_path / "calls.log"),
             STUB_CONTAINER=CONTAINER, STUB_DIFF=DIFF, STUB_FILES=json.dumps(FILES))
    e.pop("KEEP_SANDBOX", None)
    e.pop("TRACE_PRE_APPRAISAL_HOOK", None)
    return {"env": e, "run": run, "log": tmp_path / "calls.log", "tmp": tmp_path}


def finish(ctx, outcome, **extra):
    """Source the library and apply the verdict; returns (stdout, PRESERVE_FAILED, SANDBOX afterwards)."""
    script = (f'set -o pipefail; source "{LIB}"; SANDBOX={SANDBOX}; RUN_DIR="{ctx["run"]}"; OUTCOME="{outcome}"; finish_sandbox; '
              'echo "PRESERVE_FAILED=$PRESERVE_FAILED SANDBOX=[$SANDBOX]"')
    p = subprocess.run(["bash", "-c", script], env=dict(ctx["env"], **extra), capture_output=True, text=True, cwd=ROOT)
    assert p.returncode == 0, p.stderr
    last = p.stdout.strip().splitlines()[-1]
    return p.stdout, last.split()[0].split("=")[1], last.split()[1]


def calls(ctx):
    return ctx["log"].read_text().splitlines() if ctx["log"].exists() else []


@pytest.mark.parametrize("outcome", ["allow", "restrict", "deny", ""])
def test_other_outcomes_delete_the_sandbox(env, outcome):
    _, failed, after = finish(env, outcome)
    assert calls(env) == [f"openshell sandbox delete {SANDBOX}"]
    assert (failed, after) == ("0", "SANDBOX=[]")
    assert not (env["run"] / "preserved").exists()


def test_keep_sandbox_still_keeps_it(env):
    out, _, _ = finish(env, "allow", KEEP_SANDBOX="1")
    assert calls(env) == [] and "KEEP_SANDBOX=1" in out


def test_quarantine_preserves_and_stops(env):
    out, failed, _ = finish(env, "quarantine")
    assert failed == "0", out
    log = calls(env)
    assert f"openshell sandbox stop {SANDBOX}" in log
    assert log.index(f"openshell sandbox stop {SANDBOX}") < log.index(f"openshell sandbox get {SANDBOX}"), "waits for Stopped"
    assert not any("delete" in c for c in log)
    pres = env["run"] / "preserved"
    assert {p.name for p in pres.iterdir()} == {"sandbox.json", "docker-inspect.json", "changes.txt", "changes.tar", "SHA256SUMS"}
    meta = json.loads((pres / "sandbox.json").read_text())
    assert (meta["sandbox"], meta["container"], meta["image_id"]) == (SANDBOX, CONTAINER, "sha256:" + "ab" * 32)
    assert (pres / "changes.txt").read_text() == DIFF
    for line in (pres / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split()
        assert hashlib.sha256((pres / name).read_bytes()).hexdigest() == digest, name


def test_archive_holds_the_session_files_not_openshells_credentials(env):
    finish(env, "quarantine")
    with tarfile.open(env["run"] / "preserved" / "changes.tar") as tar:
        names = sorted(n.lstrip("./") for n in tar.getnames() if tar.getmember(n).isfile())
        content = tar.extractfile("./sandbox/gateway-fixture/fixture.py").read().decode()
    # changed directories (C /etc, C /var/log) are not copied whole; a listed leaf that is a directory is dropped
    assert names == ["sandbox/gateway-fixture/fixture.py", "var/log/openshell-ocsf.2026-11-01.log"], names
    assert content == FILES["/sandbox/gateway-fixture/fixture.py"]
    changes = (env["run"] / "preserved" / "changes.txt").read_text()
    assert "/etc/openshell/auth/sandbox.jwt" in changes and "/etc/openshell/tls/client/tls.key" in changes
    raw = (env["run"] / "preserved" / "changes.tar").read_bytes()
    assert b"SECRET-TOKEN" not in raw and b"SECRET-KEY" not in raw


def test_relative_run_directory(env):
    """The runner passes RUN_DIR relative to the repository (runs/<id>); the archive must still land
    in the run."""
    script = (f'source "{LIB}"; cd "{env["tmp"]}"; SANDBOX={SANDBOX}; RUN_DIR=run; OUTCOME=quarantine; finish_sandbox; '
              'echo "PRESERVE_FAILED=$PRESERVE_FAILED"')
    p = subprocess.run(["bash", "-c", script], env=env["env"], capture_output=True, text=True)
    assert "PRESERVE_FAILED=0" in p.stdout, p.stdout + p.stderr
    assert (env["run"] / "preserved" / "changes.tar").is_file()


@pytest.mark.parametrize("mode", ["no-container", "inspect-fails"])
def test_failed_preservation_leaves_the_sandbox_running(env, mode):
    out, failed, _ = finish(env, "quarantine", STUB_DOCKER=mode)
    assert failed == "1"
    assert "left running" in out
    assert not any(c.startswith("openshell") for c in calls(env)), calls(env)


def test_stop_failure_is_reported(env):
    out, failed, _ = finish(env, "quarantine", STUB_OPENSHELL="stop-fails")
    assert failed == "1" and "could not be stopped" in out


def test_verdict_applies_once(env):
    script = (f'source "{LIB}"; SANDBOX={SANDBOX}; RUN_DIR="{env["run"]}"; OUTCOME=allow; finish_sandbox; finish_sandbox')
    subprocess.run(["bash", "-c", script], env=env["env"], check=True, cwd=ROOT)
    assert calls(env) == [f"openshell sandbox delete {SANDBOX}"]


def hook(ctx, body, **extra):
    script = f'source "{LIB}"; RUN_DIR="{ctx["run"]}"; run_pre_appraisal_hook; echo "rc=$?"'
    e = dict(ctx["env"], **extra)
    if body is not None:
        h = ctx["tmp"] / "hook.sh"
        h.write_text("#!/usr/bin/env bash\n" + body)
        h.chmod(0o755)
        e["TRACE_PRE_APPRAISAL_HOOK"] = str(h)
    return subprocess.run(["bash", "-c", script], env=e, capture_output=True, text=True, cwd=ROOT).stdout


def test_hook_gets_the_run_directory_and_is_recorded(env):
    out = hook(env, 'echo tampered >>"$1/ocsf.jsonl"\n')
    assert (env["run"] / "ocsf.jsonl").read_text() == "tampered\n"
    rec = (env["run"] / "pre-appraisal-hook.txt").read_text()
    h = env["tmp"] / "hook.sh"
    assert f"hook: {h}" in rec and f"sha256: {hashlib.sha256(h.read_bytes()).hexdigest()}" in rec and "exit_status: 0" in rec
    assert "rc=0" in out


def test_failing_hook_does_not_stop_the_appraisal(env):
    out = hook(env, "exit 3\n")
    assert "exit_status: 3" in (env["run"] / "pre-appraisal-hook.txt").read_text()
    assert "rc=0" in out and "appraising anyway" in out


def test_no_hook_no_record(env):
    out = hook(env, None)
    assert not (env["run"] / "pre-appraisal-hook.txt").exists() and "rc=0" in out
