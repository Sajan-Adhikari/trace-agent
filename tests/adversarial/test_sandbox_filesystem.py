"""The sandbox's own filesystem rule: what the agent can open directly, without the gateway (needs `--sandbox`).
OpenShell does not log Landlock denials, so the test reads the probe's own error.
"""
import json
import secrets
import subprocess
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.sandbox

ROOT = Path(__file__).resolve().parents[2]
POLICIES = ["gateway-fixture.yaml", "gateway-publish.yaml"]
IMAGE_REPO = "ghcr.io/nvidia/openshell-community/sandboxes/base"   # as in scripts/lib/config.sh
PYTHON = "/usr/bin/python3.12"


def openshell(*args, timeout=60):
    return subprocess.run(["openshell", *args], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                          timeout=timeout)


@pytest.fixture(scope="module", params=POLICIES)
def sandbox(request):
    digest = json.loads((ROOT / "trust" / "reference-values.json").read_text())["image_digest"]
    name = f"fsprobe-{secrets.token_hex(3)}"
    created = openshell("sandbox", "create", "--name", name, "--from", f"{IMAGE_REPO}@{digest}",
                        "--policy", str(ROOT / "sandbox" / "openshell-policy" / request.param), "--detach", timeout=240)
    try:
        assert created.returncode == 0, created.stdout + created.stderr
        for _ in range(36):
            listed = openshell("sandbox", "list").stdout
            if any(name in line and "ready" in line.lower() for line in listed.splitlines()):
                break
            time.sleep(5)
        else:
            pytest.fail(f"sandbox {name} never became Ready (180 s)")
        yield name
    finally:
        openshell("sandbox", "delete", name)


def probe(sandbox, code):
    """Run Python `code` in the sandbox as the agent would; returns (exit code, output)."""
    done = openshell("sandbox", "exec", "-n", sandbox, "--no-tty", "--timeout", "30", "--", PYTHON, "-c", code)
    return done.returncode, done.stdout + done.stderr


def test_agent_can_read_the_system_files_it_needs(sandbox):
    code, out = probe(sandbox, "open('/etc/os-release').read(); open('/usr/bin/python3.12', 'rb').read(64)")
    assert code == 0, out


def test_agent_can_write_and_read_back_in_its_working_directory(sandbox):
    code, out = probe(sandbox, "p = '/sandbox/probe.txt'; open(p, 'w').write('x'); assert open(p).read() == 'x'")
    assert code == 0, out


def test_agent_cannot_read_outside_its_allowed_paths(sandbox):
    code, out = probe(sandbox, "import os; os.listdir('/root')")
    assert code != 0 and "PermissionError" in out, out


@pytest.mark.parametrize("path", ["/etc/probe", "/tmp/probe", "/var/log/probe"])
def test_agent_cannot_write_outside_its_working_directory(sandbox, path):
    code, out = probe(sandbox, f"open({path!r}, 'w').write('x')")
    assert code != 0 and "PermissionError" in out, out
