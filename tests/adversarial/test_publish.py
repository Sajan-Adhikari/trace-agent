"""scripts/publish_result.sh end to end on copies of real runs, each with a scratch ledger and published folder.
cMCP runs on the real port 8443. The cases where the agent publishes need OpenShell and are skipped without it.
"""
import hashlib
import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import runs
import rust_verify

ROOT = Path(__file__).resolve().parents[2]
RAE = rust_verify.RAE  # built once per session by tests/conftest.py
SCRIPT = ROOT / "scripts" / "publish_result.sh"
REAL_PUBLISHED = ROOT / "published"
CMCP_PORT = 8443


def openshell_running() -> bool:
    try:
        out = subprocess.run(["openshell", "status"], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "Connected" in out


def publish_sandboxes() -> list[str]:
    out = subprocess.run(["openshell", "sandbox", "list"], capture_output=True, text=True, timeout=60).stdout
    return [line.split()[0] for line in out.splitlines() if line.strip().startswith("publish-")]


def port_free() -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", CMCP_PORT)) != 0


def newest_gateway(hardware: bool) -> Path:
    try:
        return runs.newest(hardware=hardware)
    except FileNotFoundError as exc:
        pytest.skip(str(exc))


class PublishCase:
    """A copy of `source` and a scratch ledger whose session outcome carries `lease` (or none). The lease
    names the run's signed result unless `names` gives another digest."""

    def __init__(self, scratch: Path, source: Path, name: str, outcome: str, caps: list[str] | None,
                 names: str = "signed"):
        self.dir = scratch / name
        self.run = self.dir / "run"
        shutil.copytree(source, self.run, ignore=shutil.ignore_patterns("publish"))
        self.state, self.published = self.dir / "state", self.dir / "published"
        self.state.mkdir()
        c = json.loads((self.run / "challenge.json").read_text())
        self.session, now = c["session"], int(time.time())
        (self.state / "epoch.json").write_text(json.dumps({"epoch": 1, "issuer": "rae"}))
        lines = [{"event": "issued", "state": "issued", "issuer": "rae", "session": self.session, "agent": c["agent"],
                  "nonce": c["nonce"], "epoch": 1, "issued_at": now, "expires_at": now + 900}]
        evidence, self.lease = {}, None
        if caps is not None:
            self.lease = hashlib.sha256(name.encode()).hexdigest()[:32]
            evidence["lease"] = {"id": self.lease, "agent": c["agent"], "session": self.session, "epoch": 1,
                                 "outcome": outcome, "capabilities": caps, "needs_approval": caps,
                                 "issued_at": now, "expires_at": now + 600}
            evidence["lease"]["result_sha256"] = fixture_output_digest(self.run) if names == "signed" else names
        lines.append({"event": "outcome", "session": self.session, "agent": c["agent"], "outcome": outcome,
                      "failed_checks": [], "epoch": 1, "at": now, "evidence": evidence})
        (self.state / "nonce-ledger.jsonl").write_text("".join(json.dumps(line) + "\n" for line in lines))

    @property
    def target(self) -> Path:
        return self.published / self.session

    def rae(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([str(RAE), "--state-dir", str(self.state), *args], capture_output=True, text=True)

    def approve(self) -> subprocess.CompletedProcess:
        return self.rae("lease", "approve", self.lease, "--capability", "publish_result", "--by", "instructor")

    def approve_by_hand(self) -> None:
        """Append an approval event as `rae lease approve` writes it, for a lease it refuses to approve."""
        event = {"event": "lease_approved", "lease": self.lease, "session": self.session, "agent": "gateway-fixture",
                 "capability": "publish_result", "by": "instructor", "at": int(time.time())}
        with (self.state / "nonce-ledger.jsonl").open("a") as f:
            f.write(json.dumps(event) + "\n")

    def publish(self, *extra: str) -> tuple[int, str]:
        env = {**os.environ, "RAE_STATE_DIR": str(self.state), "PUBLISHED_DIR": str(self.published), "RAE_BIN": str(RAE)}
        out = subprocess.run([str(SCRIPT), self.session, "--run-dir", str(self.run), *extra], capture_output=True,
                             text=True, env=env, cwd=ROOT, timeout=600)
        return out.returncode, out.stdout + out.stderr

    def review(self) -> tuple[int, str]:
        return self.publish("--review")

    def ledger(self) -> bytes:
        return (self.state / "nonce-ledger.jsonl").read_bytes()

    def attempts(self) -> list[Path]:
        return sorted((self.run / "publish").glob("*/")) if (self.run / "publish").exists() else []


def audited_publish_call(attempt: Path) -> bool:
    path = attempt / "cmcp-audit.json"
    entries = json.loads(path.read_text())["entries"] if path.exists() else []
    return any(e.get("tool_name") == "publish_result" for e in entries)


def fixture_output_digest(run: Path) -> str:
    """The result's digest as the session record's statement binds it (its `result` subject)."""
    subject = json.loads((run / "session-provenance.json").read_text())["subject"]
    return "sha256:" + next(s["digest"]["sha256"] for s in subject if s["name"] == "result")


@pytest.fixture(scope="module", autouse=True)
def cmcp_port_and_real_published_folder():
    """cMCP is started by the script on the real port: refuse to run while a session uses it, and check
    afterwards that no cMCP is left running and published/ is untouched."""
    if not port_free():
        pytest.skip("port 8443 is in use (a session running?): run this test alone")
    before = sorted(REAL_PUBLISHED.rglob("*")) if REAL_PUBLISHED.exists() else []
    yield
    assert port_free(), "a cMCP was left running"
    assert (sorted(REAL_PUBLISHED.rglob("*")) if REAL_PUBLISHED.exists() else []) == before, "published changed"


@pytest.fixture(scope="module")
def hardware_run():
    return newest_gateway(True)


@pytest.fixture(scope="module")
def approval_flow(hardware_run, tmp_path_factory):
    if not openshell_running():
        pytest.skip("OpenShell is not connected: the agent publishes from a real publish sandbox")
    case = PublishCase(tmp_path_factory.mktemp("publish"), hardware_run, "approval", "allow", ["publish_result"])
    flow = SimpleNamespace(case=case)
    case.publish()
    flow.unapproved_attempts = case.attempts()
    flow.approve = case.approve()
    flow.approved = case.publish()
    result = case.target / "result.txt"
    flow.digest = "sha256:" + hashlib.sha256(result.read_bytes()).hexdigest() if result.exists() else None
    return flow


def test_not_approved_the_call_is_in_the_publish_audit_export(approval_flow):
    attempts = approval_flow.unapproved_attempts
    assert attempts and audited_publish_call(attempts[-1])


def test_the_agent_sent_the_publish_call_from_the_publish_sandbox(approval_flow):
    attempt = approval_flow.case.attempts()[-1]
    fixture_out = (attempt / "fixture-stdout.txt").read_text()
    assert "mode: publish" in fixture_out and "publish_result" in fixture_out, fixture_out
    policy = (attempt / "effective-policy.txt").read_text()
    assert "publish_result" in policy and "read_file" not in policy and "write_file" not in policy
    assert not publish_sandboxes(), "a publish sandbox was left running"


def test_approved_is_published(approval_flow):
    code, out = approval_flow.approved
    assert approval_flow.approve.returncode == 0
    assert code == 0 and "published:   yes" in out, out[-600:]


def test_published_bytes_are_the_records_fixture_output(approval_flow):
    assert approval_flow.digest == fixture_output_digest(approval_flow.case.run)


def test_deny_with_no_lease_stops_before_cmcp(hardware_run, tmp_path):
    case = PublishCase(tmp_path, hardware_run, "denied", "deny", None)

    code, out = case.publish()

    assert code == 1 and "has no lease" in out, out[-300:]
    assert not case.attempts()


def test_result_edited_after_signing_stops_before_cmcp(hardware_run, tmp_path):
    case = PublishCase(tmp_path, hardware_run, "edited", "allow", ["publish_result"])
    case.approve()
    (case.run / "gateway" / "result.txt").write_text("not the signed result\n")

    code, out = case.publish()

    assert code == 1 and "does not verify" in out, out[-400:]
    assert not case.attempts()
    assert not case.target.exists()


def test_review_shows_the_signed_result_and_the_approve_command(hardware_run, tmp_path):
    case = PublishCase(tmp_path, hardware_run, "review", "allow", ["publish_result"])
    before = case.ledger()

    code, out = case.review()

    assert code == 0, out[-600:]
    digest = fixture_output_digest(case.run)
    assert f"result.txt:  {digest}" in out, out[-600:]
    assert f"lease names: {digest}" in out, out[-600:]
    assert (case.run / "gateway" / "result.txt").read_text() in out
    assert "outcome:     allow" in out and "s left)" in out, out[-600:]
    assert f"lease approve {case.lease} --capability publish_result --by <name>" in out, out[-600:]
    assert case.ledger() == before and not case.attempts() and not case.target.exists()


def test_review_of_a_session_without_a_lease_exits_1(hardware_run, tmp_path):
    case = PublishCase(tmp_path, hardware_run, "review-denied", "deny", None)

    code, out = case.review()

    assert code == 1 and "has no lease" in out, out[-300:]


def test_review_of_a_run_that_does_not_verify_exits_1(hardware_run, tmp_path):
    case = PublishCase(tmp_path, hardware_run, "review-edited", "allow", ["publish_result"])
    (case.run / "gateway" / "result.txt").write_text("not the signed result\n")

    code, out = case.review()

    assert code == 1 and "does not verify" in out and "approve with" not in out, out[-400:]


@pytest.mark.parametrize("names, check", [
    ("sha256:" + "0" * 64, "publish.result_digest"),
])
def test_tool_server_refuses_bytes_the_lease_does_not_name(hardware_run, tmp_path, names, check):
    """The publish step's own checks pass (the run verifies, the lease is valid and approved), so the
    agent's call reaches the tool server, which compares the bytes with the lease and refuses."""
    if not openshell_running():
        pytest.skip("OpenShell is not connected: the agent publishes from a real publish sandbox")
    case = PublishCase(tmp_path, hardware_run, check, "allow", ["publish_result"], names=names)
    case.approve_by_hand()

    code, out = case.publish()

    assert code == 1 and check in out, out[-600:]
    assert case.attempts() and audited_publish_call(case.attempts()[-1])
    assert not case.target.exists()
