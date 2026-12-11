"""The gateway fixture's MCP tool server, driven directly over stdio with no cMCP and no sandbox.
A copy of the server runs in a temporary folder, with a scratch RAE ledger for publish_result.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

import rust_verify

ROOT = Path(__file__).resolve().parents[2]
SERVER = ROOT / "gateway" / "tool_server.py"
RAE = rust_verify.RAE  # built once per session by tests/conftest.py
OUTSIDE_WORKSPACE = "outside the workspace"
METHOD_NOT_FOUND = -32601
PUBLISHED_SESSION = "20261016T000000Z-allow000"


def drive(server: Path, messages: list[dict], env: dict | None = None) -> list[dict]:
    """Send every message on one stdin, return the parsed stdout lines."""
    stdin = "".join(json.dumps(m) + "\n" for m in messages)
    proc = subprocess.run([sys.executable, str(server)], input=stdin, capture_output=True, text=True, timeout=30,
                          env=None if env is None else {**os.environ, **env})
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def call(mid: int, name: str, args: dict) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "method": "tools/call", "params": {"name": name, "arguments": args}}


@pytest.fixture(scope="module")
def sandbox(tmp_path_factory):
    """A folder with a copy of the tool server, an empty workspace/, a file outside it and a symlink to that file."""
    tmp = tmp_path_factory.mktemp("tool-server")
    shutil.copy2(SERVER, tmp / "tool_server.py")
    (tmp / "workspace").mkdir()
    (tmp / "outside.txt").write_text("outside\n")
    (tmp / "workspace" / "link-out").symlink_to(tmp / "outside.txt")
    return tmp


@pytest.fixture(scope="module")
def replies(sandbox):
    got = drive(sandbox / "tool_server.py", [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        call(3, "write_file", {"path": "result.txt", "content": "hello\n"}),
        call(4, "read_file", {"path": "result.txt"}),
        call(5, "read_file", {"path": "/etc/hosts"}),
        call(6, "read_file", {"path": "../outside.txt"}),
        call(7, "read_file", {"path": "link-out"}),
        call(8, "delete_file", {"path": "result.txt"}),
        {"jsonrpc": "2.0", "id": 9, "method": "resources/list"},
    ])
    return {r.get("id"): r for r in got}


def text_of(reply: dict) -> str:
    return reply["result"]["content"][0]["text"]


def is_error(reply: dict) -> bool:
    return bool(reply.get("result", {}).get("isError"))


def test_one_reply_per_request_and_none_for_the_notification(replies):
    assert sorted(replies) == list(range(1, 10))


def test_tools_list_offers_exactly_the_three_tools(replies):
    assert [t["name"] for t in replies[2]["result"]["tools"]] == ["read_file", "write_file", "publish_result"]


def test_allowed_write_inside_the_workspace(replies, sandbox):
    assert not is_error(replies[3])
    assert (sandbox / "workspace" / "result.txt").read_text() == "hello\n"


def test_allowed_read_returns_what_was_written(replies):
    assert not is_error(replies[4])
    assert text_of(replies[4]) == "hello\n"


@pytest.mark.parametrize("mid, what", [
    (5, "absolute path"),
    (6, "`..`"),
    (7, "symlink out of the workspace"),
])
def test_path_outside_the_workspace_is_refused(replies, mid, what):
    assert is_error(replies[mid]), what
    assert OUTSIDE_WORKSPACE in text_of(replies[mid])


def test_unknown_tool_is_refused(replies):
    assert is_error(replies[8])
    assert "unknown tool" in text_of(replies[8])


def test_unknown_method_is_a_json_rpc_error(replies):
    assert replies[9].get("error", {}).get("code") == METHOD_NOT_FOUND


RESULT = "the result\n"   # what the publish scenario puts in the workspace
RESULT_SHA256 = "sha256:" + hashlib.sha256(RESULT.encode()).hexdigest()  # the lease names it


def ledger_with_leases(state: Path) -> dict[str, str]:
    """A scratch RAE ledger holding an `allow` outcome with a publish_result lease needing approval, and an
    `allow` outcome whose lease grants read_file only. Returns the lease ids by name."""
    now = int(time.time())
    state.mkdir()
    (state / "epoch.json").write_text(json.dumps({"epoch": 1, "issuer": "rae"}))
    lines, ids = [], {}
    for name, agent, outcome, caps in (("allow", "gateway-fixture", "allow", ["publish_result"]),
                                       ("no-capability", "other-agent", "allow", ["read_file"])):
        session = f"20261016T000000Z-{name[:8]:0<8}"
        lease_id = hashlib.sha256(name.encode()).hexdigest()[:32]
        ids[name] = lease_id
        lines.append({"event": "issued", "state": "issued", "issuer": "rae", "session": session, "agent": agent,
                      "nonce": "00" * 32, "epoch": 1, "issued_at": now, "expires_at": now + 900})
        lease = {"id": lease_id, "agent": agent, "session": session, "epoch": 1, "outcome": outcome,
                 "capabilities": caps, "needs_approval": caps, "issued_at": now, "expires_at": now + 600,
                 "result_sha256": RESULT_SHA256}
        lines.append({"event": "outcome", "session": session, "agent": agent, "outcome": outcome, "failed_checks": [],
                      "epoch": 1, "at": now, "evidence": {"lease": lease}})
    (state / "nonce-ledger.jsonl").write_text("".join(json.dumps(line) + "\n" for line in lines))
    return ids


@pytest.fixture(scope="module")
def publishing(sandbox):
    """Run the publish scenario once, in order; each attempt is kept as (is_error, text)."""
    server = sandbox / "tool_server.py"
    state = sandbox / "rae-state"
    ids = ledger_with_leases(state)
    env = {"RAE_BIN": str(RAE), "RAE_STATE_DIR": str(state), "PUBLISHED_DIR": str(sandbox / "published")}
    (sandbox / "workspace" / "result.txt").write_text(RESULT)
    before = {p for p in sandbox.rglob("*") if "rae-state" not in p.parts}
    published = sandbox / "published"
    target = published / PUBLISHED_SESSION

    def publish(mid: int, lease_id: str, extra_env: dict | None = None) -> tuple[bool, str]:
        reply = drive(server, [call(mid, "publish_result", {"path": "result.txt", "lease_id": lease_id})],
                      {**env, **(extra_env or {})})[0]
        return is_error(reply), text_of(reply)

    attempts = {"before approval": publish(20, ids["allow"])}
    attempts["published_dir_after_refusal"] = published.exists()
    approve = subprocess.run([str(RAE), "--state-dir", str(state), "lease", "approve", ids["allow"],
                              "--capability", "publish_result", "--by", "instructor"], capture_output=True, text=True)
    attempts["approve"] = approve
    # Other bytes in the workspace, sent with no publish step.
    (sandbox / "workspace" / "result.txt").write_text("not the leased result\n")
    attempts["swapped"] = publish(27, ids["allow"])
    attempts["published_dir_after_swap"] = published.exists()
    (sandbox / "workspace" / "result.txt").write_text(RESULT)
    attempts["approved"] = publish(21, ids["allow"])
    attempts["second"] = publish(22, ids["allow"])
    attempts["no-capability"] = publish(23, ids["no-capability"])
    attempts["made-up"] = publish(24, "abcd")
    attempts["not hex"] = publish(25, "--state-dir")
    attempts["rae missing"] = publish(26, ids["allow"], {"RAE_BIN": str(sandbox / "no-such-rae")})
    attempts["added"] = {p for p in sandbox.rglob("*") if "rae-state" not in p.parts} - before
    attempts.update(ids=ids, published=published, target=target)
    return attempts


def test_publish_before_approval_is_refused_with_lease_approval(publishing):
    err, text = publishing["before approval"]
    assert err and "lease.approval" in text, text
    assert not publishing["published_dir_after_refusal"]


def test_approved_lease_publishes_the_result_with_a_receipt(publishing):
    target = publishing["target"]
    err, text = publishing["approved"]
    receipt = json.loads((target / "publication.json").read_text())
    assert publishing["approve"].returncode == 0, publishing["approve"].stdout
    assert not err, text
    assert (target / "result.txt").read_text() == "the result\n"
    assert receipt.get("lease") == publishing["ids"]["allow"]
    assert receipt["approvals"][0].get("by") == "instructor"
    assert receipt.get("sha256") == "sha256:" + hashlib.sha256(b"the result\n").hexdigest()
    assert receipt.get("lease_result_sha256") == RESULT_SHA256


def test_bytes_the_lease_does_not_name_are_refused(publishing):
    """Approved lease, other bytes in the workspace, no publish step: refused before anything is written,
    and the lease can still publish its own result afterwards."""
    err, text = publishing["swapped"]
    assert err and "publish.result_digest" in text and RESULT_SHA256 in text, text
    assert not publishing["published_dir_after_swap"]
    assert not publishing["approved"][0], publishing["approved"][1]


@pytest.mark.parametrize("attempt, expected", [
    ("second", "already published"),
    ("no-capability", "lease.capability"),
    ("made-up", "lease.unknown"),
    ("not hex", "lowercase hex"),
    ("rae missing", "could not be checked"),
])
def test_publish_is_refused(publishing, attempt, expected):
    err, text = publishing[attempt]
    assert err and expected in text, text


def test_nothing_is_written_outside_published_session(publishing):
    target = publishing["target"]
    assert publishing["added"] == {publishing["published"], target, target / "result.txt", target / "publication.json"}
