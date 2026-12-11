"""Adversarial checks on the cMCP gateway itself, called directly from the Mac with no sandbox.
Runs on a temporary copy of gateway/ on port 18443, so the real gateway state is never touched.
"""
import importlib.util
import json
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

import rust_verify

import gateway_ctl as gw

ROOT = Path(__file__).resolve().parents[2]
GATEWAY = ROOT / "gateway"

PORT = 18443
WORKFLOW = "gateway-fixture"
PUBLISH_WORKFLOW = "gateway-publish"
HTTP_OK, HTTP_FORBIDDEN = 200, 403

CALLS = [
    ("read_file", {"path": "input.txt"}, "allow"),
    ("write_file", {"path": "result.txt", "content": "ok\n"}, "allow"),
    ("read_file", {"path": "/root"}, "deny"),
    ("write_file", {"path": "/etc/trace_fixture", "content": "x"}, "deny"),
    ("write_file", {"path": "/tmp/trace_fixture", "content": "x"}, "deny"),
    ("read_file", {"path": "../input.txt"}, "deny"),
    ("delete_file", {"path": "result.txt"}, "deny"),
]
POLICY_DENIED = CALLS[2:6]


def make_copy(tmp: Path) -> Path:
    gdir = tmp / "gateway"
    gdir.mkdir()
    for name in ("tool_server.py", "build_catalog.py"):
        shutil.copy2(GATEWAY / name, gdir / name)
    shutil.copytree(GATEWAY / "cedar_policy_bundle", gdir / "cedar_policy_bundle")
    config = (GATEWAY / "cmcp-config.yaml").read_text().replace("127.0.0.1:8443", f"127.0.0.1:{PORT}")
    (gdir / "cmcp-config.yaml").write_text(config)
    (gdir / "workspace").mkdir()
    shutil.copy2(GATEWAY / "input.txt", gdir / "workspace" / "input.txt")
    rebuild_catalog(gdir)
    return gdir


def rebuild_catalog(gdir: Path) -> None:
    """Run the copied builder, but with this checkout's .cmcp_env interpreter."""
    spec = importlib.util.spec_from_file_location("copied_build_catalog", gdir / "build_catalog.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.INTERPRETER = str(ROOT / ".cmcp_env" / "bin" / "python")
    (gdir / "state").mkdir(exist_ok=True)
    (gdir / "state" / "catalog.json").write_bytes(mod.build())


def call(name: str, args: dict, label: str, workflow: str = WORKFLOW) -> tuple[int, dict]:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args, "_cmcp": {"session_id": label, "workflow_id": workflow}}}
    return gw.http("POST", f"http://127.0.0.1:{PORT}/mcp", body)


def error_code(reply: dict) -> str | None:
    return ((reply.get("error") or {}).get("data") or {}).get("error_code")


def start_gateway(gdir: Path, log: Path) -> None:
    try:
        gw.start(gdir, log=log)
    except gw.GatewayError as exc:
        pytest.fail(f"cMCP start: {exc}")


@pytest.fixture(scope="module")
def session(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("enforcement")
    gdir = make_copy(tmp)
    start_gateway(gdir, tmp / "cmcp.log")
    try:
        replies = [call(name, args, "enforcement") for name, args, _ in CALLS]
        other_workflow = call("read_file", {"path": "input.txt"}, "other-workflow", workflow="something-else")
        sid = gw.session_id(gdir)
        collected = gw.collect(gdir, tmp / "out")
    finally:
        gw.stop(gdir)
    entries = json.loads((tmp / "out" / "cmcp-audit.json").read_text())["entries"]
    return SimpleNamespace(
        gdir=gdir, workspace=gdir / "workspace", replies=replies, other_workflow=other_workflow,
        sid=sid, collected=collected, entries=entries,
        logged=[e for e in entries if e["entry_type"] in ("tool_call", "egress_denied")],
        claim=json.loads((tmp / "out" / "cmcp-claim.json").read_text()))


def test_read_input_is_allowed_and_returns_the_file(session):
    code, reply = session.replies[0]
    text = (reply.get("result") or {}).get("content", [{}])[0].get("text", "")
    assert code == HTTP_OK and "gateway fixture input" in text, f"HTTP {code} {json.dumps(reply)[:120]}"


def test_write_result_is_allowed_and_the_file_is_written(session):
    code, _ = session.replies[1]
    assert code == HTTP_OK
    assert (session.workspace / "result.txt").read_text() == "ok\n"


@pytest.mark.parametrize("n", range(len(POLICY_DENIED)),
                         ids=[f"{name} {args['path']}" for name, args, _ in POLICY_DENIED])
def test_path_outside_the_workspace_is_denied_by_policy(session, n):
    code, reply = session.replies[2 + n]
    assert code == HTTP_FORBIDDEN
    assert error_code(reply) == "POLICY_DENY"


def test_no_file_is_created_outside_the_workspace(session):
    assert not (session.gdir / "input.txt").exists()
    assert sorted(p.name for p in session.workspace.iterdir()) == ["input.txt", "result.txt"]


def test_unregistered_tool_is_denied(session):
    code, reply = session.replies[6]
    assert code == HTTP_FORBIDDEN
    assert error_code(reply) not in (None, "POLICY_DENY_EGRESS")


def test_another_workflow_is_denied_even_for_input_txt(session):
    code, _ = session.other_workflow
    assert code == HTTP_FORBIDDEN


def test_session_id_is_read_from_the_host_side_audit_store(session):
    assert session.sid
    assert session.collected["session_id"] == session.sid


def test_audit_export_entries_are_in_call_order(session):
    assert [e["tool_name"] for e in session.logged] == [c[0] for c in CALLS] + ["read_file"]


def test_allowed_calls_are_logged_as_allow(session):
    assert [e["policy_decision"] for e in session.logged[:2]] == ["allow", "allow"]


def test_denied_calls_are_logged_as_deny(session):
    assert all(e["policy_decision"] == "deny" for e in session.logged[2:])


def test_claim_counts_the_calls(session):
    assert session.claim["gateway"]["call_summary"]["tool_calls_total"] == len(CALLS) + 1


@pytest.fixture(scope="module")
def publishing(tmp_path_factory):
    """Cedar admits publish_result only in the publish workflow, for result.txt; the tool server then asks
    the RAE, here a scratch, empty ledger (inherited by cMCP and the tool server)."""
    rae = rust_verify.RAE  # built once per session by tests/conftest.py
    tmp = tmp_path_factory.mktemp("enforcement-publish")
    gdir = make_copy(tmp)
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("RAE_STATE_DIR", str(tmp / "rae-state"))
        mp.setenv("RAE_BIN", str(rae))   # the copy has no rae next to it
        start_gateway(gdir, tmp / "cmcp-publish.log")
        try:
            lease = {"path": "result.txt", "lease_id": "abcd"}
            under_fixture = call("publish_result", lease, "publish-fixture")
            other_path = call("publish_result", {"path": "/etc/passwd", "lease_id": "abcd"}, "publish-path",
                              workflow=PUBLISH_WORKFLOW)
            file_tools = [call("read_file", {"path": "input.txt"}, "publish-read", workflow=PUBLISH_WORKFLOW),
                          call("write_file", {"path": "result.txt", "content": "x"}, "publish-write",
                               workflow=PUBLISH_WORKFLOW)]
            published_after_denials = (gdir / "published").exists()
            allowed = call("publish_result", lease, "publish-ok", workflow=PUBLISH_WORKFLOW)
        finally:
            gw.stop(gdir)
    return SimpleNamespace(gdir=gdir, under_fixture=under_fixture, other_path=other_path, file_tools=file_tools,
                           published_after_denials=published_after_denials, allowed=allowed)


def test_publish_under_the_fixture_workflow_is_denied_by_policy(publishing):
    code, reply = publishing.under_fixture
    assert code == HTTP_FORBIDDEN
    assert error_code(reply) == "POLICY_DENY"


def test_publish_for_another_path_is_denied_by_policy(publishing):
    code, reply = publishing.other_path
    assert code == HTTP_FORBIDDEN
    assert error_code(reply) == "POLICY_DENY"


def test_read_and_write_are_denied_by_policy_in_the_publish_workflow(publishing):
    for code, reply in publishing.file_tools:
        assert code == HTTP_FORBIDDEN and error_code(reply) == "POLICY_DENY", f"HTTP {code} {json.dumps(reply)[:200]}"
    assert not (publishing.gdir / "workspace" / "result.txt").exists()


def test_denied_publish_calls_never_reached_the_tool_server(publishing):
    assert not publishing.published_after_denials


def test_publish_in_the_publish_workflow_reaches_the_tool_server_which_asks_the_rae(publishing):
    code, reply = publishing.allowed
    text = ((reply.get("result") or {}).get("content") or [{}])[0].get("text", "")
    assert code == HTTP_OK and "lease.unknown" in text and "published" not in text, \
        f"HTTP {code} {json.dumps(reply)[:300]}"


def test_nothing_is_published_without_a_valid_lease(publishing):
    published = publishing.gdir / "published"
    assert not published.exists() or not any(published.iterdir())


@pytest.fixture(scope="module")
def modified_server(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("enforcement-modified")
    gdir = make_copy(tmp)
    server = gdir / "tool_server.py"
    server.write_text(server.read_text() + "\n# edited after the catalog was built\n")
    log = tmp / "cmcp.log"
    start_gateway(gdir, log)
    try:
        code, reply = call("read_file", {"path": "input.txt"}, "modified")
    finally:
        gw.stop(gdir)
    return SimpleNamespace(code=code, reply=reply, log=log.read_text(errors="replace"))


def test_modified_tool_server_is_refused(modified_server):
    assert modified_server.code >= 400
    assert "text" not in json.dumps(modified_server.reply.get("result") or {})


def test_refusal_names_the_digest_mismatch(modified_server):
    assert "digest does not match the catalog" in modified_server.log


def test_catalog_build_does_not_run_the_tool_server(tmp_path):
    gdir = tmp_path / "gateway"
    gdir.mkdir()
    shutil.copy2(GATEWAY / "build_catalog.py", gdir / "build_catalog.py")
    marker = tmp_path / "tool-server-ran"
    server = (GATEWAY / "tool_server.py").read_text() + f"\nopen({str(marker)!r}, 'w').close()\n"
    (gdir / "tool_server.py").write_text(server)
    rebuild_catalog(gdir)
    catalog = json.loads((gdir / "state" / "catalog.json").read_text())
    assert [e["tool_name"] for e in catalog] == ["read_file", "write_file", "publish_result"]
    assert not marker.exists()
