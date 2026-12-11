"""The gateway fixture's publish mode against a local stand-in for cMCP's /mcp: no sandbox, no board.
It sends one publish_result under its lease and does not judge the reply.
"""
import contextlib
import importlib.util
import io
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "sandbox" / "gateway-fixture" / "fixture.py"
LEASE = "c310a50bdd9ca1825fc1564608bfd240"


def load_fixture():
    spec = importlib.util.spec_from_file_location("gateway_fixture_under_test", FIXTURE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def gateway():
    """A stand-in for cMCP: records each JSON-RPC body, answers with `reply` (status, body)."""
    state = {"requests": [], "reply": (200, {"jsonrpc": "2.0", "id": 1,
                                              "result": {"content": [{"type": "text", "text": "published s/result.txt sha256:00"}]}})}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - http.server's name
            state["requests"].append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            status, body = state["reply"]
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    state["url"] = f"http://127.0.0.1:{server.server_port}/mcp"
    yield state
    server.shutdown()


def run_fixture(gateway, argv):
    fixture = load_fixture()
    fixture.GATEWAY = gateway["url"]
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = fixture.main(argv)
    return code, out.getvalue(), err.getvalue()


def test_publish_mode_sends_one_publish_call_with_the_lease(gateway):
    code, out, _ = run_fixture(gateway, ["s-publish", "publish", LEASE])

    assert code == 0
    assert len(gateway["requests"]) == 1
    params = gateway["requests"][0]["params"]
    assert params["name"] == "publish_result"
    assert params["arguments"] == {"path": "result.txt", "lease_id": LEASE}
    assert params["_cmcp"] == {"session_id": "s-publish", "workflow_id": "gateway-publish"}
    assert "reply: published s/result.txt" in out, out


def test_refused_publish_is_printed_and_exits_zero(gateway):
    gateway["reply"] = (200, {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "POLICY_DENY"}})

    code, out, _ = run_fixture(gateway, ["s-publish", "publish", LEASE])

    assert code == 0
    assert "denied:" in out and "POLICY_DENY" in out, out


def test_publish_mode_without_a_lease_id_sends_nothing(gateway):
    code, _, err = run_fixture(gateway, ["s-publish", "publish"])

    assert code == 2 and "lease id" in err
    assert gateway["requests"] == []
