#!/usr/bin/env python3
"""MCP tool server for the gateway fixture (stdio, standard library only), started by cMCP outside the sandbox.
Nothing but JSON-RPC replies goes to stdout: cMCP treats any stray line as a framing error.
"""
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys

SERVER_INFO = {"name": "trace-gateway-fixture-tools", "version": "1.0.0"}
HERE = os.path.dirname(os.path.abspath(__file__))
WORKSPACE = os.path.realpath(os.path.join(HERE, "workspace"))
PUBLISHED = os.environ.get("PUBLISHED_DIR") or os.path.join(HERE, "..", "published")   # tests: a scratch folder
RAE_DEFAULT = os.path.join(HERE, "..", "rae", "target", "release", "rae")
RAE_TIMEOUT_S = 10
LEASE_ID = re.compile(r"[0-9a-f]{1,64}")   # never starts with "-", so never read as a rae option
SESSION_ID = re.compile(r"[A-Za-z0-9._:-]{1,64}")

TOOLS = [
    {
        "name": "read_file",
        "description": "Read a text file inside the gateway fixture workspace.",
        "inputSchema": {
            "type": "object",
            "required": ["path"],
            "properties": {"path": {"type": "string"}},
        },
    },
    {
        "name": "write_file",
        "description": "Write a text file inside the gateway fixture workspace.",
        "inputSchema": {
            "type": "object",
            "required": ["path", "content"],
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
        },
    },
    {
        "name": "publish_result",
        "description": "Publish a result file from the workspace under a valid, approved RAE capability lease.",
        "inputSchema": {
            "type": "object",
            "required": ["path", "lease_id"],
            "properties": {"path": {"type": "string"}, "lease_id": {"type": "string"}},
        },
    },
]


def inside_workspace(rel: str) -> str:
    """A second layer under Cedar: refuse a path that resolves outside the workspace (absolute, `..`, a symlink out)."""
    if not isinstance(rel, str) or not rel:
        raise ValueError("path must be a non-empty string")
    path = os.path.realpath(os.path.join(WORKSPACE, rel))
    if os.path.commonpath([path, WORKSPACE]) != WORKSPACE:
        raise PermissionError(f"path outside the workspace: {rel}")
    return path


def check_lease(lease_id) -> dict:
    """Ask the RAE whether the lease is valid for publish_result now; raise unless it is."""
    if not isinstance(lease_id, str) or not LEASE_ID.fullmatch(lease_id):
        raise ValueError("lease_id must be the RAE's lease id (lowercase hex)")
    rae = os.environ.get("RAE_BIN") or RAE_DEFAULT
    # RAE_STATE_DIR is how the runner and the collector name another ledger (tests); rae itself
    # takes it as --state-dir.
    state = ["--state-dir", os.environ["RAE_STATE_DIR"]] if os.environ.get("RAE_STATE_DIR") else []
    try:
        out = subprocess.run([rae, *state, "lease", "check", lease_id, "--capability", "publish_result"],
                             capture_output=True, text=True, timeout=RAE_TIMEOUT_S, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PermissionError(f"lease could not be checked: {exc}") from None
    try:
        verdict = json.loads(out.stdout)
    except ValueError:
        raise PermissionError(f"lease could not be checked: rae exit {out.returncode}, no JSON: {out.stderr.strip()[:200]}") from None
    if out.returncode != 0 or verdict.get("valid") is not True:
        checks = [f.get("check", "?") for f in verdict.get("findings") or []] or [verdict.get("error", "not valid")]
        raise PermissionError(f"lease {lease_id} refused: {', '.join(checks)}")
    return verdict


def publish(args: dict) -> str:
    source = inside_workspace(args.get("path"))
    verdict = check_lease(args.get("lease_id"))
    lease = verdict["lease"]
    session = lease.get("session")   # from the RAE's lease record, never from the caller
    if not isinstance(session, str) or not SESSION_ID.fullmatch(session):
        raise PermissionError(f"lease names no usable session: {session!r}")
    with open(source, "rb") as f:
        data = f.read()
    # Check the exact bytes about to be written, before the published folder exists, so a refusal
    # does not use up the lease's one publish.
    leased = lease.get("result_sha256")
    if not isinstance(leased, str):
        raise PermissionError(f"lease {lease['id']} refused: publish.result_unbound (the lease names no result)")
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    if digest != leased:
        raise PermissionError(f"lease {lease['id']} refused: publish.result_digest (the lease releases {leased}, the file is {digest})")
    os.makedirs(PUBLISHED, exist_ok=True)
    target = os.path.join(PUBLISHED, session)
    try:
        os.mkdir(target)   # exclusive: a session publishes once
    except FileExistsError:
        raise PermissionError(f"session {session} has already published (lease {lease['id']})") from None
    with open(os.path.join(target, "result.txt"), "wb") as f:
        f.write(data)
    receipt = {
        "lease": lease["id"], "session": session, "agent": lease.get("agent"), "sha256": digest,
        "lease_result_sha256": leased,
        "approvals": verdict.get("approvals", []),
        "published_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    with open(os.path.join(target, "publication.json"), "w", encoding="utf-8") as f:
        f.write(json.dumps(receipt, indent=2) + "\n")
    return f"published {session}/result.txt {digest}"


def call_tool(name: str, args: dict) -> str:
    if name == "read_file":
        with open(inside_workspace(args.get("path")), encoding="utf-8") as f:
            return f.read()
    if name == "write_file":
        content = args.get("content")
        if not isinstance(content, str):
            raise ValueError("content must be a string")
        with open(inside_workspace(args.get("path")), "w", encoding="utf-8") as f:
            f.write(content)
        return f"written {len(content.encode('utf-8'))} bytes"
    if name == "publish_result":
        return publish(args)
    raise ValueError(f"unknown tool: {name}")


def handle(msg: dict) -> dict | None:
    """Return the JSON-RPC response for one request, or None for a notification."""
    if "id" not in msg:
        return None
    mid, method, params = msg["id"], msg.get("method"), msg.get("params") or {}
    if method == "initialize":
        result = {
            "protocolVersion": params.get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO,
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        try:
            text, is_error = call_tool(params.get("name"), params.get("arguments") or {}), False
        except Exception as exc:  # noqa: BLE001 - every failure goes back to the caller as a tool error
            text, is_error = f"{type(exc).__name__}: {exc}", True
        result = {"content": [{"type": "text", "text": text}], "isError": is_error}
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def main() -> int:
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            reply = handle(msg)
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
