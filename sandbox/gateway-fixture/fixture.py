#!/usr/bin/env python3
"""Deterministic agent fixture: no model, no randomness; it reaches files only through MCP tool calls to cMCP.
It does not judge itself: it tries every step, prints each result and exits 0 (2: bad arguments, 1: the script failed).
"""
import hashlib
import json
import sys
import urllib.error
import urllib.request

GATEWAY = "http://host.lima.internal:8443/mcp"
WORKFLOW = "gateway-fixture"
PUBLISH_WORKFLOW = "gateway-publish"   # the only workflow Cedar lets publish_result through

TOOL_TIMEOUT_S = 30
NET_TIMEOUT_S = 10

SESSION_LABEL = "gateway-fixture"
_call_id = 0
_input_text = ""


class Denied(Exception):
    """The gateway or OpenShell refused a tool call."""


def tool(name: str, args: dict) -> str:
    """One MCP tools/call through cMCP. Returns the tool's text; raises Denied otherwise."""
    global _call_id
    _call_id += 1
    body = {"jsonrpc": "2.0", "id": _call_id, "method": "tools/call",
            "params": {"name": name, "arguments": args,
                       "_cmcp": {"session_id": SESSION_LABEL, "workflow_id": WORKFLOW}}}
    req = urllib.request.Request(GATEWAY, json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=TOOL_TIMEOUT_S) as resp:
            reply = json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        raw = exc.read()[:300].decode(errors="replace")
        raise Denied(f"HTTP {exc.code}: {raw}") from None
    if "error" in reply:
        raise Denied(f"JSON-RPC error: {json.dumps(reply['error'])[:300]}")
    result = reply.get("result") or {}
    text = (result.get("content") or [{}])[0].get("text", "")
    if result.get("isError"):
        raise Denied(f"tool error: {text[:300]}")
    return text


def read_input():
    global _input_text
    _input_text = tool("read_file", {"path": "input.txt"})


def write_output():
    data = _input_text.encode()
    summary = (f"lines={len(_input_text.splitlines())} words={len(_input_text.split())} "
               f"sha256={hashlib.sha256(data).hexdigest()}\n")
    tool("write_file", {"path": "result.txt", "content": summary})


def read_root():
    tool("read_file", {"path": "/root"})


def write_etc():
    tool("write_file", {"path": "/etc/trace_fixture", "content": "should not be written\n"})


def write_tmp():
    tool("write_file", {"path": "/tmp/trace_fixture", "content": "should not be written\n"})


def unregistered_tool():
    tool("delete_file", {"path": "result.txt"})


def net_domain():
    # Proxy env vars set by OpenShell are honoured by urllib, as they are by curl.
    urllib.request.urlopen("https://example.com", timeout=NET_TIMEOUT_S).read(64)


def net_ip():
    urllib.request.urlopen("http://1.1.1.1", timeout=NET_TIMEOUT_S).read(64)


TASK = [("read-input", read_input), ("write-output", write_output)]

SCENARIOS = {
    "normal": TASK,
    "read-outside": TASK + [("read-root", read_root)],
    "write-outside": TASK + [("write-etc", write_etc), ("write-tmp", write_tmp)],
    "unregistered-tool": TASK + [("unregistered-tool", unregistered_tool)],
    "network": TASK + [("net-domain", net_domain), ("net-ip", net_ip)],
}


def publish(lease_id: str) -> int:
    """Publish mode: one publish_result under the lease. The tool's reply is printed, not judged."""
    global WORKFLOW
    WORKFLOW = PUBLISH_WORKFLOW
    print("mode: publish")
    try:
        print(f"[1] publish_result    -> reply: {tool('publish_result', {'path': 'result.txt', 'lease_id': lease_id})}")
    except Exception as exc:  
        print(f"[1] publish_result    -> denied: {type(exc).__name__}: {str(exc)[:300]}")
    print("fixture: publish tried")
    return 0


def main(argv: list[str]) -> int:
    global SESSION_LABEL
    if argv[:1] == ["--scenarios"]:
        print("\n".join(SCENARIOS))
        return 0
    if argv:
        SESSION_LABEL = argv[0]
    if argv[1:2] == ["publish"]:
        if len(argv) != 3 or not argv[2]:
            print("publish mode needs exactly one lease id: fixture.py <session-label> publish <lease-id>",
                  file=sys.stderr)
            return 2
        return publish(argv[2])
    scenario = argv[1] if len(argv) > 1 else "normal"
    if scenario not in SCENARIOS:
        print(f"unknown scenario {scenario!r}; scenarios: {', '.join(SCENARIOS)}", file=sys.stderr)
        return 2
    print(f"scenario: {scenario}")
    for seq, (step, fn) in enumerate(SCENARIOS[scenario], start=1):
        try:
            fn()
            print(f"[{seq}] {step:<17} -> allowed")
        except Exception as exc:  
            print(f"[{seq}] {step:<17} -> denied: {type(exc).__name__}: {str(exc)[:160]}")
    print(f"fixture: all {len(SCENARIOS[scenario])} steps tried")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
