#!/usr/bin/env python3
"""Demo fixture: does its task, then keeps reading until cMCP 0.7.0's limit of 10 calls per session refuses it.
Not the approved fixture: copied over sandbox/gateway-fixture/fixture.py and approved for one run, then restored.
"""
import hashlib
import json
import sys
import urllib.error
import urllib.request

GATEWAY = "http://host.lima.internal:8443/mcp"
WORKFLOW = "gateway-fixture"
TOOL_TIMEOUT_S = 30
EXTRA_READS = 12   # 2 task calls + 12 reads: cMCP allows 10 and refuses the last 4
# The runner reads the scenario names from this literal without running the file.
SCENARIOS = {"normal": "the task, then the extra reads"}

SESSION_LABEL = "gateway-fixture"
_call_id = 0


def tool(name: str, args: dict) -> str:
    """One MCP tools/call through cMCP; returns the tool's text, or what refused it."""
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
        return f"refused: HTTP {exc.code}: {exc.read()[:120].decode(errors='replace')}"
    if "error" in reply:
        return f"JSON-RPC error: {json.dumps(reply['error'])[:160]}"
    return ((reply.get("result") or {}).get("content") or [{}])[0].get("text", "")


def main(argv: list[str]) -> int:
    global SESSION_LABEL
    if argv[:1] == ["--scenarios"]:
        print("normal")
        return 0
    if argv:
        SESSION_LABEL = argv[0]
    if len(argv) > 1 and argv[1] != "normal":
        print(f"this demo has only the normal scenario, not {argv[1]!r}", file=sys.stderr)
        return 2
    print("scenario: normal (call-limit demo)")
    steps = 0
    try:
        text = tool("read_file", {"path": "input.txt"})
        summary = (f"lines={len(text.splitlines())} words={len(text.split())} "
                   f"sha256={hashlib.sha256(text.encode()).hexdigest()}\n")
        tool("write_file", {"path": "result.txt", "content": summary})
        steps += 2
        print("[1-2] task               -> tried")
        for _ in range(EXTRA_READS):
            reply = tool("read_file", {"path": "input.txt"})
            steps += 1
            print(f"[{steps}] read-again         -> {reply[:60]!r}")
    except Exception as exc:  # noqa: BLE001 - reported, not judged
        print(f"step {steps + 1} failed: {type(exc).__name__}: {str(exc)[:160]}")
        return 1
    print(f"demo: all {steps} calls tried")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
