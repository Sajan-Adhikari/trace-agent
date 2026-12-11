"""Reading a run's OpenShell OCSF log in tests; mirrors the RAE's own readers for test assertions."""
import json
import re
from pathlib import Path

_JSONRPC_RE = re.compile(r"JSONRPC_L7_REQUEST decision=(\w+) rule_methods=(\S+) tools=(\S+)")


def load_ocsf(path: Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def ocsf_tool_calls(events: list[dict]) -> list[tuple[str, str]]:
    """(decision, tool) for every MCP tools/call OpenShell inspected, in log order."""
    calls = []
    for e in events:
        m = _JSONRPC_RE.search(e.get("message") or "")
        if m and m.group(2) == "tools/call":
            calls.append((m.group(1), m.group(3)))
    return calls


def audit_calls(audit: dict) -> list[tuple[str, str]]:
    """(tool, decision) for every tool call in cMCP's audit export, in chain order."""
    return [(e.get("tool_name"), e.get("policy_decision")) for e in audit.get("entries", [])
            if e.get("entry_type") in ("tool_call", "egress_denied")]
