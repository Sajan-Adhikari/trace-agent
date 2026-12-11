#!/usr/bin/env python3
"""Build the cMCP tool catalog (gateway/state/catalog.json) from gateway/tool_server.py's own TOOLS list.
Deterministic. spawn.binary_digest pins the server file, so cMCP refuses a server changed since.
"""
import ast
import hashlib
import json
from pathlib import Path

GATEWAY = Path(__file__).resolve().parent
ROOT = GATEWAY.parent
SERVER = GATEWAY / "tool_server.py"
# Relative to gateway/, where cMCP runs, so the catalog hash is the same in every checkout.
INTERPRETER = "../.cmcp_env/bin/python"
OUT = GATEWAY / "state" / "catalog.json"

# Fixed, so the catalog does not change from run to run.
ADDED_AT = "2026-10-13T00:00:00Z"
APPROVED_BY = "trace-agent gateway-fixture"


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def server_tools() -> list[dict]:
    """TOOLS read from the server file as a literal: nothing in the file runs on the host."""
    for node in ast.parse(SERVER.read_text(), filename=str(SERVER)).body:
        if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["TOOLS"]:
            return ast.literal_eval(node.value)
    raise SystemExit(f"{SERVER} has no module-level TOOLS = [...] literal")


def build() -> bytes:
    binary_digest = sha256_bytes(SERVER.read_bytes())
    entries = []
    for tool in server_tools():
        definition = {"description": tool["description"], "input_schema": tool["inputSchema"]}
        canonical = json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        entries.append({
            "tool_name": tool["name"],
            "server": {
                "display_name": "trace-gateway-fixture-tools",
                "transport": "stdio",
                "spawn": {
                    "command": INTERPRETER,
                    "args": [SERVER.name],
                    "binary_digest": binary_digest,
                    "measure_target": f"./{SERVER.name}",
                },
            },
            "approved_definition": definition,
            "definition_hash": sha256_bytes(canonical.encode()),
            "compliance_domain": "public",
            "requires_baa": False,
            "sensitivity_level": "public",
            "added_at": ADDED_AT,
            "approved_by": APPROVED_BY,
        })
    return (json.dumps(entries, indent=2) + "\n").encode()


def main() -> int:
    data = build()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(data)
    print(f"{OUT.relative_to(ROOT)}  {sha256_bytes(data)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
