"""session-record.trace.json before signing: the TRACE v0.2 record of a gateway session.
Every field comes from a file in the run directory; its one reference is session-provenance.json.
"""
import base64
import hashlib
import json
from pathlib import Path

from agentrust_trace.adapters.sandbox import SandboxSessionResult, TraceSandboxAdapter
from agentrust_trace.models import TrustRecord

from provenance import BYPRODUCTS, DEPENDENCIES, ProvenanceError, bound_file, load_json

STATEMENT_FILE = "session-provenance.json"
TRUST_DOMAIN = "trace-agent.local"
RESOLVER = "trace-agent operator (local evidence bundle)"
CALL_ENTRY_TYPES = ("tool_call", "egress_denied")  # the audit entries cMCP counts as tool calls


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def effective_policy_body(run_dir: Path) -> bytes:
    """The YAML after the `---` line of `openshell policy get --full`: the policy OpenShell enforced."""
    lines = bound_file(run_dir, BYPRODUCTS["sandbox-enforce-policy-effective"]).read_text().splitlines(keepends=True)
    for i, line in enumerate(lines):
        if line.strip() == "---" and "".join(lines[i + 1:]).strip():
            return "".join(lines[i + 1:]).encode()
    raise ProvenanceError("effective-policy.txt has no policy body after '---'")


def transcript(audit: dict) -> dict:
    """The audit chain's tip and its number of tool calls: what TRACE's tool_transcript holds."""
    entries = audit.get("entries")
    if not (isinstance(entries, list) and entries and isinstance(entries[-1].get("entry_hash"), str)):
        raise ProvenanceError("cmcp-audit.json has no entries ending in an entry_hash")
    calls = sum(1 for e in entries if e.get("entry_type") in CALL_ENTRY_TYPES)
    return {"hash": "sha256:" + entries[-1]["entry_hash"], "call_count": calls}


def openshell_version(run_dir: Path) -> str:
    """The version the sandbox supervisor reports in its own OCSF events."""
    for line in bound_file(run_dir, BYPRODUCTS["openshell-ocsf"]).read_text().splitlines():
        if line.strip():
            version = json.loads(line).get("metadata", {}).get("product", {}).get("version")
            if isinstance(version, str) and version:
                return version
    raise ProvenanceError("ocsf.jsonl names no OpenShell version")


def build_record(run_dir: Path, statement_bytes: bytes) -> dict:
    run_dir = Path(run_dir).resolve()
    challenge = load_json(run_dir, DEPENDENCIES["challenge"])
    run = load_json(run_dir, BYPRODUCTS["run"])
    claim = load_json(run_dir, BYPRODUCTS["cmcp-claim"])
    audit = load_json(run_dir, BYPRODUCTS["cmcp-audit"])
    data_class = (claim.get("trace") or {}).get("data_class")
    cmcp_version = (claim.get("gateway") or {}).get("gateway_version")
    if not (isinstance(data_class, str) and isinstance(cmcp_version, str)):
        raise ProvenanceError("cmcp-claim.json has no trace.data_class or gateway.gateway_version")
    try:
        nonce = bytes.fromhex(challenge["nonce"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ProvenanceError("challenge.json has no hex nonce") from exc

    adapter = TraceSandboxAdapter(
        model_provider="none",
        model_id="deterministic-fixture",
        data_class=data_class,
        enforcement_mode="enforce",
        appraisal_verifier="urn:trace-agent:rae:not-yet-appraised",
        appraisal_status="none",
    )
    session = SandboxSessionResult(
        sandbox_id=f"spiffe://{TRUST_DOMAIN}/sandbox/{challenge['session']}",
        image_digest=run["image_id"],
        policy_bundle_bytes=effective_policy_body(run_dir),
        decisions=[],  # tool_transcript is replaced by the audit chain below
    )
    record = adapter.build_trust_record(session)
    record["runtime"] = {**record["runtime"], "nonce": b64url(nonce)}
    record["tool_transcript"] = transcript(audit)
    record["origin"] = {
        "kind": "third-party-control-plane",
        "producer": (f"cMCP {cmcp_version} gateway audit chain (tool-call transcript); "
                     f"NVIDIA OpenShell {openshell_version(run_dir)} sandbox supervisor (OCSF)"),
        "ingested_at": record["iat"],
    }
    record["references"] = [{
        "rel": "session-provenance", "id": STATEMENT_FILE, "resolver": RESOLVER,
        "digest": "sha256:" + hashlib.sha256(statement_bytes).hexdigest(),
    }]
    TrustRecord.model_validate(record)
    return record
