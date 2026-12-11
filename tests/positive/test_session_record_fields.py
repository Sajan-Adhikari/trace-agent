"""The unsigned session record, built from a real gateway run: schema
valid, every field from its observed source, one reference, Level 0 labels."""
import base64
import hashlib
import json
from pathlib import Path

import jsonschema
import pytest

import provenance
import record as session_record

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = json.loads((ROOT / "rae" / "schema" / "trace-v0.2.json").read_text())


@pytest.fixture(scope="module")
def built(gateway_run):
    statement = json.dumps(provenance.build_statement(gateway_run)).encode()
    return gateway_run, statement, session_record.build_record(gateway_run, statement)


def claim(run):
    return json.loads((run / "gateway" / "cmcp-claim.json").read_text())


def test_schema_valid(built):
    _, _, rec = built
    jsonschema.Draft202012Validator(SCHEMA).validate({**rec, "signature": "AAAA"})


def test_agrees_with_the_claim(built):
    run, _, rec = built
    trace = claim(run)["trace"]
    assert rec["tool_transcript"] == {"hash": trace["tool_transcript"]["hash"],
                                      "call_count": trace["tool_transcript"]["call_count"]}
    assert rec["data_class"] == trace["data_class"]


def test_fields_from_the_run(built):
    run, _, rec = built
    challenge = json.loads((run / "challenge.json").read_text())
    image_id = json.loads((run / "run.json").read_text())["image_id"]
    nonce = base64.urlsafe_b64decode(rec["runtime"]["nonce"] + "=" * (-len(rec["runtime"]["nonce"]) % 4))
    assert nonce.hex() == challenge["nonce"]
    assert rec["subject"] == f"spiffe://trace-agent.local/sandbox/{challenge['session']}"
    assert rec["build_provenance"]["digest"] == image_id
    body = session_record.effective_policy_body(run)
    assert rec["policy"]["bundle_hash"] == "sha256:" + hashlib.sha256(body).hexdigest()
    expected = hashlib.sha256(f"{image_id}\n{rec['policy']['bundle_hash']}".encode()).hexdigest()
    assert rec["runtime"]["measurement"] == "sha256:" + expected


def test_one_reference(built):
    _, statement, rec = built
    assert rec["references"] == [{
        "rel": "session-provenance", "id": "session-provenance.json",
        "resolver": "trace-agent operator (local evidence bundle)",
        "digest": "sha256:" + hashlib.sha256(statement).hexdigest(),
    }]


def test_level_0_labels(built):
    run, _, rec = built
    assert rec["runtime"]["platform"] == "software-only"
    assert rec["origin"]["kind"] == "third-party-control-plane"
    assert rec["appraisal"]["status"] == "none"
    assert claim(run)["gateway"]["gateway_version"] in rec["origin"]["producer"]
    assert "OpenShell 0.0.116" in rec["origin"]["producer"]
