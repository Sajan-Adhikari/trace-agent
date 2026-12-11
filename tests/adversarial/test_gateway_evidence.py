"""The builder gathers gateway evidence and the RAE judges it: each test breaks one piece of a copied run.
Evidence it cannot build from writes nothing; evidence that does not check out is written and appraised.
"""
import json
import shutil
import subprocess
import sys

import pytest
from agentrust_trace import sign_record
from cryptography.hazmat.primitives import serialization

from rae_case import Case
from runs import ROOT

BUILD = ROOT / "evidence" / "session_record" / "build.py"
WRITTEN = ("session-provenance.json", "session-record.trace.json", "session-record.eat.cbor")


def corrupt(rel: str):
    return lambda d: (d / rel).write_text("{ not json")


# Evidence the builder cannot build from: (what is missing, how, a phrase its message must contain)
INPUT_CASES = [
    ("audit export unreadable", corrupt("gateway/cmcp-audit.json"), "cmcp-audit.json"),
    ("claim unreadable", corrupt("gateway/cmcp-claim.json"), "cmcp-claim.json"),
]


@pytest.fixture
def run_copy(gateway_run, tmp_path):
    copy = tmp_path / "source" / gateway_run.name
    shutil.copytree(gateway_run, copy)
    for name in WRITTEN:
        (copy / name).unlink(missing_ok=True)
    for pattern in ("appraisal*.json", "appraisal*.ear.jwt"):
        for ear in copy.glob(pattern):
            ear.unlink()
    return copy


def build_with_software_signer(copy) -> subprocess.CompletedProcess:
    """Build the copy's session record, then re-date it to the source run's collection time and re-sign it,
    so it can be appraised at the session's own time."""
    proc = subprocess.run([sys.executable, str(BUILD), str(copy), "--signer", "software"],
                          capture_output=True, text=True, timeout=120)
    if proc.returncode == 0:
        challenge = json.loads((copy / "challenge.json").read_text())
        path = copy / "session-record.trace.json"
        record = json.loads(path.read_text())
        record.pop("signature")
        iat = challenge["issued_at"] + 30
        record.update(iat=iat)
        record["appraisal"]["timestamp"] = iat
        record["origin"]["ingested_at"] = iat
        key = serialization.load_pem_private_key((ROOT / "secrets" / "trace_signing_key.pem").read_bytes(), password=None)
        path.write_text(json.dumps(sign_record(record, key), indent=2) + "\n")
    return proc


def written(copy) -> list[str]:
    return [n for n in WRITTEN if (copy / n).exists()]


@pytest.mark.parametrize("name, mutate, expect", INPUT_CASES, ids=[c[0] for c in INPUT_CASES])
def test_missing_gateway_evidence_writes_nothing(name, mutate, expect, run_copy):
    mutate(run_copy)

    proc = build_with_software_signer(run_copy)

    out = proc.stdout + proc.stderr
    assert proc.returncode != 0, f"collection succeeded: {out[-300:]}"
    assert written(run_copy) == []
    assert expect in out, f"expected {expect!r} in: {out[-300:]}"


def appraise(run_copy, tmp_path, name: str) -> tuple[int, dict]:
    return Case(tmp_path, run_copy, name).appraise()


def test_ocsf_allow_event_removed_is_written_and_appraised_incomplete(run_copy, tmp_path):
    ocsf = run_copy / "ocsf.jsonl"
    lines = ocsf.read_text().splitlines()
    drop = next(i for i, l in enumerate(lines) if "JSONRPC_L7_REQUEST decision=allow" in l)
    ocsf.write_text("\n".join(lines[:drop] + lines[drop + 1:]) + "\n")

    proc = build_with_software_signer(run_copy)

    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-300:]
    code, verdict = appraise(run_copy, tmp_path, "logs-disagree")
    assert code == 0, verdict
    assert verdict["outcome"] == "restrict", verdict
    assert "transcript not complete within its scope" in verdict["reasons"], verdict["reasons"]
    assert not [f for f in verdict["findings"] if f["class"] == "tamper"], verdict["findings"]


@pytest.mark.parametrize("scenario", [None, "network"], ids=["no scenario key", "scenario network"])
def test_statement_records_the_scenario_from_run_json(scenario, run_copy):
    run = json.loads((run_copy / "run.json").read_text())
    run.pop("scenario", None)
    if scenario:
        run["scenario"] = scenario
    (run_copy / "run.json").write_text(json.dumps(run, indent=2))

    proc = build_with_software_signer(run_copy)

    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-300:]
    statement = json.loads((run_copy / "session-provenance.json").read_text())
    assert statement["predicate"]["buildDefinition"]["externalParameters"]["scenario"] == (scenario or "normal")
