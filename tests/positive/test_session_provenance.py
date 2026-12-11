"""The session statement, built from a copy of a real gateway
run: every evidence file named once by run-relative path and SHA-256, the subject rule, and refused symlinks."""
import hashlib
import shutil
from pathlib import Path

import pytest

import provenance

DEPENDENCY_NAMES = ["image", "sandbox-enforce-policy", "gateway-enforce-policy", "gateway-enforce-policy-manifest",
                    "gateway-enforce-policy-schema", "tool-catalog", "fixture-script", "fixture-input", "challenge"]
BYPRODUCT_NAMES = ["cmcp-claim", "cmcp-audit", "openshell-ocsf", "sandbox-enforce-policy-effective", "run"]


@pytest.fixture
def run_copy(gateway_run, tmp_path):
    copy = tmp_path / gateway_run.name
    shutil.copytree(gateway_run, copy, symlinks=True)
    return copy


def entries(statement):
    p = statement["predicate"]
    return p["buildDefinition"]["resolvedDependencies"], p["runDetails"]["byproducts"]


def test_shape(run_copy):
    s = provenance.build_statement(run_copy)
    assert s["_type"] == "https://in-toto.io/Statement/v1"
    assert s["predicateType"] == "https://slsa.dev/provenance/v1"
    bd = s["predicate"]["buildDefinition"]
    assert bd["buildType"] == "urn:trace-agent:gateway-session:v2"
    assert set(bd["externalParameters"]) == {"agent", "scenario"}
    assert s["predicate"]["runDetails"]["builder"] == {"id": "urn:trace-agent:control-plane:mac"}
    assert s["predicate"]["runDetails"]["metadata"] == {"invocationId": run_copy.name}


def test_every_file_named_once_with_its_digest(run_copy):
    deps, byproducts = entries(provenance.build_statement(run_copy))
    assert [d["name"] for d in deps] == DEPENDENCY_NAMES
    assert [b["name"] for b in byproducts] == BYPRODUCT_NAMES
    for entry in deps[1:] + byproducts:  # deps[0] is the image, named by its pinned reference
        uri = entry["uri"]
        assert not uri.startswith("/") and ".." not in Path(uri).parts
        assert entry["digest"] == {"sha256": hashlib.sha256((run_copy / uri).read_bytes()).hexdigest()}
    assert "@sha256:" in deps[0]["uri"]


def test_subject_is_the_result(run_copy):
    s = provenance.build_statement(run_copy)
    assert [x["name"] for x in s["subject"]] == ["result"]
    assert s["subject"][0]["uri"] == "gateway/result.txt"


def test_subject_is_the_audit_chain_without_a_result(run_copy):
    (run_copy / "gateway" / "result.txt").unlink()
    s = provenance.build_statement(run_copy)
    assert [x["name"] for x in s["subject"]] == ["cmcp-audit"]


def test_symlink_refused(run_copy, tmp_path):
    target = run_copy / "ocsf.jsonl"
    outside = tmp_path / "elsewhere.jsonl"
    shutil.move(target, outside)
    target.symlink_to(outside)
    with pytest.raises(provenance.ProvenanceError, match="symlink"):
        provenance.build_statement(run_copy)


def test_missing_file_refused(run_copy):
    (run_copy / "gateway" / "cmcp-claim.json").unlink()
    with pytest.raises(provenance.ProvenanceError, match="cmcp-claim.json is missing"):
        provenance.build_statement(run_copy)
