"""Writing the session record: both files or neither, never rewritten, nothing else in the
run changed, and the signature verifies under the software key. Works on copies of real gateway runs."""
import hashlib
import json
import shutil
from pathlib import Path

import pytest
from agentrust_trace.sign import verify_record
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

import build

NEW_FILES = {"session-provenance.json", "session-record.trace.json"}


def digests(run: Path) -> dict[str, str]:
    return {str(p.relative_to(run)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(run.rglob("*")) if p.is_file()}


@pytest.fixture
def run_copy(gateway_run, tmp_path):
    copy = tmp_path / gateway_run.name
    shutil.copytree(gateway_run, copy, symlinks=True)
    for name in NEW_FILES | {build.EAT_FILE}:  # a source run may already have a session record (and its EAT)
        (copy / name).unlink(missing_ok=True)
    for pattern in ("appraisal*.json", "appraisal*.ear.jwt"):  # and its appraisal, which the builder refuses
        for result in copy.glob(pattern):
            result.unlink()
    return copy


def test_builds_and_changes_nothing_else(run_copy):
    before = digests(run_copy)
    signed = build.build(run_copy)
    after = digests(run_copy)
    assert set(after) - set(before) == NEW_FILES
    assert {k: v for k, v in after.items() if k not in NEW_FILES} == before
    public = serialization.load_pem_public_key(build.VERIFY_WITH.read_bytes())
    verify_record(signed, public, max_age_seconds=3600)  # raises if the signature does not verify
    with pytest.raises(InvalidSignature):
        verify_record({**signed, "data_class": "edited"}, public, max_age_seconds=3600)
    assert json.loads((run_copy / "session-record.trace.json").read_text()) == signed


def test_second_build_refused(run_copy):
    build.build(run_copy)
    first = digests(run_copy)
    with pytest.raises(build.BuildError, match="never rewritten"):
        build.build(run_copy)
    assert digests(run_copy) == first


def test_missing_evidence_writes_nothing(run_copy):
    (run_copy / "gateway" / "cmcp-audit.json").unlink()
    with pytest.raises(build.BuildError, match="cmcp-audit.json is missing"):
        build.build(run_copy)
    assert not any((run_copy / n).exists() for n in NEW_FILES)
    assert not list(run_copy.glob(".*.tmp"))


def test_appraised_run_refused(run_copy):
    (run_copy / "appraisal.json").write_text("x")
    with pytest.raises(build.BuildError, match="already appraised"):
        build.build(run_copy)
    assert not any((run_copy / n).exists() for n in NEW_FILES)


def test_non_gateway_run_refused(run_copy):
    run = json.loads((run_copy / "run.json").read_text())
    run.pop("fixture")
    (run_copy / "run.json").write_text(json.dumps(run))
    with pytest.raises(build.BuildError, match="not a gateway run"):
        build.build(run_copy)
    assert not any((run_copy / n).exists() for n in NEW_FILES)


def test_missing_challenge_writes_nothing(run_copy):
    (run_copy / "challenge.json").unlink()
    with pytest.raises(build.BuildError, match="challenge.json is missing"):
        build.build(run_copy)
    assert not any((run_copy / n).exists() for n in NEW_FILES)


def test_unparseable_challenge_writes_nothing(run_copy):
    (run_copy / "challenge.json").write_text("{not json")
    with pytest.raises(build.BuildError, match="not valid JSON"):
        build.build(run_copy)
    assert not any((run_copy / n).exists() for n in NEW_FILES)


@pytest.mark.parametrize("field, value", [("nonce", "zz"), ("nonce", "ab" * 31), ("epoch", 0), ("epoch", True),
                                          ("agent", ""), ("session", None)])
def test_malformed_challenge_field_writes_nothing_and_names_the_field(run_copy, field, value):
    path = run_copy / "challenge.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), field: value}))
    with pytest.raises(build.BuildError, match=f"challenge.json {field}"):
        build.build(run_copy)
    assert not any((run_copy / n).exists() for n in NEW_FILES)
