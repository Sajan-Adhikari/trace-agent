"""session-provenance.json: an in-toto Statement v1 (SLSA provenance v1) naming every file of a gateway session.
It holds digests and parameters only. Reads the run directory and writes nothing.
"""
import hashlib
import json
from pathlib import Path

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
BUILD_TYPE = "urn:trace-agent:gateway-session:v2"
BUILDER_ID = "urn:trace-agent:control-plane:mac"

# The closed name sets, each name with its path in a gateway run directory.
DEPENDENCIES = {  # inputs; `image` is added separately, its uri is the pinned reference
    "sandbox-enforce-policy": "policy-source.yaml",
    "gateway-enforce-policy": "gateway/policies/fixture.cedar",
    "gateway-enforce-policy-manifest": "gateway/policies/manifest.json",
    "gateway-enforce-policy-schema": "gateway/policies/schema.cedarschema",
    "tool-catalog": "gateway/catalog.json",
    "fixture-script": "snapshot/sandbox/gateway-fixture/fixture.py",
    "fixture-input": "snapshot/gateway/input.txt",
    "challenge": "challenge.json",
}
BYPRODUCTS = {
    "cmcp-claim": "gateway/cmcp-claim.json",
    "cmcp-audit": "gateway/cmcp-audit.json",
    "openshell-ocsf": "ocsf.jsonl",
    "sandbox-enforce-policy-effective": "effective-policy.txt",
    "run": "run.json",
}
RESULT = ("result", "gateway/result.txt")


class ProvenanceError(Exception):
    """A file the statement must name is missing or unusable, so no statement can be written."""


def bound_file(run_dir: Path, uri: str) -> Path:
    """The regular file at `uri` inside `run_dir`, refusing a symlink anywhere on the path."""
    path = run_dir
    for part in Path(uri).parts:
        path = path / part
        if path.is_symlink():
            raise ProvenanceError(f"{uri}: {path.relative_to(run_dir)} is a symlink")
    if not path.is_file():
        raise ProvenanceError(f"{uri} is missing from the run")
    return path


def descriptor(run_dir: Path, name: str, uri: str) -> dict:
    data = bound_file(run_dir, uri).read_bytes()
    return {"name": name, "uri": uri, "digest": {"sha256": hashlib.sha256(data).hexdigest()}}


def load_json(run_dir: Path, uri: str) -> dict:
    try:
        value = json.loads(bound_file(run_dir, uri).read_text())
    except ValueError as exc:
        raise ProvenanceError(f"{uri} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ProvenanceError(f"{uri} is not a JSON object")
    return value


def image_descriptor(run: dict) -> dict:
    """The image as a dependency: its pinned reference, and the digest Docker reported for the container."""
    ref, image_id = run.get("image_ref"), run.get("image_id")
    if not (isinstance(ref, str) and "@sha256:" in ref):
        raise ProvenanceError(f"run.json image_ref {ref!r} is not a pinned reference")
    if not (isinstance(image_id, str) and image_id.startswith("sha256:")):
        raise ProvenanceError(f"run.json image_id {image_id!r} is not a sha256 digest")
    return {"name": "image", "uri": ref, "digest": {"sha256": image_id.removeprefix("sha256:")}}


def build_statement(run_dir: Path) -> dict:
    run_dir = Path(run_dir).resolve()
    run = load_json(run_dir, BYPRODUCTS["run"])
    challenge = load_json(run_dir, DEPENDENCIES["challenge"])
    scenario = run.get("scenario", "normal")  # a run.json without a scenario ran the task alone
    agent, session = challenge.get("agent"), challenge.get("session")
    for label, value in (("run.json scenario", scenario), ("challenge.json agent", agent),
                         ("challenge.json session", session)):
        if not (isinstance(value, str) and value):
            raise ProvenanceError(f"{label} is missing")

    dependencies = [image_descriptor(run)] + [descriptor(run_dir, n, u) for n, u in DEPENDENCIES.items()]
    byproducts = [descriptor(run_dir, n, u) for n, u in BYPRODUCTS.items()]
    # in-toto needs one subject: the result, or the audit chain when the session wrote none.
    if (run_dir / RESULT[1]).exists() or (run_dir / RESULT[1]).is_symlink():
        subject = [descriptor(run_dir, *RESULT)]
    else:
        subject = [next(b for b in byproducts if b["name"] == "cmcp-audit")]

    return {
        "_type": STATEMENT_TYPE,
        "subject": subject,
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": BUILD_TYPE,
                "externalParameters": {"agent": agent, "scenario": scenario},
                "internalParameters": {},
                "resolvedDependencies": dependencies,
            },
            "runDetails": {
                "builder": {"id": BUILDER_ID},
                "metadata": {"invocationId": session},
                "byproducts": byproducts,
            },
        },
    }
