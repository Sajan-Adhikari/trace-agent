#!/usr/bin/env python3
"""Approved reference values for a session, and the check the runner makes against them."""
import argparse
import datetime
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
# Tools, not data: always this checkout's cMCP environment, also when checking a copy.
CMCP_PY = REPO / ".cmcp_env" / "bin" / "python"
REFERENCE_FILE = Path("trust") / "reference-values.json"
CONFIG = Path("scripts") / "lib" / "config.sh"
# The OPA policy bundle (same list as rae/src/appraisal/policy.rs BUNDLE_FILES). Its digest is the SHA-256 of
# the lines "<sha256-hex>  <name>\n" in name order: `shasum -a 256 <files> | shasum -a 256` in rae/policy.
POLICY_DIR = Path("rae") / "policy"
BUNDLE_FILES = ("appraisal.rego", "lease.rego", "operator.json")
BUNDLE_KEY = "opa_bundle_sha256"
# The firmware name and version every device EAT declares (firmware/protocol/eat-claims.md).
SWNAME = "trace_signer"
SWVERSION = "3"

# Per fixture: field -> file, relative to the root (the statement's `sandbox-enforce-policy` and the runner's
# POLICY). `approve` drops the block of a fixture that is not listed here.
FILES = {
    "gateway": {
        "policy.source_sha256": "sandbox/openshell-policy/gateway-fixture.yaml",
        # The agent's own code: the RAE compares it with the run's bound `fixture-script`.
        # The input is the agent's task and stays unapproved.
        "fixture.script_sha256": "sandbox/gateway-fixture/fixture.py",
    },
    # The publish sandbox's rule: checked by scripts/publish_result.sh before it creates the sandbox.
    # Never compared with a run: the RAE reads only fixtures.gateway.
    "gateway-publish": {
        "policy.source_sha256": "sandbox/openshell-policy/gateway-publish.yaml",
    },
}
# Per fixture: the repository paths a session uploads or serves. The input is snapshotted, not approved;
# the script is approved in FILES and compared by the RAE with this copy.
SNAPSHOT = {
    "gateway": ("sandbox/gateway-fixture", "gateway/input.txt"),
}
CATALOG = Path("gateway") / "state" / "catalog.json"
CEDAR = Path("gateway") / "cedar_policy_bundle"
CMCP_CONFIG = Path("gateway") / "cmcp-config.yaml"
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


class ReferenceValuesError(Exception):
    """The reference file or a file to measure cannot be read."""


def sha256_file(path: Path) -> str:
    try:
        return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        raise ReferenceValuesError(f"cannot read {path}: {exc}") from exc


def cmcp_values(root: Path) -> dict[str, str]:
    """Catalog and Cedar bundle hashes and the enforcement mode as cMCP computes them (the values its claim signs)."""
    catalog, cedar, config = (root / CATALOG).resolve(), (root / CEDAR).resolve(), (root / CMCP_CONFIG).resolve()
    if not catalog.is_file():
        raise ReferenceValuesError(f"{catalog} missing: build it first (gateway/build_catalog.py; the runner does)")
    if not CMCP_PY.exists():
        raise ReferenceValuesError(f"{CMCP_PY} missing: cannot compute the catalog and Cedar hashes")
    code = ("import json, sys; from cmcp_runtime.policy.bundle import load_policy_bundle; "
            "from cmcp_runtime.catalog.loader import load_catalog; from cmcp_runtime.config import load_config; "
            "from cmcp_runtime.audit.trace_claim import _ENFORCEMENT_MODE_MAP; "
            "mode = load_config(sys.argv[3]).attestation.enforcement_mode; "
            "print(json.dumps([load_catalog(sys.argv[1]).catalog_hash, load_policy_bundle(sys.argv[2]).bundle_hash, "
            "_ENFORCEMENT_MODE_MAP[mode]]))")
    # cMCP starts in gateway/, and its config's paths are relative to that directory.
    proc = subprocess.run([str(CMCP_PY), "-I", "-c", code, str(catalog), str(cedar), str(config)],
                          capture_output=True, text=True, timeout=60, cwd=config.parent)
    if proc.returncode != 0:
        raise ReferenceValuesError(f"cMCP could not load the catalog, the Cedar bundle or its config: {proc.stderr.strip()[-300:]}")
    catalog_hash, bundle_hash, mode = json.loads(proc.stdout)
    return {"gateway.catalog_hash": catalog_hash, "gateway.policy_bundle_hash": bundle_hash,
            "gateway.enforcement_mode": mode}


def snapshot(fixture: str, out: Path, root: Path = REPO) -> list[str]:
    copied = []
    for rel in SNAPSHOT[fixture]:
        src, dst = root / rel, out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            if src.is_dir():
                shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            else:
                shutil.copy2(src, dst)
        except OSError as exc:
            raise ReferenceValuesError(f"cannot snapshot {src}: {exc}") from exc
        copied.append(rel)
    return copied


def current_values(fixture: str, root: Path = REPO) -> dict[str, str]:
    values = {field: sha256_file(root / rel) for field, rel in FILES[fixture].items()}
    if fixture == "gateway":
        values.update(cmcp_values(root))
    return dict(sorted(values.items()))


def firmware_values() -> dict[str, str]:
    return {"swname": SWNAME, "swversion": SWVERSION}


def policy_digest(root: Path = REPO) -> str | None:
    """Digest of the OPA policy bundle, or None while one of its files does not exist."""
    paths = [root / POLICY_DIR / name for name in sorted(BUNDLE_FILES)]
    if not all(p.is_file() for p in paths):
        return None
    listing = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in paths)
    return "sha256:" + hashlib.sha256(listing.encode()).hexdigest()


def load_reference(root: Path = REPO) -> dict:
    path = root / REFERENCE_FILE
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError as exc:
        raise ReferenceValuesError(f"{path} is missing: no reference values to check against") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise ReferenceValuesError(f"{path} is unreadable: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("fixtures"), dict):
        raise ReferenceValuesError(f"{path} has no 'fixtures' section")
    return data


def differences(fixture: str, image: str, root: Path = REPO) -> list[tuple[str, str | None, str]]:
    """(field, approved, current) for every value that differs; empty when all match."""
    ref = load_reference(root)
    approved = ref["fixtures"].get(fixture)
    if not isinstance(approved, dict) or not approved:
        raise ReferenceValuesError(f"{root / REFERENCE_FILE} has no reference values for the {fixture} fixture")
    current = current_values(fixture, root)
    current["image_digest"] = image
    current[BUNDLE_KEY] = policy_digest(root) or "<missing policy bundle file>"
    approved = dict(approved, image_digest=ref.get("image_digest"), **{BUNDLE_KEY: ref.get(BUNDLE_KEY)})
    fields = sorted(set(approved) | set(current))
    return [(f, approved.get(f), current.get(f, "<not measured>")) for f in fields
            if approved.get(f) != current.get(f)]


def pinned_image(root: Path = REPO) -> str:
    try:
        text = (root / CONFIG).read_text()
    except OSError as exc:
        raise ReferenceValuesError(f"cannot read {root / CONFIG}: {exc}") from exc
    m = re.search(r'^IMAGE_REF="[^"@]+@(sha256:[0-9a-f]{64})"', text, re.M)
    if not m:
        raise ReferenceValuesError(f"no IMAGE_REF=...@sha256:<digest> line in {root / CONFIG}")
    return m.group(1)


def approve(fixtures: list[str], image: str | None, root: Path = REPO) -> list[str]:
    """Rewrite the reference file with the current values; return one line per change."""
    path = root / REFERENCE_FILE
    try:
        ref = load_reference(root)
    except ReferenceValuesError:
        if path.exists():
            raise
        ref = {"fixtures": {}}
    image = image or pinned_image(root)
    if not _DIGEST.match(image):
        raise ReferenceValuesError(f"image digest must be sha256:<64 hex>, got {image!r}")
    changes = []
    for name in sorted(set(ref["fixtures"]) - set(FILES)):
        changes.append(f"{name}: removed (no longer a fixture)")
        del ref["fixtures"][name]
    if ref.get("image_digest") != image:
        changes.append(f"image_digest: {ref.get('image_digest')} -> {image}")
    ref["image_digest"] = image
    for fixture in fixtures:
        old = ref["fixtures"].get(fixture) or {}
        new = current_values(fixture, root)
        for field in sorted(set(old) | set(new)):
            if field not in new:
                changes.append(f"{fixture} {field}: {old[field]} removed (no longer approved)")
            elif old.get(field) != new[field]:
                changes.append(f"{fixture} {field}: {old.get(field)} -> {new[field]}")
        ref["fixtures"][fixture] = new
    firmware = firmware_values()
    for field in sorted(firmware):
        old_value = (ref.get("device_firmware") or {}).get(field)
        if old_value != firmware[field]:
            changes.append(f"device_firmware.{field}: {old_value} -> {firmware[field]}")
    digest = policy_digest(root)
    if digest is None:
        changes.append(f"{BUNDLE_KEY}: a file of {root / POLICY_DIR} ({', '.join(BUNDLE_FILES)}) does not exist, not approved")
    elif ref.get(BUNDLE_KEY) != digest:
        changes.append(f"{BUNDLE_KEY}: {ref.get(BUNDLE_KEY)} -> {digest}")
    ref = {
        "about": ("Approved reference values. Fixture keys name each value. run_fixture_session.sh refuses a session "
                  "that differs, including the OPA policy bundle; the RAE compares them with each run's cMCP claim "
                  "(catalog, Cedar) and statement digests and evaluates the policy bundle only if its digest "
                  "matches. Change only with: "
                  ".trace_env/bin/python evidence/reference_values.py approve --fixture <name>"),
        "approved_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "image_digest": ref["image_digest"],
        "device_firmware": firmware,
        **({BUNDLE_KEY: digest} if digest else {}),
        "fixtures": dict(sorted(ref["fixtures"].items())),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(ref, indent=2) + "\n")
    return changes


def short(digest: str | None) -> str:
    return digest[:23] + "…" if digest and digest.startswith("sha256:") else str(digest)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", type=Path, default=REPO, help=argparse.SUPPRESS)  # tests run on a copy
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="compare the current files with the reference values")
    c.add_argument("--fixture", choices=sorted(FILES), required=True)
    c.add_argument("--image", required=True, help="the image digest the session will run (sha256:...)")
    n = sub.add_parser("snapshot", help="copy the files a session uploads, keeping their repository paths")
    n.add_argument("--fixture", choices=sorted(SNAPSHOT), required=True)
    n.add_argument("--out", type=Path, required=True)
    a = sub.add_parser("approve", help="make the current values the approved ones")
    a.add_argument("--fixture", choices=sorted(FILES) + ["all"], required=True)
    a.add_argument("--image", help="image digest to approve (default: the pinned IMAGE_REF)")
    args = ap.parse_args(argv)
    root = args.root.resolve()
    try:
        if args.cmd == "approve":
            fixtures = sorted(FILES) if args.fixture == "all" else [args.fixture]
            if args.fixture in ("gateway", "all"):
                subprocess.run([sys.executable, str(root / "gateway" / "build_catalog.py")],
                               check=True, capture_output=True, timeout=60)
            changes = approve(fixtures, args.image, root)
            for line in changes or ["no change: the reference values already match"]:
                print(line)
            print(f"wrote {root / REFERENCE_FILE}")
            return 0
        if args.cmd == "snapshot":
            for rel in snapshot(args.fixture, args.out, root):
                print(f"snapshot: {rel}")
            return 0
        diffs = differences(args.fixture, args.image, root)
    except (ReferenceValuesError, subprocess.CalledProcessError) as exc:
        print(f"reference values: cannot check: {exc}")
        return 2
    if not diffs:
        print(f"reference values: {args.fixture} fixture matches {REFERENCE_FILE}")
        return 0
    print(f"reference values: REFUSED, the {args.fixture} session differs from {REFERENCE_FILE}:")
    width = max(len(f) for f, _, _ in diffs)
    for field, approved, current in diffs:
        print(f"  {field:<{width}}  approved {short(approved)}  current {short(current)}")
    print("If the change is intended, approve it (the file change then shows in git):\n"
          f"  .trace_env/bin/python evidence/reference_values.py approve --fixture {args.fixture}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
