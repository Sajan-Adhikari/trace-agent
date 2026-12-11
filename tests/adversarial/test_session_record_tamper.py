"""The session record's tamper suite: every tampering with a copied run must be caught, with the findings each ROW names.
`restate` plays a holder of the software key who re-hashes the statement and re-signs.
"""
import base64
import hashlib
import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import pytest
from agentrust_trace import generate_key, sign_record
from cryptography.hazmat.primitives import serialization

import tamper

ROOT = Path(__file__).resolve().parents[2]

# Pinned runs: software normal, hardware normal (ECC608, with its EAT), and another hardware
# run to take an EAT from (read-outside).
SW_RUN = ROOT / "runs" / "20261209T173635Z-215b30bc"
HW_RUN = ROOT / "runs" / "20261209T173613Z-2b6a8720"
OTHER_HW_RUN = ROOT / "runs" / "20261209T173700Z-0cb895c5"
EAT = "session-record.eat.cbor"
TRACE_VERIFY = ROOT / "rae" / "target" / "release" / "trace-verify"
RAE = ROOT / "rae" / "target" / "release" / "rae"
SOFTWARE_KEY = ROOT / "secrets" / "trace_signing_key.pem"
RECORD = "session-record.trace.json"
STATEMENT = "session-provenance.json"


def load(p: Path) -> dict:
    return json.loads(p.read_text())


def save(p: Path, v: dict) -> None:
    p.write_text(json.dumps(v, indent=2) + "\n")


def software_key():
    return serialization.load_pem_private_key(SOFTWARE_KEY.read_bytes(), password=None)


def resign(d: Path, key=None) -> None:
    rec = load(d / RECORD)
    rec.pop("signature", None)
    save(d / RECORD, sign_record(rec, key or software_key()))


def restate(d: Path) -> None:
    """Re-hash every file the statement names, bind the statement in the record, re-sign with the trusted key."""
    s = load(d / STATEMENT)
    for e in s["subject"] + s["predicate"]["buildDefinition"]["resolvedDependencies"] + s["predicate"]["runDetails"]["byproducts"]:
        f = d / e["uri"]
        if e["name"] != "image" and f.is_file():
            e["digest"]["sha256"] = hashlib.sha256(f.read_bytes()).hexdigest()
    save(d / STATEMENT, s)
    rec = load(d / RECORD)
    rec["references"][0]["digest"] = "sha256:" + hashlib.sha256((d / STATEMENT).read_bytes()).hexdigest()
    save(d / RECORD, rec)
    resign(d)


def prepare(tmp: Path, run: Path = SW_RUN) -> tuple[Path, int, dict]:
    """A copy of `run` with its session record as the runner wrote it, without its appraisal; (dir, time to judge
    at, challenge)."""
    d = tmp / run.name
    shutil.copytree(run, d, symlinks=True)
    for pattern in ("appraisal*.json", "appraisal*.ear.jwt"):
        for p in d.glob(pattern):
            p.unlink()
    challenge = load(d / "challenge.json")
    assert load(d / RECORD)["iat"] <= challenge["issued_at"] + 60 + 300, "built too late to judge at the session's time"
    return d, challenge["issued_at"] + 60, challenge


def ledger(tmp: Path, challenge: dict, *, session=None, nonce=None, outcome=None, epoch_raised=False) -> Path:
    """A scratch RAE state directory: the session issued (as given), optionally with an outcome. Its current
    epoch is the run's own, or one above it when `epoch_raised` (the real epoch moves on with each recovery)."""
    state = tmp / "state"
    state.mkdir(exist_ok=True)
    issued = {"event": "issued", "state": "issued", "issuer": "rae", "agent": challenge["agent"], "epoch": challenge["epoch"],
              "session": session or challenge["session"], "nonce": nonce or challenge["nonce"],
              "issued_at": challenge["issued_at"], "expires_at": challenge["expires_at"]}
    lines = [issued]
    if outcome:
        lines.append({"event": "outcome", "session": issued["session"], "agent": challenge["agent"], "outcome": outcome,
                      "recorded_at": challenge["issued_at"] + 30, "checks": []})
    (state / "nonce-ledger.jsonl").write_text("".join(json.dumps(l) + "\n" for l in lines))
    epoch = challenge["epoch"] + (1 if epoch_raised else 0)
    (state / "epoch.json").write_text(json.dumps({"epoch": epoch, "issuer": "rae"}))
    return state


_FINDING = re.compile(r"^  - ([a-z_.-]+) \(([a-z]+)\): ")


def verify(d: Path, now: int, state: Path | None = None, keys: Path | None = None) -> set[tuple[str, str]]:
    args = [str(TRACE_VERIFY), str(d), "--now", str(now)]
    if keys:
        args += ["--keys-dir", str(keys)]
    if state:
        args += ["--state-dir", str(state)]
    out = subprocess.run(args, capture_output=True, text=True).stdout
    return {m.groups() for m in map(_FINDING.match, out.splitlines()) if m}


def dry_run(d: Path, now: int, state: Path, *extra: str) -> dict:
    out = subprocess.run([str(RAE), "--state-dir", str(state), "--now", str(now), "appraise", str(d),
                          "--keys-dir", str(ROOT / "trust/keys"), "--dry-run", *extra],
                         capture_output=True, text=True)
    return json.loads(out.stdout)


@dataclass
class Row:
    id: str
    mutate: Callable[[Path, dict], None]
    expect: set[tuple[str, str]]
    via: str = "verify"            # verify | ledger | dry
    later: int = 0                 # seconds after the session's time to judge at
    outcome: str | None = None     # for `dry`: the decision
    ledger: dict = field(default_factory=dict)
    reference: Callable[[dict], None] | None = None  # for `dry`: an edit to a copy of the reference values
    hw: bool = False               # on a copy of HW_RUN (ECC608-signed session record and its EAT)
    no_eat_key: bool = False       # verify with a keys directory that lacks the enrolled EAT key


def edit(rel: str, fn):
    def m(d, _):
        p = d / rel
        v = load(p)
        fn(v)
        save(p, v)
    return m


def audit(fn):
    return edit("gateway/cmcp-audit.json", lambda a: fn(a["entries"]))


def then_restate(m):
    return lambda d, c: (m(d, c), restate(d))


def then_resign(m):
    return lambda d, c: (m(d, c), resign(d))


def other_key_x(r):
    raw = generate_key().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    r["cnf"]["jwk"]["x"] = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def eat_from(run: Path):
    return lambda d, c: shutil.copyfile(run / EAT, d / EAT)


def delete(rel: str):
    return lambda d, c: (d / rel).unlink()


def flip_last_byte(rel: str):
    def m(d, _):
        raw = bytearray((d / rel).read_bytes())
        raw[-1] ^= 1
        (d / rel).write_bytes(bytes(raw))
    return m


def resigned_with_software(d, c):
    """The hardware record re-signed with the software key: its cnf becomes the software key's."""
    resign(d)


def append_comment(rel: str):
    def m(d, _):
        p = d / rel
        p.write_text(p.read_text() + "\n// edited after the session\n")
    return m


T = "tamper"
ROWS = [
    Row("clean", lambda d, c: None, set()),
    Row("clean-with-ledger", lambda d, c: None, set(), via="ledger"),
    Row("ocsf-decision-event-deleted", lambda d, c: tamper.delete_decision_event(d), {("session.file.openshell-ocsf", T)}),
    Row("effective-policy-path-changed", lambda d, c: tamper.mutate_policy(d), {("session.file.sandbox-enforce-policy-effective", T)}),
    Row("record-image-swapped", edit(RECORD, lambda r: r["build_provenance"].__setitem__("digest", "sha256:" + "0" * 64)),
        {("session.record.signature", T)}),
    Row("resigned-with-unknown-key", lambda d, c: resign(d, generate_key()), {("session.record.signature", T)}),
    Row("record-redated-and-resigned-by-another-key", then_resign(edit(RECORD, lambda r: r.__setitem__("iat", r["iat"] + 3600))),
        {("session.record.signature", T)}),
    Row("result-byte-flipped", lambda d, c: tamper.flip_byte("gateway/result.txt")(d), {("session.file.result", T)}),
    Row("catalog-deleted", lambda d, c: tamper.delete_file("gateway/catalog.json")(d), {("session.file.tool-catalog", T)}),
    Row("audit-entry-altered", audit(lambda e: e[1].__setitem__("policy_decision", "deny")), {("session.file.cmcp-audit", T)}),
    Row("audit-entry-altered-restated", then_restate(audit(lambda e: e[1].__setitem__("policy_decision", "deny"))),
        {("session.audit_chain", T)}),
    Row("audit-entry-removed-restated", then_restate(audit(lambda e: e.pop(1))), {("session.audit_chain", T)}),
    Row("audit-entries-reordered-restated", then_restate(audit(lambda e: e.insert(1, e.pop(2)))), {("session.audit_chain", T)}),
    Row("audit-session-end-removed-restated", then_restate(audit(lambda e: e.pop())), {("session.audit_chain", T)}),
    Row("record-tip-changed", edit(RECORD, lambda r: r["tool_transcript"].__setitem__("hash", "sha256:" + "1" * 64)),
        {("session.record.signature", T)}),
    Row("record-field-changed", edit(RECORD, lambda r: r.__setitem__("data_class", "confidential")), {("session.record.signature", T)}),
    Row("signature-malformed", edit(RECORD, lambda r: r.__setitem__("signature", "!!not-base64url!!")), {("session.record.signature", T)}),
    Row("profile-changed", edit(RECORD, lambda r: r.__setitem__("eat_profile", "tag:example.com,2026:other")), {("session.record.signature", T)}),
    Row("schema-broken", edit(RECORD, lambda r: r.__setitem__("data_class", 5)), {("session.record.signature", T)}),
    Row("cnf-not-the-trusted-key", edit(RECORD, other_key_x), {("session.record.signature", T)}),
    Row("iat-not-an-integer", edit(RECORD, lambda r: r.__setitem__("iat", "yesterday")), {("session.record.signature", T)}),
    Row("sandbox-policy-edited", append_comment("policy-source.yaml"), {("session.file.sandbox-enforce-policy", T)}),
    # Accepted gap: the claim still names the bundle cMCP loaded, and a software
    # run gets at best restrict.
    Row("cedar-edited-restated", then_restate(append_comment("gateway/policies/fixture.cedar")),
        {("eat.none", "incomplete")}, via="dry", outcome="restrict"),
    Row("not-issued-here", lambda d, c: None, {("session.ledger.unknown", "unjudgeable")}, via="ledger",
        ledger={"session": "another-session"}),
    Row("ledger-nonce-differs", lambda d, c: None, {("session.ledger.nonce", T)}, via="ledger", ledger={"nonce": "0" * 64}),
    Row("record-without-nonce-resigned", then_resign(edit(RECORD, lambda r: r["runtime"].pop("nonce"))),
        {("session.ledger.nonce", T)}, via="ledger"),
    Row("dry-clean-software", lambda d, c: None, {("eat.none", "incomplete")}, via="dry", outcome="restrict"),
    Row("dry-closed-session", lambda d, c: None, {("ledger.closed", "replay"), ("eat.none", "incomplete")}, via="dry",
        outcome="quarantine", ledger={"outcome": "restrict"}),
    Row("dry-after-the-window", lambda d, c: None, {("ledger.expired", "unjudgeable"), ("eat.none", "incomplete")}, via="dry",
        outcome="deny", later=1000),
    Row("dry-epoch-raised", lambda d, c: None, {("ledger.epoch", "replay"), ("eat.none", "incomplete")}, via="dry",
        outcome="quarantine", ledger={"epoch_raised": True}),
    Row("dry-ocsf-edited", lambda d, c: tamper.delete_decision_event(d), {("session.file.openshell-ocsf", T), ("eat.none", "incomplete")},
        via="dry", outcome="quarantine"),
    Row("dry-unapproved-image-and-policies", lambda d, c: None,
        {("refvalue.image_digest", "unapproved"), ("refvalue.policy.source_sha256", "unapproved"),
         ("refvalue.gateway.policy_bundle_hash", "unapproved"), ("eat.none", "incomplete")},
        via="dry", outcome="quarantine",
        reference=lambda ref: (ref.__setitem__("image_digest", "sha256:" + "2" * 64),
                               ref["fixtures"]["gateway"].__setitem__("policy.source_sha256", "sha256:" + "3" * 64),
                               ref["fixtures"]["gateway"].__setitem__("gateway.policy_bundle_hash", "sha256:" + "4" * 64))),
    Row("dry-no-approved-values-for-the-fixture", lambda d, c: None,
        {("refvalue.missing", "unjudgeable"), ("eat.none", "incomplete")}, via="dry", outcome="deny",
        reference=lambda ref: ref["fixtures"].pop("gateway")),
    Row("hw-clean", lambda d, c: None, set(), hw=True),
    Row("hw-clean-with-ledger", lambda d, c: None, set(), via="ledger", hw=True),
    Row("hw-eat-deleted", delete(EAT), {("session.eat.missing", T)}, hw=True),
    Row("hw-eat-byte-flipped", flip_last_byte(EAT), {("session.eat.signature", T)}, hw=True),
    Row("hw-eat-from-another-run", eat_from(OTHER_HW_RUN), {("session.eat.digest", T)}, hw=True),
    Row("hw-eat-enrollment-missing", lambda d, c: None, {("session.eat.enrollment", "unjudgeable")}, hw=True, no_eat_key=True),
    Row("hw-record-field-changed", edit(RECORD, lambda r: r.__setitem__("data_class", "confidential")),
        {("session.record.signature", T)}, hw=True),
    Row("hw-downgraded-to-software", resigned_with_software, {("session.eat.unexpected", T)}, hw=True),
    Row("dry-clean-hardware", lambda d, c: None, set(), via="dry", outcome="allow", hw=True),
    Row("dry-hw-unapproved-image", lambda d, c: None, {("refvalue.image_digest", "unapproved")},
        via="dry", outcome="quarantine", hw=True,
        reference=lambda ref: ref.__setitem__("image_digest", "sha256:" + "2" * 64)),
    Row("dry-hw-unapproved-sandbox-policy", lambda d, c: None, {("refvalue.policy.source_sha256", "unapproved")},
        via="dry", outcome="quarantine", hw=True,
        reference=lambda ref: ref["fixtures"]["gateway"].__setitem__("policy.source_sha256", "sha256:" + "3" * 64)),
    Row("dry-hw-unapproved-tool-call-policy", lambda d, c: None, {("refvalue.gateway.policy_bundle_hash", "unapproved")},
        via="dry", outcome="quarantine", hw=True,
        reference=lambda ref: ref["fixtures"]["gateway"].__setitem__("gateway.policy_bundle_hash", "sha256:" + "4" * 64)),
    Row("dry-hw-downgraded-eat-deleted", lambda d, c: (resign(d), (d / EAT).unlink()), {("eat.none", "incomplete")},
        via="dry", outcome="restrict", hw=True),
    Row("dry-hw-closed-session", lambda d, c: None, {("ledger.closed", "replay")}, via="dry", outcome="quarantine",
        ledger={"outcome": "allow"}, hw=True),
    Row("dry-hw-epoch-raised", lambda d, c: None, {("ledger.epoch", "replay"), ("eat.epoch", "replay")}, via="dry",
        outcome="quarantine", ledger={"epoch_raised": True}, hw=True),
    Row("dry-hw-eat-from-another-run", eat_from(OTHER_HW_RUN),
        {("session.eat.digest", T)}, via="dry", outcome="quarantine", hw=True),
    Row("dry-hw-audit-entry-altered", audit(lambda e: e[1].__setitem__("policy_decision", "deny")),
        {("session.file.cmcp-audit", T)}, via="dry", outcome="quarantine", hw=True),
    Row("dry-hw-resigned-with-unknown-key", lambda d, c: resign(d, generate_key()),
        {("session.record.signature", T)}, via="dry", outcome="quarantine", hw=True),
]


@pytest.mark.parametrize("row", ROWS, ids=[r.id for r in ROWS])
def test_row(row: Row, tmp_path):
    d, now, challenge = prepare(tmp_path, HW_RUN if row.hw else SW_RUN)
    row.mutate(d, challenge)
    at = now + row.later
    keys = None
    if row.no_eat_key:
        keys = tmp_path / "keys"
        shutil.copytree(ROOT / "trust" / "keys", keys)
        (keys / "ecc608-0x36-slot0.jwk.json").unlink()
    if row.via == "verify":
        assert verify(d, at, keys=keys) == row.expect
    elif row.via == "ledger":
        assert verify(d, at, ledger(tmp_path, challenge, **row.ledger)) == row.expect
    else:
        extra = []
        if row.reference:
            ref = load(ROOT / "trust" / "reference-values.json")
            row.reference(ref)
            save(tmp_path / "reference-values.json", ref)
            extra = ["--reference", str(tmp_path / "reference-values.json")]
        before = sorted((p, p.read_bytes()) for p in d.rglob("*") if p.is_file())
        v = dry_run(d, at, ledger(tmp_path, challenge, **row.ledger), *extra)
        assert {(f["check"], f["class"]) for f in v["findings"]} == row.expect, v
        assert v["outcome"] == row.outcome, v
        assert sorted((p, p.read_bytes()) for p in d.rglob("*") if p.is_file()) == before, "a dry run changed the run"
