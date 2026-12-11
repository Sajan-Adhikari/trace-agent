mod common;

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use common::repo;
use serde_json::{Value, json};
use trace_verify::appraisal::policy;
use trace_verify::lease::LeaseTerms;

fn opa() -> PathBuf {
    PathBuf::from("opa")
}

fn policy_dir() -> PathBuf {
    repo().join(policy::POLICY_DIR)
}

fn approving(digest: &str) -> Result<Value, String> {
    Ok(json!({ policy::REFERENCE_KEY: digest }))
}

fn bundle_copy() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    for name in policy::BUNDLE_FILES {
        std::fs::copy(policy_dir().join(name), tmp.path().join(name)).unwrap();
    }
    tmp
}

fn normal_input() -> Value {
    json!({"agent": "gateway-fixture", "session": "s", "epoch": 1, "findings": [], "facts": {
        "tool_calls": [{"tool": "read_file", "decision": "allow"}, {"tool": "write_file", "decision": "allow"}],
        "openshell_tool_calls": [], "destinations": [], "input_served": true, "transcript_complete": true}})
}

fn with_finding(check: &str, class: &str) -> Value {
    let mut input = normal_input();
    input["findings"] = json!([{"check": check, "class": class, "detail": "x"}]);
    input
}

#[test]
fn bundle_digest_is_reproducible_with_shasum() {
    let bundle = policy::load_bundle(&policy_dir()).unwrap();
    let out = Command::new("sh")
        .arg("-c")
        .arg("shasum -a 256 appraisal.rego lease.rego operator.json | shasum -a 256")
        .current_dir(policy_dir())
        .output()
        .unwrap();
    let hex = String::from_utf8(out.stdout).unwrap().split_whitespace().next().unwrap().to_owned();
    assert_eq!(bundle.digest, format!("sha256:{hex}"));
}

#[test]
fn missing_file_is_an_error_and_extra_files_are_ignored() {
    let tmp = bundle_copy();
    let digest = policy::load_bundle(tmp.path()).unwrap().digest;
    std::fs::write(tmp.path().join("extra.rego"), "package rae.extra\n\nx := 1\n").unwrap();
    std::fs::write(tmp.path().join("extra_test.rego"), "package rae.extra_test\n").unwrap();
    assert_eq!(policy::load_bundle(tmp.path()).unwrap().digest, digest);
    std::fs::remove_file(tmp.path().join("operator.json")).unwrap();
    assert!(policy::load_bundle(tmp.path()).unwrap_err().contains("operator.json"));
}

#[test]
fn edited_bundle_is_refused_naming_both_digests() {
    let approved = policy::load_bundle(&policy_dir()).unwrap().digest;
    let tmp = bundle_copy();
    let op = tmp.path().join("operator.json");
    std::fs::write(&op, std::fs::read_to_string(&op).unwrap().replace("\"ttl_seconds\": 600", "\"ttl_seconds\": 601")).unwrap();
    let edited = policy::load_bundle(tmp.path()).unwrap();
    let err = policy::approved(&edited, &approving(&approved)).unwrap_err();
    assert!(err.contains(&approved) && err.contains(&edited.digest), "{err}");
    assert!(policy::approved(&edited, &Err("gone".into())).is_err());
    assert!(policy::approved(&edited, &Ok(json!({}))).is_err());
}

#[test]
fn approved_bundle_is_the_repository_bundle() {
    let reference = trace_verify::appraisal::refvalues::load(&repo().join("trust").join(trace_verify::appraisal::refvalues::REFERENCE_FILE));
    let bundle = policy::load_bundle(&policy_dir()).unwrap();
    assert_eq!(policy::approved(&bundle, &reference).unwrap(), bundle.digest);
}

#[test]
fn decisions_carry_obligations_and_lease_terms() {
    let bundle = policy::load_bundle(&policy_dir()).unwrap();
    let d = policy::evaluate(&bundle, &opa(), &normal_input()).unwrap();
    assert_eq!(d.outcome, "allow");
    assert!(d.obligations.is_empty());
    assert_eq!(
        d.lease,
        Some(LeaseTerms { capabilities: vec!["publish_result".into()], approval: vec!["publish_result".into()], ttl_seconds: 600 })
    );

    let d = policy::evaluate(&bundle, &opa(), &with_finding("eat.none", "incomplete")).unwrap();
    assert_eq!((d.outcome.as_str(), d.lease), ("restrict", None));

    let d = policy::evaluate(&bundle, &opa(), &with_finding("transcript.hash", "tamper")).unwrap();
    assert_eq!(d.outcome, "quarantine");
    assert_eq!(d.reasons, vec!["transcript.hash (tamper)"]);
    assert_eq!(d.obligations, vec!["preserve_evidence", "rebuild_sandbox", "raise_epoch", "fresh_session"]);
    assert_eq!(d.lease, None);
}

#[test]
fn the_hashed_bytes_are_evaluated_not_the_files() {
    let tmp = bundle_copy();
    let bundle = policy::load_bundle(tmp.path()).unwrap();
    // Replaced on disk after the digest was taken: OPA must not see this.
    std::fs::write(
        tmp.path().join("lease.rego"),
        "package rae.lease\n\ndecision := {\"outcome\": \"deny\", \"reasons\": [\"swapped\"], \"obligations\": [], \"lease\": null}\n",
    )
    .unwrap();
    let d = policy::evaluate(&bundle, &opa(), &normal_input()).unwrap();
    assert_eq!(d.outcome, "allow");
}

#[test]
fn slow_opa_times_out() {
    let tmp = tempfile::tempdir().unwrap();
    let slow = tmp.path().join("opa");
    std::fs::write(&slow, "#!/bin/sh\nsleep 5\n").unwrap();
    std::fs::set_permissions(&slow, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let bundle = policy::load_bundle(&policy_dir()).unwrap();
    let err = policy::evaluate_within(&bundle, &slow, &normal_input(), Duration::from_millis(200)).unwrap_err();
    assert!(err.contains("did not answer"), "{err}");
}

fn evaluate_decision(decision: &str) -> Result<policy::Decision, String> {
    let tmp = bundle_copy();
    std::fs::write(tmp.path().join("lease.rego"), format!("package rae.lease\n\n{decision}\n")).unwrap();
    policy::evaluate(&policy::load_bundle(tmp.path()).unwrap(), &opa(), &normal_input())
}

#[test]
fn unknown_or_missing_outcome_is_refused() {
    let err = |d: &str| evaluate_decision(d).unwrap_err();
    assert!(err("decision := {\"outcome\": \"maybe\", \"reasons\": [], \"obligations\": []}").contains("unknown outcome"));
    assert!(err("other := 1").contains("no decision"));
    assert!(err("decision := {\"outcome\": \"deny\", \"obligations\": []}").contains("no reasons"));
    assert!(err("decision := ").contains("OPA failed"));
}

/// `opa eval --format json` output holding `value`.
fn opa_output(value: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"result": [{"expressions": [{"value": value, "text": "q"}]}]})).unwrap()
}

fn parse(value: Value) -> Result<policy::Decision, String> {
    policy::parse(&opa_output(value))
}

#[test]
fn malformed_lease_terms_are_refused() {
    let lease = |terms: Value| json!({"outcome": "allow", "reasons": [], "obligations": [], "lease": terms});
    let ok = json!({"capabilities": ["read_file"], "ttl_seconds": 300});
    assert!(parse(lease(ok.clone())).is_ok());
    assert!(parse(json!({"outcome": "allow", "reasons": [], "obligations": []})).unwrap_err().contains("without lease terms"));
    assert!(parse(json!({"outcome": "restrict", "reasons": [], "obligations": [], "lease": ok})).unwrap_err().contains("attached lease terms"));
    assert!(parse(json!({"outcome": "deny", "reasons": [], "obligations": ["fresh_session"], "lease": ok})).unwrap_err().contains("attached lease terms"));
    for ttl in [json!(1.5), json!("300")] {
        assert!(parse(lease(json!({"capabilities": ["read_file"], "ttl_seconds": ttl}))).is_err(), "ttl {ttl}");
    }
    assert!(parse(lease(json!({"capabilities": [7], "ttl_seconds": 300}))).unwrap_err().contains("strings"));
    assert!(parse(lease(json!({"capabilities": ["read_file", "read_file"], "ttl_seconds": 300}))).unwrap_err().contains("twice"));
    for bad in ["Read_file", "read-file", "", "read file"] {
        assert!(parse(lease(json!({"capabilities": [bad], "ttl_seconds": 300}))).unwrap_err().contains("[a-z0-9_]"), "{bad:?}");
    }
    assert!(parse(lease(json!({"ttl_seconds": 300}))).unwrap_err().contains("no capabilities"));
}

#[test]
fn malformed_obligations_are_refused() {
    let with = |obligations: Value| json!({"outcome": "deny", "reasons": [], "obligations": obligations, "lease": null});
    assert!(parse(with(json!(["fresh_session"]))).is_ok());
    assert!(parse(json!({"outcome": "deny", "reasons": [], "lease": null})).unwrap_err().contains("no obligations"));
    assert!(parse(with(json!(["reboot_mac"]))).unwrap_err().contains("unknown obligation"));
    assert!(parse(with(json!(["fresh_session", "fresh_session"]))).unwrap_err().contains("twice"));
    assert!(parse(with(json!("fresh_session"))).unwrap_err().contains("list"));
}

#[test]
fn malformed_approval_lists_are_refused() {
    let lease = |terms: Value| json!({"outcome": "allow", "reasons": [], "obligations": [], "lease": terms});
    let ok = parse(lease(json!({"capabilities": ["publish_result"], "approval": ["publish_result"], "ttl_seconds": 600}))).unwrap();
    assert_eq!(ok.lease.unwrap().approval, vec!["publish_result"]);
    let none = parse(lease(json!({"capabilities": ["publish_result"], "ttl_seconds": 600}))).unwrap();
    assert!(none.lease.unwrap().approval.is_empty(), "no approval list means none needed");
    let err = |approval: Value| parse(lease(json!({"capabilities": ["publish_result"], "approval": approval, "ttl_seconds": 600}))).unwrap_err();
    assert!(err(json!(["write_file"])).contains("do not grant"));
    assert!(err(json!(["publish_result", "publish_result"])).contains("twice"));
    assert!(err(json!([7])).contains("strings"));
    assert!(err(json!("publish_result")).contains("list"));
}
