use std::path::Path;

use serde_json::json;
use trace_verify::lease::{self, Grant, LeaseTerms};
use trace_verify::{ledger, recovery, session};

const T0: i64 = 1_792_000_000;
const A: &str = "gateway-fixture";

fn open(dir: &Path, at: i64) -> String {
    session::open_session(dir, A, at).unwrap()["session"].as_str().unwrap().to_owned()
}

fn allow_with_lease(dir: &Path, at: i64, ttl: u64) -> String {
    let s = open(dir, at);
    let terms = LeaseTerms { capabilities: vec!["read_file".into(), "write_file".into()], approval: vec![], ttl_seconds: ttl };
    let g = Grant {
        agent: A, session: &s, epoch: ledger::read_epoch(dir).unwrap(), outcome: "allow", terms: &terms,
        appraisal_sha256: "sha256:ear", policy_sha256: "sha256:policy", result_sha256: "sha256:result", now: at,
    };
    let record = lease::build(&g).unwrap();
    session::record_outcome(dir, &s, "allow", &[], Some(json!({"lease": record.clone()})), at).unwrap();
    record["id"].as_str().unwrap().to_owned()
}

fn failing(dir: &Path, id: &str, at: i64, capability: Option<&str>) -> Vec<String> {
    let l = ledger::read_ledger(dir).unwrap();
    let (_, findings) = lease::check(&l, ledger::read_epoch(dir).unwrap(), at, id, capability);
    findings.iter().map(|f| f["check"].as_str().unwrap().to_owned()).collect()
}

#[test]
fn lease_record_fields() {
    let tmp = tempfile::tempdir().unwrap();
    let id = allow_with_lease(tmp.path(), T0, 600);
    let l = ledger::read_ledger(tmp.path()).unwrap();
    let (s, record) = lease::find(&l, &id).unwrap();
    assert_eq!(record["session"].as_str(), Some(s.id.as_str()));
    assert_eq!(record["agent"], A);
    assert_eq!(record["epoch"], 1);
    assert_eq!(record["capabilities"], json!(["read_file", "write_file"]));
    assert_eq!((record["issued_at"].as_i64(), record["expires_at"].as_i64()), (Some(T0), Some(T0 + 600)));
    assert!(record["level"].as_str().unwrap().contains("Level 0"));
    assert_eq!(id.len(), 32);
}

#[test]
fn valid_and_capability() {
    let tmp = tempfile::tempdir().unwrap();
    let id = allow_with_lease(tmp.path(), T0, 600);
    assert!(failing(tmp.path(), &id, T0 + 10, Some("read_file")).is_empty());
    assert!(failing(tmp.path(), &id, T0 + 10, None).is_empty());
    assert_eq!(failing(tmp.path(), &id, T0 + 10, Some("publish_result")), vec!["lease.capability"]);
}

#[test]
fn unknown_id() {
    let tmp = tempfile::tempdir().unwrap();
    allow_with_lease(tmp.path(), T0, 600);
    let l = ledger::read_ledger(tmp.path()).unwrap();
    let (record, findings) = lease::check(&l, 1, T0, "00", None);
    assert!(record.is_none());
    assert_eq!(findings[0]["check"], "lease.unknown");
}

#[test]
fn time_window() {
    let tmp = tempfile::tempdir().unwrap();
    let id = allow_with_lease(tmp.path(), T0, 300);
    assert_eq!(failing(tmp.path(), &id, T0 - 1, None), vec!["lease.not_yet"]);
    assert!(failing(tmp.path(), &id, T0 + 299, None).is_empty());
    assert_eq!(failing(tmp.path(), &id, T0 + 300, None), vec!["lease.expired"], "invalid at exactly expires_at");
}

#[test]
fn later_outcome_supersedes() {
    let tmp = tempfile::tempdir().unwrap();
    let id = allow_with_lease(tmp.path(), T0, 600);
    let next = open(tmp.path(), T0 + 20);
    session::record_outcome(tmp.path(), &next, "deny", &["evidence.record_missing".into()], None, T0 + 30).unwrap();
    assert_eq!(failing(tmp.path(), &id, T0 + 40, None), vec!["lease.superseded"]);
}

#[test]
fn another_agents_outcome_does_not_supersede() {
    let tmp = tempfile::tempdir().unwrap();
    let id = allow_with_lease(tmp.path(), T0, 600);
    let other = session::open_session(tmp.path(), "other-agent", T0 + 5).unwrap()["session"].as_str().unwrap().to_owned();
    session::record_outcome(tmp.path(), &other, "deny", &[], None, T0 + 6).unwrap();
    assert!(failing(tmp.path(), &id, T0 + 10, None).is_empty());
}

#[test]
fn quarantine_and_recovery_revoke_and_epoch_keeps_it_revoked() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let id = allow_with_lease(d, T0, 600);
    session::quarantine_agent(d, A, "nonce reused", &[], T0 + 10).unwrap();
    assert_eq!(failing(d, &id, T0 + 11, None), vec!["lease.agent_contained"]);
    recovery::begin_recovery(d, A, "rebuild", T0 + 12).unwrap();
    assert_eq!(failing(d, &id, T0 + 13, None), vec!["lease.agent_contained"]);
    recovery::complete_recovery(d, A, T0 + 14).unwrap();
    assert_eq!(failing(d, &id, T0 + 15, None), vec!["lease.epoch"], "stays invalid once the agent is restricted again");
}

#[test]
fn epoch_raise_revokes() {
    let tmp = tempfile::tempdir().unwrap();
    let id = allow_with_lease(tmp.path(), T0, 600);
    recovery::raise_epoch(tmp.path(), "trust revoked", T0 + 5).unwrap();
    assert_eq!(failing(tmp.path(), &id, T0 + 6, None), vec!["lease.epoch"]);
}

fn publish_lease(dir: &Path, at: i64) -> String {
    let s = open(dir, at);
    let terms = LeaseTerms { capabilities: vec!["publish_result".into()], approval: vec!["publish_result".into()], ttl_seconds: 600 };
    let g = Grant {
        agent: A, session: &s, epoch: ledger::read_epoch(dir).unwrap(), outcome: "allow", terms: &terms,
        appraisal_sha256: "sha256:ear", policy_sha256: "sha256:policy", result_sha256: "sha256:result", now: at,
    };
    let record = lease::build(&g).unwrap();
    session::record_outcome(dir, &s, "allow", &[], Some(json!({"lease": record.clone()})), at).unwrap();
    record["id"].as_str().unwrap().to_owned()
}

fn ledger_bytes(dir: &Path) -> Vec<u8> {
    std::fs::read(dir.join("nonce-ledger.jsonl")).unwrap()
}

#[test]
fn approval_is_required_only_for_the_capability_that_needs_it() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let id = publish_lease(d, T0);
    let l = ledger::read_ledger(d).unwrap();
    assert_eq!(lease::find(&l, &id).unwrap().1["needs_approval"], json!(["publish_result"]));
    assert_eq!(failing(d, &id, T0 + 1, Some("publish_result")), vec!["lease.approval"]);
    assert!(failing(d, &id, T0 + 1, None).is_empty(), "no capability asked: no approval needed");
    lease::approve(d, &id, "publish_result", "instructor", T0 + 2).unwrap();
    assert!(failing(d, &id, T0 + 3, Some("publish_result")).is_empty());
    let v = lease::check_command(d, &id, Some("publish_result"), T0 + 3).unwrap();
    assert_eq!((v["valid"].as_bool(), v["approvals"][0]["by"].as_str()), (Some(true), Some("instructor")));
}

#[test]
fn approval_does_not_survive_revocation() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let id = publish_lease(d, T0);
    lease::approve(d, &id, "publish_result", "instructor", T0 + 2).unwrap();
    recovery::raise_epoch(d, "trust revoked", T0 + 3).unwrap();
    assert_eq!(failing(d, &id, T0 + 4, Some("publish_result")), vec!["lease.epoch"]);
    let other = publish_lease(d, T0 + 5);
    assert_eq!(failing(d, &other, T0 + 6, Some("publish_result")), vec!["lease.approval"], "an unapproved lease after the raise");
}

#[test]
fn approve_refusals_append_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let id = publish_lease(d, T0);
    let before = ledger_bytes(d);
    let err = |id: &str, cap: &str, by: &str, at: i64| lease::approve(d, id, cap, by, at).unwrap_err();
    assert!(err(&id, "publish_result", "  ", T0 + 1).contains("--by"));
    assert!(err(&id, "publish_result", "instructor", T0 + 600).contains("lease.expired"));
    assert!(err("00", "publish_result", "instructor", T0 + 1).contains("lease.unknown"));
    assert!(err(&id, "write_file", "instructor", T0 + 1).contains("lease.capability"));
    assert_eq!(ledger_bytes(d), before, "refusals append nothing");
    lease::approve(d, &id, "publish_result", "instructor", T0 + 1).unwrap();
    let once = ledger_bytes(d);
    assert!(err(&id, "publish_result", "instructor", T0 + 2).contains("already approved"));
    assert_eq!(ledger_bytes(d), once, "a second approval appends nothing");

    // A capability the lease grants without needing approval cannot be "approved".
    let plain = allow_with_lease(d, T0 + 10, 600);
    let before = ledger_bytes(d);
    assert!(err(&plain, "read_file", "instructor", T0 + 11).contains("does not need approval"));
    assert_eq!(ledger_bytes(d), before);
}

#[test]
fn approval_event_names_the_released_result() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let id = publish_lease(d, T0);
    let out = lease::approve(d, &id, "publish_result", "instructor", T0 + 1).unwrap();
    assert_eq!(out["result_sha256"], json!("sha256:result"));
    let v = lease::check_command(d, &id, Some("publish_result"), T0 + 2).unwrap();
    assert_eq!(v["approvals"][0]["result_sha256"], v["lease"]["result_sha256"]);
}
