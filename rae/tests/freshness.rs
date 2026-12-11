mod common;

use std::path::Path;

use common::*;
use serde_json::{Value, json};
use trace_verify::ledger;
use trace_verify::verifier::{freshness, session_record};

fn issue_line(c: &Value) -> Value {
    json!({"event": "issued", "state": "issued", "issuer": "rae", "session": c["session"], "agent": c["agent"],
           "nonce": c["nonce"], "epoch": c["epoch"], "issued_at": c["issued_at"], "expires_at": c["expires_at"]})
}

fn state(lines: &[Value], epoch: Option<u64>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    std::fs::write(dir.path().join("nonce-ledger.jsonl"), text).unwrap();
    if let Some(e) = epoch {
        std::fs::write(dir.path().join("epoch.json"), json!({"epoch": e, "issuer": "rae"}).to_string()).unwrap();
    }
    dir
}

fn keys_dir() -> std::path::PathBuf {
    repo().join("trust/keys")
}

/// Every session-record and freshness finding for `dir`, as "check:class".
fn live_in(dir: &Path, st: &Path, now: i64) -> Vec<String> {
    let snapshot = |p: &Path| std::fs::read_dir(p).unwrap().map(|e| (e.as_ref().unwrap().file_name(), std::fs::read(e.unwrap().path()).unwrap())).collect::<Vec<_>>();
    let before = snapshot(st);
    let c = session_record::verify(dir, &keys_dir(), now, None);
    let (l, e) = (ledger::read_ledger(st).unwrap(), ledger::read_epoch(st).unwrap());
    let mut findings = c.findings.clone();
    findings.extend(freshness::session_freshness(&c, Ok((&l, e)), now));
    let found = serde_json::to_value(&findings).unwrap().as_array().unwrap().iter()
        .map(|f| format!("{}:{}", f["check"].as_str().unwrap(), f["class"].as_str().unwrap())).collect();
    assert_eq!(before, snapshot(st), "the live check changed the state directory");
    found
}

fn live(run: &str, st: &Path, now: i64) -> Vec<String> {
    live_in(&repo().join(run), st, now)
}

fn epoch(run: &str) -> u64 {
    challenge(run)["epoch"].as_u64().unwrap()
}

fn at(run: &str, secs: i64) -> i64 {
    challenge(run)["issued_at"].as_i64().unwrap() + secs
}

#[test]
fn expired_is_unjudgeable() {
    let st = state(&[issue_line(&challenge(HW_RUN))], Some(epoch(HW_RUN)));
    assert!(live(HW_RUN, st.path(), at(HW_RUN, 900)).is_empty());
    assert_eq!(live(HW_RUN, st.path(), at(HW_RUN, 901)), ["ledger.expired:unjudgeable"]);
}

#[test]
fn session_not_in_the_ledger_is_unknown() {
    let st = state(&[], Some(epoch(HW_RUN)));
    assert_eq!(live(HW_RUN, st.path(), at(HW_RUN, 60)), ["ledger.unknown:unjudgeable"]);
}

#[test]
fn another_nonce_in_the_ledger_is_tamper() {
    let mut issued = issue_line(&challenge(HW_RUN));
    issued["nonce"] = json!("ab".repeat(32));
    let st = state(&[issued], Some(epoch(HW_RUN)));
    assert_eq!(live(HW_RUN, st.path(), at(HW_RUN, 60)), ["ledger.nonce:tamper"]);
}

#[test]
fn closed_session_and_older_epoch_are_replay() {
    let c = challenge(HW_RUN);
    let closed = json!({"event": "outcome", "session": c["session"], "agent": c["agent"], "outcome": "deny",
                        "failed_checks": [], "epoch": 1, "level": "x", "at": 1});
    let st = state(&[issue_line(&c), closed], Some(epoch(HW_RUN) + 1));
    let found = live(HW_RUN, st.path(), at(HW_RUN, 60));
    for want in ["ledger.closed:replay", "ledger.epoch:replay", "eat.epoch:replay"] {
        assert!(found.contains(&want.to_string()), "{want} not in {found:?}");
    }
}
