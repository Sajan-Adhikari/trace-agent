use std::path::Path;

use serde_json::{Value, json};
use trace_verify::ledger;
use trace_verify::recovery::*;
use trace_verify::session::*;

const T0: i64 = 1_791_961_999;
const A: &str = "gateway-fixture";

fn open(dir: &Path, at: i64) -> String {
    open_session(dir, A, at).unwrap()["session"].as_str().unwrap().to_owned()
}

fn state(dir: &Path) -> String {
    agent(dir, A).unwrap()["state"].as_str().unwrap().to_owned()
}

fn outcome(dir: &Path, s: &str, o: &str, at: i64) -> Result<Value, String> {
    record_outcome(dir, s, o, &[], None, at)
}

#[test]
fn challenge_is_issued_and_on_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let c = open_session(tmp.path(), A, T0).unwrap();
    let id = c["session"].as_str().unwrap();
    assert!(id.starts_with("20261014T071319Z-") && id.len() == 25, "{id}");
    assert_eq!(c["nonce"].as_str().unwrap().len(), 64);
    assert_eq!((c["epoch"].clone(), c["expires_at"].clone()), (json!(1), json!(T0 + 900)));
    let text = std::fs::read_to_string(tmp.path().join(ledger::LEDGER_FILE)).unwrap();
    let line: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!((line["event"].as_str(), line["session"].as_str(), line["nonce"].clone()), (Some("issued"), Some(id), c["nonce"].clone()));
    assert_ne!(open(tmp.path(), T0), id, "a second session gets a new id");
}

#[test]
fn invalid_agent_ids_are_refused_and_nothing_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    for bad in ["", "has space", &"x".repeat(49), "semi;colon"] {
        assert!(open_session(tmp.path(), bad, T0).is_err(), "{bad:?}");
    }
    assert!(!tmp.path().join(ledger::LEDGER_FILE).exists());
}

#[test]
fn one_outcome_per_session() {
    let tmp = tempfile::tempdir().unwrap();
    let s = open(tmp.path(), T0);
    outcome(tmp.path(), &s, "deny", T0 + 10).unwrap();
    for o in ["allow", "deny", "quarantine"] {
        assert!(outcome(tmp.path(), &s, o, T0 + 20).unwrap_err().contains("reuse refused"));
    }
    assert!(outcome(tmp.path(), "20261014T000000Z-00000000", "deny", T0).unwrap_err().contains("unknown session"));
    assert!(outcome(tmp.path(), &s, "maybe", T0).unwrap_err().contains("must be one of"));
}

#[test]
fn outcome_record_holds_checks_evidence_and_label() {
    let tmp = tempfile::tempdir().unwrap();
    let s = open(tmp.path(), T0);
    let checks = vec!["signer unavailable".to_string()];
    let ev = json!({"run": "runs/x", "record_sha256": "sha256:00"});
    record_outcome(tmp.path(), &s, "deny", &checks, Some(ev.clone()), T0 + 5).unwrap();
    let v = session(tmp.path(), &s, T0 + 6).unwrap();
    assert_eq!(v["state"], "closed");
    assert_eq!(v["outcome"]["outcome"], "deny");
    assert_eq!(v["outcome"]["failed_checks"], json!(checks));
    assert_eq!(v["outcome"]["evidence"], ev);
    assert!(v["outcome"]["level"].as_str().unwrap().contains("Level 0"));
}

#[test]
fn authority_needs_fresh_evidence() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let s = open(d, T0);
    assert!(outcome(d, &s, "allow", T0 + 901).unwrap_err().contains("expired"));
    assert!(outcome(d, &s, "restrict", T0 + 901).unwrap_err().contains("expired"));
    outcome(d, &s, "allow", T0 + 900).map(|_| ()).unwrap_or_else(|e| panic!("at the window's end allow is fine: {e}"));
    let s = open(d, T0);
    outcome(d, &s, "deny", T0 + 5_000).unwrap();
    let s = open(d, T0);
    raise_epoch(d, "trust revoked", T0 + 1).unwrap();
    assert!(outcome(d, &s, "allow", T0 + 2).unwrap_err().contains("epoch"));
    outcome(d, &s, "quarantine", T0 + 3).unwrap();
    // Quarantined agent: a session opened before the quarantine cannot earn allow.
    complete_from_quarantine(d);
    let early = open(d, T0 + 10);
    quarantine_agent(d, A, "operator saw an anomaly", &[], T0 + 11).unwrap();
    assert!(outcome(d, &early, "allow", T0 + 12).unwrap_err().contains("quarantined"));
    outcome(d, &early, "deny", T0 + 12).unwrap();
    assert_eq!(state(d), "quarantined", "deny leaves a quarantined agent quarantined");
}

fn complete_from_quarantine(d: &Path) {
    begin_recovery(d, A, "", T0).unwrap();
    complete_recovery(d, A, T0).unwrap();
}

#[test]
fn outcome_table_effect_on_the_agent() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    assert_eq!(state(d), "restricted", "an unknown agent starts restricted");
    let s = open(d, T0);
    outcome(d, &s, "allow", T0 + 1).unwrap();
    assert_eq!(state(d), "authorized");
    let s = open(d, T0);
    outcome(d, &s, "restrict", T0 + 1).unwrap();
    assert_eq!(state(d), "restricted");
    let s = open(d, T0);
    outcome(d, &s, "allow", T0 + 1).unwrap();
    let s = open(d, T0);
    outcome(d, &s, "deny", T0 + 1).unwrap();
    assert_eq!(state(d), "restricted");
    let s = open(d, T0);
    outcome(d, &s, "quarantine", T0 + 1).unwrap();
    assert_eq!(state(d), "quarantined");
    assert!(open_session(d, A, T0 + 2).unwrap_err().contains("quarantined"));
}

#[test]
fn replay_quarantines_the_agent() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let s = open(d, T0);
    outcome(d, &s, "allow", T0 + 1).unwrap();
    let v = quarantine_agent(d, A, "nonce reused", std::slice::from_ref(&s), T0 + 100).unwrap();
    assert_eq!(v["state"], "quarantined");
    assert_eq!(v["quarantine_sessions"], json!([s]));
    assert!(quarantine_agent(d, A, "  ", &[], T0).unwrap_err().contains("reason"));
    assert!(quarantine_agent(d, A, "x", &["nope".into()], T0).unwrap_err().contains("unknown session"));
}

#[test]
fn recovery_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    open(d, T0);
    assert!(begin_recovery(d, A, "", T0).unwrap_err().contains("only from quarantined"));
    assert!(complete_recovery(d, A, T0).unwrap_err().contains("only from recovery"));
    let s = open(d, T0);
    outcome(d, &s, "quarantine", T0 + 1).unwrap();
    assert!(complete_recovery(d, A, T0).unwrap_err().contains("only from recovery"));
    begin_recovery(d, A, "rebuilt", T0 + 2).unwrap();
    assert_eq!(state(d), "recovery");
    assert!(open_session(d, A, T0 + 3).unwrap_err().contains("in recovery"));
    assert!(outcome(d, &s, "deny", T0 + 3).is_err());
    assert!(quarantine_agent(d, A, "x", &[], T0 + 3).unwrap_err().contains("already in recovery"));
    let v = complete_recovery(d, A, T0 + 4).unwrap();
    assert_eq!((v["state"].clone(), v["epoch"].clone()), (json!("restricted"), json!(2)));
    assert_eq!(current_epoch(d).unwrap()["epoch"], 2);
}

#[test]
fn raise_epoch_needs_a_reason_and_ends_authorization() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    assert!(raise_epoch(d, "", T0).is_err());
    let s = open(d, T0);
    outcome(d, &s, "allow", T0 + 1).unwrap();
    assert_eq!(state(d), "authorized");
    let v = raise_epoch(d, "trust revoked", T0 + 2).unwrap();
    assert_eq!((v["epoch_from"].clone(), v["epoch"].clone()), (json!(1), json!(2)));
    let a = agent(d, A).unwrap();
    assert_eq!(a["state"], "restricted");
    assert!(a["note"].as_str().unwrap().contains("ended"));
}

#[test]
fn corrupt_ledger_stops_everything() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    open(d, T0);
    let path = d.join(ledger::LEDGER_FILE);
    let before = std::fs::read_to_string(&path).unwrap() + "{broken\n";
    std::fs::write(&path, &before).unwrap();
    assert!(open_session(d, A, T0).unwrap_err().contains("line 2"));
    assert!(raise_epoch(d, "x", T0).is_err());
    assert!(sessions(d, None, T0).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before, "nothing appended");
}

#[test]
fn full_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let s1 = open(d, T0);
    outcome(d, &s1, "allow", T0 + 60).unwrap();
    assert_eq!(state(d), "authorized");

    // Opened before the quarantine and never decided: it must not earn authority later.
    let undecided = open(d, T0 + 90);
    let s2 = open(d, T0 + 100);
    let checks = vec!["forbidden action attempted: write /etc/trace_fixture".to_string()];
    record_outcome(d, &s2, "quarantine", &checks, Some(json!({"run": "runs/S2"})), T0 + 160).unwrap();
    assert_eq!(state(d), "quarantined");
    assert!(open_session(d, A, T0 + 200).is_err());

    let r = begin_recovery(d, A, "sandbox rebuilt from the pinned image", T0 + 300).unwrap();
    assert_eq!(r["state"], "recovery");
    assert_eq!(r["preserved"][0]["session"], json!(s2));
    assert_eq!(r["preserved"][0]["failed_checks"], json!(checks));
    assert_eq!(r["preserved"][0]["evidence"]["run"], "runs/S2");

    let done = complete_recovery(d, A, T0 + 400).unwrap();
    assert_eq!((done["state"].clone(), done["epoch"].clone()), (json!("restricted"), json!(2)));
    assert_eq!(session(d, &undecided, T0 + 410).unwrap()["state"], "stale");
    assert!(outcome(d, &undecided, "allow", T0 + 410).unwrap_err().contains("epoch 1, the epoch is now 2"));

    let s3 = open(d, T0 + 500);
    assert_eq!(session(d, &s3, T0 + 500).unwrap()["epoch"], 2);
    outcome(d, &s3, "allow", T0 + 560).unwrap();
    let a = agent(d, A).unwrap();
    assert_eq!((a["state"].clone(), a["authorized_epoch"].clone()), (json!("authorized"), json!(2)));

    let text = std::fs::read_to_string(d.join(ledger::LEDGER_FILE)).unwrap();
    let events: Vec<String> = text.lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap()["event"].as_str().unwrap().to_owned()).collect();
    assert_eq!(events, ["issued", "outcome", "issued", "issued", "outcome", "recovery_started", "recovery_completed", "issued", "outcome"]);
}

const ALL_FOUR: [&str; 4] = ["preserve_evidence", "rebuild_sandbox", "raise_epoch", "fresh_session"];

/// A quarantine as `rae appraise` records it; returns (session, run directory).
fn quarantine_by_appraisal(d: &Path, run_parent: &Path, at: i64) -> (String, std::path::PathBuf) {
    let s = open(d, at);
    let run = run_parent.join(&s);
    std::fs::create_dir_all(run.join("preserved")).unwrap();
    std::fs::write(run.join("appraisal.ear.jwt"), "ear\n").unwrap();
    std::fs::write(run.join("preserved/changes.txt"), "A /sandbox/x\n").unwrap();
    let evidence = json!({"appraisal": {"file": run.join("appraisal.ear.jwt").display().to_string(), "obligations": ALL_FOUR}});
    record_outcome(d, &s, "quarantine", &["session.file.openshell-ocsf".into()], Some(evidence), at + 1).unwrap();
    (s, run)
}

fn obligation_states(d: &Path) -> Vec<(String, String)> {
    agent(d, A).unwrap()["obligations"].as_array().unwrap().iter()
        .map(|o| (o["obligation"].as_str().unwrap().to_owned(), o["state"].as_str().unwrap().to_owned())).collect()
}

#[test]
fn recovery_start_hashes_the_preserved_run() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, runs) = (tmp.path().join("state"), tmp.path().join("runs"));
    let (s, run) = quarantine_by_appraisal(&d, &runs, T0);
    assert!(obligation_states(&d).iter().all(|(_, st)| st == "open"));
    let v = begin_recovery(&d, A, "", T0 + 5).unwrap();
    let files = &v["preserved_files"][&s]["files"];
    assert_eq!(files["preserved/changes.txt"], format!("sha256:{}", trace_verify::digest::sha256_hex(b"A /sandbox/x\n")));
    assert!(files.get("appraisal.ear.jwt").is_some());
    assert_eq!(v["preserved_files"][&s]["run"], run.display().to_string());
    assert_eq!(obligation_states(&d)[0], ("preserve_evidence".into(), "met".into()));
}

#[test]
fn recovery_is_refused_when_the_run_is_gone() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, runs) = (tmp.path().join("state"), tmp.path().join("runs"));
    let (_, run) = quarantine_by_appraisal(&d, &runs, T0);
    std::fs::remove_dir_all(&run).unwrap();
    let before = std::fs::read_to_string(d.join(ledger::LEDGER_FILE)).unwrap();
    assert!(begin_recovery(&d, A, "", T0 + 5).unwrap_err().contains("cannot be preserved"));
    assert_eq!(std::fs::read_to_string(d.join(ledger::LEDGER_FILE)).unwrap(), before, "nothing appended");
    assert_eq!(state(&d), "quarantined");
}

#[test]
fn rebuild_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, runs) = (tmp.path().join("state"), tmp.path().join("runs"));
    quarantine_by_appraisal(&d, &runs, T0);
    assert!(sandbox_rebuilt(&d, A, "x", T0 + 2).unwrap_err().contains("only in recovery"));
    begin_recovery(&d, A, "", T0 + 3).unwrap();
    assert!(sandbox_rebuilt(&d, A, "  ", T0 + 4).unwrap_err().contains("note"));
    let e = complete_recovery(&d, A, T0 + 4).unwrap_err();
    assert!(e.contains("rebuild_sandbox"), "{e}");
    assert_eq!((current_epoch(&d).unwrap()["epoch"].clone(), state(&d)), (json!(1), "recovery".into()));
    let v = sandbox_rebuilt(&d, A, "fixture-1234 deleted", T0 + 5).unwrap();
    assert_eq!(v["obligations"][1]["state"], "met");
    assert!(sandbox_rebuilt(&d, A, "again", T0 + 6).unwrap_err().contains("no open rebuild_sandbox"));
}

#[test]
fn full_cycle_meets_every_obligation_only_with_fresh_allow() {
    let tmp = tempfile::tempdir().unwrap();
    let (d, runs) = (tmp.path().join("state"), tmp.path().join("runs"));
    let early = open(&d, T0);
    quarantine_by_appraisal(&d, &runs, T0 + 1);
    begin_recovery(&d, A, "", T0 + 3).unwrap();
    sandbox_rebuilt(&d, A, "fixture-1234 deleted", T0 + 4).unwrap();
    let v = complete_recovery(&d, A, T0 + 5).unwrap();
    assert_eq!((v["state"].clone(), v["epoch"].clone()), (json!("restricted"), json!(2)));
    let open_now: Vec<String> = obligation_states(&d).into_iter().filter(|(_, s)| s == "open").map(|(o, _)| o).collect();
    assert_eq!(open_now, ["fresh_session"]);
    // evidence from before recovery earns nothing
    assert!(outcome(&d, &early, "allow", T0 + 6).unwrap_err().contains("epoch"));
    let s = open(&d, T0 + 7);
    outcome(&d, &s, "restrict", T0 + 8).unwrap();
    assert_eq!(obligation_states(&d)[3].1, "open", "restrict does not meet fresh_session");
    let s = open(&d, T0 + 9);
    outcome(&d, &s, "allow", T0 + 10).unwrap();
    assert!(obligation_states(&d).iter().all(|(_, st)| st == "met"));
    assert_eq!(state(&d), "authorized");
}
