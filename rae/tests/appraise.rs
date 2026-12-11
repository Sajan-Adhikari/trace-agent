//! `rae appraise` on copies of real runs with scratch ledgers, never the real one.
mod common;

use std::path::PathBuf;
use std::process::Command;

use common::{copy_dir, repo};
use serde_json::{Value, json};
use trace_verify::appraisal::appraise::FILE;

const HW_GATEWAY: &str = common::HW_RUN;

struct Setup {
    tmp: tempfile::TempDir,
    issued_at: i64,
}

impl Setup {
    fn new(run: &str) -> Setup {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        copy_dir(&repo().join(run), &t.join("run"));
        // The run's own appraisal results stay with the real run; each test starts without one.
        for e in std::fs::read_dir(t.join("run")).unwrap() {
            let name = e.unwrap().file_name().to_string_lossy().into_owned();
            if name.ends_with(".ear.jwt") || (name.starts_with("appraisal") && name.ends_with(".json")) {
                std::fs::remove_file(t.join("run").join(name)).unwrap();
            }
        }
        let c: Value = serde_json::from_str(&std::fs::read_to_string(t.join("run/challenge.json")).unwrap()).unwrap();
        let line = json!({"event": "issued", "state": "issued", "issuer": "rae", "session": c["session"], "agent": c["agent"],
                          "nonce": c["nonce"], "epoch": c["epoch"], "issued_at": c["issued_at"], "expires_at": c["expires_at"]});
        std::fs::create_dir_all(t.join("state")).unwrap();
        std::fs::write(t.join("state/nonce-ledger.jsonl"), format!("{line}\n")).unwrap();
        std::fs::write(t.join("state/epoch.json"), json!({"epoch": c["epoch"], "issuer": "rae"}).to_string()).unwrap();
        std::fs::create_dir_all(t.join("keys")).unwrap();
        for f in ["ecc608-0x36-slot0.jwk.json", "ecc608-0x36-slot2.jwk.json", "verifier_public_key.pem"] {
            std::fs::copy(repo().join("trust/keys").join(f), t.join("keys").join(f)).unwrap();
        }
        Setup { issued_at: c["issued_at"].as_i64().unwrap(), tmp }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.tmp.path().join(rel)
    }

    fn appraise(&self, at: i64, extra: &[&str]) -> (i32, Value) {
        let out = Command::new(env!("CARGO_BIN_EXE_rae"))
            .args(["--state-dir", self.p("state").to_str().unwrap(), "--now", &(self.issued_at + at).to_string()])
            .args(["appraise", self.p("run").to_str().unwrap(), "--keys-dir", self.p("keys").to_str().unwrap()])
            .args(extra)
            .output()
            .unwrap();
        (out.status.code().unwrap_or(-1), serde_json::from_slice(&out.stdout).unwrap_or(Value::Null))
    }

    fn ledger(&self) -> Vec<u8> {
        std::fs::read(self.p("state/nonce-ledger.jsonl")).unwrap()
    }

    fn events(&self) -> Vec<Value> {
        String::from_utf8(self.ledger()).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    fn results(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.p("run"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("appraisal") && n.ends_with(".json"))
            .collect();
        v.sort();
        v
    }
}

fn checks(v: &Value) -> Vec<String> {
    v["findings"].as_array().unwrap().iter().map(|f| format!("{}:{}", f["check"].as_str().unwrap(), f["class"].as_str().unwrap())).collect()
}

#[test]
fn fresh_hardware_run_is_allowed_and_recorded_with_its_appraisal() {
    let s = Setup::new(HW_GATEWAY);
    let (code, v) = s.appraise(60, &[]);
    assert_eq!(code, 0, "{v}");
    assert_eq!((v["outcome"].as_str(), v["recorded"].as_str()), (Some("allow"), Some("outcome")));
    assert!(checks(&v).is_empty(), "{v}");
    let ev = s.events().pop().unwrap();
    assert_eq!((ev["event"].as_str(), ev["outcome"].as_str()), (Some("outcome"), Some("allow")));
    let a = &ev["evidence"]["appraisal"];
    let file = PathBuf::from(a["file"].as_str().unwrap());
    let bytes = std::fs::read(&file).unwrap();
    let digest = format!("sha256:{}", trace_verify::digest::sha256_hex(&bytes));
    assert_eq!(a["sha256"].as_str(), Some(digest.as_str()));
    assert_eq!(a["policy_sha256"].as_str(), Some(trace_verify::appraisal::policy::load_bundle(&repo().join("rae/policy")).unwrap().digest.as_str()));
    let result: Value = serde_json::from_slice(&bytes).unwrap();
    let challenge: Value = serde_json::from_str(&std::fs::read_to_string(s.p("run/challenge.json")).unwrap()).unwrap();
    assert_eq!((result["outcome"].as_str(), &result["findings"], result["signed"].as_bool()), (Some("allow"), &json!([]), Some(false)));
    assert_eq!(result["nonce"], challenge["nonce"]);
    let level = result["level"].as_str().unwrap();
    assert!(level.contains("Level 0") && !level.contains("Level 1:"), "{level}");
}

#[test]
fn second_appraisal_is_replay_and_quarantines_the_agent() {
    let s = Setup::new(HW_GATEWAY);
    let (first_code, first) = s.appraise(60, &[]);
    assert_eq!(first_code, 0, "{first}");
    let (code, v) = s.appraise(120, &[]);
    assert_eq!(code, 0, "{v}");
    assert!(checks(&v).contains(&"ledger.closed:replay".to_string()), "{v}");
    assert_eq!(v["outcome"], "quarantine");
    let events = s.events();
    assert_eq!(events.iter().filter(|e| e["event"] == "outcome").count(), 1, "the first outcome is kept");
    assert_eq!(events.iter().filter(|e| e["event"] == "outcome").next().unwrap()["outcome"], "allow");
    assert_eq!(events.last().unwrap()["event"], "quarantined");
    assert_eq!(s.results().len(), 2, "the second result does not overwrite the first: {:?}", s.results());
    assert_eq!((&v["lease"], &v["obligations"]), (&Value::Null, &json!(QUARANTINE_OBLIGATIONS)));
    assert_eq!(events.last().unwrap()["obligations"], json!(QUARANTINE_OBLIGATIONS));
    let id = first["lease"]["id"].as_str().unwrap();
    assert_eq!(lease_check(&s, id, 121, None), vec!["lease.agent_contained"], "the first appraisal's lease is revoked");
}

#[test]
fn appraisals_in_the_same_second_never_overwrite_each_other() {
    let s = Setup::new(HW_GATEWAY);
    let read = |name: &str| std::fs::read(s.p("run").join(name)).unwrap();
    let mut reported: Vec<(String, String)> = Vec::new();
    let mut earlier = Vec::new();
    for at in [60, 120, 120] {
        if reported.len() == 2 {
            earlier = reported.iter().map(|(n, _)| read(n)).collect();
        }
        let (code, v) = s.appraise(at, &[]);
        assert_eq!(code, 0, "{v}");
        let file = PathBuf::from(v["appraisal"]["file"].as_str().unwrap());
        reported.push((file.file_name().unwrap().to_string_lossy().into_owned(), v["appraisal"]["sha256"].as_str().unwrap().to_owned()));
    }
    let t = s.issued_at + 120;
    let names: Vec<String> = reported.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(names, vec![FILE.to_owned(), format!("appraisal-{t}.json"), format!("appraisal-{t}-2.json")]);
    assert_eq!(s.results().len(), 3, "{:?}", s.results());
    for (name, digest) in &reported {
        let actual = format!("sha256:{}", trace_verify::digest::sha256_hex(&read(name)));
        assert_eq!(&actual, digest, "{name}");
    }
    assert_eq!(vec![read(&names[0]), read(&names[1])], earlier, "an earlier appraisal result changed");
}

#[test]
fn appraisal_after_the_window_is_denied() {
    let s = Setup::new(HW_GATEWAY);
    let (code, v) = s.appraise(901, &[]);
    assert_eq!((code, v["outcome"].as_str()), (0, Some("deny")), "{v}");
    assert!(checks(&v).contains(&"ledger.expired:unjudgeable".to_string()), "{v}");
}

#[test]
fn missing_record_is_denied_from_the_saved_challenge() {
    let s = Setup::new(HW_GATEWAY);
    for f in ["session-record.trace.json", "session-provenance.json", "session-record.eat.cbor"] {
        std::fs::remove_file(s.p("run").join(f)).unwrap();
    }
    let (code, v) = s.appraise(60, &[]);
    assert_eq!((code, v["outcome"].as_str()), (0, Some("deny")), "{v}");
    assert_eq!(checks(&v), vec!["evidence.record_missing:unjudgeable"]);
    assert_eq!(v["reasons"], json!(["evidence.record_missing (unjudgeable)"]), "no exit-code reason without a record");
    assert_eq!((&v["lease"], &v["obligations"]), (&Value::Null, &json!(["fresh_session"])));
    let ev = s.events().pop().unwrap();
    assert!(ev["evidence"].get("lease").is_none(), "{ev}");
    assert_eq!(ev["evidence"]["appraisal"]["obligations"], json!(["fresh_session"]));
}

fn nothing_recorded(s: &Setup, extra: &[&str], prepare: impl FnOnce(&Setup), expect: &str) {
    prepare(s);
    let before = s.ledger();
    let (code, v) = s.appraise(60, extra);
    assert_eq!(code, 1, "{v}");
    assert!(v["error"].as_str().unwrap_or("").contains(expect), "{v}");
    assert_eq!(s.ledger(), before, "the ledger changed");
    assert!(s.results().is_empty(), "an appraisal result was left behind: {:?}", s.results());
}

#[test]
fn edited_policy_records_nothing() {
    let s = Setup::new(HW_GATEWAY);
    let dir = s.p("policy");
    std::fs::create_dir_all(&dir).unwrap();
    for name in trace_verify::appraisal::policy::BUNDLE_FILES {
        std::fs::copy(repo().join("rae/policy").join(name), dir.join(name)).unwrap();
    }
    let op = dir.join("operator.json");
    std::fs::write(&op, std::fs::read_to_string(&op).unwrap().replace("\"ttl_seconds\": 600", "\"ttl_seconds\": 601")).unwrap();
    let path = dir.to_str().unwrap().to_owned();
    nothing_recorded(&s, &["--policy-dir", &path], |_| {}, "not the approved one");
}

#[test]
fn missing_opa_records_nothing() {
    let s = Setup::new(HW_GATEWAY);
    nothing_recorded(&s, &["--opa", "/nonexistent/opa"], |_| {}, "OPA could not be run");
}

#[test]
fn unknown_session_records_nothing() {
    let s = Setup::new(HW_GATEWAY);
    nothing_recorded(&s, &[], |s| std::fs::write(s.p("state/nonce-ledger.jsonl"), "").unwrap(), "not one this RAE issued");

}

#[test]
fn edited_session_id_is_quarantined_against_the_runs_own_session() {
    let s = Setup::new(HW_GATEWAY);
    let rec_path = s.p("run/session-record.trace.json");
    let mut rec: Value = serde_json::from_str(&std::fs::read_to_string(&rec_path).unwrap()).unwrap();
    let subject = rec["subject"].as_str().unwrap().to_owned();
    let (prefix, _) = subject.rsplit_once('/').unwrap();
    rec["subject"] = Value::String(format!("{prefix}/20991231T000000Z-deadbeef"));
    std::fs::write(&rec_path, serde_json::to_string(&rec).unwrap()).unwrap();
    let (code, v) = s.appraise(60, &[]);
    assert_eq!((code, v["outcome"].as_str()), (0, Some("quarantine")), "{v}");
    // Only the board can re-sign a hardware record, so the edit fails at the signature, and the run's own
    // session is the one recorded against.
    assert!(checks(&v).contains(&"session.record.signature:tamper".to_string()), "{v}");
    let challenge: Value = serde_json::from_str(&std::fs::read_to_string(s.p("run/challenge.json")).unwrap()).unwrap();
    let ev = s.events().pop().unwrap();
    assert_eq!((ev["session"].clone(), ev["outcome"].as_str()), (challenge["session"].clone(), Some("quarantine")));
}

#[test]
fn record_from_another_session_is_quarantined_against_the_runs_own_session() {
    let s = Setup::new(common::HW_NETWORK);
    let own = std::fs::read(s.p("run/challenge.json")).unwrap();
    copy_dir(&repo().join(HW_GATEWAY), &s.p("run"));
    std::fs::write(s.p("run/challenge.json"), &own).unwrap();
    let (code, v) = s.appraise(60, &[]);
    assert_eq!((code, v["outcome"].as_str()), (0, Some("quarantine")), "{v}");
    assert!(checks(&v).contains(&"session.file.challenge:tamper".to_string()), "{v}");
    let challenge: Value = serde_json::from_slice(&own).unwrap();
    assert_eq!(s.events().pop().unwrap()["session"], challenge["session"]);
}

const SW_GATEWAY: &str = common::SW_RUN;
const QUARANTINE_OBLIGATIONS: [&str; 4] = ["preserve_evidence", "rebuild_sandbox", "raise_epoch", "fresh_session"];

fn run_files(s: &Setup) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(s.p("run")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

fn lease_check(s: &Setup, id: &str, at: i64, capability: Option<&str>) -> Vec<String> {
    let l = trace_verify::ledger::read_ledger(&s.p("state")).unwrap();
    let c: Value = serde_json::from_str(&std::fs::read_to_string(s.p("run/challenge.json")).unwrap()).unwrap();
    let (_, findings) = trace_verify::lease::check(&l, c["epoch"].as_u64().unwrap(), s.issued_at + at, id, capability);
    findings.iter().map(|f| f["check"].as_str().unwrap().to_owned()).collect()
}

#[test]
fn allow_records_a_publish_lease_with_the_outcome() {
    let s = Setup::new(HW_GATEWAY);
    let files_before = run_files(&s);
    let (code, v) = s.appraise(60, &[]);
    assert_eq!((code, v["outcome"].as_str()), (0, Some("allow")), "{v}");
    assert_eq!(v["obligations"], json!([]));
    let lease = &v["lease"];
    assert_eq!(lease["capabilities"], json!(["publish_result"]));
    assert_eq!(lease["needs_approval"], json!(["publish_result"]));
    assert_eq!(lease["expires_at"].as_i64(), Some(s.issued_at + 60 + 600));
    assert_eq!(lease["appraisal_sha256"], v["appraisal"]["sha256"]);
    assert_eq!(lease["policy_sha256"], v["appraisal"]["policy_sha256"]);
    let c: Value = serde_json::from_str(&std::fs::read_to_string(s.p("run/challenge.json")).unwrap()).unwrap();
    assert_eq!((&lease["session"], &lease["agent"], &lease["epoch"]), (&c["session"], &c["agent"], &c["epoch"]));
    let ev = s.events().pop().unwrap();
    assert_eq!(&ev["evidence"]["lease"], lease, "the lease is recorded in the outcome event");
    assert_eq!(ev["evidence"]["appraisal"]["obligations"], json!([]));
    let id = lease["id"].as_str().unwrap();
    assert!(lease_check(&s, id, 61, None).is_empty());
    assert_eq!(lease_check(&s, id, 61, Some("publish_result")), vec!["lease.approval"]);
    let added: Vec<String> = run_files(&s).into_iter().filter(|f| !files_before.contains(f)).collect();
    assert_eq!(added, s.results(), "only the appraisal result is added to the run, no lease file");
}

#[test]
fn allow_lease_names_the_signed_result() {
    let s = Setup::new(HW_GATEWAY);
    let (code, v) = s.appraise(60, &[]);
    assert_eq!((code, v["outcome"].as_str()), (0, Some("allow")), "{v}");
    let statement: Value = serde_json::from_str(&std::fs::read_to_string(s.p("run/session-provenance.json")).unwrap()).unwrap();
    let signed = statement["subject"][0]["digest"]["sha256"].as_str().unwrap();
    let on_disk = trace_verify::digest::sha256_hex(&std::fs::read(s.p("run/gateway/result.txt")).unwrap());
    assert_eq!(signed, on_disk);
    assert_eq!(v["lease"]["result_sha256"].as_str(), Some(format!("sha256:{signed}").as_str()));
    assert_eq!(v["lease_withheld"], Value::Null);
}

#[test]
fn software_signed_run_is_restricted_without_a_lease() {
    let s = Setup::new(SW_GATEWAY);
    let (code, v) = s.appraise(60, &[]);
    assert_eq!((code, v["outcome"].as_str()), (0, Some("restrict")), "{v}");
    assert_eq!(checks(&v), vec!["eat.none:incomplete"]);
    assert_eq!(v["lease"], Value::Null, "{v}");
    let ev = s.events().pop().unwrap();
    assert!(ev["evidence"].get("lease").is_none(), "{ev}");
}

#[test]
fn ledger_refusal_records_no_lease_and_removes_the_result() {
    let s = Setup::new(HW_GATEWAY);
    // The agent is quarantined after the session was issued: the policy still decides allow
    // from the evidence, and the ledger refuses it.
    trace_verify::session::quarantine_agent(&s.p("state"), "gateway-fixture", "operator", &[], s.issued_at + 30).unwrap();
    let before = s.ledger();
    let (code, v) = s.appraise(60, &[]);
    assert_eq!(code, 1, "{v}");
    assert!(v["error"].as_str().unwrap_or("").contains("quarantined"), "{v}");
    assert_eq!(s.ledger(), before, "nothing appended");
    assert!(s.results().is_empty(), "the appraisal result was removed: {:?}", s.results());
}
