//! `rae` command contract: JSON out; exit 0 success, 1 refused, 2 usage. The state directory is always a temporary one.
mod common;

use std::process::Command;

use serde_json::Value;

fn rae(dir: &std::path::Path, args: &[&str]) -> (i32, Value, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_rae"))
        .args(["--state-dir", dir.to_str().unwrap(), "--now", "1791961999"])
        .args(args)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let json = serde_json::from_str(&stdout).unwrap_or(Value::Null);
    (out.status.code().unwrap_or(-1), json, String::from_utf8_lossy(&out.stderr).into())
}

#[test]
fn quarantine_and_recovery_through_the_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let (code, c, _) = rae(d, &["session", "open", "--agent", "gateway-fixture"]);
    assert_eq!(code, 0);
    let s = c["session"].as_str().unwrap().to_owned();
    let (code, v, _) = rae(d, &["outcome", "record", "--session", &s, "--outcome", "quarantine",
                                "--check", "forbidden action attempted", "--evidence", r#"{"run": "runs/x"}"#]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["agent"]["state"], "quarantined");

    let (code, v, _) = rae(d, &["session", "open", "--agent", "gateway-fixture"]);
    assert_eq!(code, 1);
    assert!(v["error"].as_str().unwrap().contains("quarantined"));

    assert_eq!(rae(d, &["agent", "recover-begin", "gateway-fixture", "--note", "rebuilt"]).0, 0);
    let (code, v, _) = rae(d, &["agent", "recover-complete", "gateway-fixture"]);
    assert_eq!((code, v["epoch"].as_u64()), (0, Some(2)));
    let (_, v, _) = rae(d, &["epoch", "show"]);
    assert_eq!(v["epoch"], 2);
    let (_, v, _) = rae(d, &["agent", "list"]);
    assert_eq!(v["agents"][0]["state"], "restricted");
    let (_, v, _) = rae(d, &["session", "list", "--agent", "gateway-fixture"]);
    assert_eq!(v["sessions"][0]["outcome"]["evidence"]["run"], "runs/x");
}

#[test]
fn usage_errors_exit_two() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    for args in [&["session"][..], &["session", "open"], &["fly"], &["epoch", "raise"], &["session", "open", "--agent"],
                 &["session", "list", "--colour", "red"]] {
        let (code, _, err) = rae(d, args);
        assert_eq!(code, 2, "{args:?}");
        assert!(err.contains("usage: rae"));
    }
}

#[test]
fn refusals_exit_one_with_a_json_error() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    for args in [&["agent", "recover-complete", "gateway-fixture"][..], &["outcome", "record", "--session", "x", "--outcome", "allow"],
                 &["outcome", "record", "--session", "x", "--outcome", "allow", "--evidence", "{bad"], &["session", "open", "--agent", "bad id"]] {
        let (code, v, _) = rae(d, args);
        assert_eq!(code, 1, "{args:?}");
        assert!(v["error"].is_string(), "{args:?}: {v}");
    }
}

#[test]
fn lease_check_through_the_cli() {
    use trace_verify::lease::{self, Grant, LeaseTerms};
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let (_, c, _) = rae(d, &["session", "open", "--agent", "gateway-fixture"]);
    let s = c["session"].as_str().unwrap().to_owned();
    let terms = LeaseTerms { capabilities: vec!["read_file".into()], approval: vec![], ttl_seconds: 300 };
    let record = lease::build(&Grant {
        agent: "gateway-fixture", session: &s, epoch: 1, outcome: "allow", terms: &terms,
        appraisal_sha256: "sha256:ear", policy_sha256: "sha256:policy", result_sha256: "sha256:result", now: 1791961999,
    })
    .unwrap();
    // A hand-recorded outcome carries no lease: only `rae appraise` records one (here, the
    // library call it uses).
    let evidence = serde_json::json!({"lease": record}).to_string();
    let (code, v, _) = rae(d, &["outcome", "record", "--session", &s, "--outcome", "restrict", "--evidence", &evidence]);
    assert_eq!(code, 1, "{v}");
    assert!(v["error"].as_str().unwrap().contains("lease"), "{v}");
    trace_verify::session::record_outcome(d, &s, "allow", &[], Some(serde_json::json!({"lease": record})), 1791961999).unwrap();
    let id = record["id"].as_str().unwrap();
    let ledger = || std::fs::read(d.join("nonce-ledger.jsonl")).unwrap();
    let before = ledger();

    let (code, v, _) = rae(d, &["lease", "check", id, "--capability", "read_file"]);
    assert_eq!((code, v["valid"].as_bool()), (0, Some(true)), "{v}");
    let (code, v, _) = rae(d, &["lease", "check", id, "--capability", "write_file"]);
    assert_eq!((code, v["findings"][0]["check"].as_str()), (1, Some("lease.capability")), "{v}");
    let (code, v, _) = rae(d, &["lease", "check", "0123"]);
    assert_eq!((code, v["findings"][0]["check"].as_str(), &v["lease"]), (1, Some("lease.unknown"), &Value::Null), "{v}");
    assert_eq!(rae(d, &["lease", "check"]).0, 2);
    assert_eq!(rae(d, &["lease", "check", id, "--capabilities", "read_file"]).0, 2);
    assert_eq!(ledger(), before, "lease check never writes the ledger");
}

#[test]
fn lease_approve_through_the_cli() {
    use trace_verify::lease::{self, Grant, LeaseTerms};
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let (_, c, _) = rae(d, &["session", "open", "--agent", "gateway-fixture"]);
    let s = c["session"].as_str().unwrap().to_owned();
    let terms = LeaseTerms { capabilities: vec!["publish_result".into()], approval: vec!["publish_result".into()], ttl_seconds: 600 };
    let record = lease::build(&Grant {
        agent: "gateway-fixture", session: &s, epoch: 1, outcome: "allow", terms: &terms,
        appraisal_sha256: "sha256:ear", policy_sha256: "sha256:policy", result_sha256: "sha256:result", now: 1791961999,
    })
    .unwrap();
    trace_verify::session::record_outcome(d, &s, "allow", &[], Some(serde_json::json!({"lease": record})), 1791961999).unwrap();
    let id = record["id"].as_str().unwrap();

    let (code, v, _) = rae(d, &["lease", "check", id, "--capability", "publish_result"]);
    assert_eq!((code, v["findings"][0]["check"].as_str()), (1, Some("lease.approval")), "{v}");
    let (code, v, _) = rae(d, &["lease", "approve", id, "--capability", "publish_result", "--by", "instructor"]);
    assert_eq!((code, v["approved"].as_bool()), (0, Some(true)), "{v}");
    let (code, v, _) = rae(d, &["lease", "approve", id, "--capability", "publish_result", "--by", "instructor"]);
    assert_eq!(code, 1, "{v}");
    assert!(v["error"].as_str().unwrap().contains("already approved"), "{v}");
    let (code, v, _) = rae(d, &["lease", "check", id, "--capability", "publish_result"]);
    assert_eq!((code, v["valid"].as_bool()), (0, Some(true)), "{v}");
    assert_eq!(rae(d, &["lease", "approve", id, "--capability", "publish_result"]).0, 2, "--by is required");
    assert_eq!(rae(d, &["lease", "approve", id, "--by", "instructor"]).0, 2, "--capability is required");
    assert_eq!(rae(d, &["lease", "approve", id, "--capability", "publish_result", "--by", ""]).0, 1, "an empty --by is refused");
}

#[test]
fn sandbox_rebuilt_through_the_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    let run = d.join("run");
    std::fs::create_dir_all(&run).unwrap();
    std::fs::write(run.join("appraisal.ear.jwt"), "ear\n").unwrap();
    let (_, c, _) = rae(d, &["session", "open", "--agent", "gateway-fixture"]);
    let s = c["session"].as_str().unwrap().to_owned();
    let evidence = serde_json::json!({"appraisal": {"file": run.join("appraisal.ear.jwt").display().to_string(),
                                      "obligations": ["preserve_evidence", "rebuild_sandbox", "raise_epoch", "fresh_session"]}});
    assert_eq!(rae(d, &["outcome", "record", "--session", &s, "--outcome", "quarantine", "--evidence", &evidence.to_string()]).0, 0);
    assert_eq!(rae(d, &["agent", "recover-begin", "gateway-fixture"]).0, 0);
    let (code, v, _) = rae(d, &["agent", "recover-complete", "gateway-fixture"]);
    assert_eq!(code, 1);
    assert!(v["error"].as_str().unwrap().contains("rebuild_sandbox"), "{v}");
    let (code, _, err) = rae(d, &["agent", "sandbox-rebuilt", "gateway-fixture"]);
    assert_eq!(code, 2, "--note is required: {err}");
    let (code, v, _) = rae(d, &["agent", "sandbox-rebuilt", "gateway-fixture", "--note", "fixture-1234 deleted"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["obligations"][1], serde_json::json!({"obligation": "rebuild_sandbox", "state": "met", "at": 1791961999, "by": "sandbox_rebuilt"}));
    let (code, v, _) = rae(d, &["agent", "recover-complete", "gateway-fixture"]);
    assert_eq!((code, v["epoch"].as_u64()), (0, Some(2)));
}
