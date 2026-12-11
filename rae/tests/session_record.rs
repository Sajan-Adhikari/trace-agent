mod common;

use std::path::Path;

use common::*;
use ed25519_dalek::Signer as _;
use ed25519_dalek::pkcs8::DecodePrivateKey;
use serde_json::{Value, json};
use trace_verify::digest::sha256_hex;
use trace_verify::verifier::{record, session_record};
use trace_verify::{b64, clock};

const RECORD: &str = session_record::RECORD_FILE;

fn checks(dir: &Path, ledger: Option<&Path>) -> Vec<(String, String)> {
    checks_with(dir, clock::now_unix(), ledger)
}

fn checks_at(dir: &Path, now: i64) -> Vec<(String, String)> {
    checks_with(dir, now, None)
}

fn checks_with(dir: &Path, now: i64, ledger: Option<&Path>) -> Vec<(String, String)> {
    session_record::verify(dir, &repo().join("trust/keys"), now, ledger)
        .findings
        .into_iter()
        .map(|f| (f.check, f.class.as_str().to_owned()))
        .collect()
}

fn has(found: &[(String, String)], check: &str, class: &str) -> bool {
    found.iter().any(|(c, k)| c == check && k == class)
}

fn edit_json(path: &Path, f: impl FnOnce(&mut Value)) {
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    f(&mut v);
    std::fs::write(path, serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

/// Re-sign the record with the software key, as its holder could.
fn resign(dir: &Path) {
    let pem = std::fs::read_to_string(repo().join("secrets/trace_signing_key.pem")).unwrap();
    let key = ed25519_dalek::SigningKey::from_pkcs8_pem(&pem).unwrap();
    edit_json(&dir.join(RECORD), |rec| {
        let sig = key.sign(&record::signing_input(rec).unwrap());
        rec["signature"] = Value::String(b64::encode(&sig.to_bytes()));
    });
}

/// Recompute every file digest the statement names, bind the statement in the record, and re-sign.
fn restate(dir: &Path) {
    let statement = dir.join(session_record::STATEMENT_FILE);
    edit_json(&statement, |s| {
        let lists = ["/subject", "/predicate/buildDefinition/resolvedDependencies", "/predicate/runDetails/byproducts"];
        for list in lists {
            for e in s.pointer_mut(list).and_then(Value::as_array_mut).unwrap() {
                let file = dir.join(e["uri"].as_str().unwrap());
                if e["name"] != "image" && file.is_file() {
                    e["digest"]["sha256"] = Value::String(sha256_hex(&std::fs::read(file).unwrap()));
                }
            }
        }
    });
    let digest = format!("sha256:{}", sha256_hex(&std::fs::read(&statement).unwrap()));
    edit_json(&dir.join(RECORD), |rec| rec["references"][0]["digest"] = Value::String(digest));
    resign(dir);
}

fn entry_mut<'a>(s: &'a mut Value, name: &str) -> &'a mut Value {
    let lists = ["/predicate/buildDefinition/resolvedDependencies", "/predicate/runDetails/byproducts"];
    let found = lists.iter().find_map(|l| s.pointer(l).unwrap().as_array().unwrap().iter().position(|e| e["name"] == name).map(|i| (*l, i)));
    let (list, i) = found.unwrap();
    &mut s.pointer_mut(list).unwrap()[i]
}

fn statement(dir: &Path, f: impl FnOnce(&mut Value)) {
    edit_json(&dir.join(session_record::STATEMENT_FILE), f);
}

#[test]
fn real_runs_verify_with_the_ledger() {
    for run in [SW_RUN, HW_RUN, HW_READ_OUTSIDE, HW_WRITE_OUTSIDE, HW_UNREGISTERED_TOOL, HW_NETWORK] {
        let tmp = copy_run(run);
        assert_eq!(checks(tmp.path(), Some(&repo().join("rae/state"))), vec![], "{run}");
    }
}

#[test]
fn moved_directory_verifies() {
    let tmp = session_copy(SW_RUN);
    let moved = tempfile::tempdir().unwrap();
    copy_dir(tmp.path(), &moved.path().join("somewhere-else"));
    assert_eq!(checks(&moved.path().join("somewhere-else"), None), vec![]);
}

#[test]
fn statement_entry_edited() {
    let tmp = session_copy(SW_RUN);
    statement(tmp.path(), |s| entry_mut(s, "run")["digest"]["sha256"] = json!("0".repeat(64)));
    assert_eq!(checks(tmp.path(), None), vec![("session.statement.digest".into(), "tamper".into())]);
}

#[test]
fn symlinked_file_refused() {
    let tmp = session_copy(SW_RUN);
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("ocsf.jsonl");
    std::fs::rename(tmp.path().join("ocsf.jsonl"), &target).unwrap();
    std::os::unix::fs::symlink(&target, tmp.path().join("ocsf.jsonl")).unwrap();
    restate(tmp.path());
    assert!(has(&checks(tmp.path(), None), "session.uri.openshell-ocsf", "tamper"));
}

#[test]
fn unknown_and_missing_names() {
    let tmp = session_copy(SW_RUN);
    statement(tmp.path(), |s| entry_mut(s, "run")["name"] = json!("runner"));
    restate(tmp.path());
    let found = checks(tmp.path(), None);
    assert!(has(&found, "session.name.unknown", "tamper") && has(&found, "session.name.missing", "tamper"), "{found:?}");
}

#[test]
fn path_outside_the_run_refused() {
    let tmp = session_copy(SW_RUN);
    statement(tmp.path(), |s| entry_mut(s, "run")["uri"] = json!("../elsewhere/run.json"));
    restate(tmp.path());
    assert!(has(&checks(tmp.path(), None), "session.uri.run", "tamper"));
}

#[test]
fn extra_member_refused() {
    let tmp = session_copy(SW_RUN);
    statement(tmp.path(), |s| entry_mut(s, "cmcp-claim")["call_count"] = json!(2));
    restate(tmp.path());
    assert!(has(&checks(tmp.path(), None), "session.statement.entry", "tamper"));
}

#[test]
fn wrong_subject_refused() {
    let tmp = session_copy(SW_RUN);
    std::fs::remove_file(tmp.path().join("gateway/result.txt")).unwrap();
    restate(tmp.path()); // the statement still names a result the run no longer has
    let found = checks(tmp.path(), None);
    assert!(has(&found, "session.subject", "tamper"), "{found:?}");
}

#[test]
fn claim_before_the_window() {
    let tmp = session_copy(SW_RUN);
    edit_json(&tmp.path().join("challenge.json"), |c| {
        c["issued_at"] = json!(c["issued_at"].as_i64().unwrap() + 3600);
        c["expires_at"] = json!(c["expires_at"].as_i64().unwrap() + 3600);
    });
    restate(tmp.path());
    assert_eq!(checks(tmp.path(), None), vec![("session.claim.window".into(), "replay".into())]);
}

#[test]
fn es256_claimed_but_software_signed() {
    let tmp = session_copy(SW_RUN);
    let enrolled: Value = serde_json::from_str(&std::fs::read_to_string(repo().join("trust/keys/ecc608-0x36-slot2.jwk.json")).unwrap()).unwrap();
    edit_json(&tmp.path().join(RECORD), |r| r["cnf"]["jwk"] = enrolled["jwk"].clone());
    resign(tmp.path());
    assert_eq!(checks(tmp.path(), None), vec![("session.record.signature".into(), "tamper".into())]);
}

#[test]
fn es256_by_an_unenrolled_key() {
    use p256::ecdsa::signature::Signer as _;
    let tmp = session_copy(SW_RUN);
    let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let point = key.verifying_key().to_sec1_bytes(); // 0x04 || X || Y
    edit_json(&tmp.path().join(RECORD), |r| {
        r["cnf"]["jwk"] = json!({"kty": "EC", "crv": "P-256", "x": b64::encode(&point[1..33]), "y": b64::encode(&point[33..65])});
        let sig: p256::ecdsa::Signature = key.sign(&record::signing_input(r).unwrap());
        r["signature"] = Value::String(b64::encode(&sig.to_bytes()));
    });
    assert_eq!(checks(tmp.path(), None), vec![("session.record.signature".into(), "tamper".into())]);
}

#[test]
fn eat_beside_a_software_signed_record() {
    let tmp = session_copy(SW_RUN);
    std::fs::copy(repo().join(HW_RUN).join(session_record::EAT_FILE), tmp.path().join(session_record::EAT_FILE)).unwrap();
    assert_eq!(checks(tmp.path(), None), vec![("session.eat.unexpected".into(), "tamper".into())]);
}

#[test]
fn record_dated_over_300s_ahead_is_refused() {
    let dir = repo().join(HW_RUN);
    let t = iat(&common::session_record(HW_RUN));
    assert_eq!(checks_at(&dir, t - 300), vec![]);
    assert_eq!(checks_at(&dir, t + 86_401), vec![], "no age limit");
    assert_eq!(checks_at(&dir, t - 301), vec![("session.record.signature".into(), "tamper".into())]);
}

/// Re-signed by the software key's holder, so only the named check can refuse it.
#[test]
fn resigned_record_with_another_profile_is_refused() {
    let tmp = session_copy(SW_RUN);
    edit_json(&tmp.path().join(RECORD), |r| r["eat_profile"] = json!("tag:agentrust.io,2026:trace-v0.1"));
    resign(tmp.path());
    let found = session_record::verify(tmp.path(), &repo().join("trust/keys"), clock::now_unix(), None).findings;
    assert!(found.len() == 1 && found[0].detail.starts_with("record profile"), "{found:?}");
}

#[test]
fn resigned_record_with_an_extra_member_is_refused() {
    let tmp = session_copy(SW_RUN);
    edit_json(&tmp.path().join(RECORD), |r| r["unexpected"] = json!(1));
    resign(tmp.path());
    assert_eq!(checks(tmp.path(), None), vec![("session.record.signature".into(), "tamper".into())]);
}
