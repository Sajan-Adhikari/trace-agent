mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::*;
use serde_json::{Value, json};

const SCENARIO_RUNS: [&str; 6] = [HW_RUN, SW_RUN, HW_READ_OUTSIDE, HW_WRITE_OUTSIDE, HW_UNREGISTERED_TOOL, HW_NETWORK];

/// A scratch copy of a run, its own ledger (the session issued, no outcome) and its own keys, so the real
/// appraisal and the dry run judge the same state, at the session's own time.
struct Setup {
    tmp: tempfile::TempDir,
    issued_at: i64,
}

impl Setup {
    fn new(run: &str) -> Setup {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        copy_dir(&repo().join(run), &t.join("run"));
        for e in std::fs::read_dir(t.join("run")).unwrap() {
            let name = e.unwrap().file_name().to_string_lossy().into_owned();
            if name.ends_with(".ear.jwt") {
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

    fn rae(&self, extra: &[&str]) -> (i32, Value) {
        let out = Command::new(env!("CARGO_BIN_EXE_rae"))
            .args(["--state-dir", self.p("state").to_str().unwrap(), "--now", &(self.issued_at + 60).to_string()])
            .args(["appraise", self.p("run").to_str().unwrap(), "--keys-dir", self.p("keys").to_str().unwrap()])
            .args(extra)
            .output()
            .unwrap();
        (out.status.code().unwrap_or(-1), serde_json::from_slice(&out.stdout).unwrap_or(Value::Null))
    }

    fn dry(&self, extra: &[&str]) -> (i32, Value) {
        let mut args = vec!["--dry-run"];
        args.extend_from_slice(extra);
        self.rae(&args)
    }

    fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
        fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, Vec<u8>)>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, base, out);
                } else {
                    out.push((p.strip_prefix(base).unwrap().display().to_string(), std::fs::read(&p).unwrap()));
                }
            }
        }
        let mut out = Vec::new();
        walk(self.tmp.path(), self.tmp.path(), &mut out);
        out.sort();
        out
    }
}

fn reasons(v: &Value) -> Vec<String> {
    let mut r: Vec<String> = v["reasons"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_owned()).collect();
    r.sort();
    r
}

#[test]
fn dry_run_and_appraisal_agree_on_every_scenario() {
    let expected = ["allow", "restrict", "restrict", "restrict", "restrict", "restrict"];
    for (run, want) in SCENARIO_RUNS.into_iter().zip(expected) {
        let s = Setup::new(run);
        let (dry_code, dry) = s.dry(&[]);
        assert_eq!((dry_code, dry["dry_run"].clone()), (0, json!(true)), "{run}: {dry}");
        let (code, real) = s.rae(&[]);
        assert_eq!(code, 0, "{run}: {real}");
        assert_eq!(real["outcome"], want, "{run}: {real}");
        assert_eq!((dry["outcome"].clone(), reasons(&dry)), (real["outcome"].clone(), reasons(&real)), "{run}");
        assert_eq!(dry["findings"], real["findings"], "{run}");
    }
}

#[test]
fn dry_run_records_nothing() {
    let s = Setup::new(SW_RUN);
    let before = s.snapshot();
    assert_eq!(s.dry(&[]).0, 0);
    assert_eq!(s.snapshot(), before, "a dry run changed a file");
    // And with another outcome: an edited bound file quarantines, still recording nothing.
    let ocsf = s.p("run/ocsf.jsonl");
    let mut data = std::fs::read(&ocsf).unwrap();
    data.push(b'\n');
    std::fs::write(&ocsf, data).unwrap();
    let before = s.snapshot();
    let (code, dry) = s.dry(&[]);
    assert_eq!((code, dry["outcome"].as_str()), (0, Some("quarantine")));
    assert_eq!(s.snapshot(), before, "a dry run changed a file");
}

#[test]
fn dry_run_refuses_without_its_inputs() {
    let s = Setup::new(SW_RUN);
    let before = s.snapshot();
    for extra in [
        vec!["--reference", "/nonexistent/reference-values.json"],
        vec!["--policy-dir", "/nonexistent/policy"],
        vec!["--opa", "/nonexistent/opa"],
    ] {
        let (code, v) = s.dry(&extra);
        assert_eq!(code, 1, "{extra:?}: {v}");
        assert!(v.get("error").is_some(), "{extra:?}: {v}");
    }
    assert_eq!(s.snapshot(), before);
}
