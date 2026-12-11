//! CLI contract: exit 0 verified, 1 rejected, 2 usage; never a panic on bad input.
mod common;

use std::process::Command;

use common::*;

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_trace-verify")).args(args).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into(), String::from_utf8_lossy(&out.stderr).into())
}

fn at(run: &str, secs: i64) -> String {
    (iat(&session_record(run)) + secs).to_string()
}

#[test]
fn verified_bundle_exits_zero_with_an_honest_message() {
    for r in [HW_RUN, SW_RUN] {
        let (code, out, _) = run(&[repo().join(r).to_str().unwrap(), "--now", &at(r, 60)]);
        assert_eq!(code, 0, "{out}");
        assert!(out.starts_with("OK"));
        assert_eq!(out.contains("device EAT verifies"), r == HW_RUN, "{out}");
        let lower = out.to_lowercase();
        assert!(!lower.contains("attest") && !lower.contains("level 1"), "{out}");
    }
}

#[test]
fn unreadable_inputs_exit_one_without_panicking() {
    let tmp = tempfile::tempdir().unwrap();
    let (code, out, err) = run(&[tmp.path().to_str().unwrap()]);
    assert_eq!(code, 1, "{out}{err}");
    assert!(out.contains("evidence.record_missing") && !err.contains("panicked"), "{out}{err}");

    let broken = copy_run(HW_RUN);
    std::fs::write(broken.path().join("session-record.trace.json"), "{").unwrap();
    let (code, out, err) = run(&[broken.path().to_str().unwrap()]);
    assert_eq!(code, 1, "{out}{err}");
    assert!(out.contains("session.record.read") && !err.contains("panicked"), "{out}");

    let missing_keys = tempfile::tempdir().unwrap();
    let dir = repo().join(HW_RUN);
    let (code, out, err) = run(&[dir.to_str().unwrap(), "--now", &at(HW_RUN, 60), "--keys-dir", missing_keys.path().to_str().unwrap()]);
    assert_eq!(code, 1, "{out}{err}");
    assert!(out.contains("enrolled ECC608 record key unusable"), "{out}");
}

#[test]
fn usage_errors_exit_two() {
    for args in [vec![], vec!["a", "b"], vec!["a", "--now"], vec!["a", "--now", "x"], vec!["--bogus"]] {
        assert_eq!(run(&args).0, 2, "{args:?}");
    }
}
