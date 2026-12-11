#![allow(dead_code)]
use std::path::{Path, PathBuf};

use serde_json::Value;

/// The pinned runs: software-signed `normal`, and hardware-signed (ECC608, with `session-record.eat.cbor`)
/// per scenario. Their digests are reference values, so a re-approval means recording them again.
pub const SW_RUN: &str = "runs/20261209T173635Z-215b30bc";
pub const HW_RUN: &str = "runs/20261209T173613Z-2b6a8720";
pub const HW_READ_OUTSIDE: &str = "runs/20261209T173700Z-0cb895c5";
pub const HW_WRITE_OUTSIDE: &str = "runs/20261209T173727Z-48079a9c";
pub const HW_UNREGISTERED_TOOL: &str = "runs/20261209T173754Z-d0a052f7";
pub const HW_NETWORK: &str = "runs/20261209T173820Z-afad7529";

pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

pub fn session_record(run: &str) -> Value {
    let text = std::fs::read_to_string(repo().join(run).join("session-record.trace.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

pub fn challenge(run: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(repo().join(run).join("challenge.json")).unwrap()).unwrap()
}

pub fn iat(rec: &Value) -> i64 {
    rec["iat"].as_i64().unwrap()
}

pub fn copy_run(run: &str) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    copy_dir(&repo().join(run), tmp.path());
    tmp
}

pub fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}

pub fn hex(text: &str) -> Vec<u8> {
    hex::decode(text).unwrap()
}

/// A copy of `run` with a freshly built, software-signed session record from the Python builder.
/// Any appraisal and EAT the run had are removed first, since the builder refuses an appraised run.
pub fn session_copy(run: &str) -> tempfile::TempDir {
    let tmp = copy_run(run);
    rebuild_session_record(tmp.path());
    tmp
}

pub fn rebuild_session_record(dir: &Path) {
    for f in ["session-record.trace.json", "session-provenance.json", "session-record.eat.cbor"] {
        let _ = std::fs::remove_file(dir.join(f));
    }
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        if e.file_name().to_string_lossy().starts_with("appraisal") {
            std::fs::remove_file(e.path()).unwrap();
        }
    }
    let out = std::process::Command::new(repo().join(".trace_env/bin/python"))
        .arg(repo().join("evidence/session_record/build.py"))
        .arg(dir)
        .args(["--signer", "software"])
        .output()
        .unwrap();
    assert!(out.status.success(), "builder failed: {}", String::from_utf8_lossy(&out.stderr));
}
