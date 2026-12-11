use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::digest::sha256_hex;
use super::eat::{self, Eat};
use super::findings::{Class, Finding};
use crate::keys::Keys;
use super::record;
use super::gateway;
use crate::ledger;

pub const RECORD_FILE: &str = "session-record.trace.json";
pub const STATEMENT_FILE: &str = "session-provenance.json";
pub const REFERENCE_REL: &str = "session-provenance";
pub const EAT_FILE: &str = "session-record.eat.cbor";

/// The closed name sets. `image` is the one entry whose URI is not a file.
const DEPENDENCIES: [&str; 9] = [
    "image", "sandbox-enforce-policy", "gateway-enforce-policy", "gateway-enforce-policy-manifest",
    "gateway-enforce-policy-schema", "tool-catalog",
    "fixture-script", "fixture-input", "challenge",
];
const BYPRODUCTS: [&str; 5] = ["cmcp-claim", "cmcp-audit", "openshell-ocsf", "sandbox-enforce-policy-effective", "run"];
const RESULT_URI: &str = "gateway/result.txt";

fn tamper(check: &str, detail: impl Into<String>) -> Finding {
    Finding::new(check, Class::Tamper, detail)
}

pub fn is_session_record(rec: &Value) -> bool {
    match rec.get("references").and_then(Value::as_array).map(Vec::as_slice) {
        Some([only]) => only.get("rel").and_then(Value::as_str) == Some(REFERENCE_REL),
        _ => false,
    }
}

/// Refuses absolute paths, `..`, empty segments and a symlink anywhere on the path.
fn run_file(run_dir: &Path, uri: &str) -> Result<PathBuf, String> {
    let rel = Path::new(uri);
    if uri.is_empty() || uri.contains('\\') || uri.split('/').any(str::is_empty)
        || rel.components().any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(format!("{uri:?} is not a relative path inside the run (no leading /, .., or empty segment)"));
    }
    let mut path = run_dir.to_path_buf();
    for part in rel.components() {
        path.push(part);
        if path.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!("{uri}: {} is a symlink", path.strip_prefix(run_dir).unwrap_or(&path).display()));
        }
    }
    Ok(path)
}

fn json_file(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: not valid JSON: {e}", path.display()))
}

fn str_at<'a>(v: &'a Value, pointer: &str) -> Option<&'a str> {
    v.pointer(pointer).and_then(Value::as_str)
}

struct Entry {
    name: String,
    uri: String,
    sha256: String,
}

fn entry(v: &Value, list: &str, out: &mut Vec<Finding>) -> Option<Entry> {
    let name = v.get("name").and_then(Value::as_str).unwrap_or("?").to_owned();
    let members_ok = v.as_object().is_some_and(|o| o.len() == 3 && o.contains_key("name") && o.contains_key("uri"));
    let digest_ok = v.get("digest").and_then(Value::as_object).is_some_and(|d| d.len() == 1);
    let sha = str_at(v, "/digest/sha256").filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    match (members_ok && digest_ok, v.get("uri").and_then(Value::as_str), sha) {
        (true, Some(uri), Some(sha)) => Some(Entry { name, uri: uri.to_owned(), sha256: sha.to_owned() }),
        _ => {
            out.push(tamper("session.statement.entry", format!(
                "{list} entry {name:?} must hold exactly name, uri and digest.sha256 (64 lowercase hex)"
            )));
            None
        }
    }
}

/// The entries of one list, with every name of `expected` exactly once and no other name.
fn named_entries(list: Option<&Value>, label: &str, expected: &[&str], out: &mut Vec<Finding>) -> BTreeMap<String, Entry> {
    let mut found = BTreeMap::new();
    for v in list.and_then(Value::as_array).into_iter().flatten() {
        let Some(e) = entry(v, label, out) else { continue };
        if !expected.contains(&e.name.as_str()) {
            out.push(tamper("session.name.unknown", format!("{label} names {:?}, which this profile does not define", e.name)));
        } else if found.contains_key(&e.name) {
            out.push(tamper("session.name.duplicate", format!("{label} names {:?} twice", e.name)));
        } else {
            found.insert(e.name.clone(), e);
        }
    }
    for name in expected.iter().filter(|n| !found.contains_key(**n)) {
        out.push(tamper("session.name.missing", format!("{label} does not name {name:?}")));
    }
    found
}

/// Seconds since the epoch for an RFC 3339 time (fraction dropped); None when it is not that form.
pub fn rfc3339_seconds(text: &str) -> Option<i64> {
    time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).ok().map(|t| t.unix_timestamp())
}

/// The record once its signature verified, and every named file whose digest matched: a consumer must read only those.
#[derive(Default)]
pub struct Checked {
    pub findings: Vec<Finding>,
    pub record: Option<Value>,
    pub bound: BTreeMap<String, PathBuf>,
    /// The SHA-256 (hex) of every bound file, by entry name.
    pub digests: BTreeMap<String, String>,
    pub claim: Option<Value>,
    /// The statement's `image` digest (hex, no prefix).
    pub image_sha256: Option<String>,
    /// The statement's `result` subject digest (hex, no prefix); None when the subject is not the result.
    pub result_sha256: Option<String>,
    /// The session record's device EAT, once it verified under the enrolled key.
    pub eat: Option<Eat>,
    pub challenge_agent: Option<String>,
}

/// The ledger checks run only when `ledger_dir` is given. Reads only.
pub fn verify(run_dir: &Path, keys_dir: &Path, now: i64, ledger_dir: Option<&Path>) -> Checked {
    let mut c = Checked::default();
    checks(run_dir, &Keys::load(keys_dir), now, ledger_dir, &mut c);
    c
}

struct Statement {
    session: String,
    deps: BTreeMap<String, Entry>,
    byproducts: BTreeMap<String, Entry>,
    subject: Vec<Entry>,
}

/// The verified record and only the named files whose digest matched; built once by `bind_files`, then only read.
struct Bound {
    rec: Value,
    hardware: bool,
    session: String,
    claim: Option<Value>,
    audit: Option<Value>,
    challenge: Option<Value>,
}

/// Findings are reported in this order: do not reorder the calls. The first two stages stop the check with one finding.
fn checks(run_dir: &Path, keys: &Keys, now: i64, ledger_dir: Option<&Path>, c: &mut Checked) {
    let (rec, hardware) = match record_stage(run_dir, keys, now, c) {
        Ok(r) => r,
        Err(stop) => return c.findings = vec![stop],
    };
    let st = match statement_stage(run_dir, &rec, c) {
        Ok(st) => st,
        Err(stop) => return c.findings = vec![stop],
    };
    let b = bind_files(run_dir, rec, hardware, st, c);
    audit_chain(&b, &mut c.findings);
    claim_stage(&b, &mut c.findings);
    let eat_findings = eat_checks(run_dir, &b, keys, c);
    c.findings.extend(eat_findings);
    if let Some(dir) = ledger_dir {
        c.findings.extend(ledger_checks(dir, &b));
    }
}

/// 1. The record: present, readable, signed under the key its `cnf` names, with the statement as its only reference.
fn record_stage(run_dir: &Path, keys: &Keys, now: i64, c: &mut Checked) -> Result<(Value, bool), Finding> {
    // Without a record there is no evidence to judge (collection failed, e.g. the signer was unplugged).
    if run_dir.join(RECORD_FILE).symlink_metadata().is_err() {
        return Err(Finding::new("evidence.record_missing", Class::Unjudgeable,
            format!("the run has no {RECORD_FILE}: there is no evidence to judge")));
    }
    let rec = run_file(run_dir, RECORD_FILE).and_then(|p| json_file(&p)).map_err(|e| tamper("session.record.read", e))?;
    let hardware = record::claims_es256(&rec);
    let (trusted, which) = if hardware { (&keys.es256, "enrolled ECC608 record key") } else { (&keys.ed25519, "retained software key") };
    let key = trusted.as_ref().map_err(|e| tamper("session.record.key", format!("{which} unusable: {e}")))?;
    record::verify_record(&rec, key, now).map_err(|e| tamper("session.record.signature", e))?;
    c.record = Some(rec.clone());
    if !is_session_record(&rec) || str_at(&rec, "/references/0/id") != Some(STATEMENT_FILE) {
        return Err(tamper("session.reference", format!("the record's only reference must be {REFERENCE_REL} -> {STATEMENT_FILE}")));
    }
    Ok((rec, hardware))
}

/// 2. The statement: its digest equals the record's reference, every closed-set name appears once, the subject follows its rule.
fn statement_stage(run_dir: &Path, rec: &Value, c: &mut Checked) -> Result<Statement, Finding> {
    let bytes = run_file(run_dir, STATEMENT_FILE)
        .and_then(|p| std::fs::read(&p).map_err(|e| format!("{STATEMENT_FILE}: {e}")))
        .map_err(|e| tamper("session.statement.read", e))?;
    if str_at(rec, "/references/0/digest") != Some(format!("sha256:{}", sha256_hex(&bytes)).as_str()) {
        return Err(tamper("session.statement.digest", format!("{STATEMENT_FILE} does not match the record's reference digest")));
    }
    let statement: Value = serde_json::from_slice(&bytes)
        .map_err(|e| tamper("session.statement.read", format!("{STATEMENT_FILE}: not valid JSON: {e}")))?;
    let session = record::session_of(rec).unwrap_or("").to_owned();
    let deps = named_entries(statement.pointer("/predicate/buildDefinition/resolvedDependencies"), "resolvedDependencies", &DEPENDENCIES, &mut c.findings);
    let byproducts = named_entries(statement.pointer("/predicate/runDetails/byproducts"), "byproducts", &BYPRODUCTS, &mut c.findings);
    c.image_sha256 = deps.get("image").map(|e| e.sha256.clone());

    // The subject: the result when the run has one, else the audit export.
    let has_result = run_dir.join(RESULT_URI).symlink_metadata().is_ok();
    let subject: Vec<Entry> = statement.get("subject").and_then(Value::as_array).into_iter().flatten()
        .filter_map(|v| entry(v, "subject", &mut c.findings)).collect();
    let audit_entry = byproducts.get("cmcp-audit");
    let subject_ok = match subject.as_slice() {
        [s] if has_result => s.name == "result" && s.uri == RESULT_URI,
        [s] => s.name == "cmcp-audit" && audit_entry.is_some_and(|a| a.uri == s.uri && a.sha256 == s.sha256),
        _ => false,
    };
    if subject_ok && has_result {
        c.result_sha256 = subject.first().map(|s| s.sha256.clone());
    }
    if !subject_ok {
        c.findings.push(tamper("session.subject", format!(
            "the subject must be {}", if has_result { "result (gateway/result.txt)" } else { "cmcp-audit, as named in byproducts" }
        )));
    }
    Ok(Statement { session, deps, byproducts, subject })
}

/// 3. Every named file against its digest. Only files that match are bound, and only those are read later.
fn bind_files(run_dir: &Path, rec: Value, hardware: bool, st: Statement, c: &mut Checked) -> Bound {
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    let named = st.deps.values().filter(|e| e.name != "image").chain(st.byproducts.values())
        .chain(st.subject.iter().filter(|s| s.name == "result"));
    for e in named {
        let path = match run_file(run_dir, &e.uri) {
            Ok(p) => p,
            Err(err) => {
                c.findings.push(tamper(&format!("session.uri.{}", e.name), err));
                continue;
            }
        };
        match std::fs::read(&path) {
            Err(_) => c.findings.push(tamper(&format!("session.file.{}", e.name), format!("{} ({}) is missing", e.uri, e.name))),
            Ok(data) if sha256_hex(&data) != e.sha256 => {
                c.findings.push(tamper(&format!("session.file.{}", e.name), format!("{} ({}) does not match its digest", e.uri, e.name)));
            }
            Ok(_) => {
                files.insert(e.name.clone(), path);
                c.digests.insert(e.name.clone(), e.sha256.clone());
            }
        }
    }
    // A bound file that is not valid JSON is reported as it loads, so this order is part of the output.
    let mut load = |name: &str| -> Option<Value> {
        let path = files.get(name)?;
        json_file(path).map_err(|e| c.findings.push(tamper(&format!("session.file.{name}"), e))).ok()
    };
    let (claim, audit) = (load("cmcp-claim"), load("cmcp-audit"));
    let challenge = load("challenge");
    c.challenge_agent = challenge.as_ref().and_then(|c| c.get("agent")?.as_str()).map(str::to_owned);
    c.bound = files;
    c.claim = claim.clone();
    Bound { rec, hardware, session: st.session, claim, audit, challenge }
}

/// 4. The audit chain replays and agrees with the claim's transcript.
fn audit_chain(b: &Bound, out: &mut Vec<Finding>) {
    let (Some(audit), Some(claim)) = (&b.audit, &b.claim) else { return };
    out.extend(gateway::chain_problems(audit, claim).into_iter().map(|p| tamper("session.audit_chain", p)));
}

/// 5. The claim was generated inside the challenge window.
fn claim_stage(b: &Bound, out: &mut Vec<Finding>) {
    if let (Some(claim), Some(challenge)) = (&b.claim, &b.challenge) {
        out.extend(claim_window(claim, challenge));
    }
}

/// Before the window opened is a replayed claim; after it closed cannot be judged fresh.
fn claim_window(claim: &Value, challenge: &Value) -> Option<Finding> {
    let at = str_at(claim, "/gateway/attestation_generated_at").and_then(rfc3339_seconds);
    let (from, to) = (challenge.get("issued_at").and_then(Value::as_i64), challenge.get("expires_at").and_then(Value::as_i64));
    match (at, from, to) {
        (Some(t), Some(f), Some(_)) if t < f => Some(Finding::new("session.claim.window", Class::Replay,
            format!("the claim was generated {}s before the challenge was issued", f - t))),
        (Some(t), Some(_), Some(e)) if t > e => Some(Finding::new("session.claim.window", Class::Unjudgeable,
            format!("the claim was generated {}s after the challenge window closed", t - e))),
        (Some(_), Some(_), Some(_)) => None,
        _ => Some(tamper("session.claim.window", "the claim's attestation_generated_at or the challenge window is unreadable")),
    }
}

/// 6. The EAT: present exactly when the record is hardware-signed, signed by the enrolled device over this record's digest.
fn eat_checks(run_dir: &Path, b: &Bound, keys: &Keys, c: &mut Checked) -> Vec<Finding> {
    let (rec, hardware) = (&b.rec, b.hardware);
    let present = run_dir.join(EAT_FILE).symlink_metadata().is_ok();
    match (hardware, present) {
        (false, false) => return Vec::new(),
        (true, false) => return vec![tamper("session.eat.missing", format!("hardware-signed session record without {EAT_FILE}"))],
        (false, true) => return vec![tamper("session.eat.unexpected", format!("{EAT_FILE} beside a software-signed session record"))],
        (true, true) => {}
    }
    let enrollment = match &keys.eat {
        Ok(k) => k,
        Err(e) => return vec![Finding::new("session.eat.enrollment", Class::Unjudgeable, format!("enrolled EAT key unavailable: {e}"))],
    };
    let raw = match run_file(run_dir, EAT_FILE).and_then(|p| std::fs::read(&p).map_err(|e| format!("{EAT_FILE}: {e}"))) {
        Ok(raw) => raw,
        Err(e) => return vec![tamper("session.eat.read", e)],
    };
    let e = match eat::check(&raw, enrollment) {
        Ok(e) => e,
        Err(err) => return vec![tamper("session.eat.signature", err)],
    };
    let digest = record::signing_input(rec).map(|b| Sha256::digest(&b).to_vec());
    let bindings = [
        ("session.eat.digest", digest.as_deref().ok() == Some(e.digest.as_slice()), "the EAT does not bind this session record's digest".to_string()),
        ("session.eat.serial", e.serial == enrollment.serial, "the EAT's serial is not the enrolled device's".to_string()),
    ];
    let out = bindings.into_iter().filter(|(_, ok, _)| !ok).map(|(check, _, detail)| tamper(check, detail)).collect();
    c.eat = Some(e);
    out
}

/// 7. Issued by this RAE with the record's nonce. No outcome or window check: the record may be built after appraisal.
fn ledger_checks(dir: &Path, b: &Bound) -> Vec<Finding> {
    let (rec, session) = (&b.rec, b.session.as_str());
    let l = match ledger::read_ledger(dir) {
        Ok(l) => l,
        Err(e) => return vec![Finding::new("session.ledger.read", Class::Unjudgeable, format!("cannot read the RAE ledger: {e}"))],
    };
    let Some(s) = l.sessions.get(session) else {
        return vec![Finding::new("session.ledger.unknown", Class::Unjudgeable, format!("session {session:?} was not issued by this RAE"))];
    };
    if !record::record_nonce(rec).is_some_and(|n| s.nonce.eq_ignore_ascii_case(&hex::encode(n))) {
        return vec![tamper("session.ledger.nonce", format!("the RAE issued another nonce for session {session}"))];
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339() {
        assert_eq!(rfc3339_seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(rfc3339_seconds("2026-10-26T19:35:25.205047+00:00"), Some(1_793_043_325));
        assert_eq!(rfc3339_seconds("2026-10-26T21:35:25+02:00"), Some(1_793_043_325));
        assert_eq!(rfc3339_seconds("2026-10-26 19:35:25"), None);
        assert_eq!(rfc3339_seconds("2026-13-26T19:35:25Z"), None);
    }

    #[test]
    fn run_relative_paths_only() {
        let dir = Path::new("/tmp/run");
        assert!(run_file(dir, "gateway/cmcp-audit.json").is_ok());
        for bad in ["/etc/passwd", "../x", "gateway/../x", "gateway//x", "", "./x"] {
            assert!(run_file(dir, bad).is_err(), "{bad:?} accepted");
        }
    }
}

