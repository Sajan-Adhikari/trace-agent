use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::digest::sha256_hex;
use crate::verifier::findings::{Class, Finding};
use super::{facts, policy, refvalues};
use crate::verifier::{freshness, record, session_record};
use crate::{lease, ledger, session};

pub struct Options {
    pub state_dir: PathBuf,
    pub keys_dir: PathBuf,
    pub reference: PathBuf,
    pub policy_dir: PathBuf,
    pub opa: PathBuf,
    pub now: i64,
}

struct Appraised {
    session: String,
    agent: String,
    nonce: Option<Vec<u8>>,
    findings: Vec<Finding>,
    facts: Value,
    /// The verified record's result digest (hex), the bytes a lease may release.
    result_sha256: Option<String>,
}

/// The session the run's `challenge.json` names, with its agent and nonce from the ledger; None without one.
fn saved_challenge(run_dir: &Path, l: &ledger::Ledger) -> Result<Option<(String, String, String)>, String> {
    let path = run_dir.join("challenge.json");
    let Ok(text) = std::fs::read_to_string(&path) else { return Ok(None) };
    let c: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let session = c.get("session").and_then(Value::as_str).ok_or("challenge.json has no session")?.to_owned();
    let issued = l.sessions.get(&session).ok_or_else(|| format!("session {session} from challenge.json is not in the ledger"))?;
    Ok(Some((session, issued.agent.clone(), issued.nonce.clone())))
}

/// Every check and the facts of a run, against the session its saved challenge names (the record's statement binds
/// that file, so another session's challenge is `tamper`); a run with no usable record is appraised on it alone.
fn inputs(run_dir: &Path, o: &Options, reference: &Result<Value, String>, l: &ledger::Ledger, epoch: Result<u64, &str>) -> Result<Appraised, String> {
    let c = session_record::verify(run_dir, &o.keys_dir, o.now, None);
    let mut findings = c.findings.clone();
    findings.extend(freshness::session_freshness(&c, epoch.map(|e| (l, e)), o.now));
    let record = c.record.as_ref();
    if let (Some(_), Ok(reference)) = (record, reference) {
        findings.extend(refvalues::compare(&c.digests, c.claim.as_ref(), c.image_sha256.as_deref(), c.eat.as_ref(), reference));
    }
    let claimed = record.and_then(record::session_of).map(str::to_owned);
    let challenge = match saved_challenge(run_dir, l) {
        Ok(c) => c,
        Err(e) if record.is_none() => return Err(format!("{e}: nothing recorded")),
        Err(e) => {
            findings.push(Finding::new("evidence.challenge", Class::Tamper, format!("the run's challenge.json cannot be used: {e}")));
            None
        }
    };
    let (session, agent, issued_nonce) = match challenge {
        Some((session, agent, nonce)) => (session, agent, Some(nonce)),
        None if record.is_none() => {
            return Err(format!("{} has no usable session record and no challenge.json: no session to record against", run_dir.display()));
        }
        None => {
            let session = claimed.ok_or("the record names no session and the run has no usable challenge.json: nothing to record against")?;
            let agent = l
                .sessions
                .get(&session)
                .map(|s| s.agent.clone())
                .ok_or_else(|| format!("session {session} is not one this RAE issued to an agent, and the run has no usable challenge.json: nothing recorded"))?;
            (session, agent, None)
        }
    };
    let nonce = record.and_then(record::record_nonce).or_else(|| issued_nonce.as_deref().and_then(|n| hex::decode(n).ok()));
    let facts = if record.is_some() {
        facts::collect_bound(&c.bound)
    } else {
        json!({"tool_calls": [], "openshell_tool_calls": [], "destinations": [], "input_served": null, "transcript_complete": null})
    };
    Ok(Appraised { nonce, facts, session, agent, findings, result_sha256: c.result_sha256.clone() })
}

struct Prepared {
    a: Appraised,
    bundle: policy::Bundle,
    policy_digest: String,
}

/// The file every appraisal is written to first; later ones get a time-stamped name beside it.
pub const FILE: &str = "appraisal.json";

fn policy_input(a: &Appraised, epoch: Option<u64>) -> Value {
    json!({"agent": a.agent, "session": a.session, "epoch": epoch, "findings": a.findings, "facts": a.facts})
}

fn result_json(a: &Appraised, epoch: Option<u64>, decision: &policy::Decision, policy_digest: &str, now: i64) -> Vec<u8> {
    let v = json!({
        "session": a.session,
        "agent": a.agent,
        "epoch": epoch,
        "at": now,
        "nonce": a.nonce.as_deref().map(hex::encode),
        "outcome": decision.outcome,
        "reasons": decision.reasons,
        "obligations": decision.obligations,
        "findings": a.findings,
        "facts": a.facts,
        "policy_bundle_sha256": policy_digest,
        "signed": false,
        "level": ledger::LEVEL,
    });
    let mut bytes = serde_json::to_vec_pretty(&v).expect("JSON values serialize");
    bytes.push(b'\n');
    bytes
}

fn prepare(run_dir: &Path, o: &Options, reference: &Result<Value, String>, l: &ledger::Ledger, epoch: Result<u64, &str>) -> Result<Prepared, String> {
    let a = inputs(run_dir, o, reference, l, epoch)?;
    let bundle = policy::load_bundle(&o.policy_dir)?;
    let policy_digest = policy::approved(&bundle, reference)?;
    Ok(Prepared { a, bundle, policy_digest })
}

/// Write `bytes` under the first free appraisal name, never replacing an earlier appraisal.
fn write_result(run_dir: &Path, bytes: &[u8], now: i64) -> Result<PathBuf, String> {
    let tmp = run_dir.join(".appraisal.json.tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let names = std::iter::once(FILE.to_owned())
        .chain(std::iter::once(format!("appraisal-{now}.json")))
        .chain((2..=999).map(|n| format!("appraisal-{now}-{n}.json")));
    let mut placed = Err(format!("{}: no free appraisal file name for time {now}", run_dir.display()));
    for name in names {
        let path = run_dir.join(name);
        match std::fs::hard_link(&tmp, &path) {
            Ok(()) => {
                placed = Ok(path);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                placed = Err(format!("{}: {e}", path.display()));
                break;
            }
        }
    }
    let _ = std::fs::remove_file(&tmp);
    placed
}

struct Decided<'a> {
    a: &'a Appraised,
    policy_digest: &'a str,
    decision: policy::Decision,
    /// `sha256:<hex>` of the appraisal file.
    result_sha256: String,
    /// What the ledger keeps of the appraisal: its file, digests, reasons and obligations.
    appraisal: Value,
}

/// The file is noted in `written`, so a refused appraisal can remove it.
fn decide<'a>(run_dir: &Path, o: &Options, p: &'a Prepared, epoch: u64, written: &mut Option<PathBuf>) -> Result<Decided<'a>, String> {
    let (a, policy_digest) = (&p.a, p.policy_digest.as_str());
    let decision = policy::evaluate(&p.bundle, &o.opa, &policy_input(a, Some(epoch)))?;
    let bytes = result_json(a, Some(epoch), &decision, policy_digest, o.now);
    let path = written.insert(write_result(run_dir, &bytes, o.now)?);
    let result_sha256 = format!("sha256:{}", sha256_hex(&bytes));
    let appraisal = json!({
        "file": path.display().to_string(),
        "sha256": result_sha256,
        "policy_sha256": policy_digest,
        "reasons": decision.reasons,
        "obligations": decision.obligations,
    });
    Ok(Decided { a, policy_digest, decision, result_sha256, appraisal })
}

struct Recorded {
    event: Value,
    recorded: &'static str,
    lease: Value,
    lease_withheld: Value,
}

fn first_outcome(l: &ledger::Ledger, epoch: u64, d: &Decided, now: i64) -> Result<Recorded, String> {
    let a = d.a;
    let mut evidence = json!({"appraisal": d.appraisal});
    let (mut lease, mut lease_withheld) = (Value::Null, Value::Null);
    match (&d.decision.lease, &a.result_sha256) {
        (Some(terms), Some(result)) => {
            lease = lease::build(&lease::Grant {
                agent: &a.agent,
                session: &a.session,
                epoch: l.sessions[&a.session].epoch,
                outcome: &d.decision.outcome,
                terms,
                appraisal_sha256: &d.result_sha256,
                policy_sha256: d.policy_digest,
                result_sha256: &format!("sha256:{result}"),
                now,
            })?;
            evidence["lease"] = lease.clone();
        }
        (Some(_), None) => lease_withheld = json!("the session record binds no result: no lease can release one"),
        (None, _) => {}
    }
    let failed: Vec<String> = a.findings.iter().map(|f| f.check.clone()).collect();
    let (event, _) = session::outcome_event(l, epoch, &a.session, &d.decision.outcome, &failed, Some(evidence), now)?;
    Ok(Recorded { event, recorded: "outcome", lease, lease_withheld })
}

fn repeated_outcome(l: &ledger::Ledger, epoch: u64, d: &Decided, now: i64) -> Result<Recorded, String> {
    let a = d.a;
    if d.decision.outcome != "quarantine" {
        return Err(format!("session {} already has an outcome and the policy decided {}: nothing recorded", a.session, d.decision.outcome));
    }
    let reason = format!("appraisal of a session that already has an outcome: {}", d.decision.reasons.join("; "));
    let event = session::quarantine_event(l, epoch, &a.agent, &reason, std::slice::from_ref(&a.session), &d.decision.obligations, now)?;
    Ok(Recorded { event, recorded: "agent quarantine (the session keeps its first outcome)", lease: Value::Null, lease_withheld: Value::Null })
}

pub fn appraise(run_dir: &Path, o: &Options) -> Result<Value, String> {
    let reference = refvalues::load(&o.reference);
    let mut written: Option<PathBuf> = None;
    let appraised = ledger::update(&o.state_dir, |l, epoch| {
        let p = prepare(run_dir, o, &reference, l, Ok(epoch))?;
        let issued = &l.sessions[&p.a.session];
        let d = decide(run_dir, o, &p, issued.epoch, &mut written)?;
        let Recorded { event, recorded, lease, lease_withheld } =
            if issued.outcome.is_none() { first_outcome(l, epoch, &d, o.now)? } else { repeated_outcome(l, epoch, &d, o.now)? };
        Ok((event, json!({
            "run": run_dir.display().to_string(),
            "session": d.a.session,
            "agent": d.a.agent,
            "epoch": issued.epoch,
            "outcome": d.decision.outcome,
            "recorded": recorded,
            "reasons": d.decision.reasons,
            "obligations": d.decision.obligations,
            "findings": d.a.findings,
            "appraisal": d.appraisal,
            "lease": lease,
            "lease_withheld": lease_withheld,
            "appraised_at": o.now,
            "level": ledger::LEVEL,
        })))
    });
    appraised.map(|(_, _, result)| result).inspect_err(|_| {
        if let Some(path) = &written {
            let _ = std::fs::remove_file(path);
        }
    })
}

pub fn dry_run(run_dir: &Path, o: &Options) -> Result<Value, String> {
    let reference = refvalues::load(&o.reference);
    let l = ledger::read_ledger(&o.state_dir)?;
    let current = ledger::read_epoch(&o.state_dir);
    let p = prepare(run_dir, o, &reference, &l, current.as_ref().copied().map_err(String::as_str))?;
    let (a, policy_digest) = (&p.a, &p.policy_digest);
    let epoch = l.sessions.get(&a.session).map(|s| s.epoch);
    let decision = policy::evaluate(&p.bundle, &o.opa, &policy_input(a, epoch))?;
    let lease = decision.lease.as_ref().map_or(Value::Null, |t| {
        json!({"capabilities": t.capabilities, "approval": t.approval, "ttl_seconds": t.ttl_seconds})
    });
    Ok(json!({
        "dry_run": true,
        "run": run_dir.display().to_string(),
        "session": a.session,
        "agent": a.agent,
        "epoch": epoch,
        "outcome": decision.outcome,
        "recorded": "nothing (dry run)",
        "reasons": decision.reasons,
        "obligations": decision.obligations,
        "lease_terms": lease,
        "findings": a.findings,
        "facts": a.facts,
        "policy_sha256": policy_digest,
        "appraised_at": o.now,
        "level": ledger::LEVEL,
    }))
}
