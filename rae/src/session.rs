use std::path::Path;

use serde_json::{Value, json};

use crate::clock;
use crate::ledger::{self, AgentState, Ledger};

fn valid_id(id: &str) -> bool {
    (1..=48).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c))
}

pub(crate) fn check_agent_id(agent: &str) -> Result<(), String> {
    if valid_id(agent) {
        Ok(())
    } else {
        Err(format!("agent id {agent:?} must be 1 to 48 characters from A-Z a-z 0-9 . _ : -"))
    }
}

pub(crate) fn agent_json(l: &Ledger, agent: &str, epoch: u64) -> Value {
    match l.agents.get(agent) {
        Some(a) => ledger::agent_view(agent, a, epoch),
        None => json!({"agent": agent, "state": "restricted", "sessions": 0, "quarantine_sessions": []}),
    }
}

pub fn open_session(dir: &Path, agent: &str, now: i64) -> Result<Value, String> {
    check_agent_id(agent)?;
    let (_, _, opened) = ledger::update(dir, |l, epoch| {
        match ledger::agent_state(l, agent, epoch) {
            AgentState::Quarantined => {
                return Err(format!("agent {agent} is quarantined: no challenge until recovery completes"));
            }
            AgentState::Recovery => return Err(format!("agent {agent} is in recovery: no challenge until recovery completes")),
            _ => {}
        }
        let mut session = String::new();
        for _ in 0..16 {
            let id = format!("{}-{}", clock::utc_stamp(now), hex::encode(&clock::random_bytes::<4>()?));
            if !l.sessions.contains_key(&id) {
                session = id;
                break;
            }
        }
        if session.is_empty() {
            return Err("could not mint a unique session id".into());
        }
        let nonce = hex::encode(&clock::random_bytes::<32>()?);
        let event = json!({
            "event": "issued", "state": "issued", "issuer": "rae",
            "session": session, "agent": agent, "nonce": nonce, "epoch": epoch,
            "issued_at": now, "expires_at": now + ledger::WINDOW_S,
        });
        let opened = json!({
            "session": session, "agent": agent, "nonce": nonce, "epoch": epoch,
            "issued_at": now, "expires_at": now + ledger::WINDOW_S,
        });
        Ok((event, opened))
    })?;
    Ok(opened)
}

pub fn record_outcome(dir: &Path, session: &str, outcome: &str, failed_checks: &[String], evidence: Option<Value>, now: i64) -> Result<Value, String> {
    if !ledger::OUTCOMES.contains(&outcome) {
        return Err(format!("outcome {outcome:?} must be one of {}", ledger::OUTCOMES.join(", ")));
    }
    let (l, epoch, agent) = ledger::update(dir, |l, epoch| outcome_event(l, epoch, session, outcome, failed_checks, evidence, now))?;
    Ok(json!({"session": ledger::session_view(&l.sessions[session], now, epoch), "agent": agent_json(&l, &agent, epoch)}))
}

pub(crate) fn outcome_event(l: &Ledger, epoch: u64, session: &str, outcome: &str, failed_checks: &[String], evidence: Option<Value>, now: i64) -> Result<(Value, String), String> {
    let s = l.sessions.get(session).ok_or_else(|| format!("unknown session {session}"))?;
    let agent = s.agent.clone();
    if s.outcome.is_some() {
        return Err(format!("session {session} already has an outcome: a session gets one outcome (reuse refused)"));
    }
    let state = ledger::agent_state(l, &agent, epoch);
    if state == AgentState::Recovery {
        return Err(format!("agent {agent} is in recovery: no outcome until recovery completes"));
    }
    if outcome == "allow" || outcome == "restrict" {
        if ledger::expired(s, now) {
            return Err(format!("session {session} expired at {}: {outcome} needs fresh evidence (deny or quarantine may be recorded)", s.issued_at + ledger::WINDOW_S));
        }
        if ledger::stale(s, epoch) {
            return Err(format!("session {session} was issued at epoch {}, the epoch is now {epoch}: {outcome} refused", s.epoch));
        }
        if state == AgentState::Quarantined {
            return Err(format!("agent {agent} is quarantined: {outcome} refused until recovery completes"));
        }
    }
    let mut event = json!({
        "event": "outcome", "session": session, "agent": agent, "outcome": outcome,
        "failed_checks": failed_checks, "epoch": epoch, "level": ledger::LEVEL, "at": now,
    });
    if let Some(ev) = evidence {
        event["evidence"] = ev;
    }
    Ok((event, agent))
}

pub fn quarantine_agent(dir: &Path, agent: &str, reason: &str, sessions: &[String], now: i64) -> Result<Value, String> {
    check_agent_id(agent)?;
    if reason.trim().is_empty() {
        return Err("a quarantine needs a reason".into());
    }
    let (l, epoch, ()) = ledger::update(dir, |l, epoch| Ok((quarantine_event(l, epoch, agent, reason, sessions, &[], now)?, ())))?;
    Ok(agent_json(&l, agent, epoch))
}

/// `obligations` are the policy's when a replayed appraisal quarantines the agent; none by hand.
pub(crate) fn quarantine_event(l: &Ledger, epoch: u64, agent: &str, reason: &str, sessions: &[String], obligations: &[String], now: i64) -> Result<Value, String> {
    if ledger::agent_state(l, agent, epoch) == AgentState::Recovery {
        return Err(format!("agent {agent} is already in recovery"));
    }
    for s in sessions {
        if !l.sessions.contains_key(s) {
            return Err(format!("unknown session {s}"));
        }
    }
    let mut event = json!({"event": "quarantined", "agent": agent, "reason": reason, "sessions": sessions, "at": now});
    if !obligations.is_empty() {
        event["obligations"] = json!(obligations);
    }
    Ok(event)
}

pub fn session(dir: &Path, id: &str, now: i64) -> Result<Value, String> {
    let l = ledger::read_ledger(dir)?;
    let epoch = ledger::read_epoch(dir)?;
    let s = l.sessions.get(id).ok_or_else(|| format!("unknown session {id}"))?;
    Ok(ledger::session_view(s, now, epoch))
}

pub fn sessions(dir: &Path, agent: Option<&str>, now: i64) -> Result<Value, String> {
    let l = ledger::read_ledger(dir)?;
    let epoch = ledger::read_epoch(dir)?;
    let list: Vec<Value> = l.order.iter().map(|id| &l.sessions[id])
        .filter(|s| agent.is_none_or(|a| s.agent == a))
        .map(|s| ledger::session_view(s, now, epoch)).collect();
    Ok(json!({"epoch": epoch, "sessions": list}))
}

pub fn agent(dir: &Path, name: &str) -> Result<Value, String> {
    check_agent_id(name)?;
    let l = ledger::read_ledger(dir)?;
    Ok(agent_json(&l, name, ledger::read_epoch(dir)?))
}

pub fn agents(dir: &Path) -> Result<Value, String> {
    let l = ledger::read_ledger(dir)?;
    let epoch = ledger::read_epoch(dir)?;
    let list: Vec<Value> = l.agents.iter().map(|(n, a)| ledger::agent_view(n, a, epoch)).collect();
    Ok(json!({"epoch": epoch, "agents": list}))
}
