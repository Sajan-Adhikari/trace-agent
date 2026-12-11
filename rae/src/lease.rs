use serde_json::{Value, json};

use crate::clock;
use crate::ledger::{self, AgentState, Ledger, Session};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseTerms {
    pub capabilities: Vec<String>,
    /// Capabilities the operator must approve before use.
    pub approval: Vec<String>,
    pub ttl_seconds: u64,
}

pub struct Grant<'a> {
    pub agent: &'a str,
    pub session: &'a str,
    pub epoch: u64,
    pub outcome: &'a str,
    pub terms: &'a LeaseTerms,
    pub appraisal_sha256: &'a str,
    pub policy_sha256: &'a str,
    /// The session's result, from the verified record's `result` subject ("sha256:<hex>").
    pub result_sha256: &'a str,
    pub now: i64,
}

pub fn build(g: &Grant) -> Result<Value, String> {
    let ttl = i64::try_from(g.terms.ttl_seconds).map_err(|_| "lease lifetime out of range".to_owned())?;
    Ok(json!({
        "id": hex::encode(&clock::random_bytes::<16>()?),
        "agent": g.agent,
        "session": g.session,
        "epoch": g.epoch,
        "outcome": g.outcome,
        "capabilities": g.terms.capabilities,
        "needs_approval": g.terms.approval,
        "issued_at": g.now,
        "expires_at": g.now + ttl,
        "appraisal_sha256": g.appraisal_sha256,
        "policy_sha256": g.policy_sha256,
        "result_sha256": g.result_sha256,
        "level": ledger::LEVEL,
    }))
}

pub fn find<'a>(l: &'a Ledger, id: &str) -> Option<(&'a Session, &'a Value)> {
    l.sessions.values().find_map(|s| {
        let lease = s.outcome.as_ref()?.get("evidence")?.get("lease")?;
        (lease.get("id").and_then(Value::as_str) == Some(id)).then_some((s, lease))
    })
}

fn finding(check: &str, detail: String) -> Value {
    json!({"check": check, "detail": detail})
}

/// Every check the lease fails at `now`, empty when valid; `capability`, when given, must be one it grants.
pub fn check(l: &Ledger, current_epoch: u64, now: i64, id: &str, capability: Option<&str>) -> (Option<Value>, Vec<Value>) {
    let Some((session, lease)) = find(l, id) else {
        return (None, vec![finding("lease.unknown", format!("no outcome in the ledger holds lease {id}"))]);
    };
    let mut out = Vec::new();
    let int = |key: &str| lease.get(key).and_then(Value::as_i64);
    let (Some(issued_at), Some(expires_at)) = (int("issued_at"), int("expires_at")) else {
        return (Some(lease.clone()), vec![finding("lease.unknown", format!("lease {id} in the ledger has no issue or expiry time"))]);
    };
    if now < issued_at {
        out.push(finding("lease.not_yet", format!("lease {id} is issued at {issued_at}, after {now}")));
    }
    if now >= expires_at {
        out.push(finding("lease.expired", format!("lease {id} expired at {expires_at}")));
    }
    let agent = &session.agent;
    if let Some(later) = l.outcomes.iter().rev().find(|s| l.sessions[*s].agent == *agent)
        && *later != session.id
    {
        out.push(finding("lease.superseded", format!("session {later} of agent {agent} has a later outcome")));
    }
    let state = ledger::agent_state(l, agent, current_epoch);
    if matches!(state, AgentState::Quarantined | AgentState::Recovery) {
        out.push(finding("lease.agent_contained", format!("agent {agent} is {}", ledger::state_name(&state))));
    }
    let epoch = lease.get("epoch").and_then(Value::as_u64);
    if epoch != Some(current_epoch) {
        out.push(finding("lease.epoch", format!("lease {id} is for epoch {epoch:?}, the epoch is now {current_epoch}")));
    }
    if let Some(c) = capability {
        let listed = |key: &str| lease.get(key).and_then(Value::as_array).is_some_and(|caps| caps.iter().any(|g| g.as_str() == Some(c)));
        if !listed("capabilities") {
            out.push(finding("lease.capability", format!("lease {id} does not grant {c}")));
        } else if listed("needs_approval") && !approved(l, id, c) {
            out.push(finding("lease.approval", format!("{c} under lease {id} needs the operator's approval (rae lease approve)")));
        }
    }
    (Some(lease.clone()), out)
}

pub fn approved(l: &Ledger, id: &str, capability: &str) -> bool {
    l.approvals.get(id).is_some_and(|a| a.iter().any(|e| e.get("capability").and_then(Value::as_str) == Some(capability)))
}

pub fn check_command(dir: &std::path::Path, id: &str, capability: Option<&str>, now: i64) -> Result<Value, String> {
    let l = ledger::read_ledger(dir)?;
    let epoch = ledger::read_epoch(dir)?;
    let (lease, findings) = check(&l, epoch, now, id, capability);
    let approvals = l.approvals.get(id).cloned().unwrap_or_default();
    Ok(json!({
        "lease": lease,
        "approvals": approvals,
        "capability": capability,
        "valid": findings.is_empty(),
        "findings": findings,
        "checked_at": now,
        "epoch": epoch,
    }))
}

pub fn approve(dir: &std::path::Path, id: &str, capability: &str, by: &str, now: i64) -> Result<Value, String> {
    if by.trim().is_empty() {
        return Err("an approval needs the approver's name (--by)".into());
    }
    let (_, _, approval) = ledger::update(dir, |l, epoch| {
        let (lease, findings) = check(l, epoch, now, id, Some(capability));
        let blocking: Vec<&str> =
            findings.iter().filter_map(|f| f["check"].as_str()).filter(|c| *c != "lease.approval").collect();
        if !blocking.is_empty() {
            return Err(format!("lease {id} cannot be approved: {}", blocking.join(", ")));
        }
        let lease = lease.ok_or_else(|| format!("lease {id} is unknown"))?;
        let needs = lease.get("needs_approval").and_then(Value::as_array).is_some_and(|n| n.iter().any(|c| c.as_str() == Some(capability)));
        if !needs {
            return Err(format!("lease {id} does not need approval of {capability}"));
        }
        let Some(result) = lease.get("result_sha256").and_then(Value::as_str) else {
            return Err(format!("lease {id} names no result: it cannot be approved"));
        };
        if approved(l, id, capability) {
            return Err(format!("{capability} is already approved for lease {id}"));
        }
        let event = json!({
            "event": "lease_approved", "lease": id, "session": lease["session"], "agent": lease["agent"],
            "capability": capability, "result_sha256": result, "by": by, "at": now,
        });
        Ok((event, json!({"approved": true, "lease": id, "capability": capability, "result_sha256": result, "by": by, "at": now})))
    })?;
    Ok(approval)
}
