use serde_json::{Value, json};

use super::{Agent, AgentState, Session, WINDOW_S, effective_state, expired, stale, state_name};

pub fn session_view(s: &Session, now: i64, current_epoch: u64) -> Value {
    let (expired, stale) = (expired(s, now), stale(s, current_epoch));
    let state = if s.outcome.is_some() {
        "closed"
    } else if stale {
        "stale"
    } else if expired {
        "expired"
    } else {
        "issued"
    };
    json!({
        "session": s.id,
        "agent": s.agent,
        "state": state,
        "nonce": s.nonce,
        "epoch": s.epoch,
        "issued_at": s.issued_at,
        "expires_at": s.issued_at + WINDOW_S,
        "expired": expired,
        "stale": stale,
        "issuer": s.issuer,
        "outcome": s.outcome,
    })
}

pub fn agent_view(name: &str, a: &Agent, current_epoch: u64) -> Value {
    let effective = effective_state(&a.state, current_epoch);
    let mut v = json!({
        "agent": name,
        "state": state_name(&effective),
        "sessions": a.sessions,
        "quarantine_sessions": a.quarantine_sessions,
    });
    if !a.obligations.is_empty() {
        v["obligations"] = a
            .obligations
            .iter()
            .map(|o| match &o.met {
                Some((at, by)) => json!({"obligation": o.name, "state": "met", "at": at, "by": by}),
                None => json!({"obligation": o.name, "state": "open"}),
            })
            .collect();
    }
    match (&a.state, &effective) {
        (AgentState::Authorized(e), AgentState::Authorized(_)) => v["authorized_epoch"] = json!(e),
        (AgentState::Authorized(e), _) => v["note"] = json!(format!("authorization from epoch {e} ended: the epoch is now {current_epoch}")),
        _ => {}
    }
    v
}
