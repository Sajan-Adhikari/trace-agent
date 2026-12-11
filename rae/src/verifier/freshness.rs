use super::findings::{Class, Finding};
use super::record::{self, record_nonce, session_of};
use super::session_record::Checked;
use crate::ledger::{self, Ledger};

pub fn session_freshness(c: &Checked, state: Result<(&Ledger, u64), &str>, now: i64) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(rec) = &c.record else { return out }; // the record checks already report it
    let Some(nonce) = record_nonce(rec) else {
        out.push(Finding::new("ledger.nonce", Class::Unjudgeable, "record carries no runtime.nonce: not made for an RAE challenge"));
        return out;
    };
    let Some(session) = session_of(rec) else {
        out.push(Finding::new("ledger.session", Class::Unjudgeable, "record subject names no session"));
        return out;
    };
    let (l, current) = match state {
        Ok(state) => state,
        Err(err) => {
            out.push(Finding::new("ledger.read", Class::Unjudgeable, format!("cannot read the RAE ledger: {err}")));
            return out;
        }
    };
    let Some(s) = l.sessions.get(session) else {
        out.push(Finding::new("ledger.unknown", Class::Unjudgeable, format!("session {session} was not issued by this RAE")));
        return out;
    };
    if !s.nonce.eq_ignore_ascii_case(&hex::encode(nonce)) {
        out.push(Finding::new("ledger.nonce", Class::Tamper, format!("the RAE issued another nonce for session {session}")));
    }
    if s.outcome.is_some() {
        out.push(Finding::new("ledger.closed", Class::Replay, format!("session {session} already has an outcome")));
    }
    if s.epoch < current {
        out.push(Finding::new(
            "ledger.epoch",
            Class::Replay,
            format!("session issued at epoch {}, the epoch is now {current}", s.epoch),
        ));
    }
    if let Some(e) = &c.eat
        && e.epoch != current
    {
        let class = if e.epoch < current { Class::Replay } else { Class::Tamper };
        out.push(Finding::new("eat.epoch", class, format!("EAT says epoch {}, the epoch is {current}", e.epoch)));
    }
    if ledger::expired(s, now) {
        out.push(Finding::new(
            "ledger.expired",
            Class::Unjudgeable,
            format!("the session's window ended at {}", s.issued_at + ledger::WINDOW_S),
        ));
    }
    if !record::claims_es256(rec) {
        out.push(Finding::new("eat.none", Class::Incomplete, "software-signed record: no device EAT"));
    }
    out
}
