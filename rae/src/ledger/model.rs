use std::collections::BTreeMap;

use serde_json::Value;

pub const WINDOW_S: i64 = 900;
pub(super) const FIRST_EPOCH: u64 = 1;
/// The firmware's epoch field is a 32-bit unsigned integer.
pub(super) const MAX_EPOCH: u64 = 4_294_967_295;
pub const OUTCOMES: [&str; 4] = ["allow", "restrict", "deny", "quarantine"];
pub const LEVEL: &str = "TRACE Level 0: software-derived evidence with an ECC608-protected signing identity";

#[derive(Debug, Clone, PartialEq, Default)]
pub enum AgentState {
    #[default]
    Restricted,
    /// After `allow` at this epoch; read as restricted once the epoch has moved on.
    Authorized(u64),
    Quarantined,
    Recovery,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub id: String,
    pub agent: String,
    pub nonce: String,
    pub epoch: u64,
    pub issued_at: i64,
    pub issuer: String,
    /// The `outcome` event, once recorded.
    pub outcome: Option<Value>,
}

/// A quarantine obligation, met by `recovery_started`, `sandbox_rebuilt`, `recovery_completed`, or the first `allow` at the recovered epoch.
#[derive(Debug, Clone, PartialEq)]
pub struct Obligation {
    pub name: String,
    /// (time, event that met it), once met.
    pub met: Option<(i64, String)>,
}

#[derive(Debug, Clone, Default)]
pub struct Agent {
    pub state: AgentState,
    pub quarantine_sessions: Vec<String>,
    pub sessions: u64,
    pub obligations: Vec<Obligation>,
    pub recovered_epoch: Option<u64>,
}

impl Agent {
    pub fn open(&self, name: &str) -> bool {
        self.obligations.iter().any(|o| o.name == name && o.met.is_none())
    }

    pub(super) fn meet(&mut self, name: &str, at: i64, by: &str) {
        for o in self.obligations.iter_mut().filter(|o| o.name == name && o.met.is_none()) {
            o.met = Some((at, by.to_owned()));
        }
    }
}

#[derive(Debug, Default)]
pub struct Ledger {
    pub sessions: BTreeMap<String, Session>,
    pub order: Vec<String>,
    pub outcomes: Vec<String>,
    pub approvals: BTreeMap<String, Vec<Value>>,
    pub agents: BTreeMap<String, Agent>,
    pub(super) lines: usize,
}

pub fn effective_state(state: &AgentState, current_epoch: u64) -> AgentState {
    match state {
        AgentState::Authorized(e) if *e != current_epoch => AgentState::Restricted,
        s => s.clone(),
    }
}

pub fn agent_state(l: &Ledger, agent: &str, current_epoch: u64) -> AgentState {
    l.agents.get(agent).map_or(AgentState::Restricted, |a| effective_state(&a.state, current_epoch))
}

pub fn state_name(state: &AgentState) -> &'static str {
    match state {
        AgentState::Restricted => "restricted",
        AgentState::Authorized(_) => "authorized",
        AgentState::Quarantined => "quarantined",
        AgentState::Recovery => "recovery",
    }
}

pub fn expired(s: &Session, now: i64) -> bool {
    now > s.issued_at + WINDOW_S
}

pub fn stale(s: &Session, current_epoch: u64) -> bool {
    s.epoch < current_epoch
}
