use serde_json::Value;

use super::{Agent, AgentState, LEDGER_FILE, Ledger, Obligation, Session};

fn field_str(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn need_str(v: &Value, key: &str, line: usize) -> Result<String, String> {
    field_str(v, key).ok_or_else(|| format!("{LEDGER_FILE} line {line}: missing \"{key}\""))
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).into_iter().flatten().filter_map(|s| s.as_str().map(str::to_owned)).collect()
}

impl Ledger {
    fn agent_mut(&mut self, name: &str) -> &mut Agent {
        self.agents.entry(name.to_owned()).or_default()
    }

    fn quarantine(&mut self, name: &str, sessions: &[String], obligations: &[String]) {
        let agent = self.agent_mut(name);
        if agent.state != AgentState::Quarantined {
            agent.quarantine_sessions.clear();
            agent.obligations.clear();
            agent.recovered_epoch = None;
        }
        agent.state = AgentState::Quarantined;
        for s in sessions {
            if !agent.quarantine_sessions.contains(s) {
                agent.quarantine_sessions.push(s.clone());
            }
        }
        for o in obligations {
            if !agent.obligations.iter().any(|x| &x.name == o) {
                agent.obligations.push(Obligation { name: o.clone(), met: None });
            }
        }
    }

    /// A line that does not fit means the file was edited, so it stops; the stub issuer's older lines are skipped.
    pub(super) fn apply(&mut self, v: &Value, line: usize) -> Result<(), String> {
        let event = match v.get("event") {
            None if v.get("state").and_then(Value::as_str) == Some("issued") => return Ok(()),
            None => return Err(format!("{LEDGER_FILE} line {line}: neither an event nor a stub issue line")),
            Some(e) => e.as_str().ok_or_else(|| format!("{LEDGER_FILE} line {line}: \"event\" is not a string"))?,
        };
        let at = v.get("at").and_then(Value::as_i64).unwrap_or(0);
        match event {
            "issued" => {
                let id = need_str(v, "session", line)?;
                if self.sessions.contains_key(&id) {
                    return Err(format!("{LEDGER_FILE} line {line}: session {id} issued twice"));
                }
                let agent = need_str(v, "agent", line)?;
                let session = Session {
                    id: id.clone(),
                    agent: agent.clone(),
                    nonce: need_str(v, "nonce", line)?,
                    epoch: v.get("epoch").and_then(Value::as_u64)
                        .ok_or_else(|| format!("{LEDGER_FILE} line {line}: missing \"epoch\""))?,
                    issued_at: v.get("issued_at").and_then(Value::as_i64)
                        .ok_or_else(|| format!("{LEDGER_FILE} line {line}: missing \"issued_at\""))?,
                    issuer: field_str(v, "issuer").unwrap_or_default(),
                    outcome: None,
                };
                self.agent_mut(&agent).sessions += 1;
                self.sessions.insert(id.clone(), session);
                self.order.push(id);
            }
            "outcome" => {
                let id = need_str(v, "session", line)?;
                let outcome = need_str(v, "outcome", line)?;
                let session = self.sessions.get_mut(&id)
                    .ok_or_else(|| format!("{LEDGER_FILE} line {line}: outcome for unknown session {id}"))?;
                let agent = session.agent.clone();
                if session.outcome.is_some() {
                    return Err(format!("{LEDGER_FILE} line {line}: second outcome for session {id}"));
                }
                session.outcome = Some(v.clone());
                let epoch = session.epoch;
                self.outcomes.push(id.clone());
                match outcome.as_str() {
                    "allow" => {
                        let a = self.agent_mut(&agent);
                        a.state = AgentState::Authorized(epoch);
                        if a.recovered_epoch.is_some_and(|r| epoch >= r) {
                            a.meet("fresh_session", at, "outcome");
                        }
                    }
                    "restrict" | "deny" => {
                        let a = self.agent_mut(&agent);
                        if a.state != AgentState::Quarantined {
                            a.state = AgentState::Restricted;
                        }
                    }
                    "quarantine" => self.quarantine(&agent, &[id], &strings(v.pointer("/evidence/appraisal/obligations"))),
                    other => return Err(format!("{LEDGER_FILE} line {line}: unknown outcome {other:?}")),
                }
            }
            "quarantined" => {
                let agent = need_str(v, "agent", line)?;
                self.quarantine(&agent, &strings(v.get("sessions")), &strings(v.get("obligations")));
            }
            "recovery_started" => {
                let a = self.agent_mut(&need_str(v, "agent", line)?);
                a.state = AgentState::Recovery;
                a.meet("preserve_evidence", at, "recovery_started");
            }
            "sandbox_rebuilt" => {
                need_str(v, "note", line)?;
                self.agent_mut(&need_str(v, "agent", line)?).meet("rebuild_sandbox", at, "sandbox_rebuilt");
            }
            "recovery_completed" => {
                let a = self.agent_mut(&need_str(v, "agent", line)?);
                a.state = AgentState::Restricted;
                a.quarantine_sessions.clear();
                a.recovered_epoch = v.get("epoch_to").and_then(Value::as_u64);
                a.meet("raise_epoch", at, "recovery_completed");
            }
            "epoch_raised" => {}
            "lease_approved" => {
                let lease = need_str(v, "lease", line)?;
                need_str(v, "capability", line)?;
                self.approvals.entry(lease).or_default().push(v.clone());
            }
            other => return Err(format!("{LEDGER_FILE} line {line}: unknown event {other:?}")),
        }
        Ok(())
    }
}
