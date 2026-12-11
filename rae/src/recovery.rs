use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::digest::sha256_hex;
use crate::ledger::{self, AgentState};
use crate::session::{agent_json, check_agent_id};

fn run_dir_of(outcome: Option<&Value>) -> Option<PathBuf> {
    let file = outcome?.pointer("/evidence/appraisal/file")?.as_str()?;
    Path::new(file).parent().map(Path::to_path_buf)
}

fn hash_tree(root: &Path) -> Result<BTreeMap<String, String>, String> {
    if !root.is_dir() {
        return Err(format!("{} does not exist: its evidence cannot be preserved", root.display()));
    }
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            let path = e.map_err(|e| format!("{}: {e}", d.display()))?.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let data = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                let rel = path.strip_prefix(root).map_err(|e| e.to_string())?.to_string_lossy().into_owned();
                out.insert(rel, format!("sha256:{}", sha256_hex(&data)));
            }
        }
    }
    Ok(out)
}

pub fn begin_recovery(dir: &Path, agent: &str, note: &str, now: i64) -> Result<Value, String> {
    check_agent_id(agent)?;
    let (l, epoch, (preserved, preserved_files)) = ledger::update(dir, |l, epoch| {
        let state = ledger::agent_state(l, agent, epoch);
        if state != AgentState::Quarantined {
            return Err(format!("agent {agent} is {}: recovery starts only from quarantined", ledger::state_name(&state)));
        }
        let preserved: Vec<Value> = l.agents[agent].quarantine_sessions.iter().map(|id| {
            let outcome = l.sessions.get(id).and_then(|s| s.outcome.clone());
            json!({
                "session": id,
                "outcome": outcome.as_ref().and_then(|o| o.get("outcome")).cloned(),
                "failed_checks": outcome.as_ref().and_then(|o| o.get("failed_checks")).cloned(),
                "evidence": outcome.as_ref().and_then(|o| o.get("evidence")).cloned(),
            })
        }).collect();
        let mut preserved_files = BTreeMap::new();
        for id in &l.agents[agent].quarantine_sessions {
            if let Some(run) = run_dir_of(l.sessions.get(id).and_then(|s| s.outcome.as_ref())) {
                let files = hash_tree(&run).map_err(|e| format!("session {id}: {e}"))?;
                preserved_files.insert(id.clone(), json!({"run": run.display().to_string(), "files": files}));
            }
        }
        let event = json!({"event": "recovery_started", "agent": agent, "note": note, "preserved": preserved,
                           "preserved_files": preserved_files, "at": now});
        Ok((event, (preserved, preserved_files)))
    })?;
    let mut v = agent_json(&l, agent, epoch);
    v["preserved"] = json!(preserved);
    v["preserved_files"] = json!(preserved_files);
    Ok(v)
}

pub fn sandbox_rebuilt(dir: &Path, agent: &str, note: &str, now: i64) -> Result<Value, String> {
    check_agent_id(agent)?;
    if note.trim().is_empty() {
        return Err("a sandbox rebuild needs a note naming what was deleted".into());
    }
    let (l, epoch, ()) = ledger::update(dir, |l, epoch| {
        let state = ledger::agent_state(l, agent, epoch);
        if state != AgentState::Recovery {
            return Err(format!("agent {agent} is {}: a sandbox rebuild is recorded only in recovery", ledger::state_name(&state)));
        }
        if !l.agents[agent].open("rebuild_sandbox") {
            return Err(format!("agent {agent}'s quarantine has no open rebuild_sandbox obligation"));
        }
        Ok((json!({"event": "sandbox_rebuilt", "agent": agent, "note": note, "at": now}), ()))
    })?;
    Ok(agent_json(&l, agent, epoch))
}

/// Raises the epoch by one, so evidence from before recovery earns nothing.
pub fn complete_recovery(dir: &Path, agent: &str, now: i64) -> Result<Value, String> {
    check_agent_id(agent)?;
    let (l, from, ()) = ledger::update(dir, |l, from| {
        let state = ledger::agent_state(l, agent, from);
        if state != AgentState::Recovery {
            return Err(format!("agent {agent} is {}: recovery completes only from recovery", ledger::state_name(&state)));
        }
        let open: Vec<&str> = ["preserve_evidence", "rebuild_sandbox"].into_iter().filter(|o| l.agents[agent].open(o)).collect();
        if !open.is_empty() {
            return Err(format!("agent {agent}: recovery cannot complete while {} is open", open.join(" and ")));
        }
        ledger::write_epoch(dir, from + 1)?;
        Ok((json!({"event": "recovery_completed", "agent": agent, "epoch_from": from, "epoch_to": from + 1, "at": now}), ()))
    })?;
    let mut v = agent_json(&l, agent, from + 1);
    v["epoch"] = json!(from + 1);
    Ok(v)
}

pub fn raise_epoch(dir: &Path, reason: &str, now: i64) -> Result<Value, String> {
    if reason.trim().is_empty() {
        return Err("raising the epoch needs a reason".into());
    }
    let (_, from, ()) = ledger::update(dir, |_, from| {
        ledger::write_epoch(dir, from + 1)?;
        Ok((json!({"event": "epoch_raised", "epoch_from": from, "epoch_to": from + 1, "reason": reason, "at": now}), ()))
    })?;
    Ok(json!({"epoch": from + 1, "epoch_from": from}))
}

pub fn current_epoch(dir: &Path) -> Result<Value, String> {
    Ok(json!({"epoch": ledger::read_epoch(dir)?}))
}
