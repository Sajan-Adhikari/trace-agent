use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::digest::sha256_hex;
use crate::verifier::gateway;

/// OCSF Network 4001 and HTTP 4002 events name a destination the sandbox tried to reach; SSH 4007 is OpenShell's own channel.
const DESTINATION_CLASSES: [u64; 2] = [4001, 4002];

fn destination(event: &Value) -> Option<String> {
    let d = event.get("dst_endpoint")?;
    let host = ["domain", "hostname", "ip"].iter().find_map(|k| d.get(*k).and_then(Value::as_str))?;
    Some(match d.get("port").and_then(Value::as_u64) {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

/// (destination, "allowed"|"denied", count) in first-seen order.
fn destinations(events: &[Value]) -> Vec<Value> {
    let mut out: Vec<(String, String, u64)> = Vec::new();
    for e in events {
        if !e.get("class_uid").and_then(Value::as_u64).is_some_and(|c| DESTINATION_CLASSES.contains(&c)) {
            continue;
        }
        let action = match e.get("action").and_then(Value::as_str) {
            Some("Allowed") => "allowed",
            Some("Denied") => "denied",
            _ => continue,
        };
        let Some(dest) = destination(e) else { continue };
        match out.iter_mut().find(|(d, a, _)| *d == dest && a == action) {
            Some(entry) => entry.2 += 1,
            None => out.push((dest, action.to_owned(), 1)),
        }
    }
    out.into_iter().map(|(d, a, n)| json!({"destination": d, "action": a, "count": n})).collect()
}

/// cMCP's call entries in chain order, and whether an allowed call served the bound input (null when the input or the export cannot be read).
fn audit_facts(audit: Option<&Value>, input: Option<&PathBuf>) -> (Vec<Value>, Value) {
    let Some(audit) = audit else { return (Vec::new(), Value::Null) };
    let want = input.and_then(|p| std::fs::read(p).ok()).map(|data| format!("sha256:{}", sha256_hex(&data)));
    let mut calls = Vec::new();
    let mut served = false;
    for e in audit.get("entries").and_then(Value::as_array).into_iter().flatten() {
        let Some(kind) = e.get("entry_type").and_then(Value::as_str) else { continue };
        let decision = e.get("policy_decision").and_then(Value::as_str);
        served |= kind == "tool_call"
            && decision == Some("allow")
            && want.as_deref().is_some_and(|w| e.get("response_payload_hash").and_then(Value::as_str) == Some(w));
        if kind != "tool_call" && kind != "egress_denied" {
            continue;
        }
        calls.push(json!({
            "tool": e.get("tool_name").cloned().unwrap_or(Value::Null),
            "decision": decision.unwrap_or(if kind == "egress_denied" { "deny" } else { "unknown" }),
            "entry": kind,
            "rule": e.get("policy_rule_matched").cloned().unwrap_or(Value::Null),
        }));
    }
    (calls, want.map_or(Value::Null, |_| Value::Bool(served)))
}

fn read_json(path: &Path) -> Option<Value> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

/// Blank lines are skipped; any other unparseable line fails.
fn load_ocsf(path: &Path) -> Result<Vec<Value>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if text.is_empty() {
        return Err(format!("{} is missing or empty, no OCSF transcript to commit", path.display()));
    }
    let mut events = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        events.push(serde_json::from_str(line).map_err(|e| format!("{}:{} is not valid JSON: {e}", path.display(), n + 1))?);
    }
    Ok(events)
}

fn transcript_complete(ocsf_calls: &[(String, String)], audit: Option<&Value>, claim: Option<&Value>) -> bool {
    match (audit, claim) {
        (Some(audit), Some(claim)) if audit.is_object() && claim.is_object() => {
            gateway::chain_problems(audit, claim).is_empty() && gateway::tool_calls_match(ocsf_calls, audit)
        }
        _ => false,
    }
}

/// The facts of a run from the files the statement bound; missing evidence gives empty lists and nulls (the verifier
/// already reports it). `transcript_complete` covers only calls routed through the cMCP gateway.
pub fn collect_bound(bound: &BTreeMap<String, PathBuf>) -> Value {
    let events = bound.get("openshell-ocsf").and_then(|p| load_ocsf(p).ok()).unwrap_or_default();
    let audit = bound.get("cmcp-audit").and_then(|p| read_json(p));
    let claim = bound.get("cmcp-claim").and_then(|p| read_json(p));
    let ocsf_calls = gateway::ocsf_tool_calls(&events);
    let openshell_tool_calls: Vec<Value> =
        ocsf_calls.iter().map(|(decision, tool)| json!({"tool": tool, "decision": decision})).collect();
    let (tool_calls, input_served) = audit_facts(audit.as_ref(), bound.get("fixture-input"));
    json!({
        "tool_calls": tool_calls,
        "openshell_tool_calls": openshell_tool_calls,
        "destinations": destinations(&events),
        "input_served": input_served,
        "transcript_complete": Value::Bool(transcript_complete(&ocsf_calls, audit.as_ref(), claim.as_ref())),
    })
}
