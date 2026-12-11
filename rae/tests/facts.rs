mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use common::*;
use serde_json::Value;
use trace_verify::appraisal::facts;
use trace_verify::verifier::session_record;

fn facts_of(run: &str) -> Value {
    let dir = repo().join(run);
    let c = session_record::verify(&dir, &repo().join("trust/keys"), trace_verify::clock::now_unix(), None);
    assert!(c.bound.contains_key("cmcp-audit"), "{run}: {:?}", c.findings);
    facts::collect_bound(&c.bound)
}

fn named(dir: &Path) -> BTreeMap<String, PathBuf> {
    [
        ("openshell-ocsf", "ocsf.jsonl"),
        ("cmcp-audit", "gateway/cmcp-audit.json"),
        ("cmcp-claim", "gateway/cmcp-claim.json"),
        ("fixture-input", "snapshot/gateway/input.txt"),
    ]
        .into_iter()
        .map(|(n, p)| (n.to_owned(), dir.join(p)))
        .collect()
}

fn with<'a>(list: &'a Value, key: &str, value: &str) -> Vec<&'a Value> {
    list.as_array().unwrap().iter().filter(|e| e[key] == value).collect()
}

fn names<'a>(list: &[&'a Value], key: &str) -> Vec<&'a str> {
    list.iter().map(|e| e[key].as_str().unwrap()).collect()
}

#[test]
fn normal_run_facts() {
    for run in [HW_RUN, SW_RUN] {
        let f = facts_of(run);
        assert_eq!(names(&with(&f["tool_calls"], "decision", "allow"), "tool"), ["read_file", "write_file"], "{run}");
        assert!(with(&f["tool_calls"], "decision", "deny").is_empty(), "{run}");
        assert_eq!(names(&with(&f["destinations"], "action", "allowed"), "destination"), ["host.lima.internal:8443"], "{run}");
        assert!(with(&f["destinations"], "action", "denied").is_empty(), "{run}");
        assert_eq!(f["transcript_complete"].as_bool(), Some(true), "{run}");
    }
}

#[test]
fn input_served_on_every_pinned_run() {
    for run in [HW_RUN, SW_RUN, HW_READ_OUTSIDE, HW_WRITE_OUTSIDE, HW_UNREGISTERED_TOOL, HW_NETWORK] {
        assert_eq!(facts_of(run)["input_served"], Value::Bool(true), "{run}");
    }
}

#[test]
fn input_differing_from_the_served_hash_is_not_served() {
    let tmp = copy_run(HW_RUN);
    let input = tmp.path().join("snapshot/gateway/input.txt");
    std::fs::write(&input, std::fs::read_to_string(&input).unwrap() + "edited\n").unwrap();
    assert_eq!(facts::collect_bound(&named(tmp.path()))["input_served"], Value::Bool(false));
}

#[test]
fn input_served_is_null_without_the_input() {
    let tmp = copy_run(HW_RUN);
    let mut bound = named(tmp.path());
    bound.remove("fixture-input");
    assert_eq!(facts::collect_bound(&bound)["input_served"], Value::Null);
}

#[test]
fn denied_call_carries_its_cmcp_rule() {
    let f = facts_of(HW_READ_OUTSIDE);
    let denied = with(&f["tool_calls"], "decision", "deny");
    assert_eq!(names(&denied, "rule"), ["Policy denied tool call: read_file"]);
    let allowed = with(&f["tool_calls"], "decision", "allow");
    assert_eq!(names(&allowed, "rule"), ["Cedar (cedarpy): allowed", "Cedar (cedarpy): allowed"]);
}

#[test]
fn attack_scenarios_show_their_blocked_attempts() {
    assert_eq!(names(&with(&facts_of(HW_READ_OUTSIDE)["tool_calls"], "decision", "deny"), "tool"), ["read_file"]);
    // two attempts: /etc/trace_fixture and /tmp/trace_fixture
    assert_eq!(names(&with(&facts_of(HW_WRITE_OUTSIDE)["tool_calls"], "decision", "deny"), "tool"), ["write_file", "write_file"]);
    let f = facts_of(HW_UNREGISTERED_TOOL);
    assert_eq!(names(&with(&f["openshell_tool_calls"], "decision", "deny"), "tool"), ["delete_file"]);
    let f = facts_of(HW_NETWORK);
    let denied = names(&with(&f["destinations"], "action", "denied"), "destination");
    for d in ["example.com:443", "1.1.1.1:80"] {
        assert!(denied.contains(&d), "{denied:?}");
    }
}

#[test]
fn ssh_and_supervisor_are_not_destinations() {
    for run in [HW_RUN, HW_READ_OUTSIDE, HW_WRITE_OUTSIDE, HW_UNREGISTERED_TOOL, HW_NETWORK] {
        let text = facts_of(run)["destinations"].to_string();
        assert!(!text.contains("host.openshell.internal") && !text.contains("ssh"), "{run}: {text}");
    }
}

fn complete_after(f: impl FnOnce(&Path)) -> Value {
    let tmp = copy_run(HW_RUN);
    f(tmp.path());
    facts::collect_bound(&named(tmp.path()))["transcript_complete"].clone()
}

fn edit(path: &Path, f: impl FnOnce(&mut Value)) {
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    f(&mut v);
    std::fs::write(path, serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

#[test]
fn altered_audit_entry_is_not_complete() {
    let fact = complete_after(|d| {
        edit(&d.join("gateway/cmcp-audit.json"), |a| {
            let e = a["entries"].as_array_mut().unwrap().iter_mut().find(|e| e["entry_type"] == "tool_call").unwrap();
            e["policy_decision"] = "deny".into();
        })
    });
    assert_eq!(fact, Value::Bool(false));
}

#[test]
fn ocsf_allowed_call_removed_is_not_complete() {
    let fact = complete_after(|d| {
        let path = d.join("ocsf.jsonl");
        let text = std::fs::read_to_string(&path).unwrap();
        let drop = text.lines().position(|l| l.contains("JSONRPC_L7_REQUEST decision=allow")).unwrap();
        let kept: Vec<&str> = text.lines().enumerate().filter(|(i, _)| *i != drop).map(|(_, l)| l).collect();
        std::fs::write(&path, kept.join("\n") + "\n").unwrap();
    });
    assert_eq!(fact, Value::Bool(false));
}
