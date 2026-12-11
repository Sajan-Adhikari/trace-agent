mod common;

use common::*;
use serde_json::Value;
use trace_verify::verifier::gateway;

fn read(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(repo().join(HW_READ_OUTSIDE).join("gateway").join(name)).unwrap()).unwrap()
}

/// Problems after `f` edits the audit entries; asserts there is at least one.
fn problems_after(f: impl FnOnce(&mut Vec<Value>)) -> Vec<String> {
    let mut audit = read("cmcp-audit.json");
    f(audit["entries"].as_array_mut().unwrap());
    let problems = gateway::chain_problems(&audit, &read("cmcp-claim.json"));
    assert!(!problems.is_empty(), "mutated chain was accepted");
    problems
}

fn mentions(problems: &[String], text: &str) -> bool {
    problems.iter().any(|p| p.contains(text))
}

fn first_deny(entries: &[Value]) -> usize {
    entries.iter().position(|e| e["policy_decision"] == "deny").unwrap()
}

#[test]
fn intact_chain_matches_the_session_record_and_claim() {
    let (audit, claim) = (read("cmcp-audit.json"), read("cmcp-claim.json"));
    assert!(gateway::chain_problems(&audit, &claim).is_empty());
    let rec = session_record(HW_READ_OUTSIDE);
    assert_eq!(gateway::chain_tip(&audit).as_deref(), rec["tool_transcript"]["hash"].as_str());
    assert_eq!(Some(gateway::call_count(&audit)), rec["tool_transcript"]["call_count"].as_u64());
}

#[test]
fn entry_altered_and_rehashed() {
    let p = problems_after(|es| {
        let i = first_deny(es);
        es[i]["policy_decision"] = "allow".into();
        let h = gateway::entry_hash(es[i].as_object().unwrap()).unwrap();
        es[i]["entry_hash"] = h.into();
    });
    assert!(mentions(&p, "is not linked to the previous entry's hash"), "{p:?}");
    assert!(!mentions(&p, "does not match its entry_hash"), "{p:?}");
}

#[test]
fn removed_entry_breaks_the_sequence() {
    let p = problems_after(|es| {
        es.remove(1);
    });
    assert!(mentions(&p, "missing or out of order"), "{p:?}");
}

#[test]
fn chain_without_session_end_is_unbounded() {
    let p = problems_after(|es| {
        es.pop();
    });
    assert!(mentions(&p, "unbounded"), "{p:?}");
    assert!(mentions(&p, "tip differs from the claim"), "{p:?}");
}

#[test]
fn call_count_differing_from_the_claim() {
    let (audit, mut claim) = (read("cmcp-audit.json"), read("cmcp-claim.json"));
    claim["trace"]["tool_transcript"]["call_count"] = (gateway::call_count(&audit) + 1).into();
    assert_eq!(gateway::chain_problems(&audit, &claim), ["audit chain: call count differs from the claim's tool_transcript.call_count"]);
}
