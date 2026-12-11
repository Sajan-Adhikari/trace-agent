use serde_json::json;

use trace_verify::ledger::*;

fn ledger_from(lines: &[&str]) -> Result<Ledger, String> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(LEDGER_FILE), lines.join("\n") + "\n").unwrap();
    read_ledger(dir.path())
}

fn issued(session: &str, agent: &str, epoch: u64, at: i64) -> String {
    json!({"event": "issued", "state": "issued", "issuer": "rae", "session": session, "agent": agent,
           "nonce": "00".repeat(32), "epoch": epoch, "issued_at": at, "expires_at": at + WINDOW_S}).to_string()
}

fn outcome(session: &str, agent: &str, outcome: &str) -> String {
    json!({"event": "outcome", "session": session, "agent": agent, "outcome": outcome,
           "failed_checks": [], "level": LEVEL, "at": 0}).to_string()
}

#[test]
fn corrupt_or_unknown_lines_fail_with_their_line_number() {
    for bad in ["{not json", r#"{"event": "teleported"}"#, r#"{"hello": 1}"#] {
        let err = ledger_from(&[&issued("S0", "a", 1, 0), bad]).unwrap_err();
        assert!(err.contains("line 2"), "{err}");
    }
    let err = ledger_from(&[&outcome("S-unknown", "a", "allow")]).unwrap_err();
    assert!(err.contains("unknown session"), "{err}");
}

const ALL_FOUR: [&str; 4] = ["preserve_evidence", "rebuild_sandbox", "raise_epoch", "fresh_session"];

fn quarantined_by_appraisal(session: &str, agent: &str, at: i64) -> String {
    json!({"event": "outcome", "session": session, "agent": agent, "outcome": "quarantine", "failed_checks": [],
           "level": LEVEL, "at": at, "evidence": {"appraisal": {"obligations": ALL_FOUR}}}).to_string()
}

fn fold(lines: &[String]) -> Ledger {
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    ledger_from(&refs).unwrap()
}

#[test]
fn allow_at_the_old_epoch_does_not_meet_fresh_session() {
    let lines = vec![
        issued("S0", "a", 1, 0),
        issued("S1", "a", 1, 1),
        quarantined_by_appraisal("S1", "a", 10),
        json!({"event": "recovery_started", "agent": "a", "note": "", "preserved": [], "at": 20}).to_string(),
        json!({"event": "sandbox_rebuilt", "agent": "a", "note": "x", "at": 30}).to_string(),
        json!({"event": "recovery_completed", "agent": "a", "epoch_from": 1, "epoch_to": 2, "at": 40}).to_string(),
        outcome("S0", "a", "allow"),
    ];
    assert!(fold(&lines).agents["a"].open("fresh_session"));
}

#[test]
fn a_later_quarantine_starts_a_new_list() {
    let lines = vec![
        issued("S1", "a", 1, 0),
        quarantined_by_appraisal("S1", "a", 10),
        json!({"event": "recovery_started", "agent": "a", "note": "", "preserved": [], "at": 20}).to_string(),
        json!({"event": "sandbox_rebuilt", "agent": "a", "note": "x", "at": 30}).to_string(),
        json!({"event": "recovery_completed", "agent": "a", "epoch_from": 1, "epoch_to": 2, "at": 40}).to_string(),
        issued("S2", "a", 2, 50),
        quarantined_by_appraisal("S2", "a", 60),
    ];
    let l = fold(&lines);
    assert!(l.agents["a"].obligations.iter().all(|o| o.met.is_none()));
    assert_eq!(l.agents["a"].recovered_epoch, None);
    // a replay quarantine while already quarantined adds its obligations to the list
    let mut more = lines.clone();
    more.push(json!({"event": "quarantined", "agent": "a", "reason": "replay", "sessions": ["S1"],
                     "obligations": ["preserve_evidence"], "at": 70}).to_string());
    assert_eq!(fold(&more).agents["a"].obligations.len(), 4);
}

#[test]
fn quarantine_without_obligations_has_none() {
    let lines = [issued("S1", "a", 1, 0), outcome("S1", "a", "quarantine")];
    let l = fold(&lines);
    assert!(l.agents["a"].obligations.is_empty());
    assert!(agent_view("a", &l.agents["a"], 1).get("obligations").is_none());
}

#[test]
fn sandbox_rebuilt_needs_a_note() {
    let lines = [issued("S1", "a", 1, 0), json!({"event": "sandbox_rebuilt", "agent": "a", "at": 1}).to_string()];
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    assert!(ledger_from(&refs).unwrap_err().contains("note"));
}

#[test]
fn second_outcome_in_the_file_fails() {
    let lines = [issued("S1", "a", 1, 0), outcome("S1", "a", "deny"), outcome("S1", "a", "allow")];
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    assert!(ledger_from(&refs).unwrap_err().contains("second outcome"));
}

#[test]
fn expiry_and_staleness_are_computed() {
    let l = ledger_from(&[&issued("S1", "a", 1, 1_000)]).unwrap();
    let s = &l.sessions["S1"];
    assert!(!expired(s, 1_000 + 900) && expired(s, 1_000 + 901));
    assert!(!stale(s, 1) && stale(s, 2));
    assert_eq!(session_view(s, 1_000 + 901, 1)["state"], "expired");
    assert_eq!(session_view(s, 1_000, 2)["state"], "stale");
}
