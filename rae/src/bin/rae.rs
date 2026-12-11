
use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::{Value, json};
use trace_verify::args::{self, Args};
use trace_verify::appraisal::{appraise, policy, refvalues};
use trace_verify::{clock, lease, recovery, session};

const USAGE: &str = "usage: rae [--state-dir DIR] [--now UNIX-SECONDS] <command>
  session open --agent AGENT
  session show SESSION
  session list [--agent AGENT]
  outcome record --session SESSION --outcome allow|restrict|deny|quarantine [--check TEXT]... [--evidence JSON]
  agent show AGENT
  agent list
  agent quarantine AGENT --reason TEXT [--session SESSION]...
  agent recover-begin AGENT [--note TEXT]
  agent sandbox-rebuilt AGENT --note TEXT
  agent recover-complete AGENT
  epoch show
  epoch raise --reason TEXT
  appraise RUN-DIR [--keys-dir DIR] [--reference FILE] [--policy-dir DIR] [--opa PATH]
           [--dry-run]
  lease check LEASE-ID [--capability NAME]
  lease approve LEASE-ID --capability NAME --by APPROVER
--state-dir defaults to rae/state in this repository; --keys-dir to trust/keys;
--now is for tests and demos.";

const KNOWN: [&str; 17] = [
    "state-dir", "now", "agent", "session", "outcome", "check", "evidence", "reason", "note", "keys-dir", "reference",
    "policy-dir", "opa", "capability", "by", "record", "dry-run",
];

fn run(args: &Args) -> Option<Result<Value, String>> {
    if !args.only(&KNOWN) {
        return None;
    }
    let dir = args.one("state-dir").map_or_else(
        || PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/state")),
        PathBuf::from,
    );
    let now = match args.one("now") {
        Some(v) => v.parse().ok()?,
        None => clock::now_unix(),
    };
    let d = dir.as_path();
    let keys = args.one("keys-dir").map_or_else(
        || PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../trust/keys")),
        PathBuf::from,
    );
    let w: Vec<&str> = args.words.iter().map(String::as_str).collect();
    Some(match w.as_slice() {
        ["session", "open"] => session::open_session(d, args.one("agent")?, now),
        ["session", "show", id] => session::session(d, id, now),
        ["session", "list"] => session::sessions(d, args.one("agent"), now),
        ["outcome", "record"] => {
            let evidence = match args.one("evidence") {
                Some(text) => match serde_json::from_str::<Value>(text) {
                    Ok(v) if v.get("lease").is_some() => {
                        return Some(Err("--evidence may not hold a lease: leases are issued only by rae appraise".into()));
                    }
                    Ok(v) => Some(v),
                    Err(e) => return Some(Err(format!("--evidence is not valid JSON: {e}"))),
                },
                None => None,
            };
            session::record_outcome(d, args.one("session")?, args.one("outcome")?, &args.all("check"), evidence, now)
        }
        ["agent", "show", name] => session::agent(d, name),
        ["agent", "list"] => session::agents(d),
        ["agent", "quarantine", name] => session::quarantine_agent(d, name, args.one("reason")?, &args.all("session"), now),
        ["agent", "recover-begin", name] => recovery::begin_recovery(d, name, args.one("note").unwrap_or(""), now),
        ["agent", "sandbox-rebuilt", name] => recovery::sandbox_rebuilt(d, name, args.one("note")?, now),
        ["agent", "recover-complete", name] => recovery::complete_recovery(d, name, now),
        ["epoch", "show"] => recovery::current_epoch(d),
        ["epoch", "raise"] => recovery::raise_epoch(d, args.one("reason")?, now),
        ["lease", "check", id] => lease::check_command(d, id, args.one("capability"), now),
        ["lease", "approve", id] => lease::approve(d, id, args.one("capability")?, args.one("by")?, now),
        ["appraise", run] => {
            let repo = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/.."));
            let o = appraise::Options {
                state_dir: dir.clone(),
                keys_dir: keys.clone(),
                reference: args.one("reference").map_or_else(|| repo.join("trust").join(refvalues::REFERENCE_FILE), PathBuf::from),
                policy_dir: args.one("policy-dir").map_or_else(|| repo.join(policy::POLICY_DIR), PathBuf::from),
                opa: PathBuf::from(args.one("opa").unwrap_or("opa")),
                now,
            };
            if args.one("record").is_some() {
                return None; // the session record is the only record
            }
            if args.one("dry-run").is_some() {
                appraise::dry_run(std::path::Path::new(run), &o)
            } else {
                appraise::appraise(std::path::Path::new(run), &o)
            }
        }
        _ => return None,
    })
}

fn main() -> ExitCode {
    let Some(args) = args::parse(std::env::args().skip(1)) else { return usage() };
    match run(&args) {
        None => usage(),
        Some(Ok(v)) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            if v.get("recorded").is_none() && v.get("findings").and_then(Value::as_array).is_some_and(|f| !f.is_empty()) {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Some(Err(e)) => {
            println!("{}", serde_json::to_string_pretty(&json!({"error": e})).unwrap_or_default());
            ExitCode::from(1)
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}
