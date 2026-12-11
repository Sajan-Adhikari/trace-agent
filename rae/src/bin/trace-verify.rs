use std::path::PathBuf;
use std::process::ExitCode;

use trace_verify::args;
use trace_verify::clock;
use trace_verify::verifier::session_record;

const USAGE: &str = "usage: trace-verify <run-dir> [--now <unix-seconds>] [--keys-dir <dir>] [--state-dir <dir>]";

fn main() -> ExitCode {
    let Some(args) = args::parse(std::env::args().skip(1)).filter(|a| a.only(&["now", "keys-dir", "state-dir"])) else { return usage() };
    let [run_dir] = args.words.as_slice() else { return usage() };
    let run_dir = PathBuf::from(run_dir);
    let now = match args.one("now").map(str::parse) {
        Some(Ok(v)) => v,
        Some(Err(_)) => return usage(),
        None => clock::now_unix(),
    };
    let keys_dir = args.one("keys-dir").map_or_else(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../trust/keys")), PathBuf::from);
    let state_dir = args.one("state-dir").map(PathBuf::from);

    let c = session_record::verify(&run_dir, &keys_dir, now, state_dir.as_deref());
    if c.findings.is_empty() {
        println!("OK    {}: session record verifies, and every file its statement names matches its digest", run_dir.display());
        if c.eat.is_some() {
            println!("      device EAT verifies under the enrolled EAT key and binds this record");
        }
        if state_dir.is_some() {
            println!("      the RAE issued this session with this nonce");
        }
        ExitCode::SUCCESS
    } else {
        println!("FAIL  {}", run_dir.display());
        for f in &c.findings {
            println!("  - {} ({}): {}", f.check, f.class.as_str(), f.detail);
        }
        ExitCode::from(1)
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}
