use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::digest::sha256_hex;
use crate::lease::LeaseTerms;

pub const POLICY_DIR: &str = "rae/policy";
/// The bundle, in name order; test files and any other file are neither hashed nor evaluated.
pub const BUNDLE_FILES: [&str; 3] = ["appraisal.rego", "lease.rego", "operator.json"];
pub const REFERENCE_KEY: &str = "opa_bundle_sha256";
const QUERY: &str = "data.rae.lease.decision";
const OBLIGATIONS: [&str; 4] = ["fresh_session", "preserve_evidence", "rebuild_sandbox", "raise_epoch"];
const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub outcome: String,
    pub reasons: Vec<String>,
    pub obligations: Vec<String>,
    pub lease: Option<LeaseTerms>,
}

#[derive(Debug, Clone)]
pub struct Bundle {
    pub dir: PathBuf,
    pub files: Vec<(&'static str, Vec<u8>)>,
    pub digest: String,
}

/// `sha256:<hex>` of `shasum -a 256` output for the bundle files in name order (`<sha256-hex>  <name>\n` lines).
fn bundle_digest(files: &[(&'static str, Vec<u8>)]) -> String {
    let listing: String = files.iter().map(|(name, bytes)| format!("{}  {name}\n", sha256_hex(bytes))).collect();
    format!("sha256:{}", sha256_hex(listing.as_bytes()))
}

/// Read each bundle file once.
pub fn load_bundle(dir: &Path) -> Result<Bundle, String> {
    let files = BUNDLE_FILES
        .iter()
        .map(|name| {
            let path = dir.join(name);
            std::fs::read(&path).map(|bytes| (*name, bytes)).map_err(|e| format!("policy bundle file {}: {e}", path.display()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let digest = bundle_digest(&files);
    Ok(Bundle { dir: dir.to_path_buf(), files, digest })
}

/// The bundle's digest if it equals the approved one; otherwise why it may not be used.
pub fn approved(bundle: &Bundle, reference: &Result<Value, String>) -> Result<String, String> {
    let reference = reference.as_ref().map_err(|e| format!("policy bundle cannot be checked: reference values unavailable: {e}"))?;
    let have = &bundle.digest;
    match reference.get(REFERENCE_KEY).and_then(Value::as_str) {
        None => Err(format!("no approved {REFERENCE_KEY} in the reference values: the policy bundle is not evaluated")),
        Some(want) if want != have => Err(format!(
            "policy bundle {} is not the approved one (approved {want}, files {have}): not evaluated; approve it with reference_values.py approve",
            bundle.dir.display()
        )),
        Some(_) => Ok(have.clone()),
    }
}

fn private_copy(bundle: &Bundle) -> Result<tempfile::TempDir, String> {
    let dir = tempfile::Builder::new()
        .prefix("rae-policy-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(|e| format!("policy copy {}: {e}", std::env::temp_dir().display()))?;
    for (name, bytes) in &bundle.files {
        std::fs::write(dir.path().join(name), bytes).map_err(|e| format!("policy copy {}: {e}", dir.path().display()))?;
    }
    Ok(dir)
}

pub fn evaluate(bundle: &Bundle, opa: &Path, input: &Value) -> Result<Decision, String> {
    evaluate_within(bundle, opa, input, TIMEOUT)
}

/// `evaluate` with a given time limit (tests use a short one).
pub fn evaluate_within(bundle: &Bundle, opa: &Path, input: &Value, timeout: Duration) -> Result<Decision, String> {
    let copy = private_copy(bundle)?;
    let mut child = Command::new(opa)
        .args(["eval", "--format", "json", "--data"])
        .arg(copy.path())
        .args(["--stdin-input", QUERY])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("OPA could not be run ({}): {e}", opa.display()))?;
    let text = serde_json::to_vec(input).map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&text).map_err(|e| format!("OPA input could not be written: {e}"))?;
    }
    let started = Instant::now();
    loop {
        match child.try_wait().map_err(|e| format!("OPA failed: {e}"))? {
            Some(_) => break,
            None if started.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("OPA did not answer within {} s", timeout.as_secs_f32()));
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    let out = child.wait_with_output().map_err(|e| format!("OPA failed: {e}"))?;
    if !out.status.success() {
        return Err(format!("OPA failed ({}): {}", out.status, String::from_utf8_lossy(&out.stderr).trim()));
    }
    parse(&out.stdout)
}

fn strings(value: &Value, what: &str) -> Result<Vec<String>, String> {
    let items = value.as_array().ok_or_else(|| format!("the policy's {what} must be a list"))?;
    let items = items
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or_else(|| format!("the policy's {what} must be strings")))
        .collect::<Result<Vec<_>, _>>()?;
    let mut seen = std::collections::BTreeSet::new();
    if let Some(dup) = items.iter().find(|i| !seen.insert(i.as_str())) {
        return Err(format!("the policy's {what} name {dup:?} twice"));
    }
    Ok(items)
}

fn lease_terms(value: &Value) -> Result<LeaseTerms, String> {
    let capabilities = strings(value.get("capabilities").ok_or("the policy's lease terms have no capabilities")?, "capabilities")?;
    if let Some(bad) = capabilities.iter().find(|c| c.is_empty() || !c.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')) {
        return Err(format!("the policy's capability {bad:?} is not a name of [a-z0-9_]"));
    }
    let approval = match value.get("approval") {
        None => Vec::new(),
        Some(a) => strings(a, "approvals")?,
    };
    if let Some(bad) = approval.iter().find(|a| !capabilities.contains(a)) {
        return Err(format!("the policy's lease terms need approval of {bad:?}, which they do not grant"));
    }
    let ttl_seconds = value.get("ttl_seconds").and_then(Value::as_u64).ok_or("the policy's lease terms have no whole ttl_seconds")?;
    Ok(LeaseTerms { capabilities, approval, ttl_seconds })
}

/// `opa eval --format json` output -> exactly one well-formed decision with a known outcome.
pub fn parse(stdout: &[u8]) -> Result<Decision, String> {
    let v: Value = serde_json::from_slice(stdout).map_err(|e| format!("OPA output is not JSON: {e}"))?;
    let results = v.get("result").and_then(Value::as_array).ok_or("the policy gave no decision")?;
    let [result] = results.as_slice() else {
        return Err(format!("the policy gave {} results, not one", results.len()));
    };
    let exprs = result.get("expressions").and_then(Value::as_array).ok_or("OPA result has no expressions")?;
    let [expr] = exprs.as_slice() else {
        return Err(format!("the policy gave {} expressions, not one", exprs.len()));
    };
    let value = expr.get("value").ok_or("OPA result has no value")?;
    let outcome = value.get("outcome").and_then(Value::as_str).ok_or("the policy's decision has no outcome")?;
    if !crate::ledger::OUTCOMES.contains(&outcome) {
        return Err(format!("the policy returned the unknown outcome {outcome:?}"));
    }
    let reasons = value.get("reasons").ok_or("the policy's decision has no reasons list")?;
    let reasons = reasons
        .as_array()
        .ok_or("the policy's reasons must be a list")?
        .iter()
        .map(|r| r.as_str().map(str::to_owned).ok_or("the policy's reasons must be strings"))
        .collect::<Result<Vec<_>, _>>()?;
    let obligations = strings(value.get("obligations").ok_or("the policy's decision has no obligations list")?, "obligations")?;
    if let Some(bad) = obligations.iter().find(|o| !OBLIGATIONS.contains(&o.as_str())) {
        return Err(format!("the policy returned the unknown obligation {bad:?}"));
    }
    let lease = match (outcome, value.get("lease").filter(|l| !l.is_null())) {
        ("allow", Some(terms)) => Some(lease_terms(terms)?),
        ("allow", None) => return Err("the policy decided allow without lease terms".to_owned()),
        (_, Some(_)) => return Err(format!("the policy attached lease terms to {outcome}")),
        (_, None) => None,
    };
    Ok(Decision { outcome: outcome.to_owned(), reasons, obligations, lease })
}
