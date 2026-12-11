use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

use crate::verifier::eat::Eat;
use crate::verifier::findings::{Class, Finding};

pub const REFERENCE_FILE: &str = "reference-values.json";

pub fn load(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: not valid JSON: {e}", path.display()))?;
    if !v.get("fixtures").is_some_and(Value::is_object) {
        return Err(format!("{}: no 'fixtures' section", path.display()));
    }
    Ok(v)
}

fn missing(detail: impl Into<String>) -> Finding {
    Finding::new("refvalue.missing", Class::Unjudgeable, detail)
}

fn missing_field(field: &str, detail: impl Into<String>) -> Finding {
    Finding::new(&format!("refvalue.{field}.missing"), Class::Unjudgeable, detail)
}

/// Where a run states each approved field: a bound file's statement digest, or a hash in cMCP's claim.
enum Source {
    Entry(&'static str),
    Claim(&'static str),
}

const SOURCES: [(&str, Source); 5] = [
    ("policy.source_sha256", Source::Entry("sandbox-enforce-policy")),
    ("fixture.script_sha256", Source::Entry("fixture-script")),
    ("gateway.catalog_hash", Source::Claim("/gateway/catalog/hash")),
    ("gateway.policy_bundle_hash", Source::Claim("/trace/policy/bundle_hash")),
    ("gateway.enforcement_mode", Source::Claim("/trace/policy/enforcement_mode")),
];

fn value_of(field: &str, digests: &BTreeMap<String, String>, claim: Option<&Value>) -> Result<String, String> {
    match SOURCES.iter().find(|(name, _)| *name == field).map(|(_, s)| s) {
        Some(Source::Entry(entry)) => {
            digests.get(*entry).map(|h| format!("sha256:{h}")).ok_or_else(|| format!("the statement's {entry} is not bound"))
        }
        Some(Source::Claim(pointer)) => {
            let claim = claim.ok_or("the run's cMCP claim is not bound")?;
            claim.pointer(pointer).and_then(Value::as_str).map(str::to_owned).ok_or_else(|| format!("the claim has no {pointer}"))
        }
        None => Err(format!("{field} has no source in a session record")),
    }
}

/// A software-signed run has no EAT, so its firmware is not compared.
pub fn compare(digests: &BTreeMap<String, String>, claim: Option<&Value>, image_sha256: Option<&str>, eat: Option<&Eat>, reference: &Value) -> Vec<Finding> {
    let approved = match reference.pointer("/fixtures/gateway").and_then(Value::as_object) {
        Some(a) if !a.is_empty() => a,
        _ => return vec![missing("no reference values for the gateway fixture")],
    };
    let mut out = Vec::new();
    for (field, want) in approved {
        let Some(want) = want.as_str() else {
            out.push(missing_field(field, format!("approved {field} is not a string")));
            continue;
        };
        match value_of(field, digests, claim) {
            Ok(have) if have != want => {
                out.push(Finding::new(&format!("refvalue.{field}"), Class::Unapproved, format!("{field}: approved {want}, this run {have}")))
            }
            Ok(_) => {}
            Err(e) => out.push(missing_field(field, format!("{field}: {e}"))),
        }
    }
    match (reference.get("image_digest").and_then(Value::as_str), image_sha256.map(|h| format!("sha256:{h}"))) {
        (None, _) => out.push(missing_field("image_digest", "no approved image_digest")),
        (_, None) => out.push(missing_field("image_digest", "image_digest: the statement names no image")),
        (Some(want), Some(have)) if want != have => {
            out.push(Finding::new("refvalue.image_digest", Class::Unapproved, format!("image_digest: approved {want}, this run {have}")))
        }
        _ => {}
    }
    if let Some(e) = eat {
        for (field, have) in [("swname", e.swname.as_str()), ("swversion", e.swversion.as_str())] {
            match reference.pointer(&format!("/device_firmware/{field}")).and_then(Value::as_str) {
                None => out.push(missing_field(&format!("device_firmware.{field}"), format!("no approved device_firmware.{field}"))),
                Some(want) if want != have => out.push(Finding::new(
                    &format!("refvalue.device_firmware.{field}"),
                    Class::Unapproved,
                    format!("device_firmware.{field}: approved {want:?}, the EAT declares {have:?}"),
                )),
                _ => {}
            }
        }
    }
    out
}
