mod common;

use std::collections::BTreeMap;

use common::*;
use serde_json::{Value, json};
use trace_verify::appraisal::refvalues;
use trace_verify::verifier::session_record::{self, Checked};

fn reference() -> Value {
    refvalues::load(&repo().join("trust").join(refvalues::REFERENCE_FILE)).unwrap()
}

fn checked(run: &str) -> Checked {
    let c = session_record::verify(&repo().join(run), &repo().join("trust/keys"), trace_verify::clock::now_unix(), None);
    assert!(c.record.is_some(), "{run}: {:?}", c.findings);
    c
}

fn compare(c: &Checked, digests: &BTreeMap<String, String>, claim: Option<&Value>, reference: &Value) -> Vec<String> {
    refvalues::compare(digests, claim, c.image_sha256.as_deref(), c.eat.as_ref(), reference)
        .iter()
        .map(|f| format!("{}:{}", f.check, f.class.as_str()))
        .collect()
}

fn findings(run: &str, reference: &Value) -> Vec<String> {
    let c = checked(run);
    compare(&c, &c.digests, c.claim.as_ref(), reference)
}

fn with_digest(c: &Checked, entry: &str) -> BTreeMap<String, String> {
    let mut d = c.digests.clone();
    d.insert(entry.into(), "1".repeat(64));
    d
}

#[test]
fn unchanged_runs_have_no_reference_findings() {
    for run in [HW_RUN, SW_RUN, HW_READ_OUTSIDE, HW_WRITE_OUTSIDE, HW_UNREGISTERED_TOOL, HW_NETWORK] {
        assert_eq!(findings(run, &reference()), Vec::<String>::new(), "{run}");
    }
}

#[test]
fn edited_script_is_unapproved() {
    let c = checked(HW_RUN);
    let found = compare(&c, &with_digest(&c, "fixture-script"), c.claim.as_ref(), &reference());
    assert_eq!(found, vec!["refvalue.fixture.script_sha256:unapproved"]);
}

#[test]
fn declared_firmware_must_be_approved() {
    let mut r = reference();
    r["device_firmware"]["swversion"] = Value::String("2".into());  // only firmware 2 approved; the run declares 3
    assert_eq!(findings(HW_RUN, &r), vec!["refvalue.device_firmware.swversion:unapproved"]);
}

/// cMCP's claim names the tool catalog it served, which pins the tool server: another catalog is `unapproved`.
#[test]
fn claim_catalog_hash_other_than_approved_is_unapproved() {
    let c = checked(HW_RUN);
    let mut claim = c.claim.clone().unwrap();
    claim["gateway"]["catalog"]["hash"] = json!(format!("sha256:{}", "5".repeat(64)));
    assert_eq!(compare(&c, &c.digests, Some(&claim), &reference()), vec!["refvalue.gateway.catalog_hash:unapproved"]);
}

/// In advisory or silent mode cMCP lets a call Cedar denied run: a claim not in `enforce` is `unapproved`.
#[test]
fn claim_enforcement_mode_other_than_approved_is_unapproved() {
    let c = checked(HW_RUN);
    let mut claim = c.claim.clone().unwrap();
    claim["trace"]["policy"]["enforcement_mode"] = json!("advisory");
    assert_eq!(compare(&c, &c.digests, Some(&claim), &reference()), vec!["refvalue.gateway.enforcement_mode:unapproved"]);
}

#[test]
fn one_missing_value_is_named_by_its_field() {
    let c = checked(HW_RUN);
    let mut claim = c.claim.clone().unwrap();
    claim["gateway"]["catalog"].as_object_mut().unwrap().remove("hash");
    assert_eq!(compare(&c, &c.digests, Some(&claim), &reference()), vec!["refvalue.gateway.catalog_hash.missing:unjudgeable"]);
}
