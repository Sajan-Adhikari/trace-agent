mod common;

use common::repo;
use p256::ecdsa::signature::Verifier;
use serde_json::{Value, json};
use trace_verify::{b64, keys};

fn hw_vector() -> Value {
    serde_json::from_str(&std::fs::read_to_string(repo().join("firmware/uno-r4/hardware_bring_up/evidence/2026-10-05/sign_test_vector.json")).unwrap()).unwrap()
}

#[test]
fn chip_signature_verifies_and_is_high_s() {
    let v = hw_vector();
    let key = keys::es256_key(&v["jwk"]).unwrap();
    let sig_bytes = b64::decode(v["signature_b64url"].as_str().unwrap(), "sig").unwrap();
    assert_eq!(sig_bytes.len(), 64);
    // s > n/2: the ECC608 does not normalize, so the verifier must accept high-S.
    assert!(sig_bytes[32] > 0x7f, "vector should exercise a high-S signature");
    let sig = p256::ecdsa::Signature::from_slice(&sig_bytes).unwrap();
    key.verify(v["message_utf8"].as_str().unwrap().as_bytes(), &sig).unwrap();
}

#[test]
fn thumbprint_matches_enrollment() {
    let v = hw_vector();
    assert_eq!(keys::thumbprint(&v["jwk"]).unwrap(), v["thumbprint"].as_str().unwrap());
    assert!(keys::load_enrolled_es256(&repo().join("trust/keys/ecc608-0x36-slot2.jwk.json")).is_ok());
}

#[test]
fn thumbprint_ignores_optional_members() {
    let mut jwk = hw_vector()["jwk"].clone();
    let base = keys::thumbprint(&jwk).unwrap();
    jwk["kid"] = json!("anything");
    assert_eq!(keys::thumbprint(&jwk).unwrap(), base);
    assert!(keys::thumbprint(&json!({"kty": "RSA"})).is_err());
}

#[test]
fn jwk_rejects_private_parts_and_off_curve_points() {
    let mut jwk = hw_vector()["jwk"].clone();
    jwk["d"] = json!("AAAA");
    assert!(keys::es256_key(&jwk).is_err());
    let mut off = hw_vector()["jwk"].clone();
    off["y"] = off["x"].clone();
    assert!(keys::es256_key(&off).is_err());
    assert!(keys::es256_key(&json!({"kty": "OKP", "crv": "Ed25519", "x": "AAAA"})).is_err());
}
