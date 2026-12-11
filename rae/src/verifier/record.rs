use std::sync::OnceLock;

use ed25519_dalek::Verifier as _;
use serde_json::Value;

use crate::b64;
use crate::keys::{self, TrustedKey};

const PROFILE: &str = "tag:agentrust-io.com,2026:trace-v0.2";
const MAX_FUTURE_SKEW: i64 = 300;
const SCHEMA: &str = include_str!("../../schema/trace-v0.2.json");

fn validator() -> &'static jsonschema::Validator {
    static V: OnceLock<jsonschema::Validator> = OnceLock::new();
    V.get_or_init(|| {
        let schema: Value = serde_json::from_str(SCHEMA).expect("vendored schema is valid JSON");
        jsonschema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .build(&schema)
            .expect("vendored schema compiles")
    })
}

/// RFC 8785 canonical bytes of the record without `signature` (TRACE v0.2 section 3.2.2).
pub fn signing_input(record: &Value) -> Result<Vec<u8>, String> {
    let mut obj = record.as_object().ok_or("record must be a JSON object")?.clone();
    obj.remove("signature");
    serde_jcs::to_vec(&Value::Object(obj)).map_err(|e| format!("cannot canonicalize record: {e}"))
}

/// EC means ES256; anything else takes the Ed25519 path, which then rejects a key that is not OKP/Ed25519.
pub fn claims_es256(record: &Value) -> bool {
    record.pointer("/cnf/jwk/kty").and_then(Value::as_str) == Some("EC")
}

/// The session id at the end of the record's `subject` (spiffe://<domain>/sandbox/<session>).
pub fn session_of(record: &Value) -> Option<&str> {
    let subject = record.get("subject")?.as_str()?;
    match subject.strip_prefix("spiffe://")?.split('/').collect::<Vec<_>>().as_slice() {
        [_, "sandbox", session] if !session.is_empty() => Some(*session),
        _ => None,
    }
}

pub fn record_nonce(record: &Value) -> Option<Vec<u8>> {
    b64::decode(record.pointer("/runtime/nonce")?.as_str()?, "runtime.nonce").ok()
}

pub fn verify_record(record: &Value, trusted: &TrustedKey, now: i64) -> Result<(), String> {
    let sig = check(record, trusted, now)?;
    signature(record, &sig, trusted)
}

/// Everything before the signature, in `agentrust_trace.sign.verify_record`'s order; the decoded signature.
fn check(record: &Value, trusted: &TrustedKey, now: i64) -> Result<Vec<u8>, String> {
    if !record.is_object() {
        return Err("record must be a JSON object".into());
    }
    match record.get("eat_profile").and_then(Value::as_str) {
        Some(PROFILE) => {}
        Some(other) => return Err(format!("record profile {other:?} is not {PROFILE:?}")),
        None => return Err("record has no 'eat_profile'".into()),
    }
    let sig_text = match record.get("signature") {
        None | Some(Value::Null) => return Err("record has no 'signature' field".into()),
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err("signature must be a base64url string".into()),
    };
    let sig = b64::decode(sig_text, "signature")?;

    if let Some(first) = validator().iter_errors(record).next() {
        let at = first.instance_path().to_string();
        let at = if at.is_empty() { "<record>".to_string() } else { at };
        return Err(format!("record does not conform to the TRACE v0.2 schema at {at}: {first}"));
    }

    let embedded = record.pointer("/cnf/jwk").filter(|v| v.is_object()).ok_or("record has no valid cnf.jwk confirmation key")?;
    match trusted {
        TrustedKey::Es256(..) => keys::es256_key(embedded).map(|_| ())?,
        TrustedKey::Ed25519(..) => keys::ed25519_key(embedded).map(|_| ())?,
    }
    if keys::thumbprint(embedded)? != keys::thumbprint(trusted.jwk())? {
        return Err("record cnf.jwk does not identify the trusted key".into());
    }

    let iat = match record.get("iat") {
        Some(v) if v.is_i64() || v.is_u64() => v.as_i64().ok_or("iat out of range")?,
        _ => return Err("record has no valid integer 'iat'".into()),
    };
    if iat - now > MAX_FUTURE_SKEW {
        return Err(format!("record is dated {}s in the future (max skew {MAX_FUTURE_SKEW}s)", iat - now));
    }
    Ok(sig)
}

fn signature(record: &Value, sig: &[u8], trusted: &TrustedKey) -> Result<(), String> {
    let msg = signing_input(record)?;
    match trusted {
        TrustedKey::Es256(key, _) => {
            let sig: p256::ecdsa::Signature = p256::ecdsa::Signature::from_slice(sig)
                .map_err(|_| format!("ES256 signature must be 64 bytes r||s, got {}", sig.len()))?;
            key.verify(&msg, &sig).map_err(|_| "signature does not verify against the enrolled key".to_string())
        }
        TrustedKey::Ed25519(key, _) => {
            let bytes: [u8; 64] = sig.try_into().map_err(|_| format!("Ed25519 signature must be 64 bytes, got {}", sig.len()))?;
            key.verify(&msg, &ed25519_dalek::Signature::from_bytes(&bytes))
                .map_err(|_| "signature does not verify against the trusted key".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn session_from_subject() {
        assert_eq!(session_of(&json!({"subject": "spiffe://d/sandbox/S1"})), Some("S1"));
        assert_eq!(session_of(&json!({"subject": "spiffe://d/sandbox/"})), None);
        assert_eq!(session_of(&json!({"subject": "spiffe://d/sandbox/a/b"})), None);
        assert_eq!(session_of(&json!({"subject": "https://d/sandbox/S1"})), None);
        assert_eq!(session_of(&json!({"subject": "spiffe://d/agent/S1"})), None);
    }
}
