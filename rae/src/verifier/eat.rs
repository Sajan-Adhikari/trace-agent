use coset::cbor::Value;
use coset::{CoseSign1, CborSerializable, RegisteredLabelWithPrivate, iana};
use p256::ecdsa::signature::Verifier as _;

use crate::keys::EatEnrollment;

const PROFILE: &str = "urn:uuid:fbbe8e5a-0a1d-4e19-a603-1f8706db4da1";
const NONCE: i128 = 10;
const EAT_PROFILE: i128 = 265;
const SWNAME: i128 = 270;
const SWVERSION: i128 = 271;
const SESSION: i128 = -70001;
const EPOCH: i128 = -70002;
const DIGEST: i128 = -70003;
const SERIAL: i128 = -70004;
/// The claim set version 1, in its encoded key order, with each claim's name for messages.
const CLAIMS: [(i128, &str); 8] = [
    (NONCE, "eat_nonce"),
    (EAT_PROFILE, "eat_profile"),
    (SWNAME, "swname"),
    (SWVERSION, "swversion"),
    (SESSION, "session"),
    (EPOCH, "epoch"),
    (DIGEST, "record digest"),
    (SERIAL, "serial"),
];

#[derive(Debug, Clone)]
pub struct Eat {
    pub kid: Vec<u8>,
    pub nonce: Vec<u8>,
    pub swname: String,
    pub swversion: String,
    pub session: String,
    pub epoch: u64,
    pub digest: Vec<u8>,
    pub serial: Vec<u8>,
}

fn bytes_of<'a>(value: &'a Value, what: &str, len: usize) -> Result<&'a [u8], String> {
    match value {
        Value::Bytes(b) if b.len() == len => Ok(b),
        Value::Bytes(b) => Err(format!("{what} must be {len} bytes, got {}", b.len())),
        _ => Err(format!("{what} must be a byte string")),
    }
}

fn text_of<'a>(value: &'a Value, what: &str) -> Result<&'a str, String> {
    match value {
        Value::Text(t) => Ok(t),
        _ => Err(format!("{what} must be a text string")),
    }
}

fn valid_session(s: &str) -> bool {
    (1..=48).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c))
}

/// The claim map of `payload`, in encoded order with duplicates kept; nothing may follow it.
fn claim_map(payload: &[u8]) -> Result<Vec<(Value, Value)>, String> {
    let mut rest = payload;
    let value: Value = coset::cbor::de::from_reader(&mut rest).map_err(|e| format!("payload: {e}"))?;
    if !rest.is_empty() {
        return Err("payload: bytes follow the claim map".into());
    }
    match value {
        Value::Map(pairs) => Ok(pairs),
        _ => Err("payload must be a map".into()),
    }
}

/// Rejects anything but claim set version 1; returns the COSE_Sign1 so the signature is checked over the bytes as received.
fn decode(raw: &[u8]) -> Result<(Eat, CoseSign1), String> {
    let cose = CoseSign1::from_slice(raw).map_err(|e| format!("EAT is not a well-formed COSE_Sign1: {e}"))?;
    if !cose.unprotected.is_empty() {
        return Err("COSE_Sign1 unprotected header must be the empty map".into());
    }
    let payload = cose.payload.as_deref().ok_or("COSE_Sign1 payload must be a byte string")?;
    if cose.signature.len() != 64 {
        return Err(format!("signature must be 64 bytes, got {}", cose.signature.len()));
    }

    let h = &cose.protected.header;
    if !(h.crit.is_empty() && h.content_type.is_none() && h.iv.is_empty() && h.partial_iv.is_empty()
        && h.counter_signatures.is_empty() && h.rest.is_empty())
    {
        return Err("protected header must hold exactly alg and kid".into());
    }
    if h.alg != Some(RegisteredLabelWithPrivate::Assigned(iana::Algorithm::ES256)) {
        return Err(format!("alg must be -7 (ES256), got {:?}", h.alg));
    }
    if h.key_id.len() != 32 {
        return Err(format!("kid must be 32 bytes, got {}", h.key_id.len()));
    }

    let claims = claim_map(payload)?;
    let keys: Vec<i128> = claims.iter().map(|(k, _)| k.as_integer().map_or(i128::MIN, i128::from)).collect();
    if !keys.iter().copied().eq(CLAIMS.iter().map(|(k, _)| *k)) {
        let missing: Vec<&str> = CLAIMS.iter().filter(|(k, _)| !keys.contains(k)).map(|(_, name)| *name).collect();
        let extra: Vec<String> = keys.iter().filter(|k| !CLAIMS.iter().any(|(c, _)| c == *k)).map(i128::to_string).collect();
        return Err(format!("claim set must be exactly the 8 claims of version 1 (missing: {missing:?}, unexpected: {extra:?})"));
    }
    let value = |key: i128| &claims[CLAIMS.iter().position(|(k, _)| *k == key).unwrap()].1;

    let profile = text_of(value(EAT_PROFILE), "eat_profile")?;
    if profile != PROFILE {
        return Err(format!("eat_profile {profile:?} is not {PROFILE:?}"));
    }
    let swversion = match value(SWVERSION) {
        Value::Array(v) => match v.as_slice() {
            [Value::Text(t)] => t,
            _ => return Err("swversion must be an array of one text string".into()),
        },
        _ => return Err("swversion must be an array of one text string".into()),
    };
    let session = text_of(value(SESSION), "session")?;
    if !valid_session(session) {
        return Err(format!("session {session:?} must be 1 to 48 characters from A-Z a-z 0-9 . _ : -"));
    }
    let epoch = match value(EPOCH).as_integer().map(i128::from) {
        Some(n) if (0..=i128::from(u32::MAX)).contains(&n) => n as u64,
        _ => return Err("epoch must be an unsigned integer up to 4294967295".into()),
    };
    let eat = Eat {
        kid: h.key_id.clone(),
        nonce: bytes_of(value(NONCE), "eat_nonce", 32)?.to_vec(),
        swname: text_of(value(SWNAME), "swname")?.to_owned(),
        swversion: swversion.clone(),
        session: session.to_owned(),
        epoch,
        digest: bytes_of(value(DIGEST), "record digest", 32)?.to_vec(),
        serial: bytes_of(value(SERIAL), "serial", 9)?.to_vec(),
    };
    Ok((eat, cose))
}

fn verify(cose: &CoseSign1, kid: &[u8], enrollment: &EatEnrollment) -> Result<(), String> {
    if kid != enrollment.kid {
        return Err("EAT kid is not the enrolled EAT key's kid".into());
    }
    cose.verify_signature(b"", |signature, signed| {
        let sig = p256::ecdsa::Signature::from_slice(signature).map_err(|_| "EAT signature is not a valid r || s".to_string())?;
        enrollment
            .key
            .verify(signed, &sig)
            .map_err(|_| "EAT signature does not verify under the enrolled EAT key".to_string())
    })
}

pub fn check(raw: &[u8], enrollment: &EatEnrollment) -> Result<Eat, String> {
    let (eat, cose) = decode(raw)?;
    verify(&cose, &eat.kid, enrollment)?;
    Ok(eat)
}
