use std::path::Path;

use ed25519_dalek::pkcs8::DecodePublicKey;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::b64;

pub enum TrustedKey {
    Es256(p256::ecdsa::VerifyingKey, Value),
    Ed25519(ed25519_dalek::VerifyingKey, Value),
}

impl TrustedKey {
    pub fn jwk(&self) -> &Value {
        match self {
            TrustedKey::Es256(_, j) | TrustedKey::Ed25519(_, j) => j,
        }
    }
}

fn member<'a>(jwk: &'a Value, name: &str) -> Result<&'a str, String> {
    jwk.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("JWK missing string member '{name}'"))
}

/// RFC 7638: SHA-256 over the required members in lexicographic order, base64url.
pub fn thumbprint(jwk: &Value) -> Result<String, String> {
    if !jwk.is_object() {
        return Err("jwk must be a JSON object".into());
    }
    let names: &[&str] = match jwk.get("kty").and_then(Value::as_str) {
        Some("EC") => &["crv", "kty", "x", "y"],
        Some("OKP") => &["crv", "kty", "x"],
        other => return Err(format!("cannot compute a JWK thumbprint for kty {other:?}")),
    };
    let mut members = Map::new();
    for n in names {
        members.insert((*n).to_string(), Value::String(member(jwk, n)?.to_string()));
    }
    // serde_json's Map is ordered by key (no preserve_order), and the values are plain ASCII.
    let text = serde_json::to_string(&Value::Object(members)).map_err(|e| e.to_string())?;
    Ok(b64::encode(&Sha256::digest(text.as_bytes())))
}

pub fn es256_key(jwk: &Value) -> Result<p256::ecdsa::VerifyingKey, String> {
    if jwk.get("kty").and_then(Value::as_str) != Some("EC") || jwk.get("crv").and_then(Value::as_str) != Some("P-256") {
        return Err("key must be an EC P-256 JWK".into());
    }
    if let Some(obj) = jwk.as_object()
        && obj.keys().any(|k| !matches!(k.as_str(), "kty" | "crv" | "x" | "y" | "kid" | "alg" | "use"))
    {
        return Err("JWK has unexpected members (a public key JWK must not carry private parts)".into());
    }
    let x = b64::decode(member(jwk, "x")?, "jwk.x")?;
    let y = b64::decode(member(jwk, "y")?, "jwk.y")?;
    if x.len() != 32 || y.len() != 32 {
        return Err("P-256 JWK coordinates must be 32 bytes each".into());
    }
    let mut point = vec![0x04];
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).map_err(|_| "JWK is not a valid P-256 point".to_string())
}

pub fn ed25519_key(jwk: &Value) -> Result<ed25519_dalek::VerifyingKey, String> {
    let kty = jwk.get("kty").and_then(Value::as_str);
    if kty != Some("OKP") {
        return Err(format!("unsupported JWK kty {kty:?}; expected 'OKP' for Ed25519"));
    }
    let crv = jwk.get("crv").and_then(Value::as_str);
    if crv != Some("Ed25519") {
        return Err(format!("unsupported JWK crv {crv:?}; expected 'Ed25519'"));
    }
    let x = b64::decode(member(jwk, "x")?, "JWK 'x'")?;
    let bytes: [u8; 32] = x.try_into().map_err(|_| "Ed25519 JWK 'x' must be 32 bytes".to_string())?;
    ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| "JWK is not a valid Ed25519 key".to_string())
}

/// An enrollment file's JSON, its `jwk` and the key made from it; the stored thumbprint must match the jwk.
pub fn enrollment<K>(path: &Path, key_of: impl FnOnce(&Value) -> Result<K, String>) -> Result<(Value, Value, K), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let doc: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let jwk = doc.get("jwk").cloned().ok_or_else(|| format!("{}: no jwk", path.display()))?;
    let key = key_of(&jwk)?;
    if doc.get("thumbprint").and_then(Value::as_str) != Some(thumbprint(&jwk)?.as_str()) {
        return Err(format!("{}: thumbprint does not match its own jwk", path.display()));
    }
    Ok((doc, jwk, key))
}

pub fn load_enrolled_es256(path: &Path) -> Result<TrustedKey, String> {
    let (_, jwk, key) = enrollment(path, es256_key)?;
    Ok(TrustedKey::Es256(key, jwk))
}

pub fn load_pem_ed25519(path: &Path) -> Result<TrustedKey, String> {
    let pem = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let key = ed25519_dalek::VerifyingKey::from_public_key_pem(&pem).map_err(|e| format!("{}: {e}", path.display()))?;
    let jwk = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": b64::encode(key.as_bytes())});
    Ok(TrustedKey::Ed25519(key, jwk))
}

pub struct Keys {
    pub es256: Result<TrustedKey, String>,
    pub ed25519: Result<TrustedKey, String>,
    pub eat: Result<EatEnrollment, String>,
}

impl Keys {
    /// A key that fails to load matters only if a record needs it, so its error is kept and reported then.
    pub fn load(dir: &Path) -> Keys {
        Keys {
            es256: load_enrolled_es256(&dir.join("ecc608-0x36-slot2.jwk.json")),
            ed25519: load_pem_ed25519(&dir.join("verifier_public_key.pem")),
            eat: load_enrolled_eat(&dir.join("ecc608-0x36-slot0.jwk.json")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EatEnrollment {
    pub key: p256::ecdsa::VerifyingKey,
    pub kid: [u8; 32],
    pub serial: Vec<u8>,
}

impl EatEnrollment {
    pub fn from_parts(xy: &[u8], kid: &[u8], serial: &[u8]) -> Result<EatEnrollment, String> {
        if xy.len() != 64 {
            return Err(format!("EAT key must be 64 bytes X || Y, got {}", xy.len()));
        }
        let mut point = vec![0x04];
        point.extend_from_slice(xy);
        let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).map_err(|_| "EAT key is not a valid P-256 point".to_string())?;
        let kid: [u8; 32] = kid.try_into().map_err(|_| format!("EAT kid must be 32 bytes, got {}", kid.len()))?;
        if Sha256::digest(xy).as_slice() != kid {
            return Err("EAT kid is not SHA-256 of the key's X || Y".into());
        }
        if serial.len() != 9 {
            return Err(format!("device serial must be 9 bytes, got {}", serial.len()));
        }
        Ok(EatEnrollment { key, kid, serial: serial.to_vec() })
    }
}

fn hex_bytes(text: &str, field: &str) -> Result<Vec<u8>, String> {
    hex::decode(text).map_err(|_| format!("{field} is not hex"))
}

pub fn load_enrolled_eat(path: &Path) -> Result<EatEnrollment, String> {
    let (doc, jwk, _) = enrollment(path, es256_key)?;
    let mut xy = b64::decode(member(&jwk, "x")?, "jwk.x")?;
    xy.extend(b64::decode(member(&jwk, "y")?, "jwk.y")?);
    let kid = hex_bytes(doc.get("kid").and_then(Value::as_str).unwrap_or(""), "kid")?;
    let serial = hex_bytes(doc.pointer("/device/serial").and_then(Value::as_str).unwrap_or(""), "device.serial")?;
    EatEnrollment::from_parts(&xy, &kid, &serial).map_err(|e| format!("{}: {e}", path.display()))
}
