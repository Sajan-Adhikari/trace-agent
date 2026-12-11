mod common;

use common::{HW_NETWORK, HW_RUN, challenge, hex, repo};
use serde_json::Value;
use trace_verify::verifier::eat;
use trace_verify::keys::{self, EatEnrollment};

fn vectors() -> Value {
    serde_json::from_str(&std::fs::read_to_string(repo().join("tests/vectors/eat_v1.json")).unwrap()).unwrap()
}

#[test]
fn reference_vectors() {
    let v = vectors();
    let trusted = &v["trusted_key"];
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let serial = hex(case["inputs"]["serial"].as_str().unwrap());
        let enrollment =
            EatEnrollment::from_parts(&hex(trusted["xy"].as_str().unwrap()), &hex(trusted["kid"].as_str().unwrap()), &serial).unwrap();
        let result = eat::check(&hex(case["cose_sign1"].as_str().unwrap()), &enrollment);
        if case["expect"]["valid"].as_bool().unwrap() {
            let e = result.unwrap_or_else(|err| panic!("{name}: rejected: {err}"));
            assert_eq!(e.nonce, hex(case["inputs"]["nonce"].as_str().unwrap()), "{name}");
            assert_eq!(e.session, case["inputs"]["session"].as_str().unwrap(), "{name}");
            assert_eq!(e.epoch, case["inputs"]["epoch"].as_u64().unwrap(), "{name}");
            assert_eq!(e.digest, hex(case["inputs"]["digest"].as_str().unwrap()), "{name}");
            assert_eq!(e.serial, serial, "{name}");
        } else {
            let err = result.err().unwrap_or_else(|| panic!("{name}: accepted"));
            println!("{name}: rejected: {err}");
        }
    }
}

fn slot0() -> EatEnrollment {
    keys::load_enrolled_eat(&repo().join("trust/keys/ecc608-0x36-slot0.jwk.json")).unwrap()
}

fn board_eat(run: &str) -> Vec<u8> {
    std::fs::read(repo().join(run).join("session-record.eat.cbor")).unwrap()
}

#[test]
fn board_eats_verify() {
    for run in [HW_RUN, HW_NETWORK] {
        let e = eat::check(&board_eat(run), &slot0()).unwrap_or_else(|err| panic!("{run}: {err}"));
        let c = challenge(run);
        assert_eq!((e.session.as_str(), e.epoch), (c["session"].as_str().unwrap(), c["epoch"].as_u64().unwrap()));
        assert_eq!((e.swname.as_str(), e.swversion.as_str()), ("trace_signer", "3"));
        assert_eq!(e.serial, slot0().serial);
    }
}

#[test]
fn record_key_cannot_stand_in_for_the_eat_key() {
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(repo().join("trust/keys/ecc608-0x36-slot2.jwk.json")).unwrap()).unwrap();
    let mut xy = trace_verify::b64::decode(doc["jwk"]["x"].as_str().unwrap(), "x").unwrap();
    xy.extend(trace_verify::b64::decode(doc["jwk"]["y"].as_str().unwrap(), "y").unwrap());
    use sha2::Digest;
    let slot2 = EatEnrollment::from_parts(&xy, &sha2::Sha256::digest(&xy), &slot0().serial).unwrap();
    let err = eat::check(&board_eat(HW_RUN), &slot2).unwrap_err();
    assert!(err.contains("kid"), "{err}");
    // and with the slot 2 key under slot 0's kid, the signature itself fails
    let mut point = vec![0x04];
    point.extend_from_slice(&xy);
    let forged = EatEnrollment { key: p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).unwrap(), kid: slot0().kid, serial: slot0().serial };
    let err = eat::check(&board_eat(HW_RUN), &forged).unwrap_err();
    assert!(err.contains("does not verify"), "{err}");
}

#[test]
fn enrollment_rules() {
    let good = slot0();
    let doc0: Value =
        serde_json::from_str(&std::fs::read_to_string(repo().join("trust/keys/ecc608-0x36-slot0.jwk.json")).unwrap()).unwrap();
    let mut xy = trace_verify::b64::decode(doc0["jwk"]["x"].as_str().unwrap(), "x").unwrap();
    xy.extend(trace_verify::b64::decode(doc0["jwk"]["y"].as_str().unwrap(), "y").unwrap());
    assert!(EatEnrollment::from_parts(&xy, &good.kid, &good.serial).is_ok());
    assert!(EatEnrollment::from_parts(&xy, &[0u8; 32], &good.serial).unwrap_err().contains("kid"));
    assert!(EatEnrollment::from_parts(&xy, &good.kid, &good.serial[..8]).unwrap_err().contains("serial"));
    xy.truncate(63);
    assert!(EatEnrollment::from_parts(&xy, &good.kid, &good.serial).is_err());
    let dir = tempfile::tempdir().unwrap();
    let mut doc: Value =
        serde_json::from_str(&std::fs::read_to_string(repo().join("trust/keys/ecc608-0x36-slot0.jwk.json")).unwrap()).unwrap();
    doc["kid"] = Value::String("00".repeat(32));
    let path = dir.path().join("bad.json");
    std::fs::write(&path, doc.to_string()).unwrap();
    assert!(keys::load_enrolled_eat(&path).unwrap_err().contains("kid"));
}

#[test]
fn a_flipped_byte_anywhere_is_rejected() {
    let raw = board_eat(HW_RUN);
    for i in 0..raw.len() {
        let mut bad = raw.clone();
        bad[i] ^= 0x01;
        assert!(eat::check(&bad, &slot0()).is_err(), "byte {i} flipped was accepted");
    }
}

fn valid_vector() -> (Vec<u8>, EatEnrollment) {
    let v = vectors();
    let case = v["cases"].as_array().unwrap().iter().find(|c| c["name"] == "valid").unwrap();
    let trusted = &v["trusted_key"];
    let serial = hex(case["inputs"]["serial"].as_str().unwrap());
    let enrollment = EatEnrollment::from_parts(&hex(trusted["xy"].as_str().unwrap()), &hex(trusted["kid"].as_str().unwrap()), &serial).unwrap();
    (hex(case["cose_sign1"].as_str().unwrap()), enrollment)
}

/// Offset of the unprotected header (`A0`): after the array head and the protected header byte string.
fn unprotected_at(raw: &[u8]) -> usize {
    assert_eq!((raw[0], raw[1]), (0x84, 0x58));
    let at = 3 + raw[2] as usize;
    assert_eq!(raw[at], 0xA0);
    at
}

fn bstr_head(len: usize) -> Vec<u8> {
    if len < 24 {
        vec![0x40 | len as u8]
    } else if len < 256 {
        vec![0x58, len as u8]
    } else {
        [&[0x59][..], &(len as u16).to_be_bytes()].concat()
    }
}

/// `raw` with its payload replaced by `edit(payload)`, the signature kept as it was.
fn with_payload(raw: &[u8], edit: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let at = unprotected_at(raw);
    let (head_len, len) = match raw[at + 1] {
        0x58 => (2, raw[at + 2] as usize),
        0x59 => (3, u16::from_be_bytes([raw[at + 2], raw[at + 3]]) as usize),
        other => panic!("unexpected payload head {other:#x}"),
    };
    let start = at + 1 + head_len;
    let payload = edit(&raw[start..start + len]);
    [&raw[..at + 1], &bstr_head(payload.len()), &payload, &raw[raw.len() - 66..]].concat()
}

fn replace_once(payload: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at = payload.windows(from.len()).position(|w| w == from).unwrap();
    [&payload[..at], to, &payload[at + from.len()..]].concat()
}

#[test]
fn content_problems_in_the_payload_are_rejected() {
    let (raw, enrollment) = valid_vector();
    let epoch_key = [0x3A, 0x00, 0x01, 0x11, 0x71];
    let cases: [(&str, Box<dyn Fn(&[u8]) -> Vec<u8>>, &str); 4] = [
        ("a byte after the map", Box::new(|p| [p, &[0x00]].concat()), "follow the claim map"),
        ("a repeated key", Box::new(|p| replace_once(p, &[0x19, 0x01, 0x09], &[0x0A])), "claim set"),
        ("a tag around a claim", Box::new(move |p| replace_once(p, &[&epoch_key[..], &[0x01]].concat(), &[&epoch_key[..], &[0xC1, 0x01]].concat())), "epoch"),
        ("a float epoch", Box::new(move |p| replace_once(p, &[&epoch_key[..], &[0x01]].concat(), &[&epoch_key[..], &[0xF9, 0x3C, 0x00]].concat())), "epoch"),
    ];
    for (name, edit, expected) in cases {
        let err = eat::check(&with_payload(&raw, edit), &enrollment).unwrap_err();
        assert!(err.contains(expected) && !err.contains("does not verify"), "{name}: {err}");
    }
}
