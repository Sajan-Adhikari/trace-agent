//! Strict unpadded base64url, as TRACE v0.2 requires for `signature` and JWK members.
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

pub fn encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Rejects padding, whitespace, standard-alphabet characters and non-canonical trailing bits.
pub fn decode(value: &str, field: &str) -> Result<Vec<u8>, String> {
    if value.is_empty() || value.contains('=') {
        return Err(format!("{field} must be unpadded base64url"));
    }
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| format!("{field} is not valid base64url"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        assert_eq!(decode(&encode(&[0xfb, 0xff, 0x01]), "x").unwrap(), [0xfb, 0xff, 0x01]);
    }

    #[test]
    fn rejects_padding_and_standard_alphabet() {
        assert!(decode("AQ==", "x").is_err());
        assert!(decode("+/8", "x").is_err());
        assert!(decode("", "x").is_err());
        assert!(decode("AQ ", "x").is_err());
    }

    #[test]
    fn rejects_noncanonical_trailing_bits() {
        // "AR" decodes to 0x01 with non-zero spare bits; "AQ" is the canonical form.
        assert!(decode("AR", "x").is_err());
        assert!(decode("AQ", "x").is_ok());
    }
}
