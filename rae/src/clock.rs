use time::OffsetDateTime;

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `YYYYMMDDTHHMMSSZ` in UTC, as the runner writes session ids; an out-of-range time gives the epoch stamp.
pub fn utc_stamp(unix: i64) -> String {
    let t = OffsetDateTime::from_unix_timestamp(unix).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| format!("no secure random source: {e}"))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_match_known_times() {
        assert_eq!(utc_stamp(0), "19700101T000000Z");
        // Run 20261014T071258Z-0222ebf2 was issued at 1791961999 (2026-10-14 07:13:19 UTC).
        assert_eq!(utc_stamp(1_791_961_999), "20261014T071319Z");
        assert_eq!(utc_stamp(951_782_400), "20000229T000000Z"); // leap day
        assert_eq!(utc_stamp(1_798_761_599), "20261231T235959Z");
        assert_eq!(utc_stamp(1_798_761_600), "20270101T000000Z");
    }
}
