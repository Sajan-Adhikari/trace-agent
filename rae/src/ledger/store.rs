use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

use serde_json::{Value, json};

use super::{FIRST_EPOCH, Ledger, MAX_EPOCH};
use crate::clock;

pub const LEDGER_FILE: &str = "nonce-ledger.jsonl";
pub const EPOCH_FILE: &str = "epoch.json";
const LOCK_FILE: &str = ".ledger.lock";

/// A missing file is an empty ledger; any bad line fails.
pub fn read_ledger(dir: &Path) -> Result<Ledger, String> {
    let path = dir.join(LEDGER_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut ledger = Ledger::default();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line).map_err(|e| format!("{LEDGER_FILE} line {}: not valid JSON: {e}", n + 1))?;
        ledger.apply(&v, n + 1)?;
    }
    ledger.lines = text.lines().count();
    Ok(ledger)
}

/// Under the lock: let `f` check the ledger and epoch and return one event, which is appended. Returns the new
/// ledger, the epoch and `f`'s value; nothing is written when `f` refuses.
pub fn update<T>(dir: &Path, f: impl FnOnce(&Ledger, u64) -> Result<(Value, T), String>) -> Result<(Ledger, u64, T), String> {
    with_lock(dir, || {
        let mut ledger = read_ledger(dir)?;
        let epoch = read_epoch(dir)?;
        let (event, value) = f(&ledger, epoch)?;
        append_event(dir, &event)?;
        ledger.lines += 1;
        ledger.apply(&event, ledger.lines)?;
        Ok((ledger, epoch, value))
    })
}

fn with_lock<T>(dir: &Path, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join(LOCK_FILE);
    let lock = OpenOptions::new().create(true).truncate(false).write(true).open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    lock.lock().map_err(|e| format!("cannot lock {}: {e}", path.display()))?;
    f()
}

fn append_event(dir: &Path, event: &Value) -> Result<(), String> {
    let path = dir.join(LEDGER_FILE);
    let line = serde_json::to_string(event).map_err(|e| e.to_string())?;
    let mut f = OpenOptions::new().create(true).append(true).open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(format!("{line}\n").as_bytes()).and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn read_epoch(dir: &Path) -> Result<u64, String> {
    let path = dir.join(EPOCH_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(FIRST_EPOCH),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: not valid JSON: {e}", path.display()))?;
    match v.get("epoch").and_then(Value::as_u64) {
        Some(n) if (FIRST_EPOCH..=MAX_EPOCH).contains(&n) => Ok(n),
        _ => Err(format!("{} does not hold a valid epoch ({FIRST_EPOCH} to {MAX_EPOCH}): {}", path.display(), text.trim())),
    }
}

/// The epoch only rises: lowering, keeping or exceeding the firmware's range is refused.
pub fn write_epoch(dir: &Path, value: u64) -> Result<(), String> {
    let current = read_epoch(dir)?;
    if value <= current {
        return Err(format!("refusing to set the epoch to {value}: it is {current} and only increases"));
    }
    if value > MAX_EPOCH {
        return Err(format!("epoch {value} exceeds the firmware's limit {MAX_EPOCH}"));
    }
    let suffix = hex::encode(&clock::random_bytes::<4>()?);
    let tmp = dir.join(format!(".epoch-{suffix}"));
    let result = File::create(&tmp)
        .and_then(|mut f| {
            f.write_all(format!("{}\n", json!({"epoch": value, "issuer": "rae"})).as_bytes())?;
            f.sync_all()
        })
        .and_then(|_| std::fs::rename(&tmp, dir.join(EPOCH_FILE)));
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", dir.join(EPOCH_FILE).display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_file() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_epoch(dir.path()).unwrap(), 1);
        write_epoch(dir.path(), 2).unwrap();
        assert_eq!(read_epoch(dir.path()).unwrap(), 2);
        let written: Value = serde_json::from_str(&std::fs::read_to_string(dir.path().join(EPOCH_FILE)).unwrap()).unwrap();
        assert_eq!(written, json!({"epoch": 2, "issuer": "rae"}));
        assert!(write_epoch(dir.path(), 2).unwrap_err().contains("only increases"));
        assert!(write_epoch(dir.path(), 1).is_err());
        assert!(write_epoch(dir.path(), MAX_EPOCH + 1).unwrap_err().contains("limit"));
        for bad in [r#"{"epoch": 0}"#, r#"{"epoch": "2"}"#, "not json", r#"{"epoch": 4294967296}"#] {
            std::fs::write(dir.path().join(EPOCH_FILE), bad).unwrap();
            assert!(read_epoch(dir.path()).is_err(), "{bad}");
        }
        assert!(std::fs::read_dir(dir.path()).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".epoch-")));
    }
}
