use serde::{Serialize, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// A signature, digest, key, structure or binding is wrong, or a named file is missing.
    Tamper,
    /// The session already has an outcome, or the evidence is from an older epoch.
    Replay,
    /// Cannot be judged: no nonce, unknown session, window passed, evidence or reference data missing.
    Unjudgeable,
    /// No EAT because the record is software-signed.
    Incomplete,
    /// Genuine evidence of something other than what was approved (a reference value differs).
    Unapproved,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Tamper => "tamper",
            Class::Replay => "replay",
            Class::Unjudgeable => "unjudgeable",
            Class::Incomplete => "incomplete",
            Class::Unapproved => "unapproved",
        }
    }
}

impl Serialize for Class {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// A stable name, e.g. `session.subject`.
    pub check: String,
    pub class: Class,
    pub detail: String,
}

impl Finding {
    pub fn new(check: &str, class: Class, detail: impl Into<String>) -> Finding {
        Finding { check: check.into(), class, detail: detail.into() }
    }
}
