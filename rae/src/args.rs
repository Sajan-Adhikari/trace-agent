pub struct Args {
    pub words: Vec<String>,
    pub opts: Vec<(String, String)>,
}

impl Args {
    /// The last value given for `name`.
    pub fn one(&self, name: &str) -> Option<&str> {
        self.opts.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    pub fn all(&self, name: &str) -> Vec<String> {
        self.opts.iter().filter(|(k, _)| k == name).map(|(_, v)| v.clone()).collect()
    }

    /// True when every option given is one of `known`.
    pub fn only(&self, known: &[&str]) -> bool {
        self.opts.iter().all(|(k, _)| known.contains(&k.as_str()))
    }
}

/// Every option takes a value except `--dry-run`; None when a value is missing.
pub fn parse(raw: impl IntoIterator<Item = String>) -> Option<Args> {
    let mut words = Vec::new();
    let mut opts = Vec::new();
    let mut it = raw.into_iter();
    while let Some(a) = it.next() {
        match a.strip_prefix("--") {
            Some("dry-run") => opts.push(("dry-run".to_owned(), String::new())),
            Some(name) => opts.push((name.to_owned(), it.next()?)),
            None => words.push(a),
        }
    }
    Some(Args { words, opts })
}
