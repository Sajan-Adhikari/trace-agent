use regex::Regex;
use serde_json::{Map, Value};

use crate::digest::sha256_hex;

const GENESIS: &str = "genesis";
const CALL_ENTRY_TYPES: [&str; 2] = ["tool_call", "egress_denied"];

pub fn python_json(v: &Value) -> Result<String, String> {
    if let Some(n) = first_float(v) {
        return Err(format!("floating-point number {n}"));
    }
    let compact = serde_json::to_string(v).map_err(|e| e.to_string())?;
    let mut out = String::with_capacity(compact.len());
    for c in compact.chars() {
        if (' '..='~').contains(&c) {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    Ok(out)
}

/// A field, with JSON null read as absent (Python's `dict.get`).
fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.get(key).filter(|x| !x.is_null())
}

fn first_float(v: &Value) -> Option<&serde_json::Number> {
    match v {
        Value::Number(n) if n.as_i64().is_none() && n.as_u64().is_none() => Some(n),
        Value::Array(items) => items.iter().find_map(first_float),
        Value::Object(map) => map.values().find_map(first_float),
        _ => None,
    }
}

/// cMCP's entry hash: SHA-256 hex of the entry without `entry_hash`, in Python's form.
pub fn entry_hash(entry: &Map<String, Value>) -> Result<String, String> {
    let mut body = entry.clone();
    body.remove("entry_hash");
    let text = python_json(&Value::Object(body))?;
    Ok(sha256_hex(text.as_bytes()))
}

fn entries(audit: &Value) -> Option<&Vec<Value>> {
    get(audit, "entries").and_then(Value::as_array)
}

/// `sha256:` + the last entry's hash: what the record's and the claim's transcript hash must be.
pub fn chain_tip(audit: &Value) -> Option<String> {
    let last = entries(audit)?.last()?;
    get(last, "entry_hash").and_then(Value::as_str).map(|h| format!("sha256:{h}"))
}

fn audit_tools(audit: &Value) -> Vec<Option<String>> {
    entries(audit)
        .into_iter()
        .flatten()
        .filter(|e| get(e, "entry_type").and_then(Value::as_str).is_some_and(|t| CALL_ENTRY_TYPES.contains(&t)))
        .map(|e| get(e, "tool_name").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

pub fn call_count(audit: &Value) -> u64 {
    audit_tools(audit).len() as u64
}

pub fn chain_problems(audit: &Value, claim: &Value) -> Vec<String> {
    let Some(list) = entries(audit).filter(|l| !l.is_empty()) else {
        return vec!["audit chain: the audit export has no entries".into()];
    };
    let mut problems = Vec::new();
    let mut prev: Option<Value> = Some(Value::String(GENESIS.into()));
    for (i, e) in list.iter().enumerate() {
        let Some(map) = e.as_object() else {
            problems.push(format!("audit chain: entry {i} is not an object"));
            prev = None;
            continue;
        };
        if get(e, "sequence_number").and_then(Value::as_u64) != Some(i as u64) {
            let seq = get(e, "sequence_number").map_or("None".into(), Value::to_string);
            problems.push(format!("audit chain: entry {i} has sequence_number {seq} (an entry is missing or out of order)"));
        }
        if get(e, "prev_entry_hash") != prev.as_ref() {
            problems.push(format!("audit chain: entry {i} is not linked to the previous entry's hash"));
        }
        if first_float(e).is_some() {
            problems.push(format!("audit chain: entry {i} holds a floating-point number (cMCP writes none)"));
        } else if entry_hash(map).ok().as_deref() != get(e, "entry_hash").and_then(Value::as_str) {
            problems.push(format!("audit chain: entry {i} does not match its entry_hash (contents changed)"));
        }
        prev = get(e, "entry_hash").cloned();
    }
    if get(&list[0], "entry_type").and_then(Value::as_str) != Some("session_start") {
        problems.push("audit chain: does not start with session_start".into());
    }
    if list.last().and_then(|l| get(l, "entry_type")).and_then(Value::as_str) != Some("session_end") {
        problems.push("audit chain: does not end with session_end (the transcript is unbounded)".into());
    }
    let claimed = claim.get("trace").and_then(|t| get(t, "tool_transcript"));
    let claimed_hash = claimed.and_then(|t| get(t, "hash"));
    let tip = chain_tip(audit);
    if claimed_hash.and_then(Value::as_str) != tip.as_deref() || (tip.is_none() && claimed_hash.is_some()) {
        problems.push("audit chain: tip differs from the claim's tool_transcript.hash".into());
    }
    if claimed.and_then(|t| get(t, "call_count")).and_then(Value::as_u64) != Some(call_count(audit)) {
        problems.push("audit chain: call count differs from the claim's tool_transcript.call_count".into());
    }
    problems
}

/// The pattern of `tests/support/ocsf.py`; `captures` finds the first match, like Python's `re.search`.
fn jsonrpc_pattern() -> Regex {
    Regex::new(r"JSONRPC_L7_REQUEST decision=(\w+) rule_methods=(\S+) tools=(\S+)").expect("valid pattern")
}

fn parse_jsonrpc(re: &Regex, message: &str) -> Option<(String, String, String)> {
    let c = re.captures(message)?;
    Some((c[1].to_owned(), c[2].to_owned(), c[3].to_owned()))
}

/// (decision, tool) for every MCP tools/call OpenShell inspected, in log order.
pub fn ocsf_tool_calls(events: &[Value]) -> Vec<(String, String)> {
    let re = jsonrpc_pattern();
    events
        .iter()
        .filter_map(|e| e.get("message").and_then(Value::as_str).and_then(|m| parse_jsonrpc(&re, m)))
        .filter(|(_, methods, _)| methods == "tools/call")
        .map(|(decision, _, tool)| (decision, tool))
        .collect()
}

pub fn tool_calls_match(ocsf_calls: &[(String, String)], audit: &Value) -> bool {
    let allowed: Vec<Option<String>> =
        ocsf_calls.iter().filter(|(d, _)| d == "allow").map(|(_, t)| Some(t.clone())).collect();
    allowed == audit_tools(audit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn py(input: &str) -> Result<String, String> {
        python_json(&serde_json::from_str(input).unwrap())
    }

    // Expected bytes produced by Python 3.14's json.dumps(sort_keys=True,
    // separators=(",", ":"), ensure_ascii=True) on the same input.
    #[test]
    fn ascii_and_key_order() {
        assert_eq!(
            py(r#"{"b": 1, "a": "plain text", "c": null, "d": true, "e": [1, -2, "x"]}"#).unwrap(),
            r#"{"a":"plain text","b":1,"c":null,"d":true,"e":[1,-2,"x"]}"#
        );
        assert_eq!(
            py(r#"{"z": {"b": 2, "a": [{"y": 1, "x": 0}]}, "A": 0, "_": 1}"#).unwrap(),
            r#"{"A":0,"_":1,"z":{"a":[{"x":0,"y":1}],"b":2}}"#
        );
    }

    #[test]
    fn escapes_and_control_characters() {
        assert_eq!(
            py("{\"q\": \"say \\\"hi\\\" \\\\ /\", \"ctl\": \"\\b\\f\\n\\r\\t\\u0000\\u001f\u{7f}\"}").unwrap(),
            r#"{"ctl":"\b\f\n\r\t\u0000\u001f\u007f","q":"say \"hi\" \\ /"}"#
        );
    }

    #[test]
    fn non_ascii_and_surrogate_pairs() {
        assert_eq!(
            py("{\"é\": \"café €\", \"clef\": \"\u{1d11e}\", \"ls\": \"a\u{2028}b\"}").unwrap(),
            r#"{"clef":"\ud834\udd1e","ls":"a\u2028b","\u00e9":"caf\u00e9 \u20ac"}"#
        );
    }

    #[test]
    fn floats_are_refused() {
        assert!(py(r#"{"latency": 1.5}"#).is_err());
        assert!(py(r#"[1e21]"#).is_err());
    }

    #[test]
    fn jsonrpc_parsing_matches_the_regex() {
        let re = jsonrpc_pattern();
        let m = "JSONRPC_L7_REQUEST decision=allow rule_methods=tools/call tools=read_file http_method=POST";
        assert_eq!(parse_jsonrpc(&re, m), Some(("allow".into(), "tools/call".into(), "read_file".into())));
        assert_eq!(parse_jsonrpc(&re, "JSONRPC_L7_REQUEST decision= rule_methods=x tools=y"), None);
        assert_eq!(parse_jsonrpc(&re, "CONNECT denied example.com:443"), None);
    }
}
