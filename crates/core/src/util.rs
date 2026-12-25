//! Small shared helpers: hashing, canonical JSON, text shortening.

use std::collections::BTreeSet;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn sha256_raw(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// RFC 3339 UTC time with microseconds and a `Z` suffix. Used wherever a time
/// is hashed, so the text form is fixed.
pub fn rfc3339(t: &DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// Canonical JSON: object keys sorted by their UTF-8 bytes at every level, no
/// insignificant whitespace, strings escaped as serde_json does. Used for
/// every hash over structured data. This matches RFC 8785 (JCS) for the
/// values Bananalyst hashes (strings, integers, booleans, null, arrays and
/// objects; no floating-point numbers are ever hashed).
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("string serialises"));
                out.push(':');
                write_canonical(&map[*k], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other).expect("scalar serialises")),
    }
}

/// Shorten text to at most `max` characters, adding an ellipsis.
pub fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('\u{2026}');
        t
    }
}

/// The start of `s`, at most `max_bytes` long, never ending in the middle of
/// a character.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Shorten a hash for display: "9f2c…e81a".
pub fn short_hash(h: &str) -> String {
    if h.len() <= 12 || !h.is_ascii() {
        h.to_string()
    } else {
        format!("{}\u{2026}{}", &h[..4], &h[h.len() - 4..])
    }
}

/// Make a string safe to show as plain text: drop control characters (other
/// than newline and tab) and bidirectional overrides, which collected content
/// can use to disguise what it says.
pub fn sanitize_display(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !matches!(*c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}')
                && (!c.is_control() || *c == '\n' || *c == '\t')
        })
        .collect()
}

/// Do work that depends on something from outside (an answer, a file), so that
/// a panic in it becomes an error like any other. `what` starts the message.
pub fn guarded<T>(what: &str, work: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).unwrap_or_else(|panic| {
        let detail = panic.downcast_ref::<String>().cloned().or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
        let detail = detail.split_whitespace().collect::<Vec<_>>().join(" ");
        Err(format!("{what} stopped because of an internal error ({})", shorten(&detail, 200)))
    })
}

/// Make a string safe for use as a single file name component.
pub fn safe_file_name(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '-' })
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '-');
    let t = if trimmed.is_empty() { "case" } else { trimmed };
    shorten(t, 60).replace('\u{2026}', "")
}

/// Reject JSON text that contains duplicate object keys at any nesting depth,
/// preventing parser-differential attacks between typed Rust structs and Python dicts.
pub fn reject_duplicate_json_keys(text: &str) -> Result<(), String> {
    struct NoDupJson;
    impl<'de> DeserializeSeed<'de> for NoDupJson {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = ();
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("any JSON value without duplicate object keys")
                }
                fn visit_bool<E>(self, _: bool) -> Result<(), E> { Ok(()) }
                fn visit_i64<E>(self, _: i64) -> Result<(), E> { Ok(()) }
                fn visit_u64<E>(self, _: u64) -> Result<(), E> { Ok(()) }
                fn visit_f64<E>(self, _: f64) -> Result<(), E> { Ok(()) }
                fn visit_str<E>(self, _: &str) -> Result<(), E> { Ok(()) }
                fn visit_string<E>(self, _: String) -> Result<(), E> { Ok(()) }
                fn visit_none<E>(self, ) -> Result<(), E> { Ok(()) }
                fn visit_unit<E>(self, ) -> Result<(), E> { Ok(()) }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
                    while seq.next_element_seed(NoDupJson)?.is_some() {}
                    Ok(())
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                    let mut seen = BTreeSet::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if !seen.insert(key.clone()) {
                            return Err(serde::de::Error::custom(format!("duplicate JSON key: {key}")));
                        }
                        map.next_value_seed(NoDupJson)?;
                    }
                    Ok(())
                }
            }
            let _ = IgnoredAny;
            deserializer.deserialize_any(V)
        }
    }
    let mut de = serde_json::Deserializer::from_str(text);
    NoDupJson.deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fault_in_guarded_work_is_an_error_like_any_other() {
        assert_eq!(guarded("The work", || Ok(3)), Ok(3));
        assert_eq!(guarded::<()>("The work", || Err("no answer".into())), Err("no answer".into()));
        let fault = guarded::<()>("The work", || {
            let nothing: Option<u8> = None;
            nothing.expect("a made-up\n fault");
            Ok(())
        });
        assert_eq!(fault, Err("The work stopped because of an internal error (a made-up fault)".into()));
    }
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_keys_recursively() {
        let v = json!({"b": 1, "a": {"z": [true, null], "y": "x"}});
        assert_eq!(canonical_json(&v), r#"{"a":{"y":"x","z":[true,null]},"b":1}"#);
    }

    #[test]
    fn sanitize_removes_bidi_overrides() {
        assert_eq!(sanitize_display("ab\u{202E}cd\u{0007}"), "abcd");
    }
}
