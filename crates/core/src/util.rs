//! Small shared helpers: hashing, canonical JSON, text shortening.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::path::PathBuf;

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

/// The home folder of the person at this computer.
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)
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

/// True if [`sanitize_display`] strips `c` (bidirectional override/mark
/// characters and non-newline/non-tab control characters). Shared with the AI
/// verbatim quote verifier so quotes copied from sanitized prompts still match
/// unmodified Arabic/RTL evidence bytes.
pub fn is_stripped_display_char(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}')
        || (c.is_control() && c != '\n' && c != '\t')
}

/// Make a string safe to show as plain text: drop control characters (other
/// than newline and tab) and bidirectional overrides, which collected content
/// can use to disguise what it says.
pub fn sanitize_display(s: &str) -> String {
    s.chars().filter(|c| !is_stripped_display_char(*c)).collect()
}

/// The digits before and after the point, without zeros that say nothing.
/// None when `s` is anything but a plain decimal number.
fn decimal_parts(s: &str) -> Option<(&str, &str)> {
    let (whole, fraction) = s.split_once('.').unwrap_or((s, ""));
    let digits = |x: &str| x.bytes().all(|b| b.is_ascii_digit());
    (digits(whole) && digits(fraction) && whole.len() + fraction.len() > 0).then(|| (whole.trim_start_matches('0'), fraction.trim_end_matches('0')))
}

/// Compare two amounts written as decimal numbers, exactly and at any length.
pub fn compare_decimals(a: &str, b: &str) -> Option<Ordering> {
    let ((aw, af), (bw, bf)) = (decimal_parts(a)?, decimal_parts(b)?);
    Some(aw.len().cmp(&bw.len()).then_with(|| aw.cmp(bw)).then_with(|| af.cmp(bf)))
}

/// Add two amounts written as decimal numbers, exactly and at any length.
pub fn add_decimals(a: &str, b: &str) -> Option<String> {
    let ((aw, af), (bw, bf)) = (decimal_parts(a)?, decimal_parts(b)?);
    let (whole, places) = (aw.len().max(bw.len()), af.len().max(bf.len()));
    let line_up = |w: &str, f: &str| format!("{w:0>whole$}{f:0<places$}");
    let mut carry = 0;
    let mut sum: Vec<char> = Vec::with_capacity(whole + places + 1);
    for (x, y) in line_up(aw, af).bytes().zip(line_up(bw, bf).bytes()).rev() {
        let digit = (x - b'0') + (y - b'0') + carry;
        sum.push(char::from(b'0' + digit % 10));
        carry = digit / 10;
    }
    sum.push(char::from(b'0' + carry));
    let sum: String = sum.into_iter().rev().collect();
    let (w, f) = sum.split_at(sum.len() - places);
    let (w, f) = (w.trim_start_matches('0'), f.trim_end_matches('0'));
    let w = if w.is_empty() { "0" } else { w };
    Some(if f.is_empty() { w.to_string() } else { format!("{w}.{f}") })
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
    use serde_json::json;

    #[test]
    fn decimal_sums_are_exact_at_any_length() {
        let add = |a: &str, b: &str| add_decimals(a, b).unwrap();
        assert_eq!(add("1000", "500"), "1500");
        assert_eq!(add("0.1", "0.2"), "0.3");
        assert_eq!(add("99.95", "0.05"), "100");
        assert_eq!(add("0", "0.000"), "0");
        assert_eq!(add("0.000000000000000001", "123456789012345678901234567890"), "123456789012345678901234567890.000000000000000001");
        for not_a_number in ["", ".", "-1", "1e5", "1.2.3", "1,000"] {
            assert_eq!(add_decimals(not_a_number, "1"), None, "{not_a_number}");
        }
        let order = |a: &str, b: &str| compare_decimals(a, b).unwrap();
        assert_eq!(order("9", "10"), Ordering::Less);
        assert_eq!(order("0.5", "0.49"), Ordering::Greater);
        assert_eq!(order("007.50", "7.5"), Ordering::Equal);
        assert_eq!(order("0.000", "0"), Ordering::Equal);
    }

    #[test]
    fn a_fault_in_guarded_work_is_an_error_like_any_other() {
        assert_eq!(guarded("The work", || Ok(3)), Ok(3));
        assert_eq!(guarded::<()>("The work", || Err("no answer".into())), Err("no answer".into()));
        let fault = guarded::<()>("The work", || panic!("a made-up\n fault"));
        assert_eq!(fault, Err("The work stopped because of an internal error (a made-up fault)".into()));
    }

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
