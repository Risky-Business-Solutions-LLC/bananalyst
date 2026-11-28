//! Append-only, hash-chained audit log.
//!
//! Each entry's hash is
//! `SHA-256("bananalyst-audit-v1\n" || canonical_json(entry without "hash"))`,
//! and each entry carries the previous entry's hash, starting from 64 zeros.
//! Changing, removing or reordering any entry breaks every later link, which
//! [`AuditLog::verify`] reports. The algorithm is documented in
//! EVIDENCE_BUNDLE.md so that anyone can check an exported log independently.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::util::{canonical_json, rfc3339, sha256_hex};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const DOMAIN_TAG: &str = "bananalyst-audit-v1\n";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    Human,
    Ai,
    System,
    Plugin,
}

impl ActorKind {
    fn code(self) -> &'static str {
        match self {
            ActorKind::Human => "human",
            ActorKind::Ai => "ai",
            ActorKind::System => "system",
            ActorKind::Plugin => "plugin",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub seq: u64,
    /// RFC 3339 UTC with microseconds (kept as text so the hash is stable).
    pub at: String,
    pub actor: String,
    pub actor_kind: ActorKind,
    pub action: String,
    pub details: Value,
    pub prev_hash: String,
    pub hash: String,
}

impl AuditEntry {
    /// The JSON object that is hashed (every field except `hash`).
    pub fn hashed_body(&self) -> Value {
        json!({
            "seq": self.seq,
            "at": self.at,
            "actor": self.actor,
            "actor_kind": self.actor_kind.code(),
            "action": self.action,
            "details": self.details,
            "prev_hash": self.prev_hash,
        })
    }

    pub fn compute_hash(&self) -> String {
        let mut data = String::from(DOMAIN_TAG);
        data.push_str(&canonical_json(&self.hashed_body()));
        sha256_hex(data.as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum AuditError {
    #[error("audit entry {seq} has sequence number {found}")]
    BadSequence { seq: u64, found: u64 },
    #[error("audit entry {seq} does not link to the entry before it")]
    BrokenLink { seq: u64 },
    #[error("audit entry {seq} has been altered (hash mismatch)")]
    HashMismatch { seq: u64 },
}

/// The log. Entries can only be added through [`AuditLog::append`]; there is
/// no API to change or remove one.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(transparent)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    pub fn new() -> AuditLog {
        AuditLog { entries: Vec::new() }
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn head_hash(&self) -> &str {
        self.entries.last().map(|e| e.hash.as_str()).unwrap_or(GENESIS_HASH)
    }

    pub fn append(&mut self, actor: &str, actor_kind: ActorKind, action: &str, details: Value) -> &AuditEntry {
        let mut entry = AuditEntry {
            seq: self.entries.len() as u64,
            at: rfc3339(&Utc::now()),
            actor: actor.to_string(),
            actor_kind,
            action: action.to_string(),
            details,
            prev_hash: self.head_hash().to_string(),
            hash: String::new(),
        };
        entry.hash = entry.compute_hash();
        self.entries.push(entry);
        self.entries.last().expect("just pushed")
    }

    /// Check every link and hash in the chain.
    pub fn verify(&self) -> Result<(), AuditError> {
        verify_entries(&self.entries)
    }

    /// Incrementally check entries starting from `start_seq`, assuming
    /// `0..start_seq` was already verified. Falls back to full verification if
    /// `start_seq` is out of range.
    pub fn verify_from(&self, start_seq: usize) -> Result<(), AuditError> {
        if start_seq == 0 || start_seq > self.entries.len() {
            return self.verify();
        }
        let mut prev = self.entries[start_seq - 1].hash.clone();
        for (offset, e) in self.entries[start_seq..].iter().enumerate() {
            let seq = (start_seq + offset) as u64;
            if e.seq != seq {
                return Err(AuditError::BadSequence { seq, found: e.seq });
            }
            if e.prev_hash != prev {
                return Err(AuditError::BrokenLink { seq });
            }
            if e.compute_hash() != e.hash {
                return Err(AuditError::HashMismatch { seq });
            }
            prev = e.hash.clone();
        }
        Ok(())
    }

    /// One JSON object per line, for export.
    pub fn to_jsonl(&self) -> String {
        let mut s = String::new();
        for e in &self.entries {
            s.push_str(&serde_json::to_string(e).expect("audit entry serialises"));
            s.push('\n');
        }
        s
    }

    #[cfg(test)]
    pub(crate) fn entries_mut_for_test(&mut self) -> &mut Vec<AuditEntry> {
        &mut self.entries
    }
}

pub fn verify_entries(entries: &[AuditEntry]) -> Result<(), AuditError> {
    let mut prev = GENESIS_HASH.to_string();
    for (i, e) in entries.iter().enumerate() {
        let seq = i as u64;
        if e.seq != seq {
            return Err(AuditError::BadSequence { seq, found: e.seq });
        }
        if e.prev_hash != prev {
            return Err(AuditError::BrokenLink { seq });
        }
        if e.compute_hash() != e.hash {
            return Err(AuditError::HashMismatch { seq });
        }
        prev = e.hash.clone();
    }
    Ok(())
}

/// Parse and verify a JSON Lines audit log (as written into a bundle).
pub fn verify_jsonl(text: &str) -> Result<usize, String> {
    let mut entries = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        crate::util::reject_duplicate_json_keys(line).map_err(|err| format!("line {}: {err}", n + 1))?;
        let e: AuditEntry = serde_json::from_str(line).map_err(|err| format!("line {}: {err}", n + 1))?;
        entries.push(e);
    }
    verify_entries(&entries).map_err(|e| e.to_string())?;
    Ok(entries.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> AuditLog {
        let mut log = AuditLog::new();
        log.append("S.A.", ActorKind::Human, "case_created", json!({"name": "Test"}));
        log.append("S.A.", ActorKind::Human, "lookup_run", json!({"lookup": "dns", "inputs": ["a.example"]}));
        log.append("system", ActorKind::System, "case_saved", json!({}));
        log
    }

    #[test]
    fn chain_links_and_verifies() {
        let log = sample();
        assert_eq!(log.len(), 3);
        assert_eq!(log.entries()[0].prev_hash, GENESIS_HASH);
        assert_eq!(log.entries()[1].prev_hash, log.entries()[0].hash);
        assert_eq!(log.entries()[2].prev_hash, log.entries()[1].hash);
        assert!(log.verify().is_ok());
    }

    #[test]
    fn altered_details_are_detected() {
        let mut log = sample();
        log.entries_mut_for_test()[1].details = json!({"lookup": "dns", "inputs": ["b.example"]});
        assert_eq!(log.verify(), Err(AuditError::HashMismatch { seq: 1 }));
    }

    #[test]
    fn rehashed_entry_breaks_the_next_link() {
        let mut log = sample();
        let e = &mut log.entries_mut_for_test()[1];
        e.actor = "someone else".into();
        e.hash = e.compute_hash();
        assert_eq!(log.verify(), Err(AuditError::BrokenLink { seq: 2 }));
    }

    #[test]
    fn removed_entry_is_detected() {
        let mut log = sample();
        log.entries_mut_for_test().remove(1);
        assert_eq!(log.verify(), Err(AuditError::BadSequence { seq: 1, found: 2 }));
    }

    #[test]
    fn reordered_entries_are_detected() {
        let mut log = sample();
        log.entries_mut_for_test().swap(0, 1);
        assert!(log.verify().is_err());
    }

    #[test]
    fn jsonl_round_trip_verifies() {
        let log = sample();
        assert_eq!(verify_jsonl(&log.to_jsonl()), Ok(3));
        let tampered = log.to_jsonl().replace("case_saved", "case_deleted");
        assert!(verify_jsonl(&tampered).is_err());
    }

    #[test]
    fn hash_is_independent_of_key_order() {
        let mut a = AuditLog::new();
        a.append("x", ActorKind::Human, "edit", json!({"a": 1, "b": 2}));
        let e = a.entries()[0].clone();
        let mut reordered = e.clone();
        reordered.details = serde_json::from_str(r#"{"b":2,"a":1}"#).unwrap();
        assert_eq!(e.compute_hash(), reordered.compute_hash());
    }

    #[test]
    fn incremental_verify_from_matches_full_and_catches_tampering() {
        let mut log = sample();
        assert!(log.verify_from(0).is_ok());
        assert!(log.verify_from(2).is_ok());
        assert!(log.verify_from(3).is_ok());
        log.append("S.A.", ActorKind::Human, "extra", json!({"n": 4}));
        assert!(log.verify_from(3).is_ok());
        log.entries_mut_for_test()[3].details = json!({"n": 999});
        assert_eq!(log.verify_from(3), Err(AuditError::HashMismatch { seq: 3 }));
        // Out-of-range start_seq falls back cleanly to full verification.
        assert_eq!(log.verify_from(99), Err(AuditError::HashMismatch { seq: 3 }));
    }
}
