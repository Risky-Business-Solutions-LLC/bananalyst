//! Undo and redo for canvas work.
//!
//! Before each change the app records a checkpoint: a copy of the parts of
//! the case the analyst edits on the canvas (entities, relationships,
//! groups, claims and the decisions on lookup results). Undo puts the
//! previous copy back and keeps the current one for redo.
//!
//! The audit log is never rolled back: undo and redo are themselves written
//! to it, so the record of what happened stays complete. Raw evidence is
//! kept too; undoing lookup results only takes their items off the canvas.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde_json::json;

use crate::case::Case;
use crate::model::*;

/// Most undo steps kept per session.
pub const MAX_STEPS: usize = 60;

type DecisionRecord = (Decision, Option<String>, Option<DateTime<Utc>>);

#[derive(Clone, Debug)]
struct Snapshot {
    label: String,
    entities: Vec<Entity>,
    relationships: Vec<Relationship>,
    groups: Vec<CanvasGroup>,
    claims: Vec<Claim>,
    decisions: HashMap<Id, DecisionRecord>,
}

#[derive(Clone, Debug, Default)]
pub struct History {
    undo: Vec<Snapshot>,
    redo: Vec<Snapshot>,
}

impl History {
    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }
    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }
    /// What the next undo would undo.
    pub fn undo_label(&self) -> Option<&str> {
        self.undo.last().map(|s| s.label.as_str())
    }
    pub fn redo_label(&self) -> Option<&str> {
        self.redo.last().map(|s| s.label.as_str())
    }
    pub fn clear(&mut self) {
        self.undo.clear();
        self.redo.clear();
    }
}

fn snapshot(case: &Case, label: &str) -> Snapshot {
    let mut decisions = HashMap::new();
    for run in &case.runs {
        for r in &run.results {
            decisions.insert(r.id, (r.decision, r.decided_by.clone(), r.decided_at));
        }
    }
    Snapshot {
        label: label.to_string(),
        entities: case.entities.clone(),
        relationships: case.relationships.clone(),
        groups: case.groups.clone(),
        claims: case.claims.clone(),
        decisions,
    }
}

fn restore(case: &mut Case, s: Snapshot) {
    case.entities = s.entities;
    case.relationships = s.relationships;
    case.groups = s.groups;
    case.claims = s.claims;
    let who = format!("{} (undone)", case.analyst);
    for run in &mut case.runs {
        for r in &mut run.results {
            match s.decisions.get(&r.id) {
                Some((d, by, at)) => {
                    r.decision = *d;
                    r.decided_by = by.clone();
                    r.decided_at = *at;
                }
                // Accepted after the checkpoint and now taken back: the
                // result no longer backs anything on the canvas.
                None if r.decision == Decision::Accepted => {
                    r.decision = Decision::Rejected;
                    r.decided_by = Some(who.clone());
                    r.decided_at = Some(Utc::now());
                }
                None => {}
            }
        }
    }
    case.rebuild_index();
}

impl Case {
    /// Record a checkpoint before a change, so it can be undone.
    pub fn checkpoint(&mut self, label: &str) {
        let s = snapshot(self, label);
        self.history.undo.push(s);
        if self.history.undo.len() > MAX_STEPS {
            self.history.undo.remove(0);
        }
        self.history.redo.clear();
    }

    /// Drop the last checkpoint when the change it guarded did nothing.
    pub fn discard_checkpoint(&mut self) {
        self.history.undo.pop();
    }

    /// Undo the last change. Returns what was undone.
    pub fn undo(&mut self) -> Option<String> {
        let prev = self.history.undo.pop()?;
        let label = prev.label.clone();
        let now = snapshot(self, &label);
        self.history.redo.push(now);
        restore(self, prev);
        self.log("undo", json!({"undone": label, "entities": self.entities.len(), "relationships": self.relationships.len()}));
        Some(label)
    }

    /// Redo the last undone change. Returns what was redone.
    pub fn redo(&mut self) -> Option<String> {
        let next = self.history.redo.pop()?;
        let label = next.label.clone();
        let now = snapshot(self, &label);
        self.history.undo.push(now);
        restore(self, next);
        self.log("redo", json!({"redone": label, "entities": self.entities.len(), "relationships": self.relationships.len()}));
        Some(label)
    }
}
