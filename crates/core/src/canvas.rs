//! Canvas operations: adding items where the analyst drops or pastes them,
//! drawing links, changing types, bookmarks, weights, folding large lookup
//! results into groups, deleting, and copying items between cases. Plus the
//! selection helpers the canvas uses (neighbours, children, parents, same
//! type, invert, find).
//!
//! Items the analyst types or pastes are theirs: they go straight onto the
//! canvas as confirmed, with the analyst as their provenance (and the pasted
//! text kept as evidence when there was a block of text). Every change is
//! audit-logged; positions are view state and are not.

use std::collections::{HashMap, HashSet};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::case::{Case, CaseError};
use crate::model::*;
use crate::util::sha256_hex;

/// Lookup results of one type above this count are folded into a group.
pub const FOLD_THRESHOLD: usize = 25;

/// Property set on items whose type was guessed, so the app offers to change it.
pub const GUESSED_TYPE: &str = "type.guessed";

/// An item the analyst adds by typing, pasting or dropping a type.
#[derive(Clone, Debug, Default)]
pub struct NewItem {
    pub kind: Option<EntityKind>,
    pub value: String,
    pub label: Option<String>,
    pub pos: Option<(f32, f32)>,
    /// Pasted text the item came from.
    pub evidence: Vec<Id>,
    pub assumed_country: Option<String>,
    /// The type is a guess (shown with a one-click type chooser).
    pub guessed: bool,
    pub properties: Vec<(String, String)>,
}

impl NewItem {
    pub fn new(kind: EntityKind, value: &str) -> NewItem {
        NewItem { kind: Some(kind), value: value.to_string(), ..Default::default() }
    }
    pub fn at(mut self, x: f32, y: f32) -> NewItem {
        self.pos = Some((x, y));
        self
    }
    pub fn from_candidate(c: &crate::detect::Candidate) -> NewItem {
        NewItem {
            kind: Some(c.kind),
            value: c.value.clone(),
            label: c.label.clone(),
            assumed_country: c.assumed_country.clone(),
            guessed: !c.sure,
            properties: c.properties.clone(),
            ..Default::default()
        }
    }
}

/// What the clipboard holds when items are copied from a canvas.
#[derive(Serialize, Deserialize)]
struct Clip {
    bananalyst_clipboard: u32,
    case: String,
    entities: Vec<Entity>,
    relationships: Vec<Relationship>,
}

impl Case {
    /// Add an item the analyst typed, pasted or dropped. It is confirmed
    /// (the analyst entered it), except a national phone number read with an
    /// assumed country, which stays unreviewed until checked. If the item is
    /// already in the case, that one is returned (and placed, if it had no
    /// position yet).
    pub fn add_item(&mut self, item: NewItem) -> Result<Id, CaseError> {
        // The most specific type, before anything is logged.
        let kind = item.kind.unwrap_or(EntityKind::Other).refined(&item.value);
        let v = kind.normalise(&item.value);
        if v.is_empty() {
            return Err(CaseError::Invalid("the value is empty".into()));
        }
        if let Some(id) = self.find_entity(kind, &v).map(|e| e.id) {
            let e = self.entity_mut(id).expect("found");
            if e.canvas.is_none() {
                e.canvas = item.pos.map(|(x, y)| CanvasPos { x, y, pinned: false });
            }
            return Ok(id);
        }
        let mut prov = Provenance::human(&self.analyst);
        prov.evidence_ids = item.evidence.clone();
        let label = item.label.as_deref().map(str::trim).filter(|l| !l.is_empty());
        let mut e = Entity::new(kind, &v, label, prov);
        let from = e.provenance.first().map(|p| p.id);
        for (k, val) in &item.properties {
            e.set_property(k, val, from);
        }
        if let Some(cc) = &item.assumed_country {
            e.set_property("phone.format", "national", from);
            e.set_property("phone.country_assumed", &format!("{cc} (unconfirmed: check the country)"), from);
        }
        if item.guessed {
            e.set_property(GUESSED_TYPE, &format!("{} (guessed; check it)", kind.label()), from);
        }
        if item.assumed_country.is_none() {
            e.review = Review { status: ReviewStatus::Confirmed, by: Some(self.analyst.clone()), at: Some(Utc::now()), first_by: None, first_at: None };
        }
        e.canvas = item.pos.map(|(x, y)| CanvasPos { x, y, pinned: false });
        let id = e.id;
        self.log(
            "entity_added",
            json!({"entity_id": id, "kind": kind, "value": e.value, "method": "human", "evidence_ids": item.evidence,
                   "type_guessed": item.guessed, "country_assumed": item.assumed_country}),
        );
        self.push_entity(e);
        Ok(id)
    }

    /// Change an item's type (for example a guessed "Username" that is
    /// really a "Person"). Fails if an item of that type and value exists.
    pub fn change_kind(&mut self, id: Id, kind: EntityKind) -> Result<(), CaseError> {
        let e = self.entity(id).ok_or(CaseError::NotFound("entity".into()))?;
        let old = e.kind;
        let value = kind.normalise(&e.value);
        if old == kind {
            return Ok(());
        }
        if self.entities.iter().any(|x| x.id != id && x.kind == kind && x.value == value) {
            return Err(CaseError::Invalid(format!("a {} \u{201c}{value}\u{201d} is already in the case", kind.label().to_lowercase())));
        }
        let e = self.entity_mut(id).expect("checked");
        e.kind = kind;
        if e.label == e.value {
            e.label = value.clone();
        }
        e.value = value;
        e.properties.retain(|p| p.key != GUESSED_TYPE);
        self.rebuild_index();
        self.log("kind_changed", json!({"entity_id": id, "from": old, "to": kind}));
        Ok(())
    }

    /// Rename an item's label (its value stays).
    pub fn set_label(&mut self, id: Id, label: &str) -> Result<(), CaseError> {
        let label = label.trim();
        let e = self.entity_mut(id).ok_or(CaseError::NotFound("entity".into()))?;
        if label.is_empty() || e.label == label {
            return Ok(());
        }
        let old = std::mem::replace(&mut e.label, label.to_string());
        self.log("label_changed", json!({"entity_id": id, "from": old, "to": label}));
        Ok(())
    }

    /// Draw a link between two items. A blank label makes a plain link.
    pub fn add_link(&mut self, from: Id, to: Id, label: &str) -> Result<Id, CaseError> {
        if from == to {
            return Err(CaseError::Invalid("a link needs two different items".into()));
        }
        if self.entity(from).is_none() || self.entity(to).is_none() {
            return Err(CaseError::NotFound("link endpoint".into()));
        }
        let kind = link_kind(label);
        if let Some(r) = self.relationships.iter().find(|r| r.from == from && r.to == to && r.kind == kind) {
            return Ok(r.id);
        }
        let mut r = Relationship::new(&kind, from, to, Provenance::human(&self.analyst));
        r.review = Review { status: ReviewStatus::Confirmed, by: Some(self.analyst.clone()), at: Some(Utc::now()), first_by: None, first_at: None };
        let id = r.id;
        self.log("relationship_added", json!({"relationship_id": id, "kind": kind, "from": from, "to": to, "method": "human"}));
        self.push_relationship(r);
        Ok(id)
    }

    /// Change a link's label.
    pub fn set_link_label(&mut self, id: Id, label: &str) -> Result<(), CaseError> {
        let kind = link_kind(label);
        let r = self.relationships.iter_mut().find(|r| r.id == id).ok_or(CaseError::NotFound("relationship".into()))?;
        if r.kind == kind {
            return Ok(());
        }
        let old = std::mem::replace(&mut r.kind, kind.clone());
        self.log("link_label_changed", json!({"relationship_id": id, "from": old, "to": kind}));
        Ok(())
    }

    /// Flip a link's direction (`from` <-> `to`).
    pub fn reverse_relationship(&mut self, id: Id) -> Result<(), CaseError> {
        let r = self.relationship_mut(id).ok_or(CaseError::NotFound("relationship".into()))?;
        std::mem::swap(&mut r.from, &mut r.to);
        let (from, to) = (r.from, r.to);
        self.log("link_reversed", json!({"relationship_id": id, "from": from, "to": to}));
        Ok(())
    }

    /// Merge one or more duplicate entities into `keep_id`, preserving all
    /// provenance, properties, aliases, notes, bookmarks, claim citations, and
    /// relationships (rewiring endpoints, dropping newly formed self-loops,
    /// and combining links that state the same fact).
    pub fn merge_entities(&mut self, keep_id: Id, merge_ids: &[Id]) -> Result<usize, CaseError> {
        if self.entity(keep_id).is_none() {
            return Err(CaseError::NotFound("entity".into()));
        }
        let mut merge_set: HashSet<Id> = HashSet::new();
        let mut absorbed: Vec<Entity> = Vec::new();
        for &id in merge_ids {
            if id != keep_id && merge_set.insert(id) {
                if let Some(e) = self.entity(id) {
                    absorbed.push(e.clone());
                }
            }
        }
        if absorbed.is_empty() {
            return Ok(0);
        }

        // 1. Fold metadata, aliases, properties, provenance, and notes onto `keep_id`.
        let mut merged_audit: Vec<serde_json::Value> = Vec::with_capacity(absorbed.len());
        if let Some(keep) = self.entity_mut(keep_id) {
            for e in &absorbed {
                merged_audit.push(json!({"entity_id": e.id, "kind": e.kind, "value": e.value, "label": e.label}));
                let first_prov = e.provenance.first().map(|p| p.id);
                if !e.value.eq_ignore_ascii_case(&keep.value) {
                    keep.set_property("alias", &e.value, first_prov);
                }
                if !e.label.eq_ignore_ascii_case(&keep.label) && !e.label.eq_ignore_ascii_case(&keep.value) && !e.label.eq_ignore_ascii_case(&e.value) {
                    keep.set_property("alias", &e.label, first_prov);
                }
                for p in &e.properties {
                    keep.set_property(&p.key, &p.value, p.from);
                }
                for prov in &e.provenance {
                    if !keep.provenance.iter().any(|x| x.id == prov.id) {
                        keep.provenance.push(prov.clone());
                    }
                }
                if !e.notes.trim().is_empty() {
                    if keep.notes.trim().is_empty() {
                        keep.notes = e.notes.clone();
                    } else if !keep.notes.contains(e.notes.trim()) {
                        keep.notes.push_str("\n\n");
                        keep.notes.push_str(e.notes.trim());
                    }
                }
                if e.bookmark {
                    keep.bookmark = true;
                }
            }
        }

        // 2. Rewire relationships and drop self-loops. Links that state the
        // same fact become one; a payment of another sum or day stays.
        let mut kept: Vec<Relationship> = Vec::with_capacity(self.relationships.len());
        let mut parallel: HashMap<(Id, Id, Option<Id>, String), Vec<usize>> = HashMap::new();
        let (mut combined, mut dropped) = (Vec::new(), Vec::new());
        for mut r in std::mem::take(&mut self.relationships) {
            // What two addresses moved in one transaction are two facts, also
            // when the addresses become one item.
            let address = if self.is_transaction(r.to) { Some(r.from) } else { self.is_transaction(r.from).then_some(r.to) };
            for end in [&mut r.from, &mut r.to] {
                if merge_set.contains(end) {
                    *end = keep_id;
                }
            }
            if r.from == r.to {
                dropped.push(r.id);
                continue;
            }
            if r.from != keep_id && r.to != keep_id {
                kept.push(r);
                continue;
            }
            let rejected = |r: &Relationship| r.review.status == ReviewStatus::Rejected;
            let others = parallel.entry((r.from, r.to, address, r.kind.clone())).or_default();
            let same = others.iter().copied().find(|&i| {
                rejected(&kept[i]) == rejected(&r) && kept[i].same_fact(&r, address.is_some())
            });
            match same {
                Some(i) => {
                    combined.push(json!({"relationship_id": r.id, "into": kept[i].id}));
                    kept[i].absorb(r);
                }
                None => {
                    others.push(kept.len());
                    kept.push(r);
                }
            }
        }
        self.relationships = kept;

        // 3. Update groups and claim citations.
        for g in &mut self.groups {
            let mut touched = false;
            for m in &mut g.members {
                if merge_set.contains(m) {
                    *m = keep_id;
                    touched = true;
                }
            }
            if touched {
                let mut seen_m = HashSet::new();
                g.members.retain(|m| seen_m.insert(*m));
            }
            if g.anchor.map(|a| merge_set.contains(&a)).unwrap_or(false) {
                g.anchor = Some(keep_id);
            }
        }
        self.groups.retain(|g| !g.members.is_empty());

        for c in &mut self.claims {
            let mut touched = false;
            for eid in &mut c.entity_ids {
                if merge_set.contains(eid) {
                    *eid = keep_id;
                    touched = true;
                }
            }
            if touched {
                let mut seen_e = HashSet::new();
                c.entity_ids.retain(|e| seen_e.insert(*e));
            }
        }

        // 4. Remove absorbed entities and rebuild hash indices.
        let count = absorbed.len();
        self.entities.retain(|e| !merge_set.contains(&e.id));
        self.rebuild_index();
        self.log("entities_merged", json!({"keep_id": keep_id, "merged": merged_audit, "links_combined": combined, "links_dropped": dropped}));
        Ok(count)
    }

    pub fn set_bookmark(&mut self, id: Id, on: bool) -> Result<(), CaseError> {
        let e = self.entity_mut(id).ok_or(CaseError::NotFound("entity".into()))?;
        if e.bookmark != on {
            e.bookmark = on;
            self.log("bookmark_changed", json!({"entity_id": id, "bookmark": on}));
        }
        Ok(())
    }

    pub fn set_weight(&mut self, id: Id, weight: Option<f64>) -> Result<(), CaseError> {
        let weight = weight.filter(|w| w.is_finite());
        let r = self.relationships.iter_mut().find(|r| r.id == id).ok_or(CaseError::NotFound("relationship".into()))?;
        if r.weight != weight {
            r.weight = weight;
            self.log("weight_changed", json!({"relationship_id": id, "weight": weight}));
        }
        Ok(())
    }

    /// Canvas positions (view state: not audit-logged, saved with the case).
    /// Non-finite coordinates (`NaN`/`Infinity`) are ignored so JSON serialization
    /// never writes `null` for `f32` fields.
    pub fn set_positions(&mut self, positions: &[(Id, CanvasPos)]) {
        let map: HashMap<Id, CanvasPos> = positions
            .iter()
            .copied()
            .filter(|(_, p)| p.x.is_finite() && p.y.is_finite())
            .collect();
        for e in &mut self.entities {
            if let Some(p) = map.get(&e.id) {
                e.canvas = Some(*p);
            }
        }
    }

    /// Delete items and the links that touch them. Their evidence stays in
    /// the case; the audit log records what was removed.
    pub fn delete_entities(&mut self, ids: &[Id]) -> usize {
        let set: HashSet<Id> = ids.iter().copied().collect();
        let gone: Vec<(Id, EntityKind, String)> = self.entities.iter().filter(|e| set.contains(&e.id)).map(|e| (e.id, e.kind, e.value.clone())).collect();
        if gone.is_empty() {
            return 0;
        }
        self.entities.retain(|e| !set.contains(&e.id));
        let links_before = self.relationships.len();
        self.relationships.retain(|r| !set.contains(&r.from) && !set.contains(&r.to));
        self.rebuild_index();
        for g in &mut self.groups {
            g.members.retain(|m| !set.contains(m));
            if g.anchor.map(|a| set.contains(&a)).unwrap_or(false) {
                g.anchor = None;
            }
        }
        self.groups.retain(|g| !g.members.is_empty());
        for c in &mut self.claims {
            c.entity_ids.retain(|e| !set.contains(e));
        }
        let n = gone.len();
        let items: Vec<serde_json::Value> = gone.iter().map(|(id, k, v)| json!({"entity_id": id, "kind": k, "value": v})).collect();
        self.log("items_deleted", json!({"entities": items, "links_removed": links_before - self.relationships.len()}));
        n
    }

    pub fn delete_relationships(&mut self, ids: &[Id]) -> usize {
        let set: HashSet<Id> = ids.iter().copied().collect();
        let before = self.relationships.len();
        self.relationships.retain(|r| !set.contains(&r.id));
        let n = before - self.relationships.len();
        if n > 0 {
            self.rebuild_index();
            self.log("links_deleted", json!({"relationship_ids": ids}));
        }
        n
    }

    pub fn rename(&mut self, name: &str) {
        let name = name.trim();
        if !name.is_empty() && name != self.name {
            let old = std::mem::replace(&mut self.name, name.to_string());
            self.log("case_renamed", json!({"from": old, "to": name}));
        }
    }

    pub fn set_results_mode(&mut self, mode: ResultsMode) {
        if self.settings.results_mode != mode {
            self.settings.results_mode = mode;
            self.log("setting_changed", json!({"setting": "results_mode", "value": mode}));
        }
    }

    pub fn set_results_per_lookup(&mut self, n: u32) {
        let n = n.clamp(1, MAX_RESULTS_PER_LOOKUP);
        if self.settings.results_per_lookup != n {
            self.settings.results_per_lookup = n;
            self.log("setting_changed", json!({"setting": "results_per_lookup", "value": n}));
        }
    }

    // ----- lookup results straight onto the canvas -----------------------

    /// Put a finished run's results on the canvas in one undoable step:
    /// accept them (they arrive unreviewed) and fold any type with more than
    /// [`FOLD_THRESHOLD`] new items into a group. Returns the new items.
    pub fn apply_run_to_canvas(&mut self, run_id: Id) -> Result<Vec<Id>, CaseError> {
        let run = self.run(run_id).ok_or(CaseError::NotFound("run".into()))?;
        if run.pending() == 0 {
            return Ok(Vec::new());
        }
        let label = format!("Results of {}", run.title());
        let before: HashSet<Id> = self.entities.iter().map(|e| e.id).collect();
        self.checkpoint(&label);
        self.decide_all(run_id, Decision::Accepted)?;
        let new: Vec<Id> = self.entities.iter().map(|e| e.id).filter(|id| !before.contains(id)).collect();
        self.fold_new_items(run_id, &new, FOLD_THRESHOLD);
        Ok(new)
    }

    /// Fold new items of one type into a group when there are more than
    /// `threshold` of them. Watch-list hits stay on the canvas.
    pub fn fold_new_items(&mut self, run_id: Id, new: &[Id], threshold: usize) -> Vec<Id> {
        let watch = self.watch_index();
        let (title, inputs) = match self.run(run_id) {
            Some(r) => (r.lookup_name.clone(), r.inputs.iter().filter_map(|i| i.entity_id).collect::<Vec<_>>()),
            None => (String::new(), Vec::new()),
        };
        let mut by_kind: HashMap<EntityKind, Vec<Id>> = HashMap::new();
        for id in new {
            if let Some(e) = self.entity(*id) {
                if !watch.contains_key(&(e.kind, e.value.clone())) {
                    by_kind.entry(e.kind).or_default().push(e.id);
                }
            }
        }
        let mut made = Vec::new();
        let mut kinds: Vec<EntityKind> = by_kind.keys().copied().collect();
        kinds.sort();
        for kind in kinds {
            let members = &by_kind[&kind];
            if members.len() <= threshold {
                continue;
            }
            // Anchor at the input the members link to, if there is one.
            let anchor = inputs.iter().copied().find(|a| self.relationships.iter().any(|r| (r.from == *a && members.contains(&r.to)) || (r.to == *a && members.contains(&r.from))));
            let g = CanvasGroup {
                id: new_id(),
                label: format!("{} {} from {title}", members.len(), kind.plural().to_lowercase()),
                kind,
                members: members.clone(),
                anchor,
                open: false,
                run_id: Some(run_id),
            };
            self.log("group_created", json!({"group_id": g.id, "kind": kind, "members": g.members.len(), "run_id": run_id}));
            made.push(g.id);
            self.groups.push(g);
        }
        made
    }

    /// Open (show the members) or close a group.
    pub fn set_group_open(&mut self, id: Id, open: bool) -> Result<(), CaseError> {
        let g = self.groups.iter_mut().find(|g| g.id == id).ok_or(CaseError::NotFound("group".into()))?;
        if g.open != open {
            g.open = open;
            self.log(if open { "group_opened" } else { "group_closed" }, json!({"group_id": id}));
        }
        Ok(())
    }

    /// Dissolve a group; its members stay on the canvas.
    pub fn ungroup(&mut self, id: Id) -> Result<(), CaseError> {
        let before = self.groups.len();
        self.groups.retain(|g| g.id != id);
        if before == self.groups.len() {
            return Err(CaseError::NotFound("group".into()));
        }
        self.log("group_removed", json!({"group_id": id}));
        Ok(())
    }

    /// Group the given items by hand.
    pub fn group_items(&mut self, ids: &[Id], label: &str) -> Result<Id, CaseError> {
        let members: Vec<Id> = ids.iter().copied().filter(|id| self.entity(*id).is_some()).collect();
        if members.len() < 2 {
            return Err(CaseError::Invalid("select at least two items to group".into()));
        }
        let kind = self.entity(members[0]).map(|e| e.kind).unwrap_or(EntityKind::Other);
        let same = members.iter().all(|m| self.entity(*m).map(|e| e.kind) == Some(kind));
        let label = if label.trim().is_empty() {
            if same { format!("{} {}", members.len(), kind.plural().to_lowercase()) } else { format!("{} items", members.len()) }
        } else {
            label.trim().to_string()
        };
        for g in &mut self.groups {
            g.members.retain(|m| !members.contains(m));
        }
        self.groups.retain(|g| !g.members.is_empty());
        let g = CanvasGroup { id: new_id(), label, kind: if same { kind } else { EntityKind::Other }, members, anchor: None, open: false, run_id: None };
        let id = g.id;
        self.log("group_created", json!({"group_id": id, "members": g.members.len(), "method": "human"}));
        self.groups.push(g);
        Ok(id)
    }

    /// Items hidden inside closed groups: member -> group. Watch-list hits
    /// are never hidden.
    pub fn folded(&self) -> HashMap<Id, Id> {
        let watch = self.watch_index();
        self.folded_with_watch(&watch)
    }

    /// As [`Case::folded`], reusing a pre-built watch-list index so callers
    /// (like the UI render loop) do not rebuild it on every frame.
    pub fn folded_with_watch(&self, watch: &HashMap<(EntityKind, String), String>) -> HashMap<Id, Id> {
        let mut m = HashMap::new();
        for g in self.groups.iter().filter(|g| !g.open) {
            for id in &g.members {
                if let Some(e) = self.entity(*id) {
                    if !watch.contains_key(&(e.kind, e.value.clone())) {
                        m.insert(*id, g.id);
                    }
                }
            }
        }
        m
    }

    // ----- findings --------------------------------------------------------

    /// Cite an item in a claim: the item joins the claim, along with its direct
    /// or lookup/link-backed evidence.
    pub fn cite_in_claim(&mut self, claim_id: Id, entity_id: Id) -> Result<(), CaseError> {
        let evidence = self.related_evidence_for(crate::case::ItemRef::Entity(entity_id));
        if self.entity(entity_id).is_none() {
            return Err(CaseError::NotFound("entity".into()));
        }
        let c = self.claims.iter_mut().find(|c| c.id == claim_id).ok_or(CaseError::NotFound("claim".into()))?;
        if !c.entity_ids.contains(&entity_id) {
            c.entity_ids.push(entity_id);
        }
        let mut added = Vec::new();
        for e in evidence {
            if !c.evidence_ids.contains(&e) {
                c.evidence_ids.push(e);
                added.push(e);
            }
        }
        self.log("claim_cites_item", json!({"claim_id": claim_id, "entity_id": entity_id, "evidence_ids": added}));
        Ok(())
    }

    // ----- copy and paste between cases -------------------------------------

    /// Copy items (and the links between them) as clipboard text.
    pub fn copy_items(&self, ids: &[Id]) -> String {
        let set: HashSet<Id> = ids.iter().copied().collect();
        let clip = Clip {
            bananalyst_clipboard: 1,
            case: self.name.clone(),
            entities: self.entities.iter().filter(|e| set.contains(&e.id)).cloned().collect(),
            relationships: self.relationships.iter().filter(|r| set.contains(&r.from) && set.contains(&r.to)).cloned().collect(),
        };
        serde_json::to_string(&clip).unwrap_or_default()
    }

    /// Paste items copied with [`Case::copy_items`], from this case or
    /// another. Items already here gain a provenance record; new ones get
    /// new ids. Evidence stays in the case it came from, so copied
    /// provenance records keep their description but drop evidence links.
    /// Returns the pasted items, or None if the text is not a Bananalyst clip.
    pub fn paste_items(&mut self, text: &str, at: Option<(f32, f32)>) -> Option<Vec<Id>> {
        let clip: Clip = serde_json::from_str(text.trim()).ok().filter(|c: &Clip| c.bananalyst_clipboard == 1)?;
        let mut import = Provenance::new(
            Method::Import { file_name: format!("clipboard (copied from case \u{201c}{}\u{201d})", clip.case), sha256: sha256_hex(text.as_bytes()) },
            &self.analyst,
        );
        import.raw_sha256 = None;
        let (cx, cy) = {
            let pts: Vec<(f32, f32)> = clip.entities.iter().filter_map(|e| e.canvas.map(|p| (p.x, p.y))).collect();
            if pts.is_empty() { (0.0, 0.0) } else { (pts.iter().map(|p| p.0).sum::<f32>() / pts.len() as f32, pts.iter().map(|p| p.1).sum::<f32>() / pts.len() as f32) }
        };
        let mut map: HashMap<Id, Id> = HashMap::new();
        let mut out = Vec::new();
        for (i, mut e) in clip.entities.into_iter().enumerate() {
            let mut prov = import.clone();
            prov.id = new_id();
            if let Some(existing) = self.find_entity(e.kind, &e.value).map(|x| x.id) {
                if let Some(x) = self.entity_mut(existing) {
                    x.provenance.push(prov);
                }
                map.insert(e.id, existing);
                out.push(existing);
                continue;
            }
            let old = e.id;
            e.id = new_id();
            for p in &mut e.provenance {
                p.evidence_ids.clear();
            }
            e.provenance.push(prov);
            for p in &mut e.properties {
                p.from = None;
            }
            e.canvas = match (at, e.canvas) {
                (Some((x, y)), Some(p)) => Some(CanvasPos { x: x + p.x - cx, y: y + p.y - cy, pinned: false }),
                (Some((x, y)), None) => Some(CanvasPos { x: x + (i % 6) as f32 * 160.0, y: y + (i / 6) as f32 * 60.0, pinned: false }),
                (None, p) => p,
            };
            map.insert(old, e.id);
            out.push(e.id);
            self.push_entity(e);
        }
        let mut links = 0;
        for mut r in clip.relationships {
            let (Some(f), Some(t)) = (map.get(&r.from), map.get(&r.to)) else { continue };
            if self.relationships.iter().any(|x| x.from == *f && x.to == *t && x.kind == r.kind) {
                continue;
            }
            r.id = new_id();
            r.from = *f;
            r.to = *t;
            for p in &mut r.provenance {
                p.evidence_ids.clear();
            }
            let mut prov = import.clone();
            prov.id = new_id();
            r.provenance.push(prov);
            self.push_relationship(r);
            links += 1;
        }
        self.log("items_pasted", json!({"from_case": clip.case, "entities": out.len(), "links": links}));
        Some(out)
    }
}

/// A link label as a relationship kind ("" makes a plain link).
pub fn link_kind(label: &str) -> String {
    let t = label.trim();
    if t.is_empty() {
        "linked_to".into()
    } else {
        crate::util::shorten(t, 80)
    }
}

// ----- selection helpers ----------------------------------------------------

/// Items linked to any of `ids`, in either direction.
pub fn neighbours(case: &Case, ids: &[Id]) -> Vec<Id> {
    linked(case, ids, true, true)
}

/// Items that `ids` link to.
pub fn children(case: &Case, ids: &[Id]) -> Vec<Id> {
    linked(case, ids, true, false)
}

/// Items that link to `ids`.
pub fn parents(case: &Case, ids: &[Id]) -> Vec<Id> {
    linked(case, ids, false, true)
}

fn linked(case: &Case, ids: &[Id], outgoing: bool, incoming: bool) -> Vec<Id> {
    let set: HashSet<Id> = ids.iter().copied().collect();
    let mut out: Vec<Id> = Vec::new();
    let mut seen = HashSet::new();
    for r in &case.relationships {
        if outgoing && set.contains(&r.from) && seen.insert(r.to) {
            out.push(r.to);
        }
        if incoming && set.contains(&r.to) && seen.insert(r.from) {
            out.push(r.from);
        }
    }
    out
}

/// Every item of the same types as `ids`.
pub fn same_type(case: &Case, ids: &[Id]) -> Vec<Id> {
    let kinds: HashSet<EntityKind> = ids.iter().filter_map(|id| case.entity(*id).map(|e| e.kind)).collect();
    case.entities.iter().filter(|e| kinds.contains(&e.kind)).map(|e| e.id).collect()
}

/// Every item of one type.
pub fn of_type(case: &Case, kind: EntityKind) -> Vec<Id> {
    case.entities.iter().filter(|e| e.kind == kind).map(|e| e.id).collect()
}

/// The items in `all` that are not in `ids`.
pub fn invert(all: &[Id], ids: &[Id]) -> Vec<Id> {
    let set: HashSet<Id> = ids.iter().copied().collect();
    all.iter().copied().filter(|id| !set.contains(id)).collect()
}

/// Items whose label, value, notes or properties contain every word of the query.
pub fn find(case: &Case, query: &str) -> Vec<Id> {
    let words: Vec<String> = query.split_whitespace().map(|w| w.to_lowercase()).collect();
    if words.is_empty() {
        return Vec::new();
    }
    case.entities
        .iter()
        .filter(|e| {
            let mut hay = format!("{} {} {} {}", e.label, e.value, e.notes, e.kind.label()).to_lowercase();
            for p in &e.properties {
                hay.push(' ');
                hay.push_str(&p.value.to_lowercase());
            }
            words.iter().all(|w| hay.contains(w))
        })
        .map(|e| e.id)
        .collect()
}

/// Distinct neighbours of every entity over links that are not rejected.
fn adjacency(case: &Case) -> HashMap<Id, HashSet<Id>> {
    let mut adj: HashMap<Id, HashSet<Id>> = HashMap::new();
    for r in &case.relationships {
        if r.review.status == ReviewStatus::Rejected || r.from == r.to {
            continue;
        }
        adj.entry(r.from).or_default().insert(r.to);
        adj.entry(r.to).or_default().insert(r.from);
    }
    adj
}

fn live_entities(case: &Case) -> impl Iterator<Item = &crate::model::Entity> {
    case.entities.iter().filter(|e| e.review.status != ReviewStatus::Rejected)
}

/// Leaves: items linked to exactly one other item. With a selection, only the
/// leaves attached to it (the fan of results around a hub); without one, all.
pub fn leaves(case: &Case, ids: &[Id]) -> Vec<Id> {
    let adj = adjacency(case);
    let is_leaf = |id: &Id| adj.get(id).map(|n| n.len() == 1).unwrap_or(false);
    if ids.is_empty() {
        return live_entities(case).map(|e| e.id).filter(is_leaf).collect();
    }
    let sel: HashSet<Id> = ids.iter().copied().collect();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for e in live_entities(case) {
        let attached = adj.get(&e.id).map(|n| n.iter().any(|x| sel.contains(x))).unwrap_or(false);
        if (sel.contains(&e.id) || attached) && is_leaf(&e.id) && seen.insert(e.id) {
            out.push(e.id);
        }
    }
    out
}

/// Similar siblings: items of the same type as `ids` that share a linked item
/// with them (link direction is ignored, since lookups draw it either way).
/// Includes `ids` themselves.
pub fn similar_siblings(case: &Case, ids: &[Id]) -> Vec<Id> {
    let adj = adjacency(case);
    let mut out: Vec<Id> = Vec::new();
    let mut seen: HashSet<Id> = HashSet::new();
    for id in ids {
        let Some(kind) = case.entity(*id).map(|e| e.kind) else { continue };
        if seen.insert(*id) {
            out.push(*id);
        }
        for parent in adj.get(id).into_iter().flatten() {
            for sib in adj.get(parent).into_iter().flatten() {
                let same = case.entity(*sib).map(|e| e.kind == kind && e.review.status != ReviewStatus::Rejected).unwrap_or(false);
                if same && seen.insert(*sib) {
                    out.push(*sib);
                }
            }
        }
    }
    out
}

/// The selection plus everything one link away (repeat to grow further).
pub fn grow(case: &Case, ids: &[Id]) -> Vec<Id> {
    let mut out: Vec<Id> = ids.to_vec();
    let mut seen: HashSet<Id> = ids.iter().copied().collect();
    for n in neighbours(case, ids) {
        let live = case.entity(n).map(|e| e.review.status != ReviewStatus::Rejected).unwrap_or(false);
        if live && seen.insert(n) {
            out.push(n);
        }
    }
    out
}

/// Most items [`path_through`] connects (every pair is searched).
pub const PATH_MAX_ITEMS: usize = 12;

/// The items and links on the shortest paths joining every pair of `ids`
/// (at most [`PATH_MAX_ITEMS`]). `None` when fewer than two are given, too
/// many are given, or no pair is connected.
pub fn path_through(case: &Case, ids: &[Id]) -> Option<(Vec<Id>, Vec<Id>)> {
    if ids.len() < 2 || ids.len() > PATH_MAX_ITEMS {
        return None;
    }
    let mut ents: Vec<Id> = Vec::new();
    let mut rels: Vec<Id> = Vec::new();
    let (mut se, mut sr) = (HashSet::new(), HashSet::new());
    let mut any = false;
    for i in 0..ids.len() {
        for j in i + 1..ids.len() {
            if let Some((e, r)) = shortest_path(case, ids[i], ids[j]) {
                any = true;
                ents.extend(e.into_iter().filter(|x| se.insert(*x)));
                rels.extend(r.into_iter().filter(|x| sr.insert(*x)));
            }
        }
    }
    any.then_some((ents, rels))
}

/// Bookmarked items.
pub fn bookmarked(case: &Case) -> Vec<Id> {
    live_entities(case).filter(|e| e.bookmark).map(|e| e.id).collect()
}

/// Items on any watch-list.
pub fn watch_hits(case: &Case) -> Vec<Id> {
    let idx = case.watch_index();
    live_entities(case).filter(|e| idx.contains_key(&(e.kind, e.value.clone()))).map(|e| e.id).collect()
}

/// Items not yet reviewed.
pub fn unreviewed(case: &Case) -> Vec<Id> {
    case.entities.iter().filter(|e| e.review.status == ReviewStatus::Unreviewed).map(|e| e.id).collect()
}

/// Shortest undirected path between two entities (ignoring rejected links),
/// returning `(entity_ids, relationship_ids)` in traversal order.
pub fn shortest_path(case: &Case, from: Id, to: Id) -> Option<(Vec<Id>, Vec<Id>)> {
    if from == to {
        return case.entity(from).map(|_| (vec![from], Vec::new()));
    }
    if case.entity(from).is_none() || case.entity(to).is_none() {
        return None;
    }
    let mut adj: HashMap<Id, Vec<(Id, Id)>> = HashMap::new();
    for r in &case.relationships {
        if r.review.status == ReviewStatus::Rejected || r.from == r.to {
            continue;
        }
        adj.entry(r.from).or_default().push((r.to, r.id));
        adj.entry(r.to).or_default().push((r.from, r.id));
    }
    let mut prev: HashMap<Id, (Id, Id)> = HashMap::new();
    let mut seen: HashSet<Id> = HashSet::new();
    let mut q = std::collections::VecDeque::new();
    seen.insert(from);
    q.push_back(from);
    while let Some(u) = q.pop_front() {
        if let Some(ns) = adj.get(&u) {
            for &(v, rid) in ns {
                if seen.insert(v) {
                    prev.insert(v, (u, rid));
                    if v == to {
                        let mut ents = vec![to];
                        let mut rels = Vec::new();
                        let mut cur = to;
                        while let Some(&(p, edge)) = prev.get(&cur) {
                            ents.push(p);
                            rels.push(edge);
                            cur = p;
                        }
                        ents.reverse();
                        rels.reverse();
                        return Some((ents, rels));
                    }
                    q.push_back(v);
                }
            }
        }
    }
    None
}

/// Result of cycle / circular-loop detection over a case's graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CycleReport {
    /// Entities participating in at least one detected cycle.
    pub entity_ids: Vec<Id>,
    /// Relationships lying on at least one detected cycle.
    pub relationship_ids: Vec<Id>,
    /// Number of elementary cycles enumerated (capped for huge dense graphs).
    pub cycle_count: usize,
    /// Sample elementary cycles (each as a sequence of entity IDs).
    pub cycles: Vec<Vec<Id>>,
}

const MAX_ENUM_CYCLES: usize = 64;
const MAX_CYCLE_DEPTH: usize = 8;

/// Find directed cycles (`A -> B -> ... -> A`) in the live (non-rejected) graph.
///
/// Uses Tarjan's Strongly Connected Components (O(V + E)) to identify every
/// node and directed edge belonging to a cycle, plus bounded DFS enumeration
/// of elementary cycles. If `seed` is non-empty, restricts to cycles in
/// components touching at least one selected seed entity.
pub fn directed_cycles(case: &Case, seed: &[Id]) -> Option<CycleReport> {
    let live: HashSet<Id> = live_entities(case).map(|e| e.id).collect();
    let mut nodes: Vec<Id> = live.iter().copied().collect();
    nodes.sort();
    let idx_of: HashMap<Id, usize> = nodes.iter().enumerate().map(|(i, &id)| (id, i)).collect();
    let n = nodes.len();
    let mut adj: Vec<Vec<(usize, Id)>> = vec![Vec::new(); n];
    for r in &case.relationships {
        if r.review.status == ReviewStatus::Rejected || r.from == r.to {
            continue;
        }
        if let (Some(&u), Some(&v)) = (idx_of.get(&r.from), idx_of.get(&r.to)) {
            adj[u].push((v, r.id));
        }
    }

    // Iterative Tarjan SCC so deep graphs never overflow the call stack.
    let mut index_counter = 0usize;
    let mut disc = vec![usize::MAX; n];
    let mut low = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut sccs: Vec<Vec<usize>> = Vec::new();

    for start in 0..n {
        if disc[start] != usize::MAX {
            continue;
        }
        let mut call_stack: Vec<(usize, usize)> = vec![(start, 0)];
        disc[start] = index_counter;
        low[start] = index_counter;
        index_counter += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;

        while let Some((u, edge_i)) = call_stack.pop() {
            if edge_i < adj[u].len() {
                call_stack.push((u, edge_i + 1));
                let (v, _) = adj[u][edge_i];
                if disc[v] == usize::MAX {
                    disc[v] = index_counter;
                    low[v] = index_counter;
                    index_counter += 1;
                    tarjan_stack.push(v);
                    on_stack[v] = true;
                    call_stack.push((v, 0));
                } else if on_stack[v] {
                    low[u] = low[u].min(disc[v]);
                }
            } else {
                if let Some(&(parent, _)) = call_stack.last() {
                    low[parent] = low[parent].min(low[u]);
                }
                if low[u] == disc[u] {
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp.push(w);
                        if w == u {
                            break;
                        }
                    }
                    if comp.len() >= 2 {
                        sccs.push(comp);
                    }
                }
            }
        }
    }

    let seed_set: HashSet<usize> = seed.iter().filter_map(|id| idx_of.get(id).copied()).collect();
    let mut entity_set: HashSet<usize> = HashSet::new();
    let mut rel_ids: Vec<Id> = Vec::new();
    let mut rel_seen: HashSet<Id> = HashSet::new();
    let mut cycles: Vec<Vec<Id>> = Vec::new();

    for comp in sccs {
        let comp_set: HashSet<usize> = comp.iter().copied().collect();
        if !seed_set.is_empty() && !comp.iter().any(|u| seed_set.contains(u)) {
            continue;
        }
        for &u in &comp {
            entity_set.insert(u);
            for &(v, rid) in &adj[u] {
                if comp_set.contains(&v) && rel_seen.insert(rid) {
                    rel_ids.push(rid);
                }
            }
        }

        // Enumerate canonical elementary cycles inside this SCC (starting at minimum node index).
        let mut sorted_comp = comp;
        sorted_comp.sort_unstable();
        for &s in &sorted_comp {
            if cycles.len() >= MAX_ENUM_CYCLES {
                break;
            }
            let mut path = vec![s];
            let mut in_path = HashSet::new();
            in_path.insert(s);
            let mut dfs: Vec<(usize, usize)> = vec![(s, 0)];
            while let Some((u, ei)) = dfs.pop() {
                if cycles.len() >= MAX_ENUM_CYCLES {
                    break;
                }
                if ei < adj[u].len() {
                    dfs.push((u, ei + 1));
                    let (v, _) = adj[u][ei];
                    if !comp_set.contains(&v) || v < s {
                        continue;
                    }
                    if v == s && path.len() >= 2 {
                        if seed_set.is_empty() || path.iter().any(|x| seed_set.contains(x)) {
                            let cyc: Vec<Id> = path.iter().map(|&i| nodes[i]).collect();
                            if !cycles.contains(&cyc) {
                                cycles.push(cyc);
                            }
                        }
                    } else if path.len() < MAX_CYCLE_DEPTH && in_path.insert(v) {
                        path.push(v);
                        dfs.push((v, 0));
                    }
                } else if path.len() > 1 {
                    let popped = path.pop().unwrap();
                    in_path.remove(&popped);
                }
            }
        }
    }

    if entity_set.is_empty() {
        return None;
    }
    let mut entity_ids: Vec<Id> = entity_set.into_iter().map(|i| nodes[i]).collect();
    entity_ids.sort();
    let cycle_count = cycles.len().max(1);
    Some(CycleReport { entity_ids, relationship_ids: rel_ids, cycle_count, cycles })
}

/// Find all closed circular loops in the undirected graph (ignoring arrow
/// direction) — catches circular financing triangles/diamonds like
/// `Fund X -> NVDA`, `NVDA -> Startup Y`, `Fund X -> Startup Y` as well as
/// bidirectional 2-node loops.
///
/// Uses Tarjan's biconnected components decomposition (O(V + E)): every block
/// containing at least two edges forms a closed loop. If `seed` is non-empty,
/// restricts to cyclic blocks containing at least one seed entity.
pub fn closed_loops(case: &Case, seed: &[Id]) -> Option<CycleReport> {
    let live: HashSet<Id> = live_entities(case).map(|e| e.id).collect();
    let mut nodes: Vec<Id> = live.iter().copied().collect();
    nodes.sort();
    let idx_of: HashMap<Id, usize> = nodes.iter().enumerate().map(|(i, &id)| (id, i)).collect();
    let n = nodes.len();

    // Build undirected edge list with unique edge index so parallel edges work accurately.
    let mut edges: Vec<(usize, usize, Id)> = Vec::new();
    let mut adj: Vec<Vec<(usize, usize)>> = vec![Vec::new(); n];
    for r in &case.relationships {
        if r.review.status == ReviewStatus::Rejected || r.from == r.to {
            continue;
        }
        if let (Some(&u), Some(&v)) = (idx_of.get(&r.from), idx_of.get(&r.to)) {
            let eid = edges.len();
            edges.push((u, v, r.id));
            adj[u].push((v, eid));
            adj[v].push((u, eid));
        }
    }

    let mut disc = vec![usize::MAX; n];
    let mut low = vec![0usize; n];
    let mut time = 0usize;
    let mut edge_stack: Vec<usize> = Vec::new();
    let mut visited_edge = vec![false; edges.len()];
    let mut cyclic_blocks: Vec<Vec<usize>> = Vec::new();

    for start in 0..n {
        if disc[start] != usize::MAX {
            continue;
        }
        // Frame: (u, parent_edge_id_opt, next_adj_index)
        let mut stack: Vec<(usize, Option<usize>, usize)> = vec![(start, None, 0)];
        disc[start] = time;
        low[start] = time;
        time += 1;

        while let Some((u, pe, ai)) = stack.pop() {
            if ai < adj[u].len() {
                stack.push((u, pe, ai + 1));
                let (v, eid) = adj[u][ai];
                if pe == Some(eid) {
                    continue;
                }
                if !visited_edge[eid] {
                    visited_edge[eid] = true;
                    edge_stack.push(eid);
                }
                if disc[v] == usize::MAX {
                    disc[v] = time;
                    low[v] = time;
                    time += 1;
                    stack.push((v, Some(eid), 0));
                } else if disc[v] < disc[u] {
                    low[u] = low[u].min(disc[v]);
                }
            } else if let Some(parent_eid) = pe {
                let (eu, ev, _) = edges[parent_eid];
                let parent = if eu == u { ev } else { eu };
                low[parent] = low[parent].min(low[u]);
                if low[u] >= disc[parent] {
                    let mut block = Vec::new();
                    while let Some(popped) = edge_stack.pop() {
                        block.push(popped);
                        if popped == parent_eid {
                            break;
                        }
                    }
                    if block.len() >= 2 {
                        cyclic_blocks.push(block);
                    }
                }
            }
        }
        // Drain any leftover edges in root's stack (e.g. parallel edges on a 2-node component).
        if edge_stack.len() >= 2 {
            cyclic_blocks.push(std::mem::take(&mut edge_stack));
        } else {
            edge_stack.clear();
        }
    }

    let seed_set: HashSet<usize> = seed.iter().filter_map(|id| idx_of.get(id).copied()).collect();
    let mut entity_set: HashSet<usize> = HashSet::new();
    let mut rel_ids: Vec<Id> = Vec::new();
    let mut rel_seen: HashSet<Id> = HashSet::new();
    let mut cycles: Vec<Vec<Id>> = Vec::new();

    for block in cyclic_blocks {
        let mut block_nodes: HashSet<usize> = HashSet::new();
        let mut block_adj: HashMap<usize, Vec<(usize, usize)>> = HashMap::new();
        for &eid in &block {
            let (u, v, _) = edges[eid];
            block_nodes.insert(u);
            block_nodes.insert(v);
            block_adj.entry(u).or_default().push((v, eid));
            block_adj.entry(v).or_default().push((u, eid));
        }
        if !seed_set.is_empty() && !block_nodes.iter().any(|u| seed_set.contains(u)) {
            continue;
        }
        for &u in &block_nodes {
            entity_set.insert(u);
        }
        for &eid in &block {
            let rid = edges[eid].2;
            if rel_seen.insert(rid) {
                rel_ids.push(rid);
            }
        }

        // Enumerate sample elementary undirected loops in this block.
        let mut sorted_nodes: Vec<usize> = block_nodes.into_iter().collect();
        sorted_nodes.sort_unstable();
        for &s in &sorted_nodes {
            if cycles.len() >= MAX_ENUM_CYCLES {
                break;
            }
            let mut path = vec![s];
            let mut used_edges: Vec<usize> = Vec::new();
            let mut in_path = HashSet::new();
            in_path.insert(s);
            let mut dfs: Vec<(usize, usize)> = vec![(s, 0)];
            while let Some((u, ei)) = dfs.pop() {
                if cycles.len() >= MAX_ENUM_CYCLES {
                    break;
                }
                let nbrs = block_adj.get(&u).map(Vec::as_slice).unwrap_or(&[]);
                if ei < nbrs.len() {
                    dfs.push((u, ei + 1));
                    let (v, eid) = nbrs[ei];
                    if v < s || used_edges.contains(&eid) {
                        continue;
                    }
                    if v == s && path.len() >= 2 {
                        // Canonicalize undirected direction to avoid counting A-B-C and A-C-B twice.
                        if (path.len() == 2 || path[1] < *path.last().unwrap())
                            && (seed_set.is_empty() || path.iter().any(|x| seed_set.contains(x)))
                        {
                            let cyc: Vec<Id> = path.iter().map(|&i| nodes[i]).collect();
                            if !cycles.contains(&cyc) {
                                cycles.push(cyc);
                            }
                        }
                    } else if path.len() < MAX_CYCLE_DEPTH && in_path.insert(v) {
                        path.push(v);
                        used_edges.push(eid);
                        dfs.push((v, 0));
                    }
                } else if path.len() > 1 {
                    let popped = path.pop().unwrap();
                    in_path.remove(&popped);
                    used_edges.pop();
                }
            }
        }
    }

    if entity_set.is_empty() {
        return None;
    }
    let mut entity_ids: Vec<Id> = entity_set.into_iter().map(|i| nodes[i]).collect();
    entity_ids.sort();
    let cycle_count = cycles.len().max(1);
    Some(CycleReport { entity_ids, relationship_ids: rel_ids, cycle_count, cycles })
}

/// One hit from a case-wide full-text search across entities, links,
/// evidence, notes, properties, questions, hypotheses, and claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchHit {
    pub item: crate::case::ItemRef,
    pub category: &'static str,
    pub title: String,
    pub snippet: String,
}

/// Of each evidence text, the search reads this many bytes, so that it keeps up
/// with typing.
pub const MAX_SEARCHED_BYTES: usize = 8 * 1024 * 1024;

/// A text as the search compares it: in lower case, and without the dot that
/// "İ" keeps above its "i", so that "istanbul" finds "İstanbul".
fn folded(text: &str) -> String {
    text.to_lowercase().replace('\u{307}', "")
}

fn is_text(bytes: &[u8]) -> bool {
    !bytes.iter().take(4096).any(|&b| b == 0)
}

/// The surroundings of the first match. The needle is folded.
fn excerpt_match(text: &str, needle: &str) -> String {
    if let Some(found) = folded(text).find(needle) {
        // Folding makes some letters longer or shorter, so count where the
        // match is in the text itself.
        let mut passed = 0;
        let at = text.char_indices().find(|(_, c)| {
            passed += c.to_lowercase().filter(|c| *c != '\u{307}').map(char::len_utf8).sum::<usize>();
            passed > found
        });
        let byte_pos = at.map_or(text.len(), |(i, _)| i);
        // Walk char boundaries safely around the match.
        let start = text[..byte_pos].char_indices().rev().nth(32).map(|(i, _)| i).unwrap_or(0);
        let end = text[byte_pos..].char_indices().nth(96).map(|(i, _)| byte_pos + i).unwrap_or(text.len());
        let mut s = text[start..end].replace(['\n', '\r', '\t'], " ");
        if start > 0 {
            s.insert(0, '\u{2026}');
        }
        if end < text.len() {
            s.push('\u{2026}');
        }
        s
    } else {
        crate::util::shorten(&text.replace(['\n', '\r', '\t'], " "), 100)
    }
}

impl Case {
    /// Full-text search across the entire case: entities (label, value, notes,
    /// properties), relationships, evidence (title, URL, notes, text content),
    /// questions, hypotheses, and claims.
    pub fn search_all(&self, query: &str) -> Vec<SearchHit> {
        let words: Vec<String> = query.split_whitespace().map(folded).filter(|w| !w.is_empty()).collect();
        if words.is_empty() {
            return Vec::new();
        }
        let first = &words[0];
        let mut hits = Vec::new();

        for e in &self.entities {
            let mut hay = format!("{} {} {} {}", e.label, e.value, e.notes, e.kind.label());
            for p in &e.properties {
                hay.push(' ');
                hay.push_str(&p.key);
                hay.push(' ');
                hay.push_str(&p.value);
            }
            let lower = folded(&hay);
            if words.iter().all(|w| lower.contains(w)) {
                let snippet = if !e.notes.is_empty() && folded(&e.notes).contains(first) {
                    excerpt_match(&e.notes, first)
                } else if let Some(p) = e.properties.iter().find(|p| folded(&p.value).contains(first) || folded(&p.key).contains(first)) {
                    format!("{}: {}", p.key, crate::util::shorten(&p.value, 80))
                } else if e.label != e.value {
                    format!("{} \u{2022} {}", e.kind.label(), e.value)
                } else {
                    e.kind.label().to_string()
                };
                hits.push(SearchHit {
                    item: crate::case::ItemRef::Entity(e.id),
                    category: "Item",
                    title: e.label.clone(),
                    snippet,
                });
            }
        }

        for r in &self.relationships {
            let a = self.entity(r.from).map(|e| e.label.as_str()).unwrap_or("?");
            let b = self.entity(r.to).map(|e| e.label.as_str()).unwrap_or("?");
            let label = rel::label(&r.kind);
            let hay = format!("{} {} {} {} {}", r.kind, label, r.notes, a, b);
            let lower = folded(&hay);
            if words.iter().all(|w| lower.contains(w)) {
                let snippet = if !r.notes.is_empty() && folded(&r.notes).contains(first) {
                    excerpt_match(&r.notes, first)
                } else {
                    format!("{a} \u{2192} {b}")
                };
                hits.push(SearchHit {
                    item: crate::case::ItemRef::Relationship(r.id),
                    category: "Link",
                    title: format!("{label}: {a} \u{2192} {b}"),
                    snippet,
                });
            }
        }

        for ev in &self.evidence {
            let url = ev.url.as_deref().unwrap_or("");
            // A page in an older encoding is read as far as it can be.
            let bytes = self.blobs.get(&ev.sha256).filter(|bytes| is_text(bytes)).map_or(&[][..], |bytes| &bytes[..bytes.len().min(MAX_SEARCHED_BYTES)]);
            let text = String::from_utf8_lossy(bytes);
            let (about, content) = (folded(&format!("{} {} {}", ev.title, url, ev.notes)), folded(&text));
            if words.iter().all(|w| about.contains(w) || content.contains(w)) {
                let snippet = if content.contains(first) {
                    excerpt_match(&text, first)
                } else if !ev.notes.is_empty() && folded(&ev.notes).contains(first) {
                    excerpt_match(&ev.notes, first)
                } else if !url.is_empty() {
                    url.to_string()
                } else {
                    ev.media_type.clone().unwrap_or_default()
                };
                hits.push(SearchHit {
                    item: crate::case::ItemRef::Evidence(ev.id),
                    category: "Evidence",
                    title: ev.title.clone(),
                    snippet,
                });
            }
        }

        for q in &self.questions {
            let lower = folded(&q.text);
            if words.iter().all(|w| lower.contains(w)) {
                hits.push(SearchHit {
                    item: crate::case::ItemRef::Question(q.id),
                    category: "Question",
                    title: crate::util::shorten(&q.text, 90),
                    snippet: excerpt_match(&q.text, first),
                });
            }
        }

        for h in &self.hypotheses {
            let lower = folded(&h.text);
            if words.iter().all(|w| lower.contains(w)) {
                hits.push(SearchHit {
                    item: crate::case::ItemRef::Hypothesis(h.id),
                    category: "Hypothesis",
                    title: crate::util::shorten(&h.text, 90),
                    snippet: excerpt_match(&h.text, first),
                });
            }
        }

        for c in &self.claims {
            let lower = folded(&c.text);
            if words.iter().all(|w| lower.contains(w)) {
                hits.push(SearchHit {
                    item: crate::case::ItemRef::Claim(c.id),
                    category: "Claim",
                    title: crate::util::shorten(&c.text, 90),
                    snippet: format!("{} \u{2022} {}", c.confidence.phrase(), c.review.status.label()),
                });
            }
        }

        hits
    }

    /// How many evidence texts are too long to be searched to their end.
    pub fn texts_searched_in_part(&self) -> usize {
        let contents = self.evidence.iter().filter_map(|ev| self.blobs.get(&ev.sha256));
        contents.filter(|bytes| bytes.len() > MAX_SEARCHED_BYTES && is_text(bytes)).count()
    }
}
