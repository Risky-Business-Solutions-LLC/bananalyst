//! A case and every operation that changes it. Each change writes an audit
//! log entry; nothing outside this module mutates a case's collections.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::audit::{ActorKind, AuditLog};
use crate::lookup::{LookupOutput, LookupSpec};
use crate::model::*;
use crate::util::sha256_hex;

pub const FORMAT_VERSION: u32 = 1;

/// Content-addressed store of raw bytes (responses, captures, pasted text,
/// time-stamp tokens), keyed by lowercase hex SHA-256. Stored behind `Arc`
/// so background saves and ephemeral tool staging share bytes without copying.
#[derive(Clone, Debug, Default)]
pub struct Blobs {
    map: BTreeMap<String, Arc<Vec<u8>>>,
}

impl Blobs {
    /// Store bytes and return their hash.
    pub fn put(&mut self, bytes: Vec<u8>) -> String {
        let h = sha256_hex(&bytes);
        self.map.entry(h.clone()).or_insert_with(|| Arc::new(bytes));
        h
    }
    pub fn get(&self, sha256: &str) -> Option<&[u8]> {
        self.map.get(sha256).map(|b| b.as_slice())
    }
    pub fn get_arc(&self, sha256: &str) -> Option<Arc<Vec<u8>>> {
        self.map.get(sha256).cloned()
    }
    pub fn contains(&self, sha256: &str) -> bool {
        self.map.contains_key(sha256)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&String, &[u8])> {
        self.map.iter().map(|(k, v)| (k, v.as_slice()))
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub fn total_bytes(&self) -> u64 {
        self.map.values().map(|b| b.len() as u64).sum()
    }
    /// Insert bytes read from a case file, after the caller has checked the hash.
    pub(crate) fn insert_verified(&mut self, sha256: String, bytes: Vec<u8>) {
        self.map.insert(sha256, Arc::new(bytes));
    }
}

/// Transient O(1) lookup indices for a [`Case`]. Rebuilt on load, undo/redo,
/// and deletions, and updated incrementally on inserts.
#[derive(Clone, Debug, Default)]
pub(crate) struct CaseIndex {
    pub entity_by_id: HashMap<Id, usize>,
    pub entity_by_key: HashMap<(EntityKind, String), usize>,
    pub rel_by_id: HashMap<Id, usize>,
    pub ev_by_id: HashMap<Id, usize>,
    pub source_by_id: HashMap<Id, usize>,
    pub run_by_id: HashMap<Id, usize>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CacheEntry {
    pub evidence_id: Id,
    pub fetched_at: DateTime<Utc>,
}

/// Something that can be selected, reviewed, graded or annotated.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum ItemRef {
    Entity(Id),
    Relationship(Id),
    Evidence(Id),
    Claim(Id),
    Question(Id),
    Hypothesis(Id),
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum CaseError {
    #[error("Quiet mode is on: {0} contacts the target directly and was blocked")]
    QuietBlocked(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
}

/// Proof that the Quiet mode check passed for a run. Only
/// [`Case::begin_run`] can create one, and the lookup engine will only start
/// work when given one.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RunTicket {
    pub run_id: Id,
    pub lookup_id: String,
    pub inputs: Vec<RunInput>,
    /// The case's results-per-lookup limit, for lookups that page.
    pub result_limit: usize,
}

type GradeSlots<'a> = (&'a mut Grading, &'a mut Option<Grading>, &'a mut Option<String>, &'a mut Option<DateTime<Utc>>);

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Case {
    pub format_version: u32,
    pub id: Id,
    pub name: String,
    pub created_at: DateTime<Utc>,
    /// The analyst name used for provenance and the audit log.
    pub analyst: String,
    #[serde(default)]
    pub settings: CaseSettings,
    #[serde(default)]
    pub sources: Vec<Source>,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    #[serde(default)]
    pub entities: Vec<Entity>,
    #[serde(default)]
    pub relationships: Vec<Relationship>,
    #[serde(default)]
    pub questions: Vec<Question>,
    #[serde(default)]
    pub hypotheses: Vec<Hypothesis>,
    #[serde(default)]
    pub claims: Vec<Claim>,
    /// Lookup runs: the Review Queue and its history.
    #[serde(default)]
    pub runs: Vec<LookupRun>,
    #[serde(default)]
    pub watchlists: Vec<Watchlist>,
    /// Folded groups of items on the canvas.
    #[serde(default)]
    pub groups: Vec<CanvasGroup>,
    /// Lookup response cache: request key -> evidence holding the response.
    #[serde(default)]
    pub cache: BTreeMap<String, CacheEntry>,
    /// Report draft text (Report view, later phase).
    #[serde(default)]
    pub report_draft: Option<String>,
    #[serde(default)]
    pub extensions: Extensions,
    pub audit: AuditLog,
    #[serde(skip)]
    pub blobs: Blobs,
    /// Undo and redo steps for this session (not saved).
    #[serde(skip)]
    pub history: crate::history::History,
    /// Transient O(1) lookup indices (not saved).
    #[serde(skip)]
    pub(crate) index: CaseIndex,
}

impl Case {
    pub fn new(name: &str, analyst: &str) -> Case {
        let mut case = Case {
            format_version: FORMAT_VERSION,
            id: new_id(),
            name: name.trim().to_string(),
            created_at: Utc::now(),
            analyst: analyst.trim().to_string(),
            settings: CaseSettings::default(),
            sources: Vec::new(),
            evidence: Vec::new(),
            entities: Vec::new(),
            relationships: Vec::new(),
            questions: Vec::new(),
            hypotheses: Vec::new(),
            claims: Vec::new(),
            runs: Vec::new(),
            watchlists: Vec::new(),
            groups: Vec::new(),
            cache: BTreeMap::new(),
            report_draft: None,
            extensions: Extensions::new(),
            audit: AuditLog::new(),
            blobs: Blobs::default(),
            history: Default::default(),
            index: CaseIndex::default(),
        };
        let (id, n) = (case.id, case.name.clone());
        case.log("case_created", json!({"case_id": id, "name": n, "format_version": FORMAT_VERSION}));
        case
    }

    /// Cheap snapshot for background saving: omits undo history and transient
    /// indices, and shares raw evidence blobs via `Arc`.
    pub fn save_snapshot(&self) -> Case {
        Case {
            format_version: self.format_version,
            id: self.id,
            name: self.name.clone(),
            created_at: self.created_at,
            analyst: self.analyst.clone(),
            settings: self.settings.clone(),
            sources: self.sources.clone(),
            evidence: self.evidence.clone(),
            entities: self.entities.clone(),
            relationships: self.relationships.clone(),
            questions: self.questions.clone(),
            hypotheses: self.hypotheses.clone(),
            claims: self.claims.clone(),
            runs: self.runs.clone(),
            watchlists: self.watchlists.clone(),
            groups: self.groups.clone(),
            cache: self.cache.clone(),
            report_draft: self.report_draft.clone(),
            extensions: self.extensions.clone(),
            audit: self.audit.clone(),
            blobs: self.blobs.clone(),
            history: Default::default(),
            index: CaseIndex::default(),
        }
    }

    /// Rebuild all transient O(1) lookup indices from the stored collections.
    pub fn rebuild_index(&mut self) {
        self.index.entity_by_id.clear();
        self.index.entity_by_key.clear();
        for (i, e) in self.entities.iter().enumerate() {
            self.index.entity_by_id.insert(e.id, i);
            self.index.entity_by_key.insert((e.kind, e.value.clone()), i);
        }
        self.index.rel_by_id.clear();
        for (i, r) in self.relationships.iter().enumerate() {
            self.index.rel_by_id.insert(r.id, i);
        }
        self.index.ev_by_id.clear();
        for (i, ev) in self.evidence.iter().enumerate() {
            self.index.ev_by_id.insert(ev.id, i);
        }
        self.index.source_by_id.clear();
        for (i, s) in self.sources.iter().enumerate() {
            self.index.source_by_id.insert(s.id, i);
        }
        self.index.run_by_id.clear();
        for (i, r) in self.runs.iter().enumerate() {
            self.index.run_by_id.insert(r.id, i);
        }
    }

    pub(crate) fn push_entity(&mut self, mut e: Entity) {
        // Items are created with their most specific type (so the audit log
        // records it); this also covers items copied in from another case.
        e.kind = e.kind.refined(&e.value);
        e.value = e.kind.normalise(&e.value);
        let idx = self.entities.len();
        self.index.entity_by_id.insert(e.id, idx);
        self.index.entity_by_key.insert((e.kind, e.value.clone()), idx);
        self.entities.push(e);
    }

    pub(crate) fn push_relationship(&mut self, r: Relationship) {
        let idx = self.relationships.len();
        self.index.rel_by_id.insert(r.id, idx);
        self.relationships.push(r);
    }

    fn push_evidence(&mut self, ev: Evidence) {
        let idx = self.evidence.len();
        self.index.ev_by_id.insert(ev.id, idx);
        self.evidence.push(ev);
    }

    fn push_source(&mut self, s: Source) {
        let idx = self.sources.len();
        self.index.source_by_id.insert(s.id, idx);
        self.sources.push(s);
    }

    fn push_run(&mut self, r: LookupRun) {
        let idx = self.runs.len();
        self.index.run_by_id.insert(r.id, idx);
        self.runs.push(r);
    }

    /// Write an audit entry as the case's analyst.
    pub fn log(&mut self, action: &str, details: serde_json::Value) {
        let who = self.analyst.clone();
        self.audit.append(&who, ActorKind::Human, action, details);
    }

    pub fn log_system(&mut self, action: &str, details: serde_json::Value) {
        self.audit.append("bananalyst", ActorKind::System, action, details);
    }

    pub fn log_ai(&mut self, actor: &str, action: &str, details: serde_json::Value) {
        self.audit.append(actor, ActorKind::Ai, action, details);
    }

    // ----- lookups by id ---------------------------------------------------

    pub fn entity(&self, id: Id) -> Option<&Entity> {
        if let Some(&idx) = self.index.entity_by_id.get(&id) {
            if let Some(e) = self.entities.get(idx).filter(|e| e.id == id) {
                return Some(e);
            }
        }
        if self.index.entity_by_id.len() == self.entities.len() {
            return None;
        }
        self.entities.iter().find(|e| e.id == id)
    }
    pub fn entity_mut(&mut self, id: Id) -> Option<&mut Entity> {
        if let Some(&idx) = self.index.entity_by_id.get(&id) {
            if self.entities.get(idx).map(|e| e.id == id).unwrap_or(false) {
                return self.entities.get_mut(idx);
            }
        }
        if self.index.entity_by_id.len() == self.entities.len() {
            return None;
        }
        self.entities.iter_mut().find(|e| e.id == id)
    }
    pub fn relationship(&self, id: Id) -> Option<&Relationship> {
        if let Some(&idx) = self.index.rel_by_id.get(&id) {
            if let Some(r) = self.relationships.get(idx).filter(|r| r.id == id) {
                return Some(r);
            }
        }
        if self.index.rel_by_id.len() == self.relationships.len() {
            return None;
        }
        self.relationships.iter().find(|r| r.id == id)
    }
    pub fn relationship_mut(&mut self, id: Id) -> Option<&mut Relationship> {
        if let Some(&idx) = self.index.rel_by_id.get(&id) {
            if self.relationships.get(idx).map(|r| r.id == id).unwrap_or(false) {
                return self.relationships.get_mut(idx);
            }
        }
        if self.index.rel_by_id.len() == self.relationships.len() {
            return None;
        }
        self.relationships.iter_mut().find(|r| r.id == id)
    }
    pub fn evidence_item(&self, id: Id) -> Option<&Evidence> {
        if let Some(&idx) = self.index.ev_by_id.get(&id) {
            if let Some(e) = self.evidence.get(idx).filter(|e| e.id == id) {
                return Some(e);
            }
        }
        if self.index.ev_by_id.len() == self.evidence.len() {
            return None;
        }
        self.evidence.iter().find(|e| e.id == id)
    }
    pub fn source(&self, id: Id) -> Option<&Source> {
        if let Some(&idx) = self.index.source_by_id.get(&id) {
            if let Some(s) = self.sources.get(idx).filter(|s| s.id == id) {
                return Some(s);
            }
        }
        if self.index.source_by_id.len() == self.sources.len() {
            return None;
        }
        self.sources.iter().find(|s| s.id == id)
    }
    pub fn run(&self, id: Id) -> Option<&LookupRun> {
        if let Some(&idx) = self.index.run_by_id.get(&id) {
            if let Some(r) = self.runs.get(idx).filter(|r| r.id == id) {
                return Some(r);
            }
        }
        if self.index.run_by_id.len() == self.runs.len() {
            return None;
        }
        self.runs.iter().find(|r| r.id == id)
    }

    /// The item with this value under this type or an equivalent one (an
    /// Ethereum address stored as a crypto address, a profile URL stored as
    /// an online account, …: see [`EntityKind::equivalents`]).
    pub fn find_entity(&self, kind: EntityKind, value: &str) -> Option<&Entity> {
        kind.equivalents(value).into_iter().find_map(|k| self.find_entity_exact(k, value))
    }

    fn find_entity_exact(&self, kind: EntityKind, value: &str) -> Option<&Entity> {
        let v = kind.normalise(value);
        if let Some(&idx) = self.index.entity_by_key.get(&(kind, v.clone())) {
            if let Some(e) = self.entities.get(idx).filter(|e| e.kind == kind && e.value == v) {
                return Some(e);
            }
        }
        if self.index.entity_by_key.len() == self.entities.len() {
            return None;
        }
        self.entities.iter().find(|e| e.kind == kind && e.value == v)
    }

    pub fn resolve(&self, r: &EntityRef) -> Option<Id> {
        match r {
            EntityRef::Id { id } => self.entity(*id).map(|e| e.id),
            EntityRef::Key { kind, value } => self.find_entity(*kind, value).map(|e| e.id).or_else(|| {
                // A name the analyst confirmed as the same as an existing
                // entity is kept on it as an alias. Prefer exact kind matches
                // first, then fall back to `Other`-compatible kinds (matching
                // `crate::matching::kinds_compatible`).
                let v = kind.normalise(value);
                let has_alias = |e: &&Entity| {
                    e.review.status != ReviewStatus::Rejected
                        && (e.value == v
                            || e.value == *value
                            || e.label == v
                            || e.label == *value
                            || e.properties.iter().any(|p| p.key == "alias" && (p.value == v || p.value == *value)))
                };
                self.entities
                    .iter()
                    .find(|e| e.kind == *kind && has_alias(e))
                    .or_else(|| self.entities.iter().find(|e| crate::matching::kinds_compatible(e.kind, *kind) && has_alias(e)))
                    .map(|e| e.id)
            }),
        }
    }

    pub fn relationships_of(&self, id: Id) -> impl Iterator<Item = &Relationship> {
        self.relationships.iter().filter(move |r| r.from == id || r.to == id)
    }

    /// Evidence ids cited directly by an item's own provenance.
    pub fn evidence_for(&self, item: ItemRef) -> Vec<Id> {
        let provs: Vec<&Provenance> = match item {
            ItemRef::Entity(id) => self.entity(id).map(|e| e.provenance.iter().collect()).unwrap_or_default(),
            ItemRef::Relationship(id) => self.relationship(id).map(|r| r.provenance.iter().collect()).unwrap_or_default(),
            ItemRef::Claim(id) => {
                return self.claims.iter().find(|c| c.id == id).map(|c| c.evidence_ids.clone()).unwrap_or_default()
            }
            ItemRef::Evidence(id) => return vec![id],
            _ => Vec::new(),
        };
        let mut out = Vec::new();
        for p in provs {
            for e in &p.evidence_ids {
                if !out.contains(e) {
                    out.push(*e);
                }
            }
        }
        out
    }

    /// Evidence ids relevant to `item`, combining its own direct provenance with
    /// OSINT lookup / tool runs executed on that entity and non-rejected links
    /// attached to it (so manually entered seed entities still surface the
    /// lookups run on them when making or citing claims).
    pub fn related_evidence_for(&self, item: ItemRef) -> Vec<Id> {
        let mut out = self.evidence_for(item);
        let is_citable = |ev_id: Id| -> bool {
            self.evidence_item(ev_id)
                .is_some_and(|ev| ev.kind != EvidenceKind::AiOutput || ev.title.starts_with("AI translation"))
        };
        let mut push_unique = |ev_id: Id| {
            if !out.contains(&ev_id) && is_citable(ev_id) {
                out.push(ev_id);
            }
        };

        match item {
            ItemRef::Entity(id) => {
                let Some(ent) = self.entity(id) else { return out };
                // 1. OSINT lookup & CLI tool runs where this entity (by ID or normalized key) was an input, newest first.
                for run in self.runs.iter().rev() {
                    let matched_input = run.inputs.iter().any(|inp| {
                        inp.entity_id == Some(id)
                            || (inp.kind.refined(&inp.value) == ent.kind
                                && ent.kind.normalise(&inp.value) == ent.value)
                    });
                    if matched_input {
                        for &ev_id in &run.evidence_ids {
                            push_unique(ev_id);
                        }
                    }
                }
                // 2. Non-rejected incident relationships (e.g. accounts/domains linked back to this entity by a lookup).
                for rel in self.relationships_of(id) {
                    if rel.review.status == ReviewStatus::Rejected {
                        continue;
                    }
                    for pr in &rel.provenance {
                        for &ev_id in &pr.evidence_ids {
                            push_unique(ev_id);
                        }
                    }
                }
            }
            ItemRef::Relationship(id) => {
                if let Some(rel) = self.relationship(id) {
                    for end in [rel.from, rel.to] {
                        for ev_id in self.evidence_for(ItemRef::Entity(end)) {
                            push_unique(ev_id);
                        }
                    }
                }
            }
            _ => {}
        }
        out
    }

    /// All case evidence items suitable for citing in a human claim (newest first),
    /// excluding internal raw AI JSON audit blobs and rejected-only run dumps.
    pub fn citable_evidence(&self) -> Vec<&Evidence> {
        let rejected_only = self.rejected_only_evidence();
        self.evidence
            .iter()
            .rev()
            .filter(|ev| !rejected_only.contains(&ev.id))
            .filter(|ev| ev.kind != EvidenceKind::AiOutput || ev.title.starts_with("AI translation"))
            .collect()
    }

    // ----- settings ------------------------------------------------------

    pub fn set_quiet_mode(&mut self, on: bool) {
        if self.settings.quiet_mode != on {
            self.settings.quiet_mode = on;
            self.log("quiet_mode_changed", json!({"quiet_mode": on}));
        }
    }

    pub fn set_tsa_url(&mut self, url: Option<String>) {
        let url = url.map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
        if self.settings.tsa_url != url {
            self.settings.tsa_url = url.clone();
            self.log("setting_changed", json!({"setting": "tsa_url", "value": url}));
        }
    }

    /// Opt in (or out) of the DNS-over-HTTPS lookup for this case.
    pub fn set_dns_over_https(&mut self, on: bool, resolver: &str) -> Result<(), CaseError> {
        let resolver = resolver.trim();
        if on && !resolver.starts_with("https://") {
            return Err(CaseError::Invalid("the DNS-over-HTTPS resolver address must start with https://".into()));
        }
        if self.settings.dns_over_https != on || (on && self.settings.doh_resolver != resolver) {
            self.settings.dns_over_https = on;
            if on {
                self.settings.doh_resolver = resolver.to_string();
            }
            self.log("setting_changed", json!({"setting": "dns_over_https", "value": on, "resolver": self.settings.doh_resolver}));
        }
        Ok(())
    }

    /// Keep email lookups combined by default, or split hash-only Gravatar from
    /// plaintext-query PGP keyserver lookups for this case.
    pub fn set_split_email_lookups(&mut self, on: bool) {
        if self.settings.split_email_lookups != on {
            self.settings.split_email_lookups = on;
            self.log("setting_changed", json!({"setting": "split_email_lookups", "value": on}));
        }
    }

    pub fn set_rejected_bundle_cap(&mut self, megabytes: u32) {
        if self.settings.rejected_bundle_cap_mb != megabytes {
            self.settings.rejected_bundle_cap_mb = megabytes;
            self.log("setting_changed", json!({"setting": "rejected_bundle_cap_mb", "value": megabytes}));
        }
    }

    /// Set the maximum single-file attachment size (in MB) for this case.
    pub fn set_max_file_capture_mb(&mut self, megabytes: u32) {
        let clamped = megabytes.clamp(1, HARD_MAX_FILE_CAPTURE_MB);
        if self.settings.max_file_capture_mb != clamped {
            self.settings.max_file_capture_mb = clamped;
            self.log("setting_changed", json!({"setting": "max_file_capture_mb", "value": clamped}));
        }
    }

    /// Default country (ISO 3166 alpha-2) for national-format phone numbers.
    pub fn set_default_country(&mut self, country: Option<&str>) -> Result<(), CaseError> {
        let c = country.map(|c| c.trim().to_ascii_uppercase()).filter(|c| !c.is_empty());
        if let Some(code) = &c {
            if crate::extract::calling_code(code).is_none() {
                return Err(CaseError::Invalid(format!("{code} is not a country Bananalyst can read national phone numbers for")));
            }
        }
        if self.settings.default_country != c {
            self.settings.default_country = c.clone();
            self.log("setting_changed", json!({"setting": "default_country", "value": c}));
        }
        Ok(())
    }

    /// Configure the per-case outbound proxy (HTTP, HTTPS, SOCKS5, or SOCKS5h/Tor)
    /// and HTTP User-Agent profile. Credentials embedded in a proxy URL are
    /// redacted before writing to the audit log.
    pub fn set_network_opsec(&mut self, proxy_url: Option<&str>, user_agent: UserAgentProfile) -> Result<(), CaseError> {
        let proxy = proxy_url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        if let Some(ref p) = proxy {
            crate::net::validate_proxy_url(p).map_err(CaseError::Invalid)?;
        }
        if self.settings.proxy_url != proxy {
            let redacted = proxy.as_deref().map(crate::net::redact_proxy_url);
            self.settings.proxy_url = proxy;
            self.log("setting_changed", json!({"setting": "proxy_url", "value": redacted}));
        }
        if self.settings.user_agent != user_agent {
            self.settings.user_agent = user_agent.clone();
            self.log("setting_changed", json!({"setting": "user_agent", "value": user_agent.label()}));
        }
        Ok(())
    }

    /// Enable or disable the AI assistant and its `local_models_only` lock for
    /// this case. Every change is audit-logged.
    pub fn set_ai_settings(&mut self, ai_enabled: bool, local_models_only: bool) {
        if self.settings.ai_enabled != ai_enabled || self.settings.local_models_only != local_models_only {
            self.settings.ai_enabled = ai_enabled;
            self.settings.local_models_only = local_models_only;
            self.log(
                "ai_settings_changed",
                json!({"ai_enabled": ai_enabled, "local_models_only": local_models_only}),
            );
        }
    }

    /// Enforce this case's AI policy and log any `local_models_only` refusal to
    /// the audit trail.
    pub fn check_ai_policy(&mut self, config: &crate::ai::AiConfig) -> Result<bool, crate::ai::AiError> {
        match crate::ai::check_policy(&self.settings, config) {
            Ok(loopback) => Ok(loopback),
            Err(crate::ai::AiError::LocalOnlyBlocked(host)) => {
                self.log_system(
                    "ai_blocked_local_only",
                    json!({"provider": config.backend.code(), "model": config.model, "host": host}),
                );
                Err(crate::ai::AiError::LocalOnlyBlocked(host))
            }
            Err(e) => Err(e),
        }
    }

    /// Record a completed AI run in the audit log (as `ActorKind::Ai`) and store
    /// its prompt + raw model response as an `EvidenceKind::AiOutput` blob so
    /// reviewers can audit exactly what the model saw and returned.
    pub fn record_ai_run(&mut self, audit: &crate::ai::AiRunAudit) -> Id {
        let source_id = self.source_for(SourceKind::Ai, &format!("ai:{}", audit.provider), &format!("AI ({} {})", audit.provider, audit.model));
        let payload = serde_json::to_vec_pretty(&json!({
            "provider": audit.provider,
            "model": audit.model,
            "num_ctx": audit.num_ctx,
            "endpoint_host": audit.endpoint_host,
            "loopback": audit.loopback,
            "workflow": audit.workflow,
            "prompt_sha256": audit.prompt_sha256,
            "response_sha256": audit.response_sha256,
            "prompt_full_bytes": audit.prompt_full_bytes,
            "response_full_bytes": audit.response_full_bytes,
            "prompt_truncated": audit.prompt_truncated,
            "response_truncated": audit.response_truncated,
            "verified_count": audit.verified_count,
            "dropped_count": audit.dropped_count,
            "duration_ms": audit.duration_ms,
            "evidence_read": audit.read,
            "prompt": audit.prompt_text,
            "response": audit.raw_response,
        }))
        .expect("ai audit json");
        let prov = Provenance::new(
            Method::Ai {
                provider: audit.provider.clone(),
                model: audit.model.clone(),
                prompt_sha256: audit.prompt_sha256.clone(),
                citations: Vec::new(),
            },
            &self.analyst,
        );
        let ev = Evidence {
            id: new_id(),
            kind: EvidenceKind::AiOutput,
            title: format!("AI {} ({} {})", audit.workflow, audit.provider, audit.model),
            source_id: Some(source_id),
            sha256: String::new(),
            size: 0,
            media_type: Some("application/json".into()),
            url: None,
            final_url: None,
            retrieved_at: Utc::now(),
            http_status: None,
            http_headers: Vec::new(),
            request: None,
            timestamp: None,
            c2pa: None,
            provenance: prov,
            grading: Grading::default(),
            suggested_grading: None,
            graded_by: None,
            graded_at: None,
            notes: std::iter::once(format!("AI transcript ({} verified, {} dropped).", audit.verified_count, audit.dropped_count))
                .chain(audit.read_notices())
                .collect::<Vec<_>>()
                .join(" "),
            from_cache: false,
        };
        let ev_id = self.add_evidence(ev, payload);
        self.log_ai(
            &format!("{}:{}", audit.provider, audit.model),
            "ai_run_completed",
            json!({
                "workflow": audit.workflow,
                "provider": audit.provider,
                "model": audit.model,
                "host": audit.endpoint_host,
                "loopback": audit.loopback,
                "prompt_sha256": audit.prompt_sha256,
                "response_sha256": audit.response_sha256,
                "evidence_id": ev_id,
                "verified_count": audit.verified_count,
                "dropped_count": audit.dropped_count,
                "duration_ms": audit.duration_ms,
                "evidence_read": audit.read,
            }),
        );
        ev_id
    }

    /// Add verified AI-extracted entities and relationships to the Review Queue.
    /// Every accepted item carries `Method::Ai` provenance, its verified verbatim
    /// quote, and starts as `ReviewStatus::Unreviewed`.
    pub fn add_ai_extraction_run(&mut self, out: &crate::ai::AiExtractionOutcome) -> Result<Id, CaseError> {
        if self.evidence_item(out.evidence_id).is_none() {
            return Err(CaseError::NotFound("evidence".into()));
        }
        if out.entities.is_empty() && out.relationships.is_empty() {
            return Err(CaseError::Invalid("no verified AI proposals to send to the Review Queue".into()));
        }
        let mut results: Vec<ProposedResult> = Vec::new();
        for ent in &out.entities {
            let mut links = Vec::new();
            for rel in &out.relationships {
                if rel.from_kind == ent.kind && rel.from_value == ent.value {
                    links.push(ProposedLink {
                        kind: rel.relation_label.clone(),
                        direction: Direction::Outgoing,
                        other: EntityRef::Key { kind: rel.to_kind, value: rel.to_value.clone() },
                        properties: Vec::new(),
                    });
                }
            }
            results.push(ProposedResult {
                id: new_id(),
                item: ProposedItem::Entity {
                    kind: ent.kind,
                    value: ent.value.clone(),
                    label: ent.label.clone(),
                    properties: if ent.detected_by_pattern {
                        vec![("detected_by".to_string(), "Bananalyst pattern check (not the AI model)".to_string())]
                    } else {
                        Vec::new()
                    },
                    links,
                },
                decision: Decision::Pending,
                decided_by: None,
                decided_at: None,
                evidence_ids: vec![out.evidence_id],
                quote: Some(ent.quote.clone()),
                span: Some(ent.span),
                possible_matches: Vec::new(),
                detected_by_pattern: ent.detected_by_pattern,
                accepted_entity_id: None,
            });
        }
        // Include endpoints referenced only inside relationships.
        for rel in &out.relationships {
            for (k, v) in [(rel.from_kind, &rel.from_value), (rel.to_kind, &rel.to_value)] {
                let already = out.entities.iter().any(|e| e.kind == k && &e.value == v);
                if !already {
                    let link = if k == rel.from_kind && v == &rel.from_value {
                        vec![ProposedLink {
                            kind: rel.relation_label.clone(),
                            direction: Direction::Outgoing,
                            other: EntityRef::Key { kind: rel.to_kind, value: rel.to_value.clone() },
                            properties: Vec::new(),
                        }]
                    } else {
                        Vec::new()
                    };
                    results.push(ProposedResult {
                        id: new_id(),
                        item: ProposedItem::Entity { kind: k, value: v.clone(), label: None, properties: Vec::new(), links: link },
                        decision: Decision::Pending,
                        decided_by: None,
                        decided_at: None,
                        evidence_ids: vec![out.evidence_id],
                        quote: Some(rel.quote.clone()),
                        span: Some(rel.span),
                        possible_matches: Vec::new(),
                        detected_by_pattern: false,
                        accepted_entity_id: None,
                    });
                }
            }
        }
        if results.iter().any(|r| matches!(&r.item, ProposedItem::Entity { kind, .. } if crate::matching::is_name_kind(*kind))) {
            let index = crate::matching::NameIndex::new(self);
            for r in &mut results {
                if let ProposedItem::Entity { kind, value, label, .. } = &r.item {
                    r.possible_matches = index.possible_matches(self, *kind, value, label.as_deref());
                }
            }
        }
        let run = LookupRun {
            id: new_id(),
            lookup_id: format!("ai.extract.{}", out.audit.provider),
            lookup_name: format!("AI extraction ({})", out.audit.model),
            lookup_version: out.audit.model.clone(),
            contacts_target: false,
            suggested_grade: None,
            inputs: vec![RunInput::new(None, EntityKind::Document, out.evidence_title.clone())],
            started_at: Utc::now(),
            finished_at: Some(Utc::now()),
            run_by: self.analyst.clone(),
            status: RunStatus::Finished,
            evidence_ids: vec![out.evidence_id],
            results,
            notes: [
                format!("ai_provider={}", out.audit.provider),
                format!("ai_model={}", out.audit.model),
                format!("ai_prompt_sha256={}", out.audit.prompt_sha256),
                format!(
                    "{} verified proposal(s); {} dropped (quote not found verbatim in evidence)",
                    out.audit.verified_count, out.dropped_unverified
                ),
            ]
            .into_iter()
            .chain(out.audit.read_notices())
            .collect(),
        };
        let run_id = run.id;
        let count = run.results.len();
        self.push_run(run);
        self.log_ai(
            &format!("{}:{}", out.audit.provider, out.audit.model),
            "ai_extraction_queued",
            json!({"run_id": run_id, "evidence_id": out.evidence_id, "results": count, "dropped_unverified": out.dropped_unverified}),
        );
        Ok(run_id)
    }

    /// Add verified multi-evidence AI graph connection proposals to the Review
    /// Queue. Each entity and relationship keeps the exact evidence item where
    /// its verbatim quote matched, carries `Method::Ai` provenance, gets
    /// deterministic `possible_matches`, and starts unreviewed.
    pub fn add_ai_connections_run(&mut self, out: &crate::ai::AiConnectionsOutcome) -> Result<Id, CaseError> {
        if out.evidence_ids.is_empty() {
            return Err(CaseError::Invalid("connection proposals need at least one evidence item".into()));
        }
        for eid in &out.evidence_ids {
            if self.evidence_item(*eid).is_none() {
                return Err(CaseError::NotFound(format!("evidence {eid}")));
            }
        }
        if out.entities.is_empty() && out.relationships.is_empty() {
            return Err(CaseError::Invalid("no verified AI connection proposals to send to the Review Queue".into()));
        }
        let fallback_ev = out.evidence_ids[0];
        let mut results: Vec<ProposedResult> = Vec::new();
        for ent in &out.entities {
            let mut links = Vec::new();
            let mut ev_ids = vec![ent.evidence_id.unwrap_or(fallback_ev)];
            for rel in &out.relationships {
                if rel.from_kind == ent.kind && rel.from_value == ent.value {
                    links.push(ProposedLink {
                        kind: rel.relation_label.clone(),
                        direction: Direction::Outgoing,
                        other: EntityRef::Key { kind: rel.to_kind, value: rel.to_value.clone() },
                        properties: Vec::new(),
                    });
                    if let Some(rel_ev) = rel.evidence_id {
                        if !ev_ids.contains(&rel_ev) {
                            ev_ids.push(rel_ev);
                        }
                    }
                }
            }
            results.push(ProposedResult {
                id: new_id(),
                item: ProposedItem::Entity {
                    kind: ent.kind,
                    value: ent.value.clone(),
                    label: ent.label.clone(),
                    properties: Vec::new(),
                    links,
                },
                decision: Decision::Pending,
                decided_by: None,
                decided_at: None,
                evidence_ids: ev_ids,
                quote: Some(ent.quote.clone()),
                span: Some(ent.span),
                possible_matches: Vec::new(),
                detected_by_pattern: ent.detected_by_pattern,
                accepted_entity_id: None,
            });
        }
        // Include endpoints referenced only inside relationships (deduplicated).
        let mut extra_endpoints: Vec<(EntityKind, String)> = Vec::new();
        for rel in &out.relationships {
            for (k, v) in [(rel.from_kind, &rel.from_value), (rel.to_kind, &rel.to_value)] {
                let in_entities = out.entities.iter().any(|e| e.kind == k && &e.value == v);
                let in_extra = extra_endpoints.iter().any(|(ek, ev)| *ek == k && ev == v);
                if in_entities || in_extra {
                    continue;
                }
                extra_endpoints.push((k, v.clone()));
                let mut links = Vec::new();
                let mut ev_ids = vec![rel.evidence_id.unwrap_or(fallback_ev)];
                for r2 in &out.relationships {
                    if r2.from_kind == k && &r2.from_value == v {
                        links.push(ProposedLink {
                            kind: r2.relation_label.clone(),
                            direction: Direction::Outgoing,
                            other: EntityRef::Key { kind: r2.to_kind, value: r2.to_value.clone() },
                            properties: Vec::new(),
                        });
                        if let Some(rel_ev) = r2.evidence_id {
                            if !ev_ids.contains(&rel_ev) {
                                ev_ids.push(rel_ev);
                            }
                        }
                    }
                }
                results.push(ProposedResult {
                    id: new_id(),
                    item: ProposedItem::Entity { kind: k, value: v.clone(), label: None, properties: Vec::new(), links },
                    decision: Decision::Pending,
                    decided_by: None,
                    decided_at: None,
                    evidence_ids: ev_ids,
                    quote: Some(rel.quote.clone()),
                    span: Some(rel.span),
                    possible_matches: Vec::new(),
                    detected_by_pattern: false,
                    accepted_entity_id: None,
                });
            }
        }
        if results.iter().any(|r| matches!(&r.item, ProposedItem::Entity { kind, .. } if crate::matching::is_name_kind(*kind))) {
            let index = crate::matching::NameIndex::new(self);
            for r in &mut results {
                if let ProposedItem::Entity { kind, value, label, .. } = &r.item {
                    r.possible_matches = index.possible_matches(self, *kind, value, label.as_deref());
                }
            }
        }
        let inputs: Vec<RunInput> = out
            .evidence_titles
            .iter()
            .map(|(_, title)| RunInput::new(None, EntityKind::Document, title.clone()))
            .collect();
        let run = LookupRun {
            id: new_id(),
            lookup_id: format!("ai.connect.{}", out.audit.provider),
            lookup_name: format!("AI connections ({})", out.audit.model),
            lookup_version: out.audit.model.clone(),
            contacts_target: false,
            suggested_grade: None,
            inputs,
            started_at: Utc::now(),
            finished_at: Some(Utc::now()),
            run_by: self.analyst.clone(),
            status: RunStatus::Finished,
            evidence_ids: out.evidence_ids.clone(),
            results,
            notes: vec![
                format!("ai_provider={}", out.audit.provider),
                format!("ai_model={}", out.audit.model),
                format!("ai_prompt_sha256={}", out.audit.prompt_sha256),
                format!(
                    "{} verified connection proposal(s) across {} evidence item(s); {} dropped (unverified quote)",
                    out.audit.verified_count,
                    out.evidence_ids.len(),
                    out.dropped_unverified
                ),
            ],
        };
        let run_id = run.id;
        let count = run.results.len();
        self.push_run(run);
        self.log_ai(
            &format!("{}:{}", out.audit.provider, out.audit.model),
            "ai_connections_queued",
            json!({"run_id": run_id, "evidence_ids": out.evidence_ids, "results": count, "dropped_unverified": out.dropped_unverified}),
        );
        Ok(run_id)
    }

    /// Add an AI-drafted, citation-verified claim. Always starts as
    /// `ReviewStatus::Unreviewed` with `Method::Ai` provenance so it can never
    /// enter a draft report until a human analyst confirms it.
    pub fn add_ai_claim(&mut self, claim: &crate::ai::VerifiedAiClaim, audit: &crate::ai::AiRunAudit) -> Result<Id, CaseError> {
        if claim.text.trim().is_empty() {
            return Err(CaseError::Invalid("a claim needs text".into()));
        }
        if claim.evidence_ids.is_empty() || claim.citations.is_empty() {
            return Err(CaseError::Invalid("an AI claim must include at least one verified evidence citation".into()));
        }
        for e in &claim.evidence_ids {
            if self.evidence_item(*e).is_none() {
                return Err(CaseError::NotFound(format!("evidence {e}")));
            }
        }
        let mut links = Vec::new();
        if let (Some(hid), Some(stance)) = (claim.hypothesis_id, claim.stance) {
            if self.hypotheses.iter().any(|h| h.id == hid) {
                links.push(ClaimLink { hypothesis_id: hid, stance });
            }
        }
        let citations: Vec<Citation> = claim
            .citations
            .iter()
            .map(|c| Citation { evidence_id: Some(c.evidence_id), quote: Some(c.quote.clone()) })
            .collect();
        let mut prov = Provenance::new(
            Method::Ai {
                provider: audit.provider.clone(),
                model: audit.model.clone(),
                prompt_sha256: audit.prompt_sha256.clone(),
                citations: citations.clone(),
            },
            &self.analyst,
        );
        prov.evidence_ids = claim.evidence_ids.clone();
        let entity_ids: Vec<Id> = claim.entity_ids.iter().copied().filter(|id| self.entity(*id).is_some()).collect();
        let canvas = self.default_claim_canvas_pos(&entity_ids);
        let c = Claim {
            id: new_id(),
            text: claim.text.trim().into(),
            links,
            confidence: claim.confidence,
            evidence_ids: claim.evidence_ids.clone(),
            entity_ids,
            relationship_ids: Vec::new(),
            quotes: citations,
            provenance: prov,
            review: Review::default(), // Strictly Unreviewed
            notes: String::new(),
            canvas,
            created_at: Utc::now(),
        };
        let id = c.id;
        self.log_ai(
            &format!("{}:{}", audit.provider, audit.model),
            "ai_claim_added",
            json!({
                "claim_id": id,
                "text": c.text,
                "confidence": claim.confidence.phrase(),
                "evidence_ids": c.evidence_ids,
                "prompt_sha256": audit.prompt_sha256,
            }),
        );
        self.claims.push(c);
        Ok(id)
    }

    /// Save an AI translation as a separate `EvidenceKind::AiOutput` record
    /// linked to the original evidence (never modifying original bytes).
    pub fn save_ai_translation(&mut self, out: &crate::ai::AiTranslationOutcome) -> Result<Id, CaseError> {
        let orig = self.evidence_item(out.evidence_id).ok_or(CaseError::NotFound("evidence".into()))?;
        let orig_sha = orig.sha256.clone();
        let orig_title = orig.title.clone();
        let source_id = self.source_for(
            SourceKind::Ai,
            &format!("ai:{}", out.audit.provider),
            &format!("AI ({} {})", out.audit.provider, out.audit.model),
        );
        let mut prov = Provenance::new(
            Method::Ai {
                provider: out.audit.provider.clone(),
                model: out.audit.model.clone(),
                prompt_sha256: out.audit.prompt_sha256.clone(),
                citations: vec![Citation { evidence_id: Some(out.evidence_id), quote: None }],
            },
            &self.analyst,
        );
        prov.evidence_ids = vec![out.evidence_id];
        prov.raw_sha256 = Some(orig_sha.clone());
        let part = out.audit.read.iter().find_map(|read| read.part()).map(|part| format!(" of {part}")).unwrap_or_default();
        let ev = Evidence {
            id: new_id(),
            kind: EvidenceKind::AiOutput,
            title: format!("AI translation{part} ({} to {}): {}", out.source_language, out.target_language, orig_title),
            source_id: Some(source_id),
            sha256: String::new(),
            size: 0,
            media_type: Some("text/plain; charset=utf-8".into()),
            url: None,
            final_url: None,
            retrieved_at: Utc::now(),
            http_status: None,
            http_headers: Vec::new(),
            request: None,
            timestamp: None,
            c2pa: None,
            provenance: prov,
            grading: Grading::default(),
            suggested_grading: None,
            graded_by: None,
            graded_at: None,
            notes: format!(
                "AI-generated translation of evidence {} (SHA-256 {}). Original bytes are untouched.{}{}",
                out.evidence_id,
                orig_sha,
                out.audit.read_notices().map(|notice| format!(" {notice}")).collect::<String>(),
                if out.notes.is_empty() { String::new() } else { format!(" Notes: {}", out.notes.join("; ")) }
            ),
            from_cache: false,
        };
        let id = self.add_evidence(ev, out.translated_text.as_bytes().to_vec());
        self.log_ai(
            &format!("{}:{}", out.audit.provider, out.audit.model),
            "ai_translation_saved",
            json!({"evidence_id": id, "original_evidence_id": out.evidence_id, "original_sha256": orig_sha, "target_language": out.target_language}),
        );
        Ok(id)
    }

    /// Store a passive OSINT web/news search capture as real hashed evidence in
    /// the case so AI summaries and proposed entities cite verifiable bytes.
    pub fn add_search_evidence(&mut self, bundle: &crate::websearch::SearchBundle) -> Id {
        let query_label: String = bundle.queries.iter().map(|q| q.query.as_str()).collect::<Vec<_>>().join("; ");
        let source_id = self.source_for(SourceKind::Website, "websearch.passive", "Passive Web & News Search");
        let prov = Provenance::new(
            Method::Lookup {
                lookup_id: "websearch.passive".into(),
                lookup_version: env!("CARGO_PKG_VERSION").into(),
                run_id: new_id(),
                inputs: bundle.queries.iter().map(|q| q.query.clone()).collect(),
                contacted_target: false,
            },
            &self.analyst,
        );
        let ev = Evidence {
            id: new_id(),
            kind: EvidenceKind::LookupResponse,
            title: format!("Web & news search: {}", crate::util::shorten(&query_label, 80)),
            source_id: Some(source_id),
            sha256: String::new(),
            size: 0,
            media_type: Some("text/plain; charset=utf-8".into()),
            url: None,
            final_url: None,
            retrieved_at: Utc::now(),
            http_status: None,
            http_headers: Vec::new(),
            request: Some(format!("{} | URLs: {}", query_label, bundle.source_urls.join(", "))),
            timestamp: None,
            c2pa: None,
            provenance: prov,
            grading: Grading::default(),
            suggested_grading: None,
            graded_by: None,
            graded_at: None,
            notes: format!(
                "Compiled passive search digest: {} hit(s) across {} engine URL(s).",
                bundle.hits.len(),
                bundle.source_urls.len()
            ),
            from_cache: false,
        };
        let id = self.add_evidence(ev, bundle.evidence_text.as_bytes().to_vec());
        self.log(
            "web_search_captured",
            json!({
                "evidence_id": id,
                "queries": query_label,
                "hits": bundle.hits.len(),
                "engines": bundle.engine_stats,
                "urls": bundle.source_urls
            }),
        );
        id
    }

    /// Lookup responses that only back rejected results: no accepted item,
    /// claim or pending result cites them. Kept, but bundled under rejected/.
    pub fn rejected_only_evidence(&self) -> HashSet<Id> {
        let mut cited: HashSet<Id> = HashSet::new();
        for e in &self.entities {
            for p in &e.provenance {
                cited.extend(p.evidence_ids.iter().copied());
            }
        }
        for r in &self.relationships {
            for p in &r.provenance {
                cited.extend(p.evidence_ids.iter().copied());
            }
        }
        for c in &self.claims {
            cited.extend(c.evidence_ids.iter().copied());
        }
        let mut rejected: HashSet<Id> = HashSet::new();
        for run in &self.runs {
            for r in &run.results {
                match r.decision {
                    Decision::Rejected => rejected.extend(r.evidence_ids.iter().copied()),
                    _ => cited.extend(r.evidence_ids.iter().copied()),
                }
            }
        }
        rejected
            .into_iter()
            .filter(|id| !cited.contains(id))
            .filter(|id| self.evidence_item(*id).map(|e| matches!(e.kind, EvidenceKind::LookupResponse | EvidenceKind::PluginOutput)).unwrap_or(false))
            .collect()
    }

    pub fn set_analyst(&mut self, name: &str) {
        let name = name.trim();
        if !name.is_empty() && name != self.analyst {
            let old = std::mem::replace(&mut self.analyst, name.to_string());
            self.log("analyst_changed", json!({"from": old, "to": name}));
        }
    }

    /// The single Quiet mode gate. Everything that may contact a target calls
    /// this first; a blocked attempt is itself written to the audit log.
    pub fn check_quiet(&mut self, what: &str, contacts_target: bool) -> Result<(), CaseError> {
        if self.settings.quiet_mode && contacts_target {
            self.log("blocked_by_quiet_mode", json!({"what": what}));
            return Err(CaseError::QuietBlocked(what.to_string()));
        }
        Ok(())
    }

    pub fn blocked_count(&self) -> usize {
        self.runs.iter().filter(|r| matches!(r.status, RunStatus::Blocked { .. })).count()
    }

    // ----- sources and evidence -----------------------------------------

    pub fn source_for(&mut self, kind: SourceKind, reference: &str, name: &str) -> Id {
        if let Some(s) = self.sources.iter().find(|s| s.kind == kind && s.reference == reference) {
            return s.id;
        }
        let s = Source {
            id: new_id(),
            kind,
            name: name.to_string(),
            reference: reference.to_string(),
            default_grading: Grading::default(),
            suggested_grade: None,
            notes: String::new(),
        };
        let id = s.id;
        self.log("source_added", json!({"source_id": id, "kind": kind, "reference": reference}));
        self.push_source(s);
        id
    }

    /// Store evidence bytes and their record. The record's hash and size are
    /// set from the bytes, so they always agree.
    pub fn add_evidence(&mut self, mut ev: Evidence, bytes: Vec<u8>) -> Id {
        ev.size = bytes.len() as u64;
        ev.sha256 = self.blobs.put(bytes);
        if ev.provenance.raw_sha256.is_none() {
            ev.provenance.raw_sha256 = Some(ev.sha256.clone());
        }
        let id = ev.id;
        self.log(
            "evidence_added",
            json!({"evidence_id": id, "kind": ev.kind, "sha256": ev.sha256, "size": ev.size, "url": ev.url, "title": ev.title}),
        );
        self.push_evidence(ev);
        id
    }

    /// Add pasted text as evidence.
    pub fn add_pasted_text(&mut self, title: &str, text: &str) -> Id {
        let source_id = self.source_for(SourceKind::PastedText, "pasted-text", "Pasted text");
        let analyst = self.analyst.clone();
        let ev = Evidence {
            id: new_id(),
            kind: EvidenceKind::PastedText,
            title: if title.trim().is_empty() { "Pasted text".into() } else { title.trim().into() },
            source_id: Some(source_id),
            sha256: String::new(),
            size: 0,
            media_type: Some("text/plain; charset=utf-8".into()),
            url: None,
            final_url: None,
            retrieved_at: Utc::now(),
            http_status: None,
            http_headers: Vec::new(),
            request: None,
            timestamp: None,
            c2pa: None,
            provenance: Provenance::human(&analyst),
            grading: Grading::default(),
            suggested_grading: None,
            graded_by: None,
            graded_at: None,
            notes: String::new(),
            from_cache: false,
        };
        self.add_evidence(ev, text.as_bytes().to_vec())
    }

    pub fn attach_timestamp(&mut self, evidence_id: Id, token: TimestampToken, response_der: Vec<u8>) {
        self.blobs.put(response_der);
        if let Some(ev) = self.evidence.iter_mut().find(|e| e.id == evidence_id) {
            ev.timestamp = Some(token.clone());
        }
        self.log(
            "timestamp_attached",
            json!({"evidence_id": evidence_id, "tsa_url": token.tsa_url, "response_sha256": token.response_sha256, "gen_time": token.gen_time}),
        );
    }

    /// Inspect an existing evidence item's stored bytes for embedded C2PA
    /// Content Credentials, updating `ev.c2pa` and recording the check in the
    /// audit log.
    pub fn inspect_evidence_c2pa(&mut self, evidence_id: Id) -> Result<Option<C2paInfo>, CaseError> {
        let (sha, mt) = {
            let ev = self.evidence_item(evidence_id).ok_or_else(|| CaseError::NotFound("evidence".into()))?;
            (ev.sha256.clone(), ev.media_type.clone())
        };
        let bytes = self.blobs.get(&sha).ok_or_else(|| CaseError::NotFound("evidence bytes".into()))?;
        let info = crate::c2pa_check::inspect_bytes(bytes, mt.as_deref());
        if let Some(ev) = self.evidence.iter_mut().find(|e| e.id == evidence_id) {
            ev.c2pa = info.clone();
        }
        self.log(
            "c2pa_inspected",
            json!({
                "evidence_id": evidence_id,
                "found": info.is_some(),
                "validation_status": info.as_ref().map(|i| i.validation_status.as_str()),
                "ai_generated": info.as_ref().map(|i| i.ai_generated).unwrap_or(false),
                "claim_generator": info.as_ref().map(|i| i.claim_generator.as_str()),
            }),
        );
        Ok(info)
    }

    // ----- entities edited by people -------------------------------------

    /// Add an entity by hand, or return the existing one with the same value.
    pub fn add_entity_manual(&mut self, kind: EntityKind, value: &str, label: Option<&str>) -> Result<Id, CaseError> {
        self.add_entity_typed(kind, value, label, None)
    }

    /// Add an item the analyst typed. A phone number read in national format
    /// with the case's default country (`assumed_country`) is marked the same
    /// way as one found in pasted text: the country is unconfirmed.
    pub fn add_entity_typed(
        &mut self,
        kind: EntityKind,
        value: &str,
        label: Option<&str>,
        assumed_country: Option<&str>,
    ) -> Result<Id, CaseError> {
        // The most specific type, before anything is logged.
        let kind = kind.refined(value);
        let v = kind.normalise(value);
        if v.is_empty() {
            return Err(CaseError::Invalid("the value is empty".into()));
        }
        if let Some(e) = self.find_entity(kind, &v) {
            return Ok(e.id);
        }
        let prov = Provenance::human(&self.analyst);
        let label = label.map(str::trim).filter(|l| !l.is_empty());
        let mut e = Entity::new(kind, &v, label, prov);
        let assumed = assumed_country.filter(|_| kind == EntityKind::PhoneNumber).map(str::to_ascii_uppercase);
        if let Some(cc) = &assumed {
            let from = e.provenance.first().map(|p| p.id);
            e.set_property("phone.format", "national", from);
            e.set_property("phone.country_assumed", &format!("{cc} (unconfirmed: check the country)"), from);
        }
        let id = e.id;
        let mut details = json!({"entity_id": id, "kind": kind, "value": e.value, "method": "human"});
        if let Some(cc) = assumed {
            details["country_assumed"] = json!(cc);
        }
        self.log("entity_added", details);
        self.push_entity(e);
        Ok(id)
    }

    pub fn add_relationship_manual(&mut self, kind: &str, from: Id, to: Id) -> Result<Id, CaseError> {
        if self.entity(from).is_none() || self.entity(to).is_none() {
            return Err(CaseError::NotFound("relationship endpoint".into()));
        }
        let prov = Provenance::human(&self.analyst);
        let r = Relationship::new(kind, from, to, prov);
        let id = r.id;
        self.log("relationship_added", json!({"relationship_id": id, "kind": kind, "from": from, "to": to, "method": "human"}));
        self.push_relationship(r);
        Ok(id)
    }

    pub fn set_review(&mut self, item: ItemRef, status: ReviewStatus) -> Result<(), CaseError> {
        if status == ReviewStatus::SecondReviewConfirmed {
            return Err(CaseError::Invalid("use set_second_review for a second reviewer's confirmation".into()));
        }
        let review = Review { status, by: Some(self.analyst.clone()), at: Some(Utc::now()), first_by: None, first_at: None };
        match item {
            ItemRef::Entity(id) => self.entity_mut(id).ok_or(CaseError::NotFound("entity".into()))?.review = review,
            ItemRef::Relationship(id) => {
                self.relationships.iter_mut().find(|r| r.id == id).ok_or(CaseError::NotFound("relationship".into()))?.review =
                    review
            }
            ItemRef::Claim(id) => {
                self.claims.iter_mut().find(|c| c.id == id).ok_or(CaseError::NotFound("claim".into()))?.review = review
            }
            _ => return Err(CaseError::Invalid("this item has no review status".into())),
        }
        self.log("review_changed", json!({"item": item, "status": status}));
        Ok(())
    }

    fn review_slot(&mut self, item: ItemRef) -> Result<&mut Review, CaseError> {
        Ok(match item {
            ItemRef::Entity(id) => &mut self.entity_mut(id).ok_or(CaseError::NotFound("entity".into()))?.review,
            ItemRef::Relationship(id) => {
                &mut self.relationships.iter_mut().find(|r| r.id == id).ok_or(CaseError::NotFound("relationship".into()))?.review
            }
            ItemRef::Claim(id) => &mut self.claims.iter_mut().find(|c| c.id == id).ok_or(CaseError::NotFound("claim".into()))?.review,
            _ => return Err(CaseError::Invalid("this item has no review status".into())),
        })
    }

    /// A second person confirms an item someone else already confirmed.
    /// The reviewer is named explicitly and must differ from the first.
    pub fn set_second_review(&mut self, item: ItemRef, reviewer: &str) -> Result<(), CaseError> {
        let reviewer = reviewer.trim().to_string();
        if reviewer.is_empty() {
            return Err(CaseError::Invalid("name the second reviewer".into()));
        }
        let slot = self.review_slot(item)?;
        if slot.status != ReviewStatus::Confirmed {
            return Err(CaseError::Invalid("only a confirmed item can get a second reviewer's confirmation".into()));
        }
        let first = slot.by.clone().unwrap_or_default();
        if first.trim().eq_ignore_ascii_case(&reviewer) {
            return Err(CaseError::Invalid("the second reviewer must be a different person from the first".into()));
        }
        slot.first_by = slot.by.take();
        slot.first_at = slot.at.take();
        slot.by = Some(reviewer.clone());
        slot.at = Some(Utc::now());
        slot.status = ReviewStatus::SecondReviewConfirmed;
        self.audit.append(
            &reviewer,
            ActorKind::Human,
            "second_review_confirmed",
            json!({"item": item, "first_reviewer": first, "second_reviewer": reviewer}),
        );
        Ok(())
    }

    fn grade_slots(&mut self, item: ItemRef) -> Result<GradeSlots<'_>, CaseError> {
        Ok(match item {
            ItemRef::Entity(id) => {
                let e = self.entity_mut(id).ok_or(CaseError::NotFound("entity".into()))?;
                (&mut e.grading, &mut e.suggested_grading, &mut e.graded_by, &mut e.graded_at)
            }
            ItemRef::Relationship(id) => {
                let r = self.relationship_mut(id).ok_or(CaseError::NotFound("relationship".into()))?;
                (&mut r.grading, &mut r.suggested_grading, &mut r.graded_by, &mut r.graded_at)
            }
            ItemRef::Evidence(id) => {
                let e = self.evidence.iter_mut().find(|e| e.id == id).ok_or(CaseError::NotFound("evidence".into()))?;
                (&mut e.grading, &mut e.suggested_grading, &mut e.graded_by, &mut e.graded_at)
            }
            _ => return Err(CaseError::Invalid("this item has no grading".into())),
        })
    }

    /// Set a grade. The audit log records who set it, the previous grade and
    /// any suggestion it replaced.
    pub fn set_grading(&mut self, item: ItemRef, grading: Grading) -> Result<(), CaseError> {
        self.set_grading_inner(item, grading, false)
    }

    /// Make the source's suggested grade the item's grade.
    pub fn accept_suggested_grade(&mut self, item: ItemRef) -> Result<(), CaseError> {
        let (_, suggested, _, _) = self.grade_slots(item)?;
        let g = suggested.ok_or(CaseError::Invalid("there is no suggested grade for this item".into()))?;
        self.set_grading_inner(item, g, true)
    }

    fn set_grading_inner(&mut self, item: ItemRef, grading: Grading, from_suggestion: bool) -> Result<(), CaseError> {
        let analyst = self.analyst.clone();
        let (g, suggested, by, at) = self.grade_slots(item)?;
        let previous = g.code();
        let suggestion = suggested.map(|s| s.code());
        *g = grading;
        *by = Some(analyst.clone());
        *at = Some(Utc::now());
        self.log(
            "grading_changed",
            json!({"item": item, "grading": grading.code(), "set_by": analyst, "previous": previous, "suggested": suggestion, "from_suggestion": from_suggestion}),
        );
        Ok(())
    }

    /// Replace an item's analyst notes. The audit log keeps a hash of the
    /// new text (the text itself is in the case).
    pub fn set_notes(&mut self, item: ItemRef, notes: &str) -> Result<(), CaseError> {
        let slot: &mut String = match item {
            ItemRef::Entity(id) => &mut self.entity_mut(id).ok_or(CaseError::NotFound("entity".into()))?.notes,
            ItemRef::Relationship(id) => {
                &mut self.relationships.iter_mut().find(|r| r.id == id).ok_or(CaseError::NotFound("relationship".into()))?.notes
            }
            ItemRef::Evidence(id) => {
                &mut self.evidence.iter_mut().find(|e| e.id == id).ok_or(CaseError::NotFound("evidence".into()))?.notes
            }
            ItemRef::Claim(id) => &mut self.claims.iter_mut().find(|c| c.id == id).ok_or(CaseError::NotFound("claim".into()))?.notes,
            ItemRef::Question(id) => {
                &mut self.questions.iter_mut().find(|q| q.id == id).ok_or(CaseError::NotFound("question".into()))?.notes
            }
            ItemRef::Hypothesis(id) => {
                &mut self.hypotheses.iter_mut().find(|h| h.id == id).ok_or(CaseError::NotFound("hypothesis".into()))?.notes
            }
        };
        if slot == notes {
            return Ok(());
        }
        *slot = notes.to_string();
        self.log("notes_edited", json!({"item": item, "notes_sha256": sha256_hex(notes.as_bytes()), "length": notes.len()}));
        Ok(())
    }

    // ----- findings --------------------------------------------------------

    pub fn add_question(&mut self, text: &str) -> Id {
        let q = Question { id: new_id(), text: text.trim().into(), notes: String::new(), created_at: Utc::now(), created_by: self.analyst.clone() };
        let id = q.id;
        self.log("question_added", json!({"question_id": id, "text": q.text}));
        self.questions.push(q);
        id
    }

    pub fn add_hypothesis(&mut self, question_id: Id, text: &str) -> Result<Id, CaseError> {
        if !self.questions.iter().any(|q| q.id == question_id) {
            return Err(CaseError::NotFound("question".into()));
        }
        let h = Hypothesis {
            id: new_id(),
            question_id,
            text: text.trim().into(),
            notes: String::new(),
            created_at: Utc::now(),
            created_by: self.analyst.clone(),
        };
        let id = h.id;
        self.log("hypothesis_added", json!({"hypothesis_id": id, "question_id": question_id, "text": h.text}));
        self.hypotheses.push(h);
        Ok(id)
    }

    /// Add a claim made by a person. A claim must rest on at least one piece
    /// of evidence.
    pub fn add_claim(
        &mut self,
        text: &str,
        confidence: Confidence,
        links: Vec<ClaimLink>,
        evidence_ids: Vec<Id>,
        entity_ids: Vec<Id>,
    ) -> Result<Id, CaseError> {
        if text.trim().is_empty() {
            return Err(CaseError::Invalid("a claim needs text".into()));
        }
        if evidence_ids.is_empty() {
            return Err(CaseError::Invalid("a claim must cite at least one piece of evidence".into()));
        }
        for e in &evidence_ids {
            if self.evidence_item(*e).is_none() {
                return Err(CaseError::NotFound(format!("evidence {e}")));
            }
        }
        for l in &links {
            if !self.hypotheses.iter().any(|h| h.id == l.hypothesis_id) {
                return Err(CaseError::NotFound("hypothesis".into()));
            }
        }
        let mut prov = Provenance::human(&self.analyst);
        prov.evidence_ids = evidence_ids.clone();
        let canvas = self.default_claim_canvas_pos(&entity_ids);
        let c = Claim {
            id: new_id(),
            text: text.trim().into(),
            links,
            confidence,
            evidence_ids,
            entity_ids,
            relationship_ids: Vec::new(),
            quotes: Vec::new(),
            provenance: prov,
            review: Review::default(),
            notes: String::new(),
            canvas,
            created_at: Utc::now(),
        };
        let id = c.id;
        self.log(
            "claim_added",
            json!({"claim_id": id, "text": c.text, "confidence": confidence.phrase(), "evidence_ids": c.evidence_ids}),
        );
        self.claims.push(c);
        Ok(id)
    }

    /// Compute a clean default canvas position for a new Claim card near its
    /// referenced entities (or offset beside existing items if none are positioned).
    pub fn default_claim_canvas_pos(&self, entity_ids: &[Id]) -> Option<CanvasPos> {
        let mut sx = 0.0f32;
        let mut sy = 0.0f32;
        let mut n = 0usize;
        for &eid in entity_ids {
            if let Some(cp) = self.entity(eid).and_then(|e| e.canvas) {
                if cp.x.is_finite() && cp.y.is_finite() {
                    sx += cp.x;
                    sy += cp.y;
                    n += 1;
                }
            }
        }
        let stagger = (self.claims.len() % 6) as f32;
        if n > 0 {
            Some(CanvasPos {
                x: sx / n as f32 + 180.0,
                y: sy / n as f32 - 90.0 + stagger * 110.0,
                pinned: false,
            })
        } else {
            Some(CanvasPos { x: 200.0, y: -120.0 + stagger * 110.0, pinned: false })
        }
    }

    /// Record a dated, hashed first-hand analyst attestation (direct observation
    /// or statement) as an `EvidenceKind::Attestation` item.
    pub fn add_attestation(&mut self, title: &str, statement: &str, grading: Grading) -> Result<Id, CaseError> {
        let body = statement.trim();
        if body.is_empty() {
            return Err(CaseError::Invalid("an attestation needs a statement".into()));
        }
        let clean_title = if title.trim().is_empty() {
            format!("Analyst attestation by {}", self.analyst)
        } else {
            title.trim().to_string()
        };
        let analyst = self.analyst.clone();
        let source_id = self.source_for(SourceKind::Person, &format!("analyst:{analyst}"), &format!("Analyst ({analyst})"));
        let now = Utc::now();
        let full_text = format!(
            "Analyst Attestation\nRecorded by: {analyst}\nRecorded at: {}\n\n{body}\n",
            crate::util::rfc3339(&now)
        );
        let (graded_by, graded_at) = if grading != Grading::default() {
            (Some(analyst.clone()), Some(now))
        } else {
            (None, None)
        };
        let ev = Evidence {
            id: new_id(),
            kind: EvidenceKind::Attestation,
            title: clean_title.clone(),
            source_id: Some(source_id),
            sha256: String::new(),
            size: 0,
            media_type: Some("text/plain; charset=utf-8".into()),
            url: None,
            final_url: None,
            retrieved_at: now,
            http_status: None,
            http_headers: Vec::new(),
            request: None,
            timestamp: None,
            c2pa: None,
            provenance: Provenance::human(&analyst),
            grading,
            suggested_grading: None,
            graded_by,
            graded_at,
            notes: format!("First-hand investigative attestation recorded by {analyst}."),
            from_cache: false,
        };
        let id = self.add_evidence(ev, full_text.into_bytes());
        self.log("attestation_added", json!({"evidence_id": id, "title": clean_title, "grading": grading.code()}));
        Ok(id)
    }

    /// Move a Claim card on the canvas (view state, not audit-logged).
    /// Non-finite coordinates (`NaN`/`Infinity`) are ignored.
    pub fn set_claim_pos(&mut self, claim_id: Id, pos: CanvasPos) {
        if !pos.x.is_finite() || !pos.y.is_finite() {
            return;
        }
        if let Some(c) = self.claims.iter_mut().find(|c| c.id == claim_id) {
            c.canvas = Some(pos);
        }
    }

    /// Unlink an entity from a claim's `entity_ids` list.
    pub fn unlink_entity_from_claim(&mut self, claim_id: Id, entity_id: Id) -> Result<(), CaseError> {
        let c = self
            .claims
            .iter_mut()
            .find(|c| c.id == claim_id)
            .ok_or(CaseError::NotFound("claim".into()))?;
        let before = c.entity_ids.len();
        c.entity_ids.retain(|id| *id != entity_id);
        if c.entity_ids.len() != before {
            self.log("claim_unlinks_item", json!({"claim_id": claim_id, "entity_id": entity_id}));
        }
        Ok(())
    }

    /// Attach an existing case evidence item (such as an OSINT lookup response,
    /// tool output, web search, or capture) directly to a claim.
    pub fn cite_evidence_in_claim(&mut self, claim_id: Id, evidence_id: Id) -> Result<(), CaseError> {
        if self.evidence_item(evidence_id).is_none() {
            return Err(CaseError::NotFound("evidence".into()));
        }
        let c = self
            .claims
            .iter_mut()
            .find(|c| c.id == claim_id)
            .ok_or(CaseError::NotFound("claim".into()))?;
        if c.evidence_ids.contains(&evidence_id) {
            return Ok(());
        }
        c.evidence_ids.push(evidence_id);
        if !c.provenance.evidence_ids.contains(&evidence_id) {
            c.provenance.evidence_ids.push(evidence_id);
        }
        self.log("claim_cites_evidence", json!({"claim_id": claim_id, "evidence_id": evidence_id}));
        Ok(())
    }

    /// Update the assessed ICD 203 confidence level of an existing claim.
    pub fn set_claim_confidence(&mut self, claim_id: Id, confidence: Confidence) -> Result<(), CaseError> {
        let c = self
            .claims
            .iter_mut()
            .find(|c| c.id == claim_id)
            .ok_or(CaseError::NotFound("claim".into()))?;
        if c.confidence == confidence {
            return Ok(());
        }
        let previous = c.confidence.phrase();
        c.confidence = confidence;
        self.log(
            "claim_confidence_changed",
            json!({"claim_id": claim_id, "previous": previous, "confidence": confidence.phrase()}),
        );
        Ok(())
    }

    // ----- lookup runs and the Review Queue --------------------------------

    /// Start a lookup run. Applies Quiet mode: a lookup that contacts the
    /// target is refused (and the refusal recorded) while it is on.
    pub fn begin_run(&mut self, spec: &LookupSpec, inputs: Vec<RunInput>) -> Result<RunTicket, CaseError> {
        if inputs.is_empty() {
            return Err(CaseError::Invalid("select at least one item to run a lookup on".into()));
        }
        for i in &inputs {
            if !accepts_item(&spec.accepts, i.kind, &i.value) {
                return Err(CaseError::Invalid(format!("{} does not accept {}", spec.name, i.kind.label())));
            }
        }
        if spec.id == crate::lookup::doh::ID && !self.settings.dns_over_https {
            return Err(CaseError::Invalid(
                "DNS via DNS-over-HTTPS resolver is off for this case. Turn it on in Settings first.".into(),
            ));
        }
        let mut run = LookupRun {
            id: new_id(),
            lookup_id: spec.id.clone(),
            lookup_name: spec.name.clone(),
            lookup_version: spec.version.clone(),
            contacts_target: spec.contacts_target,
            suggested_grade: spec.suggested_grade,
            inputs: inputs.clone(),
            started_at: Utc::now(),
            finished_at: None,
            run_by: self.analyst.clone(),
            status: RunStatus::Running,
            evidence_ids: Vec::new(),
            results: Vec::new(),
            notes: Vec::new(),
        };
        let values: Vec<&str> = inputs.iter().map(|i| i.value.as_str()).collect();
        if let Err(e) = self.check_quiet(&spec.name, spec.contacts_target) {
            run.status = RunStatus::Blocked { reason: "Quiet mode is on and this lookup contacts the target".into() };
            run.finished_at = Some(Utc::now());
            self.push_run(run);
            return Err(e);
        }
        self.log(
            "lookup_started",
            json!({"run_id": run.id, "lookup": spec.id, "version": spec.version, "inputs": values, "contacts_target": spec.contacts_target}),
        );
        let ticket = RunTicket { run_id: run.id, lookup_id: spec.id.clone(), inputs, result_limit: self.settings.results_per_lookup as usize };
        self.push_run(run);
        Ok(ticket)
    }

    /// Record the output of a finished run: its raw evidence is stored and
    /// its results land in the Review Queue, never directly in the case.
    pub fn complete_run(&mut self, run_id: Id, output: LookupOutput) -> Result<(), CaseError> {
        let idx = self.runs.iter().position(|r| r.id == run_id).ok_or(CaseError::NotFound("run".into()))?;
        let (lookup_id, lookup_name) = (self.runs[idx].lookup_id.clone(), self.runs[idx].lookup_name.clone());
        let source_kind = if lookup_id.starts_with("plugin:") || lookup_id.starts_with("tool:") {
            SourceKind::Plugin
        } else if lookup_id.starts_with("import:") {
            SourceKind::File
        } else {
            SourceKind::Lookup
        };
        let source_id = self.source_for(source_kind, &lookup_id, &lookup_name);
        let suggested = self.runs[idx].suggested_grade;
        if let Some(src) = self.sources.iter_mut().find(|s| s.id == source_id) {
            src.suggested_grade = suggested;
        }
        let run_prov = self.run_provenance(idx);

        let mut evidence_ids = Vec::new();
        for raw in output.evidence {
            let mut prov = run_prov.clone();
            prov.id = new_id();
            let ev = Evidence {
                id: new_id(),
                kind: match source_kind {
                    SourceKind::Plugin => EvidenceKind::PluginOutput,
                    SourceKind::File => EvidenceKind::FileCapture,
                    _ => EvidenceKind::LookupResponse,
                },
                title: raw.title,
                source_id: Some(source_id),
                sha256: String::new(),
                size: 0,
                media_type: raw.media_type,
                url: raw.url,
                final_url: raw.final_url,
                retrieved_at: raw.retrieved_at,
                http_status: raw.http_status,
                http_headers: raw.headers,
                request: raw.request_key.clone(),
                timestamp: None,
                c2pa: None,
                provenance: prov,
                grading: Grading::default(),
                suggested_grading: suggested,
                graded_by: None,
                graded_at: None,
                notes: String::new(),
                from_cache: raw.from_cache,
            };
            let fetched_at = ev.retrieved_at;
            let id = self.add_evidence(ev, raw.bytes);
            if let (Some(key), false) = (raw.request_key, raw.from_cache) {
                self.cache.insert(key, CacheEntry { evidence_id: id, fetched_at });
            }
            evidence_ids.push(id);
        }

        // Keep at most the case's results-per-lookup entities; properties for
        // known items are always kept, and the full response stays as evidence.
        let limit = self.settings.results_per_lookup.clamp(1, MAX_RESULTS_PER_LOOKUP) as usize;
        let total_entities = output.results.iter().filter(|d| matches!(d.item, ProposedItem::Entity { .. })).count();
        let mut kept_entities = 0usize;
        let mut notes = output.notes;
        let drafts: Vec<crate::lookup::Draft> = output
            .results
            .into_iter()
            .filter(|d| {
                if matches!(d.item, ProposedItem::Entity { .. }) {
                    kept_entities += 1;
                    kept_entities <= limit
                } else {
                    true
                }
            })
            .collect();
        if total_entities > limit {
            notes.push(format!(
                "Showing the first {limit} of {total_entities} results (the results-per-lookup limit). The full response is kept as evidence."
            ));
        }
        let name_index = drafts
            .iter()
            .any(|d| matches!(&d.item, ProposedItem::Entity { kind, .. } if crate::matching::is_name_kind(*kind)))
            .then(|| crate::matching::NameIndex::new(self));
        let results: Vec<ProposedResult> = drafts
            .into_iter()
            .map(|d| {
                let possible_matches = match (&name_index, &d.item) {
                    (Some(idx), ProposedItem::Entity { kind, value, label, .. }) => {
                        idx.possible_matches(self, *kind, value, label.as_deref())
                    }
                    _ => Vec::new(),
                };
                ProposedResult {
                    possible_matches,
                    detected_by_pattern: false,
                    accepted_entity_id: None,
                    id: new_id(),
                    item: d.item,
                    decision: Decision::Pending,
                    decided_by: None,
                    decided_at: None,
                    evidence_ids: d
                        .evidence
                        .iter()
                        .filter_map(|i| evidence_ids.get(*i).copied())
                        .chain(d.existing_evidence.iter().copied())
                        .collect(),
                    quote: d.quote,
                    span: d.span,
                }
            })
            .collect();
        let n = results.len();
        for r in &results {
            for e in &r.evidence_ids {
                if !evidence_ids.contains(e) {
                    evidence_ids.push(*e);
                }
            }
        }
        let hashes: Vec<String> =
            evidence_ids.iter().filter_map(|id| self.evidence_item(*id).map(|e| e.sha256.clone())).collect();
        let run = &mut self.runs[idx];
        run.results = results;
        run.evidence_ids = evidence_ids;
        run.notes.extend(notes);
        run.status = RunStatus::Finished;
        run.finished_at = Some(Utc::now());
        self.log_system("lookup_finished", json!({"run_id": run_id, "results": n, "evidence_sha256": hashes}));
        Ok(())
    }

    pub fn fail_run(&mut self, run_id: Id, message: &str) {
        let Some(run) = self.runs.iter_mut().find(|r| r.id == run_id) else { return };
        run.status = RunStatus::Failed { message: message.to_string() };
        run.finished_at = Some(Utc::now());
        self.log_system("lookup_failed", json!({"run_id": run_id, "error": message}));
    }

    /// Lookups that had not finished when the case was closed will never do
    /// so, except those in `still_running`: mark them, instead of showing them
    /// as running for ever.
    pub fn end_lost_runs(&mut self, still_running: &std::collections::HashSet<Id>) {
        let lost: Vec<Id> = self.runs.iter().filter(|r| r.status == RunStatus::Running && !still_running.contains(&r.id)).map(|r| r.id).collect();
        for id in lost {
            self.fail_run(id, "the case was closed before this lookup finished. Run it again to get its results");
        }
    }

    fn run_provenance(&self, idx: usize) -> Provenance {
        let run = &self.runs[idx];
        let inputs: Vec<String> = run.inputs.iter().map(|i| i.value.clone()).collect();
        let method = if run.lookup_id.starts_with("import:") {
            let file_name = run.notes.iter().find_map(|n| n.strip_prefix("import_file=")).unwrap_or("file").to_string();
            let sha256 = run.evidence_ids.last().and_then(|e| self.evidence_item(*e)).map(|e| e.sha256.clone()).unwrap_or_default();
            Method::Import { file_name, sha256 }
        } else if let Some(plugin) = run.lookup_id.strip_prefix("plugin:").or(run.lookup_id.starts_with("tool:").then_some(run.lookup_id.as_str())) {
            Method::Plugin {
                plugin_id: plugin.to_string(),
                plugin_version: run.lookup_version.clone(),
                manifest_sha256: run.notes.iter().find_map(|n| n.strip_prefix("manifest_sha256=")).unwrap_or("").to_string(),
                run_id: run.id,
                inputs,
                contacted_target: run.contacts_target,
            }
        } else {
            Method::Lookup {
                lookup_id: run.lookup_id.clone(),
                lookup_version: run.lookup_version.clone(),
                run_id: run.id,
                inputs,
                contacted_target: run.contacts_target,
            }
        };
        let mut p = Provenance::new(method, &run.run_by);
        p.obtained_at = run.started_at;
        p
    }

    fn result_provenance(&self, run_idx: usize, result: &ProposedResult) -> Provenance {
        let run = &self.runs[run_idx];
        let mut prov = if result.detected_by_pattern {
            let mut p = Provenance::new(
                Method::Extraction {
                    extractor: crate::extract::EXTRACTOR_ID.to_string(),
                    extractor_version: crate::extract::EXTRACTOR_VERSION.to_string(),
                    evidence_id: result.evidence_ids.first().copied().unwrap_or_default(),
                    span: result.span.unwrap_or((0, 0)),
                    quote: result.quote.clone().unwrap_or_default(),
                },
                &run.run_by,
            );
            p.obtained_at = run.started_at;
            p
        } else if run.lookup_id.starts_with("ai.") {
            let provider = run.notes.iter().find_map(|n| n.strip_prefix("ai_provider=")).unwrap_or("ai").to_string();
            let model = run.notes.iter().find_map(|n| n.strip_prefix("ai_model=")).unwrap_or(&run.lookup_version).to_string();
            let prompt_sha256 = run.notes.iter().find_map(|n| n.strip_prefix("ai_prompt_sha256=")).unwrap_or("").to_string();
            let citations = vec![Citation {
                evidence_id: result.evidence_ids.first().copied(),
                quote: result.quote.clone(),
            }];
            let mut p = Provenance::new(Method::Ai { provider, model, prompt_sha256, citations }, &run.run_by);
            p.obtained_at = run.started_at;
            p
        } else if run.lookup_id.starts_with("extract.") {
            let mut p = Provenance::new(
                Method::Extraction {
                    extractor: run.lookup_id.clone(),
                    extractor_version: run.lookup_version.clone(),
                    evidence_id: result.evidence_ids.first().copied().unwrap_or_default(),
                    span: result.span.unwrap_or((0, 0)),
                    quote: result.quote.clone().unwrap_or_default(),
                },
                &run.run_by,
            );
            p.obtained_at = run.started_at;
            p
        } else {
            self.run_provenance(run_idx)
        };
        prov.evidence_ids = result.evidence_ids.clone();
        prov.raw_sha256 = result.evidence_ids.first().and_then(|id| self.evidence_item(*id)).map(|e| e.sha256.clone());
        prov
    }

    /// Accept or reject one proposed result. Accepting adds it to the case
    /// (as unreviewed); rejecting leaves the case unchanged. Both are logged.
    pub fn decide(&mut self, run_id: Id, result_id: Id, decision: Decision) -> Result<(), CaseError> {
        self.decide_many(run_id, &[result_id], decision)
    }

    pub fn decide_all(&mut self, run_id: Id, decision: Decision) -> Result<(), CaseError> {
        let ids: Vec<Id> = self
            .run(run_id)
            .ok_or(CaseError::NotFound("run".into()))?
            .results
            .iter()
            .filter(|r| r.decision == Decision::Pending)
            .map(|r| r.id)
            .collect();
        self.decide_many(run_id, &ids, decision)
    }

    pub fn decide_many(&mut self, run_id: Id, result_ids: &[Id], decision: Decision) -> Result<(), CaseError> {
        if decision == Decision::Pending {
            return Err(CaseError::Invalid("a decision must be accept or reject".into()));
        }
        let run_idx = self.runs.iter().position(|r| r.id == run_id).ok_or(CaseError::NotFound("run".into()))?;
        let wanted: HashSet<Id> = result_ids.iter().copied().collect();
        // Results are applied in the order the lookup gave them, so that an
        // entity comes before the results that link to it.
        let order: Vec<usize> = self.runs[run_idx]
            .results
            .iter()
            .enumerate()
            .filter(|(_, r)| wanted.contains(&r.id) && r.decision == Decision::Pending)
            .map(|(i, _)| i)
            .collect();
        let mut touched_entities = Vec::new();
        let mut newly_created: HashSet<Id> = HashSet::new();
        let mut decided = Vec::new();
        for ri in order {
            let result = self.runs[run_idx].results[ri].clone();
            let mut accepted_id = None;
            if decision == Decision::Accepted {
                let prov = self.result_provenance(run_idx, &result);
                let suggested = self.runs[run_idx].suggested_grade;
                let entities_before = self.entities.len();
                if let Some(id) = self.apply_item(&result.item, prov, suggested) {
                    touched_entities.push(id);
                    accepted_id = Some(id);
                    if self.entities.len() > entities_before {
                        newly_created.insert(id);
                    }
                }
            }
            let analyst = self.analyst.clone();
            let r = &mut self.runs[run_idx].results[ri];
            r.decision = decision;
            r.decided_by = Some(analyst);
            r.decided_at = Some(Utc::now());
            r.accepted_entity_id = accepted_id;
            decided.push(r.id);
        }
        if decision == Decision::Accepted && !newly_created.is_empty() {
            self.apply_accepted_run_links(run_idx, &newly_created);
        }
        if !decided.is_empty() {
            let action = if decision == Decision::Accepted { "results_accepted" } else { "results_rejected" };
            self.log(action, json!({"run_id": run_id, "result_ids": decided, "entity_ids": touched_entities}));
        }
        Ok(())
    }

    /// Replay outgoing links from previously accepted/matched results in
    /// `run_idx` whose target just became resolvable via `newly_created`,
    /// running once per batch so deciding Review Queue items in any order
    /// connects links in O(N) without resurrecting links deleted on existing items.
    fn apply_accepted_run_links(&mut self, run_idx: usize, newly_created: &HashSet<Id>) {
        if newly_created.is_empty() {
            return;
        }
        let suggested = self.runs[run_idx].suggested_grade;
        // Collect only the indices of accepted results that carry outgoing links.
        let candidates: Vec<usize> = self.runs[run_idx]
            .results
            .iter()
            .enumerate()
            .filter_map(|(i, r)| {
                if r.decision != Decision::Accepted {
                    return None;
                }
                match &r.item {
                    ProposedItem::Entity { links, .. } if !links.is_empty() => Some(i),
                    _ => None,
                }
            })
            .collect();
        for ci in candidates {
            let res = self.runs[run_idx].results[ci].clone();
            let ProposedItem::Entity { kind, value, links, .. } = &res.item else { continue };
            let Some(src_id) = res
                .accepted_entity_id
                .filter(|id| self.entity(*id).is_some())
                .or_else(|| self.resolve(&EntityRef::Key { kind: *kind, value: value.clone() }))
            else {
                continue;
            };
            let mut prov: Option<Provenance> = None;
            for link in links {
                let Some(other) = self.resolve(&link.other) else { continue };
                if !newly_created.contains(&other) || other == src_id {
                    continue;
                }
                let p = prov.get_or_insert_with(|| self.result_provenance(run_idx, &res)).clone();
                let (from, to) = match link.direction {
                    Direction::Outgoing => (src_id, other),
                    Direction::Incoming => (other, src_id),
                };
                self.upsert_relationship(&link.kind, from, to, &link.properties, p, suggested);
            }
        }
    }

    /// Accept a proposed entity as the same thing as an existing one (a
    /// suggestion from [`crate::matching`], confirmed by the analyst). The
    /// proposed name is kept on the existing entity as an alias, with the
    /// proposal's provenance, properties and links.
    pub fn accept_as_match(&mut self, run_id: Id, result_id: Id, entity_id: Id) -> Result<(), CaseError> {
        let run_idx = self.runs.iter().position(|r| r.id == run_id).ok_or(CaseError::NotFound("run".into()))?;
        let ri = self.runs[run_idx].results.iter().position(|r| r.id == result_id).ok_or(CaseError::NotFound("result".into()))?;
        let result = self.runs[run_idx].results[ri].clone();
        if result.decision != Decision::Pending {
            return Err(CaseError::Invalid("this result has already been decided".into()));
        }
        let ProposedItem::Entity { kind, value, label, properties, links } = &result.item else {
            return Err(CaseError::Invalid("only a proposed entity can be matched to an existing one".into()));
        };
        let target = self.entity(entity_id).ok_or(CaseError::NotFound("entity".into()))?;
        if target.review.status == ReviewStatus::Rejected {
            return Err(CaseError::Invalid("cannot match a proposed result to a rejected entity".into()));
        }
        // Snapshot links on previously accepted results in this run that are
        // currently UNRESOLVED, so adding the new alias replays only links that
        // just became resolvable — never resurrecting links the analyst deleted.
        let previously_unresolved: Vec<(usize, usize)> = self.runs[run_idx]
            .results
            .iter()
            .enumerate()
            .filter(|(_, r)| r.decision == Decision::Accepted)
            .flat_map(|(ci, r)| match &r.item {
                ProposedItem::Entity { links, .. } => links
                    .iter()
                    .enumerate()
                    .filter(|(_, link)| self.resolve(&link.other).is_none())
                    .map(move |(li, _)| (ci, li))
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect();

        let norm_val = kind.normalise(value);
        let mut names: Vec<String> = Vec::new();
        for cand in [Some(value.as_str()), Some(norm_val.as_str()), label.as_deref()].into_iter().flatten() {
            let trimmed = cand.trim();
            if !trimmed.is_empty() && trimmed != target.value && trimmed != target.label && !names.iter().any(|n| n == trimmed) {
                names.push(trimmed.to_string());
            }
        }
        let prov = self.result_provenance(run_idx, &result);
        let suggested = self.runs[run_idx].suggested_grade;
        let mut props = properties.clone();
        props.extend(names.iter().map(|n| ("alias".to_string(), n.clone())));
        let item = ProposedItem::Properties { target: EntityRef::Id { id: entity_id }, properties: props };
        self.apply_item(&item, prov.clone(), suggested);
        for link in links {
            let Some(other) = self.resolve(&link.other) else { continue };
            if other == entity_id {
                continue;
            }
            let (from, to) = match link.direction {
                Direction::Outgoing => (entity_id, other),
                Direction::Incoming => (other, entity_id),
            };
            self.upsert_relationship(&link.kind, from, to, &link.properties, prov.clone(), suggested);
        }
        let analyst = self.analyst.clone();
        let r = &mut self.runs[run_idx].results[ri];
        r.decision = Decision::Accepted;
        r.decided_by = Some(analyst);
        r.decided_at = Some(Utc::now());
        r.accepted_entity_id = Some(entity_id);
        for (ci, li) in previously_unresolved {
            let res = self.runs[run_idx].results[ci].clone();
            let ProposedItem::Entity { kind, value, links, .. } = &res.item else { continue };
            let Some(link) = links.get(li) else { continue };
            let Some(other) = self.resolve(&link.other) else { continue };
            if other != entity_id {
                continue;
            }
            let Some(src_id) = res
                .accepted_entity_id
                .filter(|id| self.entity(*id).is_some())
                .or_else(|| self.resolve(&EntityRef::Key { kind: *kind, value: value.clone() }))
            else {
                continue;
            };
            if src_id == other {
                continue;
            }
            let p = self.result_provenance(run_idx, &res);
            let (from, to) = match link.direction {
                Direction::Outgoing => (src_id, other),
                Direction::Incoming => (other, src_id),
            };
            self.upsert_relationship(&link.kind, from, to, &link.properties, p, suggested);
        }
        self.log("result_matched_to_entity", json!({"run_id": run_id, "result_id": result_id, "entity_id": entity_id, "aliases": names}));
        Ok(())
    }

    /// Merge a proposed item into the case. Returns the entity it concerned.
    fn apply_item(&mut self, item: &ProposedItem, prov: Provenance, suggested: Option<Grading>) -> Option<Id> {
        match item {
            ProposedItem::Entity { kind, value, label, properties, links } => {
                let norm = kind.normalise(value);
                let id = match self.find_entity(*kind, &norm).map(|e| e.id) {
                    Some(id) => {
                        let e = self.entity_mut(id).expect("found above");
                        if !e.provenance.iter().any(|p| p.method == prov.method && p.evidence_ids == prov.evidence_ids) {
                            e.provenance.push(prov.clone());
                        }
                        id
                    }
                    None => {
                        let e = Entity::new(kind.refined(&norm), &norm, label.as_deref(), prov.clone());
                        let id = e.id;
                        self.push_entity(e);
                        id
                    }
                };
                let pid = prov.id;
                let e = self.entity_mut(id).expect("exists");
                if e.graded_by.is_none() && e.suggested_grading.is_none() {
                    e.suggested_grading = suggested;
                }
                for (k, v) in properties {
                    e.set_property(k, v, Some(pid));
                }
                for link in links {
                    let Some(other) = self.resolve(&link.other) else { continue };
                    if other == id {
                        continue;
                    }
                    let (from, to) = match link.direction {
                        Direction::Outgoing => (id, other),
                        Direction::Incoming => (other, id),
                    };
                    self.upsert_relationship(&link.kind, from, to, &link.properties, prov.clone(), suggested);
                }
                Some(id)
            }
            ProposedItem::Properties { target, properties } => {
                let id = self.resolve(target)?;
                let pid = prov.id;
                let e = self.entity_mut(id)?;
                if !e.provenance.iter().any(|p| p.method == prov.method && p.evidence_ids == prov.evidence_ids) {
                    e.provenance.push(prov);
                }
                for (k, v) in properties {
                    e.set_property(k, v, Some(pid));
                }
                Some(id)
            }
        }
    }

    fn upsert_relationship(&mut self, kind: &str, from: Id, to: Id, props: &[(String, String)], prov: Provenance, suggested: Option<Grading>) {
        let pid = prov.id;
        let mut new = Relationship::new(kind, from, to, prov);
        new.suggested_grading = suggested;
        // Amounts and times go into the link's own fields (for the Timeline
        // and Money Flow views).
        let given = |key: &str| props.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
        new.amount = given("amount.value").map(|value| Amount { value, asset: given("amount.asset").unwrap_or_default() });
        new.occurred_at = given("occurred_at").and_then(|v| DateTime::parse_from_rfc3339(&v).ok()).map(|t| t.with_timezone(&Utc));
        let own_field = |key: &str| matches!(key, "amount.value" | "amount.asset") || (key == "occurred_at" && new.occurred_at.is_some());
        new.properties = props.iter().filter(|(k, _)| !own_field(k)).map(|(k, v)| Property { key: k.clone(), value: v.clone(), from: Some(pid) }).collect();

        let in_transaction = self.is_transaction(from) || self.is_transaction(to);
        let known = self
            .relationships
            .iter_mut()
            .filter(|r| r.kind == kind && r.from == from && r.to == to)
            // A link without an amount says the same, only less of it.
            .filter(|r| r.same_fact(&new, in_transaction) || r.amount.is_none() || new.amount.is_none())
            .min_by_key(|r| (r.amount != new.amount || r.occurred_at != new.occurred_at, !r.same_fact(&new, in_transaction), r.review.status == ReviewStatus::Rejected));
        match known {
            Some(r) => {
                if r.provenance.iter().any(|p| p.method == new.provenance[0].method) {
                    new.provenance.clear();
                }
                r.absorb(new);
            }
            None => self.push_relationship(new),
        }
    }

    pub(crate) fn is_transaction(&self, id: Id) -> bool {
        self.entity(id).is_some_and(|e| e.kind == EntityKind::Transaction)
    }

    pub fn pending_results(&self) -> usize {
        self.runs.iter().map(LookupRun::pending).sum()
    }

    // ----- cache -----------------------------------------------------------

    /// Cached responses younger than the case's cache age, for seeding the
    /// lookup engine. The cache lives inside the encrypted case file, so no
    /// case data is ever written to disk in the clear.
    pub fn cache_snapshot(&self) -> HashMap<String, crate::net::CachedResponse> {
        let max_age = chrono::Duration::hours(self.settings.cache_hours as i64);
        let now = Utc::now();
        let mut out = HashMap::new();
        for (key, entry) in &self.cache {
            if now - entry.fetched_at > max_age {
                continue;
            }
            let Some(ev) = self.evidence_item(entry.evidence_id) else { continue };
            let Some(bytes) = self.blobs.get(&ev.sha256) else { continue };
            out.insert(
                key.clone(),
                crate::net::CachedResponse {
                    status: ev.http_status.unwrap_or(200),
                    headers: ev.http_headers.clone(),
                    body: bytes.to_vec(),
                    final_url: ev.final_url.clone().or(ev.url.clone()).unwrap_or_default(),
                    retrieved_at: ev.retrieved_at,
                },
            );
        }
        out
    }

    // ----- watch-lists -----------------------------------------------------

    /// (kind, value) -> watch-list name, for highlighting.
    pub fn watch_index(&self) -> HashMap<(EntityKind, String), String> {
        let mut m = HashMap::new();
        for wl in &self.watchlists {
            for e in &wl.entries {
                // Under every equivalent type, so a list made before the
                // Ethereum and platform-account types still matches.
                for k in e.kind.equivalents(&e.value) {
                    m.insert((k, k.normalise(&e.value)), wl.name.clone());
                }
            }
        }
        m
    }

    pub fn add_watchlist(&mut self, name: &str, entries: Vec<WatchEntry>) -> Id {
        let wl = Watchlist { id: new_id(), name: name.to_string(), entries, provenance: Provenance::human(&self.analyst) };
        let id = wl.id;
        self.log("watchlist_added", json!({"watchlist_id": id, "name": name, "entries": wl.entries.len()}));
        self.watchlists.push(wl);
        id
    }

    // ----- validation --------------------------------------------------------

    /// Check a case read from disk: supported version, intact audit chain,
    /// unique ids, every reference resolves and every evidence blob is present.
    pub fn validate(&self) -> Result<(), CaseError> {
        if self.format_version == 0 || self.format_version > FORMAT_VERSION {
            return Err(CaseError::Invalid(format!(
                "case format version {} is not supported by this version of Bananalyst",
                self.format_version
            )));
        }
        self.audit.verify().map_err(|e| CaseError::Invalid(format!("audit log check failed: {e}")))?;
        let mut ids = HashSet::new();
        for id in self
            .entities
            .iter()
            .map(|e| e.id)
            .chain(self.relationships.iter().map(|r| r.id))
            .chain(self.evidence.iter().map(|e| e.id))
            .chain(self.claims.iter().map(|c| c.id))
            .chain(self.questions.iter().map(|q| q.id))
            .chain(self.hypotheses.iter().map(|h| h.id))
        {
            if !ids.insert(id) {
                return Err(CaseError::Invalid(format!("duplicate id {id}")));
            }
        }
        let entity_ids: HashSet<Id> = self.entities.iter().map(|e| e.id).collect();
        for r in &self.relationships {
            if !entity_ids.contains(&r.from) || !entity_ids.contains(&r.to) {
                return Err(CaseError::Invalid(format!("relationship {} points at a missing entity", r.id)));
            }
        }
        for ev in &self.evidence {
            if !self.blobs.contains(&ev.sha256) {
                return Err(CaseError::Invalid(format!("evidence {} is missing its stored bytes", ev.id)));
            }
        }
        let question_ids: HashSet<Id> = self.questions.iter().map(|q| q.id).collect();
        for h in &self.hypotheses {
            if !question_ids.contains(&h.question_id) {
                return Err(CaseError::Invalid(format!("hypothesis {} points at a missing question", h.id)));
            }
        }
        let evidence_ids: HashSet<Id> = self.evidence.iter().map(|e| e.id).collect();
        for c in &self.claims {
            if c.evidence_ids.iter().any(|e| !evidence_ids.contains(e)) {
                return Err(CaseError::Invalid(format!("claim {} cites missing evidence", c.id)));
            }
        }
        // A second reviewer's confirmation needs two named, different people.
        let reviews = self
            .entities
            .iter()
            .map(|e| (e.id, &e.review))
            .chain(self.relationships.iter().map(|r| (r.id, &r.review)))
            .chain(self.claims.iter().map(|c| (c.id, &c.review)));
        for (id, r) in reviews.filter(|(_, r)| r.status == ReviewStatus::SecondReviewConfirmed) {
            match (r.first_by.as_deref().map(str::trim), r.by.as_deref().map(str::trim)) {
                (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() && !a.eq_ignore_ascii_case(b) => {}
                _ => return Err(CaseError::Invalid(format!("item {id} has a second review without two different reviewers"))),
            }
        }
        Ok(())
    }

    // ----- merging another case (multi-investigator workflow) ---------------

    /// Merge another validated [`Case`] into this one, preserving all content-
    /// addressed evidence blobs, cryptographic provenance, sources, entities
    /// (deduplicated by canonical `(kind, value)`), relationships, questions,
    /// hypotheses, claims and watch-lists.
    ///
    /// The source case's full JSONL audit log is stored as a SHA-256-hashed
    /// [`Evidence`] item so its chain of custody remains verifiable inside
    /// exported Evidence Bundles, and a single `case_merged` entry is appended
    /// to this case's own hash-chained audit log.
    pub fn merge_case(&mut self, other: &Case, file_name: &str) -> Result<MergeSummary, CaseError> {
        other.validate()?;
        if other.id == self.id {
            return Err(CaseError::Invalid("cannot merge a case into itself".into()));
        }

        let source_label = if other.name.trim().is_empty() { file_name.to_string() } else { other.name.clone() };
        let merge_source_id = self.source_for(SourceKind::File, &format!("Merged case: {source_label}"), file_name);

        // 1. Preserve the source case's complete audit log as a hashed evidence item.
        let audit_jsonl = other.audit.to_jsonl();
        let audit_bytes = audit_jsonl.into_bytes();
        let audit_size = audit_bytes.len() as u64;
        let audit_sha = self.blobs.put(audit_bytes);
        let audit_prov = Provenance::new(
            Method::Import { file_name: format!("merged case \u{201c}{source_label}\u{201d} ({file_name})"), sha256: audit_sha.clone() },
            &self.analyst,
        );
        let audit_ev_id = new_id();
        self.push_evidence(Evidence {
            id: audit_ev_id,
            kind: EvidenceKind::FileCapture,
            title: format!("Merged case audit log: {source_label}"),
            source_id: Some(merge_source_id),
            sha256: audit_sha.clone(),
            size: audit_size,
            media_type: Some("application/x-ndjson".into()),
            url: None,
            final_url: None,
            retrieved_at: Utc::now(),
            http_status: None,
            http_headers: Vec::new(),
            request: None,
            timestamp: None,
            c2pa: None,
            provenance: audit_prov,
            grading: Grading::new(Reliability::A, Credibility::Confirmed),
            suggested_grading: None,
            graded_by: Some(self.analyst.clone()),
            graded_at: Some(Utc::now()),
            notes: format!(
                "Source case ID: {}\nSource analyst: {}\nAudit entries: {}\nAudit head SHA-256: {}",
                other.id,
                other.analyst,
                other.audit.len(),
                other.audit.head_hash()
            ),
            from_cache: false,
        });

        // 2. Copy all content-addressed blobs (automatic SHA-256 deduplication).
        for (sha, bytes) in other.blobs.iter() {
            if !self.blobs.contains(sha) {
                self.blobs.insert_verified(sha.clone(), bytes.to_vec());
            }
        }

        // 3. Remap sources. One that both cases have stays one.
        let mut source_map: HashMap<Id, Id> = HashMap::new();
        for s in &other.sources {
            let sid = self.source_for(s.kind, &s.reference, &s.name);
            if let Some(source) = self.sources.iter_mut().find(|x| x.id == sid) {
                source.suggested_grade = source.suggested_grade.or(s.suggested_grade);
            }
            source_map.insert(s.id, sid);
        }

        // 4. Remap & deduplicate evidence items.
        let mut ev_map: HashMap<Id, Id> = HashMap::new();
        let mut evidence_added = 0usize;
        for ev in &other.evidence {
            if let Some(existing) = self.evidence.iter().find(|x| x.sha256 == ev.sha256 && x.title == ev.title) {
                ev_map.insert(ev.id, existing.id);
                continue;
            }
            let mut cloned = ev.clone();
            let old_id = cloned.id;
            cloned.id = new_id();
            cloned.source_id = cloned.source_id.and_then(|s| source_map.get(&s).copied()).or(Some(merge_source_id));
            cloned.provenance.id = new_id();
            cloned.provenance.evidence_ids.clear();
            ev_map.insert(old_id, cloned.id);
            self.push_evidence(cloned);
            evidence_added += 1;
        }

        let remap_prov = |p: &mut Provenance, ev_map: &HashMap<Id, Id>| -> Id {
            let old_id = p.id;
            p.id = new_id();
            p.evidence_ids = p.evidence_ids.iter().filter_map(|id| ev_map.get(id).copied()).collect();
            match &mut p.method {
                Method::Extraction { evidence_id, .. } => {
                    if let Some(&mapped) = ev_map.get(evidence_id) {
                        *evidence_id = mapped;
                    }
                }
                Method::Ai { citations, .. } => {
                    for c in citations {
                        c.evidence_id = c.evidence_id.and_then(|id| ev_map.get(&id).copied());
                    }
                }
                _ => {}
            }
            old_id
        };

        let analyst_name = self.analyst.clone();
        let make_merge_prov = || {
            let mut p = Provenance::new(
                Method::Import { file_name: format!("merged case \u{201c}{source_label}\u{201d}"), sha256: audit_sha.clone() },
                &analyst_name,
            );
            p.evidence_ids.push(audit_ev_id);
            p
        };

        // Compute an X-offset so newly merged canvas nodes sit cleanly to the right of existing ones.
        let x_offset = self
            .entities
            .iter()
            .filter_map(|e| e.canvas.map(|c| c.x))
            .fold(f32::NEG_INFINITY, f32::max);
        let other_min_x = other
            .entities
            .iter()
            .filter_map(|e| e.canvas.map(|c| c.x))
            .fold(f32::INFINITY, f32::min);
        let shift_x = if x_offset.is_finite() && other_min_x.is_finite() {
            (x_offset - other_min_x) + 320.0
        } else {
            0.0
        };

        // 5. Merge entities (canonical deduplication on (kind, value)).
        let mut ent_map: HashMap<Id, Id> = HashMap::new();
        let mut entities_added = 0usize;
        let mut entities_deduplicated = 0usize;

        for e in &other.entities {
            if e.review.status == ReviewStatus::Rejected {
                continue;
            }
            let mut prov_id_map: HashMap<Id, Id> = HashMap::new();
            let mut remapped_provs: Vec<Provenance> = e.provenance.clone();
            for p in &mut remapped_provs {
                let old_pid = remap_prov(p, &ev_map);
                prov_id_map.insert(old_pid, p.id);
            }
            remapped_provs.push(make_merge_prov());

            if let Some(existing_id) = self.find_entity(e.kind, &e.value).map(|x| x.id) {
                if let Some(target) = self.entity_mut(existing_id) {
                    for prop in &e.properties {
                        let mapped_from = prop.from.and_then(|pid| prov_id_map.get(&pid).copied());
                        target.set_property(&prop.key, &prop.value, mapped_from);
                    }
                    target.provenance.extend(remapped_provs);
                    for tag in &e.tags {
                        if !target.tags.contains(tag) {
                            target.tags.push(tag.clone());
                        }
                    }
                    if !e.notes.trim().is_empty() && !target.notes.contains(e.notes.trim()) {
                        if !target.notes.is_empty() {
                            target.notes.push_str("\n\n");
                        }
                        target.notes.push_str(&format!("[From {source_label}] {}", e.notes.trim()));
                    }
                    target.bookmark |= e.bookmark;
                    if target.grading == Grading::default() && e.grading != Grading::default() {
                        target.grading = e.grading;
                        target.graded_by = e.graded_by.clone();
                        target.graded_at = e.graded_at;
                    }
                }
                ent_map.insert(e.id, existing_id);
                entities_deduplicated += 1;
            } else {
                let mut cloned = e.clone();
                let old_id = cloned.id;
                cloned.id = new_id();
                cloned.provenance = remapped_provs;
                for prop in &mut cloned.properties {
                    prop.from = prop.from.and_then(|pid| prov_id_map.get(&pid).copied());
                }
                if let Some(pos) = &mut cloned.canvas {
                    pos.x += shift_x;
                    pos.pinned = false;
                }
                ent_map.insert(old_id, cloned.id);
                self.push_entity(cloned);
                entities_added += 1;
            }
        }

        // 6. Merge relationships (those that state the same fact become one).
        let mut rel_map: HashMap<Id, Id> = HashMap::new();
        let mut relationships_added = 0usize;
        let own_links = self.relationships.len();
        for r in &other.relationships {
            if r.review.status == ReviewStatus::Rejected {
                continue;
            }
            let (Some(&from), Some(&to)) = (ent_map.get(&r.from), ent_map.get(&r.to)) else { continue };
            if from == to {
                continue;
            }
            let mut prov_id_map: HashMap<Id, Id> = HashMap::new();
            let mut remapped_provs: Vec<Provenance> = r.provenance.clone();
            for p in &mut remapped_provs {
                let old_pid = remap_prov(p, &ev_map);
                prov_id_map.insert(old_pid, p.id);
            }
            remapped_provs.push(make_merge_prov());

            let in_transaction = self.is_transaction(from) || self.is_transaction(to);
            let mut cloned = Relationship { id: new_id(), from, to, provenance: remapped_provs, ..r.clone() };
            for prop in &mut cloned.properties {
                prop.from = prop.from.and_then(|pid| prov_id_map.get(&pid).copied());
            }
            let existing = self.relationships[..own_links].iter_mut().find(|x| {
                x.review.status != ReviewStatus::Rejected
                    && x.from == from
                    && x.to == to
                    && x.kind == r.kind
                    && x.same_fact(r, in_transaction)
            });
            if let Some(existing) = existing {
                let notes = r.notes.trim();
                if !notes.is_empty() {
                    cloned.notes = if existing.notes.contains(notes) { String::new() } else { format!("[From {source_label}] {notes}") };
                }
                rel_map.insert(r.id, existing.id);
                existing.absorb(cloned);
            } else {
                rel_map.insert(r.id, cloned.id);
                self.push_relationship(cloned);
                relationships_added += 1;
            }
        }

        // 7. Merge questions, hypotheses, and claims.
        let mut q_map: HashMap<Id, Id> = HashMap::new();
        for q in &other.questions {
            if let Some(existing) = self.questions.iter().find(|x| x.text.trim().eq_ignore_ascii_case(q.text.trim())) {
                q_map.insert(q.id, existing.id);
            } else {
                let mut cloned = q.clone();
                let old_id = cloned.id;
                cloned.id = new_id();
                q_map.insert(old_id, cloned.id);
                self.questions.push(cloned);
            }
        }

        let mut h_map: HashMap<Id, Id> = HashMap::new();
        for h in &other.hypotheses {
            let Some(&qid) = q_map.get(&h.question_id) else { continue };
            if let Some(existing) = self.hypotheses.iter().find(|x| x.question_id == qid && x.text.trim().eq_ignore_ascii_case(h.text.trim())) {
                h_map.insert(h.id, existing.id);
            } else {
                let mut cloned = h.clone();
                let old_id = cloned.id;
                cloned.id = new_id();
                cloned.question_id = qid;
                h_map.insert(old_id, cloned.id);
                self.hypotheses.push(cloned);
            }
        }

        let mut claims_added = 0usize;
        for c in &other.claims {
            if c.review.status == ReviewStatus::Rejected {
                continue;
            }
            if self.claims.iter().any(|x| x.text.trim().eq_ignore_ascii_case(c.text.trim())) {
                continue;
            }
            let mut cloned = c.clone();
            cloned.id = new_id();
            cloned.evidence_ids = cloned.evidence_ids.iter().filter_map(|id| ev_map.get(id).copied()).collect();
            cloned.entity_ids = cloned.entity_ids.iter().filter_map(|id| ent_map.get(id).copied()).collect();
            cloned.relationship_ids = cloned.relationship_ids.iter().filter_map(|id| rel_map.get(id).copied()).collect();
            cloned.links = cloned
                .links
                .iter()
                .filter_map(|l| h_map.get(&l.hypothesis_id).map(|&hid| ClaimLink { hypothesis_id: hid, stance: l.stance }))
                .collect();
            for quote in &mut cloned.quotes {
                quote.evidence_id = quote.evidence_id.and_then(|id| ev_map.get(&id).copied());
            }
            remap_prov(&mut cloned.provenance, &ev_map);
            if let Some(pos) = &mut cloned.canvas {
                pos.x += shift_x;
                pos.pinned = false;
            }
            self.claims.push(cloned);
            claims_added += 1;
        }

        // 8. Merge watch-lists.
        for wl in &other.watchlists {
            if let Some(existing) = self.watchlists.iter_mut().find(|w| w.name.eq_ignore_ascii_case(&wl.name)) {
                for entry in &wl.entries {
                    if !existing.entries.iter().any(|e| e.kind == entry.kind && e.value == entry.value) {
                        existing.entries.push(entry.clone());
                    }
                }
            } else {
                let mut cloned = wl.clone();
                cloned.id = new_id();
                cloned.provenance = make_merge_prov();
                self.watchlists.push(cloned);
            }
        }

        let summary = MergeSummary {
            source_case_name: source_label.clone(),
            entities_added,
            entities_deduplicated,
            relationships_added,
            evidence_added,
            claims_added,
            audit_evidence_id: audit_ev_id,
        };

        self.log(
            "case_merged",
            json!({
                "source_case_id": other.id,
                "source_case_name": source_label,
                "source_file": file_name,
                "source_analyst": other.analyst,
                "source_audit_head": other.audit.head_hash(),
                "audit_evidence_id": audit_ev_id,
                "entities_added": entities_added,
                "entities_deduplicated": entities_deduplicated,
                "relationships_added": relationships_added,
                "evidence_added": evidence_added,
                "claims_added": claims_added,
            }),
        );
        self.rebuild_index();
        self.validate()?;
        Ok(summary)
    }
}

/// Counts returned by [`Case::merge_case`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeSummary {
    pub source_case_name: String,
    pub entities_added: usize,
    pub entities_deduplicated: usize,
    pub relationships_added: usize,
    pub evidence_added: usize,
    pub claims_added: usize,
    pub audit_evidence_id: Id,
}
