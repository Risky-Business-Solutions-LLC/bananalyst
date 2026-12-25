//! Lookups: take selected items, return proposed items plus raw evidence.
//!
//! Every lookup declares whether it contacts the target directly
//! ([`LookupSpec::contacts_target`]). Runs only start through
//! [`crate::case::Case::begin_run`], which applies Quiet mode, and the
//! [`Engine`] only accepts the [`RunTicket`] that `begin_run` hands out.

pub mod assets_geo;
pub mod chain;
pub mod chain_ext;
pub mod community_intel;
pub mod corporate;
pub mod corporate_eu;
pub mod crtsh;
pub mod cyber;
pub mod dns;
pub mod doh;
pub mod identity;
pub mod names;
pub mod offline;
pub mod open_intel;
pub mod rdap;
pub mod sources;
pub mod threat_intel;
pub mod tron_sol;
pub mod us_disclosures;
pub mod wayback;

use std::collections::HashSet;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rayon::prelude::*;

use crate::case::RunTicket;
use crate::model::*;
use crate::net::{HttpResponse, Net};

#[derive(Clone, Debug, PartialEq)]
pub struct LookupSpec {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub accepts: Vec<EntityKind>,
    /// True if running it sends traffic to infrastructure the target may
    /// control or watch. Quiet mode blocks these.
    pub contacts_target: bool,
    /// Plain-language note on who is contacted.
    pub contact_note: String,
    /// Name used for rate limiting and source health.
    pub source: String,
    pub min_interval: Duration,
    pub docs: String,
    /// Grade suggested for results from this source (shown as unconfirmed).
    pub suggested_grade: Option<Grading>,
}

/// Raw bytes a lookup read, kept as evidence.
#[derive(Clone, Debug)]
pub struct RawEvidence {
    pub title: String,
    pub url: Option<String>,
    pub final_url: Option<String>,
    pub request_key: Option<String>,
    pub media_type: Option<String>,
    pub bytes: Vec<u8>,
    pub http_status: Option<u16>,
    pub headers: Vec<(String, String)>,
    pub retrieved_at: DateTime<Utc>,
    pub from_cache: bool,
}

impl RawEvidence {
    pub fn from_http(title: &str, r: &HttpResponse) -> RawEvidence {
        RawEvidence {
            title: title.to_string(),
            url: Some(r.url.clone()),
            final_url: Some(r.final_url.clone()),
            request_key: Some(r.request_key.clone()),
            media_type: r.media_type(),
            bytes: r.body.clone(),
            http_status: Some(r.status),
            headers: r.headers.clone(),
            retrieved_at: r.retrieved_at,
            from_cache: r.from_cache,
        }
    }
}

/// A proposed result before it is given an id in the Review Queue.
#[derive(Clone, Debug, PartialEq)]
pub struct Draft {
    pub item: ProposedItem,
    /// Indexes into [`LookupOutput::evidence`].
    pub evidence: Vec<usize>,
    /// Evidence already in the case (e.g. the pasted text for extraction).
    pub existing_evidence: Vec<Id>,
    pub quote: Option<String>,
    pub span: Option<(usize, usize)>,
}

fn clean_single_line(s: &str) -> String {
    crate::util::sanitize_display(s)
        .chars()
        .map(|c| if c == '\n' || c == '\t' { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

impl Draft {
    pub fn entity(kind: EntityKind, value: &str) -> Draft {
        let clean = clean_single_line(value);
        Draft {
            item: ProposedItem::Entity { kind, value: kind.normalise(&clean), label: None, properties: Vec::new(), links: Vec::new() },
            evidence: Vec::new(),
            existing_evidence: Vec::new(),
            quote: None,
            span: None,
        }
    }
    pub fn properties(target: EntityRef, properties: Vec<(String, String)>) -> Draft {
        let properties = properties
            .into_iter()
            .map(|(k, v)| (clean_single_line(&k), crate::util::sanitize_display(&v)))
            .collect();
        Draft {
            item: ProposedItem::Properties { target, properties },
            evidence: Vec::new(),
            existing_evidence: Vec::new(),
            quote: None,
            span: None,
        }
    }
    pub fn label(mut self, l: &str) -> Draft {
        if let ProposedItem::Entity { label, .. } = &mut self.item {
            *label = Some(clean_single_line(l));
        }
        self
    }
    pub fn prop(mut self, k: &str, v: &str) -> Draft {
        match &mut self.item {
            ProposedItem::Entity { properties, .. } | ProposedItem::Properties { properties, .. } => {
                properties.push((clean_single_line(k), crate::util::sanitize_display(v)))
            }
        }
        self
    }
    pub fn link(mut self, kind: &str, direction: Direction, other: EntityRef) -> Draft {
        if let ProposedItem::Entity { links, .. } = &mut self.item {
            links.push(ProposedLink { kind: clean_single_line(kind), direction, other, properties: Vec::new() });
        }
        self
    }
    pub fn evidence(mut self, idx: usize) -> Draft {
        self.evidence.push(idx);
        self
    }
    pub fn quote(mut self, q: &str) -> Draft {
        self.quote = Some(crate::util::shorten(&clean_single_line(q), 240));
        self
    }
}

#[derive(Clone, Debug, Default)]
pub struct LookupOutput {
    pub evidence: Vec<RawEvidence>,
    pub results: Vec<Draft>,
    pub notes: Vec<String>,
}

impl LookupOutput {
    /// Append another output, re-numbering its evidence indexes.
    pub fn merge(&mut self, other: LookupOutput) {
        let offset = self.evidence.len();
        self.evidence.extend(other.evidence);
        for mut d in other.results {
            for i in &mut d.evidence {
                *i += offset;
            }
            self.results.push(d);
        }
        self.notes.extend(other.notes);
    }

    pub fn add_evidence(&mut self, ev: RawEvidence) -> usize {
        self.evidence.push(ev);
        self.evidence.len() - 1
    }
}

pub trait Lookup: Send + Sync {
    fn spec(&self) -> &LookupSpec;
    /// Run on one input. Called on a worker thread.
    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String>;
    /// Give the lookup its API keys (read from the Keychain by the app).
    fn set_api_keys(&self, _keys: &std::collections::HashMap<String, String>) {}
    /// True when this lookup requires an API key/token that is not configured
    /// yet. Used so "Run all suitable lookups" can skip unconfigured services.
    fn needs_api_key(&self) -> bool {
        false
    }
    /// Why this lookup may not run in a case whose traffic goes through
    /// `proxy`, in words for the analyst. None when everything it sends goes
    /// through the proxy (as with [`Net`]), or when it sends nothing at all.
    /// A lookup that sends anything by another way must say no here and call
    /// [`case_proxy`] before it starts.
    fn refuses_proxy(&self, _proxy: &str) -> Option<String> {
        None
    }
}

/// The proxy of the open case, if it has one. An error when this lookup
/// cannot be sent through it: running it anyway would show the analyst's own
/// address.
pub fn case_proxy(lookup: &dyn Lookup, net: &Net) -> Result<Option<String>, String> {
    if let Some(why) = net.proxy_fault() {
        return Err(why);
    }
    let proxy = net.proxy_url();
    match proxy.as_deref().and_then(|p| lookup.refuses_proxy(p)) {
        Some(why) => Err(why),
        None => Ok(proxy),
    }
}

/// The input as an entity reference for links.
pub fn input_ref(input: &RunInput) -> EntityRef {
    match input.entity_id {
        Some(id) => EntityRef::Id { id },
        None => EntityRef::Key { kind: input.kind, value: input.value.clone() },
    }
}

pub struct Registry {
    lookups: Vec<Arc<dyn Lookup>>,
}

impl Registry {
    pub fn builtin() -> Registry {
        Registry {
            lookups: vec![
                Arc::new(dns::DnsLookup::new()),
                Arc::new(doh::DohLookup::new()),
                Arc::new(rdap::RdapLookup::new()),
                Arc::new(crtsh::CrtShLookup::new()),
                Arc::new(wayback::WaybackLookup::new()),
                Arc::new(sources::Gleif::new()),
                Arc::new(sources::OpenSanctions::new()),
                Arc::new(sources::InternetDb::new()),
                Arc::new(sources::ThreatFox::new()),
                Arc::new(chain::Chain::new(chain::Op::BtcAddress)),
                Arc::new(chain::Chain::new(chain::Op::BtcTransaction)),
                Arc::new(chain::Chain::new(chain::Op::BtcForward)),
                Arc::new(chain::Chain::new(chain::Op::BtcBackward)),
                Arc::new(chain::Chain::new(chain::Op::EthAddress)),
                Arc::new(chain::Chain::new(chain::Op::EthTransaction)),
                Arc::new(chain::Chain::new(chain::Op::EthForward)),
                Arc::new(chain::Chain::new(chain::Op::EthBackward)),
                Arc::new(tron_sol::TronScan::new()),
                Arc::new(tron_sol::Solscan::new()),
                Arc::new(offline::OfflineDecode::new()),
                Arc::new(assets_geo::NhtsaVin::new()),
                Arc::new(assets_geo::AdsbDb::new()),
                Arc::new(assets_geo::Nominatim::new()),
                Arc::new(corporate::SecEdgar::new()),
                Arc::new(corporate::EuVies::new()),
                Arc::new(corporate::OpenFigi::new()),
                Arc::new(cyber::CveIntel::new()),
                Arc::new(cyber::CirclHashlookup::new()),
                Arc::new(cyber::RipeStat::new()),
                Arc::new(chain_ext::SmartContractLookup::new()),
                Arc::new(chain_ext::SolanaRpc::new()),
                Arc::new(identity::PublicProfiles::new()),
                Arc::new(identity::EmailProfiles::new()),
                Arc::new(identity::GravatarProfile::new()),
                Arc::new(identity::PgpKeyserver::new()),
                Arc::new(corporate_eu::FranceAnnuaire::new()),
                Arc::new(corporate_eu::NorwayBrreg::new()),
                Arc::new(corporate_eu::UkCompaniesHouse::new()),
                Arc::new(corporate_eu::GlobalFishingWatch::new()),
                Arc::new(threat_intel::MalwareBazaar::new()),
                Arc::new(threat_intel::Urlhaus::new()),
                Arc::new(threat_intel::VirusTotal::new()),
                Arc::new(open_intel::LittleSis::new()),
                Arc::new(open_intel::PeeringDb::new()),
                Arc::new(open_intel::UrlScan::new()),
                Arc::new(open_intel::XposedOrNot::new()),
                Arc::new(community_intel::OccrpAleph::new()),
                Arc::new(community_intel::AbuseIpDb::new()),
                Arc::new(community_intel::GreyNoise::new()),
                Arc::new(community_intel::AlienVaultOtx::new()),
                Arc::new(corporate::SecEdgarFilings::new()),
                Arc::new(us_disclosures::ProPublica990::new()),
                Arc::new(us_disclosures::OpenFec::new()),
                Arc::new(us_disclosures::SenateLda::new()),
            ],
        }
    }

    /// Hand the API keys to the lookups that need them.
    pub fn set_api_keys(&self, keys: &std::collections::HashMap<String, String>) {
        for l in &self.lookups {
            l.set_api_keys(keys);
        }
    }

    pub fn add(&mut self, l: Arc<dyn Lookup>) {
        self.lookups.push(l);
    }

    pub fn all(&self) -> &[Arc<dyn Lookup>] {
        &self.lookups
    }

    pub fn get(&self, id: &str) -> Option<Arc<dyn Lookup>> {
        self.lookups.iter().find(|l| l.spec().id == id).cloned()
    }

    /// Lookups that accept every one of the given kinds.
    pub fn for_kinds(&self, kinds: &[EntityKind]) -> Vec<Arc<dyn Lookup>> {
        self.lookups.iter().filter(|l| !kinds.is_empty() && kinds.iter().all(|k| crate::model::accepts_kind(&l.spec().accepts, *k))).cloned().collect()
    }
}

/// Run a lookup on one input. A panic inside it (say, on an answer nobody
/// expected) becomes an error for this input: one bad answer must never end
/// the app, or leave a run that never finishes.
fn run_guarded(lookup: &dyn Lookup, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lookup.run_one(input, net))).unwrap_or_else(|panic| {
        let detail = panic.downcast_ref::<String>().cloned().or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
        Err(format!("this lookup stopped because of an internal error ({})", crate::util::shorten(&clean_single_line(&detail), 200)))
    })
}

pub enum JobEvent {
    Finished { run_id: Id, output: LookupOutput },
    Failed { run_id: Id, message: String },
}

impl JobEvent {
    pub fn run_id(&self) -> Id {
        match self {
            JobEvent::Finished { run_id, .. } | JobEvent::Failed { run_id, .. } => *run_id,
        }
    }
}

/// Runs lookups in the background on a thread pool sized to the CPU.
pub struct Engine {
    pool: rayon::ThreadPool,
    pub net: Arc<Net>,
    tx: Sender<JobEvent>,
    rx: Receiver<JobEvent>,
    notify: Option<Arc<dyn Fn() + Send + Sync>>,
    running: Arc<Mutex<HashSet<Id>>>,
}

impl Engine {
    pub fn new(net: Arc<Net>) -> Engine {
        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        let threads = (cpus * 2).clamp(8, 32);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("lookup-{i}"))
            .build()
            .expect("thread pool");
        let (tx, rx) = channel();
        Engine { pool, net, tx, rx, notify: None, running: Arc::default() }
    }

    /// Called (from a worker thread) whenever a job finishes, e.g. to wake the UI.
    pub fn set_notifier(&mut self, f: Arc<dyn Fn() + Send + Sync>) {
        self.notify = Some(f);
    }

    pub fn running(&self) -> usize {
        self.running.lock().expect("running lock").len()
    }

    /// The runs whose results are still to come. A run leaves this list only
    /// after its event can be polled.
    pub fn running_ids(&self) -> HashSet<Id> {
        self.running.lock().expect("running lock").clone()
    }

    /// Start a run. Built-in lookups share the I/O thread pool; external CLI
    /// tools and plugins run on dedicated threads so long-running scans (e.g.
    /// SpiderFoot or Amass) never starve fast lookups.
    pub fn spawn(&self, ticket: RunTicket, lookup: Arc<dyn Lookup>) {
        assert_eq!(ticket.lookup_id, lookup.spec().id, "ticket is for a different lookup");
        let (net, tx, notify, running) = (self.net.clone(), self.tx.clone(), self.notify.clone(), self.running.clone());
        let limit = ticket.result_limit;
        let is_external = ticket.lookup_id.starts_with("tool:") || ticket.lookup_id.starts_with("plugin:");
        running.lock().expect("running lock").insert(ticket.run_id);
        let job = move || {
            let parts: Vec<(String, Result<LookupOutput, String>)> = if is_external {
                ticket
                    .inputs
                    .iter()
                    .map(|i| {
                        LIMIT.with(|l| l.set(limit));
                        (i.value.clone(), run_guarded(lookup.as_ref(), i, &net))
                    })
                    .collect()
            } else {
                ticket
                    .inputs
                    .par_iter()
                    .map(|i| {
                        LIMIT.with(|l| l.set(limit));
                        (i.value.clone(), run_guarded(lookup.as_ref(), i, &net))
                    })
                    .collect()
            };
            let mut out = LookupOutput::default();
            let mut errors = Vec::new();
            for (value, part) in parts {
                match part {
                    Ok(o) => out.merge(o),
                    Err(e) => errors.push(format!("{value}: {e}")),
                }
            }
            let event = if !errors.is_empty() && out.results.is_empty() && out.evidence.is_empty() {
                JobEvent::Failed { run_id: ticket.run_id, message: errors.join("; ") }
            } else {
                out.notes.extend(errors);
                JobEvent::Finished { run_id: ticket.run_id, output: out }
            };
            let _ = tx.send(event);
            running.lock().expect("running lock").remove(&ticket.run_id);
            if let Some(n) = notify {
                n();
            }
        };
        if is_external {
            let _ = std::thread::Builder::new().name("lookup-ext".into()).spawn(job);
        } else {
            self.pool.spawn(job);
        }
    }

    pub fn poll(&self) -> Vec<JobEvent> {
        self.rx.try_iter().collect()
    }
}

thread_local! {
    static LIMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(50) };
}

/// The results-per-lookup limit of the run on this worker thread, for
/// lookups that page through results (e.g. transactions of an address).
pub fn result_limit() -> usize {
    LIMIT.with(|l| l.get())
}

/// Parse a JSON response body, with a clear error if it is not JSON.
pub fn parse_json(r: &HttpResponse, what: &str) -> Result<serde_json::Value, String> {
    serde_json::from_slice(&r.body).map_err(|e| format!("{what} did not return valid JSON ({e})"))
}
