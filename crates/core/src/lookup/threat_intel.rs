//! Wave 2 malware and threat intelligence lookups (free-key, strictly passive):
//!
//! * **abuse.ch MalwareBazaar** (`malwarebazaar`, reuses the `threatfox` abuse.ch
//!   `Auth-Key`): Queries sample metadata by MD5, SHA-1 or SHA-256 hash
//!   (`mb-api.abuse.ch/api/v1/`).
//! * **abuse.ch URLhaus** (`urlhaus`, reuses the `threatfox` abuse.ch `Auth-Key`):
//!   Queries malicious URLs (`/v1/url/`), hosting domains/IPs (`/v1/host/`) and
//!   payload MD5/SHA-256 hashes (`/v1/payload/`).
//! * **VirusTotal v3 (passive report)** (`virustotal`, free `x-apikey`, 4 req/min):
//!   Strictly passive `GET` lookups only — NEVER uploads files or submits URLs
//!   for scanning — covering `Hash`, `Url`, `Domain` and `IpAddress`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine as _;
use serde_json::Value;

use super::chain::rfc3339_from_unix;
use super::cyber::hash_algorithm;
use super::identity::clean_http_url;
use super::{input_ref, parse_json, result_limit, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::*;
use crate::net::{encode_component, Net};

#[allow(clippy::too_many_arguments)]
fn spec(
    id: &str,
    name: &str,
    desc: &str,
    accepts: Vec<EntityKind>,
    note: &str,
    source: &str,
    ms: u64,
    docs: &str,
    grade: Option<Grading>,
) -> LookupSpec {
    LookupSpec {
        id: id.into(),
        name: name.into(),
        version: "1".into(),
        description: desc.into(),
        accepts,
        contacts_target: false,
        contact_note: note.into(),
        source: source.into(),
        min_interval: Duration::from_millis(ms),
        docs: docs.into(),
        suggested_grade: grade,
    }
}

fn non_empty<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    let s = v[key].as_str()?.trim();
    (!s.is_empty()).then_some(s)
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn is_iso_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 8
        && b[2] == b':'
        && b[5] == b':'
        && b[..2].iter().all(u8::is_ascii_digit)
        && b[3..5].iter().all(u8::is_ascii_digit)
        && b[6..8].iter().all(u8::is_ascii_digit)
}

fn set_occurred_at(mut d: Draft, date: &str) -> Draft {
    let t = date.trim();
    if !t.is_ascii() {
        return d;
    }
    let ts = if t.len() >= 19 && is_iso_date(&t[..10]) && t.as_bytes()[10] == b' ' && is_iso_time(&t[11..19]) {
        // abuse.ch uses "YYYY-MM-DD HH:MM:SS" or "... UTC"
        format!("{}T{}Z", &t[..10], &t[11..19])
    } else if t.len() >= 19 && is_iso_date(&t[..10]) && t.as_bytes()[10] == b'T' {
        t.to_string()
    } else if is_iso_date(t) {
        format!("{t}T00:00:00Z")
    } else {
        return d;
    };
    if let ProposedItem::Entity { links, .. } = &mut d.item {
        if let Some(l) = links.last_mut() {
            l.properties.push(("occurred_at".into(), ts));
        }
    }
    d
}

// ---------------------------------------------------------------------------
// 1. abuse.ch MalwareBazaar (reuses abuse.ch `threatfox` Auth-Key)
// ---------------------------------------------------------------------------

pub struct MalwareBazaar {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl MalwareBazaar {
    pub fn new() -> MalwareBazaar {
        MalwareBazaar {
            spec: spec(
                "malwarebazaar",
                "MalwareBazaar (abuse.ch)",
                "Checks MD5, SHA-1 or SHA-256 hashes against abuse.ch MalwareBazaar for malware family signatures, file types, delivery methods, first-seen timestamps and equivalent hashes. Reuses your abuse.ch Auth-Key.",
                vec![EntityKind::Hash],
                "Contacts the abuse.ch MalwareBazaar API (mb-api.abuse.ch), not the target.",
                "malwarebazaar",
                1000,
                "https://bazaar.abuse.ch/api/",
                Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            ),
            key: Mutex::new(None),
        }
    }
}

impl Default for MalwareBazaar {
    fn default() -> Self {
        Self::new()
    }
}

pub fn malwarebazaar_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    if v["query_status"].as_str() != Some("ok") {
        return Vec::new();
    }
    let Some(sample) = v["data"].as_array().and_then(|a| a.first()) else { return Vec::new() };
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = vec![("malwarebazaar.found".into(), "yes".into())];

    for (k, pk) in [
        ("signature", "malwarebazaar.signature"),
        ("file_name", "malwarebazaar.file_name"),
        ("file_type", "malwarebazaar.file_type"),
        ("file_type_mime", "malwarebazaar.mime_type"),
        ("first_seen", "malwarebazaar.first_seen"),
        ("last_seen", "malwarebazaar.last_seen"),
        ("delivery_method", "malwarebazaar.delivery_method"),
        ("origin_country", "malwarebazaar.origin_country"),
        ("reporter", "malwarebazaar.reporter"),
        ("imphash", "malwarebazaar.imphash"),
        ("tlsh", "malwarebazaar.tlsh"),
    ] {
        if let Some(s) = non_empty(sample, k) {
            props.push((pk.to_string(), s.to_string()));
        }
    }
    if let Some(sz) = sample["file_size"].as_u64() {
        props.push(("malwarebazaar.file_size".into(), sz.to_string()));
    }
    let tags: Vec<&str> = sample["tags"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    if !tags.is_empty() {
        props.push(("malwarebazaar.tags".into(), tags.join(", ")));
    }
    let sig = non_empty(sample, "signature").unwrap_or("malware sample");
    out.push(Draft::properties(me.clone(), props).quote(&format!("MalwareBazaar: {sig}")));

    if let Some(sig) = non_empty(sample, "signature") {
        let mut d = Draft::entity(EntityKind::Other, &format!("Malware family: {sig}"))
            .label(sig)
            .link("associated_with", Direction::Incoming, me.clone())
            .prop("threat.family", sig)
            .prop("source", "MalwareBazaar")
            .quote(&format!("MalwareBazaar signature: {sig}"));
        if let Some(fs) = non_empty(sample, "first_seen") {
            d = set_occurred_at(d, fs);
        }
        out.push(d);
    }

    if let Some(fname) = non_empty(sample, "file_name") {
        out.push(
            Draft::entity(EntityKind::Document, fname)
                .link("hash_of", Direction::Incoming, me.clone())
                .prop("source", "MalwareBazaar")
                .quote(&format!("MalwareBazaar filename: {fname}")),
        );
    }

    let in_lower = input.value.trim().to_ascii_lowercase();
    for (k, algo) in [("md5_hash", "MD5"), ("sha1_hash", "SHA-1"), ("sha256_hash", "SHA-256")] {
        if let Some(h) = non_empty(sample, k) {
            let hl = h.to_ascii_lowercase();
            if hl != in_lower && hash_algorithm(&hl).is_some() {
                out.push(
                    Draft::entity(EntityKind::Hash, &hl)
                        .link("same_file_hash", Direction::Incoming, me.clone())
                        .prop("algorithm", algo)
                        .prop("source", "MalwareBazaar"),
                );
            }
        }
    }
    out
}

impl Lookup for MalwareBazaar {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = keys.get("threatfox").cloned();
    }

    fn needs_api_key(&self) -> bool {
        self.key.lock().expect("key lock").is_none()
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let key = self
            .key
            .lock()
            .expect("key lock")
            .clone()
            .ok_or("MalwareBazaar needs a free abuse.ch Auth-Key: add it in Settings, Sources")?;
        let h = input.value.trim().to_ascii_lowercase();
        if hash_algorithm(&h).is_none() {
            return Err("MalwareBazaar supports MD5 (32 hex), SHA-1 (40 hex) or SHA-256 (64 hex) hashes".into());
        }
        let body = format!("query=get_info&hash={}", encode_component(&h));
        let r = net
            .post_with(
                &self.spec.source,
                "https://mb-api.abuse.ch/api/v1/",
                "application/x-www-form-urlencoded",
                &[("Auth-Key", key.trim())],
                body.as_bytes(),
                self.spec.min_interval,
            )
            .map_err(|e| e.to_string())?;
        if r.status == 401 || r.status == 403 {
            return Err("MalwareBazaar refused the abuse.ch Auth-Key".into());
        }
        if r.status != 200 {
            return Err(format!("MalwareBazaar returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "MalwareBazaar")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("MalwareBazaar lookup for {h}"), &r));
        for d in malwarebazaar_parse(&v, input) {
            out.results.push(d.evidence(ev));
        }
        if out.results.is_empty() {
            out.notes.push(format!("MalwareBazaar: {}.", v["query_status"].as_str().unwrap_or("hash_not_found")));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 2. abuse.ch URLhaus (reuses abuse.ch `threatfox` Auth-Key)
// ---------------------------------------------------------------------------

pub struct Urlhaus {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl Urlhaus {
    pub fn new() -> Urlhaus {
        Urlhaus {
            spec: spec(
                "urlhaus",
                "URLhaus (abuse.ch)",
                "Checks URLs, domains, IP addresses and payload hashes (MD5/SHA-256) against abuse.ch URLhaus for malware distribution activity, payload hashes and hosting infrastructure. Reuses your abuse.ch Auth-Key.",
                vec![EntityKind::Url, EntityKind::Domain, EntityKind::IpAddress, EntityKind::Hash],
                "Contacts the abuse.ch URLhaus API (urlhaus-api.abuse.ch), not the target.",
                "urlhaus",
                1000,
                "https://urlhaus-api.abuse.ch/",
                Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            ),
            key: Mutex::new(None),
        }
    }
}

impl Default for Urlhaus {
    fn default() -> Self {
        Self::new()
    }
}

pub fn urlhaus_parse(v: &Value, input: &RunInput, limit: usize) -> Vec<Draft> {
    if v["query_status"].as_str() != Some("ok") {
        return Vec::new();
    }
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = vec![("urlhaus.listed".into(), "yes".into())];

    for (k, pk) in [
        ("url_status", "urlhaus.url_status"),
        ("threat", "urlhaus.threat"),
        ("date_added", "urlhaus.date_added"),
        ("firstseen", "urlhaus.first_seen"),
        ("lastseen", "urlhaus.last_seen"),
        ("reporter", "urlhaus.reporter"),
        ("signature", "urlhaus.signature"),
        ("file_type", "urlhaus.file_type"),
        ("url_count", "urlhaus.url_count"),
        ("host", "urlhaus.host"),
    ] {
        if let Some(s) = non_empty(v, k) {
            props.push((pk.to_string(), s.to_string()));
        } else if let Some(n) = v[k].as_u64() {
            props.push((pk.to_string(), n.to_string()));
        }
    }
    let tags: Vec<&str> = v["tags"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    if !tags.is_empty() {
        props.push(("urlhaus.tags".into(), tags.join(", ")));
    }
    out.push(Draft::properties(me.clone(), props).quote(&format!("URLhaus match for {}", input.value)));

    // URL response -> host + payloads
    if input.kind == EntityKind::Url {
        if let Some(host) = non_empty(v, "host") {
            let hk = if host.parse::<std::net::IpAddr>().is_ok() { EntityKind::IpAddress } else { EntityKind::Domain };
            out.push(
                Draft::entity(hk, host)
                    .link("hosted_on", Direction::Incoming, me.clone())
                    .prop("source", "URLhaus")
                    .quote(&format!("URLhaus host: {host}")),
            );
        }
        for p in v["payloads"].as_array().into_iter().flatten().take(limit.clamp(1, 10)) {
            if let Some(sha) = non_empty(p, "response_sha256").filter(|h| hash_algorithm(h).is_some()) {
                let mut d = Draft::entity(EntityKind::Hash, sha)
                    .link("delivers_payload", Direction::Incoming, me.clone())
                    .prop("algorithm", "SHA-256")
                    .prop("source", "URLhaus")
                    .quote(&format!("URLhaus payload {sha}"));
                if let Some(sig) = non_empty(p, "signature") {
                    d = d.prop("urlhaus.signature", sig);
                }
                if let Some(fnm) = non_empty(p, "filename") {
                    d = d.prop("urlhaus.filename", fnm);
                }
                if let Some(fs) = non_empty(p, "firstseen") {
                    d = set_occurred_at(d, fs);
                }
                out.push(d);
            }
        }
    }

    // Host or Payload response -> linked malicious URLs
    for u in v["urls"].as_array().into_iter().flatten().take(limit.clamp(1, 10)) {
        let Some(url_str) = non_empty(u, "url").and_then(|raw| clean_http_url(raw, false)) else { continue };
        let link = if input.kind == EntityKind::Hash { "delivered_by_url" } else { "malicious_url" };
        let mut d = Draft::entity(EntityKind::Url, &url_str)
            .link(link, Direction::Incoming, me.clone())
            .prop("source", "URLhaus")
            .quote(&format!("URLhaus: {url_str}"));
        if let Some(st) = non_empty(u, "url_status") {
            d = d.prop("urlhaus.status", st);
        }
        if let Some(th) = non_empty(u, "threat") {
            d = d.prop("urlhaus.threat", th);
        }
        if let Some(dt) = non_empty(u, "date_added").or_else(|| non_empty(u, "firstseen")) {
            d = set_occurred_at(d, dt);
        }
        out.push(d);
    }

    if let Some(sig) = non_empty(v, "signature") {
        out.push(
            Draft::entity(EntityKind::Other, &format!("Malware family: {sig}"))
                .label(sig)
                .link("associated_with", Direction::Incoming, me)
                .prop("threat.family", sig)
                .prop("source", "URLhaus")
                .quote(&format!("URLhaus payload signature: {sig}")),
        );
    }
    out
}

impl Lookup for Urlhaus {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = keys.get("threatfox").cloned();
    }

    fn needs_api_key(&self) -> bool {
        self.key.lock().expect("key lock").is_none()
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let key = self
            .key
            .lock()
            .expect("key lock")
            .clone()
            .ok_or("URLhaus needs a free abuse.ch Auth-Key: add it in Settings, Sources")?;
        let val = input.value.trim();
        let (endpoint, body) = match input.kind {
            EntityKind::Url => (
                "https://urlhaus-api.abuse.ch/v1/url/",
                format!("url={}", encode_component(val)),
            ),
            EntityKind::Domain | EntityKind::IpAddress => (
                "https://urlhaus-api.abuse.ch/v1/host/",
                format!("host={}", encode_component(val)),
            ),
            EntityKind::Hash => {
                let h = val.to_ascii_lowercase();
                match hash_algorithm(&h) {
                    Some("md5") => ("https://urlhaus-api.abuse.ch/v1/payload/", format!("md5_hash={h}")),
                    Some("sha256") => ("https://urlhaus-api.abuse.ch/v1/payload/", format!("sha256_hash={h}")),
                    Some("sha1") => return Err("URLhaus payload lookup supports MD5 or SHA-256 hashes (not SHA-1)".into()),
                    _ => return Err("not a valid MD5 or SHA-256 hash".into()),
                }
            }
            _ => return Err("URLhaus accepts URLs, domains, IP addresses or MD5/SHA-256 hashes".into()),
        };

        let r = net
            .post_with(
                &self.spec.source,
                endpoint,
                "application/x-www-form-urlencoded",
                &[("Auth-Key", key.trim())],
                body.as_bytes(),
                self.spec.min_interval,
            )
            .map_err(|e| e.to_string())?;
        if r.status == 401 || r.status == 403 {
            return Err("URLhaus refused the abuse.ch Auth-Key".into());
        }
        if r.status != 200 {
            return Err(format!("URLhaus returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "URLhaus")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("URLhaus lookup for {val}"), &r));
        for d in urlhaus_parse(&v, input, result_limit()) {
            out.results.push(d.evidence(ev));
        }
        if out.results.is_empty() {
            out.notes.push(format!("URLhaus: {}.", v["query_status"].as_str().unwrap_or("no_results")));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 3. VirusTotal v3 — Strictly Passive GET Report Lookup (Free API key)
// ---------------------------------------------------------------------------

pub struct VirusTotal {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl VirusTotal {
    pub fn new() -> VirusTotal {
        VirusTotal {
            spec: spec(
                "virustotal",
                "VirusTotal (passive report)",
                "Checks existing VirusTotal v3 multi-engine reputation reports for a file hash, URL, domain or IP address. Strictly passive GET only — never uploads files or submits URLs. Needs a free API key (4 req/min).",
                vec![EntityKind::Hash, EntityKind::Url, EntityKind::Domain, EntityKind::IpAddress],
                "Contacts the VirusTotal v3 API (www.virustotal.com) with passive GET requests only — never uploads files or contacts the target.",
                "virustotal",
                15_000,
                "https://docs.virustotal.com/reference/overview",
                Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            ),
            key: Mutex::new(None),
        }
    }
}

impl Default for VirusTotal {
    fn default() -> Self {
        Self::new()
    }
}

/// VirusTotal v3 URL identifier: unpadded URL-safe Base64 of the URL string.
pub fn virustotal_url_id(url: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(url.trim().as_bytes())
}

pub fn virustotal_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let attrs = &v["data"]["attributes"];
    if !attrs.is_object() {
        return Vec::new();
    }
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = Vec::new();

    // Detection statistics
    let stats = &attrs["last_analysis_stats"];
    if stats.is_object() {
        let mal = stats["malicious"].as_u64().unwrap_or(0);
        let sus = stats["suspicious"].as_u64().unwrap_or(0);
        let harm = stats["harmless"].as_u64().unwrap_or(0);
        let undet = stats["undetected"].as_u64().unwrap_or(0);
        let total = mal + sus + harm + undet;
        props.push(("vt.detections".into(), format!("{mal} malicious, {sus} suspicious / {total} engines")));
    }
    if let Some(rep) = attrs["reputation"].as_i64() {
        props.push(("vt.reputation".into(), rep.to_string()));
    }
    if let Some(label) = non_empty(&attrs["popular_threat_classification"], "suggested_threat_label") {
        props.push(("vt.threat_label".into(), label.to_string()));
    }
    if let Some(ts) = attrs["last_analysis_date"].as_i64().and_then(rfc3339_from_unix) {
        props.push(("vt.last_analysis_date".into(), ts));
    }
    for (k, pk) in [
        ("meaningful_name", "vt.file_name"),
        ("type_description", "vt.file_type"),
        ("registrar", "vt.registrar"),
        ("country", "vt.country"),
        ("as_owner", "vt.as_owner"),
        ("network", "vt.network"),
        ("title", "vt.page_title"),
    ] {
        if let Some(s) = non_empty(attrs, k) {
            props.push((pk.to_string(), s.to_string()));
        }
    }
    if let Some(asn) = attrs["asn"].as_u64() {
        props.push(("vt.asn".into(), format!("AS{asn}")));
    }
    let tags: Vec<&str> = attrs["tags"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    if !tags.is_empty() {
        props.push(("vt.tags".into(), tags.join(", ")));
    }
    if !props.is_empty() {
        let det = props.iter().find(|(k, _)| k == "vt.detections").map(|(_, v)| v.clone()).unwrap_or_else(|| "report".into());
        out.push(Draft::properties(me.clone(), props).quote(&format!("VirusTotal ({}): {det}", input.value)));
    }

    // Linked entities
    if let Some(label) = non_empty(&attrs["popular_threat_classification"], "suggested_threat_label") {
        let mut d = Draft::entity(EntityKind::Other, &format!("Threat: {label}"))
            .label(label)
            .link("classified_as", Direction::Incoming, me.clone())
            .prop("source", "VirusTotal")
            .quote(&format!("VirusTotal suggested threat label: {label}"));
        if let Some(ts) = attrs["last_analysis_date"].as_i64().and_then(rfc3339_from_unix) {
            d = set_occurred_at(d, &ts);
        }
        out.push(d);
    }

    if input.kind == EntityKind::Hash {
        if let Some(fname) = non_empty(attrs, "meaningful_name") {
            out.push(
                Draft::entity(EntityKind::Document, fname)
                    .link("hash_of", Direction::Incoming, me.clone())
                    .prop("source", "VirusTotal")
                    .quote(&format!("VirusTotal meaningful_name: {fname}")),
            );
        }
        let in_lower = input.value.trim().to_ascii_lowercase();
        for (k, algo) in [("md5", "MD5"), ("sha1", "SHA-1"), ("sha256", "SHA-256")] {
            if let Some(h) = non_empty(attrs, k) {
                let hl = h.to_ascii_lowercase();
                if hl != in_lower && hash_algorithm(&hl).is_some() {
                    out.push(
                        Draft::entity(EntityKind::Hash, &hl)
                            .link("same_file_hash", Direction::Incoming, me.clone())
                            .prop("algorithm", algo)
                            .prop("source", "VirusTotal"),
                    );
                }
            }
        }
    }

    if let Some(asn) = attrs["asn"].as_u64() {
        out.push(
            Draft::entity(EntityKind::Network, &format!("AS{asn}"))
                .link("originated_by_asn", Direction::Incoming, me.clone())
                .prop("network.type", "ASN")
                .prop("source", "VirusTotal")
                .quote(&format!("VirusTotal ASN: AS{asn}")),
        );
    }
    if let Some(net_cidr) = non_empty(attrs, "network") {
        out.push(
            Draft::entity(EntityKind::Network, net_cidr)
                .link(rel::WITHIN_NETWORK, Direction::Incoming, me.clone())
                .prop("source", "VirusTotal")
                .quote(&format!("VirusTotal network: {net_cidr}")),
        );
    }
    if let Some(owner) = non_empty(attrs, "as_owner") {
        out.push(
            Draft::entity(EntityKind::Organisation, owner)
                .link("as_owner_of", Direction::Outgoing, me.clone())
                .prop("source", "VirusTotal")
                .quote(&format!("VirusTotal AS owner: {owner}")),
        );
    }
    if let Some(reg) = non_empty(attrs, "registrar") {
        out.push(
            Draft::entity(EntityKind::Organisation, reg)
                .link("registrar", Direction::Outgoing, me)
                .prop("source", "VirusTotal")
                .quote(&format!("VirusTotal registrar: {reg}")),
        );
    }
    out
}

impl Lookup for VirusTotal {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = keys.get("virustotal").cloned();
    }

    fn needs_api_key(&self) -> bool {
        self.key.lock().expect("key lock").is_none()
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let key = self
            .key
            .lock()
            .expect("key lock")
            .clone()
            .ok_or("VirusTotal needs a free API key: add it in Settings, Sources")?;
        let val = input.value.trim();
        let url = match input.kind {
            EntityKind::Hash => {
                let h = val.to_ascii_lowercase();
                if hash_algorithm(&h).is_none() {
                    return Err("VirusTotal supports MD5, SHA-1 or SHA-256 hashes".into());
                }
                format!("https://www.virustotal.com/api/v3/files/{h}")
            }
            EntityKind::Domain => {
                let dom = val.trim_end_matches('.').to_ascii_lowercase();
                if dom.is_empty() || !dom.contains('.') || dom.contains(char::is_whitespace) {
                    return Err("not a valid domain name".into());
                }
                format!("https://www.virustotal.com/api/v3/domains/{}", encode_component(&dom))
            }
            EntityKind::IpAddress => {
                let ip: std::net::IpAddr = val.parse().map_err(|_| "not a valid IP address".to_string())?;
                format!("https://www.virustotal.com/api/v3/ip_addresses/{ip}")
            }
            EntityKind::Url => {
                let clean = clean_http_url(val, false).ok_or("not a valid http:// or https:// URL")?;
                format!("https://www.virustotal.com/api/v3/urls/{}", virustotal_url_id(&clean))
            }
            _ => return Err("VirusTotal accepts file hashes, URLs, domains or IP addresses".into()),
        };

        let r = net
            .get_with(&self.spec.source, &url, "application/json", &[("x-apikey", key.trim())], self.spec.min_interval)
            .map_err(|e| e.to_string())?;
        if r.status == 401 || r.status == 403 {
            return Err("VirusTotal refused the API key".into());
        }
        if r.status == 429 {
            return Err("VirusTotal rate limit reached (free tier allows 4 requests/minute, 500/day)".into());
        }
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("VirusTotal report for {val}"), &r));
        if r.status == 404 {
            out.notes.push("No existing VirusTotal report found (Bananalyst performs passive GET checks only and never uploads files or submits URLs).".into());
            return Ok(out);
        }
        if r.status != 200 {
            return Err(format!("VirusTotal returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "VirusTotal")?;
        for d in virustotal_parse(&v, input) {
            out.results.push(d.evidence(ev));
        }
        Ok(out)
    }
}
