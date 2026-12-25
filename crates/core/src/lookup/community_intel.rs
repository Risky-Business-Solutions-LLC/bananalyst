//! Wave 3 free community-key OSINT lookups (strictly passive, `contacts_target: false`):
//!
//! * **OCCRP Aleph** (`occrp-aleph`, free account `ApiKey`): Investigative
//!   journalism corpus of leaks, court filings, company registries and
//!   procurement data (`aleph.occrp.org/api/2/entities`).
//! * **AbuseIPDB** (`abuseipdb`, free key, 1,000 req/day): Crowdsourced IP
//!   abuse confidence score, ISP, usage type, Tor flag and report counts
//!   (`api.abuseipdb.com/api/v2/check`).
//! * **GreyNoise Community** (`greynoise`, free key): Separates benign internet
//!   background noise (RIOT: Googlebot, Shodan, Cloudflare) from malicious
//!   scanners (`api.greynoise.io/v3/community/{ip}`).
//! * **AlienVault OTX** (`alienvault-otx`, 100% free community key): Threat
//!   intelligence Pulses linking IPs, domains, URLs and hashes to adversary
//!   campaigns and malware families (`otx.alienvault.com/api/v1/indicators/...`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;

use super::cyber::{hash_algorithm, parse_asn};
use super::identity::clean_http_url;
use super::open_intel::is_valid_hostname;
use super::names::{own_name, same_name};
use super::{input_ref, parse_json, result_limit, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::*;
use crate::net::{encode_component, Net};

fn clean_key(keys: &HashMap<String, String>, name: &str) -> Option<String> {
    keys.get(name).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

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

fn set_occurred_at(mut d: Draft, date: &str) -> Draft {
    let t = date.trim();
    if !t.is_ascii() {
        return d;
    }
    let ts = if is_iso_date(t) {
        format!("{t}T00:00:00Z")
    } else if t.len() >= 19 && is_iso_date(&t[..10]) && t.as_bytes()[10] == b'T' {
        t.to_string()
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
// 1. OCCRP Aleph (Investigative Leaks & Corporate Registries — Free ApiKey)
// ---------------------------------------------------------------------------

pub struct OccrpAleph {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl OccrpAleph {
    pub fn new() -> OccrpAleph {
        OccrpAleph {
            spec: spec(
                "occrp-aleph",
                "OCCRP Aleph (leaks & registries)",
                "Searches OCCRP Aleph's investigative journalism corpus of company registries, leaked documents, court filings and procurement datasets (FollowTheMoney entities). Needs a free Aleph account API key.",
                vec![EntityKind::Person, EntityKind::Organisation, EntityKind::CompanyNumber, EntityKind::Email],
                "Contacts OCCRP Aleph's API (aleph.occrp.org), not the target.",
                "occrp-aleph",
                1000,
                "https://docs.aleph.occrp.org/developers/api/",
                Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            ),
            key: Mutex::new(None),
        }
    }
}

impl Default for OccrpAleph {
    fn default() -> Self {
        Self::new()
    }
}

fn aleph_schema_kind(schema: &str) -> EntityKind {
    match schema {
        "Person" => EntityKind::Person,
        "Company" | "Organization" | "LegalEntity" | "PublicBody" => EntityKind::Organisation,
        "Document" | "Pages" | "Table" | "PlainText" | "Email" | "Article" => EntityKind::Document,
        "Vessel" => EntityKind::Vessel,
        "Airplane" => EntityKind::Aircraft,
        "RealEstate" | "Address" => EntityKind::Location,
        _ => EntityKind::Other,
    }
}

/// Records from an Aleph search. The search covers many registers and leaked
/// documents, so every record is an item of its own, also when it carries the
/// searched name or another record's.
pub fn aleph_entities_parse(v: &Value, input: &RunInput, limit: usize) -> Vec<Draft> {
    let Some(results) = v["results"].as_array() else { return Vec::new() };
    let me = input_ref(input);
    let mut out = Vec::new();
    let caption_of = |rec: &'_ Value| {
        non_empty(rec, "caption").or_else(|| rec["properties"]["name"].as_array().and_then(|a| a.first()).and_then(Value::as_str)).map(str::to_string)
    };
    let captions: Vec<String> = results.iter().filter_map(caption_of).collect();
    let taken: Vec<&str> = captions.iter().map(String::as_str).chain([input.value.as_str()]).collect();

    for rec in results.iter().take(limit.clamp(1, 15)) {
        let Some(id) = non_empty(rec, "id") else { continue };
        let schema = non_empty(rec, "schema").unwrap_or("Entity");
        let caption = caption_of(rec).unwrap_or_else(|| id.to_string());
        let kind = aleph_schema_kind(schema);
        let props_obj = &rec["properties"];

        let mut d = Draft::entity(kind, &own_name(&caption, &format!("Aleph {}", crate::util::short_hash(id)), &taken, same_name(kind)))
            .link("aleph_match", Direction::Incoming, me.clone())
            .prop("aleph.id", id)
            .prop("aleph.schema", schema)
            .prop("source", "OCCRP Aleph")
            .quote(&format!("OCCRP Aleph ({schema}): {caption}"));

        if let Some(cid) = rec["collection_id"].as_u64().map(|n| n.to_string()).or_else(|| non_empty(rec, "collection_id").map(str::to_string)) {
            d = d.prop("aleph.collection_id", &cid);
        }
        let datasets: Vec<&str> = rec["datasets"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if !datasets.is_empty() {
            d = d.prop("aleph.datasets", &datasets.join(", "));
        }
        for (fk, pk) in [
            ("country", "aleph.countries"),
            ("jurisdiction", "aleph.jurisdiction"),
            ("registrationNumber", "aleph.registration_number"),
            ("incorporationDate", "aleph.incorporation_date"),
            ("birthDate", "aleph.birth_date"),
            ("nationality", "aleph.nationality"),
            ("address", "aleph.address"),
        ] {
            let vals: Vec<&str> = props_obj[fk].as_array().into_iter().flatten().filter_map(Value::as_str).take(4).collect();
            if !vals.is_empty() {
                d = d.prop(pk, &vals.join(" | "));
            }
        }
        if let Some(dt) = props_obj["incorporationDate"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .or_else(|| non_empty(rec, "first_seen"))
        {
            d = set_occurred_at(d, dt);
        }
        out.push(d);
    }
    out
}

impl Lookup for OccrpAleph {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = clean_key(keys, "occrp_aleph");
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
            .ok_or("OCCRP Aleph needs a free account API key: add it in Settings, Sources")?;
        let q = input.value.trim();
        if q.len() < 2 {
            return Err("enter a name, company number, or email to search OCCRP Aleph".into());
        }
        let lim = result_limit().clamp(1, 15);
        let url = format!("https://aleph.occrp.org/api/2/entities?q={}&limit={lim}", encode_component(q));
        let auth = format!("ApiKey {}", key.trim());
        let r = net
            .get_with(&self.spec.source, &url, "application/json", &[("Authorization", &auth)], self.spec.min_interval)
            .map_err(|e| e.to_string())?;
        if r.status == 401 || r.status == 403 {
            return Err("OCCRP Aleph refused the API key".into());
        }
        if r.status != 200 {
            return Err(format!("OCCRP Aleph returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "OCCRP Aleph")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("OCCRP Aleph search for {q}"), &r));
        for d in aleph_entities_parse(&v, input, lim) {
            out.results.push(d.evidence(ev));
        }
        if out.results.is_empty() {
            out.notes.push("OCCRP Aleph returned no matching records.".into());
        } else {
            out.notes.push("Aleph matches are by search query: inspect collection provenance before linking.".into());
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 2. AbuseIPDB v2 (IP Abuse Reputation — Free API key, 1,000 req/day)
// ---------------------------------------------------------------------------

pub struct AbuseIpDb {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl AbuseIpDb {
    pub fn new() -> AbuseIpDb {
        AbuseIpDb {
            spec: spec(
                "abuseipdb",
                "AbuseIPDB (IP reputation)",
                "Checks crowdsourced IP abuse confidence score (0–100%), report count, ISP, usage type, Tor exit-node flag and associated hostnames. Needs a free API key (1,000 req/day).",
                vec![EntityKind::IpAddress],
                "Contacts the AbuseIPDB API (api.abuseipdb.com), not the target IP.",
                "abuseipdb",
                1000,
                "https://docs.abuseipdb.com/",
                Some(Grading::new(Reliability::C, Credibility::PossiblyTrue)),
            ),
            key: Mutex::new(None),
        }
    }
}

impl Default for AbuseIpDb {
    fn default() -> Self {
        Self::new()
    }
}

pub fn abuseipdb_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let data = &v["data"];
    if !data.is_object() {
        return Vec::new();
    }
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = Vec::new();

    if let Some(score) = data["abuseConfidenceScore"].as_u64() {
        props.push(("abuseipdb.confidence_score".into(), format!("{score}%")));
    }
    if let Some(tot) = data["totalReports"].as_u64() {
        props.push(("abuseipdb.total_reports".into(), tot.to_string()));
    }
    if let Some(users) = data["numDistinctUsers"].as_u64() {
        props.push(("abuseipdb.distinct_reporters".into(), users.to_string()));
    }
    if let Some(tor) = data["isTor"].as_bool() {
        props.push(("abuseipdb.is_tor".into(), if tor { "yes".into() } else { "no".into() }));
    }
    if data["isWhitelisted"].as_bool() == Some(true) {
        props.push(("abuseipdb.whitelisted".into(), "yes".into()));
    }
    for (k, pk) in [
        ("usageType", "abuseipdb.usage_type"),
        ("isp", "abuseipdb.isp"),
        ("domain", "abuseipdb.domain"),
        ("countryCode", "abuseipdb.country"),
        ("lastReportedAt", "abuseipdb.last_reported_at"),
    ] {
        if let Some(s) = non_empty(data, k) {
            props.push((pk.to_string(), s.to_string()));
        }
    }
    if !props.is_empty() {
        let score = data["abuseConfidenceScore"].as_u64().unwrap_or(0);
        let reps = data["totalReports"].as_u64().unwrap_or(0);
        out.push(Draft::properties(me.clone(), props).quote(&format!("AbuseIPDB: {score}% confidence ({reps} reports)")));
    }

    if let Some(isp) = non_empty(data, "isp") {
        out.push(
            Draft::entity(EntityKind::Organisation, isp)
                .link("isp_of", Direction::Outgoing, me.clone())
                .prop("source", "AbuseIPDB")
                .quote(&format!("AbuseIPDB ISP: {isp}")),
        );
    }
    if let Some(dom) = non_empty(data, "domain").filter(|d| d.contains('.')) {
        out.push(
            Draft::entity(EntityKind::Domain, dom)
                .link("associated_domain", Direction::Incoming, me.clone())
                .prop("source", "AbuseIPDB"),
        );
    }
    for h in data["hostnames"].as_array().into_iter().flatten().filter_map(Value::as_str).take(5) {
        if h.contains('.') {
            out.push(
                Draft::entity(EntityKind::Domain, h)
                    .link(rel::REVERSE_DNS, Direction::Incoming, me.clone())
                    .prop("source", "AbuseIPDB"),
            );
        }
    }
    if let Some(cc) = non_empty(data, "countryCode") {
        out.push(
            Draft::entity(EntityKind::Location, cc)
                .link("located_in", Direction::Incoming, me)
                .prop("source", "AbuseIPDB"),
        );
    }
    out
}

impl Lookup for AbuseIpDb {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = clean_key(keys, "abuseipdb");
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
            .ok_or("AbuseIPDB needs a free API key: add it in Settings, Sources")?;
        let ip: IpAddr = input.value.trim().parse().map_err(|_| "not a valid IP address".to_string())?;
        let url = format!("https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90");
        let r = net
            .get_with(&self.spec.source, &url, "application/json", &[("Key", key.trim())], self.spec.min_interval)
            .map_err(|e| e.to_string())?;
        if r.status == 401 || r.status == 403 {
            return Err("AbuseIPDB refused the API key".into());
        }
        if r.status != 200 {
            return Err(format!("AbuseIPDB returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "AbuseIPDB")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("AbuseIPDB check for {ip}"), &r));
        for d in abuseipdb_parse(&v, input) {
            out.results.push(d.evidence(ev));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 3. GreyNoise Community API v3 (Internet Noise vs. Targeted Threat — Free Key)
// ---------------------------------------------------------------------------

pub struct GreyNoise {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl GreyNoise {
    pub fn new() -> GreyNoise {
        GreyNoise {
            spec: spec(
                "greynoise",
                "GreyNoise Community (IP noise)",
                "Distinguishes harmless internet background services/scanners (RIOT: Googlebot, Cloudflare, Shodan) from malicious mass-scanners. Needs a free GreyNoise Community API key.",
                vec![EntityKind::IpAddress],
                "Contacts the GreyNoise Community API (api.greynoise.io), not the target IP.",
                "greynoise",
                1000,
                "https://docs.greynoise.io/reference/get_v3-community-ip",
                Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            ),
            key: Mutex::new(None),
        }
    }
}

impl Default for GreyNoise {
    fn default() -> Self {
        Self::new()
    }
}

pub fn greynoise_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    if !v.is_object() || (v["noise"].is_null() && v["riot"].is_null()) {
        return Vec::new();
    }
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = Vec::new();

    let noise = v["noise"].as_bool().unwrap_or(false);
    let riot = v["riot"].as_bool().unwrap_or(false);
    props.push(("greynoise.noise".into(), if noise { "yes (internet scanner)".into() } else { "no".into() }));
    props.push(("greynoise.riot".into(), if riot { "yes (known benign service)".into() } else { "no".into() }));
    for (k, pk) in [
        ("classification", "greynoise.classification"),
        ("name", "greynoise.name"),
        ("last_seen", "greynoise.last_seen"),
    ] {
        if let Some(s) = non_empty(v, k) {
            props.push((pk.to_string(), s.to_string()));
        }
    }
    if let Some(vis) = non_empty(v, "link").and_then(|u| clean_http_url(u, false)) {
        props.push(("greynoise.visualizer_url".into(), vis));
    }
    let cls = non_empty(v, "classification").unwrap_or("unknown");
    let nm = non_empty(v, "name").unwrap_or("unknown");
    out.push(Draft::properties(me.clone(), props).quote(&format!("GreyNoise: {cls} ({nm}, noise={noise}, riot={riot})")));

    if let Some(org) = non_empty(v, "name").filter(|n| !n.eq_ignore_ascii_case("unknown")) {
        let mut d = Draft::entity(EntityKind::Organisation, org)
            .link("operator_of", Direction::Outgoing, me)
            .prop("greynoise.classification", cls)
            .prop("source", "GreyNoise Community")
            .quote(&format!("GreyNoise operator: {org} ({cls})"));
        if let Some(ls) = non_empty(v, "last_seen") {
            d = set_occurred_at(d, ls);
        }
        out.push(d);
    }
    out
}

impl Lookup for GreyNoise {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = clean_key(keys, "greynoise");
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
            .ok_or("GreyNoise Community needs a free API key: add it in Settings, Sources")?;
        let ip: IpAddr = input.value.trim().parse().map_err(|_| "not a valid IP address".to_string())?;
        let url = format!("https://api.greynoise.io/v3/community/{ip}");
        let r = net
            .get_with(&self.spec.source, &url, "application/json", &[("key", key.trim())], self.spec.min_interval)
            .map_err(|e| e.to_string())?;
        if r.status == 401 || r.status == 403 {
            return Err("GreyNoise refused the API key".into());
        }
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("GreyNoise Community for {ip}"), &r));
        if r.status == 404 {
            out.results.push(
                Draft::properties(
                    input_ref(input),
                    vec![("greynoise.noise".into(), "no (not observed scanning)".into()), ("greynoise.riot".into(), "no".into())],
                )
                .evidence(ev)
                .quote("IP not seen in GreyNoise noise or RIOT datasets"),
            );
            out.notes.push("GreyNoise: IP not observed in internet background noise or RIOT.".into());
            return Ok(out);
        }
        if r.status != 200 {
            return Err(format!("GreyNoise returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "GreyNoise")?;
        for d in greynoise_parse(&v, input) {
            out.results.push(d.evidence(ev));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 4. AlienVault OTX (Open Threat Exchange — 100% Free Community Key)
// ---------------------------------------------------------------------------

pub struct AlienVaultOtx {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl AlienVaultOtx {
    pub fn new() -> AlienVaultOtx {
        AlienVaultOtx {
            spec: spec(
                "alienvault-otx",
                "AlienVault OTX (threat pulses)",
                "Checks AlienVault Open Threat Exchange for community threat Pulses, adversary campaigns, malware families and reference reports linked to an IP, domain, URL or file hash. Needs a free OTX API key.",
                vec![EntityKind::IpAddress, EntityKind::Domain, EntityKind::Url, EntityKind::Hash],
                "Contacts the AlienVault OTX API (otx.alienvault.com), not the target.",
                "alienvault-otx",
                1000,
                "https://otx.alienvault.com/api",
                Some(Grading::new(Reliability::C, Credibility::PossiblyTrue)),
            ),
            key: Mutex::new(None),
        }
    }
}

impl Default for AlienVaultOtx {
    fn default() -> Self {
        Self::new()
    }
}

pub fn otx_endpoint(kind: EntityKind, raw: &str) -> Result<String, String> {
    let val = raw.trim();
    match kind {
        EntityKind::IpAddress => {
            let ip: IpAddr = val.parse().map_err(|_| "not a valid IP address".to_string())?;
            let ty = if ip.is_ipv4() { "IPv4" } else { "IPv6" };
            Ok(format!("https://otx.alienvault.com/api/v1/indicators/{ty}/{ip}/general"))
        }
        EntityKind::Domain => {
            let dom = val.trim_end_matches('.').to_ascii_lowercase();
            if !is_valid_hostname(&dom) {
                return Err("not a valid domain name".into());
            }
            Ok(format!("https://otx.alienvault.com/api/v1/indicators/domain/{}/general", encode_component(&dom)))
        }
        EntityKind::Hash => {
            let h = val.to_ascii_lowercase();
            if hash_algorithm(&h).is_none() {
                return Err("AlienVault OTX supports MD5, SHA-1 or SHA-256 hashes".into());
            }
            Ok(format!("https://otx.alienvault.com/api/v1/indicators/file/{h}/general"))
        }
        EntityKind::Url => {
            let clean = clean_http_url(val, false).ok_or("not a valid http:// or https:// URL")?;
            Ok(format!("https://otx.alienvault.com/api/v1/indicators/url/general?url={}", encode_component(&clean)))
        }
        _ => Err("AlienVault OTX accepts IPs, domains, URLs or file hashes".into()),
    }
}

pub fn otx_general_parse(v: &Value, input: &RunInput, limit: usize) -> Vec<Draft> {
    if !v.is_object() {
        return Vec::new();
    }
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = Vec::new();
    let count = v["pulse_info"]["count"].as_u64().unwrap_or(0);
    props.push(("otx.pulse_count".into(), count.to_string()));
    if let Some(rep) = v["reputation"].as_i64() {
        props.push(("otx.reputation".into(), rep.to_string()));
    }
    for (k, pk) in [("asn", "otx.asn"), ("country_name", "otx.country"), ("city", "otx.city")] {
        if let Some(s) = non_empty(v, k) {
            props.push((pk.to_string(), s.to_string()));
        }
    }
    out.push(Draft::properties(me.clone(), props).quote(&format!("AlienVault OTX: {count} threat pulse(s)")));

    if let Some(asn_raw) = non_empty(v, "asn") {
        // OTX formats ASN as "AS15169 Google LLC"
        let first = asn_raw.split_whitespace().next().unwrap_or(asn_raw);
        if let Some(asn_num) = parse_asn(first) {
            out.push(
                Draft::entity(EntityKind::Network, &format!("AS{asn_num}"))
                    .link("originated_by_asn", Direction::Incoming, me.clone())
                    .prop("network.type", "ASN")
                    .prop("source", "AlienVault OTX"),
            );
        }
    }
    if let Some(country) = non_empty(v, "country_name") {
        out.push(
            Draft::entity(EntityKind::Location, country)
                .link("located_in", Direction::Incoming, me.clone())
                .prop("source", "AlienVault OTX"),
        );
    }

    let mut seen_adv = std::collections::HashSet::new();
    let mut seen_mal = std::collections::HashSet::new();
    for pulse in v["pulse_info"]["pulses"].as_array().into_iter().flatten().take(limit.clamp(1, 10)) {
        let Some(pname) = non_empty(pulse, "name") else { continue };
        let pid = non_empty(pulse, "id").unwrap_or(pname);
        let mut d = Draft::entity(EntityKind::Document, &format!("OTX Pulse: {pname}"))
            .label(&crate::util::shorten(pname, 60))
            .link("mentioned_in_pulse", Direction::Incoming, me.clone())
            .prop("otx.pulse_id", pid)
            .prop("source", "AlienVault OTX")
            .quote(&format!("OTX Pulse: {pname}"));
        let tags: Vec<&str> = pulse["tags"].as_array().into_iter().flatten().filter_map(Value::as_str).take(10).collect();
        if !tags.is_empty() {
            d = d.prop("otx.tags", &tags.join(", "));
        }
        if let Some(adv) = non_empty(pulse, "adversary") {
            d = d.prop("otx.adversary", adv);
            if seen_adv.insert(adv.to_ascii_lowercase()) {
                out.push(
                    Draft::entity(EntityKind::Organisation, adv)
                        .link("attributed_adversary", Direction::Outgoing, me.clone())
                        .prop("source", "AlienVault OTX")
                        .quote(&format!("OTX adversary {adv} in pulse {pname}")),
                );
            }
        }
        for mf in pulse["malware_families"].as_array().into_iter().flatten() {
            let mname = mf.as_str().or_else(|| mf["display_name"].as_str()).map(str::trim).filter(|s| !s.is_empty());
            if let Some(m) = mname {
                if seen_mal.insert(m.to_ascii_lowercase()) {
                    out.push(
                        Draft::entity(EntityKind::Other, &format!("Malware family: {m}"))
                            .label(m)
                            .link("associated_with", Direction::Incoming, me.clone())
                            .prop("source", "AlienVault OTX"),
                    );
                }
            }
        }
        if let Some(created) = non_empty(pulse, "created") {
            d = set_occurred_at(d, created);
        }
        out.push(d);
    }
    out
}

impl Lookup for AlienVaultOtx {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = clean_key(keys, "alienvault_otx");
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
            .ok_or("AlienVault OTX needs a free API key: add it in Settings, Sources")?;
        let url = otx_endpoint(input.kind, &input.value)?;
        let r = net
            .get_with(&self.spec.source, &url, "application/json", &[("X-OTX-API-KEY", key.trim())], self.spec.min_interval)
            .map_err(|e| e.to_string())?;
        if r.status == 401 || r.status == 403 {
            return Err("AlienVault OTX refused the API key".into());
        }
        if r.status != 200 {
            return Err(format!("AlienVault OTX returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "AlienVault OTX")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("AlienVault OTX for {}", input.value), &r));
        for d in otx_general_parse(&v, input, result_limit()) {
            out.results.push(d.evidence(ev));
        }
        Ok(out)
    }
}
