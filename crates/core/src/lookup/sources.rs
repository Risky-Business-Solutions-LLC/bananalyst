//! Company, sanctions and threat-intelligence sources, each through its
//! public, documented API (see REFERENCES.md):
//!
//! * GLEIF (Global Legal Entity Identifier Foundation) API v1, JSON:API:
//!   `GET /api/v1/lei-records?filter[entity.legalName]=<name>`,
//!   `GET /api/v1/lei-records/<LEI>`, and the `direct-parent`,
//!   `ultimate-parent` and `direct-children` relationships of a record.
//!   No key.
//! * OpenSanctions matching API: `GET /search/default?q=<name>` with
//!   `Authorization: ApiKey <key>`; results have `id`, `caption`, `schema`,
//!   `score`, `datasets` and `properties`.
//! * Shodan InternetDB: `GET https://internetdb.shodan.io/<ip>` returns
//!   `ports`, `hostnames`, `tags`, `vulns` and `cpes`. No key.
//! * abuse.ch ThreatFox API: `POST /api/v1/` with
//!   `{"query": "search_ioc", "search_term": <indicator>}` and an `Auth-Key`
//!   header; matches have `ioc`, `threat_type`, `malware_printable`,
//!   `confidence_level`, `first_seen`, `last_seen` and `tags`.
//!
//! None of them contacts the target. Keys come from the Keychain through the
//! app and are sent only to their own service; they never reach the case.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};

use super::names::{number_in_name, own_name, same_name, same_organisation, settle, unsettled_note, Found};
use super::{input_ref, parse_json, result_limit, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::*;
use crate::net::{encode_component, Net};

#[allow(clippy::too_many_arguments)]
fn spec(id: &str, name: &str, desc: &str, accepts: Vec<EntityKind>, note: &str, source: &str, ms: u64, docs: &str, grade: Option<Grading>) -> LookupSpec {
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

// ----- GLEIF ---------------------------------------------------------------

pub struct Gleif {
    spec: LookupSpec,
}

impl Gleif {
    pub fn new() -> Gleif {
        Gleif {
            spec: spec(
                "gleif",
                "GLEIF legal entities",
                "Legal entity records by company name, company registration number or LEI, with direct and ultimate parents and direct children.",
                vec![EntityKind::Organisation, EntityKind::Lei, EntityKind::CompanyNumber],
                "Contacts the GLEIF API, not the target.",
                "gleif",
                1000,
                "https://www.gleif.org/en/lei-data/gleif-api",
                Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            ),
        }
    }
}

impl Default for Gleif {
    fn default() -> Self {
        Self::new()
    }
}

fn gleif_name(rec: &Value) -> &str {
    rec["attributes"]["entity"]["legalName"]["name"].as_str().unwrap_or_default()
}

/// One GLEIF record as an organisation draft (without links). `names` are the
/// names in the same answer: entities that share one stay apart.
pub fn gleif_record(rec: &Value, names: &[&str]) -> Option<Draft> {
    let a = &rec["attributes"];
    let lei = a["lei"].as_str().or(rec["id"].as_str())?;
    let name = Some(gleif_name(rec)).filter(|n| !n.is_empty()).unwrap_or(lei);
    let item = own_name(name, &format!("LEI {lei}"), names, same_organisation);
    let mut d = Draft::entity(EntityKind::Organisation, &item).prop("lei", lei).prop("source", "GLEIF");
    let addr = &a["entity"]["legalAddress"];
    let lines: Vec<&str> = addr["addressLines"].as_array().map(|l| l.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
    let full = [lines.join(", "), addr["postalCode"].as_str().unwrap_or("").into(), addr["city"].as_str().unwrap_or("").into(), addr["country"].as_str().unwrap_or("").into()]
        .into_iter()
        .filter(|s| !s.trim().is_empty())
        .collect::<Vec<_>>()
        .join(", ");
    if !full.is_empty() {
        d = d.prop("gleif.legal_address", &full);
    }
    for (k, v) in [
        ("gleif.jurisdiction", &a["entity"]["jurisdiction"]),
        ("gleif.entity_status", &a["entity"]["status"]),
        ("gleif.legal_form", &a["entity"]["legalForm"]["id"]),
        ("gleif.registration_status", &a["registration"]["status"]),
        ("gleif.initial_registration", &a["registration"]["initialRegistrationDate"]),
        ("gleif.registered_as", &a["entity"]["registeredAs"]),
    ] {
        if let Some(s) = v.as_str() {
            d = d.prop(k, s);
        }
    }
    Some(d.quote(&format!("LEI {lei}: {name}")))
}

/// Records from a GLEIF response (`data` is an object or an array).
pub fn gleif_records(v: &Value) -> Vec<Value> {
    match &v["data"] {
        Value::Array(a) => a.clone(),
        Value::Object(_) => vec![v["data"].clone()],
        _ => Vec::new(),
    }
}

impl Lookup for Gleif {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let base = "https://api.gleif.org/api/v1/lei-records";
        let accept = "application/vnd.api+json";
        let mut out = LookupOutput::default();
        let value = input.value.trim();
        let lei = [Some(value), number_in_name(value, "LEI ")].into_iter().flatten().find(|l| crate::detect::lei_valid(l)).map(str::to_string);
        let url = match (&lei, input.kind) {
            (Some(l), _) => format!("{base}/{l}"),
            (None, EntityKind::CompanyNumber) => format!("{base}?filter[entity.registeredAs]={}&page[size]={}", encode_component(value), result_limit().clamp(1, 20)),
            (None, _) => format!("{base}?filter[entity.legalName]={}&page[size]={}", encode_component(value), result_limit().clamp(1, 20)),
        };
        let r = net.get(&self.spec.source, &url, accept, self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status == 404 {
            out.notes.push("GLEIF has no record for this name or LEI.".into());
            return Ok(out);
        }
        let v = parse_json(&r, "GLEIF")?;
        let ev = out.add_evidence(RawEvidence::from_http("GLEIF records", &r));
        // With an LEI or a company number, a single record is the input's own.
        // A search by name also finds longer names, so there only the one
        // record with the same name counts. Then its details are added to the
        // input, and its parents and children are followed.
        let by_name = lei.is_none() && input.kind != EntityKind::CompanyNumber;
        let (records, single) = match settle(gleif_records(&v), |r| !by_name || same_organisation(gleif_name(r), value)) {
            Found::One(rec) => (vec![rec], true),
            Found::Unsettled { candidates, same } => {
                if by_name && !candidates.is_empty() {
                    out.notes.push(unsettled_note("GLEIF", value, same, candidates.len(), candidates.len()));
                }
                (candidates, false)
            }
        };
        let names: Vec<&str> = records.iter().map(gleif_name).collect();
        for rec in &records {
            let Some(d) = gleif_record(rec, &names) else { continue };
            let lei_of = rec["attributes"]["lei"].as_str().unwrap_or("").to_string();
            if single {
                if let ProposedItem::Entity { properties, value: org_name, .. } = &d.item {
                    out.results.push(Draft::properties(input_ref(input), properties.clone()).evidence(ev));
                    if input.kind == EntityKind::CompanyNumber {
                        out.results.push(
                            Draft::entity(EntityKind::Organisation, org_name)
                                .link("registered_number_of", Direction::Incoming, input_ref(input))
                                .prop("lei", &lei_of)
                                .prop("source", "GLEIF")
                                .evidence(ev)
                                .quote(&format!("GLEIF registeredAs {value} -> {org_name} (LEI {lei_of})")),
                        );
                    }
                    if input.kind != EntityKind::Lei && !lei_of.is_empty() {
                        out.results.push(
                            Draft::entity(EntityKind::Lei, &lei_of)
                                .link("has_lei", Direction::Incoming, input_ref(input))
                                .prop("source", "GLEIF")
                                .evidence(ev)
                                .quote(&format!("LEI {lei_of}")),
                        );
                    }
                }
                if crate::detect::lei_valid(&lei_of) {
                    for (rel_name, kind, dir) in [("direct-parent", "direct_parent", Direction::Outgoing), ("ultimate-parent", "ultimate_parent", Direction::Outgoing), ("direct-children", "direct_parent", Direction::Incoming)] {
                        let url = format!("{base}/{lei_of}/{rel_name}");
                        let Ok(r2) = net.get(&self.spec.source, &url, accept, self.spec.min_interval) else { continue };
                        if r2.status != 200 {
                            continue;
                        }
                        let Ok(v2) = parse_json(&r2, "GLEIF") else { continue };
                        let ev2 = out.add_evidence(RawEvidence::from_http(&format!("GLEIF {rel_name}"), &r2));
                        let related = gleif_records(&v2);
                        let names: Vec<&str> = related.iter().map(gleif_name).collect();
                        for rec2 in related.iter().take(result_limit()) {
                            if let Some(d2) = gleif_record(rec2, &names) {
                                // The parent is linked from the input; a child links to it.
                                let d2 = match dir {
                                    Direction::Outgoing => d2.link(kind, Direction::Incoming, input_ref(input)),
                                    Direction::Incoming => d2.link(kind, Direction::Outgoing, input_ref(input)),
                                };
                                out.results.push(d2.evidence(ev2));
                            }
                        }
                    }
                }
            } else {
                out.results.push(d.link("possible_match", Direction::Incoming, input_ref(input)).evidence(ev));
            }
        }
        if records.is_empty() {
            out.notes.push("GLEIF found no legal entity with this name.".into());
        }
        Ok(out)
    }
}

// ----- OpenSanctions ----------------------------------------------------------

pub struct OpenSanctions {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl OpenSanctions {
    pub fn new() -> OpenSanctions {
        OpenSanctions {
            spec: spec(
                "opensanctions",
                "OpenSanctions",
                "Sanctions, politically exposed persons and other watch-list matches for a person or company. Needs an API key.",
                vec![EntityKind::Person, EntityKind::Organisation],
                "Contacts the OpenSanctions API, not the target.",
                "opensanctions",
                1000,
                "https://www.opensanctions.org/docs/api/",
                None,
            ),
            key: Mutex::new(None),
        }
    }
}

impl Default for OpenSanctions {
    fn default() -> Self {
        Self::new()
    }
}

/// Matches from an OpenSanctions search response. A name alone does not make
/// someone the person on a list, so every match is an item of its own, also
/// when it carries the searched name.
pub fn opensanctions_matches(v: &Value, input: &RunInput) -> Vec<Draft> {
    let mut out = Vec::new();
    let mut taken = vec![input.value.as_str()];
    taken.extend(v["results"].as_array().into_iter().flatten().filter_map(|m| m["caption"].as_str()));
    for m in v["results"].as_array().into_iter().flatten() {
        let Some(id) = m["id"].as_str() else { continue };
        let caption = m["caption"].as_str().unwrap_or(id);
        let schema = m["schema"].as_str().unwrap_or("");
        let kind = match schema {
            "Person" => EntityKind::Person,
            "Company" | "Organization" | "LegalEntity" => EntityKind::Organisation,
            _ => if input.kind == EntityKind::Person { EntityKind::Person } else { EntityKind::Organisation },
        };
        let datasets: Vec<&str> = m["datasets"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
        let topics: Vec<&str> = m["properties"]["topics"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
        let mut d = Draft::entity(kind, &own_name(caption, &format!("OpenSanctions {id}"), &taken, same_name(kind)))
            .prop("opensanctions.id", id)
            .prop("opensanctions.schema", schema)
            .prop("opensanctions.datasets", &datasets.join(", "))
            .prop("source", "OpenSanctions");
        if let Some(s) = m["score"].as_f64() {
            d = d.prop("opensanctions.score", &format!("{s:.2}"));
        }
        if !topics.is_empty() {
            d = d.prop("opensanctions.topics", &topics.join(", "));
        }
        for key in ["birthDate", "nationality", "country", "jurisdiction", "position"] {
            if let Some(vals) = m["properties"][key].as_array() {
                let s: Vec<&str> = vals.iter().filter_map(|x| x.as_str()).collect();
                if !s.is_empty() {
                    d = d.prop(&format!("opensanctions.{key}"), &s.join(", "));
                }
            }
        }
        out.push(d.link("possible_match", Direction::Incoming, input_ref(input)).quote(&format!("{caption} ({schema}) in {}", datasets.join(", "))));
    }
    out
}

impl Lookup for OpenSanctions {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }
    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = keys.get("opensanctions").cloned();
    }
    fn needs_api_key(&self) -> bool {
        self.key.lock().expect("key lock").is_none()
    }
    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let key = self.key.lock().expect("key lock").clone().ok_or("OpenSanctions needs an API key: add it in Settings, Sources")?;
        let url = format!("https://api.opensanctions.org/search/default?q={}&limit={}", encode_component(&input.value), result_limit().clamp(1, 50));
        let auth = format!("ApiKey {key}");
        let r = net.get_with(&self.spec.source, &url, "application/json", &[("Authorization", &auth)], self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status == 401 || r.status == 403 {
            return Err("OpenSanctions refused the API key".into());
        }
        let v = parse_json(&r, "OpenSanctions")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http("OpenSanctions search", &r));
        for d in opensanctions_matches(&v, input) {
            out.results.push(d.evidence(ev));
        }
        if out.results.is_empty() {
            out.notes.push("No OpenSanctions matches.".into());
        } else {
            out.notes.push("Matches are by name: check identifiers before relying on one.".into());
        }
        Ok(out)
    }
}

// ----- Shodan InternetDB -----------------------------------------------------

pub struct InternetDb {
    spec: LookupSpec,
}

impl InternetDb {
    pub fn new() -> InternetDb {
        InternetDb {
            spec: spec(
                "internetdb",
                "Shodan InternetDB",
                "Open ports, host names, tags and known vulnerabilities (CVE IDs) seen for an IP address by Shodan's scans.",
                vec![EntityKind::IpAddress],
                "Contacts Shodan's free InternetDB service, not the target (the data comes from Shodan's earlier scans).",
                "internetdb",
                1000,
                "https://internetdb.shodan.io/docs",
                None,
            ),
        }
    }
}

impl Default for InternetDb {
    fn default() -> Self {
        Self::new()
    }
}

pub fn internetdb_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let list = |k: &str| -> Vec<String> { v[k].as_array().map(|a| a.iter().map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string())).collect()).unwrap_or_default() };
    let mut out = Vec::new();
    let mut props = Vec::new();
    for (k, key) in [("ports", "internetdb.ports"), ("tags", "internetdb.tags"), ("cpes", "internetdb.cpes")] {
        let l = list(k);
        if !l.is_empty() {
            props.push((key.to_string(), l.join(", ")));
        }
    }
    if !props.is_empty() {
        out.push(Draft::properties(input_ref(input), props));
    }
    for h in list("hostnames") {
        out.push(Draft::entity(EntityKind::Domain, &h).link(rel::REVERSE_DNS, Direction::Incoming, input_ref(input)).prop("source", "Shodan InternetDB"));
    }
    for c in list("vulns") {
        out.push(Draft::entity(EntityKind::Cve, &c).link("vulnerable_to", Direction::Incoming, input_ref(input)).prop("source", "Shodan InternetDB"));
    }
    out
}

impl Lookup for InternetDb {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }
    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let ip: std::net::IpAddr = input.value.parse().map_err(|_| "not an IP address".to_string())?;
        let r = net.get(&self.spec.source, &format!("https://internetdb.shodan.io/{ip}"), "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http("InternetDB record", &r));
        if r.status == 404 {
            out.notes.push("InternetDB has no information about this address.".into());
            return Ok(out);
        }
        let v = parse_json(&r, "InternetDB")?;
        for d in internetdb_parse(&v, input) {
            out.results.push(d.evidence(ev));
        }
        Ok(out)
    }
}

// ----- abuse.ch ThreatFox -----------------------------------------------------

pub struct ThreatFox {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl ThreatFox {
    pub fn new() -> ThreatFox {
        ThreatFox {
            spec: spec(
                "threatfox",
                "ThreatFox",
                "Malware and threat information for an indicator (domain, URL, IP address or file hash). Needs an Auth-Key.",
                vec![EntityKind::Domain, EntityKind::Url, EntityKind::IpAddress, EntityKind::Hash],
                "Contacts the abuse.ch ThreatFox API, not the target.",
                "threatfox",
                1000,
                "https://threatfox.abuse.ch/api/",
                None,
            ),
            key: Mutex::new(None),
        }
    }
}

impl Default for ThreatFox {
    fn default() -> Self {
        Self::new()
    }
}

pub fn threatfox_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let mut out = Vec::new();
    if v["query_status"].as_str() != Some("ok") {
        return out;
    }
    let mut props = Vec::new();
    for m in v["data"].as_array().into_iter().flatten() {
        let malware = m["malware_printable"].as_str().unwrap_or("unknown malware");
        let threat = m["threat_type_desc"].as_str().or(m["threat_type"].as_str()).unwrap_or("");
        props.push(("threatfox.threat".to_string(), format!("{malware}: {threat}")));
        if let Some(c) = m["confidence_level"].as_u64() {
            props.push(("threatfox.confidence".into(), format!("{c}%")));
        }
        for k in ["first_seen", "last_seen", "reference"] {
            if let Some(s) = m[k].as_str() {
                props.push((format!("threatfox.{k}"), s.to_string()));
            }
        }
        let tags: Vec<&str> = m["tags"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
        if !tags.is_empty() {
            props.push(("threatfox.tags".into(), tags.join(", ")));
        }
        out.push(
            Draft::entity(EntityKind::Other, &format!("Malware family: {malware}"))
                .label(malware)
                .prop("threat.type", threat)
                .prop("source", "ThreatFox")
                .link("associated_with", Direction::Incoming, input_ref(input))
                .quote(&format!("{} reported as {malware}", m["ioc"].as_str().unwrap_or(""))),
        );
    }
    if !props.is_empty() {
        out.insert(0, Draft::properties(input_ref(input), props));
    }
    out
}

impl Lookup for ThreatFox {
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
        let key = self.key.lock().expect("key lock").clone().ok_or("ThreatFox needs an Auth-Key: add it in Settings, Sources")?;
        let body = json!({"query": "search_ioc", "search_term": input.value}).to_string();
        let r = net.post_with(&self.spec.source, "https://threatfox-api.abuse.ch/api/v1/", "application/json", &[("Auth-Key", &key)], body.as_bytes(), self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status == 401 || r.status == 403 {
            return Err("ThreatFox refused the Auth-Key".into());
        }
        let v = parse_json(&r, "ThreatFox")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http("ThreatFox search", &r));
        for d in threatfox_parse(&v, input) {
            out.results.push(d.evidence(ev));
        }
        if out.results.is_empty() {
            out.notes.push(format!("ThreatFox: {}", v["query_status"].as_str().unwrap_or("no result")));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(kind: EntityKind, v: &str) -> RunInput {
        RunInput::new(None, kind, v)
    }

    #[test]
    fn gleif_record_fields() {
        let v = json!({"data": [{"id": "5493001KJTIIGC8Y1R12", "attributes": {"lei": "5493001KJTIIGC8Y1R12",
            "entity": {"legalName": {"name": "Sample Holding SE"}, "legalAddress": {"addressLines": ["1 Sample Street"], "city": "Frankfurt", "country": "DE", "postalCode": "60311"},
                       "jurisdiction": "DE", "status": "ACTIVE"}, "registration": {"status": "ISSUED"}}}]});
        let recs = gleif_records(&v);
        let d = gleif_record(&recs[0], &[]).unwrap();
        match d.item {
            ProposedItem::Entity { value, properties, .. } => {
                assert_eq!(value, "Sample Holding SE");
                assert!(properties.contains(&("lei".into(), "5493001KJTIIGC8Y1R12".into())));
                assert!(properties.iter().any(|(k, v)| k == "gleif.legal_address" && v.contains("Frankfurt")));
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn sanctions_internetdb_threatfox() {
        let v = json!({"results": [{"id": "Q1", "caption": "Jane Example", "schema": "Person", "score": 0.91, "datasets": ["sample_sanctions"], "properties": {"topics": ["sanction"]}}]});
        let d = opensanctions_matches(&v, &input(EntityKind::Person, "Jane Example"));
        assert_eq!(d.len(), 1);
        let v = json!({"ip": "192.0.2.7", "ports": [22, 443], "hostnames": ["mail.harborlane.example"], "tags": ["cloud"], "vulns": ["CVE-2023-1234"], "cpes": []});
        let d = internetdb_parse(&v, &input(EntityKind::IpAddress, "192.0.2.7"));
        assert_eq!(d.len(), 3);
        let v = json!({"query_status": "ok", "data": [{"ioc": "harb0rlane.example", "threat_type": "botnet_cc", "threat_type_desc": "Botnet C&C", "malware_printable": "SampleBot", "confidence_level": 75, "first_seen": "2026-01-02 03:04:05 UTC", "tags": ["c2"]}]});
        let d = threatfox_parse(&v, &input(EntityKind::Domain, "harb0rlane.example"));
        assert_eq!(d.len(), 2);
        assert!(threatfox_parse(&json!({"query_status": "no_result"}), &input(EntityKind::Domain, "x.example")).is_empty());
    }
}
