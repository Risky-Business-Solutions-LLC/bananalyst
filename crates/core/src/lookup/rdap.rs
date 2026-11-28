//! RDAP registration data for domains and IP addresses.
//!
//! Server discovery uses the IANA bootstrap registries (RFC 9224). Queries
//! follow RFC 9082 (`domain/<name>`, `ip/<address>`) and responses are read
//! as RFC 9083 JSON, including jCard contact data (RFC 7095). Registries and
//! regional internet registries are contacted, not the target.

use std::net::IpAddr;
use std::time::Duration;

use serde_json::Value;

use super::{input_ref, parse_json, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::{rel, Credibility, Direction, EntityKind, EntityRef, Grading, Reliability, RunInput};
use crate::net::Net;

const BOOTSTRAP_DNS: &str = "https://data.iana.org/rdap/dns.json";
const BOOTSTRAP_V4: &str = "https://data.iana.org/rdap/ipv4.json";
const BOOTSTRAP_V6: &str = "https://data.iana.org/rdap/ipv6.json";
const ACCEPT: &str = "application/rdap+json, application/json;q=0.9";

pub struct RdapLookup {
    spec: LookupSpec,
}

impl RdapLookup {
    pub fn new() -> RdapLookup {
        RdapLookup {
            spec: LookupSpec {
                id: "rdap".into(),
                name: "RDAP".into(),
                version: "1".into(),
                description: "Registration data for a domain (registrar, contacts, dates, name servers) or an IP address (network, holder).".into(),
                accepts: vec![EntityKind::Domain, EntityKind::IpAddress],
                contacts_target: false,
                contact_note: "Contacts IANA and the registry or regional internet registry, not the target.".into(),
                source: "rdap".into(),
                min_interval: Duration::from_millis(1000),
                docs: "RFC 9082, RFC 9083, RFC 9224".into(),
                suggested_grade: Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            },
        }
    }
}

impl Default for RdapLookup {
    fn default() -> Self {
        Self::new()
    }
}

/// Find the RDAP base URL for a domain from the IANA DNS bootstrap file.
pub fn base_for_domain(bootstrap: &Value, domain: &str) -> Option<String> {
    let labels: Vec<&str> = domain.trim_end_matches('.').split('.').collect();
    let mut best: Option<(usize, String)> = None;
    for svc in bootstrap["services"].as_array()? {
        let (Some(entries), Some(urls)) = (svc[0].as_array(), svc[1].as_array()) else { continue };
        for e in entries {
            let Some(suffix) = e.as_str() else { continue };
            let slabels = suffix.split('.').count();
            if slabels <= labels.len() && labels[labels.len() - slabels..].join(".").eq_ignore_ascii_case(suffix) {
                let url = pick_url(urls)?;
                if best.as_ref().map(|(n, _)| slabels > *n).unwrap_or(true) {
                    best = Some((slabels, url));
                }
            }
        }
    }
    best.map(|(_, u)| u)
}

/// Find the RDAP base URL for an IP address from an IANA IP bootstrap file.
pub fn base_for_ip(bootstrap: &Value, ip: IpAddr) -> Option<String> {
    let mut best: Option<(u8, String)> = None;
    for svc in bootstrap["services"].as_array()? {
        let (Some(entries), Some(urls)) = (svc[0].as_array(), svc[1].as_array()) else { continue };
        for e in entries {
            let Some(cidr) = e.as_str() else { continue };
            if let Some(len) = cidr_contains(cidr, ip) {
                let url = pick_url(urls)?;
                if best.as_ref().map(|(n, _)| len > *n).unwrap_or(true) {
                    best = Some((len, url));
                }
            }
        }
    }
    best.map(|(_, u)| u)
}

fn pick_url(urls: &[Value]) -> Option<String> {
    let all: Vec<&str> = urls.iter().filter_map(Value::as_str).collect();
    let u = all.iter().find(|u| u.starts_with("https://")).or(all.first())?;
    Some(if u.ends_with('/') { u.to_string() } else { format!("{u}/") })
}

/// If `cidr` contains `ip`, return its prefix length.
pub fn cidr_contains(cidr: &str, ip: IpAddr) -> Option<u8> {
    let (net, len) = cidr.split_once('/')?;
    let len: u8 = len.parse().ok()?;
    match (net.parse::<IpAddr>().ok()?, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) if len <= 32 => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            (u32::from(n) & mask == u32::from(a) & mask).then_some(len)
        }
        (IpAddr::V6(n), IpAddr::V6(a)) if len <= 128 => {
            let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
            (u128::from(n) & mask == u128::from(a) & mask).then_some(len)
        }
        _ => None,
    }
}

/// A contact read from an RDAP entity's jCard.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Contact {
    pub roles: Vec<String>,
    pub handle: Option<String>,
    pub name: Option<String>,
    pub org: Option<String>,
    pub is_org: bool,
    pub emails: Vec<String>,
    pub phones: Vec<String>,
    pub country: Option<String>,
    pub iana_id: Option<String>,
}

fn redacted(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    s.trim().is_empty() || l.contains("redacted") || l.contains("privacy") || l.contains("not disclosed") || l.contains("data protected")
}

fn vcard_value(prop: &Value) -> Option<String> {
    match &prop[3] {
        Value::String(s) => Some(s.clone()),
        Value::Array(parts) => {
            let joined: Vec<String> = parts.iter().filter_map(|p| p.as_str().map(str::to_string)).filter(|s| !s.is_empty()).collect();
            (!joined.is_empty()).then(|| joined.join(", "))
        }
        _ => None,
    }
}

/// Read the contacts in an RDAP object's `entities`, including nested ones.
pub fn contacts(obj: &Value) -> Vec<Contact> {
    let mut out = Vec::new();
    collect_contacts(obj, &mut out, 0);
    out
}

fn collect_contacts(obj: &Value, out: &mut Vec<Contact>, depth: usize) {
    if depth > 4 {
        return;
    }
    let Some(ents) = obj["entities"].as_array() else { return };
    for ent in ents {
        let mut c = Contact {
            roles: ent["roles"].as_array().map(|r| r.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default(),
            handle: ent["handle"].as_str().map(str::to_string),
            ..Default::default()
        };
        if let Some(ids) = ent["publicIds"].as_array() {
            c.iana_id = ids.iter().find(|i| i["type"].as_str() == Some("IANA Registrar ID")).and_then(|i| i["identifier"].as_str().map(str::to_string));
        }
        if let Some(props) = ent["vcardArray"][1].as_array() {
            for p in props {
                let Some(name) = p[0].as_str() else { continue };
                let Some(v) = vcard_value(p) else { continue };
                match name {
                    "fn" if !redacted(&v) => c.name = Some(v),
                    "org" if !redacted(&v) => c.org = Some(v),
                    "kind" => c.is_org = v == "org",
                    "email" if !redacted(&v) && v.contains('@') => c.emails.push(v.trim_start_matches("mailto:").to_string()),
                    "tel" if !redacted(&v) => c.phones.push(v.trim_start_matches("tel:").to_string()),
                    "adr" => {
                        if let Some(parts) = p[3].as_array() {
                            if let Some(country) = parts.last().and_then(|x| x.as_str()).filter(|s| !s.is_empty() && !redacted(s)) {
                                c.country = Some(country.to_string());
                            }
                        }
                        if let Some(cc) = p[1]["cc"].as_str() {
                            c.country = Some(cc.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        out.push(c);
        collect_contacts(ent, out, depth + 1);
    }
}

fn events(obj: &Value) -> Vec<(String, String)> {
    obj["events"]
        .as_array()
        .map(|evs| {
            evs.iter()
                .filter_map(|e| Some((e["eventAction"].as_str()?.to_string(), e["eventDate"].as_str()?.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn role_rel(role: &str) -> &'static str {
    match role {
        "registrar" => "registrar_of",
        "registrant" => "registrant_of",
        "administrative" => "administrative_contact_of",
        "technical" => "technical_contact_of",
        "abuse" => "abuse_contact_of",
        "billing" => "billing_contact_of",
        "reseller" => "reseller_of",
        "sponsor" => "sponsor_of",
        "proxy" => "proxy_for",
        _ => "contact_of",
    }
}

/// Turn an RDAP response into proposed results.
pub fn read_response(input: &RunInput, me: &EntityRef, v: &Value, ev: usize) -> LookupOutput {
    let mut out = LookupOutput::default();
    let mut props: Vec<(String, String)> = Vec::new();
    if let Some(h) = v["handle"].as_str() {
        props.push(("rdap.handle".into(), h.into()));
    }
    if let Some(st) = v["status"].as_array() {
        let s: Vec<&str> = st.iter().filter_map(Value::as_str).collect();
        if !s.is_empty() {
            props.push(("rdap.status".into(), s.join(", ")));
        }
    }
    for (action, date) in events(v) {
        props.push((format!("rdap.{}", action.replace(' ', "_")), date));
    }
    let mut network: Option<EntityRef> = None;
    match v["objectClassName"].as_str() {
        Some("ip network") => {
            let range = match (v["startAddress"].as_str(), v["endAddress"].as_str()) {
                (Some(a), Some(b)) => format!("{a} \u{2013} {b}"),
                _ => v["handle"].as_str().unwrap_or(&input.value).to_string(),
            };
            let cidr = v["cidr0_cidrs"].as_array().and_then(|c| c.first()).and_then(|c| {
                let prefix = c["v4prefix"].as_str().or(c["v6prefix"].as_str())?;
                Some(format!("{prefix}/{}", c["length"].as_u64()?))
            });
            let value = cidr.clone().unwrap_or(range.clone());
            let label = match v["name"].as_str() {
                Some(n) => format!("{n} ({value})"),
                None => value.clone(),
            };
            let mut d = Draft::entity(EntityKind::Network, &value)
                .label(&label)
                .link(rel::WITHIN_NETWORK, Direction::Incoming, me.clone())
                .prop("network.range", &range)
                .evidence(ev)
                .quote(&format!("ip network {label}"));
            for (k, val) in [("network.name", "name"), ("network.type", "type"), ("network.country", "country"), ("network.parent", "parentHandle")] {
                if let Some(x) = v[val].as_str() {
                    d = d.prop(k, x);
                }
            }
            for (k, val) in &props {
                d = d.prop(k, val);
            }
            network = Some(EntityRef::Key { kind: EntityKind::Network, value: value.clone() });
            out.results.push(d);
        }
        _ => {
            if let Some(ns) = v["nameservers"].as_array() {
                for n in ns {
                    if let Some(name) = n["ldhName"].as_str() {
                        let name = name.trim_end_matches('.').to_ascii_lowercase();
                        out.results.push(
                            Draft::entity(EntityKind::Domain, &name)
                                .link(rel::HAS_NAME_SERVER, Direction::Incoming, me.clone())
                                .evidence(ev)
                                .quote(&format!("nameserver {name}")),
                        );
                    }
                }
            }
            if let Some(ds) = v["secureDNS"]["delegationSigned"].as_bool() {
                props.push(("rdap.dnssec_signed".into(), ds.to_string()));
            }
        }
    }
    let holder = network.clone().unwrap_or(me.clone());
    for c in contacts(v) {
        let display = c.org.clone().or(c.name.clone());
        let registrar = c.roles.iter().any(|r| r == "registrar");
        if registrar {
            if let Some(n) = &display {
                props.push(("rdap.registrar".into(), n.clone()));
            }
        }
        let Some(name) = display else {
            if !c.roles.is_empty() && !c.emails.is_empty() {
                // A role with only an email (common for abuse contacts).
                for e in &c.emails {
                    out.results.push(
                        Draft::entity(EntityKind::Email, e)
                            .link(&format!("{}_email", role_rel(&c.roles[0]).trim_end_matches("_of")), Direction::Outgoing, holder.clone())
                            .evidence(ev)
                            .quote(&format!("{} email {e}", c.roles.join("/"))),
                    );
                }
            }
            continue;
        };
        let kind = if c.is_org || c.org.is_some() || registrar { EntityKind::Organisation } else { EntityKind::Person };
        let mut d = Draft::entity(kind, &name).evidence(ev).quote(&format!("{} {name}", c.roles.join("/")));
        for role in &c.roles {
            d = d.link(role_rel(role), Direction::Outgoing, holder.clone());
        }
        if let Some(h) = &c.handle {
            d = d.prop("rdap.handle", h);
        }
        if let Some(id) = &c.iana_id {
            d = d.prop("iana.registrar_id", id);
        }
        if let Some(cc) = &c.country {
            d = d.prop("country", cc);
        }
        let me_key = EntityRef::Key { kind, value: kind.normalise(&name) };
        out.results.push(d);
        for e in &c.emails {
            out.results.push(
                Draft::entity(EntityKind::Email, e).link(rel::CONTACT_EMAIL, Direction::Incoming, me_key.clone()).evidence(ev).quote(&format!("email {e}")),
            );
        }
        for p in &c.phones {
            out.results.push(
                Draft::entity(EntityKind::PhoneNumber, p).link(rel::CONTACT_PHONE, Direction::Incoming, me_key.clone()).evidence(ev).quote(&format!("tel {p}")),
            );
        }
    }
    if !props.is_empty() {
        let mut d = Draft::properties(me.clone(), Vec::new()).evidence(ev).quote(&format!("RDAP record for {}", input.value));
        for (k, val) in props {
            d = d.prop(&k, &val);
        }
        // Properties first, so the record summary is at the top of the group.
        out.results.insert(0, d);
    }
    out
}

impl Lookup for RdapLookup {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let iv = self.spec.min_interval;
        let (bootstrap_url, path) = match input.kind {
            EntityKind::IpAddress => {
                let ip: IpAddr = input.value.parse().map_err(|_| format!("{} is not an IP address", input.value))?;
                (if ip.is_ipv4() { BOOTSTRAP_V4 } else { BOOTSTRAP_V6 }, format!("ip/{ip}"))
            }
            _ => (BOOTSTRAP_DNS, format!("domain/{}", crate::net::encode_component(input.value.trim_end_matches('.')))),
        };
        let boot = net.get("iana", bootstrap_url, "application/json", Duration::from_millis(500)).map_err(|e| e.to_string())?;
        if boot.status != 200 {
            return Err(format!("IANA bootstrap returned HTTP {}", boot.status));
        }
        let boot_json = parse_json(&boot, "IANA bootstrap")?;
        let base = match input.kind {
            EntityKind::IpAddress => base_for_ip(&boot_json, input.value.parse().expect("checked above")),
            _ => base_for_domain(&boot_json, &input.value),
        }
        .ok_or_else(|| format!("no RDAP service is registered for {}", input.value))?;
        let url = format!("{base}{path}");
        let host = url.split('/').nth(2).unwrap_or("rdap").to_string();
        let resp = net.get(&format!("rdap:{host}"), &url, ACCEPT, iv).map_err(|e| e.to_string())?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("RDAP response for {}", input.value), &resp));
        match resp.status {
            200 => {}
            404 => {
                out.notes.push(format!("{host} has no RDAP record for {}", input.value));
                return Ok(out);
            }
            s => return Err(format!("{host} returned HTTP {s}")),
        }
        let v = parse_json(&resp, "RDAP server")?;
        let mut parsed = read_response(input, &input_ref(input), &v, ev);
        parsed.evidence = out.evidence;
        parsed.notes.extend(out.notes);
        parsed.notes.push(format!("RDAP server for {} found through the IANA bootstrap: {base}", input.value));
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn bootstrap_picks_longest_match() {
        let b = json!({"services": [
            [["com", "net"], ["https://rdap.example-registry.test/com/v1/"]],
            [["co.uk"], ["http://plain.test/", "https://secure.test"]]
        ]});
        assert_eq!(base_for_domain(&b, "harborlane.com").unwrap(), "https://rdap.example-registry.test/com/v1/");
        assert_eq!(base_for_domain(&b, "x.co.uk").unwrap(), "https://secure.test/");
        assert!(base_for_domain(&b, "x.org").is_none());
    }

    #[test]
    fn cidr_matching() {
        assert_eq!(cidr_contains("192.0.2.0/24", "192.0.2.77".parse().unwrap()), Some(24));
        assert_eq!(cidr_contains("192.0.2.0/24", "192.0.3.1".parse().unwrap()), None);
        assert_eq!(cidr_contains("2001:db8::/32", "2001:db8::1".parse().unwrap()), Some(32));
    }

    #[test]
    fn reads_domain_response() {
        let v = json!({
            "objectClassName": "domain",
            "ldhName": "harborlane.example",
            "handle": "D123",
            "status": ["active", "client transfer prohibited"],
            "events": [{"eventAction": "registration", "eventDate": "2021-03-02T10:00:00Z"}],
            "nameservers": [{"objectClassName": "nameserver", "ldhName": "NS1.HOSTING.EXAMPLE"}],
            "entities": [
                {"objectClassName": "entity", "roles": ["registrar"], "handle": "292",
                 "publicIds": [{"type": "IANA Registrar ID", "identifier": "292"}],
                 "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registry Agents"]]],
                 "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", ""], ["email", {}, "text", "abuse@agents.example"]]]}]},
                {"objectClassName": "entity", "roles": ["registrant"],
                 "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "REDACTED FOR PRIVACY"]]]}
            ]
        });
        let input = RunInput::new(None, EntityKind::Domain, "harborlane.example");
        let me = input_ref(&input);
        let out = read_response(&input, &me, &v, 0);
        let summaries: Vec<String> = out.results.iter().map(|d| d.item.summary()).collect();
        assert!(matches!(out.results[0].item, crate::model::ProposedItem::Properties { .. }));
        assert!(summaries.iter().any(|s| s.starts_with("ns1.hosting.example")));
        assert!(summaries.iter().any(|s| s.starts_with("Example Registry Agents (Organisation")));
        assert!(summaries.iter().any(|s| s.starts_with("abuse@agents.example")));
        // The redacted registrant is not proposed.
        assert!(!summaries.iter().any(|s| s.contains("REDACTED")));
    }

    #[test]
    fn reads_ip_network_response() {
        let v = json!({
            "objectClassName": "ip network", "handle": "NET-192-0-2-0-1", "startAddress": "192.0.2.0", "endAddress": "192.0.2.255",
            "name": "DOC-NET", "type": "ASSIGNMENT", "country": "ZZ",
            "cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}]
        });
        let input = RunInput::new(None, EntityKind::IpAddress, "192.0.2.7");
        let out = read_response(&input, &input_ref(&input), &v, 0);
        assert!(out.results.iter().any(|d| d.item.summary().contains("DOC-NET (192.0.2.0/24)")));
    }
}
