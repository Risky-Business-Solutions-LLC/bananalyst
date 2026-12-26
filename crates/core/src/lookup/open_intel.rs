//! Wave 3 zero-key open OSINT lookups (strictly passive, `contacts_target: false`):
//!
//! * **LittleSis** (`littlesis`): Open power-mapping database of politicians,
//!   lobbyists, board members, donors and corporate ties (`littlesis.org/api`).
//! * **PeeringDB** (`peeringdb`): Global internet interconnection database
//!   (ASNs, IXP/facility counts, IRR AS-SETs and organisations; `peeringdb.com/api`).
//! * **urlscan.io** (`urlscan`): Strictly passive historical public-scan search
//!   (`urlscan.io/api/v1/search/`, never triggers new scans; optional free API
//!   key increases rate limits).
//! * **XposedOrNot** (`xposedornot`): Zero-key public data-breach lookup for
//!   email addresses (`api.xposedornot.com/v1/check-email/`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;

use super::cyber::parse_asn;
use super::identity::clean_http_url;
use super::names::{own_name, same_name, same_organisation, settle, unsettled_note, Found};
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
        && &s[5..7] != "00"
        && &s[8..10] != "00"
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
// 1. LittleSis (Power Mapping — Zero-key)
// ---------------------------------------------------------------------------

pub struct LittleSis {
    spec: LookupSpec,
}

impl LittleSis {
    pub fn new() -> LittleSis {
        LittleSis {
            spec: spec(
                "littlesis",
                "LittleSis (power mapping)",
                "Searches the open LittleSis power-mapping database for people and organisations, linking corporate boards, political donations, lobbying, ownership and business relationships.",
                vec![EntityKind::Person, EntityKind::Organisation],
                "Contacts the public LittleSis API (littlesis.org), not the target.",
                "littlesis",
                1000,
                "https://littlesis.org/api",
                Some(Grading::new(Reliability::C, Credibility::PossiblyTrue)),
            ),
        }
    }
}

impl Default for LittleSis {
    fn default() -> Self {
        Self::new()
    }
}

fn littlesis_kind(primary_ext: &str) -> EntityKind {
    if primary_ext.eq_ignore_ascii_case("Person") {
        EntityKind::Person
    } else {
        EntityKind::Organisation
    }
}

fn clean_key(keys: &HashMap<String, String>, name: &str) -> Option<String> {
    keys.get(name).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

pub(crate) fn is_valid_hostname(dom: &str) -> bool {
    !dom.is_empty()
        && dom.len() <= 253
        && dom.contains('.')
        && !dom.starts_with('.')
        && !dom.ends_with('.')
        && dom.split('.').all(|lbl| {
            !lbl.is_empty()
                && lbl.len() <= 63
                && !lbl.starts_with('-')
                && !lbl.ends_with('-')
                && lbl.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Undo percent-encoding. Works on bytes, so text with other scripts next to
/// a `%` is kept as it is. A `%` that starts no valid pair stays a `%`.
pub(super) fn percent_decode_utf8(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn littlesis_rel_from_url(url: &str) -> Option<(EntityKind, String)> {
    let base = url.trim().split(['?', '#']).next().unwrap_or("");
    let rest = base.strip_prefix("https://").or_else(|| base.strip_prefix("http://"))?;
    let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    // Expect ["littlesis.org", "org" | "person", "<id>-<Name_With_Underscores>"]
    if segs.len() < 3 {
        return None;
    }
    let host = segs[0].split(':').next().unwrap_or("");
    if !host.eq_ignore_ascii_case("littlesis.org") && !host.eq_ignore_ascii_case("www.littlesis.org") {
        return None;
    }
    let kind = match segs[1] {
        "person" => EntityKind::Person,
        "org" | "entities" => EntityKind::Organisation,
        _ => return None,
    };
    let slug = segs[2]
        .split_once('-')
        .filter(|(id_part, _)| !id_part.is_empty() && id_part.bytes().all(|b| b.is_ascii_digit()))
        .map(|(_, n)| n)
        .unwrap_or(segs[2]);
    let decoded = percent_decode_utf8(slug);
    let name = decoded.replace('_', " ").split_whitespace().collect::<Vec<_>>().join(" ");
    (!name.is_empty()).then_some((kind, name))
}

fn littlesis_category_link(cat: u64) -> &'static str {
    match cat {
        1 => "position_at",
        2 => "educated_at",
        3 => "member_of",
        4 => "family_of",
        5 => "donated_to",
        6 => "transacted_with",
        7 => "lobbied",
        8 => "social_tie",
        9 => "professional_tie",
        10 => "owner_of",
        11 => "subsidiary_of",
        _ => "affiliated_with",
    }
}

pub fn littlesis_search_parse(v: &Value, input: &RunInput, limit: usize) -> (Vec<Draft>, Option<(u64, EntityKind, String)>) {
    let Some(items) = v["data"].as_array() else { return (Vec::new(), None) };
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut top: Option<(u64, EntityKind, String)> = None;
    let names: Vec<&str> = items.iter().filter_map(|i| non_empty(&i["attributes"], "name")).collect();

    for item in items.iter().take(limit.clamp(1, 5)) {
        let attrs = &item["attributes"];
        let Some(name) = non_empty(attrs, "name") else { continue };
        let id = item["id"].as_u64().or_else(|| attrs["id"].as_u64());
        let kind = littlesis_kind(non_empty(attrs, "primary_ext").unwrap_or("Org"));
        let mark = id.map(|i| format!("LittleSis {i}")).unwrap_or_default();
        let own = own_name(name, &mark, &names, same_name(kind));
        let ent_ref = EntityRef::Key { kind, value: own.clone() };

        let mut d = Draft::entity(kind, &own)
            .link("possible_match", Direction::Incoming, me.clone())
            .prop("source", "LittleSis")
            .quote(&format!("LittleSis: {name}"));
        if let Some(eid) = id {
            d = d.prop("littlesis.id", &eid.to_string());
            if top.is_none() {
                top = Some((eid, kind, own.clone()));
            }
        }
        if let Some(blurb) = non_empty(attrs, "blurb") {
            d = d.prop("littlesis.blurb", &crate::util::shorten(blurb, 240));
        }
        if let Some(self_url) = non_empty(&item["links"], "self").and_then(|u| clean_http_url(u, false)) {
            d = d.prop("littlesis.url", &self_url);
        }
        let types: Vec<&str> = attrs["types"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if !types.is_empty() {
            d = d.prop("littlesis.types", &types.join(", "));
        }
        let aliases: Vec<&str> = attrs["aliases"].as_array().into_iter().flatten().filter_map(Value::as_str).take(6).collect();
        if !aliases.is_empty() {
            d = d.prop("littlesis.aliases", &aliases.join(" | "));
        }
        if let Some(ticker) = non_empty(&attrs["extensions"]["PublicCompany"], "ticker") {
            d = d.prop("littlesis.ticker", ticker);
        }
        if let Some(rev) = attrs["extensions"]["Org"]["revenue"].as_i64() {
            d = d.prop("littlesis.revenue_usd", &rev.to_string());
        }
        out.push(d);

        if let Some(web) = non_empty(attrs, "website").and_then(|u| clean_http_url(u, true)) {
            if let Ok(uri) = web.parse::<ureq::http::Uri>() {
                if let Some(host) = uri.host() {
                    let dom = host.trim_start_matches("www.").to_ascii_lowercase();
                    if dom.contains('.') {
                        out.push(
                            Draft::entity(EntityKind::Domain, &dom)
                                .link("website_of", Direction::Outgoing, ent_ref.clone())
                                .prop("source", "LittleSis"),
                        );
                    }
                }
            }
        }
        if let Some(cik) = attrs["extensions"]["PublicCompany"]["sec_cik"].as_u64() {
            let cik_pad = format!("{cik:010}");
            out.push(
                Draft::entity(EntityKind::CompanyNumber, &cik_pad)
                    .label(&format!("SEC CIK {cik_pad}"))
                    .link("registered_number_of", Direction::Outgoing, ent_ref)
                    .prop("registry", "SEC EDGAR")
                    .prop("source", "LittleSis"),
            );
        }
    }
    (out, top)
}

/// The relationships of one LittleSis entity, and whether it has more than
/// these. A relationship goes from its first party ("entity" in the answer) to
/// its second ("related"), and the anchor can be either of them.
pub fn littlesis_rels_parse(v: &Value, anchor: &(u64, EntityKind, String), limit: usize) -> (Vec<Draft>, bool) {
    struct Party<'a> {
        attrs: &'a Value,
        id: u64,
        kind: EntityKind,
        name: String,
        direction: Direction,
    }
    let (anchor_id, anchor_kind, anchor_name) = anchor;
    let mut parties: Vec<Party> = Vec::new();
    for rel in v["data"].as_array().into_iter().flatten() {
        let attrs = &rel["attributes"];
        let (Some(first), Some(second)) = (attrs["entity1_id"].as_u64(), attrs["entity2_id"].as_u64()) else { continue };
        let (id, url, direction) = match (first == *anchor_id, second == *anchor_id) {
            (true, false) => (second, "related", Direction::Incoming),
            (false, true) => (first, "entity", Direction::Outgoing),
            _ => continue,
        };
        let Some((kind, name)) = non_empty(rel, url).and_then(littlesis_rel_from_url) else { continue };
        parties.push(Party { attrs, id, kind, name, direction });
    }
    let limit = limit.clamp(1, 20);
    let more = parties.len() > limit || v["meta"]["pageCount"].as_u64().is_some_and(|n| n > 1);
    parties.truncate(limit);

    // Two parties of one name stay two items.
    let mut named: Vec<(u64, &str)> = parties.iter().map(|p| (p.id, p.name.as_str())).chain([(*anchor_id, anchor_name.as_str())]).collect();
    named.sort();
    named.dedup();
    let names: Vec<&str> = named.into_iter().map(|(_, name)| name).collect();

    let anchor_ref = EntityRef::Key { kind: *anchor_kind, value: anchor_name.clone() };
    let mut out = Vec::new();
    for p in &parties {
        let link = littlesis_category_link(p.attrs["category_id"].as_u64().unwrap_or(12));
        let desc = non_empty(p.attrs, "description")
            .or_else(|| non_empty(p.attrs, "description1"))
            .unwrap_or(link);
        let mut d = Draft::entity(p.kind, &own_name(&p.name, &format!("LittleSis {}", p.id), &names, same_name(p.kind)))
            .link(link, p.direction, anchor_ref.clone())
            .prop("littlesis.id", &p.id.to_string())
            .prop("littlesis.relationship", &crate::util::shorten(desc, 200))
            .prop("source", "LittleSis")
            .quote(&crate::util::shorten(desc, 220));
        let start = non_empty(p.attrs, "start_date").unwrap_or("");
        d = set_occurred_at(d, start);
        if let ProposedItem::Entity { links, .. } = &mut d.item {
            if let Some(l) = links.last_mut() {
                // "2018-06-00" is June 2018, and "2018-00-00" the year.
                if !start.is_empty() && !is_iso_date(start) {
                    l.properties.push((PERIOD.into(), start.trim_end_matches("-00").to_string()));
                }
                if let Some(amt) = p.attrs["amount"].as_i64().filter(|&a| a > 0) {
                    l.properties.push(("amount.value".into(), amt.to_string()));
                    l.properties.push(("amount.asset".into(), non_empty(p.attrs, "currency").unwrap_or("USD").to_ascii_uppercase()));
                }
            }
        }
        if !out.contains(&d) {
            out.push(d);
        }
    }
    (out, more)
}

impl Lookup for LittleSis {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let q = input.value.trim();
        if q.len() < 2 {
            return Err("enter a person or organisation name to search LittleSis".into());
        }
        let url = format!("https://littlesis.org/api/entities/search?q={}", encode_component(q));
        let r = net.get(&self.spec.source, &url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status != 200 {
            return Err(format!("LittleSis returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "LittleSis")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("LittleSis search for {q}"), &r));
        let (drafts, top) = littlesis_search_parse(&v, input, result_limit());
        for d in drafts {
            out.results.push(d.evidence(ev));
        }
        if let Some(anchor) = top {
            let (eid, _, name) = &anchor;
            let rurl = format!("https://littlesis.org/api/entities/{eid}/relationships?page=1");
            if let Ok(rr) = net.get(&self.spec.source, &rurl, "application/json", self.spec.min_interval) {
                if rr.status == 200 {
                    if let Ok(rv) = parse_json(&rr, "LittleSis relationships") {
                        let ev2 = out.add_evidence(RawEvidence::from_http(&format!("LittleSis relationships for {name} (#{eid})"), &rr));
                        let (drafts, more) = littlesis_rels_parse(&rv, &anchor, result_limit());
                        if more {
                            out.notes.push(format!("LittleSis lists more relationships of {name} than the {} added here: https://littlesis.org/entities/{eid}", drafts.len()));
                        }
                        out.results.extend(drafts.into_iter().map(|d| d.evidence(ev2)));
                    }
                }
            }
        }
        if out.results.is_empty() {
            out.notes.push("LittleSis returned no matching entities.".into());
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 2. PeeringDB (ASN & Internet Interconnection — Zero-key)
// ---------------------------------------------------------------------------

pub struct PeeringDb {
    spec: LookupSpec,
}

impl PeeringDb {
    pub fn new() -> PeeringDb {
        PeeringDb {
            spec: spec(
                "peeringdb",
                "PeeringDB (ASN & interconnection)",
                "Queries PeeringDB's open interconnection registry by ASN or network/organisation name for peering policy, IRR AS-SET, IXP & colocation facility counts, prefix limits and operator website.",
                vec![EntityKind::Network, EntityKind::Organisation],
                "Contacts PeeringDB's public API (www.peeringdb.com), not the target.",
                "peeringdb",
                1000,
                "https://www.peeringdb.com/apidocs/",
                Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            ),
        }
    }
}

impl Default for PeeringDb {
    fn default() -> Self {
        Self::new()
    }
}

/// The networks one operator runs, as PeeringDB lists them.
struct PeeringDbOperator<'a> {
    /// Networks of one operator share its organisation number.
    org_id: Option<u64>,
    networks: Vec<(u64, &'a Value)>,
}

/// Networks, and a note when a search by name did not settle whose they are.
/// The search finds every network whose name contains the searched one, so an
/// operator is taken for the searched organisation only when a network of its
/// carries the same name and no other operator's does.
pub fn peeringdb_net_parse(v: &Value, input: &RunInput, limit: usize) -> (Vec<Draft>, Option<String>) {
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut note = None;

    let mut operators: Vec<PeeringDbOperator> = Vec::new();
    for rec in v["data"].as_array().into_iter().flatten() {
        let Some(asn) = rec["asn"].as_u64() else { continue };
        let org_id = rec["org_id"].as_u64();
        match operators.iter_mut().find(|o| org_id.is_some() && o.org_id == org_id) {
            Some(o) => o.networks.push((asn, rec)),
            None => operators.push(PeeringDbOperator { org_id, networks: vec![(asn, rec)] }),
        }
    }
    let by_name = input.kind == EntityKind::Organisation && parse_asn(&input.value).is_none();
    let mut owner: Vec<(&str, u64)> = Vec::new();
    if by_name {
        let is_same = |o: &PeeringDbOperator| {
            o.networks.iter().any(|(_, rec)| ["name", "name_long", "aka"].iter().any(|k| non_empty(rec, k).is_some_and(|n| same_organisation(n, &input.value))))
        };
        match settle(operators, is_same) {
            Found::One(o) => operators = vec![o],
            Found::Unsettled { candidates, same } => {
                let listed = candidates.len().min(limit.clamp(1, 5));
                if listed > 0 {
                    note = Some(unsettled_note("PeeringDB", input.value.trim(), same, listed, candidates.len()));
                }
                operators = candidates;
                owner = operators.iter().map(|o| (non_empty(o.networks[0].1, "name").unwrap_or(""), o.networks[0].0)).collect();
            }
        }
    }
    let names: Vec<&str> = owner.iter().map(|o| o.0).collect();
    let networks = operators.iter().enumerate().flat_map(|(i, o)| o.networks.iter().map(move |n| (i, n.0, n.1)));

    for (i, asn, rec) in networks.take(limit.clamp(1, 5)) {
        let asn_str = format!("AS{asn}");
        let name = non_empty(rec, "name").unwrap_or(&asn_str);
        // Not certain to be the searched organisation: an item of its own.
        let operator = owner.get(i).map(|(operator, first_asn)| {
            let operator = if operator.is_empty() { asn_str.as_str() } else { operator };
            let item = own_name(operator, &format!("AS{first_asn}"), &names, same_organisation);
            out.push(
                Draft::entity(EntityKind::Organisation, &item)
                    .link("possible_match", Direction::Incoming, me.clone())
                    .prop("source", "PeeringDB")
                    .quote(&format!("PeeringDB operator of {asn_str}: {operator}")),
            );
            EntityRef::Key { kind: EntityKind::Organisation, value: item }
        });

        let mut props = vec![
            ("peeringdb.asn".into(), asn_str.clone()),
            ("peeringdb.name".into(), name.to_string()),
        ];
        for (k, pk) in [
            ("aka", "peeringdb.aka"),
            ("irr_as_set", "peeringdb.irr_as_set"),
            ("info_type", "peeringdb.network_type"),
            ("info_scope", "peeringdb.scope"),
            ("info_ratio", "peeringdb.traffic_ratio"),
            ("info_traffic", "peeringdb.traffic_level"),
            ("policy_general", "peeringdb.peering_policy"),
        ] {
            if let Some(s) = non_empty(rec, k) {
                props.push((pk.to_string(), s.to_string()));
            }
        }
        if let Some(lg) = non_empty(rec, "looking_glass").and_then(|u| clean_http_url(u, false)) {
            props.push(("peeringdb.looking_glass".into(), lg));
        }
        for (k, pk) in [
            ("ix_count", "peeringdb.ixp_count"),
            ("fac_count", "peeringdb.facility_count"),
            ("info_prefixes4", "peeringdb.ipv4_prefixes"),
            ("info_prefixes6", "peeringdb.ipv6_prefixes"),
        ] {
            if let Some(n) = rec[k].as_u64() {
                props.push((pk.to_string(), n.to_string()));
            }
        }

        let is_exact_asn = input.kind == EntityKind::Network && parse_asn(&input.value) == Some(asn as u32);
        let web_owner = if is_exact_asn {
            out.push(Draft::properties(me.clone(), props).quote(&format!("PeeringDB: {name} ({asn_str})")));
            out.push(
                Draft::entity(EntityKind::Organisation, name)
                    .link("operator_of", Direction::Outgoing, me.clone())
                    .prop("peeringdb.asn", &asn_str)
                    .prop("source", "PeeringDB")
                    .quote(&format!("PeeringDB operator of {asn_str}: {name}")),
            );
            EntityRef::Key { kind: EntityKind::Organisation, value: name.to_string() }
        } else {
            let operator = operator.unwrap_or_else(|| me.clone());
            let mut net_d = Draft::entity(EntityKind::Network, &asn_str)
                .label(&format!("{asn_str} ({name})"))
                .link("operates_asn", Direction::Incoming, operator.clone())
                .prop("network.type", "ASN")
                .prop("source", "PeeringDB")
                .quote(&format!("PeeringDB: {asn_str} — {name}"));
            for (k, val) in props {
                net_d = net_d.prop(&k, &val);
            }
            out.push(net_d);
            operator
        };

        if let Some(web) = non_empty(rec, "website").and_then(|u| clean_http_url(u, true)) {
            if let Ok(uri) = web.parse::<ureq::http::Uri>() {
                if let Some(host) = uri.host() {
                    let dom = host.trim_start_matches("www.").to_ascii_lowercase();
                    if is_valid_hostname(&dom) {
                        out.push(
                            Draft::entity(EntityKind::Domain, &dom)
                                .link("website_of", Direction::Outgoing, web_owner)
                                .prop("source", "PeeringDB"),
                        );
                    }
                }
            }
        }
    }
    (out, note)
}

impl Lookup for PeeringDb {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let q = input.value.trim();
        let url = if let Some(asn) = parse_asn(q) {
            format!("https://www.peeringdb.com/api/net?asn={asn}")
        } else if q.len() >= 2 {
            format!("https://www.peeringdb.com/api/net?name__icontains={}", encode_component(q))
        } else {
            return Err("enter an ASN (e.g. AS13335) or network/organisation name".into());
        };
        let r = net.get(&self.spec.source, &url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status != 200 {
            return Err(format!("PeeringDB returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "PeeringDB")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("PeeringDB lookup for {q}"), &r));
        let (drafts, note) = peeringdb_net_parse(&v, input, result_limit());
        out.results.extend(drafts.into_iter().map(|d| d.evidence(ev)));
        out.notes.extend(note);
        if out.results.is_empty() {
            out.notes.push("PeeringDB returned no matching network records.".into());
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 3. urlscan.io (Passive Historical Search — Zero-key, Optional Key)
// ---------------------------------------------------------------------------

pub struct UrlScan {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl UrlScan {
    pub fn new() -> UrlScan {
        UrlScan {
            spec: spec(
                "urlscan",
                "urlscan.io (passive search)",
                "Searches urlscan.io's historical public scan archive for a domain, IP address or URL (page titles, hosting IPs, ASNs, TLS issuers and scan timestamps). Strictly passive search only — never triggers a new scan of the target.",
                vec![EntityKind::Domain, EntityKind::IpAddress, EntityKind::Url],
                "Contacts urlscan.io's public search API (urlscan.io/api/v1/search/), never scans or contacts the target.",
                "urlscan",
                1500,
                "https://urlscan.io/docs/api/",
                Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            ),
            key: Mutex::new(None),
        }
    }
}

impl Default for UrlScan {
    fn default() -> Self {
        Self::new()
    }
}

fn escape_lucene_phrase(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\\' | '"') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Build a safe urlscan.io Lucene search query for a domain, IP, or exact URL.
pub fn urlscan_query(kind: EntityKind, raw: &str) -> Result<String, String> {
    let v = raw.trim();
    match kind {
        EntityKind::IpAddress => {
            let ip: IpAddr = v.parse().map_err(|_| "not a valid IP address".to_string())?;
            Ok(format!("page.ip:\"{ip}\""))
        }
        EntityKind::Domain => {
            let dom = v.trim_end_matches('.').to_ascii_lowercase();
            if !is_valid_hostname(&dom) {
                return Err("not a valid domain name".into());
            }
            Ok(format!("page.domain:{dom}"))
        }
        EntityKind::Url => {
            let clean = clean_http_url(v, false).ok_or("not a valid http:// or https:// URL")?;
            let uri: ureq::http::Uri = clean.parse().map_err(|_| "not a valid URL".to_string())?;
            let host = uri.host().ok_or("URL is missing a host")?;
            let unbracketed = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
            if unbracketed.parse::<IpAddr>().is_err() && !is_valid_hostname(&host.to_ascii_lowercase()) {
                return Err("URL host is not a valid domain or IP address".into());
            }
            let esc = escape_lucene_phrase(&clean);
            Ok(format!("page.url:\"{esc}\" OR task.url:\"{esc}\""))
        }
        _ => Err("urlscan.io search accepts domains, IP addresses or URLs".into()),
    }
}

pub fn urlscan_search_parse(v: &Value, input: &RunInput, limit: usize) -> Vec<Draft> {
    let Some(results) = v["results"].as_array() else { return Vec::new() };
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut seen_ips = std::collections::HashSet::new();
    let mut seen_asns = std::collections::HashSet::new();
    let mut seen_domains = std::collections::HashSet::new();
    let mut seen_urls = std::collections::HashSet::new();
    let mut titles = Vec::new();
    let mut servers = Vec::new();

    for res in results.iter().take(limit.clamp(1, 10)) {
        let page = &res["page"];
        let task = &res["task"];
        let scan_time = non_empty(task, "time");

        if let Some(title) = non_empty(page, "title") {
            let short_t = crate::util::shorten(title, 80);
            if !titles.contains(&short_t) && titles.len() < 3 {
                titles.push(short_t);
            }
        }
        if let Some(srv) = non_empty(page, "server") {
            if !servers.iter().any(|s: &String| s.eq_ignore_ascii_case(srv)) && servers.len() < 3 {
                servers.push(srv.to_string());
            }
        }

        if let Some(ip) = non_empty(page, "ip").filter(|s| s.parse::<IpAddr>().is_ok()) {
            if input.kind != EntityKind::IpAddress && seen_ips.insert(ip.to_string()) {
                let mut d = Draft::entity(EntityKind::IpAddress, ip)
                    .link(rel::RESOLVES_TO, Direction::Incoming, me.clone())
                    .prop("source", "urlscan.io")
                    .quote(&format!("urlscan.io observed {ip}"));
                if let Some(t) = scan_time {
                    d = set_occurred_at(d, t);
                }
                out.push(d);
            }
        }
        if let Some(asn) = non_empty(page, "asn").filter(|a| parse_asn(a).is_some()) {
            let asn_up = asn.to_ascii_uppercase();
            if seen_asns.insert(asn_up.clone()) {
                let mut d = Draft::entity(EntityKind::Network, &asn_up)
                    .link("originated_by_asn", Direction::Incoming, me.clone())
                    .prop("network.type", "ASN")
                    .prop("source", "urlscan.io")
                    .quote(&format!("urlscan.io ASN: {asn_up}"));
                if let Some(aname) = non_empty(page, "asnname") {
                    d = d.prop("asn.name", aname);
                }
                out.push(d);
            }
        }
        if let Some(dom) = non_empty(page, "domain") {
            let dl = dom.to_ascii_lowercase();
            if !dl.eq_ignore_ascii_case(input.value.trim()) && seen_domains.insert(dl.clone()) {
                let mut d = Draft::entity(EntityKind::Domain, &dl)
                    .link("observed_domain", Direction::Incoming, me.clone())
                    .prop("source", "urlscan.io")
                    .quote(&format!("urlscan.io page domain: {dl}"));
                if let Some(t) = scan_time {
                    d = set_occurred_at(d, t);
                }
                out.push(d);
            }
        }
        if let Some(purl) = non_empty(page, "url").and_then(|u| clean_http_url(u, false)) {
            if !purl.eq_ignore_ascii_case(input.value.trim()) && seen_urls.insert(purl.to_ascii_lowercase()) && seen_urls.len() <= 5 {
                let mut d = Draft::entity(EntityKind::Url, &purl)
                    .link("scanned_url", Direction::Incoming, me.clone())
                    .prop("source", "urlscan.io")
                    .quote(&format!("urlscan.io historical scan: {purl}"));
                if let Some(st) = non_empty(page, "status") {
                    d = d.prop("http.status", st);
                }
                if let Some(iss) = non_empty(page, "tlsIssuer") {
                    d = d.prop("tls.issuer", iss);
                }
                if let Some(t) = scan_time {
                    d = set_occurred_at(d, t);
                }
                out.push(d);
            }
        }
    }

    if !results.is_empty() {
        let mut props = vec![("urlscan.scans_found".into(), results.len().to_string())];
        if !titles.is_empty() {
            props.push(("urlscan.titles".into(), titles.join(" | ")));
        }
        if !servers.is_empty() {
            props.push(("urlscan.servers".into(), servers.join(", ")));
        }
        if let Some(latest) = results.first().and_then(|r| non_empty(&r["task"], "time")) {
            props.push(("urlscan.latest_scan".into(), latest.to_string()));
        }
        out.insert(0, Draft::properties(me, props).quote(&format!("{} historical urlscan.io scan(s)", results.len())));
    }
    out
}

impl Lookup for UrlScan {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = clean_key(keys, "urlscan");
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let q = urlscan_query(input.kind, &input.value)?;
        let size = result_limit().clamp(1, 10);
        let url = format!("https://urlscan.io/api/v1/search/?q={}&size={size}", encode_component(&q));
        let key = self.key.lock().expect("key lock").clone();
        let r = match key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            Some(k) => net.get_with(&self.spec.source, &url, "application/json", &[("API-Key", k)], self.spec.min_interval),
            None => net.get(&self.spec.source, &url, "application/json", self.spec.min_interval),
        }
        .map_err(|e| e.to_string())?;
        if r.status == 401 || r.status == 403 {
            return Err("urlscan.io refused the API key".into());
        }
        if r.status != 200 {
            return Err(format!("urlscan.io returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "urlscan.io")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("urlscan.io search for {q}"), &r));
        for d in urlscan_search_parse(&v, input, size) {
            out.results.push(d.evidence(ev));
        }
        if out.results.is_empty() {
            out.notes.push("urlscan.io has no historical public scans for this indicator.".into());
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 4. XposedOrNot (Public Data Breach Lookup — Zero-key)
// ---------------------------------------------------------------------------

pub struct XposedOrNot {
    spec: LookupSpec,
}

impl XposedOrNot {
    pub fn new() -> XposedOrNot {
        XposedOrNot {
            spec: spec(
                "xposedornot",
                "Data breaches (XposedOrNot)",
                "Checks whether an email address appears in known public data breaches via the open-source XposedOrNot API.",
                vec![EntityKind::Email],
                "Queries the public XposedOrNot API (api.xposedornot.com) with the email address. Never contacts the email server.",
                "xposedornot",
                1000,
                "https://xposedornot.com/api_doc",
                Some(Grading::new(Reliability::C, Credibility::PossiblyTrue)),
            ),
        }
    }
}

impl Default for XposedOrNot {
    fn default() -> Self {
        Self::new()
    }
}

pub fn xposedornot_parse(v: &Value, input: &RunInput, limit: usize) -> Vec<Draft> {
    let breaches: Vec<&str> = v["breaches"]
        .as_array()
        .and_then(|outer| {
            // API returns `{"breaches": [["Adobe", "LinkedIn", ...]]}`
            outer
                .first()
                .and_then(|inner| inner.as_array())
                .or(Some(outer))
        })
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    if breaches.is_empty() {
        return Vec::new();
    }
    let me = input_ref(input);
    let mut out = Vec::new();
    let preview: Vec<&str> = breaches.iter().copied().take(15).collect();
    out.push(
        Draft::properties(
            me.clone(),
            vec![
                ("xposedornot.breach_count".into(), breaches.len().to_string()),
                ("xposedornot.breaches".into(), preview.join(", ")),
            ],
        )
        .quote(&format!("{} public data breach(es) in XposedOrNot", breaches.len())),
    );
    for name in breaches.into_iter().take(limit.clamp(1, 25)) {
        out.push(
            Draft::entity(EntityKind::Event, &format!("Data breach: {name}"))
                .label(name)
                .link("exposed_in_breach", Direction::Incoming, me.clone())
                .prop("event.type", "data_breach")
                .prop("source", "XposedOrNot")
                .quote(&format!("{} exposed in {name} breach", input.value)),
        );
    }
    out
}

impl Lookup for XposedOrNot {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let email = input.value.trim().to_ascii_lowercase();
        let valid = email
            .split_once('@')
            .map(|(local, dom)| {
                !local.is_empty()
                    && !local.contains('@')
                    && !local.chars().any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '\\'))
                    && is_valid_hostname(dom)
            })
            .unwrap_or(false);
        if !valid {
            return Err("not a valid email address".into());
        }
        let url = format!("https://api.xposedornot.com/v1/check-email/{}", encode_component(&email));
        let r = net.get(&self.spec.source, &url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("XposedOrNot check for {email}"), &r));
        if r.status == 404 {
            out.results.push(
                Draft::properties(input_ref(input), vec![("xposedornot.breach_count".into(), "0 (not found)".into())])
                    .evidence(ev)
                    .quote("No breaches found in XposedOrNot"),
            );
            out.notes.push("XposedOrNot: no public data breaches found for this email.".into());
            return Ok(out);
        }
        if r.status != 200 {
            return Err(format!("XposedOrNot returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "XposedOrNot")?;
        for d in xposedornot_parse(&v, input, result_limit()) {
            out.results.push(d.evidence(ev));
        }
        Ok(out)
    }
}
