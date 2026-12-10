//! US public financial, tax-exempt and political disclosure lookups (strictly
//! passive, `contacts_target: false`):
//!
//! * **ProPublica Nonprofit Explorer** (`propublica-990`, zero-key): IRS Form
//!   990 / 990-PF / 990-EZ filings for US 501(c) tax-exempt organisations,
//!   foundations and think tanks (`projects.propublica.org/nonprofits/api/v2`).
//! * **US OpenFEC** (`openfec`, works out of the box with `DEMO_KEY`, optional
//!   free `api.data.gov` key via `X-Api-Key` header for 1,000 req/hr): FEC
//!   committees, PACs and itemized Schedule A contributions
//!   (`api.open.fec.gov/v1`).
//! * **US Senate Lobbying Disclosure Act (LDA)** (`senate-lda`, zero-key with
//!   optional free token): federal lobbying registrants, clients, expenses,
//!   issue codes and covered revolving-door positions (`lda.senate.gov/api/v1`).

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;

use super::identity::clean_http_url;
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
        && &s[5..7] != "00"
        && &s[8..10] != "00"
}

fn attach_link_meta(mut d: Draft, date: Option<&str>, amount_usd: Option<f64>) -> Draft {
    if let ProposedItem::Entity { links, .. } = &mut d.item {
        if let Some(l) = links.last_mut() {
            if let Some(dt) = date {
                let t = dt.trim();
                if t.is_ascii() {
                    if is_iso_date(t) {
                        l.properties.push(("occurred_at".into(), format!("{t}T00:00:00Z")));
                    } else if t.len() >= 19 && is_iso_date(&t[..10]) && t.as_bytes()[10] == b'T' {
                        l.properties.push(("occurred_at".into(), t.to_string()));
                    } else if t.len() == 4 && t.bytes().all(|b| b.is_ascii_digit()) {
                        l.properties.push(("occurred_at".into(), format!("{t}-01-01T00:00:00Z")));
                    }
                }
            }
            if let Some(amt) = amount_usd.filter(|a| a.is_finite() && *a > 0.0) {
                let formatted = if (amt.fract()).abs() < 1e-6 {
                    format!("{:.0}", amt)
                } else {
                    format!("{:.2}", amt)
                };
                l.properties.push(("amount.value".into(), formatted));
                l.properties.push(("amount.asset".into(), "USD".into()));
            }
        }
    }
    d
}

fn json_amount(v: &Value) -> Option<f64> {
    if let Some(n) = v.as_f64() {
        return n.is_finite().then_some(n);
    }
    if let Some(s) = v.as_str() {
        let cleaned = s.trim().replace([',', '$'], "");
        return cleaned.parse::<f64>().ok().filter(|n| n.is_finite());
    }
    None
}

// ---------------------------------------------------------------------------
// 1. ProPublica Nonprofit Explorer (IRS Form 990 — Zero-key)
// ---------------------------------------------------------------------------

pub struct ProPublica990 {
    spec: LookupSpec,
}

impl ProPublica990 {
    pub fn new() -> ProPublica990 {
        ProPublica990 {
            spec: spec(
                "propublica-990",
                "IRS Form 990 nonprofits (ProPublica)",
                "Searches US IRS Form 990 / 990-PF / 990-EZ tax-exempt filings (foundations, 501(c)(3)/501(c)(4)s, think tanks) by organisation name or 9-digit US EIN via ProPublica Nonprofit Explorer.",
                vec![EntityKind::Organisation, EntityKind::TaxId],
                "Contacts the public ProPublica Nonprofit Explorer API (projects.propublica.org), not the target.",
                "propublica-990",
                750,
                "https://projects.propublica.org/nonprofits/api",
                Some(Grading::new(Reliability::A, Credibility::ProbablyTrue)),
            ),
        }
    }
}

impl Default for ProPublica990 {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract a 9-digit US EIN from forms like `94-3177549`, `943177549`, or `EIN 94-3177549`.
pub fn parse_us_ein(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_uppercase();
    let stripped = s.strip_prefix("EIN").unwrap_or(&s).trim();
    let digits: String = stripped.chars().filter(|c| c.is_ascii_digit()).collect();
    let non_sep = stripped.chars().all(|c| c.is_ascii_digit() || matches!(c, '-' | ' '));
    if non_sep && digits.len() == 9 && digits != "000000000" {
        Some(digits)
    } else {
        None
    }
}

fn format_ein(digits: &str) -> String {
    if digits.len() == 9 {
        format!("{}-{}", &digits[..2], &digits[2..])
    } else {
        digits.to_string()
    }
}

fn ein_from_value(v: &Value) -> Option<String> {
    if let Some(n) = v.as_u64() {
        let s = format!("{n:09}");
        return (s.len() == 9 && s != "000000000").then_some(s);
    }
    v.as_str().and_then(parse_us_ein)
}

fn irs_subsection_label(code: u64) -> String {
    match code {
        3 => "501(c)(3) Charitable / Foundation".into(),
        4 => "501(c)(4) Social Welfare / Advocacy".into(),
        5 => "501(c)(5) Labor / Agricultural".into(),
        6 => "501(c)(6) Trade Association / Chamber".into(),
        7 => "501(c)(7) Social Club".into(),
        other => format!("501(c)({other})"),
    }
}

pub fn propublica_search_parse(v: &Value, input: &RunInput, limit: usize) -> (Vec<Draft>, Option<String>) {
    let Some(orgs) = v["organizations"].as_array() else { return (Vec::new(), None) };
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut top_ein: Option<String> = None;

    for org in orgs.iter().take(limit.clamp(1, 5)) {
        let Some(name) = non_empty(org, "name") else { continue };
        let ein = ein_from_value(&org["ein"]).or_else(|| ein_from_value(&org["strein"]));
        if top_ein.is_none() {
            top_ein = ein.clone();
        }
        let mut d = Draft::entity(EntityKind::Organisation, name)
            .link("possible_match", Direction::Incoming, me.clone())
            .prop("source", "ProPublica IRS 990")
            .quote(&format!(
                "IRS 990 match: {name}{}",
                ein.as_deref().map(|e| format!(" (EIN {})", format_ein(e))).unwrap_or_default()
            ));
        if let Some(e) = &ein {
            d = d.prop("irs990.ein", &format_ein(e));
        }
        if let Some(city) = non_empty(org, "city") {
            let loc = match non_empty(org, "state") {
                Some(st) => format!("{city}, {st}"),
                None => city.to_string(),
            };
            d = d.prop("irs990.location", &loc);
        }
        if let Some(ntee) = non_empty(org, "ntee_code") {
            d = d.prop("irs990.ntee_code", ntee);
        }
        if let Some(sub) = org["subseccd"].as_u64() {
            d = d.prop("irs990.subsection", &irs_subsection_label(sub));
        }
        out.push(d);
    }
    (out, top_ein)
}

pub fn propublica_org_parse(v: &Value, input: &RunInput, limit: usize) -> Vec<Draft> {
    let org = &v["organization"];
    let Some(name) = non_empty(org, "name") else { return Vec::new() };
    let ein = ein_from_value(&org["ein"]).or_else(|| ein_from_value(&org["id"]));
    let me = input_ref(input);
    let mut out = Vec::new();

    let mut props = vec![("source".to_string(), "ProPublica IRS 990".to_string())];
    if let Some(e) = &ein {
        props.push(("irs990.ein".into(), format_ein(e)));
    }
    if let Some(sub) = org["subsection_code"].as_u64() {
        props.push(("irs990.subsection".into(), irs_subsection_label(sub)));
    }
    for (k, pk) in [
        ("ntee_code", "irs990.ntee_code"),
        ("ruling_date", "irs990.ruling_date"),
        ("tax_period", "irs990.latest_tax_period"),
        ("careofname", "irs990.care_of"),
    ] {
        if let Some(s) = non_empty(org, k) {
            props.push((pk.into(), s.to_string()));
        }
    }
    for (k, pk) in [
        ("income_amount", "irs990.income_usd"),
        ("asset_amount", "irs990.assets_usd"),
        ("revenue_amount", "irs990.revenue_usd"),
    ] {
        if let Some(n) = json_amount(&org[k]) {
            props.push((pk.into(), format!("{n:.0}")));
        }
    }

    let org_ref = if input.kind == EntityKind::TaxId {
        let mut org_d = Draft::entity(EntityKind::Organisation, name)
            .link("has_tax_id", Direction::Outgoing, me.clone())
            .quote(&format!(
                "IRS Tax-Exempt Org: {name}{}",
                ein.as_deref().map(|e| format!(" (EIN {})", format_ein(e))).unwrap_or_default()
            ));
        for (k, val) in &props {
            org_d = org_d.prop(k, val);
        }
        out.push(org_d);
        out.push(Draft::properties(me.clone(), props));
        EntityRef::Key { kind: EntityKind::Organisation, value: EntityKind::Organisation.normalise(name) }
    } else {
        out.push(Draft::properties(me.clone(), props).quote(&format!("IRS 990 organisation: {name}")));
        if let Some(e) = &ein {
            out.push(
                Draft::entity(EntityKind::TaxId, e)
                    .label(&format!("US EIN {}", format_ein(e)))
                    .link("has_tax_id", Direction::Incoming, me.clone())
                    .prop("tax_id.scheme", "US EIN")
                    .prop("source", "ProPublica IRS 990")
                    .quote(&format!("US EIN {} for {name}", format_ein(e))),
            );
        }
        me.clone()
    };

    let addr_parts: Vec<&str> = ["address", "city", "state", "zipcode"]
        .into_iter()
        .filter_map(|k| non_empty(org, k))
        .collect();
    if !addr_parts.is_empty() {
        let addr = addr_parts.join(", ");
        out.push(
            Draft::entity(EntityKind::Location, &addr)
                .link("located_at", Direction::Incoming, org_ref.clone())
                .prop("source", "ProPublica IRS 990")
                .quote(&format!("{name} address: {addr}")),
        );
    }

    let max_filings = limit.clamp(1, 10);
    for f in v["filings_with_data"].as_array().into_iter().flatten().take(max_filings) {
        let year = f["tax_prd_yr"]
            .as_u64()
            .map(|y| y.to_string())
            .or_else(|| non_empty(f, "tax_prd_yr").map(str::to_string))
            .unwrap_or_else(|| "unknown".into());
        let form_type = match f["formtype"].as_u64() {
            Some(0) => "990",
            Some(1) => "990-EZ",
            Some(2) => "990-PF",
            _ => non_empty(f, "formtype_str").unwrap_or("990"),
        };
        let rev = json_amount(&f["totrevenue"]);
        let exp = json_amount(&f["totfuncexpns"]);
        let assets = json_amount(&f["totassetsend"]);
        let ein_tag = ein.as_deref().map(format_ein).unwrap_or_else(|| name.to_string());
        let doc_val = format!("IRS Form {form_type} {year} ({ein_tag})");
        let mut d = Draft::entity(EntityKind::Document, &doc_val)
            .label(&format!("IRS Form {form_type} ({year}) — {name}"))
            .link("filed_by", Direction::Outgoing, org_ref.clone())
            .prop("irs990.form", form_type)
            .prop("irs990.tax_year", &year)
            .prop("source", "ProPublica IRS 990")
            .quote(&format!(
                "{name} filed IRS Form {form_type} for {year}{}",
                rev.map(|r| format!(" (revenue ${r:.0})")).unwrap_or_default()
            ));
        if let Some(r) = rev {
            d = d.prop("irs990.total_revenue_usd", &format!("{r:.0}"));
        }
        if let Some(x) = exp {
            d = d.prop("irs990.total_expenses_usd", &format!("{x:.0}"));
        }
        if let Some(a) = assets {
            d = d.prop("irs990.total_assets_usd", &format!("{a:.0}"));
        }
        if let Some(pdf) = non_empty(f, "pdf_url").and_then(|u| clean_http_url(u, false)) {
            d = d.prop("url", &pdf);
        }
        let date_str = non_empty(f, "tax_prd")
            .filter(|tp| tp.len() == 6 && tp.bytes().all(|b| b.is_ascii_digit()))
            .map(|tp| format!("{}-{}-01", &tp[..4], &tp[4..6]));
        d = attach_link_meta(d, date_str.as_deref().or(Some(&year)), None);
        out.push(d);
    }

    out
}

impl Lookup for ProPublica990 {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let q = input.value.trim();
        let mut out = LookupOutput::default();
        let ein = if let Some(e) = parse_us_ein(q) {
            e
        } else if input.kind == EntityKind::TaxId {
            return Err("ProPublica IRS 990 requires a 9-digit US EIN (e.g. 94-3177549) or an organisation name".into());
        } else {
            if q.len() < 2 {
                return Err("enter an organisation name or 9-digit US EIN to search IRS Form 990 filings".into());
            }
            let search_url = format!("https://projects.propublica.org/nonprofits/api/v2/search.json?q={}", encode_component(q));
            let r = net.get(&self.spec.source, &search_url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
            if r.status != 200 {
                return Err(format!("ProPublica Nonprofit Explorer returned HTTP {}", r.status));
            }
            let v = parse_json(&r, "ProPublica IRS 990")?;
            let ev = out.add_evidence(RawEvidence::from_http(&format!("ProPublica IRS 990 search for {q}"), &r));
            let (drafts, top_ein) = propublica_search_parse(&v, input, result_limit());
            for d in drafts {
                out.results.push(d.evidence(ev));
            }
            let Some(e) = top_ein else {
                out.notes.push(format!("ProPublica Nonprofit Explorer found no US 501(c) organisation matching '{q}'."));
                return Ok(out);
            };
            e
        };

        let org_url = format!("https://projects.propublica.org/nonprofits/api/v2/organizations/{ein}.json");
        let r = net.get(&self.spec.source, &org_url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status == 404 {
            out.notes.push(format!("ProPublica Nonprofit Explorer has no IRS 990 record for EIN {}.", format_ein(&ein)));
            return Ok(out);
        }
        if r.status != 200 {
            return Err(format!("ProPublica Nonprofit Explorer returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "ProPublica IRS 990")?;
        let ev = out.add_evidence(RawEvidence::from_http(&format!("ProPublica IRS 990 for EIN {}", format_ein(&ein)), &r));
        for d in propublica_org_parse(&v, input, result_limit()) {
            out.results.push(d.evidence(ev));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 2. US OpenFEC Political Disclosures (Optional free api.data.gov key)
// ---------------------------------------------------------------------------

pub struct OpenFec {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl OpenFec {
    pub fn new() -> OpenFec {
        OpenFec {
            spec: spec(
                "openfec",
                "US FEC political disclosures (OpenFEC)",
                "Queries official US Federal Election Commission records for political committees/PACs and itemized Schedule A campaign contributions by person, employer/organisation, or FEC Committee ID. Works with DEMO_KEY or a free api.data.gov key (Settings > Sources) for higher limits.",
                vec![EntityKind::Person, EntityKind::Organisation, EntityKind::ReferenceNumber],
                "Contacts the official US FEC OpenFEC API (api.open.fec.gov), not the target.",
                "openfec",
                1200,
                "https://api.open.fec.gov/developers/",
                Some(Grading::new(Reliability::A, Credibility::ProbablyTrue)),
            ),
            key: Mutex::new(None),
        }
    }
}

impl Default for OpenFec {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract an FEC committee ID (`C` + 8 digits, e.g. `C00123456`).
pub fn parse_fec_committee_id(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_uppercase();
    let b = s.as_bytes();
    if b.len() == 9 && b[0] == b'C' && b[1..].iter().all(u8::is_ascii_digit) {
        Some(s)
    } else {
        None
    }
}

pub fn openfec_committees_parse(v: &Value, input: &RunInput, limit: usize) -> Vec<Draft> {
    let Some(items) = v["results"].as_array() else { return Vec::new() };
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut seen_ids = HashSet::new();

    for c in items.iter().take(limit.clamp(1, 8)) {
        let Some(cid) = non_empty(c, "committee_id") else { continue };
        if !seen_ids.insert(cid.to_string()) {
            continue;
        }
        let name = non_empty(c, "name").unwrap_or(cid);
        let mut d = Draft::entity(EntityKind::Organisation, name)
            .link("fec_committee", Direction::Incoming, me.clone())
            .prop("fec.committee_id", cid)
            .prop("source", "US OpenFEC")
            .quote(&format!("FEC Committee {cid}: {name}"));
        for (k, pk) in [
            ("committee_type_full", "fec.committee_type"),
            ("designation_full", "fec.designation"),
            ("party_full", "fec.party"),
            ("state", "fec.state"),
            ("organization_type_full", "fec.org_type"),
            ("first_file_date", "fec.first_file_date"),
        ] {
            if let Some(s) = non_empty(c, k) {
                d = d.prop(pk, s);
            }
        }
        let comm_ref = EntityRef::Key { kind: EntityKind::Organisation, value: EntityKind::Organisation.normalise(name) };
        out.push(d);

        out.push(
            Draft::entity(EntityKind::ReferenceNumber, cid)
                .label(&format!("FEC {cid}"))
                .link("has_fec_id", Direction::Incoming, comm_ref.clone())
                .prop("registry", "US FEC")
                .prop("source", "US OpenFEC"),
        );

        if let Some(treasurer) = non_empty(c, "treasurer_name") {
            out.push(
                Draft::entity(EntityKind::Person, treasurer)
                    .link("treasurer_of", Direction::Outgoing, comm_ref)
                    .prop("source", "US OpenFEC")
                    .quote(&format!("Treasurer of {name} ({cid}): {treasurer}")),
            );
        }
    }
    out
}

pub fn openfec_schedule_a_parse(v: &Value, input: &RunInput, mode_by_employer: bool, limit: usize) -> Vec<Draft> {
    let Some(items) = v["results"].as_array() else { return Vec::new() };
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut seen_edges = HashSet::new();

    for rec in items.iter().take(limit.clamp(1, 20)) {
        let donor = non_empty(rec, "contributor_name");
        let comm_name = non_empty(&rec["committee"], "name").or_else(|| non_empty(rec, "committee_name"));
        let comm_id = non_empty(rec, "committee_id").or_else(|| non_empty(&rec["committee"], "committee_id"));
        let amt = json_amount(&rec["contribution_receipt_amount"]);
        let date = non_empty(rec, "contribution_receipt_date");
        let employer = non_empty(rec, "contributor_employer");
        let occupation = non_empty(rec, "contributor_occupation");
        let city = non_empty(rec, "contributor_city");
        let state = non_empty(rec, "contributor_state");

        match input.kind {
            EntityKind::Person => {
                let Some(cname) = comm_name.or(comm_id) else { continue };
                let dedup_key = (cname.to_ascii_lowercase(), date.unwrap_or("").to_string(), amt.map(|a| a.round() as i64));
                if !seen_edges.insert(dedup_key) {
                    continue;
                }
                let mut d = Draft::entity(EntityKind::Organisation, cname)
                    .link("donated_to", Direction::Incoming, me.clone())
                    .prop("source", "US OpenFEC")
                    .quote(&format!(
                        "{} donated {} to {cname}{}",
                        donor.unwrap_or(&input.value),
                        amt.map(|a| format!("${a:.0}")).unwrap_or_else(|| "funds".into()),
                        date.map(|dt| format!(" on {dt}")).unwrap_or_default()
                    ));
                if let Some(cid) = comm_id {
                    d = d.prop("fec.committee_id", cid);
                }
                if let Some(emp) = employer {
                    d = d.prop("fec.contributor_employer", emp);
                }
                if let Some(occ) = occupation {
                    d = d.prop("fec.contributor_occupation", occ);
                }
                d = attach_link_meta(d, date, amt);
                out.push(d);
            }
            EntityKind::ReferenceNumber => {
                let Some(dname) = donor else { continue };
                let dedup_key = (dname.to_ascii_lowercase(), date.unwrap_or("").to_string(), amt.map(|a| a.round() as i64));
                if !seen_edges.insert(dedup_key) {
                    continue;
                }
                let mut d = Draft::entity(EntityKind::Person, dname)
                    .link("donated_to", Direction::Outgoing, me.clone())
                    .prop("source", "US OpenFEC")
                    .quote(&format!(
                        "{dname} donated {} to {}{}",
                        amt.map(|a| format!("${a:.0}")).unwrap_or_else(|| "funds".into()),
                        comm_name.unwrap_or(&input.value),
                        date.map(|dt| format!(" on {dt}")).unwrap_or_default()
                    ));
                if let Some(emp) = employer {
                    d = d.prop("fec.employer", emp);
                }
                if let Some(occ) = occupation {
                    d = d.prop("fec.occupation", occ);
                }
                if let (Some(c), Some(s)) = (city, state) {
                    d = d.prop("fec.location", &format!("{c}, {s}"));
                }
                d = attach_link_meta(d, date, amt);
                out.push(d);
            }
            EntityKind::Organisation if mode_by_employer => {
                let (Some(dname), Some(cname)) = (donor, comm_name.or(comm_id)) else { continue };
                let dedup_key = (
                    format!("{dname}->{cname}").to_ascii_lowercase(),
                    date.unwrap_or("").to_string(),
                    amt.map(|a| a.round() as i64),
                );
                if !seen_edges.insert(dedup_key) {
                    continue;
                }
                let donor_ref = EntityRef::Key { kind: EntityKind::Person, value: EntityKind::Person.normalise(dname) };
                let mut person_d = Draft::entity(EntityKind::Person, dname)
                    .link("employed_by", Direction::Outgoing, me.clone())
                    .prop("source", "US OpenFEC")
                    .quote(&format!(
                        "{dname} (employer: {}) donated {} to {cname}",
                        employer.unwrap_or(&input.value),
                        amt.map(|a| format!("${a:.0}")).unwrap_or_else(|| "funds".into())
                    ));
                if let Some(occ) = occupation {
                    person_d = person_d.prop("fec.occupation", occ);
                }
                out.push(person_d);

                let mut comm_d = Draft::entity(EntityKind::Organisation, cname)
                    .link("donated_to", Direction::Incoming, donor_ref)
                    .prop("source", "US OpenFEC")
                    .quote(&format!(
                        "{dname} donated {} to {cname}{}",
                        amt.map(|a| format!("${a:.0}")).unwrap_or_else(|| "funds".into()),
                        date.map(|dt| format!(" on {dt}")).unwrap_or_default()
                    ));
                if let Some(cid) = comm_id {
                    comm_d = comm_d.prop("fec.committee_id", cid);
                }
                comm_d = attach_link_meta(comm_d, date, amt);
                out.push(comm_d);
            }
            _ => {}
        }
    }
    out
}

impl Lookup for OpenFec {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = clean_key(keys, "openfec");
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let q = input.value.trim();
        if q.len() < 2 {
            return Err("enter a person name, organisation name, or FEC committee ID (e.g. C00123456)".into());
        }
        let api_key = self
            .key
            .lock()
            .expect("key lock")
            .clone()
            .unwrap_or_else(|| "DEMO_KEY".to_string());
        let headers = [("X-Api-Key", api_key.as_str())];
        let lim = result_limit().clamp(1, 20);
        let mut out = LookupOutput::default();

        match input.kind {
            EntityKind::ReferenceNumber => {
                let Some(cid) = parse_fec_committee_id(q) else {
                    return Err("OpenFEC requires a 9-character FEC committee ID starting with 'C' (e.g. C00123456)".into());
                };
                let c_url = format!("https://api.open.fec.gov/v1/committee/{cid}/");
                let r = net.get_with(&self.spec.source, &c_url, "application/json", &headers, self.spec.min_interval).map_err(|e| e.to_string())?;
                if r.status == 403 || r.status == 429 {
                    return Err(format!("OpenFEC returned HTTP {} (add a free api.data.gov key in Settings > Sources for higher limits)", r.status));
                }
                if r.status == 200 {
                    let v = parse_json(&r, "OpenFEC committee")?;
                    let ev = out.add_evidence(RawEvidence::from_http(&format!("OpenFEC committee {cid}"), &r));
                    for d in openfec_committees_parse(&v, input, lim) {
                        out.results.push(d.evidence(ev));
                    }
                }
                let sa_url = format!("https://api.open.fec.gov/v1/schedules/schedule_a/?committee_id={cid}&sort=-contribution_receipt_date&per_page={lim}");
                let r2 = net.get_with(&self.spec.source, &sa_url, "application/json", &headers, self.spec.min_interval).map_err(|e| e.to_string())?;
                if r2.status == 200 {
                    let v2 = parse_json(&r2, "OpenFEC Schedule A")?;
                    let ev2 = out.add_evidence(RawEvidence::from_http(&format!("OpenFEC Schedule A receipts for {cid}"), &r2));
                    for d in openfec_schedule_a_parse(&v2, input, false, lim) {
                        out.results.push(d.evidence(ev2));
                    }
                }
            }
            EntityKind::Person => {
                let sa_url = format!(
                    "https://api.open.fec.gov/v1/schedules/schedule_a/?contributor_name={}&sort=-contribution_receipt_date&per_page={lim}",
                    encode_component(q)
                );
                let r = net.get_with(&self.spec.source, &sa_url, "application/json", &headers, self.spec.min_interval).map_err(|e| e.to_string())?;
                if r.status == 403 || r.status == 429 {
                    return Err(format!("OpenFEC returned HTTP {} (add a free api.data.gov key in Settings > Sources for higher limits)", r.status));
                }
                if r.status != 200 {
                    return Err(format!("OpenFEC returned HTTP {}", r.status));
                }
                let v = parse_json(&r, "OpenFEC Schedule A")?;
                let ev = out.add_evidence(RawEvidence::from_http(&format!("OpenFEC Schedule A contributions for {q}"), &r));
                for d in openfec_schedule_a_parse(&v, input, false, lim) {
                    out.results.push(d.evidence(ev));
                }
            }
            EntityKind::Organisation => {
                let c_url = format!("https://api.open.fec.gov/v1/committees/?q={}&per_page=5", encode_component(q));
                let r = net.get_with(&self.spec.source, &c_url, "application/json", &headers, self.spec.min_interval).map_err(|e| e.to_string())?;
                if r.status == 403 || r.status == 429 {
                    return Err(format!("OpenFEC returned HTTP {} (add a free api.data.gov key in Settings > Sources for higher limits)", r.status));
                }
                if r.status != 200 {
                    return Err(format!("OpenFEC committees returned HTTP {}", r.status));
                }
                let v = parse_json(&r, "OpenFEC committees")?;
                let ev = out.add_evidence(RawEvidence::from_http(&format!("OpenFEC committees matching {q}"), &r));
                for d in openfec_committees_parse(&v, input, 5) {
                    out.results.push(d.evidence(ev));
                }

                let sa_url = format!(
                    "https://api.open.fec.gov/v1/schedules/schedule_a/?contributor_employer={}&sort=-contribution_receipt_date&per_page={lim}",
                    encode_component(q)
                );
                if let Ok(r2) = net.get_with(&self.spec.source, &sa_url, "application/json", &headers, self.spec.min_interval) {
                    if r2.status == 200 {
                        if let Ok(v2) = parse_json(&r2, "OpenFEC Schedule A") {
                            let ev2 = out.add_evidence(RawEvidence::from_http(&format!("OpenFEC Schedule A employer donations for {q}"), &r2));
                            for d in openfec_schedule_a_parse(&v2, input, true, lim) {
                                out.results.push(d.evidence(ev2));
                            }
                        }
                    }
                }
            }
            _ => return Err("OpenFEC accepts people, organisations, or FEC committee IDs".into()),
        }

        if out.results.is_empty() {
            out.notes.push(format!("OpenFEC returned no matching political committees or Schedule A disclosures for '{q}'."));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 3. US Senate Lobbying Disclosure Act (LDA — Zero-key, optional token)
// ---------------------------------------------------------------------------

pub struct SenateLda {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl SenateLda {
    pub fn new() -> SenateLda {
        SenateLda {
            spec: spec(
                "senate-lda",
                "US Senate lobbying disclosures (LDA)",
                "Queries official US Senate Lobbying Disclosure Act (LD-1 / LD-2) filings by client organisation or lobbyist name — linking lobbying firms, spending amounts, policy issues, and covered revolving-door government positions.",
                vec![EntityKind::Organisation, EntityKind::Person],
                "Contacts the official US Senate LDA public API (lda.senate.gov), not the target.",
                "senate-lda",
                1500,
                "https://lda.senate.gov/api/",
                Some(Grading::new(Reliability::A, Credibility::ProbablyTrue)),
            ),
            key: Mutex::new(None),
        }
    }
}

impl Default for SenateLda {
    fn default() -> Self {
        Self::new()
    }
}

pub fn senate_lda_filings_parse(v: &Value, input: &RunInput, limit: usize) -> Vec<Draft> {
    let Some(items) = v["results"].as_array() else { return Vec::new() };
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut seen_filings = HashSet::new();
    let mut seen_people = HashSet::new();

    for f in items.iter().take(limit.clamp(1, 15)) {
        let Some(uuid) = non_empty(f, "filing_uuid") else { continue };
        if !seen_filings.insert(uuid.to_string()) {
            continue;
        }
        let ftype = non_empty(f, "filing_type_display").or_else(|| non_empty(f, "filing_type")).unwrap_or("LD-2");
        let year = f["filing_year"].as_u64().map(|y| y.to_string()).unwrap_or_default();
        let period = non_empty(f, "filing_period_display").or_else(|| non_empty(f, "filing_period")).unwrap_or("");
        let posted = non_empty(f, "dt_posted");
        let amount = json_amount(&f["expenses"]).or_else(|| json_amount(&f["income"]));
        let reg_name = non_empty(&f["registrant"], "name");
        let client_name = non_empty(&f["client"], "name");
        let doc_url = non_empty(f, "filing_document_url").and_then(|u| clean_http_url(u, false));

        // Collect issue codes and lobbyist names + revolving-door covered positions.
        let mut issues: Vec<String> = Vec::new();
        let mut lobbyists: Vec<(String, Option<String>)> = Vec::new();
        for act in f["lobbying_activities"].as_array().into_iter().flatten() {
            if let Some(code) = non_empty(act, "general_issue_code_display").or_else(|| non_empty(act, "general_issue_code")) {
                if !issues.iter().any(|x| x == code) && issues.len() < 8 {
                    issues.push(code.to_string());
                }
            }
            for lob_entry in act["lobbyists"].as_array().into_iter().flatten() {
                let lob = &lob_entry["lobbyist"];
                let first = non_empty(lob, "first_name").unwrap_or("");
                let last = non_empty(lob, "last_name").unwrap_or("");
                let full = format!("{first} {last}").trim().to_string();
                if !full.is_empty() {
                    let covered = non_empty(lob_entry, "covered_position").map(str::to_string);
                    lobbyists.push((full, covered));
                }
            }
        }

        let (anchor_for_doc, firm_ref) = match input.kind {
            EntityKind::Organisation => {
                let mut reg_ref = me.clone();
                if let Some(rname) = reg_name {
                    if !rname.eq_ignore_ascii_case(input.value.trim()) {
                        let mut rd = Draft::entity(EntityKind::Organisation, rname)
                            .link("lobbied_on_behalf_of", Direction::Outgoing, me.clone())
                            .prop("source", "US Senate LDA")
                            .prop("lda.filing_uuid", uuid)
                            .quote(&format!(
                                "{rname} lobbied on behalf of {} ({ftype} {year} {period}{})",
                                client_name.unwrap_or(&input.value),
                                amount.map(|a| format!(", ${a:.0}")).unwrap_or_default()
                            ));
                        if !issues.is_empty() {
                            rd = rd.prop("lda.issues", &issues.join(", "));
                        }
                        rd = attach_link_meta(rd, posted, amount);
                        out.push(rd);
                        reg_ref = EntityRef::Key { kind: EntityKind::Organisation, value: EntityKind::Organisation.normalise(rname) };
                    }
                }
                if let Some(cname) = client_name {
                    if !cname.eq_ignore_ascii_case(input.value.trim()) && reg_name.is_some_and(|r| r.eq_ignore_ascii_case(input.value.trim())) {
                        let mut cd = Draft::entity(EntityKind::Organisation, cname)
                            .link("lobbied_on_behalf_of", Direction::Incoming, me.clone())
                            .prop("source", "US Senate LDA")
                            .prop("lda.filing_uuid", uuid)
                            .quote(&format!("{} lobbied on behalf of {cname} ({ftype} {year})", input.value));
                        cd = attach_link_meta(cd, posted, amount);
                        out.push(cd);
                    }
                }
                (me.clone(), reg_ref)
            }
            EntityKind::Person => {
                let target_org = client_name.or(reg_name);
                if let Some(oname) = target_org {
                    let mut od = Draft::entity(EntityKind::Organisation, oname)
                        .link("lobbied_on_behalf_of", Direction::Incoming, me.clone())
                        .prop("source", "US Senate LDA")
                        .prop("lda.filing_uuid", uuid)
                        .quote(&format!("{} lobbied for {oname} ({ftype} {year})", input.value));
                    if !issues.is_empty() {
                        od = od.prop("lda.issues", &issues.join(", "));
                    }
                    od = attach_link_meta(od, posted, amount);
                    out.push(od);
                }
                (me.clone(), me.clone())
            }
            _ => (me.clone(), me.clone()),
        };

        // Emit filing document for timeline & auditability.
        let mut doc = Draft::entity(EntityKind::Document, &format!("Senate LDA {uuid}"))
            .label(&format!(
                "Senate LDA {ftype} ({year} {period}) — {}",
                client_name.or(reg_name).unwrap_or(&input.value)
            ))
            .link("filed_by", Direction::Outgoing, anchor_for_doc)
            .prop("lda.filing_uuid", uuid)
            .prop("lda.filing_type", ftype)
            .prop("source", "US Senate LDA")
            .quote(&format!(
                "Senate LDA {ftype} {year} {period}: {} for {}{}",
                reg_name.unwrap_or("registrant"),
                client_name.unwrap_or("client"),
                amount.map(|a| format!(" (${a:.0})")).unwrap_or_default()
            ));
        if !year.is_empty() {
            doc = doc.prop("lda.filing_year", &year);
        }
        if !issues.is_empty() {
            doc = doc.prop("lda.issues", &issues.join(", "));
        }
        if let Some(a) = amount {
            doc = doc.prop("lda.amount_usd", &format!("{a:.0}"));
        }
        if let Some(u) = doc_url {
            doc = doc.prop("url", &u);
        }
        doc = attach_link_meta(doc, posted, None);
        out.push(doc);

        if input.kind == EntityKind::Organisation {
            for (full, covered) in lobbyists.into_iter().take(6) {
                if !seen_people.insert(full.to_ascii_lowercase()) {
                    continue;
                }
                let mut pd = Draft::entity(EntityKind::Person, &full)
                    .link("lobbyist_for", Direction::Outgoing, firm_ref.clone())
                    .prop("source", "US Senate LDA")
                    .quote(&format!(
                        "Registered lobbyist {full}{}",
                        covered.as_deref().map(|c| format!(" (prior covered position: {c})")).unwrap_or_default()
                    ));
                if let Some(c) = covered {
                    pd = pd.prop("lda.covered_position", &crate::util::shorten(&c, 220));
                }
                out.push(pd);
            }
        }
    }

    out
}

impl Lookup for SenateLda {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = clean_key(keys, "senate_lda");
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let q = input.value.trim();
        if q.len() < 2 {
            return Err("enter an organisation or lobbyist name to search US Senate LDA disclosures".into());
        }
        let lim = result_limit().clamp(1, 15);
        let key = self.key.lock().expect("key lock").clone();
        let auth_val = key.as_deref().map(|k| format!("Token {k}"));
        let fetch = |url: &str| {
            if let Some(auth) = auth_val.as_deref() {
                net.get_with(&self.spec.source, url, "application/json", &[("Authorization", auth)], self.spec.min_interval)
            } else {
                net.get(&self.spec.source, url, "application/json", self.spec.min_interval)
            }
            .map_err(|e| e.to_string())
        };

        let mut out = LookupOutput::default();
        let primary_url = match input.kind {
            EntityKind::Organisation => format!(
                "https://lda.senate.gov/api/v1/filings/?client_name={}&page_size={lim}",
                encode_component(q)
            ),
            EntityKind::Person => format!(
                "https://lda.senate.gov/api/v1/filings/?lobbyist_name={}&page_size={lim}",
                encode_component(q)
            ),
            _ => return Err("US Senate LDA accepts organisations or people".into()),
        };

        let r = fetch(&primary_url)?;
        if r.status == 429 {
            return Err("US Senate LDA rate limit reached (add a free Senate LDA API key in Settings > Sources for higher limits)".into());
        }
        if r.status != 200 {
            return Err(format!("US Senate LDA returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "US Senate LDA")?;
        let ev = out.add_evidence(RawEvidence::from_http(&format!("US Senate LDA filings for {q}"), &r));
        for d in senate_lda_filings_parse(&v, input, lim) {
            out.results.push(d.evidence(ev));
        }

        // If an organisation had no filings as a client, check if it is a lobbying registrant itself.
        if input.kind == EntityKind::Organisation && out.results.is_empty() {
            let reg_url = format!(
                "https://lda.senate.gov/api/v1/filings/?registrant_name={}&page_size={lim}",
                encode_component(q)
            );
            if let Ok(r2) = fetch(&reg_url) {
                if r2.status == 200 {
                    if let Ok(v2) = parse_json(&r2, "US Senate LDA registrant") {
                        let ev2 = out.add_evidence(RawEvidence::from_http(&format!("US Senate LDA registrant filings for {q}"), &r2));
                        for d in senate_lda_filings_parse(&v2, input, lim) {
                            out.results.push(d.evidence(ev2));
                        }
                    }
                }
            }
        }

        if out.results.is_empty() {
            out.notes.push(format!("US Senate LDA returned no lobbying filings matching '{q}'."));
        }
        Ok(out)
    }
}
