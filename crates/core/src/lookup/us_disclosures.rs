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
use super::names::{name_within, number_in_name, own_name, same_organisation, same_person, settle, split_mark, unsettled_note, Found};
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

/// Find the organisation that a search by name is about: the only one in the
/// answer that carries the searched name. Without exactly one, nothing is
/// attached to the item and the organisations become possible matches.
fn propublica_ein_by_name(v: &Value, input: &RunInput, ev: usize, out: &mut LookupOutput) -> Option<String> {
    let q = input.value.trim();
    let orgs: Vec<(&str, String, &Value)> = v["organizations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|org| {
            let ein = ein_from_value(&org["ein"]).or_else(|| ein_from_value(&org["strein"]))?;
            Some((non_empty(org, "name")?, ein, org))
        })
        .collect();
    if orgs.is_empty() {
        out.notes.push(format!("ProPublica Nonprofit Explorer found no US 501(c) organisation matching '{q}'."));
        return None;
    }
    let (candidates, same) = match settle(orgs, |(name, ..)| same_organisation(name, q)) {
        Found::One((_, ein, _)) => return Some(ein),
        Found::Unsettled { candidates, same } => (candidates, same),
    };
    let names: Vec<&str> = candidates.iter().map(|c| c.0).collect();
    let listed = candidates.len().min(result_limit().clamp(1, 5));
    out.notes.push(unsettled_note("ProPublica Nonprofit Explorer", q, same, listed, candidates.len()));
    for (name, ein, org) in candidates.iter().take(listed) {
        let mark = format!("EIN {}", format_ein(ein));
        let mut d = Draft::entity(EntityKind::Organisation, &own_name(name, &mark, &names, same_organisation))
            .link("possible_match", Direction::Incoming, input_ref(input))
            .prop("source", "ProPublica IRS 990")
            .prop("irs990.ein", &format_ein(ein))
            .evidence(ev)
            .quote(&format!("IRS 990 match: {name} ({mark})"));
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
        out.results.push(d);
    }
    None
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
        let ein = if let Some(e) = parse_us_ein(q).or_else(|| number_in_name(q, "EIN ").and_then(parse_us_ein)) {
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
            let Some(e) = propublica_ein_by_name(&v, input, ev, &mut out) else { return Ok(out) };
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
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut seen_ids = HashSet::new();
    let items: Vec<(&str, &str, &Value)> = v["results"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let cid = non_empty(c, "committee_id")?;
            seen_ids.insert(cid).then(|| (cid, non_empty(c, "name").unwrap_or(cid), c))
        })
        .take(limit.clamp(1, 8))
        .collect();
    let names: Vec<&str> = items.iter().map(|i| i.1).collect();

    for (cid, name, c) in items {
        let item = own_name(name, cid, &names, same_organisation);
        // A search by name also finds committees that only sound alike: one is
        // the organisation's when it is registered under that name, or names it
        // as the organisation it is connected to.
        let theirs = input.kind != EntityKind::Organisation
            || same_organisation(name, &input.value)
            || non_empty(c, "affiliated_committee_name").is_some_and(|a| same_organisation(a, &input.value));
        let mut d = Draft::entity(EntityKind::Organisation, &item)
            .link(if theirs { "fec_committee" } else { "possible_match" }, Direction::Incoming, me.clone())
            .prop("fec.committee_id", cid)
            .prop("source", "US OpenFEC")
            .quote(&format!("FEC Committee {cid}: {name}"));
        for (k, pk) in [
            ("committee_type_full", "fec.committee_type"),
            ("designation_full", "fec.designation"),
            ("affiliated_committee_name", "fec.connected_organisation"),
            ("party_full", "fec.party"),
            ("state", "fec.state"),
            ("organization_type_full", "fec.org_type"),
            ("first_file_date", "fec.first_file_date"),
        ] {
            if let Some(s) = non_empty(c, k) {
                d = d.prop(pk, s);
            }
        }
        let comm_ref = EntityRef::Key { kind: EntityKind::Organisation, value: EntityKind::Organisation.normalise(&item) };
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

/// A donor in a Schedule A answer. The FEC gives donors no number, so a name
/// and a place stand for one: two people called "SMITH, JOHN" stay two people.
#[derive(Clone, Copy, PartialEq)]
struct Donor<'a> {
    name: &'a str,
    city: Option<&'a str>,
    state: Option<&'a str>,
}

impl<'a> Donor<'a> {
    fn read(rec: &'a Value) -> Option<Donor<'a>> {
        Some(Donor { name: non_empty(rec, "contributor_name")?, city: non_empty(rec, "contributor_city"), state: non_empty(rec, "contributor_state") })
    }
    fn place(&self) -> String {
        [self.city, self.state].into_iter().flatten().collect::<Vec<_>>().join(", ")
    }
    fn is(&self, other: &Donor) -> bool {
        same_person(self.name, other.name) && self.place() == other.place()
    }
}

/// Itemised contributions, and a note when some of them are not certain to be
/// the searched item's. The search finds names that come close, so a donation
/// is attached to a person only when one donor in the answer has that name, and
/// a donor to an employer only when the filing names that employer.
pub fn openfec_schedule_a_parse(v: &Value, input: &RunInput, mode_by_employer: bool, limit: usize) -> (Vec<Draft>, Option<String>) {
    let rows: Vec<&Value> = v["results"].as_array().into_iter().flatten().take(limit.clamp(1, 20)).collect();
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut seen_edges = HashSet::new();

    let mut donors: Vec<Donor> = Vec::new();
    for donor in rows.iter().filter_map(|r| Donor::read(r)) {
        if !donors.iter().any(|d| d.is(&donor)) {
            donors.push(donor);
        }
    }
    let donor_names: Vec<&str> = donors.iter().map(|d| d.name).collect();
    let donor_item = |d: &Donor| own_name(d.name, &d.place(), &donor_names, same_person);

    let mut employers: Vec<&str> = Vec::new();
    for e in rows.iter().filter_map(|r| non_empty(r, "contributor_employer")) {
        if !employers.iter().any(|x| same_organisation(x, e)) {
            employers.push(e);
        }
    }

    // Whose rows to use: the searched person or employer, or else the closest.
    let mut note = None;
    let mut settled = true;
    if input.kind == EntityKind::Person {
        let (name, place) = split_mark(&input.value);
        match settle(donors.clone(), |d| same_person(d.name, name) && place.is_none_or(|p| d.place() == p)) {
            Found::One(d) => {
                donors = vec![d];
                note = Some("Donations are matched by name: check the donor's place and employer before relying on one.".to_string());
            }
            Found::Unsettled { candidates, same } => {
                note = (!candidates.is_empty()).then(|| unsettled_note("The FEC", name, same, candidates.len(), candidates.len()));
                donors = candidates;
                settled = false;
            }
        }
    } else if mode_by_employer {
        match employers.iter().find(|e| same_organisation(e, &input.value)) {
            Some(e) => employers = vec![e],
            None => {
                note = (!employers.is_empty()).then(|| unsettled_note("The FEC", input.value.trim(), 0, employers.len(), employers.len()));
                settled = false;
            }
        }
    }
    let mut left_out = 0;

    for rec in rows {
        let donor = Donor::read(rec).and_then(|d| donors.iter().find(|x| x.is(&d)));
        let comm_name = non_empty(&rec["committee"], "name").or_else(|| non_empty(rec, "committee_name"));
        let comm_id = non_empty(rec, "committee_id").or_else(|| non_empty(&rec["committee"], "committee_id"));
        let amt = json_amount(&rec["contribution_receipt_amount"]);
        let date = non_empty(rec, "contribution_receipt_date");
        let employer = non_empty(rec, "contributor_employer");
        let occupation = non_empty(rec, "contributor_occupation");

        let sum = amt.map(|a| format!("${a:.0}")).unwrap_or_else(|| "funds".into());
        let on = date.map(|dt| format!(" on {dt}")).unwrap_or_default();
        let gave = |to: &str| match donor {
            Some(d) if !d.place().is_empty() => format!("{} ({}) donated {sum} to {to}{on}", d.name, d.place()),
            Some(d) => format!("{} donated {sum} to {to}{on}", d.name),
            None => format!("{} donated {sum} to {to}{on}", input.value),
        };
        let edge = |who: &str, to: &str| (format!("{who}->{to}").to_ascii_lowercase(), date.unwrap_or("").to_string(), amt.map(|a| a.round() as i64));
        let donor_draft = |d: &Donor, link: &str, direction: Direction, other: EntityRef| {
            let mut p = Draft::entity(EntityKind::Person, &donor_item(d)).link(link, direction, other).prop("source", "US OpenFEC");
            for (key, value) in [("fec.employer", employer), ("fec.occupation", occupation), ("fec.location", Some(d.place().as_str()).filter(|p| !p.is_empty()))] {
                if let Some(value) = value {
                    p = p.prop(key, value);
                }
            }
            p
        };

        match input.kind {
            EntityKind::Person => {
                let Some(cname) = comm_name.or(comm_id) else { continue };
                let Some(d) = donor else {
                    left_out += 1;
                    continue;
                };
                let item = donor_item(d);
                if !seen_edges.insert(edge(&item, cname)) {
                    continue;
                }
                let from = if settled {
                    me.clone()
                } else {
                    out.push(donor_draft(d, "possible_match", Direction::Incoming, me.clone()).quote(&gave(cname)));
                    EntityRef::Key { kind: EntityKind::Person, value: EntityKind::Person.normalise(&item) }
                };
                let mut c = Draft::entity(EntityKind::Organisation, cname).link("donated_to", Direction::Incoming, from).prop("source", "US OpenFEC").quote(&gave(cname));
                if let Some(cid) = comm_id {
                    c = c.prop("fec.committee_id", cid);
                }
                if settled {
                    if let Some(emp) = employer {
                        c = c.prop("fec.contributor_employer", emp);
                    }
                    if let Some(occ) = occupation {
                        c = c.prop("fec.contributor_occupation", occ);
                    }
                }
                out.push(attach_link_meta(c, date, amt));
            }
            EntityKind::ReferenceNumber => {
                let Some(d) = donor else { continue };
                let to = comm_name.unwrap_or(&input.value);
                if !seen_edges.insert(edge(&donor_item(d), to)) {
                    continue;
                }
                out.push(attach_link_meta(donor_draft(d, "donated_to", Direction::Outgoing, me.clone()).quote(&gave(to)), date, amt));
            }
            EntityKind::Organisation if mode_by_employer => {
                let (Some(d), Some(cname)) = (donor, comm_name.or(comm_id)) else { continue };
                let Some(emp) = employer.and_then(|e| employers.iter().find(|x| same_organisation(x, e))) else {
                    left_out += 1;
                    continue;
                };
                let item = donor_item(d);
                if !seen_edges.insert(edge(&item, cname)) {
                    continue;
                }
                let works_for = if settled {
                    me.clone()
                } else {
                    out.push(
                        Draft::entity(EntityKind::Organisation, emp)
                            .link("possible_match", Direction::Incoming, me.clone())
                            .prop("source", "US OpenFEC")
                            .quote(&format!("Employer in an FEC filing: {emp}")),
                    );
                    EntityRef::Key { kind: EntityKind::Organisation, value: EntityKind::Organisation.normalise(emp) }
                };
                out.push(donor_draft(d, "employed_by", Direction::Outgoing, works_for).quote(&format!("{} (employer: {emp}) donated {sum} to {cname}", d.name)));

                let from = EntityRef::Key { kind: EntityKind::Person, value: EntityKind::Person.normalise(&item) };
                let mut c = Draft::entity(EntityKind::Organisation, cname).link("donated_to", Direction::Incoming, from).prop("source", "US OpenFEC").quote(&gave(cname));
                if let Some(cid) = comm_id {
                    c = c.prop("fec.committee_id", cid);
                }
                out.push(attach_link_meta(c, date, amt));
            }
            _ => {}
        }
    }
    if left_out > 0 {
        let who = if input.kind == EntityKind::Person { "by people with other names" } else { "by people with other employers" };
        note = Some(format!("{}{left_out} FEC donations {who} were left out.", note.map(|n| format!("{n} ")).unwrap_or_default()));
    }
    (out, note)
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
                    for d in openfec_schedule_a_parse(&v2, input, false, lim).0 {
                        out.results.push(d.evidence(ev2));
                    }
                }
            }
            EntityKind::Person => {
                let sa_url = format!(
                    "https://api.open.fec.gov/v1/schedules/schedule_a/?contributor_name={}&sort=-contribution_receipt_date&per_page={lim}",
                    encode_component(split_mark(q).0)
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
                let (drafts, note) = openfec_schedule_a_parse(&v, input, false, lim);
                out.results.extend(drafts.into_iter().map(|d| d.evidence(ev)));
                out.notes.extend(note);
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
                            let (drafts, note) = openfec_schedule_a_parse(&v2, input, true, lim);
                            out.results.extend(drafts.into_iter().map(|d| d.evidence(ev2)));
                            out.notes.extend(note);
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

/// One lobbyist named in a filing.
struct LdaLobbyist {
    /// First and last name, as shown on the item.
    name: String,
    /// With middle name and suffix, for telling two people apart.
    full: String,
    covered_position: Option<String>,
}

/// The parts of one LD-1 or LD-2 filing that are used here.
struct LdaFiling<'a> {
    uuid: &'a str,
    form: &'a str,
    year: String,
    period: &'a str,
    posted: Option<&'a str>,
    amount: Option<f64>,
    registrant: Option<&'a str>,
    client: Option<&'a str>,
    url: Option<String>,
    issues: Vec<&'a str>,
    lobbyists: Vec<LdaLobbyist>,
}

impl<'a> LdaFiling<'a> {
    fn read(f: &'a Value) -> Option<LdaFiling<'a>> {
        let mut issues: Vec<&str> = Vec::new();
        let mut lobbyists = Vec::new();
        for act in f["lobbying_activities"].as_array().into_iter().flatten() {
            if let Some(code) = non_empty(act, "general_issue_code_display").or_else(|| non_empty(act, "general_issue_code")) {
                if !issues.contains(&code) && issues.len() < 8 {
                    issues.push(code);
                }
            }
            for entry in act["lobbyists"].as_array().into_iter().flatten() {
                let part = |k: &str| non_empty(&entry["lobbyist"], k);
                let join = |keys: &[&str]| keys.iter().filter_map(|k| part(k)).collect::<Vec<_>>().join(" ");
                let name = join(&["first_name", "last_name"]);
                if !name.is_empty() {
                    let full = join(&["first_name", "middle_name", "last_name", "suffix"]);
                    lobbyists.push(LdaLobbyist { name, full, covered_position: non_empty(entry, "covered_position").map(str::to_string) });
                }
            }
        }
        Some(LdaFiling {
            uuid: non_empty(f, "filing_uuid")?,
            form: non_empty(f, "filing_type_display").or_else(|| non_empty(f, "filing_type")).unwrap_or("LD-2"),
            year: f["filing_year"].as_u64().map(|y| y.to_string()).unwrap_or_default(),
            period: non_empty(f, "filing_period_display").or_else(|| non_empty(f, "filing_period")).unwrap_or(""),
            posted: non_empty(f, "dt_posted"),
            amount: json_amount(&f["expenses"]).or_else(|| json_amount(&f["income"])),
            registrant: non_empty(&f["registrant"], "name"),
            client: non_empty(&f["client"], "name"),
            url: non_empty(f, "filing_document_url").and_then(|u| clean_http_url(u, false)),
            issues,
            lobbyists,
        })
    }

    /// The other side of a `lobbied_on_behalf_of` link, with date and amount.
    fn party(&self, name: &str, direction: Direction, other: EntityRef, quote: &str) -> Draft {
        let mut d = Draft::entity(EntityKind::Organisation, name)
            .link("lobbied_on_behalf_of", direction, other)
            .prop("source", "US Senate LDA")
            .prop("lda.filing_uuid", self.uuid)
            .quote(quote);
        if !self.issues.is_empty() {
            d = d.prop("lda.issues", &self.issues.join(", "));
        }
        attach_link_meta(d, self.posted, self.amount)
    }

    /// The filing itself, for the Timeline and as a record.
    fn document(&self, anchor: EntityRef) -> Draft {
        let LdaFiling { uuid, form, year, period, .. } = self;
        let mut doc = Draft::entity(EntityKind::Document, &format!("Senate LDA {uuid}"))
            .label(&format!("Senate LDA {form} ({year} {period}) — {}", self.client.or(self.registrant).unwrap_or("client")))
            .link("filed_by", Direction::Outgoing, anchor)
            .prop("lda.filing_uuid", uuid)
            .prop("lda.filing_type", form)
            .prop("source", "US Senate LDA")
            .quote(&format!(
                "Senate LDA {form} {year} {period}: {} for {}{}",
                self.registrant.unwrap_or("registrant"),
                self.client.unwrap_or("client"),
                self.amount.map(|a| format!(" (${a:.0})")).unwrap_or_default()
            ));
        if !year.is_empty() {
            doc = doc.prop("lda.filing_year", year);
        }
        if !self.issues.is_empty() {
            doc = doc.prop("lda.issues", &self.issues.join(", "));
        }
        if let Some(a) = self.amount {
            doc = doc.prop("lda.amount_usd", &format!("{a:.0}"));
        }
        if let Some(u) = &self.url {
            doc = doc.prop("url", u);
        }
        attach_link_meta(doc, self.posted, None)
    }

    fn names(&self, organisation: &str) -> bool {
        [self.client, self.registrant].into_iter().flatten().any(|n| same_organisation(n, organisation))
    }
}

/// Lobbying filings, and a note when some of them are not certain to be the
/// searched item's. The register finds every name that contains the searched
/// one ("Hope Foundation" finds "Hope Foundation of Ohio"), so a filing is
/// attached to the item only when it names it exactly.
pub fn senate_lda_filings_parse(v: &Value, input: &RunInput, limit: usize) -> (Vec<Draft>, Option<String>) {
    let mut seen = HashSet::new();
    let filings: Vec<LdaFiling> = v["results"]
        .as_array()
        .into_iter()
        .flatten()
        .take(limit.clamp(1, 15))
        .filter_map(LdaFiling::read)
        .filter(|f| seen.insert(f.uuid))
        .collect();
    match input.kind {
        EntityKind::Person => lda_person_drafts(&filings, input),
        _ => lda_organisation_drafts(&filings, input),
    }
}

fn lda_organisation_drafts(filings: &[LdaFiling], input: &RunInput) -> (Vec<Draft>, Option<String>) {
    let me = input_ref(input);
    let searched = input.value.trim();
    let mut out = Vec::new();
    let mut seen_people = HashSet::new();
    let settled = filings.iter().any(|f| f.names(searched));
    let mut clients: Vec<&str> = Vec::new();
    let mut left_out = 0;

    for f in filings {
        let org_ref = |name: &str| EntityRef::Key { kind: EntityKind::Organisation, value: EntityKind::Organisation.normalise(name) };
        let (form, year) = (f.form, &f.year);
        let is_me = |name: Option<&str>| name.is_some_and(|n| same_organisation(n, searched));

        // The filing's client is the item, or gets an item of its own.
        let anchor = if f.names(searched) {
            me.clone()
        } else if settled {
            left_out += 1;
            continue;
        } else {
            let Some(client) = f.client.or(f.registrant) else { continue };
            if !clients.iter().any(|c| same_organisation(c, client)) {
                clients.push(client);
                out.push(
                    Draft::entity(EntityKind::Organisation, client)
                        .link("possible_match", Direction::Incoming, me.clone())
                        .prop("source", "US Senate LDA")
                        .quote(&format!("US Senate LDA client: {client}")),
                );
            }
            org_ref(client)
        };

        let mut firm = anchor.clone();
        if let Some(registrant) = f.registrant.filter(|r| !is_me(Some(r)) && !f.client.is_some_and(|c| same_organisation(c, r))) {
            let client = f.client.unwrap_or(searched);
            let sum = f.amount.map(|a| format!(", ${a:.0}")).unwrap_or_default();
            out.push(f.party(
                registrant,
                Direction::Outgoing,
                anchor.clone(),
                &format!("{registrant} lobbied on behalf of {client} ({form} {year} {}{sum})", f.period),
            ));
            firm = org_ref(registrant);
        } else if let Some(client) = f.client.filter(|c| is_me(f.registrant) && !is_me(Some(c))) {
            out.push(f.party(client, Direction::Incoming, me.clone(), &format!("{searched} lobbied on behalf of {client} ({form} {year})")));
        }
        out.push(f.document(anchor));

        for person in f.lobbyists.iter().take(6) {
            if !seen_people.insert(person.name.to_ascii_lowercase()) {
                continue;
            }
            let covered = person.covered_position.as_deref();
            let mut d = Draft::entity(EntityKind::Person, &person.name)
                .link("lobbyist_for", Direction::Outgoing, firm.clone())
                .prop("source", "US Senate LDA")
                .quote(&format!("Registered lobbyist {}{}", person.name, covered.map(|c| format!(" (prior covered position: {c})")).unwrap_or_default()));
            if let Some(c) = covered {
                d = d.prop("lda.covered_position", &crate::util::shorten(c, 220));
            }
            out.push(d);
        }
    }
    let note = if left_out > 0 {
        Some(format!("{left_out} lobbying filings for clients with other names were left out."))
    } else {
        (!clients.is_empty()).then(|| unsettled_note("The US Senate lobbying register", searched, 0, clients.len(), clients.len()))
    };
    (out, note)
}

fn lda_person_drafts(filings: &[LdaFiling], input: &RunInput) -> (Vec<Draft>, Option<String>) {
    let me = input_ref(input);
    let (searched, firm) = split_mark(&input.value);
    let mut out = Vec::new();

    // The lobbyists the search can be about. The firm tells two people of one
    // name apart.
    let mut people: Vec<(&str, &str)> = Vec::new();
    for f in filings {
        for person in f.lobbyists.iter().filter(|p| name_within(searched, &p.full)) {
            let who = (person.full.as_str(), f.registrant.unwrap_or(""));
            if !people.iter().any(|p| same_person(p.0, who.0) && p.1 == who.1) {
                people.push(who);
            }
        }
    }
    let (people, note, settled) = match settle(people, |p| same_person(p.0, searched) && firm.is_none_or(|x| x == p.1)) {
        Found::One(p) => (vec![p], None, true),
        Found::Unsettled { candidates, same } => {
            let n = candidates.len();
            (candidates, Some(unsettled_note("The US Senate lobbying register", searched, same, n, n)), false)
        }
    };
    let names: Vec<&str> = people.iter().map(|p| p.0).collect();

    let mut used = 0;
    for f in filings {
        let mut named = false;
        for (name, registrant) in &people {
            if f.registrant.unwrap_or("") != *registrant || !f.lobbyists.iter().any(|l| same_person(&l.full, name)) {
                continue;
            }
            named = true;
            let person = if settled {
                me.clone()
            } else {
                let item = own_name(name, registrant, &names, same_person);
                out.push(
                    Draft::entity(EntityKind::Person, &item)
                        .link("possible_match", Direction::Incoming, me.clone())
                        .prop("source", "US Senate LDA")
                        .prop("lda.firm", registrant)
                        .quote(&format!("Registered lobbyist {name} ({registrant})")),
                );
                EntityRef::Key { kind: EntityKind::Person, value: EntityKind::Person.normalise(&item) }
            };
            if let Some(org) = f.client.or(f.registrant) {
                out.push(f.party(org, Direction::Incoming, person.clone(), &format!("{name} lobbied for {org} ({} {})", f.form, f.year)));
            }
            out.push(f.document(person));
        }
        used += usize::from(named);
    }
    let left_out = filings.len() - used;
    let note = match (note, left_out) {
        (note, 0) => note,
        (note, n) => Some(format!("{}{n} lobbying filings that do not name this person were left out.", note.map(|x| format!("{x} ")).unwrap_or_default())),
    };
    (out, note)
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
                encode_component(split_mark(q).0)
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
        let mut answer = (v, ev);

        // An organisation that is nobody's client here may be a lobbying firm itself.
        let names_it = |v: &Value| v["results"].as_array().into_iter().flatten().filter_map(LdaFiling::read).any(|f| f.names(q));
        if input.kind == EntityKind::Organisation && !names_it(&answer.0) {
            let reg_url = format!(
                "https://lda.senate.gov/api/v1/filings/?registrant_name={}&page_size={lim}",
                encode_component(q)
            );
            if let Ok(r2) = fetch(&reg_url) {
                if r2.status == 200 {
                    if let Ok(v2) = parse_json(&r2, "US Senate LDA registrant") {
                        let ev2 = out.add_evidence(RawEvidence::from_http(&format!("US Senate LDA registrant filings for {q}"), &r2));
                        let nothing_yet = answer.0["results"].as_array().is_none_or(|a| a.is_empty());
                        if nothing_yet || names_it(&v2) {
                            answer = (v2, ev2);
                        }
                    }
                }
            }
        }
        let (drafts, note) = senate_lda_filings_parse(&answer.0, input, lim);
        out.results.extend(drafts.into_iter().map(|d| d.evidence(answer.1)));
        out.notes.extend(note);

        if out.results.is_empty() {
            out.notes.push(format!("US Senate LDA returned no lobbying filings matching '{q}'."));
        }
        Ok(out)
    }
}
