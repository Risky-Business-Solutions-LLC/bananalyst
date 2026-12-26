//! Corporate and financial zero-key passive lookups:
//!
//! * **SEC EDGAR** (`data.sec.gov`, `efts.sec.gov`): US public company
//!   registrations, CIK, EIN, SIC industry, former names, addresses and recent
//!   filings. Uses a declared project User-Agent per SEC Fair Access policy.
//! * **EU VIES REST API** (`ec.europa.eu/taxation_customs/vies/rest-api`):
//!   EU VAT number validation, registered company name and address.
//! * **OpenFIGI v3** (`api.openfigi.com/v3/mapping`): Security ISIN to issuer,
//!   ticker, FIGI, market sector and exchange codes.

use std::time::Duration;

use serde_json::{json, Value};

use super::names::{number_in_name, own_name, same_organisation, settle, unsettled_note, Found};
use super::{input_ref, parse_json, result_limit, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::extract;
use crate::model::*;
use crate::net::{encode_component, Net};

/// Declared project User-Agent required by SEC EDGAR Fair Access policy
/// (no personal user details).
pub const SEC_USER_AGENT: &str = concat!("Bananalyst/", env!("CARGO_PKG_VERSION"), " (open-source OSINT workbench; security@bananalyst.org)");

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

fn non_empty_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    let s = v[key].as_str()?.trim();
    if s.is_empty() || s == "---" || s == "000000000" { None } else { Some(s) }
}

// ---------------------------------------------------------------------------
// 1. US SEC EDGAR (Organisation & CompanyNumber CIK)
// ---------------------------------------------------------------------------

pub struct SecEdgar {
    spec: LookupSpec,
}

impl SecEdgar {
    pub fn new() -> SecEdgar {
        SecEdgar {
            spec: spec(
                "sec-edgar",
                "US SEC EDGAR filings",
                "US SEC corporate registry and recent filings by company name or CIK number (CIK, EIN, SIC industry, former names, addresses and 10-K/10-Q/8-K filings).",
                vec![EntityKind::Organisation, EntityKind::CompanyNumber],
                "Contacts the US SEC EDGAR public API (data.sec.gov / efts.sec.gov), not the target.",
                "sec-edgar",
                500,
                "https://www.sec.gov/search-filings/edgar-application-programming-interfaces",
                Some(Grading::new(Reliability::A, Credibility::ProbablyTrue)),
            ),
        }
    }
}

impl Default for SecEdgar {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract a zero-padded 10-digit SEC CIK if `raw` looks like a CIK
/// (digits only, or `CIK` prefix + digits).
pub fn parse_sec_cik(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_uppercase();
    let digits = s.strip_prefix("CIK").unwrap_or(&s).trim();
    if !digits.is_empty() && digits.len() <= 10 && digits.chars().all(|c| c.is_ascii_digit()) {
        Some(format!("{digits:0>10}"))
    } else {
        None
    }
}

/// Every distinct filer in an EFTS search response, as (10-digit CIK, display
/// name). One filing can have several filers.
pub fn sec_efts_ciks(v: &Value) -> Vec<(String, String)> {
    let mut seen: Vec<(String, String)> = Vec::new();
    for hit in v["hits"]["hits"].as_array().into_iter().flatten() {
        let src = &hit["_source"];
        for (i, cik_raw) in src["ciks"].as_array().into_iter().flatten().enumerate() {
            let Some(cik) = cik_raw.as_str().and_then(parse_sec_cik) else { continue };
            if seen.iter().any(|(c, _)| c == &cik) {
                continue;
            }
            let name = src["display_names"][i].as_str().unwrap_or(&cik).to_string();
            seen.push((cik, name));
        }
    }
    seen
}

/// The company's own name in an EDGAR display name: "Apple Inc." for
/// "Apple Inc.  (AAPL)  (CIK 0000320193)", and "BANK OF AMERICA CORP" for
/// "BANK OF AMERICA CORP /DE/  (BAC)  (CIK 0000070858)".
pub fn sec_filer_name(display: &str) -> &str {
    let s = display.split("(CIK ").next().unwrap_or(display);
    let s = s.split("  (").next().unwrap_or(s).trim().trim_end_matches(['/', '\\']);
    match s.rsplit_once(['/', '\\']) {
        Some((name, state)) if state.len() <= 3 && state.bytes().all(|b| b.is_ascii_uppercase()) => name.trim_end(),
        _ => s.trim_end(),
    }
}

/// The CIK an item stands for: its own value, or the one added to its name.
fn cik_of(value: &str) -> Option<String> {
    parse_sec_cik(value).or_else(|| number_in_name(value, "CIK ").and_then(parse_sec_cik))
}

/// Find the filer that a full-text search by name is about: the only one that
/// carries the searched name. The search also returns companies whose filings
/// just mention it, so without exactly one such filer nothing is attached to
/// the item, and the filers become possible matches.
fn sec_filer_by_name(v: &Value, input: &RunInput, ev: usize, out: &mut LookupOutput) -> Option<String> {
    let filers = sec_efts_ciks(v);
    if filers.is_empty() {
        out.notes.push(format!("SEC EDGAR found no US public filer matching '{}'.", input.value));
        return None;
    }
    let (candidates, same) = match settle(filers, |(_, display)| same_organisation(sec_filer_name(display), &input.value)) {
        Found::One((cik, _)) => return Some(cik),
        Found::Unsettled { candidates, same } => (candidates, same),
    };
    let names: Vec<&str> = candidates.iter().map(|(_, display)| sec_filer_name(display)).collect();
    let listed = candidates.len().min(6);
    out.notes.push(unsettled_note("SEC EDGAR", input.value.trim(), same, listed, candidates.len()));
    for (cik, display) in candidates.iter().take(listed) {
        out.results.push(
            Draft::entity(EntityKind::Organisation, &own_name(sec_filer_name(display), &format!("CIK {cik}"), &names, same_organisation))
                .prop("sec.cik", cik)
                .prop("source", "SEC EDGAR")
                .link("possible_match", Direction::Incoming, input_ref(input))
                .evidence(ev)
                .quote(&format!("SEC EDGAR match: {display}")),
        );
    }
    None
}

fn format_sec_address(addr: &Value) -> Option<String> {
    if !addr.is_object() {
        return None;
    }
    let parts: Vec<&str> = ["street1", "street2", "city", "stateOrCountry", "zipCode", "country"]
        .into_iter()
        .filter_map(|k| non_empty_str(addr, k))
        .collect();
    (!parts.is_empty()).then(|| parts.join(", "))
}

pub fn sec_submission_parse(v: &Value, input: &RunInput, limit: usize) -> Vec<Draft> {
    let Some(name) = non_empty_str(v, "name") else { return Vec::new() };
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = vec![("source".to_string(), "SEC EDGAR".to_string())];
    let cik = non_empty_str(v, "cik").map(|c| format!("{c:0>10}"));
    if let Some(c) = &cik {
        props.push(("sec.cik".into(), c.clone()));
    }
    for (k, pk) in [
        ("entityType", "sec.entity_type"),
        ("sic", "sec.sic"),
        ("sicDescription", "sec.sic_description"),
        ("category", "sec.filer_category"),
        ("stateOfIncorporation", "sec.state_of_incorporation"),
        ("fiscalYearEnd", "sec.fiscal_year_end"),
        ("ein", "sec.ein"),
        ("lei", "lei"),
        ("phone", "sec.phone"),
    ] {
        if let Some(val) = non_empty_str(v, k) {
            props.push((pk.to_string(), val.to_string()));
        }
    }
    let tickers: Vec<&str> = v["tickers"].as_array().into_iter().flatten().filter_map(Value::as_str).filter(|s| !s.is_empty()).collect();
    if !tickers.is_empty() {
        props.push(("sec.tickers".into(), tickers.join(", ")));
    }
    let exchanges: Vec<&str> = v["exchanges"].as_array().into_iter().flatten().filter_map(Value::as_str).filter(|s| !s.is_empty()).collect();
    if !exchanges.is_empty() {
        props.push(("sec.exchanges".into(), exchanges.join(", ")));
    }
    let former: Vec<&str> = v["formerNames"].as_array().into_iter().flatten().filter_map(|f| non_empty_str(f, "name")).collect();
    if !former.is_empty() {
        props.push(("sec.former_names".into(), former.join("; ")));
    }

    let org_ref = if input.kind == EntityKind::CompanyNumber {
        let mut org = Draft::entity(EntityKind::Organisation, name)
            .link("registered_number_of", Direction::Incoming, me.clone())
            .quote(&format!("SEC CIK {}: {name}", cik.as_deref().unwrap_or("")));
        for (k, val) in &props {
            org = org.prop(k, val);
        }
        out.push(org);
        out.push(Draft::properties(me.clone(), props));
        EntityRef::Key { kind: EntityKind::Organisation, value: EntityKind::Organisation.normalise(name) }
    } else {
        out.push(Draft::properties(me.clone(), props).quote(&format!("SEC EDGAR: {name}")));
        if let Some(c) = &cik {
            out.push(
                Draft::entity(EntityKind::CompanyNumber, &format!("CIK{c}"))
                    .label(&format!("SEC CIK {c}"))
                    .link("has_company_number", Direction::Incoming, me.clone())
                    .prop("registry", "US SEC EDGAR")
                    .prop("source", "SEC EDGAR"),
            );
        }
        me.clone()
    };

    if let Some(ein) = non_empty_str(v, "ein") {
        out.push(
            Draft::entity(EntityKind::TaxId, ein)
                .label(&format!("US EIN {ein}"))
                .link("has_tax_id", Direction::Incoming, org_ref.clone())
                .prop("tax_id.scheme", "US EIN")
                .prop("source", "SEC EDGAR")
                .quote(&format!("EIN {ein} for {name}")),
        );
    }
    if let Some(lei) = non_empty_str(v, "lei") {
        if crate::detect::lei_valid(lei) {
            out.push(Draft::entity(EntityKind::Lei, lei).link("has_lei", Direction::Incoming, org_ref.clone()).prop("source", "SEC EDGAR"));
        }
    }
    if let Some(phone) = non_empty_str(v, "phone") {
        let digits: String = phone.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() == 10 {
            out.push(
                Draft::entity(EntityKind::PhoneNumber, &format!("+1{digits}"))
                    .link(rel::CONTACT_PHONE, Direction::Incoming, org_ref.clone())
                    .prop("source", "SEC EDGAR"),
            );
        }
    }
    let mut seen_addr = Vec::new();
    for (kind_key, label) in [("business", "business address"), ("mailing", "mailing address")] {
        if let Some(addr) = format_sec_address(&v["addresses"][kind_key]) {
            if !seen_addr.contains(&addr) {
                seen_addr.push(addr.clone());
                out.push(
                    Draft::entity(EntityKind::Location, &addr)
                        .link("located_at", Direction::Incoming, org_ref.clone())
                        .prop("address.type", label)
                        .prop("source", "SEC EDGAR")
                        .quote(&format!("{name} {label}: {addr}")),
                );
            }
        }
    }

    // Recent SEC filings (Document entities with occurred_at for Timeline).
    // Include the newest filings AND ensure key governance/investment forms
    // (10-K, DEF 14A, 13F-HR, D, N-PX) are surfaced even when buried under Form 4s.
    let rec = &v["filings"]["recent"];
    let forms = rec["form"].as_array();
    let dates = rec["filingDate"].as_array();
    let accs = rec["accessionNumber"].as_array();
    let docs = rec["primaryDocument"].as_array();
    if let (Some(forms), Some(dates), Some(accs)) = (forms, dates, accs) {
        let max_filings = limit.clamp(1, 10);
        let cik_num = cik.as_deref().unwrap_or("0").trim_start_matches('0');
        let total = forms.len().min(dates.len()).min(accs.len());
        let mut selected_indices: Vec<usize> = (0..total.min(max_filings)).collect();
        // Surface at least the latest filing of each key governance/holdings form if missed above.
        for wanted in ["DEF 14A", "13F-HR", "D", "N-PX", "10-K"] {
            if let Some(idx) = (0..total).find(|&i| {
                forms[i]
                    .as_str()
                    .is_some_and(|f| f.eq_ignore_ascii_case(wanted) || f.eq_ignore_ascii_case(&format!("{wanted}/A")))
            }) {
                if !selected_indices.contains(&idx) {
                    selected_indices.push(idx);
                }
            }
        }
        for i in selected_indices {
            let (Some(form), Some(date), Some(acc)) = (forms[i].as_str(), dates[i].as_str(), accs[i].as_str()) else { continue };
            let primary = docs.and_then(|d| d.get(i)).and_then(|x| x.as_str()).unwrap_or("");
            let filing_url = sec_archive_url(cik_num, acc, primary, cik.as_deref().unwrap_or(""), form);
            let mut d = Draft::entity(EntityKind::Document, &format!("SEC {form} ({acc})"))
                .label(&format!("SEC Form {form} ({date})"))
                .prop("sec.form", form)
                .prop("sec.filing_date", date)
                .prop("sec.accession_number", acc)
                .prop("url", &filing_url)
                .prop("source", "SEC EDGAR")
                .link("filed_by", Direction::Outgoing, org_ref.clone())
                .quote(&format!("{name} filed Form {form} on {date} ({acc})"));
            if date.len() == 10 {
                if let ProposedItem::Entity { links, .. } = &mut d.item {
                    if let Some(l) = links.last_mut() {
                        l.properties.push(("occurred_at".into(), format!("{date}T00:00:00Z")));
                    }
                }
            }
            out.push(d);
        }
    }
    out
}

fn sec_archive_url(cik_num: &str, acc: &str, primary: &str, cik_padded: &str, form: &str) -> String {
    let acc_nodash = acc.replace('-', "");
    let safe_doc = !primary.is_empty()
        && !primary.starts_with('/')
        && !primary.contains("..")
        && primary.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_'));
    let safe_acc = !acc_nodash.is_empty() && acc_nodash.chars().all(|c| c.is_ascii_alphanumeric());
    let safe_cik = !cik_num.is_empty() && cik_num.chars().all(|c| c.is_ascii_digit());
    if safe_doc && safe_acc && safe_cik {
        format!("https://www.sec.gov/Archives/edgar/data/{cik_num}/{acc_nodash}/{primary}")
    } else {
        format!(
            "https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={}&type={}",
            encode_component(cik_padded),
            encode_component(form)
        )
    }
}

impl Lookup for SecEdgar {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let mut out = LookupOutput::default();
        let headers = [("User-Agent", SEC_USER_AGENT)];
        let cik = if let Some(c) = cik_of(&input.value) {
            c
        } else {
            let q = format!("\"{}\"", input.value.trim());
            let search_url = format!(
                "https://efts.sec.gov/LATEST/search-index?q={}&forms=10-K,10-Q,20-F,8-K,DEF%2014A,13F-HR,D,N-PX",
                encode_component(&q)
            );
            let r = net.get_with(&self.spec.source, &search_url, "application/json", &headers, self.spec.min_interval).map_err(|e| e.to_string())?;
            let ev_search = out.add_evidence(RawEvidence::from_http(&format!("SEC EDGAR search for {}", input.value), &r));
            if r.status != 200 {
                return Err(format!("SEC EDGAR search returned HTTP {}", r.status));
            }
            let v = parse_json(&r, "SEC EDGAR search")?;
            let Some(cik) = sec_filer_by_name(&v, input, ev_search, &mut out) else { return Ok(out) };
            cik
        };

        let sub_url = format!("https://data.sec.gov/submissions/CIK{cik}.json");
        let r = net.get_with(&self.spec.source, &sub_url, "application/json", &headers, self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status == 404 {
            out.notes.push(format!("SEC EDGAR has no submission record for CIK {cik}."));
            return Ok(out);
        }
        if r.status != 200 {
            return Err(format!("SEC EDGAR submissions returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "SEC EDGAR")?;
        let ev = out.add_evidence(RawEvidence::from_http(&format!("SEC EDGAR submissions for CIK {cik}"), &r));
        for d in sec_submission_parse(&v, input, result_limit()) {
            out.results.push(d.evidence(ev));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 2. EU VIES VAT Validation (TaxId)
// ---------------------------------------------------------------------------

pub struct EuVies {
    spec: LookupSpec,
}

impl EuVies {
    pub fn new() -> EuVies {
        EuVies {
            spec: spec(
                "eu-vies",
                "EU VAT validation (VIES)",
                "Validates an EU VAT number via the European Commission VIES service and retrieves the registered company name and address when disclosed by the member state.",
                vec![EntityKind::TaxId],
                "Contacts the European Commission VIES public REST API, not the target.",
                "eu-vies",
                1500,
                "https://ec.europa.eu/taxation_customs/vies/",
                Some(Grading::new(Reliability::A, Credibility::ProbablyTrue)),
            ),
        }
    }
}

impl Default for EuVies {
    fn default() -> Self {
        Self::new()
    }
}

const EU_VAT_STATES: &[&str] = &[
    "AT", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "EL", "ES", "FI", "FR", "HR", "HU", "IE", "IT", "LT", "LU", "LV", "MT", "NL", "PL", "PT", "RO", "SE", "SI", "SK", "XI",
];

/// Split an EU VAT number like `IE6388047V` or `GR123456789` into `(member_state, number)`.
pub fn parse_eu_vat(raw: &str) -> Option<(String, String)> {
    let clean: String = raw.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase();
    if clean.len() < 4 {
        return None;
    }
    let cc = match &clean[..2] {
        "GR" => "EL",
        other => other,
    };
    if !EU_VAT_STATES.contains(&cc) {
        return None;
    }
    let num = &clean[2..];
    if num.len() < 2 || num.len() > 15 {
        return None;
    }
    Some((cc.to_string(), num.to_string()))
}

pub fn eu_vies_parse(v: &Value, input: &RunInput, member_state: &str) -> Vec<Draft> {
    let me = input_ref(input);
    let mut out = Vec::new();
    let valid = v["isValid"].as_bool().unwrap_or(false);
    let mut props = vec![
        ("vies.member_state".into(), member_state.to_string()),
        ("vies.valid".into(), if valid { "valid".into() } else { "invalid".into() }),
    ];
    for (k, pk) in [
        ("userError", "vies.status"),
        ("requestDate", "vies.checked_at"),
        ("vatNumber", "vies.vat_number"),
        ("name", "vies.company_name"),
        ("address", "vies.address"),
    ] {
        if let Some(val) = non_empty_str(v, k) {
            props.push((pk.to_string(), val.replace('\n', ", ")));
        }
    }
    let name = non_empty_str(v, "name");
    let address = non_empty_str(v, "address").map(|a| a.replace('\n', ", "));
    let quote = format!(
        "EU VIES {member_state}: {}{}",
        if valid { "VALID" } else { "INVALID" },
        name.map(|n| format!(" — {n}")).unwrap_or_default()
    );
    out.push(Draft::properties(me.clone(), props).quote(&quote));
    if valid {
        let org_ref = if let Some(n) = name {
            out.push(
                Draft::entity(EntityKind::Organisation, n)
                    .link("has_tax_id", Direction::Outgoing, me.clone())
                    .prop("source", "EU VIES")
                    .quote(&format!("EU VIES registered name: {n}")),
            );
            EntityRef::Key { kind: EntityKind::Organisation, value: EntityKind::Organisation.normalise(n) }
        } else {
            me
        };
        if let Some(addr) = address {
            out.push(
                Draft::entity(EntityKind::Location, &addr)
                    .link("located_at", Direction::Incoming, org_ref)
                    .prop("source", "EU VIES")
                    .quote(&format!("EU VIES address: {addr}")),
            );
        }
    }
    out
}

impl Lookup for EuVies {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let Some((cc, num)) = parse_eu_vat(&input.value) else {
            return Err("EU VIES requires an EU VAT number starting with a 2-letter EU member-state code (e.g. IE6388047V, DE122268496)".into());
        };
        let url = format!("https://ec.europa.eu/taxation_customs/vies/rest-api/ms/{}/vat/{}", encode_component(&cc), encode_component(&num));
        let r = net.get(&self.spec.source, &url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status != 200 {
            return Err(format!("EU VIES returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "EU VIES")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("EU VIES check for {cc}{num}"), &r));
        for d in eu_vies_parse(&v, input, &cc) {
            out.results.push(d.evidence(ev));
        }
        if v["isValid"].as_bool() == Some(true) && non_empty_str(&v, "name").is_none() {
            out.notes.push(format!("VAT number is valid, but member state {cc} does not publicly disclose company name/address via VIES."));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 3. OpenFIGI v3 (Security ISIN)
// ---------------------------------------------------------------------------

pub struct OpenFigi {
    spec: LookupSpec,
}

impl OpenFigi {
    pub fn new() -> OpenFigi {
        OpenFigi {
            spec: spec(
                "openfigi",
                "Security ISIN (OpenFIGI)",
                "Resolves an ISIN security identifier to issuer name, ticker symbol, FIGI, market sector, security type and listing exchanges via OpenFIGI.",
                vec![EntityKind::Security],
                "Contacts the public OpenFIGI API (Bloomberg open standard), not the target.",
                "openfigi",
                2500,
                "https://www.openfigi.com/api",
                Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            ),
        }
    }
}

impl Default for OpenFigi {
    fn default() -> Self {
        Self::new()
    }
}

pub fn openfigi_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let Some(first_job) = v.as_array().and_then(|a| a.first()) else { return Vec::new() };
    let Some(items) = first_job["data"].as_array() else { return Vec::new() };
    let Some(primary) = items.first() else { return Vec::new() };
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = Vec::new();
    for (k, pk) in [
        ("name", "security.name"),
        ("ticker", "security.ticker"),
        ("figi", "security.figi"),
        ("compositeFIGI", "security.composite_figi"),
        ("shareClassFIGI", "security.share_class_figi"),
        ("securityType", "security.type"),
        ("marketSector", "security.market_sector"),
        ("securityDescription", "security.description"),
    ] {
        if let Some(val) = non_empty_str(primary, k) {
            props.push((pk.to_string(), val.to_string()));
        }
    }
    let mut exchanges: Vec<String> = Vec::new();
    for item in items.iter().take(25) {
        if let Some(ex) = non_empty_str(item, "exchCode") {
            if !exchanges.iter().any(|e| e == ex) {
                exchanges.push(ex.to_string());
            }
        }
    }
    if !exchanges.is_empty() {
        props.push(("security.exchanges".into(), exchanges.join(", ")));
    }
    let name = non_empty_str(primary, "name");
    let ticker = non_empty_str(primary, "ticker").unwrap_or("");
    if !props.is_empty() {
        out.push(
            Draft::properties(me.clone(), props)
                .quote(&format!("ISIN {} -> {} ({ticker})", input.value, name.unwrap_or("unknown"))),
        );
    }
    if let Some(issuer) = name {
        out.push(
            Draft::entity(EntityKind::Organisation, issuer)
                .link("issued_security", Direction::Outgoing, me)
                .prop("source", "OpenFIGI")
                .quote(&format!("{issuer} ({ticker}) mapped from ISIN {}", input.value)),
        );
    }
    out
}

impl Lookup for OpenFigi {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let isin: String = input.value.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase();
        if !extract::isin_valid(&isin) {
            return Err("OpenFIGI ISIN lookup requires a valid 12-character ISIN (ISO 6166)".into());
        }
        let body = json!([{"idType": "ID_ISIN", "idValue": isin}]).to_string();
        let r = net.post_with(&self.spec.source, "https://api.openfigi.com/v3/mapping", "application/json", &[], body.as_bytes(), self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status != 200 {
            return Err(format!("OpenFIGI returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "OpenFIGI")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("OpenFIGI mapping for {isin}"), &r));
        for d in openfigi_parse(&v, input) {
            out.results.push(d.evidence(ev));
        }
        if out.results.is_empty() {
            let warn = v.as_array().and_then(|a| a.first()).and_then(|j| j["warning"].as_str()).unwrap_or("no mapping found");
            out.notes.push(format!("OpenFIGI: {warn}."));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 4. US SEC EDGAR Governance & Holdings (Form D, 13F-HR, DEF 14A, N-PX)
// ---------------------------------------------------------------------------

pub struct SecEdgarFilings {
    spec: LookupSpec,
}

impl SecEdgarFilings {
    pub fn new() -> SecEdgarFilings {
        SecEdgarFilings {
            spec: spec(
                "sec-edgar-filings",
                "US SEC Form D / 13F / DEF 14A / N-PX",
                "Fetches SEC EDGAR governance, private placement and institutional holdings filings (Form D officers/rounds, 13F-HR equity positions, DEF 14A proxy statements, and Form N-PX mutual-fund proxy votes) by company/fund name or CIK.",
                vec![EntityKind::Organisation, EntityKind::CompanyNumber],
                "Contacts the US SEC EDGAR public API (data.sec.gov / efts.sec.gov / www.sec.gov/Archives), not the target.",
                "sec-edgar-filings",
                600,
                "https://www.sec.gov/search-filings/edgar-application-programming-interfaces",
                Some(Grading::new(Reliability::A, Credibility::ProbablyTrue)),
            ),
        }
    }
}

impl Default for SecEdgarFilings {
    fn default() -> Self {
        Self::new()
    }
}

/// Minimal namespace-tolerant XML block extractor (matches `<tag>`, `<ns:tag>`,
/// `<tag attr="...">` up to `</tag>` or `</ns:tag>`). Pure Rust, zero deps.
fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
}

fn xml_tag_blocks<'a>(xml: &'a str, local_tag: &str) -> Vec<&'a str> {
    let mut blocks = Vec::new();
    let bytes = xml.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        let Some(lt_rel) = xml[pos..].find('<') else { break };
        let open_start = pos + lt_rel;
        let Some(gt_rel) = xml[open_start..].find('>') else { break };
        let open_end = open_start + gt_rel;
        let tag_inner = xml[open_start + 1..open_end].trim();
        pos = open_end + 1;
        if tag_inner.is_empty() || tag_inner.starts_with('/') || tag_inner.starts_with('!') || tag_inner.starts_with('?') || tag_inner.ends_with('/') {
            continue;
        }
        let raw_name = tag_inner.split_whitespace().next().unwrap_or("");
        let name_local = raw_name.rsplit_once(':').map(|(_, n)| n).unwrap_or(raw_name);
        if !name_local.eq_ignore_ascii_case(local_tag) {
            continue;
        }
        // Scan forward for matching closing tag with same local name.
        let mut scan = pos;
        while scan < bytes.len() {
            let Some(clt_rel) = xml[scan..].find("</") else {
                break;
            };
            let close_start = scan + clt_rel;
            let Some(cgt_rel) = xml[close_start..].find('>') else {
                break;
            };
            let close_end = close_start + cgt_rel;
            let close_raw = xml[close_start + 2..close_end].trim();
            let close_local = close_raw.rsplit_once(':').map(|(_, n)| n).unwrap_or(close_raw);
            if close_local.eq_ignore_ascii_case(local_tag) {
                blocks.push(&xml[pos..close_start]);
                pos = close_end + 1;
                break;
            }
            scan = close_end + 1;
        }
    }
    blocks
}

fn xml_first_text(xml: &str, local_tag: &str) -> Option<String> {
    let block = xml_tag_blocks(xml, local_tag).into_iter().next()?;
    let trimmed = block.trim();
    if trimmed.is_empty() || trimmed.contains('<') {
        None
    } else {
        Some(xml_unescape(trimmed))
    }
}

fn xml_all_texts(xml: &str, local_tag: &str) -> Vec<String> {
    xml_tag_blocks(xml, local_tag)
        .into_iter()
        .filter_map(|b| {
            let t = b.trim();
            (!t.is_empty() && !t.contains('<')).then(|| xml_unescape(t))
        })
        .collect()
}

fn sec_filing_category(form: &str) -> Option<&'static str> {
    let up = form.trim().to_ascii_uppercase();
    match up.as_str() {
        "D" | "D/A" => Some("private_placement"),
        "13F-HR" | "13F-HR/A" => Some("institutional_holdings"),
        "DEF 14A" | "DEFA14A" => Some("proxy_statement"),
        "N-PX" | "N-PX/A" => Some("fund_proxy_votes"),
        _ => None,
    }
}

#[derive(Clone, Debug)]
pub struct SecTargetFiling {
    pub form: String,
    pub category: &'static str,
    pub filing_date: String,
    pub report_date: String,
    pub accession: String,
    pub primary_doc: String,
}

/// Parse targeted governance & investment filings (Form D, 13F-HR, DEF 14A, N-PX)
/// from an SEC submissions JSON payload.
pub fn sec_governance_filings_parse(v: &Value, input: &RunInput, limit: usize) -> (Vec<Draft>, EntityRef, String, Vec<SecTargetFiling>) {
    let Some(name) = non_empty_str(v, "name") else {
        return (Vec::new(), input_ref(input), String::new(), Vec::new());
    };
    let cik = non_empty_str(v, "cik").map(|c| format!("{c:0>10}")).unwrap_or_default();
    let cik_num = cik.trim_start_matches('0').to_string();
    let me = input_ref(input);
    let mut out = Vec::new();

    let org_ref = if input.kind == EntityKind::CompanyNumber {
        out.push(
            Draft::entity(EntityKind::Organisation, name)
                .link("registered_number_of", Direction::Incoming, me.clone())
                .prop("sec.cik", &cik)
                .prop("source", "SEC EDGAR")
                .quote(&format!("SEC CIK {cik}: {name}")),
        );
        EntityRef::Key { kind: EntityKind::Organisation, value: EntityKind::Organisation.normalise(name) }
    } else {
        me.clone()
    };

    let rec = &v["filings"]["recent"];
    let (Some(forms), Some(dates), Some(accs)) = (rec["form"].as_array(), rec["filingDate"].as_array(), rec["accessionNumber"].as_array()) else {
        return (out, org_ref, cik_num, Vec::new());
    };
    let docs = rec["primaryDocument"].as_array();
    let rdates = rec["reportDate"].as_array();

    let mut matched: Vec<SecTargetFiling> = Vec::new();
    let total = forms.len().min(dates.len()).min(accs.len());
    for i in 0..total {
        let (Some(form), Some(date), Some(acc)) = (forms[i].as_str(), dates[i].as_str(), accs[i].as_str()) else { continue };
        let Some(cat) = sec_filing_category(form) else { continue };
        let primary = docs.and_then(|d| d.get(i)).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let report_date = rdates.and_then(|d| d.get(i)).and_then(|x| x.as_str()).unwrap_or("").to_string();
        matched.push(SecTargetFiling {
            form: form.to_string(),
            category: cat,
            filing_date: date.to_string(),
            report_date,
            accession: acc.to_string(),
            primary_doc: primary,
        });
        if matched.len() >= limit.clamp(1, 20) {
            break;
        }
    }

    for f in &matched {
        let filing_url = sec_archive_url(&cik_num, &f.accession, &f.primary_doc, &cik, &f.form);
        let mut d = Draft::entity(EntityKind::Document, &format!("SEC {} ({})", f.form, f.accession))
            .label(&format!("SEC Form {} ({}) — {name}", f.form, f.filing_date))
            .link("filed_by", Direction::Outgoing, org_ref.clone())
            .prop("sec.form", &f.form)
            .prop("sec.filing_category", f.category)
            .prop("sec.filing_date", &f.filing_date)
            .prop("sec.accession_number", &f.accession)
            .prop("url", &filing_url)
            .prop("source", "SEC EDGAR")
            .quote(&format!("{name} filed Form {} on {} ({})", f.form, f.filing_date, f.accession));
        if !f.report_date.is_empty() {
            d = d.prop("sec.report_date", &f.report_date);
        }
        if f.filing_date.len() == 10 {
            if let ProposedItem::Entity { links, .. } = &mut d.item {
                if let Some(l) = links.last_mut() {
                    l.properties.push(("occurred_at".into(), format!("{}T00:00:00Z", f.filing_date)));
                }
            }
        }
        out.push(d);
    }

    (out, org_ref, cik_num, matched)
}

/// Parse an SEC Form D XML (`primary_doc.xml`) for offering totals, industry group,
/// and related officers/directors/promoters.
pub fn sec_form_d_parse(xml: &str, org_ref: &EntityRef, issuer_name: &str, filing_date: &str) -> Vec<Draft> {
    let mut out = Vec::new();
    let mut props = Vec::new();
    if let Some(ind) = xml_first_text(xml, "industryGroupType") {
        props.push(("sec.form_d.industry".into(), ind));
    }
    if let Some(off) = xml_first_text(xml, "totalOfferingAmount") {
        props.push(("sec.form_d.offering_amount_usd".into(), off));
    }
    if let Some(sold) = xml_first_text(xml, "totalAmountSold") {
        props.push(("sec.form_d.amount_sold_usd".into(), sold));
    }
    if let Some(rem) = xml_first_text(xml, "totalRemaining") {
        props.push(("sec.form_d.remaining_usd".into(), rem));
    }
    if let Some(first_sale) = xml_first_text(xml, "dateOfFirstSale").or_else(|| xml_first_text(xml, "value")) {
        if first_sale.len() == 10 && first_sale.as_bytes()[4] == b'-' {
            props.push(("sec.form_d.first_sale_date".into(), first_sale));
        }
    }
    if !props.is_empty() {
        out.push(
            Draft::properties(org_ref.clone(), props)
                .quote(&format!("SEC Form D ({filing_date}) offering data for {issuer_name}")),
        );
    }

    let mut seen = std::collections::HashSet::new();
    for blk in xml_tag_blocks(xml, "relatedPersonInfo").into_iter().take(20) {
        let first = xml_first_text(blk, "firstName").unwrap_or_default();
        let last = xml_first_text(blk, "lastName").unwrap_or_default();
        let full = format!("{first} {last}").trim().to_string();
        if full.is_empty() || !seen.insert(full.to_ascii_lowercase()) {
            continue;
        }
        let roles = xml_all_texts(blk, "relationship");
        let link = if roles.iter().any(|r| r.eq_ignore_ascii_case("Director")) {
            rel::DIRECTOR_OF
        } else {
            "officer_of"
        };
        let role_str = if roles.is_empty() { "Related person".into() } else { roles.join(", ") };
        let mut d = Draft::entity(EntityKind::Person, &full)
            .link(link, Direction::Outgoing, org_ref.clone())
            .prop("sec.form_d.relationship", &role_str)
            .prop("source", "SEC EDGAR Form D")
            .quote(&format!("{full} ({role_str}) on Form D for {issuer_name} ({filing_date})"));
        if filing_date.len() == 10 {
            if let ProposedItem::Entity { links, .. } = &mut d.item {
                if let Some(l) = links.last_mut() {
                    l.properties.push(("occurred_at".into(), format!("{filing_date}T00:00:00Z")));
                }
            }
        }
        out.push(d);
    }
    out
}

/// Parse an SEC 13F-HR Information Table XML for top institutional equity holdings
/// (sorted by value descending, capped at `limit`).
pub fn sec_13f_infotable_parse(xml: &str, filer_ref: &EntityRef, filer_name: &str, filing_date: &str, limit: usize) -> Vec<Draft> {
    // SEC switched 13F XML `value` from thousands-of-dollars to exact dollars on 2023-01-03.
    let value_multiplier: f64 = if !filing_date.is_empty() && filing_date < "2023-01-03" { 1000.0 } else { 1.0 };

    #[derive(Clone)]
    struct Holding {
        issuer: String,
        cusip: String,
        value_usd: f64,
        shares: String,
        put_call: Option<String>,
    }

    // Aggregate multiple manager slices of the same issuer + put/call.
    let mut agg: std::collections::HashMap<(String, Option<String>), Holding> = std::collections::HashMap::new();
    for blk in xml_tag_blocks(xml, "infoTable") {
        let Some(issuer) = xml_first_text(blk, "nameOfIssuer") else { continue };
        let cusip = xml_first_text(blk, "cusip").unwrap_or_default();
        let val_raw = xml_first_text(blk, "value")
            .and_then(|s| s.replace(',', "").parse::<f64>().ok())
            .unwrap_or(0.0);
        let value_usd = val_raw * value_multiplier;
        let shares = xml_first_text(blk, "sshPrnamt").unwrap_or_default();
        let put_call = xml_first_text(blk, "putCall");
        let key = (issuer.to_ascii_uppercase(), put_call.as_ref().map(|p| p.to_ascii_uppercase()));
        agg.entry(key)
            .and_modify(|h| h.value_usd += value_usd)
            .or_insert(Holding { issuer, cusip, value_usd, shares, put_call });
    }

    let mut holdings: Vec<Holding> = agg.into_values().collect();
    holdings.sort_by(|a, b| b.value_usd.partial_cmp(&a.value_usd).unwrap_or(std::cmp::Ordering::Equal));

    let mut out = Vec::new();
    for h in holdings.into_iter().take(limit.clamp(1, 20)) {
        let link_kind = match h.put_call.as_deref() {
            Some(pc) if pc.eq_ignore_ascii_case("Put") => "holds_put_options",
            Some(pc) if pc.eq_ignore_ascii_case("Call") => "holds_call_options",
            _ => "holds_public_equity",
        };
        let mut d = Draft::entity(EntityKind::Organisation, &h.issuer)
            .link(link_kind, Direction::Incoming, filer_ref.clone())
            .prop("sec.13f.value_usd", &format!("{:.0}", h.value_usd))
            .prop("source", "SEC EDGAR 13F-HR")
            .quote(&format!(
                "{filer_name} reported {} (${:.0}) in {} on 13F-HR ({filing_date})",
                link_kind.replace('_', " "),
                h.value_usd,
                h.issuer
            ));
        if !h.cusip.is_empty() {
            d = d.prop("sec.cusip", &h.cusip);
        }
        if !h.shares.is_empty() {
            d = d.prop("sec.13f.shares", &h.shares);
        }
        if let Some(pc) = &h.put_call {
            d = d.prop("sec.13f.put_call", pc);
        }
        if let ProposedItem::Entity { links, .. } = &mut d.item {
            if let Some(l) = links.last_mut() {
                if filing_date.len() == 10 {
                    l.properties.push(("occurred_at".into(), format!("{filing_date}T00:00:00Z")));
                }
                if h.value_usd > 0.0 {
                    l.properties.push(("amount.value".into(), format!("{:.0}", h.value_usd)));
                    l.properties.push(("amount.asset".into(), "USD".into()));
                }
            }
        }
        out.push(d);
    }
    out
}

/// Parse an SEC Form N-PX Proxy Vote Table XML (`proxyTable` blocks) for mutual-fund
/// proxy votes (`voted_for`, `voted_against`, `voted_abstain`).
pub fn sec_npx_votetable_parse(xml: &str, filer_ref: &EntityRef, filer_name: &str, filing_date: &str, limit: usize) -> Vec<Draft> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for blk in xml_tag_blocks(xml, "proxyTable") {
        let Some(issuer) = xml_first_text(blk, "issuerName") else { continue };
        let how = xml_first_text(blk, "howVoted").unwrap_or_default();
        let desc = xml_first_text(blk, "voteDescription").unwrap_or_default();
        let cusip = xml_first_text(blk, "cusip").unwrap_or_default();
        let meeting = xml_first_text(blk, "meetingDate").unwrap_or_else(|| filing_date.to_string());

        let link = match how.to_ascii_uppercase().as_str() {
            "FOR" => "voted_for",
            "AGAINST" | "WITHHOLD" => "voted_against",
            "ABSTAIN" => "voted_abstain",
            _ => "voted_proxy_on",
        };
        let dedup = (issuer.to_ascii_uppercase(), link.to_string(), desc.to_ascii_lowercase());
        if !seen.insert(dedup) {
            continue;
        }
        let mut d = Draft::entity(EntityKind::Organisation, &issuer)
            .link(link, Direction::Incoming, filer_ref.clone())
            .prop("sec.npx.how_voted", &how)
            .prop("source", "SEC EDGAR Form N-PX")
            .quote(&format!(
                "{filer_name} voted {how} on {issuer}{}",
                if desc.is_empty() { String::new() } else { format!(": {}", crate::util::shorten(&desc, 120)) }
            ));
        if !desc.is_empty() {
            d = d.prop("sec.npx.vote_description", &crate::util::shorten(&desc, 220));
        }
        if !cusip.is_empty() {
            d = d.prop("sec.cusip", &cusip);
        }
        if let ProposedItem::Entity { links, .. } = &mut d.item {
            if let Some(l) = links.last_mut() {
                if meeting.len() == 10 && meeting.as_bytes()[4] == b'-' {
                    l.properties.push(("occurred_at".into(), format!("{meeting}T00:00:00Z")));
                }
            }
        }
        out.push(d);
        if out.len() >= limit.clamp(1, 20) {
            break;
        }
    }
    out
}

/// Find the best non-primary XML filename (e.g. 13F infotable or N-PX proxy vote table)
/// from an SEC EDGAR filing directory `index.json`.
pub fn sec_index_find_xml(index_json: &Value, primary_doc: &str, prefer_keywords: &[&str]) -> Option<String> {
    let items = index_json["directory"]["item"].as_array()?;
    let primary_base = primary_doc.rsplit('/').next().unwrap_or(primary_doc);
    let xmls: Vec<&str> = items
        .iter()
        .filter_map(|it| it["name"].as_str())
        .filter(|n| n.to_ascii_lowercase().ends_with(".xml") && !n.eq_ignore_ascii_case("FilingSummary.xml"))
        .collect();
    for kw in prefer_keywords {
        if let Some(hit) = xmls.iter().find(|n| n.to_ascii_lowercase().contains(kw)) {
            return Some((*hit).to_string());
        }
    }
    xmls.iter()
        .find(|n| !n.eq_ignore_ascii_case(primary_base))
        .or_else(|| xmls.first())
        .map(|s| (*s).to_string())
}

impl Lookup for SecEdgarFilings {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let mut out = LookupOutput::default();
        let headers = [("User-Agent", SEC_USER_AGENT)];
        let cik = if let Some(c) = cik_of(&input.value) {
            c
        } else {
            let q = format!("\"{}\"", input.value.trim());
            let search_url = format!(
                "https://efts.sec.gov/LATEST/search-index?q={}&forms=DEF%2014A,13F-HR,D,N-PX,10-K",
                encode_component(&q)
            );
            let r = net.get_with(&self.spec.source, &search_url, "application/json", &headers, self.spec.min_interval).map_err(|e| e.to_string())?;
            let ev_search = out.add_evidence(RawEvidence::from_http(&format!("SEC EDGAR governance search for {}", input.value), &r));
            if r.status != 200 {
                return Err(format!("SEC EDGAR search returned HTTP {}", r.status));
            }
            let v = parse_json(&r, "SEC EDGAR search")?;
            let Some(cik) = sec_filer_by_name(&v, input, ev_search, &mut out) else { return Ok(out) };
            cik
        };

        let sub_url = format!("https://data.sec.gov/submissions/CIK{cik}.json");
        let r = net.get_with(&self.spec.source, &sub_url, "application/json", &headers, self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status == 404 {
            out.notes.push(format!("SEC EDGAR has no submission record for CIK {cik}."));
            return Ok(out);
        }
        if r.status != 200 {
            return Err(format!("SEC EDGAR submissions returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "SEC EDGAR")?;
        let issuer_name = non_empty_str(&v, "name").unwrap_or(&input.value).to_string();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("SEC EDGAR submissions for CIK {cik}"), &r));
        let lim = result_limit();
        let (drafts, org_ref, cik_num, matched) = sec_governance_filings_parse(&v, input, lim);
        for d in drafts {
            out.results.push(d.evidence(ev));
        }

        // Deep-parse the latest Form D XML if present.
        if let Some(fd) = matched.iter().find(|f| f.category == "private_placement") {
            let acc_nodash = fd.accession.replace('-', "");
            let primary_clean = fd.primary_doc.rsplit('/').next().unwrap_or("primary_doc.xml");
            if primary_clean.to_ascii_lowercase().ends_with(".xml") && !cik_num.is_empty() {
                let xml_url = format!("https://www.sec.gov/Archives/edgar/data/{cik_num}/{acc_nodash}/{primary_clean}");
                if let Ok(rx) = net.get_with(&self.spec.source, &xml_url, "application/xml", &headers, self.spec.min_interval) {
                    if rx.status == 200 {
                        let xml_text = String::from_utf8_lossy(&rx.body).into_owned();
                        let ev_d = out.add_evidence(RawEvidence::from_http(&format!("SEC Form D XML ({})", fd.accession), &rx));
                        for d in sec_form_d_parse(&xml_text, &org_ref, &issuer_name, &fd.filing_date) {
                            out.results.push(d.evidence(ev_d));
                        }
                    }
                }
            }
        }

        // Deep-parse the latest 13F-HR infotable XML if present.
        if let Some(f13) = matched.iter().find(|f| f.category == "institutional_holdings") {
            let acc_nodash = f13.accession.replace('-', "");
            if !cik_num.is_empty() {
                let idx_url = format!("https://www.sec.gov/Archives/edgar/data/{cik_num}/{acc_nodash}/index.json");
                if let Ok(ri) = net.get_with(&self.spec.source, &idx_url, "application/json", &headers, self.spec.min_interval) {
                    if ri.status == 200 {
                        if let Ok(iv) = parse_json(&ri, "SEC 13F index") {
                            if let Some(xml_name) = sec_index_find_xml(&iv, &f13.primary_doc, &["infotable", "13f", "table"]) {
                                let xml_url = format!("https://www.sec.gov/Archives/edgar/data/{cik_num}/{acc_nodash}/{xml_name}");
                                if let Ok(rx) = net.get_with(&self.spec.source, &xml_url, "application/xml", &headers, self.spec.min_interval) {
                                    if rx.status == 200 {
                                        let xml_text = String::from_utf8_lossy(&rx.body).into_owned();
                                        let ev_13f = out.add_evidence(RawEvidence::from_http(&format!("SEC 13F-HR InfoTable ({})", f13.accession), &rx));
                                        for d in sec_13f_infotable_parse(&xml_text, &org_ref, &issuer_name, &f13.filing_date, lim) {
                                            out.results.push(d.evidence(ev_13f));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Deep-parse the latest Form N-PX proxy vote table XML if present.
        if let Some(fnpx) = matched.iter().find(|f| f.category == "fund_proxy_votes") {
            let acc_nodash = fnpx.accession.replace('-', "");
            if !cik_num.is_empty() {
                let idx_url = format!("https://www.sec.gov/Archives/edgar/data/{cik_num}/{acc_nodash}/index.json");
                if let Ok(ri) = net.get_with(&self.spec.source, &idx_url, "application/json", &headers, self.spec.min_interval) {
                    if ri.status == 200 {
                        if let Ok(iv) = parse_json(&ri, "SEC N-PX index") {
                            if let Some(xml_name) = sec_index_find_xml(&iv, &fnpx.primary_doc, &["proxy", "vote", "npx"]) {
                                let xml_url = format!("https://www.sec.gov/Archives/edgar/data/{cik_num}/{acc_nodash}/{xml_name}");
                                if let Ok(rx) = net.get_with(&self.spec.source, &xml_url, "application/xml", &headers, self.spec.min_interval) {
                                    if rx.status == 200 {
                                        let xml_text = String::from_utf8_lossy(&rx.body).into_owned();
                                        let ev_npx = out.add_evidence(RawEvidence::from_http(&format!("SEC Form N-PX Vote Table ({})", fnpx.accession), &rx));
                                        for d in sec_npx_votetable_parse(&xml_text, &org_ref, &issuer_name, &fnpx.filing_date, lim) {
                                            out.results.push(d.evidence(ev_npx));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if matched.is_empty() {
            out.notes.push(format!("No Form D, 13F-HR, DEF 14A, or N-PX filings found in recent SEC EDGAR submissions for {issuer_name}."));
        }
        Ok(out)
    }
}
