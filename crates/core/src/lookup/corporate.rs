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

/// Extract distinct candidate 10-digit CIKs from an EFTS search response.
pub fn sec_efts_ciks(v: &Value) -> Vec<(String, String)> {
    let mut seen: Vec<(String, String)> = Vec::new();
    for hit in v["hits"]["hits"].as_array().into_iter().flatten() {
        let src = &hit["_source"];
        let Some(cik_raw) = src["ciks"].as_array().and_then(|a| a.first()).and_then(|x| x.as_str()) else { continue };
        let Some(cik) = parse_sec_cik(cik_raw) else { continue };
        if seen.iter().any(|(c, _)| c == &cik) {
            continue;
        }
        let name = src["display_names"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|x| x.as_str())
            .unwrap_or(&cik)
            .to_string();
        seen.push((cik, name));
    }
    seen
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
    let rec = &v["filings"]["recent"];
    let forms = rec["form"].as_array();
    let dates = rec["filingDate"].as_array();
    let accs = rec["accessionNumber"].as_array();
    let docs = rec["primaryDocument"].as_array();
    if let (Some(forms), Some(dates), Some(accs)) = (forms, dates, accs) {
        let max_filings = limit.clamp(1, 10);
        let cik_num = cik.as_deref().unwrap_or("0").trim_start_matches('0');
        let n = forms.len().min(dates.len()).min(accs.len()).min(max_filings);
        for i in 0..n {
            let (Some(form), Some(date), Some(acc)) = (forms[i].as_str(), dates[i].as_str(), accs[i].as_str()) else { continue };
            let primary = docs.and_then(|d| d.get(i)).and_then(|x| x.as_str()).unwrap_or("");
            let acc_nodash = acc.replace('-', "");
            let safe_doc = !primary.is_empty()
                && !primary.starts_with('/')
                && !primary.contains("..")
                && primary.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_'));
            let safe_acc = !acc_nodash.is_empty() && acc_nodash.chars().all(|c| c.is_ascii_alphanumeric());
            let safe_cik = !cik_num.is_empty() && cik_num.chars().all(|c| c.is_ascii_digit());
            let filing_url = if safe_doc && safe_acc && safe_cik {
                format!("https://www.sec.gov/Archives/edgar/data/{cik_num}/{acc_nodash}/{primary}")
            } else {
                format!("https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={}&type={}", encode_component(cik.as_deref().unwrap_or("")), encode_component(form))
            };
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

impl Lookup for SecEdgar {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let mut out = LookupOutput::default();
        let headers = [("User-Agent", SEC_USER_AGENT)];
        let cik = if let Some(c) = parse_sec_cik(&input.value) {
            c
        } else {
            let q = format!("\"{}\"", input.value.trim());
            let search_url = format!("https://efts.sec.gov/LATEST/search-index?q={}&forms=10-K,10-Q,20-F,8-K", encode_component(&q));
            let r = net.get_with(&self.spec.source, &search_url, "application/json", &headers, self.spec.min_interval).map_err(|e| e.to_string())?;
            let ev_search = out.add_evidence(RawEvidence::from_http(&format!("SEC EDGAR search for {}", input.value), &r));
            if r.status != 200 {
                return Err(format!("SEC EDGAR search returned HTTP {}", r.status));
            }
            let v = parse_json(&r, "SEC EDGAR search")?;
            let ciks = sec_efts_ciks(&v);
            if ciks.is_empty() {
                out.notes.push(format!("SEC EDGAR found no US public filer matching '{}'.", input.value));
                return Ok(out);
            }
            // If multiple distinct filers match, propose the alternatives as possible matches too.
            for (alt_cik, alt_name) in ciks.iter().skip(1).take(5) {
                out.results.push(
                    Draft::entity(EntityKind::Organisation, alt_name)
                        .prop("sec.cik", alt_cik)
                        .prop("source", "SEC EDGAR")
                        .link("possible_match", Direction::Incoming, input_ref(input))
                        .evidence(ev_search)
                        .quote(&format!("SEC EDGAR match: {alt_name} (CIK {alt_cik})")),
                );
            }
            ciks[0].0.clone()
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
