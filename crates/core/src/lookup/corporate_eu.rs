//! Wave 2 European corporate registries and maritime vessel lookups:
//!
//! * **France Annuaire des Entreprises** (`fr-annuaire`, zero-key):
//!   Official French government registry API (`recherche-entreprises.api.gouv.fr`)
//!   returning SIREN/SIRET, headquarters address, NAF activity, VAT numbers,
//!   financials and named directors/executives (`dirigeants`).
//! * **Norway Brønnøysundregistrene** (`no-brreg`, zero-key):
//!   Official Norwegian Central Coordinating Register for Legal Entities
//!   (`data.brreg.no/enhetsregisteret/api`) returning organisation profile,
//!   addresses, historical names, website and public board/managing-director
//!   roles (`/roller`).
//! * **UK Companies House** (`uk-companies-house`, free API key via Basic Auth):
//!   Official UK company registry (`api.company-information.service.gov.uk`)
//!   returning company profile, registered office, officers (`/officers`) and
//!   Persons with Significant Control / beneficial owners
//!   (`/persons-with-significant-control`).
//! * **Global Fishing Watch v3** (`gfw-vessels`, free Bearer token):
//!   Official vessel identity search (`gateway.api.globalfishingwatch.org/v3/vessels/search`)
//!   by IMO, MMSI, call sign or ship name returning flag history, vessel type,
//!   cross-identifiers, registered owners and AIS transmission dates.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine as _;
use serde_json::Value;

use super::identity::clean_http_url;
use super::names::{number_in_name, own_name, same_organisation, same_person, same_ship, settle, split_mark, unsettled_note, Found};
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

fn join_non_empty(parts: &[Option<&str>], sep: &str) -> Option<String> {
    let items: Vec<&str> = parts.iter().flatten().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if items.is_empty() { None } else { Some(items.join(sep)) }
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
// 1. France Annuaire des Entreprises (Zero-key)
// ---------------------------------------------------------------------------

pub struct FranceAnnuaire {
    spec: LookupSpec,
}

impl FranceAnnuaire {
    pub fn new() -> FranceAnnuaire {
        FranceAnnuaire {
            spec: spec(
                "fr-annuaire",
                "France companies (Annuaire des Entreprises)",
                "Searches France's official DINUM / INSEE / RNE company registry by company name, SIREN/SIRET or director name, linking headquarters, VAT numbers and named directors/executives.",
                vec![EntityKind::Organisation, EntityKind::CompanyNumber, EntityKind::Person],
                "Contacts France's official public registry API (recherche-entreprises.api.gouv.fr), not the target.",
                "fr-annuaire",
                300,
                "https://recherche-entreprises.api.gouv.fr/docs/",
                Some(Grading::new(Reliability::A, Credibility::Confirmed)),
            ),
        }
    }
}

impl Default for FranceAnnuaire {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract a 9-digit SIREN (or the first 9 digits of a 14-digit SIRET) if the
/// input looks like a French company identifier.
pub fn parse_fr_siren(raw: &str) -> Option<String> {
    let digits: String = raw.trim().chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    let clean = digits.strip_prefix("FR").or_else(|| digits.strip_prefix("fr")).unwrap_or(&digits);
    if clean.len() == 9 && clean.chars().all(|c| c.is_ascii_digit()) {
        Some(clean.to_string())
    } else if clean.len() == 14 && clean.chars().all(|c| c.is_ascii_digit()) {
        Some(clean[..9].to_string())
    } else {
        None
    }
}

fn fr_director_name(dir: &Value) -> Option<String> {
    join_non_empty(&[non_empty(dir, "prenoms"), non_empty(dir, "nom")], " ")
}

fn fr_director_birth(dir: &Value) -> Option<&str> {
    non_empty(dir, "date_de_naissance").or_else(|| non_empty(dir, "annee_de_naissance"))
}

/// The birth date (as far as the register gives it) of the one director in the
/// answer who carries this name. Two dates are two people.
fn fr_director_named<'a>(results: &'a [Value], name: &str) -> Option<Option<&'a str>> {
    let mut births: Vec<Option<&str>> = Vec::new();
    for dir in results.iter().flat_map(|r| r["dirigeants"].as_array().into_iter().flatten()) {
        let birth = fr_director_birth(dir);
        if fr_director_name(dir).is_some_and(|n| same_person(&n, name)) && !births.contains(&birth) {
            births.push(birth);
        }
    }
    match births.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}

pub fn fr_annuaire_parse(v: &Value, input: &RunInput, limit: usize) -> Vec<Draft> {
    let Some(results) = v["results"].as_array() else { return Vec::new() };
    let me = input_ref(input);
    let mut out = Vec::new();
    let name_of = |rec: &'_ Value| non_empty(rec, "nom_complet").or_else(|| non_empty(rec, "nom_raison_sociale")).map(str::to_string);
    let names: Vec<String> = results.iter().filter_map(name_of).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let director = (input.kind == EntityKind::Person).then(|| fr_director_named(results, &input.value)).flatten();

    for rec in results.iter().take(limit.clamp(1, 5)) {
        let Some(siren) = non_empty(rec, "siren") else { continue };
        // Several French companies can have one name: each keeps its own item.
        let name = own_name(&name_of(rec).unwrap_or_else(|| siren.to_string()), &format!("SIREN {siren}"), &names, same_organisation);
        let name = name.as_str();
        let org_ref = EntityRef::Key { kind: EntityKind::Organisation, value: name.to_string() };

        let mut org = Draft::entity(EntityKind::Organisation, name)
            .prop("fr.siren", siren)
            .prop("jurisdiction", "FR")
            .prop("source", "France Annuaire des Entreprises")
            .quote(&format!("{name} (SIREN {siren})"));
        if let Some(st) = non_empty(rec, "etat_administratif") {
            let status = match st {
                "A" => "Active",
                "C" => "Closed",
                other => other,
            };
            org = org.prop("fr.status", status);
        }
        if let Some(dc) = non_empty(rec, "date_creation") {
            org = org.prop("fr.date_creation", dc);
        }
        if let Some(naf) = non_empty(rec, "activite_principale") {
            org = org.prop("fr.naf_code", naf);
        }
        if let Some(cat) = non_empty(rec, "categorie_entreprise") {
            org = org.prop("fr.size_category", cat);
        }
        if let Some(nj) = non_empty(rec, "nature_juridique") {
            org = org.prop("fr.legal_form_code", nj);
        }
        if let Some(n_open) = rec["nombre_etablissements_ouverts"].as_u64() {
            org = org.prop("fr.open_establishments", &n_open.to_string());
        }
        if let Some(fin) = rec["finances"].as_object() {
            if let Some((yr, fobj)) = fin.iter().max_by(|a, b| a.0.cmp(b.0)) {
                if let Some(ca) = fobj["ca"].as_i64() {
                    org = org.prop("fr.revenue_eur", &format!("{ca} EUR ({yr})"));
                }
                if let Some(rn) = fobj["resultat_net"].as_i64() {
                    org = org.prop("fr.net_income_eur", &format!("{rn} EUR ({yr})"));
                }
            }
        }
        let directs = director.is_some_and(|birth| {
            rec["dirigeants"].as_array().into_iter().flatten().any(|d| fr_director_birth(d) == birth && fr_director_name(d).is_some_and(|n| same_person(&n, &input.value)))
        });
        org = org.link(if directs { "officer_of" } else { "registry_match" }, Direction::Incoming, me.clone());
        if let Some(dc) = non_empty(rec, "date_creation") {
            org = set_occurred_at(org, dc);
        }
        out.push(org);

        // Company number (SIREN)
        if !(input.kind == EntityKind::CompanyNumber && parse_fr_siren(&input.value).as_deref() == Some(siren)) {
            out.push(
                Draft::entity(EntityKind::CompanyNumber, siren)
                    .label(&format!("SIREN {siren}"))
                    .link("registered_number_of", Direction::Outgoing, org_ref.clone())
                    .prop("registry", "France RNE / INSEE")
                    .prop("source", "France Annuaire des Entreprises")
                    .quote(&format!("SIREN {siren} -> {name}")),
            );
        }

        // Headquarters address
        if let Some(addr) = non_empty(&rec["siege"], "adresse") {
            let mut loc = Draft::entity(EntityKind::Location, addr)
                .link("headquartered_at", Direction::Incoming, org_ref.clone())
                .prop("country", "FR")
                .prop("source", "France Annuaire des Entreprises")
                .quote(&format!("{name} siège: {addr}"));
            if let Some(siret) = non_empty(&rec["siege"], "siret") {
                loc = loc.prop("fr.siege_siret", siret);
            }
            if let Some(coords) = non_empty(&rec["siege"], "coordonnees") {
                loc = loc.prop("geo.coordinates", coords);
            }
            out.push(loc);
        }

        // French VAT number(s) (keep clean FR + 11-char VATs)
        for tva in rec["tva"].as_array().into_iter().flatten().filter_map(Value::as_str).take(2) {
            let clean = tva.trim().to_ascii_uppercase();
            if clean.starts_with("FR") && clean.len() == 13 && clean.chars().all(|c| c.is_ascii_alphanumeric()) {
                out.push(
                    Draft::entity(EntityKind::TaxId, &clean)
                        .link("tax_id_of", Direction::Outgoing, org_ref.clone())
                        .prop("tax_id.type", "EU VAT (FR)")
                        .prop("source", "France Annuaire des Entreprises")
                        .quote(&format!("{name} TVA {clean}")),
                );
            }
        }

        // Directors & corporate officers (`dirigeants`)
        for dir in rec["dirigeants"].as_array().into_iter().flatten().take(20) {
            let dtype = non_empty(dir, "type_dirigeant").unwrap_or("");
            let role = non_empty(dir, "qualite").unwrap_or("Director");
            if dtype == "personne morale" || dir["denomination"].is_string() {
                let Some(denom) = non_empty(dir, "denomination") else { continue };
                let mut d = Draft::entity(EntityKind::Organisation, denom)
                    .link("corporate_officer_of", Direction::Outgoing, org_ref.clone())
                    .prop("role", role)
                    .prop("source", "France Annuaire des Entreprises")
                    .quote(&format!("{denom} — {role} at {name}"));
                if let Some(dsiren) = non_empty(dir, "siren") {
                    d = d.prop("fr.siren", dsiren);
                }
                out.push(d);
            } else {
                let Some(full) = fr_director_name(dir) else { continue };
                let mut d = Draft::entity(EntityKind::Person, &full)
                    .link("officer_of", Direction::Outgoing, org_ref.clone())
                    .prop("role", role)
                    .prop("source", "France Annuaire des Entreprises")
                    .quote(&format!("{full} — {role} at {name}"));
                if let Some(dob) = fr_director_birth(dir) {
                    d = d.prop("person.birth_date", dob);
                }
                if let Some(nat) = non_empty(dir, "nationalite") {
                    d = d.prop("person.nationality", nat);
                }
                out.push(d);
            }
        }
    }
    out
}

impl Lookup for FranceAnnuaire {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let q = input.value.trim();
        if q.len() < 2 {
            return Err("enter a company name, SIREN/SIRET number, or director name".into());
        }
        let query = match (input.kind, number_in_name(q, "SIREN ")) {
            (_, Some(siren)) => siren.to_string(),
            (EntityKind::CompanyNumber, _) => parse_fr_siren(q).unwrap_or_else(|| q.to_string()),
            _ => q.to_string(),
        };
        let per_page = result_limit().clamp(1, 5);
        let url = format!(
            "https://recherche-entreprises.api.gouv.fr/search?q={}&per_page={per_page}",
            encode_component(&query)
        );
        let r = net.get(&self.spec.source, &url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status != 200 {
            return Err(format!("France Annuaire returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "France Annuaire")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("France Annuaire search for {query}"), &r));
        for d in fr_annuaire_parse(&v, input, per_page) {
            out.results.push(d.evidence(ev));
        }
        if out.results.is_empty() {
            out.notes.push("France Annuaire des Entreprises returned no matching records.".into());
        } else if input.kind == EntityKind::Person && fr_director_named(v["results"].as_array().map(Vec::as_slice).unwrap_or_default(), q).is_none() {
            out.notes.push(format!("France's register did not settle who '{q}' is (no director of exactly that name, or several with different birth dates), so no company was linked as theirs."));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 2. Norway Brønnøysundregistrene (Zero-key)
// ---------------------------------------------------------------------------

pub struct NorwayBrreg {
    spec: LookupSpec,
}

impl NorwayBrreg {
    pub fn new() -> NorwayBrreg {
        NorwayBrreg {
            spec: spec(
                "no-brreg",
                "Norway companies (Brønnøysund)",
                "Searches Norway's official Enhetsregisteret by company name or 9-digit org number, linking registered addresses, website, historical names and board/managing-director roles.",
                vec![EntityKind::Organisation, EntityKind::CompanyNumber],
                "Contacts Norway's official Brønnøysund Register Centre API (data.brreg.no), not the target.",
                "no-brreg",
                500,
                "https://data.brreg.no/enhetsregisteret/api/docs/index.html",
                Some(Grading::new(Reliability::A, Credibility::Confirmed)),
            ),
        }
    }
}

impl Default for NorwayBrreg {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract a 9-digit Norwegian `organisasjonsnummer` (handles `NO 923 609 016 MVA`).
pub fn parse_no_orgnr(raw: &str) -> Option<String> {
    let up = raw.trim().to_ascii_uppercase();
    let stripped = up.strip_prefix("NO").unwrap_or(&up);
    let stripped = stripped.strip_suffix("MVA").unwrap_or(stripped);
    let digits: String = stripped.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    (digits.len() == 9 && digits.chars().all(|c| c.is_ascii_digit())).then_some(digits)
}

fn brreg_format_address(addr: &Value) -> Option<String> {
    if !addr.is_object() {
        return None;
    }
    let lines: Vec<&str> = addr["adresse"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let street = (!lines.is_empty()).then(|| lines.join(", "));
    let post = join_non_empty(&[non_empty(addr, "postnummer"), non_empty(addr, "poststed")], " ");
    let country = non_empty(addr, "land");
    join_non_empty(&[street.as_deref(), post.as_deref(), country], ", ")
}

/// The name of an Enhet's item. `names` are the names in the same answer:
/// entities that share one stay apart.
fn brreg_item_name(enhet: &Value, orgnr: &str, names: &[&str]) -> String {
    own_name(non_empty(enhet, "navn").unwrap_or(orgnr), &format!("org.nr {orgnr}"), names, same_organisation)
}

/// Parse one Enhet object from `data.brreg.no/enhetsregisteret/api/enheter`.
pub fn brreg_enhet_parse(enhet: &Value, input: &RunInput, names: &[&str]) -> Vec<Draft> {
    let Some(orgnr) = non_empty(enhet, "organisasjonsnummer") else { return Vec::new() };
    let name = brreg_item_name(enhet, orgnr, names);
    let name = name.as_str();
    let me = input_ref(input);
    let org_ref = EntityRef::Key { kind: EntityKind::Organisation, value: name.to_string() };
    let mut out = Vec::new();

    let mut org = Draft::entity(EntityKind::Organisation, name)
        .link("registry_match", Direction::Incoming, me)
        .prop("no.orgnr", orgnr)
        .prop("jurisdiction", "NO")
        .prop("source", "Brønnøysundregistrene")
        .quote(&format!("{name} (org.nr {orgnr})"));
    if let Some(form) = non_empty(&enhet["organisasjonsform"], "beskrivelse") {
        org = org.prop("no.legal_form", form);
    }
    if let Some(founded) = non_empty(enhet, "stiftelsesdato") {
        org = org.prop("no.founded", founded);
        org = set_occurred_at(org, founded);
    }
    if let Some(emp) = enhet["antallAnsatte"].as_u64() {
        org = org.prop("no.employees", &emp.to_string());
    }
    if let Some(nace) = non_empty(&enhet["naeringskode1"], "beskrivelse") {
        let code = non_empty(&enhet["naeringskode1"], "kode").unwrap_or("");
        org = org.prop("no.industry", &if code.is_empty() { nace.to_string() } else { format!("{code} {nace}") });
    }
    if enhet["konkurs"].as_bool() == Some(true) {
        org = org.prop("no.bankrupt", "yes");
    }
    if enhet["underAvvikling"].as_bool() == Some(true) {
        org = org.prop("no.in_liquidation", "yes");
    }
    if let Some(hist) = enhet["historiskeNavn"].as_array() {
        let prev: Vec<&str> = hist.iter().filter_map(|h| non_empty(h, "navn")).collect();
        if !prev.is_empty() {
            org = org.prop("no.former_names", &prev.join(" | "));
        }
    }
    out.push(org);

    if !(input.kind == EntityKind::CompanyNumber && parse_no_orgnr(&input.value).as_deref() == Some(orgnr)) {
        out.push(
            Draft::entity(EntityKind::CompanyNumber, orgnr)
                .label(&format!("NO {orgnr}"))
                .link("registered_number_of", Direction::Outgoing, org_ref.clone())
                .prop("registry", "Brønnøysundregistrene")
                .prop("source", "Brønnøysundregistrene")
                .quote(&format!("Org.nr {orgnr} -> {name}")),
        );
    }

    if let Some(addr) = brreg_format_address(&enhet["forretningsadresse"]).or_else(|| brreg_format_address(&enhet["postadresse"])) {
        out.push(
            Draft::entity(EntityKind::Location, &addr)
                .link("headquartered_at", Direction::Incoming, org_ref.clone())
                .prop("country", "NO")
                .prop("source", "Brønnøysundregistrene")
                .quote(&format!("{name} address: {addr}")),
        );
    }

    if let Some(site) = non_empty(enhet, "hjemmeside").and_then(|u| clean_http_url(u, true)) {
        if let Ok(uri) = site.parse::<ureq::http::Uri>() {
            if let Some(host) = uri.host() {
                let dom = host.trim_start_matches("www.").to_ascii_lowercase();
                if dom.contains('.') {
                    out.push(
                        Draft::entity(EntityKind::Domain, &dom)
                            .link("website_of", Direction::Outgoing, org_ref)
                            .prop("source", "Brønnøysundregistrene")
                            .quote(&format!("{name} website: {dom}")),
                    );
                }
            }
        }
    }
    out
}

/// Parse `/enheter/{orgnr}/roller` roles (managing director, board chair/members, auditor).
pub fn brreg_roller_parse(v: &Value, company_name: &str) -> Vec<Draft> {
    let Some(groups) = v["rollegrupper"].as_array() else { return Vec::new() };
    let org_ref = EntityRef::Key { kind: EntityKind::Organisation, value: company_name.to_string() };
    let mut out = Vec::new();

    for grp in groups {
        let changed = non_empty(grp, "sistEndret");
        for role in grp["roller"].as_array().into_iter().flatten().take(25) {
            let resigned = role["avregistrert"].as_bool() == Some(true);
            let role_desc = non_empty(&role["type"], "beskrivelse")
                .or_else(|| non_empty(&role["type"], "kode"))
                .unwrap_or("Role");
            let role_label = if resigned { format!("{role_desc} (former)") } else { role_desc.to_string() };

            if role["person"].is_object() {
                let navn = &role["person"]["navn"];
                let Some(full) = join_non_empty(
                    &[non_empty(navn, "fornavn"), non_empty(navn, "mellomnavn"), non_empty(navn, "etternavn")],
                    " ",
                ) else {
                    continue;
                };
                let mut d = Draft::entity(EntityKind::Person, &full)
                    .link("officer_of", Direction::Outgoing, org_ref.clone())
                    .prop("role", &role_label)
                    .prop("source", "Brønnøysundregistrene")
                    .quote(&format!("{full} — {role_label} at {company_name}"));
                if let Some(dob) = non_empty(&role["person"], "fodselsdato") {
                    d = d.prop("person.birth_date", dob);
                }
                if let Some(c) = changed {
                    d = set_occurred_at(d, c);
                }
                out.push(d);
            } else if role["enhet"].is_object() {
                let enhet = &role["enhet"];
                let names: Vec<&str> = enhet["navn"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                let cname = names.join(" ").trim().to_string();
                if cname.is_empty() {
                    continue;
                }
                let mut d = Draft::entity(EntityKind::Organisation, &cname)
                    .link("corporate_officer_of", Direction::Outgoing, org_ref.clone())
                    .prop("role", &role_label)
                    .prop("source", "Brønnøysundregistrene")
                    .quote(&format!("{cname} — {role_label} at {company_name}"));
                if let Some(corg) = non_empty(enhet, "organisasjonsnummer") {
                    d = d.prop("no.orgnr", corg);
                }
                if let Some(c) = changed {
                    d = set_occurred_at(d, c);
                }
                out.push(d);
            }
        }
    }
    out
}

impl Lookup for NorwayBrreg {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let q = input.value.trim();
        if q.len() < 2 {
            return Err("enter a Norwegian company name or 9-digit org number".into());
        }
        let mut out = LookupOutput::default();
        let mut matched: Vec<(String, String)> = Vec::new();

        if let Some(orgnr) = parse_no_orgnr(number_in_name(q, "org.nr ").unwrap_or(q)) {
            let url = format!("https://data.brreg.no/enhetsregisteret/api/enheter/{orgnr}");
            let r = net.get(&self.spec.source, &url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
            if r.status == 404 {
                out.add_evidence(RawEvidence::from_http(&format!("Brønnøysund lookup for {orgnr} (not found)"), &r));
                out.notes.push(format!("Brønnøysundregistrene: no entity with org.nr {orgnr}."));
                return Ok(out);
            }
            if r.status != 200 {
                return Err(format!("Brønnøysundregistrene returned HTTP {}", r.status));
            }
            let v = parse_json(&r, "Brønnøysundregistrene")?;
            let ev = out.add_evidence(RawEvidence::from_http(&format!("Brønnøysund entity {orgnr}"), &r));
            for d in brreg_enhet_parse(&v, input, &[]) {
                out.results.push(d.evidence(ev));
            }
            if let Some(name) = non_empty(&v, "navn") {
                matched.push((orgnr, name.to_string()));
            }
        } else {
            let size = result_limit().clamp(1, 5);
            let url = format!("https://data.brreg.no/enhetsregisteret/api/enheter?navn={}&size={size}", encode_component(q));
            let r = net.get(&self.spec.source, &url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
            if r.status != 200 {
                return Err(format!("Brønnøysundregistrene returned HTTP {}", r.status));
            }
            let v = parse_json(&r, "Brønnøysundregistrene")?;
            let ev = out.add_evidence(RawEvidence::from_http(&format!("Brønnøysund search for {q}"), &r));
            let found = || v["_embedded"]["enheter"].as_array().into_iter().flatten();
            let names: Vec<&str> = found().filter_map(|e| non_empty(e, "navn")).collect();
            for e in found().take(size) {
                for d in brreg_enhet_parse(e, input, &names) {
                    out.results.push(d.evidence(ev));
                }
                if let Some(orgnr) = non_empty(e, "organisasjonsnummer") {
                    if matched.len() < 2 {
                        matched.push((orgnr.to_string(), brreg_item_name(e, orgnr, &names)));
                    }
                }
            }
        }

        // Fetch public roles (`/roller`) for the top matched entity (up to 2).
        for (orgnr, name) in matched {
            if !orgnr.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let rurl = format!("https://data.brreg.no/enhetsregisteret/api/enheter/{orgnr}/roller");
            if let Ok(rr) = net.get(&self.spec.source, &rurl, "application/json", self.spec.min_interval) {
                if rr.status == 200 {
                    if let Ok(rv) = parse_json(&rr, "Brønnøysund roles") {
                        let ev_r = out.add_evidence(RawEvidence::from_http(&format!("Brønnøysund roles for {name} ({orgnr})"), &rr));
                        for d in brreg_roller_parse(&rv, &name) {
                            out.results.push(d.evidence(ev_r));
                        }
                    }
                }
            }
        }

        if out.results.is_empty() {
            out.notes.push("Brønnøysundregistrene returned no matching Norwegian companies.".into());
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 3. UK Companies House (Free API key — HTTP Basic Auth)
// ---------------------------------------------------------------------------

const UK_CH_BASE: &str = "https://api.company-information.service.gov.uk";

pub struct UkCompaniesHouse {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl UkCompaniesHouse {
    pub fn new() -> UkCompaniesHouse {
        UkCompaniesHouse {
            spec: spec(
                "uk-companies-house",
                "UK Companies House",
                "Searches the UK Companies House register for company profiles, registered offices, officers/directors and Persons with Significant Control (beneficial owners). Needs a free API key.",
                vec![EntityKind::Organisation, EntityKind::CompanyNumber],
                "Contacts the official UK Companies House API (api.company-information.service.gov.uk), not the target.",
                "uk-companies-house",
                600,
                "https://developer-specs.company-information.service.gov.uk/",
                Some(Grading::new(Reliability::A, Credibility::Confirmed)),
            ),
            key: Mutex::new(None),
        }
    }
}

impl Default for UkCompaniesHouse {
    fn default() -> Self {
        Self::new()
    }
}

/// Recognise a canonical UK Companies House number (8 digits, or 2 letters + 6 digits
/// such as `SC123456`, `NI012345`, `OC301540`, `FC012345`).
pub fn parse_uk_company_number(raw: &str) -> Option<String> {
    let s: String = raw.trim().chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase();
    if s.len() == 8 && s.chars().all(|c| c.is_ascii_digit()) {
        return Some(s);
    }
    if s.len() == 8
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.as_bytes()[1].is_ascii_alphabetic()
        && s[2..].chars().all(|c| c.is_ascii_digit())
    {
        return Some(s);
    }
    None
}

fn uk_ch_basic_auth(api_key: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{}:", api_key.trim()));
    format!("Basic {encoded}")
}

fn uk_format_address(addr: &Value) -> Option<String> {
    if !addr.is_object() {
        return None;
    }
    join_non_empty(
        &[
            non_empty(addr, "premises"),
            non_empty(addr, "address_line_1"),
            non_empty(addr, "address_line_2"),
            non_empty(addr, "locality"),
            non_empty(addr, "region"),
            non_empty(addr, "postal_code"),
            non_empty(addr, "country"),
        ],
        ", ",
    )
}

fn uk_ch_name(v: &Value) -> Option<&str> {
    non_empty(v, "company_name").or_else(|| non_empty(v, "title"))
}

/// The name of a company's item. `names` are the names in the same answer: a
/// dissolved company can share its name with a live one, and they stay apart.
fn uk_ch_item_name(v: &Value, num: &str, names: &[&str]) -> String {
    own_name(uk_ch_name(v).unwrap_or(num), &format!("UK {num}"), names, same_organisation)
}

pub fn uk_ch_company_parse(v: &Value, input: &RunInput, names: &[&str]) -> Vec<Draft> {
    let Some(num) = non_empty(v, "company_number") else { return Vec::new() };
    let name = uk_ch_item_name(v, num, names);
    let name = name.as_str();
    let me = input_ref(input);
    let org_ref = EntityRef::Key { kind: EntityKind::Organisation, value: name.to_string() };
    let mut out = Vec::new();

    let mut org = Draft::entity(EntityKind::Organisation, name)
        .link("registry_match", Direction::Incoming, me)
        .prop("uk_ch.company_number", num)
        .prop("jurisdiction", "GB")
        .prop("source", "UK Companies House")
        .quote(&format!("{name} (UK Co. No. {num})"));
    for (k, pk) in [
        ("company_status", "uk_ch.status"),
        ("type", "uk_ch.type"),
        ("company_type", "uk_ch.type"),
        ("date_of_creation", "uk_ch.incorporated"),
        ("date_of_cessation", "uk_ch.dissolved"),
        ("jurisdiction", "uk_ch.jurisdiction"),
    ] {
        if let Some(s) = non_empty(v, k) {
            org = org.prop(pk, s);
        }
    }
    if let Some(sics) = v["sic_codes"].as_array() {
        let list: Vec<&str> = sics.iter().filter_map(Value::as_str).collect();
        if !list.is_empty() {
            org = org.prop("uk_ch.sic_codes", &list.join(", "));
        }
    }
    if let Some(created) = non_empty(v, "date_of_creation") {
        org = set_occurred_at(org, created);
    }
    out.push(org);

    if !(input.kind == EntityKind::CompanyNumber && parse_uk_company_number(&input.value).as_deref() == Some(num)) {
        out.push(
            Draft::entity(EntityKind::CompanyNumber, num)
                .label(&format!("UK {num}"))
                .link("registered_number_of", Direction::Outgoing, org_ref.clone())
                .prop("registry", "UK Companies House")
                .prop("source", "UK Companies House")
                .quote(&format!("UK Companies House {num} -> {name}")),
        );
    }

    let addr_val = if v["registered_office_address"].is_object() {
        &v["registered_office_address"]
    } else {
        &v["address"]
    };
    if let Some(addr) = uk_format_address(addr_val) {
        out.push(
            Draft::entity(EntityKind::Location, &addr)
                .link("registered_office", Direction::Incoming, org_ref)
                .prop("country", "GB")
                .prop("source", "UK Companies House")
                .quote(&format!("{name} registered office: {addr}")),
        );
    }
    out
}

pub fn uk_ch_officers_parse(v: &Value, company_name: &str) -> Vec<Draft> {
    let Some(items) = v["items"].as_array() else { return Vec::new() };
    let org_ref = EntityRef::Key { kind: EntityKind::Organisation, value: company_name.to_string() };
    let mut out = Vec::new();

    for o in items.iter().take(25) {
        let Some(name) = non_empty(o, "name") else { continue };
        let role = non_empty(o, "officer_role").unwrap_or("officer");
        let is_corp = role.contains("corporate") || o["identification"].is_object();
        let kind = if is_corp { EntityKind::Organisation } else { EntityKind::Person };
        let link = if is_corp { "corporate_officer_of" } else { "officer_of" };
        let resigned = non_empty(o, "resigned_on");
        let role_str = match resigned {
            Some(r) => format!("{role} (resigned {r})"),
            None => role.to_string(),
        };
        let mut d = Draft::entity(kind, name)
            .link(link, Direction::Outgoing, org_ref.clone())
            .prop("role", &role_str)
            .prop("source", "UK Companies House")
            .quote(&format!("{name} — {role_str} at {company_name}"));
        if let Some(app) = non_empty(o, "appointed_on") {
            d = d.prop("uk_ch.appointed_on", app);
            d = set_occurred_at(d, app);
        }
        if let Some(r) = resigned {
            d = d.prop("uk_ch.resigned_on", r);
        }
        if let Some(nat) = non_empty(o, "nationality") {
            d = d.prop("person.nationality", nat);
        }
        if let Some(occ) = non_empty(o, "occupation") {
            d = d.prop("person.occupation", occ);
        }
        if let (Some(yr), Some(mo)) = (o["date_of_birth"]["year"].as_u64(), o["date_of_birth"]["month"].as_u64()) {
            d = d.prop("person.birth_date", &format!("{yr:04}-{mo:02}"));
        }
        out.push(d);
    }
    out
}

pub fn uk_ch_psc_parse(v: &Value, company_name: &str) -> Vec<Draft> {
    let Some(items) = v["items"].as_array() else { return Vec::new() };
    let org_ref = EntityRef::Key { kind: EntityKind::Organisation, value: company_name.to_string() };
    let mut out = Vec::new();

    for p in items.iter().take(25) {
        let Some(name) = non_empty(p, "name") else { continue };
        let pkind = non_empty(p, "kind").unwrap_or("");
        let is_corp = pkind.contains("corporate") || pkind.contains("legal-person");
        let kind = if is_corp { EntityKind::Organisation } else { EntityKind::Person };
        let natures: Vec<&str> = p["natures_of_control"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let ceased = non_empty(p, "ceased_on");
        let mut d = Draft::entity(kind, name)
            .link("beneficial_owner_of", Direction::Outgoing, org_ref.clone())
            .prop("uk_ch.psc_kind", pkind)
            .prop("source", "UK Companies House")
            .quote(&format!("{name} — PSC of {company_name}"));
        if !natures.is_empty() {
            d = d.prop("uk_ch.natures_of_control", &natures.join(", "));
        }
        if let Some(n) = non_empty(p, "notified_on") {
            d = d.prop("uk_ch.notified_on", n);
            d = set_occurred_at(d, n);
        }
        if let Some(c) = ceased {
            d = d.prop("uk_ch.ceased_on", c);
        }
        if let Some(nat) = non_empty(p, "nationality") {
            d = d.prop("person.nationality", nat);
        }
        if let Some(cor) = non_empty(p, "country_of_residence") {
            d = d.prop("person.country_of_residence", cor);
        }
        out.push(d);
    }
    out
}

impl Lookup for UkCompaniesHouse {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = keys.get("uk_companies_house").cloned();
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
            .ok_or("UK Companies House needs a free API key: add it in Settings, Sources")?;
        let auth = uk_ch_basic_auth(&key);
        let q = input.value.trim();
        if q.len() < 2 {
            return Err("enter a UK company name or 8-character Companies House number".into());
        }

        let mut out = LookupOutput::default();
        let mut target_company: Option<(String, String)> = None;

        if let Some(num) = parse_uk_company_number(number_in_name(q, "UK ").unwrap_or(q)) {
            let url = format!("{UK_CH_BASE}/company/{num}");
            let r = net
                .get_with(&self.spec.source, &url, "application/json", &[("Authorization", &auth)], self.spec.min_interval)
                .map_err(|e| e.to_string())?;
            if r.status == 401 || r.status == 403 {
                return Err("UK Companies House refused the API key".into());
            }
            if r.status == 404 {
                out.add_evidence(RawEvidence::from_http(&format!("UK Companies House {num} (not found)"), &r));
                out.notes.push(format!("UK Companies House: no company {num}."));
                return Ok(out);
            }
            if r.status != 200 {
                return Err(format!("UK Companies House returned HTTP {}", r.status));
            }
            let v = parse_json(&r, "UK Companies House")?;
            let ev = out.add_evidence(RawEvidence::from_http(&format!("UK Companies House profile {num}"), &r));
            for d in uk_ch_company_parse(&v, input, &[]) {
                out.results.push(d.evidence(ev));
            }
            let cname = non_empty(&v, "company_name").unwrap_or(&num).to_string();
            target_company = Some((num, cname));
        } else {
            let items = result_limit().clamp(1, 5);
            let url = format!("{UK_CH_BASE}/search/companies?q={}&items_per_page={items}", encode_component(q));
            let r = net
                .get_with(&self.spec.source, &url, "application/json", &[("Authorization", &auth)], self.spec.min_interval)
                .map_err(|e| e.to_string())?;
            if r.status == 401 || r.status == 403 {
                return Err("UK Companies House refused the API key".into());
            }
            if r.status != 200 {
                return Err(format!("UK Companies House search returned HTTP {}", r.status));
            }
            let v = parse_json(&r, "UK Companies House search")?;
            let ev = out.add_evidence(RawEvidence::from_http(&format!("UK Companies House search for {q}"), &r));
            let found = || v["items"].as_array().into_iter().flatten();
            let names: Vec<&str> = found().filter_map(uk_ch_name).collect();
            for item in found().take(items) {
                for d in uk_ch_company_parse(item, input, &names) {
                    out.results.push(d.evidence(ev));
                }
                if target_company.is_none() {
                    if let Some(num) = non_empty(item, "company_number") {
                        if parse_uk_company_number(num).is_some() {
                            target_company = Some((num.to_string(), uk_ch_item_name(item, num, &names)));
                        }
                    }
                }
            }
        }

        if let Some((num, cname)) = target_company {
            let off_url = format!("{UK_CH_BASE}/company/{num}/officers?items_per_page=25");
            if let Ok(ro) = net.get_with(&self.spec.source, &off_url, "application/json", &[("Authorization", &auth)], self.spec.min_interval) {
                if ro.status == 200 {
                    if let Ok(vo) = parse_json(&ro, "UK Companies House officers") {
                        let ev_o = out.add_evidence(RawEvidence::from_http(&format!("UK Companies House officers for {cname} ({num})"), &ro));
                        for d in uk_ch_officers_parse(&vo, &cname) {
                            out.results.push(d.evidence(ev_o));
                        }
                    }
                }
            }
            let psc_url = format!("{UK_CH_BASE}/company/{num}/persons-with-significant-control?items_per_page=25");
            if let Ok(rp) = net.get_with(&self.spec.source, &psc_url, "application/json", &[("Authorization", &auth)], self.spec.min_interval) {
                if rp.status == 200 {
                    if let Ok(vp) = parse_json(&rp, "UK Companies House PSC") {
                        let ev_p = out.add_evidence(RawEvidence::from_http(&format!("UK Companies House PSCs for {cname} ({num})"), &rp));
                        for d in uk_ch_psc_parse(&vp, &cname) {
                            out.results.push(d.evidence(ev_p));
                        }
                    }
                }
            }
        }

        if out.results.is_empty() {
            out.notes.push("UK Companies House returned no matching companies.".into());
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 4. Global Fishing Watch v3 (Maritime Vessels — Free Bearer Token)
// ---------------------------------------------------------------------------

pub struct GlobalFishingWatch {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl GlobalFishingWatch {
    pub fn new() -> GlobalFishingWatch {
        GlobalFishingWatch {
            spec: spec(
                "gfw-vessels",
                "Maritime vessels (Global Fishing Watch)",
                "Searches Global Fishing Watch's public vessel identity database by IMO, MMSI, call sign or ship name for flag history, vessel type, callsign, registered owners and AIS activity dates. Needs a free API token.",
                vec![EntityKind::Vessel],
                "Contacts Global Fishing Watch's public REST API (gateway.api.globalfishingwatch.org), not the vessel.",
                "gfw-vessels",
                1000,
                "https://globalfishingwatch.org/our-apis/documentation#vessels-api",
                Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            ),
            key: Mutex::new(None),
        }
    }
}

impl Default for GlobalFishingWatch {
    fn default() -> Self {
        Self::new()
    }
}

/// What to search for, given the text of a ship's item, and the name that has
/// to fit as well. Two ships can use one radio number (MMSI) or call sign, so
/// the item of a possible match carries both: "DON TITO (MMSI 775998121)".
fn vessel_query(raw: &str) -> (String, Option<&str>) {
    let number = |text: &str, prefix: &str| {
        let digits: String = text.trim().to_ascii_uppercase().strip_prefix(prefix)?.chars().filter(|c| c.is_ascii_digit()).collect();
        // "IMOGENE 7" is a name.
        (digits.len() >= 5).then_some(digits)
    };
    let (name, mark) = split_mark(raw);
    let mark = mark.unwrap_or("");
    if let Some(n) = number(name, "IMO").or_else(|| number(name, "MMSI")).or_else(|| number(mark, "IMO")) {
        (n, None)
    } else if let Some(n) = number(mark, "MMSI").or_else(|| mark.strip_prefix("call sign ").map(str::to_string)) {
        (n, Some(name))
    } else {
        (raw.trim().to_string(), None)
    }
}

/// Clean an IMO, MMSI, callsign or vessel name into a GFW search query.
pub fn normalize_vessel_query(raw: &str) -> String {
    vessel_query(raw).0
}

/// One ship in an answer of Global Fishing Watch. An entry holds several
/// records of its ship: what its radio sent under each name and flag it had,
/// and what registers say. A ship can also come as several entries.
struct GfwShip<'a> {
    /// Its place in the answer, which lists the best matches first.
    place: usize,
    entries: Vec<&'a Value>,
}

impl<'a> GfwShip<'a> {
    /// The ships of an answer.
    fn all(answer: &'a Value) -> Vec<GfwShip<'a>> {
        let entries = answer["entries"].as_array().into_iter().flatten().enumerate();
        let mut found: Vec<GfwShip> = entries.map(|(place, e)| GfwShip { place, entries: vec![e] }).collect();
        // Those with an IMO number come first, so that the others join them.
        found.sort_by_key(|s| s.imos().is_empty());
        let mut ships: Vec<GfwShip> = Vec::new();
        for ship in found {
            match ships.iter_mut().find(|s| s.is(&ship)) {
                Some(s) => {
                    s.place = s.place.min(ship.place);
                    s.entries.extend(ship.entries);
                }
                None => ships.push(ship),
            }
        }
        ships.sort_by_key(|s| s.place);
        ships
    }

    /// True when both are one ship. An IMO number stays with a ship for life;
    /// without one it takes the same name and the same radio number or call sign.
    fn is(&self, other: &GfwShip) -> bool {
        let (mine, theirs) = (self.imos(), other.imos());
        if !mine.is_empty() && !theirs.is_empty() {
            return mine.iter().any(|i| theirs.contains(i));
        }
        let same = |a: &Value, b: &Value, field: &str| matches!((non_empty(a, field), non_empty(b, field)), (Some(a), Some(b)) if same_ship(a, b));
        let theirs = other.records();
        self.records().iter().any(|a| theirs.iter().any(|b| same(a, b, "shipname") && (same(a, b, "ssvid") || same(a, b, "callsign"))))
    }

    /// Every record of the ship, the latest first.
    fn records(&self) -> Vec<&'a Value> {
        let lists = self.entries.iter().flat_map(|e| ["selfReportedInfo", "registryInfo"].map(|list| &e[list]));
        let mut records: Vec<&Value> = lists.filter_map(Value::as_array).flatten().collect();
        records.sort_by_key(|r| std::cmp::Reverse(non_empty(r, "transmissionDateTo").unwrap_or("")));
        records
    }

    /// The different values of a field, the latest first.
    fn values(&self, field: &str) -> Vec<&'a str> {
        let mut values: Vec<&str> = Vec::new();
        for v in self.records().into_iter().filter_map(|r| non_empty(r, field)) {
            if !values.iter().any(|x| x.eq_ignore_ascii_case(v)) {
                values.push(v);
            }
        }
        values
    }

    fn imos(&self) -> Vec<&'a str> {
        let is_imo = |i: &&str| i.len() == 7 && i.bytes().all(|b| b.is_ascii_digit()) && *i != "0000000";
        self.values("imo").into_iter().filter(is_imo).collect()
    }

    /// True when the ship has the name, number or call sign of the searched item.
    fn goes_by(&self, searched: &str) -> bool {
        let (query, name) = vessel_query(searched);
        let has = |field: &str, value: &str| self.values(field).iter().any(|v| same_ship(v, value));
        let has_number = ["imo", "ssvid", "callsign"].iter().any(|field| has(field, &query));
        match name {
            Some(name) => has_number && has("shipname", name),
            None => has_number || has("shipname", &query),
        }
    }

    /// The value and label of its own item, when it is only a possible match.
    fn item(&self) -> Option<(String, String)> {
        let first = |field: &str| self.values(field).first().copied();
        let name = first("shipname");
        if let Some(imo) = self.imos().first() {
            let value = format!("IMO {imo}");
            return Some((value.clone(), name.map_or(value.clone(), |n| format!("{n} ({value})"))));
        }
        let mark = first("ssvid").map(|m| format!("MMSI {m}")).or_else(|| first("callsign").map(|c| format!("call sign {c}"))).or_else(|| first("flag").map(str::to_string));
        let value = match (name, mark) {
            (Some(name), Some(mark)) => format!("{name} ({mark})"),
            (name, mark) => name.map(str::to_string).or(mark)?,
        };
        Some((value.clone(), value))
    }

    fn properties(&self) -> Vec<(String, String)> {
        let mut props: Vec<(String, String)> = Vec::new();
        props.extend(self.values("shipname").into_iter().map(|n| ("vessel.name".into(), n.into())));
        props.extend(self.imos().into_iter().map(|i| ("vessel.imo".into(), format!("IMO {i}"))));
        for (key, field) in [("vessel.mmsi", "ssvid"), ("vessel.flag", "flag"), ("vessel.callsign", "callsign")] {
            props.extend(self.values(field).into_iter().map(|v| (key.into(), v.into())));
        }
        let sent = |field| self.entries.iter().filter_map(|e| e["selfReportedInfo"].as_array()).flatten().filter_map(move |r| non_empty(r, field));
        props.extend(sent("transmissionDateFrom").min().map(|d| ("gfw.first_transmission".into(), d.into())));
        props.extend(sent("transmissionDateTo").max().map(|d| ("gfw.last_transmission".into(), d.into())));
        for (key, field) in [("vessel.types", "shiptypes"), ("vessel.geartypes", "geartypes")] {
            let mut types: Vec<&str> = Vec::new();
            let combined = self.entries.iter().filter_map(|e| e["combinedSourcesInfo"].as_array()).flatten();
            for t in combined.filter_map(|c| c[field].as_array()).flatten().filter_map(|t| non_empty(t, "name")) {
                if !types.contains(&t) {
                    types.push(t);
                }
            }
            if !types.is_empty() {
                props.push((key.into(), types.join(", ")));
            }
        }
        props
    }

    /// Its registered owners, each once.
    fn owners(&self) -> Vec<(&'a str, &'a Value)> {
        let mut owners: Vec<(&str, &Value)> = Vec::new();
        for o in self.entries.iter().filter_map(|e| e["registryOwners"].as_array()).flatten() {
            let Some(name) = non_empty(o, "name") else { continue };
            if !owners.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
                owners.push((name, o));
            }
        }
        owners.truncate(10);
        owners
    }
}

/// The searched ship's details, or possible matches and a note when several
/// ships carry its name or number, or none does.
pub fn gfw_vessels_parse(v: &Value, input: &RunInput, limit: usize) -> (Vec<Draft>, Option<String>) {
    let me = input_ref(input);
    let mut out = Vec::new();
    let ship = match settle(GfwShip::all(v), |s| s.goes_by(&input.value)) {
        Found::One(ship) => ship,
        Found::Unsettled { candidates, same } => {
            let mut listed: Vec<String> = Vec::new();
            for ship in &candidates {
                let Some((value, label)) = ship.item() else { continue };
                if listed.len() == limit.clamp(1, 10) || listed.contains(&value) || value.eq_ignore_ascii_case(input.value.trim()) {
                    continue;
                }
                let mut d = Draft::entity(EntityKind::Vessel, &value)
                    .label(&label)
                    .link("possible_match", Direction::Incoming, me.clone())
                    .prop("source", "Global Fishing Watch")
                    .quote(&format!("Global Fishing Watch vessel: {label}"));
                for (key, val) in ship.properties() {
                    d = d.prop(&key, &val);
                }
                for (owner, _) in ship.owners() {
                    d = d.prop("vessel.owner", owner);
                }
                out.push(d);
                listed.push(value);
            }
            let note = (!listed.is_empty()).then(|| unsettled_note("Global Fishing Watch", &normalize_vessel_query(&input.value), same, listed.len(), candidates.len()));
            return (out, note);
        }
    };

    let name = ship.values("shipname").first().copied().unwrap_or("vessel");
    out.push(Draft::properties(me.clone(), ship.properties()).quote(&format!("Global Fishing Watch vessel: {name}")));

    // Cross-link the other numbers it goes by.
    let searched = normalize_vessel_query(&input.value);
    for imo in ship.imos().into_iter().filter(|i| **i != searched) {
        out.push(
            Draft::entity(EntityKind::Vessel, &format!("IMO {imo}"))
                .label(&format!("{name} (IMO {imo})"))
                .link("same_vessel", Direction::Incoming, me.clone())
                .prop("source", "Global Fishing Watch")
                .quote(&format!("IMO {imo} ({name})")),
        );
    }
    for mmsi in ship.values("ssvid").into_iter().filter(|m| **m != searched) {
        let d = Draft::entity(EntityKind::Vessel, mmsi)
            .label(&format!("MMSI {mmsi}"))
            .link("same_vessel", Direction::Incoming, me.clone())
            .prop("source", "Global Fishing Watch")
            .quote(&format!("MMSI {mmsi} ({name})"));
        let first = ship.records().into_iter().filter(|r| non_empty(r, "ssvid") == Some(mmsi)).filter_map(|r| non_empty(r, "transmissionDateFrom")).min();
        out.push(set_occurred_at(d, first.unwrap_or("")));
    }
    for flag in ship.values("flag") {
        out.push(
            Draft::entity(EntityKind::Location, flag)
                .link("flagged_in", Direction::Incoming, me.clone())
                .prop("source", "Global Fishing Watch")
                .quote(&format!("Flag state: {flag}")),
        );
    }
    for (owner, record) in ship.owners() {
        let mut d = Draft::entity(EntityKind::Organisation, owner)
            .link("owner_of", Direction::Outgoing, me.clone())
            .prop("source", "Global Fishing Watch")
            .quote(&format!("Registered owner: {owner}"));
        if let Some(of) = non_empty(record, "flag") {
            d = d.prop("owner.flag", of);
        }
        if let Some(df) = non_empty(record, "dateFrom") {
            d = d.prop("owner.from", df);
            d = set_occurred_at(d, df);
        }
        if let Some(dt) = non_empty(record, "dateTo") {
            d = d.prop("owner.to", dt);
        }
        out.push(d);
    }
    (out, None)
}

impl Lookup for GlobalFishingWatch {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = keys.get("gfw_token").cloned();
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
            .ok_or("Global Fishing Watch needs a free API token: add it in Settings, Sources")?;
        let query = normalize_vessel_query(&input.value);
        if query.chars().count() < 3 {
            return Err("enter an IMO number, MMSI, call sign, or vessel name (at least 3 characters)".into());
        }
        // 50 is the most it gives: enough to see whether a name is unique.
        let url = format!(
            "https://gateway.api.globalfishingwatch.org/v3/vessels/search?query={}&datasets[0]=public-global-vessel-identity:latest&includes[0]=OWNERSHIP&limit=50",
            encode_component(&query)
        );
        let auth = format!("Bearer {}", key.trim());
        let r = net
            .get_with(&self.spec.source, &url, "application/json", &[("Authorization", &auth)], self.spec.min_interval)
            .map_err(|e| e.to_string())?;
        if r.status == 401 || r.status == 403 {
            return Err("Global Fishing Watch refused the API token".into());
        }
        if r.status != 200 {
            return Err(format!("Global Fishing Watch returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "Global Fishing Watch")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("Global Fishing Watch vessel search for {query}"), &r));
        let (drafts, note) = gfw_vessels_parse(&v, input, result_limit());
        out.results.extend(drafts.into_iter().map(|d| d.evidence(ev)));
        out.notes.extend(note);
        if out.results.is_empty() {
            out.notes.push("Global Fishing Watch returned no matching vessels.".into());
        }
        Ok(out)
    }
}
