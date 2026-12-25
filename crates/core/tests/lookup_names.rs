//! A lookup that searches a register by name must never hand one
//! organisation's or person's details to another. Every test runs a lookup on
//! saved answers, applies the results to a case and looks at what the searched
//! item received. All names in the made-up answers are fictional.

mod common;

use bananalyst_core::case::Case;
use bananalyst_core::lookup::corporate_eu::normalize_vessel_query;
use bananalyst_core::model::*;
use bananalyst_core::net::encode_component;
use serde_json::{json, Value};

/// A case after one lookup on one item.
struct Searched {
    case: Case,
    id: Id,
    notes: String,
}

/// Run a lookup on `name` with these saved answers (address, answer), and
/// accept everything it proposes. Asking for any other address is an error.
fn search(lookup: &str, kind: EntityKind, name: &str, answers: &[(String, Value)]) -> Searched {
    let mut case = Case::new("Names", "S.A.");
    let id = case.add_entity_manual(kind, name, None).unwrap();
    let notes = common::look_up(&mut case, lookup, kind, name, answers).unwrap();
    Searched { case, id, notes }
}

impl Searched {
    /// The links of the searched item, as "kind other item", without those
    /// that only say "this could be it".
    fn links(&self) -> Vec<String> {
        self.all_links().into_iter().filter(|l| !["possible_match ", "registry_match ", "aleph_match "].iter().any(|k| l.starts_with(k))).collect()
    }
    fn all_links(&self) -> Vec<String> {
        let name = |id| self.case.entity(id).unwrap().value.clone();
        self.case.relationships_of(self.id).map(|r| format!("{} {}", r.kind, name(if r.from == self.id { r.to } else { r.from }))).collect()
    }
    fn property(&self, key: &str) -> Option<&str> {
        self.case.entity(self.id).unwrap().property(key)
    }
    /// The values one item holds under a key.
    fn values(&self, kind: EntityKind, name: &str, key: &str) -> Vec<&str> {
        let e = self.case.find_entity(kind, name).unwrap_or_else(|| panic!("no item called {name}"));
        e.properties.iter().filter(|p| p.key == key).map(|p| p.value.as_str()).collect()
    }
    /// Nothing but possible matches reached the searched item.
    fn assert_untouched(&self) {
        let e = self.case.entity(self.id).unwrap();
        assert!(e.properties.is_empty(), "details of another record were added: {:?}", e.properties);
        assert_eq!(self.links(), Vec::<String>::new());
    }
}

const ORG: EntityKind = EntityKind::Organisation;
const PERSON: EntityKind = EntityKind::Person;
const SHIP: EntityKind = EntityKind::Vessel;

fn fixture(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/lookups/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn sec_search(name: &str) -> String {
    format!("https://efts.sec.gov/LATEST/search-index?q={}&forms=10-K,10-Q,20-F,8-K,DEF%2014A,13F-HR,D,N-PX", encode_component(&format!("\"{name}\"")))
}

#[test]
fn sec_details_go_only_to_the_company_of_that_name() {
    // Apple's filings mention the searched company; that does not make it Apple.
    let s = search("sec-edgar", ORG, "Harbor Lane Ltd", &[(sec_search("Harbor Lane Ltd"), fixture("sec_edgar_efts.json"))]);
    s.assert_untouched();
    assert_eq!(s.all_links(), ["possible_match Apple Inc."]);
    assert_eq!(s.values(ORG, "Apple Inc.", "sec.cik"), ["0000320193"]);
    assert!(s.notes.contains("no record under exactly the name 'Harbor Lane Ltd'"), "{}", s.notes);

    let governance = format!("https://efts.sec.gov/LATEST/search-index?q={}&forms=DEF%2014A,13F-HR,D,N-PX,10-K", encode_component("\"Harbor Lane Ltd\""));
    search("sec-edgar-filings", ORG, "Harbor Lane Ltd", &[(governance, fixture("sec_edgar_efts.json"))]).assert_untouched();

    // The company itself is found, also behind another filer of the same filing.
    let hits = json!({"hits": {"hits": [
        {"_source": {"ciks": ["0001999999"], "display_names": ["Orchard Fund LP  (CIK 0001999999)"]}},
        {"_source": {"ciks": ["0001999999", "0000320193"], "display_names": ["Orchard Fund LP  (CIK 0001999999)", "Apple Inc.  (AAPL)  (CIK 0000320193)"]}}
    ]}});
    let submissions = ("https://data.sec.gov/submissions/CIK0000320193.json".to_string(), fixture("sec_edgar_submissions.json"));
    let s = search("sec-edgar", ORG, "APPLE INC", &[(sec_search("APPLE INC"), hits), submissions.clone()]);
    assert_eq!(s.property("sec.tickers"), Some("AAPL"));
    assert!(!s.all_links().iter().any(|l| l.contains("Orchard")), "{:?}", s.all_links());

    // Two filers of one name stay two items, and each opens its own record.
    let twins = json!({"hits": {"hits": [
        {"_source": {"ciks": ["0000320193"], "display_names": ["Harbor Lane Inc  (CIK 0000320193)"]}},
        {"_source": {"ciks": ["0001999999"], "display_names": ["HARBOR LANE INC /DE/  (HRBR)  (CIK 0001999999)"]}}
    ]}});
    let s = search("sec-edgar", ORG, "Harbor Lane Inc", &[(sec_search("Harbor Lane Inc"), twins)]);
    s.assert_untouched();
    assert_eq!(s.all_links(), ["possible_match Harbor Lane Inc (CIK 0000320193)", "possible_match HARBOR LANE INC (CIK 0001999999)"]);
    assert!(s.notes.contains("has 2 records under the name"), "{}", s.notes);
    let s = search("sec-edgar", ORG, "Harbor Lane Inc (CIK 0000320193)", &[submissions]);
    assert_eq!(s.property("sec.tickers"), Some("AAPL"));
}

#[test]
fn a_charity_does_not_receive_the_tax_number_of_a_similar_one() {
    let url = "https://projects.propublica.org/nonprofits/api/v2/search.json?q=Hope%20Foundation".to_string();
    let org = |name: &str, ein: u64, city: &str| json!({"name": name, "ein": ein, "city": city, "state": "OH"});
    let ohio = org("HOPE FOUNDATION OF OHIO", 311111111, "DAYTON");
    let s = search("propublica-990", ORG, "Hope Foundation", &[(url.clone(), json!({"organizations": [ohio.clone()]}))]);
    s.assert_untouched();
    assert_eq!(s.values(ORG, "HOPE FOUNDATION OF OHIO", "irs990.ein"), ["31-1111111"]);

    // Two of the same name: neither is taken, and they are not mixed up.
    let two = json!({"organizations": [org("HOPE FOUNDATION", 311111112, "AKRON"), ohio.clone(), org("HOPE FOUNDATION INC", 311111113, "TOLEDO")]});
    let s = search("propublica-990", ORG, "HOPE FOUNDATION", &[(url.replace("Hope%20Foundation", "HOPE%20FOUNDATION"), two)]);
    s.assert_untouched();
    assert_eq!(s.values(ORG, "HOPE FOUNDATION (EIN 31-1111112)", "irs990.location"), ["AKRON, OH"]);
    assert_eq!(s.values(ORG, "HOPE FOUNDATION INC (EIN 31-1111113)", "irs990.location"), ["TOLEDO, OH"]);

    // One of that name: it is the one, wherever it stands in the list.
    let record = json!({"organization": {"name": "HOPE FOUNDATION INC", "ein": 311111113, "city": "TOLEDO"}});
    let own_url = "https://projects.propublica.org/nonprofits/api/v2/organizations/311111113.json".to_string();
    let one = json!({"organizations": [ohio, org("HOPE FOUNDATION INC", 311111113, "TOLEDO")]});
    let s = search("propublica-990", ORG, "Hope Foundation", &[(url, one), (own_url.clone(), record.clone())]);
    assert_eq!(s.property("irs990.ein"), Some("31-1111113"));
    let s = search("propublica-990", ORG, "HOPE FOUNDATION INC (EIN 31-1111113)", &[(own_url, record)]);
    assert_eq!(s.property("irs990.ein"), Some("31-1111113"));
}

#[test]
fn donations_go_only_to_the_donor_of_that_name() {
    let url = |name: &str| format!("https://api.open.fec.gov/v1/schedules/schedule_a/?contributor_name={}&sort=-contribution_receipt_date&per_page=20", encode_component(name));
    let gift = |donor: &str, city: &str, committee: &str, amount: f64| {
        json!({"contributor_name": donor, "contributor_city": city, "contributor_state": "TX", "contributor_employer": "SELF", "contribution_receipt_amount": amount,
               "contribution_receipt_date": "2026-03-01", "committee_id": "C00999888", "committee": {"name": committee}})
    };
    let two = json!({"results": [gift("SMITH, JOHN", "AUSTIN", "FUND A", 50.0), gift("SMITH, JOHN", "WACO", "FUND B", 75.0), gift("SMITH, JOHNATHAN", "WACO", "FUND C", 80.0)]});
    let s = search("openfec", PERSON, "John Smith", &[(url("John Smith"), two.clone())]);
    s.assert_untouched();
    assert_eq!(s.all_links(), ["possible_match SMITH, JOHN (AUSTIN, TX)", "possible_match SMITH, JOHN (WACO, TX)"]);
    let gifts_of = |s: &Searched, donor: &str| {
        let id = s.case.find_entity(PERSON, donor).unwrap().id;
        s.case.relationships_of(id).filter(|r| r.kind == "donated_to").map(|r| r.amount.clone().unwrap().value).collect::<Vec<_>>()
    };
    assert_eq!(gifts_of(&s, "SMITH, JOHN (AUSTIN, TX)"), ["50"]);
    assert_eq!(gifts_of(&s, "SMITH, JOHN (WACO, TX)"), ["75"]);
    assert!(s.notes.contains("1 FEC donations by people with other names were left out"), "{}", s.notes);

    // The possible match can be searched by itself.
    let s = search("openfec", PERSON, "SMITH, JOHN (WACO, TX)", &[(url("SMITH, JOHN"), two)]);
    assert_eq!(s.links(), ["donated_to FUND B"]);

    // Employees of a company whose name only contains the searched one.
    let committees = ("https://api.open.fec.gov/v1/committees/?q=Orchard&per_page=5".to_string(), json!({"results": [
        {"committee_id": "C00000001", "name": "ORCHARD VALLEY VOTERS"},
        {"committee_id": "C00000002", "name": "FRUIT GROWERS PAC", "affiliated_committee_name": "ORCHARD, INC."}
    ]}));
    let employer = |name: &str| {
        let mut g = gift("DOE, JANE", "AUSTIN", "FUND A", 50.0);
        g["contributor_employer"] = json!(name);
        g
    };
    let url = "https://api.open.fec.gov/v1/schedules/schedule_a/?contributor_employer=Orchard&sort=-contribution_receipt_date&per_page=20".to_string();
    let s = search("openfec", ORG, "Orchard", &[committees.clone(), (url.clone(), json!({"results": [employer("ORCHARD VALLEY SCHOOL")]}))]);
    assert_eq!(s.links(), ["fec_committee FRUIT GROWERS PAC"]);
    assert_eq!(s.all_links(), ["possible_match ORCHARD VALLEY VOTERS", "fec_committee FRUIT GROWERS PAC", "possible_match ORCHARD VALLEY SCHOOL"]);
    let s = search("openfec", ORG, "Orchard", &[committees, (url, json!({"results": [employer("ORCHARD VALLEY SCHOOL"), employer("Orchard Inc.")]}))]);
    assert_eq!(s.links(), ["fec_committee FRUIT GROWERS PAC", "employed_by DOE, JANE"]);
}

#[test]
fn lobbying_filings_go_only_to_the_client_or_lobbyist_of_that_name() {
    let url = |key: &str, name: &str| format!("https://lda.senate.gov/api/v1/filings/?{key}={}&page_size=15", encode_component(name));
    let filing = |uuid: &str, registrant: &str, client: &str, first: &str, last: &str| {
        json!({"filing_uuid": uuid, "filing_type_display": "1st Quarter", "filing_year": 2026, "income": "40000.00", "registrant": {"name": registrant}, "client": {"name": client},
               "lobbying_activities": [{"lobbyists": [{"lobbyist": {"first_name": first, "last_name": last}, "covered_position": "Chief of Staff"}]}]})
    };
    let ohio = json!({"results": [filing("u1", "CAPITOL PARTNERS", "HOPE FOUNDATION OF OHIO", "Ann", "Example")]});
    let none = (url("registrant_name", "Hope Foundation"), json!({"results": []}));
    let s = search("senate-lda", ORG, "Hope Foundation", &[(url("client_name", "Hope Foundation"), ohio), none]);
    s.assert_untouched();
    assert_eq!(s.all_links(), ["possible_match HOPE FOUNDATION OF OHIO"]);
    let firm = s.case.find_entity(ORG, "CAPITOL PARTNERS").unwrap().id;
    let ohio = s.case.find_entity(ORG, "HOPE FOUNDATION OF OHIO").unwrap().id;
    assert!(s.case.relationships.iter().any(|r| r.kind == "lobbied_on_behalf_of" && r.from == firm && r.to == ohio));

    // A lobbying firm that only appears as a client under a longer name.
    let as_firm = (url("registrant_name", "Hope Foundation"), json!({"results": [filing("u2", "Hope Foundation", "RIVER TRUST", "Ann", "Example")]}));
    let ohio = json!({"results": [filing("u1", "CAPITOL PARTNERS", "HOPE FOUNDATION OF OHIO", "Ann", "Example")]});
    let s = search("senate-lda", ORG, "Hope Foundation", &[(url("client_name", "Hope Foundation"), ohio), as_firm]);
    assert_eq!(s.links(), ["lobbied_on_behalf_of RIVER TRUST", "filed_by Senate LDA u2", "lobbyist_for Ann Example"]);

    // Two lobbyists of one name at two firms, and one with a longer name.
    let two = json!({"results": [
        filing("u3", "CAPITOL PARTNERS", "RIVER TRUST", "John", "Smith"),
        filing("u4", "K STREET GROUP", "LAKE TRUST", "John", "Smith"),
        filing("u5", "K STREET GROUP", "SEA TRUST", "John", "Smithson")
    ]});
    let s = search("senate-lda", PERSON, "John Smith", &[(url("lobbyist_name", "John Smith"), two.clone())]);
    s.assert_untouched();
    assert_eq!(s.all_links(), ["possible_match John Smith (CAPITOL PARTNERS)", "possible_match John Smith (K STREET GROUP)"]);
    let s = search("senate-lda", PERSON, "John Smith (K STREET GROUP)", &[(url("lobbyist_name", "John Smith"), two)]);
    assert_eq!(s.links(), ["lobbied_on_behalf_of LAKE TRUST", "filed_by Senate LDA u4"]);
}

#[test]
fn networks_go_only_to_the_operator_of_that_name() {
    let url = "https://www.peeringdb.com/api/net?name__icontains=Harbor".to_string();
    let net = |asn: u64, org: u64, name: &str, web: &str| json!({"asn": asn, "org_id": org, "name": name, "website": format!("https://{web}")});
    let similar = json!({"data": [net(64500, 1, "Harbor Communications", "harborcomms.example"), net(64501, 2, "Safe Harbor", "safeharbor.example")]});
    let s = search("peeringdb", ORG, "Harbor", &[(url.clone(), similar)]);
    s.assert_untouched();
    assert_eq!(s.all_links(), ["possible_match Harbor Communications", "possible_match Safe Harbor"]);

    // All networks of the one operator of that name are its own.
    let exact = json!({"data": [net(64500, 1, "Harbor Communications", "harborcomms.example"), net(64502, 3, "Harbor, Inc.", "harbor.example"), net(64503, 3, "Harbor Asia", "harbor.example")]});
    let s = search("peeringdb", ORG, "Harbor", &[(url, exact)]);
    assert_eq!(s.all_links(), ["operates_asn AS64502", "website_of harbor.example", "operates_asn AS64503"]);
}

#[test]
fn a_single_answer_with_a_longer_name_is_not_the_searched_company() {
    let url = "https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]=Sample%20Holding&page[size]=20".to_string();
    let record = |lei: &str, name: &str| json!({"id": lei, "attributes": {"lei": lei, "entity": {"legalName": {"name": name}, "jurisdiction": "DE"}}});
    let s = search("gleif", ORG, "Sample Holding", &[(url.clone(), json!({"data": [record("5493001KJTIIGC8Y1R12", "Sample Holding Asia SE")]}))]);
    s.assert_untouched();
    assert_eq!(s.values(ORG, "Sample Holding Asia SE", "lei"), ["5493001KJTIIGC8Y1R12"]);

    let both = json!({"data": [record("2138002P5RNKC5W2JZ46", "Sample Holding Asia SE"), record("5493001KJTIIGC8Y1R12", "SAMPLE HOLDING SE")]});
    let s = search("gleif", ORG, "Sample Holding", &[(url, both)]);
    assert_eq!(s.property("lei"), Some("5493001KJTIIGC8Y1R12"));
    assert_eq!(s.links(), ["has_lei 5493001KJTIIGC8Y1R12"]);
}

#[test]
fn a_person_on_a_sanctions_list_is_not_everyone_of_that_name() {
    let url = "https://api.opensanctions.org/search/default?q=John%20Smith&limit=50".to_string();
    let hit = |id: &str, country: &str| json!({"id": id, "caption": "John Smith", "schema": "Person", "datasets": ["sample_sanctions"], "properties": {"topics": ["sanction"], "country": [country]}});
    let s = search("opensanctions", PERSON, "John Smith", &[(url, json!({"results": [hit("NK-1", "gb"), hit("NK-2", "us")]}))]);
    s.assert_untouched();
    assert_eq!(s.all_links(), ["possible_match John Smith (OpenSanctions NK-1)", "possible_match John Smith (OpenSanctions NK-2)"]);
    assert_eq!(s.values(PERSON, "John Smith (OpenSanctions NK-2)", "opensanctions.country"), ["us"]);

    let url = "https://aleph.occrp.org/api/2/entities?q=John%20Smith&limit=15".to_string();
    let hit = json!({"id": "0123456789abcdef", "schema": "Person", "caption": "John Smith", "datasets": ["sample_leak"], "properties": {"birthDate": ["1970-01-01"]}});
    search("occrp-aleph", PERSON, "John Smith", &[(url, json!({"results": [hit]}))]).assert_untouched();
}

#[test]
fn companies_and_directors_that_share_a_name_stay_apart_in_european_registers() {
    let url = |q: &str| format!("https://recherche-entreprises.api.gouv.fr/search?q={q}&per_page=5");
    let firm = |siren: &str, name: &str, birth: &str| {
        json!({"siren": siren, "nom_complet": name, "dirigeants": [{"prenoms": "JEAN", "nom": "EXEMPLE", "date_de_naissance": birth, "qualite": "Gérant", "type_dirigeant": "personne physique"}]})
    };
    let twins = json!({"results": [firm("111111111", "VERGER", "1960-01"), firm("222222222", "VERGER", "1985-07")]});
    let s = search("fr-annuaire", ORG, "VERGER", &[(url("VERGER"), twins.clone())]);
    s.assert_untouched();
    assert_eq!(s.values(ORG, "VERGER (SIREN 222222222)", "fr.siren"), ["222222222"]);

    // Two directors called Jean Exemple, born in different years.
    let s = search("fr-annuaire", PERSON, "Jean Exemple", &[(url("Jean%20Exemple"), twins)]);
    s.assert_untouched();
    assert!(s.notes.contains("did not settle who 'Jean Exemple' is"), "{}", s.notes);
    let same = json!({"results": [firm("111111111", "VERGER", "1960-01"), firm("333333333", "POTAGER", "1960-01"), json!({"siren": "444444444", "nom_complet": "JEAN EXEMPLE ET FILS"})]});
    let s = search("fr-annuaire", PERSON, "Jean Exemple", &[(url("Jean%20Exemple"), same)]);
    assert_eq!(s.links(), ["officer_of VERGER", "officer_of POTAGER"]);

    let enheter = json!({"_embedded": {"enheter": [{"organisasjonsnummer": "111111111", "navn": "HAVN AS"}, {"organisasjonsnummer": "222222222", "navn": "HAVN AS"}]}});
    let s = search("no-brreg", ORG, "HAVN AS", &[("https://data.brreg.no/enhetsregisteret/api/enheter?navn=HAVN%20AS&size=5".to_string(), enheter)]);
    s.assert_untouched();
    assert_eq!(s.values(ORG, "HAVN AS (org.nr 222222222)", "no.orgnr"), ["222222222"]);

    let items = json!({"items": [
        {"company_number": "01234567", "title": "HARBOR LANE LTD", "company_status": "dissolved"},
        {"company_number": "07654321", "title": "HARBOR LANE LIMITED", "company_status": "active"}
    ]});
    let s = search("uk-companies-house", ORG, "HARBOR LANE LTD", &[("https://api.company-information.service.gov.uk/search/companies?q=HARBOR%20LANE%20LTD&items_per_page=5".to_string(), items)]);
    s.assert_untouched();
    assert_eq!(s.values(ORG, "HARBOR LANE LTD (UK 01234567)", "uk_ch.status"), ["dissolved"]);
    assert_eq!(s.values(ORG, "HARBOR LANE LIMITED (UK 07654321)", "uk_ch.status"), ["active"]);
}

/// Look a ship up by the text of its item, with these entries as the answer.
fn search_ship(value: &str, entries: Value) -> Searched {
    let query = encode_component(&normalize_vessel_query(value));
    let url = format!("https://gateway.api.globalfishingwatch.org/v3/vessels/search?query={query}&datasets[0]=public-global-vessel-identity:latest&includes[0]=OWNERSHIP&limit=50");
    search("gfw-vessels", SHIP, value, &[(url, json!({"entries": entries}))])
}

#[test]
fn ships_of_one_name_stay_apart() {
    let star = |imo: &str, mmsi: &str, flag: &str, owner: &str| json!({"selfReportedInfo": [{"shipname": "OCEAN STAR", "imo": imo, "ssvid": mmsi, "flag": flag}], "registryOwners": [{"name": owner, "flag": flag}]});
    let panama = star("9111111", "351000001", "PAN", "BLUE LINE SA");
    let liberia = star("9222222", "636000002", "LBR", "RED LINE LTD");
    let seven = json!({"selfReportedInfo": [{"shipname": "OCEAN STAR 7", "imo": "9333333", "ssvid": "412000003", "flag": "CHN"}]});

    let s = search_ship("OCEAN STAR", json!([panama.clone(), seven.clone(), liberia]));
    s.assert_untouched();
    assert_eq!(s.all_links(), ["possible_match IMO 9111111", "possible_match IMO 9222222"]);
    assert_eq!(s.case.find_entity(SHIP, "IMO 9222222").unwrap().label, "OCEAN STAR (IMO 9222222)");
    assert_eq!(s.values(SHIP, "IMO 9222222", "vessel.flag"), ["LBR"]);
    assert_eq!(s.values(SHIP, "IMO 9222222", "vessel.owner"), ["RED LINE LTD"]);
    assert!(s.notes.contains("has 2 records under the name 'OCEAN STAR'"), "{}", s.notes);

    let s = search_ship("OCEAN STAR", json!([seven.clone()]));
    s.assert_untouched();
    assert_eq!(s.all_links(), ["possible_match IMO 9333333"]);
    assert!(s.notes.contains("no record under exactly the name 'OCEAN STAR'"), "{}", s.notes);

    // One ship of that name: it is the one, wherever it stands in the list.
    let s = search_ship("Ocean Star", json!([seven, panama]));
    assert_eq!(s.property("vessel.imo"), Some("IMO 9111111"));
    assert_eq!(s.all_links(), ["same_vessel IMO 9111111", "same_vessel 351000001", "flagged_in PAN", "owner_of BLUE LINE SA"]);
}

#[test]
fn a_ship_keeps_the_names_and_flags_it_had() {
    let sent = |name: &str, mmsi: &str, flag: &str, from: &str, to: &str| json!({"shipname": name, "imo": null, "ssvid": mmsi, "flag": flag, "transmissionDateFrom": from, "transmissionDateTo": to});
    let mut before = sent("GREEN WAVE", "271000009", "TUR", "2012-03-01T00:00:00Z", "2017-06-30T00:00:00Z");
    before["imo"] = json!("9111111");
    let entries = json!([
        {"selfReportedInfo": [before]},
        {
            "selfReportedInfo": [
                sent("OCEAN STAR", "538000004", "MHL", "2017-07-02T00:00:00Z", "2021-01-31T00:00:00Z"),
                sent("OCEAN STAR", "351000001", "PAN", "2021-02-01T00:00:00Z", "2026-11-01T00:00:00Z")
            ],
            "registryInfo": [{"shipname": "OCEAN STAR", "imo": "9111111", "flag": "PAN"}]
        }
    ]);
    let s = search_ship("IMO 9111111", entries);
    assert_eq!(s.notes, "");
    let own = |key: &str| s.values(SHIP, "IMO 9111111", key);
    assert_eq!(own("vessel.name"), ["OCEAN STAR", "GREEN WAVE"]);
    assert_eq!(own("vessel.flag"), ["PAN", "MHL", "TUR"]);
    assert_eq!(own("gfw.first_transmission"), ["2012-03-01T00:00:00Z"]);
    assert_eq!(own("gfw.last_transmission"), ["2026-11-01T00:00:00Z"]);
    assert_eq!(s.all_links(), ["same_vessel 351000001", "same_vessel 538000004", "same_vessel 271000009", "flagged_in PAN", "flagged_in MHL", "flagged_in TUR"]);
}

#[test]
fn ships_that_send_one_radio_number_stay_apart() {
    // The first ship comes as two entries, once without its call sign.
    let tito = |call_sign: &str| json!({"selfReportedInfo": [{"shipname": "DON TITO", "ssvid": "775998121", "callsign": call_sign, "flag": "VEN"}]});
    let perla = json!({"selfReportedInfo": [{"shipname": "LA PERLA", "ssvid": "775998121", "callsign": "HO5512", "flag": "PAN"}]});
    let entries = json!([tito("YD23136"), perla, tito("")]);

    let s = search_ship("775998121", entries.clone());
    s.assert_untouched();
    assert_eq!(s.all_links(), ["possible_match DON TITO (MMSI 775998121)", "possible_match LA PERLA (MMSI 775998121)"]);
    assert_eq!(s.values(SHIP, "DON TITO (MMSI 775998121)", "vessel.callsign"), ["YD23136"]);
    assert!(s.notes.contains("has 2 records under the number '775998121'"), "{}", s.notes);

    // Each opens its own record later, and so does a call sign.
    for (value, flag) in [("LA PERLA (MMSI 775998121)", "PAN"), ("DON TITO (MMSI 775998121)", "VEN"), ("HO5512", "PAN"), ("Don Tito", "VEN")] {
        let s = search_ship(value, entries.clone());
        assert_eq!(s.values(SHIP, value, "vessel.flag"), [flag], "{value}");
    }
}
