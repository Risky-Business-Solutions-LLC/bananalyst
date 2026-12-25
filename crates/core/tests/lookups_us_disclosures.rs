//! Deterministic offline tests for US public disclosure & SEC governance lookups:
//! - ProPublica Nonprofit Explorer (IRS Form 990 / 990-PF / 990-EZ)
//! - US OpenFEC (political committees & Schedule A contributions)
//! - US Senate Lobbying Disclosure Act (LDA LD-1 / LD-2 filings)
//! - US SEC EDGAR Governance & Holdings (Form D, 13F-HR, DEF 14A, Form N-PX XML)

use std::collections::HashMap;

use bananalyst_core::lookup::corporate::*;
use bananalyst_core::lookup::us_disclosures::*;
use bananalyst_core::lookup::{Draft, Lookup, Registry};
use bananalyst_core::model::*;
use bananalyst_core::net::{CachedResponse, Net};
use chrono::Utc;
use serde_json::json;

fn cached_ok(url: &str, body: &[u8], ct: &str) -> CachedResponse {
    CachedResponse {
        status: 200,
        headers: vec![("content-type".into(), ct.into())],
        body: body.to_vec(),
        final_url: url.into(),
        retrieved_at: Utc::now(),
    }
}

fn has_entity(ds: &[Draft], kind: EntityKind, needle: &str) -> bool {
    ds.iter().any(|d| match &d.item {
        ProposedItem::Entity { kind: k, value, label, .. } => {
            *k == kind
                && (value.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
                    || label.as_deref().unwrap_or("").to_ascii_lowercase().contains(&needle.to_ascii_lowercase()))
        }
        _ => false,
    })
}

fn has_prop(ds: &[Draft], key: &str, needle: &str) -> bool {
    ds.iter().any(|d| {
        let props = match &d.item {
            ProposedItem::Entity { properties, .. } | ProposedItem::Properties { properties, .. } => properties,
        };
        props.iter().any(|(k, v)| k == key && v.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()))
    })
}

fn has_link(ds: &[Draft], link_kind: &str) -> bool {
    ds.iter().any(|d| match &d.item {
        ProposedItem::Entity { links, .. } => links.iter().any(|l| l.kind == link_kind),
        _ => false,
    })
}

fn has_link_amount(ds: &[Draft], link_kind: &str, amount_val: &str) -> bool {
    ds.iter().any(|d| match &d.item {
        ProposedItem::Entity { links, .. } => links.iter().any(|l| {
            l.kind == link_kind
                && l.properties.iter().any(|(k, v)| k == "amount.value" && v == amount_val)
                && l.properties.iter().any(|(k, v)| k == "amount.asset" && v == "USD")
        }),
        _ => false,
    })
}

#[test]
fn registry_contains_all_us_disclosure_lookups_passive_and_ready() {
    let reg = Registry::builtin();
    for id in ["sec-edgar-filings", "propublica-990", "openfec", "senate-lda"] {
        let l = reg.get(id).unwrap_or_else(|| panic!("missing builtin lookup {id}"));
        assert!(!l.spec().contacts_target, "{id} must be passive");
        assert!(!l.needs_api_key(), "{id} must work out of the box (optional keys only)");
        assert!(!l.spec().contact_note.is_empty());
    }
}

#[test]
fn propublica_990_parses_ein_org_and_filings_offline() {
    assert_eq!(parse_us_ein("94-3177549"), Some("943177549".into()));
    assert_eq!(parse_us_ein("EIN 94-3177549"), Some("943177549".into()));
    assert_eq!(parse_us_ein("943177549"), Some("943177549".into()));
    assert_eq!(parse_us_ein("000000000"), None);
    assert_eq!(parse_us_ein("Nvidia Foundation"), None);

    let org_json = json!({
        "organization": {
            "id": 943177549,
            "ein": 943177549,
            "name": "JEN-HSUN & LORI HUANG FOUNDATION",
            "address": "2788 SAN TOMAS EXPY",
            "city": "SANTA CLARA",
            "state": "CA",
            "zipcode": "95051",
            "subsection_code": 3,
            "ntee_code": "T20",
            "ruling_date": "2008-05",
            "income_amount": 50000000,
            "asset_amount": 250000000
        },
        "filings_with_data": [
            {
                "tax_prd": "202412",
                "tax_prd_yr": 2024,
                "formtype": 2,
                "totrevenue": 45000000,
                "totfuncexpns": 12000000,
                "totassetsend": 260000000,
                "pdf_url": "https://projects.propublica.org/nonprofits/download-filing?path=2024_990PF.pdf"
            }
        ]
    });

    let input = RunInput::new(None, EntityKind::TaxId, "94-3177549");
    let ds = propublica_org_parse(&org_json, &input, 10);
    assert!(has_entity(&ds, EntityKind::Organisation, "HUANG FOUNDATION"));
    assert!(has_entity(&ds, EntityKind::Location, "SANTA CLARA"));
    assert!(has_entity(&ds, EntityKind::Document, "IRS Form 990-PF"));
    assert!(has_prop(&ds, "irs990.subsection", "501(c)(3)"));
    assert!(has_prop(&ds, "irs990.total_revenue_usd", "45000000"));

    // End-to-end offline seeded run.
    let net = Net::offline();
    let url = "https://projects.propublica.org/nonprofits/api/v2/organizations/943177549.json";
    let mut seed = HashMap::new();
    seed.insert(format!("GET {url}"), cached_ok(url, &serde_json::to_vec(&org_json).unwrap(), "application/json"));
    net.seed_cache(seed);
    let out = ProPublica990::new().run_one(&input, &net).unwrap();
    assert_eq!(out.evidence.len(), 1);
    assert!(has_entity(&out.results, EntityKind::Document, "990-PF"));

    // Negative controls.
    assert!(ProPublica990::new().run_one(&RunInput::new(None, EntityKind::TaxId, "EU12345"), &Net::offline()).is_err());
    assert!(propublica_org_parse(&json!({}), &input, 10).is_empty());
}

#[test]
fn openfec_parses_committees_and_schedule_a_donations_offline() {
    assert_eq!(parse_fec_committee_id("C00412345"), Some("C00412345".into()));
    assert_eq!(parse_fec_committee_id("c00412345"), Some("C00412345".into()));
    assert_eq!(parse_fec_committee_id("H8CA05035"), None);
    assert_eq!(parse_fec_committee_id("NVIDIA"), None);

    let comm_v = json!({
        "results": [{
            "committee_id": "C00555123",
            "name": "NVIDIA CORPORATION PAC",
            "committee_type_full": "PAC - Qualified",
            "designation_full": "Lobbyist/Registrant PAC",
            "treasurer_name": "JANE TREASURER",
            "state": "CA"
        }]
    });
    let sa_v = json!({
        "results": [{
            "contributor_name": "HUANG, JEN-HSUN",
            "contributor_employer": "NVIDIA CORPORATION",
            "contributor_occupation": "CEO",
            "contribution_receipt_amount": 3300.0,
            "contribution_receipt_date": "2026-10-15",
            "committee_id": "C00999888",
            "committee": { "committee_id": "C00999888", "name": "SENATE LEADERSHIP FUND" }
        }]
    });

    // Organisation mode: committees + employer Schedule A donations.
    let org_in = RunInput::new(None, EntityKind::Organisation, "NVIDIA");
    let ds_c = openfec_committees_parse(&comm_v, &org_in, 5);
    assert!(has_entity(&ds_c, EntityKind::Organisation, "NVIDIA CORPORATION PAC"));
    assert!(has_entity(&ds_c, EntityKind::ReferenceNumber, "C00555123"));
    assert!(has_entity(&ds_c, EntityKind::Person, "JANE TREASURER"));
    assert!(has_link(&ds_c, "treasurer_of"));

    let (ds_emp, _) = openfec_schedule_a_parse(&sa_v, &org_in, true, 10);
    assert!(has_entity(&ds_emp, EntityKind::Person, "HUANG, JEN-HSUN"));
    assert!(has_entity(&ds_emp, EntityKind::Organisation, "SENATE LEADERSHIP FUND"));
    assert!(has_link_amount(&ds_emp, "donated_to", "3300"));

    // Person mode.
    let per_in = RunInput::new(None, EntityKind::Person, "Jen-Hsun Huang");
    let (ds_p, _) = openfec_schedule_a_parse(&sa_v, &per_in, false, 10);
    assert!(has_entity(&ds_p, EntityKind::Organisation, "SENATE LEADERSHIP FUND"));
    assert!(has_link_amount(&ds_p, "donated_to", "3300"));

    // End-to-end offline seeded run for Person.
    let net = Net::offline();
    let u = "https://api.open.fec.gov/v1/schedules/schedule_a/?contributor_name=Jen-Hsun%20Huang&sort=-contribution_receipt_date&per_page=20";
    let mut seed = HashMap::new();
    seed.insert(format!("GET {u}"), cached_ok(u, &serde_json::to_vec(&sa_v).unwrap(), "application/json"));
    net.seed_cache(seed);
    let out = OpenFec::new().run_one(&per_in, &net).unwrap();
    assert_eq!(out.evidence.len(), 1);
    assert!(has_entity(&out.results, EntityKind::Organisation, "SENATE LEADERSHIP FUND"));

    // Negative controls.
    assert!(OpenFec::new().run_one(&RunInput::new(None, EntityKind::ReferenceNumber, "NOT-FEC"), &Net::offline()).is_err());
    assert!(openfec_committees_parse(&json!({}), &org_in, 5).is_empty());
}

#[test]
fn senate_lda_parses_lobbying_filings_and_revolving_door_positions() {
    let lda_v = json!({
        "results": [{
            "filing_uuid": "11111111-2222-3333-4444-555555555555",
            "filing_type": "Q3",
            "filing_type_display": "3rd Quarter - Report",
            "filing_year": 2026,
            "filing_period_display": "3rd Quarter (Jul 1 - Sep 30)",
            "dt_posted": "2026-10-20T14:30:00-04:00",
            "expenses": "1850000.00",
            "filing_document_url": "https://lda.senate.gov/filings/public/filing/11111111-2222-3333-4444-555555555555/print/",
            "registrant": { "name": "AKIN GUMP STRAUSS HAUER & FELD" },
            "client": { "name": "NVIDIA CORPORATION" },
            "lobbying_activities": [{
                "general_issue_code": "TRD",
                "general_issue_code_display": "Trade (Domestic & Foreign)",
                "lobbyists": [{
                    "lobbyist": { "first_name": "Alex", "last_name": "Revolving" },
                    "covered_position": "Deputy Assistant Secretary, Department of Commerce BIS"
                }]
            }]
        }]
    });

    let input = RunInput::new(None, EntityKind::Organisation, "NVIDIA CORPORATION");
    let (ds, _) = senate_lda_filings_parse(&lda_v, &input, 10);
    assert!(has_entity(&ds, EntityKind::Organisation, "AKIN GUMP"));
    assert!(has_link_amount(&ds, "lobbied_on_behalf_of", "1850000"));
    assert!(has_entity(&ds, EntityKind::Person, "Alex Revolving"));
    assert!(has_prop(&ds, "lda.covered_position", "Commerce BIS"));
    assert!(has_entity(&ds, EntityKind::Document, "Senate LDA"));
    assert!(has_prop(&ds, "lda.issues", "Trade"));

    // End-to-end offline seeded run.
    let net = Net::offline();
    let u = "https://lda.senate.gov/api/v1/filings/?client_name=NVIDIA%20CORPORATION&page_size=15";
    let mut seed = HashMap::new();
    seed.insert(format!("GET {u}"), cached_ok(u, &serde_json::to_vec(&lda_v).unwrap(), "application/json"));
    net.seed_cache(seed);
    let out = SenateLda::new().run_one(&input, &net).unwrap();
    assert_eq!(out.evidence.len(), 1);
    assert!(has_entity(&out.results, EntityKind::Person, "Alex Revolving"));

    // Negative controls.
    assert!(SenateLda::new().run_one(&RunInput::new(None, EntityKind::Organisation, "X"), &Net::offline()).is_err());
    assert!(senate_lda_filings_parse(&json!({}), &input, 10).0.is_empty());
}

#[test]
fn sec_edgar_filings_parses_form_d_13f_def14a_and_npx_xml() {
    let org_ref = EntityRef::Key { kind: EntityKind::Organisation, value: "AI Startup Inc".into() };

    // 1. Form D XML
    let form_d_xml = r#"<?xml version="1.0"?>
    <edgarSubmission>
      <relatedPersonsList>
        <relatedPersonInfo>
          <relatedPersonName><firstName>Jane</firstName><lastName>Founder</lastName></relatedPersonName>
          <relatedPersonRelationshipList><relationship>Executive Officer</relationship><relationship>Director</relationship></relatedPersonRelationshipList>
        </relatedPersonInfo>
      </relatedPersonsList>
      <offeringData>
        <industryGroup><industryGroupType>Technology</industryGroupType></industryGroup>
        <offeringSalesAmounts>
          <totalOfferingAmount>500000000</totalOfferingAmount>
          <totalAmountSold>425000000</totalAmountSold>
          <totalRemaining>75000000</totalRemaining>
        </offeringSalesAmounts>
      </offeringData>
    </edgarSubmission>"#;
    let ds_d = sec_form_d_parse(form_d_xml, &org_ref, "AI Startup Inc", "2026-06-15");
    assert!(has_entity(&ds_d, EntityKind::Person, "Jane Founder"));
    assert!(has_link(&ds_d, rel::DIRECTOR_OF));
    assert!(has_prop(&ds_d, "sec.form_d.amount_sold_usd", "425000000"));

    // 2. 13F-HR InfoTable XML (namespaced, post-2023 exact dollars + aggregation)
    let infotable_xml = r#"<?xml version="1.0"?>
    <ns1:informationTable xmlns:ns1="http://www.sec.gov/edgar/document/thirteenf/informationtable">
      <ns1:infoTable>
        <ns1:nameOfIssuer>NVIDIA CORP</ns1:nameOfIssuer>
        <ns1:cusip>67066G104</ns1:cusip>
        <ns1:value>1200000000</ns1:value>
        <ns1:shrsOrPrnAmt><ns1:sshPrnamt>8500000</ns1:sshPrnamt></ns1:shrsOrPrnAmt>
      </ns1:infoTable>
      <ns1:infoTable>
        <ns1:nameOfIssuer>NVIDIA CORP</ns1:nameOfIssuer>
        <ns1:cusip>67066G104</ns1:cusip>
        <ns1:value>300000000</ns1:value>
        <ns1:shrsOrPrnAmt><ns1:sshPrnamt>2100000</ns1:sshPrnamt></ns1:shrsOrPrnAmt>
      </ns1:infoTable>
      <ns1:infoTable>
        <ns1:nameOfIssuer>APPLE INC</ns1:nameOfIssuer>
        <ns1:cusip>037833100</ns1:cusip>
        <ns1:value>500000000</ns1:value>
        <ns1:putCall>Call</ns1:putCall>
      </ns1:infoTable>
    </ns1:informationTable>"#;
    let fund_ref = EntityRef::Key { kind: EntityKind::Organisation, value: "Coatue Management".into() };
    let ds_13f = sec_13f_infotable_parse(infotable_xml, &fund_ref, "Coatue Management", "2026-11-14", 10);
    assert!(has_entity(&ds_13f, EntityKind::Organisation, "NVIDIA CORP"));
    assert!(has_link_amount(&ds_13f, "holds_public_equity", "1500000000"));
    assert!(has_link(&ds_13f, "holds_call_options"));

    // Pre-2023 13F scales value by 1000.
    let ds_13f_old = sec_13f_infotable_parse(infotable_xml, &fund_ref, "Coatue Management", "2022-08-14", 10);
    assert!(has_link_amount(&ds_13f_old, "holds_public_equity", "1500000000000"));

    // 3. Form N-PX Proxy Vote Table XML
    let npx_xml = r#"<?xml version="1.0"?>
    <proxyVoteTable>
      <proxyTable>
        <issuerName>NVIDIA CORPORATION</issuerName>
        <cusip>67066G104</cusip>
        <meetingDate>2026-06-25</meetingDate>
        <voteDescription>Elect Director Tench Coxe</voteDescription>
        <vote><voteRecord><howVoted>FOR</howVoted></voteRecord></vote>
      </proxyTable>
      <proxyTable>
        <issuerName>CONTROL CORP</issuerName>
        <cusip>123456789</cusip>
        <meetingDate>2026-05-10</meetingDate>
        <voteDescription>Elect Director Long Tenured</voteDescription>
        <vote><voteRecord><howVoted>AGAINST</howVoted></voteRecord></vote>
      </proxyTable>
    </proxyVoteTable>"#;
    let mgr_ref = EntityRef::Key { kind: EntityKind::Organisation, value: "BlackRock Fund".into() };
    let ds_npx = sec_npx_votetable_parse(npx_xml, &mgr_ref, "BlackRock Fund", "2026-08-29", 10);
    assert!(has_entity(&ds_npx, EntityKind::Organisation, "NVIDIA CORPORATION"));
    assert!(has_link(&ds_npx, "voted_for"));
    assert!(has_link(&ds_npx, "voted_against"));

    // 4. End-to-end offline seeded run for SecEdgarFilings (submissions + 13F index + 13F infotable).
    let sub_v = json!({
        "cik": "0001135730",
        "name": "COATUE MANAGEMENT LLC",
        "filings": {
            "recent": {
                "form": ["4", "13F-HR", "DEF 14A"],
                "filingDate": ["2026-11-15", "2026-11-14", "2026-05-01"],
                "reportDate": ["2026-11-15", "2026-09-30", "2026-06-25"],
                "accessionNumber": ["0001-26-000001", "0001135730-26-000010", "0001135730-26-000005"],
                "primaryDocument": ["form4.xml", "primary_doc.xml", "def14a.htm"]
            }
        }
    });
    let idx_v = json!({
        "directory": {
            "item": [
                { "name": "primary_doc.xml" },
                { "name": "infotable.xml" }
            ]
        }
    });
    assert_eq!(sec_index_find_xml(&idx_v, "primary_doc.xml", &["infotable", "13f"]), Some("infotable.xml".into()));

    let net = Net::offline();
    let u_sub = "https://data.sec.gov/submissions/CIK0001135730.json";
    let u_idx = "https://www.sec.gov/Archives/edgar/data/1135730/000113573026000010/index.json";
    let u_xml = "https://www.sec.gov/Archives/edgar/data/1135730/000113573026000010/infotable.xml";
    let mut seed = HashMap::new();
    seed.insert(format!("GET {u_sub}"), cached_ok(u_sub, &serde_json::to_vec(&sub_v).unwrap(), "application/json"));
    seed.insert(format!("GET {u_idx}"), cached_ok(u_idx, &serde_json::to_vec(&idx_v).unwrap(), "application/json"));
    seed.insert(format!("GET {u_xml}"), cached_ok(u_xml, infotable_xml.as_bytes(), "application/xml"));
    net.seed_cache(seed);

    let out = SecEdgarFilings::new().run_one(&RunInput::new(None, EntityKind::CompanyNumber, "1135730"), &net).unwrap();
    assert_eq!(out.evidence.len(), 2); // submissions + infotable XML
    assert!(has_entity(&out.results, EntityKind::Document, "SEC Form 13F-HR"));
    assert!(has_entity(&out.results, EntityKind::Document, "SEC Form DEF 14A"));
    assert!(has_entity(&out.results, EntityKind::Organisation, "NVIDIA CORP"));
    assert!(has_link_amount(&out.results, "holds_public_equity", "1500000000"));
}
