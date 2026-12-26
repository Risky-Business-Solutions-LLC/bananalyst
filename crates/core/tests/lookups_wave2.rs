//! Wave 2 OSINT lookups & curated CLI parsers: deterministic offline tests
//! using real captured JSON responses (`fr_annuaire_airbus.json`,
//! `no_brreg_enhet.json`, `no_brreg_roller.json`, `no_brreg_search.json`) and
//! documented-schema fixtures for key-gated APIs, plus negative/malformed/auth
//! controls and shared-key verification.

use std::collections::HashMap;
use std::path::Path;

use bananalyst_core::lookup::corporate_eu::*;
use bananalyst_core::lookup::threat_intel::*;
use bananalyst_core::lookup::{Draft, Lookup, Registry};
use bananalyst_core::model::*;
use bananalyst_core::net::{CachedResponse, Net};
use bananalyst_core::tools;
use chrono::Utc;
use serde_json::{json, Value};

fn fixture_bytes(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lookups").join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("missing fixture {name}: {e}"))
}

fn fixture_json(name: &str) -> Value {
    serde_json::from_slice(&fixture_bytes(name)).unwrap()
}

fn cached_ok(url: &str, body: Vec<u8>, ct: &str) -> CachedResponse {
    CachedResponse {
        status: 200,
        headers: vec![("content-type".into(), ct.into())],
        body,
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

#[test]
fn registry_contains_all_wave2_lookups_all_passive_and_key_flags_accurate() {
    let reg = Registry::builtin();
    let zero_key = ["fr-annuaire", "no-brreg"];
    let key_gated = ["uk-companies-house", "gfw-vessels", "malwarebazaar", "urlhaus", "virustotal"];

    for id in zero_key {
        let l = reg.get(id).unwrap_or_else(|| panic!("missing {id}"));
        assert!(!l.spec().contacts_target, "{id} must be passive");
        assert!(!l.needs_api_key(), "{id} is zero-key");
    }
    for id in key_gated {
        let l = reg.get(id).unwrap_or_else(|| panic!("missing {id}"));
        assert!(!l.spec().contacts_target, "{id} must be passive");
        assert!(l.needs_api_key(), "{id} must report needs_api_key before key is configured");
    }
    // Existing key-gated lookups also report needs_api_key; TronScan stays false (key optional).
    assert!(reg.get("opensanctions").unwrap().needs_api_key());
    assert!(reg.get("threatfox").unwrap().needs_api_key());
    assert!(reg.get("solana-address").unwrap().needs_api_key());
    assert!(!reg.get("tron-address").unwrap().needs_api_key());

    // Providing a single abuse.ch `threatfox` key unlocks ThreatFox, MalwareBazaar, AND URLhaus.
    let mut keys = HashMap::new();
    keys.insert("threatfox".into(), "test-abusech-key".into());
    keys.insert("uk_companies_house".into(), "test-uk-key".into());
    keys.insert("virustotal".into(), "test-vt-key".into());
    keys.insert("gfw_token".into(), "test-gfw-token".into());
    reg.set_api_keys(&keys);

    for id in ["threatfox", "malwarebazaar", "urlhaus", "uk-companies-house", "virustotal", "gfw-vessels"] {
        assert!(!reg.get(id).unwrap().needs_api_key(), "{id} should be ready after key is set");
    }
}

#[test]
fn fr_annuaire_parses_real_airbus_fixture_with_directors_vat_and_hq() {
    assert_eq!(parse_fr_siren("383 474 814"), Some("383474814".into()));
    assert_eq!(parse_fr_siren("38347481400100"), Some("383474814".into()));
    assert_eq!(parse_fr_siren("Airbus"), None);

    let input = RunInput::new(None, EntityKind::CompanyNumber, "383474814");
    let ds = fr_annuaire_parse(&fixture_json("fr_annuaire_airbus.json"), &input, 5);
    assert!(has_entity(&ds, EntityKind::Organisation, "AIRBUS"));
    assert!(has_entity(&ds, EntityKind::Location, "BLAGNAC"));
    assert!(has_entity(&ds, EntityKind::TaxId, "FR89383474814"));
    assert!(has_entity(&ds, EntityKind::Person, "GUILLAUME FAURY"));
    assert!(has_entity(&ds, EntityKind::Organisation, "KPMG S.A"));
    assert!(has_prop(&ds, "fr.status", "Active"));
    assert!(has_prop(&ds, "fr.revenue_eur", "57412795000"));

    // Seeded end-to-end run + negative control.
    let url = "https://recherche-entreprises.api.gouv.fr/search?q=383474814&per_page=5";
    let net = Net::offline();
    let mut seed = HashMap::new();
    seed.insert(format!("GET {url}"), cached_ok(url, fixture_bytes("fr_annuaire_airbus.json"), "application/json"));
    net.seed_cache(seed);
    let out = FranceAnnuaire::new().run_one(&input, &net).unwrap();
    assert_eq!(out.evidence.len(), 1);
    assert!(has_entity(&out.results, EntityKind::Person, "GUILLAUME FAURY"));
    assert!(FranceAnnuaire::new().run_one(&RunInput::new(None, EntityKind::Organisation, "a"), &Net::offline()).is_err());
    assert!(fr_annuaire_parse(&json!({}), &input, 5).is_empty());
}

#[test]
fn no_brreg_parses_real_equinor_enhet_and_roller_fixtures() {
    assert_eq!(parse_no_orgnr("NO 923 609 016 MVA"), Some("923609016".into()));
    assert_eq!(parse_no_orgnr("923609016"), Some("923609016".into()));
    assert_eq!(parse_no_orgnr("Equinor"), None);

    let input = RunInput::new(None, EntityKind::CompanyNumber, "923609016");
    let ds = brreg_enhet_parse(&fixture_json("no_brreg_enhet.json"), &input, &[]);
    assert!(has_entity(&ds, EntityKind::Organisation, "EQUINOR ASA"));
    assert!(has_entity(&ds, EntityKind::Location, "STAVANGER"));
    assert!(has_entity(&ds, EntityKind::Domain, "equinor.com"));
    assert!(has_prop(&ds, "no.former_names", "STATOIL ASA"));

    let roles = brreg_roller_parse(&fixture_json("no_brreg_roller.json"), "EQUINOR ASA");
    assert!(has_entity(&roles, EntityKind::Person, "Anders Opedal"));
    assert!(has_entity(&roles, EntityKind::Organisation, "ERNST & YOUNG AS"));
    assert!(has_prop(&roles, "role", "Daglig leder"));

    // End-to-end offline seeded run (entity + /roller).
    let net = Net::offline();
    let u1 = "https://data.brreg.no/enhetsregisteret/api/enheter/923609016";
    let u2 = "https://data.brreg.no/enhetsregisteret/api/enheter/923609016/roller";
    let mut seed = HashMap::new();
    seed.insert(format!("GET {u1}"), cached_ok(u1, fixture_bytes("no_brreg_enhet.json"), "application/json"));
    seed.insert(format!("GET {u2}"), cached_ok(u2, fixture_bytes("no_brreg_roller.json"), "application/json"));
    net.seed_cache(seed);
    let out = NorwayBrreg::new().run_one(&input, &net).unwrap();
    assert_eq!(out.evidence.len(), 2);
    assert!(has_entity(&out.results, EntityKind::Person, "Anders Opedal"));
    assert!(brreg_enhet_parse(&json!({}), &input, &[]).is_empty());
}

#[test]
fn uk_companies_house_parses_company_officers_psc_and_enforces_key() {
    assert_eq!(parse_uk_company_number("00445790"), Some("00445790".into()));
    assert_eq!(parse_uk_company_number("sc123456"), Some("SC123456".into()));
    assert_eq!(parse_uk_company_number("Tesco PLC"), None);

    // Without key, returns a clean error rather than sending traffic.
    let input = RunInput::new(None, EntityKind::CompanyNumber, "00445790");
    assert!(UkCompaniesHouse::new().run_one(&input, &Net::offline()).is_err());

    let company_v = json!({
        "company_number": "00445790",
        "company_name": "TESCO PLC",
        "company_status": "active",
        "type": "plc",
        "date_of_creation": "1947-11-27",
        "sic_codes": ["47110"],
        "registered_office_address": {
            "address_line_1": "Tesco House",
            "locality": "Welwyn Garden City",
            "postal_code": "AL7 1GA",
            "country": "England"
        }
    });
    let off_v = json!({
        "items": [
            {
                "name": "MURPHY, Kenneth",
                "officer_role": "director",
                "appointed_on": "2020-10-01",
                "nationality": "Irish",
                "date_of_birth": {"year": 1966, "month": 11}
            },
            {
                "name": "EXAMPLE CORPORATE SECRETARIES LTD",
                "officer_role": "corporate-secretary",
                "appointed_on": "2018-01-01"
            }
        ]
    });
    let psc_v = json!({
        "items": [
            {
                "name": "Jane Beneficial Owner",
                "kind": "individual-person-with-significant-control",
                "natures_of_control": ["ownership-of-shares-25-to-50-percent"],
                "notified_on": "2016-04-06",
                "nationality": "British",
                "country_of_residence": "United Kingdom"
            }
        ]
    });

    let c = uk_ch_company_parse(&company_v, &input, &[]);
    assert!(has_entity(&c, EntityKind::Organisation, "TESCO PLC"));
    assert!(has_entity(&c, EntityKind::Location, "Welwyn Garden City"));
    let o = uk_ch_officers_parse(&off_v, "TESCO PLC");
    assert!(has_entity(&o, EntityKind::Person, "MURPHY, Kenneth"));
    assert!(has_entity(&o, EntityKind::Organisation, "EXAMPLE CORPORATE SECRETARIES LTD"));
    let p = uk_ch_psc_parse(&psc_v, "TESCO PLC");
    assert!(has_entity(&p, EntityKind::Person, "Jane Beneficial Owner"));
    assert!(has_prop(&p, "uk_ch.natures_of_control", "25-to-50-percent"));

    // Negative controls.
    assert!(uk_ch_company_parse(&json!({}), &input, &[]).is_empty());
    assert!(uk_ch_officers_parse(&json!({}), "X").is_empty());
    assert!(uk_ch_psc_parse(&json!({}), "X").is_empty());
}

#[test]
fn gfw_vessels_parses_identity_flag_owners_and_enforces_token() {
    assert_eq!(normalize_vessel_query("IMO 9074729"), "9074729");
    assert_eq!(normalize_vessel_query("MMSI 353136000"), "353136000");
    assert_eq!(normalize_vessel_query("EVER GIVEN"), "EVER GIVEN");
    assert_eq!(normalize_vessel_query("EVER GIVEN (IMO 9811000)"), "9811000");
    assert_eq!(normalize_vessel_query("IMOGENE 7"), "IMOGENE 7");

    let input = RunInput::new(None, EntityKind::Vessel, "IMO 9074729");
    assert!(GlobalFishingWatch::new().run_one(&input, &Net::offline()).is_err());

    let v = json!({
        "entries": [{
            "selfReportedInfo": [{
                "shipname": "ARCTIC EXPLORER",
                "imo": "9074729",
                "ssvid": "353136000",
                "flag": "PAN",
                "callsign": "3FXY9",
                "transmissionDateFrom": "2020-01-15T00:00:00Z",
                "transmissionDateTo": "2026-11-01T12:00:00Z"
            }],
            "registryInfo": [],
            "combinedSourcesInfo": [{
                "vesselId": "1",
                "shiptypes": [{"name": "CARGO", "source": "AIS", "yearFrom": 2020, "yearTo": 2026}]
            }],
            "registryOwners": [{
                "name": "NORTHERN MARITIME SHIPPING SA",
                "flag": "PAN",
                "dateFrom": "2019-05-01T00:00:00Z"
            }]
        }]
    });
    let (ds, note) = gfw_vessels_parse(&v, &input, 5);
    assert_eq!(note, None);
    assert!(has_prop(&ds, "vessel.name", "ARCTIC EXPLORER"));
    assert!(has_prop(&ds, "vessel.types", "CARGO"));
    assert!(has_entity(&ds, EntityKind::Vessel, "353136000"));
    assert!(has_entity(&ds, EntityKind::Location, "PAN"));
    assert!(has_entity(&ds, EntityKind::Organisation, "NORTHERN MARITIME SHIPPING SA"));
    assert_eq!(gfw_vessels_parse(&json!({"entries": []}), &input, 5), (vec![], None));
}

#[test]
fn malwarebazaar_and_urlhaus_share_abusech_key_and_parse_samples() {
    let sha = "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d";
    let h_in = RunInput::new(None, EntityKind::Hash, sha);
    assert!(MalwareBazaar::new().run_one(&h_in, &Net::offline()).is_err());

    let mb_v = json!({
        "query_status": "ok",
        "data": [{
            "sha256_hash": sha,
            "sha1_hash": "1111111111111111111111111111111111111111",
            "md5_hash": "22222222222222222222222222222222",
            "first_seen": "2025-10-01 12:34:56",
            "file_name": "invoice_urgent.exe",
            "file_size": 48128,
            "file_type": "exe",
            "signature": "LummaStealer",
            "delivery_method": "email_attachment",
            "tags": ["LummaStealer", "exe"]
        }]
    });
    let mb_ds = malwarebazaar_parse(&mb_v, &h_in);
    assert!(has_entity(&mb_ds, EntityKind::Other, "LummaStealer"));
    assert!(has_entity(&mb_ds, EntityKind::Document, "invoice_urgent.exe"));
    assert!(has_entity(&mb_ds, EntityKind::Hash, "22222222222222222222222222222222"));
    assert!(malwarebazaar_parse(&json!({"query_status": "hash_not_found"}), &h_in).is_empty());

    // URLhaus host lookup + hostile javascript: URL filtering!
    let d_in = RunInput::new(None, EntityKind::Domain, "dropper.example");
    let uh_v = json!({
        "query_status": "ok",
        "host": "dropper.example",
        "url_count": 2,
        "urls": [
            {"url": "https://dropper.example/payload.bin", "url_status": "online", "threat": "malware_download", "date_added": "2026-02-01 09:00:00 UTC"},
            {"url": "javascript:alert(1)", "url_status": "online", "threat": "xss"}
        ]
    });
    let uh_ds = urlhaus_parse(&uh_v, &d_in, 10);
    assert!(has_entity(&uh_ds, EntityKind::Url, "https://dropper.example/payload.bin"));
    assert!(!has_entity(&uh_ds, EntityKind::Url, "javascript:"));
    assert!(urlhaus_parse(&json!({"query_status": "no_results"}), &d_in, 10).is_empty());

    // URLhaus rejects SHA-1 with a clear message when key is set.
    let uh = Urlhaus::new();
    uh.set_api_keys(&[("threatfox".into(), "k".into())].into_iter().collect());
    let sha1_err = uh.run_one(&RunInput::new(None, EntityKind::Hash, "1111111111111111111111111111111111111111"), &Net::offline()).unwrap_err();
    assert!(sha1_err.contains("SHA-1"));
}

#[test]
fn virustotal_passive_get_parses_file_domain_ip_url_and_never_uploads() {
    assert_eq!(virustotal_url_id("https://example.com/"), "aHR0cHM6Ly9leGFtcGxlLmNvbS8");

    let vt = VirusTotal::new();
    let h_in = RunInput::new(None, EntityKind::Hash, "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d");
    assert!(vt.run_one(&h_in, &Net::offline()).is_err(), "requires API key");

    let file_v = json!({
        "data": {
            "attributes": {
                "meaningful_name": "dropper.dll",
                "md5": "22222222222222222222222222222222",
                "sha1": "1111111111111111111111111111111111111111",
                "sha256": "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d",
                "reputation": -85,
                "last_analysis_date": 1730000000,
                "last_analysis_stats": {"malicious": 48, "suspicious": 2, "harmless": 0, "undetected": 20},
                "popular_threat_classification": {"suggested_threat_label": "trojan.lumma/stealer"}
            }
        }
    });
    let ds = virustotal_parse(&file_v, &h_in);
    assert!(has_prop(&ds, "vt.detections", "48 malicious"));
    assert!(has_entity(&ds, EntityKind::Document, "dropper.dll"));
    assert!(has_entity(&ds, EntityKind::Other, "trojan.lumma/stealer"));
    assert!(has_entity(&ds, EntityKind::Hash, "22222222222222222222222222222222"));

    let ip_in = RunInput::new(None, EntityKind::IpAddress, "1.1.1.1");
    let ip_v = json!({
        "data": {
            "attributes": {
                "asn": 13335,
                "as_owner": "CLOUDFLARENET",
                "network": "1.1.1.0/24",
                "country": "AU",
                "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 20}
            }
        }
    });
    let ip_ds = virustotal_parse(&ip_v, &ip_in);
    assert!(has_entity(&ip_ds, EntityKind::Network, "AS13335"));
    assert!(has_entity(&ip_ds, EntityKind::Network, "1.1.1.0/24"));
    assert!(has_entity(&ip_ds, EntityKind::Organisation, "CLOUDFLARENET"));

    // Rejects javascript: URL even with key configured.
    vt.set_api_keys(&[("virustotal".into(), "test-key".into())].into_iter().collect());
    assert!(vt.run_one(&RunInput::new(None, EntityKind::Url, "javascript:alert(1)"), &Net::offline()).is_err());
    assert!(virustotal_parse(&json!({}), &h_in).is_empty());
}

#[test]
fn wave2_cli_parsers_ytdlp_ghunt_phoneinfoga_handle_valid_and_hostile_inputs() {
    // 1. yt-dlp JSON metadata parser
    let yt_json = json!({
        "extractor_key": "Youtube",
        "title": "Harbor Lane Investigation Briefing",
        "channel": "Harbor Investigations",
        "channel_id": "UC1234567890",
        "channel_url": "https://www.youtube.com/channel/UC1234567890",
        "uploader_url": "javascript:evil()",
        "channel_follower_count": 42000,
        "upload_date": "20260315",
        "description": "Official channel. Tips: tips@harbor.example or https://harbor.example/docs"
    })
    .to_string();
    let yt_in = RunInput::new(None, EntityKind::YoutubeAccount, "https://www.youtube.com/@harbor");
    let yt_out = tools::parsers::yt_dlp(&yt_json, &yt_in);
    assert!(has_entity(&yt_out.results, EntityKind::Person, "Harbor Investigations"));
    assert!(has_entity(&yt_out.results, EntityKind::YoutubeAccount, "UC1234567890"));
    assert!(has_entity(&yt_out.results, EntityKind::Email, "tips@harbor.example"));
    assert!(has_entity(&yt_out.results, EntityKind::Url, "https://harbor.example/docs"));
    assert!(!has_entity(&yt_out.results, EntityKind::OnlineAccount, "javascript:"));

    // 2. GHunt console & JSON parser
    let gh_txt = "[+] Target found!\nName : Alice Investigator\nGaia ID : 109876543210987654321\nLast profile edit : 2025-11-01 10:00:00 UTC\nMaps profile: https://www.google.com/maps/contrib/109876543210987654321\n";
    let gh_in = RunInput::new(None, EntityKind::Email, "alice@gmail.com");
    let gh_out = tools::parsers::ghunt(gh_txt, &gh_in);
    assert!(has_entity(&gh_out.results, EntityKind::Person, "Alice Investigator"));
    assert!(has_entity(&gh_out.results, EntityKind::GoogleAccount, "109876543210987654321"));
    assert!(has_entity(&gh_out.results, EntityKind::Url, "google.com/maps/contrib"));

    // 3. PhoneInfoga console parser
    let pi_txt = "Running local scan...\nValid: true\nRaw local: 4155550100\nLocal: (415) 555-0100\nE164: +14155550100\nInternational: +1 415-555-0100\nCountry: US\nCarrier: Verizon Wireless\nLine type: mobile\n";
    let pi_in = RunInput::new(None, EntityKind::PhoneNumber, "+14155550100");
    let pi_out = tools::parsers::phoneinfoga(pi_txt, &pi_in);
    assert!(has_entity(&pi_out.results, EntityKind::Location, "US"));
    assert!(has_entity(&pi_out.results, EntityKind::Organisation, "Verizon Wireless"));
    assert!(has_prop(&pi_out.results, "phoneinfoga.line_type", "mobile"));
}

#[test]
fn wave2_hardening_ytdlp_scope_multibyte_dates_and_media_type() {
    let all = tools::shipped();
    let ytdlp = all.iter().find(|m| m.id == "yt-dlp").unwrap();
    // Fix #1: yt-dlp must NOT accept arbitrary `url` while marked passive, and must disable generic extractor & playlists.
    assert!(!ytdlp.inputs.iter().any(|i| i == "url"));
    assert!(ytdlp.args.contains(&"--no-playlist".to_string()));
    assert!(ytdlp.args.contains(&"default,-generic".to_string()));
    assert!(!ytdlp.contacts_target);

    // Fix #5: PhoneInfoga contact_note explicitly warns about Google/OVH search-engine dorks.
    let pi = all.iter().find(|m| m.id == "phoneinfoga").unwrap();
    assert!(pi.contact_note.contains("Google/OVH"));

    // Fix #3: Multi-byte UTF-8 characters inside date strings never panic in set_occurred_at.
    let hostile_date = "2026-日本語テスト文字列🔥完了123456";
    let fr_ds = fr_annuaire_parse(
        &json!({"results": [{"siren": "123456789", "nom_complet": "UTF8 Date Test", "date_creation": hostile_date}]}),
        &RunInput::new(None, EntityKind::CompanyNumber, "123456789"),
        5,
    );
    assert!(has_entity(&fr_ds, EntityKind::Organisation, "UTF8 Date Test"));

    let mb_ds = malwarebazaar_parse(
        &json!({
            "query_status": "ok",
            "data": [{"signature": "TestFam", "first_seen": "2026-10-01 日本語テスト🔥"}]
        }),
        &RunInput::new(None, EntityKind::Hash, "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d"),
    );
    assert!(has_entity(&mb_ds, EntityKind::Other, "TestFam"));
}
