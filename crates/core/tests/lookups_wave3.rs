//! Wave 3 open & community OSINT lookups: deterministic offline tests using
//! real captured JSON fixtures (`littlesis_search.json`, `littlesis_rels.json`,
//! `peeringdb_asn.json`, `urlscan_search.json`, `xposedornot_check.json`) and
//! documented-schema payloads for key-gated community APIs, plus negative,
//! malformed, and hostile-input controls.

mod common;

use std::collections::HashMap;
use std::path::Path;

use bananalyst_core::case::Case;
use bananalyst_core::lookup::community_intel::*;
use bananalyst_core::lookup::open_intel::*;
use bananalyst_core::lookup::{Draft, Lookup, Registry};
use bananalyst_core::model::*;
use bananalyst_core::net::{CachedResponse, Net};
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
fn registry_contains_all_wave3_lookups_all_passive_and_key_flags_accurate() {
    let reg = Registry::builtin();
    let zero_key = ["littlesis", "peeringdb", "urlscan", "xposedornot"];
    let key_gated = ["occrp-aleph", "abuseipdb", "greynoise", "alienvault-otx"];

    for id in zero_key {
        let l = reg.get(id).unwrap_or_else(|| panic!("missing {id}"));
        assert!(!l.spec().contacts_target, "{id} must be passive");
        assert!(!l.needs_api_key(), "{id} works without an API key");
    }
    for id in key_gated {
        let l = reg.get(id).unwrap_or_else(|| panic!("missing {id}"));
        assert!(!l.spec().contacts_target, "{id} must be passive");
        assert!(l.needs_api_key(), "{id} requires a free community API key");
    }

    let mut blank_keys = HashMap::new();
    blank_keys.insert("occrp_aleph".into(), "   \n ".into());
    blank_keys.insert("abuseipdb".into(), "".into());
    blank_keys.insert("greynoise".into(), "  ".into());
    blank_keys.insert("alienvault_otx".into(), "\t".into());
    reg.set_api_keys(&blank_keys);
    for id in key_gated {
        assert!(reg.get(id).unwrap().needs_api_key(), "{id} must reject whitespace-only keys");
    }

    let mut keys = HashMap::new();
    keys.insert("occrp_aleph".into(), "k1".into());
    keys.insert("abuseipdb".into(), "k2".into());
    keys.insert("greynoise".into(), "k3".into());
    keys.insert("alienvault_otx".into(), "k4".into());
    reg.set_api_keys(&keys);
    for id in key_gated {
        assert!(!reg.get(id).unwrap().needs_api_key(), "{id} should be ready after key set");
    }
}

#[test]
fn littlesis_rel_slug_decodes_utf8_and_rejects_foreign_hosts() {
    assert_eq!(
        littlesis_rel_from_url("https://littlesis.org/org/39682-Soci%C3%A9t%C3%A9_G%C3%A9n%C3%A9rale?ref=api#top"),
        Some((EntityKind::Organisation, "Société Générale".into()))
    );
    assert_eq!(
        littlesis_rel_from_url("https://www.littlesis.org/person/12345-Jean-Claude_Juncker"),
        Some((EntityKind::Person, "Jean-Claude Juncker".into()))
    );
    assert_eq!(littlesis_rel_from_url("https://evil.example/org/2-ExxonMobil"), None);
    assert_eq!(littlesis_rel_from_url("javascript:alert(1)"), None);
}

#[test]
fn littlesis_parses_real_exxonmobil_search_and_relationships_fixtures() {
    let input = RunInput::new(None, EntityKind::Organisation, "ExxonMobil");
    let (ds, top) = littlesis_search_parse(&fixture_json("littlesis_search.json"), &input, 5);
    assert!(has_entity(&ds, EntityKind::Organisation, "ExxonMobil"));
    assert!(has_entity(&ds, EntityKind::Domain, "exxonmobil.com"));
    assert!(has_entity(&ds, EntityKind::CompanyNumber, "0000034088"));
    let top = top.expect("top match");
    assert_eq!((top.0, top.1), (2, EntityKind::Organisation));

    let (rels, more) = littlesis_rels_parse(&fixture_json("littlesis_rels.json"), &top, 20);
    assert_eq!((rels.len(), more), (20, true));
    assert!(has_entity(&rels, EntityKind::Organisation, "National Association of Manufacturers"));

    // End-to-end offline seeded run (search + relationships) & negative control.
    let net = Net::offline();
    let u1 = "https://littlesis.org/api/entities/search?q=ExxonMobil";
    let u2 = "https://littlesis.org/api/entities/2/relationships?page=1";
    let mut seed = HashMap::new();
    seed.insert(format!("GET {u1}"), cached_ok(u1, fixture_bytes("littlesis_search.json"), "application/json"));
    seed.insert(format!("GET {u2}"), cached_ok(u2, fixture_bytes("littlesis_rels.json"), "application/json"));
    net.seed_cache(seed);
    let out = LittleSis::new().run_one(&input, &net).unwrap();
    assert_eq!(out.evidence.len(), 2);
    assert!(LittleSis::new().run_one(&RunInput::new(None, EntityKind::Person, "a"), &Net::offline()).is_err());
    assert!(littlesis_search_parse(&json!({}), &input, 5).0.is_empty());
}

/// The links in a case, as "from > kind > to".
fn links(case: &Case) -> Vec<String> {
    let name = |id| case.entity(id).unwrap().value.clone();
    case.relationships.iter().map(|r| format!("{} > {} > {}", name(r.from), r.kind, name(r.to))).collect()
}

#[test]
fn littlesis_reads_both_sides_of_a_relationship() {
    let answers = [
        ("https://littlesis.org/api/entities/search?q=ExxonMobil".to_string(), fixture_json("littlesis_search.json")),
        ("https://littlesis.org/api/entities/2/relationships?page=1".to_string(), fixture_json("littlesis_rels.json")),
    ];
    let mut case = Case::new("Power map", "S.A.");
    let notes = common::look_up(&mut case, "littlesis", EntityKind::Organisation, "ExxonMobil", &answers).unwrap();
    let links = links(&case);
    // Most relationships have the company as their second party.
    for expected in [
        "ExxonMobil > donated_to > National Association of Manufacturers",
        "Chris Carr > position_at > ExxonMobil",
        "Arjuna Capital > owner_of > ExxonMobil",
        "ExxonMobil > owner_of > Pioneer Natural Resources Company",
    ] {
        assert!(links.iter().any(|l| l == expected), "{expected} is missing: {links:#?}");
    }
    assert!(notes.contains("more relationships of ExxonMobil than the 20 added here"), "{notes}");
}

#[test]
fn littlesis_keeps_repeated_donations_and_people_of_one_name_apart() {
    let row = |first: (u64, &str), second: (u64, &str), category: u64, amount: Option<u64>, start: Option<&str>| {
        let url = |(id, name): (u64, &str)| format!("https://littlesis.org/{}/{id}-{}", if id < 100 { "org" } else { "person" }, name.replace(' ', "_"));
        json!({"attributes": {"entity1_id": first.0, "entity2_id": second.0, "category_id": category, "amount": amount, "currency": amount.map(|_| "usd"), "start_date": start},
               "entity": url(first), "related": url(second)})
    };
    let (company, party) = ((7, "Harbor Lane"), (8, "Harbor Party"));
    let rows = json!({"meta": {"pageCount": 1}, "data": [
        row(company, party, 5, Some(50000), Some("2018-00-00")),
        row(company, party, 5, Some(50000), Some("2019-00-00")),
        row(company, party, 5, Some(7000), Some("2019-03-02")),
        row((101, "Jane Roe"), company, 1, None, None),
        row((102, "Jane Roe"), company, 10, None, None),
        row((9, "Somebody Else"), party, 5, Some(1), None),
    ]});
    let answers = [
        ("https://littlesis.org/api/entities/search?q=Harbor%20Lane".to_string(), json!({"data": [{"id": 7, "attributes": {"name": "Harbor Lane", "primary_ext": "Org"}}]})),
        ("https://littlesis.org/api/entities/7/relationships?page=1".to_string(), rows),
    ];
    let mut case = Case::new("Power map", "S.A.");
    for _ in 0..2 {
        let notes = common::look_up(&mut case, "littlesis", EntityKind::Organisation, "Harbor Lane", &answers).unwrap();
        assert_eq!(notes, "");
    }
    let donations: Vec<_> = case.relationships.iter().filter_map(|r| r.amount.as_ref()).map(|a| format!("{} {}", a.value, a.asset)).collect();
    assert_eq!(donations, ["50000 USD", "50000 USD", "7000 USD"]);
    let links = links(&case);
    assert_eq!(links[3..], ["Jane Roe (LittleSis 101) > position_at > Harbor Lane", "Jane Roe (LittleSis 102) > owner_of > Harbor Lane"]);
}

#[test]
fn peeringdb_parses_real_cloudflare_asn_fixture_and_org_search() {
    let input = RunInput::new(None, EntityKind::Network, "AS13335");
    let (ds, _) = peeringdb_net_parse(&fixture_json("peeringdb_asn.json"), &input, 5);
    assert!(has_entity(&ds, EntityKind::Organisation, "Cloudflare"));
    assert!(has_entity(&ds, EntityKind::Domain, "cloudflare.com"));
    assert!(has_prop(&ds, "peeringdb.irr_as_set", "AS-CLOUDFLARE"));
    assert!(has_prop(&ds, "peeringdb.network_type", "Content"));

    let org_in = RunInput::new(None, EntityKind::Organisation, "Cloudflare");
    let (ds_org, _) = peeringdb_net_parse(&fixture_json("peeringdb_asn.json"), &org_in, 5);
    assert!(has_entity(&ds_org, EntityKind::Network, "AS13335"));
    // Website domain in org-search mode must link directly to `org_in` (not an unemitted full org name).
    let web_links_to_input = ds_org.iter().any(|d| match &d.item {
        ProposedItem::Entity { kind: EntityKind::Domain, links, .. } => {
            links.iter().any(|l| l.other == EntityRef::Key { kind: EntityKind::Organisation, value: "Cloudflare".into() })
        }
        _ => false,
    });
    assert!(web_links_to_input, "PeeringDB org search website must link to the queried card");
    // Hostile non-HTTP looking_glass scheme must be stripped.
    let bad_lg = json!({"data": [{"asn": 64500, "name": "TestNet", "looking_glass": "javascript:alert(1)"}]});
    let (ds_bad_lg, _) = peeringdb_net_parse(&bad_lg, &input, 5);
    assert!(!has_prop(&ds_bad_lg, "peeringdb.looking_glass", "javascript"));
    assert!(peeringdb_net_parse(&json!({}), &input, 5).0.is_empty());
}

#[test]
fn urlscan_parses_real_search_fixture_and_rejects_bad_inputs() {
    assert_eq!(urlscan_query(EntityKind::Domain, "Example.COM.").unwrap(), "page.domain:example.com");
    assert_eq!(urlscan_query(EntityKind::IpAddress, "1.1.1.1").unwrap(), "page.ip:\"1.1.1.1\"");
    assert_eq!(
        urlscan_query(EntityKind::Url, "https://pastebin.com/raw/abc123?x=1").unwrap(),
        "page.url:\"https://pastebin.com/raw/abc123?x=1\" OR task.url:\"https://pastebin.com/raw/abc123?x=1\""
    );
    assert_eq!(
        urlscan_query(EntityKind::Url, "http://[2001:db8::1]:8080/login").unwrap(),
        "page.url:\"http://[2001:db8::1]:8080/login\" OR task.url:\"http://[2001:db8::1]:8080/login\""
    );
    assert!(urlscan_query(EntityKind::Domain, "bad host; OR *").is_err());
    assert!(urlscan_query(EntityKind::Domain, "-bad.example.com").is_err());
    assert!(urlscan_query(EntityKind::Url, "javascript:alert(1)").is_err());

    let input = RunInput::new(None, EntityKind::Domain, "example.com");
    let ds = urlscan_search_parse(&fixture_json("urlscan_search.json"), &input, 5);
    assert!(has_prop(&ds, "urlscan.scans_found", "2"));
    assert!(has_entity(&ds, EntityKind::IpAddress, "104.20.23.154"));
    assert!(has_entity(&ds, EntityKind::Network, "AS13335"));
    assert!(has_entity(&ds, EntityKind::Url, "https://www.example.com/"));
    assert!(urlscan_search_parse(&json!({"results": []}), &input, 5).is_empty());
}

#[test]
fn xposedornot_parses_real_breach_fixture_and_handles_404() {
    let input = RunInput::new(None, EntityKind::Email, "test@example.com");
    let ds = xposedornot_parse(&fixture_json("xposedornot_check.json"), &input, 10);
    assert!(has_prop(&ds, "xposedornot.breaches", "Adobe"));
    assert!(has_entity(&ds, EntityKind::Event, "Adobe"));
    assert!(has_entity(&ds, EntityKind::Event, "SoundCloud"));
    assert!(XposedOrNot::new().run_one(&RunInput::new(None, EntityKind::Email, "not-an-email"), &Net::offline()).is_err());
    assert!(XposedOrNot::new().run_one(&RunInput::new(None, EntityKind::Email, "user@localhost"), &Net::offline()).is_err());
    assert!(XposedOrNot::new().run_one(&RunInput::new(None, EntityKind::Email, "https://user@example.com/path"), &Net::offline()).is_err());
    assert!(xposedornot_parse(&json!({"Error": "Not found"}), &input, 10).is_empty());
}

#[test]
fn occrp_aleph_parses_ftm_entities_and_enforces_key() {
    let input = RunInput::new(None, EntityKind::Organisation, "Acme");
    assert!(OccrpAleph::new().run_one(&input, &Net::offline()).is_err());

    let v = json!({
        "status": "ok",
        "total": 2,
        "results": [
            {
                "id": "abc-1",
                "schema": "Company",
                "caption": "Acme Offshore Holdings Ltd",
                "collection_id": "42",
                "datasets": ["panama_papers"],
                "properties": {
                    "country": ["pa"],
                    "registrationNumber": ["987654"],
                    "incorporationDate": ["2011-04-12"]
                }
            },
            {
                "id": "abc-2",
                "schema": "Person",
                "caption": "John Nominee",
                "properties": { "nationality": ["gb"], "birthDate": ["1970-01-01"] }
            }
        ]
    });
    let ds = aleph_entities_parse(&v, &input, 10);
    assert!(has_entity(&ds, EntityKind::Organisation, "Acme Offshore Holdings Ltd"));
    assert!(has_entity(&ds, EntityKind::Person, "John Nominee"));
    assert!(has_prop(&ds, "aleph.datasets", "panama_papers"));
    assert!(aleph_entities_parse(&json!({}), &input, 10).is_empty());
}

#[test]
fn abuseipdb_and_greynoise_parse_ip_reputation_and_enforce_keys() {
    let ip_in = RunInput::new(None, EntityKind::IpAddress, "1.1.1.1");
    assert!(AbuseIpDb::new().run_one(&ip_in, &Net::offline()).is_err());
    assert!(GreyNoise::new().run_one(&ip_in, &Net::offline()).is_err());

    let ab_v = json!({
        "data": {
            "ipAddress": "203.0.113.5",
            "abuseConfidenceScore": 87,
            "totalReports": 42,
            "numDistinctUsers": 14,
            "isTor": true,
            "usageType": "Data Center/Web Hosting/Transit",
            "isp": "Example Hosting LLC",
            "domain": "hosting.example",
            "hostnames": ["exit1.hosting.example"],
            "countryCode": "NL",
            "lastReportedAt": "2026-11-20T10:00:00+00:00"
        }
    });
    let ab_ds = abuseipdb_parse(&ab_v, &ip_in);
    assert!(has_prop(&ab_ds, "abuseipdb.confidence_score", "87%"));
    assert!(has_prop(&ab_ds, "abuseipdb.is_tor", "yes"));
    assert!(has_entity(&ab_ds, EntityKind::Organisation, "Example Hosting LLC"));
    assert!(has_entity(&ab_ds, EntityKind::Domain, "exit1.hosting.example"));
    assert!(has_entity(&ab_ds, EntityKind::Location, "NL"));

    let gn_v = json!({
        "ip": "1.1.1.1",
        "noise": false,
        "riot": true,
        "classification": "benign",
        "name": "Cloudflare Public DNS",
        "link": "https://viz.greynoise.io/riot/1.1.1.1",
        "last_seen": "2026-11-26"
    });
    let gn_ds = greynoise_parse(&gn_v, &ip_in);
    assert!(has_prop(&gn_ds, "greynoise.classification", "benign"));
    assert!(has_prop(&gn_ds, "greynoise.riot", "yes"));
    assert!(has_prop(&gn_ds, "greynoise.visualizer_url", "https://viz.greynoise.io/riot/1.1.1.1"));
    assert!(has_entity(&gn_ds, EntityKind::Organisation, "Cloudflare Public DNS"));
    let gn_bad = json!({"ip": "1.1.1.1", "noise": true, "riot": false, "link": "javascript:alert(1)"});
    assert!(!has_prop(&greynoise_parse(&gn_bad, &ip_in), "greynoise.visualizer_url", "javascript"));
    assert!(abuseipdb_parse(&json!({}), &ip_in).is_empty());
    assert!(greynoise_parse(&json!({}), &ip_in).is_empty());
}

#[test]
fn alienvault_otx_builds_endpoints_parses_pulses_and_handles_hostile_dates() {
    assert_eq!(otx_endpoint(EntityKind::IpAddress, "8.8.8.8").unwrap(), "https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general");
    assert_eq!(otx_endpoint(EntityKind::IpAddress, "2001:4860:4860::8888").unwrap(), "https://otx.alienvault.com/api/v1/indicators/IPv6/2001:4860:4860::8888/general");
    assert_eq!(otx_endpoint(EntityKind::Domain, "Example.COM.").unwrap(), "https://otx.alienvault.com/api/v1/indicators/domain/example.com/general");
    assert!(otx_endpoint(EntityKind::Domain, "https://example.com/secret?token=1").is_err());
    assert!(otx_endpoint(EntityKind::Domain, "user@example.com").is_err());
    assert!(otx_endpoint(EntityKind::Url, "javascript:alert(1)").is_err());

    let ip_in = RunInput::new(None, EntityKind::IpAddress, "203.0.113.9");
    assert!(AlienVaultOtx::new().run_one(&ip_in, &Net::offline()).is_err());

    let otx_v = json!({
        "indicator": "203.0.113.9",
        "reputation": -10,
        "asn": "AS15169 Google LLC",
        "country_name": "United States",
        "pulse_info": {
            "count": 1,
            "pulses": [{
                "id": "pulse-1",
                "name": "APT-Example C2 Infrastructure",
                "created": "2026-日本語テスト🔥",
                "tags": ["apt", "c2"],
                "adversary": "APT-Example",
                "malware_families": [{"display_name": "CobaltStrike"}]
            }]
        }
    });
    let ds = otx_general_parse(&otx_v, &ip_in, 10);
    assert!(has_prop(&ds, "otx.pulse_count", "1"));
    assert!(has_entity(&ds, EntityKind::Network, "AS15169"));
    assert!(has_entity(&ds, EntityKind::Document, "APT-Example C2 Infrastructure"));
    assert!(has_entity(&ds, EntityKind::Organisation, "APT-Example"));
    assert!(has_entity(&ds, EntityKind::Other, "CobaltStrike"));
    assert!(otx_general_parse(&json!("bad"), &ip_in, 10).is_empty());
}
