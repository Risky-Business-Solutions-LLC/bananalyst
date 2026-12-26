//! Wave 1 free OSINT lookups: deterministic offline unit & fixture tests
//! using real captured JSON/text responses in `tests/fixtures/lookups/`,
//! plus malformed/negative/error-case controls (per docs/HANDOFF.md §8).

use std::collections::HashMap;
use std::path::Path;

use bananalyst_core::lookup::assets_geo::*;
use bananalyst_core::lookup::chain_ext::*;
use bananalyst_core::lookup::corporate::*;
use bananalyst_core::lookup::cyber::*;
use bananalyst_core::lookup::identity::*;
use bananalyst_core::lookup::offline::*;
use bananalyst_core::lookup::sources::*;
use bananalyst_core::case::Case;
use bananalyst_core::lookup::dns::DnsLookup;
use bananalyst_core::lookup::{input_ref, Draft, Engine, JobEvent, Lookup, LookupOutput, LookupSpec, Registry};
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

fn fixture_text(name: &str) -> String {
    String::from_utf8(fixture_bytes(name)).unwrap()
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
            *k == kind && (value.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()) || label.as_deref().unwrap_or("").to_ascii_lowercase().contains(&needle.to_ascii_lowercase()))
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
fn registry_contains_all_wave1_lookups_and_all_are_passive() {
    let reg = Registry::builtin();
    let expected = [
        "offline-decode",
        "nhtsa-vin",
        "adsbdb",
        "nominatim",
        "sec-edgar",
        "eu-vies",
        "openfigi",
        "cve-intel",
        "circl-hashlookup",
        "ripestat",
        "smart-contract",
        "solana-rpc",
        "public-profiles",
        "email-profiles",
        "gravatar",
        "pgp-keyserver",
    ];
    for id in expected {
        let l = reg.get(id).unwrap_or_else(|| panic!("missing builtin lookup {id}"));
        assert!(!l.spec().contacts_target, "{id} must be passive (contacts_target = false)");
        assert!(!l.spec().contact_note.is_empty(), "{id} must explain who is contacted");
        assert!(!l.spec().accepts.is_empty(), "{id} must accept at least one EntityKind");
    }
    // Extended GLEIF now accepts CompanyNumber as well as Organisation and Lei.
    let gleif = reg.get("gleif").unwrap();
    assert!(gleif.spec().accepts.contains(&EntityKind::CompanyNumber));
}

#[test]
fn offline_decode_covers_all_nine_types_and_rejects_bad_inputs() {
    let dec = OfflineDecode::new();
    let net = Net::offline();

    // Positive checks across all 9 entity kinds.
    let vin = dec.run_one(&RunInput::new(None, EntityKind::Vehicle, "1HGCM82633A004352"), &net).unwrap();
    assert!(has_prop(&vin.results, "vin.manufacturer", "Honda"));
    assert!(has_entity(&vin.results, EntityKind::Location, "United States"));
    assert!(has_entity(&vin.results, EntityKind::Organisation, "Honda"));

    let mmsi = dec.run_one(&RunInput::new(None, EntityKind::Vessel, "353136000"), &net).unwrap();
    assert!(has_prop(&mmsi.results, "vessel.flag_state", "Panama"));
    assert!(has_entity(&mmsi.results, EntityKind::Location, "Panama"));

    let imo = dec.run_one(&RunInput::new(None, EntityKind::Vessel, "IMO 9074729"), &net).unwrap();
    assert!(has_prop(&imo.results, "vessel.imo_checksum", "valid"));

    let iban = dec.run_one(&RunInput::new(None, EntityKind::Iban, "GB82 WEST 1234 5698 7654 32"), &net).unwrap();
    assert!(has_prop(&iban.results, "iban.valid", "valid"));
    assert!(has_entity(&iban.results, EntityKind::BankCode, "123456"));

    let bic = dec.run_one(&RunInput::new(None, EntityKind::SwiftBic, "DEUTDEFFXXX"), &net).unwrap();
    assert!(has_prop(&bic.results, "bic.branch", "Head office"));
    assert!(has_entity(&bic.results, EntityKind::Location, "Germany"));

    let aba = dec.run_one(&RunInput::new(None, EntityKind::BankCode, "021000021"), &net).unwrap();
    assert!(has_prop(&aba.results, "bank_code.fed_district", "New York"));

    let card = dec.run_one(&RunInput::new(None, EntityKind::PaymentCard, "4111 1111 1111 1111"), &net).unwrap();
    assert!(has_prop(&card.results, "card.brand", "Visa"));
    assert!(!String::from_utf8_lossy(&card.evidence[0].bytes).contains("4111111111111111"));

    let phone = dec.run_one(&RunInput::new(None, EntityKind::PhoneNumber, "+44 20 7946 0958"), &net).unwrap();
    assert!(has_entity(&phone.results, EntityKind::Location, "United Kingdom"));

    let isin = dec.run_one(&RunInput::new(None, EntityKind::Security, "US0378331005"), &net).unwrap();
    assert!(has_prop(&isin.results, "isin.valid", "valid"));
    assert!(has_entity(&isin.results, EntityKind::Location, "United States"));

    let xmr = dec.run_one(&RunInput::new(None, EntityKind::MoneroAddress, "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A"), &net).unwrap();
    assert!(has_prop(&xmr.results, "monero.address_type", "Mainnet standard"));

    // Negative / malformed controls (must fail or flag invalid).
    assert!(dec.run_one(&RunInput::new(None, EntityKind::Vehicle, "NOT-A-VIN"), &net).is_err());
    assert!(dec.run_one(&RunInput::new(None, EntityKind::Vessel, "Titanic"), &net).is_err());
    assert!(dec.run_one(&RunInput::new(None, EntityKind::SwiftBic, "BAD"), &net).is_err());
    assert!(dec.run_one(&RunInput::new(None, EntityKind::PhoneNumber, "020 7946 0958"), &net).is_err());
    let bad_iban = dec.run_one(&RunInput::new(None, EntityKind::Iban, "DE89370400440532013001"), &net).unwrap();
    assert!(has_prop(&bad_iban.results, "iban.valid", "INVALID"));
    assert!(dec.run_one(&RunInput::new(None, EntityKind::Domain, "example.com"), &net).is_err());
}

#[test]
fn nhtsa_vin_parses_real_fixture_and_handles_malformed() {
    let input = RunInput::new(None, EntityKind::Vehicle, "1HGCM82633A004352");
    let ds = nhtsa_vin_parse(&fixture_json("nhtsa_vin.json"), &input);
    assert!(has_prop(&ds, "vehicle.make", "HONDA"));
    assert!(has_prop(&ds, "vehicle.model", "Accord"));
    assert!(has_prop(&ds, "vehicle.model_year", "2003"));
    assert!(has_entity(&ds, EntityKind::Organisation, "AMERICAN HONDA MOTOR"));
    assert!(has_entity(&ds, EntityKind::Location, "MARYSVILLE"));
    // Negative controls.
    assert!(nhtsa_vin_parse(&json!({}), &input).is_empty());
    assert!(NhtsaVin::new().run_one(&RunInput::new(None, EntityKind::Vehicle, "SHORT"), &Net::offline()).is_err());
}

#[test]
fn adsbdb_parses_real_fixture_and_handles_empty() {
    let input = RunInput::new(None, EntityKind::Aircraft, "N628TS");
    let ds = adsbdb_parse(&fixture_json("adsbdb_aircraft.json"), &input);
    assert!(has_prop(&ds, "aircraft.mode_s_hex", "A835AF"));
    assert!(has_prop(&ds, "aircraft.model", "G650 ER"));
    assert!(has_entity(&ds, EntityKind::Organisation, "Falcon Landing LLC"));
    assert!(has_entity(&ds, EntityKind::Organisation, "Gulfstream Aerospace"));
    assert!(has_entity(&ds, EntityKind::Location, "United States"));
    // Negative controls.
    assert!(adsbdb_parse(&json!({"response": "unknown aircraft"}), &input).is_empty());
    assert!(AdsbDb::new().run_one(&RunInput::new(None, EntityKind::Aircraft, "bad tail!@#"), &Net::offline()).is_err());
}

#[test]
fn nominatim_parses_real_fixture_and_lat_lon_detection() {
    let input = RunInput::new(None, EntityKind::Location, "10 Downing Street London");
    let ds = nominatim_parse(&fixture_json("nominatim_search.json"), &input);
    assert!(has_prop(&ds, "geo.coordinates", "51.5034878"));
    assert!(has_prop(&ds, "geo.postcode", "SW1A 2AA"));
    assert!(has_entity(&ds, EntityKind::Location, "United Kingdom"));
    assert!(has_entity(&ds, EntityKind::Url, "openstreetmap.org/relation/1879842"));
    assert_eq!(parse_lat_lon("51.5034, -0.1276"), Some((51.5034, -0.1276)));
    assert_eq!(parse_lat_lon("999.0, 0.0"), None);
    assert_eq!(parse_lat_lon("10 Downing Street"), None);
    assert!(nominatim_parse(&json!([]), &input).is_empty());
}

#[test]
fn gleif_company_number_fixture_links_org_and_lei() {
    let url = "https://api.gleif.org/api/v1/lei-records?filter[entity.registeredAs]=00445790&page[size]=20";
    let net = Net::offline();
    let mut seed = HashMap::new();
    seed.insert(format!("GET {url}"), cached_ok(url, fixture_bytes("gleif_registered_as.json"), "application/vnd.api+json"));
    net.seed_cache(seed);
    let out = Gleif::new().run_one(&RunInput::new(None, EntityKind::CompanyNumber, "00445790"), &net).unwrap();
    assert!(!out.evidence.is_empty());
    assert!(has_entity(&out.results, EntityKind::Organisation, "TESCO"));
    assert!(has_entity(&out.results, EntityKind::Lei, "2138002P5RNKC5W2JZ46"));
}

#[test]
fn sec_edgar_parses_submissions_and_efts_fixtures() {
    let ciks = sec_efts_ciks(&fixture_json("sec_edgar_efts.json"));
    assert_eq!(ciks[0].0, "0000320193");
    assert_eq!(parse_sec_cik("320193"), Some("0000320193".into()));
    assert_eq!(parse_sec_cik("CIK0000320193"), Some("0000320193".into()));
    assert_eq!(parse_sec_cik("Apple Inc"), None);

    let input = RunInput::new(None, EntityKind::CompanyNumber, "0000320193");
    let ds = sec_submission_parse(&fixture_json("sec_edgar_submissions.json"), &input, 10);
    assert!(has_entity(&ds, EntityKind::Organisation, "Apple Inc."));
    assert!(has_entity(&ds, EntityKind::TaxId, "942404110"));
    assert!(has_entity(&ds, EntityKind::Location, "CUPERTINO"));
    assert!(has_entity(&ds, EntityKind::Document, "SEC Form"));
    assert!(has_prop(&ds, "sec.tickers", "AAPL"));
    // Negative control.
    assert!(sec_submission_parse(&json!({}), &input, 10).is_empty());
}

#[test]
fn eu_vies_parses_ie_and_redacted_de_fixtures_and_rejects_non_eu() {
    assert_eq!(parse_eu_vat("IE 6388047V"), Some(("IE".into(), "6388047V".into())));
    assert_eq!(parse_eu_vat("GR123456789"), Some(("EL".into(), "123456789".into())));
    assert_eq!(parse_eu_vat("US123456789"), None);

    let ie_in = RunInput::new(None, EntityKind::TaxId, "IE6388047V");
    let ds_ie = eu_vies_parse(&fixture_json("eu_vies_ie.json"), &ie_in, "IE");
    assert!(has_prop(&ds_ie, "vies.valid", "valid"));
    assert!(has_entity(&ds_ie, EntityKind::Organisation, "GOOGLE IRELAND LIMITED"));
    assert!(has_entity(&ds_ie, EntityKind::Location, "DUBLIN 4"));

    // Germany redacts name/address as "---" — must NOT create bogus "---" entities!
    let de_in = RunInput::new(None, EntityKind::TaxId, "DE122268496");
    let ds_de = eu_vies_parse(&fixture_json("eu_vies_de.json"), &de_in, "DE");
    assert!(!has_entity(&ds_de, EntityKind::Organisation, "---"));
    assert!(!has_entity(&ds_de, EntityKind::Location, "---"));
    assert!(EuVies::new().run_one(&RunInput::new(None, EntityKind::TaxId, "US942404110"), &Net::offline()).is_err());
}

#[test]
fn openfigi_parses_real_fixture_and_rejects_bad_isin() {
    let input = RunInput::new(None, EntityKind::Security, "US0378331005");
    let ds = openfigi_parse(&fixture_json("openfigi_isin.json"), &input);
    assert!(has_prop(&ds, "security.ticker", "AAPL"));
    assert!(has_prop(&ds, "security.figi", "BBG000B9XRY4"));
    assert!(has_entity(&ds, EntityKind::Organisation, "APPLE INC"));
    // Negative controls.
    assert!(openfigi_parse(&json!([{"warning": "No identifier found."}]), &input).is_empty());
    assert!(OpenFigi::new().run_one(&RunInput::new(None, EntityKind::Security, "INVALID"), &Net::offline()).is_err());
}

#[test]
fn cve_intel_parses_nvd_epss_and_cisa_kev_fixtures() {
    let input = RunInput::new(None, EntityKind::Cve, "CVE-2021-44228");
    let nvd = nvd_parse(&fixture_json("nvd_cve.json"), &input);
    assert!(has_prop(&nvd, "cve.cvss_score", "10.0"));
    assert!(has_prop(&nvd, "cve.cwes", "CWE-502"));
    assert!(has_entity(&nvd, EntityKind::Url, "packetstormsecurity.com"));

    let epss = epss_parse(&fixture_json("epss_cve.json"), &input);
    assert!(has_prop(&epss, "cve.epss_probability", "0.99999"));

    let kev_hit = cisa_kev_parse(&fixture_json("cisa_kev.json"), &input);
    assert!(has_prop(&kev_hit, "cve.cisa_kev", "Actively exploited"));
    assert!(has_prop(&kev_hit, "cve.kev_ransomware_use", "Known"));

    // Negative controls: unlisted CVE and invalid CVE syntax.
    let kev_miss = cisa_kev_parse(&fixture_json("cisa_kev.json"), &RunInput::new(None, EntityKind::Cve, "CVE-1999-0001"));
    assert!(has_prop(&kev_miss, "cve.cisa_kev", "not listed"));
    assert!(!valid_cve_id("NOT-A-CVE"));
    assert!(CveIntel::new().run_one(&RunInput::new(None, EntityKind::Cve, "BAD-123"), &Net::offline()).is_err());
}

#[test]
fn circl_hashlookup_parses_fixture_and_rejects_bad_hash() {
    let input = RunInput::new(None, EntityKind::Hash, "fffffdac1b1b4c513896c805c2c698d9688be69f");
    let ds = circl_hashlookup_parse(&fixture_json("circl_hashlookup.json"), &input);
    assert!(has_prop(&ds, "hashlookup.known_good", "yes"));
    assert!(has_prop(&ds, "hashlookup.product", "BlackArch Linux"));
    assert!(has_entity(&ds, EntityKind::Document, ".rela.dyn"));
    assert!(has_entity(&ds, EntityKind::Hash, "131312a96cad4acaa7e2631a34a0d47c"));
    assert_eq!(hash_algorithm("not-a-hash"), None);
    assert!(CirclHashlookup::new().run_one(&RunInput::new(None, EntityKind::Hash, "12345"), &Net::offline()).is_err());
}

#[test]
fn ripestat_parses_network_info_as_overview_prefixes_and_abuse() {
    let ip_in = RunInput::new(None, EntityKind::IpAddress, "1.1.1.1");
    let ni = ripestat_network_info_parse(&fixture_json("ripestat_network_info.json"), &ip_in);
    assert!(has_entity(&ni, EntityKind::Network, "1.1.1.0/24"));
    assert!(has_entity(&ni, EntityKind::Network, "AS13335"));

    let asn_in = RunInput::new(None, EntityKind::Network, "AS13335");
    let ov = ripestat_as_overview_parse(&fixture_json("ripestat_as_overview.json"), &asn_in);
    assert!(has_entity(&ov, EntityKind::Organisation, "Cloudflare"));

    let pfxs = ripestat_announced_prefixes_parse(&fixture_json("ripestat_announced_prefixes.json"), &asn_in, 10);
    assert!(pfxs.iter().filter(|d| matches!(&d.item, ProposedItem::Entity { kind: EntityKind::Network, .. })).count() >= 1);

    let abuse = ripestat_abuse_parse(&fixture_json("ripestat_abuse_contact.json"), &ip_in);
    assert!(has_entity(&abuse, EntityKind::Email, "helpdesk@apnic.net"));

    // Negative controls.
    assert_eq!(parse_asn("1.1.1.0/24"), None);
    assert!(RipeStat::new().run_one(&RunInput::new(None, EntityKind::Network, "not-an-ip-or-asn"), &Net::offline()).is_err());
}

#[test]
fn smart_contract_parses_blockscout_and_sourcify_fixtures() {
    let input = RunInput::new(None, EntityKind::SmartContract, "0xdac17f958d2ee523a2206206994597c13d831ec7");
    let ds = blockscout_contract_parse(
        Some(&fixture_json("blockscout_contract_addr.json")),
        Some(&fixture_json("blockscout_smart_contract.json")),
        Some(&fixture_json("blockscout_token.json")),
        Some(&fixture_json("sourcify_contract.json")),
        &input,
    );
    assert!(has_prop(&ds, "contract.name", "TetherToken"));
    assert!(has_prop(&ds, "token.symbol", "USDT"));
    assert!(has_prop(&ds, "sourcify.match", "match"));
    assert!(has_entity(&ds, EntityKind::EthereumAddress, "0x36928500bc1dcd7af6a2b4008875cc336b927d57"));
    assert!(has_entity(&ds, EntityKind::Transaction, "0x2f1c5c2b44f771e9"));
    // Negative control: rejects Tron/Solana address.
    assert!(SmartContractLookup::new().run_one(&RunInput::new(None, EntityKind::SmartContract, "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"), &Net::offline()).is_err());
}

#[test]
fn solana_rpc_parses_account_tokens_and_signatures_fixtures() {
    let input = RunInput::new(None, EntityKind::SolanaAddress, "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg");
    let props = solana_rpc_account_props(&fixture_json("solana_rpc_account.json"));
    assert!(props.iter().any(|(k, v)| k == "sol.balance" && v == "0.039869364 SOL"));

    let toks = solana_rpc_tokens_parse(&fixture_json("solana_rpc_tokens.json"), &input);
    assert!(has_prop(&toks, "sol.spl_balances", "127.110039 USDC"));
    assert!(has_entity(&toks, EntityKind::SmartContract, "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"));

    let sigs = solana_rpc_sigs_parse(&fixture_json("solana_rpc_sigs.json"), &input);
    assert_eq!(sigs.len(), 5);
    assert!(has_entity(&sigs, EntityKind::Transaction, "4Nffj4YCfYEa"));
    // Negative control.
    assert!(SolanaRpc::new().run_one(&RunInput::new(None, EntityKind::SolanaAddress, "0x1234"), &Net::offline()).is_err());
}

#[test]
fn identity_parses_github_bluesky_gravatar_and_ubuntu_hkp_fixtures() {
    let gh_in = RunInput::new(None, EntityKind::Username, "torvalds");
    let gh = github_user_parse(&fixture_json("github_user.json"), &gh_in);
    assert!(has_entity(&gh, EntityKind::OnlineAccount, "github.com/torvalds"));
    assert!(has_entity(&gh, EntityKind::Person, "Linus Torvalds"));
    assert!(has_entity(&gh, EntityKind::Organisation, "Linux Foundation"));
    assert!(has_entity(&gh, EntityKind::Location, "Portland, OR"));

    let bsky_in = RunInput::new(None, EntityKind::Username, "bsky.app");
    let bsky = bluesky_profile_parse(&fixture_json("bluesky_profile.json"), &bsky_in);
    assert!(has_entity(&bsky, EntityKind::OnlineAccount, "bsky.app/profile/bsky.app"));
    assert!(has_entity(&bsky, EntityKind::Domain, "bsky.app"));

    // Gravatar SHA-256 hashing check (trimmed, lower-cased SHA-256 of beau@dentedreality.com.au).
    assert_eq!(gravatar_sha256(" Beau@DentedReality.com.au "), "a919f0e9932ec2c866cf67ec327efb57b47ff3085acd375529af076d1ac56f27");
    let grav_in = RunInput::new(None, EntityKind::Email, "beau@dentedreality.com.au");
    let grav = gravatar_parse(&fixture_json("gravatar_v3.json"), &grav_in);
    assert!(has_entity(&grav, EntityKind::Person, "Beau Lebens"));
    assert!(has_entity(&grav, EntityKind::Organisation, "Automattic"));
    assert!(has_entity(&grav, EntityKind::XAccount, "x.com/beaulebens"));
    assert!(has_entity(&grav, EntityKind::InstagramAccount, "instagram.com/beaulebens"));

    let hkp_in = RunInput::new(None, EntityKind::Email, "security@debian.org");
    let hkp = hkp_parse(&fixture_text("ubuntu_hkp.txt"), &hkp_in);
    assert!(has_entity(&hkp, EntityKind::Certificate, "0D59D2B15144766A"));
    assert!(has_entity(&hkp, EntityKind::Email, "team@security.debian.org"));
    assert!(has_entity(&hkp, EntityKind::Person, "Debian Security Team"));

    // Negative controls.
    assert!(github_user_parse(&json!({"message": "Not Found"}), &gh_in).is_empty());
    assert!(bluesky_profile_parse(&json!({"error": "InvalidRequest"}), &bsky_in).is_empty());
    assert!(gravatar_parse(&json!({"error": "Profile not found"}), &grav_in).is_empty());
    assert!(hkp_parse("not hkp text", &hkp_in).is_empty());
    assert!(EmailProfiles::new().run_one(&RunInput::new(None, EntityKind::Email, "not-an-email"), &Net::offline()).is_err());
}

#[test]
fn utf8_multibyte_inputs_never_panic_in_short_or_hkp() {
    use bananalyst_core::lookup::chain::short;

    // Multi-byte UTF-8 characters (3-byte CJK & 4-byte emoji) straddling byte offsets 8 and len-4.
    let multi = "東京メトロポリタン銀行送金テスト🔥完了";
    let shortened = short(multi);
    assert!(shortened.contains('\u{2026}'));
    assert_eq!(shortened.chars().count(), 8 + 1 + 4);
    assert_eq!(short("短い文字列"), "短い文字列");

    // Non-hex or multi-byte PGP fingerprint lines are rejected cleanly without slicing panics.
    let input = RunInput::new(None, EntityKind::Email, "ops@example.org");
    let hostile_hkp = "info:1:2\npub:日本語フィンガープリント文字列テスト:1:4096:1700000000::\npub:0123456789ABCDEF0123456789ABCDEF01234567:1:4096:1700000000::\n";
    let ds = hkp_parse(hostile_hkp, &input);
    assert!(has_entity(&ds, EntityKind::Certificate, "0123456789ABCDEF0123456789ABCDEF01234567"));
    assert!(!has_entity(&ds, EntityKind::Certificate, "日本語"));
}

#[test]
fn draft_sanitizes_bidi_and_control_chars_and_rejects_hostile_urls() {
    // 1. Bidi override (\u{202E}) and control chars (\x1b, \0) stripped across Draft builders.
    let d = Draft::entity(EntityKind::Person, "Alice \u{202E}live\x1b[31m\0")
        .label("Display \u{202E}Label\nNext")
        .prop("key\u{202E}\n1", "val\u{2066}ue\x07")
        .quote("Quote \u{202E}with\tcontrol\x00");
    match &d.item {
        ProposedItem::Entity { value, label, properties, .. } => {
            assert!(!value.contains('\u{202E}') && !value.contains('\x1b') && !value.contains('\0'));
            assert_eq!(label.as_deref(), Some("Display Label Next"));
            assert_eq!(properties[0].0, "key 1");
            assert_eq!(properties[0].1, "value");
        }
        _ => panic!("expected entity draft"),
    }
    assert_eq!(d.quote.as_deref(), Some("Quote with control"));

    // 2. Hostile URL schemes (javascript:, file:, data:) and bare localhost rejected in profile parsers.
    assert_eq!(clean_http_url("javascript:alert(1)", true), None);
    assert_eq!(clean_http_url("file:///etc/passwd", true), None);
    assert_eq!(clean_http_url("data:text/html,<h1>x</h1>", false), None);
    assert_eq!(clean_http_url("http://localhost/admin", true), None);
    assert_eq!(clean_http_url("example.org/about", true).as_deref(), Some("https://example.org/about"));

    let gh_in = RunInput::new(None, EntityKind::Username, "mallory");
    let gh = github_user_parse(
        &json!({
            "login": "mallory",
            "html_url": "javascript:alert(1)",
            "blog": "javascript:evil()",
            "twitter_username": "../../evil"
        }),
        &gh_in,
    );
    assert!(has_entity(&gh, EntityKind::OnlineAccount, "https://github.com/mallory"));
    assert!(!gh.iter().any(|d| matches!(&d.item, ProposedItem::Entity { kind: EntityKind::Url | EntityKind::XAccount, .. })));

    let grav_in = RunInput::new(None, EntityKind::Email, "mallory@example.org");
    let grav = gravatar_parse(
        &json!({
            "hash": "abc123",
            "display_name": "Mallory",
            "profile_url": "file:///etc/shadow",
            "verified_accounts": [
                {"service_label": "Evil", "url": "javascript:alert(document.cookie)", "is_hidden": false},
                {"service_label": "GitHub", "url": "https://github.com/mallory", "is_hidden": false}
            ]
        }),
        &grav_in,
    );
    assert!(!has_entity(&grav, EntityKind::OnlineAccount, "file://"));
    assert!(!has_entity(&grav, EntityKind::OnlineAccount, "javascript:"));
    assert!(has_entity(&grav, EntityKind::OnlineAccount, "https://github.com/mallory"));

    // 3. SEC EDGAR primaryDocument path traversal falls back to browse-edgar instead of ../ URL.
    let sec_in = RunInput::new(None, EntityKind::CompanyNumber, "0000320193");
    let sec = sec_submission_parse(
        &json!({
            "cik": "320193",
            "name": "Test Corp",
            "filings": {
                "recent": {
                    "form": ["10-K"],
                    "filingDate": ["2025-01-15"],
                    "accessionNumber": ["0000320193-25-000001"],
                    "primaryDocument": ["../../evil/phish.htm"]
                }
            }
        }),
        &sec_in,
        5,
    );
    assert!(has_prop(&sec, "url", "browse-edgar"));
    assert!(!has_prop(&sec, "url", ".."));
}

#[test]
fn tether_address_matches_only_lookups_for_its_chain() {
    let reg = Registry::builtin();
    let accepts = |id: &str| reg.get(id).unwrap().spec().accepts.clone();

    let tron_usdt = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
    let sol_usdt = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB";
    let eth_usdt = "0xdAC17F958D2ee523a2206206994597C13D831ec7";

    // Tron USDT matches TronScan, not Solana or Ethereum contract/address lookups.
    assert!(accepts_item(&accepts("tron-address"), EntityKind::TetherAddress, tron_usdt));
    assert!(!accepts_item(&accepts("solana-rpc"), EntityKind::TetherAddress, tron_usdt));
    assert!(!accepts_item(&accepts("solana-address"), EntityKind::TetherAddress, tron_usdt));
    assert!(!accepts_item(&accepts("smart-contract"), EntityKind::TetherAddress, tron_usdt));
    assert!(!accepts_item(&accepts("eth-address"), EntityKind::TetherAddress, tron_usdt));

    // Solana USDT matches Solana lookups, not Tron or Ethereum.
    assert!(accepts_item(&accepts("solana-rpc"), EntityKind::TetherAddress, sol_usdt));
    assert!(accepts_item(&accepts("solana-address"), EntityKind::TetherAddress, sol_usdt));
    assert!(!accepts_item(&accepts("tron-address"), EntityKind::TetherAddress, sol_usdt));
    assert!(!accepts_item(&accepts("smart-contract"), EntityKind::TetherAddress, sol_usdt));

    // Ethereum USDT matches Smart Contract and Ethereum address lookups, not Tron or Solana.
    assert!(accepts_item(&accepts("smart-contract"), EntityKind::TetherAddress, eth_usdt));
    assert!(accepts_item(&accepts("eth-address"), EntityKind::TetherAddress, eth_usdt));
    assert!(!accepts_item(&accepts("tron-address"), EntityKind::TetherAddress, eth_usdt));
    assert!(!accepts_item(&accepts("solana-rpc"), EntityKind::TetherAddress, eth_usdt));

    // Chain-agnostic plugin specs (accepting CryptoAddress) still accept all three.
    assert!(accepts_item(&[EntityKind::CryptoAddress], EntityKind::TetherAddress, tron_usdt));
    assert!(accepts_item(&[EntityKind::CryptoAddress], EntityKind::TetherAddress, sol_usdt));
    assert!(accepts_item(&[EntityKind::CryptoAddress], EntityKind::TetherAddress, eth_usdt));
}

#[test]
fn smart_contract_attributes_entity_evidence_to_blockscout_address_and_gleif_validates_lei() {
    let addr = "0xdac17f958d2ee523a2206206994597c13d831ec7";
    let net = Net::offline();
    let mut seed = HashMap::new();
    let u_addr = format!("https://eth.blockscout.com/api/v2/addresses/{addr}");
    let u_sc = format!("https://eth.blockscout.com/api/v2/smart-contracts/{addr}");
    let u_src = format!("https://sourcify.dev/server/v2/contract/1/{addr}");
    seed.insert(format!("GET {u_addr}"), cached_ok(&u_addr, fixture_bytes("blockscout_contract_addr.json"), "application/json"));
    seed.insert(format!("GET {u_sc}"), cached_ok(&u_sc, fixture_bytes("blockscout_smart_contract.json"), "application/json"));
    seed.insert(format!("GET {u_src}"), cached_ok(&u_src, fixture_bytes("sourcify_contract.json"), "application/json"));
    net.seed_cache(seed);

    let sc_lookup = SmartContractLookup::new();
    assert_eq!(sc_lookup.spec().source, "smart-contract");
    assert_eq!(CveIntel::new().spec().source, "cve-intel");
    let out = sc_lookup.run_one(&RunInput::new(None, EntityKind::SmartContract, addr), &net).unwrap();
    assert_eq!(out.evidence.len(), 3);
    for d in &out.results {
        match &d.item {
            ProposedItem::Properties { .. } => assert_eq!(d.evidence, vec![0, 1, 2], "summary properties cite all fetched endpoints"),
            ProposedItem::Entity { .. } => assert_eq!(d.evidence, vec![0], "deployer/tx entities cite only Blockscout address response"),
        }
    }

    // GLEIF skips parent/child URL construction if a record carries a malformed LEI.
    let bad_gleif_url = "https://api.gleif.org/api/v1/lei-records?filter[entity.registeredAs]=99999999&page[size]=20";
    let bad_body = serde_json::to_vec(&json!({
        "data": [{
            "id": "../../etc/passwd",
            "attributes": {
                "lei": "../../etc/passwd",
                "entity": { "legalName": { "name": "Malformed LEI Co" }, "status": "ACTIVE" }
            }
        }]
    }))
    .unwrap();
    let net2 = Net::offline();
    let mut seed2 = HashMap::new();
    seed2.insert(format!("GET {bad_gleif_url}"), cached_ok(bad_gleif_url, bad_body, "application/vnd.api+json"));
    net2.seed_cache(seed2);
    let gleif_out = Gleif::new().run_one(&RunInput::new(None, EntityKind::CompanyNumber, "99999999"), &net2).unwrap();
    assert_eq!(gleif_out.evidence.len(), 1, "must not query parent/child endpoints with invalid LEI");
}

#[test]
fn split_email_lookups_defaults_combined_and_supports_standalone_gravatar_and_pgp() {
    use bananalyst_core::case::Case;

    // Default is false (combined), and old JSON without the field deserializes to false.
    let mut case = Case::new("Email Split Test", "S.A.");
    assert!(!case.settings.split_email_lookups);
    let legacy: CaseSettings = serde_json::from_str("{}").unwrap();
    assert!(!legacy.split_email_lookups);

    case.set_split_email_lookups(true);
    assert!(case.settings.split_email_lookups);
    assert!(case.audit.entries().iter().any(|e| e.action == "setting_changed" && e.details["setting"] == "split_email_lookups" && e.details["value"] == true));

    // Standalone Gravatar (SHA-256 hash only) and standalone PGP keyserver work independently.
    let net = Net::offline();
    let email = "beau@dentedreality.com.au";
    let sha = gravatar_sha256(email);
    let grav_url = format!("https://api.gravatar.com/v3/profiles/{sha}");
    let hkp_url = "https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search=security%40debian.org";
    let mut seed = HashMap::new();
    seed.insert(format!("GET {grav_url}"), cached_ok(&grav_url, fixture_bytes("gravatar_v3.json"), "application/json"));
    seed.insert(format!("GET {hkp_url}"), cached_ok(hkp_url, fixture_bytes("ubuntu_hkp.txt"), "text/plain"));
    net.seed_cache(seed);

    let g_out = GravatarProfile::new().run_one(&RunInput::new(None, EntityKind::Email, email), &net).unwrap();
    assert_eq!(g_out.evidence.len(), 1);
    assert!(has_entity(&g_out.results, EntityKind::Person, "Beau Lebens"));

    let p_out = PgpKeyserver::new().run_one(&RunInput::new(None, EntityKind::Email, "security@debian.org"), &net).unwrap();
    assert_eq!(p_out.evidence.len(), 1);
    assert!(has_entity(&p_out.results, EntityKind::Certificate, "0D59D2B15144766A"));
}

#[test]
fn text_in_any_script_is_read_without_a_crash() {
    // The website field of a GitHub profile is free text a stranger wrote.
    for text in ["日本語サイト", "пример.рф", "straße-münchen.de", "examplé.com", "http://例え.jp", "HTTPS://éa", "€€€€"] {
        for allow_bare_host in [true, false] {
            let _ = clean_http_url(text, allow_bare_host);
        }
    }
    let gh_in = RunInput::new(None, EntityKind::Username, "someone");
    let gh = github_user_parse(&json!({"login": "someone", "name": "Some One", "blog": "日本語サイト"}), &gh_in);
    assert!(has_entity(&gh, EntityKind::OnlineAccount, "https://github.com/someone"));
    assert_eq!(clean_http_url("HTTPS://example.org/Über", false).as_deref(), Some("https://example.org/Über"));

    // A key's user ID is free text too: "%" followed by a letter and an accent.
    let pgp_in = RunInput::new(None, EntityKind::Email, "ops@example.org");
    let keys = hkp_parse("pub:0123456789ABCDEF0123456789ABCDEF01234567:1:4096:1700000000::\nuid:100%aé Zo%C3%AB <zoe@example.org>:1700000000::\n", &pgp_in);
    assert!(has_entity(&keys, EntityKind::Email, "zoe@example.org"));
    assert!(has_entity(&keys, EntityKind::Person, "100%aé Zoë"));

    // The offline decoders cut codes at fixed positions. Feed every one of
    // them codes of every length in letters of one to four bytes.
    let (decoder, net) = (OfflineDecode::new(), Net::new());
    for &kind in &decoder.spec().accepts {
        for prefix in ["", "G", "GB", "GB2", "GB29", "+44"] {
            for ch in ["é", "€", "𝄞", "ß"] {
                for n in 1..=40 {
                    let value = format!("{prefix}{}", ch.repeat(n));
                    let _ = decoder.run_one(&RunInput::new(None, kind, &value), &net);
                }
            }
        }
    }
}

/// A lookup with a fault in it, for `a_fault_inside_a_lookup_...`.
struct Faulty(LookupSpec);

impl Lookup for Faulty {
    fn spec(&self) -> &LookupSpec {
        &self.0
    }
    fn run_one(&self, input: &RunInput, _net: &Net) -> Result<LookupOutput, String> {
        assert!(input.value != "bad.example", "a made-up fault");
        Ok(LookupOutput { results: vec![Draft::properties(input_ref(input), vec![("seen".into(), "yes".into())])], ..Default::default() })
    }
}

#[test]
fn a_fault_inside_a_lookup_is_an_error_and_not_the_end_of_the_app() {
    let mut spec = DnsLookup::new().spec().clone();
    spec.id = "faulty".into();
    let lookup = std::sync::Arc::new(Faulty(spec.clone()));
    let engine = Engine::new(Net::new());
    let mut case = Case::new("Faults", "tester");
    let mut run = |values: &[&str]| {
        let inputs = values.iter().map(|v| RunInput::new(None, EntityKind::Domain, *v)).collect();
        engine.spawn(case.begin_run(&spec, inputs).unwrap(), lookup.clone());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            if let Some(event) = engine.poll().pop() {
                return event;
            }
            assert!(std::time::Instant::now() < deadline, "the run never finished");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    };

    let JobEvent::Failed { message, .. } = run(&["bad.example"]) else { panic!("a run with only a fault fails") };
    assert!(message.starts_with("bad.example: ") && message.contains("internal error") && message.contains("a made-up fault"), "{message}");

    // The other items of the same run keep their results.
    let JobEvent::Finished { output, .. } = run(&["good.example", "bad.example"]) else { panic!("a run with one good item finishes") };
    assert_eq!(output.results.len(), 1);
    assert!(output.notes.iter().any(|n| n.starts_with("bad.example: ")), "{:?}", output.notes);
}
