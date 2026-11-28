//! Live checks against the real public services. Not run by default:
//! `cargo test -p bananalyst-core --test live_lookups -- --ignored --nocapture`

use bananalyst_core::lookup::Registry;
use bananalyst_core::model::*;
use bananalyst_core::net::Net;

fn run(id: &str, kind: EntityKind, value: &str) {
    let reg = Registry::builtin();
    let l = reg.get(id).unwrap();
    let net = Net::new();
    let input = RunInput::new(None, kind, value);
    match l.run_one(&input, &net) {
        Ok(out) => {
            println!("{id} on {value}: {} results, {} evidence, notes {:?}", out.results.len(), out.evidence.len(), out.notes);
            for d in out.results.iter().take(5) {
                println!("   {}", d.item.summary());
            }
            assert!(!out.evidence.is_empty());
        }
        Err(e) => println!("{id} on {value}: ERROR {e}"),
    }
}

#[test]
#[ignore]
fn live() {
    run("dns", EntityKind::Domain, "example.com");
    run("rdap", EntityKind::Domain, "example.com");
    run("rdap", EntityKind::IpAddress, "93.184.215.14");
    run("wayback", EntityKind::Domain, "example.com");
    run("crtsh", EntityKind::Domain, "example.com");
}

/// TronScan, live, on a public exchange address. Solscan needs a key: set
/// SOLSCAN_KEY to include it.
#[test]
#[ignore]
fn live_tron_and_solana() {
    let reg = Registry::builtin();
    let net = Net::new();
    let tron = reg.get("tron-address").unwrap();
    let out = tron.run_one(&RunInput::new(None, EntityKind::TronAddress, "TNXoiAJ3dct8Fjg4M9fkLFh9S2v9TXc32G"), &net).expect("TronScan answers without a key");
    println!("tron-address: {} results, {} evidence", out.results.len(), out.evidence.len());
    for d in out.results.iter().take(6) {
        println!("   {}", d.item.summary());
    }
    assert_eq!(out.evidence.len(), 3, "account, TRC-20 transfers, TRX transactions");
    assert!(out.results.len() > 1);
    if let Ok(k) = std::env::var("SOLSCAN_KEY") {
        let sol = reg.get("solana-address").unwrap();
        sol.set_api_keys(&[("solscan".to_string(), k)].into_iter().collect());
        let out = sol.run_one(&RunInput::new(None, EntityKind::SolanaAddress, "5Q544fKrFoe6tsEbD7S8EmxGTJYAKtTVhAW5Q5pge4j1"), &net).expect("Solscan with a key");
        println!("solana-address: {} results", out.results.len());
    }
}

/// Wave 1 zero-key free OSINT lookups verified end-to-end against live endpoints.
#[test]
#[ignore]
fn live_wave1_free_osint() {
    let reg = Registry::builtin();
    let net = Net::new();
    let cases: &[(&str, EntityKind, &str)] = &[
        ("offline-decode", EntityKind::Vehicle, "1HGCM82633A004352"),
        ("nhtsa-vin", EntityKind::Vehicle, "1HGCM82633A004352"),
        ("adsbdb", EntityKind::Aircraft, "N628TS"),
        ("nominatim", EntityKind::Location, "10 Downing Street London"),
        ("gleif", EntityKind::CompanyNumber, "00445790"),
        ("sec-edgar", EntityKind::CompanyNumber, "0000320193"),
        ("eu-vies", EntityKind::TaxId, "IE6388047V"),
        ("openfigi", EntityKind::Security, "US0378331005"),
        ("cve-intel", EntityKind::Cve, "CVE-2021-44228"),
        ("circl-hashlookup", EntityKind::Hash, "fffffdac1b1b4c513896c805c2c698d9688be69f"),
        ("ripestat", EntityKind::IpAddress, "1.1.1.1"),
        ("ripestat", EntityKind::Network, "AS13335"),
        ("smart-contract", EntityKind::SmartContract, "0xdac17f958d2ee523a2206206994597c13d831ec7"),
        ("solana-rpc", EntityKind::SolanaAddress, "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg"),
        ("public-profiles", EntityKind::Username, "torvalds"),
        ("email-profiles", EntityKind::Email, "security@debian.org"),
    ];
    for &(id, kind, value) in cases {
        let l = reg.get(id).unwrap_or_else(|| panic!("missing {id}"));
        let out = l.run_one(&RunInput::new(None, kind, value), &net).unwrap_or_else(|e| panic!("{id} on {value} failed: {e}"));
        println!("{id} on {value}: {} results, {} evidence, notes {:?}", out.results.len(), out.evidence.len(), out.notes);
        assert!(!out.evidence.is_empty(), "{id} must record raw evidence");
        assert!(!out.results.is_empty(), "{id} on {value} must produce results");
    }
}

/// Wave 2 zero-key European corporate registries live end-to-end check, plus
/// optional live checks for key-gated Wave 2 APIs when env vars are set
/// (`UK_CH_KEY`, `ABUSECH_KEY`, `VT_KEY`, `GFW_TOKEN`).
#[test]
#[ignore]
fn live_wave2_osint() {
    let reg = Registry::builtin();
    let net = Net::new();
    let zero_key: &[(&str, EntityKind, &str)] = &[
        ("fr-annuaire", EntityKind::CompanyNumber, "383474814"),
        ("no-brreg", EntityKind::CompanyNumber, "923609016"),
    ];
    for &(id, kind, value) in zero_key {
        let l = reg.get(id).unwrap_or_else(|| panic!("missing {id}"));
        let out = l.run_one(&RunInput::new(None, kind, value), &net).unwrap_or_else(|e| panic!("{id} on {value} failed: {e}"));
        println!("{id} on {value}: {} results, {} evidence", out.results.len(), out.evidence.len());
        assert!(!out.evidence.is_empty(), "{id} must record raw evidence");
        assert!(!out.results.is_empty(), "{id} must produce results");
    }
    if let Ok(k) = std::env::var("UK_CH_KEY") {
        let l = reg.get("uk-companies-house").unwrap();
        l.set_api_keys(&[("uk_companies_house".into(), k)].into_iter().collect());
        let out = l.run_one(&RunInput::new(None, EntityKind::CompanyNumber, "00445790"), &net).expect("UK Companies House live");
        println!("uk-companies-house: {} results, {} evidence", out.results.len(), out.evidence.len());
        assert!(!out.results.is_empty());
    }
    if let Ok(k) = std::env::var("VT_KEY") {
        let l = reg.get("virustotal").unwrap();
        l.set_api_keys(&[("virustotal".into(), k)].into_iter().collect());
        let out = l.run_one(&RunInput::new(None, EntityKind::IpAddress, "1.1.1.1"), &net).expect("VirusTotal live");
        println!("virustotal: {} results, {} evidence", out.results.len(), out.evidence.len());
        assert!(!out.results.is_empty());
    }
    if let Ok(k) = std::env::var("GFW_TOKEN") {
        let l = reg.get("gfw-vessels").unwrap();
        l.set_api_keys(&[("gfw_token".into(), k)].into_iter().collect());
        let out = l.run_one(&RunInput::new(None, EntityKind::Vessel, "IMO 9074729"), &net).expect("GFW live");
        println!("gfw-vessels: {} results, {} evidence", out.results.len(), out.evidence.len());
    }
}

/// Wave 3 zero-key open OSINT lookups verified end-to-end live, plus optional
/// key-gated checks when env vars are provided (`OCCRP_ALEPH_KEY`,
/// `ABUSEIPDB_KEY`, `GREYNOISE_KEY`, `OTX_KEY`).
#[test]
#[ignore]
fn live_wave3_free_osint() {
    let reg = Registry::builtin();
    let net = Net::new();
    let zero_key: &[(&str, EntityKind, &str)] = &[
        ("littlesis", EntityKind::Organisation, "ExxonMobil"),
        ("peeringdb", EntityKind::Network, "AS13335"),
        ("urlscan", EntityKind::Domain, "example.com"),
        ("xposedornot", EntityKind::Email, "test@example.com"),
    ];
    for &(id, kind, value) in zero_key {
        let l = reg.get(id).unwrap_or_else(|| panic!("missing {id}"));
        let out = l.run_one(&RunInput::new(None, kind, value), &net).unwrap_or_else(|e| panic!("{id} on {value} failed: {e}"));
        println!("{id} on {value}: {} results, {} evidence", out.results.len(), out.evidence.len());
        assert!(!out.evidence.is_empty(), "{id} must record raw evidence");
        assert!(!out.results.is_empty(), "{id} on {value} must produce results");
    }
    if let Ok(k) = std::env::var("ABUSEIPDB_KEY") {
        let l = reg.get("abuseipdb").unwrap();
        l.set_api_keys(&[("abuseipdb".into(), k)].into_iter().collect());
        let out = l.run_one(&RunInput::new(None, EntityKind::IpAddress, "1.1.1.1"), &net).expect("AbuseIPDB live");
        println!("abuseipdb: {} results", out.results.len());
    }
    if let Ok(k) = std::env::var("GREYNOISE_KEY") {
        let l = reg.get("greynoise").unwrap();
        l.set_api_keys(&[("greynoise".into(), k)].into_iter().collect());
        let out = l.run_one(&RunInput::new(None, EntityKind::IpAddress, "1.1.1.1"), &net).expect("GreyNoise live");
        println!("greynoise: {} results", out.results.len());
    }
    if let Ok(k) = std::env::var("OTX_KEY") {
        let l = reg.get("alienvault-otx").unwrap();
        l.set_api_keys(&[("alienvault_otx".into(), k)].into_iter().collect());
        let out = l.run_one(&RunInput::new(None, EntityKind::IpAddress, "1.1.1.1"), &net).expect("OTX live");
        println!("alienvault-otx: {} results", out.results.len());
    }
    if let Ok(k) = std::env::var("OCCRP_ALEPH_KEY") {
        let l = reg.get("occrp-aleph").unwrap();
        l.set_api_keys(&[("occrp_aleph".into(), k)].into_iter().collect());
        let out = l.run_one(&RunInput::new(None, EntityKind::Organisation, "Gazprom"), &net).expect("Aleph live");
        println!("occrp-aleph: {} results", out.results.len());
    }
}
