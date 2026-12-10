//! Quiet mode: anything that contacts the target is blocked while it is on.

use bananalyst_core::case::{Case, CaseError};
use bananalyst_core::lookup::{Lookup, Registry};
use bananalyst_core::model::*;
use bananalyst_core::{capture, extract};

fn domain_input(c: &mut Case) -> RunInput {
    let id = c.add_entity_manual(EntityKind::Domain, "harborlane.example", None).unwrap();
    RunInput::new(Some(id), EntityKind::Domain, "harborlane.example")
}

#[test]
fn every_lookup_declares_whether_it_contacts_the_target() {
    let reg = Registry::builtin();
    let flags: Vec<(String, bool)> = reg.all().iter().map(|l| (l.spec().id.clone(), l.spec().contacts_target)).collect();
    assert_eq!(
        flags,
        [("dns", true), ("dns-doh", false), ("rdap", false), ("crtsh", false), ("wayback", false), ("gleif", false), ("opensanctions", false), ("internetdb", false), ("threatfox", false)]
            .into_iter()
            .chain(
                [
                    "btc-address", "btc-tx", "btc-trace-forward", "btc-trace-backward",
                    "eth-address", "eth-tx", "eth-trace-forward", "eth-trace-backward",
                    "tron-address", "solana-address",
                    "offline-decode", "nhtsa-vin", "adsbdb", "nominatim",
                    "sec-edgar", "eu-vies", "openfigi",
                    "cve-intel", "circl-hashlookup", "ripestat",
                    "smart-contract", "solana-rpc",
                    "public-profiles", "email-profiles", "gravatar", "pgp-keyserver",
                    "fr-annuaire", "no-brreg", "uk-companies-house", "gfw-vessels",
                    "malwarebazaar", "urlhaus", "virustotal",
                    "littlesis", "peeringdb", "urlscan", "xposedornot",
                    "occrp-aleph", "abuseipdb", "greynoise", "alienvault-otx",
                    "sec-edgar-filings", "propublica-990", "openfec", "senate-lda",
                ]
                .map(|id| (id, false))
            )
            .map(|(a, b)| (a.to_string(), b))
            .collect::<Vec<_>>()
    );
    assert!(!extract::spec().contacts_target);
    for l in reg.all() {
        assert!(!l.spec().contact_note.is_empty(), "{} explains who it contacts", l.spec().id);
    }
}

#[test]
fn quiet_mode_blocks_lookups_that_contact_the_target() {
    let mut c = Case::new("T", "S.A.");
    let input = domain_input(&mut c);
    c.set_quiet_mode(true);
    let reg = Registry::builtin();
    let dns = reg.get("dns").unwrap();
    let err = c.begin_run(dns.spec(), vec![input.clone()]).unwrap_err();
    assert!(matches!(err, CaseError::QuietBlocked(_)));
    // The refusal is recorded both as a blocked run and in the audit log.
    assert_eq!(c.blocked_count(), 1);
    assert!(matches!(c.runs.last().unwrap().status, RunStatus::Blocked { .. }));
    assert_eq!(c.audit.entries().last().unwrap().action, "blocked_by_quiet_mode");
    assert!(!c.audit.entries().iter().any(|e| e.action == "lookup_started"));

    // Lookups that only contact third-party services still run.
    for id in ["rdap", "crtsh", "wayback"] {
        let l = reg.get(id).unwrap();
        assert!(c.begin_run(l.spec(), vec![input.clone()]).is_ok(), "{id} should be allowed in Quiet mode");
    }
}

#[test]
fn quiet_mode_off_allows_everything_and_changes_are_logged() {
    let mut c = Case::new("T", "S.A.");
    let input = domain_input(&mut c);
    c.set_quiet_mode(true);
    c.set_quiet_mode(false);
    let changes: Vec<bool> = c
        .audit
        .entries()
        .iter()
        .filter(|e| e.action == "quiet_mode_changed")
        .map(|e| e.details["quiet_mode"].as_bool().unwrap())
        .collect();
    assert_eq!(changes, vec![true, false]);
    let reg = Registry::builtin();
    assert!(c.begin_run(reg.get("dns").unwrap().spec(), vec![input]).is_ok());
}

#[test]
fn quiet_mode_blocks_web_capture_but_not_file_capture() {
    let mut c = Case::new("T", "S.A.");
    c.set_quiet_mode(true);
    assert!(matches!(capture::begin_web_capture(&mut c, "https://harborlane.example/"), Err(CaseError::QuietBlocked(_))));
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("statement.txt");
    std::fs::write(&p, b"Account statement").unwrap();
    let id = capture::capture_file(&mut c, &p).unwrap();
    let ev = c.evidence_item(id).unwrap();
    assert_eq!(ev.sha256, bananalyst_core::util::sha256_hex(b"Account statement"));
    // Offline extraction still works.
    let ev2 = c.add_pasted_text("t", "1.2.3.4 example.org");
    assert!(capture::extract_from_evidence(&mut c, ev2).is_ok());
}

#[test]
fn plugins_that_contact_the_target_are_blocked_too() {
    use bananalyst_core::plugin::{Manifest, PluginLookup};
    let m = Manifest::parse(
        r#"{"protocol":"bananalyst-plugin/1","id":"probe","name":"Port probe","version":"1","inputs":["domain"],
            "contacts_target":true,"run":{"command":"probe","args":[]}}"#,
    )
    .unwrap();
    let p = PluginLookup::new(m, "x".into(), std::env::temp_dir());
    let mut c = Case::new("T", "S.A.");
    let input = domain_input(&mut c);
    c.set_quiet_mode(true);
    assert!(matches!(c.begin_run(p.spec(), vec![input]), Err(CaseError::QuietBlocked(_))));
}

#[test]
fn inputs_of_the_wrong_kind_are_refused() {
    let mut c = Case::new("T", "S.A.");
    let id = c.add_entity_manual(EntityKind::Email, "a@b.example", None).unwrap();
    let reg = Registry::builtin();
    let r = c.begin_run(reg.get("crtsh").unwrap().spec(), vec![RunInput::new(Some(id), EntityKind::Email, "a@b.example")]);
    assert!(matches!(r, Err(CaseError::Invalid(_))));
}
