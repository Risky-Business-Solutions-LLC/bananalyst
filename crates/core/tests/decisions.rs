//! Tests for the analyst's answers to the Phase 1 open design questions.

use bananalyst_core::bundle;
use bananalyst_core::case::{Case, CaseError, ItemRef};
use bananalyst_core::lookup::{doh, Draft, LookupOutput, RawEvidence, Registry};
use bananalyst_core::model::*;
use bananalyst_core::{capture, sample};
use chrono::Utc;

fn domain(c: &mut Case) -> RunInput {
    let id = c.add_entity_manual(EntityKind::Domain, "harborlane.example", None).unwrap();
    RunInput::new(Some(id), EntityKind::Domain, "harborlane.example")
}

fn raw(body: &[u8]) -> RawEvidence {
    RawEvidence {
        title: "response".into(),
        url: Some("https://rdap.test/x".into()),
        final_url: None,
        request_key: None,
        media_type: Some("application/json".into()),
        bytes: body.to_vec(),
        http_status: Some(200),
        headers: Vec::new(),
        retrieved_at: Utc::now(),
        from_cache: false,
    }
}

// 1. DNS stays blocked in Quiet mode; DNS-over-HTTPS is a per-case opt-in.
#[test]
fn doh_is_opt_in_and_allowed_in_quiet_mode() {
    let reg = Registry::builtin();
    let spec = reg.get(doh::ID).unwrap().spec().clone();
    assert!(!spec.contacts_target);
    assert_eq!(spec.contact_note, "Your IP is hidden, but the target's name servers may still see the query.");
    let mut c = Case::new("T", "S.A.");
    let input = domain(&mut c);
    c.set_quiet_mode(true);
    // Off by default.
    assert!(matches!(c.begin_run(&spec, vec![input.clone()]), Err(CaseError::Invalid(_))));
    assert!(c.set_dns_over_https(true, "http://plain.example/dns-query").is_err());
    c.set_dns_over_https(true, doh::DEFAULT_RESOLVER).unwrap();
    assert!(c.begin_run(&spec, vec![input.clone()]).is_ok());
    // Plain DNS is still blocked.
    assert!(matches!(c.begin_run(reg.get("dns").unwrap().spec(), vec![input]), Err(CaseError::QuietBlocked(_))));
    assert!(c.audit.entries().iter().any(|e| e.action == "setting_changed" && e.details["setting"] == "dns_over_https"));
}

// 2. Rejected runs' raw responses are kept and bundled under rejected/, up to a cap.
#[test]
fn rejected_responses_go_to_their_own_folder_with_a_cap() {
    let mut c = Case::new("T", "S.A.");
    let input = domain(&mut c);
    let spec = Registry::builtin().get("rdap").unwrap().spec().clone();
    for i in 0u8..2 {
        let t = c.begin_run(&spec, vec![input.clone()]).unwrap();
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(raw(&vec![b'a' + i; 600 * 1024]));
        out.results.push(Draft::entity(EntityKind::Organisation, &format!("Registrar {i}")).evidence(ev));
        c.complete_run(t.run_id, out).unwrap();
        c.decide_all(t.run_id, Decision::Rejected).unwrap();
    }
    // Kept in the case.
    assert_eq!(c.rejected_only_evidence().len(), 2);
    assert_eq!(c.evidence.len(), 2);
    c.set_rejected_bundle_cap(1);
    let b = bundle::build(&mut c);
    let rejected = b.files.iter().filter(|f| f.path.starts_with("rejected/assets/")).count();
    assert_eq!(rejected, 1, "only one 600 KB response fits a 1 MB cap");
    assert!(b.file("rejected/omitted.json").is_some());
    assert!(!b.files.iter().any(|f| f.path.starts_with("assets/")));
    let dir = tempfile::tempdir().unwrap();
    let root = bundle::write_folder(&b, dir.path()).unwrap();
    assert!(bundle::verify_folder(&root).is_ok());
}

// 3. Suggested grades stay unconfirmed until set; who set a grade is logged.
#[test]
fn suggested_grades_are_unconfirmed_until_set() {
    let mut c = Case::new("T", "S.A.");
    let input = domain(&mut c);
    let spec = Registry::builtin().get("rdap").unwrap().spec().clone();
    assert_eq!(spec.suggested_grade.map(|g| g.code()), Some("B2".into()));
    let t = c.begin_run(&spec, vec![input]).unwrap();
    let mut out = LookupOutput::default();
    let ev = out.add_evidence(raw(b"{}"));
    out.results.push(Draft::entity(EntityKind::Organisation, "Example Registry Agents").evidence(ev));
    c.complete_run(t.run_id, out).unwrap();
    c.decide_all(t.run_id, Decision::Accepted).unwrap();
    let id = c.find_entity(EntityKind::Organisation, "Example Registry Agents").unwrap().id;
    let e = c.entity(id).unwrap();
    assert_eq!(e.grading.code(), "F6");
    assert_eq!(e.suggested_grading.map(|g| g.code()), Some("B2".into()));
    assert!(e.graded_by.is_none());
    c.accept_suggested_grade(ItemRef::Entity(id)).unwrap();
    let e = c.entity(id).unwrap();
    assert_eq!(e.grading.code(), "B2");
    assert_eq!(e.graded_by.as_deref(), Some("S.A."));
    let last = c.audit.entries().last().unwrap();
    assert_eq!(last.action, "grading_changed");
    assert_eq!(last.details["set_by"], "S.A.");
    assert_eq!(last.details["previous"], "F6");
    assert_eq!(last.details["from_suggestion"], true);
    assert_eq!(Grading::parse("c3").unwrap().code(), "C3");
    assert!(Grading::parse("G7").is_none());
}

// 8. A second reviewer's confirmation, in the data model and audit log.
#[test]
fn second_reviewer_confirmation() {
    let mut c = Case::new("T", "S.A.");
    let ev = c.add_pasted_text("registry", "Director: J. Okafor");
    let id = c.add_entity_manual(EntityKind::Person, "J. Okafor", None).unwrap();
    c.entity_mut(id).unwrap().provenance[0].evidence_ids.push(ev);
    let item = ItemRef::Entity(id);
    assert!(c.set_second_review(item, "R.B.").is_err(), "must be confirmed first");
    c.set_review(item, ReviewStatus::Confirmed).unwrap();
    assert!(c.set_second_review(item, "s.a.").is_err(), "must be a different person");
    c.set_second_review(item, "R.B.").unwrap();
    let r = &c.entity(id).unwrap().review;
    assert_eq!(r.status, ReviewStatus::SecondReviewConfirmed);
    assert!(r.status.is_confirmed());
    assert_eq!(r.first_by.as_deref(), Some("S.A."));
    assert_eq!(r.by.as_deref(), Some("R.B."));
    let last = c.audit.entries().last().unwrap();
    assert_eq!((last.action.as_str(), last.actor.as_str()), ("second_review_confirmed", "R.B."));
    assert!(c.audit.verify().is_ok());
    // It still counts as confirmed in the report.
    let b = bundle::build(&mut c);
    let report = String::from_utf8(b.file("report/report.md").unwrap().bytes.clone()).unwrap();
    assert!(report.contains("second review by R.B."));
}

// 9. A default country reads national-format phone numbers, marked unconfirmed.
#[test]
fn national_phone_numbers_use_the_default_country() {
    let mut c = Case::new("T", "S.A.");
    assert!(c.set_default_country(Some("ZZ")).is_err());
    c.set_default_country(Some("gb")).unwrap();
    assert_eq!(c.settings.default_country.as_deref(), Some("GB"));
    let ev = c.add_pasted_text("note", "Ring the office on 020 7946 0958.");
    let run = capture::extract_from_evidence(&mut c, ev).unwrap();
    let r = c.run(run).unwrap();
    let phone = r
        .results
        .iter()
        .find(|r| matches!(&r.item, ProposedItem::Entity { kind: EntityKind::PhoneNumber, .. }))
        .expect("phone proposed");
    match &phone.item {
        ProposedItem::Entity { value, properties, .. } => {
            assert_eq!(value, "+442079460958");
            assert!(properties.iter().any(|(k, v)| k == "phone.country_assumed" && v.contains("unconfirmed")));
        }
        _ => unreachable!(),
    }
    assert!(phone.quote.as_deref().unwrap_or("").contains("unconfirmed"));
}

// 9. A national number typed into the command palette is marked the same way.
#[test]
fn typed_national_phone_numbers_are_marked_unconfirmed() {
    use bananalyst_core::extract::{extract_with, ExtractOptions};
    let mut c = Case::new("T", "S.A.");
    c.set_default_country(Some("GB")).unwrap();
    let opts = ExtractOptions { default_country: c.settings.default_country.clone() };
    let x = extract_with("020 7946 0958", &opts).into_iter().next().expect("read as a phone number");
    assert_eq!(x.assumed_country.as_deref(), Some("GB"));
    let id = c.add_entity_typed(EntityKind::PhoneNumber, &x.value, None, x.assumed_country.as_deref()).unwrap();
    let e = c.entity(id).unwrap();
    assert_eq!(e.value, "+442079460958");
    assert_eq!(e.property("phone.country_assumed"), Some("GB (unconfirmed: check the country)"));
    assert_eq!(c.audit.entries().last().unwrap().details["country_assumed"], "GB");
    // An international number typed in carries no assumption.
    let id = c.add_entity_typed(EntityKind::PhoneNumber, "+33 1 23 45 67 89", None, None).unwrap();
    assert!(c.entity(id).unwrap().property("phone.country_assumed").is_none());
}

// 8. Opening a case refuses a second review without two different reviewers.
#[test]
fn second_review_is_checked_on_open() {
    let mut c = Case::new("T", "S.A.");
    let id = c.add_entity_manual(EntityKind::Person, "J. Okafor", None).unwrap();
    c.set_review(ItemRef::Entity(id), ReviewStatus::Confirmed).unwrap();
    c.set_second_review(ItemRef::Entity(id), "R.B.").unwrap();
    assert!(c.validate().is_ok());
    c.entity_mut(id).unwrap().review.by = Some("s.a.".into());
    assert!(c.validate().is_err());
    c.entity_mut(id).unwrap().review.first_by = None;
    assert!(c.validate().is_err());
}

#[test]
fn sample_case_still_validates() {
    assert!(sample::harbor_lane("S.A.").validate().is_ok());
}

#[test]
fn network_opsec_settings_redact_proxy_creds_and_round_trip() {
    let mut c = Case::new("OPSEC", "S.A.");
    c.set_network_opsec(
        Some("socks5h://investigator:topsecret@127.0.0.1:9050"),
        UserAgentProfile::DesktopBrowser,
    )
    .unwrap();
    // Audit log must never store plaintext proxy credentials.
    let audit_jsonl = c.audit.to_jsonl();
    assert!(!audit_jsonl.contains("topsecret"));
    assert!(audit_jsonl.contains("socks5h://***@127.0.0.1:9050"));

    // Plain container round-trip preserves proxy & User-Agent settings.
    let bytes = bananalyst_core::casefile::seal_plain(&c).unwrap();
    let reopened = bananalyst_core::casefile::open_plain(&bytes).unwrap();
    assert_eq!(reopened.settings.proxy_url.as_deref(), Some("socks5h://investigator:topsecret@127.0.0.1:9050"));
    assert_eq!(reopened.settings.user_agent, UserAgentProfile::DesktopBrowser);

    // Legacy CaseSettings JSON without proxy_url / user_agent deserializes cleanly.
    let legacy: CaseSettings = serde_json::from_str(r#"{"quiet_mode": true}"#).unwrap();
    assert!(legacy.quiet_mode);
    assert!(legacy.proxy_url.is_none());
    assert_eq!(legacy.user_agent, UserAgentProfile::Bananalyst);
}
