//! Data model and Review Queue behaviour.

use bananalyst_core::case::{Case, ItemRef};
use bananalyst_core::lookup::{Draft, LookupOutput, RawEvidence};
use bananalyst_core::model::*;
use bananalyst_core::{capture, extract, lookup, sample};
use chrono::Utc;

fn raw(body: &str) -> RawEvidence {
    RawEvidence {
        title: "test response".into(),
        url: Some("https://rdap.test/domain/harborlane.example".into()),
        final_url: None,
        request_key: Some("GET https://rdap.test/domain/harborlane.example".into()),
        media_type: Some("application/json".into()),
        bytes: body.as_bytes().to_vec(),
        http_status: Some(200),
        headers: vec![("content-type".into(), "application/json".into())],
        retrieved_at: Utc::now(),
        from_cache: false,
    }
}

fn rdap_spec() -> lookup::LookupSpec {
    lookup::Lookup::spec(&lookup::rdap::RdapLookup::new()).clone()
}

#[test]
fn manual_entities_are_normalised_and_deduplicated() {
    let mut c = Case::new("T", "S.A.");
    let a = c.add_entity_manual(EntityKind::Domain, "HarborLane.Example.", None).unwrap();
    let b = c.add_entity_manual(EntityKind::Domain, "harborlane.example", None).unwrap();
    assert_eq!(a, b);
    assert_eq!(c.entity(a).unwrap().value, "harborlane.example");
    let e = c.entity(a).unwrap();
    assert_eq!(e.review.status, ReviewStatus::Unreviewed);
    assert!(matches!(e.provenance[0].method, Method::Human { .. }));
    assert_eq!(e.grading.code(), "F6");
    assert!(c.add_entity_manual(EntityKind::Domain, "   ", None).is_err());
}

#[test]
fn lookup_results_wait_in_the_queue_until_accepted() {
    let mut c = Case::new("T", "S.A.");
    let d = c.add_entity_manual(EntityKind::Domain, "harborlane.example", None).unwrap();
    let ticket = c
        .begin_run(&rdap_spec(), vec![RunInput::new(Some(d), EntityKind::Domain, "harborlane.example")])
        .unwrap();
    let mut out = LookupOutput::default();
    let ev = out.add_evidence(raw(r#"{"objectClassName":"domain"}"#));
    out.results.push(
        Draft::entity(EntityKind::Organisation, "Example Registry Agents")
            .link("registrar_of", Direction::Outgoing, EntityRef::Id { id: d })
            .evidence(ev)
            .quote("registrar Example Registry Agents"),
    );
    out.results.push(
        Draft::entity(EntityKind::Email, "abuse@agents.example")
            .link(rel::CONTACT_EMAIL, Direction::Incoming, EntityRef::Key { kind: EntityKind::Organisation, value: "Example Registry Agents".into() })
            .evidence(ev),
    );
    out.results.push(Draft::properties(EntityRef::Id { id: d }, vec![("rdap.registration".into(), "2021-03-01".into())]).evidence(ev));
    c.complete_run(ticket.run_id, out).unwrap();

    // Nothing has joined the case yet.
    assert_eq!(c.entities.len(), 1);
    assert_eq!(c.relationships.len(), 0);
    assert_eq!(c.pending_results(), 3);
    // But the raw response is kept and hashed.
    assert_eq!(c.evidence.len(), 1);
    let ev = &c.evidence[0];
    assert_eq!(ev.sha256, bananalyst_core::util::sha256_hex(br#"{"objectClassName":"domain"}"#));
    assert!(c.blobs.contains(&ev.sha256));

    // Reject the email, accept the rest.
    let run = c.run(ticket.run_id).unwrap().clone();
    c.decide(ticket.run_id, run.results[1].id, Decision::Rejected).unwrap();
    c.decide_all(ticket.run_id, Decision::Accepted).unwrap();
    assert_eq!(c.pending_results(), 0);
    assert_eq!(c.entities.len(), 2);
    let org = c.find_entity(EntityKind::Organisation, "Example Registry Agents").unwrap();
    assert!(c.find_entity(EntityKind::Email, "abuse@agents.example").is_none());
    // Provenance of the accepted entity points at the lookup run and its evidence.
    match &org.provenance[0].method {
        Method::Lookup { lookup_id, run_id, inputs, contacted_target, .. } => {
            assert_eq!(lookup_id, "rdap");
            assert_eq!(*run_id, ticket.run_id);
            assert_eq!(inputs, &vec!["harborlane.example".to_string()]);
            assert!(!contacted_target);
        }
        other => panic!("unexpected provenance {other:?}"),
    }
    assert_eq!(org.provenance[0].raw_sha256.as_deref(), Some(c.evidence[0].sha256.as_str()));
    assert_eq!(org.provenance[0].evidence_ids, vec![c.evidence[0].id]);
    assert_eq!(org.review.status, ReviewStatus::Unreviewed);
    // The relationship was created with the same provenance.
    let r = &c.relationships[0];
    assert_eq!((r.from, r.to, r.kind.as_str()), (org.id, d, "registrar_of"));
    // The property carries a pointer to the provenance record that set it.
    let dom = c.entity(d).unwrap();
    let p = dom.properties.iter().find(|p| p.key == "rdap.registration").unwrap();
    assert!(dom.provenance.iter().any(|pr| Some(pr.id) == p.from));
    // Every decision is in the audit log.
    let actions: Vec<&str> = c.audit.entries().iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains(&"results_rejected"));
    assert!(actions.contains(&"results_accepted"));
    assert!(c.audit.verify().is_ok());
}

#[test]
fn review_grading_and_notes_are_recorded() {
    let mut c = Case::new("T", "S.A.");
    let id = c.add_entity_manual(EntityKind::Person, "J. Okafor", None).unwrap();
    c.set_review(ItemRef::Entity(id), ReviewStatus::Confirmed).unwrap();
    c.set_grading(ItemRef::Entity(id), Grading::new(Reliability::B, Credibility::ProbablyTrue)).unwrap();
    c.set_notes(ItemRef::Entity(id), "Seen on the registry extract.").unwrap();
    let e = c.entity(id).unwrap();
    assert_eq!(e.review.status, ReviewStatus::Confirmed);
    assert_eq!(e.review.by.as_deref(), Some("S.A."));
    assert_eq!(e.grading.describe(), "B2 (usually reliable / probably true)");
    assert_eq!(e.notes, "Seen on the registry extract.");
    let last = c.audit.entries().last().unwrap();
    assert_eq!(last.action, "notes_edited");
    // The note text itself is not copied into the log, only its hash.
    assert!(!last.details.to_string().contains("registry extract"));
}

#[test]
fn claims_need_evidence_and_use_estimative_language() {
    let mut c = Case::new("T", "S.A.");
    let q = c.add_question("Who controls Harbor Lane?");
    let h = c.add_hypothesis(q, "Front for vendor X").unwrap();
    assert!(c.add_claim("No evidence", Confidence::Likely, vec![], vec![], vec![]).is_err());
    let ev = c.add_pasted_text("note", "J. Okafor signs for vendor X.");
    let id = c
        .add_claim("J. Okafor signs for vendor X.", Confidence::Likely, vec![ClaimLink { hypothesis_id: h, stance: Stance::Supports }], vec![ev], vec![])
        .unwrap();
    let claim = c.claims.iter().find(|x| x.id == id).unwrap();
    assert_eq!(claim.confidence.describe(), "likely (55\u{2013}80%)");
    assert_eq!(Confidence::AlmostCertainly.range(), (95, 99));
    assert_eq!(claim.review.status, ReviewStatus::Unreviewed);
    assert!(!claim.ai_generated());
}

#[test]
fn extraction_runs_cite_the_pasted_text() {
    let mut c = Case::new("T", "S.A.");
    let text = "Wire to DE89 3704 0044 0532 0130 00 and email ops@harborlane.example about CVE-2021-44228.";
    let ev = c.add_pasted_text("tip", text);
    let run_id = capture::extract_from_evidence(&mut c, ev).unwrap();
    let run = c.run(run_id).unwrap().clone();
    assert_eq!(run.lookup_id, extract::EXTRACTOR_ID);
    assert!(run.results.len() >= 4);
    c.decide_all(run_id, Decision::Accepted).unwrap();
    let iban = c.find_entity(EntityKind::Iban, "DE89370400440532013000").unwrap();
    match &iban.provenance[0].method {
        Method::Extraction { evidence_id, span, quote, .. } => {
            assert_eq!(*evidence_id, ev);
            assert_eq!(&text[span.0..span.1], "DE89 3704 0044 0532 0130 00");
            assert!(quote.contains("Wire to"));
        }
        other => panic!("unexpected provenance {other:?}"),
    }
    // The email is linked to its domain.
    let email = c.find_entity(EntityKind::Email, "ops@harborlane.example").unwrap().id;
    let domain = c.find_entity(EntityKind::Domain, "harborlane.example").unwrap().id;
    assert!(c.relationships.iter().any(|r| r.from == email && r.to == domain));
}

#[test]
fn accepting_the_same_entity_twice_adds_provenance_not_duplicates() {
    let mut c = Case::new("T", "S.A.");
    for _ in 0..2 {
        let ev = c.add_pasted_text("tip", "ops@harborlane.example");
        let run = capture::extract_from_evidence(&mut c, ev).unwrap();
        c.decide_all(run, Decision::Accepted).unwrap();
    }
    let emails: Vec<&Entity> = c.entities.iter().filter(|e| e.kind == EntityKind::Email).collect();
    assert_eq!(emails.len(), 1);
    assert_eq!(emails[0].provenance.len(), 2);
}

#[test]
fn ai_items_are_marked_and_watch_lists_match() {
    let c = sample::harbor_lane("S.A.");
    let alias = c.entities.iter().find(|e| e.label == "AI: possible alias").unwrap();
    assert!(alias.ai_generated());
    assert_eq!(alias.review.status, ReviewStatus::Unreviewed);
    match &alias.provenance[0].method {
        Method::Ai { citations, .. } => assert!(citations.iter().any(|c| c.quote.is_some() && c.evidence_id.is_some())),
        _ => panic!("AI provenance expected"),
    }
    let idx = c.watch_index();
    let hit = c.entities.iter().filter(|e| idx.contains_key(&(e.kind, e.value.clone()))).count();
    assert_eq!(hit, 1);
    assert!(c.validate().is_ok());
    assert!(c.pending_results() > 0);
}

#[test]
fn validation_catches_broken_references() {
    let mut c = Case::new("T", "S.A.");
    let a = c.add_entity_manual(EntityKind::Domain, "a.example", None).unwrap();
    let b = c.add_entity_manual(EntityKind::Domain, "b.example", None).unwrap();
    c.add_relationship_manual("related", a, b).unwrap();
    assert!(c.validate().is_ok());
    c.entities.retain(|e| e.id != b);
    assert!(c.validate().is_err());
}

#[test]
fn case_json_round_trips_and_tolerates_unknown_kinds() {
    let c = sample::harbor_lane("S.A.");
    let json = serde_json::to_string(&c).unwrap();
    let back: Case = serde_json::from_str(&json).unwrap();
    assert_eq!(back.entities.len(), c.entities.len());
    assert_eq!(back.audit.len(), c.audit.len());
    // A kind added by a later version reads as Other instead of failing.
    let k: EntityKind = serde_json::from_str("\"spacecraft\"").unwrap();
    assert_eq!(k, EntityKind::Other);
}
