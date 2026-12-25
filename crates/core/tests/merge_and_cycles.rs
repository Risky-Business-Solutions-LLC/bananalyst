//! Integration tests for Case Merge (multi-investigator Track 1 + Track 2
//! workflow) and Graph Cycle Detection (directed cycles & closed circular loops).

use bananalyst_core::audit;
use bananalyst_core::canvas::{closed_loops, directed_cycles, NewItem};
use bananalyst_core::case::Case;
use bananalyst_core::casefile;
use bananalyst_core::model::*;

#[test]
fn merge_case_deduplicates_entities_preserves_evidence_claims_and_audit_log() {
    // Investigator 1 (Master / Track 1)
    let mut master = Case::new("Nvidia Master Investigation", "Analyst A");
    let nvda_m = master.add_item(NewItem::new(EntityKind::Organisation, "NVIDIA Corporation").at(0.0, 0.0)).unwrap();
    let startup = master.add_item(NewItem::new(EntityKind::Organisation, "CoreCloud AI").at(200.0, 0.0)).unwrap();
    master.add_link(nvda_m, startup, "invested_in").unwrap();
    let ev_m = master.add_pasted_text("Track 1 Form D note", "NVIDIA invested in CoreCloud AI.");

    // Investigator 2 (Track 2 — separate .bcase)
    let mut track2 = Case::new("Nvidia Track 2 Governance", "Tony");
    let nvda_t2 = track2.add_item(NewItem::new(EntityKind::Organisation, "NVIDIA Corporation").at(10.0, 20.0)).unwrap();
    let blackrock = track2.add_item(NewItem::new(EntityKind::Organisation, "BlackRock").at(220.0, 20.0)).unwrap();
    let director = track2.add_item(NewItem::new(EntityKind::Person, "Tench Coxe").at(110.0, 140.0)).unwrap();
    track2.add_link(blackrock, nvda_t2, "voted_for").unwrap();
    track2.add_link(director, nvda_t2, "director_of").unwrap();
    let ev_t2 = track2.add_pasted_text("Form N-PX excerpt", "BlackRock voted FOR Tench Coxe at NVIDIA Corporation.");
    let q_id = track2.add_question("Do major asset managers waive tenure rules for high-return stocks?");
    let h_id = track2.add_hypothesis(q_id, "Asset managers systematically vote FOR long-tenured NVIDIA directors.").unwrap();
    track2
        .add_claim(
            "BlackRock voted FOR long-tenured director Tench Coxe in 2026.",
            Confidence::AlmostCertainly,
            vec![ClaimLink { hypothesis_id: h_id, stance: Stance::Supports }],
            vec![ev_t2],
            vec![blackrock, director, nvda_t2],
        )
        .unwrap();
    track2.add_watchlist("NVDA Board", vec![WatchEntry { kind: EntityKind::Person, value: "Tench Coxe".into(), note: "1993 cohort".into() }]);

    // Self-merge must be rejected.
    assert!(master.merge_case(&master.clone(), "self.bcase").is_err());

    // Merge Track 2 into Master.
    let summary = master.merge_case(&track2, "nvidia_track2.bcase").unwrap();
    assert_eq!(summary.source_case_name, "Nvidia Track 2 Governance");
    assert_eq!(summary.entities_deduplicated, 1, "NVIDIA Corporation should deduplicate");
    assert_eq!(summary.entities_added, 2, "BlackRock and Tench Coxe added");
    assert_eq!(summary.relationships_added, 2);
    assert_eq!(summary.evidence_added, 1);
    assert_eq!(summary.claims_added, 1);

    // Master case stays valid and keeps both original & merged evidence blobs.
    master.validate().unwrap();
    assert!(master.evidence_item(ev_m).is_some());
    assert!(master.find_entity(EntityKind::Organisation, "BlackRock").is_some());
    assert!(master.find_entity(EntityKind::Person, "Tench Coxe").is_some());
    assert_eq!(master.claims.len(), 1);
    assert_eq!(master.claims[0].evidence_ids.len(), 1);
    assert_eq!(master.claims[0].entity_ids.len(), 3);
    assert_eq!(master.questions.len(), 1);
    assert_eq!(master.hypotheses.len(), 1);
    assert_eq!(master.watchlists.len(), 1);

    // Source audit log was preserved verbatim as a hashed evidence blob and verifies!
    let audit_ev = master.evidence_item(summary.audit_evidence_id).expect("audit evidence");
    let audit_bytes = master.blobs.get(&audit_ev.sha256).expect("audit blob");
    let audit_text = std::str::from_utf8(audit_bytes).unwrap();
    assert_eq!(audit::verify_jsonl(audit_text), Ok(track2.audit.len()));

    // Master audit log records `case_merged` and round-trips through `.bcase` container.
    assert_eq!(master.audit.entries().last().unwrap().action, "case_merged");
    let bytes = casefile::seal_plain(&master).unwrap();
    let reopened = casefile::open_plain(&bytes).unwrap();
    assert_eq!(reopened.entities.len(), 4);
    assert_eq!(reopened.claims.len(), 1);
}

#[test]
fn cycle_detection_finds_directed_cycles_and_circular_financing_closed_loops() {
    let mut case = Case::new("Circular Financing Test", "Analyst");
    let nvda = case.add_entity_manual(EntityKind::Organisation, "Nvidia", None).unwrap();
    let fund = case.add_entity_manual(EntityKind::Organisation, "Crossover Fund X", None).unwrap();
    let startup = case.add_entity_manual(EntityKind::Organisation, "Neocloud Y", None).unwrap();
    let auditor = case.add_entity_manual(EntityKind::Organisation, "External Auditor", None).unwrap();

    // Circular financing loop:
    //   Fund X --holds_public_equity--> Nvidia
    //   Nvidia --invested_in--> Neocloud Y
    //   Neocloud Y --customer_of--> Nvidia   (directed 2-cycle: Nvidia <-> Neocloud Y)
    //   Fund X --invested_in--> Neocloud Y   (closes undirected triangle: Fund X - Nvidia - Neocloud Y)
    // Plus a bridge leaf:
    //   External Auditor --audits--> Nvidia  (NOT part of any cycle!)
    case.add_link(fund, nvda, "holds_public_equity").unwrap();
    case.add_link(nvda, startup, "invested_in").unwrap();
    case.add_link(startup, nvda, "customer_of").unwrap();
    case.add_link(fund, startup, "invested_in").unwrap();
    case.add_link(auditor, nvda, "audits").unwrap();

    // 1. Directed cycles: Nvidia <-> Neocloud Y only (Fund X has no incoming edge).
    let dir = directed_cycles(&case, &[]).expect("expected directed cycle");
    assert!(dir.entity_ids.contains(&nvda));
    assert!(dir.entity_ids.contains(&startup));
    assert!(!dir.entity_ids.contains(&fund));
    assert!(!dir.entity_ids.contains(&auditor));
    assert_eq!(dir.relationship_ids.len(), 2);

    // 2. Closed loops (undirected): catches the full {Fund X, Nvidia, Neocloud Y} triangle,
    //    while excluding the bridge-attached External Auditor!
    let loops = closed_loops(&case, &[]).expect("expected closed loops");
    assert!(loops.entity_ids.contains(&nvda));
    assert!(loops.entity_ids.contains(&startup));
    assert!(loops.entity_ids.contains(&fund));
    assert!(!loops.entity_ids.contains(&auditor));
    assert_eq!(loops.relationship_ids.len(), 4);
    assert!(loops.cycle_count >= 2);

    // 3. Seed scoping: seeding on Auditor finds no cycles; seeding on Nvidia finds the loop.
    assert!(directed_cycles(&case, &[auditor]).is_none());
    assert!(closed_loops(&case, &[auditor]).is_none());
    assert!(closed_loops(&case, &[nvda]).is_some());

    // 4. Acyclic graph returns None for both.
    let mut tree = Case::new("Acyclic", "Analyst");
    let a = tree.add_entity_manual(EntityKind::Organisation, "A", None).unwrap();
    let b = tree.add_entity_manual(EntityKind::Organisation, "B", None).unwrap();
    let c = tree.add_entity_manual(EntityKind::Organisation, "C", None).unwrap();
    tree.add_link(a, b, "owns").unwrap();
    tree.add_link(b, c, "owns").unwrap();
    assert!(directed_cycles(&tree, &[]).is_none());
    assert!(closed_loops(&tree, &[]).is_none());
}

#[test]
fn a_source_that_both_cases_have_stays_one() {
    let (mut a, mut b) = (Case::new("A", "Ann"), Case::new("B", "Bob"));
    let ours = a.source_for(SourceKind::Website, "https://registry.example", "Company registry");
    let theirs = b.source_for(SourceKind::Website, "https://registry.example", "Company registry");
    b.source_for(SourceKind::Lookup, "crtsh", "crt.sh certificates");
    let grade = Grading::new(Reliability::B, Credibility::ProbablyTrue);
    b.sources[0].suggested_grade = Some(grade);
    b.add_pasted_text("Filing", "Jane Doe is a director.");
    b.evidence[0].source_id = Some(theirs);

    a.merge_case(&b, "b.bcase").unwrap();
    let listed: Vec<(&str, &str)> = a.sources.iter().map(|s| (s.name.as_str(), s.reference.as_str())).collect();
    let expected = [
        ("Company registry", "https://registry.example"),
        ("b.bcase", "Merged case: B"),
        ("crt.sh certificates", "crtsh"),
        ("Pasted text", "pasted-text"),
    ];
    assert_eq!(listed, expected);
    let filing = a.evidence.iter().find(|e| e.title == "Filing").unwrap();
    assert_eq!(filing.source_id, Some(ours), "the evidence keeps its source");
    assert_eq!(a.source(ours).unwrap().suggested_grade, Some(grade));
}
