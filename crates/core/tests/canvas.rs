//! Canvas work: pasted items, folding large lookup results into groups,
//! undo and redo (including lookup results), links, deletion and copying
//! items between cases.

use bananalyst_core::canvas::{self, NewItem, FOLD_THRESHOLD};
use bananalyst_core::case::Case;
use bananalyst_core::detect::{self, Pasted};
use bananalyst_core::extract::ExtractOptions;
use bananalyst_core::lookup::{Draft, LookupOutput, RawEvidence, Registry};
use bananalyst_core::model::*;
use chrono::Utc;

fn raw() -> RawEvidence {
    RawEvidence {
        title: "crt.sh response".into(),
        url: Some("https://crt.sh/?q=%25.harborlane.example&output=json".into()),
        final_url: None,
        request_key: None,
        media_type: Some("application/json".into()),
        bytes: b"[]".to_vec(),
        http_status: Some(200),
        headers: Vec::new(),
        retrieved_at: Utc::now(),
        from_cache: false,
    }
}

/// A finished crt.sh-style run with `n` subdomains of the input.
fn run_with_subdomains(c: &mut Case, parent: Id, n: usize) -> Id {
    let spec = Registry::builtin().get("crtsh").unwrap().spec().clone();
    let input = RunInput::new(Some(parent), EntityKind::Domain, "harborlane.example");
    let t = c.begin_run(&spec, vec![input]).unwrap();
    let mut out = LookupOutput::default();
    let ev = out.add_evidence(raw());
    for i in 0..n {
        out.results.push(
            Draft::entity(EntityKind::Domain, &format!("host{i}.harborlane.example"))
                .link(rel::SUBDOMAIN_OF, Direction::Outgoing, EntityRef::Id { id: parent })
                .evidence(ev),
        );
    }
    c.complete_run(t.run_id, out).unwrap();
    t.run_id
}

#[test]
fn pasted_values_go_straight_onto_the_canvas_confirmed() {
    let mut c = Case::new("T", "S.A.");
    let Pasted::One(cand) = detect::detect("ops@harborlane.example", &ExtractOptions::default()) else { panic!() };
    let id = c.add_item(NewItem::from_candidate(&cand).at(120.0, 40.0)).unwrap();
    let e = c.entity(id).unwrap();
    assert_eq!(e.kind, EntityKind::Email);
    assert_eq!(e.review.status, ReviewStatus::Confirmed);
    assert_eq!(e.canvas.map(|p| (p.x, p.y)), Some((120.0, 40.0)));
    assert!(matches!(e.provenance[0].method, Method::Human { .. }));
    assert!(c.runs.is_empty(), "pasted items never go through the Review Queue");

    // A guessed type is marked and one call changes it.
    let Pasted::One(guess) = detect::detect("harbor_ops", &ExtractOptions::default()) else { panic!() };
    assert!(!guess.sure);
    let g = c.add_item(NewItem::from_candidate(&guess)).unwrap();
    assert!(c.entity(g).unwrap().property(canvas::GUESSED_TYPE).is_some());
    c.change_kind(g, EntityKind::Person).unwrap();
    let e = c.entity(g).unwrap();
    assert_eq!(e.kind, EntityKind::Person);
    assert!(e.property(canvas::GUESSED_TYPE).is_none());

    // A block of text gives several candidates; they cite the pasted text.
    let text = "Wire to GB82 WEST 1234 5698 7654 32, questions to ops@harborlane.example or @harbor_ops";
    let Pasted::Many(cands) = detect::detect(text, &ExtractOptions::default()) else { panic!("expected a list") };
    let ev = c.add_pasted_text("Pasted text", text);
    for cand in &cands {
        let mut item = NewItem::from_candidate(cand);
        item.evidence = vec![ev];
        c.add_item(item).unwrap();
    }
    let iban = c.find_entity(EntityKind::Iban, "GB82WEST12345698765432").unwrap();
    assert_eq!(iban.provenance[0].evidence_ids, vec![ev]);
    assert!(c.validate().is_ok());
}

#[test]
fn large_results_fold_into_a_group_that_opens() {
    let mut c = Case::new("T", "S.A.");
    let parent = c.add_entity_manual(EntityKind::Domain, "harborlane.example", None).unwrap();
    // A watch-listed subdomain is never folded away.
    c.add_watchlist("Known bad", vec![WatchEntry { kind: EntityKind::Domain, value: "host3.harborlane.example".into(), note: String::new() }]);
    let run = run_with_subdomains(&mut c, parent, 40);
    let new = c.apply_run_to_canvas(run).unwrap();
    assert_eq!(new.len(), 40);
    assert_eq!(c.groups.len(), 1);
    let g = c.groups[0].clone();
    assert_eq!(g.members.len(), 39, "the watch-list hit stays out of the group");
    assert_eq!(g.anchor, Some(parent));
    assert!(g.label.starts_with("39 domains"));
    let folded = c.folded();
    assert_eq!(folded.len(), 39);
    let hit = c.find_entity(EntityKind::Domain, "host3.harborlane.example").unwrap().id;
    assert!(!folded.contains_key(&hit));
    // Results arrive unreviewed.
    assert!(new.iter().all(|id| c.entity(*id).unwrap().review.status == ReviewStatus::Unreviewed));

    // Opening shows the members; closing folds them again.
    c.set_group_open(g.id, true).unwrap();
    assert!(c.folded().is_empty());
    c.set_group_open(g.id, false).unwrap();
    assert_eq!(c.folded().len(), 39);
    c.ungroup(g.id).unwrap();
    assert!(c.groups.is_empty() && c.folded().is_empty());

    // Up to the threshold nothing is folded.
    let mut small = Case::new("T", "S.A.");
    let p = small.add_entity_manual(EntityKind::Domain, "harborlane.example", None).unwrap();
    let r = run_with_subdomains(&mut small, p, FOLD_THRESHOLD);
    small.apply_run_to_canvas(r).unwrap();
    assert!(small.groups.is_empty());
}

#[test]
fn lookup_results_undo_in_one_step_and_redo() {
    let mut c = Case::new("T", "S.A.");
    let parent = c.add_entity_manual(EntityKind::Domain, "harborlane.example", None).unwrap();
    let run = run_with_subdomains(&mut c, parent, 30);
    let evidence_before = c.evidence.len();
    c.apply_run_to_canvas(run).unwrap();
    assert_eq!(c.entities.len(), 31);
    assert_eq!(c.relationships.len(), 30);
    assert!(c.history.can_undo());

    assert!(c.undo().unwrap().starts_with("Results of crt.sh"));
    assert_eq!(c.entities.len(), 1);
    assert!(c.relationships.is_empty() && c.groups.is_empty());
    // The raw response is kept, and the results are no longer accepted.
    assert_eq!(c.evidence.len(), evidence_before);
    assert!(c.run(run).unwrap().results.iter().all(|r| r.decision == Decision::Pending));
    assert_eq!(c.audit.entries().last().unwrap().action, "undo");

    c.redo().unwrap();
    assert_eq!(c.entities.len(), 31);
    assert_eq!(c.groups.len(), 1);
    assert!(c.run(run).unwrap().results.iter().all(|r| r.decision == Decision::Accepted));
    assert!(c.audit.verify().is_ok());
    assert!(c.validate().is_ok());
}

#[test]
fn every_canvas_action_can_be_undone() {
    let mut c = Case::new("T", "S.A.");
    c.checkpoint("Add");
    let a = c.add_item(NewItem::new(EntityKind::Person, "Jane Okafor")).unwrap();
    c.checkpoint("Add");
    let b = c.add_item(NewItem::new(EntityKind::Organisation, "Harbor Lane Holdings Ltd")).unwrap();
    c.checkpoint("Link");
    let l = c.add_link(a, b, "director of").unwrap();
    assert_eq!(c.relationship(l).unwrap().kind, "director of");
    c.checkpoint("Weight");
    c.set_weight(l, Some(3.0)).unwrap();
    c.checkpoint("Bookmark");
    c.set_bookmark(a, true).unwrap();
    c.checkpoint("Delete");
    c.delete_entities(&[b]);
    assert!(c.relationships.is_empty());

    c.undo();
    assert_eq!(c.entities.len(), 2);
    assert_eq!(c.relationship(l).unwrap().weight, Some(3.0));
    c.undo();
    assert!(!c.entity(a).unwrap().bookmark);
    c.undo();
    c.undo();
    assert!(c.relationships.is_empty());
    c.undo();
    c.undo();
    assert!(c.entities.is_empty());
    assert!(c.undo().is_none());
    c.redo();
    c.redo();
    c.redo();
    assert_eq!(c.relationships.len(), 1);
}

#[test]
fn copy_and_paste_between_cases() {
    let mut a = Case::new("Source", "S.A.");
    let x = a.add_item(NewItem::new(EntityKind::Domain, "harborlane.example").at(0.0, 0.0)).unwrap();
    let y = a.add_item(NewItem::new(EntityKind::IpAddress, "192.0.2.7").at(100.0, 0.0)).unwrap();
    a.add_link(x, y, "resolves to").unwrap();
    let clip = a.copy_items(&[x, y]);

    let mut b = Case::new("Target", "R.B.");
    assert!(b.paste_items("not a clip", None).is_none());
    let pasted = b.paste_items(&clip, Some((500.0, 500.0))).unwrap();
    assert_eq!(pasted.len(), 2);
    assert_eq!(b.relationships.len(), 1);
    let d = b.find_entity(EntityKind::Domain, "harborlane.example").unwrap();
    assert_ne!(d.id, x, "new ids in the new case");
    assert!(matches!(d.provenance.last().unwrap().method, Method::Import { .. }));
    assert!(d.canvas.unwrap().x < 500.0);
    // Pasting again merges into the existing items.
    b.paste_items(&clip, None).unwrap();
    assert_eq!(b.entities.len(), 2);
    assert_eq!(b.relationships.len(), 1);
    assert!(b.validate().is_ok());
}

#[test]
fn selection_helpers() {
    let mut c = Case::new("T", "S.A.");
    let a = c.add_item(NewItem::new(EntityKind::Organisation, "Harbor Lane Holdings Ltd")).unwrap();
    let b = c.add_item(NewItem::new(EntityKind::Person, "Jane Okafor")).unwrap();
    let d = c.add_item(NewItem::new(EntityKind::Person, "Ravi Bose")).unwrap();
    c.add_link(b, a, "director of").unwrap();
    c.add_link(a, d, "employs").unwrap();
    assert_eq!(canvas::children(&c, &[a]), vec![d]);
    assert_eq!(canvas::parents(&c, &[a]), vec![b]);
    assert_eq!(canvas::neighbours(&c, &[a]).len(), 2);
    assert_eq!(canvas::same_type(&c, &[b]).len(), 2);
    let all: Vec<Id> = c.entities.iter().map(|e| e.id).collect();
    assert_eq!(canvas::invert(&all, &[a]), vec![b, d]);
    assert_eq!(canvas::find(&c, "okafor"), vec![b]);
    assert_eq!(canvas::find(&c, "harbor holdings"), vec![a]);
}

#[test]
fn results_per_lookup_limit_keeps_the_full_response() {
    let mut c = Case::new("T", "S.A.");
    c.set_results_per_lookup(10);
    let parent = c.add_entity_manual(EntityKind::Domain, "harborlane.example", None).unwrap();
    let run = run_with_subdomains(&mut c, parent, 40);
    let r = c.run(run).unwrap();
    assert_eq!(r.results.len(), 10);
    assert!(r.notes.iter().any(|n| n.contains("first 10 of 40")));
    assert_eq!(r.evidence_ids.len(), 1);
}

#[test]
fn case_indices_stay_consistent_across_edits_undo_and_scale() {
    let mut c = Case::new("Index test", "S.A.");
    let mut ids = Vec::new();
    for i in 0..1000 {
        let id = c.add_item(NewItem::new(EntityKind::Domain, &format!("node-{i}.harborlane.example"))).unwrap();
        ids.push(id);
    }
    assert_eq!(c.find_entity(EntityKind::Domain, "node-500.harborlane.example").map(|e| e.id), Some(ids[500]));
    assert!(c.find_entity(EntityKind::Domain, "nonexistent.harborlane.example").is_none());

    // Change kind updates key index.
    c.checkpoint("Change kind");
    c.change_kind(ids[10], EntityKind::Username).unwrap();
    assert!(c.find_entity(EntityKind::Domain, "node-10.harborlane.example").is_none());
    assert_eq!(c.find_entity(EntityKind::Username, "node-10.harborlane.example").map(|e| e.id), Some(ids[10]));

    // Undo restores previous kind in index.
    c.undo();
    assert_eq!(c.find_entity(EntityKind::Domain, "node-10.harborlane.example").map(|e| e.id), Some(ids[10]));

    // Delete updates index and undo restores it.
    c.checkpoint("Delete");
    c.delete_entities(&[ids[20], ids[21]]);
    assert!(c.entity(ids[20]).is_none());
    assert!(c.find_entity(EntityKind::Domain, "node-20.harborlane.example").is_none());
    assert_eq!(c.entity(ids[999]).map(|e| e.id), Some(ids[999]));
    c.undo();
    assert_eq!(c.entity(ids[20]).map(|e| e.id), Some(ids[20]));
    assert_eq!(c.find_entity(EntityKind::Domain, "node-20.harborlane.example").map(|e| e.id), Some(ids[20]));

    // Snapshot & plain round-trip preserve indexed lookups.
    let snap = c.save_snapshot();
    let bytes = bananalyst_core::casefile::seal_plain(&snap).unwrap();
    let reopened = bananalyst_core::casefile::open_plain(&bytes).unwrap();
    assert_eq!(reopened.entity(ids[777]).map(|e| e.value.as_str()), Some("node-777.harborlane.example"));
    assert_eq!(reopened.find_entity(EntityKind::Domain, "node-777.harborlane.example").map(|e| e.id), Some(ids[777]));

    // folded_with_watch agrees with folded().
    let watch = reopened.watch_index();
    assert_eq!(reopened.folded(), reopened.folded_with_watch(&watch));
}

#[test]
fn merge_entities_preserves_provenance_links_claims_and_undo() {
    use bananalyst_core::case::ItemRef;
    let mut c = Case::new("Merge test", "S.A.");
    let keep = c.add_item(NewItem::new(EntityKind::Domain, "harborlane.example")).unwrap();
    let dup = c.add_item(NewItem::new(EntityKind::Domain, "www.harborlane.example")).unwrap();
    let ip = c.add_item(NewItem::new(EntityKind::IpAddress, "198.51.100.12")).unwrap();
    c.set_notes(ItemRef::Entity(keep), "Primary domain").unwrap();
    c.set_notes(ItemRef::Entity(dup), "WWW mirror").unwrap();
    c.set_bookmark(dup, true).unwrap();
    c.add_link(keep, dup, "alias_of").unwrap(); // becomes self-loop -> dropped
    c.add_link(dup, ip, "resolves_to").unwrap(); // rewired to keep -> ip
    c.add_link(keep, ip, "resolves_to").unwrap(); // deduplicated with rewired link

    let ev = c.add_pasted_text("DNS note", "www.harborlane.example points to 198.51.100.12");
    let claim = c.add_claim("Shared infrastructure", Confidence::Likely, Vec::new(), vec![ev], vec![dup]).unwrap();

    c.checkpoint("Merge duplicates");
    let merged = c.merge_entities(keep, &[dup]).unwrap();
    assert_eq!(merged, 1);
    assert!(c.entity(dup).is_none());
    assert_eq!(c.entities.len(), 2);
    // Self-loop dropped and duplicate resolves_to merged into one.
    assert_eq!(c.relationships.len(), 1);
    assert_eq!(c.relationships[0].from, keep);
    assert_eq!(c.relationships[0].to, ip);
    assert_eq!(c.relationships[0].provenance.len(), 2);
    let kept = c.entity(keep).unwrap();
    assert!(kept.bookmark);
    assert!(kept.notes.contains("Primary domain") && kept.notes.contains("WWW mirror"));
    assert!(kept.properties.iter().any(|p| p.key == "alias" && p.value == "www.harborlane.example"));
    assert_eq!(kept.provenance.len(), 2);
    // Claim now cites keep instead of dup.
    let cl = c.claims.iter().find(|x| x.id == claim).unwrap();
    assert_eq!(cl.entity_ids, vec![keep]);
    assert!(c.validate().is_ok());

    // Undo restores both entities and all 3 relationships.
    c.undo();
    assert_eq!(c.entities.len(), 3);
    assert!(c.entity(dup).is_some());
    assert_eq!(c.relationships.len(), 3);
}

#[test]
fn reverse_relationship_shortest_path_and_case_search() {
    use bananalyst_core::case::ItemRef;
    let mut c = Case::new("Search & path", "S.A.");
    let a = c.add_item(NewItem::new(EntityKind::Person, "Elena Rostova")).unwrap();
    let b = c.add_item(NewItem::new(EntityKind::Organisation, "Nordic Maritime AB")).unwrap();
    let d = c.add_item(NewItem::new(EntityKind::Domain, "nordic-maritime.example")).unwrap();
    let island = c.add_item(NewItem::new(EntityKind::IpAddress, "203.0.113.99")).unwrap();
    let r1 = c.add_link(a, b, "director_of").unwrap();
    let r2 = c.add_link(b, d, "owns").unwrap();

    // Reverse relationship flips endpoints and logs.
    c.reverse_relationship(r1).unwrap();
    assert_eq!(c.relationship(r1).unwrap().from, b);
    assert_eq!(c.relationship(r1).unwrap().to, a);

    // Shortest path works undirected across a -> b -> d.
    let (ents, rels) = canvas::shortest_path(&c, a, d).expect("path exists");
    assert_eq!(ents, vec![a, b, d]);
    assert_eq!(rels, vec![r1, r2]);
    assert!(canvas::shortest_path(&c, a, island).is_none());

    // Full-text case search hits entities, evidence text blobs, and claims.
    let ev = c.add_pasted_text("Registry filing", "Beneficial owner: Elena Rostova via Reykjavik nominee");
    let q = c.add_question("Who controls the Reykjavik vessel?");
    let _ = c.add_hypothesis(q, "Controlled through Nordic Maritime AB").unwrap();
    let _ = c.add_claim("Filing links Reykjavik nominee to Rostova", Confidence::Likely, Vec::new(), vec![ev], vec![a]).unwrap();

    let hits = c.search_all("reykjavik");
    assert!(hits.iter().any(|h| h.category == "Evidence" && h.item == ItemRef::Evidence(ev)));
    assert!(hits.iter().any(|h| h.category == "Question"));
    assert!(hits.iter().any(|h| h.category == "Claim"));
    assert!(c.validate().is_ok());
}

/// Some letters get longer or shorter in lower case, such as "İ" and "ẞ".
#[test]
fn the_search_reads_any_script() {
    let mut c = Case::new("Search", "");
    let news = "İstanbul Büyükşehir Belediyesi tarafından açılan ihalede İzmir merkezli şirketin ortakları arasında İsmail Yıldız ve İbrahim Şahin'in bulunduğu öğrenildi. İngiltere'de kurulu bir iştiraki üzerinden yapılan ödemeler İsviçre'deki bir hesaba aktarıldı. Савчук підписав договір. 警方搜查了港口的仓库。";
    let ev = c.add_pasted_text("Haber", news);
    let snippet = |c: &Case, query: &str| c.search_all(query).into_iter().find(|h| h.item == bananalyst_core::case::ItemRef::Evidence(ev)).map(|h| h.snippet);
    for word in news.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()) {
        for query in [word.to_string(), word.to_lowercase(), word.to_uppercase()] {
            // "Yıldız" is "YILDIZ" in capitals, which is "yildiz" in lower case.
            let found = snippet(&c, &query);
            assert!(found.is_some() || (query != word && word.contains('ı')), "{query}");
        }
    }
    assert_eq!(snippet(&c, "istanbul").unwrap(), format!("{}\u{2026}", news.chars().take(96).collect::<String>()), "as it is typed on most keyboards");
    let around = snippet(&c, "aktarıldı").unwrap();
    assert_eq!(around, "\u{2026}ödemeler İsviçre'deki bir hesaba aktarıldı. Савчук підписав договір. 警方搜查了港口的仓库。");

    let q = c.add_question("ẞẞẞẞẞẞẞẞ \u{212a}\u{212a}\u{212a}\u{212a} 日本語 target 日本語");
    let _ = c.add_hypothesis(q, "İİİİİİİİİİ target").unwrap();
    let found: Vec<String> = c.search_all("target").into_iter().map(|h| h.snippet).collect();
    assert_eq!(found, ["ẞẞẞẞẞẞẞẞ \u{212a}\u{212a}\u{212a}\u{212a} 日本語 target 日本語", "İİİİİİİİİİ target"]);
}

#[test]
fn the_search_reads_long_texts_and_older_encodings() {
    let mut c = Case::new("Search", "");
    let found = |c: &Case, query: &str| -> Vec<String> { c.search_all(query).into_iter().map(|h| h.title).collect() };
    // Each letter has two bytes, and the first character puts them across even positions.
    let page = |words: usize| format!("!{} Савчук", "звіт".repeat(words)).into_bytes();
    let add = |c: &mut Case, title: &str, bytes: Vec<u8>| {
        let id = c.add_pasted_text(title, title);
        let i = c.evidence.iter().position(|ev| ev.id == id).unwrap();
        let ev = c.evidence.remove(i);
        c.add_evidence(ev, bytes);
    };
    add(&mut c, "Long page", page(60_000));
    assert_eq!(found(&c, "савчук"), ["Long page"], "the name is at the end of a page of 470 KB");
    add(&mut c, "Old page", b"M\xfcller met Marlene Quist".to_vec());
    assert_eq!(found(&c, "marlene"), ["Old page"]);
    assert_eq!(c.texts_searched_in_part(), 0);

    let limit = canvas::MAX_SEARCHED_BYTES;
    add(&mut c, "Very long page", page(limit / 8));
    add(&mut c, "Picture", vec![0; limit + 1]);
    assert_eq!(found(&c, "звіт"), ["Long page", "Very long page"], "read up to a letter that is cut in two");
    assert_eq!(found(&c, "савчук"), ["Long page"]);
    assert_eq!(c.texts_searched_in_part(), 1, "the picture is no text");
}
