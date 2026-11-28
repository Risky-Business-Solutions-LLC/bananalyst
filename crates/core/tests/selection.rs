//! Graph selection tools: leaves, similar siblings, grow, path through the
//! selection, and the status selections (bookmarked, watch-list, unreviewed).

use std::collections::HashSet;

use bananalyst_core::canvas as ops;
use bananalyst_core::case::{Case, ItemRef};
use bananalyst_core::model::*;

struct G {
    c: Case,
    hub: Id,
    subs: Vec<Id>,
    email: Id,
    person: Id,
    org: Id,
}

/// hub (domain) ── 5 subdomains (leaves)
///     │
///     └── email ── org ── person
fn graph() -> G {
    let mut c = Case::new("T", "S.A.");
    let hub = c.add_entity_manual(EntityKind::Domain, "harborlane.example", None).unwrap();
    let subs: Vec<Id> = (0..5)
        .map(|i| {
            let s = c.add_entity_manual(EntityKind::Domain, &format!("h{i}.harborlane.example"), None).unwrap();
            // Lookups link child → parent ("subdomain_of"), so direction varies.
            c.add_relationship_manual(rel::SUBDOMAIN_OF, s, hub).unwrap();
            s
        })
        .collect();
    let email = c.add_entity_manual(EntityKind::Email, "ops@harborlane.example", None).unwrap();
    c.add_relationship_manual("registrant", hub, email).unwrap();
    let org = c.add_entity_manual(EntityKind::Organisation, "Harbor Lane Ltd", None).unwrap();
    c.add_relationship_manual("uses", org, email).unwrap();
    let person = c.add_entity_manual(EntityKind::Person, "J. Okafor", None).unwrap();
    c.add_relationship_manual("director_of", person, org).unwrap();
    G { c, hub, subs, email, person, org }
}

fn set(v: &[Id]) -> HashSet<Id> {
    v.iter().copied().collect()
}

#[test]
fn leaves_of_a_hub_are_its_single_link_results() {
    let g = graph();
    assert_eq!(set(&ops::leaves(&g.c, &[g.hub])), set(&g.subs));
    // Without a selection: every item with one link (the subdomains and the person).
    let mut all = g.subs.clone();
    all.push(g.person);
    assert_eq!(set(&ops::leaves(&g.c, &[])), set(&all));
}

#[test]
fn similar_siblings_share_type_and_a_linked_item() {
    let g = graph();
    let sib = ops::similar_siblings(&g.c, &[g.subs[0]]);
    assert_eq!(set(&sib), set(&g.subs), "same type, same hub, either link direction");
    // The hub is a domain too, but it is not a sibling of its own subdomains.
    assert!(!sib.contains(&g.hub));
}

#[test]
fn grow_adds_one_hop_each_time() {
    let g = graph();
    let one = ops::grow(&g.c, &[g.person]);
    assert_eq!(set(&one), set(&[g.person, g.org]));
    let two = ops::grow(&g.c, &one);
    assert_eq!(set(&two), set(&[g.person, g.org, g.email]));
}

#[test]
fn path_through_joins_every_selected_pair() {
    let g = graph();
    let (ents, rels) = ops::path_through(&g.c, &[g.person, g.subs[2]]).unwrap();
    assert_eq!(set(&ents), set(&[g.person, g.org, g.email, g.hub, g.subs[2]]));
    assert_eq!(rels.len(), 4);
    // Three items: the union of the pairwise paths.
    let (ents, _) = ops::path_through(&g.c, &[g.person, g.subs[0], g.subs[1]]).unwrap();
    assert_eq!(set(&ents), set(&[g.person, g.org, g.email, g.hub, g.subs[0], g.subs[1]]));
    assert!(ops::path_through(&g.c, &[g.person]).is_none());
}

#[test]
fn rejected_links_are_not_paths_or_neighbours() {
    let mut g = graph();
    let r = g.c.relationships.iter().find(|r| r.from == g.person).unwrap().id;
    g.c.set_review(ItemRef::Relationship(r), ReviewStatus::Rejected).unwrap();
    assert!(ops::path_through(&g.c, &[g.person, g.hub]).is_none());
    assert!(!ops::leaves(&g.c, &[]).contains(&g.person), "no live links left");
}

#[test]
fn status_selections() {
    let mut g = graph();
    g.c.entities.iter_mut().find(|e| e.id == g.org).unwrap().bookmark = true;
    assert_eq!(ops::bookmarked(&g.c), vec![g.org]);
    g.c.add_watchlist("sanctions", vec![WatchEntry { kind: EntityKind::Email, value: "ops@harborlane.example".into(), note: String::new() }]);
    assert_eq!(ops::watch_hits(&g.c), vec![g.email]);
    g.c.set_review(ItemRef::Entity(g.hub), ReviewStatus::Confirmed).unwrap();
    let un = ops::unreviewed(&g.c);
    assert!(!un.contains(&g.hub) && un.contains(&g.person));
}
