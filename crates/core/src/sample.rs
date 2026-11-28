//! A fictional sample case for learning the app and for screenshots. Every
//! name, address and document in it is invented, uses reserved example
//! domains and documentation IP ranges, and is labelled as sample data.

use chrono::Utc;
use serde_json::json;

use crate::case::{Case, ItemRef};
use crate::lookup::{Draft, LookupOutput, RawEvidence};
use crate::model::*;

const REGISTRY_TEXT: &str = "SAMPLE DATA - fictional company registry extract.\n\
Harbor Lane Ltd, company no. 00000000, registered office: 1 Example Quay, Sampletown.\n\
Director: J. Okafor (appointed 2021-03-02). Contact: info@harborlane.example, +44 20 7946 0958.\n\
Declared treasury wallet: {TREASURY}.\n\
Website https://harborlane.example/about\n";

/// A valid-format but fictional Bitcoin address (derived from a fixed phrase).
pub fn treasury_address() -> String {
    crate::extract::btc_bech32_encode_v0(&crate::util::sha256_raw(b"harbor lane sample treasury")[..20])
}

fn registry_text() -> String {
    REGISTRY_TEXT.replace("{TREASURY}", &treasury_address())
}

fn sample_raw(title: &str, body: serde_json::Value) -> RawEvidence {
    RawEvidence {
        title: format!("{title} (sample data)"),
        url: None,
        final_url: None,
        request_key: None,
        media_type: Some("application/json".into()),
        bytes: serde_json::to_vec_pretty(&body).expect("json"),
        http_status: None,
        headers: Vec::new(),
        retrieved_at: Utc::now(),
        from_cache: false,
    }
}

/// The "Harbor Lane Holdings" sample case.
pub fn harbor_lane(analyst: &str) -> Case {
    let mut c = Case::new("Harbor Lane Holdings (sample)", analyst);
    c.log("sample_case_created", json!({"note": "all data in this case is fictional"}));

    let registry = c.add_pasted_text("Company registry extract (sample)", &registry_text());

    let add = |c: &mut Case, kind: EntityKind, value: &str, label: &str, ev: Id| -> Id {
        let id = c.add_entity_manual(kind, value, Some(label)).expect("sample entity");
        if let Some(e) = c.entity_mut(id) {
            e.provenance[0].evidence_ids.push(ev);
        }
        id
    };
    let company = add(&mut c, EntityKind::Organisation, "Harbor Lane Ltd", "Harbor Lane Ltd", registry);
    let director = add(&mut c, EntityKind::Person, "J. Okafor", "Director: J. Okafor", registry);
    let address = add(&mut c, EntityKind::Location, "1 Example Quay, Sampletown", "Registered addr.", registry);
    let treasury = add(&mut c, EntityKind::CryptoAddress, &treasury_address(), "bc1q\u{2026}treasury", registry);
    let exchange = add(&mut c, EntityKind::CryptoAddress, "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "bc1q\u{2026}exchange", registry);
    let domain = c.add_entity_manual(EntityKind::Domain, "harborlane.example", None).expect("domain");

    for (k, f, t) in [
        (rel::DIRECTOR_OF, director, company),
        ("registered_at", company, address),
        (rel::OWNS, company, treasury),
        (rel::SENT_FUNDS, treasury, exchange),
        ("website", company, domain),
    ] {
        c.add_relationship_manual(k, f, t).expect("sample link");
    }
    if let Some(r) = c.relationships.iter_mut().find(|r| r.kind == rel::SENT_FUNDS) {
        r.amount = Some(Amount { value: "4.2".into(), asset: "BTC".into() });
        r.occurred_at = Some(Utc::now() - chrono::Duration::days(30));
    }
    if let Some(e) = c.entity_mut(treasury) {
        e.set_property("chain", "bitcoin", None);
        e.set_property("balance", "0 BTC", None);
        e.set_property("sent", "4.2000 BTC", None);
        e.set_property("first_seen", "2026-03-02", None);
    }
    for id in [company, director, treasury] {
        c.set_review(ItemRef::Entity(id), ReviewStatus::Confirmed).expect("review");
    }
    c.set_grading(ItemRef::Entity(treasury), Grading::new(Reliability::B, Credibility::ProbablyTrue)).expect("grade");
    c.set_grading(ItemRef::Entity(company), Grading::new(Reliability::B, Credibility::Confirmed)).expect("grade");

    // An AI-proposed entity: marked AI-generated, citing its quote, unreviewed.
    let mut prov = Provenance::new(
        Method::Ai {
            provider: "sample".into(),
            model: "none (sample data)".into(),
            prompt_sha256: crate::util::sha256_hex(b"sample"),
            citations: vec![Citation { evidence_id: Some(registry), quote: Some("Director: J. Okafor".into()) }],
        },
        analyst,
    );
    prov.evidence_ids.push(registry);
    let alias = Entity::new(EntityKind::Person, "Joe Okafor", Some("AI: possible alias"), prov);
    let alias_id = alias.id;
    c.log("ai_entity_added", json!({"entity_id": alias_id, "note": "sample AI suggestion"}));
    c.entities.push(alias);
    let _ = c.add_relationship_manual("possible_alias_of", alias_id, director);
    if let Some(r) = c.relationships.iter_mut().find(|r| r.from == alias_id) {
        r.provenance[0] = c.entities.iter().find(|e| e.id == alias_id).unwrap().provenance[0].clone();
    }

    // A watch-list hit.
    c.add_watchlist(
        "Sample sanctions list",
        vec![WatchEntry { kind: EntityKind::CryptoAddress, value: "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0".into(), note: "fictional entry".into() }],
    );

    // Findings.
    let q1 = c.add_question("Who controls Harbor Lane?");
    let h1 = c.add_hypothesis(q1, "Front for vendor X").expect("h");
    let _h2 = c.add_hypothesis(q1, "Legitimate holding company").expect("h");
    let q2 = c.add_question("Where did the 4.2 BTC go?");
    let h3 = c.add_hypothesis(q2, "Cashed out via an exchange").expect("h");
    let claim = c
        .add_claim(
            "The declared treasury wallet sent 4.2 BTC to an address on a sanctions watch-list.",
            Confidence::Likely,
            vec![ClaimLink { hypothesis_id: h3, stance: Stance::Supports }],
            vec![registry],
            vec![treasury, exchange],
        )
        .expect("claim");
    c.set_review(ItemRef::Claim(claim), ReviewStatus::Confirmed).expect("review");
    let _ = c.add_claim(
        "J. Okafor is the only listed director.",
        Confidence::VeryLikely,
        vec![ClaimLink { hypothesis_id: h1, stance: Stance::Weakens }],
        vec![registry],
        vec![director],
    );

    // Two lookup runs waiting in the Review Queue (synthetic responses).
    let crt = crate::lookup::crtsh::CrtShLookup::new();
    let spec = crate::lookup::Lookup::spec(&crt).clone();
    if let Ok(ticket) = c.begin_run(&spec, vec![RunInput::new(Some(domain), EntityKind::Domain, "harborlane.example")]) {
        let mut out = LookupOutput::default();
        let names = ["mail", "pay", "vpn", "dev", "staging", "api", "cdn", "shop", "old"];
        let ev = out.add_evidence(sample_raw("crt.sh certificates for harborlane.example", json!({"sample": true, "names": names})));
        for n in names {
            out.results.push(
                Draft::entity(EntityKind::Domain, &format!("{n}.harborlane.example"))
                    .link(rel::SUBDOMAIN_OF, Direction::Outgoing, EntityRef::Id { id: domain })
                    .prop("ct.certificates", "1")
                    .evidence(ev)
                    .quote(&format!("{n}.harborlane.example in 1 certificate (sample)")),
            );
        }
        let _ = c.complete_run(ticket.run_id, out);
    }
    let rdap = crate::lookup::rdap::RdapLookup::new();
    let spec = crate::lookup::Lookup::spec(&rdap).clone();
    if let Ok(ticket) = c.begin_run(&spec, vec![RunInput::new(Some(domain), EntityKind::Domain, "harborlane.example")]) {
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(sample_raw("RDAP response for harborlane.example", json!({"sample": true, "objectClassName": "domain"})));
        out.results.push(
            Draft::properties(EntityRef::Id { id: domain }, Vec::new())
                .prop("rdap.registration", "2021-03-01T09:12:00Z")
                .prop("rdap.registrar", "Example Registry Agents")
                .evidence(ev)
                .quote("RDAP record for harborlane.example (sample)"),
        );
        out.results.push(
            Draft::entity(EntityKind::Organisation, "Example Registry Agents")
                .link("registrar_of", Direction::Outgoing, EntityRef::Id { id: domain })
                .evidence(ev)
                .quote("registrar Example Registry Agents (sample)"),
        );
        out.results.push(
            Draft::entity(EntityKind::Domain, "ns1.hosting.example")
                .link(rel::HAS_NAME_SERVER, Direction::Incoming, EntityRef::Id { id: domain })
                .evidence(ev)
                .quote("nameserver ns1.hosting.example (sample)"),
        );
        let _ = c.complete_run(ticket.run_id, out);
    }
    c
}

/// A large synthetic board for checking readability at scale.
pub fn large(analyst: &str, n: usize) -> Case {
    let mut c = Case::new(&format!("Large board ({n} items, sample)"), analyst);
    let hubs: Vec<Id> = (0..12)
        .map(|i| c.add_entity_manual(EntityKind::Organisation, &format!("Sample Holding {i:02}"), None).expect("hub"))
        .collect();
    for i in 0..n.saturating_sub(hubs.len()) {
        let kind = match i % 5 {
            0 => EntityKind::Domain,
            1 => EntityKind::IpAddress,
            2 => EntityKind::Email,
            3 => EntityKind::Person,
            _ => EntityKind::CryptoAddress,
        };
        let value = match kind {
            EntityKind::Domain => format!("host{i}.sample.example"),
            EntityKind::IpAddress => format!("198.51.{}.{}", (i / 250) % 250, i % 250 + 1),
            EntityKind::Email => format!("user{i}@sample.example"),
            EntityKind::Person => format!("Sample Person {i}"),
            _ => format!("sample-wallet-{i:04}"),
        };
        let id = c.add_entity_manual(kind, &value, None).expect("entity");
        let hub = hubs[i % hubs.len()];
        let _ = c.add_relationship_manual(rel::MENTIONS, hub, id);
        if i % 9 == 0 && i > 0 {
            let other = hubs[(i / 9) % hubs.len()];
            if other != hub {
                let _ = c.add_relationship_manual(rel::CONTROLS, other, id);
            }
        }
    }
    c
}

/// A small fictional infrastructure case for hierarchical-layout screenshots:
/// an organisation, its domains, nine subdomains (linked child → parent, as
/// certificate-transparency lookups record them), the documentation-range IPs
/// they resolve to, a registrant email and a director. All sample data.
pub fn infrastructure(analyst: &str) -> Case {
    let mut c = Case::new("Northwind Relay (sample infrastructure)", analyst);
    c.log("sample_case_created", json!({"note": "all data in this case is fictional"}));
    let add = |c: &mut Case, kind: EntityKind, value: &str| c.add_entity_manual(kind, value, None).expect("sample entity");
    let link = |c: &mut Case, kind: &str, a: Id, b: Id| {
        c.add_relationship_manual(kind, a, b).expect("sample link");
    };
    let person = add(&mut c, EntityKind::Person, "R. Vance");
    let org = add(&mut c, EntityKind::Organisation, "Northwind Relay Ltd");
    link(&mut c, rel::DIRECTOR_OF, person, org);
    let main = add(&mut c, EntityKind::Domain, "northwind.example");
    let alt = add(&mut c, EntityKind::Domain, "nw-relay.example");
    link(&mut c, rel::OWNS, org, main);
    link(&mut c, rel::OWNS, org, alt);
    let email = add(&mut c, EntityKind::Email, "admin@nw-relay.example");
    link(&mut c, rel::CONTACT_EMAIL, alt, email);
    let ips: Vec<Id> = ["192.0.2.10", "192.0.2.11", "198.51.100.7", "203.0.113.40"].iter().map(|ip| add(&mut c, EntityKind::IpAddress, ip)).collect();
    for (i, host) in ["www", "mail", "vpn", "api", "cdn", "dev", "staging", "files", "status"].iter().enumerate() {
        let sub = add(&mut c, EntityKind::Domain, &format!("{host}.northwind.example"));
        link(&mut c, rel::SUBDOMAIN_OF, sub, main);
        link(&mut c, rel::RESOLVES_TO, sub, ips[i % ips.len()]);
    }
    link(&mut c, rel::RESOLVES_TO, alt, ips[3]);
    c
}

/// A small fictional finance case for screenshots of the financial types and
/// card masking. Card, IBAN and IMO values are the standard documentation
/// examples (the Visa test card, the textbook UK IBAN, the IMO example).
pub fn finance(analyst: &str) -> Case {
    let mut c = Case::new("Meridian Freight (sample finance)", analyst);
    c.log("sample_case_created", json!({"note": "all data in this case is fictional"}));
    let add = |c: &mut Case, kind: EntityKind, value: &str, label: Option<&str>| {
        let id = c.add_entity_manual(kind, value, label).expect("sample entity");
        let _ = c.set_review(ItemRef::Entity(id), ReviewStatus::Confirmed);
        id
    };
    let org = add(&mut c, EntityKind::Organisation, "Meridian Freight Ltd", None);
    let reg = add(&mut c, EntityKind::CompanyNumber, "01234567", None);
    let vat = add(&mut c, EntityKind::TaxId, "GB123456789", None);
    let iban = add(&mut c, EntityKind::Iban, "GB82WEST12345698765432", None);
    let bic = add(&mut c, EntityKind::SwiftBic, "WESTGB2L", None);
    let card = add(&mut c, EntityKind::PaymentCard, "4111111111111111", None);
    let pay = add(&mut c, EntityKind::PaymentAccount, "https://paypal.me/meridian-sample", None);
    let tron = add(&mut c, EntityKind::TronAddress, "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", Some("USDT wallet (sample)"));
    let ship = add(&mut c, EntityKind::Vessel, "IMO 9074729", Some("MV Sample Star"));
    for (kind, a, b) in [
        ("registered_as", org, reg),
        ("tax_registration", org, vat),
        ("holds_account", org, iban),
        ("bank", iban, bic),
        ("paid_with", org, card),
        ("uses", org, pay),
        ("uses", org, tron),
        ("operates", org, ship),
    ] {
        c.add_relationship_manual(kind, a, b).expect("sample link");
    }
    c
}
