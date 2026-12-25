//! Checks on the whole app window: what the analyst sees and what ends up in
//! the case file, not only what one function returns.

use std::path::Path;

use bananalyst_core::case::ItemRef;
use bananalyst_core::model::*;
use eframe::egui;
use egui_kittest::Harness;

use crate::app::{App, DemoOpts, Tone};

const TOR: &str = "socks5h://127.0.0.1:9050";

/// The app window with a sample case open.
fn window() -> Harness<'static, App> {
    let home = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/demo-home");
    std::fs::create_dir_all(&home).unwrap();
    std::env::set_var("BANANALYST_HOME", &home);
    let opts = DemoOpts { demo: Some("sample".into()), dark: Some(false), ..Default::default() };
    let mut h = Harness::builder().with_size(egui::vec2(1440.0, 900.0)).build_eframe(|cc| App::new(cc, opts));
    h.run_steps(2);
    h
}

#[test]
fn a_case_with_a_proxy_does_not_offer_lookups_that_bypass_it() {
    let mut h = window();
    let app = h.state_mut();
    let refused = |app: &App| app.lookup_infos().iter().filter(|l| l.proxy_refusal.is_some()).map(|l| l.id.clone()).filter(|id| !id.starts_with("tool:")).collect::<Vec<_>>();
    assert!(refused(app).is_empty(), "without a proxy nothing is refused");
    let doc = app.doc.as_mut().unwrap();
    doc.case.set_network_opsec(Some(TOR), UserAgentProfile::Bananalyst).unwrap();
    let domain = doc.case.entities.iter().find(|e| e.kind == EntityKind::Domain).unwrap().id;
    let runs = doc.case.runs.len();
    assert_eq!(refused(app), ["dns"]);
    // Asked for in another way (a shortcut, a suggestion): said, not started.
    app.run_lookup("dns", &[ItemRef::Entity(domain)]);
    assert_eq!(app.doc.as_ref().unwrap().case.runs.len(), runs);
    let (text, _, tone) = app.toasts.last().unwrap();
    assert!(text.contains("Tor") && *tone == Tone::Problem, "{text}");
}
