//! Bananalyst desktop app.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod assistant;
mod canvas;
mod dialogs;
mod findings;
mod inspector;
mod layout;
mod open_file;
mod palette;
mod plugins;
mod prefs;
mod queue;
mod style;
mod table;
#[cfg(test)]
mod tests;
mod views;

use eframe::egui;

/// The desktop window/dock icon (yellow banana on black: assets/bananalyst-app-icon.png).
fn icon() -> egui::IconData {
    match style::app_icon_rgba() {
        Some((rgba, width, height)) => egui::IconData { rgba, width, height },
        None => egui::IconData::default(),
    }
}

fn main() -> eframe::Result {
    open_file::install();
    let demo = app::DemoOpts::from_args();
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Bananalyst")
        .with_inner_size([1440.0, 900.0])
        .with_min_inner_size([1060.0, 660.0])
        .with_icon(std::sync::Arc::new(icon()));
    if demo.screenshot.is_none() {
        if let Some(w) = prefs::Prefs::load().valid_window() {
            viewport = viewport.with_inner_size([w.width, w.height]);
            if let (Some(x), Some(y)) = (w.x, w.y) {
                viewport = viewport.with_position([x, y]);
            }
            if w.maximized {
                viewport = viewport.with_maximized(true);
            }
        }
    }
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    eframe::run_native("Bananalyst", options, Box::new(move |cc| Ok(Box::new(app::App::new(cc, demo)))))
}

/// Off-screen renders of the main screens, for documentation and visual
/// checks: `cargo test -p bananalyst screenshots -- --ignored`.
/// Images are written to `target/shots/`.
#[cfg(test)]
mod screenshots {
    use super::app::{App, DemoOpts, LayoutKind, View};
    use eframe::egui;

    fn shot(name: &str, opts: DemoOpts, steps: usize) {
        // SHOTS=finance,report-masked renders only those (the full set takes a long time).
        if let Ok(only) = std::env::var("SHOTS") {
            if !only.split(',').any(|s| s.trim() == name) {
                return;
            }
        }
        let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/demo-home");
        std::fs::create_dir_all(&home).unwrap();
        std::env::set_var("BANANALYST_HOME", &home);
        let mut h = egui_kittest::Harness::builder()
            .with_size(egui::vec2(1440.0, 900.0))
            .with_pixels_per_point(1.0)
            .wgpu()
            .build_eframe(|cc| App::new(cc, opts));
        h.run_steps(steps);
        let img = h.render().expect("render");
        let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/shots");
        std::fs::create_dir_all(&out).unwrap();
        img.save(out.join(format!("{name}.png"))).unwrap();
    }

    #[test]
    #[ignore]
    fn screenshots() {
        let base = DemoOpts { demo: Some("sample".into()), select: Some("treasury".into()), ..Default::default() };
        shot("canvas-light", DemoOpts { dark: Some(false), ..base.clone() }, 400);
        shot("canvas-dark", DemoOpts { dark: Some(true), quiet: true, ..base.clone() }, 400);
        shot("table-light", DemoOpts { dark: Some(false), view: Some(View::Table), ..base.clone() }, 60);
        shot("inspect-domain", DemoOpts { dark: Some(false), select: Some("harborlane.example".into()), ..base.clone() }, 400);
        shot("timeline", DemoOpts { dark: Some(false), view: Some(View::Timeline), ..base.clone() }, 60);
        shot("report", DemoOpts { dark: Some(false), view: Some(View::Report), ..base.clone() }, 60);
        shot("large-canvas", DemoOpts { demo: Some("large".into()), dark: Some(false), select: None, ..base.clone() }, 900);
        shot("palette", DemoOpts { dark: Some(false), palette: true, ..base.clone() }, 60);
        shot("welcome", DemoOpts { dark: Some(false), ..Default::default() }, 20);
        shot("settings", DemoOpts { dark: Some(false), settings: true, ..base.clone() }, 60);
        shot("assistant", DemoOpts { dark: Some(false), assistant: true, ..base.clone() }, 60);
        shot("review-queue", DemoOpts { dark: Some(false), queue: true, ..base.clone() }, 200);
        let fin = DemoOpts { demo: Some("finance".into()), dark: Some(false), select: Some("4111".into()), ..Default::default() };
        shot("finance", fin.clone(), 300);
        shot("report-masked", DemoOpts { view: Some(View::Report), ..fin }, 60);
        let infra = DemoOpts { demo: Some("infra".into()), dark: Some(false), select: Some("northwind.example".into()), layout: Some(LayoutKind::Hierarchical), ..Default::default() };
        shot("hierarchy", infra.clone(), 120);
        shot("hierarchy-dark", DemoOpts { dark: Some(true), ..infra.clone() }, 120);
        shot("hierarchy-lr", DemoOpts { layout: Some(LayoutKind::HierarchicalLR), ..infra }, 120);
        shot("minimap", DemoOpts { demo: Some("large".into()), dark: Some(false), select: None, minimap: true, ..base.clone() }, 900);
    }
}

/// Every button a screen reader reaches has a readable name, not just an
/// icon-font character (accessibility tree as AccessKit builds it).
#[cfg(test)]
mod accessibility {
    use super::app::{App, DemoOpts};
    use eframe::egui;
    use egui::accesskit::Role;
    use egui_kittest::kittest::NodeT;

    fn readable(label: &str) -> bool {
        label.chars().any(|c| !c.is_whitespace() && !('\u{E000}'..='\u{F8FF}').contains(&c))
    }

    /// (buttons without a readable name, every button label seen)
    fn unnamed_buttons(opts: DemoOpts) -> (Vec<String>, Vec<String>) {
        let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/demo-home");
        std::fs::create_dir_all(&home).unwrap();
        std::env::set_var("BANANALYST_HOME", &home);
        let mut h = egui_kittest::Harness::builder().with_size(egui::vec2(1440.0, 900.0)).build_eframe(|cc| App::new(cc, opts));
        h.run_steps(6);
        let mut bad = Vec::new();
        let mut seen = Vec::new();
        for n in h.root().children_recursive() {
            let a = n.accesskit_node();
            if matches!(a.role(), Role::Button | Role::CheckBox | Role::Tab | Role::MenuItem) {
                let label = a.label().unwrap_or_default();
                seen.push(label.clone());
                if !readable(&label) {
                    bad.push(format!("{:?} {:?}", a.role(), label));
                }
            }
        }
        (bad, seen)
    }

    #[test]
    fn every_button_has_a_readable_name() {
        let base = DemoOpts { demo: Some("sample".into()), dark: Some(false), ..Default::default() };
        for opts in [
            DemoOpts { select: Some("treasury".into()), ..base.clone() },
            DemoOpts { select: None, queue: true, ..base.clone() },
            DemoOpts { assistant: true, ..base.clone() },
            DemoOpts { settings: true, ..base.clone() },
        ] {
            let (bad, seen) = unnamed_buttons(opts);
            // The check really saw the window's buttons, icon-only ones included.
            assert!(seen.len() >= 20, "only {} buttons found: {seen:?}", seen.len());
            assert!(seen.iter().any(|l| l.starts_with("Undo")), "the icon-only Undo button is named: {seen:?}");
            assert!(bad.is_empty(), "buttons without a readable name: {bad:#?}");
        }
    }

    #[test]
    fn opening_a_side_panel_does_not_move_items_on_the_canvas() {
        let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/demo-home");
        std::fs::create_dir_all(&home).unwrap();
        std::env::set_var("BANANALYST_HOME", &home);
        let opts = DemoOpts { demo: Some("sample".into()), dark: Some(false), select: Some("treasury".into()), ..Default::default() };
        let mut h = egui_kittest::Harness::builder().with_size(egui::vec2(1440.0, 900.0)).build_eframe(|cc| App::new(cc, opts));
        h.run_steps(10);
        // Where the world origin lands on screen.
        let origin = |a: &App| a.canvas.last_center.unwrap() + a.canvas.pan * a.canvas.zoom;
        let before = origin(h.state());
        let width = |a: &App| a.canvas.last_center.unwrap().x;
        let w0 = width(h.state());
        h.state_mut().prefs.hide_inspector = true;
        h.run_steps(4);
        // The check is real: the canvas did change size.
        assert!((width(h.state()) - w0).abs() > 20.0, "canvas did not resize");
        let after = origin(h.state());
        assert!((after - before).length() < 0.5, "items moved from {before:?} to {after:?}");
    }

    #[test]
    fn split_email_lookups_toggles_offered_menus_and_skips_pgp_in_run_all() {
        let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/demo-home");
        std::fs::create_dir_all(&home).unwrap();
        std::env::set_var("BANANALYST_HOME", &home);
        let opts = DemoOpts { demo: Some("sample".into()), dark: Some(false), ..Default::default() };
        let mut h = egui_kittest::Harness::builder().with_size(egui::vec2(1440.0, 900.0)).build_eframe(|cc| App::new(cc, opts));
        h.run_steps(2);

        // Default (off): combined email-profiles is offered and auto-runs; standalone gravatar & pgp-keyserver are hidden.
        let infos = h.state().lookup_infos();
        assert!(infos.iter().any(|l| l.id == "email-profiles" && l.auto_run));
        assert!(!infos.iter().any(|l| l.id == "gravatar"));
        assert!(!infos.iter().any(|l| l.id == "pgp-keyserver"));

        // Enabled: combined email-profiles is hidden; gravatar auto-runs in Run-All while pgp-keyserver requires an explicit click.
        h.state_mut().doc.as_mut().unwrap().case.set_split_email_lookups(true);
        let split_infos = h.state().lookup_infos();
        assert!(!split_infos.iter().any(|l| l.id == "email-profiles"));
        assert!(split_infos.iter().any(|l| l.id == "gravatar" && l.auto_run));
        assert!(split_infos.iter().any(|l| l.id == "pgp-keyserver" && !l.auto_run));
        assert!(split_infos.iter().any(|l| l.id == "xposedornot" && !l.auto_run));
        assert!(split_infos.iter().any(|l| l.id == "occrp-aleph" && l.auto_run && l.skip_email_auto_run));
    }

    #[test]
    fn unkeyed_lookups_are_flagged_and_skipped_in_run_all_until_key_set() {
        let home = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/demo-home");
        std::fs::create_dir_all(&home).unwrap();
        std::env::set_var("BANANALYST_HOME", &home);
        let opts = DemoOpts { demo: Some("sample".into()), dark: Some(false), ..Default::default() };
        let mut h = egui_kittest::Harness::builder().with_size(egui::vec2(1440.0, 900.0)).build_eframe(|cc| App::new(cc, opts));
        h.run_steps(2);

        // Clear any keys from the test registry so behavior is deterministic.
        h.state().registry.set_api_keys(&std::collections::HashMap::new());
        let infos = h.state().lookup_infos();
        assert!(infos.iter().any(|l| l.id == "fr-annuaire" && !l.needs_key));
        assert!(infos.iter().any(|l| l.id == "no-brreg" && !l.needs_key));
        assert!(infos.iter().any(|l| l.id == "uk-companies-house" && l.needs_key));
        // Recording a key name in `prefs.saved_keys` marks it ready for Run-All
        // without touching the OS Keychain at startup.
        h.state_mut().prefs.saved_keys.insert("uk_companies_house".into());
        let saved_infos = h.state().lookup_infos();
        assert!(saved_infos.iter().any(|l| l.id == "uk-companies-house" && !l.needs_key));
        assert!(saved_infos.iter().any(|l| l.id == "virustotal" && l.needs_key));
        h.state_mut().prefs.saved_keys.clear();
        assert!(infos.iter().any(|l| l.id == "virustotal" && l.needs_key));
        assert!(infos.iter().any(|l| l.id == "malwarebazaar" && l.needs_key));
        assert!(infos.iter().any(|l| l.id == "urlhaus" && l.needs_key));
        assert!(infos.iter().any(|l| l.id == "gfw-vessels" && l.needs_key));

        // Setting the shared abuse.ch `threatfox` key clears `needs_key` for ThreatFox, MalwareBazaar, and URLhaus.
        let mut keys = std::collections::HashMap::new();
        keys.insert("threatfox".to_string(), "demo-key".to_string());
        h.state().registry.set_api_keys(&keys);
        let after = h.state().lookup_infos();
        assert!(after.iter().any(|l| l.id == "threatfox" && !l.needs_key));
        assert!(after.iter().any(|l| l.id == "malwarebazaar" && !l.needs_key));
        assert!(after.iter().any(|l| l.id == "urlhaus" && !l.needs_key));
        assert!(after.iter().any(|l| l.id == "virustotal" && l.needs_key));
    }
}
