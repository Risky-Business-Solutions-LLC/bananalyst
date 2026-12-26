//! The command palette (⌘K): commands, items in the case, and lookups on the
//! selection, all from the keyboard. Typing an indicator offers to add it.
//! Plain-language requests go to the AI assistant in a later phase.

use bananalyst_core::case::ItemRef;
use bananalyst_core::extract;
use bananalyst_core::util::shorten;
use eframe::egui::{self, Key, RichText};
use egui_phosphor::regular as icon;

use crate::app::{Action, App, View};
use crate::style::{self, c};

#[derive(Default)]
pub struct PaletteState {
    pub query: String,
    pub index: usize,
    focused: bool,
}

impl PaletteState {
    pub fn with_query(q: &str) -> PaletteState {
        PaletteState { query: q.to_string(), index: 0, focused: false }
    }
}

struct Entry {
    label: String,
    hint: String,
    action: Action,
}

fn entries(app: &App, q: &str) -> Vec<Entry> {
    let ql = q.trim().to_lowercase();
    let mut out: Vec<Entry> = Vec::new();
    let mut cmd = |label: &str, hint: &str, a: Action| {
        let formatted_hint = style::keys(hint);
        out.push(Entry { label: label.to_string(), hint: formatted_hint, action: a });
    };
    cmd("New case", "\u{2318}N", Action::NewCase);
    cmd("Open case", "\u{2318}O", Action::OpenCase);
    cmd("Explore sample case: Harbor Lane (corporate & crypto)", "", Action::OpenSample("sample"));
    cmd("Explore sample case: Meridian Freight (finance & vessels)", "", Action::OpenSample("finance"));
    cmd("Explore sample case: Northwind Relay (infrastructure)", "", Action::OpenSample("infra"));
    if app.doc.is_some() {
        cmd("Save", "\u{2318}S", Action::Save);
        cmd("Save a Copy\u{2026}", "", Action::SaveCopy);
        cmd("Reveal case file in folder", "", Action::RevealCase);
        cmd("Undo", "\u{2318}Z", Action::Undo);
        cmd("Redo", "Shift-\u{2318}Z", Action::Redo);
        cmd("Paste text and extract", "Shift-\u{2318}V", Action::PasteText);
        cmd("Capture a web page or file", "Shift-\u{2318}C", Action::Capture);
        cmd("Add item", "Shift-\u{2318}A", Action::AddEntity);
        cmd("Make a new claim", "", Action::NewClaim(app.selection.clone()));
        cmd("Find on the canvas", "\u{2318}F", Action::Find);
        cmd("Search whole case", "Shift-\u{2318}F", Action::CaseSearch);
        cmd("Export (Evidence Bundle, STIX 2.1, GraphML, CSV, Obsidian, SVG)", "\u{2318}E", Action::Export);
        cmd("Export STIX 2.1 JSON", "", Action::ExportStix);
        cmd("Export GraphML", "", Action::ExportGraphMl);
        cmd("Export CSV tables", "", Action::ExportCsv);
        cmd("Export Obsidian Vault", "", Action::ExportObsidian);
        cmd("Export Canvas SVG diagram", "", Action::ExportSvg);
        cmd("Protect this case with the master passphrase", "", Action::Protect);
        cmd(if app.quiet() { "Turn Quiet mode off" } else { "Turn Quiet mode on" }, style::QUIET_SHORTCUT, Action::ToggleQuiet);
        for (v, label, key) in View::ALL {
            cmd(&format!("Show {label}"), key, Action::SetView(v));
        }
        cmd("Fit the canvas", "F", Action::FitBoard);
        cmd("Zoom to selection", "Shift-F", Action::ZoomToSelection);
        cmd("Layout: block (clusters)", "", Action::Layout(crate::app::LayoutKind::Block, false));
        cmd("Layout: radial (concentric)", "", Action::Layout(crate::app::LayoutKind::Radial, false));
        cmd("Layout: hierarchical (top-down)", "", Action::Layout(crate::app::LayoutKind::Hierarchical, false));
        cmd("Layout: hierarchical (left-to-right)", "", Action::Layout(crate::app::LayoutKind::HierarchicalLR, false));
        cmd("Layout: force-directed", "", Action::Layout(crate::app::LayoutKind::Force, false));
        cmd("Layout: circular", "", Action::Layout(crate::app::LayoutKind::Circular, false));
        cmd("Layout: grid", "", Action::Layout(crate::app::LayoutKind::Grid, false));
        cmd("Layout: spread out (\u{00d7}1.35)", "", Action::SpreadLayout(1.35, false));
        cmd("Select all", "\u{2318}A", Action::SelectTool(crate::app::SelectTool::All));
        for group in crate::app::SelectTool::MENU {
            for (tool, label, _) in group.iter() {
                if !matches!(tool, crate::app::SelectTool::All) {
                    cmd(&format!("Select: {label}"), "", Action::SelectTool(*tool));
                }
            }
        }
        cmd("Import CSV file", "", Action::ImportCsv);
        cmd("Import list of values", "", Action::ImportList);
        cmd("Import from tool output", "", Action::ImportToolOutput);
        cmd("Load a watch-list", "", Action::ImportWatchlist);
        cmd("Merge another case (.bcase)", "", Action::MergeCase);
        cmd("New results: add to canvas", "", Action::SetResultsMode(bananalyst_core::model::ResultsMode::Canvas));
        cmd("New results: send to Review Queue", "", Action::SetResultsMode(bananalyst_core::model::ResultsMode::ReviewQueue));
        cmd("New question", "", Action::NewQuestion);
        cmd("Accept every waiting result", "", Action::DecideAll(bananalyst_core::model::Decision::Accepted));
        cmd("Reject every waiting result", "", Action::DecideAll(bananalyst_core::model::Decision::Rejected));
        cmd("Close case", "", Action::CloseCase);
    }
    cmd("Switch light / dark theme", "Shift-\u{2318}L", Action::ToggleTheme);
    cmd("Settings", "\u{2318},", Action::Settings);
    cmd("Plugins and tools", "Shift-\u{2318}P", Action::Plugins);
    cmd("Quick Start Guide", "", Action::QuickStart);
    cmd("Check for Updates\u{2026}", "", Action::CheckUpdates { manual: true });
    cmd("Report an Issue\u{2026}", "", Action::ReportIssue);
    cmd("Copy System Info", "", Action::CopySystemInfo);
    cmd("Keyboard shortcuts", "\u{2318}/", Action::Shortcuts);

    // Lookups on the current selection.
    if app.doc.is_some() {
        let selected = app.selected_entities();
        for l in app.registry.all() {
            let s = l.spec();
            if !app.lookup_offered(s) {
                continue;
            }
            let usable: Vec<ItemRef> = selected.iter().filter(|e| bananalyst_core::model::accepts_item(&s.accepts, e.kind, &e.value)).map(|e| ItemRef::Entity(e.id)).collect();
            if (app.quiet() && s.contacts_target) || app.proxy_refusal(l.as_ref()).is_some() {
                continue;
            }
            let kinds: Vec<&str> = s.accepts.iter().map(|k| k.label()).collect();
            let needs_key = l.needs_api_key();
            let hint = if needs_key { "lookup (needs key)" } else { "lookup" };
            let key_suffix = if needs_key { " (needs key)" } else { "" };
            if usable.is_empty() {
                out.push(Entry {
                    label: format!("Run {}{key_suffix} (select a {} first)", s.name, kinds.join(" or ").to_lowercase()),
                    hint: hint.into(),
                    action: Action::Toast(format!("Select a {} on the canvas, then run {}.", kinds.join(" or ").to_lowercase(), s.name), crate::app::Tone::Info),
                });
            } else {
                out.push(Entry { label: format!("Run {}{key_suffix} on {} selected", s.name, usable.len()), hint: hint.into(), action: Action::RunLookup(s.id.clone(), usable) });
            }
        }
    }
    let mut matched: Vec<Entry> = if ql.is_empty() {
        out
    } else {
        let words: Vec<&str> = ql.split_whitespace().collect();
        out.into_iter().filter(|e| words.iter().all(|w| e.label.to_lowercase().contains(w))).collect()
    };

    if let Some(case) = app.case() {
        if ql.len() >= 2 {
            // Items in the case.
            for e in case.entities.iter().filter(|e| e.label.to_lowercase().contains(&ql) || e.value.contains(&ql)).take(12) {
                matched.push(Entry { label: shorten(&e.label, 60), hint: e.kind.label().into(), action: Action::Select(ItemRef::Entity(e.id), false) });
            }
            // An indicator typed in: offer to add it.
            // National phone numbers are read with the case's default country.
            let opts = extract::ExtractOptions { default_country: case.settings.default_country.clone() };
            for x in extract::extract_with(q, &opts).into_iter().take(3) {
                let kind = x.found.entity_kind().refined(&x.value);
                if case.find_entity(kind, &x.value).is_none() {
                    let country = x.assumed_country.clone().unwrap_or_default();
                    let note = if country.is_empty() { String::new() } else { format!(" (country assumed {country}, unconfirmed)") };
                    matched.push(Entry {
                        label: format!("Add {} {}{note}", kind.label().to_lowercase(), shorten(&x.value, 50)),
                        hint: "new item".into(),
                        action: Action::Toast(format!("add:{}:{country}:{}", kind.code(), x.value), crate::app::Tone::Info),
                    });
                }
            }
        }
    }
    if !ql.is_empty() && matched.is_empty() && app.doc.is_some() {
        let ai_on = app.case().map(|c| c.settings.ai_enabled).unwrap_or(false);
        matched.push(Entry {
            label: format!("Ask the assistant: \u{201c}{}\u{201d}", shorten(q.trim(), 50)),
            hint: if ai_on { "assistant".into() } else { "assistant (off)".into() },
            action: Action::OpenAssistantWithPrompt(q.trim().to_string()),
        });
    }
    matched
}

/// Returns false when the palette should close.
pub fn show(app: &mut App, ctx: &egui::Context, st: &mut PaletteState) -> bool {
    let p = app.pal;
    let mut keep = true;
    let list = entries(app, &st.query);
    if st.index >= list.len() {
        st.index = list.len().saturating_sub(1);
    }
    let (up, down, enter, esc) = ctx.input_mut(|i| {
        (
            i.consume_key(egui::Modifiers::NONE, Key::ArrowUp),
            i.consume_key(egui::Modifiers::NONE, Key::ArrowDown),
            i.consume_key(egui::Modifiers::NONE, Key::Enter),
            i.consume_key(egui::Modifiers::NONE, Key::Escape),
        )
    });
    if up {
        st.index = st.index.saturating_sub(1);
    }
    if down && st.index + 1 < list.len() {
        st.index += 1;
    }
    let mut chosen: Option<usize> = if enter && !list.is_empty() { Some(st.index) } else { None };
    if esc {
        keep = false;
    }
    let modal = egui::Modal::new(egui::Id::new("palette"))
        .area(egui::Modal::default_area(egui::Id::new("palette_area")).anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 90.0)))
        .frame(style::dialog_frame(&p))
        .show(ctx, |ui| {
            ui.set_width(620.0);
            let r = ui.add(
                egui::TextEdit::singleline(&mut st.query)
                    .hint_text(format!("{} Type a command, an item, or an indicator to add\u{2026}", icon::MAGNIFYING_GLASS))
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Heading),
            );
            if !st.focused {
                r.request_focus();
                st.focused = true;
            }
            if r.changed() {
                st.index = 0;
            }
            ui.add_space(style::tokens::SP2);
            egui::ScrollArea::vertical().max_height(380.0).show(ui, |ui| {
                for (i, e) in list.iter().enumerate() {
                    let sel = i == st.index;
                    let resp = ui
                        .horizontal(|ui| {
                            let w = ui.available_width() - 110.0;
                            let b = ui
                                .allocate_ui_with_layout(egui::vec2(w, 26.0), egui::Layout::top_down_justified(egui::Align::LEFT), |ui| ui.selectable_label(sel, &e.label))
                                .inner;
                            ui.label(RichText::new(&e.hint).small().color(c(p.text_muted)));
                            b
                        })
                        .inner;
                    if sel {
                        resp.scroll_to_me(None);
                    }
                    if resp.clicked() {
                        chosen = Some(i);
                    }
                }
            });
            ui.add_space(style::tokens::SP1);
            ui.label(RichText::new("Up and Down arrows to move, Enter to run, Esc to close").small().color(c(p.text_muted)));
        });
    if modal.should_close() {
        keep = false;
    }
    if let Some(i) = chosen {
        if let Some(e) = list.into_iter().nth(i) {
            match e.action {
                Action::Toast(m, _) if m.starts_with("add:") => {
                    let mut parts = m.splitn(4, ':');
                    let _ = parts.next();
                    let kind = parts.next().and_then(bananalyst_core::model::EntityKind::from_code);
                    let country = parts.next().filter(|c| !c.is_empty());
                    let value = parts.next().unwrap_or("").to_string();
                    if let (Some(kind), Some(doc)) = (kind, &mut app.doc) {
                        let _ = doc;
                        let mut item = bananalyst_core::canvas::NewItem::new(kind, &value);
                        item.assumed_country = country.map(str::to_string);
                        item.pos = Some(app.canvas.view_center());
                        app.actions.push(Action::AddItems(vec![item], None));
                    }
                }
                a => app.actions.push(a),
            }
        }
        keep = false;
    }
    keep
}
