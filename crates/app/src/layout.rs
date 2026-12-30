//! The window layout: menu bar, toolbar, case sidebar (with the Types
//! list), status bar, welcome screen and toasts, and the frame loop.

use std::time::Duration;

use bananalyst_core::model::*;
use bananalyst_core::net::SourceHealth;
use bananalyst_core::theme::Palette;
use eframe::egui::{self, RichText};
use egui_phosphor::regular as icon;

use crate::app::{Action, App, Tone, View};
use crate::style::{self, c, kind_icon};
use crate::{canvas, findings, inspector, palette, queue, table, views};

/// Built-in fictional demo cases offered on the Welcome screen and Help menu.
const SAMPLE_CASES: &[(&str, &str, &str)] = &[
    ("sample", "Harbor Lane Holdings (corporate & crypto)", "Fictional fraud investigation with Claim cards, watch-list hits, and Admiralty grading"),
    ("finance", "Meridian Freight Ltd (finance & maritime)", "Company numbers, VAT, IBAN, SWIFT, masked Visa card, USDT Tron flows, and IMO vessels"),
    ("infra", "Northwind Relay (infrastructure & hierarchy)", "Domains, IPs, certificates, and a directed hierarchical layout with routed links"),
    ("large", "Large Board (600 items)", "Large synthetic graph for testing layouts, clustering, and minimap navigation"),
];

impl App {
    fn menu_bar(&mut self, ui: &mut egui::Ui) {
        let has_case = self.doc.is_some();
        let muted = c(self.pal.text_muted);
        // One menu row: the label, then the shortcut right-aligned and muted.
        let item = |ui: &mut egui::Ui, enabled: bool, label: &str, keys: &str| -> bool {
            let b = egui::Button::new(label).shortcut_text(RichText::new(keys).color(muted));
            let clicked = ui.add_enabled(enabled, b).clicked();
            if clicked {
                ui.close();
            }
            clicked
        };
        let mut acts: Vec<Action> = Vec::new();
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("Case", |ui| {
                if item(ui, true, "New Case", &style::cmd("N")) {
                    acts.push(Action::NewCase);
                }
                if item(ui, true, "Open\u{2026}", &style::cmd("O")) {
                    acts.push(Action::OpenCase);
                }
                let recent = self.prefs.recent_opened(10);
                ui.add_enabled_ui(!recent.is_empty(), |ui| {
                    ui.menu_button("Open Recent", |ui| {
                        for path in &recent {
                            let name = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                            if ui.button(name).on_hover_text(path.display().to_string()).clicked() {
                                acts.push(Action::OpenPath(path.clone()));
                                ui.close();
                            }
                        }
                        ui.separator();
                        if ui.button("Clear Menu").clicked() {
                            self.prefs.recent.clear();
                            self.prefs.save();
                            ui.close();
                        }
                    });
                });
                ui.separator();
                if item(ui, has_case, "Rename\u{2026}", "") {
                    self.renaming = self.case().map(|c| c.name.clone());
                }
                if item(ui, has_case, "Save a Copy\u{2026}", "") {
                    acts.push(Action::SaveCopy);
                }
                let can_reveal = self.doc.as_ref().map(|d| !d.is_sample).unwrap_or(false);
                let reveal_label = if cfg!(target_os = "macos") {
                    "Reveal in Finder"
                } else if cfg!(target_os = "windows") {
                    "Show in Explorer"
                } else {
                    "Show in Folder"
                };
                if item(ui, can_reveal, reveal_label, "") {
                    acts.push(Action::RevealCase);
                }
                let protected = self.doc.as_ref().map(|d| d.encrypted()).unwrap_or(false);
                if item(ui, has_case && !protected, "Protect\u{2026}", "") {
                    acts.push(Action::Protect);
                }
                let has_master = crate::prefs::load_master_block().is_some();
                if has_master && item(ui, true, "Change Master Passphrase\u{2026}", "") {
                    acts.push(Action::ChangeMasterPassphrase);
                }
                ui.separator();
                if item(ui, has_case, "Export\u{2026}", &style::cmd("E")) {
                    acts.push(Action::Export);
                }
                if item(ui, has_case, "Export Audit Log\u{2026}", "") {
                    acts.push(Action::ExportAuditLog);
                }
                ui.separator();
                if item(ui, has_case, "Close Case", &style::cmd("W")) {
                    acts.push(Action::CloseCase);
                }
            });
            ui.menu_button("Edit", |ui| {
                let (u, r) = self.case().map(|c| (c.history.undo_label().map(str::to_string), c.history.redo_label().map(str::to_string))).unwrap_or((None, None));
                let undo = u.as_deref().map(|l| format!("Undo {l}")).unwrap_or("Undo".into());
                let redo = r.as_deref().map(|l| format!("Redo {l}")).unwrap_or("Redo".into());
                if item(ui, u.is_some(), &undo, &style::cmd("Z")) {
                    acts.push(Action::Undo);
                }
                if item(ui, r.is_some(), &redo, &style::shift_cmd("Z")) {
                    acts.push(Action::Redo);
                }
                ui.separator();
                if item(ui, has_case, "Add an Item\u{2026}", &style::shift_cmd("A")) {
                    acts.push(Action::AddEntity);
                }
                if item(ui, has_case, "Paste Text to Extract\u{2026}", &style::shift_cmd("V")) {
                    acts.push(Action::PasteText);
                }
                ui.separator();
                if item(ui, has_case, "Find\u{2026}", &style::cmd("F")) {
                    acts.push(Action::Find);
                }
                if item(ui, has_case, "Find Next", &style::cmd("G")) {
                    acts.push(Action::FindStep(1));
                }
                if item(ui, has_case, "Find Previous", &style::shift_cmd("G")) {
                    acts.push(Action::FindStep(-1));
                }
                if item(ui, has_case, "Search Whole Case\u{2026}", &style::shift_cmd("F")) {
                    acts.push(Action::CaseSearch);
                }
                ui.separator();
                ui.add_enabled_ui(has_case, |ui| {
                    ui.menu_button("Select", |ui| canvas::select_menu(self, ui));
                });
            });
            ui.menu_button("View", |ui| {
                for (v, label, key) in View::ALL {
                    let b = egui::Button::selectable(self.view == v, label).shortcut_text(RichText::new(style::keys(key)).color(muted));
                    if ui.add_enabled(has_case, b).clicked() {
                        acts.push(Action::SetView(v));
                        ui.close();
                    }
                }
                ui.separator();
                if item(ui, has_case, "Zoom In", &style::cmd("+")) {
                    acts.push(Action::CanvasZoom(1.25));
                }
                if item(ui, has_case, "Zoom Out", &style::cmd("\u{2212}")) {
                    acts.push(Action::CanvasZoom(0.8));
                }
                if item(ui, has_case, "Actual Size", &style::cmd("0")) {
                    acts.push(Action::CanvasZoom(0.0));
                }
                if item(ui, has_case, "Fit Everything", "F") {
                    acts.push(Action::FitBoard);
                }
                let map = if self.canvas.minimap_shown { "Hide Overview Map" } else { "Show Overview Map" };
                if item(ui, has_case, map, &style::shift_cmd("M")) {
                    acts.push(Action::ToggleMinimap);
                }
                ui.separator();
                ui.menu_button("Text Size", |ui| {
                    if item(ui, true, "Larger", &style::opt_cmd("+")) {
                        acts.push(Action::TextSize(0.1));
                    }
                    if item(ui, true, "Smaller", &style::opt_cmd("\u{2212}")) {
                        acts.push(Action::TextSize(-0.1));
                    }
                    if item(ui, true, "Default", &style::opt_cmd("0")) {
                        acts.push(Action::TextSize(0.0));
                    }
                });
                ui.separator();
                let side = if self.prefs.hide_sidebar { "Show Sidebar" } else { "Hide Sidebar" };
                if item(ui, has_case, side, style::SIDEBAR_SHORTCUT) {
                    acts.push(Action::ToggleSidebar);
                }
                let insp = if self.prefs.hide_inspector { "Show Inspector" } else { "Hide Inspector" };
                if item(ui, has_case, insp, &style::opt_cmd("I")) {
                    acts.push(Action::ToggleInspector);
                }
                if item(ui, has_case, "Review Queue", &style::shift_cmd("R")) {
                    acts.push(Action::BottomPanel(crate::app::BottomTab::Queue));
                }
                if item(ui, has_case, "Run Log", "") {
                    acts.push(Action::BottomPanel(crate::app::BottomTab::RunLog));
                }
                ui.menu_button("Appearance", |ui| {
                    let current = self.prefs.appearance();
                    for a in crate::prefs::Appearance::ALL {
                        if ui.add(egui::Button::selectable(current == a, a.label())).clicked() {
                            self.prefs.set_appearance(a);
                            self.prefs.save();
                            ui.close();
                        }
                    }
                    ui.separator();
                    let other = if self.pal.dark { "Switch to Light" } else { "Switch to Dark" };
                    if item(ui, true, other, &style::shift_cmd("L")) {
                        acts.push(Action::ToggleTheme);
                    }
                });
                let rm = if self.prefs.reduce_motion { "Allow Motion" } else { "Reduce Motion" };
                if item(ui, true, rm, "") {
                    self.prefs.reduce_motion = !self.prefs.reduce_motion;
                    self.prefs.save();
                }
            });
            ui.menu_button("Import", |ui| {
                if item(ui, has_case, "From Tool Output\u{2026}", "") {
                    acts.push(Action::ImportToolOutput);
                }
                if item(ui, has_case, "CSV File\u{2026}", "") {
                    acts.push(Action::ImportCsv);
                }
                if item(ui, has_case, "List of Values\u{2026}", "") {
                    acts.push(Action::ImportList);
                }
                if item(ui, has_case, "Watch-list\u{2026}", "") {
                    acts.push(Action::ImportWatchlist);
                }
                if item(ui, has_case, "Merge Another Case (.bcase)\u{2026}", "") {
                    acts.push(Action::MergeCase);
                }
                ui.separator();
                if item(ui, has_case, "Capture a Web Page or File\u{2026}", &style::shift_cmd("C")) {
                    acts.push(Action::Capture);
                }
            });
            ui.menu_button("Tools", |ui| {
                let quiet = if self.quiet() { "Turn Quiet Mode Off" } else { "Turn Quiet Mode On" };
                if item(ui, has_case, quiet, style::QUIET_SHORTCUT) {
                    acts.push(Action::ToggleQuiet);
                }
                ui.separator();
                if item(ui, has_case, "Run Log", "") {
                    acts.push(Action::BottomPanel(crate::app::BottomTab::RunLog));
                }
                if item(ui, true, "Plugins and Tools\u{2026}", &style::shift_cmd("P")) {
                    acts.push(Action::Plugins);
                }
                ui.separator();
                if item(ui, true, "Settings\u{2026}", &style::cmd(",")) {
                    acts.push(Action::Settings);
                }
            });
            ui.menu_button("Help", |ui| {
                ui.menu_button("Explore a Sample Case", |ui| {
                    for &(id, title, desc) in SAMPLE_CASES {
                        if ui.button(title).on_hover_text(desc).clicked() {
                            acts.push(Action::OpenSample(id));
                            ui.close();
                        }
                    }
                });
                if item(ui, true, "Quick Start Guide", "") {
                    acts.push(Action::QuickStart);
                }
                if item(ui, true, "Keyboard Shortcuts", &style::cmd("/")) {
                    acts.push(Action::Shortcuts);
                }
                ui.separator();
                let update_label = match &self.latest_update {
                    Some(info) if info.is_newer => format!("Check for Updates (v{} available)\u{2026}", info.latest),
                    _ => "Check for Updates\u{2026}".to_string(),
                };
                if item(ui, true, &update_label, "") {
                    acts.push(Action::CheckUpdates { manual: true });
                }
                if item(ui, true, "What\u{2019}s New (Release Notes)", "") {
                    acts.push(Action::OpenUrl(bananalyst_core::update::RELEASES_URL.to_string()));
                }
                if item(ui, true, "Report an Issue\u{2026}", "") {
                    acts.push(Action::ReportIssue);
                }
                if item(ui, true, "Copy System Info", "") {
                    acts.push(Action::CopySystemInfo);
                }
                ui.separator();
                if item(ui, true, "About Bananalyst", "") {
                    acts.push(Action::About);
                }
            });
        });
        self.actions.extend(acts);
    }

    fn toolbar(&mut self, ui: &mut egui::Ui) {
        let p = self.pal;
        let has_case = self.doc.is_some();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            if has_case {
                let tip = if self.prefs.hide_sidebar { "Show the sidebar" } else { "Hide the sidebar" };
                if style::icon_button(ui, true, icon::SIDEBAR_SIMPLE, format!("{tip} ({})", style::SIDEBAR_SHORTCUT)).clicked() {
                    self.actions.push(Action::ToggleSidebar);
                }
            }
            style::logo(ui, 22.0);
            if has_case {
                // The views, as one segmented control. Labels give way to icons
                // when the window is narrow.
                let wide = ui.available_width() > 1180.0;
                style::segmented_bar(ui, &p, |ui| {
                    for (v, label, key) in View::ALL {
                        let v_icon = match v {
                            View::Canvas => icon::GRAPH,
                            View::Table => icon::TABLE,
                            View::Timeline => icon::CLOCK_CLOCKWISE,
                            View::MoneyFlow => icon::ARROWS_LEFT_RIGHT,
                            View::Report => icon::FILE_TEXT,
                        };
                        let text = if wide { format!("{v_icon} {label}") } else { v_icon.to_string() };
                        let r = style::segmented_tab(ui, &p, self.view == v, &text);
                        style::name(&r, egui::WidgetType::Button, true, label);
                        if r.on_hover_text(format!("{label} ({})", style::keys(key))).clicked() {
                            self.actions.push(Action::SetView(v));
                        }
                    }
                });
                ui.separator();
                let (can_undo, can_redo) = self.case().map(|c| (c.history.can_undo(), c.history.can_redo())).unwrap_or((false, false));
                if style::icon_button(ui, can_undo, icon::ARROW_U_UP_LEFT, format!("Undo ({})", style::cmd("Z"))).clicked() {
                    self.actions.push(Action::Undo);
                }
                if style::icon_button(ui, can_redo, icon::ARROW_U_UP_RIGHT, format!("Redo ({})", style::shift_cmd("Z"))).clicked() {
                    self.actions.push(Action::Redo);
                }
                ui.separator();
                if ui.add(style::tool_button(format!("{} Add", icon::PLUS))).on_hover_text(format!("Add an item: type any value ({}). Or paste with {} on the canvas.", style::shift_cmd("A"), style::cmd("V"))).clicked() {
                    self.actions.push(Action::AddEntity);
                }
                let sel = self.selection.clone();
                let infos = self.lookup_infos();
                let quiet = self.quiet();
                let mut acts = Vec::new();
                ui.menu_button(format!("{} Run lookup", icon::PLAY), |ui| {
                    if let Some(case) = self.case() {
                        egui::ScrollArea::vertical().max_height(480.0).show(ui, |ui| {
                            canvas::lookup_list(case, ui, &sel, quiet, &mut acts, &p, &infos, false);
                        });
                    }
                })
                .response
                .on_hover_text(format!("Run a lookup on the selected items ({}), or right-click an item on the canvas", style::cmd("L")));
                self.actions.extend(acts);
                if ui.add(style::tool_button(format!("{} Capture", icon::CAMERA))).on_hover_text(format!("Save a web page or file as hashed evidence ({})", style::shift_cmd("C"))).clicked() {
                    self.actions.push(Action::Capture);
                }
                if ui.add(style::tool_button(format!("{} Export", icon::EXPORT))).on_hover_text(format!("Export Evidence Bundle, STIX 2.1, GraphML, or CSV ({})", style::cmd("E"))).clicked() {
                    self.actions.push(Action::Export);
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                if has_case {
                    let tip = if self.prefs.hide_inspector { "Show the inspector" } else { "Hide the inspector" };
                    if style::icon_button(ui, true, icon::SIDEBAR_SIMPLE, format!("{tip} ({})", style::opt_cmd("I"))).clicked() {
                        self.actions.push(Action::ToggleInspector);
                    }
                }
                if style::icon_button(ui, true, icon::GEAR, format!("Settings ({})", style::cmd(","))).clicked() {
                    self.actions.push(Action::Settings);
                }
                // Appearance, one click away: Match system → Light → Dark → …
                let current = self.prefs.appearance();
                let (glyph, next) = match current {
                    crate::prefs::Appearance::System => (icon::MONITOR, crate::prefs::Appearance::Light),
                    crate::prefs::Appearance::Light => (icon::SUN, crate::prefs::Appearance::Dark),
                    crate::prefs::Appearance::Dark => (icon::MOON, crate::prefs::Appearance::System),
                };
                let tip = format!("Appearance: {}. Click for {}.", current.label(), next.label().to_lowercase());
                if style::icon_button(ui, true, glyph, tip).clicked() {
                    self.prefs.set_appearance(next);
                    self.prefs.save();
                }
                if has_case {
                    let quiet = self.quiet();
                    let text = if quiet { format!("{} Quiet mode: ON", icon::EAR_SLASH) } else { format!("{} Quiet: off", icon::EAR) };
                    let btn = if quiet {
                        egui::Button::new(RichText::new(text).font(style::semibold(style::text::CONTROL)).color(c(p.on_accent)))
                            .fill(c(p.accent))
                            .stroke(egui::Stroke::new(style::tokens::STROKE_ITEM, c(p.accent_strong)))
                    } else {
                        egui::Button::new(RichText::new(text).color(c(p.text_muted)))
                            .fill(c(p.surface_alt))
                            .stroke(egui::Stroke::new(style::tokens::STROKE_HAIRLINE, c(p.border)))
                    };
                    if ui
                        .add(btn.corner_radius(egui::CornerRadius::same(14)))
                        .on_hover_text(format!("Quiet mode blocks every lookup and capture that contacts the target directly ({})", style::QUIET_SHORTCUT))
                        .clicked()
                    {
                        self.actions.push(Action::ToggleQuiet);
                    }
                    if let Some(proxy) = self.case().and_then(|c| c.settings.proxy_url.as_deref()) {
                        let is_tor = bananalyst_core::net::is_tor_proxy(proxy);
                        let badge = if is_tor { format!("{} Tor", icon::SHIELD_CHECK) } else { format!("{} Proxy", icon::GLOBE_HEMISPHERE_WEST) };
                        let tip = format!("Outbound proxy active for this case: {}\nClick to edit in Settings.", bananalyst_core::net::redact_proxy_url(proxy));
                        if style::tag(ui, &badge, p.text, p.control_on).on_hover_text(tip).clicked() {
                            self.actions.push(Action::Settings);
                        }
                    }
                }
                // The search field takes the space left in the middle.
                let palette_w = (ui.available_width() - style::tokens::SP3).clamp(44.0, 300.0);
                let search_text = if palette_w >= 200.0 {
                    format!("{} Search or command\u{2026}  {}", icon::MAGNIFYING_GLASS, style::cmd("K"))
                } else {
                    format!("{} {}", icon::MAGNIFYING_GLASS, style::cmd("K"))
                };
                let search = egui::Button::new(RichText::new(search_text).color(c(p.text_muted)))
                    .fill(c(p.bg))
                    .stroke(egui::Stroke::new(style::tokens::STROKE_HAIRLINE, c(p.border)))
                    .corner_radius(egui::CornerRadius::same(14))
                    .min_size(egui::vec2(palette_w, 27.0));
                if ui.add(search).on_hover_text(format!("Command palette: run any command or lookup by name ({})", style::cmd("K"))).clicked() {
                    self.actions.push(Action::ShowPalette);
                }
            });
        });
    }

    fn sidebar(&mut self, ui: &mut egui::Ui) {
        let p = self.pal;
        let Some(doc) = &self.doc else { return };
        let encrypted = doc.encrypted();
        let is_sample = doc.is_sample;
        let file = doc.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let case_name = doc.case.name.clone();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            // The case name, renamable in place.
            match &mut self.renaming {
                Some(buf) => {
                    let r = ui.add(egui::TextEdit::singleline(buf).font(style::headline()).desired_width(f32::INFINITY));
                    if !r.has_focus() && !r.lost_focus() {
                        r.request_focus();
                    }
                    ui.label(RichText::new("Type a name, then Enter").small().color(c(p.text_muted)));
                    if r.lost_focus() {
                        let name = buf.clone();
                        self.renaming = None;
                        // First: the click that ended it may have been on New Case.
                        self.actions.insert(0, Action::RenameCase(name));
                    }
                }
                None => {
                    let r = ui.add(egui::Label::new(RichText::new(&case_name).font(style::headline())).sense(egui::Sense::click())).on_hover_text("Click to rename");
                    if r.clicked() {
                        self.renaming = Some(case_name.clone());
                    }
                }
            }
            let lock = if is_sample {
                format!("{} Sample case", icon::SPARKLE)
            } else if encrypted {
                format!("{} Protected", icon::LOCK)
            } else {
                format!("{} Local file", icon::LOCK_OPEN)
            };
            ui.horizontal_wrapped(|ui| {
                if is_sample {
                    ui.label(RichText::new(format!("{lock} \u{2022} unsaved")).small().color(c(p.text_muted)));
                    if ui.link(RichText::new("Save a Copy\u{2026}").small()).on_hover_text("Save this sample case as a local .bcase file to keep edits").clicked() {
                        self.actions.push(Action::SaveCopy);
                    }
                } else {
                    ui.label(RichText::new(format!("{lock} \u{2022} {file}")).small().color(c(p.text_muted)));
                    if !encrypted && ui.link(RichText::new("Protect\u{2026}").small()).on_hover_text("Encrypt this case with your master passphrase").clicked() {
                        self.actions.push(Action::Protect);
                    }
                }
            });

            ui.add_space(style::tokens::SP2);
            // Items of each type in this case (rejected ones left out).
            let mut type_counts: std::collections::HashMap<EntityKind, usize> = std::collections::HashMap::new();
            if let Some(case) = self.case() {
                for e in case.entities.iter().filter(|e| e.review.status != bananalyst_core::model::ReviewStatus::Rejected) {
                    *type_counts.entry(e.kind).or_default() += 1;
                }
            }
            egui::CollapsingHeader::new(RichText::new("Types").font(style::semibold(style::text::SECTION)).color(c(p.text_muted))).id_salt("types_sidebar").default_open(true).show(ui, |ui| {
                ui.add(egui::TextEdit::singleline(&mut self.types_filter).hint_text(format!("{} Filter types", icon::FUNNEL)).desired_width(f32::INFINITY));
                ui.label(RichText::new("Drag a type onto the canvas.").small().color(c(p.text_muted)));
                let f = self.types_filter.trim().to_lowercase();
                for g in EntityKind::GROUPS {
                    let matches = |k: &EntityKind| f.is_empty() || k.label().to_lowercase().contains(&f) || k.description().to_lowercase().contains(&f);
                    let kinds: Vec<EntityKind> = EntityKind::ALL.iter().copied().filter(|k| k.group() == g && matches(k)).collect();
                    if kinds.is_empty() {
                        continue;
                    }
                    let (g_fg, _) = p.group_colours(g);
                    let in_group: usize = kinds.iter().map(|k| type_counts.get(k).copied().unwrap_or(0)).sum();
                    // Subgroups fold; a filter opens every group that matches.
                    let mut state = egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), ui.id().with(("type_group", g)), true);
                    if !f.is_empty() {
                        state.set_open(true);
                    }
                    state.show_header(ui, |ui| {
                        ui.spacing_mut().item_spacing.x = style::tokens::SP1;
                        let (r, painter) = ui.allocate_painter(egui::vec2(8.0, 12.0), egui::Sense::hover());
                        painter.circle_filled(r.rect.center(), 3.5, c(g_fg));
                        ui.label(RichText::new(g).font(style::semibold(style::text::FOOTNOTE)).color(c(p.text_muted)));
                        if in_group > 0 {
                            ui.label(RichText::new(in_group.to_string()).font(style::regular(style::text::FOOTNOTE)).color(c(p.text_muted)));
                        }
                    })
                    .body(|ui| {
                        for k in kinds {
                            let id = egui::Id::new(("type_drag", k));
                            let (k_fg, _) = p.kind_colours(k);
                            let n = type_counts.get(&k).copied().unwrap_or(0);
                            ui.dnd_drag_source(id, k, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(kind_icon(k)).color(c(k_fg)));
                                    ui.label(k.label());
                                    if n > 0 {
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            ui.label(RichText::new(n.to_string()).font(style::regular(style::text::FOOTNOTE)).color(c(p.text_muted)));
                                        });
                                    }
                                });
                            })
                            .response
                            .on_hover_text(format!("{}.\n{} in this case. Drag onto the canvas to add one.", k.description(), n));
                        }
                    });
                }
            });

            let Some(doc) = &self.doc else { return };
            let case = &doc.case;
            style::section(ui, &p, "Sources");
            let health = self.engine.net.health();
            for l in self.registry.all() {
                let s = l.spec();
                if !self.lookup_offered(s) || s.source.starts_with("tool:") || s.source.starts_with("plugin:") {
                    continue;
                }
                let h = health.iter().find(|(k, _)| *k == &s.source || k.starts_with(&format!("{}:", s.source))).map(|(_, h)| h.clone());
                let refusal = self.proxy_refusal(l.as_ref());
                let (text, color) = if case.settings.quiet_mode && s.contacts_target {
                    ("blocked (Quiet mode)".to_string(), p.text_muted)
                } else if refusal.is_some() {
                    ("blocked (proxy)".to_string(), p.text_muted)
                } else {
                    match h {
                        Some(SourceHealth::Ok) => ("ok".into(), p.text),
                        Some(SourceHealth::RateLimited) => ("rate-limited".into(), p.accent_strong),
                        Some(SourceHealth::Error(e)) => (format!("error: {e}"), p.risk),
                        None => ("ready".into(), p.text_muted),
                    }
                };
                ui.horizontal(|ui| {
                    ui.label(&s.name);
                    ui.label(RichText::new(text).color(c(color)));
                })
                .response
                .on_hover_text(refusal.as_deref().unwrap_or(&s.contact_note));
            }
            let enabled = self.tools.enabled_count();
            ui.horizontal(|ui| {
                ui.label(format!("{} Tools", icon::PUZZLE_PIECE));
                if ui.link(format!("{enabled} enabled")).on_hover_text("Open the Plugins screen").clicked() {
                    self.actions.push(Action::Plugins);
                }
            });
            for m in &self.plugin_messages {
                ui.label(RichText::new(m).small().color(c(p.text_muted)));
            }
        });
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        let p = self.pal;
        let pending = self.case().map(|c| c.pending_results()).unwrap_or(0);
        let running = self.engine.running();
        let mut acts = Vec::new();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = style::tokens::SP1;
            let Some(doc) = &self.doc else {
                ui.label(RichText::new("No case open").color(c(p.text_muted)));
                return;
            };
            let case = &doc.case;
            let muted = |t: String| RichText::new(t).color(c(p.text_muted));
            let dot = |ui: &mut egui::Ui| {
                ui.label(RichText::new("\u{00b7}").color(c(p.border_strong)));
            };
            if doc.external_conflict {
                if ui
                    .add(style::tool_button(RichText::new(format!("{} Changed on disk", icon::WARNING)).color(c(p.risk))))
                    .on_hover_text("This case file was modified outside Bananalyst. Click to reload, save a copy, or overwrite.")
                    .clicked()
                {
                    self.dialog = Some(crate::dialogs::Dialog::ExternalChange { path: doc.path.clone() });
                }
            } else if doc.is_sample {
                ui.label(muted("Sample case".into())).on_hover_text("Built-in fictional case. Use Case > Save a Copy to keep edits.");
            } else if let Some((_, error)) = &doc.save_failed {
                ui.label(RichText::new(format!("{} Not saved", icon::WARNING)).color(c(p.risk)))
                    .on_hover_text(format!("{}\n{error}\nBananalyst keeps trying. Case > Save a Copy\u{2026} saves it somewhere else.", doc.path.display()));
            } else {
                let saved = if doc.dirty { "Saving\u{2026}" } else { "Saved" };
                ui.label(muted(saved.into())).on_hover_text(doc.path.display().to_string());
            }
            dot(ui);
            // Quiet mode is a safety switch: always visible here.
            if case.settings.quiet_mode {
                let n = case.blocked_count();
                ui.label(RichText::new(format!("{} Quiet mode ON", icon::EAR_SLASH)).font(style::semibold(style::text::CONTROL)))
                    .on_hover_text(format!("{n} lookup{} blocked because they contact the target ({})", if n == 1 { "" } else { "s" }, style::QUIET_SHORTCUT));
            } else {
                ui.label(muted("Quiet off".into())).on_hover_text(format!("Lookups that contact the target are allowed ({} turns Quiet mode on)", style::QUIET_SHORTCUT));
            }
            dot(ui);
            match &doc.chain {
                Ok(()) => {
                    ui.label(muted(format!("Audit {} {}", icon::CHECK, case.audit.len())))
                        .on_hover_text(format!("Audit log: {} entries, hash chain verified.\nHead hash {}", case.audit.len(), case.audit.head_hash()));
                }
                Err(e) => {
                    ui.label(RichText::new(format!("{} Audit chain problem", icon::WARNING)).color(c(p.risk))).on_hover_text(e.to_string());
                }
            }
            dot(ui);
            let mode = case.settings.results_mode;
            let cur_limit = case.settings.results_per_lookup;
            let label = match mode {
                ResultsMode::Canvas => format!("Results {} canvas ({cur_limit})", icon::ARROW_RIGHT),
                ResultsMode::ReviewQueue => format!("Results {} queue ({cur_limit})", icon::ARROW_RIGHT),
            };
            ui.menu_button(RichText::new(label).color(c(p.text_muted)), |ui| {
                ui.label(RichText::new("New lookup results").strong());
                if ui.radio(mode == ResultsMode::Canvas, "Add to canvas (unreviewed, undoable)").clicked() {
                    acts.push(Action::SetResultsMode(ResultsMode::Canvas));
                    ui.close();
                }
                if ui.radio(mode == ResultsMode::ReviewQueue, "Send to Review Queue first").clicked() {
                    acts.push(Action::SetResultsMode(ResultsMode::ReviewQueue));
                    ui.close();
                }
                ui.separator();
                ui.label(RichText::new("Max results per lookup").small().weak());
                ui.horizontal_wrapped(|ui| {
                    for n in [10u32, 25, 50, 100, 250, 500, 1000, 5000] {
                        if ui.selectable_label(cur_limit == n, format!("{n}")).clicked() {
                            acts.push(Action::SetResultsLimit(n));
                            ui.close();
                        }
                    }
                });
            })
            .response
            .on_hover_text("Where new lookup results go, and how many per lookup");
            if let Some(b) = &self.busy {
                dot(ui);
                ui.spinner();
                ui.label(muted(b.clone()));
            }
            // The bottom panel's two tabs, always reachable.
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let open = self.prefs.show_queue;
                let log_label = if running > 0 { format!("{} Run log \u{00b7} {running} running", icon::TERMINAL) } else { format!("{} Run log", icon::TERMINAL) };
                if ui.selectable_label(open && self.bottom_tab == crate::app::BottomTab::RunLog, log_label).on_hover_text("Live output of lookups and command-line tools").clicked() {
                    acts.push(Action::BottomPanel(crate::app::BottomTab::RunLog));
                }
                if running > 0 {
                    ui.spinner();
                }
                let q = if pending > 0 { format!("{} Review Queue \u{00b7} {pending}", icon::TRAY) } else { format!("{} Review Queue", icon::TRAY) };
                if ui.selectable_label(open && self.bottom_tab == crate::app::BottomTab::Queue, q).on_hover_text(format!("Results waiting for your decision ({})", style::shift_cmd("R"))).clicked() {
                    acts.push(Action::BottomPanel(crate::app::BottomTab::Queue));
                }
            });
        });
        self.actions.extend(acts);
    }

    /// The bottom panel: Review Queue and Run log, side by side as tabs.
    fn bottom_panel(&mut self, ui: &mut egui::Ui) {
        let p = self.pal;
        let pending = self.case().map(|c| c.pending_results()).unwrap_or(0);
        ui.horizontal(|ui| {
            style::segmented_bar(ui, &p, |ui| {
                let q = if pending > 0 { format!("Review Queue \u{00b7} {pending}") } else { "Review Queue".to_string() };
                if style::segmented_tab(ui, &p, self.bottom_tab == crate::app::BottomTab::Queue, &q).clicked() {
                    self.bottom_tab = crate::app::BottomTab::Queue;
                }
                if style::segmented_tab(ui, &p, self.bottom_tab == crate::app::BottomTab::RunLog, "Run log").clicked() {
                    self.bottom_tab = crate::app::BottomTab::RunLog;
                }
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if style::icon_button(ui, true, icon::X, format!("Close the panel ({})", style::shift_cmd("R"))).clicked() {
                    self.prefs.show_queue = false;
                    self.prefs.save();
                }
                if self.bottom_tab == crate::app::BottomTab::RunLog {
                    let log = crate::plugins::run_log();
                    if ui.add(style::tool_button("Clear")).clicked() {
                        log.clear();
                    }
                    if ui.add(style::tool_button(format!("{} Export\u{2026}", icon::DOWNLOAD_SIMPLE))).on_hover_text("Save the run log as a text file").clicked() {
                        let name = format!("bananalyst-run-log-{}.log", chrono::Local::now().format("%Y%m%d-%H%M%S"));
                        if let Some(path) = rfd::FileDialog::new().set_file_name(&name).save_file() {
                            match std::fs::write(&path, log.lines().join("\n") + "\n") {
                                Ok(()) => self.toast(format!("Run log saved to {}", path.display()), crate::app::Tone::Info),
                                Err(e) => self.toast(format!("Could not save the run log: {e}"), crate::app::Tone::Problem),
                            }
                        }
                    }
                    if ui.add(style::tool_button(format!("{} Copy all", icon::COPY))).clicked() {
                        ui.ctx().copy_text(log.lines().join("\n"));
                        self.toast("Run log copied", crate::app::Tone::Info);
                    }
                }
            });
        });
        ui.add_space(style::tokens::SP1);
        match self.bottom_tab {
            crate::app::BottomTab::Queue => queue::show(self, ui),
            crate::app::BottomTab::RunLog => {
                let h = ui.available_height();
                crate::plugins::run_log_view(ui, h);
            }
        }
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        let p = self.pal;
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.14).max(24.0));
            style::logo(ui, 96.0);
            ui.add_space(style::tokens::SP2);
            ui.label(RichText::new("Bananalyst").font(style::bold(style::text::DISPLAY)).color(c(p.text)));
            ui.add_space(style::tokens::SP1);
            ui.label(RichText::new("Open-canvas link analysis. Every finding traceable to its source.").size(style::text::HEADLINE).color(c(p.text_muted)));
            ui.add_space(style::tokens::SP6);
            let w = 276.0;
            if ui
                .add_sized(
                    [w, 40.0],
                    egui::Button::new(RichText::new(format!("{}  New case", icon::PLUS)).font(style::semibold(style::text::BODY)).color(c(p.on_accent)))
                        .fill(c(p.accent))
                        .stroke(egui::Stroke::new(style::tokens::STROKE_HAIRLINE, c(p.accent_strong)))
                        .corner_radius(egui::CornerRadius::same(style::tokens::R_CARD)),
                )
                .on_hover_text(format!("One click: no passwords, no forms ({})", style::cmd("N")))
                .clicked()
            {
                self.actions.push(Action::NewCase);
            }
            ui.add_space(2.0);
            if ui
                .add_sized(
                    [w, 36.0],
                    egui::Button::new(RichText::new(format!("{}  Open a case file", icon::FOLDER_OPEN)).size(style::text::BODY))
                        .corner_radius(egui::CornerRadius::same(style::tokens::R_CARD)),
                )
                .on_hover_text(format!("Open an existing .bcase file ({})", style::cmd("O")))
                .clicked()
            {
                self.actions.push(Action::OpenCase);
            }
            ui.add_space(2.0);
            let sample_btn_id = ui.make_persistent_id("welcome_sample_menu");
            let sample_resp = ui
                .add_sized(
                    [w, 34.0],
                    style::tool_button(RichText::new(format!("{}  Explore a sample case  {}", icon::SPARKLE, icon::CARET_DOWN)).size(style::text::CONTROL).color(c(p.text_muted)))
                        .corner_radius(egui::CornerRadius::same(style::tokens::R_CARD)),
                )
                .on_hover_text("Open a built-in fictional investigation to try Bananalyst without touching real data");
            if sample_resp.clicked() {
                egui::Popup::toggle_id(ui.ctx(), sample_btn_id);
            }
            egui::Popup::menu(&sample_resp).id(sample_btn_id).show(|ui| {
                ui.set_min_width(w);
                for &(id, title, desc) in SAMPLE_CASES {
                    if ui.button(title).on_hover_text(desc).clicked() {
                        self.actions.push(Action::OpenSample(id));
                        ui.close();
                    }
                }
            });
            let recent = self.prefs.recent_opened(6);
            if !recent.is_empty() {
                ui.add_space(style::tokens::SP6);
                ui.label(RichText::new("Recent cases").font(style::semibold(style::text::SECTION)).color(c(p.text_muted)));
                ui.add_space(style::tokens::SP1);
                for path in recent {
                    let name = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                    if ui.add_sized([w, 28.0], style::tool_button(format!("{}  {name}", icon::FILE_TEXT))).on_hover_text(path.display().to_string()).clicked() {
                        self.actions.push(Action::OpenPath(path));
                    }
                }
            }
            ui.add_space(style::tokens::SP6);
            ui.label(RichText::new(format!("Paste anything onto the canvas with {}: emails, domains, wallets, or raw text.", style::cmd("V"))).color(c(p.text_muted)));
            ui.label(RichText::new("Cases are local files. Protect any case with a master passphrase from the Case menu.").small().color(c(p.text_muted)));
            ui.add_space(style::tokens::SP4);
            ui.label(
                RichText::new(format!(
                    "Version {} \u{00b7} Built by Risky Business Solutions \u{00b7} GNU AGPL-3.0-or-later",
                    env!("CARGO_PKG_VERSION")
                ))
                .font(style::regular(style::text::FOOTNOTE))
                .color(c(p.text_muted)),
            );
        });
    }

    fn toasts_ui(&mut self, ctx: &egui::Context) {
        self.toasts.retain(|(_, t, _)| t.elapsed() < Duration::from_secs(6));
        if self.toasts.is_empty() {
            return;
        }
        let p = self.pal;
        // Above an open dialog, which may be what the message is about.
        egui::Area::new(egui::Id::new("toasts")).order(egui::Order::Tooltip).anchor(egui::Align2::CENTER_BOTTOM, egui::vec2(0.0, -48.0)).show(ctx, |ui| {
            for (m, _, tone) in self.toasts.iter().rev().take(3) {
                let stroke = if *tone == Tone::Problem { c(p.risk) } else { c(p.border_strong) };
                egui::Frame::new()
                    .fill(c(p.surface))
                    .stroke(egui::Stroke::new(style::tokens::STROKE_ITEM, stroke))
                    .corner_radius(egui::CornerRadius::same(style::tokens::R_CARD))
                    .inner_margin(egui::Margin::symmetric(style::tokens::SP3 as i8, style::tokens::SP2 as i8))
                    .shadow(egui::Shadow { offset: [0, 2], blur: 10, spread: 0, color: egui::Color32::from_black_alpha(40) })
                    .show(ui, |ui| {
                        ui.set_max_width(640.0);
                        let prefix = if *tone == Tone::Problem { format!("{} ", icon::WARNING) } else { String::new() };
                        ui.label(RichText::new(format!("{prefix}{m}")).color(c(p.text)));
                    });
                ui.add_space(style::tokens::SP2);
            }
        });
        ctx.request_repaint_after(Duration::from_millis(500));
    }
}

impl eframe::App for App {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = root.ctx().clone();
        // Appearance: the chosen theme, or the system's (read each frame, so
        // switching the system to dark mode follows at once).
        let system_dark = ctx.system_theme().map(|t| t == egui::Theme::Dark);
        let dark = self.prefs.wants_dark(system_dark);
        if self.styled_dark != Some(dark) {
            self.pal = Palette::get(dark);
            style::apply(&ctx, &self.pal);
            self.styled_dark = Some(dark);
        }
        // Reduce motion: no egui animations (menus, collapsing sections).
        let anim = if self.prefs.reduce_motion { 0.0 } else { 1.0 / 12.0 };
        if (ctx.global_style().animation_time - anim).abs() > 1e-4 {
            ctx.global_style_mut(|s| s.animation_time = anim);
        }
        self.canvas.reduce_motion = self.prefs.reduce_motion;
        self.poll_background();
        self.maintain_doc_safeguards();
        self.tell_about_kept_copy();
        self.refresh_watch();
        self.shortcuts(&ctx);
        if self.pending_startup_update_check && self.frames >= 4 && self.busy.is_none() && self.dialog.is_none() {
            self.pending_startup_update_check = false;
            if !self.quiet() {
                self.start_update_check(false);
            }
        }
        self.record_window_bounds(&ctx, false);
        let p = self.pal;

        // ⌘+ / ⌘− zoom the canvas; the interface text size has its own keys
        // (⌥⌘+ / ⌥⌘−) and View menu items, and is remembered.
        ctx.options_mut(|o| o.zoom_with_keyboard = false);
        let want = self.prefs.text_size();
        if (ctx.zoom_factor() - want).abs() > 1e-3 {
            ctx.set_zoom_factor(want);
        }

        // The window title names the case, and says when a save is pending.
        let title = match &self.doc {
            Some(d) => format!("{}{} \u{2014} Bananalyst", d.case.name, if d.dirty || d.saving { " \u{2022} Edited" } else { "" }),
            None => "Bananalyst".to_string(),
        };
        if title != self.last_title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            self.last_title = title;
        }

        // A .bcase file dropped on the window opens it.
        let dropped: Vec<std::path::PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect());
        for path in dropped {
            if path.extension().map(|e| e.eq_ignore_ascii_case("bcase")).unwrap_or(false) {
                self.actions.push(Action::OpenPath(path));
            } else {
                self.toast(format!("Drop a .bcase case file to open it. To keep another file as evidence, use Capture ({}).", style::shift_cmd("C")), crate::app::Tone::Info);
            }
        }

        // Flat regions separated by egui's panel hairlines: window chrome on
        // the window background, content on the surface, no cards or shadows.
        let g = style::tokens::GUTTER;
        egui::Panel::top("toolbar").frame(style::region(p.bg, g, style::tokens::SP1 as i8)).show(root, |ui| {
            self.menu_bar(ui);
            ui.add_space(style::tokens::SP1);
            self.toolbar(ui);
            ui.add_space(style::tokens::SP1);
        });
        let show_cloud_exfil_banner = self.doc.as_ref().is_some_and(|d| !d.case.settings.local_models_only) && !self.cloud_exfil_banner_dismissed;
        if show_cloud_exfil_banner {
            egui::Panel::top("cloud_exfil_banner")
                .frame(
                    egui::Frame::new()
                        .fill(c(p.risk_bg))
                        .inner_margin(egui::Margin::symmetric(g, style::tokens::SP2 as i8)),
                )
                .show(root, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!("{} Confidential exfiltration risk:", icon::WARNING))
                                .font(style::semibold(style::text::CONTROL))
                                .color(c(p.risk)),
                        );
                        ui.label(
                            RichText::new(
                                "Local models only is off for this case. If AI is enabled with a cloud endpoint, case text and evidence excerpts may be sent outside this machine.",
                            )
                            .font(style::regular(style::text::FOOTNOTE))
                            .color(c(p.text)),
                        );
                        if ui.button("Lock to local models only").clicked() {
                            self.actions.push(Action::EnableLocalModelsOnly);
                        }
                        if ui.button("Dismiss").clicked() {
                            self.cloud_exfil_banner_dismissed = true;
                        }
                    });
                });
        }
        egui::Panel::bottom("status").frame(style::region(p.bg, g, style::tokens::SP1 as i8)).show(root, |ui| {
            ui.set_width(ui.available_width());
            self.status_bar(ui)
        });

        if self.doc.is_some() {
            if !self.prefs.hide_sidebar {
                egui::Panel::left("sidebar")
                    .resizable(true)
                    .default_size(250.0)
                    .size_range(190.0..=420.0)
                    .frame(style::region(p.bg, g, g))
                    .show(root, |ui| {
                        ui.set_min_size(ui.available_size());
                        self.sidebar(ui)
                    });
            }
            // With nothing selected, the Inspector tab has nothing to show: the
            // panel shrinks to a strip of tab buttons (Findings and the
            // Assistant stay one click away). Its own id keeps the full width.
            let nothing_to_inspect = self.selection.is_empty() && self.canvas.selected_group.is_none() && self.inspector_tab == crate::app::InspectorTab::Inspector;
            if self.prefs.hide_inspector {
                // Hidden: the toolbar button and the View menu bring it back.
            } else if nothing_to_inspect {
                egui::Panel::right("inspector_strip")
                    .resizable(false)
                    .exact_size(44.0)
                    .frame(style::region(p.bg, style::tokens::SP1 as i8, g))
                    .show(root, |ui| {
                        ui.vertical_centered(|ui| {
                            style::icon_button(ui, true, icon::INFO, "Inspector: select an item, link or piece of evidence to see its details");
                            if style::icon_button(ui, true, icon::LIGHTBULB, "Findings: questions, hypotheses and claims").clicked() {
                                self.inspector_tab = crate::app::InspectorTab::Findings;
                            }
                            if style::icon_button(ui, true, icon::SPARKLE, "Assistant").clicked() {
                                self.inspector_tab = crate::app::InspectorTab::Assistant;
                            }
                        });
                    });
            } else {
                egui::Panel::right("inspector")
                    .resizable(true)
                    .default_size(370.0)
                    .size_range(260.0..=620.0)
                    .frame(style::region(p.bg, g, g))
                    .show(root, |ui| {
                        ui.set_min_size(ui.available_size());
                        inspector::show(self, ui);
                    });
            }
        }

        egui::CentralPanel::default()
            .frame(style::region(p.surface, g, g))
            .show(root, |ui| {
                if self.doc.is_none() {
                    ui.set_min_size(ui.available_size());
                    self.welcome(ui);
                    return;
                }
                if self.prefs.show_queue {
                    egui::Panel::bottom("bottom_panel")
                        .resizable(true)
                        .default_size(260.0)
                        .size_range(120.0..=700.0)
                        .frame(egui::Frame::new().inner_margin(egui::Margin { left: 0, right: 0, top: g, bottom: 0 }))
                        .show(ui, |ui| {
                            ui.set_min_size(ui.available_size());
                            self.bottom_panel(ui);
                        });
                }
                ui.set_min_size(ui.available_size());
                match self.view {
                    View::Canvas => canvas::show(self, ui),
                    View::Table => table::show(self, ui),
                    View::Timeline => views::timeline(self, ui),
                    View::MoneyFlow => views::money_flow(self, ui),
                    View::Report => views::report(self, ui),
                }
            });

        if let Some(mut d) = self.dialog.take() {
            let keep = d.show(self, &ctx);
            if keep && self.dialog.is_none() {
                self.dialog = Some(d);
            }
        }
        if let Some(mut pstate) = self.palette.take() {
            if palette::show(self, &ctx, &mut pstate) {
                self.palette = Some(pstate);
            }
        }
        self.toasts_ui(&ctx);
        self.apply(&ctx);
        self.autosave();
        findings::end_frame(&ctx);

        if ctx.input(|i| i.viewport().close_requested()) {
            self.record_window_bounds(&ctx, true);
            if self.ready_to_quit() {
                self.release_current_lock();
            } else {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.request_repaint();
            }
        }
        if self.engine.running() > 0 || self.busy.is_some() || self.canvas.animating || !self.canvas.recent.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(33));
        } else if let Some(wait) = self.doc.as_ref().and_then(|d| d.autosave_in()) {
            ctx.request_repaint_after(wait + Duration::from_millis(20));
        }
        self.frames += 1;
        if let Some(path) = self.demo.screenshot.clone() {
            if self.frames >= 240 && self.frames.is_multiple_of(120) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
            }
            let shot = ctx.input(|i| {
                i.events.iter().chain(i.raw.events.iter()).find_map(|e| match e {
                    egui::Event::Screenshot { image, .. } => Some(image.clone()),
                    _ => None,
                })
            });
            if let Some(img) = shot {
                let _ = write_png(&path, &img);
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            ctx.request_repaint();
        }
    }

    fn on_exit(&mut self) {
        self.save_on_exit();
    }
}

fn write_png(path: &std::path::Path, img: &egui::ColorImage) -> Result<(), String> {
    let file = std::fs::File::create(path).map_err(|e| e.to_string())?;
    let mut enc = png::Encoder::new(std::io::BufWriter::new(file), img.size[0] as u32, img.size[1] as u32);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut w = enc.write_header().map_err(|e| e.to_string())?;
    let data: Vec<u8> = img.pixels.iter().flat_map(|p| p.to_array()).collect();
    w.write_image_data(&data).map_err(|e| e.to_string())
}
