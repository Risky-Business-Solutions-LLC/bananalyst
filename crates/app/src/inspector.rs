//! The Inspector: everything about whatever is selected. Provenance is
//! always shown. Collected content is only ever displayed as plain text.

use bananalyst_core::case::{Case, ItemRef};
use bananalyst_core::model::CanvasGroup;
use bananalyst_core::model::*;
use bananalyst_core::util::{rfc3339, sanitize_display, short_hash, shorten};
use eframe::egui::{self, RichText};
use egui_phosphor::regular as icon;

use crate::app::{Action, App, InspectorTab, TextBox, Typed};
use crate::style::{self, c};

const PREVIEW_BYTES: usize = 64 * 1024;

pub struct Out<'a> {
    pub acts: &'a mut Vec<Action>,
    pub typing: &'a mut std::collections::HashMap<TextBox, Typed>,
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let p = app.pal;
    style::segmented_bar(ui, &p, |ui| {
        for (tab, label) in [(InspectorTab::Inspector, "Inspector"), (InspectorTab::Findings, "Findings"), (InspectorTab::Assistant, "Assistant")] {
            if style::segmented_tab(ui, &p, app.inspector_tab == tab, label).clicked() {
                app.inspector_tab = tab;
            }
        }
    });
    ui.add_space(style::tokens::SP2);
    if app.inspector_tab == InspectorTab::Findings {
        crate::findings::show(app, ui);
        return;
    }
    if app.inspector_tab == InspectorTab::Assistant {
        let width = ui.available_width();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.set_max_width(width - 8.0);
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
            crate::assistant::show(app, ui);
        });
        return;
    }
    let mut acts = Vec::new();
    let mut typing = std::mem::take(&mut app.typing);
    body(app, &mut Out { acts: &mut acts, typing: &mut typing }, ui);
    app.actions.extend(acts);
    app.typing = typing;
}

fn body(app: &App, out: &mut Out, ui: &mut egui::Ui) {
    let p = app.pal;
    // Everything wraps to the panel's width, so long values never widen it
    // over the canvas.
    let width = ui.available_width();
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        ui.set_max_width(width - 8.0);
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
        let Some(doc) = &app.doc else { return };
        let case = &doc.case;
        if let Some(g) = app.canvas.selected_group.and_then(|g| case.groups.iter().find(|x| x.id == g)) {
            group(app, out, ui, case, g);
            return;
        }
        match app.selection.as_slice() {
            [] => {
                ui.label(RichText::new("Select something on the canvas, in the Table or a view to see its properties, provenance, evidence, links and lookups.").color(c(p.text_muted)));
                ui.add_space(style::tokens::SP2);
                ui.label(RichText::new(format!("Start by pasting anything onto the canvas with {}, or double-click empty space to type a value.", style::cmd("V"))).small().color(c(p.text_muted)));
            }
            [one] => match *one {
                ItemRef::Entity(id) => {
                    if let Some(e) = case.entity(id) {
                        entity(app, out, ui, case, e)
                    }
                }
                ItemRef::Relationship(id) => {
                    if let Some(r) = case.relationship(id) {
                        relationship(app, out, ui, case, r)
                    }
                }
                ItemRef::Evidence(id) => {
                    if let Some(ev) = case.evidence_item(id) {
                        evidence(app, out, ui, case, ev)
                    }
                }
                ItemRef::Claim(id) => {
                    if let Some(cl) = case.claims.iter().find(|c| c.id == id) {
                        claim(app, out, ui, case, cl)
                    }
                }
                ItemRef::Question(id) => {
                    if let Some(q) = case.questions.iter().find(|q| q.id == id) {
                        question(app, out, ui, case, q)
                    }
                }
                ItemRef::Hypothesis(id) => {
                    if let Some(h) = case.hypotheses.iter().find(|h| h.id == id) {
                        hypothesis(app, out, ui, case, h)
                    }
                }
            },
            many => multi(app, out, ui, case, many),
        }
    });
}

fn status_tags(ui: &mut egui::Ui, app: &App, status: ReviewStatus, ai: bool, watch: Option<&String>) {
    let p = app.pal;
    ui.horizontal_wrapped(|ui| {
        if let Some(w) = watch {
            style::tag(ui, &format!("{} Watch-list: {w}", icon::WARNING), p.risk, p.risk_bg);
        }
        if ai {
            style::tag(ui, "AI-generated", p.ai, p.ai_bg);
        }
        match status {
            ReviewStatus::Unreviewed => {
                style::tag(ui, "Unreviewed", p.unreviewed, p.unreviewed_bg);
            }
            ReviewStatus::Confirmed => {
                style::tag(ui, "Confirmed", p.text, p.surface_alt);
            }
            ReviewStatus::Rejected => {
                style::tag(ui, "Rejected", p.text_muted, p.surface_alt);
            }
            ReviewStatus::SecondReviewConfirmed => {
                style::tag(ui, "Confirmed by a second reviewer", p.text, p.surface_alt);
            }
        }
    });
}

fn review_controls(app: &App, out: &mut Out, ui: &mut egui::Ui, item: ItemRef, review: &Review) {
    let p = app.pal;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if !review.status.is_confirmed()
            && ui
                .add(style::primary_button(&p, format!("{} Confirm", icon::CHECK)))
                .on_hover_text("I have checked this against its evidence")
                .clicked()
        {
            out.acts.push(Action::Review(vec![item], ReviewStatus::Confirmed));
        }
        if review.status != ReviewStatus::Rejected
            && ui.add(style::tool_button(format!("{} Reject", icon::X))).on_hover_text("This is wrong or irrelevant").clicked()
        {
            out.acts.push(Action::Review(vec![item], ReviewStatus::Rejected));
        }
        if review.status != ReviewStatus::Unreviewed && ui.add(style::tool_button("Mark unreviewed")).clicked() {
            out.acts.push(Action::Review(vec![item], ReviewStatus::Unreviewed));
        }
    });
    if review.status == ReviewStatus::Confirmed {
        let open_id = egui::Id::new(("second_rev_open", item));
        let name_id = egui::Id::new(("second_rev_name", item));
        let mut open = ui.ctx().data(|d| d.get_temp::<bool>(open_id)).unwrap_or(false);
        if !open {
            if ui
                .link(RichText::new(format!("{} Add second-reviewer confirmation\u{2026}", icon::CHECKS)).small())
                .on_hover_text("Record independent verification by a second analyst")
                .clicked()
            {
                open = true;
            }
        } else {
            let mut reviewer = ui.ctx().data(|d| d.get_temp::<String>(name_id)).unwrap_or_default();
            let first = review.by.as_deref().unwrap_or("").trim();
            let trimmed = reviewer.trim().to_string();
            let same_person = !trimmed.is_empty() && trimmed.eq_ignore_ascii_case(first);
            let valid = !trimmed.is_empty() && !same_person;
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut reviewer).hint_text("Second reviewer name").desired_width(160.0));
                if ui.add_enabled(valid, egui::Button::new("Confirm")).clicked() {
                    out.acts.push(Action::SecondReview(item, trimmed));
                    reviewer.clear();
                    open = false;
                }
                if ui.small_button("Cancel").clicked() {
                    open = false;
                }
            });
            if same_person {
                ui.label(RichText::new("Must differ from the first reviewer.").small().color(c(p.risk)));
            }
            ui.ctx().data_mut(|d| d.insert_temp(name_id, reviewer));
        }
        ui.ctx().data_mut(|d| d.insert_temp(open_id, open));
    }
    if let (Some(first), Some(at)) = (&review.first_by, &review.first_at) {
        ui.label(RichText::new(format!("First confirmed by {} on {}", first, rfc3339(at)[..16].replace('T', " "))).small().color(c(p.text_muted)));
    }
    if let (Some(by), Some(at)) = (&review.by, &review.at) {
        ui.label(RichText::new(format!("{} by {} on {}", review.status.label(), by, rfc3339(at)[..16].replace('T', " "))).small().color(c(p.text_muted)));
    }
}

/// The grade, who set it, and any suggestion from the source (shown as
/// unconfirmed until an analyst sets a grade).
#[allow(clippy::too_many_arguments)]
fn grade_block(app: &App, out: &mut Out, ui: &mut egui::Ui, item: ItemRef, g: Grading, suggested: Option<Grading>, by: Option<&String>, at: Option<&chrono::DateTime<chrono::Utc>>) {
    let p = app.pal;
    match (by, at) {
        (Some(by), Some(at)) => {
            ui.label(g.describe());
            ui.label(RichText::new(format!("Set by {} on {}", by, rfc3339(at)[..16].replace('T', " "))).small().color(c(p.text_muted)));
        }
        _ => {
            ui.label(format!("{} \u{2014} not graded yet", g.code()));
            if let Some(s) = suggested {
                ui.horizontal_wrapped(|ui| {
                    style::tag(ui, &format!("Suggested by the source: {} (unconfirmed)", s.code()), p.text_muted, p.surface_alt)
                        .on_hover_text(s.describe());
                    if ui.small_button("Use suggested grade").on_hover_text("Set this grade; your name is recorded in the audit log").clicked() {
                        out.acts.push(Action::AcceptSuggestedGrade(item));
                    }
                });
            }
        }
    }
    grading_controls(app, out, ui, item, g);
}

fn grading_controls(_app: &App, out: &mut Out, ui: &mut egui::Ui, item: ItemRef, g: Grading) {
    let mut new = g;
    ui.horizontal_wrapped(|ui| {
        ui.label("Source");
        egui::ComboBox::from_id_salt(("rel", item)).selected_text(format!("{} {}", new.reliability.letter(), new.reliability.label())).width(200.0).show_ui(ui, |ui| {
            for r in Reliability::ALL {
                ui.selectable_value(&mut new.reliability, r, format!("{} \u{2014} {}", r.letter(), r.label()));
            }
        });
    });
    ui.horizontal_wrapped(|ui| {
        ui.label("Info  ");
        egui::ComboBox::from_id_salt(("cred", item)).selected_text(format!("{} {}", new.credibility.digit(), new.credibility.label())).width(200.0).show_ui(ui, |ui| {
            for cr in Credibility::ALL {
                ui.selectable_value(&mut new.credibility, cr, format!("{} \u{2014} {}", cr.digit(), cr.label()));
            }
        });
    });
    if new != g {
        out.acts.push(Action::Grade(item, new));
    }
}

/// A box for a text of the case. What is typed goes into the case when the
/// analyst leaves the box (`App::store_typing`).
fn text_box(app: &App, out: &mut Out, ui: &mut egui::Ui, which: TextBox, current: &str, edit: impl for<'t> FnOnce(&'t mut String) -> egui::TextEdit<'t>) {
    let mut typed = out.typing.remove(&which).unwrap_or_else(|| Typed { text: current.to_string(), frame: 0 });
    // With an id of its own the box keeps the cursor when something above it changes.
    if ui.add(edit(&mut typed.text).id(egui::Id::new(which))).has_focus() {
        typed.frame = app.frames;
    }
    if typed.text != current {
        out.typing.insert(which, typed);
    }
}

fn notes_editor(app: &App, out: &mut Out, ui: &mut egui::Ui, item: ItemRef, current: &str) {
    style::section(ui, &app.pal, "Analyst notes");
    text_box(app, out, ui, TextBox::Notes(item), current, |text| {
        egui::TextEdit::multiline(text).desired_rows(3).desired_width(f32::INFINITY).hint_text("Your notes (saved when you leave the box)")
    });
}

fn provenance_block(app: &App, out: &mut Out, ui: &mut egui::Ui, case: &Case, provs: &[Provenance]) {
    let p = app.pal;
    style::section(ui, &p, &format!("Provenance ({})", provs.len()));
    for pr in provs {
        egui::Frame::new()
            .fill(c(p.bg))
            .stroke(egui::Stroke::new(style::tokens::STROKE_HAIRLINE, c(p.border)))
            .corner_radius(egui::CornerRadius::same(style::tokens::R_CONTROL))
            .inner_margin(egui::Margin::same(style::tokens::SP2 as i8))
            .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let from = match &pr.method {
                Method::Lookup { lookup_id, lookup_version, inputs, .. } => format!("From: {lookup_id} lookup v{lookup_version} on {}", inputs.join(", ")),
                Method::Plugin { plugin_id, plugin_version, inputs, .. } => format!("From: plugin {plugin_id} v{plugin_version} on {}", inputs.join(", ")),
                Method::Human { analyst } => format!("Entered by {analyst}"),
                Method::Extraction { extractor, .. } => format!("From: {extractor} (offline)"),
                Method::Ai { provider, model, .. } => format!("AI-generated by {provider} / {model}"),
                Method::Import { file_name, .. } => format!("Imported from {file_name}"),
            };
            ui.label(from);
            ui.label(format!("Run: {} by {}", rfc3339(&pr.obtained_at)[..19].replace('T', " "), pr.obtained_by));
            if let Some(h) = &pr.raw_sha256 {
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!("SHA-256: {}", short_hash(h)));
                    if ui.small_button("Copy").on_hover_text(h).clicked() {
                        out.acts.push(Action::Copy(h.clone()));
                    }
                });
            }
            if pr.contacted_target() {
                ui.label(RichText::new("Contacted the target directly").color(c(p.text_muted)));
            }
            if let Method::Extraction { quote, .. } = &pr.method {
                ui.label(RichText::new(format!("\u{201c}{}\u{201d}", shorten(&sanitize_display(quote), 200))).small().color(c(p.text_muted)));
            }
            if let Method::Ai { citations, .. } = &pr.method {
                for ci in citations {
                    if let Some(q) = &ci.quote {
                        ui.label(RichText::new(format!("Cites: \u{201c}{}\u{201d}", shorten(q, 200))).small().color(c(p.ai)));
                    }
                }
            }
            for evid in &pr.evidence_ids {
                if let Some(ev) = case.evidence_item(*evid) {
                    if ui.link(format!("{} {}", icon::FILE_TEXT, shorten(&ev.title, 60))).clicked() {
                        out.acts.push(Action::Select(ItemRef::Evidence(ev.id), false));
                    }
                }
            }
        });
        ui.add_space(style::tokens::SP1);
    }
}

fn evidence_list(app: &App, out: &mut Out, ui: &mut egui::Ui, case: &Case, ids: &[Id]) {
    let p = app.pal;
    style::section(ui, &p, &format!("Evidence ({})", ids.len()));
    if ids.is_empty() {
        ui.label(RichText::new("No evidence attached. Capture the source to make this traceable.").small().color(c(p.text_muted)));
    }
    for id in ids {
        if let Some(ev) = case.evidence_item(*id) {
            let stamp = if ev.timestamp.is_some() { ", time-stamped" } else { "" };
            if ui.link(format!("{} ({}{stamp})", shorten(&ev.title, 54), ev.kind.label())).on_hover_text(format!("SHA-256 {}", ev.sha256)).clicked() {
                out.acts.push(Action::Select(ItemRef::Evidence(ev.id), false));
            }
        }
    }
}

fn lookups_block(app: &App, out: &mut Out, ui: &mut egui::Ui, items: &[ItemRef], _kinds: &[EntityKind]) {
    let p = app.pal;
    style::section(ui, &p, "Lookups");
    let Some(case) = app.case() else { return };
    let infos = app.lookup_infos();
    crate::canvas::lookup_list(case, ui, items, app.quiet(), out.acts, &p, &infos, false);
}

fn group(app: &App, out: &mut Out, ui: &mut egui::Ui, case: &Case, g: &CanvasGroup) {
    let p = app.pal;
    ui.label(RichText::new(format!("{} {}", icon::STACK, g.label)).font(style::headline()));
    ui.label(RichText::new(format!("A group of {} {}. Double-click it on the canvas to open it.", g.members.len(), g.kind.plural().to_lowercase())).color(c(p.text_muted)));
    ui.horizontal_wrapped(|ui| {
        if ui.button(if g.open { "Close group" } else { "Open group" }).clicked() {
            out.acts.push(Action::GroupOpen(g.id, !g.open));
        }
        if ui.button("Ungroup").on_hover_text("Put the members back on the canvas").clicked() {
            out.acts.push(Action::Ungroup(g.id));
        }
    });
    let items: Vec<ItemRef> = g.members.iter().map(|m| ItemRef::Entity(*m)).collect();
    lookups_block(app, out, ui, &items, &[g.kind]);
    style::section(ui, &p, "Members");
    for m in g.members.iter().take(80).filter_map(|m| case.entity(*m)) {
        if ui.link(shorten(&m.label, 60)).clicked() {
            out.acts.push(Action::Select(ItemRef::Entity(m.id), false));
        }
    }
    if g.members.len() > 80 {
        ui.label(format!("\u{2026} and {} more", g.members.len() - 80));
    }
}

fn entity(app: &App, out: &mut Out, ui: &mut egui::Ui, case: &Case, e: &Entity) {
    let p = app.pal;
    let item = ItemRef::Entity(e.id);
    ui.label(RichText::new(sanitize_display(&e.label)).font(style::headline()));
    if e.label != e.value {
        ui.horizontal(|ui| {
            ui.add(egui::Label::new(RichText::new(shorten(&e.value, 36)).font(style::mono(style::text::FOOTNOTE)).color(c(p.text_muted))).truncate())
                .on_hover_text(&e.value);
            if style::icon_button(ui, true, icon::COPY, "Copy raw value").clicked() {
                out.acts.push(Action::Copy(e.value.clone()));
            }
        });
    }
    if e.kind == EntityKind::PaymentCard {
        // The investigation uses the full number; reports can show this.
        let brand = bananalyst_core::extract::card_brand(&e.value).unwrap_or("Unknown network");
        ui.label(
            RichText::new(format!("{brand} \u{00b7} in reports: {}", bananalyst_core::extract::mask_card(&e.value)))
                .font(style::mono(style::text::FOOTNOTE))
                .color(c(p.text_muted)),
        )
        .on_hover_text("Reports and STIX, GraphML and CSV exports show only the first 6 and last 4 digits while Mask card numbers is on (Report view, Export).");
    }
    ui.add_space(2.0);
    ui.horizontal_wrapped(|ui| {
        let kind = e.kind;
        let guessed = e.property(bananalyst_core::canvas::GUESSED_TYPE).is_some();
        let text = format!("{}{} {}", kind.label(), if guessed { " (guessed)" } else { "" }, icon::CARET_DOWN);
        let job = style::kind_label_job(&p, kind, &text, style::text::CONTROL);
        ui.menu_button(job, |ui| crate::canvas::kind_menu(ui, &p, kind, |k| out.acts.push(Action::ChangeKind(e.id, k))))
            .response
            .on_hover_text("Change the type");
        let mark = if e.bookmark { format!("{} Bookmarked", icon::BOOKMARK_SIMPLE) } else { format!("{} Bookmark", icon::BOOKMARK_SIMPLE) };
        if ui.selectable_label(e.bookmark, mark).on_hover_text("Flag this item").clicked() {
            out.acts.push(Action::Bookmark(vec![e.id], !e.bookmark));
        }
    });
    ui.add_space(2.0);
    let watch = app.watch.get(&(e.kind, e.value.clone())).cloned();
    status_tags(ui, app, e.review.status, e.ai_generated(), watch.as_ref());
    ui.add_space(2.0);
    review_controls(app, out, ui, item, &e.review);

    style::section(ui, &p, "Properties");
    if e.properties.is_empty() {
        ui.label(RichText::new("None yet.").small().color(c(p.text_muted)));
    }
    egui::Grid::new(("props", e.id)).num_columns(2).spacing([10.0, 4.0]).show(ui, |ui| {
        for prop in &e.properties {
            ui.add(egui::Label::new(RichText::new(&prop.key).color(c(p.text_muted))).extend());
            ui.label(shorten(&sanitize_display(&prop.value), 120)).on_hover_text(match prop.from.and_then(|pid| e.provenance.iter().find(|pr| pr.id == pid)) {
                Some(pr) => format!("Set by: {}", pr.describe()),
                None => "Entered by hand".into(),
            });
            ui.end_row();
        }
    });

    style::section(ui, &p, "Grade (source reliability / information credibility)");
    grade_block(app, out, ui, item, e.grading, e.suggested_grading, e.graded_by.as_ref(), e.graded_at.as_ref());

    provenance_block(app, out, ui, case, &e.provenance);
    let evs = case.evidence_for(item);
    let related_only: Vec<Id> = case
        .related_evidence_for(item)
        .into_iter()
        .filter(|id| !evs.contains(id))
        .collect();
    if !evs.is_empty() || related_only.is_empty() {
        evidence_list(app, out, ui, case, &evs);
    }
    if !related_only.is_empty() {
        style::section(ui, &p, &format!("Evidence from lookups & links ({})", related_only.len()));
        for id in &related_only {
            if let Some(ev) = case.evidence_item(*id) {
                let stamp = if ev.timestamp.is_some() { ", time-stamped" } else { "" };
                if ui
                    .link(format!("{} ({}{stamp})", shorten(&ev.title, 54), ev.kind.label()))
                    .on_hover_text(format!("SHA-256 {}", ev.sha256))
                    .clicked()
                {
                    out.acts.push(Action::Select(ItemRef::Evidence(ev.id), false));
                }
            }
        }
    }

    let supports: Vec<&Claim> = case.claims.iter().filter(|c| c.entity_ids.contains(&e.id)).collect();
    style::section(ui, &p, "Supports");
    if supports.is_empty() {
        ui.label(RichText::new("Not cited by any claim yet.").small().color(c(p.text_muted)));
    }
    for cl in supports {
        let hyp = cl.links.first().and_then(|l| case.hypotheses.iter().find(|h| h.id == l.hypothesis_id)).map(|h| h.text.clone()).unwrap_or_default();
        if ui.link(format!("{} \u{2014} {}", shorten(&cl.text, 60), if hyp.is_empty() { cl.confidence.phrase().to_string() } else { hyp })).clicked() {
            out.acts.push(Action::Select(ItemRef::Claim(cl.id), false));
        }
    }
    if ui.button(format!("{} Make a claim from this", icon::SPARKLE)).on_hover_text("Write a claim that cites this item's evidence").clicked() {
        out.acts.push(Action::NewClaim(vec![item]));
    }

    let links: Vec<&Relationship> = case.relationships_of(e.id).collect();
    style::section(ui, &p, &format!("Links ({})", links.len()));
    // Incoming and Outgoing, each grouped by link type with a count.
    const PER_TYPE: usize = 25;
    let mut shown_all = true;
    for (incoming, title, arrow) in [(true, "Incoming", icon::ARROW_LEFT), (false, "Outgoing", icon::ARROW_RIGHT)] {
        let dir: Vec<&&Relationship> = links.iter().filter(|r| if incoming { r.to == e.id && r.from != e.id } else { r.from == e.id }).collect();
        if dir.is_empty() {
            continue;
        }
        let mut by_kind: Vec<(String, Vec<&&Relationship>)> = Vec::new();
        for r in dir.iter().copied() {
            let k = rel::label(&r.kind);
            match by_kind.iter_mut().find(|(kk, _)| *kk == k) {
                Some((_, v)) => v.push(r),
                None => by_kind.push((k, vec![r])),
            }
        }
        by_kind.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
        egui::CollapsingHeader::new(RichText::new(format!("{title} ({})", dir.len())).font(style::semibold(style::text::FOOTNOTE)))
            .id_salt(("links", incoming, e.id))
            .default_open(dir.len() <= 40)
            .show(ui, |ui| {
                for (kind, rs) in &by_kind {
                    ui.label(RichText::new(format!("{kind} \u{00d7}{}", rs.len())).font(style::regular(style::text::FOOTNOTE)).color(c(p.text_muted)));
                    for r in rs.iter().take(PER_TYPE) {
                        let other = if incoming { r.from } else { r.to };
                        let name = case.entity(other).map(|o| o.label.clone()).unwrap_or_default();
                        let amount = r.amount.as_ref().map(|a| format!(" ({} {})", a.value, a.asset)).unwrap_or_default();
                        ui.horizontal_wrapped(|ui| {
                            if ui.link(format!("{arrow} {}{amount}", shorten(&name, 40))).clicked() {
                                out.acts.push(Action::Select(ItemRef::Entity(other), false));
                            }
                            if ui.small_button("Details").on_hover_text("Inspect this link").clicked() {
                                out.acts.push(Action::Select(ItemRef::Relationship(r.id), false));
                            }
                        });
                    }
                    if rs.len() > PER_TYPE {
                        shown_all = false;
                        ui.label(RichText::new(format!("\u{2026} and {} more", rs.len() - PER_TYPE)).color(c(p.text_muted)));
                    }
                }
            });
    }
    if !shown_all && ui.button(format!("{} Show all in Table", icon::TABLE)).on_hover_text("Every link of this item, in the Table's Relationships tab").clicked() {
        out.acts.push(Action::ShowLinksInTable(e.label.clone()));
    }
    lookups_block(app, out, ui, &[item], &[e.kind]);
    notes_editor(app, out, ui, item, &e.notes);
    ui.add_space(style::tokens::SP3);
    ui.label(RichText::new("Whatever is selected; provenance is always shown.").small().color(c(p.text_muted)));
}

fn relationship(app: &App, out: &mut Out, ui: &mut egui::Ui, case: &Case, r: &Relationship) {
    let p = app.pal;
    let item = ItemRef::Relationship(r.id);
    let from = case.entity(r.from).map(|e| e.label.clone()).unwrap_or_default();
    let to = case.entity(r.to).map(|e| e.label.clone()).unwrap_or_default();
    ui.label(RichText::new(format!("{} {} {}", shorten(&from, 30), icon::ARROW_RIGHT, shorten(&to, 30))).font(style::headline()));
    ui.label(RichText::new(rel::label(&r.kind)).color(c(p.text_muted)));
    status_tags(ui, app, r.review.status, r.ai_generated(), None);
    review_controls(app, out, ui, item, &r.review);
    ui.horizontal_wrapped(|ui| {
        if ui.link(format!("From: {}", shorten(&from, 40))).clicked() {
            out.acts.push(Action::Select(ItemRef::Entity(r.from), false));
        }
    });
    ui.horizontal_wrapped(|ui| {
        if ui.link(format!("To: {}", shorten(&to, 40))).clicked() {
            out.acts.push(Action::Select(ItemRef::Entity(r.to), false));
        }
    });
    ui.horizontal_wrapped(|ui| {
        ui.label("Label");
        text_box(app, out, ui, TextBox::LinkLabel(r.id), &rel::label(&r.kind), |text| egui::TextEdit::singleline(text).desired_width(220.0));
    });
    ui.horizontal_wrapped(|ui| {
        ui.label("Weight");
        let mut w = r.weight.unwrap_or(0.0);
        let resp = ui.add(egui::DragValue::new(&mut w).range(0.0..=10.0).speed(0.1));
        if resp.drag_stopped() || (resp.changed() && !resp.dragged()) {
            out.acts.push(Action::Weight(r.id, if w == 0.0 { None } else { Some(w) }));
        }
        ui.label(RichText::new("thicker line on the canvas").small().color(c(p.text_muted)));
    });
    if let Some(a) = &r.amount {
        ui.label(format!("Amount: {} {}", a.value, a.asset));
    }
    if let Some(t) = &r.occurred_at {
        ui.label(format!("When: {}", rfc3339(t)[..19].replace('T', " ")));
    }
    if !r.properties.is_empty() {
        style::section(ui, &p, "Properties");
        for prop in &r.properties {
            ui.label(format!("{}: {}", prop.key, shorten(&sanitize_display(&prop.value), 100)));
        }
    }
    style::section(ui, &p, "Grade");
    grade_block(app, out, ui, item, r.grading, r.suggested_grading, r.graded_by.as_ref(), r.graded_at.as_ref());
    provenance_block(app, out, ui, case, &r.provenance);
    let evs = case.evidence_for(item);
    evidence_list(app, out, ui, case, &evs);
    ui.add_space(style::tokens::SP1);
    if ui
        .button(format!("{} Make a claim from this", icon::SPARKLE))
        .on_hover_text("Write a claim citing this link and its evidence")
        .clicked()
    {
        out.acts.push(Action::NewClaim(vec![item]));
    }
    notes_editor(app, out, ui, item, &r.notes);
}

fn evidence(app: &App, out: &mut Out, ui: &mut egui::Ui, case: &Case, ev: &Evidence) {
    let p = app.pal;
    let item = ItemRef::Evidence(ev.id);
    ui.label(RichText::new(shorten(&sanitize_display(&ev.title), 80)).font(style::headline()));
    ui.label(RichText::new(ev.kind.label()).color(c(p.text_muted)));
    style::section(ui, &p, "Integrity");
    ui.horizontal_wrapped(|ui| {
        ui.label("SHA-256");
        if ui.small_button("Copy").clicked() {
            out.acts.push(Action::Copy(ev.sha256.clone()));
        }
    });
    ui.label(RichText::new(&ev.sha256).font(style::mono(style::text::FOOTNOTE)));
    if let Some(cid) = bananalyst_core::cid::cid_v1_from_sha256_hex(&ev.sha256) {
        ui.horizontal_wrapped(|ui| {
            ui.label("CIDv1 (IPFS)");
            if ui.small_button("Copy").on_hover_text("Copy IPFS CIDv1 content identifier").clicked() {
                out.acts.push(Action::Copy(cid.clone()));
            }
        });
        ui.label(RichText::new(&cid).font(style::mono(style::text::FOOTNOTE)));
    }
    ui.label(format!("Size: {}", crate::table::human_size(ev.size)));
    ui.label(format!("Retrieved: {}", rfc3339(&ev.retrieved_at)));
    if ev.from_cache {
        ui.label(RichText::new("Served from this case's lookup cache (first retrieved at the time above).").small().color(c(p.text_muted)));
    }
    match &ev.timestamp {
        Some(t) => {
            ui.label(format!("{} RFC 3161 time-stamp token from {}", icon::SHIELD_CHECK, t.tsa_url));
            ui.label(format!("Time-stamp time: {}", t.gen_time.as_deref().unwrap_or("?")));
            if let Some(s) = &t.serial_hex {
                ui.label(format!("Token serial: {s}"));
            }
            ui.label(
                RichText::new("Digest and nonce checked; verify TSA signature with openssl ts -verify.")
                    .small()
                    .color(c(p.text_muted)),
            );
        }
        None => {
            if case.settings.tsa_url.is_some() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Not yet time-stamped.").small().color(c(p.text_muted)));
                    if ui.small_button(format!("{} Request time-stamp", icon::SHIELD_CHECK)).on_hover_text("Send only the SHA-256 hash to your configured RFC 3161 server").clicked() {
                        out.acts.push(Action::TimestampEvidence(ev.id));
                    }
                });
            } else {
                ui.label(RichText::new("No RFC 3161 time-stamp (configure a time-stamp server in Settings).").small().color(c(p.text_muted)));
            }
        }
    }
    match &ev.c2pa {
        Some(info) => {
            style::section(ui, &p, "Content Credentials (C2PA)");
            ui.horizontal_wrapped(|ui| {
                let (label, fg, bg) = match info.validation_status.as_str() {
                    "invalid" => (format!("{} C2PA invalid", icon::WARNING), p.risk, p.risk_bg),
                    "trusted" => (format!("{} C2PA trusted", icon::SHIELD_CHECK), p.text, p.surface_alt),
                    "untrusted_signer" => ("C2PA intact (signer unverified)".into(), p.text_muted, p.surface_alt),
                    _ => ("C2PA present".into(), p.text_muted, p.surface_alt),
                };
                style::tag(ui, &label, fg, bg);
                if info.ai_generated {
                    style::tag(ui, "AI-generated media", p.ai, p.ai_bg);
                }
            });
            ui.label(format!("Generator: {}", sanitize_display(&info.claim_generator)));
            if let Some(signer) = &info.signer {
                if info.validation_status == "trusted" {
                    ui.label(format!("Signer: {}", sanitize_display(signer)));
                } else {
                    ui.label(format!("Self-declared signer: {}", sanitize_display(signer)));
                    ui.label(
                        RichText::new("Signer certificate has not been verified against an official C2PA trust list.")
                            .small()
                            .color(c(p.text_muted)),
                    );
                }
            }
            if let Some(at) = &info.signed_at {
                ui.label(format!("Signed: {}", sanitize_display(at)));
            }
            if !info.actions.is_empty() {
                ui.label(format!("Actions: {}", info.actions.join(", ")));
            }
            if let Some(dst) = &info.digital_source_type {
                ui.label(format!("Source type: {}", sanitize_display(dst)));
            }
            if info.ingredients_count > 0 {
                ui.label(format!("Ingredients: {}", info.ingredients_count));
            }
            for note in &info.validation_notes {
                ui.label(RichText::new(sanitize_display(note)).small().color(c(p.text_muted)));
            }
        }
        None => {
            let can_c2pa = case
                .blobs
                .get(&ev.sha256)
                .map(|b| bananalyst_core::c2pa_check::is_supported(b, ev.media_type.as_deref()))
                .unwrap_or(false);
            if can_c2pa {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("No C2PA Content Credentials found.").small().color(c(p.text_muted)));
                    if ui.small_button("Check C2PA").on_hover_text("Inspect this file for embedded C2PA Content Credentials").clicked() {
                        out.acts.push(Action::InspectC2pa(ev.id));
                    }
                });
            }
        }
    }
    if let Some(u) = &ev.url {
        style::section(ui, &p, "Source address");
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(shorten(&sanitize_display(u), 90)).font(style::mono(style::text::FOOTNOTE)));
            if ui.small_button("Copy").clicked() {
                out.acts.push(Action::Copy(u.clone()));
            }
        });
        if let Some(f) = ev.final_url.as_ref().filter(|f| *f != u) {
            ui.label(format!("Final address after redirects: {}", shorten(&sanitize_display(f), 90)));
        }
    }
    if let Some(s) = ev.http_status {
        ui.label(format!("HTTP status: {s}"));
    }
    if let Some(mt) = &ev.media_type {
        ui.label(format!("Media type: {}", sanitize_display(mt)));
    }
    if !ev.http_headers.is_empty() {
        egui::CollapsingHeader::new(format!("HTTP headers ({})", ev.http_headers.len())).id_salt(("hdr", ev.id)).show(ui, |ui| {
            for (k, v) in &ev.http_headers {
                ui.label(RichText::new(format!("{k}: {}", shorten(&sanitize_display(v), 200))).font(style::mono(style::text::FOOTNOTE)));
            }
        });
    }
    if let Some(src) = ev.source_id.and_then(|s| case.source(s)) {
        ui.label(format!("Source: {}", src.name));
    }
    style::section(ui, &p, "Grade");
    grade_block(app, out, ui, item, ev.grading, ev.suggested_grading, ev.graded_by.as_ref(), ev.graded_at.as_ref());
    provenance_block(app, out, ui, case, std::slice::from_ref(&ev.provenance));
    if !ev.notes.is_empty() {
        style::section(ui, &p, "Capture notes");
        ui.label(&ev.notes);
    }

    style::section(ui, &p, "Content");
    ui.horizontal_wrapped(|ui| {
        if ui.button(format!("{} Extract indicators", icon::MAGNIFYING_GLASS)).on_hover_text("Find emails, URLs, IPs and more in this evidence and add them to the canvas").clicked() {
            out.acts.push(Action::Extract(ev.id));
        }
        if ui.button(format!("{} Save a copy\u{2026}", icon::FLOPPY_DISK)).on_hover_text("Write the exact bytes to a file").clicked() {
            out.acts.push(Action::SaveEvidenceCopy(ev.id));
        }
        let signable_c2pa = case
            .blobs
            .get(&ev.sha256)
            .and_then(|b| bananalyst_core::c2pa_check::detect_format(b, ev.media_type.as_deref()))
            .is_some();
        if signable_c2pa
            && ui
                .button(format!("{} Save C2PA copy\u{2026}", icon::SHIELD_CHECK))
                .on_hover_text("Export a copy signed with your analyst C2PA Content Credentials (leaves the original evidence untouched)")
                .clicked()
        {
            out.acts.push(Action::SaveC2paSignedCopy(ev.id));
        }
        if ui.button(format!("{} Make a claim", icon::SPARKLE)).clicked() {
            out.acts.push(Action::NewClaim(vec![item]));
        }
        if case.settings.ai_enabled {
            if ui.button(format!("{} Extract with AI", icon::SPARKLE)).on_hover_text("Open the Assistant and extract quote-verified entities and links from this evidence").clicked() {
                out.acts.push(Action::AiExtract { evidence_id: ev.id, from: 0 });
            }
            if ui.button(format!("{} Suggest connections", icon::LINK_SIMPLE)).on_hover_text("Compare this evidence and recent case records against the graph to propose quote-verified links").clicked() {
                out.acts.push(Action::AiSuggestConnections { evidence_ids: vec![ev.id], entity_ids: Vec::new() });
            }
            if ui.button(format!("{} Translate", icon::GLOBE)).on_hover_text("Translate this evidence using the AI assistant without altering original bytes").clicked() {
                out.acts.push(Action::AiTranslate { evidence_id: ev.id, from: 0, target_language: app.assistant.language().to_string() });
            }
        }
    });
    if let Some(bytes) = case.blobs.get(&ev.sha256) {
        let is_wacz = ev.media_type.as_deref().map(|m| m.eq_ignore_ascii_case("application/wacz")).unwrap_or(false);
        if is_wacz {
            style::inset(&p).show(ui, |ui| {
                ui.label(
                    RichText::new("ReplayWeb.page web archive (WACZ 1.1.1). Click \u{201c}Save a copy\u{2026}\u{201d} and open the .wacz file in ReplayWeb.page to browse the archived page offline.")
                        .small()
                        .color(c(p.text_muted)),
                );
            });
        } else if is_previewable_image(bytes, ev.media_type.as_deref()) {
            show_image_preview(app, ui, &p, &ev.sha256, bytes);
        } else {
            let shown = &bytes[..bytes.len().min(PREVIEW_BYTES)];
            let mut text = sanitize_display(&String::from_utf8_lossy(shown));
            if bytes.len() > PREVIEW_BYTES {
                text.push_str(&format!("\n\u{2026} ({} more bytes not shown)", bytes.len() - PREVIEW_BYTES));
            }
            let binary = shown.iter().take(4096).filter(|b| **b == 0).count() > 0;
            if binary {
                ui.label(RichText::new("Binary content: not shown. Save a copy to open it in a suitable tool.").color(c(p.text_muted)));
            } else {
                ui.label(RichText::new("Plain text preview (never rendered as HTML/scripts).").small().color(c(p.text_muted)));
                style::inset(&p).show(ui, |ui| {
                    egui::ScrollArea::vertical().id_salt(("preview", ev.id)).max_height(260.0).show(ui, |ui| {
                        ui.add(egui::Label::new(RichText::new(text).font(style::mono(style::text::FOOTNOTE))).wrap());
                    });
                });
            }
        }
    }
    notes_editor(app, out, ui, item, &ev.notes.clone());
}

fn claim(app: &App, out: &mut Out, ui: &mut egui::Ui, case: &Case, cl: &Claim) {
    let p = app.pal;
    let item = ItemRef::Claim(cl.id);
    ui.label(RichText::new("Claim").font(style::headline()));
    ui.label(sanitize_display(&cl.text));
    status_tags(ui, app, cl.review.status, cl.ai_generated(), None);
    review_controls(app, out, ui, item, &cl.review);
    if case.settings.ai_enabled {
        ui.add_space(style::tokens::SP1);
        if ui
            .button(format!("{} Stress-test claim (SIFT)", icon::SHIELD_CHECK))
            .on_hover_text("Run an isolated, fresh-context SIFT fact-check against cited quotes and source grades (advisory only)")
            .clicked()
        {
            out.acts.push(Action::AiStressTestClaim(cl.id));
        }
    }
    style::section(ui, &p, "Confidence");
    let mut conf = cl.confidence;
    egui::ComboBox::from_id_salt(("claim_conf", cl.id))
        .selected_text(conf.describe())
        .show_ui(ui, |ui| {
            for cf in Confidence::ALL {
                if ui.selectable_value(&mut conf, cf, cf.describe()).changed() && cf != cl.confidence {
                    out.acts.push(Action::SetClaimConfidence(cl.id, cf));
                }
            }
        });
    style::section(ui, &p, "Hypotheses");
    for l in &cl.links {
        if let Some(h) = case.hypotheses.iter().find(|h| h.id == l.hypothesis_id) {
            let verb = if l.stance == Stance::Supports { "Supports" } else { "Weakens" };
            if ui.link(format!("{verb}: {}", h.text)).clicked() {
                out.acts.push(Action::Select(ItemRef::Hypothesis(h.id), false));
            }
        }
    }
    evidence_list(app, out, ui, case, &cl.evidence_ids);
    let uncited: Vec<&Evidence> = case
        .citable_evidence()
        .into_iter()
        .filter(|ev| !cl.evidence_ids.contains(&ev.id))
        .collect();
    ui.add_space(style::tokens::SP1);
    ui.horizontal_wrapped(|ui| {
        if ui
            .button(format!("{} Add attestation / file\u{2026}", icon::FILE_TEXT))
            .on_hover_text("Attach a screenshot, file, pasted text, or first-hand analyst attestation directly to this claim")
            .clicked()
        {
            out.acts.push(Action::OpenAddSourceForClaim(cl.id));
        }
        if !uncited.is_empty() {
            ui.menu_button(format!("{} Cite lookup or source\u{2026}", icon::PLUS), |ui| {
                egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                    for ev in uncited.iter().take(60) {
                        let lbl = format!("{} ({})", shorten(&sanitize_display(&ev.title), 48), ev.kind.label());
                        if ui.button(lbl).clicked() {
                            out.acts.push(Action::CiteEvidenceInClaim(cl.id, ev.id));
                            ui.close();
                        }
                    }
                });
            });
        }
    });
    if !cl.quotes.is_empty() {
        style::section(ui, &p, "Supporting quotes");
        for q in &cl.quotes {
            if let Some(text) = &q.quote {
                style::inset(&p).show(ui, |ui| {
                    ui.label(RichText::new(format!("\u{201c}{}\u{201d}", sanitize_display(text))).small());
                    if let Some(ev) = q.evidence_id.and_then(|id| case.evidence_item(id)) {
                        if ui.link(shorten(&sanitize_display(&ev.title), 48)).clicked() {
                            out.acts.push(Action::Select(ItemRef::Evidence(ev.id), false));
                        }
                    }
                });
                ui.add_space(style::tokens::SP1);
            }
        }
    }
    if !cl.entity_ids.is_empty() {
        style::section(ui, &p, "About");
        for id in &cl.entity_ids {
            if let Some(e) = case.entity(*id) {
                ui.horizontal(|ui| {
                    if ui.link(&e.label).clicked() {
                        out.acts.push(Action::Select(ItemRef::Entity(e.id), false));
                    }
                    if ui
                        .small_button("Unlink")
                        .on_hover_text("Disconnect this item from the claim")
                        .clicked()
                    {
                        out.acts.push(Action::UnlinkEntityFromClaim(cl.id, e.id));
                    }
                });
            }
        }
    }
    provenance_block(app, out, ui, case, std::slice::from_ref(&cl.provenance));
    notes_editor(app, out, ui, item, &cl.notes);
}

fn question(app: &App, out: &mut Out, ui: &mut egui::Ui, case: &Case, q: &Question) {
    let p = app.pal;
    ui.label(RichText::new("Question").font(style::headline()));
    ui.label(&q.text);
    ui.label(RichText::new(format!("Asked by {} on {}", q.created_by, &rfc3339(&q.created_at)[..10])).small().color(c(p.text_muted)));
    style::section(ui, &p, "Hypotheses");
    for h in case.hypotheses.iter().filter(|h| h.question_id == q.id) {
        if ui.link(&h.text).clicked() {
            out.acts.push(Action::Select(ItemRef::Hypothesis(h.id), false));
        }
    }
    if ui.button(format!("{} Add hypothesis", icon::PLUS)).clicked() {
        out.acts.push(Action::NewHypothesis(q.id));
    }
    notes_editor(app, out, ui, ItemRef::Question(q.id), &q.notes);
}

fn hypothesis(app: &App, out: &mut Out, ui: &mut egui::Ui, case: &Case, h: &Hypothesis) {
    let p = app.pal;
    ui.label(RichText::new("Hypothesis").font(style::headline()));
    ui.label(&h.text);
    if let Some(q) = case.questions.iter().find(|q| q.id == h.question_id) {
        ui.label(RichText::new(format!("For: {}", q.text)).color(c(p.text_muted)));
    }
    for (stance, title) in [(Stance::Supports, "Supported by"), (Stance::Weakens, "Weakened by")] {
        style::section(ui, &p, title);
        let list: Vec<&Claim> = case.claims.iter().filter(|c| c.links.iter().any(|l| l.hypothesis_id == h.id && l.stance == stance)).collect();
        if list.is_empty() {
            ui.label(RichText::new("No claims yet.").small().color(c(p.text_muted)));
        }
        for cl in list {
            if ui.link(format!("{} \u{2014} {} ({})", shorten(&cl.text, 60), cl.confidence.phrase(), cl.review.status.label())).clicked() {
                out.acts.push(Action::Select(ItemRef::Claim(cl.id), false));
            }
        }
    }
    ui.add_space(style::tokens::SP1);
    if ui.button(format!("{} Add claim for this hypothesis", icon::SPARKLE)).clicked() {
        out.acts.push(Action::NewClaimForHypothesis(h.id));
    }
    notes_editor(app, out, ui, ItemRef::Hypothesis(h.id), &h.notes);
}

fn multi(app: &App, out: &mut Out, ui: &mut egui::Ui, case: &Case, items: &[ItemRef]) {
    let p = app.pal;
    ui.label(RichText::new(format!("{} items selected", items.len())).font(style::headline()));
    let entities: Vec<&Entity> = items
        .iter()
        .filter_map(|i| match i {
            ItemRef::Entity(id) => case.entity(*id),
            _ => None,
        })
        .collect();
    let reviewable: Vec<ItemRef> = items.iter().copied().filter(|i| matches!(i, ItemRef::Entity(_) | ItemRef::Relationship(_) | ItemRef::Claim(_))).collect();
    ui.horizontal_wrapped(|ui| {
        if ui.button(format!("{} Confirm all", icon::CHECK)).clicked() {
            out.acts.push(Action::Review(reviewable.clone(), ReviewStatus::Confirmed));
        }
        if ui.button(format!("{} Reject all", icon::X)).clicked() {
            out.acts.push(Action::Review(reviewable.clone(), ReviewStatus::Rejected));
        }
        if entities.len() >= 2 {
            let ent_ids: Vec<Id> = entities.iter().map(|e| e.id).collect();
            if ui.button(format!("{} Merge into one\u{2026}", icon::GIT_MERGE))
                .on_hover_text("Combine duplicate items while keeping all provenance, links, and properties")
                .clicked()
            {
                out.acts.push(Action::OpenMerge(ent_ids));
            }
        }
        if entities.len() == 2
            && ui.button(format!("{} Shortest path", icon::PATH)).on_hover_text("Select the shortest path connecting these two items").clicked()
        {
            out.acts.push(Action::SelectTool(crate::app::SelectTool::ShortestPath));
        }
    });
    style::section(ui, &p, "Selected");
    for e in entities.iter().take(40) {
        if ui.link(format!("{} ({})", shorten(&e.label, 50), e.kind.label())).clicked() {
            out.acts.push(Action::Select(ItemRef::Entity(e.id), false));
        }
    }
    let mut kinds: Vec<EntityKind> = entities.iter().map(|e| e.kind).collect();
    kinds.sort();
    kinds.dedup();
    if !kinds.is_empty() {
        let ents: Vec<ItemRef> = entities.iter().map(|e| ItemRef::Entity(e.id)).collect();
        lookups_block(app, out, ui, &ents, &kinds);
        if ui.button(format!("{} Make a claim from these", icon::SPARKLE)).clicked() {
            out.acts.push(Action::NewClaim(ents));
        }
    }
}

const MAX_INLINE_IMAGE_BYTES: usize = 25 * 1024 * 1024;
const MAX_PREVIEW_PIXELS: usize = 16_000_000;
const MAX_DECODE_BUFFER_BYTES: usize = 64 * 1024 * 1024;
const MAX_PREVIEW_TEX_W: usize = 1024;
const MAX_PREVIEW_TEX_H: usize = 4096;

fn is_previewable_image(bytes: &[u8], media_type: Option<&str>) -> bool {
    let is_png = bytes.len() >= 8 && bytes[0..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let is_jpg = bytes.len() >= 3 && bytes[0..3] == [0xFF, 0xD8, 0xFF];
    if is_png || is_jpg {
        return true;
    }
    media_type
        .map(|m| {
            let b = m.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            matches!(b.as_str(), "image/png" | "image/jpeg" | "image/jpg")
        })
        .unwrap_or(false)
}

fn downsample_rgba(rgba: &[u8], src_w: usize, src_h: usize, dst_w: usize, dst_h: usize) -> Vec<u8> {
    let mut out = vec![0u8; dst_w * dst_h * 4];
    for y in 0..dst_h {
        let sy = (y * src_h) / dst_h;
        for x in 0..dst_w {
            let sx = (x * src_w) / dst_w;
            let si = (sy * src_w + sx) * 4;
            let di = (y * dst_w + x) * 4;
            out[di..di + 4].copy_from_slice(&rgba[si..si + 4]);
        }
    }
    out
}

fn decode_preview_image(bytes: &[u8]) -> Result<(egui::ColorImage, [usize; 2]), String> {
    if bytes.len() > MAX_INLINE_IMAGE_BYTES {
        return Err("Image is over 25 MB; click Save a copy to view it externally.".into());
    }
    let (rgba, orig_w, orig_h) = if bytes.len() >= 8 && bytes[0..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
        decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
        let mut reader = decoder.read_info().map_err(|e| format!("PNG decode failed: {e}"))?;
        let info = reader.info();
        let w = info.width as usize;
        let h = info.height as usize;
        if w == 0 || h == 0 || w > 8192 || h > 16_384 || w.saturating_mul(h) > MAX_PREVIEW_PIXELS {
            return Err("Image dimensions are too large for inline preview; click Save a copy to view externally.".into());
        }
        let out_size = reader.output_buffer_size();
        if out_size == 0 || out_size > MAX_DECODE_BUFFER_BYTES {
            return Err("Decoded image buffer exceeds 64 MB safety cap; click Save a copy to view externally.".into());
        }
        let mut buf = vec![0u8; out_size];
        let out_info = reader.next_frame(&mut buf).map_err(|e| format!("PNG frame decode failed: {e}"))?;
        let raw = &buf[..out_info.buffer_size()];
        let rgba = match out_info.color_type {
            png::ColorType::Rgba => raw.to_vec(),
            png::ColorType::Rgb => {
                let mut v = Vec::with_capacity(w * h * 4);
                for px in raw.as_chunks::<3>().0 {
                    v.extend_from_slice(&[px[0], px[1], px[2], 255]);
                }
                v
            }
            png::ColorType::Grayscale => {
                let mut v = Vec::with_capacity(w * h * 4);
                for &g in raw {
                    v.extend_from_slice(&[g, g, g, 255]);
                }
                v
            }
            png::ColorType::GrayscaleAlpha => {
                let mut v = Vec::with_capacity(w * h * 4);
                for px in raw.as_chunks::<2>().0 {
                    v.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
                }
                v
            }
            png::ColorType::Indexed => return Err("Unsupported indexed PNG layout".into()),
        };
        (rgba, w, h)
    } else if bytes.len() >= 3 && bytes[0..3] == [0xFF, 0xD8, 0xFF] {
        let mut dec = zune_jpeg::JpegDecoder::new(std::io::Cursor::new(bytes));
        dec.decode_headers().map_err(|e| format!("JPEG header decode failed: {e:?}"))?;
        let (w, h) = dec.dimensions().ok_or_else(|| "JPEG dimensions unavailable".to_string())?;
        if w == 0 || h == 0 || w > 8192 || h > 16_384 || w.saturating_mul(h) > MAX_PREVIEW_PIXELS {
            return Err("Image dimensions are too large for inline preview; click Save a copy to view externally.".into());
        }
        let pixels = dec.decode().map_err(|e| format!("JPEG decode failed: {e:?}"))?;
        let rgba = if pixels.len() == w * h * 3 {
            let mut v = Vec::with_capacity(w * h * 4);
            for px in pixels.as_chunks::<3>().0 {
                v.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
            v
        } else if pixels.len() == w * h {
            let mut v = Vec::with_capacity(w * h * 4);
            for &g in &pixels {
                v.extend_from_slice(&[g, g, g, 255]);
            }
            v
        } else if pixels.len() == w * h * 4 {
            pixels
        } else {
            return Err("Unsupported JPEG pixel layout".into());
        };
        (rgba, w, h)
    } else {
        return Err("Inline preview currently supports PNG and JPEG images.".into());
    };

    let scale_w = if orig_w > MAX_PREVIEW_TEX_W { MAX_PREVIEW_TEX_W as f64 / orig_w as f64 } else { 1.0 };
    let scale_h = if orig_h > MAX_PREVIEW_TEX_H { MAX_PREVIEW_TEX_H as f64 / orig_h as f64 } else { 1.0 };
    let scale = scale_w.min(scale_h);
    let (final_rgba, fw, fh) = if scale < 1.0 {
        let nw = ((orig_w as f64 * scale).round() as usize).max(1);
        let nh = ((orig_h as f64 * scale).round() as usize).max(1);
        (downsample_rgba(&rgba, orig_w, orig_h, nw, nh), nw, nh)
    } else {
        (rgba, orig_w, orig_h)
    };
    let color_img = egui::ColorImage::from_rgba_unmultiplied([fw, fh], &final_rgba);
    Ok((color_img, [orig_w, orig_h]))
}

fn show_image_preview(app: &App, ui: &mut egui::Ui, p: &bananalyst_core::theme::Palette, sha256: &str, bytes: &[u8]) {
    let mut cache = app.image_preview.lock().expect("image preview cache");
    let needs_load = match cache.as_ref() {
        Some((k, _)) => k != sha256,
        None => true,
    };
    if needs_load {
        let loaded = decode_preview_image(bytes).map(|(img, orig_dims)| {
            let tex = ui
                .ctx()
                .load_texture(format!("ev-img-{sha256}"), img, egui::TextureOptions::LINEAR);
            (tex, orig_dims)
        });
        *cache = Some((sha256.to_string(), loaded));
    }

    if let Some((_, res)) = cache.as_ref() {
        match res {
            Ok((tex, orig_dims)) => {
                let avail_w = (ui.available_width() - 16.0).clamp(120.0, 560.0);
                let aspect = orig_dims[1] as f32 / (orig_dims[0].max(1) as f32);
                let draw_w = avail_w.min(orig_dims[0] as f32).max(80.0);
                let draw_h = (draw_w * aspect).max(40.0);
                style::inset(p).show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt(("img_preview", sha256))
                        .max_height(360.0)
                        .show(ui, |ui| {
                            ui.add(egui::Image::new((tex.id(), egui::vec2(draw_w, draw_h))).corner_radius(egui::CornerRadius::same(4)));
                        });
                    ui.label(
                        RichText::new(format!("Image preview ({} x {} px)", orig_dims[0], orig_dims[1]))
                            .small()
                            .color(c(p.text_muted)),
                    );
                });
            }
            Err(e) => {
                ui.label(RichText::new(e.as_str()).small().color(c(p.text_muted)));
            }
        }
    }
}
