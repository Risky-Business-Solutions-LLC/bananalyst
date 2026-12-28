//! The Review Queue: lookup results grouped by lookup run. Nothing reaches
//! the case until the analyst accepts it.

use std::collections::HashSet;

use bananalyst_core::model::*;
use bananalyst_core::util::shorten;
use eframe::egui::{self, RichText};
use egui_phosphor::regular as icon;

use crate::app::{Action, App};
use crate::style::{self, c};

#[derive(Default)]
pub struct QueueState {
    pub expanded: HashSet<Id>,
    pub dismissed: HashSet<Id>,
}

const PREVIEW: usize = 6;

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let p = app.pal;
    let Some(doc) = &app.doc else { return };
    let case = &doc.case;
    let pending = case.pending_results();
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{pending} new result{} waiting", if pending == 1 { "" } else { "s" })).color(c(p.text_muted)));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.add_enabled(pending > 0, egui::Button::new(format!("{} Reject all", icon::X))).on_hover_text("Reject every waiting result").clicked() {
                app.actions.push(Action::DecideAll(Decision::Rejected));
            }
            if ui.add_enabled(pending > 0, egui::Button::new(format!("{} Accept all", icon::CHECKS))).on_hover_text("Accept every waiting result into the case (as unreviewed)").clicked() {
                app.actions.push(Action::DecideAll(Decision::Accepted));
            }
        });
    });
    ui.separator();

    let runs: Vec<&LookupRun> = case
        .runs
        .iter()
        .rev()
        .filter(|r| !app.queue.dismissed.contains(&r.id))
        .filter(|r| r.pending() > 0 || !matches!(r.status, RunStatus::Finished))
        .collect();
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        if runs.is_empty() {
            ui.label(RichText::new("No results waiting. This case sends new lookup results here only when \u{201c}Send to Review Queue\u{201d} is chosen (status bar or Settings).").color(c(p.text_muted)));
            return;
        }
        for run in runs {
            ui.horizontal(|ui| {
                let n = run.pending();
                let title = format!("{} \u{2014} {n} result{}", run.title(), if n == 1 { "" } else { "s" });
                ui.label(RichText::new(title).font(style::semibold(style::text::BODY)));
                if run.contacts_target {
                    ui.label(RichText::new("contacted target").small().color(c(p.text_muted)));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| match &run.status {
                    RunStatus::Running => {
                        ui.label("Running\u{2026}");
                        ui.spinner();
                    }
                    RunStatus::Failed { .. } | RunStatus::Blocked { .. } => {
                        if ui.small_button("Dismiss").on_hover_text("Hide this notice (it stays in the audit log)").clicked() {
                            app.actions.push(Action::DismissRun(run.id));
                        }
                    }
                    RunStatus::Finished => {
                        if ui.small_button("Reject group").on_hover_text("Reject every result in this group").clicked() {
                            app.actions.push(Action::DecideRun(run.id, Decision::Rejected));
                        }
                        if ui.small_button("Accept group").on_hover_text("Accept every result in this group").clicked() {
                            app.actions.push(Action::DecideRun(run.id, Decision::Accepted));
                        }
                        if case.settings.ai_enabled && !run.lookup_id.starts_with("ai.") {
                            let text_ev = run.evidence_ids.iter().copied().find(|eid| {
                                case.evidence_item(*eid).is_some_and(|ev| {
                                    ev.kind != EvidenceKind::AiOutput
                                        && case
                                            .blobs
                                            .get(&ev.sha256)
                                            .is_some_and(|b| !b.is_empty() && !b.iter().take(4096).any(|&x| x == 0))
                                })
                            });
                            if let Some(ev_id) = text_ev {
                                if ui
                                    .small_button(format!("{} Extract links (AI)", icon::SPARKLE))
                                    .on_hover_text("Run AI entity & relationship extraction on this lookup's captured response")
                                    .clicked()
                                {
                                    app.actions.push(Action::AiExtract { evidence_id: ev_id, from: 0 });
                                }
                            }
                        }
                    }
                });
            });
            match &run.status {
                RunStatus::Failed { message } => {
                    ui.label(RichText::new(format!("{} Failed: {}", icon::WARNING, shorten(message, 300))).color(c(p.risk)));
                }
                RunStatus::Blocked { reason } => {
                    ui.label(RichText::new(format!("{} Blocked: {reason}", icon::EAR_SLASH)).color(c(p.text_muted)));
                }
                _ => {}
            }
            for note in run.notes.iter().filter(|n| {
                !n.starts_with("manifest_sha256=")
                    && !n.starts_with("ai_provider=")
                    && !n.starts_with("ai_model=")
                    && !n.starts_with("ai_prompt_sha256=")
            }) {
                ui.label(RichText::new(note).small().color(c(p.text_muted)));
            }
            let waiting: Vec<&ProposedResult> = run.results.iter().filter(|r| r.decision == Decision::Pending).collect();
            let open = app.queue.expanded.contains(&run.id);
            let shown = if open { waiting.len() } else { waiting.len().min(PREVIEW) };
            for r in &waiting[..shown] {
                ui.horizontal(|ui| {
                    ui.add_space(style::tokens::SP1);
                    ui.vertical(|ui| {
                        ui.set_max_width((ui.available_width() - 190.0).max(200.0));
                        ui.label(RichText::new(shorten(&r.item.summary(), 120)));
                        if let Some(q) = &r.quote {
                            ui.label(RichText::new(format!("\u{201c}{}\u{201d}", shorten(q, 140))).small().color(c(p.text_muted)));
                        }
                        for m in r.possible_matches.iter().filter(|m| {
                            case.entity(m.entity_id)
                                .is_some_and(|e| e.review.status != ReviewStatus::Rejected)
                        }) {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(format!("{} Possible match: {}", icon::LINK_SIMPLE, shorten(&m.label, 48)))
                                        .small()
                                        .color(c(p.text_muted)),
                                )
                                .on_hover_text(&m.reason);
                                if ui
                                    .small_button("Same entity")
                                    .on_hover_text(format!(
                                        "Add this to \u{201c}{}\u{201d} instead of creating a new entity. The proposed name is kept as an alias. ({})",
                                        m.label, m.reason
                                    ))
                                    .clicked()
                                {
                                    app.actions.push(Action::AcceptAsMatch(run.id, r.id, m.entity_id));
                                }
                            });
                        }
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button(format!("{} Reject", icon::X)).on_hover_text("Leave this out of the case").clicked() {
                            app.actions.push(Action::Decide(run.id, r.id, Decision::Rejected));
                        }
                        if ui.button(format!("{} Accept", icon::CHECK)).on_hover_text("Add to the case as unreviewed").clicked() {
                            app.actions.push(Action::Decide(run.id, r.id, Decision::Accepted));
                        }
                    });
                });
            }
            if waiting.len() > shown && ui.link(format!("\u{2026} {} more", waiting.len() - shown)).clicked() {
                app.queue.expanded.insert(run.id);
            }
            ui.add_space(style::tokens::SP2);
        }
    });
}
