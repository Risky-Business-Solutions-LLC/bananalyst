//! The Findings panel: questions, hypotheses and claims, when wanted. It
//! sits beside the canvas and never blocks it. Drag any node from the
//! canvas onto a claim to cite it (with its evidence).

use bananalyst_core::case::ItemRef;
use bananalyst_core::util::shorten;
use eframe::egui::{self, RichText};
use egui_phosphor::regular as icon;

use crate::app::{Action, App};
use crate::canvas::CiteDrag;
use crate::style::{self, c};

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let p = app.pal;
    let Some(case) = app.case() else { return };
    let mut acts = Vec::new();
    let sel_snapshot = app.selection.clone();
    let panel_w = ui.available_width();
    ui.set_max_width(panel_w);
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Findings").font(style::headline()));
        ui.add_space(style::tokens::SP2);
        if ui.small_button(format!("{} Question", icon::PLUS)).on_hover_text("Add a question").clicked() {
            acts.push(Action::NewQuestion);
        }
        if ui.small_button(format!("{} Claim", icon::PLUS)).on_hover_text("Create a new claim citing lookups, captures, or sources").clicked() {
            acts.push(Action::NewClaim(sel_snapshot.clone()));
        }
    });
    ui.label(RichText::new("Optional. Drag items from the canvas onto a claim to cite them.").small().color(c(p.text_muted)));
    let dragging = egui::DragAndDrop::has_payload_of_type::<CiteDrag>(ui.ctx());
    let scroll_w = (ui.available_width() - 8.0).max(160.0);
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        ui.set_max_width(scroll_w);
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
        if case.questions.is_empty() && case.claims.is_empty() {
            ui.label(RichText::new("No questions or claims yet. Select items and use \u{201c}Make a claim\u{201d}, or add a question.").small().color(c(p.text_muted)));
        }
        let claim_card = |ui: &mut egui::Ui, cl: &bananalyst_core::model::Claim, acts: &mut Vec<Action>| {
            let card_w = (ui.available_width() - style::tokens::SP2 * 2.0).max(100.0);
            let frame = egui::Frame::new()
                .fill(c(if dragging { p.control_on } else { p.surface_alt }))
                .corner_radius(egui::CornerRadius::same(style::tokens::R_CONTROL))
                .inner_margin(egui::Margin::same(style::tokens::SP2 as i8));
            let r = frame
                .show(ui, |ui| {
                    ui.set_width(card_w);
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                    if ui.link(shorten(&cl.text, 90)).clicked() {
                        acts.push(Action::Select(ItemRef::Claim(cl.id), false));
                    }
                    ui.label(RichText::new(format!("{} \u{2022} {} \u{2022} {} evidence, {} items", cl.confidence.phrase(), cl.review.status.label(), cl.evidence_ids.len(), cl.entity_ids.len())).small().color(c(p.text_muted)));
                })
                .response;
            let r = ui.interact(r.rect, egui::Id::new(("claim_drop", cl.id)), egui::Sense::hover());
            if let Some(payload) = r.dnd_release_payload::<CiteDrag>() {
                if !payload.0.is_empty() {
                    acts.push(Action::CiteInClaim(cl.id, payload.0.clone()));
                    acts.push(Action::Toast(format!("Cited {} item(s) in the claim", payload.0.len()), crate::app::Tone::Info));
                }
            }
            ui.add_space(style::tokens::SP1);
        };
        for (qi, q) in case.questions.iter().enumerate() {
            if ui.link(RichText::new(format!("Q{} {}", qi + 1, q.text)).strong()).clicked() {
                acts.push(Action::Select(ItemRef::Question(q.id), false));
            }
            for (hi, h) in case.hypotheses.iter().filter(|h| h.question_id == q.id).enumerate() {
                egui::Frame::new()
                    .inner_margin(egui::Margin { left: style::tokens::SP3 as i8, right: 0, top: 2, bottom: 2 })
                    .show(ui, |ui| {
                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                        ui.horizontal_wrapped(|ui| {
                            if ui.link(format!("H{} {}", hi + 1, h.text)).clicked() {
                                acts.push(Action::Select(ItemRef::Hypothesis(h.id), false));
                            }
                            if ui.small_button(format!("{} Claim", icon::PLUS)).on_hover_text("Add a claim supporting or weakening this hypothesis").clicked() {
                                acts.push(Action::NewClaimForHypothesis(h.id));
                            }
                        });
                    });
                for cl in case.claims.iter().filter(|c| c.links.iter().any(|l| l.hypothesis_id == h.id)) {
                    egui::Frame::new()
                        .inner_margin(egui::Margin { left: style::tokens::SP6 as i8, right: 0, top: 0, bottom: 0 })
                        .show(ui, |ui| {
                            claim_card(ui, cl, &mut acts);
                        });
                }
            }
            egui::Frame::new()
                .inner_margin(egui::Margin { left: style::tokens::SP3 as i8, right: 0, top: 2, bottom: 4 })
                .show(ui, |ui| {
                    if ui.small_button(format!("{} Hypothesis", icon::PLUS)).clicked() {
                        acts.push(Action::NewHypothesis(q.id));
                    }
                });
        }
        let loose: Vec<_> = case.claims.iter().filter(|c| c.links.is_empty()).collect();
        if !loose.is_empty() {
            style::section(ui, &p, "Claims not linked to a hypothesis");
            for cl in loose {
                claim_card(ui, cl, &mut acts);
            }
        }
    });
    app.actions.extend(acts);
}

/// Nothing to tidy at the end of a frame today; kept as the hook where a
/// dropped drag that landed nowhere would be cleared.
pub fn end_frame(_ctx: &egui::Context) {}
