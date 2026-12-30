//! The Assistant panel: harnessed investigation chat with passive web/news
//! search, live streaming progress, and four citation-locked OSINT tools.
//!
//! Never modifies original evidence, never confirms items, and never executes
//! lookups without explicit analyst clicks through the Quiet-mode gate.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use bananalyst_core::ai::{self, AiChatOutcome, AiOutcome, AiProgress, ChatHistoryItem, ChatReplyMode, ChatRole, ChatSearchMode};
use bananalyst_core::case::{Case, ItemRef};
use bananalyst_core::model::*;
use bananalyst_core::util::{sanitize_display, shorten};
use eframe::egui::{self, RichText};
use egui_phosphor::regular as icon;

use crate::app::{Action, App};
use crate::style::{self, c, kind_icon};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum AssistantMode {
    #[default]
    Chat,
    Tools,
}

#[derive(Clone, Debug)]
pub struct ChatTurnCard {
    pub user_message: String,
    pub outcome: AiChatOutcome,
    pub queued_entities: bool,
}

pub struct AssistantState {
    pub mode: AssistantMode,
    pub running: Option<String>,
    pub started_at: Option<Instant>,
    pub live_phase: String,
    pub live_thinking: String,
    pub live_output: String,
    pub request_seq: u64,
    pub active_cancel: Option<Arc<AtomicBool>>,
    pub last_error: Option<String>,
    pub last_outcome: Option<AiOutcome>,
    pub chat_input: String,
    pub chat_turns: Vec<ChatTurnCard>,
    pub search_mode: ChatSearchMode,
    pub auto_run_search: bool,
    pub target_language: String,
    pub selected_evidence: Option<Id>,
    pub selected_hypothesis: Option<Id>,
    pub added_claims: HashSet<usize>,
    pub queued_extraction: bool,
    pub queued_connections: bool,
    pub saved_translation: bool,
    pub saved_stress_test: bool,
}

impl Default for AssistantState {
    fn default() -> Self {
        Self {
            mode: AssistantMode::Chat,
            running: None,
            started_at: None,
            live_phase: String::new(),
            live_thinking: String::new(),
            live_output: String::new(),
            request_seq: 0,
            active_cancel: None,
            last_error: None,
            last_outcome: None,
            chat_input: String::new(),
            chat_turns: Vec::new(),
            search_mode: ChatSearchMode::Auto,
            auto_run_search: true,
            target_language: "English".into(),
            selected_evidence: None,
            selected_hypothesis: None,
            added_claims: HashSet::new(),
            queued_extraction: false,
            queued_connections: false,
            saved_translation: false,
            saved_stress_test: false,
        }
    }
}

impl AssistantState {
    pub fn reset_results(&mut self) {
        self.last_error = None;
        self.last_outcome = None;
        self.added_claims.clear();
        self.queued_extraction = false;
        self.queued_connections = false;
        self.saved_translation = false;
        self.saved_stress_test = false;
    }

    /// Forget everything about the case that was open: the chat, the results
    /// and what was picked. A request that is still running is stopped, and
    /// its answer ignored. Returns whether there was one.
    pub fn leave_case(&mut self) -> bool {
        let running = self.running.is_some();
        self.request_seq = self.request_seq.wrapping_add(1);
        self.cancel_active();
        self.reset_results();
        self.chat_turns.clear();
        self.chat_input.clear();
        self.selected_evidence = None;
        self.selected_hypothesis = None;
        running
    }

    pub fn clear_live(&mut self) {
        self.running = None;
        self.started_at = None;
        self.live_phase.clear();
        self.live_thinking.clear();
        self.live_output.clear();
        self.active_cancel = None;
    }

    pub fn cancel_active(&mut self) {
        if let Some(flag) = self.active_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.clear_live();
    }

    pub fn push_progress(&mut self, p: AiProgress) {
        if !p.phase.is_empty() {
            self.live_phase = p.phase;
        }
        if !p.thinking_delta.is_empty() {
            self.live_thinking.push_str(&p.thinking_delta);
            trim_front_utf8(&mut self.live_thinking, 2400);
        }
        if !p.content_delta.is_empty() {
            self.live_output.push_str(&p.content_delta);
            trim_front_utf8(&mut self.live_output, 2400);
        }
    }

    pub fn chat_history(&self) -> Vec<ChatHistoryItem> {
        let mut h = Vec::new();
        for t in &self.chat_turns {
            h.push(ChatHistoryItem { role: ChatRole::User, text: t.user_message.clone() });
            h.push(ChatHistoryItem { role: ChatRole::Assistant, text: t.outcome.reply_text.clone() });
        }
        h
    }

    pub fn language(&self) -> &str {
        if self.target_language.trim().is_empty() {
            "English"
        } else {
            self.target_language.trim()
        }
    }
}

fn trim_front_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut cut = s.len() - max_bytes;
    while cut < s.len() && !s.is_char_boundary(cut) {
        cut += 1;
    }
    s.drain(..cut);
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let p = app.pal;
    let Some(case) = app.case().cloned() else {
        ui.label(RichText::new("Open a case to use the AI assistant.").color(c(p.text_muted)));
        return;
    };
    let mut acts = Vec::new();
    let cfg = app.effective_ai_config();
    let loopback = ai::is_loopback_url(&cfg.base_url).unwrap_or(false);
    let cloud_ollama = cfg.backend == ai::AiBackend::Ollama && ai::is_ollama_cloud_model(&cfg.model);
    let effective_local = loopback && !cloud_ollama;
    let host = ai::endpoint_host(&cfg.base_url);

    // Header + live policy badge
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("AI assistant").font(style::headline()));
        if !case.settings.ai_enabled {
            style::tag(ui, "Off", p.text_muted, p.surface_alt);
        } else if case.settings.local_models_only && !effective_local {
            style::tag(ui, "Blocked (local-only)", p.risk, p.risk_bg);
        } else if effective_local {
            style::tag(ui, &format!("Local: {host}"), p.text, p.surface_alt);
        } else if cloud_ollama {
            style::tag(ui, "Ollama Cloud", p.risk, p.risk_bg);
        } else {
            style::tag(ui, &format!("Cloud: {host}"), p.risk, p.risk_bg);
        }
    });

    if !case.settings.ai_enabled {
        ui.label("The assistant is off by default for every case.");
        ui.add_space(style::tokens::SP2);
        ui.label(
            RichText::new(
                "When switched on, you get an open-ended AI chat with live multi-engine search, \
                 plus quote-verified entity extraction, cited claim drafting, Quiet-mode-aware lookup planning, \
                 and translation. Every proposed item is marked AI-generated, requires a verbatim quote from your \
                 evidence, starts as unreviewed, and is logged to the audit trail.",
            )
            .color(c(p.text_muted)),
        );
        ui.add_space(style::tokens::SP2);
        style::inset(&p).show(ui, |ui| {
            ui.label(RichText::new(format!("Configured model: {} ({})", cfg.backend.label(), if cfg.model.is_empty() { "unset" } else { &cfg.model })).small());
            ui.label(
                RichText::new(format!(
                    "Local models only: {}",
                    if case.settings.local_models_only { "on (127.0.0.1 / localhost)" } else { "off (cloud endpoints allowed)" }
                ))
                .small()
                .color(c(p.text_muted)),
            );
        });
        ui.add_space(style::tokens::SP2);
        ui.horizontal_wrapped(|ui| {
            let enable_lbl = if case.settings.local_models_only {
                format!("{} Enable local AI for this case", icon::SPARKLE)
            } else {
                format!("{} Enable AI for this case", icon::SPARKLE)
            };
            if ui.add(style::primary_button(&p, enable_lbl)).clicked() {
                acts.push(Action::AiEnable);
            }
            if ui.button(format!("{} Configure in Settings\u{2026}", icon::GEAR)).clicked() {
                acts.push(Action::Settings);
            }
        });
        app.actions.extend(acts);
        return;
    }

    // Active provider bar
    ui.horizontal_wrapped(|ui| {
        let model_lbl = if cfg.model.trim().is_empty() { "no model set" } else { cfg.model.trim() };
        let bar_txt = if cfg.uses_num_ctx_budget() {
            format!("{} \u{2022} {} \u{2022} ctx {}", cfg.backend.label(), model_lbl, cfg.effective_num_ctx())
        } else {
            format!("{} \u{2022} {}", cfg.backend.label(), model_lbl)
        };
        ui.label(RichText::new(bar_txt).small().color(c(p.text_muted)));
        if ui.small_button("Settings\u{2026}").clicked() {
            acts.push(Action::Settings);
        }
    });

    if case.settings.local_models_only && !effective_local {
        ui.add_space(style::tokens::SP1);
        let block_msg = if cloud_ollama {
            format!(
                "Local models only is ON, so Ollama cloud model \u{201c}{}\u{201d} is blocked. Pick a local installed model or allow cloud AI in Settings.",
                cfg.model.trim()
            )
        } else {
            format!(
                "Local models only is ON, so \u{201c}{host}\u{201d} is blocked. Switch to a local server (Ollama, LM Studio, llama.cpp) or allow cloud AI in Settings."
            )
        };
        style::inset(&p).show(ui, |ui| {
            ui.label(RichText::new(block_msg).small().color(c(p.risk)));
        });
    } else if cloud_ollama {
        ui.add_space(style::tokens::SP1);
        ui.label(
            RichText::new(format!(
                "Ollama Cloud model active (\u{201c}{}\u{201d}): text you send below leaves this computer for Ollama\u{2019}s servers.",
                cfg.model.trim()
            ))
            .small()
            .color(c(p.risk)),
        );
    } else if !loopback {
        ui.add_space(style::tokens::SP1);
        ui.label(
            RichText::new(format!("Cloud AI active: text you send below leaves this computer for {host}."))
                .small()
                .color(c(p.risk)),
        );
    }

    ui.add_space(style::tokens::SP2);
    style::segmented_bar(ui, &p, |ui| {
        if style::segmented_tab(ui, &p, app.assistant.mode == AssistantMode::Chat, "Chat & Search").clicked() {
            app.assistant.mode = AssistantMode::Chat;
        }
        if style::segmented_tab(ui, &p, app.assistant.mode == AssistantMode::Tools, "Evidence Tools").clicked() {
            app.assistant.mode = AssistantMode::Tools;
        }
    });

    // Auto-sync selected evidence & hypothesis
    for item in &app.selection {
        if let ItemRef::Evidence(id) = item {
            app.assistant.selected_evidence = Some(*id);
        } else if let ItemRef::Hypothesis(id) = item {
            app.assistant.selected_hypothesis = Some(*id);
        }
    }

    let text_evidence: Vec<&Evidence> = case
        .evidence
        .iter()
        .rev()
        .filter(|ev| {
            ev.kind != EvidenceKind::AiOutput
                && case
                    .blobs
                    .get(&ev.sha256)
                    .map(|b| !b.is_empty() && !b.iter().take(4096).any(|&x| x == 0))
                    .unwrap_or(false)
        })
        .collect();
    if app.assistant.selected_evidence.map(|id| !text_evidence.iter().any(|e| e.id == id)).unwrap_or(true) {
        app.assistant.selected_evidence = text_evidence.first().map(|e| e.id);
    }

    let selected_entities: Vec<Id> = app
        .selection
        .iter()
        .filter_map(|i| match i {
            ItemRef::Entity(id) => Some(*id),
            _ => None,
        })
        .collect();

    let busy = app.assistant.running.is_some();
    let policy_ok = ai::check_policy(&case.settings, &cfg).is_ok();

    // Live streaming activity panel (shared across Chat & Tools!)
    if let Some(label) = app.assistant.running.clone() {
        ui.add_space(style::tokens::SP2);
        let elapsed = app.assistant.started_at.map(|t| t.elapsed().as_secs_f32()).unwrap_or(0.0);
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));
        style::inset(&p).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spinner();
                ui.label(RichText::new(format!("{label} ({elapsed:.1}s)")).strong());
                if ui.small_button("Cancel").clicked() {
                    acts.push(Action::AiCancel);
                }
            });
            if !app.assistant.live_phase.is_empty() {
                ui.label(RichText::new(&app.assistant.live_phase).small().color(c(p.text_muted)));
            }
            let preview = if !app.assistant.live_output.is_empty() {
                Some(("Live model output", app.assistant.live_output.as_str()))
            } else if !app.assistant.live_thinking.is_empty() {
                Some(("Model reasoning", app.assistant.live_thinking.as_str()))
            } else {
                None
            };
            if let Some((heading, body)) = preview {
                ui.add_space(style::tokens::SP1);
                egui::CollapsingHeader::new(RichText::new(heading).small())
                    .default_open(true)
                    .id_salt("ai_live_stream")
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("ai_live_scroll")
                            .max_height(110.0)
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                ui.label(RichText::new(sanitize_display(body)).font(style::mono(style::text::FOOTNOTE)).color(c(p.text_muted)));
                            });
                    });
            }
        });
    }

    if let Some(err) = &app.assistant.last_error {
        ui.add_space(style::tokens::SP2);
        style::inset(&p).show(ui, |ui| {
            ui.label(RichText::new(sanitize_display(err)).small().color(c(p.risk)));
        });
    }

    match app.assistant.mode {
        AssistantMode::Chat => {
            show_chat(app, ui, &case, &selected_entities, busy, policy_ok, &mut acts);
        }
        AssistantMode::Tools => {
            show_tools(app, ui, &case, &text_evidence, &selected_entities, busy, policy_ok, &mut acts);
        }
    }

    app.actions.extend(acts);
}

fn show_chat(
    app: &mut App,
    ui: &mut egui::Ui,
    case: &Case,
    selected_entities: &[Id],
    busy: bool,
    policy_ok: bool,
    acts: &mut Vec<Action>,
) {
    let p = app.pal;
    ui.add_space(style::tokens::SP2);
    ui.label(
        RichText::new("Open-ended chat with live search across Google News, Bing, Yahoo News, DuckDuckGo, and Wikipedia. Captured searches are hashed as evidence.")
            .small()
            .color(c(p.text_muted)),
    );
    ui.add_space(style::tokens::SP1);
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Web search:").small().color(c(p.text_muted)));
        for (mode, label) in [
            (ChatSearchMode::Auto, "Auto"),
            (ChatSearchMode::Always, "Always"),
            (ChatSearchMode::Off, "Off"),
        ] {
            if ui.selectable_label(app.assistant.search_mode == mode, label).clicked() {
                app.assistant.search_mode = mode;
            }
        }
    });
    if app.assistant.search_mode != ChatSearchMode::Off {
        if case.settings.local_models_only {
            let mut ask_first = true;
            ui.add_enabled(false, egui::Checkbox::new(&mut ask_first, "Review search queries before running (required by Local models only)"))
                .on_disabled_hover_text("While Local models only is on for this case, proposed web search queries always pause for your one-click approval before contacting search engines.");
        } else {
            let mut ask_first = !app.assistant.auto_run_search;
            if ui
                .checkbox(&mut ask_first, "Review search queries before running")
                .on_hover_text("When checked, proposed search queries pause for your one-click approval before contacting search engines.")
                .changed()
            {
                app.assistant.auto_run_search = !ask_first;
            }
        }
    }

    // Prompt input box
    ui.add_space(style::tokens::SP1);
    let resp = ui.add_enabled(
        !busy && policy_ok,
        egui::TextEdit::multiline(&mut app.assistant.chat_input)
            .desired_rows(3)
            .desired_width(f32::INFINITY)
            .hint_text("e.g. Run a recent news search on Jensen Huang, summarize what you find, and propose connected entities"),
    );
    let send_shortcut = resp.has_focus() && ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::Enter));
    ui.add_space(style::tokens::SP1);
    ui.horizontal_wrapped(|ui| {
        let can_send = !busy && policy_ok && !app.assistant.chat_input.trim().is_empty();
        if ui.add_enabled(can_send, style::primary_button(&p, format!("{} Ask assistant", icon::SPARKLE))).clicked() || (can_send && send_shortcut) {
            let prompt = app.assistant.chat_input.trim().to_string();
            app.assistant.chat_input.clear();
            acts.push(Action::AiChatSend(prompt));
        }
        if !app.assistant.chat_turns.is_empty() && ui.small_button("Clear chat").clicked() {
            app.assistant.chat_turns.clear();
            app.assistant.last_error = None;
        }
    });

    // Quick investigative starter chips
    let focus_label = selected_entities
        .first()
        .and_then(|id| case.entity(*id))
        .or_else(|| case.entities.iter().find(|e| e.review.status != ReviewStatus::Rejected))
        .map(|e| e.label.clone());
    if app.assistant.chat_turns.is_empty() && !busy && policy_ok {
        ui.add_space(style::tokens::SP2);
        ui.label(RichText::new("Try asking:").small().color(c(p.text_muted)));
        ui.horizontal_wrapped(|ui| {
            if let Some(target) = focus_label {
                let q = format!("Run a recent news article search on {target}, summarize what you find, and propose any new connected entities for my review.");
                if ui.small_button(format!("Recent news on {}", shorten(&target, 24))).clicked() {
                    acts.push(Action::AiChatSend(q));
                }
            }
            if ui.small_button("Summarize case evidence").clicked() {
                acts.push(Action::AiChatSend("Summarize what the current case evidence shows and highlight key gaps.".into()));
            }
            if ui.small_button("Open web search").clicked() {
                let subj = selected_entities
                    .first()
                    .and_then(|id| case.entity(*id))
                    .map(|e| e.label.as_str())
                    .unwrap_or(&case.name);
                acts.push(Action::AiChatSend(format!(
                    "Run an open web search on {subj} and summarize any connected companies, people, or domains."
                )));
            }
            if !case.evidence.is_empty() && ui.small_button("Suggest connections across evidence").clicked() {
                let evs: Vec<Id> = app.assistant.selected_evidence.into_iter().collect();
                acts.push(Action::AiSuggestConnections {
                    evidence_ids: evs,
                    entity_ids: selected_entities.to_vec(),
                });
            }
        });
    }

    // Chat transcript (newest first so the latest answer is immediately visible)
    for (idx, turn) in app.assistant.chat_turns.iter().enumerate().rev() {
        ui.add_space(style::tokens::SP2);
        ui.separator();
        ui.add_space(style::tokens::SP1);
        ui.label(RichText::new(format!("You: {}", sanitize_display(&turn.user_message))).strong());
        ui.add_space(style::tokens::SP1);

        let out = &turn.outcome;
        ui.horizontal_wrapped(|ui| {
            match out.mode {
                ChatReplyMode::SearchProposed => {
                    style::tag(ui, "AI-generated", p.ai, p.ai_bg);
                    style::tag(ui, "Search approval needed", p.text, p.surface_alt);
                }
                ChatReplyMode::SearchAnalyzed => {
                    style::tag(ui, "AI-generated", p.ai, p.ai_bg);
                    style::tag(ui, &format!("{} search hit(s)", out.search_hits.len()), p.text, p.surface_alt);
                }
                ChatReplyMode::Answered => {
                    style::tag(ui, "AI-generated", p.ai, p.ai_bg);
                }
            }
            if out.dropped_unverified > 0 {
                ui.label(
                    RichText::new(format!("{} dropped (unverified quote)", out.dropped_unverified))
                        .small()
                        .color(c(p.text_muted)),
                );
            }
        });
        if !out.engine_stats.is_empty() {
            ui.add_space(style::tokens::SP1);
            ui.label(
                RichText::new(format!("Engines: {}", out.engine_stats.join(" \u{2022} ")))
                    .small()
                    .color(c(p.text_muted)),
            );
        }
        if !out.search_warnings.is_empty() {
            let prefix = if out.mode == ChatReplyMode::Answered { "Note" } else { "Engine notes" };
            ui.label(RichText::new(format!("{prefix}: {}", out.search_warnings.join("; "))).small().color(c(p.text_muted)));
        }
        if !out.matched_case_entities.is_empty() {
            ui.add_space(style::tokens::SP1);
            ui.label(
                RichText::new(format!("Mentions case entities: {}", out.matched_case_entities.join(", ")))
                    .small()
                    .strong(),
            );
        } else if out.mode == ChatReplyMode::SearchAnalyzed && !out.search_hits.is_empty() {
            ui.add_space(style::tokens::SP1);
            ui.label(RichText::new("No existing case entities mentioned in these search results.").small().color(c(p.text_muted)));
        }
        ui.add_space(style::tokens::SP1);

        if !out.reply_text.is_empty() {
            style::inset(&p).show(ui, |ui| {
                ui.label(&out.reply_text);
            });
        }

        // Proposed searches awaiting approval
        if out.mode == ChatReplyMode::SearchProposed && !out.proposed_searches.is_empty() {
            ui.add_space(style::tokens::SP1);
            style::inset(&p).show(ui, |ui| {
                for q in &out.proposed_searches {
                    ui.label(RichText::new(format!("{}: \u{201c}{}\u{201d}", q.kind.label(), sanitize_display(&q.query))).strong());
                    if !q.rationale.is_empty() {
                        ui.label(RichText::new(&q.rationale).small().color(c(p.text_muted)));
                    }
                }
                ui.add_space(style::tokens::SP1);
                ui.label(
                    RichText::new("Passive public index search (does not contact target directly; results are captured as hashed evidence).")
                        .small()
                        .color(c(p.text_muted)),
                );
                ui.add_space(style::tokens::SP1);
                if ui.add_enabled(!busy && policy_ok, style::primary_button(&p, format!("{} Run search & analyze", icon::GLOBE))).clicked() {
                    acts.push(Action::AiRunSearch {
                        user_message: turn.user_message.clone(),
                        queries: out.proposed_searches.clone(),
                    });
                }
            });
        }

        // Captured search hits (clickable link to open evidence + copy URLs)
        if !out.search_hits.is_empty() {
            ui.add_space(style::tokens::SP1);
            if let Some(ev_id) = out.source_evidence_id {
                if ui.link(format!("{} Inspect captured search evidence", icon::BOOK_OPEN_TEXT)).clicked() {
                    acts.push(Action::Select(ItemRef::Evidence(ev_id), false));
                }
            }
            egui::CollapsingHeader::new(format!("Sources found ({})", out.search_hits.len()))
                .id_salt(("chat_hits", idx))
                .default_open(true)
                .show(ui, |ui| {
                    for hit in &out.search_hits {
                        style::inset(&p).show(ui, |ui| {
                            ui.label(RichText::new(format!("[{}] {}", hit.tag, sanitize_display(&hit.title))).strong());
                            let meta = match &hit.published {
                                Some(dt) => format!("{} \u{2022} {}", sanitize_display(&hit.source), sanitize_display(dt)),
                                None => sanitize_display(&hit.source),
                            };
                            ui.label(RichText::new(meta).small().color(c(p.text_muted)));
                            if !hit.snippet.is_empty() {
                                ui.label(RichText::new(shorten(&sanitize_display(&hit.snippet), 160)).small());
                            }
                            if ui.small_button("Copy URL").clicked() {
                                acts.push(Action::Copy(hit.url.clone()));
                            }
                        });
                        ui.add_space(style::tokens::SP1);
                    }
                });
        }

        // Verified connected entities & relationships from chat / search
        if !out.entities.is_empty() || !out.relationships.is_empty() {
            ui.add_space(style::tokens::SP1);
            let total = out.entities.len() + out.relationships.len();
            if turn.queued_entities {
                ui.label(RichText::new("Sent to Review Queue (accept or reject each item there).").small().color(c(p.text_muted)));
            } else if out.source_evidence_id.is_some()
                && ui
                    .add(style::primary_button(&p, format!("{} Send {} proposed item(s) to Review Queue", icon::CHECK, total)))
                    .clicked()
            {
                acts.push(Action::AiQueueChatEntities(idx));
            }
            ui.add_space(style::tokens::SP1);
            for ent in &out.entities {
                style::inset(&p).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} {} ({})",
                            kind_icon(ent.kind),
                            sanitize_display(ent.label.as_deref().unwrap_or(&ent.value)),
                            ent.kind.label()
                        ))
                        .strong(),
                    );
                    ui.label(RichText::new(format!("\u{201c}{}\u{201d}", shorten(&sanitize_display(&ent.quote), 160))).small().color(c(p.text_muted)));
                });
                ui.add_space(style::tokens::SP1);
            }
            for rel in &out.relationships {
                style::inset(&p).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} {} {} {}",
                            sanitize_display(&rel.from_value),
                            icon::ARROW_RIGHT,
                            sanitize_display(&rel.relation_label),
                            sanitize_display(&rel.to_value)
                        ))
                        .strong(),
                    );
                    ui.label(RichText::new(format!("\u{201c}{}\u{201d}", shorten(&sanitize_display(&rel.quote), 160))).small().color(c(p.text_muted)));
                });
                ui.add_space(style::tokens::SP1);
            }
        }

        // Recommended built-in Bananalyst lookup steps
        if !out.steps.is_empty() {
            ui.add_space(style::tokens::SP1);
            ui.label(RichText::new("Suggested follow-up lookups").small().strong());
            for (si, step) in out.steps.iter().enumerate() {
                render_plan_step(ui, &p, case.settings.quiet_mode, si + 1, step, acts);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn show_tools(
    app: &mut App,
    ui: &mut egui::Ui,
    case: &Case,
    text_evidence: &[&Evidence],
    selected_entities: &[Id],
    busy: bool,
    policy_ok: bool,
    acts: &mut Vec<Action>,
) {
    let p = app.pal;

    // Context picker ("What will be sent")
    style::section(ui, &p, "Context (what will be sent)");
    let ev_label = app
        .assistant
        .selected_evidence
        .and_then(|id| text_evidence.iter().find(|e| e.id == id))
        .map(|e| format!("{} ({})", shorten(&sanitize_display(&e.title), 36), crate::table::human_size(e.size)))
        .unwrap_or_else(|| "No text evidence in case".into());
    egui::ComboBox::from_id_salt("ai_ev_pick")
        .selected_text(ev_label)
        .width(ui.available_width())
        .show_ui(ui, |ui| {
            for ev in text_evidence {
                let lbl = format!("{} ({})", shorten(&sanitize_display(&ev.title), 44), crate::table::human_size(ev.size));
                ui.selectable_value(&mut app.assistant.selected_evidence, Some(ev.id), lbl);
            }
        });

    let size = app.assistant.selected_evidence.and_then(|id| case.evidence_item(id)).map_or(0, |ev| ev.size);
    if size > ai::MAX_AI_EVIDENCE_BYTES as u64 {
        let part = ai::MAX_AI_EVIDENCE_BYTES / 1024;
        ui.label(
            RichText::new(format!("The assistant reads up to {part} KB at a time. It starts at the beginning of this text, and you can let it read on."))
                .small()
                .color(c(p.text_muted)),
        );
    }

    if !case.hypotheses.is_empty() {
        let hyp_label = app
            .assistant
            .selected_hypothesis
            .and_then(|id| case.hypotheses.iter().find(|h| h.id == id))
            .map(|h| shorten(&h.text, 40))
            .unwrap_or_else(|| "Hypothesis: none (optional)".into());
        egui::ComboBox::from_id_salt("ai_hyp_pick")
            .selected_text(hyp_label)
            .width(ui.available_width())
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut app.assistant.selected_hypothesis, None, "None");
                for h in &case.hypotheses {
                    ui.selectable_value(&mut app.assistant.selected_hypothesis, Some(h.id), shorten(&h.text, 52));
                }
            });
    }

    let ev_scope: Vec<Id> = app.assistant.selected_evidence.into_iter().collect();
    let (scope_entities, scope_reason) = ai::resolve_scope_entities(case, selected_entities, &ev_scope, 30);
    let sel_summary = if scope_entities.is_empty() {
        "Entities in scope: none (add an entity to the canvas)".to_string()
    } else {
        let preview: Vec<&str> = scope_entities.iter().take(5).map(|e| e.label.as_str()).collect();
        let tail = if scope_entities.len() > 5 {
            format!(" (+{} more)", scope_entities.len() - 5)
        } else {
            String::new()
        };
        format!(
            "Entities in scope ({}, {}): {}{}",
            scope_entities.len(),
            scope_reason,
            preview.join(", "),
            tail
        )
    };
    ui.label(RichText::new(sel_summary).small().color(c(p.text_muted)));

    // Workflows
    style::section(ui, &p, "Workflows");
    let has_ev = app.assistant.selected_evidence.is_some();
    let has_entities = !case.entities.is_empty();

    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(!busy && has_ev && policy_ok, egui::Button::new(format!("{} Extract entities & links", icon::MAGNIFYING_GLASS)))
            .on_hover_text("Extract entities and relationships from the chosen evidence (aware of existing graph nodes), verifying every quote verbatim")
            .clicked()
        {
            if let Some(ev_id) = app.assistant.selected_evidence {
                acts.push(Action::AiExtract { evidence_id: ev_id, from: 0 });
            }
        }
        if ui
            .add_enabled(!busy && has_ev && policy_ok, egui::Button::new(format!("{} Suggest connections", icon::LINK_SIMPLE)))
            .on_hover_text("Compare up to 6 recent text evidence items against the case graph and propose quote-verified cross-document links")
            .clicked()
        {
            let evs: Vec<Id> = app.assistant.selected_evidence.into_iter().collect();
            acts.push(Action::AiSuggestConnections {
                evidence_ids: evs,
                entity_ids: selected_entities.to_vec(),
            });
        }
        if ui
            .add_enabled(!busy && (has_ev || !selected_entities.is_empty()) && policy_ok, egui::Button::new(format!("{} Draft cited claims", icon::BOOK_OPEN_TEXT)))
            .on_hover_text("Draft a cited summary and candidate unreviewed claims locked to verbatim quotes")
            .clicked()
        {
            let evs: Vec<Id> = app.assistant.selected_evidence.into_iter().collect();
            acts.push(Action::AiDraftClaims {
                evidence_ids: evs,
                from: 0,
                entity_ids: selected_entities.to_vec(),
                hypothesis_id: app.assistant.selected_hypothesis,
            });
        }
        if ui
            .add_enabled(!busy && has_entities && policy_ok, egui::Button::new(format!("{} Propose lookup plan", icon::PATH)))
            .on_hover_text("Propose step-by-step lookups for the entities in scope above (obeys Quiet mode)")
            .clicked()
        {
            acts.push(Action::AiProposePlan {
                entity_ids: selected_entities.to_vec(),
                evidence_id: app.assistant.selected_evidence,
            });
        }
    });

    ui.horizontal(|ui| {
        if app.assistant.target_language.is_empty() {
            app.assistant.target_language = "English".into();
        }
        ui.add(egui::TextEdit::singleline(&mut app.assistant.target_language).hint_text("Target language").desired_width(110.0));
        if ui
            .add_enabled(!busy && has_ev && policy_ok, egui::Button::new(format!("{} Translate evidence", icon::GLOBE)))
            .on_hover_text("Translate the chosen text evidence without altering original bytes")
            .clicked()
        {
            if let Some(ev_id) = app.assistant.selected_evidence {
                let lang = app.assistant.language().to_string();
                acts.push(Action::AiTranslate { evidence_id: ev_id, from: 0, target_language: lang });
            }
        }
    });

    // Verified output cards
    if let Some(outcome) = app.assistant.last_outcome.clone() {
        ui.add_space(style::tokens::SP2);
        style::section(ui, &p, "Results (citation-verified)");
        let audit = outcome.audit();
        ui.horizontal_wrapped(|ui| {
            style::tag(ui, "AI-generated", p.ai, p.ai_bg);
            let mut note = format!("{} verified", audit.verified_count);
            if audit.dropped_count > 0 {
                note.push_str(&format!(" \u{2022} {} dropped (unverified)", audit.dropped_count));
            }
            ui.label(RichText::new(note).small().color(c(p.text_muted)));
        });
        for notice in audit.read_notices() {
            ui.label(RichText::new(notice).small());
        }
        if let Some((label, hover, next)) = read_on(&app.assistant, &outcome, selected_entities) {
            let button = egui::Button::new(format!("{} {label}", icon::ARROW_RIGHT));
            if ui.add_enabled(!busy && policy_ok, button).on_hover_text(hover).clicked() {
                acts.extend(next);
            }
        }
        ui.add_space(style::tokens::SP1);

        match outcome {
            AiOutcome::Extracted(out) => {
                if out.entities.is_empty() && out.relationships.is_empty() {
                    ui.label(RichText::new("No entities or links passed verbatim quote verification.").small().color(c(p.text_muted)));
                } else {
                    if !app.assistant.queued_extraction {
                        if ui.add(style::primary_button(&p, format!("{} Send {} item(s) to Review Queue", icon::CHECK, out.entities.len() + out.relationships.len()))).clicked() {
                            acts.push(Action::AiQueueExtraction);
                        }
                    } else {
                        ui.label(RichText::new("Sent to Review Queue (accept or reject each item there).").small().color(c(p.text_muted)));
                    }
                    ui.add_space(style::tokens::SP1);
                    for ent in &out.entities {
                        style::inset(&p).show(ui, |ui| {
                            ui.label(RichText::new(format!("{} {} ({})", kind_icon(ent.kind), sanitize_display(ent.label.as_deref().unwrap_or(&ent.value)), ent.kind.label())).strong());
                            ui.label(RichText::new(format!("\u{201c}{}\u{201d}", shorten(&sanitize_display(&ent.quote), 160))).small().color(c(p.text_muted)));
                        });
                        ui.add_space(style::tokens::SP1);
                    }
                    for rel in &out.relationships {
                        style::inset(&p).show(ui, |ui| {
                            ui.label(RichText::new(format!("{} {} {} {}", sanitize_display(&rel.from_value), icon::ARROW_RIGHT, sanitize_display(&rel.relation_label), sanitize_display(&rel.to_value))).strong());
                            ui.label(RichText::new(format!("\u{201c}{}\u{201d}", shorten(&sanitize_display(&rel.quote), 160))).small().color(c(p.text_muted)));
                        });
                        ui.add_space(style::tokens::SP1);
                    }
                }
            }
            AiOutcome::SuggestedConnections(out) => {
                if !out.summary.is_empty() {
                    style::inset(&p).show(ui, |ui| {
                        ui.label(RichText::new("Cross-evidence connections").strong());
                        ui.label(&out.summary);
                    });
                    ui.add_space(style::tokens::SP1);
                }
                if !out.evidence_titles.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Sources:").small().color(c(p.text_muted)));
                        for (i, (eid, title)) in out.evidence_titles.iter().enumerate() {
                            if ui
                                .link(RichText::new(format!("[E{}] {}", i + 1, shorten(&sanitize_display(title), 28))).small())
                                .on_hover_text("Inspect this evidence item")
                                .clicked()
                            {
                                acts.push(Action::Select(ItemRef::Evidence(*eid), false));
                            }
                        }
                    });
                    ui.add_space(style::tokens::SP1);
                }
                if out.entities.is_empty() && out.relationships.is_empty() {
                    ui.label(RichText::new("No cross-evidence entities or links passed verbatim quote verification.").small().color(c(p.text_muted)));
                } else {
                    if !app.assistant.queued_connections {
                        if ui
                            .add(style::primary_button(
                                &p,
                                format!("{} Send {} item(s) to Review Queue", icon::CHECK, out.entities.len() + out.relationships.len()),
                            ))
                            .clicked()
                        {
                            acts.push(Action::AiQueueConnections);
                        }
                    } else {
                        ui.label(RichText::new("Sent to Review Queue (accept or reject each item there).").small().color(c(p.text_muted)));
                    }
                    ui.add_space(style::tokens::SP1);
                    let ev_title = |eid: Option<Id>| -> Option<String> {
                        let id = eid?;
                        out.evidence_titles.iter().find(|(x, _)| *x == id).map(|(_, t)| shorten(&sanitize_display(t), 36))
                    };
                    for ent in &out.entities {
                        style::inset(&p).show(ui, |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} {} ({})",
                                    kind_icon(ent.kind),
                                    sanitize_display(ent.label.as_deref().unwrap_or(&ent.value)),
                                    ent.kind.label()
                                ))
                                .strong(),
                            );
                            let src_suffix = ev_title(ent.evidence_id).map(|t| format!(" \u{2014} {t}")).unwrap_or_default();
                            ui.label(
                                RichText::new(format!("\u{201c}{}\u{201d}{src_suffix}", shorten(&sanitize_display(&ent.quote), 150)))
                                    .small()
                                    .color(c(p.text_muted)),
                            );
                        });
                        ui.add_space(style::tokens::SP1);
                    }
                    for rel in &out.relationships {
                        style::inset(&p).show(ui, |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} {} {} {}",
                                    sanitize_display(&rel.from_value),
                                    icon::ARROW_RIGHT,
                                    sanitize_display(&rel.relation_label),
                                    sanitize_display(&rel.to_value)
                                ))
                                .strong(),
                            );
                            let src_suffix = ev_title(rel.evidence_id).map(|t| format!(" \u{2014} {t}")).unwrap_or_default();
                            ui.label(
                                RichText::new(format!("\u{201c}{}\u{201d}{src_suffix}", shorten(&sanitize_display(&rel.quote), 150)))
                                    .small()
                                    .color(c(p.text_muted)),
                            );
                        });
                        ui.add_space(style::tokens::SP1);
                    }
                }
            }
            AiOutcome::DraftedClaims(out) => {
                if !out.summary.is_empty() {
                    style::inset(&p).show(ui, |ui| {
                        ui.label(RichText::new("Summary").strong());
                        ui.label(&out.summary);
                    });
                    ui.add_space(style::tokens::SP1);
                }
                if out.claims.is_empty() {
                    ui.label(RichText::new("No candidate claims passed verbatim quote verification.").small().color(c(p.text_muted)));
                }
                for (idx, cl) in out.claims.iter().enumerate() {
                    style::inset(&p).show(ui, |ui| {
                        ui.label(RichText::new(&cl.text).strong());
                        ui.label(RichText::new(format!("Suggested confidence: {}", cl.confidence.describe())).small().color(c(p.text_muted)));
                        for cit in &cl.citations {
                            ui.label(
                                RichText::new(format!("\u{201c}{}\u{201d} ({})", shorten(&sanitize_display(&cit.quote), 160), shorten(&sanitize_display(&cit.evidence_title), 40)))
                                    .small()
                                    .color(c(p.text_muted)),
                            );
                        }
                        ui.add_space(style::tokens::SP1);
                        if app.assistant.added_claims.contains(&idx) {
                            ui.label(RichText::new("Added as unreviewed claim (review in Findings before reporting).").small().color(c(p.text_muted)));
                        } else if ui.small_button(format!("{} Add as unreviewed claim", icon::PLUS)).clicked() {
                            acts.push(Action::AiAddClaim(idx));
                        }
                    });
                    ui.add_space(style::tokens::SP1);
                }
            }
            AiOutcome::ProposedPlan(out) => {
                if !out.overview.is_empty() {
                    ui.label(&out.overview);
                    ui.add_space(style::tokens::SP1);
                }
                if out.steps.is_empty() {
                    ui.label(RichText::new("No valid lookup steps matched available lookups and selected item types.").small().color(c(p.text_muted)));
                }
                for (i, step) in out.steps.iter().enumerate() {
                    render_plan_step(ui, &p, case.settings.quiet_mode, i + 1, step, acts);
                }
            }
            AiOutcome::Translated(out) => {
                ui.label(RichText::new(format!("{} {} {}", out.source_language, icon::ARROW_RIGHT, out.target_language)).small().color(c(p.text_muted)));
                style::inset(&p).show(ui, |ui| {
                    egui::ScrollArea::vertical().id_salt("ai_trans_scroll").max_height(240.0).show(ui, |ui| {
                        ui.label(&out.translated_text);
                    });
                });
                for n in &out.notes {
                    ui.label(RichText::new(n).small().color(c(p.text_muted)));
                }
                ui.add_space(style::tokens::SP1);
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button("Copy translation").clicked() {
                        acts.push(Action::Copy(out.translated_text.clone()));
                    }
                    if app.assistant.saved_translation {
                        ui.label(RichText::new("Saved as AI translation evidence.").small().color(c(p.text_muted)));
                    } else if ui.small_button(format!("{} Save as AI translation evidence", icon::FLOPPY_DISK)).clicked() {
                        acts.push(Action::AiSaveTranslation);
                    }
                });
            }
            AiOutcome::StressTested(out) => {
                let (v_fg, v_bg) = match out.verdict {
                    ai::ClaimStressVerdict::WellSupported => (p.cat_money, p.cat_money_bg),
                    ai::ClaimStressVerdict::Overstated | ai::ClaimStressVerdict::WeaklySourced => (p.unreviewed, p.unreviewed_bg),
                    ai::ClaimStressVerdict::Contradicted => (p.risk, p.risk_bg),
                };
                ui.horizontal_wrapped(|ui| {
                    style::tag(ui, out.verdict.label(), v_fg, v_bg);
                    ui.label(RichText::new("Fresh-context SIFT check (advisory only)").small().color(c(p.text_muted)));
                });
                ui.add_space(style::tokens::SP1);
                style::inset(&p).show(ui, |ui| {
                    ui.label(RichText::new(format!("Claim: {}", shorten(&sanitize_display(&out.claim_text), 140))).small().color(c(p.text_muted)));
                    ui.add_space(style::tokens::SP1);
                    ui.label(&out.summary);
                    if let Some(sugg) = out.suggested_confidence {
                        ui.add_space(style::tokens::SP1);
                        ui.label(
                            RichText::new(format!(
                                "Suggested confidence: {} (current: {} — unchanged unless you edit it)",
                                sugg.describe(),
                                out.original_confidence.describe()
                            ))
                            .small()
                            .strong(),
                        );
                    }
                });
                if !out.sources.is_empty() {
                    ui.add_space(style::tokens::SP1);
                    style::inset(&p).show(ui, |ui| {
                        ui.label(RichText::new("Sources inspected (click to open raw evidence)").small().strong());
                        for src in &out.sources {
                            ui.horizontal_wrapped(|ui| {
                                style::tag(ui, &src.tag, p.text, p.surface);
                                if ui
                                    .link(shorten(&sanitize_display(&src.title), 46))
                                    .on_hover_text("Open this evidence item in the Inspector")
                                    .clicked()
                                {
                                    acts.push(Action::Select(ItemRef::Evidence(src.evidence_id), false));
                                }
                                let extra = if src.left_out {
                                    " \u{2022} not read"
                                } else if src.readable_text {
                                    ""
                                } else {
                                    " \u{2022} binary/caption"
                                };
                                ui.label(
                                    RichText::new(format!("({} \u{2022} grade {}{extra})", src.kind_label, src.grade_code))
                                        .small()
                                        .color(c(p.text_muted)),
                                );
                            });
                        }
                    });
                }
                for iss in &out.issues {
                    ui.add_space(style::tokens::SP1);
                    style::inset(&p).show(ui, |ui| {
                        ui.label(RichText::new(sanitize_display(&iss.category)).small().strong());
                        ui.label(RichText::new(sanitize_display(&iss.detail)).small());
                    });
                }
                ui.add_space(style::tokens::SP1);
                egui::CollapsingHeader::new(RichText::new("Inspect exact prompt sent to model").small().color(c(p.text_muted)))
                    .id_salt(("sift_prompt", out.claim_id, &out.audit.prompt_sha256))
                    .show(ui, |ui| {
                        style::inset(&p).show(ui, |ui| {
                            egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(sanitize_display(&out.audit.prompt_text))
                                            .font(style::mono(style::text::CAPTION)),
                                    )
                                    .wrap(),
                                );
                            });
                        });
                    });
                ui.add_space(style::tokens::SP1);
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button("Inspect claim").clicked() {
                        acts.push(Action::Select(ItemRef::Claim(out.claim_id), false));
                    }
                    if app.assistant.saved_stress_test {
                        ui.label(RichText::new("Appended to claim notes.").small().color(c(p.text_muted)));
                    } else if ui.small_button(format!("{} Append check to claim notes", icon::NOTE)).clicked() {
                        acts.push(Action::AiAppendStressTestToNotes);
                    }
                });
            }
            AiOutcome::Chat(_) => {}
        }
    }
}

/// How to go on with a text of which the assistant has read only a part: the
/// label and the explanation of the button, and what it does. The next answer
/// takes the place of this one on screen, so what this one found is kept first.
fn read_on(state: &AssistantState, outcome: &AiOutcome, selected_entities: &[Id]) -> Option<(&'static str, &'static str, Vec<Action>)> {
    let read = outcome.audit().read.first()?;
    let (evidence_id, from) = (read.evidence_id, read.rest()?);
    let (label, hover) = ("Read on", "Go on with the next part of this text");
    match outcome {
        AiOutcome::Extracted(out) => {
            let next = Action::AiExtract { evidence_id, from };
            if state.queued_extraction || (out.entities.is_empty() && out.relationships.is_empty()) {
                Some((label, hover, vec![next]))
            } else {
                Some(("Send these to the Review Queue and read on", hover, vec![Action::AiQueueExtraction, next]))
            }
        }
        AiOutcome::Translated(out) => {
            let next = Action::AiTranslate { evidence_id, from, target_language: out.target_language.clone() };
            if state.saved_translation {
                Some((label, hover, vec![next]))
            } else {
                Some(("Save this part and read on", hover, vec![Action::AiSaveTranslation, next]))
            }
        }
        AiOutcome::DraftedClaims(_) => Some((
            label,
            "Go on with the next part of this text. Add the claims you want to keep first: the next answer takes their place.",
            vec![Action::AiDraftClaims {
                evidence_ids: vec![evidence_id],
                from,
                entity_ids: selected_entities.to_vec(),
                hypothesis_id: state.selected_hypothesis,
            }],
        )),
        AiOutcome::ProposedPlan(_) | AiOutcome::StressTested(_) | AiOutcome::SuggestedConnections(_) | AiOutcome::Chat(_) => None,
    }
}

/// Clean card for a lookup plan step: full-width title on row 1, rationale on
/// row 2, and un-stretched `Passive`/`Contacts target` pill + `Run step` button
/// cleanly aligned on row 3.
fn render_plan_step(
    ui: &mut egui::Ui,
    p: &bananalyst_core::theme::Palette,
    quiet_mode: bool,
    num: usize,
    step: &ai::VerifiedPlanStep,
    acts: &mut Vec<Action>,
) {
    style::inset(p).show(ui, |ui| {
        ui.label(RichText::new(format!("{num}. {} on {}", step.lookup_name, shorten(&sanitize_display(&step.entity_label), 42))).strong());
        ui.label(RichText::new(&step.rationale).small().color(c(p.text_muted)));
        ui.add_space(style::tokens::SP1);
        ui.horizontal_wrapped(|ui| {
            let quiet_now = quiet_mode && step.contacts_target;
            if quiet_now {
                style::tag(ui, "Blocked by Quiet mode", p.risk, p.risk_bg);
            } else {
                if ui.small_button(format!("{} Run step", icon::PLAY)).clicked() {
                    acts.push(Action::RunLookup(step.lookup_id.clone(), vec![ItemRef::Entity(step.entity_id)]));
                }
                if step.contacts_target {
                    style::tag(ui, "Contacts target", p.risk, p.risk_bg);
                } else {
                    style::tag(ui, "Passive", p.text_muted, p.surface_alt);
                }
            }
        });
    });
    ui.add_space(style::tokens::SP1);
}
