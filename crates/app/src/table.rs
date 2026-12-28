//! The Table: a sortable, filterable list of everything in the case.

use bananalyst_core::case::ItemRef;
use bananalyst_core::model::*;
use bananalyst_core::util::{rfc3339, short_hash, shorten};
use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};

use crate::app::{Action, App};
use crate::style::{self, c};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Tab {
    #[default]
    Entities,
    Relationships,
    Evidence,
}

#[derive(Clone, PartialEq, Eq)]
struct TableCacheKey {
    sig: usize,
    tab: Tab,
    filter: String,
    kind: Option<EntityKind>,
    status: Option<ReviewStatus>,
    sort_col: usize,
    sort_desc: bool,
}

#[derive(Default)]
pub struct TableState {
    pub tab: Tab,
    pub filter: String,
    pub kind: Option<EntityKind>,
    pub status: Option<ReviewStatus>,
    pub sort_col: usize,
    pub sort_desc: bool,
    cache: Option<(TableCacheKey, Vec<Row>)>,
}

struct Row {
    item: ItemRef,
    kind: Option<EntityKind>,
    cells: Vec<String>,
    sort_keys: Vec<String>,
    status: Option<ReviewStatus>,
    ai: bool,
    watch: bool,
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let p = app.pal;
    let Some(doc) = &app.doc else { return };
    let case = &doc.case;
    let sig = doc.sig();
    let ts = &mut app.table;

    ui.horizontal(|ui| {
        style::segmented_bar(ui, &p, |ui| {
            for (t, label, n) in [
                (Tab::Entities, "Entities", case.entities.len()),
                (Tab::Relationships, "Relationships", case.relationships.len()),
                (Tab::Evidence, "Evidence", case.evidence.len()),
            ] {
                if style::segmented_tab(ui, &p, ts.tab == t, &format!("{label} ({n})")).clicked() {
                    ts.tab = t;
                    ts.sort_col = 0;
                }
            }
        });
    });
    ui.add_space(2.0);
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(&mut ts.filter).hint_text(format!("{} Filter any column\u{2026}", egui_phosphor::regular::MAGNIFYING_GLASS)).desired_width(240.0));
        if ts.tab == Tab::Entities {
            let sel_text: egui::WidgetText = match ts.kind {
                Some(k) => style::kind_label_job(&p, k, k.label(), style::text::CONTROL).into(),
                None => "Any type".into(),
            };
            egui::ComboBox::from_id_salt("kind_filter").selected_text(sel_text).show_ui(ui, |ui| {
                ui.selectable_value(&mut ts.kind, None, "Any type");
                for k in EntityKind::ALL {
                    ui.selectable_value(&mut ts.kind, Some(k), style::kind_label_job(&p, k, k.label(), style::text::CONTROL));
                }
            });
        }
        if ts.tab != Tab::Evidence {
            egui::ComboBox::from_id_salt("status_filter").selected_text(ts.status.map(|s| s.label()).unwrap_or("Any status")).show_ui(ui, |ui| {
                ui.selectable_value(&mut ts.status, None, "Any status");
                for s in [ReviewStatus::Unreviewed, ReviewStatus::Confirmed, ReviewStatus::SecondReviewConfirmed, ReviewStatus::Rejected] {
                    ui.selectable_value(&mut ts.status, Some(s), s.label());
                }
            });
        }
        let status_active = ts.tab != Tab::Evidence && ts.status.is_some();
        let filtered = !ts.filter.is_empty() || (ts.tab == Tab::Entities && ts.kind.is_some()) || status_active;
        if filtered && ui.add(style::tool_button("Clear")).on_hover_text("Clear every filter").clicked() {
            ts.filter.clear();
            ts.kind = None;
            ts.status = None;
        }
    });
    ui.add_space(style::tokens::SP1);

    let headers: Vec<&str> = match ts.tab {
        Tab::Entities => vec!["Name", "Type", "Status", "Grade", "Obtained by", "Added", "Flags"],
        Tab::Relationships => vec!["From", "Link", "To", "Status", "Grade", "Obtained by", "Amount"],
        Tab::Evidence => vec!["Title", "Kind", "SHA-256", "Size", "Retrieved", "URL", "Time-stamp"],
    };

    let cache_key = TableCacheKey {
        sig,
        tab: ts.tab,
        filter: ts.filter.clone(),
        kind: ts.kind,
        status: ts.status,
        sort_col: ts.sort_col,
        sort_desc: ts.sort_desc,
    };
    let needs_rebuild = ts.cache.as_ref().map(|(k, _)| k != &cache_key).unwrap_or(true);
    if needs_rebuild {
        let name_of = |id: Id| case.entity(id).map(|e| e.label.clone()).unwrap_or_else(|| "(missing)".into());
        let mut rows: Vec<Row> = match ts.tab {
            Tab::Entities => case
                .entities
                .iter()
                .filter(|e| ts.kind.map(|k| e.kind == k).unwrap_or(true))
                .map(|e| {
                    let watch = app.watch.contains_key(&(e.kind, e.value.clone()));
                    let mut flags = Vec::new();
                    if watch {
                        flags.push("watch-list");
                    }
                    if e.ai_generated() {
                        flags.push("AI");
                    }
                    let added = rfc3339(&e.created_at);
                    let obtained = e.provenance.first().map(|p| p.describe()).unwrap_or_default();
                    let flags_s = flags.join(", ");
                    let cells = vec![
                        e.label.clone(),
                        e.kind.label().into(),
                        e.review.status.label().into(),
                        e.grading.code(),
                        obtained.clone(),
                        added[..16.min(added.len())].replace('T', " "),
                        flags_s.clone(),
                    ];
                    let sort_keys = vec![
                        e.label.to_lowercase(),
                        e.kind.label().to_lowercase(),
                        e.review.status.label().to_lowercase(),
                        e.grading.code(),
                        obtained.to_lowercase(),
                        added,
                        flags_s.to_lowercase(),
                    ];
                    Row { item: ItemRef::Entity(e.id), kind: Some(e.kind), cells, sort_keys, status: Some(e.review.status), ai: e.ai_generated(), watch }
                })
                .collect(),
            Tab::Relationships => case
                .relationships
                .iter()
                .map(|r| {
                    let from_name = name_of(r.from);
                    let link_label = rel::label(&r.kind);
                    let to_name = name_of(r.to);
                    let obtained = r.provenance.first().map(|p| p.describe()).unwrap_or_default();
                    let amount = r.amount.as_ref().map(|a| format!("{} {}", a.value, a.asset)).unwrap_or_default();
                    let cells = vec![
                        from_name,
                        link_label,
                        to_name,
                        r.review.status.label().into(),
                        r.grading.code(),
                        obtained,
                        amount,
                    ];
                    let sort_keys = cells.iter().map(|c| c.to_lowercase()).collect();
                    Row { item: ItemRef::Relationship(r.id), kind: None, cells, sort_keys, status: Some(r.review.status), ai: r.ai_generated(), watch: false }
                })
                .collect(),
            Tab::Evidence => case
                .evidence
                .iter()
                .map(|e| {
                    let when = rfc3339(&e.retrieved_at);
                    let url = e.url.clone().unwrap_or_default();
                    let stamp = if e.timestamp.is_some() { "RFC 3161".to_string() } else { String::new() };
                    let cells = vec![
                        e.title.clone(),
                        e.kind.label().into(),
                        short_hash(&e.sha256),
                        human_size(e.size),
                        when[..19.min(when.len())].replace('T', " "),
                        url.clone(),
                        stamp.clone(),
                    ];
                    let sort_keys = vec![
                        e.title.to_lowercase(),
                        e.kind.label().to_lowercase(),
                        e.sha256.clone(),
                        format!("{:020}", e.size),
                        when,
                        url.to_lowercase(),
                        stamp.to_lowercase(),
                    ];
                    Row { item: ItemRef::Evidence(e.id), kind: None, cells, sort_keys, status: None, ai: false, watch: false }
                })
                .collect(),
        };
        let needle = ts.filter.to_lowercase();
        let status_filter = if ts.tab == Tab::Evidence { None } else { ts.status };
        rows.retain(|r| {
            (needle.is_empty() || r.cells.iter().any(|c| c.to_lowercase().contains(&needle)))
                && status_filter.map(|s| r.status == Some(s)).unwrap_or(true)
        });
        let col = ts.sort_col;
        rows.sort_by(|a, b| {
            let ka = a.sort_keys.get(col).map(String::as_str).unwrap_or("");
            let kb = b.sort_keys.get(col).map(String::as_str).unwrap_or("");
            ka.cmp(kb)
        });
        if ts.sort_desc {
            rows.reverse();
        }
        ts.cache = Some((cache_key, rows));
    }
    let rows = &ts.cache.as_ref().expect("cached above").1;

    let selection = app.selection.clone();
    let mut clicked: Option<(ItemRef, bool)> = None;
    let mut sort_click: Option<usize> = None;
    let mods = ui.input(|i| i.modifiers);
    let widths = [148.0, 90.0, 76.0, 44.0, 118.0, 104.0, 68.0];
    egui::ScrollArea::horizontal().auto_shrink([false, false]).show(ui, |ui| {
        // Banana yellow is reserved for selected items (Table rows & Canvas nodes).
        ui.visuals_mut().selection.bg_fill = c(p.row_selected);
        let mut tb = TableBuilder::new(ui).striped(true).resizable(true).cell_layout(egui::Layout::left_to_right(egui::Align::Center));
        for (i, w) in widths.iter().enumerate() {
            tb = if i == widths.len() - 1 {
                tb.column(Column::remainder().at_least(*w).clip(true))
            } else {
                tb.column(Column::initial(*w).at_least(44.0).clip(true))
            };
        }
        tb.header(26.0, |mut h| {
            for (i, title) in headers.iter().enumerate() {
                h.col(|ui| {
                    let arrow = if ts.sort_col == i { if ts.sort_desc { format!(" {}", egui_phosphor::regular::CARET_DOWN) } else { format!(" {}", egui_phosphor::regular::CARET_UP) } } else { String::new() };
                    if ui
                        .add(egui::Button::new(RichText::new(format!("{title}{arrow}")).font(style::semibold(style::text::FOOTNOTE)).color(c(p.text_muted))).frame(false))
                        .on_hover_text(format!("Sort by {title}"))
                        .clicked()
                    {
                        sort_click = Some(i);
                    }
                });
            }
        })
        .body(|body| {
            body.rows(26.0, rows.len(), |mut row| {
                let r = &rows[row.index()];
                let sel = selection.contains(&r.item);
                row.set_selected(sel);
                for (i, cell) in r.cells.iter().enumerate() {
                    row.col(|ui| {
                        let resp = if i == 1 {
                            if let Some(k) = r.kind {
                                if sel {
                                    let text = RichText::new(format!("{} {}", style::kind_icon(k), shorten(cell, 80))).color(c(p.text));
                                    ui.add(egui::Label::new(text).sense(egui::Sense::click()).truncate())
                                } else {
                                    let job = style::kind_label_job(&p, k, &shorten(cell, 80), style::text::BODY);
                                    ui.add(egui::Label::new(job).sense(egui::Sense::click()).truncate())
                                }
                            } else {
                                ui.add(egui::Label::new(RichText::new(shorten(cell, 80))).sense(egui::Sense::click()).truncate())
                            }
                        } else {
                            let mut text = RichText::new(shorten(cell, 80));
                            // On a selected row everything is plain text colour: meaning
                            // colours would drop below 4.5:1 on the selection fill, and the
                            // Status and Flags columns already say it in words.
                            if sel {
                                text = text.color(c(p.text));
                            } else if i == 0 {
                                if r.watch {
                                    text = text.color(c(p.risk));
                                } else if r.ai {
                                    text = text.color(c(p.ai));
                                }
                            }
                            if !sel && Some(i) == r.status.map(|_| if matches!(r.item, ItemRef::Relationship(_)) { 3 } else { 2 }) && r.status == Some(ReviewStatus::Unreviewed) {
                                text = text.color(c(p.unreviewed));
                            }
                            ui.add(egui::Label::new(text).sense(egui::Sense::click()).truncate())
                        };
                        if resp.clicked() {
                            clicked = Some((r.item, mods.command || mods.shift));
                        }
                    });
                }
            });
        });
    });
    if let Some(i) = sort_click {
        if ts.sort_col == i {
            ts.sort_desc = !ts.sort_desc;
        } else {
            ts.sort_col = i;
            ts.sort_desc = false;
        }
    }
    if let Some((item, add)) = clicked {
        app.actions.push(Action::Select(item, add));
    }
}

pub fn human_size(n: u64) -> String {
    match n {
        0..=1023 => format!("{n} B"),
        1024..=1_048_575 => format!("{:.1} KB", n as f64 / 1024.0),
        _ => format!("{:.1} MB", n as f64 / 1_048_576.0),
    }
}
