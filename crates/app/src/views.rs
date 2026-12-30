//! The Timeline, Money Flow and Report views. They read the same case as the
//! canvas; selecting in them selects on the canvas.

use std::collections::{HashMap, HashSet, VecDeque};

use bananalyst_core::case::{Case, ItemRef};
use bananalyst_core::model::*;
use bananalyst_core::report::{plain_text, table_cells};
use bananalyst_core::util::shorten;
use chrono::{DateTime, NaiveDate, Utc};
use eframe::egui::{self, Align2, Pos2, RichText, Sense, Stroke, Vec2};
use egui_phosphor::regular as icon;

use crate::app::{Action, App, Tone};
use crate::style::{self, c, kind_icon};

struct FlowGraphCache {
    flows: Vec<Flow>,
    hop: HashMap<Id, i32>,
    lo: i32,
    hi: i32,
    columns: Vec<(i32, Vec<Id>)>,
    list_indices: Vec<usize>,
}

#[derive(Default)]
pub struct ViewsState {
    /// Timeline: visible range as (start, seconds per pixel); None = fit.
    pub t_start: Option<f64>,
    pub t_scale: f64,
    /// The analyst has zoomed or panned (otherwise the axis fits the items).
    pub t_manual: bool,
    /// Timeline date-range and keyword filters.
    pub t_from: String,
    pub t_to: String,
    pub t_query: String,
    /// Money Flow zoom & pan transform (zoom 0.0 -> default 1.0).
    pub flow_zoom: f32,
    pub flow_pan: Vec2,
    pub report_cache: Option<(usize, String)>,
    dated_cache: Option<(usize, Vec<Dated>)>,
    flow_cache: Option<(usize, Option<Id>, FlowGraphCache)>,
}

/// Something dated, for the Timeline.
pub struct Dated {
    pub at: DateTime<Utc>,
    pub items: Vec<Id>,
    pub kind: EntityKind,
    pub label: String,
}

fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    let head: String = s.chars().take(10).collect();
    NaiveDate::parse_from_str(&head, "%Y-%m-%d").ok().and_then(|d| d.and_hms_opt(0, 0, 0)).map(|d| d.and_utc())
}

/// Every dated thing in the case: links with a time (transactions, events)
/// and items with a date property (creation dates, first seen, transaction time).
/// Rejected entities and relationships are excluded.
pub fn dated(case: &Case) -> Vec<Dated> {
    let mut out = Vec::new();
    for r in &case.relationships {
        if r.review.status == ReviewStatus::Rejected {
            continue;
        }
        let (Some(a), Some(b)) = (case.entity(r.from), case.entity(r.to)) else {
            continue;
        };
        if a.review.status == ReviewStatus::Rejected || b.review.status == ReviewStatus::Rejected {
            continue;
        }
        if let Some(t) = r.occurred_at {
            let amount = r.amount.as_ref().map(|am| format!(" {} {}", am.value, am.asset)).unwrap_or_default();
            out.push(Dated {
                at: t,
                items: vec![r.from, r.to],
                kind: EntityKind::Transaction,
                label: format!("{} {} {}{amount}", shorten(&a.label, 24), icon::ARROW_RIGHT, shorten(&b.label, 24)),
            });
        }
    }
    for e in &case.entities {
        if e.review.status == ReviewStatus::Rejected {
            continue;
        }
        for p in &e.properties {
            let k = p.key.to_ascii_lowercase();
            let is_date = k == "time" || k.ends_with("date") || k.ends_with("_date") || k.contains("first_seen") || k.contains("last_seen") || k.contains("registration") || k == "occurred_at";
            if !is_date {
                continue;
            }
            if let Some(t) = parse_time(&p.value) {
                out.push(Dated { at: t, items: vec![e.id], kind: e.kind, label: format!("{}: {}", shorten(&e.label, 30), p.key) });
            }
        }
    }
    out.sort_by_key(|d| d.at);
    out
}

pub fn timeline(app: &mut App, ui: &mut egui::Ui) {
    let p = app.pal;
    let Some(doc) = &app.doc else { return };
    let sig = doc.sig();
    let case = &doc.case;
    if app.views.dated_cache.as_ref().map(|(s, _)| *s != sig).unwrap_or(true) {
        app.views.dated_cache = Some((sig, dated(case)));
    }
    let total_items = app.views.dated_cache.as_ref().expect("cached").1.len();
    let mut filter_changed = false;
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("From").small().color(c(p.text_muted)));
        if ui
            .add(egui::TextEdit::singleline(&mut app.views.t_from).hint_text("YYYY-MM-DD").desired_width(92.0))
            .changed()
        {
            filter_changed = true;
        }
        ui.label(RichText::new("To").small().color(c(p.text_muted)));
        if ui
            .add(egui::TextEdit::singleline(&mut app.views.t_to).hint_text("YYYY-MM-DD").desired_width(92.0))
            .changed()
        {
            filter_changed = true;
        }
        if ui
            .add(egui::TextEdit::singleline(&mut app.views.t_query).hint_text("Filter timeline\u{2026}").desired_width(140.0))
            .changed()
        {
            filter_changed = true;
        }
        let has_filter = !app.views.t_from.trim().is_empty()
            || !app.views.t_to.trim().is_empty()
            || !app.views.t_query.trim().is_empty();
        if has_filter && ui.small_button("Clear").clicked() {
            app.views.t_from.clear();
            app.views.t_to.clear();
            app.views.t_query.clear();
            filter_changed = true;
        }
        if ui.add(style::tool_button(format!("{} Fit", icon::ARROWS_OUT))).clicked() {
            app.views.t_start = None;
            app.views.t_manual = false;
        }
    });
    if filter_changed {
        app.views.t_start = None;
        app.views.t_manual = false;
    }

    let from_dt = NaiveDate::parse_from_str(app.views.t_from.trim(), "%Y-%m-%d")
        .ok()
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|d| d.and_utc());
    let to_dt = NaiveDate::parse_from_str(app.views.t_to.trim(), "%Y-%m-%d")
        .ok()
        .and_then(|d| d.and_hms_opt(23, 59, 59))
        .map(|d| d.and_utc());
    let q_lower = app.views.t_query.trim().to_lowercase();
    let visible_indices: Vec<usize> = app
        .views
        .dated_cache
        .as_ref()
        .expect("cached")
        .1
        .iter()
        .enumerate()
        .filter(|(_, d)| {
            if let Some(f) = from_dt {
                if d.at < f {
                    return false;
                }
            }
            if let Some(t) = to_dt {
                if d.at > t {
                    return false;
                }
            }
            q_lower.is_empty()
                || d.label.to_lowercase().contains(&q_lower)
                || d.kind.label().to_lowercase().contains(&q_lower)
        })
        .map(|(i, _)| i)
        .collect();

    let count_text = if visible_indices.len() == total_items {
        format!(
            "{} dated item{} \u{2022} scroll to pan, pinch or {}-scroll to zoom",
            total_items,
            if total_items == 1 { "" } else { "s" },
            style::CMD
        )
    } else {
        format!(
            "Showing {} of {} dated item{} \u{2022} scroll to pan, pinch or {}-scroll to zoom",
            visible_indices.len(),
            total_items,
            if total_items == 1 { "" } else { "s" },
            style::CMD
        )
    };
    ui.label(RichText::new(count_text).small().color(c(p.text_muted)));
    ui.separator();
    let all_items = &app.views.dated_cache.as_ref().expect("cached").1;
    if all_items.is_empty() {
        ui.label(RichText::new("Nothing dated yet. Transactions, events and items with dates (registration, first seen) appear here.").color(c(p.text_muted)));
        return;
    }
    if visible_indices.is_empty() {
        ui.label(RichText::new("No dated items match the current date range or filter.").color(c(p.text_muted)));
        return;
    }
    let (resp, painter) = ui.allocate_painter(ui.available_size(), Sense::click_and_drag());
    let rect = resp.rect;
    painter.rect_filled(rect, egui::CornerRadius::same(style::tokens::R_CONTROL), c(p.surface));
    let t0 = visible_indices.first().map(|&i| all_items[i].at.timestamp() as f64).unwrap_or(0.0);
    let t1 = visible_indices.last().map(|&i| all_items[i].at.timestamp() as f64).unwrap_or(0.0).max(t0 + 3600.0);
    let vs = &mut app.views;
    if !vs.t_manual || vs.t_start.is_none() || vs.t_scale <= 0.0 {
        let span = (t1 - t0) * 1.1;
        vs.t_scale = span / (rect.width() - 160.0).max(100.0) as f64;
        vs.t_start = Some(t0 - span * 0.05);
    }
    if resp.hovered() {
        let (scroll, zoom) = ui.input(|i| (i.smooth_scroll_delta, i.zoom_delta()));
        if let Some(ptr) = resp.hover_pos() {
            let at = vs.t_start.unwrap_or(0.0) + (ptr.x - rect.left() - 140.0) as f64 * vs.t_scale;
            if (zoom - 1.0).abs() > 1e-4 {
                vs.t_manual = true;
                vs.t_scale = (vs.t_scale / zoom as f64).max(0.5);
                vs.t_start = Some(at - (ptr.x - rect.left() - 140.0) as f64 * vs.t_scale);
            }
        }
        let dx = scroll.x + scroll.y;
        if dx != 0.0 {
            vs.t_manual = true;
            vs.t_start = Some(vs.t_start.unwrap_or(0.0) - dx as f64 * vs.t_scale);
        }
    }
    if resp.dragged() {
        vs.t_manual = true;
        vs.t_start = Some(vs.t_start.unwrap_or(0.0) - resp.drag_delta().x as f64 * vs.t_scale);
    }
    let (start, scale) = (vs.t_start.unwrap_or(0.0), vs.t_scale);
    let items = &vs.dated_cache.as_ref().expect("cached").1;
    let gutter_w = 148.0;
    let header_h = 28.0;
    let plot_w = (rect.width() - gutter_w - 16.0).max(80.0);
    let x_of = |t: f64| rect.left() + gutter_w + ((t - start) / scale) as f32;
    // Header axis band & left lane gutter divider.
    painter.rect_filled(
        egui::Rect::from_min_max(rect.left_top(), Pos2::new(rect.right(), rect.top() + header_h)),
        egui::CornerRadius::ZERO,
        c(p.bg),
    );
    painter.line_segment([Pos2::new(rect.left(), rect.top() + header_h), Pos2::new(rect.right(), rect.top() + header_h)], Stroke::new(style::tokens::STROKE_HAIRLINE, c(p.border)));
    painter.line_segment([Pos2::new(rect.left() + gutter_w, rect.top()), Pos2::new(rect.left() + gutter_w, rect.bottom())], Stroke::new(style::tokens::STROKE_HAIRLINE, c(p.border)));
    // Lanes by type.
    let mut lanes: Vec<EntityKind> = visible_indices.iter().map(|&i| items[i].kind).collect();
    lanes.sort();
    lanes.dedup();
    let lane_h = ((rect.height() - header_h - 16.0) / lanes.len().max(1) as f32).clamp(44.0, 88.0);
    for (i, k) in lanes.iter().enumerate() {
        let y = rect.top() + header_h + i as f32 * lane_h;
        if i % 2 == 1 {
            painter.rect_filled(
                egui::Rect::from_min_max(Pos2::new(rect.left() + gutter_w + 1.0, y), Pos2::new(rect.right(), y + lane_h)),
                egui::CornerRadius::ZERO,
                c(p.bg).gamma_multiply(0.45),
            );
        }
        painter.text(Pos2::new(rect.left() + 10.0, y + lane_h / 2.0), Align2::LEFT_CENTER, format!("{}  {}", kind_icon(*k), k.plural()), style::regular(style::text::FOOTNOTE), c(p.text_muted));
        painter.line_segment([Pos2::new(rect.left(), y + lane_h), Pos2::new(rect.right(), y + lane_h)], Stroke::new(0.5, c(p.border)));
    }
    // Axis ticks: choose a clean step yielding 3..8 ticks across the visible plot width.
    let vis_span = plot_w as f64 * scale;
    let steps = [
        300.0,
        900.0,
        1800.0,
        3600.0,
        6.0 * 3600.0,
        12.0 * 3600.0,
        86400.0,
        2.0 * 86400.0,
        7.0 * 86400.0,
        14.0 * 86400.0,
        30.0 * 86400.0,
        90.0 * 86400.0,
        365.0 * 86400.0,
        5.0 * 365.0 * 86400.0,
    ];
    let step = steps.into_iter().find(|s| vis_span / s <= 6.0).unwrap_or(10.0 * 365.0 * 86400.0);
    let mut t = (start / step).ceil() * step;
    while t <= start + vis_span {
        let x = x_of(t);
        if x >= rect.left() + gutter_w + 4.0 && x <= rect.right() - 72.0 {
            painter.line_segment([Pos2::new(x, rect.top() + header_h), Pos2::new(x, rect.bottom())], Stroke::new(0.5, c(p.border)));
            let d = DateTime::from_timestamp(t as i64, 0).unwrap_or_default();
            let fmt = if step < 86400.0 { "%b %d %H:%M" } else { "%Y-%m-%d" };
            painter.text(Pos2::new(x + 4.0, rect.top() + header_h / 2.0), Align2::LEFT_CENTER, d.format(fmt).to_string(), style::regular(style::text::CAPTION), c(p.text_muted));
        }
        t += step;
    }
    let selected: HashSet<Id> = app.selection.iter().filter_map(|s| if let ItemRef::Entity(id) = s { Some(*id) } else { None }).collect();
    let mut hit: Option<(usize, f32)> = None;
    let ptr = resp.hover_pos();
    // Precompute screen positions + non-overlapping labels.
    let mut placed_pts: Vec<(usize, Pos2, bool, bool)> = Vec::new();
    let mut label_cands: Vec<(bananalyst_core::graph::Rect, f32)> = Vec::new();
    for (vis_idx, &i) in visible_indices.iter().enumerate() {
        let d = &items[i];
        let lane = lanes.iter().position(|k| *k == d.kind).unwrap_or(0);
        let x = x_of(d.at.timestamp() as f64);
        if x < rect.left() + gutter_w || x > rect.right() {
            continue;
        }
        let y = rect.top() + header_h + lane as f32 * lane_h + lane_h / 2.0 + ((vis_idx % 3) as f32 - 1.0) * 6.0;
        let watch = d.items.iter().any(|id| case.entity(*id).map(|e| app.watch.contains_key(&(e.kind, e.value.clone()))).unwrap_or(false));
        let sel = d.items.iter().any(|id| selected.contains(id));
        let pos = Pos2::new(x, y);
        placed_pts.push((i, pos, watch, sel));
        let label_txt = shorten(&d.label, 34);
        let lw = label_txt.chars().count() as f32 * 6.8 + 10.0;
        let on_left = x + 12.0 + lw > rect.right() - 8.0;
        let lx0 = if on_left { x - 10.0 - lw } else { x + 10.0 };
        let prio = if sel { 100.0 } else if watch { 50.0 } else { 10.0 };
        label_cands.push((bananalyst_core::graph::Rect { x0: lx0, y0: y - 9.0, x1: lx0 + lw, y1: y + 9.0 }, prio));
    }
    let label_shown = bananalyst_core::graph::place_labels(&label_cands, 4.0);
    for (idx, &(i, pos, watch, sel)) in placed_pts.iter().enumerate() {
        let d = &items[i];
        let col = if watch { c(p.risk) } else { c(p.text) };
        painter.circle_filled(pos, if sel { 6.0 } else { 4.5 }, col);
        if sel {
            painter.circle_stroke(pos, 9.5, Stroke::new(style::tokens::STROKE_EMPHASIS, c(p.accent_strong)));
        }
        if label_shown[idx] {
            let label_txt = format!("{}  ({})", shorten(&d.label, 30), d.at.format("%Y-%m-%d"));
            let on_left = label_cands[idx].0.x0 < pos.x;
            let (anchor_pos, align) = if on_left {
                (Pos2::new(pos.x - 11.0, pos.y), Align2::RIGHT_CENTER)
            } else {
                (Pos2::new(pos.x + 11.0, pos.y), Align2::LEFT_CENTER)
            };
            painter.text(anchor_pos, align, label_txt, style::regular(style::text::FOOTNOTE), if sel { c(p.text) } else { c(p.text_muted) });
        }
        if let Some(pp) = ptr {
            let dd = pp.distance(pos);
            if dd < 10.0 && hit.map(|h| dd < h.1).unwrap_or(true) {
                hit = Some((i, dd));
            }
        }
    }
    if let Some((i, _)) = hit {
        let d = &items[i];
        resp.clone().on_hover_text_at_pointer(format!("{}\n{}", d.label, d.at.format("%Y-%m-%d %H:%M UTC")));
        if resp.clicked() {
            let add = ui.input(|i| i.modifiers.shift || i.modifiers.command);
            let mut sel: Vec<ItemRef> = if add { app.selection.clone() } else { Vec::new() };
            sel.extend(d.items.iter().map(|id| ItemRef::Entity(*id)));
            app.actions.push(Action::SelectOnly(sel));
        }
    } else if resp.clicked() {
        app.actions.push(Action::ClearSelection);
    }
}

/// A flow of funds: one link with an amount.
struct Flow {
    from: Id,
    to: Id,
    amount: Amount,
    at: Option<DateTime<Utc>>,
}

fn build_flow_cache(case: &Case, selected_first: Option<Id>) -> FlowGraphCache {
    let flows: Vec<Flow> = case
        .relationships
        .iter()
        .filter(|r| {
            r.review.status != ReviewStatus::Rejected
                && case.entity(r.from).is_some_and(|e| e.review.status != ReviewStatus::Rejected)
                && case.entity(r.to).is_some_and(|e| e.review.status != ReviewStatus::Rejected)
        })
        .filter_map(|r| r.amount.clone().map(|a| Flow { from: r.from, to: r.to, amount: a, at: r.occurred_at }))
        .collect();
    if flows.is_empty() {
        return FlowGraphCache { flows, hop: HashMap::new(), lo: 0, hi: 0, columns: Vec::new(), list_indices: Vec::new() };
    }
    let mut outgoing: HashMap<Id, Vec<usize>> = HashMap::new();
    let mut incoming: HashMap<Id, Vec<usize>> = HashMap::new();
    let mut earliest: HashMap<Id, DateTime<Utc>> = HashMap::new();
    for (idx, f) in flows.iter().enumerate() {
        outgoing.entry(f.from).or_default().push(idx);
        incoming.entry(f.to).or_default().push(idx);
        if let Some(at) = f.at {
            earliest.entry(f.from).and_modify(|e| *e = (*e).min(at)).or_insert(at);
            earliest.entry(f.to).and_modify(|e| *e = (*e).min(at)).or_insert(at);
        }
    }
    let start = selected_first
        .filter(|id| outgoing.contains_key(id) || incoming.contains_key(id))
        .unwrap_or_else(|| {
            outgoing
                .iter()
                .max_by_key(|(_, v)| v.len())
                .map(|(id, _)| *id)
                .unwrap_or(flows[0].from)
        });
    let mut hop: HashMap<Id, i32> = HashMap::new();
    hop.insert(start, 0);
    let mut q = VecDeque::from([start]);
    while let Some(n) = q.pop_front() {
        let h = hop[&n];
        if h.abs() >= 6 {
            continue;
        }
        if h >= 0 {
            if let Some(out) = outgoing.get(&n) {
                for &fi in out {
                    let to = flows[fi].to;
                    if let std::collections::hash_map::Entry::Vacant(e) = hop.entry(to) {
                        e.insert(h + 1);
                        q.push_back(to);
                    }
                }
            }
        }
        if h <= 0 {
            if let Some(inc) = incoming.get(&n) {
                for &fi in inc {
                    let from = flows[fi].from;
                    if let std::collections::hash_map::Entry::Vacant(e) = hop.entry(from) {
                        e.insert(h - 1);
                        q.push_back(from);
                    }
                }
            }
        }
    }
    let (lo, hi) = (hop.values().copied().min().unwrap_or(0), hop.values().copied().max().unwrap_or(0));
    let mut by_hop: HashMap<i32, Vec<Id>> = HashMap::new();
    for (&id, &h) in &hop {
        by_hop.entry(h).or_default().push(id);
    }
    let mut columns = Vec::new();
    for h in lo..=hi {
        let mut ids = by_hop.remove(&h).unwrap_or_default();
        ids.sort_by_key(|id| earliest.get(id).copied());
        columns.push((h, ids));
    }
    let mut list_indices: Vec<usize> = (0..flows.len())
        .filter(|&i| hop.contains_key(&flows[i].from) && hop.contains_key(&flows[i].to))
        .collect();
    list_indices.sort_by_key(|&i| flows[i].at);
    FlowGraphCache { flows, hop, lo, hi, columns, list_indices }
}

pub fn money_flow(app: &mut App, ui: &mut egui::Ui) {
    let p = app.pal;
    let Some(doc) = &app.doc else { return };
    let sig = doc.sig();
    let case = &doc.case;
    let sel: Vec<Id> = app.selection.iter().filter_map(|s| if let ItemRef::Entity(id) = s { Some(*id) } else { None }).collect();
    let sel_start = sel.iter().copied().find(|id| {
        case.entity(*id).is_some_and(|e| e.review.status != ReviewStatus::Rejected)
            && case.relationships.iter().any(|r| {
                r.review.status != ReviewStatus::Rejected
                    && r.amount.is_some()
                    && (r.from == *id || r.to == *id)
            })
    });
    if app.views.flow_cache.as_ref().map(|(s, st, _)| *s != sig || *st != sel_start).unwrap_or(true) {
        app.views.flow_cache = Some((sig, sel_start, build_flow_cache(case, sel_start)));
    }
    if app.views.flow_zoom <= 0.0 {
        app.views.flow_zoom = 1.0;
    }
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(format!(
                "Flows by hop left to right \u{2022} drag to pan, pinch or {}-scroll to zoom, click to select",
                style::CMD
            ))
            .small()
            .color(c(p.text_muted)),
        );
        if ui.add(style::tool_button(format!("{} Fit", icon::ARROWS_OUT))).clicked() {
            app.views.flow_zoom = 1.0;
            app.views.flow_pan = Vec2::ZERO;
        }
    });
    ui.separator();
    let fc_empty = app.views.flow_cache.as_ref().expect("cached").2.flows.is_empty();
    if fc_empty {
        ui.label(RichText::new("No flows yet. Run a Bitcoin or Ethereum lookup on a wallet, or a trace, to see where funds went.").color(c(p.text_muted)));
        return;
    }
    let (resp, painter) = ui.allocate_painter(Vec2::new(ui.available_width(), (ui.available_height() * 0.62).max(240.0)), Sense::click_and_drag());
    let rect = resp.rect;
    painter.rect_filled(rect, egui::CornerRadius::same(style::tokens::R_CONTROL), c(p.surface));
    if resp.hovered() {
        let (scroll, zoom) = ui.input(|i| (i.smooth_scroll_delta, i.zoom_delta()));
        if (zoom - 1.0).abs() > 1e-4 {
            let old_z = app.views.flow_zoom;
            let new_z = (old_z * zoom).clamp(0.4, 4.0);
            if let Some(ptr) = resp.hover_pos() {
                let rel = ptr - rect.center();
                app.views.flow_pan = rel - (rel - app.views.flow_pan) * (new_z / old_z);
            }
            app.views.flow_zoom = new_z;
        }
        if scroll != Vec2::ZERO {
            app.views.flow_pan += scroll;
        }
    }
    if resp.dragged() {
        app.views.flow_pan += resp.drag_delta();
    }
    let fz = app.views.flow_zoom;
    let fpan = app.views.flow_pan;
    let to_screen = |base: Pos2| rect.center() + (base - rect.center()) * fz + fpan;

    let fc = &app.views.flow_cache.as_ref().expect("cached").2;
    let (lo, hi) = (fc.lo, fc.hi);
    let cols = (hi - lo + 1) as f32;
    let col_w = rect.width() / cols;
    let mut pos: HashMap<Id, Pos2> = HashMap::new();
    for (h, ids) in &fc.columns {
        let n = ids.len().max(1) as f32;
        let col_x_base = rect.left() + (*h - lo) as f32 * col_w + col_w / 2.0;
        for (i, id) in ids.iter().enumerate() {
            let y_base = rect.top() + 34.0 + (i as f32 + 0.5) * (rect.height() - 48.0) / n;
            pos.insert(*id, to_screen(Pos2::new(col_x_base, y_base)));
        }
        let header_x = to_screen(Pos2::new(col_x_base, rect.top())).x;
        if header_x >= rect.left() + 16.0 && header_x <= rect.right() - 16.0 {
            painter.text(
                Pos2::new(header_x, rect.top() + 8.0),
                Align2::CENTER_TOP,
                if *h == 0 { "start".to_string() } else { format!("hop {h:+}") },
                style::regular(style::text::CAPTION),
                c(p.text_muted),
            );
        }
    }

    // Group parallel transfers between the same pair of accounts so curved arcs & labels never collide.
    let mut pair_flows: HashMap<(Id, Id), Vec<usize>> = HashMap::new();
    for (idx, f) in fc.flows.iter().enumerate() {
        if pos.contains_key(&f.from) && pos.contains_key(&f.to) {
            let key = if f.from < f.to { (f.from, f.to) } else { (f.to, f.from) };
            pair_flows.entry(key).or_default().push(idx);
        }
    }
    let mut flow_offsets = vec![0.0f32; fc.flows.len()];
    for list in pair_flows.values() {
        let k = list.len();
        if k <= 1 {
            continue;
        }
        for (slot, &idx) in list.iter().enumerate() {
            let mag = (slot as f32 - (k - 1) as f32 / 2.0) * 28.0 * fz.sqrt();
            flow_offsets[idx] = if fc.flows[idx].from < fc.flows[idx].to { mag } else { -mag };
        }
    }

    let mut flow_labels: Vec<(Pos2, String)> = Vec::new();
    let mut label_cands: Vec<(bananalyst_core::graph::Rect, f32)> = Vec::new();
    for (idx, f) in fc.flows.iter().enumerate() {
        let (Some(&a), Some(&b)) = (pos.get(&f.from), pos.get(&f.to)) else { continue };
        let v: f64 = f.amount.value.parse::<f64>().ok().filter(|x| x.is_finite()).unwrap_or(0.0);
        let v_clamped = v.abs().min(1e18);
        let w = (1.0 + (v_clamped + 1.0).log10() as f32 * 1.5).clamp(1.0, 8.0);
        let off = flow_offsets[idx];
        let mid = if off.abs() < 0.5 {
            painter.line_segment([a, b], Stroke::new(w, c(p.edge)));
            a + (b - a) * 0.5
        } else {
            let d = b - a;
            let len = d.length().max(1.0);
            let n = Vec2::new(-d.y / len, d.x / len);
            let ctrl = a + d * 0.5 + n * off;
            painter.add(egui::epaint::QuadraticBezierShape::from_points_stroke(
                [a, ctrl, b],
                false,
                egui::Color32::TRANSPARENT,
                Stroke::new(w, c(p.edge)),
            ));
            Pos2::new(0.25 * a.x + 0.5 * ctrl.x + 0.25 * b.x, 0.25 * a.y + 0.5 * ctrl.y + 0.25 * b.y)
        };
        let when = f.at.map(|t| t.format(" %Y-%m-%d").to_string()).unwrap_or_default();
        let lbl = format!(
            "{} {}{when}",
            bananalyst_core::util::sanitize_display(&f.amount.value),
            bananalyst_core::util::sanitize_display(&f.amount.asset)
        );
        let lw = lbl.chars().count() as f32 * 6.2 + 8.0;
        let prio = ((v_clamped + 1.0).log10() as f32 + 1.0).clamp(1.0, 20.0);
        flow_labels.push((mid, lbl));
        label_cands.push((
            bananalyst_core::graph::Rect { x0: mid.x - lw * 0.5, y0: mid.y - 14.0, x1: mid.x + lw * 0.5, y1: mid.y + 2.0 },
            prio,
        ));
    }
    let show_flow_lbl = bananalyst_core::graph::place_labels(&label_cands, 3.0);
    for (idx, (mid, lbl)) in flow_labels.into_iter().enumerate() {
        if show_flow_lbl[idx] && rect.contains(mid) {
            painter.text(mid, Align2::CENTER_BOTTOM, lbl, style::regular(style::text::CAPTION), c(p.text_muted));
        }
    }
    let mut clicked = None;
    for (id, at) in &pos {
        let Some(e) = case.entity(*id) else { continue };
        let watch = app.watch.contains_key(&(e.kind, e.value.clone()));
        let sel_now = sel.contains(id);
        let col = if watch { c(p.risk) } else { c(p.text) };
        painter.circle_filled(*at, 6.0, if watch { c(p.risk_bg) } else { c(p.surface_alt) });
        painter.circle_stroke(*at, 6.0, Stroke::new(if sel_now { 3.0 } else { 1.5 }, if sel_now { c(p.accent_strong) } else { col }));
        let mark = if watch { format!("{} ", icon::WARNING) } else { String::new() };
        painter.text(
            *at + Vec2::new(0.0, 9.0),
            Align2::CENTER_TOP,
            format!("{mark}{}", shorten(&bananalyst_core::util::sanitize_display(&e.label), 22)),
            style::regular(style::text::CAPTION),
            col,
        );
        if resp.clicked() && resp.interact_pointer_pos().map(|p| p.distance(*at) < 10.0).unwrap_or(false) {
            clicked = Some(*id);
        }
    }
    if let Some(id) = clicked {
        app.actions.push(Action::Select(ItemRef::Entity(id), false));
    }
    // The flows as a list, by time.
    egui::ScrollArea::vertical().id_salt("flows").show(ui, |ui| {
        egui::Grid::new("flow_list").striped(true).num_columns(5).show(ui, |ui| {
            for h in ["When (UTC)", "From", "To", "Amount", "Hop"] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for &fi in &fc.list_indices {
                let f = &fc.flows[fi];
                let name = |id: Id| {
                    case.entity(id)
                        .map(|e| shorten(&bananalyst_core::util::sanitize_display(&e.label), 30))
                        .unwrap_or_default()
                };
                ui.label(f.at.map(|t| t.format("%Y-%m-%d %H:%M").to_string()).unwrap_or_else(|| "\u{2014}".into()));
                ui.label(name(f.from));
                ui.label(name(f.to));
                ui.label(format!(
                    "{} {}",
                    bananalyst_core::util::sanitize_display(&f.amount.value),
                    bananalyst_core::util::sanitize_display(&f.amount.asset)
                ));
                ui.label(fc.hop.get(&f.to).map(|h| h.to_string()).unwrap_or_default());
                ui.end_row();
            }
        });
    });
}

pub fn report(app: &mut App, ui: &mut egui::Ui) {
    let p = app.pal;
    let Some(doc) = &app.doc else { return };
    let sig = doc.sig();
    let text = match &app.views.report_cache {
        Some((s, t)) if *s == sig => t.clone(),
        _ => {
            let mut t = bananalyst_core::report::full_markdown(&doc.case);
            let clusters = bananalyst_core::lookup::chain::common_input_clusters(&doc.case);
            if !clusters.is_empty() {
                t.push_str("\n## Bitcoin addresses that likely share an owner (common-input heuristic)\n\n");
                for (i, g) in clusters.iter().enumerate() {
                    let names: Vec<String> = g.iter().filter_map(|id| doc.case.entity(*id).map(|e| format!("`{}`", e.value))).collect();
                    t.push_str(&format!("{}. {}\n", i + 1, names.join(", ")));
                }
                t.push_str("\n_Spending several addresses as inputs of one transaction suggests, but does not prove, one owner._\n");
            }
            app.views.report_cache = Some((sig, t.clone()));
            t
        }
    };
    let name = doc.case.name.clone();
    // What is shown is what is exported: masked card numbers when asked.
    let text = app.for_report(text);
    ui.horizontal(|ui| {
        ui.checkbox(&mut app.mask_cards, "Mask card numbers")
            .on_hover_text("Show payment card numbers as the first 6 and last 4 digits (411111XXXXXX1111) in the report and in STIX, GraphML and CSV exports. The case itself keeps the full numbers.");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add(style::primary_button(&p, format!("{} Export PDF\u{2026}", icon::FILE_PDF)))
                .clicked()
            {
                export(app, &name, &text, true);
            }
            if ui.add(style::tool_button(format!("{} Export Markdown\u{2026}", icon::FILE_TEXT))).clicked() {
                export(app, &name, &text, false);
            }
        });
    });
    ui.label(RichText::new("Confirmed claims and items, footnoted to evidence; watch-list matches; every source and lookup run.").small().color(c(p.text_muted)));
    ui.separator();
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        egui::Frame::new().inner_margin(egui::Margin::symmetric(style::tokens::SP3 as i8, style::tokens::SP3 as i8)).show(ui, |ui| {
            ui.set_max_width(680.0);
            for line in text.lines() {
                let t = line.trim_end();
                if t.trim().is_empty() {
                    ui.add_space(style::tokens::SP1);
                } else if let Some(h) = t.strip_prefix("# ") {
                    ui.label(RichText::new(plain_text(h)).font(style::bold(style::text::TITLE)));
                    ui.add_space(style::tokens::SP1);
                } else if let Some(h) = t.strip_prefix("## ") {
                    ui.add_space(style::tokens::SP3);
                    ui.label(RichText::new(plain_text(h)).font(style::headline()));
                    ui.separator();
                    ui.add_space(2.0);
                } else if let Some(h) = t.strip_prefix("### ") {
                    ui.add_space(style::tokens::SP2);
                    ui.label(RichText::new(plain_text(h)).font(style::semibold(style::text::BODY)).color(c(p.text)));
                } else if t.starts_with("| ---") {
                } else if t.starts_with('|') {
                    let row = table_cells(t).join("  \u{2022}  ");
                    ui.label(RichText::new(row).font(style::mono(style::text::FOOTNOTE)).color(c(p.text_muted)));
                } else if let Some(bullet) = t.strip_prefix("- ") {
                    let clean = plain_text(bullet);
                    ui.horizontal_wrapped(|ui| {
                        ui.add_space(style::tokens::SP3);
                        ui.label(RichText::new("\u{2022}").color(c(p.accent_strong)));
                        ui.label(clean);
                    });
                } else if t.starts_with('_') && t.ends_with('_') && t.len() > 2 {
                    ui.label(RichText::new(plain_text(t)).font(style::italic(style::text::LABEL)).color(c(p.text_muted)));
                } else {
                    ui.label(plain_text(t));
                }
            }
        });
    });
}

fn export(app: &mut App, name: &str, text: &str, pdf: bool) {
    let masked = app.mask_cards;
    let file = format!("{} report.{}", bananalyst_core::util::safe_file_name(name), if pdf { "pdf" } else { "md" });
    let Some(path) = rfd::FileDialog::new().set_file_name(&file).save_file() else { return };
    let bytes = if pdf { bananalyst_core::pdf::markdown_to_pdf(text, name) } else { text.as_bytes().to_vec() };
    match std::fs::write(&path, &bytes) {
        Ok(()) => {
            let sha = bananalyst_core::util::sha256_hex(&bytes);
            app.with_case(|c| {
                c.log("report_exported", serde_json::json!({"format": if pdf { "pdf" } else { "markdown" }, "sha256": sha, "cards_masked": masked}));
                Ok(())
            });
            app.toast(format!("Report saved to {}", path.display()), Tone::Info);
        }
        Err(e) => app.toast(format!("Could not save the report: {e}"), Tone::Problem),
    }
}
