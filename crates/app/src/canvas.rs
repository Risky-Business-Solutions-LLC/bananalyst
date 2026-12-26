//! The Canvas: the heart of the app, an open board for link analysis.
//!
//! Paste anything (⌘V) and it lands where the pointer is; double-click empty
//! space to type a value; drag a type from the Types sidebar; drag from a
//! node's handle (or Option-drag) to another node to draw a link; right-click
//! for lookups. Two-finger scroll pans, pinch or ⌘-scroll zooms, dragging on
//! empty space draws a selection box.
//!
//! Readable at hundreds of nodes: boxes are kept apart by the layout, labels
//! are placed so they never overlap (a node whose label does not fit is drawn
//! as its type icon), zooming out shows icons only, and large lookup results
//! are folded into groups that open on double-click.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use bananalyst_core::canvas::{NewItem, GUESSED_TYPE};
use bananalyst_core::case::{Case, ItemRef};
use bananalyst_core::detect::{self, Candidate, Pasted};
use bananalyst_core::extract::ExtractOptions;
use bananalyst_core::graph::{cluster_leaves, place_labels, Cluster, Layout, LayoutSpacing, Rect as GRect};
use bananalyst_core::route::{self, Orientation, RNode, Route};
use bananalyst_core::model::*;
use bananalyst_core::theme::Palette;
use bananalyst_core::util::shorten;
use eframe::egui::{self, Align2, Color32, CornerRadius, FontId, Pos2, Rect, RichText, Sense, Shape, Stroke, StrokeKind, Vec2};
use egui_phosphor::regular as icon;

use crate::app::{Action, App, LayoutKind, SelectTool, Tone};
use crate::style::{self, c, kind_icon};

/// Items being dragged from the canvas, e.g. onto a claim in the Findings panel.
#[derive(Clone, Debug)]
pub struct CiteDrag(pub Vec<Id>);

#[derive(Clone, Debug, PartialEq)]
pub enum InlineKind {
    /// Add an item (of this type, or detected when None).
    Add(Option<EntityKind>),
    Rename(Id),
    LinkLabel(Id),
}

#[derive(Clone, Debug)]
pub struct Inline {
    pub what: InlineKind,
    pub world: (f32, f32),
    pub text: String,
    focused: bool,
}

impl Inline {
    pub fn new(what: InlineKind, world: (f32, f32), text: &str) -> Inline {
        Inline { what, world, text: text.to_string(), focused: false }
    }
}

/// The list shown when a block of text is pasted.
#[derive(Clone, Debug)]
pub struct PastePopover {
    pub cands: Vec<(Candidate, bool)>,
    pub world: (f32, f32),
    pub text: String,
}

#[derive(Clone, Debug, Default)]
pub struct FindBar {
    pub query: String,
    pub matches: Vec<Id>,
    pub index: usize,
    focused: bool,
}

#[derive(Clone, Debug)]
enum Drag {
    None,
    Nodes { ids: Vec<Id>, start_pos: Vec<(Id, f32, f32, bool)>, moved: bool },
    Claim { id: Id, cur_world: (f32, f32), moved: bool },
    Pan,
    Box { start: Pos2 },
    Link { from: Id },
    ClaimLink { claim_id: Id },
}

/// Cached edge data for rendering without rebuilding from `Case` on every frame.
#[derive(Clone, Debug)]
struct CanvasEdge {
    rel_id: Id,
    a: Id,
    b: Id,
    kind: String,
    ai: bool,
    weight: Option<f64>,
    status: ReviewStatus,
    user_label: bool,
    /// Perpendicular quadratic Bézier curve offset in screen pixels for parallel edges.
    curve_offset: f32,
}

/// Cached per-signature graph projection (rebuilt only when the case or canvas
/// filter/group state changes, not on idle hover/pan/zoom frames).
#[derive(Default)]
struct CanvasCache {
    nodes: Vec<Node>,
    node_index: HashMap<Id, usize>,
    member_of: HashMap<Id, Id>,
    cluster_of: HashMap<Id, usize>,
    edges: Vec<CanvasEdge>,
    n_visible: usize,
    n_edges: usize,
    n_folded: usize,
}

pub struct CanvasState {
    pub layout: Layout,
    pub spacing: LayoutSpacing,
    pub zoom: f32,
    pub pan: Vec2,
    /// Screen centre of the canvas last frame. When a side panel opens or
    /// closes the canvas changes size; the pan is adjusted so items keep
    /// their place on screen instead of sliding with the canvas centre.
    pub last_center: Option<Pos2>,
    pub fit_requested: bool,
    /// Zoom to these items on the next frame.
    pub zoom_to: Option<Vec<Id>>,
    pub animating: bool,
    pub group_similar: bool,
    /// Minimum same-type leaves needed to fold into a cluster when `group_similar` is on.
    pub cluster_min_size: usize,
    /// Clusters explicitly expanded by the analyst (per-cluster toggle).
    pub expanded_clusters: HashSet<Id>,
    /// Dim unrelated nodes & edges when selecting or hovering a node/edge.
    pub spotlight: bool,
    pub size_by: SizeBy,
    pub link_style: LinkStyle,
    /// Reduce motion: the layout settles at once, highlights do not fade.
    pub reduce_motion: bool,
    /// The overview map: `None` shows it when the graph is bigger than the view.
    pub minimap: Option<bool>,
    /// Whether the overview was drawn last frame (for the toggle shortcut).
    pub minimap_shown: bool,
    /// A layout to apply once the canvas has its items (demo screenshots).
    pub pending_layout: Option<crate::app::LayoutKind>,
    /// Planned link paths and the positions they were planned for.
    route_cache: (u64, Vec<Option<Route>>),
    /// Pause the step-by-step force layout (items stay where they are).
    pub paused: bool,
    /// The last layout applied, for choosing how links are drawn.
    pub last_layout: Option<crate::app::LayoutKind>,
    pub hidden_kinds: HashSet<EntityKind>,
    pub show_rejected: bool,
    /// Show investigative Claim cards and their entity links on the canvas (on by default).
    pub show_claims: bool,
    /// Whether explicit Layout / Spacing actions keep explicitly pinned items fixed (off by default).
    pub respect_pins: bool,
    /// A group node chosen on the canvas (its members are the selection).
    pub selected_group: Option<Id>,
    pub inline: Option<Inline>,
    pub paste: Option<PastePopover>,
    pub find: Option<FindBar>,
    /// Recently added items, briefly highlighted.
    pub recent: HashMap<Id, Instant>,
    /// Where the pointer last was on the canvas, in canvas units.
    pub pointer_world: (f32, f32),
    /// Positions changed on the case (undo, paste): reload them.
    pub reload_positions: bool,
    drag: Drag,
    ctx_target: Option<Id>,
    ctx_edge: Option<Id>,
    ctx_claim: Option<Id>,
    sig: Option<(usize, u64)>,
    clusters: Vec<Cluster>,
    cache: CanvasCache,
    first_fit_done: bool,
    focus_index: usize,
    was_animating: bool,
    view_center: (f32, f32),
}

impl Default for CanvasState {
    fn default() -> Self {
        CanvasState {
            layout: Layout::default(),
            spacing: LayoutSpacing::Normal,
            zoom: 1.0,
            pan: Vec2::ZERO,
            last_center: None,
            fit_requested: true,
            zoom_to: None,
            animating: false,
            group_similar: false,
            cluster_min_size: 5,
            expanded_clusters: HashSet::new(),
            spotlight: true,
            size_by: SizeBy::None,
            link_style: LinkStyle::Auto,
            reduce_motion: false,
            minimap: None,
            minimap_shown: false,
            route_cache: (0, Vec::new()),
            pending_layout: None,
            paused: false,
            last_layout: None,
            hidden_kinds: HashSet::new(),
            show_rejected: false,
            show_claims: true,
            respect_pins: false,
            selected_group: None,
            inline: None,
            paste: None,
            find: None,
            recent: HashMap::new(),
            pointer_world: (0.0, 0.0),
            reload_positions: false,
            drag: Drag::None,
            ctx_target: None,
            ctx_edge: None,
            ctx_claim: None,
            sig: None,
            clusters: Vec::new(),
            cache: CanvasCache::default(),
            first_fit_done: false,
            focus_index: 0,
            was_animating: false,
            view_center: (0.0, 0.0),
        }
    }
}

impl CanvasState {
    /// The centre of what is on screen, in canvas units.
    pub fn view_center(&self) -> (f32, f32) {
        self.view_center
    }
}

/// What the lookup menus need to know about each offered lookup.
#[derive(Clone, Debug)]
pub struct LookupInfo {
    pub id: String,
    pub name: String,
    pub group: String,
    pub accepts: Vec<EntityKind>,
    pub contacts_target: bool,
    /// Why the case's proxy stops it, if it does.
    pub proxy_refusal: Option<String>,
    pub auto_run: bool,
    /// True when `split_email_lookups` is on and this multi-kind lookup should
    /// skip `Email` items during batch *Run all suitable lookups* (`occrp-aleph`).
    pub skip_email_auto_run: bool,
    pub needs_key: bool,
    pub tip: String,
}

impl LookupInfo {
    /// Why it cannot run in this case now, if it cannot.
    fn blocked(&self, quiet: bool) -> Option<&str> {
        if quiet && self.contacts_target {
            Some("Blocked: Quiet mode is on and this lookup contacts the target.")
        } else {
            self.proxy_refusal.as_deref()
        }
    }

    /// Whether "Run all suitable lookups" runs it on one of these items.
    fn runs_in_batch(&self, quiet: bool, mut items: impl Iterator<Item = (EntityKind, String)>) -> bool {
        self.auto_run
            && !self.needs_key
            && self.blocked(quiet).is_none()
            && items.any(|(k, v)| !(self.skip_email_auto_run && k == EntityKind::Email) && accepts_item(&self.accepts, k, &v))
    }
}

/// What a drawn node stands for.
#[derive(Clone, Debug)]
struct Node {
    id: Id,
    label: String,
    kind: EntityKind,
    /// A folded group (kept in the case).
    group: Option<Id>,
    /// A "group similar" cluster (view only).
    cluster: Option<usize>,
    members: usize,
    status: ReviewStatus,
    ai: bool,
    watch: Option<String>,
    degree: usize,
    deg_in: usize,
    deg_out: usize,
    bookmark: bool,
    guessed: bool,
}

/// What item size shows on the canvas ("Size by"). Size only, never colour.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum SizeBy {
    #[default]
    None,
    Links,
    Incoming,
    Outgoing,
}

impl SizeBy {
    pub const ALL: [SizeBy; 4] = [SizeBy::None, SizeBy::Links, SizeBy::Incoming, SizeBy::Outgoing];
    pub fn label(self) -> &'static str {
        match self {
            SizeBy::None => "Same size",
            SizeBy::Links => "Number of links",
            SizeBy::Incoming => "Links in",
            SizeBy::Outgoing => "Links out",
        }
    }
}

/// Largest size "Size by" gives an item, relative to normal.
const SIZE_BY_MAX: f32 = 2.5;

impl Node {
    fn is_group(&self) -> bool {
        self.group.is_some() || self.cluster.is_some()
    }
}

/// The text label inside a node pill (without the type icon, which is drawn
/// in its own coloured medallion on the left).
fn pill_label(n: &Node) -> String {
    let mut text = String::new();
    if n.is_group() {
        text.push_str(icon::STACK);
        text.push(' ');
    }
    text.push_str(&shorten(&n.label, 34));
    text
}

const NODE_FONT: f32 = style::text::LABEL;
const COMPACT_FONT: f32 = style::text::FOOTNOTE;
const HANDLE_R: f32 = 6.0;

fn pill_width(painter: &egui::Painter, n: &Node, font_size: f32, height: f32) -> f32 {
    let left_zone = height + 4.0;
    let watch_w = if n.watch.is_some() { font_size + 4.0 } else { 0.0 };
    let label_w = painter
        .layout_no_wrap(pill_label(n), FontId::proportional(font_size), Color32::WHITE)
        .size()
        .x;
    let ai_w = if n.ai { 28.0 } else { 0.0 };
    let right_pad = if height >= 30.0 { 13.0 } else { 10.0 };
    (left_zone + watch_w + label_w + ai_w + right_pad).max(if height >= 30.0 { 76.0 } else { 62.0 })
}

struct NodeStyle {
    pill_fill: Color32,
    pill_stroke: Color32,
    medallion_fill: Color32,
    medallion_stroke: Option<Color32>,
    icon_col: Color32,
    dashed: bool,
    type_fg: Color32,
    type_bg: Color32,
}

/// Orthogonal visual styling for a canvas node:
/// - **Hue** encodes the entity-type family (People, Identity, Infra, Money,
///   Threats, Other) so type density reads immediately at any zoom.
/// - **Solid vs. hollow/dashed** encodes Confirmed vs. Unreviewed.
/// - **Watch-list, AI, and Selected** are layered orthogonally via outer halos
///   and inline badges so they never obscure the entity's type hue.
fn node_style(p: &Palette, n: &Node) -> NodeStyle {
    let (tfg, tbg) = p.kind_colours(n.kind);
    let type_fg = c(tfg);
    let type_bg = c(tbg);
    match n.status {
        ReviewStatus::Rejected => NodeStyle {
            pill_fill: c(p.surface_alt),
            pill_stroke: c(p.border_strong),
            medallion_fill: c(p.surface),
            medallion_stroke: Some(c(p.border_strong)),
            icon_col: type_fg.gamma_multiply(0.65),
            dashed: false,
            type_fg: c(p.border_strong),
            type_bg: c(p.surface_alt),
        },
        ReviewStatus::Unreviewed => NodeStyle {
            pill_fill: c(p.surface),
            pill_stroke: c(p.unreviewed),
            medallion_fill: type_bg,
            medallion_stroke: Some(type_fg),
            icon_col: type_fg,
            dashed: true,
            type_fg,
            type_bg,
        },
        ReviewStatus::Confirmed | ReviewStatus::SecondReviewConfirmed => NodeStyle {
            pill_fill: type_bg,
            pill_stroke: type_fg,
            medallion_fill: type_fg,
            medallion_stroke: None,
            icon_col: c(p.surface),
            dashed: false,
            type_fg,
            type_bg,
        },
    }
}

/// The two-tone selection ring: a thin `selection_inner` ring hugging the
/// shape, wrapped in a 2 px banana-yellow ring. One of the two always reads at
/// 3:1 or better on any surface (see `core::theme` tests).
fn selection_ring_rect(painter: &egui::Painter, p: &Palette, r: Rect, radius: f32) {
    painter.rect_stroke(r.expand(1.0), CornerRadius::same((radius + 1.0) as u8), Stroke::new(style::tokens::STROKE_HAIRLINE, c(p.selection_inner)), StrokeKind::Outside);
    painter.rect_stroke(r.expand(2.0), CornerRadius::same((radius + 2.0) as u8), Stroke::new(style::tokens::STROKE_EMPHASIS, c(p.selection)), StrokeKind::Outside);
}

fn selection_ring_circle(painter: &egui::Painter, p: &Palette, ctr: Pos2, rad: f32) {
    painter.circle_stroke(ctr, rad + 0.5, Stroke::new(style::tokens::STROKE_HAIRLINE, c(p.selection_inner)));
    painter.circle_stroke(ctr, rad + 2.0, Stroke::new(style::tokens::STROKE_EMPHASIS, c(p.selection)));
}

pub fn dashed_rect(painter: &egui::Painter, r: Rect, radius: f32, stroke: Stroke) {
    // Approximate a rounded rectangle as a polyline, then dash it.
    let mut pts = Vec::new();
    let rad = radius.min(r.height() / 2.0).min(r.width() / 2.0);
    let corners = [
        (Pos2::new(r.right() - rad, r.top() + rad), -90.0f32),
        (Pos2::new(r.right() - rad, r.bottom() - rad), 0.0),
        (Pos2::new(r.left() + rad, r.bottom() - rad), 90.0),
        (Pos2::new(r.left() + rad, r.top() + rad), 180.0),
    ];
    for (center, start) in corners {
        for i in 0..=6 {
            let a = (start + i as f32 * 15.0).to_radians();
            pts.push(center + Vec2::new(a.cos(), a.sin()) * rad);
        }
    }
    pts.push(pts[0]);
    painter.extend(Shape::dashed_line(&pts, stroke, 5.0, 3.5));
}

/// The heading a lookup is listed under in menus.
pub fn source_group(source: &str) -> String {
    if source.starts_with("plugin:") || source.starts_with("tool:") {
        return "Plugins and tools".into();
    }
    match source {
        "local" => "Offline decoders".into(),
        "dns" | "doh" => "DNS".into(),
        "rdap" | "ripestat" | "peeringdb" => "Registries and BGP".into(),
        "crt.sh" => "Certificates".into(),
        "wayback" | "urlscan" => "Archives".into(),
        "gleif" | "opensanctions" | "sec-edgar" | "sec-edgar-filings" | "propublica-990" | "openfec" | "senate-lda" | "eu-vies" | "openfigi" | "fr-annuaire" | "no-brreg" | "uk-companies-house" | "littlesis" | "occrp-aleph" => "Companies and finance".into(),
        "internetdb" | "threatfox" | "cve-intel" | "circl-hashlookup" | "malwarebazaar" | "urlhaus" | "virustotal" | "abuseipdb" | "greynoise" | "alienvault-otx" => "Threat and vulnerability intelligence".into(),
        "mempool" | "blockscout" | "smart-contract" | "tronscan" | "solscan" | "solana-rpc" => "Blockchain".into(),
        "public-profiles" | "email-profiles" | "gravatar" | "pgp-keyserver" | "xposedornot" => "Identity and profiles".into(),
        "nhtsa" | "adsbdb" | "nominatim" | "gfw-vessels" => "Assets and places".into(),
        other => other.to_string(),
    }
}

/// The lookup list for some items: "Run all suitable lookups" first, then
/// every lookup and tool that accepts them, grouped by source, with the ones
/// that contact the target marked. Used by the canvas menu, the toolbar and
/// the Inspector.
#[allow(clippy::too_many_arguments)]
pub fn lookup_list(case: &Case, ui: &mut egui::Ui, items: &[ItemRef], quiet: bool, acts: &mut Vec<Action>, p: &Palette, lookups: &[LookupInfo], buttons_inline: bool) {
    let ents: Vec<&Entity> = items
        .iter()
        .filter_map(|i| match i {
            ItemRef::Entity(id) => case.entity(*id),
            _ => None,
        })
        .collect();
    if ents.is_empty() {
        ui.label(RichText::new("Select one or more items first.").color(c(p.text_muted)));
        return;
    }
    let suitable: Vec<&LookupInfo> = lookups.iter().filter(|l| ents.iter().any(|e| accepts_item(&l.accepts, e.kind, &e.value))).collect();
    if suitable.is_empty() {
        ui.label(RichText::new("No lookup accepts these items yet.").small().color(c(p.text_muted)));
        return;
    }
    let runnable = suitable.iter().filter(|l| l.runs_in_batch(quiet, ents.iter().map(|e| (e.kind, e.value.clone())))).count();
    let stopped_by_proxy = suitable.iter().any(|l| l.proxy_refusal.is_some());
    if ui
        .add_enabled(runnable > 0, egui::Button::new(RichText::new(format!("{} Run all suitable lookups ({runnable})", icon::LIGHTNING)).strong()))
        .on_hover_text("Run every lookup and tool that accepts these items and is allowed now")
        .clicked()
    {
        acts.push(Action::RunAll(items.to_vec()));
        ui.close();
    }
    let mut groups: Vec<(String, Vec<&LookupInfo>)> = Vec::new();
    for l in suitable {
        match groups.iter_mut().find(|(n, _)| *n == l.group) {
            Some((_, v)) => v.push(l),
            None => groups.push((l.group.clone(), vec![l])),
        }
    }
    for (g, list) in groups {
        ui.label(RichText::new(g).small().color(c(p.text_muted)));
        let row = |ui: &mut egui::Ui| {
            for l in list {
                let usable: Vec<ItemRef> = ents.iter().filter(|e| accepts_item(&l.accepts, e.kind, &e.value)).map(|e| ItemRef::Entity(e.id)).collect();
                let blocked = l.blocked(quiet);
                let name = shorten(&l.name, 30);
                let label = if l.contacts_target {
                    format!("{} {name} ({}) \u{2014} contacts target", icon::WARNING_CIRCLE, usable.len())
                } else if l.needs_key {
                    format!("{} {name} ({}) (needs key)", icon::KEY, usable.len())
                } else {
                    format!("{} {name} ({})", icon::PLAY, usable.len())
                };
                let r = ui.add_enabled(blocked.is_none(), egui::Button::new(label)).on_hover_text(&l.tip);
                let r = if let Some(why) = blocked { r.on_disabled_hover_text(why) } else { r };
                if r.clicked() {
                    acts.push(Action::RunLookup(l.id.clone(), usable));
                    ui.close();
                }
            }
        };
        if buttons_inline {
            ui.horizontal_wrapped(row);
        } else {
            row(ui);
        }
    }
    if quiet {
        ui.label(RichText::new(format!("{} Quiet mode is on: lookups that contact the target are blocked.", icon::EAR_SLASH)).small().color(c(p.text_muted)));
    }
    if stopped_by_proxy {
        let through = case.settings.proxy_url.as_deref().map(bananalyst_core::net::proxy_name).unwrap_or_default();
        ui.label(RichText::new(format!("{} This case uses {through}: lookups that cannot go through it are blocked.", icon::SHIELD_CHECK)).small().color(c(p.text_muted)));
    }
}

/// "Run all suitable lookups" on its own, for the top of menus.
pub fn run_all_button(case: &Case, ui: &mut egui::Ui, items: &[ItemRef], quiet: bool, acts: &mut Vec<Action>, lookups: &[LookupInfo]) {
    let ents: Vec<(EntityKind, String)> = items.iter().filter_map(|i| if let ItemRef::Entity(id) = i { case.entity(*id).map(|e| (e.kind, e.value.clone())) } else { None }).collect();
    let runnable = lookups.iter().filter(|l| l.runs_in_batch(quiet, ents.iter().cloned())).count();
    let r = ui
        .add_enabled(runnable > 0, egui::Button::new(RichText::new(format!("{} Run all suitable lookups ({runnable})", icon::LIGHTNING)).strong()))
        .on_hover_text("Run every lookup and tool that accepts these items and is allowed now")
        .on_disabled_hover_text("No lookup accepts these items, or Quiet mode or the case's proxy blocks them all");
    if r.clicked() {
        acts.push(Action::RunAll(items.to_vec()));
        ui.close();
    }
}

pub fn kind_menu(ui: &mut egui::Ui, p: &Palette, current: EntityKind, mut pick: impl FnMut(EntityKind)) {
    for g in EntityKind::GROUPS {
        let (g_fg, _) = p.group_colours(g);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            let (r, painter) = ui.allocate_painter(Vec2::new(8.0, 12.0), Sense::hover());
            painter.circle_filled(r.rect.center(), 3.5, c(g_fg));
            ui.label(RichText::new(g).small().weak());
        });
        for k in EntityKind::ALL.iter().copied().filter(|k| k.group() == g) {
            let job = style::kind_label_job(p, k, k.label(), style::text::CONTROL);
            if ui.selectable_label(k == current, job).clicked() {
                pick(k);
                ui.close();
            }
        }
    }
}

fn header(app: &mut App, ui: &mut egui::Ui) {
    let p = app.pal;
    let has_sel = !app.selection.is_empty();
    let claim_count = app
        .case()
        .map(|c| c.claims.iter().filter(|cl| app.canvas.show_rejected || cl.review.status != ReviewStatus::Rejected).count())
        .unwrap_or(0);
    let layout_btn_label = match app.canvas.last_layout {
        Some(k) => format!("{} Layout: {}", icon::GRAPH, k.short_label()),
        None => format!("{} Layout", icon::GRAPH),
    };
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        ui.menu_button(layout_btn_label, |ui| layout_menu(app, ui, has_sel)).response.on_hover_text("Arrange everything, or just the selection");
        ui.menu_button(format!("{} Select", icon::SELECTION), |ui| select_menu(app, ui)).response.on_hover_text("Selection tools");
        if ui.add(style::tool_button(format!("{} Find", icon::MAGNIFYING_GLASS))).on_hover_text(format!("Find on the canvas ({}) — or {} to search the whole case", style::cmd("F"), style::shift_cmd("F"))).clicked() {
            app.actions.push(Action::Find);
        }
        let hidden_n = app.canvas.hidden_kinds.len();
        let filter_label = if hidden_n > 0 { format!("{} Filter ({hidden_n} hidden)", icon::FUNNEL) } else { format!("{} Filter", icon::FUNNEL) };
        ui.menu_button(filter_label, |ui| {
            ui.label(RichText::new("Show on the canvas").strong());
            for k in EntityKind::ALL {
                let mut shown = !app.canvas.hidden_kinds.contains(&k);
                let job = style::kind_label_job(&p, k, k.label(), style::text::CONTROL);
                if ui.checkbox(&mut shown, job).changed() {
                    if shown {
                        app.canvas.hidden_kinds.remove(&k);
                    } else {
                        app.canvas.hidden_kinds.insert(k);
                    }
                }
            }
            ui.separator();
            ui.checkbox(&mut app.canvas.show_claims, "Show claim cards");
            ui.checkbox(&mut app.canvas.show_rejected, "Show rejected items");
        })
        .response
        .on_hover_text("Choose which kinds of item appear");
        let size_label = if app.canvas.size_by == SizeBy::None { format!("{} Size by", icon::CIRCLES_THREE) } else { format!("{} Size: {}", icon::CIRCLES_THREE, app.canvas.size_by.label().to_lowercase()) };
        ui.menu_button(size_label, |ui| {
            for sb in SizeBy::ALL {
                if ui.selectable_label(app.canvas.size_by == sb, sb.label()).clicked() {
                    app.canvas.size_by = sb;
                    ui.close();
                }
            }
            ui.separator();
            ui.label(RichText::new("Size only: colours keep their meaning.").small().weak());
        })
        .response
        .on_hover_text("Make well-connected items bigger, so hubs stand out");
        ui.separator();
        let claims_lbl = if claim_count > 0 {
            format!("{} Claims ({claim_count})", icon::SPARKLE)
        } else {
            format!("{} Claims", icon::SPARKLE)
        };
        ui.toggle_value(&mut app.canvas.show_claims, claims_lbl)
            .on_hover_text("Show or hide investigative Claim cards on the canvas");
        ui.toggle_value(&mut app.canvas.group_similar, format!("{} Group", icon::STACK))
            .on_hover_text(format!(
                "Fold {} or more same-type leaf items that hang off one item into a group. Double-click a group to open just that cluster.",
                app.canvas.cluster_min_size
            ));
        let group_menu_resp = ui.menu_button(icon::CARET_DOWN, |ui| {
            ui.label(RichText::new("Group similar threshold").small().weak());
            for n in [3usize, 5, 10, 25] {
                if ui.selectable_label(app.canvas.cluster_min_size == n, format!("{n}+ same-type leaves")).clicked() {
                    app.canvas.cluster_min_size = n;
                    app.canvas.group_similar = true;
                    ui.close();
                }
            }
            if !app.canvas.expanded_clusters.is_empty() {
                ui.separator();
                if ui.button(format!("Collapse {} expanded cluster(s)", app.canvas.expanded_clusters.len())).clicked() {
                    app.canvas.expanded_clusters.clear();
                    ui.close();
                }
            }
        })
        .response
        .on_hover_text("Cluster threshold & collapse options");
        style::name(&group_menu_resp, egui::WidgetType::Button, true, "Group options");
        ui.toggle_value(&mut app.canvas.spotlight, format!("{} Spotlight", icon::EYE))
            .on_hover_text("Dim unrelated items and links when hovering or selecting, so the 1-hop neighbourhood stands out");
    });
}

pub fn layout_menu(app: &mut App, ui: &mut egui::Ui, has_sel: bool) {
    ui.label(RichText::new("Spacing").small().weak());
    ui.horizontal(|ui| {
        for sp in LayoutSpacing::ALL {
            if ui.selectable_label(app.canvas.spacing == sp, sp.label()).clicked() {
                app.actions.push(Action::SetLayoutSpacing(sp));
            }
        }
    });
    ui.horizontal(|ui| {
        if ui.small_button(format!("{} Spread out", icon::ARROWS_OUT_SIMPLE)).on_hover_text("Scale coordinates outward by 35% without scrambling your layout").clicked() {
            app.actions.push(Action::SpreadLayout(1.35, false));
            ui.close();
        }
        if ui.small_button(format!("{} Tighten", icon::ARROWS_IN_SIMPLE)).on_hover_text("Pull coordinates 20% closer while keeping boxes apart").clicked() {
            app.actions.push(Action::SpreadLayout(0.8, false));
            ui.close();
        }
    });
    ui.separator();
    for (scope, sel_only) in [("Everything", false), ("Selected items", true)] {
        ui.label(RichText::new(scope).small().weak());
        ui.add_enabled_ui(!sel_only || has_sel, |ui| {
            for (k, i) in [
                (LayoutKind::Block, icon::SQUARES_FOUR),
                (LayoutKind::Radial, icon::TARGET),
                (LayoutKind::Hierarchical, icon::TREE_STRUCTURE),
                (LayoutKind::HierarchicalLR, icon::FLOW_ARROW),
                (LayoutKind::Force, icon::GRAPH),
                (LayoutKind::Circular, icon::CIRCLE_DASHED),
                (LayoutKind::Grid, icon::GRID_FOUR),
            ] {
                let active = !sel_only && app.canvas.last_layout == Some(k);
                let label = format!("{i} {}", k.label());
                let clicked = if !sel_only {
                    ui.selectable_label(active, label).clicked()
                } else {
                    ui.button(label).clicked()
                };
                if clicked {
                    app.actions.push(Action::Layout(k, sel_only));
                    ui.close();
                }
            }
        });
    }
    ui.separator();
    ui.label(RichText::new("Links").small().weak());
    ui.horizontal(|ui| {
        for ls in LinkStyle::ALL {
            if ui.selectable_label(app.canvas.link_style == ls, ls.label()).on_hover_text(ls.hint()).clicked() {
                app.canvas.link_style = ls;
            }
        }
    });
    ui.separator();
    let pause = if app.canvas.paused { format!("{} Resume layout", icon::PLAY) } else { format!("{} Pause layout", icon::PAUSE) };
    if ui.button(pause).on_hover_text("Stop the force layout so items stay where they are while you read").clicked() {
        app.canvas.paused = !app.canvas.paused;
        ui.close();
    }
    let pinned_n = app.canvas.layout.nodes.iter().filter(|n| n.pinned).count();
    ui.checkbox(&mut app.canvas.respect_pins, "Keep pinned items fixed")
        .on_hover_text("When off (default), choosing a Layout rearranges all items cleanly even if you dragged or pinned them earlier");
    if pinned_n > 0 {
        let pinned_ids: Vec<Id> = app.canvas.layout.nodes.iter().filter(|n| n.pinned).map(|n| n.id).collect();
        if ui.small_button(format!("{} Unpin all ({pinned_n})", icon::PUSH_PIN)).clicked() {
            app.actions.push(Action::Pin(pinned_ids, false));
            ui.close();
        }
    }
}

/// How links are drawn. Auto routes them in hierarchical layouts (curves and
/// shared trunks) and draws straight lines in the others.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LinkStyle {
    #[default]
    Auto,
    Straight,
    Curved,
}

impl LinkStyle {
    pub const ALL: [LinkStyle; 3] = [LinkStyle::Auto, LinkStyle::Straight, LinkStyle::Curved];
    pub fn label(self) -> &'static str {
        match self {
            LinkStyle::Auto => "Auto",
            LinkStyle::Straight => "Straight",
            LinkStyle::Curved => "Curved",
        }
    }
    pub fn hint(self) -> &'static str {
        match self {
            LinkStyle::Auto => "Routed curves and shared trunks after a hierarchical layout; straight lines otherwise",
            LinkStyle::Straight => "Always straight lines",
            LinkStyle::Curved => "Always routed curves, in any layout",
        }
    }
}

pub fn select_menu(app: &mut App, ui: &mut egui::Ui) {
    let sel_ents = app.selected_ids().len();
    select_tool_buttons(ui, sel_ents, &mut app.actions);
    ui.separator();
    if ui.button("None (Esc)").clicked() {
        app.actions.push(Action::ClearSelection);
        ui.close();
    }
    let p = app.pal;
    ui.menu_button("By type", |ui| {
        for k in EntityKind::ALL {
            let job = style::kind_label_job(&p, k, k.label(), style::text::CONTROL);
            if ui.button(job).clicked() {
                app.actions.push(Action::SelectTool(SelectTool::OfType(k)));
                ui.close();
            }
        }
    });
}

/// The Select menu's tools, shared by the canvas tool row and the right-click menu.
pub fn select_tool_buttons(ui: &mut egui::Ui, sel_ents: usize, acts: &mut Vec<Action>) {
    for (gi, group) in SelectTool::MENU.iter().enumerate() {
        if gi > 0 {
            ui.separator();
        }
        for (tool, label, needs_sel) in group.iter() {
            let (enabled, why) = match tool {
                SelectTool::ShortestPath => (
                    (2..=bananalyst_core::canvas::PATH_MAX_ITEMS).contains(&sel_ents),
                    format!("Select 2 to {} items", bananalyst_core::canvas::PATH_MAX_ITEMS),
                ),
                _ => (!needs_sel || sel_ents > 0, "Select an item first".to_string()),
            };
            let text = if matches!(tool, SelectTool::All) { format!("{label} ({})", style::cmd("A")) } else { label.to_string() };
            if ui.add_enabled(enabled, egui::Button::new(text)).on_disabled_hover_text(why).clicked() {
                acts.push(Action::SelectTool(*tool));
                ui.close();
            }
        }
    }
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    header(app, ui);
    ui.separator();
    let p = app.pal;
    let infos = app.lookup_infos();
    let mut acts: Vec<Action> = Vec::new();
    let quiet = app.quiet();
    let overlay_open = app.dialog.is_some() || app.palette.is_some();
    let Some(doc) = &app.doc else { return };
    let case: &Case = &doc.case;
    let watch = &app.watch;
    let selection = &app.selection;
    let cs = &mut app.canvas;
    let now = Instant::now();
    cs.recent.retain(|_, t| now.duration_since(*t) < Duration::from_secs(4));

    // Signature covering case state + exact hidden_kinds bitmask + open groups + per-cluster expansion.
    let hidden_mask: u64 = cs.hidden_kinds.iter().fold(0u64, |m, k| m | (1u64 << (*k as u32)));
    let open_groups_bits: u64 = case.groups.iter().enumerate().fold(0u64, |m, (i, g)| if g.open { m ^ ((i as u64 + 1).wrapping_mul(0x9e3779b9)) } else { m });
    let expanded_bits: u64 = cs.expanded_clusters.iter().fold(0u64, |m, id| {
        let b = id.as_bytes();
        let v = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        m ^ v.wrapping_mul(0x517cc1b727220a95)
    });
    let ui_sig: u64 = (cs.group_similar as u64)
        | ((cs.show_rejected as u64) << 1)
        | ((cs.cluster_min_size as u64 & 0xff) << 2)
        | (hidden_mask << 10)
        ^ open_groups_bits.rotate_left(32)
        ^ expanded_bits.rotate_left(17);
    let sig = (doc.sig(), ui_sig);

    if cs.sig != Some(sig) || cs.reload_positions {
        let folded = case.folded_with_watch(watch);
        let visible: Vec<&Entity> = case
            .entities
            .iter()
            .filter(|e| !cs.hidden_kinds.contains(&e.kind))
            .filter(|e| cs.show_rejected || e.review.status != ReviewStatus::Rejected)
            .collect();
        let visible_ids: HashSet<Id> = visible.iter().map(|e| e.id).collect();
        let edges_all: Vec<&Relationship> = case
            .relationships
            .iter()
            .filter(|r| visible_ids.contains(&r.from) && visible_ids.contains(&r.to))
            .filter(|r| cs.show_rejected || r.review.status != ReviewStatus::Rejected)
            .collect();
        let unfolded: Vec<&Entity> = visible.iter().copied().filter(|e| !folded.contains_key(&e.id)).collect();
        if cs.sig != Some(sig) {
            cs.clusters = if cs.group_similar {
                let n: Vec<(Id, EntityKind)> = unfolded.iter().filter(|e| !watch.contains_key(&(e.kind, e.value.clone()))).map(|e| (e.id, e.kind)).collect();
                let ed: Vec<(Id, Id)> = edges_all.iter().filter(|r| !folded.contains_key(&r.from) && !folded.contains_key(&r.to)).map(|r| (r.from, r.to)).collect();
                cluster_leaves(&n, &ed, cs.cluster_min_size)
                    .into_iter()
                    .filter(|cl| !cs.expanded_clusters.contains(&cl.id))
                    .collect()
            } else {
                Vec::new()
            };
        }
        let mut member_of: HashMap<Id, Id> = HashMap::new();
        for (m, g) in &folded {
            if visible_ids.contains(m) {
                member_of.insert(*m, *g);
            }
        }
        let mut cluster_of: HashMap<Id, usize> = HashMap::new();
        for (i, cl) in cs.clusters.iter().enumerate() {
            for m in &cl.members {
                cluster_of.insert(*m, i);
            }
        }
        let rep = |id: Id| -> Id {
            if let Some(g) = member_of.get(&id) {
                return *g;
            }
            cluster_of.get(&id).map(|i| cs.clusters[*i].id).unwrap_or(id)
        };
        let mut degree: HashMap<Id, usize> = HashMap::new();
        let mut deg_in: HashMap<Id, usize> = HashMap::new();
        let mut deg_out: HashMap<Id, usize> = HashMap::new();
        for r in &edges_all {
            *degree.entry(r.from).or_default() += 1;
            *degree.entry(r.to).or_default() += 1;
            *deg_out.entry(r.from).or_default() += 1;
            *deg_in.entry(r.to).or_default() += 1;
        }
        let mut nodes: Vec<Node> = Vec::new();
        for e in &unfolded {
            if cluster_of.contains_key(&e.id) {
                continue;
            }
            nodes.push(Node {
                id: e.id,
                label: e.label.clone(),
                kind: e.kind,
                group: None,
                cluster: None,
                members: 0,
                status: e.review.status,
                ai: e.ai_generated(),
                watch: watch.get(&(e.kind, e.value.clone())).cloned(),
                degree: degree.get(&e.id).copied().unwrap_or(0),
                deg_in: deg_in.get(&e.id).copied().unwrap_or(0),
                deg_out: deg_out.get(&e.id).copied().unwrap_or(0),
                bookmark: e.bookmark,
                guessed: e.property(GUESSED_TYPE).is_some(),
            });
        }
        for g in case.groups.iter().filter(|g| !g.open) {
            let members: Vec<&Entity> = g.members.iter().filter(|m| member_of.get(*m) == Some(&g.id)).filter_map(|m| case.entity(*m)).collect();
            if members.is_empty() {
                continue;
            }
            nodes.push(Node {
                id: g.id,
                label: g.label.clone(),
                kind: g.kind,
                group: Some(g.id),
                cluster: None,
                members: members.len(),
                status: if members.iter().any(|m| m.review.status == ReviewStatus::Unreviewed) { ReviewStatus::Unreviewed } else { ReviewStatus::Confirmed },
                ai: members.iter().any(|m| m.ai_generated()),
                watch: None,
                degree: 1,
                deg_in: 0,
                deg_out: 0,
                bookmark: false,
                guessed: false,
            });
        }
        for (i, cl) in cs.clusters.iter().enumerate() {
            let members: Vec<&Entity> = cl.members.iter().filter_map(|m| case.entity(*m)).collect();
            nodes.push(Node {
                id: cl.id,
                label: format!("{} {}", cl.members.len(), cl.kind.plural().to_lowercase()),
                kind: cl.kind,
                group: None,
                cluster: Some(i),
                members: members.len(),
                status: if members.iter().any(|m| m.review.status == ReviewStatus::Unreviewed) { ReviewStatus::Unreviewed } else { ReviewStatus::Confirmed },
                ai: members.iter().any(|m| m.ai_generated()),
                watch: None,
                degree: 1,
                deg_in: 0,
                deg_out: 0,
                bookmark: false,
                guessed: false,
            });
        }
        let node_index: HashMap<Id, usize> = nodes.iter().enumerate().map(|(i, n)| (n.id, i)).collect();
        let mut edges: Vec<CanvasEdge> = Vec::new();
        let mut seen_pairs = HashSet::new();
        for r in &edges_all {
            let (a, b) = (rep(r.from), rep(r.to));
            if a != b && seen_pairs.insert((a, b, r.kind.as_str())) {
                let user_label = matches!(r.provenance.first().map(|p| &p.method), Some(Method::Human { .. })) && r.kind != "linked_to";
                edges.push(CanvasEdge {
                    rel_id: r.id,
                    a,
                    b,
                    kind: r.kind.clone(),
                    ai: r.ai_generated(),
                    weight: r.weight,
                    status: r.review.status,
                    user_label,
                    curve_offset: 0.0,
                });
            }
        }
        // Assign symmetric perpendicular curve offsets for parallel edges sharing the same pair.
        let mut pair_indices: HashMap<(Id, Id), Vec<usize>> = HashMap::new();
        for (idx, ed) in edges.iter().enumerate() {
            let key = if ed.a < ed.b { (ed.a, ed.b) } else { (ed.b, ed.a) };
            pair_indices.entry(key).or_default().push(idx);
        }
        for (_, list) in pair_indices {
            let k = list.len();
            if k <= 1 {
                continue;
            }
            for (slot, &idx) in list.iter().enumerate() {
                let mag = (slot as f32 - (k - 1) as f32 / 2.0) * 30.0;
                // Keep consistent normal direction relative to the canonical (min, max) endpoint order.
                edges[idx].curve_offset = if edges[idx].a < edges[idx].b { mag } else { -mag };
            }
        }
        let sized: Vec<(Id, f32, f32)> = nodes
            .iter()
            .map(|n| (n.id, pill_width(ui.painter(), n, NODE_FONT, 32.0), 32.0))
            .collect();
        let e: Vec<(Id, Id)> = edges.iter().map(|ed| (ed.a, ed.b)).collect();
        let saved: HashMap<Id, (f32, f32, bool)> = unfolded.iter().filter_map(|e| e.canvas.map(|p| (e.id, (p.x, p.y, p.pinned)))).collect();
        cs.layout.sync_with(&sized, &e, &saved);
        if cs.reload_positions {
            for (id, (x, y, pin)) in &saved {
                cs.layout.set_position(*id, *x, *y, *pin);
            }
            cs.reload_positions = false;
        }
        cs.cache = CanvasCache {
            nodes,
            node_index,
            member_of,
            cluster_of,
            edges,
            n_visible: visible.len(),
            n_edges: edges_all.len(),
            n_folded: folded.len(),
        };
        cs.sig = Some(sig);
    }

    let clusters = cs.clusters.clone();
    let nodes = cs.cache.nodes.clone();
    let node_index = cs.cache.node_index.clone();
    let member_of = cs.cache.member_of.clone();
    let cluster_of = cs.cache.cluster_of.clone();
    let edges = cs.cache.edges.clone();
    let n_visible = cs.cache.n_visible;
    let n_edges = cs.cache.n_edges;
    let n_folded = cs.cache.n_folded;
    let rep = |id: Id| -> Id {
        if let Some(g) = member_of.get(&id) {
            return *g;
        }
        cluster_of.get(&id).map(|i| clusters[*i].id).unwrap_or(id)
    };
    // Lay out a little each frame, so the canvas never freezes.
    let steps = if nodes.len() > 1500 { 1 } else if nodes.len() > 300 { 3 } else { 8 };
    cs.animating = if cs.paused {
        false
    } else if cs.reduce_motion {
        // No animation: run the layout to rest now (bounded, for big boards).
        let budget = if nodes.len() > 1500 { 40 } else { 400 };
        let mut moving = true;
        let mut done = 0;
        while moving && done < budget {
            moving = cs.layout.step(10);
            done += 10;
        }
        moving
    } else {
        cs.layout.step(steps)
    };
    if cs.was_animating && !cs.animating {
        // Settled: keep the positions with the case.
        let pos: Vec<(Id, CanvasPos)> = cs
            .layout
            .nodes
            .iter()
            .filter(|n| case.entity(n.id).map(|e| e.canvas.map(|p| (p.x - n.x).abs() > 0.5 || (p.y - n.y).abs() > 0.5 || p.pinned != n.pinned).unwrap_or(true)).unwrap_or(false))
            .map(|n| (n.id, CanvasPos { x: n.x, y: n.y, pinned: n.pinned }))
            .collect();
        if !pos.is_empty() {
            acts.push(Action::SavePositions(pos, false));
        }
    }
    cs.was_animating = cs.animating;
    if !cs.first_fit_done && !cs.animating {
        cs.fit_requested = true;
        cs.first_fit_done = true;
    }

    // The drawing area.
    let avail = ui.available_size() - Vec2::new(0.0, 24.0);
    let (resp, painter) = ui.allocate_painter(avail.max(Vec2::new(100.0, 100.0)), Sense::click_and_drag());
    let rect = resp.rect;
    painter.rect_filled(rect, CornerRadius::same(style::tokens::R_CONTROL), c(p.surface));

    let fit_to = |cs: &mut CanvasState, ids: Option<&[Id]>| {
        let want: Option<HashSet<Id>> = ids.map(|list| list.iter().map(|i| rep(*i)).collect());
        let nodes_in: Vec<&bananalyst_core::graph::LayoutNode> = cs.layout.nodes.iter().filter(|n| want.as_ref().map(|w| w.contains(&n.id)).unwrap_or(true)).collect();
        if nodes_in.is_empty() {
            return;
        }
        let (mut x0, mut y0, mut x1, mut y1) = (f32::MAX, f32::MAX, f32::MIN, f32::MIN);
        for n in nodes_in {
            x0 = x0.min(n.x - n.w / 2.0);
            y0 = y0.min(n.y - n.h / 2.0);
            x1 = x1.max(n.x + n.w / 2.0);
            y1 = y1.max(n.y + n.h / 2.0);
        }
        let bw = (x1 - x0).max(1.0) + 120.0;
        let bh = (y1 - y0).max(1.0) + 120.0;
        cs.zoom = (rect.width() / bw).min(rect.height() / bh).clamp(0.01, 1.6);
        cs.pan = Vec2::new(-(x0 + x1) / 2.0, -(y0 + y1) / 2.0);
    };
    if let Some(prev) = cs.last_center {
        if prev != rect.center() {
            cs.pan += (prev - rect.center()) / cs.zoom;
        }
    }
    cs.last_center = Some(rect.center());
    if cs.fit_requested {
        fit_to(cs, None);
        cs.fit_requested = false;
    }
    if let Some(ids) = cs.zoom_to.take() {
        fit_to(cs, Some(&ids));
    }
    let center = rect.center();

    // Pan with two-finger scroll; zoom with pinch or ⌘-scroll, around the pointer.
    if resp.hovered() && !overlay_open {
        let (scroll, pinch) = ui.input(|i| (i.smooth_scroll_delta, i.zoom_delta()));
        if (pinch - 1.0).abs() > 1e-4 {
            if let Some(ptr) = resp.hover_pos() {
                let before = (ptr - center) / cs.zoom - cs.pan;
                cs.zoom = (cs.zoom * pinch).clamp(0.01, 3.0);
                let after = (ptr - center) / cs.zoom - cs.pan;
                cs.pan += after - before;
            }
        } else if scroll != Vec2::ZERO {
            cs.pan += scroll / cs.zoom;
        }
    }
    let zoom = cs.zoom;
    let pan = cs.pan;
    let to_screen = |x: f32, y: f32| -> Pos2 { center + (Vec2::new(x, y) + pan) * zoom };
    let to_world = |pos: Pos2| -> (f32, f32) {
        let v = (pos - center) / zoom - pan;
        (v.x, v.y)
    };
    cs.view_center = to_world(center);
    if let Some(ptr) = resp.hover_pos() {
        cs.pointer_world = to_world(ptr);
    }

    // Subtle spatial dot grid for tactile panning and scale perception (fades out at low zoom).
    if zoom >= 0.35 {
        let step_world = 40.0f32;
        let step_px = step_world * zoom;
        if step_px >= 14.0 {
            let dot_alpha = ((zoom - 0.35) / 0.45).clamp(0.0, 1.0) * if p.dark { 0.35 } else { 0.55 };
            let dot_col = c(p.border).gamma_multiply(dot_alpha);
            let (wx0, wy0) = to_world(rect.left_top());
            let (wx1, wy1) = to_world(rect.right_bottom());
            let gx0 = (wx0 / step_world).floor() as i32;
            let gx1 = (wx1 / step_world).ceil() as i32;
            let gy0 = (wy0 / step_world).floor() as i32;
            let gy1 = (wy1 / step_world).ceil() as i32;
            if (gx1 - gx0) * (gy1 - gy0) <= 2500 {
                for gx in gx0..=gx1 {
                    let sx = to_screen(gx as f32 * step_world, 0.0).x;
                    for gy in gy0..=gy1 {
                        let sy = to_screen(0.0, gy as f32 * step_world).y;
                        painter.circle_filled(Pos2::new(sx, sy), 1.0, dot_col);
                    }
                }
            }
        }
    }

    // Semantic & adaptive zoom: compact dots when far out, compact labels in between.
    let icons_only = zoom < 0.25;
    let compact = zoom < 0.7;
    let adaptive_dot_rad = (zoom / 0.25).clamp(0.0, 1.0) * 4.5 + 5.5;

    let selected: HashSet<Id> = selection
        .iter()
        .filter_map(|s| match s {
            ItemRef::Entity(id) => Some(*id),
            _ => None,
        })
        .collect();
    let selected_rels: HashSet<Id> = selection
        .iter()
        .filter_map(|s| match s {
            ItemRef::Relationship(id) => Some(*id),
            _ => None,
        })
        .collect();
    let selected_claims: HashSet<Id> = selection
        .iter()
        .filter_map(|s| match s {
            ItemRef::Claim(id) => Some(*id),
            _ => None,
        })
        .collect();
    let mut selected_rep: HashSet<Id> = selected.iter().map(|id| rep(*id)).collect();
    if let Some(g) = cs.selected_group {
        selected_rep.insert(g);
    }
    let matches: HashSet<Id> = cs.find.as_ref().map(|f| f.matches.iter().map(|m| rep(*m)).collect()).unwrap_or_default();

    // Visible investigative Claim cards (screen rectangles placed after entity pills so
    // unpinned claims never collide with entity pills, other claims, or panel edges).
    let visible_claims: Vec<&Claim> = if cs.show_claims {
        case.claims
            .iter()
            .filter(|cl| cs.show_rejected || cl.review.status != ReviewStatus::Rejected)
            .collect()
    } else {
        Vec::new()
    };

    // Screen rects for nodes.
    // "Size by": a log scale from 1× to SIZE_BY_MAX× over the case's range.
    let metric = |n: &Node| -> usize {
        match cs.size_by {
            SizeBy::None => 0,
            SizeBy::Links => n.degree,
            SizeBy::Incoming => n.deg_in,
            SizeBy::Outgoing => n.deg_out,
        }
    };
    let max_metric = nodes.iter().map(metric).max().unwrap_or(0);
    let scale_of = |n: &Node| -> f32 {
        if max_metric == 0 || n.is_group() {
            1.0
        } else {
            1.0 + (SIZE_BY_MAX - 1.0) * ((1.0 + metric(n) as f32).ln() / (1.0 + max_metric as f32).ln())
        }
    };
    let mut scale: HashMap<Id, f32> = HashMap::new();
    let mut screen: HashMap<Id, Rect> = HashMap::new();
    for n in &nodes {
        let s = scale_of(n);
        if s != 1.0 {
            scale.insert(n.id, s);
        }
        if let Some(ln) = cs.layout.node(n.id) {
            let pos = to_screen(ln.x, ln.y);
            // Boxes keep a readable size on screen whatever the zoom; when they
            // would collide, label placement turns the lower-priority ones
            // into icons/dots instead of letting text overlap.
            // Size by grows the dot, or the pill's height and medallion; the
            // label text stays the same size.
            let size = if icons_only {
                let bump = if n.degree >= 5 || n.is_group() || n.watch.is_some() || n.bookmark { 2.5 } else { 0.0 };
                Vec2::splat((adaptive_dot_rad + bump) * 2.0 * s)
            } else if compact {
                let h = 26.0 * s;
                Vec2::new(pill_width(&painter, n, COMPACT_FONT, 26.0) + (h - 26.0), h)
            } else {
                Vec2::new(ln.w + ln.h * (s - 1.0), ln.h * s)
            };
            screen.insert(n.id, Rect::from_center_size(pos, size));
        }
    }

    let mut claim_world: HashMap<Id, (f32, f32)> = HashMap::new();
    let mut claim_screen: HashMap<Id, Rect> = HashMap::new();
    for (ci, cl) in visible_claims.iter().enumerate() {
        let c_size = if icons_only {
            Vec2::new(18.0, 14.0)
        } else if compact {
            Vec2::new(176.0, 54.0)
        } else {
            Vec2::new(234.0, 74.0)
        };
        let explicit_world = match &cs.drag {
            Drag::Claim { id, cur_world, .. } if *id == cl.id => Some(*cur_world),
            _ => cl.canvas.filter(|cp| cp.pinned && cp.x.is_finite() && cp.y.is_finite()).map(|cp| (cp.x, cp.y)),
        };
        let (world_pos, crect) = if let Some(wp) = explicit_world {
            (wp, Rect::from_center_size(to_screen(wp.0, wp.1), c_size))
        } else {
            let mut sx = 0.0f32;
            let mut sy = 0.0f32;
            let mut n = 0usize;
            for &eid in &cl.entity_ids {
                if let Some(ln) = cs.layout.node(rep(eid)) {
                    sx += ln.x;
                    sy += ln.y;
                    n += 1;
                }
            }
            let stag = (ci % 6) as f32;
            let base_w = if n > 0 {
                (sx / n as f32 + 150.0, sy / n as f32 - 80.0 + stag * 105.0)
            } else {
                (170.0, -110.0 + stag * 105.0)
            };
            let mut sc = to_screen(base_w.0, base_w.1);
            let min_x = rect.left() + c_size.x * 0.5 + 14.0;
            let max_x = rect.right() - c_size.x * 0.5 - 14.0;
            let min_y = rect.top() + 84.0 + c_size.y * 0.5;
            let max_y = rect.bottom() - 56.0 - c_size.y * 0.5;
            if min_x < max_x {
                sc.x = sc.x.clamp(min_x, max_x);
            }
            if min_y < max_y {
                sc.y = sc.y.clamp(min_y, max_y);
            }
            for step in 0..16 {
                let cand = Rect::from_center_size(sc, c_size);
                let padded = cand.expand(8.0);
                let collides = claim_screen.values().any(|r| r.intersects(padded))
                    || screen.values().any(|r| r.intersects(padded));
                if !collides {
                    break;
                }
                sc.y += c_size.y + 12.0;
                if min_y < max_y && sc.y > max_y {
                    sc.y = min_y;
                    if step % 4 == 3 && min_x < max_x {
                        sc.x = (sc.x - (c_size.x + 16.0)).max(min_x);
                    }
                }
            }
            let cand = Rect::from_center_size(sc, c_size);
            (to_world(cand.center()), cand)
        };
        claim_world.insert(cl.id, world_pos);
        claim_screen.insert(cl.id, crect);
    }

    // Labels: highest priority first, never overlapping.
    let clip = rect.expand(40.0);
    let mut order: Vec<usize> = (0..nodes.len()).filter(|i| screen.get(&nodes[*i].id).map(|r| clip.intersects(*r)).unwrap_or(false)).collect();
    let prio = |n: &Node| -> f32 {
        let mut s = n.degree as f32;
        if selected_rep.contains(&n.id) || matches.contains(&n.id) {
            s += 10_000.0;
        }
        if n.watch.is_some() {
            s += 1000.0;
        }
        if n.bookmark {
            s += 800.0;
        }
        if n.is_group() {
            s += 500.0;
        }
        s
    };
    order.sort_by(|a, b| prio(&nodes[*b]).partial_cmp(&prio(&nodes[*a])).unwrap_or(std::cmp::Ordering::Equal));
    let cands: Vec<(GRect, f32)> = order
        .iter()
        .map(|i| {
            let n = &nodes[*i];
            let r = screen[&n.id];
            let r = if icons_only {
                let w = n.label.chars().count().min(28) as f32 * 6.6 + 8.0;
                Rect::from_min_size(Pos2::new(r.right() + 4.0, r.center().y - 8.0), Vec2::new(w, 16.0)).union(r)
            } else {
                r
            };
            (GRect { x0: r.left(), y0: r.top(), x1: r.right(), y1: r.bottom() }, prio(n))
        })
        .collect();
    let shown = place_labels(&cands, if icons_only { 3.0 } else { 2.0 });
    let mut labelled: HashSet<Id> = HashSet::new();
    for (k, i) in order.iter().enumerate() {
        if shown[k] && (!icons_only || prio(&nodes[*i]) >= 500.0) {
            labelled.insert(nodes[*i].id);
        }
    }

    // Spotlight dimming: isolate the 1-hop neighbourhood of selected or hovered items (and Claims).
    let hit_pre = |pos: Pos2| -> Option<Id> { order.iter().find(|i| screen[&nodes[**i].id].expand(4.0).contains(pos)).map(|i| nodes[*i].id) };
    let hit_claim_pre = |pos: Pos2| -> Option<Id> {
        visible_claims
            .iter()
            .rev()
            .find(|cl| claim_screen.get(&cl.id).is_some_and(|r| r.expand(3.0).contains(pos)))
            .map(|cl| cl.id)
    };
    let hover_claim_pre = if matches!(cs.drag, Drag::None) && !overlay_open { resp.hover_pos().and_then(hit_claim_pre) } else { None };
    let hover_node_pre = if matches!(cs.drag, Drag::None) && !overlay_open && hover_claim_pre.is_none() { resp.hover_pos().and_then(hit_pre) } else { None };
    let mut spotlight_nodes: HashSet<Id> = HashSet::new();
    let mut spotlight_claims: HashSet<Id> = HashSet::new();
    let mut spotlight_active = false;
    if cs.spotlight {
        let mut seeds: HashSet<Id> = selected_rep.clone();
        for ed in &edges {
            if selected_rels.contains(&ed.rel_id) {
                seeds.insert(ed.a);
                seeds.insert(ed.b);
            }
        }
        for cl in &visible_claims {
            if selected_claims.contains(&cl.id) || hover_claim_pre == Some(cl.id) {
                spotlight_claims.insert(cl.id);
                for &eid in &cl.entity_ids {
                    seeds.insert(rep(eid));
                }
            }
        }
        if seeds.is_empty() && spotlight_claims.is_empty() {
            if let Some(hn) = hover_node_pre {
                seeds.insert(hn);
            }
        }
        if !seeds.is_empty() || !spotlight_claims.is_empty() {
            spotlight_active = true;
            spotlight_nodes.extend(&seeds);
            for ed in &edges {
                if seeds.contains(&ed.a) || seeds.contains(&ed.b) {
                    spotlight_nodes.insert(ed.a);
                    spotlight_nodes.insert(ed.b);
                }
            }
            for cl in &visible_claims {
                if cl.entity_ids.iter().any(|eid| seeds.contains(&rep(*eid))) {
                    spotlight_claims.insert(cl.id);
                }
            }
        }
    }

    // Adaptive edge alpha at low zoom so dense graphs stay legible.
    let zoom_edge_alpha = ((zoom - 0.02) / 0.36).clamp(0.26, 1.0);

    // Planned link paths (core::route): after a hierarchical layout when Links
    // is Auto, or always when Links is Curved. Re-planned only when items move.
    let hier = matches!(cs.last_layout, Some(LayoutKind::Hierarchical | LayoutKind::HierarchicalLR));
    let orient = if cs.last_layout == Some(LayoutKind::HierarchicalLR) { Orientation::LeftRight } else { Orientation::TopDown };
    let rnodes: Vec<RNode> = nodes
        .iter()
        .filter_map(|n| cs.layout.node(n.id).map(|ln| RNode { id: n.id, x: ln.x, y: ln.y, w: ln.w, h: ln.h }))
        .collect();
    // Auto also checks the items are still in rows: a case laid out as a
    // hierarchy that has since grown free-form gets straight links again.
    let in_rows = hier && route::looks_layered(&rnodes, orient);
    let layered = match cs.link_style {
        LinkStyle::Straight => None,
        LinkStyle::Auto => in_rows.then_some(true),
        LinkStyle::Curved => Some(in_rows),
    };
    // Screen polyline, label point, whether to draw the arrowhead, and whether
    // to dash from the far end (trunk members share their dash phase), by link.
    let mut paths: HashMap<Id, (Vec<Pos2>, Pos2, bool)> = HashMap::new();
    let mut dash_from_end: HashSet<Id> = HashSet::new();
    if let Some(layered) = layered {
        let key = {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            (layered, orient == Orientation::LeftRight).hash(&mut h);
            for n in &rnodes {
                (n.id, (n.x * 2.0) as i32, (n.y * 2.0) as i32, n.w as i32, n.h as i32).hash(&mut h);
            }
            for ed in &edges {
                (ed.a, ed.b).hash(&mut h);
            }
            h.finish()
        };
        if cs.route_cache.0 != key || cs.route_cache.1.len() != edges.len() {
            let pairs: Vec<(Id, Id)> = edges.iter().map(|e| (e.a, e.b)).collect();
            cs.route_cache = (key, route::route(&rnodes, &pairs, orient, layered, route::TRUNK_MIN));
        }
        let lr = orient == Orientation::LeftRight;
        // Ends sit on the items' drawn edges (screen boxes can differ from layout boxes).
        let snap = |p: &mut Pos2, r: &Rect| {
            if lr {
                p.y = p.y.clamp(r.top() + 3.0, r.bottom() - 3.0).max(r.top());
                p.x = if p.x > r.center().x { r.right() } else { r.left() };
            } else {
                p.x = p.x.clamp(r.left() + 3.0, r.right() - 3.0).max(r.left());
                p.y = if p.y > r.center().y { r.bottom() } else { r.top() };
            }
        };
        for (ed, rt) in edges.iter().zip(cs.route_cache.1.iter()) {
            let (Some(rt), Some(ra), Some(rb)) = (rt, screen.get(&ed.a), screen.get(&ed.b)) else { continue };
            let mut pts: Vec<Pos2> = rt.flatten(12).iter().map(|(x, y)| to_screen(*x, *y)).collect();
            if pts.len() < 2 {
                continue;
            }
            snap(&mut pts[0], ra);
            let last = pts.len() - 1;
            snap(&mut pts[last], rb);
            let arrow = rt.trunk.map(|t| !t.shared_end_is_to || t.first_at_shared_end).unwrap_or(true);
            if rt.trunk.map(|t| t.shared_end_is_to).unwrap_or(false) {
                dash_from_end.insert(ed.rel_id);
            }
            paths.insert(ed.rel_id, (pts, to_screen(rt.label_at.0, rt.label_at.1), arrow));
        }
    }

    // Edges: draw dimmed background edges first, then focused/selected edges on top.
    for pass in [false, true] {
        for ed in &edges {
            let (Some(ra), Some(rb)) = (screen.get(&ed.a), screen.get(&ed.b)) else { continue };
            let (pa, pb) = (ra.center(), rb.center());
            let ctrl = edge_ctrl(pa, pb, ed.curve_offset);
            let path = paths.get(&ed.rel_id);
            let mut edge_bb = Rect::from_two_pos(pa, pb);
            if let Some(cp) = ctrl {
                edge_bb = edge_bb.union(Rect::from_center_size(cp, Vec2::splat(4.0)));
            }
            if let Some((pts, _, _)) = path {
                edge_bb = Rect::from_points(pts);
            }
            if !clip.intersects(edge_bb) {
                continue;
            }
            let is_sel_edge = selected_rels.contains(&ed.rel_id);
            let hl = is_sel_edge || selected_rep.contains(&ed.a) || selected_rep.contains(&ed.b);
            let in_spot = !spotlight_active || is_sel_edge || (spotlight_nodes.contains(&ed.a) && spotlight_nodes.contains(&ed.b));
            let is_front = hl || (spotlight_active && in_spot);
            if is_front != pass {
                continue;
            }

            let base_col = if is_sel_edge {
                c(p.selection_inner)
            } else if ed.ai {
                c(p.ai)
            } else {
                c(p.edge)
            };
            let alpha = if is_sel_edge || hl {
                1.0
            } else if spotlight_active && !in_spot {
                0.14
            } else if spotlight_active && in_spot {
                0.92
            } else {
                zoom_edge_alpha
            };
            let colour = base_col.gamma_multiply(alpha);
            let base = ed.weight.map(|w| 1.2 + (w.clamp(0.0, 10.0) as f32) * 0.5).unwrap_or(1.2);
            let width = if is_sel_edge {
                base + 1.8
            } else if hl {
                base + 1.0
            } else if icons_only {
                (base * 0.85).max(0.8)
            } else {
                base
            };
            let dashed = ed.status == ReviewStatus::Unreviewed && !icons_only;
            if let Some((pts, _, arrow)) = path {
                if is_sel_edge {
                    painter.add(Shape::line(pts.clone(), Stroke::new(width + 4.0, c(p.selection))));
                }
                if dashed {
                    // Dash from the trunk's shared end so overlapping stretches line up.
                    if dash_from_end.contains(&ed.rel_id) {
                        let rev: Vec<Pos2> = pts.iter().rev().copied().collect();
                        painter.extend(Shape::dashed_line(&rev, Stroke::new(width, colour), 6.0, 4.0));
                    } else {
                        painter.extend(Shape::dashed_line(pts, Stroke::new(width, colour), 6.0, 4.0));
                    }
                } else {
                    painter.add(Shape::line(pts.clone(), Stroke::new(width, colour)));
                }
                if !icons_only && *arrow {
                    let n = pts.len();
                    let hit = pts[n - 1];
                    let dir = (hit - pts[n - 2]).normalized();
                    let left = hit - dir * 9.0 + dir.rot90() * 4.5;
                    let right = hit - dir * 9.0 - dir.rot90() * 4.5;
                    painter.add(Shape::convex_polygon(vec![hit, left, right], colour, Stroke::NONE));
                }
            } else if is_sel_edge {
                // Solid yellow casing under the (possibly dashed) dark core.
                draw_edge_curve(&painter, pa, pb, ctrl, Stroke::new(width + 4.0, c(p.selection)), false);
            }
            if path.is_none() {
                draw_edge_curve(&painter, pa, pb, ctrl, Stroke::new(width, colour), dashed);
            }

            if !icons_only && path.is_none() {
                // Arrowhead tangent to the curve arriving at `rb`.
                let from_tangent = ctrl.unwrap_or(pa);
                let dir = (pb - from_tangent).normalized();
                let hit = edge_exit(*rb, from_tangent, pb);
                let left = hit - dir * 9.0 + dir.rot90() * 4.5;
                let right = hit - dir * 9.0 - dir.rot90() * 4.5;
                painter.add(Shape::convex_polygon(vec![hit, left, right], colour, Stroke::NONE));
            }
            if is_sel_edge || (hl && zoom >= 0.65) || (ed.user_label && zoom >= 0.9 && in_spot) {
                let mid = path.map(|(_, l, _)| *l).unwrap_or_else(|| edge_midpoint(pa, pb, ctrl));
                let mut text = rel::label(&ed.kind);
                if let Some(w) = ed.weight {
                    text.push_str(&format!(" ({w})"));
                }
                let text_col = if is_sel_edge { c(p.text) } else { c(p.text_muted) };
                let galley = painter.layout_no_wrap(text, style::regular(style::text::FOOTNOTE), text_col);
                let br = Rect::from_center_size(mid, galley.size() + Vec2::new(8.0, 2.0));
                painter.rect_filled(br, CornerRadius::same(style::tokens::R_BADGE), c(p.surface));
                if is_sel_edge {
                    painter.rect_stroke(br, CornerRadius::same(style::tokens::R_BADGE), Stroke::new(style::tokens::STROKE_EMPHASIS, c(p.selection)), StrokeKind::Outside);
                }
                painter.galley(br.min + Vec2::new(4.0, 1.0), galley, text_col);
            }
        }
    }

    // Nodes: draw dimmed nodes first, focused/selected nodes on top.
    for pass in [false, true] {
        for i in order.iter().rev() {
            let n = &nodes[*i];
            let in_spot = !spotlight_active || spotlight_nodes.contains(&n.id);
            if in_spot != pass {
                continue;
            }
            let r = screen[&n.id];
            let ns = node_style(&p, n);
            let dim = if in_spot { 1.0 } else { p.spotlight_dim };
            let fill = ns.pill_fill.gamma_multiply(dim);
            let stroke_col = ns.pill_stroke.gamma_multiply(dim);
            let med_fill = ns.medallion_fill.gamma_multiply(dim);
            let med_stroke = ns.medallion_stroke.map(|s| s.gamma_multiply(dim));
            let icon_col = ns.icon_col.gamma_multiply(dim);
            let txt_alpha = if in_spot { 1.0 } else { p.spotlight_dim };
            let is_sel = selected_rep.contains(&n.id);
            let has_watch = n.watch.is_some();
            // New items glow for 4 s, fading out; with Reduce motion the glow
            // stays steady and then goes.
            let fresh = cs
                .recent
                .get(&n.id)
                .map(|t| {
                    let f = 1.0 - now.duration_since(*t).as_secs_f32() / 4.0;
                    if cs.reduce_motion {
                        if f > 0.0 { 1.0 } else { 0.0 }
                    } else {
                        f
                    }
                })
                .unwrap_or(0.0);
            if icons_only || !labelled.contains(&n.id) {
                let rad = if icons_only { r.width() * 0.5 } else { 11.5 * scale.get(&n.id).copied().unwrap_or(1.0) };
                let ctr = r.center();
                if fresh > 0.0 {
                    painter.circle_filled(ctr, rad + 7.0, c(p.control_on).gamma_multiply(fresh));
                }
                // Confirmed dots are solid type-hue fills; unreviewed dots are soft
                // type-tinted fills with a crisp type-hue ring so both type density
                // AND review density read cleanly even at 600-node macro zoom.
                let (dot_fill, dot_ring, dot_icon) = if ns.dashed {
                    (ns.type_bg.gamma_multiply(dim), ns.pill_stroke.gamma_multiply(dim), ns.type_fg.gamma_multiply(dim))
                } else if n.status == ReviewStatus::Rejected {
                    (c(p.surface_alt).gamma_multiply(dim), c(p.border_strong).gamma_multiply(dim), ns.icon_col.gamma_multiply(dim))
                } else {
                    (ns.type_fg.gamma_multiply(dim), ns.type_fg.gamma_multiply(dim), c(p.surface).gamma_multiply(dim))
                };
                if n.is_group() {
                    let sq = Rect::from_center_size(ctr, Vec2::splat(rad * 2.0));
                    let back = sq.translate(Vec2::new(3.0, -3.0));
                    painter.rect_filled(back, CornerRadius::same(style::tokens::R_BADGE), dot_fill);
                    painter.rect_stroke(back, CornerRadius::same(style::tokens::R_BADGE), Stroke::new(style::tokens::STROKE_HAIRLINE, dot_ring), StrokeKind::Inside);
                    painter.rect_filled(sq, CornerRadius::same(style::tokens::R_BADGE), dot_fill);
                    painter.rect_stroke(sq, CornerRadius::same(style::tokens::R_BADGE), Stroke::new(style::tokens::STROKE_ITEM, dot_ring), StrokeKind::Inside);
                } else {
                    painter.circle_filled(ctr, rad, dot_fill);
                    if ns.dashed && !icons_only {
                        dashed_rect(&painter, Rect::from_center_size(ctr, Vec2::splat(rad * 2.0)), rad, Stroke::new(style::tokens::STROKE_ITEM, dot_ring));
                    } else if ns.dashed || n.status == ReviewStatus::Rejected {
                        painter.circle_stroke(ctr, rad, Stroke::new(if icons_only { 1.35 } else { 1.5 }, dot_ring));
                    }
                }
                if rad >= 7.5 {
                    painter.text(ctr, Align2::CENTER_CENTER, kind_icon(n.kind), FontId::proportional((rad * 1.15).clamp(9.0, 13.0)), dot_icon);
                }
                // Orthogonal status halos & micro-dots at zoomed-out scale:
                if has_watch {
                    painter.circle_stroke(ctr, rad + 2.5, Stroke::new(style::tokens::STROKE_EMPHASIS, c(p.risk)));
                    let badge_pos = ctr + Vec2::new(rad * 0.72, -rad * 0.72);
                    painter.circle_filled(badge_pos, 3.6, c(p.risk));
                    painter.circle_stroke(badge_pos, 3.6, Stroke::new(style::tokens::STROKE_HAIRLINE, c(p.surface)));
                }
                if n.ai {
                    let ai_pos = ctr + Vec2::new(rad * 0.72, rad * 0.72);
                    painter.circle_filled(ai_pos, 3.3, c(p.ai).gamma_multiply(dim));
                    painter.circle_stroke(ai_pos, 3.3, Stroke::new(style::tokens::STROKE_HAIRLINE, c(p.surface)));
                }
                if is_sel {
                    selection_ring_circle(&painter, &p, ctr, rad + if has_watch { 4.0 } else { 1.5 });
                } else if matches.contains(&n.id) {
                    let m = rad + if has_watch { 5.5 } else { 4.0 };
                    dashed_rect(&painter, Rect::from_center_size(ctr, Vec2::splat(m * 2.0)), m, Stroke::new(style::tokens::STROKE_EMPHASIS, c(p.text)));
                }
                if icons_only && labelled.contains(&n.id) && in_spot {
                    painter.text(Pos2::new(r.right() + 5.0, ctr.y), Align2::LEFT_CENTER, shorten(&n.label, 28), style::regular(style::text::FOOTNOTE), c(p.text));
                }
                continue;
            }
            let radius = r.height() / 2.0;
            if fresh > 0.0 {
                painter.rect_filled(r.expand(6.0), CornerRadius::same((radius + 6.0) as u8), c(p.control_on).gamma_multiply(fresh));
            }
            if n.is_group() {
                let back = r.translate(Vec2::new(4.0, -4.0));
                painter.rect_filled(back, CornerRadius::same(radius as u8), fill);
                painter.rect_stroke(back, CornerRadius::same(radius as u8), Stroke::new(style::tokens::STROKE_HAIRLINE, stroke_col), StrokeKind::Inside);
            }
            if !p.dark && in_spot {
                painter.rect_filled(
                    r.translate(Vec2::new(0.0, 1.5)),
                    CornerRadius::same(radius as u8),
                    Color32::from_black_alpha(14),
                );
            }
            painter.rect_filled(r, CornerRadius::same(radius as u8), fill);
            let width = style::tokens::STROKE_ITEM;
            if ns.dashed {
                dashed_rect(&painter, r.shrink(0.8), radius, Stroke::new(width, stroke_col));
            } else {
                painter.rect_stroke(r, CornerRadius::same(radius as u8), Stroke::new(width, stroke_col), StrokeKind::Inside);
            }
            // Orthogonal watch-list halo (crimson outer ring) and selection ring (banana gold).
            if has_watch {
                painter.rect_stroke(
                    r.expand(2.5),
                    CornerRadius::same((radius + 2.5) as u8),
                    Stroke::new(style::tokens::STROKE_EMPHASIS, c(p.risk)),
                    StrokeKind::Outside,
                );
            }
            if is_sel {
                selection_ring_rect(&painter, &p, r.expand(if has_watch { 4.5 } else { 1.0 }), radius);
            } else if matches.contains(&n.id) {
                let expand = if has_watch { 5.5 } else { 4.0 };
                dashed_rect(&painter, r.expand(expand), radius + expand, Stroke::new(style::tokens::STROKE_EMPHASIS, c(p.text)));
            }
            // Left circular entity-type medallion.
            let med_center = Pos2::new(r.left() + radius, r.center().y);
            let med_r = (radius - 3.0).max(8.0);
            painter.circle_filled(med_center, med_r, med_fill);
            if let Some(ms) = med_stroke {
                painter.circle_stroke(med_center, med_r, Stroke::new(style::tokens::STROKE_ITEM, ms));
            }
            let icon_size = if compact { 12.5 } else { 14.5 };
            painter.text(med_center, Align2::CENTER_CENTER, kind_icon(n.kind), FontId::proportional(icon_size), icon_col);

            // Inline watch-list icon, entity label, and compact AI micro-tag.
            let font_size = if compact { COMPACT_FONT } else { NODE_FONT };
            let txt_col = if n.status == ReviewStatus::Rejected { c(p.text_muted) } else { c(p.text) }.gamma_multiply(txt_alpha);
            let mut cursor_x = r.left() + r.height() + 4.0;
            if has_watch {
                painter.text(
                    Pos2::new(cursor_x, r.center().y),
                    Align2::LEFT_CENTER,
                    icon::WARNING,
                    FontId::proportional(font_size),
                    c(p.risk),
                );
                cursor_x += font_size + 4.0;
            }
            painter.text(
                Pos2::new(cursor_x, r.center().y),
                Align2::LEFT_CENTER,
                pill_label(n),
                FontId::proportional(font_size),
                txt_col,
            );
            if n.ai {
                let ai_w = 22.0;
                let ai_h = if compact { 14.0 } else { 16.0 };
                let ai_rect = Rect::from_center_size(
                    Pos2::new(r.right() - 10.0 - ai_w * 0.5, r.center().y),
                    Vec2::new(ai_w, ai_h),
                );
                painter.rect_filled(ai_rect, CornerRadius::same((ai_h * 0.5) as u8), c(p.ai_bg).gamma_multiply(dim));
                painter.rect_stroke(ai_rect, CornerRadius::same((ai_h * 0.5) as u8), Stroke::new(style::tokens::STROKE_HAIRLINE, c(p.ai).gamma_multiply(dim)), StrokeKind::Inside);
                painter.text(ai_rect.center(), Align2::CENTER_CENTER, "AI", style::bold(style::text::BADGE), c(p.ai).gamma_multiply(dim));
            }
            if n.bookmark {
                painter.text(Pos2::new(r.right() - 6.0, r.top() - 2.0), Align2::CENTER_CENTER, icon::BOOKMARK_SIMPLE, style::regular(style::text::BODY), c(p.accent_strong).gamma_multiply(txt_alpha));
            }
            if n.guessed && !compact {
                painter.text(Pos2::new(r.left() + 4.0, r.top() - 3.0), Align2::CENTER_CENTER, "?", style::bold(style::text::FOOTNOTE), c(p.text_muted).gamma_multiply(txt_alpha));
            }
            if zoom >= 1.3 && in_spot {
                let sub = if n.is_group() { format!("Group of {} \u{2014} double-click to open", n.members) } else { n.kind.label().to_string() };
                painter.text(Pos2::new(r.center().x, r.bottom() + 9.0), Align2::CENTER_CENTER, sub, style::regular(style::text::CAPTION), c(p.text_muted));
            }
        }
    }

    // Draw investigative Claim cards & their dashed entity connectors.
    if !visible_claims.is_empty() {
        for cl in &visible_claims {
            let Some(&cr) = claim_screen.get(&cl.id) else { continue };
            let in_spot = !spotlight_active || spotlight_claims.contains(&cl.id);
            let link_alpha = if in_spot { 0.72 * zoom_edge_alpha } else { 0.16 };
            let line_col = if cl.review.status == ReviewStatus::Rejected {
                c(p.text_muted)
            } else if cl.ai_generated() {
                c(p.ai)
            } else {
                c(p.accent_strong)
            }
            .gamma_multiply(link_alpha);
            for &eid in &cl.entity_ids {
                if let Some(er) = screen.get(&rep(eid)) {
                    if !clip.intersects(cr) && !clip.intersects(*er) {
                        continue;
                    }
                    painter.extend(Shape::dashed_line(
                        &[cr.center(), er.center()],
                        Stroke::new(if selected_claims.contains(&cl.id) { 2.0 } else { 1.4 }, line_col),
                        5.0,
                        4.0,
                    ));
                }
            }
        }
        for cl in &visible_claims {
            let Some(&cr) = claim_screen.get(&cl.id) else { continue };
            if !clip.intersects(cr) {
                continue;
            }
            let is_sel = selected_claims.contains(&cl.id);
            let in_spot = !spotlight_active || spotlight_claims.contains(&cl.id);
            let dim = if in_spot { 1.0 } else { 0.34 };
            let accent = if cl.review.status == ReviewStatus::Rejected {
                c(p.text_muted)
            } else if cl.ai_generated() {
                c(p.ai)
            } else if cl.review.status.is_confirmed() {
                c(p.accent_strong)
            } else {
                c(p.unreviewed)
            };
            if icons_only {
                painter.rect_filled(cr, CornerRadius::same(3), accent.gamma_multiply(dim));
                if is_sel {
                    selection_ring_rect(&painter, &p, cr.expand(2.0), 4.0);
                }
                continue;
            }
            if !p.dark && in_spot {
                painter.rect_filled(cr.translate(Vec2::new(0.0, 2.0)), CornerRadius::same(8), Color32::from_black_alpha(18));
            }
            painter.rect_filled(cr, CornerRadius::same(8), c(p.surface).gamma_multiply(if in_spot { 1.0 } else { 0.65 }));
            // Top colored header strip distinguishing Claim cards from Entity pills.
            let strip = Rect::from_min_max(cr.left_top(), Pos2::new(cr.right(), cr.top() + 3.5));
            painter.rect_filled(strip, CornerRadius { nw: 8, ne: 8, sw: 0, se: 0 }, accent.gamma_multiply(dim));
            if cl.review.status == ReviewStatus::Unreviewed {
                dashed_rect(&painter, cr.shrink(0.6), 8.0, Stroke::new(style::tokens::STROKE_ITEM, accent.gamma_multiply(dim)));
            } else {
                painter.rect_stroke(cr, CornerRadius::same(8), Stroke::new(style::tokens::STROKE_ITEM, accent.gamma_multiply(dim)), StrokeKind::Inside);
            }
            if is_sel {
                selection_ring_rect(&painter, &p, cr.expand(2.0), 9.0);
            }
            let pad_x = 9.0;
            let hdr_y = cr.top() + if compact { 12.0 } else { 15.0 };
            let hdr_text = format!(
                "{} CLAIM \u{2022} {} \u{2022} {} ev",
                icon::SPARKLE,
                cl.confidence.phrase(),
                cl.evidence_ids.len()
            );
            painter.text(
                Pos2::new(cr.left() + pad_x, hdr_y),
                Align2::LEFT_CENTER,
                shorten(&hdr_text, if compact { 24 } else { 32 }),
                style::bold(if compact { 9.5 } else { 10.5 }),
                accent.gamma_multiply(dim),
            );
            if cl.ai_generated() {
                let ai_r = Rect::from_center_size(Pos2::new(cr.right() - 16.0, hdr_y), Vec2::new(20.0, 13.0));
                painter.rect_filled(ai_r, CornerRadius::same(6), c(p.ai_bg).gamma_multiply(dim));
                painter.text(ai_r.center(), Align2::CENTER_CENTER, "AI", style::bold(8.5), c(p.ai).gamma_multiply(dim));
            }
            let body_font = FontId::proportional(if compact { 10.5 } else { 11.5 });
            let body_col = if cl.review.status == ReviewStatus::Rejected { c(p.text_muted) } else { c(p.text) }.gamma_multiply(dim);
            let clean_claim = bananalyst_core::util::sanitize_display(&cl.text).replace(['\r', '\n'], " ");
            let galley = painter.layout(
                shorten(&clean_claim, if compact { 44 } else { 78 }),
                body_font,
                body_col,
                cr.width() - pad_x * 2.0,
            );
            let clip_painter = painter.with_clip_rect(cr.shrink2(Vec2::new(pad_x, 4.0)));
            clip_painter.galley(Pos2::new(cr.left() + pad_x, hdr_y + if compact { 8.0 } else { 10.0 }), galley, body_col);
        }
    }

    if nodes.is_empty() && visible_claims.is_empty() {
        painter.text(
            rect.center() - Vec2::new(0.0, 14.0),
            Align2::CENTER_CENTER,
            format!("Paste anything here ({}), double-click to type a value, or drag a type from the left.", style::cmd("V")),
            style::regular(style::text::HEADLINE),
            c(p.text_muted),
        );
        painter.text(
            rect.center() + Vec2::new(0.0, 14.0),
            Align2::CENTER_CENTER,
            "Emails, domains, URLs, IPs, phone numbers, usernames, wallets, hashes, IBANs, CVEs, names\u{2026}",
            style::regular(style::text::LABEL),
            c(p.text_muted),
        );
    }


    // ----- interaction ---------------------------------------------------
    let typing = ui.ctx().memory(|m| m.focused().is_some());
    let hit = |pos: Pos2| -> Option<Id> { order.iter().find(|i| screen[&nodes[**i].id].expand(4.0).contains(pos)).map(|i| nodes[*i].id) };
    let hit_claim = |pos: Pos2| -> Option<Id> {
        visible_claims
            .iter()
            .rev()
            .find(|cl| claim_screen.get(&cl.id).is_some_and(|r| r.expand(3.0).contains(pos)))
            .map(|cl| cl.id)
    };
    let hit_edge = |pos: Pos2| -> Option<&CanvasEdge> {
        let mut best: Option<(f32, &CanvasEdge)> = None;
        for ed in &edges {
            let (Some(ra), Some(rb)) = (screen.get(&ed.a), screen.get(&ed.b)) else { continue };
            let d = match paths.get(&ed.rel_id) {
                Some((pts, _, _)) => pts.windows(2).map(|w| point_to_segment_dist(pos, w[0], w[1])).fold(f32::MAX, f32::min),
                None => {
                    let (pa, pb) = (ra.center(), rb.center());
                    point_to_edge_dist(pos, pa, pb, edge_ctrl(pa, pb, ed.curve_offset))
                }
            };
            if d <= 7.0 && best.map(|(bd, _)| d < bd).unwrap_or(true) {
                best = Some((d, ed));
            }
        }
        best.map(|(_, e)| e)
    };
    let is_entity = |id: Id| node_index.get(&id).map(|i| !nodes[*i].is_group()).unwrap_or(false);
    let group_members = |id: Id| -> Option<Vec<ItemRef>> {
        let n = &nodes[*node_index.get(&id)?];
        match (n.group, n.cluster) {
            (Some(g), _) => case.groups.iter().find(|x| x.id == g).map(|gr| gr.members.iter().map(|m| ItemRef::Entity(*m)).collect()),
            (_, Some(ci)) => Some(clusters[ci].members.iter().map(|m| ItemRef::Entity(*m)).collect()),
            _ => None,
        }
    };
    let mods = ui.input(|i| i.modifiers);
    let hover_claim = resp.hover_pos().and_then(hit_claim);
    let hover_node = if hover_claim.is_none() { resp.hover_pos().and_then(hit) } else { None };
    // Link handle on the hovered (or only selected) entity node OR claim card.
    let handle_node = hover_node.filter(|id| is_entity(*id)).or_else(|| if selected.len() == 1 { selected.iter().next().copied().filter(|id| screen.contains_key(id)) } else { None });
    let handle_pos = handle_node.and_then(|id| screen.get(&id)).map(|r| Pos2::new(r.right() + HANDLE_R + 2.0, r.center().y));
    if let (Some(hp), false) = (handle_pos, icons_only) {
        painter.circle_filled(hp, HANDLE_R, c(p.surface));
        painter.circle_stroke(hp, HANDLE_R, Stroke::new(style::tokens::STROKE_ITEM, c(p.accent_strong)));
        painter.text(hp, Align2::CENTER_CENTER, "+", style::regular(style::text::CAPTION), c(p.accent_strong));
    }
    let handle_claim = hover_claim.or_else(|| if selected_claims.len() == 1 { selected_claims.iter().next().copied().filter(|id| claim_screen.contains_key(id)) } else { None });
    let claim_handle_pos = handle_claim.and_then(|id| claim_screen.get(&id)).map(|r| Pos2::new(r.right() + HANDLE_R + 2.0, r.center().y));
    if let (Some(chp), false) = (claim_handle_pos, icons_only) {
        painter.circle_filled(chp, HANDLE_R, c(p.surface));
        painter.circle_stroke(chp, HANDLE_R, Stroke::new(style::tokens::STROKE_ITEM, c(p.accent_strong)));
        painter.text(chp, Align2::CENTER_CENTER, "+", style::regular(style::text::CAPTION), c(p.accent_strong));
    }

    let space = ui.input(|i| i.key_down(egui::Key::Space)) && !typing;
    if resp.drag_started() {
        let origin = ui.input(|i| i.pointer.press_origin()).or(resp.interact_pointer_pos());
        let on_claim_handle = match (origin, claim_handle_pos) {
            (Some(o), Some(h)) => o.distance(h) <= HANDLE_R + 4.0,
            _ => false,
        };
        let on_handle = match (origin, handle_pos) {
            (Some(o), Some(h)) => o.distance(h) <= HANDLE_R + 3.0,
            _ => false,
        };
        let on_claim = origin.and_then(hit_claim);
        let on = if on_claim.is_none() { origin.and_then(hit) } else { None };
        cs.drag = if resp.dragged_by(egui::PointerButton::Middle) || space {
            Drag::Pan
        } else if let Some(cid) = handle_claim.filter(|_| on_claim_handle && !icons_only) {
            Drag::ClaimLink { claim_id: cid }
        } else if let Some(hid) = handle_node.filter(|_| on_handle && !icons_only) {
            Drag::Link { from: hid }
        } else if let Some(cid) = on_claim {
            if mods.alt {
                Drag::ClaimLink { claim_id: cid }
            } else {
                if !selected_claims.contains(&cid) {
                    acts.push(Action::Select(ItemRef::Claim(cid), false));
                }
                let start_w = claim_world.get(&cid).copied().unwrap_or(cs.pointer_world);
                Drag::Claim { id: cid, cur_world: start_w, moved: false }
            }
        } else if let Some(id) = on {
            if mods.alt && is_entity(id) {
                Drag::Link { from: id }
            } else {
                let ids: Vec<Id> = if selected_rep.contains(&id) { selected_rep.iter().copied().collect() } else { vec![id] };
                if !selected_rep.contains(&id) {
                    match group_members(id) {
                        Some(m) => {
                            acts.push(Action::SelectOnly(m));
                            acts.push(Action::SelectGroup(nodes[node_index[&id]].group));
                        }
                        None => acts.push(Action::Select(ItemRef::Entity(id), mods.shift || mods.command)),
                    }
                }
                let start_pos: Vec<(Id, f32, f32, bool)> = ids
                    .iter()
                    .filter_map(|i| cs.layout.node(*i).map(|n| (*i, n.x, n.y, n.pinned)))
                    .collect();
                let real: Vec<Id> = ids.iter().copied().filter(|i| is_entity(*i)).collect();
                egui::DragAndDrop::set_payload(ui.ctx(), CiteDrag(real));
                Drag::Nodes { ids, start_pos, moved: false }
            }
        } else {
            match origin {
                Some(o) => Drag::Box { start: o },
                None => Drag::Pan,
            }
        };
    }
    if resp.dragged() {
        let d = resp.drag_delta() / zoom;
        let ptr_now = resp.interact_pointer_pos().or(ui.input(|i| i.pointer.latest_pos()));
        match &mut cs.drag {
            Drag::Nodes { ids, start_pos, moved } => {
                // Decouple CiteDrag: when dragging outside the canvas (e.g. onto
                // the Findings panel to cite a claim), keep nodes at their original
                // coordinates instead of shoving & pinning them off the edge.
                let outside_canvas = ptr_now.map(|pos| !rect.contains(pos)).unwrap_or(false);
                if outside_canvas {
                    for &(id, sx, sy, sp) in start_pos.iter() {
                        cs.layout.set_position(id, sx, sy, sp);
                    }
                    *moved = false;
                } else {
                    *moved = true;
                    for id in ids.iter() {
                        if let Some(n) = cs.layout.node(*id) {
                            let (x, y) = (n.x + d.x, n.y + d.y);
                            cs.layout.set_position_locked(*id, x, y);
                        }
                    }
                }
            }
            Drag::Claim { cur_world, moved, .. } => {
                cur_world.0 += d.x;
                cur_world.1 += d.y;
                *moved = true;
            }
            Drag::Pan => cs.pan += d,
            Drag::Box { start } => {
                if let Some(cur) = resp.interact_pointer_pos() {
                    let br = Rect::from_two_pos(*start, cur);
                    painter.rect_filled(br, CornerRadius::same(style::tokens::R_BADGE), c(p.selection).gamma_multiply(0.18));
                    painter.rect_stroke(br, CornerRadius::same(style::tokens::R_BADGE), Stroke::new(style::tokens::STROKE_HAIRLINE, c(p.accent_strong)), StrokeKind::Inside);
                }
            }
            Drag::Link { from } => {
                if let (Some(fr), Some(cur)) = (screen.get(from), resp.interact_pointer_pos()) {
                    painter.extend(Shape::dashed_line(&[fr.center(), cur], Stroke::new(style::tokens::STROKE_EMPHASIS, c(p.accent_strong)), 6.0, 4.0));
                }
            }
            Drag::ClaimLink { claim_id } => {
                if let (Some(cr), Some(cur)) = (claim_screen.get(claim_id), resp.interact_pointer_pos()) {
                    painter.extend(Shape::dashed_line(&[cr.center(), cur], Stroke::new(style::tokens::STROKE_EMPHASIS, c(p.accent_strong)), 6.0, 4.0));
                }
            }
            Drag::None => {}
        }
    }
    if resp.drag_stopped() {
        let end = resp.interact_pointer_pos().or(ui.input(|i| i.pointer.latest_pos()));
        match std::mem::replace(&mut cs.drag, Drag::None) {
            Drag::Nodes { ids, start_pos, moved } => {
                let dropped_outside = end.map(|pos| !rect.contains(pos)).unwrap_or(false);
                if dropped_outside {
                    for (id, sx, sy, sp) in start_pos {
                        cs.layout.set_position(id, sx, sy, sp);
                    }
                } else if moved {
                    let pos: Vec<(Id, CanvasPos)> = ids
                        .iter()
                        .filter(|id| is_entity(**id))
                        .filter_map(|id| cs.layout.node(*id).map(|n| (*id, CanvasPos { x: n.x, y: n.y, pinned: n.pinned })))
                        .collect();
                    if !pos.is_empty() {
                        acts.push(Action::SavePositions(pos, true));
                    }
                }
            }
            Drag::Claim { id, cur_world, moved } => {
                if moved {
                    acts.push(Action::SaveClaimPos(id, CanvasPos { x: cur_world.0, y: cur_world.1, pinned: true }));
                }
            }
            Drag::Box { start } => {
                if let Some(e) = end {
                    let br = Rect::from_two_pos(start, e);
                    let mut picked: Vec<ItemRef> = Vec::new();
                    for n in &nodes {
                        if screen.get(&n.id).map(|r| br.intersects(*r)).unwrap_or(false) {
                            match group_members(n.id) {
                                Some(m) => picked.extend(m),
                                None => picked.push(ItemRef::Entity(n.id)),
                            }
                        }
                    }
                    if mods.shift || mods.command {
                        let mut all = selection.clone();
                        for p in picked {
                            if !all.contains(&p) {
                                all.push(p);
                            }
                        }
                        acts.push(Action::SelectOnly(all));
                    } else {
                        acts.push(Action::SelectOnly(picked));
                    }
                }
            }
            Drag::Link { from } => {
                if let Some(cid) = end.and_then(hit_claim) {
                    acts.push(Action::CiteInClaim(cid, vec![from]));
                    acts.push(Action::Toast("Connected item and its evidence to claim".into(), Tone::Info));
                } else if let Some(to) = end.and_then(hit).filter(|t| *t != from && is_entity(*t)) {
                    let mid = match (cs.layout.node(from), cs.layout.node(to)) {
                        (Some(a), Some(b)) => ((a.x + b.x) / 2.0, (a.y + b.y) / 2.0),
                        _ => cs.pointer_world,
                    };
                    acts.push(Action::AddLink(from, to, String::new(), mid));
                } else {
                    acts.push(Action::Toast("Drop the link on another item or claim card to connect them.".into(), Tone::Info));
                }
            }
            Drag::ClaimLink { claim_id } => {
                if let Some(to) = end.and_then(hit).filter(|t| is_entity(*t)) {
                    acts.push(Action::CiteInClaim(claim_id, vec![to]));
                    acts.push(Action::Toast("Connected item and its evidence to claim".into(), Tone::Info));
                } else {
                    acts.push(Action::Toast("Drop on an entity to connect it to this claim.".into(), Tone::Info));
                }
            }
            _ => {}
        }
    }

    // Dropping a type from the Types sidebar: type its value in place.
    if let Some(kind) = resp.dnd_release_payload::<EntityKind>() {
        cs.inline = Some(Inline::new(InlineKind::Add(Some(*kind)), cs.pointer_world, ""));
    }

    if resp.double_clicked() {
        let ptr = resp.interact_pointer_pos();
        match ptr.and_then(hit) {
            Some(id) => {
                let n = &nodes[node_index[&id]];
                match (n.group, n.cluster) {
                    (Some(g), _) => acts.push(Action::GroupOpen(g, true)),
                    (_, Some(ci)) => {
                        // Expand ONLY this cluster instead of disabling Group similar globally.
                        cs.expanded_clusters.insert(clusters[ci].id);
                    }
                    _ => {
                        let pos = cs.layout.node(id).map(|n| (n.x, n.y)).unwrap_or(cs.pointer_world);
                        cs.inline = Some(Inline::new(InlineKind::Rename(id), pos, &n.label));
                    }
                }
            }
            None => {
                if let Some(ed) = ptr.and_then(hit_edge) {
                    if let (Some(ra), Some(rb)) = (screen.get(&ed.a), screen.get(&ed.b)) {
                        let mid = paths.get(&ed.rel_id).map(|(_, l, _)| *l).unwrap_or_else(|| edge_midpoint(ra.center(), rb.center(), edge_ctrl(ra.center(), rb.center(), ed.curve_offset)));
                        let cur_label = if ed.kind == "linked_to" { String::new() } else { ed.kind.clone() };
                        cs.inline = Some(Inline::new(InlineKind::LinkLabel(ed.rel_id), to_world(mid), &cur_label));
                    }
                } else {
                    cs.inline = Some(Inline::new(InlineKind::Add(None), cs.pointer_world, ""));
                }
            }
        }
    } else if resp.clicked() {
        cs.paste = None;
        let ptr = resp.interact_pointer_pos();
        if let Some(cid) = ptr.and_then(hit_claim) {
            acts.push(Action::Select(ItemRef::Claim(cid), false));
        } else {
            match ptr.and_then(hit) {
                Some(id) => match group_members(id) {
                    Some(m) => {
                        acts.push(Action::SelectOnly(m));
                        acts.push(Action::SelectGroup(nodes[node_index[&id]].group));
                    }
                    None => acts.push(Action::Select(ItemRef::Entity(id), mods.shift || mods.command)),
                },
                None => {
                    if let Some(ed) = ptr.and_then(hit_edge) {
                        acts.push(Action::Select(ItemRef::Relationship(ed.rel_id), mods.shift || mods.command));
                    } else {
                        if !(mods.shift || mods.command) {
                            acts.push(Action::ClearSelection);
                        }
                        cs.inline = None;
                    }
                }
            }
        }
    }
    if resp.secondary_clicked() {
        let ptr = resp.interact_pointer_pos();
        cs.ctx_claim = ptr.and_then(hit_claim);
        cs.ctx_target = if cs.ctx_claim.is_none() { ptr.and_then(hit) } else { None };
        cs.ctx_edge = if cs.ctx_claim.is_none() && cs.ctx_target.is_none() { ptr.and_then(hit_edge).map(|e| e.rel_id) } else { None };
        if let Some(cid) = cs.ctx_claim {
            if !selected_claims.contains(&cid) {
                acts.push(Action::Select(ItemRef::Claim(cid), false));
            }
        } else if let Some(t) = cs.ctx_target {
            if !selected_rep.contains(&t) {
                match group_members(t) {
                    Some(m) => {
                        acts.push(Action::SelectOnly(m));
                        acts.push(Action::SelectGroup(nodes[node_index[&t]].group));
                    }
                    None => acts.push(Action::Select(ItemRef::Entity(t), false)),
                }
            }
        } else if let Some(eid) = cs.ctx_edge {
            if !selected_rels.contains(&eid) {
                acts.push(Action::Select(ItemRef::Relationship(eid), false));
            }
        }
    }
    let ctx_claim = cs.ctx_claim;
    let ctx_target = cs.ctx_target;
    let ctx_edge = cs.ctx_edge;
    let ctx_world = cs.pointer_world;
    let target_group = ctx_target.and_then(|t| case.groups.iter().find(|g| g.id == t).cloned());
    let has_expanded_clusters = !cs.expanded_clusters.is_empty();
    let mut clear_expanded_clusters = false;
    let mut hide_claims_from_menu = false;
    let mut menu_inline: Option<Inline> = None;
    resp.context_menu(|ui| {
        ui.set_min_width(270.0);
        if let Some(cl) = ctx_claim.and_then(|cid| case.claims.iter().find(|c| c.id == cid)) {
            ui.label(RichText::new(format!("{} Claim", icon::SPARKLE)).strong());
            ui.label(RichText::new(shorten(&bananalyst_core::util::sanitize_display(&cl.text), 64)).small().color(c(p.text_muted)));
            ui.label(RichText::new(format!("{} \u{2022} {} \u{2022} {} evidence", cl.confidence.phrase(), cl.review.status.label(), cl.evidence_ids.len())).small().color(c(p.text_muted)));
            ui.separator();
            if ui.button(format!("{} Inspect claim", icon::EYE)).clicked() {
                acts.push(Action::Select(ItemRef::Claim(cl.id), false));
                ui.close();
            }
            if case.settings.ai_enabled
                && ui
                    .button(format!("{} Stress-test claim (SIFT)", icon::SHIELD_CHECK))
                    .on_hover_text("Run an isolated fresh-context SIFT check against cited evidence and grades (advisory only)")
                    .clicked()
            {
                acts.push(Action::AiStressTestClaim(cl.id));
                ui.close();
            }
            if ui.button(format!("{} Add attestation, file, or text\u{2026}", icon::FILE_TEXT)).clicked() {
                acts.push(Action::OpenAddSourceForClaim(cl.id));
                ui.close();
            }
            let uncited: Vec<&Evidence> = case
                .citable_evidence()
                .into_iter()
                .filter(|ev| !cl.evidence_ids.contains(&ev.id))
                .collect();
            if !uncited.is_empty() {
                ui.menu_button(format!("{} Cite existing lookup or source", icon::PLUS), |ui| {
                    egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                        for ev in uncited.iter().take(40) {
                            let lbl = format!("{} ({})", shorten(&bananalyst_core::util::sanitize_display(&ev.title), 46), ev.kind.label());
                            if ui.button(lbl).clicked() {
                                acts.push(Action::CiteEvidenceInClaim(cl.id, ev.id));
                                ui.close();
                            }
                        }
                    });
                });
            }
            let sel_ent_ids: Vec<Id> = selection
                .iter()
                .filter_map(|s| if let ItemRef::Entity(id) = s { Some(*id) } else { None })
                .filter(|id| !cl.entity_ids.contains(id))
                .collect();
            if !sel_ent_ids.is_empty()
                && ui
                    .button(format!("{} Connect {} selected item(s) to this claim", icon::GRAPH, sel_ent_ids.len()))
                    .clicked()
            {
                acts.push(Action::CiteInClaim(cl.id, sel_ent_ids));
                ui.close();
            }
            ui.separator();
            ui.menu_button(format!("{} Change confidence", icon::SCALES), |ui| {
                for cf in Confidence::ALL {
                    if ui.selectable_label(cl.confidence == cf, cf.describe()).clicked() {
                        acts.push(Action::SetClaimConfidence(cl.id, cf));
                        ui.close();
                    }
                }
            });
            if !cl.review.status.is_confirmed() && ui.button(format!("{} Confirm claim", icon::CHECK)).clicked() {
                acts.push(Action::Review(vec![ItemRef::Claim(cl.id)], ReviewStatus::Confirmed));
                ui.close();
            }
            if cl.review.status != ReviewStatus::Unreviewed && ui.button("Mark unreviewed").clicked() {
                acts.push(Action::Review(vec![ItemRef::Claim(cl.id)], ReviewStatus::Unreviewed));
                ui.close();
            }
            if cl.review.status != ReviewStatus::Rejected && ui.button(format!("{} Reject claim", icon::X)).clicked() {
                acts.push(Action::Review(vec![ItemRef::Claim(cl.id)], ReviewStatus::Rejected));
                ui.close();
            }
            ui.separator();
            if ui.button("Hide claim cards on canvas").clicked() {
                hide_claims_from_menu = true;
                ui.close();
            }
        } else {
        match ctx_target {
            Some(t) => {
                // The items the menu acts on: the selection, or the group's members.
                let items: Vec<ItemRef> = if let Some(m) = group_members(t) {
                    m
                } else if selected.contains(&t) {
                    selection.clone()
                } else {
                    vec![ItemRef::Entity(t)]
                };
                let ids: Vec<Id> = items.iter().filter_map(|i| if let ItemRef::Entity(id) = i { Some(*id) } else { None }).collect();
                let title = if ids.len() == 1 { case.entity(ids[0]).map(|e| shorten(&e.label, 40)).unwrap_or_default() } else { format!("{} items", ids.len()) };
                ui.label(RichText::new(title).strong());
                ui.separator();
                run_all_button(case, ui, &items, quiet, &mut acts, &infos);
                ui.menu_button(format!("{} Lookups and tools", icon::PLAY), |ui| {
                    egui::ScrollArea::vertical().max_height(440.0).show(ui, |ui| {
                        lookup_list(case, ui, &items, quiet, &mut acts, &p, &infos, false);
                    });
                })
                .response
                .on_hover_text("Every lookup and tool that accepts these items, grouped by source");
                ui.separator();
                if let Some(g) = &target_group {
                    if ui.button(format!("{} Open group", icon::STACK)).clicked() {
                        acts.push(Action::GroupOpen(g.id, true));
                        ui.close();
                    }
                    if ui.button("Ungroup").on_hover_text("Put the members back on the canvas and remove the group").clicked() {
                        acts.push(Action::Ungroup(g.id));
                        ui.close();
                    }
                } else if ids.len() == 1 {
                    let e = case.entity(ids[0]);
                    let kind = e.map(|e| e.kind).unwrap_or(EntityKind::Other);
                    ui.menu_button(style::kind_label_job(&p, kind, "Change type", style::text::CONTROL), |ui| {
                        kind_menu(ui, &p, kind, |k| acts.push(Action::ChangeKind(ids[0], k)));
                    });
                    if ui.button(format!("{} Rename", icon::PENCIL)).clicked() {
                        let pos = e.and_then(|e| e.canvas.map(|p| (p.x, p.y))).unwrap_or(ctx_world);
                        menu_inline = Some(Inline::new(InlineKind::Rename(ids[0]), pos, &e.map(|e| e.label.clone()).unwrap_or_default()));
                        ui.close();
                    }
                }
                let all_marked = ids.iter().all(|id| case.entity(*id).map(|e| e.bookmark).unwrap_or(false));
                if ui.button(format!("{} {}", icon::BOOKMARK_SIMPLE, if all_marked { "Remove bookmark" } else { "Bookmark" })).clicked() {
                    acts.push(Action::Bookmark(ids.clone(), !all_marked));
                    ui.close();
                }
                if target_group.is_none() {
                    let pinned = ids.iter().all(|id| case.entity(*id).and_then(|e| e.canvas).map(|p| p.pinned).unwrap_or(false));
                    if ui.button(format!("{} {}", icon::PUSH_PIN, if pinned { "Unpin" } else { "Pin in place" })).clicked() {
                        acts.push(Action::Pin(ids.clone(), !pinned));
                        ui.close();
                    }
                    if ids.len() >= 2 && ui.button(format!("{} Group these", icon::STACK)).clicked() {
                        acts.push(Action::GroupItems(ids.clone()));
                        ui.close();
                    }
                    if ids.len() >= 2 && ui.button(format!("{} Merge into one item\u{2026}", icon::GIT_MERGE)).on_hover_text("Combine duplicate items while keeping all provenance, links, and properties").clicked() {
                        acts.push(Action::OpenMerge(ids.clone()));
                        ui.close();
                    }
                }
                if has_expanded_clusters && ui.button(format!("{} Re-fold open clusters", icon::STACK)).clicked() {
                    clear_expanded_clusters = true;
                    ui.close();
                }
                ui.menu_button(format!("{} Select", icon::SELECTION), |ui| {
                    select_tool_buttons(ui, ids.len(), &mut acts);
                });
                if ui.button(format!("{} Make a claim from this", icon::SPARKLE)).clicked() {
                    acts.push(Action::NewClaim(items.clone()));
                    ui.close();
                }
                let active_claims: Vec<&Claim> = case.claims.iter().filter(|cl| cl.review.status != ReviewStatus::Rejected).collect();
                if !active_claims.is_empty() && !ids.is_empty() {
                    ui.menu_button(format!("{} Link to existing claim", icon::GRAPH), |ui| {
                        egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                            for cl in &active_claims {
                                if ui.button(shorten(&bananalyst_core::util::sanitize_display(&cl.text), 48)).clicked() {
                                    acts.push(Action::CiteInClaim(cl.id, ids.clone()));
                                    acts.push(Action::Toast("Connected item(s) and evidence to claim".into(), Tone::Info));
                                    ui.close();
                                }
                            }
                        });
                    });
                }
                ui.separator();
                if ui.button(format!("{} Copy ({})", icon::COPY, style::cmd("C"))).clicked() {
                    acts.push(Action::CopyItems(ids.clone()));
                    ui.close();
                }
                if ui.button(format!("{} Cut ({})", icon::SCISSORS, style::cmd("X"))).clicked() {
                    acts.push(Action::CopyItems(ids.clone()));
                    acts.push(Action::Remove(items.clone()));
                    ui.close();
                }
                if ui.button(format!("{} Remove from case ({})", icon::TRASH, style::DELETE_KEY)).clicked() {
                    acts.push(Action::Remove(items.clone()));
                    ui.close();
                }
            }
            None => {
                if let Some(eid) = ctx_edge.and_then(|id| case.relationship(id)) {
                    let from_l = case.entity(eid.from).map(|e| shorten(&e.label, 24)).unwrap_or_default();
                    let to_l = case.entity(eid.to).map(|e| shorten(&e.label, 24)).unwrap_or_default();
                    ui.label(RichText::new(format!("{} ({from_l} {} {to_l})", rel::label(&eid.kind), icon::ARROW_RIGHT)).strong());
                    ui.separator();
                    if ui.button(format!("{} Edit label", icon::PENCIL)).clicked() {
                        let cur = if eid.kind == "linked_to" { String::new() } else { eid.kind.clone() };
                        menu_inline = Some(Inline::new(InlineKind::LinkLabel(eid.id), ctx_world, &cur));
                        ui.close();
                    }
                    if ui.button(format!("{} Reverse direction", icon::ARROWS_LEFT_RIGHT)).clicked() {
                        acts.push(Action::ReverseRelationship(eid.id));
                        ui.close();
                    }
                    ui.menu_button(format!("{} Set weight", icon::SCALES), |ui| {
                        if ui.button("None").clicked() {
                            acts.push(Action::Weight(eid.id, None));
                            ui.close();
                        }
                        for w in [1.0, 2.0, 3.0, 5.0, 10.0] {
                            if ui.button(format!("{w}")).clicked() {
                                acts.push(Action::Weight(eid.id, Some(w)));
                                ui.close();
                            }
                        }
                    });
                    if !eid.review.status.is_confirmed() && ui.button(format!("{} Confirm link", icon::CHECK)).clicked() {
                        acts.push(Action::Review(vec![ItemRef::Relationship(eid.id)], ReviewStatus::Confirmed));
                        ui.close();
                    }
                    if eid.review.status != ReviewStatus::Rejected && ui.button(format!("{} Reject link", icon::X)).clicked() {
                        acts.push(Action::Review(vec![ItemRef::Relationship(eid.id)], ReviewStatus::Rejected));
                        ui.close();
                    }
                    ui.separator();
                    if ui.button(format!("{} Remove link ({})", icon::TRASH, style::DELETE_KEY)).clicked() {
                        acts.push(Action::Remove(vec![ItemRef::Relationship(eid.id)]));
                        ui.close();
                    }
                } else {
                    if ui.button(format!("{} Add an item here\u{2026}", icon::PLUS)).clicked() {
                        menu_inline = Some(Inline::new(InlineKind::Add(None), ctx_world, ""));
                        ui.close();
                    }
                    ui.label(RichText::new(format!("Paste anything with {}", style::cmd("V"))).small().weak());
                    ui.separator();
                    if ui.button(format!("Select all ({})", style::cmd("A"))).clicked() {
                        acts.push(Action::SelectTool(SelectTool::All));
                        ui.close();
                    }
                    if ui.button(format!("{} Fit to screen (F)", icon::ARROWS_OUT)).clicked() {
                        acts.push(Action::FitBoard);
                        ui.close();
                    }
                    if has_expanded_clusters && ui.button(format!("{} Re-fold open clusters", icon::STACK)).clicked() {
                        clear_expanded_clusters = true;
                        ui.close();
                    }
                    ui.menu_button(format!("{} Layout", icon::GRAPH), |ui| {
                        for (k, name) in [
                            (LayoutKind::Block, "Block (clusters)"),
                            (LayoutKind::Radial, "Radial (concentric)"),
                            (LayoutKind::Hierarchical, "Hierarchical (top-down)"),
                            (LayoutKind::HierarchicalLR, "Hierarchical (left-to-right)"),
                            (LayoutKind::Force, "Force-directed"),
                            (LayoutKind::Circular, "Circular"),
                            (LayoutKind::Grid, "Grid"),
                        ] {
                            if ui.button(name).clicked() {
                                acts.push(Action::Layout(k, false));
                                ui.close();
                            }
                        }
                        ui.separator();
                        if ui.button("Spread out (\u{00d7}1.35)").clicked() {
                            acts.push(Action::SpreadLayout(1.35, false));
                            ui.close();
                        }
                    });
                }
            }
        }
        }
    });
    if clear_expanded_clusters {
        cs.expanded_clusters.clear();
    }
    if hide_claims_from_menu {
        cs.show_claims = false;
    }
    if menu_inline.is_some() {
        cs.inline = menu_inline;
    }

    if let Some(pos) = resp.hover_pos() {
        if matches!(cs.drag, Drag::None) {
            if let Some(cl) = hit_claim(pos).and_then(|cid| case.claims.iter().find(|c| c.id == cid)) {
                let tip = format!(
                    "Claim: {}\n{} \u{2022} {} \u{2022} {} evidence \u{2022} {} linked item(s)\nClick to inspect \u{2022} Drag to move \u{2022} Drag + to an item to connect \u{2022} Right-click for SIFT & actions",
                    bananalyst_core::util::sanitize_display(&cl.text),
                    cl.confidence.describe(),
                    cl.review.status.label(),
                    cl.evidence_ids.len(),
                    cl.entity_ids.len()
                );
                resp.clone().on_hover_text_at_pointer(tip);
            } else if let Some(n) = hit(pos).and_then(|id| node_index.get(&id)).map(|i| &nodes[*i]) {
                let mut tip = format!("{}\n{}", n.label, n.kind.label());
                if n.is_group() {
                    tip.push_str(&format!("\nGroup of {}: click to select all, double-click to open", n.members));
                }
                if let Some(w) = &n.watch {
                    tip.push_str(&format!("\nWatch-list hit: {w}"));
                }
                if n.ai {
                    tip.push_str("\nAI-generated");
                }
                if n.guessed {
                    tip.push_str("\nType guessed: right-click to change it");
                }
                if !n.is_group() {
                    tip.push_str(&format!("\n{}\nDrag the + handle to another item to link them", n.status.label()));
                }
                resp.clone().on_hover_text_at_pointer(tip);
            } else if let Some(ed) = hit_edge(pos) {
                let from_l = case.entity(ed.a).map(|e| e.label.as_str()).unwrap_or("Group");
                let to_l = case.entity(ed.b).map(|e| e.label.as_str()).unwrap_or("Group");
                let mut tip = format!("{}\n{from_l} {} {to_l}", rel::label(&ed.kind), icon::ARROW_RIGHT);
                if let Some(w) = ed.weight {
                    tip.push_str(&format!("\nWeight: {w}"));
                }
                tip.push_str(&format!("\n{}\nClick to inspect, double-click to rename, right-click for actions", ed.status.label()));
                resp.clone().on_hover_text_at_pointer(tip);
            }
        }
    }

    // ----- overlays: inline editor, type chip, paste list, find bar -------
    let ctx = ui.ctx().clone();
    let opts = ExtractOptions { default_country: case.settings.default_country.clone() };
    if let Some(mut inl) = cs.inline.take() {
        let at = to_screen(inl.world.0, inl.world.1);
        let mut keep = true;
        egui::Area::new(egui::Id::new("canvas_inline")).constrain_to(rect).fixed_pos(at - Vec2::new(130.0, 18.0)).order(egui::Order::Foreground).show(&ctx, |ui| {
            style::popover(&p).inner_margin(egui::Margin::same(style::tokens::SP2 as i8)).show(ui, |ui| {
                ui.set_width(260.0);
                let (title, hint) = match &inl.what {
                    InlineKind::Add(Some(k)) => (format!("{} New {}", kind_icon(*k), k.label().to_lowercase()), "Type its value, then Enter"),
                    InlineKind::Add(None) => (format!("{} Add an item", icon::PLUS), "Any value: its type is detected"),
                    InlineKind::Rename(_) => (format!("{} Rename", icon::PENCIL), "New label, then Enter"),
                    InlineKind::LinkLabel(_) => (format!("{} Link label", icon::LINE_SEGMENT), "e.g. director of (or leave blank)"),
                };
                ui.label(RichText::new(title).strong());
                let r = ui.add(egui::TextEdit::singleline(&mut inl.text).hint_text(hint).desired_width(f32::INFINITY));
                if !inl.focused {
                    r.request_focus();
                    inl.focused = true;
                }
                if inl.what == InlineKind::Add(None) && !inl.text.trim().is_empty() {
                    let g = detect::classify(&inl.text, &opts);
                    ui.label(RichText::new(format!("{} {}{}", kind_icon(g.kind), g.kind.label(), if g.sure { "" } else { " (guessed)" })).small().weak());
                }
                ui.label(RichText::new("Enter to confirm, Esc to cancel").small().weak());
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    keep = false;
                } else if enter {
                    keep = false;
                    let text = inl.text.trim().to_string();
                    match &inl.what {
                        InlineKind::Add(kind) if !text.is_empty() => {
                            let item = match kind {
                                Some(k) => NewItem::new(*k, &text).at(inl.world.0, inl.world.1),
                                None => NewItem::from_candidate(&detect::classify(&text, &opts)).at(inl.world.0, inl.world.1),
                            };
                            acts.push(Action::AddItems(vec![item], None));
                        }
                        InlineKind::Rename(id) => acts.push(Action::SetLabel(*id, text)),
                        InlineKind::LinkLabel(id) if !text.is_empty() => {
                            acts.push(Action::SetLinkLabel(*id, text));
                        }
                        _ => {}
                    }
                }
            });
        });
        if keep {
            cs.inline = Some(inl);
        }
    }

    // One-click type change for a selected item whose type was guessed.
    if cs.inline.is_none() && selected.len() == 1 {
        let id = *selected.iter().next().expect("one");
        if let (Some(e), Some(r)) = (case.entity(id).filter(|e| e.property(GUESSED_TYPE).is_some()), screen.get(&id).filter(|r| rect.shrink(4.0).contains_rect(**r))) {
            let kind = e.kind;
            egui::Area::new(egui::Id::new(("type_chip", id))).constrain_to(rect).fixed_pos(Pos2::new(r.left(), r.bottom() + 6.0)).order(egui::Order::Middle).show(&ctx, |ui| {
                let job = style::kind_label_job(&p, kind, &format!("{} (guessed) {}", kind.label(), icon::CARET_DOWN), style::text::FOOTNOTE);
                ui.menu_button(job, |ui| {
                    kind_menu(ui, &p, kind, |k| acts.push(Action::ChangeKind(id, k)));
                })
                .response
                .on_hover_text("The type was guessed. Click to choose the right one.");
            });
        }
    }

    if let Some(mut pp) = cs.paste.take() {
        let at = to_screen(pp.world.0, pp.world.1);
        let mut keep = true;
        egui::Area::new(egui::Id::new("paste_popover")).constrain_to(rect).fixed_pos(at).order(egui::Order::Foreground).show(&ctx, |ui| {
            style::popover(&p).show(ui, |ui| {
                ui.set_width(360.0);
                ui.label(RichText::new(format!("{} Found {} items in the pasted text", icon::CLIPBOARD_TEXT, pp.cands.len())).strong());
                ui.horizontal(|ui| {
                    if ui.small_button("Tick all").clicked() {
                        pp.cands.iter_mut().for_each(|c| c.1 = true);
                    }
                    if ui.small_button("Untick all").clicked() {
                        pp.cands.iter_mut().for_each(|c| c.1 = false);
                    }
                });
                egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                    for (cand, on) in pp.cands.iter_mut() {
                        let text = format!("{} {}  \u{2014} {}{}", kind_icon(cand.kind), shorten(&cand.value, 40), cand.kind.label(), if cand.sure { "" } else { " (guessed)" });
                        ui.checkbox(on, text);
                    }
                });
                let n = pp.cands.iter().filter(|c| c.1).count();
                ui.horizontal(|ui| {
                    if ui.add_enabled(n > 0, style::primary_button(&p, format!("Add {n} to the canvas"))).clicked() {
                        let items: Vec<NewItem> = pp.cands.iter().filter(|c| c.1).map(|(c, _)| NewItem::from_candidate(c)).collect();
                        acts.push(Action::AddPasted { text: pp.text.clone(), items, at: pp.world });
                        keep = false;
                    }
                    if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                        keep = false;
                    }
                });
                ui.label(RichText::new("The pasted text is kept as evidence for these items.").small().weak());
            });
        });
        if keep {
            cs.paste = Some(pp);
        }
    }

    if let Some(mut fb) = cs.find.take() {
        let mut keep = true;
        egui::Area::new(egui::Id::new("find_bar")).constrain_to(rect).fixed_pos(rect.left_top() + Vec2::new(10.0, 10.0)).order(egui::Order::Foreground).show(&ctx, |ui| {
            style::popover(&p).inner_margin(egui::Margin::symmetric(style::tokens::SP2 as i8, style::tokens::SP1 as i8)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(icon::MAGNIFYING_GLASS);
                    let r = ui.add(egui::TextEdit::singleline(&mut fb.query).hint_text("Find on the canvas").desired_width(220.0));
                    if !fb.focused {
                        r.request_focus();
                        fb.focused = true;
                    }
                    if r.changed() {
                        fb.matches = bananalyst_core::canvas::find(case, &fb.query);
                        fb.index = 0;
                        if !fb.matches.is_empty() {
                            cs.zoom_to = Some(fb.matches.clone());
                        }
                    }
                    let n = fb.matches.len();
                    ui.label(if fb.query.trim().is_empty() { String::new() } else if n == 0 { "no matches".into() } else { format!("{} of {n}", fb.index + 1) });
                    let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if (style::icon_button(ui, n > 0, icon::CARET_DOWN, "Next match (Enter)").clicked() || enter) && n > 0 {
                        if enter {
                            r.request_focus();
                        }
                        fb.index = (fb.index + 1) % n;
                        acts.push(Action::Select(ItemRef::Entity(fb.matches[fb.index]), false));
                        cs.zoom_to = Some(vec![fb.matches[fb.index]]);
                    }
                    if ui.add_enabled(n > 0, egui::Button::new("Select all")).clicked() {
                        acts.push(Action::SelectOnly(fb.matches.iter().map(|m| ItemRef::Entity(*m)).collect()));
                    }
                    if style::icon_button(ui, true, icon::X, "Close Find (Esc)").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                        keep = false;
                    }
                });
            });
        });
        if keep {
            cs.find = Some(fb);
        }
    }

    // ----- keyboard: only when no text field has focus ----------------------
    let typing = ui.ctx().memory(|m| m.focused().is_some());
    if !typing && !overlay_open {
        let events = ui.input(|i| i.events.clone());
        for ev in events {
            match ev {
                egui::Event::Paste(text) => {
                    let at = if resp.hover_pos().is_some() { cs.pointer_world } else { cs.view_center };
                    paste(case, cs, &text, at, &mut acts);
                }
                egui::Event::Copy => {
                    if !selected.is_empty() {
                        acts.push(Action::CopyItems(selected.iter().copied().collect()));
                    }
                }
                egui::Event::Cut if !selected.is_empty() => {
                    acts.push(Action::CopyItems(selected.iter().copied().collect()));
                    acts.push(Action::Remove(selection.clone()));
                }
                _ => {}
            }
        }
        // Ctrl+Tab (and Esc with nothing selected) leaves the canvas: keyboard
        // focus moves to the toolbar and panels, where Tab works as usual.
        let leave = ui.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::Tab));
        let nothing_selected = selection.is_empty() && cs.selected_group.is_none() && cs.paste.is_none();
        let leave_esc = nothing_selected && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
        if leave || leave_esc {
            ui.memory_mut(|m| m.move_focus(egui::FocusDirection::Next));
        }
        let (f, shift_f, plus, minus, tab, shift_tab, esc, del, all, find) = ui.input_mut(|i| {
            (
                i.consume_key(egui::Modifiers::NONE, egui::Key::F),
                i.consume_key(egui::Modifiers::SHIFT, egui::Key::F),
                i.consume_key(egui::Modifiers::NONE, egui::Key::Plus) || i.consume_key(egui::Modifiers::NONE, egui::Key::Equals),
                i.consume_key(egui::Modifiers::NONE, egui::Key::Minus),
                i.consume_key(egui::Modifiers::NONE, egui::Key::Tab),
                i.consume_key(egui::Modifiers::SHIFT, egui::Key::Tab),
                i.consume_key(egui::Modifiers::NONE, egui::Key::Escape),
                i.consume_key(egui::Modifiers::NONE, egui::Key::Delete) || i.consume_key(egui::Modifiers::NONE, egui::Key::Backspace),
                i.consume_key(egui::Modifiers::COMMAND, egui::Key::A),
                i.consume_key(egui::Modifiers::COMMAND, egui::Key::F),
            )
        });
        if f {
            cs.fit_requested = true;
        }
        if shift_f && !selected.is_empty() {
            cs.zoom_to = Some(selected.iter().copied().collect());
        }
        if plus {
            cs.zoom = (cs.zoom * 1.25).min(3.0);
        }
        if minus {
            cs.zoom = (cs.zoom / 1.25).max(0.01);
        }
        if (tab || shift_tab) && !nodes.is_empty() {
            let mut ids: Vec<&Node> = nodes.iter().filter(|n| !n.is_group()).collect();
            ids.sort_by_key(|a| a.label.to_lowercase());
            if !ids.is_empty() {
                cs.focus_index = if shift_tab { (cs.focus_index + ids.len() - 1) % ids.len() } else { (cs.focus_index + 1) % ids.len() };
                acts.push(Action::Select(ItemRef::Entity(ids[cs.focus_index].id), false));
            }
        }
        if esc {
            cs.paste = None;
            cs.selected_group = None;
            acts.push(Action::ClearSelection);
        }
        if del && !selection.is_empty() {
            acts.push(Action::Remove(selection.clone()));
        }
        if all {
            acts.push(Action::SelectTool(SelectTool::All));
        }
        if find {
            acts.push(Action::Find);
        }
    }

    // Floating bottom-right: the minimap (when the graph is bigger than the
    // view, or switched on) above the zoom controls and the counts, in one
    // popover. Dots only, no labels: type colour, crimson for watch-list hits,
    // the selection ring for selected items.
    cs.minimap_shown = false;
    if !nodes.is_empty() && rect.width() > 260.0 && rect.height() > 120.0 {
        let has_sel_hud = !selection.is_empty();
        let (mut wx0, mut wy0, mut wx1, mut wy1) = (f32::MAX, f32::MAX, f32::MIN, f32::MIN);
        for n in &cs.layout.nodes {
            wx0 = wx0.min(n.x - n.w / 2.0);
            wy0 = wy0.min(n.y - n.h / 2.0);
            wx1 = wx1.max(n.x + n.w / 2.0);
            wy1 = wy1.max(n.y + n.h / 2.0);
        }
        let (vx0, vy0) = to_world(rect.min);
        let (vx1, vy1) = to_world(rect.max);
        let overflows = wx0 < vx0 || wy0 < vy0 || wx1 > vx1 || wy1 > vy1;
        let show_map = cs.minimap.unwrap_or(overflows) && rect.height() > 320.0 && wx1 > wx0;
        cs.minimap_shown = show_map;
        let many = nodes.len() > 2000;
        let dots: Vec<(f32, f32, Color32, bool)> = if show_map {
            nodes
                .iter()
                .filter_map(|n| {
                    let ln = cs.layout.node(n.id)?;
                    let col = if n.watch.is_some() { c(p.risk) } else { c(p.kind_colours(n.kind).0) };
                    Some((ln.x, ln.y, col, selected_rep.contains(&n.id)))
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut new_pan: Option<Vec2> = None;
        let sel_n = selected.len();
        let counts = {
            let folded = if n_folded > 0 { format!(" ({n_folded} folded)") } else { String::new() };
            if sel_n > 0 {
                format!("{sel_n} of {n_visible} selected \u{00b7} {n_edges} links{folded}")
            } else {
                format!("{n_visible} items \u{00b7} {n_edges} links{folded}")
            }
        };
        egui::Area::new(egui::Id::new("canvas_zoom_hud"))
            .fixed_pos(Pos2::new(rect.right() - style::tokens::SP2, rect.bottom() - style::tokens::SP2))
            .pivot(Align2::RIGHT_BOTTOM)
            .order(egui::Order::Middle)
            .show(&ctx, |ui| {
                style::popover(&p).inner_margin(egui::Margin::same(style::tokens::SP1 as i8)).show(ui, |ui| {
                    ui.vertical(|ui| {
                        if show_map {
                            let pad = 40.0;
                            let (ww, wh) = (wx1 - wx0 + 2.0 * pad, wy1 - wy0 + 2.0 * pad);
                            let mw = 220.0;
                            let mh = (mw * wh / ww).clamp(64.0, 150.0);
                            let (mresp, mp) = ui.allocate_painter(Vec2::new(mw, mh), Sense::click_and_drag());
                            let mr = mresp.rect;
                            mp.rect_filled(mr, CornerRadius::same(style::tokens::R_CONTROL), c(p.bg));
                            let k = (mr.width() / ww).min(mr.height() / wh);
                            let mid = Vec2::new((wx0 + wx1) / 2.0, (wy0 + wy1) / 2.0);
                            let to_mini = |x: f32, y: f32| -> Pos2 { mr.center() + (Vec2::new(x, y) - mid) * k };
                            let mp = mp.with_clip_rect(mr);
                            for (x, y, col, _) in dots.iter().filter(|d| !d.3) {
                                let q = to_mini(*x, *y);
                                if many {
                                    mp.rect_filled(Rect::from_center_size(q, Vec2::splat(2.0)), CornerRadius::ZERO, *col);
                                } else {
                                    mp.circle_filled(q, 1.8, *col);
                                }
                            }
                            for (x, y, _, _) in dots.iter().filter(|d| d.3) {
                                selection_ring_circle(&mp, &p, to_mini(*x, *y), 1.5);
                            }
                            // The part of the graph the canvas shows now.
                            let vr = Rect::from_two_pos(to_mini(vx0, vy0), to_mini(vx1, vy1)).intersect(mr);
                            mp.rect_filled(vr, CornerRadius::same(2), c(p.text).gamma_multiply(0.06));
                            mp.rect_stroke(vr, CornerRadius::same(2), Stroke::new(style::tokens::STROKE_ITEM, c(p.text)), StrokeKind::Inside);
                            if mresp.clicked() || mresp.dragged() {
                                if let Some(pos) = mresp.interact_pointer_pos() {
                                    let w = (pos - mr.center()) / k + mid;
                                    new_pan = Some(-w);
                                }
                            }
                            mresp.on_hover_text(format!("Overview: click or drag to move the view ({} hides it)", style::shift_cmd("M")));
                        }
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 2.0;
                            ui.label(RichText::new(counts).font(style::regular(style::text::CAPTION)).color(c(p.text_muted)));
                            ui.add_space(style::tokens::SP1);
                            let map_tip = if show_map { "Hide the overview" } else { "Show the overview" };
                            if style::icon_button(ui, true, icon::MAP_TRIFOLD, format!("{map_tip} ({})", style::shift_cmd("M"))).clicked() {
                                cs.minimap = Some(!show_map);
                            }
                            if style::icon_button(ui, true, icon::ARROWS_OUT, "Fit everything (F)").clicked() {
                                cs.fit_requested = true;
                            }
                            if style::icon_button(ui, has_sel_hud, icon::ARROWS_IN, "Zoom to selection (Shift-F)").clicked() {
                                acts.push(Action::ZoomToSelection);
                            }
                            if style::icon_button(ui, true, icon::MAGNIFYING_GLASS_MINUS, "Zoom out (\u{2212})").clicked() {
                                cs.zoom = (cs.zoom / 1.25).max(0.01);
                            }
                            let pct = format!("{}%", (cs.zoom * 100.0).round() as i32);
                            if ui.add(style::tool_button(RichText::new(pct).small().color(c(p.text_muted)))).on_hover_text("Reset zoom to 100%").clicked() {
                                cs.zoom = 1.0;
                            }
                            if style::icon_button(ui, true, icon::MAGNIFYING_GLASS_PLUS, "Zoom in (+)").clicked() {
                                cs.zoom = (cs.zoom * 1.25).min(3.0);
                            }
                        });
                    });
                });
            });
        if let Some(np) = new_pan {
            cs.pan = np;
        }
    }

    if !cs.layout.nodes.is_empty() {
        if let Some(k) = cs.pending_layout.take() {
            acts.push(Action::Layout(k, false));
            cs.fit_requested = true;
        }
    }

    // Legend: strictly single-line with type-family swatches + orthogonal status
    // cues so it never clips or wraps.
    app.actions.extend(acts);
    ui.add_space(2.0);
    let show_type_swatches = rect.width() >= 680.0;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 3.5;
        if show_type_swatches {
            for (short, col) in [
                ("People", p.cat_people),
                ("Identity", p.cat_identity),
                ("Infra", p.cat_infra),
                ("Money", p.cat_money),
                ("Threats", p.cat_threat),
                ("Other", p.cat_other),
            ] {
                legend_dot(ui, short, col, p.text_muted);
            }
            let (sep_r, sep_p) = ui.allocate_painter(Vec2::new(6.0, 12.0), Sense::hover());
            let sx = sep_r.rect.center().x;
            sep_p.line_segment(
                [Pos2::new(sx, sep_r.rect.top() + 1.0), Pos2::new(sx, sep_r.rect.bottom() - 1.0)],
                Stroke::new(style::tokens::STROKE_HAIRLINE, c(p.border_strong)),
            );
        }
        legend(ui, "confirmed", p.surface_alt, p.text_muted, false);
        legend(ui, "unreviewed", p.surface, p.unreviewed, true);
        legend_watch(ui, &p);
        legend_ai(ui, &p);
        legend_selected(ui, &p);
    });
}

/// Handle pasted text: items copied from a canvas, one value, or a block of text.
pub fn paste(case: &Case, cs: &mut CanvasState, text: &str, at: (f32, f32), acts: &mut Vec<Action>) {
    if text.trim_start().starts_with("{\"bananalyst_clipboard\"") {
        acts.push(Action::PasteClip(text.to_string(), at));
        return;
    }
    match detect::detect(text, &ExtractOptions { default_country: case.settings.default_country.clone() }) {
        Pasted::Nothing => acts.push(Action::Toast("Nothing to add was found in the pasted text.".into(), Tone::Info)),
        Pasted::One(c) => acts.push(Action::AddItems(vec![NewItem::from_candidate(&c).at(at.0, at.1)], None)),
        Pasted::Many(list) => cs.paste = Some(PastePopover { cands: list.into_iter().map(|c| (c, true)).collect(), world: at, text: text.to_string() }),
    }
}

fn legend_dot(ui: &mut egui::Ui, text: &str, dot: bananalyst_core::theme::Rgb, label_col: bananalyst_core::theme::Rgb) {
    let (r, painter) = ui.allocate_painter(Vec2::new(8.0, 12.0), Sense::hover());
    painter.circle_filled(r.rect.center(), 3.4, c(dot));
    ui.label(RichText::new(text).size(style::text::CAPTION).color(c(label_col)));
}

fn legend(ui: &mut egui::Ui, text: &str, fill: bananalyst_core::theme::Rgb, stroke: bananalyst_core::theme::Rgb, dashed: bool) {
    let (r, painter) = ui.allocate_painter(Vec2::new(15.0, 12.0), Sense::hover());
    let rr = r.rect.shrink(1.5);
    painter.rect_filled(rr, CornerRadius::same(style::tokens::R_BADGE), c(fill));
    if dashed {
        dashed_rect(&painter, rr, 4.0, Stroke::new(style::tokens::STROKE_ITEM, c(stroke)));
    } else {
        painter.rect_stroke(rr, CornerRadius::same(style::tokens::R_BADGE), Stroke::new(style::tokens::STROKE_ITEM, c(stroke)), StrokeKind::Inside);
    }
    ui.label(RichText::new(text).size(style::text::CAPTION));
}

fn legend_selected(ui: &mut egui::Ui, p: &Palette) {
    let (r, painter) = ui.allocate_painter(Vec2::new(15.0, 12.0), Sense::hover());
    let rr = r.rect.shrink(3.0);
    painter.rect_filled(rr, CornerRadius::same(style::tokens::R_BADGE), c(p.surface));
    selection_ring_rect(&painter, p, rr, 3.0);
    ui.label(RichText::new("selected").size(style::text::CAPTION));
}

fn legend_watch(ui: &mut egui::Ui, p: &Palette) {
    ui.label(RichText::new(icon::WARNING).size(style::text::CAPTION).color(c(p.risk)));
    ui.label(RichText::new("watch-list").size(style::text::CAPTION));
}

fn legend_ai(ui: &mut egui::Ui, p: &Palette) {
    let (r, painter) = ui.allocate_painter(Vec2::new(18.0, 13.0), Sense::hover());
    let rr = r.rect.shrink(0.5);
    painter.rect_filled(rr, CornerRadius::same(style::tokens::R_BADGE), c(p.ai_bg));
    painter.rect_stroke(rr, CornerRadius::same(style::tokens::R_BADGE), Stroke::new(style::tokens::STROKE_HAIRLINE, c(p.ai)), StrokeKind::Inside);
    painter.text(rr.center(), Align2::CENTER_CENTER, "AI", style::bold(style::text::BADGE), c(p.ai));
}

/// Where the segment from `a` (outside) to `b` (centre of `r`) crosses `r`.
fn edge_exit(r: Rect, a: Pos2, b: Pos2) -> Pos2 {
    let d = b - a;
    let half = r.size() / 2.0 + Vec2::splat(2.0);
    let tx = if d.x.abs() > 1e-3 { 1.0 - half.x / d.x.abs() } else { f32::NEG_INFINITY };
    let ty = if d.y.abs() > 1e-3 { 1.0 - half.y / d.y.abs() } else { f32::NEG_INFINITY };
    let t = tx.max(ty).clamp(0.0, 1.0);
    a + d * t
}

/// Control point for a quadratic Bézier edge with perpendicular `offset` in
/// screen pixels (returns `None` for straight edges).
fn edge_ctrl(pa: Pos2, pb: Pos2, offset: f32) -> Option<Pos2> {
    if offset.abs() < 0.5 {
        return None;
    }
    let dir = pb - pa;
    let len = dir.length();
    if len < 1e-3 {
        return None;
    }
    let perp = Vec2::new(-dir.y / len, dir.x / len);
    let mid = pa + dir * 0.5;
    Some(mid + perp * offset)
}

fn quad_bezier(p0: Pos2, ctrl: Pos2, p1: Pos2, t: f32) -> Pos2 {
    let u = 1.0 - t;
    let x = u * u * p0.x + 2.0 * u * t * ctrl.x + t * t * p1.x;
    let y = u * u * p0.y + 2.0 * u * t * ctrl.y + t * t * p1.y;
    Pos2::new(x, y)
}

fn edge_midpoint(pa: Pos2, pb: Pos2, ctrl: Option<Pos2>) -> Pos2 {
    match ctrl {
        Some(cp) => quad_bezier(pa, cp, pb, 0.5),
        None => pa + (pb - pa) * 0.5,
    }
}

fn draw_edge_curve(painter: &egui::Painter, pa: Pos2, pb: Pos2, ctrl: Option<Pos2>, stroke: Stroke, dashed: bool) {
    match ctrl {
        None => {
            if dashed {
                painter.extend(Shape::dashed_line(&[pa, pb], stroke, 6.0, 4.0));
            } else {
                painter.line_segment([pa, pb], stroke);
            }
        }
        Some(cp) => {
            const STEPS: usize = 14;
            let mut pts = Vec::with_capacity(STEPS + 1);
            for i in 0..=STEPS {
                pts.push(quad_bezier(pa, cp, pb, i as f32 / STEPS as f32));
            }
            if dashed {
                painter.extend(Shape::dashed_line(&pts, stroke, 6.0, 4.0));
            } else {
                painter.add(Shape::line(pts, stroke));
            }
        }
    }
}

fn point_to_segment_dist(p: Pos2, a: Pos2, b: Pos2) -> f32 {
    let ab = b - a;
    let len2 = ab.length_sq();
    if len2 < 1e-6 {
        return p.distance(a);
    }
    let t = ((p - a).dot(ab) / len2).clamp(0.0, 1.0);
    p.distance(a + ab * t)
}

fn point_to_edge_dist(p: Pos2, pa: Pos2, pb: Pos2, ctrl: Option<Pos2>) -> f32 {
    match ctrl {
        None => point_to_segment_dist(p, pa, pb),
        Some(cp) => {
            const STEPS: usize = 10;
            let mut best = f32::MAX;
            let mut prev = pa;
            for i in 1..=STEPS {
                let cur = quad_bezier(pa, cp, pb, i as f32 / STEPS as f32);
                best = best.min(point_to_segment_dist(p, prev, cur));
                prev = cur;
            }
            best
        }
    }
}
