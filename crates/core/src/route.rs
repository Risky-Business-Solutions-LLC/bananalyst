//! Planned link paths for hierarchical layouts (docs/design/cross-platform-ui.md, phase 3).
//!
//! Everything is worked out from item positions, so nothing is stored in the
//! case file and the paths follow whatever the analyst has moved:
//!
//! * **Rows**: items whose vertical extents overlap form a row. The space
//!   between two rows is empty, which is what makes the rest safe.
//! * **Ports**: a link leaves the bottom edge of the upper item and arrives at
//!   the top edge of the lower one. An item's ports are spread across its
//!   width, ordered by where the other end is, so arrowheads do not stack.
//! * **S-curves**: a link between neighbouring rows is a cubic curve that
//!   leaves and arrives vertically and does its sideways travel in the gap.
//! * **Row-skipping links** pass through each row in between at a free gap
//!   (never through an item), with S-curves in the gaps.
//! * **Trunks**: a parent with [`TRUNK_MIN`] or more children in one row gets a
//!   shared stem, a horizontal bus in the gap above that row, and a short drop
//!   to each child with rounded corners. A hub with that many parents in the
//!   row just above it gets the mirror image (fan-in).
//! * Links within one row arc over the top of the row.
//!
//! Left-to-right layouts are routed the same way with the axes swapped.

use std::collections::HashMap;

use crate::model::Id;

/// A point in canvas (world) units.
pub type P = (f32, f32);

/// Children (or parents) in one row needed before they share a trunk.
pub const TRUNK_MIN: usize = 4;

/// One piece of a path.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Seg {
    Line(P, P),
    /// Cubic Bézier: start, two control points, end.
    Cubic(P, P, P, P),
}

impl Seg {
    pub fn start(&self) -> P {
        match *self {
            Seg::Line(a, _) | Seg::Cubic(a, _, _, _) => a,
        }
    }

    pub fn end(&self) -> P {
        match *self {
            Seg::Line(_, b) | Seg::Cubic(_, _, _, b) => b,
        }
    }

    /// The point at `t` (0–1) along the piece.
    pub fn at(&self, t: f32) -> P {
        match *self {
            Seg::Line(a, b) => (a.0 + (b.0 - a.0) * t, a.1 + (b.1 - a.1) * t),
            Seg::Cubic(a, c1, c2, b) => {
                let u = 1.0 - t;
                let (w0, w1, w2, w3) = (u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t);
                (w0 * a.0 + w1 * c1.0 + w2 * c2.0 + w3 * b.0, w0 * a.1 + w1 * c1.1 + w2 * c2.1 + w3 * b.1)
            }
        }
    }

    fn reversed(&self) -> Seg {
        match *self {
            Seg::Line(a, b) => Seg::Line(b, a),
            Seg::Cubic(a, c1, c2, b) => Seg::Cubic(b, c2, c1, a),
        }
    }

    pub fn map(&self, f: impl Fn(P) -> P) -> Seg {
        match *self {
            Seg::Line(a, b) => Seg::Line(f(a), f(b)),
            Seg::Cubic(a, c1, c2, b) => Seg::Cubic(f(a), f(c1), f(c2), f(b)),
        }
    }
}

/// Membership of a shared trunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trunk {
    pub group: usize,
    /// The link's `to` end is the trunk's shared end (the parent of a trunk,
    /// or the hub of a fan-in), where every member's arrowhead would land.
    pub shared_end_is_to: bool,
    /// The first member whose arrowhead lands on the shared end: draw that
    /// one arrowhead and skip the others.
    pub first_at_shared_end: bool,
}

/// A planned path from a link's `from` item to its `to` item.
#[derive(Clone, Debug, PartialEq)]
pub struct Route {
    pub segs: Vec<Seg>,
    /// Where the link's label goes (on the child's own drop for trunks).
    pub label_at: P,
    pub trunk: Option<Trunk>,
}

impl Route {
    /// The path as points, each curve split into `steps` pieces.
    pub fn flatten(&self, steps: usize) -> Vec<P> {
        flatten(&self.segs, steps)
    }

    /// Direction of travel at the `to` end (for the arrowhead).
    pub fn end_dir(&self) -> P {
        match self.segs.last() {
            Some(Seg::Line(a, b)) => (b.0 - a.0, b.1 - a.1),
            Some(Seg::Cubic(_, c1, c2, b)) => {
                let d = (b.0 - c2.0, b.1 - c2.1);
                if d.0.abs() + d.1.abs() > 1e-3 {
                    d
                } else {
                    (b.0 - c1.0, b.1 - c1.1)
                }
            }
            None => (0.0, 1.0),
        }
    }
}

pub fn flatten(segs: &[Seg], steps: usize) -> Vec<P> {
    let Some(first) = segs.first() else { return Vec::new() };
    let mut v = vec![first.start()];
    for s in segs {
        match s {
            Seg::Line(_, b) => v.push(*b),
            Seg::Cubic(..) => {
                for i in 1..=steps.max(1) {
                    v.push(s.at(i as f32 / steps.max(1) as f32));
                }
            }
        }
    }
    v
}

/// An item's box: centre and size, in canvas units.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RNode {
    pub id: Id,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Orientation {
    TopDown,
    LeftRight,
}

/// Plan a path for each of `edges` (`(from, to)`), in the same order. `None`
/// for a link whose ends are missing or the same item.
///
/// With `layered` false (curved links in a non-hierarchical layout) every link
/// is a single S-curve between ports, without trunks or row crossings.
pub fn route(nodes: &[RNode], edges: &[(Id, Id)], o: Orientation, layered: bool, trunk_min: usize) -> Vec<Option<Route>> {
    let swap = |p: P| (p.1, p.0);
    let ns: Vec<RNode> = match o {
        Orientation::TopDown => nodes.to_vec(),
        Orientation::LeftRight => nodes.iter().map(|n| RNode { id: n.id, x: n.y, y: n.x, w: n.h, h: n.w }).collect(),
    };
    let mut out = route_td(&ns, edges, layered, trunk_min);
    if o == Orientation::LeftRight {
        for r in out.iter_mut().flatten() {
            r.segs = r.segs.iter().map(|s| s.map(swap)).collect();
            r.label_at = swap(r.label_at);
        }
    }
    out
}

/// Whether items still sit in rows, as a hierarchical layout leaves them: at
/// least 80% share their row's centre line (within 2 units). Free-form graphs
/// (force layout, many new results) fail this, and get straight links.
pub fn looks_layered(nodes: &[RNode], o: Orientation) -> bool {
    if nodes.len() < 3 {
        return true;
    }
    let ns: Vec<RNode> = match o {
        Orientation::TopDown => nodes.to_vec(),
        Orientation::LeftRight => nodes.iter().map(|n| RNode { id: n.id, x: n.y, y: n.x, w: n.h, h: n.w }).collect(),
    };
    let rows = Rows::new(&ns);
    let mut aligned = 0usize;
    for members in &rows.members {
        let mut ys: Vec<f32> = members.iter().map(|i| ns[*i].y).collect();
        ys.sort_by(|a, b| a.total_cmp(b));
        let median = ys[ys.len() / 2];
        aligned += ys.iter().filter(|y| (**y - median).abs() <= 2.0).count();
    }
    aligned as f32 >= 0.8 * ns.len() as f32
}

/// Gap kept between a path crossing a row and the items in it.
const MARGIN: f32 = 10.0;
/// How far above or below a row a crossing starts and ends.
const EDGE_PAD: f32 = 3.0;

struct Rows {
    of: Vec<usize>,
    top: Vec<f32>,
    bottom: Vec<f32>,
    members: Vec<Vec<usize>>,
}

impl Rows {
    /// Items whose vertical extents overlap share a row, so rows never overlap.
    fn new(nodes: &[RNode]) -> Rows {
        let mut order: Vec<usize> = (0..nodes.len()).collect();
        order.sort_by(|a, b| (nodes[*a].y - nodes[*a].h / 2.0).total_cmp(&(nodes[*b].y - nodes[*b].h / 2.0)));
        let mut rows = Rows { of: vec![0; nodes.len()], top: Vec::new(), bottom: Vec::new(), members: Vec::new() };
        for i in order {
            let (t, b) = (nodes[i].y - nodes[i].h / 2.0, nodes[i].y + nodes[i].h / 2.0);
            match rows.bottom.last_mut() {
                Some(last) if t < *last => {
                    *last = last.max(b);
                    rows.members.last_mut().unwrap().push(i);
                }
                _ => {
                    rows.top.push(t);
                    rows.bottom.push(b);
                    rows.members.push(vec![i]);
                }
            }
            rows.of[i] = rows.members.len() - 1;
        }
        rows
    }

    /// The middle of the empty band just above row `r`.
    fn gap_above(&self, r: usize) -> f32 {
        if r == 0 {
            self.top[0] - 24.0
        } else {
            (self.bottom[r - 1] + self.top[r]) / 2.0
        }
    }

    /// Height of the empty band just above row `r`.
    fn gap_height(&self, r: usize) -> f32 {
        if r == 0 {
            48.0
        } else {
            (self.top[r] - self.bottom[r - 1]).max(0.0)
        }
    }

    /// The x nearest `want` where a vertical line crosses row `k` without
    /// touching any item (with [`MARGIN`] to spare).
    fn free_x(&self, nodes: &[RNode], k: usize, want: f32) -> f32 {
        let mut iv: Vec<(f32, f32)> = self.members[k].iter().map(|i| (nodes[*i].x - nodes[*i].w / 2.0 - MARGIN, nodes[*i].x + nodes[*i].w / 2.0 + MARGIN)).collect();
        iv.sort_by(|a, b| a.0.total_cmp(&b.0));
        let mut merged: Vec<(f32, f32)> = Vec::new();
        for (a, b) in iv {
            match merged.last_mut() {
                Some(m) if a <= m.1 => m.1 = m.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        for (a, b) in merged {
            if want > a && want < b {
                return if want - a <= b - want { a } else { b };
            }
        }
        want
    }

    /// A path from `p0` (bottom of an item in row `ru`) to `q` (in the gap
    /// above row `rl`, or the top of an item in it), crossing every row in
    /// between at a free gap.
    fn chain(&self, nodes: &[RNode], p0: P, q: P, ru: usize, rl: usize) -> Vec<Seg> {
        let mut segs = Vec::new();
        let mut cur = p0;
        for k in ru + 1..rl {
            let mid = (self.top[k] + self.bottom[k]) / 2.0;
            let t = if (q.1 - p0.1).abs() > 1e-3 { ((mid - p0.1) / (q.1 - p0.1)).clamp(0.0, 1.0) } else { 0.5 };
            let x = self.free_x(nodes, k, p0.0 + (q.0 - p0.0) * t);
            let a = (x, self.top[k] - EDGE_PAD);
            let b = (x, self.bottom[k] + EDGE_PAD);
            segs.push(s_curve(cur, a, self.gap_above(k)));
            segs.push(Seg::Line(a, b));
            cur = b;
        }
        // Turn in the gap, and never below `q` (a trunk's stem ends above its bus).
        segs.push(s_curve(cur, q, self.gap_above(rl).min((cur.1 + q.1) / 2.0)));
        segs
    }
}

/// A curve that leaves `a` and arrives at `b` vertically, turning at `ymid`.
fn s_curve(a: P, b: P, ymid: f32) -> Seg {
    if (a.0 - b.0).abs() < 0.5 {
        Seg::Line(a, b)
    } else {
        Seg::Cubic(a, (a.0, ymid), (b.0, ymid), b)
    }
}

/// A rounded quarter turn from vertical travel into horizontal travel, or back.
fn corner(a: P, b: P, vertical_first: bool) -> Seg {
    const K: f32 = 0.45;
    if vertical_first {
        Seg::Cubic(a, (a.0, a.1 + (b.1 - a.1) * (1.0 - K)), (b.0 - (b.0 - a.0) * K, b.1), b)
    } else {
        Seg::Cubic(a, (a.0 + (b.0 - a.0) * (1.0 - K), a.1), (b.0, b.1 - (b.1 - a.1) * K), b)
    }
}

/// From `t` (travelling down) along the bus at `bus_y` to `q` (travelling down
/// again), with rounded corners of radius `rc`.
fn bus_leg(t: P, q: P, bus_y: f32, rc: f32) -> Vec<Seg> {
    let dx = q.0 - t.0;
    if dx.abs() < 2.0 * rc + 1.0 {
        return vec![s_curve(t, q, bus_y)];
    }
    let s = dx.signum();
    let mut v = Vec::new();
    let top = (t.0, bus_y - rc);
    if (t.1 - top.1).abs() > 0.5 {
        v.push(Seg::Line(t, top));
    }
    v.push(corner(top, (t.0 + s * rc, bus_y), true));
    v.push(Seg::Line((t.0 + s * rc, bus_y), (q.0 - s * rc, bus_y)));
    v.push(corner((q.0 - s * rc, bus_y), (q.0, bus_y + rc), false));
    if (q.1 - (bus_y + rc)).abs() > 0.5 {
        v.push(Seg::Line((q.0, bus_y + rc), q));
    }
    v
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum PortKey {
    Edge(usize),
    Group(usize),
}

struct Group {
    /// true: a parent's trunk to its children; false: a hub's fan-in.
    out: bool,
    anchor: usize,
    /// The children's row (out) or the hub's row (fan-in).
    row: usize,
    edges: Vec<usize>,
}

/// One link, with its ends in row order.
#[derive(Clone, Copy)]
struct E {
    up: usize,
    low: usize,
    /// `from` is the lower item, so the finished path is reversed.
    rev: bool,
}

fn route_td(nodes: &[RNode], edges: &[(Id, Id)], layered: bool, trunk_min: usize) -> Vec<Option<Route>> {
    let idx: HashMap<Id, usize> = nodes.iter().enumerate().map(|(i, n)| (n.id, i)).collect();
    if nodes.is_empty() {
        return vec![None; edges.len()];
    }
    let rows = Rows::new(nodes);
    let es: Vec<Option<E>> = edges
        .iter()
        .map(|(a, b)| {
            let (ia, ib) = (*idx.get(a)?, *idx.get(b)?);
            if ia == ib {
                return None;
            }
            if rows.of[ia] <= rows.of[ib] {
                Some(E { up: ia, low: ib, rev: false })
            } else {
                Some(E { up: ib, low: ia, rev: true })
            }
        })
        .collect();
    let row = |i: usize| rows.of[i];

    // Trunks and fan-ins (layered only). Keys are sorted so group numbers are stable.
    let mut groups: Vec<Group> = Vec::new();
    let mut trunk_of: Vec<Option<usize>> = vec![None; edges.len()];
    if layered && trunk_min >= 2 {
        let mut out_groups: HashMap<(usize, usize), Vec<usize>> = HashMap::new();
        for (k, e) in es.iter().enumerate() {
            if let Some(e) = e {
                if row(e.low) > row(e.up) {
                    out_groups.entry((e.up, row(e.low))).or_default().push(k);
                }
            }
        }
        let mut keys: Vec<(usize, usize)> = out_groups.keys().copied().collect();
        keys.sort();
        for key in keys {
            let ks = &out_groups[&key];
            if ks.len() >= trunk_min {
                for k in ks {
                    trunk_of[*k] = Some(groups.len());
                }
                groups.push(Group { out: true, anchor: key.0, row: key.1, edges: ks.clone() });
            }
        }
        let mut in_groups: HashMap<(usize, usize), Vec<usize>> = HashMap::new();
        for (k, e) in es.iter().enumerate() {
            if let Some(e) = e {
                if trunk_of[k].is_none() && row(e.low) == row(e.up) + 1 {
                    in_groups.entry((e.low, row(e.up))).or_default().push(k);
                }
            }
        }
        let mut keys: Vec<(usize, usize)> = in_groups.keys().copied().collect();
        keys.sort();
        for key in keys {
            let ks = &in_groups[&key];
            if ks.len() >= trunk_min {
                for k in ks {
                    trunk_of[*k] = Some(groups.len());
                }
                groups.push(Group { out: false, anchor: key.0, row: row(key.0), edges: ks.clone() });
            }
        }
    }

    // Ports: (node, key, bottom?) → x. Sorted by where the other end is.
    let mut bottom: HashMap<usize, Vec<(f32, PortKey)>> = HashMap::new();
    let mut top: HashMap<usize, Vec<(f32, PortKey)>> = HashMap::new();
    for (k, e) in es.iter().enumerate() {
        let Some(e) = e else { continue };
        let (xu, xl) = (nodes[e.up].x, nodes[e.low].x);
        if row(e.up) == row(e.low) {
            top.entry(e.up).or_default().push((xl, PortKey::Edge(k)));
            top.entry(e.low).or_default().push((xu, PortKey::Edge(k)));
            continue;
        }
        match trunk_of[k].map(|g| groups[g].out) {
            Some(true) => top.entry(e.low).or_default().push((xu, PortKey::Edge(k))),
            Some(false) => bottom.entry(e.up).or_default().push((xl, PortKey::Edge(k))),
            None => {
                bottom.entry(e.up).or_default().push((xl, PortKey::Edge(k)));
                top.entry(e.low).or_default().push((xu, PortKey::Edge(k)));
            }
        }
    }
    for (g, gr) in groups.iter().enumerate() {
        let others: Vec<f32> = gr.edges.iter().filter_map(|k| es[*k]).map(|e| nodes[if gr.out { e.low } else { e.up }].x).collect();
        let avg = others.iter().sum::<f32>() / others.len().max(1) as f32;
        if gr.out {
            bottom.entry(gr.anchor).or_default().push((avg, PortKey::Group(g)));
        } else {
            top.entry(gr.anchor).or_default().push((avg, PortKey::Group(g)));
        }
    }
    let mut port: HashMap<(usize, PortKey, bool), f32> = HashMap::new();
    for (is_bottom, map) in [(true, &mut bottom), (false, &mut top)] {
        for (node, list) in map.iter_mut() {
            list.sort_by(|a, b| a.0.total_cmp(&b.0));
            let n = &nodes[*node];
            let count = list.len();
            for (i, (_, key)) in list.iter().enumerate() {
                let x = if count == 1 { n.x } else { n.x - n.w / 2.0 + n.w * (0.15 + 0.7 * (i as f32 + 0.5) / count as f32) };
                port.insert((*node, *key, is_bottom), x);
            }
        }
    }
    let bottom_pt = |i: usize, key: PortKey| (port[&(i, key, true)], nodes[i].y + nodes[i].h / 2.0);
    let top_pt = |i: usize, key: PortKey| (port[&(i, key, false)], nodes[i].y - nodes[i].h / 2.0);

    let mut out: Vec<Option<Route>> = vec![None; edges.len()];
    for (k, e) in es.iter().enumerate() {
        let Some(e) = *e else { continue };
        let (ru, rl) = (row(e.up), row(e.low));
        let (segs, label_at, trunk) = if ru == rl {
            // Same row: arc over the top of the row.
            let a = top_pt(e.up, PortKey::Edge(k));
            let b = top_pt(e.low, PortKey::Edge(k));
            let lift = (rows.gap_height(ru) * 0.8).clamp(12.0, 60.0);
            let cy = rows.top[ru] - lift / 0.75;
            let s = Seg::Cubic(a, (a.0, cy), (b.0, cy), b);
            (vec![s], s.at(0.5), None)
        } else if let Some(g) = trunk_of[k] {
            let gr = &groups[g];
            let bus_y = rows.gap_above(gr.row);
            let rc = (rows.gap_height(gr.row) * 0.4).min(8.0);
            if gr.out {
                let p0 = bottom_pt(e.up, PortKey::Group(g));
                let q = top_pt(e.low, PortKey::Edge(k));
                let others: Vec<f32> = gr.edges.iter().filter_map(|kk| es[*kk]).map(|x| nodes[x.low].x).collect();
                let avg = others.iter().sum::<f32>() / others.len().max(1) as f32;
                // The stem: straight down to the bus, or through the rows in between.
                let (mut segs, t) = if rl == ru + 1 {
                    (Vec::new(), p0)
                } else {
                    let t = (avg, bus_y - rc);
                    let mut stem = rows.chain(nodes, p0, t, ru, rl);
                    // `chain` ends with a curve into the bus gap; keep its end as the stem's foot.
                    let foot = stem.last().map(|s| s.end()).unwrap_or(p0);
                    if (foot.1 - t.1).abs() > 0.5 {
                        stem.push(Seg::Line(foot, t));
                    }
                    (stem, t)
                };
                segs.extend(bus_leg(t, q, bus_y, rc));
                let label = (q.0, (bus_y + rc + q.1) / 2.0);
                (segs, label, Some(g))
            } else {
                let p0 = bottom_pt(e.up, PortKey::Edge(k));
                let h = top_pt(e.low, PortKey::Group(g));
                let label = (p0.0, (p0.1 + bus_y - rc) / 2.0);
                (bus_leg(p0, h, bus_y, rc), label, Some(g))
            }
        } else {
            let p0 = bottom_pt(e.up, PortKey::Edge(k));
            let q = top_pt(e.low, PortKey::Edge(k));
            let segs = if layered { rows.chain(nodes, p0, q, ru, rl) } else { vec![s_curve(p0, q, (p0.1 + q.1) / 2.0)] };
            let mid = segs[segs.len() / 2];
            (segs.clone(), mid.at(0.5), None)
        };
        let segs = if e.rev { segs.iter().rev().map(|s| s.reversed()).collect() } else { segs };
        let trunk = trunk.map(|g| {
            let gr = &groups[g];
            // The shared end is the parent (trunk) or the hub (fan-in).
            let shared_end_is_to = if gr.out { e.rev } else { !e.rev };
            let first = gr.edges.iter().copied().find(|kk| es[*kk].map(|x| if gr.out { x.rev } else { !x.rev }).unwrap_or(false)) == Some(k);
            Trunk { group: g, shared_end_is_to, first_at_shared_end: first }
        });
        out[k] = Some(Route { segs, label_at, trunk });
    }
    out
}
