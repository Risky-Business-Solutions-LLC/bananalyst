//! Board geometry: a force-directed layout that keeps node boxes apart,
//! greedy label placement that never lets labels overlap, and grouping of
//! same-type leaf nodes into clusters. All coordinates are in board units;
//! the UI scales them for zoom.

use std::collections::{HashMap, HashSet};

use crate::model::{EntityKind, Id};

/// Axis-aligned rectangle: min x, min y, max x, max y.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rect {
    pub x0: f32,
    pub y0: f32,
    pub x1: f32,
    pub y1: f32,
}

impl Rect {
    pub fn centered(cx: f32, cy: f32, w: f32, h: f32) -> Rect {
        Rect { x0: cx - w / 2.0, y0: cy - h / 2.0, x1: cx + w / 2.0, y1: cy + h / 2.0 }
    }
    pub fn intersects(&self, o: &Rect) -> bool {
        self.x0 < o.x1 && o.x0 < self.x1 && self.y0 < o.y1 && o.y0 < self.y1
    }
    pub fn expand(&self, m: f32) -> Rect {
        Rect { x0: self.x0 - m, y0: self.y0 - m, x1: self.x1 + m, y1: self.y1 + m }
    }
}

#[derive(Clone, Debug)]
pub struct LayoutNode {
    pub id: Id,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    vx: f32,
    vy: f32,
    /// Placed by the analyst: no layout moves it.
    pub pinned: bool,
    /// Placed by a fixed layout (grid, circle, hierarchy): the force layout
    /// leaves it alone until it is run again on it.
    pub locked: bool,
}

/// Spacing preset controlling breathing room across all graph layouts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum LayoutSpacing {
    Compact,
    #[default]
    Normal,
    Spacious,
    Wide,
}

impl LayoutSpacing {
    pub const ALL: [LayoutSpacing; 4] = [LayoutSpacing::Compact, LayoutSpacing::Normal, LayoutSpacing::Spacious, LayoutSpacing::Wide];

    pub fn factor(self) -> f32 {
        match self {
            LayoutSpacing::Compact => 0.75,
            LayoutSpacing::Normal => 1.0,
            LayoutSpacing::Spacious => 1.5,
            LayoutSpacing::Wide => 2.2,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            LayoutSpacing::Compact => "Compact",
            LayoutSpacing::Normal => "Normal",
            LayoutSpacing::Spacious => "Spacious",
            LayoutSpacing::Wide => "Wide",
        }
    }
}

/// Incremental force-directed layout.
pub struct Layout {
    pub nodes: Vec<LayoutNode>,
    edges: Vec<(usize, usize)>,
    index: HashMap<Id, usize>,
    temperature: f32,
    pub ideal: f32,
    pub margin: f32,
    iterations: usize,
}

impl Default for Layout {
    fn default() -> Self {
        Layout { nodes: Vec::new(), edges: Vec::new(), index: HashMap::new(), temperature: 0.0, ideal: 155.0, margin: 18.0, iterations: 0 }
    }
}

fn hash_pos(id: &Id) -> (f32, f32) {
    let b = id.as_bytes();
    let a = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f32 / u32::MAX as f32;
    let r = u32::from_le_bytes([b[4], b[5], b[6], b[7]]) as f32 / u32::MAX as f32;
    let angle = a * std::f32::consts::TAU;
    let radius = 40.0 + r * 260.0;
    (angle.cos() * radius, angle.sin() * radius)
}

impl Layout {
    pub fn position(&self, id: Id) -> Option<(f32, f32)> {
        self.index.get(&id).map(|i| (self.nodes[*i].x, self.nodes[*i].y))
    }

    pub fn node(&self, id: Id) -> Option<&LayoutNode> {
        self.index.get(&id).map(|i| &self.nodes[*i])
    }

    pub fn set_position(&mut self, id: Id, x: f32, y: f32, pin: bool) {
        if let Some(i) = self.index.get(&id) {
            let n = &mut self.nodes[*i];
            n.x = x;
            n.y = y;
            n.vx = 0.0;
            n.vy = 0.0;
            n.pinned = pin;
            n.locked = true;
        }
    }

    /// Move a node interactively without permanently pinning it (locks it
    /// against passive force-layout drift while allowing explicit Layouts to
    /// rearrange it).
    pub fn set_position_locked(&mut self, id: Id, x: f32, y: f32) {
        if let Some(i) = self.index.get(&id) {
            let n = &mut self.nodes[*i];
            n.x = x;
            n.y = y;
            n.vx = 0.0;
            n.vy = 0.0;
            n.locked = true;
        }
    }

    /// The edges, by node id.
    pub fn edge_ids(&self) -> Vec<(Id, Id)> {
        self.edges.iter().map(|(a, b)| (self.nodes[*a].id, self.nodes[*b].id)).collect()
    }

    pub fn is_settled(&self) -> bool {
        self.temperature < 0.5
    }

    pub fn reheat(&mut self) {
        self.temperature = self.ideal * 0.6;
        self.iterations = 0;
    }

    /// A small reheat that lets new nodes settle without moving the rest much.
    pub fn nudge(&mut self) {
        self.temperature = self.temperature.max(self.ideal * 0.2);
    }

    /// Run the force layout again on these nodes (all when None): they are
    /// unlocked and, unless `keep_pins`, unpinned.
    pub fn force(&mut self, ids: Option<&HashSet<Id>>, keep_pins: bool) {
        for n in &mut self.nodes {
            if ids.map(|s| s.contains(&n.id)).unwrap_or(true) {
                n.locked = false;
                if !keep_pins {
                    n.pinned = false;
                }
            }
        }
        self.reheat();
    }

    /// Move nodes to fixed positions (from a grid, circle or hierarchy).
    /// Pinned nodes stay put; the others are locked in place.
    pub fn apply(&mut self, positions: &HashMap<Id, (f32, f32)>) {
        for n in &mut self.nodes {
            if n.pinned {
                continue;
            }
            if let Some((x, y)) = positions.get(&n.id) {
                n.x = *x;
                n.y = *y;
                n.vx = 0.0;
                n.vy = 0.0;
                n.locked = true;
            }
        }
    }

    pub fn set_pinned(&mut self, id: Id, pinned: bool) {
        if let Some(i) = self.index.get(&id) {
            self.nodes[*i].pinned = pinned;
        }
    }

    /// Update ideal edge length and minimum box margin from a spacing preset.
    pub fn set_spacing(&mut self, spacing: LayoutSpacing) {
        let s = spacing.factor();
        self.ideal = 155.0 * s;
        self.margin = 18.0 * s;
    }

    /// Scale node coordinates outward (or inward) from their centroid without
    /// changing their relative arrangement. Respects pinned nodes only when
    /// `respect_pins` is true.
    pub fn spread(&mut self, factor: f32, ids: Option<&HashSet<Id>>) {
        self.spread_with_pins(factor, ids, true);
    }

    pub fn spread_with_pins(&mut self, factor: f32, ids: Option<&HashSet<Id>>, respect_pins: bool) {
        let targets: Vec<usize> = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| (!respect_pins || !n.pinned) && ids.map(|s| s.contains(&n.id)).unwrap_or(true))
            .map(|(i, _)| i)
            .collect();
        if targets.len() < 2 || !factor.is_finite() || factor <= 0.0 {
            return;
        }
        let k = targets.len() as f32;
        let cx = targets.iter().map(|&i| self.nodes[i].x).sum::<f32>() / k;
        let cy = targets.iter().map(|&i| self.nodes[i].y).sum::<f32>() / k;
        for &i in &targets {
            let n = &mut self.nodes[i];
            n.x = cx + (n.x - cx) * factor;
            n.y = cy + (n.y - cy) * factor;
            n.vx = 0.0;
            n.vy = 0.0;
        }
        if factor < 1.0 {
            for _ in 0..40 {
                if !self.separate_boxes() {
                    break;
                }
            }
        }
    }

    /// Bring the layout in line with the current nodes (with their box
    /// sizes) and edges. New nodes start next to a neighbour.
    pub fn sync(&mut self, nodes: &[(Id, f32, f32)], edges: &[(Id, Id)]) {
        self.sync_with(nodes, edges, &HashMap::new());
    }

    /// As [`Layout::sync`], with saved positions for new nodes: placed nodes
    /// keep their position (and pin), and only unplaced ones make the
    /// layout run again.
    pub fn sync_with(&mut self, nodes: &[(Id, f32, f32)], edges: &[(Id, Id)], saved: &HashMap<Id, (f32, f32, bool)>) {
        let wanted: HashMap<Id, (f32, f32)> = nodes.iter().map(|(id, w, h)| (*id, (*w, *h))).collect();
        self.nodes.retain(|n| wanted.contains_key(&n.id));
        let first = self.nodes.is_empty();
        let mut unplaced = 0usize;
        self.index = self.nodes.iter().enumerate().map(|(i, n)| (n.id, i)).collect();
        let mut neighbours: HashMap<Id, Vec<Id>> = HashMap::new();
        for (a, b) in edges {
            neighbours.entry(*a).or_default().push(*b);
            neighbours.entry(*b).or_default().push(*a);
        }
        for (id, w, h) in nodes {
            if let Some(i) = self.index.get(id) {
                let n = &mut self.nodes[*i];
                n.w = *w;
                n.h = *h;
                continue;
            }
            let (jx, jy) = hash_pos(id);
            let (x, y, pinned, locked) = match saved.get(id) {
                Some(&(sx, sy, sp)) => (sx, sy, sp, true),
                None => {
                    unplaced += 1;
                    let anchor = neighbours.get(id).and_then(|ns| ns.iter().find_map(|n| self.position(*n)));
                    match anchor {
                        Some((ax, ay)) => (ax + jx * 0.5, ay + jy * 0.5, false, false),
                        None => (jx * (1.0 + (self.nodes.len() as f32).sqrt() * 0.3), jy * (1.0 + (self.nodes.len() as f32).sqrt() * 0.3), false, false),
                    }
                }
            };
            self.index.insert(*id, self.nodes.len());
            self.nodes.push(LayoutNode { id: *id, x, y, w: *w, h: *h, vx: 0.0, vy: 0.0, pinned, locked });
        }
        let new_edges: Vec<(usize, usize)> = edges
            .iter()
            .filter_map(|(a, b)| Some((*self.index.get(a)?, *self.index.get(b)?)))
            .filter(|(a, b)| a != b)
            .collect();
        self.edges = new_edges;
        if unplaced > 0 {
            if first || unplaced * 4 > self.nodes.len() {
                self.reheat();
            } else {
                self.nudge();
            }
        }
    }

    /// Run up to `iters` iterations. Returns true while still moving.
    pub fn step(&mut self, iters: usize) -> bool {
        let n = self.nodes.len();
        if n == 0 {
            self.temperature = 0.0;
            return false;
        }
        let k = self.ideal;
        let cell = k * 2.0;
        for _ in 0..iters {
            if self.is_settled() {
                return false;
            }
            let mut fx = vec![0.0f32; n];
            let mut fy = vec![0.0f32; n];
            // Sanitize any non-finite or extreme coordinates before spatial hashing
            // so grid indexing can never overflow `i32`.
            for nd in &mut self.nodes {
                if !nd.x.is_finite() {
                    nd.x = 0.0;
                } else {
                    nd.x = nd.x.clamp(-1_000_000.0, 1_000_000.0);
                }
                if !nd.y.is_finite() {
                    nd.y = 0.0;
                } else {
                    nd.y = nd.y.clamp(-1_000_000.0, 1_000_000.0);
                }
            }
            // Repulsion between nearby nodes, using a grid so large boards stay fast.
            let mut grid: HashMap<(i32, i32), Vec<usize>> = HashMap::new();
            for (i, nd) in self.nodes.iter().enumerate() {
                grid.entry(((nd.x / cell).floor() as i32, (nd.y / cell).floor() as i32)).or_default().push(i);
            }
            for (&(cx, cy), members) in &grid {
                for dx in -1..=1 {
                    for dy in -1..=1 {
                        let Some(others) = grid.get(&(cx.saturating_add(dx), cy.saturating_add(dy))) else { continue };
                        for &i in members {
                            for &j in others {
                                if j <= i {
                                    continue;
                                }
                                let (a, b) = (&self.nodes[i], &self.nodes[j]);
                                let mut ddx = a.x - b.x;
                                let mut ddy = a.y - b.y;
                                let mut d2 = ddx * ddx + ddy * ddy;
                                if d2 < 0.01 {
                                    ddx = 0.1 * ((i as f32) - (j as f32)).signum();
                                    ddy = 0.1;
                                    d2 = 0.02;
                                }
                                let d = d2.sqrt();
                                // Size-aware: big boxes push harder.
                                let size = 1.0 + (a.w.max(b.w) / k) * 0.5;
                                let f = (k * k * size) / d;
                                fx[i] += ddx / d * f;
                                fy[i] += ddy / d * f;
                                fx[j] -= ddx / d * f;
                                fy[j] -= ddy / d * f;
                            }
                        }
                    }
                }
            }
            // Attraction along edges.
            for &(a, b) in &self.edges {
                let ddx = self.nodes[a].x - self.nodes[b].x;
                let ddy = self.nodes[a].y - self.nodes[b].y;
                let d = (ddx * ddx + ddy * ddy).sqrt().max(0.1);
                let f = d * d / k;
                fx[a] -= ddx / d * f;
                fy[a] -= ddy / d * f;
                fx[b] += ddx / d * f;
                fy[b] += ddy / d * f;
            }
            // Gentle gravity keeps separate components on screen.
            for i in 0..n {
                let nd = &self.nodes[i];
                fx[i] -= nd.x * 0.02;
                fy[i] -= nd.y * 0.02;
            }
            let t = self.temperature;
            for i in 0..n {
                let nd = &mut self.nodes[i];
                if nd.pinned || nd.locked {
                    continue;
                }
                let len = (fx[i] * fx[i] + fy[i] * fy[i]).sqrt();
                if len > 0.0 {
                    let mv = len.min(t);
                    nd.x += fx[i] / len * mv;
                    nd.y += fy[i] / len * mv;
                }
            }
            self.separate_boxes();
            self.iterations += 1;
            self.temperature *= 0.97;
        }
        !self.is_settled()
    }

    /// Push apart any node boxes that overlap (with a small margin).
    /// Returns true if anything moved.
    pub fn separate_boxes(&mut self) -> bool {
        let margin = self.margin;
        let n = self.nodes.len();
        let cell = self.nodes.iter().map(|n| n.w.max(n.h)).fold(60.0f32, f32::max) + margin;
        for _ in 0..3 {
            let mut grid: HashMap<(i32, i32), Vec<usize>> = HashMap::new();
            for (i, nd) in self.nodes.iter().enumerate() {
                grid.entry(((nd.x / cell).floor() as i32, (nd.y / cell).floor() as i32)).or_default().push(i);
            }
            let mut moved = false;
            let mut shift = vec![(0.0f32, 0.0f32); n];
            for (&(cx, cy), members) in &grid {
                for dx in -1..=1 {
                    for dy in -1..=1 {
                        let Some(others) = grid.get(&(cx + dx, cy + dy)) else { continue };
                        for &i in members {
                            for &j in others {
                                if j <= i {
                                    continue;
                                }
                                let (a, b) = (&self.nodes[i], &self.nodes[j]);
                                let ox = (a.w + b.w) / 2.0 + margin - (a.x - b.x).abs();
                                let oy = (a.h + b.h) / 2.0 + margin - (a.y - b.y).abs();
                                if ox > 0.0 && oy > 0.0 {
                                    moved = true;
                                    // Resolve along the axis of least overlap.
                                    if ox / (a.w + b.w) < oy / (a.h + b.h) {
                                        let s = if a.x < b.x { -1.0 } else { 1.0 };
                                        shift[i].0 += s * ox / 2.0;
                                        shift[j].0 -= s * ox / 2.0;
                                    } else {
                                        let s = if a.y < b.y { -1.0 } else { 1.0 };
                                        shift[i].1 += s * oy / 2.0;
                                        shift[j].1 -= s * oy / 2.0;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            for (i, (sx, sy)) in shift.into_iter().enumerate() {
                if !self.nodes[i].pinned && !self.nodes[i].locked {
                    self.nodes[i].x += sx;
                    self.nodes[i].y += sy;
                }
            }
            if !moved {
                return false;
            }
        }
        true
    }

    /// Run the whole layout to rest (for tests and first open).
    pub fn settle(&mut self, max_iters: usize) {
        let mut i = 0;
        while self.step(10) && i < max_iters {
            i += 10;
        }
        // Keep separating until no two boxes overlap (bounded, in case of
        // pinned nodes that cannot move apart).
        for _ in 0..500 {
            if !self.separate_boxes() {
                break;
            }
        }
    }

    pub fn bounds(&self) -> Option<Rect> {
        let first = self.nodes.first()?;
        let mut r = Rect::centered(first.x, first.y, first.w, first.h);
        for n in &self.nodes {
            r.x0 = r.x0.min(n.x - n.w / 2.0);
            r.y0 = r.y0.min(n.y - n.h / 2.0);
            r.x1 = r.x1.max(n.x + n.w / 2.0);
            r.y1 = r.y1.max(n.y + n.h / 2.0);
        }
        Some(r)
    }
}

/// A tidy grid around `center`, row by row in the given order.
pub fn grid_layout(nodes: &[(Id, f32, f32)], center: (f32, f32)) -> HashMap<Id, (f32, f32)> {
    grid_layout_spaced(nodes, center, LayoutSpacing::Normal)
}

/// Grid layout with configurable spacing.
pub fn grid_layout_spaced(nodes: &[(Id, f32, f32)], center: (f32, f32), spacing: LayoutSpacing) -> HashMap<Id, (f32, f32)> {
    let n = nodes.len();
    if n == 0 {
        return HashMap::new();
    }
    let s = spacing.factor();
    let cols = ((n as f32 * 1.2).sqrt().ceil().max(1.0)) as usize;
    let cw = nodes.iter().map(|n| n.1).fold(60.0f32, f32::max) + 28.0 * s;
    let ch = nodes.iter().map(|n| n.2).fold(30.0f32, f32::max) + 32.0 * s;
    let rows = n.div_ceil(cols);
    let (w, h) = ((cols - 1) as f32 * cw, (rows - 1) as f32 * ch);
    nodes
        .iter()
        .enumerate()
        .map(|(i, (id, _, _))| (*id, (center.0 - w / 2.0 + (i % cols) as f32 * cw, center.1 - h / 2.0 + (i / cols) as f32 * ch)))
        .collect()
}

/// Nodes on a circle around `center`, spaced so boxes do not touch.
pub fn circle_layout(nodes: &[(Id, f32, f32)], center: (f32, f32)) -> HashMap<Id, (f32, f32)> {
    circle_layout_ordered(nodes, &[], center, LayoutSpacing::Normal)
}

/// Adjacency-ordered circular layout: groups connected components together and
/// traverses each component by BFS from its highest-degree hub so linked nodes
/// sit near each other along the circumference rather than crossing the center.
pub fn circle_layout_ordered(nodes: &[(Id, f32, f32)], edges: &[(Id, Id)], center: (f32, f32), spacing: LayoutSpacing) -> HashMap<Id, (f32, f32)> {
    let n = nodes.len();
    if n == 0 {
        return HashMap::new();
    }
    if n == 1 {
        return [(nodes[0].0, center)].into_iter().collect();
    }
    let s = spacing.factor();
    let size_of: HashMap<Id, (f32, f32)> = nodes.iter().map(|&(id, w, h)| (id, (w, h))).collect();
    let (multi, singletons) = partition_components(nodes, edges);
    let adj = undirected_adj(&size_of, edges);
    let mut ordered: Vec<(Id, f32, f32)> = Vec::with_capacity(n);
    for comp in multi {
        let root = comp.iter().copied().max_by_key(|id| adj.get(id).map(|v| v.len()).unwrap_or(0)).unwrap_or(comp[0]);
        let mut seen: HashSet<Id> = HashSet::new();
        let mut q = std::collections::VecDeque::new();
        seen.insert(root);
        q.push_back(root);
        while let Some(u) = q.pop_front() {
            let (w, h) = size_of[&u];
            ordered.push((u, w, h));
            if let Some(ns) = adj.get(&u) {
                for &v in ns {
                    if seen.insert(v) {
                        q.push_back(v);
                    }
                }
            }
        }
    }
    for id in singletons {
        let (w, h) = size_of[&id];
        ordered.push((id, w, h));
    }
    let pad = 34.0 * s;
    let perimeter: f32 = ordered.iter().map(|n| (n.1 * n.1 + n.2 * n.2).sqrt() + pad).sum();
    let r = (perimeter / std::f32::consts::TAU).max(90.0 * s);
    let mut out = HashMap::with_capacity(n);
    let mut acc = 0.0f32;
    for (id, w, h) in ordered {
        let step = ((w * w + h * h).sqrt() + pad) / perimeter * std::f32::consts::TAU;
        let a = acc + step / 2.0 - std::f32::consts::FRAC_PI_2;
        acc += step;
        out.insert(id, (center.0 + r * a.cos(), center.1 + r * a.sin()));
    }
    out
}

fn undirected_adj(size_of: &HashMap<Id, (f32, f32)>, edges: &[(Id, Id)]) -> HashMap<Id, Vec<Id>> {
    let mut adj: HashMap<Id, Vec<Id>> = HashMap::new();
    for &(a, b) in edges {
        if a != b && size_of.contains_key(&a) && size_of.contains_key(&b) {
            adj.entry(a).or_default().push(b);
            adj.entry(b).or_default().push(a);
        }
    }
    adj
}

/// Split `nodes` into multi-node connected components (largest first) and
/// isolated singletons.
fn partition_components(nodes: &[(Id, f32, f32)], edges: &[(Id, Id)]) -> (Vec<Vec<Id>>, Vec<Id>) {
    let size_of: HashMap<Id, (f32, f32)> = nodes.iter().map(|&(id, w, h)| (id, (w, h))).collect();
    let adj = undirected_adj(&size_of, edges);
    let mut seen: HashSet<Id> = HashSet::new();
    let mut multi: Vec<Vec<Id>> = Vec::new();
    let mut singletons: Vec<Id> = Vec::new();
    for &(id, _, _) in nodes {
        if !seen.insert(id) {
            continue;
        }
        let mut comp = vec![id];
        let mut q = std::collections::VecDeque::new();
        q.push_back(id);
        while let Some(u) = q.pop_front() {
            if let Some(ns) = adj.get(&u) {
                for &v in ns {
                    if seen.insert(v) {
                        comp.push(v);
                        q.push_back(v);
                    }
                }
            }
        }
        if comp.len() == 1 {
            singletons.push(id);
        } else {
            multi.push(comp);
        }
    }
    multi.sort_by_key(|a| std::cmp::Reverse(a.len()));
    (multi, singletons)
}

type PosMap = HashMap<Id, (f32, f32)>;
type LayoutBlock = (PosMap, Rect);

fn block_bounds(pos: &PosMap, size_of: &HashMap<Id, (f32, f32)>) -> Rect {
    let mut r = Rect { x0: f32::MAX, y0: f32::MAX, x1: f32::MIN, y1: f32::MIN };
    for (id, &(x, y)) in pos {
        let (w, h) = size_of.get(id).copied().unwrap_or((80.0, 32.0));
        r.x0 = r.x0.min(x - w / 2.0);
        r.y0 = r.y0.min(y - h / 2.0);
        r.x1 = r.x1.max(x + w / 2.0);
        r.y1 = r.y1.max(y + h / 2.0);
    }
    if r.x0 == f32::MAX {
        Rect { x0: 0.0, y0: 0.0, x1: 0.0, y1: 0.0 }
    } else {
        r
    }
}

/// Pack independent component blocks into a balanced landscape 2D layout
/// around `center` with generous `gap` gutters between blocks.
fn pack_blocks(mut blocks: Vec<LayoutBlock>, center: (f32, f32), gap: f32) -> PosMap {
    if blocks.is_empty() {
        return HashMap::new();
    }
    // Sort tallest/largest blocks first for compact skyline shelf packing.
    blocks.sort_by(|(_, a), (_, b)| {
        let ha = (a.y1 - a.y0).max(1.0);
        let hb = (b.y1 - b.y0).max(1.0);
        hb.partial_cmp(&ha).unwrap_or(std::cmp::Ordering::Equal)
    });
    let total_area: f32 = blocks.iter().map(|(_, r)| ((r.x1 - r.x0) + gap) * ((r.y1 - r.y0) + gap)).sum();
    let max_w = blocks.iter().map(|(_, r)| r.x1 - r.x0).fold(0.0f32, f32::max);
    let target_w = (total_area * 1.35).sqrt().max(max_w);

    let mut cur_x = 0.0f32;
    let mut cur_y = 0.0f32;
    let mut shelf_h = 0.0f32;
    let mut placed: Vec<(PosMap, f32, f32)> = Vec::with_capacity(blocks.len());
    let mut all_x1 = 0.0f32;
    let mut all_y1 = 0.0f32;

    for (map, r) in blocks {
        let bw = r.x1 - r.x0;
        let bh = r.y1 - r.y0;
        if cur_x > 0.0 && cur_x + bw > target_w {
            cur_x = 0.0;
            cur_y += shelf_h + gap;
            shelf_h = 0.0;
        }
        let dx = cur_x - r.x0;
        let dy = cur_y - r.y0;
        placed.push((map, dx, dy));
        all_x1 = all_x1.max(cur_x + bw);
        all_y1 = all_y1.max(cur_y + bh);
        cur_x += bw + gap;
        shelf_h = shelf_h.max(bh);
    }

    let shift_x = center.0 - all_x1 / 2.0;
    let shift_y = center.1 - all_y1 / 2.0;
    let mut out = HashMap::new();
    for (map, dx, dy) in placed {
        for (id, (x, y)) in map {
            out.insert(id, (x + dx + shift_x, y + dy + shift_y));
        }
    }
    out
}

/// Push any overlapping boxes inside a single component apart until zero boxes
/// intersect (bounded iterations for safety).
fn resolve_box_overlaps(pos: &mut HashMap<Id, (f32, f32)>, comp: &[Id], size_of: &HashMap<Id, (f32, f32)>, margin: f32) {
    let n = comp.len();
    if n < 2 {
        return;
    }
    let mut coords: Vec<(f32, f32, f32, f32)> = comp
        .iter()
        .map(|id| {
            let (x, y) = pos[id];
            let (w, h) = size_of[id];
            (x, y, w, h)
        })
        .collect();
    let cell = coords.iter().map(|c| c.2.max(c.3)).fold(60.0f32, f32::max) + margin;
    for _ in 0..80 {
        let mut grid: HashMap<(i32, i32), Vec<usize>> = HashMap::new();
        for (i, &(x, y, _, _)) in coords.iter().enumerate() {
            grid.entry(((x / cell).floor() as i32, (y / cell).floor() as i32)).or_default().push(i);
        }
        let mut shift = vec![(0.0f32, 0.0f32); n];
        let mut moved = false;
        for (&(cx, cy), members) in &grid {
            for dx in -1..=1 {
                for dy in -1..=1 {
                    let Some(others) = grid.get(&(cx + dx, cy + dy)) else { continue };
                    for &i in members {
                        for &j in others {
                            if j <= i {
                                continue;
                            }
                            let (ax, ay, aw, ah) = coords[i];
                            let (bx, by, bw, bh) = coords[j];
                            let ox = (aw + bw) / 2.0 + margin - (ax - bx).abs();
                            let oy = (ah + bh) / 2.0 + margin - (ay - by).abs();
                            if ox > 0.0 && oy > 0.0 {
                                moved = true;
                                if ox / (aw + bw) < oy / (ah + bh) {
                                    let s = if ax < bx || ((ax - bx).abs() < 1e-4 && i < j) { -1.0 } else { 1.0 };
                                    shift[i].0 += s * ox * 0.55;
                                    shift[j].0 -= s * ox * 0.55;
                                } else {
                                    let s = if ay < by || ((ay - by).abs() < 1e-4 && i < j) { -1.0 } else { 1.0 };
                                    shift[i].1 += s * oy * 0.55;
                                    shift[j].1 -= s * oy * 0.55;
                                }
                            }
                        }
                    }
                }
            }
        }
        if !moved {
            break;
        }
        for (i, (sx, sy)) in shift.into_iter().enumerate() {
            coords[i].0 += sx;
            coords[i].1 += sy;
        }
    }
    for (i, id) in comp.iter().enumerate() {
        pos.insert(*id, (coords[i].0, coords[i].1));
    }
}

/// Layout a single connected component radially around `roots` (concentric hop
/// rings with angular wedge allocation so children stay radially aligned with
/// their parent). Large rings automatically stagger into sub-rings to avoid
/// gigantic empty interiors.
fn radial_component(comp: &[Id], size_of: &HashMap<Id, (f32, f32)>, adj: &HashMap<Id, Vec<Id>>, anchors: &HashSet<Id>, spacing: LayoutSpacing) -> HashMap<Id, (f32, f32)> {
    let s = spacing.factor();
    if comp.len() == 1 {
        return [(comp[0], (0.0, 0.0))].into_iter().collect();
    }
    // Choose root(s): any user anchor in this component, else highest-degree hub.
    let mut roots: Vec<Id> = comp.iter().copied().filter(|id| anchors.contains(id)).collect();
    if roots.is_empty() {
        let hub = comp.iter().copied().max_by_key(|id| adj.get(id).map(|v| v.len()).unwrap_or(0)).unwrap_or(comp[0]);
        roots.push(hub);
    }
    // BFS spanning tree from roots.
    let mut depth: HashMap<Id, usize> = HashMap::new();
    let mut children: HashMap<Id, Vec<Id>> = HashMap::new();
    let mut q = std::collections::VecDeque::new();
    for &r in &roots {
        depth.insert(r, 0);
        q.push_back(r);
    }
    let mut bfs_order = Vec::with_capacity(comp.len());
    while let Some(u) = q.pop_front() {
        bfs_order.push(u);
        let d = depth[&u];
        if let Some(ns) = adj.get(&u) {
            for &v in ns {
                if let std::collections::hash_map::Entry::Vacant(e) = depth.entry(v) {
                    e.insert(d + 1);
                    children.entry(u).or_default().push(v);
                    q.push_back(v);
                }
            }
        }
    }
    // Compute subtree leaf weights bottom-up so wide branches get wider angular sectors.
    let mut weight: HashMap<Id, f32> = HashMap::with_capacity(comp.len());
    for &u in bfs_order.iter().rev() {
        let ch = children.get(&u).map(|v| v.as_slice()).unwrap_or(&[]);
        let w = if ch.is_empty() {
            let (bw, bh) = size_of[&u];
            ((bw * bw + bh * bh).sqrt() / 120.0).max(0.8)
        } else {
            ch.iter().map(|c| weight.get(c).copied().unwrap_or(1.0)).sum()
        };
        weight.insert(u, w);
    }
    // Assign angles top-down by proportional wedge allocation.
    let mut angle_of: HashMap<Id, f32> = HashMap::with_capacity(comp.len());
    let total_w: f32 = roots.iter().map(|r| weight[r]).sum::<f32>().max(1.0);
    let mut cur_a = -std::f32::consts::FRAC_PI_2;
    let mut stack: Vec<(Id, f32, f32)> = Vec::new();
    for &r in &roots {
        let span = std::f32::consts::TAU * (weight[&r] / total_w);
        angle_of.insert(r, cur_a + span / 2.0);
        stack.push((r, cur_a, span));
        cur_a += span;
    }
    while let Some((u, start_a, span)) = stack.pop() {
        let Some(ch) = children.get(&u) else { continue };
        let cw: f32 = ch.iter().map(|c| weight[c]).sum::<f32>().max(1.0);
        let mut a = start_a;
        for &c in ch {
            let cspan = span * (weight[&c] / cw);
            angle_of.insert(c, a + cspan / 2.0);
            stack.push((c, a, cspan));
            a += cspan;
        }
    }

    // Group by BFS ring and compute non-overlapping ring radii (staggering huge rings into sub-rings).
    let max_d = depth.values().copied().max().unwrap_or(0);
    let mut rings: Vec<Vec<Id>> = vec![Vec::new(); max_d + 1];
    for &id in &bfs_order {
        rings[depth[&id]].push(id);
    }
    for ring in &mut rings {
        ring.sort_by(|a, b| angle_of[a].partial_cmp(&angle_of[b]).unwrap_or(std::cmp::Ordering::Equal));
    }

    let mut pos: HashMap<Id, (f32, f32)> = HashMap::with_capacity(comp.len());
    let margin = 20.0 * s;
    let ring_step_base = 125.0 * s;
    let mut prev_outer_r = 0.0f32;

    for (d, ring) in rings.iter().enumerate() {
        if ring.is_empty() {
            continue;
        }
        if d == 0 && ring.len() == 1 {
            let id = ring[0];
            let (w, h) = size_of[&id];
            pos.insert(id, (0.0, 0.0));
            prev_outer_r = (w * w + h * h).sqrt() * 0.5;
            continue;
        }
        let max_diag = ring.iter().map(|id| {
            let (w, h) = size_of[id];
            (w * w + h * h).sqrt()
        }).fold(60.0f32, f32::max);
        let total_arc: f32 = ring.iter().map(|id| {
            let (w, h) = size_of[id];
            (w * w + h * h).sqrt() + margin
        }).sum();

        // If a ring has many nodes, split into 2 or 3 staggered sub-rings so the
        // layout stays compact and balanced instead of exploding to a giant circle.
        let sub_rings: usize = if ring.len() > 64 {
            3
        } else if ring.len() > 24 {
            2
        } else {
            1
        };
        let min_r = prev_outer_r + max_diag * 0.55 + ring_step_base;
        let needed_r = (total_arc / (sub_rings as f32 * std::f32::consts::TAU)).max(min_r);
        let sub_gap = max_diag * 0.65 + 40.0 * s;

        for (idx, &id) in ring.iter().enumerate() {
            let sr = idx % sub_rings;
            let r = needed_r + sr as f32 * sub_gap;
            // Spread nodes evenly around their sub-ring while preserving angular order.
            let a = if ring.len() <= 24 {
                angle_of[&id]
            } else {
                let count_in_sr = (ring.len() - sr).div_ceil(sub_rings).max(1);
                let k = idx / sub_rings;
                let offset = (sr as f32) * (std::f32::consts::TAU / (ring.len() as f32));
                -std::f32::consts::FRAC_PI_2 + offset + (k as f32 / count_in_sr as f32) * std::f32::consts::TAU
            };
            pos.insert(id, (r * a.cos(), r * a.sin()));
        }
        prev_outer_r = needed_r + (sub_rings.saturating_sub(1)) as f32 * sub_gap + max_diag * 0.5;
    }

    resolve_box_overlaps(&mut pos, comp, size_of, 16.0 * s);
    pos
}

/// Radial / concentric layout: puts each component's primary hub (or selected
/// `anchors`) in the center and places 1-hop, 2-hop, ... neighbors on
/// concentric rings, packing separate components cleanly side by side.
pub fn radial_layout(nodes: &[(Id, f32, f32)], edges: &[(Id, Id)], anchors: &[Id], center: (f32, f32), spacing: LayoutSpacing) -> HashMap<Id, (f32, f32)> {
    if nodes.is_empty() {
        return HashMap::new();
    }
    let s = spacing.factor();
    let size_of: HashMap<Id, (f32, f32)> = nodes.iter().map(|&(id, w, h)| (id, (w, h))).collect();
    let adj = undirected_adj(&size_of, edges);
    let anchor_set: HashSet<Id> = anchors.iter().copied().collect();
    let (multi, singletons) = partition_components(nodes, edges);

    let mut blocks: Vec<LayoutBlock> = Vec::new();
    for comp in multi {
        let map = radial_component(&comp, &size_of, &adj, &anchor_set, spacing);
        let b = block_bounds(&map, &size_of);
        blocks.push((map, b));
    }
    if !singletons.is_empty() {
        let snodes: Vec<(Id, f32, f32)> = singletons.iter().map(|id| (*id, size_of[id].0, size_of[id].1)).collect();
        let map = grid_layout_spaced(&snodes, (0.0, 0.0), spacing);
        let b = block_bounds(&map, &size_of);
        blocks.push((map, b));
    }
    pack_blocks(blocks, center, 95.0 * s)
}

/// Block / component-packed layout (Maltego-style): splits connected components
/// into clean self-contained blocks (wrapping large leaf fans into compact
/// grids under their hub), collects isolated items into a tidy side grid, and
/// packs all blocks into a balanced 2D rectangle with generous gutters.
pub fn block_layout(nodes: &[(Id, f32, f32)], edges: &[(Id, Id)], center: (f32, f32), spacing: LayoutSpacing) -> HashMap<Id, (f32, f32)> {
    if nodes.is_empty() {
        return HashMap::new();
    }
    let s = spacing.factor();
    let size_of: HashMap<Id, (f32, f32)> = nodes.iter().map(|&(id, w, h)| (id, (w, h))).collect();
    let adj = undirected_adj(&size_of, edges);
    let (multi, singletons) = partition_components(nodes, edges);

    let mut blocks: Vec<LayoutBlock> = Vec::new();
    let empty_anchors = HashSet::new();
    for comp in multi {
        // Pure stars (one hub + many leaves): place hub above a compact 2D leaf grid.
        let non_leaves: Vec<Id> = comp.iter().copied().filter(|id| adj.get(id).map(|v| v.len()).unwrap_or(0) > 1).collect();
        let map = if non_leaves.len() == 1 && comp.len() >= 6 {
            let hub = non_leaves[0];
            let leaves: Vec<(Id, f32, f32)> = comp.iter().copied().filter(|&id| id != hub).map(|id| (id, size_of[&id].0, size_of[&id].1)).collect();
            let mut m = grid_layout_spaced(&leaves, (0.0, 0.0), spacing);
            let lb = block_bounds(&m, &size_of);
            let (_, hh) = size_of[&hub];
            m.insert(hub, (0.0, lb.y0 - hh / 2.0 - 54.0 * s));
            m
        } else if comp.len() <= 24 {
            // Compact radial works cleanly for small/medium multi-hub islands.
            radial_component(&comp, &size_of, &adj, &empty_anchors, spacing)
        } else {
            // Larger multi-hub islands: hierarchical with leaf-fan wrapping keeps
            // hub chains and leaf fans readable without center-crossing hairballs.
            hierarchical_component(&comp, &size_of, edges, false, spacing)
        };
        let b = block_bounds(&map, &size_of);
        blocks.push((map, b));
    }
    if !singletons.is_empty() {
        let snodes: Vec<(Id, f32, f32)> = singletons.iter().map(|id| (*id, size_of[id].0, size_of[id].1)).collect();
        let map = grid_layout_spaced(&snodes, (0.0, 0.0), spacing);
        let b = block_bounds(&map, &size_of);
        blocks.push((map, b));
    }
    pack_blocks(blocks, center, 105.0 * s)
}

/// Lay out a single connected component as an authority-aware, direction-respecting
/// Sugiyama DAG hierarchy, either top-down (`left_to_right = false`) or
/// left-to-right (`left_to_right = true`):
/// - High-authority hubs (dense outgoing/total connections) anchor cycles and
///   command the center of their layer.
/// - Every directed DAG edge `a -> b` flows strictly downward (or rightward) via
///   longest-path topological layering (`rank[b] >= rank[a] + 1`).
/// - Trivial 1-link leaf sources (`in=0, out=1`) are tightened right above their
///   target so they don't crowd primary hubs at Level 0.
/// - Wide levels automatically wrap into compact sub-bands.
fn hierarchical_component(comp: &[Id], size_of: &HashMap<Id, (f32, f32)>, edges: &[(Id, Id)], left_to_right: bool, spacing: LayoutSpacing) -> HashMap<Id, (f32, f32)> {
    let s = spacing.factor();
    let ids: HashSet<Id> = comp.iter().copied().collect();
    let mut raw_out: HashMap<Id, Vec<Id>> = HashMap::new();
    let mut raw_in: HashMap<Id, Vec<Id>> = HashMap::new();
    let mut seen_pair: HashSet<(Id, Id)> = HashSet::new();
    for &(a, b) in edges {
        if a != b && ids.contains(&a) && ids.contains(&b) && seen_pair.insert((a, b)) {
            raw_out.entry(a).or_default().push(b);
            raw_in.entry(b).or_default().push(a);
        }
    }

    // Authority metric: (out_degree, total_degree) so hubs with dense outgoing
    // links take top authority and seed cycle-breaking DFS first.
    let authority = |id: Id| -> (usize, usize) {
        let out_d = raw_out.get(&id).map(Vec::len).unwrap_or(0);
        let in_d = raw_in.get(&id).map(Vec::len).unwrap_or(0);
        (out_d, out_d + in_d)
    };

    // Order DFS seeds: zero-in-degree hubs first (highest authority first),
    // then remaining nodes by highest authority descending.
    let mut seed_order: Vec<Id> = comp.to_vec();
    seed_order.sort_by(|a, b| {
        let a_root = raw_in.get(a).map(Vec::is_empty).unwrap_or(true);
        let b_root = raw_in.get(b).map(Vec::is_empty).unwrap_or(true);
        b_root.cmp(&a_root).then_with(|| authority(*b).cmp(&authority(*a)))
    });

    // Break cycles via authority-seeded DFS (skip back-edges to ancestors on stack).
    let mut dag_out: HashMap<Id, Vec<Id>> = HashMap::new();
    let mut dag_in: HashMap<Id, Vec<Id>> = HashMap::new();
    let mut state: HashMap<Id, u8> = HashMap::with_capacity(comp.len()); // 0=unvisited, 1=visiting, 2=done
    for &seed in &seed_order {
        if state.get(&seed).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<(Id, usize)> = vec![(seed, 0)];
        state.insert(seed, 1);
        while let Some((u, idx)) = stack.last_mut() {
            let u_id = *u;
            let nbrs = raw_out.get(&u_id).map(Vec::as_slice).unwrap_or(&[]);
            if *idx < nbrs.len() {
                let v = nbrs[*idx];
                *idx += 1;
                match state.get(&v).copied().unwrap_or(0) {
                    1 => {
                        // Back-edge closes a cycle; omit from DAG so layering stays acyclic.
                    }
                    0 => {
                        dag_out.entry(u_id).or_default().push(v);
                        dag_in.entry(v).or_default().push(u_id);
                        state.insert(v, 1);
                        stack.push((v, 0));
                    }
                    _ => {
                        dag_out.entry(u_id).or_default().push(v);
                        dag_in.entry(v).or_default().push(u_id);
                    }
                }
            } else {
                state.insert(u_id, 2);
                stack.pop();
            }
        }
    }

    // Longest-path topological rank assignment on the DAG:
    // guarantees `rank[v] >= rank[u] + 1` for every directed DAG edge `u -> v`.
    let mut in_deg: HashMap<Id, usize> = comp.iter().map(|&id| (id, dag_in.get(&id).map(Vec::len).unwrap_or(0))).collect();
    let mut topo_q: std::collections::VecDeque<Id> = seed_order.iter().copied().filter(|id| in_deg[id] == 0).collect();
    let mut rank: HashMap<Id, usize> = comp.iter().map(|&id| (id, 0usize)).collect();
    while let Some(u) = topo_q.pop_front() {
        let ru = rank[&u];
        if let Some(children) = dag_out.get(&u) {
            for &v in children {
                let entry = rank.entry(v).or_insert(0);
                if ru + 1 > *entry {
                    *entry = ru + 1;
                }
                if let Some(d) = in_deg.get_mut(&v) {
                    *d = d.saturating_sub(1);
                    if *d == 0 {
                        topo_q.push_back(v);
                    }
                }
            }
        }
    }

    // Tighten pure 1-link source leaves (in=0, out=1) down to sit immediately
    // above their target so single leaf accounts don't crowd primary hubs at Level 0.
    for &id in comp {
        let ins = dag_in.get(&id).map(Vec::len).unwrap_or(0);
        if ins == 0 {
            if let Some(outs) = dag_out.get(&id) {
                if outs.len() == 1 {
                    let target_rank = rank[&outs[0]];
                    if target_rank > 1 {
                        rank.insert(id, target_rank - 1);
                    }
                }
            }
        }
    }

    // Normalize ranks to start at 0 with no empty leading layers.
    let min_rank = rank.values().copied().min().unwrap_or(0);
    let max_rank = rank.values().copied().max().unwrap_or(0);
    let mut layers: Vec<Vec<Id>> = vec![Vec::new(); (max_rank - min_rank) + 1];
    for &id in comp {
        layers[rank[&id] - min_rank].push(id);
    }

    // Arrange Level 0 so the highest-authority hub sits cleanly in the center
    // (flanked by secondary roots), instead of arbitrary insertion order.
    if let Some(top) = layers.first_mut() {
        top.sort_by_key(|a| std::cmp::Reverse(authority(*a)));
        let mut centered = std::collections::VecDeque::with_capacity(top.len());
        for (i, id) in top.iter().copied().enumerate() {
            if i % 2 == 0 {
                centered.push_back(id);
            } else {
                centered.push_front(id);
            }
        }
        *top = centered.into_iter().collect();
    }

    let mut pos: HashMap<Id, (f32, f32)> = HashMap::with_capacity(comp.len());
    if !left_to_right {
        // Top-down: primary axis is Y (roots at top, children flowing down).
        let h_gap = 28.0 * s;
        let sub_v_gap = 20.0 * s;
        let max_per_band: usize = 10;
        let mut cursor_y = 0.0f32;
        for (li, layer) in layers.iter_mut().enumerate() {
            if layer.is_empty() {
                continue;
            }
            if li > 0 {
                let mut with_bary: Vec<(Id, f32, (usize, usize))> = layer
                    .iter()
                    .map(|&id| {
                        let bary = dag_in
                            .get(&id)
                            .map(|parents| {
                                let (mut sum, mut count) = (0.0f32, 0usize);
                                for p in parents {
                                    if let Some(&(px, _)) = pos.get(p) {
                                        sum += px;
                                        count += 1;
                                    }
                                }
                                if count == 0 { f32::MAX } else { sum / count as f32 }
                            })
                            .unwrap_or(f32::MAX);
                        (id, bary, authority(id))
                    })
                    .collect();
                with_bary.sort_by(|a, b| {
                    a.1.partial_cmp(&b.1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| b.2.cmp(&a.2))
                });
                *layer = with_bary.into_iter().map(|(id, _, _)| id).collect();
            }
            let bands = layer.len().div_ceil(max_per_band).max(1);
            let per_band = layer.len().div_ceil(bands);
            let row_max_h = layer.iter().map(|id| size_of[id].1).fold(32.0f32, f32::max);
            for (bi, chunk) in layer.chunks(per_band).enumerate() {
                let total_w: f32 = chunk.iter().map(|id| size_of[id].0 + h_gap).sum::<f32>() - h_gap;
                let mut x = -total_w / 2.0;
                let y = cursor_y + row_max_h / 2.0;
                for &id in chunk {
                    let w = size_of[&id].0;
                    pos.insert(id, (x + w / 2.0, y));
                    x += w + h_gap;
                }
                cursor_y += row_max_h;
                if bi + 1 < bands {
                    cursor_y += sub_v_gap;
                }
            }
            let density_bonus = ((layer.len() as f32).sqrt() * 14.0).min(80.0);
            cursor_y += (82.0 + density_bonus) * s;
        }
    } else {
        // Left-to-right: primary axis is X (roots on left, children flowing right).
        let v_gap = 18.0 * s;
        let sub_h_gap = 26.0 * s;
        let max_per_col: usize = 16;
        let mut cursor_x = 0.0f32;
        for (li, layer) in layers.iter_mut().enumerate() {
            if layer.is_empty() {
                continue;
            }
            if li > 0 {
                let mut with_bary: Vec<(Id, f32, (usize, usize))> = layer
                    .iter()
                    .map(|&id| {
                        let bary = dag_in
                            .get(&id)
                            .map(|parents| {
                                let (mut sum, mut count) = (0.0f32, 0usize);
                                for p in parents {
                                    if let Some(&(_, py)) = pos.get(p) {
                                        sum += py;
                                        count += 1;
                                    }
                                }
                                if count == 0 { f32::MAX } else { sum / count as f32 }
                            })
                            .unwrap_or(f32::MAX);
                        (id, bary, authority(id))
                    })
                    .collect();
                with_bary.sort_by(|a, b| {
                    a.1.partial_cmp(&b.1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| b.2.cmp(&a.2))
                });
                *layer = with_bary.into_iter().map(|(id, _, _)| id).collect();
            }
            let cols = layer.len().div_ceil(max_per_col).max(1);
            let per_col = layer.len().div_ceil(cols);
            for (ci, chunk) in layer.chunks(per_col).enumerate() {
                let col_max_w = chunk.iter().map(|id| size_of[id].0).fold(80.0f32, f32::max);
                let total_h: f32 = chunk.iter().map(|id| size_of[id].1 + v_gap).sum::<f32>() - v_gap;
                let mut y = -total_h / 2.0;
                let x = cursor_x + col_max_w / 2.0;
                for &id in chunk {
                    let h = size_of[&id].1;
                    pos.insert(id, (x, y + h / 2.0));
                    y += h + v_gap;
                }
                cursor_x += col_max_w;
                if ci + 1 < cols {
                    cursor_x += sub_h_gap;
                }
            }
            let density_bonus = ((layer.len() as f32).sqrt() * 14.0).min(80.0);
            cursor_x += (90.0 + density_bonus) * s;
        }
    }
    pos
}

/// A top-down hierarchy: component-aware with leaf-band wrapping so wide OSINT
/// trees stay readable instead of collapsing into a narrow horizontal strip.
pub fn hierarchical_layout(nodes: &[(Id, f32, f32)], edges: &[(Id, Id)], center: (f32, f32)) -> HashMap<Id, (f32, f32)> {
    hierarchical_layout_spaced(nodes, edges, center, false, LayoutSpacing::Normal)
}

/// Left-to-right hierarchy: roots on the left, children flowing rightward.
pub fn hierarchical_lr_layout(nodes: &[(Id, f32, f32)], edges: &[(Id, Id)], center: (f32, f32), spacing: LayoutSpacing) -> HashMap<Id, (f32, f32)> {
    hierarchical_layout_spaced(nodes, edges, center, true, spacing)
}

/// Component-aware hierarchical layout with orientation and spacing control.
pub fn hierarchical_layout_spaced(nodes: &[(Id, f32, f32)], edges: &[(Id, Id)], center: (f32, f32), left_to_right: bool, spacing: LayoutSpacing) -> HashMap<Id, (f32, f32)> {
    if nodes.is_empty() {
        return HashMap::new();
    }
    let s = spacing.factor();
    let size_of: HashMap<Id, (f32, f32)> = nodes.iter().map(|&(id, w, h)| (id, (w, h))).collect();
    let (multi, singletons) = partition_components(nodes, edges);
    let mut blocks: Vec<LayoutBlock> = Vec::new();
    for comp in multi {
        let map = hierarchical_component(&comp, &size_of, edges, left_to_right, spacing);
        let b = block_bounds(&map, &size_of);
        blocks.push((map, b));
    }
    if !singletons.is_empty() {
        let snodes: Vec<(Id, f32, f32)> = singletons.iter().map(|id| (*id, size_of[id].0, size_of[id].1)).collect();
        let map = grid_layout_spaced(&snodes, (0.0, 0.0), spacing);
        let b = block_bounds(&map, &size_of);
        blocks.push((map, b));
    }
    pack_blocks(blocks, center, 90.0 * s)
}

/// Choose which labels to draw: highest priority first, skipping any label
/// that would overlap one already placed. Returns one flag per candidate.
pub fn place_labels(candidates: &[(Rect, f32)], padding: f32) -> Vec<bool> {
    let mut order: Vec<usize> = (0..candidates.len()).collect();
    order.sort_by(|a, b| candidates[*b].1.partial_cmp(&candidates[*a].1).unwrap_or(std::cmp::Ordering::Equal));
    let cell = 64.0f32;
    let mut grid: HashMap<(i32, i32), Vec<usize>> = HashMap::new();
    let mut shown = vec![false; candidates.len()];
    for i in order {
        let r = candidates[i].0.expand(padding);
        let (gx0, gy0) = ((r.x0 / cell).floor() as i32, (r.y0 / cell).floor() as i32);
        let (gx1, gy1) = ((r.x1 / cell).floor() as i32, (r.y1 / cell).floor() as i32);
        let mut clash = false;
        'outer: for gx in gx0..=gx1 {
            for gy in gy0..=gy1 {
                if let Some(list) = grid.get(&(gx, gy)) {
                    if list.iter().any(|j| candidates[*j].0.expand(padding).intersects(&r)) {
                        clash = true;
                        break 'outer;
                    }
                }
            }
        }
        if clash {
            continue;
        }
        shown[i] = true;
        for gx in gx0..=gx1 {
            for gy in gy0..=gy1 {
                grid.entry((gx, gy)).or_default().push(i);
            }
        }
    }
    shown
}

#[derive(Clone, Debug, PartialEq)]
pub struct Cluster {
    /// Stable id for the cluster node.
    pub id: Id,
    pub anchor: Id,
    pub kind: EntityKind,
    pub members: Vec<Id>,
}

/// Group leaf nodes (one link only) that hang off the same node and share a
/// type, when there are at least `min_size` of them.
pub fn cluster_leaves(nodes: &[(Id, EntityKind)], edges: &[(Id, Id)], min_size: usize) -> Vec<Cluster> {
    let mut degree: HashMap<Id, usize> = HashMap::new();
    let mut neighbour: HashMap<Id, Id> = HashMap::new();
    for (a, b) in edges {
        if a == b {
            continue;
        }
        *degree.entry(*a).or_default() += 1;
        *degree.entry(*b).or_default() += 1;
        neighbour.insert(*a, *b);
        neighbour.insert(*b, *a);
    }
    let kinds: HashMap<Id, EntityKind> = nodes.iter().copied().collect();
    let mut groups: HashMap<(Id, EntityKind), Vec<Id>> = HashMap::new();
    for (id, kind) in nodes {
        if degree.get(id) == Some(&1) {
            let anchor = neighbour[id];
            // Never fold a node into a leaf partner (two-node components).
            if degree.get(&anchor).copied().unwrap_or(0) > 1 && kinds.contains_key(&anchor) {
                groups.entry((anchor, *kind)).or_default().push(*id);
            }
        }
    }
    let mut out: Vec<Cluster> = groups
        .into_iter()
        .filter(|(_, m)| m.len() >= min_size)
        .map(|((anchor, kind), mut members)| {
            members.sort();
            let mut bytes = *anchor.as_bytes();
            bytes[15] ^= kind as u8 ^ 0x5a;
            bytes[0] ^= 0xa5;
            Cluster { id: uuid::Uuid::from_bytes(bytes), anchor, kind, members }
        })
        .collect();
    out.sort_by_key(|c| (c.anchor, c.kind));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::new_id;

    #[test]
    fn labels_never_overlap() {
        // A dense pile of candidate labels.
        let mut cands = Vec::new();
        for i in 0..400 {
            let x = (i % 20) as f32 * 30.0;
            let y = (i / 20) as f32 * 9.0;
            cands.push((Rect::centered(x, y, 80.0, 14.0), (i % 7) as f32));
        }
        let shown = place_labels(&cands, 2.0);
        let placed: Vec<Rect> = cands.iter().zip(&shown).filter(|(_, s)| **s).map(|(c, _)| c.0.expand(2.0)).collect();
        assert!(!placed.is_empty());
        for i in 0..placed.len() {
            for j in i + 1..placed.len() {
                assert!(!placed[i].intersects(&placed[j]), "labels {i} and {j} overlap");
            }
        }
    }

    #[test]
    fn highest_priority_label_wins() {
        let a = (Rect::centered(0.0, 0.0, 50.0, 10.0), 1.0);
        let b = (Rect::centered(5.0, 0.0, 50.0, 10.0), 9.0);
        assert_eq!(place_labels(&[a, b], 0.0), vec![false, true]);
    }

    #[test]
    fn layout_of_600_nodes_has_no_overlapping_boxes() {
        let ids: Vec<Id> = (0..600).map(|_| new_id()).collect();
        let nodes: Vec<(Id, f32, f32)> = ids.iter().map(|id| (*id, 110.0, 30.0)).collect();
        // A few hubs with many spokes, plus a chain.
        let mut edges = Vec::new();
        for (i, id) in ids.iter().enumerate().skip(1) {
            edges.push((ids[i % 12], *id));
        }
        let mut l = Layout::default();
        l.sync(&nodes, &edges);
        let start = std::time::Instant::now();
        l.settle(400);
        assert!(start.elapsed().as_secs() < 30, "layout too slow");
        let rects: Vec<Rect> = l.nodes.iter().map(|n| Rect::centered(n.x, n.y, n.w, n.h)).collect();
        let mut overlaps = 0;
        for i in 0..rects.len() {
            for j in i + 1..rects.len() {
                if rects[i].intersects(&rects[j]) {
                    overlaps += 1;
                }
            }
        }
        assert_eq!(overlaps, 0, "{overlaps} node boxes overlap");
    }

    #[test]
    fn same_type_leaves_cluster() {
        let hub = new_id();
        let mut nodes = vec![(hub, EntityKind::Domain)];
        let mut edges = Vec::new();
        for _ in 0..6 {
            let s = new_id();
            nodes.push((s, EntityKind::Domain));
            edges.push((s, hub));
        }
        let ip = new_id();
        nodes.push((ip, EntityKind::IpAddress));
        edges.push((hub, ip));
        let c = cluster_leaves(&nodes, &edges, 5);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].members.len(), 6);
        assert_eq!(c[0].anchor, hub);
        assert_eq!(cluster_leaves(&nodes, &edges, 7).len(), 0);
    }

    fn no_overlap(pos: &HashMap<Id, (f32, f32)>, nodes: &[(Id, f32, f32)]) {
        let rects: Vec<Rect> = nodes.iter().map(|(id, w, h)| Rect::centered(pos[id].0, pos[id].1, *w, *h)).collect();
        for i in 0..rects.len() {
            for j in i + 1..rects.len() {
                assert!(!rects[i].intersects(&rects[j]), "boxes {i} and {j} overlap");
            }
        }
    }

    #[test]
    fn fixed_layouts_place_every_node_without_overlap() {
        let nodes: Vec<(Id, f32, f32)> = (0..40).map(|i| (new_id(), 80.0 + (i % 5) as f32 * 20.0, 30.0)).collect();
        let mut edges = Vec::new();
        for i in 1..nodes.len() {
            edges.push((nodes[(i - 1) / 3].0, nodes[i].0));
        }
        for pos in [grid_layout(&nodes, (0.0, 0.0)), circle_layout(&nodes, (0.0, 0.0)), hierarchical_layout(&nodes, &edges, (0.0, 0.0))] {
            assert_eq!(pos.len(), nodes.len());
            no_overlap(&pos, &nodes);
        }
        // The hierarchy puts the root above its children.
        let h = hierarchical_layout(&nodes, &edges, (0.0, 0.0));
        assert!(h[&nodes[0].0].1 < h[&nodes[1].0].1);
        // Left-to-right hierarchy puts the root to the left of its children.
        let hlr = hierarchical_lr_layout(&nodes, &edges, (0.0, 0.0), LayoutSpacing::Normal);
        assert!(hlr[&nodes[0].0].0 < hlr[&nodes[1].0].0);
        no_overlap(&hlr, &nodes);
    }

    #[test]
    fn dense_600_node_layouts_have_no_overlap_and_sane_aspect_ratio() {
        // Build a realistic 600-node OSINT graph: 5 hub-and-spoke islands,
        // a deeper multi-hop chain component, and 60 isolated singletons.
        let ids: Vec<Id> = (0..600).map(|_| new_id()).collect();
        let nodes: Vec<(Id, f32, f32)> = ids.iter().enumerate().map(|(i, id)| (*id, 100.0 + (i % 5) as f32 * 22.0, 32.0)).collect();
        let mut edges = Vec::new();
        // 5 hubs with ~80 leaves each (nodes 0..405)
        for h in 0..5 {
            let hub = ids[h * 81];
            for k in 1..81 {
                edges.push((hub, ids[h * 81 + k]));
            }
        }
        // 1 multi-hop component (nodes 405..540)
        for i in 406..540 {
            edges.push((ids[405 + (i - 406) / 4], ids[i]));
        }
        // Remaining 60 nodes (540..600) are disconnected singletons.

        for (name, pos) in [
            ("block", block_layout(&nodes, &edges, (0.0, 0.0), LayoutSpacing::Normal)),
            ("radial", radial_layout(&nodes, &edges, &[], (0.0, 0.0), LayoutSpacing::Normal)),
            ("hierarchical", hierarchical_layout(&nodes, &edges, (0.0, 0.0))),
            ("hierarchical_lr", hierarchical_lr_layout(&nodes, &edges, (0.0, 0.0), LayoutSpacing::Normal)),
            ("circle_ordered", circle_layout_ordered(&nodes, &edges, (0.0, 0.0), LayoutSpacing::Normal)),
        ] {
            assert_eq!(pos.len(), nodes.len(), "{name} missing nodes");
            no_overlap(&pos, &nodes);
            let mut x0 = f32::MAX;
            let mut y0 = f32::MAX;
            let mut x1 = f32::MIN;
            let mut y1 = f32::MIN;
            for (id, w, h) in &nodes {
                let (x, y) = pos[id];
                x0 = x0.min(x - w / 2.0);
                y0 = y0.min(y - h / 2.0);
                x1 = x1.max(x + w / 2.0);
                y1 = y1.max(y + h / 2.0);
            }
            let aspect = ((x1 - x0).max(1.0) / (y1 - y0).max(1.0)).max((y1 - y0).max(1.0) / (x1 - x0).max(1.0));
            assert!(aspect < 12.0, "{name} aspect ratio too extreme: {aspect:.1}");
        }
    }

    #[test]
    fn spread_expands_unpinned_and_preserves_pins() {
        let a = new_id();
        let b = new_id();
        let c = new_id();
        let mut l = Layout::default();
        let saved: HashMap<Id, (f32, f32, bool)> = [
            (a, (-100.0, 0.0, false)),
            (b, (100.0, 0.0, false)),
            (c, (500.0, 500.0, true)),
        ]
        .into_iter()
        .collect();
        l.sync_with(&[(a, 80.0, 32.0), (b, 80.0, 32.0), (c, 80.0, 32.0)], &[(a, b)], &saved);
        l.spread(1.5, None);
        assert!((l.position(a).unwrap().0 - -150.0).abs() < 1e-3);
        assert!((l.position(b).unwrap().0 - 150.0).abs() < 1e-3);
        assert_eq!(l.position(c), Some((500.0, 500.0)));
    }

    #[test]
    fn pinned_nodes_stay_put() {
        let a = new_id();
        let b = new_id();
        let mut l = Layout::default();
        let saved: HashMap<Id, (f32, f32, bool)> = [(a, (500.0, 500.0, true))].into_iter().collect();
        l.sync_with(&[(a, 80.0, 30.0), (b, 80.0, 30.0)], &[(a, b)], &saved);
        l.settle(200);
        assert_eq!(l.position(a), Some((500.0, 500.0)));
        let fixed: HashMap<Id, (f32, f32)> = [(a, (0.0, 0.0)), (b, (10.0, 10.0))].into_iter().collect();
        l.apply(&fixed);
        assert_eq!(l.position(a), Some((500.0, 500.0)));
        assert_eq!(l.position(b), Some((10.0, 10.0)));
    }

    #[test]
    fn hierarchical_respects_direction_authority_spacing_and_unlocked_drag() {
        let root = new_id();
        let mid = new_id();
        let leaf = new_id();
        let side_source = new_id();
        let nodes = vec![(root, 120.0, 32.0), (mid, 120.0, 32.0), (leaf, 120.0, 32.0), (side_source, 120.0, 32.0)];
        // root -> mid -> leaf AND shortcut root -> leaf; plus 1-link source side_source -> leaf
        let edges = vec![(root, mid), (mid, leaf), (root, leaf), (side_source, leaf)];

        // Top-down: every directed edge flows strictly downward (y(parent) < y(child)).
        let td_compact = hierarchical_layout_spaced(&nodes, &edges, (0.0, 0.0), false, LayoutSpacing::Compact);
        let td_wide = hierarchical_layout_spaced(&nodes, &edges, (0.0, 0.0), false, LayoutSpacing::Wide);
        assert!(td_compact[&root].1 < td_compact[&mid].1);
        assert!(td_compact[&mid].1 < td_compact[&leaf].1);
        assert!(td_compact[&side_source].1 < td_compact[&leaf].1);
        // Tightened 1-link source sits right above `leaf` (same level as `mid`), NOT crowding `root` at Level 0.
        assert!((td_compact[&side_source].1 - td_compact[&mid].1).abs() < 1e-2);
        // Wide spacing genuinely increases vertical depth span vs Compact.
        let span_compact = td_compact[&leaf].1 - td_compact[&root].1;
        let span_wide = td_wide[&leaf].1 - td_wide[&root].1;
        assert!(span_wide > span_compact * 1.5, "Wide ({span_wide}) must exceed Compact ({span_compact})");

        // Left-to-right: every directed edge flows strictly rightward (x(parent) < x(child)).
        let lr = hierarchical_lr_layout(&nodes, &edges, (0.0, 0.0), LayoutSpacing::Normal);
        assert!(lr[&root].0 < lr[&mid].0);
        assert!(lr[&mid].0 < lr[&leaf].0);
        assert!(lr[&side_source].0 < lr[&leaf].0);

        // Interactive drag (`set_position_locked`) locks against force drift WITHOUT permanently pinning!
        let mut l = Layout::default();
        l.sync(&nodes, &edges);
        l.set_position_locked(root, 999.0, 888.0);
        assert!(!l.node(root).unwrap().pinned);
        assert!(l.node(root).unwrap().locked);
        l.apply(&lr);
        assert!((l.position(root).unwrap().0 - lr[&root].0).abs() < 1e-3);
    }
}
