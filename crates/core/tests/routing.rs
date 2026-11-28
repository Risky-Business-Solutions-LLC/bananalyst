//! Planned link paths for hierarchical layouts: no path crosses an item,
//! trunks appear from four children up, ports never coincide, and paths run
//! from `from` to `to`.

use std::collections::{HashMap, HashSet};

use bananalyst_core::graph::{hierarchical_layout_spaced, LayoutSpacing};
use bananalyst_core::model::{new_id, Id};
use bananalyst_core::route::{looks_layered, route, Orientation, RNode, Route, TRUNK_MIN};

const W: f32 = 150.0;
const H: f32 = 30.0;

struct Fixture {
    nodes: Vec<RNode>,
    edges: Vec<(Id, Id)>,
}

fn layout(ids: &[Id], edges: &[(Id, Id)], lr: bool) -> Fixture {
    let sized: Vec<(Id, f32, f32)> = ids.iter().map(|i| (*i, W, H)).collect();
    let pos = hierarchical_layout_spaced(&sized, edges, (0.0, 0.0), lr, LayoutSpacing::Normal);
    let nodes = ids.iter().map(|i| RNode { id: *i, x: pos[i].0, y: pos[i].1, w: W, h: H }).collect();
    Fixture { nodes, edges: edges.to_vec() }
}

fn ids(n: usize) -> Vec<Id> {
    (0..n).map(|_| new_id()).collect()
}

fn routes(f: &Fixture, o: Orientation) -> Vec<Route> {
    route(&f.nodes, &f.edges, o, true, TRUNK_MIN).into_iter().map(|r| r.expect("every link gets a path")).collect()
}

/// Points every few units along every piece of the path, straight ones included.
fn samples(r: &Route) -> Vec<(f32, f32)> {
    let mut v = Vec::new();
    for s in &r.segs {
        for i in 0..=48 {
            v.push(s.at(i as f32 / 48.0));
        }
    }
    v
}

/// No sampled point of any path lies inside any item (allowing for the
/// endpoints, which sit on their items' edges).
fn assert_no_crossings(f: &Fixture, rs: &[Route], what: &str) {
    for (k, r) in rs.iter().enumerate() {
        for (x, y) in samples(r) {
            for n in &f.nodes {
                let inside = (x - n.x).abs() < n.w / 2.0 - 1.5 && (y - n.y).abs() < n.h / 2.0 - 1.5;
                assert!(!inside, "{what}: link {k} passes through an item at ({x:.0}, {y:.0})");
            }
        }
    }
}

fn on_edge(n: &RNode, p: (f32, f32)) -> bool {
    let (dx, dy) = ((p.0 - n.x).abs(), (p.1 - n.y).abs());
    dx <= n.w / 2.0 + 0.5 && dy <= n.h / 2.0 + 0.5 && ((n.h / 2.0 - dy).abs() < 0.6 || (n.w / 2.0 - dx).abs() < 0.6)
}

fn assert_ends(f: &Fixture, rs: &[Route]) {
    let by_id: HashMap<Id, &RNode> = f.nodes.iter().map(|n| (n.id, n)).collect();
    for (k, (a, b)) in f.edges.iter().enumerate() {
        let pts = rs[k].flatten(4);
        assert!(on_edge(by_id[a], pts[0]), "link {k} does not start on its `from` item");
        assert!(on_edge(by_id[b], *pts.last().unwrap()), "link {k} does not end on its `to` item");
    }
}

#[test]
fn a_wide_fan_wraps_into_sub_rows_without_crossings() {
    // One hub, 25 results: the layout wraps them into sub-rows of 10.
    let v = ids(26);
    let edges: Vec<(Id, Id)> = v[1..].iter().map(|c| (v[0], *c)).collect();
    let f = layout(&v, &edges, false);
    let rs = routes(&f, Orientation::TopDown);
    assert_no_crossings(&f, &rs, "fan");
    assert_ends(&f, &rs);
    // Every sub-row has at least four children, so every link is in a trunk,
    // one trunk per sub-row.
    let groups: HashSet<usize> = rs.iter().map(|r| r.trunk.expect("trunk").group).collect();
    assert!(groups.len() >= 3, "one trunk per sub-row, got {}", groups.len());
}

#[test]
fn trunks_start_at_four_children() {
    for (n, want_trunk) in [(3usize, false), (TRUNK_MIN, true)] {
        let v = ids(n + 1);
        let edges: Vec<(Id, Id)> = v[1..].iter().map(|c| (v[0], *c)).collect();
        let f = layout(&v, &edges, false);
        let rs = routes(&f, Orientation::TopDown);
        assert_eq!(rs.iter().all(|r| r.trunk.is_some()), want_trunk, "{n} children");
        assert_no_crossings(&f, &rs, "small fan");
        if !want_trunk {
            // Without a trunk, each link leaves from its own port.
            let starts: Vec<f32> = rs.iter().map(|r| r.flatten(2)[0].0).collect();
            for i in 0..starts.len() {
                for j in i + 1..starts.len() {
                    assert!((starts[i] - starts[j]).abs() > 1.0, "ports {i} and {j} coincide");
                }
            }
        }
    }
}

#[test]
fn fan_in_to_a_hub_draws_one_arrowhead() {
    // Subdomains link child → parent, so the hub sits below its eight "parents".
    let v = ids(9);
    let edges: Vec<(Id, Id)> = v[1..].iter().map(|c| (*c, v[0])).collect();
    let f = layout(&v, &edges, false);
    let rs = routes(&f, Orientation::TopDown);
    assert_no_crossings(&f, &rs, "fan-in");
    assert_ends(&f, &rs);
    let firsts = rs.iter().filter(|r| r.trunk.map(|t| t.shared_end_is_to && t.first_at_shared_end).unwrap_or(false)).count();
    assert_eq!(firsts, 1, "exactly one arrowhead where all eight arrive");
}

/// Hand-placed rows (the layout gives every item its shallowest row, so it
/// never makes a link skip one by itself; dragging items does):
/// row 0: x, a · row 1: five b's packed tight · row 2: c.
fn skip_fixture() -> (Fixture, Id, Id) {
    let v = ids(8);
    let (x, a, c) = (v[0], v[1], v[2]);
    let mut nodes = vec![RNode { id: x, x: 40.0, y: 0.0, w: W, h: H }, RNode { id: a, x: -400.0, y: 0.0, w: W, h: H }, RNode { id: c, x: 60.0, y: 220.0, w: W, h: H }];
    let mut edges = Vec::new();
    for (i, b) in v[3..].iter().enumerate() {
        nodes.push(RNode { id: *b, x: -310.0 + 155.0 * i as f32, y: 110.0, w: W, h: H });
        edges.push((a, *b));
    }
    edges.push((v[3], c));
    edges.push((x, c));
    (Fixture { nodes, edges }, x, c)
}

#[test]
fn links_that_skip_a_row_pass_between_its_items() {
    let (f, _, _) = skip_fixture();
    let rs = routes(&f, Orientation::TopDown);
    assert_no_crossings(&f, &rs, "row skip");
    assert_ends(&f, &rs);
}

#[test]
fn left_to_right_layouts_route_the_same_way() {
    let v = ids(14);
    let mut edges: Vec<(Id, Id)> = v[1..10].iter().map(|c| (v[0], *c)).collect();
    edges.push((v[1], v[10]));
    edges.push((v[11], v[10]));
    edges.push((v[12], v[13]));
    edges.push((v[13], v[12]));
    let f = layout(&v, &edges, true);
    let rs = routes(&f, Orientation::LeftRight);
    assert_no_crossings(&f, &rs, "left-to-right");
    assert_ends(&f, &rs);
}

#[test]
fn moved_items_still_get_safe_paths() {
    // An item dragged out of its row becomes its own row; nothing breaks.
    let v = ids(7);
    let edges: Vec<(Id, Id)> = v[1..].iter().map(|c| (v[0], *c)).collect();
    let mut f = layout(&v, &edges, false);
    f.nodes[3].y += 47.0;
    f.nodes[3].x += 31.0;
    let rs = routes(&f, Orientation::TopDown);
    assert_no_crossings(&f, &rs, "moved item");
    assert_ends(&f, &rs);
}

#[test]
fn control_straight_lines_in_a_wide_fan_do_cross_items() {
    // Proves `assert_no_crossings` can fail: centre-to-centre straight lines to
    // the second and third sub-rows go through the first.
    let v = ids(26);
    let edges: Vec<(Id, Id)> = v[1..].iter().map(|c| (v[0], *c)).collect();
    let f = layout(&v, &edges, false);
    let by_id: HashMap<Id, &RNode> = f.nodes.iter().map(|n| (n.id, n)).collect();
    let straight: Vec<Route> = edges
        .iter()
        .map(|(a, b)| Route { segs: vec![bananalyst_core::route::Seg::Line((by_id[a].x, by_id[a].y + H / 2.0), (by_id[b].x, by_id[b].y - H / 2.0))], label_at: (0.0, 0.0), trunk: None })
        .collect();
    let crossed = std::panic::catch_unwind(|| assert_no_crossings(&f, &straight, "straight")).is_err();
    assert!(crossed, "straight lines should have been caught crossing items");
}

#[test]
fn control_the_row_skip_really_crosses_a_row() {
    let (f, x, c) = skip_fixture();
    // A straight line from x to c would hit a b; the planned path does not.
    let by_id: HashMap<Id, &RNode> = f.nodes.iter().map(|n| (n.id, n)).collect();
    let straight = vec![Route { segs: vec![bananalyst_core::route::Seg::Line((by_id[&x].x, H / 2.0), (by_id[&c].x, 220.0 - H / 2.0))], label_at: (0.0, 0.0), trunk: None }];
    assert!(std::panic::catch_unwind(|| assert_no_crossings(&f, &straight, "straight")).is_err(), "the straight line must hit a b");
    let rs = routes(&f, Orientation::TopDown);
    assert!(rs.last().unwrap().segs.len() >= 3, "the skipping link goes through a gap in the b row");
}

#[test]
fn only_layouts_that_are_still_in_rows_count_as_layered() {
    let v = ids(26);
    let edges: Vec<(Id, Id)> = v[1..].iter().map(|c| (v[0], *c)).collect();
    let mut f = layout(&v, &edges, false);
    assert!(looks_layered(&f.nodes, Orientation::TopDown));
    // One dragged item does not change that.
    f.nodes[5].y += 37.0;
    assert!(looks_layered(&f.nodes, Orientation::TopDown));
    // A free-form scatter (like a force layout) is not layered.
    let scatter: Vec<RNode> = v.iter().enumerate().map(|(i, id)| RNode { id: *id, x: ((i * 97) % 600) as f32, y: ((i * 61) % 400) as f32 + (i as f32) * 0.7, w: W, h: H }).collect();
    assert!(!looks_layered(&scatter, Orientation::TopDown));
}

#[test]
fn routing_a_thousand_items_is_fast() {
    // 1,000 items in a hierarchy with 1,200 links: planned in well under a frame budget (release).
    let v = ids(1000);
    let mut edges: Vec<(Id, Id)> = (1..1000).map(|i| (v[(i - 1) / 8], v[i])).collect();
    for i in 0..201 {
        edges.push((v[i * 3 % 1000], v[(i * 7 + 500) % 1000]));
    }
    let f = layout(&v, &edges, false);
    let t = std::time::Instant::now();
    let rs = route(&f.nodes, &f.edges, Orientation::TopDown, true, TRUNK_MIN);
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    println!("routed {} links in {ms:.1} ms", rs.len());
    assert!(rs.iter().filter(|r| r.is_some()).count() >= 1190);
    assert!(ms < 500.0, "routing took {ms:.1} ms");
}
