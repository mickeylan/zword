// theme-lint: 0
//! A layered layout of one control-flow graph, computed once per graph.
//!
//! - Back edges are found by a depth-first walk from the entry (then from
//!   any block it does not reach), so every remaining edge runs forward.
//! - Ranks are longest paths over the forward edges: a forward edge always
//!   points down.
//! - Forward edges longer than one rank pass through edge points (dummy
//!   nodes) so they run between the cards, never through them.
//! - Barycentre sweeps reduce crossings; an order-preserving least-squares
//!   pass centres cards over their predecessors and successors.
//! - Back edges are routed up on the left of the ranks they span, each in
//!   its own lane, loops nested inside out.
//!
//! Everything here is in layout units: points at zoom 1 for the code
//! font in use ([`Metrics`]). The layout is inferred structure; the block
//! addresses and instructions it places come from the saved graph.

use std::collections::HashMap;

use egui::{Pos2, Rect, pos2, vec2};

use crate::mcp::inspection::{GraphBlock, GraphDocument};
use crate::theme::tokens;

/// Text metrics of the code font at zoom 1.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Metrics {
    /// The advance of one monospace character.
    pub char_w: f32,
    /// The height of one code row.
    pub line_h: f32,
}

impl Metrics {
    /// Horizontal padding inside a card.
    pub fn pad(&self) -> f32 {
        tokens::S4
    }

    /// The height of a card's title band.
    pub fn header_h(&self) -> f32 {
        self.line_h + tokens::S2
    }

    fn rank_gap(&self) -> f32 {
        (self.line_h * 2.5).max(tokens::S6 * 2.0)
    }
}

/// The longest text row a card shows before it is cut with "…".
pub const MAX_ROW_CHARS: usize = 72;
/// The narrowest card, in characters.
const MIN_ROW_CHARS: usize = 22;
/// Space between neighbouring cards in a rank.
const CARD_GAP: f32 = tokens::S6 * 2.0;
/// Space between neighbouring edge points (and an edge point and a card).
const EDGE_GAP: f32 = tokens::S4;
/// Space between back-edge lanes.
const LANE_GAP: f32 = tokens::S3;
/// Lanes beyond this share the outermost one.
const MAX_LANES: usize = 16;
/// Edge points allowed in one layout; longer edges past this are drawn
/// without them.
const MAX_EDGE_POINTS: usize = 200_000;
const SWEEPS: usize = 4;

/// What a successor is to its block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeRole {
    /// The false side of a conditional branch: the next instruction.
    FallThrough,
    /// The true side of a conditional branch.
    Taken,
    /// The only successor, or one case of a switch.
    Unconditional,
}

#[derive(Clone, Debug)]
pub struct Edge {
    pub from: usize,
    pub to: usize,
    pub role: EdgeRole,
    /// The edge closes a loop (its target is on the depth-first path).
    pub back: bool,
    /// Orthogonal path, ending at the top of the target card.
    pub points: Vec<Pos2>,
    pub bounds: Rect,
}

/// The layout of one graph: a card per block, in the order of
/// `GraphDocument::blocks`, and the routed edges.
#[derive(Debug)]
pub struct Layout {
    pub cards: Vec<Rect>,
    pub ranks: Vec<usize>,
    pub edges: Vec<Edge>,
    pub by_address: HashMap<u64, usize>,
    pub bounds: Rect,
    /// Links to blocks that are not in the saved graph.
    pub outside: usize,
    /// Distinct successors per block (outside ones included).
    pub successor_counts: Vec<usize>,
    /// Hex digits of the address column.
    pub addr_digits: usize,
    pub metrics: Metrics,
}

impl Layout {
    /// The block whose card contains `point`, and the row under it: `None`
    /// for the title band, `Some(i)` for instruction `i`.
    pub fn hit(&self, point: Pos2, graph: &GraphDocument) -> Option<(usize, Option<usize>)> {
        let index = self.cards.iter().position(|card| card.contains(point))?;
        Some((index, self.row_at(index, point.y, &graph.blocks[index])))
    }

    /// The row of card `index` at height `y`.
    pub fn row_at(&self, index: usize, y: f32, block: &GraphBlock) -> Option<usize> {
        let body = self.cards[index].top() + self.metrics.header_h();
        if y < body {
            return None;
        }
        let row = ((y - body) / self.metrics.line_h) as usize;
        (row < block.instructions.len()).then_some(row)
    }

    /// The rectangle of instruction row `row` in card `index`.
    pub fn row_rect(&self, index: usize, row: usize) -> Rect {
        let card = self.cards[index];
        let top = card.top() + self.metrics.header_h() + row as f32 * self.metrics.line_h;
        Rect::from_min_size(
            pos2(card.left(), top),
            vec2(card.width(), self.metrics.line_h),
        )
    }

    /// Where `address` is drawn: its block and, for an instruction, its row.
    pub fn locate(&self, graph: &GraphDocument, address: u64) -> Option<(usize, Option<usize>)> {
        if let Some(&index) = self.by_address.get(&address) {
            return Some((index, None));
        }
        graph.blocks.iter().enumerate().find_map(|(index, block)| {
            block
                .instructions
                .iter()
                .position(|instruction| instruction.address == address)
                .map(|row| (index, Some(row)))
        })
    }
}

/// The row text of one instruction: zero-padded address and text.
pub fn row_chars(block: &GraphBlock, digits: usize) -> usize {
    block
        .instructions
        .iter()
        .map(|instruction| digits + 2 + instruction.text.chars().count())
        .max()
        .unwrap_or(0)
}

/// The note a block with more than two successors carries.
pub fn switch_note(targets: usize) -> String {
    format!(
        "switch: {} (inferred)",
        crate::theme::text::counted(targets, "target", "targets")
    )
}

/// The role of each distinct successor of `block`, in order.
pub fn successor_roles(block: &GraphBlock) -> Vec<(u64, EdgeRole)> {
    let mut distinct = Vec::with_capacity(block.successors.len());
    for &address in &block.successors {
        if !distinct.contains(&address) {
            distinct.push(address);
        }
    }
    match distinct.len() {
        2 => {
            let next = block
                .instructions
                .last()
                .filter(|last| last.size > 0)
                .map(|last| last.address.wrapping_add(last.size));
            // The engine lists a conditional branch as [target, next].
            let fall = match next {
                Some(next) if distinct[0] == next => 0,
                _ => 1,
            };
            distinct
                .into_iter()
                .enumerate()
                .map(|(index, address)| {
                    let role = if index == fall {
                        EdgeRole::FallThrough
                    } else {
                        EdgeRole::Taken
                    };
                    (address, role)
                })
                .collect()
        }
        _ => distinct
            .into_iter()
            .map(|address| (address, EdgeRole::Unconditional))
            .collect(),
    }
}

/// Lay out `graph` with `metrics`.
pub fn build(graph: &GraphDocument, metrics: Metrics) -> Layout {
    let blocks = &graph.blocks;
    let n = blocks.len();
    let by_address: HashMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.address, index))
        .collect();
    let max_address = blocks
        .iter()
        .flat_map(|block| block.instructions.last().map(|last| last.address))
        .chain(blocks.iter().map(|block| block.address))
        .max()
        .unwrap_or(0);
    let addr_digits = crate::theme::text::addr_width(max_address);

    // Successors and their roles.
    let mut outside = 0;
    let mut successor_counts = Vec::with_capacity(n);
    let mut out: Vec<Vec<(usize, EdgeRole)>> = Vec::with_capacity(n);
    for block in blocks {
        let roles = successor_roles(block);
        successor_counts.push(roles.len());
        let mut inside = Vec::with_capacity(roles.len());
        for (address, role) in roles {
            match by_address.get(&address) {
                Some(&target) => inside.push((target, role)),
                None => outside += 1,
            }
        }
        out.push(inside);
    }

    // Back edges and a depth-first order.
    let (back, preorder) = depth_first(n, &out, by_address.get(&graph.entry).copied());

    // Longest-path ranks over the forward edges.
    let ranks = longest_path_ranks(n, &out, &back, &preorder);

    // Card sizes.
    let sizes: Vec<_> = blocks
        .iter()
        .enumerate()
        .map(|(index, block)| card_size(block, successor_counts[index], addr_digits, metrics))
        .collect();

    // Nodes: the cards, then edge points for forward edges over many ranks.
    let rank_count = ranks.iter().copied().max().map_or(0, |max| max + 1);
    let mut node_rank = ranks.clone();
    let mut node_width: Vec<f32> = sizes.iter().map(|size| size.x).collect();
    let mut node_key: Vec<usize> = preorder.clone();
    let mut down: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut up: Vec<Vec<usize>> = vec![Vec::new(); n];
    // Per edge: the chain of nodes it passes, from source to target.
    let mut chains: Vec<Vec<usize>> = Vec::new();
    let mut edges_meta = Vec::new();
    let mut points_left = MAX_EDGE_POINTS;
    for (from, targets) in out.iter().enumerate() {
        for (slot, &(to, role)) in targets.iter().enumerate() {
            let is_back = back[from][slot];
            edges_meta.push((from, to, role, is_back));
            if is_back {
                chains.push(vec![from, to]);
                continue;
            }
            let span = ranks[to] - ranks[from];
            let mut chain = vec![from];
            if span > 1 && span - 1 <= points_left {
                points_left -= span - 1;
                let mut previous = from;
                for rank in ranks[from] + 1..ranks[to] {
                    let node = node_rank.len();
                    node_rank.push(rank);
                    node_width.push(0.0);
                    node_key.push(preorder[from]);
                    down.push(Vec::new());
                    up.push(Vec::new());
                    down[previous].push(node);
                    up[node].push(previous);
                    chain.push(node);
                    previous = node;
                }
                down[previous].push(to);
                up[to].push(previous);
            } else if span == 1 {
                down[from].push(to);
                up[to].push(from);
            }
            chain.push(to);
            chains.push(chain);
        }
    }
    let nodes = node_rank.len();

    // Order within ranks.
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); rank_count];
    for node in 0..nodes {
        layers[node_rank[node]].push(node);
    }
    for layer in &mut layers {
        layer.sort_by_key(|&node| (node_key[node], node));
    }
    let mut position = vec![0usize; nodes];
    let renumber = |layer: &[usize], position: &mut [usize]| {
        for (index, &node) in layer.iter().enumerate() {
            position[node] = index;
        }
    };
    for layer in &layers {
        renumber(layer, &mut position);
    }
    for _ in 0..SWEEPS {
        for layer in layers.iter_mut().skip(1) {
            reorder(layer, &up, &mut position);
        }
        for layer in layers.iter_mut().rev().skip(1) {
            reorder(layer, &down, &mut position);
        }
    }

    // Horizontal placement: centred over predecessors, then successors.
    let gap = |a: usize, b: usize| {
        if node_width[a] == 0.0 && node_width[b] == 0.0 {
            EDGE_GAP
        } else if node_width[a] == 0.0 || node_width[b] == 0.0 {
            CARD_GAP / 2.0
        } else {
            CARD_GAP
        }
    };
    let mut left = vec![0.0f32; nodes];
    for layer in &layers {
        let mut x = 0.0;
        for (index, &node) in layer.iter().enumerate() {
            if index > 0 {
                x += gap(layer[index - 1], node);
            }
            left[node] = x;
            x += node_width[node];
        }
    }
    let passes: [(bool, f32); 3] = [(true, 1.0), (false, 0.5), (true, 0.5)];
    for (downward, pull) in passes {
        let order: Vec<usize> = if downward {
            (1..rank_count).collect()
        } else {
            (0..rank_count.saturating_sub(1)).rev().collect()
        };
        for rank in order {
            let layer = &layers[rank];
            let neighbours = if downward { &up } else { &down };
            let mut targets = Vec::with_capacity(layer.len());
            let mut weights = Vec::with_capacity(layer.len());
            let mut separations = Vec::with_capacity(layer.len());
            for (index, &node) in layer.iter().enumerate() {
                let current = left[node] + node_width[node] / 2.0;
                let linked = &neighbours[node];
                let centre = if linked.is_empty() {
                    weights.push(0.05);
                    current
                } else {
                    weights.push(1.0);
                    let mean = linked
                        .iter()
                        .map(|&other| left[other] + node_width[other] / 2.0)
                        .sum::<f32>()
                        / linked.len() as f32;
                    current + (mean - current) * pull
                };
                targets.push(centre - node_width[node] / 2.0);
                if index + 1 < layer.len() {
                    separations.push(node_width[node] + gap(node, layer[index + 1]));
                }
            }
            let placed = place_in_order(&targets, &weights, &separations);
            for (&node, x) in layer.iter().zip(placed) {
                left[node] = x;
            }
        }
    }

    // Vertical placement: cards in a rank share their top edge.
    let mut rank_h = vec![0.0f32; rank_count];
    for index in 0..n {
        rank_h[ranks[index]] = rank_h[ranks[index]].max(sizes[index].y);
    }
    let rank_gap = metrics.rank_gap();
    let mut rank_y = vec![0.0f32; rank_count];
    for rank in 1..rank_count {
        rank_y[rank] = rank_y[rank - 1] + rank_h[rank - 1] + rank_gap;
    }
    let min_left = left.iter().copied().fold(f32::INFINITY, f32::min);
    let shift = if min_left.is_finite() { -min_left } else { 0.0 };
    for x in &mut left {
        *x += shift;
    }
    let cards: Vec<Rect> = (0..n)
        .map(|index| Rect::from_min_size(pos2(left[index], rank_y[ranks[index]]), sizes[index]))
        .collect();
    let mut bounds = cards
        .iter()
        .fold(Rect::NOTHING, |bounds, card| bounds.union(*card));

    // Edge routing.
    let rank_bottom = |rank: usize| rank_y[rank] + rank_h[rank];
    let centre_x = |node: usize| left[node] + node_width[node] / 2.0;
    // The bend in the gap under a rank: four levels, by the source's place.
    let bend = |rank: usize, source: usize| {
        let level = (position[source] % 4) as f32 / 3.0;
        rank_bottom(rank) + rank_gap * (0.3 + 0.4 * level)
    };
    // Port order: outgoing by where the edge heads, incoming by where it
    // comes from; back edges at the left.
    let mut out_ports: Vec<Vec<(f32, usize)>> = vec![Vec::new(); n];
    let mut in_ports: Vec<Vec<(f32, usize)>> = vec![Vec::new(); n];
    for (edge, chain) in chains.iter().enumerate() {
        let (from, to, _, is_back) = edges_meta[edge];
        let (heading, origin) = if is_back {
            (f32::NEG_INFINITY, f32::NEG_INFINITY)
        } else {
            (centre_x(chain[1]), centre_x(chain[chain.len() - 2]))
        };
        out_ports[from].push((heading, edge));
        in_ports[to].push((origin, edge));
    }
    let mut start_x = vec![0.0f32; chains.len()];
    let mut end_x = vec![0.0f32; chains.len()];
    for index in 0..n {
        let card = cards[index];
        for (ports, xs) in [
            (&mut out_ports[index], &mut start_x),
            (&mut in_ports[index], &mut end_x),
        ] {
            ports.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            let count = ports.len() as f32;
            for (slot, &(_, edge)) in ports.iter().enumerate() {
                xs[edge] = card.left() + card.width() * (slot as f32 + 1.0) / (count + 1.0);
            }
        }
    }
    // A lone edge between cards that overlap runs straight down.
    for (edge, chain) in chains.iter().enumerate() {
        let (from, to, _, is_back) = edges_meta[edge];
        if is_back || chain.len() != 2 {
            continue;
        }
        let (source, target) = (cards[from], cards[to]);
        let inside =
            |card: Rect, x: f32| x >= card.left() + EDGE_GAP && x <= card.right() - EDGE_GAP;
        if out_ports[from].len() == 1 && inside(source, end_x[edge]) {
            start_x[edge] = end_x[edge];
        } else if in_ports[to].len() == 1 && inside(target, start_x[edge]) {
            end_x[edge] = start_x[edge];
        }
    }
    let lanes = back_lanes(&edges_meta, &ranks, rank_count, &layers, &left);
    let mut edges = Vec::with_capacity(chains.len());
    for (edge, chain) in chains.iter().enumerate() {
        let (from, to, role, is_back) = edges_meta[edge];
        let (sx, ex) = (start_x[edge], end_x[edge]);
        let mut points = vec![pos2(sx, cards[from].bottom())];
        if is_back {
            let (lane_x, lane) = lanes[edge];
            let below = rank_bottom(ranks[from]) + rank_gap * 0.15 + lane as f32 * tokens::S1;
            let above = rank_y[ranks[to]] - rank_gap * 0.15 - lane as f32 * tokens::S1;
            points.extend([
                pos2(sx, below),
                pos2(lane_x, below),
                pos2(lane_x, above),
                pos2(ex, above),
            ]);
        } else {
            // Down to the bend under each rank, across, and on down; edge
            // points run straight through their rank. (A long edge past the
            // edge-point budget has no points and bends once.)
            let mut x = sx;
            for pair in chain.windows(2) {
                let y = bend(node_rank[pair[0]], from);
                let next_x = if pair[1] == to { ex } else { centre_x(pair[1]) };
                points.extend([pos2(x, y), pos2(next_x, y)]);
                x = next_x;
            }
        }
        points.push(pos2(ex, cards[to].top()));
        simplify(&mut points);
        let edge_bounds = points.iter().fold(Rect::NOTHING, |rect, &point| {
            rect.union(Rect::from_min_max(point, point))
        });
        bounds = bounds.union(edge_bounds);
        edges.push(Edge {
            from,
            to,
            role,
            back: is_back,
            points,
            bounds: edge_bounds.expand(tokens::S2),
        });
    }
    if n == 0 {
        bounds = Rect::from_min_size(Pos2::ZERO, vec2(1.0, 1.0));
    }

    Layout {
        cards,
        ranks,
        edges,
        by_address,
        bounds,
        outside,
        successor_counts,
        addr_digits,
        metrics,
    }
}

/// Drop repeated points and the middle of three in a straight line.
fn simplify(points: &mut Vec<Pos2>) {
    points.dedup();
    let mut index = 1;
    while index + 1 < points.len() {
        let (a, b, c) = (points[index - 1], points[index], points[index + 1]);
        if (a.x == b.x && b.x == c.x) || (a.y == b.y && b.y == c.y) {
            points.remove(index);
        } else {
            index += 1;
        }
    }
}

fn card_size(block: &GraphBlock, successors: usize, digits: usize, metrics: Metrics) -> egui::Vec2 {
    let chars = row_chars(block, digits)
        .max(if successors > 2 {
            switch_note(successors).chars().count()
        } else {
            0
        })
        .clamp(MIN_ROW_CHARS, MAX_ROW_CHARS);
    let rows = block.instructions.len().max(1) + usize::from(successors > 2);
    vec2(
        chars as f32 * metrics.char_w + 2.0 * metrics.pad(),
        metrics.header_h() + rows as f32 * metrics.line_h + tokens::S2,
    )
}

/// Back edges (per block, per inside successor) and a depth-first
/// preorder, from `entry` first and then from every block not yet reached.
fn depth_first(
    n: usize,
    out: &[Vec<(usize, EdgeRole)>],
    entry: Option<usize>,
) -> (Vec<Vec<bool>>, Vec<usize>) {
    let mut back: Vec<Vec<bool>> = out
        .iter()
        .map(|targets| vec![false; targets.len()])
        .collect();
    // 0: unseen, 1: on the path, 2: done.
    let mut state = vec![0u8; n];
    let mut preorder = vec![usize::MAX; n];
    let mut counter = 0;
    let roots = entry.into_iter().chain(0..n);
    let mut stack: Vec<(usize, usize)> = Vec::new();
    for root in roots {
        if state[root] != 0 {
            continue;
        }
        state[root] = 1;
        preorder[root] = counter;
        counter += 1;
        stack.push((root, 0));
        while let Some(&mut (node, ref mut next)) = stack.last_mut() {
            if let Some(&(target, _)) = out[node].get(*next) {
                let slot = *next;
                *next += 1;
                match state[target] {
                    0 => {
                        state[target] = 1;
                        preorder[target] = counter;
                        counter += 1;
                        stack.push((target, 0));
                    }
                    1 => back[node][slot] = true,
                    _ => {}
                }
            } else {
                state[node] = 2;
                stack.pop();
            }
        }
    }
    (back, preorder)
}

/// Rank = the longest forward path from a source, so `rank(to) >
/// rank(from)` for every forward edge.
fn longest_path_ranks(
    n: usize,
    out: &[Vec<(usize, EdgeRole)>],
    back: &[Vec<bool>],
    preorder: &[usize],
) -> Vec<usize> {
    let mut indegree = vec![0usize; n];
    for (from, targets) in out.iter().enumerate() {
        for (slot, &(to, _)) in targets.iter().enumerate() {
            if !back[from][slot] {
                indegree[to] += 1;
            }
        }
    }
    let mut ready: Vec<usize> = (0..n).filter(|&node| indegree[node] == 0).collect();
    ready.sort_by_key(|&node| std::cmp::Reverse(preorder[node]));
    let mut rank = vec![0usize; n];
    while let Some(node) = ready.pop() {
        for (slot, &(to, _)) in out[node].iter().enumerate() {
            if back[node][slot] {
                continue;
            }
            rank[to] = rank[to].max(rank[node] + 1);
            indegree[to] -= 1;
            if indegree[to] == 0 {
                ready.push(to);
            }
        }
    }
    rank
}

/// One barycentre step: order `layer` by the mean position of each node's
/// neighbours in the adjacent rank (nodes without any keep their place).
fn reorder(layer: &mut [usize], neighbours: &[Vec<usize>], position: &mut [usize]) {
    let mut keyed: Vec<(f32, usize)> = layer
        .iter()
        .map(|&node| {
            let linked = &neighbours[node];
            let key = if linked.is_empty() {
                position[node] as f32
            } else {
                linked
                    .iter()
                    .map(|&other| position[other] as f32)
                    .sum::<f32>()
                    / linked.len() as f32
            };
            (key, node)
        })
        .collect();
    keyed.sort_by(|a, b| a.0.total_cmp(&b.0).then(position[a.1].cmp(&position[b.1])));
    for (index, (_, node)) in keyed.into_iter().enumerate() {
        layer[index] = node;
        position[node] = index;
    }
}

/// Left edges as close to `targets` as possible (weighted least squares)
/// while keeping the order and `separations[i]` between node `i` and
/// `i + 1`: isotonic regression by pooling adjacent violators.
pub fn place_in_order(targets: &[f32], weights: &[f32], separations: &[f32]) -> Vec<f32> {
    let mut offsets = Vec::with_capacity(targets.len());
    let mut offset = 0.0;
    for index in 0..targets.len() {
        offsets.push(offset);
        if let Some(separation) = separations.get(index) {
            offset += separation;
        }
    }
    // Pools of (weighted sum, weight, count).
    let mut pools: Vec<(f32, f32, usize)> = Vec::new();
    for index in 0..targets.len() {
        let y = targets[index] - offsets[index];
        pools.push((weights[index] * y, weights[index], 1));
        while pools.len() > 1 {
            let last = pools[pools.len() - 1];
            let previous = pools[pools.len() - 2];
            if previous.0 / previous.1 <= last.0 / last.1 {
                break;
            }
            pools.pop();
            let merged = pools.last_mut().unwrap();
            *merged = (merged.0 + last.0, merged.1 + last.1, merged.2 + last.2);
        }
    }
    let mut placed = Vec::with_capacity(targets.len());
    for (sum, weight, count) in pools {
        let y = sum / weight;
        for _ in 0..count {
            placed.push(y + offsets[placed.len()]);
        }
    }
    placed
}

/// For each edge: the x of its back-edge lane and the lane number (0 for
/// forward edges). Inner loops get inner lanes.
fn back_lanes(
    edges: &[(usize, usize, EdgeRole, bool)],
    ranks: &[usize],
    rank_count: usize,
    layers: &[Vec<usize>],
    left: &[f32],
) -> Vec<(f32, usize)> {
    let rank_left: Vec<f32> = (0..rank_count)
        .map(|rank| {
            layers[rank]
                .first()
                .map_or(f32::INFINITY, |&node| left[node])
        })
        .collect();
    let mut order: Vec<usize> = (0..edges.len()).filter(|&edge| edges[edge].3).collect();
    let span = |edge: usize| {
        let (from, to, _, _) = edges[edge];
        (ranks[to].min(ranks[from]), ranks[to].max(ranks[from]))
    };
    order.sort_by_key(|&edge| {
        let (top, bottom) = span(edge);
        (bottom - top, top, edge)
    });
    let mut lanes_used: Vec<Vec<(usize, usize)>> = Vec::new();
    let mut result = vec![(0.0, 0); edges.len()];
    for edge in order {
        let (top, bottom) = span(edge);
        let lane = (0..MAX_LANES)
            .find(|&lane| {
                lanes_used
                    .get(lane)
                    .is_none_or(|used| used.iter().all(|&(a, b)| bottom < a || top > b))
            })
            .unwrap_or(MAX_LANES - 1);
        if lanes_used.len() <= lane {
            lanes_used.resize(lane + 1, Vec::new());
        }
        lanes_used[lane].push((top, bottom));
        let edge_left = rank_left[top..=bottom]
            .iter()
            .copied()
            .fold(f32::INFINITY, f32::min);
        let edge_left = if edge_left.is_finite() {
            edge_left
        } else {
            0.0
        };
        result[edge] = (edge_left - LANE_GAP * (lane as f32 + 2.0), lane);
    }
    result
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::mcp::tools::{Instruction, Status};

    pub const METRICS: Metrics = Metrics {
        char_w: 7.8,
        line_h: 17.0,
    };

    /// A block at `address` with `count` 4-byte instructions.
    pub fn block(address: u64, count: usize, successors: &[u64]) -> GraphBlock {
        GraphBlock {
            address,
            instructions: (0..count as u64)
                .map(|index| Instruction {
                    address: address + index * 4,
                    size: 4,
                    text: format!("add x{index}, x{index}, #0x10"),
                    ..Default::default()
                })
                .collect(),
            successors: successors.to_vec(),
        }
    }

    pub fn document(entry: u64, blocks: Vec<GraphBlock>) -> GraphDocument {
        GraphDocument {
            entry,
            status: Status::Complete,
            total_blocks: blocks.len(),
            blocks,
            warnings: Vec::new(),
            read_error: None,
        }
    }

    /// A function of `count` blocks: chains, if/else diamonds, loops, a
    /// 300-way switch and early exits, like a large real one.
    pub fn synthetic(count: usize) -> GraphDocument {
        let address = |index: usize| 0x1_0000_0000 + index as u64 * 0x40;
        let mut blocks = Vec::with_capacity(count);
        for index in 0..count {
            let next = (index + 1 < count).then(|| address(index + 1));
            let mut successors = Vec::new();
            if index == 10 {
                successors.extend((11..311.min(count)).map(address));
            } else if (11..311).contains(&index) {
                successors.push(address(311.min(count - 1)));
            } else if index % 37 == 36 && index > 40 {
                successors.push(address(index - 20));
                successors.extend(next);
            } else if index % 5 == 0 {
                successors.push(address((index + 7).min(count - 1)));
                successors.extend(next);
            } else if index % 97 == 50 {
                // An early return.
            } else {
                successors.extend(next);
            }
            blocks.push(block(address(index), 3 + index % 9, &successors));
        }
        document(address(0), blocks)
    }

    fn forward_edges_point_down(graph: &GraphDocument, layout: &Layout) {
        for edge in layout.edges.iter().filter(|edge| !edge.back) {
            assert!(
                layout.cards[edge.to].top() > layout.cards[edge.from].bottom(),
                "forward edge {} -> {} points up",
                edge.from,
                edge.to
            );
            assert!(
                edge.points.windows(2).all(|pair| pair[1].y >= pair[0].y),
                "forward edge {} -> {} turns upward: {:?}",
                edge.from,
                edge.to,
                edge.points
            );
            assert_eq!(edge.points.last().unwrap().y, layout.cards[edge.to].top());
        }
        assert_eq!(layout.cards.len(), graph.blocks.len());
    }

    #[test]
    fn back_edges_close_loops_and_self_loops() {
        // 0 -> 1 -> 2 -> 1 (loop), 2 -> 3, 3 -> 3 (self loop), 3 -> 4.
        let graph = document(
            0x100,
            vec![
                block(0x100, 2, &[0x200]),
                block(0x200, 2, &[0x300]),
                block(0x300, 2, &[0x200, 0x400]),
                block(0x400, 2, &[0x400, 0x500]),
                block(0x500, 1, &[]),
            ],
        );
        let layout = build(&graph, METRICS);
        let back: Vec<(usize, usize)> = layout
            .edges
            .iter()
            .filter(|edge| edge.back)
            .map(|edge| (edge.from, edge.to))
            .collect();
        assert_eq!(back, [(2, 1), (3, 3)]);
        forward_edges_point_down(&graph, &layout);
        // Back edges run up on the left of the cards they span.
        for edge in layout.edges.iter().filter(|edge| edge.back) {
            let lane = edge
                .points
                .iter()
                .map(|point| point.x)
                .fold(f32::MAX, f32::min);
            let left = layout.cards[edge.to]
                .left()
                .min(layout.cards[edge.from].left());
            assert!(lane < left, "{:?}", edge.points);
        }
        assert_eq!(layout.ranks, [0, 1, 2, 3, 4]);
    }

    #[test]
    fn no_forward_edge_points_upward_in_a_large_function() {
        let graph = synthetic(700);
        let layout = build(&graph, METRICS);
        forward_edges_point_down(&graph, &layout);
        assert!(layout.edges.iter().any(|edge| edge.back));
    }

    #[test]
    fn cards_in_a_rank_never_overlap() {
        let graph = synthetic(400);
        let layout = build(&graph, METRICS);
        let mut by_rank: HashMap<usize, Vec<Rect>> = HashMap::new();
        for (index, card) in layout.cards.iter().enumerate() {
            by_rank.entry(layout.ranks[index]).or_default().push(*card);
        }
        for cards in by_rank.values_mut() {
            cards.sort_by(|a, b| a.left().total_cmp(&b.left()));
            for pair in cards.windows(2) {
                assert!(pair[1].left() >= pair[0].right() + CARD_GAP - 0.01);
            }
        }
    }

    #[test]
    fn roles_follow_the_fall_through_address() {
        // The last instruction is at 0x104 (size 4): next is 0x108.
        let conditional = block(0x100, 2, &[0x200, 0x108]);
        assert_eq!(
            successor_roles(&conditional),
            [(0x200, EdgeRole::Taken), (0x108, EdgeRole::FallThrough)]
        );
        let swapped = block(0x100, 2, &[0x108, 0x200]);
        assert_eq!(
            successor_roles(&swapped),
            [(0x108, EdgeRole::FallThrough), (0x200, EdgeRole::Taken)]
        );
        let jump = block(0x100, 2, &[0x200, 0x200]);
        assert_eq!(successor_roles(&jump), [(0x200, EdgeRole::Unconditional)]);
        let switch = block(0x100, 2, &[0x200, 0x300, 0x400]);
        assert!(
            successor_roles(&switch)
                .iter()
                .all(|(_, role)| *role == EdgeRole::Unconditional)
        );
    }

    #[test]
    fn every_instruction_has_a_row_and_switches_a_note() {
        let graph = document(
            0x100,
            vec![
                block(0x100, 40, &[0x1000, 0x2000, 0x3000]),
                block(0x1000, 1, &[]),
                block(0x2000, 1, &[]),
                block(0x3000, 1, &[]),
            ],
        );
        let layout = build(&graph, METRICS);
        let last = layout.row_rect(0, 39);
        // The switch note sits under the last instruction.
        assert!(last.bottom() + METRICS.line_h <= layout.cards[0].bottom());
        assert_eq!(layout.successor_counts[0], 3);
        assert_eq!(switch_note(3), "switch: 3 targets (inferred)");
        assert_eq!(switch_note(1), "switch: 1 target (inferred)");
        assert_eq!(layout.locate(&graph, 0x100 + 39 * 4), Some((0, Some(39))));
        assert_eq!(layout.locate(&graph, 0x1000), Some((1, None)));
    }

    #[test]
    fn placement_keeps_order_and_separation() {
        let placed = place_in_order(&[50.0, 0.0, 10.0], &[1.0, 1.0, 1.0], &[20.0, 20.0]);
        assert!(placed[1] - placed[0] >= 20.0 - 1e-3);
        assert!(placed[2] - placed[1] >= 20.0 - 1e-3);
        let free = place_in_order(&[0.0, 100.0], &[1.0, 1.0], &[20.0]);
        assert_eq!(free, [0.0, 100.0]);
    }

    #[test]
    fn a_function_of_1624_blocks_lays_out_quickly() {
        let graph = synthetic(1624);
        let started = std::time::Instant::now();
        let layout = build(&graph, METRICS);
        let elapsed = started.elapsed();
        assert_eq!(layout.cards.len(), 1624);
        forward_edges_point_down(&graph, &layout);
        // The budget is for release builds; debug builds get more room.
        let budget = if cfg!(debug_assertions) { 1000 } else { 50 };
        assert!(
            elapsed.as_millis() < budget,
            "layout took {elapsed:?} (budget {budget} ms)"
        );
    }
}
