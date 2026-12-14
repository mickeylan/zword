// theme-lint: 0
//! Autoscroll while a drag in a code view is past its top or bottom edge,
//! so a selection can grow past what the view shows (the tab's selection
//! takes the first or last row under the edge each frame).

use egui::{Pos2, Rect, Ui};

/// Points scrolled per second for each point the pointer is past the edge.
const RATE: f32 = 10.0;
/// The slowest and fastest scroll, in points per second.
const SLOWEST: f32 = 120.0;
const FASTEST: f32 = 4000.0;
/// The longest frame step counted (a stalled frame does not jump).
const MAX_STEP: f32 = 0.1;

/// Points per second for a pointer `past` points beyond the edge.
pub fn speed(past: f32) -> f32 {
    (past * RATE).clamp(SLOWEST, FASTEST)
}

/// The vertical offset for this frame of a drag that started in `rows`
/// (the view's rows, without its scroll bar) and is now at `pointer`:
/// `None` while it is inside the rows' height. `dt` is the frame step.
pub fn step(rows: Rect, origin: Pos2, pointer: Pos2, offset: f32, dt: f32) -> Option<f32> {
    if !rows.contains(origin) {
        return None;
    }
    let past = if pointer.y < rows.top() {
        pointer.y - rows.top()
    } else if pointer.y > rows.bottom() {
        pointer.y - rows.bottom()
    } else {
        return None;
    };
    let dt = dt.clamp(0.0, MAX_STEP);
    Some((offset + past.signum() * speed(past.abs()) * dt).max(0.0))
}

/// The vertical offset a drag past the edge of the scroll area about to
/// be shown in `ui` (the rest of `ui`) asks for this frame, given its
/// current `offset`. Keeps frames coming while it scrolls.
pub fn drag_offset(ui: &Ui, offset: f32) -> Option<f32> {
    let area = ui.available_rect_before_wrap();
    // The scroll bar is not a row: a drag on it scrolls by itself.
    let bar = ui.spacing().scroll.allocated_width();
    let rows = Rect::from_min_max(area.min, Pos2::new(area.right() - bar, area.bottom()));
    let ctx = ui.ctx();
    let (down, origin, pointer, dt) = ctx.input(|input| {
        (
            input.pointer.primary_down(),
            input.pointer.press_origin(),
            input.pointer.latest_pos(),
            input.stable_dt,
        )
    });
    if !down {
        return None;
    }
    let origin = origin?;
    // A press in a menu or window over the view is not a drag in it.
    if ctx
        .layer_id_at(origin)
        .is_some_and(|layer| layer.order != egui::Order::Background)
    {
        return None;
    }
    let next = step(rows, origin, pointer?, offset, dt)?;
    ctx.request_repaint();
    Some(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{pos2, vec2};

    #[test]
    fn a_drag_past_an_edge_scrolls_that_way_faster_further_out() {
        let rows = Rect::from_min_size(pos2(0.0, 100.0), vec2(400.0, 300.0));
        let inside = pos2(50.0, 200.0);
        // Inside the rows: nothing.
        assert_eq!(step(rows, inside, pos2(50.0, 300.0), 50.0, 0.016), None);
        // Below: down; further below, faster.
        let near = step(rows, inside, pos2(50.0, 410.0), 50.0, 0.1).unwrap();
        let far = step(rows, inside, pos2(50.0, 600.0), 50.0, 0.1).unwrap();
        assert!(near > 50.0 && far > near, "{near} {far}");
        // Above: up, never past the top.
        let up = step(rows, inside, pos2(50.0, 80.0), 50.0, 0.1).unwrap();
        assert!(up < 50.0, "{up}");
        assert_eq!(step(rows, inside, pos2(50.0, -900.0), 50.0, 0.1), Some(0.0));
        // A drag that started elsewhere (the header, another pane).
        assert_eq!(
            step(rows, pos2(50.0, 90.0), pos2(50.0, 600.0), 0.0, 0.1),
            None
        );
        // A stalled frame does not jump.
        let stalled = step(rows, inside, pos2(50.0, 600.0), 0.0, 5.0).unwrap();
        assert!(stalled <= FASTEST * MAX_STEP, "{stalled}");
    }
}
