// theme-lint: 0
//! Which side panes the window shows: the functions sidebar and the
//! inspector (View > Functions Sidebar, ⇧⌘L; View > Inspector, ⇧⌘I).
//!
//! One setting per window, kept in egui's persisted memory, so it holds
//! across tabs and launches.

/// A side pane of the main window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rail {
    Functions,
    Inspector,
}

impl Rail {
    fn id(self) -> egui::Id {
        egui::Id::unique(match self {
            Rail::Functions => "zword.rail.functions.hidden",
            Rail::Inspector => "zword.rail.inspector.hidden",
        })
    }
}

/// Whether `rail` is shown (both are, until hidden).
pub fn shown(ctx: &egui::Context, rail: Rail) -> bool {
    !ctx.data_mut(|data| data.get_persisted::<bool>(rail.id()))
        .unwrap_or(false)
}

/// Show or hide `rail`.
pub fn set(ctx: &egui::Context, rail: Rail, shown: bool) {
    if self::shown(ctx, rail) != shown {
        ctx.data_mut(|data| data.insert_persisted(rail.id(), !shown));
    }
}

/// Show `rail` if hidden, hide it if shown.
pub fn toggle(ctx: &egui::Context, rail: Rail) {
    set(ctx, rail, !shown(ctx, rail));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rails_start_shown_and_toggle_alone() {
        let ctx = egui::Context::default();
        assert!(shown(&ctx, Rail::Functions));
        assert!(shown(&ctx, Rail::Inspector));
        toggle(&ctx, Rail::Functions);
        assert!(!shown(&ctx, Rail::Functions));
        assert!(shown(&ctx, Rail::Inspector));
        toggle(&ctx, Rail::Functions);
        assert!(shown(&ctx, Rail::Functions));
        set(&ctx, Rail::Inspector, false);
        assert!(!shown(&ctx, Rail::Inspector));
    }
}
