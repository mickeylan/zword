// theme-lint: 0
//! A function document (graph, IR, SSA, HIR) that could not be read: its
//! failure in one plain sentence, with Retry.

use egui::Ui;

use crate::overview::error_line;
use crate::theme::widgets;

/// Draw a document's failure (`label` names the document: "graph",
/// "IR") with Retry beside it. True when Retry was clicked: the caller
/// forgets the failure, so the document is read again.
pub fn failed_with_retry(ui: &mut Ui, error: &str, label: &str) -> bool {
    ui.horizontal_wrapped(|ui| {
        // One plain sentence; the tool name stays in the tooltip.
        error_line(ui, error);
        ui.add(widgets::small_action("Retry"))
            .on_hover_text(format!("Read the {label} again"))
            .clicked()
    })
    .inner
}
