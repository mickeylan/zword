// theme-lint: 0
//! IDA's F5 and Tab.
//!
//! F5 (Decompile) opens the pseudocode of the function holding the
//! address at the cursor (a disassembly or graph instruction, the Hex
//! view's bytes, the function list's row, an inspector list's row) in the
//! centre, on the line that cites the address, through
//! [`Tab::navigate`], so a new place is a step in history and Back
//! returns. In the pseudocode F5 decompiles the open function again and
//! keeps the cursor line and the scroll. An address no known function
//! holds gets a status and the Create Function Here offer; a function is
//! never guessed.
//!
//! Tab, while a code view has the keys, moves between the disassembly
//! (or the graph) and the pseudocode at the same place: the line of the
//! cursor instruction, or the instruction of the cursor line. Elsewhere
//! Tab and Shift+Tab move between the panes, as before.

use super::input::show_rail;
use super::panes::Pane;
use super::step::Picker;
use super::*;
use crate::rails::Rail;
use crate::theme::{text, widgets};
use crate::views::inspection::ListKey;

/// F5's state, a field of the tab's navigation.
#[derive(Default)]
pub(crate) struct DecompileState {
    /// A decompile again in flight: where to put the cursor and scroll
    /// once it lands.
    again: Option<Again>,
    /// F5 on an inspector list: the list follows its row as it draws,
    /// then F5 runs where that landed. The place before, to tell.
    after_follow: Option<Location>,
}

impl std::fmt::Debug for DecompileState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecompileState")
            .field("again", &self.again)
            .field("after_follow", &self.after_follow.is_some())
            .finish()
    }
}

/// The pseudocode's place before a decompile again.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Again {
    selection: u64,
    line: Option<usize>,
    citation: Option<u64>,
    offset: f32,
}

/// The inspector views whose rows Enter follows (`Tab::key_item`).
fn is_list(panel: DetailPanel) -> bool {
    matches!(
        panel,
        DetailPanel::Strings
            | DetailPanel::References
            | DetailPanel::Changes
            | DetailPanel::Classes
            | DetailPanel::Globals
            | DetailPanel::Diff
            | DetailPanel::Types
    )
}

impl Tab {
    /// The pseudocode has the keys (not the graph in its place).
    pub(super) fn pseudocode_has_keys(&self) -> bool {
        self.panes.focus == Pane::Pseudocode && !self.panes.graph_main
    }

    /// The disassembly or a graph has the keys.
    pub(super) fn listing_has_keys(&self) -> bool {
        match self.panes.focus {
            Pane::Inspector => matches!(
                self.details.panel,
                DetailPanel::Disassembly | DetailPanel::Graph
            ),
            Pane::Pseudocode => self.panes.graph_main,
            Pane::Functions => false,
        }
    }

    /// Tab toggles the code views: one has the keys and a function is
    /// open.
    pub(super) fn code_view_has_keys(&self) -> bool {
        self.state.view.is_some() && (self.pseudocode_has_keys() || self.listing_has_keys())
    }

    /// F5: in the pseudocode, decompile it again; elsewhere, the
    /// pseudocode of the function at the cursor.
    pub(crate) fn decompile(&mut self, ctx: &egui::Context) {
        if self.binary_id().is_none() {
            widgets::flash(ctx, "Open a binary to decompile its functions");
            return;
        }
        if self.pseudocode_has_keys() && self.state.view.is_some() {
            self.decompile_again(ctx);
            return;
        }
        if self.panes.focus == Pane::Inspector && is_list(self.details.panel) {
            self.input.list_keys.push(ListKey::Follow);
            self.nav.decompile.after_follow = Some(self.current_location());
            return;
        }
        match self.decompile_address() {
            Some(address) => self.decompile_at(ctx, address),
            None => widgets::flash(
                ctx,
                "Put the cursor on an address to decompile its function",
            ),
        }
    }

    /// The address F5 decompiles at: the function list's row, the Hex
    /// view's bytes, else the cursor instruction or the open function.
    fn decompile_address(&self) -> Option<u64> {
        match self.panes.focus {
            Pane::Functions => self.state.selected_function,
            Pane::Inspector if self.details.panel == DetailPanel::Hex => self
                .active_bytes()
                .map(|bytes| bytes.address)
                .or_else(|| self.current_address()),
            _ => self.current_address(),
        }
    }

    /// The pseudocode of the function holding `address`, on the line
    /// that cites it, with the pseudocode focused. Outside every known
    /// function: a status and the Create Function Here offer.
    pub(crate) fn decompile_at(&mut self, ctx: &egui::Context, address: u64) {
        let Some(entry) = self.containing_function(address) else {
            let message = format!(
                "{} is in no known function: nothing to decompile",
                text::addr(address)
            );
            if self.state.function(address).is_none() {
                let open = self.state.view.as_ref().map(function_entry);
                self.nav.step.picker = Some(Picker::define_function(address, open));
            }
            widgets::flash(ctx, message);
            return;
        };
        let instruction = (address != entry).then_some(InstructionTarget::Address(address));
        let panel = match self.details.panel {
            DetailPanel::Hex => DetailPanel::Disassembly,
            panel => panel,
        };
        let before = self.current_location();
        self.navigate(Location {
            function: Some(entry),
            instruction,
            bytes: None,
            panel,
        });
        let moved = self.current_location() != before;
        if let Some(view) = self.state.view.as_mut() {
            match instruction {
                // The entry: the top of the pseudocode.
                None => view.scroll_pseudo_to = Some(0),
                // Already there: bring the line into view again.
                Some(_) if !moved => view.scroll_pseudo_to = view.selected_line,
                Some(_) => {}
            }
        }
        self.panes.graph_main = false;
        self.panes.focus = Pane::Pseudocode;
    }

    /// F5 in the pseudocode: read the open function again, showing it
    /// loading, then put back the cursor line and the scroll.
    fn decompile_again(&mut self, ctx: &egui::Context) {
        let Some(view) = self.state.view.as_ref() else {
            return;
        };
        let entry = self.state.selected_function.unwrap_or(view.address);
        let line = view.selected_line;
        let citation = view.citation_address().or(view.selected_instruction);
        let offset = self
            .panes
            .pseudo
            .map_or(0.0, |viewport| viewport.offset(ctx));
        self.open_function(entry);
        let Some(selection) = self.state.view.as_ref().map(|view| view.selection) else {
            return;
        };
        self.nav.decompile.again = Some(Again {
            selection,
            line,
            citation,
            offset,
        });
        widgets::flash(
            ctx,
            format!("Decompiling {} again…", self.address_label(entry)),
        );
    }

    /// Each frame: put back the place a decompile again kept once it
    /// lands, and run F5 where an inspector list's row led.
    pub(super) fn poll_decompile(&mut self, ctx: &egui::Context) {
        if let Some(before) = self.nav.decompile.after_follow
            && self.input.list_keys.is_empty()
        {
            self.nav.decompile.after_follow = None;
            let now = self.current_location();
            if now == before {
                widgets::flash(ctx, "Select a row to decompile its function");
            } else {
                let address = match now.instruction {
                    Some(
                        InstructionTarget::Address(address)
                        | InstructionTarget::Citation { address, .. },
                    ) => Some(address),
                    None => now.bytes.map(|bytes| bytes.address).or(now.function),
                };
                if let Some(address) = address {
                    self.decompile_at(ctx, address);
                }
            }
        }
        let Some(again) = self.nav.decompile.again else {
            return;
        };
        let Some(view) = self.state.view.as_mut() else {
            self.nav.decompile.again = None;
            return;
        };
        if view.selection != again.selection {
            self.nav.decompile.again = None;
            return;
        }
        if view.pseudocode_loading {
            return;
        }
        self.nav.decompile.again = None;
        // A failed decompile shows the engine's message instead.
        if view.decompilation.is_none() {
            return;
        }
        if let Some(line) = again.line.filter(|&line| line < view.lines().len()) {
            view.select_line(line);
            if let Some(address) = again.citation {
                view.select_citation(address);
            }
        }
        view.scroll_pseudo_offset = Some(again.offset);
    }

    /// Tab: the pseudocode's place in the disassembly (or the graph the
    /// inspector shows), or the listing's place in the pseudocode.
    pub(crate) fn toggle_code_view(&mut self, ctx: &egui::Context) {
        if self.state.view.is_none() {
            widgets::flash(
                ctx,
                "Open a function to switch between its disassembly and pseudocode",
            );
            return;
        }
        if self.pseudocode_has_keys() {
            if self.details.panel != DetailPanel::Graph {
                self.details.panel = DetailPanel::Disassembly;
            }
            self.details.hex_override = None;
            show_rail(ctx, Rail::Inspector);
            self.panes.focus = Pane::Inspector;
            if let Some(view) = self.state.view.as_mut() {
                view.scroll_disasm_to = view.selected_instruction;
            }
            // Stays put while the instruction is in view.
            self.keep_disasm_still(ctx);
            return;
        }
        let plate = self.panes.plate_rows;
        let pseudo = self.panes.pseudo;
        if let Some(view) = self.state.view.as_mut()
            && let Some(address) = view.selected_instruction
        {
            // The cursor line when it cites the instruction, else the
            // first line that does.
            if !view.is_cited(address) {
                view.select_instruction(address);
            }
            view.scroll_pseudo_to = view
                .selected_line
                .filter(|&line| !pseudo.is_some_and(|viewport| viewport.shows(ctx, line + plate)));
        }
        self.panes.graph_main = false;
        self.panes.focus = Pane::Pseudocode;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::{Decompilation, FunctionRow, Instruction, PseudoLine, SourceSpan};
    use crate::menu::Command;
    use egui::{Key, Modifiers};

    /// A tab with `main` (0x1000, 0x20 bytes) open: three lines, the
    /// second citing 0x1008 and the third 0x1010; nothing at 0x9000.
    fn loaded() -> Tab {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let rows: Vec<FunctionRow> = [(0x1000, "main"), (0x2000, "helper")]
            .into_iter()
            .map(|(address, name)| FunctionRow {
                address,
                name: Some(name.into()),
                size: Some(0x20),
                ..Default::default()
            })
            .collect();
        tab.state.apply(crate::worker::Event::FunctionsPage {
            generation: 1,
            page: crate::mcp::tools::FunctionPage {
                status: crate::mcp::tools::Status::Complete,
                binary_id: Some("a".repeat(64)),
                rows,
                total: Some(2),
                ..Default::default()
            },
        });
        tab.state.apply(crate::worker::Event::FunctionsDone {
            generation: 1,
            elapsed: Default::default(),
        });
        tab.state.refresh_filter();
        open_main(&mut tab);
        tab
    }

    fn line(text: &str, address: Option<u64>) -> PseudoLine {
        PseudoLine {
            text: text.into(),
            source: address.map(|address| SourceSpan {
                address,
                size: 4,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn open_main(tab: &mut Tab) {
        tab.state.selected_function = Some(0x1000);
        // A selection the worker has not handed out.
        tab.state.begin_select(0x1000, u64::MAX);
        let view = tab.state.view.as_mut().unwrap();
        view.pseudocode_loading = false;
        view.disasm_loading = false;
        view.decompilation = Some(Decompilation {
            lines: vec![
                line("int main() {", Some(0x1000)),
                line("  x = 1;", Some(0x1008)),
                line("  return x;", Some(0x1010)),
            ],
            ..Default::default()
        });
        view.instructions = (0..8)
            .map(|i| Instruction {
                address: 0x1000 + i * 4,
                size: 4,
                text: "nop".into(),
                ..Default::default()
            })
            .collect();
    }

    fn on_instruction(tab: &mut Tab, address: u64) {
        tab.panes.focus = Pane::Inspector;
        tab.details.panel = DetailPanel::Disassembly;
        tab.state.view.as_mut().unwrap().select_instruction(address);
    }

    fn key(ctx: &egui::Context, tab: &mut Tab, key: Key, focus_field: bool) {
        let mut text = String::new();
        let mut frame = egui::RawInput::default();
        frame.events.push(egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        });
        let mut out = ctx.run_ui(frame, |ui| {
            if focus_field {
                ui.text_edit_singleline(&mut text).request_focus();
            }
            tab.handle_input(ui.ctx());
        });
        out.textures_delta.clear();
    }

    #[test]
    fn f5_from_the_disassembly_lands_on_the_matching_line() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        on_instruction(&mut tab, 0x1010);
        assert!(tab.run_command(&ctx, Command::Decompile));
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
        let view = tab.state.view.as_ref().unwrap();
        assert_eq!(view.selected_line, Some(2));
        assert_eq!(view.scroll_pseudo_to, Some(2));
        // From the function list, another function: a step in history.
        tab.panes.focus = Pane::Functions;
        tab.state.selected_function = Some(0x1000);
        let back = tab.back.len();
        tab.decompile_at(&ctx, 0x2008);
        assert_eq!(tab.state.selected_function, Some(0x2000));
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
        assert_eq!(tab.back.len(), back + 1);
        assert!(tab.state.view.as_ref().unwrap().pseudocode_loading);
        tab.run_command(&ctx, Command::Back);
        assert_eq!(tab.state.selected_function, Some(0x1000));
    }

    #[test]
    fn f5_in_the_pseudocode_reads_the_function_again_and_keeps_the_line() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        tab.panes.focus = Pane::Pseudocode;
        tab.state.view.as_mut().unwrap().select_line(1);
        let selection = tab.state.view.as_ref().unwrap().selection;
        tab.run_command(&ctx, Command::Decompile);
        let view = tab.state.view.as_ref().unwrap();
        assert_ne!(view.selection, selection, "read again");
        assert!(view.pseudocode_loading, "shows loading");
        assert_eq!(tab.state.selected_function, Some(0x1000));
        assert!(tab.back.is_empty(), "not a new place");
        // The answer lands: the line and the scroll come back.
        let fresh = tab.state.view.as_ref().unwrap().selection;
        tab.state.apply(crate::worker::Event::Decompiled {
            selection: fresh,
            address: 0x1000,
            result: Box::new(Decompilation {
                lines: vec![
                    line("int main() {", Some(0x1000)),
                    line("  x = 1;", Some(0x1008)),
                    line("  return x;", Some(0x1010)),
                ],
                ..Default::default()
            }),
            elapsed: std::time::Duration::ZERO,
        });
        tab.poll_decompile(&ctx);
        let view = tab.state.view.as_ref().unwrap();
        assert_eq!(view.selected_line, Some(1));
        assert_eq!(view.selected_instruction, Some(0x1008));
        assert_eq!(view.scroll_pseudo_offset, Some(0.0));
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
    }

    #[test]
    fn f5_outside_every_function_says_so_and_offers_create_function() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        tab.decompile_at(&ctx, 0x9000);
        assert_eq!(tab.state.selected_function, Some(0x1000), "nothing guessed");
        let flashed = widgets::flash_text(&ctx).unwrap_or_default();
        assert!(flashed.contains("no known function"), "{flashed}");
        let picker = tab.step_picker().expect("the offer");
        assert_eq!(picker.choices.len(), 1);
        assert_eq!(picker.choices[0].label, "Create Function Here");
        assert_eq!(
            picker.choices[0].goes,
            super::super::step::Goes::DefineFunction(0x9000)
        );
    }

    #[test]
    fn tab_toggles_both_ways_keeping_the_place() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        tab.panes.focus = Pane::Pseudocode;
        tab.details.panel = DetailPanel::Strings;
        tab.state.view.as_mut().unwrap().select_line(2);
        key(&ctx, &mut tab, Key::Tab, false);
        assert_eq!(tab.panes.focus, Pane::Inspector);
        assert_eq!(tab.details.panel, DetailPanel::Disassembly);
        let view = tab.state.view.as_ref().unwrap();
        assert_eq!(view.selected_instruction, Some(0x1010));
        assert_eq!(view.selected_line, Some(2));
        // Back, from another instruction: its line.
        tab.state.view.as_mut().unwrap().select_instruction(0x1008);
        key(&ctx, &mut tab, Key::Tab, false);
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
        let view = tab.state.view.as_ref().unwrap();
        assert_eq!(view.selected_line, Some(1));
        assert_eq!(view.selected_instruction, Some(0x1008));
        // The graph in the centre: Tab gives the pseudocode back.
        tab.toggle_graph_main();
        assert!(tab.panes.graph_main);
        key(&ctx, &mut tab, Key::Tab, false);
        assert!(!tab.panes.graph_main);
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
        // Outside the code views Tab still moves between the panes.
        tab.panes.focus = Pane::Functions;
        key(&ctx, &mut tab, Key::Tab, false);
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
    }

    #[test]
    fn tab_in_a_text_field_does_nothing_to_the_views() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        tab.panes.focus = Pane::Pseudocode;
        tab.details.panel = DetailPanel::Strings;
        tab.state.view.as_mut().unwrap().select_line(1);
        for _ in 0..2 {
            key(&ctx, &mut tab, Key::Tab, true);
        }
        assert!(ctx.text_edit_focused());
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
        assert_eq!(tab.details.panel, DetailPanel::Strings);
        assert_eq!(tab.state.view.as_ref().unwrap().selected_line, Some(1));
    }
}
