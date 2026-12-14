// theme-lint: 0
//! Keyboard input and the document commands a tab runs.

use super::*;

use std::time::Duration;

use egui::{Event, Key, Modifiers, Pos2};

use super::panes::Pane;
use crate::item_menu::{ItemAction, ItemTarget};
use crate::rails::{self, Rail};
use crate::theme::{text, widgets};
use crate::views::disassembly::{self, TokenKind};
use crate::views::inspection::ListKey;

/// State of keyboard input, a field of [`Tab`].
#[derive(Debug, Default)]
pub(super) struct InputState {
    /// The inspector view Space left for the graph, restored by the next
    /// Space.
    pub(super) before_graph: Option<DetailPanel>,
    /// A text field had the keyboard at the end of the last frame (egui
    /// takes it away on Escape before the tab sees the key).
    pub(super) text_focus: bool,
    /// The word marked in the pseudocode last frame: the IDA keys act on
    /// it while it is on the cursor line.
    pub(super) marked: Option<String>,
    /// View > Opcode Bytes is off: the disassembly hides its byte column.
    pub(super) hide_bytes: bool,
    /// Enter and X for the inspector's list (Strings, References): the
    /// list acts on its selected row when it draws.
    pub(super) list_keys: Vec<ListKey>,
}

/// How long list browsing waits after the last key before it decompiles.
pub(super) const BROWSE_DELAY: Duration = Duration::from_millis(150);

/// A key that moves a cursor: a line, an instruction or a list row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CursorKey {
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
}

impl CursorKey {
    fn of(key: Key) -> Option<Self> {
        Some(match key {
            Key::ArrowUp => Self::Up,
            Key::ArrowDown => Self::Down,
            Key::PageUp => Self::PageUp,
            Key::PageDown => Self::PageDown,
            Key::Home => Self::Home,
            Key::End => Self::End,
            _ => return None,
        })
    }

    /// The row this key moves the cursor to, among `len` rows, `page` rows
    /// a page. With no cursor yet, the keys start at `start` (End at the
    /// last row). Always in range; `None` when there are no rows.
    pub(super) fn step(
        self,
        current: Option<usize>,
        start: usize,
        len: usize,
        page: usize,
    ) -> Option<usize> {
        let last = len.checked_sub(1)?;
        let page = page.max(1);
        Some(match (self, current) {
            (Self::Home, _) => 0,
            (Self::End, _) => last,
            (_, None) => start.min(last),
            (Self::Up, Some(at)) => at.min(last).saturating_sub(1),
            (Self::Down, Some(at)) => at.saturating_add(1).min(last),
            (Self::PageUp, Some(at)) => at.min(last).saturating_sub(page),
            (Self::PageDown, Some(at)) => at.saturating_add(page).min(last),
        })
    }
}

/// Key presses this frame, with their exact modifiers.
fn pressed(ctx: &egui::Context) -> Vec<(Key, Modifiers)> {
    ctx.input(|i| {
        i.events
            .iter()
            .filter_map(|event| match event {
                Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => Some((*key, *modifiers)),
                _ => None,
            })
            .collect()
    })
}

/// Drop this frame's presses of `key` with exactly `modifiers`, so no
/// widget drawn later acts on them.
fn consume(ctx: &egui::Context, key: Key, modifiers: Modifiers) {
    ctx.input_mut(|i| {
        i.events.retain(|event| {
            !matches!(event, Event::Key { key: k, pressed: true, modifiers: m, .. }
                if *k == key && *m == modifiers)
        });
    });
}

/// A window (dialog) or a popup (menu) is open: it owns Tab and Escape.
fn overlay_open(ctx: &egui::Context) -> bool {
    egui::Popup::is_any_open(ctx) || window_open(ctx)
}

/// A window (the Log, Details, a dialog) is on screen.
fn window_open(ctx: &egui::Context) -> bool {
    ctx.memory(|memory| {
        let areas = memory.areas();
        memory
            .layer_ids()
            .any(|id| id.order == egui::Order::Middle && areas.is_visible(&id))
    })
}

/// A pseudocode line as shown: with the current names.
pub(super) fn shown_text(line: &crate::mcp::tools::PseudoLine) -> &str {
    line.annotated_text.as_deref().unwrap_or(&line.text)
}

/// Whether `word` appears in `line` as a whole identifier.
pub(super) fn has_word(line: &str, word: &str) -> bool {
    !word.is_empty()
        && line
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|part| part == word)
}

/// Show `rail` for a command that works in it: shown if hidden, and
/// opened from its strip if a narrow window folded it.
pub(super) fn show_rail(ctx: &egui::Context, rail: Rail) {
    rails::set(ctx, rail, true);
    if crate::pane_layout::folded(ctx, rail) {
        crate::pane_layout::unfold(ctx, rail);
    }
}

impl Tab {
    /// The tab's keys: Tab toggles the disassembly and the pseudocode
    /// while a code view has the keys ([`Tab::toggle_code_view`]), and
    /// elsewhere Tab and Shift+Tab move the pane focus; the cursor
    /// keys move the focused pane's cursor, Space swaps the pseudocode (or
    /// the inspector) with the graph and Escape goes Back.
    pub(super) fn handle_input(&mut self, ctx: &egui::Context) {
        self.poll_browse(ctx);
        // A hidden sidebar gives its keys to the code.
        if !self.pane_shown(ctx, self.panes.focus) {
            self.panes.focus = Pane::Pseudocode;
        }
        if self.modal_open() {
            return;
        }
        let overlay = overlay_open(ctx);
        // A window left open (the Log, Details) keeps Tab and Escape, but
        // the panes keep their cursor keys while it has no focused widget
        // and the pointer is elsewhere. Any other window in front
        // (Settings, About, Keyboard Shortcuts, Help) keeps them all.
        let free = shortcuts::panes_have_keys(ctx);
        let typing = ctx.text_edit_focused();
        let typed = typing || self.input.text_focus;
        for (key, modifiers) in pressed(ctx) {
            match key {
                Key::Tab
                    if !overlay && !typing && (modifiers.is_none() || modifiers.shift_only()) =>
                {
                    if modifiers.is_none() && self.code_view_has_keys() {
                        // IDA's Tab: the other code view, same place.
                        self.toggle_code_view(ctx);
                    } else {
                        let mut next = self.panes.focus.cycle(modifiers.shift);
                        // Hidden sidebars are passed over.
                        while !self.pane_shown(ctx, next) {
                            next = next.cycle(modifiers.shift);
                        }
                        self.panes.focus = next;
                    }
                    // Tab moves between panes, not into the toolbar.
                    ctx.memory_mut(|memory| {
                        memory.move_focus(egui::FocusDirection::None);
                        if let Some(id) = memory.focused() {
                            memory.surrender_focus(id);
                        }
                    });
                    consume(ctx, key, modifiers);
                }
                Key::Escape if !overlay && !typed && modifiers.is_none() => {
                    // A Revert All waiting in the focused Changes view is
                    // cancelled, and an open diff pair goes back to its
                    // list, before anything goes Back.
                    let confirm = self.panes.focus == Pane::Inspector
                        && ((self.details.panel == DetailPanel::Changes
                            && self.details.changes.cancel_confirm())
                            || self.close_diff_pair());
                    if !confirm && !self.close_find() && !self.back.is_empty() {
                        self.history(true);
                    }
                    consume(ctx, key, modifiers);
                }
                Key::Space
                    if free
                        && modifiers.is_none()
                        && !ctx.egui_wants_keyboard_input()
                        && self.state.view.is_some() =>
                {
                    // In the pseudocode the graph takes the centre.
                    if self.panes.focus == Pane::Pseudocode {
                        self.toggle_graph_main();
                    } else {
                        self.toggle_graph();
                    }
                    consume(ctx, key, modifiers);
                }
                _ if free && !typing && modifiers.is_none() => {
                    // A pane without a cursor (the Hex view, a failed
                    // file's dump) leaves the keys to the view it shows.
                    if let Some(cursor) = CursorKey::of(key)
                        && self.move_cursor(ctx, cursor)
                    {
                        // The keys move the cursor, not egui's focus.
                        ctx.memory_mut(|memory| memory.move_focus(egui::FocusDirection::None));
                        consume(ctx, key, modifiers);
                    }
                }
                _ => {}
            }
        }
    }

    /// Whether `pane` is on screen (the code always is).
    fn pane_shown(&self, ctx: &egui::Context, pane: Pane) -> bool {
        // A pane folded to its strip to keep the code readable shows
        // nothing to move a cursor in, nor a find bar.
        let open = |rail| rails::shown(ctx, rail) && !crate::pane_layout::folded(ctx, rail);
        match pane {
            Pane::Functions => open(Rail::Functions),
            Pane::Pseudocode => true,
            Pane::Inspector => open(Rail::Inspector),
        }
    }

    /// Space: the graph, or back to the view it replaced.
    pub(super) fn toggle_graph(&mut self) {
        if self.details.panel == DetailPanel::Graph {
            self.details.panel = self
                .input
                .before_graph
                .take()
                .unwrap_or(DetailPanel::Disassembly);
        } else {
            self.input.before_graph = Some(self.details.panel);
            self.details.panel = DetailPanel::Graph;
        }
    }

    /// Move the focused pane's cursor. False when the pane has no cursor
    /// for the key to move (nothing listed, another inspector view), so
    /// the key stays with the view.
    pub(super) fn move_cursor(&mut self, ctx: &egui::Context, key: CursorKey) -> bool {
        match self.panes.focus {
            Pane::Functions => self.browse_functions(key),
            Pane::Pseudocode => self.step_line(ctx, key),
            Pane::Inspector if self.details.panel == DetailPanel::Disassembly => {
                self.step_instruction(ctx, key)
            }
            Pane::Inspector => false,
        }
    }

    /// The keys in the function list: the next function in the list's
    /// order, browsed without a Back entry per key.
    fn browse_functions(&mut self, key: CursorKey) -> bool {
        let Some(binary) = self.state.binary.as_ref() else {
            return false;
        };
        let filtered = &self.state.filtered;
        let current = self.state.selected_function.and_then(|selected| {
            filtered
                .iter()
                .position(|&index| binary.functions.get(index).map(|f| f.address) == Some(selected))
        });
        let Some(next) = key.step(current, 0, filtered.len(), self.panes.list_page) else {
            return false;
        };
        let Some(address) = filtered
            .get(next)
            .and_then(|&index| binary.functions.get(index))
            .map(|function| function.address)
        else {
            return false;
        };
        self.browse_to(address);
        true
    }

    /// The keys in the pseudocode: the next line; the disassembly follows.
    fn step_line(&mut self, ctx: &egui::Context, key: CursorKey) -> bool {
        let plate = self.panes.plate_rows;
        let pseudo = self.panes.pseudo;
        let Some(view) = self.state.view.as_ref() else {
            return false;
        };
        let len = view.lines().len();
        let start = pseudo.map_or(0, |viewport| viewport.first_row(ctx).saturating_sub(plate));
        let page = pseudo.map_or(1, |viewport| viewport.page());
        let Some(line) = key.step(view.selected_line, start, len, page) else {
            return false;
        };
        self.cursor_to_line(ctx, line);
        true
    }

    /// Put the pseudocode cursor on `line`, scrolled into view; the
    /// disassembly follows.
    pub(super) fn cursor_to_line(&mut self, ctx: &egui::Context, line: usize) {
        let plate = self.panes.plate_rows;
        let pseudo = self.panes.pseudo;
        let Some(view) = self.state.view.as_mut() else {
            return;
        };
        view.select_line(line);
        if !pseudo.is_some_and(|viewport| viewport.shows(ctx, line + plate)) {
            view.scroll_pseudo_to = Some(line);
        }
        self.session.lines = None;
        self.session.awaiting_lines = false;
        self.details.hex_override = None;
        self.pending_instruction = None;
        self.keep_disasm_still(ctx);
    }

    /// The keys in the disassembly: the next instruction; the pseudocode
    /// follows.
    pub(super) fn step_instruction(&mut self, ctx: &egui::Context, key: CursorKey) -> bool {
        let rows = self.listing_rows().to_vec();
        let disasm = self.panes.disasm;
        let pseudo = self.panes.pseudo;
        let plate = self.panes.plate_rows;
        let Some(view) = self.state.view.as_mut() else {
            return false;
        };
        let current = view.selected_instruction.and_then(|address| {
            view.instructions.iter().position(|instruction| {
                address
                    .checked_sub(instruction.address)
                    .is_some_and(|delta| delta < instruction.size.max(1))
            })
        });
        let start = disasm.map_or(0, |viewport| {
            let row = viewport.first_row(ctx);
            rows.iter().position(|&r| r >= row).unwrap_or(0)
        });
        let page = disasm.map_or(1, |viewport| viewport.page());
        let Some(index) = key.step(current, start, view.instructions.len(), page) else {
            return false;
        };
        let address = view.instructions[index].address;
        view.select_instruction(address);
        let row = rows.get(index).copied().unwrap_or(index);
        if !disasm.is_some_and(|viewport| viewport.shows(ctx, row)) {
            view.scroll_disasm_to = Some(address);
        }
        // The pseudocode follows, but stays put while its line is in view.
        if let (Some(line), Some(viewport)) = (view.scroll_pseudo_to, pseudo)
            && viewport.shows(ctx, line + plate)
        {
            view.scroll_pseudo_to = None;
        }
        self.details.hex_override = None;
        self.pending_instruction = None;
        true
    }

    /// After a line step: the disassembly follows to the line's
    /// instruction, but stays put while that instruction is in view.
    pub(super) fn keep_disasm_still(&mut self, ctx: &egui::Context) {
        let Some(disasm) = self.panes.disasm else {
            return;
        };
        let Some(address) = self
            .state
            .view
            .as_ref()
            .and_then(|view| view.scroll_disasm_to)
        else {
            return;
        };
        let Some(index) = self.state.view.as_ref().and_then(|view| {
            view.instructions
                .iter()
                .position(|instruction| instruction.address == address)
        }) else {
            return;
        };
        let row = self.listing_rows().get(index).copied().unwrap_or(index);
        if disasm.shows(ctx, row)
            && let Some(view) = self.state.view.as_mut()
        {
            view.scroll_disasm_to = None;
        }
    }

    /// A dialog that takes the keyboard is open.
    pub(super) fn modal_open(&self) -> bool {
        self.prompt_analysis
            || self.changed_workspace.is_some()
            || self.details.annotation.open
            || self.annotate.type_editor_open()
            || self.quick_open.is_open()
    }

    /// This tab's part of the menu state.
    pub fn fill_menu_state(&self, state: &mut MenuState) {
        state.modal |= self.modal_open();
        state.document = self.binary_id().is_some();
        state.function = self.state.view.is_some();
        state.back = !self.back.is_empty();
        state.forward = !self.forward.is_empty();
        state.analysis_running = self.analysis.is_some();
        state.can_analyze = self.can_analyze();
        state.attached = self.session.attached;
        state.ask_agent = self.session.id.is_some();
        state.panel = Some(self.details.panel);
        state.opcode_bytes = self.opcode_bytes();
        state.graph_main = self.panes.graph_main && self.state.view.is_some();
    }

    /// Whether the disassembly shows its opcode bytes (View > Opcode
    /// Bytes).
    pub(super) fn opcode_bytes(&self) -> bool {
        !self.input.hide_bytes
    }

    /// Run a document command. Returns false for commands the app handles.
    pub fn run_command(&mut self, ctx: &egui::Context, command: Command) -> bool {
        match command {
            Command::Analyze => self.start_analysis(ctx),
            Command::CancelAnalysis => {
                if let Some(task) = &self.analysis {
                    self.analysis_cancelling = true;
                    task.cancel();
                }
            }
            Command::CopyAddress => {
                if let Some(address) = self.current_address() {
                    let address = format!("{address:#x}");
                    select::copy_text(ctx, address.clone(), format!("Copied {address}"));
                }
            }
            Command::AskAgent => {
                if let Some(prompt) = self.ask_agent_prompt() {
                    select::copy_text(ctx, prompt, "Copied a prompt to paste into an agent".into());
                }
            }
            Command::Annotate => self.open_annotation_editor(),
            Command::Bookmark => {
                if let Some((address, label)) = self.bookmark_target() {
                    show_rail(ctx, Rail::Inspector);
                    self.details.panel = DetailPanel::Bookmarks;
                    self.bookmarks.edit(address, label);
                }
            }
            Command::Search => {
                if self.binary_id().is_some() {
                    self.details.panel = DetailPanel::Search;
                    show_rail(ctx, Rail::Inspector);
                    self.search.focus = true;
                }
            }
            Command::Find => {
                if self.details.panel == DetailPanel::Strings {
                    show_rail(ctx, Rail::Inspector);
                    self.details.focus_strings = true;
                } else {
                    show_rail(ctx, Rail::Functions);
                    self.focus_filter = true;
                }
            }
            Command::Pseudocode => {
                if self.panes.graph_main {
                    self.toggle_graph_main();
                }
                if let Some(view) = &mut self.state.view {
                    view.scroll_pseudo_to = Some(view.selected_line.unwrap_or(0));
                }
            }
            Command::Panel(panel) => {
                self.details.panel = panel;
                show_rail(ctx, Rail::Inspector);
            }
            Command::ShowBookmarks => {
                if self.binary_id().is_some() {
                    self.details.panel = DetailPanel::Bookmarks;
                    show_rail(ctx, Rail::Inspector);
                }
            }
            Command::Rename => self.key_item(ctx, ItemAction::Rename),
            Command::Comment => self.key_item(ctx, ItemAction::Comment),
            Command::SetType => self.key_item(ctx, ItemAction::SetType),
            Command::Xrefs => self.key_item(ctx, ItemAction::Xrefs),
            Command::Follow => self.key_item(ctx, ItemAction::Follow),
            Command::StepInto => self.step_into(ctx),
            Command::StepOver => self.step_over(ctx),
            Command::Decompile => self.decompile(ctx),
            Command::ToggleCodeView => self.toggle_code_view(ctx),
            Command::CopyLine => {
                if let Some(target) = self.cursor_line() {
                    self.item_action(ctx, ItemAction::CopyLine, target);
                } else {
                    crate::theme::widgets::flash(ctx, "Select a line to copy");
                }
            }
            Command::CopyFunction => self.copy_function(ctx),
            Command::ToggleOpcodeBytes => self.input.hide_bytes = !self.input.hide_bytes,
            Command::GraphInMainView => self.toggle_graph_main(),
            Command::FindInView => self.find_in_view(),
            Command::Undo => self.undo(),
            Command::Redo => self.redo(),
            Command::Back => self.history(true),
            Command::Forward => self.history(false),
            Command::GoToAddress if self.find_takes_go_to(ctx) => self.find_next(ctx),
            Command::GoToAddress => {
                if self.binary_id().is_some() {
                    self.open_go_to();
                }
            }
            Command::QuickOpen => self.open_quick_open(),
            Command::CommandPalette => self.open_palette(),
            _ => return false,
        }
        true
    }

    /// The item IDA's single keys act on: the selected function in the
    /// function list; in the pseudocode, the marked word when it is on the
    /// cursor line, else the line, else the open function; the cursor
    /// instruction in the disassembly. `None` in other views.
    pub(crate) fn cursor_item(&self) -> Option<ItemTarget> {
        if self.panes.focus == Pane::Pseudocode
            && let Some(view) = &self.state.view
            && let Some(line) = view.selected_line.and_then(|index| view.lines().get(index))
            && let Some(word) = self.input.marked.as_deref()
            && has_word(shown_text(line), word)
        {
            let entry = function_entry(view);
            let names = Some(&self.panes.names.map);
            return Some(match pseudocode::follow_target(word, names) {
                Some(address) if address == entry || self.state.function(address).is_some() => {
                    ItemTarget::Function {
                        address,
                        name: word.to_owned(),
                    }
                }
                address => ItemTarget::Name {
                    address,
                    name: word.to_owned(),
                },
            });
        }
        self.cursor_line()
    }

    /// The cursor's line as an item: the function list's row (as a
    /// function), the pseudocode line or the disassembly instruction.
    pub(crate) fn cursor_line(&self) -> Option<ItemTarget> {
        match self.panes.focus {
            Pane::Functions => self
                .state
                .selected_function
                .map(|address| ItemTarget::Function {
                    address,
                    name: self.function_name(address),
                }),
            Pane::Pseudocode => {
                let view = self.state.view.as_ref()?;
                let Some(line) = view.selected_line.and_then(|index| view.lines().get(index))
                else {
                    let address = function_entry(view);
                    return Some(ItemTarget::Function {
                        address,
                        name: self.function_name(address),
                    });
                };
                Some(ItemTarget::Line {
                    address: view
                        .selected_instruction
                        .or(line.source.as_ref().map(|span| span.address)),
                    text: line.copy_source().trim().to_owned(),
                })
            }
            Pane::Inspector if self.details.panel == DetailPanel::Disassembly => {
                let view = self.state.view.as_ref()?;
                let address = view.selected_instruction?;
                let instruction = view.loaded_instruction(address)?;
                Some(ItemTarget::Line {
                    address: Some(address),
                    text: format!(
                        "{}  {}  {}",
                        text::addr(address),
                        style::spaced_bytes(&instruction.bytes),
                        instruction.raw_text.as_deref().unwrap_or(&instruction.text)
                    ),
                })
            }
            Pane::Inspector => None,
        }
    }

    /// A function's name as the list shows it.
    fn function_name(&self, address: u64) -> String {
        self.state
            .binary
            .as_ref()
            .and_then(|binary| {
                let index = binary.functions.iter().position(|f| f.address == address)?;
                Some(binary.shown_name(index).to_owned())
            })
            .unwrap_or_else(|| format!("sub_{address:x}"))
    }

    /// Where an editor opened by a key goes: under the cursor row.
    fn cursor_anchor(&mut self, ctx: &egui::Context) -> Option<Pos2> {
        match self.panes.focus {
            Pane::Functions => None,
            Pane::Pseudocode => {
                let line = self.state.view.as_ref()?.selected_line?;
                let row = line + self.panes.plate_rows;
                Some(self.panes.pseudo?.row_rect(ctx, row)?.left_bottom())
            }
            Pane::Inspector => {
                let view = self.state.view.as_ref()?;
                let address = view.selected_instruction?;
                let index = view
                    .instructions
                    .iter()
                    .position(|instruction| instruction.address == address)?;
                let row = *self.listing_rows().get(index)?;
                Some(self.panes.disasm?.row_rect(ctx, row)?.left_bottom())
            }
        }
    }

    /// The branch, call or memory target of the cursor's instruction (a
    /// pseudocode line's call or branch, or the disassembly's cursor).
    fn cursor_branch(&self) -> Option<u64> {
        let view = self.state.view.as_ref()?;
        if self.panes.focus == Pane::Pseudocode
            && let Some(line) = view.selected_line.and_then(|index| view.lines().get(index))
        {
            // The first known name on the line that leads elsewhere (a
            // call); not a bare number, which may be a constant.
            let entry = function_entry(view);
            let call = shown_text(line)
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .filter_map(|word| self.panes.names.map.get(word).copied())
                .find(|address| *address != entry);
            if call.is_some() {
                return call;
            }
        }
        let instruction = view.exact_instruction(view.selected_instruction?)?;
        disassembly::tokenize(instruction.address, &instruction.text)
            .into_iter()
            .find_map(|token| match token.kind {
                TokenKind::Target(target) => Some(target),
                _ => None,
            })
    }

    /// N, ;, X or Enter: `action` on the item under the cursor.
    pub(crate) fn key_item(&mut self, ctx: &egui::Context, action: ItemAction) {
        // The inspector's lists have rows, not a code cursor: Enter and X
        // act on the selected row.
        if self.panes.focus == Pane::Inspector
            && self.details.panel == DetailPanel::Changes
            && action == ItemAction::Follow
            && self.details.changes.press_confirm()
        {
            return;
        }
        if self.panes.focus == Pane::Inspector
            && matches!(
                self.details.panel,
                DetailPanel::Strings
                    | DetailPanel::References
                    | DetailPanel::Changes
                    | DetailPanel::Classes
                    | DetailPanel::Globals
                    | DetailPanel::Diff
                    | DetailPanel::Types
            )
        {
            let key = match action {
                ItemAction::Follow => Some(ListKey::Follow),
                ItemAction::Xrefs => Some(ListKey::Xrefs),
                _ => None,
            };
            if let Some(key) = key {
                self.input.list_keys.push(key);
                return;
            }
        }
        if action == ItemAction::SetType && self.set_type_in_inspector(ctx) {
            return;
        }
        let Some(target) = self.cursor_item() else {
            crate::theme::widgets::flash(ctx, "Select a function or instruction first");
            return;
        };
        match action {
            ItemAction::Rename | ItemAction::Comment => {
                let anchor = self.cursor_anchor(ctx);
                // A line without an address comments the cursor.
                if !self.handle_item_at(action, &target, anchor)
                    && action == ItemAction::Comment
                    && let Some(address) = self.current_address()
                {
                    self.handle_item_at(action, ItemTarget::Address(address), anchor);
                }
            }
            ItemAction::Follow => match &target {
                ItemTarget::Function { .. }
                | ItemTarget::Name {
                    address: Some(_), ..
                } => self.item_action(ctx, ItemAction::Follow, target),
                _ => match self.cursor_branch() {
                    Some(address) => self.follow_address(address),
                    None => widgets::flash(ctx, "Nothing to follow here"),
                },
            },
            other => self.item_action(ctx, other, target),
        }
    }

    /// Copy the open function: its pseudocode as shown (with comments),
    /// else its listing, as Copy does with the function list focused.
    pub(crate) fn copy_function(&self, ctx: &egui::Context) {
        if self.state.view.is_none() {
            return;
        }
        match self.function_copy() {
            Some(copied) => select::copy_text(ctx, copied.text, copied.notice),
            None => widgets::flash(ctx, "No code to copy yet"),
        }
    }

    /// The address Copy Address copies: the selected instruction, else the
    /// bytes on show, else the function.
    pub(super) fn current_address(&self) -> Option<u64> {
        if let Some(view) = &self.state.view
            && let Some(address) = view.selected_instruction
        {
            return Some(address);
        }
        if let Some(bytes) = self.details.hex_override {
            return Some(bytes.address);
        }
        self.state.view.as_ref().map(function_entry)
    }

    pub(super) fn ask_agent_prompt(&self) -> Option<String> {
        self.location_prompt(function_entry(self.state.view.as_ref()?), true)
    }

    /// Clipboard prompts are user instructions. Only validated identifiers
    /// and numeric coordinates may cross this boundary.
    pub(super) fn location_prompt(&self, address: u64, include_lines: bool) -> Option<String> {
        use crate::mcp::session::{valid_binary_id, valid_session_id};

        let session = self.session.id.as_deref().filter(|s| valid_session_id(s))?;
        let binary = self.binary_id().filter(|s| valid_binary_id(s))?;
        let lines = include_lines
            .then(|| self.session_focus()?.lines)
            .flatten()
            .map_or_else(String::new, |lines| {
                format!(", pseudocode lines {}–{}", lines.start + 1, lines.end)
            });
        Some(format!(
            "In Zword session {session}, explain binary {binary} at {address:#x}{lines}."
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::{
        AnnotationTarget, Decompilation, FunctionRow, Instruction, PseudoLine, SourceSpan,
    };
    use crate::views::annotation::EditorFields;

    /// A tab that looks loaded, without a server: seven functions of 0x20
    /// bytes from 0x1000, `main` first.
    fn loaded() -> Tab {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let rows: Vec<FunctionRow> = (0..7)
            .map(|i| FunctionRow {
                address: 0x1000 + i * 0x100,
                name: (i == 0).then(|| "main".to_owned()),
                size: Some(0x20),
                ..Default::default()
            })
            .collect();
        let total = rows.len();
        tab.state.apply(crate::worker::Event::FunctionsPage {
            generation: 1,
            page: crate::mcp::tools::FunctionPage {
                status: crate::mcp::tools::Status::Complete,
                binary_id: Some("a".repeat(64)),
                rows,
                total: Some(total),
                ..Default::default()
            },
        });
        tab.state.apply(crate::worker::Event::FunctionsDone {
            generation: 1,
            elapsed: Default::default(),
        });
        tab.state.refresh_filter();
        tab
    }

    /// Open `main` with eight 4-byte instructions.
    fn with_instructions(tab: &mut Tab) {
        tab.select(0x1000);
        fill(tab);
    }

    /// Give the open function eight 4-byte instructions.
    fn fill(tab: &mut Tab) {
        let view = tab.state.view.as_mut().unwrap();
        view.disasm_loading = false;
        view.instructions = (0..8)
            .map(|i| Instruction {
                address: 0x1000 + i * 4,
                size: 4,
                bytes: "1f2003d5".into(),
                text: "nop".into(),
                raw_text: None,
                block: Some(0x1000),
            })
            .collect();
    }

    fn key(key: Key, modifiers: Modifiers) -> Event {
        Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    /// One frame of the tab's keys with `events`.
    fn frame(ctx: &egui::Context, tab: &mut Tab, events: Vec<Event>) {
        let input = egui::RawInput {
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| tab.handle_input(ui.ctx()));
        output.textures_delta.clear();
    }

    #[test]
    fn commands_reveal_their_target_even_when_hidden() {
        let mut tab = loaded();
        let ctx = egui::Context::default();
        rails::set(&ctx, Rail::Functions, false);
        tab.run_command(&ctx, Command::Find);
        assert!(rails::shown(&ctx, Rail::Functions));
        tab.details.panel = DetailPanel::Strings;
        rails::set(&ctx, Rail::Inspector, false);
        tab.run_command(&ctx, Command::Find);
        assert!(rails::shown(&ctx, Rail::Inspector));
        tab.panes.graph_main = true;
        tab.run_command(&ctx, Command::Pseudocode);
        assert!(!tab.panes.graph_main);
    }

    #[test]
    fn cursor_steps_stay_in_bounds() {
        use CursorKey::*;
        assert_eq!(Down.step(None, 0, 0, 10), None);
        assert_eq!(Down.step(None, 4, 10, 3), Some(4));
        assert_eq!(Down.step(None, 40, 10, 3), Some(9));
        assert_eq!(End.step(None, 4, 10, 3), Some(9));
        assert_eq!(Home.step(Some(7), 0, 10, 3), Some(0));
        assert_eq!(Up.step(Some(0), 0, 10, 3), Some(0));
        assert_eq!(Down.step(Some(9), 0, 10, 3), Some(9));
        assert_eq!(Down.step(Some(3), 0, 10, 3), Some(4));
        assert_eq!(PageDown.step(Some(3), 0, 10, 3), Some(6));
        assert_eq!(PageDown.step(Some(8), 0, 10, 3), Some(9));
        assert_eq!(PageUp.step(Some(2), 0, 10, 3), Some(0));
        assert_eq!(
            PageUp.step(Some(7), 0, 10, 0),
            Some(6),
            "a page is a row at least"
        );
        // A cursor past the end (rows went away) comes back in range.
        assert_eq!(Up.step(Some(50), 0, 10, 3), Some(8));
    }

    #[test]
    fn browsing_the_list_adds_one_back_entry_and_waits_to_decompile() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        tab.select(0x1000);
        assert!(tab.back.is_empty());
        let first = tab.selection();
        assert_ne!(first, 0, "a click decompiles at once");
        for _ in 0..5 {
            tab.move_cursor(&ctx, CursorKey::Down);
        }
        assert_eq!(tab.state.selected_function, Some(0x1500));
        assert_eq!(tab.back.len(), 1, "one Back entry for the run");
        assert_eq!(tab.selection(), 0, "no decompile while the keys move");
        assert!(tab.nav.pending.is_some());
        // The keys rest: the decompile starts.
        tab.nav.pending = Some((0x1500, std::time::Instant::now()));
        tab.poll_browse(&ctx);
        assert!(tab.selection() > first);
        assert!(tab.nav.pending.is_none());
        // Back returns to where browsing started.
        tab.history(true);
        assert_eq!(tab.state.selected_function, Some(0x1000));
        assert_eq!(tab.forward.len(), 1);
        // Browsing again starts a new run with its own entry.
        tab.move_cursor(&ctx, CursorKey::End);
        assert_eq!(tab.state.selected_function, Some(0x1600));
        assert_eq!(tab.back.len(), 1);
        assert!(tab.forward.is_empty());
        tab.move_cursor(&ctx, CursorKey::Home);
        assert_eq!(tab.state.selected_function, Some(0x1000));
        // A click navigates as before: a Back entry of its own.
        tab.select(0x1200);
        assert_eq!(tab.back.len(), 2);
        assert!(tab.nav.pending.is_none());
    }

    #[test]
    fn disassembly_keys_move_the_instruction_not_the_function() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        with_instructions(&mut tab);
        tab.panes.focus = Pane::Inspector;
        tab.details.panel = DetailPanel::Disassembly;
        tab.state.view.as_mut().unwrap().select_instruction(0x1004);
        for _ in 0..3 {
            tab.move_cursor(&ctx, CursorKey::Down);
        }
        let view = tab.state.view.as_ref().unwrap();
        assert_eq!(view.selected_instruction, Some(0x1010));
        assert_eq!(tab.state.selected_function, Some(0x1000));
        assert!(tab.back.is_empty(), "cursor moves are not history");
        tab.move_cursor(&ctx, CursorKey::End);
        assert_eq!(
            tab.state.view.as_ref().unwrap().selected_instruction,
            Some(0x101c)
        );
        tab.move_cursor(&ctx, CursorKey::Down);
        assert_eq!(
            tab.state.view.as_ref().unwrap().selected_instruction,
            Some(0x101c)
        );
        tab.move_cursor(&ctx, CursorKey::Home);
        tab.move_cursor(&ctx, CursorKey::Up);
        assert_eq!(
            tab.state.view.as_ref().unwrap().selected_instruction,
            Some(0x1000)
        );
        // Another inspector view takes no cursor keys.
        tab.details.panel = DetailPanel::Strings;
        tab.move_cursor(&ctx, CursorKey::Down);
        assert_eq!(
            tab.state.view.as_ref().unwrap().selected_instruction,
            Some(0x1000)
        );
    }

    #[test]
    fn tab_cycles_panes_and_escape_goes_back() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        with_instructions(&mut tab);
        assert_eq!(tab.panes.focus, Pane::Functions);
        frame(&ctx, &mut tab, vec![key(Key::Tab, Modifiers::NONE)]);
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
        frame(&ctx, &mut tab, vec![key(Key::Tab, Modifiers::NONE)]);
        assert_eq!(tab.panes.focus, Pane::Inspector);
        frame(&ctx, &mut tab, vec![key(Key::Tab, Modifiers::SHIFT)]);
        assert_eq!(tab.panes.focus, Pane::Pseudocode);

        // Follow a callee, then Escape returns.
        tab.follow_address(0x1300);
        assert_eq!(tab.state.selected_function, Some(0x1300));
        frame(&ctx, &mut tab, vec![key(Key::Escape, Modifiers::NONE)]);
        assert_eq!(tab.state.selected_function, Some(0x1000));
        // Escape in the Changes view cancels a Revert All waiting there
        // first, and goes Back only the next time.
        tab.follow_address(0x1300);
        tab.panes.focus = Pane::Inspector;
        tab.details.panel = DetailPanel::Changes;
        tab.details.changes.ask_to_confirm_for_test();
        frame(&ctx, &mut tab, vec![key(Key::Escape, Modifiers::NONE)]);
        assert_eq!(tab.state.selected_function, Some(0x1300));
        assert!(!tab.details.changes.cancel_confirm(), "cancelled");
        frame(&ctx, &mut tab, vec![key(Key::Escape, Modifiers::NONE)]);
        assert_eq!(tab.state.selected_function, Some(0x1000));
        tab.panes.focus = Pane::Pseudocode;
        tab.details.panel = DetailPanel::Disassembly;
        // Escape that a text field had is the field's.
        tab.follow_address(0x1300);
        tab.input.text_focus = true;
        frame(&ctx, &mut tab, vec![key(Key::Escape, Modifiers::NONE)]);
        assert_eq!(tab.state.selected_function, Some(0x1300));
        // Down in the focused disassembly moves the instruction.
        tab.input.text_focus = false;
        tab.history(true);
        fill(&mut tab);
        let view = tab.state.view.as_mut().unwrap();
        view.select_instruction(0x1000);
        tab.panes.focus = Pane::Inspector;
        frame(&ctx, &mut tab, vec![key(Key::ArrowDown, Modifiers::NONE)]);
        assert_eq!(
            tab.state.view.as_ref().unwrap().selected_instruction,
            Some(0x1004)
        );
        // With a modifier the arrows are someone else's.
        frame(
            &ctx,
            &mut tab,
            vec![key(Key::ArrowDown, Modifiers::COMMAND)],
        );
        assert_eq!(
            tab.state.view.as_ref().unwrap().selected_instruction,
            Some(0x1004)
        );
    }

    /// One frame of the tab's keys; returns the presses left for the
    /// views drawn after it.
    fn left_over(ctx: &egui::Context, tab: &mut Tab, events: Vec<Event>) -> usize {
        let input = egui::RawInput {
            events,
            ..Default::default()
        };
        let mut left = 0;
        let mut output = ctx.run_ui(input, |ui| {
            tab.handle_input(ui.ctx());
            left = pressed(ui.ctx()).len();
        });
        output.textures_delta.clear();
        left
    }

    #[test]
    fn a_pane_without_a_cursor_leaves_the_keys_to_its_view() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        with_instructions(&mut tab);
        // The Hex view pages its dump with PgUp, PgDn, Home and End.
        tab.panes.focus = Pane::Inspector;
        tab.details.panel = DetailPanel::Hex;
        for page in [Key::PageDown, Key::PageUp, Key::Home, Key::End] {
            assert_eq!(
                left_over(&ctx, &mut tab, vec![key(page, Modifiers::NONE)]),
                1
            );
        }
        assert_eq!(tab.state.selected_function, Some(0x1000));
        assert!(tab.back.is_empty(), "the list did not browse");
        // The disassembly takes them.
        tab.details.panel = DetailPanel::Disassembly;
        assert_eq!(
            left_over(&ctx, &mut tab, vec![key(Key::PageDown, Modifiers::NONE)]),
            0
        );
        // A failed file has no functions: its dump in the centre pages.
        let mut empty = Tab::new(&ctx, LaunchOptions::default());
        assert_eq!(
            left_over(&ctx, &mut empty, vec![key(Key::PageDown, Modifiers::NONE)]),
            1
        );
    }

    #[test]
    fn an_open_log_window_keeps_tab_and_escape_but_not_the_cursor_keys() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        with_instructions(&mut tab);
        tab.panes.focus = Pane::Inspector;
        tab.details.panel = DetailPanel::Disassembly;
        tab.state.view.as_mut().unwrap().select_instruction(0x1000);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 600.0));
        let run = |tab: &mut Tab, events: Vec<Event>, pointer: egui::Pos2| {
            let mut all = vec![Event::PointerMoved(pointer)];
            all.extend(events);
            let input = egui::RawInput {
                screen_rect: Some(screen),
                events: all,
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                tab.handle_input(ui.ctx());
                egui::Window::new("Log")
                    .fixed_pos(egui::pos2(500.0, 400.0))
                    .show(ui.ctx(), |ui| ui.label("log line"));
            });
            output.textures_delta.clear();
        };
        let away = egui::pos2(100.0, 100.0);
        run(&mut tab, Vec::new(), away);
        run(&mut tab, Vec::new(), away);
        run(&mut tab, vec![key(Key::ArrowDown, Modifiers::NONE)], away);
        let selected = |tab: &Tab| tab.state.view.as_ref().unwrap().selected_instruction;
        assert_eq!(selected(&tab), Some(0x1004), "the panes keep the arrows");
        run(&mut tab, vec![key(Key::Tab, Modifiers::NONE)], away);
        assert_eq!(tab.panes.focus, Pane::Inspector, "Tab is the window's");
        // Over the window the keys are the window's.
        let over = egui::pos2(520.0, 420.0);
        run(&mut tab, Vec::new(), over);
        run(&mut tab, vec![key(Key::ArrowDown, Modifiers::NONE)], over);
        assert_eq!(selected(&tab), Some(0x1004));
    }

    #[test]
    fn space_remembers_the_view_it_replaced() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        with_instructions(&mut tab);
        tab.details.panel = DetailPanel::Strings;
        frame(&ctx, &mut tab, vec![key(Key::Space, Modifiers::NONE)]);
        assert_eq!(tab.details.panel, DetailPanel::Graph);
        frame(&ctx, &mut tab, vec![key(Key::Space, Modifiers::NONE)]);
        assert_eq!(tab.details.panel, DetailPanel::Strings);
        // From the graph with nothing remembered: the disassembly.
        tab.details.panel = DetailPanel::Graph;
        tab.toggle_graph();
        assert_eq!(tab.details.panel, DetailPanel::Disassembly);
    }

    #[test]
    fn bookmarks_go_to_the_cursor() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        with_instructions(&mut tab);
        assert_eq!(tab.bookmark_target(), Some((0x1000, "main".to_owned())));
        tab.state.view.as_mut().unwrap().select_instruction(0x1008);
        assert_eq!(tab.bookmark_target(), Some((0x1008, "main+0x8".to_owned())));
        // A chunk before the entry, listed with the open function, is named
        // from it, even when the function list puts it in a neighbour.
        tab.state.view.as_mut().unwrap().instructions.insert(
            0,
            Instruction {
                address: 0x0ffc,
                size: 4,
                bytes: "1f2003d5".into(),
                text: "nop".into(),
                raw_text: None,
                block: Some(0x0ffc),
            },
        );
        assert_eq!(tab.address_label(0x0ffc), "main-0x4");
        assert_eq!(tab.address_label(0x1104), "sub_1100+0x4");
        assert_eq!(tab.address_label(0x9000), "0x9000");
        // The item menu's Bookmark opens the editor at the item.
        tab.item_action(&ctx, ItemAction::Bookmark, ItemTarget::Address(0x100c));
        assert_eq!(tab.details.panel, DetailPanel::Bookmarks);
        // Open in Hex shows the item's bytes, with history.
        let before = tab.back.len();
        tab.item_action(&ctx, ItemAction::OpenInHex, ItemTarget::Address(0x1010));
        assert_eq!(tab.details.panel, DetailPanel::Hex);
        assert_eq!(tab.details.hex_override.map(|r| r.address), Some(0x1010));
        assert_eq!(tab.back.len(), before + 1);
        // Show in Graph selects the instruction under the graph.
        tab.item_action(&ctx, ItemAction::ShowInGraph, ItemTarget::Address(0x1104));
        assert_eq!(tab.details.panel, DetailPanel::Graph);
        assert_eq!(tab.state.selected_function, Some(0x1100));
    }

    /// The open function's annotation target and fields, if the editor is
    /// open.
    fn editor(tab: &Tab) -> Option<(AnnotationTarget, EditorFields)> {
        let editor = &tab.details.annotation;
        Some((editor.target()?.clone(), editor.fields()))
    }

    /// Give the open function pseudocode: `count = 0;` citing 0x1004, and a
    /// call of `sub_1300` citing the `bl` at 0x1008.
    fn with_pseudocode(tab: &mut Tab) {
        let view = tab.state.view.as_mut().unwrap();
        let span = |address| SourceSpan {
            address,
            size: 4,
            bytes: "1f2003d5".into(),
        };
        view.decompilation = Some(Decompilation {
            address: Some(0x1000),
            lines: vec![
                PseudoLine {
                    text: "count = 0;".into(),
                    source: Some(span(0x1004)),
                    ..Default::default()
                },
                PseudoLine {
                    text: "sub_1300(count);".into(),
                    source: Some(span(0x1008)),
                    call_sites: vec![span(0x1008)],
                    ..Default::default()
                },
            ],
            ..Default::default()
        });
        view.instructions[2].text = "bl 0x1300".into();
    }

    #[test]
    fn n_on_a_function_opens_the_rename_editor() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        tab.select(0x1200);
        assert_eq!(tab.panes.focus, Pane::Functions);
        assert!(tab.run_command(&ctx, Command::Rename));
        assert_eq!(
            editor(&tab),
            Some((AnnotationTarget::Function(0x1200), EditorFields::Name))
        );
        assert!(tab.modal_open(), "the editor takes the keyboard");
        // ; on the same row edits the function's comment.
        let mut tab = loaded();
        tab.select(0x1000);
        tab.run_command(&ctx, Command::Comment);
        assert_eq!(
            editor(&tab),
            Some((AnnotationTarget::Function(0x1000), EditorFields::Comment))
        );
    }

    #[test]
    fn the_ida_keys_act_on_the_pseudocode_cursor() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        with_instructions(&mut tab);
        with_pseudocode(&mut tab);
        tab.panes.focus = Pane::Pseudocode;
        // No line yet: the open function.
        assert_eq!(
            tab.cursor_item(),
            Some(ItemTarget::Function {
                address: 0x1000,
                name: "main".into()
            })
        );
        tab.state.view.as_mut().unwrap().select_line(0);
        // The marked word on the cursor line: a local.
        tab.input.marked = Some("count".into());
        tab.run_command(&ctx, Command::Rename);
        assert_eq!(
            editor(&tab),
            Some((
                AnnotationTarget::Local {
                    function: 0x1000,
                    name: "count".into()
                },
                EditorFields::Name
            ))
        );
        // A marked word elsewhere: the line, which comments its address.
        tab.details.annotation = Default::default();
        tab.input.marked = Some("absent".into());
        tab.run_command(&ctx, Command::Comment);
        assert_eq!(
            editor(&tab),
            Some((
                AnnotationTarget::AddressComment(0x1004),
                EditorFields::Comment
            ))
        );
        // Copy Line copies the line as shown.
        tab.details.annotation = Default::default();
        assert_eq!(
            tab.cursor_line(),
            Some(ItemTarget::Line {
                address: Some(0x1004),
                text: "count = 0;".into()
            })
        );
        // Enter on the call line follows the call.
        tab.state.view.as_mut().unwrap().select_line(1);
        tab.input.marked = None;
        tab.run_command(&ctx, Command::Follow);
        assert_eq!(tab.state.selected_function, Some(0x1300));
        assert_eq!(tab.back.len(), 1, "a followed call is history");
    }

    #[test]
    fn enter_follows_the_disassembly_cursor_and_x_shows_references() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        with_instructions(&mut tab);
        with_pseudocode(&mut tab);
        // A pseudocode line with a call and no marked word: Enter follows
        // the call's name, not the number on the line.
        tab.panes.focus = Pane::Pseudocode;
        tab.panes.names.map.insert("sub_1300".into(), 0x1300);
        tab.state.view.as_mut().unwrap().select_line(1);
        tab.run_command(&ctx, Command::Follow);
        assert_eq!(tab.state.selected_function, Some(0x1300));
        tab = loaded();
        with_instructions(&mut tab);
        with_pseudocode(&mut tab);
        tab.panes.focus = Pane::Inspector;
        tab.details.panel = DetailPanel::Disassembly;
        // A plain instruction: nothing to follow, nothing moves.
        tab.state.view.as_mut().unwrap().select_instruction(0x1000);
        tab.run_command(&ctx, Command::Follow);
        assert_eq!(tab.state.selected_function, Some(0x1000));
        assert!(tab.back.is_empty());
        // X: the references of the item.
        tab.run_command(&ctx, Command::Xrefs);
        assert_eq!(tab.details.panel, DetailPanel::References);
        // The bl: Enter goes to its target.
        tab.details.panel = DetailPanel::Disassembly;
        tab.state.view.as_mut().unwrap().select_instruction(0x1008);
        assert!(matches!(
            tab.cursor_item(),
            Some(ItemTarget::Line { address: Some(0x1008), ref text }) if text.ends_with("bl 0x1300")
        ));
        tab.run_command(&ctx, Command::Follow);
        assert_eq!(tab.state.selected_function, Some(0x1300));
    }

    #[test]
    fn enter_and_x_in_an_inspector_list_act_on_its_row() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        with_instructions(&mut tab);
        with_pseudocode(&mut tab);
        tab.panes.focus = Pane::Inspector;
        for panel in [
            DetailPanel::Strings,
            DetailPanel::References,
            DetailPanel::Changes,
        ] {
            tab.details.panel = panel;
            tab.run_command(&ctx, Command::Xrefs);
            tab.run_command(&ctx, Command::Follow);
            assert_eq!(tab.input.list_keys, [ListKey::Xrefs, ListKey::Follow]);
            assert_eq!(tab.details.panel, panel, "the list, not the cursor item");
            assert_eq!(tab.state.selected_function, Some(0x1000));
            tab.input.list_keys.clear();
        }
        // A Revert All waiting in the Changes view takes Enter.
        tab.details.panel = DetailPanel::Changes;
        tab.details.changes.ask_to_confirm_for_test();
        tab.run_command(&ctx, Command::Follow);
        assert!(tab.input.list_keys.is_empty());
        assert!(
            tab.details.changes.cancel_confirm(),
            "answered when the view next draws, not followed"
        );
        // The disassembly has a cursor: X is its item's references.
        tab.details.panel = DetailPanel::Disassembly;
        tab.state.view.as_mut().unwrap().select_instruction(0x1000);
        tab.run_command(&ctx, Command::Xrefs);
        assert!(tab.input.list_keys.is_empty());
        assert_eq!(tab.details.panel, DetailPanel::References);
    }

    #[test]
    fn copy_function_and_opcode_bytes() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut tab = loaded();
        with_instructions(&mut tab);
        with_pseudocode(&mut tab);
        let mut output = ctx.run_ui(Default::default(), |ui| {
            tab.run_command(ui.ctx(), Command::CopyFunction);
        });
        output.textures_delta.clear();
        let copied: Vec<String> = output
            .platform_output
            .commands
            .iter()
            .filter_map(|command| match command {
                egui::OutputCommand::CopyText(text) => Some(text.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(copied, ["count = 0;\nsub_1300(count);"]);
        // The same text and notice as Copy with the function list focused.
        assert_eq!(
            widgets::flash_text(&ctx).as_deref(),
            Some("Copied main: 2 lines")
        );
        tab.panes.focus = Pane::Functions;
        assert_eq!(
            tab.selection_text().map(|copied| copied.text).as_deref(),
            Some(copied[0].as_str())
        );
        // A function with no pseudocode copies its listing.
        tab.state.view.as_mut().unwrap().decompilation = None;
        let copied = tab.function_copy().expect("the listing");
        assert!(copied.text.lines().count() > 0);
        assert!(copied.notice.ends_with("instructions") || copied.notice.ends_with("instruction"));
        // It is the text the listing's own Copy Function takes: the
        // function's label row first, the bytes as the listing shows them.
        let listing_copy = |tab: &Tab| {
            let view = tab.state.view.as_ref().unwrap();
            let context = tab.listing_context();
            let names = |address| context.name(address);
            let comments = |address| context.comment(address).map(str::to_owned);
            let listing = disassembly::Listing::build(&view.instructions, function_entry(view));
            let shown = disassembly::ListingContext {
                names: &names,
                comments: &comments,
                show_bytes: tab.opcode_bytes(),
                addr_width: tab.addr_width(),
            };
            disassembly::function_copy(&listing, &view.instructions, &shown)
                .unwrap()
                .0
        };
        assert_eq!(copied.text, listing_copy(&tab));
        assert!(copied.text.lines().next().unwrap().ends_with(':'));
        // View > Opcode Bytes hides and shows the byte column.
        let mut state = MenuState::default();
        tab.fill_menu_state(&mut state);
        assert!(state.opcode_bytes);
        tab.run_command(&ctx, Command::ToggleOpcodeBytes);
        assert!(!tab.opcode_bytes());
        tab.fill_menu_state(&mut state);
        assert!(!state.opcode_bytes);
        // Copied without the byte column, as the listing then shows it.
        let hidden = tab.function_copy().expect("the listing").text;
        assert_eq!(hidden, listing_copy(&tab));
        assert!(hidden.lines().count() == copied.text.lines().count() && hidden != copied.text);
    }

    #[test]
    fn analyze_in_the_menu_follows_can_analyze() {
        let tab = loaded();
        let mut state = MenuState::default();
        tab.fill_menu_state(&mut state);
        assert_eq!(state.can_analyze, tab.can_analyze());
        // A file the engine did not open (no binary): never.
        let ctx = egui::Context::default();
        let empty = Tab::new(&ctx, LaunchOptions::default());
        let mut state = MenuState::default();
        empty.fill_menu_state(&mut state);
        assert!(!state.can_analyze);
    }

    #[test]
    fn a_hidden_sidebar_gives_its_keys_to_the_code() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        with_instructions(&mut tab);
        assert_eq!(tab.panes.focus, Pane::Functions);
        rails::set(&ctx, Rail::Functions, false);
        frame(&ctx, &mut tab, Vec::new());
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
        // Shift+Tab passes over the hidden inspector too.
        rails::set(&ctx, Rail::Inspector, false);
        frame(&ctx, &mut tab, vec![key(Key::Tab, Modifiers::SHIFT)]);
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
        // Tab in the pseudocode asks for the disassembly: the inspector
        // shows again with it.
        frame(&ctx, &mut tab, vec![key(Key::Tab, Modifiers::NONE)]);
        assert_eq!(tab.panes.focus, Pane::Inspector);
        assert!(rails::shown(&ctx, Rail::Inspector));
        assert_eq!(tab.details.panel, DetailPanel::Disassembly);
        // Picking an inspector view shows the inspector again.
        rails::set(&ctx, Rail::Inspector, false);
        tab.run_command(&ctx, Command::ShowBookmarks);
        assert!(rails::shown(&ctx, Rail::Inspector));
        assert_eq!(tab.details.panel, DetailPanel::Bookmarks);
        // An inspector folded to its strip (a narrow window) is passed
        // over too, and gives the keys back.
        rails::set(&ctx, Rail::Functions, true);
        tab.panes.focus = Pane::Inspector;
        let narrow = crate::pane_layout::plan(&ctx, 800.0, true);
        assert_eq!(narrow.inspector, crate::pane_layout::Fit::Folded);
        frame(&ctx, &mut tab, Vec::new());
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
        frame(&ctx, &mut tab, vec![key(Key::Tab, Modifiers::SHIFT)]);
        assert_eq!(tab.panes.focus, Pane::Functions);
        frame(&ctx, &mut tab, vec![key(Key::Tab, Modifiers::SHIFT)]);
        assert_eq!(tab.panes.focus, Pane::Pseudocode, "past the strip");
        // Picking an inspector view opens it from its strip.
        tab.run_command(&ctx, Command::Panel(DetailPanel::Strings));
        let opened = crate::pane_layout::plan(&ctx, 800.0, true);
        assert!(matches!(
            opened.inspector,
            crate::pane_layout::Fit::Shown { .. }
        ));
        assert_eq!(opened.functions, crate::pane_layout::Fit::Folded);
        crate::pane_layout::plan(&ctx, 1440.0, true);
        frame(&ctx, &mut tab, vec![key(Key::Tab, Modifiers::NONE)]);
        assert_eq!(tab.panes.focus, Pane::Inspector, "open again");
    }

    #[test]
    fn an_app_dialog_in_front_keeps_the_cursor_keys_from_the_panes() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut tab = loaded();
        with_instructions(&mut tab);
        tab.panes.focus = Pane::Inspector;
        tab.details.panel = DetailPanel::Disassembly;
        tab.state.view.as_mut().unwrap().select_instruction(0x1000);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 600.0));
        let selected = |tab: &Tab| tab.state.view.as_ref().unwrap().selected_instruction;
        for title in ["Settings", "Keyboard Shortcuts", "About Zword"] {
            let run = |tab: &mut Tab, events: Vec<Event>| {
                // The pointer is away from the dialog, over the panes.
                let mut all = vec![Event::PointerMoved(egui::pos2(20.0, 580.0))];
                all.extend(events);
                let input = egui::RawInput {
                    screen_rect: Some(screen),
                    events: all,
                    ..Default::default()
                };
                let mut output = ctx.run_ui(input, |ui| {
                    tab.handle_input(ui.ctx());
                    widgets::dialog(title).show(ui.ctx(), |ui| ui.label("contents"));
                });
                output.textures_delta.clear();
            };
            run(&mut tab, Vec::new());
            run(&mut tab, Vec::new());
            for cursor in [Key::ArrowDown, Key::PageDown, Key::End] {
                run(&mut tab, vec![key(cursor, Modifiers::NONE)]);
                assert_eq!(selected(&tab), Some(0x1000), "{title}: {cursor:?}");
            }
            run(&mut tab, vec![key(Key::Space, Modifiers::NONE)]);
            assert_eq!(tab.details.panel, DetailPanel::Disassembly, "{title}");
        }
        // Closed: the keys are the panes' again.
        frame(&ctx, &mut tab, Vec::new());
        frame(&ctx, &mut tab, vec![key(Key::ArrowDown, Modifiers::NONE)]);
        assert_eq!(selected(&tab), Some(0x1004));
    }
}
