// theme-lint: 0
//! Find in the code views: the find bar of the pseudocode and of the
//! disassembly (⌘F while one of them has the keys, or Edit > Find in View).
//!
//! The tab keeps the query and which bars are open; it draws a bar under
//! its pane's header and hands the pane the compiled query
//! ([`find::publish`]). The pane finds, marks and steps through its own
//! matches ([`find::matches`]) and reports the count back.
//!
//! Keys: Enter and Shift+Enter in the field step forward and back; ⌘G
//! steps forward (⇧⌘G back) while the focused pane's bar is open, in place
//! of Go to Address; Escape in the field, or in the pane while its bar is
//! open, closes the bar. Elsewhere ⌘F keeps filtering the function list
//! (or the strings).

use std::sync::Arc;

use super::*;

use super::panes::Pane;
use crate::views::find::{self, Matcher, Step};

/// A code pane with a find bar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FindPane {
    Pseudocode,
    Disassembly,
}

impl FindPane {
    fn index(self) -> usize {
        self as usize
    }

    fn hint(self) -> &'static str {
        match self {
            FindPane::Pseudocode => "Find in pseudocode",
            FindPane::Disassembly => "Find in disassembly",
        }
    }
}

/// The compiled query, kept while the text and options stay the same.
#[derive(Debug, Default)]
struct Compiled {
    /// Compiled from `query` and `options` (not yet, at first).
    done: bool,
    query: String,
    options: find::Options,
    /// `None` for an empty or invalid query.
    matcher: Option<Arc<Matcher>>,
    /// Why the query cannot be used (an invalid regex).
    error: Option<String>,
}

/// State of find in view, a field of [`Tab`]. One query for both bars, so
/// a search carries over between the pseudocode and the disassembly.
#[derive(Debug, Default)]
pub(super) struct FindState {
    bar: find::Bar,
    compiled: Compiled,
    /// Bumped when the query, its options or a bar's opening change what
    /// the panes look for.
    generation: u64,
    /// Which bars are open, by [`FindPane::index`].
    open: [bool; 2],
    /// Give the field the keyboard when the bar next draws.
    focus: [bool; 2],
    /// Steps asked for by key or menu, for the pane's next draw.
    steps: [Option<Step>; 2],
    /// Each bar's field, once drawn.
    fields: [Option<egui::Id>; 2],
}

impl FindState {
    /// Compile the query if it or its options changed; a change is a new
    /// generation.
    fn compile(&mut self) {
        let compiled = &self.compiled;
        if compiled.done && compiled.query == self.bar.query && compiled.options == self.bar.options
        {
            return;
        }
        let (matcher, error) = match Matcher::new(&self.bar.query, self.bar.options) {
            Ok(matcher) => (matcher.map(Arc::new), None),
            Err(error) => (None, Some(error)),
        };
        self.compiled = Compiled {
            done: true,
            query: self.bar.query.clone(),
            options: self.bar.options,
            matcher,
            error,
        };
        self.generation += 1;
    }

    /// The compiled matcher: `None` for an empty or invalid query.
    fn matcher(&self) -> Option<Arc<Matcher>> {
        self.compiled.matcher.clone()
    }

    /// Why the query cannot be used (an invalid regex).
    fn error(&self) -> Option<&str> {
        self.compiled.error.as_deref()
    }

    pub(super) fn is_open(&self, pane: FindPane) -> bool {
        self.open[pane.index()]
    }

    /// Whether the bar's field of `pane` has egui's keyboard focus.
    fn typing(&self, ctx: &egui::Context, pane: FindPane) -> bool {
        self.fields[pane.index()].is_some_and(|id| ctx.memory(|memory| memory.has_focus(id)))
    }
}

impl Tab {
    /// The code pane that has the keys and shows code: the pseudocode, or
    /// the inspector while it shows the disassembly. `None` with no
    /// function open, with the keys elsewhere, or with the graph in the
    /// centre in place of the pseudocode.
    pub(crate) fn find_pane(&self) -> Option<FindPane> {
        self.state.view.as_ref()?;
        match self.panes.focus {
            Pane::Pseudocode if !self.panes.graph_main => Some(FindPane::Pseudocode),
            Pane::Inspector if self.details.panel == DetailPanel::Disassembly => {
                Some(FindPane::Disassembly)
            }
            _ => None,
        }
    }

    /// Open the find bar in the focused code pane (the pseudocode when the
    /// keys are elsewhere), or give its field the keyboard again with the
    /// query selected. A word marked in the pseudocode becomes the query.
    /// With the graph in the centre, the centre goes back to the
    /// pseudocode so the bar can be seen.
    pub(crate) fn find_in_view(&mut self) {
        if self.state.view.is_none() {
            return;
        }
        let pane = self.find_pane().unwrap_or(FindPane::Pseudocode);
        if pane == FindPane::Pseudocode && self.panes.graph_main {
            self.toggle_graph_main();
        }
        // The pane with the bar takes the keys, so ⌘G steps and Escape
        // closes the bar after the field lets go of the keyboard.
        if pane == FindPane::Pseudocode {
            self.panes.focus = Pane::Pseudocode;
        }
        if pane == FindPane::Pseudocode
            && let Some(word) = self.input.marked.clone()
            && !self.find.is_open(pane)
        {
            self.find.bar.query = word;
        }
        let find = &mut self.find;
        find.open[pane.index()] = true;
        find.focus[pane.index()] = true;
        // Opening looks again from the cursor, even for the same query.
        find.compiled.done = false;
    }

    /// Close the focused code pane's find bar. False when it has none open
    /// (Escape then goes Back).
    pub(crate) fn close_find(&mut self) -> bool {
        match self.find_pane() {
            Some(pane) if self.find.is_open(pane) => {
                self.find.open[pane.index()] = false;
                true
            }
            _ => false,
        }
    }

    /// Whether Go to Address (⌘G) steps through the matches instead: the
    /// focused pane's bar is open and the command came from ⌘G (or the
    /// bar's field has the keyboard, where bare G types).
    pub(crate) fn find_takes_go_to(&self, ctx: &egui::Context) -> bool {
        let Some(pane) = self.find_pane() else {
            return false;
        };
        self.find.is_open(pane)
            && self.find.matcher().is_some()
            && (ctx.input(|input| input.modifiers.command) || self.find.typing(ctx, pane))
    }

    /// Step through the focused pane's matches: ⌘G forward, ⇧⌘G back (the
    /// menu's ⌘G also takes the shifted key).
    pub(crate) fn find_next(&mut self, ctx: &egui::Context) {
        let back = ctx.input(|input| input.modifiers.shift);
        if let Some(pane) = self.find_pane() {
            self.find.steps[pane.index()] = Some(if back { Step::Previous } else { Step::Next });
        }
    }

    /// Draw `pane`'s find bar (when open) under its header, and hand the
    /// pane its query for the rows drawn next in `ui`.
    pub(crate) fn find_bar(&mut self, ui: &mut Ui, pane: FindPane) {
        let has_keys = self.find_pane() == Some(pane);
        let index = pane.index();
        let find = &mut self.find;
        if !find.open[index] {
            find.steps[index] = None;
            find::publish(ui, None);
            return;
        }
        find.compile();
        let field = ui.scope_id().with(("find-field", index));
        find.fields[index] = Some(field);
        let focus = std::mem::take(&mut find.focus[index]);
        let summary = find::summary(ui, find.generation);
        let error = find.error().map(str::to_owned);
        let events = find::bar(
            ui,
            field,
            &mut find.bar,
            focus,
            pane.hint(),
            summary,
            error.as_deref(),
        );
        if events.close {
            find.open[index] = false;
            find.steps[index] = None;
            find::publish(ui, None);
            return;
        }
        if events.changed {
            find.compile();
        }
        let mut step = events.step.or(find.steps[index].take());
        if has_keys && ui.input_mut(|input| input.consume_shortcut(&find::PREVIOUS_ALT)) {
            step = Some(Step::Previous);
        }
        let query = find.matcher().map(|matcher| find::Query {
            matcher,
            generation: find.generation,
            step,
        });
        find::publish(ui, query);
    }

    /// The pane header's meta with the match count: "166 lines · 12
    /// matches" while `pane`'s bar has a query.
    pub(crate) fn find_meta(&self, ui: &Ui, pane: FindPane, meta: String) -> String {
        if !self.find.is_open(pane) || self.find.matcher().is_none() {
            return meta;
        }
        let Some(summary) = find::summary(ui, self.find.generation) else {
            return meta;
        };
        let count = find::Summary {
            current: None,
            ..summary
        }
        .label();
        if meta.is_empty() {
            count
        } else {
            format!("{meta} · {count}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::mcp::tools::{Decompilation, FunctionRow, PseudoLine};

    /// A tab that looks loaded, without a server, listing `main` at 0x1000.
    fn tab() -> Tab {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some("a".repeat(64));
        binary.functions = vec![FunctionRow {
            address: 0x1000,
            name: Some("main".into()),
            size: Some(0x20),
            ..Default::default()
        }];
        tab
    }

    /// Open `main` with three lines of pseudocode.
    fn open(tab: &mut Tab) {
        tab.state.begin_select(0x1000, 1);
        let view = tab.state.view.as_mut().unwrap();
        view.decompilation = Some(Decompilation {
            lines: ["int main() {", "  return 0x68;", "}"]
                .iter()
                .map(|text| PseudoLine {
                    text: (*text).into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        });
    }

    /// One frame of `ctx` with these modifiers held.
    fn held(ctx: &egui::Context, modifiers: egui::Modifiers) {
        let input = egui::RawInput {
            events: vec![egui::Event::ModifiersChanged(modifiers)],
            ..Default::default()
        };
        ctx.run_ui(input, |_| ()).textures_delta.clear();
    }

    #[test]
    fn find_opens_in_the_focused_code_pane_only_with_a_function() {
        let mut tab = tab();
        tab.find_in_view();
        assert!(!tab.find.is_open(FindPane::Pseudocode), "no function open");
        assert_eq!(tab.find_pane(), None);
        open(&mut tab);
        tab.panes.focus = Pane::Functions;
        assert_eq!(tab.find_pane(), None, "the list keeps ⌘F");
        tab.find_in_view();
        assert!(tab.find.is_open(FindPane::Pseudocode), "the menu opens it");
        assert_eq!(
            tab.find_pane(),
            Some(FindPane::Pseudocode),
            "the pseudocode takes the keys with its bar"
        );
        tab.panes.focus = Pane::Inspector;
        tab.details.panel = DetailPanel::Strings;
        assert_eq!(tab.find_pane(), None, "the strings keep ⌘F");
        tab.details.panel = DetailPanel::Disassembly;
        assert_eq!(tab.find_pane(), Some(FindPane::Disassembly));
        tab.find_in_view();
        assert!(tab.find.is_open(FindPane::Disassembly));
        assert!(tab.find.focus[FindPane::Disassembly.index()]);
    }

    #[test]
    fn the_graph_in_the_centre_has_no_find_bar_until_the_menu_asks() {
        let mut tab = tab();
        open(&mut tab);
        tab.toggle_graph_main();
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
        assert_eq!(tab.find_pane(), None, "the centre shows no text");
        assert!(!tab.close_find(), "Escape goes Back");
        tab.find_in_view();
        assert!(!tab.panes.graph_main, "Find in View shows the pseudocode");
        assert!(tab.find.is_open(FindPane::Pseudocode));
        assert_eq!(tab.find_pane(), Some(FindPane::Pseudocode));
    }

    #[test]
    fn a_marked_word_seeds_a_new_bar() {
        let mut tab = tab();
        open(&mut tab);
        tab.panes.focus = Pane::Pseudocode;
        tab.input.marked = Some("main".into());
        tab.find_in_view();
        assert_eq!(tab.find.bar.query, "main");
        tab.find.bar.query = "0x68".into();
        tab.find_in_view();
        assert_eq!(tab.find.bar.query, "0x68", "an open bar keeps its query");
    }

    #[test]
    fn escape_closes_the_focused_bar_before_going_back() {
        let mut tab = tab();
        open(&mut tab);
        tab.panes.focus = Pane::Pseudocode;
        assert!(!tab.close_find());
        tab.find_in_view();
        tab.panes.focus = Pane::Functions;
        assert!(!tab.close_find(), "only the focused pane's bar");
        tab.panes.focus = Pane::Pseudocode;
        assert!(tab.close_find());
        assert!(!tab.find.is_open(FindPane::Pseudocode));
        assert!(!tab.close_find());
    }

    #[test]
    fn go_to_steps_only_while_the_bar_is_open_with_a_query() {
        let ctx = egui::Context::default();
        let cmd = egui::Modifiers::COMMAND;
        let shift_cmd = egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT);
        let mut tab = tab();
        open(&mut tab);
        tab.panes.focus = Pane::Pseudocode;
        held(&ctx, cmd);
        assert!(!tab.find_takes_go_to(&ctx), "no bar: Go to Address");
        tab.find_in_view();
        tab.find.bar.query = "0x68".into();
        tab.find.compile();
        held(&ctx, egui::Modifiers::NONE);
        assert!(!tab.find_takes_go_to(&ctx), "bare G or the menu: Go to");
        held(&ctx, cmd);
        assert!(tab.find_takes_go_to(&ctx));
        tab.find_next(&ctx);
        assert_eq!(tab.find.steps[0], Some(Step::Next));
        held(&ctx, shift_cmd);
        tab.find_next(&ctx);
        assert_eq!(tab.find.steps[0], Some(Step::Previous));
        tab.find.bar.query.clear();
        tab.find.compile();
        held(&ctx, cmd);
        assert!(!tab.find_takes_go_to(&ctx), "an empty query: Go to");
    }

    #[test]
    fn the_query_compiles_once_per_change() {
        let mut find = FindState::default();
        find.bar.query = "0x68".into();
        find.compile();
        let generation = find.generation;
        find.compile();
        assert_eq!(find.generation, generation);
        assert!(find.matcher().is_some());
        find.bar.options.regex = true;
        find.bar.query = "(".into();
        find.compile();
        assert!(find.generation > generation);
        assert!(find.matcher().is_none());
        assert!(find.error().is_some_and(|e| e.starts_with("Invalid regex")));
        find.bar.query.clear();
        find.compile();
        assert!(find.matcher().is_none());
        assert_eq!(find.error(), None, "an empty query is no error");
    }

    #[test]
    fn the_bar_publishes_its_query_and_the_pane_header_counts() {
        let ctx = egui::Context::default();
        let mut tab = tab();
        open(&mut tab);
        tab.panes.focus = Pane::Pseudocode;
        let frame = |tab: &mut Tab| {
            let mut meta = String::new();
            ctx.run_ui(egui::RawInput::default(), |ui| {
                meta = tab.find_meta(ui, FindPane::Pseudocode, "3 lines".into());
                tab.find_bar(ui, FindPane::Pseudocode);
                let query = find::take_query(ui);
                if let Some(query) = &query {
                    let rows = ["int main() {", "  return 0x68;", "}"];
                    find::matches(ui, query, 0u8, None, |m| {
                        find::find_all(m, rows.iter().enumerate().map(|(i, r)| (i, *r)))
                    });
                }
            })
            .textures_delta
            .clear();
            meta
        };
        assert_eq!(frame(&mut tab), "3 lines", "closed: no count");
        tab.find_in_view();
        tab.find.bar.query = "0x68".into();
        frame(&mut tab);
        assert_eq!(frame(&mut tab), "3 lines · 1 match");
        assert!(tab.close_find());
        assert_eq!(frame(&mut tab), "3 lines");
    }
}
