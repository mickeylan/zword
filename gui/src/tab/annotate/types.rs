// theme-lint: 0
//! Types in the tab: Set Type… (Y) on an item, the declaration editor and
//! the field rename dialogs, the Types view's requests, and what every
//! write of the type set does to the other views (the pseudocode is read
//! again, the Changes feed and the Types list too, a global's facts).
//!
//! Type writes go on the tab's Undo stack with the annotation edits, in
//! the order they were made. Each records the stored entries it changed,
//! before and after; Undo writes them back through `annotate`, refused
//! (and reported) when an agent or another window changed an entry since.

use std::collections::HashMap;

use super::super::*;
use super::history::{DEPTH, Direction};
use crate::item_menu::ItemTarget;
use crate::mcp::types::{
    Prototype, TypeKind, TypeRow, TypeSource, TypeStep, declared_type, field_access, header_index,
    inferred_block, is_inferred_name, struct_name,
};
use crate::remote::Remote;
use crate::theme::{text, widgets};
use crate::views::inspection::ListKey;
use crate::views::types::editor::{EditorMode, TypeEditor};
use crate::views::types::set_type::{
    FieldRename, FieldTarget, InferredStruct, SetTarget, SetTypeDialog, SetTypeOutput,
};
use crate::views::types::{TypesEvent, Written, set_type_applies};
use crate::worker::annotate::Reverted;

/// Most stored types offered as choices in Set Type.
const CHOICES: usize = 6;

/// One write of the type set, for Undo and Redo.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct TypeChange {
    pub binary_id: String,
    pub label: String,
    pub steps: Vec<TypeStep>,
    /// The set's revision once the change was last written.
    pub revision: Option<u64>,
}

/// Which history a change on the Undo stack is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Track {
    Notes,
    Types,
}

/// One binary's type changes and the order of all its changes.
#[derive(Debug, Default)]
struct Stacks {
    undo: Vec<TypeChange>,
    redo: Vec<TypeChange>,
    /// Which history each change on the Undo and Redo stacks is in,
    /// newest last.
    undo_order: Vec<Track>,
    redo_order: Vec<Track>,
}

impl Stacks {
    fn changes(&mut self, direction: Direction) -> &mut Vec<TypeChange> {
        match direction {
            Direction::Undo => &mut self.undo,
            Direction::Redo => &mut self.redo,
        }
    }

    fn order(&mut self, direction: Direction) -> &mut Vec<Track> {
        match direction {
            Direction::Undo => &mut self.undo_order,
            Direction::Redo => &mut self.redo_order,
        }
    }
}

fn other(direction: Direction) -> Direction {
    match direction {
        Direction::Undo => Direction::Redo,
        Direction::Redo => Direction::Undo,
    }
}

fn push<T>(stack: &mut Vec<T>, item: T) {
    stack.push(item);
    // The annotation history keeps DEPTH changes; the order keeps room
    // for both.
    if stack.len() > 2 * DEPTH {
        stack.remove(0);
    }
}

/// The type dialogs and the type history, a field of the annotation
/// state.
#[derive(Default)]
pub(super) struct TypesState {
    pub(super) editor: TypeEditor,
    pub(super) set_type: SetTypeDialog,
    pub(super) field: FieldRename,
    stacks: HashMap<String, Stacks>,
    revert: Remote<Reverted>,
    reverting: Option<(Direction, TypeChange)>,
    /// A stored definition read to open in the editor, with the binary it
    /// was read from.
    definition: Remote<(String, Option<TypeRow>)>,
}

impl TypesState {
    /// A type edit, undo or redo is being written.
    pub(super) fn busy(&self) -> bool {
        self.editor.saving()
            || self.set_type.saving()
            || self.field.saving()
            || self.revert.pending()
            || self.reverting.is_some()
    }

    /// Only the explicit discard and save paths may replace a live draft.
    /// A previously requested definition can arrive after typing starts.
    fn editor_available(&self, ctx: &egui::Context) -> bool {
        if self.editor.dirty() || self.editor.saving() {
            widgets::flash(ctx, "Finish the open type edit first");
            return false;
        }
        true
    }

    /// An annotation edit was recorded: it is undone before any older
    /// change, and nothing undone can be redone after it.
    pub(super) fn annotation_recorded(&mut self, binary_id: &str) {
        let stacks = self.stacks.entry(binary_id.to_owned()).or_default();
        push(&mut stacks.undo_order, Track::Notes);
        stacks.redo_order.clear();
        stacks.redo.clear();
    }

    /// A type write was made (the caller clears the annotation redo).
    fn record(&mut self, change: TypeChange) {
        let stacks = self.stacks.entry(change.binary_id.clone()).or_default();
        push(&mut stacks.undo_order, Track::Types);
        stacks.redo_order.clear();
        stacks.redo.clear();
        push(&mut stacks.undo, change);
    }

    /// The history `direction` takes from next (the annotation history
    /// when the order is not known, as for edits recorded before it).
    pub(super) fn next_track(&self, binary_id: &str, direction: Direction) -> Track {
        let Some(stacks) = self.stacks.get(binary_id) else {
            return Track::Notes;
        };
        let (order, changes) = match direction {
            Direction::Undo => (&stacks.undo_order, &stacks.undo),
            Direction::Redo => (&stacks.redo_order, &stacks.redo),
        };
        match order.last() {
            Some(Track::Types) if !changes.is_empty() => Track::Types,
            _ => Track::Notes,
        }
    }

    /// The type change `direction` takes next, left on its stack.
    pub(super) fn next(&self, binary_id: &str, direction: Direction) -> Option<&TypeChange> {
        let stacks = self.stacks.get(binary_id)?;
        match direction {
            Direction::Undo => stacks.undo.last(),
            Direction::Redo => stacks.redo.last(),
        }
    }

    /// Take the type change `direction` takes next.
    fn take(&mut self, binary_id: &str, direction: Direction) -> Option<TypeChange> {
        let stacks = self.stacks.get_mut(binary_id)?;
        if stacks.order(direction).last() == Some(&Track::Types) {
            stacks.order(direction).pop();
        }
        stacks.changes(direction).pop()
    }

    /// An annotation change was taken in `direction`.
    pub(super) fn notes_taken(&mut self, binary_id: &str, direction: Direction) {
        let stacks = self.stacks.entry(binary_id.to_owned()).or_default();
        if stacks.order(direction).last() == Some(&Track::Notes) {
            stacks.order(direction).pop();
        }
    }

    /// The annotation history has nothing left in `direction`: drop the
    /// order's marks for edits it no longer holds (it keeps fewer than the
    /// order). True when a type change is next.
    pub(super) fn notes_gone(&mut self, binary_id: &str, direction: Direction) -> bool {
        let Some(stacks) = self.stacks.get_mut(binary_id) else {
            return false;
        };
        let order = stacks.order(direction);
        while order.last() == Some(&Track::Notes) {
            order.pop();
        }
        self.next_track(binary_id, direction) == Track::Types
    }

    /// An annotation change taken in `direction` was written: it can be
    /// taken back the other way.
    pub(super) fn notes_written(&mut self, binary_id: &str, direction: Direction) {
        let stacks = self.stacks.entry(binary_id.to_owned()).or_default();
        push(stacks.order(other(direction)), Track::Notes);
    }

    /// An annotation change could not be written: it stays next.
    pub(super) fn notes_put_back(&mut self, binary_id: &str, direction: Direction) {
        let stacks = self.stacks.entry(binary_id.to_owned()).or_default();
        push(stacks.order(direction), Track::Notes);
    }

    /// A type change was taken in `direction` and written.
    fn taken(&mut self, direction: Direction, mut change: TypeChange, revision: Option<u64>) {
        change.revision = revision.or(change.revision);
        let stacks = self.stacks.entry(change.binary_id.clone()).or_default();
        let back = other(direction);
        push(stacks.order(back), Track::Types);
        push(stacks.changes(back), change);
    }

    /// A type change could not be written: it stays next.
    fn put_back(&mut self, direction: Direction, change: TypeChange) {
        let stacks = self.stacks.entry(change.binary_id.clone()).or_default();
        push(stacks.order(direction), Track::Types);
        push(stacks.changes(direction), change);
    }
}

/// The open function as Set Type reads it.
pub(super) struct OpenFunction<'a> {
    pub entry: u64,
    /// The pseudocode lines as shown (with the current names).
    pub lines: Vec<&'a str>,
    /// The cursor line (a right-click selects the token's line).
    pub selected: Option<usize>,
    /// The identifier the engine generated for a shown name.
    pub identifier: &'a dyn Fn(&str) -> String,
}

/// What Set Type or Rename on an item edits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Classified {
    /// Set Type: the target and what it shows now.
    Set(SetTarget, Option<String>),
    /// A struct field (a word after `->` or `.` on the cursor line).
    Field(FieldTarget),
    /// Nothing to type here, and why.
    Nothing(String),
}

/// The field `name` on the cursor line: the struct it belongs to, from
/// the type its base variable is declared with.
fn field(open: &OpenFunction<'_>, name: &str) -> Option<Classified> {
    let line = open.lines.get(open.selected?)?;
    let access = field_access(line, name)?;
    let Some(ty) = (!access.base.is_empty())
        .then(|| declared_type(&open.lines, &access.base))
        .flatten()
    else {
        return Some(Classified::Nothing(format!(
            "Cannot tell which struct {name} belongs to"
        )));
    };
    let Some((kind, struct_name)) = struct_name(&ty) else {
        return Some(Classified::Nothing(format!(
            "{} is declared as {ty}, not as a struct",
            access.base
        )));
    };
    let inferred = is_inferred_name(&struct_name)
        .then(|| {
            Some(InferredStruct {
                block: inferred_block(&open.lines, &struct_name)?,
                function: open.entry,
                identifier: (open.identifier)(&access.base),
                shown: access.base.clone(),
            })
        })
        .flatten();
    Some(Classified::Field(FieldTarget {
        kind,
        name: struct_name,
        field: name.to_owned(),
        inferred,
    }))
}

/// What Set Type on `item` applies to. `is_function` tells a function's
/// address from data; `global_type` is a global's declared type, if read.
pub(super) fn classify(
    item: &ItemTarget,
    open: Option<&OpenFunction<'_>>,
    is_function: &dyn Fn(u64) -> bool,
    global_type: &dyn Fn(u64) -> Option<String>,
) -> Classified {
    let header = open.and_then(|open| {
        let index = header_index(&open.lines)?;
        Prototype::parse(open.lines[index])
    });
    let signature = |address: u64, name: &str| {
        let current = header
            .as_ref()
            .filter(|_| open.is_some_and(|open| open.entry == address))
            .map(Prototype::render);
        Classified::Set(
            SetTarget::Signature {
                address,
                name: name.to_owned(),
                current: current.clone(),
            },
            current,
        )
    };
    let global = |address: u64, name: &str| {
        let current =
            global_type(address).or_else(|| open.and_then(|open| declared_type(&open.lines, name)));
        Classified::Set(
            SetTarget::Global {
                address,
                name: name.to_owned(),
            },
            current,
        )
    };
    match item {
        ItemTarget::Function { address, name } => signature(*address, name),
        ItemTarget::Name {
            address: Some(address),
            name,
        } => {
            if is_function(*address) {
                signature(*address, name)
            } else {
                global(*address, name)
            }
        }
        ItemTarget::Address(address) => {
            if is_function(*address) {
                signature(*address, &format!("sub_{address:x}"))
            } else {
                global(*address, &format!("g_{address:x}"))
            }
        }
        ItemTarget::Name {
            address: None,
            name,
        } => {
            let Some(open) = open else {
                return Classified::Nothing("Open the function to type its variables".into());
            };
            let name = name.trim();
            if let Some(found) = field(open, name) {
                return found;
            }
            let current = declared_type(&open.lines, name);
            let identifier = (open.identifier)(name);
            match &header {
                Some(prototype) if prototype.param(name).is_some() => Classified::Set(
                    SetTarget::Parameter {
                        function: open.entry,
                        identifier,
                        shown: name.to_owned(),
                        prototype: prototype.clone(),
                    },
                    current,
                ),
                Some(prototype) if prototype.name == name => signature(open.entry, name),
                _ if current.is_some() => Classified::Set(
                    SetTarget::Local {
                        function: open.entry,
                        identifier,
                        shown: name.to_owned(),
                    },
                    current,
                ),
                _ => Classified::Nothing(format!("{name} is not a variable of this function")),
            }
        }
        ItemTarget::Line { text, .. } => match (open, Prototype::parse(text)) {
            (Some(open), Some(prototype)) if open.lines.iter().any(|line| line.trim() == text) => {
                signature(open.entry, &prototype.name)
            }
            _ => Classified::Nothing(
                "Set Type works on a variable, a parameter, a function or a global".into(),
            ),
        },
        ItemTarget::String { .. } => Classified::Nothing("A string's type is not set here".into()),
    }
}

impl Tab {
    /// The open function as Set Type reads it, passed to `run`.
    fn with_open_function<R>(&self, run: impl FnOnce(Option<&OpenFunction<'_>>) -> R) -> R {
        let Some(view) = self.state.view.as_ref() else {
            return run(None);
        };
        let notes = self.annotate.function.as_ref();
        let entry = function_entry(view);
        let identifier = |shown: &str| {
            notes
                .filter(|notes| notes.entry == entry)
                .map_or(shown, |notes| notes.identifier(shown))
                .to_owned()
        };
        let open = OpenFunction {
            entry,
            lines: view.lines().iter().map(|line| line.shown()).collect(),
            selected: view.selected_line,
            identifier: &identifier,
        };
        run(Some(&open))
    }

    fn classify_item(&self, item: &ItemTarget) -> Classified {
        let open_entry = self.state.view.as_ref().map(function_entry);
        let is_function =
            |address: u64| open_entry == Some(address) || self.state.function(address).is_some();
        let global_type = |address: u64| match self.details.globals.facts(address) {
            Some(Ok(facts)) => facts.declared.as_ref().map(|declared| declared.c.clone()),
            _ => None,
        };
        self.with_open_function(|open| classify(item, open, &is_function, &global_type))
    }

    /// The stored types offered as choices: definitions the Types view
    /// has read.
    fn type_choices(&self) -> Vec<String> {
        let mut choices: Vec<String> = Vec::new();
        for row in self.details.types.rows() {
            if row.source == TypeSource::Builtin {
                continue;
            }
            if let Some(ty) = row.kind.is_definition().then(|| row.type_text()).flatten()
                && !choices.contains(&ty)
            {
                choices.push(ty);
            }
            if choices.len() == CHOICES {
                break;
            }
        }
        choices
    }

    /// Set Type… (Y) on `target`: a variable's or parameter's type, a
    /// function's prototype, a global's type. On a struct field, its
    /// struct opens in the declaration editor.
    pub(crate) fn open_set_type(&mut self, ctx: &egui::Context, target: &ItemTarget) {
        let Some(binary_id) = self.binary_id().map(str::to_owned) else {
            return;
        };
        match self.classify_item(target) {
            Classified::Set(target, current) => {
                let choices = self.type_choices();
                self.annotate
                    .types
                    .set_type
                    .open(&binary_id, target, current, choices);
            }
            Classified::Field(field) => self.edit_struct(ctx, &binary_id, field),
            Classified::Nothing(reason) => widgets::flash(ctx, reason),
        }
    }

    /// Set Type on a field: its struct in the editor (an inferred one as
    /// a new type applied to its variable).
    fn edit_struct(&mut self, ctx: &egui::Context, binary_id: &str, field: FieldTarget) {
        if !self.annotate.types.editor_available(ctx) {
            return;
        }
        match &field.inferred {
            Some(inferred) => {
                let editor = &mut self.annotate.types.editor;
                editor.open(binary_id, EditorMode::New, Some(inferred.block.clone()));
                let target = self.with_open_function(|open| {
                    let open = open?;
                    match classify(
                        &ItemTarget::Name {
                            address: None,
                            name: inferred.shown.clone(),
                        },
                        Some(open),
                        &|_| false,
                        &|_| None,
                    ) {
                        Classified::Set(target, _) => Some(target),
                        _ => None,
                    }
                });
                if let Some(target) = target {
                    self.annotate.types.editor.apply_to(target);
                }
            }
            None => self.open_definition(ctx, binary_id, &field.name),
        }
    }

    /// Read the stored definition `name` and open it in the editor.
    fn open_definition(&mut self, ctx: &egui::Context, binary_id: &str, name: &str) {
        let id = binary_id.to_owned();
        let wanted = name.to_owned();
        self.annotate
            .types
            .definition
            .request(ctx, &self.worker, move |worker, current| {
                let row = worker.read_definition(&id, &wanted, current)?;
                Ok((id, row))
            });
    }

    /// Rename on a struct field: the field rename dialog (true), or a
    /// flash when its struct is unknown (true). False for anything else.
    pub(super) fn rename_field(&mut self, item: &ItemTarget) -> bool {
        if !matches!(item, ItemTarget::Name { address: None, .. }) {
            return false;
        }
        let Some(binary_id) = self.binary_id().map(str::to_owned) else {
            return false;
        };
        let ItemTarget::Name { name, .. } = item else {
            return false;
        };
        let found = self.with_open_function(|open| open.and_then(|open| field(open, name.trim())));
        match found {
            Some(Classified::Field(field)) => {
                self.annotate.types.field.open(&binary_id, field);
                true
            }
            Some(Classified::Nothing(reason)) => {
                self.state.activity.log(format!("Rename {name}: {reason}"));
                false
            }
            _ => false,
        }
    }

    /// Y while the inspector has the keyboard: the Types view's or the
    /// Globals view's selected row. True when it was taken.
    pub(crate) fn set_type_in_inspector(&mut self, ctx: &egui::Context) -> bool {
        if self.panes.focus != super::super::panes::Pane::Inspector {
            return false;
        }
        match self.details.panel {
            DetailPanel::Types => {
                match self.details.types.selected_row().cloned() {
                    Some(row) if set_type_applies(&row) => {
                        self.types_event(ctx, TypesEvent::SetType(row))
                    }
                    // A definition is edited, not typed.
                    Some(row) if row.editable() && row.source != TypeSource::Builtin => {
                        self.types_event(ctx, TypesEvent::Edit(row))
                    }
                    Some(_) => {
                        widgets::flash(ctx, "Set Type works on a function, a variable or a global")
                    }
                    None => widgets::flash(ctx, "Select a type first"),
                }
                true
            }
            DetailPanel::Globals => {
                let Some(address) = self.details.globals.selected() else {
                    widgets::flash(ctx, "Select a global first");
                    return true;
                };
                let name = self
                    .listing_context()
                    .name(address)
                    .unwrap_or_else(|| format!("g_{address:x}"));
                self.open_set_type(
                    ctx,
                    &ItemTarget::Name {
                        address: Some(address),
                        name,
                    },
                );
                true
            }
            _ => false,
        }
    }

    /// The Types view.
    pub(crate) fn types_pane(
        &mut self,
        ui: &mut Ui,
        queued: &[ListKey],
    ) -> Option<inspection::Action> {
        let binary = self
            .state
            .binary
            .as_ref()
            .and_then(|binary| Some((binary.generation, binary.binary_id.clone()?)));
        let worker = self.worker.clone();
        // The view is taken out while the list context borrows the tab.
        let mut view = std::mem::take(&mut self.details.types);
        let event = self.with_list_context(queued, None, |cx| {
            view.show(
                ui,
                &worker,
                binary.as_ref().map(|(g, id)| (*g, id.as_str())),
                cx,
            )
        });
        self.details.types = view;
        let event = event?;
        if let Some(action) = event.action() {
            return Some(action);
        }
        self.types_event(ui.ctx(), event);
        None
    }

    /// Carry out what the Types view asked.
    fn types_event(&mut self, ctx: &egui::Context, event: TypesEvent) {
        match event {
            TypesEvent::Item(action, target) => return self.item_action(ctx, action, target),
            TypesEvent::GoTo { .. } => {
                if let Some(action) = event.action() {
                    self.inspect_action(action);
                }
                return;
            }
            _ => {}
        }
        let Some(binary_id) = self.binary_id().map(str::to_owned) else {
            return;
        };
        if matches!(&event, TypesEvent::New | TypesEvent::Edit(_))
            && !self.annotate.types.editor_available(ctx)
        {
            return;
        }
        match event {
            TypesEvent::New => self
                .annotate
                .types
                .editor
                .open(&binary_id, EditorMode::New, None),
            TypesEvent::Edit(row) => match row.decl.clone() {
                Some(decl) => self.annotate.types.editor.open(
                    &binary_id,
                    EditorMode::Edit {
                        kind: row.kind,
                        name: row.key.clone(),
                    },
                    Some(decl),
                ),
                None => self.open_definition(ctx, &binary_id, &row.key),
            },
            TypesEvent::SetType(row) => {
                let target = match (row.kind, row.address) {
                    (TypeKind::Signature, Some(address)) => Some(SetTarget::Signature {
                        address,
                        name: row.name.clone(),
                        current: row.decl.clone(),
                    }),
                    (TypeKind::Global, Some(address)) => Some(SetTarget::Global {
                        address,
                        name: row.name.clone(),
                    }),
                    (TypeKind::Variable, Some(function)) => Some(SetTarget::Local {
                        function,
                        identifier: row.variable.clone().unwrap_or_else(|| row.name.clone()),
                        shown: row.name.clone(),
                    }),
                    _ => None,
                };
                if let Some(target) = target {
                    let current = match row.kind {
                        TypeKind::Signature => row.decl.clone(),
                        _ => row.ty.clone(),
                    };
                    let choices = self.type_choices();
                    self.annotate
                        .types
                        .set_type
                        .open(&binary_id, target, current, choices);
                }
            }
            TypesEvent::Written(written) => self.type_written(ctx, written),
            TypesEvent::GoTo { .. } | TypesEvent::Item(..) => {}
        }
    }

    pub(super) fn poll_hidden_type_writes(&mut self, ctx: &egui::Context) {
        let types = &mut self.annotate.types;
        for written in [
            types.editor.poll_save(),
            types.set_type.poll_save(),
            types.field.poll_save(),
        ]
        .into_iter()
        .flatten()
        {
            self.type_written(ctx, written);
        }
        if let Some(result) = self.annotate.types.revert.poll() {
            self.finish_type_revert(ctx, result);
        }
    }

    /// The type list may be hidden even when its tab is active.
    pub(in crate::tab) fn poll_type_removal(&mut self, ctx: &egui::Context) {
        if let Some(event) = self.details.types.poll_removal() {
            self.types_event(ctx, event);
        }
    }

    /// Once a frame (active tab): the type dialogs and the type undo in
    /// flight.
    pub(super) fn types_window(&mut self, ctx: &egui::Context) {
        let worker = self.worker.clone();
        if let Some(result) = self.annotate.types.definition.poll() {
            match result {
                // Read for a binary the tab no longer shows: dropped.
                Ok((binary_id, _)) if self.binary_id() != Some(binary_id.as_str()) => {}
                Ok((_, Some(_))) if !self.annotate.types.editor_available(ctx) => {}
                Ok((binary_id, Some(row))) if row.decl.is_some() => {
                    self.annotate.types.editor.open(
                        &binary_id,
                        EditorMode::Edit {
                            kind: row.kind,
                            name: row.key.clone(),
                        },
                        row.decl.clone(),
                    );
                }
                Ok(_) => widgets::flash(ctx, "The type is not stored"),
                Err(message) => {
                    widgets::flash(ctx, format!("The type could not be read: {message}"))
                }
            }
        }
        if let Some(written) = self.annotate.types.editor.window(ctx, &worker) {
            self.type_written(ctx, written);
        }
        match self.annotate.types.set_type.window(ctx, &worker) {
            Some(SetTypeOutput::Written(written)) => self.type_written(ctx, written),
            Some(SetTypeOutput::Define(target)) => {
                if self.annotate.types.editor_available(ctx)
                    && let Some(binary_id) = self.binary_id().map(str::to_owned)
                {
                    let editor = &mut self.annotate.types.editor;
                    editor.open(&binary_id, EditorMode::New, None);
                    editor.apply_to(target);
                }
            }
            None => {}
        }
        if let Some(written) = self.annotate.types.field.window(ctx, &worker) {
            self.type_written(ctx, written);
        }
        if let Some(result) = self.annotate.types.revert.poll() {
            self.finish_type_revert(ctx, result);
        }
    }

    /// A write of the type set: on the Undo stack, shown everywhere.
    fn type_written(&mut self, ctx: &egui::Context, written: Written) {
        if !written.steps.is_empty() {
            // Nothing undone before can be redone after a new change.
            while self
                .annotate
                .history
                .take(&written.binary_id, Direction::Redo)
                .is_some()
            {}
            self.annotate.types.record(TypeChange {
                binary_id: written.binary_id.clone(),
                label: written.label.clone(),
                steps: written.steps.clone(),
                revision: written.revision,
            });
        }
        let here = self.binary_id() == Some(written.binary_id.as_str());
        match &written.warning {
            Some(warning) => {
                widgets::flash(
                    ctx,
                    format!("{} {}: {warning}", text::WARN_GLYPH, written.notice),
                );
                self.state.activity.log(format!(
                    "{} ({} {warning})",
                    written.notice,
                    text::WARN_GLYPH
                ));
            }
            None => {
                widgets::flash(ctx, written.notice.clone());
                self.state.activity.log(written.notice.clone());
            }
        }
        if here {
            self.types_changed(written.global);
        }
    }

    /// The type set changed: read the pseudocode, the notes, the Changes
    /// feed, the Types list and a global's facts again.
    fn types_changed(&mut self, global: Option<u64>) {
        self.session.names_refresh = true;
        self.annotate.stale = true;
        self.details.changes.invalidate();
        self.details.types.invalidate();
        if let Some(address) = global {
            self.details.globals.forget_facts(address);
        }
    }

    /// Start the queued undo or redo of a type change.
    pub(super) fn run_type_history(&mut self, ctx: &egui::Context, direction: Direction) {
        let Some(binary_id) = self.binary_id().map(str::to_owned) else {
            return;
        };
        let Some(change) = self.annotate.types.take(&binary_id, direction) else {
            return;
        };
        let steps = change.steps.clone();
        let expected = change.revision;
        self.annotate.types.reverting = Some((direction, change));
        self.annotate
            .types
            .revert
            .request(ctx, &self.worker, move |worker, _| {
                worker.revert_types(&binary_id, &steps, direction == Direction::Redo, expected)
            });
    }

    fn finish_type_revert(&mut self, ctx: &egui::Context, result: Result<Reverted, String>) {
        let Some((direction, change)) = self.annotate.types.reverting.take() else {
            return;
        };
        let verb = direction.verb();
        let here = self.binary_id() == Some(change.binary_id.as_str());
        let globals: Vec<u64> = change
            .steps
            .iter()
            .filter(|step| step.kind == crate::mcp::types::GLOBAL)
            .filter_map(|step| {
                crate::mcp::tools::parse_address(&serde_json::Value::String(step.key.clone()))
            })
            .collect();
        match result {
            Ok(Reverted::Saved(revision)) => {
                let notice = format!("{}: {}", direction.done(), change.label);
                self.annotate.types.taken(direction, change, revision);
                widgets::flash(ctx, notice.clone());
                self.state.activity.log(notice);
            }
            Ok(Reverted::Conflict(reason)) => {
                self.annotate.queued.clear();
                let verb = verb.to_lowercase();
                widgets::flash(ctx, format!("Cannot {verb}: {reason}"));
                self.state.activity.log(format!(
                    "Cannot {verb} ({}): {reason}. Nothing was changed.",
                    change.label
                ));
            }
            Err(message) => {
                self.annotate.queued.clear();
                widgets::flash(ctx, format!("{verb} failed: {message}"));
                self.state
                    .activity
                    .log(format!("{verb} failed ({}): {message}", change.label));
                self.annotate.types.put_back(direction, change);
                return;
            }
        }
        if here {
            self.types_changed(None);
            for address in globals {
                self.details.globals.forget_facts(address);
            }
        }
    }
}

#[cfg(test)]
impl Tab {
    pub(crate) fn edit_type_for_test(&mut self, save: Option<&egui::Context>) {
        let editor = &mut self.annotate.types.editor;
        editor.open("b", EditorMode::New, None);
        editor.set_text("struct item { int count; };");
        if let Some(ctx) = save {
            editor.start(ctx, &self.worker);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::types::{STRUCT, VARIABLE};

    #[test]
    fn all_type_dialogs_protect_their_drafts_and_untouched_fields_close_freely() {
        let mut tab = Tab::new(&egui::Context::default(), Default::default());
        let target = SetTarget::Signature {
            address: 0x1000,
            name: "f".into(),
            current: None,
        };
        tab.annotate.types.set_type.open("b", target, None, vec![]);
        assert!(tab.modal_open() && tab.writing());
        assert!(!tab.has_unsaved_edits());
        tab.annotate.types.set_type.set_text("int f(void)");
        assert!(tab.has_unsaved_edits());
        tab.annotate.types.set_type.set_text("void f(void)");
        assert!(!tab.has_unsaved_edits());
        tab.annotate.types.set_type.close();
        tab.annotate.types.field.open(
            "b",
            FieldTarget {
                kind: TypeKind::Struct,
                name: "item".into(),
                field: "count".into(),
                inferred: None,
            },
        );
        assert!(tab.modal_open() && tab.writing());
        assert!(!tab.has_unsaved_edits());
        tab.annotate.types.field.set_name("size");
        assert!(tab.has_unsaved_edits());
        tab.discard_edits();
        assert!(!tab.has_unsaved_edits() && !tab.writing());
        tab.edit_type_for_test(None);
        assert!(tab.modal_open() && tab.writing() && tab.has_unsaved_edits());
        tab.discard_edits();
        assert!(!tab.modal_open() && !tab.writing() && !tab.has_unsaved_edits());
    }

    #[test]
    fn new_targets_cannot_replace_a_pending_type_draft() {
        let mut tab = Tab::new(&egui::Context::default(), Default::default());
        tab.edit_type_for_test(None);
        tab.state.begin_open("input.exe".into(), 1);
        tab.state.binary.as_mut().unwrap().binary_id = Some("b".into());
        let ctx = egui::Context::default();
        let original = tab.annotate.types.editor.text().to_owned();
        assert!(!tab.annotate.types.editor_available(&ctx));
        tab.types_event(&ctx, TypesEvent::New);
        let types = &mut tab.annotate.types;
        assert_eq!(types.editor.text(), original);
        let target = |address| SetTarget::Global {
            address,
            name: "item".into(),
        };
        types.set_type.open("b", target(1), None, vec![]);
        types.set_type.set_text("char");
        types.set_type.open("b", target(2), None, vec![]);
        assert_eq!(types.set_type.target(), Some(&target(1)));
        assert_eq!(types.set_type.text(), "char");
        let field = |name: &str| FieldTarget {
            kind: TypeKind::Struct,
            name: "item".into(),
            field: name.into(),
            inferred: None,
        };
        types.field.open("b", field("count"));
        types.field.set_name("size");
        types.field.open("b", field("other"));
        assert_eq!(types.field.target(), Some(&field("count")));
        assert!(types.field.dirty());
    }

    #[test]
    fn hidden_declaration_save_reaches_failure_without_losing_the_draft() {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, Default::default());
        tab.edit_type_for_test(Some(&ctx));
        assert!(tab.has_pending_writes());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while tab.has_pending_writes() && std::time::Instant::now() < deadline {
            tab.poll(&ctx, false);
            std::thread::yield_now();
        }
        assert!(!tab.has_pending_writes());
        assert!(
            tab.has_unsaved_edits() && tab.writing(),
            "no server to accept the edit"
        );
    }

    const LINES: [&str; 12] = [
        "struct s_1000007f4_1 {",
        "    uint8_t pad_0[0x20];",
        "    uint64_t field_20;",
        "};",
        "// assumes: aapcs64 at 1 call with inferred arguments",
        "uint64_t sub_1000007f4(uint64_t x0, uint64_t path) {",
        "    extern uint32_t g_10000c02c;",
        "    struct s_1000007f4_1 *v1 = (struct s_1000007f4_1 *)*(uint64_t*)(x0 + 0x60);",
        "    struct conn *c = (struct conn *)path;",
        "    if ((int64_t)v1->field_20 > 0) return 1;",
        "    return c->fd + g_10000c02c;",
        "}",
    ];

    fn classify_on(item: ItemTarget, selected: Option<usize>) -> Classified {
        // `path` is x1 renamed.
        let identifier = |shown: &str| {
            if shown == "path" {
                "x1".to_owned()
            } else {
                shown.to_owned()
            }
        };
        let open = OpenFunction {
            entry: 0x1000007f4,
            lines: LINES.to_vec(),
            selected,
            identifier: &identifier,
        };
        classify(
            &item,
            Some(&open),
            &|address| address == 0x1000040f4 || address == 0x1000007f4,
            &|address| (address == 0x2000).then(|| "uint8_t".to_owned()),
        )
    }

    fn name(name: &str) -> ItemTarget {
        ItemTarget::Name {
            address: None,
            name: name.into(),
        }
    }

    #[test]
    fn set_type_finds_parameters_locals_signatures_and_globals() {
        let Classified::Set(
            SetTarget::Parameter {
                identifier,
                shown,
                prototype,
                ..
            },
            current,
        ) = classify_on(name("path"), None)
        else {
            panic!("a parameter")
        };
        assert_eq!((identifier.as_str(), shown.as_str()), ("x1", "path"));
        assert_eq!(current.as_deref(), Some("uint64_t"));
        assert_eq!(prototype.name, "sub_1000007f4");
        assert_eq!(
            classify_on(name("v1"), None),
            Classified::Set(
                SetTarget::Local {
                    function: 0x1000007f4,
                    identifier: "v1".into(),
                    shown: "v1".into()
                },
                Some("struct s_1000007f4_1 *".into())
            )
        );
        let header = ItemTarget::Function {
            address: 0x1000007f4,
            name: "sub_1000007f4".into(),
        };
        let Classified::Set(SetTarget::Signature { current, .. }, _) = classify_on(header, None)
        else {
            panic!("a signature")
        };
        assert_eq!(
            current.as_deref(),
            Some("uint64_t sub_1000007f4(uint64_t x0, uint64_t path)")
        );
        // Another function: no header to start from.
        let Classified::Set(SetTarget::Signature { current, .. }, _) = classify_on(
            ItemTarget::Function {
                address: 0x1000040f4,
                name: "report".into(),
            },
            None,
        ) else {
            panic!("a signature")
        };
        assert_eq!(current, None);
        // A global: its type from the pseudocode's extern, or its facts.
        assert_eq!(
            classify_on(
                ItemTarget::Name {
                    address: Some(0x10000c02c),
                    name: "g_10000c02c".into()
                },
                None
            ),
            Classified::Set(
                SetTarget::Global {
                    address: 0x10000c02c,
                    name: "g_10000c02c".into()
                },
                Some("uint32_t".into())
            )
        );
        assert!(matches!(
            classify_on(ItemTarget::Address(0x2000), None),
            Classified::Set(SetTarget::Global { .. }, Some(ty)) if ty == "uint8_t"
        ));
        assert!(matches!(
            classify_on(name("nothing"), None),
            Classified::Nothing(_)
        ));
        assert!(matches!(
            classify_on(
                ItemTarget::String {
                    address: 1,
                    text: "x".into()
                },
                None
            ),
            Classified::Nothing(_)
        ));
        // The header line itself sets the signature.
        assert!(matches!(
            classify_on(
                ItemTarget::Line {
                    address: None,
                    text: LINES[5].into()
                },
                None
            ),
            Classified::Set(SetTarget::Signature { .. }, _)
        ));
    }

    #[test]
    fn a_field_names_its_struct_stored_or_inferred() {
        let Classified::Field(field) = classify_on(name("field_20"), Some(9)) else {
            panic!("a field")
        };
        assert_eq!(field.name, "s_1000007f4_1");
        let inferred = field.inferred.unwrap();
        assert_eq!(inferred.identifier, "v1");
        assert!(inferred.block.starts_with("struct s_1000007f4_1 {"));
        assert_eq!(
            classify_on(name("fd"), Some(10)),
            Classified::Field(FieldTarget {
                kind: TypeKind::Struct,
                name: "conn".into(),
                field: "fd".into(),
                inferred: None
            })
        );
        // The same word on a line where it is not a field is a variable.
        assert!(matches!(
            classify_on(name("v1"), Some(9)),
            Classified::Set(..)
        ));
    }

    fn change(label: &str) -> TypeChange {
        TypeChange {
            binary_id: "b".into(),
            label: label.into(),
            steps: vec![TypeStep {
                kind: STRUCT,
                key: label.into(),
                before: None,
                after: Some(serde_json::json!({"decl": label})),
            }],
            revision: Some(1),
        }
    }

    #[test]
    fn undo_takes_type_and_annotation_changes_newest_first() {
        let mut types = TypesState::default();
        types.annotation_recorded("b");
        types.record(change("a"));
        assert_eq!(types.next_track("b", Direction::Undo), Track::Types);
        assert_eq!(types.next("b", Direction::Undo).unwrap().label, "a");
        let taken = types.take("b", Direction::Undo).unwrap();
        // Under it, the annotation edit.
        assert_eq!(types.next_track("b", Direction::Undo), Track::Notes);
        types.taken(Direction::Undo, taken, Some(4));
        assert_eq!(types.next_track("b", Direction::Redo), Track::Types);
        assert_eq!(types.next("b", Direction::Redo).unwrap().revision, Some(4));
        // Undo the annotation edit too: Redo takes it first.
        types.notes_taken("b", Direction::Undo);
        types.notes_written("b", Direction::Undo);
        assert_eq!(types.next_track("b", Direction::Redo), Track::Notes);
        types.notes_taken("b", Direction::Redo);
        assert_eq!(types.next_track("b", Direction::Redo), Track::Types);
        // A new annotation edit clears what can be redone.
        types.annotation_recorded("b");
        assert_eq!(types.next("b", Direction::Redo), None);
        assert_eq!(types.next_track("b", Direction::Redo), Track::Notes);
        // A failed write puts the change back.
        types.record(change("c"));
        let taken = types.take("b", Direction::Undo).unwrap();
        types.put_back(Direction::Undo, taken);
        assert_eq!(types.next_track("b", Direction::Undo), Track::Types);
        // Another binary has its own stacks.
        assert_eq!(types.next_track("other", Direction::Undo), Track::Notes);
    }

    #[test]
    fn type_changes_under_dropped_annotation_edits_stay_reachable() {
        // The annotation history keeps DEPTH edits, the order twice that:
        // marks for edits it dropped must not hide the type changes.
        let mut types = TypesState::default();
        types.record(change("old"));
        types.annotation_recorded("b");
        types.annotation_recorded("b");
        assert_eq!(types.next_track("b", Direction::Undo), Track::Notes);
        // The annotation history has none of them any more.
        assert!(types.notes_gone("b", Direction::Undo));
        assert_eq!(types.next_track("b", Direction::Undo), Track::Types);
        assert_eq!(types.next("b", Direction::Undo).unwrap().label, "old");
        assert!(!types.notes_gone("other", Direction::Undo));
        let _ = types.take("b", Direction::Undo);
        assert!(!types.notes_gone("b", Direction::Undo));
    }

    #[test]
    fn a_type_step_writes_back_the_value_before_or_removes_the_entry() {
        let step = TypeStep {
            kind: VARIABLE,
            key: "0x10/x0".into(),
            before: None,
            after: Some(serde_json::json!({"c": "struct s *"})),
        };
        assert_eq!(
            step.edit(step.before.as_ref()),
            serde_json::json!({"kind": VARIABLE, "key": "0x10/x0", "op": "remove"})
        );
        assert_eq!(step.edit(step.after.as_ref())["value"]["c"], "struct s *");
    }

    #[test]
    fn a_retyped_pseudocode_replaces_the_lines_it_changed() {
        use crate::mcp::tools::{Decompilation, PseudoLine};
        let lines = |texts: &[&str]| -> Vec<PseudoLine> {
            texts
                .iter()
                .map(|text| PseudoLine {
                    text: (*text).to_owned(),
                    ..Default::default()
                })
                .collect()
        };
        let mut shown = Decompilation {
            lines: lines(&[
                "uint64_t f(uint64_t x0) {",
                "return *(uint64_t*)(x0 + 8);",
                "}",
            ]),
            ..Default::default()
        };
        let fresh = Decompilation {
            lines: lines(&["uint64_t f(struct s *x0) {", "return x0->b;", "}"]),
            ..Default::default()
        };
        shown.refresh_names(fresh);
        assert_eq!(shown.lines[1].shown(), "return x0->b;");
    }
}
