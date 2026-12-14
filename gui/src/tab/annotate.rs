// theme-lint: 0
//! Annotations: the editor popup for any item (a function, a local, a
//! global or label, an address comment), the names and comments the code
//! views show, and keeping them current.
//!
//! The item menus' Rename and Comment entries arrive at
//! [`Tab::handle_item`] (also [`handle_item`]). Reads and saves run as this
//! tab's own requests, polled once a frame from [`Tab::annotation_window`].
//! The set is read again after a save, when another function opens, and
//! when a decompilation reports a newer annotation revision (an agent or
//! another client changed it: `annotation_changed` makes the tab read the
//! pseudocode again).
//!
//! Edit > Undo and Redo outside a text field take back this tab's own
//! saved renames and comments, per binary ([`history`]), and its type
//! writes ([`types`]), in the order they were made.

use super::*;

pub(super) mod history;
mod types;

use std::borrow::Borrow;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use egui::Pos2;

use crate::item_menu::{ItemAction, ItemTarget};
use crate::mcp::tools::{
    ADDRESS_COMMENT, AnnotationEdit, AnnotationPage, AnnotationQuery, AnnotationTarget,
    FUNCTION_COMMENT, FUNCTION_NAME, FunctionAnnotations, FunctionRow, GLOBAL_NAME, VARIABLE_NAME,
    hex,
};
use crate::model::BinaryState;
use crate::remote::Remote;
use crate::theme::{text, widgets};
use crate::views::annotation::{AnnotationSave, EditorFields, Prefill};
use crate::worker::annotate::{AnnotationRead, EditBase, FunctionNotes, Reverted, WideNotes};
use history::{Change, Direction, History};

/// A right-click older than this does not place the editor.
const ANCHOR_SECS: f64 = 30.0;

/// Most undo and redo presses waiting for the one being written.
const QUEUED: usize = 32;

/// Annotation state beyond the editor, a field of [`Tab`].
#[derive(Default)]
pub(super) struct AnnotateState {
    /// The binary the notes below belong to.
    binary: Option<String>,
    /// The revision they were read at.
    revision: Option<u64>,
    /// The binary's address comments and global names.
    wide: WideNotes,
    /// The open function's names, plate comment and variable names.
    function: Option<FunctionNotes>,
    /// What the newest read was for: binary and function entry.
    requested: Option<(String, Option<u64>)>,
    /// Read again once the read in flight is done.
    stale: bool,
    /// The decompilation's annotation revision last acted on.
    seen: Option<Option<u64>>,
    /// The last read failed (shown in the Log once).
    error: Option<String>,
    read: Remote<AnnotationRead>,
    /// A target need not be the selected function. Never pair a value
    /// from the list or a partial read with another snapshot's revision.
    editor_read: Remote<Prefill>,
    write: Remote<Option<u64>>,
    /// The edit being saved.
    saving: Option<Saving>,
    /// Restore Previous is sent from the heading, outside the editor.
    /// Keep its selection and address until its own completion arrives.
    restoring: Option<(u64, u64)>,
    /// This tab's saved edits, per binary, for Undo and Redo.
    history: History,
    /// Undo and Redo presses not yet started.
    queued: VecDeque<Direction>,
    /// The undo or redo being written.
    reverting: Option<(Direction, Change)>,
    revert: Remote<Reverted>,
    /// The last right-click, which places an editor opened from its menu.
    right_click: Option<(Pos2, f64)>,
    /// The editor was opened from a right-click menu at this time.
    anchor_from: Option<(Pos2, f64)>,
    /// The name the edited item showed (a label's `loc_…`).
    shown: Option<String>,
    /// Set Type, the declaration editor and the type history.
    types: types::TypesState,
}

impl AnnotateState {
    pub(super) fn type_editor_open(&self) -> bool {
        self.types.editor.is_open() || self.types.set_type.is_open() || self.types.field.is_open()
    }

    pub(super) fn dirty_types(&self) -> bool {
        self.types.editor.dirty() || self.types.set_type.dirty() || self.types.field.dirty()
    }

    pub(super) fn pending_writes(&self) -> bool {
        self.write.pending()
            || self.saving.is_some()
            || self.restoring.is_some()
            || !self.queued.is_empty()
            || self.revert.pending()
            || self.reverting.is_some()
            || self.types.busy()
    }
}

/// An edit being saved: what the editor asked for and what was sent.
struct Saving {
    save: AnnotationSave,
    binary_id: String,
    edits: Vec<AnnotationEdit>,
    base: Vec<EditBase>,
}

/// What the code listings show besides their own text: names for
/// addresses, comments at addresses and the open function's plate comment.
pub(crate) struct ListingContext<'a> {
    functions: &'a [FunctionRow],
    globals: &'a BTreeMap<u64, String>,
    comments: &'a BTreeMap<u64, String>,
    plate: Option<&'a str>,
}

impl<'a> ListingContext<'a> {
    /// Build from the fields themselves, so a caller can hold it while it
    /// borrows `tab.state.view` mutably:
    /// `ListingContext::of(self.state.binary.as_ref(), &self.annotate, entry)`.
    pub(super) fn of(
        binary: Option<&'a BinaryState>,
        annotate: &'a AnnotateState,
        entry: Option<u64>,
    ) -> Self {
        let current =
            binary.and_then(|binary| binary.binary_id.as_deref()) == annotate.binary.as_deref();
        let empty = empty_map();
        let (globals, comments) = if current {
            (&*annotate.wide.globals, &*annotate.wide.comments)
        } else {
            (empty, empty)
        };
        ListingContext {
            functions: binary.map_or(&[][..], |binary| binary.functions.as_slice()),
            globals,
            comments,
            plate: annotate
                .function
                .as_ref()
                .filter(|notes| current && Some(notes.entry) == entry)
                .and_then(|notes| notes.comment.as_deref()),
        }
    }

    /// The display name at `address`: the function that starts there (from
    /// the function list), else a global or label name.
    pub fn name(&self, address: u64) -> Option<String> {
        self.functions
            .binary_search_by_key(&address, |row| row.address)
            .ok()
            .map(|index| self.functions[index].display_name())
            .or_else(|| self.globals.get(&address).cloned())
    }

    /// The comment at `address`, if any.
    pub fn comment(&self, address: u64) -> Option<&'a str> {
        self.comments.get(&address).map(String::as_str)
    }

    /// Every comment by address, for `pseudocode::PseudoContext::comments`.
    pub fn comments(&self) -> &'a BTreeMap<u64, String> {
        self.comments
    }

    /// Global and label names by address.
    pub fn globals(&self) -> &'a BTreeMap<u64, String> {
        self.globals
    }

    /// The open function's plate comment, for
    /// `pseudocode::PseudoContext::plate` (`None` falls back to the
    /// decompilation's own).
    pub fn plate(&self) -> Option<&'a str> {
        self.plate
    }
}

fn empty_map() -> &'static BTreeMap<u64, String> {
    static EMPTY: OnceLock<BTreeMap<u64, String>> = OnceLock::new();
    EMPTY.get_or_init(BTreeMap::new)
}

/// Run an item menu's Rename or Comment on `tab` (see
/// [`Tab::handle_item`]). True when the entry was handled here.
#[cfg(test)]
pub(crate) fn handle_item(
    tab: &mut Tab,
    action: impl Borrow<ItemAction>,
    target: impl Borrow<ItemTarget>,
) -> bool {
    tab.handle_item(action, target)
}

impl Tab {
    /// Run an item menu's Rename or Comment entry: open the editor on what
    /// the item names, placed at the right-click that opened the menu.
    /// Other entries are not handled here (false).
    pub(crate) fn handle_item(
        &mut self,
        action: impl Borrow<ItemAction>,
        target: impl Borrow<ItemTarget>,
    ) -> bool {
        let anchor = self.annotate.right_click.take();
        self.annotate.anchor_from = anchor;
        self.open_item_editor(*action.borrow(), target.borrow(), anchor.map(|(at, _)| at))
    }

    /// [`Self::handle_item`] with the editor placed at `anchor` (the row
    /// or token on screen), as a keyboard shortcut on the cursor row does.
    pub(crate) fn handle_item_at(
        &mut self,
        action: impl Borrow<ItemAction>,
        target: impl Borrow<ItemTarget>,
        anchor: Option<Pos2>,
    ) -> bool {
        self.annotate.anchor_from = None;
        self.open_item_editor(*action.borrow(), target.borrow(), anchor)
    }

    fn open_item_editor(
        &mut self,
        action: ItemAction,
        target: &ItemTarget,
        anchor: Option<Pos2>,
    ) -> bool {
        // A struct field is renamed through the type that declares it.
        if action == ItemAction::Rename && self.rename_field(target) {
            return true;
        }
        let Some((annotation, fields)) = self.annotation_request(action, target) else {
            return false;
        };
        self.annotate.shown = match target {
            ItemTarget::Function { name, .. } | ItemTarget::Name { name, .. } => Some(name.clone()),
            _ => None,
        };
        self.open_editor_named(annotation, fields, anchor);
        true
    }

    /// What Rename or Comment on `item` edits.
    fn annotation_request(
        &self,
        action: ItemAction,
        item: &ItemTarget,
    ) -> Option<(AnnotationTarget, EditorFields)> {
        self.binary_id()?;
        let open = self.state.view.as_ref().map(function_entry);
        let is_function =
            |address: u64| open == Some(address) || self.state.function(address).is_some();
        match action {
            ItemAction::Rename => {
                let target = match item {
                    ItemTarget::Function { address, .. } => AnnotationTarget::Function(*address),
                    ItemTarget::Name {
                        address: Some(address),
                        ..
                    }
                    | ItemTarget::Address(address) => {
                        if is_function(*address) {
                            AnnotationTarget::Function(*address)
                        } else {
                            AnnotationTarget::Global(*address)
                        }
                    }
                    // A word with no address in the pseudocode: a
                    // parameter or local of the open function.
                    ItemTarget::Name {
                        address: None,
                        name,
                    } => AnnotationTarget::Local {
                        function: open?,
                        name: name.clone(),
                    },
                    // A line: the function it belongs to.
                    ItemTarget::Line { .. } => AnnotationTarget::Function(open?),
                    ItemTarget::String { .. } => return None,
                };
                Some((target, EditorFields::Name))
            }
            ItemAction::Comment => match item {
                ItemTarget::Function { address, .. } => {
                    Some((AnnotationTarget::Function(*address), EditorFields::Comment))
                }
                other => Some((
                    AnnotationTarget::AddressComment(other.address()?),
                    EditorFields::Comment,
                )),
            },
            _ => None,
        }
    }

    /// Open the editor on `target`, prefilled with what it shows now.
    pub(super) fn open_editor(
        &mut self,
        target: AnnotationTarget,
        fields: EditorFields,
        anchor: Option<Pos2>,
    ) {
        self.annotate.shown = None;
        self.open_editor_named(target, fields, anchor);
    }

    /// [`Self::open_editor`], keeping the name the item showed.
    fn open_editor_named(
        &mut self,
        target: AnnotationTarget,
        fields: EditorFields,
        anchor: Option<Pos2>,
    ) {
        if self.details.annotation.saving
            || (self.details.annotation.open && self.details.annotation.dirty())
        {
            return;
        }
        let mut prefill = self.prefill(&target);
        // Let typing start immediately, but require a checked snapshot
        // before Save. The function list alone has no comment or revision.
        prefill.revision = None;
        self.annotate.editor_read.cancel();
        let title = editor_title(&target, fields, &prefill);
        let follows = matches!(target, AnnotationTarget::Function(address)
            if self.state.view.as_ref().map(function_entry) == Some(address));
        self.details
            .annotation
            .open_for(target, fields, title, prefill, anchor);
        if follows {
            // The heading and the editor take the function's annotations
            // as read now.
            self.details.annotation.follow_current();
            if !self.details.annotation.loading && !self.details.annotation.saving {
                self.load_annotation();
            }
        } else {
            self.details.annotation.refresh = true;
        }
    }

    /// What `target` shows now, from what this tab has read.
    fn prefill(&self, target: &AnnotationTarget) -> Prefill {
        let open = self.state.view.as_ref().map(function_entry);
        let notes = self.annotate.function.as_ref();
        let revision = self.annotate.revision;
        match target {
            AnnotationTarget::Function(address) => {
                let row = self.state.function(*address);
                let generated = row.map_or_else(
                    || format!("sub_{address:x}"),
                    |row| {
                        FunctionRow {
                            annotated_name: None,
                            ..row.clone()
                        }
                        .display_name()
                    },
                );
                let current = self
                    .details
                    .annotation
                    .current
                    .as_ref()
                    .filter(|_| open == Some(*address));
                let notes = notes.filter(|notes| notes.entry == *address);
                let saved_name = current
                    .and_then(|current| current.rename.clone())
                    .or_else(|| notes.and_then(|notes| notes.name.clone()))
                    .or_else(|| row.and_then(|row| row.annotated_name.clone()))
                    .filter(|name| !name.is_empty());
                let comment = current
                    .and_then(|current| current.comment.clone())
                    .or_else(|| notes.and_then(|notes| notes.comment.clone()));
                Prefill {
                    name: saved_name.clone().unwrap_or_else(|| generated.clone()),
                    generated,
                    saved_name,
                    comment,
                    revision,
                }
            }
            AnnotationTarget::Local { function, name } => {
                let notes = notes.filter(|notes| notes.entry == *function);
                let identifier = notes.map_or(name.as_str(), |notes| notes.identifier(name));
                let saved_name = notes
                    .and_then(|notes| notes.variables.get(identifier))
                    .map(|(name, _)| name.clone());
                Prefill {
                    name: name.clone(),
                    generated: identifier.to_owned(),
                    saved_name,
                    comment: None,
                    revision,
                }
            }
            AnnotationTarget::Global(address) => {
                let saved_name = self.annotate.wide.globals.get(address).cloned();
                let shown = self
                    .annotate
                    .shown
                    .clone()
                    .or_else(|| self.listing_context().name(*address));
                Prefill {
                    name: saved_name
                        .clone()
                        .or_else(|| shown.clone())
                        .unwrap_or_else(|| format!("g_{address:x}")),
                    // What the item showed, when that was not the saved name.
                    generated: shown
                        .filter(|shown| Some(shown) != saved_name.as_ref())
                        .unwrap_or_default(),
                    saved_name,
                    comment: None,
                    revision,
                }
            }
            AnnotationTarget::AddressComment(address) => Prefill {
                comment: self.annotate.wide.comments.get(address).cloned(),
                revision,
                ..Default::default()
            },
        }
    }

    /// Read the open function's name and comment (the heading's and the
    /// Annotate editor's).
    pub(super) fn load_annotation(&mut self) {
        let (Some(binary_id), Some(view)) = (self.binary_id().map(str::to_owned), &self.state.view)
        else {
            return;
        };
        self.details.annotation.loading = true;
        self.details.annotation.error = None;
        self.worker
            .load_annotations(binary_id, function_entry(view), view.selection);
    }

    /// Once a frame (active tab): finished reads and saves, keeping the
    /// notes current, and the editor popup.
    pub(super) fn annotation_window(&mut self, ctx: &egui::Context) {
        self.track_right_click(ctx);
        self.poll_annotations(ctx);
        self.types_window(ctx);
        self.run_history(ctx);
        self.keep_annotations_current(ctx);
        if self.details.annotation.open && self.details.annotation.target().is_none() {
            // Opened without a target (a launch option): the function.
            match self.state.view.as_ref().map(function_entry) {
                Some(entry) => {
                    self.open_editor(AnnotationTarget::Function(entry), EditorFields::Both, None);
                }
                None => self.details.annotation.close(),
            }
        }
        if let Some((_, at)) = self.annotate.anchor_from.take()
            && ctx.input(|input| input.time) - at > ANCHOR_SECS
        {
            // The menu was opened long ago: centre the editor instead.
            let editor = &mut self.details.annotation;
            if let Some(target) = editor.target().cloned() {
                let fields = editor.fields();
                self.open_editor_named(target, fields, None);
            }
        }
        self.refresh_editor(ctx);
        match self.details.annotation.window(ctx) {
            Some(AnnotationAction::Reload) => {
                self.annotate.stale = true;
                self.details.annotation.error = None;
                self.details.annotation.refresh = true;
                ctx.request_repaint();
            }
            Some(AnnotationAction::Save(save)) => self.save_annotation_edit(ctx, save),
            None => {}
        }
    }

    fn track_right_click(&mut self, ctx: &egui::Context) {
        let click = ctx.input(|input| {
            input
                .pointer
                .button_pressed(egui::PointerButton::Secondary)
                .then(|| input.pointer.interact_pos().map(|at| (at, input.time)))
                .flatten()
        });
        if click.is_some() {
            self.annotate.right_click = click;
        }
    }

    /// Take finished reads and saves.
    fn poll_annotations(&mut self, ctx: &egui::Context) {
        if let Some(result) = self.annotate.read.poll() {
            match result {
                Ok(read) => {
                    self.annotate.revision = Some(read.revision);
                    if let Some(wide) = read.wide {
                        if let Some(partial) = &wide.partial
                            && wide.partial != self.annotate.wide.partial
                        {
                            self.state.activity.log(partial.clone());
                        }
                        self.annotate.wide = wide;
                    }
                    self.annotate.function = read.function;
                    self.annotate.error = None;
                    self.details.annotation.refresh_after(read.revision);
                }
                Err(message) => {
                    if self.annotate.error.as_deref() != Some(message.as_str()) {
                        self.state
                            .activity
                            .log(format!("Annotations could not be read ({message})"));
                    }
                    self.annotate.error = Some(message);
                }
            }
        }
        if let Some(result) = self.annotate.write.poll() {
            self.finish_annotation_save(ctx, result);
        }
        if let Some(result) = self.annotate.revert.poll() {
            self.finish_revert(ctx, result);
        }
    }

    /// Switching tabs must not strand a save, including a queued Undo.
    pub(super) fn poll_hidden_writes(&mut self, ctx: &egui::Context) {
        self.poll_annotations(ctx);
        self.poll_hidden_type_writes(ctx);
        self.run_history(ctx);
    }

    /// Only called after the window's discard confirmation and a second
    /// check for writes in flight.
    pub(crate) fn discard_edits(&mut self) {
        debug_assert!(!self.has_pending_writes());
        self.details.annotation.close();
        self.annotate.types.editor.close();
        self.annotate.types.set_type.close();
        self.annotate.types.field.close();
        self.bookmarks.draft = None;
    }

    /// Only a complete read of this particular target can advance the
    /// editor's base. A different function may already be selected.
    fn refresh_editor(&mut self, ctx: &egui::Context) {
        let editor = &mut self.details.annotation;
        let Some(target) = editor.target().cloned() else {
            if self.annotate.editor_read.pending() {
                self.annotate.editor_read.cancel();
            }
            return;
        };
        if editor.saving {
            return;
        }
        if let Some(result) = self.annotate.editor_read.poll() {
            match result {
                Ok(prefill) => editor.refill(prefill),
                Err(message) => editor.error = Some(message),
            }
        }
        if !editor.refresh || self.annotate.editor_read.pending() {
            return;
        }
        let mut prefill = editor.latest().clone();
        editor.refresh = false;
        let Some(binary_id) = self.binary_id().map(str::to_owned) else {
            return;
        };
        self.annotate
            .editor_read
            .request(ctx, &self.worker, move |worker, current| {
                match target {
                    AnnotationTarget::Function(address) => {
                        let read = |kind| {
                            worker.call(
                                "annotations",
                                FunctionAnnotations::arguments(&binary_id, address, kind),
                                current,
                            )
                        };
                        let values = FunctionAnnotations::parse(
                            &read(FUNCTION_NAME)?,
                            &read(FUNCTION_COMMENT)?,
                        )?;
                        prefill.revision = Some(values.revision);
                        prefill.comment = values.comment;
                        prefill.saved_name = values.rename;
                    }
                    _ => {
                        let address = hex(target.address());
                        let (kind, key) = match target {
                            AnnotationTarget::Local { .. } => {
                                (VARIABLE_NAME, format!("{address}/{}", prefill.generated))
                            }
                            AnnotationTarget::Global(_) => (GLOBAL_NAME, address),
                            _ => (ADDRESS_COMMENT, address),
                        };
                        let query = AnnotationQuery {
                            kind: Some(kind),
                            key: Some(key),
                            ..Default::default()
                        };
                        let reply =
                            worker.call("annotations", query.arguments(&binary_id, 0), current)?;
                        let page = AnnotationPage::parse(&reply)?;
                        if page.next_offset.is_some()
                            || page.entries.len() != page.total
                            || page.total > 1
                            || page
                                .entries
                                .iter()
                                .any(|row| row.kind != kind || Some(&row.key) != query.key.as_ref())
                        {
                            return Err("The annotation could not be read in full.".into());
                        }
                        prefill.revision = Some(page.revision);
                        let value = page.entries.into_iter().next().map(|row| row.value);
                        if kind == ADDRESS_COMMENT {
                            prefill.comment = value;
                        } else {
                            prefill.saved_name = value;
                        }
                    }
                }
                if target.has_name() {
                    prefill.name = prefill
                        .saved_name
                        .clone()
                        .unwrap_or_else(|| prefill.generated.clone());
                }
                Ok(prefill)
            });
    }

    /// Read the notes again for another binary or function, or when the
    /// decompilation says the set changed.
    fn keep_annotations_current(&mut self, ctx: &egui::Context) {
        let Some(binary_id) = self
            .state
            .binary
            .as_ref()
            .filter(|binary| !binary.loading && binary.error.is_none())
            .and_then(|binary| binary.binary_id.clone())
        else {
            return;
        };
        if self.annotate.binary.as_deref() != Some(binary_id.as_str()) {
            self.annotate.read.cancel();
            self.annotate.binary = Some(binary_id.clone());
            self.annotate.revision = None;
            self.annotate.wide = WideNotes::default();
            self.annotate.function = None;
            self.annotate.requested = None;
            self.annotate.seen = None;
        }
        let entry = self.state.view.as_ref().map(function_entry);
        if let Some(applied) = self
            .state
            .view
            .as_ref()
            .and_then(|view| view.decompilation.as_ref())
            .map(|decompilation| decompilation.annotation_revision)
            && self.annotate.seen != Some(applied)
        {
            self.annotate.seen = Some(applied);
            if applied != self.annotate.revision {
                self.annotate.stale = true;
            }
        }
        let key = (binary_id.clone(), entry);
        let moved = self.annotate.requested.as_ref() != Some(&key);
        if !moved && !(self.annotate.stale && !self.annotate.read.pending()) {
            return;
        }
        self.annotate.stale = false;
        self.annotate.requested = Some(key);
        let known = self.annotate.revision;
        self.annotate
            .read
            .request(ctx, &self.worker, move |worker, current| {
                worker.read_annotations(&binary_id, entry, known, current)
            });
    }

    pub(super) fn can_restore_previous(&self) -> bool {
        self.annotate.restoring.is_none()
            && !self.details.annotation.saving
            && !self.details.annotation.open
    }

    pub(super) fn restore_previous(&mut self, address: u64) {
        if self.can_restore_previous()
            && let Some(binary_id) = self.binary_id().map(str::to_owned)
            && let Some(revert) = self.session.annotation_revert.take()
            && revert.selection == self.selection()
        {
            self.annotate.restoring = Some((revert.selection, address));
            self.worker.save_annotation(
                binary_id,
                address,
                revert.selection,
                revert.rename,
                revert.comment,
                revert.revision,
            );
        }
    }

    pub(super) fn finish_restore(&mut self, selection: u64, result: Result<(), String>) {
        let Some((pending, address)) = self.annotate.restoring else {
            return;
        };
        if pending != selection {
            return;
        }
        self.annotate.restoring = None;
        // Navigation may have opened another editor or started a save.
        // Never clear that editor's saving flag or assign it this error.
        match result {
            Ok(()) if selection == self.selection() && !self.details.annotation.open => {
                self.session.names_refresh = true;
                self.load_annotation();
            }
            Ok(()) => self
                .state
                .activity
                .log(format!("Saved annotations at 0x{address:x}")),
            Err(error) => self.state.activity.error(format!(
                "Could not save annotations at 0x{address:x} ({error})"
            )),
        }
    }

    fn save_annotation_edit(&mut self, ctx: &egui::Context, save: AnnotationSave) {
        let Some(binary_id) = self.binary_id().map(str::to_owned) else {
            return;
        };
        let (edits, base) = annotation_edits(&save, self.annotate.function.as_ref());
        if edits.is_empty() {
            self.details.annotation.saved(Ok(()));
            return;
        }
        self.details.annotation.saving = true;
        self.details.annotation.error = None;
        let expected = save.start.revision;
        self.annotate.saving = Some(Saving {
            save,
            binary_id: binary_id.clone(),
            edits: edits.clone(),
            base: base.clone(),
        });
        self.annotate
            .write
            .request(ctx, &self.worker, move |worker, _| {
                worker.write_annotations(&binary_id, &edits, expected, &base)
            });
    }

    fn finish_annotation_save(&mut self, ctx: &egui::Context, result: Result<Option<u64>, String>) {
        let saving = self.annotate.saving.take();
        let Some(Saving {
            save,
            binary_id,
            edits,
            base,
        }) = saving
        else {
            self.details.annotation.saving = false;
            return;
        };
        let revision = match result {
            Ok(revision) => revision,
            Err(message) => {
                self.details.annotation.saved(Err(message));
                // A concurrent change may have won the race between a
                // read and a save. Recheck the exact target for conflicts.
                self.details.annotation.refresh = true;
                return;
            }
        };
        let notice = saved_notice(&save);
        if let Some(change) = Change::saved(
            &binary_id,
            save.target.clone(),
            notice.clone(),
            &edits,
            &base,
            revision,
        ) {
            self.annotate.history.record(change);
            self.annotate.types.annotation_recorded(&binary_id);
        }
        self.details.annotation.saved(Ok(()));
        if self.binary_id() == Some(binary_id.as_str()) {
            self.annotation_changed(ctx, &save.target, &edits, notice);
        } else {
            // The tab moved to another file while the save ran.
            self.state.activity.log(notice);
        }
    }

    /// After a save, undo or redo: show `edits` at once (the next read
    /// confirms them), say what happened and read the views again.
    fn annotation_changed(
        &mut self,
        ctx: &egui::Context,
        target: &AnnotationTarget,
        edits: &[AnnotationEdit],
        notice: String,
    ) {
        self.apply_edits(edits);
        widgets::flash(ctx, notice.clone());
        self.state.activity.log(notice);
        self.read_annotations_again(target);
    }

    /// After an import, a debug file or library signatures wrote outside
    /// the editor: read the open pseudocode, the notes and the heading
    /// again.
    pub(crate) fn annotations_written(&mut self) {
        self.session.names_refresh = true;
        self.annotate.stale = true;
        self.load_annotation();
    }

    /// Read the pseudocode (it shows the names the engine applies), the
    /// notes and, for the open function, its heading again.
    fn read_annotations_again(&mut self, target: &AnnotationTarget) {
        self.session.names_refresh = true;
        self.annotate.stale = true;
        if matches!(target, AnnotationTarget::Function(address)
            if self.state.view.as_ref().map(function_entry) == Some(*address))
        {
            self.load_annotation();
        }
    }

    /// Show written edits in the function list and the notes at once.
    fn apply_edits(&mut self, edits: &[AnnotationEdit]) {
        for edit in edits {
            let value = edit.value.clone();
            let address = edit.address;
            let notes = self
                .annotate
                .function
                .as_mut()
                .filter(|notes| notes.entry == address);
            match edit.kind {
                FUNCTION_NAME => {
                    if let Some(notes) = notes {
                        notes.name = value.clone();
                    }
                    self.state.update_function_annotation(address, value);
                }
                FUNCTION_COMMENT => {
                    if let Some(notes) = notes {
                        notes.comment = value;
                    }
                }
                VARIABLE_NAME => {
                    if let (Some(notes), Some(variable)) = (notes, &edit.variable) {
                        match value {
                            Some(name) => notes.variables.insert(variable.clone(), (name, None)),
                            None => notes.variables.remove(variable),
                        };
                    }
                }
                GLOBAL_NAME | ADDRESS_COMMENT => {
                    let map = if edit.kind == GLOBAL_NAME {
                        &mut self.annotate.wide.globals
                    } else {
                        &mut self.annotate.wide.comments
                    };
                    let map = Arc::make_mut(map);
                    match value {
                        Some(text) => map.insert(address, text),
                        None => map.remove(&address),
                    };
                }
                _ => {}
            }
        }
    }

    /// Once a frame: start the next queued undo or redo once no save or
    /// other undo is being written.
    fn run_history(&mut self, ctx: &egui::Context) {
        if self.annotate.queued.is_empty()
            || self.annotate.revert.pending()
            || self.annotate.write.pending()
            || self.annotate.restoring.is_some()
            || self.details.annotation.saving
            || self.annotate.types.busy()
        {
            return;
        }
        let direction = self.annotate.queued.pop_front().expect("queued");
        if let Some(binary_id) = self.binary_id().map(str::to_owned)
            && self.annotate.types.next_track(&binary_id, direction) == types::Track::Types
        {
            self.run_type_history(ctx, direction);
            return;
        }
        let change = self.binary_id().map(str::to_owned).and_then(|binary_id| {
            let change = self.annotate.history.take(&binary_id, direction);
            if change.is_some() {
                self.annotate.types.notes_taken(&binary_id, direction);
            }
            change
        });
        // The annotation history dropped its oldest edits (it keeps fewer
        // than the order): the type changes under them are next.
        if change.is_none()
            && let Some(binary_id) = self.binary_id().map(str::to_owned)
            && self.annotate.types.notes_gone(&binary_id, direction)
        {
            self.run_type_history(ctx, direction);
            return;
        }
        let Some(change) = change else {
            self.annotate.queued.clear();
            let notice = match direction {
                Direction::Undo => "Nothing to undo",
                Direction::Redo => "Nothing to redo",
            };
            widgets::flash(ctx, notice);
            return;
        };
        let (edits, base) = change.writes(direction);
        let binary_id = change.binary_id.clone();
        let expected = change.revision;
        self.annotate.reverting = Some((direction, change));
        self.annotate
            .revert
            .request(ctx, &self.worker, move |worker, _| {
                worker.revert_annotations(&binary_id, &edits, expected, &base)
            });
    }

    /// An undo or redo finished: show it, or say why nothing changed.
    fn finish_revert(&mut self, ctx: &egui::Context, result: Result<Reverted, String>) {
        let Some((direction, change)) = self.annotate.reverting.take() else {
            return;
        };
        let verb = direction.verb();
        match result {
            Ok(Reverted::Saved(revision)) => {
                let (edits, _) = change.writes(direction);
                let notice = format!("{}: {}", direction.done(), change.label);
                let target = change.target.clone();
                let here = self.binary_id() == Some(change.binary_id.as_str());
                self.annotate
                    .types
                    .notes_written(&change.binary_id, direction);
                self.annotate.history.taken(direction, change, revision);
                if here {
                    self.annotation_changed(ctx, &target, &edits, notice);
                } else {
                    self.state.activity.log(notice);
                }
            }
            Ok(Reverted::Conflict(reason)) => {
                // The change cannot be taken any more: it is dropped, and
                // the views read the entry as it is now.
                self.annotate.queued.clear();
                let verb = verb.to_lowercase();
                widgets::flash(ctx, format!("Cannot {verb}: {reason}"));
                self.state.activity.log(format!(
                    "Cannot {verb} ({}): {reason}. Nothing was changed.",
                    change.label
                ));
                if self.binary_id() == Some(change.binary_id.as_str()) {
                    self.read_annotations_again(&change.target);
                }
            }
            Err(message) => {
                self.annotate.queued.clear();
                widgets::flash(ctx, format!("{verb} failed: {message}"));
                self.state
                    .activity
                    .log(format!("{verb} failed ({}): {message}", change.label));
                self.annotate
                    .types
                    .notes_put_back(&change.binary_id, direction);
                self.annotate.history.put_back(direction, change);
            }
        }
    }

    /// Queue an undo or redo (they run one at a time, in order).
    fn queue_history(&mut self, direction: Direction) {
        if self.annotate.queued.len() < QUEUED {
            self.annotate.queued.push_back(direction);
        }
    }
}

/// The edits that save `save`, and the values they started from. A name
/// typed back to the generated one, or emptied, removes the annotation.
pub(super) fn annotation_edits(
    save: &AnnotationSave,
    notes: Option<&FunctionNotes>,
) -> (Vec<AnnotationEdit>, Vec<EditBase>) {
    let mut edits = Vec::new();
    let mut base = Vec::new();
    let mut push = |edit: AnnotationEdit, saved: Option<String>| {
        // Removing what is not there changes nothing.
        if edit.value.is_none() && saved.is_none() {
            return;
        }
        base.push(EditBase {
            kind: edit.kind,
            key: edit.key(),
            value: saved,
        });
        edits.push(edit);
    };
    let start = &save.start;
    let name_value = |rename: &str, generated: &str| {
        (!rename.is_empty() && rename != generated).then(|| rename.to_owned())
    };
    match &save.target {
        AnnotationTarget::Function(address) => {
            if let Some(rename) = &save.rename {
                push(
                    AnnotationEdit {
                        kind: FUNCTION_NAME,
                        address: *address,
                        variable: None,
                        value: name_value(rename, &start.generated),
                    },
                    start.saved_name.clone(),
                );
            }
            if let Some(comment) = &save.comment {
                push(
                    AnnotationEdit {
                        kind: FUNCTION_COMMENT,
                        address: *address,
                        variable: None,
                        value: (!comment.is_empty()).then(|| comment.clone()),
                    },
                    start.comment.clone(),
                );
            }
        }
        AnnotationTarget::Local { function, name } => {
            if let Some(rename) = &save.rename {
                // A rename by another client can make the displayed
                // spelling disappear or refer to a different local.
                let identifier = if !start.generated.is_empty() {
                    &start.generated
                } else {
                    notes
                        .filter(|notes| notes.entry == *function)
                        .map_or(name.as_str(), |notes| notes.identifier(name))
                };
                push(
                    AnnotationEdit {
                        kind: VARIABLE_NAME,
                        address: *function,
                        variable: Some(identifier.to_owned()),
                        value: name_value(rename, identifier),
                    },
                    start.saved_name.clone(),
                );
            }
        }
        AnnotationTarget::Global(address) => {
            if let Some(rename) = &save.rename {
                push(
                    AnnotationEdit {
                        kind: GLOBAL_NAME,
                        address: *address,
                        variable: None,
                        value: name_value(rename, &start.generated),
                    },
                    start.saved_name.clone(),
                );
            }
        }
        AnnotationTarget::AddressComment(address) => {
            if let Some(comment) = &save.comment {
                push(
                    AnnotationEdit {
                        kind: ADDRESS_COMMENT,
                        address: *address,
                        variable: None,
                        value: (!comment.is_empty()).then(|| comment.clone()),
                    },
                    start.comment.clone(),
                );
            }
        }
    }
    (edits, base)
}

/// The editor's title: what it edits, by its current name or address.
fn editor_title(target: &AnnotationTarget, fields: EditorFields, prefill: &Prefill) -> String {
    match (target, fields) {
        (AnnotationTarget::Function(_), EditorFields::Both) => {
            format!("Annotate {}", prefill.name)
        }
        (AnnotationTarget::Function(_), EditorFields::Comment) => {
            format!("Comment on {}", prefill.name)
        }
        (AnnotationTarget::Function(_), EditorFields::Name) => {
            format!("Rename Function {}", prefill.name)
        }
        (AnnotationTarget::Local { name, .. }, _) => format!("Rename Local {name}"),
        (AnnotationTarget::Global(address), _) => {
            format!("Rename {} at {}", prefill.name, text::addr(*address))
        }
        (AnnotationTarget::AddressComment(address), _) => {
            format!("Comment at {}", text::addr(*address))
        }
    }
}

/// The notice after a save: what changed, in a few words.
fn saved_notice(save: &AnnotationSave) -> String {
    let name = |rename: &str| {
        if rename.is_empty() || rename == save.start.generated {
            format!("Restored {}", save.start.generated)
        } else {
            format!("Renamed {} to {rename}", save.start.name)
        }
    };
    match (&save.rename, &save.comment) {
        (Some(rename), None) if save.start.generated.is_empty() && rename.is_empty() => {
            format!("Removed the name of {}", save.start.name)
        }
        (Some(rename), None) => name(rename),
        (None, Some(comment)) if comment.is_empty() => "Comment removed".to_owned(),
        (None, Some(_)) => match &save.target {
            AnnotationTarget::AddressComment(address) => {
                format!("Comment saved at {}", text::addr(*address))
            }
            _ => format!("Comment saved on {}", save.start.name),
        },
        _ => format!("Saved annotations of {}", save.start.name),
    }
}

/// Hooks for the listings and Edit.
impl Tab {
    /// Open the Annotate editor (name and comment) for the open function.
    pub(super) fn open_annotation_editor(&mut self) {
        if let Some(entry) = self.state.view.as_ref().map(function_entry) {
            self.open_editor(AnnotationTarget::Function(entry), EditorFields::Both, None);
        }
    }

    /// Rename `target` (needs a function open).
    #[cfg(test)]
    pub(crate) fn open_rename(&mut self, target: &ItemTarget) {
        if self.state.view.is_some() {
            self.handle_item(ItemAction::Rename, target);
        }
    }

    /// Comment at `address` (needs a function open).
    pub(crate) fn open_comment(&mut self, address: u64) {
        if self.state.view.is_some() {
            self.handle_item(ItemAction::Comment, ItemTarget::Address(address));
        }
    }

    /// Names, comments and the plate comment for the code listings.
    pub(crate) fn listing_context(&self) -> ListingContext<'_> {
        ListingContext::of(
            self.state.binary.as_ref(),
            &self.annotate,
            self.state.view.as_ref().map(function_entry),
        )
    }

    /// Undo this tab's last saved rename, comment or type write on the open binary
    /// (Edit > Undo outside a text field). It is written on the next frame;
    /// an entry changed since by an agent or another window is not
    /// overwritten (the flash and the Log say who changed it).
    pub(crate) fn undo(&mut self) {
        self.queue_history(Direction::Undo);
    }

    /// Make the last undone edit again (Edit > Redo outside a text field).
    pub(crate) fn redo(&mut self) {
        self.queue_history(Direction::Redo);
    }

    /// The annotation kinds the change Edit > Undo (`redo` false) or Redo
    /// takes next on the open binary wrote; `None` when there is none.
    pub(crate) fn history_next(&self, redo: bool) -> Option<Vec<&'static str>> {
        let direction = if redo {
            Direction::Redo
        } else {
            Direction::Undo
        };
        let binary_id = self.binary_id()?;
        if self.annotate.types.next_track(binary_id, direction) == types::Track::Types {
            let change = self.annotate.types.next(binary_id, direction)?;
            return Some(change.steps.iter().map(|step| step.kind).collect());
        }
        match self.annotate.history.next(binary_id, direction) {
            Some(change) => Some(change.steps.iter().map(|step| step.edit.kind).collect()),
            // The annotation edits the order still names were dropped:
            // Undo reaches the type changes under them.
            None => {
                let change = self.annotate.types.next(binary_id, direction)?;
                Some(change.steps.iter().map(|step| step.kind).collect())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tab that looks loaded, without a server: `main` at 0x1000 and
    /// `helper` at 0x2000, with `main` open.
    fn loaded() -> Tab {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        tab.state.apply(Event::FunctionsPage {
            generation: 1,
            page: crate::mcp::tools::FunctionPage {
                binary_id: Some("a".repeat(64)),
                rows: vec![
                    FunctionRow {
                        address: 0x1000,
                        name: Some("main".into()),
                        size: Some(0x20),
                        ..Default::default()
                    },
                    FunctionRow {
                        address: 0x2000,
                        annotated_name: Some("helper".into()),
                        size: Some(0x20),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
        });
        tab.state.binary.as_mut().unwrap().loading = false;
        tab.follow(&ItemTarget::Address(0x1000));
        tab.annotate.binary = Some("a".repeat(64));
        tab.annotate.revision = Some(7);
        tab.annotate.function = Some(FunctionNotes {
            entry: 0x1000,
            comment: Some("Entry point.".into()),
            variables: [("v2".to_owned(), ("count".to_owned(), None))].into(),
            ..Default::default()
        });
        tab.annotate.wide = WideNotes {
            comments: Arc::new([(0x1004, "checks argc".to_owned())].into()),
            globals: Arc::new([(0x9000, "g_table".to_owned())].into()),
            partial: None,
        };
        tab
    }

    fn opened(tab: &Tab) -> (AnnotationTarget, EditorFields, String, String) {
        let editor = &tab.details.annotation;
        (
            editor.target().cloned().expect("the editor is open"),
            editor.fields(),
            editor.name_text().to_owned(),
            editor.comment_text().to_owned(),
        )
    }

    #[test]
    fn restore_previous_stays_guarded_across_navigation_without_touching_a_new_save() {
        let mut tab = loaded();
        let selection = tab.selection();
        tab.session.annotation_revert = Some(AnnotationRevert {
            selection,
            revision: 7,
            rename: Some("earlier".into()),
            comment: None,
        });
        tab.restore_previous(0x1000);
        assert!(tab.has_pending_writes() && tab.writing());
        assert!(!tab.details.annotation.open && !tab.details.annotation.saving);
        tab.follow(&ItemTarget::Address(0x2000));
        assert_ne!(selection, tab.selection());
        assert!(tab.has_pending_writes() && !tab.can_restore_previous());
        tab.apply_event(Event::AnnotationSaved {
            selection: tab.selection(),
            result: Ok(()),
        });
        assert!(
            tab.has_pending_writes(),
            "a different selection cannot release the guard"
        );
        tab.open_comment(0x2004);
        tab.begin_saving_for_test();
        // No server in this fixture. The restore fails after the user
        // has moved and begun saving on another function.
        loop {
            let event = tab
                .events
                .recv_timeout(std::time::Duration::from_secs(3))
                .unwrap();
            if let Event::AnnotationSaved { .. } = event {
                tab.apply_event(event);
                break;
            }
        }
        assert!(tab.annotate.restoring.is_none());
        assert!(
            tab.state
                .activity
                .last_error
                .as_deref()
                .unwrap()
                .contains("0x1000")
        );
        assert!(tab.details.annotation.error.is_none());
        assert_eq!(opened(&tab).0, AnnotationTarget::AddressComment(0x2004));
        assert!(tab.details.annotation.saving && tab.has_pending_writes());
        tab.details.annotation.saved(Ok(()));
        assert!(!tab.has_pending_writes());
    }

    #[test]
    fn user_and_agent_navigation_keep_the_original_draft_target() {
        let mut tab = loaded();
        tab.edit_bookmark_for_test();
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        tab.open_editor(AnnotationTarget::Function(0x1000), EditorFields::Name, None);
        tab.details.annotation.loaded(Ok(FunctionAnnotations {
            revision: 7,
            ..Default::default()
        }));
        for events in [vec![], vec![], vec![egui::Event::Text("mine".into())]] {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |_| {
                    tab.details.annotation.window(&ctx);
                },
            );
            output.textures_delta.clear();
        }
        assert!(tab.details.annotation.dirty() && tab.bookmarks.dirty());
        tab.follow(&ItemTarget::Address(0x2000));
        assert_eq!(tab.state.selected_function, Some(0x2000));
        tab.details.annotation.loaded(Ok(FunctionAnnotations {
            rename: Some("another".into()),
            revision: 8,
            ..Default::default()
        }));
        assert_eq!(tab.details.annotation.latest().revision, Some(7));
        tab.browse_to(0x1000);
        tab.navigate_to(
            Navigation::parse(serde_json::json!({
                "binary_id": "a".repeat(64), "address": "0x2000"
            }))
            .unwrap(),
        );
        tab.navigate_from_session();
        assert_eq!(tab.state.selected_function, Some(0x2000));
        assert_eq!(opened(&tab).0, AnnotationTarget::Function(0x1000));
        assert_eq!(opened(&tab).2, "mine");
        assert!(tab.details.annotation.dirty() && tab.bookmarks.dirty());
    }

    #[test]
    fn a_local_draft_is_bound_to_its_identifier_after_navigation_or_rename() {
        let mut tab = loaded();
        let target = AnnotationTarget::Local {
            function: 0x1000,
            name: "count".into(),
        };
        let start = tab.prefill(&target);
        let draft = save(target, Some("total"), None, start);
        tab.follow(&ItemTarget::Address(0x2000));
        let (edits, _) = annotation_edits(&draft, None);
        assert_eq!(edits[0].key(), "0x1000/v2");
    }

    #[test]
    fn typed_annotation_survives_a_second_editor_request_and_failed_write() {
        let mut tab = loaded();
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        tab.open_editor(AnnotationTarget::Function(0x1000), EditorFields::Name, None);
        for events in [vec![], vec![], vec![egui::Event::Text("entry".into())]] {
            let raw = egui::RawInput {
                events,
                ..Default::default()
            };
            let mut output = ctx.run_ui(raw, |_| {
                tab.details.annotation.window(&ctx);
            });
            output.textures_delta.clear();
        }
        assert!(tab.has_unsaved_edits());
        tab.open_editor(
            AnnotationTarget::AddressComment(0x1004),
            EditorFields::Comment,
            None,
        );
        assert_eq!(tab.details.annotation.name_text(), "entry");
        tab.begin_saving_for_test();
        assert!(tab.has_pending_writes());
        tab.details.annotation.saved(Err("offline".into()));
        assert!(!tab.has_pending_writes() && tab.has_unsaved_edits());
        tab.details.annotation.saved(Ok(()));
        assert!(!tab.has_unsaved_edits() && !tab.writing());
    }

    #[test]
    fn rename_on_a_word_without_address_renames_a_local() {
        let mut tab = loaded();
        let name = ItemTarget::Name {
            address: None,
            name: "count".into(),
        };
        assert!(handle_item(&mut tab, ItemAction::Rename, &name));
        let (target, fields, prefill, _) = opened(&tab);
        assert_eq!(
            target,
            AnnotationTarget::Local {
                function: 0x1000,
                name: "count".into()
            }
        );
        assert_eq!(fields, EditorFields::Name);
        assert_eq!(prefill, "count", "prefilled with the name as printed");
    }

    #[test]
    fn item_menu_rename_and_comment_open_the_popup() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        // The function list's Rename, as any pane's item menu sends it.
        tab.item_action(
            &ctx,
            ItemAction::Rename,
            ItemTarget::Function {
                address: 0x2000,
                name: "helper".into(),
            },
        );
        let (target, fields, ..) = opened(&tab);
        assert_eq!(target, AnnotationTarget::Function(0x2000));
        assert_eq!(fields, EditorFields::Name);
        // Comment on a function edits its plate comment.
        tab.item_action(
            &ctx,
            ItemAction::Comment,
            ItemTarget::Function {
                address: 0x1000,
                name: "main".into(),
            },
        );
        let (target, fields, ..) = opened(&tab);
        assert_eq!(target, AnnotationTarget::Function(0x1000));
        assert_eq!(fields, EditorFields::Comment);
        // A line without an address comments the cursor.
        tab.item_action(
            &ctx,
            ItemAction::Comment,
            ItemTarget::Line {
                address: None,
                text: "}".into(),
            },
        );
        let (target, ..) = opened(&tab);
        assert_eq!(target, AnnotationTarget::AddressComment(0x1000));
    }

    #[test]
    fn the_pseudocode_names_follow_renames_and_globals() {
        let mut tab = loaded();
        tab.refresh_names_map();
        assert_eq!(tab.panes.names.map.get("helper"), Some(&0x2000));
        assert_eq!(tab.panes.names.map.get("g_table"), Some(&0x9000));
        // An agent rename changes the row in place: same length, same
        // allocation, new name.
        tab.state.update_function_annotation_by(
            0x2000,
            Some("parse_args".into()),
            Some("birch".into()),
        );
        tab.refresh_names_map();
        assert_eq!(tab.panes.names.map.get("parse_args"), Some(&0x2000));
        assert_eq!(tab.panes.names.map.get("helper"), None);
    }

    #[test]
    fn rename_and_comment_pick_their_targets() {
        let mut tab = loaded();
        tab.handle_item(
            ItemAction::Rename,
            ItemTarget::Function {
                address: 0x2000,
                name: "helper".into(),
            },
        );
        let (target, _, prefill, _) = opened(&tab);
        assert_eq!(target, AnnotationTarget::Function(0x2000));
        assert_eq!(prefill, "helper");

        tab.handle_item(
            ItemAction::Rename,
            ItemTarget::Name {
                address: Some(0x9000),
                name: "g_table".into(),
            },
        );
        let (target, _, prefill, _) = opened(&tab);
        assert_eq!(target, AnnotationTarget::Global(0x9000));
        assert_eq!(prefill, "g_table");

        tab.handle_item(
            ItemAction::Comment,
            ItemTarget::Line {
                address: Some(0x1004),
                text: "x = 1;".into(),
            },
        );
        let (target, fields, _, comment) = opened(&tab);
        assert_eq!(target, AnnotationTarget::AddressComment(0x1004));
        assert_eq!(fields, EditorFields::Comment);
        assert_eq!(comment, "checks argc");

        tab.handle_item(
            ItemAction::Comment,
            ItemTarget::Function {
                address: 0x1000,
                name: "main".into(),
            },
        );
        let (target, fields, _, comment) = opened(&tab);
        assert_eq!(target, AnnotationTarget::Function(0x1000));
        assert_eq!(fields, EditorFields::Comment);
        assert_eq!(comment, "Entry point.");

        // Not ours: Follow, Copy, and items without a place.
        assert!(!tab.handle_item(ItemAction::Follow, ItemTarget::Address(0x1000)));
        assert!(!tab.handle_item(
            ItemAction::Comment,
            ItemTarget::Line {
                address: None,
                text: "}".into()
            }
        ));
    }

    #[test]
    fn annotate_opens_both_fields_for_the_open_function() {
        let mut tab = loaded();
        tab.run_command(&egui::Context::default(), Command::Annotate);
        let (target, fields, prefill, comment) = opened(&tab);
        assert_eq!(target, AnnotationTarget::Function(0x1000));
        assert_eq!(fields, EditorFields::Both);
        assert_eq!(prefill, "main");
        assert_eq!(comment, "Entry point.");
        assert!(tab.details.annotation.loading, "reads the current values");
    }

    fn save(
        target: AnnotationTarget,
        rename: Option<&str>,
        comment: Option<&str>,
        start: Prefill,
    ) -> AnnotationSave {
        AnnotationSave {
            target,
            rename: rename.map(str::to_owned),
            comment: comment.map(str::to_owned),
            start,
        }
    }

    /// `save` as `save_annotation_edit` sends it.
    fn saving(tab: &Tab, save: AnnotationSave) -> Saving {
        let (edits, base) = annotation_edits(&save, tab.annotate.function.as_ref());
        Saving {
            save,
            binary_id: tab.binary_id().unwrap().to_owned(),
            edits,
            base,
        }
    }

    /// Save `save` and have the engine confirm it at `revision`.
    fn saved(tab: &mut Tab, ctx: &egui::Context, save: AnnotationSave, revision: u64) {
        tab.details.annotation.saving = true;
        tab.annotate.saving = Some(saving(tab, save));
        tab.finish_annotation_save(ctx, Ok(Some(revision)));
    }

    /// Run the queued undo or redo as far as its write, and answer it.
    fn answer(tab: &mut Tab, ctx: &egui::Context, result: Result<Reverted, String>) {
        tab.run_history(ctx);
        assert!(tab.annotate.revert.pending(), "the write started");
        tab.annotate.revert.cancel();
        tab.finish_revert(ctx, result);
    }

    fn shown(tab: &Tab, address: u64) -> String {
        tab.state
            .function(address)
            .map(FunctionRow::display_name)
            .unwrap_or_default()
    }

    #[test]
    fn undo_and_redo_a_rename_write_the_old_and_new_names() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        let start = tab.prefill(&AnnotationTarget::Function(0x1000));
        saved(
            &mut tab,
            &ctx,
            save(
                AnnotationTarget::Function(0x1000),
                Some("parse"),
                None,
                start,
            ),
            8,
        );
        assert_eq!(shown(&tab, 0x1000), "parse");

        tab.undo();
        tab.run_history(&ctx);
        let (direction, change) = tab.annotate.reverting.as_ref().expect("undoing");
        assert_eq!(*direction, Direction::Undo);
        assert_eq!(change.revision, Some(8), "expects the saved revision");
        let (edits, base) = change.writes(Direction::Undo);
        // main had no saved name: undo removes the annotation, provided
        // the entry still holds what the rename saved.
        assert_eq!(edits[0].value, None);
        assert_eq!(base[0].value.as_deref(), Some("parse"));
        tab.annotate.revert.cancel();
        tab.finish_revert(&ctx, Ok(Reverted::Saved(Some(9))));
        assert_eq!(shown(&tab, 0x1000), "main", "the engine name is back");
        assert!(tab.session.names_refresh && tab.annotate.stale);
        assert_eq!(
            tab.state.activity.log.last().map(String::as_str),
            Some("Undone: Renamed main to parse")
        );

        tab.redo();
        tab.run_history(&ctx);
        let (_, change) = tab.annotate.reverting.as_ref().expect("redoing");
        assert_eq!(change.revision, Some(9), "expects the undo's revision");
        tab.annotate.revert.cancel();
        tab.finish_revert(&ctx, Ok(Reverted::Saved(Some(10))));
        assert_eq!(shown(&tab, 0x1000), "parse");
        assert_eq!(
            tab.annotate.history.len(&"a".repeat(64), Direction::Undo),
            1
        );
        assert_eq!(
            tab.annotate.history.len(&"a".repeat(64), Direction::Redo),
            0
        );
    }

    #[test]
    fn undo_runs_newest_first_and_a_new_edit_clears_redo() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        let start = tab.prefill(&AnnotationTarget::AddressComment(0x1008));
        saved(
            &mut tab,
            &ctx,
            save(
                AnnotationTarget::AddressComment(0x1008),
                None,
                Some("first"),
                start,
            ),
            8,
        );
        let start = tab.prefill(&AnnotationTarget::Global(0x9000));
        saved(
            &mut tab,
            &ctx,
            save(AnnotationTarget::Global(0x9000), Some("table"), None, start),
            9,
        );
        tab.undo();
        tab.undo();
        answer(&mut tab, &ctx, Ok(Reverted::Saved(Some(10))));
        assert_eq!(
            tab.listing_context().name(0x9000).as_deref(),
            Some("g_table")
        );
        assert_eq!(tab.listing_context().comment(0x1008), Some("first"));
        answer(&mut tab, &ctx, Ok(Reverted::Saved(Some(11))));
        assert_eq!(tab.listing_context().comment(0x1008), None);
        // Nothing left: a third undo says so and writes nothing.
        tab.undo();
        tab.run_history(&ctx);
        assert!(!tab.annotate.revert.pending());

        let start = tab.prefill(&AnnotationTarget::AddressComment(0x1010));
        saved(
            &mut tab,
            &ctx,
            save(
                AnnotationTarget::AddressComment(0x1010),
                None,
                Some("other"),
                start,
            ),
            12,
        );
        tab.redo();
        tab.run_history(&ctx);
        assert!(!tab.annotate.revert.pending(), "nothing to redo");
    }

    #[test]
    fn an_undo_waits_for_the_save_in_flight() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        let start = tab.prefill(&AnnotationTarget::Function(0x2000));
        saved(
            &mut tab,
            &ctx,
            save(
                AnnotationTarget::Function(0x2000),
                Some("worker"),
                None,
                start,
            ),
            8,
        );
        tab.details.annotation.saving = true;
        tab.undo();
        tab.run_history(&ctx);
        assert!(tab.annotate.reverting.is_none(), "waits for the save");
        tab.details.annotation.saving = false;
        tab.run_history(&ctx);
        assert!(tab.annotate.reverting.is_some());
    }

    #[test]
    fn a_conflict_reports_who_changed_it_and_overwrites_nothing() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        let start = tab.prefill(&AnnotationTarget::Function(0x2000));
        saved(
            &mut tab,
            &ctx,
            save(
                AnnotationTarget::Function(0x2000),
                Some("worker"),
                None,
                start,
            ),
            8,
        );
        tab.undo();
        tab.undo();
        answer(
            &mut tab,
            &ctx,
            Ok(Reverted::Conflict(
                "birch changed this name to “agent_name” since".into(),
            )),
        );
        assert_eq!(shown(&tab, 0x2000), "worker", "nothing was written");
        assert_eq!(
            tab.state.activity.log.last().map(String::as_str),
            Some(
                "Cannot undo (Renamed helper to worker): birch changed this name to \
                 “agent_name” since. Nothing was changed."
            )
        );
        assert!(
            tab.annotate.queued.is_empty(),
            "the second press is dropped"
        );
        assert!(tab.annotate.stale, "the entry is read as it is now");
        let binary = "a".repeat(64);
        assert_eq!(tab.annotate.history.len(&binary, Direction::Undo), 0);
        assert_eq!(tab.annotate.history.len(&binary, Direction::Redo), 0);
    }

    #[test]
    fn a_failed_write_keeps_the_change() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        let start = tab.prefill(&AnnotationTarget::Function(0x2000));
        saved(
            &mut tab,
            &ctx,
            save(
                AnnotationTarget::Function(0x2000),
                Some("worker"),
                None,
                start,
            ),
            8,
        );
        tab.undo();
        answer(&mut tab, &ctx, Err("zword-mcp is not running".into()));
        assert_eq!(
            tab.state.activity.log.last().map(String::as_str),
            Some("Undo failed (Renamed helper to worker): zword-mcp is not running")
        );
        assert_eq!(
            tab.annotate.history.len(&"a".repeat(64), Direction::Undo),
            1,
            "it can be tried again"
        );
    }

    #[test]
    fn a_rejected_save_is_not_recorded() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        let start = tab.prefill(&AnnotationTarget::Function(0x2000));
        tab.details.annotation.saving = true;
        tab.annotate.saving = Some(saving(
            &tab,
            save(
                AnnotationTarget::Function(0x2000),
                Some("bad name"),
                None,
                start,
            ),
        ));
        tab.finish_annotation_save(&ctx, Err("refused".into()));
        assert_eq!(
            tab.annotate.history.len(&"a".repeat(64), Direction::Undo),
            0
        );
    }

    #[test]
    fn edits_for_locals_globals_and_comments() {
        let notes = FunctionNotes {
            entry: 0x1000,
            variables: [("v2".to_owned(), ("count".to_owned(), None))].into(),
            ..Default::default()
        };
        // A local renamed again: keyed by the generated identifier.
        let (edits, base) = annotation_edits(
            &save(
                AnnotationTarget::Local {
                    function: 0x1000,
                    name: "count".into(),
                },
                Some("total"),
                None,
                Prefill {
                    name: "count".into(),
                    generated: "v2".into(),
                    saved_name: Some("count".into()),
                    ..Default::default()
                },
            ),
            Some(&notes),
        );
        assert_eq!(
            edits[0].to_json(),
            serde_json::json!({"kind": "variable_name", "address": "0x1000",
                "variable": "v2", "value": "total"})
        );
        assert_eq!(base[0].key, "0x1000/v2");
        assert_eq!(base[0].value.as_deref(), Some("count"));
        // Typed back to the generated name: removed.
        let (edits, _) = annotation_edits(
            &save(
                AnnotationTarget::Local {
                    function: 0x1000,
                    name: "count".into(),
                },
                Some("v2"),
                None,
                Prefill {
                    saved_name: Some("count".into()),
                    ..Default::default()
                },
            ),
            Some(&notes),
        );
        assert_eq!(
            edits[0].to_json(),
            serde_json::json!({"kind": "variable_name", "address": "0x1000",
                "variable": "v2", "op": "remove"})
        );
        let (edits, _) = annotation_edits(
            &save(
                AnnotationTarget::Global(0x9000),
                Some("table"),
                None,
                Prefill::default(),
            ),
            None,
        );
        assert_eq!(
            edits[0].to_json(),
            serde_json::json!({"kind": "global_name", "address": "0x9000", "value": "table"})
        );
        let (edits, _) = annotation_edits(
            &save(
                AnnotationTarget::AddressComment(0x1004),
                None,
                Some("note"),
                Prefill::default(),
            ),
            None,
        );
        assert_eq!(
            edits[0].to_json(),
            serde_json::json!({"kind": "address_comment", "address": "0x1004", "value": "note"})
        );
        // Emptying a comment that was never saved sends nothing.
        let (edits, _) = annotation_edits(
            &save(
                AnnotationTarget::AddressComment(0x1004),
                None,
                Some(""),
                Prefill::default(),
            ),
            None,
        );
        assert!(edits.is_empty());
        // A function: name and plate comment in one batch.
        let (edits, _) = annotation_edits(
            &save(
                AnnotationTarget::Function(0x1000),
                Some("parse"),
                Some("Parses."),
                Prefill {
                    generated: "main".into(),
                    ..Default::default()
                },
            ),
            None,
        );
        assert_eq!(
            edits.iter().map(|edit| edit.kind).collect::<Vec<_>>(),
            [FUNCTION_NAME, FUNCTION_COMMENT]
        );
    }

    #[test]
    fn listing_context_shows_comments_globals_and_the_plate() {
        let tab = loaded();
        let context = tab.listing_context();
        assert_eq!(context.name(0x1000).as_deref(), Some("main"));
        assert_eq!(context.name(0x2000).as_deref(), Some("helper"));
        assert_eq!(context.name(0x9000).as_deref(), Some("g_table"));
        assert_eq!(context.comment(0x1004), Some("checks argc"));
        assert_eq!(context.comments().len(), 1);
        assert_eq!(context.plate(), Some("Entry point."));
    }

    #[test]
    fn a_saved_edit_shows_at_once_and_closes_the_editor() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        tab.handle_item(ItemAction::Comment, ItemTarget::Address(0x1008));
        let start = tab.prefill(&AnnotationTarget::AddressComment(0x1008));
        tab.details.annotation.saving = true;
        tab.annotate.saving = Some(saving(
            &tab,
            save(
                AnnotationTarget::AddressComment(0x1008),
                None,
                Some("note"),
                start,
            ),
        ));
        tab.finish_annotation_save(&ctx, Ok(Some(8)));
        assert!(!tab.details.annotation.open);
        assert!(!tab.details.annotation.saving);
        assert_eq!(tab.listing_context().comment(0x1008), Some("note"));
        assert!(tab.session.names_refresh, "the pseudocode is read again");
        assert!(tab.annotate.stale, "the notes are read again");
        assert!(!tab.modal_open(), "shortcuts work again at once");

        // A rename of another function shows in the list at once.
        tab.annotate.saving = Some(saving(
            &tab,
            save(
                AnnotationTarget::Function(0x2000),
                Some("worker"),
                None,
                tab.prefill(&AnnotationTarget::Function(0x2000)),
            ),
        ));
        tab.finish_annotation_save(&ctx, Ok(Some(9)));
        assert_eq!(
            tab.state
                .function(0x2000)
                .map(FunctionRow::display_name)
                .as_deref(),
            Some("worker")
        );

        // A failed save keeps the editor open with the reason.
        tab.handle_item(ItemAction::Comment, ItemTarget::Address(0x1008));
        tab.annotate.saving = Some(saving(
            &tab,
            save(
                AnnotationTarget::AddressComment(0x1008),
                None,
                Some("x"),
                Prefill::default(),
            ),
        ));
        tab.details.annotation.saving = true;
        tab.finish_annotation_save(&ctx, Err("annotate: refused".into()));
        assert!(tab.details.annotation.open);
        assert_eq!(
            tab.details.annotation.error.as_deref(),
            Some("annotate: refused")
        );
    }

    #[test]
    fn a_newer_revision_in_the_pseudocode_reads_the_notes_again() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        tab.annotate.requested = Some(("a".repeat(64), Some(0x1000)));
        tab.annotate.seen = Some(Some(7));
        let view = tab.state.view.as_mut().unwrap();
        view.decompilation = Some(crate::mcp::tools::Decompilation {
            annotation_revision: Some(7),
            ..Default::default()
        });
        tab.keep_annotations_current(&ctx);
        assert!(!tab.annotate.read.pending(), "nothing changed");
        tab.state
            .view
            .as_mut()
            .unwrap()
            .decompilation
            .as_mut()
            .unwrap()
            .annotation_revision = Some(8);
        tab.keep_annotations_current(&ctx);
        assert!(tab.annotate.read.pending(), "an agent changed the set");
    }
}
