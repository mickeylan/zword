// theme-lint: 0
//! The Changes view's link to the tab: the revert's edits in the undo
//! history's form, what a revert does to the other views, and the authors
//! of saved function names for the function list.
//!
//! Agents' edits are not on this tab's ⌘Z stack ([`super::annotate`]);
//! they are reviewed and taken back here. A revert is the user's own write
//! (`by: user`): each entry's newest change is turned into an undo
//! [`Change`] and written with [`Change::writes`], so it is refused, and
//! reported by name, when the entry changed since, as Undo is.

use serde_json::Value;

use super::annotate::ListingContext;
use super::annotate::history::{Change, Direction, Step};
use super::panes::Pane;
use super::*;
use crate::mcp::tools::{
    ADDRESS_COMMENT, AnnotationEdit, AnnotationTarget, FUNCTION_COMMENT, FUNCTION_NAME,
    GLOBAL_NAME, VARIABLE_NAME,
};
use crate::views::changes::{FeedContext, FeedEvent};
use crate::views::inspection::{ListContext, ListKey};
use crate::worker::annotate::{ChangedEntry, EditBase, keyed_edit, revertible_kind, value_text};
use crate::worker::sync::{self, Pending, Poll, SavedNames};

/// Reads of the saved function names with their authors, so the function
/// list tells agents' names from the user's (a list read from the engine
/// knows a name was saved, not who saved it).
#[derive(Default)]
pub(super) struct AuthorSync {
    /// The binary and generation last read for.
    read_for: Option<(String, u64)>,
    /// The annotation revision of the last read.
    revision: Option<u64>,
    flight: Option<Pending<Result<SavedNames, String>>>,
    /// Read again (after a revert, or when the feed saw a newer revision).
    again: bool,
    /// The last read failed (logged once).
    failed: bool,
}

/// The edits that revert `planned` (each entry with the value it goes
/// back to; `None` removes it), and the values the entries must hold.
/// Entries with an address go through the undo history's [`Change`];
/// notes and tags, which have none, are written by key.
pub(super) fn payload(
    binary_id: &str,
    planned: &[(ChangedEntry, Option<Value>)],
    revision: Option<u64>,
) -> (Vec<Value>, Vec<EditBase>) {
    let mut edits = Vec::new();
    let mut base = Vec::new();
    for (entry, earlier) in planned {
        let Some(holds) = entry.base() else {
            continue;
        };
        match undo_change(binary_id, entry, earlier.as_ref(), revision) {
            Some(change) => {
                let (undo, bases) = change.writes(Direction::Undo);
                edits.extend(undo.iter().map(AnnotationEdit::to_json));
                base.extend(bases);
            }
            None => {
                edits.push(keyed_edit(&entry.kind, &entry.key, earlier.as_ref()));
                base.push(holds);
            }
        }
    }
    (edits, base)
}

/// The entry's newest change as an undo history [`Change`]: from the
/// earlier value to the one it holds. `None` for entries without an
/// address key, or a value that is not text.
fn undo_change(
    binary_id: &str,
    entry: &ChangedEntry,
    earlier: Option<&Value>,
    revision: Option<u64>,
) -> Option<Change> {
    let kind = revertible_kind(&entry.kind)?;
    let address = entry.address()?;
    let (target, variable) = match kind {
        FUNCTION_NAME | FUNCTION_COMMENT => (AnnotationTarget::Function(address), None),
        ADDRESS_COMMENT => (AnnotationTarget::AddressComment(address), None),
        GLOBAL_NAME => (AnnotationTarget::Global(address), None),
        VARIABLE_NAME => (
            AnnotationTarget::Local {
                function: address,
                name: value_text(&entry.value),
            },
            Some(entry.variable()?.to_owned()),
        ),
        _ => return None,
    };
    let text =
        |value: &Value| (value.is_string() || value["name"].is_string()).then(|| value_text(value));
    let before = match earlier {
        Some(value) => Some(text(value)?),
        None => None,
    };
    let edit = AnnotationEdit {
        kind,
        address,
        variable,
        value: Some(text(&entry.value)?),
    };
    // The key the edit writes must be the entry's own.
    if edit.key() != entry.key {
        return None;
    }
    Some(Change {
        binary_id: binary_id.to_owned(),
        target,
        label: String::new(),
        steps: vec![Step { edit, before }],
        revision,
    })
}

/// The function that holds `address` in `functions` (sorted by address).
fn holding(functions: &[crate::mcp::tools::FunctionRow], address: u64) -> Option<u64> {
    let index = functions
        .partition_point(|function| function.address <= address)
        .checked_sub(1)?;
    let function = functions.get(index)?;
    (function.address == address
        || function
            .size
            .is_some_and(|size| address - function.address < size))
    .then_some(function.address)
}

impl Tab {
    /// The Changes view.
    pub(super) fn changes_pane(
        &mut self,
        ui: &mut Ui,
        queued: &[ListKey],
    ) -> Option<inspection::Action> {
        let addr_width = self
            .state
            .binary
            .as_ref()
            .map_or(8, |binary| binary.address_digits());
        let focused = self.panes.focus == Pane::Inspector;
        let context = ListingContext::of(self.state.binary.as_ref(), &self.annotate, None);
        let names = |address| context.name(address);
        let cx = ListContext {
            names: &names,
            addr_width,
            focused,
            queued,
        };
        let functions = self
            .state
            .binary
            .as_ref()
            .map_or(&[][..], |binary| binary.functions.as_slice());
        let function_of = |address| holding(functions, address);
        let engine_name = |address| {
            let index = functions
                .binary_search_by_key(&address, |row| row.address)
                .ok()?;
            let mut row = functions[index].clone();
            row.annotated_name = None;
            Some(row.display_name())
        };
        let binary = self
            .state
            .binary
            .as_ref()
            .and_then(|binary| Some((binary.generation, binary.binary_id.as_deref()?)));
        let feed = FeedContext {
            list: &cx,
            function_of: &function_of,
            engine_name: &engine_name,
            known_revision: self.session.annotation_revision,
            payload,
        };
        self.details.changes.show(ui, &self.worker, binary, &feed)
    }

    /// Once a frame: take the feed's answers (also while it is hidden), act
    /// on what a revert did, and keep the list's name authors read.
    pub(super) fn poll_changes(&mut self) {
        let binary = self
            .state
            .binary
            .as_ref()
            .and_then(|binary| Some((binary.generation, binary.binary_id.as_deref()?)));
        self.details.changes.follow(binary);
        self.details.changes.poll();
        for event in self.details.changes.take_events() {
            self.apply_feed_event(event);
        }
        if let Some(read) = self.details.changes.read()
            && self
                .details
                .authors
                .revision
                .is_some_and(|revision| read.revision > revision)
        {
            self.details.authors.again = true;
        }
        self.sync_authors();
    }

    /// A revert finished: show it in the list and the views, or say why
    /// nothing changed.
    fn apply_feed_event(&mut self, event: FeedEvent) {
        match event {
            FeedEvent::Reverted {
                notice,
                log,
                names,
                notes,
            } => {
                for (address, name) in names {
                    let by = name.as_ref().map(|_| "user".to_owned());
                    self.state.update_function_annotation_by(address, name, by);
                }
                self.details.authors.again = true;
                // The pseudocode shows the names the engine applies; its
                // newer revision also reads the code views' notes again.
                self.session.names_refresh = true;
                if notes {
                    self.bookmarks.invalidate();
                }
                self.state.activity.log(log);
                self.details.feed_flash = Some(notice);
            }
            FeedEvent::Refused { notice, log } => {
                self.state.activity.log(log);
                self.details.feed_flash = Some(notice);
            }
        }
    }

    /// Read the saved function names and their authors once per binary
    /// (when the list has a saved name of unknown author), and again after
    /// a revert or a newer revision, and apply them to the list.
    fn sync_authors(&mut self) {
        let Some(binary) = self.state.binary.as_ref() else {
            return;
        };
        let Some(binary_id) = binary.binary_id.clone() else {
            return;
        };
        if let Some(flight) = &self.details.authors.flight {
            let Poll::Done(answer) = flight.poll() else {
                return;
            };
            self.details.authors.flight = None;
            match answer {
                Some(Ok(saved)) if saved.binary_id == binary_id => {
                    self.details.authors.failed = false;
                    self.details.authors.revision = Some(saved.revision);
                    let open = self.state.view.as_ref().map(function_entry);
                    for change in sync::name_changes(binary, &saved) {
                        // The heading and pseudocode show the open
                        // function's name: read it again.
                        if Some(change.address) == open {
                            self.session.names_refresh = true;
                        }
                        self.state.update_function_annotation_by(
                            change.address,
                            change.name,
                            change.by,
                        );
                    }
                }
                Some(Err(message)) if !self.details.authors.failed => {
                    self.details.authors.failed = true;
                    self.state.activity.log(format!(
                        "Who renamed the functions was not read ({message})"
                    ));
                }
                _ => {}
            }
            return;
        }
        let Some(binary) = self.state.binary.as_ref() else {
            return;
        };
        if binary.loading || binary.functions.is_empty() {
            return;
        }
        let key = (binary_id.clone(), binary.generation);
        let first = self.details.authors.read_for.as_ref() != Some(&key);
        if !first && !self.details.authors.again {
            return;
        }
        let unknown = binary
            .functions
            .iter()
            .any(|row| row.annotated_name.is_some() && binary.name_author(row.address).is_none());
        if first {
            self.details.authors = AuthorSync {
                read_for: Some(key),
                ..AuthorSync::default()
            };
        }
        let again = std::mem::take(&mut self.details.authors.again);
        if unknown || again {
            self.details.authors.flight = Some(self.worker.read_saved_names(binary_id, None, None));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::annotate::{Author, NOTE, TAG};
    use serde_json::json;

    fn entry(kind: &str, key: &str, value: Value) -> ChangedEntry {
        ChangedEntry {
            kind: kind.into(),
            key: key.into(),
            value,
            author: Author::of(Some("agent"), Some("birch")),
            time_ms: 0,
            revision: 9,
        }
    }

    #[test]
    fn a_revert_writes_the_earlier_value_while_the_entry_holds_the_agents() {
        let renamed = entry(FUNCTION_NAME, "0x1000", json!("agent_parse"));
        let (edits, base) = payload("b", &[(renamed.clone(), None)], Some(9));
        assert_eq!(
            edits,
            vec![json!({"kind": "function_name", "address": "0x1000", "op": "remove"})]
        );
        assert_eq!(
            base,
            vec![EditBase {
                kind: FUNCTION_NAME,
                key: "0x1000".into(),
                value: Some("agent_parse".into()),
            }]
        );
        let (edits, _) = payload("b", &[(renamed, Some(json!("parse")))], Some(9));
        assert_eq!(
            edits,
            vec![json!({"kind": "function_name", "address": "0x1000", "value": "parse"})]
        );
    }

    #[test]
    fn variables_comments_and_globals_go_through_the_undo_form() {
        let variable = entry(
            VARIABLE_NAME,
            "0x1000/v3",
            json!({"name": "count", "pin": "a"}),
        );
        let comment = entry(ADDRESS_COMMENT, "0x1004", json!("agent says"));
        let global = entry(GLOBAL_NAME, "0x3000", json!("table"));
        let (edits, base) = payload(
            "b",
            &[
                (variable, Some(json!({"name": "n", "pin": "old"}))),
                (comment, Some(json!("mine"))),
                (global, None),
            ],
            None,
        );
        assert_eq!(
            edits,
            vec![
                json!({"kind": "variable_name", "address": "0x1000", "variable": "v3", "value": "n"}),
                json!({"kind": "address_comment", "address": "0x1004", "value": "mine"}),
                json!({"kind": "global_name", "address": "0x3000", "op": "remove"}),
            ]
        );
        let held: Vec<_> = base
            .iter()
            .map(|b| (b.key.as_str(), b.value.as_deref()))
            .collect();
        assert_eq!(
            held,
            vec![
                ("0x1000/v3", Some("count")),
                ("0x1004", Some("agent says")),
                ("0x3000", Some("table")),
            ]
        );
    }

    #[test]
    fn notes_and_tags_are_written_by_key_and_definitions_not_at_all() {
        let bookmark = entry(NOTE, "bookmark.0x1000", json!("agent mark"));
        let tag = entry(TAG, "crypto", json!(true));
        let definition = entry("function_definition", "0x2000", json!({}));
        let (edits, base) = payload(
            "b",
            &[
                (bookmark, Some(json!("start"))),
                (tag, None),
                (definition, None),
            ],
            Some(3),
        );
        assert_eq!(
            edits,
            vec![
                json!({"kind": "note", "key": "bookmark.0x1000", "value": "start"}),
                json!({"kind": "tag", "key": "crypto", "op": "remove"}),
            ]
        );
        assert_eq!(base.len(), 2);
        assert_eq!(base[1].kind, TAG);
        assert_eq!(
            base[1].value.as_deref(),
            Some(""),
            "a tag reads as empty text"
        );
    }

    #[test]
    fn an_odd_key_or_value_is_written_by_key() {
        // A key the address form would write differently.
        let upper = entry(FUNCTION_NAME, "0X1000", json!("a"));
        assert!(undo_change("b", &upper, None, None).is_none());
        let (edits, _) = payload("b", &[(upper, None)], None);
        assert_eq!(
            edits,
            vec![json!({"kind": "function_name", "key": "0X1000", "op": "remove"})]
        );
        // An earlier value that is not text is written as it was.
        let comment = entry(ADDRESS_COMMENT, "0x10", json!("now"));
        let (edits, _) = payload("b", &[(comment, Some(json!(["odd"])))], None);
        assert_eq!(edits[0]["value"], json!(["odd"]));
    }

    #[test]
    fn the_holding_function_needs_a_size_past_its_entry() {
        let row = |address, size| crate::mcp::tools::FunctionRow {
            address,
            size,
            ..Default::default()
        };
        let functions = [row(0x1000, Some(0x10)), row(0x2000, None)];
        assert_eq!(holding(&functions, 0x1004), Some(0x1000));
        assert_eq!(holding(&functions, 0x1010), None);
        assert_eq!(holding(&functions, 0x2000), Some(0x2000));
        assert_eq!(holding(&functions, 0x2004), None);
        assert_eq!(holding(&functions, 0x10), None);
    }

    #[test]
    fn a_reverted_rename_reaches_the_list_at_once() {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.apply_feed_event(FeedEvent::Reverted {
            notice: "Reverted 1 change by birch".into(),
            log: "Reverted 1 change by birch.".into(),
            names: vec![(0x1000, None)],
            notes: true,
        });
        assert!(tab.session.names_refresh);
        assert!(tab.details.authors.again);
        assert_eq!(
            tab.details.feed_flash.as_deref(),
            Some("Reverted 1 change by birch")
        );
        assert!(
            tab.state
                .activity
                .log
                .iter()
                .any(|line| line.contains("Reverted 1 change by birch."))
        );
    }
}
