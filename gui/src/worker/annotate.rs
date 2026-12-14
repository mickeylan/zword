// theme-lint: 0
//! Annotation reads and writes for the annotation editor and the code
//! views: the open function's names, plate comment and variable names, the
//! binary's address comments and global names, and batched edits.
//!
//! Everything read here was stated by a user or an agent; none of it is
//! observed or inferred. These run inside a pane's own request
//! ([`crate::remote::Remote`]), so they return their answer instead of
//! sending an event.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Value, json};

use super::Worker;
use crate::mcp::tools::{
    ADDRESS_COMMENT, AnnotateReply, AnnotationEdit, AnnotationEntry, AnnotationPage,
    AnnotationQuery, FUNCTION_COMMENT, FUNCTION_NAME, GLOBAL_NAME, PREPARE_BUDGET_MS,
    VARIABLE_NAME, annotate_arguments,
};

/// Most entries of one kind read for the whole binary (address comments,
/// global names). More are reported as a partial read.
pub const WIDE_LIMIT: usize = 16 * AnnotationQuery::PAGE;
/// Most entries read for one function (its names, comments, variables).
const FUNCTION_LIMIT: usize = 4 * AnnotationQuery::PAGE;
/// Reads repeated when the set changes while it is being read.
const READ_ATTEMPTS: usize = 3;

/// The annotations of one function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FunctionNotes {
    pub entry: u64,
    pub name: Option<String>,
    pub comment: Option<String>,
    /// Variable names by the identifier the engine generated (`v3`):
    /// the name and the decompilation it was checked against.
    pub variables: BTreeMap<String, (String, Option<String>)>,
}

impl FunctionNotes {
    fn from_entries(entry: u64, entries: &[AnnotationEntry]) -> Self {
        let mut notes = FunctionNotes {
            entry,
            ..Default::default()
        };
        for row in entries {
            match row.kind.as_str() {
                FUNCTION_NAME if row.address() == Some(entry) => {
                    notes.name = Some(row.value.clone());
                }
                FUNCTION_COMMENT if row.address() == Some(entry) => {
                    notes.comment = Some(row.value.clone());
                }
                VARIABLE_NAME => {
                    if let Some((function, identifier)) = row.variable()
                        && function == entry
                    {
                        notes
                            .variables
                            .insert(identifier.to_owned(), (row.value.clone(), row.pin.clone()));
                    }
                }
                _ => {}
            }
        }
        notes
    }

    /// The identifier the engine generated for the variable the pseudocode
    /// prints as `shown`: the one renamed to it, else `shown` itself.
    pub fn identifier<'a>(&'a self, shown: &'a str) -> &'a str {
        self.variables
            .iter()
            .find(|(_, (name, _))| name == shown)
            .map_or(shown, |(identifier, _)| identifier.as_str())
    }
}

/// The binary's address comments and global names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WideNotes {
    pub comments: Arc<BTreeMap<u64, String>>,
    pub globals: Arc<BTreeMap<u64, String>>,
    /// Why not every entry was read (more than [`WIDE_LIMIT`] of a kind).
    pub partial: Option<String>,
}

/// One read of the annotations the views show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnotationRead {
    pub revision: u64,
    pub function: Option<FunctionNotes>,
    /// `None` when the binary-wide entries were already read at this
    /// revision.
    pub wide: Option<WideNotes>,
}

/// The entries of one listing, read page by page.
struct Listed {
    revision: u64,
    entries: Vec<AnnotationEntry>,
    /// More entries than the limit allowed.
    cut: bool,
}

/// The value an edit started from, to tell an unrelated change of the set
/// from a change of the edited entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditBase {
    pub kind: &'static str,
    pub key: String,
    pub value: Option<String>,
}

impl Worker {
    /// Read the annotations of the function at `entry` (if any) and, unless
    /// the set is still at `known`, the binary's address comments and global
    /// names, all at one revision.
    pub fn read_annotations(
        &self,
        binary_id: &str,
        entry: Option<u64>,
        known: Option<u64>,
        current: &dyn Fn() -> bool,
    ) -> Result<AnnotationRead, String> {
        for _ in 0..READ_ATTEMPTS {
            let mut revision = None;
            let mut function = None;
            if let Some(entry) = entry {
                let query = AnnotationQuery {
                    address: Some(entry),
                    ..Default::default()
                };
                let Some(listed) =
                    self.list_annotations(binary_id, &query, FUNCTION_LIMIT, current)?
                else {
                    continue;
                };
                revision = Some(listed.revision);
                function = Some(FunctionNotes::from_entries(entry, &listed.entries));
            }
            if revision.is_some() && revision == known {
                return Ok(AnnotationRead {
                    revision: known.unwrap_or_default(),
                    function,
                    wide: None,
                });
            }
            let wide_kind = |kind| {
                let query = AnnotationQuery {
                    kind: Some(kind),
                    ..Default::default()
                };
                self.list_annotations(binary_id, &query, WIDE_LIMIT, current)
            };
            let (Some(comments), Some(globals)) =
                (wide_kind(ADDRESS_COMMENT)?, wide_kind(GLOBAL_NAME)?)
            else {
                continue;
            };
            if comments.revision != globals.revision
                || revision.is_some_and(|revision| revision != comments.revision)
            {
                continue;
            }
            let by_address = |listed: &Listed| -> BTreeMap<u64, String> {
                listed
                    .entries
                    .iter()
                    .filter_map(|row| Some((row.address()?, row.value.clone())))
                    .collect()
            };
            let cut: Vec<&str> = [
                (comments.cut, "address comments"),
                (globals.cut, "global names"),
            ]
            .into_iter()
            .filter_map(|(cut, what)| cut.then_some(what))
            .collect();
            return Ok(AnnotationRead {
                revision: comments.revision,
                function,
                wide: Some(WideNotes {
                    comments: Arc::new(by_address(&comments)),
                    globals: Arc::new(by_address(&globals)),
                    partial: (!cut.is_empty()).then(|| {
                        format!(
                            "Only the first {WIDE_LIMIT} {} are shown.",
                            cut.join(" and ")
                        )
                    }),
                }),
            });
        }
        Err("The annotations kept changing while they were read.".into())
    }

    /// Apply `edits` (by the user) against the `expected` revision. If the
    /// set changed since but no edited entry did (each still holds its
    /// `base` value), the edits are sent once more against the new
    /// revision. Returns the revision saved.
    pub fn write_annotations(
        &self,
        binary_id: &str,
        edits: &[AnnotationEdit],
        expected: Option<u64>,
        base: &[EditBase],
    ) -> Result<Option<u64>, String> {
        let worker = self.for_write();
        let client = self.client().ok_or("zword-mcp is not running")?;
        let mut expected = expected;
        for attempt in 0..2 {
            let Some(args) = annotate_arguments(binary_id, edits, expected) else {
                return Ok(expected);
            };
            let reply = worker.call_with_retry(&client, "annotate", args, None, || true)?;
            match AnnotateReply::parse(&reply) {
                AnnotateReply::Saved { revision } => return Ok(revision),
                AnnotateReply::Failed(message) => return Err(message),
                AnnotateReply::Conflict { .. } => {
                    if attempt > 0 || base.is_empty() {
                        return Err(CONFLICT.into());
                    }
                    // Only retry the exact revision whose values we checked.
                    // A malformed conflict may omit its revision entirely.
                    expected = Some(verified_revision(worker.holds(binary_id, base)?)?);
                }
            }
        }
        Err(CONFLICT.into())
    }

    /// Undo or redo one change: write `edits` only while every entry in
    /// `base` holds its value (the one the change left). Expects
    /// `expected` first; if the set moved on but no edited entry did, the
    /// edits are written at the newer revision. An edited entry that
    /// changed since is a [`Reverted::Conflict`] that names who changed it
    /// and to what; nothing is written then.
    pub fn revert_annotations(
        &self,
        binary_id: &str,
        edits: &[AnnotationEdit],
        expected: Option<u64>,
        base: &[EditBase],
    ) -> Result<Reverted, String> {
        self.revert_with(binary_id, expected, base, &|expected| {
            annotate_arguments(binary_id, edits, expected)
        })
    }

    /// [`Worker::revert_annotations`] for edits already in the `annotate`
    /// tool's form (any kind, notes and tags included), by the user, as one
    /// batch: all are written or none.
    pub fn revert_edits(
        &self,
        binary_id: &str,
        edits: &[Value],
        expected: Option<u64>,
        base: &[EditBase],
    ) -> Result<Reverted, String> {
        self.revert_with(binary_id, expected, base, &|expected| {
            edit_arguments(binary_id, edits, expected)
        })
    }

    /// Write the batch `arguments` builds for an expected revision, only
    /// while every entry in `base` holds its value.
    fn revert_with(
        &self,
        binary_id: &str,
        expected: Option<u64>,
        base: &[EditBase],
        arguments: &dyn Fn(Option<u64>) -> Option<Value>,
    ) -> Result<Reverted, String> {
        let worker = self.for_write();
        let client = self.client().ok_or("zword-mcp is not running")?;
        let mut expected = expected;
        if expected.is_none() {
            // Without a revision the engine cannot refuse: check first.
            match worker.holds(binary_id, base)? {
                Held::Yes(revision) => expected = Some(revision),
                Held::Changed(reason) => return Ok(Reverted::Conflict(reason)),
            }
        }
        for _ in 0..READ_ATTEMPTS {
            let Some(args) = arguments(expected) else {
                return Ok(Reverted::Saved(expected));
            };
            let reply = worker.call_with_retry(&client, "annotate", args, None, || true)?;
            match AnnotateReply::parse(&reply) {
                AnnotateReply::Saved { revision } => return Ok(Reverted::Saved(revision)),
                AnnotateReply::Failed(message) => return Err(message),
                AnnotateReply::Conflict { .. } => match worker.holds(binary_id, base)? {
                    Held::Yes(revision) => expected = Some(revision),
                    Held::Changed(reason) => return Ok(Reverted::Conflict(reason)),
                },
            }
        }
        Err("The annotations kept changing while this was written. Try again.".into())
    }

    /// Whether every entry in `base` holds its value, all read at one
    /// revision (returned), or which one changed and how.
    fn holds(&self, binary_id: &str, base: &[EditBase]) -> Result<Held, String> {
        'attempt: for _ in 0..READ_ATTEMPTS {
            let mut revision = None;
            for entry in base {
                let query = AnnotationQuery {
                    kind: Some(entry.kind),
                    key: Some(entry.key.clone()),
                    ..Default::default()
                };
                let reply = self.call("annotations", query.arguments(binary_id, 0), || true)?;
                let page = AnnotationPage::parse(&reply)?;
                if revision.is_some_and(|revision| revision != page.revision) {
                    continue 'attempt;
                }
                revision = Some(page.revision);
                let now = page.entries.first().map(|row| row.value.clone());
                if now != entry.value {
                    let row = reply["entries"]
                        .as_array()
                        .and_then(|rows| rows.first())
                        .cloned();
                    return Ok(Held::Changed(changed_reason(entry, row.as_ref())));
                }
            }
            return Ok(Held::Yes(revision.unwrap_or_default()));
        }
        Err("The annotations kept changing while they were read.".into())
    }

    /// Every entry `query` lists, up to `limit`. `None` when the set
    /// changed between pages.
    fn list_annotations(
        &self,
        binary_id: &str,
        query: &AnnotationQuery,
        limit: usize,
        current: &dyn Fn() -> bool,
    ) -> Result<Option<Listed>, String> {
        let mut listed = Listed {
            revision: 0,
            entries: Vec::new(),
            cut: false,
        };
        let mut offset = 0;
        loop {
            let reply = self.call("annotations", query.arguments(binary_id, offset), current)?;
            let page = AnnotationPage::parse(&reply)?;
            if offset > 0 && page.revision != listed.revision {
                return Ok(None);
            }
            listed.revision = page.revision;
            listed.entries.extend(page.entries);
            match page.next_offset {
                Some(next) if next > offset && listed.entries.len() < limit => offset = next,
                Some(_) => {
                    listed.cut = true;
                    break;
                }
                None => break,
            }
        }
        listed.entries.truncate(limit);
        Ok(Some(listed))
    }
}

/// What an undo or redo write did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reverted {
    /// Written; the set is at this revision.
    Saved(Option<u64>),
    /// An edited entry changed since (the reason says who changed it and
    /// to what): nothing was written.
    Conflict(String),
}

/// Whether the entries an edit starts from still hold their values.
enum Held {
    /// They do, at this revision.
    Yes(u64),
    /// One does not; why.
    Changed(String),
}

fn verified_revision(held: Held) -> Result<u64, String> {
    match held {
        Held::Yes(revision) => Ok(revision),
        Held::Changed(_) => Err(CONFLICT.into()),
    }
}

#[test]
fn an_annotation_retry_uses_only_the_revision_checked_by_the_read() {
    assert_eq!(verified_revision(Held::Yes(17)).unwrap(), 17);
    assert_eq!(
        verified_revision(Held::Changed("edited".into())).unwrap_err(),
        CONFLICT
    );
}

/// Longest value quoted in a conflict.
const QUOTED: usize = 48;

/// Why an entry that should hold `base.value` does not: who changed it to
/// what, from the engine's row for it now (`None`: no entry).
fn changed_reason(base: &EditBase, row: Option<&serde_json::Value>) -> String {
    let what = match base.kind {
        FUNCTION_NAME | GLOBAL_NAME | VARIABLE_NAME => "name",
        kind if kind.starts_with("type.") => "type",
        _ => "comment",
    };
    let Some(row) = row else {
        return format!("this {what} was removed elsewhere since");
    };
    let value = &row["value"];
    let value = value
        .as_str()
        .or_else(|| value["name"].as_str())
        .unwrap_or_default();
    let quoted = quote(value);
    let author = row["author"]
        .as_str()
        .filter(|author| !author.trim().is_empty());
    match row["by"].as_str() {
        Some(by) if !by.eq_ignore_ascii_case("user") => {
            format!(
                "{} changed this {what} to {quoted} since",
                author.unwrap_or(by)
            )
        }
        _ => format!("this {what} was changed to {quoted} elsewhere since"),
    }
}

/// `value` in quotes, on one line and cut to [`QUOTED`] characters.
fn quote(value: &str) -> String {
    let line = value.lines().next().unwrap_or_default();
    let mut text: String = line.chars().take(QUOTED).collect();
    if text.len() < line.len() || line.len() < value.trim_end().len() {
        text.push('…');
    }
    format!("“{text}”")
}

/// The `annotate` arguments for `edits` (already in the tool's form), by
/// the user; `None` for no edits.
fn edit_arguments(
    binary_id: &str,
    edits: &[Value],
    expected_revision: Option<u64>,
) -> Option<Value> {
    if edits.is_empty() {
        return None;
    }
    let mut args = json!({
        "binary_id": binary_id,
        "edits": edits,
        "by": "user",
        "budget_ms": PREPARE_BUDGET_MS,
    });
    if let Some(revision) = expected_revision {
        args["expected_revision"] = json!(revision);
    }
    Some(args)
}

// ---- The changes feed -------------------------------------------------------

/// Most entries the changes feed reads (sorted newest first once read).
pub const FEED_LIMIT: usize = 16 * AnnotationQuery::PAGE;
/// History pages read for one entry at most.
const HISTORY_CALLS: usize = 4;
/// Rows one history page asks for.
const HISTORY_PAGE: usize = 16;
/// The engine's history cuts text values at 512 bytes and does not say
/// so: a value this long may be cut.
const HISTORY_CUT_BYTES: usize = 509;

pub const NOTE: &str = "note";
pub const TAG: &str = "tag";
pub const FUNCTION_DEFINITION: &str = "function_definition";

/// The kinds a revert can write, as the `&'static str` an [`EditBase`]
/// holds.
const REVERTIBLE: [&str; 7] = [
    FUNCTION_NAME,
    FUNCTION_COMMENT,
    ADDRESS_COMMENT,
    GLOBAL_NAME,
    VARIABLE_NAME,
    NOTE,
    TAG,
];

/// The kind as a constant, when a revert can write it.
pub fn revertible_kind(kind: &str) -> Option<&'static str> {
    REVERTIBLE.into_iter().find(|known| *known == kind)
}

/// Who made a change: an agent (by the name it gave, if any) or a user.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Author {
    pub agent: bool,
    /// Preserve the original identity for author-specific reverts.
    pub name: Option<String>,
    display_name: Option<String>,
}

impl Author {
    /// From a row's `by` and `author`. The engine's default source is an
    /// agent, so a row without `by` is one.
    pub fn of(by: Option<&str>, author: Option<&str>) -> Self {
        let name = author.map(str::trim).filter(|s| !s.is_empty());
        Author {
            agent: !by.is_some_and(|by| by.eq_ignore_ascii_case("user")),
            name: name.map(str::to_owned),
            display_name: name.and_then(|raw| {
                let shown = crate::mcp::text::label(raw);
                (shown != raw).then_some(shown)
            }),
        }
    }

    fn of_row(row: &Value) -> Self {
        Self::of(row["by"].as_str(), row["author"].as_str())
    }

    /// The name to show: the author's own, else "Agent" or "User".
    pub fn label(&self) -> &str {
        match (
            self.display_name.as_ref().or(self.name.as_ref()),
            self.agent,
        ) {
            (Some(name), _) => name,
            (None, true) => "Agent",
            (None, false) => "User",
        }
    }

    /// For tooltips: "birch (an agent)", "User".
    pub fn describe(&self) -> String {
        match (&self.name, self.agent) {
            (Some(_), true) => format!("{} (an agent)", self.label()),
            (Some(_), false) => format!("{} (a user)", self.label()),
            (None, true) => "An agent that gave no name".into(),
            (None, false) => "A user".into(),
        }
    }
}

#[test]
fn author_display_escapes_do_not_merge_distinct_revert_identities() {
    let named = Author::of(None, Some("line\nbreak"));
    let literal = Author::of(None, Some(r"line\u{a}break"));
    assert_eq!(named.label(), literal.label());
    assert_ne!(named, literal);
    assert!(!named.describe().contains('\n'));
}

/// The text of a value as the views and [`EditBase`] compare it: a string,
/// a variable's `name`, else empty (a tag's `true`).
pub fn value_text(value: &Value) -> String {
    value
        .as_str()
        .or_else(|| value["name"].as_str())
        .unwrap_or_default()
        .to_owned()
}

/// One annotation entry as it stands, which is its newest change.
#[derive(Clone, Debug, PartialEq)]
pub struct ChangedEntry {
    pub kind: String,
    pub key: String,
    pub value: Value,
    pub author: Author,
    /// When it was set (milliseconds since the Unix epoch).
    pub time_ms: u64,
    /// The revision of the set that set it.
    pub revision: u64,
}

impl ChangedEntry {
    pub fn parse(row: &Value) -> Option<Self> {
        Some(ChangedEntry {
            kind: row["kind"].as_str()?.to_owned(),
            key: row["key"].as_str()?.to_owned(),
            value: row["value"].clone(),
            author: Author::of_row(row),
            time_ms: row["time_ms"].as_u64().unwrap_or_default(),
            revision: row["revision"].as_u64()?,
        })
    }

    /// The address an address key names (`0x…`), or the function entry of
    /// a variable key (`0x…/v3`), or the address of a bookmark note.
    pub fn address(&self) -> Option<u64> {
        let key = match self.kind.as_str() {
            NOTE => self.key.strip_prefix(crate::bookmarks::KEY_PREFIX)?,
            TAG => return None,
            _ => self.key.split('/').next()?,
        };
        crate::mcp::tools::parse_address(&Value::String(key.to_owned()))
    }

    /// A variable's identifier (`v3` in `0x…/v3`).
    pub fn variable(&self) -> Option<&str> {
        (self.kind == VARIABLE_NAME)
            .then(|| self.key.split_once('/').map(|(_, identifier)| identifier))
            .flatten()
            .filter(|identifier| !identifier.is_empty())
    }

    /// The entry as an [`EditBase`]: the value a revert expects it to hold.
    pub fn base(&self) -> Option<EditBase> {
        Some(EditBase {
            kind: revertible_kind(&self.kind)?,
            key: self.key.clone(),
            value: Some(value_text(&self.value)),
        })
    }
}

/// Every entry of a binary, newest change first.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChangesRead {
    pub revision: u64,
    pub entries: Vec<ChangedEntry>,
    /// Entries the set holds (more than were read when `cut`).
    pub total: usize,
    /// More entries than [`FEED_LIMIT`]: the oldest are not listed.
    pub cut: bool,
}

/// One revision that set or removed an entry.
#[derive(Clone, Debug, PartialEq)]
pub struct HistoryRow {
    pub revision: u64,
    pub time_ms: u64,
    pub author: Author,
    /// `None`: the revision removed the entry.
    pub value: Option<Value>,
}

impl HistoryRow {
    fn parse(row: &Value) -> Option<Self> {
        Some(HistoryRow {
            revision: row["revision"].as_u64()?,
            time_ms: row["time_ms"].as_u64().unwrap_or_default(),
            author: Author::of_row(row),
            value: (row["removed"] != true).then(|| row["value"].clone()),
        })
    }
}

/// An entry's history, newest first, from the revision asked for down.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EntryHistory {
    pub rows: Vec<HistoryRow>,
    /// Read down to the first revision: there is nothing older.
    pub complete: bool,
}

/// How far back a revert goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevertScope<'a> {
    /// Undo the entry's newest change only.
    One,
    /// Undo every change `author` made to the entry since someone else
    /// last set it.
    Author(&'a Author),
}

impl RevertScope<'_> {
    /// Whether `rows` (newest first) reach the value the revert writes.
    fn reached(&self, rows: &[HistoryRow]) -> bool {
        match self {
            RevertScope::One => rows.len() >= 2,
            RevertScope::Author(author) => rows.iter().any(|row| row.author != **author),
        }
    }
}

/// The value reverting `entry` writes back, from its `history` (read down
/// from the entry's own revision): `Ok(None)` removes the entry (it did
/// not exist before). An error says why it cannot be reverted; nothing
/// is written for it then.
pub fn earlier_value(
    entry: &ChangedEntry,
    history: &EntryHistory,
    scope: RevertScope,
) -> Result<Option<Value>, String> {
    if revertible_kind(&entry.kind).is_none() {
        return Err(if entry.kind == FUNCTION_DEFINITION {
            "Function starts are changed with Define Function, not reverted here.".into()
        } else {
            format!(
                "Zword cannot revert {} entries.",
                entry.kind.replace('_', " ")
            )
        });
    }
    let rows: Vec<&HistoryRow> = history
        .rows
        .iter()
        .filter(|row| row.revision <= entry.revision)
        .collect();
    if rows
        .first()
        .is_none_or(|row| row.revision != entry.revision)
    {
        return Err("Its history does not show this change; list the changes again.".into());
    }
    let skip = match scope {
        RevertScope::One => 1,
        RevertScope::Author(author) => rows
            .iter()
            .position(|row| row.author != *author)
            .unwrap_or(rows.len()),
    };
    let Some(earlier) = rows.get(skip) else {
        return if history.complete {
            Ok(None)
        } else {
            Err("Its earlier value is older than the history Zword reads.".into())
        };
    };
    let Some(value) = &earlier.value else {
        return Ok(None);
    };
    let cut = match value {
        // A variable's value is an object; a string is the engine's note
        // that it left the value out.
        Value::String(_) if entry.kind == VARIABLE_NAME => true,
        Value::String(text) => text.len() >= HISTORY_CUT_BYTES,
        _ => false,
    };
    if cut {
        return Err("Its earlier value is longer than the history shows; edit it by hand.".into());
    }
    Ok(Some(value.clone()))
}

/// The `annotate` edit that sets the entry of `kind` and `key` to `value`
/// (`None` removes it), for the kinds without an address (notes, tags).
pub fn keyed_edit(kind: &str, key: &str, value: Option<&Value>) -> Value {
    match value {
        Some(value) => json!({"kind": kind, "key": key, "value": value}),
        None => json!({"kind": kind, "key": key, "op": "remove"}),
    }
}

impl Worker {
    /// Read every entry of `binary_id` (up to [`FEED_LIMIT`]) at one
    /// revision, newest change first.
    pub fn read_changes(
        &self,
        binary_id: &str,
        current: &dyn Fn() -> bool,
    ) -> Result<ChangesRead, String> {
        'attempt: for _ in 0..READ_ATTEMPTS {
            let mut read = ChangesRead::default();
            let mut offset = 0;
            loop {
                let query = AnnotationQuery::default();
                let reply =
                    self.call("annotations", query.arguments(binary_id, offset), current)?;
                let page = AnnotationPage::parse(&reply)?;
                if offset > 0 && page.revision != read.revision {
                    continue 'attempt;
                }
                read.revision = page.revision;
                read.total = page.total;
                let rows = reply["entries"].as_array().map_or(&[][..], Vec::as_slice);
                read.entries
                    .extend(rows.iter().filter_map(ChangedEntry::parse));
                match page.next_offset {
                    Some(next) if next > offset && read.entries.len() < FEED_LIMIT => offset = next,
                    Some(_) => {
                        read.cut = true;
                        break;
                    }
                    None => break,
                }
            }
            read.entries.truncate(FEED_LIMIT);
            read.total = read.total.max(read.entries.len());
            read.entries.sort_by(|a, b| {
                (b.revision, b.time_ms)
                    .cmp(&(a.revision, a.time_ms))
                    .then_with(|| (&a.kind, &a.key).cmp(&(&b.kind, &b.key)))
            });
            return Ok(read);
        }
        Err("The annotations kept changing while they were read.".into())
    }

    /// The history of `entry` from its own revision down, read until it
    /// reaches what `scope` reverts to (or the first revision).
    pub fn entry_history(
        &self,
        binary_id: &str,
        entry: &ChangedEntry,
        scope: RevertScope,
        current: &dyn Fn() -> bool,
    ) -> Result<EntryHistory, String> {
        let mut history = EntryHistory::default();
        let mut before = entry.revision.saturating_add(1);
        for _ in 0..HISTORY_CALLS {
            let reply = self.call(
                "annotations",
                json!({
                    "binary_id": binary_id,
                    "history": true,
                    "kind": entry.kind,
                    "key": entry.key,
                    "before": before,
                    "limit": HISTORY_PAGE,
                    "budget_ms": PREPARE_BUDGET_MS,
                }),
                current,
            )?;
            if !matches!(reply["status"].as_str(), Some("complete" | "partial")) {
                return Err(crate::mcp::tools::reply_message(
                    &reply,
                    "annotations did not return the history",
                ));
            }
            let rows = reply["history"]
                .as_array()
                .ok_or("annotations reply has no history")?;
            history
                .rows
                .extend(rows.iter().filter_map(HistoryRow::parse));
            history.complete = reply["status"] == "complete";
            let next = reply["next_before"].as_u64();
            if history.complete || scope.reached(&history.rows) {
                break;
            }
            match next {
                Some(next) if next < before => before = next,
                _ => break,
            }
        }
        Ok(history)
    }

    /// For each of `entries`, the value a revert in `scope` writes back
    /// (see [`earlier_value`]), read from its history.
    pub fn plan_revert(
        &self,
        binary_id: &str,
        entries: &[ChangedEntry],
        scope: RevertScope,
        current: &dyn Fn() -> bool,
    ) -> Result<Vec<Result<Option<Value>, String>>, String> {
        entries
            .iter()
            .map(|entry| {
                if revertible_kind(&entry.kind).is_none() {
                    return Ok(earlier_value(entry, &EntryHistory::default(), scope));
                }
                let history = self.entry_history(binary_id, entry, scope, current)?;
                Ok(earlier_value(entry, &history, scope))
            })
            .collect()
    }
}

/// The edited entry changed since the editor opened.
const CONFLICT: &str =
    "This annotation was changed elsewhere since the editor opened. Reload to see the change.";

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: &str, key: &str, value: &str) -> AnnotationEntry {
        AnnotationEntry {
            kind: kind.into(),
            key: key.into(),
            value: value.into(),
            pin: None,
            by: Some("user".into()),
        }
    }

    #[test]
    fn a_conflict_names_who_changed_the_entry() {
        let base = EditBase {
            kind: FUNCTION_NAME,
            key: "0x1000".into(),
            value: Some("parse".into()),
        };
        let agent = serde_json::json!({"kind": "function_name", "key": "0x1000",
            "value": "agent_name", "by": "agent", "author": "birch"});
        assert_eq!(
            changed_reason(&base, Some(&agent)),
            "birch changed this name to “agent_name” since"
        );
        let anonymous = serde_json::json!({"value": "x", "by": "agent"});
        assert_eq!(
            changed_reason(&base, Some(&anonymous)),
            "agent changed this name to “x” since"
        );
        let user = serde_json::json!({"value": "x", "by": "user"});
        assert_eq!(
            changed_reason(&base, Some(&user)),
            "this name was changed to “x” elsewhere since"
        );
        let comment = EditBase {
            kind: ADDRESS_COMMENT,
            ..base.clone()
        };
        assert_eq!(
            changed_reason(&comment, None),
            "this comment was removed elsewhere since"
        );
        let long = serde_json::json!({"value": format!("first line\n{}", "y".repeat(80)),
            "by": "user"});
        assert_eq!(
            changed_reason(&comment, Some(&long)),
            "this comment was changed to “first line…” elsewhere since"
        );
        let variable = serde_json::json!({"value": {"name": "count", "pin": "p"},
            "by": "agent", "author": "alpine-edit"});
        assert_eq!(
            changed_reason(
                &EditBase {
                    kind: VARIABLE_NAME,
                    ..base
                },
                Some(&variable)
            ),
            "alpine-edit changed this name to “count” since"
        );
    }

    #[test]
    fn function_notes_keep_this_function_only() {
        let notes = FunctionNotes::from_entries(
            0x1000,
            &[
                entry(FUNCTION_NAME, "0x1000", "parse"),
                entry(FUNCTION_COMMENT, "0x1000", "Parses."),
                entry(ADDRESS_COMMENT, "0x1000", "entry"),
                entry(VARIABLE_NAME, "0x1000/v1", "count"),
                entry(VARIABLE_NAME, "0x2000/v1", "other"),
            ],
        );
        assert_eq!(notes.name.as_deref(), Some("parse"));
        assert_eq!(notes.comment.as_deref(), Some("Parses."));
        assert_eq!(notes.variables.len(), 1);
        assert_eq!(notes.identifier("count"), "v1");
        assert_eq!(notes.identifier("v2"), "v2");
    }

    fn row(revision: u64, author: &str, value: Option<serde_json::Value>) -> HistoryRow {
        let by = if author == "user" { "user" } else { "agent" };
        HistoryRow {
            revision,
            time_ms: revision * 1000,
            author: Author::of(Some(by), (author != "user").then_some(author)),
            value,
        }
    }

    fn changed(kind: &str, revision: u64, author: &str, value: serde_json::Value) -> ChangedEntry {
        let by = if author == "user" { "user" } else { "agent" };
        ChangedEntry {
            kind: kind.into(),
            key: "0x1000".into(),
            value,
            author: Author::of(Some(by), (author != "user").then_some(author)),
            time_ms: 0,
            revision,
        }
    }

    #[test]
    fn a_revert_goes_back_one_change_or_past_the_authors_run() {
        use serde_json::json;
        let entry = changed(FUNCTION_NAME, 9, "birch", json!("c"));
        let birch = entry.author.clone();
        let history = EntryHistory {
            rows: vec![
                row(9, "birch", Some(json!("c"))),
                row(7, "birch", Some(json!("b"))),
                row(4, "user", Some(json!("mine"))),
                row(2, "alpine-edit", Some(json!("a"))),
            ],
            complete: true,
        };
        assert_eq!(
            earlier_value(&entry, &history, RevertScope::One),
            Ok(Some(json!("b")))
        );
        assert_eq!(
            earlier_value(&entry, &history, RevertScope::Author(&birch)),
            Ok(Some(json!("mine"))),
            "back past birch's own earlier edit"
        );
        assert!(RevertScope::One.reached(&history.rows[..2]));
        assert!(!RevertScope::Author(&birch).reached(&history.rows[..2]));
        // First set by the agent: the revert removes the entry.
        let first = EntryHistory {
            rows: vec![row(9, "birch", Some(json!("c")))],
            complete: true,
        };
        assert_eq!(earlier_value(&entry, &first, RevertScope::One), Ok(None));
        // A removal before the agent's edit is a removal again.
        let removed = EntryHistory {
            rows: vec![row(9, "birch", Some(json!("c"))), row(5, "user", None)],
            complete: false,
        };
        assert_eq!(earlier_value(&entry, &removed, RevertScope::One), Ok(None));
        // Not read far enough back: unknown, not "remove".
        let partial = EntryHistory {
            rows: first.rows.clone(),
            complete: false,
        };
        assert!(earlier_value(&entry, &partial, RevertScope::One).is_err());
        // The history must show the change the feed listed.
        let moved = EntryHistory {
            rows: vec![row(8, "birch", Some(json!("x")))],
            complete: true,
        };
        assert!(earlier_value(&entry, &moved, RevertScope::One).is_err());
        // Rows newer than the entry (asked from too high) are passed over.
        let newer = EntryHistory {
            rows: vec![
                row(11, "user", Some(json!("z"))),
                row(9, "birch", Some(json!("c"))),
            ],
            complete: true,
        };
        assert_eq!(earlier_value(&entry, &newer, RevertScope::One), Ok(None));
    }

    #[test]
    fn values_the_history_cut_and_unknown_kinds_are_not_reverted() {
        use serde_json::json;
        let comment = changed(ADDRESS_COMMENT, 9, "birch", json!("short"));
        let long = EntryHistory {
            rows: vec![
                row(9, "birch", Some(json!("short"))),
                row(3, "user", Some(json!("x".repeat(512)))),
            ],
            complete: true,
        };
        assert!(earlier_value(&comment, &long, RevertScope::One).is_err());
        let variable = changed(VARIABLE_NAME, 9, "birch", json!({"name": "n", "pin": "p"}));
        let structured = EntryHistory {
            rows: vec![
                row(9, "birch", Some(json!({"name": "n", "pin": "p"}))),
                row(
                    3,
                    "user",
                    Some(json!("(structured value; pass detail full)")),
                ),
            ],
            complete: true,
        };
        assert!(earlier_value(&variable, &structured, RevertScope::One).is_err());
        let definition = changed(FUNCTION_DEFINITION, 9, "user", json!({}));
        assert!(
            earlier_value(&definition, &EntryHistory::default(), RevertScope::One)
                .unwrap_err()
                .contains("Define Function")
        );
        assert_eq!(revertible_kind("note"), Some(NOTE));
        assert_eq!(revertible_kind("type"), None);
    }

    #[test]
    fn feed_rows_keep_who_and_when() {
        use serde_json::json;
        let row = json!({"kind": "function_name", "key": "0x1000", "value": "parse",
            "by": "agent", "author": " birch ", "time_ms": 1700000000000u64, "revision": 12});
        let entry = ChangedEntry::parse(&row).unwrap();
        assert_eq!(entry.author.label(), "birch");
        assert!(entry.author.agent);
        assert_eq!(entry.revision, 12);
        assert_eq!(entry.address(), Some(0x1000));
        assert_eq!(entry.base().unwrap().value.as_deref(), Some("parse"));
        let user = Author::of(Some("user"), None);
        assert_eq!(user.label(), "User");
        assert_eq!(
            Author::of(None, None).label(),
            "Agent",
            "the engine's default source"
        );
        assert_eq!(
            Author::of(Some("agent"), Some("")).describe(),
            "An agent that gave no name"
        );
        assert!(ChangedEntry::parse(&json!({"kind": "note", "key": "a"})).is_none());
        let history =
            HistoryRow::parse(&json!({"revision": 3, "removed": true, "by": "user"})).unwrap();
        assert_eq!(history.value, None);
        let args = edit_arguments(
            "b",
            &[json!({"kind": "tag", "key": "t", "value": true})],
            Some(4),
        )
        .unwrap();
        assert_eq!(args["by"], "user");
        assert_eq!(args["expected_revision"], 4);
        assert!(edit_arguments("b", &[], None).is_none());
    }
}
