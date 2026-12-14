// theme-lint: 0
//! Undo and redo of this tab's own annotation edits, one history per
//! binary.
//!
//! A [`Change`] is recorded once the engine confirms a save: each entry it
//! touched with the value before and after, and the revision the set was at
//! afterwards. Undo writes the `before` values, expecting that revision;
//! the write is refused when an edited entry no longer holds its `after`
//! value (an agent or another window changed it since), so undo never
//! overwrites someone else's edit. Redo is the same in the other direction.
//!
//! Agents' edits are not recorded here: they are not this tab's to take
//! back with ⌘Z, and an agent edit to an entry this history holds is
//! exactly what makes its undo report a conflict.

use std::collections::HashMap;

use crate::mcp::tools::{AnnotationEdit, AnnotationTarget};
use crate::worker::annotate::EditBase;

/// Most changes kept per binary and direction.
pub(super) const DEPTH: usize = 100;

/// Which way a change is taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    Undo,
    Redo,
}

impl Direction {
    /// The verb for notices: "Undo", "Redo".
    pub(super) fn verb(self) -> &'static str {
        match self {
            Direction::Undo => "Undo",
            Direction::Redo => "Redo",
        }
    }

    /// The notice after the change was taken back or made again.
    pub(super) fn done(self) -> &'static str {
        match self {
            Direction::Undo => "Undone",
            Direction::Redo => "Redone",
        }
    }
}

/// One entry a change edited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Step {
    /// The edit as saved: its value is the one after the change.
    pub edit: AnnotationEdit,
    /// The value before the change (`None`: no entry).
    pub before: Option<String>,
}

/// One saved edit of the annotation set (a rename or a comment, possibly
/// both in one batch).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Change {
    pub binary_id: String,
    /// The item edited, for the views to read again.
    pub target: AnnotationTarget,
    /// What the change did, as the save's notice said it.
    pub label: String,
    pub steps: Vec<Step>,
    /// The set's revision once the change was last written (saved, undone
    /// or redone).
    pub revision: Option<u64>,
}

impl Change {
    /// The change a confirmed save made: each of `edits` with the value its
    /// `base` row says the entry held before. Steps that changed nothing
    /// are left out; `None` when none is left.
    pub(super) fn saved(
        binary_id: &str,
        target: AnnotationTarget,
        label: String,
        edits: &[AnnotationEdit],
        base: &[EditBase],
        revision: Option<u64>,
    ) -> Option<Self> {
        let steps: Vec<Step> = edits
            .iter()
            .map(|edit| Step {
                edit: edit.clone(),
                before: base
                    .iter()
                    .find(|base| base.kind == edit.kind && base.key == edit.key())
                    .and_then(|base| base.value.clone()),
            })
            .filter(|step| step.before != step.edit.value)
            .collect();
        (!steps.is_empty()).then(|| Change {
            binary_id: binary_id.to_owned(),
            target,
            label,
            steps,
            revision,
        })
    }

    /// The edits that take the change in `direction`, and the values the
    /// entries must hold for it to apply.
    pub(in crate::tab) fn writes(
        &self,
        direction: Direction,
    ) -> (Vec<AnnotationEdit>, Vec<EditBase>) {
        self.steps
            .iter()
            .map(|step| {
                let (from, to) = match direction {
                    Direction::Undo => (step.edit.value.clone(), step.before.clone()),
                    Direction::Redo => (step.before.clone(), step.edit.value.clone()),
                };
                (
                    AnnotationEdit {
                        value: to,
                        ..step.edit.clone()
                    },
                    EditBase {
                        kind: step.edit.kind,
                        key: step.edit.key(),
                        value: from,
                    },
                )
            })
            .unzip()
    }
}

/// The undo and redo stacks of one binary.
#[derive(Debug, Default)]
struct Stacks {
    undo: Vec<Change>,
    redo: Vec<Change>,
}

impl Stacks {
    fn stack(&mut self, direction: Direction) -> &mut Vec<Change> {
        match direction {
            Direction::Undo => &mut self.undo,
            Direction::Redo => &mut self.redo,
        }
    }
}

/// Every binary's stacks in one tab.
#[derive(Debug, Default)]
pub(crate) struct History {
    binaries: HashMap<String, Stacks>,
}

impl History {
    /// A new edit: it is undone first, and nothing undone before can be
    /// redone after it.
    pub(super) fn record(&mut self, change: Change) {
        let stacks = self.binaries.entry(change.binary_id.clone()).or_default();
        stacks.redo.clear();
        push(&mut stacks.undo, change);
    }

    /// The change `direction` takes next for `binary_id`, off its stack.
    pub(super) fn take(&mut self, binary_id: &str, direction: Direction) -> Option<Change> {
        self.binaries.get_mut(binary_id)?.stack(direction).pop()
    }

    /// `change` was taken in `direction` and the set is now at `revision`:
    /// it can be taken back the other way.
    pub(super) fn taken(
        &mut self,
        direction: Direction,
        mut change: Change,
        revision: Option<u64>,
    ) {
        change.revision = revision.or(change.revision);
        let other = match direction {
            Direction::Undo => Direction::Redo,
            Direction::Redo => Direction::Undo,
        };
        let stacks = self.binaries.entry(change.binary_id.clone()).or_default();
        push(stacks.stack(other), change);
    }

    /// `change` could not be written (the engine failed, not a conflict):
    /// it stays next in `direction`.
    pub(super) fn put_back(&mut self, direction: Direction, change: Change) {
        let stacks = self.binaries.entry(change.binary_id.clone()).or_default();
        push(stacks.stack(direction), change);
    }

    /// The change `direction` takes next for `binary_id`, left on its
    /// stack (Edit > Undo names it).
    pub(crate) fn next(&self, binary_id: &str, direction: Direction) -> Option<&Change> {
        let stacks = self.binaries.get(binary_id)?;
        match direction {
            Direction::Undo => stacks.undo.last(),
            Direction::Redo => stacks.redo.last(),
        }
    }

    /// How many changes `direction` can take for `binary_id`.
    #[cfg(test)]
    pub(crate) fn len(&self, binary_id: &str, direction: Direction) -> usize {
        self.binaries
            .get(binary_id)
            .map_or(0, |stacks| match direction {
                Direction::Undo => stacks.undo.len(),
                Direction::Redo => stacks.redo.len(),
            })
    }
}

fn push(stack: &mut Vec<Change>, change: Change) {
    stack.push(change);
    if stack.len() > DEPTH {
        stack.drain(..stack.len() - DEPTH);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::{FUNCTION_COMMENT, FUNCTION_NAME};

    fn rename(binary: &str, address: u64, before: Option<&str>, after: Option<&str>) -> Change {
        let edit = AnnotationEdit {
            kind: FUNCTION_NAME,
            address,
            variable: None,
            value: after.map(str::to_owned),
        };
        let base = EditBase {
            kind: FUNCTION_NAME,
            key: edit.key(),
            value: before.map(str::to_owned),
        };
        Change::saved(
            binary,
            AnnotationTarget::Function(address),
            format!("Renamed to {after:?}"),
            &[edit],
            &[base],
            Some(address),
        )
        .expect("a change")
    }

    #[test]
    fn undo_takes_the_newest_change_first_and_redo_the_newest_undone() {
        let mut history = History::default();
        history.record(rename("a", 1, None, Some("one")));
        history.record(rename("a", 2, None, Some("two")));
        history.record(rename("a", 3, None, Some("three")));

        let undone = history.take("a", Direction::Undo).unwrap();
        assert_eq!(undone.target, AnnotationTarget::Function(3));
        history.taken(Direction::Undo, undone, Some(10));
        let undone = history.take("a", Direction::Undo).unwrap();
        assert_eq!(undone.target, AnnotationTarget::Function(2));
        history.taken(Direction::Undo, undone, Some(11));
        assert_eq!(history.len("a", Direction::Undo), 1);
        assert_eq!(history.len("a", Direction::Redo), 2);

        // Redo makes the last undone change again, with the revision its
        // undo left.
        let redone = history.take("a", Direction::Redo).unwrap();
        assert_eq!(redone.target, AnnotationTarget::Function(2));
        assert_eq!(redone.revision, Some(11));
        history.taken(Direction::Redo, redone, Some(12));
        assert_eq!(
            history
                .take("a", Direction::Undo)
                .map(|change| (change.target, change.revision)),
            Some((AnnotationTarget::Function(2), Some(12)))
        );
    }

    #[test]
    fn a_new_edit_clears_redo() {
        let mut history = History::default();
        history.record(rename("a", 1, None, Some("one")));
        let undone = history.take("a", Direction::Undo).unwrap();
        history.taken(Direction::Undo, undone, Some(5));
        assert_eq!(history.len("a", Direction::Redo), 1);
        history.record(rename("a", 2, None, Some("two")));
        assert_eq!(history.len("a", Direction::Redo), 0);
        assert_eq!(history.len("a", Direction::Undo), 1);
    }

    #[test]
    fn each_binary_has_its_own_history() {
        let mut history = History::default();
        history.record(rename("a", 1, None, Some("one")));
        history.record(rename("b", 2, None, Some("two")));
        assert_eq!(
            history
                .take("a", Direction::Undo)
                .map(|change| change.target),
            Some(AnnotationTarget::Function(1))
        );
        assert!(history.take("a", Direction::Undo).is_none());
        assert_eq!(history.len("b", Direction::Undo), 1);
        assert!(history.take("c", Direction::Redo).is_none());
    }

    #[test]
    fn a_failed_write_keeps_the_change_next() {
        let mut history = History::default();
        history.record(rename("a", 1, None, Some("one")));
        history.record(rename("a", 2, None, Some("two")));
        let change = history.take("a", Direction::Undo).unwrap();
        history.put_back(Direction::Undo, change);
        assert_eq!(
            history
                .take("a", Direction::Undo)
                .map(|change| change.target),
            Some(AnnotationTarget::Function(2))
        );
    }

    #[test]
    fn the_history_is_bounded() {
        let mut history = History::default();
        for address in 0..(DEPTH as u64 + 5) {
            history.record(rename("a", address, None, Some("x")));
        }
        assert_eq!(history.len("a", Direction::Undo), DEPTH);
        // The oldest went first.
        let mut last = None;
        while let Some(change) = history.take("a", Direction::Undo) {
            last = Some(change.target);
        }
        assert_eq!(last, Some(AnnotationTarget::Function(5)));
    }

    #[test]
    fn writes_swap_before_and_after() {
        let change = rename("a", 0x1000, Some("parse"), Some("parse_args"));
        let (edits, base) = change.writes(Direction::Undo);
        assert_eq!(edits[0].value.as_deref(), Some("parse"));
        assert_eq!(base[0].value.as_deref(), Some("parse_args"));
        assert_eq!(base[0].key, "0x1000");
        let (edits, base) = change.writes(Direction::Redo);
        assert_eq!(edits[0].value.as_deref(), Some("parse_args"));
        assert_eq!(base[0].value.as_deref(), Some("parse"));

        // A first rename is undone by removing the name.
        let change = rename("a", 0x1000, None, Some("parse"));
        let (edits, _) = change.writes(Direction::Undo);
        assert_eq!(edits[0].value, None);
        assert_eq!(
            edits[0].to_json(),
            serde_json::json!({"kind": "function_name", "address": "0x1000", "op": "remove"})
        );
    }

    #[test]
    fn steps_that_changed_nothing_are_left_out() {
        let name = AnnotationEdit {
            kind: FUNCTION_NAME,
            address: 0x1000,
            variable: None,
            value: Some("same".into()),
        };
        let comment = AnnotationEdit {
            kind: FUNCTION_COMMENT,
            address: 0x1000,
            variable: None,
            value: Some("new".into()),
        };
        let base = [
            EditBase {
                kind: FUNCTION_NAME,
                key: "0x1000".into(),
                value: Some("same".into()),
            },
            EditBase {
                kind: FUNCTION_COMMENT,
                key: "0x1000".into(),
                value: None,
            },
        ];
        let change = Change::saved(
            "a",
            AnnotationTarget::Function(0x1000),
            String::new(),
            &[name.clone(), comment],
            &base,
            Some(3),
        )
        .unwrap();
        assert_eq!(change.steps.len(), 1);
        assert_eq!(change.steps[0].edit.kind, FUNCTION_COMMENT);
        assert!(
            Change::saved(
                "a",
                AnnotationTarget::Function(0x1000),
                String::new(),
                &[name],
                &base[..1],
                Some(3)
            )
            .is_none()
        );
    }
}
