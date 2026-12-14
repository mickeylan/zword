// theme-lint: 0
//! Type, struct and signature reads and writes for the Types view and Set
//! Type: listing pages, a definition in full, the live layout check, and
//! the writes (`define_types`, `apply_type`, `remove_types`) with the
//! entries they changed before and after, so Undo can take them back
//! through `annotate`.
//!
//! These run inside a pane's own request ([`crate::remote::Remote`]), so
//! they return their answer instead of sending an event.

use serde_json::Value;

use super::Worker;
use super::annotate::{EditBase, Reverted, value_text};
use crate::mcp::tools::AnnotationQuery;
use crate::mcp::types::{
    self, ApplyReply, ApplyRequest, DefineReply, TypePage, TypeRow, TypeStep, TypesQuery,
};

/// A write of the type set and the entries it changed.
#[derive(Clone, Debug, PartialEq)]
pub struct TypeWrite<T> {
    pub reply: T,
    /// Each entry the write changed, before and after; empty when nothing
    /// was stored.
    pub steps: Vec<TypeStep>,
    pub revision: Option<u64>,
}

impl Worker {
    /// One page of the types `query` lists.
    pub fn read_types_page(
        &self,
        binary_id: &str,
        query: &TypesQuery,
        offset: usize,
        current: &dyn Fn() -> bool,
    ) -> Result<TypePage, String> {
        let reply = self.call("types", query.arguments(binary_id, offset), current)?;
        let page = TypePage::parse(&reply)?;
        if page.next_offset.is_some_and(|next| next <= offset) {
            return Err(format!("Page did not advance past offset {offset}"));
        }
        Ok(page)
    }

    /// The stored definition named `name` with its declaration.
    pub fn read_definition(
        &self,
        binary_id: &str,
        name: &str,
        current: &dyn Fn() -> bool,
    ) -> Result<Option<TypeRow>, String> {
        let reply = self.call(
            "types",
            types::definition_arguments(binary_id, name),
            current,
        )?;
        let page = TypePage::parse(&reply)?;
        Ok(page
            .checked_rows()?
            .into_iter()
            .find(|row| row.kind.is_definition() && row.key == name))
    }

    /// The signature, variable and global types stored at `address`.
    pub fn read_types_at(
        &self,
        binary_id: &str,
        address: u64,
        current: &dyn Fn() -> bool,
    ) -> Result<Vec<TypeRow>, String> {
        let reply = self.call(
            "types",
            types::address_arguments(binary_id, address),
            current,
        )?;
        TypePage::parse(&reply)?.checked_rows()
    }

    /// Parse and lay out `c` for the binary's ABI, storing nothing. With
    /// `replace`, names defined differently are laid out as they would
    /// replace the stored ones (instead of refused).
    pub fn check_types(
        &self,
        binary_id: &str,
        c: &str,
        replace: bool,
        current: &dyn Fn() -> bool,
    ) -> Result<DefineReply, String> {
        let reply = self.call(
            "define_types",
            types::define_arguments(binary_id, c, replace, true),
            current,
        )?;
        DefineReply::parse(&reply)
    }

    /// Store the definitions in `c` (replacing ones defined differently
    /// with `replace`), with each definition before and after.
    pub fn define_types(
        &self,
        binary_id: &str,
        c: &str,
        replace: bool,
    ) -> Result<TypeWrite<DefineReply>, String> {
        let worker = self.for_write();
        let checked = worker.check_types(binary_id, c, replace, &|| true)?;
        let entries: Vec<(&'static str, String)> = checked
            .types
            .iter()
            .filter_map(|layout| Some((layout.kind.annotation_kind()?, layout.name.clone())))
            .collect();
        let before = worker.read_entries(binary_id, &entries)?;
        let reply = worker.call(
            "define_types",
            types::define_arguments(binary_id, c, replace, false),
            || true,
        )?;
        let reply = DefineReply::parse(&reply)?;
        let steps = if reply.status.stored() {
            worker.steps_after(binary_id, entries, before)?
        } else {
            Vec::new()
        };
        Ok(TypeWrite {
            revision: reply.revision,
            reply,
            steps,
        })
    }

    /// Apply `request`, with the entry before and after.
    pub fn apply_type(
        &self,
        binary_id: &str,
        request: &ApplyRequest,
    ) -> Result<TypeWrite<ApplyReply>, String> {
        let entries = vec![request.target.entry()];
        let worker = self.for_write();
        let before = worker.read_entries(binary_id, &entries)?;
        let reply = worker.call("apply_type", request.arguments(binary_id), || true)?;
        let reply = ApplyReply::parse(&reply);
        let steps = if reply.status.stored() {
            worker.steps_after(binary_id, entries, before)?
        } else {
            Vec::new()
        };
        Ok(TypeWrite {
            revision: reply.revision,
            reply,
            steps,
        })
    }

    /// Remove the entry `row` lists, with its value before.
    pub fn remove_type(&self, binary_id: &str, row: &TypeRow) -> Result<TypeWrite<usize>, String> {
        let args = types::remove_arguments(binary_id, row)
            .ok_or_else(|| format!("A {} cannot be removed here.", row.kind.label()))?;
        let entries: Vec<(&'static str, String)> = row
            .kind
            .annotation_kind()
            .map(|kind| (kind, row.key.clone()))
            .into_iter()
            .collect();
        let worker = self.for_write();
        let before = worker.read_entries(binary_id, &entries)?;
        let reply = worker.call("remove_types", args, || true)?;
        let removed = types::parse_removed(&reply)?;
        let steps = if removed > 0 {
            worker.steps_after(binary_id, entries, before)?
        } else {
            Vec::new()
        };
        Ok(TypeWrite {
            reply: removed,
            steps,
            revision: reply["revision"].as_u64(),
        })
    }

    /// Write the entries of `steps` back as they were before (`redo`
    /// false) or after, only while every one still holds the value the
    /// change left it with.
    pub fn revert_types(
        &self,
        binary_id: &str,
        steps: &[TypeStep],
        redo: bool,
        expected: Option<u64>,
    ) -> Result<Reverted, String> {
        let (edits, base): (Vec<Value>, Vec<EditBase>) = steps
            .iter()
            .map(|step| {
                let (from, to) = if redo {
                    (&step.before, &step.after)
                } else {
                    (&step.after, &step.before)
                };
                (
                    step.edit(to.as_ref()),
                    EditBase {
                        kind: step.kind,
                        key: step.key.clone(),
                        value: from.as_ref().map(value_text),
                    },
                )
            })
            .unzip();
        self.revert_edits(binary_id, &edits, expected, &base)
    }

    /// The raw stored value of each entry (`None`: no entry).
    fn read_entries(
        &self,
        binary_id: &str,
        entries: &[(&'static str, String)],
    ) -> Result<Vec<Option<Value>>, String> {
        entries
            .iter()
            .map(|(kind, key)| {
                let query = AnnotationQuery {
                    kind: Some(kind),
                    key: Some(key.clone()),
                    ..Default::default()
                };
                let reply = self.call("annotations", query.arguments(binary_id, 0), || true)?;
                Ok(reply["entries"]
                    .as_array()
                    .and_then(|rows| rows.iter().find(|row| row["key"] == key.as_str()))
                    .map(|row| row["value"].clone()))
            })
            .collect()
    }

    /// The steps of a write: each entry before and as it is now, those
    /// that changed.
    fn steps_after(
        &self,
        binary_id: &str,
        entries: Vec<(&'static str, String)>,
        before: Vec<Option<Value>>,
    ) -> Result<Vec<TypeStep>, String> {
        let after = self.read_entries(binary_id, &entries)?;
        Ok(entries
            .into_iter()
            .zip(before)
            .zip(after)
            .filter(|((_, before), after)| before != after)
            .map(|(((kind, key), before), after)| TypeStep {
                kind,
                key,
                before,
                after,
            })
            .collect())
    }
}
