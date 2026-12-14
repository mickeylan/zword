// theme-lint: 0
//! Typed requests and replies for call trees: one level of a function's
//! tree is a page of its callers (Incoming) or callees (Outgoing), from the
//! engine's `callers` and `callees`.
//!
//! The functions on the other end are inferred from decoded direct
//! transfers; the call site addresses are observed instructions.

use serde_json::{Value, json};

use super::tools::{PREPARE_BUDGET_MS, ReferenceDirection, ReferencePage, hex};

/// Rows a level asks for at once. A function with more callers or callees
/// than this shows a "more" row that asks for the next page.
pub const PAGE: usize = 128;

/// Which way a call tree grows from its root.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CallDirection {
    /// The functions the root calls, then the functions they call.
    #[default]
    Outgoing,
    /// The functions that call the root, then their callers.
    Incoming,
}

impl CallDirection {
    /// The trees in sub tab order.
    pub const ALL: [CallDirection; 2] = [CallDirection::Outgoing, CallDirection::Incoming];

    pub fn label(self) -> &'static str {
        match self {
            CallDirection::Outgoing => "Outgoing",
            CallDirection::Incoming => "Incoming",
        }
    }

    /// The engine's grouped reference direction for one level.
    pub fn references(self) -> ReferenceDirection {
        match self {
            CallDirection::Outgoing => ReferenceDirection::Callees,
            CallDirection::Incoming => ReferenceDirection::Callers,
        }
    }

    /// The tool that reads one level.
    pub fn tool(self) -> &'static str {
        self.references().tool()
    }

    /// What one row of a level is: singular and plural.
    pub fn noun(self) -> (&'static str, &'static str) {
        match self {
            CallDirection::Outgoing => ("callee", "callees"),
            CallDirection::Incoming => ("caller", "callers"),
        }
    }

    /// Arguments for the page at `offset` of the level under the function
    /// at `address`.
    pub fn arguments(self, binary_id: &str, address: u64, offset: usize) -> Value {
        json!({
            "binary_id": binary_id,
            "address": hex(address),
            "offset": offset,
            "limit": PAGE,
            "detail": "full",
            "budget_ms": PREPARE_BUDGET_MS,
        })
    }

    /// One page of a level, from the tool's reply.
    pub fn parse(self, reply: &Value) -> Result<ReferencePage, String> {
        ReferencePage::parse(reply, self.references())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::Status;

    #[test]
    fn a_level_asks_the_right_tool_for_one_page() {
        assert_eq!(CallDirection::Outgoing.tool(), "callees");
        assert_eq!(CallDirection::Incoming.tool(), "callers");
        let args = CallDirection::Incoming.arguments("b1", 0x1_0000_07f4, 128);
        assert_eq!(args["binary_id"], "b1");
        assert_eq!(args["address"], "0x1000007f4");
        assert_eq!(args["offset"], 128);
        assert_eq!(args["limit"], PAGE);
        assert_eq!(args["detail"], "full");
    }

    #[test]
    fn a_level_keeps_functions_slots_and_its_status() {
        let reply = json!({
            "status": "partial",
            "total": 3,
            "next_offset": null,
            "callees": [
                {"address": "0x100000790", "name": "sub_100000790", "via": "call",
                 "call_sites": ["0x100000800", "0x100000820"], "call_site_count": 2},
                {"slot_address": "0x10000c010", "name": "_strcoll", "via": "call_through_slot",
                 "library": "libSystem", "call_sites": ["0x100000830"]},
                {"address": "0x100000900", "via": "tail_jump",
                 "note": "not an indexed function start"}
            ],
            "warnings": ["the reference index is bounded"]
        });
        let page = CallDirection::Outgoing.parse(&reply).unwrap();
        assert_eq!(page.status, Status::Partial);
        assert_eq!(page.rows.len(), 3);
        assert!(page.rows[0].navigable);
        assert_eq!(page.rows[0].call_sites, [0x1_0000_0800, 0x1_0000_0820]);
        assert!(!page.rows[1].navigable, "an import slot is not code");
        assert_eq!(page.rows[1].address, Some(0x1_0000_c010));
        assert_eq!(page.rows[2].via.as_deref(), Some("tail_jump"));
        assert!(CallDirection::Incoming.parse(&reply).is_err(), "no callers");
    }
}
