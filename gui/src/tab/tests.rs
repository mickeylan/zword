// theme-lint: 0
//! The hooks later packages build on keep today's behaviour.

use super::*;
use crate::item_menu::ItemTarget;
use crate::mcp::tools::FunctionRow;

/// A tab that looks loaded, without a server, listing `main` at 0x1000
/// (0x20 bytes).
fn loaded() -> Tab {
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

#[test]
fn follow_jumps_with_history() {
    let mut tab = loaded();
    tab.follow(&ItemTarget::Function {
        address: 0x1000,
        name: "main".into(),
    });
    assert_eq!(tab.state.selected_function, Some(0x1000));
    assert_eq!(tab.details.panel, DetailPanel::Disassembly);
    // Inside a function: that function, at the instruction.
    tab.details.panel = DetailPanel::Strings;
    tab.follow(&ItemTarget::Address(0x1008));
    assert_eq!(tab.state.selected_function, Some(0x1000));
    assert!(tab.pending_instruction == Some(InstructionTarget::Address(0x1008)));
    assert_eq!(tab.details.panel, DetailPanel::Disassembly);
    assert_eq!(tab.back.len(), 1);
    // Outside every function: its bytes.
    tab.follow(&ItemTarget::Address(0x9000));
    assert_eq!(tab.details.panel, DetailPanel::Hex);
    assert_eq!(tab.details.hex_override.map(|r| r.address), Some(0x9000));
    // A line without an address goes nowhere.
    tab.follow(&ItemTarget::Line {
        address: None,
        text: "}".into(),
    });
    assert_eq!(tab.details.panel, DetailPanel::Hex);
    assert!(tab.history_back());
}

impl Tab {
    fn history_back(&mut self) -> bool {
        let before = self.back.len();
        self.history(true);
        self.back.len() + 1 == before
    }
}

#[test]
fn open_hex_and_open_data_at_show_bytes() {
    let mut tab = loaded();
    tab.open_hex(0x2000);
    assert_eq!(tab.details.panel, DetailPanel::Hex);
    assert_eq!(tab.details.hex_override, Some(ByteRange::new(0x2000, 1)));
    tab.open_data_at(0x3000);
    assert_eq!(tab.details.hex_override.map(|r| r.address), Some(0x3000));
    assert_eq!(tab.back.len(), 1, "each is a step in history");
}

#[test]
fn open_xrefs_shows_callers() {
    let mut tab = loaded();
    tab.details.direction = ReferenceDirection::Callees;
    tab.open_xrefs(&ItemTarget::Address(0x1000));
    assert_eq!(tab.details.panel, DetailPanel::References);
    assert_eq!(tab.details.direction, ReferenceDirection::Callers);
}

#[test]
fn rename_and_comment_open_the_editor_for_the_open_function() {
    let mut tab = loaded();
    // No function open: nothing to annotate.
    tab.open_rename(&ItemTarget::Address(0x1000));
    assert!(!tab.details.annotation.open);
    tab.follow(&ItemTarget::Address(0x1000));
    tab.open_rename(&ItemTarget::Function {
        address: 0x1000,
        name: "main".into(),
    });
    assert!(tab.details.annotation.open);
    assert!(tab.details.annotation.loading);
    tab.details.annotation = Default::default();
    tab.open_comment(0x1004);
    assert!(tab.details.annotation.open);
}

#[test]
fn listing_context_names_functions_and_has_no_comments() {
    let tab = loaded();
    let context = tab.listing_context();
    assert_eq!(context.name(0x1000).as_deref(), Some("main"));
    assert_eq!(context.name(0x1004), None);
    assert_eq!(context.comment(0x1000), None);
}

#[test]
fn hooks_with_nothing_to_act_on_keep_the_place() {
    let ctx = egui::Context::default();
    let mut tab = loaded();
    tab.follow(&ItemTarget::Address(0x1000));
    let place = tab.current_location();
    assert!(!tab.copy_selection(&ctx));
    tab.undo();
    tab.redo();
    tab.restart_engine();
    assert!(tab.current_location() == place);
    assert_eq!(tab.back.len(), 0);
    assert!(!tab.details.annotation.open);
}
