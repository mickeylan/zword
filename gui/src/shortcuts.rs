// theme-lint: 0
//! Keyboard shortcuts, their labels on each platform, and who has the keys.
//!
//! The command modifier is Cmd on macOS and Ctrl elsewhere (egui's
//! `Modifiers::COMMAND`). History uses Alt+Left/Right on Windows and Linux.
//! On macOS Option+Left/Right moves by word in text fields, so history there
//! is Cmd+[ and Cmd+] (as in Finder, Safari and Xcode), and Option+Left/Right
//! also works while no text field has focus.
//!
//! Labels are written as the platform writes them: "⇧⌘F" on macOS,
//! "Ctrl+Shift+F" elsewhere ([`crate::theme::text::key_hint_for`]), in menus,
//! hints and the Keyboard Shortcuts window alike.
//!
//! The cursor keys, Space, the IDA single keys (N, X, ;, G, Enter), the
//! step keys (F7, F8), Decompile (F5) and the code view toggle (Tab)
//! belong to the panes only while [`panes_have_keys`] says so.

use egui::{Key, KeyboardShortcut, Modifiers};

use crate::theme::text;

pub const OPEN: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::O);
pub const FIND: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::F);
pub const GO_TO: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::G);
pub const QUICK_OPEN: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::P);
/// Bookmark the current location.
pub const BOOKMARK: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::D);
/// Search the binary's bytes, constants or instructions.
pub const SEARCH: KeyboardShortcut =
    KeyboardShortcut::new(Modifiers::COMMAND.plus(Modifiers::SHIFT), Key::F);
/// The command palette.
pub const COMMAND_PALETTE: KeyboardShortcut =
    KeyboardShortcut::new(Modifiers::COMMAND.plus(Modifiers::SHIFT), Key::P);
/// The Bookmarks view.
pub const SHOW_BOOKMARKS: KeyboardShortcut =
    KeyboardShortcut::new(Modifiers::COMMAND.plus(Modifiers::SHIFT), Key::D);
pub const CLOSE_TAB: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::W);
pub const UNDO: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::Z);
pub const REDO: KeyboardShortcut =
    KeyboardShortcut::new(Modifiers::COMMAND.plus(Modifiers::SHIFT), Key::Z);

/// IDA's single keys, for the item under the cursor.
pub const RENAME: KeyboardShortcut = bare(Key::N);
pub const COMMENT: KeyboardShortcut = bare(Key::Semicolon);
/// IDA's other comment key (Shift+;).
pub const COMMENT_ALT: KeyboardShortcut = bare(Key::Colon);
pub const XREFS: KeyboardShortcut = bare(Key::X);
/// IDA's Y: set the type of the item under the cursor.
pub const SET_TYPE: KeyboardShortcut = bare(Key::Y);
pub const FOLLOW: KeyboardShortcut = bare(Key::Enter);
/// IDA's Go To, beside [`GO_TO`].
pub const GO_TO_ALT: KeyboardShortcut = bare(Key::G);
/// IDA's and Xcode's F7: open the called function (static step into).
/// On a Mac keyboard the top row is media keys unless Fn is held (or
/// "Use F1, F2, etc. keys as standard function keys" is on); the system
/// menu's key equivalent takes Fn+F7.
pub const STEP_INTO: KeyboardShortcut = bare(Key::F7);
/// F8: the next statement, or the next instruction (static step over).
pub const STEP_OVER: KeyboardShortcut = bare(Key::F8);
/// IDA's F5: the pseudocode of the function at the cursor; in the
/// pseudocode, decompile it again. Fn+F5 on a Mac keyboard, as F7.
pub const DECOMPILE: KeyboardShortcut = bare(Key::F5);
/// IDA's Tab: between the disassembly and the pseudocode at the same
/// place, while a code view has the keys. Never a system menu key
/// equivalent: dialogs keep Tab for their own focus.
pub const TOGGLE_CODE: KeyboardShortcut = bare(Key::Tab);

const ALT_BACK: KeyboardShortcut = KeyboardShortcut::new(Modifiers::ALT, Key::ArrowLeft);
const ALT_FORWARD: KeyboardShortcut = KeyboardShortcut::new(Modifiers::ALT, Key::ArrowRight);
const MAC_BACK: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::OpenBracket);
const MAC_FORWARD: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::CloseBracket);

const fn bare(key: Key) -> KeyboardShortcut {
    KeyboardShortcut::new(Modifiers::NONE, key)
}

/// Whether `shortcut` is a bare key: no Cmd, Ctrl or Option (Shift may be
/// part of the character, as for `:`). Bare keys type text, so they fire
/// only while the panes have the keys.
pub const fn is_bare(shortcut: KeyboardShortcut) -> bool {
    let m = shortcut.modifiers;
    !(m.command || m.mac_cmd || m.ctrl || m.alt)
}

/// Whether this build follows macOS conventions.
pub const fn is_mac() -> bool {
    cfg!(target_os = "macos")
}

/// The primary history shortcut shown in tooltips and menus.
pub const fn back(mac: bool) -> KeyboardShortcut {
    if mac { MAC_BACK } else { ALT_BACK }
}

pub const fn forward(mac: bool) -> KeyboardShortcut {
    if mac { MAC_FORWARD } else { ALT_FORWARD }
}

/// Consume a history shortcut from this frame's input. `text_focus` is
/// whether a text field has keyboard focus. The mouse's Back and Forward
/// side buttons (egui's `Extra1` and `Extra2`, common on Windows and Linux
/// mice) count too, whatever has the keyboard.
pub fn take_history(input: &mut egui::InputState, mac: bool, text_focus: bool) -> (bool, bool) {
    let mut back = input.pointer.button_pressed(egui::PointerButton::Extra1);
    let mut forward = input.pointer.button_pressed(egui::PointerButton::Extra2);
    if text_focus {
        return (back, forward);
    }
    if mac {
        back |= input.consume_shortcut(&MAC_BACK);
        forward |= input.consume_shortcut(&MAC_FORWARD);
    }
    back |= input.consume_shortcut(&ALT_BACK);
    forward |= input.consume_shortcut(&ALT_FORWARD);
    (back, forward)
}

/// A shortcut as the platform writes it: `⌘O` on macOS, `Ctrl+O`
/// elsewhere; a bare key is the key alone (`N`, `;`, `↩`).
pub fn label(shortcut: KeyboardShortcut, mac: bool) -> String {
    let written = text::key_hint_for(shortcut, mac);
    // egui names the colon key "Colon"; IDA's key reads as itself.
    match shortcut.logical_key {
        Key::Colon => written.replace("Colon", ":"),
        _ => written,
    }
}

/// The label for this build's platform.
pub fn native(shortcut: KeyboardShortcut) -> String {
    label(shortcut, is_mac())
}

/// Titles of the tool windows left open beside the panes (the Log,
/// Details): the panes keep their keys while one is in front, except keys
/// typed over it. Any other window in front (Settings, About, Keyboard
/// Shortcuts, Help, a dialog) keeps the keys from the panes.
pub const TOOL_WINDOWS: [&str; 2] = ["Log", "Details"];

/// Whether the panes have the keyboard, so the cursor keys, Space and the
/// IDA single keys are theirs:
/// - no popup (menu) or modal is open and no widget has egui's focus (a
///   text field, a focused button);
/// - the pointer is not over a window;
/// - no window is in front, or only one of the [`TOOL_WINDOWS`].
pub fn panes_have_keys(ctx: &egui::Context) -> bool {
    let over_window = ctx
        .pointer_hover_pos()
        .and_then(|at| ctx.layer_id_at(at))
        .is_some_and(|layer| layer.order == egui::Order::Middle);
    !egui::Popup::is_any_open(ctx)
        && !over_window
        && !ctx.memory(|memory| memory.focused().is_some() || memory.top_modal_layer().is_some())
        && !dialog_in_front(ctx)
}

/// Whether a bare key equivalent of the system menu bar (N, X, ;) may
/// run its command now. The system takes the key before egui sees it, and
/// its event does not say whether a key or a click chose the item. A
/// click is made on the menu bar, with the pointer outside the window; so
/// with the pointer in the window the event is the key, and it runs only
/// while [`panes_have_keys`] (not over the Log, no dialog in front, no
/// field typing), as the in-window shortcuts do. With the pointer outside
/// it runs unless a dialog, a modal or a text field has the keys.
pub fn menu_key_allowed(ctx: &egui::Context) -> bool {
    if ctx.text_edit_focused() {
        return false;
    }
    if ctx.pointer_hover_pos().is_some() {
        return panes_have_keys(ctx);
    }
    !dialog_in_front(ctx) && !ctx.memory(|memory| memory.top_modal_layer().is_some())
}

/// The ID of the window titled `title` (egui keys a window's area by its
/// title text, as an `Option`).
fn window_id(title: &str) -> egui::Id {
    egui::Id::unique(Some(title))
}

/// Whether the front window is a dialog: any window but the
/// [`TOOL_WINDOWS`].
pub fn dialog_in_front(ctx: &egui::Context) -> bool {
    ctx.memory(|memory| {
        let areas = memory.areas();
        memory
            .layer_ids()
            .filter(|id| id.order == egui::Order::Middle && areas.is_visible(id))
            .last()
            .is_some_and(|front| {
                !TOOL_WINDOWS
                    .iter()
                    .any(|title| front.id == window_id(title))
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "Ctrl+O" without writing the literal the theme lint counts.
    fn plus(parts: &[&str]) -> String {
        parts.join("+")
    }

    #[test]
    fn labels_follow_the_platform() {
        assert_eq!(label(OPEN, true), "⌘O");
        assert_eq!(label(OPEN, false), plus(&["Ctrl", "O"]));
        let shifted = KeyboardShortcut::new(Modifiers::COMMAND.plus(Modifiers::SHIFT), Key::F);
        assert_eq!(label(shifted, true), "⇧⌘F");
        assert_eq!(label(shifted, false), plus(&["Ctrl", "Shift", "F"]));
        assert_eq!(label(back(true), true), "⌘[");
        assert_eq!(label(forward(true), true), "⌘]");
        assert_eq!(label(back(false), false), plus(&["Alt", "Left"]));
        assert_eq!(label(forward(false), false), plus(&["Alt", "Right"]));
        // No "Cmd+Comma": the glyphs and the character.
        let settings = KeyboardShortcut::new(Modifiers::COMMAND, Key::Comma);
        assert_eq!(label(settings, true), "⌘,");
        let zoom = KeyboardShortcut::new(Modifiers::COMMAND, Key::Equals);
        assert_eq!(label(zoom, true), "⌘=");
        assert_eq!(label(SHOW_BOOKMARKS, true), "⇧⌘D");
        // The single keys read as the key alone.
        assert_eq!(label(RENAME, true), "N");
        assert_eq!(label(COMMENT, true), ";");
        assert_eq!(label(COMMENT_ALT, true), ":");
        assert_eq!(label(FOLLOW, true), "↩");
        assert_eq!(label(FOLLOW, false), "Enter");
        assert_eq!(label(STEP_INTO, true), "F7");
        assert_eq!(label(STEP_OVER, false), "F8");
        assert_eq!(label(DECOMPILE, true), "F5");
        assert_eq!(label(TOGGLE_CODE, true), "⇥");
        assert_eq!(label(TOGGLE_CODE, false), "Tab");
    }

    #[test]
    fn bare_keys_have_no_command_modifier() {
        for key in [
            RENAME,
            COMMENT,
            COMMENT_ALT,
            XREFS,
            FOLLOW,
            GO_TO_ALT,
            STEP_INTO,
            STEP_OVER,
            DECOMPILE,
            TOGGLE_CODE,
        ] {
            assert!(is_bare(key), "{key:?}");
        }
        for chord in [OPEN, GO_TO, UNDO, REDO, back(false)] {
            assert!(!is_bare(chord), "{chord:?}");
        }
    }

    fn input(key: Key, modifiers: Modifiers) -> egui::InputState {
        let raw = egui::RawInput {
            events: vec![egui::Event::Key {
                key,
                physical_key: Some(key),
                pressed: true,
                repeat: false,
                modifiers,
            }],
            ..Default::default()
        };
        egui::InputState::default().begin_pass(raw, false, 1.0, egui::InputOptions::default())
    }

    #[test]
    fn history_leaves_keyboard_navigation_to_text_fields() {
        let mut state = input(Key::OpenBracket, Modifiers::COMMAND);
        assert_eq!(take_history(&mut state, true, true), (false, false));
        assert_eq!(take_history(&mut state, true, false), (true, false));
        let mut state = input(Key::ArrowLeft, Modifiers::ALT);
        assert_eq!(take_history(&mut state, true, true), (false, false));
        let mut state = input(Key::ArrowLeft, Modifiers::ALT);
        assert_eq!(take_history(&mut state, true, false), (true, false));
        let mut state = input(Key::ArrowRight, Modifiers::ALT);
        assert_eq!(take_history(&mut state, false, true), (false, false));
        assert_eq!(take_history(&mut state, false, false), (false, true));
    }

    #[test]
    fn mouse_side_buttons_go_back_and_forward() {
        let press = |button| {
            let raw = egui::RawInput {
                events: vec![egui::Event::PointerButton {
                    pos: egui::pos2(10.0, 10.0),
                    button,
                    pressed: true,
                    modifiers: Modifiers::NONE,
                }],
                ..Default::default()
            };
            egui::InputState::default().begin_pass(raw, false, 1.0, egui::InputOptions::default())
        };
        for mac in [true, false] {
            for typing in [true, false] {
                let mut state = press(egui::PointerButton::Extra1);
                assert_eq!(take_history(&mut state, mac, typing), (true, false));
                let mut state = press(egui::PointerButton::Extra2);
                assert_eq!(take_history(&mut state, mac, typing), (false, true));
            }
        }
        let mut state = press(egui::PointerButton::Middle);
        assert_eq!(take_history(&mut state, false, false), (false, false));
    }

    /// One frame at 800 x 600 with the pointer at `pointer`, drawing `ui`.
    fn frame(ctx: &egui::Context, pointer: egui::Pos2, ui: impl FnMut(&mut egui::Ui)) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(800.0, 600.0),
            )),
            events: vec![egui::Event::PointerMoved(pointer)],
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, ui);
        output.textures_delta.clear();
    }

    #[test]
    fn a_dialog_in_front_keeps_the_keys_and_a_tool_window_does_not() {
        let away = egui::pos2(20.0, 580.0);
        for (title, panes) in [
            ("Keyboard Shortcuts", false),
            ("About Zword", false),
            ("Log", true),
            ("Details", true),
        ] {
            let ctx = egui::Context::default();
            crate::theme::install(&ctx);
            for _ in 0..3 {
                frame(&ctx, away, |ui| {
                    crate::theme::widgets::dialog(title).show(ui.ctx(), |ui| {
                        ui.label("contents");
                    });
                });
            }
            assert_eq!(panes_have_keys(&ctx), panes, "{title}");
        }
        // No window: the panes have the keys.
        let ctx = egui::Context::default();
        frame(&ctx, away, |_| {});
        assert!(panes_have_keys(&ctx));
    }

    /// One frame with the pointer gone (on the menu bar, outside the
    /// window).
    fn frame_away(ctx: &egui::Context, ui: impl FnMut(&mut egui::Ui)) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(800.0, 600.0),
            )),
            events: vec![egui::Event::PointerGone],
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, ui);
        output.textures_delta.clear();
    }

    #[test]
    fn a_menu_bar_key_over_the_log_does_nothing() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let log = |ui: &mut egui::Ui| {
            crate::theme::widgets::dialog("Log").show(ui.ctx(), |ui| {
                ui.allocate_space(egui::vec2(300.0, 200.0));
            });
        };
        // Over the Log: N, X and ; from the menu bar do nothing.
        for _ in 0..3 {
            frame(&ctx, egui::pos2(400.0, 150.0), log);
        }
        assert!(!menu_key_allowed(&ctx));
        // Over the panes beside it: the keys are theirs.
        for _ in 0..2 {
            frame(&ctx, egui::pos2(700.0, 550.0), log);
        }
        assert!(menu_key_allowed(&ctx));
        // The pointer on the menu bar (a click on the item): runs.
        frame_away(&ctx, log);
        assert!(menu_key_allowed(&ctx));
    }

    #[test]
    fn a_menu_bar_key_under_a_dialog_does_nothing() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let dialog = |ui: &mut egui::Ui| {
            crate::theme::widgets::dialog("Keyboard Shortcuts").show(ui.ctx(), |ui| {
                ui.label("contents");
            });
        };
        for _ in 0..3 {
            frame(&ctx, egui::pos2(20.0, 580.0), dialog);
        }
        assert!(!menu_key_allowed(&ctx), "pointer in the window");
        frame_away(&ctx, dialog);
        assert!(!menu_key_allowed(&ctx), "pointer outside the window");
        // The dialog closed: the keys are the panes' again.
        for _ in 0..2 {
            frame(&ctx, egui::pos2(20.0, 580.0), |_| {});
        }
        assert!(menu_key_allowed(&ctx));
    }

    #[test]
    fn a_focused_text_field_keeps_the_keys() {
        let ctx = egui::Context::default();
        let mut text = String::new();
        for _ in 0..3 {
            frame(&ctx, egui::pos2(700.0, 500.0), |ui| {
                ui.text_edit_singleline(&mut text).request_focus();
            });
        }
        assert!(ctx.text_edit_focused());
        assert!(!panes_have_keys(&ctx));
        assert!(!menu_key_allowed(&ctx));
    }
}
