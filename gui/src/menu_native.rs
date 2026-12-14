// theme-lint: 0
//! The macOS menu bar, built from the same [`crate::menu`] model the
//! in-window menus use.
//!
//! The menus are rebuilt only when their structure changes (a tab opens,
//! the recent list changes); otherwise each frame only updates enabled and
//! checked state. Choosing an item, by mouse or by its key equivalent,
//! arrives as a [`muda::MenuEvent`] and is read back as a [`Command`].
//!
//! The system takes a key equivalent before egui sees the key, so IDA's
//! bare keys (N, X, ;, F5, F7, F8) would fire over the Log or under a dialog. Their
//! events go through [`crate::shortcuts::menu_key_allowed`], the check the
//! in-window shortcuts use, when they are read; the menu is not rebuilt.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::mpsc::{Receiver, Sender, channel};

use egui::{Key, KeyboardShortcut};
use muda::accelerator::{Accelerator, Code, Modifiers};
use muda::{CheckMenuItem, IsMenuItem, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};

use crate::menu::{Command, Entry, Menu, SystemItem};

enum Native {
    Plain(MenuItem),
    Check(CheckMenuItem),
}

/// The menu bar as AppKit has it, one line per item: menus and submenus
/// indented, then the key equivalent, "disabled" and "checked". For QA
/// runs, which cannot photograph the system menu bar.
#[cfg(feature = "qa")]
pub fn describe_main_menu() -> String {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSControlStateValueOn, NSEventModifierFlags, NSMenu};

    fn walk(menu: &NSMenu, depth: usize, out: &mut String) {
        for index in 0..menu.numberOfItems() {
            let Some(item) = menu.itemAtIndex(index) else {
                continue;
            };
            let indent = "  ".repeat(depth);
            if item.isSeparatorItem() {
                out.push_str(&format!("{indent}----\n"));
                continue;
            }
            let mut line = format!("{indent}{}", item.title());
            let key = item.keyEquivalent().to_string();
            if !key.is_empty() {
                let mask = item.keyEquivalentModifierMask();
                let mut combo = String::new();
                for (flag, name) in [
                    (NSEventModifierFlags::Control, "Ctrl"),
                    (NSEventModifierFlags::Option, "Option"),
                    (NSEventModifierFlags::Shift, "Shift"),
                    (NSEventModifierFlags::Command, "Cmd"),
                ] {
                    if mask.contains(flag) {
                        combo.push_str(name);
                        combo.push('+');
                    }
                }
                // AppKit's function keys are private-use characters
                // (NSF1FunctionKey is U+F704).
                let function = key
                    .chars()
                    .next()
                    .map(u32::from)
                    .filter(|c| (0xF704..=0xF726).contains(c));
                let key = match (key.as_str(), function) {
                    (_, Some(c)) => format!("F{}", c - 0xF704 + 1),
                    ("\t", None) => "Tab".to_owned(),
                    (other, None) => other.to_uppercase(),
                };
                line.push_str(&format!("\t{combo}{key}"));
            }
            if !item.isEnabled() {
                line.push_str("\t[disabled]");
            }
            if item.state() == NSControlStateValueOn {
                line.push_str("\t[checked]");
            }
            out.push_str(&line);
            out.push('\n');
            if let Some(submenu) = item.submenu() {
                walk(&submenu, depth + 1, out);
            }
        }
    }

    let Some(mtm) = MainThreadMarker::new() else {
        return "not on the main thread".to_owned();
    };
    let app = NSApplication::sharedApplication(mtm);
    let Some(menu) = app.mainMenu() else {
        return "no main menu".to_owned();
    };
    let mut out = String::new();
    walk(&menu, 0, &mut out);
    out
}

pub struct NativeMenu {
    ctx: egui::Context,
    bar: Option<muda::Menu>,
    signature: u64,
    items: HashMap<String, (Native, bool, Option<bool>)>,
    /// Items whose key equivalent is a bare key.
    bare: HashSet<String>,
    /// Chosen items. muda hands its events to the handler set here and no
    /// longer to its own channel, so the handler forwards them.
    chosen: Receiver<String>,
}

impl NativeMenu {
    /// Wake the app when an item is chosen.
    pub fn new(ctx: &egui::Context) -> Self {
        let (send, chosen): (Sender<String>, Receiver<String>) = channel();
        let wake = ctx.clone();
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event: MenuEvent| {
            let _ = send.send(event.id().as_ref().to_owned());
            wake.request_repaint()
        })));
        Self {
            ctx: ctx.clone(),
            bar: None,
            signature: 0,
            items: HashMap::new(),
            bare: HashSet::new(),
            chosen,
        }
    }

    /// Bring the system menu bar in line with `menus`.
    pub fn update(&mut self, menus: &[Menu]) {
        let signature = signature(menus);
        if self.bar.is_none() || signature != self.signature {
            self.rebuild(menus);
            self.signature = signature;
            return;
        }
        let mut seen = std::collections::HashSet::new();
        for item in crate::menu::items(menus) {
            let id = item.command.id();
            if !seen.insert(id.clone()) {
                continue;
            }
            let Some((native, enabled, checked)) = self.items.get_mut(&id) else {
                continue;
            };
            if *enabled != item.enabled {
                *enabled = item.enabled;
                match native {
                    Native::Plain(n) => n.set_enabled(item.enabled),
                    Native::Check(n) => n.set_enabled(item.enabled),
                }
            }
            if *checked != item.checked {
                *checked = item.checked;
                if let (Native::Check(n), Some(value)) = (native, item.checked) {
                    n.set_checked(value);
                }
            }
        }
    }

    fn rebuild(&mut self, menus: &[Menu]) {
        self.items.clear();
        self.bare.clear();
        let bar = muda::Menu::new();
        for menu in menus {
            let submenu = Submenu::new(&menu.title, true);
            self.append(&submenu, &menu.entries);
            let _ = bar.append(&submenu);
            if menu.title == "Window" {
                submenu.set_as_windows_menu_for_nsapp();
            } else if menu.title == "Help" {
                submenu.set_as_help_menu_for_nsapp();
            }
        }
        bar.init_for_nsapp();
        // The previous bar is released after the new one is installed.
        self.bar = Some(bar);
    }

    fn append(&mut self, parent: &Submenu, entries: &[Entry]) {
        for entry in entries {
            match entry {
                Entry::Separator => {
                    let _ = parent.append(&PredefinedMenuItem::separator());
                }
                Entry::System(item) => {
                    let native = match item {
                        SystemItem::Services => PredefinedMenuItem::services(None),
                        SystemItem::Hide => PredefinedMenuItem::hide(Some("Hide Zword")),
                        SystemItem::HideOthers => PredefinedMenuItem::hide_others(None),
                        SystemItem::ShowAll => PredefinedMenuItem::show_all(None),
                        SystemItem::Minimize => PredefinedMenuItem::minimize(None),
                        SystemItem::Zoom => PredefinedMenuItem::maximize(Some("Zoom")),
                        SystemItem::BringAllToFront => PredefinedMenuItem::bring_all_to_front(None),
                    };
                    let _ = parent.append(&native);
                }
                Entry::Submenu(title, entries) => {
                    let submenu = Submenu::new(title, true);
                    self.append(&submenu, entries);
                    let _ = parent.append(&submenu);
                }
                Entry::Item(item) => {
                    let id = item.command.id();
                    let accelerator = item.shortcut.and_then(accelerator);
                    if accelerator.is_some() && item.shortcut.is_some_and(crate::shortcuts::is_bare)
                    {
                        self.bare.insert(id.clone());
                    }
                    // A repeated ID (a placeholder such as "No recent
                    // files") keeps the state of its first item.
                    let native = match item.checked {
                        Some(checked) => Native::Check(CheckMenuItem::with_id(
                            id.clone(),
                            title(item),
                            item.enabled,
                            checked,
                            accelerator,
                        )),
                        None => Native::Plain(MenuItem::with_id(
                            id.clone(),
                            title(item),
                            item.enabled,
                            accelerator,
                        )),
                    };
                    let element: &dyn IsMenuItem = match &native {
                        Native::Plain(n) => n,
                        Native::Check(n) => n,
                    };
                    let _ = parent.append(element);
                    self.items
                        .entry(id)
                        .or_insert((native, item.enabled, item.checked));
                }
            }
        }
    }

    /// Commands chosen since the last call. An item with a bare key
    /// equivalent is dropped while the panes do not have the keys (the
    /// pointer over the Log, a dialog in front): see
    /// [`crate::shortcuts::menu_key_allowed`].
    pub fn take_commands(&self) -> Vec<Command> {
        let mut ids: Vec<String> = self.chosen.try_iter().collect();
        ids.extend(
            MenuEvent::receiver()
                .try_iter()
                .map(|event| event.id().as_ref().to_owned()),
        );
        let mut allowed = None;
        let mut commands = Vec::new();
        for id in ids {
            if self.bare.contains(&id)
                && !*allowed.get_or_insert_with(|| crate::shortcuts::menu_key_allowed(&self.ctx))
            {
                continue;
            }
            if let Some(command) = Command::from_id(&id) {
                commands.push(command);
            }
        }
        commands
    }
}

fn signature(menus: &[Menu]) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    fn walk(entries: &[Entry], hasher: &mut impl Hasher) {
        for entry in entries {
            match entry {
                Entry::Item(item) => {
                    item.command.hash(hasher);
                    item.label.hash(hasher);
                    item.shortcut.hash(hasher);
                    item.checked.is_some().hash(hasher);
                }
                Entry::Separator => 0u8.hash(hasher),
                Entry::System(item) => item.hash(hasher),
                Entry::Submenu(title, entries) => {
                    title.hash(hasher);
                    walk(entries, hasher);
                    1u8.hash(hasher);
                }
            }
        }
    }
    for menu in menus {
        menu.title.hash(&mut hasher);
        walk(&menu.entries, &mut hasher);
    }
    hasher.finish()
}

/// An item's title in the menu bar. Tab cannot be a key equivalent
/// (dialogs keep it for their own focus), so the item that toggles the
/// code views names its key in its title instead.
fn title(item: &crate::menu::Item) -> String {
    match item.command {
        Command::ToggleCodeView => format!(
            "{} ({})",
            item.label,
            crate::shortcuts::native(crate::shortcuts::TOGGLE_CODE)
        ),
        _ => item.label.clone(),
    }
}

/// The key equivalent for an egui shortcut (Cmd is egui's COMMAND).
pub fn accelerator(shortcut: KeyboardShortcut) -> Option<Accelerator> {
    let m = shortcut.modifiers;
    let mut mods = Modifiers::empty();
    if m.command || m.mac_cmd {
        mods |= Modifiers::META;
    }
    if m.ctrl && !m.command {
        mods |= Modifiers::CONTROL;
    }
    if m.alt {
        mods |= Modifiers::ALT;
    }
    if m.shift {
        mods |= Modifiers::SHIFT;
    }
    let code = match shortcut.logical_key {
        Key::A => Code::KeyA,
        Key::B => Code::KeyB,
        Key::C => Code::KeyC,
        Key::D => Code::KeyD,
        Key::E => Code::KeyE,
        Key::F => Code::KeyF,
        Key::G => Code::KeyG,
        Key::I => Code::KeyI,
        Key::L => Code::KeyL,
        Key::N => Code::KeyN,
        Key::O => Code::KeyO,
        Key::P => Code::KeyP,
        Key::Q => Code::KeyQ,
        Key::T => Code::KeyT,
        Key::V => Code::KeyV,
        Key::W => Code::KeyW,
        Key::X => Code::KeyX,
        Key::Y => Code::KeyY,
        Key::Z => Code::KeyZ,
        Key::Num0 => Code::Digit0,
        Key::Num1 => Code::Digit1,
        Key::Num2 => Code::Digit2,
        Key::Num3 => Code::Digit3,
        Key::Num4 => Code::Digit4,
        Key::Num5 => Code::Digit5,
        Key::Num6 => Code::Digit6,
        Key::Num7 => Code::Digit7,
        Key::Num8 => Code::Digit8,
        Key::Num9 => Code::Digit9,
        Key::Comma => Code::Comma,
        Key::Semicolon => Code::Semicolon,
        Key::Equals => Code::Equal,
        Key::Minus => Code::Minus,
        Key::Slash => Code::Slash,
        Key::OpenBracket => Code::BracketLeft,
        Key::CloseBracket => Code::BracketRight,
        Key::ArrowLeft => Code::ArrowLeft,
        Key::ArrowRight => Code::ArrowRight,
        // A bare Tab (Toggle Disassembly/Pseudocode) has none: the system
        // would take it from dialogs and fields. The tab reads it while a
        // code view has the keys.
        Key::Tab if crate::shortcuts::is_bare(shortcut) => return None,
        Key::Tab => Code::Tab,
        // AppKit's function-key equivalents (NSF7FunctionKey): Fn+F7 on a
        // Mac keyboard, or F7 with standard function keys.
        Key::F5 => Code::F5,
        Key::F7 => Code::F7,
        Key::F8 => Code::F8,
        // Enter (Follow) has no key equivalent: the system would take it
        // from dialogs and buttons. The app reads it while the panes have
        // the keys.
        _ => return None,
    };
    Some(Accelerator::new(mods, code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::menu::{MenuState, build, items};

    #[test]
    fn every_menu_shortcut_has_a_key_equivalent() {
        let menus = build(&MenuState {
            mac: true,
            ..Default::default()
        });
        for item in items(&menus) {
            if let Some(shortcut) = item.shortcut {
                if shortcut.logical_key == Key::Enter || shortcut == crate::shortcuts::TOGGLE_CODE {
                    assert!(accelerator(shortcut).is_none(), "{}", item.label);
                    continue;
                }
                let native = accelerator(shortcut)
                    .unwrap_or_else(|| panic!("{} has no key equivalent", item.label));
                // IDA's single keys (N, X, ;) are bare; the rest use ⌘.
                assert_eq!(
                    native.modifiers().contains(Modifiers::META),
                    !crate::shortcuts::is_bare(shortcut),
                    "{}",
                    item.label
                );
            }
        }
        // While a field types, the bare keys leave the system menu.
        let typing = build(&MenuState {
            mac: true,
            typing: true,
            ..Default::default()
        });
        assert!(
            items(&typing)
                .iter()
                .filter_map(|item| item.shortcut)
                .all(|shortcut| !crate::shortcuts::is_bare(shortcut))
        );
    }

    /// A menu bar without AppKit: `bare` items and a channel to choose
    /// items on.
    fn bar(ctx: &egui::Context, bare: &[Command]) -> (NativeMenu, Sender<String>) {
        let (send, chosen) = channel();
        let menu = NativeMenu {
            ctx: ctx.clone(),
            bar: None,
            signature: 0,
            items: HashMap::new(),
            bare: bare.iter().map(|command| command.id()).collect(),
            chosen,
        };
        (menu, send)
    }

    #[test]
    fn n_from_the_menu_bar_over_the_log_does_nothing() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let (menu, choose) = bar(&ctx, &[Command::Rename, Command::Xrefs, Command::Comment]);
        let frame = |pointer: egui::Pos2| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(800.0, 600.0),
                )),
                events: vec![egui::Event::PointerMoved(pointer)],
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                crate::theme::widgets::dialog("Log").show(ui.ctx(), |ui| {
                    ui.allocate_space(egui::vec2(300.0, 200.0));
                });
            });
            output.textures_delta.clear();
        };
        for _ in 0..3 {
            frame(egui::pos2(400.0, 150.0));
        }
        for command in [
            Command::Rename,
            Command::Xrefs,
            Command::Comment,
            Command::Open,
        ] {
            choose.send(command.id()).unwrap();
        }
        // Over the Log only the chord item runs.
        assert_eq!(menu.take_commands(), [Command::Open]);
        // Over the panes N runs.
        for _ in 0..2 {
            frame(egui::pos2(700.0, 550.0));
        }
        choose.send(Command::Rename.id()).unwrap();
        assert_eq!(menu.take_commands(), [Command::Rename]);
    }

    #[test]
    fn step_keys_are_function_key_equivalents() {
        let menus = build(&MenuState {
            mac: true,
            function: true,
            ..Default::default()
        });
        for (command, code) in [
            (Command::StepInto, Code::F7),
            (Command::StepOver, Code::F8),
            (Command::Decompile, Code::F5),
        ] {
            let item = items(&menus)
                .into_iter()
                .find(|item| item.command == command)
                .unwrap();
            let native = accelerator(item.shortcut.unwrap()).unwrap();
            assert_eq!(native.key(), code, "{command:?}");
            // No modifier: AppKit matches Fn+F7 to a bare F7 equivalent.
            assert!(native.modifiers().is_empty(), "{command:?}");
        }
    }

    #[test]
    fn the_code_view_toggle_names_tab_in_its_title_and_takes_no_key() {
        let menus = build(&MenuState {
            mac: true,
            function: true,
            ..Default::default()
        });
        let item = items(&menus)
            .into_iter()
            .find(|item| item.command == Command::ToggleCodeView)
            .unwrap();
        assert!(accelerator(item.shortcut.unwrap()).is_none());
        assert_eq!(
            title(item),
            format!(
                "Toggle Disassembly/Pseudocode ({})",
                crate::shortcuts::native(crate::shortcuts::TOGGLE_CODE)
            )
        );
        // Ctrl+Tab keeps its key equivalent.
        let next = egui::KeyboardShortcut::new(egui::Modifiers::CTRL, Key::Tab);
        assert_eq!(accelerator(next).unwrap().key(), Code::Tab);
    }

    #[test]
    fn f7_from_the_menu_bar_while_a_field_types_does_nothing() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let (menu, choose) = bar(
            &ctx,
            &[Command::StepInto, Command::StepOver, Command::Decompile],
        );
        let mut text = String::new();
        for _ in 0..3 {
            let input = egui::RawInput {
                events: vec![egui::Event::PointerMoved(egui::pos2(20.0, 20.0))],
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                ui.text_edit_singleline(&mut text).request_focus();
            });
            output.textures_delta.clear();
        }
        choose.send(Command::StepInto.id()).unwrap();
        choose.send(Command::StepOver.id()).unwrap();
        choose.send(Command::Decompile.id()).unwrap();
        assert!(menu.take_commands().is_empty());
    }

    #[test]
    fn signature_ignores_enabled_state() {
        let a = build(&MenuState {
            mac: true,
            ..Default::default()
        });
        let b = build(&MenuState {
            mac: true,
            document: true,
            function: true,
            back: true,
            ..Default::default()
        });
        assert_eq!(signature(&a), signature(&b));
        let c = build(&MenuState {
            mac: true,
            recent: vec!["/x".into()],
            ..Default::default()
        });
        assert_ne!(signature(&a), signature(&c));
    }
}
