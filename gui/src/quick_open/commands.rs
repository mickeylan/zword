// theme-lint: 0
//! The command palette's catalogue: every menu item, with the label and
//! keys its menu shows, and whether it can run now.

use crate::menu::{self, Command, Entry, Menu};

/// One command as the palette lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct PaletteCommand {
    pub command: Command,
    /// The menu item's label ([`Command::label`]); an item inside a
    /// submenu is prefixed with the submenu ("Tab Color: Red").
    pub label: String,
    /// The menu it lives in ("View").
    pub menu: String,
    /// Its keys as the menus and Keyboard Shortcuts write them
    /// ([`menu::keys_label`]).
    pub keys: Option<String>,
    pub enabled: bool,
    /// `Some` for a check item: on or off.
    pub checked: Option<bool>,
}

impl PaletteCommand {
    /// The text a query is matched against: the label, and for a check
    /// item also "Toggle …" (the Inspector item is how to toggle it).
    pub fn search_texts(&self) -> [Option<String>; 2] {
        let toggle = self
            .checked
            .is_some()
            .then(|| format!("Toggle {}", self.label));
        [Some(self.label.clone()), toggle]
    }
}

/// Every item of `menus`, in menu order, each command once. Tabs are left
/// to the palette's Tabs group, and the system's own items have no command.
pub fn palette_commands(menus: &[Menu], mac: bool) -> Vec<PaletteCommand> {
    fn walk(
        entries: &[Entry],
        menu: &str,
        prefix: Option<&str>,
        mac: bool,
        out: &mut Vec<PaletteCommand>,
    ) {
        for entry in entries {
            match entry {
                Entry::Item(item) => {
                    if matches!(item.command, Command::ActivateTab(_))
                        || out.iter().any(|known| known.command == item.command)
                    {
                        continue;
                    }
                    let label = match prefix {
                        Some(prefix) => format!("{prefix}: {}", item.label),
                        None => item.label.clone(),
                    };
                    out.push(PaletteCommand {
                        command: item.command,
                        label,
                        menu: menu.to_owned(),
                        keys: menu::keys_label(item, mac),
                        enabled: item.enabled,
                        checked: item.checked.filter(|_| prefix.is_none()),
                    });
                }
                Entry::Submenu(title, entries) => {
                    walk(entries, menu, Some(title), mac, out);
                }
                Entry::Separator | Entry::System(_) => {}
            }
        }
    }
    let mut out = Vec::new();
    for menu in menus {
        walk(&menu.entries, &menu.title, None, mac, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::menu::{MenuState, TabEntry};

    #[test]
    fn every_menu_command_is_listed_once_with_its_keys() {
        let state = MenuState {
            mac: true,
            document: true,
            function: true,
            functions_visible: true,
            inspector_visible: true,
            recent: vec!["/tmp/samples/ls".into()],
            tabs: vec![TabEntry {
                id: 7,
                label: "ls".into(),
                active: true,
            }],
            ..Default::default()
        };
        let menus = menu::build(&state);
        let commands = palette_commands(&menus, true);
        let find = |command| {
            commands
                .iter()
                .find(|entry| entry.command == command)
                .unwrap_or_else(|| panic!("{command:?} listed"))
        };
        // Every simple command of the menus is there.
        for item in menu::items(&menus) {
            if !matches!(item.command, Command::ActivateTab(_)) {
                find(item.command);
            }
        }
        let inspector = find(Command::ToggleInspector);
        assert_eq!(inspector.label, Command::ToggleInspector.label());
        assert_eq!(inspector.menu, "View");
        assert_eq!(inspector.keys.as_deref(), Some("⇧⌘I"));
        assert_eq!(inspector.checked, Some(true));
        assert_eq!(
            inspector.search_texts()[1].as_deref(),
            Some("Toggle Inspector")
        );
        // An item with a second key lists both, as Keyboard Shortcuts does.
        assert_eq!(find(Command::GoToAddress).keys.as_deref(), Some("⌘G or G"));
        // Submenu items name their submenu.
        assert_eq!(
            find(Command::OpenRecent(0)).label,
            "Open Recent: ls — samples"
        );
        // Each command once; tabs are the Tabs group's.
        let mut seen = std::collections::HashSet::new();
        assert!(commands.iter().all(|entry| seen.insert(entry.command)));
        assert!(
            !commands
                .iter()
                .any(|entry| matches!(entry.command, Command::ActivateTab(_)))
        );
    }
}
