// theme-lint: 0
//! Agent sessions: discovery, the Agents sidebar, per-tab agent counts,
//! and agent navigation to files that open in tabs following a session.

use std::hash::{Hash, Hasher};
use std::sync::Arc;

use super::*;
use crate::theme::{tokens, widgets};

/// The Agents sidebar's list, kept between frames in egui memory (the
/// sidebar is drawn every frame; the list changes only with discovery or
/// the tabs).
#[derive(Clone, Default)]
struct AgentList {
    /// Arranged for the sidebar ([`agents_panel::arrange`]).
    sessions: Arc<Vec<AgentSession>>,
    /// When it was built: ages in it are as of then.
    built_at: Option<Instant>,
    /// [`ZwordApp::tabs_key`] when it was built.
    tabs_key: u64,
    /// Set where the agent counts go stale (sessions or a tab's binary
    /// IDs changed).
    stale: bool,
    /// How many times it was built (tests).
    builds: u64,
}

fn agent_list_id() -> egui::Id {
    egui::Id::unique("zword.agents_sidebar.list")
}

impl ZwordApp {
    /// Sessions with at least one agent that have `binary` open.
    pub(super) fn agents_on(&self, tab: &Tab) -> usize {
        self.sessions
            .iter()
            .filter(|entry| entry.open_binaries.iter().any(|id| tab.is_binary(id)))
            .map(|entry| {
                entry
                    .clients
                    .iter()
                    .filter(|client| client.role == SessionRole::Agent)
                    .count()
            })
            .sum()
    }

    /// Count agents per tab again if the session list or a tab's binary
    /// IDs changed since the last count (else the counts stand).
    pub(super) fn refresh_agent_counts(&mut self) {
        let mut stale = std::mem::take(&mut self.agent_counts_stale);
        for tab in &mut self.tabs {
            stale |= tab.identity_changed();
        }
        if !stale {
            return;
        }
        self.invalidate_agent_list();
        let counts: Vec<usize> = self.tabs.iter().map(|tab| self.agents_on(tab)).collect();
        for (tab, count) in self.tabs.iter_mut().zip(counts) {
            tab.agents_here = count;
        }
    }

    /// The tab whose own server publishes `session_id`.
    pub(super) fn own_tab(&self, session_id: &str) -> Option<&Tab> {
        self.tabs
            .iter()
            .find(|tab| !tab.session.attached && tab.session.id.as_deref() == Some(session_id))
    }

    /// Whether an agent is connected to the server this tab started (so
    /// releasing the tab would cut the agent off).
    pub(super) fn agents_in_own_session(&self, tab: &Tab) -> bool {
        !tab.session.attached
            && tab.session.id.as_ref().is_some_and(|id| {
                self.sessions.iter().any(|entry| {
                    &entry.session_id == id
                        && entry
                            .clients
                            .iter()
                            .any(|client| client.role == SessionRole::Agent)
                })
            })
    }

    /// The Agents sidebar rebuilds its list on its next frame.
    pub(super) fn invalidate_agent_list(&self) {
        self.ctx.data_mut(|data| {
            data.get_temp_mut_or_default::<AgentList>(agent_list_id())
                .stale = true;
        });
    }

    /// What the list reads from the tabs besides their binary IDs (those
    /// invalidate through [`Self::refresh_agent_counts`]): their order and
    /// number (open, close, move), session, file and shown name.
    pub(super) fn tabs_key(&self) -> u64 {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.tabs.len().hash(&mut hasher);
        for tab in &self.tabs {
            tab.session.attached.hash(&mut hasher);
            tab.session.id.hash(&mut hasher);
            tab.path().hash(&mut hasher);
            tab.state
                .binary
                .as_ref()
                .and_then(|binary| binary.shown_name.as_ref())
                .hash(&mut hasher);
        }
        hasher.finish()
    }

    /// The sidebar's sessions, arranged, and how many seconds ago they
    /// were listed. Rebuilt only when invalidated: discovery or a tab's
    /// identity changed ([`Self::invalidate_agent_list`]), or a tab was
    /// opened, closed or moved.
    pub(super) fn listed_agent_sessions(&self) -> (Arc<Vec<AgentSession>>, u64) {
        let key = self.tabs_key();
        let cached = self.ctx.data_mut(|data| {
            let list = data.get_temp_mut_or_default::<AgentList>(agent_list_id());
            (list.built_at.is_some() && !list.stale && list.tabs_key == key)
                .then(|| (list.sessions.clone(), list.built_at))
        });
        if let Some((sessions, Some(built_at))) = cached {
            return (sessions, built_at.elapsed().as_secs());
        }
        let mut sessions = self.agent_sessions();
        agents_panel::arrange(&mut sessions);
        let sessions = Arc::new(sessions);
        self.ctx.data_mut(|data| {
            let list = data.get_temp_mut_or_default::<AgentList>(agent_list_id());
            list.sessions = sessions.clone();
            list.built_at = Some(Instant::now());
            list.tabs_key = key;
            list.stale = false;
            list.builds += 1;
        });
        (sessions, 0)
    }

    #[cfg(test)]
    fn agent_list_builds(&self) -> u64 {
        self.ctx.data_mut(|data| {
            data.get_temp_mut_or_default::<AgentList>(agent_list_id())
                .builds
        })
    }

    /// The file name of `binary` through the tab that shows it under
    /// another ID: a slice is named after its container's file.
    fn alias_name(&self, binary: &str) -> Option<String> {
        self.tabs
            .iter()
            .filter(|tab| tab.is_binary(binary))
            .find_map(|tab| {
                tab.session_binaries()
                    .filter(|id| *id != binary)
                    .find_map(|id| self.file_name_for(id))
                    .or_else(|| {
                        tab.state
                            .binary
                            .as_ref()
                            .and_then(|binary| binary.shown_name.clone())
                    })
            })
    }

    /// Every session, in discovery order (see [`Self::listed_agent_sessions`]
    /// for the sidebar's arranged, cached list).
    pub(super) fn agent_sessions(&self) -> Vec<AgentSession> {
        let now = Instant::now();
        let unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        self.sessions
            .iter()
            .map(|entry| {
                // A container and its slice are one file: an attached tab
                // knows both IDs, and a file tab may know only one.
                let same_file = |binary: &str, other: &str| {
                    binary == other
                        || self.tabs.iter().any(|tab| {
                            tab.session.attached
                                && tab.session_binaries().any(|id| id == binary)
                                && tab.session_binaries().any(|id| id == other)
                        })
                };
                let tab_for = |binary: &String| {
                    self.tabs
                        .iter()
                        .position(|tab| {
                            !tab.session.attached
                                && entry
                                    .open_binaries
                                    .iter()
                                    .filter(|other| same_file(binary, other))
                                    .any(|other| tab.is_binary(other))
                        })
                        .or_else(|| self.tabs.iter().position(|tab| tab.is_binary(binary)))
                        .map(|index| (index, self.tab_label(index)))
                };
                let own_tab = self.tabs.iter().position(|tab| {
                    !tab.session.attached && tab.session.id.as_deref() == Some(&entry.session_id)
                });
                let own = own_tab.map(|index| self.tabs[index].label());
                let attached_tab = self.tabs.iter().position(|tab| {
                    tab.session.attached && tab.session.id.as_ref() == Some(&entry.session_id)
                });
                AgentSession {
                    id: entry.session_id.clone(),
                    pid: entry.pid,
                    clients: entry
                        .clients
                        .iter()
                        .map(|client| (client.name.clone(), client.role.label()))
                        .collect(),
                    agents: entry
                        .clients
                        .iter()
                        .filter(|client| client.role == SessionRole::Agent)
                        .count(),
                    binaries: {
                        // One line per tab: a container and its slice
                        // both name the same tab. A slice no file tab
                        // knows is named through the tab it opened in.
                        let mut seen = Vec::new();
                        let mut names = Vec::new();
                        entry
                            .open_binaries
                            .iter()
                            .map(|binary| SessionFile {
                                id: binary.clone(),
                                tab: tab_for(binary),
                                name: self
                                    .file_name_for(binary)
                                    .or_else(|| self.alias_name(binary)),
                            })
                            .filter(|file| match (&file.tab, &file.name) {
                                (Some((index, _)), _) if seen.contains(index) => false,
                                (Some((index, _)), _) => {
                                    seen.push(*index);
                                    true
                                }
                                (None, Some(name)) if names.contains(name) => false,
                                (None, Some(name)) => {
                                    names.push(name.clone());
                                    true
                                }
                                (None, None) => true,
                            })
                            .collect()
                    },
                    idle_secs: self
                        .session_changes
                        .get(&entry.session_id)
                        .and_then(|(_, at)| *at)
                        .map(|at| now.saturating_duration_since(at).as_secs()),
                    started_secs_ago: (entry.started_unix_ms > 0
                        && unix_ms >= entry.started_unix_ms)
                        .then(|| (unix_ms - entry.started_unix_ms) / 1000),
                    own,
                    own_tab,
                    attached_tab,
                }
            })
            .collect()
    }

    #[cfg(test)]
    pub(super) fn discovery_events_for_test(&mut self, entries: Vec<SessionEntry>) {
        let (sender, receiver) = std::sync::mpsc::channel();
        sender.send(Event::SessionList(Ok(entries))).unwrap();
        let previous = std::mem::replace(&mut self.discovery_events, receiver);
        self.poll_discovery();
        self.discovery_events = previous;
    }

    /// The Agents sidebar on the right (Window > Agents).
    pub(super) fn agents_sidebar(&mut self, ui: &mut Ui) {
        if !self.layout.agents {
            return;
        }
        let (sessions, aged) = self.listed_agent_sessions();
        let refreshed = self.discovered_at.map(|at| at.elapsed().as_secs());
        let mut actions = Vec::new();
        egui::Panel::right("agents_sidebar")
            .resizable(true)
            .default_size(300.0)
            .min_size(220.0)
            .max_size(560.0)
            .show(ui, |ui| {
                actions = agents_panel::show(
                    ui,
                    &sessions,
                    self.discovery_error.as_deref(),
                    refreshed,
                    aged,
                );
            });
        for action in actions {
            match action {
                AgentsAction::Activate(index) => self.activate(index),
                AgentsAction::Attach(id) => self.attach(id),
                AgentsAction::Open { session, binary } => self.open_session_binary(session, binary),
                AgentsAction::Detach(index) => self.close(index),
                AgentsAction::Refresh => {
                    self.discovered_at = Some(Instant::now());
                    self.discovery.discover_sessions();
                }
            }
        }
    }

    pub(super) fn notice(&mut self, ctx: &egui::Context) {
        let Some(notice) = &self.notice else {
            return;
        };
        if notice.at.elapsed() > Duration::from_secs(NOTICE_SECS) {
            self.notice = None;
            return;
        }
        let target = self.tab_for_navigation(&notice.binary);
        let mut show = false;
        let mut dismiss = false;
        egui::Area::new(egui::Id::unique("agent_notice"))
            .anchor(
                egui::Align2::RIGHT_BOTTOM,
                egui::vec2(-tokens::S5, -(tokens::STATUS_H + tokens::S5)),
            )
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.set_max_width(NOTICE_WIDTH);
                    ui.label(crate::theme::text::ui(&notice.text));
                    ui.horizontal(|ui| {
                        if target.is_some() && ui.add(widgets::action("Show")).clicked() {
                            show = true;
                        }
                        if ui.add(widgets::action("Dismiss")).clicked() {
                            dismiss = true;
                        }
                    });
                });
            });
        if show && let Some(index) = target {
            self.activate(index);
        }
        if show || dismiss {
            self.notice = None;
        }
        ctx.request_repaint_after(Duration::from_secs(1));
    }

    /// The tab that takes an agent's navigation to `binary`: one that shows
    /// it, or a session tab still opening it.
    pub(super) fn tab_for_navigation(&self, binary: &str) -> Option<usize> {
        self.tabs
            .iter()
            .position(|tab| tab.shows_binary(binary))
            .or_else(|| {
                self.tabs.iter().position(|tab| {
                    tab.session.attached && tab.session_binaries().any(|id| id == binary)
                })
            })
    }

    /// Agent navigation to an artifact the asking tab does not show.
    pub(super) fn route_agent_navigation(&mut self) {
        // Tabs may be added after `index` while this runs.
        let mut index = 0;
        while index < self.tabs.len() {
            let Some((session, navigation)) = self.tabs[index].take_outbound() else {
                index += 1;
                continue;
            };
            let binary = navigation.binary_id.clone();
            if let Some(target) = self.tab_for_navigation(&binary) {
                self.tabs[target].navigate_to(navigation);
                let label = self.tab_label(target);
                self.tabs[index]
                    .state
                    .activity
                    .log(format!("Agent navigation shown in tab {label}"));
                continue;
            }
            let at = self.open_session_tab(index, session, navigation);
            self.tabs[index].state.activity.log(format!(
                "Agent opened artifact {} in a new tab",
                &binary[..8]
            ));
            if self.settings.follow_agents {
                self.activate(at);
            } else {
                let source = self.tab_label(index);
                let name = self
                    .file_name_for(&binary)
                    .unwrap_or_else(|| binary[..8].to_owned());
                self.notice = Some(Notice {
                    text: format!(
                        "An agent in {source}'s session opened another file ({name}) in a new tab."
                    ),
                    binary,
                    at: Instant::now(),
                });
            }
        }
    }

    /// A new tab that follows `session` and shows `navigation`, after the
    /// tab at `next_to`. Returns its index; the active tab stays.
    pub(super) fn open_session_tab(
        &mut self,
        next_to: usize,
        session: String,
        navigation: Navigation,
    ) -> usize {
        let mut tab = Tab::new(&self.ctx, LaunchOptions::default());
        tab.attach_for(session, navigation);
        let at = self.index_after(next_to);
        self.tabs.insert(at, tab);
        if self.active >= at && self.tabs.len() > 1 {
            self.active += 1;
        }
        at
    }

    /// Show a session's binary from the Agents sidebar: in the tab that
    /// has it, else in a new tab that follows the session.
    pub(super) fn open_session_binary(&mut self, session: String, binary: String) {
        let Some(navigation) = Navigation::parse(serde_json::json!({ "binary_id": binary })) else {
            return;
        };
        if let Some(target) = self.tab_for_navigation(&binary) {
            self.tabs[target].navigate_to(navigation);
            self.activate(target);
            return;
        }
        if !valid_session_id(&session) {
            return;
        }
        let next_to = self.active.min(self.tabs.len().saturating_sub(1));
        let at = self.open_session_tab(next_to, session, navigation);
        self.activate(at);
    }

    pub(super) fn poll_discovery(&mut self) {
        while let Ok(event) = self.discovery_events.try_recv() {
            if let Event::SessionList(result) = event {
                self.discovered_at = Some(Instant::now());
                match result {
                    Ok(entries) => {
                        let now = Instant::now();
                        let mut changes = HashMap::new();
                        for entry in &entries {
                            let signature = session_signature(entry);
                            let changed = match self.session_changes.get(&entry.session_id) {
                                Some((old, at)) if *old == signature => *at,
                                Some(_) => Some(now),
                                // First sight: no change seen yet.
                                None => None,
                            };
                            changes.insert(entry.session_id.clone(), (signature, changed));
                        }
                        // Agent counts change only with the clients or
                        // files of a session, or with the sessions.
                        let same = changes.len() == self.session_changes.len()
                            && changes.iter().all(|(id, (signature, _))| {
                                self.session_changes
                                    .get(id)
                                    .is_some_and(|(old, _)| old == signature)
                            });
                        self.agent_counts_stale |= !same || !self.sessions_listed;
                        self.session_changes = changes;
                        self.sessions = entries;
                        self.sessions_listed = true;
                        self.discovery_error = None;
                    }
                    Err(error) => self.discovery_error = Some(error),
                }
            }
        }
    }
}

/// The agent notice's width: room for two lines of a file name.
const NOTICE_WIDTH: f32 = 360.0;

/// What the Agents sidebar compares to notice a session changing.
fn session_signature(entry: &SessionEntry) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for client in &entry.clients {
        client.client_id.hash(&mut hasher);
        client.role.label().hash(&mut hasher);
    }
    entry.open_binaries.hash(&mut hasher);
    hasher.finish()
}

pub(crate) fn session_label(entry: &SessionEntry) -> String {
    let name = entry
        .clients
        .iter()
        .find(|client| !client.name.is_empty())
        .map(|client| client.name.as_str())
        .unwrap_or("Zword");
    format!("{} · {}", name, &entry.session_id[..8])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::session::SessionClient;

    fn app() -> ZwordApp {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        ZwordApp::with_context(
            &ctx,
            Settings::default(),
            LaunchOptions {
                // No server: opening a file fails before anything starts.
                server: Some(PathBuf::from("/nonexistent/zword-mcp")),
                ..Default::default()
            },
        )
    }

    /// A tab that looks loaded, without a server.
    fn loaded(app: &ZwordApp, path: &str, id: char) -> Tab {
        let mut tab = Tab::new(&app.ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from(path), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some(id.to_string().repeat(64));
        binary.source_digest = Some([id as u8; 32]);
        tab
    }

    fn client(name: &str, id: u64, role: SessionRole) -> SessionClient {
        SessionClient {
            client_id: id,
            name: name.into(),
            role,
        }
    }

    /// Three file tabs, each with its own idle engine, and one agent
    /// session with two connections from the same agent.
    fn busy_window() -> (ZwordApp, Vec<SessionEntry>) {
        let mut app = app();
        app.layout.agents = true;
        let mut entries = Vec::new();
        for (index, (path, id)) in [("/bin/ls", 'a'), ("/bin/cat", 'b'), ("/bin/zip", 'c')]
            .into_iter()
            .enumerate()
        {
            let mut tab = loaded(&app, path, id);
            let session = format!("{index}").repeat(24);
            tab.session.id = Some(session.clone());
            app.tabs.push(tab);
            entries.push(SessionEntry::for_test(
                &session,
                vec![client("zword-gui", 9, SessionRole::Gui)],
                vec![id.to_string().repeat(64)],
            ));
        }
        entries.push(SessionEntry::for_test(
            &"e".repeat(24),
            vec![
                client("alpine-edit", 1, SessionRole::Agent),
                client("alpine-edit", 2, SessionRole::Agent),
                client("zword-gui", 3, SessionRole::Gui),
            ],
            vec!["b".repeat(64)],
        ));
        app.discovery_events_for_test(entries.clone());
        (app, entries)
    }

    fn frames(app: &mut ZwordApp, count: usize) {
        let ctx = app.ctx.clone();
        for _ in 0..count {
            let mut out = ctx.run_ui(Default::default(), |ui| {
                app.poll_discovery();
                app.refresh_agent_counts();
                app.agents_sidebar(ui);
                app.refresh_agent_counts();
            });
            out.textures_delta.clear();
        }
    }

    #[test]
    fn the_agent_list_is_rebuilt_only_when_invalidated() {
        let (mut app, entries) = busy_window();
        frames(&mut app, 100);
        assert_eq!(app.agent_list_builds(), 1, "100 idle frames");
        // The same list again: nothing changed.
        app.discovery_events_for_test(entries.clone());
        frames(&mut app, 10);
        assert_eq!(app.agent_list_builds(), 1);
        // A session's files change.
        let mut changed = entries.clone();
        changed[3].open_binaries.push("c".repeat(64));
        app.discovery_events_for_test(changed);
        frames(&mut app, 10);
        assert_eq!(app.agent_list_builds(), 2);
        // A tab opens, moves and closes.
        let tab = loaded(&app, "/bin/dd", 'd');
        app.tabs.push(tab);
        frames(&mut app, 10);
        assert_eq!(app.agent_list_builds(), 3);
        app.tabs.swap(0, 3);
        frames(&mut app, 10);
        assert_eq!(app.agent_list_builds(), 4);
        app.tabs.remove(0);
        frames(&mut app, 10);
        assert_eq!(app.agent_list_builds(), 5);
        // A tab's binary changes (its identity).
        app.tabs[0].state.binary.as_mut().unwrap().binary_id = Some("f".repeat(64));
        frames(&mut app, 10);
        assert_eq!(app.agent_list_builds(), 6);
        // A tab's engine publishes its session.
        app.tabs[1].session.id = Some("7".repeat(24));
        frames(&mut app, 10);
        assert_eq!(app.agent_list_builds(), 7);
    }

    #[test]
    fn agents_come_first_and_own_idle_engines_last() {
        let (app, _) = busy_window();
        let (listed, aged) = app.listed_agent_sessions();
        assert_eq!(aged, 0);
        assert_eq!(listed[0].id, "e".repeat(24));
        assert_eq!(agents_panel::client_line(&listed[0]), "alpine-edit ×2");
        assert_eq!(listed[0].binaries[0].tab, Some((1, "cat".into())));
        let own: Vec<_> = listed[1..]
            .iter()
            .map(|session| (session.own.as_deref(), session.own_tab))
            .collect();
        assert_eq!(
            own,
            [
                (Some("cat"), Some(1)),
                (Some("ls"), Some(0)),
                (Some("zip"), Some(2))
            ]
        );
        assert!(
            listed[1..]
                .iter()
                .all(|session| session.group() == agents_panel::Group::OwnIdle)
        );
        // The discovery order is kept for callers that index it.
        assert_eq!(app.agent_sessions()[0].id, "0".repeat(24));
    }

    /// A session that lists only a fat Mach-O's slice: the tab that opened
    /// it knows the container, whose file this window knows.
    #[test]
    fn a_slice_is_named_through_the_tab_that_opened_it() {
        let mut app = app();
        app.tabs.push(loaded(&app, "/bin/ls", 'a'));
        let mut session = loaded(&app, "Artifact dddddddd", 'd');
        session.session.attached = true;
        session.session.id = Some("4".repeat(24));
        session.session.aliases.push("a".repeat(64));
        app.tabs.push(session);
        app.discovery_events_for_test(vec![SessionEntry::for_test(
            &"4".repeat(24),
            vec![client("alpine", 1, SessionRole::Agent)],
            vec!["d".repeat(64)],
        )]);
        let listed = app.agent_sessions();
        assert_eq!(listed[0].binaries.len(), 1);
        assert_eq!(listed[0].binaries[0].name.as_deref(), Some("ls"));
        assert_eq!(listed[0].attached_tab, Some(1));
    }
}
