// theme-lint: 0
//! The tab's link to a local session: agent notifications, navigation
//! from agents, the focus this tab publishes and name refreshes.

use std::collections::BTreeSet;
use std::time::Instant;

use super::*;
use crate::theme::text;
use crate::worker::sync::{self, Debounce, Pending, Poll, SavedNames};

#[derive(Default)]
pub(crate) struct SessionUi {
    pub id: Option<String>,
    pub attached: bool,
    pub(super) navigation: Option<Navigation>,
    pub(super) pending_store: Option<String>,
    pub(super) note: Option<(Option<u64>, String)>,
    pub(super) lines: Option<Lines>,
    pub(super) awaiting_lines: bool,
    pub(super) annotation_revision: Option<u64>,
    pub(super) annotation_refresh: bool,
    /// The user saved an edit of the open function: read its pseudocode
    /// again for current names, with no quiet period.
    pub(super) names_refresh: bool,
    /// Saved names read after agent edits (see [`crate::worker::sync`]).
    pub(super) names: NameSync,
    /// Pseudocode reads for current names: one in flight, coalesced.
    pub(super) refresh: Refresh,
    pub(super) annotation_before: Option<AnnotationSnapshot>,
    pub(super) annotation_revert: Option<AnnotationRevert>,
    pub(super) analysis_label: Option<String>,
    pub(super) focus: FocusPublisher,
    /// An agent asked to show a binary this tab does not have open.
    pub(crate) outbound: Option<Navigation>,
    /// This tab was opened for an agent's navigation: show its artifact
    /// here (in place of the session's current one) rather than sending
    /// it to yet another tab.
    pub(super) adopting: bool,
    /// IDs that opened as this tab's binary under another ID (a fat
    /// Mach-O's container opens as one of its slices).
    pub(crate) aliases: Vec<String>,
}

/// Notifications not yet answered by a names read.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Batch {
    /// Lowest revision notified: entries at or above it changed.
    since: u64,
    /// An agent (not a GUI) made one of the edits.
    agent: bool,
    /// The entries the notifications named; `None` once one named none
    /// (then every saved name is read).
    addresses: Option<BTreeSet<u64>>,
}

impl Batch {
    fn join(batch: &mut Option<Batch>, revision: u64, agent: bool, address: Option<u64>) {
        match batch {
            Some(batch) => {
                batch.since = batch.since.min(revision);
                batch.agent |= agent;
                match (&mut batch.addresses, address) {
                    (Some(addresses), Some(address)) => {
                        addresses.insert(address);
                    }
                    (addresses, _) => *addresses = None,
                }
            }
            None => {
                *batch = Some(Batch {
                    since: revision,
                    agent,
                    addresses: address.map(|address| BTreeSet::from([address])),
                })
            }
        }
    }
}

pub(crate) struct NameSync {
    debounce: Debounce,
    /// Waiting for the next read.
    batch: Option<Batch>,
    /// The read in flight and the notifications it answers.
    flight: Option<(Pending<Result<SavedNames, String>>, Batch)>,
}

impl Default for NameSync {
    fn default() -> Self {
        Self {
            debounce: Debounce::names(),
            batch: None,
            flight: None,
        }
    }
}

pub(crate) struct Refresh {
    debounce: Debounce,
    /// The function view the waiting read is for.
    selection: Option<u64>,
    flight: Option<Pending<()>>,
}

impl Default for Refresh {
    fn default() -> Self {
        Self {
            debounce: Debounce::refresh(),
            selection: None,
            flight: None,
        }
    }
}

impl Refresh {
    /// Ask for a read of the view `selection` after the quiet period.
    fn request(&mut self, selection: u64, now: Instant) {
        if self.selection.is_some_and(|waiting| waiting != selection) {
            self.debounce.cancel();
        }
        self.selection = Some(selection);
        self.debounce.request(now);
    }
}

pub(super) struct AnnotationSnapshot {
    pub(super) selection: u64,
    pub(super) rename: Option<String>,
    pub(super) comment: Option<String>,
}

pub(super) struct AnnotationRevert {
    pub(super) selection: u64,
    pub(super) revision: u64,
    pub(super) rename: Option<String>,
    pub(super) comment: Option<String>,
}

impl Tab {
    pub(super) fn poll_session(&mut self, ctx: &egui::Context, active: bool) {
        let Some(client) = self.worker.client() else {
            return;
        };
        if self.session.attached && self.session.id.is_some() && !client.is_alive() {
            self.session.id = None;
            let message = "The local session has disconnected.".to_owned();
            self.state.server = crate::model::ServerState::Failed {
                message: message.clone(),
            };
            self.state.activity.error(message);
        }
        for event in client.take_notifications() {
            let params = event.params;
            match event.method.as_str() {
                "notifications/zword/navigate" => {
                    if let Some(destination) = Navigation::parse(params) {
                        self.session.navigation = Some(destination);
                    }
                }
                "notifications/zword/annotation_changed" => {
                    let here = params["binary_id"]
                        .as_str()
                        .is_some_and(|id| self.shows_binary(id));
                    let agent = params["role"] == "agent";
                    if here && let Some(revision) = params["revision"].as_u64() {
                        self.details.annotation.refresh_after(revision);
                        // Read the saved names once the burst is over;
                        // the pseudocode only if they touch it.
                        Batch::join(
                            &mut self.session.names.batch,
                            revision,
                            agent,
                            sync::edited_address(&params),
                        );
                        self.session.names.debounce.request(Instant::now());
                    }
                    if here
                        && agent
                        && let Some(revision) = params["revision"].as_u64()
                        && self
                            .session
                            .annotation_revision
                            .is_none_or(|current| revision > current)
                    {
                        self.session.annotation_revision = Some(revision);
                        self.agent_edit_at = Some(Instant::now());
                        if !active {
                            self.agent_unread += 1;
                        }
                        ctx.request_repaint();
                        self.bookmarks.invalidate();
                    }
                }
                "notifications/zword/analysis_progress"
                    if params["binary_id"]
                        .as_str()
                        .is_some_and(|id| self.shows_binary(id))
                        && params["kind"] == "sweep" =>
                {
                    self.session.analysis_label = session_view::progress_label(&params);
                    if matches!(params["status"].as_str(), Some("finished" | "failed"))
                        && self.analysis.is_none()
                        && let Some(sweep) = params["sweep_id"].as_str()
                        && !self.analysis_progress.as_ref().is_some_and(|p| {
                            p.sweep_id == sweep && matches!(&p.outcome, Outcome::Finished(reason) if reason == "finished")
                        })
                    {
                        self.lifecycle.stored.finished(sweep);
                    }
                }
                _ => {}
            }
        }
        self.sync_names();
        if self.session.annotation_refresh
            && !self.details.annotation.open
            && !self.details.annotation.loading
            && !self.details.annotation.saving
            && let Some(view) = &self.state.view
        {
            self.session.annotation_before = self
                .details
                .annotation
                .current
                .as_ref()
                .map(|current| (current.rename.clone(), current.comment.clone()))
                .or_else(|| {
                    view.decompilation.as_ref().map(|decompilation| {
                        (
                            decompilation.annotated_name.clone(),
                            decompilation.annotated_comment.clone(),
                        )
                    })
                })
                .map(|(rename, comment)| AnnotationSnapshot {
                    selection: view.selection,
                    rename,
                    comment,
                });
            self.session.annotation_refresh = false;
            self.load_annotation();
        }
        self.navigate_from_session();
        self.select_session_lines();
        if active && self.session.id.is_some() {
            let focus = self.session_focus();
            self.session.focus.publish(client, focus, ctx);
        }
        // Wake for a read that is due later (a read in flight wakes the UI
        // when it ends).
        let now = Instant::now();
        let wait = [
            self.session.names.debounce.wait(now),
            self.session.refresh.debounce.wait(now),
        ]
        .into_iter()
        .flatten()
        .min();
        if let Some(wait) = wait {
            ctx.request_repaint_after(wait);
        }
    }

    /// Start a due names read, and apply the one that finished.
    fn sync_names(&mut self) {
        let now = Instant::now();
        if let Some((pending, _)) = &self.session.names.flight
            && let Poll::Done(answer) = pending.poll()
        {
            let (_, batch) = self.session.names.flight.take().expect("in flight");
            self.session.names.debounce.finish();
            match answer {
                Some(Ok(saved)) => self.apply_saved_names(saved, batch, now),
                Some(Err(message)) => {
                    self.state
                        .activity
                        .log(format!("Agent renames were not read ({message})"));
                }
                None => {}
            }
        }
        if !self.session.names.debounce.start(now) {
            return;
        }
        let (Some(binary_id), Some(batch)) = (
            self.binary_id().map(str::to_owned),
            self.session.names.batch.take(),
        ) else {
            self.session.names.debounce.finish();
            return;
        };
        let open = self.state.view.as_ref().map(function_entry);
        let pending = self
            .worker
            .read_saved_names(binary_id, batch.addresses.clone(), open);
        self.session.names.flight = Some((pending, batch));
    }

    /// Apply a names read: rename the changed functions in the list, then
    /// read the open pseudocode again only when it shows one of them, and
    /// its annotations only when the edit was to the open function.
    pub(super) fn apply_saved_names(&mut self, saved: SavedNames, batch: Batch, now: Instant) {
        if self.binary_id() != Some(saved.binary_id.as_str()) {
            return;
        }
        let Some(binary) = self.state.binary.as_ref() else {
            return;
        };
        let changes = sync::name_changes(binary, &saved);
        let view = self.state.view.as_ref();
        let entry = view.map(function_entry);
        let references = view.map(sync::References::of);
        let renamed_here = changes.iter().any(|change| {
            Some(change.address) == entry
                || references
                    .as_ref()
                    .is_some_and(|refs| refs.mentions(change.address, &change.before))
        });
        let own_entries = saved
            .open_revision
            .is_some_and(|revision| revision >= batch.since)
            || changes.iter().any(|change| Some(change.address) == entry);
        let renamed = changes
            .iter()
            .filter(|change| change.name.is_some())
            .count();
        for change in changes {
            self.state
                .update_function_annotation_by(change.address, change.name, change.by);
        }
        if renamed > 0 && batch.agent {
            self.state.activity.log(format!(
                "Agent renamed {}",
                text::counted(renamed, "function", "functions")
            ));
        }
        if let Some(view) = self.state.view.as_ref()
            && (renamed_here || own_entries)
        {
            let selection = view.selection;
            self.session.refresh.request(selection, now);
        }
        if own_entries && batch.agent {
            // The editor and "Restore previous" follow the open function.
            self.session.annotation_refresh = true;
        }
        if saved.covered == sync::Covered::Torn {
            // Edits landed while the names were read: read them again.
            let mut again = self.session.names.batch.take();
            Batch::join(&mut again, batch.since, batch.agent, None);
            self.session.names.batch = again;
            self.session.names.debounce.request(now);
        }
    }

    pub(super) fn navigate_from_session(&mut self) {
        let Some(destination) = self.session.navigation.take() else {
            return;
        };
        let loaded = self
            .state
            .binary
            .as_ref()
            .is_some_and(|current| !current.loading && current.error.is_none());
        if loaded
            && self.binary_id().is_some()
            && self.session.pending_store.as_deref() == Some(destination.binary_id.as_str())
            && !self.shows_binary(&destination.binary_id)
        {
            // It opened under another ID (a container as its slice).
            self.session.aliases.push(destination.binary_id.clone());
        }
        if !self.shows_binary(&destination.binary_id) {
            if self.binary_id().is_some()
                && !self.session.adopting
                && self.session.pending_store.as_deref() != Some(destination.binary_id.as_str())
            {
                self.session.outbound = Some(destination);
                return;
            }
            if self
                .state
                .binary
                .as_ref()
                .is_some_and(|current| current.loading)
            {
                self.session.navigation = Some(destination);
                return;
            }
            if self.session.pending_store.as_deref() == Some(destination.binary_id.as_str()) {
                self.session.pending_store = None;
                self.state
                    .activity
                    .error("The session artifact could not be opened.");
                return;
            }
            // Established tabs route other binaries to their own tab above.
            // An adopting tab can still be editing the session's initial
            // artifact. Keep the request until the user finishes the edit.
            if self.has_unsaved_edits() || self.has_pending_writes() {
                self.session.navigation = Some(destination);
                return;
            }
            if let Some(generation) = self.worker.browse(destination.binary_id.clone()) {
                let label = session_view::artifact_label(&destination.binary_id, None);
                self.reset_open_view();
                let server = self.state.server.clone();
                self.state.begin_open(label.into(), generation);
                self.state.server = server;
                self.session.note = None;
                self.session.analysis_label = None;
                self.session.lines = None;
                self.session.annotation_revision = None;
                self.session.names = NameSync::default();
                self.session.refresh = Refresh::default();
                self.session.aliases.clear();
                self.session.pending_store = Some(destination.binary_id.clone());
                self.session.navigation = Some(destination);
            }
            return;
        }
        self.session.pending_store = None;
        self.session.adopting = false;
        let address = destination
            .address
            .as_deref()
            .and_then(|address| parse_hex_address(address).ok());
        if address.is_some()
            && self
                .state
                .binary
                .as_ref()
                .is_some_and(|current| current.loading)
        {
            self.session.navigation = Some(destination);
            return;
        }
        if let Some(address) = address {
            let entry = self.containing_function(address);
            self.jump_to(
                address,
                entry.or_else(|| destination.lines.map(|_| address)),
            );
        }
        if let Some(panel) = destination.view.and_then(session_view::View::panel) {
            self.details.panel = panel;
        }
        if destination.view == Some(session_view::View::Details) {
            self.show_details = true;
        }
        self.session.lines = destination.lines;
        self.session.awaiting_lines = destination.lines.is_some();
        self.session.note = destination
            .note
            .map(|note| (self.state.selected_function, note));
    }

    pub(super) fn select_session_lines(&mut self) {
        if !self.session.awaiting_lines {
            return;
        }
        let Some(view) = &mut self.state.view else {
            self.session.awaiting_lines = false;
            self.session.lines = None;
            return;
        };
        let Some(lines) = self.session.lines else {
            self.session.awaiting_lines = false;
            return;
        };
        if view.pseudocode_loading && view.lines().len() < lines.end {
            return;
        }
        self.session.awaiting_lines = false;
        if lines.start < view.lines().len() {
            view.select_line(lines.start);
            view.scroll_pseudo_to = Some(lines.start);
            self.session.lines = Some(Lines {
                end: lines.end.min(view.lines().len()),
                ..lines
            });
            self.pending_instruction = None;
        } else {
            self.session.lines = None;
            self.state
                .activity
                .error("The requested pseudocode lines are unavailable.");
        }
    }

    pub(super) fn session_focus(&self) -> Option<Focus> {
        let binary_id = self.binary_id()?.to_owned();
        let lines = self.state.view.as_ref().and_then(|view| {
            let start = view.selected_line?;
            Some(
                self.session
                    .lines
                    .filter(|range| range.start == start)
                    .unwrap_or(Lines {
                        start,
                        end: start + 1,
                    }),
            )
        });
        let bytes = (self.details.panel == DetailPanel::Hex)
            .then(|| self.active_bytes())
            .flatten()
            .map(|bytes| session_view::Bytes {
                address: format!("{:#x}", bytes.address),
                length: bytes.length,
            });
        Some(Focus {
            binary_id,
            address: self
                .state
                .selected_function
                .map(|address| format!("{address:#x}")),
            lines,
            bytes,
            view: self.details.panel.into(),
        })
    }

    /// Read the open function's pseudocode again for current names when a
    /// read is due: after the user's own edit at once, after agent renames
    /// that touch it once their burst is quiet. One read is in flight at a
    /// time, and none starts while the pseudocode pages are still loading.
    pub(super) fn refresh_names(&mut self) {
        let now = Instant::now();
        let refresh = &mut self.session.refresh;
        if refresh
            .flight
            .as_ref()
            .is_some_and(|flight| matches!(flight.poll(), Poll::Done(_)))
        {
            refresh.flight = None;
            refresh.debounce.finish();
        }
        let Some(view) = &self.state.view else {
            self.session.names_refresh = false;
            refresh.debounce.cancel();
            refresh.selection = None;
            return;
        };
        if std::mem::take(&mut self.session.names_refresh) {
            refresh.selection = Some(view.selection);
            refresh.debounce.request_now(now);
        }
        if view.pseudocode_loading || !refresh.debounce.start(now) {
            return;
        }
        let selection = refresh.selection.take();
        if selection != Some(view.selection) || view.decompilation.is_none() {
            // The view the read was asked for has closed; the new one was
            // read with current names.
            refresh.debounce.finish();
            return;
        }
        let Some(binary_id) = self.binary_id().map(str::to_owned) else {
            self.session.refresh.debounce.finish();
            return;
        };
        let pending =
            self.worker
                .refresh_open_names(binary_id, function_entry(view), view.selection);
        self.session.refresh.flight = Some(pending);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use super::*;
    use crate::mcp::tools::{Decompilation, FunctionPage, FunctionRow, PseudoLine, Status};
    use crate::worker::sync::{Covered, SavedName};

    const ID: &str = "0dafacff8e00460c725fceb8a4a0a8003d41a457d030ffde747df29355034f75";

    /// A loaded tab (no server) listing main, helper and other, with
    /// main open: its pseudocode calls helper.
    fn tab() -> Tab {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, crate::app::LaunchOptions::default());
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let rows = [(0x1000, "_main"), (0x2000, "_helper"), (0x3000, "_other")]
            .into_iter()
            .map(|(address, name)| FunctionRow {
                address,
                name: Some(name.into()),
                size: Some(0x20),
                ..FunctionRow::default()
            })
            .collect();
        tab.state.apply(Event::FunctionsPage {
            generation: 1,
            page: FunctionPage {
                status: Status::Complete,
                binary_id: Some(ID.into()),
                rows,
                ..FunctionPage::default()
            },
        });
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some(ID.into());
        tab.state.begin_select(0x1000, 9);
        tab.state.apply(Event::Decompiled {
            selection: 9,
            address: 0x1000,
            result: Box::new(Decompilation {
                status: Status::Complete,
                address: Some(0x1000),
                lines: ["int main(void)", "  return helper(1);"]
                    .into_iter()
                    .map(|text| PseudoLine {
                        text: text.into(),
                        ..PseudoLine::default()
                    })
                    .collect(),
                ..Decompilation::default()
            }),
            elapsed: Duration::ZERO,
        });
        tab
    }

    fn renamed(names: &[(u64, &str)], covered: Covered) -> SavedNames {
        SavedNames {
            binary_id: ID.into(),
            revision: 40,
            names: names
                .iter()
                .map(|(address, name)| {
                    let saved = SavedName {
                        name: (*name).into(),
                        by: Some("alpine-edit".into()),
                        revision: 40,
                    };
                    (*address, saved)
                })
                .collect::<HashMap<_, _>>(),
            covered,
            open_revision: None,
        }
    }

    fn agent_batch(since: u64) -> Batch {
        Batch {
            since,
            agent: true,
            addresses: None,
        }
    }

    fn refresh_waiting(tab: &Tab) -> bool {
        tab.session.refresh.debounce.wait(Instant::now()).is_some()
    }

    #[test]
    fn a_session_switch_waits_for_a_dirty_bookmark_or_a_pending_save() {
        let mut tab = tab();
        tab.session.adopting = true;
        tab.edit_bookmark_for_test();
        let destination = Navigation::parse(serde_json::json!({
            "binary_id": "b".repeat(64), "address": "0x2000"
        }))
        .unwrap();
        tab.navigate_to(destination);
        tab.navigate_from_session();
        assert!(tab.session.navigation.is_some());
        assert_eq!(tab.binary_id(), Some(ID));
        assert!(tab.bookmarks.dirty());
        tab.discard_edits();
        tab.begin_saving_for_test();
        tab.navigate_from_session();
        assert!(tab.session.navigation.is_some());
        assert_eq!(tab.binary_id(), Some(ID));
    }

    #[test]
    fn a_rename_the_open_function_does_not_show_reaches_only_the_list() {
        let mut tab = tab();
        let now = Instant::now();
        tab.apply_saved_names(
            renamed(&[(0x3000, "r2_fn_1")], Covered::Every),
            agent_batch(40),
            now,
        );
        let binary = tab.state.binary.as_ref().unwrap();
        assert_eq!(binary.shown_name(2), "r2_fn_1");
        assert_eq!(binary.name_author(0x3000), Some("alpine-edit"));
        assert!(!refresh_waiting(&tab), "main does not show other");
        assert!(!tab.session.annotation_refresh);
        assert!(
            tab.state
                .activity
                .log
                .iter()
                .any(|l| l == "Agent renamed 1 function")
        );
        // The filter sees the new name.
        tab.state.filter = "r2_fn".into();
        tab.state.refresh_filter();
        assert_eq!(tab.state.filtered, vec![2]);
    }

    #[test]
    fn a_rename_of_a_callee_reads_the_pseudocode_once_after_the_quiet_period() {
        let mut tab = tab();
        let now = Instant::now();
        tab.apply_saved_names(
            renamed(&[(0x2000, "r2_fn_2")], Covered::Every),
            agent_batch(40),
            now,
        );
        assert!(refresh_waiting(&tab));
        assert_eq!(tab.session.refresh.selection, Some(9));
        assert!(!tab.session.annotation_refresh, "not the open function");
        // Not before the quiet period; then one read (no server here, so
        // it finishes at once with no answer).
        tab.refresh_names();
        assert!(tab.session.refresh.flight.is_none());
        let due = tab.session.refresh.debounce.wait(Instant::now()).unwrap();
        assert!(due > Duration::from_millis(200), "{due:?}");
    }

    #[test]
    fn an_edit_of_the_open_function_reloads_its_annotations() {
        let mut tab = tab();
        let now = Instant::now();
        let mut saved = renamed(&[], Covered::Every);
        // A comment on main: no name changed, its own entries did.
        saved.open_revision = Some(41);
        tab.apply_saved_names(saved, agent_batch(41), now);
        assert!(refresh_waiting(&tab));
        assert!(tab.session.annotation_refresh);
        // An older entry of main is not this burst's edit.
        let mut tab = self::tab();
        let mut saved = renamed(&[], Covered::Every);
        saved.open_revision = Some(12);
        tab.apply_saved_names(saved, agent_batch(41), now);
        assert!(!refresh_waiting(&tab));
        assert!(!tab.session.annotation_refresh);
        // A rename of main itself.
        tab.apply_saved_names(
            renamed(&[(0x1000, "r2_main")], Covered::Every),
            agent_batch(42),
            now,
        );
        assert!(refresh_waiting(&tab));
        assert!(tab.session.annotation_refresh);
    }

    #[test]
    fn answers_for_another_binary_and_torn_reads() {
        let mut tab = tab();
        let now = Instant::now();
        let mut other = renamed(&[(0x2000, "x")], Covered::Every);
        other.binary_id = "b".repeat(64);
        tab.apply_saved_names(other, agent_batch(40), now);
        assert_eq!(tab.state.binary.as_ref().unwrap().shown_name(1), "_helper");
        assert!(!refresh_waiting(&tab));
        // A torn read applies what it saw and asks for another read.
        tab.apply_saved_names(
            renamed(&[(0x3000, "r2_fn_3")], Covered::Torn),
            agent_batch(40),
            now,
        );
        assert_eq!(tab.state.binary.as_ref().unwrap().shown_name(2), "r2_fn_3");
        assert_eq!(
            tab.session.names.batch,
            Some(Batch {
                since: 40,
                agent: true,
                addresses: None
            })
        );
        assert!(tab.session.names.debounce.wait(now).is_some());
    }

    #[test]
    fn notifications_coalesce_into_one_batch() {
        let mut batch = None;
        Batch::join(&mut batch, 12, false, Some(0x1000));
        Batch::join(&mut batch, 10, true, Some(0x2000));
        assert_eq!(
            batch,
            Some(Batch {
                since: 10,
                agent: true,
                addresses: Some(BTreeSet::from([0x1000, 0x2000])),
            })
        );
        Batch::join(&mut batch, 13, false, None);
        assert_eq!(batch.as_ref().unwrap().addresses, None);
        Batch::join(&mut batch, 14, false, Some(0x3000));
        assert_eq!(batch.unwrap().addresses, None, "stays a full read");
    }
}
