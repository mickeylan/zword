// theme-lint: 0
//! File > Import from IDA/Ghidra…, Import Annotations…, Load Debug Info
//! (PDB/DWARF)…, Export Annotations…, Export for IDA/Ghidra and Analysis >
//! Apply Library Signatures.
//!
//! Each command asks for a file (library signatures need none), then runs
//! on the active tab's engine on its own thread ([`crate::worker::interop`]):
//! a file it reads is staged beside the open binary in that engine's import
//! root. The answer goes to the flash and the tab's Log as applied, skipped
//! and rejected counts. A write that changed names has the function list
//! read the saved names again, and the open pseudocode is read again. A
//! refused or failed write keeps a dialog open with its reason in plain
//! words, and the engine's override ("Import Anyway", "Load Anyway") when it
//! offers one.
//!
//! One run is in flight at a time per window (the menu items wait). The
//! state lives in the egui context, as the flash notice does.

use std::sync::{Arc, Mutex};

use super::*;

use crate::mcp::interop::{Export, Outcome, Report, Write};
use crate::model::ServerState;
use crate::remote::Remote;
use crate::theme::{text, tokens, widgets};
use crate::worker::interop::{self as jobs, WriteJob};
use crate::worker::sync::{self, Pending, Poll, SavedNames};

/// The notice dialog's width.
const NOTICE_WIDTH: f32 = 26.0 * tokens::ROW;

/// A run's answer.
enum Answer {
    Write(Report),
    /// The line for the flash and the Log.
    Export(String),
}

/// What a run does.
#[derive(Clone, Debug, PartialEq)]
enum Job {
    Write(WriteJob),
    Export {
        binary_id: String,
        export: Export,
        destination: PathBuf,
    },
}

impl Job {
    /// The file it reads or writes, by name.
    fn subject(&self) -> Option<String> {
        match self {
            Job::Write(job) => job.file.as_deref().map(jobs::file_name),
            Job::Export { destination, .. } => Some(jobs::file_name(destination)),
        }
    }

    /// The command, for the notice dialog's title.
    fn title(&self) -> &'static str {
        match self {
            Job::Write(job) => match job.write {
                Write::Interop => "Import from IDA/Ghidra",
                Write::Annotations => "Import Annotations",
                Write::DebugInfo => "Load Debug Info",
                Write::Signatures => "Apply Library Signatures",
            },
            Job::Export {
                export: Export::Annotations,
                ..
            } => "Export Annotations",
            Job::Export { .. } => "Export for IDA/Ghidra",
        }
    }

    /// "Importing names.idc…", while it runs.
    fn running(&self) -> String {
        let subject = self.subject().unwrap_or_default();
        match self {
            Job::Write(job) => match job.write {
                Write::Interop | Write::Annotations => format!("Importing {subject}…"),
                Write::DebugInfo => format!("Loading {subject}…"),
                Write::Signatures => "Applying library signatures…".to_owned(),
            },
            Job::Export { .. } => format!("Exporting to {subject}…"),
        }
    }
}

struct Running {
    /// The tab it runs for, by ID.
    tab: u64,
    started: Instant,
    job: Job,
    remote: Remote<Answer>,
}

/// Saved names read again after a write, for one tab.
struct NamesRead {
    tab: u64,
    binary_id: String,
    pending: Pending<Result<SavedNames, String>>,
}

/// A write that wrote nothing, until it is dismissed or forced.
#[derive(Clone, Debug, PartialEq)]
struct Notice {
    tab: u64,
    title: &'static str,
    text: String,
    detail: Vec<String>,
    /// The same write with the engine's override.
    retry: Option<WriteJob>,
}

#[derive(Default)]
struct Interop {
    running: Option<Running>,
    names: Vec<NamesRead>,
    notice: Option<Notice>,
}

type Shared = Arc<Mutex<Interop>>;

/// This window's runs.
fn shared(ctx: &egui::Context) -> Shared {
    ctx.data_mut(|data| {
        data.get_temp_mut_or_default::<Shared>(egui::Id::unique("zword.interop"))
            .clone()
    })
}

/// Whether a run is in flight in the window of `ctx` (the menus wait).
pub(super) fn busy(ctx: &egui::Context) -> bool {
    shared(ctx).lock().unwrap().running.is_some()
}

/// Keep the owner alive while its worker runs an import or export.
pub(super) fn busy_for(ctx: &egui::Context, uid: u64) -> bool {
    started_for(ctx, uid).is_some()
}

pub(super) fn started_for(ctx: &egui::Context, uid: u64) -> Option<Instant> {
    shared(ctx)
        .lock()
        .unwrap()
        .running
        .as_ref()
        .filter(|running| running.tab == uid)
        .map(|running| running.started)
}

/// Forget an operation the user explicitly interrupted. A late response
/// must not update the replacement tab, which keeps the same uid.
pub(super) fn interrupt_for(ctx: &egui::Context, uid: u64) {
    let shared = shared(ctx);
    let mut state = shared.lock().unwrap();
    if state
        .running
        .as_ref()
        .is_some_and(|running| running.tab == uid)
        && let Some(mut running) = state.running.take()
    {
        running.remote.cancel();
    }
}

impl ZwordApp {
    /// Run an interop command on the active tab: ask for its file, then
    /// start it.
    pub(super) fn run_interop(&mut self, ctx: &egui::Context, command: Command) {
        if busy(ctx) {
            widgets::flash(ctx, "Wait for the import or export that is running");
            return;
        }
        let Some(tab) = self.tabs.get(self.active) else {
            return;
        };
        let Some(binary_id) = tab.binary_id().map(str::to_owned) else {
            return;
        };
        let folder = tab
            .path()
            .and_then(Path::parent)
            .filter(|folder| folder.is_dir())
            .map(Path::to_path_buf);
        let stem = tab
            .path()
            .and_then(Path::file_name)
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| tab.label());
        let import_root = match &tab.state.server {
            ServerState::Ready { import_root, .. } => Some(import_root.clone()),
            _ => None,
        };
        let write = |write: Write, file: Option<PathBuf>| {
            Job::Write(WriteJob {
                write,
                binary_id: binary_id.clone(),
                file,
                import_root: import_root.clone(),
                anyway: false,
            })
        };
        let job = match command {
            Command::ImportInterop => pick_file(
                "Import from IDA or Ghidra (.idc, .map, XML, symbols, CSV)",
                None,
                folder.as_deref(),
            )
            .map(|file| write(Write::Interop, Some(file))),
            Command::ImportAnnotations => pick_file(
                "Import Zword annotations",
                Some((Export::Annotations.kind(), Export::Annotations.extension())),
                folder.as_deref(),
            )
            .map(|file| write(Write::Annotations, Some(file))),
            Command::LoadDebugInfo => pick_file(
                "Load debug info (a PDB, or DWARF in a .debug file)",
                None,
                folder.as_deref(),
            )
            .map(|file| write(Write::DebugInfo, Some(file))),
            Command::ApplySignatures => Some(write(Write::Signatures, None)),
            Command::ExportAnnotations | Command::ExportInterop(_) => {
                let export = match command {
                    Command::ExportInterop(export) => export,
                    _ => Export::Annotations,
                };
                save_file(export, &stem, folder.as_deref()).map(|destination| Job::Export {
                    binary_id: binary_id.clone(),
                    export,
                    destination,
                })
            }
            _ => None,
        };
        if let Some(job) = job {
            self.start_interop(ctx, self.active, job);
        }
    }

    fn start_interop(&mut self, ctx: &egui::Context, index: usize, job: Job) {
        let Some(tab) = self.tabs.get_mut(index) else {
            return;
        };
        let running = job.running();
        tab.state.activity.log(running.clone());
        widgets::flash(ctx, running);
        let mut remote = Remote::default();
        let work = job.clone();
        remote.request(ctx, &tab.worker, move |worker, current| match work {
            Job::Write(job) => jobs::write(worker, &job, current).map(Answer::Write),
            Job::Export {
                binary_id,
                export,
                destination,
            } => {
                jobs::export(worker, &binary_id, export, &destination, current).map(Answer::Export)
            }
        });
        let shared = shared(ctx);
        let mut state = shared.lock().unwrap();
        state.notice = None;
        state.running = Some(Running {
            tab: tab.uid,
            started: Instant::now(),
            job,
            remote,
        });
    }

    /// Once a frame: take a finished run's answer, apply names read again
    /// and show the notice of a write that wrote nothing.
    pub(super) fn poll_interop(&mut self, ctx: &egui::Context) {
        let shared = shared(ctx);
        let mut state = shared.lock().unwrap();
        let finished = state
            .running
            .as_mut()
            .and_then(|running| running.remote.poll());
        if let Some(result) = finished {
            let running = state.running.take().expect("a run was in flight");
            self.finish_interop(ctx, &mut state, running, result);
        }
        let mut names = std::mem::take(&mut state.names);
        names.retain(|read| match read.pending.poll() {
            Poll::Waiting => true,
            Poll::Done(answer) => {
                self.apply_names(read, answer);
                false
            }
        });
        state.names = names;
        let retry = self.interop_notice(ctx, &mut state);
        drop(state);
        if let Some((tab, job)) = retry
            && let Some(index) = self.tab_index(tab)
        {
            self.start_interop(ctx, index, Job::Write(job));
        }
    }

    fn finish_interop(
        &mut self,
        ctx: &egui::Context,
        state: &mut Interop,
        running: Running,
        result: Result<Answer, String>,
    ) {
        let Some(index) = self.tab_index(running.tab) else {
            return;
        };
        let subject = running.job.subject();
        let tab = &mut self.tabs[index];
        let report = match (result, &running.job) {
            (Ok(Answer::Export(line)), _) => {
                tab.state.activity.log(line.clone());
                widgets::flash(ctx, line);
                return;
            }
            (Ok(Answer::Write(report)), _) => report,
            (Err(message), _) if message == "Request superseded" => return,
            (Err(message), Job::Write(job)) => {
                Report::failed(job.write, &text::error_text(&message).message)
            }
            (Err(message), Job::Export { .. }) => {
                let line = format!(
                    "Nothing was exported to {}. {}",
                    subject.unwrap_or_default(),
                    text::error_text(&message).message
                );
                tab.state.activity.log(line.clone());
                widgets::flash(ctx, line.clone());
                state.notice = Some(Notice {
                    tab: running.tab,
                    title: running.job.title(),
                    text: line,
                    detail: Vec::new(),
                    retry: None,
                });
                return;
            }
        };
        let title = running.job.title();
        let Job::Write(job) = running.job else {
            return;
        };
        for line in report.log_lines(subject.as_deref()) {
            tab.state.activity.log(line);
        }
        let line = report.line(subject.as_deref());
        widgets::flash(ctx, line.clone());
        if report.outcome.wrote() {
            // Only while the tab still shows the binary written to: another
            // file's list must not take its names.
            if let Some(binary_id) = tab
                .binary_id()
                .filter(|id| *id == job.binary_id)
                .map(str::to_owned)
            {
                if report.write.writes_names() {
                    state.names.push(NamesRead {
                        tab: tab.uid,
                        binary_id: binary_id.clone(),
                        pending: tab.worker.read_saved_names(binary_id.clone(), None, None),
                    });
                }
                // The pseudocode shows imported names, prototypes and
                // types, and library names for sub_ placeholders; the
                // heading shows the function's saved name.
                tab.annotations_written();
                for name in report.names {
                    tab.state.name_from_debug_info(name);
                }
            }
        } else if report.outcome != Outcome::Unchanged {
            state.notice = Some(Notice {
                tab: running.tab,
                title,
                text: line,
                detail: report.detail.clone(),
                retry: (report.can_override && !job.anyway).then_some(WriteJob {
                    anyway: true,
                    ..job
                }),
            });
        }
    }

    /// Show the saved names read after a write in the function list.
    fn apply_names(&mut self, read: &NamesRead, answer: Option<Result<SavedNames, String>>) {
        let Some(tab) = self
            .tab_index(read.tab)
            .and_then(|index| self.tabs.get_mut(index))
        else {
            return;
        };
        match answer {
            Some(Ok(saved)) if tab.binary_id() == Some(read.binary_id.as_str()) => {
                let Some(binary) = tab.state.binary.as_ref() else {
                    return;
                };
                for change in sync::name_changes(binary, &saved) {
                    tab.state
                        .update_function_annotation_by(change.address, change.name, change.by);
                }
            }
            Some(Err(message)) => tab
                .state
                .activity
                .log(format!("The saved names were not read again ({message})")),
            _ => {}
        }
    }

    /// The dialog of a write that wrote nothing. Returns the write to repeat
    /// with the override, and its tab, when that was chosen.
    fn interop_notice(
        &mut self,
        ctx: &egui::Context,
        state: &mut Interop,
    ) -> Option<(u64, WriteJob)> {
        let notice = state.notice.as_ref()?;
        if self.tab_index(notice.tab).is_none() {
            state.notice = None;
            return None;
        }
        let mut close = false;
        let mut retry = false;
        widgets::dialog(notice.title)
            .id(egui::Id::unique("zword.interop.notice"))
            .default_width(NOTICE_WIDTH)
            .show(ctx, |ui| {
                ui.set_max_width(NOTICE_WIDTH);
                close |= widgets::dialog_header(ui, notice.title);
                ui.add_space(tokens::S2);
                ui.label(text::ui(&notice.text));
                for line in &notice.detail {
                    ui.label(text::caption(line));
                }
                // The buttons' row lays out right to left: give it one
                // row's height, so it sits under the text.
                let height = 3.0 * tokens::S2 + tokens::HAIRLINE + tokens::ROW;
                ui.allocate_ui(
                    egui::vec2(ui.available_width(), height),
                    |ui| match &notice.retry {
                        Some(job) => {
                            match widgets::dialog_buttons(ui, "Cancel", job.write.anyway(), true) {
                                Some(widgets::DialogButton::Primary) => retry = true,
                                Some(widgets::DialogButton::Cancel) => close = true,
                                None => {}
                            }
                        }
                        None => close |= ok_button(ui),
                    },
                );
                if widgets::is_front_dialog(ui) {
                    close |= ui.input_mut(|input| {
                        input.consume_key(egui::Modifiers::NONE, egui::Key::Escape)
                    });
                }
            });
        let notice = state.notice.take()?;
        if retry {
            return notice.retry.map(|job| (notice.tab, job));
        }
        if !close {
            state.notice = Some(notice);
        }
        None
    }
}

/// A dialog's only button, OK: the primary action, also Enter.
fn ok_button(ui: &mut egui::Ui) -> bool {
    ui.add_space(tokens::S2);
    widgets::rule(ui);
    ui.add_space(tokens::S2);
    let mut pressed = false;
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        let response = ui.add(widgets::primary("OK"));
        widgets::focus_ring(ui, &response);
        pressed = response.clicked();
    });
    if !pressed && widgets::is_front_dialog(ui) {
        pressed = ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
    }
    pressed
}

/// Ask for a file to read. A QA run answers from `ZWORD_GUI_QA_PICKS`.
fn pick_file(title: &str, filter: Option<(&str, &str)>, folder: Option<&Path>) -> Option<PathBuf> {
    #[cfg(feature = "qa")]
    if let Some(pick) = qa_picks::next() {
        return pick.map(|file| canonical(&file));
    }
    let mut dialog = crate::file_dialog::new().set_title(title);
    if let Some(folder) = folder {
        dialog = dialog.set_directory(folder);
    }
    if let Some((name, extension)) = filter {
        dialog = dialog.add_filter(name, &[extension]);
    }
    // Resolve only the file explicitly selected by the user. Staging
    // still refuses links at open time, including swapped targets.
    dialog.pick_file().map(|file| canonical(&file))
}

/// Ask where to write `export` of the binary named `stem`.
fn save_file(export: Export, stem: &str, folder: Option<&Path>) -> Option<PathBuf> {
    #[cfg(feature = "qa")]
    if let Some(pick) = qa_picks::next() {
        return pick;
    }
    let mut dialog = crate::file_dialog::new()
        .set_title(format!("Export {}", export.kind()))
        .set_file_name(export.file_name(stem))
        .add_filter(export.kind(), &[export.extension()]);
    if let Some(folder) = folder {
        dialog = dialog.set_directory(folder);
    }
    dialog.save_file()
}

/// QA runs cannot drive the system's file dialogs: `ZWORD_GUI_QA_PICKS`
/// names a file of answers, one per line, used in order (a path, relative
/// to that file's folder, or `cancel`). Without it the dialogs show.
#[cfg(feature = "qa")]
mod qa_picks {
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::sync::Mutex;

    pub const ENV: &str = "ZWORD_GUI_QA_PICKS";

    static PICKS: Mutex<Option<VecDeque<Option<PathBuf>>>> = Mutex::new(None);

    /// The next answer: `Some(None)` for a cancelled dialog, `None` when
    /// no answers were given (or all were used).
    pub fn next() -> Option<Option<PathBuf>> {
        let mut picks = PICKS.lock().unwrap();
        picks.get_or_insert_with(load).pop_front()
    }

    fn load() -> VecDeque<Option<PathBuf>> {
        let Some(file) = std::env::var_os(ENV).filter(|value| !value.is_empty()) else {
            return VecDeque::new();
        };
        let file = PathBuf::from(file);
        let folder = file.parent().map(PathBuf::from).unwrap_or_default();
        parse(&std::fs::read_to_string(&file).unwrap_or_default(), &folder)
    }

    pub fn parse(text: &str, folder: &std::path::Path) -> VecDeque<Option<PathBuf>> {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| (line != "cancel").then(|| folder.join(line)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::interop::Outcome;
    use crate::mcp::tools::{FunctionPage, FunctionRow};

    /// An app with one tab that looks loaded (`main` at 0x1000, renamed
    /// nowhere yet), without a server.
    fn app_with_tab(ctx: &egui::Context) -> ZwordApp {
        crate::theme::install(ctx);
        let mut app = ZwordApp::with_context(ctx, Settings::default(), LaunchOptions::default());
        let mut tab = Tab::new(ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        tab.state.apply(Event::FunctionsPage {
            generation: 1,
            page: FunctionPage {
                binary_id: Some("a".repeat(64)),
                rows: vec![FunctionRow {
                    address: 0x1000,
                    name: Some("main".into()),
                    ..Default::default()
                }],
                ..Default::default()
            },
        });
        app.tabs.push(tab);
        app.active = 0;
        app
    }

    fn running(app: &ZwordApp, job: Job, answer: Result<Answer, String>) -> Running {
        let mut remote = Remote::default();
        let ctx = app.ctx.clone();
        remote.request(&ctx, &app.tabs[0].worker, move |_, _| answer);
        Running {
            tab: app.tabs[0].uid,
            started: Instant::now(),
            job,
            remote,
        }
    }

    fn write_job(write: Write) -> WriteJob {
        WriteJob {
            write,
            binary_id: "a".repeat(64),
            file: Some(PathBuf::from("/x/other.csv")),
            import_root: None,
            anyway: false,
        }
    }

    /// Frames until the run in flight has been taken.
    fn settle(ctx: &egui::Context, app: &mut ZwordApp) {
        for _ in 0..200 {
            let mut out = ctx.run_ui(Default::default(), |ui| app.poll_interop(ui.ctx()));
            out.textures_delta.clear();
            if !busy(ctx) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("the run never finished");
    }

    #[test]
    fn overdue_import_requires_close_anyway_and_drops_its_late_answer() {
        let ctx = egui::Context::default();
        let mut app = app_with_tab(&ctx);
        let job = Job::Write(write_job(Write::Interop));
        let mut run = running(&app, job, Err("Refused".into()));
        run.started = Instant::now() - crate::worker::OVERDUE;
        shared(&ctx).lock().unwrap().running = Some(run);
        app.close(0);
        assert!(app.confirming_close() && busy(&ctx));
        app.respond_to_close(false);
        assert!(busy(&ctx));
        app.close(0);
        app.respond_to_close(true);
        assert!(app.tabs.is_empty());
        assert!(!busy(&ctx));
        assert!(shared(&ctx).lock().unwrap().notice.is_none());
    }

    #[test]
    fn import_blocks_only_the_owning_tab_until_the_answer_is_taken() {
        let ctx = egui::Context::default();
        let mut app = app_with_tab(&ctx);
        let job = Job::Write(write_job(Write::Interop));
        let run = running(&app, job, Err("Refused".into()));
        shared(&ctx).lock().unwrap().running = Some(run);
        app.tabs.push(Tab::new(&ctx, LaunchOptions::default()));
        app.close(1);
        app.close(0);
        assert_eq!(app.tabs.len(), 1);
        assert!(busy_for(&ctx, app.tabs[0].uid));
        settle(&ctx, &mut app);
        app.close(0);
        assert!(app.tabs.is_empty());
    }

    #[test]
    fn a_refused_write_keeps_its_reason_and_offers_the_override() {
        let ctx = egui::Context::default();
        let mut app = app_with_tab(&ctx);
        let reply = serde_json::json!({
            "status": "rejected", "reason": "wrong_binary",
            "read": {"items": 2},
            "verification": {"reasons": ["2 of 2 addresses fall outside the image"]},
        });
        let report = Report::parse(Write::Interop, &reply, None);
        assert_eq!(report.outcome, Outcome::Rejected);
        let job = Job::Write(write_job(Write::Interop));
        let run = running(&app, job, Ok(Answer::Write(report)));
        shared(&ctx).lock().unwrap().running = Some(run);
        assert!(busy(&ctx));
        assert!(app.menu_state().interop_busy);
        settle(&ctx, &mut app);
        let notice = shared(&ctx).lock().unwrap().notice.clone().unwrap();
        assert_eq!(notice.title, "Import from IDA/Ghidra");
        assert_eq!(
            notice.text,
            "other.csv was not imported. It does not look like a file of this binary: \
             2 of 2 addresses fall outside the image."
        );
        let retry = notice.retry.expect("Import Anyway is offered");
        assert!(retry.anyway);
        assert!(
            widgets::flash_text(&ctx)
                .unwrap()
                .starts_with("other.csv was not imported.")
        );
        let log = &app.tabs[0].state.activity.log;
        assert!(
            log.iter()
                .any(|line| line.starts_with("other.csv was not imported."))
        );
        // The dialog stays until it is answered.
        settle(&ctx, &mut app);
        assert!(shared(&ctx).lock().unwrap().notice.is_some());
    }

    #[test]
    fn an_applied_write_reports_counts_and_has_no_notice() {
        let ctx = egui::Context::default();
        let mut app = app_with_tab(&ctx);
        let reply = serde_json::json!({
            "status": "applied", "revision": 2,
            "written": {"function_name": 1}, "skipped": {}, "read": {"items": 1, "ignored": {}},
        });
        let report = Report::parse(Write::Interop, &reply, None);
        let run = running(
            &app,
            Job::Write(write_job(Write::Interop)),
            Ok(Answer::Write(report)),
        );
        shared(&ctx).lock().unwrap().running = Some(run);
        settle(&ctx, &mut app);
        assert!(shared(&ctx).lock().unwrap().notice.is_none());
        assert_eq!(
            widgets::flash_text(&ctx).as_deref(),
            Some("Imported other.csv: 1 applied, 0 skipped, 0 rejected")
        );
        // The saved names are read again (no server here: the read fails
        // and says so in the Log).
        for _ in 0..200 {
            let mut out = ctx.run_ui(Default::default(), |ui| app.poll_interop(ui.ctx()));
            out.textures_delta.clear();
            if shared(&ctx).lock().unwrap().names.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let log = &app.tabs[0].state.activity.log;
        assert!(
            log.iter()
                .any(|line| line.starts_with("The saved names were not read again")),
            "{log:?}"
        );
    }

    #[test]
    fn a_failed_call_and_an_export_say_what_happened() {
        let ctx = egui::Context::default();
        let mut app = app_with_tab(&ctx);
        let run = running(
            &app,
            Job::Write(write_job(Write::DebugInfo)),
            Err("load_debug_info: zword-mcp is not running".into()),
        );
        shared(&ctx).lock().unwrap().running = Some(run);
        settle(&ctx, &mut app);
        let notice = shared(&ctx).lock().unwrap().notice.clone().unwrap();
        assert_eq!(
            notice.text,
            "other.csv was not loaded. Zword-mcp is not running."
        );
        assert!(notice.retry.is_none());
        let export = Job::Export {
            binary_id: "a".repeat(64),
            export: Export::IdaPython,
            destination: PathBuf::from("/x/ls.py"),
        };
        let run = running(
            &app,
            export,
            Ok(Answer::Export("Exported 2 annotations to ls.py".into())),
        );
        shared(&ctx).lock().unwrap().running = Some(run);
        settle(&ctx, &mut app);
        assert_eq!(
            widgets::flash_text(&ctx).as_deref(),
            Some("Exported 2 annotations to ls.py")
        );
        assert!(
            app.tabs[0]
                .state
                .activity
                .log
                .iter()
                .any(|line| line == "Exported 2 annotations to ls.py")
        );
    }

    #[test]
    fn a_write_answered_after_the_tab_opened_another_file_names_nothing_there() {
        let ctx = egui::Context::default();
        let mut app = app_with_tab(&ctx);
        let reply = serde_json::json!({"status": "loaded", "revision": 3});
        let mut report = Report::parse(Write::DebugInfo, &reply, None);
        report.outcome = Outcome::Applied;
        report.names = vec![crate::mcp::interop::DebugName::new(0x1000, "from_pdb")];
        let mut job = write_job(Write::DebugInfo);
        job.binary_id = "b".repeat(64);
        let run = running(&app, Job::Write(job), Ok(Answer::Write(report)));
        shared(&ctx).lock().unwrap().running = Some(run);
        // The tab's function at 0x1000 has no name of its own.
        let tab = &mut app.tabs[0];
        let binary = tab.state.binary.as_mut().unwrap();
        binary.functions[0].name = None;
        settle(&ctx, &mut app);
        let binary = app.tabs[0].state.binary.as_ref().unwrap();
        assert_eq!(binary.functions[0].name, None, "another file's debug names");
        assert!(shared(&ctx).lock().unwrap().names.is_empty());
    }

    #[test]
    fn a_closed_tab_drops_its_answer_and_notice() {
        let ctx = egui::Context::default();
        let mut app = app_with_tab(&ctx);
        let run = running(
            &app,
            Job::Write(write_job(Write::Signatures)),
            Err("apply_signatures: failed".into()),
        );
        shared(&ctx).lock().unwrap().running = Some(run);
        app.tabs.clear();
        settle(&ctx, &mut app);
        assert!(shared(&ctx).lock().unwrap().notice.is_none());
    }

    #[cfg(feature = "qa")]
    #[test]
    fn qa_picks_answer_in_order() {
        let picks = qa_picks::parse(
            "# answers\nnames.csv\ncancel\n/abs/t64.pdb\n",
            Path::new("/qa"),
        );
        assert_eq!(
            picks.into_iter().collect::<Vec<_>>(),
            [
                Some(PathBuf::from("/qa/names.csv")),
                None,
                Some(PathBuf::from("/abs/t64.pdb")),
            ]
        );
    }
}
