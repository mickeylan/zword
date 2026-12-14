// theme-lint: 0
//! Typed requests and replies for interop, debug info and signatures.
//!
//! The writes are File > Import from IDA/Ghidra… (`interop_import`),
//! Import Annotations… (`import_annotations`), Load Debug Info (PDB/DWARF)…
//! (`load_debug_info`) and Analysis > Apply Library Signatures
//! (`apply_signatures`). [`Report`] reads each reply into one shape: what
//! was applied, skipped and rejected and, when the engine wrote nothing,
//! the reason in plain words, with the override it offers (a file of
//! another binary, a debug file that does not match).
//!
//! The reads are File > Export Annotations… (`export_annotations`) and
//! Export for IDA/Ghidra (`interop_export`), both paged: [`ExportPage`]
//! reads one page and [`Export::join`] puts the pages together.

use serde_json::{Value, json};

use crate::theme::text;

/// A write File or Analysis offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Write {
    /// Names, comments, function starts and types from an IDA or Ghidra
    /// export (`.idc`, `.map`, Ghidra XML, an nm list or CSV).
    Interop,
    /// A Zword annotations export.
    Annotations,
    /// A PDB or a DWARF file of the binary.
    DebugInfo,
    /// Library function names from the stored signature sets.
    Signatures,
}

impl Write {
    pub fn tool(self) -> &'static str {
        match self {
            Write::Interop => "interop_import",
            Write::Annotations => "import_annotations",
            Write::DebugInfo => "load_debug_info",
            Write::Signatures => "apply_signatures",
        }
    }

    /// The verb a finished write reports with: "Imported names.idc: …".
    pub fn done(self) -> &'static str {
        match self {
            Write::Interop | Write::Annotations => "Imported",
            Write::DebugInfo => "Loaded",
            Write::Signatures => "Applied",
        }
    }

    /// The same verb for a write that wrote nothing: "… was not imported".
    fn participle(self) -> &'static str {
        match self {
            Write::Interop | Write::Annotations => "imported",
            Write::DebugInfo => "loaded",
            Write::Signatures => "applied",
        }
    }

    /// The button that repeats a refused write with the override.
    pub fn anyway(self) -> &'static str {
        match self {
            Write::DebugInfo => "Load Anyway",
            _ => "Import Anyway",
        }
    }

    /// Whether the write changes saved names (the function list reads them
    /// again afterwards).
    pub fn writes_names(self) -> bool {
        matches!(self, Write::Interop | Write::Annotations)
    }
}

/// What a write reads.
#[derive(Clone, Debug, PartialEq)]
pub enum Input {
    /// A file staged in the engine's import root, by its name there.
    Staged(String),
    /// A file's text, inline (no import root of this window's: an attached
    /// session).
    Text(String),
    /// A Zword annotations document.
    Document(Value),
    /// Nothing: the stored signature sets.
    Nothing,
}

/// The arguments of `write` on `binary_id`. `anyway` repeats a refused
/// write with the engine's override (`allow_other_binary`, `force`).
pub fn arguments(write: Write, binary_id: &str, input: &Input, anyway: bool) -> Value {
    let mut arguments = json!({ "binary_id": binary_id });
    let set = |arguments: &mut Value, key: &str, value: Value| {
        arguments[key] = value;
    };
    match write {
        Write::Interop => {
            set(&mut arguments, "by", json!("user"));
            set(&mut arguments, "allow_other_binary", json!(anyway));
        }
        Write::Annotations => {
            set(&mut arguments, "by", json!("user"));
            set(&mut arguments, "mode", json!("merge"));
            set(&mut arguments, "allow_other_binary", json!(anyway));
        }
        Write::DebugInfo => {
            set(&mut arguments, "by", json!("user"));
            set(&mut arguments, "force", json!(anyway));
        }
        Write::Signatures => {
            set(&mut arguments, "limit", json!(SHOWN_MATCHES));
        }
    }
    match (write, input) {
        (Write::Interop, Input::Staged(name)) => set(&mut arguments, "file", json!(name)),
        (Write::Interop, Input::Text(text)) => set(&mut arguments, "text", json!(text)),
        (Write::Annotations, Input::Document(document)) => {
            set(&mut arguments, "document", document.clone())
        }
        (Write::DebugInfo, Input::Staged(name)) => set(&mut arguments, "debug_path", json!(name)),
        _ => {}
    }
    arguments
}

/// Library matches an apply reply lists (the Log names them).
const SHOWN_MATCHES: usize = 8;

/// Most bytes `interop_import` takes inline (its `text`).
pub const MAX_INLINE_TEXT: u64 = 4 * 1024 * 1024;

/// Most bytes of an annotations export File > Import Annotations… reads.
pub const MAX_DOCUMENT: u64 = 64 * 1024 * 1024;

/// How a write ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Written.
    Applied,
    /// Written in part: [`Report::reason`] says what was left out.
    Partial,
    /// Read, and nothing needed writing.
    Unchanged,
    /// Refused as it stands: nothing written ([`Report::reason`] says why,
    /// [`Report::can_override`] whether the engine would write it anyway).
    Rejected,
    /// The write could not run.
    Failed,
}

impl Outcome {
    pub fn wrote(self) -> bool {
        matches!(self, Outcome::Applied | Outcome::Partial)
    }
}

/// One write's result.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub write: Write,
    pub outcome: Outcome,
    pub applied: u64,
    pub skipped: u64,
    pub rejected: u64,
    /// What was applied, by kind ("function names", 3), largest first.
    pub kinds: Vec<(String, u64)>,
    /// Why nothing, or not everything, was written, in plain words.
    pub reason: Option<String>,
    /// More for the Log (identities of a debug file that did not match,
    /// library names found).
    pub detail: Vec<String>,
    /// The engine would write it with its override.
    pub can_override: bool,
    /// The annotation revision written.
    pub revision: Option<u64>,
    /// Function names a loaded debug file declares, by address (read
    /// after the load: its reply does not list them).
    pub names: Vec<DebugName>,
}

/// Keep the debug file's spelling and the same worker-side cache as the
/// function list. Loading debug info can supply a previously missing name.
#[derive(Clone, Debug, PartialEq)]
pub struct DebugName {
    pub address: u64,
    pub name: String,
    pub local_demangled: Option<Box<str>>,
}

impl DebugName {
    pub(crate) fn new(address: u64, name: &str) -> Self {
        let name = crate::mcp::text::raw(name);
        Self {
            address,
            local_demangled: crate::model::demangle_symbol(&name),
            name,
        }
    }
}

/// One page of `types` signatures: the function names a debug file
/// declared, and where the next page starts.
pub fn debug_names(reply: &Value) -> (Vec<DebugName>, Option<u64>) {
    let names = reply["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["source"] == "debug_info" && row["kind"] == "function_signature")
        .filter_map(|row| {
            let address = row["address"].as_str()?;
            let address = u64::from_str_radix(address.strip_prefix("0x")?, 16).ok()?;
            let name = row["name"].as_str()?.trim();
            (!name.is_empty()).then(|| DebugName::new(address, name))
        })
        .collect();
    (names, reply["next_offset"].as_u64())
}

/// The `types` arguments for the page at `offset` of `binary_id`'s
/// function signatures.
pub fn signature_arguments(binary_id: &str, offset: u64) -> Value {
    json!({"binary_id": binary_id, "kind": "signature", "offset": offset})
}

impl Report {
    /// Read `reply`, the answer of `write`. `items` is how many entries the
    /// input held, when the GUI knows (an annotations document).
    pub fn parse(write: Write, reply: &Value, items: Option<u64>) -> Report {
        let status = reply["status"].as_str().unwrap_or("");
        let mut report = Report {
            write,
            outcome: Outcome::Failed,
            applied: 0,
            skipped: 0,
            rejected: 0,
            kinds: Vec::new(),
            reason: None,
            detail: Vec::new(),
            can_override: false,
            revision: reply["revision"].as_u64(),
            names: Vec::new(),
        };
        let message = reply["message"].as_str().map(plain);
        match write {
            Write::Interop => {
                report.outcome = match status {
                    "applied" => Outcome::Applied,
                    "unchanged" => Outcome::Unchanged,
                    "rejected" => Outcome::Rejected,
                    _ => Outcome::Failed,
                };
                report.kinds = kinds(&reply["written"]);
                report.applied = report.kinds.iter().map(|(_, count)| count).sum();
                report.skipped = total(&reply["skipped"]);
                report.rejected = total(&reply["read"]["ignored"])
                    + reply["read"]["ignored_other"].as_u64().unwrap_or(0);
                if report.outcome == Outcome::Rejected {
                    report.rejected = reply["read"]["items"].as_u64().unwrap_or(report.rejected);
                }
                let partial: Vec<String> = strings(&reply["partial"]);
                if report.outcome == Outcome::Applied && !partial.is_empty() {
                    report.outcome = Outcome::Partial;
                    report.reason = Some(sentence(&format!("Not read: {}", partial.join(", "))));
                }
                if reply["reason"] == "wrong_binary" {
                    report.can_override = true;
                    let why = strings(&reply["verification"]["reasons"]);
                    report.reason = Some(if why.is_empty() {
                        "It does not look like a file of this binary.".to_owned()
                    } else {
                        sentence(&format!(
                            "It does not look like a file of this binary: {}",
                            why.join("; ")
                        ))
                    });
                } else if !report.outcome.wrote() && report.outcome != Outcome::Unchanged {
                    report.reason = message.or(Some(fallback(status)));
                }
            }
            Write::Annotations => {
                report.outcome = match status {
                    "applied" => Outcome::Applied,
                    "unchanged" => Outcome::Unchanged,
                    "rejected" => Outcome::Rejected,
                    _ => Outcome::Failed,
                };
                for (outcome, count) in counts(&reply["outcomes"]) {
                    match outcome.as_str() {
                        "unchanged" | "absent" => report.skipped += count,
                        _ => {
                            report.applied += count;
                            report.kinds.push((outcome, count));
                        }
                    }
                }
                if report.outcome == Outcome::Rejected {
                    let errors = reply["errors"].as_array().map_or(0, Vec::len) as u64;
                    report.rejected = items.unwrap_or(errors).max(errors);
                    let raw = reply["message"].as_str().unwrap_or("");
                    report.can_override = raw.contains("allow_other_binary");
                    report.reason = Some(if report.can_override {
                        let other = raw
                            .split("binary ")
                            .nth(1)
                            .and_then(|rest| rest.split(';').next())
                            .map(|id| format!(" ({})", short_id(id)))
                            .unwrap_or_default();
                        format!("The file holds the annotations of another binary{other}.")
                    } else if raw.contains("is not a zword-annotations document") {
                        "The file is not a Zword annotations export.".to_owned()
                    } else {
                        let errors = strings_at(&reply["errors"], "message");
                        match errors.first() {
                            Some(first) => sentence(&plain(first)),
                            None => message.unwrap_or_else(|| fallback(status)),
                        }
                    });
                } else if report.outcome == Outcome::Failed {
                    report.reason = message.or(Some(fallback(status)));
                }
            }
            Write::DebugInfo => {
                report.outcome = match status {
                    "applied" => Outcome::Applied,
                    "partial" => Outcome::Partial,
                    "refused" => Outcome::Rejected,
                    _ => Outcome::Failed,
                };
                report.kinds = kinds(&reply["imported"]);
                report.applied = report.kinds.iter().map(|(_, count)| count).sum();
                report.skipped = reply["skipped_declared"].as_u64().unwrap_or(0)
                    + reply["skipped_matched"].as_u64().unwrap_or(0);
                report.rejected = reply["debug_file"]["problem_count"].as_u64().unwrap_or(0);
                match report.outcome {
                    Outcome::Partial => {
                        let problems = strings(&reply["debug_file"]["problems"]);
                        report.reason = Some(match problems.first() {
                            Some(first) => {
                                sentence(&format!("Parts of the file could not be read ({first})"))
                            }
                            None => "Parts of the file could not be read.".to_owned(),
                        });
                        report.detail.extend(problems.into_iter().skip(1));
                    }
                    Outcome::Rejected => {
                        report.can_override = true;
                        report.reason = Some(match reply["reason"].as_str() {
                            Some(why) => sentence(&format!("It does not match this binary: {why}")),
                            None => "It does not match this binary.".to_owned(),
                        });
                        let identity = |value: &Value| match (
                            value["pdb_guid"].as_str(),
                            value["pdb_age"].as_u64(),
                        ) {
                            (Some(guid), Some(age)) => Some(format!("PDB {guid}, age {age}")),
                            _ => value["build_id"]
                                .as_str()
                                .map(|id| format!("build ID {id}")),
                        };
                        if let (Some(binary), Some(file)) = (
                            identity(&reply["binary_identity"]),
                            identity(&reply["file_identity"]),
                        ) {
                            report
                                .detail
                                .push(format!("The binary expects {binary}; the file is {file}."));
                        }
                    }
                    Outcome::Failed => report.reason = message.or(Some(fallback(status))),
                    _ => {}
                }
                if reply["forced"].is_string() {
                    report.detail.push(
                        "Loaded although the identity did not match: every entry is marked forced."
                            .to_owned(),
                    );
                }
            }
            Write::Signatures => {
                report.outcome = match status {
                    "complete" => Outcome::Applied,
                    "partial" => Outcome::Partial,
                    "no_sets" | "unsupported" => Outcome::Rejected,
                    _ => Outcome::Failed,
                };
                let counts = &reply["counts"];
                let count = |key: &str| counts[key].as_u64().unwrap_or(0);
                let matched =
                    count("matched_high") + count("matched_medium") + count("matched_low");
                report.applied = count("shown");
                report.skipped = (matched + count("ambiguous")).saturating_sub(report.applied);
                report.rejected = count("rejected_by_reference");
                if report.applied > 0 {
                    report
                        .kinds
                        .push(("library names".to_owned(), report.applied));
                }
                if report.outcome == Outcome::Applied && report.applied == 0 {
                    report.outcome = Outcome::Unchanged;
                }
                match report.outcome {
                    Outcome::Partial => {
                        let partial = strings(&reply["partial"]);
                        report.reason = Some(if partial.iter().any(|part| part == "time_limit") {
                            "Matching stopped at its time limit.".to_owned()
                        } else {
                            "The function index is not complete yet.".to_owned()
                        });
                    }
                    Outcome::Rejected | Outcome::Failed => {
                        report.reason = message.or(Some(fallback(status)));
                    }
                    _ => {}
                }
                let names: Vec<String> = reply["shown"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|row| {
                        Some(format!(
                            "{} {}",
                            row["address"].as_str()?,
                            row["name"].as_str()?
                        ))
                    })
                    .collect();
                if !names.is_empty() {
                    report.detail.push(format!("Named: {}", names.join(", ")));
                }
            }
        }
        report.reason = report.reason.as_deref().map(text::display_label);
        for line in &mut report.detail {
            *line = super::text::line(line);
        }
        report
    }

    /// A write whose call failed before the engine answered it.
    pub fn failed(write: Write, reason: &str) -> Report {
        Report {
            write,
            outcome: Outcome::Failed,
            applied: 0,
            skipped: 0,
            rejected: 0,
            kinds: Vec::new(),
            reason: Some(sentence(reason)),
            detail: Vec::new(),
            can_override: false,
            revision: None,
            names: Vec::new(),
        }
    }

    /// One line for the flash and the Log. `subject` names the input file
    /// ("names.idc"); library signatures have none.
    pub fn line(&self, subject: Option<&str>) -> String {
        let subject = match (self.write, subject) {
            (Write::Signatures, _) | (_, None) => "library signatures".to_owned(),
            (_, Some(name)) => name.to_owned(),
        };
        if self.outcome.wrote() || self.outcome == Outcome::Unchanged {
            let partial = if self.outcome == Outcome::Partial {
                " (partial)"
            } else {
                ""
            };
            format!(
                "{} {subject}{partial}: {} applied, {} skipped, {} rejected",
                self.write.done(),
                text::grouped(self.applied),
                text::grouped(self.skipped),
                text::grouped(self.rejected),
            )
        } else {
            let reason = self.reason.as_deref().unwrap_or("The engine refused it.");
            let subject = if self.write == Write::Signatures {
                "Library signatures were".to_owned()
            } else {
                format!("{subject} was")
            };
            format!("{subject} not {}. {reason}", self.write.participle())
        }
    }

    /// The Log's lines: [`Self::line`], what was applied by kind, the
    /// reason of a partial write and the details.
    pub fn log_lines(&self, subject: Option<&str>) -> Vec<String> {
        let mut lines = vec![self.line(subject)];
        if !self.kinds.is_empty() {
            let kinds: Vec<String> = self
                .kinds
                .iter()
                .map(|(kind, count)| format!("{kind} {}", text::grouped(*count)))
                .collect();
            let revision = self
                .revision
                .filter(|_| self.outcome.wrote())
                .map(|revision| format!(" at annotation revision {revision}"))
                .unwrap_or_default();
            lines.push(format!("  applied{revision}: {}", kinds.join(", ")));
        }
        if self.outcome == Outcome::Partial
            && let Some(reason) = &self.reason
        {
            lines.push(format!("  {reason}"));
        }
        lines.extend(self.detail.iter().map(|line| format!("  {line}")));
        lines
    }
}

/// An export File offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Export {
    /// Every saved annotation, as File > Import Annotations… reads it.
    Annotations,
    /// An IDAPython script (IDA 7.4 and later).
    IdaPython,
    /// A Ghidra script (Java).
    GhidraScript,
    /// An MSVC-layout MAP file.
    Map,
    /// An nm-style symbol list.
    Symbols,
    /// CSV: address, name, kind, end, comments, prototype, data type.
    Csv,
}

impl Export {
    /// The formats Export for IDA/Ghidra offers, in its submenu order.
    pub const INTEROP: [Export; 5] = [
        Export::IdaPython,
        Export::GhidraScript,
        Export::Map,
        Export::Symbols,
        Export::Csv,
    ];

    pub fn tool(self) -> &'static str {
        match self {
            Export::Annotations => "export_annotations",
            _ => "interop_export",
        }
    }

    /// The engine's format name; also the menu item's ID.
    pub fn id(self) -> &'static str {
        match self {
            Export::Annotations => "annotations",
            Export::IdaPython => "idapython",
            Export::GhidraScript => "ghidra_script",
            Export::Map => "map",
            Export::Symbols => "symbols",
            Export::Csv => "csv",
        }
    }

    pub fn from_id(id: &str) -> Option<Export> {
        [Export::Annotations]
            .into_iter()
            .chain(Export::INTEROP)
            .find(|export| export.id() == id)
    }

    /// The submenu entry and the save dialog's file type.
    pub fn label(self) -> &'static str {
        match self {
            Export::Annotations => "Zword Annotations",
            Export::IdaPython => "IDAPython Script…",
            Export::GhidraScript => "Ghidra Script…",
            Export::Map => "MAP File…",
            Export::Symbols => "Symbol List…",
            Export::Csv => "CSV…",
        }
    }

    /// The file type's name in the save dialog.
    pub fn kind(self) -> &'static str {
        match self {
            Export::Annotations => "Zword annotations",
            Export::IdaPython => "IDAPython script",
            Export::GhidraScript => "Ghidra script",
            Export::Map => "MAP file",
            Export::Symbols => "Symbol list",
            Export::Csv => "CSV",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Export::Annotations => "json",
            Export::IdaPython => "py",
            Export::GhidraScript => "java",
            Export::Map => "map",
            Export::Symbols => "txt",
            Export::Csv => "csv",
        }
    }

    /// The name the save dialog suggests for the binary `stem`. A Ghidra
    /// script must be saved under its class name.
    pub fn file_name(self, stem: &str) -> String {
        match self {
            Export::GhidraScript => "ZwordAnnotations.java".to_owned(),
            Export::Annotations => format!("{stem}.annotations.json"),
            _ => format!("{stem}.{}", self.extension()),
        }
    }

    /// The arguments of one page, from `offset` at `revision` (the first
    /// page's, once known).
    pub fn arguments(self, binary_id: &str, offset: usize, revision: Option<u64>) -> Value {
        let mut arguments = json!({ "binary_id": binary_id, "offset": offset });
        if self != Export::Annotations {
            arguments["format"] = json!(self.id());
        }
        if let Some(revision) = revision {
            arguments["revision"] = json!(revision);
        }
        arguments
    }

    /// The pages joined into the file's bytes: one annotations document
    /// (the first page's header with every page's entries, as
    /// `import_annotations` reads it) or the pages' text one after another.
    pub fn join(self, pages: &[ExportPage]) -> Result<Vec<u8>, String> {
        let first = pages.first().ok_or("the export returned no page")?;
        match self {
            Export::Annotations => {
                let mut document = first.header.clone();
                let entries: Vec<Value> = pages
                    .iter()
                    .flat_map(|page| page.entries.iter().cloned())
                    .collect();
                if let Value::Object(object) = &mut document {
                    object.remove("next_offset");
                    object.remove("offset");
                    object.insert("entry_count".into(), json!(entries.len()));
                    object.insert("entries".into(), Value::Array(entries));
                }
                let mut bytes = serde_json::to_vec_pretty(&document)
                    .map_err(|error| format!("the document could not be written ({error})"))?;
                bytes.push(b'\n');
                Ok(bytes)
            }
            _ => Ok(pages
                .iter()
                .flat_map(|page| page.text.as_bytes().iter().copied())
                .collect()),
        }
    }

    /// One line for the flash and the Log once the file is written.
    pub fn line(self, pages: &[ExportPage], file: &str) -> String {
        let entries: u64 = match self {
            Export::Annotations => pages.iter().map(|page| page.entries.len() as u64).sum(),
            _ => pages.iter().map(|page| page.written).sum(),
        };
        let skipped: u64 = pages.iter().map(|page| page.not_exported).sum();
        let what = text::counted(entries as usize, "annotation", "annotations");
        let left = if skipped > 0 {
            format!(" ({} not exported)", text::grouped(skipped))
        } else {
            String::new()
        };
        format!("Exported {what} to {file}{left}")
    }
}

/// One page of an export.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExportPage {
    /// The reply without its entries or text (the document's header).
    pub header: Value,
    pub entries: Vec<Value>,
    pub text: String,
    pub revision: Option<u64>,
    pub next_offset: Option<usize>,
    /// Annotations the page wrote (interop formats).
    pub written: u64,
    /// Annotations the format cannot carry (variable names, notes, tags).
    pub not_exported: u64,
}

impl ExportPage {
    pub fn parse(export: Export, reply: &Value) -> Result<ExportPage, String> {
        let status = reply["status"].as_str();
        let complete = match export {
            Export::Annotations => reply["format"] == "zword-annotations",
            _ => status == Some("complete"),
        };
        if !complete || status == Some("failed") {
            return Err(reply["message"]
                .as_str()
                .map(plain)
                .unwrap_or_else(|| "The engine returned no export.".to_owned()));
        }
        let mut header = reply.clone();
        let entries = match header.get_mut("entries").map(Value::take) {
            Some(Value::Array(entries)) => entries,
            _ if export == Export::Annotations => {
                return Err("The export has no entries.".to_owned());
            }
            _ => Vec::new(),
        };
        let text = header
            .get_mut("text")
            .map(Value::take)
            .and_then(|text| text.as_str().map(str::to_owned))
            .unwrap_or_default();
        if let Value::Object(object) = &mut header {
            object.remove("entries");
            object.remove("text");
            // Context the engine adds to every answer, not the document's.
            for key in ["image_selection", "input", "untrusted_text"] {
                object.remove(key);
            }
        }
        Ok(ExportPage {
            revision: reply["revision"].as_u64(),
            next_offset: reply["next_offset"].as_u64().map(|next| next as usize),
            written: total(&reply["written"]),
            not_exported: total(&reply["not_exported"]),
            header,
            entries,
            text,
        })
    }
}

/// The input of File > Import Annotations…: a JSON document and how many
/// entries it holds.
pub fn read_document(bytes: &[u8]) -> Result<(Value, u64), String> {
    let document: Value = serde_json::from_slice(bytes)
        .map_err(|error| format!("The file is not JSON ({error})."))?;
    if !document.is_object() {
        return Err("The file is not a Zword annotations export.".to_owned());
    }
    let entries = document["entries"].as_array().map_or(0, Vec::len) as u64;
    Ok((document, entries))
}

/// An engine message in plain words: tool arguments it suggests ("pass
/// allow_other_binary to import anyway") are left out, since the GUI offers
/// its own buttons, and the first letter is upper case.
pub fn plain(message: &str) -> String {
    if message.contains("format was not recognized") {
        return "The format was not recognized. Zword reads IDA .idc scripts and .map files, \
                Ghidra XML exports, nm-style symbol lists and CSV."
            .to_owned();
    }
    if message.contains("within the MCP import root") {
        return "The engine could not open the staged copy of the file.".to_owned();
    }
    let api = |clause: &str| {
        let lower = clause.trim().to_ascii_lowercase();
        lower.starts_with("pass ")
            || lower.contains(" pass ")
            || lower.starts_with("check the binary and image_base")
            || clause.split_whitespace().any(|word| {
                let word = word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
                word.contains('_')
                    && word.chars().all(|c| c.is_ascii_lowercase() || c == '_')
                    && word.len() > 3
            })
    };
    let mut sentences = Vec::new();
    for sentence in message.split(". ") {
        let clauses: Vec<&str> = sentence
            .split([';', ':'])
            .map(str::trim)
            .filter(|clause| !clause.is_empty() && !api(clause))
            .collect();
        if !clauses.is_empty() {
            sentences.push(text::sentence_case(&clauses.join(": ")));
        }
    }
    let kept = if sentences.is_empty() {
        message.trim().to_owned()
    } else {
        sentences.join(". ")
    };
    text::display_label(&sentence(&prose(&kept)))
}

/// Engine text as prose: Markdown code spans in quotation marks and "..."
/// as an ellipsis.
fn prose(text: &str) -> String {
    let mut open = false;
    let quoted: String = text
        .chars()
        .map(|c| match c {
            '`' => {
                open = !open;
                if open { '“' } else { '”' }
            }
            c => c,
        })
        .collect();
    text::ellipsize_dots(&quoted)
}

/// `text` with an upper-case first letter and a final full stop.
fn sentence(text: &str) -> String {
    let text = text::sentence_case(text.trim().trim_end_matches('.'));
    if text.is_empty() {
        text
    } else {
        format!("{text}.")
    }
}

/// The reason for a status with no message.
fn fallback(status: &str) -> String {
    if status.is_empty() {
        "The engine gave no answer.".to_owned()
    } else {
        format!("The engine answered “{status}”.")
    }
}

/// "fa99ce51…" for a 64-digit ID.
fn short_id(id: &str) -> String {
    let id = id.trim();
    match id.get(..8) {
        Some(head) if id.len() > 8 => format!("{head}{}", text::ELLIPSIS),
        _ => id.to_owned(),
    }
}

/// A `{kind: count}` object as rows, largest first, with readable kinds.
fn kinds(value: &Value) -> Vec<(String, u64)> {
    let mut rows: Vec<(String, u64)> = counts(value)
        .into_iter()
        .filter(|(_, count)| *count > 0)
        .map(|(kind, count)| (kind_label(&kind), count))
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    rows
}

/// "function_signature" → "function signatures".
fn kind_label(kind: &str) -> String {
    let words = kind.trim_start_matches("type.").replace(['_', '.'], " ");
    match words.as_str() {
        "struct" | "union" | "enum" | "typedef" | "global" | "variable" => format!("{words}s"),
        _ if words.ends_with("name")
            || words.ends_with("comment")
            || words.ends_with("signature") =>
        {
            format!("{words}s")
        }
        _ => words,
    }
}

fn counts(value: &Value) -> Vec<(String, u64)> {
    value
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(key, count)| Some((text::display_label(key), count.as_u64()?)))
        .collect()
}

/// The sum of a `{key: count}` object's counts.
fn total(value: &Value) -> u64 {
    counts(value).iter().map(|(_, count)| count).sum()
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item.as_str().map(text::display_label))
        .collect()
}

fn strings_at(value: &Value, key: &str) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item[key].as_str().map(text::display_label))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "fa99ce51da3a4a6f78970656029e3b9f63340c600aab105f155f5a7cff497504";

    #[test]
    fn writes_name_their_input_and_override() {
        let staged = Input::Staged("import-abc.idc".into());
        let interop = arguments(Write::Interop, ID, &staged, false);
        assert_eq!(interop["file"], "import-abc.idc");
        assert_eq!(interop["by"], "user");
        assert_eq!(interop["allow_other_binary"], false);
        assert!(interop.get("text").is_none());
        let inline = arguments(Write::Interop, ID, &Input::Text("0x10,f\n".into()), true);
        assert_eq!(inline["text"], "0x10,f\n");
        assert_eq!(inline["allow_other_binary"], true);
        let debug = arguments(
            Write::DebugInfo,
            ID,
            &Input::Staged("import-x.pdb".into()),
            true,
        );
        assert_eq!(debug["debug_path"], "import-x.pdb");
        assert_eq!(debug["force"], true);
        let document = arguments(
            Write::Annotations,
            ID,
            &Input::Document(json!({"format": "zword-annotations"})),
            false,
        );
        assert_eq!(document["document"]["format"], "zword-annotations");
        assert_eq!(document["mode"], "merge");
        let signatures = arguments(Write::Signatures, ID, &Input::Nothing, false);
        assert_eq!(signatures["binary_id"], ID);
        assert!(signatures.get("force").is_none());
    }

    #[test]
    fn an_interop_import_counts_applied_skipped_and_rejected() {
        let reply = json!({
            "status": "applied", "revision": 4,
            "written": {"function_name": 3, "address_comment": 1},
            "skipped": {"generated_name": 2, "existing": 1},
            "read": {"items": 9, "ignored": {"unknown_line": 2}, "ignored_other": 0},
            "partial": [],
        });
        let report = Report::parse(Write::Interop, &reply, None);
        assert_eq!(report.outcome, Outcome::Applied);
        assert_eq!((report.applied, report.skipped, report.rejected), (4, 3, 2));
        assert_eq!(report.kinds[0], ("function names".to_owned(), 3));
        assert_eq!(
            report.line(Some("names.idc")),
            "Imported names.idc: 4 applied, 3 skipped, 2 rejected"
        );
        let log = report.log_lines(Some("names.idc"));
        assert_eq!(
            log[1],
            "  applied at annotation revision 4: function names 3, address comments 1"
        );
    }

    #[test]
    fn a_file_of_another_binary_is_refused_in_plain_words() {
        let reply = json!({
            "status": "rejected", "reason": "wrong_binary",
            "message": "The file does not look like it belongs to this binary: 2 of 2 addresses fall outside the image after the address mapping. Nothing was imported; check the binary and image_base, or pass allow_other_binary to import anyway.",
            "read": {"items": 2, "ignored": {}, "ignored_other": 0},
            "verification": {"reasons": ["2 of 2 addresses fall outside the image after the address mapping"]},
        });
        let report = Report::parse(Write::Interop, &reply, None);
        assert_eq!(report.outcome, Outcome::Rejected);
        assert!(report.can_override);
        assert_eq!(report.rejected, 2);
        assert_eq!(
            report.line(Some("other.csv")),
            "other.csv was not imported. It does not look like a file of this binary: \
             2 of 2 addresses fall outside the image after the address mapping."
        );
        assert!(
            !report
                .line(Some("other.csv"))
                .contains("allow_other_binary")
        );
    }

    #[test]
    fn an_unknown_format_says_what_is_read() {
        let reply = json!({
            "status": "failed",
            "message": "the file could not be read: the format was not recognized: pass format (idc, map, ghidra_xml, symbols or csv)",
        });
        let report = Report::parse(Write::Interop, &reply, None);
        assert_eq!(report.outcome, Outcome::Failed);
        assert!(!report.can_override);
        let reason = report.reason.unwrap();
        assert!(
            reason.starts_with("The format was not recognized."),
            "{reason}"
        );
        assert!(reason.contains(".idc"));
    }

    #[test]
    fn annotation_imports_count_outcomes_and_explain_refusals() {
        let applied =
            json!({"status": "applied", "revision": 2, "outcomes": {"changed": 1, "unchanged": 2}});
        let report = Report::parse(Write::Annotations, &applied, Some(3));
        assert_eq!((report.applied, report.skipped, report.rejected), (1, 2, 0));
        assert_eq!(report.outcome, Outcome::Applied);
        let unchanged = json!({"status": "unchanged", "outcomes": {"unchanged": 3}});
        let report = Report::parse(Write::Annotations, &unchanged, Some(3));
        assert_eq!(report.outcome, Outcome::Unchanged);
        assert_eq!(
            report.line(Some("ls.json")),
            "Imported ls.json: 0 applied, 3 skipped, 0 rejected"
        );
        let other = json!({"status": "rejected", "message": format!("the document holds the annotations of binary {ID}; pass allow_other_binary to apply them to 1328 (addresses are kept as they are)")});
        let report = Report::parse(Write::Annotations, &other, Some(3));
        assert_eq!(report.outcome, Outcome::Rejected);
        assert!(report.can_override);
        assert_eq!(report.rejected, 3);
        assert_eq!(
            report.reason.as_deref(),
            Some("The file holds the annotations of another binary (fa99ce51…).")
        );
        let foreign = json!({"status": "rejected", "message": "the document is not a zword-annotations document of version 1"});
        let report = Report::parse(Write::Annotations, &foreign, Some(0));
        assert!(!report.can_override);
        assert_eq!(
            report.reason.as_deref(),
            Some("The file is not a Zword annotations export.")
        );
        assert!(
            read_document(b"not json")
                .unwrap_err()
                .starts_with("The file is not JSON")
        );
        assert_eq!(read_document(br#"{"entries": [{}, {}]}"#).unwrap().1, 2);
    }

    #[test]
    fn debug_names_come_from_debug_info_signatures_only() {
        let page = json!({
            "rows": [
                {"address": "0x140001000", "kind": "function_signature", "name": "add",
                 "source": "debug_info"},
                {"address": "0x140001030", "kind": "function_signature", "name": "scale",
                 "source": "declared"},
                {"address": "0x1400010e0", "kind": "function_signature", "name": " ",
                 "source": "debug_info"},
                {"address": "bad", "kind": "function_signature", "name": "x",
                 "source": "debug_info"},
            ],
            "next_offset": 4,
        });
        assert_eq!(
            debug_names(&page),
            (vec![DebugName::new(0x1_4000_1000, "add")], Some(4))
        );
        assert_eq!(
            debug_names(&json!({"status": "failed"})),
            (Vec::new(), None)
        );
        assert_eq!(
            signature_arguments("ab", 4),
            json!({"binary_id": "ab", "kind": "signature", "offset": 4})
        );
    }

    #[test]
    fn a_debug_file_reports_counts_or_its_identity() {
        let applied = json!({
            "status": "applied", "revision": 1,
            "imported": {"function_signature": 4, "global": 9, "struct": 5},
            "debug_file": {"problem_count": 0, "problems": []},
        });
        let report = Report::parse(Write::DebugInfo, &applied, None);
        assert_eq!(
            (report.applied, report.skipped, report.rejected),
            (18, 0, 0)
        );
        assert_eq!(
            report.line(Some("t64.pdb")),
            "Loaded t64.pdb: 18 applied, 0 skipped, 0 rejected"
        );
        assert_eq!(report.kinds[0], ("globals".to_owned(), 9));
        assert!(
            report
                .kinds
                .contains(&("function signatures".to_owned(), 4))
        );
        let refused = json!({
            "status": "refused",
            "reason": "the PDB GUID differs from the PE's CodeView record",
            "binary_identity": {"pdb_guid": "6A04", "pdb_age": 1},
            "file_identity": {"pdb_guid": "1721", "pdb_age": 1},
            "message": "The debug file does not match this binary, so nothing was imported. Pass force true to import it anyway; the import is then marked forced.",
        });
        let report = Report::parse(Write::DebugInfo, &refused, None);
        assert_eq!(report.outcome, Outcome::Rejected);
        assert!(report.can_override);
        assert_eq!(
            report.line(Some("c64.pdb")),
            "c64.pdb was not loaded. It does not match this binary: \
             the PDB GUID differs from the PE's CodeView record."
        );
        assert_eq!(
            report.detail,
            ["The binary expects PDB 6A04, age 1; the file is PDB 1721, age 1."]
        );
        let unsupported = json!({"status": "unsupported", "message": "a PDB describes a PE image; this binary is macho"});
        let report = Report::parse(Write::DebugInfo, &unsupported, None);
        assert_eq!(report.outcome, Outcome::Failed);
        assert_eq!(
            report.reason.as_deref(),
            Some("A PDB describes a PE image: this binary is macho.")
        );
    }

    #[test]
    fn library_signatures_count_names_and_explain_no_sets() {
        let complete = json!({
            "status": "complete", "revision": 3,
            "counts": {"matched_high": 10, "matched_medium": 2, "matched_low": 3, "ambiguous": 4,
                       "rejected_by_reference": 1, "shown": 11},
            "shown": [{"address": "0x401000", "name": "memcpy"}],
        });
        let report = Report::parse(Write::Signatures, &complete, None);
        assert_eq!(
            (report.applied, report.skipped, report.rejected),
            (11, 8, 1)
        );
        assert_eq!(
            report.line(None),
            "Applied library signatures: 11 applied, 8 skipped, 1 rejected"
        );
        assert_eq!(report.detail, ["Named: 0x401000 memcpy"]);
        let none = json!({"status": "no_sets", "message": "No signature set fits this binary. Build sets from the libraries it links with `zword libsig-build --store <store> <library.a>...` (or --system for the libraries installed here), then apply again."});
        let report = Report::parse(Write::Signatures, &none, None);
        assert_eq!(report.outcome, Outcome::Rejected);
        assert!(!report.can_override);
        assert!(
            report.line(None).starts_with(
                "Library signatures were not applied. No signature set fits this binary."
            ),
            "{}",
            report.line(None)
        );
        assert!(
            report
                .line(None)
                .contains("with “zword libsig-build --store <store> <library.a>…” (or"),
            "{}",
            report.line(None)
        );
    }

    #[test]
    fn exports_page_and_join() {
        let first = json!({
            "format": "zword-annotations", "version": 1, "binary_id": ID, "revision": 5,
            "entries": [{"kind": "function_name", "key": "0x10", "value": "a"}],
            "entry_count": 1, "next_offset": 1, "image_selection": {"x": 1},
        });
        let second = json!({
            "format": "zword-annotations", "version": 1, "binary_id": ID, "revision": 5,
            "entries": [{"kind": "function_name", "key": "0x20", "value": "b"}],
            "next_offset": null,
        });
        let pages = [
            ExportPage::parse(Export::Annotations, &first).unwrap(),
            ExportPage::parse(Export::Annotations, &second).unwrap(),
        ];
        assert_eq!(pages[0].next_offset, Some(1));
        assert_eq!(pages[1].next_offset, None);
        let bytes = Export::Annotations.join(&pages).unwrap();
        let (document, entries) = read_document(&bytes).unwrap();
        assert_eq!(entries, 2);
        assert_eq!(document["binary_id"], ID);
        assert!(document.get("next_offset").is_none());
        assert!(document.get("image_selection").is_none());
        assert_eq!(document["entry_count"], 2);
        assert_eq!(
            Export::Annotations.line(&pages, "ls.annotations.json"),
            "Exported 2 annotations to ls.annotations.json"
        );
        let arguments = Export::Annotations.arguments(ID, 1, Some(5));
        assert_eq!(arguments["revision"], 5);
        assert!(arguments.get("format").is_none());

        let script = json!({"status": "complete", "text": "# a\n", "written": {"function_name": 2},
            "not_exported": {"variable_name": 1}, "next_offset": null, "revision": 0});
        let page = ExportPage::parse(Export::IdaPython, &script).unwrap();
        assert_eq!(
            Export::IdaPython.join(std::slice::from_ref(&page)).unwrap(),
            b"# a\n"
        );
        assert_eq!(
            Export::IdaPython.line(&[page], "ls.py"),
            "Exported 2 annotations to ls.py (1 not exported)"
        );
        assert_eq!(
            Export::IdaPython.arguments(ID, 0, None)["format"],
            "idapython"
        );
        assert_eq!(
            Export::GhidraScript.file_name("ls"),
            "ZwordAnnotations.java"
        );
        assert_eq!(Export::Csv.file_name("ls"), "ls.csv");
        for export in Export::INTEROP {
            assert_eq!(Export::from_id(export.id()), Some(export));
        }
        let failed = json!({"status": "failed", "message": "bad format"});
        assert_eq!(
            ExportPage::parse(Export::Map, &failed).unwrap_err(),
            "Bad format."
        );
    }

    #[test]
    fn plain_messages_drop_tool_arguments() {
        assert_eq!(
            plain(
                "The debug file does not match this binary, so nothing was imported. Pass force true to import it anyway; the import is then marked forced."
            ),
            "The debug file does not match this binary, so nothing was imported. The import is then marked forced."
        );
        assert_eq!(plain("something broke"), "Something broke.");
        assert_eq!(
            plain("could not open a regular file within the MCP import root (/x)"),
            "The engine could not open the staged copy of the file."
        );
    }
}
