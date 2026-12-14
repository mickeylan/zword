// theme-lint: 0
//! Typed requests and replies for `diff_binaries`: two builds of one
//! program compared function by function.
//!
//! The engine prepares function indexes, per-function features and the
//! match within `budget_ms` and answers `preparing` until they are saved;
//! the call is then repeated (the worker does, see `worker::diff`). Lists
//! (`changed`, `identical`, `added`, `removed`, `unmatched`) page rows;
//! `pair` names one matched pair by a function of one build and answers
//! the blocks, calls, strings and constants that differ and a line diff of
//! both pseudocode texts (with addresses normalised), paged over hunk
//! lines.
//!
//! The code bytes, symbol and import names and string bytes are observed.
//! Function extents, every match with its basis, confidence and
//! similarity, the classification and the pseudocode are inferred.

use serde_json::{Value, json};

use super::tools::{Status, hex, malformed_rows, parse_address, parse_rows, reply_message};

pub const TOOL: &str = "diff_binaries";
/// Rows a list page (the engine allows 256).
pub const ROW_PAGE: usize = 256;
/// Hunk lines a pair page (the engine allows 256).
pub const LINE_PAGE: usize = 256;
/// How long one call may prepare before it answers `preparing`: short, so
/// the view's progress moves.
pub const BUDGET_MS: u64 = 1500;

// ---- Builds and lists -------------------------------------------------------

/// One of the two builds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Which {
    #[default]
    Old,
    New,
}

impl Which {
    pub fn label(self) -> &'static str {
        match self {
            Which::Old => "Old",
            Which::New => "New",
        }
    }

    pub fn wire(self) -> &'static str {
        match self {
            Which::Old => "old",
            Which::New => "new",
        }
    }

    pub fn other(self) -> Which {
        match self {
            Which::Old => Which::New,
            Which::New => Which::Old,
        }
    }
}

/// The lists of a diff, in the order the view shows them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DiffList {
    /// Matched pairs whose code differs, least similar first.
    #[default]
    Changed,
    /// Matched pairs with the same code and references.
    Identical,
    /// Functions only in the new build.
    Added,
    /// Functions only in the old build.
    Removed,
    /// Groups of functions with several equally good candidates, never
    /// paired.
    Unmatched,
}

impl DiffList {
    pub const ALL: [DiffList; 5] = [
        DiffList::Changed,
        DiffList::Identical,
        DiffList::Added,
        DiffList::Removed,
        DiffList::Unmatched,
    ];

    pub fn label(self) -> &'static str {
        match self {
            DiffList::Changed => "Changed",
            DiffList::Identical => "Identical",
            DiffList::Added => "Added",
            DiffList::Removed => "Removed",
            DiffList::Unmatched => "Ambiguous",
        }
    }

    pub fn view(self) -> &'static str {
        match self {
            DiffList::Changed => "changed",
            DiffList::Identical => "identical",
            DiffList::Added => "added",
            DiffList::Removed => "removed",
            DiffList::Unmatched => "unmatched",
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }

    /// The rows the counts give this list.
    pub fn count(self, counts: &Counts) -> usize {
        match self {
            DiffList::Changed => counts.changed,
            DiffList::Identical => counts.identical,
            DiffList::Added => counts.added,
            DiffList::Removed => counts.removed,
            DiffList::Unmatched => counts.ambiguous_groups,
        }
    }

    /// The noun of a row, one and many.
    pub fn noun(self) -> (&'static str, &'static str) {
        match self {
            DiffList::Changed => ("changed pair", "changed pairs"),
            DiffList::Identical => ("identical pair", "identical pairs"),
            DiffList::Added => ("added function", "added functions"),
            DiffList::Removed => ("removed function", "removed functions"),
            DiffList::Unmatched => ("ambiguous group", "ambiguous groups"),
        }
    }

    /// The build a function-only list's rows belong to.
    pub fn side(self) -> Option<Which> {
        match self {
            DiffList::Added => Some(Which::New),
            DiffList::Removed => Some(Which::Old),
            _ => None,
        }
    }

    /// What the list's empty state says.
    pub fn empty(self) -> &'static str {
        match self {
            DiffList::Changed => "No matched function changed.",
            DiffList::Identical => "No matched function is identical.",
            DiffList::Added => "No function is only in the new build.",
            DiffList::Removed => "No function is only in the old build.",
            DiffList::Unmatched => "No function has several equally good candidates.",
        }
    }
}

/// The arguments of one list page.
pub fn list_arguments(old: &str, new: &str, list: DiffList, offset: usize) -> Value {
    json!({
        "old_binary_id": old,
        "new_binary_id": new,
        "view": list.view(),
        "offset": offset,
        "limit": ROW_PAGE,
        "budget_ms": BUDGET_MS,
    })
}

/// The arguments of one page of the pair that `function` (an address in
/// the `side` build) belongs to.
pub fn pair_arguments(old: &str, new: &str, function: u64, side: Which, offset: usize) -> Value {
    json!({
        "old_binary_id": old,
        "new_binary_id": new,
        "view": "pair",
        "function": hex(function),
        "side": side.wire(),
        "offset": offset,
        "limit": LINE_PAGE,
        "budget_ms": BUDGET_MS,
    })
}

// ---- Rows --------------------------------------------------------------------

/// A function of one build, as a diff row names it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FunctionRef {
    pub address: u64,
    /// The engine's name (a symbol, an export, an import thunk's import).
    pub name: Option<String>,
    /// The name is the engine's own, not from a table of the file.
    pub name_inferred: bool,
    pub import_thunk: bool,
}

impl FunctionRef {
    pub fn parse(value: &Value) -> Option<Self> {
        Some(Self {
            address: parse_address(&value["address"])?,
            name: value["name"]
                .as_str()
                .filter(|name| !name.is_empty())
                .map(super::text::label),
            name_inferred: value["name_inferred"].as_bool().unwrap_or(false),
            import_thunk: value["import_thunk"].as_bool().unwrap_or(false),
        })
    }

    /// The engine's name, else `sub_<address>`.
    pub fn display(&self) -> String {
        self.name
            .clone()
            .unwrap_or_else(|| format!("sub_{:x}", self.address))
    }
}

/// A matched pair.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PairRow {
    pub old: FunctionRef,
    pub new: FunctionRef,
    pub identical: bool,
    /// Thousandths: 1000 is the same code.
    pub similarity: u16,
    /// Thousandths.
    pub confidence: u16,
    /// How the pair was matched: name, import_thunk, exact_code, structure.
    pub basis: String,
    /// What differs: instructions, call_targets, strings, constants, size.
    pub changes: Vec<String>,
    /// For a structural match, what supports it.
    pub evidence: Vec<String>,
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(super::text::label)
                .collect()
        })
        .unwrap_or_default()
}

fn thousandths(value: &Value) -> u16 {
    value.as_u64().unwrap_or(0).min(1000) as u16
}

impl PairRow {
    pub fn parse(value: &Value) -> Option<Self> {
        Some(Self {
            old: FunctionRef::parse(&value["old"])?,
            new: FunctionRef::parse(&value["new"])?,
            identical: value["class"] == "identical",
            similarity: thousandths(&value["similarity"]),
            confidence: thousandths(&value["confidence"]),
            basis: super::text::label(value["basis"].as_str().unwrap_or_default()),
            changes: strings(&value["changes"]),
            evidence: strings(&value["evidence"]),
        })
    }

    pub fn side(&self, which: Which) -> &FunctionRef {
        match which {
            Which::Old => &self.old,
            Which::New => &self.new,
        }
    }

    /// "66.6%".
    pub fn similarity_text(&self) -> String {
        per_mille(self.similarity)
    }

    /// The basis in words: "Name", "Import thunk", "Same code",
    /// "Structure".
    pub fn basis_label(&self) -> String {
        basis_label(&self.basis)
    }

    /// "instructions, call targets, size".
    pub fn changes_text(&self) -> String {
        self.changes
            .iter()
            .map(|change| change.replace('_', " "))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// What the match rests on, for a tooltip: every value is inferred.
    pub fn tip(&self) -> String {
        let mut tip = format!(
            "Inferred match: {} basis, confidence {}, similarity {}",
            self.basis_label().to_lowercase(),
            per_mille(self.confidence),
            self.similarity_text()
        );
        if !self.changes.is_empty() {
            tip.push_str(&format!("\nDiffers in {}", self.changes_text()));
        }
        if !self.evidence.is_empty() {
            let evidence: Vec<String> = self
                .evidence
                .iter()
                .map(|item| item.replace('_', " "))
                .collect();
            tip.push_str(&format!("\nSupported by {}", evidence.join(", ")));
        }
        tip
    }
}

/// Thousandths as a percentage with one decimal: "66.6%".
pub fn per_mille(value: u16) -> String {
    let value = value.min(1000);
    format!("{}.{}%", value / 10, value % 10)
}

/// A basis in words.
pub fn basis_label(basis: &str) -> String {
    match basis {
        "name" => "Name".into(),
        "import_thunk" => "Import thunk".into(),
        "exact_code" => "Same code".into(),
        "structure" => "Structure".into(),
        "" => "Unknown".into(),
        other => crate::theme::text::sentence_case(&other.replace('_', " ")),
    }
}

/// Functions with several equally good candidates in the other build.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Group {
    pub old: Vec<FunctionRef>,
    pub new: Vec<FunctionRef>,
}

impl Group {
    fn parse(value: &Value, skipped: &mut usize) -> Option<Self> {
        let mut side = |list: &Value| {
            let (functions, missing) = parse_rows(
                list.as_array().map_or(&[], Vec::as_slice),
                FunctionRef::parse,
            );
            *skipped += missing;
            functions
        };
        let group = Self {
            old: side(&value["old"]),
            new: side(&value["new"]),
        };
        (!group.old.is_empty() || !group.new.is_empty()).then_some(group)
    }

    pub fn side(&self, which: Which) -> &[FunctionRef] {
        match which {
            Which::Old => &self.old,
            Which::New => &self.new,
        }
    }
}

/// One row of a list.
#[derive(Clone, Debug, PartialEq)]
pub enum DiffRow {
    Pair(PairRow),
    /// An added (new build) or removed (old build) function.
    Function(FunctionRef),
    Group(Group),
}

impl DiffRow {
    /// The row's function in the `which` build: a pair's side, an added
    /// or removed function of that build, a group's first.
    pub fn function(&self, which: Which, list: DiffList) -> Option<&FunctionRef> {
        match self {
            DiffRow::Pair(pair) => Some(pair.side(which)),
            DiffRow::Function(function) => (list.side() == Some(which)).then_some(function),
            DiffRow::Group(group) => group.side(which).first(),
        }
    }
}

/// The counts of a diff.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Counts {
    pub matched: usize,
    pub identical: usize,
    pub changed: usize,
    pub added: usize,
    pub removed: usize,
    pub unmatched_old: usize,
    pub unmatched_new: usize,
    pub ambiguous_groups: usize,
    /// Matched pairs by basis, as the engine names them.
    pub by_basis: Vec<(String, usize)>,
}

impl Counts {
    pub fn parse(value: &Value) -> Option<Self> {
        let count = |key: &str| value[key].as_u64().unwrap_or(0) as usize;
        value.is_object().then(|| Self {
            matched: count("matched"),
            identical: count("identical"),
            changed: count("changed"),
            added: count("added"),
            removed: count("removed"),
            unmatched_old: count("unmatched_old"),
            unmatched_new: count("unmatched_new"),
            ambiguous_groups: count("ambiguous_groups"),
            by_basis: value["by_basis"]
                .as_object()
                .map(|map| {
                    map.iter()
                        .map(|(basis, n)| (basis.clone(), n.as_u64().unwrap_or(0) as usize))
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    /// The matched pairs by basis, for a tooltip: "11 by name, 1 by
    /// structure".
    pub fn basis_line(&self) -> String {
        self.by_basis
            .iter()
            .map(|(basis, n)| format!("{} by {}", n, basis_label(basis).to_lowercase()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// What every answer of a diff says about itself.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiffMeta {
    pub status: Status,
    pub counts: Option<Counts>,
    /// Why the diff is partial (a missing row is then not proof).
    pub partial: Vec<String>,
    /// What is observed, in the engine's words.
    pub observed: Option<String>,
    /// What is inferred.
    pub inferred: Vec<String>,
}

impl DiffMeta {
    pub fn parse(reply: &Value) -> Self {
        Self {
            status: Status::parse(&reply["status"]),
            counts: Counts::parse(&reply["counts"]),
            partial: strings(&reply["partial"]),
            observed: reply["observed"].as_str().map(super::text::label),
            inferred: strings(&reply["inferred"]),
        }
    }

    /// The provenance tooltip: what is observed, what is inferred.
    pub fn provenance(&self) -> String {
        let mut tip = String::from("Matches, similarity and pseudocode are inferred.");
        if !self.inferred.is_empty() {
            tip.push_str("\nInferred: ");
            tip.push_str(&self.inferred.join("; "));
        }
        if let Some(observed) = &self.observed {
            tip.push_str("\nObserved: ");
            tip.push_str(observed);
        }
        tip
    }

    /// The causes of a partial diff, readable: the engine's code before
    /// the colon becomes words.
    pub fn causes(&self) -> Vec<String> {
        self.partial
            .iter()
            .map(|cause| readable_cause(cause))
            .collect()
    }
}

/// "old_function_index_partial: discovery …" → "Old function index
/// partial: discovery …".
pub fn readable_cause(cause: &str) -> String {
    match cause.split_once(':') {
        Some((code, rest)) if !code.contains(' ') => format!(
            "{}:{rest}",
            crate::theme::text::sentence_case(&code.replace('_', " "))
        ),
        _ => cause.to_owned(),
    }
}

/// One list page.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListPage {
    pub meta: DiffMeta,
    pub rows: Vec<DiffRow>,
    pub total: Option<usize>,
    pub offset: usize,
    pub next_offset: Option<usize>,
    /// Rows the engine sent that could not be read.
    pub skipped: usize,
}

/// A list page, or why the two builds cannot be compared.
#[derive(Clone, Debug, PartialEq)]
pub enum ListReply {
    Page(Box<ListPage>),
    Unsupported(String),
}

impl ListReply {
    pub fn parse(list: DiffList, reply: &Value) -> Result<Self, String> {
        let meta = DiffMeta::parse(reply);
        match meta.status {
            Status::Complete | Status::Partial => {}
            Status::Unsupported => {
                return Ok(Self::Unsupported(reply_message(
                    reply,
                    "These builds cannot be compared.",
                )));
            }
            Status::Preparing => return Err("The diff is still preparing.".into()),
            ref status => {
                return Err(reply_message(
                    reply,
                    &format!("The diff answered {}.", status.label()),
                ));
            }
        }
        let Some(raw) = reply["rows"].as_array() else {
            return Err("The diff reply has no rows.".into());
        };
        let mut skipped = 0;
        let rows = raw
            .iter()
            .filter_map(|row| {
                let mut missing = 0;
                let parsed = match list {
                    DiffList::Changed | DiffList::Identical => {
                        PairRow::parse(row).map(DiffRow::Pair)
                    }
                    DiffList::Added | DiffList::Removed => {
                        FunctionRef::parse(row).map(DiffRow::Function)
                    }
                    DiffList::Unmatched => Group::parse(row, &mut missing).map(DiffRow::Group),
                };
                // An entirely malformed group loses its member rows. Don't
                // count the group itself a second time.
                skipped += missing.max(usize::from(parsed.is_none()));
                parsed
            })
            .collect();
        Ok(Self::Page(Box::new(ListPage {
            skipped,
            meta,
            rows,
            total: reply["total"].as_u64().map(|n| n as usize),
            offset: reply["offset"].as_u64().unwrap_or(0) as usize,
            next_offset: reply["next_offset"].as_u64().map(|n| n as usize),
        })))
    }
}

// ---- Preparing ---------------------------------------------------------------

/// How far a `preparing` diff has come.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiffPreparing {
    pub stage: Option<String>,
    pub side: Option<Which>,
    /// 0..=1, when the engine says.
    pub progress: Option<f32>,
}

impl DiffPreparing {
    /// The progress of a `preparing` answer for the builds `old` and
    /// `new` (a function index names its build by ID).
    pub fn parse(reply: &Value, old: &str, new: &str) -> Option<Self> {
        if Status::parse(&reply["status"]) != Status::Preparing {
            return None;
        }
        let preparing = &reply["preparing"];
        let side = match preparing["side"].as_str() {
            Some("old") => Some(Which::Old),
            Some("new") => Some(Which::New),
            _ => match reply["binary_id"].as_str() {
                Some(id) if id == old => Some(Which::Old),
                Some(id) if id == new => Some(Which::New),
                _ => None,
            },
        };
        Some(Self {
            stage: preparing["stage"].as_str().map(super::text::label),
            side,
            progress: preparing["stage_progress"]
                .as_f64()
                .or_else(|| preparing["progress"].as_f64())
                .map(|fraction| fraction.clamp(0.0, 1.0) as f32),
        })
    }

    /// "Preparing the new build's function features · 40%".
    pub fn describe(&self) -> String {
        let what = match self.stage.as_deref() {
            Some("diff_features") => "function features",
            Some("function_index") => "function index",
            Some(other) if !other.is_empty() => return self.with_progress(other.replace('_', " ")),
            _ => "comparison",
        };
        let whose = match self.side {
            Some(Which::Old) => "the old build's ",
            Some(Which::New) => "the new build's ",
            None => "the ",
        };
        self.with_progress(format!("{whose}{what}"))
    }

    fn with_progress(&self, what: String) -> String {
        match self.progress {
            Some(fraction) => format!(
                "Preparing {what} · {}",
                crate::theme::text::percent(fraction)
            ),
            None => format!("Preparing {what}{}", crate::theme::text::ELLIPSIS),
        }
    }
}

// ---- Pairs -------------------------------------------------------------------

/// One line of a pseudocode line diff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HunkLine {
    /// The start of a hunk: the first line of each side in it (1-based).
    Hunk {
        old_line: Option<usize>,
        new_line: Option<usize>,
    },
    Same(String),
    Removed(String),
    Added(String),
}

impl HunkLine {
    pub fn parse(value: &Value) -> Option<Self> {
        let text = || value["text"].as_str().map(super::text::line);
        let line = |key: &str| value[key].as_u64().map(|n| n as usize);
        Some(match value["kind"].as_str()? {
            "hunk" => HunkLine::Hunk {
                old_line: line("old_line"),
                new_line: line("new_line"),
            },
            " " => HunkLine::Same(text()?),
            "-" => HunkLine::Removed(text()?),
            "+" => HunkLine::Added(text()?),
            _ => return None,
        })
    }
}

/// One page of a pair's pseudocode line diff.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HunkPage {
    pub status: Status,
    /// The two texts are the same once addresses are normalised.
    pub equal: bool,
    pub lines: Vec<HunkLine>,
    pub total: Option<usize>,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub old_lines: usize,
    pub new_lines: usize,
    /// The texts were cut at this many lines before the diff.
    pub cut_at: Option<usize>,
    /// Why there is no line diff (too many edits, no text on a side).
    pub message: Option<String>,
    /// Why the diff is partial.
    pub note: Option<String>,
}

impl HunkPage {
    pub fn parse(value: &Value) -> Result<Self, String> {
        let count = |key: &str| value[key].as_u64().unwrap_or(0) as usize;
        let (lines, skipped) = parse_rows(
            value["hunk_lines"].as_array().map_or(&[], Vec::as_slice),
            HunkLine::parse,
        );
        // Later line numbers are derived by counting both sides of each
        // hunk. Never attach incorrect coordinates after a missing line.
        if skipped > 0 {
            return Err(malformed_rows(skipped, "diff line"));
        }
        Ok(Self {
            status: Status::parse(&value["status"]),
            equal: value["equal"].as_bool().unwrap_or(false),
            lines,
            total: value["total"].as_u64().map(|n| n as usize),
            offset: count("offset"),
            next_offset: value["next_offset"].as_u64().map(|n| n as usize),
            lines_added: count("lines_added"),
            lines_removed: count("lines_removed"),
            old_lines: count("old_lines"),
            new_lines: count("new_lines"),
            cut_at: value["lines_cut_at"].as_u64().map(|n| n as usize),
            message: value["message"].as_str().map(super::text::label),
            note: value["note"].as_str().map(super::text::label),
        })
    }
}

/// Items one build has and the other lacks (at most the engine's listing
/// bound of them, out of `total`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Listed {
    pub total: usize,
    pub items: Vec<String>,
}

impl Listed {
    fn parse(value: &Value) -> Self {
        Self {
            total: value["total"].as_u64().unwrap_or(0) as usize,
            items: strings(&value["items"]),
        }
    }
}

/// What differs in the code of a pair, beside the pseudocode.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CodeChanges {
    pub old_blocks: usize,
    pub new_blocks: usize,
    pub unchanged_blocks: usize,
    pub changed_blocks: usize,
    pub added_blocks: usize,
    pub removed_blocks: usize,
    /// Changed blocks: old start, new start, similarity.
    pub block_pairs: Vec<(u64, u64, u16)>,
    pub old_instructions: Option<u64>,
    pub new_instructions: Option<u64>,
    pub calls_added: Listed,
    pub calls_removed: Listed,
    pub strings_added: Listed,
    pub strings_removed: Listed,
    pub constants_added: Listed,
    pub constants_removed: Listed,
}

impl CodeChanges {
    pub fn parse(value: &Value) -> Option<Self> {
        if !value.is_object() {
            return None;
        }
        let blocks = &value["blocks"];
        let count = |key: &str| blocks[key].as_u64().unwrap_or(0) as usize;
        let block_pairs = blocks["changed"]
            .as_array()
            .map(|pairs| {
                pairs
                    .iter()
                    .filter_map(|pair| {
                        Some((
                            parse_address(&pair["old"]["address"])?,
                            parse_address(&pair["new"]["address"])?,
                            thousandths(&pair["similarity"]),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(Self {
            old_blocks: count("old_blocks"),
            new_blocks: count("new_blocks"),
            unchanged_blocks: count("unchanged"),
            changed_blocks: count("changed_total"),
            added_blocks: count("added_total"),
            removed_blocks: count("removed_total"),
            block_pairs,
            old_instructions: value["instructions"]["old"].as_u64(),
            new_instructions: value["instructions"]["new"].as_u64(),
            calls_added: Listed::parse(&value["calls"]["added"]),
            calls_removed: Listed::parse(&value["calls"]["removed"]),
            strings_added: Listed::parse(&value["strings"]["added"]),
            strings_removed: Listed::parse(&value["strings"]["removed"]),
            constants_added: Listed::parse(&value["constants"]["added"]),
            constants_removed: Listed::parse(&value["constants"]["removed"]),
        })
    }

    /// "3 → 3 blocks · 1 unchanged · 2 changed".
    pub fn blocks_line(&self) -> String {
        let mut parts = vec![format!(
            "{} → {}",
            self.old_blocks,
            crate::theme::text::counted(self.new_blocks, "block", "blocks")
        )];
        for (n, what) in [
            (self.unchanged_blocks, "unchanged"),
            (self.changed_blocks, "changed"),
            (self.added_blocks, "added"),
            (self.removed_blocks, "removed"),
        ] {
            if n > 0 {
                parts.push(format!("{n} {what}"));
            }
        }
        parts.join(" · ")
    }
}

/// How a side's decompile went, for the pair's pseudocode.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TextNote {
    pub status: Status,
    pub complete_text: bool,
}

impl TextNote {
    fn parse(value: &Value) -> Self {
        Self {
            status: Status::parse(&value["status"]),
            complete_text: value["complete_text"].as_bool().unwrap_or(false),
        }
    }
}

/// A pair in detail: one page of its line diff.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PairDetail {
    pub meta: DiffMeta,
    pub pair: PairRow,
    pub code: Option<CodeChanges>,
    pub lines: HunkPage,
    pub old_text: TextNote,
    pub new_text: TextNote,
    /// How addresses read in the normalised pseudocode.
    pub normalised: Option<String>,
}

/// A pair page, a function that has no pair, or why the builds cannot be
/// compared.
#[derive(Clone, Debug, PartialEq)]
pub enum PairReply {
    Pair(Box<PairDetail>),
    /// The function is added, removed or ambiguous: the engine says which.
    Unpaired {
        place: String,
        message: String,
    },
    Unsupported(String),
}

impl PairReply {
    pub fn parse(reply: &Value) -> Result<Self, String> {
        let status = Status::parse(&reply["status"]);
        match status {
            Status::Complete | Status::Partial => {}
            Status::Unsupported => {
                return Ok(Self::Unsupported(reply_message(
                    reply,
                    "These builds cannot be compared.",
                )));
            }
            Status::NotFound | Status::Other(_) if reply["message"].is_string() => {
                return Ok(Self::Unpaired {
                    place: super::text::label(reply["where"].as_str().unwrap_or_default()),
                    message: reply_message(reply, ""),
                });
            }
            Status::Preparing => return Err("The diff is still preparing.".into()),
            ref status => {
                return Err(reply_message(
                    reply,
                    &format!("The diff answered {}.", status.label()),
                ));
            }
        }
        let pair = PairRow::parse(&reply["pair"]).ok_or("The pair reply names no matched pair.")?;
        Ok(Self::Pair(Box::new(PairDetail {
            meta: DiffMeta::parse(reply),
            pair,
            code: CodeChanges::parse(&reply["code"]),
            lines: HunkPage::parse(&reply["pseudocode_diff"])?,
            old_text: TextNote::parse(&reply["decompilation"]["old"]),
            new_text: TextNote::parse(&reply["decompilation"]["new"]),
            normalised: reply["normalised"].as_str().map(super::text::label),
        })))
    }
}

// ---- Side by side ---------------------------------------------------------------

/// What a line of one side is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineKind {
    Same,
    Removed,
    Added,
}

/// One side's line in a side-by-side row: its number in its own text
/// (when the hunk header gave one), kind and text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SideLine<'a> {
    pub number: Option<usize>,
    pub kind: LineKind,
    pub text: &'a str,
}

/// One row of the side-by-side diff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SideRow<'a> {
    Hunk {
        old_line: Option<usize>,
        new_line: Option<usize>,
    },
    /// The old build's line on the left, the new build's on the right;
    /// either may be blank where the other side has more lines.
    Lines {
        left: Option<SideLine<'a>>,
        right: Option<SideLine<'a>>,
    },
}

/// A unified line diff as side-by-side rows: equal lines on both sides,
/// and each run of changes with its removed lines on the left beside its
/// added lines on the right, row by row.
pub fn side_by_side(lines: &[HunkLine]) -> Vec<SideRow<'_>> {
    let mut rows = Vec::with_capacity(lines.len());
    let (mut old_at, mut new_at): (Option<usize>, Option<usize>) = (None, None);
    let mut removed: Vec<SideLine<'_>> = Vec::new();
    let mut added: Vec<SideLine<'_>> = Vec::new();
    fn next(at: &mut Option<usize>) -> Option<usize> {
        let number = *at;
        *at = at.map(|n| n.saturating_add(1));
        number
    }
    fn flush<'a>(
        rows: &mut Vec<SideRow<'a>>,
        removed: &mut Vec<SideLine<'a>>,
        added: &mut Vec<SideLine<'a>>,
    ) {
        let run = removed.len().max(added.len());
        let (mut left, mut right) = (removed.drain(..), added.drain(..));
        for _ in 0..run {
            rows.push(SideRow::Lines {
                left: left.next(),
                right: right.next(),
            });
        }
    }
    for line in lines {
        match line {
            HunkLine::Hunk { old_line, new_line } => {
                flush(&mut rows, &mut removed, &mut added);
                old_at = *old_line;
                new_at = *new_line;
                rows.push(SideRow::Hunk {
                    old_line: *old_line,
                    new_line: *new_line,
                });
            }
            HunkLine::Same(text) => {
                flush(&mut rows, &mut removed, &mut added);
                let side = |number| SideLine {
                    number,
                    kind: LineKind::Same,
                    text,
                };
                rows.push(SideRow::Lines {
                    left: Some(side(next(&mut old_at))),
                    right: Some(side(next(&mut new_at))),
                });
            }
            HunkLine::Removed(text) => removed.push(SideLine {
                number: next(&mut old_at),
                kind: LineKind::Removed,
                text,
            }),
            HunkLine::Added(text) => added.push(SideLine {
                number: next(&mut new_at),
                kind: LineKind::Added,
                text,
            }),
        }
    }
    flush(&mut rows, &mut removed, &mut added);
    rows
}

/// One row of the unified diff: the line with its number on each side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiedRow<'a> {
    pub line: &'a HunkLine,
    pub old_number: Option<usize>,
    pub new_number: Option<usize>,
}

/// The unified diff's rows with each line's number in the old and new
/// text.
pub fn unified(lines: &[HunkLine]) -> Vec<UnifiedRow<'_>> {
    let (mut old_at, mut new_at): (Option<usize>, Option<usize>) = (None, None);
    let take = |at: &mut Option<usize>| {
        let number = *at;
        *at = at.map(|n| n.saturating_add(1));
        number
    };
    lines
        .iter()
        .map(|line| {
            let (old_number, new_number) = match line {
                HunkLine::Hunk { old_line, new_line } => {
                    old_at = *old_line;
                    new_at = *new_line;
                    (None, None)
                }
                HunkLine::Same(_) => (take(&mut old_at), take(&mut new_at)),
                HunkLine::Removed(_) => (take(&mut old_at), None),
                HunkLine::Added(_) => (None, take(&mut new_at)),
            };
            UnifiedRow {
                line,
                old_number,
                new_number,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/diff")
            .join(format!("{name}.json"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    const OLD: &str = "599e1794f1352fd438cc6b8912a4a5d600fbd88c6f032c4f6fe9bf02c2485944";
    const NEW: &str = "7caabf822e341b033ccb5ffd4c5510ef98992883113024caa7524f22a30ecacf";

    fn page(list: DiffList, name: &str) -> ListPage {
        match ListReply::parse(list, &fixture(name)).unwrap() {
            ListReply::Page(page) => *page,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn unmatched_counts_each_missing_member_once_and_keeps_usable_sides() {
        let reply = json!({
            "status":"complete", "rows":[
                {"old":[null,{"address":"0x30"}], "new":[{}, {"address":"0x40"}]},
                {"old":[{},{}], "new":[]},
                null
            ]
        });
        let ListReply::Page(page) = ListReply::parse(DiffList::Unmatched, &reply).unwrap() else {
            panic!("expected a list page");
        };
        assert_eq!(page.skipped, 5);
        assert_eq!(page.rows.len(), 1);
        let DiffRow::Group(group) = &page.rows[0] else {
            panic!("expected a group");
        };
        assert_eq!(group.old[0].address, 0x30);
        assert_eq!(group.new[0].address, 0x40);
    }

    #[test]
    fn malformed_hunk_lines_are_counted_before_deriving_line_numbers() {
        let mut reply = fixture("chain-pair-main");
        reply["pseudocode_diff"]["hunk_lines"] = json!([
            {"kind":"hunk","old_line":4,"new_line":4}, {"kind":"-"}, null,
            {"kind":" ","text":"later"}
        ]);
        assert_eq!(
            PairReply::parse(&reply).unwrap_err(),
            "Could not read 2 malformed diff line rows."
        );
    }

    #[test]
    fn the_changed_list_names_both_sides_least_similar_first() {
        let page = page(DiffList::Changed, "chain-changed");
        assert_eq!(page.meta.status, Status::Partial);
        assert_eq!(page.total, Some(11));
        assert_eq!(page.next_offset, None);
        assert_eq!(page.rows.len(), 11);
        assert_eq!(page.skipped, 0);
        let counts = page.meta.counts.as_ref().unwrap();
        assert_eq!(
            (counts.matched, counts.identical, counts.changed),
            (12, 1, 11)
        );
        assert_eq!((counts.added, counts.removed), (0, 5));
        assert_eq!(counts.basis_line(), "11 by name, 1 by structure");
        // The summary view counts the same.
        let summary = DiffMeta::parse(&fixture("chain-summary"));
        assert_eq!(summary.counts.as_ref(), Some(counts));
        let pairs: Vec<&PairRow> = page
            .rows
            .iter()
            .map(|row| match row {
                DiffRow::Pair(pair) => pair,
                other => panic!("{other:?}"),
            })
            .collect();
        assert!(
            pairs.windows(2).all(|w| w[0].similarity <= w[1].similarity),
            "least similar first"
        );
        let first = pairs[0];
        assert_eq!(first.old.address, 0x1060);
        assert_eq!(first.new.address, 0x1010);
        assert_eq!(first.old.display(), "puts@plt");
        assert_eq!(first.similarity_text(), "40.0%");
        assert_eq!(first.basis_label(), "Name");
        assert_eq!(first.changes_text(), "instructions, call targets, size");
        assert!(!first.identical);
        assert!(first.tip().starts_with("Inferred match: name basis"));
        let main = pairs
            .iter()
            .find(|pair| pair.old.display() == "main")
            .unwrap();
        assert_eq!((main.old.address, main.new.address), (0x1130, 0x10d0));
        // The partial causes read as words.
        let causes = page.meta.causes();
        assert!(causes[0].starts_with("Old function index partial: discovery"));
        assert!(page.meta.provenance().contains("Inferred: function starts"));
    }

    #[test]
    fn pages_follow_the_offset() {
        let first = page(DiffList::Changed, "chain-changed-page1");
        let second = page(DiffList::Changed, "chain-changed-page2");
        assert_eq!((first.offset, first.next_offset), (0, Some(4)));
        assert_eq!((second.offset, second.next_offset), (4, Some(8)));
        assert_eq!(first.rows.len(), 4);
        let all = page(DiffList::Changed, "chain-changed");
        assert_eq!(&all.rows[4..8], &second.rows[..]);
    }

    #[test]
    fn identical_added_removed_and_ambiguous_lists() {
        let identical = page(DiffList::Identical, "chain-identical");
        let [DiffRow::Pair(pair)] = identical.rows.as_slice() else {
            panic!("{:?}", identical.rows);
        };
        assert!(pair.identical);
        assert_eq!(pair.similarity_text(), "100.0%");
        assert_eq!(pair.basis_label(), "Structure");

        let removed = page(DiffList::Removed, "chain-removed");
        assert_eq!(removed.rows.len(), 5);
        let row = &removed.rows[0];
        assert_eq!(
            row.function(Which::Old, DiffList::Removed)
                .map(|f| f.address),
            Some(0x1010)
        );
        assert_eq!(row.function(Which::New, DiffList::Removed), None);
        assert_eq!(
            row.function(Which::Old, DiffList::Removed)
                .unwrap()
                .display(),
            "sub_1010"
        );

        let added = page(DiffList::Added, "chain-added");
        assert!(added.rows.is_empty());
        assert_eq!(added.total, Some(0));

        let groups = page(DiffList::Unmatched, "hier-unmatched");
        assert_eq!(groups.rows.len(), 2);
        let DiffRow::Group(group) = &groups.rows[0] else {
            panic!()
        };
        assert_eq!(group.old.len(), 1);
        assert_eq!(group.new.len(), 2);
        assert_eq!(
            groups.rows[0]
                .function(Which::New, DiffList::Unmatched)
                .map(|f| f.address),
            Some(0x1_4000_1000)
        );
    }

    #[test]
    fn unnamed_pe_pairs_match_by_structure() {
        let page = page(DiffList::Changed, "hier-changed");
        let DiffRow::Pair(pair) = &page.rows[0] else {
            panic!()
        };
        assert_eq!(pair.basis_label(), "Structure");
        assert_eq!(pair.old.display(), "sub_140001b00");
        assert!(pair.tip().contains("Supported by equal signature"));
    }

    #[test]
    fn other_architectures_are_unsupported_and_preparing_is_not_a_page() {
        let reply = fixture("chain-unsupported");
        assert_eq!(
            ListReply::parse(DiffList::Changed, &reply).unwrap(),
            ListReply::Unsupported(
                "the two builds differ in format or architecture: old is elf x86_64, new is elf aarch64"
                    .into()
            )
        );
        assert!(matches!(
            PairReply::parse(&reply).unwrap(),
            PairReply::Unsupported(_)
        ));
        let first = fixture("chain-first");
        assert!(ListReply::parse(DiffList::Changed, &first).is_err());
        let preparing = DiffPreparing::parse(&first, OLD, NEW).unwrap();
        assert_eq!(preparing.stage.as_deref(), Some("diff_features"));
        assert_eq!(preparing.side, Some(Which::New));
        assert_eq!(preparing.progress, Some(0.0));
        assert_eq!(
            preparing.describe(),
            "Preparing the new build's function features · 0%"
        );
        assert_eq!(
            DiffPreparing::parse(&fixture("chain-changed"), OLD, NEW),
            None
        );
        // A function index names its build by ID.
        let index = json!({
            "status": "preparing",
            "binary_id": OLD,
            "preparing": {"stage": "function_index", "progress": 0.25},
        });
        assert_eq!(
            DiffPreparing::parse(&index, OLD, NEW).unwrap().describe(),
            "Preparing the old build's function index · 25%"
        );
    }

    #[test]
    fn a_pair_has_its_code_changes_and_hunks() {
        let PairReply::Pair(detail) = PairReply::parse(&fixture("chain-pair-main")).unwrap() else {
            panic!()
        };
        assert_eq!(detail.pair.old.display(), "main");
        assert_eq!(detail.pair.similarity_text(), "95.2%");
        assert_eq!(detail.meta.status, Status::Partial);
        let lines = &detail.lines;
        assert!(!lines.equal);
        assert_eq!((lines.lines_added, lines.lines_removed), (1, 1));
        assert_eq!(lines.total, Some(7));
        assert_eq!(lines.lines.len(), 7);
        assert_eq!(
            lines.lines[0],
            HunkLine::Hunk {
                old_line: Some(1),
                new_line: Some(1)
            }
        );
        assert_eq!(
            lines.lines[2],
            HunkLine::Removed("    unrelated_next();".into())
        );
        assert!(detail.old_text.complete_text && detail.new_text.complete_text);
        let code = detail.code.as_ref().unwrap();
        assert!(code.old_blocks > 0);
        assert!(detail.normalised.as_deref().unwrap().contains("fn_<pair>"));

        let PairReply::Pair(same) =
            PairReply::parse(&fixture("chain-pair-unrelated_next")).unwrap()
        else {
            panic!()
        };
        assert_eq!(same.lines.lines.len(), 6);
    }

    #[test]
    fn a_pair_page_carries_its_offset() {
        let PairReply::Pair(detail) = PairReply::parse(&fixture("chain-pair-main-page")).unwrap()
        else {
            panic!()
        };
        assert_eq!(detail.lines.lines.len(), 3);
        assert_eq!(detail.lines.next_offset, Some(3));
    }

    #[test]
    fn a_function_without_a_pair_says_where_it_is() {
        assert_eq!(
            PairReply::parse(&fixture("chain-pair-removed")).unwrap(),
            PairReply::Unpaired {
                place: "removed".into(),
                message:
                    "The function has no counterpart in the new build: it is listed as removed."
                        .into()
            }
        );
        let PairReply::Unpaired { place, .. } =
            PairReply::parse(&fixture("hier-pair-ambiguous")).unwrap()
        else {
            panic!()
        };
        assert_eq!(place, "ambiguous");
    }

    #[test]
    fn code_changes_read_as_one_line() {
        let PairReply::Pair(detail) = PairReply::parse(&fixture("hier-pair")).unwrap() else {
            panic!()
        };
        let code = detail.code.unwrap();
        assert!(code.blocks_line().contains("→"));
        let blocks = CodeChanges {
            old_blocks: 3,
            new_blocks: 3,
            unchanged_blocks: 1,
            changed_blocks: 2,
            ..CodeChanges::default()
        };
        assert_eq!(
            blocks.blocks_line(),
            "3 → 3 blocks · 1 unchanged · 2 changed"
        );
    }

    #[test]
    fn side_by_side_pairs_removed_lines_with_added_ones() {
        let lines = vec![
            HunkLine::Hunk {
                old_line: Some(4),
                new_line: Some(6),
            },
            HunkLine::Same("a".into()),
            HunkLine::Removed("b".into()),
            HunkLine::Removed("c".into()),
            HunkLine::Added("B".into()),
            HunkLine::Same("d".into()),
            HunkLine::Added("e".into()),
        ];
        let rows = side_by_side(&lines);
        let line = |number, kind, text| {
            Some(SideLine {
                number: Some(number),
                kind,
                text,
            })
        };
        use LineKind::*;
        assert_eq!(
            rows,
            vec![
                SideRow::Hunk {
                    old_line: Some(4),
                    new_line: Some(6)
                },
                SideRow::Lines {
                    left: line(4, Same, "a"),
                    right: line(6, Same, "a")
                },
                SideRow::Lines {
                    left: line(5, Removed, "b"),
                    right: line(7, Added, "B")
                },
                SideRow::Lines {
                    left: line(6, Removed, "c"),
                    right: None
                },
                SideRow::Lines {
                    left: line(7, Same, "d"),
                    right: line(8, Same, "d")
                },
                SideRow::Lines {
                    left: None,
                    right: line(9, Added, "e")
                },
            ]
        );
        let unified = unified(&lines);
        assert_eq!(unified.len(), lines.len());
        assert_eq!(
            (unified[2].old_number, unified[2].new_number),
            (Some(5), None)
        );
        assert_eq!(
            (unified[4].old_number, unified[4].new_number),
            (None, Some(7))
        );
        assert_eq!(
            (unified[5].old_number, unified[5].new_number),
            (Some(7), Some(8))
        );
    }

    #[test]
    fn the_recorded_pair_aligns_side_by_side() {
        let PairReply::Pair(detail) =
            PairReply::parse(&fixture("chain-pair-unrelated_next")).unwrap()
        else {
            panic!()
        };
        let rows = side_by_side(&detail.lines.lines);
        // Hunk, two replaced lines side by side, the closing brace.
        assert_eq!(rows.len(), 4);
        let SideRow::Lines { left, right } = rows[1] else {
            panic!()
        };
        assert_eq!(left.unwrap().text, "void unrelated_next() {");
        assert_eq!(right.unwrap().text, "uint64_t unrelated_next() {");
        assert_eq!(left.unwrap().kind, LineKind::Removed);
        assert_eq!(right.unwrap().kind, LineKind::Added);
    }

    #[test]
    fn arguments_name_both_builds_and_the_page() {
        let list = list_arguments(OLD, NEW, DiffList::Unmatched, 256);
        assert_eq!(list["view"], "unmatched");
        assert_eq!(list["offset"], 256);
        assert_eq!(list["limit"], ROW_PAGE);
        assert_eq!(list["old_binary_id"], OLD);
        let pair = pair_arguments(OLD, NEW, 0x10d0, Which::New, 0);
        assert_eq!(pair["function"], "0x10d0");
        assert_eq!(pair["side"], "new");
        assert_eq!(pair["view"], "pair");
        assert_eq!(per_mille(5), "0.5%");
        assert_eq!(per_mille(2000), "100.0%");
        assert_eq!(basis_label("import_thunk"), "Import thunk");
    }
}
