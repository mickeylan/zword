// theme-lint: 0
//! Data-flow reads and define-function requests.
//!
//! [`FlowQuestion`] is one question to the engine: where a value comes
//! from (`value_origin`), where it goes (`value_uses`) or what the callers
//! pass as an argument (`caller_args`). Its reply becomes a [`FlowPage`]
//! of [`FlowRow`]s, each with the instructions to highlight. Every source,
//! use and call site is inferred by the engine; only instruction addresses
//! and string bytes are observed.
//!
//! [`define_function`] states a function start (`define_function`, by the
//! user) and reads the function list again, so the list shows it.

use serde_json::{Value, json};

use super::{Worker, check_next_offset};
use crate::mcp::tools::{self, BinaryRef, FunctionPage, FunctionRow, ListFunctions, Status};

/// Uses per `value_uses` page (the most the tool accepts).
pub const USES_PAGE: usize = 256;
/// Call sites per `caller_args` page (the most the tool accepts).
pub const CALLERS_PAGE: usize = 32;
/// The highest argument number the tools accept.
pub const MAX_ARG: u32 = 32;
/// Rows a flow table loads at most, over every page.
pub const ROW_LIMIT: usize = 4096;
/// Function pages read after a definition, at most (256 rows each).
const RELIST_PAGES: usize = 1024;

/// One data-flow question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlowQuestion {
    /// `value_origin`: where the value `what` (`arg:N`, `reg:NAME`,
    /// `store`, `return`, …) at the instruction `at` comes from.
    Origin { at: u64, what: String },
    /// `value_uses`: where the value `what` (`param:N`, `result`) at `at`
    /// goes.
    Uses { at: u64, what: String },
    /// `caller_args`: what each direct caller of `function` passes as
    /// argument `arg` (1 is the first).
    Callers { function: u64, arg: u32 },
}

impl FlowQuestion {
    pub fn tool(&self) -> &'static str {
        match self {
            FlowQuestion::Origin { .. } => "value_origin",
            FlowQuestion::Uses { .. } => "value_uses",
            FlowQuestion::Callers { .. } => "caller_args",
        }
    }

    /// Whether the answer comes in pages.
    pub fn paged(&self) -> bool {
        !matches!(self, FlowQuestion::Origin { .. })
    }

    /// The tool's arguments for the page at `offset`. Full detail, so each
    /// source names the instructions that define it.
    pub fn arguments(&self, binary_id: &str, offset: usize) -> Value {
        match self {
            FlowQuestion::Origin { at, what } => json!({
                "binary_id": binary_id,
                "at": tools::hex(*at),
                "what": what,
                "detail": "full",
                "budget_ms": tools::PREPARE_BUDGET_MS,
            }),
            FlowQuestion::Uses { at, what } => json!({
                "binary_id": binary_id,
                "at": tools::hex(*at),
                "what": what,
                "offset": offset,
                "limit": USES_PAGE,
                "detail": "full",
                "budget_ms": tools::PREPARE_BUDGET_MS,
            }),
            FlowQuestion::Callers { function, arg } => json!({
                "binary_id": binary_id,
                "address": tools::hex(*function),
                "arg": (*arg).clamp(1, MAX_ARG),
                "offset": offset,
                "limit": CALLERS_PAGE,
                "detail": "full",
                "budget_ms": tools::PREPARE_BUDGET_MS,
            }),
        }
    }
}

/// What a row of a flow answer is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlowKind {
    // Sources (`value_origin`, and a caller's argument).
    Constant,
    /// Parameter N of the function (1 is the first).
    Parameter(u32),
    EntryRegister,
    CallResult,
    Load,
    StackAddress,
    Unknown,
    // Uses (`value_uses`).
    /// Passed as argument N of a call.
    CallArgument(u32),
    CallTarget,
    StoreValue,
    StoreAddress,
    LoadAddress,
    Compare,
    BranchCondition,
    Return,
    /// A call site of `caller_args`.
    CallSite,
    /// A kind this build does not know, as the engine names it.
    Other(String),
}

impl FlowKind {
    fn parse(kind: &str, number: Option<u32>) -> Self {
        match kind {
            "constant" => FlowKind::Constant,
            "parameter" => FlowKind::Parameter(number.unwrap_or(0)),
            "entry_register" => FlowKind::EntryRegister,
            "call_result" => FlowKind::CallResult,
            "load" => FlowKind::Load,
            "stack_address" => FlowKind::StackAddress,
            "unknown" => FlowKind::Unknown,
            "call_argument" => FlowKind::CallArgument(number.unwrap_or(0)),
            "call_target" => FlowKind::CallTarget,
            "store_value" => FlowKind::StoreValue,
            "store_address" => FlowKind::StoreAddress,
            "load_address" => FlowKind::LoadAddress,
            "compare" => FlowKind::Compare,
            "branch_condition" => FlowKind::BranchCondition,
            "return" => FlowKind::Return,
            other => FlowKind::Other(other.to_owned()),
        }
    }

    /// The Kind cell: sentence case.
    pub fn label(&self) -> String {
        match self {
            FlowKind::Constant => "Constant".into(),
            FlowKind::Parameter(0) => "Parameter".into(),
            FlowKind::Parameter(n) => format!("Parameter {n}"),
            FlowKind::EntryRegister => "Entry register".into(),
            FlowKind::CallResult => "Call result".into(),
            FlowKind::Load => "Load".into(),
            FlowKind::StackAddress => "Stack address".into(),
            FlowKind::Unknown => "Unknown".into(),
            FlowKind::CallArgument(0) => "Argument".into(),
            FlowKind::CallArgument(n) => format!("Argument {n}"),
            FlowKind::CallTarget => "Call target".into(),
            FlowKind::StoreValue => "Stored".into(),
            FlowKind::StoreAddress => "Store address".into(),
            FlowKind::LoadAddress => "Load address".into(),
            FlowKind::Compare => "Compare".into(),
            FlowKind::BranchCondition => "Branch".into(),
            FlowKind::Return => "Return".into(),
            FlowKind::CallSite => "Call site".into(),
            FlowKind::Other(kind) => crate::theme::text::sentence_case(&kind.replace('_', " ")),
        }
    }

    /// What the kind means, for the Kind cell's hover.
    pub fn describe(&self) -> &'static str {
        match self {
            FlowKind::Constant => "A constant the code builds (inferred)",
            FlowKind::Parameter(_) => {
                "A parameter of the function: its callers pass it (inferred from the calling convention)"
            }
            FlowKind::EntryRegister => "A register as the function was entered (inferred)",
            FlowKind::CallResult => "The result of a call (inferred)",
            FlowKind::Load => "A value read from memory that was not followed further (inferred)",
            FlowKind::StackAddress => "An address in the function's stack frame (inferred)",
            FlowKind::Unknown => "Zword could not trace the value further",
            FlowKind::CallArgument(_) => "Passed to a call (inferred)",
            FlowKind::CallTarget => "Called through (inferred)",
            FlowKind::StoreValue => "Stored to memory; not followed further (inferred)",
            FlowKind::StoreAddress => "Used as the address of a store (inferred)",
            FlowKind::LoadAddress => "Used as the address of a load (inferred)",
            FlowKind::Compare => "Compared (inferred)",
            FlowKind::BranchCondition => "Decides a branch (inferred)",
            FlowKind::Return => "Returned (inferred)",
            FlowKind::CallSite => "A direct call that passes the argument (inferred)",
            FlowKind::Other(_) => "As the engine names it (inferred)",
        }
    }

    /// The kind ends the trace in this function and a caller can continue
    /// it (a parameter).
    pub fn parameter(&self) -> Option<u32> {
        match self {
            FlowKind::Parameter(n) if *n > 0 => Some(*n),
            _ => None,
        }
    }
}

/// One row of a flow answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowRow {
    pub kind: Option<FlowKind>,
    /// The instruction the row stands for: where Enter goes.
    pub site: Option<u64>,
    /// The function holding the site.
    pub function: Option<u64>,
    /// The engine's name for that function, when it gives one.
    pub function_name: Option<String>,
    /// The Value cell: a constant, an expression, a callee.
    pub value: String,
    /// More for the hover: why a load was not followed, notes.
    pub note: Option<String>,
    /// Instructions to highlight in the code views: the site and the ones
    /// that define the value.
    pub marks: Vec<u64>,
    /// A call site's own status (`caller_args`).
    pub status: Option<Status>,
}

impl FlowRow {
    pub fn kind_label(&self) -> String {
        self.kind
            .as_ref()
            .map_or_else(|| "Value".into(), FlowKind::label)
    }
}

/// One page of a flow answer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FlowPage {
    pub status: Status,
    pub rows: Vec<FlowRow>,
    pub total: Option<usize>,
    pub next_offset: Option<usize>,
    /// The function asked about (`function` of the reply, `subject` of
    /// `caller_args`).
    pub function: Option<u64>,
    /// Where the value lives (`place`, a register).
    pub place: Option<String>,
    pub partial_reasons: Vec<String>,
    /// The engine's notes and limits, for the status hover.
    pub notes: Vec<String>,
    /// Why there is no answer (not found, unsupported, failed).
    pub message: Option<String>,
}

fn addresses(value: &Value) -> Vec<u64> {
    match value {
        Value::Array(items) => items.iter().filter_map(tools::parse_address).collect(),
        other => tools::parse_address(other).into_iter().collect(),
    }
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn number(value: &Value) -> Option<u32> {
    value.as_u64().and_then(|n| u32::try_from(n).ok())
}

/// A callee as the replies name it: `{address, name}`, a name, or an
/// address.
fn callee_name(value: &Value) -> Option<String> {
    match value {
        Value::Object(_) => value["name"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| tools::parse_address(&value["address"]).map(|a| format!("sub_{a:x}"))),
        Value::String(text) => Some(text.clone()),
        _ => None,
    }
}

/// The Value cell of a source.
fn source_value(source: &Value) -> String {
    let kind = source["kind"].as_str().unwrap_or_default();
    match kind {
        "constant" => {
            let value = source["value"].as_str().unwrap_or_default().to_owned();
            let named = source["string"]
                .as_str()
                .map(|text| format!("\u{201c}{text}\u{201d}"))
                .or_else(|| source["symbol"].as_str().map(str::to_owned))
                .or_else(|| callee_name(&source["function"]));
            match named {
                Some(named) if !value.is_empty() => format!("{value} {named}"),
                Some(named) => named,
                None => value,
            }
        }
        "parameter" | "entry_register" => source["place"]
            .as_str()
            .or_else(|| source["register"].as_str())
            .unwrap_or_default()
            .to_owned(),
        "call_result" => match callee_name(&source["callee"]) {
            Some(callee) => format!("{callee}()"),
            None => "a call".into(),
        },
        "load" | "stack_address" => source["address"]
            .as_str()
            .or_else(|| source["expression"].as_str())
            .map(|address| format!("[{address}]"))
            .unwrap_or_default(),
        "unknown" => source["reason"].as_str().unwrap_or("not traced").to_owned(),
        _ => source["value"]
            .as_str()
            .or_else(|| source["address"].as_str())
            .unwrap_or_default()
            .to_owned(),
    }
}

/// A source of `value_origin` (or of a caller's argument) in `function`.
fn source_row(source: &Value, function: Option<u64>) -> FlowRow {
    let kind_name = source["kind"].as_str().unwrap_or("unknown");
    let kind = FlowKind::parse(kind_name, number(&source["index"]));
    let mut marks = addresses(&source["at"]);
    let call_site = tools::parse_address(&source["call_site"]);
    if let Some(site) = call_site
        && !marks.contains(&site)
    {
        marks.push(site);
    }
    let site = call_site.or_else(|| marks.first().copied()).or(
        // A parameter has no instruction here: its row stands for the entry.
        if kind.parameter().is_some() {
            function
        } else {
            None
        },
    );
    let mut notes = Vec::new();
    if let Some(why) = source["not_followed_because"].as_str() {
        notes.push(format!("Not followed: {why}"));
    }
    let via = strings(&source["via"]);
    if !via.is_empty() {
        notes.push(format!("Through {}", via.join(", ").replace('_', " ")));
    }
    FlowRow {
        kind: Some(kind),
        site,
        function,
        function_name: None,
        value: source_value(source),
        note: (!notes.is_empty()).then(|| notes.join("\n")),
        marks,
        status: None,
    }
}

/// A use of `value_uses` in `function`.
fn use_row(item: &Value, function: Option<u64>) -> FlowRow {
    let kind_name = item["kind"].as_str().unwrap_or("unknown");
    let kind = FlowKind::parse(kind_name, number(&item["argument"]));
    let site = tools::parse_address(&item["at"]);
    let value = match &kind {
        FlowKind::CallArgument(_) | FlowKind::CallTarget => callee_name(&item["callee"])
            .map(|callee| format!("{callee}()"))
            .unwrap_or_default(),
        FlowKind::Compare => match item["constant"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| item["constant"].as_i64().map(|n| n.to_string()))
        {
            Some(constant) => format!("with {constant}"),
            None => item["note"].as_str().unwrap_or_default().to_owned(),
        },
        _ => item["note"].as_str().unwrap_or_default().to_owned(),
    };
    let mut notes = Vec::new();
    if item["derived"].as_bool() == Some(true) {
        notes.push("A value computed from the one asked about".to_owned());
    }
    if item["recovered"].as_bool() == Some(false) {
        notes.push(
            "The register holds the value at the call, but the call's recovered arguments do not include it"
                .to_owned(),
        );
    }
    FlowRow {
        kind: Some(kind),
        site,
        function,
        function_name: None,
        value,
        note: (!notes.is_empty()).then(|| notes.join("\n")),
        marks: site.into_iter().collect(),
        status: None,
    }
}

/// A call site of `caller_args`: the caller, the call and what it passes.
fn call_site_row(site: &Value) -> FlowRow {
    let call = tools::parse_address(&site["call_site"]);
    let caller = tools::parse_address(&site["caller"]["address"]);
    let sources: Vec<FlowRow> = site["sources"]
        .as_array()
        .map(|sources| sources.iter().map(|s| source_row(s, caller)).collect())
        .unwrap_or_default();
    // The defining instructions first, then the call: the argument setup
    // reads top-down as the listing does.
    let mut marks = addresses(&site["defined_at"]);
    for source in &sources {
        for mark in &source.marks {
            if !marks.contains(mark) {
                marks.push(*mark);
            }
        }
    }
    if let Some(call) = call
        && !marks.contains(&call)
    {
        marks.push(call);
    }
    marks.sort_unstable();
    let value = match sources.as_slice() {
        [only] if !only.value.is_empty() => only.value.clone(),
        _ => site["expression"].as_str().unwrap_or_default().to_owned(),
    };
    let mut notes: Vec<String> = sources
        .iter()
        .map(|source| match &source.note {
            Some(note) => format!("{}: {} ({note})", source.kind_label(), source.value),
            None => format!("{}: {}", source.kind_label(), source.value),
        })
        .collect();
    if let Some(place) = site["place"].as_str() {
        notes.insert(0, format!("Passed in {place}"));
    }
    notes.extend(strings(&site["notes"]));
    let via = site["via"].as_str().filter(|via| *via != "call");
    FlowRow {
        kind: Some(match via {
            Some(via) => FlowKind::Other(format!("call site ({})", via.replace('_', " "))),
            None => FlowKind::CallSite,
        }),
        site: call,
        function: caller,
        function_name: site["caller"]["name"].as_str().map(str::to_owned),
        value,
        note: (!notes.is_empty()).then(|| notes.join("\n")),
        marks,
        status: site.get("status").map(Status::parse),
    }
}

impl FlowPage {
    /// Parse one reply of `question`'s tool.
    pub fn parse(question: &FlowQuestion, reply: &Value) -> FlowPage {
        let status = Status::parse(&reply["status"]);
        let function = tools::parse_address(&reply["function"]["address"])
            .or_else(|| tools::parse_address(&reply["subject"]["address"]))
            .or(match question {
                FlowQuestion::Callers { function, .. } => Some(*function),
                _ => None,
            });
        let rows = match question {
            FlowQuestion::Origin { .. } => reply["sources"]
                .as_array()
                .map(|sources| sources.iter().map(|s| source_row(s, function)).collect())
                .unwrap_or_default(),
            FlowQuestion::Uses { .. } => reply["uses"]
                .as_array()
                .map(|uses| uses.iter().map(|u| use_row(u, function)).collect())
                .unwrap_or_default(),
            FlowQuestion::Callers { .. } => reply["call_sites"]
                .as_array()
                .map(|sites| sites.iter().map(call_site_row).collect())
                .unwrap_or_default(),
        };
        let mut notes = Vec::new();
        for key in ["note", "inferred", "limits"] {
            if let Some(note) = reply[key].as_str() {
                notes.push(note.to_owned());
            }
        }
        notes.extend(strings(&reply["notes"]));
        notes.extend(strings(&reply["assumptions"]));
        FlowPage {
            message: (!status.has_answer())
                .then(|| tools::reply_message(reply, status.label()))
                .or_else(|| reply["message"].as_str().map(str::to_owned)),
            status,
            rows,
            total: reply["total"].as_u64().map(|n| n as usize),
            next_offset: reply["next_offset"].as_u64().map(|n| n as usize),
            function,
            place: reply["place"].as_str().map(str::to_owned),
            partial_reasons: strings(&reply["partial_reasons"]),
            notes,
        }
    }
}

/// One page of the answer to `question`.
pub fn read_flow(
    worker: &Worker,
    binary_id: &str,
    question: &FlowQuestion,
    offset: usize,
    current: &dyn Fn() -> bool,
) -> Result<FlowPage, String> {
    let reply = worker.call(
        question.tool(),
        question.arguments(binary_id, offset),
        current,
    )?;
    let page = FlowPage::parse(question, &reply);
    if question.paged() {
        check_next_offset(offset, page.next_offset)?;
    }
    Ok(page)
}

// ---- Define function --------------------------------------------------------

/// The `define_function` arguments for one start, stated by the user.
pub fn define_arguments(binary_id: &str, address: u64) -> Value {
    json!({
        "binary_id": binary_id,
        "functions": [{ "address": tools::hex(address) }],
        "by": "user",
        "budget_ms": tools::PREPARE_BUDGET_MS,
    })
}

/// What a definition did.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Defined {
    pub address: u64,
    /// The start was saved.
    pub defined: bool,
    /// Why the engine refused it.
    pub refused: Option<String>,
    /// The function whose body holds the new start (it keeps its own).
    pub inside: Option<u64>,
    /// The function list read again, when the start was saved and the
    /// list could be read.
    pub functions: Option<Vec<FunctionRow>>,
    pub total: Option<usize>,
    /// Why the list could not be read again.
    pub relist_error: Option<String>,
}

impl Defined {
    pub fn parse(address: u64, reply: &Value) -> Defined {
        let refused = reply["refused"].as_array().and_then(|refused| {
            refused
                .iter()
                .find(|entry| tools::parse_address(&entry["address"]) == Some(address))
                .or_else(|| refused.first())
                .and_then(|entry| entry["reason"].as_str().map(str::to_owned))
        });
        let entry = reply["functions"].as_array().and_then(|functions| {
            functions
                .iter()
                .find(|entry| tools::parse_address(&entry["address"]) == Some(address))
        });
        let defined = reply["defined"].as_u64().unwrap_or(0) > 0
            || entry.is_some_and(|entry| entry["outcome"] == "defined");
        Defined {
            address,
            defined,
            refused: refused.or_else(|| {
                (!defined).then(|| tools::reply_message(reply, "The start was not saved."))
            }),
            inside: entry
                .and_then(|entry| tools::parse_address(&entry["inside_function"]["start"])),
            ..Default::default()
        }
    }
}

/// Define a function at `address` (stated by the user), then read the
/// whole function list again.
pub fn define_function(
    worker: &Worker,
    binary_id: &str,
    address: u64,
    current: &dyn Fn() -> bool,
) -> Result<Defined, String> {
    let reply = worker.call(
        "define_function",
        define_arguments(binary_id, address),
        current,
    )?;
    let mut defined = Defined::parse(address, &reply);
    if defined.defined {
        match relist(worker, binary_id, current) {
            Ok((rows, total)) => {
                defined.functions = Some(rows);
                defined.total = total;
            }
            Err(error) => defined.relist_error = Some(error),
        }
    }
    Ok(defined)
}

/// Every function of the binary, page by page.
fn relist(
    worker: &Worker,
    binary_id: &str,
    current: &dyn Fn() -> bool,
) -> Result<(Vec<FunctionRow>, Option<usize>), String> {
    let mut rows: Vec<FunctionRow> = Vec::new();
    let mut offset = 0;
    let mut total = None;
    let mut expected_id = binary_id.to_owned();
    for _ in 0..RELIST_PAGES {
        let request = ListFunctions {
            binary: BinaryRef::BinaryId(expected_id.clone()),
            offset,
            limit: ListFunctions::MAX_LIMIT,
            budget_ms: tools::PREPARE_BUDGET_MS,
        };
        let reply = worker.call("list_functions", request.arguments(), current)?;
        let page = FunctionPage::checked(
            &reply,
            &expected_id,
            offset,
            total,
            rows.last().map(|row| row.address),
        )?;
        if let Some(id) = page.binary_id {
            expected_id = id;
        }
        total = page.total;
        rows.extend(page.rows);
        match page.next_offset {
            Some(next) => offset = next,
            None => return Ok((rows, total)),
        }
    }
    Err("list_functions: Reached the page limit before the list was complete.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "fa99ce51da3a4a6f78970656029e3b9f63340c600aab105f155f5a7cff497504";

    #[test]
    fn each_question_asks_its_tool_with_full_detail() {
        let origin = FlowQuestion::Origin {
            at: 0x1000023dc,
            what: "arg:2".into(),
        };
        assert_eq!(origin.tool(), "value_origin");
        assert!(!origin.paged());
        assert_eq!(
            origin.arguments(ID, 0),
            json!({
                "binary_id": ID,
                "at": "0x1000023dc",
                "what": "arg:2",
                "detail": "full",
                "budget_ms": tools::PREPARE_BUDGET_MS,
            })
        );
        let uses = FlowQuestion::Uses {
            at: 0x100002404,
            what: "param:2".into(),
        };
        assert_eq!(uses.tool(), "value_uses");
        let args = uses.arguments(ID, 256);
        assert_eq!(args["what"], "param:2");
        assert_eq!(args["at"], "0x100002404");
        assert_eq!(args["offset"], 256);
        assert_eq!(args["limit"], USES_PAGE);
        let callers = FlowQuestion::Callers {
            function: 0x100002404,
            arg: 2,
        };
        assert_eq!(callers.tool(), "caller_args");
        let args = callers.arguments(ID, 0);
        assert_eq!(args["address"], "0x100002404");
        assert_eq!(args["arg"], 2);
        assert_eq!(args["limit"], CALLERS_PAGE);
        assert_eq!(args["detail"], "full");
        // Out of range arguments are clamped to what the tool accepts.
        let far = FlowQuestion::Callers {
            function: 0x10,
            arg: 99,
        };
        assert_eq!(far.arguments(ID, 0)["arg"], MAX_ARG);
    }

    #[test]
    fn define_states_one_start_by_the_user() {
        assert_eq!(
            define_arguments(ID, 0x100002470),
            json!({
                "binary_id": ID,
                "functions": [{ "address": "0x100002470" }],
                "by": "user",
                "budget_ms": tools::PREPARE_BUDGET_MS,
            })
        );
    }

    #[test]
    fn origin_sources_name_their_defining_instructions() {
        let question = FlowQuestion::Origin {
            at: 0x100002440,
            what: "store".into(),
        };
        let reply = json!({
            "status": "complete",
            "function": {"address": "0x100002404"},
            "sources": [
                {"index": 2, "kind": "parameter", "place": "x1"},
                {"address": "[param1(x0)+0x60]+0x8", "at": ["0x10000243c"], "kind": "load",
                 "not_followed_because": "the store at 0x100002418 may alias"},
                {"at": ["0x100002444", "0x100002448"], "bits": 64, "kind": "constant",
                 "string": "%*ju ", "value": "0x100004b6d"},
                {"at": ["0x100001740"], "call_site": "0x100001740",
                 "callee": {"address": "0x1000044d8", "name": "fts_children"},
                 "kind": "call_result", "register": "x0"}
            ]
        });
        let page = FlowPage::parse(&question, &reply);
        assert_eq!(page.status, Status::Complete);
        assert_eq!(page.function, Some(0x100002404));
        let [parameter, load, constant, call] = page.rows.as_slice() else {
            panic!("{:?}", page.rows);
        };
        assert_eq!(parameter.kind, Some(FlowKind::Parameter(2)));
        assert_eq!(parameter.kind_label(), "Parameter 2");
        assert_eq!(parameter.value, "x1");
        assert_eq!(parameter.site, Some(0x100002404), "the entry");
        assert!(parameter.marks.is_empty());
        assert_eq!(load.value, "[[param1(x0)+0x60]+0x8]");
        assert_eq!(load.site, Some(0x10000243c));
        assert!(load.note.as_deref().unwrap().starts_with("Not followed:"));
        assert_eq!(constant.value, "0x100004b6d \u{201c}%*ju \u{201d}");
        assert_eq!(constant.marks, [0x100002444, 0x100002448]);
        assert_eq!(call.value, "fts_children()");
        assert_eq!(call.site, Some(0x100001740));
    }

    #[test]
    fn caller_sites_mark_the_argument_setup_and_the_call() {
        let question = FlowQuestion::Callers {
            function: 0x100002404,
            arg: 2,
        };
        let reply = json!({
            "status": "partial",
            "partial_reasons": ["the function or reference index is partial"],
            "subject": {"address": "0x100002404"},
            "total": 3,
            "next_offset": null,
            "call_sites": [{
                "call_site": "0x1000023dc",
                "caller": {"address": "0x10000232c"},
                "defined_at": ["0x1000023d0"],
                "expression": "[param1(x0)+0x24]",
                "place": "x1",
                "sources": [{"address": "param1(x0)+0x24", "at": ["0x1000023d0"],
                             "kind": "load", "via": ["zero_extend"]}],
                "status": "complete",
                "via": "call"
            }, {
                "call_site": "0x100003000",
                "caller": {"address": "0x100002f00", "name": "main"},
                "defined_at": [],
                "sources": [],
                "expression": "0x5",
                "status": "partial",
                "via": "tail_jump"
            }]
        });
        let page = FlowPage::parse(&question, &reply);
        assert_eq!(page.status, Status::Partial);
        assert_eq!(page.total, Some(3));
        assert_eq!(page.partial_reasons.len(), 1);
        assert_eq!(page.function, Some(0x100002404));
        let row = &page.rows[0];
        assert_eq!(row.kind, Some(FlowKind::CallSite));
        assert_eq!(row.site, Some(0x1000023dc));
        assert_eq!(row.function, Some(0x10000232c));
        assert_eq!(row.marks, [0x1000023d0, 0x1000023dc]);
        assert_eq!(row.value, "[param1(x0)+0x24]");
        assert!(row.note.as_deref().unwrap().starts_with("Passed in x1"));
        let tail = &page.rows[1];
        assert_eq!(tail.kind_label(), "Call site (tail jump)");
        assert_eq!(tail.function_name.as_deref(), Some("main"));
        assert_eq!(tail.value, "0x5");
        assert_eq!(tail.status, Some(Status::Partial));
    }

    #[test]
    fn uses_say_where_the_value_goes() {
        let question = FlowQuestion::Uses {
            at: 0x100002404,
            what: "param:2".into(),
        };
        let reply = json!({
            "status": "complete",
            "function": {"address": "0x100002404"},
            "place": "x1",
            "total": 3,
            "uses": [
                {"at": "0x100002440", "kind": "store_value", "note": "to [entry_sp-0x50]"},
                {"argument": 2, "at": "0x10000244c", "callee": "printf",
                 "kind": "call_argument", "recovered": false},
                {"at": "0x100002450", "kind": "compare", "constant": "0x10"}
            ]
        });
        let page = FlowPage::parse(&question, &reply);
        assert_eq!(page.place.as_deref(), Some("x1"));
        let labels: Vec<String> = page.rows.iter().map(FlowRow::kind_label).collect();
        assert_eq!(labels, ["Stored", "Argument 2", "Compare"]);
        assert_eq!(page.rows[0].value, "to [entry_sp-0x50]");
        assert_eq!(page.rows[1].value, "printf()");
        assert!(page.rows[1].note.is_some());
        assert_eq!(page.rows[2].value, "with 0x10");
        assert_eq!(page.rows[2].marks, [0x100002450]);
    }

    #[test]
    fn a_refusal_says_why() {
        let question = FlowQuestion::Origin {
            at: 0x100002404,
            what: "reg:x1".into(),
        };
        let reply = json!({
            "status": "not_found",
            "message": "The instruction at 0x100002404 does not read x1."
        });
        let page = FlowPage::parse(&question, &reply);
        assert!(page.rows.is_empty());
        assert_eq!(
            page.message.as_deref(),
            Some("The instruction at 0x100002404 does not read x1.")
        );
    }

    #[test]
    fn definitions_report_saved_refused_and_enclosing_starts() {
        let saved = Defined::parse(
            0x100002470,
            &json!({
                "status": "applied",
                "defined": 1,
                "functions": [{"address": "0x100002470", "outcome": "defined",
                               "inside_function": {"start": "0x100002404"}}],
                "refused": []
            }),
        );
        assert!(saved.defined);
        assert_eq!(saved.inside, Some(0x100002404));
        assert_eq!(saved.refused, None);
        let refused = Defined::parse(
            0x100002471,
            &json!({
                "status": "failed",
                "defined": 0,
                "message": "No start was defined: every entry was refused.",
                "refused": [{"address": "0x100002471",
                             "reason": "0x100002471 is not aligned to an instruction boundary of this architecture"}]
            }),
        );
        assert!(!refused.defined);
        assert_eq!(
            refused.refused.as_deref(),
            Some("0x100002471 is not aligned to an instruction boundary of this architecture")
        );
    }
}
