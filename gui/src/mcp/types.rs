// theme-lint: 0
//! Typed requests and replies for types, structs and signatures: the
//! `types` listing, `define_types` (with `check` for a live layout),
//! `apply_type` and `remove_types`; and the C text helpers the Set Type
//! and field rename flows need (a pseudocode header as a prototype, a
//! local's declared type, a field's struct, a field renamed in a
//! declaration).
//!
//! Types are stated by a user or an agent (`declared`) or read from a
//! debug file (`debug_info`, observed); the engine infers none of them.
//! The pseudocode's own `struct s_<entry>_<n>` blocks are the decompiler's
//! inference and are marked so where they are offered.

use serde_json::{Value, json};

use super::tools::{PREPARE_BUDGET_MS, Status, hex, malformed_rows, parse_address, parse_rows};

/// Rows one listing page asks for.
pub const PAGE: usize = 128;

/// The annotation kinds the types track writes, as `&'static str` for
/// undo bases.
pub const STRUCT: &str = "type.struct";
pub const UNION: &str = "type.union";
pub const ENUM: &str = "type.enum";
pub const TYPEDEF: &str = "type.typedef";
pub const SIGNATURE: &str = "type.function_signature";
pub const VARIABLE: &str = "type.variable";
pub const GLOBAL: &str = "type.global";
pub const DEBUG_FILE: &str = "type.debug_file";

/// What a stored type entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TypeKind {
    Struct,
    Union,
    Enum,
    Typedef,
    /// A function's prototype.
    Signature,
    /// The type of a parameter or local of one function.
    Variable,
    Global,
    DebugFile,
    Other,
}

impl TypeKind {
    pub fn parse(kind: &str) -> Self {
        match kind.strip_prefix("type.").unwrap_or(kind) {
            "struct" => TypeKind::Struct,
            "union" => TypeKind::Union,
            "enum" => TypeKind::Enum,
            "typedef" => TypeKind::Typedef,
            "function_signature" | "signature" => TypeKind::Signature,
            "variable" => TypeKind::Variable,
            "global" => TypeKind::Global,
            "debug_file" => TypeKind::DebugFile,
            _ => TypeKind::Other,
        }
    }

    /// The C keyword or a word for the list ("struct", "function").
    pub fn label(self) -> &'static str {
        match self {
            TypeKind::Struct => "struct",
            TypeKind::Union => "union",
            TypeKind::Enum => "enum",
            TypeKind::Typedef => "typedef",
            TypeKind::Signature => "function",
            TypeKind::Variable => "variable",
            TypeKind::Global => "global",
            TypeKind::DebugFile => "debug file",
            TypeKind::Other => "other",
        }
    }

    /// The annotation kind of the entry, for undo.
    pub fn annotation_kind(self) -> Option<&'static str> {
        Some(match self {
            TypeKind::Struct => STRUCT,
            TypeKind::Union => UNION,
            TypeKind::Enum => ENUM,
            TypeKind::Typedef => TYPEDEF,
            TypeKind::Signature => SIGNATURE,
            TypeKind::Variable => VARIABLE,
            TypeKind::Global => GLOBAL,
            TypeKind::DebugFile => DEBUG_FILE,
            TypeKind::Other => return None,
        })
    }

    /// A definition keyed by its name (struct, union, enum, typedef).
    pub fn is_definition(self) -> bool {
        matches!(
            self,
            TypeKind::Struct | TypeKind::Union | TypeKind::Enum | TypeKind::Typedef
        )
    }

    /// The `kind` argument of `remove_types` and of a `types` filter.
    fn argument(self) -> Option<&'static str> {
        Some(match self {
            TypeKind::Struct => "struct",
            TypeKind::Union => "union",
            TypeKind::Enum => "enum",
            TypeKind::Typedef => "typedef",
            TypeKind::Signature => "signature",
            TypeKind::Variable => "variable",
            TypeKind::Global => "global",
            TypeKind::DebugFile => "debug_file",
            TypeKind::Other => return None,
        })
    }
}

/// Where a type came from, as the engine labels it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TypeSource {
    /// Stated by a user or an agent.
    Declared,
    /// Read from a debug file that matches the binary: observed.
    DebugInfo,
    /// Read from a debug file imported although it did not match.
    DebugInfoForced,
    /// Stated by another tool (an IDA or Ghidra export).
    Imported,
    /// The built-in library of the binary's platform.
    Builtin,
    /// A source label the engine could not verify.
    Unverified,
    /// The decompiler's own inference (a `struct s_…` of the pseudocode).
    Inferred,
}

impl TypeSource {
    /// Every source, for measuring the marks.
    pub const ALL: [TypeSource; 7] = [
        TypeSource::Declared,
        TypeSource::DebugInfo,
        TypeSource::DebugInfoForced,
        TypeSource::Imported,
        TypeSource::Builtin,
        TypeSource::Unverified,
        TypeSource::Inferred,
    ];

    pub fn parse(source: Option<&str>) -> Self {
        match source.unwrap_or("declared") {
            "declared" => TypeSource::Declared,
            "debug_info" => TypeSource::DebugInfo,
            "debug_info_forced" => TypeSource::DebugInfoForced,
            "imported" => TypeSource::Imported,
            "builtin" => TypeSource::Builtin,
            "inferred" => TypeSource::Inferred,
            _ => TypeSource::Unverified,
        }
    }

    /// The provenance mark, in sentence case.
    pub fn label(self) -> &'static str {
        match self {
            TypeSource::Declared => "Declared",
            TypeSource::DebugInfo => "Observed",
            TypeSource::DebugInfoForced => "Observed, forced",
            TypeSource::Imported => "Imported",
            TypeSource::Builtin => "Built-in",
            TypeSource::Unverified => "Unverified",
            TypeSource::Inferred => "Inferred",
        }
    }

    /// What the mark means.
    pub fn tip(self) -> &'static str {
        match self {
            TypeSource::Declared => "Stated by a user or an agent. Zword infers no stored types.",
            TypeSource::DebugInfo => "Read from a debug file whose identity matches the binary.",
            TypeSource::DebugInfoForced => {
                "Read from a debug file that did not match the binary; it was imported only because the import was forced."
            }
            TypeSource::Imported => "Stated by another tool and read by an import.",
            TypeSource::Builtin => "From the built-in library of the binary's platform.",
            TypeSource::Unverified => {
                "The store names a source Zword could not verify; treat it as stated, not observed."
            }
            TypeSource::Inferred => {
                "The decompiler inferred this layout from the accesses in the code; it is not stored."
            }
        }
    }

    /// The mark warns (a forced or unverified source).
    pub fn warns(self) -> bool {
        matches!(self, TypeSource::DebugInfoForced | TypeSource::Unverified)
    }
}

/// Which types the Types view lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TypeFilter {
    #[default]
    All,
    Structs,
    Unions,
    Enums,
    Typedefs,
    Functions,
    Globals,
    Builtin,
}

impl TypeFilter {
    pub const ALL: [TypeFilter; 8] = [
        TypeFilter::All,
        TypeFilter::Structs,
        TypeFilter::Unions,
        TypeFilter::Enums,
        TypeFilter::Typedefs,
        TypeFilter::Functions,
        TypeFilter::Globals,
        TypeFilter::Builtin,
    ];

    pub fn label(self) -> &'static str {
        match self {
            TypeFilter::All => "All",
            TypeFilter::Structs => "Structs",
            TypeFilter::Unions => "Unions",
            TypeFilter::Enums => "Enums",
            TypeFilter::Typedefs => "Typedefs",
            TypeFilter::Functions => "Functions",
            TypeFilter::Globals => "Globals",
            TypeFilter::Builtin => "Built-in",
        }
    }

    /// The `count` key of a listing for this filter.
    pub fn count_key(self) -> Option<&'static str> {
        Some(match self {
            TypeFilter::Structs => "struct",
            TypeFilter::Unions => "union",
            TypeFilter::Enums => "enum",
            TypeFilter::Typedefs => "typedef",
            TypeFilter::Functions => "function_signature",
            TypeFilter::Globals => "global",
            TypeFilter::All | TypeFilter::Builtin => return None,
        })
    }

    fn kind(self) -> Option<TypeKind> {
        Some(match self {
            TypeFilter::Structs => TypeKind::Struct,
            TypeFilter::Unions => TypeKind::Union,
            TypeFilter::Enums => TypeKind::Enum,
            TypeFilter::Typedefs => TypeKind::Typedef,
            TypeFilter::Functions => TypeKind::Signature,
            TypeFilter::Globals => TypeKind::Global,
            TypeFilter::All | TypeFilter::Builtin => return None,
        })
    }
}

/// One row of a `types` listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeRow {
    pub kind: TypeKind,
    /// The entry's key: a name, `0x<address>`, or `0x<entry>/<identifier>`.
    pub key: String,
    /// Exact name for copy, editing and lookup.
    pub name: String,
    display_name: Option<String>,
    display_decl: Option<String>,
    /// The C declaration, as the engine renders it.
    pub decl: Option<String>,
    /// A variable's or global's type, in C.
    pub ty: Option<String>,
    pub size: Option<u64>,
    pub field_count: Option<usize>,
    pub source: TypeSource,
    pub by: Option<String>,
    pub revision: Option<u64>,
    /// A signature's or global's address, a variable's function.
    pub address: Option<u64>,
    /// A variable's identifier in the pseudocode.
    pub variable: Option<String>,
}

impl TypeRow {
    pub fn display_name(&self) -> &str {
        self.display_name.as_deref().unwrap_or(&self.name)
    }

    pub fn display_decl(&self) -> Option<&str> {
        self.display_decl.as_deref().or(self.decl.as_deref())
    }

    pub fn parse(row: &Value) -> Option<Self> {
        let kind = TypeKind::parse(row["kind"].as_str()?);
        // Never clip a declaration, name or key used by an edit.
        if ["key", "name", "decl", "type"].iter().any(|field| {
            row[*field]
                .as_str()
                .is_some_and(|value| value.len() > super::text::MAX_VALUE_BYTES)
        }) {
            return None;
        }
        let key = row["key"]
            .as_str()
            .or_else(|| row["name"].as_str())?
            .to_owned();
        let text = |value: &Value| value.as_str().map(str::to_owned);
        let (address, variable) = match key.split_once('/') {
            Some((address, variable)) => (
                parse_address(&Value::String(address.to_owned())),
                Some(variable.to_owned()),
            ),
            None if !kind.is_definition() => (
                row["address"]
                    .as_str()
                    .map(|a| Value::String(a.to_owned()))
                    .and_then(|a| parse_address(&a))
                    .or_else(|| parse_address(&Value::String(key.clone()))),
                None,
            ),
            None => (None, None),
        };
        let name = match kind {
            TypeKind::Signature => text(&row["name"])
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| address.map_or(key.clone(), |a| format!("sub_{a:x}"))),
            TypeKind::Global => text(&row["name"])
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| address.map_or(key.clone(), |a| format!("g_{a:x}"))),
            TypeKind::Variable => text(&row["name"])
                .filter(|name| !name.is_empty())
                .or_else(|| variable.clone())
                .unwrap_or_else(|| key.clone()),
            _ => text(&row["name"]).unwrap_or_else(|| key.clone()),
        };
        let label = super::text::label(&name);
        let decl = text(&row["decl"]);
        let display_decl = decl.as_deref().and_then(|raw| {
            let shown = super::text::document(raw);
            (shown != raw).then_some(shown)
        });
        Some(Self {
            kind,
            key,
            display_name: (label != name).then_some(label),
            name,
            display_decl,
            decl,
            ty: text(&row["type"]),
            size: row["size"].as_u64(),
            field_count: row["field_count"]
                .as_u64()
                .map(|n| n as usize)
                .or_else(|| row["fields"].as_array().map(Vec::len)),
            source: TypeSource::parse(row["source"].as_str()),
            by: row["by"].as_str().map(super::text::label),
            revision: row["revision"].as_u64(),
            address,
            variable,
        })
    }

    /// The row's C text: a definition's or prototype's declaration, a
    /// variable's or global's declarator.
    pub fn c_text(&self) -> String {
        match (&self.decl, &self.ty) {
            (Some(decl), _) => decl.clone(),
            (None, Some(ty)) => {
                let name = match self.kind {
                    TypeKind::Variable => self.variable.as_deref().unwrap_or(&self.name),
                    _ => &self.name,
                };
                declarator(ty, name)
            }
            (None, None) => self.name.clone(),
        }
    }

    /// The type a Set Type field starts from: a variable's or global's C
    /// type; a definition's own name (`struct conn`).
    pub fn type_text(&self) -> Option<String> {
        match self.kind {
            TypeKind::Variable | TypeKind::Global => self.ty.clone(),
            kind if kind.is_definition() && kind != TypeKind::Typedef => {
                Some(format!("{} {}", kind.label(), self.name))
            }
            TypeKind::Typedef => Some(self.name.clone()),
            _ => None,
        }
    }

    /// The entry can be removed with `remove_types` (not a built-in).
    pub fn removable(&self) -> bool {
        self.source != TypeSource::Builtin
            && self.kind.annotation_kind().is_some()
            && self.kind != TypeKind::DebugFile
    }

    /// The entry can be edited as C in the declaration editor.
    pub fn editable(&self) -> bool {
        self.kind.is_definition() && self.decl.is_some()
    }
}

/// What a `types` listing asks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypesQuery {
    pub filter: TypeFilter,
    /// Text the names must contain (any case).
    pub query: String,
}

impl TypesQuery {
    pub fn arguments(&self, binary_id: &str, offset: usize) -> Value {
        let mut args = json!({
            "binary_id": binary_id,
            "offset": offset,
            "limit": PAGE,
            "budget_ms": PREPARE_BUDGET_MS,
        });
        if self.filter == TypeFilter::Builtin {
            args["builtin"] = json!(true);
        }
        if let Some(kind) = self.filter.kind().and_then(TypeKind::argument) {
            args["kind"] = json!(kind);
        }
        let query = self.query.trim();
        if !query.is_empty() {
            args["query"] = json!(query);
        }
        args
    }
}

/// One page of a `types` listing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypePage {
    pub status: Status,
    pub total: Option<usize>,
    pub rows: Vec<TypeRow>,
    pub skipped: usize,
    pub next_offset: Option<usize>,
    /// The annotation revision the listing was read at.
    pub revision: Option<u64>,
    /// Entries of each kind in the whole set (`struct`, `global`, …).
    pub counts: Vec<(String, usize)>,
    pub note: Option<String>,
    pub message: Option<String>,
}

impl TypePage {
    pub fn parse(reply: &Value) -> Result<Self, String> {
        let status = Status::parse(&reply["status"]);
        match status {
            Status::Complete | Status::Partial | Status::NotFound => {}
            Status::Unsupported | Status::Failed => {
                return Err(super::tools::reply_message(
                    reply,
                    "The server could not list the types.",
                ));
            }
            _ if reply["rows"].is_array() => {}
            _ => {
                return Err(super::tools::reply_message(
                    reply,
                    "The server's types answer has no rows.",
                ));
            }
        }
        let (rows, skipped) = parse_rows(
            reply["rows"].as_array().map_or(&[], Vec::as_slice),
            TypeRow::parse,
        );
        let counts = reply["counts"]
            .as_object()
            .map(|counts| {
                counts
                    .iter()
                    .filter_map(|(kind, n)| Some((kind.clone(), n.as_u64()? as usize)))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            status: status.with_skipped(skipped),
            total: reply["total"].as_u64().map(|n| n as usize),
            rows,
            skipped,
            next_offset: reply["next_offset"].as_u64().map(|n| n as usize),
            revision: reply["revision"].as_u64(),
            counts,
            note: reply["note"].as_str().map(super::text::label),
            message: reply["message"].as_str().map(super::text::label),
        })
    }

    /// Targeted lookups have no list header for warnings. A dropped row
    /// could be exactly the definition that the editor needs.
    pub(crate) fn checked_rows(self) -> Result<Vec<TypeRow>, String> {
        if self.skipped > 0 {
            return Err(malformed_rows(self.skipped, "type"));
        }
        Ok(self.rows)
    }

    /// Entries of `kind` in the whole set, from the counts.
    pub fn count(&self, kind: &str) -> Option<usize> {
        self.counts
            .iter()
            .find(|(name, _)| name == kind)
            .map(|(_, n)| *n)
    }
}

/// The `types` arguments for one stored definition in full.
pub fn definition_arguments(binary_id: &str, name: &str) -> Value {
    json!({
        "binary_id": binary_id,
        "name": name,
        "detail": "full",
        "limit": 8,
        "budget_ms": PREPARE_BUDGET_MS,
    })
}

/// The `types` arguments for the signature, variables and global stored
/// at `address`.
pub fn address_arguments(binary_id: &str, address: u64) -> Value {
    json!({
        "binary_id": binary_id,
        "address": hex(address),
        "limit": 256,
        "budget_ms": PREPARE_BUDGET_MS,
    })
}

// ---- Layout ------------------------------------------------------------------

/// An error or warning the C parser gave, with its place in the text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// 1-based.
    pub line: Option<usize>,
    /// 1-based.
    pub column: Option<usize>,
    pub message: String,
}

impl Diagnostic {
    fn parse(row: &Value) -> Option<Self> {
        Some(Self {
            line: row["line"].as_u64().map(|n| n as usize),
            column: row["column"].as_u64().map(|n| n as usize),
            message: super::text::label(row["message"].as_str()?),
        })
    }

    fn list(value: &Value) -> Vec<Self> {
        let (mut diagnostics, skipped) =
            parse_rows(value.as_array().map_or(&[], Vec::as_slice), Self::parse);
        if skipped > 0 {
            diagnostics.insert(
                0,
                Self {
                    line: None,
                    column: None,
                    message: malformed_rows(skipped, "diagnostic"),
                },
            );
        }
        diagnostics
    }

    /// "Line 2, column 5" (or the part known), empty when neither is.
    pub fn position(&self) -> String {
        match (self.line, self.column) {
            (Some(line), Some(column)) => format!("Line {line}, column {column}"),
            (Some(line), None) => format!("Line {line}"),
            (None, Some(column)) => format!("Column {column}"),
            (None, None) => String::new(),
        }
    }

    /// The position and the message, as one sentence.
    pub fn text(&self) -> String {
        let position = self.position();
        if position.is_empty() {
            capitalized(&self.message)
        } else {
            format!("{position}: {}", self.message)
        }
    }

    /// The character index of the position in `text` (lines and columns
    /// count from 1; a single-line text takes the column alone).
    pub fn char_index(&self, text: &str) -> Option<usize> {
        let line = self.line.unwrap_or(1).max(1);
        let column = self.column?.max(1);
        let mut index = 0;
        for (number, row) in text.split('\n').enumerate() {
            let length = row.chars().count();
            if number + 1 == line {
                return Some(index + (column - 1).min(length));
            }
            index += length + 1;
        }
        None
    }
}

fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// A definition `define_types` refused (a name already defined
/// differently, or too large to store).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub kind: TypeKind,
    pub name: String,
    pub message: String,
}

/// One field of a laid-out struct or union.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldLayout {
    pub name: String,
    pub ty: String,
    pub offset: u64,
    pub size: Option<u64>,
    pub align: Option<u64>,
    /// A bitfield's first bit (from `offset`) and width.
    pub bits: Option<(u64, u64)>,
}

/// One type as `define_types` laid it out for the binary's ABI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeLayout {
    pub kind: TypeKind,
    pub name: String,
    pub size: Option<u64>,
    pub align: Option<u64>,
    pub pack: Option<u64>,
    pub fields: Vec<FieldLayout>,
    pub enumerators: Vec<(String, i64)>,
    /// A typedef's target type.
    pub target: Option<String>,
    /// Declared but not defined (`struct conn;`).
    pub declaration_only: bool,
}

/// A row of the layout table: a field, or bytes no field covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LayoutRow {
    Field {
        /// Into [`TypeLayout::fields`].
        index: usize,
        offset: u64,
        size: Option<u64>,
    },
    Padding {
        offset: u64,
        size: u64,
    },
}

impl TypeLayout {
    fn parse(row: &Value) -> Option<Self> {
        // Missing a member would make the layout show its bytes as padding.
        // Treat the entire layout row as unreadable in that case.
        let fields = row["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|field| {
                Some(FieldLayout {
                    name: super::text::label(field["name"].as_str().unwrap_or_default()),
                    ty: super::text::label(field["type"].as_str().unwrap_or_default()),
                    offset: field["offset"].as_u64()?,
                    size: field["size"].as_u64(),
                    align: field["align"].as_u64(),
                    bits: field["bits"]["width"]
                        .as_u64()
                        .map(|width| (field["bits"]["bit_offset"].as_u64().unwrap_or(0), width)),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let enumerators = row["enumerators"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|pair| Some((super::text::label(pair[0].as_str()?), pair[1].as_i64()?)))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            kind: TypeKind::parse(row["kind"].as_str()?),
            name: super::text::label(row["name"].as_str().unwrap_or_default()),
            size: row["size"].as_u64(),
            align: row["align"].as_u64(),
            pack: row["pack"].as_u64(),
            fields,
            enumerators,
            target: row["type"].as_str().map(super::text::label),
            declaration_only: row["declaration_only"].as_bool().unwrap_or(false),
        })
    }

    /// The bytes a field covers from its `offset`: its size, or for a
    /// bitfield the bytes its bits reach.
    fn field_bytes(field: &FieldLayout) -> u64 {
        match field.bits {
            Some((bit, width)) => bit.saturating_add(width).div_ceil(8),
            None => field.size.unwrap_or(0),
        }
    }

    /// The table rows in offset order, with a padding row for every gap
    /// in a struct (between fields and at the end, up to its size).
    /// Union members all start at 0 and leave no gaps to show.
    pub fn rows(&self) -> Vec<LayoutRow> {
        let mut order: Vec<usize> = (0..self.fields.len()).collect();
        order.sort_by_key(|&index| (self.fields[index].offset, index));
        let mut rows = Vec::with_capacity(order.len() + 2);
        let mut end = 0u64;
        let gaps = self.kind == TypeKind::Struct;
        for index in order {
            let field = &self.fields[index];
            if gaps && field.offset > end {
                rows.push(LayoutRow::Padding {
                    offset: end,
                    size: field.offset - end,
                });
            }
            rows.push(LayoutRow::Field {
                index,
                offset: field.offset,
                size: field.size,
            });
            // Saturating: offsets and sizes come from the engine's reply.
            end = end.max(field.offset.saturating_add(Self::field_bytes(field)));
        }
        if gaps
            && let Some(size) = self.size
            && size > end
            && !self.fields.is_empty()
        {
            rows.push(LayoutRow::Padding {
                offset: end,
                size: size - end,
            });
        }
        rows
    }

    /// Bytes of padding the struct holds.
    pub fn padding(&self) -> u64 {
        self.rows()
            .iter()
            .map(|row| match row {
                LayoutRow::Padding { size, .. } => *size,
                LayoutRow::Field { .. } => 0,
            })
            .sum()
    }

    /// "struct fts_ent", or a typedef's or enum's name with its keyword.
    pub fn title(&self) -> String {
        format!("{} {}", self.kind.label(), self.name)
    }

    /// The summary under the table: size, alignment and padding.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        match self.size {
            Some(size) => parts.push(format!("Size {} ({})", hex(size), bytes(size))),
            None if self.declaration_only => parts.push("Declared, not defined".to_owned()),
            None => parts.push("Size unknown".to_owned()),
        }
        if let Some(align) = self.align {
            parts.push(format!("align {align}"));
        }
        if let Some(pack) = self.pack {
            parts.push(format!("pack {pack}"));
        }
        let padding = self.padding();
        if padding > 0 {
            parts.push(format!("{} padding", bytes(padding)));
        }
        parts.join(" · ")
    }
}

/// "1 byte", "12 bytes".
pub fn bytes(n: u64) -> String {
    if n == 1 {
        "1 byte".to_owned()
    } else {
        format!("{n} bytes")
    }
}

/// How a `define_types` call ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DefineStatus {
    /// Parsed and laid out; nothing stored (`check`).
    Checked,
    /// Stored as a new revision.
    Applied,
    /// The same definitions were stored already.
    Unchanged,
    /// Nothing stored: parse errors or refused definitions.
    Rejected,
    /// The set moved past the expected revision; nothing stored.
    Conflict,
    /// The image has no ABI the engine lays out.
    Unsupported,
    Other(String),
}

impl DefineStatus {
    fn parse(status: &Value) -> Self {
        match status.as_str() {
            Some("checked") => DefineStatus::Checked,
            Some("applied") => DefineStatus::Applied,
            Some("unchanged") => DefineStatus::Unchanged,
            Some("rejected") => DefineStatus::Rejected,
            Some("conflict") => DefineStatus::Conflict,
            Some("unsupported") => DefineStatus::Unsupported,
            other => DefineStatus::Other(super::text::label(other.unwrap_or("unknown"))),
        }
    }

    /// The definitions are stored now (or already were).
    pub fn stored(&self) -> bool {
        matches!(self, DefineStatus::Applied | DefineStatus::Unchanged)
    }
}

/// A `define_types` answer: the layout, or why nothing was laid out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefineReply {
    pub status: DefineStatus,
    /// The ABI the layout is for (`apple-arm64`).
    pub abi: Option<String>,
    pub types: Vec<TypeLayout>,
    pub skipped_layouts: usize,
    pub errors: Vec<Diagnostic>,
    pub warnings: Vec<Diagnostic>,
    pub refused: Vec<Refused>,
    /// Prototypes in the text: checked, not stored.
    pub prototypes: Vec<String>,
    /// Variables in the text: checked, not stored.
    pub variables: Vec<String>,
    pub message: Option<String>,
    pub revision: Option<u64>,
}

impl DefineReply {
    pub fn parse(reply: &Value) -> Result<Self, String> {
        let status = DefineStatus::parse(&reply["status"]);
        if let DefineStatus::Other(other) = &status
            && !reply["types"].is_array()
        {
            return Err(super::tools::reply_message(
                reply,
                &format!("The server answered {other} without a layout."),
            ));
        }
        let strings = |value: &Value| -> Vec<String> {
            value
                .as_array()
                .map(|rows| {
                    rows.iter()
                        .filter_map(|row| row.as_str().map(super::text::label))
                        .collect()
                })
                .unwrap_or_default()
        };
        let (types, skipped_layouts) = parse_rows(
            reply["types"].as_array().map_or(&[], Vec::as_slice),
            TypeLayout::parse,
        );
        // A preflight needs all definitions to capture undo. If the write
        // already happened, preserve its status and revision and warn instead.
        if skipped_layouts > 0 && !status.stored() {
            return Err(malformed_rows(skipped_layouts, "type layout"));
        }
        let mut errors = Diagnostic::list(&reply["errors"]);
        if errors.is_empty()
            && let DefineStatus::Conflict = status
        {
            errors.push(Diagnostic {
                line: None,
                column: None,
                message: "the types changed since they were read".to_owned(),
            });
        }
        Ok(Self {
            status,
            abi: reply["abi"].as_str().map(super::text::label),
            types,
            skipped_layouts,
            errors,
            warnings: Diagnostic::list(&reply["warnings"]),
            refused: reply["refused"]
                .as_array()
                .map(|rows| {
                    rows.iter()
                        .filter_map(|row| {
                            Some(Refused {
                                kind: TypeKind::parse(row["kind"].as_str().unwrap_or("struct")),
                                name: super::text::label(row["name"].as_str()?),
                                message: super::text::label(
                                    row["message"].as_str().unwrap_or_default(),
                                ),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default(),
            prototypes: strings(&reply["prototypes"]),
            variables: strings(&reply["variables"]),
            message: reply["message"].as_str().map(super::text::label),
            revision: reply["revision"].as_u64(),
        })
    }

    /// Something in the text keeps it from being stored as is.
    pub fn blocked(&self) -> bool {
        !self.errors.is_empty() || !self.refused.is_empty()
    }

    /// Every refusal is "already defined differently": saving with
    /// replace would store it.
    pub fn needs_replace(&self) -> bool {
        !self.refused.is_empty()
            && self.errors.is_empty()
            && self
                .refused
                .iter()
                .all(|refused| refused.message.contains("replace"))
    }
}

/// The `define_types` arguments, by the user.
pub fn define_arguments(binary_id: &str, c: &str, replace: bool, check: bool) -> Value {
    json!({
        "binary_id": binary_id,
        "c": c,
        "replace": replace,
        "check": check,
        "by": "user",
        "budget_ms": PREPARE_BUDGET_MS,
    })
}

// ---- Apply and remove --------------------------------------------------------

/// What Set Type applies to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyTarget {
    /// The prototype of the function at this address.
    Signature { address: u64 },
    /// A parameter or local of the function at `function`, by the
    /// identifier the engine generated (`x0`, `v3`).
    Variable { function: u64, variable: String },
    /// A global at this address.
    Global { address: u64 },
}

impl ApplyTarget {
    /// The annotation kind and key the engine stores the type under
    /// (`function` is the function's entry for a signature).
    pub fn entry(&self) -> (&'static str, String) {
        match self {
            ApplyTarget::Signature { address } => (SIGNATURE, hex(*address)),
            ApplyTarget::Variable { function, variable } => {
                (VARIABLE, format!("{}/{variable}", hex(*function)))
            }
            ApplyTarget::Global { address } => (GLOBAL, hex(*address)),
        }
    }
}

/// One `apply_type` call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyRequest {
    pub target: ApplyTarget,
    /// A prototype for a signature; a type for a variable or global.
    pub text: String,
    /// A name for a variable or global.
    pub name: Option<String>,
}

impl ApplyRequest {
    pub fn arguments(&self, binary_id: &str) -> Value {
        let mut args = json!({
            "binary_id": binary_id,
            "by": "user",
            "budget_ms": PREPARE_BUDGET_MS,
        });
        match &self.target {
            ApplyTarget::Signature { address } => {
                args["address"] = json!(hex(*address));
                args["signature"] = json!(self.text.trim());
            }
            ApplyTarget::Variable { function, variable } => {
                args["address"] = json!(hex(*function));
                args["variable"] = json!(variable);
                args["type"] = json!(self.text.trim());
            }
            ApplyTarget::Global { address } => {
                args["address"] = json!(hex(*address));
                args["global"] = json!(true);
                args["type"] = json!(self.text.trim());
            }
        }
        if let Some(name) = self
            .name
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
        {
            args["name"] = json!(name);
        }
        args
    }
}

/// How an `apply_type` call ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyStatus {
    /// Stored, and the pseudocode shows it.
    Applied,
    /// Stored, but the pseudocode cannot show it (the message says why).
    Partial,
    /// Stored already.
    Unchanged,
    /// Nothing stored: the C did not parse or the variable is unknown.
    Rejected,
    Conflict,
    Unsupported,
    /// The function has no pseudocode to check the type against.
    NotFound,
    Failed,
    Other(String),
}

impl ApplyStatus {
    fn parse(status: &Value) -> Self {
        match status.as_str() {
            Some("applied") => ApplyStatus::Applied,
            Some("partial") => ApplyStatus::Partial,
            Some("unchanged") => ApplyStatus::Unchanged,
            Some("rejected") => ApplyStatus::Rejected,
            Some("conflict") => ApplyStatus::Conflict,
            Some("unsupported") => ApplyStatus::Unsupported,
            Some("not_found") => ApplyStatus::NotFound,
            Some("failed") => ApplyStatus::Failed,
            other => ApplyStatus::Other(super::text::label(other.unwrap_or("unknown"))),
        }
    }

    /// The type is stored now.
    pub fn stored(&self) -> bool {
        matches!(
            self,
            ApplyStatus::Applied | ApplyStatus::Partial | ApplyStatus::Unchanged
        )
    }

    /// The word for the dialog: "Applied", "Partial", …
    pub fn label(&self) -> String {
        match self {
            ApplyStatus::Applied => "Applied".into(),
            ApplyStatus::Partial => "Partial".into(),
            ApplyStatus::Unchanged => "Unchanged".into(),
            ApplyStatus::Rejected => "Rejected".into(),
            ApplyStatus::Conflict => "Conflict".into(),
            ApplyStatus::Unsupported => "Unsupported".into(),
            ApplyStatus::NotFound => "Not found".into(),
            ApplyStatus::Failed => "Failed".into(),
            ApplyStatus::Other(other) => capitalized(other),
        }
    }
}

/// An `apply_type` answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyReply {
    pub status: ApplyStatus,
    pub message: Option<String>,
    pub errors: Vec<Diagnostic>,
    pub revision: Option<u64>,
    /// The annotation kind and key stored (`type.variable`,
    /// `0x…/x0`).
    pub entry: Option<(String, String)>,
    /// What was applied, as C (`struct conn *x0`, a prototype).
    pub shown: Option<String>,
}

impl ApplyReply {
    pub fn parse(reply: &Value) -> Self {
        let applied = &reply["applied"];
        let shown = applied["decl"].as_str().map(str::to_owned).or_else(|| {
            let ty = applied["type"].as_str()?;
            Some(match applied["variable"].as_str() {
                Some(variable) => declarator(ty, variable),
                None => ty.to_owned(),
            })
        });
        let entry = reply["kind"]
            .as_str()
            .zip(reply["key"].as_str())
            .map(|(kind, key)| {
                let kind = if kind.starts_with("type.") {
                    kind.to_owned()
                } else {
                    format!("type.{kind}")
                };
                (kind, key.to_owned())
            });
        Self {
            status: ApplyStatus::parse(&reply["status"]),
            message: reply["message"].as_str().map(super::text::label),
            errors: Diagnostic::list(&reply["errors"]),
            revision: reply["revision"].as_u64(),
            entry,
            shown: shown.as_deref().map(super::text::label),
        }
    }

    /// The engine's words for what happened: its message, else its
    /// errors, else the status.
    pub fn explanation(&self) -> String {
        if let Some(message) = &self.message
            && self.errors.is_empty()
        {
            return capitalized(message);
        }
        let errors: Vec<String> = self.errors.iter().map(Diagnostic::text).collect();
        if errors.is_empty() {
            self.message.clone().unwrap_or_else(|| self.status.label())
        } else {
            errors.join(" ")
        }
    }
}

/// The `remove_types` arguments for one entry, by the user.
pub fn remove_arguments(binary_id: &str, row: &TypeRow) -> Option<Value> {
    let mut args = json!({
        "binary_id": binary_id,
        "kind": row.kind.argument()?,
        "by": "user",
        "budget_ms": PREPARE_BUDGET_MS,
    });
    match row.kind {
        kind if kind.is_definition() => args["name"] = json!(row.key),
        TypeKind::Variable => {
            args["address"] = json!(hex(row.address?));
            args["variable"] = json!(row.variable.as_deref()?);
        }
        TypeKind::Signature | TypeKind::Global => args["address"] = json!(hex(row.address?)),
        _ => return None,
    }
    Some(args)
}

/// A `remove_types` answer: how many entries went, or why none did.
pub fn parse_removed(reply: &Value) -> Result<usize, String> {
    match reply["status"].as_str() {
        Some("applied" | "unchanged") => Ok(reply["removed"].as_u64().unwrap_or(0) as usize),
        Some("conflict") => Err("The types changed since they were read. Try again.".into()),
        _ => {
            let errors = Diagnostic::list(&reply["errors"]);
            Err(errors
                .first()
                .map(Diagnostic::text)
                .or_else(|| reply["message"].as_str().map(capitalized))
                .unwrap_or_else(|| "The server did not remove the type.".into()))
        }
    }
}

/// One type entry a write changed, with its stored value before and
/// after (`None`: no entry), so the change can be taken back and made
/// again with `annotate`.
#[derive(Clone, Debug, PartialEq)]
pub struct TypeStep {
    pub kind: &'static str,
    pub key: String,
    pub before: Option<Value>,
    pub after: Option<Value>,
}

impl TypeStep {
    /// The `annotate` edit that writes `value` (or removes the entry).
    pub fn edit(&self, value: Option<&Value>) -> Value {
        match value {
            Some(value) => json!({"kind": self.kind, "key": self.key, "value": value}),
            None => json!({"kind": self.kind, "key": self.key, "op": "remove"}),
        }
    }
}

/// The annotation kind constant for a stored kind name.
pub fn kind_constant(kind: &str) -> Option<&'static str> {
    [
        STRUCT, UNION, ENUM, TYPEDEF, SIGNATURE, VARIABLE, GLOBAL, DEBUG_FILE,
    ]
    .into_iter()
    .find(|known| *known == kind)
}

// ---- C text ------------------------------------------------------------------

/// Whether `text` is a C identifier.
pub fn is_identifier(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// A declaration of `name` with type `ty`, as C writes it:
/// `struct conn *` and `c` give `struct conn *c`, `char [8]` and `n` give
/// `char n[8]`.
pub fn declarator(ty: &str, name: &str) -> String {
    let ty = ty.trim();
    if let Some(open) = ty.find('[') {
        let (base, array) = ty.split_at(open);
        return format!("{} {name}{array}", base.trim_end());
    }
    if ty.ends_with('*') {
        format!("{ty}{name}")
    } else {
        format!("{ty} {name}")
    }
}

/// One parameter of a prototype.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    pub ty: String,
    pub name: String,
}

/// A function's prototype read from its pseudocode header line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prototype {
    pub ret: String,
    pub name: String,
    pub params: Vec<Param>,
    /// The list ends with `...`.
    pub variadic: bool,
}

impl Prototype {
    /// Read `uint64_t sub_1000007f4(uint64_t x0, char *x1) {`. `None`
    /// for anything else (a statement, a declaration without a body, an
    /// unknown parameter list `(?)`).
    pub fn parse(line: &str) -> Option<Self> {
        let line = line.trim();
        let line = line.strip_suffix('{').unwrap_or(line).trim_end();
        let open = line.find('(')?;
        let close = line.rfind(')')?;
        if close < open || !line[close + 1..].trim().is_empty() {
            return None;
        }
        let head = line[..open].trim_end();
        let name_start = head
            .char_indices()
            .rev()
            .take_while(|(_, c)| ident_char(*c))
            .last()
            .map(|(index, _)| index)?;
        let name = &head[name_start..];
        let ret = head[..name_start].trim();
        if !is_identifier(name) || ret.is_empty() || ret.contains(['=', ';', '(']) {
            return None;
        }
        const STATEMENTS: [&str; 8] = [
            "if", "while", "for", "switch", "return", "do", "else", "goto",
        ];
        if STATEMENTS.contains(&ret.split_whitespace().next().unwrap_or_default()) {
            return None;
        }
        let inner = line[open + 1..close].trim();
        let mut params = Vec::new();
        let mut variadic = false;
        if !inner.is_empty() && inner != "void" {
            for part in split_top(inner) {
                let part = part.trim();
                if part == "..." {
                    variadic = true;
                    continue;
                }
                if part == "?" || part.contains("/*") {
                    return None;
                }
                let start = part
                    .char_indices()
                    .rev()
                    .take_while(|(_, c)| ident_char(*c))
                    .last()
                    .map(|(index, _)| index)?;
                let (ty, pname) = (part[..start].trim(), &part[start..]);
                if ty.is_empty() || !is_identifier(pname) {
                    return None;
                }
                params.push(Param {
                    ty: ty.to_owned(),
                    name: pname.to_owned(),
                });
            }
        }
        Some(Self {
            ret: ret.to_owned(),
            name: name.to_owned(),
            params,
            variadic,
        })
    }

    /// The prototype as C (without a body).
    pub fn render(&self) -> String {
        let mut params: Vec<String> = self
            .params
            .iter()
            .map(|param| declarator(&param.ty, &param.name))
            .collect();
        if self.variadic {
            params.push("...".into());
        }
        let params = if params.is_empty() {
            "void".to_owned()
        } else {
            params.join(", ")
        };
        format!("{} {}({params})", self.ret, self.name)
    }

    /// The parameter named `name`.
    pub fn param(&self, name: &str) -> Option<&Param> {
        self.params.iter().find(|param| param.name == name)
    }

    /// This prototype with parameter `name` given type `ty`.
    pub fn with_param_type(&self, name: &str, ty: &str) -> Option<Self> {
        let mut changed = self.clone();
        let param = changed.params.iter_mut().find(|param| param.name == name)?;
        param.ty = ty.trim().to_owned();
        Some(changed)
    }
}

/// Split at commas outside brackets.
fn split_top(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (index, c) in text.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

/// The pseudocode's header line: the first line outside a struct block
/// that reads as a prototype with a body.
pub fn header_index(lines: &[&str]) -> Option<usize> {
    let mut depth = 0i32;
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if depth == 0
            && !trimmed.starts_with("//")
            && !trimmed.starts_with("struct ")
            && !trimmed.starts_with("union ")
            && Prototype::parse(trimmed).is_some()
        {
            return Some(index);
        }
        depth += trimmed.matches('{').count() as i32 - trimmed.matches('}').count() as i32;
        depth = depth.max(0);
    }
    None
}

/// The type the pseudocode declares `name` with: a parameter in the
/// header, or a local's declaration (`char *v1 = …;`, `uint64_t
/// local_30;`).
pub fn declared_type(lines: &[&str], name: &str) -> Option<String> {
    let header = header_index(lines);
    if let Some(index) = header
        && let Some(param) = Prototype::parse(lines[index])
            .as_ref()
            .and_then(|prototype| prototype.param(name))
    {
        return Some(param.ty.clone());
    }
    let body = header.map_or(0, |index| index + 1);
    for line in &lines[body.min(lines.len())..] {
        let statement = line.trim();
        if let Some(ty) = declaration_type(statement, name) {
            return Some(ty);
        }
    }
    None
}

/// The type of `name` in one declaration statement.
fn declaration_type(statement: &str, name: &str) -> Option<String> {
    let statement = statement.strip_prefix("extern ").unwrap_or(statement);
    let mut search = 0;
    while let Some(found) = statement[search..].find(name) {
        let at = search + found;
        search = at + name.len();
        let before = &statement[..at];
        let after = statement[at + name.len()..].trim_start();
        if before.ends_with(ident_char) || after.starts_with(ident_char) {
            continue;
        }
        if !(after.starts_with('=') && !after.starts_with("==")
            || after.starts_with(';')
            || after.starts_with('['))
        {
            continue;
        }
        let ty = before.trim_end();
        let words_ok = ty.chars().all(|c| ident_char(c) || c == ' ' || c == '*');
        if ty.is_empty() || !words_ok || !ty.chars().next().is_some_and(|c| c.is_alphabetic()) {
            return None;
        }
        let ty = match after.strip_prefix('[') {
            Some(rest) => format!(
                "{ty} [{}",
                rest.split(';').next()?.split('=').next()?.trim()
            ),
            None => ty.to_owned(),
        };
        return Some(ty);
    }
    None
}

/// The struct or union a type names: `struct conn *` is `conn`.
pub fn struct_name(ty: &str) -> Option<(TypeKind, String)> {
    let ty = ty.trim().trim_start_matches("const ").trim();
    let (kind, rest) = match ty.strip_prefix("struct ") {
        Some(rest) => (TypeKind::Struct, rest),
        None => (TypeKind::Union, ty.strip_prefix("union ")?),
    };
    let name: String = rest.trim().chars().take_while(|c| ident_char(*c)).collect();
    is_identifier(&name).then_some((kind, name))
}

/// A field access in a line: the field is reached through `base` with
/// `->` (or `.`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldAccess {
    pub base: String,
    pub arrow: bool,
}

/// Whether `word` is a field in `line` (it follows `->` or `.`), and the
/// identifier before that when it is a plain name.
pub fn field_access(line: &str, word: &str) -> Option<FieldAccess> {
    let mut search = 0;
    while let Some(found) = line[search..].find(word) {
        let at = search + found;
        search = at + word.len();
        let after = &line[at + word.len()..];
        if after.starts_with(ident_char) {
            continue;
        }
        let before = line[..at].trim_end();
        let (rest, arrow) = if let Some(rest) = before.strip_suffix("->") {
            (rest, true)
        } else if let Some(rest) = before.strip_suffix('.') {
            if rest.ends_with(|c: char| c.is_ascii_digit()) {
                continue;
            }
            (rest, false)
        } else {
            continue;
        };
        let rest = rest.trim_end();
        let base: String = rest
            .chars()
            .rev()
            .take_while(|c| ident_char(*c))
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        return Some(FieldAccess { base, arrow });
    }
    None
}

/// The `struct name { … };` block the pseudocode declares at its top
/// (the decompiler's inferred layout), as text.
pub fn inferred_block(lines: &[&str], name: &str) -> Option<String> {
    let opening = [format!("struct {name} {{"), format!("union {name} {{")];
    let start = lines
        .iter()
        .position(|line| opening.iter().any(|open| line.trim() == open))?;
    let mut block = Vec::new();
    for line in &lines[start..] {
        block.push(*line);
        if line.trim().starts_with("};") {
            return Some(block.join("\n"));
        }
    }
    None
}

/// The pseudocode's inferred struct names (`s_1000007f4_1`), which are
/// not stored types.
pub fn is_inferred_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("s_") else {
        return false;
    };
    let mut parts = rest.split('_');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(address), Some(n), None)
            if !address.is_empty()
                && address.chars().all(|c| c.is_ascii_hexdigit())
                && !n.is_empty()
                && n.chars().all(|c| c.is_ascii_digit())
    )
}

/// `decl` with its member `old` renamed to `new`: the member's name in
/// its declarator, the type before it untouched. `None` when no member
/// line names `old`.
pub fn rename_field(decl: &str, old: &str, new: &str) -> Option<String> {
    if !is_identifier(old) || !is_identifier(new) {
        return None;
    }
    let mut depth = 0i32;
    let mut done = false;
    let mut out = Vec::new();
    for line in decl.split('\n') {
        let mut replaced = line.to_owned();
        if !done && depth == 1 {
            let code_end = line.find("//").unwrap_or(line.len());
            let code = &line[..code_end];
            if let Some(at) = member_name_at(code, old) {
                replaced = format!("{}{new}{}", &line[..at], &line[at + old.len()..]);
                done = true;
            }
        }
        depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
        out.push(replaced);
    }
    done.then(|| out.join("\n"))
}

/// Where a member declaration (`  uint64_t statp;`, `char name[8];`,
/// `int (*cb)(int);`, `unsigned f : 3;`) names `name`: the occurrence
/// after the type, followed by `;`, `[`, `)`, `:` or `,`.
fn member_name_at(code: &str, name: &str) -> Option<usize> {
    let mut search = 0;
    let mut found_at = None;
    while let Some(found) = code[search..].find(name) {
        let at = search + found;
        search = at + name.len();
        let before = &code[..at];
        let after = code[at + name.len()..].trim_start();
        if before.ends_with(ident_char) || code[at + name.len()..].starts_with(ident_char) {
            continue;
        }
        // The first word is the type, never the member.
        if before.trim().is_empty() {
            continue;
        }
        if after.starts_with([';', '[', ')', ':', ',']) {
            found_at = Some(at);
            break;
        }
    }
    found_at
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_pages_keep_valid_rows_but_incomplete_lookups_report_the_count() {
        let page = TypePage::parse(&json!({
            "status":"complete", "rows":[{}, {"kind":"struct","name":"ok"}, null],
            "total":5, "next_offset":3
        }))
        .unwrap();
        assert_eq!(page.status, Status::Partial);
        assert_eq!(page.skipped, 2);
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.rows[0].name, "ok");
        assert_eq!(page.next_offset, Some(3));
        assert_eq!(
            page.checked_rows().unwrap_err(),
            "Could not read 2 malformed type rows."
        );
    }

    #[test]
    fn malformed_diagnostics_keep_their_severity_and_do_not_hide_valid_messages() {
        let reply = DefineReply::parse(&json!({
            "status":"rejected", "errors":[{},{"message":"missing name"},null],
            "warnings":[{"message":false}]
        }))
        .unwrap();
        assert_eq!(
            reply.errors[0].message,
            "Could not read 2 malformed diagnostic rows."
        );
        assert_eq!(reply.errors[1].message, "missing name");
        assert_eq!(
            reply.warnings[0].message,
            "Could not read 1 malformed diagnostic row."
        );
        assert!(reply.blocked());
    }

    #[test]
    fn malformed_layouts_stop_preflight_but_never_hide_a_stored_revision() {
        let mut reply = checked();
        reply["types"][0]["fields"][0] = json!({});
        reply["types"][1] = json!(null);
        reply["types"][2]["enumerators"][1] = json!([]);
        assert_eq!(
            DefineReply::parse(&reply).unwrap_err(),
            "Could not read 3 malformed type layout rows."
        );
        reply["status"] = json!("applied");
        reply["revision"] = json!(7);
        let stored = DefineReply::parse(&reply).unwrap();
        assert_eq!(stored.skipped_layouts, 3);
        assert_eq!(stored.types.len(), 1);
        assert_eq!(stored.revision, Some(7));
        assert!(stored.status.stored());
    }

    fn checked() -> Value {
        json!({
            "status": "checked",
            "abi": "apple-arm64",
            "message": "check: nothing was stored",
            "types": [
                {"kind": "struct", "name": "p", "size": 12, "align": 4, "source": "declared",
                 "fields": [
                    {"name": "a", "type": "char", "offset": 0, "size": 1, "align": 1},
                    {"name": "b", "type": "int", "offset": 4, "size": 4, "align": 4},
                    {"name": "c", "type": "short", "offset": 8, "size": 2, "align": 2},
                    {"name": "f", "type": "unsigned int", "offset": 8,
                     "bits": {"bit_offset": 16, "width": 3}},
                 ]},
                {"kind": "union", "name": "u", "size": 8, "align": 8,
                 "fields": [
                    {"name": "a", "type": "int", "offset": 0, "size": 4},
                    {"name": "b", "type": "double", "offset": 0, "size": 8},
                 ]},
                {"kind": "enum", "name": "e", "size": 4, "align": 4,
                 "enumerators": [["A", 0], ["B", 5]]},
                {"kind": "typedef", "name": "p_t", "size": 12, "align": 4, "type": "struct p"},
            ],
            "prototypes": ["int f(int x)"],
            "variables": ["int gv"],
        })
    }

    #[test]
    fn a_checked_layout_lists_fields_padding_and_the_tail() {
        let reply = DefineReply::parse(&checked()).unwrap();
        assert_eq!(reply.status, DefineStatus::Checked);
        assert_eq!(reply.abi.as_deref(), Some("apple-arm64"));
        assert!(!reply.blocked());
        assert_eq!(reply.prototypes, ["int f(int x)"]);
        let p = &reply.types[0];
        assert_eq!(p.title(), "struct p");
        assert_eq!(p.fields[3].bits, Some((16, 3)));
        assert_eq!(
            p.rows(),
            vec![
                LayoutRow::Field {
                    index: 0,
                    offset: 0,
                    size: Some(1)
                },
                LayoutRow::Padding { offset: 1, size: 3 },
                LayoutRow::Field {
                    index: 1,
                    offset: 4,
                    size: Some(4)
                },
                LayoutRow::Field {
                    index: 2,
                    offset: 8,
                    size: Some(2)
                },
                // Bits 16..19 of the unit at 8 reach byte 10.
                LayoutRow::Field {
                    index: 3,
                    offset: 8,
                    size: None
                },
                LayoutRow::Padding {
                    offset: 11,
                    size: 1
                },
            ]
        );
        assert_eq!(p.padding(), 4);
        assert_eq!(
            p.summary(),
            "Size 0xc (12 bytes) · align 4 · 4 bytes padding"
        );
        // A union's members overlap: no padding rows.
        let u = &reply.types[1];
        assert!(
            u.rows()
                .iter()
                .all(|row| matches!(row, LayoutRow::Field { .. }))
        );
        assert_eq!(
            reply.types[2].enumerators,
            [("A".into(), 0), ("B".into(), 5)]
        );
        assert_eq!(reply.types[3].target.as_deref(), Some("struct p"));
    }

    #[test]
    fn rejected_text_keeps_the_engines_position_and_message() {
        let reply = DefineReply::parse(&json!({
            "status": "rejected",
            "errors": [{"line": 2, "column": 7, "message": "expected ';' but found '}'"}],
            "message": "Nothing was stored: fix the declarations and send them again.",
        }))
        .unwrap();
        assert!(reply.blocked());
        assert!(!reply.needs_replace());
        let error = &reply.errors[0];
        assert_eq!(error.text(), "Line 2, column 7: expected ';' but found '}'");
        assert_eq!(error.char_index("struct a {\n  int x }\n"), Some(17));
        // Past the end of its line, the position stays on the line.
        let wide = Diagnostic {
            line: Some(1),
            column: Some(99),
            message: "x".into(),
        };
        assert_eq!(wide.char_index("ab\ncd"), Some(2));
        let refused = DefineReply::parse(&json!({
            "status": "rejected",
            "types": [],
            "refused": [{"kind": "struct", "name": "conn",
                "message": "already defined differently; pass replace true to replace it"}],
        }))
        .unwrap();
        assert!(refused.needs_replace());
        assert_eq!(refused.refused[0].name, "conn");
        // A reply with neither a known status nor a layout is an error.
        assert!(DefineReply::parse(&json!({"status": "weird"})).is_err());
    }

    #[test]
    fn listing_rows_name_definitions_signatures_variables_and_globals() {
        let page = TypePage::parse(&json!({
            "status": "complete", "total": 4, "revision": 7, "next_offset": 4,
            "counts": {"struct": 1, "variable": 1, "global": 1, "function_signature": 1},
            "rows": [
                {"kind": "struct", "key": "fts_ent", "decl": "struct fts_ent {\n};",
                 "size": 112, "field_count": 3, "source": "declared", "by": "user"},
                {"kind": "function_signature", "key": "0x1000040f4", "address": "0x1000040f4",
                 "name": "report", "decl": "void report(struct err_s *e)", "source": "declared"},
                {"kind": "variable", "key": "0x1000007f4/x0", "type": "struct fts_ent *",
                 "size": 8, "source": "debug_info"},
                {"kind": "global", "key": "0x10000c02c", "type": "uint32_t", "name": "f_reverse",
                 "source": "declared"},
            ],
        }))
        .unwrap();
        assert_eq!(page.count("struct"), Some(1));
        let [s, f, v, g] = &page.rows[..] else {
            panic!("four rows")
        };
        assert_eq!(
            (s.kind, s.name.as_str(), s.size),
            (TypeKind::Struct, "fts_ent", Some(112))
        );
        assert!(s.editable() && s.removable());
        assert_eq!(s.type_text().as_deref(), Some("struct fts_ent"));
        assert_eq!(
            (f.kind, f.address, f.name.as_str()),
            (TypeKind::Signature, Some(0x1000040f4), "report")
        );
        assert_eq!(v.address, Some(0x1000007f4));
        assert_eq!(v.variable.as_deref(), Some("x0"));
        assert_eq!(v.source, TypeSource::DebugInfo);
        assert_eq!(v.source.label(), "Observed");
        assert_eq!(v.c_text(), "struct fts_ent *x0");
        assert_eq!(g.c_text(), "uint32_t f_reverse");
        assert_eq!(
            remove_arguments("b", v).unwrap(),
            json!({"binary_id": "b", "kind": "variable", "address": "0x1000007f4",
                   "variable": "x0", "by": "user", "budget_ms": PREPARE_BUDGET_MS})
        );
        assert_eq!(remove_arguments("b", s).unwrap()["name"], "fts_ent");
        // Built-ins have no key: their name is it, and they stay.
        let builtin = TypeRow::parse(&json!({"kind": "typedef", "name": "off_t",
            "decl": "typedef long long off_t;", "source": "builtin"}))
        .unwrap();
        assert_eq!(builtin.key, "off_t");
        assert!(!builtin.removable());
        let query = TypesQuery {
            filter: TypeFilter::Functions,
            query: " rep ".into(),
        };
        let args = query.arguments("b", 128);
        assert_eq!(
            (args["kind"].as_str(), args["query"].as_str()),
            (Some("signature"), Some("rep"))
        );
        assert_eq!(args["offset"], 128);
        assert_eq!(
            TypesQuery {
                filter: TypeFilter::Builtin,
                query: String::new()
            }
            .arguments("b", 0)["builtin"],
            true
        );
    }

    #[test]
    fn apply_requests_and_replies() {
        let request = ApplyRequest {
            target: ApplyTarget::Variable {
                function: 0x1000007f4,
                variable: "x0".into(),
            },
            text: " struct fts_ent * ".into(),
            name: Some("  ".into()),
        };
        let args = request.arguments("b");
        assert_eq!(args["variable"], "x0");
        assert_eq!(args["type"], "struct fts_ent *");
        assert!(args.get("name").is_none());
        assert_eq!(request.target.entry(), (VARIABLE, "0x1000007f4/x0".into()));
        let global = ApplyRequest {
            target: ApplyTarget::Global { address: 0x10 },
            text: "uint32_t".into(),
            name: Some("flag".into()),
        }
        .arguments("b");
        assert_eq!(
            (global["global"].as_bool(), global["name"].as_str()),
            (Some(true), Some("flag"))
        );

        let partial = ApplyReply::parse(&json!({
            "status": "partial", "kind": "variable", "key": "0x1000007f4/x0", "revision": 2,
            "applied": {"function": "0x1000007f4", "variable": "x0", "type": "struct fts_ent *"},
            "message": "The type was stored as revision 2, but decompile does not show it",
        }));
        assert!(partial.status.stored());
        assert_eq!(
            partial.entry,
            Some((VARIABLE.into(), "0x1000007f4/x0".into()))
        );
        assert_eq!(partial.shown.as_deref(), Some("struct fts_ent *x0"));
        assert!(partial.explanation().starts_with("The type was stored"));
        let rejected = ApplyReply::parse(&json!({
            "status": "rejected",
            "errors": [{"column": 8, "message": "unknown type name 'strct'"}],
            "message": "Nothing was stored.",
        }));
        assert!(!rejected.status.stored());
        assert_eq!(
            rejected.explanation(),
            "Column 8: unknown type name 'strct'"
        );
    }

    #[test]
    fn a_header_reads_as_a_prototype_and_takes_a_parameter_type() {
        let header = "uint64_t sub_1000007f4(uint64_t x0, uint64_t x1) {";
        let prototype = Prototype::parse(header).unwrap();
        assert_eq!(prototype.name, "sub_1000007f4");
        assert_eq!(prototype.param("x1").unwrap().ty, "uint64_t");
        let typed = prototype.with_param_type("x0", "struct fts_ent *").unwrap();
        assert_eq!(
            typed.render(),
            "uint64_t sub_1000007f4(struct fts_ent *x0, uint64_t x1)"
        );
        assert_eq!(
            Prototype::parse("void report(void) {").unwrap().render(),
            "void report(void)"
        );
        assert!(Prototype::parse("char *f(char *s, ...)").unwrap().variadic);
        for not_header in [
            "if (x0 > 1) {",
            "return strcoll(a, b);",
            "uint64_t f(?) {",
            "v1 = f(x);",
            "while (v1 != 0) {",
        ] {
            assert_eq!(Prototype::parse(not_header), None, "{not_header}");
        }
        let lines = [
            "struct s_1000007f4_1 {",
            "    uint8_t pad_0[0x20];",
            "    uint64_t field_20;",
            "};",
            "// assumes: aapcs64 at 1 call with inferred arguments",
            header,
            "    extern uint32_t g_10000c02c;",
            "    struct s_1000007f4_1 *v1 = (struct s_1000007f4_1 *)*(uint64_t*)(x0 + 0x60);",
            "    uint64_t local_30;",
            "    char buf[16];",
            "    if ((int64_t)v1->field_20 > 0) return 1;",
            "}",
        ];
        assert_eq!(header_index(&lines), Some(5));
        assert_eq!(declared_type(&lines, "x1").as_deref(), Some("uint64_t"));
        assert_eq!(
            declared_type(&lines, "v1").as_deref(),
            Some("struct s_1000007f4_1 *")
        );
        assert_eq!(
            declared_type(&lines, "local_30").as_deref(),
            Some("uint64_t")
        );
        assert_eq!(declared_type(&lines, "buf").as_deref(), Some("char [16]"));
        assert_eq!(
            declared_type(&lines, "g_10000c02c").as_deref(),
            Some("uint32_t")
        );
        assert_eq!(declared_type(&lines, "field_20"), None);
        // The field and the struct it belongs to.
        let access = field_access(lines[10], "field_20").unwrap();
        assert_eq!(
            access,
            FieldAccess {
                base: "v1".into(),
                arrow: true
            }
        );
        assert_eq!(field_access(lines[10], "v1"), None);
        let ty = declared_type(&lines, &access.base).unwrap();
        assert_eq!(
            struct_name(&ty),
            Some((TypeKind::Struct, "s_1000007f4_1".into()))
        );
        assert!(is_inferred_name("s_1000007f4_1"));
        assert!(!is_inferred_name("stat"));
        assert_eq!(
            inferred_block(&lines, "s_1000007f4_1").unwrap(),
            lines[..4].join("\n")
        );
        assert_eq!(declarator("char [8]", "name"), "char name[8]");
    }

    #[test]
    fn a_field_is_renamed_in_its_declarator_only() {
        let decl = "struct fts_ent {\n    uint8_t pad_0[96]; // 0x0\n    uint64_t statp; // 0x60\n    char name[8]; // 0x68\n    int (*cb)(int name); // 0x70\n}; // size 0x78, align 8";
        let renamed = rename_field(decl, "statp", "st_mtime").unwrap();
        assert!(renamed.contains("    uint64_t st_mtime; // 0x60"));
        assert!(renamed.contains("char name[8]"));
        let array = rename_field(decl, "name", "path").unwrap();
        assert!(array.contains("char path[8]; // 0x68"));
        assert!(
            array.contains("int (*cb)(int name)"),
            "only the member: {array}"
        );
        assert!(
            rename_field(decl, "cb", "callback")
                .unwrap()
                .contains("(*callback)(int name)")
        );
        assert_eq!(rename_field(decl, "missing", "x"), None);
        assert_eq!(rename_field(decl, "statp", "not valid"), None);
        // A member named like its type keeps the type.
        let same =
            rename_field("struct a {\n    time_t time_t2; time_t t;\n};", "t", "when").unwrap();
        assert!(same.contains("time_t when;"));
        let bits = rename_field("struct b {\n    unsigned f : 3;\n};", "f", "flags").unwrap();
        assert!(bits.contains("unsigned flags : 3;"));
    }
}
