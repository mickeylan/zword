// theme-lint: 0
//! Pinned graph and semantic-document readers.

use std::io::{self, Write};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use super::tools::{Instruction, Status, hex, parse_address, reply_message};

/// Blocks read from a saved graph: enough for every block of nearly any
/// function (vim's largest has 1,624). Pages stop here.
pub const GRAPH_BLOCK_LIMIT: usize = 4096;
const SEMANTIC_PAGE_BYTES: usize = 64 * 1024;
const SEMANTIC_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;
const SEMANTIC_DISPLAY_BYTES: usize = 2 * 1024 * 1024;
const SEMANTIC_LINE_BYTES: usize = 4096;

#[derive(Debug, Clone)]
pub struct GraphBlock {
    pub address: u64,
    pub instructions: Vec<Instruction>,
    pub successors: Vec<u64>,
}

#[derive(Debug, Clone)]
pub struct GraphDocument {
    pub entry: u64,
    pub status: Status,
    pub blocks: Vec<GraphBlock>,
    pub total_blocks: usize,
    pub warnings: Vec<String>,
    /// Earlier pages remain usable if a later bounded read fails.
    pub read_error: Option<String>,
}

impl GraphDocument {
    pub fn new(entry: u64) -> Self {
        Self {
            entry,
            status: Status::Missing,
            blocks: Vec::new(),
            total_blocks: 0,
            warnings: Vec::new(),
            read_error: None,
        }
    }

    pub fn append(
        &mut self,
        reply: &Value,
        binary_id: &str,
        artifact_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Option<usize>, String> {
        let status = Status::parse(&reply["status"]);
        if !status.has_answer() {
            if offset == 0 && matches!(status, Status::Unsupported | Status::NotFound) {
                let message = reply_message(reply, status.label());
                self.status = status;
                self.warnings.push(message);
                return Ok(None);
            }
            return Err(reply_message(reply, status.label()));
        }
        check_identity(reply, binary_id, self.entry, artifact_id)?;
        if unsigned(reply, "offset")? != offset {
            return Err("Graph page offset did not match the request.".into());
        }
        let total = unsigned(reply, "block_count")?;
        let rows = reply["blocks"]
            .as_array()
            .ok_or("Graph page has no blocks list.")?;
        if self.blocks.len() != offset
            || (offset > 0 && self.total_blocks != total)
            || rows.len() > limit
            || rows.len() > GRAPH_BLOCK_LIMIT.saturating_sub(offset)
        {
            return Err("Graph page changed its block count or exceeded the request.".into());
        }
        let next = next_offset(reply, offset, rows.len(), total)?;
        let blocks = rows
            .iter()
            .map(parse_block)
            .collect::<Result<Vec<_>, _>>()?;
        let mut addresses = self
            .blocks
            .iter()
            .map(|block| block.address)
            .collect::<std::collections::HashSet<_>>();
        if blocks.iter().any(|block| !addresses.insert(block.address)) {
            return Err("Graph page repeated a block address.".into());
        }
        if offset == 0 || status == Status::Partial {
            self.status = status;
        }
        self.total_blocks = total;
        self.blocks.extend(blocks);
        for warning in reply["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let warning = super::text::label(warning);
            if !self.warnings.contains(&warning) {
                self.warnings.push(warning);
            }
        }
        Ok(next.filter(|&next| next < GRAPH_BLOCK_LIMIT))
    }
}

fn parse_block(row: &Value) -> Result<GraphBlock, String> {
    let address = parse_address(&row["start"]).ok_or("Graph block has no valid start address.")?;
    let instructions = row["instructions"]
        .as_array()
        .ok_or("Graph block has no instructions list.")?
        .iter()
        .map(|value| Instruction::parse(value).ok_or("Graph instruction has no valid address."))
        .collect::<Result<_, _>>()?;
    let successors = row["successors"]
        .as_array()
        .ok_or("Graph block has no successor list.")?
        .iter()
        .map(|value| parse_address(value).ok_or("Graph link has no valid destination."))
        .collect::<Result<_, _>>()?;
    Ok(GraphBlock {
        address,
        instructions,
        successors,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticKind {
    Ir,
    Ssa,
    Hir,
}

impl SemanticKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ir => "IR",
            Self::Ssa => "SSA",
            Self::Hir => "HIR",
        }
    }

    fn wire(self) -> &'static str {
        match self {
            Self::Ir => "ir",
            Self::Ssa => "ssa",
            Self::Hir => "hir",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SemanticDocument {
    pub kind: SemanticKind,
    pub status: Status,
    pub message: Option<String>,
    pub pin: Option<SemanticPin>,
    pub lines: Arc<[String]>,
    pub display_truncated: bool,
}

impl SemanticDocument {
    pub fn unavailable(kind: SemanticKind, status: Status, message: String) -> Self {
        Self {
            kind,
            status,
            message: Some(message),
            pin: None,
            lines: Arc::default(),
            display_truncated: false,
        }
    }

    /// Some engine versions return parameter or archive errors through MCP.
    pub fn read_error(kind: SemanticKind, message: String) -> Result<Self, String> {
        let detail = message.to_ascii_lowercase();
        let selector_unavailable = kind == SemanticKind::Hir
            && (detail.contains("unknown variant")
                || detail.contains("unknown document")
                || detail.contains("invalid enum")
                || detail.contains("must be one of"));
        let archive_unavailable = detail.contains(&format!("has no {} document", kind.wire()))
            || detail.contains(&format!("no archived {} document", kind.wire()));
        if selector_unavailable || archive_unavailable {
            Ok(Self::unavailable(kind, Status::Unsupported, message))
        } else {
            Err(message)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticPin {
    pub artifact_id: String,
    pub digest: String,
    pub schema_version: u64,
    pub byte_count: usize,
}

pub struct SemanticReader {
    pub kind: SemanticKind,
    binary_id: String,
    address: u64,
    artifact_id: String,
    pin: Option<SemanticPin>,
    bytes: Vec<u8>,
}

impl SemanticReader {
    pub fn new(kind: SemanticKind, binary_id: String, address: u64, artifact_id: String) -> Self {
        Self {
            kind,
            binary_id,
            address,
            artifact_id,
            pin: None,
            bytes: Vec::new(),
        }
    }

    pub fn arguments(&self) -> Value {
        json!({
            "binary_id": self.binary_id,
            "address": hex(self.address),
            "artifact_id": self.artifact_id,
            "document": self.kind.wire(),
            "offset": self.bytes.len(),
            "limit": SEMANTIC_PAGE_BYTES,
        })
    }

    pub fn append(&mut self, reply: &Value) -> Result<Option<SemanticDocument>, String> {
        let status = Status::parse(&reply["status"]);
        if !status.has_answer() {
            return Ok(Some(SemanticDocument::unavailable(
                self.kind,
                status.clone(),
                reply_message(reply, status.label()),
            )));
        }
        check_identity(reply, &self.binary_id, self.address, &self.artifact_id)?;
        if reply["document"] != self.kind.wire() || unsigned(reply, "offset")? != self.bytes.len() {
            return Err("Semantic page kind or offset did not match the request.".into());
        }
        let byte_count = unsigned(reply, "document_bytes")?;
        let schema_version = reply["schema_version"]
            .as_u64()
            .ok_or("Semantic page has no schema version.")?;
        let digest = reply["document_sha256"]
            .as_str()
            .filter(|value| value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit()))
            .ok_or("Semantic page has no valid document digest.")?
            .to_owned();
        let pin = SemanticPin {
            artifact_id: self.artifact_id.clone(),
            digest,
            schema_version,
            byte_count,
        };
        if self.pin.as_ref().is_some_and(|first| first != &pin) {
            return Err("Semantic document changed while paging.".into());
        }
        if byte_count > SEMANTIC_DOCUMENT_BYTES {
            return Ok(Some(SemanticDocument {
                pin: Some(pin),
                ..SemanticDocument::unavailable(
                    self.kind,
                    Status::Partial,
                    format!(
                        "The archive exceeds the {} MiB viewer limit.",
                        SEMANTIC_DOCUMENT_BYTES / 1024 / 1024
                    ),
                )
            }));
        }
        let count = unsigned(reply, "page_bytes")?;
        let encoded = reply["data_base64"]
            .as_str()
            .ok_or("Semantic page has no encoded bytes.")?;
        if count > SEMANTIC_PAGE_BYTES || encoded.len() > SEMANTIC_PAGE_BYTES.div_ceil(3) * 4 {
            return Err("Semantic page exceeded its byte limit.".into());
        }
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|error| format!("Invalid semantic page encoding: {error}"))?;
        if bytes.len() != count {
            return Err("Semantic page byte count did not match decoded data.".into());
        }
        let next = next_offset(reply, self.bytes.len(), count, byte_count)?;
        self.bytes.extend(bytes);
        if next.is_some() {
            self.pin = Some(pin);
            return Ok(None);
        }
        let document: Value = serde_json::from_slice(&self.bytes)
            .map_err(|error| format!("Invalid archived {} JSON: {error}", self.kind.label()))?;
        if !document.is_object() {
            return Err("Archived semantic JSON must be an object.".into());
        }
        let status = Status::parse(&document["status"]);
        let mut preview = Preview::default();
        let mut display_truncated = serde_json::to_writer_pretty(&mut preview, &document).is_err();
        if display_truncated {
            preview.0.truncate(
                preview
                    .0
                    .iter()
                    .rposition(|&byte| byte == b'\n')
                    .unwrap_or(0),
            );
        }
        let lines = String::from_utf8_lossy(&preview.0)
            .lines()
            .map(|line| {
                let line = super::text::line(line);
                if line.len() > SEMANTIC_LINE_BYTES {
                    display_truncated = true;
                    format!(
                        "{} …",
                        &line[..line.floor_char_boundary(SEMANTIC_LINE_BYTES)]
                    )
                } else {
                    line
                }
            })
            .collect();
        Ok(Some(SemanticDocument {
            kind: self.kind,
            status,
            message: document["message"].as_str().map(super::text::label),
            pin: Some(pin),
            lines,
            display_truncated,
        }))
    }
}

#[derive(Default)]
struct Preview(Vec<u8>);

impl Write for Preview {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let count = data.len().min(SEMANTIC_DISPLAY_BYTES - self.0.len());
        if count == 0 && !data.is_empty() {
            return Err(io::Error::other("semantic preview limit"));
        }
        self.0.extend_from_slice(&data[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn unsigned(reply: &Value, field: &str) -> Result<usize, String> {
    reply[field]
        .as_u64()
        .and_then(|value| usize::try_from(value).ok())
        .ok_or_else(|| format!("The reply has no valid {field}."))
}

fn check_identity(
    reply: &Value,
    binary_id: &str,
    address: u64,
    artifact_id: &str,
) -> Result<(), String> {
    if reply["binary_id"] != binary_id
        || parse_address(&reply["address"]) != Some(address)
        || reply["artifact_id"] != artifact_id
    {
        return Err("The reply does not match the requested pinned artifact.".into());
    }
    Ok(())
}

fn next_offset(
    reply: &Value,
    offset: usize,
    count: usize,
    total: usize,
) -> Result<Option<usize>, String> {
    let end = offset
        .checked_add(count)
        .filter(|&end| end <= total)
        .ok_or("The page exceeds the pinned artifact.")?;
    let expected = (end < total).then_some(end);
    let reported = if reply["next_offset"].is_null() {
        None
    } else {
        Some(unsigned(reply, "next_offset")?)
    };
    if expected != reported || (reported.is_some() && count == 0) {
        return Err("The reply has a missing or noncontiguous continuation offset.".into());
    }
    Ok(reported)
}
