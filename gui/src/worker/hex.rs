// theme-lint: 0
//! Byte reads for the Hex view: the image layout from `inspect_artifact`,
//! whole 4 KiB pages through `read_native_bytes` (virtual addresses) or
//! `read_artifact_bytes` (file offsets, for a file that did not parse),
//! and `resolve_data` for a data location.

use std::sync::atomic::Ordering;
use std::sync::mpsc::Sender;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use super::Worker;
use crate::mcp::tools::{ReadNativeBytes, Status, reply_message};
use crate::overview::Summary;
use crate::views::hex::{
    DataFacts, HexSource, Layout, PAGE, PageBytes, PageKey, PageReply, Region, SectionSpan, Space,
};

/// Segment pages `inspect_artifact` is asked for before the layout is
/// taken as it stands (64 segments each).
const LAYOUT_PAGES: usize = 16;

/// The dump's layout from an `inspect_artifact` summary: every segment
/// with an address, named by its sections.
pub(crate) fn layout_from_summary(summary: &Summary) -> Layout {
    let regions = summary
        .segments
        .iter()
        .filter_map(|segment| {
            let start = segment.address?;
            let backed = segment.file_offset.is_some();
            Some(Region {
                name: segment.name.clone(),
                start,
                len: if backed { segment.file_size } else { 0 },
                mem_len: segment.memory_size.max(segment.file_size),
                file_offset: segment.file_offset,
                permissions: segment.permissions(),
            })
        })
        .collect();
    let sections = summary
        .sections
        .iter()
        .filter_map(|section| {
            Some(SectionSpan {
                name: if section.segment.is_empty() {
                    section.name.clone()
                } else {
                    format!("{},{}", section.segment, section.name)
                },
                start: section.address?,
                size: section.size,
                kind: section.kind.clone(),
            })
        })
        .collect();
    Layout::new(Space::Address, regions, sections)
}

/// Parse a `read_artifact_bytes` page read at `offset`.
pub(crate) fn parse_artifact_page(reply: &Value, offset: u64) -> Result<PageBytes, String> {
    if reply["offset"].as_u64() != Some(offset) {
        return Err(reply_message(
            reply,
            "read_artifact_bytes returned a different offset",
        ));
    }
    let data = reply["data_base64"]
        .as_str()
        .ok_or_else(|| reply_message(reply, "read_artifact_bytes returned no bytes"))?;
    let bytes = STANDARD
        .decode(data)
        .map_err(|error| format!("read_artifact_bytes returned invalid base64 ({error})"))?;
    if bytes.len() as u64 > PAGE {
        return Err("read_artifact_bytes returned too many bytes".into());
    }
    Ok(PageBytes {
        start: offset,
        bytes,
        file_offset: Some(offset),
        source_index: 0,
    })
}

impl Worker {
    /// The layout of a dump: the image's segments, or the whole file when
    /// the source is a file or the image reports no addressed segment.
    pub(crate) fn hex_layout(
        &self,
        source: &HexSource,
        current: &dyn Fn() -> bool,
    ) -> Result<Layout, String> {
        if let HexSource::Image(id) = source {
            let mut summary: Option<Summary> = None;
            let mut offset = 0;
            for _ in 0..LAYOUT_PAGES {
                let reply = self.call(
                    "inspect_artifact",
                    json!({ "binary_id": id, "limit": 64, "offset": offset }),
                    current,
                )?;
                let page = match Summary::parse(&reply) {
                    Ok(page) => page,
                    // No image description (an unsupported format): the
                    // file by offset serves instead.
                    Err(_) if summary.is_none() => break,
                    Err(error) => return Err(error),
                };
                let next = page.next_offset;
                match &mut summary {
                    Some(summary) => summary.segments.extend(page.segments),
                    None => summary = Some(page),
                }
                match next {
                    Some(next) if next > offset => offset = next,
                    _ => break,
                }
            }
            if let Some(summary) = summary {
                let layout = layout_from_summary(&summary);
                if !layout.is_empty() {
                    return Ok(layout);
                }
            }
        }
        let reply = self.call(
            "read_artifact_bytes",
            json!({ "binary_id": source.id(), "offset": 0, "length": 1 }),
            current,
        )?;
        let total = reply["total_bytes"]
            .as_u64()
            .ok_or_else(|| reply_message(&reply, "read_artifact_bytes returned no file size"))?;
        if total == 0 {
            return Err("The file is empty.".into());
        }
        Ok(Layout::file(total))
    }

    /// Read one page of `layout` on its own thread; the answer goes to
    /// `send` (always, so the cache never waits forever) and wakes the UI.
    pub(crate) fn read_hex_page(
        &self,
        source: &HexSource,
        layout: &Layout,
        key: PageKey,
        epoch: u64,
        send: Sender<PageReply>,
    ) {
        let span = layout.page_span(key);
        let space = layout.space;
        let id = source.id().to_owned();
        let generation = self.open_generation.load(Ordering::SeqCst);
        let errors = send.clone();
        let failed = move |w: &Worker, message| {
            let _ = errors.send(PageReply {
                epoch,
                key,
                result: Err(message),
            });
            (w.repaint)();
        };
        self.spawn("zword-gui-hex-page", failed, move |w| {
            let current = || w.open_is_current(generation);
            let length = (span.end - span.start) as usize;
            let result = if length == 0 {
                Err("The page is empty.".into())
            } else {
                match space {
                    Space::Address => {
                        let read = ReadNativeBytes {
                            binary_id: &id,
                            address: span.start,
                            length,
                        };
                        w.call("read_native_bytes", read.arguments(), current)
                            .and_then(|reply| read.parse(&reply))
                            .map(|bytes| PageBytes {
                                start: bytes.address,
                                file_offset: Some(bytes.file_offset),
                                source_index: bytes.source_index,
                                bytes: bytes.bytes,
                            })
                    }
                    Space::FileOffset => w
                        .call(
                            "read_artifact_bytes",
                            json!({ "binary_id": id, "offset": span.start, "length": length }),
                            current,
                        )
                        .and_then(|reply| parse_artifact_page(&reply, span.start)),
                }
            };
            let _ = send.send(PageReply { epoch, key, result });
            (w.repaint)();
        });
    }

    /// What the engine says of a data address (`resolve_data`).
    pub(crate) fn resolve_data(
        &self,
        binary_id: &str,
        address: u64,
        current: &dyn Fn() -> bool,
    ) -> Result<DataFacts, String> {
        let reply = self.call(
            "resolve_data",
            json!({ "binary_id": binary_id, "address": crate::mcp::tools::hex(address) }),
            current,
        )?;
        if Status::parse(&reply["status"]) == Status::Failed {
            return Err(reply_message(&reply, "resolve_data failed"));
        }
        DataFacts::parse(&reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_layout_comes_from_the_segment_table() {
        let reply = json!({
            "status": "complete",
            "observed": {"image": {
                "format": "macho", "architecture": "aarch64",
                "segments": [
                    {"name": "__PAGEZERO", "address": "0x0", "file_offset": 0, "file_size": 0,
                     "memory_size": 4294967296u64},
                    {"name": "__TEXT", "address": "0x100000000", "file_offset": 65536,
                     "file_size": 32768, "memory_size": 32768, "readable": true, "executable": true},
                    {"name": "__DATA", "address": "0x10000c000", "file_offset": 114688,
                     "file_size": 16384, "memory_size": 16384, "readable": true, "writable": true},
                    {"name": "__bss_only", "address": "0x100010000", "file_size": 0,
                     "memory_size": 4096},
                    {"name": "reloc", "file_offset": 0, "file_size": 64, "memory_size": 64},
                ],
                "sections": [
                    {"segment": "__DATA", "name": "__data", "address": "0x10000c000",
                     "size": 32, "file_offset": 114688, "type": "regular"},
                ],
            }},
        });
        let layout = layout_from_summary(&Summary::parse(&reply).unwrap());
        let names: Vec<&str> = layout.regions.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["__TEXT", "__DATA"]);
        assert_eq!(layout.regions[0].permissions, "r-x");
        assert_eq!(
            layout.unbacked.len(),
            2,
            "__PAGEZERO and the zero-fill segment"
        );
        assert_eq!(
            layout.section_of(0x1_0000_c010).map(|s| s.name.as_str()),
            Some("__DATA,__data")
        );
        assert_eq!(layout.rows(), 1 + 0x800 + 1 + 0x400);
    }

    #[test]
    fn artifact_pages_are_checked() {
        let reply = json!({"offset": 4096, "data_base64": "AAEC", "total_bytes": 5000});
        let page = parse_artifact_page(&reply, 4096).unwrap();
        assert_eq!(page.bytes, vec![0, 1, 2]);
        assert_eq!(page.file_offset, Some(4096));
        assert!(parse_artifact_page(&reply, 0).is_err());
        assert!(parse_artifact_page(&json!({"offset": 0, "data_base64": "!"}), 0).is_err());
        let failed = json!({"status": "failed", "message": "no such artifact"});
        assert_eq!(
            parse_artifact_page(&failed, 0).unwrap_err(),
            "no such artifact"
        );
    }
}
