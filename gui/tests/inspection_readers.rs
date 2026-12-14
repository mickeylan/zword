use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use zword_gui::mcp::inspection::{
    GRAPH_BLOCK_LIMIT, GraphDocument, SemanticDocument, SemanticKind, SemanticReader,
};
use zword_gui::mcp::tools::Status;

fn graph_page(offset: usize, count: usize, total: usize) -> Value {
    let blocks = (offset..offset + count).map(|index| {
        let address = 0x1000 + index * 8;
        json!({
            "start": format!("0x{address:x}"),
            "instructions": [{"address": address, "size": 3, "bytes": "4889c0", "text": "mov rax,rax"}],
            "successors": [(address + 8)]
        })
    }).collect::<Vec<_>>();
    json!({
        "binary_id": "binary", "artifact_id": "graph", "address": "0x1000",
        "status": "partial", "warnings": ["coverage warning"], "offset": offset,
        "block_count": total, "blocks": blocks,
        "next_offset": (offset + count < total).then_some(offset + count)
    })
}

#[test]
fn graph_caps_blocks_without_discarding_links_or_source_addresses() {
    let mut graph = GraphDocument::new(0x1000);
    for offset in (0..GRAPH_BLOCK_LIMIT).step_by(16) {
        let page = graph_page(offset, 16, GRAPH_BLOCK_LIMIT + 6);
        assert_eq!(
            graph.append(&page, "binary", "graph", offset, 16).unwrap(),
            (offset + 16 < GRAPH_BLOCK_LIMIT).then_some(offset + 16),
        );
    }
    assert_eq!(graph.status, Status::Partial);
    assert_eq!(graph.blocks.len(), GRAPH_BLOCK_LIMIT);
    assert_eq!(graph.total_blocks - graph.blocks.len(), 6);
    let final_block = graph.blocks.last().unwrap();
    assert_eq!(final_block.instructions[0].address, final_block.address);
    assert_eq!(
        final_block.successors,
        [0x1000 + GRAPH_BLOCK_LIMIT as u64 * 8]
    );
    assert_eq!(graph.warnings, ["coverage warning"]);
}

#[test]
fn graph_rejects_stale_or_bad_continuations_and_retains_the_prefix() {
    let mut graph = GraphDocument::new(0x1000);
    let page = graph_page(0, 1, 3);
    assert_eq!(
        graph.append(&page, "binary", "graph", 0, 16).unwrap(),
        Some(1)
    );
    let mut page = graph_page(1, 1, 3);
    page["next_offset"] = json!(1);
    assert!(graph.append(&page, "binary", "graph", 1, 16).is_err());
    page["next_offset"] = json!(2);
    page["artifact_id"] = json!("wrong artifact");
    assert!(graph.append(&page, "binary", "graph", 1, 16).is_err());
    assert_eq!(graph.blocks.len(), 1);
}

fn semantic_page(kind: &str, body: &[u8], offset: usize, end: usize) -> Value {
    json!({
        "binary_id": "binary", "artifact_id": "archive", "address": 0x1000,
        "document": kind, "schema_version": 93, "document_sha256": "a".repeat(64),
        "document_bytes": body.len(), "offset": offset, "page_bytes": end - offset,
        "data_base64": STANDARD.encode(&body[offset..end]),
        "next_offset": (end < body.len()).then_some(end)
    })
}

#[test]
fn semantic_reader_reassembles_pages_before_parsing_json_or_utf8() {
    let body = "{\"status\":\"partial\",\"blocks\":[\"δ\"]}".as_bytes();
    let middle = body.iter().position(|byte| *byte == 0xce).unwrap() + 1;
    let mut reader =
        SemanticReader::new(SemanticKind::Hir, "binary".into(), 0x1000, "archive".into());
    assert_eq!(reader.arguments()["document"], "hir");
    assert!(
        reader
            .append(&semantic_page("hir", body, 0, middle))
            .unwrap()
            .is_none()
    );
    assert_eq!(reader.arguments()["offset"], middle);
    let document = reader
        .append(&semantic_page("hir", body, middle, body.len()))
        .unwrap()
        .unwrap();
    assert_eq!(document.status, Status::Partial);
    assert_eq!(document.pin.unwrap().byte_count, body.len());
    assert!(document.lines.iter().any(|line| line.contains('δ')));
}

#[test]
fn semantic_reader_rejects_mismatched_pages_and_labels_absent_archives() {
    let body = b"{\"status\":\"complete\"}";
    let mut reader =
        SemanticReader::new(SemanticKind::Ssa, "binary".into(), 0x1000, "archive".into());
    assert!(
        reader
            .append(&semantic_page("ssa", body, 0, 4))
            .unwrap()
            .is_none()
    );
    let mut page = semantic_page("ssa", body, 4, body.len());
    page["document_sha256"] = json!("b".repeat(64));
    assert!(reader.append(&page).is_err());

    let unsupported =
        SemanticDocument::read_error(SemanticKind::Hir, "unknown variant `hir`".into()).unwrap();
    assert_eq!(unsupported.status, Status::Unsupported);
    let unsupported =
        SemanticDocument::read_error(SemanticKind::Hir, "artifact has no HIR document".into())
            .unwrap();
    assert_eq!(unsupported.status, Status::Unsupported);
    assert!(
        SemanticDocument::read_error(SemanticKind::Hir, "document checksum mismatch".into())
            .is_err()
    );
}
