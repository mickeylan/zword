// theme-lint: 0
//! Text from tool replies. Keep protocol identifiers and editable payloads
//! separate from the strings that reach single-line widgets and listings.

pub(crate) use crate::theme::text::display_label as label;

/// A rendered line can be longer than a label, but not the size of an
/// entire tool reply. Count the visible escape characters against the cap.
pub(crate) fn line(value: &str) -> String {
    crate::theme::text::display_line(value, 4096)
}

pub(crate) fn document(value: &str) -> String {
    crate::theme::text::display_text(value, 4096, true)
}

/// Largest original text retained for copying or editing a single value.
/// Edits must use an exact original or fail the read, never a clipped key
/// or draft. Protocol documents, exports and encoded bytes have other limits.
pub(crate) const MAX_VALUE_BYTES: usize = 64 * 1024;

pub(crate) fn raw(value: &str) -> String {
    if value.len() <= MAX_VALUE_BYTES {
        value.to_owned()
    } else {
        let at = value.floor_char_boundary(MAX_VALUE_BYTES - '…'.len_utf8());
        format!("{}…", &value[..at])
    }
}

/// Most listings are plain ASCII. Retain an extra copy only for changed
/// lines so Copy can return the original instead of display escapes.
pub(crate) fn listing(value: &str) -> (String, Option<String>) {
    let shown = line(value);
    let original = (shown != value).then(|| raw(value));
    (shown, original)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::classes::{ClassPage, ClassSource, GlobalFacts};
    use crate::mcp::diff::HunkLine;
    use crate::mcp::tools::{
        AnnotationPage, Decompilation, Instruction, ReferenceDirection, ReferencePage, StringPage,
    };
    use crate::mcp::types::TypeRow;
    use crate::mcp::xrefs::XrefPage;
    use crate::views::{disassembly, pseudocode};
    use serde_json::json;

    const INPUT: &str = "left\n\u{202e}right";
    const DISPLAY: &str = r"left\u{a}\u{202e}right";

    #[test]
    fn code_rows_escape_unsafe_lines_and_copy_the_original() {
        let mut code = Decompilation::parse(&json!({
            "lines": [{"text": INPUT}, {"text": "original", "annotated_text": INPUT}]
        }));
        for row in &code.lines {
            assert_eq!(row.shown(), DISPLAY);
        }
        assert_eq!(
            pseudocode::copy_text(&code.lines, 0..=1, &Default::default()),
            format!("{INPUT}\n{INPUT}")
        );
        code.refresh_names(Decompilation::parse(&json!({
            "lines": [{"text": INPUT}, {"text": "original", "annotated_text": "revised"}]
        })));
        assert_eq!(code.lines[1].copy_source(), "revised");
        let instruction =
            Instruction::parse(&json!({"address": 16, "bytes": "ab", "text": INPUT})).unwrap();
        assert_eq!(instruction.text, DISPLAY);
        assert!(
            disassembly::copy_rows(
                &[instruction],
                16,
                0..=0,
                &Default::default(),
                disassembly::CopyLabels::Inside
            )
            .ends_with(INPUT)
        );
        assert!(Instruction::parse(&json!({"address": 16, "bytes": "ab\ncd"})).is_none());
        assert_eq!(
            HunkLine::parse(&json!({"kind": "+", "text": INPUT})),
            Some(HunkLine::Added(DISPLAY.into()))
        );
    }

    #[test]
    fn labels_are_safe_in_overview_calls_xrefs_globals_and_search() {
        let reply = json!({
            "status": "complete",
            "observed": {"image": {"segments": [{"name": INPUT}]}},
            "symbols": [{"name": INPUT}],
            "records": [{"name": {"text": INPUT}}],
            "callees": [{"name": INPUT, "library": INPUT}],
            "references": [{"function": {"name": INPUT}}],
            "symbol": {"name": INPUT},
            "hits": [{"text": INPUT, "section": INPUT}],
            "strings": [{"text": INPUT, "section": INPUT, "byte_length": 42, "file_offset": 0, "encoding": "utf8"}]
        });
        let summary = crate::overview::Summary::parse(&reply).unwrap();
        assert_eq!(summary.segments[0].name, DISPLAY);
        assert_eq!(
            crate::overview::SymbolPage::parse_symbols(&reply)
                .unwrap()
                .rows[0]
                .name,
            DISPLAY
        );
        assert_eq!(
            crate::overview::SymbolPage::parse_pe(&reply, false, None)
                .unwrap()
                .rows[0]
                .name,
            DISPLAY
        );
        let calls = ReferencePage::parse(&reply, ReferenceDirection::Callees).unwrap();
        assert_eq!(calls.rows[0].name.as_deref(), Some(DISPLAY));
        assert_eq!(calls.rows[0].library.as_deref(), Some(DISPLAY));
        assert_eq!(
            XrefPage::parse(&reply).unwrap().rows[0]
                .function_name
                .as_deref(),
            Some(DISPLAY)
        );
        assert_eq!(
            GlobalFacts::parse(&reply, 16)
                .unwrap()
                .symbol_name()
                .as_deref(),
            Some(DISPLAY)
        );
        let hits = crate::search::Page::parse(&reply).unwrap();
        assert_eq!(hits.hits[0].text.as_deref(), Some(DISPLAY));
        assert_eq!(hits.hits[0].line(8), INPUT);
        let strings = StringPage::parse(&reply).unwrap();
        assert_eq!(strings.rows[0].text, DISPLAY);
        assert_eq!(strings.rows[0].raw_text.as_deref(), Some(INPUT));
        assert_eq!(strings.rows[0].section.as_deref(), Some(DISPLAY));
    }

    #[test]
    fn escape_class_and_type_labels_without_rewriting_keys_or_editable_values() {
        let classes = ClassPage::parse(
            ClassSource::Cpp,
            &json!({
                "status": "complete", "classes": [{"name": INPUT, "bases": [{"name": INPUT}]}]
            }),
        )
        .unwrap();
        assert_eq!(classes.rows[0].display_name(), DISPLAY);
        assert_eq!(classes.rows[0].bases[0].name, DISPLAY);
        assert_eq!(classes.rows[0].name, INPUT);
        let ty = TypeRow::parse(&json!({"kind": "struct", "name": INPUT, "decl": INPUT})).unwrap();
        assert_eq!(ty.key, INPUT);
        assert_eq!(ty.c_text(), INPUT);
        assert_eq!(ty.display_name(), DISPLAY);
        assert_eq!(ty.display_decl(), Some("left\n\\u{202e}right"));

        let annotations = |value: &str| {
            AnnotationPage::parse(&json!({
                "status": "complete", "revision": 2,
                "entries": [{"kind": "function_comment", "key": "0x10", "value": value}]
            }))
        };
        assert_eq!(annotations(INPUT).unwrap().entries[0].value, INPUT);
        let oversized = "a".repeat(MAX_VALUE_BYTES + 1);
        assert!(annotations(&oversized).is_err());
        assert!(
            TypeRow::parse(&json!({"kind": "struct", "name": "a", "decl": oversized})).is_none()
        );
    }

    #[test]
    fn listing_preserves_copy_text_without_duplicating_ordinary_rows() {
        assert_eq!(listing("ret"), ("ret".into(), None));
        let (shown, original) = listing("load\n\u{2061}α");
        assert_eq!(shown, r"load\u{a}\u{2061}α");
        assert_eq!(original.as_deref(), Some("load\n\u{2061}α"));
        let (shown, original) = listing(&"λ".repeat(MAX_VALUE_BYTES));
        assert_eq!(shown.chars().count(), 4097);
        let original = original.unwrap();
        assert!(original.len() <= MAX_VALUE_BYTES && original.ends_with('…'));
    }
}
