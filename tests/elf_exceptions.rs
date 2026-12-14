//! Linked x86-64 C++ fixtures with compiler-generated FDEs and LSDAs.
//! See tests/fixtures/elf_exceptions/README.md for the source and layout.
//! Only the analysis CLI runs. Both shared objects are data.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use zword::decompile::Unknown;

#[path = "common/native_fixtures.rs"]
mod fixtures;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/elf_exceptions")
        .join(name)
}

fn decompile(path: &Path, function: &str) -> (Value, Vec<Unknown>) {
    let scratch = fixtures::Scratch::new("elf-exceptions");
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("decompile")
        .arg(path)
        .args([function, "--detail", "full", "--store"])
        .arg(&scratch.0)
        .output()
        .expect("running zword");
    assert!(
        output.status.success(),
        "{function}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let answer: Value = serde_json::from_slice(&output.stdout).unwrap();
    let entry = answer["address"]
        .as_str()
        .unwrap()
        .strip_prefix("0x")
        .unwrap();
    let unknowns = zword::decomp_store::read_decompilation_diagnostics(
        &scratch.0,
        answer["binary_id"].as_str().unwrap(),
        u64::from_str_radix(entry, 16).unwrap(),
        answer["decompilation"]["artifact_id"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(answer["complete_text"], true, "{answer}");
    (answer, unknowns)
}

#[test]
fn gcc_cleanup_reads_a_defined_or_undefined_register() {
    let path = fixture("gcc-pad.elf");
    for (name, pad, root) in [
        ("defined_pad", 0x1062, "rax"),
        ("undefined_pad", 0x1092, "rcx"),
    ] {
        let (answer, unknowns) = decompile(&path, name);
        let text = answer["pseudocode"].as_str().unwrap();
        assert_eq!(answer["decompilation"]["landing_pads"]["shown"], 1);
        assert!(text.contains(&format!("landing_pad_{pad:x}(")), "{text}");
        assert!(text.contains(&format!(" = {root};")), "{text}");
        if root == "rcx" {
            assert_eq!(answer["status"], "partial");
            assert_eq!(unknowns.len(), 1, "{unknowns:?}");
            assert_eq!(unknowns[0].address, Some(pad));
            assert!(unknowns[0].reason.contains("reads rcx before writing it"));
        } else {
            assert_eq!(answer["status"], "complete");
            assert!(unknowns.is_empty(), "{unknowns:?}");
        }
    }
}

#[test]
fn gcc_scalar_cleanup_can_use_the_floating_point_controls() {
    let (answer, unknowns) = decompile(&fixture("gcc-pad.elf"), "float_pad");
    let text = answer["pseudocode"].as_str().unwrap();
    assert!(text.contains("landing_pad_10c2("), "{text}");
    assert!(text.contains("__x86_float_bits64_add"), "{text}");
    assert_eq!(answer["status"], "complete", "{unknowns:?}");
    assert!(unknowns.is_empty(), "{unknowns:?}");
}

#[test]
fn stopped_gcc_call_site_tables_keep_any_already_read_pads_and_report_the_gap() {
    // Two four-byte call-site records. Move the first beyond its FDE or
    // move the second before the end of the first. Leave the code intact.
    let original = std::fs::read(fixture("gcc-pad.elf")).unwrap();
    assert_eq!(&original[0x2118..0x2120], &[8, 5, 0x12, 0, 0x20, 5, 0, 0]);
    for (offset, replacement, shown) in [(0x2118, 0x7f, false), (0x211c, 1, true)] {
        let scratch = fixtures::Scratch::new("stopped-gcc-lsda");
        let path = scratch.0.join("stopped.elf");
        let mut bytes = original.clone();
        bytes[offset] = replacement;
        std::fs::write(&path, bytes).unwrap();
        let (answer, unknowns) = decompile(&path, "defined_pad");
        assert_eq!(answer["status"], "partial", "{answer}");
        let text = answer["pseudocode"].as_str().unwrap();
        assert_eq!(text.contains("landing_pad_1062("), shown, "{text}");
        assert!(
            unknowns.iter().any(|gap| {
                gap.address == Some(offset as u64) && gap.reason.contains("exception table")
            }),
            "{unknowns:?}"
        );
    }
}

#[test]
fn clang_split_headers_can_point_to_the_hot_or_cold_part() {
    let path = fixture("clang-split.elf");
    for (function, entry, pad) in [
        ("split_sample", "0x14e0", "14f6"),
        ("hot_pad_sample", "0x1510", "1522"),
    ] {
        let (answer, unknowns) = decompile(&path, function);
        assert_eq!(answer["address"], entry);
        assert_eq!(answer["status"], "complete", "{function}: {unknowns:?}");
        assert!(unknowns.is_empty(), "{unknowns:?}");
        assert_eq!(answer["decompilation"]["landing_pads"]["shown"], 1);
        let text = answer["pseudocode"].as_str().unwrap();
        assert!(text.contains(&format!("landing_pad_{pad}(")), "{text}");
        assert!(text.contains("_Unwind_Resume("), "{text}");
    }
}

#[test]
fn both_clang_fragments_keep_their_distinct_owners() {
    let path = fixture("clang-split.elf");
    for (function, entry, owner, evidence) in [
        (
            "split_sample.cold",
            "0x14f5",
            "0x14e0",
            "names 0x14f6, inside this part, as a landing pad",
        ),
        (
            "hot_pad_sample.cold",
            "0x1534",
            "0x1510",
            "the jump at 0x153b to 0x1520",
        ),
    ] {
        let (answer, unknowns) = decompile(&path, function);
        let text = answer["pseudocode"].as_str().unwrap();
        assert_eq!(answer["address"], entry);
        // Isolated fragments still lack their parent's entry state.
        assert_eq!(answer["status"], "partial");
        assert_eq!(
            answer["decompilation"]["unwind_part"]["part_of"], owner,
            "{text}"
        );
        assert!(
            text.lines()
                .any(|line| line.starts_with("// observed:") && line.contains(evidence)),
            "{text}"
        );
        assert_eq!(unknowns.len(), 1, "{unknowns:?}");
        assert!(unknowns[0].reason.contains(owner), "{unknowns:?}");
    }
}
