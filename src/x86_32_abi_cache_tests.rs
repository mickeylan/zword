//! What one thread, or one capture, keeps about a PE i386 image must never
//! answer for another binary.
//!
//! The images here have one layout, one entry point and the same bytes at
//! the entry, so `callee_effects::image_key` cannot tell them apart; they
//! differ in their import names, their load configuration and the code of a
//! callee. Each scenario runs on a thread of its own, so that what the
//! thread keeps is only what the scenario put there.

use super::*;
use crate::sweep::pe32_fixture::Pe32;

const IMPORT_CALL: u64 = 0x40_1040;
const DIRECT_CALLER: u64 = 0x40_1050;
const GUARD_CALL: u64 = 0x40_1070;
const NORETURN_CALLER: u64 = 0x40_1090;
const GUARD_SLOT: u32 = 0x40_2200;

struct Variant {
    /// The names bound to the slots 0x402060 and 0x402064.
    imports: [&'static str; 2],
    /// The code of the callee at 0x401060.
    callee: &'static [u8],
    /// Whether the load configuration declares [`GUARD_SLOT`].
    guard: bool,
}

const FIRST: Variant = Variant {
    imports: ["Sleep", "ExitProcess"],
    callee: &[0xc3],
    guard: true,
};
const SECOND: Variant = Variant {
    imports: ["GetTickCount", "GetLastError"],
    callee: &[0xc2, 8, 0],
    guard: false,
};

/// | address  | content                                              |
/// |----------|------------------------------------------------------|
/// | 0x401000 | `ret` (the entry; the 64 bytes from it never change) |
/// | 0x401040 | `call [0x402060]; ret`                               |
/// | 0x401050 | `call 0x401060; ret`                                 |
/// | 0x401060 | the variant's callee                                 |
/// | 0x401070 | `call [0x402200]; ret`                               |
/// | 0x401080 | `call [0x402064]; ret`                               |
/// | 0x401090 | `call 0x401080; ret`                                 |
/// | 0x402000 | import descriptor: ILT 0x2040, name 0x20c0, IAT 0x2060|
/// | 0x402080 | hint and name of slot 0x402060; 0x4020a0 of 0x402064 |
/// | 0x402100 | load configuration, 0x5c bytes, guard check at +72   |
fn bytes(variant: &Variant) -> Vec<u8> {
    let mut pe = Pe32::new();
    pe.u32(0x2000, 0x2040);
    pe.u32(0x200c, 0x20c0);
    pe.u32(0x2010, 0x2060);
    for table in [0x2040, 0x2060] {
        pe.u32(table, 0x2080);
        pe.u32(table + 4, 0x20a0);
    }
    for (rva, name) in [0x2080, 0x20a0].into_iter().zip(variant.imports) {
        assert!(name.len() < 0x1c);
        pe.text(rva + 2, name.as_bytes());
    }
    pe.text(0x20c0, b"KERNEL32.dll");
    if variant.guard {
        pe.u32(0x2100, 0x5c);
        pe.u32(0x2100 + 72, GUARD_SLOT);
    }
    let mut bytes = pe.finish(false);
    let directory = |bytes: &mut [u8], index: usize, rva: u32, size: u32| {
        let at = 0x80 + 24 + 96 + 8 * index;
        bytes[at..at + 4].copy_from_slice(&rva.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
    };
    directory(&mut bytes, 1, 0x2000, 0x28);
    if variant.guard {
        directory(&mut bytes, 10, 0x2100, 0x5c);
    }
    bytes[0x440..0x4a0].fill(0xcc);
    for (address, code) in [
        (
            0x40_1040_usize,
            &[0xff, 0x15, 0x60, 0x20, 0x40, 0, 0xc3][..],
        ),
        (0x40_1050, &[0xe8, 0x0b, 0, 0, 0, 0xc3]),
        (0x40_1060, variant.callee),
        (0x40_1070, &[0xff, 0x15, 0, 0x22, 0x40, 0, 0xc3]),
        (0x40_1080, &[0xff, 0x15, 0x64, 0x20, 0x40, 0, 0xc3]),
        (0x40_1090, &[0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3]),
    ] {
        let at = 0x400 + (address - 0x40_1000);
        bytes[at..at + code.len()].copy_from_slice(code);
    }
    bytes
}

fn open(variant: &Variant) -> Image {
    Image::open_snapshot_bytes(std::path::Path::new("pe32.exe"), bytes(variant).into()).unwrap()
}

const PROFILES: [AnalysisProfile; 4] = [
    AnalysisProfile::Current,
    AnalysisProfile::I386Abi,
    AnalysisProfile::I386Returns,
    AnalysisProfile::I386CallerCleanup,
];

fn graph_of(image: &Image, entry: u64, profile: AnalysisProfile) -> FunctionGraph {
    crate::analysis::analyze_function_with_profile(
        image,
        entry,
        Limits {
            max_instructions: 256,
            max_blocks: 64,
        },
        profile,
        None,
    )
    .unwrap()
}

/// Every graph of the fixture's functions under every profile, as text.
fn graphs(image: &Image) -> Vec<String> {
    let mut out = Vec::new();
    for profile in PROFILES {
        for entry in [IMPORT_CALL, DIRECT_CALLER, GUARD_CALL, NORETURN_CALLER] {
            out.push(serde_json::to_string(&graph_of(image, entry, profile)).unwrap());
        }
    }
    out
}

fn on_a_new_thread<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::spawn(work).join().unwrap()
}

fn import_name(graph: &FunctionGraph) -> Option<String> {
    graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find_map(|record| record.pe_import.as_ref())
        .and_then(|import| import.target.name.as_ref())
        .map(|name| name.text.clone())
}

fn names_guard(graph: &FunctionGraph) -> bool {
    callee_summaries(graph)
        .get(&u64::from(GUARD_SLOT))
        .is_some_and(|summary| summary.guard)
}

#[test]
fn the_fixture_images_share_the_layout_key_and_differ_in_evidence() {
    let (first, second) = (open(&FIRST), open(&SECOND));
    assert_eq!(
        crate::callee_effects::image_key(&first),
        crate::callee_effects::image_key(&second),
        "one layout, one entry, the same entry bytes"
    );
    let name = |image: &Image, slot: u64| {
        let index = image.read_pe32_import_index().unwrap().unwrap();
        index[&slot].name.as_ref().unwrap().text.clone()
    };
    assert_eq!(name(&first, 0x40_2060), "Sleep");
    assert_eq!(name(&first, 0x40_2064), "ExitProcess");
    assert_eq!(name(&second, 0x40_2060), "GetTickCount");
    assert_eq!(name(&second, 0x40_2064), "GetLastError");
    assert_eq!(
        first.read_pe32_guard_check_slot().unwrap(),
        Some(u64::from(GUARD_SLOT))
    );
    assert_eq!(second.read_pe32_guard_check_slot().unwrap(), None);
}

#[test]
fn a_thread_names_the_imports_of_the_binary_it_is_analysing() {
    let (first, second) = on_a_new_thread(|| {
        let first = graph_of(&open(&FIRST), IMPORT_CALL, AnalysisProfile::Current);
        let second = graph_of(&open(&SECOND), IMPORT_CALL, AnalysisProfile::Current);
        (import_name(&first), import_name(&second))
    });
    assert_eq!(first.as_deref(), Some("Sleep"));
    assert_eq!(
        second.as_deref(),
        Some("GetTickCount"),
        "the second binary was given the first one's import"
    );
}

#[test]
fn a_thread_reads_the_guard_check_slot_of_the_binary_it_is_analysing() {
    // A slot the first binary declares must not be a guard check in the
    // second, and one the second declares must not be lost after a binary
    // without it.
    let (declared, after_declared) = on_a_new_thread(|| {
        let declared = graph_of(&open(&FIRST), GUARD_CALL, AnalysisProfile::Current);
        let after = graph_of(&open(&SECOND), GUARD_CALL, AnalysisProfile::Current);
        (names_guard(&declared), names_guard(&after))
    });
    assert!(declared);
    assert!(
        !after_declared,
        "the second binary has no load configuration"
    );
    let (absent, after_absent) = on_a_new_thread(|| {
        let absent = graph_of(&open(&SECOND), GUARD_CALL, AnalysisProfile::Current);
        let after = graph_of(&open(&FIRST), GUARD_CALL, AnalysisProfile::Current);
        (names_guard(&absent), names_guard(&after))
    });
    assert!(!absent);
    assert!(after_absent, "the guard check slot of the binary was lost");
}

#[test]
fn a_thread_summarizes_the_callees_of_the_binary_it_is_analysing() {
    let pops = |graph: &FunctionGraph| callee_summaries(graph)[&0x40_1060].pops.clone();
    let (first, second) = on_a_new_thread(move || {
        let first = graph_of(&open(&FIRST), DIRECT_CALLER, AnalysisProfile::Current);
        let second = graph_of(&open(&SECOND), DIRECT_CALLER, AnalysisProfile::Current);
        (pops(&first), pops(&second))
    });
    assert_eq!(first, Ok(0));
    assert_eq!(second, Ok(8), "the callee of the second binary is `ret 8`");
}

#[test]
fn graphs_do_not_depend_on_the_binaries_a_thread_analysed_before() {
    for (before, variant) in [(&FIRST, &SECOND), (&SECOND, &FIRST)] {
        let alone = on_a_new_thread(|| graphs(&open(variant)));
        let after = on_a_new_thread(|| {
            let _ = graphs(&open(before));
            graphs(&open(variant))
        });
        assert_eq!(alone.len(), after.len());
        for (alone, after) in alone.iter().zip(&after) {
            assert_eq!(alone, after);
        }
        // Two handles on one binary, used in turn on one thread, agree with
        // one handle too.
        let two_handles = on_a_new_thread(|| {
            let (one, other) = (open(variant), open(variant));
            let mut out = Vec::new();
            for profile in PROFILES {
                for (index, entry) in [IMPORT_CALL, DIRECT_CALLER, GUARD_CALL, NORETURN_CALLER]
                    .into_iter()
                    .enumerate()
                {
                    let image = if index % 2 == 0 { &one } else { &other };
                    out.push(serde_json::to_string(&graph_of(image, entry, profile)).unwrap());
                }
            }
            out
        });
        assert_eq!(alone, two_handles);
    }
}

/// The image of `variant` read through a paged verified capture of a file.
fn captured(variant: &Variant) -> (std::path::PathBuf, Image) {
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let bytes = bytes(variant);
    let path = std::env::temp_dir().join(format!(
        "zword-pe32-evidence-{}-{}.exe",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, &bytes).unwrap();
    let pages = crate::image::input::PagedSnapshot::capture(
        std::fs::File::open(&path).unwrap(),
        bytes.len() as u64,
        &format!("{:x}", Sha256::digest(&bytes)),
        16,
    )
    .unwrap();
    let image = Image::open_paged_snapshot(&path, pages).unwrap();
    (path, image)
}

#[test]
fn handles_on_one_capture_read_the_import_table_once_and_no_other_binary_sees_it() {
    let (first_path, first) = captured(&FIRST);
    let (second_path, second) = captured(&SECOND);
    // A sweep worker's handle.
    let worker = first.owned_snapshot().unwrap().open().unwrap();
    assert_eq!(worker.pe32_evidence_id(), first.pe32_evidence_id());
    assert_ne!(first.pe32_evidence_id(), second.pe32_evidence_id());
    let read = first.pe32_import_index().unwrap();
    assert!(
        std::sync::Arc::ptr_eq(read, worker.pe32_import_index().unwrap()),
        "one copy for every handle on the capture"
    );
    let name = |image: &Image| {
        let index = image.pe32_import_index().unwrap();
        index[&0x40_2060].name.as_ref().unwrap().text.clone()
    };
    assert_eq!(name(&worker), "Sleep");
    assert_eq!(name(&second), "GetTickCount");
    assert_eq!(worker.pe32_guard_check_slot(), Some(u64::from(GUARD_SLOT)));
    assert_eq!(second.pe32_guard_check_slot(), None);
    // The graphs of the two captures, in turn on one thread.
    let (after, alone) = (graphs(&second), on_a_new_thread(|| graphs(&open(&SECOND))));
    let _ = graphs(&worker);
    assert_eq!(after, alone);
    assert_eq!(graphs(&second), alone);
    drop((first, second, worker));
    let _ = std::fs::remove_file(first_path);
    let _ = std::fs::remove_file(second_path);
}

#[test]
fn handles_of_one_sweep_share_the_evidence_and_other_handles_have_their_own() {
    let shared = std::sync::Arc::<crate::image::Pe32Evidence>::default();
    let (one, other, outside) = (open(&FIRST), open(&FIRST), open(&FIRST));
    one.reuse_pe32_evidence(&shared);
    other.reuse_pe32_evidence(&shared);
    assert_eq!(one.pe32_evidence_id(), other.pe32_evidence_id());
    assert_ne!(one.pe32_evidence_id(), outside.pe32_evidence_id());
    assert!(std::sync::Arc::ptr_eq(
        one.pe32_import_index().unwrap(),
        other.pe32_import_index().unwrap()
    ));
    assert!(!std::sync::Arc::ptr_eq(
        one.pe32_import_index().unwrap(),
        outside.pe32_import_index().unwrap()
    ));
    // A handle opened from another's snapshot of bytes held whole shares
    // that handle's evidence: the sweep's, when it has it.
    let derived = outside.owned_snapshot().unwrap().open().unwrap();
    assert_eq!(derived.verified_capture_id(), None);
    assert_eq!(derived.pe32_evidence_id(), outside.pe32_evidence_id());
    derived.reuse_pe32_evidence(&shared);
    assert_eq!(derived.pe32_evidence_id(), outside.pe32_evidence_id());
    assert!(std::sync::Arc::ptr_eq(
        derived.pe32_import_index().unwrap(),
        outside.pe32_import_index().unwrap()
    ));
    let of_sweep = one.owned_snapshot().unwrap().open().unwrap();
    assert_eq!(of_sweep.pe32_evidence_id(), one.pe32_evidence_id());
    // A handle on a paged capture keeps its capture's evidence.
    let (path, paged) = captured(&FIRST);
    let before = paged.pe32_evidence_id();
    paged.reuse_pe32_evidence(&shared);
    assert_eq!(paged.pe32_evidence_id(), before);
    drop(paged);
    let _ = std::fs::remove_file(path);
}
