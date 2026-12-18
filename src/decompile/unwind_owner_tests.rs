//! Who owns an x86-64 ELF unwind part under the unwind-owners rules
//! (profile bit 110), on an image built from the published layouts:
//!
//! | address  | code                                                        |
//! |----------|-------------------------------------------------------------|
//! | 0x401000 | `f1`: `test edi, edi; js p1; js p6; ret`                    |
//! | 0x401010 | `f2`: `test edi, edi; js p2; js p3; ret`                    |
//! | 0x401020 | `f3`: `test edi, edi; js p3; xor eax, eax; ret`             |
//! | 0x401030 | `target`: `ret`                                             |
//! | 0x401038 | no row: `jmp p4`                                            |
//! | 0x401040 | part `p1`: `mov eax, -1; jmp target`, a tail call           |
//! | 0x401050 | part `p2`: `ud2`, entered from `f2` only                    |
//! | 0x401058 | part `p3`: `ud2`, entered from `f2` and `f3`                |
//! | 0x401060 | part `p4`: `ud2`, entered from bytes outside every row      |
//! | 0x401068 | part `p5`: `ud2`, entered by no direct jump                 |
//! | 0x401078 | part `p6`: `jmp f3+4`, entered from `f1`                    |
//! | 0x401080 | a lazy-binding header: `push [got+8]; jmp [got+16]; nop`    |
//! | 0x4010a0 | part: `push [got+8]; jmp [got+24]`, not that header         |
//! | 0x4010b0 | part `p7`: `ud2`                                            |
//! | 0x4010b8 | `f4`: a byte that is no instruction, then `jmp p7`          |
//! | 0x4010c0 | part `p9`: `ud2`, entered from the part `p10`               |
//! | 0x4010c8 | part `p10`: `jmp p9`                                        |
//! | 0x4010d0 | part `p11`: `mov eax, imm32; ud2`; the immediate's bytes    |
//! |          | read as `jmp p6` from where no instruction starts           |
//!
//! Every part's FDE starts with `DW_CFA_def_cfa_offset 16`.

use std::sync::Arc;

use super::*;
use crate::decompile::pipeline::{self, Context};
use crate::decompile::{DecompilationStatus, profile};
use crate::discovery::unwind_row_tests::{TEXT, elf_with_rows};

const F1: u64 = TEXT;
const F2: u64 = TEXT + 0x10;
const F3: u64 = TEXT + 0x20;
const TARGET: u64 = TEXT + 0x30;
const LOOSE: u64 = TEXT + 0x38;
pub(crate) const P1: u64 = TEXT + 0x40;
const P2: u64 = TEXT + 0x50;
const P3: u64 = TEXT + 0x58;
const P4: u64 = TEXT + 0x60;
const P5: u64 = TEXT + 0x68;
const P6: u64 = TEXT + 0x78;
const HEADER: u64 = TEXT + 0x80;
const NOT_HEADER: u64 = TEXT + 0xa0;
const P7: u64 = TEXT + 0xb0;
const F4: u64 = TEXT + 0xb8;
const P9: u64 = TEXT + 0xc0;
const P10: u64 = TEXT + 0xc8;
const P11: u64 = TEXT + 0xd0;
/// The global offset table the header's operands name.
const GOT: u64 = 0x40_2380;

fn image_bytes() -> Vec<u8> {
    let mut code = vec![0xcc_u8; 0xe0];
    let mut put = |at: u64, bytes: &[u8]| {
        let at = (at - TEXT) as usize;
        code[at..at + bytes.len()].copy_from_slice(bytes);
    };
    let rel32 = |from_end: u64, to: u64| ((to as i64 - from_end as i64) as i32).to_le_bytes();
    let near = |opcode: &[u8], at: u64, to: u64| {
        let mut bytes = opcode.to_vec();
        bytes.extend(rel32(at + opcode.len() as u64 + 4, to));
        bytes
    };
    let short = |opcode: u8, at: u64, to: u64| [opcode, (to as i64 - (at + 2) as i64) as i8 as u8];
    put(F1, &[0x85, 0xff]);
    put(F1 + 2, &short(0x78, F1 + 2, P1));
    put(F1 + 4, &near(&[0x0f, 0x88], F1 + 4, P6));
    put(F1 + 10, &[0xc3]);
    put(F2, &[0x85, 0xff]);
    put(F2 + 2, &short(0x78, F2 + 2, P2));
    put(F2 + 4, &near(&[0x0f, 0x88], F2 + 4, P3));
    put(F2 + 10, &[0xc3]);
    put(F3, &[0x85, 0xff]);
    put(F3 + 2, &short(0x78, F3 + 2, P3));
    put(F3 + 4, &[0x31, 0xc0, 0xc3]);
    put(TARGET, &[0xc3]);
    put(LOOSE, &short(0xeb, LOOSE, P4));
    put(P1, &[0xb8, 0xff, 0xff, 0xff, 0xff]);
    put(P1 + 5, &near(&[0xe9], P1 + 5, TARGET));
    for part in [P2, P3, P4, P5, P7, P9] {
        put(part, &[0x0f, 0x0b]);
    }
    put(P6, &near(&[0xe9], P6, F3 + 4));
    put(HEADER, &near(&[0xff, 0x35], HEADER, GOT + 8));
    put(HEADER + 6, &near(&[0xff, 0x25], HEADER + 6, GOT + 16));
    put(HEADER + 12, &[0x0f, 0x1f, 0x40, 0x00]);
    put(NOT_HEADER, &near(&[0xff, 0x35], NOT_HEADER, GOT + 8));
    put(
        NOT_HEADER + 6,
        &near(&[0xff, 0x25], NOT_HEADER + 6, GOT + 24),
    );
    put(F4, &[0x06]);
    put(F4 + 1, &short(0xeb, F4 + 1, P7));
    put(P10, &short(0xeb, P10, P9));
    let [opcode, offset] = short(0xeb, P11 + 1, P6);
    put(P11, &[0xb8, opcode, offset, 0, 0, 0x0f, 0x0b]);
    let part: &[u8] = &[0x0e, 16];
    elf_with_rows(
        &code,
        &[
            (F1, F1 + 11, &[]),
            (F2, F2 + 11, &[]),
            (F3, F3 + 7, &[]),
            (TARGET, TARGET + 1, &[]),
            (P1, P1 + 10, part),
            (P2, P2 + 2, part),
            (P3, P3 + 2, part),
            (P4, P4 + 2, part),
            (P5, P5 + 2, part),
            (P6, P6 + 5, part),
            (HEADER, HEADER + 16, part),
            (NOT_HEADER, NOT_HEADER + 12, part),
            (P7, P7 + 2, part),
            (F4, F4 + 3, &[]),
            (P9, P9 + 2, part),
            (P10, P10 + 2, part),
            (P11, P11 + 7, part),
        ],
        &[],
        None,
    )
}

pub(crate) fn open() -> (crate::strings::fixtures::Scratch, Image) {
    let scratch = crate::strings::fixtures::Scratch::new("unwind-owners");
    let path = crate::strings::fixtures::write(&scratch.0, &image_bytes());
    let image = Image::open(&path).expect("open the fixture");
    (scratch, image)
}

pub(crate) struct Rows<'a> {
    image: &'a Image,
    index: UnwindIndex,
}

impl CalleeSource for Rows<'_> {
    fn unwind_entry(&self, entry: u64) -> Option<Arc<UnwindEntry>> {
        self.index.entry(self.image, entry).map(Arc::new)
    }

    fn unwind_entry_for(&self, entry: u64, x64_evidence: bool) -> Option<Arc<UnwindEntry>> {
        self.index
            .entry_for(self.image, entry, x64_evidence)
            .map(Arc::new)
    }

    fn unwind_entry_with(
        &self,
        entry: u64,
        x64_evidence: bool,
        branch_owner: bool,
    ) -> Option<Arc<UnwindEntry>> {
        self.index
            .entry_with(self.image, entry, x64_evidence, branch_owner)
            .map(Arc::new)
    }

    fn unwind_owner(&self, address: u64) -> Option<OwnerRow> {
        self.index.owner(self.image, address)
    }
}

/// The part's report under the rules before (`false`) and under the
/// unwind-owners rules.
fn reports(rows: &Rows<'_>, part: u64) -> [Report; 2] {
    let graph = crate::analysis::analyze_function(rows.image, part, PAD_LIMITS).unwrap();
    [false, true].map(|owners| {
        let entry = rows
            .unwind_entry_with(part, true, owners)
            .expect("the part's row");
        let mut report = Report::default();
        from_unwind_entry(&mut report, &entry, &graph, rows, owners);
        report
    })
}

fn owner_of(report: &Report) -> Option<Option<u64>> {
    Header::read(report.lines.iter().map(String::as_str)).part_of
}

fn says(report: &Report, text: &str) -> bool {
    report.lines.iter().any(|line| line.contains(text))
}

pub(crate) fn rows(image: &Image) -> Rows<'_> {
    Rows {
        image,
        index: UnwindIndex::build(image).unwrap(),
    }
}

/// A jump out of a part to the first instruction of another row is a tail
/// call: the row it enters is not the part's function. The function whose
/// jump enters the part is.
#[test]
fn a_tail_call_out_of_a_part_names_no_owner_and_the_jump_into_it_does() {
    let (_scratch, image) = open();
    let rows = rows(&image);
    let [before, now] = reports(&rows, P1);
    assert_eq!(owner_of(&before), Some(Some(TARGET)), "{before:?}");
    assert_eq!(owner_of(&now), Some(Some(F1)), "{now:?}");
    assert!(now.part);
    assert!(
        says(
            &now,
            &format!(
                "// observed: the direct jumps into it (1, the first at 0x{:x} to 0x{P1:x}) all lie in the unwind row 0x{F1:x}..0x{:x}",
                F1 + 2,
                F1 + 11
            )
        ),
        "{now:?}"
    );
    // No line presents the tail call's target as the function's code.
    assert!(!says(&now, "leaves it for the unwind row"), "{now:?}");
    assert!(!says(&now, "code past the jump"), "{now:?}");
    assert!(now.unknowns.iter().any(|(_, reason)| {
        reason.starts_with(&format!("unwind part of the function at 0x{F1:x}"))
    }));
}

/// A part that leaves by no jump (a call that does not return, a trap)
/// belongs to the one function whose jumps enter it.
#[test]
fn a_part_without_exits_belongs_to_the_one_function_that_jumps_into_it() {
    let (_scratch, image) = open();
    let rows = rows(&image);
    let [before, now] = reports(&rows, P2);
    assert_eq!(owner_of(&before), Some(None), "{before:?}");
    assert_eq!(owner_of(&now), Some(Some(F2)), "{now:?}");
    let Some(PartEvidence::ElfMidFrame {
        branch_owner: Some(owner),
        branch_owner_unread: None,
        ..
    }) = rows.unwind_entry_with(P2, true, true).unwrap().part.clone()
    else {
        panic!("expected the branch owner");
    };
    assert_eq!(
        (
            owner.start,
            owner.end,
            owner.from,
            owner.target,
            owner.jumps
        ),
        (F2, F2 + 11, F2 + 2, P2, 1)
    );
}

/// Jumps from two functions, from bytes no row describes, from a row
/// that does not decode or from another part leave the part without an
/// owner; so does a part no direct jump enters.
#[test]
fn a_part_entered_from_two_functions_or_from_unattributed_bytes_stays_unidentified() {
    let (_scratch, image) = open();
    let rows = rows(&image);
    for (part, reason) in [
        (
            P3,
            format!(
                "direct jumps from several unwind rows enter it (0x{F2:x} and 0x{F3:x} among them)"
            ),
        ),
        (P4, BRANCH_OUTSIDE.to_owned()),
        (
            P5,
            "no direct jump from another unwind row enters it".to_owned(),
        ),
        (P7, BRANCH_UNDECODED.to_owned()),
        (P9, BRANCH_FROM_PART.to_owned()),
    ] {
        let [before, now] = reports(&rows, part);
        assert_eq!(owner_of(&before), Some(None), "0x{part:x}: {before:?}");
        assert_eq!(owner_of(&now), Some(None), "0x{part:x}: {now:?}");
        assert!(now.part);
        assert!(says(&now, &reason), "0x{part:x}: {now:?}");
        assert!(!says(&before, &reason), "0x{part:x}: {before:?}");
        assert!(
            now.unknowns.iter().any(|(_, reason)| {
                reason.starts_with("unwind part of a function not identified")
            })
        );
    }
}

/// A jump out of the part into the middle of one row and jumps into it
/// from another disagree: neither is taken.
#[test]
fn a_jump_owner_and_a_branch_owner_that_differ_identify_nothing() {
    let (_scratch, image) = open();
    let rows = rows(&image);
    let [before, now] = reports(&rows, P6);
    assert_eq!(owner_of(&before), Some(Some(F3)), "{before:?}");
    assert_eq!(owner_of(&now), Some(None), "{now:?}");
    assert!(
        says(
            &now,
            &format!("jumps out of the part reach the unwind rows of 0x{F3:x}")
        ),
        "{now:?}"
    );
    assert!(
        says(
            &now,
            &format!("the direct jumps into it lie in the unwind row 0x{F1:x}")
        ),
        "{now:?}"
    );
}

/// The lazy-binding header of a procedure linkage table is a part of no
/// function; code that only resembles it stays a part.
#[test]
fn the_plt_header_is_not_a_part_and_other_code_under_its_rule_is() {
    let (_scratch, image) = open();
    let rows = rows(&image);
    let [before, now] = reports(&rows, HEADER);
    assert_eq!(owner_of(&before), Some(None), "{before:?}");
    assert!(before.part);
    assert!(!now.part, "{now:?}");
    assert!(now.lines.is_empty() && now.unknowns.is_empty(), "{now:?}");
    let [before, now] = reports(&rows, NOT_HEADER);
    assert_eq!(owner_of(&before), Some(None), "{before:?}");
    assert_eq!(owner_of(&now), Some(None), "{now:?}");
    assert!(now.part);
}

/// The profile before the rules keeps its text and status for every part;
/// today's differs in the header only, and the header is complete where
/// it was partial only as a part.
#[test]
fn the_profile_before_keeps_its_text_and_the_current_one_changes_the_header_only() {
    let (_scratch, image) = open();
    let rows = rows(&image);
    let before = Context::for_profile(profile::before_unwind_owners());
    let now = Context::current();
    assert!(!before.profile.has_unwind_owners() && now.profile.has_unwind_owners());
    for part in [P1, P2, P3, P6, HEADER] {
        let graph = crate::analysis::analyze_function(&image, part, PAD_LIMITS).unwrap();
        let old = pipeline::run_with(&graph, &before, &rows).decompilation;
        let new = pipeline::run_with(&graph, &now, &rows).decompilation;
        let [expected_old, expected_new] = reports(&rows, part);
        let text = |document: &crate::decompile::Decompilation| -> Vec<String> {
            document
                .lines
                .iter()
                .map(|line| line.text.clone())
                .collect()
        };
        let (old_text, new_text) = (text(&old), text(&new));
        for line in &expected_old.lines {
            assert!(old_text.contains(line), "0x{part:x}: {old_text:#?}");
        }
        for line in &expected_new.lines {
            assert!(new_text.contains(line), "0x{part:x}: {new_text:#?}");
        }
        let body = |text: &[String]| -> Vec<String> {
            text.iter()
                .filter(|line| !line.trim_start().starts_with("//"))
                .cloned()
                .collect()
        };
        assert_eq!(body(&old_text), body(&new_text), "0x{part:x}");
        assert_eq!(old.status, DecompilationStatus::Partial, "0x{part:x}");
        let part_reason = |document: &crate::decompile::Decompilation| {
            document
                .unknowns
                .iter()
                .any(|unknown| unknown.reason.starts_with("unwind part of "))
        };
        assert!(part_reason(&old), "0x{part:x}");
        assert_eq!(part_reason(&new), part != HEADER, "0x{part:x}");
        if part == HEADER {
            assert!(
                !new_text.iter().any(|line| line.starts_with(PART_NOTE)),
                "{new_text:#?}"
            );
        } else {
            assert_eq!(new.status, DecompilationStatus::Partial, "0x{part:x}");
        }
    }
}

/// A scan cut short by its limits names no owner and says why; an answer
/// made without the question, and one recorded before it existed, carry
/// no branch fields.
#[test]
fn a_cut_short_branch_scan_is_no_evidence_and_earlier_answers_keep_their_form() {
    let (_scratch, image) = open();
    let rows = rows(&image);
    let UnwindIndex::Elf(elf) = &rows.index else {
        panic!("an ELF index");
    };
    assert_eq!(
        elf.scan_branch_owners(&image, 16, MAX_BRANCH_DECODE_BYTES),
        Err(BRANCH_SCAN_LIMIT)
    );
    assert_eq!(
        elf.scan_branch_owners(&image, MAX_BRANCH_SCAN_BYTES, 4),
        Err(BRANCH_SCAN_LIMIT)
    );
    // Nothing was kept by the limited scans; no question, no scan.
    let plain = rows.unwind_entry_for(P2, true).unwrap();
    assert!(elf.branch_owners.lock().unwrap().is_none());
    let json = serde_json::to_string(&*plain).unwrap();
    assert!(!json.contains("branch_owner"), "{json}");
    assert_eq!(serde_json::from_str::<UnwindEntry>(&json).unwrap(), *plain);
    let asked = rows.unwind_entry_with(P2, true, true).unwrap();
    assert!(elf.branch_owners.lock().unwrap().is_some());
    let json = serde_json::to_string(&*asked).unwrap();
    assert!(json.contains("\"branch_owner\""), "{json}");
    assert_eq!(serde_json::from_str::<UnwindEntry>(&json).unwrap(), *asked);
    // A part whose scan failed is not identified by its absence.
    let graph = crate::analysis::analyze_function(&image, P2, PAD_LIMITS).unwrap();
    let mut entry = (*asked).clone();
    let Some(PartEvidence::ElfMidFrame {
        branch_owner,
        branch_owner_unread,
        ..
    }) = &mut entry.part
    else {
        panic!("a part");
    };
    *branch_owner = None;
    *branch_owner_unread = Some(BRANCH_SCAN_LIMIT.to_owned());
    let mut report = Report::default();
    from_unwind_entry(&mut report, &entry, &graph, &rows, true);
    assert_eq!(owner_of(&report), Some(None), "{report:?}");
    assert!(says(&report, BRANCH_SCAN_LIMIT), "{report:?}");
}

/// The scan's answer for the whole image: each part some jump may enter,
/// and nothing for a jump inside a part or into a function.
#[test]
fn the_branch_scan_lists_each_part_a_jump_may_enter() {
    let (_scratch, image) = open();
    let rows = rows(&image);
    let UnwindIndex::Elf(elf) = &rows.index else {
        panic!("an ELF index");
    };
    let scan = elf.branch_owners(&image).unwrap();
    let found: Vec<(u64, Option<u64>)> = scan
        .0
        .iter()
        .map(|(index, sources)| {
            (
                elf.rows[*index].0,
                match sources {
                    BranchSources::One(owner) => Some(owner.start),
                    _ => None,
                },
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            (P1, Some(F1)),
            (P2, Some(F2)),
            (P3, None),
            (P4, None),
            // The bytes in `p11` that read as a jump to `p6` are no
            // instruction: `f1` stays its one source.
            (P6, Some(F1)),
            (P7, None),
            (P9, None),
        ]
    );
    let _ = LOOSE;
}
