use super::*;
use crate::decompile::calls::{Callee, Prototype};
use crate::decompile::{callees, protos};

const A: u64 = 0x1000;
const B: u64 = 0x1100;
const C: u64 = 0x1200;
const D: u64 = 0x1300;
const MALLOC: u64 = 0x1400;
const STRLEN: u64 = 0x1500;
const MEMSET: u64 = 0x1600;
const ABORT: u64 = 0x1700;
const DATA: u64 = 0x4000;
const TABLE: u64 = 0x4080;

struct Library;
impl CalleeSource for Library {
    fn prototype(&self, target: &Callee<'_>) -> Option<Prototype> {
        let name = match target {
            Callee::Address(MALLOC) => "malloc",
            Callee::Address(STRLEN) => "strlen",
            Callee::Address(MEMSET) => "memset",
            Callee::Address(ABORT) => "abort",
            _ => return None,
        };
        let found = protos::lookup(protos::Family::for_format("elf")?, None, name)?;
        callees::convert(found.prototype, "elf", "x86_64")
    }
    fn string_at(&self, address: u64) -> Option<(String, bool)> {
        (address == DATA).then(|| ("example".to_owned(), false))
    }
}

fn rel(address: u64, mut code: Vec<u8>, target: u64) -> Vec<u8> {
    code.push(0xe8);
    code.extend_from_slice(
        &((target as i64 - address as i64 - code.len() as i64 - 4) as i32).to_le_bytes(),
    );
    code
}
fn call(address: u64, code: &[u8], target: u64) -> Vec<u8> {
    let mut bytes = rel(address, code.to_vec(), target);
    bytes.push(0xc3);
    bytes
}

fn answers(code: Vec<(u64, Vec<u8>)>, windows: bool) -> Answers {
    answers_with(code, windows, &[])
}

/// The answers for an image with the jump table `table` at `TABLE`.
fn answers_with(mut code: Vec<(u64, Vec<u8>)>, windows: bool, table: &[u8]) -> Answers {
    let functions = code
        .iter()
        .map(|(a, b)| (*a, *a + b.len() as u64))
        .collect::<Vec<_>>();
    let starts = functions.iter().map(|r| r.0).collect::<Vec<_>>();
    for addr in [MALLOC, STRLEN, MEMSET, ABORT] {
        code.push((addr, vec![0xc3]));
    }
    let mut index = CallerIndex::scan(code, &[], None, A);
    index.set_functions(functions);
    let segments = [Segment {
        name: None,
        address: DATA,
        memory_size: 0x100,
        file_offset: 0,
        file_size: 0x100,
        readable: true,
        writable: false,
        executable: false,
    }];
    let mut scan = Scan {
        callees: &Library,
        segments: &segments,
        data: data_range(&segments),
        absolute: true,
        windows,
        factory: InstructionInfoFactory::new(),
        positions: widths::Positions::new(flow::registers(windows)),
        read: &|address, len| (address == TABLE).then(|| table.get(..len).map(<[u8]>::to_vec))?,
        walk: flow::Walk::default(),
        calls: Vec::new(),
        walk_calls: 0,
        last_site: 0,
        known: Default::default(),
        answers: Vec::new(),
        locals: Vec::new(),
    };
    index.summarize(&mut scan, &starts)
}

const BYTE_LOAD: &[u8] = &[0x0f, 0xb6, 0x07, 0xc3];
const COPY: &[u8] = &[0x48, 0x89, 0xf8, 0xc3];

#[test]
fn whole_words_through_frame_and_permuted_calls() {
    let spill = [
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x48, 0x89, 0x75, 0xf8, 0x48, 0x8b, 0x7d,
        0xf8,
    ]; // rsi -> [rbp-8] -> rdi
    let mut body = rel(A, spill.to_vec(), B);
    body.extend([0xc9, 0xc3]);
    let types = answers(
        vec![(A, body), (B, call(B, &[], C)), (C, BYTE_LOAD.to_vec())],
        false,
    );
    assert_eq!(types.pointers(A), 0x0202);
    assert_eq!(types.pointers(B), 0x0101);
    assert_eq!(
        answers(
            vec![(A, call(A, &[], B)), (B, vec![0x0f, 0xb6, 0x01, 0xc3])],
            true
        )
        .pointers(A),
        0x0101
    );
}

#[test]
fn a_cursor_in_a_loop_is_a_witness_but_an_advanced_argument_is_not_a_copy() {
    let cursor = vec![
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xf8, 0x48, 0x8b, 0x45, 0xf8, 0x0f, 0xb6, 0x00,
        0x48, 0x83, 0x45, 0xf8, 1, 0x84, 0xc0, 0x75, 0xf0, 0xc9, 0xc3,
    ];
    let types = answers(
        vec![
            (A, call(A, &[], B)),
            (B, cursor),
            (C, call(C, &[0x48, 0xff, 0xc7], B)),
        ],
        false,
    );
    assert_eq!(types.pointers(A), 0x0101);
    assert_eq!(types.pointers(C), 0);
}

#[test]
fn prototypes_and_known_results_in_both_directions() {
    let mut body = rel(A, vec![0xbf, 8, 0, 0, 0], MALLOC);
    body.extend([0x48, 0x89, 0xc7]); // mov rdi, rax
    let types = answers(
        vec![
            (A, call(A, &body, B)),
            (B, COPY.to_vec()),
            (C, call(C, &[], D)),
            (D, call(D, &[], STRLEN)),
        ],
        false,
    );
    assert_eq!(types.pointers(B), 1);
    assert_eq!(types.pointers(C), 0x0101);
    assert_eq!(types.pointers(D), 0x0101);
    let types = answers(vec![(A, call(A, &[], MEMSET))], false);
    assert_eq!(types.pointers(A), 1);
}

#[test]
fn each_observed_site_must_agree_including_unknown_and_unreadable_callers() {
    let string = &[0xbf, 0, 0x40, 0, 0];
    let global = &[0x48, 0x8d, 0x3d, 0x09, 0x30, 0, 0]; // lea rdi, [rip+0x3009]
    let local = &[0x48, 0x83, 0xec, 0x18, 0x48, 0x8d, 0x7c, 0x24, 8];
    for (origin, mask) in [(&string[..], 0x0101), (&global[..], 1), (&local[..], 1)] {
        assert_eq!(
            answers(vec![(A, call(A, origin, C)), (C, COPY.to_vec())], false).pointers(C),
            mask
        );
    }
    for origin in [
        &[0xbf, 3, 0, 0, 0][..],
        &[0x48, 0x8b, 0x38],
        &[0x0f, 0x0b],
        &[],
    ] {
        let result = answers(
            vec![
                (A, call(A, string, C)),
                (B, call(B, origin, C)),
                (C, COPY.to_vec()),
            ],
            false,
        );
        assert_eq!(result.pointers(C), 0, "{origin:x?}");
    }
    let result = answers(
        vec![
            (A, call(A, string, C)),
            (B, call(B, string, C)),
            (C, COPY.to_vec()),
        ],
        false,
    );
    assert_eq!(result.pointers(C), 0x0101);
}

#[test]
fn no_proof_from_partial_overwrites_mixed_uses_or_scalar_callers() {
    for code in [
        &[0x48, 0x83, 0xe7, 7][..], // and rdi,7 (then no copy)
        &[0x89, 0xff],              // mov edi,edi
        &[
            0x48, 0x89, 0x7c, 0x24, 0xf8, 0xc6, 0x44, 0x24, 0xf9, 1, 0x48, 0x8b, 0x7c, 0x24, 0xf8,
        ],
        &[0x8b, 7], // dword read conflicts with the callee's byte read
        &[0x48, 0x89, 0x7c, 0x24, 0xf8, 0x8b, 0x44, 0x24, 0xfc], // high half of a spill
        &[
            0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0x7c, 0x24, 8, 0x48, 0x89, 0xe0, 0x48, 0x83, 0xc0,
            8, 0x48, 0xc7, 0, 1, 0, 0, 0, 0x48, 0x8b, 0x7c, 0x24, 8,
        ], // alias
        &[0x85, 0xf6, 0x74, 3, 0x48, 0xff, 0xc7], // the argument differs along one path
    ] {
        let result = answers(vec![(A, call(A, code, B)), (B, BYTE_LOAD.to_vec())], false);
        assert_eq!(result.pointers(A), 0, "{code:x?}");
    }
    let mixed = answers(
        vec![
            (A, call(A, &[], C)),
            (B, call(B, &[0xbf, 7, 0, 0, 0], C)),
            (C, BYTE_LOAD.to_vec()),
        ],
        false,
    );
    assert_eq!(mixed.pointers(A), 0x0101);
    assert_eq!(mixed.pointers(C), 0);
    // An integer use of a copied parameter on another path vetoes all paths.
    let mixed = answers(
        vec![
            (A, call(A, &[], B)),
            (
                B,
                vec![0x85, 0xf6, 0x74, 4, 0x0f, 0xb6, 7, 0xc3, 0x89, 0xf8, 0xc3],
            ),
        ],
        false,
    );
    assert_eq!(mixed.pointers(A), 0);
}

#[test]
fn recursion_needs_a_seed_and_a_conflict_disables_the_cycle() {
    for (evidence, expected) in [
        (&[][..], 0),
        (&[0x0f, 0xb6, 7], 0x0101),
        (&[0x0f, 0xb6, 7, 0x89, 0xf8], 0),
    ] {
        let types = answers(vec![(A, call(A, &[], B)), (B, call(B, evidence, A))], false);
        assert_eq!(types.pointers(A), expected);
        assert_eq!(types.pointers(B), expected);
    }
}

#[test]
fn a_slot_below_a_local_passed_by_address_keeps_its_value() {
    // push rbp; mov rbp,rsp; sub rsp,48; mov [rbp-at],rdi;
    // lea rdi,[rbp-16]; call B; mov rdi,[rbp-at]; call C
    for (at, expected) in [(24u8, 0x0101), (16, 0), (8, 0)] {
        let mut code = rel(
            A,
            vec![
                0x55,
                0x48,
                0x89,
                0xe5,
                0x48,
                0x83,
                0xec,
                0x30,
                0x48,
                0x89,
                0x7d,
                at.wrapping_neg(),
                0x48,
                0x8d,
                0x7d,
                0xf0,
            ],
            B,
        );
        code.extend([0x48, 0x8b, 0x7d, at.wrapping_neg()]);
        let mut body = rel(A, code, C);
        body.extend([0xc9, 0xc3]);
        let types = answers(
            vec![(A, body), (B, COPY.to_vec()), (C, BYTE_LOAD.to_vec())],
            false,
        );
        assert_eq!(types.pointers(A), expected, "{at}");
    }
}

#[test]
fn frame_address_on_the_stack_can_alias_the_saved_argument() {
    // sub rsp,24; mov [rsp+16],rdi; lea rax,[rsp+16]; mov [rsp],rax
    let mut code = rel(
        A,
        vec![
            0x48, 0x83, 0xec, 0x18, 0x48, 0x89, 0x7c, 0x24, 0x10, 0x48, 0x8d, 0x44, 0x24, 0x10,
            0x48, 0x89, 0x04, 0x24,
        ],
        B,
    );
    code.extend([0x48, 0x8b, 0x7c, 0x24, 0x10]); // may be changed by B
    let result = answers(
        vec![
            (A, call(A, &code, C)),
            (B, vec![0xc3]),
            (C, BYTE_LOAD.to_vec()),
        ],
        false,
    );
    assert_eq!(result.pointers(A), 0);
}

#[test]
fn a_callee_use_reaches_its_forwarder_whoever_else_calls_the_callee() {
    // B is unreadable (jmp rax) and passes 7. A's value is still read as
    // bytes.
    let mut incomplete = rel(B, vec![0xbf, 7, 0, 0, 0], C);
    incomplete.extend([0xff, 0xe0]);
    let result = answers(
        vec![
            (A, call(A, &[], C)),
            (B, incomplete),
            (C, BYTE_LOAD.to_vec()),
        ],
        false,
    );
    assert_eq!(result.pointers(A), 0x0101);
    // An observed scalar caller vetoes the type of the callee and of the
    // functions it hands the number on to. A's own value is still read as
    // bytes.
    let result = answers(
        vec![
            (A, call(A, &[], C)),
            (B, call(B, &[0xbf, 7, 0, 0, 0], C)),
            (C, call(C, &[], D)),
            (D, call(D, &[], STRLEN)),
        ],
        false,
    );
    assert_eq!(result.pointers(A), 0x0101);
    assert_eq!(result.pointers(C), 0);
    assert_eq!(result.pointers(D), 0);
    // An integer use in a callee reaches every value handed to it.
    let result = answers(
        vec![
            (A, call(A, &[0x0f, 0xb6, 7], C)),
            (C, call(C, &[], D)),
            (D, vec![0x0f, 0xb6, 0x07, 0x89, 0xf8, 0xc3]),
        ],
        false,
    );
    assert_eq!((result.pointers(A), result.pointers(C)), (0, 0));
    // Without B, both A and the forwarding C have a byte pointer.
    let result = answers(
        vec![
            (A, call(A, &[], C)),
            (C, call(C, &[], D)),
            (D, BYTE_LOAD.to_vec()),
        ],
        false,
    );
    assert_eq!(result.pointers(A), 0x0101);
    assert_eq!(result.pointers(C), 0x0101);
    // A value modified before the call still conflicts.
    let result = answers(
        vec![
            (A, call(A, &[], B)),
            (B, call(B, &[0x0f, 0xb6, 7, 0x48, 0xff, 0xc7], MALLOC)),
        ],
        false,
    );
    assert_eq!(result.pointers(A), 0);
}

#[test]
fn a_spill_that_looks_like_a_jump_to_the_entry_is_no_caller() {
    // push rbp; mov rbp,rsp; mov [rbp-8],rdi; mov rax,[rbp-8]; pop rbp; ret
    // Bytes 7d f8 inside the spill read as `jge` back to the entry.
    let copy = vec![
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xf8, 0x48, 0x8b, 0x45, 0xf8, 0x5d, 0xc3,
    ];
    let string = &[0xbf, 0, 0x40, 0, 0];
    let types = answers(
        vec![
            (A, call(A, string, C)),
            (B, call(B, string, C)),
            (C, copy.clone()),
        ],
        false,
    );
    assert_eq!(types.pointers(C), 0x0101);
    // A possible site in bytes no walk decoded still needs a caller.
    let mut unreached = call(A, string, C);
    unreached.extend(rel(A + unreached.len() as u64, vec![], C));
    let types = answers(vec![(A, unreached), (C, copy)], false);
    assert_eq!(types.pointers(C), 0);
}

#[test]
fn an_index_added_to_the_argument_makes_a_cursor_and_paths_join() {
    // movsxd rdx,esi; mov rax,rdi; add rax,rdx; movzx eax,byte [rax]; ret
    let indexed = vec![
        0x48, 0x63, 0xd6, 0x48, 0x89, 0xf8, 0x48, 0x01, 0xd0, 0x0f, 0xb6, 0x00, 0xc3,
    ];
    // test esi,esi; je +1; nop; call C: both arms keep rdi.
    let diamond = [0x85, 0xf6, 0x74, 0x01, 0x90];
    let types = answers(
        vec![
            (A, call(A, &diamond, C)),
            (B, call(B, &[0x48, 0x83, 0xc7, 0x01], C)), // add rdi,1
            (C, indexed),
        ],
        false,
    );
    assert_eq!(types.pointers(A), 0x0101);
    assert_eq!(types.pointers(B), 0);
}

#[test]
fn every_site_passing_a_constant_address() {
    let string = &[0xbf, 0, 0x40, 0, 0];
    let global = &[0x48, 0x8d, 0x3d, 0x09, 0x2f, 0, 0]; // lea rdi, [rip+0x2f09]: 0x4010
    let result = answers(
        vec![
            (A, call(A, string, C)),
            (B, call(B, global, C)),
            (C, COPY.to_vec()),
        ],
        false,
    );
    // Both are addresses. Only one is known to hold bytes.
    assert_eq!(result.pointers(C), 1);
}

#[test]
fn disagreement_between_two_pointer_widths_is_not_a_generic_vote() {
    let result = answers(
        vec![
            (A, call(A, &[0x0f, 0xb6, 7], C)),
            (B, call(B, &[0x8b, 7], C)),
            (C, COPY.to_vec()),
        ],
        false,
    );
    assert_eq!(result.pointers(C), 0);
}

#[test]
fn caller_agreement_continues_through_a_wrapper() {
    let result = answers(
        vec![
            (A, call(A, &[0xbf, 0, 0x40, 0, 0], B)),
            (B, call(B, &[], C)),
            (C, COPY.to_vec()),
        ],
        false,
    );
    assert_eq!(result.pointers(B), 0x0101);
    assert_eq!(result.pointers(C), 0x0101);
}

/// The level of each position that `types` gives a width, from the first.
fn levels(types: &Answers, entry: u64) -> [u16; 3] {
    let answer = types.widths(entry);
    [answer & 3, answer >> 2 & 3, answer >> 4 & 3]
}

const LOW32: &[u8] = &[0x89, 0xf8, 0xc3]; // mov eax,edi
const LOW16: &[u8] = &[0x0f, 0xb7, 0xc7, 0xc3]; // movzx eax,di
const LOW8: &[u8] = &[0x40, 0x0f, 0xb6, 0xc7, 0xc3]; // movzx eax,dil

#[test]
fn a_forwarded_register_takes_the_width_its_callee_reads() {
    for (callee, level) in [
        (LOW32, 3),
        (LOW16, 2),
        (LOW8, 1),
        (&[0x8d, 0x47, 1, 0xc3][..], 3),            // lea eax,[rdi+1]
        (&[0x48, 0x63, 0xc7, 0xc3], 3),             // movsxd rax,edi
        (&[0x40, 0x84, 0xff, 0x89, 0xf8, 0xc3], 3), // test dil,dil; mov eax,edi
        (&[0x85, 0xff, 0x48, 0x89, 0xf7, 0xc3], 3), // test edi,edi; mov rdi,rsi
        (&[0x89, 0xff, 0x48, 0x89, 0xf8, 0xc3], 3), // mov edi,edi; mov rax,rdi
        (&[0x01, 0xc7, 0x48, 0x89, 0xf8, 0xc3], 3), // add edi,eax; mov rax,rdi
        (&[0x0f, 0x44, 0xf8, 0x48, 0x89, 0xf8, 0xc3], 3), // cmove edi,eax; mov rax,rdi
        (&[0xf7, 0xdf, 0x48, 0x89, 0xf8, 0xc3], 3), // neg edi; mov rax,rdi
        // No evidence, or a read of more than 32 bits.
        (&[0x31, 0xff, 0x89, 0xf8, 0xc3], 0), // xor edi,edi
        (&[0xc3], 0),
        (COPY, 0),
        (BYTE_LOAD, 0),
        (&[0x57, 0x58, 0xc3], 0),                   // push rdi
        (&[0x48, 0x89, 0x3e, 0xc3], 0),             // mov [rsi],rdi
        (&[0x48, 0x8d, 0x47, 1, 0xc3], 0),          // lea rax,[rdi+1]
        (&[0x48, 0x85, 0xff, 0x89, 0xf8, 0xc3], 0), // test rdi,rdi
        (&[0x48, 0x01, 0xfe, 0xc3], 0),             // add rsi,rdi
        (&[0x48, 0xc1, 0xef, 3, 0xc3], 0),          // shr rdi,3
        (&[0x8b, 0x04, 0x3e, 0xc3], 0),             // mov eax,[rsi+rdi]
        // A write of the low byte leaves the rest: mov dil,1; mov rax,rdi
        (&[0x40, 0xb7, 1, 0x89, 0xf8, 0xc3], 0),
        // test esi,esi; je +3; mov rax,rdi; mov eax,edi: whole on a path
        (
            &[0x85, 0xf6, 0x74, 3, 0x48, 0x89, 0xf8, 0x89, 0xf8, 0xc3],
            0,
        ),
        // test esi,esi; je +2; xor edi,edi; mov rax,rdi: so is the other
        (
            &[0x85, 0xf6, 0x74, 2, 0x31, 0xff, 0x48, 0x89, 0xf8, 0xc3],
            0,
        ),
    ] {
        let mut tail = vec![0xe9];
        tail.extend(((C - A - 5) as i32).to_le_bytes());
        for body in [call(A, &[], C), tail] {
            let types = answers(vec![(A, body), (C, callee.to_vec())], false);
            assert_eq!(levels(&types, A)[0], level, "{callee:x?}");
            assert_eq!(levels(&types, C)[0], level);
        }
    }
    // Windows: mov eax,ecx
    let types = answers(
        vec![(A, call(A, &[], C)), (C, vec![0x89, 0xc8, 0xc3])],
        true,
    );
    assert_eq!(levels(&types, A), [3, 0, 0]);
}

#[test]
fn a_whole_use_beside_the_call_keeps_the_register_width() {
    for code in [
        &[0x48, 0x89, 0xfb][..],      // mov rbx,rdi
        &[0x57],                      // push rdi
        &[0x48, 0x89, 0x3e],          // mov [rsi],rdi
        &[0x48, 0x83, 0xff, 5],       // cmp rdi,5
        &[0x80, 0x3f, 0],             // cmp byte [rdi],0
        &[0x85, 0xf6, 0x74, 1, 0x57], // push rdi along one path
        &[0x40, 0xb7, 1],             // mov dil,1
    ] {
        let types = answers(vec![(A, call(A, code, C)), (C, LOW32.to_vec())], false);
        assert_eq!(levels(&types, A)[0], 0, "{code:x?}");
    }
    // Reads of the low bits agree. The widest one counts.
    for (code, level) in [
        (&[0x40, 0x84, 0xff][..], 2), // test dil,dil
        (&[0x85, 0xff], 3),           // test edi,edi
    ] {
        let types = answers(vec![(A, call(A, code, C)), (C, LOW16.to_vec())], false);
        assert_eq!(levels(&types, A), [level, 0, 0]);
    }
    // mov edi,esi hands on 32 bits of rsi, not the first parameter.
    let types = answers(
        vec![(A, call(A, &[0x89, 0xf7], C)), (C, LOW32.to_vec())],
        false,
    );
    assert_eq!(levels(&types, A)[0], 0);
    // Another callee of the same register may read all of it.
    let mut second = rel(A, vec![0x85, 0xf6, 0x74, 6], B);
    second.push(0xc3);
    let types = answers(
        vec![
            (A, call(A, &second, C)),
            (B, COPY.to_vec()),
            (C, LOW32.to_vec()),
        ],
        false,
    );
    assert_eq!(levels(&types, A)[0], 0);
}

#[test]
fn a_register_may_outlive_the_call_of_a_local_function() {
    // mov [rdi],esi; call B; shr rsi,32 or mov eax,esi; ret
    for (after, level) in [(&[0x48, 0xc1, 0xee, 0x20][..], 0), (&[0x89, 0xf0], 3)] {
        for (target, expected) in [(B, level), (MALLOC, 3)] {
            let mut body = rel(A, vec![0x89, 0x37], target);
            body.extend(after);
            body.push(0xc3);
            let types = answers(vec![(A, body), (B, vec![0x31, 0xc0, 0xc3])], false);
            assert_eq!(levels(&types, A)[1], expected, "{after:x?}");
        }
    }
    // B writes RSI on one path, or on both: test eax,eax; je +2;
    // xor esi,esi; ret. Then the shift reads another value.
    for (callee, level) in [
        (&[0x85, 0xc0, 0x74, 2, 0x31, 0xf6, 0xc3][..], 0),
        (&[0x31, 0xf6, 0xc3], 3),
    ] {
        let mut body = rel(A, vec![0x89, 0x37], B);
        body.extend([0x48, 0xc1, 0xee, 0x20, 0xc3]);
        // C calls A, so that A's own answer is one step of a chain.
        let types = answers(
            vec![(A, body), (B, callee.to_vec()), (C, call(C, &[], A))],
            false,
        );
        assert_eq!(levels(&types, A)[1], level, "{callee:x?}");
        assert_eq!(levels(&types, C)[1], level, "{callee:x?}");
    }
    // mov eax,edi; call B; call C or D; ret: nothing says that the second
    // call takes what B may have left in RDI, though C would read it.
    for (target, level) in [(B, 3), (C, 3), (D, 3)] {
        let mut body = rel(A, vec![0x89, 0xf8], B);
        body = call(A, &body, target);
        let types = answers(
            vec![(A, body), (B, vec![0x31, 0xc0, 0xc3]), (C, COPY.to_vec())],
            false,
        );
        assert_eq!(levels(&types, A)[0], level, "{target:x}");
    }
}

#[test]
fn widths_follow_chains_cycles_and_prototypes_but_no_unread_body() {
    let types = answers(
        vec![
            (A, call(A, &[], B)),
            (B, call(B, &[], C)),
            (C, LOW8.to_vec()),
        ],
        false,
    );
    assert_eq!(levels(&types, A), [1, 0, 0]);
    assert_eq!(levels(&types, B), [1, 0, 0]);
    for (evidence, expected) in [(&[][..], 0), (&[0x85, 0xff], 3), (&[0x48, 0x85, 0xff], 0)] {
        let types = answers(vec![(A, call(A, &[], B)), (B, call(B, evidence, A))], false);
        assert_eq!(levels(&types, A)[0], expected);
        assert_eq!(levels(&types, B)[0], expected);
    }
    // B reads nothing: what RDI still holds there is no use of it.
    // test edi,edi; call B; ret
    let types = answers(
        vec![(A, call(A, &[0x85, 0xff], B)), (B, vec![0x31, 0xc0, 0xc3])],
        false,
    );
    assert_eq!(levels(&types, A), [3, 0, 0]);
    // B reads RSI alone: RDI is a gap in its arguments, of no known width.
    // mov eax,esi; ret
    let types = answers(
        vec![
            (A, call(A, &[], B)),
            (B, vec![0x89, 0xf0, 0xc3]),
            (C, call(C, &[], A)),
        ],
        false,
    );
    assert_eq!(levels(&types, A), [0, 3, 0]);
    assert_eq!(levels(&types, C), [0, 3, 0]);
    // memset(void *, int, size_t): only the second is narrow. strlen takes
    // a pointer, and D has no body that can be read.
    let types = answers(vec![(A, call(A, &[], MEMSET))], false);
    assert_eq!(levels(&types, A), [0, 3, 0]);
    let types = answers(vec![(A, call(A, &[0x85, 0xff], STRLEN))], false);
    assert_eq!(types.widths(A), 0);
    for body in [vec![0x89, 0xf8, 0x06], vec![0x89, 0xf8, 0xff, 0xe0]] {
        let types = answers(vec![(A, call(A, &[], D)), (D, body)], false);
        assert_eq!(types.widths(A), 0);
    }
}

/// `address`: a `switch` on rdi with two cases. The first reads a byte
/// through rsi, the second and the default return.
fn switch(address: u64, bound: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut code = bound.to_vec();
    code.extend([0x89, 0xf8]); // mov eax,edi
    let next = address + code.len() as u64 + 7;
    code.extend([0x48, 0x8d, 0x15]); // lea rdx,[rip+table]
    code.extend((TABLE.wrapping_sub(next) as u32).to_le_bytes());
    code.extend([0x48, 0x63, 0x04, 0x82]); // movsxd rax,[rdx+rax*4]
    code.extend([0x48, 0x01, 0xd0, 0x3e, 0xff, 0xe0]); // add rax,rdx; notrack jmp rax
    let first = address + code.len() as u64;
    code.extend([0x0f, 0xb6, 0x06, 0xc3]); // movzx eax,byte [rsi]; ret
    let second = address + code.len() as u64;
    code.push(0xc3);
    let row = |target: u64| (target.wrapping_sub(TABLE) as u32).to_le_bytes();
    (code, [row(first), row(second)].concat())
}

#[test]
fn a_switch_is_read_through_its_bounded_table() {
    // cmp edi,1; ja to the last ret
    let bound = [0x83, 0xff, 1, 0x77, 23];
    let (body, table) = switch(B, &bound);
    assert_eq!(body[5 + 23], 0xc3);
    let run = |body: Vec<u8>, table: &[u8]| {
        answers_with(vec![(A, call(A, &[], B)), (B, body)], false, table)
    };
    let types = run(body.clone(), &table);
    assert_eq!(levels(&types, A), [3, 0, 0]);
    assert_eq!(types.pointers(A), 0x0202);
    // No table, no bound, or a bound on another register: a case could
    // hide any use.
    for (body, table) in [
        (body.clone(), &[][..]),
        (switch(B, &[0x83, 0xff, 1, 0x90, 0x90]).0, &table),
        (switch(B, &[0x83, 0xfe, 1, 0x77, 23]).0, &table),
        // cmp edi,1; add edi,1 (flags); ja
        (
            switch(B, &[0x83, 0xff, 1, 0x83, 0xc7, 1, 0x77, 23]).0,
            &table,
        ),
    ] {
        let types = run(body, table);
        assert_eq!((types.pointers(A), types.widths(A)), (0, 0));
    }
    // A row that leaves the function gives the registers to code that is
    // not known.
    let mut outside = table.clone();
    outside[4..].copy_from_slice(&(C.wrapping_sub(TABLE) as u32).to_le_bytes());
    let types = run(body, &outside);
    assert_eq!(types.widths(A), 0);
    assert_eq!(types.pointers(A), 0x0202);
}

#[test]
fn a_branch_or_call_to_other_code_leaves_the_rest_of_the_body_read() {
    // test esi,esi; jne C; ret: the branch may be a tail call.
    let mut branch = vec![0x85, 0xf6, 0x0f, 0x85];
    branch.extend(((C - A - 8) as i32).to_le_bytes());
    branch.push(0xc3);
    let types = answers(vec![(A, branch.clone()), (C, BYTE_LOAD.to_vec())], false);
    assert_eq!(types.pointers(A), 0x0101);
    let types = answers(vec![(A, branch.clone()), (C, LOW32.to_vec())], false);
    assert_eq!(levels(&types, A), [3, 3, 0]);
    // Here the fallthrough reads the register whole.
    branch.pop();
    branch.extend(COPY);
    let types = answers(vec![(A, branch), (C, LOW32.to_vec())], false);
    assert_eq!(levels(&types, A)[0], 0);
    // call rax gives the function no name, only its registers.
    for (code, pointers, level) in [
        (&[0x0f, 0xb6, 0x07, 0xff, 0xd0, 0xc3][..], 0x0101, 0),
        (&[0x89, 0xf8, 0xff, 0xd0, 0xc3], 0, 0),
        (&[0x89, 0xf8, 0x31, 0xff, 0xff, 0xd0, 0xc3], 0, 3), // xor edi,edi
        (&[0xff, 0xd7, 0xc3], 0, 0),                         // call rdi
        (&[0xff, 0x57, 8, 0xc3], 1, 0),                      // call [rdi+8]
        (&[0xff, 0x14, 0xc7, 0xc3], 0, 0),                   // call [rdi+rax*8]
        // movzx eax,byte [rdi]; jmp [rsi+8]; or mov rax,[rsi+8]; jmp rax
        (&[0x0f, 0xb6, 0x07, 0xff, 0x66, 8], 0x0103, 0),
        (
            &[0x0f, 0xb6, 0x07, 0x48, 0x8b, 0x46, 8, 0xff, 0xe0],
            0x0103,
            0,
        ),
    ] {
        let types = answers(vec![(A, call(A, &[], C)), (C, code.to_vec())], false);
        assert_eq!(types.pointers(A), pointers, "{code:x?}");
        assert_eq!(levels(&types, A)[0], level, "{code:x?}");
    }
}

#[test]
fn a_call_that_never_returns_ends_its_path() {
    // test esi,esi; je +5; call abort; then the rest of the body, which
    // the call does not run on into, or the end of the code.
    let guard = rel(A, vec![0x85, 0xf6, 0x74, 5], ABORT);
    let types = answers(
        vec![(A, call(A, &guard, C)), (C, BYTE_LOAD.to_vec())],
        false,
    );
    assert_eq!(types.pointers(A), 0x0101);
    let mut last = call(A, &[0x85, 0xf6, 0x74, 6], C);
    for target in [ABORT, D] {
        let mut body = rel(A, last.clone(), target);
        if target == ABORT {
            body.extend([0x0f, 0x0b]); // ud2
        }
        let types = answers(
            vec![(A, body), (C, BYTE_LOAD.to_vec()), (D, call(D, &[], ABORT))],
            false,
        );
        assert_eq!(types.pointers(A), 0x0101);
    }
    // A code path that just ends leaves no summary.
    last.push(0x90);
    let types = answers(vec![(A, last), (C, BYTE_LOAD.to_vec())], false);
    assert_eq!(types.pointers(A), 0);
}

#[test]
fn a_lost_stack_pointer_leaves_the_registers() {
    // sub rsp,rax, or and rsp,-16, then push rax
    for code in [
        &[0x48, 0x29, 0xc4][..],
        &[0x48, 0x83, 0xe4, 0xf0, 0x50],
        &[0x48, 0x81, 0xec, 0, 0, 1, 0], // sub rsp,0x10000
    ] {
        let types = answers(vec![(A, call(A, code, C)), (C, BYTE_LOAD.to_vec())], false);
        assert_eq!(types.pointers(A), 0x0101, "{code:x?}");
        // mov [rbp-8],rdi; ..; mov rdi,[rbp-8]: the slot is not followed.
        let mut spill = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xf8];
        spill.extend(code);
        spill.extend([0x48, 0x8b, 0x7d, 0xf8]);
        let types = answers(
            vec![(A, call(A, &spill, C)), (C, BYTE_LOAD.to_vec())],
            false,
        );
        assert_eq!(types.pointers(A), 0, "{code:x?}");
    }
}

#[test]
fn an_indexed_access_names_the_address_where_the_other_register_is_a_number() {
    for (code, pointers) in [
        // mov eax,esi; movzx eax,byte [rdi+rax], and with them exchanged
        (&[0x89, 0xf0, 0x0f, 0xb6, 0x04, 0x07, 0xc3][..], 0x0101),
        (&[0x89, 0xf0, 0x0f, 0xb6, 0x04, 0x38, 0xc3], 0x0101),
        // lea rax,[rdi+rsi-1] or [rsi+rdi*4]; cmp byte [rax],0
        (
            &[0x48, 0x8d, 0x44, 0x37, 0xff, 0x0f, 0xb6, 0x07, 0xc3],
            0x0101,
        ),
        (&[0x48, 0x8d, 0x04, 0xbe, 0x80, 0x38, 0, 0xc3], 0x0202),
        // mov eax,[rdi+rsi*4]: the index is no pointer
        (&[0x8b, 0x04, 0xb7, 0xc3], 1),
        (&[0x8b, 0x04, 0xbe, 0xc3], 2), // mov eax,[rsi+rdi*4]
        // movzx eax,byte [rdi+rsi]: either may be the address
        (&[0x0f, 0xb6, 0x04, 0x37, 0xc3], 0),
        (&[0x0f, 0xb6, 0x07, 0x0f, 0xb6, 0x04, 0x37, 0xc3], 0x0101),
        // cmp rdi,rsi and sub rax,rdi say nothing of the byte load
        (&[0x0f, 0xb6, 0x07, 0x48, 0x39, 0xf7, 0xc3], 0x0101),
        (&[0x0f, 0xb6, 0x07, 0x48, 0x29, 0xf8, 0xc3], 0x0101),
        (&[0x48, 0x39, 0xf7, 0xc3], 0),
        // sub eax,edi; cmovb rax,rdi; or rsi,rdi; test dil,7; and rdi,-8
        (&[0x0f, 0xb6, 0x07, 0x29, 0xf8, 0xc3], 0x0101),
        (&[0x0f, 0xb6, 0x07, 0x48, 0x0f, 0x42, 0xc7, 0xc3], 0x0101),
        (&[0x0f, 0xb6, 0x07, 0x48, 0x09, 0xfe, 0xc3], 0x0101),
        (&[0x0f, 0xb6, 0x07, 0x40, 0xf6, 0xc7, 7, 0xc3], 0x0101),
        (&[0x0f, 0xb6, 0x07, 0x48, 0x83, 0xe7, 0xf8, 0xc3], 0x0101),
        // shr rdi,3; test dil,1; and rdi,0xff..00
        (&[0x0f, 0xb6, 0x07, 0x48, 0xc1, 0xef, 3, 0xc3], 0),
        (&[0x0f, 0xb6, 0x07, 0x40, 0xf6, 0xc7, 1, 0xc3], 0),
        (
            &[
                0x0f, 0xb6, 0x07, 0x48, 0x81, 0xe7, 0, 0xff, 0xff, 0xff, 0xc3,
            ],
            0,
        ),
        // cmp edi,esi and cmp rdi,5 compare numbers
        (&[0x0f, 0xb6, 0x07, 0x39, 0xf7, 0xc3], 0),
        (&[0x0f, 0xb6, 0x07, 0x48, 0x83, 0xff, 5, 0xc3], 0),
    ] {
        let types = answers(vec![(A, call(A, &[], C)), (C, code.to_vec())], false);
        assert_eq!(types.pointers(A), pointers, "{code:x?}");
    }
}

#[test]
fn zero_agrees_with_every_caller_and_is_no_evidence() {
    let string = &[0xbf, 0, 0x40, 0, 0];
    for zero in [&[0x31, 0xff][..], &[0xbf, 0, 0, 0, 0]] {
        // xor edi,edi; mov edi,0
        let types = answers(
            vec![
                (A, call(A, string, C)),
                (B, call(B, zero, C)),
                (C, COPY.to_vec()),
            ],
            false,
        );
        assert_eq!(types.pointers(C), 0x0101);
        let types = answers(vec![(B, call(B, zero, C)), (C, COPY.to_vec())], false);
        assert_eq!(types.pointers(C), 0);
        let types = answers(
            vec![
                (A, call(A, &[], C)),
                (B, call(B, zero, C)),
                (C, BYTE_LOAD.to_vec()),
            ],
            false,
        );
        assert_eq!(types.pointers(A), 0x0101);
    }
}

#[test]
fn exhaustion_never_exposes_a_provisional_answer() {
    let mut rows: Vec<_> = (0..=MAX_ROUNDS)
        .map(|i| Summary {
            entry: i as u64,
            ..Summary::default()
        })
        .collect();
    let calls = (0..MAX_ROUNDS)
        .map(|i| Call {
            caller: i as u32,
            site: i as u64,
            target: i as u32 + 1,
            args: [Source::Parameter(0); ARGS],
            held: Default::default(),
        })
        .collect();
    for row in &mut rows[1..] {
        row.expected = 1;
    }
    rows.last_mut().unwrap().facts[0] = READ | BYTE;
    let mut unrelated = Summary {
        entry: A,
        ..Summary::default()
    };
    unrelated.facts[0] = READ | BYTE | ACROSS;
    rows.push(unrelated);
    let targets = (0..=MAX_ROUNDS as u64).collect();
    assert_eq!(&*solve(rows, calls, targets, &[]).0, &[(A, 0x101, 0)]);
}

#[test]
fn every_site_start_is_found_in_a_word() {
    for byte in 0..=255u8 {
        let far = matches!(byte, 0x0f | 0xe8 | 0xe9);
        let starts = far || matches!(byte, 0x70..=0x7f | 0xea | 0xeb);
        for filler in [0u8, 0x0e, 0x10, 0x6f, 0x80, 0xe7, 0xec, 0xff] {
            for at in 0..8 {
                let mut word = [filler; 8];
                word[at] = byte;
                for (short, starts) in [(true, starts), (false, far)] {
                    let expected = if starts { 0x80u64 << (8 * at) } else { 0 };
                    let word = u64::from_le_bytes(word);
                    assert_eq!(site_starts(word, short), expected, "{word:x?}");
                }
            }
        }
    }
    // A site in the last, short word.
    let mut sites = Vec::new();
    let mut body = vec![0x90; 9];
    body.extend([0x74, 0x10]);
    find_sites(A, &body, &mut sites);
    assert_eq!(sites.len(), 1);
    assert_eq!((sites[0].offset, sites[0].target), (9, A + 27));
    // Short jumps are looked for only where they can leave the body. The
    // sites are those a look at every offset finds.
    let mut random = 0x2545_f491_4f6c_dd1du64;
    for length in [1, 7, 9, 130, 137, 260, 300, 511, 2048] {
        for _ in 0..40 {
            let body: Vec<u8> = (0..length)
                .map(|_| {
                    random ^= random << 13;
                    random ^= random >> 7;
                    random ^= random << 17;
                    let bytes = random.to_le_bytes();
                    // Half of the bytes start a pattern.
                    [0xeb, 0x70, 0x7f, 0xe8, 0x0f, 0x84, bytes[1], bytes[2]][bytes[0] as usize % 8]
                })
                .collect();
            find_sites(A, &body, &mut sites);
            let found = sites.iter().map(|site| (site.offset, site.target));
            let all = (0..length).filter_map(|offset| {
                let target = site_target(A, &body, offset)?;
                (target <= A || target - A >= length as u64).then_some((offset, target))
            });
            assert!(found.eq(all), "{body:x?}");
        }
    }
}
