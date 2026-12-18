//! Bit 127: argument widths from System V x86-64 entry spills. Each case is
//! a function given by its instruction bytes, printed under the dispatcher
//! before the bit and with it, before the slot types above it.

use super::calls::{Callee, CalleeSource, Prototype};
use super::pipeline::{self, Context, Output};
use super::{profile, protos};

const ENTRY: u64 = 0x1000;
const LOCAL: u64 = 0x2000;
const NAMED: u64 = 0x2010;

/// A local function with no name or prototype at `LOCAL` and a libc
/// function at `NAMED`.
struct Plt(&'static str);

impl CalleeSource for Plt {
    fn name(&self, address: u64) -> Option<String> {
        (address == NAMED).then(|| self.0.to_owned())
    }

    fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
        let Callee::Address(address) = *callee else {
            return None;
        };
        let family = protos::Family::for_format("elf")?;
        let found = protos::lookup(family, None, &self.name(address)?)?;
        super::callees::convert(found.prototype, "elf", "x86_64")
    }
}

const PROLOGUE: &[u8] = &[
    0x55, // push rbp
    0x48, 0x89, 0xe5, // mov rbp, rsp
    0x48, 0x83, 0xec, 0x10, // sub rsp, 0x10
];
const SPILL_EDI: &[u8] = &[0x89, 0x7d, 0xfc]; // mov [rbp-4], edi
const SPILL_ESI: &[u8] = &[0x89, 0x75, 0xf8]; // mov [rbp-8], esi
/// mov eax, [rbp-4]; mov edx, eax: the third argument register is set from
/// the reload, so the inferred argument list reaches rdi and rsi too.
const SET_EDX: &[u8] = &[0x8b, 0x45, 0xfc, 0x89, 0xc2];
/// mov ecx, [rbp-8]: the second slot is reloaded too.
const SET_ECX: &[u8] = &[0x8b, 0x4d, 0xf8];
const EPILOGUE: &[u8] = &[0xc9, 0xc3]; // leave; ret

fn compare(parts: &[&[u8]], target: u64, name: &'static str) -> (String, Output) {
    let mut bytes = Vec::new();
    for part in parts {
        // An empty part is `call target`, a lone 0xe9 `jmp target`.
        let opcode = match *part {
            [] => Some(0xe8),
            [0xe9] => Some(0xe9),
            _ => None,
        };
        if let Some(opcode) = opcode {
            bytes.push(opcode);
            let relative = target.wrapping_sub(ENTRY + bytes.len() as u64 + 4);
            bytes.extend_from_slice(&(relative as i32).to_le_bytes());
        } else {
            bytes.extend_from_slice(part);
        }
    }
    let graph = crate::analysis::test_x64_graph(&bytes, ENTRY, ENTRY);
    let run = |dispatcher| {
        pipeline::run_owned_with(graph.clone(), &Context::for_profile(dispatcher), &Plt(name))
    };
    let old = run(profile::before_spill_widths());
    let new = run(profile::before_slot_types());
    assert_eq!(old.profile.id ^ new.profile.id, 1 << 127);
    assert_eq!(old.decompilation.status, new.decompilation.status);
    assert!(old.fallback.is_none() && new.fallback.is_none());
    (old.decompilation.text(), new)
}

const CALL: &[u8] = &[];

fn header(text: &str) -> &str {
    text.lines()
        .find(|line| line.contains("sub_1000("))
        .unwrap_or_else(|| panic!("no definition in:\n{text}"))
}

#[test]
fn stale_registers_given_to_an_inferred_call_keep_the_spill_width() {
    let (old, new) = compare(
        &[
            PROLOGUE, SPILL_EDI, SPILL_ESI, SET_EDX, SET_ECX, CALL, EPILOGUE,
        ],
        LOCAL,
        "",
    );
    let text = new.decompilation.text();
    assert!(text.contains("sub_2000(rdi, rsi, var_4, var_8)"), "{text}");
    assert!(header(&old).contains("uint64_t rdi, uint64_t rsi"), "{old}");
    assert!(
        header(&text).contains("uint32_t rdi, uint32_t rsi"),
        "{text}"
    );
    let report = new.decompilation.library_types.as_ref().unwrap();
    for name in ["rdi", "rsi"] {
        let row = report.inferred.iter().find(|row| row.name == name).unwrap();
        assert_eq!(row.kind, "parameter");
        assert_eq!(row.ty, "uint32_t");
        assert_eq!(row.source, "inferred_from_use");
    }
}

/// The header and every line of the text are unchanged.
fn unchanged(parts: &[&[u8]], target: u64, name: &'static str) -> String {
    let (old, new) = compare(parts, target, name);
    assert_eq!(old, new.decompilation.text());
    old
}

#[test]
fn a_byte_spill_gives_a_byte_and_a_whole_spill_keeps_the_register() {
    // mov [rbp-1], dil; mov [rbp-8], rsi (64 bits); mov eax, [rbp-8];
    // mov edx, eax; movzx ecx, byte [rbp-1]; call
    let (old, new) = compare(
        &[
            PROLOGUE,
            &[0x40, 0x88, 0x7d, 0xff],
            &[0x48, 0x89, 0x75, 0xf8],
            &[0x8b, 0x45, 0xf8, 0x89, 0xc2],
            &[0x0f, 0xb6, 0x4d, 0xff],
            CALL,
            EPILOGUE,
        ],
        LOCAL,
        "",
    );
    let text = new.decompilation.text();
    assert!(header(&old).contains("uint64_t rdi, uint64_t rsi"), "{old}");
    assert!(
        header(&text).contains("uint8_t rdi, uint64_t rsi"),
        "{text}"
    );
}

#[test]
fn a_whole_store_a_moved_register_or_a_later_spill_is_a_wider_use() {
    // mov [rsi], rdi: the whole register is stored.
    let text = unchanged(
        &[
            PROLOGUE,
            SPILL_EDI,
            &[0x48, 0x89, 0x3e],
            SET_EDX,
            CALL,
            EPILOGUE,
        ],
        LOCAL,
        "",
    );
    assert!(header(&text).contains("uint64_t rdi"), "{text}");
    // mov rsi, rdi: the call is given the whole register in another one.
    let text = unchanged(
        &[
            PROLOGUE,
            SPILL_EDI,
            &[0x48, 0x89, 0xfe],
            SET_EDX,
            CALL,
            EPILOGUE,
        ],
        LOCAL,
        "",
    );
    assert!(header(&text).contains("uint64_t rdi"), "{text}");
    // test esi, esi; je over the spill: no spill in the entry block.
    let text = unchanged(
        &[
            PROLOGUE,
            &[0x85, 0xf6, 0x74, 0x03],
            SPILL_EDI,
            SET_EDX,
            CALL,
            EPILOGUE,
        ],
        LOCAL,
        "",
    );
    assert!(
        header(&text).contains("uint64_t rdi, uint64_t rsi"),
        "{text}"
    );
}

#[test]
fn optimized_code_tail_calls_and_prototypes_are_no_spill_evidence() {
    // mov edx, edi; call: a low read but no spill.
    let text = unchanged(&[&[0x89, 0xfa], CALL, &[0xc3]], LOCAL, "");
    assert!(header(&text).contains("uint64_t rdi"), "{text}");
    // The same spills before a jump the graph does not resolve: nothing is
    // passed, the earlier rules already narrow, and the bit adds nothing.
    let text = unchanged(
        &[PROLOGUE, SPILL_EDI, SPILL_ESI, SET_EDX, &[0xc9], &[0xe9]],
        LOCAL,
        "",
    );
    assert!(text.contains("__jump_unrecovered(0x2000)"), "{text}");
    // A tail call to a named function hands its caller's registers on as
    // they arrived: the callee may read them whole.
    let text = unchanged(
        &[PROLOGUE, SPILL_EDI, SPILL_ESI, SET_EDX, &[0xc9], &[0xe9]],
        NAMED,
        "helper",
    );
    assert!(text.contains("/* tail call */"), "{text}");
    assert!(text.contains("helper(rdi, rsi"), "{text}");
    assert!(
        header(&text).contains("uint64_t rdi, uint64_t rsi"),
        "{text}"
    );
    // labs takes a long in rdi: a declared prototype reads the whole register.
    let text = unchanged(&[PROLOGUE, SPILL_EDI, CALL, EPILOGUE], NAMED, "labs");
    assert!(text.contains("labs(rdi)"), "{text}");
    assert!(!header(&text).contains("uint32_t rdi"), "{text}");
}

#[test]
fn an_unused_parameter_is_spilled_and_never_read() {
    // mov [rbp-4], edi; mov [rbp-8], esi with no reload of [rbp-8].
    let (old, new) = compare(
        &[PROLOGUE, SPILL_EDI, SPILL_ESI, SET_EDX, CALL, EPILOGUE],
        LOCAL,
        "",
    );
    let text = new.decompilation.text();
    assert!(header(&old).contains("uint64_t rdi, uint64_t rsi"), "{old}");
    assert!(
        header(&text).contains("uint32_t rdi, uint32_t rsi"),
        "{text}"
    );
    // lea rcx, [rbp-8]: the callee is given the address of the slot, which
    // may be a field of an object, so the store says nothing of rsi.
    let (_, new) = compare(
        &[
            PROLOGUE,
            SPILL_EDI,
            SPILL_ESI,
            SET_EDX,
            &[0x48, 0x8d, 0x4d, 0xf8],
            CALL,
            EPILOGUE,
        ],
        LOCAL,
        "",
    );
    let text = new.decompilation.text();
    assert!(
        header(&text).contains("uint32_t rdi, uint64_t rsi"),
        "{text}"
    );
    // The same with the address of another slot: an object may cover both.
    let (_, new) = compare(
        &[
            PROLOGUE,
            SPILL_EDI,
            SPILL_ESI,
            SET_EDX,
            &[0x48, 0x8d, 0x4d, 0xf4],
            CALL,
            EPILOGUE,
        ],
        LOCAL,
        "",
    );
    let text = new.decompilation.text();
    assert!(
        header(&text).contains("uint32_t rdi, uint64_t rsi"),
        "{text}"
    );
    // mov rcx, [rbp-8]: the slot is read wider than it was stored.
    let (_, new) = compare(
        &[
            PROLOGUE,
            SPILL_EDI,
            SPILL_ESI,
            SET_EDX,
            &[0x48, 0x8b, 0x4d, 0xf8],
            CALL,
            EPILOGUE,
        ],
        LOCAL,
        "",
    );
    let text = new.decompilation.text();
    assert!(
        header(&text).contains("uint32_t rdi, uint64_t rsi"),
        "{text}"
    );
}

#[test]
fn a_frame_without_rbp_is_no_spill_evidence() {
    // sub rsp, 0x18; mov [rsp+0xc], edi; mov eax, [rsp+0xc]; mov edx, eax;
    // call; add rsp, 0x18; ret: the same spill without a frame pointer.
    let text = unchanged(
        &[
            &[0x48, 0x83, 0xec, 0x18],
            &[0x89, 0x7c, 0x24, 0x0c],
            &[0x8b, 0x44, 0x24, 0x0c, 0x89, 0xc2],
            CALL,
            &[0x48, 0x83, 0xc4, 0x18, 0xc3],
        ],
        LOCAL,
        "",
    );
    assert!(header(&text).contains("uint64_t rdi"), "{text}");
}
