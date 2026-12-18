//! Types of frame slots and parameters (bits 111 and 112), lifted from
//! instruction bytes. Each x86-64 case is the body of a function with a
//! frame pointer and 0x30 bytes of locals, printed before the layers and
//! under `current()`.

use super::DecompilationStatus;
use super::callee_reads;
use super::calls::{Callee, CalleeSource, NoCallees, Prototype};
use super::library_types::TypedName;
use super::literals::{LiteralSource, StringWindow};
use super::pipeline::{self, Context, GraphSideInfo, Output, build_options, native};
use super::profile::{self, SemanticProfile};
use super::protos;
use super::system_float_values_tests::graph;
use super::tail_paths_tests::{Code, graph_of};
use crate::analysis::FunctionGraph;
use crate::arm32::ArmMode;
use crate::ir::lift_function_for_profile;

const ENTRY: u64 = 0x1000;
/// The stub addresses of the libc functions the cases call; any other
/// target is a function of the image nothing names.
const STUBS: [(u64, &str); 10] = [
    (0x9000, "strlen"),
    (0x9010, "strchr"),
    (0x9020, "getpwent"),
    (0x9030, "fopen"),
    (0x9040, "fclose"),
    (0x9050, "strcpy"),
    (0x9060, "free"),
    (0x9070, "getgrnam"),
    (0x9080, "strtol"),
    (0x9090, "__printf_chk"),
];

/// The image's imports, for this architecture.
struct Plt(&'static str);

impl Plt {
    fn named(address: u64) -> Option<&'static str> {
        STUBS
            .iter()
            .find(|(stub, _)| *stub == address)
            .map(|(_, name)| *name)
    }
}

impl CalleeSource for Plt {
    fn name(&self, address: u64) -> Option<String> {
        Self::named(address).map(str::to_owned)
    }

    fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
        let Callee::Address(address) = *callee else {
            return None;
        };
        let family = protos::Family::for_format("elf")?;
        let found = protos::lookup(family, None, Self::named(address)?)?;
        super::callees::convert(found.prototype, "elf", self.0)
    }

    fn constant_literals(&self) -> Option<&dyn LiteralSource> {
        Some(self)
    }
}

/// Strings: one of its own, the others shared by the linker with the end
/// of a longer one, which `CalleeSource::string_at` refuses.
const TEXTS: [(u64, &str); 4] = [
    (0x2000, "%s\n\0"),
    (0x2010, "%lu\n\0"),
    (0x2100, "usage: %s [file]"),
    (OWN_TEXT, "(none)\0"),
];
const OWN_TEXT: u64 = 0x2200;

impl LiteralSource for Plt {
    fn string_window(&self, address: u64, max: usize) -> Option<StringWindow> {
        let (_, text) = TEXTS.iter().find(|(at, _)| *at == address)?;
        let mut bytes = text.as_bytes().to_vec();
        if !text.ends_with('\0') {
            // Longer than any window.
            bytes.resize(max - 1, b'x');
            bytes.push(b'%');
        }
        Some(StringWindow {
            bytes,
            previous: Some(if address == OWN_TEXT { 0 } else { b'x' }),
            pure: address == OWN_TEXT,
            wide: false,
        })
    }

    fn data_symbol(&self, _address: u64) -> Option<(u64, String)> {
        None
    }
}

/// One instruction of a body: its bytes, or a call of a named stub.
#[derive(Clone, Copy)]
enum I {
    B(&'static str),
    Call(&'static str),
    /// A call of the image's own function at this address.
    Sub(u64),
}
use I::{B, Call, Sub};

fn frame(body: &[I]) -> FunctionGraph {
    let mut bytes: Vec<(String, &str)> = vec![
        ("55".into(), "next"),       // push rbp
        ("4889e5".into(), "next"),   // mov rbp, rsp
        ("4883ec30".into(), "next"), // sub rsp, 0x30
    ];
    let mut at = ENTRY + 8;
    let mut targets = Vec::new();
    for insn in body {
        let target = match *insn {
            B(hex) => {
                at += (hex.len() / 2) as u64;
                bytes.push((hex.to_owned(), "next"));
                continue;
            }
            Call(name) => STUBS.iter().find(|stub| stub.1 == name).unwrap().0,
            Sub(target) => target,
        };
        at += 5;
        let relative = (target as i64 - at as i64) as i32;
        let hex: String = relative
            .to_le_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        bytes.push((format!("e8{hex}"), "call"));
        targets.push(target);
    }
    bytes.push(("c9".into(), "next")); // leave
    bytes.push(("c3".into(), "return"));
    let code: Vec<Code<'_>> = bytes
        .iter()
        .map(|(hex, flow)| (hex.as_str(), *flow, &[][..]))
        .collect();
    let mut graph = graph_of("elf", "x86_64", &[(ENTRY, &code)]);
    targets.sort_unstable();
    targets.dedup();
    graph.call_targets = targets;
    graph
}

fn image(graph: &FunctionGraph) -> Plt {
    match graph.architecture.as_str() {
        "x86_64" => Plt("x86_64"),
        "aarch64" => Plt("aarch64"),
        _ => Plt("i386"),
    }
}

fn run(graph: &FunctionGraph, dispatcher: &'static SemanticProfile) -> Output {
    let context = Context::for_profile(dispatcher);
    pipeline::run_owned_with(graph.clone(), &context, &image(graph))
}

/// The signature a caller reads, which may be known before the text is
/// printed, is the one the printed text gives.
fn reads_the_printed_signature(graph: &FunctionGraph, dispatcher: &'static SemanticProfile) {
    let shadow = profile::without_callee_types(dispatcher);
    let printed = callee_reads::signature_of_output(
        &run(graph, shadow),
        graph.entry,
        &graph.format,
        &graph.architecture,
    );
    let read = pipeline::read_signature(graph.clone(), shadow, &image(graph));
    assert_eq!(read, printed);
}

struct Case {
    before: String,
    /// With bit 111 alone.
    slots: String,
    after: String,
    types: Vec<TypedName>,
    inferred: Vec<TypedName>,
}

fn case(body: &[I]) -> Case {
    case_of(&frame(body))
}

fn case_of(graph: &FunctionGraph) -> Case {
    let old = run(graph, profile::before_slot_types());
    let slots = run(graph, profile::before_byte_access());
    let new = run(graph, profile::before_call_pointers());
    assert_eq!(old.profile.id ^ slots.profile.id, 1 << 111);
    assert_eq!(slots.profile.id ^ new.profile.id, 1 << 112);
    reads_the_printed_signature(graph, profile::before_byte_access());
    reads_the_printed_signature(graph, profile::before_call_pointers());
    for output in [&slots, &new] {
        assert!(output.fallback.is_none());
        assert_eq!(output.decompilation.status, old.decompilation.status);
    }
    let types = new.decompilation.library_types.clone().unwrap_or_default();
    Case {
        before: old.decompilation.text(),
        slots: slots.decompilation.text(),
        after: new.decompilation.text(),
        types: types.variables,
        inferred: types.inferred,
    }
}

fn has(text: &str, line: &str) {
    assert!(
        text.lines().any(|known| known.trim() == line),
        "missing `{line}` in:\n{text}"
    );
}

fn row<'t>(rows: &'t [TypedName], name: &str) -> &'t TypedName {
    rows.iter()
        .find(|row| row.name == name)
        .unwrap_or_else(|| panic!("no {name} in {rows:?}"))
}

/// The body must keep its text under both layers.
fn unchanged(body: &[I]) {
    let case = case(body);
    assert_eq!(case.before, case.slots);
    assert_eq!(case.before, case.after);
}

const SPILL_RDI: I = B("48897dd8"); // mov [rbp-0x28], rdi
const LOAD_28: I = B("488b45d8"); // mov rax, [rbp-0x28]
const STORE_8: I = B("488945f8"); // mov [rbp-8], rax
const LOAD_8: I = B("488b45f8"); // mov rax, [rbp-8]
const RDI: I = B("4889c7"); // mov rdi, rax
const RSI: I = B("4889c6"); // mov rsi, rax
const COMMA: I = B("be2c000000"); // mov esi, 0x2c
const ZERO: I = B("31c0"); // xor eax, eax
const INC_8: I = B("488345f801"); // add qword [rbp-8], 1
const PUT: I = B("c60000"); // mov byte [rax], 0
const GET: I = B("0fb600"); // movzx eax, byte [rax]

#[test]
fn a_documented_result_types_the_slot_it_is_stored_to() {
    // char *p = strchr(s, ','); p = p + 1; return strlen(p);
    let found = case(&[
        SPILL_RDI,
        LOAD_28,
        COMMA,
        RDI,
        Call("strchr"),
        STORE_8,
        INC_8,
        LOAD_8,
        RDI,
        Call("strlen"),
    ]);
    has(&found.before, "uint64_t var_8;");
    for text in [&found.slots, &found.after] {
        has(text, "char *var_8;");
        has(text, "var_8 = strchr(rdi, 0x2c);");
        // A step of a `char *` is C's own.
        has(text, "var_8 = var_8 + 1;");
        assert!(!text.contains("(uint64_t)var_8"), "{text}");
    }
    let slot = row(&found.types, "var_8");
    assert_eq!((slot.kind.as_str(), slot.ty.as_str()), ("local", "char *"));
    assert_eq!(slot.source, "built_in_table");
    assert!(slot.via.contains(&"strchr".to_owned()), "{slot:?}");
}

#[test]
fn a_structure_pointer_in_a_slot_prints_its_fields() {
    // struct passwd *p = getpwent(); if (p) return p->pw_uid;
    let found = case(&[
        Call("getpwent"),
        STORE_8,
        LOAD_8,
        B("8b4010"), // mov eax, [rax+0x10]
    ]);
    has(&found.before, "uint64_t var_8;");
    has(&found.after, "struct passwd *var_8;");
    assert!(found.after.contains("var_8->pw_uid;"), "{}", found.after);
}

#[test]
fn a_parameter_its_slot_and_the_reloads_share_the_type() {
    // while the cursor moves the spill is no copy of the parameter:
    // p = s; p++; strlen(p)
    let found = case(&[
        SPILL_RDI,
        LOAD_28,
        STORE_8,
        INC_8,
        LOAD_8,
        RDI,
        Call("strlen"),
    ]);
    assert!(found.before.contains("uint64_t rdi"), "{}", found.before);
    assert!(found.after.contains("(const char *rdi)"), "{}", found.after);
    has(&found.after, "const char *var_8;");
    has(&found.after, "var_8 = rdi;");
}

#[test]
fn a_type_goes_back_through_a_byte_step_and_not_through_a_field_offset() {
    // strlen(s + 1) reads s as a string too.
    let stepped = [
        SPILL_RDI,
        LOAD_28,
        B("4883c001"), // add rax, 1
        RDI,
        Call("strlen"),
    ];
    let found = case(&stepped);
    assert!(found.before.contains("uint64_t rdi"), "{}", found.before);
    assert!(found.after.contains("(const char *rdi)"), "{}", found.after);
    assert!(found.after.contains("strlen(rdi + 1)"), "{}", found.after);
    // strlen(p + 0x20) may read a field of a structure.
    unchanged(&[
        SPILL_RDI,
        LOAD_28,
        B("4883c020"), // add rax, 0x20
        RDI,
        Call("strlen"),
    ]);
}

#[test]
fn what_the_function_writes_through_is_not_const() {
    // strlen(s); *s = 0;
    let found = case(&[
        SPILL_RDI,
        LOAD_28,
        STORE_8,
        INC_8,
        LOAD_8,
        RDI,
        Call("strlen"),
        LOAD_8,
        PUT,
    ]);
    has(&found.after, "char *var_8;");
    assert!(found.after.contains("(char *rdi)"), "{}", found.after);
}

#[test]
fn an_undeclared_result_is_converted_to_the_slots_type() {
    // char *p = sub_5000(); strlen(p);
    let found = case(&[Sub(0x5000), STORE_8, LOAD_8, RDI, Call("strlen")]);
    has(&found.after, "const char *var_8;");
    assert!(
        found.after.contains("var_8 = (const char *)sub_5000("),
        "{}",
        found.after
    );
}

#[test]
fn an_integer_read_from_memory_is_converted_to_the_variables_type() {
    // char *p = *(char **)a; strlen(p); strlen(p);
    let found = case(&[
        B("488b1f"), // mov rbx, [rdi]
        B("4889df"), // mov rdi, rbx
        Call("strlen"),
        B("4889df"),
        Call("strlen"),
    ]);
    has(&found.before, "const char *v1 = *rdi;");
    has(&found.after, "const char *v1 = (const char *)*rdi;");
    // A result its prototype declares is none.
    let found = case(&[
        Call("strchr"),
        B("4889c3"), // mov rbx, rax
        B("4889df"),
        Call("strlen"),
        B("4889d8"), // mov rax, rbx
    ]);
    assert!(!found.after.contains("= ("), "{}", found.after);
}

#[test]
fn a_stored_pointer_says_what_the_memory_holds() {
    // *q = strchr(s, ',');
    let found = case(&[Call("strchr"), STORE_8, LOAD_8, B("488903")]); // mov [rbx], rax
    has(&found.before, "*(uint64_t*)rbx = var_8;");
    has(&found.after, "*(char **)rbx = var_8;");
}

#[test]
fn nothing_is_assigned_through_a_pointer_to_const() {
    // strlen(p); *p = 0; with the type another function's text gives p.
    let found = case(&[
        B("488b1f"), // mov rbx, [rdi]
        B("4889df"), // mov rdi, rbx
        Call("strlen"),
        B("c60300"), // mov byte [rbx], 0
    ]);
    let write = found.after.contains("*v1 = 0;");
    assert!(
        !(write && found.after.contains("const char *v1")),
        "{}",
        found.after
    );
}

#[test]
fn typed_slots_and_integers_keep_their_order() {
    // p = strchr(s, ','); q = p; n = 0; q++; n++; strlen(q);
    let found = case(&[
        Call("strchr"),
        STORE_8,
        LOAD_8,
        B("488945e8"),         // mov [rbp-0x18], rax
        B("48c745f000000000"), // mov qword [rbp-0x10], 0
        B("488345e801"),       // add qword [rbp-0x18], 1
        B("488345f001"),       // add qword [rbp-0x10], 1
        B("488b7de8"),         // mov rdi, [rbp-0x18]
        B("488b45f0"),         // mov rax, [rbp-0x10]
        B("488945e0"),         // mov [rbp-0x20], rax
        Call("strlen"),
    ]);
    has(&found.before, "uint64_t var_8, var_18, var_10, var_20;");
    let at = |line: &str| found.after.find(line).expect(line);
    assert!(at("char *var_8;") < at("char *var_18;"));
    assert!(at("char *var_18;") < at("uint64_t var_10, var_20;"));
}

#[test]
fn a_slot_a_callee_fills_takes_the_pointee() {
    // char *end; strtol(s, &end, 0); return *end;
    let found = case(&[
        SPILL_RDI,
        LOAD_28,
        B("488d4df8"),   // lea rcx, [rbp-8]
        B("ba00000000"), // mov edx, 0
        B("4889ce"),     // mov rsi, rcx
        RDI,
        Call("strtol"),
        LOAD_8,
        GET,
    ]);
    has(&found.before, "uint64_t var_8;");
    has(&found.after, "char *var_8;");
    assert!(found.after.contains("&var_8, 0)"), "{}", found.after);
    assert_eq!(row(&found.types, "var_8").ty, "char *");
}

#[test]
fn a_register_that_holds_a_pointer_or_a_byte_joins_nothing() {
    // char *p = strchr(s, ','); if (p) last = *p; where the call's result
    // and the byte reach the return in one register.
    let mut graph = graph_of(
        "elf",
        "x86_64",
        &[
            (
                0x1000,
                &[
                    ("55", "next", &[]),
                    ("4889e5", "next", &[]),
                    ("4883ec30", "next", &[]),
                    ("48897dd8", "next", &[]),
                    ("488b45d8", "next", &[]),
                    ("be2c000000", "next", &[]),
                    ("4889c7", "next", &[]),
                    ("e8f37f0000", "call", &[]), // call strchr
                    ("488945f8", "next", &[]),
                    ("48837df800", "next", &[]), // cmp qword [rbp-8], 0
                    ("7407", "conditional_branch", &[0x102f, 0x1028]),
                ],
            ),
            (
                0x1028,
                &[("488b45f8", "next", &[]), ("0fb600", "next", &[])],
            ),
            (0x102f, &[("c9", "next", &[]), ("c3", "return", &[])]),
        ],
    );
    graph.call_targets = vec![0x9010];
    let found = case_of(&graph);
    has(&found.before, "uint64_t var_8;");
    has(&found.after, "char *var_8;");
    // The variable of that register keeps the type the call gave it.
    has(&found.before, "char *v1 = strchr(rdi, 0x2c);");
    has(&found.after, "char *v1 = strchr(rdi, 0x2c);");
    has(&found.after, "var_8 = v1;");
}

#[test]
fn a_format_shared_with_a_longer_string_types_its_argument() {
    let printed = |format: &'static str| {
        case(&[
            B("4889fa"), // mov rdx, rdi
            B(format),
            B("bf01000000"), // mov edi, 1
            ZERO,
            Call("__printf_chk"),
        ])
    };
    // mov esi, 0x2000 and mov esi, 0x2100: the part read of a long one.
    for format in ["be00200000", "be00210000"] {
        let found = printed(format);
        assert!(found.before.contains("uint64_t rdi"), "{}", found.before);
        assert!(found.after.contains("(char *rdi)"), "{}", found.after);
        assert_eq!(row(&found.types, "rdi").source, "format_string");
    }
    // mov esi, 0x2010: %lu takes an integer.
    let number = printed("be10200000");
    assert_eq!(number.before, number.after);
}

#[test]
fn a_choice_between_two_pointers_joins_them() {
    // strlen(s ? s : name)
    let chosen = case(&[
        B("4889f0"),   // mov rax, rsi
        B("4885ff"),   // test rdi, rdi
        B("480f45c7"), // cmovne rax, rdi
        RDI,
        Call("strlen"),
    ]);
    assert!(
        chosen.after.contains("(const char *rdi, const char *rsi)"),
        "{}",
        chosen.after
    );
    assert!(
        chosen.after.contains("strlen((rdi != 0 ? rdi : rsi))"),
        "{}",
        chosen.after
    );
    // strlen(s ? s : "(none)"), and an address nothing names.
    for (constant, shown) in [
        ("b800220000", "(const char *)\"(none)\" /* 0x2200 */"), // mov eax, 0x2200
        ("b800300000", "(const char *)0x3000"),                  // mov eax, 0x3000
    ] {
        let found = case(&[B(constant), B("4885ff"), B("480f45c7"), RDI, Call("strlen")]);
        let line = format!("strlen((rdi != 0 ? rdi : {shown}))");
        assert!(found.after.contains(&line), "{}", found.after);
    }
    // A mask on one side is no pointer, and says nothing of the other.
    let masked = case(&[
        B("4889f0"),
        B("4883e007"), // and rax, 7
        B("4885ff"),
        B("480f45c7"),
        RDI,
        Call("strlen"),
    ]);
    assert_eq!(masked.before, masked.after);
}

#[test]
fn a_join_only_a_guessed_argument_reads_links_nothing() {
    // if (n) rdx = s; *s = 0; sub_5000(s): rdx holds the count or the
    // string, and the call is shown with it only because it may read it.
    let mut graph = graph_of(
        "elf",
        "x86_64",
        &[
            (
                0x1000,
                &[
                    ("4885d2", "next", &[]), // test rdx, rdx
                    ("7403", "conditional_branch", &[0x1008, 0x1005]),
                ],
            ),
            (0x1005, &[("4889fa", "next", &[])]), // mov rdx, rdi
            (
                0x1008,
                &[
                    ("c60700", "next", &[]),     // mov byte [rdi], 0
                    ("e8f03f0000", "call", &[]), // call 0x5000
                    ("c3", "return", &[]),
                ],
            ),
        ],
    );
    graph.call_targets = vec![0x5000];
    let found = case_of(&graph);
    assert!(
        found
            .after
            .contains("(uint8_t *rdi, uint64_t rsi, uint64_t rdx"),
        "{}",
        found.after
    );
}

#[test]
fn two_pointer_types_or_an_integer_leave_the_slot_an_integer() {
    // A FILE * and a char * in one slot.
    unchanged(&[
        SPILL_RDI,
        LOAD_28,
        RSI,
        RDI,
        Call("fopen"),
        STORE_8,
        LOAD_8,
        RDI,
        Call("strlen"),
    ]);
    // A length is no string.
    unchanged(&[
        SPILL_RDI,
        LOAD_28,
        RDI,
        Call("strlen"),
        STORE_8,
        LOAD_8,
        RDI,
        Call("strlen"),
    ]);
    // A mask of the pointer.
    unchanged(&[
        Sub(0x5000),
        STORE_8,
        LOAD_8,
        B("4883e0f0"), // and rax, -0x10
        B("488945f0"), // mov [rbp-0x10], rax
        LOAD_8,
        RDI,
        Call("strlen"),
        B("488b45f0"), // mov rax, [rbp-0x10]
    ]);
    // `void *` names no pointee.
    unchanged(&[Sub(0x5000), STORE_8, LOAD_8, RDI, Call("free")]);
}

#[test]
fn a_slot_accessed_at_two_widths_joins_nothing() {
    unchanged(&[
        SPILL_RDI,
        LOAD_28,
        STORE_8,
        B("c745f800000000"), // mov dword [rbp-8], 0
        LOAD_8,
        RDI,
        Call("getgrnam"),
        ZERO,
    ]);
}

#[test]
fn byte_accesses_type_a_slot_and_the_parameter_copied_to_it() {
    // p = s; *p = 0; p++; return *p with a call that reads p between.
    let found = case(&[
        SPILL_RDI,
        LOAD_28,
        STORE_8,
        LOAD_8,
        PUT,
        INC_8,
        LOAD_8,
        RDI,
        Sub(0x5000),
        LOAD_8,
        GET,
    ]);
    assert_eq!(found.before, found.slots);
    assert!(found.after.contains("(uint8_t *rdi)"), "{}", found.after);
    has(&found.after, "uint8_t *var_8;");
    has(&found.after, "*var_8 = 0;");
    has(&found.after, "var_8 = var_8 + 1;");
    for (name, kind) in [("rdi", "parameter"), ("var_8", "local")] {
        let known = row(&found.inferred, name);
        assert_eq!(known.kind, kind);
        assert_eq!(known.ty, "uint8_t *");
        assert_eq!(known.source, "inferred_from_use");
        assert!(known.via.is_empty());
    }
}

#[test]
fn an_index_or_a_single_byte_at_the_pointer_is_enough() {
    // buf[i] with a sign-extended 32-bit index, and the pointer passed on.
    let indexed = case(&[
        SPILL_RDI,
        B("8975d4"), // mov [rbp-0x2c], esi
        LOAD_28,
        RDI,
        Sub(0x5000),
        B("8b45d4"), // mov eax, [rbp-0x2c]
        B("4863d0"), // movsxd rdx, eax
        LOAD_28,
        B("4801d0"), // add rax, rdx
        GET,
    ]);
    assert!(indexed.after.contains("uint8_t *rdi"), "{}", indexed.after);
    assert!(indexed.after.contains("rdi["), "{}", indexed.after);
    let single = case(&[SPILL_RDI, LOAD_28, RDI, Sub(0x5000), LOAD_28, PUT]);
    assert!(single.after.contains("(uint8_t *rdi)"), "{}", single.after);
    let known = row(&single.inferred, "rdi");
    assert!(known.role.contains("only accesses"), "{known:?}");
}

#[test]
fn bytes_beside_a_wider_or_distant_access_are_no_byte_pointer() {
    let passed = [SPILL_RDI, LOAD_28, RDI, Sub(0x5000), LOAD_28];
    for rest in [
        // *p = 0 and the dword at p + 8
        &[PUT, LOAD_28, B("8b4008")][..],
        // only the byte at p + 9
        &[B("0fb64009")],
        // the dword at p
        &[B("8b00")],
        // the byte at p, and p as a mask
        &[GET, LOAD_28, B("4883e007")],
        // the byte at p, and p compared with a number
        &[GET, LOAD_28, B("483d00100000"), B("0f97c0"), B("0fb6c0")],
    ] {
        let body: Vec<I> = passed.iter().chain(rest).copied().collect();
        let found = case(&body);
        assert!(!found.after.contains("uint8_t *rdi"), "{}", found.after);
        assert_eq!(found.before, found.after);
    }
    // *p = 0 and sub_5000(p + 8): the address of a field.
    let field = B("488d7808"); // lea rdi, [rax+8]
    unchanged(&[SPILL_RDI, LOAD_28, PUT, LOAD_28, field, Sub(0x5000)]);
}

#[test]
fn a_counter_that_indexes_is_no_pointer() {
    // for (i = 0; ...) s[i]: the slot set to 0 and stepped is the index.
    let found = case(&[
        SPILL_RDI,
        B("48c745f800000000"), // mov qword [rbp-8], 0
        INC_8,
        B("488b55d8"), // mov rdx, [rbp-0x28]
        LOAD_8,
        B("4801d0"), // add rax, rdx
        GET,
        B("488b55d8"),
        B("4889d7"), // mov rdi, rdx
        Sub(0x5000),
        LOAD_8,
    ]);
    assert!(found.after.contains("uint8_t *rdi"), "{}", found.after);
    has(&found.after, "uint64_t var_8;");
}

#[test]
fn a_32_bit_x86_and_an_aarch64_slot_take_their_types() {
    // uint8_t *p = g; p++; return *p; a copy of a stack argument is left
    // to `argument_slots`.
    let x86: [(&str, &str); 10] = [
        ("55", "next"),         // push ebp
        ("89e5", "next"),       // mov ebp, esp
        ("83ec10", "next"),     // sub esp, 0x10
        ("a100904000", "next"), // mov eax, [0x409000]
        ("8945fc", "next"),     // mov [ebp-4], eax
        ("8345fc01", "next"),   // add dword [ebp-4], 1
        ("8b45fc", "next"),     // mov eax, [ebp-4]
        ("0fb600", "next"),     // movzx eax, byte [eax]
        ("c9", "next"),
        ("c3", "return"),
    ];
    // struct passwd *p = getpwent(); return p->pw_uid;
    let aarch64: [(&str, &str); 8] = [
        ("fd7bbea9", "next"), // stp x29, x30, [sp, #-0x20]!
        ("fd030091", "next"), // mov x29, sp
        ("06200094", "call"), // bl getpwent
        ("e00f00f9", "next"), // str x0, [sp, #0x18]
        ("e00f40f9", "next"), // ldr x0, [sp, #0x18]
        ("001040b9", "next"), // ldr w0, [x0, #0x10]
        ("fd7bc2a8", "next"), // ldp x29, x30, [sp], #0x20
        ("c0035fd6", "return"),
    ];
    for (architecture, ty, code) in [
        ("i386", "uint8_t *", &x86[..]),
        ("aarch64", "struct passwd *", &aarch64[..]),
    ] {
        let code: Vec<Code<'_>> = code
            .iter()
            .map(|&(hex, flow)| (hex, flow, &[][..]))
            .collect();
        let mut graph = graph_of("elf", architecture, &[(ENTRY, &code)]);
        if architecture == "aarch64" {
            graph.call_targets = vec![0x9020];
        }
        let found = case_of(&graph);
        let declared = |text: &str| {
            let mut lines = text.lines().map(str::trim);
            lines.any(|line| line.starts_with(ty) && line.ends_with(';'))
        };
        assert!(!declared(&found.before), "{}", found.before);
        assert!(declared(&found.after), "{}", found.after);
    }
}

#[test]
fn a_32_bit_arm_slot_and_parameter_take_the_byte_type() {
    let run = |dispatcher: &'static SemanticProfile, bytes: &[&[u8]]| {
        let mut graph = graph("elf", "arm", 0x8000, &[(bytes, &[])]);
        graph.arm_mode = Some(ArmMode::Thumb);
        let (last, body) = graph.blocks[0].instructions.split_last_mut().unwrap();
        last.flow = "return".into();
        for instruction in body {
            instruction.successors = vec![instruction.address + u64::from(instruction.size)].into();
        }
        let selected = profile::for_graph(dispatcher, &graph);
        let ir = lift_function_for_profile(&graph, selected);
        let side = GraphSideInfo::for_semantics(&graph, selected, &NoCallees);
        native(ir, side, selected, &build_options(selected), &NoCallees)
    };
    // sub sp, #8; str r0, [sp, #4]; ldr r3, [sp, #4]; movs r2, #0;
    // strb r2, [r3]; ldr r0, [sp, #4]; add sp, #8; bx lr
    let code: [&[u8]; 8] = [
        &[0x82, 0xb0],
        &[0x01, 0x90],
        &[0x01, 0x9b],
        &[0x00, 0x22],
        &[0x1a, 0x70],
        &[0x01, 0x98],
        &[0x02, 0xb0],
        &[0x70, 0x47],
    ];
    let before = run(profile::before_slot_types(), &code);
    let after = run(profile::before_call_pointers(), &code);
    assert_eq!(before.profile.id ^ after.profile.id, 3 << 111);
    assert_eq!(after.decompilation.status, DecompilationStatus::Complete);
    let (before, after) = (before.decompilation.text(), after.decompilation.text());
    assert!(before.contains("uint32_t arm_r0"), "{before}");
    assert!(after.contains("uint8_t *arm_r0"), "{after}");
    // An integer read is converted at the pointer's own width.
    assert!(!after.contains("(uint64_t)arm_r0"), "{after}");
}
